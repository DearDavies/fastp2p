#ifdef _WIN32

#include "platform.h"
#include "sdwan_proxy_core.h"
#include "sdwan_win_proxy.h"

#include <iphlpapi.h>
#include <icmpapi.h>
#include <process.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FP_WIN_PROXY_TCP_RELAYS 256u
#define FP_WIN_PROXY_TCP_BUF 32768u
#define FP_WIN_PROXY_TCP_SOCKBUF (256 * 1024)
#define FP_WIN_PROXY_TCP_CONN_MS 10000ull
#define FP_WIN_PROXY_TCP_HALF_MS 30000ull
#define FP_WIN_PROXY_TCP_IDLE_MS 600000ull

#define FP_WIN_PROXY_UDP_FLOWS 256u
#define FP_WIN_PROXY_UDP_DNS_MS 15000ull
#define FP_WIN_PROXY_UDP_IDLE_MS 120000ull
#define FP_WIN_PROXY_UDP_TX_RING 64u
#define FP_WIN_PROXY_UDP_INLINE 1500u

#define FP_WIN_PROXY_ICMP_SLOTS 32u
#define FP_WIN_PROXY_ICMP_TX_RING 32u
#define FP_WIN_PROXY_ICMP_TIMEOUT_MS 3000u

#define FP_WIN_PROXY_RX_RING 256u

typedef struct {
    int used;
    int nat_slot;
    op_socket cli_fd;
    op_socket lan_fd;
    uint8_t connecting;
    uint8_t cli_eof;
    uint8_t lan_eof;
    uint8_t cli_shut_wr;
    uint8_t lan_shut_wr;
    uint64_t connect_at_ms;
    uint64_t last_active_ms;
    uint8_t *c2l_buf;
    size_t c2l_off;
    size_t c2l_len;
    uint8_t *l2c_buf;
    size_t l2c_off;
    size_t l2c_len;
} win_tcp_relay;

typedef struct {
    uint8_t used;
    uint32_t orig_src_ip;
    uint32_t real_dst_ip;
    uint16_t orig_src_port;
    uint16_t real_dst_port;
    op_socket fd;
    uint64_t last_active_ms;
} win_udp_flow;

typedef struct {
    uint32_t orig_src_ip;
    uint32_t real_dst_ip;
    uint16_t orig_src_port;
    uint16_t real_dst_port;
    uint16_t len;
    uint8_t *ext;
    uint8_t data[FP_WIN_PROXY_UDP_INLINE];
} win_udp_tx_item;

typedef struct {
    uint32_t orig_src_ip;
    uint32_t real_dst_ip;
    uint16_t echo_id;
    uint16_t echo_seq;
    uint16_t len;
    uint8_t ttl;
    uint8_t data[FP_SDWAN_MTU];
} win_icmp_tx_item;

typedef struct {
    uint16_t len;
    uint8_t data[FP_SDWAN_MTU];
} win_rx_item;

typedef struct {
    HANDLE event;
    int in_flight;
    uint32_t orig_src_ip;
    uint32_t real_dst_ip;
    uint16_t echo_id;
    uint16_t echo_seq;
    uint16_t req_len;
    uint8_t req_buf[FP_SDWAN_MTU];
    uint8_t reply_buf[sizeof(ICMP_ECHO_REPLY) + FP_SDWAN_MTU + 128u];
} win_icmp_slot;

typedef struct fp_sdwan_win_proxy {
    uint32_t local_ip;
    uint32_t subnet;
    unsigned subnet_bits;
    SRWLOCK wakeup_lock;
    void (*wakeup)(void *user);
    void *wakeup_user;

    op_socket listen_fd;
    uint16_t proxy_tcp_port;
    int bound_any;
    op_socket wake_rx;
    op_socket wake_tx;
    uint16_t wake_port;

    volatile LONG stopping;
    volatile LONG ip_id_seq;
    HANDLE net_thread;
    HANDLE icmp_thread;

    SRWLOCK tcp_lock;
    fp_sdwan_tcp_nat tcp_nat;
    fp_sdwan_ip_reasm ip_reasm;

    SRWLOCK udp_tx_lock;
    win_udp_tx_item udp_tx[FP_WIN_PROXY_UDP_TX_RING];
    unsigned udp_tx_head;
    unsigned udp_tx_tail;
    unsigned udp_tx_count;

    SRWLOCK icmp_tx_lock;
    HANDLE icmp_wake_event;
    HANDLE icmp_stop_event;
    win_icmp_tx_item icmp_tx[FP_WIN_PROXY_ICMP_TX_RING];
    unsigned icmp_tx_head;
    unsigned icmp_tx_tail;
    unsigned icmp_tx_count;

    SRWLOCK rx_lock;
    win_rx_item rx[FP_WIN_PROXY_RX_RING];
    unsigned rx_head;
    unsigned rx_tail;
    unsigned rx_count;
    volatile LONG rx_pending;
} fp_sdwan_win_proxy;

static uint64_t proxy_now_ms(void) {
    return op_monotonic_ns() / 1000000ull;
}

static uint16_t proxy_next_ip_id(fp_sdwan_win_proxy *p) {
    return (uint16_t)InterlockedIncrement(&p->ip_id_seq);
}

static uint16_t rd16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t rd32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void proxy_signal_main(fp_sdwan_win_proxy *p) {
    AcquireSRWLockShared(&p->wakeup_lock);
    void (*cb)(void *) = p->wakeup;
    void *user = p->wakeup_user;
    ReleaseSRWLockShared(&p->wakeup_lock);
    if (cb)
        cb(user);
}

static void proxy_wake_net(fp_sdwan_win_proxy *p) {
    if (p->wake_tx == OP_INVALID_SOCKET || !p->wake_port)
        return;
    struct sockaddr_in dst = {0};
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(0x7f000001u);
    dst.sin_port = htons(p->wake_port);
    uint8_t b = 1;
    (void)op_sendto(p->wake_tx, &b, 1u, 0, (const struct sockaddr *)&dst, (op_socklen)sizeof(dst));
}

typedef struct {
    fp_sdwan_win_proxy *p;
    unsigned pushed;
} proxy_rx_batch;

static void proxy_push_rx_ex(fp_sdwan_win_proxy *p, const uint8_t *packet, size_t length,
                             int signal_now, unsigned *pushed_out) {
    if (!p || !packet || length < 20u || length > FP_SDWAN_MTU)
        return;
    int pushed = 0;
    AcquireSRWLockExclusive(&p->rx_lock);
    if (p->rx_count < FP_WIN_PROXY_RX_RING) {
        win_rx_item *it = &p->rx[p->rx_tail];
        it->len = (uint16_t)length;
        memcpy(it->data, packet, length);
        p->rx_tail = (p->rx_tail + 1u) % FP_WIN_PROXY_RX_RING;
        ++p->rx_count;
        InterlockedExchange(&p->rx_pending, (LONG)p->rx_count);
        pushed = 1;
    }
    ReleaseSRWLockExclusive(&p->rx_lock);
    if (pushed) {
        if (pushed_out)
            ++(*pushed_out);
        if (signal_now)
            proxy_signal_main(p);
    }
}

static void proxy_push_rx(void *user, const uint8_t *packet, size_t length) {
    proxy_push_rx_ex(user, packet, length, 1, NULL);
}

static void proxy_push_rx_batched(void *user, const uint8_t *packet, size_t length) {
    proxy_rx_batch *b = user;
    if (b)
        proxy_push_rx_ex(b->p, packet, length, 0, &b->pushed);
}

static void tune_tcp_socket(op_socket fd) {
    int one = 1;
    int buf = FP_WIN_PROXY_TCP_SOCKBUF;
    (void)op_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, (op_socklen)sizeof(one));
    (void)op_setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, (op_socklen)sizeof(one));
    (void)op_setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf, (op_socklen)sizeof(buf));
    (void)op_setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf, (op_socklen)sizeof(buf));
}

static void close_tcp_relay(fp_sdwan_win_proxy *p, win_tcp_relay *r, int reset_cli,
                            uint64_t now_ms) {
    if (!r->used)
        return;
    if (r->cli_fd != OP_INVALID_SOCKET) {
        if (reset_cli)
            (void)op_close_reset(r->cli_fd);
        else
            (void)op_close(r->cli_fd);
        r->cli_fd = OP_INVALID_SOCKET;
    }
    if (r->lan_fd != OP_INVALID_SOCKET) {
        (void)op_close(r->lan_fd);
        r->lan_fd = OP_INVALID_SOCKET;
    }
    free(r->c2l_buf);
    free(r->l2c_buf);
    r->c2l_buf = NULL;
    r->l2c_buf = NULL;
    if (r->nat_slot >= 0) {
        AcquireSRWLockExclusive(&p->tcp_lock);
        fp_sdwan_tcp_nat_close(&p->tcp_nat, r->nat_slot, now_ms);
        ReleaseSRWLockExclusive(&p->tcp_lock);
    }
    r->nat_slot = -1;
    r->used = 0;
}

static void handle_tcp_accepts(fp_sdwan_win_proxy *p, win_tcp_relay *relays, unsigned *active_out,
                               uint64_t now_ms) {
    for (;;) {
        struct sockaddr_in peer = {0};
        op_socklen peer_len = (op_socklen)sizeof(peer);
        op_socket cli = op_accept(p->listen_fd, (struct sockaddr *)&peer, &peer_len);
        if (cli == OP_INVALID_SOCKET)
            break;
        if (peer.sin_family != AF_INET) {
            (void)op_close_reset(cli);
            continue;
        }
        uint32_t peer_ip = ntohl(peer.sin_addr.s_addr);
        uint16_t peer_port = ntohs(peer.sin_port);
        uint32_t dst_ip = 0;
        uint16_t dst_port = 0;
        AcquireSRWLockExclusive(&p->tcp_lock);
        int nat_slot = fp_sdwan_tcp_nat_accept(&p->tcp_nat, peer_ip, peer_port, now_ms,
                                               &dst_ip, &dst_port);
        ReleaseSRWLockExclusive(&p->tcp_lock);
        if (nat_slot < 0) {
            (void)op_close_reset(cli);
            continue;
        }
        int ridx = -1;
        for (unsigned i = 0; i < FP_WIN_PROXY_TCP_RELAYS; ++i) {
            if (!relays[i].used) {
                ridx = (int)i;
                break;
            }
        }
        if (ridx < 0) {
            (void)op_close_reset(cli);
            AcquireSRWLockExclusive(&p->tcp_lock);
            fp_sdwan_tcp_nat_close(&p->tcp_nat, nat_slot, now_ms);
            ReleaseSRWLockExclusive(&p->tcp_lock);
            continue;
        }
        op_socket lan = op_socket_open(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        uint8_t *b1 = malloc(FP_WIN_PROXY_TCP_BUF);
        uint8_t *b2 = malloc(FP_WIN_PROXY_TCP_BUF);
        if (lan == OP_INVALID_SOCKET || !b1 || !b2) {
            if (lan != OP_INVALID_SOCKET)
                (void)op_close(lan);
            free(b1);
            free(b2);
            (void)op_close_reset(cli);
            AcquireSRWLockExclusive(&p->tcp_lock);
            fp_sdwan_tcp_nat_close(&p->tcp_nat, nat_slot, now_ms);
            ReleaseSRWLockExclusive(&p->tcp_lock);
            continue;
        }
        tune_tcp_socket(cli);
        tune_tcp_socket(lan);
        struct sockaddr_in dst = {0};
        dst.sin_family = AF_INET;
        dst.sin_addr.s_addr = htonl(dst_ip);
        dst.sin_port = htons(dst_port);
        errno = 0;
        int cr = op_connect(lan, (const struct sockaddr *)&dst, (op_socklen)sizeof(dst));
        if (cr != 0 && errno != EINPROGRESS && errno != EWOULDBLOCK && errno != EAGAIN) {
            (void)op_close(lan);
            free(b1);
            free(b2);
            (void)op_close_reset(cli);
            AcquireSRWLockExclusive(&p->tcp_lock);
            fp_sdwan_tcp_nat_close(&p->tcp_nat, nat_slot, now_ms);
            ReleaseSRWLockExclusive(&p->tcp_lock);
            continue;
        }
        win_tcp_relay *r = &relays[ridx];
        memset(r, 0, sizeof(*r));
        r->used = 1;
        r->nat_slot = nat_slot;
        r->cli_fd = cli;
        r->lan_fd = lan;
        r->connecting = (cr != 0) ? 1u : 0u;
        r->connect_at_ms = now_ms;
        r->last_active_ms = now_ms;
        r->c2l_buf = b1;
        r->l2c_buf = b2;
        ++(*active_out);
    }
}

static int flush_relay_dir(op_socket dst_fd, uint8_t *buf, size_t *off, size_t *len,
                           uint8_t src_eof, uint8_t *dst_shut_wr, uint64_t *last_ms,
                           uint64_t now_ms) {
    while (*len > 0u) {
        errno = 0;
        op_ssize w = op_send(dst_fd, buf + *off, *len, MSG_NOSIGNAL);
        if (w > 0) {
            *off += (size_t)w;
            *len -= (size_t)w;
            *last_ms = now_ms;
            if (*len == 0u)
                *off = 0u;
        } else {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                break;
            return -1;
        }
    }
    if (*len == 0u && src_eof && !*dst_shut_wr) {
        (void)op_shutdown_write(dst_fd);
        *dst_shut_wr = 1u;
    }
    return 0;
}

static int read_relay_dir(op_socket src_fd, uint8_t *buf, size_t *off, size_t *len,
                          uint8_t *src_eof, uint64_t *last_ms, uint64_t now_ms) {
    if (*len == 0u)
        *off = 0u;
    else if (*off > 0u && *off + *len == FP_WIN_PROXY_TCP_BUF) {
        memmove(buf, buf + *off, *len);
        *off = 0u;
    }
    size_t tail = *off + *len;
    if (tail >= FP_WIN_PROXY_TCP_BUF)
        return 0;
    errno = 0;
    op_ssize n = op_recv(src_fd, buf + tail, FP_WIN_PROXY_TCP_BUF - tail, 0);
    if (n > 0) {
        *len += (size_t)n;
        *last_ms = now_ms;
        return 0;
    }
    if (n == 0) {
        *src_eof = 1u;
        *last_ms = now_ms;
        return 0;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
        return 0;
    return -1;
}

static void drain_udp_tx(fp_sdwan_win_proxy *p, win_udp_flow *flows, uint64_t now_ms) {
    for (;;) {
        win_udp_tx_item item;
        int got = 0;
        AcquireSRWLockExclusive(&p->udp_tx_lock);
        if (p->udp_tx_count > 0u) {
            item = p->udp_tx[p->udp_tx_head];
            p->udp_tx[p->udp_tx_head].ext = NULL;
            p->udp_tx_head = (p->udp_tx_head + 1u) % FP_WIN_PROXY_UDP_TX_RING;
            --p->udp_tx_count;
            got = 1;
        }
        ReleaseSRWLockExclusive(&p->udp_tx_lock);
        if (!got)
            break;

        const uint8_t *payload = item.ext ? item.ext : item.data;
        win_udp_flow *slot = NULL;
        win_udp_flow *free_slot = NULL;
        win_udp_flow *oldest = &flows[0];
        for (unsigned i = 0; i < FP_WIN_PROXY_UDP_FLOWS; ++i) {
            win_udp_flow *f = &flows[i];
            if (f->used) {
                if (f->orig_src_ip == item.orig_src_ip &&
                    f->orig_src_port == item.orig_src_port &&
                    f->real_dst_ip == item.real_dst_ip &&
                    f->real_dst_port == item.real_dst_port) {
                    slot = f;
                    break;
                }
                if (f->last_active_ms < oldest->last_active_ms)
                    oldest = f;
            } else if (!free_slot) {
                free_slot = f;
            }
        }
        if (!slot) {
            if (!free_slot) {
                if (oldest->fd != OP_INVALID_SOCKET)
                    (void)op_close(oldest->fd);
                oldest->fd = OP_INVALID_SOCKET;
                oldest->used = 0;
                free_slot = oldest;
            }
            op_socket fd = op_socket_open(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if (fd != OP_INVALID_SOCKET) {
                struct sockaddr_in bind_addr = {0};
                bind_addr.sin_family = AF_INET;
                bind_addr.sin_addr.s_addr = INADDR_ANY;
                bind_addr.sin_port = 0;
                if (op_bind(fd, (const struct sockaddr *)&bind_addr,
                            (op_socklen)sizeof(bind_addr)) != 0) {
                    (void)op_close(fd);
                    fd = OP_INVALID_SOCKET;
                }
            }
            if (fd != OP_INVALID_SOCKET) {
                free_slot->used = 1u;
                free_slot->orig_src_ip = item.orig_src_ip;
                free_slot->orig_src_port = item.orig_src_port;
                free_slot->real_dst_ip = item.real_dst_ip;
                free_slot->real_dst_port = item.real_dst_port;
                free_slot->fd = fd;
                free_slot->last_active_ms = now_ms;
                slot = free_slot;
            }
        }
        if (slot && slot->fd != OP_INVALID_SOCKET) {
            struct sockaddr_in dst = {0};
            dst.sin_family = AF_INET;
            dst.sin_addr.s_addr = htonl(item.real_dst_ip);
            dst.sin_port = htons(item.real_dst_port);
            (void)op_sendto(slot->fd, payload, item.len, 0,
                            (const struct sockaddr *)&dst, (op_socklen)sizeof(dst));
            slot->last_active_ms = now_ms;
        }
        free(item.ext);
    }
}

static unsigned __stdcall proxy_net_worker(void *arg) {
    fp_sdwan_win_proxy *p = arg;
    win_tcp_relay *relays = calloc(FP_WIN_PROXY_TCP_RELAYS, sizeof(*relays));
    win_udp_flow *udps = calloc(FP_WIN_PROXY_UDP_FLOWS, sizeof(*udps));
    enum { MAX_PFDS = 2 + FP_WIN_PROXY_TCP_RELAYS * 2 + FP_WIN_PROXY_UDP_FLOWS };
    op_pollfd *pfds = calloc(MAX_PFDS, sizeof(*pfds));
    int *pfd_kind = calloc(MAX_PFDS, sizeof(*pfd_kind));
    int *pfd_idx = calloc(MAX_PFDS, sizeof(*pfd_idx));
    uint8_t *udp_rx_buf = malloc(FP_SDWAN_REASM_MAX_PAYLOAD);
    if (!relays || !udps || !pfds || !pfd_kind || !pfd_idx || !udp_rx_buf) {
        free(relays);
        free(udps);
        free(pfds);
        free(pfd_kind);
        free(pfd_idx);
        free(udp_rx_buf);
        return 0;
    }
    for (unsigned i = 0; i < FP_WIN_PROXY_TCP_RELAYS; ++i) {
        relays[i].cli_fd = OP_INVALID_SOCKET;
        relays[i].lan_fd = OP_INVALID_SOCKET;
        relays[i].nat_slot = -1;
    }
    for (unsigned i = 0; i < FP_WIN_PROXY_UDP_FLOWS; ++i)
        udps[i].fd = OP_INVALID_SOCKET;

    unsigned active_relays = 0;
    uint64_t last_reap_ms = proxy_now_ms();

    while (!InterlockedCompareExchange(&p->stopping, 0, 0)) {
        uint64_t now_ms = proxy_now_ms();
        drain_udp_tx(p, udps, now_ms);

        unsigned n = 0;
        pfds[n].fd = (SOCKET)p->wake_rx;
        pfds[n].events = POLLIN;
        pfds[n].revents = 0;
        pfd_kind[n] = 0;
        pfd_idx[n] = 0;
        ++n;

        if (p->listen_fd != OP_INVALID_SOCKET && active_relays < FP_WIN_PROXY_TCP_RELAYS) {
            pfds[n].fd = (SOCKET)p->listen_fd;
            pfds[n].events = POLLIN;
            pfds[n].revents = 0;
            pfd_kind[n] = 1;
            pfd_idx[n] = 0;
            ++n;
        }

        for (unsigned i = 0; i < FP_WIN_PROXY_TCP_RELAYS; ++i) {
            win_tcp_relay *r = &relays[i];
            if (!r->used)
                continue;
            if (r->connecting) {
                pfds[n].fd = (SOCKET)r->lan_fd;
                pfds[n].events = POLLOUT;
                pfds[n].revents = 0;
                pfd_kind[n] = 3;
                pfd_idx[n] = (int)i;
                ++n;
                continue;
            }
            short cli_ev = 0;
            if (!r->cli_eof && r->c2l_len < FP_WIN_PROXY_TCP_BUF)
                cli_ev |= POLLIN;
            if (r->l2c_len > 0u)
                cli_ev |= POLLOUT;
            if (cli_ev) {
                pfds[n].fd = (SOCKET)r->cli_fd;
                pfds[n].events = cli_ev;
                pfds[n].revents = 0;
                pfd_kind[n] = 2;
                pfd_idx[n] = (int)i;
                ++n;
            }
            short lan_ev = 0;
            if (!r->lan_eof && r->l2c_len < FP_WIN_PROXY_TCP_BUF)
                lan_ev |= POLLIN;
            if (r->c2l_len > 0u)
                lan_ev |= POLLOUT;
            if (lan_ev) {
                pfds[n].fd = (SOCKET)r->lan_fd;
                pfds[n].events = lan_ev;
                pfds[n].revents = 0;
                pfd_kind[n] = 3;
                pfd_idx[n] = (int)i;
                ++n;
            }
        }

        for (unsigned i = 0; i < FP_WIN_PROXY_UDP_FLOWS; ++i) {
            if (!udps[i].used || udps[i].fd == OP_INVALID_SOCKET)
                continue;
            pfds[n].fd = (SOCKET)udps[i].fd;
            pfds[n].events = POLLIN;
            pfds[n].revents = 0;
            pfd_kind[n] = 4;
            pfd_idx[n] = (int)i;
            ++n;
        }

        int ready = op_poll(pfds, n, 200);
        now_ms = proxy_now_ms();
        if (ready > 0) {
            for (unsigned k = 0; k < n; ++k) {
                short rev = pfds[k].revents;
                if (!rev)
                    continue;
                int kind = pfd_kind[k];
                int idx = pfd_idx[k];
                if (kind == 0) {
                    uint8_t dump[64];
                    while (op_recv(p->wake_rx, dump, sizeof(dump), 0) > 0) {
                    }
                    drain_udp_tx(p, udps, now_ms);
                } else if (kind == 1) {
                    handle_tcp_accepts(p, relays, &active_relays, now_ms);
                } else if (kind == 2 || kind == 3) {
                    win_tcp_relay *r = &relays[idx];
                    if (!r->used)
                        continue;
                    if (kind == 3 && r->connecting) {
                        int so_err = 0;
                        op_socklen slen = (op_socklen)sizeof(so_err);
                        int fail = (rev & (POLLERR | POLLHUP | POLLNVAL)) != 0;
                        if (op_getsockopt(r->lan_fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 ||
                            so_err != 0)
                            fail = 1;
                        if (fail) {
                            close_tcp_relay(p, r, 1, now_ms);
                            --active_relays;
                            continue;
                        }
                        r->connecting = 0u;
                        r->last_active_ms = now_ms;
                        int c_err = 0;
                        if (!r->cli_eof &&
                            read_relay_dir(r->cli_fd, r->c2l_buf, &r->c2l_off, &r->c2l_len,
                                           &r->cli_eof, &r->last_active_ms, now_ms))
                            c_err = 1;
                        if (!c_err && (r->c2l_len > 0u || (r->cli_eof && !r->lan_shut_wr)) &&
                            flush_relay_dir(r->lan_fd, r->c2l_buf, &r->c2l_off, &r->c2l_len,
                                            r->cli_eof, &r->lan_shut_wr, &r->last_active_ms,
                                            now_ms))
                            c_err = 1;
                        if (c_err || (r->cli_shut_wr && r->lan_shut_wr)) {
                            close_tcp_relay(p, r, c_err, now_ms);
                            --active_relays;
                        }
                        continue;
                    }
                    int err = 0;
                    if (kind == 2) {
                        if (rev & (POLLERR | POLLNVAL))
                            err = 1;
                        if (!err && (rev & (POLLIN | POLLHUP)) && !r->cli_eof) {
                            if (read_relay_dir(r->cli_fd, r->c2l_buf, &r->c2l_off, &r->c2l_len,
                                               &r->cli_eof, &r->last_active_ms, now_ms))
                                err = 1;
                        }
                        if (!err && (r->c2l_len > 0u || (r->cli_eof && !r->lan_shut_wr))) {
                            if (flush_relay_dir(r->lan_fd, r->c2l_buf, &r->c2l_off, &r->c2l_len,
                                                r->cli_eof, &r->lan_shut_wr, &r->last_active_ms,
                                                now_ms))
                                err = 1;
                        }
                        if (!err && (rev & POLLOUT) && r->l2c_len > 0u) {
                            if (flush_relay_dir(r->cli_fd, r->l2c_buf, &r->l2c_off, &r->l2c_len,
                                                r->lan_eof, &r->cli_shut_wr, &r->last_active_ms,
                                                now_ms))
                                err = 1;
                        }
                    } else {
                        if (rev & (POLLERR | POLLNVAL))
                            err = 1;
                        if (!err && (rev & (POLLIN | POLLHUP)) && !r->lan_eof) {
                            if (read_relay_dir(r->lan_fd, r->l2c_buf, &r->l2c_off, &r->l2c_len,
                                               &r->lan_eof, &r->last_active_ms, now_ms))
                                err = 1;
                        }
                        if (!err && (r->l2c_len > 0u || (r->lan_eof && !r->cli_shut_wr))) {
                            if (flush_relay_dir(r->cli_fd, r->l2c_buf, &r->l2c_off, &r->l2c_len,
                                                r->lan_eof, &r->cli_shut_wr, &r->last_active_ms,
                                                now_ms))
                                err = 1;
                        }
                        if (!err && (rev & POLLOUT) && r->c2l_len > 0u) {
                            if (flush_relay_dir(r->lan_fd, r->c2l_buf, &r->c2l_off, &r->c2l_len,
                                                r->cli_eof, &r->lan_shut_wr, &r->last_active_ms,
                                                now_ms))
                                err = 1;
                        }
                    }
                    if (err || (r->cli_shut_wr && r->lan_shut_wr)) {
                        close_tcp_relay(p, r, err, now_ms);
                        --active_relays;
                    }
                } else if (kind == 4) {
                    win_udp_flow *f = &udps[idx];
                    if (!f->used || f->fd == OP_INVALID_SOCKET)
                        continue;
                    if (rev & (POLLERR | POLLNVAL)) {
                        (void)op_close(f->fd);
                        f->fd = OP_INVALID_SOCKET;
                        f->used = 0u;
                        continue;
                    }
                    proxy_rx_batch rxb = {.p = p, .pushed = 0};
                    for (int burst = 0; burst < 16; ++burst) {
                        struct sockaddr_in from = {0};
                        op_socklen flen = (op_socklen)sizeof(from);
                        op_ssize got = op_recvfrom(f->fd, udp_rx_buf,
                                                   FP_SDWAN_REASM_MAX_PAYLOAD - 8u, 0,
                                                   (struct sockaddr *)&from, &flen);
                        if (got < 0)
                            break;
                        if (from.sin_family != AF_INET)
                            continue;
                        uint32_t from_ip = ntohl(from.sin_addr.s_addr);
                        uint16_t from_port = ntohs(from.sin_port);
                        if (from_ip != f->real_dst_ip)
                            continue;
                        f->last_active_ms = now_ms;
                        (void)fp_sdwan_compose_udp_ipv4(f->real_dst_ip, from_port,
                                                        f->orig_src_ip, f->orig_src_port,
                                                        udp_rx_buf, (size_t)got,
                                                        proxy_next_ip_id(p), FP_SDWAN_MTU,
                                                        proxy_push_rx_batched, &rxb);
                    }
                    if (rxb.pushed)
                        proxy_signal_main(p);
                }
            }
        }

        if (now_ms >= last_reap_ms + 1000ull) {
            last_reap_ms = now_ms;
            for (unsigned i = 0; i < FP_WIN_PROXY_TCP_RELAYS; ++i) {
                win_tcp_relay *r = &relays[i];
                if (!r->used)
                    continue;
                int expired = 0;
                if (r->connecting && now_ms >= r->connect_at_ms &&
                    now_ms - r->connect_at_ms >= FP_WIN_PROXY_TCP_CONN_MS)
                    expired = 1;
                else if ((r->cli_eof || r->lan_eof) && now_ms >= r->last_active_ms &&
                         now_ms - r->last_active_ms >= FP_WIN_PROXY_TCP_HALF_MS)
                    expired = 1;
                else if (now_ms >= r->last_active_ms &&
                         now_ms - r->last_active_ms >= FP_WIN_PROXY_TCP_IDLE_MS)
                    expired = 1;
                if (expired) {
                    close_tcp_relay(p, r, r->connecting, now_ms);
                    --active_relays;
                }
            }
            for (unsigned i = 0; i < FP_WIN_PROXY_UDP_FLOWS; ++i) {
                win_udp_flow *f = &udps[i];
                if (!f->used)
                    continue;
                uint64_t ttl = f->real_dst_port == 53u ? FP_WIN_PROXY_UDP_DNS_MS
                                                       : FP_WIN_PROXY_UDP_IDLE_MS;
                if (now_ms >= f->last_active_ms && now_ms - f->last_active_ms >= ttl) {
                    if (f->fd != OP_INVALID_SOCKET)
                        (void)op_close(f->fd);
                    f->fd = OP_INVALID_SOCKET;
                    f->used = 0u;
                }
            }
            AcquireSRWLockExclusive(&p->tcp_lock);
            fp_sdwan_tcp_nat_reap(&p->tcp_nat, now_ms);
            ReleaseSRWLockExclusive(&p->tcp_lock);
        }
    }

    uint64_t end_ms = proxy_now_ms();
    for (unsigned i = 0; i < FP_WIN_PROXY_TCP_RELAYS; ++i)
        close_tcp_relay(p, &relays[i], 0, end_ms);
    for (unsigned i = 0; i < FP_WIN_PROXY_UDP_FLOWS; ++i) {
        if (udps[i].used && udps[i].fd != OP_INVALID_SOCKET)
            (void)op_close(udps[i].fd);
    }
    free(relays);
    free(udps);
    free(pfds);
    free(pfd_kind);
    free(pfd_idx);
    free(udp_rx_buf);
    return 0;
}

static void finish_icmp_slot(fp_sdwan_win_proxy *p, win_icmp_slot *s) {
    DWORD n = IcmpParseReplies(s->reply_buf, (DWORD)sizeof(s->reply_buf));
    if (n > 0u) {
        const ICMP_ECHO_REPLY *rep = (const ICMP_ECHO_REPLY *)s->reply_buf;
        if (rep->Status == IP_SUCCESS && rep->DataSize <= FP_SDWAN_MTU - 28u) {
            uint8_t pkt[FP_SDWAN_MTU];
            size_t pkt_len = 0;
            uint8_t ttl = rep->Options.Ttl ? rep->Options.Ttl : 64u;
            if (fp_sdwan_compose_icmp_echo_reply(s->real_dst_ip, s->orig_src_ip, ttl,
                                                 s->echo_id, s->echo_seq,
                                                 (const uint8_t *)rep->Data,
                                                 (size_t)rep->DataSize,
                                                 proxy_next_ip_id(p), pkt, sizeof(pkt),
                                                 &pkt_len) == 0)
                proxy_push_rx(p, pkt, pkt_len);
        }
    }
}

static unsigned __stdcall proxy_icmp_worker(void *arg) {
    fp_sdwan_win_proxy *p = arg;
    HANDLE icmp = IcmpCreateFile();
    if (icmp == INVALID_HANDLE_VALUE)
        return 0;
    win_icmp_slot *slots = calloc(FP_WIN_PROXY_ICMP_SLOTS, sizeof(*slots));
    if (!slots) {
        IcmpCloseHandle(icmp);
        return 0;
    }
    for (unsigned i = 0; i < FP_WIN_PROXY_ICMP_SLOTS; ++i)
        slots[i].event = CreateEventW(NULL, TRUE, FALSE, NULL);

    HANDLE wait_handles[2 + FP_WIN_PROXY_ICMP_SLOTS];
    int wait_slot_idx[2 + FP_WIN_PROXY_ICMP_SLOTS];

    for (;;) {
        DWORD nh = 0;
        wait_handles[nh] = p->icmp_stop_event;
        wait_slot_idx[nh] = -1;
        ++nh;
        wait_handles[nh] = p->icmp_wake_event;
        wait_slot_idx[nh] = -2;
        ++nh;
        for (unsigned i = 0; i < FP_WIN_PROXY_ICMP_SLOTS; ++i) {
            if (slots[i].in_flight && slots[i].event) {
                wait_handles[nh] = slots[i].event;
                wait_slot_idx[nh] = (int)i;
                ++nh;
            }
        }
        DWORD w = WaitForMultipleObjects(nh, wait_handles, FALSE, INFINITE);
        if (w == WAIT_OBJECT_0 || w == WAIT_FAILED)
            break;
        if (w > WAIT_OBJECT_0 && w < WAIT_OBJECT_0 + nh) {
            int tag = wait_slot_idx[w - WAIT_OBJECT_0];
            if (tag >= 0) {
                win_icmp_slot *s = &slots[tag];
                ResetEvent(s->event);
                s->in_flight = 0;
                finish_icmp_slot(p, s);
            }
        }
        for (unsigned i = 0; i < FP_WIN_PROXY_ICMP_SLOTS; ++i) {
            if (slots[i].in_flight && slots[i].event &&
                WaitForSingleObject(slots[i].event, 0) == WAIT_OBJECT_0) {
                ResetEvent(slots[i].event);
                slots[i].in_flight = 0;
                finish_icmp_slot(p, &slots[i]);
            }
        }
        for (;;) {
            int free_idx = -1;
            for (unsigned i = 0; i < FP_WIN_PROXY_ICMP_SLOTS; ++i) {
                if (!slots[i].in_flight && slots[i].event) {
                    free_idx = (int)i;
                    break;
                }
            }
            if (free_idx < 0)
                break;
            win_icmp_tx_item item;
            int got = 0;
            AcquireSRWLockExclusive(&p->icmp_tx_lock);
            if (p->icmp_tx_count > 0u) {
                item = p->icmp_tx[p->icmp_tx_head];
                p->icmp_tx_head = (p->icmp_tx_head + 1u) % FP_WIN_PROXY_ICMP_TX_RING;
                --p->icmp_tx_count;
                got = 1;
            }
            ReleaseSRWLockExclusive(&p->icmp_tx_lock);
            if (!got)
                break;

            win_icmp_slot *s = &slots[free_idx];
            s->orig_src_ip = item.orig_src_ip;
            s->real_dst_ip = item.real_dst_ip;
            s->echo_id = item.echo_id;
            s->echo_seq = item.echo_seq;
            s->req_len = item.len;
            if (item.len)
                memcpy(s->req_buf, item.data, item.len);
            memset(s->reply_buf, 0, sizeof(s->reply_buf));
            ResetEvent(s->event);
            IP_OPTION_INFORMATION opts = {0};
            opts.Ttl = item.ttl > 1u ? (UCHAR)(item.ttl - 1u) : 64u;
            DWORD rc = IcmpSendEcho2(icmp, s->event, NULL, NULL,
                                     (IPAddr)htonl(s->real_dst_ip),
                                     s->req_buf, (WORD)s->req_len, &opts,
                                     s->reply_buf, (DWORD)sizeof(s->reply_buf),
                                     FP_WIN_PROXY_ICMP_TIMEOUT_MS);
            if (rc == 0u && GetLastError() == ERROR_IO_PENDING) {
                s->in_flight = 1;
            } else if (rc > 0u) {
                finish_icmp_slot(p, s);
            }
        }
    }

    (void)CancelIoEx(icmp, NULL);
    HANDLE inflight[FP_WIN_PROXY_ICMP_SLOTS];
    DWORD ni = 0;
    for (unsigned i = 0; i < FP_WIN_PROXY_ICMP_SLOTS; ++i) {
        if (slots[i].in_flight && slots[i].event)
            inflight[ni++] = slots[i].event;
    }
    if (ni > 0u)
        (void)WaitForMultipleObjects(ni, inflight, TRUE, 5000);
    IcmpCloseHandle(icmp);
    for (unsigned i = 0; i < FP_WIN_PROXY_ICMP_SLOTS; ++i) {
        if (slots[i].event)
            CloseHandle(slots[i].event);
    }
    free(slots);
    return 0;
}

static int bind_tcp_listener(uint32_t local_ip, op_socket *fd_out, uint16_t *port_out,
                             int *bound_any_out) {
    op_socket fd = op_socket_open(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd == OP_INVALID_SOCKET)
        return -1;
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(local_ip);
    addr.sin_port = 0;
    int bound = 0;
    int bound_any = 0;
    for (int attempt = 0; attempt < 20; ++attempt) {
        if (op_bind(fd, (const struct sockaddr *)&addr, (op_socklen)sizeof(addr)) == 0) {
            bound = 1;
            break;
        }
        Sleep(25);
    }
    if (!bound) {
        addr.sin_addr.s_addr = INADDR_ANY;
        if (op_bind(fd, (const struct sockaddr *)&addr, (op_socklen)sizeof(addr)) != 0) {
            (void)op_close(fd);
            return -1;
        }
        bound_any = 1;
    }
    if (op_listen(fd, 128) != 0) {
        (void)op_close(fd);
        return -1;
    }
    struct sockaddr_in bound_addr = {0};
    op_socklen blen = (op_socklen)sizeof(bound_addr);
    if (op_getsockname(fd, (struct sockaddr *)&bound_addr, &blen) != 0 ||
        bound_addr.sin_port == 0) {
        (void)op_close(fd);
        return -1;
    }
    *fd_out = fd;
    *port_out = ntohs(bound_addr.sin_port);
    if (bound_any_out)
        *bound_any_out = bound_any;
    return 0;
}

static int create_wake_pair(op_socket *rx_out, op_socket *tx_out, uint16_t *port_out) {
    op_socket rx = op_socket_open(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    op_socket tx = op_socket_open(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (rx == OP_INVALID_SOCKET || tx == OP_INVALID_SOCKET) {
        if (rx != OP_INVALID_SOCKET)
            (void)op_close(rx);
        if (tx != OP_INVALID_SOCKET)
            (void)op_close(tx);
        return -1;
    }
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(0x7f000001u);
    addr.sin_port = 0;
    if (op_bind(rx, (const struct sockaddr *)&addr, (op_socklen)sizeof(addr)) != 0) {
        (void)op_close(rx);
        (void)op_close(tx);
        return -1;
    }
    op_socklen alen = (op_socklen)sizeof(addr);
    if (op_getsockname(rx, (struct sockaddr *)&addr, &alen) != 0 || addr.sin_port == 0) {
        (void)op_close(rx);
        (void)op_close(tx);
        return -1;
    }
    *rx_out = rx;
    *tx_out = tx;
    *port_out = ntohs(addr.sin_port);
    return 0;
}

fp_sdwan_win_proxy *fp_sdwan_win_proxy_start(uint32_t local_ip, uint32_t subnet,
                                             unsigned subnet_bits,
                                             void (*wakeup)(void *user), void *wakeup_user,
                                             char *err, size_t err_cap) {
    if (err && err_cap)
        err[0] = '\0';
    fp_sdwan_win_proxy *p = calloc(1, sizeof(*p));
    if (!p) {
        if (err && err_cap)
            snprintf(err, err_cap, "out of memory starting Windows subnet proxy");
        return NULL;
    }
    p->local_ip = local_ip;
    p->subnet = subnet;
    p->subnet_bits = subnet_bits;
    p->listen_fd = OP_INVALID_SOCKET;
    p->wake_rx = OP_INVALID_SOCKET;
    p->wake_tx = OP_INVALID_SOCKET;
    p->wakeup = wakeup;
    p->wakeup_user = wakeup_user;
    InitializeSRWLock(&p->wakeup_lock);
    InitializeSRWLock(&p->tcp_lock);
    InitializeSRWLock(&p->udp_tx_lock);
    InitializeSRWLock(&p->icmp_tx_lock);
    InitializeSRWLock(&p->rx_lock);
    fp_sdwan_tcp_nat_init(&p->tcp_nat);
    fp_sdwan_ip_reasm_init(&p->ip_reasm);

    if (bind_tcp_listener(local_ip, &p->listen_fd, &p->proxy_tcp_port, &p->bound_any) != 0) {
        if (err && err_cap)
            snprintf(err, err_cap, "cannot bind Windows subnet proxy TCP listener");
        fp_sdwan_win_proxy_stop(p);
        return NULL;
    }
    if (create_wake_pair(&p->wake_rx, &p->wake_tx, &p->wake_port) != 0) {
        if (err && err_cap)
            snprintf(err, err_cap, "cannot create Windows subnet proxy wakeup socket");
        fp_sdwan_win_proxy_stop(p);
        return NULL;
    }
    p->icmp_wake_event = CreateEventW(NULL, FALSE, FALSE, NULL);
    p->icmp_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!p->icmp_wake_event || !p->icmp_stop_event) {
        if (err && err_cap)
            snprintf(err, err_cap, "cannot create Windows subnet proxy events");
        fp_sdwan_win_proxy_stop(p);
        return NULL;
    }
    p->net_thread = (HANDLE)_beginthreadex(NULL, 0, proxy_net_worker, p, 0, NULL);
    if (!p->net_thread) {
        if (err && err_cap)
            snprintf(err, err_cap, "cannot start Windows subnet proxy thread");
        fp_sdwan_win_proxy_stop(p);
        return NULL;
    }
    p->icmp_thread = (HANDLE)_beginthreadex(NULL, 0, proxy_icmp_worker, p, 0, NULL);
    return p;
}

void fp_sdwan_win_proxy_set_wakeup(fp_sdwan_win_proxy *proxy,
                                   void (*wakeup)(void *user), void *wakeup_user) {
    if (!proxy)
        return;
    AcquireSRWLockExclusive(&proxy->wakeup_lock);
    proxy->wakeup = wakeup;
    proxy->wakeup_user = wakeup_user;
    ReleaseSRWLockExclusive(&proxy->wakeup_lock);
}

void fp_sdwan_win_proxy_stop(fp_sdwan_win_proxy *p) {
    if (!p)
        return;
    InterlockedExchange(&p->stopping, 1);
    proxy_wake_net(p);
    if (p->icmp_stop_event)
        SetEvent(p->icmp_stop_event);
    if (p->net_thread) {
        WaitForSingleObject(p->net_thread, INFINITE);
        CloseHandle(p->net_thread);
        p->net_thread = NULL;
    }
    if (p->icmp_thread) {
        WaitForSingleObject(p->icmp_thread, INFINITE);
        CloseHandle(p->icmp_thread);
        p->icmp_thread = NULL;
    }
    if (p->listen_fd != OP_INVALID_SOCKET)
        (void)op_close(p->listen_fd);
    if (p->wake_rx != OP_INVALID_SOCKET)
        (void)op_close(p->wake_rx);
    if (p->wake_tx != OP_INVALID_SOCKET)
        (void)op_close(p->wake_tx);
    if (p->icmp_wake_event)
        CloseHandle(p->icmp_wake_event);
    if (p->icmp_stop_event)
        CloseHandle(p->icmp_stop_event);
    for (unsigned i = 0; i < FP_WIN_PROXY_UDP_TX_RING; ++i)
        free(p->udp_tx[i].ext);
    free(p);
}

uint16_t fp_sdwan_win_proxy_tcp_port(const fp_sdwan_win_proxy *proxy) {
    return proxy ? proxy->proxy_tcp_port : 0u;
}

int fp_sdwan_win_proxy_inbound(fp_sdwan_win_proxy *p, uint8_t *packet, size_t length) {
    if (!p || !packet || length < 20u || (packet[0] >> 4) != 4u)
        return 0;
    size_t ihl = (size_t)(packet[0] & 0x0fu) * 4u;
    if (ihl < 20u || ihl > length)
        return 0;
    uint32_t src_ip = rd32_be(packet + 12);
    uint32_t dst_ip = rd32_be(packet + 16);
    if (!fp_sdwan_proxy_target_allowed(dst_ip, p->subnet, p->subnet_bits, p->local_ip))
        return 0;

    uint8_t proto = packet[9];
    uint64_t now_ms = proxy_now_ms();
    if (proto == 6u) {
        if (p->bound_any && length >= ihl + 4u && rd16_be(packet + ihl + 2u) == p->proxy_tcp_port)
            return 0;
        AcquireSRWLockExclusive(&p->tcp_lock);
        int fwd = fp_sdwan_tcp_nat_inbound(&p->tcp_nat, packet, length, p->local_ip,
                                           p->proxy_tcp_port, now_ms);
        ReleaseSRWLockExclusive(&p->tcp_lock);
        return fwd;
    }
    if (proto == 17u) {
        uint8_t reasm_buf[FP_SDWAN_REASM_MAX_PAYLOAD];
        size_t udp_len = 0;
        int rc = fp_sdwan_ip_reasm_feed(&p->ip_reasm, packet, length, now_ms,
                                        reasm_buf, sizeof(reasm_buf), &udp_len);
        if (rc != 1 || udp_len < 8u)
            return 0;
        uint16_t sport = rd16_be(reasm_buf);
        uint16_t dport = rd16_be(reasm_buf + 2);
        uint16_t ulen = rd16_be(reasm_buf + 4);
        if (!sport || !dport || ulen < 8u || ulen > udp_len)
            return 0;
        size_t pay_len = (size_t)ulen - 8u;
        uint8_t *ext = NULL;
        if (pay_len > FP_WIN_PROXY_UDP_INLINE) {
            ext = malloc(pay_len);
            if (!ext)
                return 0;
            memcpy(ext, reasm_buf + 8, pay_len);
        }
        int enqueued = 0;
        AcquireSRWLockExclusive(&p->udp_tx_lock);
        if (p->udp_tx_count < FP_WIN_PROXY_UDP_TX_RING) {
            win_udp_tx_item *it = &p->udp_tx[p->udp_tx_tail];
            it->orig_src_ip = src_ip;
            it->real_dst_ip = dst_ip;
            it->orig_src_port = sport;
            it->real_dst_port = dport;
            it->len = (uint16_t)pay_len;
            it->ext = ext;
            if (!ext && pay_len)
                memcpy(it->data, reasm_buf + 8, pay_len);
            p->udp_tx_tail = (p->udp_tx_tail + 1u) % FP_WIN_PROXY_UDP_TX_RING;
            ++p->udp_tx_count;
            enqueued = 1;
        }
        ReleaseSRWLockExclusive(&p->udp_tx_lock);
        if (enqueued)
            proxy_wake_net(p);
        else
            free(ext);
        return 0;
    }
    if (proto == 1u) {
        uint16_t frag = rd16_be(packet + 6);
        if ((frag & 0x3fffu) != 0u || length < ihl + 8u)
            return 0;
        const uint8_t *icmp = packet + ihl;
        size_t icmp_len = length - ihl;
        if (icmp[0] != 8u || icmp[1] != 0u || icmp_len - 8u > FP_SDWAN_MTU - 28u)
            return 0;
        uint16_t echo_id = rd16_be(icmp + 4);
        uint16_t echo_seq = rd16_be(icmp + 6);
        size_t pay_len = icmp_len - 8u;
        int enqueued = 0;
        AcquireSRWLockExclusive(&p->icmp_tx_lock);
        if (p->icmp_tx_count < FP_WIN_PROXY_ICMP_TX_RING) {
            win_icmp_tx_item *it = &p->icmp_tx[p->icmp_tx_tail];
            it->orig_src_ip = src_ip;
            it->real_dst_ip = dst_ip;
            it->echo_id = echo_id;
            it->echo_seq = echo_seq;
            it->len = (uint16_t)pay_len;
            it->ttl = packet[8];
            if (pay_len)
                memcpy(it->data, icmp + 8, pay_len);
            p->icmp_tx_tail = (p->icmp_tx_tail + 1u) % FP_WIN_PROXY_ICMP_TX_RING;
            ++p->icmp_tx_count;
            enqueued = 1;
        }
        ReleaseSRWLockExclusive(&p->icmp_tx_lock);
        if (enqueued && p->icmp_wake_event)
            SetEvent(p->icmp_wake_event);
        return 0;
    }
    return 0;
}

int fp_sdwan_win_proxy_outbound_tcp(fp_sdwan_win_proxy *p, uint8_t *packet, size_t length) {
    if (!p || !packet || length < 40u || (packet[0] >> 4) != 4u || packet[9] != 6u)
        return -1;
    uint32_t src_ip = rd32_be(packet + 12);
    if (src_ip != p->local_ip)
        return -1;
    size_t ihl = (size_t)(packet[0] & 0x0fu) * 4u;
    if (ihl < 20u || length < ihl + 20u)
        return -1;
    uint16_t sport = rd16_be(packet + ihl);
    if (sport != p->proxy_tcp_port)
        return -1;
    uint64_t now_ms = proxy_now_ms();
    AcquireSRWLockExclusive(&p->tcp_lock);
    int rc = fp_sdwan_tcp_nat_outbound(&p->tcp_nat, packet, length, p->local_ip,
                                       p->proxy_tcp_port, now_ms);
    ReleaseSRWLockExclusive(&p->tcp_lock);
    return rc;
}

int fp_sdwan_win_proxy_pop_rx(fp_sdwan_win_proxy *p, uint8_t out[FP_SDWAN_MTU]) {
    if (!p || InterlockedCompareExchange(&p->rx_pending, 0, 0) == 0)
        return 0;
    int len = 0;
    AcquireSRWLockExclusive(&p->rx_lock);
    if (p->rx_count > 0u) {
        const win_rx_item *it = &p->rx[p->rx_head];
        len = (int)it->len;
        memcpy(out, it->data, it->len);
        p->rx_head = (p->rx_head + 1u) % FP_WIN_PROXY_RX_RING;
        --p->rx_count;
        InterlockedExchange(&p->rx_pending, (LONG)p->rx_count);
    }
    ReleaseSRWLockExclusive(&p->rx_lock);
    return len;
}

#endif
