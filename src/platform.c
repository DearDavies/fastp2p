#include "platform.h"
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <mstcpip.h>
#include <mswsock.h>
#endif
#ifndef _WIN32
#include <fcntl.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <unistd.h>
#if !defined(__ANDROID__) || __ANDROID_API__ >= 24
#include <ifaddrs.h>
#endif
#endif
#ifdef _WIN32
static int socket_error(void) {
    switch (WSAGetLastError()) {
    case WSAEWOULDBLOCK:
        errno = EAGAIN;
        break;
    case WSAEINPROGRESS:
    case WSAEALREADY:
        errno = EINPROGRESS;
        break;
    case WSAEINTR:
        errno = EINTR;
        break;
    case WSAENETUNREACH:
    case WSAENETDOWN:
    case ERROR_NETWORK_UNREACHABLE:
        errno = ENETUNREACH;
        break;
    case WSAEHOSTUNREACH:
    case WSAEHOSTDOWN:
    case ERROR_HOST_UNREACHABLE:
        errno = EHOSTUNREACH;
        break;
    case WSAECONNREFUSED:
    case ERROR_PORT_UNREACHABLE:
    case ERROR_CONNECTION_REFUSED:
        errno = ECONNREFUSED;
        break;
    case WSAECONNRESET:
    case ERROR_NETNAME_DELETED:
        errno = ECONNRESET;
        break;
    case WSAECONNABORTED:
        errno = ECONNABORTED;
        break;
    case WSAETIMEDOUT:
    case ERROR_SEM_TIMEOUT:
        errno = ETIMEDOUT;
        break;
    case WSAEADDRINUSE:
        errno = EADDRINUSE;
        break;
    case WSAEADDRNOTAVAIL:
        errno = EADDRNOTAVAIL;
        break;
    case WSAEACCES:
        errno = EACCES;
        break;
    case WSAENOBUFS:
        errno = ENOBUFS;
        break;
    case WSAEMFILE:
        errno = EMFILE;
        break;
    case WSAENOTCONN:
        errno = ENOTCONN;
        break;
    case WSAEDESTADDRREQ:
        errno = EDESTADDRREQ;
        break;
    case WSAEMSGSIZE:
        errno = EMSGSIZE;
        break;
    case WSAEISCONN:
        errno = EISCONN;
        break;
    case WSAEINVAL:
        errno = EINVAL;
        break;
    default:
        errno = EIO;
        break;
    }
    return -1;
}
struct once_call {
    void (*function)(void);
};
static BOOL CALLBACK once_callback(PINIT_ONCE once, PVOID value, PVOID *context) {
    (void)once;
    (void)context;
    ((struct once_call *)value)->function();
    return TRUE;
}
void op_once_run(op_once *once, void (*function)(void)) {
    struct once_call call = {function};
    InitOnceExecuteOnce(once, once_callback, &call, NULL);
}
static op_once startup_once = OP_ONCE_INIT;
static int startup_error;
static void startup(void) {
    WSADATA data;
    startup_error = WSAStartup(MAKEWORD(2, 2), &data);
}
int op_platform_init(void) {
    op_once_run(&startup_once, startup);
    return startup_error ? -1 : 0;
}
static int nonblocking(op_socket fd) {
    u_long enabled = 1;
    return ioctlsocket((SOCKET)fd, FIONBIO, &enabled) ? socket_error() : 0;
}
#else
void op_once_run(op_once *once, void (*function)(void)) {
    pthread_once(once, function);
}
int op_platform_init(void) {
    return 0;
}
static int nonblocking(op_socket fd) {
    int flags = fcntl((int)fd, F_GETFL, 0);
    if (flags < 0 || fcntl((int)fd, F_SETFL, flags | O_NONBLOCK) < 0 ||
        fcntl((int)fd, F_SETFD, FD_CLOEXEC) < 0)
        return -1;
#ifdef SO_NOSIGPIPE
    int one = 1;
    if (setsockopt((int)fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)))
        return -1;
#endif
    return 0;
}
#endif
int op_hostname(char *out, size_t capacity) {
    if (!out || capacity < 2 || capacity > INT_MAX)
        return -1;
#ifdef _WIN32
    WCHAR name[256];
    DWORD size = sizeof(name) / sizeof(name[0]);
    if (!GetComputerNameExW(ComputerNameDnsHostname, name, &size) ||
        !WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, name, -1, out, (int)capacity,
                             NULL, NULL))
        return -1;
#else
    if (gethostname(out, capacity - 1))
        return -1;
    out[capacity - 1] = 0;
#endif
    return *out ? 0 : -1;
}
uint64_t op_monotonic_ns(void) {
#ifdef _WIN32
    LARGE_INTEGER counter, frequency;
    QueryPerformanceCounter(&counter);
    QueryPerformanceFrequency(&frequency);
    return (uint64_t)(counter.QuadPart / frequency.QuadPart) * UINT64_C(1000000000) +
           (uint64_t)((counter.QuadPart % frequency.QuadPart) * UINT64_C(1000000000) /
                      (uint64_t)frequency.QuadPart);
#else
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
#endif
}
uint64_t op_wall_ns(void) {
#ifdef _WIN32
    FILETIME ft;
    ULARGE_INTEGER value;
    GetSystemTimePreciseAsFileTime(&ft);
    value.LowPart = ft.dwLowDateTime;
    value.HighPart = ft.dwHighDateTime;
    return (value.QuadPart - UINT64_C(116444736000000000)) * 100;
#else
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
#endif
}
op_socket op_socket_open(int family, int type, int protocol) {
#ifdef _WIN32
    SOCKET native = WSASocketW(family, type, protocol, NULL, 0,
                               WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    if (native == INVALID_SOCKET) {
        socket_error();
        return OP_INVALID_SOCKET;
    }
    op_socket fd = (op_socket)native;
    if (type == SOCK_DGRAM) {
        BOOL disabled = FALSE;
        DWORD returned = 0;
        WSAIoctl(native, SIO_UDP_CONNRESET, &disabled, sizeof(disabled), NULL, 0, &returned, NULL,
                 NULL);
    }
#else
    op_socket fd = socket(family, type, protocol);
    if (fd < 0)
        return OP_INVALID_SOCKET;
#endif
    if (nonblocking(fd)) {
        op_close(fd);
        return OP_INVALID_SOCKET;
    }
    return fd;
}
op_socket op_accept(op_socket fd, struct sockaddr *address, op_socklen *length) {
#ifdef _WIN32
    SOCKET native = accept((SOCKET)fd, address, length);
    if (native == INVALID_SOCKET) {
        socket_error();
        return OP_INVALID_SOCKET;
    }
    op_socket child = (op_socket)native;
    SetHandleInformation((HANDLE)native, HANDLE_FLAG_INHERIT, 0);
#else
    op_socket child = accept((int)fd, address, length);
    if (child < 0)
        return OP_INVALID_SOCKET;
#endif
    if (nonblocking(child)) {
        op_close(child);
        return OP_INVALID_SOCKET;
    }
    {
        int one = 1;
        (void)op_setsockopt(child, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        (void)op_setsockopt(child, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
    }
    return child;
}
int op_close(op_socket fd) {
#ifdef _WIN32
    return closesocket((SOCKET)fd) ? socket_error() : 0;
#else
    return close((int)fd);
#endif
}

int op_close_reset(op_socket fd) {
    if (fd < 0)
        return -1;
#if defined(_WIN32)
    struct linger option = {1, 0};
    (void)setsockopt(fd, SOL_SOCKET, SO_LINGER, (const char *)&option, sizeof(option));
    return op_close(fd);
#else
    struct linger option = {1, 0};
    (void)setsockopt(fd, SOL_SOCKET, SO_LINGER, &option, sizeof(option));
    return op_close(fd);
#endif
}
int op_bind(op_socket fd, const struct sockaddr *address, op_socklen length) {
#ifdef _WIN32
    return bind((SOCKET)fd, address, length) ? socket_error() : 0;
#else
    return bind((int)fd, address, length);
#endif
}
int op_connect(op_socket fd, const struct sockaddr *address, op_socklen length) {
#ifdef _WIN32
    if (!connect((SOCKET)fd, address, length))
        return 0;
    int rv = socket_error();
    if (errno == EAGAIN)
        errno = EINPROGRESS;
    return rv;
#else
    return connect((int)fd, address, length);
#endif
}
int op_listen(op_socket fd, int backlog) {
#ifdef _WIN32
    return listen((SOCKET)fd, backlog) ? socket_error() : 0;
#else
    return listen((int)fd, backlog);
#endif
}
int op_getsockname(op_socket fd, struct sockaddr *address, op_socklen *length) {
#ifdef _WIN32
    return getsockname((SOCKET)fd, address, length) ? socket_error() : 0;
#else
    return getsockname((int)fd, address, length);
#endif
}
int op_getpeername(op_socket fd, struct sockaddr *address, op_socklen *length) {
#ifdef _WIN32
    return getpeername((SOCKET)fd, address, length) ? socket_error() : 0;
#else
    return getpeername((int)fd, address, length);
#endif
}
int op_setsockopt(op_socket fd, int level, int option, const void *value, op_socklen length) {
#ifdef _WIN32
    return setsockopt((SOCKET)fd, level, option, (const char *)value, length) ? socket_error() : 0;
#else
    return setsockopt((int)fd, level, option, value, length);
#endif
}
int op_getsockopt(op_socket fd, int level, int option, void *value, op_socklen *length) {
#ifdef _WIN32
    if (getsockopt((SOCKET)fd, level, option, (char *)value, length))
        return socket_error();
    if (level == SOL_SOCKET && option == SO_ERROR && *(int *)value) {
        WSASetLastError(*(int *)value);
        socket_error();
        *(int *)value = errno;
    }
    return 0;
#else
    return getsockopt((int)fd, level, option, value, length);
#endif
}
int op_shutdown_write(op_socket fd) {
#ifdef _WIN32
    return shutdown((SOCKET)fd, SD_SEND) ? socket_error() : 0;
#else
    return shutdown((int)fd, SHUT_WR);
#endif
}
int op_reuse_socket(op_socket fd) {
    int one = 1;
    if (op_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)))
        return -1;
#if defined(SO_REUSEPORT) && !defined(_WIN32)
    if (op_setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)))
        return -1;
#endif
    return 0;
}
int op_set_ip_ttl(op_socket fd, int ttl) {
    if (fd < 0 || ttl <= 0 || ttl > 255)
        return -1;
#ifdef _WIN32
    DWORD value = (DWORD)ttl;
#else
    int value = ttl;
#endif
#ifdef IPV6_UNICAST_HOPS
    op_addr local;
    if (!op_addr_socketname(fd, &local)) {
        if (op_addr_family(&local) == AF_INET)
            return op_setsockopt(fd, IPPROTO_IP, IP_TTL, &value, (op_socklen)sizeof(value));
        if (op_addr_family(&local) == AF_INET6) {
            int rv = op_setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &value, (op_socklen)sizeof(value));
            (void)op_setsockopt(fd, IPPROTO_IP, IP_TTL, &value, (op_socklen)sizeof(value));
            return rv;
        }
    }
    int r6 = op_setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &value, (op_socklen)sizeof(value));
    int r4 = op_setsockopt(fd, IPPROTO_IP, IP_TTL, &value, (op_socklen)sizeof(value));
    return (!r6 || !r4) ? 0 : -1;
#else
    return op_setsockopt(fd, IPPROTO_IP, IP_TTL, &value, (op_socklen)sizeof(value));
#endif
}
void op_tcp_set_quickack(op_socket fd) {
    if (fd < 0)
        return;
#if defined(__linux__) && defined(TCP_QUICKACK)
    int one = 1;
    (void)op_setsockopt(fd, IPPROTO_TCP, TCP_QUICKACK, &one, (op_socklen)sizeof(one));
#endif
}
void op_tcp_set_notsent_lowat(op_socket fd, unsigned bytes) {
    if (fd < 0 || !bytes)
        return;
#if defined(TCP_NOTSENT_LOWAT)
    unsigned value = bytes;
    (void)op_setsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &value, (op_socklen)sizeof(value));
#endif
}
int op_tcp_tx_metrics(op_socket fd, size_t *out_unsent, size_t *out_cwnd,
                      uint64_t *out_pacing_bps, uint32_t *out_rtt_us) {
    if (out_unsent)
        *out_unsent = 0;
    if (out_cwnd)
        *out_cwnd = 0;
    if (out_pacing_bps)
        *out_pacing_bps = 0;
    if (out_rtt_us)
        *out_rtt_us = 0;
    if (fd < 0 || !out_unsent)
        return -1;
#if defined(__linux__) && defined(TCP_INFO)
    struct op_linux_tcp_info {
        uint8_t tcpi_state;
        uint8_t tcpi_ca_state;
        uint8_t tcpi_retransmits;
        uint8_t tcpi_probes;
        uint8_t tcpi_backoff;
        uint8_t tcpi_options;
        uint8_t tcpi_wscale;
        uint8_t tcpi_flags;
        uint32_t tcpi_rto;
        uint32_t tcpi_ato;
        uint32_t tcpi_snd_mss;
        uint32_t tcpi_rcv_mss;
        uint32_t tcpi_unacked;
        uint32_t tcpi_sacked;
        uint32_t tcpi_lost;
        uint32_t tcpi_retrans;
        uint32_t tcpi_fackets;
        uint32_t tcpi_last_data_sent;
        uint32_t tcpi_last_ack_sent;
        uint32_t tcpi_last_data_recv;
        uint32_t tcpi_last_ack_recv;
        uint32_t tcpi_pmtu;
        uint32_t tcpi_rcv_ssthresh;
        uint32_t tcpi_rtt;
        uint32_t tcpi_rttvar;
        uint32_t tcpi_snd_ssthresh;
        uint32_t tcpi_snd_cwnd;
        uint32_t tcpi_advmss;
        uint32_t tcpi_reordering;
        uint32_t tcpi_rcv_rtt;
        uint32_t tcpi_rcv_space;
        uint32_t tcpi_total_retrans;
        uint64_t tcpi_pacing_rate;
        uint64_t tcpi_max_pacing_rate;
        uint64_t tcpi_bytes_acked;
        uint64_t tcpi_bytes_received;
        uint32_t tcpi_segs_out;
        uint32_t tcpi_segs_in;
        uint32_t tcpi_notsent_bytes;
    } info;
    memset(&info, 0, sizeof(info));
    op_socklen len = (op_socklen)sizeof(info);
    if (op_getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len))
        return -1;
    size_t mss = info.tcpi_snd_mss ? (size_t)info.tcpi_snd_mss : 1448u;
    if (out_cwnd && (size_t)len >= offsetof(struct op_linux_tcp_info, tcpi_snd_cwnd) + sizeof(uint32_t))
        *out_cwnd = (size_t)info.tcpi_snd_cwnd * mss;
    if (out_rtt_us && (size_t)len >= offsetof(struct op_linux_tcp_info, tcpi_rtt) + sizeof(uint32_t))
        *out_rtt_us = info.tcpi_rtt;
    if (out_pacing_bps &&
        (size_t)len >= offsetof(struct op_linux_tcp_info, tcpi_pacing_rate) + sizeof(uint64_t)) {
        uint64_t rate = info.tcpi_pacing_rate;
        if (rate > 0u && rate != UINT64_MAX && rate != UINT64_C(0xffffffff) &&
            rate <= UINT64_C(12500000000))
            *out_pacing_bps = rate;
    }
    if ((size_t)len >= offsetof(struct op_linux_tcp_info, tcpi_notsent_bytes) + sizeof(uint32_t)) {
        *out_unsent = (size_t)info.tcpi_notsent_bytes;
        return 0;
    }
#ifdef TIOCOUTQ
    if ((size_t)len >= offsetof(struct op_linux_tcp_info, tcpi_unacked) + sizeof(uint32_t)) {
        int outq = 0;
        if (!ioctl((int)fd, TIOCOUTQ, &outq) && outq >= 0) {
            size_t inflight = (size_t)info.tcpi_unacked * mss;
            *out_unsent = (size_t)outq > inflight ? (size_t)outq - inflight : 0u;
            return 0;
        }
    }
#endif
    return -1;
#elif defined(__APPLE__) && defined(TCP_NOTSENT_LOWAT)
    struct pollfd pfd;
    pfd.fd = (int)fd;
    pfd.events = POLLOUT;
    pfd.revents = 0;
    int rv = poll(&pfd, 1, 0);
    if (rv < 0)
        return -1;
    *out_unsent = (pfd.revents & (POLLOUT | POLLERR | POLLHUP)) ? 0u : 65536u;
    return 0;
#else
    return -1;
#endif
}
int op_tcp_unsent_bytes(op_socket fd, size_t *out_unsent, size_t *out_cwnd) {
    return op_tcp_tx_metrics(fd, out_unsent, out_cwnd, NULL, NULL);
}
int op_tcp_tune_sdwan_sndbuf(op_socket fd, unsigned *cur_sndbuf) {
    if (fd < 0 || !cur_sndbuf)
        return -1;
#if defined(_WIN32)
    unsigned target = 65536u;
#if defined(SIO_TCP_INFO)
    DWORD version = 0;
    TCP_INFO_v0 info;
    DWORD bytes = 0;
    memset(&info, 0, sizeof(info));
    if (WSAIoctl((SOCKET)fd, SIO_TCP_INFO, &version, sizeof(version), &info, sizeof(info), &bytes,
                 NULL, NULL) == 0 &&
        bytes >= sizeof(info) && info.Cwnd > 0) {
        uint64_t calc = (uint64_t)info.Cwnd * 2u + 32768u;
        if (calc < 49152u)
            calc = 49152u;
        if (calc > 1048576u)
            calc = 1048576u;
        target = (unsigned)((calc + 16383u) & ~UINT64_C(16383));
    }
#endif
    unsigned prev = *cur_sndbuf;
    unsigned diff = target > prev ? target - prev : prev - target;
    if (!prev || diff >= 32768u) {
        int val = (int)target;
        if (!op_setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &val, (op_socklen)sizeof(val)))
            *cur_sndbuf = target;
    }
    return 0;
#else
    return 0;
#endif
}
int op_address_equal(const struct sockaddr *a, op_socklen alen, const struct sockaddr *b,
                     op_socklen blen) {
    if (!a || !b || alen < (op_socklen)sizeof(struct sockaddr) ||
        blen < (op_socklen)sizeof(struct sockaddr) || a->sa_family != b->sa_family)
        return 0;
    if (a->sa_family == AF_INET && alen >= (op_socklen)sizeof(struct sockaddr_in) &&
        blen >= (op_socklen)sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *x = (const struct sockaddr_in *)a,
                                 *y = (const struct sockaddr_in *)b;
        return x->sin_port == y->sin_port && x->sin_addr.s_addr == y->sin_addr.s_addr;
    }
    if (a->sa_family == AF_INET6 && alen >= (op_socklen)sizeof(struct sockaddr_in6) &&
        blen >= (op_socklen)sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *x = (const struct sockaddr_in6 *)a,
                                  *y = (const struct sockaddr_in6 *)b;
        return x->sin6_port == y->sin6_port && x->sin6_scope_id == y->sin6_scope_id &&
               !memcmp(&x->sin6_addr, &y->sin6_addr, sizeof(x->sin6_addr));
    }
    return 0;
}
int op_family_index(int family) {
    if (family == AF_INET)
        return OP_FAM_V4;
    if (family == AF_INET6)
        return OP_FAM_V6;
    return -1;
}
int op_index_family(int index) {
    return index == OP_FAM_V4 ? AF_INET : index == OP_FAM_V6 ? AF_INET6 : AF_UNSPEC;
}
int op_addr_from_text(op_addr *out, const char *text, uint16_t port) {
    if (!out || !text || !*text)
        return -1;
    memset(out, 0, sizeof(*out));
    if (inet_pton(AF_INET, text, &out->u.in.sin_addr) == 1) {
        out->u.in.sin_family = AF_INET;
        out->u.in.sin_port = htons(port);
        out->len = (op_socklen)sizeof(out->u.in);
        return 0;
    }
    if (inet_pton(AF_INET6, text, &out->u.in6.sin6_addr) == 1) {
        out->u.in6.sin6_family = AF_INET6;
        out->u.in6.sin6_port = htons(port);
        out->len = (op_socklen)sizeof(out->u.in6);
        return 0;
    }
    return -1;
}
int op_addr_text(const op_addr *a, char *out, size_t capacity) {
    if (out && capacity > 0)
        out[0] = 0;
    if (!a || !out || capacity < 5)
        return -1;
    if (a->u.sa.sa_family == AF_INET && a->len >= (op_socklen)sizeof(a->u.in))
        return inet_ntop(AF_INET, &a->u.in.sin_addr, out, (op_socklen)capacity) ? 0 : -1;
    if (a->u.sa.sa_family == AF_INET6 && a->len >= (op_socklen)sizeof(a->u.in6))
        return inet_ntop(AF_INET6, &a->u.in6.sin6_addr, out, (op_socklen)capacity) ? 0 : -1;
    return -1;
}
int op_addr_family(const op_addr *a) { return a ? a->u.sa.sa_family : AF_UNSPEC; }
uint16_t op_addr_port(const op_addr *a) {
    if (!a)
        return 0;
    if (a->u.sa.sa_family == AF_INET)
        return ntohs(a->u.in.sin_port);
    if (a->u.sa.sa_family == AF_INET6)
        return ntohs(a->u.in6.sin6_port);
    return 0;
}
void op_addr_set_port(op_addr *a, uint16_t port) {
    if (!a)
        return;
    if (a->u.sa.sa_family == AF_INET)
        a->u.in.sin_port = htons(port);
    else if (a->u.sa.sa_family == AF_INET6)
        a->u.in6.sin6_port = htons(port);
}
void op_addr_copy(op_addr *dst, const op_addr *src) {
    if (dst && src)
        *dst = *src;
}
void op_addr_normalize(op_addr *a) {
    if (!a || a->u.sa.sa_family != AF_INET6 || a->len < (op_socklen)sizeof(a->u.in6))
        return;
    const uint8_t *bytes = a->u.in6.sin6_addr.s6_addr;
    int mapped = 1;
    for (int i = 0; i < 10; ++i)
        if (bytes[i])
            mapped = 0;
    if (!mapped || bytes[10] != 0xff || bytes[11] != 0xff)
        return;
    uint8_t v4[4] = {bytes[12], bytes[13], bytes[14], bytes[15]};
    uint16_t port = a->u.in6.sin6_port;
    memset(a, 0, sizeof(*a));
    a->u.in.sin_family = AF_INET;
    memcpy(&a->u.in.sin_addr, v4, sizeof(v4));
    a->u.in.sin_port = port;
    a->len = (op_socklen)sizeof(a->u.in);
}
int op_addr_equal(const op_addr *a, const op_addr *b) {
    if (!a || !b)
        return 0;
    op_addr x = *a, y = *b;
    op_addr_normalize(&x);
    op_addr_normalize(&y);
    if (x.u.sa.sa_family != y.u.sa.sa_family)
        return 0;
    if (x.u.sa.sa_family == AF_INET)
        return x.u.in.sin_addr.s_addr == y.u.in.sin_addr.s_addr;
    if (x.u.sa.sa_family == AF_INET6)
        return !memcmp(&x.u.in6.sin6_addr, &y.u.in6.sin6_addr, sizeof(x.u.in6.sin6_addr)) &&
               x.u.in6.sin6_scope_id == y.u.in6.sin6_scope_id;
    return 0;
}
int op_addr_routable(const op_addr *a) {
    if (!a)
        return 0;
    op_addr x = *a;
    op_addr_normalize(&x);
    if (x.u.sa.sa_family == AF_INET) {
        uint32_t v = ntohl(x.u.in.sin_addr.s_addr);
        if (op_addr_private(&x))
            return 0;
        if (v < 0x01000000u)
            return 0;
        if ((v & 0xFF000000u) == 0x7F000000u)
            return 0;
        if ((v & 0xFFFF0000u) == 0xA9FE0000u)
            return 0;
        if ((v >> 28) >= 0xEu)
            return 0;
        return 1;
    }
    if (x.u.sa.sa_family == AF_INET6) {
        const uint8_t *b = x.u.in6.sin6_addr.s6_addr;
        static const uint8_t zero[15] = {0};
        if (!memcmp(b, zero, sizeof(zero)))
            return 0;
        if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80)
            return 0;
        return (b[0] & 0xE0u) == 0x20u;
    }
    return 0;
}
int op_addr_private(const op_addr *a) {
    if (!a)
        return 0;
    op_addr x = *a;
    op_addr_normalize(&x);
    if (x.u.sa.sa_family == AF_INET) {
        uint32_t v = ntohl(x.u.in.sin_addr.s_addr);
        return (v & 0xFF000000u) == 0x0A000000u || (v & 0xFFF00000u) == 0xAC100000u ||
               (v & 0xFFFF0000u) == 0xC0A80000u;
    }
    if (x.u.sa.sa_family == AF_INET6) {
        const uint8_t *b = x.u.in6.sin6_addr.s6_addr;
        return ((b[0] & 0xFE) == 0xFC) || (b[0] == 0xFE && (b[1] & 0xC0) == 0x80);
    }
    return 0;
}
static int ipv4_is_rfc1918(uint32_t v) {
    return (v & 0xFF000000u) == 0x0A000000u || (v & 0xFFF00000u) == 0xAC100000u ||
           (v & 0xFFFF0000u) == 0xC0A80000u;
}
static uint32_t ipv4_normalize_mask(uint32_t mask) {
    if (mask == 0 || mask == 0xFFFFFFFFu)
        return 0xFFFFFF00u;
    if ((mask & 0xFF000000u) != 0xFF000000u)
        return 0xFF000000u;
    return mask;
}
static void ipv4_if_append(op_ipv4_if *out, unsigned *count, unsigned max, uint32_t addr,
                           uint32_t mask) {
    if (!ipv4_is_rfc1918(addr))
        return;
    mask = ipv4_normalize_mask(mask);
    for (unsigned i = 0; i < *count; ++i)
        if (out[i].addr == addr)
            return;
    if (*count < max) {
        out[*count].addr = addr;
        out[*count].mask = mask;
        ++(*count);
    }
}
unsigned op_local_private_ipv4s(op_ipv4_if *out, unsigned max) {
    op_ipv4_if scratch[OP_LOCAL_IPV4_MAX];
    op_ipv4_if *buf = (out && max) ? out : scratch;
    unsigned cap = (out && max) ? max : OP_LOCAL_IPV4_MAX;
    unsigned count = 0;
#ifdef _WIN32
    if (op_platform_init() == 0) {
        op_socket fd = op_socket_open(AF_INET, SOCK_DGRAM, 0);
        if (fd != OP_INVALID_SOCKET) {
            DWORD cap_if = 64;
            INTERFACE_INFO *info = NULL;
            DWORD bytes = 0;
            int ok = 0;
            while (cap_if <= 512) {
                INTERFACE_INFO *next = realloc(info, (size_t)cap_if * sizeof(*info));
                if (!next)
                    break;
                info = next;
                bytes = 0;
                if (WSAIoctl((SOCKET)fd, SIO_GET_INTERFACE_LIST, NULL, 0, info,
                             cap_if * (DWORD)sizeof(*info), &bytes, NULL, NULL) == 0) {
                    ok = 1;
                    break;
                }
                if (WSAGetLastError() != WSAEFAULT)
                    break;
                cap_if *= 2;
            }
            if (ok && info) {
                DWORD n = bytes / (DWORD)sizeof(info[0]);
                for (DWORD i = 0; i < n; ++i) {
                    if (!(info[i].iiFlags & IFF_UP) || (info[i].iiFlags & IFF_LOOPBACK) ||
                        info[i].iiAddress.AddressIn.sin_family != AF_INET)
                        continue;
                    uint32_t addr = ntohl(info[i].iiAddress.AddressIn.sin_addr.s_addr);
                    uint32_t mask = info[i].iiNetmask.AddressIn.sin_family == AF_INET
                                        ? ntohl(info[i].iiNetmask.AddressIn.sin_addr.s_addr)
                                        : 0xFFFFFF00u;
                    ipv4_if_append(buf, &count, cap, addr, mask);
                }
            }
            free(info);
            op_close(fd);
        }
    }
#elif !defined(__ANDROID__) || __ANDROID_API__ >= 24
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list) == 0 && list) {
        for (const struct ifaddrs *ifa = list; ifa; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET ||
                !(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK))
                continue;
            uint32_t addr = ntohl(((const struct sockaddr_in *)ifa->ifa_addr)->sin_addr.s_addr);
            uint32_t mask =
                (ifa->ifa_netmask && ifa->ifa_netmask->sa_family == AF_INET)
                    ? ntohl(((const struct sockaddr_in *)ifa->ifa_netmask)->sin_addr.s_addr)
                    : 0xFFFFFF00u;
            ipv4_if_append(buf, &count, cap, addr, mask);
        }
        freeifaddrs(list);
    }
#endif
    return count;
}
static int op_addr_socket(op_socket fd, int peer, op_addr *out) {
    if (!out)
        return -1;
    memset(out, 0, sizeof(*out));
    out->len = (op_socklen)sizeof(out->u.storage);
    int rv = peer ? op_getpeername(fd, &out->u.sa, &out->len)
                  : op_getsockname(fd, &out->u.sa, &out->len);
    if (rv || (out->len < (op_socklen)sizeof(struct sockaddr)) ||
        (op_family_index(out->u.sa.sa_family) < 0))
        return -1;
    op_addr_normalize(out);
    return 0;
}
int op_addr_socketname(op_socket fd, op_addr *out) { return op_addr_socket(fd, 0, out); }
int op_addr_peername(op_socket fd, op_addr *out) { return op_addr_socket(fd, 1, out); }
int op_poll(op_pollfd *fds, unsigned count, int timeout) {
#ifdef _WIN32
    unsigned valid = 0;
    for (unsigned i = 0; i < count; ++i) {
        fds[i].revents = 0;
        if (fds[i].fd != INVALID_SOCKET)
            ++valid;
    }
    if (!count || !valid) {
        Sleep(timeout < 0 ? INFINITE : (DWORD)timeout);
        return 0;
    }
    int n = WSAPoll(fds, count, timeout);
    return n == SOCKET_ERROR ? socket_error() : n;
#else
    return poll(fds, count, timeout);
#endif
}
void op_sleep_ms(unsigned ms) {
    unsigned remaining = ms;
    while (remaining > (unsigned)INT_MAX) {
        op_poll(NULL, 0, INT_MAX);
        remaining -= (unsigned)INT_MAX;
    }
    op_poll(NULL, 0, (int)remaining);
}
op_ssize op_send(op_socket fd, const void *data, size_t length, int flags) {
    if (length > INT_MAX) {
        errno = EMSGSIZE;
        return -1;
    }
#ifdef _WIN32
    int n = send((SOCKET)fd, data, (int)length, flags);
    return n == SOCKET_ERROR ? socket_error() : n;
#else
    return send((int)fd, data, length, flags);
#endif
}
op_ssize op_recv(op_socket fd, void *data, size_t length, int flags) {
    if (length > INT_MAX) {
        errno = EMSGSIZE;
        return -1;
    }
#ifdef _WIN32
    int n = recv((SOCKET)fd, data, (int)length, flags);
    return n == SOCKET_ERROR ? socket_error() : n;
#else
    return recv((int)fd, data, length, flags);
#endif
}
op_ssize op_sendto(op_socket fd, const void *data, size_t length, int flags,
                   const struct sockaddr *peer, op_socklen peer_length) {
    if (length > INT_MAX) {
        errno = EMSGSIZE;
        return -1;
    }
#ifdef _WIN32
    int n = sendto((SOCKET)fd, data, (int)length, flags, peer, peer_length);
    return n == SOCKET_ERROR ? socket_error() : n;
#else
    return sendto((int)fd, data, length, flags, peer, peer_length);
#endif
}
op_ssize op_recvfrom(op_socket fd, void *data, size_t length, int flags, struct sockaddr *peer,
                     op_socklen *peer_length) {
    if (length > INT_MAX) {
        errno = EMSGSIZE;
        return -1;
    }
#ifdef _WIN32
    int n = recvfrom((SOCKET)fd, data, (int)length, flags, peer, peer_length);
    return n == SOCKET_ERROR ? socket_error() : n;
#else
    return recvfrom((int)fd, data, length, flags, peer, peer_length);
#endif
}
