/* Exercise ngtcp2's actual receive callback without requiring a live connection.
 * Real QUIC/TCP/SOCKS integration tests cover the transport and flow-control API. */
#include "../src/platform.h"
#include <assert.h>
#include <errno.h>
#include <stdlib.h>
static int fail_allocation;
static size_t test_mtu_cap;
static int test_transient_icmp_err;
static int track_max_emitted_udp;
static size_t test_max_emitted_udp;
static void *receive_malloc(size_t n) {
    if(fail_allocation){fail_allocation=0;return NULL;}
    return malloc(n);
}
static void *receive_realloc(void *p,size_t n) {
    if(fail_allocation){fail_allocation=0;return NULL;}
    return realloc(p,n);
}
static op_ssize test_quic_sendto(op_socket fd, const void *buf, size_t len, int flags,
                                 const struct sockaddr *dst, op_socklen dst_len) {
    if (test_transient_icmp_err) {
        errno = test_transient_icmp_err;
        test_transient_icmp_err = 0;
        return -1;
    }
    if (test_mtu_cap && len > test_mtu_cap) {
        errno = EMSGSIZE;
        return -1;
    }
    if (track_max_emitted_udp && len > test_max_emitted_udp)
        test_max_emitted_udp = len;
    return op_sendto(fd, buf, len, flags, dst, dst_len);
}
#define malloc receive_malloc
#define realloc receive_realloc
#define op_sendto test_quic_sendto
#include "../src/quic.c"
#undef op_sendto
#undef malloc
#undef realloc

static uint8_t value(size_t offset) { return (uint8_t)(offset ^ (offset >> 8)); }
static void append(opq *q,size_t *produced,size_t n) {
    uint8_t input[8192];assert(n<=sizeof(input));
    for(size_t i=0;i<n;i++)input[i]=value(*produced+i);
    assert(!receive_stream(NULL,0,0,*produced,input,n,q,NULL));
    *produced+=n;
    assert(q->rxlen<=QLIMIT && q->rxcap<=QLIMIT);
}
static void consume(opq *q,size_t *consumed,size_t n) {
    uint8_t output[8192];assert(n<=sizeof(output));
    size_t got=opq_read(q,output,n);
    for(size_t i=0;i<got;i++)assert(output[i]==value(*consumed+i));
    *consumed+=got;
}

static void check_sni(void) {
    assert(!op_platform_init());
    op_socket sockets[2];
    struct sockaddr_in addresses[2];
    for (int i = 0; i < 2; ++i) {
        sockets[i] = op_socket_open(AF_INET, SOCK_DGRAM, 0);
        assert(sockets[i] != OP_INVALID_SOCKET);
        addresses[i] = (struct sockaddr_in){.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        op_socklen length = sizeof(addresses[i]);
        assert(!op_bind(sockets[i], (struct sockaddr *)&addresses[i], length));
        assert(!op_getsockname(sockets[i], (struct sockaddr *)&addresses[i], &length));
    }
    const char *hostname = "speedtest.test";
    opq *client = opq_new(sockets[0], (struct sockaddr *)&addresses[1], sizeof(addresses[1]), 0, hostname);
    opq *server = opq_new(sockets[1], (struct sockaddr *)&addresses[0], sizeof(addresses[0]), 1, NULL);
    assert(client && server);
    uint64_t deadline = now_ns() + 5000000000ULL;
    while ((!opq_ready(client) || !opq_ready(server)) && now_ns() < deadline) {
        assert(!opq_step(client) && !opq_step(server));
        op_sleep_ms(1);
    }
    assert(opq_ready(client) && opq_ready(server));
    const char *received = SSL_get_servername(server->tls, TLSEXT_NAMETYPE_host_name);
    assert(received && !strcmp(received, hostname));
    opq_free(client);
    opq_free(server);
    op_close(sockets[0]);
    op_close(sockets[1]);
}

static void check_cgnat_migration_and_noise_immunity(void) {
    assert(!op_platform_init());
    op_socket client_fd = op_socket_open(AF_INET, SOCK_DGRAM, 0);
    op_socket server_fd = op_socket_open(AF_INET, SOCK_DGRAM, 0);
    op_socket migrated_fd = op_socket_open(AF_INET, SOCK_DGRAM, 0);
    op_socket foreign_fd = op_socket_open(AF_INET, SOCK_DGRAM, 0);
    assert(client_fd >= 0 && server_fd >= 0 && migrated_fd >= 0 && foreign_fd >= 0);

    struct sockaddr_in c_addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct sockaddr_in srv_addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct sockaddr_in m_addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct sockaddr_in f_addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    op_socklen alen = sizeof(struct sockaddr_in);
    assert(!op_bind(client_fd, (struct sockaddr *)&c_addr, alen) && !op_getsockname(client_fd, (struct sockaddr *)&c_addr, &alen));
    alen = sizeof(struct sockaddr_in);
    assert(!op_bind(server_fd, (struct sockaddr *)&srv_addr, alen) && !op_getsockname(server_fd, (struct sockaddr *)&srv_addr, &alen));
    alen = sizeof(struct sockaddr_in);
    assert(!op_bind(migrated_fd, (struct sockaddr *)&m_addr, alen) && !op_getsockname(migrated_fd, (struct sockaddr *)&m_addr, &alen));
    alen = sizeof(struct sockaddr_in);
    assert(!op_bind(foreign_fd, (struct sockaddr *)&f_addr, alen) && !op_getsockname(foreign_fd, (struct sockaddr *)&f_addr, &alen));
    assert(c_addr.sin_port != m_addr.sin_port && c_addr.sin_port != f_addr.sin_port);

    uint8_t direct_id[OPQ_DIRECT_ID_LEN] = {1, 2, 3, 4, 5, 6, 7, 8};
    opq *client = opq_dial_listener(client_fd, (struct sockaddr *)&srv_addr, sizeof(srv_addr), direct_id, "migrate.test");
    opq *server = opq_accept_listener(server_fd, (struct sockaddr *)&c_addr, sizeof(c_addr));
    assert(client && server);

    /* 1. Pre-handshake foreign-tuple noise must be dropped 100% without failing handshake. */
    uint8_t bogus_init[1240];
    memset(bogus_init, 0xc3, sizeof(bogus_init));
    assert(!opq_receive_from(server, bogus_init, sizeof(bogus_init),
                             (struct sockaddr *)&f_addr, sizeof(f_addr)));
    assert(!server->conn && !server->failed);
    (void)op_sendto(foreign_fd, bogus_init, sizeof(bogus_init), MSG_DONTWAIT,
                    (struct sockaddr *)&c_addr, sizeof(c_addr));

    /* Drive shared-listener server + client handshake to completion. */
    uint64_t deadline = now_ns() + 5000000000ULL;
    uint8_t pkt[65536];
    while ((!opq_ready(client) || !opq_ready(server)) && now_ns() < deadline) {
        assert(!opq_step(client));
        for (;;) {
            struct sockaddr_storage from;
            op_socklen flen = sizeof(from);
            op_ssize n = op_recvfrom(server_fd, pkt, sizeof(pkt), MSG_DONTWAIT,
                                     (struct sockaddr *)&from, &flen);
            if (n < 0)
                break;
            assert(!opq_receive_from(server, pkt, (size_t)n, (struct sockaddr *)&from, flen));
        }
        assert(!opq_step(server));
        op_sleep_ms(1);
    }
    assert(opq_ready(client) && opq_ready(server));

    /* Exchange payload before CGNAT port migration. */
    const char msg1[] = "pre-migration-payload-ok";
    assert(!opq_write(client, msg1, sizeof(msg1)));
    char rxbuf[128] = {0};
    size_t got = 0;
    deadline = now_ns() + 3000000000ULL;
    while (got < sizeof(msg1) && now_ns() < deadline) {
        assert(!opq_step(client));
        for (;;) {
            struct sockaddr_storage from;
            op_socklen flen = sizeof(from);
            op_ssize n = op_recvfrom(server_fd, pkt, sizeof(pkt), MSG_DONTWAIT,
                                     (struct sockaddr *)&from, &flen);
            if (n < 0)
                break;
            assert(!opq_receive_from(server, pkt, (size_t)n, (struct sockaddr *)&from, flen));
        }
        assert(!opq_step(server));
        got += opq_read(server, rxbuf + got, sizeof(rxbuf) - got);
        op_sleep_ms(1);
    }
    assert(got == sizeof(msg1) && !memcmp(rxbuf, msg1, sizeof(msg1)));

    /* 2. Forged short-header packet with matching DCID from foreign_fd must fail AEAD
     *    silently without failing server or hijacking server->peer! */
    ngtcp2_cid scids[4];
    size_t n_scid = ngtcp2_conn_get_scid(server->conn, scids);
    assert(n_scid >= 1 && scids[0].datalen == DIRECT_CID_LEN);
    uint8_t forged_1rtt[96];
    memset(forged_1rtt, 0x5a, sizeof(forged_1rtt));
    forged_1rtt[0] = 0x40; /* short header, fixed bit set */
    memcpy(forged_1rtt + 1, scids[0].data, scids[0].datalen);
    assert(opq_matches_dcid(server, forged_1rtt, sizeof(forged_1rtt)) == 1);
    assert(!opq_receive_from(server, forged_1rtt, sizeof(forged_1rtt),
                             (struct sockaddr *)&f_addr, sizeof(f_addr)));
    assert(!server->failed);
    struct sockaddr_storage peer_chk;
    op_socklen peer_chk_len = 0;
    assert(!opq_peer_endpoint(server, &peer_chk, &peer_chk_len));
    assert(op_address_equal((struct sockaddr *)&peer_chk, peer_chk_len,
                            (struct sockaddr *)&c_addr, sizeof(c_addr)));

    /* 3. Simulate CGNAT blade/port rebinding: outer wire socket changes to migrated_fd
     *    while client's internal local address stays c_addr (exact NAT translation behavior). */
    client->fd = migrated_fd;

    const char msg2[] = "post-cgnat-rebinding-zero-loss-client-to-server";
    const char msg3[] = "post-cgnat-rebinding-zero-loss-server-to-client";
    assert(!opq_write(client, msg2, sizeof(msg2)));
    memset(rxbuf, 0, sizeof(rxbuf));
    got = 0;
    char crxbuf[128] = {0};
    size_t cgot = 0;
    int server_replied = 0;
    deadline = now_ns() + 5000000000ULL;
    while ((got < sizeof(msg2) || cgot < sizeof(msg3)) && now_ns() < deadline) {
        assert(!opq_step(client));
        for (;;) {
            struct sockaddr_storage from;
            op_socklen flen = sizeof(from);
            op_ssize n = op_recvfrom(server_fd, pkt, sizeof(pkt), MSG_DONTWAIT,
                                     (struct sockaddr *)&from, &flen);
            if (n < 0)
                break;
            if (!op_address_equal((struct sockaddr *)&from, flen,
                                  (struct sockaddr *)&server->peer, server->peer_len))
                assert(opq_matches_dcid(server, pkt, (size_t)n) == 1);
            assert(!opq_receive_from(server, pkt, (size_t)n, (struct sockaddr *)&from, flen));
        }
        assert(!opq_step(server));
        got += opq_read(server, rxbuf + got, sizeof(rxbuf) - got);
        if (got == sizeof(msg2) && !server_replied) {
            assert(!opq_write(server, msg3, sizeof(msg3)));
            server_replied = 1;
        }
        cgot += opq_read(client, crxbuf + cgot, sizeof(crxbuf) - cgot);
        op_sleep_ms(1);
    }
    assert(got == sizeof(msg2) && !memcmp(rxbuf, msg2, sizeof(msg2)));
    assert(cgot == sizeof(msg3) && !memcmp(crxbuf, msg3, sizeof(msg3)));
    assert(!opq_peer_endpoint(server, &peer_chk, &peer_chk_len));
    assert(op_address_equal((struct sockaddr *)&peer_chk, peer_chk_len,
                            (struct sockaddr *)&m_addr, sizeof(m_addr)));

    opq_free(client);
    opq_free(server);
    op_close(client_fd);
    op_close(server_fd);
    op_close(migrated_fd);
    op_close(foreign_fd);
}

static void set_test_env(const char *k, const char *v) {
#ifdef _WIN32
    _putenv_s(k, v ? v : "");
#else
    if (v)
        setenv(k, v, 1);
    else
        unsetenv(k);
#endif
}

static void check_rfc9221_datagram_single_mtu_and_legacy_fallback(void) {
    assert(!op_platform_init());
    set_test_env("FASTP2P_QUIC_DATAGRAM", NULL);
    set_test_env("FASTP2P_QUIC_MTU_1380", NULL);

    op_socket c_fd = op_socket_open(AF_INET, SOCK_DGRAM, 0);
    op_socket s_fd = op_socket_open(AF_INET, SOCK_DGRAM, 0);
    assert(c_fd >= 0 && s_fd >= 0);
    struct sockaddr_in c_addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct sockaddr_in srv_addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    op_socklen alen = sizeof(c_addr);
    assert(!op_bind(c_fd, (struct sockaddr *)&c_addr, alen) &&
           !op_getsockname(c_fd, (struct sockaddr *)&c_addr, &alen));
    alen = sizeof(srv_addr);
    assert(!op_bind(s_fd, (struct sockaddr *)&srv_addr, alen) &&
           !op_getsockname(s_fd, (struct sockaddr *)&srv_addr, &alen));

    uint8_t direct_id[OPQ_DIRECT_ID_LEN] = {9, 8, 7, 6, 5, 4, 3, 2};
    opq *client = opq_dial_listener(c_fd, (struct sockaddr *)&srv_addr, sizeof(srv_addr), direct_id, "dgram.test");
    /* Use shared=1 on server_fd so we can count exact raw UDP datagrams on the wire! */
    opq *server = opq_accept_listener(s_fd, (struct sockaddr *)&c_addr, sizeof(c_addr));
    assert(client && server);

    uint8_t raw[65536];
    uint64_t deadline = now_ns() + 5000000000ULL;
    while ((!opq_ready(client) || !opq_ready(server)) && now_ns() < deadline) {
        assert(!opq_step(client));
        for (;;) {
            struct sockaddr_storage from;
            op_socklen flen = sizeof(from);
            op_ssize n = op_recvfrom(s_fd, raw, sizeof(raw), MSG_DONTWAIT,
                                     (struct sockaddr *)&from, &flen);
            if (n < 0)
                break;
            assert(!opq_receive_from(server, raw, (size_t)n, (struct sockaddr *)&from, flen));
        }
        assert(!opq_step(server));
        op_sleep_ms(1);
    }
    assert(opq_ready(client) && opq_ready(server));
    /* Settle all post-handshake tickets/ACKs across async OS loopback (e.g. macOS XNU lo0)
     * including any 25 ms QUIC delayed-ACK timer before measuring 1:1 packetization. */
    for (int tick = 0; tick < 20; ++tick) {
        assert(!opq_step(client));
        for (;;) {
            struct sockaddr_storage from;
            op_socklen flen = sizeof(from);
            op_ssize n = op_recvfrom(s_fd, raw, sizeof(raw), MSG_DONTWAIT,
                                     (struct sockaddr *)&from, &flen);
            if (n < 0)
                break;
            assert(!opq_receive_from(server, raw, (size_t)n, (struct sockaddr *)&from, flen));
        }
        assert(!opq_step(server));
        op_sleep_ms(2);
    }

    /* Both peers support RFC 9221 DATAGRAM >= 1284 B (FP_SDWAN_MTU + 4). */
    assert(opq_max_datagram(client) >= 1284u);
    assert(opq_max_datagram(server) >= 1284u);

    uint8_t full_sdwan[1284];
    for (size_t i = 0; i < sizeof(full_sdwan); ++i)
        full_sdwan[i] = (uint8_t)(0xa5u ^ (i & 0xffu));
    assert(!opq_write_datagram(client, full_sdwan, sizeof(full_sdwan)));
    assert(opq_dgram_queued(client) == 1u);
    assert(!opq_flush_tx(client));
    assert(opq_dgram_queued(client) == 0u);

    /* Verify that a full 1280 B SD-WAN packet + 4 B header arrived in EXACTLY 1 UDP datagram
     * (polling with 1 ms sleep so async loopback such as macOS XNU lo0 completes delivery). */
    unsigned wire_packets = 0;
    uint8_t got_dgram[1400] = {0};
    size_t got_len = 0;
    deadline = now_ns() + 2000000000ULL;
    while (got_len == 0 && now_ns() < deadline) {
        for (;;) {
            struct sockaddr_storage from;
            op_socklen flen = sizeof(from);
            op_ssize n = op_recvfrom(s_fd, raw, sizeof(raw), MSG_DONTWAIT,
                                     (struct sockaddr *)&from, &flen);
            if (n < 0)
                break;
            ++wire_packets;
            assert((size_t)n > sizeof(full_sdwan) && (size_t)n <= OPQ_MTU_DEFAULT);
            assert(!opq_receive_from(server, raw, (size_t)n, (struct sockaddr *)&from, flen));
        }
        got_len = opq_read_datagram(server, got_dgram, sizeof(got_dgram));
        if (!got_len)
            op_sleep_ms(1);
    }
    assert(wire_packets == 1u);
    assert(got_len == sizeof(full_sdwan) && !memcmp(got_dgram, full_sdwan, sizeof(full_sdwan)));

    opq_free(client);
    opq_free(server);

    /* Legacy peer simulation (FASTP2P_QUIC_DATAGRAM=0 on server): opq_max_datagram must be 0. */
    opq *c2 = opq_new(c_fd, (struct sockaddr *)&srv_addr, sizeof(srv_addr), 0, "legacy.test");
    set_test_env("FASTP2P_QUIC_DATAGRAM", "0");
    opq *s2 = opq_new(s_fd, (struct sockaddr *)&c_addr, sizeof(c_addr), 1, NULL);
    set_test_env("FASTP2P_QUIC_DATAGRAM", NULL);
    assert(c2 && s2);
    deadline = now_ns() + 5000000000ULL;
    while ((!opq_ready(c2) || !opq_ready(s2)) && now_ns() < deadline) {
        assert(!opq_step(c2) && !opq_step(s2));
        op_sleep_ms(1);
    }
    assert(opq_ready(c2) && opq_ready(s2));
    assert(opq_max_datagram(c2) == 0u);
    assert(opq_write_datagram(c2, full_sdwan, sizeof(full_sdwan)) == -1);
    /* Stream 0 remains 100% functional with legacy peer. */
    assert(!opq_write(c2, full_sdwan, sizeof(full_sdwan)));
    deadline = now_ns() + 2000000000ULL;
    size_t stream_got = 0;
    while (stream_got < sizeof(full_sdwan) && now_ns() < deadline) {
        assert(!opq_step(c2) && !opq_step(s2));
        stream_got += opq_read(s2, got_dgram + stream_got, sizeof(full_sdwan) - stream_got);
        op_sleep_ms(1);
    }
    assert(stream_got == sizeof(full_sdwan) && !memcmp(got_dgram, full_sdwan, sizeof(full_sdwan)));

    opq_free(c2);
    opq_free(s2);
    op_close(c_fd);
    op_close(s_fd);
}

static void check_emsgsize_zero_loss_fallback_and_icmp_immunity(void) {
    assert(!op_platform_init());
    test_mtu_cap = 0;
    test_transient_icmp_err = 0;
    op_socket c_fd = op_socket_open(AF_INET, SOCK_DGRAM, 0);
    op_socket s_fd = op_socket_open(AF_INET, SOCK_DGRAM, 0);
    assert(c_fd >= 0 && s_fd >= 0);

    struct sockaddr_in c_addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct sockaddr_in srv_addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    op_socklen alen = sizeof(struct sockaddr_in);
    assert(!op_bind(c_fd, (struct sockaddr *)&c_addr, alen) && !op_getsockname(c_fd, (struct sockaddr *)&c_addr, &alen));
    alen = sizeof(struct sockaddr_in);
    assert(!op_bind(s_fd, (struct sockaddr *)&srv_addr, alen) && !op_getsockname(s_fd, (struct sockaddr *)&srv_addr, &alen));

    opq *client = opq_new(c_fd, (struct sockaddr *)&srv_addr, sizeof(srv_addr), 0, "pmtu.test");
    opq *server = opq_new(s_fd, (struct sockaddr *)&c_addr, sizeof(c_addr), 1, NULL);
    assert(client && server);

    uint64_t deadline = now_ns() + 5000000000ULL;
    while ((!opq_ready(client) || !opq_ready(server)) && now_ns() < deadline) {
        assert(!opq_step(client) && !opq_step(server));
        op_sleep_ms(1);
    }
    assert(opq_ready(client) && opq_ready(server));
    assert(client->tx_mtu == OPQ_MTU_DEFAULT && opq_max_datagram(client) >= 1284u);

    /* Hard Invariant 2.3: transient ICMP soft errors (ECONNREFUSED / EHOSTUNREACH / ENETUNREACH)
     * must NEVER poison q->failed, and one-shot async sk_err retries immediately! */
    const int soft_errs[] = {ECONNREFUSED, EHOSTUNREACH, ENETUNREACH};
    for (size_t ei = 0; ei < sizeof(soft_errs) / sizeof(soft_errs[0]); ++ei) {
        uint8_t ping[32];
        memset(ping, (int)(0x30u + ei), sizeof(ping));
        test_transient_icmp_err = soft_errs[ei];
        assert(!opq_write(client, ping, sizeof(ping)));
        assert(!opq_flush_tx(client));
        assert(!client->failed && opq_error(client)[0] == '\0');
        uint8_t got[32] = {0};
        size_t rgot = 0;
        deadline = now_ns() + 2000000000ULL;
        while (rgot < sizeof(ping) && now_ns() < deadline) {
            assert(!opq_step(client) && !opq_step(server));
            rgot += opq_read(server, got + rgot, sizeof(ping) - rgot);
            if (rgot < sizeof(ping))
                op_sleep_ms(1);
        }
        assert(rgot == sizeof(ping) && !memcmp(got, ping, sizeof(ping)));
    }

    /* S4.1: simulate 1280 B path MTU (PPPoE / nested VPN) triggering EMSGSIZE on 1284 B datagrams.
     * Both dg0 (the packet that hit EMSGSIZE) and dg1 (queued behind it) must be rescued with
     * 0 packet loss and delivered over Stream 0 in <= 1200 B UDP packets! */
    uint8_t dg0[1284], dg1[1284];
    for (size_t i = 0; i < sizeof(dg0); ++i) {
        dg0[i] = (uint8_t)(0x11u ^ (i & 0xffu));
        dg1[i] = (uint8_t)(0x77u ^ (i & 0xffu));
    }
    assert(!opq_write_datagram(client, dg0, sizeof(dg0)));
    assert(!opq_write_datagram(client, dg1, sizeof(dg1)));
    assert(opq_dgram_queued(client) == 2u);

    track_max_emitted_udp = 1;
    test_mtu_cap = 1280u;
    test_max_emitted_udp = 0;
    assert(!opq_flush_tx(client));
    assert(!client->failed);
    assert(client->tx_mtu == OPQ_MTU_FALLBACK);
    assert(opq_max_datagram(client) == OPQ_MTU_FALLBACK - 44u);
    assert(opq_dgram_queued(client) == 0u);

    uint8_t rescued0[1400] = {0}, rescued1[1400] = {0}, none_left[64];
    assert(opq_pop_oversized_datagram(client, rescued0, sizeof(rescued0)) == sizeof(dg0));
    assert(opq_pop_oversized_datagram(client, rescued1, sizeof(rescued1)) == sizeof(dg1));
    assert(opq_pop_oversized_datagram(client, none_left, sizeof(none_left)) == 0u);
    assert(!memcmp(rescued0, dg0, sizeof(dg0)));
    assert(!memcmp(rescued1, dg1, sizeof(dg1)));

    test_max_emitted_udp = 0;
    assert(!opq_write(client, rescued0, sizeof(dg0)));
    assert(!opq_write(client, rescued1, sizeof(dg1)));
    uint8_t rx_all[2568] = {0};
    size_t rx_got = 0;
    deadline = now_ns() + 2000000000ULL;
    while (rx_got < sizeof(rx_all) && now_ns() < deadline) {
        assert(!opq_step(client) && !opq_step(server));
        rx_got += opq_read(server, rx_all + rx_got, sizeof(rx_all) - rx_got);
        if (rx_got < sizeof(rx_all))
            op_sleep_ms(1);
    }
    assert(rx_got == sizeof(rx_all));
    assert(!memcmp(rx_all, dg0, sizeof(dg0)));
    assert(!memcmp(rx_all + sizeof(dg0), dg1, sizeof(dg1)));
    assert(test_max_emitted_udp > 0 && test_max_emitted_udp <= OPQ_MTU_FALLBACK);

    test_mtu_cap = 0;
    track_max_emitted_udp = 0;
    opq_free(client);
    opq_free(server);
    op_close(c_fd);
    op_close(s_fd);
}

typedef struct {
    unsigned seed;
    int ok;
} mmsg_worker_ctx;

static void run_mmsg_loopback_pair(mmsg_worker_ctx *w) {
    op_socket c_fd = op_socket_open(AF_INET, SOCK_DGRAM, 0);
    op_socket s_fd = op_socket_open(AF_INET, SOCK_DGRAM, 0);
    assert(c_fd >= 0 && s_fd >= 0);

    struct sockaddr_in c_addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct sockaddr_in srv_addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    op_socklen alen = sizeof(struct sockaddr_in);
    assert(!op_bind(c_fd, (struct sockaddr *)&c_addr, alen) && !op_getsockname(c_fd, (struct sockaddr *)&c_addr, &alen));
    alen = sizeof(struct sockaddr_in);
    assert(!op_bind(s_fd, (struct sockaddr *)&srv_addr, alen) && !op_getsockname(s_fd, (struct sockaddr *)&srv_addr, &alen));

    opq *cli = opq_new(c_fd, (struct sockaddr *)&srv_addr, sizeof(srv_addr), 0, "tsan.test");
    opq *srv = opq_new(s_fd, (struct sockaddr *)&c_addr, sizeof(c_addr), 1, NULL);
    assert(cli && srv);

    uint64_t deadline = now_ns() + 5000000000ULL;
    while ((!opq_ready(cli) || !opq_ready(srv)) && now_ns() < deadline) {
        assert(!opq_step(cli) && !opq_step(srv));
        op_sleep_ms(1);
    }
    assert(opq_ready(cli) && opq_ready(srv));

    enum { ROUNDS = 32, MSG_LEN = 512 };
    uint8_t tx_buf[MSG_LEN];
    for (size_t i = 0; i < MSG_LEN; ++i)
        tx_buf[i] = (uint8_t)((w->seed * 37u + i) & 0xffu);

    for (unsigned r = 0; r < ROUNDS; ++r) {
        tx_buf[0] = (uint8_t)(r ^ w->seed);
        assert(!opq_write(cli, tx_buf, MSG_LEN));
        assert(!opq_write_datagram(srv, tx_buf, 256));
        size_t got = 0;
        uint8_t rx_buf[MSG_LEN] = {0};
        uint64_t rdead = now_ns() + 2000000000ULL;
        while (got < MSG_LEN && now_ns() < rdead) {
            assert(!opq_step(cli) && !opq_step(srv));
            got += opq_read(srv, rx_buf + got, MSG_LEN - got);
            uint8_t dg_tmp[300];
            (void)opq_read_datagram(cli, dg_tmp, sizeof(dg_tmp));
        }
        assert(got == MSG_LEN && !memcmp(rx_buf, tx_buf, MSG_LEN));
    }

    opq_free(cli);
    opq_free(srv);
    op_close(c_fd);
    op_close(s_fd);
    w->ok = 1;
}

#ifdef _WIN32
static DWORD WINAPI mmsg_thread_entry(LPVOID arg) {
    run_mmsg_loopback_pair((mmsg_worker_ctx *)arg);
    return 0;
}
#else
static void *mmsg_thread_entry(void *arg) {
    run_mmsg_loopback_pair((mmsg_worker_ctx *)arg);
    return NULL;
}
#endif

static void check_concurrent_mmsg_thread_safety(void) {
    assert(!op_platform_init());
    /* Pre-initialize the process-wide EC P-256 identity once before spawning worker threads,
     * then drive two independent QUIC client+server pairs concurrently over recvmmsg. */
    assert(get_identity() != NULL);
    mmsg_worker_ctx w0 = {.seed = 1u, .ok = 0};
    mmsg_worker_ctx w1 = {.seed = 2u, .ok = 0};
#ifdef _WIN32
    HANDLE t0 = CreateThread(NULL, 0, mmsg_thread_entry, &w0, 0, NULL);
    HANDLE t1 = CreateThread(NULL, 0, mmsg_thread_entry, &w1, 0, NULL);
    assert(t0 && t1);
    assert(WaitForSingleObject(t0, 15000) == WAIT_OBJECT_0);
    assert(WaitForSingleObject(t1, 15000) == WAIT_OBJECT_0);
    CloseHandle(t0);
    CloseHandle(t1);
#else
    pthread_t t0, t1;
    assert(!pthread_create(&t0, NULL, mmsg_thread_entry, &w0));
    assert(!pthread_create(&t1, NULL, mmsg_thread_entry, &w1));
    assert(!pthread_join(t0, NULL));
    assert(!pthread_join(t1, NULL));
#endif
    assert(w0.ok == 1 && w1.ok == 1);
}

int main(void) {
    check_sni();
    check_cgnat_migration_and_noise_immunity();
    check_rfc9221_datagram_single_mtu_and_legacy_fallback();
    check_emsgsize_zero_loss_fallback_and_icmp_immunity();
    check_concurrent_mmsg_thread_safety();
    opq q={0};size_t produced=0,consumed=0;
    uint8_t first[4096]={0};fail_allocation=1;
    assert(receive_stream(NULL,0,0,0,first,sizeof(first),&q,NULL)==NGTCP2_ERR_CALLBACK_FAILURE);
    assert(!q.rx && !q.rxlen && !q.rxcap);
    /* Invalid stream/0-RTT checks must not be masked by a full receive window. */
    assert(receive_stream(NULL,0,4,0,first,1,&q,NULL)==NGTCP2_ERR_CALLBACK_FAILURE);
    assert(receive_stream(NULL,NGTCP2_STREAM_DATA_FLAG_0RTT,0,0,first,1,&q,NULL)==NGTCP2_ERR_CALLBACK_FAILURE);
    assert(!q.rx && !q.rxlen && !q.rxcap);
    assert(!opq_read(&q,NULL,0));
    assert(!receive_stream(NULL,0,0,0,NULL,0,&q,NULL));
    /* Fill, partially drain, wrap the tail, then grow with unread wrapped data. */
    append(&q,&produced,3000);consume(&q,&consumed,2500);
    append(&q,&produced,2000);
    fail_allocation=1;
    assert(receive_stream(NULL,0,0,produced,first,sizeof(first),&q,NULL)==NGTCP2_ERR_CALLBACK_FAILURE);
    assert(q.rxlen==2500);
    append(&q,&produced,4096);
    while(q.rxlen)consume(&q,&consumed,113);
    assert(consumed==produced);
    /* Reuse the same storage after draining; vary reads/writes over many wraps. */
    uint32_t random=12345;
    for(unsigned i=0;i<10000;i++){
        random=random*1664525u+1013904223u;
        append(&q,&produced,random%4097);
        random=random*1664525u+1013904223u;
        consume(&q,&consumed,random%8193);
        if(q.rxlen>65536)while(q.rxlen)consume(&q,&consumed,8192);
    }
    while(q.rxlen)consume(&q,&consumed,8192);
    assert(consumed==produced);
    /* A full receive window rejects extra bytes without corrupting queued data. */
    for(size_t i=0;i<QLIMIT/8192;i++)append(&q,&produced,8192);
    uint8_t extra=0;
    assert(receive_stream(NULL,0,0,produced,&extra,1,&q,NULL)==NGTCP2_ERR_CALLBACK_FAILURE);
    assert(receive_stream(NULL,0,4,produced,&extra,1,&q,NULL)==NGTCP2_ERR_CALLBACK_FAILURE);
    assert(receive_stream(NULL,NGTCP2_STREAM_DATA_FLAG_0RTT,0,produced,&extra,1,&q,NULL)==NGTCP2_ERR_CALLBACK_FAILURE);
    while(q.rxlen)consume(&q,&consumed,257);
    assert(consumed==produced && !opq_read(&q,NULL,0));
    free(q.rx);
    puts("QUIC receive order, wraparound, wrapped growth, allocation failure, reuse and receive-window limits passed");
    return 0;
}
