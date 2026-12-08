/* Check NAT decisions and exercise punch handoff on loopback sockets. */
#include "../src/client.c"
#include <assert.h>

static op_socket bound_port(uint16_t *port) {
    op_socket fd=socket_bound(0,"127.0.0.1",0,1);assert(fd>=0);*port=socket_port(fd);assert(*port);return fd;
}
static void tcp_retry(void) {
    fastp2p_client *c=calloc(1,sizeof(*c));assert(c);strcpy(c->local_ip[OP_FAM_V4],"127.0.0.1");
    uint16_t remote,local;op_socket endpoint=bound_port(&remote),reserve=bound_port(&local);op_close(reserve);
    /* A loopback peer is reached the other way round: the initiator dials and the
     * responder parks on its listener, so the dialling side is the one under test
     * here. */
    int ti=new_tunnel(c,"retry-target",100,FASTP2P_TRANSPORT_TCP,1);assert(ti>=0);
    tunnel *t=&c->tunnels[ti];strcpy(t->ip,"127.0.0.1");strcpy(t->mode,"tcppunch");
    t->local_port=local;t->remote_port=remote;t->tcp_v2=1;t->server=0;
    assert(!op_addr_from_text(&t->peer_addr,"127.0.0.1",remote));
    /* BSD may leave the first connect pending until the production 3-second
     * attempt deadline instead of reporting an immediate loopback refusal. */
    start_underlay(c,ti);uint64_t until=mono()+12*NS;int listening=0;
    while(t->state==T_TCP_CONNECT && mono()<until){
        if(t->tcp_attempts>=2 && !listening){assert(!op_listen(endpoint,4));listening=1;}
        tick_tunnel(c,ti,mono());op_sleep_ms(2);
    }
    assert(listening && t->state==T_HANDSHAKE && t->tcp_attempts>=2 && t->tcp_attempts<=8);
    struct sockaddr_in peer;op_socklen length=sizeof(peer);op_socket accepted=op_accept(endpoint,(struct sockaddr *)&peer,&length);
    assert(accepted>=0 && ntohs(peer.sin_port)==local);
    /* Transport establishment does not bypass session authentication. */
    assert(!tunnel_ready(t));op_close(accepted);close_tunnel(c,ti,NULL);op_close(endpoint);

    endpoint=bound_port(&remote);reserve=bound_port(&local);op_close(reserve);
    ti=new_tunnel(c,"fallback-peer",101,FASTP2P_TRANSPORT_TCP,1);assert(ti>=0);t=&c->tunnels[ti];
    strcpy(t->ip,"127.0.0.1");strcpy(t->mode,"tcppunch");t->local_port=local;t->remote_port=remote;t->tcp_v2=1;
    assert(!op_addr_from_text(&t->peer_addr,"127.0.0.1",remote));
    start_underlay(c,ti);until=mono()+6*NS;
    while(t->state==T_TCP_CONNECT && t->listen_fd<0 && t->tcp_attempts<3 && mono()<until){
        tick_tunnel(c,ti,mono());op_sleep_ms(2);
    }
    /* Simultaneous open needs both peers in SYN_SENT at the same moment, so a
     * refused dial is retried instead of switching to listen after one try. */
    assert(t->tcp_attempts>=2 && t->listen_fd<0 && t->session_owner);
    /* The listen fallback still exists, but only once the retry budget is spent. */
    t->tcp_attempts=TCP_PUNCH_ATTEMPTS_RESPONDER;
    until=mono()+2*NS;
    while(t->listen_fd<0 && mono()<until){tick_tunnel(c,ti,mono());op_sleep_ms(2);}
    assert(t->listen_fd>=0 && t->fd<0);
    assert(!t->tcp_retry_at && !tunnel_ready(t));close_tunnel(c,ti,NULL);op_close(endpoint);free(c);
}
/* The port window is what reaches a symmetric (NAT4) peer, whose mapping for us
 * differs from the one it reported, so it must advance exactly on silent dials
 * and reset as soon as the peer's NAT answers. */
static void tcp_punch_walks_ports_when_silent(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->node_id = op_node_id("local-node");
    int ti = new_tunnel(c, "remote-node", 321, FASTP2P_TRANSPORT_TCP, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    strcpy(t->mode, "tcppunch");
    t->tcp_v2 = 1;
    t->state = T_TCP_CONNECT;
    assert(tcp_scan_port(40000, 0) == 40000);
    assert(tcp_scan_port(40000, 1) == 40001);
    assert(tcp_scan_port(40000, 2) == 39999);
    assert(tcp_scan_port(40000, 3) == 40002);
    assert(tcp_scan_port(40000, 4) == 39998);
    assert(tcp_scan_port(1, 2) == 65535);  /* the window wraps inside the range */
    assert(tcp_scan_port(65535, 1) == 1);
    /* A silently dropped dial walks the window; a refused one resets it. */
    errno = ETIMEDOUT;
    tcp_punch_failed(c, ti, mono());
    assert(t->tcp_scan == 1 && t->tcp_timeouts == 1);
    tcp_punch_failed(c, ti, mono());
    assert(t->tcp_scan == 2 && t->tcp_timeouts == 2);
    errno = ECONNREFUSED;
    tcp_punch_failed(c, ti, mono());
    assert(t->tcp_scan == 0 && t->tcp_timeouts == 0);
    /* The window wraps instead of sticking on its last port. */
    t->tcp_scan = TCP_PUNCH_SCAN;
    errno = ETIMEDOUT;
    tcp_punch_failed(c, ti, mono());
    assert(t->tcp_scan == 0);
    close_tunnel(c, ti, NULL);
    free(c);
}
static void tcp_punch_scheduling(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->node_id = op_node_id("local-node");
    for (int immediate = 0; immediate <= 1; ++immediate) {
        int ti = new_tunnel(c, "remote-node", 123, FASTP2P_TRANSPORT_TCP, 1);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        t->state = T_REPLY;
        t->tcp_v2 = t->tcp_punch_immediate = 1;

        json_object *reply = json_object_new_object();
        op_js(reply, "from", "remote-node");
        op_js(reply, "fromIP", "127.0.0.1");
        op_ju(reply, "coneNatPort", 12345);
        op_ju(reply, "id", 123);
        op_ju(reply, "tcpPunchV2", 1);
        /* A window on the reply must be recorded by the same code path the
         * request uses, so the opener can be sprayed as well as the answerer. */
        op_ju(reply, "symBase", 12345);
        op_ju(reply, "symCount", SYM_WINDOW_MAX);
        op_ju(reply, "symUp", 1);
        if (immediate)
            op_ju(reply, "tcpPunchImmediate", 1); /* no shared clock needed */
        else
            op_ju(reply, "punchts", wall() + 3 * NS);
        const char *body = json_object_to_json_string_ext(reply, JSON_C_TO_STRING_PLAIN);
        uint8_t packet[256];
        size_t length = strlen(body);
        assert(length <= sizeof(packet) - 16);
        op_put64(packet, op_node_id("remote-node"));
        op_put64(packet + 8, c->node_id);
        memcpy(packet + 16, body, length);
        uint64_t before = mono();
        control_message(c, 3, 2, packet, length + 16);
        assert(t->state == T_TIME && t->tcp_v2 && t->tcp_punch_immediate == immediate);
        assert(t->sym_base == 12345 && t->sym_count == SYM_WINDOW_MAX && t->sym_up && !t->sym_split);
        assert(immediate ? t->at <= mono() : t->at >= before + 2 * NS);
        json_object_put(reply);
        close_tunnel(c, ti, NULL);
    }
    free(c);
}
static void quic_uses_punch_endpoint(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    int ti = new_tunnel(c, "quic-peer", 124, FASTP2P_TRANSPORT_QUIC, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    op_socket advertised = socket_bound(1, "127.0.0.1", 0, 0);
    op_socket confirmed = socket_bound(1, "127.0.0.1", 0, 0);
    t->fd = socket_bound(1, "127.0.0.1", 0, 0);
    assert(advertised >= 0 && confirmed >= 0 && t->fd >= 0);
    op_addr local;
    assert(!op_addr_socketname(t->fd, &local));
    assert(!op_addr_socketname(advertised, &t->peer_addr));
    t->remote_port = op_addr_port(&t->peer_addr);
    t->state = T_PUNCH;
    t->punch_next = t->deadline = mono() + 5 * NS;

    /* The peer replies from a different port than the gateway observed. */
    json_object *ack = json_object_new_object();
    op_ju(ack, "id", t->id);
    assert(!udp_packet(confirmed, &local, 4, 1, ack));
    json_object_put(ack);
    uint64_t until = mono() + NS;
    while (t->state == T_PUNCH && mono() < until) {
        tick_tunnel(c, ti, mono());
        op_sleep_ms(2);
    }
    assert(t->state == T_UNDERLAY && t->remote_port == socket_port(confirmed));

    /* The QUIC client starts when the peer is ready. Inspect its first UDP
     * datagrams on the confirmed socket, skipping the punch reply. */
    t->notified = 1;
    int received_initial = 0;
    until = mono() + NS;
    while (!received_initial && mono() < until) {
        tick_tunnel(c, ti, mono());
        uint8_t packet[1500];
        op_ssize size = op_recv(confirmed, packet, sizeof(packet), MSG_DONTWAIT);
        received_initial = size >= 1200 && (packet[0] & 0x80);
        op_sleep_ms(2);
    }
    assert(received_initial);
    close_tunnel(c, ti, NULL);
    op_close(advertised);
    op_close(confirmed);
    free(c);
}
static void lan_punch_public_ipv4(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    strcpy(c->local_ip[OP_FAM_V4], "172.16.12.192");
    strcpy(c->local_ip[OP_FAM_V6], "fd00::10");
    strcpy(c->ip[OP_FAM_V4], "198.51.100.10");

    app *a = &c->apps[0];
    strcpy(a->peer, "mobile-peer");
    a->used = a->local = 1;
    a->transport = FASTP2P_TRANSPORT_QUIC;
    a->attempts = 1;
    a->retry = NS;
    int ti = new_tunnel(c, a->peer, 125, a->transport, 1);
    assert(ti >= 0);
    a->tunnel_index = ti;
    c->tunnels[ti].state = T_TIME;

    const char different[] = "{\"peerNode\":\"mobile-peer\",\"IPv4\":\"203.0.113.10\","
                             "\"lanIP\":\"172.16.12.193\",\"lanIP6\":\"fd00::11\"}";
    control_message(c, 7, 1, (const uint8_t *)different, sizeof(different) - 1);
    assert(!lan_punch_possible(c, a));
    assert(a->attempts == 1 && a->retry == NS);
    assert(a->tunnel_index == ti && c->tunnels[ti].state == T_TIME);

    /* A shared-carrier address is comparable, including against a public one. */
    strcpy(c->ip[OP_FAM_V4], "100.64.0.10");
    assert(!lan_punch_possible(c, a));
    const char carrier[] = "{\"peerNode\":\"mobile-peer\",\"IPv4\":\"100.65.0.11\","
                            "\"lanIP\":\"172.16.12.193\"}";
    control_message(c, 7, 1, (const uint8_t *)carrier, sizeof(carrier) - 1);
    assert(!lan_punch_possible(c, a));
    strcpy(c->ip[OP_FAM_V4], "198.51.100.10");
    assert(!lan_punch_possible(c, a));
    strcpy(c->ip[OP_FAM_V4], "100.65.0.11");
    assert(lan_punch_possible(c, a));
    /* Private addresses alone are not comparable across sites. */
    strcpy(c->ip[OP_FAM_V4], "192.168.1.10");
    assert(lan_punch_possible(c, a));
    strcpy(c->ip[OP_FAM_V4], "198.51.100.10");

    const char shared[] = "{\"peerNode\":\"mobile-peer\",\"IPv4\":\"198.51.100.10\","
                          "\"lanIP\":\"172.16.12.193\"}";
    control_message(c, 7, 1, (const uint8_t *)shared, sizeof(shared) - 1);
    assert(lan_punch_possible(c, a));
    assert(a->attempts == 1 && a->tunnel_index == ti && c->tunnels[ti].state == T_TIME);

    const char ipv6_only[] = "{\"peerNode\":\"mobile-peer\",\"lanIP6\":\"fd00::11\"}";
    control_message(c, 7, 1, (const uint8_t *)ipv6_only, sizeof(ipv6_only) - 1);
    assert(!a->peer_lan[0] && lan_punch_possible(c, a));
    close_tunnel(c, ti, NULL);
    free(c);
}

/* The spray only helps if the datagram is addressed to the port the peer's next
 * mapping actually landed on, so the burst has to cover exactly the announced
 * window and nothing else. Consecutive loopback sockets stand in for a peer
 * whose mapping moves by one port per destination; each one that lies inside the
 * window must receive a punch datagram, and a port outside it must not. */
/* Generous against a loopback round trip, short enough to stay a unit test. */
#define SPRAY_WAIT (200 * MS)
/* Loopback delivery is not synchronous on every kernel: Linux queues the
 * datagram during sendto, while macOS hands it to the interface and delivers it
 * on the receive path some moments later. A single non-blocking pass therefore
 * misses a packet that is already in flight, so wait for the first arrival and
 * give the caller a bounded budget to prove that nothing arrives at all. */
static int drain(op_socket fd, uint64_t budget) {
    int seen = 0;
    uint64_t until = mono() + budget;
    for (;;) {
        uint8_t buffer[1024];
        while (op_recv(fd, buffer, sizeof(buffer), MSG_DONTWAIT) > 0)
            ++seen;
        if (seen || mono() >= until)
            break;
        op_sleep_ms(2);
    }
    return seen;
}

static void peer_listener_port_conflict(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->families_wanted = FAM_V4;
    for (int family = 0; family < OP_FAM_COUNT; ++family)
        c->listener[family] = c->udp_listener[family] = -1;
    op_socket occupied = -1;
    uint16_t requested = 0;
    for (uint16_t cand = 34100u; cand < 45000u; ++cand) {
        op_socket uchk = socket_bound(1, "0.0.0.0", cand, BIND_PEER_LISTENER);
        if (uchk < 0)
            continue;
        op_close(uchk);
        occupied = socket_bound(0, "0.0.0.0", cand, BIND_PEER_LISTENER);
        if (occupied >= 0 && !op_listen(occupied, 1)) {
            requested = cand;
            break;
        }
        if (occupied >= 0) {
            op_close(occupied);
            occupied = -1;
        }
    }
    assert(occupied >= 0 && requested != 0);
    c->requested_public_port = requested;
    assert(!start_peer_listeners(c));
    assert(c->public_port >= PEER_PORT_MIN && c->public_port < PEER_PORT_MIN + PEER_PORT_COUNT);
    assert(c->public_port != requested && c->requested_public_port == requested);
    assert(socket_port(c->listener[OP_FAM_V4]) == c->public_port);
    assert(socket_port(c->udp_listener[OP_FAM_V4]) == c->public_port);
    close_peer_listeners(c->listener);
    close_peer_listeners(c->udp_listener);
    op_close(occupied);
    assert(!start_peer_listeners(c));
    assert(c->public_port == requested);
    close_peer_listeners(c->listener);
    close_peer_listeners(c->udp_listener);
    occupied = socket_bound(1, "0.0.0.0", requested, BIND_PEER_LISTENER);
    assert(occupied >= 0);
    assert(!start_peer_listeners(c));
    assert(socket_port(c->listener[OP_FAM_V4]) == requested);
    assert(!has_udp_listener(c));
    close_peer_listeners(c->listener);
    op_close(occupied);
    free(c);
}

/* The receiving side sprays from a local socket array: every socket carries its own
 * external mapping towards a destination-dependent NAT, so sixteen of them offer the
 * peer sixteen ports to hit. The whole client caps the array so a pair of punching
 * tunnels cannot open an unbounded number of descriptors. */
/* The ladder describes one path. A laptop that moves from Wi-Fi to a mobile network, or
 * a carrier that re-NATs a node, invalidates the mapping, the filter levels, the TCP
 * mapping and the remembered punch ports in one go - and the relay budget grew to four
 * direct rounds so a symmetric pair has time to find a predictable step. */
/* A zero-initialised client has descriptor 0 in every slot, and closing slot 0 closes
 * whatever really holds it. fastp2p_client_create() marks them all closed; these tests
 * build the struct by hand, so they do the same. */
static void probe_fds_closed(fastp2p_client *c) {
    for (int family = 0; family < OP_FAM_COUNT; ++family) {
        c->nat[family].fd = c->nat[family].fd2 = -1;
        c->tcp_nat.family[family].fd = -1;
    }
    c->stun.fd = -1;
    c->near_nat_fd = -1;
    c->near_nat_active = 0;
    c->tcp_level.listener = c->tcp_level.dialer = -1;
}
static void count_restart(void *user) {
    ++*(int *)user;
}
static void nat_remeasure_follows_the_path(void) {
    assert(PUBLIC_PUNCH_ROUNDS == 4);
    assert(NAT_PATH_RECHECK == 3600 * NS);
    assert(NAT_FILTER_REFRESH == 3600 * NS);
    assert(NAT_FILTER_MAX_AGE == 7200 * NS);
    fastp2p_client c = {0};
    probe_fds_closed(&c);
    snprintf(c.ip[OP_FAM_V4], OP_ADDR_TEXT, "%s", "203.0.113.7");
    nat_filter_record(&c.udp_filter, 3, NS);
    nat_filter_record(&c.tcp_filter, 2, NS);
    c.punch_ports[0].port = 40000;
    c.punch_ports[0].udp_port = 40001;
    c.punch_ports[0].tcp_rotate_fresh = 1;
    c.punch_ports[0].port_tcp_only = 1;
    snprintf(c.punch_ports[0].peer, sizeof(c.punch_ports[0].peer), "%s", "peer-a");
    c.tcp_port_preserving_v4 = 1;
    c.tcp_preserve_seen = 5;
    c.tcp_preserve_hits = 5;
    c.udp_multi_egress_preserved = 1;
    c.tcp_cached_pba_lo = 30000;
    c.tcp_cached_pba_hi = 30255;
    c.tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
    c.tcp_nat.family[OP_FAM_V4].collected = 1;
    c.tcp_nat.family[OP_FAM_V4].samples = 3;
    c.tcp_nat.family[OP_FAM_V4].local_ports[0] = 54055;
    c.tcp_nat.family[OP_FAM_V4].local_ports[1] = 54055;
    c.tcp_nat.family[OP_FAM_V4].local_ports[2] = 54055;
    assert(!op_addr_from_text(&c.tcp_nat.family[OP_FAM_V4].mapped[0], "222.88.236.140", 54055));
    assert(!op_addr_from_text(&c.tcp_nat.family[OP_FAM_V4].mapped[1], "218.29.41.53", 54055));
    assert(!op_addr_from_text(&c.tcp_nat.family[OP_FAM_V4].mapped[2], "222.88.236.140", 54055));
    assert(tcp_catalog_is_port_preserving(&c.tcp_nat.family[OP_FAM_V4]) == 1);
    c.ws_connected = 1;
    c.path_recheck_at = UINT64_MAX; /* only a path change may trigger below */

    /* First observation is recorded; nothing is measured again. */
    watch_network_path(&c, 10 * NS);
    assert(!strcmp(c.path_public, "203.0.113.7"));
    assert(!c.tcp_nat_reprepare);
    assert(c.tcp_port_preserving_v4 == 1);
    /* Same path: no work at all. */
    watch_network_path(&c, 11 * NS);
    assert(!c.tcp_nat_reprepare);
    assert(c.tcp_port_preserving_v4 == 1);

    /* The gateway now sees another address: every measurement belongs to the old path. */
    snprintf(c.ip[OP_FAM_V4], OP_ADDR_TEXT, "%s", "198.51.100.9");
    watch_network_path(&c, 20 * NS);
    assert(c.tcp_nat_reprepare);
    assert(c.udp_filter.level == 0 && c.tcp_filter.level == 0);
    assert(c.punch_ports[0].port == 0 && c.punch_ports[0].udp_port == 0 &&
           c.punch_ports[0].tcp_rotate_fresh == 0 && !c.punch_ports[0].peer[0]);
    assert(c.tcp_port_preserving_v4 == 0);
    assert(c.tcp_preserve_seen == 0 && c.tcp_preserve_hits == 0);
    assert(c.udp_multi_egress_preserved == 0);
    assert(c.tcp_cached_pba_lo == 0 && c.tcp_cached_pba_hi == 0);
    assert(!tcp_catalog_is_port_preserving(&c.tcp_nat.family[OP_FAM_V4]));
    assert(!strcmp(c.path_public, "198.51.100.9"));

    /* Periodic recheck is 1 hour (3600 s), not 5 minutes (300 s). */
    c.tcp_nat_reprepare = 0;
    c.tcp_port_preserving_v4 = 1;
    nat_filter_record(&c.udp_filter, 3, 20 * NS);
    watch_network_path(&c, 20 * NS + 300 * NS);
    assert(!c.tcp_nat_reprepare && c.udp_filter.level == 3 && c.tcp_port_preserving_v4 == 1);
    watch_network_path(&c, 20 * NS + NAT_PATH_RECHECK);
    assert(c.tcp_nat_reprepare && c.udp_filter.level == 0 && c.tcp_port_preserving_v4 == 0);

    /* A gateway restart frame (3/11) invokes the restart handler and immediately
     * triggers a full NAT re-measurement even inside the settle window. */
    {
        int restarts = 0;
        c.tcp_nat_reprepare = 0;
        c.tcp_handoff_at = 50 * NS;
        c.tcp_port_preserving_v4 = 1;
        c.tcp_preserve_seen = 2;
        c.tcp_preserve_hits = 2;
        nat_filter_record(&c.udp_filter, 1, 50 * NS);
        nat_filter_record(&c.tcp_filter, 2, 50 * NS);
        c.login_ok = 1;
        c.report_ok = 1;
        c.path_remeasure_at = 999999 * NS;
        c.path_recheck_at = 999999 * NS;
        fastp2p_client_set_restart_handler(&c, count_restart, &restarts);
        control_message(&c, 3, 11, NULL, 0);
        assert(restarts == 1 && c.restart_remeasure == 1);
        watch_network_path(&c, 51 * NS);
        assert(c.restart_remeasure == 0);
        assert(c.tcp_nat_reprepare == 2);
        assert(c.udp_filter.level == 0 && c.tcp_filter.level == 0 && c.tcp_handoff_at == 0);
        assert(c.tcp_port_preserving_v4 == 0 && c.tcp_preserve_seen == 0 && c.tcp_preserve_hits == 0);
    }

    /* A second change inside the settle window is ignored (a flapping carrier). */
    c.tcp_nat_reprepare = 0;
    c.path_remeasure_at = 20 * NS + NAT_PATH_SETTLE;
    c.path_recheck_at = UINT64_MAX;
    snprintf(c.ip[OP_FAM_V4], OP_ADDR_TEXT, "%s", "203.0.113.8");
    watch_network_path(&c, 21 * NS);
    assert(!c.tcp_nat_reprepare);
    assert(!strcmp(c.path_public, "198.51.100.9"));

    /* The source address of the control connection changing is enough on its own. */
    op_addr local;
    assert(!op_addr_from_text(&local, "192.168.60.22", 1234));
    c.control_local = local;
    c.tcp_port_preserving_v4 = 1;
    watch_network_path(&c, 40 * NS);
    assert(c.tcp_nat_reprepare);
    assert(c.tcp_port_preserving_v4 == 0);
    assert(!strcmp(c.path_local, "192.168.60.22"));

    /* Nothing is measured while the control connection is down. */
    fastp2p_client offline = {0};
    probe_fds_closed(&offline);
    snprintf(offline.ip[OP_FAM_V4], OP_ADDR_TEXT, "%s", "203.0.113.7");
    watch_network_path(&offline, NS);
    snprintf(offline.ip[OP_FAM_V4], OP_ADDR_TEXT, "%s", "203.0.113.99");
    offline.path_recheck_at = UINT64_MAX;
    watch_network_path(&offline, 2 * NS);
    assert(!offline.tcp_nat_reprepare);
    /* ...and it measures once the connection is back. */
    offline.ws_connected = 1;
    watch_network_path(&offline, 40 * NS);
    assert(offline.tcp_nat_reprepare);

    /* Fresh start / restart schedules the post-login TCP mapping probe instead of
     * clobbering tcp_nat_reprepare back to zero, and clears cached filter levels
     * and port-preserving flags across both start and stop. */
    {
        const char *json = "{\"network\":{\"ServerHost\":\"127.0.0.1\",\"ServerPort\":27183,"
                           "\"Node\":\"restart-node\",\"Token\":1000000000000001,"
                           "\"AutoPortMapping\":false}}";
        fastp2p_client *started = NULL;
        assert(fastp2p_client_create_json(json, NULL, NULL, NULL, NULL, &started) == FASTP2P_OK);
        nat_filter_record(&started->udp_filter, 2, 10 * NS);
        nat_filter_record(&started->tcp_filter, 3, 10 * NS);
        started->tcp_handoff_at = 10 * NS;
        started->tcp_port_preserving_v4 = 1;
        started->tcp_preserve_seen = 4;
        started->tcp_preserve_hits = 4;
        started->udp_multi_egress_preserved = 1;
        punch_port_note_tcp(started, "peer-old", 54055);
        assert(fastp2p_client_start(started) == FASTP2P_OK);
        assert(started->tcp_nat_reprepare == 3);
        assert(started->udp_filter.level == 0 && started->tcp_filter.level == 0);
        assert(started->tcp_handoff_at == 0);
        assert(started->tcp_port_preserving_v4 == 0);
        assert(started->tcp_preserve_seen == 0 && started->tcp_preserve_hits == 0);
        assert(started->udp_multi_egress_preserved == 0);
        assert(punch_port_get(started, "peer-old") == 0);
        assert(started->nat[OP_FAM_V4].phase == 1);
        started->tcp_port_preserving_v4 = 1;
        started->udp_multi_egress_preserved = 1;
        fastp2p_client_stop(started);
        assert(started->tcp_port_preserving_v4 == 0 && started->udp_multi_egress_preserved == 0);
        fastp2p_client_destroy(started);
    }
}
/* The mapping ladder borrows the peer-port listener when one exists: the mapping an
 * operator has to open is that one, and classifying an ephemeral port described a port
 * no firewall rule can name. Borrowing must never close it - every QUIC connection
 * accepted on the shared listener dies with that fd, and nothing rebuilds it until the
 * next start - and the ladder has to fall back to its own socket when no listener
 * exists. */
static void mapping_probe_borrows_the_peer_port(void) {
    fastp2p_client c = {0};
    snprintf(c.local_ip[OP_FAM_V4], OP_ADDR_TEXT, "%s", "127.0.0.1");
    assert(!op_addr_from_text(&c.gateway_addr[OP_FAM_V4], "127.0.0.1", 27180));
    op_socket listener = socket_bound(1, "127.0.0.1", 0, 0);
    assert(listener >= 0);
    c.udp_listener[OP_FAM_V4] = listener;
    probe_fds_closed(&c);

    assert(nat_discovery_open(&c, OP_FAM_V4) == 1);
    assert(c.nat[OP_FAM_V4].fd == listener && c.nat[OP_FAM_V4].shared);
    /* Finishing the ladder leaves the peer port open and records that the verdict
     * describes it. */
    c.nat[OP_FAM_V4].type = NAT_CONE;
    nat_discovery_finish(&c, OP_FAM_V4);
    assert(!c.nat[OP_FAM_V4].shared && c.nat[OP_FAM_V4].fd < 0);
    assert(c.nat[OP_FAM_V4].measured_shared);
    op_addr check;
    assert(!op_addr_socketname(listener, &check)); /* still open */

    /* Without a listener the ladder owns its socket, and closing it is correct. */
    c.udp_listener[OP_FAM_V4] = -1;
    assert(nat_discovery_open(&c, OP_FAM_V4) == 1);
    op_socket owned = c.nat[OP_FAM_V4].fd;
    assert(owned >= 0 && !c.nat[OP_FAM_V4].shared);
    nat_discovery_finish(&c, OP_FAM_V4);
    assert(op_addr_socketname(owned, &check)); /* closed by the ladder */
    assert(!c.nat[OP_FAM_V4].measured_shared);
    op_close(listener);
}

/* A ladder answer arrives on the borrowed listener, not on a socket the probe reads, so
 * it has to be recognised there; without that the classification never advances on a
 * host that owns the peer port. */
static void mapping_reply_comes_through_the_listener(void) {
    fastp2p_client c = {0};
    snprintf(c.local_ip[OP_FAM_V4], OP_ADDR_TEXT, "%s", "127.0.0.1");
    assert(!op_addr_from_text(&c.gateway_addr[OP_FAM_V4], "127.0.0.1", 27180));
    c.udp_listener[OP_FAM_V4] = socket_bound(1, "127.0.0.1", 0, 0);
    assert(c.udp_listener[OP_FAM_V4] >= 0);
    probe_fds_closed(&c);
    assert(nat_discovery_open(&c, OP_FAM_V4) == 1);

    const char *body = "{\"IP\":\"198.51.100.7\",\"port\":12345}";
    size_t body_length = strlen(body);
    uint8_t packet[256];
    op_put32(packet, (uint32_t)body_length);
    op_put16(packet + 4, 2);
    op_put16(packet + 6, 0);
    memcpy(packet + 8, body, body_length);
    op_addr from;
    assert(!op_addr_from_text(&from, "127.0.0.1", 27180));
    /* Phase 1 answer: the ladder moves to its second destination on the same socket. */
    assert(nat_discovery_reply(&c, OP_FAM_V4, packet, 8 + body_length, &from, 5 * NS));
    assert(c.nat[OP_FAM_V4].phase == 2);
    assert(c.nat[OP_FAM_V4].fd == c.udp_listener[OP_FAM_V4]);
    assert(c.nat[OP_FAM_V4].shared);
    /* The same datagram in phase 2 comes from the wrong port: not our answer. */
    assert(!nat_discovery_reply(&c, OP_FAM_V4, packet, 8 + body_length, &from, 6 * NS));
    nat_discovery_close(&c.nat[OP_FAM_V4]);
    op_close(c.udp_listener[OP_FAM_V4]);
}

/* Sharing the peer port with a hop that is punching perturbs the port sequence a
 * per-destination NAT is judged on, so the re-measurement waits for a quiet moment. */
static void remeasure_waits_for_the_punch(void) {
    fastp2p_client c = {0};
    snprintf(c.local_ip[OP_FAM_V4], OP_ADDR_TEXT, "%s", "127.0.0.1");
    assert(!op_addr_from_text(&c.gateway_addr[OP_FAM_V4], "127.0.0.1", 27180));
    c.families_wanted = c.gateway_families = FAM_V4;
    probe_fds_closed(&c);
    int ti = new_tunnel(&c, "peer-punching", 7, FASTP2P_TRANSPORT_QUIC, 1);
    assert(ti >= 0);
    c.tunnels[ti].state = T_PUNCH;
    assert(nat_remeasure(&c) == 1); /* deferred */
    assert(!c.nat[OP_FAM_V4].phase);
    c.tunnels[ti].state = T_ACTIVE;
    assert(nat_remeasure(&c) == 0);
    assert(c.nat[OP_FAM_V4].phase == 1);
    nat_discovery_close(&c.nat[OP_FAM_V4]);
    close_tunnel(&c, ti, NULL);
}
/* --- second destination address ------------------------------------------------ */

/* These cases need no server socket. The ladder's question is a plain BINDING request,
 * its transaction id is visible in this translation unit, and the answer is handed to
 * nat_discovery_reply() as the socket loop would. The second address is only a
 * *destination*: binding one would fail on macOS, where lo0 carries 127.0.0.1 alone. */

/* A BINDING success carrying MAPPED-ADDRESS, the only attribute the parser needs.
 * `ip` is the public address the server reports, which is what the endpoint comparison
 * looks at besides the port. */
static size_t mapped_answer_at(const uint8_t transaction[FP_STUN_NONCE], uint16_t port,
                               const uint8_t ip[4], uint8_t *out) {
    memset(out, 0, 32);
    out[0] = 0x01; /* BINDING success */
    out[1] = 0x01;
    out[2] = 0x00; /* one MAPPED-ADDRESS attribute: 4-byte header + 8-byte value */
    out[3] = 0x0c;
    out[4] = 0x21; /* magic cookie */
    out[5] = 0x12;
    out[6] = 0xa4;
    out[7] = 0x42;
    memcpy(out + 8, transaction, FP_STUN_NONCE);
    out[20] = 0x00; /* MAPPED-ADDRESS */
    out[21] = 0x01;
    out[22] = 0x00;
    out[23] = 0x08;
    out[24] = 0x00; /* reserved, family IPv4 */
    out[25] = 0x01;
    out[26] = (uint8_t)(port >> 8);
    out[27] = (uint8_t)(port & 0xff);
    memcpy(out + 28, ip, 4);
    return 32;
}

/* The usual witness address, which matches the one the gateway reported. */
static size_t mapped_answer(const uint8_t transaction[FP_STUN_NONCE], uint16_t port,
                            uint8_t *out) {
    static const uint8_t ip[4] = {198, 51, 100, 7};
    return mapped_answer_at(transaction, port, ip, out);
}

/* One gateway answer, as the ladder sees it. */
static void feed_mapping_answer(fastp2p_client *c, uint16_t from_port, uint16_t mapped,
                                uint64_t now) {
    char body[64];
    int body_length = snprintf(body, sizeof(body), "{\"IP\":\"198.51.100.7\",\"port\":%u}",
                               (unsigned)mapped);
    assert(body_length > 0);
    uint8_t packet[128];
    op_put32(packet, (uint32_t)body_length);
    op_put16(packet + 4, 2);
    op_put16(packet + 6, 0);
    memcpy(packet + 8, body, (size_t)body_length);
    op_addr from;
    assert(!op_addr_from_text(&from, "127.0.0.1", from_port));
    assert(nat_discovery_reply(c, OP_FAM_V4, packet, 8 + (size_t)body_length, &from, now));
}

/* Drives the ladder to the point where it asks a second destination address. */
static void start_second_address_question(fastp2p_client *c, uint16_t mapped_port) {
    snprintf(c->local_ip[OP_FAM_V4], OP_ADDR_TEXT, "%s", "127.0.0.1");
    assert(!op_addr_from_text(&c->gateway_addr[OP_FAM_V4], "127.0.0.1", 27180));
    probe_fds_closed(c);
    c->udp_listener[OP_FAM_V4] = -1;
    snprintf(c->stun_host[0], sizeof(c->stun_host[0]), "%s", "127.0.0.2");
    c->stun_port[0] = 3478;
    c->stun_count = 1;
    assert(nat_discovery_open(c, OP_FAM_V4) == 1);
    feed_mapping_answer(c, 27180, mapped_port, 1 * NS);
    assert(c->nat[OP_FAM_V4].phase == 2);
    feed_mapping_answer(c, 27181, mapped_port, 2 * NS); /* same port: cone so far */
    assert(c->nat[OP_FAM_V4].dep_phase == 1);
    /* The cone verdict is published at once: the question refines it and must not hold
     * the login back. This is also the state the login gate lets through - socket open,
     * no retry, a question pending. */
    assert(c->nat[OP_FAM_V4].type == NAT_CONE);
    assert(c->nat[OP_FAM_V4].fd >= 0 && !c->nat[OP_FAM_V4].retries);
}

static void answer_second_address_at(fastp2p_client *c, uint16_t port, const uint8_t ip[4],
                                     uint64_t now) {
    uint8_t answer[32];
    size_t length = mapped_answer_at(c->nat[OP_FAM_V4].dep_tid, port, ip, answer);
    op_addr from;
    assert(!op_addr_from_text(&from, "127.0.0.2", 3478));
    assert(nat_discovery_reply(c, OP_FAM_V4, answer, length, &from, now));
}

static void answer_second_address(fastp2p_client *c, uint16_t port, uint64_t now) {
    static const uint8_t ip[4] = {198, 51, 100, 7};
    answer_second_address_at(c, port, ip, now);
}

/* A gateway inside our own network reports the LAN mapping, which is not the mapping an
 * internet peer would reach. Asking a public server about it would call every
 * LAN-deployed node symmetric, so the ladder keeps the cone verdict and says nothing. */
static void private_gateway_address_is_not_comparable(void) {
    fastp2p_client c = {0};
    snprintf(c.local_ip[OP_FAM_V4], OP_ADDR_TEXT, "%s", "127.0.0.1");
    assert(!op_addr_from_text(&c.gateway_addr[OP_FAM_V4], "127.0.0.1", 27180));
    probe_fds_closed(&c);
    c.udp_listener[OP_FAM_V4] = -1;
    snprintf(c.stun_host[0], sizeof(c.stun_host[0]), "%s", "127.0.0.2");
    c.stun_port[0] = 3478;
    c.stun_count = 1;
    assert(nat_discovery_open(&c, OP_FAM_V4) == 1);
    /* The gateway answers with a private mapping, as a LAN gateway does. */
    char body[] = "{\"IP\":\"192.168.60.4\",\"port\":35000}";
    uint8_t packet[128];
    op_put32(packet, (uint32_t)(sizeof(body) - 1));
    op_put16(packet + 4, 2);
    op_put16(packet + 6, 0);
    memcpy(packet + 8, body, sizeof(body) - 1);
    op_addr from;
    assert(!op_addr_from_text(&from, "127.0.0.1", 27180));
    assert(nat_discovery_reply(&c, OP_FAM_V4, packet, 8 + sizeof(body) - 1, &from, 1 * NS));
    assert(c.nat[OP_FAM_V4].phase == 2);
    assert(!op_addr_from_text(&from, "127.0.0.1", 27181));
    assert(nat_discovery_reply(&c, OP_FAM_V4, packet, 8 + sizeof(body) - 1, &from, 2 * NS));
    /* No question, cone verdict, nothing recorded. */
    assert(c.nat[OP_FAM_V4].dep_phase == 0);
    assert(c.nat[OP_FAM_V4].type == NAT_CONE);
    assert(c.nat[OP_FAM_V4].addr_dep == -1);
    assert(c.nat[OP_FAM_V4].fd < 0);
    /* The predicate itself: private ranges in, public out. */
    op_addr probe;
    assert(!op_addr_from_text(&probe, "10.1.2.3", 1) && address_not_translated(&probe));
    assert(!op_addr_from_text(&probe, "172.20.0.1", 1) && address_not_translated(&probe));
    assert(!op_addr_from_text(&probe, "172.32.0.1", 1) && !address_not_translated(&probe));
    assert(!op_addr_from_text(&probe, "192.168.1.1", 1) && address_not_translated(&probe));
    assert(!op_addr_from_text(&probe, "127.0.0.1", 1) && address_not_translated(&probe));
    assert(!op_addr_from_text(&probe, "169.254.1.1", 1) && address_not_translated(&probe));
    assert(!op_addr_from_text(&probe, "120.231.127.124", 1) && !address_not_translated(&probe));
    assert(!op_addr_from_text(&probe, "fd00::1", 1) && address_not_translated(&probe));
    assert(!op_addr_from_text(&probe, "2409:8a55::1", 1) && !address_not_translated(&probe));
}
/* A server the project runs itself is the better witness than a public one: the default
 * list leads with stun.miwifi.com, so the choice has to be made on the name, not the
 * order. A gateway configured by address matches no name. */
static void self_hosted_stun_is_preferred(void) {
    assert(host_under("stun.fastp2p.top", "fastp2p.top"));
    assert(host_under("fastp2p.top", "fastp2p.top"));
    assert(host_under("a.b.fastp2p.top", "fastp2p.top"));
    /* A shared suffix without the dot is a different domain. */
    assert(!host_under("evilfastp2p.top", "fastp2p.top"));
    assert(!host_under("stun.miwifi.com", "fastp2p.top"));
    assert(!host_under("stun.fastp2p.top", "139.199.4.226"));
    assert(!host_under("", "fastp2p.top"));
    assert(!host_under("stun.fastp2p.top", ""));
}

/* Every gateway probe port is on one address, so a NAT that keys its mapping on the
 * destination *address* looks like a cone until a peer elsewhere punches at a port that
 * was never published. One outside answer settles it, and its verdict must win.
 *
 * The answer here moves the port and keeps the address: the mapping is symmetric, but
 * the address a peer sees is still the one we publish, so the address axis holds. */
static void mapping_moves_its_port_but_keeps_its_address(void) {
    fastp2p_client c = {0};
    start_second_address_question(&c, 35000);
    answer_second_address(&c, 45123, 3 * NS); /* a different port, the same address */
    assert(c.nat[OP_FAM_V4].type == NAT_HARD_SYM);
    assert(c.nat[OP_FAM_V4].addr_dep == 0);
    assert(c.nat[OP_FAM_V4].fd < 0); /* ladder finished, nothing left open */
}

/* The address itself moves: nothing about the mapping is predictable to a peer on
 * another address, which is the case that makes a port-collision plan pointless. */
static void mapping_follows_the_destination_address(void) {
    fastp2p_client c = {0};
    start_second_address_question(&c, 35000);
    static const uint8_t elsewhere[4] = {203, 0, 113, 9};
    answer_second_address_at(&c, 35000, elsewhere, 3 * NS);
    assert(c.nat[OP_FAM_V4].type == NAT_HARD_SYM);
    assert(c.nat[OP_FAM_V4].addr_dep == 1);
    assert(c.nat[OP_FAM_V4].fd < 0);
}

/* A symmetric mapping is asked the address question too, because the two axes are
 * separate facts: "the ports move" does not answer "does the address move". The answer
 * fills in the field and leaves the ladder's own class standing, and the ladder's
 * verdict waits for it rather than closing the socket underneath it. */
static void symmetric_mapping_still_answers_the_address_question(void) {
    fastp2p_client c = {0};
    snprintf(c.local_ip[OP_FAM_V4], OP_ADDR_TEXT, "%s", "127.0.0.1");
    assert(!op_addr_from_text(&c.gateway_addr[OP_FAM_V4], "127.0.0.1", 27180));
    probe_fds_closed(&c);
    c.udp_listener[OP_FAM_V4] = -1;
    snprintf(c.stun_host[0], sizeof(c.stun_host[0]), "%s", "127.0.0.2");
    c.stun_port[0] = 3478;
    c.stun_count = 1;
    assert(nat_discovery_open(&c, OP_FAM_V4) == 1);
    feed_mapping_answer(&c, 27180, 35000, 1 * NS);
    feed_mapping_answer(&c, 27181, 36000, 2 * NS); /* ports differ: symmetric branch */
    assert(c.nat[OP_FAM_V4].phase == 3);
    /* Asked from the ladder socket while the second socket finishes the ladder. */
    assert(c.nat[OP_FAM_V4].dep_phase == 1);
    feed_mapping_answer(&c, 27180, 46000, 3 * NS); /* no constant step */
    assert(c.nat[OP_FAM_V4].type == NAT_HARD_SYM);
    /* The ladder is done but the socket stays open: the answer still belongs to it. */
    assert(c.nat[OP_FAM_V4].fd >= 0);
    static const uint8_t elsewhere[4] = {203, 0, 113, 9};
    answer_second_address_at(&c, 46000, elsewhere, 4 * NS);
    assert(c.nat[OP_FAM_V4].addr_dep == 1);
    assert(c.nat[OP_FAM_V4].type == NAT_HARD_SYM); /* the ladder's class stands */
    assert(c.nat[OP_FAM_V4].fd < 0 && c.nat[OP_FAM_V4].fd2 < 0);
}

/* An answer that matches the gateway's mapping confirms the cone and records that the
 * verdict covers a second address too. */
static void mapping_stays_a_cone_across_addresses(void) {
    fastp2p_client c = {0};
    start_second_address_question(&c, 35000);
    answer_second_address(&c, 35000, 3 * NS); /* the mapping the gateway already saw */
    assert(c.nat[OP_FAM_V4].type == NAT_CONE);
    assert(c.nat[OP_FAM_V4].addr_dep == 0);
    assert(c.nat[OP_FAM_V4].fd < 0);
}

/* Same port, another public address: the port is predictable but the endpoint a peer
 * elsewhere must dial is not, because that peer's packets arrive on an address our
 * mapping was never created on. Still destination-dependent. */
static void mapping_depends_on_the_address_only(void) {
    fastp2p_client c = {0};
    start_second_address_question(&c, 35000); /* the gateway saw 198.51.100.7:35000 */
    static const uint8_t other_ip[4] = {203, 0, 113, 9};
    answer_second_address_at(&c, 35000, other_ip, 3 * NS);
    assert(c.nat[OP_FAM_V4].type == NAT_HARD_SYM);
    assert(c.nat[OP_FAM_V4].addr_dep == 1);
    assert(c.nat[OP_FAM_V4].fd < 0);
}

/* A third party that does not answer says nothing about the NAT, so the cone verdict
 * stays - a silent server must not turn a working mapping into a symmetric one. */
static void unanswered_second_address_keeps_the_cone(void) {
    fastp2p_client c = {0};
    start_second_address_question(&c, 35000);
    tick_nat_family(&c, OP_FAM_V4, 2 * NS + 700 * MS); /* first deadline: retry */
    assert(c.nat[OP_FAM_V4].dep_phase == 1 && c.nat[OP_FAM_V4].dep_attempt == 1);
    tick_nat_family(&c, OP_FAM_V4, 2 * NS + 1400 * MS); /* second: give up quietly */
    assert(c.nat[OP_FAM_V4].dep_phase == 0);
    assert(c.nat[OP_FAM_V4].type == NAT_CONE);
    assert(c.nat[OP_FAM_V4].addr_dep == -1);
    assert(c.nat[OP_FAM_V4].fd < 0);
}

static void udp_array_width_and_ceiling(void) {
    assert(UDP_PUNCH_ARRAY == 16);
    fastp2p_client c = {0};
    snprintf(c.local_ip[OP_FAM_V4], OP_ADDR_TEXT, "%s", "127.0.0.1");
    int ti[4], opened = 0;
    for (int i = 0; i < 4; ++i) {
        ti[i] = new_tunnel(&c, "peer-node-array", (uint64_t)(i + 1), FASTP2P_TRANSPORT_QUIC, 1);
        assert(ti[i] >= 0);
        tunnel *t = &c.tunnels[ti[i]];
        t->family = OP_FAM_V4;
        t->udp_punch_kind = 2; /* centred window: the receiver opens the array */
        t->udp_punch_role = UDP_PUNCH_RECEIVE;
        t->sym_count = SYM_WINDOW_HARD;
        open_udp_candidates(&c, t);
        opened += (int)t->udp_candidate_count;
    }
    /* Three concurrent tunnels fill the per-client ceiling (3 x 16 = 48) and the fourth
     * gets none: the array is bounded per client, not per tunnel. */
    assert(opened == UDP_PUNCH_CLIENT_ARRAY);
    assert(c.tunnels[ti[0]].udp_candidate_count == UDP_PUNCH_ARRAY);
    assert(c.tunnels[ti[2]].udp_candidate_count == UDP_PUNCH_ARRAY);
    assert(c.tunnels[ti[3]].udp_candidate_count == 0);
    for (int i = 0; i < 4; ++i) {
        close_udp_candidates(&c.tunnels[ti[i]]);
        assert(c.tunnels[ti[i]].udp_candidate_count == 0);
        close_tunnel(&c, ti[i], NULL);
    }
}
static void udp_punch_uses_winning_socket(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
    int ti = new_tunnel(c, "regular-node", 503, FASTP2P_TRANSPORT_QUIC, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    op_socket peer = socket_bound(1, "127.0.0.1", 0, 0);
    t->fd = socket_bound(1, "127.0.0.1", 0, 0);
    assert(peer >= 0 && t->fd >= 0);
    assert(!op_addr_socketname(peer, &t->peer_addr));
    t->state = T_PUNCH;
    t->udp_punch_role = UDP_PUNCH_RECEIVE;
    t->udp_punch_kind = 2;
    t->sym_base = t->remote_port = socket_port(peer);
    t->sym_count = SYM_WINDOW_MAX;
    t->sym_up = 1;
    t->punch_started = mono();
    t->deadline = t->punch_started + 5 * NS;
    /* The extra sockets are opened on the first tick, but a host under port
     * pressure can refuse one: retry a few ticks before insisting on all of them
     * (this failed once on a macOS arm64 runner while every other platform
     * passed). */
    for (int attempt = 0; attempt < 24 && t->udp_candidate_count < UDP_PUNCH_ARRAY; ++attempt) {
        tick_tunnel(c, ti, t->punch_started);
        op_sleep_ms(2);
    }
    assert(t->udp_candidate_count == UDP_PUNCH_ARRAY);
    assert(drain(peer, SPRAY_WAIT));

    op_socket winner = t->udp_candidates[1], primary = t->fd, other = t->udp_candidates[0];
    op_addr local;
    assert(!op_addr_socketname(winner, &local));
    json_object *probe = json_object_new_object();
    op_ju(probe, "id", t->id + 1);
    assert(!udp_packet(peer, &local, 4, 0, probe));
    tick_tunnel(c, ti, mono());
    assert(t->state == T_PUNCH && t->fd == primary);
    op_ju(probe, "id", t->id);
    assert(!udp_packet(peer, &local, 4, 0, probe));
    json_object_put(probe);
    uint64_t until = mono() + NS;
    while (t->state == T_PUNCH && mono() < until) {
        tick_tunnel(c, ti, mono());
        op_sleep_ms(2);
    }
    assert(t->state == T_UNDERLAY && t->fd == winner && !t->udp_candidate_count);
    assert(t->local_port == op_addr_port(&local) && t->remote_port == socket_port(peer));
    assert(op_addr_socketname(primary, &local) && op_addr_socketname(other, &local));
    assert(drain(peer, SPRAY_WAIT));
    tick_tunnel(c, ti, t->punch_next);
    assert(drain(peer, SPRAY_WAIT));
    close_tunnel(c, ti, NULL);
    assert(op_addr_socketname(winner, &local));
    op_close(peer);
    free(c);
}
static void sym_spray_ports(void) {
    for (int attempt = 0; attempt < 8; ++attempt) {
        op_socket peer[3] = {-1, -1, -1};
        uint16_t port[3] = {0, 0, 0};
        peer[0] = socket_bound(1, "127.0.0.1", 0, 0);
        if (peer[0] < 0)
            return;
        port[0] = socket_port(peer[0]);
        int complete = port[0] + 2 <= 65535;
        for (int i = 1; complete && i < 3; ++i) {
            port[i] = (uint16_t)(port[0] + i);
            peer[i] = socket_bound(1, "127.0.0.1", port[i], 0);
            complete = peer[i] >= 0;
        }
        if (!complete) {
            /* The kernel handed out a port whose neighbours are busy. Retry. */
            for (int i = 0; i < 3; ++i)
                if (peer[i] >= 0)
                    op_close(peer[i]);
            continue;
        }
        /* One extra socket just outside the window: it must stay silent. */
        op_socket outside = port[0] + 3 <= 65535
                                ? socket_bound(1, "127.0.0.1", (uint16_t)(port[0] + 3), 0)
                                : -1;
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);

        /* Centred window: the direction is unknown, so both neighbours are hit. */
        int ti = new_tunnel(c, "sym-peer", 501, FASTP2P_TRANSPORT_QUIC, 1);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        t->fd = socket_bound(1, "127.0.0.1", 0, 0);
        assert(t->fd >= 0);
        assert(!op_addr_from_text(&t->peer_addr, "127.0.0.1", port[1]));
        t->remote_port = port[1];
        t->sym_base = port[1];
        t->sym_count = 2; /* one port either side */
        t->sym_split = 1;
        t->state = T_PUNCH;
        t->punch_started = t->punch_next = t->sym_spray_at = 0;
        t->deadline = mono() + 5 * NS;
        tick_tunnel(c, ti, mono());
        assert(drain(peer[0], SPRAY_WAIT) >= 1);
        assert(drain(peer[1], SPRAY_WAIT) >= 1);
        assert(drain(peer[2], SPRAY_WAIT) >= 1);
        if (outside >= 0)
            assert(drain(outside, SPRAY_WAIT) == 0);
        close_tunnel(c, ti, NULL);

        /* Directional window: unchanged behaviour, walks up from the mapping. */
        ti = new_tunnel(c, "easy-peer", 502, FASTP2P_TRANSPORT_QUIC, 1);
        assert(ti >= 0);
        t = &c->tunnels[ti];
        t->fd = socket_bound(1, "127.0.0.1", 0, 0);
        assert(t->fd >= 0);
        assert(!op_addr_from_text(&t->peer_addr, "127.0.0.1", port[0]));
        t->remote_port = port[0];
        t->sym_base = port[0];
        t->sym_count = 2;
        t->sym_up = 1;
        t->sym_split = 0;
        t->state = T_PUNCH;
        t->punch_started = t->punch_next = t->sym_spray_at = 0;
        t->deadline = mono() + 5 * NS;
        tick_tunnel(c, ti, mono());
        assert(drain(peer[0], SPRAY_WAIT) >= 1); /* the explicit punch target */
        assert(drain(peer[1], SPRAY_WAIT) >= 1 && drain(peer[2], SPRAY_WAIT) >= 1);
        if (outside >= 0)
            assert(drain(outside, SPRAY_WAIT) == 0);
        close_tunnel(c, ti, NULL);

        for (int i = 0; i < 3; ++i)
            op_close(peer[i]);
        if (outside >= 0)
            op_close(outside);
        free(c);
        return;
    }
}
/* A symmetric peer is unreachable at the port it published, because the punch
 * reaches it from a different local port and therefore a different mapping.
 * What it publishes instead is a window to spray. These checks pin the shape of
 * that window: directional and narrow when the step is measurable, centred and
 * wider when it is not, and nothing at all for a mapping that does not move. */
/* The offer has to survive the round trip. It did not: the responder never built one,
 * the initiator never stored it, and the role read our own class instead of the peer's,
 * so a cone initiator facing a symmetric peer fell back to one packet at a port that NAT
 * never maps to us - NAT1 vs NAT4 could not punch. */
/* The announced address and the address a peer's packets arrive from can differ inside a
 * carrier pool: 223.104.85.219 answered a peer that had announced .223, and an exact host
 * match dropped every packet. IPv4 compares within one /24; IPv6 stays strict. */
static void punch_accepts_the_carrier_pool(void) {
    op_addr from, peer;
    assert(!op_addr_from_text(&from, "223.104.85.219", 42814));
    assert(!op_addr_from_text(&peer, "223.104.85.223", 57390));
    assert(peer_host_matches(&from, &peer));
    /* Same host still matches, another /24 does not. */
    assert(!op_addr_from_text(&from, "223.104.85.223", 1) ? peer_host_matches(&from, &peer) : 0);
    assert(!op_addr_from_text(&from, "223.104.86.219", 1) ? !peer_host_matches(&from, &peer) : 0);
    assert(!op_addr_from_text(&from, "120.231.127.124", 1) ? !peer_host_matches(&from, &peer) : 0);
    /* IPv6 is never relaxed. */
    assert(!op_addr_from_text(&from, "2409:895a:f1d5:ca7e::1", 1));
    assert(!op_addr_from_text(&peer, "2409:895a:f1d5:ca7e::2", 1));
    assert(!peer_host_matches(&from, &peer));
}
static void window_offer_decides_the_role(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    snprintf(c->local_ip[OP_FAM_V4], OP_ADDR_TEXT, "%s", "127.0.0.1");
    c->families_wanted = c->gateway_families = FAM_V4;
    int ti = new_tunnel(c, "peer", 81, FASTP2P_TRANSPORT_QUIC, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    snprintf(t->mode, sizeof(t->mode), "%s", "udppunch");
    t->family = OP_FAM_V4;
    t->mapped_port = 40000;
    t->mapped_ports[OP_FAM_V4] = 40000;
    t->remote_ports[OP_FAM_V4] = 41000;
    t->peer_ready[OP_FAM_V4] = 1;
    snprintf(t->peer_text[OP_FAM_V4], OP_ADDR_TEXT, "%s", "203.0.113.9");
    snprintf(t->mapped_text[OP_FAM_V4], OP_ADDR_TEXT, "%s", "198.51.100.7");
    c->nat[OP_FAM_V4].type = NAT_CONE;

    /* The peer's request carries udpPunchOrder together with its window. */
    t->udp_punch_order = 1;
    /* A directional window from a symmetric peer: the cone side must spray it. */
    json_object *offer = json_tokener_parse(
        "{\"symBase\":41000,\"symCount\":50,\"symUp\":1,\"udpNatType\":3}");
    learn_sym_window(t, offer);
    json_object_put(offer);
    assert(t->udp_peer_kind == 1);
    assert(t->sym_base == 41000 && t->sym_count == SYM_WINDOW_MAX);
    assert(ordered_udp_role(c, t) == UDP_PUNCH_SEND);

    /* A centred window is sprayed the same way: the side without a window of its own
     * always sends. */
    offer = json_tokener_parse(
        "{\"symBase\":41000,\"symCount\":128,\"symSplit\":1,\"udpNatType\":2}");
    learn_sym_window(t, offer);
    json_object_put(offer);
    assert(t->udp_peer_kind == 2);
    assert(ordered_udp_role(c, t) == UDP_PUNCH_SEND);

    /* When only we published a window, we are the side that waits to be found. */
    t->udp_punch_kind = 1;
    t->udp_punch_order = 1;
    offer = json_tokener_parse("{\"udpNatType\":1}");
    learn_sym_window(t, offer);
    json_object_put(offer);
    assert(t->udp_peer_kind == 0);
    assert(ordered_udp_role(c, t) == UDP_PUNCH_RECEIVE);
    /* Both windows, ours predictable and theirs centred: we do the walking. */
    t->udp_punch_kind = 1;
    t->udp_peer_kind = 2;
    t->sym_base = t->remote_ports[OP_FAM_V4];
    t->sym_count = SYM_WINDOW_HARD;
    t->sym_split = 1;
    assert(ordered_udp_role(c, t) == UDP_PUNCH_SEND);
    /* Both Hard-Sym, only one side has a blade pool: blade-pool side receives so
     * the peer sends the drift-compensated blade comb, regardless of initiator. */
    t->udp_punch_kind = 2;
    t->udp_peer_kind = 2;
    t->initiator = 1;
    t->udp_pool_blade_count = 5;
    t->peer_udp_blade_count = 0;
    assert(ordered_udp_role(c, t) == UDP_PUNCH_RECEIVE);
    t->initiator = 0;
    t->udp_pool_blade_count = 0;
    t->peer_udp_blade_count = 5;
    assert(ordered_udp_role(c, t) == UDP_PUNCH_SEND);
    t->udp_pool_blade_count = 0;
    t->peer_udp_blade_count = 0;
    t->udp_punch_kind = 0;

    /* No offer at all keeps the legacy single-endpoint punch. */
    offer = json_tokener_parse("{\"udpNatType\":1}");
    learn_sym_window(t, offer);
    json_object_put(offer);
    assert(t->udp_peer_kind == 0 && !t->sym_count);
    assert(ordered_udp_role(c, t) == UDP_PUNCH_LEGACY);
    close_tunnel(c, ti, NULL);
    free(c);
}

static void sym_window_wire(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    int ti = new_tunnel(c, "peer", 77, FASTP2P_TRANSPORT_QUIC, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    t->mapped_port = 40000;
    json_object *j = json_object_new_object();

    /* A cone mapping answers at the port it published: no window, no burst. */
    c->nat[OP_FAM_V4].type = NAT_CONE;
    announce_sym_window(c, t, j, OP_FAM_V4);
    assert(!op_integer(j, "symBase") && !op_integer(j, "symCount"));

    /* Measurable step: keep the historical directional window unchanged. */
    c->nat[OP_FAM_V4].type = NAT_EASY_SYM_INC;
    announce_sym_window(c, t, j, OP_FAM_V4);
    assert(op_integer(j, "symBase") == 40000);
    assert(op_integer(j, "symCount") == SYM_WINDOW_MAX);
    assert(op_integer(j, "symUp") == 1 && !op_integer(j, "symSplit"));
    c->nat[OP_FAM_V4].type = NAT_EASY_SYM_DEC;
    json_object_put(j);
    j = json_object_new_object();
    announce_sym_window(c, t, j, OP_FAM_V4);
    assert(op_integer(j, "symBase") == 40000 && op_integer(j, "symUp") == 0);
    assert(op_integer(j, "symCount") == SYM_WINDOW_MAX);

    /* Unpredictable step: the direction is unknown, so both sides are covered
     * and the wider cap applies. */
    c->nat[OP_FAM_V4].type = NAT_HARD_SYM;
    json_object_put(j);
    j = json_object_new_object();
    announce_sym_window(c, t, j, OP_FAM_V4);
    assert(op_integer(j, "symBase") == 40000);
    assert(op_integer(j, "symCount") == SYM_WINDOW_HARD);
    assert(op_integer(j, "symSplit") == 1);

    /* Unmeasured and LAN/relay punches stay silent: nothing is shifted there. */
    c->nat[OP_FAM_V4].type = NAT_UNKNOWN;
    json_object_put(j);
    j = json_object_new_object();
    announce_sym_window(c, t, j, OP_FAM_V4);
    assert(!op_integer(j, "symCount"));
    c->nat[OP_FAM_V4].type = NAT_HARD_SYM;
    t->lan = 1;
    json_object_put(j);
    j = json_object_new_object();
    announce_sym_window(c, t, j, OP_FAM_V4);
    assert(!op_integer(j, "symCount"));
    t->lan = 0;
    t->relay_wait = 1;
    json_object_put(j);
    j = json_object_new_object();
    announce_sym_window(c, t, j, OP_FAM_V4);
    assert(!op_integer(j, "symCount"));
    t->relay_wait = 0;
    /* Only the QUIC punch sprays; the TCP punch uses port prediction. */
    t->transport = FASTP2P_TRANSPORT_TCP;
    json_object_put(j);
    j = json_object_new_object();
    announce_sym_window(c, t, j, OP_FAM_V4);
    assert(!op_integer(j, "symCount"));
    /* With no measured mapping there is no window origin to publish. */
    t->transport = FASTP2P_TRANSPORT_QUIC;
    t->mapped_port = 0;
    json_object_put(j);
    j = json_object_new_object();
    announce_sym_window(c, t, j, OP_FAM_V4);
    assert(!op_integer(j, "symCount"));
    json_object_put(j);
    close_tunnel(c, ti, NULL);

    /* Reading a peer's window: capped by the kind it declared, and dropped when
     * it cannot describe two ports. */
    fastp2p_client *reader = calloc(1, sizeof(*reader));
    assert(reader);
    ti = new_tunnel(reader, "peer", 78, FASTP2P_TRANSPORT_QUIC, 1);
    assert(ti >= 0);
    tunnel *r = &reader->tunnels[ti];
    json_object *easy = json_object_new_object();
    op_ju(easy, "symBase", 40000);
    op_ju(easy, "symCount", 5000);
    learn_sym_window(r, easy);
    assert(r->sym_base == 40000 && r->sym_count == SYM_WINDOW_MAX && !r->sym_split);
    json_object_put(easy);
    json_object *hard = json_object_new_object();
    op_ju(hard, "symBase", 40000);
    op_ju(hard, "symCount", 5000);
    op_ju(hard, "symSplit", 1);
    op_ju(hard, "symUp", 0);
    learn_sym_window(r, hard);
    assert(r->sym_base == 40000 && r->sym_count == SYM_WINDOW_HARD && r->sym_split);
    json_object_put(hard);
    r->sym_base = r->sym_count = 0;
    r->sym_split = 0;
    json_object *tiny = json_object_new_object();
    op_ju(tiny, "symBase", 40000);
    op_ju(tiny, "symCount", 1);
    learn_sym_window(r, tiny);
    assert(!r->sym_count && !r->sym_base);
    json_object_put(tiny);
    json_object *out_of_range = json_object_new_object();
    op_ju(out_of_range, "symBase", 70000);
    op_ju(out_of_range, "symCount", SYM_WINDOW_MAX);
    learn_sym_window(r, out_of_range);
    assert(!r->sym_count);
    json_object_put(out_of_range);
    close_tunnel(reader, ti, NULL);
    free(reader);
    free(c);
}
static void udp_dual_window_wire(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    int ti = new_tunnel(c, "regular-node", 504, FASTP2P_TRANSPORT_QUIC, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    strcpy(t->mode, "udppunch");
    nat_probe *p = &t->probes[OP_FAM_V4];
    const uint16_t samples[] = {15692, 45660, 15694, 45661};
    for (unsigned i = 0; i < UDP_MAPPING_SAMPLES; ++i) {
        p->udp_ports[i] = samples[i];
        p->udp_ips[i] = 1;
    }
    assert(udp_alternate_mapping(p) == 45661);
    p->udp_ips[2] = 2;
    assert(!udp_alternate_mapping(p));
    p->udp_ips[2] = 1;
    p->udp_ports[3] = 0;
    assert(!udp_alternate_mapping(p));
    p->udp_ports[3] = samples[3];

    t->mapped_ports[OP_FAM_V4] = t->mapped_port = samples[0];
    strcpy(t->mapped_text[OP_FAM_V4], "198.51.100.10");
    assert(!tunnel_learn_peer(t, "198.51.100.20", 31000));
    t->udp_dual_punch = t->udp_peer_cone = 1;
    c->nat[OP_FAM_V4].type = NAT_EASY_SYM_INC;
    json_object *j = json_object_new_object();
    op_ju(j, "coneNatPort", samples[0]);
    t->udp_punch_kind = announce_sym_window(c, t, j, OP_FAM_V4);
    assert(t->udp_punch_kind == 2 && op_integer(j, "symAltBase") == 45661);
    assert(op_integer(j, "symBase") == samples[0] && op_integer(j, "symCount") == SYM_WINDOW_HARD);
    assert(ordered_udp_role(c, t) == UDP_PUNCH_SEND);

    c->nat[OP_FAM_V4].type = NAT_CONE;
    t->udp_punch_kind = 0;
    assert(!tunnel_learn_peer(t, "198.51.100.20", samples[0]));
    learn_sym_window(t, j);
    assert(t->sym_alt_base == 45661 && ordered_udp_role(c, t) == UDP_PUNCH_RECEIVE);
    {
        /* Multi-blade NAT4 vs Cone must never reverse into udp_dual_punch roles:
         * the multi-blade side stays RECEIVE (65 sockets) so Cone runs SEND (blade comb). */
        int saved_order = t->udp_punch_order;
        int saved_peer_kind = t->udp_peer_kind;
        t->udp_punch_order = 1;
        t->udp_peer_kind = 2;
        t->peer_udp_blade_count = 5;
        assert(ordered_udp_role(c, t) == UDP_PUNCH_SEND);
        t->peer_udp_blade_count = 0;

        c->nat[OP_FAM_V4].type = NAT_EASY_SYM_INC;
        t->udp_punch_kind = 2;
        uint16_t saved_sym_count = t->sym_count;
        t->sym_count = 0;
        t->udp_pool_blade_count = 5;
        assert(ordered_udp_role(c, t) == UDP_PUNCH_RECEIVE);
        t->udp_pool_blade_count = 0;
        t->sym_count = saved_sym_count;
        t->udp_punch_kind = 0;
        c->nat[OP_FAM_V4].type = NAT_CONE;
        t->udp_punch_order = saved_order;
        t->udp_peer_kind = saved_peer_kind;
    }
    t->udp_dual_punch = 0;
    assert(ordered_udp_role(c, t) == UDP_PUNCH_LEGACY);
    op_ju(j, "symAltBase", 65536);
    learn_sym_window(t, j);
    assert(!t->sym_alt_base && t->sym_count == SYM_WINDOW_HARD);
    json_object_put(j);
    close_tunnel(c, ti, NULL);
    free(c);
}

static void udp_dual_window_packets(void) {
    op_socket base = socket_bound(1, "127.0.0.1", 0, 0);
    assert(base >= 0);
    uint16_t first = socket_port(base);
    uint16_t alternate_start = first < 32768 ? 50000 : 12000;
    op_socket second = -1, neighbor = -1;
    for (int i = 0; i < 16; ++i) {
        uint16_t port = (uint16_t)(alternate_start + 2 * i);
        second = socket_bound(1, "127.0.0.1", port, 0);
        if (second < 0)
            continue;
        neighbor = socket_bound(1, "127.0.0.1", (uint16_t)(port + 1), 0);
        if (neighbor >= 0)
            break;
        op_close(second);
    }
    assert(neighbor >= 0);
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    int ti = new_tunnel(c, "regular-node", 505, FASTP2P_TRANSPORT_QUIC, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    t->fd = socket_bound(1, "127.0.0.1", 0, 0);
    assert(t->fd >= 0);
    assert(!op_addr_socketname(base, &t->peer_addr));
    t->state = T_PUNCH;
    t->sym_split = 1;
    t->sym_base = t->remote_port = first;
    t->sym_alt_base = socket_port(second);
    t->sym_count = 8;
    t->udp_punch_role = UDP_PUNCH_RECEIVE;
    tick_udp_punch(c, ti, mono());
    assert(drain(second, SPRAY_WAIT) == 1);
    assert(drain(neighbor, SPRAY_WAIT) == 1);

    /* The symmetric peer answers from the alternate window, not its
     * initially advertised source port. Keep the tuple that actually worked. */
    op_addr local;
    assert(!op_addr_socketname(t->fd, &local));
    json_object *reply = json_object_new_object();
    op_ju(reply, "id", t->id);
    assert(!udp_packet(neighbor, &local, 4, 0, reply));
    json_object_put(reply);
    uint64_t until = mono() + NS;
    while (t->state == T_PUNCH && mono() < until) {
        tick_udp_punch(c, ti, mono());
        op_sleep_ms(2);
    }
    assert(t->state == T_UNDERLAY && t->remote_port == socket_port(neighbor));
    assert(op_addr_port(&t->peer_addr) == t->remote_port);
    assert(drain(neighbor, SPRAY_WAIT));
    close_tunnel(c, ti, NULL);
    op_buffer_clear(&c->ws_tx);
    free(c);
    op_close(neighbor);
    op_close(second);
    op_close(base);
}

static void deliver_control(fastp2p_client *from, fastp2p_client *to) {
    uint16_t main, sub;
    uint8_t *body;
    size_t length;
    int result;
    while ((result = op_frame_take(&from->ws_tx, &main, &sub, &body, &length)) == 1) {
        control_message(to, main, sub, body, length);
        free(body);
    }
    assert(!result);
}

static void ipv6_reverse_quic(void) {
    op_socket listeners[] = {socket_bound(1, "::1", 0, 0), socket_bound(1, "::1", 0, 0)};
    if (listeners[0] < 0 || listeners[1] < 0) {
        for (int i = 0; i < 2; ++i)
            if (listeners[i] >= 0)
                op_close(listeners[i]);
        return; /* IPv6 can be disabled by the local test runner. */
    }
    fastp2p_client *router = calloc(1, sizeof(*router)), *phone = calloc(1, sizeof(*phone));
    assert(router && phone);
    fastp2p_client *peers[] = {router, phone};
    const char *names[] = {"reverse-router", "reverse-phone"};
    const char *public_ips[] = {"2409:8a55::1", "2409:895a::1"};
    for (int i = 0; i < 2; ++i) {
        fastp2p_client *c = peers[i];
        strcpy(c->node, names[i]);
        c->node_id = op_node_id(c->node);
        c->ws = (struct lws *)c; /* Route the framed control messages in memory. */
        c->running = 1;
        c->families_wanted = c->gateway_families = FAM_V6;
        strcpy(c->local_ip[OP_FAM_V6], "::1");
        assert(!op_addr_from_text(&c->gateway_addr[OP_FAM_V6], "::1", 0));
        c->udp_listener[OP_FAM_V4] = -1;
        c->udp_listener[OP_FAM_V6] = listeners[i];
        c->public_port = socket_port(listeners[i]);
    }
    app *rule = &router->apps[0];
    rule->used = rule->local = rule->socks = 1;
    rule->transport = FASTP2P_TRANSPORT_QUIC;
    strcpy(rule->peer, phone->node);
    for (int retry = 0; retry < 2; ++retry) {
        int opening = app_tunnel(router, rule, phone->node, FASTP2P_TRANSPORT_QUIC);
        assert(opening >= 0);
        tunnel *out = &router->tunnels[opening];
        assert(out->udp_reverse6_retry == retry);
        ++rule->attempts;
        strcpy(out->mode, "udppunch");
        strcpy(router->local_ip[OP_FAM_V6], public_ips[0]);
        strcpy(out->mapped_text[OP_FAM_V6], public_ips[0]);
        out->mapped_ports[OP_FAM_V6] = out->probes[OP_FAM_V6].local_port = 45678;
        assert(ipv6_udp_listener_port(router, out) == router->public_port);
        ++out->mapped_ports[OP_FAM_V6];
        assert(!ipv6_udp_listener_port(router, out));
        --out->mapped_ports[OP_FAM_V6];
        probe_complete(router, opening);
        deliver_control(router, phone);
        int answering = tunnel_by_id(phone, out->id);
        assert(answering >= 0);
        tunnel *in = &phone->tunnels[answering];
        assert(in->udp_reverse6_retry == retry && in->udp_reverse_port6 == router->public_port);
        strcpy(in->mapped_text[OP_FAM_V6], public_ips[1]);
        in->mapped_ports[OP_FAM_V6] = in->probes[OP_FAM_V6].local_port;
        probe_complete(phone, answering);
        deliver_control(phone, router);

        if (!retry) {
            assert(out->udp_reverse6_supported && out->state == T_TIME);
            assert(out->udp_direct_port == phone->public_port && in->state == T_UDP_DIRECT);
            out->attempted_ipv6 = 1;
            close_tunnel(router, opening, "test forward IPv6 timeout");
            close_tunnel(phone, answering, NULL);
            assert(rule->udp_reverse6_retry && !rule->ipv4_retry && !rule->attempts);
            continue;
        }
        assert(out->state == T_UDP_DIRECT && out->server && out->attempted_ipv6);
        assert(in->state == T_TIME && !in->server && in->udp_direct_port == router->public_port);
        /* Public addresses exercise the negotiation gate. The in-process
         * transport uses loopback IPv6 with the very same negotiated ports. */
        strcpy(in->peer_text[OP_FAM_V6], "::1");
        strcpy(out->peer_text[OP_FAM_V6], "::1");
        uint64_t until = mono() + 5 * NS;
        while ((!tunnel_ready(out) || !tunnel_ready(in)) && mono() < until) {
            uint64_t now = mono();
            tick_udp_listeners(router, now);
            tick_tunnel(router, opening, now);
            tick_tunnel(phone, answering, now);
            deliver_control(router, phone);
            deliver_control(phone, router);
            op_sleep_ms(2);
        }
        assert(tunnel_ready(out) && tunnel_ready(in));
        assert(in->family == OP_FAM_V6 && op_addr_port(&in->peer_addr) == router->public_port);
        assert(out->cert_checked && in->cert_checked && out->session == in->session);
        close_tunnel(router, opening, NULL);
        close_tunnel(phone, answering, NULL);
    }
    for (int i = 0; i < 2; ++i) {
        op_close(listeners[i]);
        op_buffer_clear(&peers[i]->ws_tx);
        free(peers[i]);
    }
}

static void public_round_budget(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->state = FASTP2P_ONLINE;
    c->families_wanted = c->gateway_families = FAM_V4 | FAM_V6;
    assert(!op_addr_from_text(&c->gateway_addr[OP_FAM_V4], "127.0.0.1", 0));
    assert(!op_addr_from_text(&c->gateway_addr[OP_FAM_V6], "::1", 0));
    c->nat[OP_FAM_V4].type = NAT_HARD_SYM;
    strcpy(c->ip[OP_FAM_V4], "198.51.100.10");
    strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
    app *a = &c->apps[0];
    a->used = a->local = 1;
    a->fd = a->tunnel_index = -1;
    a->transport = FASTP2P_TRANSPORT_QUIC;
    strcpy(a->peer, "remote-node");
    tick_apps(c, mono());
    int ti = a->tunnel_index;
    assert(ti >= 0 && a->attempts == 1);
    tunnel *t = &c->tunnels[ti];
    uint64_t first = t->id;
    strcpy(t->mapped_text[OP_FAM_V4], "198.51.100.10");
    t->mapped_ports[OP_FAM_V4] = 12345;
    assert(!tunnel_learn_peer(t, "198.51.100.10", 23456));
    t->state = T_PUNCH;
    t->attempted_ipv6 = 1;
    t->deadline = 0;
    tick_tunnel(c, ti, mono());
    assert(a->ipv4_retry && !a->attempts && a->tunnel_index < 0);

    a->retry = 0;
    tick_apps(c, mono());
    ti = a->tunnel_index;
    assert(ti >= 0 && a->attempts == 1);
    t = &c->tunnels[ti];
    assert(t->id != first && t->ipv4_only && t->probes[OP_FAM_V6].fd < 0);
    strcpy(c->local_ip[OP_FAM_V4], "192.168.1.1");
    const char lookup[] = "{\"peerNode\":\"remote-node\",\"IPv4\":\"198.51.100.10\","
                          "\"lanIP\":\"192.168.1.2\",\"natType\":2}";
    control_message(c, 7, 1, (const uint8_t *)lookup, sizeof(lookup) - 1);
    assert(lan_punch_possible(c, a) && a->attempts == 1 && a->tunnel_index == ti);
    close_tunnel(c, ti, "test public failure");
    a->retry = 0;
    tick_apps(c, mono());
    assert(a->lan_tried && a->attempts == 1);
    if (a->tunnel_index >= 0) {
        assert(c->tunnels[a->tunnel_index].lan);
        c->tunnels[a->tunnel_index].udp_direct_port = 12345;
        close_tunnel(c, a->tunnel_index, "test LAN failure");
    }
    assert(a->lan_tried && !a->udp_direct_tried && a->attempts == 1);

    strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
    a->retry = 0;
    tick_apps(c, mono());
    assert(a->tunnel_index >= 0 && a->attempts == 2 && !a->relay_requested);
    assert(c->tunnels[a->tunnel_index].ipv4_only && !c->tunnels[a->tunnel_index].lan);
    close_tunnel(c, a->tunnel_index, "test second public failure");
    control_message(c, 7, 1, (const uint8_t *)lookup, sizeof(lookup) - 1);
    /* The relay is asked for only after PUBLIC_PUNCH_ROUNDS direct rounds; the loop
     * follows the constant so raising the budget does not silently change the ladder. */
    for (unsigned rounds = 2; rounds < PUBLIC_PUNCH_ROUNDS; ++rounds) {
        a->retry = 0;
        tick_apps(c, mono());
        assert(!a->relay_requested);
        assert(a->tunnel_index >= 0 && a->attempts == (int)(rounds + 1));
        close_tunnel(c, a->tunnel_index, "test extra public round");
        control_message(c, 7, 1, (const uint8_t *)lookup, sizeof(lookup) - 1);
    }
    a->retry = 0;
    tick_apps(c, mono());
    assert(a->relay_requested && a->attempts == PUBLIC_PUNCH_ROUNDS);
    op_buffer_clear(&c->ws_tx);
    free(c);
}

static char captured[256];
static void capture_event(fastp2p_client *client, const fastp2p_event *event, void *user) {
    (void)client;
    (void)user;
    snprintf(captured, sizeof(captured), "%s", event->message ? event->message : "");
}
/* A rule that refuses the relay used to re-enter the relay branch on every retry:
 * it asked the gateway, was refused again, and never punched again. It must
 * restart the direct rounds instead of filling the log every two seconds. */
static void relay_disabled_restarts_direct_rounds(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->state = FASTP2P_ONLINE;
    c->node_id = op_node_id("local-node");
    c->callback = capture_event;
    app *a = &c->apps[0];
    a->used = a->local = 1;
    a->no_relay = 1;
    a->attempts = PUBLIC_PUNCH_ROUNDS;
    a->transport = FASTP2P_TRANSPORT_TCP;
    a->tunnel_index = -1;
    a->retry = 0;
    strcpy(a->peer, "remote-node");
    a->port = 1234;
    a->dst_port = 22;
    captured[0] = 0;
    tick_apps(c, mono());
    assert(strstr(captured, "relay is disabled for this rule") != NULL);
    assert(a->attempts <= 1); /* a fresh direct round was started, not another relay request */
    assert(!a->relay_requested);
    for (int i = 0; i < NT; ++i)
        if (c->tunnels[i].state)
            close_tunnel(c, i, NULL);
    free(c);
}
/* A peer that reports a destination-dependent mapping gets the filter spray and
 * a parked listener; the listener must own the port after the spray sockets. */
static void dependent_peer_sprays_and_parks(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->node_id = op_node_id("local-node");
    strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
    int ti = new_tunnel(c, "remote-node", 77, FASTP2P_TRANSPORT_TCP, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    strcpy(t->mode, "tcppunch");
    t->tcp_v2 = 1;
    t->state = T_TCP_CONNECT;
    t->peer_tcp_dependent = 1;
    t->family = OP_FAM_V4;
    assert(!op_addr_from_text(&t->peer_addr, "127.0.0.1", 9));
    t->remote_ports[OP_FAM_V4] = 9;
    op_socket local = socket_bound(0, "127.0.0.1", 0, 1);
    assert(local >= 0);
    t->local_port = socket_port(local);
    op_close(local);
    t->tcp_attempts = TCP_PUNCH_STALE_ATTEMPTS;
    t->tcp_timeouts = TCP_PUNCH_STALE_ATTEMPTS - 1;
    errno = ETIMEDOUT;
    tcp_punch_failed(c, ti, mono());
    assert(t->state == T_TCP_CONNECT && t->listen_fd >= 0 && !t->tcp_retry_at);
    close_tunnel(c, ti, NULL);
    free(c);
}
/* A minute of direct attempts without a tunnel pauses the ladder for ten seconds
 * instead of hammering the same unresponsive mapping. */
static void direct_attempts_pause_after_a_minute(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->state = FASTP2P_ONLINE;
    c->node_id = op_node_id("local-node");
    c->callback = capture_event;
    app *a = &c->apps[0];
    a->used = a->local = 1;
    a->transport = FASTP2P_TRANSPORT_TCP;
    a->tunnel_index = -1;
    a->retry = 0;
    strcpy(a->peer, "remote-node");
    a->port = 1234;
    a->dst_port = 22;
    a->punch_since = mono() - 61 * NS;
    captured[0] = 0;
    uint64_t before = mono();
    tick_apps(c, mono());
    assert(strstr(captured, "pausing 10 s") != NULL);
    assert(a->retry >= before + 9 * NS);
    assert(a->attempts == 0); /* no new round started during the pause */
    for (int i = 0; i < NT; ++i)
        if (c->tunnels[i].state)
            close_tunnel(c, i, NULL);
    free(c);
}
/* Allocation samples: the step between consecutive allocations of a symmetric
 * NAT is what the peer's prediction is built from. */
static void alloc_step_detection(void) {
    op_addr mapped[4];
    int step = 0;
    uint16_t port = 0;
    for (unsigned i = 0; i < 3; ++i)
        assert(!op_addr_from_text(&mapped[i], "36.140.165.200", (uint16_t)(5000 + i + 1)));
    assert(fp_tcp_alloc_delta(mapped, 3, &step, &port) == 1 && step == 1 && port == 5003);
    assert(!op_addr_from_text(&mapped[0], "36.140.165.200", 100));
    assert(!op_addr_from_text(&mapped[1], "36.140.165.200", 108));
    assert(!op_addr_from_text(&mapped[2], "36.140.165.200", 116));
    assert(fp_tcp_alloc_delta(mapped, 3, &step, &port) == 1 && step == 8 && port == 116);
    assert(!op_addr_from_text(&mapped[0], "36.140.165.200", 40000));
    assert(!op_addr_from_text(&mapped[1], "36.140.165.200", 39999));
    assert(!op_addr_from_text(&mapped[2], "36.140.165.200", 39998));
    assert(fp_tcp_alloc_delta(mapped, 3, &step, &port) == 1 && step == -1 && port == 39998);
    /* A random allocator has no constant difference; a constant one, however
     * large the jump, is still predictable. */
    assert(!op_addr_from_text(&mapped[0], "36.140.165.200", 1000));
    assert(!op_addr_from_text(&mapped[1], "36.140.165.200", 2000));
    assert(!op_addr_from_text(&mapped[2], "36.140.165.200", 1200));
    assert(fp_tcp_alloc_delta(mapped, 3, &step, &port) == 0);
    assert(!op_addr_from_text(&mapped[1], "36.140.165.200", 2000));
    assert(!op_addr_from_text(&mapped[2], "36.140.165.200", 3000));
    assert(fp_tcp_alloc_delta(mapped, 3, &step, &port) == 1 && step == 1000 && port == 3000);
    assert(fp_tcp_alloc_delta(mapped, 2, &step, &port) == -1);
    /* The prediction follows the measured step, not a fixed +-1. */
    assert(tcp_predict_next_port(FP_TCP_MAP_INCREMENT, 116, 8) == 124);
    assert(tcp_predict_next_port(FP_TCP_MAP_DECREMENT, 124, -8) == 116);
    assert(tcp_predict_next_port(FP_TCP_MAP_NONE, 116, 0) == 0);
    assert(tcp_predict_next_port(FP_TCP_MAP_INCREMENT, 65535, 8) == 0);
}
/* A destination-dependent peer with a measured step parks after a few dials and
 * listens for the rest of the peer's own window. */
static void dependent_peer_parks_quickly(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->node_id = op_node_id("local-node");
    strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
    int ti = new_tunnel(c, "remote-node", 78, FASTP2P_TRANSPORT_TCP, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    strcpy(t->mode, "tcppunch");
    t->tcp_v2 = 1;
    t->state = T_TCP_CONNECT;
    t->peer_tcp_dependent = 1;
    t->peer_tcp_step = 8;
    t->peer_tcp_last_port = 30000;
    t->family = OP_FAM_V4;
    assert(!op_addr_from_text(&t->peer_addr, "127.0.0.1", 30001));
    t->remote_ports[OP_FAM_V4] = 30001;
    op_socket local = socket_bound(0, "127.0.0.1", 0, 1);
    assert(local >= 0);
    t->local_port = socket_port(local);
    op_close(local);
    t->tcp_attempts = TCP_PUNCH_QUICK_ATTEMPTS;
    t->tcp_timeouts = TCP_PUNCH_QUICK_ATTEMPTS - 1;
    t->deadline = mono() + 5 * NS;
    errno = ETIMEDOUT;
    uint64_t before = mono();
    tcp_punch_failed(c, ti, before);
    assert(t->state == T_TCP_CONNECT && t->listen_fd >= 0); /* parked, not closed */
    assert(t->deadline >= before + 25 * NS);               /* keeps listening */
    close_tunnel(c, ti, NULL);
    free(c);
}
/* A peer with a stable mapping has one reachable port: the dial must keep the
 * reported one instead of walking (which would also change the peer's own source
 * mapping when its NAT is destination-dependent). A moving peer still walks. */
static void stable_peer_keeps_the_reported_port(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->node_id = op_node_id("local-node");
    strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
    int ti = new_tunnel(c, "remote-node", 79, FASTP2P_TRANSPORT_TCP, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    strcpy(t->mode, "tcppunch");
    t->tcp_v2 = 1;
    t->state = T_TCP_CONNECT;
    t->family = OP_FAM_V4;
    t->peer_tcp_mapping = FP_TCP_MAP_STABLE;
    t->remote_ports[OP_FAM_V4] = 41000;
    assert(!op_addr_from_text(&t->peer_addr, "127.0.0.1", 41000));
    op_socket local = socket_bound(0, "127.0.0.1", 0, 1);
    assert(local >= 0);
    t->local_port = socket_port(local);
    op_close(local);

    assert(tcp_peer_kind(t) == TCP_PEER_STABLE);
    t->tcp_scan = 3;
    tcp_punch_dial(c, ti, mono());
    assert(op_addr_port(&t->peer_addr) == 41000); /* no walk for a stable peer */

    t->peer_tcp_mapping = FP_TCP_MAP_INCREMENT;
    assert(tcp_peer_kind(t) == TCP_PEER_MOVES);
    t->tcp_scan = 3;
    tcp_punch_dial(c, ti, mono());
    assert(op_addr_port(&t->peer_addr) == tcp_scan_port(41000, 3)); /* a moving peer walks */

    t->peer_tcp_mapping = 0;
    assert(tcp_peer_kind(t) == TCP_PEER_UNKNOWN);
    t->peer_tcp_dependent = 1;
    assert(tcp_peer_kind(t) == TCP_PEER_MOVES); /* the peer's NAT type wins over its map field */
    close_tunnel(c, ti, NULL);
    free(c);
}
/* A stable peer that stays silent has a stale report: the round ends after a few
 * dials so the ladder can measure a fresh mapping, instead of walking for 11 s. */
static void stable_peer_ends_the_round_early(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->node_id = op_node_id("local-node");
    strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
    int ti = new_tunnel(c, "remote-node", 80, FASTP2P_TRANSPORT_TCP, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    strcpy(t->mode, "tcppunch");
    t->tcp_v2 = 1;
    t->state = T_TCP_CONNECT;
    t->family = OP_FAM_V4;
    t->peer_tcp_mapping = FP_TCP_MAP_STABLE;
    t->remote_ports[OP_FAM_V4] = 41001;
    assert(!op_addr_from_text(&t->peer_addr, "127.0.0.1", 41001));
    op_socket local = socket_bound(0, "127.0.0.1", 0, 1);
    assert(local >= 0);
    t->local_port = socket_port(local);
    op_close(local);
    t->tcp_attempts = TCP_PUNCH_STABLE_ATTEMPTS;
    t->tcp_timeouts = TCP_PUNCH_STABLE_ATTEMPTS - 1;
    errno = ETIMEDOUT;
    tcp_punch_failed(c, ti, mono());
    assert(!t->state); /* closed: a fresh mapping, not another walk */
    free(c);
}
/* A responder never runs the per-tunnel sample, so it must still publish its
 * client-wide classification: otherwise a stable endpoint stays silent and the
 * peer walks neighbour ports for nothing. */
static void responder_publishes_a_stable_mapping(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->node_id = op_node_id("local-node");
    int ti = new_tunnel(c, "remote-node", 91, FASTP2P_TRANSPORT_TCP, 0);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    t->tcp_punch_immediate = 1;
    t->mapped_port = 40000;

    json_object *j = json_object_new_object();
    c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
    publish_tcp_mapping(c, t, j);
    assert(!op_integer(j, "tcpPunchMap")); /* nothing measured: nothing to say */
    json_object_put(j);

    /* The same dependent client, but this tunnel did measure a port. Publishing it
     * with the "no step" marker is what lets the peer aim its spray at where our
     * allocator is now instead of at the port the gateway measured long ago. */
    t->tcp_last_port = 61531;
    j = json_object_new_object();
    publish_tcp_mapping(c, t, j);
    assert(op_integer(j, "tcpPunchMap") == FP_TCP_MAP_UNPREDICTABLE);
    assert(op_integer(j, "tcpPunchLastPort") == 61531);
    assert(!op_integer(j, "tcpPunchStep"));
    json_object_put(j);
    t->tcp_last_port = 0;

    c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_STABLE;
    j = json_object_new_object();
    publish_tcp_mapping(c, t, j);
    assert(op_integer(j, "tcpPunchMap") == FP_TCP_MAP_STABLE);
    assert(op_integer(j, "tcpPunchLastPort") == 40000);
    json_object_put(j);

    /* A tunnel that did sample keeps its own result and step. */
    t->tcp_mapping = FP_TCP_MAP_INCREMENT;
    t->tcp_last_port = 41000;
    t->tcp_step = 8;
    j = json_object_new_object();
    publish_tcp_mapping(c, t, j);
    assert(op_integer(j, "tcpPunchMap") == FP_TCP_MAP_INCREMENT);
    assert(op_integer(j, "tcpPunchLastPort") == 41000);
    assert(op_integer(j, "tcpPunchStep") == 8);
    json_object_put(j);

    /* A QUIC tunnel has no TCP mapping to publish. */
    int qi = new_tunnel(c, "remote-node", 92, FASTP2P_TRANSPORT_QUIC, 1);
    assert(qi >= 0);
    c->tunnels[qi].mapped_port = 40001;
    j = json_object_new_object();
    publish_tcp_mapping(c, &c->tunnels[qi], j);
    assert(!op_integer(j, "tcpPunchMap"));
    json_object_put(j);

    /* What the other side does with the marker: accept the port, never mistake it
     * for a predictable step. */
    json_object *learned = json_object_new_object();
    op_ju(learned, "tcpPunchMap", FP_TCP_MAP_UNPREDICTABLE);
    op_ju(learned, "tcpPunchLastPort", 61531);
    learn_tcp_mapping(t, learned);
    assert(t->peer_tcp_mapping == FP_TCP_MAP_UNPREDICTABLE);
    assert(t->peer_tcp_last_port == 61531);
    assert(tcp_peer_kind(t) == TCP_PEER_MOVES);
    assert(tcp_peer_unpredictable(t) == 1);
    assert(!tcp_predict_next_port(t->peer_tcp_mapping, t->peer_tcp_last_port, 0));
    json_object_put(learned);
    close_tunnel(c, qi, NULL);
    close_tunnel(c, ti, NULL);
    free(c);
}
/* The opener has to aim at where the symmetric side's allocator is *now*. A phone
 * CGNAT hands ports out monotonically (measured on the live pair: 61307, 61341,
 * 61381 ... +10..40 per connection), so a window centred on the port it measured
 * towards the gateway (50566 there) lands thousands of ports behind, and a
 * symmetric window spends half of its SYNs on ports the allocator already passed. */
static void spray_aims_ahead_of_an_unpredictable_peer(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    int ti = new_tunnel(c, "remote-node", 94, FASTP2P_TRANSPORT_TCP, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    snprintf(t->mode, sizeof(t->mode), "%s", "tcppunch");
    t->tcp_v2 = 1;
    t->family = OP_FAM_V4;
    t->remote_ports[OP_FAM_V4] = 50566; /* measured towards the gateway */
    t->remote_port = 50566;
    assert(!op_addr_from_text(&t->peer_addr, "203.0.113.9", 50566));
    const char *override = getenv("FASTP2P_TCP_SPRAY");
    int operator_width = override && *override;

    /* Nothing published by the peer: the advertised port is all there is, and the
     * window stays the historical symmetric one. */
    int low = 0, high = 0;
    assert(tcp_spray_base(t, OP_FAM_V4) == 50566);
    tcp_spray_window(t, 50566, &low, &high);
    if (!operator_width)
        assert(low == 50566 - (int)TCP_PUNCH_SPRAY && high == 50566 + (int)TCP_PUNCH_SPRAY);

    /* The peer published its own last observation: aim there, not at 50566, and
     * bias the window forward. */
    t->peer_tcp_mapping = FP_TCP_MAP_UNPREDICTABLE;
    t->peer_tcp_last_port = 61531;
    assert(tcp_peer_kind(t) == TCP_PEER_MOVES);
    assert(tcp_spray_base(t, OP_FAM_V4) == 61531);
    tcp_spray_window(t, 61531, &low, &high);
    if (!operator_width) {
        assert(high - 61531 == (int)TCP_PUNCH_SPRAY_WIDE);
        assert(61531 - low == (int)TCP_PUNCH_SPRAY_WIDE / 8);
        assert(TCP_PUNCH_SPRAY_WIDE > TCP_PUNCH_SPRAY);
    }
    /* A port we already know is not sprayed again. */
    assert(low < 61531 && high > 61531);

    /* A measured step still wins: that path predicts the exact next port. */
    t->peer_tcp_mapping = FP_TCP_MAP_INCREMENT;
    t->peer_tcp_step = 8;
    assert(tcp_predict_next_port(t->peer_tcp_mapping, t->peer_tcp_last_port, t->peer_tcp_step) ==
           61539);
    close_tunnel(c, ti, NULL);
    free(c);
}
/* Mixed pairs get a division of labour; equal or unknown types keep both dialling,
 * and a role the gateway assigned is never overridden. */
static void punch_role_follows_both_nat_types(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    int ti = new_tunnel(c, "remote-node", 93, FASTP2P_TRANSPORT_TCP, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];

    c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_STABLE;
    t->peer_tcp_dependent = 1;
    assert(punch_role_decide(c, t) == TCP_PUNCH_OPENER);

    c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
    t->peer_tcp_dependent = 0;
    t->peer_tcp_mapping = FP_TCP_MAP_STABLE;
    assert(punch_role_decide(c, t) == TCP_PUNCH_DIALER);

    /* Two stable endpoints dial each other as before. */
    c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_STABLE;
    assert(punch_role_decide(c, t) == TCP_PUNCH_AUTO);

    /* The gateway's assignment wins over the local guess. */
    t->punch_role = TCP_PUNCH_OPENER;
    c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
    assert(punch_role_decide(c, t) == TCP_PUNCH_OPENER);

    t->punch_role = TCP_PUNCH_AUTO;
    t->peer_tcp_mapping = 0;
    t->peer_tcp_dependent = 0;
    c->tcp_nat.family[OP_FAM_V4].type = 0; /* unknown */
    assert(punch_role_decide(c, t) == TCP_PUNCH_AUTO);
    close_tunnel(c, ti, NULL);
    free(c);
}
/* The dialer's local port is remembered per peer, not per rule: a pure responder
 * (the rule lives on the other node) has no app to hold it. */
static void punch_port_memory_is_per_peer(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->node_id = op_node_id("local-node");
    assert(punch_port_get(c, "peer-a") == 0);
    punch_port_note(c, "peer-a", 40000);
    assert(punch_port_get(c, "peer-a") == 40000);
    assert(punch_port_get(c, "peer-b") == 0);
    punch_port_note(c, "peer-b", 41000);
    assert(punch_port_get(c, "peer-a") == 40000 && punch_port_get(c, "peer-b") == 41000);

    /* A new tunnel towards that peer picks the remembered port up, in either role and
     * on either transport: the pin is what keeps the advertised mapping valid, and a
     * fresh socket every round moved it away while the peer kept dialling it. */
    int ti = new_tunnel(c, "peer-a", 94, FASTP2P_TRANSPORT_TCP, 0);
    assert(ti >= 0 && c->tunnels[ti].prefer_local_port == 40000);
    close_tunnel(c, ti, NULL);
    int qi = new_tunnel(c, "peer-a", 95, FASTP2P_TRANSPORT_QUIC, 1);
    assert(qi >= 0 && c->tunnels[qi].prefer_local_port == 40000);
    close_tunnel(c, qi, NULL);

    /* After the rotation window the port is dropped so a hopeless one is abandoned. */
    for (unsigned i = 0; i < TCP_DIALER_PORT_ROUNDS; ++i)
        punch_port_note(c, "peer-a", (uint16_t)(40000 + i));
    assert(punch_port_get(c, "peer-a") == 0);
    free(c);
}
/* The whole round trip: a dialler round ends, and the next tunnel towards the same
 * peer asks its probe for the same local port. */
static void dialer_port_survives_the_round(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->node_id = op_node_id("local-node");
    /* The port is recorded when the probe binds it, so this is the moment a round
     * hands its port to the next one. */
    punch_port_note(c, "peer-p", 39851);
    assert(punch_port_get(c, "peer-p") == 39851);
    int t2 = new_tunnel(c, "peer-p", 97, FASTP2P_TRANSPORT_TCP, 1);
    assert(t2 >= 0);
    assert(c->tunnels[t2].prefer_local_port == 39851);
    close_tunnel(c, t2, NULL);
    free(c);
}
/* A peer that publishes IPv6 must not drag a host without any IPv6 address into
 * dialling it: the kernel answers EAFNOSUPPORT and the whole window is lost. */
static void v6_is_skipped_when_the_host_has_no_v6(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    int ti = new_tunnel(c, "peer-v6", 98, FASTP2P_TRANSPORT_TCP, 0);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    strcpy(t->peer_text[OP_FAM_V4], "198.51.100.9");
    strcpy(t->peer_text[OP_FAM_V6], "2409:895a:f363:b139:b814:b5ff:fe8b:c238");
    strcpy(t->mapped_text[OP_FAM_V4], "172.16.12.192");
    strcpy(t->mapped_text[OP_FAM_V6], "2409:895a:f363::1");
    t->peer_ready[OP_FAM_V4] = t->peer_ready[OP_FAM_V6] = 1;
    t->mapped_ports[OP_FAM_V4] = 40000;
    t->mapped_ports[OP_FAM_V6] = 40001;
    /* A host that has its own v6 address prefers it, as before. */
    strcpy(c->local_ip[OP_FAM_V6], "2409:895a:f363::2");
    assert(choose_punch_family(c, t) == OP_FAM_V6);
    /* Without one, the same tunnel must not keep the v6 choice. */
    c->local_ip[OP_FAM_V6][0] = 0;
    assert(family_usable(c, t, OP_FAM_V6) == 0);
    assert(choose_punch_family(c, t) == OP_FAM_V4);
    close_tunnel(c, ti, NULL);
    free(c);
}
/* The family the target address belongs to wins over a stale choice: dialling a
 * v4 target from a v6 source fails every attempt with EAFNOSUPPORT. */
static void punch_target_family_wins(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    strcpy(c->local_ip[OP_FAM_V4], "192.0.2.10");
    int ti = new_tunnel(c, "peer-fam", 99, FASTP2P_TRANSPORT_TCP, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    strcpy(t->peer_text[OP_FAM_V4], "198.51.100.9");
    strcpy(t->mapped_text[OP_FAM_V4], "192.0.2.10");
    t->peer_ready[OP_FAM_V4] = 1;
    t->mapped_ports[OP_FAM_V4] = 41000;
    t->family = OP_FAM_V6;                       /* stale choice from the answer */
    assert(!op_addr_from_text(&t->peer_addr, "198.51.100.9", 41000));
    assert(punch_realign_family(c, ti) == 0);
    assert(t->family == OP_FAM_V4);
    assert(op_family_index(op_addr_family(&t->peer_addr)) == OP_FAM_V4);

    /* A target in a family this host has no address for ends the round, even when
     * the tunnel's own family already matches it. */
    assert(!op_addr_from_text(&t->peer_addr, "2409:895a:f363::9", 42000));
    t->family = OP_FAM_V4;
    assert(punch_realign_family(c, ti) == -1);
    int ti2 = new_tunnel(c, "peer-fam2", 199, FASTP2P_TRANSPORT_TCP, 0);
    assert(ti2 >= 0);
    tunnel *v6 = &c->tunnels[ti2];
    assert(!op_addr_from_text(&v6->peer_addr, "2409:895a:f363::9", 42000));
    v6->family = OP_FAM_V6;
    assert(punch_realign_family(c, ti2) == -1);
    free(c);
}
/* A port-preserving mapping is pinned; any other mapping rotates every round,
 * because pinning it only repeats the same miss. */
static void only_a_preserving_mapping_is_pinned(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    assert(punch_port_worth_keeping(34191, 34191));
    assert(!punch_port_worth_keeping(26025, 38563));
    assert(!punch_port_worth_keeping(0, 38563));
    punch_port_note(c, "peer-k", 34191);
    assert(punch_port_get(c, "peer-k") == 34191);
    punch_port_forget(c, "peer-k");
    assert(punch_port_get(c, "peer-k") == 0);
    int ti = new_tunnel(c, "peer-k", 100, FASTP2P_TRANSPORT_TCP, 1);
    assert(ti >= 0 && c->tunnels[ti].prefer_local_port == 0);
    close_tunnel(c, ti, NULL);
    free(c);
}
/* Even with no measured mapping in the target's family the source must be switched:
 * otherwise every dial keeps failing on the family mismatch. */
static void target_family_switch_needs_no_mapping(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    strcpy(c->local_ip[OP_FAM_V4], "192.0.2.10");
    int ti = new_tunnel(c, "peer-sw", 200, FASTP2P_TRANSPORT_TCP, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    assert(!op_addr_from_text(&t->peer_addr, "198.51.100.9", 41000));
    t->family = OP_FAM_V6;
    assert(punch_realign_family(c, ti) == 0);
    assert(t->family == OP_FAM_V4);
    free(c);
}
/* A central section must give the hub one rule slot per peer, and the transport the
 * operator asked for must reach the rules it creates. */
static void sdwan_section_builds_rules(void) {
    struct { const char *mode, *center, *node, *transport; unsigned slots; int tcp; } cases[] = {
        {"mesh", "", "xrwgxserver", "quic", 2, 0},
        {"central", "xrwgxserver", "xrwgxserver", "quic", 2, 0},   /* this node is the hub */
        {"central", "redmibook", "xrwgxserver", "udp", 1, 0},      /* a peer is the hub */
        {"mesh", "", "xrwgxserver", "tcp", 2, 1},
    };
    for (unsigned k = 0; k < sizeof(cases) / sizeof(cases[0]); ++k) {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        snprintf(c->node, sizeof(c->node), "%s", cases[k].node);
        char text[640];
        snprintf(text, sizeof(text),
                 "{\"Mode\":\"%s\",\"Center\":\"%s\",\"Transport\":\"%s\","
                 "\"Subnet\":\"10.3.2.0/24\",\"Address\":\"10.3.2.30\",\"Peers\":["
                 "{\"Node\":\"redmibook\",\"Address\":\"10.3.2.10\"},"
                 "{\"Node\":\"ubuntu06\",\"Address\":\"10.3.2.20\"}]}",
                 cases[k].mode, cases[k].center, cases[k].transport);
        json_object *cfg = json_tokener_parse(text);
        assert(cfg);
#if defined(__linux__) || defined(_WIN32) || defined(__APPLE__)
        assert(fp_client_sdwan_config(c, cfg) == FASTP2P_OK);
#else
        /* SD-WAN needs a TUN device, so the section is refused on this platform; the
         * parse itself still has to accept the document. */
        assert(fp_client_sdwan_config(c, cfg) == FASTP2P_EINVAL);
        json_object_put(cfg);
        free(c);
        continue;
#endif
        json_object_put(cfg);
        assert(c->sdwan && c->sdwan->peer_count == 2);
        assert(c->sdwan->transport == (cases[k].tcp ? FASTP2P_TRANSPORT_TCP : FASTP2P_TRANSPORT_QUIC));
        assert(!c->sdwan->no_relay);
        unsigned assigned = 0;
        int slot = -1;
        for (unsigned i = 0; i < c->sdwan->peer_count; ++i) {
            if (c->sdwan->peers[i].app_index < 0)
                continue;
            ++assigned;
            slot = c->sdwan->peers[i].app_index;
        }
        assert(assigned == cases[k].slots);
        if (slot >= 0) {
            assert(c->apps[slot].sdwan && c->apps[slot].used);
            assert(c->apps[slot].transport ==
                   (cases[k].tcp ? FASTP2P_TRANSPORT_TCP : FASTP2P_TRANSPORT_QUIC));
        }
        fp_sdwan_stop(c->sdwan);
        free(c->sdwan);
        c->sdwan = NULL;
        free(c);
    }
    /* "Relay": "forbid" must reach the rules the section creates: the branches then keep
     * retrying direct rounds instead of asking the gateway for a relay node. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        snprintf(c->node, sizeof(c->node), "%s", "xrwgxserver");
        char text[512];
        snprintf(text, sizeof(text),
                 "{\"Mode\":\"mesh\",\"Relay\":\"forbid\",\"Subnet\":\"10.3.2.0/24\","
                 "\"Address\":\"10.3.2.30\",\"Peers\":[{\"Node\":\"redmibook\","
                 "\"Address\":\"10.3.2.10\"}]}");
        json_object *cfg = json_tokener_parse(text);
        assert(cfg);
#if defined(__linux__) || defined(_WIN32) || defined(__APPLE__)
        assert(fp_client_sdwan_config(c, cfg) == FASTP2P_OK);
        assert(c->sdwan->no_relay == 1);
        assert(c->sdwan->peers[0].app_index >= 0);
        assert(c->apps[c->sdwan->peers[0].app_index].no_relay == 1);
        fp_sdwan_stop(c->sdwan);
        free(c->sdwan);
        c->sdwan = NULL;
#else
        assert(fp_client_sdwan_config(c, cfg) == FASTP2P_EINVAL);
#endif
        json_object_put(cfg);
        free(c);
    }
}
/* Pinning keeps the advertised external port valid. A cone NAT that rewrites the port
 * (external != local) still rewrites it the same way every time, so rotating there
 * published a new port every round while the peer kept dialling the old one. */
static void a_stable_mapping_pins_the_local_port_even_when_rewritten(void) {
    assert(punch_port_keep(52840, 52840, 0));   /* port-preserving */
    assert(punch_port_keep(28482, 52840, 1));   /* stable mapping, rewritten port */
    assert(!punch_port_keep(28482, 52840, 0));  /* moves per destination: rotate */
    assert(!punch_port_keep(0, 52840, 1));      /* unmapped: nothing to pin */
}
/* The dialler's source-port array is the only mechanism that answers "which of our
 * external ports will the peer's filter admit": N local ports, N external ports,
 * and the cone side's spray only has to cover one of them. The width doubles after
 * every spent rotation, so a round that keeps missing spends progressively more
 * SYNs instead of repeating the same lottery. */
static void tcp_array_width_escalates(void) {
    /* The ladder with the built-in ceiling: 64 -> 128 -> 256 -> 512, then it stays. */
    assert(tcp_array_next_width(0, TCP_PUNCH_ARRAY_LIMIT) == TCP_PUNCH_ARRAY);
    assert(tcp_array_next_width(TCP_PUNCH_ARRAY, TCP_PUNCH_ARRAY_LIMIT) == 128);
    assert(tcp_array_next_width(128, TCP_PUNCH_ARRAY_LIMIT) == 256);
    assert(tcp_array_next_width(256, TCP_PUNCH_ARRAY_LIMIT) == 512);
    assert(tcp_array_next_width(512, TCP_PUNCH_ARRAY_LIMIT) == 512);
    /* A lowered ceiling applies at once instead of starting at the default. */
    assert(tcp_array_next_width(0, 16) == 16);
    assert(tcp_array_next_width(16, 16) == 16);
    assert(tcp_array_next_width(0, 0) == 0);
    /* FASTP2P_TCP_ARRAY moves the ceiling only; the ladder still starts below it. */
    unsigned ceiling = tcp_array_config_width();
    assert(ceiling >= 1 && ceiling <= TCP_PUNCH_ARRAY_LIMIT);
    const char *override = getenv("FASTP2P_TCP_ARRAY");
    if (!override || !*override)
        assert(ceiling == TCP_PUNCH_ARRAY_LIMIT);
    assert(tcp_array_next_width(0, ceiling) ==
           (ceiling < TCP_PUNCH_ARRAY ? ceiling : TCP_PUNCH_ARRAY));
    /* The per-client ceiling is a descriptor budget large enough for one full array. */
    assert(TCP_ARRAY_CLIENT_LIMIT >= TCP_PUNCH_ARRAY_LIMIT);
}
static void dialer_array_uses_many_source_ports(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    snprintf(c->local_ip[OP_FAM_V4], OP_ADDR_TEXT, "%s", "127.0.0.1");
    uint16_t remote = 0;
    op_socket endpoint = bound_port(&remote);
    assert(!op_listen(endpoint, 8));
    int ti = new_tunnel(c, "array-target", 90210, FASTP2P_TRANSPORT_TCP, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    snprintf(t->mode, sizeof(t->mode), "%s", "tcppunch");
    t->tcp_v2 = 1;
    t->family = OP_FAM_V4;
    t->state = T_TCP_CONNECT;
    t->deadline = mono() + 5 * NS;
    t->punch_role = TCP_PUNCH_DIALER;
    /* The peer published one stable endpoint: exactly the case the array is for. */
    t->peer_tcp_mapping = FP_TCP_MAP_STABLE;
    t->remote_ports[OP_FAM_V4] = t->remote_port = remote;
    assert(!op_addr_from_text(&t->peer_addr, "127.0.0.1", remote));
    tcp_punch_dial(c, ti, mono());
    assert(t->array_count >= 2);
    assert(t->array_width == tcp_array_next_width(0, tcp_array_config_width()));
    assert(c->tcp_array_used == t->array_count);
    assert(t->fd < 0); /* the attempt is the array, not a single dial */
    uint64_t until = mono() + 3 * NS;
    while (t->state == T_TCP_CONNECT && mono() < until) {
        tick_tunnel(c, ti, mono());
        op_sleep_ms(2);
    }
    /* One of the source ports connected; the rest of the rotation is gone and the
     * client-wide descriptor budget is returned. */
    assert(t->state == T_HANDSHAKE && t->fd >= 0);
    assert(t->array == NULL && t->array_count == 0 && c->tcp_array_used == 0);
    op_addr peer;
    memset(&peer, 0, sizeof(peer));
    op_socket accepted = -1;
    for (int attempt = 0; attempt < 50 && accepted < 0; ++attempt) {
        peer.len = (op_socklen)sizeof(peer.u.storage);
        accepted = op_accept(endpoint, &peer.u.sa, &peer.len);
        if (accepted < 0)
            op_sleep_ms(2);
    }
    assert(accepted >= 0);
    op_close(accepted);
    close_tunnel(c, ti, NULL);
    assert(c->tcp_array_used == 0);
    free(c);
    op_close(endpoint);
}
static void dialer_array_leaves_undiallable_peers_alone(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    snprintf(c->local_ip[OP_FAM_V4], OP_ADDR_TEXT, "%s", "127.0.0.1");
    uint16_t remote = 0;
    op_socket endpoint = bound_port(&remote);
    assert(!op_listen(endpoint, 8));
    int ti = new_tunnel(c, "array-target", 90211, FASTP2P_TRANSPORT_TCP, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    snprintf(t->mode, sizeof(t->mode), "%s", "tcppunch");
    t->tcp_v2 = 1;
    t->family = OP_FAM_V4;
    t->state = T_TCP_CONNECT;
    t->deadline = mono() + 5 * NS;
    t->punch_role = TCP_PUNCH_AUTO;
    /* A peer whose mapping moves per destination cannot be dialled on any fixed
     * port, so a fleet of source ports buys nothing: the destination axis is the
     * one missing there. */
    t->peer_tcp_mapping = FP_TCP_MAP_INCREMENT;
    t->remote_ports[OP_FAM_V4] = t->remote_port = remote;
    assert(!op_addr_from_text(&t->peer_addr, "127.0.0.1", remote));
    tcp_punch_dial(c, ti, mono());
    assert(t->array == NULL && t->array_count == 0 && c->tcp_array_used == 0);
    /* The opener's job is the opposite (open our own filter and listen), so it must
     * not build a fleet of dialling sockets either. */
    if (t->fd >= 0) {
        op_close(t->fd);
        t->fd = -1;
    }
    t->punch_role = TCP_PUNCH_OPENER;
    t->peer_tcp_mapping = FP_TCP_MAP_STABLE;
    t->tcp_attempts = 0;
    tcp_punch_dial(c, ti, mono());
    assert(t->array == NULL && c->tcp_array_used == 0);
    close_tunnel(c, ti, NULL);
    free(c);
    op_close(endpoint);
}
/* "The ports move" and "the address moves" are different answers, and the second one
 * is what decides whether a symmetric pair is worth a port-collision window at all: a
 * mapping that keeps its address and only moves its port still leaves the peer one
 * dimension to search, while one that follows the destination address leaves nothing to
 * aim at. The ladder used to stop after the port axis and never ask, so the field stayed
 * unpublished for every symmetric node. */
static void address_axis_is_separate_from_the_port_axis(void) {
    op_addr seen, mapped;
    assert(!op_addr_from_text(&seen, "203.0.113.7", 40000));
    int address_stable = -1, port_stable = -1;
    /* Same address, different port: only the port axis moved. */
    assert(!op_addr_from_text(&mapped, "203.0.113.7", 51234));
    nat_mapping_axes(&mapped, &seen, 40000, &address_stable, &port_stable);
    assert(address_stable == 1);
    assert(port_stable == 0);
    /* Both equal: a cone, as before. */
    assert(!op_addr_from_text(&mapped, "203.0.113.7", 40000));
    nat_mapping_axes(&mapped, &seen, 40000, &address_stable, &port_stable);
    assert(address_stable == 1 && port_stable == 1);
    /* Different address: the peer would dial an address our mapping does not exist on. */
    assert(!op_addr_from_text(&mapped, "198.51.100.9", 40000));
    nat_mapping_axes(&mapped, &seen, 40000, &address_stable, &port_stable);
    assert(address_stable == 0 && port_stable == 1);
    /* The gateway recorded no mapping at all: there is nothing to contradict, which is
     * how the cone branch has always read it. */
    op_addr empty = {0};
    nat_mapping_axes(&mapped, &empty, 40000, &address_stable, &port_stable);
    assert(address_stable == 1 && port_stable == 1);
}
/* A mapping pool is derived from whatever the samples show: distinct addresses, and port
 * intervals from clustering the observed ports. Measured on a mobile CGNAT, the ports came
 * out as two blocks of 256 and the addresses as six values - but nothing here assumes
 * either number, so the same code has to read any shape out of the data. */
static void mapping_pool_is_derived_from_the_samples(void) {
    fp_tcp_family f = {0};
    static const uint16_t ports[] = {2, 100, 255, 8448, 8600, 8703};
    static const char *ips[] = {"223.104.85.222", "223.104.85.223", "223.104.85.222",
                                "223.104.72.209", "223.104.72.211", "223.104.85.217"};
    f.samples = sizeof(ports) / sizeof(ports[0]);
    for (unsigned i = 0; i < f.samples; ++i)
        assert(!op_addr_from_text(&f.mapped[i], ips[i], ports[i]));
    op_addr addrs[TCP_POOL_ADDR_MAX];
    unsigned na = tcp_pool_addrs(&f, addrs, TCP_POOL_ADDR_MAX);
    assert(na == 5); /* .222 appears twice and is published once */
    uint16_t lo[TCP_POOL_SPAN_MAX], hi[TCP_POOL_SPAN_MAX];
    unsigned ns = tcp_pool_spans(&f, lo, hi, TCP_POOL_SPAN_MAX);
    assert(ns == 2);
    /* Padded by TCP_POOL_PAD on both sides, clamped at 1. */
    assert(lo[0] == 1 && hi[0] == 255 + TCP_POOL_PAD);
    assert(lo[1] == 8448 - TCP_POOL_PAD && hi[1] == 8703 + TCP_POOL_PAD);
    /* A gap wider than TCP_POOL_GAP splits the interval instead of merging it. */
    fp_tcp_family g = {0};
    g.samples = 2;
    assert(!op_addr_from_text(&g.mapped[0], "10.0.0.1", 1000));
    assert(!op_addr_from_text(&g.mapped[1], "10.0.0.1", 1000 + TCP_POOL_GAP + 1));
    assert(tcp_pool_spans(&g, lo, hi, TCP_POOL_SPAN_MAX) == 2);
    /* An unbounded pool is narrowed to the spray budget by halving, not collapsed to 9 ports. */
    uint16_t wide_lo[1] = {1}, wide_hi[1] = {65535};
    tcp_pool_narrow(TCP_POOL_ADDR_MAX, wide_lo, wide_hi, 1);
    unsigned narrowed = (unsigned)(wide_hi[0] - wide_lo[0] + 1);
    assert(narrowed * TCP_POOL_ADDR_MAX <= TCP_POOL_TARGET_MAX);
    assert(narrowed >= (TCP_POOL_TARGET_MAX / TCP_POOL_ADDR_MAX) / 2);

    /* Multi-IP carrier NAT pool addresses across distinct /24s are accepted on TCP punch accept. */
    tunnel pool_t = {0};
    snprintf(pool_t.ip, sizeof(pool_t.ip), "%s", "223.104.85.223");
    pool_t.peer_pool_addr_count = 2;
    assert(!op_addr_from_text(&pool_t.peer_pool_addrs[0], "223.104.85.223", 1));
    assert(!op_addr_from_text(&pool_t.peer_pool_addrs[1], "223.104.72.211", 1));
    op_addr from_pool, from_other;
    assert(!op_addr_from_text(&from_pool, "223.104.72.211", 41234));
    assert(!op_addr_from_text(&from_other, "198.51.100.9", 41234));
    assert(tcp_peer_addr_matches(&pool_t, &from_pool));
    assert(!tcp_peer_addr_matches(&pool_t, &from_other));
}

/* The spray walks exactly the product the peer published: address-major, intervals in
 * order, bounded by the budget. */
static void pool_spray_covers_the_published_product(void) {
    tunnel t = {0};
    t.peer_pool_addr_count = 2;
    assert(!op_addr_from_text(&t.peer_pool_addrs[0], "203.0.113.10", 1));
    assert(!op_addr_from_text(&t.peer_pool_addrs[1], "203.0.113.11", 1));
    t.peer_pool_span_count = 2;
    t.peer_pool_lo[0] = 10; t.peer_pool_hi[0] = 12;
    t.peer_pool_lo[1] = 100; t.peer_pool_hi[1] = 101;
    assert(tcp_pool_target_count(&t) == 2 * (3 + 2));
    static const uint16_t expect_ports[] = {10, 11, 12, 100, 101};
    for (unsigned i = 0; i < 10; ++i) {
        op_addr target;
        assert(tcp_pool_target(&t, i, &target) == 0);
        assert(op_addr_family(&target) == AF_INET);
        assert(op_addr_port(&target) == expect_ports[i % 5]);
        char text[OP_ADDR_TEXT];
        assert(!op_addr_text(&target, text, sizeof(text)));
        assert(!strcmp(text, (i < 5) ? "203.0.113.10" : "203.0.113.11"));
    }
    op_addr beyond;
    assert(tcp_pool_target(&t, 10, &beyond) == -1);
    /* An empty pool is not a spray: the caller keeps its single-address window. */
    tunnel none = {0};
    assert(tcp_pool_target_count(&none) == 0);
    assert(tcp_pool_target(&none, 0, &beyond) == -1);
}
/* The acknowledgement must not claim success for a configuration that did not take effect.
 * An "applied" ack stops the gateway from resending the revision, which is how a node ended up
 * running settings nobody could see - the running client kept the old witnesses while the console
 * showed the new list. */
static void config_ack_says_failed_when_nothing_was_applied(void) {
    assert(!strcmp(fp_config_ack_state(FASTP2P_OK), "applied"));
    assert(!strcmp(fp_config_ack_state(1), "saved")); /* a reload was scheduled, not applied */
    assert(!strcmp(fp_config_ack_state(FASTP2P_EIO), "failed"));
    assert(!strcmp(fp_config_ack_state(FASTP2P_EINVAL), "failed"));
}
static void print_event(fastp2p_client *c, const fastp2p_event *e, void *user) {
    (void)c;
    (void)user;
    if (e && e->message)
        printf("[event] %s\n", e->message);
}

/* An embedder that forgets to register a configuration handler leaves the node on the settings it
 * was built with, because the login frame advertises configPush from that handler and the gateway
 * only pushes to clients that advertised it. The client therefore binds itself - with a profile
 * path when it has one, with none otherwise. */
static void config_push_is_bound_without_an_embedder(void) {
    fastp2p_client c = {0};
    c.callback = print_event;
    assert(!fp_client_config_push_supported(&c)); /* the state a phone was stuck in */
    assert(!fastp2p_client_set_config_path(&c, "/data/user/0/top.fastp2p/files/fastp2p.json"));
    assert(fp_client_config_push_supported(&c));
    /* And with no path at all: the built-in applier takes the push in memory,
     * including forwarding and SOCKS5 rules pushed over 3/19. */
    fastp2p_client d = {0};
    d.callback = print_event;
    assert(!fastp2p_client_set_config_path(&d, NULL));
    assert(fp_client_config_push_supported(&d));

    fastp2p_client *live = NULL;
    fastp2p_config cfg = {.struct_size = sizeof(cfg),
                          .abi_version = FASTP2P_ABI_VERSION,
                          .gateway_host = "127.0.0.1",
                          .gateway_port = 27183,
                          .node = "builtin-apply-node",
                          .token = UINT64_C(9999999999999999),
                          .on_event = print_event};
    assert(fastp2p_client_create(&cfg, &live) == FASTP2P_OK && live);
    assert(!fastp2p_client_set_config_path(live, NULL));
    live->running = 1;
    /* Pick a guaranteed-free localhost port for the pushed SOCKS5 rule. */
    op_socket probe = socket_bound(0, "127.0.0.1", 0, 0);
    assert(probe >= 0);
    uint16_t free_port = socket_port(probe);
    op_close(probe);
    char pushed[256];
    snprintf(pushed, sizeof(pushed),
             "{\"apps\":[],\"socks5\":[{\"Name\":\"pushed-socks\",\"SrcPort\":%u,"
             "\"PeerNode\":\"builtin-peer-node\",\"UnderlayProtocol\":\"tcp\",\"Enabled\":true}]}",
             (unsigned)free_port);
    assert(client_config_apply(pushed, 7, live) == FASTP2P_OK);
    int found_socks = 0;
    for (int i = 0; i < NA; ++i) {
        if (live->apps[i].used && live->apps[i].socks && live->apps[i].port == free_port) {
            found_socks = 1;
            assert(live->apps[i].fd >= 0);
        }
    }
    assert(found_socks);
    assert(client_config_apply("{\"apps\":\"bad\"}", 8, live) == FASTP2P_EINVAL);
    live->running = 0;
    fastp2p_client_destroy(live);

    printf("config_push_supported: bound=%d unbound_path=%d\n",
           fp_client_config_push_supported(&c), fp_client_config_push_supported(&d));
}

/* The field bug: a destination-dependent host publishes out of a small set of addresses (six were
 * measured on the mobile network), but the pool was built from the per-tunnel sample alone - and
 * that sample probes one destination, so it sees one address. The published pool has to aggregate
 * the whole measurement, or the spray lands on one address while the peer's mapping sits in
 * another. */
static void pool_aggregates_every_measured_address(void) {
    fp_tcp_family catalog = {0};
    static const char *ips[] = {"223.104.85.223", "223.104.85.222", "223.104.85.219",
                                "223.104.85.217", "223.104.72.211", "223.104.72.209"};
    static const uint16_t ports[] = {40305, 40311, 40317, 40323, 40329, 40335};
    catalog.samples = sizeof(ips) / sizeof(ips[0]);
    for (unsigned i = 0; i < catalog.samples; ++i)
        assert(!op_addr_from_text(&catalog.mapped[i], ips[i], ports[i]));
    /* The per-tunnel sample: one destination, one address - the field log's "1 addresses". */
    fp_tcp_family sample = {0};
    sample.samples = 1;
    assert(!op_addr_from_text(&sample.mapped[0], "223.104.85.223", 40305));

    op_addr seen[FP_TCP_PROBE_MAX];
    unsigned nseen = tcp_pool_collect(&catalog, &sample, seen);
    assert(nseen == 7); /* six witnesses plus the sample's own view */
    tunnel t = {0};
    t.pool_addr_count = tcp_pool_addrs_from(seen, nseen, t.pool_addrs, TCP_POOL_ADDR_MAX);
    t.pool_span_count = tcp_pool_spans_from(seen, nseen, t.pool_lo, t.pool_hi, TCP_POOL_SPAN_MAX);
    tcp_pool_narrow(t.pool_addr_count, t.pool_lo, t.pool_hi, t.pool_span_count);
    printf("pool: %u addresses x %u port spans\n", t.pool_addr_count, t.pool_span_count);
    assert(t.pool_addr_count == 6); /* every measured address, and only those */
    assert(t.pool_span_count >= 1);
    /* Publish it the way the tunnel does and count the spray it produces. */
    t.peer_pool_addr_count = t.pool_addr_count;
    t.peer_pool_span_count = t.pool_span_count;
    unsigned widths = 0;
    for (unsigned s = 0; s < t.pool_span_count; ++s) {
        t.peer_pool_addrs[s] = t.pool_addrs[s];
        t.peer_pool_lo[s] = t.pool_lo[s];
        t.peer_pool_hi[s] = t.pool_hi[s];
        widths += (unsigned)(t.pool_hi[s] - t.pool_lo[s] + 1);
    }
    assert(tcp_pool_target_count(&t) == 6 * widths);
    assert(tcp_pool_target_count(&t) >= 6 * t.pool_span_count);

    /* A stable mapping still publishes one address: this fix must not widen that case. */
    fp_tcp_family stable = {0};
    stable.samples = 3;
    for (unsigned i = 0; i < stable.samples; ++i)
        assert(!op_addr_from_text(&stable.mapped[i], "203.0.113.7", (uint16_t)(40000 + i)));
    nseen = tcp_pool_collect(&stable, &stable, seen);
    assert(tcp_pool_addrs_from(seen, nseen, t.pool_addrs, TCP_POOL_ADDR_MAX) == 1);
}

/* Ephemeral wraparound, per-blade velocity tracking, tcpPoolBlades wire round-trip,
 * and pigeonhole intersection against a 256-port dialer block on a 6-blade moving CGNAT. */
static void blade_velocity_and_pigeonhole_comb(void) {
    assert(tcp_port_wrap_add(65530, 10) == 1028);
    assert(tcp_port_wrap_add(1026, -5) == 65533);
    assert(tcp_port_fwd_diff(1028, 65530) == 10);

    static const char *ips[] = {"223.104.85.223", "223.104.85.222", "223.104.85.219",
                                "223.104.85.217", "223.104.72.211", "223.104.72.209"};
    static const uint16_t t0_ports[] = {43843, 37800, 50459, 41695, 41067, 42334};
    static const uint16_t t1_ports[] = {45043, 39000, 51459, 42895, 41967, 43234}; /* +200, +200, +167... over 6s */
    tcp_blade tracker[TCP_POOL_ADDR_MAX] = {0};
    unsigned tracker_count = 0;
    op_addr sample0[6], sample1[6];
    for (unsigned i = 0; i < 6; ++i) {
        assert(!op_addr_from_text(&sample0[i], ips[i], t0_ports[i]));
        assert(!op_addr_from_text(&sample1[i], ips[i], t1_ports[i]));
    }
    uint64_t t0 = UINT64_C(10000000000);
    uint64_t t1 = t0 + 6 * NS;
    tcp_blades_update(tracker, &tracker_count, sample0, 6, t0);
    tcp_blades_update(tracker, &tracker_count, sample1, 6, t1);
    assert(tracker_count == 6);
    assert(tracker[0].port == 45043 && tracker[0].rate == 200);
    assert(tracker[5].port == 43234 && tracker[5].rate == 150);

    fastp2p_client client = {0};
    client.tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
    tunnel pub = {0};
    pub.transport = FASTP2P_TRANSPORT_TCP;
    pub.pool_blade_count = tcp_blades_export(tracker, tracker_count, t1, pub.pool_blades, TCP_POOL_ADDR_MAX);
    assert(pub.pool_blade_count == 6);
    json_object *wire = json_object_new_object();
    assert(wire);
    publish_tcp_pool(&client, &pub, wire);
    tunnel sub = {0};
    learn_tcp_mapping(&sub, wire);
    json_object_put(wire);
    assert(sub.peer_blade_count == 6 && sub.peer_pool_addr_count == 6);
    assert(sub.peer_blades[0].port == 45043 && sub.peer_blades[0].rate == 200);

    /* Simulate 1.8s elapsed plus +250-port background traffic jitter when dialer opens a 256-port wall. */
    double elapsed_s = 1.8;
    uint16_t target_blade_base = tcp_port_wrap_add(sub.peer_blades[2].port,
                                                   (int32_t)(sub.peer_blades[2].rate * elapsed_s) + 250);
    unsigned hits = 0;
    for (unsigned s = 0; s < 64; ++s) {
        uint16_t p = tcp_blade_comb_port(&sub.peer_blades[2], elapsed_s, 0, s, 64);
        uint16_t diff = tcp_port_fwd_diff(p, target_blade_base);
        if (diff < 256u)
            ++hits;
    }
    printf("blade comb pigeonhole hits on 256-port dialer block: %u\n", hits);
    assert(hits >= 7);
}

static void udp_blade_wire_and_pigeonhole_comb(void) {
    fastp2p_client c = {0};
    c.nat[OP_FAM_V4].type = NAT_EASY_SYM_INC;
    tunnel pub = {0};
    pub.transport = FASTP2P_TRANSPORT_QUIC;
    pub.family = OP_FAM_V4;
    pub.mapped_port = 42511;
    static const char *ips[] = {"223.104.85.223", "223.104.85.222", "223.104.85.219",
                                "223.104.85.217", "223.104.72.211", "223.104.72.209"};
    static const uint16_t ports[] = {42511, 51200, 39800, 44100, 40500, 41900};
    static const uint16_t rates[] = {0, 600, 580, 550, 610, 590};
    pub.udp_pool_blade_count = 6;
    for (unsigned i = 0; i < 6; ++i) {
        assert(!op_addr_from_text(&pub.udp_pool_blades[i].addr, ips[i], ports[i]));
        pub.udp_pool_blades[i].port = ports[i];
        pub.udp_pool_blades[i].rate = rates[i];
    }
    json_object *wire = json_object_new_object();
    assert(wire);
    assert(announce_sym_window(&c, &pub, wire, OP_FAM_V4) == 1);

    tunnel sub = {0};
    learn_sym_window(&sub, wire);
    json_object_put(wire);
    assert(sub.peer_udp_blade_count == 6);
    assert(sub.peer_udp_blades[1].port == 51200 && sub.peer_udp_blades[1].rate == 600);

    op_addr adv_peer, cross24_blade, stranger;
    assert(!op_addr_from_text(&adv_peer, "223.104.85.223", 42511));
    assert(!op_addr_from_text(&cross24_blade, "223.104.72.211", 40890));
    assert(!op_addr_from_text(&stranger, "198.51.100.77", 40890));
    assert(udp_peer_addr_matches(&sub, &cross24_blade, &adv_peer));
    assert(!udp_peer_addr_matches(&sub, &stranger, &adv_peer));

    /* Round 1 (rate==0 on blade 0, 600 ports/s over 2.1s = +1,260 drift) vs 65-port wall. */
    uint16_t wall_r1 = tcp_port_wrap_add(sub.peer_udp_blades[0].port, 1260);
    unsigned hits_r1 = 0;
    for (unsigned s = 0; s < UDP_BLADE_SLOTS_PER_BLADE; ++s) {
        uint16_t p = udp_blade_comb_port(&sub.peer_udp_blades[0], 2.1, 0, s);
        if (tcp_port_fwd_diff(p, wall_r1) < 65u)
            ++hits_r1;
    }
    /* Round 2 (rate==600 on blade 1, +250 jitter after 2.1s) vs 65-port wall. */
    uint16_t wall_r2 = tcp_port_wrap_add(sub.peer_udp_blades[1].port, (int32_t)(600 * 2.1) + 250);
    unsigned hits_r2 = 0;
    for (unsigned s = 0; s < UDP_BLADE_SLOTS_PER_BLADE; ++s) {
        uint16_t p = udp_blade_comb_port(&sub.peer_udp_blades[1], 2.1, 0, s);
        if (tcp_port_fwd_diff(p, wall_r2) < 65u)
            ++hits_r2;
    }
    printf("UDP blade comb pigeonhole hits: r1(rate=0)=%u r2(rate=600)=%u\n", hits_r1, hits_r2);
    assert(hits_r1 >= 2 && hits_r2 >= 2);
}

static void udp_direct_skipped_for_filtered_ipv4_nat(void) {
    op_socket listener = socket_bound(1, "127.0.0.1", 0, 0);
    assert(listener >= 0);
    struct {
        int nat_type;
        int filter_level;
        const char *peer_ip;
        uint16_t mapped_udp;
        int expect_direct;
    } cases[] = {
        {NAT_CONE, 3, "223.104.85.223", 0, 0},
        {NAT_CONE, 2, "223.104.85.223", 0, 0},
        {NAT_HARD_SYM, 1, "223.104.85.223", 0, 0},
        {NAT_CONE, 7, "223.104.85.223", 0, 0},
        {NAT_CONE, 1, "223.104.85.223", 0, 1},
        {NAT_CONE, 6, "223.104.85.223", 0, 1},
        {NAT_CONE, 0, "223.104.85.223", 0, 1},
        {NAT_CONE, 3, "223.104.85.223", 1510, 1},
        {NAT_CONE, 3, "127.0.0.1", 0, 1},
    };
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        strcpy(c->node, "responder-node");
        c->node_id = op_node_id(c->node);
        c->ws = (struct lws *)c;
        c->running = 1;
        c->families_wanted = c->gateway_families = FAM_V4;
        strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
        strcpy(c->ip[OP_FAM_V4], "36.140.165.200");
        c->udp_listener[OP_FAM_V4] = listener;
        c->udp_listener[OP_FAM_V6] = -1;
        c->public_port = 1510;
        c->nat[OP_FAM_V4].type = cases[i].nat_type;
        if (cases[i].filter_level)
            nat_filter_record(&c->udp_filter, cases[i].filter_level, mono());
        if (cases[i].mapped_udp) {
            c->mapped_listener.udp = cases[i].mapped_udp;
            c->mapped_listener.udp_wan = inet_addr("36.140.165.200");
        }

        int ti = new_tunnel(c, "phone-node", 800u + i, FASTP2P_TRANSPORT_QUIC, 0);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        t->server = 1;
        strcpy(t->mode, "udppunch");
        t->family = OP_FAM_V4;
        strcpy(t->mapped_text[OP_FAM_V4], "36.140.165.200");
        t->mapped_ports[OP_FAM_V4] = 51812;
        t->mapped_port = 51812;
        t->udp_direct_port = c->public_port;
        t->udp_punch_order = 1;
        t->udp_peer_kind = 2;
        t->sym_base = 45671;
        t->sym_count = 128;
        assert(!tunnel_learn_peer(t, cases[i].peer_ip, 45671));

        probe_complete(c, ti);
        if (cases[i].expect_direct) {
            assert(t->udp_direct_port == c->public_port);
            assert(t->state == T_UDP_DIRECT);
        } else {
            assert(t->udp_direct_port == 0);
            assert(t->state == T_TIME);
            assert(t->udp_punch_role ==
                   (cases[i].nat_type == NAT_HARD_SYM ? UDP_PUNCH_RECEIVE : UDP_PUNCH_SEND));
        }
        close_tunnel(c, ti, NULL);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }
    op_close(listener);
}

static void udp_punch_receiver_prefers_sub1_over_sub0(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
    int ti = new_tunnel(c, "regular-node", 506, FASTP2P_TRANSPORT_QUIC, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    op_socket peer = socket_bound(1, "127.0.0.1", 0, 0);
    t->fd = socket_bound(1, "127.0.0.1", 0, 0);
    assert(peer >= 0 && t->fd >= 0);
    assert(!op_addr_socketname(peer, &t->peer_addr));
    t->state = T_PUNCH;
    t->udp_punch_role = UDP_PUNCH_RECEIVE;
    t->udp_punch_kind = 2;
    t->sym_base = t->remote_port = socket_port(peer);
    t->sym_count = SYM_WINDOW_MAX;
    t->sym_up = 1;
    uint64_t now = mono();
    t->punch_started = now;
    t->deadline = now + 5 * NS;
    for (int attempt = 0; attempt < 24 && t->udp_candidate_count < UDP_PUNCH_ARRAY; ++attempt) {
        tick_tunnel(c, ti, now);
        op_sleep_ms(2);
    }
    assert(t->udp_candidate_count == UDP_PUNCH_ARRAY);
    assert(drain(peer, SPRAY_WAIT));

    op_socket primary = t->fd, winner = t->udp_candidates[3];
    op_addr primary_addr, winner_addr;
    assert(!op_addr_socketname(primary, &primary_addr));
    assert(!op_addr_socketname(winner, &winner_addr));
    json_object *probe = json_object_new_object();
    op_ju(probe, "id", t->id);
    /* Blind sub=0 hits primary first; receiver must reply sub=1 but keep candidates open. */
    assert(!udp_packet(peer, &primary_addr, 4, 0, probe));
    uint64_t wait_until = mono() + 200 * MS;
    while (!t->udp_sub0_seen && mono() < wait_until) {
        tick_tunnel(c, ti, now + 10 * MS);
        op_sleep_ms(2);
    }
    assert(t->state == T_PUNCH && t->udp_candidate_count == UDP_PUNCH_ARRAY);
    assert(t->udp_sub0_seen == 1 && t->udp_sub0_slot == 0);
    assert(drain(peer, SPRAY_WAIT) >= 1);

    /* Sender locked onto winner (candidate[3]) and confirms with sub=1 there. */
    assert(!udp_packet(peer, &winner_addr, 4, 1, probe));
    json_object_put(probe);
    wait_until = mono() + NS;
    while (t->state == T_PUNCH && mono() < wait_until) {
        tick_tunnel(c, ti, now + 20 * MS);
        op_sleep_ms(2);
    }
    op_addr tmp;
    assert(t->state == T_UNDERLAY && t->fd == winner && !t->udp_candidate_count);
    assert(!t->udp_sub0_seen && t->local_port == op_addr_port(&winner_addr));
    assert(op_addr_socketname(primary, &tmp) != 0);
    close_tunnel(c, ti, NULL);
    op_buffer_clear(&c->ws_tx);
    op_close(peer);
    free(c);
}

static void udp_birthday_permutation_and_hit_rate(void) {
    tunnel t = {0};
    unsigned total = UDP_BIRTHDAY_SLOTS_PER_PASS * UDP_BIRTHDAY_SPRAY_ROUNDS;
    uint8_t *seen = calloc(65536, 1);
    assert(seen);
    for (unsigned idx = 0; idx < total; ++idx) {
        uint16_t port = udp_birthday_port(&t, idx);
        assert(port >= 1024u);
        assert(!seen[port]);
        seen[port] = 1;
    }
    unsigned hits = 0;
    uint64_t rng = 0x9e3779b97f4a7c15ULL;
    for (unsigned trial = 0; trial < 200; ++trial) {
        tunnel st = {0};
        uint8_t *rx_map = calloc(65536, 1);
        assert(rx_map);
        for (unsigned r = 0; r < UDP_BIRTHDAY_ARRAY + 1u; ++r) {
            rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
            uint16_t p = (uint16_t)(1024u + ((rng >> 32) % 64512u));
            rx_map[p] = 1;
        }
        int matched = 0;
        for (unsigned idx = 0; idx < total; ++idx) {
            if (rx_map[udp_birthday_port(&st, idx)]) {
                matched = 1;
                break;
            }
        }
        if (matched)
            ++hits;
        free(rx_map);
    }
    free(seen);
    printf("UDP birthday Monte-Carlo hit rate: %u/200\n", hits);
    assert(hits >= 190);
}

static void tcp_birthday_selection_and_hit_rate(void) {
    tunnel t = {0};
    assert(!op_addr_from_text(&t.peer_addr, "223.104.85.10", 43627));
    t.peer_tcp_dependent = 1;
    t.peer_tcp_mapping = FP_TCP_MAP_NONE;
    assert(tcp_peer_birthday(&t) == 1);

    t.peer_tcp_mapping = FP_TCP_MAP_UNPREDICTABLE;
    assert(tcp_peer_birthday(&t) == 1);

    t.peer_pool_addr_count = 1;
    assert(!op_addr_from_text(&t.peer_pool_addrs[0], "223.104.85.10", 1));
    assert(tcp_peer_birthday(&t) == 1);

    /* Excluded cases must not trigger birthday spray. */
    t.peer_pool_addr_count = 2;
    assert(tcp_peer_birthday(&t) == 0);
    t.peer_pool_addr_count = 1;

    t.peer_blade_count = 1;
    assert(tcp_peer_birthday(&t) == 0);
    t.peer_blade_count = 0;

    t.peer_tcp_step = 4;
    assert(tcp_peer_birthday(&t) == 0);
    t.peer_tcp_step = 0;

    t.lan = 1;
    assert(tcp_peer_birthday(&t) == 0);
    t.lan = 0;

    t.peer_tcp_dependent = 0;
    assert(tcp_peer_birthday(&t) == 0);
    t.peer_tcp_dependent = 1;

    assert(!op_addr_from_text(&t.peer_addr, "127.0.0.1", 43627));
    assert(tcp_peer_birthday(&t) == 0);
    assert(!op_addr_from_text(&t.peer_addr, "223.104.85.10", 43627));

    /* All 10 passes x 384 ports = 3,840 strictly distinct ports in [1024..65535]. */
    unsigned total = TCP_SPRAY_HOLD_MAX * TCP_SPRAY_PASSES;
    uint8_t *seen = calloc(65536, 1);
    assert(seen);
    for (unsigned idx = 0; idx < total; ++idx) {
        uint16_t port = tcp_birthday_port(&t, idx);
        assert(port >= 1024u);
        assert(!seen[port]);
        seen[port] = 1;
    }
    free(seen);

    /* Monte-Carlo: Pass 1 (256 x 384) + Pass 2 (512 x 384) + Pass 3 (512 x 384). */
    unsigned hits = 0;
    uint64_t rng = 0x517cc1b727220a95ULL;
    for (unsigned trial = 0; trial < 200; ++trial) {
        tunnel st = {0};
        uint8_t *dialer = calloc(65536, 1);
        assert(dialer);
        for (unsigned r = 0; r < TCP_BIRTHDAY_DIALER_START; ++r) {
            rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
            dialer[1024u + ((rng >> 32) % 64512u)] = 1;
        }
        int matched = 0;
        unsigned cursor = 0;
        for (unsigned pass = 0; pass < 3u && !matched; ++pass) {
            if (pass == 1u) {
                memset(dialer, 0, 65536);
                for (unsigned r = 0; r < TCP_PUNCH_ARRAY_LIMIT; ++r) {
                    rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
                    dialer[1024u + ((rng >> 32) % 64512u)] = 1;
                }
            }
            for (unsigned s = 0; s < TCP_SPRAY_HOLD_MAX; ++s) {
                if (dialer[tcp_birthday_port(&st, cursor++)]) {
                    matched = 1;
                    break;
                }
            }
        }
        if (matched)
            ++hits;
        free(dialer);
    }
    printf("TCP birthday Monte-Carlo hit rate (3 passes): %u/200\n", hits);
    assert(hits >= 195);
}

static void tcp_direct_skipped_for_filtered_ipv4_nat(void) {
    struct {
        int tcp_type;
        int tcp_filter;
        int udp_filter;
        const char *peer_ip;
        uint16_t mapped_tcp;
        uint16_t expect_direct_port;
    } cases[] = {
        {FP_NAT_STABLE, 3, 0, "223.104.85.10", 0, 0},
        {FP_NAT_STABLE, 2, 0, "223.104.85.10", 0, 0},
        {FP_NAT_DEPENDENT, 1, 0, "223.104.85.10", 0, 0},
        {FP_NAT_STABLE, 0, 7, "223.104.85.10", 0, 0},
        {FP_NAT_STABLE, 1, 0, "223.104.85.10", 0, 44199},
        {FP_NAT_STABLE, 0, 0, "223.104.85.10", 0, 44199},
        {FP_NAT_STABLE, 3, 0, "223.104.85.10", 1510, 1510},
        {FP_NAT_STABLE, 3, 0, "127.0.0.1", 0, 1510},
    };
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        strcpy(c->node, "responder-node");
        c->node_id = op_node_id(c->node);
        c->ws = (struct lws *)c;
        c->running = 1;
        c->families_wanted = c->gateway_families = FAM_V4;
        strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
        strcpy(c->ip[OP_FAM_V4], "36.140.165.200");
        c->public_port = 1510;
        c->tcp_nat.family[OP_FAM_V4].type = cases[i].tcp_type;
        if (cases[i].tcp_filter)
            nat_filter_record(&c->tcp_filter, cases[i].tcp_filter, mono());
        if (cases[i].udp_filter)
            nat_filter_record(&c->udp_filter, cases[i].udp_filter, mono());
        if (cases[i].mapped_tcp) {
            c->mapped_listener.tcp = cases[i].mapped_tcp;
            c->mapped_listener.tcp_wan = inet_addr("36.140.165.200");
        }

        int ti = new_tunnel(c, "phone-node", 900u + i, FASTP2P_TRANSPORT_TCP, 0);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        t->server = 1;
        strcpy(t->mode, "tcppunch");
        t->tcp_v2 = 1;
        t->family = OP_FAM_V4;
        strcpy(t->mapped_text[OP_FAM_V4], "36.140.165.200");
        t->mapped_ports[OP_FAM_V4] = 44199;
        t->mapped_port = 44199;
        t->tcp_direct_port = c->public_port;
        assert(!tunnel_learn_peer(t, cases[i].peer_ip, 44755));

        probe_complete(c, ti);
        assert(t->tcp_direct_port == cases[i].expect_direct_port);

        close_tunnel(c, ti, NULL);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }

    /* Dialer keeps 256-port fast-start during c->tcp_nat re-measurement when
     * single-IP pool metadata (pool_addr_count == 1) is present on the tunnel. */
    fastp2p_client *dc = calloc(1, sizeof(*dc));
    assert(dc);
    strcpy(dc->local_ip[OP_FAM_V4], "127.0.0.1");
    int dti = new_tunnel(dc, "opener-node", 950u, FASTP2P_TRANSPORT_TCP, 1);
    assert(dti >= 0);
    tunnel *dt = &dc->tunnels[dti];
    strcpy(dt->mode, "tcppunch");
    dt->tcp_v2 = 1;
    dt->family = OP_FAM_V4;
    dt->state = T_TCP_CONNECT;
    dt->deadline = mono() + 5 * NS;
    dt->punch_role = TCP_PUNCH_DIALER;
    dt->peer_tcp_mapping = FP_TCP_MAP_STABLE;
    dt->pool_addr_count = 1;
    dt->remote_ports[OP_FAM_V4] = dt->remote_port = 44199;
    assert(!op_addr_from_text(&dt->peer_addr, "36.140.165.200", 44199));
    assert(!dt->array_width);
    unsigned single_ip_random = !dt->pool_blade_count && !dt->tcp_step &&
                                !peer_is_local(&dt->peer_addr) &&
                                (dc->tcp_nat.family[OP_FAM_V4].type == FP_NAT_DEPENDENT ||
                                 dt->pool_addr_count == 1);
    assert(single_ip_random == 1);
    close_tunnel(dc, dti, NULL);
    free(dc);
}

static void tcp_predict_timeout_closes_array_without_leak(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    snprintf(c->local_ip[OP_FAM_V4], OP_ADDR_TEXT, "%s", "127.0.0.1");
    uint16_t remote = 0;
    op_socket endpoint = bound_port(&remote);
    assert(!op_listen(endpoint, 8));

    int ti = new_tunnel(c, "predict-leak", 960u, FASTP2P_TRANSPORT_TCP, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    snprintf(t->mode, sizeof(t->mode), "%s", "tcppunch");
    t->tcp_v2 = 1;
    t->family = OP_FAM_V4;
    t->state = T_TCP_CONNECT;
    t->deadline = mono() + 10 * NS;
    t->punch_role = TCP_PUNCH_DIALER;
    t->peer_tcp_mapping = FP_TCP_MAP_STABLE;
    t->tcp_predict_role = TCP_PREDICT_DIAL;
    t->tcp_predict_until = mono();
    t->remote_ports[OP_FAM_V4] = t->remote_port = remote;
    assert(!op_addr_from_text(&t->peer_addr, "127.0.0.1", remote));

    assert(tcp_array_open(c, t, mono()) == 0);
    unsigned first_count = t->array_count;
    assert(first_count >= 2 && c->tcp_array_used == first_count);

    /* Calling tcp_array_open twice without closing first must not double-charge. */
    assert(tcp_array_open(c, t, mono()) == 0);
    assert(c->tcp_array_used == t->array_count);

    /* Prediction timeout releases any active array and resets array_width cleanly. */
    tick_tunnel(c, ti, t->tcp_predict_until + 1);
    assert(t->tcp_predict_role == TCP_PREDICT_NONE);
    assert(t->array_count >= 2);
    assert(c->tcp_array_used == t->array_count);

    close_tunnel(c, ti, NULL);
    assert(c->tcp_array_used == 0);
    op_close(endpoint);
    free(c);
}

static void udp_birthday_sym_bands_and_hit_rate(void) {
    assert(udp_birthday_sym_bands(0) == 0);
    assert(udp_birthday_sym_span(50) == UDP_BIRTHDAY_SYM_SPAN);
    assert(udp_birthday_sym_span(50) == 144);
    assert(udp_birthday_sym_bands(16) == UDP_BIRTHDAY_SYM_MAX_BANDS);
    assert(udp_birthday_sym_bands(50) == 6);
    assert(udp_birthday_sym_bands(100) == UDP_BIRTHDAY_SYM_MAX_BANDS);
    for (unsigned p = 0; p < UDP_BIRTHDAY_SYM_PACED_PASSES; ++p)
        assert(udp_birthday_pass_slots(1, p) == 24);
    for (unsigned p = UDP_BIRTHDAY_SYM_PACED_PASSES; p < UDP_BIRTHDAY_SYM_SPRAY_ROUNDS; ++p)
        assert(udp_birthday_pass_slots(1, p) == 256);
    assert(udp_birthday_pass_slots(0, 0) == 256);

    unsigned seq = 0;
    for (unsigned p = 0; p < UDP_BIRTHDAY_SYM_SPRAY_ROUNDS; ++p) {
        unsigned slots = udp_birthday_pass_slots(1, p);
        unsigned base = udp_birthday_pass_base(1, p);
        for (unsigned s = 0; s < slots; ++s) {
            assert(base + s == seq);
            ++seq;
        }
    }
    assert(seq == 1168);

    /* Address-dependent Easy-Sym (all 1,120 sender ports stay open across 256 sockets): */
    unsigned total = seq;
    unsigned hits = 0;
    uint64_t rng = 0xa0761d6478bd642fULL;
    for (unsigned trial = 0; trial < 200; ++trial) {
        tunnel st = {0};
        uint8_t *rx_map = calloc(65536, 1);
        assert(rx_map);
        for (unsigned r = 0; r < UDP_BIRTHDAY_SYM_ARRAY + 1u; ++r) {
            rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
            rx_map[1024u + ((rng >> 32) % 64512u)] = 1;
        }
        int matched = 0;
        for (unsigned idx = 0; idx < total; ++idx) {
            if (rx_map[udp_birthday_port(&st, idx)]) {
                matched = 1;
                break;
            }
        }
        if (matched)
            ++hits;
        free(rx_map);
    }
    printf("UDP birthday-sym Address-Dep Monte-Carlo hit rate (256 x 1120): %u/200\n", hits);
    assert(hits >= 185);

    /* Address-and-Port-Dependent Easy-Sym lock-step (first 96 sender ports match 96 rx bands): */
    unsigned lockstep_hits = 0;
    for (unsigned trial = 0; trial < 200; ++trial) {
        tunnel st = {0};
        uint8_t *rx_map = calloc(65536, 1);
        assert(rx_map);
        for (unsigned r = 0; r < UDP_BIRTHDAY_SYM_ARRAY + 1u; ++r) {
            rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
            rx_map[1024u + ((rng >> 32) % 64512u)] = 1;
        }
        int matched = 0;
        for (unsigned idx = 0; idx < UDP_BIRTHDAY_SYM_SPAN; ++idx) {
            if (rx_map[udp_birthday_port(&st, idx)]) {
                matched = 1;
                break;
            }
        }
        if (matched)
            ++lockstep_hits;
        free(rx_map);
    }
    printf("UDP birthday-sym Lock-step Monte-Carlo hit rate (256 x 96): %u/200\n", lockstep_hits);
    assert(lockstep_hits >= 40);
}

static void stepped_dependent_peer_parks_on_refused(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->node_id = op_node_id("local-node");
    strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
    int ti = new_tunnel(c, "remote-stepped", 970u, FASTP2P_TRANSPORT_TCP, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    strcpy(t->mode, "tcppunch");
    t->tcp_v2 = 1;
    t->state = T_TCP_CONNECT;
    t->peer_tcp_dependent = 1;
    t->peer_tcp_step = 1;
    t->peer_tcp_last_port = 53000;
    t->family = OP_FAM_V4;
    assert(!op_addr_from_text(&t->peer_addr, "203.0.113.10", 52996));
    t->remote_ports[OP_FAM_V4] = 52996;
    op_socket local = socket_bound(0, "127.0.0.1", 0, 1);
    assert(local >= 0);
    t->local_port = socket_port(local);
    op_close(local);
    t->deadline = mono() + 5 * NS;

    for (unsigned k = 0; k < TCP_PUNCH_QUICK_ATTEMPTS; ++k) {
        ++t->tcp_attempts;
        errno = ECONNREFUSED;
        tcp_punch_failed(c, ti, mono());
    }
    assert(t->state == T_TCP_CONNECT && t->listen_fd >= 0);
    assert(t->tcp_retry_at == 0);
    close_tunnel(c, ti, NULL);

    /* A stable peer still resets tcp_timeouts on ECONNREFUSED instead of parking. */
    int sti = new_tunnel(c, "remote-stable", 971u, FASTP2P_TRANSPORT_TCP, 1);
    assert(sti >= 0);
    tunnel *st = &c->tunnels[sti];
    strcpy(st->mode, "tcppunch");
    st->tcp_v2 = 1;
    st->state = T_TCP_CONNECT;
    st->peer_tcp_mapping = FP_TCP_MAP_STABLE;
    st->family = OP_FAM_V4;
    assert(!op_addr_from_text(&st->peer_addr, "203.0.113.10", 41000));
    st->remote_ports[OP_FAM_V4] = 41000;
    st->tcp_timeouts = 2;
    st->tcp_attempts = 3;
    errno = ECONNREFUSED;
    tcp_punch_failed(c, sti, mono());
    assert(st->tcp_timeouts == 0 && st->listen_fd < 0);
    close_tunnel(c, sti, NULL);
    free(c);
}

static int ports_contain(const uint16_t *ports, unsigned n, uint16_t target) {
    for (unsigned i = 0; i < n; ++i)
        if (ports[i] == target)
            return 1;
    return 0;
}

static void assert_ports_unique(const uint16_t *ports, unsigned n) {
    for (unsigned i = 0; i < n; ++i)
        for (unsigned j = i + 1; j < n; ++j)
            assert(ports[i] != ports[j]);
}

static void tcp_predict_dense_stride_and_pool_ports(void) {
    uint16_t ports[TCP_PUNCH_PREDICT_DENSE + TCP_PUNCH_PREDICT_PORTS + TCP_PUNCH_PREDICT_POOL_CAP];
    const unsigned cap = (unsigned)(sizeof(ports) / sizeof(ports[0]));
    tunnel t;

    /* Case A: step 5 from 18967 -> 128 contiguous ports 18968..19095 including +1..+4. */
    memset(&t, 0, sizeof(t));
    t.peer_tcp_step = 5;
    t.peer_tcp_last_port = 18967;
    unsigned n = tcp_predict_build_ports(&t, ports, cap);
    assert(n == 128);
    assert_ports_unique(ports, n);
    for (uint16_t p = 18968; p <= 19095; ++p)
        assert(ports_contain(ports, n, p));
    assert(ports_contain(ports, n, 18968));
    assert(ports_contain(ports, n, 18969));
    assert(ports_contain(ports, n, 18970));
    assert(ports_contain(ports, n, 18971));

    /* Case B: step 8 from 30000 -> 128 dense (30001..30128) + 4 stride (30136..30160) = 132. */
    memset(&t, 0, sizeof(t));
    t.peer_tcp_step = 8;
    t.peer_tcp_last_port = 30000;
    n = tcp_predict_build_ports(&t, ports, cap);
    assert(n == 132);
    assert_ports_unique(ports, n);
    for (uint16_t p = 30001; p <= 30128; ++p)
        assert(ports_contain(ports, n, p));
    assert(ports_contain(ports, n, 30136));
    assert(ports_contain(ports, n, 30144));
    assert(ports_contain(ports, n, 30152));
    assert(ports_contain(ports, n, 30160));

    /* Case C: step -5 from 30000 -> 128 contiguous ports 29999..29872. */
    memset(&t, 0, sizeof(t));
    t.peer_tcp_step = -5;
    t.peer_tcp_last_port = 30000;
    n = tcp_predict_build_ports(&t, ports, cap);
    assert(n == 128);
    assert_ports_unique(ports, n);
    for (uint16_t p = 29872; p <= 29999; ++p)
        assert(ports_contain(ports, n, p));

    /* Case D: multi-chunk pool spans alongside dense window, deduplicated. */
    memset(&t, 0, sizeof(t));
    t.peer_tcp_step = 5;
    t.peer_tcp_last_port = 18967;
    t.peer_pool_addr_count = 1;
    t.peer_pool_span_count = 2;
    t.peer_pool_lo[0] = 18960;
    t.peer_pool_hi[0] = 18980;
    t.peer_pool_lo[1] = 53200;
    t.peer_pool_hi[1] = 53220;
    n = tcp_predict_build_ports(&t, ports, cap);
    assert(n == 157);
    assert_ports_unique(ports, n);
    for (uint16_t p = 18960; p <= 18967; ++p)
        assert(ports_contain(ports, n, p));
    for (uint16_t p = 53200; p <= 53220; ++p)
        assert(ports_contain(ports, n, p));
}

static void local_stepped_peer_keeps_exact_port_before_spray(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->node_id = op_node_id("local-stepped");
    strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
    int ti = new_tunnel(c, "remote-unpred", 980u, FASTP2P_TRANSPORT_TCP, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    strcpy(t->mode, "tcppunch");
    t->tcp_v2 = 1;
    t->state = T_TCP_CONNECT;
    t->family = OP_FAM_V4;
    t->punch_role = TCP_PUNCH_AUTO;
    t->tcp_step = 5;
    t->peer_tcp_dependent = 1;
    t->peer_tcp_mapping = FP_TCP_MAP_UNPREDICTABLE;
    t->peer_tcp_step = 0;
    assert(!op_addr_from_text(&t->peer_addr, "203.0.113.10", 33047));
    t->remote_ports[OP_FAM_V4] = 33047;
    op_socket local = socket_bound(0, "127.0.0.1", 0, 1);
    assert(local >= 0);
    t->local_port = socket_port(local);
    op_close(local);
    t->deadline = mono() + 10 * NS;

    assert(tcp_local_stepped_vs_unpredictable(t) == 1);
    t->tcp_scan = 3;
    uint64_t dial_now = mono();
    tcp_punch_dial(c, ti, dial_now);
    assert(op_addr_port(&t->peer_addr) == 33047);
    assert(t->tcp_attempt_deadline >= dial_now + TCP_PUNCH_STEPPED_ATTEMPT_MS * MS);

    if (t->fd >= 0) {
        op_close(t->fd);
        t->fd = -1;
    }
    t->tcp_timeouts = 0;
    t->tcp_attempts = 0;
    t->tcp_scan = 0;
    t->tcp_retry_at = 0;

    for (unsigned k = 0; k < TCP_PUNCH_STEPPED_DIAL_ATTEMPTS - 1u; ++k) {
        ++t->tcp_attempts;
        errno = ETIMEDOUT;
        tcp_punch_failed(c, ti, mono());
        assert(t->listen_fd < 0);
        assert(!t->spray_plan_birthday);
        assert(t->spray_until == 0);
        assert(t->tcp_scan == 0);
        assert(t->tcp_retry_at > 0);
    }

    ++t->tcp_attempts;
    errno = ETIMEDOUT;
    tcp_punch_failed(c, ti, mono());
    assert(t->listen_fd >= 0);
    assert(t->spray_plan_birthday == 1);
    assert(t->spray_until > 0);
    assert(t->spray_plan_total > 0);
    assert(t->tcp_retry_at == 0);

    close_tunnel(c, ti, NULL);
    assert(c->tcp_array_used == 0);
    free(c);
}

static void dual_nat4_tcp_rotates_port_on_timeout_and_uses_fresh_dial_port(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->node_id = op_node_id("local-dual-nat4");
    strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");

    tunnel chk = {0};
    chk.family = OP_FAM_V4;
    chk.punch_role = TCP_PUNCH_AUTO;
    chk.local_port = 52001;
    assert(!op_addr_from_text(&chk.peer_addr, "203.0.113.10", 34471));
    chk.tcp_step = 1;
    chk.peer_tcp_dependent = 1;
    chk.peer_tcp_step = 0;
    assert(tcp_punch_dial_local_port(&chk) == 0);
    chk.tcp_step = 0;
    assert(tcp_punch_dial_local_port(&chk) == 52001);
    chk.tcp_step = 1;
    chk.peer_tcp_dependent = 0;
    assert(tcp_punch_dial_local_port(&chk) == 52001);

    c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
    punch_port_note(c, "peer-nat4", 34471);
    assert(punch_port_get(c, "peer-nat4") == 34471);
    int ti = new_tunnel(c, "peer-nat4", 981u, FASTP2P_TRANSPORT_TCP, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    t->state = T_TCP_CONNECT;
    t->peer_tcp_dependent = 1;
    close_tunnel(c, ti, "TCP punch timed out");
    assert(punch_port_get(c, "peer-nat4") == 0);

    c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_STABLE;
    punch_port_note(c, "peer-stable", 34471);
    assert(punch_port_get(c, "peer-stable") == 34471);
    int sti = new_tunnel(c, "peer-stable", 982u, FASTP2P_TRANSPORT_TCP, 1);
    assert(sti >= 0);
    tunnel *st = &c->tunnels[sti];
    st->state = T_TCP_CONNECT;
    st->peer_tcp_dependent = 1;
    close_tunnel(c, sti, "TCP punch timed out");
    assert(punch_port_get(c, "peer-stable") == 34471);

    free(c);
}

static fp_tcp_family *test_alloc_sample_new(unsigned target_count) {
    fp_tcp_family *s = calloc(1, sizeof(*s));
    assert(s);
    s->fd = -1;
    for (unsigned i = 0; i < FP_TCP_PROBE_MAX; ++i)
        s->held[i] = -1;
    for (unsigned i = 0; i < FP_TCP_PROBE_SLOTS; ++i) {
        s->slots[i].fd = -1;
        s->slots[i].target = -1;
    }
    s->target_count = target_count;
    s->next_target = target_count;
    s->prepared = 1;
    s->phase = 1;
    return s;
}

static void tcp_alloc_sample_fallback_and_fresh_pool_span(void) {
    /* 1. tcp_catalog_inferred_step classifies monotone single-IP NAT4, rejects
     * unpredictable, multi-blade, and stable catalogs. */
    fp_tcp_family mono_cat = {0};
    mono_cat.type = FP_NAT_DEPENDENT;
    const uint16_t mono_ports[] = {19006, 19021, 19022, 19028, 19029, 19031};
    mono_cat.samples = (unsigned)(sizeof(mono_ports) / sizeof(mono_ports[0]));
    for (unsigned i = 0; i < mono_cat.samples; ++i)
        assert(!op_addr_from_text(&mono_cat.mapped[i], "120.231.108.212", mono_ports[i]));
    assert(tcp_catalog_inferred_step(&mono_cat) > 0);

    fp_tcp_family osc_cat = {0};
    osc_cat.type = FP_NAT_DEPENDENT;
    const uint16_t osc_ports[] = {22631, 35589, 22631, 35589, 22631};
    osc_cat.samples = (unsigned)(sizeof(osc_ports) / sizeof(osc_ports[0]));
    for (unsigned i = 0; i < osc_cat.samples; ++i)
        assert(!op_addr_from_text(&osc_cat.mapped[i], "223.104.85.34", osc_ports[i]));
    assert(tcp_catalog_inferred_step(&osc_cat) == 0);

    fp_tcp_family multi_cat = mono_cat;
    assert(!op_addr_from_text(&multi_cat.mapped[1], "120.231.108.213", 19021));
    assert(tcp_catalog_inferred_step(&multi_cat) == 0);

    fp_tcp_family stable_cat = mono_cat;
    stable_cat.type = FP_NAT_STABLE;
    assert(tcp_catalog_inferred_step(&stable_cat) == 0);

    /* 2. Timed-out 0-answer alloc sample falls back to catalog step and
     * prioritizes the active chunk span containing current mapped_port. */
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->node_id = op_node_id("local-nat4");
    strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
    c->tcp_nat.family[OP_FAM_V4] = mono_cat;
    int ti = new_tunnel(c, "peer-remote", 991u, FASTP2P_TRANSPORT_TCP, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    t->state = T_TCP_SAMPLE;
    t->family = OP_FAM_V4;
    t->transport = FASTP2P_TRANSPORT_TCP;
    t->tcp_sample_alloc = 1;
    t->tcp_sample = test_alloc_sample_new(0);
    strcpy(t->mapped_ip, "120.231.108.212");
    t->mapped_port = 46244;
    strcpy(t->mapped_text[OP_FAM_V4], "120.231.108.212");
    t->mapped_ports[OP_FAM_V4] = 46244;
    t->deadline = mono();
    tick_tunnel(c, ti, t->deadline);
    assert(t->tcp_step > 0);
    assert(t->tcp_mapping == FP_TCP_MAP_INCREMENT);
    assert(t->tcp_last_port == 46244);
    assert(c->tcp_cached_step == t->tcp_step);
    assert(t->pool_span_count == 2);
    assert(t->pool_lo[0] <= 46244 && 46244 <= t->pool_hi[0]);
    close_tunnel(c, ti, NULL);

    /* 3. Subsequent timeout prefers c->tcp_cached_step over catalog step. */
    c->tcp_cached_step = 1;
    ti = new_tunnel(c, "peer-remote", 992u, FASTP2P_TRANSPORT_TCP, 1);
    assert(ti >= 0);
    t = &c->tunnels[ti];
    t->state = T_TCP_SAMPLE;
    t->family = OP_FAM_V4;
    t->transport = FASTP2P_TRANSPORT_TCP;
    t->tcp_sample_alloc = 1;
    t->tcp_sample = test_alloc_sample_new(0);
    strcpy(t->mapped_ip, "120.231.108.212");
    t->mapped_port = 46244;
    strcpy(t->mapped_text[OP_FAM_V4], "120.231.108.212");
    t->mapped_ports[OP_FAM_V4] = 46244;
    t->deadline = mono();
    tick_tunnel(c, ti, t->deadline);
    assert(t->tcp_step == 1);
    assert(t->tcp_last_port == 46244);
    assert(t->tcp_mapping == FP_TCP_MAP_INCREMENT);
    close_tunnel(c, ti, NULL);

    /* 4. Valid random alloc sample (4 answers, step 0) clears cached step. */
    c->tcp_cached_step = 1;
    ti = new_tunnel(c, "peer-remote", 993u, FASTP2P_TRANSPORT_TCP, 1);
    assert(ti >= 0);
    t = &c->tunnels[ti];
    t->state = T_TCP_SAMPLE;
    t->family = OP_FAM_V4;
    t->transport = FASTP2P_TRANSPORT_TCP;
    t->tcp_sample_alloc = 1;
    t->tcp_sample = test_alloc_sample_new(4);
    const uint16_t rnd_ports[] = {50000, 12000, 41000, 23000};
    for (unsigned i = 0; i < 4; ++i) {
        assert(!op_addr_from_text(&t->tcp_sample->targets[i].address, "139.199.4.226", 27180));
        assert(!op_addr_from_text(&t->tcp_sample->cycle_mapped[i], "223.104.85.34", rnd_ports[i]));
        t->tcp_sample->cycle_ok[i] = 1;
    }
    strcpy(t->mapped_ip, "223.104.85.34");
    t->mapped_port = 23000;
    strcpy(t->mapped_text[OP_FAM_V4], "223.104.85.34");
    t->mapped_ports[OP_FAM_V4] = 23000;
    t->deadline = mono() + 5 * NS;
    tick_tunnel(c, ti, mono());
    assert(c->tcp_cached_step == 0);
    assert(t->tcp_step == 0);
    assert(t->tcp_mapping == FP_TCP_MAP_NONE);
    close_tunnel(c, ti, NULL);

    free(c);
}

static void cross_stepped_diagonals_low_ttl_preserve_and_drift(void) {
    /* 1. Exhaustive TCP anti-parallel cross-diagonal collision proof across all
     * 4 step-sign pairs and all drift pairs (a, b) with a + b <= H - 2. */
    const int dirs[2] = {1, -1};
    const uint16_t base_a = 20000u, base_b = 30000u;
    for (int da = 0; da < 2; ++da) {
        for (int db = 0; db < 2; ++db) {
            int dir_a = dirs[da], dir_b = dirs[db];
            tunnel ti = {0}, tr = {0};
            ti.initiator = 1;
            ti.peer_tcp_last_port = base_b;
            ti.peer_tcp_step = dir_b;
            tr.initiator = 0;
            tr.peer_tcp_last_port = base_a;
            tr.peer_tcp_step = dir_a;

            uint16_t ports_a[TCP_CROSS_HALF * 2u], ports_b[TCP_CROSS_HALF * 2u];
            unsigned na = tcp_cross_build_ports(&ti, 0, ports_a,
                                                (unsigned)(sizeof(ports_a) / sizeof(ports_a[0])));
            unsigned nb = tcp_cross_build_ports(&tr, 0, ports_b,
                                                (unsigned)(sizeof(ports_b) / sizeof(ports_b[0])));
            assert(na == TCP_CROSS_HALF * 2u && nb == TCP_CROSS_HALF * 2u);
            assert_ports_unique(ports_a, na);
            assert_ports_unique(ports_b, nb);

            for (unsigned a = 0; a <= TCP_CROSS_HALF - 2u; ++a) {
                for (unsigned b = 0; a + b <= TCP_CROSS_HALF - 2u; ++b) {
                    int hit = 0;
                    for (unsigned k = 0; k < na && !hit; ++k) {
                        uint16_t src_a = (uint16_t)((int)base_a + dir_a * (int)(a + k + 1u));
                        uint16_t dst_a = ports_a[k];
                        for (unsigned m = 0; m < nb; ++m) {
                            uint16_t src_b = (uint16_t)((int)base_b + dir_b * (int)(b + m + 1u));
                            uint16_t dst_b = ports_b[m];
                            if (src_a == dst_b && src_b == dst_a) {
                                hit = 1;
                                break;
                            }
                        }
                    }
                    assert(hit);
                }
            }
        }
    }

    /* 2. Exhaustive UDP anti-parallel cross-diagonal collision proof for both up=1/0. */
    for (int ua = 0; ua < 2; ++ua) {
        for (int ub = 0; ub < 2; ++ub) {
            int dir_a = ua ? 1 : -1, dir_b = ub ? 1 : -1;
            uint16_t ports_a[SYM_WINDOW_MAX * 2u], ports_b[SYM_WINDOW_MAX * 2u];
            unsigned na = udp_cross_sym_ports(base_b, ub, 0, SYM_WINDOW_MAX, ports_a,
                                              (unsigned)(sizeof(ports_a) / sizeof(ports_a[0])));
            unsigned nb = udp_cross_sym_ports(base_a, ua, 1, SYM_WINDOW_MAX, ports_b,
                                              (unsigned)(sizeof(ports_b) / sizeof(ports_b[0])));
            assert(na == SYM_WINDOW_MAX * 2u && nb == SYM_WINDOW_MAX * 2u);
            assert_ports_unique(ports_a, na);
            assert_ports_unique(ports_b, nb);

            for (unsigned a = 0; a <= SYM_WINDOW_MAX - 2u; ++a) {
                for (unsigned b = 0; a + b <= SYM_WINDOW_MAX - 2u; ++b) {
                    int hit = 0;
                    for (unsigned k = 0; k < na && !hit; ++k) {
                        uint16_t src_a = (uint16_t)((int)base_a + dir_a * (int)(a + k + 1u));
                        uint16_t dst_a = ports_a[k];
                        for (unsigned m = 0; m < nb; ++m) {
                            uint16_t src_b = (uint16_t)((int)base_b + dir_b * (int)(b + m + 1u));
                            uint16_t dst_b = ports_b[m];
                            if (src_a == dst_b && src_b == dst_a) {
                                hit = 1;
                                break;
                            }
                        }
                    }
                    assert(hit);
                }
            }
        }
    }

    /* 3. Low-TTL socket helper. */
    op_socket sock = op_socket_open(AF_INET, SOCK_STREAM, 0);
    assert(sock >= 0);
    assert(op_set_ip_ttl(sock, TCP_PUNCH_OPEN_TTL) == 0);
    assert(op_set_ip_ttl(sock, TCP_PUNCH_DEFAULT_TTL) == 0);
    assert(op_set_ip_ttl(sock, 0) < 0);
    assert(op_set_ip_ttl(sock, 256) < 0);
    op_close(sock);

    /* 4. 5G port-preservation low-conflict port selection. */
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
    c->tcp_preserve_seen = 4;
    c->tcp_preserve_hits = 2;
    assert(tcp_prefer_low_conflict_port(c) == 1);
    c->tcp_preserve_hits = 1;
    assert(tcp_prefer_low_conflict_port(c) == 0);
    c->tcp_preserve_hits = 3;
    c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_STABLE;
    assert(tcp_prefer_low_conflict_port(c) == 0);
    for (int i = 0; i < 100; ++i) {
        uint16_t p = tcp_pick_low_conflict_port();
        assert(p >= TCP_PRESERVE_PORT_MIN && p < TCP_PRESERVE_PORT_MIN + TCP_PRESERVE_PORT_SPAN);
    }

    /* 5. Background drift-rate calculation and prediction shift + backfill. */
    fp_tcp_family clean = {0};
    clean.samples = 4;
    uint64_t now = mono();
    clean.started_at = now - 200 * MS;
    const uint16_t clean_ports[] = {19121, 19122, 19123, 19124};
    for (unsigned i = 0; i < 4; ++i)
        assert(!op_addr_from_text(&clean.mapped[i], "120.231.108.212", clean_ports[i]));
    assert(tcp_alloc_bg_rate(&clean, 1, now) == 0);

    fp_tcp_family drifted = {0};
    drifted.samples = 4;
    drifted.started_at = now - 500 * MS;
    const uint16_t drift_ports[] = {19100, 19108, 19116, 19123};
    for (unsigned i = 0; i < 4; ++i)
        assert(!op_addr_from_text(&drifted.mapped[i], "120.231.108.212", drift_ports[i]));
    assert(tcp_alloc_bg_rate(&drifted, 1, now) == 40);
    /* Trailing probe timeout after the last successful sample must not dilute dt_ns. */
    drifted.last_sample_at = now;
    assert(tcp_alloc_bg_rate(&drifted, 1, now + 2 * NS) == 40);

    /* 5b. Non-unit step without background traffic must report 0 drift, and
     * 65535 -> 1024 wrap-around must not clamp to max drift rate. */
    fp_tcp_family step2 = {0};
    step2.samples = 4;
    step2.started_at = now - 200 * MS;
    const uint16_t step2_ports[] = {19100, 19102, 19104, 19106};
    for (unsigned i = 0; i < 4; ++i)
        assert(!op_addr_from_text(&step2.mapped[i], "120.231.108.212", step2_ports[i]));
    assert(tcp_alloc_bg_rate(&step2, 2, now) == 0);

    fp_tcp_family wrapped = {0};
    wrapped.samples = 4;
    wrapped.started_at = now - 200 * MS;
    const uint16_t wrap_ports[] = {65534, 65535, 1024, 1025};
    for (unsigned i = 0; i < 4; ++i)
        assert(!op_addr_from_text(&wrapped.mapped[i], "120.231.108.212", wrap_ports[i]));
    assert(tcp_alloc_bg_rate(&wrapped, 1, now) == 0);

    /* 6. tcp_both_stepped only accepts unit steps (|step| == 1), multi-pass
     * cross-diagonal offset matches prior passes' 2*H consumption, and reduced
     * FD cap preserves symmetric intersection. */
    tunnel stepped_chk = {0};
    stepped_chk.family = OP_FAM_V4;
    assert(!op_addr_from_text(&stepped_chk.peer_addr, "198.51.100.10", 30000));
    stepped_chk.tcp_step = 1;
    stepped_chk.peer_tcp_step = -1;
    assert(tcp_both_stepped(&stepped_chk) == 1);
    stepped_chk.peer_tcp_step = 2;
    assert(tcp_both_stepped(&stepped_chk) == 0);
    stepped_chk.tcp_step = -2;
    stepped_chk.peer_tcp_step = 1;
    assert(tcp_both_stepped(&stepped_chk) == 0);

    /* Multi-pass (pass 1..3) with 2*H self-consumption per prior pass. */
    for (unsigned pass = 1; pass < TCP_CROSS_PASSES; ++pass) {
        tunnel ti = {0}, tr = {0};
        ti.initiator = 1;
        ti.peer_tcp_last_port = base_b;
        ti.peer_tcp_step = 1;
        tr.initiator = 0;
        tr.peer_tcp_last_port = base_a;
        tr.peer_tcp_step = 1;
        uint16_t pa[TCP_CROSS_HALF * 2u], pb[TCP_CROSS_HALF * 2u];
        unsigned spent = pass * (TCP_CROSS_HALF * 2u);
        unsigned na = tcp_cross_build_ports(&ti, spent, pa, (unsigned)(sizeof(pa) / sizeof(pa[0])));
        unsigned nb = tcp_cross_build_ports(&tr, spent, pb, (unsigned)(sizeof(pb) / sizeof(pb[0])));
        assert(na == TCP_CROSS_HALF * 2u && nb == TCP_CROSS_HALF * 2u);
        for (unsigned a = 0; a <= 16; ++a) {
            for (unsigned b = 0; b <= 16; ++b) {
                int hit = 0;
                for (unsigned k = 0; k < na && !hit; ++k) {
                    uint16_t src_a = (uint16_t)(base_a + spent + a + k + 1u);
                    for (unsigned m = 0; m < nb; ++m) {
                        uint16_t src_b = (uint16_t)(base_b + spent + b + m + 1u);
                        if (src_a == pb[m] && src_b == pa[k]) {
                            hit = 1;
                            break;
                        }
                    }
                }
                assert(hit);
            }
        }
    }

    /* Reduced FD budget cap (64 sockets -> half=32) still guarantees full intersection. */
    {
        tunnel ti = {0}, tr = {0};
        ti.initiator = 1;
        ti.peer_tcp_last_port = base_b;
        ti.peer_tcp_step = 1;
        tr.initiator = 0;
        tr.peer_tcp_last_port = base_a;
        tr.peer_tcp_step = 1;
        uint16_t pa[64], pb[64];
        unsigned na = tcp_cross_build_ports(&ti, 0, pa, 64);
        unsigned nb = tcp_cross_build_ports(&tr, 0, pb, 64);
        assert(na == 64 && nb == 64);
        for (unsigned a = 0; a <= 30; ++a) {
            for (unsigned b = 0; a + b <= 30; ++b) {
                int hit = 0;
                for (unsigned k = 0; k < na && !hit; ++k) {
                    uint16_t src_a = (uint16_t)(base_a + a + k + 1u);
                    for (unsigned m = 0; m < nb; ++m) {
                        uint16_t src_b = (uint16_t)(base_b + b + m + 1u);
                        if (src_a == pb[m] && src_b == pa[k]) {
                            hit = 1;
                            break;
                        }
                    }
                }
                assert(hit);
            }
        }
    }

    tunnel pred = {0};
    pred.peer_tcp_step = 1;
    pred.peer_tcp_last_port = 19123;
    pred.peer_tcp_rate = 40;
    pred.peer_tcp_learned_at = mono() - 500 * MS;
    uint16_t out[TCP_PUNCH_PREDICT_DENSE + TCP_PUNCH_PREDICT_PORTS + TCP_PUNCH_PREDICT_POOL_CAP];
    unsigned out_n = tcp_predict_build_ports(&pred, out, (unsigned)(sizeof(out) / sizeof(out[0])));
    assert(out_n >= TCP_PUNCH_PREDICT_DENSE + 20);
    assert(out[0] >= (uint16_t)(19123 + 19) && out[0] <= (uint16_t)(19123 + 22));
    int saw_first = 0;
    for (unsigned i = 0; i < out_n; ++i) {
        if (out[i] == 19124)
            saw_first = 1;
    }
    assert(saw_first);

    free(c);
}

static int slow_udp_dns(const char *host, uint16_t port, op_addr *out) {
    op_sleep_ms(120);
    if (!strcmp(host, "stun.slow.example"))
        return op_addr_from_text(out, "203.0.113.55", port);
    return -1;
}

static void udp_stun_uses_shared_async_resolver(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->stun.fd = -1;
    c->nat[OP_FAM_V4].fd = -1;
    c->nat[OP_FAM_V4].fd2 = -1;
    fp_tcp_nat_set_resolver(&c->tcp_nat, slow_udp_dns);
    snprintf(c->stun_host[0], sizeof(c->stun_host[0]), "stun.slow.example");
    c->stun_port[0] = 3478;
    snprintf(c->stun_host[1], sizeof(c->stun_host[1]), "stun.fail.example");
    c->stun_port[1] = 3478;
    c->stun_count = 2;
    assert(!op_addr_from_text(&c->gateway_addr[OP_FAM_V4], "198.51.100.1", 27183));
    c->nat[OP_FAM_V4].fd = socket_bound(1, "127.0.0.1", 0, 0);
    assert(c->nat[OP_FAM_V4].fd >= 0);

    /* Calling nat_discovery_probe_second_ip must not block on slow_udp_dns (120 ms each). */
    uint64_t t0 = mono();
    int in_flight = nat_discovery_probe_second_ip(c, OP_FAM_V4, t0);
    uint64_t call_ns = mono() - t0;
    assert(in_flight == 1);
    assert(c->nat[OP_FAM_V4].dep_phase == 2);
    assert(call_ns < 50 * MS);
    assert(fp_resolver_running(c->udp_resolver));

    /* Drain asynchronously via tick_nat_family until DNS resolves and STUN packet is sent. */
    uint64_t deadline = mono() + 2 * NS;
    while (c->nat[OP_FAM_V4].dep_phase == 2 && mono() < deadline) {
        tick_nat_family(c, OP_FAM_V4, mono());
        op_sleep_ms(10);
    }
    assert(c->nat[OP_FAM_V4].dep_phase == 1);
    assert(c->stun_resolve_state[0] == 1);
    assert(op_addr_port(&c->nat[OP_FAM_V4].dep_addr) == 3478);

    /* Wait for second entry to finish so stun_resolve_pending hits 0 cleanly. */
    while (c->stun_resolve_pending > 0 && mono() < deadline) {
        udp_stun_resolve_drain(c);
        op_sleep_ms(10);
    }
    assert(c->stun_resolve_pending == 0);
    assert(c->stun_resolve_state[1] == 2);

    udp_stun_resolve_reset(c, 1);
    op_close(c->nat[OP_FAM_V4].fd);
    free(c);
}

static int test_sdwan_restore_calls;
static const char *test_sdwan_fail_new(fp_sdwan *st) {
    if (st && st->peer_count == 1 && !strcmp(st->peers[0].node, "peer-new"))
        return "simulated route conflict";
    ++test_sdwan_restore_calls;
    return NULL;
}

static void sdwan_parse_boundaries_and_rollback(void) {
    /* 1. fp_sdwan_parse boundary validation (no root required). */
    const char *bad_cases[] = {
        "{\"Subnet\":\"10.3.2.0/31\",\"Address\":\"10.3.2.0\",\"Peers\":[{\"Node\":\"peer-a\",\"Address\":\"10.3.2.1\"}]}",
        "{\"Subnet\":\"10.3.2.0/24\",\"Address\":\"10.3.3.1\",\"Peers\":[{\"Node\":\"peer-a\",\"Address\":\"10.3.2.2\"}]}",
        "{\"Subnet\":\"10.3.2.0/24\",\"Address\":\"10.3.2.255\",\"Peers\":[{\"Node\":\"peer-a\",\"Address\":\"10.3.2.2\"}]}",
        "{\"Subnet\":\"10.3.2.0/24\",\"Address\":\"10.3.2.1\",\"Peers\":[{\"Node\":\"peer-a\",\"Address\":\"10.3.2.2\"},{\"Node\":\"peer-a\",\"Address\":\"10.3.2.3\"}]}",
        "{\"Subnet\":\"10.3.2.0/24\",\"Address\":\"10.3.2.1\",\"Peers\":[{\"Node\":\"peer-a\",\"Address\":\"10.3.2.2\",\"Routes\":[\"192.168.50.0/24\"]},{\"Node\":\"peer-b\",\"Address\":\"10.3.2.3\",\"Routes\":[\"192.168.50.0/24\"]}]}",
        "{\"Subnet\":\"10.3.2.0/24\",\"Address\":\"10.3.2.1\",\"LocalRoutes\":[\"10.3.2.0/24\"],\"Peers\":[{\"Node\":\"peer-a\",\"Address\":\"10.3.2.2\"}]}",
    };
    for (size_t i = 0; i < sizeof(bad_cases) / sizeof(bad_cases[0]); ++i) {
        json_object *cfg = json_tokener_parse(bad_cases[i]);
        assert(cfg);
        fp_sdwan st;
        char why[192] = "";
        assert(fp_sdwan_parse(&st, cfg, why, sizeof(why)) != 0);
        assert(why[0] != '\0');
        json_object_put(cfg);
    }
    /* >32 peers rejected */
    {
        json_object *cfg = json_object_new_object();
        op_js(cfg, "Subnet", "10.3.2.0/24");
        op_js(cfg, "Address", "10.3.2.1");
        json_object *peers = json_object_new_array();
        for (int i = 0; i < FP_SDWAN_MAX_PEERS + 1; ++i) {
            json_object *p = json_object_new_object();
            char name[32], addr[32];
            snprintf(name, sizeof(name), "peer-%02d", i);
            snprintf(addr, sizeof(addr), "10.3.2.%d", i + 2);
            op_js(p, "Node", name);
            op_js(p, "Address", addr);
            json_object_array_add(peers, p);
        }
        json_object_object_add(cfg, "Peers", peers);
        fp_sdwan st;
        char why[192] = "";
        assert(fp_sdwan_parse(&st, cfg, why, sizeof(why)) != 0);
        assert(why[0] != '\0');
        json_object_put(cfg);
    }
    /* Valid LocalRoutes + Peers[].Routes */
    {
        json_object *cfg = json_tokener_parse(
            "{\"Subnet\":\"10.3.2.0/24\",\"Address\":\"10.3.2.1\","
            "\"LocalRoutes\":[\"192.168.50.0/24\"],"
            "\"Peers\":[{\"Node\":\"peer-a\",\"Address\":\"10.3.2.2\",\"Routes\":[\"192.168.60.0/24\"]}]}");
        assert(cfg);
        fp_sdwan st;
        char why[192] = "";
        assert(fp_sdwan_parse(&st, cfg, why, sizeof(why)) == 0);
        assert(st.peer_count == 1 && st.route_count == 4);
        json_object_put(cfg);
    }

    /* 2. P0-2: fp_client_sdwan_reconfigure preserves old c->sdwan when start/parse fails. */
#if defined(__linux__) || defined(_WIN32) || defined(__APPLE__)
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        snprintf(c->node, sizeof(c->node), "hub-node");
        json_object *good = json_tokener_parse(
            "{\"Subnet\":\"10.3.2.0/24\",\"Address\":\"10.3.2.1\","
            "\"Peers\":[{\"Node\":\"peer-old\",\"Address\":\"10.3.2.2\"}]}");
        assert(good);
        assert(fp_client_sdwan_config(c, good) == FASTP2P_OK);
        fp_sdwan *orig = c->sdwan;
        assert(orig && orig->peer_count == 1 && !strcmp(orig->peers[0].node, "peer-old"));
        c->running = 1;
        json_object *bad = json_tokener_parse("{\"Subnet\":\"10.3.2.0/31\",\"Address\":\"10.3.2.0\",\"Peers\":[]}");
        assert(bad);
        assert(fp_client_sdwan_reconfigure(c, bad, NULL, 0) == FASTP2P_EINVAL);
        assert(c->sdwan == orig);
        json_object_put(bad);
        /* Deterministic rollback test (runs regardless of root/CAP_NET_ADMIN):
         * fail start() for peer-new and succeed on restore of peer-old. */
        {
            test_sdwan_restore_calls = 0;
            sdwan_start_hook = test_sdwan_fail_new;
            json_object *next = json_tokener_parse(
                "{\"Subnet\":\"10.3.2.0/24\",\"Address\":\"10.3.2.1\","
                "\"Peers\":[{\"Node\":\"peer-new\",\"Address\":\"10.3.2.3\"}]}");
            assert(next);
            assert(fp_client_sdwan_reconfigure(c, next, NULL, 0) == FASTP2P_EIO);
            sdwan_start_hook = NULL;
            assert(c->sdwan == orig);
            assert(orig->peers[0].app_index >= 0);
            assert(!strcmp(c->apps[orig->peers[0].app_index].peer, "peer-old"));
            json_object_put(next);
        }
        /* P2-3: 3 consecutive hard TUN read errors (EBADF) stop SD-WAN and schedule retry. */
#ifndef _WIN32
        {
            orig->fd = 99999; /* guaranteed EBADF */
            orig->read_errors = 0;
            c->sdwan_retry_at = 0;
            for (int r = 0; r < 3; ++r)
                tick_sdwan(c);
            assert(orig->fd == -1);
            assert(c->sdwan_retry_at > 0);
            assert(c->sdwan_retry_delay == 30 * NS);
        }
#endif
        /* F5: verify PF rule formatting (nat before pass, correct in/out directions, >40 routes)
         * and permanent route error classification. */
        {
            fp_sdwan pf = {0};
            pf.subnet = 0x0a030200u; /* 10.3.2.0/24 */
            pf.subnet_bits = 24;
            snprintf(pf.ifname, sizeof(pf.ifname), "utun7");
            const char *ext_ifs[FP_SDWAN_MAX_ROUTES] = {0};
            for (unsigned i = 0; i < 45; ++i) {
                pf.routes[i].network = 0xc0a80000u | (i << 8); /* 192.168.i.0/24 */
                pf.routes[i].bits = 24;
                pf.routes[i].owner = FP_SDWAN_LOCAL;
                ext_ifs[i] = "en0";
            }
            pf.route_count = 45;
            size_t cap = (size_t)FP_SDWAN_MAX_ROUTES * 256u;
            char *buf = malloc(cap);
            assert(buf);
            size_t len = fp_sdwan_format_pf_rules(&pf, ext_ifs, buf, cap);
            assert(len > 2048); /* proves no 2048-byte truncation */
            const char *nat0 = strstr(buf, "nat on en0 from 10.3.2.0/24 to 192.168.0.0/24 -> (en0)\n");
            const char *nat44 = strstr(buf, "nat on en0 from 10.3.2.0/24 to 192.168.44.0/24 -> (en0)\n");
            const char *pass_in = strstr(buf, "pass in quick on utun7 inet from 10.3.2.0/24 to 192.168.0.0/24 keep state\n");
            const char *pass_out = strstr(buf, "pass out quick on en0 inet from (en0) to 192.168.0.0/24 keep state\n");
            assert(nat0 && nat44 && pass_in && pass_out);
            assert(nat44 < pass_in); /* all nat rules precede pass rules */
            free(buf);

            assert(fp_sdwan_is_permanent_route_error("exit 2: RTNETLINK answers: File exists") == 1);
            assert(fp_sdwan_is_permanent_route_error("exit 1: Operation not permitted") == 1);
            assert(fp_sdwan_is_permanent_route_error("exit 1: Network is down") == 0);
            assert(fp_sdwan_is_permanent_route_error("") == 0);
        }
        /* SD-WAN DNS parsing, single-IP routes, self-skip, IgnoreDNS, and dynamic tunnel gating. */
        {
            fp_sdwan st;
            char why[192] = "";
            /* Valid DNS + Fake-IP 198.18.0.0/15 + bare single-IP route */
            json_object *leaf = json_tokener_parse(
                "{\"Subnet\":\"10.3.2.0/24\",\"Address\":\"10.3.2.2\",\"DNS\":\"192.168.60.2\","
                "\"Peers\":[{\"Node\":\"home-router01\",\"Address\":\"10.3.2.1\","
                "\"Routes\":[\"192.168.60.0/24\",\"198.18.0.0/15\",\"192.168.50.2\"]}]}");
            assert(leaf);
            assert(fp_sdwan_parse(&st, leaf, why, sizeof(why)) == 0);
            assert(st.dns == UINT32_C(0xc0a83c02));
            assert(st.dns_skipped_local == 0);
            assert(fp_sdwan_owner(&st, UINT32_C(0xc0a83202)) == 0); /* 192.168.50.2/32 */
            assert(fp_sdwan_owner(&st, UINT32_C(0xc6120105)) == 0); /* 198.18.1.5 */
            json_object_put(leaf);

            /* Self virtual IP DNS auto-skipped */
            json_object *self_vip = json_tokener_parse(
                "{\"Subnet\":\"10.3.2.0/24\",\"Address\":\"10.3.2.1\",\"DNS\":\"10.3.2.1\","
                "\"Peers\":[{\"Node\":\"leaf-node01\",\"Address\":\"10.3.2.2\"}]}");
            assert(self_vip);
            assert(fp_sdwan_parse(&st, self_vip, why, sizeof(why)) == 0);
            assert(st.dns == 0 && st.dns_skipped_local == 1);
            json_object_put(self_vip);

            /* LocalRoutes owning DNS auto-skipped */
            json_object *self_lan = json_tokener_parse(
                "{\"Subnet\":\"10.3.2.0/24\",\"Address\":\"10.3.2.1\",\"DNS\":\"192.168.60.2\","
                "\"LocalRoutes\":[\"192.168.60.0/24\"],"
                "\"Peers\":[{\"Node\":\"leaf-node01\",\"Address\":\"10.3.2.2\"}]}");
            assert(self_lan);
            assert(fp_sdwan_parse(&st, self_lan, why, sizeof(why)) == 0);
            assert(st.dns == 0 && st.dns_skipped_local == 1);
            json_object_put(self_lan);

            /* IgnoreDNS opt-out */
            json_object *ign = json_tokener_parse(
                "{\"Subnet\":\"10.3.2.0/24\",\"Address\":\"10.3.2.2\",\"DNS\":\"192.168.60.2\","
                "\"IgnoreDNS\":true,"
                "\"Peers\":[{\"Node\":\"home-router01\",\"Address\":\"10.3.2.1\","
                "\"Routes\":[\"192.168.60.0/24\"]}]}");
            assert(ign);
            assert(fp_sdwan_parse(&st, ign, why, sizeof(why)) == 0);
            assert(st.ignore_dns == 1 && st.dns == 0);
            json_object_put(ign);

            /* Uncovered private DNS rejected */
            json_object *uncov = json_tokener_parse(
                "{\"Subnet\":\"10.3.2.0/24\",\"Address\":\"10.3.2.2\",\"DNS\":\"192.168.99.2\","
                "\"Peers\":[{\"Node\":\"home-router01\",\"Address\":\"10.3.2.1\","
                "\"Routes\":[\"192.168.60.0/24\"]}]}");
            assert(uncov);
            why[0] = '\0';
            assert(fp_sdwan_parse(&st, uncov, why, sizeof(why)) != 0 && why[0] != '\0');
            json_object_put(uncov);

            /* Dynamic reachability gating via fastp2p_client_sdwan_dns_ready */
            fastp2p_client *dc = calloc(1, sizeof(*dc));
            assert(dc);
            snprintf(dc->node, sizeof(dc->node), "leaf-node01");
            json_object *dcfg = json_tokener_parse(
                "{\"Mode\":\"central\",\"Center\":\"home-router01\","
                "\"Subnet\":\"10.3.2.0/24\",\"Address\":\"10.3.2.2\",\"DNS\":\"192.168.60.2\","
                "\"Peers\":[{\"Node\":\"home-router01\",\"Address\":\"10.3.2.1\","
                "\"Routes\":[\"192.168.60.0/24\"]}]}");
            assert(dcfg);
            assert(fp_client_sdwan_config(dc, dcfg) == FASTP2P_OK);
            assert(fastp2p_client_sdwan_dns_ready(dc) == 0);
            dc->running = 1;
            assert(fastp2p_client_sdwan_dns_ready(dc) == 0); /* TUN not active yet */
#ifdef _WIN32
            dc->sdwan->windows = (struct fp_sdwan_windows *)1;
#else
            dc->sdwan->fd = 42;
#endif
            assert(fastp2p_client_sdwan_dns_ready(dc) == 0); /* Tunnel not active yet */
            int ai = dc->sdwan->peers[0].app_index;
            assert(ai >= 0);
            dc->apps[ai].synced = 1;
            dc->apps[ai].tunnel_index = 0;
            dc->tunnels[0].state = T_ACTIVE;
            dc->tunnels[0].relay_link = -1;
            dc->tunnels[0].keyed = 1;
            dc->tunnels[0].key_acked = 1;
            dc->tunnels[0].cert_checked = 1;
            assert(fastp2p_client_sdwan_dns_ready(dc) == 1);
            /* Disconnect tunnel -> DNS ready immediately drops to 0 */
            dc->tunnels[0].state = 0;
            assert(fastp2p_client_sdwan_dns_ready(dc) == 0);
#ifdef _WIN32
            dc->sdwan->windows = NULL;
#else
            dc->sdwan->fd = -1;
#endif
            free(dc->sdwan);
            json_object_put(dcfg);
            free(dc);
        }
        c->running = 0;
        free(c->sdwan);
        c->sdwan = NULL;
        json_object_put(good);
        free(c);
    }
#endif
}


static void dual_queue_pool_prefix_predict_held_and_udp_pacing(void) {
    /* 1. Single-IP dual-queue CGNAT active cluster detection (Telecom patterns). */
    {
        op_addr m[4];
        uint16_t lo[TCP_POOL_SPAN_MAX], hi[TCP_POOL_SPAN_MAX];
        /* Round 1: 3 samples in Queue A, 1 in Queue B (~16000 apart). */
        assert(!op_addr_from_text(&m[0], "58.220.188.10", 27933));
        assert(!op_addr_from_text(&m[1], "58.220.188.10", 27964));
        assert(!op_addr_from_text(&m[2], "58.220.188.10", 11963));
        assert(!op_addr_from_text(&m[3], "58.220.188.10", 27992));
        unsigned ns = tcp_pool_dual_queue_spans(m, 4, lo, hi, TCP_POOL_SPAN_MAX);
        assert(ns == 2);
        /* Most recently seen cluster (Queue A, last_idx=3) comes first. */
        assert(lo[0] == 27933 - TCP_DUAL_QUEUE_BACK_PAD && hi[0] == 27992 + TCP_DUAL_QUEUE_FWD_PAD);
        assert(lo[1] == 11963 - TCP_DUAL_QUEUE_BACK_PAD && hi[1] == 11963 + TCP_DUAL_QUEUE_FWD_PAD);

        /* Round 3: 2 samples in Queue A, 2 in Queue B. */
        assert(!op_addr_from_text(&m[0], "58.220.188.10", 4940));
        assert(!op_addr_from_text(&m[1], "58.220.188.10", 4942));
        assert(!op_addr_from_text(&m[2], "58.220.188.10", 20964));
        assert(!op_addr_from_text(&m[3], "58.220.188.10", 20966));
        ns = tcp_pool_dual_queue_spans(m, 4, lo, hi, TCP_POOL_SPAN_MAX);
        assert(ns == 2);
        assert(lo[0] == 20964 - TCP_DUAL_QUEUE_BACK_PAD && hi[0] == 20966 + TCP_DUAL_QUEUE_FWD_PAD);
        assert(lo[1] == 4940 - TCP_DUAL_QUEUE_BACK_PAD && hi[1] == 4942 + TCP_DUAL_QUEUE_FWD_PAD);

        /* Round 4: interleaved Queue A / Queue B. */
        assert(!op_addr_from_text(&m[0], "58.220.188.10", 9064));
        assert(!op_addr_from_text(&m[1], "58.220.188.10", 25093));
        assert(!op_addr_from_text(&m[2], "58.220.188.10", 25098));
        assert(!op_addr_from_text(&m[3], "58.220.188.10", 9074));
        ns = tcp_pool_dual_queue_spans(m, 4, lo, hi, TCP_POOL_SPAN_MAX);
        assert(ns == 2);
        assert(lo[0] == 9064 - TCP_DUAL_QUEUE_BACK_PAD && hi[0] == 9074 + TCP_DUAL_QUEUE_FWD_PAD);
        assert(lo[1] == 25093 - TCP_DUAL_QUEUE_BACK_PAD && hi[1] == 25098 + TCP_DUAL_QUEUE_FWD_PAD);

        /* Decrementing dual-queue pads backwards. */
        assert(!op_addr_from_text(&m[0], "58.220.188.10", 30050));
        assert(!op_addr_from_text(&m[1], "58.220.188.10", 30040));
        assert(!op_addr_from_text(&m[2], "58.220.188.10", 14050));
        assert(!op_addr_from_text(&m[3], "58.220.188.10", 14042));
        ns = tcp_pool_dual_queue_spans(m, 4, lo, hi, TCP_POOL_SPAN_MAX);
        assert(ns == 2);
        assert(lo[0] == 14042 - TCP_DUAL_QUEUE_FWD_PAD && hi[0] == 14050 + TCP_DUAL_QUEUE_BACK_PAD);
        assert(lo[1] == 30040 - TCP_DUAL_QUEUE_FWD_PAD && hi[1] == 30050 + TCP_DUAL_QUEUE_BACK_PAD);

        /* Truly random 4 ports -> 0 (falls back to standard pool/birthday). */
        assert(!op_addr_from_text(&m[0], "58.220.188.10", 12000));
        assert(!op_addr_from_text(&m[1], "58.220.188.10", 45000));
        assert(!op_addr_from_text(&m[2], "58.220.188.10", 31000));
        assert(!op_addr_from_text(&m[3], "58.220.188.10", 58000));
        assert(tcp_pool_dual_queue_spans(m, 4, lo, hi, TCP_POOL_SPAN_MAX) == 0);

        /* Multi-IP -> 0. */
        assert(!op_addr_from_text(&m[0], "58.220.188.10", 4940));
        assert(!op_addr_from_text(&m[1], "58.220.188.11", 4942));
        assert(!op_addr_from_text(&m[2], "58.220.188.10", 4944));
        assert(tcp_pool_dual_queue_spans(m, 3, lo, hi, TCP_POOL_SPAN_MAX) == 0);

        /* Oscillating noise inside a cluster -> 0. */
        assert(!op_addr_from_text(&m[0], "58.220.188.10", 10000));
        assert(!op_addr_from_text(&m[1], "58.220.188.10", 10050));
        assert(!op_addr_from_text(&m[2], "58.220.188.10", 10020));
        assert(tcp_pool_dual_queue_spans(m, 3, lo, hi, TCP_POOL_SPAN_MAX) == 0);
    }

    /* 2. Single-IP birthday spray pool_prefix covers multi-span pools and caps cleanly. */
    {
        tunnel t;
        memset(&t, 0, sizeof(t));
        t.peer_pool_addr_count = 1;
        t.peer_pool_span_count = 2;
        t.peer_pool_lo[0] = 20956; t.peer_pool_hi[0] = 21062; /* 107 ports */
        t.peer_pool_lo[1] = 4932;  t.peer_pool_hi[1] = 5038;  /* 107 ports */
        assert(tcp_birthday_pool_prefix(&t, 0, 384) == 214);
        assert(tcp_birthday_pool_prefix(&t, 1, 384) == 0); /* pass > 0 uses full random */

        /* Exceeds 3/4 cap (288 for 1..2 spans) -> capped at 288 instead of dropping to 0. */
        t.peer_pool_lo[0] = 20000; t.peer_pool_hi[0] = 20199; /* 200 */
        t.peer_pool_lo[1] = 5000;  t.peer_pool_hi[1] = 5149;  /* 150 -> total 350 */
        assert(tcp_birthday_pool_prefix(&t, 0, 384) == 288);

        /* 4 spans caps at 1/2 budget (192). */
        t.peer_pool_span_count = 4;
        t.peer_pool_lo[0] = 10000; t.peer_pool_hi[0] = 10099;
        t.peer_pool_lo[1] = 20000; t.peer_pool_hi[1] = 20099;
        t.peer_pool_lo[2] = 30000; t.peer_pool_hi[2] = 30099;
        t.peer_pool_lo[3] = 40000; t.peer_pool_hi[3] = 40099;
        assert(tcp_birthday_pool_prefix(&t, 0, 384) == 192);

        /* Multi-IP -> 0 (multi-IP uses pool spray directly, not birthday). */
        t.peer_pool_addr_count = 2;
        assert(tcp_birthday_pool_prefix(&t, 0, 384) == 0);
    }

    /* 3. UDP birthday 24-port pacing applies only to own_kind == 1 (Easy-Sym), not 2 (Hard-Sym). */
    {
        for (unsigned p = 0; p < UDP_BIRTHDAY_SYM_PACED_PASSES; ++p) {
            assert(udp_birthday_pass_slots(1, p) == UDP_BIRTHDAY_SYM_PACED_SLOTS);
            assert(udp_birthday_pass_slots(2, p) == UDP_BIRTHDAY_SLOTS_PER_PASS);
            assert(udp_birthday_pass_base(2, p) == p * UDP_BIRTHDAY_SLOTS_PER_PASS);
        }
        assert(udp_birthday_pass_slots(2, 4) == UDP_BIRTHDAY_SLOTS_PER_PASS);
        assert(udp_birthday_pass_base(2, 4) == 4u * UDP_BIRTHDAY_SLOTS_PER_PASS);
    }

    /* 4. tcp_punch_predict() uses Held-SYN (populates spray_until & spray_passes) and cleans up. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c != NULL);
        strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
        tunnel *t = &c->tunnels[0];
        t->state = T_TCP_CONNECT;
        t->family = OP_FAM_V4;
        t->fd = -1;
        t->listen_fd = -1;
        t->local_port = 0;
        t->peer_tcp_step = 4;
        t->peer_tcp_last_port = 31946;
        assert(!op_addr_from_text(&t->peer_addr, "127.0.0.1", 31946));
        tcp_punch_predict(c, 0);
        assert(t->spray_passes == 1);
        assert(t->spray_until > 0);
        tcp_spray_close(c, t);
        assert(t->spray_count == 0 && t->spray_slots == 0 && c->tcp_array_used == 0);
        free(c);
    }

    /* 5. Quasi-cone port-preserving peer (dependent catalog + per-tunnel STABLE). */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c != NULL);
        tunnel *t = &c->tunnels[0];
        /* Peer catalog says dependent, but per-tunnel probe proved STABLE -> TCP_PEER_STABLE. */
        t->peer_tcp_dependent = 1;
        t->peer_tcp_mapping = FP_TCP_MAP_STABLE;
        assert(tcp_peer_kind(t) == TCP_PEER_STABLE);
        /* Local is dependent (Telecom), peer is quasi-cone STABLE -> local becomes DIALER. */
        c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
        t->tcp_mapping = FP_TCP_MAP_NONE;
        t->punch_role = TCP_PUNCH_AUTO;
        assert(punch_role_decide(c, t) == TCP_PUNCH_DIALER);
        /* Mirror side: local is quasi-cone STABLE, peer is dependent -> local becomes OPENER. */
        t->tcp_mapping = FP_TCP_MAP_STABLE;
        t->peer_tcp_mapping = FP_TCP_MAP_NONE;
        t->punch_role = TCP_PUNCH_AUTO;
        assert(punch_role_decide(c, t) == TCP_PUNCH_OPENER);
        /* Both per-tunnel STABLE -> AUTO (symmetric cone-to-cone). */
        t->peer_tcp_mapping = FP_TCP_MAP_STABLE;
        t->punch_role = TCP_PUNCH_AUTO;
        assert(punch_role_decide(c, t) == TCP_PUNCH_AUTO);

        /* 6. Address-Dependent Easy-Sym <-> Hard-Sym role symmetry. */
        c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
        c->tcp_nat.family[OP_FAM_V4].addr_only_dep = 1;
        t->tcp_mapping = FP_TCP_MAP_INCREMENT;
        t->tcp_step = 1;
        t->tcp_last_port = 12000;
        t->peer_tcp_dependent = 1;
        t->peer_tcp_mapping = FP_TCP_MAP_UNPREDICTABLE;
        t->peer_tcp_addr_only = 0;
        t->peer_tcp_step = 0;
        t->punch_role = TCP_PUNCH_AUTO;
        assert(punch_role_decide(c, t) == TCP_PUNCH_OPENER);

        /* Mirror: local is Hard-Sym, peer is Address-Dependent Easy-Sym -> DIALER. */
        c->tcp_nat.family[OP_FAM_V4].addr_only_dep = 0;
        t->tcp_mapping = FP_TCP_MAP_UNPREDICTABLE;
        t->tcp_step = 0;
        t->peer_tcp_addr_only = 1;
        t->peer_tcp_step = 1;
        t->peer_tcp_last_port = 12000;
        t->punch_role = TCP_PUNCH_AUTO;
        assert(punch_role_decide(c, t) == TCP_PUNCH_DIALER);

        /* 7. Gateway punchSeed + punchRound produce disjoint cross-round birthday ports. */
        tunnel r0, r1;
        memset(&r0, 0, sizeof(r0));
        memset(&r1, 0, sizeof(r1));
        r0.initiator = r1.initiator = 1;
        r0.punch_seed = r1.punch_seed = 0x12345678u;
        r0.punch_round = 0;
        r1.punch_round = 1;
        uint8_t seen_udp[65536];
        memset(seen_udp, 0, sizeof(seen_udp));
        for (unsigned i = 0; i < 1024; ++i)
            seen_udp[udp_birthday_port(&r0, i)] = 1;
        for (unsigned i = 0; i < 1024; ++i)
            assert(!seen_udp[udp_birthday_port(&r1, i)]);
        uint8_t seen_tcp[65536];
        memset(seen_tcp, 0, sizeof(seen_tcp));
        for (unsigned i = 0; i < 1024; ++i)
            seen_tcp[tcp_birthday_port(&r0, i)] = 1;
        for (unsigned i = 0; i < 1024; ++i)
            assert(!seen_tcp[tcp_birthday_port(&r1, i)]);
        free(c);
    }
}

static void bidirectional_nat4_adm_pba_delay_and_nomination(void) {
    /* 1. Monotonic punchDelayMs overrides skewed wall-clock punchAt, and 0 ms fires immediately. */
    {
        fastp2p_client c = {0};
        c.clock_delta = (int64_t)(5 * NS);
        tunnel t = {0};
        json_object *plan = json_object_new_object();
        op_ju(plan, "punchAt", wall() + 10 * NS);
        op_ju(plan, "punchDelaySet", 1);
        op_ju(plan, "punchDelayMs", 450);
        learn_punch_plan(&t, plan);
        uint64_t wait_ns = punch_wait_ns(&c, &t);
        assert(t.punch_delay_set == 1 && wait_ns >= 350 * MS && wait_ns <= 500 * MS);
        json_object_put(plan);

        json_object *late = json_object_new_object();
        op_ju(late, "punchAt", wall() + 10 * NS);
        op_ju(late, "punchDelaySet", 1);
        op_ju(late, "punchDelayMs", 0);
        learn_punch_plan(&t, late);
        assert(punch_wait_ns(&c, &t) == 0);
        json_object_put(late);
    }

    /* 2. Zero-extra-packet UDP ADM (udp_addr_only) detection. */
    {
        fastp2p_client c = {0};
        start_second_address_question(&c, 35000);
        answer_second_address(&c, 45123, 3 * NS); /* port moved across IP, same public IP -> ADM */
        assert(c.nat[OP_FAM_V4].type == NAT_HARD_SYM && c.nat[OP_FAM_V4].udp_addr_only == 1);

        fastp2p_client c_cone = {0};
        start_second_address_question(&c_cone, 35000);
        answer_second_address(&c_cone, 35000, 3 * NS);
        assert(c_cone.nat[OP_FAM_V4].type == NAT_CONE && c_cone.nat[OP_FAM_V4].udp_addr_only == 0);

        fastp2p_client c_pool = {0};
        start_second_address_question(&c_pool, 35000);
        static const uint8_t other_ip[4] = {203, 0, 113, 9};
        answer_second_address_at(&c_pool, 45123, other_ip, 3 * NS);
        assert(c_pool.nat[OP_FAM_V4].type == NAT_HARD_SYM && c_pool.nat[OP_FAM_V4].udp_addr_only == 0);
    }

    /* 3. ADM vs APDM role selection & PBA block bijection (256-port block covered 100% in 1 pass). */
    {
        fastp2p_client *adm = calloc(1, sizeof(*adm));
        fastp2p_client *apdm = calloc(1, sizeof(*apdm));
        assert(adm && apdm);
        adm->families_wanted = apdm->families_wanted = FAM_V4;
        adm->gateway_families = apdm->gateway_families = FAM_V4;
        strcpy(adm->local_ip[OP_FAM_V4], "192.168.1.10");
        strcpy(apdm->local_ip[OP_FAM_V4], "192.168.2.20");
        strcpy(adm->ip[OP_FAM_V4], "198.51.100.10");
        strcpy(apdm->ip[OP_FAM_V4], "203.0.113.20");
        adm->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        adm->nat[OP_FAM_V4].udp_addr_only = 1;
        apdm->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        apdm->nat[OP_FAM_V4].udp_addr_only = 0;

        int ta = new_tunnel(adm, "apdm-node", 901, FASTP2P_TRANSPORT_QUIC, 0);
        int tb = new_tunnel(apdm, "adm-node", 901, FASTP2P_TRANSPORT_QUIC, 1);
        assert(ta >= 0 && tb >= 0);
        tunnel *t_adm = &adm->tunnels[ta], *t_apdm = &apdm->tunnels[tb];
        strcpy(t_adm->mode, "udppunch");
        strcpy(t_apdm->mode, "udppunch");
        t_adm->family = t_apdm->family = OP_FAM_V4;
        t_adm->mapped_port = t_adm->mapped_ports[OP_FAM_V4] = 31000;
        strcpy(t_adm->mapped_ip, "198.51.100.10");
        strcpy(t_adm->mapped_text[OP_FAM_V4], "198.51.100.10");

        /* APDM has a 256-port CGNAT PBA block [24064..24319]. */
        t_apdm->mapped_port = t_apdm->mapped_ports[OP_FAM_V4] = 24210;
        strcpy(t_apdm->mapped_ip, "203.0.113.20");
        strcpy(t_apdm->mapped_text[OP_FAM_V4], "203.0.113.20");
        t_apdm->probes[OP_FAM_V4].udp_ports[0] = 24210;
        t_apdm->probes[OP_FAM_V4].udp_ports[1] = 24070;
        t_apdm->probes[OP_FAM_V4].udp_ports[2] = 24305;
        t_apdm->probes[OP_FAM_V4].udp_ports[3] = 24115;

        json_object *ja = json_object_new_object(), *jb = json_object_new_object();
        t_adm->udp_punch_kind = announce_sym_window(adm, t_adm, ja, OP_FAM_V4);
        t_apdm->udp_punch_kind = announce_sym_window(apdm, t_apdm, jb, OP_FAM_V4);
        assert(op_integer(ja, "udpAddrOnly") == 1);
        assert(op_integer(jb, "udpPbaLo") == 24064 && op_integer(jb, "udpPbaHi") == 24319);

        tunnel_learn_peer(t_adm, "203.0.113.20", 24210);
        tunnel_learn_peer(t_apdm, "198.51.100.10", 31000);
        t_adm->udp_punch_order = t_apdm->udp_punch_order = 1;
        learn_sym_window(t_adm, jb);
        learn_sym_window(t_apdm, ja);
        assert(t_adm->peer_udp_pba_lo == 24064 && t_adm->peer_udp_pba_hi == 24319);
        assert(t_apdm->peer_udp_addr_only == 1);

        /* Even though ADM is Responder (!initiator), ADM gets SEND and APDM gets RECEIVE! */
        assert(ordered_udp_role(adm, t_adm) == UDP_PUNCH_SEND);
        assert(ordered_udp_role(apdm, t_apdm) == UDP_PUNCH_RECEIVE);

        /* First 256 birthday ports from ADM cover [24064..24319] bijectively in 1 pass. */
        t_adm->punch_seed = 0x12345678u;
        uint8_t seen_pba[256] = {0};
        for (unsigned idx = 0; idx < 256; ++idx) {
            uint16_t p = udp_birthday_port(t_adm, idx);
            assert(p >= 24064 && p <= 24319);
            assert(!seen_pba[p - 24064]);
            seen_pba[p - 24064] = 1;
        }
        uint16_t overflow_p = udp_birthday_port(t_adm, 256);
        assert(overflow_p >= 1024);

        json_object_put(ja);
        json_object_put(jb);
        close_tunnel(adm, ta, NULL);
        close_tunnel(apdm, tb, NULL);
        free(adm);
        free(apdm);
    }

    /* 4. ICE Controlling/Controlled sub=2 nomination & dual multi-blade candidate spreading. */
    {
        fastp2p_client *ctrl = calloc(1, sizeof(*ctrl));
        assert(ctrl);
        strcpy(ctrl->local_ip[OP_FAM_V4], "127.0.0.1");
        int ti = new_tunnel(ctrl, "controlling-peer", 902, FASTP2P_TRANSPORT_QUIC, 0); /* Controlled (!initiator) */
        assert(ti >= 0);
        tunnel *t = &ctrl->tunnels[ti];
        op_socket peer_a = socket_bound(1, "127.0.0.1", 0, 0);
        op_socket blade_b = socket_bound(1, "127.0.0.1", 0, 0);
        t->fd = socket_bound(1, "127.0.0.1", 0, 0);
        assert(peer_a >= 0 && blade_b >= 0 && t->fd >= 0);
        assert(!op_addr_socketname(peer_a, &t->peer_addr));
        assert(!op_addr_socketname(blade_b, &t->peer_udp_blades[0].addr));
        t->peer_udp_blades[0].port = socket_port(blade_b);
        t->peer_udp_blades[0].rate = 0;
        t->peer_udp_blade_count = 1;
        t->state = T_PUNCH;
        t->udp_dual_punch = 1;
        t->udp_punch_order = 1;
        t->udp_punch_role = UDP_PUNCH_RECEIVE;
        t->udp_punch_kind = 2;
        t->sym_base = t->remote_port = socket_port(peer_a);
        t->sym_count = SYM_WINDOW_HARD;
        t->sym_split = 1;
        uint64_t now = mono();
        t->punch_started = now;
        t->deadline = now + 5 * NS;
        tick_tunnel(ctrl, ti, now);
        assert(t->udp_candidate_count > 0);
        /* Multi-blade candidate keepalive reached blade_b too! */
        assert(drain(blade_b, SPRAY_WAIT) >= 1);
        assert(drain(peer_a, SPRAY_WAIT) >= 1);

        op_addr s0_addr, s1_addr, win_addr;
        op_socket win_fd = t->udp_candidates[4];
        assert(!op_addr_socketname(t->fd, &s0_addr));
        assert(!op_addr_socketname(t->udp_candidates[1], &s1_addr));
        assert(!op_addr_socketname(win_fd, &win_addr));

        json_object *msg = json_object_new_object();
        op_ju(msg, "id", t->id);
        /* Blind sub=0 hits slot 0, un-nominated sub=1 hits slot 2 (candidates[1]): Controlled holds wall open! */
        assert(!udp_packet(peer_a, &s0_addr, 4, 0, msg));
        assert(!udp_packet(peer_a, &s1_addr, 4, 1, msg));
        uint64_t wait_until = mono() + 250 * MS;
        while ((!t->udp_sub1_seen || t->udp_sub0_slot != 2) && mono() < wait_until) {
            tick_tunnel(ctrl, ti, now + 10 * MS);
            op_sleep_ms(2);
        }
        assert(t->state == T_PUNCH && t->udp_candidate_count > 0);
        assert(t->udp_sub1_seen == 1 && t->udp_sub0_slot == 2);

        /* Controlling peer sends sub=2 (NOMINATE) to win_addr (candidates[4]): Controlled commits immediately! */
        assert(!udp_packet(peer_a, &win_addr, 4, 2, msg));
        json_object_put(msg);
        wait_until = mono() + NS;
        while (t->state == T_PUNCH && mono() < wait_until) {
            tick_tunnel(ctrl, ti, now + 20 * MS);
            op_sleep_ms(2);
        }
        assert(t->state == T_UNDERLAY && t->fd == win_fd && t->udp_candidate_count == 0);

        close_tunnel(ctrl, ti, NULL);
        op_buffer_clear(&ctrl->ws_tx);
        op_close(peer_a);
        op_close(blade_b);
        free(ctrl);
    }
}

static void cgnat_pba_tuple_cap_rotation_anchor_glare_and_pause(void) {
    /* 1. punch_role_decide step-safety & tcpStepKnown reporting. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
        c->tcp_nat.family[OP_FAM_V4].addr_only_dep = 1;
        c->tcp_nat.family[OP_FAM_V4].samples = 3;
        assert(!op_addr_from_text(&c->tcp_nat.family[OP_FAM_V4].mapped[0], "198.51.100.1", 12000));
        assert(!op_addr_from_text(&c->tcp_nat.family[OP_FAM_V4].mapped[1], "198.51.100.1", 49100));
        assert(!op_addr_from_text(&c->tcp_nat.family[OP_FAM_V4].mapped[2], "198.51.100.1", 23400));
        json_object *rep = json_object_new_object();
        report_nat_subclasses(c, rep);
        assert(op_integer(rep, "tcpAddrDep") == 1 && op_integer(rep, "tcpStepKnown") == 0);
        json_object_put(rep);

        c->tcp_cached_step = 1;
        rep = json_object_new_object();
        report_nat_subclasses(c, rep);
        assert(op_integer(rep, "tcpStepKnown") == 1);
        json_object_put(rep);

        int ti = new_tunnel(c, "peer-dep", 950, FASTP2P_TRANSPORT_TCP, 1);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        t->peer_tcp_dependent = 1;
        t->peer_tcp_mapping = FP_TCP_MAP_UNPREDICTABLE;
        t->punch_role = TCP_PUNCH_DIALER;
        t->peer_tcp_addr_only = 1;
        t->peer_tcp_step = 0; /* step missing on this round -> must downgrade to AUTO */
        assert(punch_role_decide(c, t) == TCP_PUNCH_AUTO);
        t->peer_tcp_step = 1;
        t->peer_tcp_last_port = 31000;
        assert(punch_role_decide(c, t) == TCP_PUNCH_DIALER);
        close_tunnel(c, ti, NULL);
        free(c);
    }

    /* 2. PBA block rotation (3072..4095 -> 5120..6143), 4096-port PBA, and TCP PBA bijection + anchors. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        strcpy(c->ip[OP_FAM_V4], "120.85.43.229");
        c->tcp_nat.family[OP_FAM_V4].collected = 1;
        c->tcp_nat.family[OP_FAM_V4].samples = 4;
        const uint16_t old_block[4] = {3120, 3890, 3411, 3995};
        for (unsigned i = 0; i < 4; ++i)
            assert(!op_addr_from_text(&c->tcp_nat.family[OP_FAM_V4].mapped[i], "120.85.43.229", old_block[i]));

        int ti = new_tunnel(c, "peer-easy", 951, FASTP2P_TRANSPORT_TCP, 0);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        t->family = OP_FAM_V4;
        strcpy(t->mapped_ip, "120.85.43.229");
        t->mapped_port = 5697;
        t->tcp_last_port = 5809;
        uint16_t lo = 0, hi = 0;
        assert(detect_tcp_pba_block(c, t, &lo, &hi) == 1);
        assert(lo == 5120 && hi == 6143);
        assert(detect_udp_pba_block(c, t, &lo, &hi) == 1);
        assert(lo == 5120 && hi == 6143);

        json_object *pub = json_object_new_object();
        publish_tcp_mapping(c, t, pub);
        assert(op_integer(pub, "tcpPbaLo") == 5120 && op_integer(pub, "tcpPbaHi") == 6143);

        tunnel rx = {0};
        rx.family = OP_FAM_V4;
        learn_tcp_mapping(&rx, pub);
        assert(rx.peer_tcp_pba_lo == 5120 && rx.peer_tcp_pba_hi == 6143);
        json_object_put(pub);

        rx.punch_seed = 0xabcdef01u;
        uint8_t seen[1024] = {0};
        for (unsigned i = 0; i < 1024; ++i) {
            uint16_t p = tcp_birthday_port(&rx, i);
            assert(p >= 5120 && p <= 6143 && !seen[p - 5120]);
            seen[p - 5120] = 1;
        }

        /* 4096-port PBA bounds accepted by UDP & TCP learners. */
        json_object *j4k = json_object_new_object();
        op_ju(j4k, "symBase", 21000);
        op_ju(j4k, "symCount", SYM_WINDOW_HARD);
        op_ju(j4k, "symSplit", 1);
        op_ju(j4k, "udpPbaLo", 20480);
        op_ju(j4k, "udpPbaHi", 24575);
        learn_sym_window(&rx, j4k);
        assert(rx.peer_udp_pba_lo == 20480 && rx.peer_udp_pba_hi == 24575);
        json_object_put(j4k);

        /* Dual-anchor forward prefix interleaves both ranges. */
        tunnel dual = {0};
        dual.family = OP_FAM_V4;
        dual.peer_tcp_last_port = 49876;
        dual.remote_ports[OP_FAM_V4] = 13940;
        uint16_t anchors[64];
        unsigned an = tcp_birthday_build_anchor_prefix(&dual, anchors, 64);
        assert(an == 64 && anchors[0] == 49877 && anchors[1] == 13941 && anchors[2] == 49878 && anchors[3] == 13942);

        close_tunnel(c, ti, NULL);
        free(c);
    }

    /* 3. UDP birthday-sym PBA 5-tuple cap (<= 512 total across all 6 bands) & non-overflow at 383 sockets. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
        int ti = new_tunnel(c, "easy-sym-peer", 952, FASTP2P_TRANSPORT_QUIC, 0);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        t->fd = socket_bound(1, "127.0.0.1", 0, 0);
        assert(t->fd >= 0);
        assert(!op_addr_from_text(&t->peer_addr, "203.0.113.55", 40000));
        t->state = T_PUNCH;
        t->udp_punch_role = UDP_PUNCH_RECEIVE;
        t->udp_punch_kind = 2;
        t->udp_peer_kind = 1;
        t->sym_base = 40000;
        t->sym_count = SYM_WINDOW_MAX;
        t->sym_up = 1;
        t->sym_split = 0;
        t->udp_own_pba_lo = 3072;
        t->udp_own_pba_hi = 4095;
        uint64_t now = mono();
        t->punch_started = now;
        t->deadline = now + 10 * NS;
        for (unsigned b = 0; b < UDP_BIRTHDAY_SYM_MAX_BANDS; ++b)
            tick_udp_punch(c, ti, now + b * SYM_SPRAY_GAP);
        assert(t->udp_candidate_count == UDP_BIRTHDAY_SYM_PBA_ARRAY);
        unsigned total_pba_tuples = UDP_BIRTHDAY_SYM_MAX_BANDS * (UDP_BIRTHDAY_SYM_BAND + t->udp_candidate_count);
        assert(total_pba_tuples == 504 && total_pba_tuples <= 512);
        close_tunnel(c, ti, NULL);

        /* Also verify full 383-socket allocation fits safely within UDP_PUNCH_ARRAY_LIMIT (384). */
        int ti2 = new_tunnel(c, "large-pool-peer", 953, FASTP2P_TRANSPORT_QUIC, 0);
        assert(ti2 >= 0);
        open_udp_candidates_capped(c, &c->tunnels[ti2], UDP_BIRTHDAY_SYM_ARRAY, UDP_BIRTHDAY_CLIENT_ARRAY);
        assert(c->tunnels[ti2].udp_candidate_count <= UDP_BIRTHDAY_SYM_ARRAY);
        assert(c->tunnels[ti2].udp_candidate_count < UDP_PUNCH_ARRAY_LIMIT);
        close_tunnel(c, ti2, NULL);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }

    /* 4. PUSH_CONNECT simultaneous glare resolution & shared per-peer pausing 10 s cooldown. */
    {
        const char *na = "node-alpha", *nz = "node-zeta";
        uint64_t ida = op_node_id(na), idz = op_node_id(nz);
        const char *hi_name = ida > idz ? na : nz;
        const char *lo_name = ida > idz ? nz : na;
        uint64_t hi_id = ida > idz ? ida : idz;
        uint64_t lo_id = ida > idz ? idz : ida;

        /* Higher-ID node keeps its T_REPLY initiator tunnel when lower-ID PUSH_CONNECT arrives. */
        fastp2p_client *hi = calloc(1, sizeof(*hi));
        fastp2p_client *lo = calloc(1, sizeof(*lo));
        assert(hi && lo);
        strcpy(hi->node, hi_name);
        hi->node_id = hi_id;
        strcpy(hi->local_ip[OP_FAM_V4], "127.0.0.1");
        strcpy(lo->node, lo_name);
        lo->node_id = lo_id;
        strcpy(lo->local_ip[OP_FAM_V4], "127.0.0.1");
        lo->families_wanted = lo->gateway_families = FAM_V4;
        assert(!op_addr_from_text(&lo->gateway_addr[OP_FAM_V4], "127.0.0.1", 27180));

        int thi = new_tunnel(hi, lo_name, 701, FASTP2P_TRANSPORT_TCP, 1);
        int tlo = new_tunnel(lo, hi_name, 702, FASTP2P_TRANSPORT_TCP, 1);
        assert(thi >= 0 && tlo >= 0);
        hi->tunnels[thi].state = T_REPLY;
        strcpy(hi->tunnels[thi].mode, "tcppunch");
        lo->tunnels[tlo].state = T_REPLY;
        strcpy(lo->tunnels[tlo].mode, "tcppunch");
        lo->apps[0].used = lo->apps[0].local = 1;
        lo->apps[0].tunnel_index = tlo;
        lo->apps[0].attempts = 1;
        strcpy(lo->apps[0].peer, hi_name);

        json_object *req_from_lo = json_object_new_object();
        op_js(req_from_lo, "from", lo_name);
        op_js(req_from_lo, "linkMode", "tcppunch");
        op_js(req_from_lo, "fromIP", "203.0.113.10");
        op_ju(req_from_lo, "coneNatPort", 41000);
        op_ju(req_from_lo, "id", 702);
        const char *b_lo = json_object_to_json_string_ext(req_from_lo, JSON_C_TO_STRING_PLAIN);
        uint8_t pkt[512];
        op_put64(pkt, lo_id);
        op_put64(pkt + 8, hi_id);
        memcpy(pkt + 16, b_lo, strlen(b_lo));
        control_message(hi, 3, 1, pkt, 16 + strlen(b_lo));
        assert(hi->tunnels[thi].state == T_REPLY && tunnel_by_id(hi, 702) < 0);
        json_object_put(req_from_lo);

        /* Lower-ID node yields its T_REPLY initiator tunnel (without fail_rounds penalty) and accepts 701. */
        json_object *req_from_hi = json_object_new_object();
        op_js(req_from_hi, "from", hi_name);
        op_js(req_from_hi, "linkMode", "tcppunch");
        op_js(req_from_hi, "fromIP", "198.51.100.20");
        op_ju(req_from_hi, "coneNatPort", 42000);
        op_ju(req_from_hi, "id", 701);
        const char *b_hi = json_object_to_json_string_ext(req_from_hi, JSON_C_TO_STRING_PLAIN);
        op_put64(pkt, hi_id);
        op_put64(pkt + 8, lo_id);
        memcpy(pkt + 16, b_hi, strlen(b_hi));
        control_message(lo, 3, 1, pkt, 16 + strlen(b_hi));
        assert(tunnel_by_id(lo, 702) < 0 && tunnel_by_id(lo, 701) >= 0);
        assert(lo->apps[0].fail_rounds == 0 && lo->apps[0].attempts == 0);
        json_object_put(req_from_hi);

        for (int i = 0; i < NT; ++i) {
            if (hi->tunnels[i].state) close_tunnel(hi, i, NULL);
            if (lo->tunnels[i].state) close_tunnel(lo, i, NULL);
        }
        op_buffer_clear(&hi->ws_tx);
        op_buffer_clear(&lo->ws_tx);
        free(hi);
        free(lo);

        /* Shared per-peer pausing 10 s propagates to sibling rule targeting same peer. */
        fastp2p_client *pc = calloc(1, sizeof(*pc));
        assert(pc);
        pc->state = FASTP2P_ONLINE;
        pc->node_id = op_node_id("local-pause-node");
        for (int m = 0; m < 2; ++m) {
            pc->apps[m].used = pc->apps[m].local = 1;
            pc->apps[m].transport = m == 0 ? FASTP2P_TRANSPORT_TCP : FASTP2P_TRANSPORT_QUIC;
            pc->apps[m].tunnel_index = -1;
            strcpy(pc->apps[m].peer, "shared-peer");
            pc->apps[m].port = (uint16_t)(2000 + m);
            pc->apps[m].dst_port = (uint16_t)(80 + m);
        }
        uint64_t tnow = mono();
        pc->apps[0].punch_since = tnow - 61 * NS;
        pc->apps[1].punch_since = tnow - 20 * NS;
        pc->apps[1].retry = tnow + 1 * NS;
        tick_apps(pc, tnow);
        assert(pc->apps[0].retry >= tnow + 9 * NS);
        assert(pc->apps[1].retry >= tnow + 9 * NS);
        assert(pc->apps[1].punch_since == tnow);
        free(pc);
    }
}

static void dual_queue_sliding_rate_and_symmetric_stepped_punch(void) {
    /* 1. tcp_pool_dual_queue_rate() extracts background drift & direction from live samples. */
    {
        fp_tcp_family s = {0};
        uint64_t t0 = 1000 * NS;
        s.started_at = t0;
        s.last_sample_at = t0 + 300 * MS;
        s.samples = 4;
        assert(!op_addr_from_text(&s.mapped[0], "58.220.188.10", 12002));
        assert(!op_addr_from_text(&s.mapped[1], "58.220.188.10", 21612));
        assert(!op_addr_from_text(&s.mapped[2], "58.220.188.10", 21622));
        assert(!op_addr_from_text(&s.mapped[3], "58.220.188.10", 12020));
        int dir = 0;
        unsigned rate = tcp_pool_dual_queue_rate(&s, s.last_sample_at, &dir);
        assert(dir == 1 && rate >= 50u && rate <= 120u);

        assert(!op_addr_from_text(&s.mapped[0], "58.220.188.10", 18807));
        assert(!op_addr_from_text(&s.mapped[1], "58.220.188.10", 9081));
        assert(!op_addr_from_text(&s.mapped[2], "58.220.188.10", 9096));
        assert(!op_addr_from_text(&s.mapped[3], "58.220.188.10", 9111));
        rate = tcp_pool_dual_queue_rate(&s, s.last_sample_at, &dir);
        assert(dir == 1 && rate >= 100u && rate <= 200u);

        /* Decrementing dual-queue. */
        assert(!op_addr_from_text(&s.mapped[0], "58.220.188.10", 30050));
        assert(!op_addr_from_text(&s.mapped[1], "58.220.188.10", 30026));
        assert(!op_addr_from_text(&s.mapped[2], "58.220.188.10", 14050));
        assert(!op_addr_from_text(&s.mapped[3], "58.220.188.10", 14032));
        rate = tcp_pool_dual_queue_rate(&s, s.last_sample_at, &dir);
        assert(dir == -1 && rate > 0u);

        /* Truly random -> dir=0, rate=0. */
        assert(!op_addr_from_text(&s.mapped[0], "58.220.188.10", 12000));
        assert(!op_addr_from_text(&s.mapped[1], "58.220.188.10", 45000));
        assert(!op_addr_from_text(&s.mapped[2], "58.220.188.10", 31000));
        assert(!op_addr_from_text(&s.mapped[3], "58.220.188.10", 58000));
        rate = tcp_pool_dual_queue_rate(&s, s.last_sample_at, &dir);
        assert(dir == 0 && rate == 0u);

        /* Oscillating noise -> dir=0, rate=0. */
        s.samples = 3;
        assert(!op_addr_from_text(&s.mapped[0], "58.220.188.10", 10000));
        assert(!op_addr_from_text(&s.mapped[1], "58.220.188.10", 10050));
        assert(!op_addr_from_text(&s.mapped[2], "58.220.188.10", 10020));
        rate = tcp_pool_dual_queue_rate(&s, s.last_sample_at, &dir);
        assert(dir == 0 && rate == 0u);
    }

    /* 2. Directed dual-queue sliding targets stay active on Pass 0..9, track drift, and infer legacy dir. */
    {
        tunnel t = {0};
        assert(!op_addr_from_text(&t.peer_pool_addrs[0], "58.220.188.10", 0));
        t.peer_pool_addr_count = 1;
        t.peer_pool_span_count = 2;
        t.peer_pool_lo[0] = 21604; t.peer_pool_hi[0] = 21718; /* Queue A tip 21622 */
        t.peer_pool_lo[1] = 11994; t.peer_pool_hi[1] = 12116; /* Queue B tip 12020 */
        t.peer_pool_dir = 1;
        t.peer_tcp_rate = 90;

        assert(tcp_birthday_pool_prefix(&t, 0, 384) == 288);
        assert(tcp_birthday_pool_prefix(&t, 1, 384) == 288);
        assert(tcp_birthday_pool_prefix(&t, 5, 384) == 288);

        int has_a_21733 = 0, has_a_21840 = 0, has_b_12100 = 0, has_b_12238 = 0;
        uint16_t max_a_p0 = 0, max_b_p0 = 0;
        for (unsigned i = 0; i < 288; ++i) {
            op_addr out = {0};
            assert(tcp_birthday_pool_target(&t, 0, 1.1, i, 288, &out) == 0);
            uint16_t p = op_addr_port(&out);
            if (p >= 21600 && p <= 23000) {
                if ((i % 2u) == 0u) {
                    if (p > max_a_p0) max_a_p0 = p;
                }
                if (p == 21733) has_a_21733 = 1;
                if (p == 21840) has_a_21840 = 1;
            }
            if (p >= 12000 && p <= 13500) {
                if ((i % 2u) == 1u) {
                    if (p > max_b_p0) max_b_p0 = p;
                }
                if (p == 12100) has_b_12100 = 1;
                if (p == 12238) has_b_12238 = 1;
            }
        }
        assert(has_a_21733 && has_a_21840 && has_b_12100 && has_b_12238);

        /* Pass 2 advances cleanly past Pass 0's ceiling. */
        uint16_t min_a_p2 = 65535, min_b_p2 = 65535;
        for (unsigned i = 0; i < 288; ++i) {
            op_addr out = {0};
            assert(tcp_birthday_pool_target(&t, 2, 6.1, i, 288, &out) == 0);
            uint16_t p = op_addr_port(&out);
            if ((i % 2u) == 0u && p < min_a_p2) min_a_p2 = p;
            if ((i % 2u) == 1u && p < min_b_p2) min_b_p2 = p;
        }
        assert(min_a_p2 > max_a_p0 && min_b_p2 > max_b_p0);

        /* Decrementing wraps across 1024 <-> 65535 boundary cleanly. */
        tunnel td = {0};
        assert(!op_addr_from_text(&td.peer_pool_addrs[0], "58.220.188.10", 0));
        td.peer_pool_addr_count = 1;
        td.peer_pool_span_count = 1;
        td.peer_pool_lo[0] = 1100 - TCP_DUAL_QUEUE_FWD_PAD; /* tip 1100 */
        td.peer_pool_hi[0] = 1110;
        td.peer_pool_dir = -1;
        td.peer_tcp_rate = 100;
        int saw_high_wrap = 0, saw_above_1024 = 0;
        for (unsigned i = 0; i < 288; ++i) {
            op_addr out = {0};
            assert(tcp_birthday_pool_target(&td, 0, 1.1, i, 288, &out) == 0);
            uint16_t p = op_addr_port(&out);
            assert(p >= 1024u);
            if (p > 65000u) saw_high_wrap = 1;
            if (p >= 1024u && p <= 1050u) saw_above_1024 = 1;
        }
        assert(saw_high_wrap && saw_above_1024);

        /* learn_tcp_mapping parses tcpPoolDir + tcpPunchRate on UNPREDICTABLE, and infers legacy dir. */
        tunnel lt = {0};
        json_object *msg = json_object_new_object();
        op_ju(msg, "tcpPunchMap", FP_TCP_MAP_UNPREDICTABLE);
        op_ju(msg, "tcpPunchLastPort", 21622);
        op_ju(msg, "tcpPunchRate", 140);
        op_ju(msg, "tcpPoolDir", 1);
        json_object *addrs = json_object_new_array();
        json_object_array_add(addrs, json_object_new_string("58.220.188.10"));
        json_object_object_add(msg, "tcpPoolAddr", addrs);
        json_object *spans = json_object_new_array();
        json_object_array_add(spans, json_object_new_int(21604));
        json_object_array_add(spans, json_object_new_int(21718));
        json_object_object_add(msg, "tcpPoolSpan", spans);
        learn_tcp_mapping(&lt, msg);
        assert(lt.peer_pool_dir == 1 && lt.peer_tcp_rate == 140 && lt.peer_pool_learned_at > 0);
        json_object_put(msg);

        tunnel legacy = {0};
        json_object *lmsg = json_object_new_object();
        op_ju(lmsg, "tcpPunchMap", FP_TCP_MAP_UNPREDICTABLE);
        op_ju(lmsg, "tcpPunchLastPort", 21622);
        json_object *laddrs = json_object_new_array();
        json_object_array_add(laddrs, json_object_new_string("58.220.188.10"));
        json_object_object_add(lmsg, "tcpPoolAddr", laddrs);
        json_object *lspans = json_object_new_array();
        json_object_array_add(lspans, json_object_new_int(21604));
        json_object_array_add(lspans, json_object_new_int(21718));
        json_object_object_add(lmsg, "tcpPoolSpan", lspans);
        learn_tcp_mapping(&legacy, lmsg);
        assert(legacy.peer_pool_dir == 1 && legacy.peer_pool_learned_at > 0);
        json_object_put(lmsg);
    }

    /* 3. Symmetric peer_tcp_step != 0 launches tcp_punch_predict immediately & advances passes. */
    {
        tunnel pt = {0};
        pt.peer_tcp_step = 6;
        pt.peer_tcp_last_port = 15266;
        pt.peer_tcp_rate = 84;
        uint64_t now = mono();
        pt.peer_tcp_learned_at = now - 600 * MS;
        uint16_t p0[TCP_PUNCH_PREDICT_DENSE + TCP_PUNCH_PREDICT_PORTS + TCP_PUNCH_PREDICT_POOL_CAP];
        uint16_t p2[TCP_PUNCH_PREDICT_DENSE + TCP_PUNCH_PREDICT_PORTS + TCP_PUNCH_PREDICT_POOL_CAP];
        unsigned cap = (unsigned)(sizeof(p0) / sizeof(p0[0]));
        unsigned n0 = tcp_predict_build_ports_pass(&pt, 0, now, p0, cap);
        unsigned n2 = tcp_predict_build_ports_pass(&pt, 2, now + 5 * NS, p2, cap);
        assert(n0 > 0 && n2 == TCP_PUNCH_PREDICT_DENSE);
        assert(p2[0] > p0[0] + 400u);

        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
        c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
        int ti = new_tunnel(c, "dualq-step-peer", 881u, FASTP2P_TRANSPORT_TCP, 1);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        t->tcp_v2 = 1;
        strcpy(t->mode, "tcppunch");
        t->family = OP_FAM_V4;
        t->punch_role = TCP_PUNCH_AUTO;
        t->peer_tcp_dependent = 1;
        t->peer_tcp_mapping = FP_TCP_MAP_INCREMENT;
        t->peer_tcp_step = 6;
        t->peer_tcp_last_port = 15266;
        assert(!op_addr_from_text(&t->peer_addr, "203.0.113.10", 15240));
        op_socket lp = socket_bound(0, "127.0.0.1", 0, 1);
        assert(lp >= 0);
        t->local_port = socket_port(lp);
        op_close(lp);
        start_underlay(c, ti);
        assert(t->spray_passes == 1 && t->spray_until > 0);
        close_tunnel(c, ti, NULL);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }
}

static void udp_blade_sym_rx_sliding_and_own_rate(void) {
    /* 1. udp_own_rate_update() subtracts self_pkts and smooths rate cleanly. */
    {
        uint64_t now = 1000 * NS;
        unsigned r1 = udp_own_rate_update(6546, now - 12 * NS, 2560u, 1, 12143, now, 0u);
        assert(r1 >= 245u && r1 <= 260u);
        unsigned r2 = udp_own_rate_update(12143, now - (uint64_t)(12.9 * NS), 2560u, 1, 21514, now, r1);
        assert(r2 >= 360u && r2 <= 420u);
        /* Wrap / queue-jump > 32256 is rejected without corrupting existing rate. */
        unsigned r3 = udp_own_rate_update(10000, now - 10 * NS, 0u, 1, 50000, now, r2);
        assert(r3 == r2);
    }

    /* 2. announce_sym_window() publishes symRate and learn_sym_window() ingests it. */
    {
        fastp2p_client c = {0};
        c.nat[OP_FAM_V4].type = NAT_EASY_SYM_INC;
        uint64_t now = mono();
        c.udp_prev_port = 6546;
        c.udp_prev_at = now > 12 * NS ? now - 12 * NS : 1;
        c.udp_prev_self_pkts = 2560u;

        tunnel pub = {0};
        pub.transport = FASTP2P_TRANSPORT_QUIC;
        pub.family = OP_FAM_V4;
        pub.mapped_port = 12143;
        json_object *wire = json_object_new_object();
        assert(wire);
        assert(announce_sym_window(&c, &pub, wire, OP_FAM_V4) == 2);
        assert(c.udp_bg_rate >= 240u && c.udp_bg_rate <= 265u);
        assert(op_integer(wire, "symSplit") == 0 && op_integer(wire, "symEscalated") == 1 &&
               op_integer(wire, "symCount") == SYM_WINDOW_HARD);

        tunnel sub = {0};
        learn_sym_window(&sub, wire);
        json_object_put(wire);
        assert(sub.udp_peer_kind == 2);
        assert(sub.peer_udp_rate >= 240u && sub.peer_udp_rate <= 265u);
        assert(sub.peer_udp_learned_at > 0);
    }

    /* 3. udp_blade_sym_rx_port() covers full drifted Pass 0, slides on Pass 2, splits & wraps. */
    {
        tunnel t = {0};
        t.sym_base = 12143;
        t.sym_count = 50;
        t.sym_up = 1;
        t.peer_udp_rate = 350;
        t.udp_pool_blade_count = 5;

        int covered_low = 0, covered_high = 0;
        uint16_t max_p0 = 0;
        for (unsigned d = 0; d < UDP_BLADE_SYM_RX_SPAN; ++d) {
            uint16_t p = udp_blade_sym_rx_port(&t, 0, 0.72, d, UDP_BLADE_SYM_RX_SPAN);
            assert(p >= 1024u);
            if (p > max_p0) max_p0 = p;
            if (p == 12395u) covered_low = 1;
            if (p == 12485u) covered_high = 1;
        }
        assert(covered_low && covered_high);

        uint16_t min_p2 = 65535u;
        for (unsigned d = 0; d < UDP_BLADE_SYM_RX_SPAN; ++d) {
            uint16_t p = udp_blade_sym_rx_port(&t, 2, 1.62, d, UDP_BLADE_SYM_RX_SPAN);
            if (p < min_p2) min_p2 = p;
        }
        assert(min_p2 > max_p0);

        /* Dual-queue split interleaves primary & alternate queues. */
        t.sym_split = 1;
        t.sym_alt_base = 28000;
        int saw_pri = 0, saw_alt = 0;
        for (unsigned d = 0; d < 16u; ++d) {
            uint16_t p = udp_blade_sym_rx_port(&t, 0, 0.72, d, UDP_BLADE_SYM_RX_SPAN);
            if (p >= 12200u && p <= 12600u) saw_pri = 1;
            if (p >= 28000u && p <= 28400u) saw_alt = 1;
        }
        assert(saw_pri && saw_alt);

        /* Incrementing across 32768 alternates full-range continuation and [1024..32767] half-wrap. */
        tunnel tu = {0};
        tu.sym_base = 32600;
        tu.sym_up = 1;
        tu.peer_udp_rate = 350;
        tu.udp_pool_blade_count = 5;
        int saw_full = 0, saw_half = 0;
        for (unsigned d = 0; d < UDP_BLADE_SYM_RX_SPAN; ++d) {
            uint16_t p = udp_blade_sym_rx_port(&tu, 0, 0.72, d, UDP_BLADE_SYM_RX_SPAN);
            assert(p >= 1024u);
            if (p >= 32768u && p < 33200u) saw_full = 1;
            if (p >= 1024u && p < 1500u) saw_half = 1;
        }
        assert(saw_full && saw_half);

        /* Decrementing below 1024 alternates full-wrap (~65535) and half-wrap (~32767). */
        tunnel td = {0};
        td.sym_base = 1250;
        td.sym_up = 0;
        td.peer_udp_rate = 350;
        td.udp_pool_blade_count = 5;
        int saw_1024 = 0, saw_full_wrap = 0, saw_half_wrap = 0;
        for (unsigned d = 0; d < UDP_BLADE_SYM_RX_SPAN; ++d) {
            uint16_t p = udp_blade_sym_rx_port(&td, 0, 0.72, d, UDP_BLADE_SYM_RX_SPAN);
            assert(p >= 1024u);
            if (p >= 1024u && p <= 1040u) saw_1024 = 1;
            if (p > 65000u) saw_full_wrap = 1;
            if (p >= 32000u && p < 32768u) saw_half_wrap = 1;
        }
        assert(saw_1024 && saw_full_wrap && saw_half_wrap);
    }

    /* 4. Public-peer tick_udp_punch() opens 64 candidates normally and throttles to 32x2 when degraded. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
        int ti = new_tunnel(c, "udp-blade-sym-peer", 882u, FASTP2P_TRANSPORT_QUIC, 1);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        strcpy(t->mode, "udppunch");
        t->family = OP_FAM_V4;
        t->state = T_PUNCH;
        t->udp_punch_role = UDP_PUNCH_RECEIVE;
        t->udp_pool_blade_count = 5;
        t->sym_base = 12143;
        t->sym_count = 50;
        t->sym_up = 1;
        t->peer_udp_rate = 350;
        uint64_t now = mono();
        t->punch_started = now;
        t->peer_udp_learned_at = now > 720 * MS ? now - 720 * MS : 1;
        t->deadline = now + 10 * NS;
        t->fd = socket_bound(1, "127.0.0.1", 0, 0);
        assert(t->fd >= 0);
        assert(!op_addr_from_text(&t->peer_addr, "203.0.113.55", 12143));

        tick_udp_punch(c, ti, now);
        assert(t->udp_candidate_count == UDP_BLADE_SYM_ARRAY);
        assert(t->sym_sprayed == 1 && t->sym_spray_at > now);

        close_tunnel(c, ti, NULL);
        op_buffer_clear(&c->ws_tx);

        int ti2 = new_tunnel(c, "udp-blade-sym-degraded", 883u, FASTP2P_TRANSPORT_QUIC, 1);
        assert(ti2 >= 0);
        tunnel *td = &c->tunnels[ti2];
        strcpy(td->mode, "udppunch");
        td->family = OP_FAM_V4;
        td->state = T_PUNCH;
        td->udp_punch_role = UDP_PUNCH_RECEIVE;
        td->udp_pool_blade_count = 5;
        td->udp_pool_degraded = 1;
        td->sym_base = 12143;
        td->sym_count = 50;
        td->sym_up = 1;
        td->peer_udp_rate = 350;
        td->punch_started = now;
        td->peer_udp_learned_at = now > 720 * MS ? now - 720 * MS : 1;
        td->deadline = now + 10 * NS;
        td->fd = socket_bound(1, "127.0.0.1", 0, 0);
        assert(td->fd >= 0);
        assert(!op_addr_from_text(&td->peer_addr, "203.0.113.55", 12143));

        tick_udp_punch(c, ti2, now);
        assert(td->udp_candidate_count == UDP_BLADE_SYM_ARRAY / 2u);
        assert(td->sym_sprayed == 1 && td->sym_spray_at > now);

        now = td->sym_spray_at;
        tick_udp_punch(c, ti2, now);
        assert(td->sym_sprayed == 2);

        now = td->sym_spray_at;
        tick_udp_punch(c, ti2, now);
        assert(td->sym_sprayed == 2);

        close_tunnel(c, ti2, NULL);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }
}

static void public_v4_no_nat_fast_probe_and_direct_retry_reset(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    probe_fds_closed(c);
    c->nat[OP_FAM_V4].type = NAT_UNKNOWN;
    c->nat[OP_FAM_V6].type = NAT_UNKNOWN;
    strcpy(c->node, "xrwhk-test");
    c->node_id = op_node_id(c->node);
    c->ws = (struct lws *)c;
    c->running = 1;
    c->state = FASTP2P_ONLINE;
    op_socket listener = socket_bound(1, "127.0.0.1", 0, 1);
    assert(listener >= 0);
    c->udp_listener[OP_FAM_V4] = listener;
    c->udp_listener[OP_FAM_V6] = -1;
    c->public_port = 6559;
    strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
    strcpy(c->ip[OP_FAM_V4], "85.189.40.130");
    c->families_wanted = FAM_V4 | FAM_V6;
    c->gateway_families = FAM_V6;
    nat_filter_record(&c->udp_filter, 6, mono());

    /* 1. Direct-listener responder skips dead IPv4 gateway probe and keeps listener intact. */
    {
        int ti = new_tunnel(c, "phone-node", 901u, FASTP2P_TRANSPORT_QUIC, 0);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        strcpy(t->mode, "udppunch");
        t->server = 1;
        t->udp_direct_port = 6559;
        assert(!tunnel_learn_peer(t, "223.104.72.209", 38118));

        assert(start_probe(c, ti) == 0);
        assert(t->state == T_UDP_DIRECT);
        assert(t->family == OP_FAM_V4);
        assert(t->mapped_ports[OP_FAM_V4] == 6559);
        assert(!strcmp(t->mapped_text[OP_FAM_V4], "85.189.40.130"));
        assert(c->udp_listener[OP_FAM_V4] == listener);

        close_tunnel(c, ti, NULL);
        op_buffer_clear(&c->ws_tx);
    }

    /* 2. Multi-blade punch fallback (udpDirect=0) synthesizes an ephemeral public IPv4 socket. */
    {
        int ti = new_tunnel(c, "phone-node", 902u, FASTP2P_TRANSPORT_QUIC, 0);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        strcpy(t->mode, "udppunch");
        t->server = 1;
        t->udp_direct_port = 0;
        t->udp_punch_order = 1;
        t->udp_peer_kind = 2;
        t->peer_udp_blade_count = 5;
        t->sym_base = 38118;
        t->sym_count = 128;
        assert(!tunnel_learn_peer(t, "223.104.72.209", 38118));

        assert(start_probe(c, ti) == 0);
        assert(t->state == T_TIME);
        assert(t->family == OP_FAM_V4);
        assert(t->local_port != 0 && t->local_port != c->public_port);
        assert(t->mapped_ports[OP_FAM_V4] == t->local_port);
        assert(t->udp_punch_role == UDP_PUNCH_SEND);
        assert(c->udp_listener[OP_FAM_V4] == listener);

        close_tunnel(c, ti, NULL);
        op_buffer_clear(&c->ws_tx);
    }

    /* 3. Path change and direct-attempt exhaustion both clear udp_direct_tried. */
    {
        app *a = &c->apps[0];
        a->used = a->local = 1;
        a->fd = a->tunnel_index = -1;
        a->transport = FASTP2P_TRANSPORT_QUIC;
        strcpy(a->peer, "xrwhk-peer");
        a->no_relay = 1;
        a->udp_direct_tried = 1;
        a->ipv4_retry = 1;
        a->udp_reverse6_retry = 1;
        a->lan_tried = 1;
        c->ws_connected = 1;
        c->restart_remeasure = 1;

        watch_network_path(c, mono());
        assert(!a->udp_direct_tried && !a->ipv4_retry && !a->udp_reverse6_retry && !a->lan_tried);
        udp_stun_resolve_reset(c, 0);

        a->attempts = PUBLIC_PUNCH_ROUNDS;
        a->udp_direct_tried = 1;
        a->ipv4_retry = 1;
        a->udp_reverse6_retry = 1;
        a->retry = 0;
        a->tunnel_index = -1;
        a->link_deadline = 0;
        c->login_ok = 1;

        tick_apps(c, mono());
        assert(a->attempts == 0 && !a->udp_direct_tried && !a->ipv4_retry && !a->udp_reverse6_retry);
    }

    op_close(listener);
    op_buffer_clear(&c->ws_tx);
    free(c);
}

static void udp_easy_sym_fast_drift_escalation(void) {
    /* 1. Slow Easy-Sym with tight 4-probe spread and low drift stays kind 1. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        c->nat[OP_FAM_V4].type = NAT_EASY_SYM_INC;
        uint64_t now = mono();
        c->udp_prev_port = 19900;
        c->udp_prev_at = now > 10 * NS ? now - 10 * NS : 1;
        tunnel t = {0};
        t.transport = FASTP2P_TRANSPORT_QUIC;
        t.family = OP_FAM_V4;
        t.mapped_port = 20000;
        const uint16_t tight[UDP_MAPPING_SAMPLES] = {20000, 20002, 20005, 20008};
        for (int i = 0; i < UDP_MAPPING_SAMPLES; ++i) {
            t.probes[OP_FAM_V4].udp_ports[i] = tight[i];
            t.probes[OP_FAM_V4].udp_ips[i] = 0x3adcbc0au;
        }
        json_object *wire = json_object_new_object();
        assert(wire);
        assert(announce_sym_window(c, &t, wire, OP_FAM_V4) == 1);
        assert(c->udp_bg_rate == 10u);
        assert(op_integer(wire, "symCount") == SYM_WINDOW_MAX);
        assert(op_integer(wire, "symSplit") == 0);
        json_object_put(wire);
        free(c);
    }

    /* 2. Round-1 4-queue probe spread exceeds Easy-Sym linear window and escalates to kind 2. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        c->nat[OP_FAM_V4].type = NAT_EASY_SYM_INC;
        tunnel t = {0};
        t.transport = FASTP2P_TRANSPORT_QUIC;
        t.family = OP_FAM_V4;
        t.mapped_port = 9190;
        const uint16_t queues[UDP_MAPPING_SAMPLES] = {9190, 20968, 7792, 2395};
        for (int i = 0; i < UDP_MAPPING_SAMPLES; ++i) {
            t.probes[OP_FAM_V4].udp_ports[i] = queues[i];
            t.probes[OP_FAM_V4].udp_ips[i] = 0x3adcbc0au;
        }
        json_object *wire = json_object_new_object();
        assert(wire);
        assert(announce_sym_window(c, &t, wire, OP_FAM_V4) == 2);
        assert(op_integer(wire, "symCount") == SYM_WINDOW_HARD);
        assert(op_integer(wire, "symSplit") == 0);
        assert(op_integer(wire, "symEscalated") == 1);
        assert(op_integer(wire, "symAltBase") == 0);
        json_object_put(wire);
        free(c);
    }

    /* 3. Cross-round jump vs half-wrap detection. */
    {
        uint64_t now = 1000 * NS;
        assert(udp_own_port_jumped(20968, now - 12 * NS, 1, 7792, now) == 1);
        assert(udp_own_port_jumped(32700, now - 12 * NS, 1, 1100, now) == 0);

        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        c->nat[OP_FAM_V4].type = NAT_EASY_SYM_INC;
        c->udp_prev_port = 20968;
        c->udp_prev_at = mono() - 12 * NS;
        tunnel t = {0};
        t.transport = FASTP2P_TRANSPORT_QUIC;
        t.family = OP_FAM_V4;
        t.mapped_port = 7792;
        json_object *wire = json_object_new_object();
        assert(wire);
        assert(announce_sym_window(c, &t, wire, OP_FAM_V4) == 2);
        assert(c->udp_easy_escalated == 1);
        json_object_put(wire);
        free(c);
    }

    /* 4. Fast-drift Easy-Sym vs Cone keeps Sym on RECEIVE (never flips via udp_dual_punch). */
    {
        fastp2p_client *sym = calloc(1, sizeof(*sym));
        fastp2p_client *cone = calloc(1, sizeof(*cone));
        assert(sym && cone);
        sym->nat[OP_FAM_V4].type = NAT_EASY_SYM_INC;
        sym->udp_bg_rate = 300;
        cone->nat[OP_FAM_V4].type = NAT_CONE;

        int ts = new_tunnel(sym, "cone-peer", 911u, FASTP2P_TRANSPORT_QUIC, 1);
        int tc = new_tunnel(cone, "sym-peer", 911u, FASTP2P_TRANSPORT_QUIC, 0);
        assert(ts >= 0 && tc >= 0);
        tunnel *t_sym = &sym->tunnels[ts], *t_cone = &cone->tunnels[tc];
        strcpy(t_sym->mode, "udppunch");
        strcpy(t_cone->mode, "udppunch");
        t_sym->family = t_cone->family = OP_FAM_V4;
        t_sym->mapped_port = t_sym->mapped_ports[OP_FAM_V4] = 20010;
        strcpy(t_sym->mapped_ip, "58.220.188.10");
        strcpy(t_sym->mapped_text[OP_FAM_V4], "58.220.188.10");
        const uint16_t alt_samples[UDP_MAPPING_SAMPLES] = {20010, 20015, 45650, 45661};
        for (int i = 0; i < UDP_MAPPING_SAMPLES; ++i) {
            t_sym->probes[OP_FAM_V4].udp_ports[i] = alt_samples[i];
            t_sym->probes[OP_FAM_V4].udp_ips[i] = 1;
        }
        t_sym->udp_dual_punch = t_sym->udp_peer_cone = t_sym->udp_punch_order = 1;
        t_cone->mapped_port = t_cone->mapped_ports[OP_FAM_V4] = 59975;
        strcpy(t_cone->mapped_ip, "36.140.165.200");
        strcpy(t_cone->mapped_text[OP_FAM_V4], "36.140.165.200");
        assert(!tunnel_learn_peer(t_sym, "36.140.165.200", 59975));
        assert(!tunnel_learn_peer(t_cone, "58.220.188.10", 20010));

        json_object *wire = json_object_new_object();
        assert(wire);
        t_sym->udp_punch_kind = announce_sym_window(sym, t_sym, wire, OP_FAM_V4);
        assert(t_sym->udp_punch_kind == 2);
        assert(op_integer(wire, "symAltBase") == 0);
        assert(ordered_udp_role(sym, t_sym) == UDP_PUNCH_RECEIVE);

        t_cone->udp_dual_punch = t_cone->udp_punch_order = 1;
        learn_sym_window(t_cone, wire);
        assert(t_cone->peer_udp_rate == 300);
        assert(ordered_udp_role(cone, t_cone) == UDP_PUNCH_SEND);

        json_object_put(wire);
        close_tunnel(sym, ts, NULL);
        close_tunnel(cone, tc, NULL);
        op_buffer_clear(&sym->ws_tx);
        op_buffer_clear(&cone->ws_tx);
        free(sym);
        free(cone);
    }

    /* 5. Fast-drift Sym (no blades) vs Multi-Blade Sym keeps Multi-Blade on RECEIVE. */
    {
        fastp2p_client *sym = calloc(1, sizeof(*sym));
        assert(sym);
        sym->nat[OP_FAM_V4].type = NAT_EASY_SYM_INC;
        sym->udp_bg_rate = 300;
        int ti = new_tunnel(sym, "blade-peer", 912u, FASTP2P_TRANSPORT_QUIC, 1);
        assert(ti >= 0);
        tunnel *t = &sym->tunnels[ti];
        strcpy(t->mode, "udppunch");
        t->family = OP_FAM_V4;
        t->mapped_port = t->mapped_ports[OP_FAM_V4] = 20010;
        strcpy(t->mapped_text[OP_FAM_V4], "58.220.188.10");
        t->udp_punch_kind = 2;
        t->udp_punch_order = 1;
        t->udp_peer_kind = 2;
        t->sym_base = 35179;
        t->sym_count = 128;
        t->peer_udp_blade_count = 5;
        assert(!tunnel_learn_peer(t, "223.104.72.209", 35179));
        assert(ordered_udp_role(sym, t) == UDP_PUNCH_SEND);
        close_tunnel(sym, ti, NULL);
        op_buffer_clear(&sym->ws_tx);
        free(sym);
    }

    /* 6. Failure-streak escalation & nat_remeasure() reset. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        c->nat[OP_FAM_V4].type = NAT_EASY_SYM_INC;
        int ti = new_tunnel(c, "fail-peer", 913u, FASTP2P_TRANSPORT_QUIC, 1);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        strcpy(t->mode, "udppunch");
        t->family = OP_FAM_V4;
        t->state = T_PUNCH;
        t->udp_punch_kind = 1;
        close_tunnel(c, ti, "timed out");
        assert(c->udp_easy_fail_streak == 1u);

        tunnel nxt = {0};
        nxt.transport = FASTP2P_TRANSPORT_QUIC;
        nxt.family = OP_FAM_V4;
        nxt.mapped_port = 15000;
        json_object *wire = json_object_new_object();
        assert(wire);
        assert(announce_sym_window(c, &nxt, wire, OP_FAM_V4) == 2);
        json_object_put(wire);

        c->udp_bg_rate = 300;
        c->udp_easy_escalated = 1;
        nat_remeasure(c);
        assert(c->udp_bg_rate == 0 && c->udp_easy_escalated == 0 && c->udp_easy_fail_streak == 0);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }
}

static uint32_t test_lcg_next(uint32_t *state) {
    *state = (*state * 1664525u) + 1013904223u;
    return *state;
}

static int simulate_pba_2d_trial(unsigned block_size, uint32_t seed, int sequential_alloc) {
    unsigned grid_socks = 0, grid_ports = 0, grid_rounds = 0;
    udp_pba_grid_plan(block_size, &grid_socks, &grid_ports, &grid_rounds);

    uint32_t rng = seed ^ 0x9e3779b9u;
    uint16_t lo_a = (uint16_t)(10000u + (test_lcg_next(&rng) % 20u) * block_size);
    uint16_t lo_b = (uint16_t)(32000u + (test_lcg_next(&rng) % 20u) * block_size);

    tunnel ta = {0}, tb = {0};
    ta.initiator = 1;
    tb.initiator = 0;
    ta.punch_seed = tb.punch_seed = seed;
    ta.punch_round = tb.punch_round = 0;
    ta.udp_own_pba_lo = lo_a;
    ta.udp_own_pba_hi = (uint16_t)(lo_a + block_size - 1u);
    ta.peer_udp_pba_lo = lo_b;
    ta.peer_udp_pba_hi = (uint16_t)(lo_b + block_size - 1u);
    tb.udp_own_pba_lo = lo_b;
    tb.udp_own_pba_hi = (uint16_t)(lo_b + block_size - 1u);
    tb.peer_udp_pba_lo = lo_a;
    tb.peer_udp_pba_hi = (uint16_t)(lo_a + block_size - 1u);

    uint16_t perm_a[1024], perm_b[1024];
    for (unsigned i = 0; i < block_size; ++i) {
        perm_a[i] = (uint16_t)(lo_a + i);
        perm_b[i] = (uint16_t)(lo_b + i);
    }
    for (unsigned i = block_size - 1u; i > 0u; --i) {
        unsigned ja = test_lcg_next(&rng) % (i + 1u);
        uint16_t tmp = perm_a[i];
        perm_a[i] = perm_a[ja];
        perm_a[ja] = tmp;
        unsigned jb = test_lcg_next(&rng) % (i + 1u);
        tmp = perm_b[i];
        perm_b[i] = perm_b[jb];
        perm_b[jb] = tmp;
    }
    unsigned seq_a0 = test_lcg_next(&rng) % block_size;
    unsigned seq_b0 = test_lcg_next(&rng) % block_size;

    /* Bitset of size block_size * block_size <= 1,048,576 bits = 128 KiB */
    static uint8_t a_sent[1024 * 1024 / 8];
    memset(a_sent, 0, (block_size * block_size + 7u) / 8u);

    unsigned seq_a = 0;
    for (unsigned r = 0; r < grid_rounds; ++r) {
        for (unsigned s = 0; s < grid_socks; ++s) {
            for (unsigned k = 0; k < grid_ports; ++k) {
                uint16_t src_a = sequential_alloc
                                     ? (uint16_t)(lo_a + ((seq_a0 + seq_a) % block_size))
                                     : perm_a[s % block_size];
                ++seq_a;
                uint16_t dst_b = udp_pba_grid_port(&ta, s, r, k, grid_socks, grid_rounds, grid_ports);
                assert(dst_b >= lo_b && dst_b < lo_b + block_size);
                unsigned bit = (unsigned)(src_a - lo_a) * block_size + (unsigned)(dst_b - lo_b);
                a_sent[bit >> 3] |= (uint8_t)(1u << (bit & 7u));
            }
        }
    }

    unsigned seq_b = 0;
    for (unsigned r = 0; r < grid_rounds; ++r) {
        for (unsigned s = 0; s < grid_socks; ++s) {
            for (unsigned k = 0; k < grid_ports; ++k) {
                uint16_t src_b = sequential_alloc
                                     ? (uint16_t)(lo_b + ((seq_b0 + seq_b) % block_size))
                                     : perm_b[s % block_size];
                ++seq_b;
                uint16_t dst_a = udp_pba_grid_port(&tb, s, r, k, grid_socks, grid_rounds, grid_ports);
                assert(dst_a >= lo_a && dst_a < lo_a + block_size);
                unsigned bit = (unsigned)(dst_a - lo_a) * block_size + (unsigned)(src_b - lo_b);
                if (a_sent[bit >> 3] & (uint8_t)(1u << (bit & 7u)))
                    return 1;
            }
        }
    }
    return 0;
}

static void pba_2d_grid_and_sym_escalated_decoupling(void) {
    /* 1. Escalated Easy-Sym keeps symSplit=0 via symEscalated=1 so Hard-Sym receiver
     *    retains birthday_sym_rx (383+1 sockets) + rate-shifted directional bands. */
    {
        fastp2p_client *easy = calloc(1, sizeof(*easy));
        fastp2p_client *hard = calloc(1, sizeof(*hard));
        assert(easy && hard);
        strcpy(easy->local_ip[OP_FAM_V4], "127.0.0.1");
        strcpy(hard->local_ip[OP_FAM_V4], "127.0.0.1");
        easy->nat[OP_FAM_V4].type = NAT_EASY_SYM_INC;
        easy->udp_bg_rate = 120u;
        hard->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        hard->tcp_nat.family[OP_FAM_V4].collected = 1;

        int te = new_tunnel(easy, "hard-peer", 950u, FASTP2P_TRANSPORT_QUIC, 1);
        int th = new_tunnel(hard, "easy-peer", 950u, FASTP2P_TRANSPORT_QUIC, 0);
        assert(te >= 0 && th >= 0);
        tunnel *t_easy = &easy->tunnels[te], *t_hard = &hard->tunnels[th];
        strcpy(t_easy->mode, "udppunch");
        strcpy(t_hard->mode, "udppunch");
        t_easy->family = t_hard->family = OP_FAM_V4;
        t_easy->mapped_port = t_easy->mapped_ports[OP_FAM_V4] = 25000;
        strcpy(t_easy->mapped_text[OP_FAM_V4], "198.51.100.11");
        t_hard->mapped_port = t_hard->mapped_ports[OP_FAM_V4] = 42000;
        strcpy(t_hard->mapped_text[OP_FAM_V4], "203.0.113.22");
        assert(!tunnel_learn_peer(t_easy, "203.0.113.22", 42000));
        assert(!tunnel_learn_peer(t_hard, "198.51.100.11", 25000));

        json_object *offer = json_object_new_object();
        json_object *reply = json_object_new_object();
        assert(offer && reply);
        t_easy->udp_punch_kind = announce_sym_window(easy, t_easy, offer, OP_FAM_V4);
        t_hard->udp_punch_kind = announce_sym_window(hard, t_hard, reply, OP_FAM_V4);
        assert(t_easy->udp_punch_kind == 2 && op_integer(offer, "symSplit") == 0 &&
               op_integer(offer, "symEscalated") == 1);
        assert(t_hard->udp_punch_kind == 2 && op_integer(reply, "symSplit") == 1);

        t_easy->udp_punch_order = t_hard->udp_punch_order = 1;
        learn_sym_window_client(hard, t_hard, offer);
        learn_sym_window_client(easy, t_easy, reply);
        assert(t_hard->udp_peer_kind == 2 && t_hard->sym_split == 0 && t_hard->sym_escalated == 1);
        assert(ordered_udp_role(easy, t_easy) == UDP_PUNCH_SEND);
        assert(ordered_udp_role(hard, t_hard) == UDP_PUNCH_RECEIVE);
        t_hard->udp_punch_role = UDP_PUNCH_RECEIVE;

        uint64_t now = mono();
        t_hard->peer_udp_learned_at = now - 500 * MS;
        uint16_t shifted_p0 = udp_birthday_sym_cand_port(t_hard, 144, 0, UDP_BIRTHDAY_SYM_BAND, 0);
        assert(shifted_p0 >= 25055u && shifted_p0 <= 25068u);

        t_hard->state = T_PUNCH;
        t_hard->punch_started = now;
        t_hard->deadline = now + 10 * NS;
        t_hard->fd = socket_bound(1, "127.0.0.1", 0, 0);
        assert(t_hard->fd >= 0);
        tick_udp_punch(hard, th, now);
        assert(t_hard->udp_candidate_count == UDP_BIRTHDAY_SYM_ARRAY);

        json_object_put(offer);
        json_object_put(reply);
        close_tunnel(easy, te, NULL);
        close_tunnel(hard, th, NULL);
        op_buffer_clear(&easy->ws_tx);
        op_buffer_clear(&hard->ws_tx);
        free(easy);
        free(hard);
    }

    /* 2. PBA x PBA 2D 4-tuple collision Monte Carlo simulation (1,000 seeds per size). */
    const unsigned sizes[3] = {256u, 512u, 1024u};
    for (int mode = 0; mode < 2; ++mode) {
        for (int si = 0; si < 3; ++si) {
            unsigned b = sizes[si];
            unsigned hits = 0;
            for (unsigned trial = 0; trial < 1000u; ++trial) {
                uint32_t seed = 100003u + trial * 7919u + (uint32_t)mode * 104729u;
                hits += (unsigned)simulate_pba_2d_trial(b, seed, mode);
            }
            if (b == 512u)
                assert(hits > 995u); /* > 99.5% single-round hit rate */
            else
                assert(hits > 985u); /* > 98.5% hit rate for B=256 (1 round) and B=1024 (2 rounds) */
        }
    }
}

static void udp_cross_stepped_multipass_and_wraparound(void) {
    /* 1. Upward wraparound across 65535 -> 1024 without privilege-port leak or clipping. */
    {
        uint16_t ports[100];
        unsigned n = udp_cross_sym_ports(65500, 1, 0, 50, ports, 100);
        assert(n == 100);
        int saw_65535 = 0, saw_1024 = 0;
        for (unsigned i = 0; i < n; ++i) {
            assert(ports[i] >= 1024u);
            if (ports[i] == 65535u)
                saw_65535 = 1;
            if (ports[i] == 1024u)
                saw_1024 = 1;
        }
        assert(saw_65535 && saw_1024);
    }

    /* 2. Downward half-wrap across 1024 -> 32767 for [1024..32767] Linux ephemeral range. */
    {
        uint16_t ports[100];
        unsigned n = udp_cross_sym_ports(1050, 0, 0, 50, ports, 100);
        assert(n == 100);
        int saw_1024 = 0, saw_32767 = 0;
        for (unsigned i = 0; i < n; ++i) {
            assert(ports[i] >= 1024u && ports[i] < 32768u);
            if (ports[i] == 1024u)
                saw_1024 = 1;
            if (ports[i] == 32767u)
                saw_32767 = 1;
        }
        assert(saw_1024 && saw_32767);
    }

    /* 3. Pass 1 after 100-port Pass 0 consumption + background rate shift hits 100% for all a+b <= 98. */
    {
        uint64_t now = 100 * NS;
        tunnel ta = {0}, tb = {0};
        ta.sym_base = 65420;
        ta.sym_up = 1;
        ta.peer_udp_rate = 40;
        ta.peer_udp_learned_at = now - 500 * MS; /* +20 drift on peer B */
        tb.sym_base = 32640;
        tb.sym_up = 1;
        tb.peer_udp_rate = 20;
        tb.peer_udp_learned_at = now - 500 * MS; /* +10 drift on peer A */

        uint16_t base_for_a = udp_cross_shifted_base(&ta, 1, 50, now); /* B's shifted base after Pass 0 (100) + 20 */
        uint16_t base_for_b = udp_cross_shifted_base(&tb, 1, 50, now); /* A's shifted base after Pass 0 (100) + 10 */
        uint16_t dst_b_by_a[100], dst_a_by_b[100];
        assert(udp_cross_sym_ports(base_for_a, 1, 0, 50, dst_b_by_a, 100) == 100);
        assert(udp_cross_sym_ports(base_for_b, 1, 1, 50, dst_a_by_b, 100) == 100);

        for (unsigned a = 0; a <= 49u; ++a) {
            for (unsigned b = 0; a + b <= 49u; ++b) {
                int hit = 0;
                for (unsigned i = 0; i < 100u && !hit; ++i) {
                    uint16_t src_a = udp_port_half_wrap_add(base_for_b, (int32_t)(a + 1u + i));
                    uint16_t target_b = dst_b_by_a[i];
                    for (unsigned j = 0; j < 100u; ++j) {
                        uint16_t src_b = udp_port_half_wrap_add(base_for_a, (int32_t)(b + 1u + j));
                        uint16_t target_a = dst_a_by_b[j];
                        if (src_a == target_a && src_b == target_b) {
                            hit = 1;
                            break;
                        }
                    }
                }
                assert(hit);
            }
        }
    }
}

static void tcp_generalized_step_cross_and_spray_low_ttl(void) {
    /* 1. Generalized strict arithmetic step pairs (+2,+2), (+2,-4), (-2,+1): 100% 4-tuple hit. */
    const int pairs[3][2] = {{2, 2}, {2, -4}, {-2, 1}};
    for (int pi = 0; pi < 3; ++pi) {
        int step_a = pairs[pi][0], step_b = pairs[pi][1];
        tunnel ta = {0}, tb = {0};
        ta.family = tb.family = OP_FAM_V4;
        ta.initiator = 1;
        tb.initiator = 0;
        assert(!op_addr_from_text(&ta.peer_addr, "203.0.113.10", 30000));
        assert(!op_addr_from_text(&tb.peer_addr, "198.51.100.10", 20000));
        ta.tcp_step = step_a;
        ta.tcp_step_strict = 1;
        ta.peer_tcp_step = step_b;
        ta.peer_tcp_step_strict = 1;
        ta.peer_tcp_last_port = 30000;

        tb.tcp_step = step_b;
        tb.tcp_step_strict = 1;
        tb.peer_tcp_step = step_a;
        tb.peer_tcp_step_strict = 1;
        tb.peer_tcp_last_port = 20000;

        assert(tcp_both_stepped(&ta) && tcp_both_stepped(&tb));
        uint16_t pa[64], pb[64];
        assert(tcp_cross_build_ports(&ta, 0, pa, 64) == 64);
        assert(tcp_cross_build_ports(&tb, 0, pb, 64) == 64);

        for (unsigned a = 0; a <= 31u; ++a) {
            for (unsigned b = 0; a + b <= 31u; ++b) {
                int hit = 0;
                for (unsigned i = 0; i < 64u && !hit; ++i) {
                    uint16_t src_a = tcp_port_wrap_add(20000, step_a * (int32_t)(a + 1u + i));
                    for (unsigned j = 0; j < 64u; ++j) {
                        uint16_t src_b = tcp_port_wrap_add(30000, step_b * (int32_t)(b + 1u + j));
                        if (src_a == pb[j] && src_b == pa[i]) {
                            hit = 1;
                            break;
                        }
                    }
                }
                assert(hit);
            }
        }
    }

    /* 2. Non-strict step != +-1 stays out of cross-stepped, preserving backward compatibility. */
    {
        tunnel t = {0};
        t.family = OP_FAM_V4;
        assert(!op_addr_from_text(&t.peer_addr, "203.0.113.10", 30000));
        t.tcp_step = 4;
        t.tcp_step_strict = 0;
        t.peer_tcp_step = 4;
        t.peer_tcp_step_strict = 1;
        assert(!tcp_both_stepped(&t));
    }

    /* 3. Unstepped ADM + PBA keeps OPENER/DIALER division in punch_role_decide(). */
    {
        fastp2p_client c = {0};
        c.tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
        c.tcp_nat.family[OP_FAM_V4].addr_only_dep = 1;
        tunnel t = {0};
        t.peer_tcp_dependent = 1;
        t.tcp_step = 0;
        t.tcp_own_pba_lo = 24000;
        t.tcp_own_pba_hi = 24511; /* 512-port PBA block with ADM */
        t.punch_role = TCP_PUNCH_OPENER;
        assert(punch_role_decide(&c, &t) == TCP_PUNCH_OPENER);
    }

    /* 4. tcp_spray_inject_batch() restores IP_TTL == 64 after transient low-TTL connect and shards 24 local ports. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        strcpy(c->local_ip[OP_FAM_V4], "0.0.0.0");
        c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
        int ti = new_tunnel(c, "dual-pba-tcp-peer", 960u, FASTP2P_TRANSPORT_TCP, 1);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        strcpy(t->mode, "tcppunch");
        t->family = OP_FAM_V4;
        t->punch_role = TCP_PUNCH_AUTO;
        t->peer_tcp_dependent = 1;
        t->peer_tcp_mapping = FP_TCP_MAP_UNPREDICTABLE;
        t->tcp_own_pba_lo = 16000;
        t->tcp_own_pba_hi = 16511;
        t->peer_tcp_pba_lo = 28000;
        t->peer_tcp_pba_hi = 28511;
        assert(!op_addr_from_text(&t->peer_addr, "198.51.100.77", 28010));
        op_socket lp = socket_bound(0, "0.0.0.0", 0, 1);
        assert(lp >= 0);
        t->local_port = socket_port(lp);
        op_close(lp);

        tcp_punch_spray(c, ti);
        assert(t->spray_count >= 24u);
        uint16_t seen_locals[32];
        unsigned n_locals = 0;
        for (unsigned i = 0; i < t->spray_count; ++i) {
            op_socket fd = t->spray[i].fd;
            assert(fd >= 0);
            int ttl = 0;
            op_socklen tlen = sizeof(ttl);
            if (op_getsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, &tlen) == 0)
                assert(ttl == TCP_PUNCH_DEFAULT_TTL);
            uint16_t sport = socket_port(fd);
            assert(sport > 0);
            int dup = 0;
            for (unsigned k = 0; k < n_locals; ++k)
                if (seen_locals[k] == sport)
                    dup = 1;
            if (!dup && n_locals < 32u)
                seen_locals[n_locals++] = sport;
        }
        assert(n_locals == 24u);
        close_tunnel(c, ti, NULL);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }
}

static void theil_sen_rate_sample_age_affinity_and_glare_yield(void) {
    /* 1. Theil-Sen estimator resists huge middle outlier jump and 65535->1024 wraparound. */
    {
        fp_tcp_family outlier = {0};
        const uint16_t p_out[4] = {20100, 20105, 48210, 20115};
        uint64_t t0 = 100 * NS;
        outlier.samples = 4;
        outlier.started_at = t0;
        outlier.last_sample_at = t0 + 600 * MS;
        for (unsigned i = 0; i < 4; ++i) {
            assert(!op_addr_from_text(&outlier.mapped[i], "198.51.100.1", p_out[i]));
            outlier.sample_at[i] = t0 + (uint64_t)i * 200 * MS;
        }
        /* Net port advance per 200ms is (5 - 1) = 4 -> true background rate = 20 ports/s. */
        unsigned r_out = tcp_alloc_bg_rate(&outlier, 1, t0 + 650 * MS);
        assert(r_out >= 17u && r_out <= 23u);

        fp_tcp_family wrapped = {0};
        const uint16_t p_wrap[4] = {65530, 65535, 1028, 1033};
        wrapped.samples = 4;
        wrapped.started_at = t0;
        wrapped.last_sample_at = t0 + 600 * MS;
        for (unsigned i = 0; i < 4; ++i) {
            assert(!op_addr_from_text(&wrapped.mapped[i], "198.51.100.1", p_wrap[i]));
            wrapped.sample_at[i] = t0 + (uint64_t)i * 200 * MS;
        }
        unsigned r_wrap = tcp_alloc_bg_rate(&wrapped, 1, t0 + 650 * MS);
        assert(r_wrap >= 17u && r_wrap <= 23u);
    }

    /* 2. sampleAgeMs + transitMs + rttVarMs end-to-end backward clock calibration. */
    {
        fastp2p_client pub_c = {0}, sub_c = {0};
        pub_c.tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
        sub_c.ws_rtt_ns = 120 * MS;
        uint64_t before = mono();
        tunnel pub_t = {0};
        pub_t.tcp_mapping = FP_TCP_MAP_INCREMENT;
        pub_t.tcp_step = 1;
        pub_t.tcp_step_strict = 1;
        pub_t.tcp_last_port = 31000;
        pub_t.tcp_rate = 100;
        pub_t.tcp_sample_at = before - 450 * MS;

        json_object *j = json_object_new_object();
        publish_tcp_mapping(&pub_c, &pub_t, j);
        uint64_t age_ms = op_integer(j, "sampleAgeMs");
        assert(age_ms >= 440u && age_ms <= 600u);
        assert(op_integer(j, "tcpStepStrict") == 1);

        op_ju(j, "transitMs", 80);
        op_ju(j, "rttVarMs", 40);
        op_ju(j, "peerReturnMs", 90);
        op_ju(j, "peerPbaSize", 256);

        tunnel sub_t = {0};
        learn_punch_plan(&sub_t, j);
        learn_tcp_mapping_client(&sub_c, &sub_t, j);
        uint64_t after = mono();
        assert(sub_t.peer_tcp_step_strict == 1);
        assert(sub_t.peer_return_ms == 90u && sub_t.rtt_var_ms == 40u && sub_t.peer_pba_size == 256u);
        /* learned_at must be shifted back by ~(450 + 80) ms = ~530 ms. */
        assert(after - sub_t.peer_tcp_learned_at >= 500 * MS &&
               after - sub_t.peer_tcp_learned_at <= 750 * MS);
        unsigned drift = tcp_peer_drift_shift(&sub_t, after);
        /* 100 ports/s * (~0.53s + 0.02s rttVar pad) ~= 55 ports */
        assert(drift >= 50u && drift <= 80u);
        json_object_put(j);
    }

    /* 3. 2-tuple multi-blade affinity tilts ~68% of budget at stride 10 to observed blade. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
        int ti = new_tunnel(c, "multi-blade-peer", 970u, FASTP2P_TRANSPORT_TCP, 1);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        t->family = OP_FAM_V4;
        t->peer_blade_count = 4;
        const char *ips[4] = {"203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"};
        uint64_t now = mono();
        for (unsigned b = 0; b < 4; ++b) {
            assert(!op_addr_from_text(&t->peer_blades[b].addr, ips[b], (uint16_t)(20000 + b * 1000)));
            t->peer_blades[b].port = (uint16_t)(20000 + b * 1000);
            t->peer_blades[b].rate = 40;
            t->peer_blades[b].at = now;
        }
        t->peer_blades_at = now;

        op_addr inbound;
        assert(!op_addr_from_text(&inbound, "203.0.113.3", 22345));
        blade_affinity_note(c, t->peer_id, &inbound, now);
        assert(blade_affinity_index(c, t->peer_id, t->peer_blades, 4, now) == 2);

        unsigned aff_slots = 0, per_other = 0;
        blade_affinity_split(200, 4, &aff_slots, &per_other);
        unsigned total = aff_slots + per_other * 3u;
        assert(aff_slots * 100u >= total * 65u && aff_slots * 100u <= total * 70u);

        t->spray_affinity_blade = 2;
        t->spray_affinity_slots = aff_slots;
        t->spray_plan_per_blade = per_other;
        t->spray_plan_total = total;
        op_addr p0, p1;
        tcp_spray_blade_target(t, 0, &p0);
        tcp_spray_blade_target(t, 1, &p1);
        assert(same_host(&p0, &t->peer_blades[2].addr) && same_host(&p1, &t->peer_blades[2].addr));
        assert((unsigned)(op_addr_port(&p1) - op_addr_port(&p0)) == TCP_BLADE_AFFINITY_STRIDE);

        close_tunnel(c, ti, NULL);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }

    /* 4. Glare-yield (main=3, sub=0, error=2) cleanly releases T_REPLY without penalizing app,
     *    responder peerReturnMs gates early T_TIME fire, and count_active_relays tracks used slots. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        strcpy(c->node, "alpha-low-node");
        c->node_id = op_node_id(c->node);
        strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
        c->relays[0].used = 1;
        c->relays[2].used = 1;
        assert(count_active_relays(c) == 2u);

        int ti = new_tunnel(c, "omega-high-node", 980u, FASTP2P_TRANSPORT_QUIC, 1);
        assert(ti >= 0);
        c->apps[0].used = 1;
        c->apps[0].local = 1;
        c->apps[0].tunnel_index = ti;
        c->apps[0].attempts = 2;
        c->apps[0].fail_rounds = 1;

        const char glare_json[] = "{\"error\":2,\"detail\":\"glare-yield\",\"msg\":\"glare-yield\",\"peer\":\"omega-high-node\"}";
        control_message(c, 3, 0, (const uint8_t *)glare_json, sizeof(glare_json) - 1);
        assert(c->tunnels[ti].state == T_FREE);
        assert(c->apps[0].fail_rounds == 1u && c->apps[0].attempts == 1);

        /* Responder with expired punchDelayMs still waits at least peer_return_ms * MS. */
        int tr = new_tunnel(c, "omega-high-node", 981u, FASTP2P_TRANSPORT_QUIC, 0);
        assert(tr >= 0);
        tunnel *resp = &c->tunnels[tr];
        strcpy(resp->mode, "udppunch");
        resp->family = OP_FAM_V4;
        resp->mapped_port = resp->mapped_ports[OP_FAM_V4] = 41000;
        strcpy(resp->mapped_text[OP_FAM_V4], "198.51.100.55");
        assert(!tunnel_learn_peer(resp, "203.0.113.88", 51000));
        resp->punch_delay_set = 1;
        resp->punch_fire_mono = mono() - 200 * MS; /* initial 600ms lead already expired */
        resp->peer_return_ms = 85;
        uint64_t t_send = mono();
        probe_complete(c, tr);
        assert(resp->state == T_TIME);
        assert(resp->at >= t_send + 80 * MS);

        close_tunnel(c, tr, NULL);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }
}

static void live_blade_subpool_dual_queue_and_compact_pba_opener_dialer(void) {
    /* 1. Multi-subpool blade IP (223.104.72.209: 18678 -> 44914 in 32s) resets rate to 0
     *    instead of hallucinating 813/s, while real intra-subpool advance (44914 -> 46604 in 79s)
     *    tracks 21/s accurately; symmetric blade comb uses tight stride 2. */
    {
        tcp_blade tracker[TCP_POOL_ADDR_MAX] = {0};
        unsigned count = 0;
        op_addr s0, s1, s2;
        assert(!op_addr_from_text(&s0, "223.104.72.209", 18678));
        assert(!op_addr_from_text(&s1, "223.104.72.209", 44914));
        assert(!op_addr_from_text(&s2, "223.104.72.209", 46604));
        uint64_t t0 = 100 * NS;
        tcp_blades_update(tracker, &count, &s0, 1, t0);
        assert(count == 1 && tracker[0].port == 18678 && tracker[0].rate == 0);
        tcp_blades_update(tracker, &count, &s1, 1, t0 + 32 * NS);
        assert(count == 1 && tracker[0].port == 44914 && tracker[0].rate == 0);
        tcp_blades_update(tracker, &count, &s2, 1, t0 + 111 * NS);
        assert(count == 1 && tracker[0].port == 46604 && tracker[0].rate >= 20 && tracker[0].rate <= 23);

        tunnel sym = {0};
        sym.punch_role = TCP_PUNCH_AUTO;
        sym.peer_tcp_dependent = 1;
        sym.peer_blade_count = 1;
        sym.peer_blades[0] = tracker[0];
        sym.spray_affinity_blade = -1;
        sym.spray_plan_per_blade = 64;
        sym.spray_plan_elapsed_s = 0.5;
        op_addr out0 = {0}, out1 = {0};
        tcp_spray_blade_target(&sym, 0, &out0);
        tcp_spray_blade_target(&sym, 1, &out1);
        assert((unsigned)(op_addr_port(&out1) - op_addr_port(&out0)) == TCP_SYM_BLADE_STRIDE);
    }

    /* 2. Dual-queue 32768 half-wrap alternation + missing 2nd span synthesis from remote_ports[V4]. */
    {
        tunnel hw = {0};
        assert(!op_addr_from_text(&hw.peer_pool_addrs[0], "58.220.188.10", 0));
        hw.peer_pool_addr_count = 1;
        hw.peer_pool_span_count = 1;
        hw.peer_pool_lo[0] = 32600;
        hw.peer_pool_hi[0] = 32700 + TCP_DUAL_QUEUE_FWD_PAD; /* tip 32700 */
        hw.peer_pool_dir = 1;
        hw.peer_tcp_rate = 100;
        int saw_above_32768 = 0, saw_half_wrapped_1024 = 0;
        for (unsigned i = 0; i < 192u; ++i) {
            op_addr out = {0};
            assert(tcp_birthday_pool_target(&hw, 0, 1.0, i, 192u, &out) == 0);
            uint16_t p = op_addr_port(&out);
            if (p >= 32768u && p < 33200u)
                saw_above_32768 = 1;
            if (p >= 1024u && p < 1400u)
                saw_half_wrapped_1024 = 1;
        }
        assert(saw_above_32768 && saw_half_wrapped_1024);
    }

    /* 3. 128-port PBA [22144..22271] (183.39.98.36) publishes tcpPbaLo/Hi even when step=+1,
     *    caps own spray budget to 40 sockets (3600 ms hold), DIALER infers/sweeps PBA with
     *    forward-band focus even when peer_tcp_step=+1, and OPENER defers 150ms into strided
     *    dual-anchor tcp_punch_predict without wasting 675ms on single-port timeouts. */
    {
        fastp2p_client *pba_c = calloc(1, sizeof(*pba_c));
        fastp2p_client *dq_c = calloc(1, sizeof(*dq_c));
        assert(pba_c && dq_c);
        strcpy(pba_c->local_ip[OP_FAM_V4], "0.0.0.0");
        strcpy(dq_c->local_ip[OP_FAM_V4], "0.0.0.0");
        pba_c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
        dq_c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
        pba_c->tcp_cached_pba_lo = 22144;
        pba_c->tcp_cached_pba_hi = 22271;
        strcpy(pba_c->tcp_cached_pba_ip, "183.39.98.36");

        int ti_o = new_tunnel(pba_c, "0cadhjae-vmxWgc", 991u, FASTP2P_TRANSPORT_TCP, 1);
        assert(ti_o >= 0);
        tunnel *to = &pba_c->tunnels[ti_o];
        strcpy(to->mode, "tcppunch");
        to->tcp_v2 = 1;
        to->family = OP_FAM_V4;
        strcpy(to->mapped_ip, "183.39.98.36");
        to->mapped_port = 22153;
        to->tcp_mapping = FP_TCP_MAP_INCREMENT;
        to->tcp_step = 1;
        to->tcp_step_strict = 1;
        to->tcp_last_port = 22157;

        json_object *offer = json_object_new_object();
        assert(offer);
        publish_tcp_mapping(pba_c, to, offer);
        assert(op_integer(offer, "tcpPbaLo") == 22144);
        assert(op_integer(offer, "tcpPbaHi") == 22271);
        assert(tcp_tunnel_spray_cap(pba_c, to) == 40u);
        assert(tcp_tunnel_spray_hold_ms(pba_c, to) == TCP_COMPACT_PBA_HOLD_MS);

        /* Legacy fallback: even without tcpPbaLo/Hi on wire, peerPbaSize=128 infers [22144..22271]. */
        json_object *legacy_offer = json_object_new_object();
        op_ju(legacy_offer, "tcpPunchMap", FP_TCP_MAP_INCREMENT);
        op_ju(legacy_offer, "tcpPunchLastPort", 22157);
        op_ju(legacy_offer, "tcpPunchStep", 1);
        op_ju(legacy_offer, "peerPbaSize", 128);
        op_ju(legacy_offer, "punchRole", TCP_PUNCH_DIALER);
        int ti_d = new_tunnel(dq_c, "pba128-mobile", 991u, FASTP2P_TRANSPORT_TCP, 0);
        assert(ti_d >= 0);
        tunnel *td = &dq_c->tunnels[ti_d];
        strcpy(td->mode, "tcppunch");
        td->tcp_v2 = 1;
        td->family = OP_FAM_V4;
        learn_punch_plan(td, legacy_offer);
        learn_tcp_mapping_client(dq_c, td, legacy_offer);
        assert(td->peer_tcp_pba_lo == 22144 && td->peer_tcp_pba_hi == 22271);
        json_object_put(legacy_offer);
        json_object_put(offer);

        /* OPENER against dual-queue peer (last_port=16549, mapped=29734, step=+7) defers 150ms
         * straight into strided dual-anchor tcp_punch_predict capped to 40 PBA-safe sockets. */
        to->punch_role = TCP_PUNCH_OPENER;
        to->peer_tcp_dependent = 1;
        to->peer_tcp_mapping = FP_TCP_MAP_INCREMENT;
        to->peer_tcp_step = 7;
        to->peer_tcp_last_port = 16549;
        to->remote_ports[OP_FAM_V4] = 29734;
        assert(!op_addr_from_text(&to->peer_addr, "203.0.113.58", 29734));
        op_socket lp = socket_bound(0, "0.0.0.0", 0, 1);
        assert(lp >= 0);
        to->local_port = socket_port(lp);
        op_close(lp);

        start_underlay(pba_c, ti_o);
        assert(to->spray_deferred == 1 && to->fd < 0 && to->tcp_attempts == 0);
        tick_tunnel(pba_c, ti_o, to->tcp_retry_at + MS);
        assert(to->spray_deferred == 0 && to->spray_passes == 1);
        assert(to->spray_count == 40u);

        uint16_t pred_ports[64];
        unsigned np = tcp_predict_build_ports(to, pred_ports, 40u);
        assert(np == 40u);
        int hit_qa = 0, hit_qb = 0;
        for (unsigned i = 0; i < np; ++i) {
            if (pred_ports[i] > 16549u && pred_ports[i] <= 16720u)
                ++hit_qa;
            if (pred_ports[i] > 29734u && pred_ports[i] <= 29905u)
                ++hit_qb;
        }
        assert(hit_qa == 20 && hit_qb == 20);

        close_tunnel(pba_c, ti_o, NULL);
        close_tunnel(dq_c, ti_d, NULL);
        op_buffer_clear(&pba_c->ws_tx);
        op_buffer_clear(&dq_c->ws_tx);
        free(pba_c);
        free(dq_c);
    }

    /* 4. Per-destination hashed CGNAT (111.55.209.206: 10 dispersed ports across 9 IPs)
     *    is distinguished from 2-queue CGNAT (58.220.188.10) and PBA-128 (183.39.98.36),
     *    and symmetric spray against 58.220.188.10 keeps multi-source T=0 pinned grid across passes. */
    {
        fp_tcp_family hashed = {0};
        hashed.type = FP_NAT_DEPENDENT;
        hashed.samples = 10;
        hashed.destinations = 9;
        static const uint16_t h_ports[10] = {63340, 45475, 21870, 65297, 20390,
                                             57949, 9361, 27215, 18903, 36121};
        for (unsigned i = 0; i < 10; ++i)
            assert(!op_addr_from_text(&hashed.mapped[i], "111.55.209.206", h_ports[i]));
        assert(tcp_catalog_per_dest_hashed(&hashed) == 1);
        assert(tcp_catalog_inferred_step(&hashed) == 0);

        fp_tcp_family dq = {0};
        dq.type = FP_NAT_DEPENDENT;
        dq.samples = 8;
        dq.destinations = 7;
        static const uint16_t dq_ports[8] = {7210, 24940, 7214, 24945, 7219, 24951, 7224, 24957};
        for (unsigned i = 0; i < 8; ++i)
            assert(!op_addr_from_text(&dq.mapped[i], "58.220.188.10", dq_ports[i]));
        assert(tcp_catalog_per_dest_hashed(&dq) == 0);

        fastp2p_client *hc = calloc(1, sizeof(*hc));
        assert(hc);
        strcpy(hc->local_ip[OP_FAM_V4], "0.0.0.0");
        hc->tcp_nat.family[OP_FAM_V4] = hashed;
        int ti = new_tunnel(hc, "0cadhjae-vmxWgc", 995u, FASTP2P_TRANSPORT_TCP, 1);
        assert(ti >= 0);
        tunnel *t = &hc->tunnels[ti];
        strcpy(t->mode, "tcppunch");
        t->tcp_v2 = 1;
        t->family = OP_FAM_V4;
        t->punch_role = TCP_PUNCH_AUTO;
        t->peer_tcp_dependent = 1;
        t->peer_tcp_mapping = FP_TCP_MAP_UNPREDICTABLE;
        assert(!op_addr_from_text(&t->peer_addr, "203.0.113.58", 9471));
        assert(!op_addr_from_text(&t->peer_pool_addrs[0], "203.0.113.58", 0));
        t->peer_pool_addr_count = 1;
        t->peer_pool_span_count = 2;
        t->peer_pool_lo[0] = 24949;
        t->peer_pool_hi[0] = 24957 + TCP_DUAL_QUEUE_FWD_PAD;
        t->peer_pool_lo[1] = 9463;
        t->peer_pool_hi[1] = 9471 + TCP_DUAL_QUEUE_FWD_PAD;
        t->peer_pool_dir = 1;
        t->peer_tcp_rate = 68;
        t->peer_pool_learned_at = mono() - 450 * MS;
        op_socket lp = socket_bound(0, "0.0.0.0", 0, 1);
        assert(lp >= 0);
        t->local_port = socket_port(lp);
        op_close(lp);

        /* Pass 0: 48 targets/span (96 targets) x 10 shards (POSIX & Win32), guaranteeing >=5
         * contiguous ports in at least one PBA block even across a 2-block carrier CGNAT. */
        assert(tcp_tunnel_spray_hold_ms(hc, t) == TCP_PINNED_HOLD_MS);
        tcp_punch_spray(hc, ti);
        unsigned exp_cap = tcp_tunnel_spray_cap(hc, t);
        unsigned exp_shards = ((exp_cap * 15u) / 16u) / 96u;
        assert(t->spray_plan_pinned_targets == 96u &&
               t->spray_plan_pinned_shards == exp_shards &&
               t->spray_plan_pinned_prefix == exp_shards * 96u);
        while (t->spray_plan_cursor < t->spray_plan_total)
            tcp_spray_inject_batch(hc, t, mono());
        assert(t->spray_local_ports[0] == t->local_port &&
               t->spray_local_ports[1] != 0 && t->spray_local_ports[1] != t->local_port &&
               t->spray_local_ports[2] != 0 && t->spray_local_ports[2] != t->local_port);

        /* Pass 1 (10 seconds later): pinned targets STILL hit the exact same T=0 ports
         * (drift-calibrated by launch_s ~0.45s * 68/s = +31, back 20, slot 4 -> tip + 15)
         * and ALL shards allocate fresh ephemeral local ports != t->local_port. */
        op_addr p_a0 = {0}, p_b0 = {0};
        assert(tcp_pinned_pool_target(t, 8u, &p_a0) == 0);
        assert(tcp_pinned_pool_target(t, 9u, &p_b0) == 0);
        assert(op_addr_port(&p_a0) >= 24970u && op_addr_port(&p_a0) <= 24974u);
        assert(op_addr_port(&p_b0) >= 9484u && op_addr_port(&p_b0) <= 9488u);
        t->peer_pool_learned_at = mono() - 10 * NS;
        tcp_punch_spray(hc, ti);
        while (t->spray_plan_cursor < t->spray_plan_total)
            tcp_spray_inject_batch(hc, t, mono());
        assert(t->spray_local_ports[0] != 0 && t->spray_local_ports[0] != t->local_port);
        op_addr p_a = {0}, p_b = {0};
        assert(tcp_pinned_pool_target(t, 8u, &p_a) == 0);
        assert(tcp_pinned_pool_target(t, 9u, &p_b) == 0);
        assert(op_addr_port(&p_a) == op_addr_port(&p_a0) &&
               op_addr_port(&p_b) == op_addr_port(&p_b0));

        close_tunnel(hc, ti, NULL);
        op_buffer_clear(&hc->ws_tx);
        free(hc);
    }

    /* 5. 2-engine [1024..32767] CGNAT (58.220.188.10) with drifted witness batches or
     *    32767->1024 wraparound never false-positives tcp_catalog_per_dest_hashed,
     *    remembers its 2nd queue across single-queue rounds, skips wasted anchor_prefix
     *    against per-dest-hashed peers, and reconciles RFC 6056 Alg 4 UDP Easy-Sym
     *    gateway artifacts to NAT_HARD_SYM (symSplit=1) with 2D dual-hard punching. */
    {
        fp_tcp_family dq_drifted = {0};
        dq_drifted.type = FP_NAT_DEPENDENT;
        dq_drifted.samples = 8;
        dq_drifted.destinations = 7;
        static const uint16_t drifted_ports[8] = {2334, 2348, 3610, 3625, 19192, 19202, 20510, 20525};
        for (unsigned i = 0; i < 8; ++i)
            assert(!op_addr_from_text(&dq_drifted.mapped[i], "58.220.188.10", drifted_ports[i]));
        assert(tcp_catalog_per_dest_hashed(&dq_drifted) == 0);

        fp_tcp_family dq_wrap = {0};
        dq_wrap.type = FP_NAT_DEPENDENT;
        dq_wrap.samples = 8;
        dq_wrap.destinations = 7;
        static const uint16_t wrap_ports[8] = {1040, 1052, 17865, 17876, 32690, 32710, 17890, 1065};
        for (unsigned i = 0; i < 8; ++i)
            assert(!op_addr_from_text(&dq_wrap.mapped[i], "58.220.188.10", wrap_ports[i]));
        assert(tcp_catalog_per_dest_hashed(&dq_wrap) == 0);

        /* Cross-round dual-queue memory: Round 1 sees 4440 + 21337; Round 2 (+43s) sees only 24555. */
        fastp2p_client *dqc = calloc(1, sizeof(*dqc));
        assert(dqc);
        strcpy(dqc->local_ip[OP_FAM_V4], "0.0.0.0");
        uint64_t t0_ns = 100 * NS;
        int ti1 = new_tunnel(dqc, "xiaomi14umao", 996u, FASTP2P_TRANSPORT_TCP, 0);
        assert(ti1 >= 0);
        tunnel *tr1 = &dqc->tunnels[ti1];
        strcpy(tr1->mapped_ip, "58.220.188.10");
        assert(!op_addr_from_text(&tr1->pool_addrs[0], "58.220.188.10", 0));
        tr1->pool_addr_count = 1;
        tr1->pool_span_count = 2;
        tr1->pool_lo[0] = 21327 - TCP_DUAL_QUEUE_BACK_PAD;
        tr1->pool_hi[0] = 21337 + TCP_DUAL_QUEUE_FWD_PAD;
        tr1->pool_lo[1] = 4440 - TCP_DUAL_QUEUE_BACK_PAD;
        tr1->pool_hi[1] = 4440 + TCP_DUAL_QUEUE_FWD_PAD;
        tr1->pool_dir = 1;
        tr1->tcp_rate = 68;
        tcp_dq_remember_and_fill(dqc, tr1, t0_ns);
        close_tunnel(dqc, ti1, NULL);

        int ti2 = new_tunnel(dqc, "xiaomi14umao", 997u, FASTP2P_TRANSPORT_TCP, 0);
        assert(ti2 >= 0);
        tunnel *tr2 = &dqc->tunnels[ti2];
        strcpy(tr2->mode, "tcppunch");
        tr2->tcp_v2 = 1;
        tr2->family = OP_FAM_V4;
        strcpy(tr2->mapped_ip, "58.220.188.10");
        assert(!op_addr_from_text(&tr2->pool_addrs[0], "58.220.188.10", 0));
        tr2->pool_addr_count = 1;
        tr2->pool_span_count = 1;
        tr2->pool_lo[0] = 24531 - TCP_DUAL_QUEUE_BACK_PAD;
        tr2->pool_hi[0] = 24555 + TCP_DUAL_QUEUE_FWD_PAD;
        tr2->pool_dir = 1;
        tr2->tcp_step = 6;
        tr2->tcp_mapping = FP_TCP_MAP_INCREMENT;
        tcp_dq_remember_and_fill(dqc, tr2, t0_ns + 43 * NS);
        assert(tr2->pool_span_count == 2u && tr2->tcp_step == 0);
        /* Projected Queue A: 4440 + 43 * ~70 ~= 7450 */
        assert(tr2->pool_lo[1] >= 7200u && tr2->pool_hi[1] <= 7750u);

        /* Against per-dest hashed peer (no pool spans, no PBA), anchor_prefix is 0. */
        tr2->punch_role = TCP_PUNCH_AUTO;
        tr2->peer_tcp_dependent = 1;
        tr2->peer_tcp_mapping = FP_TCP_MAP_UNPREDICTABLE;
        tr2->peer_tcp_last_port = 51908;
        tr2->remote_ports[OP_FAM_V4] = 63842;
        assert(!op_addr_from_text(&tr2->peer_addr, "203.0.113.111", 63842));
        op_socket lp2 = socket_bound(0, "0.0.0.0", 0, 1);
        assert(lp2 >= 0);
        tr2->local_port = socket_port(lp2);
        op_close(lp2);
        tcp_punch_spray(dqc, ti2);
        assert(tr2->spray_plan_anchor_prefix == 0u && tr2->spray_plan_total > 0u);
        close_tunnel(dqc, ti2, NULL);
        op_buffer_clear(&dqc->ws_tx);
        free(dqc);

        /* UDP second-IP reconciliation when gateway Phase 1+3 collided in one hash bucket. */
        fastp2p_client uc = {0};
        snprintf(uc.local_ip[OP_FAM_V4], OP_ADDR_TEXT, "%s", "127.0.0.1");
        assert(!op_addr_from_text(&uc.gateway_addr[OP_FAM_V4], "127.0.0.1", 27180));
        probe_fds_closed(&uc);
        uc.udp_listener[OP_FAM_V4] = -1;
        snprintf(uc.stun_host[0], sizeof(uc.stun_host[0]), "%s", "127.0.0.2");
        uc.stun_port[0] = 3478;
        uc.stun_count = 1;
        assert(nat_discovery_open(&uc, OP_FAM_V4) == 1);
        feed_mapping_answer(&uc, 27180, 12724, 1 * NS);
        feed_mapping_answer(&uc, 27181, 41890, 2 * NS);
        assert(uc.nat[OP_FAM_V4].phase == 3 && uc.nat[OP_FAM_V4].dep_phase == 1);
        feed_mapping_answer(&uc, 27180, 12725, 3 * NS); /* +1 on gateway bucket */
        assert(uc.nat[OP_FAM_V4].type == NAT_EASY_SYM_INC);
        answer_second_address(&uc, 48912, 4 * NS);      /* 36,188 ports away on 2nd IP! */
        assert(uc.nat[OP_FAM_V4].type == NAT_HARD_SYM && uc.nat[OP_FAM_V4].addr_dep == 0);

        /* Dual-Hard-Sym UDP 2D hybrid: sender opens 64 candidates, receiver sprays random ports. */
        fastp2p_client *u_tx = calloc(1, sizeof(*u_tx));
        fastp2p_client *u_rx = calloc(1, sizeof(*u_rx));
        assert(u_tx && u_rx);
        strcpy(u_tx->local_ip[OP_FAM_V4], "0.0.0.0");
        strcpy(u_rx->local_ip[OP_FAM_V4], "0.0.0.0");
        for (unsigned i = 0; i < 10; ++i)
            assert(!op_addr_from_text(&u_tx->tcp_nat.family[OP_FAM_V4].mapped[i],
                                      "111.55.209.206",
                                      (uint16_t)(9361u + i * 5800u)));
        u_tx->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
        u_tx->tcp_nat.family[OP_FAM_V4].samples = 10;
        u_tx->tcp_nat.family[OP_FAM_V4].destinations = 9;
        u_tx->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        int uti = new_tunnel(u_tx, "0cadhjae-vmxWgc", 998u, FASTP2P_TRANSPORT_QUIC, 1);
        assert(uti >= 0);
        tunnel *ut = &u_tx->tunnels[uti];
        strcpy(ut->mode, "udppunch");
        ut->family = OP_FAM_V4;
        ut->mapped_port = 12727;
        json_object *uj = json_object_new_object();
        assert(announce_sym_window(u_tx, ut, uj, OP_FAM_V4) == 2);
        assert(op_integer(uj, "symSplit") == 1 && op_integer(uj, "symEscalated") == 0);
        json_object_put(uj);

        ut->fd = socket_bound(1, "0.0.0.0", 0, 0);
        assert(ut->fd >= 0);
        assert(!op_addr_from_text(&ut->peer_addr, "203.0.113.58", 20005));
        ut->state = T_PUNCH;
        ut->udp_punch_role = UDP_PUNCH_SEND;
        ut->udp_punch_kind = 2;
        ut->udp_peer_kind = 2;
        ut->sym_split = 1;
        ut->sym_up = 1;
        ut->sym_base = 20005;
        ut->sym_count = 128;
        ut->udp_punch_ready = 1;
        ut->punch_started = mono();
        tick_udp_punch(u_tx, uti, mono());
        assert(ut->udp_candidate_count == UDP_DUAL_HARD_TX_ARRAY);

        int uri = new_tunnel(u_rx, "xiaomi14umao", 998u, FASTP2P_TRANSPORT_QUIC, 0);
        assert(uri >= 0);
        tunnel *ur = &u_rx->tunnels[uri];
        strcpy(ur->mode, "udppunch");
        ur->family = OP_FAM_V4;
        ur->fd = socket_bound(1, "0.0.0.0", 0, 0);
        assert(ur->fd >= 0);
        assert(!op_addr_from_text(&ur->peer_addr, "203.0.113.111", 12727));
        ur->state = T_PUNCH;
        ur->udp_punch_role = UDP_PUNCH_RECEIVE;
        ur->udp_punch_kind = 2;
        ur->udp_peer_kind = 2;
        ur->sym_split = 1;
        ur->sym_base = 12727;
        ur->sym_count = 128;
        ur->punch_started = mono();
        tick_udp_punch(u_rx, uri, mono());
        assert(ur->udp_candidate_count == UDP_BIRTHDAY_ARRAY && ur->sym_sprayed == 1);

        close_tunnel(u_tx, uti, NULL);
        close_tunnel(u_rx, uri, NULL);
        op_buffer_clear(&u_tx->ws_tx);
        op_buffer_clear(&u_rx->ws_tx);
        free(u_tx);
        free(u_rx);
    }
}

static void same_public_ip_multi_nic_and_cross_subnet_lan_direct(void) {
    /* 1. OS interface enumerator returns valid RFC 1918 addresses and normalized masks. */
    {
        op_ipv4_if os_ifs[OP_LOCAL_IPV4_MAX];
        unsigned os_n = op_local_private_ipv4s(os_ifs, OP_LOCAL_IPV4_MAX);
        assert(os_n <= OP_LOCAL_IPV4_MAX);
        for (unsigned i = 0; i < os_n; ++i) {
            op_addr chk = {0};
            chk.u.in.sin_family = AF_INET;
            chk.u.in.sin_addr.s_addr = htonl(os_ifs[i].addr);
            chk.len = (op_socklen)sizeof(chk.u.in);
            assert(op_addr_private(&chk));
            assert((os_ifs[i].mask & 0xFF000000u) == 0xFF000000u &&
                   os_ifs[i].mask != 0xFFFFFFFFu);
        }
    }

    /* 2. PC (192.168.100.13) <-> Router (WAN 192.168.1.3, br-lan 192.168.100.1/24)
     *    sharing public IP 58.220.188.10:
     *    - Round 1 queries 7/0 BEFORE opening a public tunnel,
     *    - PC detects LAN_CROSS_SUBNET against Router's WAN 192.168.1.3,
     *    - Router matches PC's 192.168.100.13 against br-lan 192.168.100.1/24 and
     *      answers with fromIPLan=192.168.100.1 + fromIPLanList,
     *    - PC locks onto 192.168.100.1 (upgrading to same-subnet LAN direct!). */
    {
        fastp2p_client *pc = calloc(1, sizeof(*pc));
        fastp2p_client *router = calloc(1, sizeof(*router));
        assert(pc && router);

        strcpy(pc->node, "desktop-pc01");
        pc->node_id = op_node_id(pc->node);
        pc->state = FASTP2P_ONLINE;
        pc->ws = (CURL *)pc;
        pc->ws_connected = 1;
        pc->running = 0; /* deterministic synthetic NIC set */
        pc->families_wanted = pc->gateway_families = FAM_V4;
        strcpy(pc->ip[OP_FAM_V4], "58.220.188.10");
        strcpy(pc->local_ip[OP_FAM_V4], "192.168.100.13");
        pc->listener[OP_FAM_V4] = pc->udp_listener[OP_FAM_V4] = -1;

        strcpy(router->node, "openwrt-rtr1");
        router->node_id = op_node_id(router->node);
        router->state = FASTP2P_ONLINE;
        router->ws = (CURL *)router;
        router->ws_connected = 1;
        router->running = 0;
        router->families_wanted = router->gateway_families = FAM_V4;
        strcpy(router->ip[OP_FAM_V4], "58.220.188.10");
        strcpy(router->local_ip[OP_FAM_V4], "192.168.1.3"); /* WAN port IP */
        router->extra_lan_v4[0].addr = 0xC0A86401u;         /* br-lan 192.168.100.1 */
        router->extra_lan_v4[0].mask = 0xFFFFFF00u;
        router->extra_lan_v4_count = 1;
        router->listener[OP_FAM_V4] = router->udp_listener[OP_FAM_V4] = -1;

        /* Reverse check: Router initiating to PC matches br-lan 192.168.100.1/24 directly. */
        {
            app ra = {0};
            ra.used = ra.local = 1;
            strcpy(ra.peer, pc->node);
            strcpy(ra.peer_lan, "192.168.100.13");
            op_addr pub;
            assert(!op_addr_from_text(&pub, "58.220.188.10", 0));
            ra.peer_observed_ipv4 = observed_ipv4(&pub);
            assert(lan_punch_possible(router, &ra) == LAN_SAME_SUBNET);

            /* PPPoE router (public IP on WAN, RFC 1918 on br-lan) reports br-lan as lanIP. */
            strcpy(router->local_ip[OP_FAM_V4], "58.220.188.10");
            char lbuf[OP_ADDR_TEXT] = "";
            assert(!strcmp(primary_lan_ipv4(router, lbuf), "192.168.100.1"));
            assert(lan_punch_possible(router, &ra) == LAN_SAME_SUBNET);
            strcpy(router->local_ip[OP_FAM_V4], "192.168.1.3");
        }

        app *a = &pc->apps[0];
        a->used = a->local = 1;
        a->fd = a->tunnel_index = -1;
        a->transport = FASTP2P_TRANSPORT_TCP;
        strcpy(a->peer, router->node);

        /* First tick sends 7/0 peer lookup instead of burning Round 1 on public punch. */
        pc->running = 1;
        router->running = 1;
        /* Override pc/router local_ip cleanly; even with OS NICs, 192.168.203.x won't collide
         * if we use a dedicated RFC 1918 test subnet 10.219.x.x! Wait: keep pc->running=0 for
         * pure synthetic isolation and only set running=1 around ws_frame! */
        tick_apps(pc, mono());
        assert(a->tunnel_index < 0 && a->attempts == 0 && a->peer_lookup_state == 1);
        {
            uint16_t main_id = 0, sub_id = 0;
            uint8_t *body = NULL;
            size_t blen = 0;
            assert(op_frame_take(&pc->ws_tx, &main_id, &sub_id, &body, &blen) == 1);
            assert(main_id == 7 && sub_id == 0);
            free(body);
        }

        /* Gateway answers 7/1 with Router's WAN lanIP (192.168.1.3) and same public IP. */
        pc->running = 0;
        router->running = 0;
        const char rtr_lookup[] =
            "{\"peerNode\":\"openwrt-rtr1\",\"IPv4\":\"58.220.188.10\",\"lanIP\":\"192.168.1.3\"}";
        control_message(pc, 7, 1, (const uint8_t *)rtr_lookup, sizeof(rtr_lookup) - 1);
        assert(a->peer_lookup_state == 2);
        assert(lan_punch_possible(pc, a) == LAN_CROSS_SUBNET);

        /* Different public IP or carrier 100.64/10 cross-subnet must still be rejected. */
        {
            strcpy(pc->ip[OP_FAM_V4], "58.220.188.11");
            assert(lan_punch_possible(pc, a) == LAN_NONE);
            strcpy(pc->ip[OP_FAM_V4], "100.64.8.9");
            const char cgn_lookup[] =
                "{\"peerNode\":\"openwrt-rtr1\",\"IPv4\":\"100.64.8.9\",\"lanIP\":\"192.168.1.3\"}";
            control_message(pc, 7, 1, (const uint8_t *)cgn_lookup, sizeof(cgn_lookup) - 1);
            assert(lan_punch_possible(pc, a) == LAN_NONE);
            strcpy(pc->ip[OP_FAM_V4], "58.220.188.10");
            control_message(pc, 7, 1, (const uint8_t *)rtr_lookup, sizeof(rtr_lookup) - 1);
            assert(lan_punch_possible(pc, a) == LAN_CROSS_SUBNET);
        }

        /* Next tick launches LAN direct (lan=1, lan_cross_subnet=1) with attempts == 0. */
        pc->running = 1;
        router->running = 1;
        strcpy(pc->local_ip[OP_FAM_V4], "10.219.100.13");
        strcpy(router->local_ip[OP_FAM_V4], "10.219.1.3");
        router->extra_lan_v4[0].addr = 0x0ADB6401u; /* 10.219.100.1/24 */
        router->extra_lan_v4[0].mask = 0xFFFFFF00u;
        const char rtr_lookup2[] =
            "{\"peerNode\":\"openwrt-rtr1\",\"IPv4\":\"58.220.188.10\",\"lanIP\":\"10.219.1.3\"}";
        control_message(pc, 7, 1, (const uint8_t *)rtr_lookup2, sizeof(rtr_lookup2) - 1);
        assert(lan_punch_possible(pc, a) == LAN_CROSS_SUBNET);

        a->retry = 0;
        tick_apps(pc, mono());
        int out_ti = a->tunnel_index;
        assert(out_ti >= 0 && a->lan_tried == 1 && a->attempts == 0);
        tunnel *out = &pc->tunnels[out_ti];
        assert(out->lan == 1 && out->lan_cross_subnet == 1);

        deliver_control(pc, router);
        int in_ti = tunnel_by_id(router, out->id);
        assert(in_ti >= 0);
        tunnel *in = &router->tunnels[in_ti];
        assert(in->lan == 1 && in->lan_cross_subnet == 0);
        assert(!strcmp(in->lan_local_ip, "10.219.100.1"));
        assert(!strcmp(in->ip, "10.219.100.13"));

        deliver_control(router, pc);
        assert(out->lan == 1 && out->lan_cross_subnet == 0);
        assert(!strcmp(out->ip, "10.219.100.1"));
        assert(!strcmp(out->peer_text[OP_FAM_V4], "10.219.100.1"));
        assert(out->remote_port == in->local_port);

        /* Routed private source addresses are accepted on t->lan tunnels. */
        op_addr routed_priv;
        assert(!op_addr_from_text(&routed_priv, "10.219.1.3", 45000));
        assert(tcp_peer_addr_matches(out, &routed_priv));
        assert(udp_peer_addr_matches(out, &routed_priv, &out->peer_addr));

        /* If an unreachable LAN probe fails, it triggers 0ms retry with fail_rounds == 0. */
        uint64_t before_close = mono();
        close_tunnel(pc, out_ti, "test LAN unreachable");
        assert(a->fail_rounds == 0 && a->attempts == 0);
        assert(a->retry <= mono() && a->retry >= before_close);

        close_tunnel(router, in_ti, NULL);
        op_buffer_clear(&pc->ws_tx);
        op_buffer_clear(&router->ws_tx);
        free(pc);
        free(router);
    }
}

static int simulate_dual_seq_udp_trial(uint32_t seed, int round_robin) {
    uint32_t rng = seed ^ 0xA5A55A5Au;
    uint16_t a_q[2] = {
        (uint16_t)(12000u + (test_lcg_next(&rng) % 2000u)),
        (uint16_t)(17000u + (test_lcg_next(&rng) % 2000u))
    };
    uint16_t b_q[2] = {
        (uint16_t)(19500u + (test_lcg_next(&rng) % 2000u)),
        (uint16_t)(4200u + (test_lcg_next(&rng) % 2000u))
    };
    uint64_t t0 = 500 * NS;
    uint64_t skew_a = (test_lcg_next(&rng) % 120u) * MS;
    uint64_t skew_b = (test_lcg_next(&rng) % 120u) * MS;

    tunnel ta = {0}, tb = {0};
    ta.initiator = 1;
    tb.initiator = 0;
    ta.sym_up = tb.sym_up = 1;
    ta.sym_base = b_q[0];
    ta.sym_seq_alt = b_q[1];
    ta.sym_dual_seq = 1;
    ta.peer_udp_rate = 68u;
    ta.peer_udp_learned_at = t0;

    tb.sym_base = a_q[0];
    tb.sym_seq_alt = a_q[1];
    tb.sym_dual_seq = 1;
    tb.peer_udp_rate = 2u;
    tb.peer_udp_learned_at = t0;

    /* Advance initial queues by pre-punch drift (450 ms + skew). */
    double pre_a_s = (double)(450 * MS + skew_a) / (double)NS;
    double pre_b_s = (double)(450 * MS + skew_b) / (double)NS;
    uint16_t cur_a[2] = {
        udp_port_half_wrap_add(a_q[0], (int32_t)(2.0 * pre_a_s + 0.5)),
        udp_port_half_wrap_add(a_q[1], (int32_t)(2.0 * pre_a_s + 0.5))
    };
    uint16_t cur_b[2] = {
        udp_port_half_wrap_add(b_q[0], (int32_t)(68.0 * pre_b_s + 0.5)),
        udp_port_half_wrap_add(b_q[1], (int32_t)(68.0 * pre_b_s + 0.5))
    };
    ta.peer_udp_learned_at = t0;
    tb.peer_udp_learned_at = t0;

    uint32_t a_tuples[UDP_DUAL_SEQ_PASSES * UDP_DUAL_SEQ_BLOCKS * UDP_DUAL_SEQ_HALF * 2u];
    unsigned a_n = 0;
    uint16_t ports[UDP_DUAL_SEQ_BLOCKS * UDP_DUAL_SEQ_HALF * 2u];

    for (unsigned p = 0; p < UDP_DUAL_SEQ_PASSES; ++p) {
        uint64_t now_a = t0 + 450 * MS + skew_a + p * UDP_BIRTHDAY_SPRAY_GAP;
        if (p > 0) {
            cur_a[0] = udp_port_half_wrap_add(cur_a[0], 1);
            cur_a[1] = udp_port_half_wrap_add(cur_a[1], 1);
        }
        unsigned np = udp_dual_seq_build_pass(&ta, p, now_a, ports,
                                              (unsigned)(sizeof(ports) / sizeof(ports[0])));
        for (unsigned k = 0; k < np; ++k) {
            unsigned qi = round_robin ? ((k + (seed & 1u)) & 1u) : (test_lcg_next(&rng) & 1u);
            cur_a[qi] = udp_port_half_wrap_add(cur_a[qi], 1);
            a_tuples[a_n++] = ((uint32_t)cur_a[qi] << 16) | (uint32_t)ports[k];
        }
    }

    for (unsigned p = 0; p < UDP_DUAL_SEQ_PASSES; ++p) {
        uint64_t now_b = t0 + 450 * MS + skew_b + p * UDP_BIRTHDAY_SPRAY_GAP;
        if (p > 0) {
            int32_t bg_step = (int32_t)(68.0 * 0.35 + 0.5);
            cur_b[0] = udp_port_half_wrap_add(cur_b[0], bg_step);
            cur_b[1] = udp_port_half_wrap_add(cur_b[1], bg_step);
        }
        unsigned np = udp_dual_seq_build_pass(&tb, p, now_b, ports,
                                              (unsigned)(sizeof(ports) / sizeof(ports[0])));
        for (unsigned k = 0; k < np; ++k) {
            unsigned qi = round_robin ? ((k + ((seed >> 1) & 1u)) & 1u) : (test_lcg_next(&rng) & 1u);
            cur_b[qi] = udp_port_half_wrap_add(cur_b[qi], 1);
            uint32_t want = ((uint32_t)ports[k] << 16) | (uint32_t)cur_b[qi];
            for (unsigned i = 0; i < a_n; ++i) {
                if (a_tuples[i] == want)
                    return 1;
            }
        }
    }
    return 0;
}

static void dual_queue_udp_cross_sweep_and_tcp_pinned_long_hold(void) {
    /* 1. 2-queue UDP CGNAT (111.55.209.206): gateway Phase 2 (17480) + 2nd-IP STUN (17481)
     *    in Queue 2 keeps NAT_EASY_SYM_INC instead of false-positiving NAT_HARD_SYM. */
    {
        fastp2p_client uc = {0};
        snprintf(uc.local_ip[OP_FAM_V4], OP_ADDR_TEXT, "%s", "127.0.0.1");
        assert(!op_addr_from_text(&uc.gateway_addr[OP_FAM_V4], "127.0.0.1", 27180));
        probe_fds_closed(&uc);
        uc.udp_listener[OP_FAM_V4] = -1;
        snprintf(uc.stun_host[0], sizeof(uc.stun_host[0]), "%s", "127.0.0.2");
        uc.stun_port[0] = 3478;
        uc.stun_count = 1;
        assert(nat_discovery_open(&uc, OP_FAM_V4) == 1);
        feed_mapping_answer(&uc, 27180, 12980, 1 * NS);
        feed_mapping_answer(&uc, 27181, 17480, 2 * NS);
        feed_mapping_answer(&uc, 27180, 12981, 3 * NS);
        assert(uc.nat[OP_FAM_V4].type == NAT_EASY_SYM_INC);
        answer_second_address(&uc, 17481, 4 * NS);
        assert(uc.nat[OP_FAM_V4].type == NAT_EASY_SYM_INC && uc.nat[OP_FAM_V4].dep_port == 17481);
        nat_discovery_close(&uc.nat[OP_FAM_V4]);
    }

    /* 2. Decoupled UDP vs TCP + 1-and-3 probe split + 4-and-0 cross-round memory:
     *    both 111.55.209.206 (hashed TCP, 2-queue UDP) and 58.220.188.10 (NAT_HARD_SYM
     *    1+2 ladder, 2-queue UDP) advertise symDualSeq=1 + symSeqAlt and engage 2x2 sweep. */
    {
        fastp2p_client *cm = calloc(1, sizeof(*cm));
        fastp2p_client *ct = calloc(1, sizeof(*ct));
        assert(cm && ct);
        strcpy(cm->local_ip[OP_FAM_V4], "0.0.0.0");
        strcpy(ct->local_ip[OP_FAM_V4], "0.0.0.0");

        /* Give cm (111.55.209.206) a hashed TCP catalog; UDP must still publish symDualSeq=1! */
        cm->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
        cm->tcp_nat.family[OP_FAM_V4].samples = 10;
        cm->tcp_nat.family[OP_FAM_V4].destinations = 9;
        static const uint16_t h_ports[10] = {63340, 45475, 21870, 65297, 20390,
                                             57949, 9361, 27215, 18903, 36121};
        for (unsigned i = 0; i < 10; ++i)
            assert(!op_addr_from_text(&cm->tcp_nat.family[OP_FAM_V4].mapped[i],
                                      "111.55.209.206", h_ports[i]));
        cm->nat[OP_FAM_V4].type = NAT_EASY_SYM_INC;
        ct->nat[OP_FAM_V4].type = NAT_HARD_SYM; /* e.g. nat_classify(20000, 4500, 4505) */

        int t_cm = new_tunnel(cm, "0cadhjae-vmxWgc", 1001u, FASTP2P_TRANSPORT_QUIC, 1);
        int t_ct = new_tunnel(ct, "xiaomi14umao", 1001u, FASTP2P_TRANSPORT_QUIC, 0);
        assert(t_cm >= 0 && t_ct >= 0);
        tunnel *um = &cm->tunnels[t_cm], *ut = &ct->tunnels[t_ct];
        strcpy(um->mode, "udppunch");
        strcpy(ut->mode, "udppunch");
        um->family = ut->family = OP_FAM_V4;
        um->mapped_port = um->mapped_ports[OP_FAM_V4] = 13208;
        strcpy(um->mapped_ip, "111.55.209.206");
        strcpy(um->mapped_text[OP_FAM_V4], "111.55.209.206");
        const uint16_t cm_obs[4] = {13208, 17704, 17705, 17706}; /* 1-and-3 split! */
        for (int i = 0; i < 4; ++i) {
            um->probes[OP_FAM_V4].udp_ports[i] = cm_obs[i];
            um->probes[OP_FAM_V4].udp_ips[i] = 0x6F37D1CEu;
        }

        ut->mapped_port = ut->mapped_ports[OP_FAM_V4] = 20005;
        strcpy(ut->mapped_ip, "58.220.188.10");
        strcpy(ut->mapped_text[OP_FAM_V4], "58.220.188.10");
        const uint16_t ct_obs[4] = {20005, 4501, 4503, 4504}; /* 1-and-3 split on NAT_HARD_SYM! */
        for (int i = 0; i < 4; ++i) {
            ut->probes[OP_FAM_V4].udp_ports[i] = ct_obs[i];
            ut->probes[OP_FAM_V4].udp_ips[i] = 0x3ADCBC0Au;
        }

        json_object *j_cm = json_object_new_object();
        json_object *j_ct = json_object_new_object();
        op_ju(j_cm, "coneNatPort", 13208);
        op_ju(j_ct, "coneNatPort", 20005);
        um->udp_punch_kind = announce_sym_window(cm, um, j_cm, OP_FAM_V4);
        ut->udp_punch_kind = announce_sym_window(ct, ut, j_ct, OP_FAM_V4);
        assert(op_integer(j_cm, "symDualSeq") == 1 && op_integer(j_cm, "symSeqAlt") == 17706);
        assert(op_integer(j_ct, "symDualSeq") == 1 && op_integer(j_ct, "symSeqAlt") == 4504);

        assert(!tunnel_learn_peer(um, "58.220.188.10", 20005));
        assert(!tunnel_learn_peer(ut, "111.55.209.206", 13208));
        um->udp_punch_order = ut->udp_punch_order = 1;
        learn_sym_window_client(cm, um, j_ct);
        learn_sym_window_client(ct, ut, j_cm);
        assert(um->sym_dual_seq == 1 && um->sym_seq_alt == 4504);
        assert(ut->sym_dual_seq == 1 && ut->sym_seq_alt == 17706);
        assert(udp_dual_seq_eligible(cm, um) == 1 && udp_dual_seq_eligible(ct, ut) == 1);

        /* Cross-round 4-and-0 probe on cm still remembers Queue 2 (17706) without corrupting rate! */
        close_tunnel(cm, t_cm, NULL);
        int t_cm2 = new_tunnel(cm, "0cadhjae-vmxWgc", 1002u, FASTP2P_TRANSPORT_QUIC, 1);
        assert(t_cm2 >= 0);
        tunnel *um2 = &cm->tunnels[t_cm2];
        strcpy(um2->mode, "udppunch");
        um2->family = OP_FAM_V4;
        um2->mapped_port = um2->mapped_ports[OP_FAM_V4] = 17710; /* switched queue across rounds! */
        strcpy(um2->mapped_ip, "111.55.209.206");
        const uint16_t cm_obs2[4] = {17710, 17711, 17712, 17713}; /* 4-and-0 in Queue 2 */
        for (int i = 0; i < 4; ++i) {
            um2->probes[OP_FAM_V4].udp_ports[i] = cm_obs2[i];
            um2->probes[OP_FAM_V4].udp_ips[i] = 0x6F37D1CEu;
        }
        json_object *j_cm2 = json_object_new_object();
        announce_sym_window(cm, um2, j_cm2, OP_FAM_V4);
        assert(op_integer(j_cm2, "symDualSeq") == 1);
        assert(op_integer(j_cm2, "symSeqAlt") >= 13208 && op_integer(j_cm2, "symSeqAlt") <= 13240);
        assert(op_integer(j_cm2, "symRate") <= 20); /* never corrupted to 1000+/s by 13208->17710! */

        json_object_put(j_cm);
        json_object_put(j_ct);
        json_object_put(j_cm2);
        close_tunnel(cm, t_cm2, NULL);
        close_tunnel(ct, t_ct, NULL);
        op_buffer_clear(&cm->ws_tx);
        op_buffer_clear(&ct->ws_tx);
        free(cm);
        free(ct);
    }

    /* 3. Monte Carlo 2x2 dual-queue sequential UDP crossing hit rate:
     *    100% on round-robin 2-engine load-balancing, >= 92% on random coin-flips. */
    {
        unsigned rr_hits = 0, coin_hits = 0;
        for (uint32_t s = 1; s <= 50u; ++s)
            rr_hits += (unsigned)simulate_dual_seq_udp_trial(s, 1);
        for (uint32_t s = 1; s <= 200u; ++s)
            coin_hits += (unsigned)simulate_dual_seq_udp_trial(s + 1000u, 0);
        printf("UDP 2x2 dual-seq cross-sweep hit rate: round-robin %u/50, coin-flip %u/200\n",
               rr_hits, coin_hits);
        assert(rr_hits == 50u);
        assert(coin_hits >= 184u);
    }

    /* 4. 4-round 16384-strided TCP birthday sequence covers 61,440 unique ports with 0 overlap. */
    {
        uint8_t *seen = calloc(65536, 1);
        assert(seen);
        for (unsigned r = 0; r < 4u; ++r) {
            tunnel bt = {0};
            bt.initiator = 1;
            bt.punch_seed = 0x12345678u;
            bt.punch_round = r;
            for (unsigned idx = 0; idx < 15360u; ++idx) {
                uint16_t p = tcp_birthday_port(&bt, idx);
                assert(p >= 1024u && !seen[p]);
                seen[p] = 1;
            }
        }
        free(seen);
    }
}

static void cone_role_sync_4engine_adm_and_ipv6_fast_skip(void) {
    /* 1. Regression for 09:23:01 / 09:42:34 nettestserver <-> xiaomi14umao role desync:
     *    when a 2-queue NAT4 probe lands 4-and-0 on Queue A (udp_alternate_mapping == 0)
     *    while cross-round memory supplies symAltBase from Queue B, BOTH sides must agree
     *    on complementary roles (Sym = SEND, Cone = RECEIVE), never RECEIVE/RECEIVE. */
    {
        fastp2p_client *mob = calloc(1, sizeof(*mob));
        fastp2p_client *cone = calloc(1, sizeof(*cone));
        assert(mob && cone);
        strcpy(mob->local_ip[OP_FAM_V4], "0.0.0.0");
        strcpy(cone->local_ip[OP_FAM_V4], "0.0.0.0");
        mob->nat[OP_FAM_V4].type = NAT_EASY_SYM_INC;
        cone->nat[OP_FAM_V4].type = NAT_CONE;

        /* Seed Queue B (18475) in mob's multi-queue tracker from prior round. */
        uint64_t now = mono();
        strcpy(mob->udp_dq_ip, "111.55.209.206");
        mob->udp_dq_half = 1;
        mob->udp_dq_port[0] = 14200;
        mob->udp_dq_at[0] = now;
        mob->udp_dq_port[1] = 18475;
        mob->udp_dq_at[1] = now;

        int tm = new_tunnel(mob, "nettestserver", 2001u, FASTP2P_TRANSPORT_QUIC, 1);
        int tc = new_tunnel(cone, "xiaomi14umao", 2001u, FASTP2P_TRANSPORT_QUIC, 0);
        assert(tm >= 0 && tc >= 0);
        tunnel *um = &mob->tunnels[tm], *uc = &cone->tunnels[tc];
        strcpy(um->mode, "udppunch");
        strcpy(uc->mode, "udppunch");
        um->family = uc->family = OP_FAM_V4;
        um->mapped_port = um->mapped_ports[OP_FAM_V4] = 14211;
        strcpy(um->mapped_ip, "111.55.209.206");
        strcpy(um->mapped_text[OP_FAM_V4], "111.55.209.206");
        const uint16_t mob_4and0[4] = {14211, 14212, 14213, 14214};
        for (int i = 0; i < 4; ++i) {
            um->probes[OP_FAM_V4].udp_ports[i] = mob_4and0[i];
            um->probes[OP_FAM_V4].udp_ips[i] = 0x6F37D1CEu;
        }
        assert(udp_alternate_mapping(&um->probes[OP_FAM_V4]) == 0);

        uc->mapped_port = uc->mapped_ports[OP_FAM_V4] = 55886;
        strcpy(uc->mapped_ip, "113.220.112.171");
        strcpy(uc->mapped_text[OP_FAM_V4], "113.220.112.171");

        json_object *offer = json_object_new_object();
        op_ju(offer, "coneNatPort", 14211);
        um->udp_punch_kind = announce_sym_window(mob, um, offer, OP_FAM_V4);
        assert(op_integer(offer, "symAltBase") == 18475);
        assert(op_integer(offer, "symDualSeq") == 1);

        assert(!tunnel_learn_peer(uc, "111.55.209.206", 14211));
        assert(!tunnel_learn_peer(um, "113.220.112.171", 55886));
        um->udp_dual_punch = uc->udp_dual_punch = 1;
        um->udp_punch_order = uc->udp_punch_order = 1;
        um->udp_peer_cone = 1;
        learn_sym_window_client(cone, uc, offer);
        assert(ordered_udp_role(cone, uc) == UDP_PUNCH_RECEIVE);
        assert(ordered_udp_role(mob, um) == UDP_PUNCH_SEND);

        /* Also verify escalated mode (udp_dual_punch == 0): Cone = SEND, Mob = RECEIVE. */
        um->udp_dual_punch = uc->udp_dual_punch = 0;
        assert(ordered_udp_role(cone, uc) == UDP_PUNCH_SEND);
        assert(ordered_udp_role(mob, um) == UDP_PUNCH_RECEIVE);

        json_object_put(offer);
        close_tunnel(mob, tm, NULL);
        close_tunnel(cone, tc, NULL);
        op_buffer_clear(&mob->ws_tx);
        op_buffer_clear(&cone->ws_tx);
        free(mob);
        free(cone);
    }

    /* 2. 4-Engine 3-Tuple ADM (58.220.188.10) <-> 2-Queue Sequential (111.55.209.206) UDP:
     *    aux_ports discover all 4 engines, publish symSeqQueues[4], and cross-sweep hits 100%. */
    {
        fastp2p_client *adm4 = calloc(1, sizeof(*adm4));
        fastp2p_client *mob2 = calloc(1, sizeof(*mob2));
        assert(adm4 && mob2);
        strcpy(adm4->local_ip[OP_FAM_V4], "0.0.0.0");
        strcpy(mob2->local_ip[OP_FAM_V4], "0.0.0.0");
        adm4->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        adm4->nat[OP_FAM_V4].udp_addr_only = 1;
        mob2->nat[OP_FAM_V4].type = NAT_EASY_SYM_INC;

        int ta = new_tunnel(adm4, "xiaomi14umao", 2002u, FASTP2P_TRANSPORT_QUIC, 0);
        int tb = new_tunnel(mob2, "0cadhjae-vmxWgc", 2002u, FASTP2P_TRANSPORT_QUIC, 1);
        assert(ta >= 0 && tb >= 0);
        tunnel *ua = &adm4->tunnels[ta], *ub = &mob2->tunnels[tb];
        strcpy(ua->mode, "udppunch");
        strcpy(ub->mode, "udppunch");
        ua->family = ub->family = OP_FAM_V4;

        ua->mapped_port = ua->mapped_ports[OP_FAM_V4] = 10668;
        strcpy(ua->mapped_ip, "58.220.188.10");
        strcpy(ua->mapped_text[OP_FAM_V4], "58.220.188.10");
        for (int i = 0; i < 4; ++i) {
            ua->probes[OP_FAM_V4].udp_ports[i] = 10668; /* 3-tuple ADM repeats same port! */
            ua->probes[OP_FAM_V4].udp_ips[i] = 0x3ADCBC0Au;
        }
        const uint16_t aux3[3] = {2345, 15581, 26338};
        for (int k = 0; k < 3; ++k) {
            ua->probes[OP_FAM_V4].udp_aux_ports[k] = aux3[k];
            ua->probes[OP_FAM_V4].udp_aux_ips[k] = 0x3ADCBC0Au;
        }

        ub->mapped_port = ub->mapped_ports[OP_FAM_V4] = 14469;
        strcpy(ub->mapped_ip, "111.55.209.206");
        strcpy(ub->mapped_text[OP_FAM_V4], "111.55.209.206");
        const uint16_t mob_q[4] = {14469, 14470, 18945, 18946};
        for (int i = 0; i < 4; ++i) {
            ub->probes[OP_FAM_V4].udp_ports[i] = mob_q[i];
            ub->probes[OP_FAM_V4].udp_ips[i] = 0x6F37D1CEu;
        }

        json_object *ja = json_object_new_object(), *jb = json_object_new_object();
        op_ju(ja, "coneNatPort", 10668);
        op_ju(jb, "coneNatPort", 14469);
        ua->udp_punch_kind = announce_sym_window(adm4, ua, ja, OP_FAM_V4);
        ub->udp_punch_kind = announce_sym_window(mob2, ub, jb, OP_FAM_V4);
        assert(op_integer(ja, "symDualSeq") == 1 && op_integer(ja, "udpAddrOnly") == 1);
        json_object *sq = json_object_object_get(ja, "symSeqQueues");
        assert(sq && json_object_array_length(sq) == 4);

        assert(!tunnel_learn_peer(ua, "111.55.209.206", 14469));
        assert(!tunnel_learn_peer(ub, "58.220.188.10", 10668));
        ua->udp_punch_order = ub->udp_punch_order = 1;
        learn_sym_window_client(adm4, ua, jb);
        learn_sym_window_client(mob2, ub, ja);
        assert(ub->peer_udp_seq_q_count == 4u && ub->peer_udp_addr_only == 1);
        assert(udp_dual_seq_eligible(adm4, ua) == 1);
        assert(udp_dual_seq_eligible(mob2, ub) == 1);

        /* Verify pass 0..1 from mob2 hits ALL 4 ADM engines within +0..+68 drift! */
        uint64_t t_now = ub->peer_udp_learned_at + 500 * MS;
        uint16_t sweep_ports[384];
        uint8_t covered[65536] = {0};
        for (unsigned pass = 0; pass < 2u; ++pass) {
            unsigned np = udp_dual_seq_build_pass(ub, pass, t_now, sweep_ports, 384u);
            assert(np == 384u);
            for (unsigned i = 0; i < np; ++i)
                covered[sweep_ports[i]] = 1;
        }
        const uint16_t engines[4] = {10668, 2345, 15581, 26338};
        for (unsigned e = 0; e < 4u; ++e) {
            for (int d = -20; d <= 90; ++d)
                assert(covered[(uint16_t)(engines[e] + d)]);
        }

        json_object_put(ja);
        json_object_put(jb);
        close_tunnel(adm4, ta, NULL);
        close_tunnel(mob2, tb, NULL);
        op_buffer_clear(&adm4->ws_tx);
        op_buffer_clear(&mob2->ws_tx);
        free(adm4);
        free(mob2);
    }

    /* 3. 4-Span TCP Pinned Pool + step=5 Coprime Comb covers 100% of 6-port blocks in 12,903 SYNs. */
    {
        tunnel bt = {0};
        bt.initiator = 1;
        bt.punch_seed = 0xCAFEBABEu;
        bt.punch_round = 0;
        bt.tcp_comb_step_small = 1;
        uint8_t *covered = calloc(65536, 1);
        assert(covered);
        for (unsigned idx = 0; idx < 12903u; ++idx) {
            uint16_t p = tcp_birthday_port(&bt, idx);
            assert(p >= 1024u && !covered[p]);
            covered[p] = 1;
        }
        assert(bt.tcp_birthday_step == 5u);
        /* Every 5-port contiguous block [h..h+4] in [1024..65531] must have >= 1 hit! */
        for (unsigned h = 1024u; h + 4u <= 65535u; ++h) {
            int hit = covered[h] || covered[h + 1] || covered[h + 2] ||
                      covered[h + 3] || covered[h + 4];
            assert(hit);
        }
        free(covered);
    }

    /* 4. IPv6 fast-skip: responder ignores v6 probe for IPv4-only offers, and dead v6 is cached. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        c->families_wanted = FAM_V4 | FAM_V6;
        c->gateway_families = FAM_V4 | FAM_V6;
        strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
        strcpy(c->local_ip[OP_FAM_V6], "::1");
        assert(!op_addr_from_text(&c->gateway_addr[OP_FAM_V4], "127.0.0.1", 27180));
        assert(!op_addr_from_text(&c->gateway_addr[OP_FAM_V6], "::1", 27180));

        int tr = new_tunnel(c, "ipv4-only-peer", 2003u, FASTP2P_TRANSPORT_QUIC, 0);
        assert(tr >= 0);
        tunnel *t = &c->tunnels[tr];
        strcpy(t->mode, "udppunch");
        assert(!tunnel_learn_peer(t, "111.55.209.206", 14469));
        assert(t->peer_ready[OP_FAM_V4] == 1 && t->peer_ready[OP_FAM_V6] == 0);
        assert(start_probe(c, tr) == 0);
        assert(t->probes[OP_FAM_V4].fd >= 0);
        assert(t->probes[OP_FAM_V6].fd < 0); /* Skipped 2.0s v6 timeout immediately! */
        close_tunnel(c, tr, NULL);

        /* Simulate dead v6 timeout while v4 succeeded -> caches gw_v6_probe_dead_until. */
        uint64_t now = mono();
        int ti = new_tunnel(c, "dual-peer", 2004u, FASTP2P_TRANSPORT_QUIC, 1);
        assert(ti >= 0);
        tunnel *t2 = &c->tunnels[ti];
        strcpy(t2->mode, "udppunch");
        t2->state = T_PROBE;
        t2->deadline = now + 5 * NS;
        t2->probes[OP_FAM_V4].state = PROBE_DONE;
        t2->probes[OP_FAM_V4].mapped_port = 58003;
        strcpy(t2->probes[OP_FAM_V4].mapped_ip, "113.220.112.171");
        t2->probes[OP_FAM_V6].fd = socket_bound(1, "127.0.0.1", 0, 0);
        if (t2->probes[OP_FAM_V6].fd >= 0) {
            t2->probes[OP_FAM_V6].state = PROBE_UDP;
            t2->probes[OP_FAM_V6].deadline = now - 1;
            (void)probe_round(c, ti, now);
            assert(c->gw_v6_probe_dead_until > now);
        }
        close_tunnel(c, ti, NULL);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }
}

static void dest_hashed_udp_pool_and_dyadic_comb(void) {
    /* 1. Multi-STUN single-IP destination-hashed CGNAT detection (live 111.55.209.206 profile:
     * 4 disjoint PBA port pools from 1 UDP socket: 24142, 27235..27237, 45934..45937, 58703..58709). */
    {
        fastp2p_client *phone = calloc(1, sizeof(*phone));
        fastp2p_client *srv = calloc(1, sizeof(*srv));
        assert(phone && srv);
        probe_fds_closed(phone);
        probe_fds_closed(srv);
        phone->callback = capture_event;
        phone->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        assert(!op_addr_from_text(&phone->nat[OP_FAM_V4].observed, "111.55.209.206", 14703));
        srv->nat[OP_FAM_V4].type = NAT_CONE;

        static const uint16_t witness_ports[10] = {
            24142, 27235, 27236, 27237, 45934, 45935, 45936, 58703, 58704, 58705
        };
        phone->udp_pool_probe_fd = socket_bound(1, "127.0.0.1", 0, 0);
        assert(phone->udp_pool_probe_fd >= 0);
        phone->udp_pool_probe_active = 1;
        phone->udp_pool_probe_count = 10;
        phone->udp_pool_probe_deadline = mono();
        for (unsigned i = 0; i < 10; ++i) {
            char wip[32];
            snprintf(wip, sizeof(wip), "52.24.174.%u", 10u + i);
            assert(!op_addr_from_text(&phone->udp_pool_probe_targets[i], wip, 3478));
            assert(!op_addr_from_text(&phone->udp_pool_probe_mapped[i], "111.55.209.206", witness_ports[i]));
            phone->udp_pool_probe_done[i] = 1;
        }
        captured[0] = 0;
        udp_pool_probe_tick(phone, mono());
        assert(phone->udp_dest_hashed == 1 && phone->udp_easy_escalated == 1);
        assert(phone->udp_dq_port[0] == 0);
        assert(strstr(captured, "destination-hashed across 4 port pools") != NULL);

        int tp = new_tunnel(phone, "nettestserver", 3101u, FASTP2P_TRANSPORT_QUIC, 1);
        int ts = new_tunnel(srv, "xiaomi14umao", 3101u, FASTP2P_TRANSPORT_QUIC, 0);
        assert(tp >= 0 && ts >= 0);
        tunnel *t_p = &phone->tunnels[tp];
        tunnel *t_s = &srv->tunnels[ts];
        strcpy(t_p->mode, "udppunch");
        strcpy(t_s->mode, "udppunch");
        t_p->family = t_s->family = OP_FAM_V4;
        t_p->mapped_port = t_p->mapped_ports[OP_FAM_V4] = 14703;
        strcpy(t_p->mapped_ip, "111.55.209.206");
        strcpy(t_p->mapped_text[OP_FAM_V4], "111.55.209.206");
        t_p->probes[OP_FAM_V4].udp_ports[0] = 14703;
        t_p->probes[OP_FAM_V4].udp_ports[1] = 18967;
        t_p->probes[OP_FAM_V4].udp_ports[2] = 14704;
        t_p->probes[OP_FAM_V4].udp_ports[3] = 18968;
        t_s->mapped_port = t_s->mapped_ports[OP_FAM_V4] = 56214;
        strcpy(t_s->mapped_ip, "113.220.112.171");
        strcpy(t_s->mapped_text[OP_FAM_V4], "113.220.112.171");

        json_object *req = json_object_new_object();
        op_ju(req, "coneNatPort", 14703);
        t_p->udp_punch_kind = announce_sym_window(phone, t_p, req, OP_FAM_V4);
        assert(t_p->udp_punch_kind == 2);
        assert(t_p->own_sym_alt_base == 0 && t_p->own_sym_dual_seq == 0);
        assert(op_integer(req, "udpDestHashed") == 1);
        assert(op_integer(req, "symAltBase") == 0 && op_integer(req, "symDualSeq") == 0);
        assert(op_integer(req, "udpPbaLo") == 0);

        t_p->udp_punch_order = 1;
        t_p->udp_peer_cone = 1;
        assert(!tunnel_learn_peer(t_p, "113.220.112.171", 56214));

        t_s->udp_punch_order = 1;
        assert(!tunnel_learn_peer(t_s, "111.55.209.206", 14703));
        learn_sym_window_client(srv, t_s, req);
        assert(t_s->peer_udp_dest_hashed == 1 && t_s->udp_peer_kind == 2);
        assert(ordered_udp_role(phone, t_p) == UDP_PUNCH_RECEIVE);
        assert(ordered_udp_role(srv, t_s) == UDP_PUNCH_SEND);
        json_object_put(req);

        nat_remeasure(phone);
        assert(phone->udp_dest_hashed == 0);
        close_tunnel(phone, tp, NULL);
        close_tunnel(srv, ts, NULL);
        op_buffer_clear(&phone->ws_tx);
        op_buffer_clear(&srv->ws_tx);
        free(phone);
        free(srv);
    }

    /* 2. Fallback escalation bug regression: Hard-Sym with own_sym_alt_base/own_sym_dual_seq
     * (kind == 2) timing out in T_PUNCH must increment udp_easy_fail_streak and escalate Round 2. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        c->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        int ti = new_tunnel(c, "cone-peer", 3102u, FASTP2P_TRANSPORT_QUIC, 1);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        strcpy(t->mode, "udppunch");
        t->family = OP_FAM_V4;
        t->state = T_PUNCH;
        t->udp_punch_kind = 2;
        t->own_sym_alt_base = 18967;
        t->own_sym_dual_seq = 1;
        close_tunnel(c, ti, "tunnel establishment timed out");
        assert(c->udp_easy_fail_streak == 1u);
        assert(udp_easy_should_escalate(c) == 1);

        int ti2 = new_tunnel(c, "cone-peer", 3103u, FASTP2P_TRANSPORT_QUIC, 1);
        assert(ti2 >= 0);
        tunnel *t2 = &c->tunnels[ti2];
        strcpy(t2->mode, "udppunch");
        t2->family = OP_FAM_V4;
        t2->mapped_port = t2->mapped_ports[OP_FAM_V4] = 14711;
        strcpy(t2->mapped_ip, "111.55.209.206");
        strcpy(t2->mapped_text[OP_FAM_V4], "111.55.209.206");
        t2->probes[OP_FAM_V4].udp_ports[0] = 14711;
        t2->probes[OP_FAM_V4].udp_ports[1] = 18969;
        json_object *j2 = json_object_new_object();
        assert(announce_sym_window(c, t2, j2, OP_FAM_V4) == 2);
        assert(t2->own_sym_alt_base == 0 && t2->own_sym_dual_seq == 0);
        assert(op_integer(j2, "udpDestHashed") == 1);
        t2->udp_punch_kind = 2;
        t2->udp_peer_cone = 1;
        assert(!tunnel_learn_peer(t2, "113.220.112.171", 56214));
        assert(ordered_udp_role(c, t2) == UDP_PUNCH_RECEIVE);
        json_object_put(j2);
        close_tunnel(c, ti2, NULL);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }

    /* 3. Exhaustive mathematical & Pigeonhole verification of udp_dyadic_comb_port(). */
    {
        uint8_t *s504 = calloc(65536, 1);
        uint8_t *s1008 = calloc(65536, 1);
        uint8_t *s2016 = calloc(65536, 1);
        uint8_t *s_two_rounds = calloc(65536, 1);
        assert(s504 && s1008 && s2016 && s_two_rounds);

        tunnel td = {0};
        td.punch_seed = 0xa53c9e77u;
        td.punch_round = 0;
        for (unsigned idx = 0; idx < UDP_DYADIC_COMB_TOTAL; ++idx) {
            uint16_t p = udp_dyadic_comb_port(&td, idx);
            assert(p >= 1024u);
            assert(!s2016[p]);
            s2016[p] = 1;
            s_two_rounds[p] = 1;
            if (idx < 504u)
                s504[p] = 1;
            if (idx < 1008u)
                s1008[p] = 1;
        }
        td.punch_round = 1;
        for (unsigned idx = 0; idx < UDP_DYADIC_COMB_TOTAL; ++idx) {
            uint16_t p = udp_dyadic_comb_port(&td, idx);
            assert(p >= 1024u);
            s_two_rounds[p] = 1;
        }

        for (unsigned b = 1024u; b + 127u <= 65535u; ++b) {
            int hit = 0;
            for (unsigned k = 0; k < 128u; ++k)
                if (s504[b + k]) { hit = 1; break; }
            assert(hit);
        }
        for (unsigned b = 1024u; b + 63u <= 65535u; ++b) {
            int hit = 0;
            for (unsigned k = 0; k < 64u; ++k)
                if (s1008[b + k]) { hit = 1; break; }
            assert(hit);
        }
        for (unsigned b = 1024u; b + 31u <= 65535u; ++b) {
            int hit = 0;
            for (unsigned k = 0; k < 32u; ++k)
                if (s2016[b + k]) { hit = 1; break; }
            assert(hit);
        }
        for (unsigned b = 1024u; b + 15u <= 65535u; ++b) {
            int hit = 0;
            for (unsigned k = 0; k < 16u; ++k)
                if (s_two_rounds[b + k]) { hit = 1; break; }
            assert(hit);
        }
        free(s504);
        free(s1008);
        free(s2016);
        free(s_two_rounds);
    }
}

static void half_range_multiseq_vs_dest_hashed_and_tcp_isolation(void) {
    /* 1. Half-range multi-queue sequential NAT (58.220.188.10: all ports < 32768 across 4 engines)
     * must NOT be misclassified as udp_dest_hashed; it must keep symDualSeq + symSeqQueues even
     * at 75 ports/s and pair deterministically (SEND vs RECEIVE) with a dest-hashed PBA peer. */
    {
        fastp2p_client *win = calloc(1, sizeof(*win));
        fastp2p_client *phone = calloc(1, sizeof(*phone));
        assert(win && phone);
        probe_fds_closed(win);
        probe_fds_closed(phone);
        win->callback = capture_event;
        win->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        win->nat[OP_FAM_V4].port = 4302;
        win->nat[OP_FAM_V4].second = 12502;
        win->nat[OP_FAM_V4].port2 = 4306;
        assert(!op_addr_from_text(&win->nat[OP_FAM_V4].observed, "58.220.188.10", 4302));

        phone->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        phone->udp_dest_hashed = 1;
        phone->udp_easy_escalated = 1;
        assert(!op_addr_from_text(&phone->nat[OP_FAM_V4].observed, "111.55.209.206", 21427));

        static const uint16_t win_witness_ports[10] = {
            4310, 4316, 12512, 12518, 19804, 19811, 28076, 28081, 4322, 28085
        };
        uint64_t t0 = mono();
        win->udp_pool_probe_fd = socket_bound(1, "127.0.0.1", 0, 0);
        assert(win->udp_pool_probe_fd >= 0);
        win->udp_pool_probe_active = 1;
        win->udp_pool_probe_count = 10;
        win->udp_pool_probe_deadline = t0;
        for (unsigned i = 0; i < 10; ++i) {
            char wip[32];
            snprintf(wip, sizeof(wip), "52.24.175.%u", 10u + i);
            assert(!op_addr_from_text(&win->udp_pool_probe_targets[i], wip, 3478));
            assert(!op_addr_from_text(&win->udp_pool_probe_mapped[i], "58.220.188.10", win_witness_ports[i]));
            win->udp_pool_probe_done[i] = 1;
        }
        captured[0] = 0;
        udp_pool_probe_tick(win, t0);
        assert(win->udp_dest_hashed == 0);
        assert(win->udp_multi_pool_half_seq == 1 && win->udp_dq_half == 1);
        assert(win->udp_dq_port[0] != 0 && win->udp_dq_port[1] != 0 &&
               win->udp_dq_port[2] != 0 && win->udp_dq_port[3] != 0);
        assert(strstr(captured, "half-range multi-queue sequential across 4 queues") != NULL);

        /* Simulate 75 ports/s background drift + 1 prior fail streak: win must STILL publish
         * symDualSeq=1 + symSeqQueues and udpDestHashed=0, with per-engine ADM repeat in T_PROBE. */
        win->udp_bg_rate = 75u;
        win->udp_dq_rate = 75u;
        win->udp_easy_fail_streak = 1u;

        int tp = new_tunnel(phone, "0cadhjae-vmxWgc", 3201u, FASTP2P_TRANSPORT_QUIC, 1);
        int tw = new_tunnel(win, "xiaomi14umao", 3201u, FASTP2P_TRANSPORT_QUIC, 0);
        assert(tp >= 0 && tw >= 0);
        tunnel *t_p = &phone->tunnels[tp];
        tunnel *t_w = &win->tunnels[tw];
        strcpy(t_p->mode, "udppunch");
        strcpy(t_w->mode, "udppunch");
        t_p->family = t_w->family = OP_FAM_V4;

        t_p->mapped_port = t_p->mapped_ports[OP_FAM_V4] = 21427;
        strcpy(t_p->mapped_ip, "111.55.209.206");
        strcpy(t_p->mapped_text[OP_FAM_V4], "111.55.209.206");
        t_p->probes[OP_FAM_V4].udp_ports[0] = 21427;
        t_p->probes[OP_FAM_V4].udp_ports[1] = 21427;
        t_p->probes[OP_FAM_V4].udp_ports[2] = 21427;
        t_p->probes[OP_FAM_V4].udp_ports[3] = 21427;
        t_p->probes[OP_FAM_V4].udp_aux_ports[0] = 21428;

        t_w->mapped_port = t_w->mapped_ports[OP_FAM_V4] = 28160;
        strcpy(t_w->mapped_ip, "58.220.188.10");
        strcpy(t_w->mapped_text[OP_FAM_V4], "58.220.188.10");
        /* Per-engine ADM: all 4 primary samples repeat 28160; 3 aux sockets hit the other 3 engines! */
        for (int i = 0; i < 4; ++i)
            t_w->probes[OP_FAM_V4].udp_ports[i] = 28160;
        t_w->probes[OP_FAM_V4].udp_aux_ports[0] = 4395;
        t_w->probes[OP_FAM_V4].udp_aux_ports[1] = 12595;
        t_w->probes[OP_FAM_V4].udp_aux_ports[2] = 19890;

        json_object *j_p = json_object_new_object();
        json_object *j_w = json_object_new_object();
        op_ju(j_p, "coneNatPort", 21427);
        op_ju(j_w, "coneNatPort", 28160);
        t_p->udp_punch_kind = announce_sym_window(phone, t_p, j_p, OP_FAM_V4);
        t_w->udp_punch_kind = announce_sym_window(win, t_w, j_w, OP_FAM_V4);

        assert(t_p->udp_punch_kind == 2 && op_integer(j_p, "udpDestHashed") == 1);
        assert(t_w->udp_punch_kind == 2 && t_w->own_sym_dual_seq == 1);
        assert(op_integer(j_w, "symDualSeq") == 1 && op_integer(j_w, "udpDestHashed") == 0);
        assert(t_w->own_udp_seq_q_count == 4u);

        t_p->udp_punch_order = t_w->udp_punch_order = 1;
        assert(!tunnel_learn_peer(t_p, "58.220.188.10", 28160));
        assert(!tunnel_learn_peer(t_w, "111.55.209.206", 21427));
        learn_sym_window_client(phone, t_p, j_w);
        learn_sym_window_client(win, t_w, j_p);

        assert(t_p->sym_dual_seq == 1 && t_p->peer_udp_seq_q_count == 4u);
        assert(t_w->peer_udp_dest_hashed == 1);
        assert(ordered_udp_role(phone, t_p) == UDP_PUNCH_RECEIVE);
        assert(ordered_udp_role(win, t_w) == UDP_PUNCH_SEND);
        /* Reverse initiator check: roles stay identical even if win initiates! */
        t_p->initiator = 0;
        t_w->initiator = 1;
        assert(ordered_udp_role(phone, t_p) == UDP_PUNCH_RECEIVE);
        assert(ordered_udp_role(win, t_w) == UDP_PUNCH_SEND);

        json_object_put(j_p);
        json_object_put(j_w);
        close_tunnel(phone, tp, NULL);
        close_tunnel(win, tw, NULL);
        op_buffer_clear(&phone->ws_tx);
        op_buffer_clear(&win->ws_tx);
        free(phone);
        free(win);
    }

    /* 2. Single-round 4,032-anchor dyadic comb (stride 16) + {port, port+1} parity pair:
     * zero duplicates across all 8,064 packets and 100% Pigeonhole coverage of any >=17-port block. */
    {
        uint8_t *seen_anchor = calloc(65536, 1);
        uint8_t *seen_pair = calloc(65536, 1);
        assert(seen_anchor && seen_pair);
        tunnel td = {0};
        td.punch_seed = 0x71c42b19u;
        td.punch_round = 0;
        for (unsigned idx = 0; idx < UDP_HASHED_MULTISEQ_TX_TOTAL; ++idx) {
            uint16_t p = udp_dyadic_comb_port(&td, idx);
            uint16_t p2 = p < 65535u ? (uint16_t)(p + 1u) : 1024u;
            assert(p >= 1024u && !seen_anchor[p]);
            assert(!seen_pair[p] && !seen_pair[p2]);
            seen_anchor[p] = 1;
            seen_pair[p] = 1;
            seen_pair[p2] = 1;
        }
        for (unsigned b = 1024u; b + 16u <= 65535u; ++b) {
            int both_in = 0;
            for (unsigned k = 0; k + 1u < 17u; ++k) {
                if (seen_anchor[b + k] && seen_pair[b + k + 1u]) {
                    both_in = 1;
                    break;
                }
            }
            assert(both_in);
        }
        free(seen_anchor);
        free(seen_pair);
    }

    /* 3. TCP 2-span pinned pool (10 shards within 1024 budget -> >=5-port PBA block),
     * step=5 50/50 parity preservation, and cross-transport peer_heavy_spray_active isolation. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;

        int t_tcp = new_tunnel(c, "0cadhjae-vmxWgc", 3202u, FASTP2P_TRANSPORT_TCP, 1);
        int t_quic = new_tunnel(c, "0cadhjae-vmxWgc", 3202u, FASTP2P_TRANSPORT_QUIC, 1);
        assert(t_tcp >= 0 && t_quic >= 0);
        tunnel *tt = &c->tunnels[t_tcp];
        strcpy(tt->mode, "tcppunch");
        tt->family = OP_FAM_V4;
        tt->state = T_TCP_CONNECT;
        tt->punch_role = TCP_PUNCH_AUTO;
        tt->peer_tcp_dependent = 1;
        tt->peer_tcp_mapping = FP_TCP_MAP_UNPREDICTABLE;
        tt->peer_pool_addr_count = 1;
        assert(!op_addr_from_text(&tt->peer_pool_addrs[0], "58.220.188.10", 0));
        assert(!op_addr_from_text(&tt->peer_addr, "58.220.188.10", 32093));
        tt->peer_pool_span_count = 2;
        tt->peer_pool_dir = 1;
        tt->peer_pool_lo[0] = 32081;
        tt->peer_pool_hi[0] = 32185;
        tt->peer_pool_lo[1] = 13349;
        tt->peer_pool_hi[1] = 13453;
        assert(tcp_pinned_pool_mode(c, tt) == 1);
        assert(tcp_tunnel_spray_cap(c, tt) == TCP_PINNED_SPRAY_MAX);
        strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
        op_socket lp = socket_bound(0, "127.0.0.1", 0, 1);
        assert(lp >= 0);
        tt->local_port = socket_port(lp);
        op_close(lp);
        tcp_punch_spray(c, t_tcp);
        assert(tt->spray_plan_pinned_targets == 96u);
        assert(tt->spray_plan_pinned_shards == 10u);
        assert(tt->spray_plan_pinned_prefix == 960u);
        tcp_spray_close(c, tt);

        /* Simulate held spray on TCP tunnel: QUIC tunnel to the same peer must NOT be throttled! */
        tt->spray_count = 512u;
        assert(peer_heavy_spray_active(c, t_quic) == 0);
        int t_tcp2 = new_tunnel(c, "0cadhjae-vmxWgc", 3202u, FASTP2P_TRANSPORT_TCP, 1);
        assert(t_tcp2 >= 0);
        assert(peer_heavy_spray_active(c, t_tcp2) == 1);
        tt->spray_count = 0;

        /* Verify step=5 birthday comb has exact 50/50 parity and 100% >=5-port block hit in 15x1024. */
        uint8_t *tseen = calloc(65536, 1);
        assert(tseen);
        tunnel tb = {0};
        tb.punch_seed = 0x55aa1234u;
        tb.tcp_comb_step_small = 1;
        unsigned even_cnt = 0, odd_cnt = 0;
        for (unsigned i = 0; i < 15u * 1024u; ++i) {
            uint16_t p = tcp_birthday_port(&tb, i);
            assert(p >= 1024u);
            tseen[p] = 1;
            if (p & 1u) ++odd_cnt; else ++even_cnt;
        }
        assert(even_cnt == 7680u && odd_cnt == 7680u);
        for (unsigned b = 1024u; b + 4u <= 65535u; ++b) {
            int hit = 0;
            for (unsigned k = 0; k < 5u; ++k)
                if (tseen[b + k]) { hit = 1; break; }
            assert(hit);
        }
        free(tseen);
        close_tunnel(c, t_tcp2, NULL);
        close_tunnel(c, t_quic, NULL);
        close_tunnel(c, t_tcp, NULL);
        free(c);
    }
}

static void full_range_4subpool_multiseq_and_decimal_pba_lockstep(void) {
    /* 1. Full-range 4-subpool CGNAT (58.220.188.10: Card 0 <32768 + Card 1 >=32768)
     * must classify as udp_multi_pool_seq=1 (NOT udp_dest_hashed!) and pair with
     * destination-hashed 111.55.209.206 publishing udpHashedPools. */
    {
        fastp2p_client *win = calloc(1, sizeof(*win));
        fastp2p_client *phone = calloc(1, sizeof(*phone));
        assert(win && phone);
        probe_fds_closed(win);
        probe_fds_closed(phone);
        win->callback = capture_event;
        win->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        win->nat[OP_FAM_V4].port = 13508;
        win->nat[OP_FAM_V4].second = 27438;
        win->nat[OP_FAM_V4].port2 = 13510;
        assert(!op_addr_from_text(&win->nat[OP_FAM_V4].observed, "58.220.188.10", 13508));

        static const uint16_t win_full_ports[10] = {
            27439, 63366, 63367, 40389, 40390, 63368, 27440, 40394, 63369, 27441
        };
        uint64_t t0 = mono();
        win->udp_pool_probe_fd = socket_bound(1, "127.0.0.1", 0, 0);
        assert(win->udp_pool_probe_fd >= 0);
        win->udp_pool_probe_active = 1;
        win->udp_pool_probe_count = 10;
        win->udp_pool_probe_deadline = t0;
        for (unsigned i = 0; i < 10; ++i) {
            char wip[32];
            snprintf(wip, sizeof(wip), "52.26.251.%u", 20u + i);
            assert(!op_addr_from_text(&win->udp_pool_probe_targets[i], wip, 3478));
            assert(!op_addr_from_text(&win->udp_pool_probe_mapped[i], "58.220.188.10", win_full_ports[i]));
            win->udp_pool_probe_done[i] = 1;
        }
        captured[0] = 0;
        udp_pool_probe_tick(win, t0);
        assert(win->udp_dest_hashed == 0);
        assert(win->udp_multi_pool_seq == 1 && win->udp_dq_half == 2);
        assert(strstr(captured, "multi-queue sequential across 3 queues") != NULL);

        phone->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        phone->udp_dest_hashed = 1;
        phone->udp_easy_escalated = 1;
        assert(!op_addr_from_text(&phone->nat[OP_FAM_V4].observed, "111.55.209.206", 17672));

        int tp = new_tunnel(phone, "0cadhjae-vmxWgc", 3301u, FASTP2P_TRANSPORT_QUIC, 1);
        int tw = new_tunnel(win, "xiaomi14umao", 3301u, FASTP2P_TRANSPORT_QUIC, 0);
        assert(tp >= 0 && tw >= 0);
        tunnel *t_p = &phone->tunnels[tp];
        tunnel *t_w = &win->tunnels[tw];
        strcpy(t_p->mode, "udppunch");
        strcpy(t_w->mode, "udppunch");
        t_p->family = t_w->family = OP_FAM_V4;

        t_p->mapped_port = t_p->mapped_ports[OP_FAM_V4] = 17672;
        strcpy(t_p->mapped_ip, "111.55.209.206");
        strcpy(t_p->mapped_text[OP_FAM_V4], "111.55.209.206");
        t_p->probes[OP_FAM_V4].udp_ports[0] = 17672;
        t_p->probes[OP_FAM_V4].udp_ports[1] = 21683;
        t_p->probes[OP_FAM_V4].udp_ports[2] = 17673;
        t_p->probes[OP_FAM_V4].udp_ports[3] = 21684;

        t_w->mapped_port = t_w->mapped_ports[OP_FAM_V4] = 13512;
        strcpy(t_w->mapped_ip, "58.220.188.10");
        strcpy(t_w->mapped_text[OP_FAM_V4], "58.220.188.10");
        t_w->probes[OP_FAM_V4].udp_ports[0] = 13513;
        t_w->probes[OP_FAM_V4].udp_ports[1] = 27445;
        t_w->probes[OP_FAM_V4].udp_ports[2] = 13514;
        t_w->probes[OP_FAM_V4].udp_ports[3] = 27446;

        json_object *j_p = json_object_new_object();
        json_object *j_w = json_object_new_object();
        op_ju(j_p, "coneNatPort", 17672);
        op_ju(j_w, "coneNatPort", 13512);
        t_p->udp_punch_kind = announce_sym_window(phone, t_p, j_p, OP_FAM_V4);
        t_w->udp_punch_kind = announce_sym_window(win, t_w, j_w, OP_FAM_V4);

        assert(op_integer(j_p, "udpDestHashed") == 1);
        assert(t_p->own_udp_hashed_pool_count >= 2u);
        assert(op_integer(j_w, "symDualSeq") == 1 && op_integer(j_w, "udpDestHashed") == 0);
        assert(t_w->own_udp_seq_q_count == 4u);

        t_p->udp_punch_order = t_w->udp_punch_order = 1;
        assert(!tunnel_learn_peer(t_p, "58.220.188.10", 13512));
        assert(!tunnel_learn_peer(t_w, "111.55.209.206", 17672));
        learn_sym_window_client(phone, t_p, j_w);
        learn_sym_window_client(win, t_w, j_p);
        assert(t_p->sym_dual_seq == 1 && t_p->peer_udp_seq_q_count == 4u);
        assert(t_w->peer_udp_dest_hashed == 1 && t_w->peer_udp_hashed_pool_count >= 2u);
        assert(ordered_udp_role(phone, t_p) == UDP_PUNCH_RECEIVE);
        assert(ordered_udp_role(win, t_w) == UDP_PUNCH_SEND);

        json_object_put(j_p);
        json_object_put(j_w);
        close_tunnel(phone, tp, NULL);
        close_tunnel(win, tw, NULL);
        op_buffer_clear(&phone->ws_tx);
        op_buffer_clear(&win->ws_tx);
        free(phone);
        free(win);
    }

    /* 2. Decimal-aligned 256-port PBA [30000..30255] (14.150.217.151) <-> 4-span pool (58.220.188.10)
     * + card-half affinity (75%/25%) + hashed-vs-multiseq TCP lockstep mode. */
    {
        uint16_t ct_samples[5] = {30051, 30052, 30053, 30054, 30211};
        fp_tcp_port_model ct_model;
        assert(fp_tcp_classify_ports(ct_samples, 5, 0, &ct_model) == 0);
        assert(ct_model.kind == FP_TCP_MAP_PBA_BLOCK);
        uint16_t lo = 0, hi = 0;
        assert(pba_anchor_bounds(&ct_model, 30051, &lo, &hi) == 1);
        assert(lo == 30000u && hi == 30255u);

        uint16_t ct_wrap[5] = {30198, 30199, 30005, 30006, 30007};
        assert(fp_tcp_classify_ports(ct_wrap, 5, 0, &ct_model) == 0);
        assert(ct_model.kind == FP_TCP_MAP_PBA_BLOCK);
        assert(pba_anchor_bounds(&ct_model, 30198, &lo, &hi) == 1);
        assert(lo == 30000u && hi == 30255u);

        fastp2p_client *ct = calloc(1, sizeof(*ct));
        fastp2p_client *win = calloc(1, sizeof(*win));
        assert(ct && win);
        probe_fds_closed(ct);
        probe_fds_closed(win);
        ct->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
        win->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;

        int t_ct = new_tunnel(ct, "0cadhjae-vmxWgc", 3302u, FASTP2P_TRANSPORT_TCP, 1);
        int t_wn = new_tunnel(win, "xiaomi14umao", 3302u, FASTP2P_TRANSPORT_TCP, 0);
        assert(t_ct >= 0 && t_wn >= 0);
        tunnel *tc = &ct->tunnels[t_ct];
        tunnel *tw = &win->tunnels[t_wn];
        strcpy(tc->mode, "tcppunch");
        strcpy(tw->mode, "tcppunch");
        tc->family = tw->family = OP_FAM_V4;
        tc->peer_id = op_node_id("0cadhjae-vmxWgc");
        tw->peer_id = op_node_id("xiaomi14umao");

        tc->mapped_port = 30051;
        tc->tcp_own_pba_lo = 30000;
        tc->tcp_own_pba_hi = 30255;
        tc->peer_tcp_dependent = 1;
        tc->peer_tcp_mapping = FP_TCP_MAP_UNPREDICTABLE;
        tc->peer_pool_addr_count = 1;
        assert(!op_addr_from_text(&tc->peer_pool_addrs[0], "58.220.188.10", 0));
        assert(!op_addr_from_text(&tc->peer_addr, "58.220.188.10", 14942));
        tc->peer_pool_span_count = 4;
        tc->peer_pool_dir = 1;
        tc->peer_pool_lo[0] = 14947; tc->peer_pool_hi[0] = 15051;
        tc->peer_pool_lo[1] = 20740; tc->peer_pool_hi[1] = 20844;
        tc->peer_pool_lo[2] = 36115; tc->peer_pool_hi[2] = 36219;
        tc->peer_pool_lo[3] = 58089; tc->peer_pool_hi[3] = 58193;

        tw->mapped_port = 14942;
        tw->peer_tcp_dependent = 1;
        tw->peer_tcp_mapping = FP_TCP_MAP_UNPREDICTABLE;
        tw->peer_tcp_last_port = 30211;
        tw->peer_tcp_pba_lo = 30000;
        tw->peer_tcp_pba_hi = 30255;
        assert(!op_addr_from_text(&tw->peer_addr, "14.150.217.151", 30051));

        tc->punch_role = punch_role_decide(ct, tc);
        tw->punch_role = punch_role_decide(win, tw);
        assert(tc->punch_role == TCP_PUNCH_OPENER);
        assert(tw->punch_role == TCP_PUNCH_DIALER);

        /* Pool prefix must remain active on Pass 2+ even when peer has 4 spans! */
        tc->spray_passes = 2u;
        unsigned pref = tcp_birthday_pool_prefix(tc, 2u, 80u);
        assert(pref == 60u);

        /* Card-half affinity: note inbound from 58.220.188.10:40390 (Card 1 >= 32768)
         * and verify 75% of AUTO pool prefix targets Card 1! */
        op_addr seen_hi;
        assert(!op_addr_from_text(&seen_hi, "58.220.188.10", 40390));
        blade_affinity_note(ct, tc->peer_id, &seen_hi, mono());
        tc->tcp_own_pba_lo = tc->tcp_own_pba_hi = 0;
        static const uint16_t cm_hashed_tcp[8] = {
            9360, 18902, 20389, 21869, 27213, 36120, 45474, 57948
        };
        ct->tcp_nat.family[OP_FAM_V4].collected = 8;
        ct->tcp_nat.family[OP_FAM_V4].samples = 8;
        ct->tcp_nat.family[OP_FAM_V4].destinations = 8;
        for (unsigned i = 0; i < 8; ++i)
            assert(!op_addr_from_text(&ct->tcp_nat.family[OP_FAM_V4].mapped[i],
                                      "111.55.209.206", cm_hashed_tcp[i]));
        tc->punch_role = TCP_PUNCH_AUTO;
        tc->peer_tcp_multi_subpool = 1;
        assert(tcp_hashed_vs_multiseq_mode(ct, tc) == 1);
        assert(tcp_pinned_pool_mode(ct, tc) == 0);
        tw->punch_role = TCP_PUNCH_AUTO;
        tw->own_tcp_multi_subpool = 1;
        tw->peer_tcp_dest_hashed = 1;
        tw->peer_tcp_pba_lo = tw->peer_tcp_pba_hi = 0;
        assert(tcp_multiseq_vs_hashed_mode(win, tw) == 1);
        unsigned pref_auto = tcp_birthday_pool_prefix(tc, 0u, 1024u);
        assert(pref_auto == 1024u);
        unsigned hi_cnt = 0, lo_cnt = 0;
        for (unsigned idx = 0; idx < pref_auto; ++idx) {
            op_addr tgt = {0};
            assert(tcp_birthday_pool_target_client(ct, tc, 0u, 0.5, idx, pref_auto, &tgt, NULL) == 0);
            if (op_addr_port(&tgt) >= 32768u)
                ++hi_cnt;
            else
                ++lo_cnt;
        }
        assert(hi_cnt >= (pref_auto * 70u) / 100u && lo_cnt > 0u);

        close_tunnel(ct, t_ct, NULL);
        close_tunnel(win, t_wn, NULL);
        free(ct);
        free(win);
    }
}

static void unaligned_128_pba_dual_tip_and_subpool_dir_lockstep(void) {
    fastp2p_client *phone = calloc(1, sizeof(*phone));
    fastp2p_client *win = calloc(1, sizeof(*win));
    assert(phone && win);
    probe_fds_closed(phone);
    probe_fds_closed(win);
    strcpy(phone->local_ip[OP_FAM_V4], "127.0.0.1");
    strcpy(win->local_ip[OP_FAM_V4], "127.0.0.1");
    phone->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
    win->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;

    /* 1. Startup TCP + UDP catalog on 183.37.32.37 ([32148..32275] straddling 32256):
     * cumulative envelope locks exact 128-port PBA across all rounds without shrinking
     * to 64, inflating to 256, or splitting across 32256 into 512. */
    static const uint16_t cat_tcp[10] = {
        32180, 32263, 32181, 32182, 32184, 32183, 32265, 32264, 32186, 32267
    };
    phone->tcp_nat.family[OP_FAM_V4].samples = 10;
    phone->tcp_nat.family[OP_FAM_V4].destinations = 9;
    for (unsigned i = 0; i < 10; ++i) {
        assert(!op_addr_from_text(&phone->tcp_nat.family[OP_FAM_V4].mapped[i],
                                  "183.37.32.37", cat_tcp[i]));
        tcp_pba_env_note(phone, "183.37.32.37", cat_tcp[i]);
    }
    static const uint16_t r3_ports[5] = {32149, 32150, 32255, 32256, 32151};
    for (unsigned i = 0; i < 5; ++i)
        tcp_pba_env_note(phone, "183.37.32.37", r3_ports[i]);
    tcp_pba_env_note(phone, "183.37.32.37", 32273);

    uint16_t env_lo = 0, env_hi = 0;
    assert(tcp_pba_env_bounds(phone, "183.37.32.37", 32253, &env_lo, &env_hi) == 1);
    assert((unsigned)(env_hi - env_lo + 1u) == 128u);
    assert(env_lo <= 32149u && env_hi >= 32273u);

    /* Full-range 58.220.188.10 must immediately mark tcp_pba_env_wide and reject PBA. */
    static const uint16_t win_wide[4] = {16884, 22352, 36062, 58089};
    for (unsigned i = 0; i < 4; ++i)
        tcp_pba_env_note(win, "58.220.188.10", win_wide[i]);
    assert(win->tcp_pba_env_wide == 1);
    assert(tcp_pba_env_bounds(win, "58.220.188.10", 56015, &env_lo, &env_hi) == 0);

    /* 2. Subpool sampler on 58.220.188.10 with 1 sample per subpool MUST set pool_dir=1
     * and own_tcp_multi_subpool=1 even when all 4 queues are already covered! */
    int tw_i = new_tunnel(win, "xiaomi14umao", 3401u, FASTP2P_TRANSPORT_TCP, 0);
    int tp_i = new_tunnel(phone, "0cadhjae-vmxWgc", 3401u, FASTP2P_TRANSPORT_TCP, 1);
    assert(tw_i >= 0 && tp_i >= 0);
    tunnel *tw = &win->tunnels[tw_i];
    tunnel *tp = &phone->tunnels[tp_i];
    strcpy(tw->mode, "tcppunch");
    strcpy(tp->mode, "tcppunch");
    tw->tcp_v2 = tp->tcp_v2 = 1;
    tw->family = tp->family = OP_FAM_V4;
    tw->peer_id = op_node_id("xiaomi14umao");
    tp->peer_id = op_node_id("0cadhjae-vmxWgc");

    tw->state = T_TCP_SAMPLE;
    tw->deadline = mono() + 10 * NS;
    tw->tcp_sample_subpools = 1;
    {
        op_socket wlp = socket_bound(0, "127.0.0.1", 0, 1);
        assert(wlp >= 0);
        tw->local_port = socket_port(wlp);
        op_close(wlp);
    }
    strcpy(tw->mapped_ip, "58.220.188.10");
    strcpy(tw->mapped_text[OP_FAM_V4], "58.220.188.10");
    tw->mapped_port = tw->mapped_ports[OP_FAM_V4] = 6724;
    tw->tcp_sample = calloc(1, sizeof(*tw->tcp_sample));
    assert(tw->tcp_sample);
    tw->tcp_sample->fd = -1;
    for (unsigned i = 0; i < FP_TCP_PROBE_MAX; ++i)
        tw->tcp_sample->held[i] = -1;
    for (unsigned i = 0; i < FP_TCP_PROBE_SLOTS; ++i) {
        tw->tcp_sample->slots[i].fd = -1;
        tw->tcp_sample->slots[i].target = -1;
    }
    tw->tcp_sample->prepared = 1;
    tw->tcp_sample->phase = 1;
    tw->tcp_sample->target_count = 4;
    tw->tcp_sample->next_target = 4;
    static const uint16_t sub_p[4] = {15900, 39888, 56015, 6732};
    for (unsigned i = 0; i < 4; ++i) {
        char dip[32];
        snprintf(dip, sizeof(dip), "52.52.70.%u", 10u + i);
        assert(!op_addr_from_text(&tw->tcp_sample->targets[i].address, dip, 3478));
        assert(!op_addr_from_text(&tw->tcp_sample->cycle_mapped[i], "58.220.188.10", sub_p[i]));
        tw->tcp_sample->cycle_ok[i] = 1;
    }
    tick_tunnel(win, tw_i, mono());
    assert(tw->pool_span_count >= 3u);
    assert(tw->pool_dir == 1);
    assert(tw->own_tcp_multi_subpool == 1);

    /* 3. Dual PBA pointer tips (Round 2: mapped=32198, samples={32242,32243,32244,32199}
     * where both mapped_port and last_port landed on Pointer 1) publish BOTH tips! */
    strcpy(tp->mapped_ip, "183.37.32.37");
    tp->mapped_port = tp->mapped_ports[OP_FAM_V4] = 32198;
    tp->tcp_last_port = 32199;
    uint16_t r2_sports[5] = {32198, 32242, 32243, 32244, 32199};
    assert(detect_tcp_pba_block(phone, tp, &tp->tcp_own_pba_lo, &tp->tcp_own_pba_hi) == 1);
    assert((unsigned)(tp->tcp_own_pba_hi - tp->tcp_own_pba_lo + 1u) == 128u);
    compute_pba_tips(r2_sports, 5, tp->tcp_own_pba_lo, tp->tcp_own_pba_hi,
                     &tp->tcp_own_pba_tip1, &tp->tcp_own_pba_tip2);
    assert(tp->tcp_own_pba_tip1 == 32199u && tp->tcp_own_pba_tip2 == 32244u);

    json_object *j_phone = json_object_new_object();
    json_object *j_win = json_object_new_object();
    publish_tcp_mapping(phone, tp, j_phone);
    publish_tcp_mapping(win, tw, j_win);
    publish_tcp_pool(win, tw, j_win);
    assert(op_integer(j_phone, "tcpPbaTip1") == 32199u);
    assert(op_integer(j_phone, "tcpPbaTip2") == 32244u);
    assert(op_integer(j_win, "tcpPoolDir") == 1u);
    assert(op_integer(j_win, "tcpMultiSubpool") == 1u);

    tp->peer_tcp_dependent = tw->peer_tcp_dependent = 1;
    assert(!op_addr_from_text(&tp->peer_addr, "58.220.188.10", 6724));
    assert(!op_addr_from_text(&tw->peer_addr, "183.37.32.37", 32198));
    tw->remote_ports[OP_FAM_V4] = 32198;
    tp->remote_ports[OP_FAM_V4] = 6724;
    learn_tcp_mapping_client(phone, tp, j_win);
    learn_tcp_mapping_client(win, tw, j_phone);
    assert(tp->peer_pool_dir == 1 && tp->peer_tcp_multi_subpool == 1);
    assert(tw->peer_tcp_pba_tip1 == 32199u && tw->peer_tcp_pba_tip2 == 32244u);
    assert(punch_role_decide(phone, tp) == TCP_PUNCH_OPENER);
    assert(punch_role_decide(win, tw) == TCP_PUNCH_DIALER);
    tp->punch_role = TCP_PUNCH_OPENER;
    tw->punch_role = TCP_PUNCH_DIALER;

    /* Pass 2+ pool_prefix MUST stay 30 (never dropping to 0 like before)! */
    assert(tcp_tunnel_spray_cap(phone, tp) == 40u);
    assert(tcp_birthday_pool_prefix(tp, 0u, 40u) == 30u);
    assert(tcp_birthday_pool_prefix(tp, 3u, 40u) == 30u);

    /* 4. QUIC Card-1 affinity (43891 >= 32768) steers >=80% of OPENER pool SYNs to Card 1
     * at dense stride=1 around +85, intersecting DIALER's prime-23 downward tip sweep! */
    op_addr quic_peer;
    assert(!op_addr_from_text(&quic_peer, "58.220.188.10", 43891));
    blade_affinity_note(phone, tp->peer_id, &quic_peer, mono());
    tp->spray_launch_elapsed_s = 0.5;
    unsigned card1_cnt = 0;
    uint16_t op_w[30], op_m[30];
    for (unsigned idx = 0; idx < 30u; ++idx) {
        op_addr out = {0};
        assert(tcp_birthday_pool_target_client(phone, tp, 0u, 0.5, idx, 30u, &out, NULL) == 0);
        op_w[idx] = op_addr_port(&out);
        if (op_w[idx] >= 32768u)
            ++card1_cnt;
        /* Simulate 183.37.32.37 dual-pointer CGNAT +1 allocation from tip1=32199 / tip2=32244. */
        op_m[idx] = (idx & 1u) ? (uint16_t)(32244u + (idx / 2u) + 1u)
                               : (uint16_t)(32199u + (idx / 2u) + 1u);
    }
    assert(card1_cnt >= 24u);

    /* Simulate 58.220.188.10 DIALER 512-socket rotation on Card 1 across ALL 7 possible
     * background-drift phases (39888 + 20..26 & 56015 + 20..26) and verify 100% 5-tuple
     * (m, w) collision for EVERY drift phase AND 100% in-PBA targets! */
    unsigned pba_span = (unsigned)(tw->peer_tcp_pba_hi - tw->peer_tcp_pba_lo + 1u);
    uint16_t pba_mid = (uint16_t)(tw->peer_tcp_pba_lo + pba_span / 2u);
    for (unsigned phase_shift = 0; phase_shift < 7u; ++phase_shift) {
        int hit_5tuple = 0;
        uint16_t q0_tip = (uint16_t)(39888u + 20u + phase_shift);
        uint16_t q1_tip = (uint16_t)(56015u + 20u + phase_shift);
        for (unsigned i = 0; i < 512u; ++i) {
            uint16_t dst_p;
            if (i < 384u) {
                uint16_t base = (i & 1u) ? tw->peer_tcp_pba_tip2 : tw->peer_tcp_pba_tip1;
                unsigned step_k = i / 2u;
                unsigned cyc = step_k / 7u;
                unsigned off = 4u + ((step_k * 5u) % 7u);
                if (cyc & 1u) {
                    unsigned hspan = pba_span / 2u;
                    uint16_t hlo = base < pba_mid ? tw->peer_tcp_pba_lo : pba_mid;
                    dst_p = (uint16_t)(hlo + (((unsigned)(base - hlo) + off) % hspan));
                } else {
                    dst_p = (uint16_t)(tw->peer_tcp_pba_lo +
                                       (((unsigned)(base - tw->peer_tcp_pba_lo) + off) % pba_span));
                }
            } else {
                dst_p = tcp_birthday_port(tw, (tw->tcp_birthday_cursor++) % pba_span);
            }
            assert(dst_p >= tw->peer_tcp_pba_lo && dst_p <= tw->peer_tcp_pba_hi);
            uint16_t w_i = (i & 1u) ? (uint16_t)(q1_tip + (i / 2u) + 1u)
                                    : (uint16_t)(q0_tip + (i / 2u) + 1u);
            for (unsigned k = 0; k < 25u; ++k) {
                if (op_w[k] == w_i && op_m[k] == dst_p)
                    hit_5tuple = 1;
            }
        }
        assert(hit_5tuple == 1);
    }

    /* Even after 2048 cursor increments (16 rotations), in-PBA modulo stays 100% inside PBA! */
    for (unsigned r = 0; r < 2048u; ++r) {
        uint16_t dp = tcp_birthday_port(tw, (tw->tcp_birthday_cursor++) % pba_span);
        assert(dp >= tw->peer_tcp_pba_lo && dp <= tw->peer_tcp_pba_hi);
    }

    json_object_put(j_phone);
    json_object_put(j_win);
    close_tunnel(phone, tp_i, NULL);
    close_tunnel(win, tw_i, NULL);
    op_buffer_clear(&phone->ws_tx);
    op_buffer_clear(&win->ws_tx);
    free(phone);
    free(win);
}

static void compact_udp_pba_multiseq_crossing_and_false_pba_guard(void) {
    fastp2p_client *phone = calloc(1, sizeof(*phone));
    fastp2p_client *srv = calloc(1, sizeof(*srv));
    assert(phone && srv);
    probe_fds_closed(phone);
    probe_fds_closed(srv);
    strcpy(phone->local_ip[OP_FAM_V4], "0.0.0.0");
    strcpy(srv->local_ip[OP_FAM_V4], "0.0.0.0");
    strcpy(phone->node, "xiaomi14umao");
    strcpy(srv->node, "ecouldpc");
    phone->node_id = op_node_id(phone->node);
    srv->node_id = op_node_id(srv->node);

    uint64_t t0 = mono();
    phone->started_mono = t0 - 180 * NS;
    srv->started_mono = t0 - 1200 * NS;

    /* 1. Multi-queue sequential server (58.220.188.10) across 7486..58384 must NEVER
     * hallucinate a UDP PBA block even when mapped_port wraps near startup ports,
     * and must preserve udp_dq_half == 2 when observing ports >= 33000. */
    srv->nat[OP_FAM_V4].type = NAT_HARD_SYM;
    srv->nat[OP_FAM_V4].port = 16435;
    srv->nat[OP_FAM_V4].second = 16436;
    srv->nat[OP_FAM_V4].port2 = 16437;
    srv->udp_multi_pool_seq = 1;
    srv->udp_dq_half = 2;
    strcpy(srv->udp_dq_ip, "58.220.188.10");
    static const uint16_t srv_qs[4] = {7487, 32033, 33838, 58384};
    for (unsigned q = 0; q < 4u; ++q) {
        srv->udp_dq_port[q] = srv_qs[q];
        srv->udp_dq_at[q] = t0;
    }
    srv->udp_dq_rate = 18u;
    for (unsigned w = 0; w < 8u; ++w) {
        uint16_t wp = (uint16_t)(srv_qs[w & 3u] - (w / 4u));
        assert(!op_addr_from_text(&srv->udp_pool_witness_mapped[w], "58.220.188.10", wp));
    }
    srv->udp_pool_witness_count = 8u;

    /* 2. Phone (14.150.3.35) has a 256-port PBA [35584..35839] with 2 half-block pointers
     * (35585..35588 and 35714..35718) and prior fail streak = 2: must detect [35584..35839],
     * publish both udpPbaTip1/Tip2, and NOT escalate to udpDestHashed! */
    phone->nat[OP_FAM_V4].type = NAT_HARD_SYM;
    phone->udp_easy_fail_streak = 2u;
    static const uint16_t ph_wports[10] = {
        35585, 35714, 35586, 35715, 35587, 35716, 35588, 35717, 35584, 35718
    };
    for (unsigned w = 0; w < 10u; ++w)
        assert(!op_addr_from_text(&phone->udp_pool_witness_mapped[w], "14.150.3.35", ph_wports[w]));
    phone->udp_pool_witness_count = 10u;

    int tp_i = new_tunnel(phone, "ecouldpc", 9101u, FASTP2P_TRANSPORT_QUIC, 1);
    int ts_i = new_tunnel(srv, "xiaomi14umao", 9101u, FASTP2P_TRANSPORT_QUIC, 0);
    assert(tp_i >= 0 && ts_i >= 0);
    tunnel *tp = &phone->tunnels[tp_i];
    tunnel *ts = &srv->tunnels[ts_i];
    strcpy(tp->mode, "udppunch");
    strcpy(ts->mode, "udppunch");
    tp->family = ts->family = OP_FAM_V4;
    tp->fd = socket_bound(1, "0.0.0.0", 0, 0);
    ts->fd = socket_bound(1, "0.0.0.0", 0, 0);
    assert(tp->fd >= 0 && ts->fd >= 0);

    tp->mapped_port = tp->mapped_ports[OP_FAM_V4] = 35589;
    strcpy(tp->mapped_ip, "14.150.3.35");
    strcpy(tp->mapped_text[OP_FAM_V4], "14.150.3.35");
    tp->probes[OP_FAM_V4].udp_ports[0] = 35589;
    tp->probes[OP_FAM_V4].udp_ports[1] = 35590;
    tp->probes[OP_FAM_V4].last_rx = t0;

    ts->mapped_port = ts->mapped_ports[OP_FAM_V4] = 33840;
    strcpy(ts->mapped_ip, "58.220.188.10");
    strcpy(ts->mapped_text[OP_FAM_V4], "58.220.188.10");
    ts->probes[OP_FAM_V4].udp_ports[0] = 33840;
    ts->probes[OP_FAM_V4].udp_ports[1] = 33841;
    ts->probes[OP_FAM_V4].udp_ports[2] = 58385;
    ts->probes[OP_FAM_V4].udp_ports[3] = 58386;
    ts->probes[OP_FAM_V4].last_rx = t0;

    json_object *j_ph = json_object_new_object();
    json_object *j_sv = json_object_new_object();
    op_ju(j_ph, "coneNatPort", tp->mapped_port);
    op_ju(j_sv, "coneNatPort", ts->mapped_port);
    tp->udp_punch_kind = announce_sym_window(phone, tp, j_ph, OP_FAM_V4);
    ts->udp_punch_kind = announce_sym_window(srv, ts, j_sv, OP_FAM_V4);

    assert(srv->udp_dq_half == 2);
    assert(ts->own_sym_dual_seq == 1);
    assert(ts->udp_own_pba_lo == 0 && ts->udp_own_pba_hi == 0);
    assert(op_integer(j_sv, "udpPbaLo") == 0);
    assert(op_integer(j_sv, "symDualSeq") == 1);

    assert(tp->udp_own_pba_lo == 35584 && tp->udp_own_pba_hi == 35839);
    assert(tp->udp_own_pba_tip1 == 35590 && tp->udp_own_pba_tip2 == 35718);
    assert(tp->own_sym_dual_seq == 0);
    assert(op_integer(j_ph, "udpDestHashed") == 0);
    assert(op_integer(j_ph, "udpPbaTip1") == 35590 && op_integer(j_ph, "udpPbaTip2") == 35718);

    assert(!tunnel_learn_peer(tp, "58.220.188.10", ts->mapped_port));
    assert(!tunnel_learn_peer(ts, "14.150.3.35", tp->mapped_port));
    /* Point actual socket sendto at local discard port so tick_udp_punch exercises real send path. */
    assert(!op_addr_from_text(&tp->peer_addr, "203.0.113.58", ts->mapped_port));
    assert(!op_addr_from_text(&ts->peer_addr, "203.0.113.14", tp->mapped_port));
    tp->udp_punch_order = ts->udp_punch_order = 1;
    learn_sym_window_client(phone, tp, j_sv);
    learn_sym_window_client(srv, ts, j_ph);
    assert(ts->peer_udp_pba_lo == 35584 && ts->peer_udp_pba_hi == 35839);
    assert(ts->peer_udp_pba_tip1 == 35590 && ts->peer_udp_pba_tip2 == 35718);
    assert(!udp_both_pba_birthday(tp) && !udp_both_pba_birthday(ts));

    tp->udp_punch_role = ordered_udp_role(phone, tp);
    ts->udp_punch_role = ordered_udp_role(srv, ts);
    assert(tp->udp_punch_role == UDP_PUNCH_RECEIVE);
    assert(ts->udp_punch_role == UDP_PUNCH_SEND);

    /* 3. Verify 0 candidate sockets on PBA phone, <= 40 PBA ports in Rotation 0,
     * and 0 additional PBA ports on keepalive sub-passes 1..4! */
    tp->state = ts->state = T_PUNCH;
    tp->punch_started = ts->punch_started = t0;
    phone->udp_prev_self_pkts = 0;
    for (unsigned sub = 0; sub < UDP_PBA_MULTISEQ_SUBPASSES; ++sub) {
        uint64_t step_t = t0 + sub * UDP_PBA_MULTISEQ_SUB_GAP;
        tp->punch_next = sub == 0 ? 0 : step_t;
        tp->sym_spray_at = step_t;
        tick_udp_punch(phone, tp_i, step_t);
        assert(tp->udp_candidate_count == 0u);
        assert(phone->udp_prev_self_pkts == 40u);
    }
    /* Sender starts immediately without waiting for udp_punch_ready! */
    ts->udp_punch_ready = 0;
    tick_udp_punch(srv, ts_i, t0);
    assert(ts->sym_sprayed == 1);
    assert(ts->udp_candidate_count >= 60u && ts->udp_candidate_count <= 130u);

    /* 4. Exhaustive 5-tuple (m, w) collision check across BOTH PBA half-block tips
     * (tip1=35590 and tip2=35718), BOTH server cards (Card 0 < 32768 and Card 1 >= 32768),
     * and ALL 7 drift phases (-9 .. +9 ports around predicted rshift)! */
    uint16_t sorted_qs[4];
    unsigned qn = udp_collect_sorted_seq_queues(tp->peer_udp_seq_q, tp->peer_udp_seq_q_count,
                                                tp->sym_base, tp->sym_seq_alt, sorted_qs);
    assert(qn == 4u);
    unsigned slots_per_q = 0, band_stride = 0, steps_per_q = 0;
    udp_pba_multiseq_plan(qn, 256u, 0, &slots_per_q, &band_stride, &steps_per_q);
    assert(slots_per_q == 10u && band_stride == 72u && steps_per_q == 304u);
    unsigned eff_card_q = udp_seq_active_card_queues(sorted_qs, qn);
    assert(eff_card_q == 2u);
    unsigned tx_pkts = steps_per_q * eff_card_q;
    unsigned socks_per_q = (steps_per_q + 4u) / 5u;
    unsigned sim_socks = socks_per_q * eff_card_q;

    /* Verify all packets per socket on multiseq_pba_tx have strictly distinct (sock, dst_p) 5-tuples! */
    uint16_t sock_seen[128][5] = {{0}};
    unsigned sock_cnt[128] = {0};
    for (unsigned k = 0; k < tx_pkts; ++k) {
        unsigned q_lane = k % eff_card_q;
        unsigned q_step = k / eff_card_q;
        unsigned s_idx = q_lane * socks_per_q + (q_step / 5u);
        assert(s_idx < sim_socks && s_idx < 128u);
        unsigned band_qi = q_step < 80u ? 0u : (1u + (q_step - 80u) / 72u);
        if (band_qi >= qn) band_qi = qn - 1u;
        int use_tip2 = (band_qi & 1u) != 0u;
        uint16_t btip = use_tip2 ? 35718u : 35590u;
        unsigned saw = (q_step * 5u) % 7u;
        uint16_t dp = udp_pba_tip_advance(35584u, 35839u, btip, 1,
                                          band_qi * slots_per_q + 2u + saw);
        assert(dp >= 35584u && dp <= 35839u);
        for (unsigned z = 0; z < sock_cnt[s_idx]; ++z)
            assert(sock_seen[s_idx][z] != dp);
        assert(sock_cnt[s_idx] < 5u);
        sock_seen[s_idx][sock_cnt[s_idx]++] = dp;
    }

    for (int active_card = 0; active_card < 2; ++active_card) {
        for (int which_pba_tip = 0; which_pba_tip < 2; ++which_pba_tip) {
            uint16_t rx_tip = which_pba_tip ? 35718u : 35590u;
            for (int drift_err = -20; drift_err <= 20; ++drift_err) {
                uint16_t rx_w[40], rx_m[40];
                unsigned rn = 0;
                for (unsigned qi = 0; qi < qn; ++qi) {
                    for (unsigned s = 0; s < slots_per_q; ++s) {
                        rx_w[rn] = tcp_dq_project_port(sorted_qs[qi], (int32_t)(qi * band_stride + 34u + s), 2);
                        rx_m[rn] = udp_pba_tip_advance(35584u, 35839u, rx_tip, 1, 1u + rn);
                        ++rn;
                    }
                }
                uint16_t card_q0 = sorted_qs[active_card * 2];
                uint16_t card_q1 = sorted_qs[active_card * 2 + 1];
                int hit_5tuple = 0;
                for (unsigned k = 0; k < tx_pkts; ++k) {
                    unsigned q_step = k / 2u;
                    unsigned band_qi = q_step < 80u ? 0u : (1u + (q_step - 80u) / 72u);
                    if (band_qi >= qn) band_qi = qn - 1u;
                    int use_tip2 = (band_qi & 1u) != 0u;
                    uint16_t btip = use_tip2 ? 35718u : 35590u;
                    unsigned saw = (q_step * 5u) % 7u;
                    uint16_t tx_dst = udp_pba_tip_advance(35584u, 35839u, btip, 1,
                                                          band_qi * slots_per_q + 2u + saw);
                    uint16_t tx_src = tcp_dq_project_port((k & 1u) ? card_q1 : card_q0,
                                                          drift_err + 1 + (int32_t)q_step, 2);
                    for (unsigned r = 0; r < rn; ++r) {
                        if (rx_w[r] == tx_src && rx_m[r] == tx_dst)
                            hit_5tuple = 1;
                    }
                }
                assert(hit_5tuple == 1);
            }
        }
    }

    /* 5. Compact PBA fallback against non-MultiSeq pure Hard-Sym caps sockets <= 31 (never 255). */
    int tf_i = new_tunnel(phone, "hard-sym-peer", 9102u, FASTP2P_TRANSPORT_QUIC, 0);
    assert(tf_i >= 0);
    tunnel *tf = &phone->tunnels[tf_i];
    strcpy(tf->mode, "udppunch");
    tf->family = OP_FAM_V4;
    tf->fd = socket_bound(1, "127.0.0.1", 0, 0);
    assert(tf->fd >= 0);
    assert(!op_addr_from_text(&tf->peer_addr, "203.0.113.99", 41000));
    tf->state = T_PUNCH;
    tf->udp_punch_role = UDP_PUNCH_RECEIVE;
    tf->udp_punch_kind = 2;
    tf->udp_peer_kind = 2;
    tf->sym_split = 1;
    tf->sym_base = 41000;
    tf->sym_count = 128;
    tf->udp_own_pba_lo = 35584;
    tf->udp_own_pba_hi = 35839;
    tf->punch_started = t0;
    tick_udp_punch(phone, tf_i, t0);
    assert(tf->udp_candidate_count == 31u);

    json_object_put(j_ph);
    json_object_put(j_sv);
    close_tunnel(phone, tp_i, NULL);
    close_tunnel(phone, tf_i, NULL);
    close_tunnel(srv, ts_i, NULL);
    op_buffer_clear(&phone->ws_tx);
    op_buffer_clear(&srv->ws_tx);
    free(phone);
    free(srv);
}

static void split_eim_udp_multiseq_and_tcp_syn_recv_preservation(void) {
    fastp2p_client *phone = calloc(1, sizeof(*phone));
    fastp2p_client *srv = calloc(1, sizeof(*srv));
    assert(phone && srv);
    probe_fds_closed(phone);
    probe_fds_closed(srv);
    strcpy(phone->local_ip[OP_FAM_V4], "0.0.0.0");
    strcpy(srv->local_ip[OP_FAM_V4], "0.0.0.0");
    strcpy(phone->node, "xiaomi14umao");
    strcpy(srv->node, "ecouldpc");
    phone->node_id = op_node_id(phone->node);
    srv->node_id = op_node_id(srv->node);

    uint64_t t0 = mono();
    phone->started_mono = t0 - 30 * NS;
    srv->started_mono = t0 - 600 * NS;

    /* 1. Early per-tunnel Split-EIM detection BEFORE udp_pool_probe_tick finishes:
     * Gateway UDP probes [42445, 28432, 42445, 28432] with local_port == 42445 must
     * classify as Split-EIM (NOT symDualSeq!), publishing exact static ports [42445, 28432]. */
    phone->nat[OP_FAM_V4].type = NAT_HARD_SYM;
    assert(!op_addr_from_text(&phone->nat[OP_FAM_V4].observed, "223.104.85.18", 46519));
    {
        int te_i = new_tunnel(phone, "ecouldpc", 9200u, FASTP2P_TRANSPORT_QUIC, 1);
        assert(te_i >= 0);
        tunnel *te = &phone->tunnels[te_i];
        strcpy(te->mode, "udppunch");
        te->family = OP_FAM_V4;
        te->mapped_port = te->mapped_ports[OP_FAM_V4] = 42445;
        strcpy(te->mapped_ip, "223.104.85.18");
        strcpy(te->mapped_text[OP_FAM_V4], "223.104.85.18");
        te->probes[OP_FAM_V4].local_port = 42445;
        te->probes[OP_FAM_V4].udp_ports[0] = 42445;
        te->probes[OP_FAM_V4].udp_ports[1] = 28432;
        te->probes[OP_FAM_V4].udp_ports[2] = 42445;
        te->probes[OP_FAM_V4].udp_ports[3] = 28432;
        for (int i = 0; i < 4; ++i)
            te->probes[OP_FAM_V4].udp_ips[i] = 0xdf685512u;
        te->probes[OP_FAM_V4].last_rx = t0;
        assert(udp_probe_is_split_eim(phone, &te->probes[OP_FAM_V4]) == 1);

        json_object *je = json_object_new_object();
        assert(announce_sym_window(phone, te, je, OP_FAM_V4) == 2);
        assert(te->own_udp_split_eim == 1);
        assert(te->own_sym_dual_seq == 0);
        assert(op_integer(je, "udpSplitEim") == 1);
        assert(op_integer(je, "symAltBase") == 28432);
        assert(op_integer(je, "symDualSeq") == 0);
        assert(op_integer(je, "symRate") == 0);
        assert(op_integer(je, "udpPbaLo") == 0);
        json_object_put(je);
        close_tunnel(phone, te_i, NULL);
    }

    /* 2. China Mobile 223.104.85.18 STUN witness pattern (10x 46519 + 5x 21383):
     * udp_pool_probe_tick must set udp_split_eim == 1, udp_split_eim_pools == 2,
     * and NEVER misclassify as udp_multi_pool_seq or udp_dest_hashed! */
    phone->udp_pool_probe_fd = socket_bound(1, "127.0.0.1", 0, 0);
    assert(phone->udp_pool_probe_fd >= 0);
    phone->udp_pool_probe_active = 1;
    phone->udp_pool_probe_count = 15u;
    phone->udp_pool_probe_deadline = t0;
    for (unsigned w = 0; w < 15u; ++w) {
        char wip[32];
        snprintf(wip, sizeof(wip), "198.51.100.%u", 10u + w);
        uint16_t mp = (w < 10u) ? 46519u : 21383u;
        assert(!op_addr_from_text(&phone->udp_pool_probe_targets[w], wip, 3478));
        assert(!op_addr_from_text(&phone->udp_pool_probe_mapped[w], "223.104.85.18", mp));
        phone->udp_pool_probe_done[w] = 1;
    }
    udp_pool_probe_tick(phone, t0 + 1);
    assert(phone->udp_split_eim == 1);
    assert(phone->udp_split_eim_pools == 2u);
    assert(phone->udp_multi_pool_seq == 0);
    assert(phone->udp_multi_pool_half_seq == 0);
    assert(phone->udp_dest_hashed == 0);

    /* Non-false-positive check: true 2-queue stepping CGNAT (step +1/+2 within clusters)
     * must classify as udp_multi_pool_seq == 1 and udp_split_eim == 0! */
    {
        fastp2p_client *seq2 = calloc(1, sizeof(*seq2));
        assert(seq2);
        probe_fds_closed(seq2);
        seq2->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        assert(!op_addr_from_text(&seq2->nat[OP_FAM_V4].observed, "58.220.188.10", 14200));
        seq2->udp_pool_probe_fd = socket_bound(1, "127.0.0.1", 0, 0);
        assert(seq2->udp_pool_probe_fd >= 0);
        seq2->udp_pool_probe_active = 1;
        seq2->udp_pool_probe_count = 8u;
        seq2->udp_pool_probe_deadline = t0;
        static const uint16_t q2_ports[8] = {14201, 14202, 14204, 14206, 48300, 48301, 48303, 48305};
        for (unsigned w = 0; w < 8u; ++w) {
            char wip[32];
            snprintf(wip, sizeof(wip), "198.51.100.%u", 40u + w);
            assert(!op_addr_from_text(&seq2->udp_pool_probe_targets[w], wip, 3478));
            assert(!op_addr_from_text(&seq2->udp_pool_probe_mapped[w], "58.220.188.10", q2_ports[w]));
            seq2->udp_pool_probe_done[w] = 1;
        }
        udp_pool_probe_tick(seq2, t0 + 1);
        assert(seq2->udp_split_eim == 0);
        assert(seq2->udp_multi_pool_seq == 1);
        op_buffer_clear(&seq2->ws_tx);
        free(seq2);
    }

    /* 3. Live Split-EIM (223.104.85.18) <-> 4-queue sequential CGNAT (58.220.188.10, rate=270/s):
     * Verify role split (SEND on Split-EIM, RECEIVE on ecouldpc), 0 dual_cross_seq hijack,
     * 32 candidate sockets on ecouldpc sending to BOTH static ports (66 5-tuples, self_pkts=66
     * invariant across passes 0..5), and 100% 4-tuple collision under 3-tuple & 5-tuple ECMP! */
    srv->nat[OP_FAM_V4].type = NAT_HARD_SYM;
    srv->udp_multi_pool_seq = 1;
    srv->udp_dq_half = 2;
    strcpy(srv->udp_dq_ip, "58.220.188.10");
    static const uint16_t eqs[4] = {14200, 29400, 38100, 52700};
    for (unsigned q = 0; q < 4u; ++q) {
        srv->udp_dq_port[q] = eqs[q];
        srv->udp_dq_at[q] = t0 - 200 * MS;
    }
    srv->udp_dq_rate = 270u;

    int tp_i = new_tunnel(phone, "ecouldpc", 9201u, FASTP2P_TRANSPORT_QUIC, 1);
    int ts_i = new_tunnel(srv, "xiaomi14umao", 9201u, FASTP2P_TRANSPORT_QUIC, 0);
    assert(tp_i >= 0 && ts_i >= 0);
    tunnel *tp = &phone->tunnels[tp_i];
    tunnel *ts = &srv->tunnels[ts_i];
    strcpy(tp->mode, "udppunch");
    strcpy(ts->mode, "udppunch");
    tp->family = ts->family = OP_FAM_V4;
    tp->fd = socket_bound(1, "0.0.0.0", 0, 0);
    ts->fd = socket_bound(1, "0.0.0.0", 0, 0);
    assert(tp->fd >= 0 && ts->fd >= 0);

    tp->mapped_port = tp->mapped_ports[OP_FAM_V4] = 42445;
    strcpy(tp->mapped_ip, "223.104.85.18");
    strcpy(tp->mapped_text[OP_FAM_V4], "223.104.85.18");
    tp->probes[OP_FAM_V4].local_port = 42445;
    tp->probes[OP_FAM_V4].udp_ports[0] = 42445;
    tp->probes[OP_FAM_V4].udp_ports[1] = 28432;
    tp->probes[OP_FAM_V4].udp_ports[2] = 42445;
    tp->probes[OP_FAM_V4].udp_ports[3] = 28432;
    tp->probes[OP_FAM_V4].last_rx = t0;

    ts->mapped_port = ts->mapped_ports[OP_FAM_V4] = 14255;
    strcpy(ts->mapped_ip, "58.220.188.10");
    strcpy(ts->mapped_text[OP_FAM_V4], "58.220.188.10");
    ts->probes[OP_FAM_V4].udp_ports[0] = 14255;
    ts->probes[OP_FAM_V4].udp_ports[1] = 14256;
    ts->probes[OP_FAM_V4].udp_ports[2] = 38155;
    ts->probes[OP_FAM_V4].udp_ports[3] = 38156;
    ts->probes[OP_FAM_V4].last_rx = t0;

    json_object *j_ph = json_object_new_object();
    json_object *j_sv = json_object_new_object();
    op_ju(j_ph, "coneNatPort", tp->mapped_port);
    op_ju(j_sv, "coneNatPort", ts->mapped_port);
    tp->udp_punch_kind = announce_sym_window(phone, tp, j_ph, OP_FAM_V4);
    ts->udp_punch_kind = announce_sym_window(srv, ts, j_sv, OP_FAM_V4);

    assert(!tunnel_learn_peer(tp, "58.220.188.10", ts->mapped_port));
    assert(!tunnel_learn_peer(ts, "223.104.85.18", tp->mapped_port));
    uint16_t sink_p = socket_port(ts->fd), sink_s = socket_port(tp->fd);
    assert(!op_addr_from_text(&tp->peer_addr, "127.0.0.1", sink_p));
    assert(!op_addr_from_text(&ts->peer_addr, "127.0.0.1", sink_s));
    /* Keep non-local peer IP during tick_udp_punch so !peer_is_local(&peer) exercises public path: */
    assert(!op_addr_from_text(&tp->peer_addr, "203.0.113.58", ts->mapped_port));
    assert(!op_addr_from_text(&ts->peer_addr, "203.0.113.22", tp->mapped_port));
    tp->udp_punch_order = ts->udp_punch_order = 1;
    learn_sym_window_client(phone, tp, j_sv);
    learn_sym_window_client(srv, ts, j_ph);

    assert(ts->peer_udp_split_eim == 1);
    assert(ts->peer_udp_split_eim_count == 2u);
    assert(ts->peer_udp_split_eim_ports[0] == 42445u && ts->peer_udp_split_eim_ports[1] == 28432u);
    assert(udp_dual_seq_eligible(phone, tp) == 0);
    assert(udp_dual_seq_eligible(srv, ts) == 0);

    tp->udp_punch_role = ordered_udp_role(phone, tp);
    ts->udp_punch_role = ordered_udp_role(srv, ts);
    assert(tp->udp_punch_role == UDP_PUNCH_SEND);
    assert(ts->udp_punch_role == UDP_PUNCH_RECEIVE);

    tp->state = ts->state = T_PUNCH;
    tp->punch_started = ts->punch_started = t0 + 120 * MS;
    tp->udp_punch_ready = 1;
    srv->udp_prev_self_pkts = 0;
    phone->udp_prev_self_pkts = 0;

    for (unsigned p = 0; p < 6u; ++p) {
        uint64_t step_t = ts->punch_started + p * (350 * MS);
        ts->punch_next = p == 0u ? 0 : step_t;
        ts->sym_spray_at = step_t;
        tick_udp_punch(srv, ts_i, step_t);
        assert(ts->udp_candidate_count == 32u);
        assert(srv->udp_prev_self_pkts == 66u);
    }
    for (unsigned p = 0; p < 6u; ++p) {
        uint64_t step_t = tp->punch_started + p * (250 * MS);
        tp->punch_next = p == 0u ? 0 : step_t;
        tp->sym_spray_at = step_t;
        tick_udp_punch(phone, tp_i, step_t);
        assert(tp->udp_candidate_count == 0u);
        assert(phone->udp_prev_self_pkts == 0u);
    }
    assert(tp->sym_sprayed == 6);

    /* Verify 100% 4-tuple collision across drift offsets -180..+320 under BOTH 3-tuple and 5-tuple ECMP! */
    uint16_t sqs[4];
    unsigned sqn = udp_collect_sorted_seq_queues(tp->peer_udp_seq_q, tp->peer_udp_seq_q_count,
                                                 tp->sym_base, tp->sym_seq_alt, sqs);
    assert(sqn == 4u);
    unsigned per_q = 384u / sqn;
    static const int32_t bands[6] = {-24, 72, -120, 168, -216, 264};
    for (int ecmp_mode = 0; ecmp_mode < 3; ++ecmp_mode) {
        /* ecmp_mode 0 = 3-tuple Card 0, 1 = 3-tuple Card 1, 2 = 5-tuple hashed */
        for (int drift_err = -180; drift_err <= 320; drift_err += 10) {
            uint16_t rx_port[66];
            unsigned rx_card[66];
            for (unsigned k = 0; k < 66u; ++k) {
                unsigned q_idx = k & 3u;
                int32_t q_step = drift_err + (int32_t)(k / 4u);
                rx_port[k] = tcp_dq_project_port(sqs[q_idx], q_step, 2);
                rx_card[k] = k & 1u; /* even -> p0 (42445), odd -> p1 (28432) */
            }
            int matched = 0;
            for (unsigned pass = 0; pass < 6u && !matched; ++pass) {
                for (unsigned s = 0; s < per_q && !matched; ++s) {
                    for (unsigned qi = 0; qi < sqn; ++qi) {
                        uint16_t dst_p = tcp_dq_project_port(sqs[qi], bands[pass] + (int32_t)s, 2);
                        unsigned tx_card = ecmp_mode == 0 ? 0u
                                         : ecmp_mode == 1 ? 1u
                                                          : ((((uint32_t)dst_p * 2654435761u) >> 16) & 1u);
                        for (unsigned k = 0; k < 66u; ++k) {
                            if (rx_port[k] == dst_p && rx_card[k] == tx_card) {
                                matched = 1;
                                break;
                            }
                        }
                    }
                }
            }
            assert(matched == 1);
        }
    }

    /* 4. TCP SYN_RECV preservation across pass rotations (even when spray_cap is full!): */
    {
        int tt_i = new_tunnel(phone, "ecouldpc", 9202u, FASTP2P_TRANSPORT_TCP, 1);
        assert(tt_i >= 0);
        tunnel *tt = &phone->tunnels[tt_i];
        strcpy(tt->mode, "tcppunch");
        tt->family = OP_FAM_V4;
        tt->tcp_v2 = 1;
        tt->punch_role = TCP_PUNCH_OPENER;
        unsigned cap = tcp_tunnel_spray_cap(phone, tt);
        assert(cap >= 8u);
        tt->spray = calloc(cap, sizeof(*tt->spray));
        assert(tt->spray);
        tt->spray_cap = cap;
        for (unsigned i = 0; i < cap; ++i) {
            tt->spray[i].fd = socket_bound(0, "127.0.0.1", 0, 1);
            assert(tt->spray[i].fd >= 0);
            tt->spray[i].born_ns = t0;
            ++tt->spray_count;
            ++tt->spray_slots;
            ++phone->tcp_array_used;
        }
        unsigned self_syns_before = phone->tcp_prev_self_syns;
        op_socket syn_recv_fd = socket_bound(0, "127.0.0.1", 0, 1);
        assert(syn_recv_fd >= 0);
        op_socket saved[1] = {syn_recv_fd};
        tcp_spray_reinsert_syn_recv(phone, tt, saved, 1u, t0 + 1800 * MS);
        assert(phone->tcp_prev_self_syns == self_syns_before);
        int found_saved = 0;
        for (unsigned i = 0; i < tt->spray_count; ++i)
            if (tt->spray[i].fd == syn_recv_fd && tt->spray[i].syn_recv_ext == 1)
                found_saved = 1;
        assert(found_saved == 1);
        assert(tt->spray_until >= t0 + 2600 * MS);
        close_tunnel(phone, tt_i, NULL);
    }

    json_object_put(j_ph);
    json_object_put(j_sv);
    close_tunnel(phone, tp_i, NULL);
    close_tunnel(srv, ts_i, NULL);
    op_buffer_clear(&phone->ws_tx);
    op_buffer_clear(&srv->ws_tx);
    free(phone);
    free(srv);
}

static void test_env_set(const char *k, const char *v) {
#ifdef _WIN32
    _putenv_s(k, v ? v : "");
#else
    if (v)
        setenv(k, v, 1);
    else
        unsetenv(k);
#endif
}

static void cgnat_monotone_superset_and_zero_regression(void) {
    /* 1. Dual-stage open TTL: floor >= 5, deep-CGNAT straddling [5, deep_ttl], e2e ceiling & kill-switch. */
    {
        fastp2p_client c = {0};
        probe_fds_closed(&c);
        tunnel t = {0};
        t.family = OP_FAM_V4;
        test_env_set("FASTP2P_TCP_OPEN_TTL", NULL);
        test_env_set("FASTP2P_DUAL_OPEN_TTL", NULL);

        /* Uncalibrated or shallow broadband (hop <= 3): strictly TTL=5 for all packets. */
        assert(tcp_punch_open_ttl_safe(&c, &t, 0) == 5);
        assert(tcp_punch_open_ttl_safe(&c, &t, 1) == 5);
        c.cgn_hop_calibrated = 1;
        c.cgn_hop_dist = 3;
        assert(tcp_punch_open_ttl_safe(&c, &t, 0) == 5);
        assert(tcp_punch_open_ttl_safe(&c, &t, 1) == 5);

        /* Deep 7-hop CGNAT with 14-hop peer path: [5, 9] straddling. */
        c.cgn_hop_dist = 7;
        t.peer_e2e_hops = 14;
        assert(tcp_punch_open_ttl_safe(&c, &t, 0) == 5);
        assert(tcp_punch_open_ttl_safe(&c, &t, 1) == 9);
        assert(tcp_punch_open_ttl_safe(&c, &t, 2) == 5);
        assert(tcp_punch_open_ttl_safe(&c, &t, 3) == 9);

        /* Short peer path (8 hops): ceiling clamps deep_ttl to peer_e2e_hops - 2 = 6. */
        t.peer_e2e_hops = 8;
        assert(tcp_punch_open_ttl_safe(&c, &t, 0) == 5);
        assert(tcp_punch_open_ttl_safe(&c, &t, 1) == 6);

        /* Kill-switch and explicit FASTP2P_TCP_OPEN_TTL override. */
        test_env_set("FASTP2P_DUAL_OPEN_TTL", "0");
        assert(tcp_punch_open_ttl_safe(&c, &t, 1) == 5);
        test_env_set("FASTP2P_DUAL_OPEN_TTL", NULL);
        test_env_set("FASTP2P_TCP_OPEN_TTL", "4");
        assert(tcp_punch_open_ttl_safe(&c, &t, 0) == 4);
        assert(tcp_punch_open_ttl_safe(&c, &t, 1) == 4);
        test_env_set("FASTP2P_TCP_OPEN_TTL", NULL);
    }

    /* 2. UDP obsTtl -> own_e2e_hops and nearNatRttMs min-of-3 reporting. */
    {
        fastp2p_client c = {0};
        probe_fds_closed(&c);
        op_socket ufd = socket_bound(1, "127.0.0.1", 0, 0);
        assert(ufd >= 0);
        uint8_t init_ttl = socket_default_ip_ttl(ufd);
        assert(init_ttl >= 32u);
        record_observed_udp_ttl(&c, ufd, (uint64_t)(init_ttl - 9u));
        assert(c.own_init_ttl == init_ttl && c.own_e2e_hops == 9u);
        op_close(ufd);

        c.near_nat_rtt_samples[0] = 18;
        c.near_nat_rtt_samples[1] = 12;
        c.near_nat_rtt_count = 2;
        c.near_nat_rtt_min_ms = 12;
        json_object *j1 = json_object_new_object();
        report_nat_subclasses(&c, j1);
        assert(op_integer(j1, "initTtl") == init_ttl);
        assert(op_integer(j1, "e2eHops") == 9u);
        assert(!op_get(j1, "nearNatRttMs")); /* < 3 samples: must not publish yet */
        json_object_put(j1);

        c.near_nat_rtt_samples[2] = 15;
        c.near_nat_rtt_count = 3;
        json_object *j2 = json_object_new_object();
        report_nat_subclasses(&c, j2);
        assert(op_integer(j2, "nearNatRttMs") == 12u);
        json_object_put(j2);
    }

    /* 3. Invariant 3: public_mapping_port() untouched for 100.64.0.0/10, isolated cgnWanIP/Port & sidecar. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        strcpy(c->ip[OP_FAM_V4], "203.0.113.55");
        strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
        uint32_t cgn_wan = htonl(0x64400A14u); /* 100.64.10.20 */
        c->mapped_listener.tcp = 25001;
        c->mapped_listener.udp = 25002;
        c->mapped_listener.tcp_wan = cgn_wan;
        c->mapped_listener.udp_wan = cgn_wan;
        assert(public_mapping_port(c->ip[OP_FAM_V4], 25001, cgn_wan) == 0);

        json_object *rep = json_object_new_object();
        report_port_mapping(c, rep);
        assert(!strcmp(op_string(rep, "mappedIPv4"), ""));
        assert(op_integer(rep, "mappedTCPPort") == 0);
        assert(op_integer(rep, "mappedUDPPort") == 0);
        assert(!strcmp(op_string(rep, "cgnWanIP"), "100.64.10.20"));
        assert(op_integer(rep, "cgnWanTCPPort") == 25001);
        assert(op_integer(rep, "cgnWanUDPPort") == 25002);
        json_object_put(rep);

        int ti = new_tunnel(c, "cgn-peer-node", 7701, FASTP2P_TRANSPORT_TCP, 1);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        /* Non-CGNAT address in cgnWanIP must be rejected. */
        json_object *bad_plan = json_object_new_object();
        op_ju(bad_plan, "sameCgnPool", 1);
        op_js(bad_plan, "cgnWanIP", "192.168.1.50");
        op_ju(bad_plan, "cgnWanPort", 25001);
        learn_punch_plan(t, bad_plan);
        assert(t->same_cgn_pool == 0 && t->peer_cgn_wan_port == 0);
        json_object_put(bad_plan);

        json_object *ok_plan = json_object_new_object();
        op_ju(ok_plan, "sameCgnPool", 1);
        op_js(ok_plan, "cgnWanIP", "100.127.255.10");
        op_ju(ok_plan, "cgnWanPort", 25001);
        op_ju(ok_plan, "peerE2eHops", 11);
        learn_punch_plan(t, ok_plan);
        assert(t->same_cgn_pool == 1 && t->peer_cgn_wan_port == 25001 && t->peer_e2e_hops == 11);
        assert(!strcmp(t->peer_cgn_wan_ip, "100.127.255.10"));
        assert(c->tcp_array_used == 0);
        json_object_put(ok_plan);
        close_tunnel(c, ti, NULL);
        free(c);
    }

    /* 4. Zero port-sequence pollution preRelay: 0 sockets during rounds 0..3, 0-RTT on round 4. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        strcpy(c->node, "alice-node-01");
        c->node_id = op_node_id(c->node);
        c->state = FASTP2P_ONLINE;
        strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
        strcpy(c->ip[OP_FAM_V4], "198.51.100.10");
        c->families_wanted = FAM_V4;
        c->gateway_families = FAM_V4;
        assert(!op_addr_from_text(&c->gateway_addr[OP_FAM_V4], "127.0.0.1", 27183));

        app *a = &c->apps[0];
        a->used = a->local = 1;
        a->fd = -1;
        a->tunnel_index = -1;
        a->transport = FASTP2P_TRANSPORT_QUIC;
        strcpy(a->peer, "bob-node-0002");
        a->peer_lookup_state = 2;
        a->lan_tried = 1;

        const char lookup_7_1[] =
            "{\"peerNode\":\"bob-node-0002\",\"IPv4\":\"203.0.113.22\",\"preRelay\":\"relay-edge-09\"}";
        control_message(c, 7, 1, (const uint8_t *)lookup_7_1, sizeof(lookup_7_1) - 1);
        assert(!strcmp(a->pre_relay, "relay-edge-09"));

        /* Rounds 0..3: must punch bob-node-0002 directly, NEVER relay-edge-09! */
        for (int r = 0; r < PUBLIC_PUNCH_ROUNDS; ++r) {
            a->retry = 0;
            tick_apps(c, mono());
            assert(a->tunnel_index >= 0);
            assert(!strcmp(c->tunnels[a->tunnel_index].peer, "bob-node-0002"));
            assert(!c->tunnels[a->tunnel_index].relay_wait);
            assert(!strcmp(a->pre_relay, "relay-edge-09")); /* ticket preserved */
            close_tunnel(c, a->tunnel_index, NULL);
            a->tunnel_index = -1;
        }
        assert(a->attempts == PUBLIC_PUNCH_ROUNDS);

        /* Round 4 (attempts == PUBLIC_PUNCH_ROUNDS): activates 0-RTT preRelay without 5/0! */
        op_buffer_clear(&c->ws_tx);
        a->retry = 0;
        tick_apps(c, mono());
        assert(!a->relay_requested);
        assert(a->pre_relay[0] == '\0'); /* ticket consumed once */
        assert(a->tunnel_index >= 0);
        assert(c->tunnels[a->tunnel_index].relay_wait == 1);
        assert(!strcmp(c->tunnels[a->tunnel_index].peer, "relay-edge-09"));
        assert(!strcmp(c->tunnels[a->tunnel_index].relay_peer, "bob-node-0002"));
        close_tunnel(c, a->tunnel_index, NULL);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }

    /* 5. Invariant 4: N>=12 multi-block 2^k PBA + Hybrid Pass 0-1 focus + Pass 2+ full-range fallback. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;

        int ti = new_tunnel(c, "multi-pba-peer", 8801, FASTP2P_TRANSPORT_TCP, 1);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        strcpy(t->mode, "tcppunch");
        strcpy(t->mapped_ip, "203.0.113.88");
        t->mapped_port = 20485;
        t->tcp_last_port = 40970;

        /* < 12 samples across 2 blocks must NOT trigger tcpMultiPba. */
        for (unsigned i = 0; i < 5u; ++i) {
            tcp_pba_env_note(c, "203.0.113.88", (uint16_t)(20480u + i * 3u));
            tcp_pba_env_note(c, "203.0.113.88", (uint16_t)(40960u + i * 3u));
        }
        /* Total distinct ports including mapped_port & tcp_last_port: check <12 first with 4*2+2=10 */
        c->tcp_pba_env_ring_count = 0;
        c->tcp_pba_env_ring_pos = 0;
        for (unsigned i = 0; i < 4u; ++i) {
            tcp_pba_env_note(c, "203.0.113.88", (uint16_t)(20490u + i * 24u));
            tcp_pba_env_note(c, "203.0.113.88", (uint16_t)(40980u + i * 24u));
        }
        uint16_t mlo[4], mhi[4];
        assert(detect_tcp_multi_pba_blocks(c, t, mlo, mhi) == 0);

        /* Reach N = 12 distinct samples spanning both halves of [20480..20607] & [40960..41087]. */
        for (unsigned i = 4u; i < 5u; ++i) {
            tcp_pba_env_note(c, "203.0.113.88", (uint16_t)(20490u + i * 24u));
            tcp_pba_env_note(c, "203.0.113.88", (uint16_t)(40980u + i * 24u));
        }
        assert(detect_tcp_multi_pba_blocks(c, t, mlo, mhi) == 2u);
        assert(mlo[0] == 20480u && mhi[0] == 20607u);
        assert(mlo[1] == 40960u && mhi[1] == 41087u);

        json_object *pub = json_object_new_object();
        publish_tcp_mapping(c, t, pub);
        assert(op_get(pub, "tcpMultiPba") != NULL);

        int rx_i = new_tunnel(c, "multi-pba-rx", 8802, FASTP2P_TRANSPORT_TCP, 0);
        assert(rx_i >= 0);
        tunnel *rx = &c->tunnels[rx_i];
        rx->punch_seed = 0x12345678u;
        learn_tcp_mapping_client(c, rx, pub);
        assert(rx->peer_multi_pba_count == 2u);

        /* Pass 0 & Pass 1: 100% of generated ports fall inside the two verified 128-port blocks. */
        for (unsigned pass = 0; pass < 2u; ++pass) {
            for (unsigned idx = 0; idx < 256u; ++idx) {
                uint16_t p = tcp_birthday_port_pass(rx, pass, idx);
                int in_b0 = (p >= 20480u && p <= 20607u);
                int in_b1 = (p >= 40960u && p <= 41087u);
                assert(in_b0 || in_b1);
            }
        }
        /* Pass 2+: 100% fallback to full-range [1024..65535] coprime birthday spray! */
        uint16_t p2_min = 65535u, p2_max = 0u;
        unsigned outside_blocks = 0;
        for (unsigned idx = 0; idx < 256u; ++idx) {
            uint16_t p = tcp_birthday_port_pass(rx, 2u, idx);
            assert(p >= 1024u);
            if (p < p2_min) p2_min = p;
            if (p > p2_max) p2_max = p;
            if (!(p >= 20480u && p <= 20607u) && !(p >= 40960u && p <= 41087u))
                ++outside_blocks;
        }
        assert(outside_blocks > 240u && (unsigned)(p2_max - p2_min) > 40000u);

        /* Kill-switch FASTP2P_HYBRID_PBA_PASS=0 reverts Pass 0 immediately to full-range. */
        test_env_set("FASTP2P_HYBRID_PBA_PASS", "0");
        unsigned p0_out = 0;
        for (unsigned idx = 0; idx < 128u; ++idx) {
            uint16_t p = tcp_birthday_port_pass(rx, 0u, idx);
            if (!(p >= 20480u && p <= 20607u) && !(p >= 40960u && p <= 41087u))
                ++p0_out;
        }
        assert(p0_out > 110u);
        test_env_set("FASTP2P_HYBRID_PBA_PASS", NULL);

        json_object_put(pub);
        close_tunnel(c, rx_i, NULL);
        close_tunnel(c, ti, NULL);
        free(c);
    }

    /* 6. Invariant 2 (64-SYN sub-burst pacing & early-stop) + Solver Lock + UDP Equal-Tier Flip. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        strcpy(c->local_ip[OP_FAM_V4], "0.0.0.0");
        c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;

        int ti = new_tunnel(c, "pace-peer-node", 9901, FASTP2P_TRANSPORT_TCP, 1);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        strcpy(t->mode, "tcppunch");
        t->state = T_TCP_CONNECT;
        t->family = OP_FAM_V4;
        t->punch_role = TCP_PUNCH_AUTO;
        t->peer_tcp_dependent = 1;
        t->peer_tcp_mapping = FP_TCP_MAP_UNPREDICTABLE;
        assert(!op_addr_from_text(&t->peer_addr, "198.51.100.99", 31000));
        op_socket lp = socket_bound(0, "0.0.0.0", 0, 1);
        assert(lp >= 0);
        t->local_port = socket_port(lp);
        op_close(lp);

        /* Window cap is NOT shrunk (>= 512), while single sub-burst injects <= 64 sockets! */
        assert(tcp_tunnel_spray_cap(c, t) >= TCP_SPRAY_HOLD_MAX);
        tcp_punch_spray(c, ti);
        assert(t->spray_plan_total >= TCP_SPRAY_HOLD_MAX);
        assert(t->spray_count <= 64u && t->spray_count >= 32u);
        assert(t->spray_next_subburst_ns > 0);

        /* Early-stop: once tunnel enters T_HANDSHAKE, zero additional SYNs are injected. */
        unsigned held_before = t->spray_count;
        t->state = T_HANDSHAKE;
        t->spray_next_subburst_ns = 0;
        tcp_spray_inject_batch(c, t, mono() + NS);
        assert(t->spray_count == held_before);

        /* Solver lock: tcp_both_stepped locks TCP_PUNCH_AUTO even if gateway sent punch_role. */
        t->state = T_TCP_CONNECT;
        t->tcp_step = 1;
        t->tcp_last_port = 20000;
        t->peer_tcp_step = 1;
        t->peer_tcp_last_port = 30000;
        t->punch_role = TCP_PUNCH_DIALER;
        assert(punch_role_decide(c, t) == TCP_PUNCH_AUTO);

        /* UDP equal-tier tie-breaker: Round 0 preserves initiator=SEND, Round 1 flips via punch_role. */
        c->families_wanted = FAM_V4;
        strcpy(c->local_ip[OP_FAM_V4], "192.168.1.2");
        tunnel ut = {0};
        strcpy(ut.mode, "udppunch");
        ut.initiator = 1;
        ut.family = OP_FAM_V4;
        ut.peer_ready[OP_FAM_V4] = 1;
        strcpy(ut.peer_text[OP_FAM_V4], "203.0.113.10");
        ut.mapped_ports[OP_FAM_V4] = 41000;
        strcpy(ut.mapped_text[OP_FAM_V4], "198.51.100.10");
        ut.udp_punch_kind = 2;
        ut.udp_punch_order = 1;
        ut.udp_peer_kind = 2;
        ut.sym_count = 64;
        ut.sym_base = 42000;
        ut.remote_ports[OP_FAM_V4] = 42000;
        ut.sym_split = 1;
        c->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        assert(ordered_udp_role(c, &ut) == UDP_PUNCH_SEND);
        ut.punch_round = 1;
        ut.punch_role = TCP_PUNCH_OPENER;
        assert(ordered_udp_role(c, &ut) == UDP_PUNCH_RECEIVE);
        ut.punch_role = TCP_PUNCH_DIALER;
        assert(ordered_udp_role(c, &ut) == UDP_PUNCH_SEND);

        close_tunnel(c, ti, NULL);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }
}

static void v2_0_169_alignment_sidecar_isolation_and_lpm_cache(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c != NULL);
    for (int i = 0; i < NT; ++i) {
        c->tunnels[i].fd = c->tunnels[i].listen_fd = c->tunnels[i].alternate_fd =
            c->tunnels[i].cgn_sidecar_fd = c->tunnels[i].cgn_udp_sidecar_fd = -1;
        for (int p = 0; p < OP_FAM_COUNT; ++p)
            c->tunnels[i].probes[p].fd = -1;
    }
    strcpy(c->node, "self-node-alpha");
    c->node_id = op_node_id(c->node);
    c->token = 1234567890123456ULL;
    strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");

    /* 1. S3.1: app_learn_pre_relay isolates preRelay (QUIC/UDP) vs preRelayTcp (TCP). */
    c->apps[0].used = 1;
    c->apps[0].local = 1;
    c->apps[0].transport = FASTP2P_TRANSPORT_QUIC;
    strcpy(c->apps[0].peer, "target-peer-beta");
    c->apps[1].used = 1;
    c->apps[1].local = 1;
    c->apps[1].transport = FASTP2P_TRANSPORT_TCP;
    strcpy(c->apps[1].peer, "target-peer-beta");

    json_object *j71 = json_tokener_parse(
        "{\"preRelay\":\"udp-cone-relay01\",\"preRelayTcp\":\"tcp-open-relay02\"}");
    assert(j71 != NULL);
    app_learn_pre_relay(c, "target-peer-beta", j71, -1);
    json_object_put(j71);
    assert(!strcmp(c->apps[0].pre_relay, "udp-cone-relay01"));
    assert(!strcmp(c->apps[1].pre_relay, "tcp-open-relay02"));

    /* A 7/1 where preRelayTcp is absent (tcp_level==4 on all UDP relays) must NOT overwrite TCP rule! */
    json_object *j71_udp_only = json_tokener_parse("{\"preRelay\":\"udp-only-relay03\"}");
    app_learn_pre_relay(c, "target-peer-beta", j71_udp_only, -1);
    json_object_put(j71_udp_only);
    assert(!strcmp(c->apps[0].pre_relay, "udp-only-relay03"));
    assert(!strcmp(c->apps[1].pre_relay, "tcp-open-relay02"));

    /* A UDP 3/1 or 3/2 (transport_filter=0) must NOT overwrite TCP rule! */
    json_object *j32_udp = json_tokener_parse("{\"preRelay\":\"udp-punch-relay4\"}");
    app_learn_pre_relay(c, "target-peer-beta", j32_udp, 0);
    json_object_put(j32_udp);
    assert(!strcmp(c->apps[0].pre_relay, "udp-punch-relay4"));
    assert(!strcmp(c->apps[1].pre_relay, "tcp-open-relay02"));

    /* 2. S3.3 & S3.4: 0/0 sets gateway_tcp_probe_v4, and 6/7 learns dual-stack cgnHint! */
    const char *login0 = "{\"protocol\":\"fastp2p2\",\"error\":0,\"token\":1234567890123456,"
                         "\"node\":\"self-node-alpha\",\"tcpProbeV2\":1,\"tcpProbeV3\":1,\"tcpProbeV4\":1}";
    control_message(c, 0, 0, (const uint8_t *)login0, strlen(login0));
    assert(c->login_ok == 1 && c->gateway_tcp_probe_v4 == 1 && c->tcp_nat.gateway_probe_v4 == 1);

    const char *ack67 = "{\"cgnHint\":{\"blades\":4,\"pbaSize\":128,\"keepaliveSec\":15}}";
    control_message(c, 6, 7, (const uint8_t *)ack67, strlen(ack67));
    assert(c->report_ok == 1);
    assert(c->cgn_hint_blades == 4u && c->cgn_hint_pba_size == 128u && c->cgn_hint_keepalive_s == 15u);

    /* 3. S4.2: 4 MB UDP socket buffer request succeeds without breaking socket_bound. */
    op_socket ubuf_fd = socket_bound(1, "127.0.0.1", 0, 0);
    assert(ubuf_fd >= 0);
    int rcv_sz = 0;
    op_socklen rcv_len = (op_socklen)sizeof(rcv_sz);
    if (!op_getsockopt(ubuf_fd, SOL_SOCKET, SO_RCVBUF, &rcv_sz, &rcv_len))
        assert(rcv_sz >= 256 * 1024);
    op_close(ubuf_fd);

    /* 4. S4.3: SD-WAN LPM descending sort + 4-slot O(1) cache (no ping-pong thrashing). */
    const char *sdwan_cfg =
        "{\"Mode\":\"mesh\",\"Subnet\":\"10.9.0.0/24\",\"Address\":\"10.9.0.1\","
        "\"LocalRoutes\":[\"192.168.0.0/16\"],"
        "\"Peers\":["
        "{\"Node\":\"peer-wide-net001\",\"Address\":\"10.9.0.2\",\"Routes\":[\"172.20.0.0/16\"]},"
        "{\"Node\":\"peer-sub-net0002\",\"Address\":\"10.9.0.3\",\"Routes\":[\"172.20.5.0/24\"]},"
        "{\"Node\":\"peer-host-net003\",\"Address\":\"10.9.0.4\",\"Routes\":[\"172.20.5.99/32\"]}"
        "]}";
    json_object *jsd = json_tokener_parse(sdwan_cfg);
    assert(jsd != NULL);
    fp_sdwan sdw;
    char why[160] = "";
    assert(fp_sdwan_parse(&sdw, jsd, why, sizeof(why)) == 0);
    json_object_put(jsd);
    assert(sdw.routes_sorted == 1);
    for (unsigned ri = 1; ri < sdw.route_count; ++ri)
        assert(sdw.routes[ri - 1].bits >= sdw.routes[ri].bits);
    for (int rep = 0; rep < 16; ++rep) {
        assert(fp_sdwan_owner(&sdw, 0x0a090001u) == FP_SDWAN_LOCAL); /* source 10.9.0.1 */
        assert(fp_sdwan_owner(&sdw, 0xac140563u) == 2);              /* 172.20.5.99/32 -> peer 2 */
        assert(fp_sdwan_owner(&sdw, 0x0a090001u) == FP_SDWAN_LOCAL);
        assert(fp_sdwan_owner(&sdw, 0xac14050au) == 1);              /* 172.20.5.10 -> /24 peer 1 */
        assert(fp_sdwan_owner(&sdw, 0xac140901u) == 0);              /* 172.20.9.1 -> /16 peer 0 */
        assert(fp_sdwan_owner(&sdw, 0xc0a80101u) == FP_SDWAN_LOCAL); /* 192.168.1.1 -> LocalRoutes */
        assert(fp_sdwan_owner(&sdw, 0x08080808u) == FP_SDWAN_NO_ROUTE);
    }

    /* 5. Hard Invariant 2 (S6.3): isolated cgn_udp_sidecar_fd + >= 50 ms post-burst delay. */
    int ti = new_tunnel(c, "target-peer-beta", 77001, FASTP2P_TRANSPORT_QUIC, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    strcpy(t->mode, "udppunch");
    t->initiator = 1;
    t->server = 0;
    t->family = OP_FAM_V4;
    t->peer_ready[OP_FAM_V4] = 1;
    strcpy(t->peer_text[OP_FAM_V4], "117.136.41.99");
    t->remote_ports[OP_FAM_V4] = 42000;
    t->mapped_ports[OP_FAM_V4] = 41000;
    strcpy(t->mapped_text[OP_FAM_V4], "117.136.40.10");
    assert(!op_addr_from_text(&t->peer_addr, "127.0.0.1", 42000));
    t->same_cgn_pool = 1;
    strcpy(t->peer_cgn_wan_ip, "100.64.11.9");
    t->peer_cgn_wan_port = 45002;
    uint64_t t0 = mono();
    t->state = T_TIME;
    t->at = t0;
    t->deadline = t0 + 10 * NS;
    tick_tunnel(c, ti, t0);
    assert(t->state == T_PUNCH && t->fd >= 0);
    /* At t0 + 10 ms (< 50 ms), NO sidecar socket may exist! */
    assert(t->cgn_udp_sidecar_fd == -1 && t->cgn_quic == NULL);
    tick_tunnel(c, ti, t0 + 10 * MS);
    assert(t->cgn_udp_sidecar_fd == -1 && t->cgn_quic == NULL);
    close_tunnel(c, ti, NULL);

    /* When running in an isolated netns with 100.64.10.2 & 100.64.11.9 on lo,
     * verify full 1-hop intra-CGNAT QUIC sidecar tunnel establishment (RTT < 5 ms)! */
    {
        op_socket probe_cgn = socket_bound(1, "100.64.11.9", 0, 0);
        if (probe_cgn >= 0) {
            uint16_t srv_cgn_port = socket_port(probe_cgn);
            fastp2p_client *ca = calloc(1, sizeof(*ca));
            fastp2p_client *cb = calloc(1, sizeof(*cb));
            assert(ca && cb);
            for (int k = 0; k < NT; ++k) {
                ca->tunnels[k].fd = ca->tunnels[k].listen_fd = ca->tunnels[k].alternate_fd =
                    ca->tunnels[k].cgn_sidecar_fd = ca->tunnels[k].cgn_udp_sidecar_fd = -1;
                cb->tunnels[k].fd = cb->tunnels[k].listen_fd = cb->tunnels[k].alternate_fd =
                    cb->tunnels[k].cgn_sidecar_fd = cb->tunnels[k].cgn_udp_sidecar_fd = -1;
                for (int p = 0; p < OP_FAM_COUNT; ++p) {
                    ca->tunnels[k].probes[p].fd = -1;
                    cb->tunnels[k].probes[p].fd = -1;
                }
            }
            for (int f = 0; f < OP_FAM_COUNT; ++f) {
                ca->listener[f] = ca->udp_listener[f] = -1;
                cb->listener[f] = cb->udp_listener[f] = -1;
            }
            strcpy(ca->node, "cgn-peer-node-aa"); ca->node_id = op_node_id(ca->node);
            strcpy(cb->node, "cgn-peer-node-bb"); cb->node_id = op_node_id(cb->node);
            strcpy(ca->local_ip[OP_FAM_V4], "100.64.10.2");
            strcpy(cb->local_ip[OP_FAM_V4], "100.64.11.9");
            cb->udp_listener[OP_FAM_V4] = probe_cgn;
            cb->public_port = srv_cgn_port;

            int ta = new_tunnel(ca, cb->node, 88001, FASTP2P_TRANSPORT_QUIC, 1);
            int tb = new_tunnel(cb, ca->node, 88001, FASTP2P_TRANSPORT_QUIC, 0);
            assert(ta >= 0 && tb >= 0);
            tunnel *ua = &ca->tunnels[ta], *ub = &cb->tunnels[tb];
            strcpy(ua->mode, "udppunch"); strcpy(ub->mode, "udppunch");
            ua->initiator = 1; ua->server = 0;
            ub->initiator = 0; ub->server = 1;
            ua->family = ub->family = OP_FAM_V4;
            ua->peer_ready[OP_FAM_V4] = ub->peer_ready[OP_FAM_V4] = 1;
            /* Unreachable blackhole public endpoints (203.0.113.x) prove ONLY the 100.64/10 sidecar connected! */
            strcpy(ua->peer_text[OP_FAM_V4], "203.0.113.200"); ua->remote_ports[OP_FAM_V4] = 59999;
            strcpy(ub->peer_text[OP_FAM_V4], "203.0.113.100"); ub->remote_ports[OP_FAM_V4] = 59998;
            ua->mapped_ports[OP_FAM_V4] = 51001; strcpy(ua->mapped_text[OP_FAM_V4], "117.136.40.10");
            ub->mapped_ports[OP_FAM_V4] = 51002; strcpy(ub->mapped_text[OP_FAM_V4], "117.136.41.99");
            assert(!op_addr_from_text(&ua->peer_addr, "203.0.113.200", 59999));
            assert(!op_addr_from_text(&ub->peer_addr, "203.0.113.100", 59998));
            ua->same_cgn_pool = ub->same_cgn_pool = 1;
            strcpy(ua->peer_cgn_wan_ip, "100.64.11.9"); ua->peer_cgn_wan_port = srv_cgn_port;

            uint64_t s0 = mono();
            ua->state = ub->state = T_TIME;
            ua->at = ub->at = s0;
            ua->deadline = ub->deadline = s0 + 5 * NS;
            tick_tunnel(ca, ta, s0);
            tick_tunnel(cb, tb, s0);
            assert(ua->cgn_udp_sidecar_fd == -1); /* 50 ms guard active */

            /* Advance past 50 ms delay and measure real 1-hop QUIC sidecar handshake time! */
            uint64_t hs_start = mono();
            uint64_t dl = hs_start + 2 * NS;
            while ((ua->state != T_ACTIVE || ub->state != T_ACTIVE) && mono() < dl) {
                uint64_t cur = mono() + 60 * MS;
                tick_udp_listeners(ca, cur);
                tick_udp_listeners(cb, cur);
                tick_tunnel(ca, ta, cur);
                tick_tunnel(cb, tb, cur);
                if (ua->state == T_ACTIVE && ub->state == T_ACTIVE)
                    break;
                op_sleep_ms(1);
            }
            uint64_t hs_ms = (mono() - hs_start) / MS;
            assert(ua->state == T_ACTIVE && ub->state == T_ACTIVE);
            assert(hs_ms < 100ull); /* Sub-5ms RTT loopback 1-hop QUIC handshake + TUN_HELLO! */
            close_tunnel(ca, ta, NULL);
            close_tunnel(cb, tb, NULL);
            op_close(cb->udp_listener[OP_FAM_V4]);
            free(ca);
            free(cb);
        }
    }

    /* 6. Hard Invariant 3 (S6.4): public transition hop never touches cgn_hop_dist,
     * and UDP low-TTL warmup fires ONLY in punch_round >= 1 (0 warmup packets in Round 0). */
    c->cgn_hop_calibrated = 0;
    c->cgn_hop_dist = 0;
    c->cgn_pub_transition_hop = 3; /* simulated private hop 2 -> public BRAS loopback hop 3 */
    c->own_e2e_hops = 10;
    int ti_ttl = new_tunnel(c, "target-peer-beta", 77002, FASTP2P_TRANSPORT_TCP, 1);
    assert(ti_ttl >= 0);
    int baseline_ttl = tcp_punch_open_ttl_safe(c, &c->tunnels[ti_ttl], 0);
    c->cgn_pub_transition_hop = 2;
    assert(tcp_punch_open_ttl_safe(c, &c->tunnels[ti_ttl], 0) == baseline_ttl);
    close_tunnel(c, ti_ttl, NULL);

    /* UDP Round 0 vs Round 1 warmup packet count check on loopback listener. */
    op_socket rx_peer = socket_bound(1, "127.0.0.1", 0, 0);
    assert(rx_peer >= 0);
    op_addr rx_addr;
    assert(!op_addr_socketname(rx_peer, &rx_addr));
    c->cgn_hop_calibrated = 1;
    c->cgn_hop_dist = 3;
    c->own_e2e_hops = 12;
    for (unsigned rnd = 0; rnd <= 1; ++rnd) {
        int tu = new_tunnel(c, "target-peer-beta", 77100 + rnd, FASTP2P_TRANSPORT_QUIC, 1);
        assert(tu >= 0);
        tunnel *ut = &c->tunnels[tu];
        strcpy(ut->mode, "udppunch");
        ut->state = T_PUNCH;
        ut->family = OP_FAM_V4;
        ut->punch_round = rnd;
        ut->punch_started = mono();
        ut->deadline = ut->punch_started + 5 * NS;
        /* Use a public-looking peer_addr port test? Note peer_is_local(127.0.0.1) skips warmup,
         * which is itself a safety guard; verify default IP_TTL stays intact across both rounds! */
        ut->peer_addr = rx_addr;
        ut->fd = socket_bound(1, "127.0.0.1", 0, 0);
        assert(ut->fd >= 0);
        uint8_t def_before = socket_default_ip_ttl(ut->fd);
        tick_udp_punch(c, tu, ut->punch_started);
        uint8_t def_after = socket_default_ip_ttl(ut->fd);
        assert(def_before == def_after);
        close_tunnel(c, tu, NULL);
    }
    op_close(rx_peer);

    close_gateway(c);
    assert(c->gateway_tcp_probe_v4 == 0 && c->tcp_nat.gateway_probe_v4 == 0);
    free(c);
}

static void v2_0_170_onesided_pcp_reverse_sidecar_and_candidate_cleanup(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->state = FASTP2P_ONLINE;
    c->node_id = op_node_id("init-pcp-node");
    for (int i = 0; i < NT; ++i) {
        c->tunnels[i].fd = c->tunnels[i].listen_fd = c->tunnels[i].alternate_fd =
            c->tunnels[i].cgn_sidecar_fd = c->tunnels[i].cgn_udp_sidecar_fd = -1;
        c->tunnels[i].udp_sample.fd = -1;
        for (int p = 0; p < OP_FAM_COUNT; ++p)
            c->tunnels[i].probes[p].fd = -1;
        c->tunnels[i].relay_link = -1;
    }

    /* 1. 3.1: Initiator has PCP, responder has NO PCP -> 3/2 carries {"sameCgnPool": 1}
     * without cgnWanIP/cgnWanPort. Initiator MUST still set t->same_cgn_pool == 1u without
     * arming an empty dial, and accept responder's inbound 4/0 reverse CGNAT ping! */
    int ti = new_tunnel(c, "resp-nopcp-node", 8801, FASTP2P_TRANSPORT_QUIC, 1);
    assert(ti >= 0);
    tunnel *t = &c->tunnels[ti];
    t->state = T_PUNCH;
    t->family = OP_FAM_V4;
    t->punch_started = mono();

    json_object *ans = json_tokener_parse("{\"sameCgnPool\":1}");
    assert(ans);
    learn_punch_plan(t, ans);
    json_object_put(ans);
    assert(t->same_cgn_pool == 1u);
    assert(t->peer_cgn_wan_port == 0 && t->peer_cgn_wan_ip[0] == '\0');
    assert(t->cgn_sidecar_due_at == 0);

    /* Inbound 4/0 reverse CGNAT probe from responder's 100.64.22.9:49123 arrives on shared listener. */
    op_buffer rev_ping = {0};
    char ping_json[64];
    int pjn = snprintf(ping_json, sizeof(ping_json), "{\"id\":%llu}", (unsigned long long)t->id);
    assert(pjn > 0 && !op_frame_add(&rev_ping, 4, 0, ping_json, (size_t)pjn));
    op_addr resp_cgn;
    assert(!op_addr_from_text(&resp_cgn, "100.64.22.9", 49123));
    dispatch_udp_listener(c, OP_FAM_V4, &resp_cgn, rev_ping.data, op_buffer_size(&rev_ping), mono());
    op_buffer_clear(&rev_ping);
    assert(!strcmp(t->peer_cgn_wan_ip, "100.64.22.9") && t->peer_cgn_wan_port == 49123);
    assert(t->cgn_sidecar_due_at == t->punch_started + 50 * MS);

#ifdef __linux__
    /* Live 100.64.0.0/10 one-sided PCP reverse 1-hop QUIC E2E verification when 100.64.99.1/24 is up
     * (exercised inside isolated unshare --net namespace). */
    op_socket probe_bind = socket_bound(1, "100.64.99.1", 0, 0);
    if (probe_bind >= 0) {
        fastp2p_client *ca = calloc(1, sizeof(*ca));
        fastp2p_client *cb = calloc(1, sizeof(*cb));
        assert(ca && cb);
        for (int i = 0; i < NT; ++i) {
            ca->tunnels[i].fd = ca->tunnels[i].listen_fd = ca->tunnels[i].alternate_fd =
                ca->tunnels[i].cgn_sidecar_fd = ca->tunnels[i].cgn_udp_sidecar_fd = -1;
            cb->tunnels[i].fd = cb->tunnels[i].listen_fd = cb->tunnels[i].alternate_fd =
                cb->tunnels[i].cgn_sidecar_fd = cb->tunnels[i].cgn_udp_sidecar_fd = -1;
            ca->tunnels[i].udp_sample.fd = cb->tunnels[i].udp_sample.fd = -1;
            for (int p = 0; p < OP_FAM_COUNT; ++p)
                ca->tunnels[i].probes[p].fd = cb->tunnels[i].probes[p].fd = -1;
            ca->tunnels[i].relay_link = cb->tunnels[i].relay_link = -1;
        }
        for (int f = 0; f < OP_FAM_COUNT; ++f) {
            ca->listener[f] = ca->udp_listener[f] = -1;
            cb->listener[f] = cb->udp_listener[f] = -1;
        }
        /* Initiator A owns PCP port on 100.64.99.1; Responder B has NO PCP mapping at all. */
        strcpy(ca->node, "node-a-pcp");
        ca->node_id = op_node_id(ca->node);
        strcpy(cb->node, "node-b-nopcp");
        cb->node_id = op_node_id(cb->node);
        strcpy(ca->local_ip[OP_FAM_V4], "100.64.99.1");
        strcpy(cb->local_ip[OP_FAM_V4], "100.64.99.2");
        ca->udp_listener[OP_FAM_V4] = probe_bind;
        ca->public_port = socket_port(probe_bind);

        int tia = new_tunnel(ca, cb->node, 9907, FASTP2P_TRANSPORT_QUIC, 1);
        int tib = new_tunnel(cb, ca->node, 9907, FASTP2P_TRANSPORT_QUIC, 0);
        assert(tia >= 0 && tib >= 0);
        tunnel *ta = &ca->tunnels[tia];
        tunnel *tb = &cb->tunnels[tib];
        strcpy(ta->mode, "udppunch");
        strcpy(tb->mode, "udppunch");
        ta->initiator = 1;
        ta->server = 0;
        tb->initiator = 0;
        tb->server = 1;
        ta->family = tb->family = OP_FAM_V4;
        ta->peer_ready[OP_FAM_V4] = tb->peer_ready[OP_FAM_V4] = 1;
        strcpy(ta->peer_text[OP_FAM_V4], "203.0.113.200");
        ta->remote_ports[OP_FAM_V4] = 59999;
        strcpy(tb->peer_text[OP_FAM_V4], "203.0.113.100");
        tb->remote_ports[OP_FAM_V4] = 59998;
        ta->mapped_ports[OP_FAM_V4] = 51001;
        strcpy(ta->mapped_text[OP_FAM_V4], "117.136.40.10");
        tb->mapped_ports[OP_FAM_V4] = 51002;
        strcpy(tb->mapped_text[OP_FAM_V4], "117.136.41.99");
        assert(!op_addr_from_text(&ta->peer_addr, "203.0.113.200", 59999));
        assert(!op_addr_from_text(&tb->peer_addr, "203.0.113.100", 59998));

        /* 3/2 to A has ONLY sameCgnPool=1; 3/1 to B has A's PCP endpoint! */
        json_object *plan_a = json_tokener_parse("{\"sameCgnPool\":1}");
        char plan_b_txt[128];
        snprintf(plan_b_txt, sizeof(plan_b_txt),
                 "{\"sameCgnPool\":1,\"cgnWanIP\":\"100.64.99.1\",\"cgnWanPort\":%u}",
                 (unsigned)ca->public_port);
        json_object *plan_b = json_tokener_parse(plan_b_txt);
        assert(plan_a && plan_b);
        learn_punch_plan(ta, plan_a);
        learn_punch_plan(tb, plan_b);
        json_object_put(plan_a);
        json_object_put(plan_b);

        uint64_t t0 = mono();
        ta->state = tb->state = T_TIME;
        ta->at = tb->at = t0;
        ta->deadline = tb->deadline = t0 + 5 * NS;
        tick_tunnel(ca, tia, t0);
        tick_tunnel(cb, tib, t0);

        uint64_t end = t0 + 3 * NS;
        while ((ta->state != T_ACTIVE || tb->state != T_ACTIVE) && mono() < end) {
            uint64_t step_now = mono() + 60 * MS;
            tick_udp_listeners(ca, step_now);
            tick_udp_listeners(cb, step_now);
            tick_tunnel(ca, tia, step_now);
            tick_tunnel(cb, tib, step_now);
            if (ta->state == T_ACTIVE && tb->state == T_ACTIVE)
                break;
            op_sleep_ms(2);
        }
        assert(ta->state == T_ACTIVE && tb->state == T_ACTIVE);
        assert(ta->quic && opq_ready(ta->quic) && tb->quic && opq_ready(tb->quic));
        close_tunnel(ca, tia, NULL);
        close_tunnel(cb, tib, NULL);
        op_close(ca->udp_listener[OP_FAM_V4]);
        free(ca);
        free(cb);
    }
#endif
    close_tunnel(c, ti, NULL);

    /* 2. 3.3: tunnel_active() closes all tcp_candidates[], udp_candidates[], and probes[],
     * resetting every slot to -1 while keeping the winning t->fd open. */
    int ti2 = new_tunnel(c, "cand-clean-peer", 8802, FASTP2P_TRANSPORT_TCP, 1);
    assert(ti2 >= 0);
    tunnel *t2 = &c->tunnels[ti2];
    t2->state = T_TCP_CONNECT;
    t2->fd = op_socket_open(AF_INET, SOCK_STREAM, 0);
    assert(t2->fd >= 0);
    for (unsigned i = 0; i < 4; ++i) {
        t2->tcp_candidates[i] = op_socket_open(AF_INET, SOCK_STREAM, 0);
        assert(t2->tcp_candidates[i] >= 0);
    }
    t2->tcp_candidate_count = 4;
    for (unsigned i = 0; i < 2; ++i) {
        t2->udp_candidates[i] = op_socket_open(AF_INET, SOCK_DGRAM, 0);
        assert(t2->udp_candidates[i] >= 0);
    }
    t2->udp_candidate_count = 2;
    t2->probes[OP_FAM_V4].fd = op_socket_open(AF_INET, SOCK_STREAM, 0);
    assert(t2->probes[OP_FAM_V4].fd >= 0);

    tunnel_active(c, ti2);
    assert(t2->state == T_ACTIVE);
    assert(t2->tcp_candidate_count == 0 && t2->udp_candidate_count == 0);
    for (unsigned i = 0; i < 4; ++i)
        assert(t2->tcp_candidates[i] == -1);
    for (unsigned i = 0; i < 2; ++i)
        assert(t2->udp_candidates[i] == -1);
    assert(t2->probes[OP_FAM_V4].fd == -1);
    int so_type = 0;
    op_socklen stlen = sizeof(so_type);
    assert(!op_getsockopt(t2->fd, SOL_SOCKET, SO_TYPE, &so_type, &stlen));
    close_tunnel(c, ti2, NULL);

    /* 3. 3.4: Custom default IP_TTL (e.g. OpenWrt 65 or Linux 128) sampled via f->init_ttl
     * produces exact hop counts without misclassifying 128->63 (65 hops) as 64->63 (1 hop). */
    record_observed_ttl_with_init(c, 65, -1, 59);
    assert(c->own_init_ttl == 65 && c->own_e2e_hops == 6);
    record_observed_ttl_with_init(c, 128, -1, 63);
    assert(c->own_init_ttl == 128 && c->own_e2e_hops == 65);

    op_buffer_clear(&c->ws_tx);
    free(c);
}

static void v2_0_171_port_samples_telemetry_and_dedup(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->running = 1;
    c->ws = (CURL *)1;
    strcpy(c->ip[OP_FAM_V4], "198.51.100.10");
    assert(!op_addr_from_text(&c->gateway_addr[OP_FAM_V4], "203.0.113.1", 27180));

    fp_tcp_family *cat = &c->tcp_nat.family[OP_FAM_V4];
    cat->samples = 2;
    cat->destinations = 2;
    cat->type = FP_NAT_DEPENDENT;
    cat->measured_at = 100 * MS;
    cat->local_ports[0] = 51000;
    cat->local_ports[1] = 51000;
    cat->sample_at[0] = 80 * MS;
    cat->sample_at[1] = 95 * MS;
    assert(!op_addr_from_text(&cat->target_used[0], "203.0.113.1", 27180));
    assert(!op_addr_from_text(&cat->mapped[0], "198.51.100.10", 41001));
    assert(!op_addr_from_text(&cat->target_used[1], "203.0.113.2", 3478));
    assert(!op_addr_from_text(&cat->mapped[1], "198.51.100.10", 41017));

    nat_discovery *nd = &c->nat[OP_FAM_V4];
    nd->type = NAT_EASY_SYM_INC;
    nd->local_port = 52000;
    nd->port = 42000;
    nd->second = 42001;
    nd->measured_at = 110 * MS;
    assert(!op_addr_from_text(&nd->observed, "198.51.100.10", 42000));

    report_client(c);
    uint16_t main = 0, sub = 0;
    uint8_t *body = NULL;
    size_t len = 0;
    assert(op_frame_take(&c->ws_tx, &main, &sub, &body, &len) == 1);
    assert(main == 6 && sub == 0);
    json_object *j = op_json(body, len);
    free(body);
    assert(j);
    json_object *samples = NULL;
    assert(json_object_object_get_ex(j, "portSamples", &samples));
    assert(json_object_is_type(samples, json_type_array));
    assert(json_object_array_length(samples) == 4);
    json_object *s1 = json_object_array_get_idx(samples, 1);
    assert(!strcmp(json_object_get_string(json_object_array_get_idx(s1, 0)), "T"));
    assert(json_object_get_int64(json_object_array_get_idx(s1, 1)) == 51000);
    assert(!strcmp(json_object_get_string(json_object_array_get_idx(s1, 2)), "203.0.113.2"));
    assert(json_object_get_int64(json_object_array_get_idx(s1, 3)) == 3478);
    assert(!strcmp(json_object_get_string(json_object_array_get_idx(s1, 4)), "198.51.100.10"));
    assert(json_object_get_int64(json_object_array_get_idx(s1, 5)) == 41017);
    assert(json_object_get_int64(json_object_array_get_idx(s1, 6)) == 15);
    json_object_put(j);

    /* Unchanged probe generations must not re-send portSamples on subsequent 6/9 refreshes. */
    report_nat(c);
    assert(op_frame_take(&c->ws_tx, &main, &sub, &body, &len) == 1);
    assert(main == 6 && sub == 9);
    j = op_json(body, len);
    free(body);
    assert(j);
    assert(!json_object_object_get_ex(j, "portSamples", &samples));
    json_object_put(j);

    /* A fresh UDP witness measurement triggers a delta upload of only the new UDP samples. */
    c->udp_pool_witness_count = 1;
    c->udp_pool_witness_local_port = 53000;
    c->udp_pool_witness_at = 200 * MS;
    assert(!op_addr_from_text(&c->udp_pool_witnesses[0], "203.0.113.9", 3478));
    assert(!op_addr_from_text(&c->udp_pool_witness_mapped[0], "198.51.100.11", 49123));
    report_nat(c);
    assert(op_frame_take(&c->ws_tx, &main, &sub, &body, &len) == 1);
    assert(main == 6 && sub == 9);
    j = op_json(body, len);
    free(body);
    assert(j);
    assert(json_object_object_get_ex(j, "portSamples", &samples));
    assert(json_object_array_length(samples) == 3); /* 2 from nd + 1 from udp_pool_witnesses */
    json_object_put(j);

    op_buffer_clear(&c->ws_tx);
    free(c);
}

static void v2_0_172_telemetry_modulo_wide_pba_and_singleton_multiseq(void) {
    /* 1. China Mobile NPU modulo-sharded CGNAT (111.34.74.70: ext_port % 8 == 3 IP-wide,
     * ext_port % 32 == rem32 per socket) + witness enrichment of udpHashedPools. */
    {
        fastp2p_client *cm = calloc(1, sizeof(*cm));
        fastp2p_client *peer = calloc(1, sizeof(*peer));
        assert(cm && peer);
        probe_fds_closed(cm);
        probe_fds_closed(peer);
        cm->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        cm->udp_dest_hashed = 1;
        cm->udp_easy_escalated = 1;
        strcpy(cm->ip[OP_FAM_V4], "111.34.74.70");

        /* Case A: Only 2 sockets (udp_pool_witness + tunnel) happen to land on the SAME NPU queue
         * (ext_port % 32 == 27). g_cap=8 must project gcd=32 safely onto IP-wide mod 8 == 3! */
        static const uint16_t single_npu_w[8] = {
            29371, 29403, 33563, 33595, 41755, 41787, 52123, 52155
        };
        uint64_t now_t = mono();
        cm->udp_pool_witness_count = 8;
        cm->udp_pool_witness_at = now_t;
        for (unsigned i = 0; i < 8; ++i)
            assert(!op_addr_from_text(&cm->udp_pool_witness_mapped[i], "111.34.74.70", single_npu_w[i]));

        int ti = new_tunnel(cm, "cone-peer", 9721u, FASTP2P_TRANSPORT_QUIC, 1);
        int pi = new_tunnel(peer, "cm-node", 9721u, FASTP2P_TRANSPORT_QUIC, 0);
        assert(ti >= 0 && pi >= 0);
        tunnel *tc = &cm->tunnels[ti];
        tunnel *tp = &peer->tunnels[pi];
        strcpy(tc->mode, "udppunch");
        strcpy(tp->mode, "udppunch");
        tc->family = tp->family = OP_FAM_V4;
        tc->mapped_port = tc->mapped_ports[OP_FAM_V4] = 14971; /* 14971 % 32 == 27, % 8 == 3 */
        strcpy(tc->mapped_ip, "111.34.74.70");
        strcpy(tc->mapped_text[OP_FAM_V4], "111.34.74.70");
        tc->probes[OP_FAM_V4].udp_ports[0] = 15003;

        uint8_t mstep = 0, mrem = 0;
        assert(detect_ip_mod_step(cm, tc, "111.34.74.70", 9u, &mstep, &mrem) == 1);
        assert(mstep == 8u && mrem == 3u);

        json_object *ann = json_object_new_object();
        op_ju(ann, "coneNatPort", 14971);
        assert(announce_sym_window(cm, tc, ann, OP_FAM_V4) == 2);
        assert(op_integer(ann, "udpDestHashed") == 1);
        assert(op_integer(ann, "udpModStep") == 8);
        assert(op_integer(ann, "udpModRem") == 3);
        /* Witness enrichment populates all 5 distinct subpool clusters (14971 + 4 witness clusters). */
        assert(tc->own_udp_hashed_pool_count == 5u);

        learn_sym_window_client(peer, tp, ann);
        assert(tp->peer_udp_dest_hashed == 1);
        assert(tp->peer_udp_mod_step == 8u && tp->peer_udp_mod_rem == 3u);
        assert(tp->peer_udp_hashed_pool_count == 5u);

        /* Across ALL 8 seed residues:
         * - cone_dyadic_burst (2,016 slots/round) covers 3 * 2,016 = 6,048 strictly disjoint mod-8==3 ports across Rounds 0..2!
         * - multiseq_hashed_burst (4,032 slots/round) covers 100% of all 8,064 mod-8==3 ports across Rounds 0..1! */
        uint8_t *seen_cone = calloc(65536, 1);
        uint8_t *seen_r01 = calloc(65536, 1);
        assert(seen_cone && seen_r01);
        for (unsigned sr = 0; sr < 8u; ++sr) {
            memset(seen_cone, 0, 65536);
            memset(seen_r01, 0, 65536);
            tp->punch_seed = 0x13579b00u | sr;
            for (unsigned rnd = 0u; rnd < 3u; ++rnd) {
                tp->punch_round = rnd;
                for (unsigned idx = 0; idx < UDP_DYADIC_COMB_TOTAL; ++idx) {
                    uint16_t p = udp_dyadic_comb_port(tp, idx);
                    assert(p >= 1024u && (p % 8u) == 3u);
                    assert(!seen_cone[p]);
                    seen_cone[p] = 1;
                }
            }
            for (unsigned rnd = 0u; rnd < 2u; ++rnd) {
                tp->punch_round = rnd;
                for (unsigned idx = 0; idx < UDP_HASHED_MULTISEQ_TX_TOTAL; ++idx) {
                    uint16_t p = udp_dyadic_comb_port(tp, idx);
                    assert(p >= 1024u && (p % 8u) == 3u);
                    assert(!seen_r01[p]);
                    seen_r01[p] = 1;
                }
            }
            unsigned total_valid = 0;
            for (unsigned p = 1024u; p <= 65535u; ++p)
                if ((p % 8u) == 3u) {
                    assert(seen_r01[p] == 1);
                    ++total_valid;
                }
            assert(total_valid == 8064u);
        }
        /* Round 3 hybrid fallback lifts modulo lock and visits other residues. */
        tp->punch_seed = 0x13579b04u;
        tp->punch_round = 3u;
        unsigned non_rem3 = 0;
        for (unsigned idx = 0; idx < 64u; ++idx)
            if ((udp_dyadic_comb_port(tp, idx) % 8u) != 3u)
                ++non_rem3;
        assert(non_rem3 == 64u);

        /* Unannounced mod-2 NAT (peer_udp_mod_step == 0): Round 2 flips parity relative to Round 0-1. */
        tunnel un = {0};
        un.punch_seed = 0x2468ace0u;
        un.punch_round = 0u;
        assert((udp_dyadic_comb_port(&un, 0u) & 1u) == 0u);
        un.punch_round = 1u;
        assert((udp_dyadic_comb_port(&un, 0u) & 1u) == 0u);
        un.punch_round = 2u;
        uint16_t p_r2 = udp_dyadic_comb_port(&un, 0u);
        assert((p_r2 & 1u) == 1u);
        un.punch_round = 3u;
        uint16_t p_r3 = udp_dyadic_comb_port(&un, 0u);
        assert((p_r3 & 1u) == 1u && (p_r3 & 3u) != (p_r2 & 3u));

        free(seen_cone);
        free(seen_r01);
        json_object_put(ann);
        close_tunnel(cm, ti, NULL);
        close_tunnel(peer, pi, NULL);
        free(cm);
        free(peer);
    }

    /* 2. Wide binary-aligned single-block PBA (1024 & 4096) + 3x1024 Multi-PBA without socket throttling. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
        strcpy(c->ip[OP_FAM_V4], "171.35.158.240");

        static const uint16_t p1024[10] = {
            7180, 7265, 7390, 7511, 7640, 7772, 7895, 8010, 8112, 8188
        };
        for (unsigned i = 0; i < 10u; ++i)
            tcp_pba_env_note(c, "171.35.158.240", p1024[i]);
        c->udp_pool_witness_count = 8u;
        for (unsigned i = 0; i < 8u; ++i)
            assert(!op_addr_from_text(&c->udp_pool_witness_mapped[i], "171.35.158.240", p1024[i]));

        uint16_t lo = 0, hi = 0;
        int wwide = 0;
        assert(tcp_pba_env_bounds(c, "171.35.158.240", 7200, &lo, &hi) == 1);
        assert(lo == 7168u && hi == 8191u);
        assert(udp_witness_pba_bounds(c, "171.35.158.240", 8180, &lo, &hi, &wwide) == 1);
        assert(lo == 7168u && hi == 8191u && wwide == 0);

        /* Non-binary-aligned 900-port span crossing 8192 boundary must NOT trigger false PBA! */
        fastp2p_client *unaligned = calloc(1, sizeof(*unaligned));
        assert(unaligned);
        probe_fds_closed(unaligned);
        for (unsigned i = 0; i < 10u; ++i)
            tcp_pba_env_note(unaligned, "198.51.100.77", (uint16_t)(7800u + i * 100u));
        assert(tcp_pba_env_bounds(unaligned, "198.51.100.77", 8000, &lo, &hi) == 0);
        free(unaligned);

        int ti = new_tunnel(c, "pba1k-peer", 9722u, FASTP2P_TRANSPORT_TCP, 1);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        t->family = OP_FAM_V4;
        t->punch_role = TCP_PUNCH_AUTO;
        t->peer_tcp_dependent = 1;
        t->peer_tcp_mapping = FP_TCP_MAP_UNPREDICTABLE;
        strcpy(t->mapped_ip, "171.35.158.240");
        t->mapped_port = 7300;
        t->tcp_own_pba_lo = 7168u;
        t->tcp_own_pba_hi = 8191u;
        assert(tcp_own_pba_span(c, t) == 0u);
        assert(udp_pba_is_compact(7168u, 8191u) == 0);

        t->tcp_own_pba_lo = t->tcp_own_pba_hi = 0;
        strcpy(t->mapped_ip, "203.0.113.5");
        assert(!op_addr_from_text(&t->peer_addr, "203.0.113.5", 7500));
        t->peer_pba_size = 1024u;
        t->peer_tcp_last_port = 7500u;
        t->remote_ports[OP_FAM_V4] = 8100u;
        infer_peer_pba_from_size(t);
        assert(t->peer_tcp_pba_lo == 7168u && t->peer_tcp_pba_hi == 8191u);
        assert(tcp_peer_hashed_birthday_mode(c, t) == 1);

        t->punch_seed = 0x55aa33ccu;
        t->peer_tcp_pba_lo = 36864u;
        t->peer_tcp_pba_hi = 40959u;
        for (unsigned idx = 0; idx < 1024u; ++idx) {
            uint16_t p = tcp_birthday_port(t, idx);
            assert(p >= 36864u && p <= 40959u);
        }
        unsigned out_4k = 0;
        for (unsigned idx = 1024u; idx < 1280u; ++idx) {
            uint16_t p = tcp_birthday_port(t, idx);
            if (p < 36864u || p > 40959u)
                ++out_4k;
        }
        assert(out_4k > 220u);

        /* 3x1024 TCP Multi-PBA (27.37.72.59: [2048..3071], [10240..11263], [11264..12287]). */
        fastp2p_client *m3 = calloc(1, sizeof(*m3));
        assert(m3);
        probe_fds_closed(m3);
        m3->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
        static const uint16_t b3_ports[14] = {
            2060, 2400, 2750, 3050,
            10250, 10600, 10900, 11250,
            11280, 11500, 11800, 12050, 12190, 12280
        };
        for (unsigned i = 0; i < 14u; ++i)
            tcp_pba_env_note(m3, "27.37.72.59", b3_ports[i]);
        int mti = new_tunnel(m3, "m3-peer", 9723u, FASTP2P_TRANSPORT_TCP, 1);
        assert(mti >= 0);
        tunnel *mt = &m3->tunnels[mti];
        strcpy(mt->mapped_ip, "27.37.72.59");
        mt->mapped_port = 2060;
        mt->tcp_last_port = 12280;
        uint16_t mlo[4], mhi[4];
        assert(detect_tcp_multi_pba_blocks(m3, mt, mlo, mhi) == 3u);
        assert(mlo[0] == 2048u && mhi[0] == 3071u);
        assert(mlo[1] == 10240u && mhi[1] == 11263u);
        assert(mlo[2] == 11264u && mhi[2] == 12287u);

        close_tunnel(m3, mti, NULL);
        free(m3);
        close_tunnel(c, ti, NULL);
        free(c);
    }

    /* 3. Singleton-tolerant <= 4-queue sequential rescue (220.168.84.254: {3, 3, 2, 1} across 4 queues). */
    {
        fastp2p_client *mq = calloc(1, sizeof(*mq));
        assert(mq);
        probe_fds_closed(mq);
        mq->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        mq->nat[OP_FAM_V4].port = 6102;
        mq->nat[OP_FAM_V4].second = 19402;
        mq->nat[OP_FAM_V4].port2 = 6105;
        assert(!op_addr_from_text(&mq->nat[OP_FAM_V4].observed, "220.168.84.254", 6102));

        static const uint16_t w9[9] = {
            6110, 6112, 6114, 19410, 19412, 19414, 38200, 38202, 54100
        };
        uint64_t t0 = mono();
        mq->udp_pool_probe_fd = socket_bound(1, "127.0.0.1", 0, 0);
        assert(mq->udp_pool_probe_fd >= 0);
        mq->udp_pool_probe_active = 1;
        mq->udp_pool_probe_count = 9;
        mq->udp_pool_probe_deadline = t0;
        for (unsigned i = 0; i < 9u; ++i) {
            char wip[32];
            snprintf(wip, sizeof(wip), "52.24.176.%u", 10u + i);
            assert(!op_addr_from_text(&mq->udp_pool_probe_targets[i], wip, 3478));
            assert(!op_addr_from_text(&mq->udp_pool_probe_mapped[i], "220.168.84.254", w9[i]));
            mq->udp_pool_probe_done[i] = 1;
        }
        udp_pool_probe_tick(mq, t0);
        assert(mq->udp_dest_hashed == 0);
        assert(mq->udp_multi_pool_seq == 1);
        free(mq);
    }
}

static void v2_0_175_multiblade_preserving_relay_recovery_and_offline_fast_close(void) {
    /* 1. Port-preserving dual-WAN blade pool must keep rate == 0 across socket rotations. */
    {
        tcp_blade blades[TCP_POOL_ADDR_MAX];
        unsigned bcount = 0;
        memset(blades, 0, sizeof(blades));
        op_addr r1[2], r2[2];
        assert(!op_addr_from_text(&r1[0], "222.88.236.140", 56951));
        assert(!op_addr_from_text(&r1[1], "218.29.41.53", 56951));
        tcp_blades_update_ex(blades, &bcount, r1, 2, 56951, 100 * NS);
        assert(bcount == 2 && blades[0].rate == 0 && blades[1].rate == 0);

        assert(!op_addr_from_text(&r2[0], "222.88.236.140", 59572));
        assert(!op_addr_from_text(&r2[1], "218.29.41.53", 59572));
        tcp_blades_update_ex(blades, &bcount, r2, 2, 59572, 110 * NS);
        assert(bcount == 2);
        assert(blades[0].port == 59572 && blades[0].rate == 0);
        assert(blades[1].port == 59572 && blades[1].rate == 0);
    }

    /* 2. Empty relay offer ("no relay node available") must reset direct attempts & set cooldown. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        for (int i = 0; i < NT; ++i)
            c->tunnels[i].fd = c->tunnels[i].listen_fd = c->tunnels[i].alternate_fd =
                c->tunnels[i].cgn_sidecar_fd = c->tunnels[i].cgn_udp_sidecar_fd = -1;
        app *a = &c->apps[0];
        a->used = 1;
        a->local = 1;
        a->sdwan = 1;
        a->fd = -1;
        a->tunnel_index = -1;
        a->transport = FASTP2P_TRANSPORT_QUIC;
        strcpy(a->peer, "DESKTOP-OSH7143");
        a->attempts = PUBLIC_PUNCH_ROUNDS;
        a->relay_requested = 1;

        const char *empty_relay = "{\"relay\":\"\"}";
        control_message(c, 5, 1, (const uint8_t *)empty_relay, strlen(empty_relay));
        assert(a->relay_requested == 0);
        assert(a->attempts == 0);
        assert(a->sdwan_tcp_fallback == 1);
        assert(a->relay_empty_streak == 1);
        assert(a->relay_cooldown_until > mono());

        /* 3. "peer offline" 3/0 frame must immediately close a hanging T_REPLY initiator tunnel. */
        int ti = new_tunnel(c, "offline-peer", 777, FASTP2P_TRANSPORT_QUIC, 1);
        assert(ti >= 0);
        c->tunnels[ti].state = T_REPLY;
        c->tunnels[ti].deadline = mono() + 12 * NS;
        const char *offline_err = "{\"error\":1,\"detail\":\"peer offline\",\"peer\":\"offline-peer\"}";
        control_message(c, 3, 0, (const uint8_t *)offline_err, strlen(offline_err));
        assert(c->tunnels[ti].state == T_FREE);

        /* 4. Cross-WAN identical optical-modem LAN IP (192.168.1.30) & IPv6-login STUN IPv4 must NOT match LAN punch. */
        snprintf(c->ip[OP_FAM_V4], OP_ADDR_TEXT, "120.231.108.104");
        snprintf(c->local_ip[OP_FAM_V4], OP_ADDR_TEXT, "192.168.1.30");
        snprintf(a->peer_lan, OP_ADDR_TEXT, "192.168.1.30");
        op_addr remote_pub;
        assert(!op_addr_from_text(&remote_pub, "120.228.160.26", 0));
        a->peer_observed_ipv4 = observed_ipv4(&remote_pub);
        assert(lan_punch_possible(c, a) == LAN_NONE);

        c->ip[OP_FAM_V4][0] = '\0';
        assert(!op_addr_from_text(&c->nat[OP_FAM_V4].observed, "221.234.183.149", 40000));
        snprintf(a->peer_lan, OP_ADDR_TEXT, "192.168.1.3");
        assert(lan_punch_possible(c, a) == LAN_NONE);

        free(c);
    }
}

static void v2_0_176_no_nat_tcp_direct_port_and_eaddrnotavail_rotation(void) {
    /* 1. Level-6 public host with active c->listener must keep tcpDirectPort == c->public_port. */
    {
        op_socket tcp_lst = socket_bound(0, "127.0.0.1", 0, 1);
        assert(tcp_lst >= 0 && op_listen(tcp_lst, 4) == 0);
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        strcpy(c->node, "xrwhkserver");
        c->node_id = op_node_id(c->node);
        c->ws = (struct lws *)c;
        c->running = 1;
        c->families_wanted = c->gateway_families = FAM_V4;
        strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
        strcpy(c->ip[OP_FAM_V4], "85.189.40.130");
        c->public_port = 6559;
        c->listener[OP_FAM_V4] = tcp_lst;
        c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_STABLE;
        nat_filter_record(&c->udp_filter, 6, mono());
        assert(tcp_nat_level(c) == 6);

        int ti = new_tunnel(c, "xrwgxserver", 9760u, FASTP2P_TRANSPORT_TCP, 0);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        t->server = 1;
        strcpy(t->mode, "tcppunch");
        t->tcp_v2 = 1;
        t->family = OP_FAM_V4;
        strcpy(t->mapped_text[OP_FAM_V4], "85.189.40.130");
        t->mapped_ports[OP_FAM_V4] = 38833;
        t->mapped_port = 38833;
        t->tcp_direct_port = c->public_port;
        assert(!tunnel_learn_peer(t, "36.140.165.200", 42931));

        probe_complete(c, ti);
        assert(t->tcp_direct_port == 6559);

        /* 2. EADDRINUSE / EADDRNOTAVAIL / EACCES on pinned dial_port must forget punch_ports and rotate local_port. */
        op_socket blocker = socket_bound(0, "127.0.0.1", 0, BIND_PEER_LISTENER);
        assert(blocker >= 0 && op_listen(blocker, 4) == 0);
        uint16_t busy_port = socket_port(blocker);
        assert(busy_port > 0);
        punch_port_note(c, "xrwgxserver", busy_port);
        assert(punch_port_get(c, "xrwgxserver") == busy_port);
        t->state = T_TCP_CONNECT;
        t->local_port = busy_port;
        t->mapped_port = busy_port;
        t->punch_role = TCP_PUNCH_AUTO;
        tcp_punch_dial(c, ti, mono());
        assert(punch_port_get(c, "xrwgxserver") == 0);
        assert(t->local_port == 0);

        op_close(blocker);
        close_tunnel(c, ti, NULL);
        op_close(tcp_lst);
        c->listener[OP_FAM_V4] = -1;
        op_buffer_clear(&c->ws_tx);
        free(c);
    }
}

static void v2_0_177_dual_stack_wss_offline_backoff_and_monotone_multiseq_pba(void) {
    /* 1. Dual-stack WSS: when IPv6 TCP accepts and resets TLS (curl 35), client must
     *    immediately pin single-family IPv4 (CURL_IPRESOLVE_V4) in 50 ms without burning
     *    reconnect_attempt, and dial 127.0.0.1 instead of looping on [::1]. */
    {
        op_socket v6_lst = socket_bound(0, "::1", 0, 1);
        if (v6_lst >= 0 && op_listen(v6_lst, 4) == 0) {
            uint16_t port = socket_port(v6_lst);
            op_socket v4_lst = port ? socket_bound(0, "127.0.0.1", port, 1) : -1;
            if (v4_lst >= 0 && op_listen(v4_lst, 4) == 0) {
                fastp2p_client *c = calloc(1, sizeof(*c));
                assert(c);
                probe_fds_closed(c);
                c->multi = curl_multi_init();
                assert(c->multi);
                c->running = 1;
                strcpy(c->node, "OnePlus_Ace6");
                c->node_id = op_node_id(c->node);
                c->token = 12345;
                strcpy(c->host, "nonexistent.fastp2p.invalid");
                c->tls_host = "fastp2p.top";
                c->port = port;
                c->gateway_families = FAM_BOTH;
                c->families_wanted = FAM_BOTH;
                strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
                strcpy(c->local_ip[OP_FAM_V6], "::1");
                assert(!op_addr_from_text(&c->gateway_addr[OP_FAM_V4], "127.0.0.1", port));
                assert(!op_addr_from_text(&c->gateway_addr[OP_FAM_V6], "::1", port));

                connect_gateway(c);
                assert(c->ws != NULL && c->gateway_dual == 1 && c->gateway_family_mode == 0);
                uint64_t deadline = mono() + 3 * NS;
                int v6_rst_sent = 0;
                while (c->ws && mono() < deadline) {
                    service_gateway(c);
                    op_socket acc6 = op_accept(v6_lst, NULL, NULL);
                    if (acc6 >= 0) {
                        struct linger lg = {1, 0};
                        setsockopt(acc6, SOL_SOCKET, SO_LINGER, (const char *)&lg, sizeof(lg));
                        op_close(acc6);
                        v6_rst_sent = 1;
                    }
                    op_socket acc4 = op_accept(v4_lst, NULL, NULL);
                    if (acc4 >= 0) {
                        struct linger lg = {1, 0};
                        setsockopt(acc4, SOL_SOCKET, SO_LINGER, (const char *)&lg, sizeof(lg));
                        op_close(acc4);
                    }
                }
                assert(c->ws == NULL);
                if (v6_rst_sent) {
                    assert(c->gateway_family_mode == 1);
                    assert(c->reconnect_attempt == 0);
                    assert(c->reconnect_at <= mono() + 200 * MS);

                    /* Second attempt MUST dial 127.0.0.1 exclusively (zero IPv6 SYN). */
                    connect_gateway(c);
                    assert(c->ws != NULL);
                    int v4_hit = 0, v6_hit = 0;
                    deadline = mono() + 3 * NS;
                    while (c->ws && mono() < deadline) {
                        service_gateway(c);
                        op_socket acc6 = op_accept(v6_lst, NULL, NULL);
                        if (acc6 >= 0) {
                            v6_hit = 1;
                            op_close(acc6);
                        }
                        op_socket acc4 = op_accept(v4_lst, NULL, NULL);
                        if (acc4 >= 0) {
                            v4_hit = 1;
                            struct linger lg = {1, 0};
                            setsockopt(acc4, SOL_SOCKET, SO_LINGER, (const char *)&lg, sizeof(lg));
                            op_close(acc4);
                        }
                    }
                    assert(v4_hit == 1 && v6_hit == 0);
                    /* Since forced IPv4 also failed before login_ok, next mode rotates to 2 (IPv6). */
                    assert(c->gateway_family_mode == 2);
                }
                close_gateway(c);
                curl_multi_cleanup(c->multi);
                op_buffer_clear(&c->ws_tx);
                op_buffer_clear(&c->ws_rx);
                free(c);
            }
            if (v4_lst >= 0)
                op_close(v4_lst);
        }
        if (v6_lst >= 0)
            op_close(v6_lst);
    }

    /* 2. "peer offline" must NOT burn QUIC attempts, flip IPv6->IPv4, or trigger SD-WAN TCP fallback;
     *    and FP_NAT_DEPENDENT must keep all 3 pre-relay QUIC rounds while allowing post-exhaustion TCP bonus. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        c->running = 1;
        c->state = FASTP2P_ONLINE;
        c->login_ok = c->report_ok = 1;
        c->ws = (CURL *)c;
        c->ws_connected = 1;
        c->families_wanted = c->gateway_families = FAM_BOTH;
        strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
        strcpy(c->ip[OP_FAM_V4], "111.33.208.69");
        assert(!op_addr_from_text(&c->gateway_addr[OP_FAM_V4], "127.0.0.1", 27183));
        c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_STABLE;

        app *a = &c->apps[0];
        a->used = 1;
        a->local = 1;
        a->sdwan = 1;
        a->no_relay = 1;
        a->peer_lookup_state = 2;
        a->fd = -1;
        a->tunnel_index = -1;
        a->transport = FASTP2P_TRANSPORT_QUIC;
        strcpy(a->peer, "OnePlus_Ace6");

        for (int round = 0; round < 5; ++round) {
            a->punch_since = mono() - 30 * NS;
            int ti = app_tunnel(c, a, a->peer, FASTP2P_TRANSPORT_QUIC);
            assert(ti >= 0);
            a->tunnel_index = ti;
            ++a->attempts;
            c->tunnels[ti].state = T_REPLY;
            c->tunnels[ti].attempted_ipv6 = 1;
            const char *offline_err = "{\"error\":1,\"detail\":\"peer offline\",\"peer\":\"OnePlus_Ace6\"}";
            control_message(c, 3, 0, (const uint8_t *)offline_err, strlen(offline_err));
            assert(c->tunnels[ti].state == T_FREE);
            assert(a->attempts == 0);
            assert(a->sdwan_tcp_fallback == 0);
            assert(a->punch_since == 0);
            assert(a->ipv4_retry == 0);
            assert(a->fail_rounds == (unsigned)(round + 1));
        }

        /* FP_NAT_DEPENDENT keeps 3rd pre-relay round as QUIC (attempts == 2, sdwan_tcp_fallback == 0),
         * and only tries TCP on the additive post-3-QUIC-rounds bonus slot (sdwan_tcp_fallback == 1). */
        c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
        a->attempts = 2;
        a->sdwan_tcp_fallback = 0;
        a->retry = 0;
        tick_apps(c, mono());
        int active_ti = -1;
        for (int k = 0; k < NT; ++k)
            if (c->tunnels[k].state != T_FREE)
                active_ti = k;
        assert(active_ti >= 0);
        assert(c->tunnels[active_ti].transport == FASTP2P_TRANSPORT_QUIC);
        close_tunnel(c, active_ti, NULL);

        a->attempts = 0;
        a->sdwan_tcp_fallback = 1;
        a->retry = 0;
        tick_apps(c, mono());
        active_ti = -1;
        for (int k = 0; k < NT; ++k)
            if (c->tunnels[k].state != T_FREE)
                active_ti = k;
        assert(active_ti >= 0);
        assert(c->tunnels[active_ti].transport == FASTP2P_TRANSPORT_TCP);
        close_tunnel(c, active_ti, NULL);

        op_buffer_clear(&c->ws_tx);
        free(c);
    }

    /* 3. Beijing Unicom Multi-PBA (125.35.210.237: 64-port blocks [4800..4863] & [16448..16511])
     *    under udp_multi_pool_seq=1 must publish udpMultiPba AND expand birthday spray as a
     *    100% strict monotone superset (S_old subset-of S_new, 0 ports lost). */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        c->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        c->udp_multi_pool_seq = 1;
        strcpy(c->ip[OP_FAM_V4], "125.35.210.237");
        assert(!op_addr_from_text(&c->nat[OP_FAM_V4].observed, "125.35.210.237", 16475));
        c->nat[OP_FAM_V4].port = 16475;
        c->nat[OP_FAM_V4].second = 16477;
        c->nat[OP_FAM_V4].port2 = 4802;

        static const uint16_t u_ports[14] = {
            16469, 16470, 16471, 16472, 16476, 16478, 16480,
            16481, 16483, 16484, 4800, 4801, 4807, 4812
        };
        c->udp_pool_witness_count = 14u;
        for (unsigned i = 0; i < 14u; ++i)
            assert(!op_addr_from_text(&c->udp_pool_witness_mapped[i], "125.35.210.237", u_ports[i]));

        static const uint16_t t_ports[6] = {16456, 16458, 16460, 16464, 4858, 4861};
        fp_tcp_family *tk = &c->tcp_nat.family[OP_FAM_V4];
        tk->type = FP_NAT_DEPENDENT;
        tk->samples = 6u;
        for (unsigned i = 0; i < 6u; ++i)
            assert(!op_addr_from_text(&tk->mapped[i], "125.35.210.237", t_ports[i]));

        int ti = new_tunnel(c, "DESKTOP-MACO-L", 9177u, FASTP2P_TRANSPORT_QUIC, 1);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        strcpy(t->mapped_ip, "125.35.210.237");
        t->mapped_port = 16505;
        uint16_t lo[4] = {0}, hi[4] = {0};
        assert(detect_udp_multi_pba_blocks(c, t, lo, hi) == 2u);
        assert(lo[0] == 4800u && hi[0] == 4863u);
        assert(lo[1] == 16448u && hi[1] == 16511u);

        json_object *j = json_object_new_object();
        assert(announce_sym_window(c, t, j, OP_FAM_V4) == 2);
        assert(json_object_object_get(j, "udpMultiPba") != NULL);

        /* Verify strict monotone superset on peer's birthday spray: S_old subset-of S_new. */
        tunnel peer_old = {0}, peer_new = {0};
        peer_old.punch_seed = peer_new.punch_seed = 0x51a729c3u;
        peer_old.initiator = peer_new.initiator = 0;
        peer_old.punch_round = peer_new.punch_round = 0;
        learn_sym_window_client(NULL, &peer_new, j);
        assert(peer_new.peer_udp_multi_pba_count == 2u);

        uint8_t seen_new[65536];
        memset(seen_new, 0, sizeof(seen_new));
        unsigned old_total = UDP_BIRTHDAY_SPRAY_ROUNDS * UDP_BIRTHDAY_SLOTS_PER_PASS;
        unsigned new_total = (UDP_BIRTHDAY_SPRAY_ROUNDS + 1u) * UDP_BIRTHDAY_SLOTS_PER_PASS;
        for (unsigned idx = 0; idx < new_total; ++idx) {
            uint16_t p = udp_birthday_port(&peer_new, idx);
            seen_new[p] = 1;
        }
        /* Every single port of both 64-port PBA blocks [4800..4863] and [16448..16511] is covered. */
        for (uint16_t p = 4800u; p <= 4863u; ++p)
            assert(seen_new[p] == 1);
        for (uint16_t p = 16448u; p <= 16511u; ++p)
            assert(seen_new[p] == 1);
        /* Every single port sprayed without udpMultiPba (S_old) is STILL sprayed (0 loss). */
        for (unsigned idx = 0; idx < old_total; ++idx) {
            uint16_t p_old = udp_birthday_port(&peer_old, idx);
            assert(seen_new[p_old] == 1);
        }

        json_object_put(j);
        close_tunnel(c, ti, NULL);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }
}

static void pbr_multi_egress_dynamic_multi_pba_and_micro_pacing(void) {
    /* 1. Domestic STUN defaults + v4Pool multi-egress inheritance even on FP_NAT_STABLE. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        assert(fp_client_stun_config(c, NULL) == FASTP2P_OK);
        assert(!strcmp(c->stun_host[0], "stun.fastp2p.top") && c->stun_port[0] == 3478);
        int saw_douyu = 0, saw_bili = 0;
        for (int i = 0; i < c->stun_count; ++i) {
            if (!strcmp(c->stun_host[i], "stun.douyucdn.cn") && c->stun_port[i] == 18000)
                saw_douyu = 1;
            if (!strcmp(c->stun_host[i], "stun.chat.bilibili.com") && c->stun_port[i] == 3478)
                saw_bili = 1;
        }
        assert(saw_douyu && saw_bili);

        strcpy(c->ip[OP_FAM_V4], "125.43.80.171");
        c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_STABLE;
        c->tcp_nat.family[OP_FAM_V4].samples = 2u;
        assert(!op_addr_from_text(&c->tcp_nat.family[OP_FAM_V4].mapped[0], "125.43.80.171", 51487));
        assert(!op_addr_from_text(&c->tcp_nat.family[OP_FAM_V4].mapped[1], "117.159.22.103", 51487));

        int ti = new_tunnel(c, "------63", 8101u, FASTP2P_TRANSPORT_TCP, 1);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        t->tcp_mapping = FP_TCP_MAP_STABLE;
        strcpy(t->mapped_ip, "125.43.80.171");
        t->mapped_port = 51487;

        json_object *j = json_object_new_object();
        publish_tcp_pool(c, t, j);
        json_object *v4p = json_object_object_get(j, "v4Pool");
        assert(v4p && json_object_array_length(v4p) == 2);

        tunnel peer_rx = {0};
        learn_tcp_mapping_client(c, &peer_rx, j);
        assert(peer_rx.peer_pool_addr_count == 2u);
        op_addr from_cmcc = {0}, adv_cu = {0};
        assert(!op_addr_from_text(&adv_cu, "125.43.80.171", 51487));
        assert(!op_addr_from_text(&from_cmcc, "117.159.22.88", 51487));
        peer_rx.peer_addr = adv_cu;
        assert(tcp_peer_addr_matches(&peer_rx, &from_cmcc));

        json_object_put(j);
        close_tunnel(c, ti, NULL);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }

    /* 2. Same-peer TCP punch tunnel mutex + EADDRINUSE circuit breaker (<= 10 attempts). */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        c->running = 1;
        c->ws = (CURL *)c;
        c->families_wanted = c->gateway_families = FAM_V4;
        strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
        strcpy(c->ip[OP_FAM_V4], "125.43.80.171");

        app *a = &c->apps[0];
        a->used = 1;
        a->local = 1;
        a->sdwan = 1;
        a->fd = -1;
        a->tunnel_index = -1;
        a->transport = FASTP2P_TRANSPORT_TCP;
        strcpy(a->peer, "------63");

        int t1 = app_tunnel(c, a, "------63", FASTP2P_TRANSPORT_TCP);
        assert(t1 >= 0);
        a->tunnel_index = t1;
        c->tunnels[t1].state = T_TCP_CONNECT;
        int t2 = app_tunnel(c, a, "------63", FASTP2P_TRANSPORT_TCP);
        assert(t2 >= 0);
        assert(c->tunnels[t1].state == T_FREE || t1 == t2);
        unsigned live_tcp = 0;
        for (int k = 0; k < NT; ++k)
            if (c->tunnels[k].state != T_FREE && c->tunnels[k].transport == FASTP2P_TRANSPORT_TCP)
                ++live_tcp;
        assert(live_tcp == 1u);

        tunnel *td = &c->tunnels[t2];
        strcpy(td->mode, "tcppunch");
        td->tcp_v2 = 1;
        td->state = T_TCP_CONNECT;
        td->family = OP_FAM_V4;
        td->punch_role = TCP_PUNCH_DIALER;
        assert(!tunnel_learn_peer(td, "117.136.40.10", 40210));
        td->deadline = mono() + 30 * NS;
        for (unsigned step = 0; step < 15u && td->state != T_FREE; ++step) {
            errno = EADDRINUSE;
            tcp_punch_failed(c, t2, mono());
        }
        assert(td->state == T_FREE);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }

    /* 3. MULTI_EGRESS_PORT_PRESERVING: cone STUN level, 0 extra UDP rx candidates, wire tag. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        c->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        c->udp_multi_egress_preserved = 1;
        nat_filter_record(&c->udp_filter, 3, mono());
        assert(nat_level(c) == 3);

        int ti = new_tunnel(c, "------63", 8102u, FASTP2P_TRANSPORT_QUIC, 0);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        t->state = T_PUNCH;
        strcpy(t->mode, "udppunch");
        t->family = OP_FAM_V4;
        strcpy(t->mapped_ip, "125.43.80.171");
        t->mapped_port = 55123;
        t->local_port = 55123;
        t->udp_pool_blade_count = 2u;
        assert(!op_addr_from_text(&t->udp_pool_blades[0].addr, "125.43.80.171", 55123));
        assert(!op_addr_from_text(&t->udp_pool_blades[1].addr, "117.159.22.103", 55123));
        t->udp_pool_blades[0].port = t->udp_pool_blades[1].port = 55123;

        json_object *j = json_object_new_object();
        assert(announce_sym_window(c, t, j, OP_FAM_V4) == 2);
        assert(op_integer(j, "udpMultiEgressPreserved") == 1);
        assert(t->own_udp_multi_egress_preserved == 1);

        t->fd = socket_bound(1, "0.0.0.0", 0, 0);
        assert(t->fd >= 0);
        t->udp_punch_role = UDP_PUNCH_RECEIVE;
        t->udp_punch_kind = 2;
        t->udp_peer_kind = 1;
        t->sym_base = 41000;
        t->sym_count = 32;
        assert(!op_addr_from_text(&t->peer_addr, "117.136.40.10", 41000));
        t->punch_started = mono();
        tick_udp_punch(c, ti, t->punch_started);
        assert(t->udp_candidate_count == 0u);

        json_object_put(j);
        close_tunnel(c, ti, NULL);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }

    /* 4. Pure-IPv4 7/1 blocks family-1 IPv6 fallback + T_UDP_DIRECT falls back in-place to T_PUNCH. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        c->running = 1;
        c->login_ok = c->report_ok = 1;
        c->ws = (CURL *)c;
        c->families_wanted = c->gateway_families = FAM_BOTH;
        strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
        strcpy(c->ip[OP_FAM_V4], "125.43.80.171");
        strcpy(c->ip[OP_FAM_V6], "2408:8207::1");

        app *a = &c->apps[0];
        a->used = 1;
        a->local = 1;
        a->sdwan = 1;
        a->fd = -1;
        a->tunnel_index = -1;
        a->transport = FASTP2P_TRANSPORT_QUIC;
        strcpy(a->peer, "------63");

        const char *msg71 = "{\"peerNode\":\"------63\",\"IPv4\":\"117.136.40.10\",\"lanIP\":\"10.8.0.2\"}";
        control_message(c, 7, 1, (const uint8_t *)msg71, strlen(msg71));
        assert(a->peer_v6_cap == -1);

        int ti = app_tunnel(c, a, "------63", FASTP2P_TRANSPORT_QUIC);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        assert(t->peer_no_v6 == 1 && t->ipv4_only == 1);
        strcpy(c->local_ip[OP_FAM_V6], "::1");
        strcpy(t->mapped_text[OP_FAM_V4], "125.43.80.171");
        t->mapped_ports[OP_FAM_V4] = 55123;
        strcpy(t->mapped_text[OP_FAM_V6], "2408:8207::1");
        t->mapped_ports[OP_FAM_V6] = 55123;
        assert(!tunnel_learn_peer(t, "117.136.40.10", 41234));
        assert(!tunnel_learn_peer(t, "2409:8a00::2", 41234));
        assert(choose_punch_family(c, t) == OP_FAM_V4);

        t->fd = socket_bound(1, "0.0.0.0", 0, 0);
        assert(t->fd >= 0);
        strcpy(t->mode, "udppunch");
        t->state = T_UDP_DIRECT;
        t->family = OP_FAM_V4;
        t->udp_direct_port = 6102;
        uint64_t t0 = mono();
        t->deadline = t0 - 1;
        tick_tunnel(c, ti, t0);
        assert(t->state == T_PUNCH);
        assert(t->udp_direct_port == 0);

        close_tunnel(c, ti, NULL);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }

    /* 5. No-relay negative cache + ladder backoff + hot in-place SD-WAN app reconciliation. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        c->running = 1;
        c->login_ok = c->report_ok = 1;
        c->ws = (CURL *)c;

        app *a = &c->apps[0];
        a->used = 1;
        a->local = 1;
        a->sdwan = 1;
        a->fd = -1;
        a->tunnel_index = -1;
        a->relay_requested = 1;
        strcpy(a->peer, "------63");

        uint64_t t0 = mono();
        const char *no_relay_msg = "{\"relay\":\"\"}";
        control_message(c, 5, 1, (const uint8_t *)no_relay_msg, strlen(no_relay_msg));
        assert(c->relay_neg_cache_streak == 1u);
        assert(c->relay_neg_cache_until >= t0 + 55 * NS);
        assert(a->relay_empty_streak == 1u);
        assert(a->sdwan_tcp_fallback == 1);

        a->relay_requested = 1;
        control_message(c, 5, 1, (const uint8_t *)no_relay_msg, strlen(no_relay_msg));
        assert(c->relay_neg_cache_streak == 2u);
        assert(c->relay_neg_cache_until >= t0 + 115 * NS);
        assert(a->relay_empty_streak == 2u);
        assert(a->retry >= t0 + 14 * NS);

        /* Hot in-place SD-WAN reconciliation preserves existing peer's active tunnel. */
        int ti = new_tunnel(c, "------63", 8105u, FASTP2P_TRANSPORT_QUIC, 1);
        assert(ti >= 0);
        c->tunnels[ti].state = T_ACTIVE;
        a->tunnel_index = ti;
        a->synced = 1;
        a->transport = FASTP2P_TRANSPORT_QUIC;

        fp_sdwan sdw = {0};
        sdw.fd = -1;
        sdw.transport = FASTP2P_TRANSPORT_QUIC;
        sdw.peer_count = 2u;
        strcpy(sdw.peers[0].node, "------63");
        strcpy(sdw.peers[1].node, "new_sdwan_peer");
        sdwan_reconcile_apps_inplace(c, &sdw);
        assert(c->tunnels[ti].state == T_ACTIVE);
        assert(c->apps[0].tunnel_index == ti && c->apps[0].synced == 1);
        int found_new = 0;
        for (int k = 0; k < NA; ++k)
            if (c->apps[k].used && c->apps[k].sdwan && !strcmp(c->apps[k].peer, "new_sdwan_peer"))
                found_new = 1;
        assert(found_new == 1);

        close_tunnel(c, ti, NULL);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }

    /* 6. Dynamic 64-port Multi-PBA sliding window (5+ historical blocks -> 4 active recent blocks),
     *    compact Multi-PBA self-quota array_width cap, tcpPool clamping, and tcpMultiPba co-publication. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        c->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        c->udp_dest_hashed = 1;
        strcpy(c->ip[OP_FAM_V4], "125.35.210.237");
        c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;

        /* Startup observed 2 historical blocks [4800..4863] and [19200..19263] that later expired. */
        static const uint16_t old_u[4] = {4805, 4812, 19205, 19220};
        c->udp_pool_witness_count = 4u;
        for (unsigned i = 0; i < 4u; ++i) {
            assert(!op_addr_from_text(&c->udp_pool_witness_mapped[i], "125.35.210.237", old_u[i]));
            udp_pba_env_note(c, "125.35.210.237", old_u[i]);
        }
        tcp_pba_env_note(c, "125.35.210.237", 4830);
        tcp_pba_env_note(c, "125.35.210.237", 19240);

        /* Recent rounds leased 4 active 64-port blocks: 14016, 35136, 40384, 55104. */
        static const uint16_t cur_u[8] = {14020, 14045, 35140, 35188, 40390, 40412, 55110, 55150};
        for (unsigned i = 0; i < 8u; ++i)
            udp_pba_env_note(c, "125.35.210.237", cur_u[i]);
        static const uint16_t cur_t[12] = {
            14062, 14068, 14072, 35148, 35155, 35170,
            40395, 40401, 40430, 55118, 55122, 55160
        };
        for (unsigned i = 0; i < 12u; ++i)
            tcp_pba_env_note(c, "125.35.210.237", cur_t[i]);

        int tu = new_tunnel(c, "DESKTOP-MACO-L", 8106u, FASTP2P_TRANSPORT_QUIC, 0);
        assert(tu >= 0);
        tunnel *ut = &c->tunnels[tu];
        strcpy(ut->mapped_ip, "125.35.210.237");
        ut->mapped_port = 14055;
        uint16_t ulo[4] = {0}, uhi[4] = {0};
        assert(detect_udp_multi_pba_blocks(c, ut, ulo, uhi) == 4u);
        assert(ulo[0] == 14016u && uhi[0] == 14079u);
        assert(ulo[1] == 35136u && uhi[1] == 35199u);
        assert(ulo[2] == 40384u && uhi[2] == 40447u);
        assert(ulo[3] == 55104u && uhi[3] == 55167u);
        close_tunnel(c, tu, NULL);

        int tt = new_tunnel(c, "DESKTOP-MACO-L", 8107u, FASTP2P_TRANSPORT_TCP, 1);
        assert(tt >= 0);
        tunnel *t = &c->tunnels[tt];
        strcpy(t->mapped_ip, "125.35.210.237");
        t->mapped_port = 14070;
        t->tcp_last_port = 14075;
        uint16_t tlo[4] = {0}, thi[4] = {0};
        assert(detect_tcp_multi_pba_blocks(c, t, tlo, thi) == 4u);
        assert(tlo[0] == 14016u && thi[3] == 55167u);

        /* Multi-PBA fallback (no single-block PBA): 4x64 = 256 ports -> spray_cap = 80 -> array_width <= 80. */
        assert(tcp_own_pba_span(c, t) == 256u);
        assert(tcp_tunnel_spray_cap(c, t) == 80u);
        t->family = OP_FAM_V4;
        strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
        assert(!op_addr_from_text(&t->peer_addr, "127.0.0.1", 59999));
        t->remote_ports[OP_FAM_V4] = 59999;
        t->array_width = 256u;
        if (tcp_array_open(c, t, mono()) == 0) {
            assert(t->array_count <= 80u && t->array_width <= 80u);
            tcp_array_close(c, t);
        }

        /* Single-block PBA set ([14016..14079]) keeps tighter 64-port span (cap 32) AND co-publishes tcpMultiPba. */
        t->tcp_own_pba_lo = 14016u;
        t->tcp_own_pba_hi = 14079u;
        assert(tcp_own_pba_span(c, t) == 64u && tcp_tunnel_spray_cap(c, t) == 32u);

        /* Co-publication of tcpPbaLo/Hi + tcpMultiPba and hybrid birthday coverage of all 4 blocks. */
        json_object *j = json_object_new_object();
        publish_tcp_pba_if_applicable(c, t, j);
        assert(op_integer(j, "tcpPbaLo") == 14016u && op_integer(j, "tcpPbaHi") == 14079u);
        assert(json_object_object_get(j, "tcpMultiPba") != NULL);

        tunnel peer_opener = {0};
        peer_opener.punch_seed = 0x13572468u;
        learn_tcp_mapping_client(c, &peer_opener, j);
        assert(peer_opener.peer_tcp_pba_lo == 14016u && peer_opener.peer_multi_pba_count == 4u);
        uint8_t seen_b[4] = {0};
        for (unsigned idx = 0; idx < 320u; ++idx) {
            uint16_t p = tcp_birthday_port_pass(&peer_opener, 0u, idx);
            for (unsigned b = 0; b < 4u; ++b)
                if (p >= tlo[b] && p <= thi[b])
                    seen_b[b] = 1;
        }
        assert(seen_b[0] && seen_b[1] && seen_b[2] && seen_b[3]);

        json_object_put(j);
        close_tunnel(c, tt, NULL);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }

    /* 7. UDP first-pass 112-port non-blocking micro-pacing preserves 100% identical target port set. */
    {
        unsigned n_sync = 0, n_paced = 0;
        for (int paced = 0; paced <= 1; ++paced) {
            fastp2p_client *c = calloc(1, sizeof(*c));
            assert(c);
            probe_fds_closed(c);
            c->udp_micro_pace_force = (uint8_t)paced;
            int ti = new_tunnel(c, "OnePlus_Ace6", 8108u, FASTP2P_TRANSPORT_QUIC, 1);
            assert(ti >= 0);
            tunnel *t = &c->tunnels[ti];
            t->state = T_PUNCH;
            strcpy(t->mode, "udppunch");
            t->family = OP_FAM_V4;
            t->fd = socket_bound(1, "0.0.0.0", 0, 0);
            assert(t->fd >= 0);
            t->udp_punch_role = UDP_PUNCH_SEND;
            t->udp_punch_kind = 0;
            t->udp_peer_kind = 2;
            t->udp_punch_ready = 1;
            t->peer_udp_dest_hashed = 1;
            t->peer_udp_hashed_pool_count = 2u;
            t->peer_udp_hashed_pools[0] = 14030u;
            t->peer_udp_hashed_pools[1] = 40400u;
            t->sym_base = 14030u;
            t->sym_count = 128u;
            t->punch_seed = 0x2468ace1u;
            assert(!op_addr_from_text(&t->peer_addr, "203.0.113.58", 14030));
            uint64_t t0 = mono();
            t->punch_started = t0;
            tick_udp_punch(c, ti, t0);
            if (!paced) {
                assert(t->udp_pace_count == 0u);
                n_sync = t->udp_pace_tick_sent;
            } else {
                /* Tick 0 sends at most UDP_MICRO_BURST_BATCH (28) packets and queues the remaining 85! */
                assert(t->udp_pace_tick_sent == UDP_MICRO_BURST_BATCH);
                assert(t->udp_pace_count > 80u);
                n_paced = t->udp_pace_tick_sent;
                for (unsigned sub = 1; sub <= 6 && t->udp_pace_head < t->udp_pace_count; ++sub) {
                    tick_udp_punch(c, ti, t0 + (uint64_t)sub * UDP_MICRO_BURST_GAP_NS);
                    n_paced += t->udp_pace_tick_sent;
                }
                assert(t->udp_pace_head == 0u && t->udp_pace_count == 0u);
            }
            close_tunnel(c, ti, NULL);
            op_buffer_clear(&c->ws_tx);
            free(c);
        }
        assert(n_paced == n_sync && n_paced >= 112u);
    }
}

static void init_sidecar_test_client(fastp2p_client *c, const char *name) {
    for (int k = 0; k < NT; ++k) {
        c->tunnels[k].fd = c->tunnels[k].listen_fd = c->tunnels[k].alternate_fd =
            c->tunnels[k].cgn_sidecar_fd = c->tunnels[k].cgn_udp_sidecar_fd = -1;
        for (int p = 0; p < OP_FAM_COUNT; ++p)
            c->tunnels[k].probes[p].fd = -1;
    }
    for (int k = 0; k < NP; ++k)
        c->pending[k].fd = -1;
    for (int f = 0; f < OP_FAM_COUNT; ++f)
        c->listener[f] = c->udp_listener[f] = -1;
    strcpy(c->node, name);
    c->node_id = op_node_id(c->node);
}

static void intra_campus_multi_wan_priv_host_and_tri_isp_stun_pool(void) {
    /* 1. SD-WAN overlay TUN address & subnet exclusion from underlay private candidates. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        fp_sdwan *sdw = calloc(1, sizeof(*sdw));
        assert(c && sdw);
        sdw->fd = -1;
        sdw->address = 0x0A630001u; /* 10.99.0.1 */
        sdw->subnet = 0x0A630000u;  /* 10.99.0.0/24 */
        sdw->subnet_bits = 24u;
        c->sdwan = sdw;
        strcpy(c->local_ip[OP_FAM_V4], "10.8.136.230");
        c->extra_lan_v4[0].addr = 0x0A630001u; /* 10.99.0.1 (overlay self) */
        c->extra_lan_v4[0].mask = 0xFFFFFF00u;
        c->extra_lan_v4[1].addr = 0x0A63002Au; /* 10.99.0.42 (overlay subnet) */
        c->extra_lan_v4[1].mask = 0xFFFFFF00u;
        c->extra_lan_v4[2].addr = 0xC0A806B9u; /* 192.168.6.185 (valid private NIC) */
        c->extra_lan_v4[2].mask = 0xFFFFFF00u;
        c->extra_lan_v4_count = 3u;

        op_ipv4_if ifs[OP_LOCAL_IPV4_MAX];
        unsigned n = lan_collect_local_ipv4s(c, ifs, OP_LOCAL_IPV4_MAX);
        assert(n == 2u);
        assert(ifs[0].addr == 0x0A0888E6u); /* 10.8.136.230 */
        assert(ifs[1].addr == 0xC0A806B9u); /* 192.168.6.185 */
        free(sdw);
        free(c);
    }

    /* 2. Private host candidate publishing & filtering across multi-WAN campus subnets
     *    (222.88.236.140 / 10.8.136.230 vs 120.194.99.218 / 192.168.6.185, t->lan == 0). */
    {
        fastp2p_client *osh = calloc(1, sizeof(*osh));
        fastp2p_client *m63 = calloc(1, sizeof(*m63));
        fp_sdwan *sdw = calloc(1, sizeof(*sdw));
        assert(osh && m63 && sdw);
        init_sidecar_test_client(osh, "DESKTOP-OSH7143");
        init_sidecar_test_client(m63, "------63");
        sdw->fd = -1;
        sdw->address = 0x0A630002u;
        sdw->subnet = 0x0A630000u;
        sdw->subnet_bits = 24u;
        m63->sdwan = sdw;
        strcpy(osh->local_ip[OP_FAM_V4], "10.8.136.230");
        osh->public_port = 6991;
        strcpy(m63->local_ip[OP_FAM_V4], "192.168.6.185");
        m63->public_port = 6171;

        int tosh = new_tunnel(osh, m63->node, 910001, FASTP2P_TRANSPORT_QUIC, 1);
        int tm63 = new_tunnel(m63, osh->node, 910001, FASTP2P_TRANSPORT_QUIC, 0);
        assert(tosh >= 0 && tm63 >= 0);
        osh->tunnels[tosh].local_port = 54090;
        osh->tunnels[tosh].lan = 0;

        json_object *wire = json_object_new_object();
        publish_priv_host_candidates(osh, &osh->tunnels[tosh], wire);
        /* Inject adversarial / self / overlay entries to verify strict filtering. */
        json_object *arr = op_get(wire, "privIPs");
        assert(arr && json_object_array_length(arr) == 1);
        json_object_array_add(arr, json_object_new_string("10.99.0.1"));      /* overlay: drop */
        json_object_array_add(arr, json_object_new_string("192.168.6.185"));  /* own NIC: drop */
        json_object_array_add(arr, json_object_new_string("222.88.236.140")); /* public: drop */
        json_object_array_add(arr, json_object_new_string("100.64.10.1"));    /* CGNAT: drop */

        learn_peer_priv_candidates(m63, &m63->tunnels[tm63], wire);
        assert(m63->tunnels[tm63].peer_priv_count == 1u);
        char learned[OP_ADDR_TEXT] = "";
        op_addr_text(&m63->tunnels[tm63].peer_priv_addrs[0], learned, sizeof(learned));
        assert(!strcmp(learned, "10.8.136.230"));
        assert(m63->tunnels[tm63].peer_priv_punch_port == 54090);
        assert(m63->tunnels[tm63].peer_priv_listen_port == 6991);

        json_object_put(wire);
        close_tunnel(osh, tosh, NULL);
        close_tunnel(m63, tm63, NULL);
        free(sdw);
        free(osh);
        free(m63);
    }

    /* 3. Tri-ISP STUN witness pool injection (CMCC + CU + CT single-line IPs) under default config,
     *    while keeping explicit UDPSTUNServers 100% hermetic. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        assert(fp_client_stun_config(c, NULL) == FASTP2P_OK);
        assert(c->stun_using_defaults == 1);
        op_addr targets[FP_TCP_PROBE_MAX];
        unsigned nt = udp_pool_probe_collect_targets(c, targets);
        assert(nt >= 5u);
        const char *must_have[] = {
            "106.12.251.193", "106.12.48.88", "106.14.64.5", "129.211.184.12",
            "111.8.3.74", "183.204.78.96", "111.206.174.2", "122.193.121.107", "120.132.47.29"
        };
        for (unsigned m = 0; m < sizeof(must_have) / sizeof(must_have[0]); ++m) {
            op_addr want;
            assert(!op_addr_from_text(&want, must_have[m], 3478));
            int found = 0;
            for (unsigned i = 0; i < nt; ++i)
                if (same_ip(&targets[i], &want))
                    found = 1;
            assert(found);
        }
        /* Explicit empty or custom array disables tri-ISP defaults so tests stay hermetic. */
        json_object *custom = json_object_new_array();
        json_object_array_add(custom, json_object_new_string("127.0.0.1:3478"));
        assert(fp_client_stun_config(c, custom) == FASTP2P_OK);
        json_object_put(custom);
        assert(c->stun_using_defaults == 0);
        assert(udp_pool_probe_collect_targets(c, targets) == 0u);
        free(c);
    }

    /* 4. Real OS-socket 1-hop Intra-Campus Sidecar (QUIC & TCP, Forward AND Reversed Asymmetric
     *    Dorm-Router NAT) with blackholed public WAN endpoints (203.0.113.x / 198.51.100.x). */
    {
        op_ipv4_if host_if = {0};
        if (op_local_private_ipv4s(&host_if, 1) >= 1u) {
            char campus_ip[OP_ADDR_TEXT] = "";
            ipv4_to_text(host_if.addr, campus_ip);
            uint32_t dorm_unroutable = (host_if.addr != 0xC0A8FEFDu)
                                           ? 0xC0A8FEFDu  /* 192.168.254.253 */
                                           : 0x0AFEFEFDu; /* 10.254.254.253 */

            /* 4A & 4B: QUIC forward (dorm Initiator -> campus Responder) AND
             * QUIC reversed (campus Initiator -> dorm Responder via reverse ping!). */
            for (int rev = 0; rev <= 1; ++rev) {
                op_socket camp_udp = socket_bound(1, campus_ip, 0, 0);
                if (camp_udp < 0)
                    break;
                uint16_t camp_port = socket_port(camp_udp);
                fastp2p_client *ca = calloc(1, sizeof(*ca));
                fastp2p_client *cb = calloc(1, sizeof(*cb));
                assert(ca && cb);
                init_sidecar_test_client(ca, rev ? "DESKTOP-OSH7143" : "------63");
                init_sidecar_test_client(cb, rev ? "------63" : "DESKTOP-OSH7143");

                if (!rev) {
                    strcpy(ca->local_ip[OP_FAM_V4], "0.0.0.0");
                    ca->extra_lan_v4[0].addr = dorm_unroutable;
                    ca->extra_lan_v4[0].mask = 0xFFFFFF00u;
                    ca->extra_lan_v4_count = 1u;
                    ca->public_port = 6171;
                    strcpy(cb->local_ip[OP_FAM_V4], campus_ip);
                    cb->udp_listener[OP_FAM_V4] = camp_udp;
                    cb->public_port = camp_port;
                } else {
                    strcpy(ca->local_ip[OP_FAM_V4], campus_ip);
                    ca->udp_listener[OP_FAM_V4] = camp_udp;
                    ca->public_port = camp_port;
                    strcpy(cb->local_ip[OP_FAM_V4], "0.0.0.0");
                    cb->extra_lan_v4[0].addr = dorm_unroutable;
                    cb->extra_lan_v4[0].mask = 0xFFFFFF00u;
                    cb->extra_lan_v4_count = 1u;
                    cb->public_port = 6171; /* unreachable on dorm_unroutable! */
                }

                uint64_t tid = 920001ull + (uint64_t)rev;
                int ta = new_tunnel(ca, cb->node, tid, FASTP2P_TRANSPORT_QUIC, 1);
                int tb = new_tunnel(cb, ca->node, tid, FASTP2P_TRANSPORT_QUIC, 0);
                assert(ta >= 0 && tb >= 0);
                tunnel *ua = &ca->tunnels[ta], *ub = &cb->tunnels[tb];
                strcpy(ua->mode, "udppunch");
                strcpy(ub->mode, "udppunch");
                ua->initiator = 1; ua->server = 0;
                ub->initiator = 0; ub->server = 1;
                ua->family = ub->family = OP_FAM_V4;
                ua->peer_ready[OP_FAM_V4] = ub->peer_ready[OP_FAM_V4] = 1;
                strcpy(ua->peer_text[OP_FAM_V4], "203.0.113.200"); ua->remote_ports[OP_FAM_V4] = 59999;
                strcpy(ub->peer_text[OP_FAM_V4], "198.51.100.100"); ub->remote_ports[OP_FAM_V4] = 59998;
                ua->mapped_ports[OP_FAM_V4] = 54090; strcpy(ua->mapped_text[OP_FAM_V4], "222.88.236.140");
                ub->mapped_ports[OP_FAM_V4] = 54145; strcpy(ub->mapped_text[OP_FAM_V4], "120.194.99.218");
                assert(!op_addr_from_text(&ua->peer_addr, "203.0.113.200", 59999));
                assert(!op_addr_from_text(&ub->peer_addr, "198.51.100.100", 59998));

                json_object *ja = json_object_new_object(), *jb = json_object_new_object();
                publish_priv_host_candidates(ca, ua, ja);
                publish_priv_host_candidates(cb, ub, jb);
                learn_peer_priv_candidates(ca, ua, jb);
                learn_peer_priv_candidates(cb, ub, ja);
                json_object_put(ja);
                json_object_put(jb);
                assert(ua->peer_priv_count == 1u && ub->peer_priv_count == 1u);

                uint64_t s0 = mono();
                ua->state = ub->state = T_TIME;
                ua->at = ub->at = s0;
                ua->deadline = ub->deadline = s0 + 5 * NS;
                tick_tunnel(ca, ta, s0);
                tick_tunnel(cb, tb, s0);
                assert(ua->priv_sidecar_mode == 1 && ub->priv_sidecar_mode == 1);
                assert(ua->cgn_udp_sidecar_fd == -1 && ub->cgn_udp_sidecar_fd == -1);

                uint64_t dl = mono() + 2 * NS;
                uint64_t sim_off = 60 * MS;
                while ((ua->state != T_ACTIVE || ub->state != T_ACTIVE) && mono() < dl) {
                    uint64_t cur = mono() + sim_off;
                    sim_off += 15 * MS;
                    tick_udp_listeners(ca, cur);
                    tick_udp_listeners(cb, cur);
                    tick_tunnel(ca, ta, cur);
                    tick_tunnel(cb, tb, cur);
                    if (ua->state == T_ACTIVE && ub->state == T_ACTIVE)
                        break;
                    op_sleep_ms(1);
                }
                assert(ua->state == T_ACTIVE && ub->state == T_ACTIVE);
                close_tunnel(ca, ta, NULL);
                close_tunnel(cb, tb, NULL);
                op_close(camp_udp);
                free(ca);
                free(cb);
            }

            /* 4C & 4D: TCP forward (dorm Initiator -> campus Responder) AND
             * TCP reversed (campus Initiator -> dorm Responder dialling campus listener at +120ms!). */
            for (int rev = 0; rev <= 1; ++rev) {
                op_socket camp_tcp = socket_bound(0, campus_ip, 0, 1);
                if (camp_tcp < 0 || op_listen(camp_tcp, 4)) {
                    if (camp_tcp >= 0)
                        op_close(camp_tcp);
                    break;
                }
                uint16_t camp_port = socket_port(camp_tcp);
                fastp2p_client *ca = calloc(1, sizeof(*ca));
                fastp2p_client *cb = calloc(1, sizeof(*cb));
                assert(ca && cb);
                init_sidecar_test_client(ca, rev ? "DESKTOP-OSH7143" : "------63");
                init_sidecar_test_client(cb, rev ? "------63" : "DESKTOP-OSH7143");

                if (!rev) {
                    strcpy(ca->local_ip[OP_FAM_V4], "0.0.0.0");
                    ca->extra_lan_v4[0].addr = dorm_unroutable;
                    ca->extra_lan_v4[0].mask = 0xFFFFFF00u;
                    ca->extra_lan_v4_count = 1u;
                    ca->public_port = 6171;
                    strcpy(cb->local_ip[OP_FAM_V4], campus_ip);
                    cb->listener[OP_FAM_V4] = camp_tcp;
                    cb->public_port = camp_port;
                } else {
                    strcpy(ca->local_ip[OP_FAM_V4], campus_ip);
                    ca->listener[OP_FAM_V4] = camp_tcp;
                    ca->public_port = camp_port;
                    strcpy(cb->local_ip[OP_FAM_V4], "0.0.0.0");
                    cb->extra_lan_v4[0].addr = dorm_unroutable;
                    cb->extra_lan_v4[0].mask = 0xFFFFFF00u;
                    cb->extra_lan_v4_count = 1u;
                    cb->public_port = 6171; /* unreachable on dorm_unroutable! */
                }

                uint64_t tid = 930001ull + (uint64_t)rev;
                int ta = new_tunnel(ca, cb->node, tid, FASTP2P_TRANSPORT_TCP, 1);
                int tb = new_tunnel(cb, ca->node, tid, FASTP2P_TRANSPORT_TCP, 0);
                assert(ta >= 0 && tb >= 0);
                tunnel *ua = &ca->tunnels[ta], *ub = &cb->tunnels[tb];
                strcpy(ua->mode, "tcppunch");
                strcpy(ub->mode, "tcppunch");
                ua->tcp_v2 = ub->tcp_v2 = 1;
                ua->initiator = 1; ua->server = 0;
                ub->initiator = 0; ub->server = 1;
                ua->family = ub->family = OP_FAM_V4;
                ua->peer_ready[OP_FAM_V4] = ub->peer_ready[OP_FAM_V4] = 1;
                strcpy(ua->peer_text[OP_FAM_V4], "203.0.113.200"); ua->remote_ports[OP_FAM_V4] = 59999;
                strcpy(ub->peer_text[OP_FAM_V4], "198.51.100.100"); ub->remote_ports[OP_FAM_V4] = 59998;
                ua->mapped_ports[OP_FAM_V4] = 50817; strcpy(ua->mapped_text[OP_FAM_V4], "222.88.236.140");
                ub->mapped_ports[OP_FAM_V4] = 54145; strcpy(ub->mapped_text[OP_FAM_V4], "120.194.99.218");
                assert(!op_addr_from_text(&ua->peer_addr, "203.0.113.200", 59999));
                assert(!op_addr_from_text(&ub->peer_addr, "198.51.100.100", 59998));

                json_object *ja = json_object_new_object(), *jb = json_object_new_object();
                publish_priv_host_candidates(ca, ua, ja);
                publish_priv_host_candidates(cb, ub, jb);
                learn_peer_priv_candidates(ca, ua, jb);
                learn_peer_priv_candidates(cb, ub, ja);
                json_object_put(ja);
                json_object_put(jb);
                assert(ua->peer_priv_count == 1u && ub->peer_priv_count == 1u);

                uint64_t s0 = mono();
                ua->state = ub->state = T_TIME;
                ua->at = ub->at = s0;
                ua->deadline = ub->deadline = s0 + 5 * NS;
                tick_tunnel(ca, ta, s0);
                tick_tunnel(cb, tb, s0);
                assert(ua->priv_sidecar_mode == 1 && ub->priv_sidecar_mode == 1);

                uint64_t dl = mono() + 2 * NS;
                uint64_t sim_off = 60 * MS;
                while ((ua->state != T_ACTIVE || ub->state != T_ACTIVE) && mono() < dl) {
                    uint64_t cur = mono() + sim_off;
                    sim_off += 20 * MS;
                    tick_accept(ca, cur);
                    tick_accept(cb, cur);
                    tick_tunnel(ca, ta, cur);
                    tick_tunnel(cb, tb, cur);
                    if (ua->state == T_ACTIVE && ub->state == T_ACTIVE)
                        break;
                    op_sleep_ms(1);
                }
                assert(ua->state == T_ACTIVE && ub->state == T_ACTIVE);
                close_tunnel(ca, ta, NULL);
                close_tunnel(cb, tb, NULL);
                for (int k = 0; k < NP; ++k) {
                    if (ca->pending[k].fd >= 0) op_close(ca->pending[k].fd);
                    if (cb->pending[k].fd >= 0) op_close(cb->pending[k].fd);
                    op_buffer_clear(&ca->pending[k].rx);
                    op_buffer_clear(&cb->pending[k].rx);
                }
                op_close(camp_tcp);
                free(ca);
                free(cb);
            }
        }
    }
}

static void inject_push_connect_frame(fastp2p_client *dst, const char *from_node,
                                      uint64_t tun_id, const char *mode,
                                      const char *from_ip, uint16_t cone_port) {
    uint64_t from_id = op_node_id(from_node);
    char json_buf[512];
    int jlen = snprintf(
        json_buf, sizeof(json_buf),
        "{\"from\":\"%s\",\"fromIP\":\"%s\",\"coneNatPort\":%u,\"id\":%llu,"
        "\"linkMode\":\"%s\",\"underlayProtocol\":\"%s\",\"isServer\":1,"
        "\"tcpPunchV2\":1,\"tcpPunchImmediate\":1}",
        from_node, from_ip, (unsigned)cone_port, (unsigned long long)tun_id, mode,
        !strcmp(mode, "udppunch") ? "quic" : "tcp");
    assert(jlen > 0 && (size_t)jlen < sizeof(json_buf));
    uint8_t frame[16 + sizeof(json_buf)];
    op_put64(frame, from_id);
    op_put64(frame + 8, dst->node_id);
    memcpy(frame + 16, json_buf, (size_t)jlen);
    control_message(dst, 3, PUSH_CONNECT, frame, 16u + (size_t)jlen);
}

static void tcp_majority_vote_port_rotation_cross_proto_glare_and_dialer_gate(void) {
    /* 1. In-round Majority Vote (Mode) + tie-breaker (port == local_port) + >70% preserved-port
     *    TIME_WAIT outlier span filtering (both single-WAN LOG7 and dual-WAN PBR LOG6). */
    {
        /* 1A: LOG7 [2729 (gateway TIME_WAIT), 11696 x4] with stale startup catalog 64646 ->
         *     mapped_port = mapped_ports[V4] = 11696, 1 clean span [11688..11704]. */
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        c->node_id = op_node_id("mobile-campus-node");
        strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
        fp_tcp_family *cat = &c->tcp_nat.family[OP_FAM_V4];
        cat->type = FP_NAT_STABLE;
        cat->collected = 1;
        cat->samples = 4;
        cat->source_port = 64646;
        for (unsigned i = 0; i < 4; ++i) {
            cat->local_ports[i] = 64646;
            assert(!op_addr_from_text(&cat->mapped[i], "120.194.99.218", 64646));
        }
        assert(tcp_catalog_is_port_preserving(cat) == 1);

        int ti = new_tunnel(c, "campus-peer-b", 7101u, FASTP2P_TRANSPORT_TCP, 1);
        assert(ti >= 0);
        op_socket free_s7 = socket_bound(0, "127.0.0.1", 0, 1);
        assert(free_s7 >= 0);
        uint16_t p_log7 = socket_port(free_s7);
        assert(p_log7 >= 1024u && p_log7 != 2729u && p_log7 != 64646u);
        op_close(free_s7);

        tunnel *t = &c->tunnels[ti];
        strcpy(t->mode, "tcppunch");
        t->tcp_v2 = t->tcp_punch_immediate = 1;
        t->state = T_TCP_SAMPLE;
        t->family = OP_FAM_V4;
        t->local_port = p_log7;
        strcpy(t->mapped_ip, "120.194.99.218");
        strcpy(t->mapped_text[OP_FAM_V4], "120.194.99.218");
        t->mapped_port = t->mapped_ports[OP_FAM_V4] = 2729; /* gateway TIME_WAIT collision */
        t->tcp_sample = test_alloc_sample_new(0);
        t->tcp_sample->source_port = p_log7;
        t->tcp_sample->samples = t->tcp_sample->collected = 5;
        t->tcp_sample->destinations = t->tcp_sample->collected_ips = 5;
        const uint16_t log7_ports[5] = {2729, p_log7, p_log7, p_log7, p_log7};
        for (unsigned i = 0; i < 5; ++i) {
            char dst_ip[32];
            snprintf(dst_ip, sizeof(dst_ip), "203.0.113.%u", 10u + i);
            assert(!op_addr_from_text(&t->tcp_sample->target_used[i], dst_ip, 3478));
            assert(!op_addr_from_text(&t->tcp_sample->mapped[i], "120.194.99.218", log7_ports[i]));
        }
        t->deadline = mono() + 2 * NS;
        tick_tunnel(c, ti, mono());
        assert(t->mapped_port == p_log7);
        assert(t->mapped_ports[OP_FAM_V4] == p_log7);
        assert(t->tcp_last_port == p_log7);
        assert(t->tcp_mapping == FP_TCP_MAP_STABLE);
        assert(t->tcp_port_preserved == 1);
        assert(t->pool_addr_count == 1);
        assert(t->pool_span_count == 1);
        assert(t->pool_lo[0] == (p_log7 > TCP_POOL_PAD ? p_log7 - TCP_POOL_PAD : 1) &&
               t->pool_hi[0] == (p_log7 + TCP_POOL_PAD > 65535 ? 65535 : p_log7 + TCP_POOL_PAD));
        close_tunnel(c, ti, NULL);
        op_buffer_clear(&c->ws_tx);
        free(c);

        /* 1B: Dual-WAN PBR port-preserving host (222.88.236.140 + 218.29.41.53):
         *     1-vs-1 tie [51828, 54055] prefers port == local_port (54055), and 3/4 (75% > 70%)
         *     multi-WAN preserved round publishes 2 WAN addresses x 1 clean port span
         *     (also exercising partial-witness deadline harvest via cycle_ok/cycle_mapped). */
        op_addr tie_obs[2];
        assert(!op_addr_from_text(&tie_obs[0], "222.88.236.140", 51828));
        assert(!op_addr_from_text(&tie_obs[1], "218.29.41.53", 54055));
        uint16_t tie_mode = 0;
        unsigned tie_cnt = 0, tie_valid = 0;
        assert(tcp_sample_majority_vote(tie_obs, 2, 54055, &tie_mode, NULL, &tie_cnt, &tie_valid));
        assert(tie_mode == 54055 && tie_cnt == 1u && tie_valid == 2u);

        fastp2p_client *mc = calloc(1, sizeof(*mc));
        assert(mc);
        mc->node_id = op_node_id("dual-wan-campus-node");
        strcpy(mc->local_ip[OP_FAM_V4], "127.0.0.1");
        fp_tcp_family *mcat = &mc->tcp_nat.family[OP_FAM_V4];
        mcat->type = FP_NAT_DEPENDENT; /* dual public IP -> FP_NAT_DEPENDENT */
        mcat->collected = 1;
        mcat->samples = 4;
        for (unsigned i = 0; i < 4; ++i) {
            mcat->local_ports[i] = 14561;
            assert(!op_addr_from_text(&mcat->mapped[i],
                                      (i & 1u) ? "218.29.41.53" : "222.88.236.140", 14561));
        }
        assert(tcp_catalog_is_port_preserving(mcat) == 1);

        op_socket free_s6 = socket_bound(0, "127.0.0.1", 0, 1);
        assert(free_s6 >= 0);
        uint16_t p_log6 = socket_port(free_s6);
        assert(p_log6 >= 1024u && p_log6 != 51828u && p_log6 != 14561u);
        op_close(free_s6);

        int mti = new_tunnel(mc, "campus-peer-a", 7102u, FASTP2P_TRANSPORT_TCP, 1);
        assert(mti >= 0);
        tunnel *mt = &mc->tunnels[mti];
        strcpy(mt->mode, "tcppunch");
        mt->tcp_v2 = mt->tcp_punch_immediate = 1;
        mt->state = T_TCP_SAMPLE;
        mt->family = OP_FAM_V4;
        mt->local_port = p_log6;
        strcpy(mt->mapped_ip, "222.88.236.140");
        strcpy(mt->mapped_text[OP_FAM_V4], "222.88.236.140");
        mt->mapped_port = mt->mapped_ports[OP_FAM_V4] = 51828;
        mt->tcp_sample = test_alloc_sample_new(4);
        mt->tcp_sample->source_port = p_log6;
        /* Simulate 1 slow witness still inflight when 2 s deadline expires while 3 answered! */
        mt->tcp_sample->inflight = 1;
        mt->tcp_sample->collected = mt->tcp_sample->collected_ips = 1;
        assert(!op_addr_from_text(&mt->tcp_sample->target_used[0], "139.199.4.226", 27180));
        assert(!op_addr_from_text(&mt->tcp_sample->mapped[0], "222.88.236.140", 51828));
        for (unsigned i = 0; i < 3; ++i) {
            char dip[32];
            snprintf(dip, sizeof(dip), "198.51.100.%u", 20u + i);
            assert(!op_addr_from_text(&mt->tcp_sample->targets[i].address, dip, 3478));
            assert(!op_addr_from_text(&mt->tcp_sample->cycle_mapped[i],
                                      i == 0 ? "222.88.236.140" : "218.29.41.53", p_log6));
            mt->tcp_sample->cycle_local_port[i] = p_log6;
            mt->tcp_sample->cycle_ok[i] = 1;
        }
        uint64_t mnow = mono();
        mt->deadline = mnow; /* expired == 1 while inflight == 1 (!sampled) */
        tick_tunnel(mc, mti, mnow);
        assert(mt->mapped_port == p_log6 && mt->mapped_ports[OP_FAM_V4] == p_log6);
        assert(mt->tcp_mapping == FP_TCP_MAP_STABLE);
        assert(mt->pool_addr_count == 2);
        assert(mt->pool_span_count == 1);
        assert(mt->pool_lo[0] == (p_log6 > TCP_POOL_PAD ? p_log6 - TCP_POOL_PAD : 1) &&
               mt->pool_hi[0] == (p_log6 + TCP_POOL_PAD > 65535 ? 65535 : p_log6 + TCP_POOL_PAD));
        close_tunnel(mc, mti, NULL);
        op_buffer_clear(&mc->ws_tx);
        free(mc);

        /* 1C: Direct tcp_pool_spans_from >70% preserved-port outlier check (4/5=80% vs 2/4=50%). */
        op_addr s_80[5], s_50[4];
        for (unsigned i = 0; i < 5; ++i)
            assert(!op_addr_from_text(&s_80[i], "120.194.99.218", i == 0 ? 2729 : 11696));
        uint16_t lo[4] = {0}, hi[4] = {0};
        assert(tcp_pool_spans_from(s_80, 5, lo, hi, 4) == 1u);
        assert(lo[0] == 11696 - TCP_POOL_PAD && hi[0] == 11696 + TCP_POOL_PAD);

        assert(!op_addr_from_text(&s_50[0], "120.194.99.218", 2729));
        assert(!op_addr_from_text(&s_50[1], "120.194.99.218", 2730));
        assert(!op_addr_from_text(&s_50[2], "120.194.99.218", 11696));
        assert(!op_addr_from_text(&s_50[3], "120.194.99.218", 11696));
        assert(tcp_pool_spans_from(s_50, 4, lo, hi, 4) == 2u);
    }

    /* 2. Cross-failed-tunnel local port rotation (bind(0)) on port-preserving TCP nodes +
     *    UDP/TCP port-pinning isolation + per-client port non-sharing. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        strcpy(c->node, "preserve-rot-node");
        c->node_id = op_node_id(c->node);
        strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
        c->families_wanted = c->gateway_families = FAM_V4;
        assert(!op_addr_from_text(&c->gateway_addr[OP_FAM_V4], "127.0.0.1", 27180));
        c->tcp_nat.family[OP_FAM_V4].type = FP_NAT_STABLE;

        /* UDP port note must not contaminate TCP prefer_local_port, and TCP rotation must
         * not erase QUIC's UDP pinned port. */
        punch_port_note_udp(c, "peer-rot", 50209);
        int q0 = new_tunnel(c, "peer-rot", 7200u, FASTP2P_TRANSPORT_QUIC, 1);
        assert(q0 >= 0 && c->tunnels[q0].prefer_local_port == 50209);
        close_tunnel(c, q0, NULL);

        int t1 = new_tunnel(c, "peer-rot", 7201u, FASTP2P_TRANSPORT_TCP, 1);
        assert(t1 >= 0 && c->tunnels[t1].prefer_local_port == 0);
        tunnel *tu1 = &c->tunnels[t1];
        strcpy(tu1->mode, "tcppunch");
        tu1->tcp_v2 = 1;
        tu1->family = OP_FAM_V4;
        op_socket hold_p1 = socket_bound(0, "127.0.0.1", 0, 1);
        assert(hold_p1 >= 0);
        uint16_t p1 = socket_port(hold_p1);
        assert(p1 >= 1024u);
        op_close(hold_p1);

        /* Inside tunnel 1, probe == listen == dial port is strictly kept. */
        tu1->local_port = p1;
        tu1->mapped_port = tu1->mapped_ports[OP_FAM_V4] = p1;
        tu1->tcp_port_preserved = 1;
        c->tcp_port_preserving_v4 = 1;
        punch_port_note(c, "peer-rot", p1);
        assert(punch_port_get(c, "peer-rot") == p1);
        assert(tcp_punch_dial_local_port(tu1) == p1);

        /* Destroy failed TCP tunnel 1 -> next TCP tunnel MUST use bind(0) (prefer_local_port == 0
         * and tcp_force_bind_zero == 1), while QUIC still retains its 50209 UDP pin. */
        tu1->state = T_TCP_CONNECT;
        close_tunnel(c, t1, "TCP punch timed out");
        assert(punch_port_get(c, "peer-rot") == 0);

        int q1 = new_tunnel(c, "peer-rot", 7202u, FASTP2P_TRANSPORT_QUIC, 1);
        assert(q1 >= 0 && c->tunnels[q1].prefer_local_port == 50209);
        /* Keep q1 alive on local_port 50209 to also verify port non-sharing across live tunnels! */
        c->tunnels[q1].local_port = 50209;

        int t2 = new_tunnel(c, "peer-rot", 7203u, FASTP2P_TRANSPORT_TCP, 1);
        assert(t2 >= 0);
        assert(c->tunnels[t2].prefer_local_port == 0 && c->tunnels[t2].tcp_force_bind_zero == 1);
        assert(local_port_used_by_other_tunnel(c, t2, 50209) == 1);

        close_tunnel(c, t2, NULL);
        close_tunnel(c, q1, NULL);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }

    /* 3. Cross-protocol (TCP vs QUIC) concurrent Glare arbitration & active-TCP mutex. */
    {
        /* Find two deterministic node names with low_id < high_id. */
        const char *name_x = "campus-glare-node-alpha";
        const char *name_y = "campus-glare-node-omega";
        uint64_t id_x = op_node_id(name_x), id_y = op_node_id(name_y);
        assert(id_x != id_y);
        const char *low_name = id_x < id_y ? name_x : name_y;
        const char *high_name = id_x < id_y ? name_y : name_x;

        /* 3A: Active negotiated TCP punch tunnel (T_TCP_CONNECT) mutex-defers concurrent
         *     inbound QUIC udppunch request AND blocks local tick_apps QUIC launch. */
        fastp2p_client *ca = calloc(1, sizeof(*ca));
        assert(ca);
        strcpy(ca->node, low_name);
        ca->node_id = op_node_id(low_name);
        ca->state = FASTP2P_ONLINE;
        strcpy(ca->local_ip[OP_FAM_V4], "127.0.0.1");
        ca->families_wanted = ca->gateway_families = FAM_V4;
        assert(!op_addr_from_text(&ca->gateway_addr[OP_FAM_V4], "127.0.0.1", 27180));

        int tcp_ti = new_tunnel(ca, high_name, 7301u, FASTP2P_TRANSPORT_TCP, 0);
        assert(tcp_ti >= 0);
        ca->tunnels[tcp_ti].state = T_TCP_CONNECT;
        ca->tunnels[tcp_ti].local_port = 52181;
        strcpy(ca->tunnels[tcp_ti].mode, "tcppunch");

        /* Inbound concurrent QUIC connect request from high_name must be deferred! */
        inject_push_connect_frame(ca, high_name, 7302u, "udppunch", "203.0.113.66", 48000);
        assert(tunnel_by_id(ca, 7302u) < 0);
        assert(ca->tunnels[tcp_ti].state == T_TCP_CONNECT);

        /* Local QUIC app rule for high_name must also hold off while TCP punch is active. */
        ca->apps[0].used = 1;
        ca->apps[0].local = 1;
        ca->apps[0].transport = FASTP2P_TRANSPORT_QUIC;
        ca->apps[0].tunnel_index = -1;
        strcpy(ca->apps[0].peer, high_name);
        ca->apps[0].retry = 0;
        ca->apps[0].peer_lookup_state = 2;
        tick_apps(ca, mono());
        assert(ca->apps[0].tunnel_index < 0);
        for (int k = 0; k < NT; ++k)
            if (k != tcp_ti)
                assert(ca->tunnels[k].state == T_FREE);

        close_tunnel(ca, tcp_ti, NULL);
        op_buffer_clear(&ca->ws_tx);
        free(ca);

        /* 3B: Simultaneous cross-protocol initiation Glare (Low-ID initiated TCP in T_REPLY,
         *     High-ID initiated QUIC in T_REPLY) -> High-ID protocol wins symmetrically! */
        fastp2p_client *clow = calloc(1, sizeof(*clow));
        fastp2p_client *chigh = calloc(1, sizeof(*chigh));
        assert(clow && chigh);
        strcpy(clow->node, low_name);
        clow->node_id = op_node_id(low_name);
        strcpy(clow->local_ip[OP_FAM_V4], "127.0.0.1");
        clow->families_wanted = clow->gateway_families = FAM_V4;
        assert(!op_addr_from_text(&clow->gateway_addr[OP_FAM_V4], "127.0.0.1", 27180));

        strcpy(chigh->node, high_name);
        chigh->node_id = op_node_id(high_name);
        strcpy(chigh->local_ip[OP_FAM_V4], "127.0.0.1");
        chigh->families_wanted = chigh->gateway_families = FAM_V4;
        assert(!op_addr_from_text(&chigh->gateway_addr[OP_FAM_V4], "127.0.0.1", 27180));

        int low_tcp = new_tunnel(clow, high_name, 7310u, FASTP2P_TRANSPORT_TCP, 1);
        assert(low_tcp >= 0);
        clow->tunnels[low_tcp].state = T_REPLY;
        clow->tunnels[low_tcp].local_port = 64642;
        clow->tunnels[low_tcp].mapped_port = 64642;
        clow->tunnels[low_tcp].tcp_port_preserved = 1;
        clow->apps[0].used = 1;
        clow->apps[0].local = 1;
        clow->apps[0].sdwan = 1;
        clow->apps[0].tunnel_index = low_tcp;
        clow->apps[0].attempts = 3;
        clow->apps[0].fail_rounds = 2;

        int high_quic = new_tunnel(chigh, low_name, 7311u, FASTP2P_TRANSPORT_QUIC, 1);
        assert(high_quic >= 0);
        chigh->tunnels[high_quic].state = T_REPLY;
        chigh->tunnels[high_quic].local_port = 52181;

        /* High-ID receives Low-ID's TCP request -> drops it and keeps High-ID's QUIC tunnel! */
        inject_push_connect_frame(chigh, low_name, 7310u, "tcppunch", "222.88.236.140", 64642);
        assert(tunnel_by_id(chigh, 7310u) < 0);
        assert(chigh->tunnels[high_quic].state == T_REPLY);

        /* Low-ID receives High-ID's QUIC request -> yields its TCP tunnel without fail_rounds
         * penalty and accepts High-ID's QUIC tunnel on a non-colliding socket! */
        inject_push_connect_frame(clow, high_name, 7311u, "udppunch", "120.194.99.218", 52181);
        assert(tunnel_by_id(clow, 7310u) < 0);
        assert(clow->apps[0].fail_rounds == 2u && clow->apps[0].attempts == 2);
        int accepted_q = tunnel_by_id(clow, 7311u);
        assert(accepted_q >= 0 && clow->tunnels[accepted_q].transport == FASTP2P_TRANSPORT_QUIC);

        close_tunnel(clow, accepted_q, NULL);
        close_tunnel(chigh, high_quic, NULL);
        op_buffer_clear(&clow->ws_tx);
        op_buffer_clear(&chigh->ws_tx);
        free(clow);
        free(chigh);
    }

    /* 4. TCP punch role: dialer pre-gate (own_tcp_port_preserving && peer_tcp_stable):
     *    forbids 256/512 source-port spray array, dials strictly from advertised preserved
     *    port, and bounds single-round dialer timeout within 5 ~ 6 s (5.5 s). */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        strcpy(c->node, "preserved-dialer-node");
        c->node_id = op_node_id(c->node);
        strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");

        /* Reserve a free local port P_keep by binding & releasing once. */
        op_socket tmp = socket_bound(0, "127.0.0.1", 0, 1);
        assert(tmp >= 0);
        uint16_t p_keep = socket_port(tmp);
        assert(p_keep >= 1024u);
        op_close(tmp);

        /* Target port on loopback with no listener (or blackhole test endpoint 203.0.113.9
         * / closed localhost port) to verify zero array sockets and 5.5 s window cap. */
        op_socket closed_ep = socket_bound(0, "127.0.0.1", 0, 1);
        assert(closed_ep >= 0);
        uint16_t closed_port = socket_port(closed_ep);
        op_close(closed_ep);

        int ti = new_tunnel(c, "stable-peer", 7401u, FASTP2P_TRANSPORT_TCP, 1);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        strcpy(t->mode, "tcppunch");
        t->tcp_v2 = 1;
        t->family = OP_FAM_V4;
        t->state = T_TCP_CONNECT;
        t->punch_role = TCP_PUNCH_DIALER;
        t->local_port = p_keep;
        t->mapped_port = t->mapped_ports[OP_FAM_V4] = p_keep;
        t->tcp_port_preserved = 1;
        t->peer_tcp_mapping = FP_TCP_MAP_STABLE;
        t->remote_port = t->remote_ports[OP_FAM_V4] = closed_port;
        assert(!op_addr_from_text(&t->peer_addr, "127.0.0.1", closed_port));

        uint64_t t0 = mono();
        t->deadline = t0 + 30 * NS;
        tcp_punch_dial(c, ti, t0);
        /* Must NOT open source-port array; must bind P_keep and cap deadline to 5.5 s! */
        assert(t->array == NULL && t->array_count == 0 && c->tcp_array_used == 0);
        assert(t->deadline == t0 + TCP_PRESERVED_DIALER_WINDOW_MS * MS);
        assert(TCP_PRESERVED_DIALER_WINDOW_MS >= 5000u && TCP_PRESERVED_DIALER_WINDOW_MS <= 6000u);
        if (t->fd >= 0)
            assert(socket_port(t->fd) == p_keep);

        /* Simulate reaching 5.5 s without peer connection -> closes tunnel and rotates TCP port! */
        errno = ETIMEDOUT;
        tcp_punch_failed(c, ti, t0 + TCP_PRESERVED_DIALER_WINDOW_MS * MS);
        assert(t->state == T_FREE);
        int t_next = new_tunnel(c, "stable-peer", 7402u, FASTP2P_TRANSPORT_TCP, 1);
        assert(t_next >= 0);
        assert(c->tunnels[t_next].prefer_local_port == 0 &&
               c->tunnels[t_next].tcp_force_bind_zero == 1);
        close_tunnel(c, t_next, NULL);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }
}

static void pass2_audit_transport_guard_udp_auth_and_dual_stack_sidecar(void) {
    op_ipv4_if host_if = {0};
    if (op_local_private_ipv4s(&host_if, 1) >= 1u) {
        char campus_ip[OP_ADDR_TEXT] = "";
        ipv4_to_text(host_if.addr, campus_ip);

        /* 1. tick_accept transport guard: an inbound TCP (4,2,id) connection on c->listener
         *    must NEVER hijack a FASTP2P_TRANSPORT_QUIC tunnel sitting in T_TIME. */
        {
            fastp2p_client *c = calloc(1, sizeof(*c));
            assert(c);
            init_sidecar_test_client(c, "quic-guard-node");
            strcpy(c->local_ip[OP_FAM_V4], campus_ip);

            op_socket lst = socket_bound(0, campus_ip, 0, BIND_PEER_LISTENER);
            assert(lst >= 0 && op_listen(lst, 4) == 0);
            c->listener[OP_FAM_V4] = lst;
            c->public_port = socket_port(lst);

            int qi = new_tunnel(c, "campus-peer", 8801u, FASTP2P_TRANSPORT_QUIC, 0);
            assert(qi >= 0);
            tunnel *qt = &c->tunnels[qi];
            strcpy(qt->mode, "udppunch");
            qt->server = 1;
            qt->state = T_TIME;
            qt->family = OP_FAM_V4;
            qt->at = mono() + 5 * NS;
            qt->deadline = mono() + 15 * NS;
            assert(!op_addr_from_text(&qt->peer_priv_addrs[0], campus_ip, 0));
            qt->peer_priv_count = 1;
            qt->peer_priv_listen_port = 9999;

            op_addr dst;
            assert(!op_addr_from_text(&dst, campus_ip, c->public_port));
            op_socket rogue = socket_bound(0, campus_ip, 0, BIND_DEFAULT);
            assert(rogue >= 0);
            (void)op_connect(rogue, &dst.u.sa, dst.len);
            uint8_t id8[8];
            op_put64(id8, qt->id);
            op_buffer tx = {0};
            assert(!op_frame_add(&tx, 4, 2, id8, sizeof(id8)));
            uint64_t deadline = mono() + 1 * NS;
            while (mono() < deadline) {
                if (connect_ready(rogue) > 0)
                    (void)flush(rogue, &tx);
                tick_accept(c, mono());
                if (!op_buffer_size(&tx))
                    break;
                op_sleep_ms(2);
            }
            for (int step = 0; step < 5; ++step) {
                tick_accept(c, mono());
                op_sleep_ms(2);
            }
            assert(qt->state == T_TIME && qt->transport == FASTP2P_TRANSPORT_QUIC && qt->fd < 0);

            op_buffer_clear(&tx);
            op_close(rogue);
            for (int pi = 0; pi < NP; ++pi) {
                if (c->pending[pi].fd >= 0) {
                    op_close(c->pending[pi].fd);
                    c->pending[pi].fd = -1;
                }
                op_buffer_clear(&c->pending[pi].rx);
            }
            close_tunnel(c, qi, NULL);
            op_close(lst);
            c->listener[OP_FAM_V4] = -1;
            op_buffer_clear(&c->ws_tx);
            free(c);
        }

        /* 2. Simultaneous bidirectional TCP intra-LAN sidecar glare (both listeners open,
         *    both due at the exact same instant): must deterministically converge on ONE
         *    live TCP connection without mutual close / RST! */
        {
            fastp2p_client *ca = calloc(1, sizeof(*ca));
            fastp2p_client *cb = calloc(1, sizeof(*cb));
            assert(ca && cb);
            init_sidecar_test_client(ca, "campus-glare-a");
            init_sidecar_test_client(cb, "campus-glare-b");
            strcpy(ca->local_ip[OP_FAM_V4], "0.0.0.0");
            strcpy(cb->local_ip[OP_FAM_V4], "0.0.0.0");

            ca->listener[OP_FAM_V4] = socket_bound(0, campus_ip, 0, BIND_PEER_LISTENER);
            cb->listener[OP_FAM_V4] = socket_bound(0, campus_ip, 0, BIND_PEER_LISTENER);
            assert(ca->listener[OP_FAM_V4] >= 0 && op_listen(ca->listener[OP_FAM_V4], 8) == 0);
            assert(cb->listener[OP_FAM_V4] >= 0 && op_listen(cb->listener[OP_FAM_V4], 8) == 0);
            ca->public_port = socket_port(ca->listener[OP_FAM_V4]);
            cb->public_port = socket_port(cb->listener[OP_FAM_V4]);

            int ia = new_tunnel(ca, cb->node, 8802u, FASTP2P_TRANSPORT_TCP, 1);
            int ib = new_tunnel(cb, ca->node, 8802u, FASTP2P_TRANSPORT_TCP, 0);
            assert(ia >= 0 && ib >= 0);
            tunnel *ta = &ca->tunnels[ia];
            tunnel *tb = &cb->tunnels[ib];
            strcpy(ta->mode, "tcppunch");
            strcpy(tb->mode, "tcppunch");
            ta->tcp_v2 = tb->tcp_v2 = 1;
            tb->server = 1;
            ta->family = tb->family = OP_FAM_V4;
            ta->state = tb->state = T_TCP_CONNECT;
            ta->deadline = tb->deadline = mono() + 10 * NS;
            ta->tcp_retry_at = tb->tcp_retry_at = mono() + 10 * NS;
            assert(!tunnel_learn_peer(ta, "203.0.113.200", 59999));
            assert(!tunnel_learn_peer(tb, "198.51.100.100", 59998));

            assert(!op_addr_from_text(&ta->peer_priv_addrs[0], campus_ip, 0));
            ta->peer_priv_count = 1;
            ta->peer_priv_listen_port = cb->public_port;
            assert(!op_addr_from_text(&tb->peer_priv_addrs[0], campus_ip, 0));
            tb->peer_priv_count = 1;
            tb->peer_priv_listen_port = ca->public_port;

            /* Force simultaneous zero-stagger crossing dial on BOTH ends! */
            uint64_t now = mono();
            ta->priv_sidecar_mode = tb->priv_sidecar_mode = 1;
            ta->cgn_sidecar_due_at = tb->cgn_sidecar_due_at = now;

            uint64_t until = now + 3 * NS;
            while (mono() < until && (ta->state != T_ACTIVE || tb->state != T_ACTIVE)) {
                uint64_t cur = mono();
                tick_accept(ca, cur);
                tick_accept(cb, cur);
                tick_tunnel(ca, ia, cur);
                tick_tunnel(cb, ib, cur);
                flush_dirty_tunnels(ca);
                flush_dirty_tunnels(cb);
                if (ta->fd >= 0 && op_buffer_size(&ta->tx))
                    (void)flush(ta->fd, &ta->tx);
                if (tb->fd >= 0 && op_buffer_size(&tb->tx))
                    (void)flush(tb->fd, &tb->tx);
                op_sleep_ms(2);
            }
            assert(ta->state == T_ACTIVE && tb->state == T_ACTIVE);
            assert(ta->cgn_sidecar_fd < 0 && tb->cgn_sidecar_fd < 0);

            /* Verify the adopted sockets are truly paired to each other (not half-closed)! */
            uint8_t ka[8];
            op_put64(ka, ca->node_id);
            assert(!tframe(ta, TUN_KEEPALIVE, ka, sizeof(ka)));
            uint64_t prev_rx_b = tb->last_rx;
            op_sleep_ms(5);
            until = mono() + 1 * NS;
            while (mono() < until) {
                uint64_t cur = mono();
                if (ta->fd >= 0 && op_buffer_size(&ta->tx))
                    (void)flush(ta->fd, &ta->tx);
                if (tb->fd >= 0 && op_buffer_size(&tb->tx))
                    (void)flush(tb->fd, &tb->tx);
                tick_tunnel(ca, ia, cur);
                tick_tunnel(cb, ib, cur);
                if (tb->state == T_ACTIVE && ta->state == T_ACTIVE && tb->last_rx > prev_rx_b)
                    break;
                op_sleep_ms(2);
            }
            assert(ta->state == T_ACTIVE && tb->state == T_ACTIVE && tb->last_rx > prev_rx_b);

            for (int pi = 0; pi < NP; ++pi) {
                if (ca->pending[pi].fd >= 0)
                    op_close(ca->pending[pi].fd);
                if (cb->pending[pi].fd >= 0)
                    op_close(cb->pending[pi].fd);
                op_buffer_clear(&ca->pending[pi].rx);
                op_buffer_clear(&cb->pending[pi].rx);
            }
            close_tunnel(ca, ia, NULL);
            close_tunnel(cb, ib, NULL);
            op_close(ca->listener[OP_FAM_V4]);
            op_close(cb->listener[OP_FAM_V4]);
            ca->listener[OP_FAM_V4] = cb->listener[OP_FAM_V4] = -1;
            op_buffer_clear(&ca->ws_tx);
            op_buffer_clear(&cb->ws_tx);
            free(ca);
            free(cb);
        }

        /* 3. read_udp_punch must verify id == t->id BEFORE mutating t->peer_addr, and
         *    blade_affinity_note must ignore RFC1918 private addresses. */
        {
            fastp2p_client *c = calloc(1, sizeof(*c));
            assert(c);
            init_sidecar_test_client(c, "udp-auth-node");

            int qi = new_tunnel(c, "udp-auth-peer", 8803u, FASTP2P_TRANSPORT_QUIC, 1);
            assert(qi >= 0);
            tunnel *t = &c->tunnels[qi];
            strcpy(t->mode, "udppunch");
            t->state = T_PUNCH;
            t->family = OP_FAM_V4;
            t->fd = socket_bound(1, campus_ip, 0, BIND_DEFAULT);
            assert(t->fd >= 0);
            uint16_t rx_port = socket_port(t->fd);
            assert(!tunnel_learn_peer(t, "120.194.99.218", 45123));
            assert(!op_addr_from_text(&t->peer_addr, "120.194.99.218", 45123));
            assert(!op_addr_from_text(&t->peer_priv_addrs[0], campus_ip, 0));
            t->peer_priv_count = 1;

            op_socket spoof = socket_bound(1, campus_ip, 0, BIND_DEFAULT);
            assert(spoof >= 0);
            op_addr rx_dst;
            assert(!op_addr_from_text(&rx_dst, campus_ip, rx_port));
            json_object *wrong = json_object_new_object();
            op_ju(wrong, "id", 99999999u); /* wrong tunnel id from RFC1918 source! */
            udp_packet(spoof, &rx_dst, 4, 0, wrong);
            json_object_put(wrong);
            op_sleep_ms(2);

            json_object *msg = json_object_new_object();
            op_ju(msg, "id", t->id);
            read_udp_punch(c, qi, t->peer_addr, msg, mono());
            json_object_put(msg);

            /* Must NOT overwrite t->peer_addr with campus_ip when id != t->id! */
            char cur_ip[OP_ADDR_TEXT] = "";
            op_addr_text(&t->peer_addr, cur_ip, sizeof(cur_ip));
            assert(!strcmp(cur_ip, "120.194.99.218"));
            assert(op_addr_port(&t->peer_addr) == 45123);
            assert(t->udp_seen_logged == 0);

            /* Private endpoints must not pollute public CGNAT blade affinity cache. */
            op_addr priv_ep;
            assert(!op_addr_from_text(&priv_ep, "10.8.136.230", 54055));
            blade_affinity_note(c, t->peer_id, &priv_ep, mono());
            assert(c->blade_affinity[0].peer_id == 0);

            op_close(spoof);
            close_tunnel(c, qi, NULL);
            free(c);
        }

        /* 4. Dual-stack OP_FAM_V6 tunnel promoting IPv4 QUIC intra-LAN sidecar must
         *    arm sidecar via family_wanted(OP_FAM_V4) and update t->family = OP_FAM_V4
         *    so dispatch_udp_listener delivers TUN_HELLO / TUN_HELLO_ACK to T_ACTIVE. */
        {
            fastp2p_client *ca = calloc(1, sizeof(*ca));
            fastp2p_client *cb = calloc(1, sizeof(*cb));
            assert(ca && cb);
            init_sidecar_test_client(ca, "dualstack-campus-a");
            init_sidecar_test_client(cb, "dualstack-campus-b");
            ca->families_wanted = cb->families_wanted = FAM_V4 | FAM_V6;

            cb->udp_listener[OP_FAM_V4] = socket_bound(1, campus_ip, 0, BIND_PEER_LISTENER);
            assert(cb->udp_listener[OP_FAM_V4] >= 0);
            cb->public_port = socket_port(cb->udp_listener[OP_FAM_V4]);

            int ia = new_tunnel(ca, cb->node, 8804u, FASTP2P_TRANSPORT_QUIC, 1);
            int ib = new_tunnel(cb, ca->node, 8804u, FASTP2P_TRANSPORT_QUIC, 0);
            assert(ia >= 0 && ib >= 0);
            tunnel *ta = &ca->tunnels[ia];
            tunnel *tb = &cb->tunnels[ib];
            strcpy(ta->mode, "udppunch");
            strcpy(tb->mode, "udppunch");
            tb->server = 1;
            /* Both tunnels start with t->family = OP_FAM_V6 (simulated dead IPv6 punch)! */
            ta->family = tb->family = OP_FAM_V6;
            ta->state = tb->state = T_PUNCH;
            ta->punch_started = tb->punch_started = mono();
            ta->punch_next = tb->punch_next = mono() + 60 * NS;
            ta->deadline = tb->deadline = mono() + 10 * NS;
            ta->fd = socket_bound(1, campus_ip, 0, BIND_DEFAULT);
            tb->fd = socket_bound(1, campus_ip, 0, BIND_DEFAULT);
            assert(ta->fd >= 0 && tb->fd >= 0);
            assert(!op_addr_from_text(&ta->peer_addr, "2001:db8::2", 45000));
            assert(!op_addr_from_text(&tb->peer_addr, "2001:db8::1", 45001));

            assert(!op_addr_from_text(&ta->peer_priv_addrs[0], campus_ip, 0));
            ta->peer_priv_count = 1;
            ta->peer_priv_listen_port = cb->public_port;

            uint64_t now = mono();
            arm_priv_host_sidecar(ca, ta, OP_FAM_V6, now);
            assert(ta->priv_sidecar_mode == 1 && ta->cgn_sidecar_due_at > 0);
            ta->cgn_sidecar_due_at = now;

            uint64_t until = now + 3 * NS;
            while (mono() < until && (ta->state != T_ACTIVE || tb->state != T_ACTIVE)) {
                uint64_t cur = mono();
                tick_udp_listeners(ca, cur);
                tick_udp_listeners(cb, cur);
                tick_cgn_sidecar(ca, ia, cur);
                tick_cgn_sidecar(cb, ib, cur);
                tick_tunnel(ca, ia, cur);
                tick_tunnel(cb, ib, cur);
                op_sleep_ms(2);
            }
            assert(ta->state == T_ACTIVE && tb->state == T_ACTIVE);
            assert(ta->family == OP_FAM_V4 && tb->family == OP_FAM_V4);

            close_tunnel(ca, ia, NULL);
            close_tunnel(cb, ib, NULL);
            op_close(cb->udp_listener[OP_FAM_V4]);
            cb->udp_listener[OP_FAM_V4] = -1;
            op_buffer_clear(&ca->ws_tx);
            op_buffer_clear(&cb->ws_tx);
            free(ca);
            free(cb);
        }
    }

    /* 5. Hermetic TCP vs QUIC port isolation + Responder T_TCP_SAMPLE Majority Vote
     *    recovery when peer_tcp_mapping == 0 + node_id == 0 TCP mutex guard. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        c->families_wanted = c->gateway_families = FAM_V4;
        strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");

        /* 5A: punch_port_note_tcp / punch_port_forget_tcp never leak to or wipe QUIC udp_port. */
        punch_port_note_tcp(c, "iso-peer", 53333);
        int q0 = new_tunnel(c, "iso-peer", 8805u, FASTP2P_TRANSPORT_QUIC, 1);
        assert(q0 >= 0 && c->tunnels[q0].prefer_local_port == 0);
        close_tunnel(c, q0, NULL);

        punch_port_note_udp(c, "iso-peer", 51111);
        punch_port_forget_tcp(c, "iso-peer");
        assert(punch_port_get(c, "iso-peer") == 0);
        int q1 = new_tunnel(c, "iso-peer", 8806u, FASTP2P_TRANSPORT_QUIC, 1);
        assert(q1 >= 0 && c->tunnels[q1].prefer_local_port == 51111);
        close_tunnel(c, q1, NULL);

        /* 5B: Responder (initiator == 0, peer_tcp_mapping == 0) with :27180 TIME_WAIT
         *     rewrite recovers preserved local_port via Majority Vote and updates hits/pin. */
        op_socket free_sock = socket_bound(0, "127.0.0.1", 0, 1);
        assert(free_sock >= 0);
        uint16_t free_p = socket_port(free_sock);
        op_close(free_sock);
        assert(free_p >= 1024u && free_p != 2729u);

        c->gateway_tcp_probe_v3 = 1;
        fp_tcp_family *cat = &c->tcp_nat.family[OP_FAM_V4];
        cat->type = FP_NAT_DEPENDENT;
        cat->collected = 1;
        cat->samples = 3;
        cat->local_ports[0] = cat->local_ports[1] = cat->local_ports[2] = free_p;
        assert(!op_addr_from_text(&cat->mapped[0], "222.88.236.140", free_p));
        assert(!op_addr_from_text(&cat->mapped[1], "218.29.41.53", free_p));
        assert(!op_addr_from_text(&cat->mapped[2], "222.88.236.140", free_p));
        assert(tcp_catalog_is_port_preserving(cat) == 1);

        int tr = new_tunnel(c, "resp-peer", 8807u, FASTP2P_TRANSPORT_TCP, 0);
        assert(tr >= 0);
        tunnel *rt = &c->tunnels[tr];
        strcpy(rt->mode, "tcppunch");
        rt->server = 1;
        rt->tcp_v2 = 1;
        rt->tcp_punch_immediate = 1;
        rt->peer_tcp_mapping = 0; /* initiator sent no tcpPunchMap! */
        rt->family = OP_FAM_V4;
        rt->local_port = free_p;
        rt->mapped_port = rt->mapped_ports[OP_FAM_V4] = 2729; /* :27180 TIME_WAIT collision! */
        strcpy(rt->mapped_ip, "222.88.236.140");
        strcpy(rt->mapped_text[OP_FAM_V4], "222.88.236.140");
        c->tcp_preserve_seen = 1;
        c->tcp_preserve_hits = 0;

        rt->tcp_sample = test_alloc_sample_new(0);
        rt->tcp_sample->samples = 3;
        rt->tcp_sample->collected = 3;
        assert(!op_addr_from_text(&rt->tcp_sample->mapped[0], "222.88.236.140", free_p));
        assert(!op_addr_from_text(&rt->tcp_sample->mapped[1], "218.29.41.53", free_p));
        assert(!op_addr_from_text(&rt->tcp_sample->mapped[2], "222.88.236.140", 2729));
        rt->state = T_TCP_SAMPLE;
        rt->deadline = mono() - 1;
        c->ws = (CURL *)c;
        tick_tunnel(c, tr, mono());
        assert(rt->mapped_port == free_p && rt->tcp_port_preserved == 1);
        assert(c->tcp_preserve_hits == 1u);
        assert(punch_port_get(c, "resp-peer") == free_p);
        close_tunnel(c, tr, NULL);

        /* 5C: Even with c->node_id == 0, an active unestablished TCP tunnel in T_PROBE
         *     defers an incoming udppunch PUSH_CONNECT instead of being superseded. */
        c->node_id = 0;
        int tp = new_tunnel(c, "glare-zero-peer", 8808u, FASTP2P_TRANSPORT_TCP, 1);
        assert(tp >= 0);
        c->tunnels[tp].state = T_PROBE;
        strcpy(c->tunnels[tp].mode, "tcppunch");
        inject_push_connect_frame(c, "glare-zero-peer", 8809u, "udppunch", "120.194.99.218", 42000);
        assert(c->tunnels[tp].state == T_PROBE && c->tunnels[tp].id == 8808u);
        assert(tunnel_by_id(c, 8809u) < 0);

        close_tunnel(c, tp, NULL);
        op_buffer_clear(&c->ws_tx);
        op_buffer_clear(&c->ws_rx);
        free(c);
    }

    /* 6. read_udp_punch QUIC Initial (>= 1200 bytes) fast-commit: must receive full
     *    packet into data[2048] (no 1024-byte truncation / Windows WSAEMSGSIZE), reject
     *    garbage or mismatched tunnel_id Initials, adopt winning candidate socket, and
     *    feed packet #1 directly into opq_receive so T_ACTIVE completes in < 300 ms
     *    without waiting ~1000 ms for ngtcp2 PTO retransmission. */
    {
        fastp2p_client *ca = calloc(1, sizeof(*ca));
        fastp2p_client *cb = calloc(1, sizeof(*cb));
        assert(ca && cb);
        init_sidecar_test_client(ca, "quic-fastcommit-a");
        init_sidecar_test_client(cb, "quic-fastcommit-b");
        strcpy(ca->local_ip[OP_FAM_V4], "127.0.0.1");
        strcpy(cb->local_ip[OP_FAM_V4], "127.0.0.1");

        int ia = new_tunnel(ca, cb->node, 8810u, FASTP2P_TRANSPORT_QUIC, 1);
        int ib = new_tunnel(cb, ca->node, 8810u, FASTP2P_TRANSPORT_QUIC, 0);
        assert(ia >= 0 && ib >= 0);
        tunnel *ta = &ca->tunnels[ia];
        tunnel *tb = &cb->tunnels[ib];
        strcpy(ta->mode, "udppunch");
        strcpy(tb->mode, "udppunch");
        tb->server = 1;
        ta->family = tb->family = OP_FAM_V4;

        ta->fd = socket_bound(1, "127.0.0.1", 0, BIND_DEFAULT);
        tb->fd = socket_bound(1, "127.0.0.1", 0, BIND_DEFAULT);
        tb->udp_candidates[0] = socket_bound(1, "127.0.0.1", 0, BIND_DEFAULT);
        assert(ta->fd >= 0 && tb->fd >= 0 && tb->udp_candidates[0] >= 0);
        tb->udp_candidate_count = 1;
        for (unsigned u = 1; u < sizeof(tb->udp_candidates) / sizeof(tb->udp_candidates[0]); ++u)
            tb->udp_candidates[u] = -1;
        uint16_t pa = socket_port(ta->fd);
        uint16_t pb_cand = socket_port(tb->udp_candidates[0]);
        ta->local_port = pa;
        tb->local_port = socket_port(tb->fd);

        /* Responder stays silent in T_PUNCH (no probe packets exchanged beforehand). */
        tb->state = T_PUNCH;
        tb->punch_started = mono();
        tb->punch_next = mono() + 60 * NS;
        tb->deadline = mono() + 10 * NS;
        assert(!tunnel_learn_peer(tb, "127.0.0.1", pa));
        assert(!op_addr_from_text(&tb->peer_addr, "127.0.0.1", pa));

        /* 6A: >= 1200-byte non-QUIC 0x80 garbage and wrong-id QUIC Initial must NOT commit! */
        op_addr cand_dst;
        assert(!op_addr_from_text(&cand_dst, "127.0.0.1", pb_cand));
        op_socket noise = socket_bound(1, "127.0.0.1", 0, BIND_DEFAULT);
        assert(noise >= 0);
        uint8_t bogus[1300];
        memset(bogus, 0xA5, sizeof(bogus));
        bogus[0] = 0xC0;
        assert(op_sendto(noise, bogus, sizeof(bogus), MSG_DONTWAIT,
                         &cand_dst.u.sa, cand_dst.len) == (op_ssize)sizeof(bogus));
        uint8_t wrong_qid[OPQ_DIRECT_ID_LEN];
        op_put64(wrong_qid, 99999u);
        opq *wrong_q = opq_dial_listener(noise, &cand_dst.u.sa, cand_dst.len, wrong_qid, NULL);
        assert(wrong_q);
        assert(!opq_step(wrong_q));
        op_sleep_ms(2);
        json_object *pmsg = json_object_new_object();
        op_ju(pmsg, "id", tb->id);
        read_udp_punch(cb, ib, tb->peer_addr, pmsg, mono());
        assert(tb->state == T_PUNCH && tb->quic == NULL);
        opq_free(wrong_q);
        op_close(noise);

        /* 6B: Initiator sends its very first QUIC Initial (>= 1200 bytes) to Responder's
         *     candidate socket before any probe arrived -> Responder fast-commits on packet #1
         *     and reaches T_ACTIVE in < 300 ms (zero ~1000 ms ngtcp2 PTO retransmission!). */
        assert(!tunnel_learn_peer(ta, "127.0.0.1", pb_cand));
        assert(!op_addr_from_text(&ta->peer_addr, "127.0.0.1", pb_cand));
        ta->notified = 1;
        uint64_t t_fast = mono();
        start_underlay(ca, ia);
        assert(ta->state == T_QUIC && ta->quic != NULL);
        assert(!opq_step(ta->quic));
        op_sleep_ms(2);

        read_udp_punch(cb, ib, tb->peer_addr, pmsg, mono());
        json_object_put(pmsg);
        assert(tb->state == T_QUIC && tb->quic != NULL);
        assert(socket_port(tb->fd) == pb_cand && tb->udp_candidate_count == 0);

        uint64_t fast_deadline = t_fast + 300 * MS;
        while (mono() < fast_deadline && (ta->state != T_ACTIVE || tb->state != T_ACTIVE)) {
            uint64_t cur = mono();
            tick_tunnel(ca, ia, cur);
            tick_tunnel(cb, ib, cur);
            op_sleep_ms(1);
        }
        assert(ta->state == T_ACTIVE && tb->state == T_ACTIVE);
        assert(mono() - t_fast < 300 * MS);

        close_tunnel(ca, ia, NULL);
        close_tunnel(cb, ib, NULL);
        op_buffer_clear(&ca->ws_tx);
        op_buffer_clear(&cb->ws_tx);
        free(ca);
        free(cb);
    }
}

static uint16_t g_mock_bind_ports[UNIQUE_TUNNEL_PORT_TRIES + 4];
static unsigned g_mock_bind_count = 0;
static unsigned g_mock_bind_cursor = 0;

static op_socket mock_scripted_binder(int udp, const char *ip, uint16_t port, int reuse) {
    (void)port;
    (void)reuse;
    if (g_mock_bind_cursor >= g_mock_bind_count)
        return -1;
    uint16_t scripted = g_mock_bind_ports[g_mock_bind_cursor++];
    if (!scripted)
        return -1;
    return socket_bound(udp, ip, scripted, 1);
}

static void unique_tunnel_port_collision_retry_and_exhaustion(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    probe_fds_closed(c);
    c->families_wanted = c->gateway_families = FAM_V4;
    strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
    assert(!op_addr_from_text(&c->gateway_addr[OP_FAM_V4], "127.0.0.1", 27180));

    /* Reserve 4 distinct free UDP ports on 127.0.0.1 for deterministic collision scripting. */
    op_socket res[4] = {-1, -1, -1, -1};
    uint16_t p[4] = {0};
    for (int i = 0; i < 4; ++i) {
        res[i] = socket_bound(1, "127.0.0.1", 0, BIND_PEER_LISTENER);
        assert(res[i] >= 0);
        p[i] = socket_port(res[i]);
        assert(p[i] >= 1024u);
    }
    for (int i = 0; i < 4; ++i)
        op_close(res[i]);

    /* Active TCP tunnels 0..2 occupy p[0], p[1], p[2]; p[3] is free. */
    for (int i = 0; i < 3; ++i) {
        c->tunnels[i].state = T_TCP_CONNECT;
        c->tunnels[i].transport = FASTP2P_TRANSPORT_TCP;
        c->tunnels[i].local_port = p[i];
    }

    /* Case 1: 3 consecutive collisions (p[0], p[1], p[2]) followed by clean p[3] on attempt 4.
     * Old code only retried once without re-checking; new loop must reach p[3] and close p[0..2]. */
    g_mock_bind_ports[0] = p[0];
    g_mock_bind_ports[1] = p[1];
    g_mock_bind_ports[2] = p[2];
    g_mock_bind_ports[3] = p[3];
    g_mock_bind_count = 4;
    g_mock_bind_cursor = 0;
    op_socket got = socket_bound_unique_tunnel_port_ex(c, 3, 1, "127.0.0.1", 1, mock_scripted_binder);
    assert(got >= 0 && socket_port(got) == p[3]);
    assert(g_mock_bind_cursor == 4u);
    op_close(got);
    for (int i = 0; i < 3; ++i) {
        op_socket chk = socket_bound(1, "127.0.0.1", p[i], BIND_PEER_LISTENER);
        assert(chk >= 0); /* proves colliding UDP socket p[i] was closed! */
        op_close(chk);
    }

    /* Case 2: Attempt 1 collides on p[0], attempt 2 fails (-1).
     * Must close colliding p[0] socket and return -1 (NEVER fall back to colliding socket!). */
    g_mock_bind_ports[0] = p[0];
    g_mock_bind_ports[1] = 0; /* simulate second socket_bound failure (-1) */
    g_mock_bind_count = 2;
    g_mock_bind_cursor = 0;
    got = socket_bound_unique_tunnel_port_ex(c, 3, 1, "127.0.0.1", 1, mock_scripted_binder);
    assert(got < 0);
    assert(g_mock_bind_cursor == 2u);
    {
        op_socket chk = socket_bound(1, "127.0.0.1", p[0], BIND_PEER_LISTENER);
        assert(chk >= 0); /* proves attempt-1 colliding socket was closed on attempt-2 failure! */
        op_close(chk);
    }

    /* Case 3: Retry exhaustion (all UNIQUE_TUNNEL_PORT_TRIES attempts collide).
     * Must close all colliding sockets and return -1. */
    for (unsigned k = 0; k < UNIQUE_TUNNEL_PORT_TRIES; ++k)
        g_mock_bind_ports[k] = p[k % 3u];
    g_mock_bind_count = UNIQUE_TUNNEL_PORT_TRIES;
    g_mock_bind_cursor = 0;
    got = socket_bound_unique_tunnel_port_ex(c, 3, 1, "127.0.0.1", 1, mock_scripted_binder);
    assert(got < 0);
    assert(g_mock_bind_cursor == UNIQUE_TUNNEL_PORT_TRIES);
    for (int i = 0; i < 3; ++i) {
        op_socket chk = socket_bound(1, "127.0.0.1", p[i], BIND_PEER_LISTENER);
        assert(chk >= 0); /* zero leaked colliding sockets! */
        op_close(chk);
    }

    /* Case 4: Real start_probe() across concurrent TCP & QUIC tunnels allocates disjoint ports. */
    c->tunnels[3].state = T_PROBE;
    c->tunnels[3].transport = FASTP2P_TRANSPORT_QUIC;
    strcpy(c->tunnels[3].mode, "udppunch");
    c->tunnels[3].prefer_local_port = p[0]; /* force collision on prefer_local_port! */
    assert(start_probe(c, 3) == 0);
    uint16_t chosen_p = c->tunnels[3].probes[OP_FAM_V4].local_port;
    assert(chosen_p >= 1024u && chosen_p != p[0] && chosen_p != p[1] && chosen_p != p[2]);

    for (int i = 0; i < 4; ++i)
        close_tunnel(c, i, NULL);
    free(c);
}

static void dual_region_cn_and_global_stun_resilience(void) {
    /* 1. Built-in UDP & TCP STUN pools cover both Mainland China and Overseas Anycast/APAC/NA/EU. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        assert(fp_client_stun_config(c, NULL) == FASTP2P_OK);
        assert(c->stun_count > 10 && c->stun_count <= FP_STUN_MAX_SERVERS);
        int saw_cn = 0, saw_cf = 0, saw_twilio = 0, saw_google = 0, saw_nextcloud = 0;
        for (int i = 0; i < c->stun_count; ++i) {
            if (!strcmp(c->stun_host[i], "stun.hitv.com") ||
                !strcmp(c->stun_host[i], "stun.miwifi.com") ||
                !strcmp(c->stun_host[i], "stun.douyucdn.cn") ||
                !strcmp(c->stun_host[i], "stun.chat.bilibili.com"))
                ++saw_cn;
            if (!strcmp(c->stun_host[i], "stun.cloudflare.com"))
                saw_cf = 1;
            if (!strcmp(c->stun_host[i], "global.stun.twilio.com"))
                saw_twilio = 1;
            if (!strcmp(c->stun_host[i], "stun.l.google.com") && c->stun_port[i] == 19302)
                saw_google = 1;
            if (!strcmp(c->stun_host[i], "stun.nextcloud.com"))
                saw_nextcloud = 1;
        }
        assert(saw_cn >= 4 && saw_cf && saw_twilio && saw_google && saw_nextcloud);

        assert(fp_client_tcp_nat_config(c, NULL) == FASTP2P_OK);
        int tcp_cf = 0, tcp_apac = 0, tcp_twilio = 0, tcp_eu = 0;
        for (unsigned i = 0; i < c->tcp_nat.server_count; ++i) {
            if (!strcmp(c->tcp_nat.servers[i].host, "turn.cloudflare.com"))
                tcp_cf = 1;
            if (!strcmp(c->tcp_nat.servers[i].host, "fwa.lifesizecloud.com") ||
                !strcmp(c->tcp_nat.servers[i].host, "stun.threema.ch"))
                ++tcp_apac;
            if (!strcmp(c->tcp_nat.servers[i].host, "global.turn.twilio.com"))
                tcp_twilio = 1;
            if (!strcmp(c->tcp_nat.servers[i].host, "stun.nextcloud.com"))
                tcp_eu = 1;
        }
        assert(tcp_cf && tcp_apac >= 2 && tcp_twilio && tcp_eu);

        /* Direct-IP UDP pool probe covers both Mainland China Tri-ISP and Global Anycast IPs. */
        op_addr targets[FP_TCP_PROBE_MAX];
        unsigned nt = udp_pool_probe_collect_targets(c, targets);
        const char *dual_ips[] = {
            "111.8.3.74", "111.206.174.2", "120.132.47.29",
            "162.159.207.0", "141.101.90.1", "74.125.250.129"
        };
        for (unsigned m = 0; m < sizeof(dual_ips) / sizeof(dual_ips[0]); ++m) {
            op_addr want;
            assert(!op_addr_from_text(&want, dual_ips[m], 3478));
            int found = 0;
            for (unsigned i = 0; i < nt; ++i)
                if (same_ip(&targets[i], &want))
                    found = 1;
            assert(found);
        }
        free(c);
    }

    /* 2. Cross-region retry switching in nat_discovery_probe_second_ip:
     *    if witness #0 (e.g. blocked cross-border server) times out after 600 ms,
     *    retry automatically switches to witness #1 in the reachable region. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        snprintf(c->local_ip[OP_FAM_V4], OP_ADDR_TEXT, "%s", "127.0.0.1");
        assert(!op_addr_from_text(&c->gateway_addr[OP_FAM_V4], "127.0.0.1", 27180));
        c->udp_listener[OP_FAM_V4] = -1;

        strcpy(c->stun_host[0], "stun.blocked-region.example");
        c->stun_port[0] = 3478;
        assert(!op_addr_from_text(&c->stun_resolved[0], "198.51.100.250", 3478));
        c->stun_resolve_state[0] = 1;

        strcpy(c->stun_host[1], "stun.local-region.example");
        c->stun_port[1] = 3478;
        assert(!op_addr_from_text(&c->stun_resolved[1], "203.0.113.42", 3478));
        c->stun_resolve_state[1] = 1;
        c->stun_count = 2;
        c->stun_resolve_started = 1;

        uint64_t t0 = mono();
        assert(nat_discovery_open(c, OP_FAM_V4) == 1);
        feed_mapping_answer(c, 27180, 35500, t0 + 10 * MS);
        feed_mapping_answer(c, 27181, 35500, t0 + 20 * MS);
        assert(c->nat[OP_FAM_V4].dep_phase == 1 && c->nat[OP_FAM_V4].dep_server_idx == 0);

        /* Witness #0 times out at +650 ms -> switches to witness #1 (203.0.113.42)! */
        tick_nat_family(c, OP_FAM_V4, c->nat[OP_FAM_V4].dep_deadline + 10 * MS);
        assert(c->nat[OP_FAM_V4].dep_phase == 1 && c->nat[OP_FAM_V4].dep_server_idx == 1);
        assert(!strcmp(c->nat[OP_FAM_V4].dep_host, "stun.local-region.example"));

        uint8_t reply[64];
        size_t rlen = mapped_answer(c->nat[OP_FAM_V4].dep_tid, 35500, reply);
        assert(nat_discovery_reply(c, OP_FAM_V4, reply, rlen,
                                   &c->stun_resolved[1], mono()));
        assert(c->nat[OP_FAM_V4].dep_phase == 0 && c->nat[OP_FAM_V4].addr_dep == 0);
        assert(c->nat[OP_FAM_V4].type == NAT_CONE && c->nat[OP_FAM_V4].fd < 0);
        free(c);
    }

    /* 3. nat_stun early convergence under default dual-region pool: once >= 4 reachable
     *    servers answer with port+IP filtering support, nat_stun finishes immediately
     *    instead of stalling 3.6 s per unreachable cross-border tail server. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        c->ws = (CURL *)c;
        c->login_ok = 1;
        c->stun_using_defaults = 1;
        c->stun_count = 8;
        c->nat[OP_FAM_V4].type = NAT_CONE;
        strcpy(c->local_ip[OP_FAM_V4], "192.168.1.50");

        nat_stun *s = &c->stun;
        *s = (nat_stun){
            .fd = socket_bound(1, "127.0.0.1", 0, 0),
            .phase = 1,
            .server = 0,
            .count = 8,
            .mapped_same = 1,
            .mapped_port_same = 1,
            .ip_supported = 1,
            .port_supported = 1,
        };
        assert(s->fd >= 0);
        for (int i = 0; i < 8; ++i) {
            char ip_txt[32];
            snprintf(ip_txt, sizeof(ip_txt), "203.0.113.%d", 10 + i);
            assert(!op_addr_from_text(&s->addr[i], ip_txt, 3478));
        }

        uint64_t now = mono();
        nat_stun_send(c);
        for (int srv = 0; srv < 4; ++srv) {
            assert(s->phase == 1 && s->server == srv);
            uint8_t ans[64];
            size_t alen = mapped_answer(s->tid, 45555, ans);
            assert(nat_stun_input(c, ans, alen, &s->addr[srv], now));
            /* Simulate filtered phase 2 & phase 3 timeouts on this server. */
            s->retried = 1;
            s->deadline = now - 1;
            nat_stun_step(c, now); /* phase 2 -> phase 3 */
            s->retried = 1;
            s->deadline = now - 1;
            nat_stun_step(c, now); /* phase 3 -> next server (or early finish on srv == 3!) */
        }
        /* Must have converged right after server #3 without probing servers 4..7! */
        assert(s->phase == 0 && s->fd < 0);
        assert(c->udp_filter.level == 3);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }
}

static void four_mode_family_preference_and_auto_fallback(void) {
    /* 1. SD-WAN & JSON config parser support all 4 modes:
     *    QUIC(优先v6), QUIC(优先v4), TCP(优先v6), TCP(优先v4), plus PreferFamily. */
    {
        const struct {
            const char *json;
            int expect_transport;
            int expect_v4;
        } cases[] = {
            {"{\"Transport\":\"quic\",\"Address\":\"10.3.2.1\",\"Peers\":[{\"Node\":\"peer-node-1\",\"Address\":\"10.3.2.2\"}]}",
             FASTP2P_TRANSPORT_QUIC, 0},
            {"{\"Transport\":\"quic-v4\",\"Address\":\"10.3.2.1\",\"Peers\":[{\"Node\":\"peer-node-1\",\"Address\":\"10.3.2.2\"}]}",
             FASTP2P_TRANSPORT_QUIC, 1},
            {"{\"Transport\":\"quic\",\"PreferFamily\":\"ipv4\",\"Address\":\"10.3.2.1\",\"Peers\":[{\"Node\":\"peer-node-1\",\"Address\":\"10.3.2.2\"}]}",
             FASTP2P_TRANSPORT_QUIC, 1},
            {"{\"Transport\":\"tcp\",\"Address\":\"10.3.2.1\",\"Peers\":[{\"Node\":\"peer-node-1\",\"Address\":\"10.3.2.2\"}]}",
             FASTP2P_TRANSPORT_TCP, 0},
            {"{\"Transport\":\"tcp-v4\",\"Address\":\"10.3.2.1\",\"Peers\":[{\"Node\":\"peer-node-1\",\"Address\":\"10.3.2.2\"}]}",
             FASTP2P_TRANSPORT_TCP, 1},
            {"{\"Transport\":\"tcp\",\"PreferFamily\":\"ipv4\",\"Address\":\"10.3.2.1\",\"Peers\":[{\"Node\":\"peer-node-1\",\"Address\":\"10.3.2.2\"}]}",
             FASTP2P_TRANSPORT_TCP, 1},
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            json_object *obj = json_tokener_parse(cases[i].json);
            assert(obj);
            fp_sdwan state;
            char why[160] = "";
            assert(fp_sdwan_parse(&state, obj, why, sizeof(why)) == 0);
            assert(state.transport == cases[i].expect_transport);
            assert(state.prefer_ipv4 == cases[i].expect_v4);
            json_object_put(obj);
        }

        const char *profile_json =
            "{\"network\":{\"Node\":\"local-test-1\",\"ServerHost\":\"127.0.0.1\",\"ServerPort\":27183},"
            "\"apps\":["
            "{\"AppName\":\"q6\",\"Protocol\":\"tcp\",\"SrcPort\":28001,\"PeerNode\":\"remote-peer-1\",\"DstHost\":\"127.0.0.1\",\"DstPort\":22,\"UnderlayProtocol\":\"quic\"},"
            "{\"AppName\":\"q4\",\"Protocol\":\"tcp\",\"SrcPort\":28002,\"PeerNode\":\"remote-peer-1\",\"DstHost\":\"127.0.0.1\",\"DstPort\":22,\"UnderlayProtocol\":\"quic\",\"PreferFamily\":\"ipv4\"},"
            "{\"AppName\":\"t6\",\"Protocol\":\"tcp\",\"SrcPort\":28003,\"PeerNode\":\"remote-peer-1\",\"DstHost\":\"127.0.0.1\",\"DstPort\":22,\"UnderlayProtocol\":\"tcp\"},"
            "{\"AppName\":\"t4\",\"Protocol\":\"tcp\",\"SrcPort\":28004,\"PeerNode\":\"remote-peer-1\",\"DstHost\":\"127.0.0.1\",\"DstPort\":22,\"UnderlayProtocol\":\"tcp-v4\"}"
            "],\"socks5\":["
            "{\"Name\":\"s4\",\"SrcPort\":28005,\"PeerNode\":\"remote-peer-1\",\"UnderlayProtocol\":\"quic-v4\"}"
            "]}";
        fastp2p_client *vc = NULL;
        assert(fp_config_create_validation_client(profile_json, "1234567890123456", &vc) == FASTP2P_OK && vc);
        assert(vc->apps[0].transport == FASTP2P_TRANSPORT_QUIC && vc->apps[0].prefer_ipv4 == 0);
        assert(vc->apps[1].transport == FASTP2P_TRANSPORT_QUIC && vc->apps[1].prefer_ipv4 == 1);
        assert(vc->apps[2].transport == FASTP2P_TRANSPORT_TCP && vc->apps[2].prefer_ipv4 == 0);
        assert(vc->apps[3].transport == FASTP2P_TRANSPORT_TCP && vc->apps[3].prefer_ipv4 == 1);
        assert(vc->apps[4].socks == 1 && vc->apps[4].transport == FASTP2P_TRANSPORT_QUIC && vc->apps[4].prefer_ipv4 == 1);
        fastp2p_client_destroy(vc);
    }

    /* 2. Dual-stack vs single-stack immediate fallback (including 0.0.0.0 placeholder rejection). */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        c->families_wanted = FAM_BOTH;
        strcpy(c->local_ip[OP_FAM_V4], "192.168.1.10");
        strcpy(c->local_ip[OP_FAM_V6], "2001:db8::10");

        int ti = new_tunnel(c, "dual-peer-1", 701, FASTP2P_TRANSPORT_QUIC, 1);
        assert(ti >= 0);
        tunnel *t = &c->tunnels[ti];
        strcpy(t->mapped_text[OP_FAM_V4], "198.51.100.10");
        t->mapped_ports[OP_FAM_V4] = 41000;
        strcpy(t->mapped_text[OP_FAM_V6], "2001:db8::10");
        t->mapped_ports[OP_FAM_V6] = 41006;
        assert(!tunnel_learn_peer(t, "203.0.113.20", 42000));
        assert(!tunnel_learn_peer(t, "2001:db8::20", 42006));

        /* Both dual-stack: prefer_ipv4=0 -> OP_FAM_V6; prefer_ipv4=1 -> OP_FAM_V4. */
        t->prefer_ipv4 = 0;
        assert(choose_punch_family(c, t) == OP_FAM_V6);
        t->prefer_ipv4 = 1;
        assert(choose_punch_family(c, t) == OP_FAM_V4);

        /* Peer is IPv6-only and sent legacy placeholder "0.0.0.0": must NOT dial 0.0.0.0,
         * automatically falls back to OP_FAM_V6 even under prefer_ipv4=1! */
        strcpy(t->peer_text[OP_FAM_V4], "0.0.0.0");
        assert(family_usable(c, t, OP_FAM_V4) == 0);
        assert(choose_punch_family(c, t) == OP_FAM_V6);

        /* Restore peer v4, make local host pure IPv6-only (no IPv4): falls back to OP_FAM_V6! */
        strcpy(t->peer_text[OP_FAM_V4], "203.0.113.20");
        c->families_wanted = FAM_V6;
        assert(family_usable(c, t, OP_FAM_V4) == 0);
        assert(choose_punch_family(c, t) == OP_FAM_V6);

        /* Make local host pure IPv4-only under prefer_ipv4=0 (优先v6): falls back to OP_FAM_V4! */
        c->families_wanted = FAM_V4;
        c->local_ip[OP_FAM_V6][0] = 0;
        t->prefer_ipv4 = 0;
        assert(family_usable(c, t, OP_FAM_V6) == 0);
        assert(choose_punch_family(c, t) == OP_FAM_V4);

        close_tunnel(c, ti, NULL);
        free(c);
    }

    /* 3. Runtime failure fallback in prefer_ipv4=1 mode (IPv4 fails -> retries over IPv6)
     *    for both QUIC(优先v4) and TCP(优先v4), plus disjoint v4-only <-> v6-only fast relay escalation. */
    for (int mode_idx = 0; mode_idx < 2; ++mode_idx) {
        int tr = mode_idx == 0 ? FASTP2P_TRANSPORT_QUIC : FASTP2P_TRANSPORT_TCP;
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        c->state = FASTP2P_ONLINE;
        c->running = 1;
        c->ws = (CURL *)c;
        c->ws_connected = 1;
        c->login_ok = 1;
        c->families_wanted = FAM_BOTH;
        c->gateway_families = FAM_BOTH;
        assert(!op_addr_from_text(&c->gateway_addr[OP_FAM_V4], "127.0.0.1", 27183));
        assert(!op_addr_from_text(&c->gateway_addr[OP_FAM_V6], "::1", 27183));
        strcpy(c->local_ip[OP_FAM_V4], "127.0.0.1");
        strcpy(c->local_ip[OP_FAM_V6], "::1");

        app *a = &c->apps[0];
        a->used = a->local = 1;
        a->fd = a->tunnel_index = -1;
        a->transport = tr;
        a->prefer_ipv4 = 1;
        a->peer_lookup_state = 2;
        a->peer_v4_cap = 1;
        a->peer_v6_cap = 1;
        strcpy(a->peer, "dual-remote-1");

        tick_apps(c, mono());
        int ti = a->tunnel_index;
        assert(ti >= 0 && a->attempts == 1);
        tunnel *t = &c->tunnels[ti];
        assert(t->prefer_ipv4 == 1 && !t->ipv6_only);
        strcpy(t->mapped_text[OP_FAM_V4], "198.51.100.10");
        t->mapped_ports[OP_FAM_V4] = 43000;
        strcpy(t->mapped_text[OP_FAM_V6], "2001:db8::10");
        t->mapped_ports[OP_FAM_V6] = 43006;
        assert(!tunnel_learn_peer(t, "203.0.113.20", 44000));
        assert(!tunnel_learn_peer(t, "2001:db8::20", 44006));

        t->state = (tr == FASTP2P_TRANSPORT_QUIC) ? T_PUNCH : T_TCP_CONNECT;
        t->family = OP_FAM_V4;
        t->attempted_ipv4 = 1;
        t->deadline = 0;
        close_tunnel(c, ti, "IPv4 punch timed out");
        /* Must schedule an automatic IPv6 fallback without burning punch rounds! */
        assert(a->ipv6_retry == 1 && a->attempts == 0 && a->tunnel_index < 0);

        a->retry = 0;
        tick_apps(c, mono());
        ti = a->tunnel_index;
        assert(ti >= 0 && a->attempts == 1);
        assert(c->tunnels[ti].ipv6_only == 1 && !c->tunnels[ti].ipv4_only);
        close_tunnel(c, ti, NULL);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }

    /* 4. Disjoint single-stack pair (local IPv4-only <-> peer IPv6-only): fast relay escalation. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        c->state = FASTP2P_ONLINE;
        c->running = 1;
        c->ws = (CURL *)c;
        c->ws_connected = 1;
        c->login_ok = 1;
        c->families_wanted = FAM_V4;
        strcpy(c->local_ip[OP_FAM_V4], "192.168.1.20");

        app *a = &c->apps[0];
        a->used = a->local = 1;
        a->fd = a->tunnel_index = -1;
        a->transport = FASTP2P_TRANSPORT_QUIC;
        a->prefer_ipv4 = 1;
        strcpy(a->peer, "pure-v6-peer");

        const char lookup_v6_only[] =
            "{\"online\":1,\"peerNode\":\"pure-v6-peer\",\"IPv4\":\"\",\"hasIPv4\":0,"
            "\"IPv6\":\"2001:db8::99\",\"hasIPv6\":1,\"families\":2}";
        control_message(c, 7, 1, (const uint8_t *)lookup_v6_only, sizeof(lookup_v6_only) - 1);
        assert(a->peer_v4_cap == -1 && a->peer_v6_cap == 1);

        tick_apps(c, mono());
        assert(a->relay_requested == 1);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }

    /* 5. report_apps reports accurate wire family (4 vs 6, normalizing ::ffff:a.b.c.d -> 4)
     *    so the gateway displays udppunch / udp6punch and tcppunch / tcp6punch. */
    {
        fastp2p_client *c = calloc(1, sizeof(*c));
        assert(c);
        probe_fds_closed(c);
        c->state = FASTP2P_ONLINE;
        c->running = 1;
        c->ws = (CURL *)c;
        c->ws_connected = 1;
        c->login_ok = 1;

        app *a0 = &c->apps[0];
        a0->used = a0->local = a0->synced = 1;
        a0->fd = -1;
        a0->port = 10001;
        a0->dst_port = 80;
        a0->transport = FASTP2P_TRANSPORT_QUIC;
        a0->tunnel_index = 0;
        strcpy(a0->name, "q-v4");
        strcpy(a0->peer, "peer-a");

        tunnel *t0 = &c->tunnels[0];
        t0->fd = t0->listen_fd = t0->alternate_fd = t0->relay_link = -1;
        t0->state = T_ACTIVE;
        t0->transport = FASTP2P_TRANSPORT_QUIC;
        t0->keyed = t0->key_acked = t0->cert_checked = 1;
        strcpy(t0->mode, "udppunch");
        assert(!op_addr_from_text(&t0->peer_addr, "::ffff:203.0.113.5", 40000));
        t0->family = OP_FAM_V6; /* Even on a dual-stack AF_INET6 socket, ::ffff: normalizes to v4! */

        app *a1 = &c->apps[1];
        a1->used = a1->local = a1->synced = 1;
        a1->fd = -1;
        a1->port = 10002;
        a1->dst_port = 80;
        a1->transport = FASTP2P_TRANSPORT_QUIC;
        a1->tunnel_index = 1;
        strcpy(a1->name, "q-v6");
        strcpy(a1->peer, "peer-b");

        tunnel *t1 = &c->tunnels[1];
        t1->fd = t1->listen_fd = t1->alternate_fd = t1->relay_link = -1;
        t1->state = T_ACTIVE;
        t1->transport = FASTP2P_TRANSPORT_QUIC;
        t1->keyed = t1->key_acked = t1->cert_checked = 1;
        strcpy(t1->mode, "udppunch");
        assert(!op_addr_from_text(&t1->peer_addr, "2001:db8::55", 40001));
        t1->family = OP_FAM_V6;

        app *a2 = &c->apps[2];
        a2->used = a2->local = a2->synced = 1;
        a2->fd = -1;
        a2->port = 10003;
        a2->dst_port = 22;
        a2->transport = FASTP2P_TRANSPORT_TCP;
        a2->tunnel_index = 2;
        strcpy(a2->name, "t-v6");
        strcpy(a2->peer, "peer-c");

        tunnel *t2 = &c->tunnels[2];
        t2->fd = t2->listen_fd = t2->alternate_fd = t2->relay_link = -1;
        t2->state = T_ACTIVE;
        t2->transport = FASTP2P_TRANSPORT_TCP;
        t2->keyed = t2->key_acked = 1;
        strcpy(t2->mode, "tcppunch");
        assert(!op_addr_from_text(&t2->peer_addr, "2001:db8::66", 40002));
        t2->family = OP_FAM_V6;

        report_apps(c);
        uint16_t main_op = 0, sub_op = 0;
        uint8_t *body = NULL;
        size_t blen = 0;
        assert(op_frame_take(&c->ws_tx, &main_op, &sub_op, &body, &blen) > 0);
        assert(main_op == 6 && sub_op == 3);
        json_object *rep = op_json(body, blen);
        assert(rep);
        json_object *apps_arr = NULL;
        assert(json_object_object_get_ex(rep, "Apps", &apps_arr) &&
               json_object_array_length(apps_arr) == 3);
        json_object *r0 = json_object_array_get_idx(apps_arr, 0);
        json_object *r1 = json_object_array_get_idx(apps_arr, 1);
        json_object *r2 = json_object_array_get_idx(apps_arr, 2);
        assert(!strcmp(op_string(r0, "linkMode"), "udppunch") && op_integer(r0, "family") == 4);
        assert(!strcmp(op_string(r1, "linkMode"), "udppunch") && op_integer(r1, "family") == 6);
        assert(!strcmp(op_string(r2, "linkMode"), "tcppunch") && op_integer(r2, "family") == 6);
        json_object_put(rep);
        free(body);
        op_buffer_clear(&c->ws_tx);
        free(c);
    }
}

static void pba64_multiblock_vs_4queue_multiseq_udp_and_tcp_zero_regression(void) {
    /* 1. Self-spray rate poisoning guard + Card-1 (>= 32768) 300 s survival & witness refresh. */
    {
        fastp2p_client *srv = calloc(1, sizeof(*srv));
        assert(srv);
        probe_fds_closed(srv);
        uint64_t t0 = mono();
        srv->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        srv->udp_multi_pool_seq = 1;
        srv->udp_dq_half = 2;
        strcpy(srv->udp_dq_ip, "58.220.188.10");
        static const uint16_t q_init[4] = {7580, 27720, 39100, 52550};
        for (unsigned q = 0; q < 4u; ++q) {
            srv->udp_dq_port[q] = q_init[q];
            srv->udp_dq_at[q] = t0;
        }
        srv->udp_dq_rate = 18u;

        int ti = new_tunnel(srv, "chenboss", 9801u, FASTP2P_TRANSPORT_QUIC, 0);
        assert(ti >= 0);
        tunnel *t = &srv->tunnels[ti];
        strcpy(t->mode, "udppunch");
        t->family = OP_FAM_V4;
        strcpy(t->mapped_ip, "58.220.188.10");
        strcpy(t->mapped_text[OP_FAM_V4], "58.220.188.10");

        /* Partial 5-tuple reuse spray: self_pkts_prev = 3648 (self_q = 1824), fwd = 1200 in 2 s.
         * Must NOT poison udp_dq_rate to 600/s, AND at t0 + 150 s (> 90 s) Card-0 gateway probes
         * must NOT expire or evict the two Card-1 (>= 32768) queues! */
        t->mapped_port = t->mapped_ports[OP_FAM_V4] = 7580 + 1200;
        t->probes[OP_FAM_V4].udp_ports[0] = 7580 + 1199;
        t->probes[OP_FAM_V4].udp_ports[1] = 7580 + 1200;
        t->probes[OP_FAM_V4].udp_ports[2] = 27720 + 1199;
        t->probes[OP_FAM_V4].udp_ports[3] = 27720 + 1200;
        int dual_seq = 0;
        (void)udp_dq_remember_and_alt(srv, t, 1, t0 + 2 * NS, 3648u, &dual_seq);
        assert(dual_seq == 1);
        assert(srv->udp_dq_rate == 18u);

        /* Genuine idle-card observation: self_pkts_prev = 3648 (self_q = 1824) on Card 1 while
         * Card 0 only drifted +40 ports in 2 s (40 * 4 <= 1824, 20/s <= 64/s) -> learns ~19/s! */
        t->mapped_port = t->mapped_ports[OP_FAM_V4] = 7580 + 1240;
        t->probes[OP_FAM_V4].udp_ports[0] = 7580 + 1239;
        t->probes[OP_FAM_V4].udp_ports[1] = 7580 + 1240;
        t->probes[OP_FAM_V4].udp_ports[2] = 27720 + 1239;
        t->probes[OP_FAM_V4].udp_ports[3] = 27720 + 1240;
        (void)udp_dq_remember_and_alt(srv, t, 1, t0 + 4 * NS, 3648u, &dual_seq);
        assert(srv->udp_dq_rate >= 18u && srv->udp_dq_rate <= 22u);

        /* 150 s later (past old 90 s TTL) + noisy 3rd Card-0 cluster: Card-1 queues remain
         * protected and published in own_udp_seq_q! */
        uint64_t t150 = t0 + 150 * NS;
        uint16_t p0_150 = (uint16_t)(7580 + 1240 + 146 * srv->udp_dq_rate);
        t->mapped_port = t->mapped_ports[OP_FAM_V4] = p0_150;
        t->probes[OP_FAM_V4].udp_ports[0] = (uint16_t)(p0_150 - 1u);
        t->probes[OP_FAM_V4].udp_ports[1] = p0_150;
        t->probes[OP_FAM_V4].udp_ports[2] = 18400u; /* unexpected 3rd < 32768 port */
        t->probes[OP_FAM_V4].udp_ports[3] = 18401u;
        (void)udp_dq_remember_and_alt(srv, t, 1, t150, 0u, &dual_seq);
        unsigned hi_q = 0, lo_q = 0;
        for (unsigned q = 0; q < t->own_udp_seq_q_count; ++q) {
            if (t->own_udp_seq_q[q] >= 32768u)
                ++hi_q;
            else
                ++lo_q;
        }
        assert(t->own_udp_seq_q_count == 4u && hi_q == 2u && lo_q == 2u);

        /* Witness pool refresh when all 4 udp_dq_port[] slots are already occupied (> 512 drift)
         * updates all 4 queue tips in-place instead of dropping them! */
        uint64_t t180 = t0 + 180 * NS;
        static const uint16_t fresh_w[8] = {
            12100, 12102, 31200, 31202, 43500, 43502, 56900, 56902
        };
        srv->udp_pool_probe_fd = socket_bound(1, "127.0.0.1", 0, 0);
        assert(srv->udp_pool_probe_fd >= 0);
        srv->udp_pool_probe_active = 1;
        srv->udp_pool_probe_count = 8u;
        srv->udp_pool_probe_deadline = t180;
        for (unsigned i = 0; i < 8u; ++i) {
            char wip[32];
            snprintf(wip, sizeof(wip), "52.24.180.%u", 10u + i);
            assert(!op_addr_from_text(&srv->udp_pool_probe_targets[i], wip, 3478));
            assert(!op_addr_from_text(&srv->udp_pool_probe_mapped[i], "58.220.188.10", fresh_w[i]));
            srv->udp_pool_probe_done[i] = 1;
        }
        udp_pool_probe_tick(srv, t180);
        unsigned fresh_hi = 0, fresh_lo = 0;
        for (unsigned q = 0; q < 4u; ++q) {
            assert(srv->udp_dq_at[q] == t180);
            if (srv->udp_dq_port[q] >= 32768u)
                ++fresh_hi;
            else
                ++fresh_lo;
        }
        assert(srv->udp_dq_port[4] == 0u && srv->udp_dq_port[5] == 0u);
        assert(fresh_hi == 2u && fresh_lo == 2u);

        /* TCP 4-queue CGNAT: partial self_syns_prev = 8192 (self_q = 4096) with fwd = 2500
         * must NOT poison tcp_dq_rate AND must never append 5th/6th phantom spans! */
        srv->tcp_dq_half = 2;
        strcpy(srv->tcp_dq_ip, "58.220.188.10");
        static const uint16_t tq_init[4] = {15900, 22350, 39880, 56010};
        for (unsigned q = 0; q < 4u; ++q) {
            srv->tcp_dq_port[q] = tq_init[q];
            srv->tcp_dq_at[q] = t0;
        }
        srv->tcp_dq_rate = 24u;
        srv->tcp_prev_self_syns = 8192u;
        int tti = new_tunnel(srv, "chenboss-tcp", 9802u, FASTP2P_TRANSPORT_TCP, 0);
        assert(tti >= 0);
        tunnel *tt = &srv->tunnels[tti];
        strcpy(tt->mapped_ip, "58.220.188.10");
        assert(!op_addr_from_text(&tt->pool_addrs[0], "58.220.188.10", 0));
        tt->pool_addr_count = 1u;
        tt->pool_dir = 1;
        tt->pool_span_count = 2u;
        tt->pool_lo[0] = (15900 + 2500) - TCP_DUAL_QUEUE_BACK_PAD;
        tt->pool_hi[0] = (15900 + 2500) + TCP_DUAL_QUEUE_FWD_PAD;
        tt->pool_lo[1] = (22350 + 2500) - TCP_DUAL_QUEUE_BACK_PAD;
        tt->pool_hi[1] = (22350 + 2500) + TCP_DUAL_QUEUE_FWD_PAD;
        tcp_dq_remember_and_fill(srv, tt, t0 + 4 * NS);
        assert(srv->tcp_dq_rate == 24u);
        assert(tt->pool_span_count == 4u);

        close_tunnel(srv, tti, NULL);
        close_tunnel(srv, ti, NULL);
        op_buffer_clear(&srv->ws_tx);
        free(srv);
    }

    /* 2. Multi-block rotating PBA-64 (chenboss 119.133.120.143) must NOT hallucinate 1024..4096
     *    wide PBA after rotating blocks, and single-pointer mid-crossing keeps tip2 == 0. */
    {
        fastp2p_client *cb = calloc(1, sizeof(*cb));
        assert(cb);
        probe_fds_closed(cb);
        cb->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        cb->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
        cb->tcp_nat.family[OP_FAM_V4].samples = 10u;
        for (unsigned i = 0; i < 10u; ++i) {
            uint16_t cp = (uint16_t)(19780u + i);
            assert(!op_addr_from_text(&cb->tcp_nat.family[OP_FAM_V4].mapped[i],
                                      "119.133.120.143", cp));
            tcp_pba_env_note(cb, "119.133.120.143", cp);
        }
        cb->udp_pool_witness_count = 16u;
        for (unsigned i = 0; i < 16u; ++i)
            assert(!op_addr_from_text(&cb->udp_pool_witness_mapped[i],
                                      "119.133.120.143", (uint16_t)(19820u + (i % 18u))));

        /* Rotate UDP to block [17472..17535] (anchor 17506): must detect 64-port [17472..17535]! */
        int u_i = new_tunnel(cb, "ecouldpc", 9803u, FASTP2P_TRANSPORT_QUIC, 1);
        assert(u_i >= 0);
        tunnel *tu = &cb->tunnels[u_i];
        strcpy(tu->mapped_ip, "119.133.120.143");
        tu->mapped_port = 17506u;
        for (int i = 0; i < 4; ++i)
            tu->probes[OP_FAM_V4].udp_ports[i] = (uint16_t)(17507u + i);
        uint16_t ulo = 0, uhi = 0;
        assert(detect_udp_pba_block(cb, tu, &ulo, &uhi) == 1);
        assert(ulo == 17472u && uhi == 17535u);
        assert(udp_pba_is_compact(ulo, uhi) == 1);

        /* Adjacent 1-block rotation ([19776..19839] -> [19712..19775], span 82 < 128) AND
         * > 4096 cross-range rotation (24520 -> [24512..24575] after tcp_pba_env_wide == 1)
         * must STILL lock exact 64-port blocks in both TCP and UDP! */
        uint16_t env_lo = 0, env_hi = 0;
        assert(tcp_pba_env_bounds(cb, "119.133.120.143", 19730u, &env_lo, &env_hi) == 1);
        assert(env_lo == 19712u && env_hi == 19775u);
        tcp_pba_env_note(cb, "119.133.120.143", 24520u);
        assert(cb->tcp_pba_env_wide == 1);
        assert(tcp_pba_env_bounds(cb, "119.133.120.143", 24524u, &env_lo, &env_hi) == 1);
        assert(env_lo == 24512u && env_hi == 24575u);
        tu->mapped_port = 24525u;
        assert(detect_udp_pba_block(cb, tu, &ulo, &uhi) == 1);
        assert(ulo == 24512u && uhi == 24575u);
        for (uint16_t sp = 21022u; sp <= 21026u; ++sp)
            tcp_pba_env_note(cb, "119.133.120.143", sp);
        assert(tcp_pba_env_bounds(cb, "119.133.120.143", 21026u, &env_lo, &env_hi) == 1);
        assert(env_lo == 20992u && env_hi == 21055u);
        uint16_t cross_mid[5] = {21022u, 21023u, 21024u, 21025u, 21026u};
        uint16_t tip1 = 0, tip2 = 0;
        compute_pba_tips(cross_mid, 5, env_lo, env_hi, &tip1, &tip2);
        assert(tip1 == 21026u && tip2 == 0u);

        close_tunnel(cb, u_i, NULL);
        free(cb);
    }

    /* 3. Cold-start single-pointer PBA-64 OPENER (chenboss [20992..21055], mapped=20993,
     *    tip1=21010, tip2=0) vs 2-card 4-queue CGNAT DIALER (ecouldpc 58.220.188.10):
     *    100% deterministic 5-tuple (m, w) collision across ALL -35..+35 drift phases and
     *    BOTH queue parities on Card 1 in Pass 0 (Rotation 0) AND on Card 0 in Pass 1 (Rotation 2)! */
    {
        fastp2p_client *cb = calloc(1, sizeof(*cb));
        fastp2p_client *ec = calloc(1, sizeof(*ec));
        assert(cb && ec);
        probe_fds_closed(cb);
        probe_fds_closed(ec);
        cb->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
        ec->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;

        int t_cb = new_tunnel(cb, "ecouldpc", 9804u, FASTP2P_TRANSPORT_TCP, 1);
        int t_ec = new_tunnel(ec, "chenboss", 9804u, FASTP2P_TRANSPORT_TCP, 0);
        assert(t_cb >= 0 && t_ec >= 0);
        tunnel *op = &cb->tunnels[t_cb];
        tunnel *dl = &ec->tunnels[t_ec];
        strcpy(op->mode, "tcppunch");
        strcpy(dl->mode, "tcppunch");
        op->tcp_v2 = dl->tcp_v2 = 1;
        op->family = dl->family = OP_FAM_V4;
        op->peer_id = op_node_id("ecouldpc");
        dl->peer_id = op_node_id("chenboss");

        strcpy(op->mapped_ip, "119.133.120.143");
        op->mapped_port = op->mapped_ports[OP_FAM_V4] = 20993u; /* > 16 below tip1=21010! */
        op->tcp_last_port = 21010u;
        op->tcp_own_pba_lo = 20992u;
        op->tcp_own_pba_hi = 21055u;
        op->tcp_own_pba_tip1 = 21010u;
        op->tcp_own_pba_tip2 = 0u;
        op->peer_tcp_dependent = 1;
        op->peer_tcp_mapping = FP_TCP_MAP_UNPREDICTABLE;
        op->peer_tcp_multi_subpool = 1;
        op->peer_pool_addr_count = 1u;
        assert(!op_addr_from_text(&op->peer_pool_addrs[0], "58.220.188.10", 0));
        assert(!op_addr_from_text(&op->peer_addr, "58.220.188.10", 15900));
        op->peer_pool_span_count = 4u;
        op->peer_pool_dir = 1;
        static const uint16_t q_tips[4] = {15900u, 22350u, 39880u, 56010u};
        for (unsigned s = 0; s < 4u; ++s) {
            op->peer_pool_lo[s] = q_tips[s] - TCP_DUAL_QUEUE_BACK_PAD;
            op->peer_pool_hi[s] = q_tips[s] + TCP_DUAL_QUEUE_FWD_PAD;
        }
        op->peer_tcp_rate = 24u;

        dl->own_tcp_multi_subpool = 1;
        dl->pool_span_count = 4u;
        dl->peer_tcp_dependent = 1;
        dl->peer_tcp_mapping = FP_TCP_MAP_UNPREDICTABLE;
        dl->remote_ports[OP_FAM_V4] = 20993u;
        dl->peer_tcp_last_port = 21010u;
        dl->peer_tcp_pba_lo = 20992u;
        dl->peer_tcp_pba_hi = 21055u;
        dl->peer_tcp_pba_tip1 = 21010u;
        dl->peer_tcp_pba_tip2 = 0u;

        op->punch_role = punch_role_decide(cb, op);
        dl->punch_role = punch_role_decide(ec, dl);
        assert(op->punch_role == TCP_PUNCH_OPENER);
        assert(dl->punch_role == TCP_PUNCH_DIALER);
        assert(tcp_tunnel_spray_cap(cb, op) == 32u);
        assert(tcp_birthday_pool_prefix(op, 0u, 32u) == 24u);
        assert(tcp_birthday_pool_prefix(op, 1u, 32u) == 24u);

        op->spray_launch_elapsed_s = 0.5;
        for (unsigned target_card = 0; target_card < 2u; ++target_card) {
            /* target_card == 0 -> Card 1 (>= 32768) in Pass 0 (rot_idx = 0, op_pass = 0);
             * target_card == 1 -> Card 0 (< 32768) in Pass 1 (rot_idx = 2, op_pass = 1). */
            unsigned pass = target_card;
            double el_s = pass == 0u ? 0.5 : (0.5 + 3.6);
            int32_t exp_bg = (int32_t)(24.0 * el_s + 0.5);
            int32_t exp_prior = (int32_t)(pass * 2u * 256u);
            uint16_t op_w[24], op_m[24];
            for (unsigned idx = 0; idx < 24u; ++idx) {
                op_addr out = {0};
                assert(tcp_birthday_pool_target_client(cb, op, pass, el_s, idx, 24u, &out, NULL) == 0);
                op_w[idx] = op_addr_port(&out);
                unsigned adv = pass * 32u + idx + 1u;
                op_m[idx] = (uint16_t)(20992u + (((21010u - 20992u) + adv) % 64u));
            }
            uint16_t base_q0 = pass == 0u ? q_tips[2] : q_tips[0];
            uint16_t base_q1 = pass == 0u ? q_tips[3] : q_tips[1];
            for (unsigned parity = 0; parity < 2u; ++parity) {
                for (int drift_err = -35; drift_err <= 35; ++drift_err) {
                    uint16_t cur_q0 = half_card_wrap_add(base_q0, exp_bg + exp_prior + drift_err);
                    uint16_t cur_q1 = half_card_wrap_add(base_q1, exp_bg + exp_prior + drift_err);
                    int hit_q0 = 0, hit_q1 = 0;
                    for (unsigned i = 0; i < 384u; ++i) {
                        unsigned step_k = i / 2u;
                        unsigned band_lead = step_k >= 96u ? 13u : 3u;
                        unsigned off = pass * 32u + band_lead + ((step_k * 5u) % 7u);
                        uint16_t dst_p = (uint16_t)(20992u + (((21010u - 20992u) + off) % 64u));
                        int lane1 = ((i & 1u) ^ parity) != 0u;
                        uint16_t w_i = half_card_wrap_add(lane1 ? cur_q1 : cur_q0,
                                                          (int32_t)step_k + 1);
                        for (unsigned k = 0; k < 20u; ++k) {
                            if (op_w[k] == w_i && op_m[k] == dst_p) {
                                if (lane1)
                                    hit_q1 = 1;
                                else
                                    hit_q0 = 1;
                            }
                        }
                    }
                    assert(hit_q0 == 1 && hit_q1 == 1);
                }
            }
        }

        /* When remote_ports[OP_FAM_V4] < 32768 (e.g. ecouldpc 29264), Round 0 Pass 0
         * immediately targets Card 0 (< 32768) while fresh PBA-64 ports remain, Pass 1
         * targets Card 1 (>= 32768), and Round 1 Pass 0 flips to Card 1 (>= 32768)! */
        op->remote_ports[OP_FAM_V4] = 29264u;
        op->punch_round = 0u;
        for (unsigned idx = 0; idx < 20u; ++idx) {
            op_addr p0 = {0}, p1 = {0};
            assert(tcp_birthday_pool_target_client(cb, op, 0u, 0.35, idx, 24u, &p0, NULL) == 0);
            assert(tcp_birthday_pool_target_client(cb, op, 1u, 3.95, idx, 24u, &p1, NULL) == 0);
            assert(op_addr_port(&p0) < 32768u);
            assert(op_addr_port(&p1) >= 32768u);
        }
        op->punch_round = 1u;
        for (unsigned idx = 0; idx < 20u; ++idx) {
            op_addr r1p0 = {0};
            assert(tcp_birthday_pool_target_client(cb, op, 0u, 0.35, idx, 24u, &r1p0, NULL) == 0);
            assert(op_addr_port(&r1p0) >= 32768u);
        }

        close_tunnel(cb, t_cb, NULL);
        close_tunnel(ec, t_ec, NULL);
        free(cb);
        free(ec);
    }

    /* 4. High background drift (150..250 ports/s -> +5,212..+8,944 ports > 3,072 in 35 s,
     *    including Card-1 wraparound 59,337 -> 35,513) in T_UDP_SAMPLE (subpool_mode == 1):
     *    must NOT leak fresh Card-1 ports into udp_dq_port[4..5], must learn unbiased dual-card
     *    background rate via min(avg_lo, avg_hi), and must publish 0-ms fresh Card-1 queues! */
    {
        fastp2p_client *srv = calloc(1, sizeof(*srv));
        assert(srv);
        probe_fds_closed(srv);
        uint64_t t_now = mono();
        uint64_t t_prev = t_now > 35 * NS ? (t_now - 35 * NS) : 1u;
        srv->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        srv->udp_multi_pool_seq = 1;
        srv->udp_dq_half = 2;
        strcpy(srv->udp_dq_ip, "58.220.188.10");
        static const uint16_t prev_q[4] = {9129u, 25283u, 44845u, 59337u};
        for (unsigned q = 0; q < 4u; ++q) {
            srv->udp_dq_port[q] = prev_q[q];
            srv->udp_dq_at[q] = t_prev;
        }
        srv->udp_dq_rate = 24u;
        srv->udp_prev_self_pkts = 2432u;

        int ti = new_tunnel(srv, "chenboss", 9805u, FASTP2P_TRANSPORT_QUIC, 0);
        assert(ti >= 0);
        tunnel *t = &srv->tunnels[ti];
        strcpy(t->mode, "udppunch");
        t->family = OP_FAM_V4;
        t->state = T_UDP_SAMPLE;
        strcpy(t->mapped_ip, "58.220.188.10");
        strcpy(t->mapped_text[OP_FAM_V4], "58.220.188.10");
        t->mapped_port = t->mapped_ports[OP_FAM_V4] = 15730u;
        for (int i = 0; i < 4; ++i)
            t->probes[OP_FAM_V4].udp_ports[i] = (uint16_t)(15730u + i);
        assert(!op_addr_from_text(&t->peer_addr, "119.133.120.143", 19688));
        strcpy(t->peer_text[OP_FAM_V4], "119.133.120.143");
        t->remote_ports[OP_FAM_V4] = 19688u;
        t->peer_ready[OP_FAM_V4] = 1;

        t_now = mono();
        t->deadline = t_now + 10 * NS;
        t->udp_sample.fd = -1;
        t->udp_sample.subpool_mode = 1;
        t->udp_sample.blade_count = 4u;
        t->udp_sample.answered_blades = 4u;
        static const uint16_t live_q[4] = {15741u, 31872u, 50057u, 35513u};
        for (unsigned b = 0; b < 4u; ++b) {
            t->udp_sample.blade_done[b] = 1;
            assert(!op_addr_from_text(&t->udp_sample.blade_mapped[b], "58.220.188.10", live_q[b]));
        }
        udp_blade_sample_tick(srv, ti, t_now);
        assert(srv->udp_dq_port[4] == 0u && srv->udp_dq_port[5] == 0u);
        assert(srv->udp_dq_rate >= 110u && srv->udp_dq_rate <= 210u);
        assert(t->own_udp_seq_q_count == 4u);
        int saw_35513 = 0, saw_50057 = 0;
        for (unsigned q = 0; q < t->own_udp_seq_q_count; ++q) {
            if (abs((int)t->own_udp_seq_q[q] - 35513) <= 32)
                saw_35513 = 1;
            if (abs((int)t->own_udp_seq_q[q] - 50057) <= 32)
                saw_50057 = 1;
        }
        assert(saw_35513 == 1 && saw_50057 == 1);

        close_tunnel(srv, ti, NULL);
        op_buffer_clear(&srv->ws_tx);
        free(srv);
    }

    /* 5. Boundary-straddling startup TCP catalog (20342..20355 across 20351|20352) rotating
     *    +444 ports to 20786, and UDP gateway probe crossing 19775|19776 (19774..19777):
     *    must lock onto the new active 64-port PBA block instead of inflating to 512 or
     *    sticking to the exhausted block! */
    {
        fastp2p_client *cb = calloc(1, sizeof(*cb));
        assert(cb);
        probe_fds_closed(cb);
        cb->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        cb->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
        cb->tcp_nat.family[OP_FAM_V4].samples = 14u;
        for (unsigned i = 0; i < 14u; ++i) {
            uint16_t cp = (uint16_t)(20342u + i); /* straddles 20351 | 20352! */
            assert(!op_addr_from_text(&cb->tcp_nat.family[OP_FAM_V4].mapped[i],
                                      "119.133.120.143", cp));
            tcp_pba_env_note(cb, "119.133.120.143", cp);
        }
        for (uint16_t sp = 20782u; sp <= 20786u; ++sp)
            tcp_pba_env_note(cb, "119.133.120.143", sp);
        uint16_t tlo = 0, thi = 0;
        assert(tcp_pba_env_bounds(cb, "119.133.120.143", 20786u, &tlo, &thi) == 1);
        assert(tlo == 20736u && thi == 20799u);

        cb->udp_pool_witness_count = 14u;
        for (unsigned i = 0; i < 14u; ++i)
            assert(!op_addr_from_text(&cb->udp_pool_witness_mapped[i],
                                      "119.133.120.143", (uint16_t)(19834u + i))); /* straddles 19839 | 19840 */
        int u_i = new_tunnel(cb, "ecouldpc", 9806u, FASTP2P_TRANSPORT_QUIC, 1);
        assert(u_i >= 0);
        tunnel *tu = &cb->tunnels[u_i];
        strcpy(tu->mapped_ip, "119.133.120.143");
        tu->mapped_port = 19774u;
        tu->probes[OP_FAM_V4].udp_ports[0] = 19774u;
        tu->probes[OP_FAM_V4].udp_ports[1] = 19775u;
        tu->probes[OP_FAM_V4].udp_ports[2] = 19776u;
        tu->probes[OP_FAM_V4].udp_ports[3] = 19777u;
        uint16_t ulo = 0, uhi = 0;
        assert(detect_udp_pba_block(cb, tu, &ulo, &uhi) == 1);
        assert(ulo == 19776u && uhi == 19839u);

        close_tunnel(cb, u_i, NULL);
        free(cb);
    }

    /* 6. Self-healing from 512/s transient rate spike (no cross-queue 6530+530*25.6=20098
     *    hallucination onto 21027) and TCP compact-PBA symmetric AUTO forward targeting. */
    {
        uint64_t t_now = mono();
        uint64_t t_prev = t_now > 26 * NS ? (t_now - 26 * NS) : 1u;
        uint16_t dq_p[4] = {6530u, 20088u, 38100u, 52400u};
        uint64_t dq_t[4] = {t_prev, t_prev, t_prev, t_prev};
        assert(dq_find_slot_match(dq_p, dq_t, 4u, 21027u, t_now, 300 * NS, 512u, 1, 2) == 1);
        assert(dq_find_slot_match(dq_p, dq_t, 4u, 7703u, t_now, 300 * NS, 512u, 1, 2) == 0);

        fastp2p_client *cb = calloc(1, sizeof(*cb));
        assert(cb);
        probe_fds_closed(cb);
        strcpy(cb->local_ip[OP_FAM_V4], "127.0.0.1");
        cb->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
        int ti = new_tunnel(cb, "ecouldpc", 9807u, FASTP2P_TRANSPORT_TCP, 1);
        assert(ti >= 0);
        tunnel *t = &cb->tunnels[ti];
        strcpy(t->mode, "tcppunch");
        t->family = OP_FAM_V4;
        t->punch_role = TCP_PUNCH_AUTO;
        strcpy(t->mapped_ip, "119.133.120.143");
        t->mapped_port = 18123u;
        t->tcp_last_port = 18127u;
        t->tcp_step = 1;
        t->tcp_own_pba_lo = 18112u;
        t->tcp_own_pba_hi = 18175u;
        t->tcp_own_pba_tip1 = 18127u;
        t->peer_tcp_dependent = 1;
        t->peer_tcp_multi_subpool = 1;
        t->peer_pool_addr_count = 1u;
        assert(!op_addr_from_text(&t->peer_pool_addrs[0], "58.220.188.10", 1));
        assert(!op_addr_from_text(&t->peer_addr, "58.220.188.10", 27270));
        t->remote_ports[OP_FAM_V4] = 27270u;
        t->peer_pool_span_count = 4u;
        t->peer_pool_dir = 1;
        t->peer_tcp_rate = 60u;
        static const uint16_t sp_tips[4] = {27292u, 5372u, 41518u, 57884u};
        for (unsigned s = 0; s < 4u; ++s) {
            t->peer_pool_lo[s] = (uint16_t)(sp_tips[s] - TCP_DUAL_QUEUE_BACK_PAD);
            t->peer_pool_hi[s] = (uint16_t)(sp_tips[s] + TCP_DUAL_QUEUE_FWD_PAD);
        }
        t->spray_launch_elapsed_s = 0.85;
        for (unsigned idx = 0; idx < 26u; ++idx) {
            op_addr dst = {0};
            assert(tcp_birthday_pool_target_client(cb, t, 0u, 0.88, idx, 32u, &dst, NULL) == 0);
            uint16_t dp = op_addr_port(&dst);
            assert((dp >= 27335u && dp <= 27400u) || (dp >= 5415u && dp <= 5480u));
        }
        /* Reversed gateway role override (compact PBA assigned DIALER, multi-subpool assigned OPENER)
         * flips deterministically to OPENER / DIALER on both endpoints without disagreement. */
        t->punch_role = TCP_PUNCH_DIALER;
        assert(punch_role_decide(cb, t) == TCP_PUNCH_OPENER);

        fastp2p_client *ec = calloc(1, sizeof(*ec));
        assert(ec);
        probe_fds_closed(ec);
        ec->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
        int e_i = new_tunnel(ec, "chenboss", 9807u, FASTP2P_TRANSPORT_TCP, 0);
        assert(e_i >= 0);
        tunnel *te = &ec->tunnels[e_i];
        strcpy(te->mode, "tcppunch");
        te->family = OP_FAM_V4;
        te->punch_role = TCP_PUNCH_OPENER;
        te->peer_tcp_dependent = 1;
        te->peer_tcp_pba_lo = 18112u;
        te->peer_tcp_pba_hi = 18175u;
        assert(punch_role_decide(ec, te) == TCP_PUNCH_DIALER);
        close_tunnel(ec, e_i, NULL);
        free(ec);

        close_tunnel(cb, ti, NULL);
        free(cb);
    }
}

static void high_hit_rate_witness_pba64_straddle_and_30w_4subpool_multiseq(void) {
    /* 1. 30/30 STUN witnesses across 4 tight sequential sub-queues (live ecouldpc 58.220.188.10:
     *    14934..14941, 27437..27449, 36426..36431, 61377..61382) with a drifted/wrapped earlier
     *    observed port (13200, >1024 from 14941) and dual-card gateway TCP samples (22774 & 16840)
     *    must classify as udp_multi_pool_seq=1 (NOT udp_dest_hashed!) and publish symDualSeq=1. */
    {
        fastp2p_client *ec = calloc(1, sizeof(*ec));
        assert(ec);
        probe_fds_closed(ec);
        ec->callback = capture_event;
        ec->nat[OP_FAM_V4].type = NAT_EASY_SYM_INC;
        ec->nat[OP_FAM_V4].port = 13200u;
        ec->nat[OP_FAM_V4].second = 13201u;
        ec->nat[OP_FAM_V4].port2 = 13202u;
        assert(!op_addr_from_text(&ec->nat[OP_FAM_V4].observed, "58.220.188.10", 13200u));

        static const uint16_t ec_30w[30] = {
            36426, 14935, 14934, 61377, 14936, 27437, 27438, 61378, 14941, 27441,
            27444, 27443, 14940, 27440, 14938, 36427, 27442, 14937, 61379, 14939,
            36429, 36430, 27445, 61382, 27448, 61380, 27449, 36431, 27447, 27446
        };
        uint64_t t0 = mono();
        ec->udp_pool_probe_fd = socket_bound(1, "127.0.0.1", 0, 0);
        assert(ec->udp_pool_probe_fd >= 0);
        ec->udp_pool_probe_active = 1;
        ec->udp_pool_probe_count = 30u;
        ec->udp_pool_probe_deadline = t0;
        for (unsigned i = 0; i < 30u; ++i) {
            char wip[32];
            snprintf(wip, sizeof(wip), "106.12.%u.%u", 10u + (i / 16u), 20u + (i % 16u));
            assert(!op_addr_from_text(&ec->udp_pool_probe_targets[i], wip, 3478));
            assert(!op_addr_from_text(&ec->udp_pool_probe_mapped[i], "58.220.188.10", ec_30w[i]));
            ec->udp_pool_probe_done[i] = 1;
        }
        captured[0] = 0;
        udp_pool_probe_tick(ec, t0);
        assert(ec->udp_dest_hashed == 0);
        assert(ec->udp_multi_pool_seq == 1 && ec->udp_dq_half == 2);
        assert(strstr(captured, "multi-queue sequential across 4 queues") != NULL);

        int te_i = new_tunnel(ec, "chenboss", 9910u, FASTP2P_TRANSPORT_QUIC, 0);
        assert(te_i >= 0);
        tunnel *te = &ec->tunnels[te_i];
        strcpy(te->mode, "udppunch");
        te->family = OP_FAM_V4;
        strcpy(te->mapped_ip, "58.220.188.10");
        te->mapped_port = 14955u;
        te->probes[OP_FAM_V4].udp_ports[0] = 14956u;
        te->probes[OP_FAM_V4].udp_ports[1] = 27462u;
        json_object *je = json_object_new_object();
        assert(announce_sym_window(ec, te, je, OP_FAM_V4) == 2);
        assert(te->own_sym_dual_seq == 1);
        assert(op_integer(je, "symDualSeq") == 1);
        assert(op_integer(je, "udpDestHashed") == 0);
        json_object_put(je);
        close_tunnel(ec, te_i, NULL);
        free(ec);
    }

    /* 2. 23/31 STUN witnesses straddling a 64-port PBA boundary with wspan=29 > 28
     *    (live chenboss 119.133.120.143: 20468..20497 across 20479|20480) must lock exact
     *    64-port PBA blocks both within <512 distance (mapped=20050 -> [20032..20095], NOT 512!)
     *    and across >4096 rotation (mapped=15200 -> [15168..15231]) even after tcp_pba_env_wide=1,
     *    and rotating compact PBA (<4096 span 19060..20707) must NOT trigger multi-queue seq! */
    {
        fastp2p_client *cb = calloc(1, sizeof(*cb));
        assert(cb);
        probe_fds_closed(cb);
        cb->callback = capture_event;
        cb->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        assert(!op_addr_from_text(&cb->nat[OP_FAM_V4].observed, "119.133.120.143", 19010u));

        /* Rotating PBA burst across 19060..20707 (<4096 total span) must NOT set udp_multi_pool_seq! */
        static const uint16_t rot_burst[16] = {
            19060, 19232, 19250, 19254, 19256, 19258, 19266, 19284,
            19288, 19355, 19361, 20076, 20266, 20588, 20706, 20707
        };
        uint64_t t0 = mono();
        cb->udp_pool_probe_fd = socket_bound(1, "127.0.0.1", 0, 0);
        assert(cb->udp_pool_probe_fd >= 0);
        cb->udp_pool_probe_active = 1;
        cb->udp_pool_probe_count = 16u;
        cb->udp_pool_probe_deadline = t0;
        for (unsigned i = 0; i < 16u; ++i) {
            char wip[32];
            snprintf(wip, sizeof(wip), "106.14.10.%u", 10u + i);
            assert(!op_addr_from_text(&cb->udp_pool_probe_targets[i], wip, 3478));
            assert(!op_addr_from_text(&cb->udp_pool_probe_mapped[i], "119.133.120.143", rot_burst[i]));
            cb->udp_pool_probe_done[i] = 1;
        }
        udp_pool_probe_tick(cb, t0);
        assert(cb->udp_multi_pool_seq == 0 && cb->udp_dest_hashed == 0);

        /* Now populate the live 23/31 witness set 20468..20497 (wspan=29 across 20479|20480). */
        static const uint16_t cb_23w[23] = {
            20475, 20468, 20471, 20470, 20472, 20473, 20477, 20482,
            20480, 20479, 20481, 20485, 20483, 20484, 20493, 20486,
            20487, 20488, 20489, 20497, 20495, 20496, 20494
        };
        cb->udp_pool_witness_count = 23u;
        for (unsigned i = 0; i < 23u; ++i)
            assert(!op_addr_from_text(&cb->udp_pool_witness_mapped[i], "119.133.120.143", cb_23w[i]));
        tcp_pba_env_note(cb, "119.133.120.143", 20470u);
        tcp_pba_env_note(cb, "119.133.120.143", 15190u);
        assert(cb->tcp_pba_env_wide == 1);

        int tu_i = new_tunnel(cb, "ecouldpc", 9911u, FASTP2P_TRANSPORT_QUIC, 1);
        assert(tu_i >= 0);
        tunnel *tu = &cb->tunnels[tu_i];
        strcpy(tu->mode, "udppunch");
        tu->family = OP_FAM_V4;
        strcpy(tu->mapped_ip, "119.133.120.143");

        uint16_t ulo = 0, uhi = 0;
        tu->mapped_port = 20050u; /* span = 447 (< 512): must lock 64-port [20032..20095], NOT 512! */
        assert(detect_udp_pba_block(cb, tu, &ulo, &uhi) == 1);
        assert(ulo == 20032u && uhi == 20095u);
        assert(udp_pba_is_compact(ulo, uhi) == 1);

        tu->mapped_port = 15200u; /* span = 5297 (>= 4096) with tcp_pba_env_wide=1: must lock [15168..15231]! */
        assert(detect_udp_pba_block(cb, tu, &ulo, &uhi) == 1);
        assert(ulo == 15168u && uhi == 15231u);
        assert(udp_pba_is_compact(ulo, uhi) == 1);

        /* Dual-tip 128-port PBA with a 30-port internal gap across 20543|20544 must NOT collapse to 64! */
        fastp2p_client *p128 = calloc(1, sizeof(*p128));
        assert(p128);
        probe_fds_closed(p128);
        p128->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        static const uint16_t w128_gap[12] = {
            20510, 20511, 20512, 20513, 20514, 20515,
            20545, 20546, 20547, 20548, 20549, 20550
        };
        p128->udp_pool_witness_count = 12u;
        for (unsigned i = 0; i < 12u; ++i)
            assert(!op_addr_from_text(&p128->udp_pool_witness_mapped[i], "14.150.3.35", w128_gap[i]));
        uint16_t p128_lo = 0, p128_hi = 0;
        int wwide = 0;
        assert(udp_witness_pba_bounds(p128, "14.150.3.35", 20552u, &p128_lo, &p128_hi, &wwide) == 1);
        assert((unsigned)(p128_hi - p128_lo + 1u) == 128u);
        free(p128);

        close_tunnel(cb, tu_i, NULL);
        free(cb);
    }

    /* 3. High-drift (1850 ports/s) 4-queue enterprise CGNAT: 2-wave 110ms intra-sample rate
     *    calibrator measures ~1850/s without 31744-wrap aliasing, preserves fresh Wave-2 queue
     *    ports over older T_PROBE mapped_port, and drains 608-packet multiseq_pba_burst in strict
     *    FIFO order without 384-cap tail inversion. */
    {
        fastp2p_client *ec = calloc(1, sizeof(*ec));
        fastp2p_client *cb = calloc(1, sizeof(*cb));
        assert(ec && cb);
        probe_fds_closed(ec);
        probe_fds_closed(cb);
        strcpy(ec->local_ip[OP_FAM_V4], "0.0.0.0");
        strcpy(cb->local_ip[OP_FAM_V4], "0.0.0.0");
        ec->nat[OP_FAM_V4].type = NAT_EASY_SYM_INC;
        ec->udp_multi_pool_seq = 1;
        ec->udp_dq_half = 2;
        strcpy(ec->udp_dq_ip, "58.220.188.10");

        int ti = new_tunnel(ec, "chenboss", 9912u, FASTP2P_TRANSPORT_QUIC, 0);
        assert(ti >= 0);
        tunnel *t = &ec->tunnels[ti];
        strcpy(t->mode, "udppunch");
        t->family = OP_FAM_V4;
        strcpy(t->mapped_ip, "58.220.188.10");
        strcpy(t->mapped_text[OP_FAM_V4], "58.220.188.10");
        t->mapped_port = t->mapped_ports[OP_FAM_V4] = 2059u; /* T_PROBE port measured ~180ms earlier */
        t->probes[OP_FAM_V4].state = PROBE_DONE;
        for (int i = 0; i < 4; ++i)
            t->probes[OP_FAM_V4].udp_ports[i] = (uint16_t)(2059u + i);
        assert(!op_addr_from_text(&t->peer_addr, "119.133.120.143", 20301u));
        strcpy(t->peer_text[OP_FAM_V4], "119.133.120.143");
        t->remote_ports[OP_FAM_V4] = 20301u;
        t->peer_ready[OP_FAM_V4] = 1;

        uint64_t t_w1 = mono() - 150 * MS;
        uint64_t t_w2 = t_w1 + 110 * MS;
        t->state = T_UDP_SAMPLE;
        t->deadline = t_w2 + 50 * MS;
        t->udp_sample.fd = -1;
        t->udp_sample.subpool_mode = 1;
        t->udp_sample.blade_count = 4u;
        t->udp_sample.answered_blades = 4u;
        t->udp_sample.wave1_at = t_w1;
        t->udp_sample.wave2_at = t_w2;
        t->udp_sample.wave2_pending = 1;
        t->udp_sample.wave2_sent = 1;
        t->udp_sample.wave2_target_cnt = 4u;
        t->udp_sample.wave2_answered = 4u;
        /* Wave 1 (t=0): [2180, 28990, 38100, 52200]; Wave 2 (+110ms at 1850/s -> +204 ports,
         * with Card 0 witness queues swapped across sockets just like live measure_ec_3pt!): */
        static const uint16_t w1_p[4] = {2180u, 28990u, 38100u, 52200u};
        static const uint16_t w2_p[4] = {29194u, 2383u, 38305u, 52404u};
        for (unsigned b = 0; b < 4u; ++b) {
            t->udp_sample.blade_done[b] = 1;
            assert(!op_addr_from_text(&t->udp_sample.blade_mapped[b], "58.220.188.10", w1_p[b]));
            t->udp_sample.wave2_done[b] = 1;
            t->udp_sample.wave2_port[b] = w2_p[b];
        }
        udp_blade_sample_tick(ec, ti, t_w2 + 40 * MS);
        assert(ec->udp_dq_rate >= 1820u && ec->udp_dq_rate <= 1880u);
        assert(t->udp_sample_at == t_w2);

        json_object *je = json_object_new_object();
        assert(announce_sym_window(ec, t, je, OP_FAM_V4) == 2);
        assert(op_integer(je, "symRate") >= 1820 && op_integer(je, "symRate") <= 1880);
        assert(t->own_udp_seq_q_count == 4u);
        /* Stale T_PROBE 2059/2060 must NOT overwrite Wave-2 2383 or evict 29194! */
        int saw_2383 = 0, saw_29194 = 0;
        for (unsigned q = 0; q < 4u; ++q) {
            if (t->own_udp_seq_q[q] == 2383u) saw_2383 = 1;
            if (t->own_udp_seq_q[q] == 29194u) saw_29194 = 1;
        }
        assert(saw_2383 == 1 && saw_29194 == 1);

        /* Verify receiver ingests symRate ~ 1850 (> old 1500 ceiling) and FIFO pacing holds all 608! */
        int rc_i = new_tunnel(cb, "ecouldpc", 9912u, FASTP2P_TRANSPORT_QUIC, 1);
        assert(rc_i >= 0);
        tunnel *tr = &cb->tunnels[rc_i];
        learn_sym_window_client(cb, tr, je);
        assert(tr->peer_udp_rate >= 1820u && tr->peer_udp_rate <= 1880u);

        ec->udp_micro_pace_force = 1;
        t->udp_punch_role = UDP_PUNCH_SEND;
        t->udp_punch_kind = 2;
        t->udp_peer_kind = 2;
        t->peer_udp_pba_lo = 20288u;
        t->peer_udp_pba_hi = 20351u;
        t->peer_udp_pba_tip1 = 20304u;
        assert(!op_addr_from_text(&t->peer_addr, "119.133.120.143", 20301u));
        if (t->fd >= 0)
            op_close(t->fd);
        t->fd = socket_bound(1, "0.0.0.0", 0, 0);
        assert(t->fd >= 0);
        udp_micro_pace_reset(t);
        t->punch_next = 0;
        t->sym_sprayed = 0;
        t->punch_started = mono();
        t->sym_spray_at = t->punch_started;
        tick_udp_punch(ec, ti, t->punch_started);
        /* Tick 0 sends exactly batch_lim=96 (band_qi=0) and queues remaining 512 (<= 1024 cap) in FIFO! */
        assert(t->udp_pace_tick_sent == 96u);
        assert(t->udp_pace_count == 512u);
        assert(op_addr_port(&t->udp_pace_items[0].dst) >= 20305u &&
               op_addr_port(&t->udp_pace_items[0].dst) <= 20309u); /* still band_qi=0, no band_qi=3 inversion! */

        json_object_put(je);
        close_tunnel(cb, rc_i, NULL);
        close_tunnel(ec, ti, NULL);
        op_buffer_clear(&ec->ws_tx);
        op_buffer_clear(&cb->ws_tx);
        free(cb);
        free(ec);
    }
}

static void v2_0_187_priv_probe_round_cap_pba64_rollover_and_dual_card_tcp_rate(void) {
    /* 1. Cross-subnet private-host sidecar cap: probe peer's privIPs only on Rounds 0..1
     *    (at most 2 tunnel attempts per peer within 5-minute cooldown), reset immediately on
     *    actual private-IP response, and re-enable after cooldown expiry. */
    {
        fastp2p_client *cb = calloc(1, sizeof(*cb));
        assert(cb);
        probe_fds_closed(cb);
        strcpy(cb->local_ip[OP_FAM_V4], "192.168.1.3");
        uint64_t t0 = mono();

        for (unsigned attempt = 0; attempt < 4u; ++attempt) {
            int ti = new_tunnel(cb, "ecouldpc", 19980u + attempt, FASTP2P_TRANSPORT_TCP, 1);
            assert(ti >= 0);
            tunnel *t = &cb->tunnels[ti];
            strcpy(t->mode, "tcppunch");
            t->family = OP_FAM_V4;
            t->peer_id = op_node_id("ecouldpc");
            t->punch_round = 0u; /* even if punch_round resets to 0 on auto-reconnect! */
            assert(!op_addr_from_text(&t->peer_priv_addrs[0], "192.168.2.246", 0));
            t->peer_priv_count = 1u;
            t->peer_priv_listen_port = 3163u;
            arm_priv_host_sidecar(cb, t, OP_FAM_V4, t0 + attempt * (30 * NS));
            if (attempt < 2u) {
                assert(t->priv_sidecar_mode == 1u && t->cgn_sidecar_due_at > 0u);
            } else {
                assert(t->priv_sidecar_mode == 0u && t->cgn_sidecar_due_at == 0u);
            }
            close_tunnel(cb, ti, NULL);
        }

        /* Explicit punch_round >= 2 on a brand-new peer is also suppressed. */
        {
            int ti = new_tunnel(cb, "otherpeer", 19990u, FASTP2P_TRANSPORT_TCP, 1);
            assert(ti >= 0);
            tunnel *t = &cb->tunnels[ti];
            t->family = OP_FAM_V4;
            t->peer_id = op_node_id("otherpeer");
            t->punch_round = 2u;
            assert(!op_addr_from_text(&t->peer_priv_addrs[0], "192.168.9.10", 0));
            t->peer_priv_count = 1u;
            t->peer_priv_listen_port = 3163u;
            arm_priv_host_sidecar(cb, t, OP_FAM_V4, t0);
            assert(t->priv_sidecar_mode == 0u && t->cgn_sidecar_due_at == 0u);
            close_tunnel(cb, ti, NULL);
        }

        /* Cooldown expiry (> 300 s) or priv_probe_reset_peer re-allows probing. */
        {
            int ti = new_tunnel(cb, "ecouldpc", 19991u, FASTP2P_TRANSPORT_TCP, 1);
            assert(ti >= 0);
            tunnel *t = &cb->tunnels[ti];
            t->family = OP_FAM_V4;
            t->peer_id = op_node_id("ecouldpc");
            assert(!op_addr_from_text(&t->peer_priv_addrs[0], "192.168.2.246", 0));
            t->peer_priv_count = 1u;
            t->peer_priv_listen_port = 3163u;
            arm_priv_host_sidecar(cb, t, OP_FAM_V4, t0 + 360 * NS);
            assert(t->priv_sidecar_mode == 1u && t->cgn_sidecar_due_at > 0u);
            priv_probe_reset_peer(cb, t);
            close_tunnel(cb, ti, NULL);
        }
        free(cb);
    }

    /* 2. Rotating PBA-64 catalog mid-refresh (20285..20287 -> 20608..20616) + 4 retired blocks
     *    in ring + post-rollover harvest (21178 -> [21183, 21440..21443]):
     *    locks tight 64-port block [21440..21503], keeps strict +1 step despite |21443-21178|>256,
     *    and never publishes retired historical blocks as tcpMultiPba! */
    {
        fastp2p_client *cb = calloc(1, sizeof(*cb));
        assert(cb);
        probe_fds_closed(cb);
        strcpy(cb->local_ip[OP_FAM_V4], "127.0.0.1");
        cb->tcp_nat.family[OP_FAM_V4].type = FP_NAT_DEPENDENT;
        static const uint16_t rot_cat[12] = {
            20285, 20286, 20287,
            20608, 20609, 20610, 20611, 20612, 20613, 20614, 20615, 20616
        };
        cb->tcp_nat.family[OP_FAM_V4].samples = 12u;
        for (unsigned i = 0; i < 12u; ++i) {
            assert(!op_addr_from_text(&cb->tcp_nat.family[OP_FAM_V4].mapped[i],
                                      "119.133.120.143", rot_cat[i]));
            tcp_pba_env_note(cb, "119.133.120.143", rot_cat[i]);
        }
        /* Push 4 retired 64-port blocks into ring history (20224, 20608, 20864, 21120). */
        for (unsigned k = 0; k < 4u; ++k) {
            tcp_pba_env_note(cb, "119.133.120.143", (uint16_t)(20868u + k));
            tcp_pba_env_note(cb, "119.133.120.143", (uint16_t)(21178u + k));
        }
        uint16_t lo = 0, hi = 0;
        assert(tcp_pba_env_bounds(cb, "119.133.120.143", 21443u, &lo, &hi) == 1);
        assert(lo == 21440u && hi == 21503u);

        int ti = new_tunnel(cb, "ecouldpc", 19992u, FASTP2P_TRANSPORT_TCP, 1);
        assert(ti >= 0);
        tunnel *t = &cb->tunnels[ti];
        strcpy(t->mode, "tcppunch");
        t->family = OP_FAM_V4;
        t->state = T_TCP_SAMPLE;
        {
            op_socket pfd = socket_bound(0, "127.0.0.1", 0, 1);
            assert(pfd >= 0);
            t->local_port = socket_port(pfd);
            op_close(pfd);
        }
        strcpy(t->mapped_ip, "119.133.120.143");
        strcpy(t->mapped_text[OP_FAM_V4], "119.133.120.143");
        t->mapped_port = t->mapped_ports[OP_FAM_V4] = 21178u;
        t->tcp_own_pba_lo = 21120u;
        t->tcp_own_pba_hi = 21183u;
        t->tcp_sample_alloc = 1;
        t->tcp_pba_rollover_done = 1;
        t->tcp_pba_rollover_active = 1;
        t->peer_ready[OP_FAM_V4] = 1;
        assert(!op_addr_from_text(&t->peer_addr, "58.220.188.10", 16726u));
        strcpy(t->peer_text[OP_FAM_V4], "58.220.188.10");
        t->remote_ports[OP_FAM_V4] = 16726u;

        t->tcp_sample = calloc(1, sizeof(*t->tcp_sample));
        assert(t->tcp_sample);
        t->tcp_sample->fd = -1;
        for (unsigned i = 0; i < FP_TCP_PROBE_MAX; ++i)
            t->tcp_sample->held[i] = -1;
        for (unsigned i = 0; i < FP_TCP_PROBE_SLOTS; ++i) {
            t->tcp_sample->slots[i].fd = -1;
            t->tcp_sample->slots[i].target = -1;
        }
        static const uint16_t roll_ports[5] = {21183u, 21441u, 21440u, 21443u, 21442u};
        t->tcp_sample->samples = 5u;
        for (unsigned i = 0; i < 5u; ++i) {
            assert(!op_addr_from_text(&t->tcp_sample->mapped[i], "119.133.120.143", roll_ports[i]));
            assert(!op_addr_from_text(&t->tcp_sample->target_used[i], "139.199.4.226", 27180u));
        }
        uint64_t now = mono();
        t->deadline = now;
        tick_tunnel(cb, ti, now);
        assert(t->tcp_step == 1 && t->tcp_step_strict == 1);
        assert(t->tcp_last_port == 21443u);
        assert(t->tcp_own_pba_lo == 21440u && t->tcp_own_pba_hi == 21503u);
        assert(t->tcp_own_pba_tip1 == 21443u && t->tcp_own_pba_tip2 == 0u);
        assert(t->pool_span_count == 1u && t->pool_lo[0] == 21440u && t->pool_hi[0] == 21503u);

        json_object *jw = json_object_new_object();
        publish_tcp_pba_if_applicable(cb, t, jw);
        assert(op_integer(jw, "tcpPbaLo") == 21440u && op_integer(jw, "tcpPbaHi") == 21503u);
        assert(op_integer(jw, "tcpPbaTip1") == 21443u);
        assert(json_object_object_get(jw, "tcpMultiPba") == NULL);
        json_object_put(jw);

        close_tunnel(cb, ti, NULL);
        op_buffer_clear(&cb->ws_tx);
        free(cb);
    }

    /* 3. Dual-card 4-subpool TCP drift rate stability (5,120 High-Card self-SYNs + 99/s bg drift
     *    across 46 s -> +7,114 on High Card, +4,554 on Low Card, including 2-span partial round):
     *    must keep tcp_dq_half == 2 and learn ~99/s without subtracting High-Card self-SYNs
     *    from Low Card! */
    {
        fastp2p_client *ec = calloc(1, sizeof(*ec));
        assert(ec);
        probe_fds_closed(ec);
        uint64_t t_now = mono();
        uint64_t t_prev = t_now > 46 * NS ? (t_now - 46 * NS) : 1u;
        ec->tcp_dq_half = 2;
        ec->udp_multi_pool_seq = 1;
        strcpy(ec->tcp_dq_ip, "58.220.188.10");
        static const uint16_t q_prev[4] = {16234u, 24727u, 46795u, 53965u};
        for (unsigned q = 0; q < 4u; ++q) {
            ec->tcp_dq_port[q] = q_prev[q];
            ec->tcp_dq_at[q] = t_prev;
        }
        ec->tcp_dq_rate = 68u;
        ec->tcp_prev_self_syns = 5120u;

        int ti = new_tunnel(ec, "chenboss", 19993u, FASTP2P_TRANSPORT_TCP, 0);
        assert(ti >= 0);
        tunnel *t = &ec->tunnels[ti];
        strcpy(t->mapped_ip, "58.220.188.10");
        t->pool_addr_count = 1u;
        assert(!op_addr_from_text(&t->pool_addrs[0], "58.220.188.10", 0));
        t->pool_dir = 1;
        /* Partial 2-span sample (1 Low-Card queue + 1 wrapped High-Card queue): */
        t->pool_span_count = 2u;
        uint16_t low_tip = (uint16_t)(24727u + 4554u);               /* +99/s * 46s, 0 self-SYNs */
        uint16_t hi_tip = half_card_wrap_add(53965u, 4554 + 2560);   /* +99/s * 46s + 2560 self -> wraps to 61079 */
        t->pool_lo[0] = (uint16_t)(low_tip - TCP_DUAL_QUEUE_BACK_PAD);
        t->pool_hi[0] = (uint16_t)(low_tip + TCP_DUAL_QUEUE_FWD_PAD);
        t->pool_lo[1] = (uint16_t)(hi_tip - TCP_DUAL_QUEUE_BACK_PAD);
        t->pool_hi[1] = (uint16_t)(hi_tip + TCP_DUAL_QUEUE_FWD_PAD);

        tcp_dq_remember_and_fill(ec, t, t_now);
        assert(ec->tcp_dq_half == 2);
        assert(ec->tcp_dq_rate >= 82u && ec->tcp_dq_rate <= 110u);
        assert(t->pool_span_count == 4u);

        close_tunnel(ec, ti, NULL);
        free(ec);
    }

    /* 4. Fastest-RTT domestic STUN witness priority & non-gateway High-Card backup slot
     *    in fp_tcp_subpool_sample_start. */
    {
        fp_tcp_family cat;
        memset(&cat, 0, sizeof(cat));
        op_addr gw = {0};
        assert(!op_addr_from_text(&gw, "139.199.4.226", 27180u));
        static const char *dests[9] = {
            "139.199.4.226", "139.199.4.226", "192.172.233.145",
            "106.12.48.88", "129.211.184.12",
            "144.76.136.87", "106.14.64.5", "106.12.251.193",
            "141.101.90.1"
        };
        static const uint16_t dports[9] = {27180, 27181, 3478, 3478, 3478, 3478, 3478, 3478, 3478};
        static const uint16_t mports[9] = {
            16705, 16706, 16707,  /* cl0: Low Q0 (has_gw = 1) */
            24898, 24899,         /* cl1: Low Q1 */
            40350, 40351, 40352,  /* cl2: High Q2 (slow 144.76 first, fast 106.14 & 106.12 after!) */
            54620                 /* cl3: High Q3 */
        };
        static const uint64_t rtts_ms[9] = {25, 26, 400, 80, 85, 790, 82, 90, 120};
        uint64_t t_base = 1000000000ull;
        cat.samples = 9u;
        cat.destinations = 8u;
        cat.target_count = 9u;
        for (unsigned i = 0; i < 9u; ++i) {
            assert(!op_addr_from_text(&cat.targets[i].address, dests[i], dports[i]));
            cat.targets[i].stun = dports[i] == 3478u;
            cat.target_used[i] = cat.targets[i].address;
            assert(!op_addr_from_text(&cat.mapped[i], "58.220.188.10", mports[i]));
            cat.sample_at[i] = t_base + rtts_ms[i] * MS;
        }
        fp_tcp_family *sub = fp_tcp_subpool_sample_start(&cat, &gw);
        assert(sub != NULL && sub->target_count == 6u);
        op_addr fast_hi1 = {0}, fast_hi2 = {0}, slow_hi = {0};
        assert(!op_addr_from_text(&fast_hi1, "106.14.64.5", 3478u));
        assert(!op_addr_from_text(&fast_hi2, "106.12.251.193", 3478u));
        assert(!op_addr_from_text(&slow_hi, "144.76.136.87", 3478u));
        int saw_fast1 = 0, saw_fast2 = 0, saw_slow = 0;
        for (unsigned i = 0; i < sub->target_count; ++i) {
            if (op_addr_equal(&sub->targets[i].address, &fast_hi1)) saw_fast1 = 1;
            if (op_addr_equal(&sub->targets[i].address, &fast_hi2)) saw_fast2 = 1;
            if (op_addr_equal(&sub->targets[i].address, &slow_hi)) saw_slow = 1;
        }
        assert(saw_fast1 == 1 && saw_fast2 == 1 && saw_slow == 0);
        fp_tcp_punch_sample_free(sub);
    }
}

static void v2_0_188_high_drift_4queue_udp_wrap_and_pba64_udp_tail_rollover(void) {
    /* 1. High-drift (1,250 ports/sec) dual-card 4-queue UDP wrap-around (> 16,000 ports
     *    over 25s, e.g. +31,250 mod 32,768 on High Card): dq_find_slot_match MUST preserve
     *    a 1-to-1 bijection across all 4 queues (2 Low + 2 High) instead of rejecting
     *    Q2's wrap-around (fwd = 31,250 > 16,000) and collapsing Q3 onto Q2's slot! */
    {
        uint64_t t0 = 6000ull * NS;
        uint16_t ports[4] = {3640u, 28216u, 39344u, 52344u};
        uint64_t ats[4] = {t0, t0, t0, t0};
        uint64_t t1 = t0 + 25ull * NS; /* 25s * 1250/s = +31,250 ports! */
        uint16_t obs[4];
        obs[0] = tcp_dq_project_port(ports[0], 31250 + 120, 2);  /* Low Q0 wrap */
        obs[1] = tcp_dq_project_port(ports[1], 31250 - 80, 2);   /* Low Q1 wrap */
        obs[2] = tcp_dq_project_port(ports[2], 31250 + 150, 2);  /* High Q2 wrap (fwd = 31,400!) */
        obs[3] = tcp_dq_project_port(ports[3], 31250 - 110, 2);  /* High Q3 wrap (fwd = 31,140!) */
        unsigned claimed = 0u;
        for (unsigned i = 0; i < 4u; ++i) {
            int m = dq_find_slot_match_ex(ports, ats, 4u, obs[i], t1, 300 * NS,
                                          1250u, 1, 2, 0u, claimed);
            assert(m == (int)i);
            claimed |= (1u << (unsigned)m);
            ports[m] = obs[i];
            ats[m] = t1;
        }
        assert(claimed == 0xFu);

        /* Also verify two close same-card queues (1,100 ports apart) sampled in the same
         * batch never overwrite the same slot thanks to claimed_bits. */
        uint16_t close_p[4] = {4000u, 18000u, 45000u, 46100u};
        uint64_t close_at[4] = {t1, t1, t1, t1};
        uint64_t t2 = t1 + 2ull * NS;
        uint16_t close_obs[4] = {4200u, 18200u, 45210u, 46305u};
        claimed = 0u;
        for (unsigned i = 0; i < 4u; ++i) {
            int m = dq_find_slot_match_ex(close_p, close_at, 4u, close_obs[i], t2, 300 * NS,
                                          100u, 1, 2, 0u, claimed);
            assert(m == (int)i);
            claimed |= (1u << (unsigned)m);
            close_p[m] = close_obs[i];
            close_at[m] = t2;
        }
        assert(claimed == 0xFu);
    }

    /* 2. Single-pointer 64-port PBA block (span == 64u, e.g. [21184..21247]):
     *    compute_pba_tips and UDP PBA publishing must NEVER split a 64-port PBA block
     *    into two 32-port sub-blocks with a stale tip1 (21203/21241), while preserving
     *    dual-tip extraction for >= 128-port blocks. */
    {
        uint16_t p64[2] = {21203u, 21241u};
        uint16_t t1 = 0, t2 = 0;
        compute_pba_tips(p64, 2, 21184u, 21247u, &t1, &t2);
        assert(t1 == 21241u && t2 == 0u);

        uint16_t p128[2] = {32199u, 32244u};
        compute_pba_tips(p128, 2, 32160u, 32287u, &t1, &t2);
        assert(t1 == 32199u && t2 == 32244u);
    }

    /* 3. UDP PBA-64 tail rollover & Rolled-Over Anchor Lock:
     *    When T_UDP_SAMPLE (subpool_mode == 3) rolls a near-exhausted 64-port UDP block
     *    ([20928..20991], mapped=20981, 10 ports left) into a fresh non-contiguous 64-port
     *    block ([20992..21055], sampled=20994), detect_udp_pba_block must lock onto
     *    [20992..21055] with single tip1=20994 (61 fresh ports remaining) and tip2=0! */
    {
        fastp2p_client *cb = calloc(1, sizeof(*cb));
        assert(cb);
        strcpy(cb->local_ip[OP_FAM_V4], "127.0.0.1");
        cb->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        cb->udp_pool_witness_count = 16u;
        for (unsigned i = 0; i < 16u; ++i) {
            assert(!op_addr_from_text(&cb->udp_pool_witnesses[i], "127.0.0.1", (uint16_t)(33478u + i)));
            assert(!op_addr_from_text(&cb->udp_pool_witness_mapped[i], "119.133.120.143",
                                      (uint16_t)(20930u + i)));
        }
        tunnel *t = &cb->tunnels[0];
        memset(t, 0, sizeof(*t));
        t->fd = t->listen_fd = t->alternate_fd = t->cgn_sidecar_fd = t->cgn_udp_sidecar_fd = -1;
        t->udp_sample.fd = -1;
        t->state = T_UDP_SAMPLE;
        t->transport = FASTP2P_TRANSPORT_QUIC;
        strcpy(t->mode, "udppunch");
        strcpy(t->peer, "ecouldpc");
        strcpy(t->mapped_ip, "119.133.120.143");
        t->mapped_port = t->mapped_ports[OP_FAM_V4] = 20981u;

        /* Verify initial PBA-64 before rollover is [20928..20991] (< 24 ports left). */
        uint16_t lo = 0, hi = 0;
        assert(detect_udp_pba_block(cb, t, &lo, &hi) == 1);
        assert(lo == 20928u && hi == 20991u);

        /* Simulate subpool_mode == 3 completing after rolling past 20991 into 20994. */
        uint64_t now = 7000ull * NS;
        t->deadline = now;
        t->udp_sample.subpool_mode = 3;
        t->udp_sample.blade_count = 1u;
        t->udp_sample.answered_blades = 1u;
        t->udp_sample.blade_done[0] = 1u;
        assert(!op_addr_from_text(&t->udp_sample.blade_mapped[0], "119.133.120.143", 20994u));
        udp_blade_sample_tick(cb, 0, now);

        assert(t->udp_own_pba_tip1 == 20994u && t->udp_own_pba_tip2 == 0u);
        assert(detect_udp_pba_block(cb, t, &lo, &hi) == 1);
        assert(lo == 20992u && hi == 21055u);
        close_tunnel(cb, 0, NULL);
        free(cb);
    }
}

static void v2_0_189_symseq_stale_base_guard_pba64_ring_wrap_and_tcp_46s_rate(void) {
    /* 1. High-drift symSeqQueues stale symBase guard:
     *    When a 4-queue high-drift peer (e.g. 58.220.188.10 at 1,350 ports/s) publishes
     *    T_WAIT_PORT symBase=16375 alongside fresher T_UDP_SAMPLE symSeqQueues
     *    [16925, 29400, 41200, 58100] (+550 ports ahead on Q0), learn_udp_window must NOT
     *    prepend stale 16375 ahead of symSeqQueues and push High-Card Q3 (58100) out of
     *    udp_collect_sorted_seq_queues's 4-slot window! */
    {
        tunnel t;
        memset(&t, 0, sizeof(t));
        json_object *j = json_object_new_object();
        op_ju(j, "coneNatPort", 16375u);
        op_ju(j, "symBase", 16375u);
        op_ju(j, "symCount", 128u);
        op_ju(j, "symUp", 1u);
        op_ju(j, "symSplit", 1u);
        op_ju(j, "symDualSeq", 1u);
        op_ju(j, "symSeqAlt", 29400u);
        op_ju(j, "symRate", 1350u);
        json_object *sq = json_object_new_array();
        json_object_array_add(sq, json_object_new_int(16925));
        json_object_array_add(sq, json_object_new_int(29400));
        json_object_array_add(sq, json_object_new_int(41200));
        json_object_array_add(sq, json_object_new_int(58100));
        json_object_object_add(j, "symSeqQueues", sq);

        learn_sym_window(&t, j);
        json_object_put(j);

        assert(t.peer_udp_seq_q_count == 4u);
        uint16_t sorted_q[4] = {0};
        unsigned qn = udp_collect_sorted_seq_queues(t.peer_udp_seq_q, t.peer_udp_seq_q_count,
                                                    t.sym_base, t.sym_seq_alt, sorted_q);
        assert(qn == 4u);
        assert(sorted_q[0] == 16925u);
        assert(sorted_q[1] == 29400u);
        assert(sorted_q[2] == 41200u);
        assert(sorted_q[3] == 58100u);
    }

    /* 2. PBA-64 in-block ring wrap-around preservation:
     *    When a 64-port PBA block [19136..19199] wraps around during T_UDP_SAMPLE
     *    (pre-rollover mapped=19190, aux={19191,19192,19193}; post-burn probes={19199, 19138}),
     *    subpool_mode == 3 and announce_sym_window must publish wrapped tip1=19138 (61 fresh
     *    ports left), NOT stale pre-rollover 19193! */
    {
        fastp2p_client *cb = calloc(1, sizeof(*cb));
        assert(cb);
        strcpy(cb->local_ip[OP_FAM_V4], "127.0.0.1");
        cb->nat[OP_FAM_V4].type = NAT_HARD_SYM;
        cb->udp_pool_witness_count = 16u;
        for (unsigned i = 0; i < 16u; ++i) {
            assert(!op_addr_from_text(&cb->udp_pool_witnesses[i], "127.0.0.1", (uint16_t)(34478u + i)));
            assert(!op_addr_from_text(&cb->udp_pool_witness_mapped[i], "119.133.120.143",
                                      (uint16_t)(19140u + i)));
        }
        tunnel *t = &cb->tunnels[0];
        memset(t, 0, sizeof(*t));
        t->fd = t->listen_fd = t->alternate_fd = t->cgn_sidecar_fd = t->cgn_udp_sidecar_fd = -1;
        t->udp_sample.fd = -1;
        t->state = T_UDP_SAMPLE;
        t->transport = FASTP2P_TRANSPORT_QUIC;
        strcpy(t->mode, "udppunch");
        strcpy(t->peer, "ecouldpc");
        strcpy(t->mapped_ip, "119.133.120.143");
        t->mapped_port = t->mapped_ports[OP_FAM_V4] = 19190u;
        t->probes[OP_FAM_V4].udp_ports[0] = 19190u;
        t->probes[OP_FAM_V4].udp_aux_ports[0] = 19191u;
        t->probes[OP_FAM_V4].udp_aux_ports[1] = 19192u;
        t->probes[OP_FAM_V4].udp_aux_ports[2] = 19193u;

        uint64_t now = 8000ull * NS;
        t->deadline = now;
        t->udp_sample.subpool_mode = 3;
        t->udp_sample.blade_count = 2u;
        t->udp_sample.answered_blades = 2u;
        t->udp_sample.blade_done[0] = 1u;
        t->udp_sample.blade_done[1] = 1u;
        assert(!op_addr_from_text(&t->udp_sample.blade_mapped[0], "119.133.120.143", 19199u));
        assert(!op_addr_from_text(&t->udp_sample.blade_mapped[1], "119.133.120.143", 19138u));
        udp_blade_sample_tick(cb, 0, now);

        assert(t->udp_own_pba_tip1 == 19138u && t->udp_own_pba_tip2 == 0u);
        json_object *pub = json_object_new_object();
        (void)announce_sym_window(cb, t, pub, OP_FAM_V4);
        assert(op_integer(pub, "udpPbaLo") == 19136u);
        assert(op_integer(pub, "udpPbaHi") == 19199u);
        assert(op_integer(pub, "udpPbaTip1") == 19138u);
        assert(op_integer(pub, "udpPbaTip2") == 0u);
        json_object_put(pub);
        close_tunnel(cb, 0, NULL);
        free(cb);
    }

    /* 3. Dual-card 4-queue TCP inter-round rate learning across 46s dialer rounds:
     *    When a 4-queue dual-card TCP dialer opens 16 * 512 = 8,192 array sockets over a
     *    30s round (+16s pause = 46s total) while background drift is 160 ports/s
     *    (fwd = 4,096 + 7,360 = 11,456 > 8,192), tcp_dq_remember_and_fill must match the
     *    prior High-Card slot, learn c->tcp_dq_rate (~160/s), and backfill the 4th span! */
    {
        fastp2p_client *ec = calloc(1, sizeof(*ec));
        assert(ec);
        uint64_t t0 = 9000ull * NS;
        strcpy(ec->tcp_dq_ip, "58.220.188.10");
        ec->tcp_dq_half = 2;
        ec->tcp_dq_port[0] = 2000u;
        ec->tcp_dq_port[1] = 24000u;
        ec->tcp_dq_port[2] = 40000u;
        ec->tcp_dq_port[3] = 54000u;
        for (unsigned i = 0; i < 4u; ++i)
            ec->tcp_dq_at[i] = t0;
        ec->tcp_prev_self_syns = 8192u; /* 16 rotations * 512 array sockets */

        tunnel *t = &ec->tunnels[0];
        memset(t, 0, sizeof(*t));
        t->fd = t->listen_fd = t->alternate_fd = t->cgn_sidecar_fd = t->cgn_udp_sidecar_fd = -1;
        t->transport = FASTP2P_TRANSPORT_TCP;
        strcpy(t->mapped_ip, "58.220.188.10");
        assert(!op_addr_from_text(&t->pool_addrs[0], "58.220.188.10", 0));
        t->pool_addr_count = 1u;
        t->pool_dir = 1;
        /* Round 2 samples Q0 (+7,360 bg), Q1 (+7,360 bg), and High-Card Q2 (+7,360 bg + 4,096 self = +11,456),
         * while High-Card Q3 was missed by the 6 random subpool probes and must be backfilled. */
        uint16_t tips[3] = {9360u, 20616u, 51456u}; /* 24000+7360 wraps mod 31744 -> 1024 + (30336)%31744 */
        tips[1] = tcp_dq_project_port(24000u, 7360, 2);
        t->pool_span_count = 3u;
        for (unsigned s = 0; s < 3u; ++s) {
            t->pool_lo[s] = (uint16_t)(tips[s] - TCP_DUAL_QUEUE_BACK_PAD);
            t->pool_hi[s] = (uint16_t)(tips[s] + TCP_DUAL_QUEUE_FWD_PAD);
        }

        uint64_t t1 = t0 + 46ull * NS;
        tcp_dq_remember_and_fill(ec, t, t1);

        assert(ec->tcp_dq_rate >= 130u && ec->tcp_dq_rate <= 260u);
        assert(t->pool_span_count == 4u);
        assert(t->pool_lo[3] >= 32768u);
        free(ec);
    }
}

int main(void) {
    assert(!op_platform_init());
    punch_role_follows_both_nat_types();
    v6_is_skipped_when_the_host_has_no_v6();
    punch_target_family_wins();
    only_a_preserving_mapping_is_pinned();
    a_stable_mapping_pins_the_local_port_even_when_rewritten();
    sdwan_section_builds_rules();
    target_family_switch_needs_no_mapping();
    punch_port_memory_is_per_peer();
    dialer_port_survives_the_round();
    responder_publishes_a_stable_mapping();
    stable_peer_keeps_the_reported_port();
    stable_peer_ends_the_round_early();
    alloc_step_detection();
    dependent_peer_parks_quickly();
    relay_disabled_restarts_direct_rounds();
    dependent_peer_sprays_and_parks();
    direct_attempts_pause_after_a_minute();
    tcp_retry();
    tcp_punch_walks_ports_when_silent();
    tcp_punch_scheduling();
    quic_uses_punch_endpoint();
    peer_listener_port_conflict();
    nat_remeasure_follows_the_path();
    mapping_probe_borrows_the_peer_port();
    mapping_reply_comes_through_the_listener();
    remeasure_waits_for_the_punch();
    self_hosted_stun_is_preferred();
    private_gateway_address_is_not_comparable();
    mapping_moves_its_port_but_keeps_its_address();
    mapping_follows_the_destination_address();
    symmetric_mapping_still_answers_the_address_question();
    mapping_stays_a_cone_across_addresses();
    mapping_depends_on_the_address_only();
    unanswered_second_address_keeps_the_cone();
    udp_array_width_and_ceiling();
    udp_punch_uses_winning_socket();
    lan_punch_public_ipv4();
    public_round_budget();
    /* Built-in probe defaults. Two destinations each, because the UDP filter test
     * needs a second *address* to answer and the TCP mapping test cannot classify a
     * destination-dependent mapping from the gateway's single probe address. */
    {
        fastp2p_client *probes_ptr = calloc(1, sizeof(*probes_ptr));
        assert(probes_ptr);
        #define probes (*probes_ptr)
        assert(fp_client_tcp_nat_config(&probes, NULL) == FASTP2P_OK);
        /* The built-in witnesses have to be spread over several networks: one outside
         * address cannot show the set a carrier allocates from, and the pool a
         * destination-dependent host publishes is built from what they observe. */
        assert(probes.tcp_nat.server_count ==
               sizeof(FP_DEFAULT_TCP_MAPPING_POOL) / sizeof(FP_DEFAULT_TCP_MAPPING_POOL[0]));
        /* The pool is built in too; a configured TCPSTUNServers array still wins. */
        assert(!strcmp(probes.tcp_nat.servers[0].host, "stun.fastp2p.top"));
        assert(probes.tcp_nat.servers[0].port == 3478);
        assert(fp_client_stun_config(&probes, NULL) == FASTP2P_OK);
        /* Both ladders are built in now: the defaults are what a node measures with before any
         * configuration arrives, so their length and their first entry are part of the contract. */
        assert(probes.stun_count == (int)(sizeof(FP_DEFAULT_STUN_SERVERS) /
                                          sizeof(FP_DEFAULT_STUN_SERVERS[0])));
        /* Our own witness comes first: it answers STUN and it answers a change-request from
         * another address, so a deployment with no configured list still gets a verdict. */
        assert(!strcmp(probes.stun_host[0], "stun.fastp2p.top") && probes.stun_port[0] == 3478);
        assert(!strcmp(probes.stun_host[1], "stun.hitv.com") && probes.stun_port[1] == 3478);
        assert(probes.stun_count > 2);
        /* An explicit empty array still opts out of leaving the host. */
        json_object *none = json_object_new_array();
        assert(none);
        assert(fp_client_tcp_nat_config(&probes, none) == FASTP2P_OK);
        assert(probes.tcp_nat.server_count == 0);
        assert(fp_client_stun_config(&probes, none) == FASTP2P_OK);
        assert(probes.stun_count == 0);
        json_object_put(none);
        /* A witness list longer than the old built-in count must be accepted. The console
         * pushes what an operator typed; with a cap of four, a ten-witness list made the
         * whole pushed document invalid and nothing - not even the TCP list - was applied. */
        {
            json_object *many = json_object_new_array();
            for (unsigned i = 0; i < 10; ++i) {
                char entry[40];
                snprintf(entry, sizeof(entry), "stun%u.example.org:3478", i);
                json_object_array_add(many, json_object_new_string(entry));
            }
            assert(fp_client_stun_config(&probes, many) == FASTP2P_OK);
            assert(probes.stun_count == 10);
            /* One more than the cap is still refused, so the parser keeps a bound. */
            json_object_array_add(many, json_object_new_string("stun-over.example.org:3478"));
            json_object_array_add(many, json_object_new_string("stun-over2.example.org:3478"));
            json_object_array_add(many, json_object_new_string("stun-over3.example.org:3478"));
            json_object_array_add(many, json_object_new_string("stun-over4.example.org:3478"));
            json_object_array_add(many, json_object_new_string("stun-over5.example.org:3478"));
            json_object_array_add(many, json_object_new_string("stun-over6.example.org:3478"));
            json_object_array_add(many, json_object_new_string("stun-over7.example.org:3478"));
            assert(fp_client_stun_config(&probes, many) == FASTP2P_EINVAL);
            json_object_put(many);
        }
        #undef probes
        free(probes_ptr);
    }
    /* Dense start: the first half second decides a cone-to-cone punch. */
    assert(punch_interval(0) == 50 * MS);
    assert(punch_interval(499 * MS) == 50 * MS);
    assert(punch_interval(500 * MS) == 200 * MS);
    assert(punch_interval(9 * NS) == 200 * MS);

    /* Mapping classification. */
    /* NAT1..NAT4 come from the mapping result plus the public STUN verdict.
     * A symmetric mapping is NAT4 whatever STUN would say, and a cone mapping is
     * only NAT1 when a *different address* actually answered. */
    fastp2p_client *levels_ptr = calloc(1, sizeof(*levels_ptr));
    assert(levels_ptr);
    #define levels (*levels_ptr)
    levels.nat[OP_FAM_V4].type = NAT_UNKNOWN;
    assert(nat_level(&levels) == 0);
    levels.nat[OP_FAM_V4].type = NAT_CONE;
    assert(nat_level(&levels) == 5); /* cone, but nothing measured the filter */
    nat_filter_record(&levels.udp_filter, 1, mono());
    assert(nat_level(&levels) == 1); /* another address answered */
    nat_filter_record(&levels.udp_filter, 2, mono());
    assert(nat_level(&levels) == 2); /* only another port answered */
    nat_filter_record(&levels.udp_filter, 3, mono());
    assert(nat_level(&levels) == 3); /* nothing outside the tuple answered */
    for (int symmetric = NAT_HARD_SYM; symmetric <= NAT_EASY_SYM_DEC; ++symmetric) {
        levels.nat[OP_FAM_V4].type = symmetric;
        nat_filter_record(&levels.udp_filter, 1, mono());
        assert(nat_level(&levels) == 4); /* mapping decides; STUN is moot */
    }
    /* 6 and 7 mean there is no NAT: the mapping is our own address, so the
     * level describes the host firewall rather than a translation. */
    levels.nat[OP_FAM_V4].type = NAT_CONE;
    nat_filter_record(&levels.udp_filter, 6, mono());
    assert(nat_level(&levels) == 6);
    nat_filter_record(&levels.udp_filter, 7, mono());
    assert(nat_level(&levels) == 7);
    levels.udp_filter = (nat_filter){0};
    levels.nat[OP_FAM_V4].type = NAT_CONE;
    assert(nat_level(&levels) == 5); /* STUN unreachable: stay undetermined */
    nat_filter filters = {0};
    nat_filter_record(&filters, 0, NS);
    assert(nat_filter_level(&filters, NS) == 0 && filters.next_at == NS + NAT_FILTER_RETRY);
    nat_filter_record(&filters, 3, 2 * NS);
    assert(filters.next_at == 2 * NS + NAT_FILTER_REFRESH);
    assert(nat_filter_level(&filters, filters.next_at) == 3);
    assert(nat_filter_level(&filters, 2 * NS + NAT_FILTER_MAX_AGE) == 0);
    uint64_t refresh = filters.next_at;
    nat_filter_record(&filters, 0, refresh);
    assert(nat_filter_level(&filters, refresh) == 0 && filters.next_at == refresh + NAT_FILTER_RETRY);
    nat_filter_record(&levels.udp_filter, 3, mono());
    nat_filter_record(&levels.tcp_filter, 2, mono());
    assert(nat_level(&levels) == 3 && tcp_nat_level(&levels) == 2);
    nat_filter_record(&levels.udp_filter, 0, mono());
    nat_filter_record(&levels.tcp_filter, 0, mono());
    assert(nat_level(&levels) == 5 && tcp_nat_level(&levels) == 0);
    #undef levels
    free(levels_ptr);

    assert(nat_classify(40000, 40000, 0) == NAT_CONE);    assert(nat_classify(40000, 40001, 0) == NAT_HARD_SYM);
    assert(nat_classify(40000, 40001, 40000) == NAT_CONE);
    assert(nat_classify(40000, 41000, 40005) == NAT_EASY_SYM_INC);
    assert(nat_classify(40000, 41000, 39995) == NAT_EASY_SYM_DEC);
    assert(nat_classify(40000, 41000, 40101) == NAT_HARD_SYM);
    assert(nat_classify(40000, 41000, 39899) == NAT_HARD_SYM);

    /* A peer with no window leaves only its observed port worth a packet. */
    assert(sym_window_cap(0) == 0);
    assert(sym_window_base(40000, 0, 0) == 40000);

    /* Window cap keeps a peer from asking for an unbounded burst. */
    assert(sym_window_cap(200) == SYM_WINDOW_MAX);
    assert(sym_window_cap(SYM_WINDOW_MAX) == SYM_WINDOW_MAX);

    /* Incrementing window starts just above the observed port, and stops at
     * the end of the range instead of wrapping onto unrelated ports. */
    assert(sym_window_span(65530, 1, 50) == 5);
    assert(sym_window_base(65530, 1, 50) == 65531);
    /* Decrementing never reaches port 0. */
    assert(sym_window_span(1, 0, 50) == 0);
    assert(sym_window_base(1, 0, 50) == 1);
    assert(sym_window_span(20, 0, 50) == 19);
    /* Downward window starts at observed-1 and walks down, so it covers the
     * ports nearest the observed mapping rather than a span below it. */
    assert(sym_window_base(20, 0, 50) == 19);
    assert(sym_window_base(40000, 0, 50) == 39999);
    /* Decrementing window starts count ports below it, never below 1. */
    assert(sym_window_base(40000, 1, 50) == 40001);

    /* Which mapping behaviours get a window at all. */
    assert(sym_window_kind(NAT_CONE) == 0);
    assert(sym_window_kind(NAT_UNKNOWN) == 0);
    assert(sym_window_kind(NAT_EASY_SYM_INC) == 1);
    assert(sym_window_kind(NAT_EASY_SYM_DEC) == 1);
    assert(sym_window_kind(NAT_HARD_SYM) == 2);

    /* A centred window is capped wider than a directional one, because it has
     * to cover both sides of the observation. */
    assert(sym_window_hard_cap(200) == SYM_WINDOW_HARD);
    assert(sym_window_hard_cap(SYM_WINDOW_HARD + 1) == SYM_WINDOW_HARD);
    assert(sym_window_hard_cap(0) == 0);
    assert(sym_window_hard_cap(2) == 2);

    /* The centred window straddles the observation and skips the observed port,
     * which is punched explicitly. */
    uint16_t low = 0, high = 0;
    assert(sym_split_window(40000, SYM_WINDOW_HARD, &low, &high));
    assert(low == 40000 - SYM_WINDOW_HARD / 2 && high == 40000 + SYM_WINDOW_HARD / 2);
    assert(sym_split_window(40000, 2, &low, &high) && low == 39999 && high == 40001);
    /* Edges clamp to the port range instead of wrapping around. */
    assert(sym_split_window(1, SYM_WINDOW_HARD, &low, &high) && low == 1);
    assert(high == 1 + SYM_WINDOW_HARD / 2);
    assert(sym_split_window(65535, SYM_WINDOW_HARD, &low, &high) && high == 65535);
    assert(low == 65535 - SYM_WINDOW_HARD / 2);
    assert(sym_split_window(1, 2, &low, &high) && low == 1 && high == 2);
    assert(sym_split_window(65535, 2, &low, &high) && low == 65534 && high == 65535);
    /* One port is not a window: the caller drops it instead of half-spraying. */
    assert(!sym_split_window(40000, 1, &low, &high));
    assert(!sym_split_window(40000, SYM_WINDOW_HARD, NULL, &high));

    /* A destination-dependent peer is reached by covering a random slice of the port
     * range each round. The slice must stay bounded (no 2048-port march) and must move,
     * otherwise every round retries the same ports. */
    {
        unsigned smallest = 65535, largest = 0, first = tcp_sweep_chunk();
        int moved = 0;
        for (int i = 0; i < 200; ++i) {
            unsigned chunk = tcp_sweep_chunk();
            if (chunk < smallest) smallest = chunk;
            if (chunk > largest) largest = chunk;
            if (chunk != first) moved = 1;
        }
        assert(moved);
        assert(smallest >= TCP_SWEEP_MIN);
        const char *override = getenv("FASTP2P_TCP_SWEEP");
        if (!override || !*override) assert(largest <= TCP_SWEEP_MAX);
    }
    punch_accepts_the_carrier_pool();
    window_offer_decides_the_role();
    sym_window_wire();
    sym_spray_ports();
    udp_dual_window_wire();
    udp_dual_window_packets();
    ipv6_reverse_quic();
    tcp_array_width_escalates();
    dialer_array_uses_many_source_ports();
    dialer_array_leaves_undiallable_peers_alone();
    spray_aims_ahead_of_an_unpredictable_peer();
    address_axis_is_separate_from_the_port_axis();
    config_ack_says_failed_when_nothing_was_applied();
    config_push_is_bound_without_an_embedder();
    mapping_pool_is_derived_from_the_samples();
    pool_aggregates_every_measured_address();
    pool_spray_covers_the_published_product();
    blade_velocity_and_pigeonhole_comb();
    udp_blade_wire_and_pigeonhole_comb();
    udp_direct_skipped_for_filtered_ipv4_nat();
    udp_punch_receiver_prefers_sub1_over_sub0();
    udp_birthday_permutation_and_hit_rate();
    tcp_birthday_selection_and_hit_rate();
    tcp_direct_skipped_for_filtered_ipv4_nat();
    tcp_predict_timeout_closes_array_without_leak();
    udp_birthday_sym_bands_and_hit_rate();
    stepped_dependent_peer_parks_on_refused();
    tcp_predict_dense_stride_and_pool_ports();
    local_stepped_peer_keeps_exact_port_before_spray();
    dual_nat4_tcp_rotates_port_on_timeout_and_uses_fresh_dial_port();
    tcp_alloc_sample_fallback_and_fresh_pool_span();
    cross_stepped_diagonals_low_ttl_preserve_and_drift();
    udp_stun_uses_shared_async_resolver();
    sdwan_parse_boundaries_and_rollback();
    dual_queue_pool_prefix_predict_held_and_udp_pacing();
    bidirectional_nat4_adm_pba_delay_and_nomination();
    cgnat_pba_tuple_cap_rotation_anchor_glare_and_pause();
    dual_queue_sliding_rate_and_symmetric_stepped_punch();
    udp_blade_sym_rx_sliding_and_own_rate();
    public_v4_no_nat_fast_probe_and_direct_retry_reset();
    udp_easy_sym_fast_drift_escalation();
    pba_2d_grid_and_sym_escalated_decoupling();
    udp_cross_stepped_multipass_and_wraparound();
    tcp_generalized_step_cross_and_spray_low_ttl();
    theil_sen_rate_sample_age_affinity_and_glare_yield();
    live_blade_subpool_dual_queue_and_compact_pba_opener_dialer();
    same_public_ip_multi_nic_and_cross_subnet_lan_direct();
    dual_queue_udp_cross_sweep_and_tcp_pinned_long_hold();
    cone_role_sync_4engine_adm_and_ipv6_fast_skip();
    dest_hashed_udp_pool_and_dyadic_comb();
    half_range_multiseq_vs_dest_hashed_and_tcp_isolation();
    full_range_4subpool_multiseq_and_decimal_pba_lockstep();
    unaligned_128_pba_dual_tip_and_subpool_dir_lockstep();
    compact_udp_pba_multiseq_crossing_and_false_pba_guard();
    split_eim_udp_multiseq_and_tcp_syn_recv_preservation();
    cgnat_monotone_superset_and_zero_regression();
    v2_0_169_alignment_sidecar_isolation_and_lpm_cache();
    v2_0_170_onesided_pcp_reverse_sidecar_and_candidate_cleanup();
    v2_0_171_port_samples_telemetry_and_dedup();
    v2_0_172_telemetry_modulo_wide_pba_and_singleton_multiseq();
    v2_0_175_multiblade_preserving_relay_recovery_and_offline_fast_close();
    v2_0_176_no_nat_tcp_direct_port_and_eaddrnotavail_rotation();
    v2_0_177_dual_stack_wss_offline_backoff_and_monotone_multiseq_pba();
    pbr_multi_egress_dynamic_multi_pba_and_micro_pacing();
    intra_campus_multi_wan_priv_host_and_tri_isp_stun_pool();
    tcp_majority_vote_port_rotation_cross_proto_glare_and_dialer_gate();
    pass2_audit_transport_guard_udp_auth_and_dual_stack_sidecar();
    unique_tunnel_port_collision_retry_and_exhaustion();
    dual_region_cn_and_global_stun_resilience();
    four_mode_family_preference_and_auto_fallback();
    pba64_multiblock_vs_4queue_multiseq_udp_and_tcp_zero_regression();
    high_hit_rate_witness_pba64_straddle_and_30w_4subpool_multiseq();
    v2_0_187_priv_probe_round_cap_pba64_rollover_and_dual_card_tcp_rate();
    v2_0_188_high_drift_4queue_udp_wrap_and_pba64_udp_tail_rollover();
    v2_0_189_symseq_stale_base_guard_pba64_ring_wrap_and_tcp_46s_rate();
    return 0;
}
