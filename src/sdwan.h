#ifndef FASTP2P_SDWAN_H
#define FASTP2P_SDWAN_H

#include <json-c/json.h>
#include <stdint.h>
#include <stddef.h>
#include "platform.h"

#define FP_SDWAN_MTU 1280
#define FP_SDWAN_LOCAL (-1)
#define FP_SDWAN_NO_ROUTE (-2)
#define FP_SDWAN_MAX_PEERS 64
#define FP_SDWAN_MAX_ROUTES 256
#define FP_SDWAN_ROUTE_CACHE 256
#define FP_SDWAN_SHARED_METRIC_WIN 500u
#define FP_SDWAN_SHARED_METRIC_LINUX 2048u
#define FP_SDWAN_PEER_LAN_MAX 8

enum {
    FP_SDWAN_ROUTE_TUNNEL = 0,
    FP_SDWAN_ROUTE_PROBING = 1,
    FP_SDWAN_ROUTE_LAN_DIRECT = 2,
    FP_SDWAN_ROUTE_ISOLATED = 3
};

typedef struct {
    uint32_t network;
    unsigned bits;
    int owner;
    unsigned char shared;
} fp_sdwan_route;

typedef struct {
    char node[32];
    int app_index;
    uint32_t observed_pub_v4;
    uint32_t lan_ips[FP_SDWAN_PEER_LAN_MAX];
    unsigned lan_ip_count;
    uint16_t peer_port;
    unsigned char online_known;
    unsigned char is_online;
    unsigned char lookup_inflight;
    unsigned char reprobe_requested;
    uint64_t lookup_at;
} fp_sdwan_peer;

typedef struct {
    int fd;
    unsigned char external_tun;
#ifdef _WIN32
    struct fp_sdwan_windows *windows;
    int wintun_fallback_guid;
#endif
    void (*wakeup)(void *user);
    void *wakeup_user;
    char error[256];
    char nat_warning[160];
    char ifname[32];
    int nat_backend;
    char pf_token[64];
    int permanent_error;
    unsigned read_errors;
    uint64_t rx_from_peer, rx_packets, tx_packets;
    uint64_t drop_route, drop_link, drop_parse;
    int central, center_index;
    int transport;
    int prefer_ipv4;
    int no_relay;
    char center[32];
    uint32_t address;
    uint32_t subnet;
    unsigned subnet_bits;
    uint32_t dns;
    int ignore_dns;
    int dns_applied;
    int dns_skipped_local;
    int dns_backend;
    uint64_t dns_down_at;
    uint64_t dns_retry_at;
    uint64_t route_heal_at;
    uint64_t fw4_state_mtime;
    unsigned char fw4_applied;
    unsigned char fw4_heal_tick;
    unsigned char fw4_mtime_valid;
    unsigned char route_skipped[FP_SDWAN_MAX_ROUTES];
    unsigned char route_lan_bypass[FP_SDWAN_MAX_ROUTES];
    unsigned char route_installed[FP_SDWAN_MAX_ROUTES];
    unsigned char route_lan_state[FP_SDWAN_MAX_ROUTES];
    unsigned char route_probe_attempts[FP_SDWAN_MAX_ROUTES];
    unsigned char route_reverify_fails[FP_SDWAN_MAX_ROUTES];
    uint64_t route_probe_next_at[FP_SDWAN_MAX_ROUTES];
    uint64_t route_probe_deadline[FP_SDWAN_MAX_ROUTES];
    uint64_t route_reprobe_at[FP_SDWAN_MAX_ROUTES];
    uint32_t route_tested_local_pub[FP_SDWAN_MAX_ROUTES];
    uint32_t route_tested_peer_pub[FP_SDWAN_MAX_ROUTES];
    uint32_t route_tested_target_ip[FP_SDWAN_MAX_ROUTES];
    uint16_t route_tested_port[FP_SDWAN_MAX_ROUTES];
    fp_sdwan_peer peers[FP_SDWAN_MAX_PEERS];
    unsigned peer_count;
    fp_sdwan_route routes[FP_SDWAN_MAX_ROUTES];
    unsigned route_count;
    int routes_sorted;
    uint32_t route_cache_ip[FP_SDWAN_ROUTE_CACHE][2];
    int route_cache_owner[FP_SDWAN_ROUTE_CACHE][2];
    unsigned char route_cache_valid[FP_SDWAN_ROUTE_CACHE][2];
    unsigned char route_cache_rr[FP_SDWAN_ROUTE_CACHE];
    int16_t vnet_host_owner[256];
    unsigned char vnet_host_valid;
} fp_sdwan;

int fp_sdwan_parse(fp_sdwan *state, json_object *config, char *why, size_t why_len);
int fp_sdwan_owner(fp_sdwan *state, uint32_t address);
int fp_sdwan_private_or_overlay_ipv4(uint32_t address);
int fp_sdwan_ipv4(const uint8_t *packet, size_t length, uint32_t *source, uint32_t *destination);
void fp_sdwan_clamp_tcp_mss(uint8_t *packet, size_t length, uint16_t max_mss);
int fp_sdwan_is_permanent_route_error(const char *detail);
size_t fp_sdwan_format_pf_rules(const fp_sdwan *state, const char *const *ext_ifs,
                                char *out, size_t cap);

static inline int fp_sdwan_active(const fp_sdwan *state) {
#ifdef _WIN32
    return state && state->windows;
#else
    return state && state->fd >= 0;
#endif
}

const char *fp_sdwan_check(void);
const char *fp_sdwan_check_capability(void);
const char *fp_sdwan_start(fp_sdwan *state);
#ifdef _WIN32
void fp_sdwan_attach_wakeup(fp_sdwan *state, void (*wakeup)(void *user), void *wakeup_user);
#endif
int fp_sdwan_attach(fp_sdwan *state, int fd);
int fp_sdwan_replace(fp_sdwan *state, int fd);
int fp_sdwan_set_dns(fp_sdwan *state, int enable);
int fp_sdwan_heal(fp_sdwan *state);
int fp_sdwan_sync_routes(fp_sdwan *state);
int fp_sdwan_pin_physical_ipv4(const fp_sdwan *state, op_socket fd, uint32_t local_ipv4);
int fp_sdwan_bind_physical_ipv4(const fp_sdwan *state, op_socket fd, uint32_t local_ipv4);
int fp_sdwan_reconfigure_inplace(fp_sdwan *old_state, fp_sdwan *new_state, const char **error_out);
void fp_sdwan_stop(fp_sdwan *state);
int fp_sdwan_read(fp_sdwan *state, uint8_t packet[FP_SDWAN_MTU]);
void fp_sdwan_write(fp_sdwan *state, const uint8_t *packet, size_t length);

#endif
