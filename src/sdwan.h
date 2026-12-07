#ifndef FASTP2P_SDWAN_H
#define FASTP2P_SDWAN_H

#include <json-c/json.h>
#include <stdint.h>
#include <stddef.h>

#define FP_SDWAN_MTU 1280
#define FP_SDWAN_LOCAL (-1)
#define FP_SDWAN_NO_ROUTE (-2)
#define FP_SDWAN_MAX_PEERS 32
#define FP_SDWAN_MAX_ROUTES 128

typedef struct {
    uint32_t network;
    unsigned bits;
    int owner;
} fp_sdwan_route;

typedef struct {
    char node[32];
    int app_index;
} fp_sdwan_peer;

typedef struct {
    int fd;
#ifdef _WIN32
    struct fp_sdwan_windows *windows;
#endif
    void (*wakeup)(void *user);
    void *wakeup_user;
    char error[160];
    char nat_warning[160];
    char ifname[32];
    int nat_backend;       /* 0=none, 1=nft, 2=iptables, 3=pf */
    char pf_token[64];     /* macOS pfctl -E reference token for -X release */
    int permanent_error;   /* 1=permission/missing-tool error, do not retry forever */
    unsigned read_errors;
    uint64_t rx_from_peer, rx_packets, tx_packets;
    uint64_t drop_route, drop_link, drop_parse;
    int central, center_index;
    /* Transport for every rule this section creates: FASTP2P_TRANSPORT_QUIC (UDP punch
     * plus QUIC) unless the operator asks for TCP hole punching instead. */
    int transport;
    int prefer_ipv4;
    /* Operator chose to forbid the relay for this overlay: the branches keep retrying
     * direct rounds instead of asking the gateway for a relay node. */
    int no_relay;
    char center[32];
    uint32_t address;
    uint32_t subnet;
    unsigned subnet_bits;
    uint32_t dns;
    int ignore_dns;
    int dns_applied;       /* 1 = DNS currently mounted on OS */
    int dns_skipped_local; /* 1 = skipped because DNS is on local NIC/LAN */
    int dns_backend;       /* Linux: 1=resolvectl, 2=/etc/resolv.conf */
    uint64_t dns_down_at;
    uint64_t dns_retry_at;
    uint64_t route_heal_at;
    unsigned char route_skipped[FP_SDWAN_MAX_ROUTES];
    fp_sdwan_peer peers[FP_SDWAN_MAX_PEERS];
    unsigned peer_count;
    fp_sdwan_route routes[FP_SDWAN_MAX_ROUTES];
    unsigned route_count;
    int routes_sorted;
    uint32_t route_cache_ip[4];
    int route_cache_owner[4];
    unsigned char route_cache_valid[4];
} fp_sdwan;

/* Returns 0 on success; callers allocate the optional configuration. */
int fp_sdwan_parse(fp_sdwan *state, json_object *config, char *why, size_t why_len);
int fp_sdwan_owner(fp_sdwan *state, uint32_t address);
int fp_sdwan_private_or_overlay_ipv4(uint32_t address);
int fp_sdwan_ipv4(const uint8_t *packet, size_t length, uint32_t *source, uint32_t *destination);
void fp_sdwan_clamp_tcp_mss(uint8_t *packet, size_t length, uint16_t max_mss);
/* Pure helpers exposed for cross-platform unit tests. */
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
/* Lightweight side-effect-free capability check for report_client() caching. */
const char *fp_sdwan_check_capability(void);
const char *fp_sdwan_start(fp_sdwan *state);
int fp_sdwan_attach(fp_sdwan *state, int fd);
int fp_sdwan_replace(fp_sdwan *state, int fd);
/* Enables (1) or withdraws (0) the configured SD-WAN DNS on the OS.
 * Returns 1 when mounted, 0 when skipped/withdrawn, -1 on failure. */
int fp_sdwan_set_dns(fp_sdwan *state, int enable);
int fp_sdwan_heal(fp_sdwan *state);
int fp_sdwan_reconfigure_inplace(fp_sdwan *old_state, fp_sdwan *new_state, const char **error_out);
void fp_sdwan_stop(fp_sdwan *state);
int fp_sdwan_read(fp_sdwan *state, uint8_t packet[FP_SDWAN_MTU]);
void fp_sdwan_write(fp_sdwan *state, const uint8_t *packet, size_t length);

#endif
