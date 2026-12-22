#ifndef FASTP2P_TCP_NAT_H
#define FASTP2P_TCP_NAT_H
#include "platform.h"
#include <json-c/json.h>

enum { FP_NAT_STABLE = 1, FP_NAT_DEPENDENT = 2, FP_NAT_UNKNOWN = 314 };
enum { FP_TCP_MAP_NONE, FP_TCP_MAP_STABLE, FP_TCP_MAP_INCREMENT, FP_TCP_MAP_DECREMENT,
       FP_TCP_MAP_UNPREDICTABLE, FP_TCP_MAP_DRIFT, FP_TCP_MAP_PBA_BLOCK };
typedef struct {
    int kind;
    uint8_t addr_only_dep;
    uint8_t confidence;
    uint16_t base_port;
    int32_t step;
    int16_t err_lo;
    int16_t err_hi;
    uint16_t block_lo;
    uint16_t block_hi;
    uint16_t block_size;
} fp_tcp_port_model;
#define FP_TCP_STUN_MAX 32
#define FP_TCP_PROBE_MAX (2 + FP_TCP_STUN_MAX)
typedef struct {
    char host[254];
    uint16_t port;
} fp_stun_server;
typedef struct {
    op_addr address;
    int stun;
} fp_tcp_probe_target;
typedef int (*fp_tcp_resolve_fn)(const char *host, uint16_t port, op_addr *out);
typedef struct fp_tcp_resolver fp_tcp_resolver;
typedef struct {
    op_addr address;
    uint16_t port;
    uint32_t tag;
    int ok;
} fp_tcp_resolve_answer;
#define FP_TCP_RESOLVE_QUEUE 32
#define FP_TCP_PROBE_SLOTS 6
#define FP_TCP_SUBPOOL_SLOTS 14
typedef struct {
    op_socket fd;
    uint16_t local_port;
    int target;
    int phase;
    uint8_t request[20];
    uint8_t response[1024];
    size_t request_length, sent, received;
    uint64_t deadline;
} fp_tcp_slot;
typedef struct {
    unsigned target_count, index, samples, destinations;
    unsigned collected, collected_ips;
    unsigned type;
    fp_tcp_probe_target targets[FP_TCP_PROBE_MAX];
    op_addr mapped[FP_TCP_PROBE_MAX];
    op_addr target_used[FP_TCP_PROBE_MAX];
    op_socket fd, held[FP_TCP_PROBE_MAX];
    op_addr source;
    op_addr bind_addr;
    uint16_t source_port;
    int fresh_source;
    int phase, prepared;
    uint64_t next_cycle;
    int resolving;
    unsigned resolve_index, resolved, awaiting;
    uint64_t next_resolve_at, resolve_cost;
    fp_tcp_slot slots[FP_TCP_SUBPOOL_SLOTS];
    unsigned next_target, inflight, peak_inflight, held_count;
    unsigned slot_cap;
    op_addr cycle_mapped[FP_TCP_PROBE_MAX];
    uint16_t cycle_local_port[FP_TCP_PROBE_MAX];
    uint16_t local_ports[FP_TCP_PROBE_MAX];
    uint64_t cycle_at[FP_TCP_PROBE_MAX];
    uint64_t sample_at[FP_TCP_PROBE_MAX];
    unsigned char cycle_ok[FP_TCP_PROBE_MAX];
    uint64_t measured_at;
    uint64_t started_at;
    uint64_t last_sample_at;
    uint64_t slot_timeout_ns;
    int sequential;
    int gateway_probe_v4;
    uint8_t obs_ttl;
    uint8_t init_ttl;
    uint8_t addr_only_dep;
} fp_tcp_family;
typedef struct {
    fp_stun_server servers[FP_TCP_STUN_MAX];
    unsigned server_count;
    fp_tcp_family family[OP_FAM_COUNT];
    int gateway_probe_v4;
    op_addr v6_bind_addr;
    fp_tcp_resolver *resolver;
    fp_tcp_resolve_fn resolve;
    void (*wake_fn)(void *);
    void *wake_user;
    int inline_resolution;
    uint64_t step_last_ns, step_max_ns;
    unsigned step_slow;
} fp_tcp_nat;

void fp_tcp_nat_init(fp_tcp_nat *state);
int fp_tcp_nat_configure(fp_tcp_nat *state, json_object *servers);
void fp_tcp_nat_prepare(fp_tcp_nat *state, const op_addr gateway[OP_FAM_COUNT], int families);
void fp_tcp_nat_prepare_v6(fp_tcp_nat *state, const op_addr *gateway_v6);
int fp_tcp_nat_step(fp_tcp_nat *state, uint64_t now);
void fp_tcp_nat_reset_async(fp_tcp_nat *state);
void fp_tcp_nat_close(fp_tcp_nat *state);
void fp_tcp_nat_set_wake(fp_tcp_nat *state, void (*wake)(void *), void *user);
fp_tcp_family *fp_tcp_punch_sample_start(const fp_tcp_family *catalog, const op_addr *source,
                                       const op_addr *first_mapping);
int fp_tcp_punch_sample_step(fp_tcp_family *sample, uint64_t now, unsigned *mapping, uint16_t *port);
void fp_tcp_punch_sample_free(fp_tcp_family *sample);
fp_tcp_family *fp_tcp_alloc_sample_start(const op_addr *gateway, unsigned count);
int fp_tcp_alloc_sample_step(fp_tcp_family *sample, uint64_t now, int *step, uint16_t *port);
int fp_tcp_alloc_delta(const op_addr *mapped, unsigned count, int *step, uint16_t *port);
int fp_tcp_classify_ports(const uint16_t *ports, size_t n, uint8_t addr_only_dep,
                          fp_tcp_port_model *out);
fp_tcp_family *fp_tcp_blade_sample_start(const fp_tcp_family *catalog, unsigned max_blades);
fp_tcp_family *fp_tcp_subpool_sample_start(const fp_tcp_family *catalog, const op_addr *gateway);
void fp_tcp_sample_set_slot_cap(fp_tcp_family *sample, unsigned slot_cap);
int fp_tcp_blade_sample_step(fp_tcp_family *sample, uint64_t now);
void fp_tcp_blade_sample_finish(fp_tcp_family *sample, uint64_t now);
int fp_tcp_stun_response(const uint8_t *data, size_t length, const uint8_t transaction[12],
                         struct sockaddr_in *mapped);
int fp_tcp_echo_response(const uint8_t *data, size_t length, op_addr *mapped);
int fp_tcp_echo_response_ext(const uint8_t *data, size_t length, op_addr *mapped,
                             unsigned *obs_ttl_out);
fp_tcp_resolver *fp_resolver_start(fp_tcp_resolve_fn resolve);
void fp_resolver_set_wake(fp_tcp_resolver *resolver, void (*wake)(void *), void *user);
void fp_resolver_stop(fp_tcp_resolver *resolver, int wait);
int fp_resolver_submit(fp_tcp_resolver *resolver, const char *host, uint16_t port, uint32_t tag);
unsigned fp_resolver_drain(fp_tcp_resolver *resolver, fp_tcp_resolve_answer *out, unsigned max);
int fp_resolver_running(const fp_tcp_resolver *resolver);
void fp_tcp_nat_set_resolver(fp_tcp_nat *state, fp_tcp_resolve_fn resolve);
void fp_tcp_nat_set_inline_resolution(fp_tcp_nat *state, int on);
int fp_tcp_nat_resolver_running(const fp_tcp_nat *state);
void fp_tcp_nat_step_stats(const fp_tcp_nat *state, uint64_t *last_ns, uint64_t *max_ns,
                           unsigned *slow);
void fp_tcp_nat_step_stats_reset(fp_tcp_nat *state);
#define FP_TCP_STEP_SLOW_NS (200 * UINT64_C(1000000))
#endif
