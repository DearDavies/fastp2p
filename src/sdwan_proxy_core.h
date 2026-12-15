#ifndef FASTP2P_SDWAN_PROXY_CORE_H
#define FASTP2P_SDWAN_PROXY_CORE_H

#include <stddef.h>
#include <stdint.h>
#include "sdwan.h"

#define FP_SDWAN_PROXY_TCP_MAX 512u
#define FP_SDWAN_PROXY_TCP_HASH 1024u
#define FP_SDWAN_PROXY_PORT_BASE 20480u
#define FP_SDWAN_PROXY_PORT_GENS 80u
#define FP_SDWAN_PROXY_TCP_SYN_MS 30000ull
#define FP_SDWAN_PROXY_TCP_CLOSE_MS 10000ull

#define FP_SDWAN_REASM_SLOTS 8u
#define FP_SDWAN_REASM_MAX_PAYLOAD 16384u
#define FP_SDWAN_REASM_TIMEOUT_MS 10000ull

enum {
    FP_TCP_NAT_FREE = 0,
    FP_TCP_NAT_SYN = 1,
    FP_TCP_NAT_ACTIVE = 2,
    FP_TCP_NAT_CLOSING = 3
};

typedef struct {
    uint32_t orig_src_ip;
    uint32_t real_dst_ip;
    uint16_t orig_src_port;
    uint16_t real_dst_port;
    uint16_t nat_src_port;
    uint8_t state;
    uint8_t gen;
    uint64_t stamp_ms;
} fp_sdwan_tcp_nat_entry;

typedef struct {
    fp_sdwan_tcp_nat_entry entries[FP_SDWAN_PROXY_TCP_MAX];
    int16_t flow_buckets[FP_SDWAN_PROXY_TCP_HASH];
    uint32_t next_slot;
} fp_sdwan_tcp_nat;

typedef struct {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t ip_id;
    uint8_t proto;
    uint8_t used;
    uint8_t has_last;
    uint16_t total_len;
    uint16_t max_end;
    uint64_t created_ms;
    uint8_t bitmap[(FP_SDWAN_REASM_MAX_PAYLOAD / 8u + 7u) / 8u];
    uint8_t data[FP_SDWAN_REASM_MAX_PAYLOAD];
} fp_sdwan_reasm_slot;

typedef struct {
    fp_sdwan_reasm_slot slots[FP_SDWAN_REASM_SLOTS];
} fp_sdwan_ip_reasm;

typedef void (*fp_sdwan_pkt_emit_fn)(void *user, const uint8_t *packet, size_t length);

int fp_sdwan_proxy_target_allowed(uint32_t dst_ip, uint32_t subnet, unsigned subnet_bits,
                                  uint32_t self_ip);
uint16_t fp_sdwan_ipv4_csum(const uint8_t *data, size_t length);
uint16_t fp_sdwan_l4_csum(uint32_t src_ip, uint32_t dst_ip, uint8_t proto,
                          const uint8_t *l4, size_t l4_len);

void fp_sdwan_tcp_nat_init(fp_sdwan_tcp_nat *nat);
void fp_sdwan_tcp_nat_reap(fp_sdwan_tcp_nat *nat, uint64_t now_ms);
int fp_sdwan_tcp_nat_inbound(fp_sdwan_tcp_nat *nat, uint8_t *packet, size_t length,
                             uint32_t local_ip, uint16_t proxy_port, uint64_t now_ms);
int fp_sdwan_tcp_nat_outbound(fp_sdwan_tcp_nat *nat, uint8_t *packet, size_t length,
                              uint32_t local_ip, uint16_t proxy_port, uint64_t now_ms);
int fp_sdwan_tcp_nat_accept(fp_sdwan_tcp_nat *nat, uint32_t peer_ip, uint16_t peer_port,
                            uint64_t now_ms, uint32_t *real_dst_ip, uint16_t *real_dst_port);
void fp_sdwan_tcp_nat_close(fp_sdwan_tcp_nat *nat, int slot, uint64_t now_ms);

void fp_sdwan_ip_reasm_init(fp_sdwan_ip_reasm *reasm);
void fp_sdwan_ip_reasm_reap(fp_sdwan_ip_reasm *reasm, uint64_t now_ms);
int fp_sdwan_ip_reasm_feed(fp_sdwan_ip_reasm *reasm, const uint8_t *packet, size_t length,
                           uint64_t now_ms, uint8_t *out, size_t out_cap, size_t *out_len);

int fp_sdwan_compose_udp_ipv4(uint32_t src_ip, uint16_t src_port, uint32_t dst_ip,
                              uint16_t dst_port, const uint8_t *payload, size_t payload_len,
                              uint16_t ip_id, size_t mtu, fp_sdwan_pkt_emit_fn emit_fn,
                              void *user);
int fp_sdwan_compose_icmp_echo_reply(uint32_t src_ip, uint32_t dst_ip, uint8_t ttl,
                                     uint16_t echo_id, uint16_t echo_seq,
                                     const uint8_t *payload, size_t payload_len,
                                     uint16_t ip_id, uint8_t *out, size_t out_cap,
                                     size_t *out_len);

#endif
