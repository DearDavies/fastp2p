#include "sdwan_proxy_core.h"

#include <string.h>

static uint16_t rd16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t rd32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void wr16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t csum_add_bytes(uint32_t sum, const uint8_t *data, size_t length) {
    size_t i = 0;
    for (; i + 1u < length; i += 2u)
        sum += ((uint32_t)data[i] << 8) | data[i + 1u];
    if (i < length)
        sum += (uint32_t)data[i] << 8;
    return sum;
}

static uint16_t csum_fold(uint32_t sum) {
    while (sum >> 16)
        sum = (sum & 0xffffu) + (sum >> 16);
    return (uint16_t)~sum;
}

static uint16_t csum_update16(uint16_t hc, uint16_t old_w, uint16_t new_w) {
    uint32_t sum = (uint32_t)(uint16_t)~hc + (uint32_t)(uint16_t)~old_w + (uint32_t)new_w;
    sum = (sum & 0xffffu) + (sum >> 16);
    sum = (sum & 0xffffu) + (sum >> 16);
    return (uint16_t)~sum;
}

static uint16_t csum_update32(uint16_t hc, uint32_t old_v, uint32_t new_v) {
    hc = csum_update16(hc, (uint16_t)(old_v >> 16), (uint16_t)(new_v >> 16));
    return csum_update16(hc, (uint16_t)old_v, (uint16_t)new_v);
}

uint16_t fp_sdwan_ipv4_csum(const uint8_t *data, size_t length) {
    return csum_fold(csum_add_bytes(0, data, length));
}

uint16_t fp_sdwan_l4_csum(uint32_t src_ip, uint32_t dst_ip, uint8_t proto,
                          const uint8_t *l4, size_t l4_len) {
    uint32_t sum = (src_ip >> 16) + (src_ip & 0xffffu) +
                   (dst_ip >> 16) + (dst_ip & 0xffffu) +
                   (uint32_t)proto + (uint32_t)l4_len;
    sum = csum_add_bytes(sum, l4, l4_len);
    return csum_fold(sum);
}

int fp_sdwan_proxy_target_allowed(uint32_t dst_ip, uint32_t subnet, unsigned subnet_bits,
                                  uint32_t self_ip) {
    if (!dst_ip || (dst_ip >> 24) == 0u || (dst_ip >> 24) == 127u ||
        (dst_ip >> 16) == 0xa9feu || dst_ip >= 0xe0000000u)
        return 0;
    if (self_ip && dst_ip == self_ip)
        return 0;
    if (subnet_bits > 0u && subnet_bits <= 32u) {
        uint32_t mask = subnet_bits == 32u ? UINT32_MAX : (UINT32_MAX << (32u - subnet_bits));
        if ((dst_ip & mask) == (subnet & mask))
            return 0;
    }
    return 1;
}

static uint32_t tcp_flow_hash(uint32_t src_ip, uint16_t src_port,
                              uint32_t dst_ip, uint16_t dst_port) {
    uint32_t h = src_ip * 2654435761u;
    h ^= dst_ip * 2246822519u;
    h ^= (((uint32_t)src_port << 16) | dst_port) * 3266489917u;
    h ^= h >> 16;
    return h & (FP_SDWAN_PROXY_TCP_HASH - 1u);
}

static void tcp_flow_rebuild(fp_sdwan_tcp_nat *nat) {
    for (unsigned i = 0; i < FP_SDWAN_PROXY_TCP_HASH; ++i)
        nat->flow_buckets[i] = -1;
    for (int pass = 0; pass < 2; ++pass) {
        for (unsigned s = 0; s < FP_SDWAN_PROXY_TCP_MAX; ++s) {
            const fp_sdwan_tcp_nat_entry *e = &nat->entries[s];
            int match = pass == 0
                            ? (e->state == FP_TCP_NAT_SYN || e->state == FP_TCP_NAT_ACTIVE)
                            : (e->state == FP_TCP_NAT_CLOSING);
            if (!match)
                continue;
            uint32_t b = tcp_flow_hash(e->orig_src_ip, e->orig_src_port,
                                       e->real_dst_ip, e->real_dst_port);
            for (unsigned probe = 0; probe < FP_SDWAN_PROXY_TCP_HASH; ++probe) {
                uint32_t idx = (b + probe) & (FP_SDWAN_PROXY_TCP_HASH - 1u);
                if (nat->flow_buckets[idx] < 0) {
                    nat->flow_buckets[idx] = (int16_t)s;
                    break;
                }
            }
        }
    }
}

static int tcp_flow_find(const fp_sdwan_tcp_nat *nat, uint32_t src_ip, uint16_t src_port,
                         uint32_t dst_ip, uint16_t dst_port, int include_closing) {
    uint32_t b = tcp_flow_hash(src_ip, src_port, dst_ip, dst_port);
    int closing_slot = -1;
    for (unsigned probe = 0; probe < FP_SDWAN_PROXY_TCP_HASH; ++probe) {
        uint32_t idx = (b + probe) & (FP_SDWAN_PROXY_TCP_HASH - 1u);
        int16_t s = nat->flow_buckets[idx];
        if (s < 0)
            break;
        const fp_sdwan_tcp_nat_entry *e = &nat->entries[s];
        if (e->orig_src_ip != src_ip || e->orig_src_port != src_port ||
            e->real_dst_ip != dst_ip || e->real_dst_port != dst_port)
            continue;
        if (e->state == FP_TCP_NAT_SYN || e->state == FP_TCP_NAT_ACTIVE)
            return (int)s;
        if (include_closing && e->state == FP_TCP_NAT_CLOSING && closing_slot < 0)
            closing_slot = (int)s;
    }
    return closing_slot;
}

static int tcp_port_to_slot(const fp_sdwan_tcp_nat *nat, uint16_t nat_port) {
    if (nat_port < FP_SDWAN_PROXY_PORT_BASE)
        return -1;
    uint32_t off = (uint32_t)(nat_port - FP_SDWAN_PROXY_PORT_BASE);
    if (off >= FP_SDWAN_PROXY_TCP_MAX * FP_SDWAN_PROXY_PORT_GENS)
        return -1;
    unsigned s = off & (FP_SDWAN_PROXY_TCP_MAX - 1u);
    const fp_sdwan_tcp_nat_entry *e = &nat->entries[s];
    if (e->state == FP_TCP_NAT_FREE || e->nat_src_port != nat_port)
        return -1;
    return (int)s;
}

void fp_sdwan_tcp_nat_init(fp_sdwan_tcp_nat *nat) {
    if (!nat)
        return;
    memset(nat, 0, sizeof(*nat));
    for (unsigned i = 0; i < FP_SDWAN_PROXY_TCP_HASH; ++i)
        nat->flow_buckets[i] = -1;
}

void fp_sdwan_tcp_nat_reap(fp_sdwan_tcp_nat *nat, uint64_t now_ms) {
    if (!nat)
        return;
    int dirty = 0;
    for (unsigned s = 0; s < FP_SDWAN_PROXY_TCP_MAX; ++s) {
        fp_sdwan_tcp_nat_entry *e = &nat->entries[s];
        if (e->state == FP_TCP_NAT_SYN &&
            now_ms >= e->stamp_ms && now_ms - e->stamp_ms >= FP_SDWAN_PROXY_TCP_SYN_MS) {
            e->state = FP_TCP_NAT_FREE;
            dirty = 1;
        } else if (e->state == FP_TCP_NAT_CLOSING &&
                   now_ms >= e->stamp_ms && now_ms - e->stamp_ms >= FP_SDWAN_PROXY_TCP_CLOSE_MS) {
            e->state = FP_TCP_NAT_FREE;
            dirty = 1;
        }
    }
    if (dirty)
        tcp_flow_rebuild(nat);
}

static int tcp_nat_alloc_slot(fp_sdwan_tcp_nat *nat, uint32_t src_ip, uint16_t src_port,
                              uint32_t dst_ip, uint16_t dst_port, uint16_t proxy_port,
                              uint64_t now_ms) {
    int chosen = -1;
    for (unsigned n = 0; n < FP_SDWAN_PROXY_TCP_MAX; ++n) {
        unsigned s = (nat->next_slot + n) & (FP_SDWAN_PROXY_TCP_MAX - 1u);
        if (nat->entries[s].state == FP_TCP_NAT_FREE) {
            chosen = (int)s;
            nat->next_slot = (s + 1u) & (FP_SDWAN_PROXY_TCP_MAX - 1u);
            break;
        }
    }
    if (chosen < 0)
        return -1;
    fp_sdwan_tcp_nat_entry *e = &nat->entries[chosen];
    uint8_t next_gen = (uint8_t)((e->gen + 1u) % FP_SDWAN_PROXY_PORT_GENS);
    uint16_t port = (uint16_t)(FP_SDWAN_PROXY_PORT_BASE +
                               (uint32_t)next_gen * FP_SDWAN_PROXY_TCP_MAX + (uint32_t)chosen);
    if (port == proxy_port) {
        next_gen = (uint8_t)((next_gen + 1u) % FP_SDWAN_PROXY_PORT_GENS);
        port = (uint16_t)(FP_SDWAN_PROXY_PORT_BASE +
                          (uint32_t)next_gen * FP_SDWAN_PROXY_TCP_MAX + (uint32_t)chosen);
    }
    e->orig_src_ip = src_ip;
    e->orig_src_port = src_port;
    e->real_dst_ip = dst_ip;
    e->real_dst_port = dst_port;
    e->nat_src_port = port;
    e->gen = next_gen;
    e->state = FP_TCP_NAT_SYN;
    e->stamp_ms = now_ms;
    tcp_flow_rebuild(nat);
    return chosen;
}

int fp_sdwan_tcp_nat_inbound(fp_sdwan_tcp_nat *nat, uint8_t *packet, size_t length,
                             uint32_t local_ip, uint16_t proxy_port, uint64_t now_ms) {
    if (!nat || !packet || !local_ip || !proxy_port || length < 40u)
        return 0;
    if ((packet[0] >> 4) != 4u || packet[9] != 6u)
        return 0;
    size_t ihl = (size_t)(packet[0] & 0x0fu) * 4u;
    if (ihl < 20u || length < ihl + 20u)
        return 0;
    uint16_t frag = rd16(packet + 6);
    if ((frag & 0x1fffu) != 0u)
        return 0;
    uint32_t src_ip = rd32(packet + 12);
    uint32_t dst_ip = rd32(packet + 16);
    if (src_ip == local_ip)
        return 0;
    uint8_t *tcp = packet + ihl;
    size_t doff = (size_t)(tcp[12] >> 4) * 4u;
    if (doff < 20u || ihl + doff > length)
        return 0;
    uint16_t src_port = rd16(tcp);
    uint16_t dst_port = rd16(tcp + 2);
    if (!src_port || !dst_port)
        return 0;
    uint8_t flags = tcp[13];
    int is_syn = (flags & 0x02u) && !(flags & 0x10u);

    int slot = tcp_flow_find(nat, src_ip, src_port, dst_ip, dst_port, !is_syn);
    if (slot < 0) {
        if (!is_syn)
            return 0;
        fp_sdwan_tcp_nat_reap(nat, now_ms);
        slot = tcp_nat_alloc_slot(nat, src_ip, src_port, dst_ip, dst_port, proxy_port, now_ms);
        if (slot < 0)
            return 0;
    } else if (is_syn && nat->entries[slot].state == FP_TCP_NAT_SYN) {
        nat->entries[slot].stamp_ms = now_ms;
    }

    fp_sdwan_tcp_nat_entry *e = &nat->entries[slot];
    uint16_t ip_hc = rd16(packet + 10);
    uint16_t tcp_hc = rd16(tcp + 16);
    wr32(packet + 16, local_ip);
    wr16(tcp, e->nat_src_port);
    wr16(tcp + 2, proxy_port);
    ip_hc = csum_update32(ip_hc, dst_ip, local_ip);
    tcp_hc = csum_update32(tcp_hc, dst_ip, local_ip);
    tcp_hc = csum_update16(tcp_hc, src_port, e->nat_src_port);
    tcp_hc = csum_update16(tcp_hc, dst_port, proxy_port);
    wr16(packet + 10, ip_hc);
    wr16(tcp + 16, tcp_hc);
    return 1;
}

int fp_sdwan_tcp_nat_outbound(fp_sdwan_tcp_nat *nat, uint8_t *packet, size_t length,
                              uint32_t local_ip, uint16_t proxy_port, uint64_t now_ms) {
    if (!nat || !packet || !local_ip || !proxy_port || length < 40u)
        return -1;
    if ((packet[0] >> 4) != 4u || packet[9] != 6u)
        return -1;
    size_t ihl = (size_t)(packet[0] & 0x0fu) * 4u;
    if (ihl < 20u || length < ihl + 20u)
        return -1;
    uint16_t frag = rd16(packet + 6);
    if ((frag & 0x1fffu) != 0u)
        return -1;
    uint32_t src_ip = rd32(packet + 12);
    uint32_t dst_ip = rd32(packet + 16);
    if (src_ip != local_ip)
        return -1;
    uint8_t *tcp = packet + ihl;
    uint16_t src_port = rd16(tcp);
    if (src_port != proxy_port)
        return -1;
    size_t doff = (size_t)(tcp[12] >> 4) * 4u;
    if (doff < 20u || ihl + doff > length)
        return 0;
    uint16_t dst_port = rd16(tcp + 2);
    int slot = tcp_port_to_slot(nat, dst_port);
    if (slot < 0)
        return 0;
    fp_sdwan_tcp_nat_entry *e = &nat->entries[slot];
    if (e->orig_src_ip != dst_ip)
        return 0;
    if (e->state == FP_TCP_NAT_CLOSING &&
        now_ms >= e->stamp_ms && now_ms - e->stamp_ms >= FP_SDWAN_PROXY_TCP_CLOSE_MS) {
        e->state = FP_TCP_NAT_FREE;
        tcp_flow_rebuild(nat);
        return 0;
    }

    uint16_t ip_hc = rd16(packet + 10);
    uint16_t tcp_hc = rd16(tcp + 16);
    wr32(packet + 12, e->real_dst_ip);
    wr16(tcp, e->real_dst_port);
    wr16(tcp + 2, e->orig_src_port);
    ip_hc = csum_update32(ip_hc, src_ip, e->real_dst_ip);
    tcp_hc = csum_update32(tcp_hc, src_ip, e->real_dst_ip);
    tcp_hc = csum_update16(tcp_hc, src_port, e->real_dst_port);
    tcp_hc = csum_update16(tcp_hc, dst_port, e->orig_src_port);
    wr16(packet + 10, ip_hc);
    wr16(tcp + 16, tcp_hc);
    return 1;
}

int fp_sdwan_tcp_nat_accept(fp_sdwan_tcp_nat *nat, uint32_t peer_ip, uint16_t peer_port,
                            uint64_t now_ms, uint32_t *real_dst_ip, uint16_t *real_dst_port) {
    if (!nat)
        return -1;
    int slot = tcp_port_to_slot(nat, peer_port);
    if (slot < 0)
        return -1;
    fp_sdwan_tcp_nat_entry *e = &nat->entries[slot];
    if (e->state != FP_TCP_NAT_SYN || e->orig_src_ip != peer_ip)
        return -1;
    e->state = FP_TCP_NAT_ACTIVE;
    e->stamp_ms = now_ms;
    if (real_dst_ip)
        *real_dst_ip = e->real_dst_ip;
    if (real_dst_port)
        *real_dst_port = e->real_dst_port;
    return slot;
}

void fp_sdwan_tcp_nat_close(fp_sdwan_tcp_nat *nat, int slot, uint64_t now_ms) {
    if (!nat || slot < 0 || (unsigned)slot >= FP_SDWAN_PROXY_TCP_MAX)
        return;
    fp_sdwan_tcp_nat_entry *e = &nat->entries[slot];
    if (e->state == FP_TCP_NAT_FREE)
        return;
    int was_indexed = (e->state == FP_TCP_NAT_SYN || e->state == FP_TCP_NAT_ACTIVE);
    e->state = FP_TCP_NAT_CLOSING;
    e->stamp_ms = now_ms;
    if (was_indexed)
        tcp_flow_rebuild(nat);
}

void fp_sdwan_ip_reasm_init(fp_sdwan_ip_reasm *reasm) {
    if (reasm)
        memset(reasm, 0, sizeof(*reasm));
}

void fp_sdwan_ip_reasm_reap(fp_sdwan_ip_reasm *reasm, uint64_t now_ms) {
    if (!reasm)
        return;
    for (unsigned i = 0; i < FP_SDWAN_REASM_SLOTS; ++i) {
        if (reasm->slots[i].used && now_ms >= reasm->slots[i].created_ms &&
            now_ms - reasm->slots[i].created_ms >= FP_SDWAN_REASM_TIMEOUT_MS)
            reasm->slots[i].used = 0;
    }
}

int fp_sdwan_ip_reasm_feed(fp_sdwan_ip_reasm *reasm, const uint8_t *packet, size_t length,
                           uint64_t now_ms, uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!reasm || !packet || !out || !out_len || length < 20u)
        return -1;
    if ((packet[0] >> 4) != 4u)
        return -1;
    size_t ihl = (size_t)(packet[0] & 0x0fu) * 4u;
    size_t ip_len = rd16(packet + 2);
    if (ihl < 20u || ip_len < ihl || ip_len > length)
        return -1;
    size_t plen = ip_len - ihl;
    uint16_t flags_frag = rd16(packet + 6);
    int mf = (flags_frag & 0x2000u) != 0u;
    size_t frag_off = (size_t)(flags_frag & 0x1fffu) * 8u;
    if (!mf && frag_off == 0u) {
        if (plen > out_cap)
            return -1;
        memcpy(out, packet + ihl, plen);
        *out_len = plen;
        return 1;
    }
    if (plen == 0u || (mf && (plen & 7u) != 0u))
        return -1;
    if (frag_off > FP_SDWAN_REASM_MAX_PAYLOAD || plen > FP_SDWAN_REASM_MAX_PAYLOAD - frag_off)
        return -1;

    fp_sdwan_ip_reasm_reap(reasm, now_ms);
    uint32_t src_ip = rd32(packet + 12);
    uint32_t dst_ip = rd32(packet + 16);
    uint16_t ip_id = rd16(packet + 4);
    uint8_t proto = packet[9];

    fp_sdwan_reasm_slot *slot = NULL;
    fp_sdwan_reasm_slot *free_slot = NULL;
    fp_sdwan_reasm_slot *oldest = &reasm->slots[0];
    for (unsigned i = 0; i < FP_SDWAN_REASM_SLOTS; ++i) {
        fp_sdwan_reasm_slot *cur = &reasm->slots[i];
        if (cur->used) {
            if (cur->src_ip == src_ip && cur->dst_ip == dst_ip &&
                cur->ip_id == ip_id && cur->proto == proto) {
                slot = cur;
                break;
            }
            if (cur->created_ms < oldest->created_ms)
                oldest = cur;
        } else if (!free_slot) {
            free_slot = cur;
        }
    }
    if (!slot) {
        slot = free_slot ? free_slot : oldest;
        memset(slot, 0, sizeof(*slot));
        slot->used = 1;
        slot->src_ip = src_ip;
        slot->dst_ip = dst_ip;
        slot->ip_id = ip_id;
        slot->proto = proto;
        slot->created_ms = now_ms;
    }

    size_t frag_end = frag_off + plen;
    if ((slot->has_last && frag_end > slot->total_len) ||
        (!mf && frag_end < slot->max_end)) {
        slot->used = 0;
        return -1;
    }
    memcpy(slot->data + frag_off, packet + ihl, plen);
    if (frag_end > slot->max_end)
        slot->max_end = (uint16_t)frag_end;
    size_t first_blk = frag_off / 8u;
    size_t last_blk = (frag_end + 7u) / 8u;
    for (size_t b = first_blk; b < last_blk; ++b)
        slot->bitmap[b >> 3] |= (uint8_t)(1u << (b & 7u));
    if (!mf) {
        slot->has_last = 1;
        slot->total_len = (uint16_t)frag_end;
    }
    if (!slot->has_last || !slot->total_len)
        return 0;

    size_t need_blks = ((size_t)slot->total_len + 7u) / 8u;
    for (size_t b = 0; b < need_blks; ++b) {
        if (!(slot->bitmap[b >> 3] & (uint8_t)(1u << (b & 7u))))
            return 0;
    }
    size_t done_len = slot->total_len;
    slot->used = 0;
    if (done_len > out_cap)
        return -1;
    memcpy(out, slot->data, done_len);
    *out_len = done_len;
    return 1;
}

int fp_sdwan_compose_udp_ipv4(uint32_t src_ip, uint16_t src_port, uint32_t dst_ip,
                              uint16_t dst_port, const uint8_t *payload, size_t payload_len,
                              uint16_t ip_id, size_t mtu, fp_sdwan_pkt_emit_fn emit_fn,
                              void *user) {
    if (!emit_fn || mtu < 28u || mtu > FP_SDWAN_MTU || payload_len > FP_SDWAN_REASM_MAX_PAYLOAD - 8u)
        return -1;
    uint8_t udp_buf[FP_SDWAN_REASM_MAX_PAYLOAD];
    size_t udp_len = 8u + payload_len;
    wr16(udp_buf, src_port);
    wr16(udp_buf + 2, dst_port);
    wr16(udp_buf + 4, (uint16_t)udp_len);
    wr16(udp_buf + 6, 0);
    if (payload_len)
        memcpy(udp_buf + 8, payload, payload_len);
    uint16_t udp_csum = fp_sdwan_l4_csum(src_ip, dst_ip, 17u, udp_buf, udp_len);
    if (udp_csum == 0u)
        udp_csum = 0xffffu;
    wr16(udp_buf + 6, udp_csum);

    size_t max_single = mtu - 20u;
    size_t max_frag = max_single & ~(size_t)7u;
    if (max_frag < 8u)
        return -1;

    uint8_t pkt[FP_SDWAN_MTU];
    size_t off = 0u;
    int emitted = 0;
    while (off < udp_len) {
        size_t rem = udp_len - off;
        size_t chunk = rem > max_single ? max_frag : rem;
        int more = (off + chunk) < udp_len;
        size_t total = 20u + chunk;
        pkt[0] = 0x45u;
        pkt[1] = 0u;
        wr16(pkt + 2, (uint16_t)total);
        wr16(pkt + 4, ip_id);
        wr16(pkt + 6, (uint16_t)((more ? 0x2000u : 0u) | ((off / 8u) & 0x1fffu)));
        pkt[8] = 64u;
        pkt[9] = 17u;
        wr16(pkt + 10, 0);
        wr32(pkt + 12, src_ip);
        wr32(pkt + 16, dst_ip);
        wr16(pkt + 10, fp_sdwan_ipv4_csum(pkt, 20u));
        memcpy(pkt + 20, udp_buf + off, chunk);
        emit_fn(user, pkt, total);
        off += chunk;
        ++emitted;
    }
    return emitted;
}

int fp_sdwan_compose_icmp_echo_reply(uint32_t src_ip, uint32_t dst_ip, uint8_t ttl,
                                     uint16_t echo_id, uint16_t echo_seq,
                                     const uint8_t *payload, size_t payload_len,
                                     uint16_t ip_id, uint8_t *out, size_t out_cap,
                                     size_t *out_len) {
    if (!out || !out_len || payload_len > FP_SDWAN_MTU - 28u)
        return -1;
    size_t total = 28u + payload_len;
    if (total > out_cap || total > FP_SDWAN_MTU)
        return -1;
    out[0] = 0x45u;
    out[1] = 0u;
    wr16(out + 2, (uint16_t)total);
    wr16(out + 4, ip_id);
    wr16(out + 6, 0u);
    out[8] = ttl ? ttl : 64u;
    out[9] = 1u;
    wr16(out + 10, 0u);
    wr32(out + 12, src_ip);
    wr32(out + 16, dst_ip);
    wr16(out + 10, fp_sdwan_ipv4_csum(out, 20u));

    out[20] = 0u;
    out[21] = 0u;
    wr16(out + 22, 0u);
    wr16(out + 24, echo_id);
    wr16(out + 26, echo_seq);
    if (payload_len && payload)
        memcpy(out + 28, payload, payload_len);
    wr16(out + 22, fp_sdwan_ipv4_csum(out + 20, 8u + payload_len));
    *out_len = total;
    return 0;
}
