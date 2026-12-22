#include <stdio.h>
#include <stdlib.h>
#include "fastp2p.h"
#include "sdwan.h"
#include "platform.h"
#include <string.h>

static uint32_t prefix_mask(unsigned bits) {
    return bits ? UINT32_MAX << (32 - bits) : 0;
}

static int unicast(uint32_t address) {
    return address >= UINT32_C(0x01000000) && (address >> 24) != 127 &&
           (address >> 16) != UINT32_C(0xa9fe) && address < UINT32_C(0xe0000000);
}

static int parse_address(const char *text, uint32_t *address) {
    op_addr parsed;
    if (op_addr_from_text(&parsed, text, 0) || op_addr_family(&parsed) != AF_INET)
        return -1;
    *address = ntohl(parsed.u.in.sin_addr.s_addr);
    return unicast(*address) ? 0 : -1;
}

static int parse_prefix(const char *text, uint32_t *network, unsigned *width) {
    const char *slash = strchr(text, '/');
    char address[16];
    if (!slash || slash == text || (size_t)(slash - text) >= sizeof(address))
        return -1;
    size_t length = (size_t)(slash - text);
    memcpy(address, text, length);
    address[length] = '\0';
    const char *bits = slash + 1;
    if (*bits < '1' || *bits > '9')
        return -1;
    unsigned value = (unsigned)(*bits++ - '0');
    if (*bits >= '0' && *bits <= '9')
        value = 10 * value + (unsigned)(*bits++ - '0');
    if (*bits || value > 32 || parse_address(address, network) || (*network & ~prefix_mask(value)))
        return -1;
    *width = value;
    return 0;
}

static int parse_route_prefix(const char *text, uint32_t *network, unsigned *width) {
    if (!text)
        return -1;
    if (strchr(text, '/'))
        return parse_prefix(text, network, width);
    if (parse_address(text, network))
        return -1;
    *width = 32;
    return 0;
}

int fp_sdwan_private_or_overlay_ipv4(uint32_t address) {
    return (address >> 24) == 10u ||
           (address & UINT32_C(0xfff00000)) == UINT32_C(0xac100000) ||
           (address >> 16) == UINT32_C(0xc0a8) ||
           (address & UINT32_C(0xffc00000)) == UINT32_C(0x64400000) ||
           (address & UINT32_C(0xfffe0000)) == UINT32_C(0xc6120000);
}

static const char *string_value(json_object *value) {
    if (!json_object_is_type(value, json_type_string))
        return NULL;
    const char *text = json_object_get_string(value);
    return strlen(text) == (size_t)json_object_get_string_len(value) ? text : NULL;
}

static const char *get_string(json_object *object, const char *field) {
    json_object *value;
    return json_object_object_get_ex(object, field, &value) ? string_value(value) : NULL;
}

static int add_route(fp_sdwan *state, uint32_t network, unsigned bits, int owner, int shared) {
    for (unsigned i = 0; i < state->route_count; ++i)
        if (state->routes[i].network == network && state->routes[i].bits == bits)
            return -1;
    if (state->route_count == FP_SDWAN_MAX_ROUTES)
        return -1;
    unsigned pos = state->route_count;
    while (pos > 0 && state->routes[pos - 1].bits < bits) {
        state->routes[pos] = state->routes[pos - 1];
        --pos;
    }
    state->routes[pos] = (fp_sdwan_route){network, bits, owner, (unsigned char)(shared != 0)};
    ++state->route_count;
    state->routes_sorted = 1;
    memset(state->route_cache_valid, 0, sizeof(state->route_cache_valid));
    return 0;
}

static int add_routes(fp_sdwan *state, json_object *object, const char *field, int owner,
                      uint32_t subnet, unsigned subnet_bits) {
    json_object *routes;
    if (!json_object_object_get_ex(object, field, &routes))
        return 0;
    if (!json_object_is_type(routes, json_type_array) ||
        json_object_array_length(routes) > FP_SDWAN_MAX_ROUTES)
        return -1;
    for (size_t i = 0; i < json_object_array_length(routes); ++i) {
        const char *text = string_value(json_object_array_get_idx(routes, i));
        uint32_t network;
        unsigned bits;
        if (!text || parse_route_prefix(text, &network, &bits))
            return -1;
        uint32_t common = prefix_mask(bits < subnet_bits ? bits : subnet_bits);
        if ((network & common) == (subnet & common) || add_route(state, network, bits, owner, 1))
            return -1;
    }
    return 0;
}

static int virtual_address(const char *text, uint32_t subnet, unsigned bits, uint32_t *address) {
    uint32_t mask = prefix_mask(bits);
    return !text || parse_address(text, address) || (*address & mask) != subnet ||
           *address == subnet || *address == (subnet | ~mask) ? -1 : 0;
}

static int sdwan_reject(char *why, size_t why_len, const char *reason) {
    if (why && why_len)
        snprintf(why, why_len, "%s", reason);
    return -1;
}

int fp_sdwan_parse(fp_sdwan *state, json_object *config, char *why, size_t why_len) {
    *state = (fp_sdwan){.fd = -1, .center_index = FP_SDWAN_NO_ROUTE};
    if (!json_object_is_type(config, json_type_object))
        return sdwan_reject(why, why_len, "sdwan section is not an object");
    json_object *value, *peers;
    if (json_object_object_get_ex(config, "Mode", &value)) {
        const char *mode = string_value(value);
        if (!mode || (strcmp(mode, "central") && strcmp(mode, "mesh")))
            return sdwan_reject(why, why_len, "sdwan Mode must be central or mesh");
        state->central = !strcmp(mode, "central");
        if (state->central) {
            const char *center = get_string(config, "Center");
            if (!center || strlen(center) >= sizeof(state->center))
                return sdwan_reject(why, why_len, "sdwan Center name is missing or too long");
            strcpy(state->center, center);
        }
    }
    state->transport = FASTP2P_TRANSPORT_QUIC;
    state->prefer_ipv4 = 0;
    int explicit_family = 0;
    if (json_object_object_get_ex(config, "Transport", &value)) {
        const char *transport = string_value(value);
        if (!transport)
            return sdwan_reject(why, why_len, "sdwan Transport must be quic, udp or tcp");
        if (!strcmp(transport, "quic") || !strcmp(transport, "udp")) {
            state->transport = FASTP2P_TRANSPORT_QUIC;
        } else if (!strcmp(transport, "quic-v6") || !strcmp(transport, "quic_v6") ||
                   !strcmp(transport, "udp-v6") || !strcmp(transport, "udp_v6")) {
            state->transport = FASTP2P_TRANSPORT_QUIC;
            state->prefer_ipv4 = 0;
            explicit_family = 1;
        } else if (!strcmp(transport, "quic-v4") || !strcmp(transport, "quic_v4") ||
                   !strcmp(transport, "udp-v4") || !strcmp(transport, "udp_v4")) {
            state->transport = FASTP2P_TRANSPORT_QUIC;
            state->prefer_ipv4 = 1;
            explicit_family = 1;
        } else if (!strcmp(transport, "tcp")) {
            state->transport = FASTP2P_TRANSPORT_TCP;
        } else if (!strcmp(transport, "tcp-v6") || !strcmp(transport, "tcp_v6")) {
            state->transport = FASTP2P_TRANSPORT_TCP;
            state->prefer_ipv4 = 0;
            explicit_family = 1;
        } else if (!strcmp(transport, "tcp-v4") || !strcmp(transport, "tcp_v4")) {
            state->transport = FASTP2P_TRANSPORT_TCP;
            state->prefer_ipv4 = 1;
            explicit_family = 1;
        } else {
            return sdwan_reject(why, why_len, "sdwan Transport must be quic, udp or tcp");
        }
    }
    if (json_object_object_get_ex(config, "PreferFamily", &value) && value &&
        !json_object_is_type(value, json_type_null)) {
        const char *pref = string_value(value);
        if (!pref || (*pref && strcmp(pref, "ipv4") && strcmp(pref, "v4") &&
                      strcmp(pref, "ipv6") && strcmp(pref, "v6")))
            return sdwan_reject(why, why_len, "sdwan PreferFamily must be ipv4 or ipv6");
        if (*pref && !explicit_family)
            state->prefer_ipv4 = (!strcmp(pref, "ipv4") || !strcmp(pref, "v4")) ? 1 : 0;
    }
    if (json_object_object_get_ex(config, "Relay", &value)) {
        const char *relay = string_value(value);
        if (!relay || (strcmp(relay, "allow") && strcmp(relay, "forbid")))
            return sdwan_reject(why, why_len, "sdwan Relay must be allow or forbid");
        state->no_relay = !strcmp(relay, "forbid");
    }
    const char *ignore_env = getenv("FASTP2P_SDWAN_IGNORE_DNS");
    if (ignore_env &&
        (!strcmp(ignore_env, "1") || !strcmp(ignore_env, "true") || !strcmp(ignore_env, "TRUE")))
        state->ignore_dns = 1;
    if (json_object_object_get_ex(config, "IgnoreDNS", &value)) {
        if (!json_object_is_type(value, json_type_boolean))
            return sdwan_reject(why, why_len, "sdwan IgnoreDNS must be a boolean");
        if (json_object_get_boolean(value))
            state->ignore_dns = 1;
    }
    const char *pool = "10.3.2.0/24";
    uint32_t subnet;
    unsigned bits;
    if (json_object_object_get_ex(config, "Subnet", &value))
        pool = string_value(value);
    if (!pool || parse_prefix(pool, &subnet, &bits) || bits > 30)
        return sdwan_reject(why, why_len, "sdwan Subnet is not a usable IPv4 prefix");
    if (virtual_address(get_string(config, "Address"), subnet, bits, &state->address))
        return sdwan_reject(why, why_len, "sdwan Address is outside the Subnet");
    state->subnet = subnet;
    state->subnet_bits = bits;
    if (!json_object_object_get_ex(config, "Peers", &peers) ||
        !json_object_is_type(peers, json_type_array) || !json_object_array_length(peers))
        return sdwan_reject(why, why_len, "sdwan Peers is missing or empty");
    if (json_object_array_length(peers) > FP_SDWAN_MAX_PEERS) {
        if (why && why_len) snprintf(why, why_len, "sdwan has more than %d peers", FP_SDWAN_MAX_PEERS);
        return -1;
    }
    if (add_route(state, state->address, 32, FP_SDWAN_LOCAL, 0) ||
        add_routes(state, config, "LocalRoutes", FP_SDWAN_LOCAL, subnet, bits))
        return sdwan_reject(why, why_len, "sdwan LocalRoutes do not fit the routing table");
    for (size_t i = 0; i < json_object_array_length(peers); ++i) {
        json_object *peer = json_object_array_get_idx(peers, i);
        if (!json_object_is_type(peer, json_type_object))
            return sdwan_reject(why, why_len, "sdwan peer entry is not an object");
        const char *name = get_string(peer, "Node");
        uint32_t address;
        if (!name || !*name || strlen(name) >= sizeof(state->peers[0].node))
            return sdwan_reject(why, why_len, "sdwan peer has an invalid Node name");
        if (virtual_address(get_string(peer, "Address"), subnet, bits, &address)) {
            if (why && why_len)
                snprintf(why, why_len, "sdwan peer %s address is outside the Subnet", name);
            return -1;
        }
        if (add_route(state, address, 32, (int)i, 0)) {
            if (why && why_len)
                snprintf(why, why_len, "sdwan peer %s routes conflict with an earlier entry", name);
            return -1;
        }
        if (add_routes(state, peer, "Routes", (int)i, subnet, bits)) {
            if (why && why_len)
                snprintf(why, why_len, "sdwan peer %s Routes do not fit the routing table", name);
            return -1;
        }
        for (size_t j = 0; j < i; ++j)
            if (!strcmp(state->peers[j].node, name)) {
                if (why && why_len)
                    snprintf(why, why_len, "sdwan peer %s is listed twice", name);
                return -1;
            }
        strcpy(state->peers[i].node, name);
        state->peers[i].app_index = -1;
    }
    state->peer_count = (unsigned)json_object_array_length(peers);
    if (state->subnet_bits >= 24u && state->subnet_bits <= 30u) {
        for (unsigned k = 0; k < 256u; ++k)
            state->vnet_host_owner[k] = FP_SDWAN_NO_ROUTE;
        uint32_t smask = prefix_mask(state->subnet_bits);
        for (unsigned i = 0; i < state->route_count; ++i) {
            const fp_sdwan_route *r = &state->routes[i];
            if (r->bits == 32u && (r->network & smask) == state->subnet)
                state->vnet_host_owner[r->network & 0xFFu] = (int16_t)r->owner;
        }
        state->vnet_host_valid = 1;
    }
    if (json_object_object_get_ex(config, "DNS", &value) && value &&
        !json_object_is_type(value, json_type_null)) {
        const char *dns_text = NULL;
        if (json_object_is_type(value, json_type_string)) {
            dns_text = string_value(value);
            if (!dns_text)
                return sdwan_reject(why, why_len, "sdwan DNS is not a valid IPv4 address");
        } else if (json_object_is_type(value, json_type_array)) {
            size_t dlen = json_object_array_length(value);
            if (dlen > 1)
                return sdwan_reject(why, why_len, "sdwan DNS supports at most one IPv4 address");
            if (dlen == 1) {
                dns_text = string_value(json_object_array_get_idx(value, 0));
                if (!dns_text)
                    return sdwan_reject(why, why_len, "sdwan DNS is not a valid IPv4 address");
            }
        } else {
            return sdwan_reject(why, why_len, "sdwan DNS must be an IPv4 string");
        }
        if (dns_text && *dns_text) {
            uint32_t dns_ip = 0;
            if (parse_address(dns_text, &dns_ip))
                return sdwan_reject(why, why_len, "sdwan DNS is not a valid IPv4 address");
            if (dns_ip == state->address || fp_sdwan_owner(state, dns_ip) == FP_SDWAN_LOCAL) {
                state->dns_skipped_local = 1;
            } else {
                if (fp_sdwan_private_or_overlay_ipv4(dns_ip) && fp_sdwan_owner(state, dns_ip) < 0)
                    return sdwan_reject(why, why_len, "sdwan private DNS is not covered by any peer route");
                if (!state->ignore_dns)
                    state->dns = dns_ip;
            }
        }
    }
    return 0;
}

int fp_sdwan_owner(fp_sdwan *state, uint32_t address) {
    if (!state)
        return FP_SDWAN_NO_ROUTE;
    unsigned set = ((address ^ (address >> 16)) * 2654435761u) >> 24;
    if (state->route_cache_valid[set][0] && state->route_cache_ip[set][0] == address)
        return state->route_cache_owner[set][0];
    if (state->route_cache_valid[set][1] && state->route_cache_ip[set][1] == address)
        return state->route_cache_owner[set][1];
    int owner = FP_SDWAN_NO_ROUTE;
    if (state->vnet_host_valid && state->subnet_bits >= 24u && state->subnet_bits <= 30u &&
        (address & prefix_mask(state->subnet_bits)) == state->subnet) {
        owner = (int)state->vnet_host_owner[address & 0xFFu];
    }
    if (owner == FP_SDWAN_NO_ROUTE) {
        unsigned longest = 0;
        for (unsigned i = 0; i < state->route_count; ++i) {
            if (i < FP_SDWAN_MAX_ROUTES && state->route_skipped[i])
                continue;
            const fp_sdwan_route *route = &state->routes[i];
            if ((address & prefix_mask(route->bits)) == route->network) {
                if (state->routes_sorted) {
                    owner = route->owner;
                    break;
                }
                if (route->bits > longest) {
                    longest = route->bits;
                    owner = route->owner;
                }
            }
        }
    }
    unsigned w = !state->route_cache_valid[set][0] ? 0u
               : !state->route_cache_valid[set][1] ? 1u
               : (state->route_cache_rr[set] ^= 1u);
    state->route_cache_ip[set][w] = address;
    state->route_cache_owner[set][w] = owner;
    state->route_cache_valid[set][w] = 1;
    return owner;
}

static uint32_t ip_word(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

int fp_sdwan_ipv4(const uint8_t *packet, size_t length, uint32_t *source, uint32_t *destination) {
    if (length < 20 || length > FP_SDWAN_MTU || packet[0] >> 4 != 4 ||
        (packet[0] & 15) < 5 || (size_t)(packet[0] & 15) * 4 > length ||
        ((size_t)packet[2] << 8 | packet[3]) != length)
        return -1;
    *source = ip_word(packet + 12);
    *destination = ip_word(packet + 16);
    return unicast(*source) && unicast(*destination) ? 0 : -1;
}

static uint16_t sdwan_csum_update16(uint16_t hc, uint16_t old_w, uint16_t new_w) {
    uint32_t sum = (uint32_t)(uint16_t)~hc + (uint32_t)(uint16_t)~old_w + (uint32_t)new_w;
    sum = (sum & 0xffffu) + (sum >> 16);
    sum = (sum & 0xffffu) + (sum >> 16);
    return (uint16_t)~sum;
}

void fp_sdwan_clamp_tcp_mss(uint8_t *packet, size_t length, uint16_t max_mss) {
    if (!packet || length < 44u || max_mss < 536u || (packet[0] >> 4) != 4u)
        return;
    size_t ihl = (size_t)(packet[0] & 0x0fu) * 4u;
    if (ihl < 20u || length < ihl + 24u || packet[9] != 6u)
        return;
    uint16_t frag = ((uint16_t)packet[6] << 8) | packet[7];
    if (frag & 0x1fffu)
        return;
    size_t ip_len = ((size_t)packet[2] << 8) | packet[3];
    if (ip_len < ihl + 24u || ip_len > length)
        return;
    uint8_t *tcp = packet + ihl;
    size_t tcp_avail = ip_len - ihl;
    if (!(tcp[13] & 0x02u) || (tcp[13] & 0x04u))
        return;
    size_t doff = (size_t)(tcp[12] >> 4) * 4u;
    if (doff < 24u || doff > tcp_avail)
        return;
    for (size_t pos = 20u; pos < doff;) {
        uint8_t kind = tcp[pos];
        if (kind == 0u)
            break;
        if (kind == 1u) {
            ++pos;
            continue;
        }
        if (pos + 1u >= doff)
            break;
        uint8_t opt_len = tcp[pos + 1u];
        if (opt_len < 2u || pos + opt_len > doff)
            break;
        if (kind == 2u && opt_len == 4u) {
            uint16_t cur_mss = ((uint16_t)tcp[pos + 2u] << 8) | tcp[pos + 3u];
            if (cur_mss > max_mss) {
                uint16_t hc = ((uint16_t)tcp[16] << 8) | tcp[17];
                if (((pos + 2u) & 1u) == 0u) {
                    tcp[pos + 2u] = (uint8_t)(max_mss >> 8);
                    tcp[pos + 3u] = (uint8_t)max_mss;
                    hc = sdwan_csum_update16(hc, cur_mss, max_mss);
                } else {
                    uint16_t w0_old = ((uint16_t)tcp[pos + 1u] << 8) | tcp[pos + 2u];
                    uint16_t w1_old = ((uint16_t)tcp[pos + 3u] << 8) | tcp[pos + 4u];
                    tcp[pos + 2u] = (uint8_t)(max_mss >> 8);
                    tcp[pos + 3u] = (uint8_t)max_mss;
                    uint16_t w0_new = ((uint16_t)tcp[pos + 1u] << 8) | tcp[pos + 2u];
                    uint16_t w1_new = ((uint16_t)tcp[pos + 3u] << 8) | tcp[pos + 4u];
                    hc = sdwan_csum_update16(hc, w0_old, w0_new);
                    hc = sdwan_csum_update16(hc, w1_old, w1_new);
                }
                tcp[16] = (uint8_t)(hc >> 8);
                tcp[17] = (uint8_t)hc;
            }
            return;
        }
        pos += opt_len;
    }
}

static void sdwan_cidr_text(char text[19], uint32_t address, unsigned bits) {
    snprintf(text, 19, "%u.%u.%u.%u/%u", (unsigned)(address >> 24),
             (unsigned)((address >> 16) & 255), (unsigned)((address >> 8) & 255),
             (unsigned)(address & 255), bits);
}

int fp_sdwan_is_permanent_route_error(const char *detail) {
    if (!detail || !*detail)
        return 0;
    return strstr(detail, "File exists") != NULL ||
           strstr(detail, "Operation not permitted") != NULL ||
           strstr(detail, "Permission denied") != NULL ||
           strstr(detail, "not in table") != NULL;
}

size_t fp_sdwan_format_pf_rules(const fp_sdwan *state, const char *const *ext_ifs,
                                char *out, size_t cap) {
    if (!state || !ext_ifs || !out || !cap || !state->subnet || !state->subnet_bits || !state->ifname[0])
        return 0;
    char overlay[19];
    sdwan_cidr_text(overlay, state->subnet, state->subnet_bits);
    size_t used = 0;
    out[0] = '\0';
    for (unsigned i = 0; i < state->route_count && i < FP_SDWAN_MAX_ROUTES; ++i) {
        if (!ext_ifs[i] || !ext_ifs[i][0])
            continue;
        char dst[19];
        sdwan_cidr_text(dst, state->routes[i].network, state->routes[i].bits);
        int w = snprintf(out + used, cap - used,
                         "nat on %s from %s to %s -> (%s)\n", ext_ifs[i], overlay, dst, ext_ifs[i]);
        if (w <= 0 || (size_t)w >= cap - used) {
            out[used] = '\0';
            break;
        }
        used += (size_t)w;
    }
    for (unsigned i = 0; i < state->route_count && i < FP_SDWAN_MAX_ROUTES; ++i) {
        if (!ext_ifs[i] || !ext_ifs[i][0])
            continue;
        char dst[19];
        sdwan_cidr_text(dst, state->routes[i].network, state->routes[i].bits);
        int w = snprintf(out + used, cap - used,
                         "pass in quick on %s inet from %s to %s keep state\n"
                         "pass out quick on %s inet from (%s) to %s keep state\n",
                         state->ifname, overlay, dst, ext_ifs[i], ext_ifs[i], dst);
        if (w <= 0 || (size_t)w >= cap - used) {
            out[used] = '\0';
            break;
        }
        used += (size_t)w;
    }
    return used;
}

static int sdwan_has_local_routes(const fp_sdwan *state) {
    if (!state)
        return 0;
    for (unsigned i = 0; i < state->route_count; ++i) {
        if (state->routes[i].owner == FP_SDWAN_LOCAL &&
            (state->routes[i].bits < 32 || state->routes[i].network != state->address))
            return 1;
    }
    return 0;
}

#if (defined(__linux__) && !defined(__ANDROID__) && !defined(__OHOS__)) || defined(__APPLE__)
#include <ifaddrs.h>
#include <net/if.h>

static void sdwan_ipv4_text(char text[16], uint32_t address) {
    snprintf(text, 16, "%u.%u.%u.%u", (unsigned)(address >> 24),
             (unsigned)((address >> 16) & 255), (unsigned)((address >> 8) & 255),
             (unsigned)(address & 255));
}

static int sdwan_dns_lpm_route(const fp_sdwan *state) {
    if (!state || !state->dns)
        return -1;
    for (unsigned i = 0; i < state->route_count; ++i) {
        if ((state->dns & prefix_mask(state->routes[i].bits)) == state->routes[i].network)
            return (int)i;
    }
    return -1;
}

static unsigned posix_mask_bits(uint32_t mask) {
    unsigned bits = 0;
    while (mask & UINT32_C(0x80000000)) {
        ++bits;
        mask <<= 1;
    }
    return mask ? 0 : bits;
}

#if !defined(FASTP2P_IOS)
static int posix_ip_is_local_self(uint32_t ip, const char *skip_if) {
    struct ifaddrs *ifap = NULL;
    if (!ip || getifaddrs(&ifap) != 0 || !ifap)
        return 0;
    int found = 0;
    for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET)
            continue;
        if (!(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK))
            continue;
        if (skip_if && *skip_if && ifa->ifa_name && !strcmp(ifa->ifa_name, skip_if))
            continue;
        uint32_t addr = ntohl(((const struct sockaddr_in *)ifa->ifa_addr)->sin_addr.s_addr);
        if (addr == ip) {
            found = 1;
            break;
        }
    }
    freeifaddrs(ifap);
    return found;
}
#endif

typedef struct {
    uint32_t addr;
    uint32_t mask;
    unsigned bits;
} posix_lan_if;

static unsigned posix_lan_snapshot(posix_lan_if *out, unsigned cap, const char *skip_if) {
    struct ifaddrs *ifap = NULL;
    if (!out || !cap || getifaddrs(&ifap) != 0 || !ifap)
        return 0u;
    unsigned n = 0u;
    for (struct ifaddrs *ifa = ifap; ifa && n < cap; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET)
            continue;
        if (!(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK))
            continue;
        if (skip_if && *skip_if && ifa->ifa_name && !strcmp(ifa->ifa_name, skip_if))
            continue;
        out[n].addr = ntohl(((const struct sockaddr_in *)ifa->ifa_addr)->sin_addr.s_addr);
        out[n].mask = 0u;
        out[n].bits = 0u;
        if (ifa->ifa_netmask && ifa->ifa_netmask->sa_family == AF_INET) {
            out[n].mask = ntohl(((const struct sockaddr_in *)ifa->ifa_netmask)->sin_addr.s_addr);
            out[n].bits = posix_mask_bits(out[n].mask);
        }
        ++n;
    }
    freeifaddrs(ifap);
    return n;
}

static int posix_lan_matches(const posix_lan_if *ifs, unsigned count, uint32_t network,
                             unsigned bits) {
    for (unsigned i = 0; i < count; ++i) {
        if (bits == 32u && ifs[i].addr == network)
            return 1;
        if (ifs[i].bits > 0u && ifs[i].bits == bits && (ifs[i].addr & ifs[i].mask) == network)
            return 1;
    }
    return 0;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((unused))
#endif
static int posix_route_on_local_lan(uint32_t network, unsigned bits, const char *skip_if) {
    posix_lan_if ifs[64];
    unsigned n = posix_lan_snapshot(ifs, 64u, skip_if);
    return posix_lan_matches(ifs, n, network, bits);
}
#endif

#if defined(__linux__) && !defined(__ANDROID__) && !defined(__OHOS__)
#include <errno.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <spawn.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define TUN_NAME "fastp2p0"
extern char **environ;

static const char *find_tool(const char *const *paths, size_t count) {
    for (size_t i = 0; i < count; ++i)
        if (!access(paths[i], X_OK))
            return paths[i];
    return NULL;
}

static const char *ip_command(void) {
    static const char *const paths[] = {"/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"};
    return find_tool(paths, sizeof(paths) / sizeof(paths[0]));
}

static const char *nft_command(void) {
    static const char *const paths[] = {"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"};
    return find_tool(paths, sizeof(paths) / sizeof(paths[0]));
}

static const char *iptables_command(void) {
    static const char *const paths[] = {"/usr/sbin/iptables", "/sbin/iptables", "/usr/bin/iptables", "/bin/iptables"};
    return find_tool(paths, sizeof(paths) / sizeof(paths[0]));
}

static const char *resolvectl_command(void) {
    static const char *const paths[] = {"/usr/bin/resolvectl", "/bin/resolvectl"};
    return find_tool(paths, sizeof(paths) / sizeof(paths[0]));
}

#define FP_RESOLV_TAG "# fastp2p-sdwan"

static int linux_write_resolv_conf(const char *out, size_t out_len) {
    struct stat st;
    if (!lstat("/etc/resolv.conf", &st) && S_ISREG(st.st_mode) && st.st_nlink == 1) {
        char tmp[64];
        snprintf(tmp, sizeof(tmp), "/etc/.resolv.conf.fastp2p.%ld", (long)getpid());
        int tfd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
                       st.st_mode & 0777);
        if (tfd >= 0) {
            size_t off = 0;
            int ok = 1;
            while (off < out_len) {
                ssize_t w = write(tfd, out + off, out_len - off);
                if (w < 0 && errno == EINTR)
                    continue;
                if (w <= 0) {
                    ok = 0;
                    break;
                }
                off += (size_t)w;
            }
            if (ok && fchmod(tfd, st.st_mode & 0777))
                ok = 0;
            if (close(tfd))
                ok = 0;
            if (ok && !rename(tmp, "/etc/resolv.conf"))
                return 0;
            (void)unlink(tmp);
        }
    }
    int wfd = open("/etc/resolv.conf", O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    if (wfd < 0)
        return -1;
    size_t off = 0;
    while (off < out_len) {
        ssize_t w = write(wfd, out + off, out_len - off);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0) {
            close(wfd);
            return -1;
        }
        off += (size_t)w;
    }
    if (ftruncate(wfd, (off_t)out_len)) {
        close(wfd);
        return -1;
    }
    close(wfd);
    return 0;
}

static void linux_resolv_conf_clean(void) {
    int fd = open("/etc/resolv.conf", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return;
    char buf[16384];
    size_t used = 0;
    int read_err = 0;
    while (used + 1 < sizeof(buf)) {
        ssize_t n = read(fd, buf + used, sizeof(buf) - 1 - used);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            read_err = 1;
            break;
        }
        if (n == 0)
            break;
        used += (size_t)n;
    }
    if (!read_err && used + 1 >= sizeof(buf)) {
        char extra;
        ssize_t more;
        do {
            more = read(fd, &extra, 1);
        } while (more < 0 && errno == EINTR);
        if (more != 0)
            read_err = 1;
    }
    close(fd);
    if (read_err)
        return;
    buf[used] = '\0';
    if (!strstr(buf, FP_RESOLV_TAG))
        return;
    char out[16384];
    size_t out_len = 0;
    const char *p = buf;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p + 1) : strlen(p);
        int tagged = 0;
        if (len >= sizeof(FP_RESOLV_TAG) - 1) {
            for (size_t k = 0; k + sizeof(FP_RESOLV_TAG) - 1 <= len; ++k) {
                if (!memcmp(p + k, FP_RESOLV_TAG, sizeof(FP_RESOLV_TAG) - 1)) {
                    tagged = 1;
                    break;
                }
            }
        }
        if (!tagged) {
            if (out_len + len >= sizeof(out))
                return;
            memcpy(out + out_len, p, len);
            out_len += len;
        }
        p += len;
    }
    (void)linux_write_resolv_conf(out, out_len);
}

static int linux_resolv_conf_append_backup(const char *dns_ip) {
    int fd = open("/etc/resolv.conf", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    char buf[15360];
    size_t used = 0;
    int read_err = 0;
    while (used + 1 < sizeof(buf)) {
        ssize_t n = read(fd, buf + used, sizeof(buf) - 1 - used);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            read_err = 1;
            break;
        }
        if (n == 0)
            break;
        used += (size_t)n;
    }
    if (!read_err && used + 1 >= sizeof(buf)) {
        char extra;
        ssize_t more;
        do {
            more = read(fd, &extra, 1);
        } while (more < 0 && errno == EINTR);
        if (more != 0)
            read_err = 1;
    }
    close(fd);
    if (read_err)
        return -1;
    buf[used] = '\0';
    char out[16384];
    size_t out_len = 0;
    unsigned existing_ns = 0;
    const char *p = buf;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p + 1) : strlen(p);
        int tagged = 0;
        for (size_t k = 0; k + sizeof(FP_RESOLV_TAG) - 1 <= len; ++k) {
            if (!memcmp(p + k, FP_RESOLV_TAG, sizeof(FP_RESOLV_TAG) - 1)) {
                tagged = 1;
                break;
            }
        }
        if (!tagged) {
            const char *s = p;
            const char *end = p + len;
            while (s < end && (*s == ' ' || *s == '\t'))
                ++s;
            if ((size_t)(end - s) > 11 && !memcmp(s, "nameserver", 10) &&
                (s[10] == ' ' || s[10] == '\t'))
                ++existing_ns;
            if (out_len + len >= sizeof(out) - 96)
                return -1;
            memcpy(out + out_len, p, len);
            out_len += len;
        }
        p += len;
    }
    if (!existing_ns)
        return -1;
    if (out_len > 0 && out[out_len - 1] != '\n')
        out[out_len++] = '\n';
    int n = snprintf(out + out_len, sizeof(out) - out_len, "nameserver %s %s\n", dns_ip, FP_RESOLV_TAG);
    if (n <= 0 || (size_t)n >= sizeof(out) - out_len)
        return -1;
    out_len += (size_t)n;
    return linux_write_resolv_conf(out, out_len);
}

static int run_cmd_capture(const char *path, char *const *arguments, char *err, size_t err_len) {
    if (err && err_len)
        err[0] = '\0';
    int pipefd[2] = {-1, -1};
    posix_spawn_file_actions_t actions;
    int have_pipe = (pipe(pipefd) == 0);
    if (have_pipe) {
        (void)fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
        (void)fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);
        posix_spawn_file_actions_init(&actions);
        posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDERR_FILENO);
        posix_spawn_file_actions_addclose(&actions, pipefd[0]);
        posix_spawn_file_actions_addclose(&actions, pipefd[1]);
    }
    pid_t process;
    int rc = posix_spawn(&process, path, have_pipe ? &actions : NULL, NULL, arguments, environ);
    if (have_pipe) {
        posix_spawn_file_actions_destroy(&actions);
        close(pipefd[1]);
    }
    if (rc) {
        if (have_pipe)
            close(pipefd[0]);
        if (err && err_len)
            snprintf(err, err_len, "spawn %s failed (errno=%d)", path, rc);
        return -1;
    }
    char buf[120] = "";
    if (have_pipe) {
        size_t used = 0;
        while (used + 1 < sizeof(buf)) {
            ssize_t n = read(pipefd[0], buf + used, sizeof(buf) - 1 - used);
            if (n <= 0)
                break;
            used += (size_t)n;
        }
        buf[used] = '\0';
        close(pipefd[0]);
        for (size_t i = 0; i < used; ++i)
            if (buf[i] == '\n' || buf[i] == '\r') {
                buf[i] = '\0';
                break;
            }
    }
    int status;
    while (waitpid(process, &status, 0) < 0)
        if (errno != EINTR)
            return -1;
    if (!WIFEXITED(status) || WEXITSTATUS(status)) {
        int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        if (err && err_len) {
            if (buf[0])
                snprintf(err, err_len, "exit %d: %s", code, buf);
            else
                snprintf(err, err_len, "exit %d", code);
        }
        return -1;
    }
    return 0;
}

static int run_cmd_stdin(const char *path, char *const *arguments, const char *input,
                         size_t input_len) {
    int in_pipe[2] = {-1, -1};
    if (pipe(in_pipe) != 0)
        return -1;
    (void)fcntl(in_pipe[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(in_pipe[1], F_SETFD, FD_CLOEXEC);
    int devnull = open("/dev/null", O_WRONLY | O_CLOEXEC);
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, in_pipe[0], STDIN_FILENO);
    posix_spawn_file_actions_addclose(&actions, in_pipe[0]);
    posix_spawn_file_actions_addclose(&actions, in_pipe[1]);
    if (devnull >= 0) {
        posix_spawn_file_actions_adddup2(&actions, devnull, STDOUT_FILENO);
        posix_spawn_file_actions_adddup2(&actions, devnull, STDERR_FILENO);
        posix_spawn_file_actions_addclose(&actions, devnull);
    }
    pid_t process;
    int rc = posix_spawn(&process, path, &actions, NULL, arguments, environ);
    posix_spawn_file_actions_destroy(&actions);
    close(in_pipe[0]);
    if (devnull >= 0)
        close(devnull);
    if (rc) {
        close(in_pipe[1]);
        return -1;
    }
    size_t off = 0u;
    int write_err = 0;
    while (off < input_len) {
        ssize_t n = write(in_pipe[1], input + off, input_len - off);
        if (n > 0) {
            off += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            write_err = 1;
            break;
        }
    }
    close(in_pipe[1]);
    int status;
    while (waitpid(process, &status, 0) < 0)
        if (errno != EINTR)
            return -1;
    return (!write_err && WIFEXITED(status) && !WEXITSTATUS(status)) ? 0 : -1;
}

static int run_cmd_stdout(const char *path, char *const *arguments, char *out, size_t out_len) {
    if (out && out_len)
        out[0] = '\0';
    int pipefd[2] = {-1, -1};
    posix_spawn_file_actions_t actions;
    if (pipe(pipefd))
        return -1;
    (void)fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO);
    posix_spawn_file_actions_addclose(&actions, pipefd[0]);
    posix_spawn_file_actions_addclose(&actions, pipefd[1]);
    pid_t process;
    int rc = posix_spawn(&process, path, &actions, NULL, arguments, environ);
    posix_spawn_file_actions_destroy(&actions);
    close(pipefd[1]);
    if (rc) {
        close(pipefd[0]);
        return -1;
    }
    if (out && out_len > 1) {
        size_t used = 0;
        while (used + 1 < out_len) {
            ssize_t n = read(pipefd[0], out + used, out_len - 1 - used);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                break;
            used += (size_t)n;
        }
        out[used] = '\0';
    }
    close(pipefd[0]);
    int status;
    while (waitpid(process, &status, 0) < 0)
        if (errno != EINTR)
            return -1;
    return WIFEXITED(status) && !WEXITSTATUS(status) ? 0 : -1;
}

static void linux_nft_clean_tagged(const char *nft, const char *family, const char *table,
                                   const char *chain, const char *tag) {
    char cmd[128];
    size_t cap = 32768;
    char *buf = malloc(cap);
    if (!buf)
        return;
    snprintf(cmd, sizeof(cmd), "list chain %s %s %s", family, table, chain);
    char *argv[] = {"nft", "-a", cmd, NULL};
    if (run_cmd_stdout(nft, argv, buf, cap)) {
        free(buf);
        return;
    }
    const char *p = buf;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        char line[512];
        if (len < sizeof(line)) {
            memcpy(line, p, len);
            line[len] = '\0';
            if (strstr(line, tag)) {
                const char *h = strstr(line, "# handle ");
                if (h) {
                    char *end = NULL;
                    unsigned long handle = strtoul(h + 9, &end, 10);
                    if (end && end != h + 9 && handle > 0) {
                        char del[160];
                        snprintf(del, sizeof(del), "delete rule %s %s %s handle %lu",
                                 family, table, chain, handle);
                        char *dargv[] = {"nft", del, NULL};
                        (void)run_cmd_capture(nft, dargv, NULL, 0);
                    }
                }
            }
        }
        p += nl ? len + 1 : len;
    }
    free(buf);
}

static int linux_fw4_host(void) {
    return !access("/sbin/fw4", X_OK) || !access("/usr/sbin/fw4", X_OK) ||
           !access("/usr/bin/fw4", X_OK);
}

static int linux_fw4_state_stamp(uint64_t *stamp_out) {
    struct stat st;
    if (stat("/var/run/fw4.state", &st) == 0 || stat("/tmp/run/fw4.state", &st) == 0) {
        if (stamp_out) {
            uint64_t ns = (uint64_t)st.st_mtime * UINT64_C(1000000000);
#if defined(__linux__)
            ns += (uint64_t)st.st_mtim.tv_nsec;
#endif
            uint64_t mix = ((uint64_t)st.st_ino * UINT64_C(0x9e3779b97f4a7c15)) ^
                           ((uint64_t)st.st_size * UINT64_C(0xbf58476d1ce4e5b9));
            *stamp_out = ns ^ mix;
        }
        return 1;
    }
    return 0;
}

static int linux_nft_chain_has_tag(const char *nft, const char *family, const char *table,
                                   const char *chain, const char *tag, int *exists_out) {
    if (exists_out)
        *exists_out = 0;
    char cmd[128];
    size_t cap = 32768;
    char *buf = malloc(cap);
    if (!buf)
        return 0;
    snprintf(cmd, sizeof(cmd), "list chain %s %s %s", family, table, chain);
    char *argv[] = {"nft", cmd, NULL};
    int rc = run_cmd_stdout(nft, argv, buf, cap);
    if (rc) {
        free(buf);
        return 0;
    }
    if (exists_out)
        *exists_out = 1;
    int found = strstr(buf, tag) != NULL;
    free(buf);
    return found;
}

static int linux_fw4_ensure(fp_sdwan *state, int check_existing, int *ok_out) {
    if (ok_out)
        *ok_out = 0;
    const char *nft = nft_command();
    if (!nft)
        return 0;
    int in_exists = 0, fwd_exists = 0;
    int in_ok = linux_nft_chain_has_tag(nft, "inet", "fw4", "input", "fastp2p_sdwan", &in_exists);
    if (!in_exists && !linux_fw4_host())
        return 0;
    int fwd_ok = linux_nft_chain_has_tag(nft, "inet", "fw4", "forward", "fastp2p_sdwan", &fwd_exists);
    if (!in_exists && !fwd_exists)
        return 0;
    if (check_existing && (!in_exists || in_ok) && (!fwd_exists || fwd_ok)) {
        if (ok_out)
            *ok_out = 1;
        return 0;
    }
    int changed = 0;
    int ok = 1;
    if (in_exists && (!check_existing || !in_ok)) {
        linux_nft_clean_tagged(nft, "inet", "fw4", "input", "fastp2p_sdwan");
        char *r_in[] = {"nft", "insert rule inet fw4 input iifname \"" TUN_NAME "\" accept comment \"fastp2p_sdwan\"", NULL};
        if (!run_cmd_capture(nft, r_in, NULL, 0)) {
            state->fw4_applied = 1;
            changed = 1;
        } else {
            ok = 0;
        }
    }
    if (fwd_exists && (!check_existing || !fwd_ok)) {
        linux_nft_clean_tagged(nft, "inet", "fw4", "forward", "fastp2p_sdwan");
        char *r_fi[] = {"nft", "insert rule inet fw4 forward iifname \"" TUN_NAME "\" accept comment \"fastp2p_sdwan\"", NULL};
        char *r_fo[] = {"nft", "insert rule inet fw4 forward oifname \"" TUN_NAME "\" accept comment \"fastp2p_sdwan\"", NULL};
        if (!run_cmd_capture(nft, r_fi, NULL, 0) && !run_cmd_capture(nft, r_fo, NULL, 0)) {
            state->fw4_applied = 1;
            changed = 1;
        } else {
            ok = 0;
        }
    }
    {
        char cmd[128];
        size_t cap = 32768;
        char *buf = malloc(cap);
        if (buf) {
            snprintf(cmd, sizeof(cmd), "list chain inet fw4 output");
            char *argv[] = {"nft", cmd, NULL};
            if (!run_cmd_stdout(nft, argv, buf, cap) &&
                (strstr(buf, "policy drop") || strstr(buf, "handle_reject")) &&
                !strstr(buf, "fastp2p_sdwan")) {
                char *r_out[] = {"nft", "insert rule inet fw4 output oifname \"" TUN_NAME "\" accept comment \"fastp2p_sdwan\"", NULL};
                if (!run_cmd_capture(nft, r_out, NULL, 0)) {
                    state->fw4_applied = 1;
                    changed = 1;
                } else {
                    ok = 0;
                }
            }
            free(buf);
        }
    }
    if (ok_out)
        *ok_out = ok;
    return changed;
}

static void linux_fw4_clean(fp_sdwan *state) {
    if (!state || !state->fw4_applied)
        return;
    const char *nft = nft_command();
    if (nft) {
        linux_nft_clean_tagged(nft, "inet", "fw4", "input", "fastp2p_sdwan");
        linux_nft_clean_tagged(nft, "inet", "fw4", "forward", "fastp2p_sdwan");
        linux_nft_clean_tagged(nft, "inet", "fw4", "output", "fastp2p_sdwan");
    }
    state->fw4_applied = 0;
}

static void linux_nft_ensure_forward_drop_accept(fp_sdwan *state, const char *nft) {
    static const char *const fams[2] = {"inet", "ip"};
    for (int f = 0; f < 2; ++f) {
        linux_nft_clean_tagged(nft, fams[f], "filter", "forward", "fastp2p_sdwan");
        char cmd[128], buf[8192];
        snprintf(cmd, sizeof(cmd), "list chain %s filter forward", fams[f]);
        char *argv[] = {"nft", cmd, NULL};
        if (run_cmd_stdout(nft, argv, buf, sizeof(buf)))
            continue;
        if (!strstr(buf, "policy drop"))
            continue;
        char r1[192], r2[192];
        snprintf(r1, sizeof(r1),
                 "insert rule %s filter forward iifname \"" TUN_NAME "\" accept comment \"fastp2p_sdwan\"",
                 fams[f]);
        snprintf(r2, sizeof(r2),
                 "insert rule %s filter forward oifname \"" TUN_NAME "\" accept comment \"fastp2p_sdwan\"",
                 fams[f]);
        char *a1[] = {"nft", r1, NULL};
        char *a2[] = {"nft", r2, NULL};
        if (run_cmd_capture(nft, a1, NULL, 0) || run_cmd_capture(nft, a2, NULL, 0)) {
            if (!state->nat_warning[0])
                snprintf(state->nat_warning, sizeof(state->nat_warning),
                         "SD-WAN forward chain %s filter has policy drop and could not be updated",
                         fams[f]);
        }
    }
}

static void linux_cleanup_nat(fp_sdwan *state);

static void linux_enable_forwarding_and_nat(fp_sdwan *state) {
    int fd = open("/proc/sys/net/ipv4/ip_forward", O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        (void)write(fd, "1\n", 2);
        close(fd);
    }
    char last_err[112] = "";
    const char *ipt = iptables_command();
    if (ipt) {
        char *c1[] = {"iptables", "-w", "5", "-N", "FASTP2P_SDWAN_FWD", NULL};
        char *f1[] = {"iptables", "-w", "5", "-F", "FASTP2P_SDWAN_FWD", NULL};
        char *a1[] = {"iptables", "-w", "5", "-A", "FASTP2P_SDWAN_FWD", "-i", TUN_NAME, "-j", "ACCEPT", NULL};
        char *a2[] = {"iptables", "-w", "5", "-A", "FASTP2P_SDWAN_FWD", "-o", TUN_NAME, "-j", "ACCEPT", NULL};
        char *j1c[] = {"iptables", "-w", "5", "-C", "FORWARD", "-j", "FASTP2P_SDWAN_FWD", NULL};
        char *j1a[] = {"iptables", "-w", "5", "-I", "FORWARD", "-j", "FASTP2P_SDWAN_FWD", NULL};
        char *c2[] = {"iptables", "-w", "5", "-t", "nat", "-N", "FASTP2P_SDWAN_NAT", NULL};
        char *f2[] = {"iptables", "-w", "5", "-t", "nat", "-F", "FASTP2P_SDWAN_NAT", NULL};
        char *a3[] = {"iptables", "-w", "5", "-t", "nat", "-A", "FASTP2P_SDWAN_NAT", "-i", TUN_NAME, "!", "-o", TUN_NAME, "-j", "MASQUERADE", NULL};
        char *j2c[] = {"iptables", "-w", "5", "-t", "nat", "-C", "POSTROUTING", "-j", "FASTP2P_SDWAN_NAT", NULL};
        char *j2a[] = {"iptables", "-w", "5", "-t", "nat", "-I", "POSTROUTING", "-j", "FASTP2P_SDWAN_NAT", NULL};
        (void)run_cmd_capture(ipt, c1, NULL, 0);
        (void)run_cmd_capture(ipt, f1, NULL, 0);
        int fwd_ok = !run_cmd_capture(ipt, a1, last_err, sizeof(last_err)) &&
                     !run_cmd_capture(ipt, a2, last_err, sizeof(last_err));
        if (fwd_ok && run_cmd_capture(ipt, j1c, NULL, 0))
            fwd_ok = !run_cmd_capture(ipt, j1a, last_err, sizeof(last_err));
        (void)run_cmd_capture(ipt, c2, NULL, 0);
        (void)run_cmd_capture(ipt, f2, NULL, 0);
        if (fwd_ok && !run_cmd_capture(ipt, a3, last_err, sizeof(last_err))) {
            if (run_cmd_capture(ipt, j2c, NULL, 0))
                (void)run_cmd_capture(ipt, j2a, last_err, sizeof(last_err));
            state->nat_backend = 2;
            return;
        }
        state->nat_backend = 2;
        linux_cleanup_nat(state);
    }
    const char *nft = nft_command();
    if (nft) {
        char *del1[] = {"nft", "delete table inet fastp2p_sdwan", NULL};
        char *del2[] = {"nft", "delete table ip fastp2p_sdwan_nat", NULL};
        (void)run_cmd_capture(nft, del1, NULL, 0);
        (void)run_cmd_capture(nft, del2, NULL, 0);
        const char *rules[] = {
            "add table inet fastp2p_sdwan",
            "add chain inet fastp2p_sdwan forward { type filter hook forward priority -10; policy accept; }",
            "flush chain inet fastp2p_sdwan forward",
            "add rule inet fastp2p_sdwan forward iifname \"" TUN_NAME "\" accept",
            "add rule inet fastp2p_sdwan forward oifname \"" TUN_NAME "\" accept",
            "add table ip fastp2p_sdwan_nat",
            "add chain ip fastp2p_sdwan_nat postrouting { type nat hook postrouting priority srcnat; policy accept; }",
            "flush chain ip fastp2p_sdwan_nat postrouting",
            "add rule ip fastp2p_sdwan_nat postrouting iifname \"" TUN_NAME "\" oifname != \"" TUN_NAME "\" masquerade",
        };
        int ok = 1;
        for (size_t i = 0; i < sizeof(rules) / sizeof(rules[0]); ++i) {
            char *argv[] = {"nft", (char *)rules[i], NULL};
            if (run_cmd_capture(nft, argv, last_err, sizeof(last_err))) {
                ok = 0;
                break;
            }
        }
        if (ok) {
            linux_nft_ensure_forward_drop_accept(state, nft);
            state->nat_backend = 1;
            return;
        }
        (void)run_cmd_capture(nft, del1, NULL, 0);
        (void)run_cmd_capture(nft, del2, NULL, 0);
    }
    if (!ipt && !nft)
        snprintf(state->nat_warning, sizeof(state->nat_warning),
                 "SD-WAN LocalRoutes NAT disabled: neither iptables nor nft found");
    else
        snprintf(state->nat_warning, sizeof(state->nat_warning),
                 "SD-WAN LocalRoutes NAT setup failed (%s)", last_err[0] ? last_err : "unknown");
}

static void linux_cleanup_nat(fp_sdwan *state) {
    if (!state || !state->nat_backend)
        return;
    if (state->nat_backend == 1) {
        const char *nft = nft_command();
        if (nft) {
            linux_nft_clean_tagged(nft, "inet", "filter", "forward", "fastp2p_sdwan");
            linux_nft_clean_tagged(nft, "ip", "filter", "forward", "fastp2p_sdwan");
            char *del1[] = {"nft", "delete table inet fastp2p_sdwan", NULL};
            char *del2[] = {"nft", "delete table ip fastp2p_sdwan_nat", NULL};
            (void)run_cmd_capture(nft, del1, NULL, 0);
            (void)run_cmd_capture(nft, del2, NULL, 0);
        }
    } else if (state->nat_backend == 2) {
        const char *ipt = iptables_command();
        if (ipt) {
            char *d1[] = {"iptables", "-w", "5", "-D", "FORWARD", "-j", "FASTP2P_SDWAN_FWD", NULL};
            char *f1[] = {"iptables", "-w", "5", "-F", "FASTP2P_SDWAN_FWD", NULL};
            char *x1[] = {"iptables", "-w", "5", "-X", "FASTP2P_SDWAN_FWD", NULL};
            char *d2[] = {"iptables", "-w", "5", "-t", "nat", "-D", "POSTROUTING", "-j", "FASTP2P_SDWAN_NAT", NULL};
            char *f2[] = {"iptables", "-w", "5", "-t", "nat", "-F", "FASTP2P_SDWAN_NAT", NULL};
            char *x2[] = {"iptables", "-w", "5", "-t", "nat", "-X", "FASTP2P_SDWAN_NAT", NULL};
            (void)run_cmd_capture(ipt, d1, NULL, 0);
            (void)run_cmd_capture(ipt, f1, NULL, 0);
            (void)run_cmd_capture(ipt, x1, NULL, 0);
            (void)run_cmd_capture(ipt, d2, NULL, 0);
            (void)run_cmd_capture(ipt, f2, NULL, 0);
            (void)run_cmd_capture(ipt, x2, NULL, 0);
        }
    }
    state->nat_backend = 0;
}

static int open_tun(const char *name) {
    int fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return -1;
    struct ifreq request = {0};
    request.ifr_flags = (short)(IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL);
    if (name)
        strcpy(request.ifr_name, name);
    if (ioctl(fd, TUNSETIFF, &request)) {
        close(fd);
        return -1;
    }
    return fd;
}

const char *fp_sdwan_check(void) {
    if (!ip_command())
        return "SD-WAN requires iproute2 (ip)";
    if (access("/dev/net/tun", R_OK | W_OK))
        return "SD-WAN requires /dev/net/tun and the Linux TUN driver";
    int fd = open_tun(NULL);
    if (fd < 0)
        return "SD-WAN cannot create a TUN interface; check the kernel driver and CAP_NET_ADMIN";
    close(fd);
    return NULL;
}

const char *fp_sdwan_check_capability(void) {
    return fp_sdwan_check();
}

static void cidr(char text[19], uint32_t address, unsigned bits) {
    snprintf(text, 19, "%u.%u.%u.%u/%u", (unsigned)(address >> 24),
             (unsigned)((address >> 16) & 255), (unsigned)((address >> 8) & 255),
             (unsigned)(address & 255), bits);
}

const char *fp_sdwan_start(fp_sdwan *state) {
    state->error[0] = '\0';
    state->nat_warning[0] = '\0';
    state->permanent_error = 0;
    state->dns_applied = 0;
    state->dns_backend = 0;
    state->dns_down_at = 0;
    state->dns_retry_at = 0;
    state->route_heal_at = 0;
    memset(state->route_skipped, 0, sizeof(state->route_skipped));
    memset(state->route_cache_valid, 0, sizeof(state->route_cache_valid));
    if (state->dns)
        state->dns_skipped_local = 0;
    linux_resolv_conf_clean();
    const char *ip = ip_command();
    if (!ip) {
        state->permanent_error = 1;
        return "SD-WAN requires iproute2 (ip)";
    }
    state->fd = open_tun(TUN_NAME);
    if (state->fd < 0) {
        int saved = errno;
        if (saved == EPERM || saved == EACCES || saved == ENOENT)
            state->permanent_error = 1;
        snprintf(state->error, sizeof(state->error),
                 "SD-WAN cannot create %s (errno=%d: %s)", TUN_NAME, saved, strerror(saved));
        return state->error;
    }
    snprintf(state->ifname, sizeof(state->ifname), "%s", TUN_NAME);
    char address[19], mtu[8], detail[112];
    cidr(address, state->address, 32);
    snprintf(mtu, sizeof(mtu), "%u", FP_SDWAN_MTU);
    char *link[] = {"ip", "link", "set", "dev", TUN_NAME, "mtu", mtu, "up", NULL};
    char *assign[] = {"ip", "-4", "address", "replace", address, "dev", TUN_NAME, NULL};
    if (run_cmd_capture(ip, link, detail, sizeof(detail)) ||
        run_cmd_capture(ip, assign, detail, sizeof(detail))) {
        fp_sdwan_stop(state);
        snprintf(state->error, sizeof(state->error),
                 "SD-WAN could not configure %s (%s)", TUN_NAME, detail[0] ? detail : "ip failed");
        return state->error;
    }
    char metric_txt[16];
    snprintf(metric_txt, sizeof(metric_txt), "%u", FP_SDWAN_SHARED_METRIC_LINUX);
    int dns_lpm = sdwan_dns_lpm_route(state);
    posix_lan_if lan_ifs[64];
    unsigned lan_n = posix_lan_snapshot(lan_ifs, 64u, TUN_NAME);
    uint32_t smask = state->subnet_bits ? prefix_mask(state->subnet_bits) : 0u;
    size_t bcap = (size_t)state->route_count * 96u + 64u;
    char *batch = malloc(bcap);
    size_t blen = 0u;
    unsigned pending_routes = 0u;
    for (unsigned i = 0; i < state->route_count; ++i) {
        const fp_sdwan_route *route = &state->routes[i];
        if (route->owner < 0)
            continue;
        cidr(address, route->network, route->bits);
        if (posix_lan_matches(lan_ifs, lan_n, route->network, route->bits)) {
            if (i < FP_SDWAN_MAX_ROUTES)
                state->route_skipped[i] = 1;
            if (route->bits == 32u && (route->network & smask) == state->subnet)
                state->vnet_host_valid = 0;
            if ((int)i == dns_lpm)
                state->dns_skipped_local = 1;
            snprintf(state->nat_warning, sizeof(state->nat_warning),
                     "SD-WAN skipped peer route %s (already on local LAN)", address);
            continue;
        }
        if (i < FP_SDWAN_MAX_ROUTES && state->route_lan_bypass[i])
            continue;
        ++pending_routes;
        if (batch && blen < bcap) {
            int n = route->shared
                        ? snprintf(batch + blen, bcap - blen,
                                   "route replace %s dev %s proto static metric %s\n",
                                   address, TUN_NAME, metric_txt)
                        : snprintf(batch + blen, bcap - blen,
                                   "route add %s dev %s proto static\n",
                                   address, TUN_NAME);
            if (n > 0 && (size_t)n < bcap - blen)
                blen += (size_t)n;
            else
                blen = bcap;
        }
    }
    int batch_ok = 0;
    if (pending_routes == 0u) {
        batch_ok = 1;
    } else if (batch && blen > 0u && blen < bcap) {
        char *bargv[] = {"ip", "-4", "-batch", "-", NULL};
        if (!run_cmd_stdin(ip, bargv, batch, blen))
            batch_ok = 1;
        else {
            char *flush[] = {"ip", "-4", "route", "flush", "dev", TUN_NAME, "proto", "static", NULL};
            (void)run_cmd_capture(ip, flush, NULL, 0);
        }
    }
    free(batch);
    if (!batch_ok) {
        for (unsigned i = 0; i < state->route_count; ++i) {
            const fp_sdwan_route *route = &state->routes[i];
            if (route->owner < 0)
                continue;
            if (i < FP_SDWAN_MAX_ROUTES && (state->route_skipped[i] || state->route_lan_bypass[i]))
                continue;
            cidr(address, route->network, route->bits);
            int rc = 0;
            if (route->shared) {
                char *rep[] = {"ip", "-4", "route", "replace", address, "dev", TUN_NAME,
                               "proto", "static", "metric", metric_txt, NULL};
                rc = run_cmd_capture(ip, rep, detail, sizeof(detail));
            } else {
                char *add[] = {"ip", "-4", "route", "add", address, "dev", TUN_NAME, "proto", "static", NULL};
                rc = run_cmd_capture(ip, add, detail, sizeof(detail));
            }
            if (rc) {
                fp_sdwan_stop(state);
                if (fp_sdwan_is_permanent_route_error(detail))
                    state->permanent_error = 1;
                snprintf(state->error, sizeof(state->error),
                         "SD-WAN route add %s failed (%s)", address, detail[0] ? detail : "conflict");
                return state->error;
            }
        }
    }
    if (sdwan_has_local_routes(state))
        linux_enable_forwarding_and_nat(state);
    uint64_t fw4_stamp = 0;
    int fw4_has_stamp = linux_fw4_state_stamp(&fw4_stamp);
    int fw4_ok = 0;
    (void)linux_fw4_ensure(state, 0, &fw4_ok);
    state->fw4_state_mtime = fw4_stamp;
    state->fw4_mtime_valid = (unsigned char)(fw4_ok && fw4_has_stamp);
    state->fw4_heal_tick = 0;
    return NULL;
}

int fp_sdwan_set_dns(fp_sdwan *state, int enable) {
    if (!state)
        return -1;
    if (!enable) {
        if (state->dns_backend == 1) {
            const char *rctl = resolvectl_command();
            if (rctl && state->ifname[0]) {
                char *rev[] = {"resolvectl", "revert", state->ifname, NULL};
                (void)run_cmd_capture(rctl, rev, NULL, 0);
            }
        } else if (state->dns_backend == 2) {
            linux_resolv_conf_clean();
        }
        state->dns_backend = 0;
        state->dns_applied = 0;
        return 0;
    }
    if (!fp_sdwan_active(state) || !state->dns || state->ignore_dns || state->dns_skipped_local)
        return 0;
    if (state->dns_applied)
        return 1;
    if (posix_ip_is_local_self(state->dns, state->ifname)) {
        state->dns_skipped_local = 1;
        return 0;
    }
    char ip_txt[16];
    sdwan_ipv4_text(ip_txt, state->dns);
    const char *rctl = resolvectl_command();
    if (rctl && state->ifname[0]) {
        char *cmd[] = {"resolvectl", "dns", state->ifname, ip_txt, NULL};
        if (!run_cmd_capture(rctl, cmd, NULL, 0)) {
            state->dns_backend = 1;
            state->dns_applied = 1;
            return 1;
        }
    }
    if (!linux_resolv_conf_append_backup(ip_txt)) {
        state->dns_backend = 2;
        state->dns_applied = 1;
        return 1;
    }
    return -1;
}

static int linux_tun_has_address(const char *ifname, uint32_t expected_ip) {
    struct ifaddrs *ifap = NULL;
    if (!ifname || !*ifname || !expected_ip || getifaddrs(&ifap) != 0 || !ifap)
        return 0;
    int found = 0;
    for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || strcmp(ifa->ifa_name, ifname))
            continue;
        if (!(ifa->ifa_flags & IFF_UP) || !ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET)
            continue;
        uint32_t addr = ntohl(((const struct sockaddr_in *)ifa->ifa_addr)->sin_addr.s_addr);
        if (addr == expected_ip) {
            found = 1;
            break;
        }
    }
    freeifaddrs(ifap);
    return found;
}

static int linux_sync_routes(fp_sdwan *state, int check_addr) {
    if (!state || state->fd < 0 || !state->ifname[0])
        return 0;
    int addr_ok = check_addr ? linux_tun_has_address(state->ifname, state->address) : 1;
    unsigned char present[FP_SDWAN_MAX_ROUTES] = {0};
    unsigned del_idx[FP_SDWAN_MAX_ROUTES];
    int del_metric[FP_SDWAN_MAX_ROUTES];
    unsigned del_count = 0;
    unsigned needed = 0, found = 0;
    unsigned peer_routes = 0;
    for (unsigned i = 0; i < state->route_count && i < FP_SDWAN_MAX_ROUTES; ++i) {
        if (state->routes[i].owner < 0)
            continue;
        ++peer_routes;
        if (!state->route_skipped[i] && !state->route_lan_bypass[i])
            ++needed;
    }
    if (peer_routes > 0) {
        FILE *fp = fopen("/proc/net/route", "re");
        if (!fp)
            return 0;
        char line[256];
        if (fgets(line, sizeof(line), fp)) {
            while (fgets(line, sizeof(line), fp)) {
                char ifn[32] = "";
                unsigned long dst_hex = 0, gw_hex = 0, flags = 0, mask_hex = 0;
                int ref = 0, use = 0, metric = 0;
                if (sscanf(line, "%31s %lx %lx %lx %d %d %d %lx",
                           ifn, &dst_hex, &gw_hex, &flags, &ref, &use, &metric, &mask_hex) != 8)
                    continue;
                if (!(flags & 1u) || strcmp(ifn, state->ifname))
                    continue;
                uint32_t net = ntohl((uint32_t)dst_hex);
                uint32_t mask = ntohl((uint32_t)mask_hex);
                unsigned mbits = posix_mask_bits(mask);
                if (!mbits && mask != 0)
                    continue;
                for (unsigned i = 0; i < state->route_count && i < FP_SDWAN_MAX_ROUTES; ++i) {
                    const fp_sdwan_route *route = &state->routes[i];
                    if (route->owner < 0 || route->bits != mbits || route->network != net)
                        continue;
                    int want = !state->route_skipped[i] && !state->route_lan_bypass[i];
                    int metric_ok = !route->shared || metric == (int)FP_SDWAN_SHARED_METRIC_LINUX;
                    if (want && metric_ok) {
                        if (!present[i]) {
                            present[i] = 1;
                            ++found;
                        }
                    } else if (del_count < FP_SDWAN_MAX_ROUTES) {
                        del_idx[del_count] = i;
                        del_metric[del_count] = metric;
                        ++del_count;
                    }
                }
            }
        }
        fclose(fp);
    }
    if (addr_ok && found == needed && !del_count)
        return 0;
    const char *ip = ip_command();
    if (!ip)
        return 0;
    char address[19], mtu[8], metric_txt[16];
    snprintf(metric_txt, sizeof(metric_txt), "%u", FP_SDWAN_SHARED_METRIC_LINUX);
    unsigned changed = 0;
    if (!addr_ok) {
        cidr(address, state->address, 32);
        snprintf(mtu, sizeof(mtu), "%u", FP_SDWAN_MTU);
        char *link[] = {"ip", "link", "set", "dev", state->ifname, "mtu", mtu, "up", NULL};
        char *assign[] = {"ip", "-4", "address", "replace", address, "dev", state->ifname, NULL};
        if (!run_cmd_capture(ip, link, NULL, 0) && !run_cmd_capture(ip, assign, NULL, 0))
            ++changed;
    }
    int dns_lpm = sdwan_dns_lpm_route(state);
    posix_lan_if lan_ifs[64];
    unsigned lan_n = posix_lan_snapshot(lan_ifs, 64u, state->ifname);
    uint32_t smask = state->subnet_bits ? prefix_mask(state->subnet_bits) : 0u;
    size_t bcap = ((size_t)del_count + (size_t)state->route_count) * 96u + 64u;
    char *batch = malloc(bcap);
    size_t blen = 0u;
    unsigned batch_ops = 0u;
    for (unsigned d = 0; d < del_count; ++d) {
        const fp_sdwan_route *route = &state->routes[del_idx[d]];
        cidr(address, route->network, route->bits);
        ++batch_ops;
        if (batch && blen < bcap) {
            int n = del_metric[d] > 0
                        ? snprintf(batch + blen, bcap - blen, "route del %s dev %s metric %d\n",
                                   address, state->ifname, del_metric[d])
                        : snprintf(batch + blen, bcap - blen, "route del %s dev %s\n",
                                   address, state->ifname);
            if (n > 0 && (size_t)n < bcap - blen)
                blen += (size_t)n;
            else
                blen = bcap;
        }
    }
    for (unsigned i = 0; i < state->route_count && i < FP_SDWAN_MAX_ROUTES; ++i) {
        const fp_sdwan_route *route = &state->routes[i];
        if (route->owner < 0 || state->route_skipped[i] || state->route_lan_bypass[i] || present[i])
            continue;
        if (posix_lan_matches(lan_ifs, lan_n, route->network, route->bits)) {
            if (!state->route_skipped[i]) {
                state->route_skipped[i] = 1;
                if (route->bits == 32u && (route->network & smask) == state->subnet)
                    state->vnet_host_valid = 0;
                memset(state->route_cache_valid, 0, sizeof(state->route_cache_valid));
            }
            if ((int)i == dns_lpm)
                state->dns_skipped_local = 1;
            continue;
        }
        cidr(address, route->network, route->bits);
        ++batch_ops;
        if (batch && blen < bcap) {
            int n = route->shared
                        ? snprintf(batch + blen, bcap - blen,
                                   "route replace %s dev %s proto static metric %s\n",
                                   address, state->ifname, metric_txt)
                        : snprintf(batch + blen, bcap - blen,
                                   "route replace %s dev %s proto static\n",
                                   address, state->ifname);
            if (n > 0 && (size_t)n < bcap - blen)
                blen += (size_t)n;
            else
                blen = bcap;
        }
    }
    int sync_batch_ok = 0;
    if (batch_ops == 0u) {
        sync_batch_ok = 1;
    } else if (batch && blen > 0u && blen < bcap) {
        char *bargv[] = {"ip", "-4", "-batch", "-", NULL};
        if (!run_cmd_stdin(ip, bargv, batch, blen)) {
            sync_batch_ok = 1;
            ++changed;
        }
    }
    free(batch);
    if (!sync_batch_ok) {
        for (unsigned d = 0; d < del_count; ++d) {
            const fp_sdwan_route *route = &state->routes[del_idx[d]];
            cidr(address, route->network, route->bits);
            if (del_metric[d] > 0) {
                char dm[16];
                snprintf(dm, sizeof(dm), "%d", del_metric[d]);
                char *del[] = {"ip", "-4", "route", "del", address, "dev", state->ifname, "metric", dm, NULL};
                if (!run_cmd_capture(ip, del, NULL, 0))
                    ++changed;
            } else {
                char *del[] = {"ip", "-4", "route", "del", address, "dev", state->ifname, NULL};
                if (!run_cmd_capture(ip, del, NULL, 0))
                    ++changed;
            }
        }
        for (unsigned i = 0; i < state->route_count && i < FP_SDWAN_MAX_ROUTES; ++i) {
            const fp_sdwan_route *route = &state->routes[i];
            if (route->owner < 0 || state->route_skipped[i] || state->route_lan_bypass[i] || present[i])
                continue;
            cidr(address, route->network, route->bits);
            if (route->shared) {
                char *rep[] = {"ip", "-4", "route", "replace", address, "dev", state->ifname,
                               "proto", "static", "metric", metric_txt, NULL};
                if (!run_cmd_capture(ip, rep, NULL, 0))
                    ++changed;
            } else {
                char *rep[] = {"ip", "-4", "route", "replace", address, "dev", state->ifname,
                               "proto", "static", NULL};
                if (!run_cmd_capture(ip, rep, NULL, 0))
                    ++changed;
            }
        }
    }
    return changed > 0 ? 1 : 0;
}

int fp_sdwan_heal(fp_sdwan *state) {
    int changed = linux_sync_routes(state, 1);
    if (state && state->fd >= 0 && (state->fw4_applied || linux_fw4_host())) {
        uint64_t stamp = 0;
        int has_stamp = linux_fw4_state_stamp(&stamp);
        int periodic_due = (++state->fw4_heal_tick >= 20u);
        if ((has_stamp && (!state->fw4_mtime_valid || stamp != state->fw4_state_mtime)) ||
            periodic_due) {
            int fw4_ok = 0;
            state->fw4_heal_tick = 0;
            if (linux_fw4_ensure(state, 1, &fw4_ok))
                changed = 1;
            if (fw4_ok && has_stamp) {
                state->fw4_state_mtime = stamp;
                state->fw4_mtime_valid = 1;
            } else if (!fw4_ok) {
                state->fw4_mtime_valid = 0;
            }
        }
    }
    return changed;
}

int fp_sdwan_sync_routes(fp_sdwan *state) {
    return linux_sync_routes(state, 0);
}

int fp_sdwan_pin_physical_ipv4(const fp_sdwan *state, op_socket fd, uint32_t local_ipv4) {
    if (fd == OP_INVALID_SOCKET || !local_ipv4 || (local_ipv4 >> 24) == 127u)
        return -1;
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0 || !ifap)
        return -1;
    char chosen[IFNAMSIZ] = "";
    const char *skip_if = (state && state->ifname[0]) ? state->ifname : TUN_NAME;
    for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || !ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET)
            continue;
        if (!(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK))
            continue;
        if (!strcmp(ifa->ifa_name, skip_if) || !strcmp(ifa->ifa_name, TUN_NAME))
            continue;
        uint32_t addr = ntohl(((const struct sockaddr_in *)ifa->ifa_addr)->sin_addr.s_addr);
        if (addr == local_ipv4) {
            snprintf(chosen, sizeof(chosen), "%s", ifa->ifa_name);
            break;
        }
    }
    freeifaddrs(ifap);
    if (!chosen[0])
        return -1;
    if (op_setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, chosen,
                      (op_socklen)(strlen(chosen) + 1)) != 0) {
        if (fp_sdwan_active(state) || errno != EPERM)
            return -1;
    }
    return 0;
}

int fp_sdwan_bind_physical_ipv4(const fp_sdwan *state, op_socket fd, uint32_t local_ipv4) {
    if (fp_sdwan_pin_physical_ipv4(state, fd, local_ipv4) != 0)
        return -1;
    struct sockaddr_in src = {0};
    src.sin_family = AF_INET;
    src.sin_addr.s_addr = htonl(local_ipv4);
    src.sin_port = 0;
    return op_bind(fd, (const struct sockaddr *)&src, (op_socklen)sizeof(src)) == 0 ? 0 : -1;
}

void fp_sdwan_stop(fp_sdwan *state) {
    if (!state)
        return;
    (void)fp_sdwan_set_dns(state, 0);
    linux_resolv_conf_clean();
    linux_fw4_clean(state);
    linux_cleanup_nat(state);
    if (state->fd >= 0)
        close(state->fd);
    state->fd = -1;
}

int fp_sdwan_read(fp_sdwan *state, uint8_t packet[FP_SDWAN_MTU]) {
    return (int)read(state->fd, packet, FP_SDWAN_MTU);
}

void fp_sdwan_write(fp_sdwan *state, const uint8_t *packet, size_t length) {
    (void)write(state->fd, packet, length);
}
#elif defined(__ANDROID__) || defined(__OHOS__)
#include <fcntl.h>
#include <unistd.h>
const char *fp_sdwan_check(void) {
#if defined(__OHOS__)
    return "HarmonyOS SD-WAN requires a TUN supplied by the app";
#else
    return "Android SD-WAN requires a TUN supplied by the app";
#endif
}
const char *fp_sdwan_check_capability(void) {
    return fp_sdwan_check();
}
const char *fp_sdwan_start(fp_sdwan *state) {
    return state->fd >= 0 ? NULL : fp_sdwan_check();
}
int fp_sdwan_set_dns(fp_sdwan *state, int enable) {
    (void)state;
    (void)enable;
    return 0;
}
void fp_sdwan_stop(fp_sdwan *state) {
    if (state->fd >= 0)
        close(state->fd);
    state->fd = -1;
}
int fp_sdwan_read(fp_sdwan *state, uint8_t packet[FP_SDWAN_MTU]) {
    return (int)read(state->fd, packet, FP_SDWAN_MTU);
}
void fp_sdwan_write(fp_sdwan *state, const uint8_t *packet, size_t length) {
    (void)write(state->fd, packet, length);
}
#elif defined(FASTP2P_IOS)
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <unistd.h>
#if __has_include(<sys/sys_domain.h>)
#include <sys/sys_domain.h>
#endif
#if __has_include(<sys/kern_control.h>)
#include <sys/kern_control.h>
#endif
#if __has_include(<net/if_utun.h>)
#include <net/if_utun.h>
#endif
#if __has_include(<net/if_dl.h>)
#include <net/if_dl.h>
#endif
#if __has_include(<net/route.h>)
#include <net/route.h>
#endif

#ifndef AF_SYSTEM
#define AF_SYSTEM 32
#endif
#ifndef PF_SYSTEM
#define PF_SYSTEM AF_SYSTEM
#endif
#ifndef SYSPROTO_CONTROL
#define SYSPROTO_CONTROL 2
#endif
#ifndef AF_SYS_CONTROL
#define AF_SYS_CONTROL 2
#endif
#ifndef MAX_KCTL_NAME
#define MAX_KCTL_NAME 96
#endif
#ifndef UTUN_CONTROL_NAME
#define UTUN_CONTROL_NAME "com.apple.net.utun_control"
#endif
#ifndef UTUN_OPT_IFNAME
#define UTUN_OPT_IFNAME 2
#endif
#if !__has_include(<sys/kern_control.h>)
struct ctl_info {
    uint32_t ctl_id;
    char ctl_name[MAX_KCTL_NAME];
};
struct sockaddr_ctl {
    uint8_t sc_len;
    uint8_t sc_family;
    uint16_t ss_sysaddr;
    uint32_t sc_id;
    uint32_t sc_unit;
    uint32_t sc_reserved[5];
};
#ifndef CTLIOCGINFO
#define CTLIOCGINFO _IOWR('N', 3, struct ctl_info)
#endif
#endif
#if !__has_include(<net/if_dl.h>)
#ifndef AF_LINK
#define AF_LINK 18
#endif
struct sockaddr_dl {
    uint8_t sdl_len;
    uint8_t sdl_family;
    uint16_t sdl_index;
    uint8_t sdl_type;
    uint8_t sdl_nlen;
    uint8_t sdl_alen;
    uint8_t sdl_slen;
    char sdl_data[12];
};
#endif
#if !__has_include(<net/route.h>)
#ifndef PF_ROUTE
#define PF_ROUTE 17
#endif
#ifndef RTM_VERSION
#define RTM_VERSION 5
#endif
#ifndef RTM_ADD
#define RTM_ADD 0x1
#endif
#ifndef RTM_DELETE
#define RTM_DELETE 0x2
#endif
#ifndef RTA_DST
#define RTA_DST 0x1
#endif
#ifndef RTA_GATEWAY
#define RTA_GATEWAY 0x2
#endif
#ifndef RTA_NETMASK
#define RTA_NETMASK 0x4
#endif
#ifndef RTF_UP
#define RTF_UP 0x1
#endif
#ifndef RTF_HOST
#define RTF_HOST 0x4
#endif
#ifndef RTF_STATIC
#define RTF_STATIC 0x800
#endif
struct rt_metrics {
    uint32_t rmx_locks;
    uint32_t rmx_mtu;
    uint32_t rmx_hopcount;
    int32_t rmx_expire;
    uint32_t rmx_recvpipe;
    uint32_t rmx_sendpipe;
    uint32_t rmx_ssthresh;
    uint32_t rmx_rtt;
    uint32_t rmx_rttvar;
    uint32_t rmx_pksent;
    uint32_t rmx_state;
    uint32_t rmx_filler[3];
};
struct rt_msghdr {
    uint16_t rtm_msglen;
    uint8_t rtm_version;
    uint8_t rtm_type;
    uint16_t rtm_index;
    int32_t rtm_flags;
    int32_t rtm_addrs;
    pid_t rtm_pid;
    int32_t rtm_seq;
    int32_t rtm_errno;
    int32_t rtm_use;
    uint32_t rtm_inits;
    struct rt_metrics rtm_rmx;
};
#endif

struct fp_ios_in_aliasreq {
    char ifra_name[IFNAMSIZ];
    struct sockaddr_in ifra_addr;
    struct sockaddr_in ifra_broadaddr;
    struct sockaddr_in ifra_mask;
};
#define FP_IOS_SIOCAIFADDR _IOW('i', 26, struct fp_ios_in_aliasreq)

static int32_t ios_route_seq = 0;

static size_t ios_sa_roundup(size_t len) {
    return len ? ((len + 3u) & ~((size_t)3u)) : 4u;
}

static void ios_cidr(char out[19], uint32_t network, unsigned bits) {
    char base[16];
    sdwan_ipv4_text(base, network);
    snprintf(out, 19, "%s/%u", base, bits);
}

static int ios_open_utun(char ifname[IFNAMSIZ]) {
    int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0)
        return -1;
    struct ctl_info info;
    memset(&info, 0, sizeof(info));
    snprintf(info.ctl_name, sizeof(info.ctl_name), "%s", UTUN_CONTROL_NAME);
    if (ioctl(fd, CTLIOCGINFO, &info) < 0) {
        close(fd);
        return -1;
    }
    struct sockaddr_ctl addr;
    memset(&addr, 0, sizeof(addr));
    addr.sc_len = (unsigned char)sizeof(addr);
    addr.sc_family = AF_SYSTEM;
    addr.ss_sysaddr = AF_SYS_CONTROL;
    addr.sc_id = info.ctl_id;
    addr.sc_unit = 0;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    if (ifname) {
        socklen_t len = IFNAMSIZ;
        memset(ifname, 0, IFNAMSIZ);
        if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, ifname, &len) < 0 || !ifname[0]) {
            close(fd);
            return -1;
        }
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 ||
        fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int ios_utun_configure(const char *ifname, uint32_t address, unsigned mtu,
                              char *err, size_t err_len) {
    int ctl = socket(AF_INET, SOCK_DGRAM, 0);
    if (ctl < 0) {
        if (err && err_len)
            snprintf(err, err_len, "socket failed (errno=%d: %s)", errno, strerror(errno));
        return -1;
    }
    struct fp_ios_in_aliasreq areq;
    memset(&areq, 0, sizeof(areq));
    snprintf(areq.ifra_name, sizeof(areq.ifra_name), "%s", ifname);
    areq.ifra_addr.sin_len = (uint8_t)sizeof(struct sockaddr_in);
    areq.ifra_addr.sin_family = AF_INET;
    areq.ifra_addr.sin_addr.s_addr = htonl(address);
    areq.ifra_broadaddr.sin_len = (uint8_t)sizeof(struct sockaddr_in);
    areq.ifra_broadaddr.sin_family = AF_INET;
    areq.ifra_broadaddr.sin_addr.s_addr = htonl(address);
    areq.ifra_mask.sin_len = (uint8_t)sizeof(struct sockaddr_in);
    areq.ifra_mask.sin_family = AF_INET;
    areq.ifra_mask.sin_addr.s_addr = htonl(0xffffffffu);
    if (ioctl(ctl, FP_IOS_SIOCAIFADDR, &areq) < 0) {
        int saved = errno;
        close(ctl);
        if (err && err_len)
            snprintf(err, err_len, "SIOCAIFADDR failed (errno=%d: %s)", saved, strerror(saved));
        return -1;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    ifr.ifr_mtu = (int)mtu;
    if (ioctl(ctl, SIOCSIFMTU, &ifr) < 0) {
        int saved = errno;
        close(ctl);
        if (err && err_len)
            snprintf(err, err_len, "SIOCSIFMTU failed (errno=%d: %s)", saved, strerror(saved));
        return -1;
    }
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    if (ioctl(ctl, SIOCGIFFLAGS, &ifr) < 0) {
        int saved = errno;
        close(ctl);
        if (err && err_len)
            snprintf(err, err_len, "SIOCGIFFLAGS failed (errno=%d: %s)", saved, strerror(saved));
        return -1;
    }
    ifr.ifr_flags = (short)(ifr.ifr_flags | IFF_UP | IFF_RUNNING);
    if (ioctl(ctl, SIOCSIFFLAGS, &ifr) < 0) {
        int saved = errno;
        close(ctl);
        if (err && err_len)
            snprintf(err, err_len, "SIOCSIFFLAGS failed (errno=%d: %s)", saved, strerror(saved));
        return -1;
    }
    close(ctl);
    return 0;
}

static int ios_route_op(int cmd, uint32_t network, unsigned bits, const char *ifname,
                        int *out_errno) {
    if (out_errno)
        *out_errno = 0;
    unsigned ifidx = if_nametoindex(ifname);
    if (!ifidx) {
        if (out_errno)
            *out_errno = ENXIO;
        return -1;
    }
    int rfd = socket(PF_ROUTE, SOCK_RAW, AF_INET);
    if (rfd < 0) {
        if (out_errno)
            *out_errno = errno;
        return -1;
    }
    uint8_t msg[256];
    memset(msg, 0, sizeof(msg));
    struct rt_msghdr *rtm = (struct rt_msghdr *)msg;
    rtm->rtm_version = RTM_VERSION;
    rtm->rtm_type = (uint8_t)cmd;
    rtm->rtm_index = (uint16_t)ifidx;
    rtm->rtm_flags = RTF_UP | RTF_STATIC | (bits == 32u ? RTF_HOST : 0);
    rtm->rtm_addrs = RTA_DST | RTA_GATEWAY | (bits < 32u ? RTA_NETMASK : 0);
    rtm->rtm_pid = getpid();
    rtm->rtm_seq = ++ios_route_seq;
    size_t pos = sizeof(*rtm);

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_len = (uint8_t)sizeof(dst);
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(network);
    memcpy(msg + pos, &dst, sizeof(dst));
    pos += ios_sa_roundup(sizeof(dst));

    size_t nlen = strlen(ifname);
    if (nlen > IFNAMSIZ)
        nlen = IFNAMSIZ;
    uint8_t dlbuf[64];
    memset(dlbuf, 0, sizeof(dlbuf));
    struct sockaddr_dl *sdl = (struct sockaddr_dl *)dlbuf;
    size_t dl_len = offsetof(struct sockaddr_dl, sdl_data) + nlen;
    if (dl_len < sizeof(struct sockaddr_dl))
        dl_len = sizeof(struct sockaddr_dl);
    sdl->sdl_len = (uint8_t)dl_len;
    sdl->sdl_family = AF_LINK;
    sdl->sdl_index = (uint16_t)ifidx;
    sdl->sdl_nlen = (uint8_t)nlen;
    memcpy(sdl->sdl_data, ifname, nlen);
    memcpy(msg + pos, dlbuf, dl_len);
    pos += ios_sa_roundup(dl_len);

    if (bits < 32u) {
        struct sockaddr_in mask;
        memset(&mask, 0, sizeof(mask));
        mask.sin_len = (uint8_t)sizeof(mask);
        mask.sin_family = AF_INET;
        mask.sin_addr.s_addr = htonl(prefix_mask(bits));
        memcpy(msg + pos, &mask, sizeof(mask));
        pos += ios_sa_roundup(sizeof(mask));
    }

    rtm->rtm_msglen = (uint16_t)pos;
    ssize_t written = write(rfd, msg, pos);
    int saved = errno;
    close(rfd);
    if (written == (ssize_t)pos)
        return 0;
    if (cmd == RTM_DELETE && saved == ESRCH)
        return 0;
    if (out_errno)
        *out_errno = saved;
    return -1;
}

const char *fp_sdwan_check_capability(void) {
    if (geteuid() != 0)
        return "SD-WAN requires an app-supplied VPN TUN or jailbreak root privileges on iOS";
    return NULL;
}

const char *fp_sdwan_check(void) {
    const char *cap = fp_sdwan_check_capability();
    if (cap)
        return cap;
    char ifname[IFNAMSIZ];
    int fd = ios_open_utun(ifname);
    if (fd < 0)
        return "SD-WAN cannot create an iOS utun interface; check root entitlements";
    close(fd);
    return NULL;
}

const char *fp_sdwan_start(fp_sdwan *state) {
    if (state->external_tun)
        return state->fd >= 0 ? NULL : "iOS VPN TUN is not attached";
    state->error[0] = '\0';
    state->nat_warning[0] = '\0';
    state->permanent_error = 0;
    state->dns_applied = 0;
    state->dns_backend = 0;
    state->dns_down_at = 0;
    state->dns_retry_at = 0;
    state->route_heal_at = 0;
    memset(state->route_skipped, 0, sizeof(state->route_skipped));
    memset(state->route_installed, 0, sizeof(state->route_installed));
    memset(state->route_cache_valid, 0, sizeof(state->route_cache_valid));
    if (state->dns)
        state->dns_skipped_local = 0;
    if (geteuid() != 0) {
        state->permanent_error = 1;
        return "SD-WAN native utun requires root privileges on jailbroken iOS";
    }
    char ifname[IFNAMSIZ];
    state->fd = ios_open_utun(ifname);
    if (state->fd < 0) {
        int saved = errno;
        if (saved == EPERM || saved == EACCES)
            state->permanent_error = 1;
        snprintf(state->error, sizeof(state->error),
                 "SD-WAN cannot create an iOS utun interface (errno=%d: %s)", saved, strerror(saved));
        return state->error;
    }
    snprintf(state->ifname, sizeof(state->ifname), "%s", ifname);
    char detail[128] = "";
    if (ios_utun_configure(ifname, state->address, FP_SDWAN_MTU, detail, sizeof(detail))) {
        fp_sdwan_stop(state);
        snprintf(state->error, sizeof(state->error),
                 "SD-WAN could not configure %s (%s)", ifname, detail[0] ? detail : "ioctl failed");
        return state->error;
    }
    int dns_lpm = sdwan_dns_lpm_route(state);
    for (unsigned i = 0; i < state->route_count; ++i) {
        const fp_sdwan_route *route = &state->routes[i];
        if (route->owner < 0)
            continue;
        char target[19];
        if (posix_route_on_local_lan(route->network, route->bits, ifname)) {
            if (i < FP_SDWAN_MAX_ROUTES)
                state->route_skipped[i] = 1;
            if ((int)i == dns_lpm)
                state->dns_skipped_local = 1;
            ios_cidr(target, route->network, route->bits);
            snprintf(state->nat_warning, sizeof(state->nat_warning),
                     "SD-WAN skipped peer route %s (already on local LAN)", target);
            continue;
        }
        if (i < FP_SDWAN_MAX_ROUTES && state->route_lan_bypass[i])
            continue;
        int rerr = 0;
        if (ios_route_op(RTM_ADD, route->network, route->bits, ifname, &rerr)) {
            ios_cidr(target, route->network, route->bits);
            fp_sdwan_stop(state);
            if (rerr == EEXIST || rerr == EPERM || rerr == EACCES)
                state->permanent_error = 1;
            snprintf(state->error, sizeof(state->error),
                     "SD-WAN route add %s failed (errno=%d: %s)", target, rerr, strerror(rerr));
            return state->error;
        }
        if (i < FP_SDWAN_MAX_ROUTES)
            state->route_installed[i] = 1;
    }
    if (sdwan_has_local_routes(state)) {
        int enable = 1;
        (void)sysctlbyname("net.inet.ip.forwarding", NULL, NULL, &enable, sizeof(enable));
    }
    return NULL;
}

int fp_sdwan_set_dns(fp_sdwan *state, int enable) {
    (void)state;
    (void)enable;
    return 0;
}

void fp_sdwan_stop(fp_sdwan *state) {
    if (!state)
        return;
    if (!state->external_tun && state->fd >= 0 && state->ifname[0]) {
        for (unsigned i = 0; i < state->route_count && i < FP_SDWAN_MAX_ROUTES; ++i) {
            if (!state->route_installed[i])
                continue;
            const fp_sdwan_route *route = &state->routes[i];
            if (route->owner >= 0)
                (void)ios_route_op(RTM_DELETE, route->network, route->bits, state->ifname, NULL);
            state->route_installed[i] = 0;
        }
    }
    if (state->fd >= 0)
        close(state->fd);
    state->fd = -1;
    state->external_tun = 0;
    state->ifname[0] = '\0';
}

int fp_sdwan_read(fp_sdwan *state, uint8_t packet[FP_SDWAN_MTU]) {
    if (state->external_tun)
        return (int)read(state->fd, packet, FP_SDWAN_MTU);
    for (;;) {
        uint32_t family = 0;
        struct iovec iov[2] = {
            {.iov_base = &family, .iov_len = sizeof(family)},
            {.iov_base = packet, .iov_len = FP_SDWAN_MTU},
        };
        ssize_t n = readv(state->fd, iov, 2);
        if (n <= 0)
            return (int)n;
        if (n <= (ssize_t)sizeof(family))
            continue;
        if (ntohl(family) != AF_INET)
            continue;
        return (int)(n - (ssize_t)sizeof(family));
    }
}

void fp_sdwan_write(fp_sdwan *state, const uint8_t *packet, size_t length) {
    if (state->external_tun) {
        (void)write(state->fd, packet, length);
        return;
    }
    uint32_t family = (length > 0 && (packet[0] >> 4) == 6) ? htonl(AF_INET6) : htonl(AF_INET);
    struct iovec iov[2] = {
        {.iov_base = &family, .iov_len = sizeof(family)},
        {.iov_base = (void *)packet, .iov_len = length},
    };
    (void)writev(state->fd, iov, 2);
}

int fp_sdwan_sync_routes(fp_sdwan *state) {
    if (!state || state->external_tun || state->fd < 0 || !state->ifname[0])
        return 0;
    int changed = 0;
    for (unsigned i = 0; i < state->route_count && i < FP_SDWAN_MAX_ROUTES; ++i) {
        const fp_sdwan_route *route = &state->routes[i];
        if (route->owner < 0)
            continue;
        int want = !state->route_skipped[i] && !state->route_lan_bypass[i];
        if (!want && state->route_installed[i]) {
            (void)ios_route_op(RTM_DELETE, route->network, route->bits, state->ifname, NULL);
            state->route_installed[i] = 0;
            ++changed;
        } else if (want && !state->route_installed[i]) {
            if (posix_route_on_local_lan(route->network, route->bits, state->ifname)) {
                if (!state->route_skipped[i]) {
                    state->route_skipped[i] = 1;
                    if (route->bits == 32 && ((route->network & prefix_mask(state->subnet_bits)) == state->subnet))
                        state->vnet_host_valid = 0;
                    memset(state->route_cache_valid, 0, sizeof(state->route_cache_valid));
                }
                continue;
            }
            if (!ios_route_op(RTM_ADD, route->network, route->bits, state->ifname, NULL)) {
                state->route_installed[i] = 1;
                ++changed;
            }
        }
    }
    return changed > 0 ? 1 : 0;
}

int fp_sdwan_pin_physical_ipv4(const fp_sdwan *state, op_socket fd, uint32_t local_ipv4) {
    if (fd == OP_INVALID_SOCKET || !local_ipv4 || (local_ipv4 >> 24) == 127u)
        return -1;
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0 || !ifap)
        return -1;
    unsigned ifidx = 0;
    const char *skip_if = (state && state->ifname[0]) ? state->ifname : "";
    for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || !ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET)
            continue;
        if (!(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK))
            continue;
        if (skip_if[0] && !strcmp(ifa->ifa_name, skip_if))
            continue;
        uint32_t addr = ntohl(((const struct sockaddr_in *)ifa->ifa_addr)->sin_addr.s_addr);
        if (addr == local_ipv4) {
            ifidx = if_nametoindex(ifa->ifa_name);
            break;
        }
    }
    freeifaddrs(ifap);
    if (!ifidx)
        return -1;
    if (op_setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &ifidx, (op_socklen)sizeof(ifidx)) != 0)
        return -1;
    return 0;
}

int fp_sdwan_bind_physical_ipv4(const fp_sdwan *state, op_socket fd, uint32_t local_ipv4) {
    if (fp_sdwan_pin_physical_ipv4(state, fd, local_ipv4) != 0)
        return -1;
    struct sockaddr_in src = {0};
    src.sin_family = AF_INET;
    src.sin_addr.s_addr = htonl(local_ipv4);
    src.sin_port = 0;
    return op_bind(fd, (const struct sockaddr *)&src, (op_socklen)sizeof(src)) == 0 ? 0 : -1;
}
#elif defined(__APPLE__)
#include <arpa/inet.h>
#include <crt_externs.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/sys_domain.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static int run_cmd(const char *path, char *const *arguments, char *err, size_t err_len) {
    if (err && err_len)
        err[0] = '\0';
    int pipefd[2] = {-1, -1};
    posix_spawn_file_actions_t actions;
    int have_pipe = (pipe(pipefd) == 0);
    if (have_pipe) {
        (void)fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
        (void)fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);
        posix_spawn_file_actions_init(&actions);
        posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDERR_FILENO);
        posix_spawn_file_actions_addclose(&actions, pipefd[0]);
        posix_spawn_file_actions_addclose(&actions, pipefd[1]);
    }
    pid_t process;
    int rc = posix_spawn(&process, path, have_pipe ? &actions : NULL, NULL, arguments, *_NSGetEnviron());
    if (have_pipe) {
        posix_spawn_file_actions_destroy(&actions);
        close(pipefd[1]);
    }
    if (rc) {
        if (have_pipe)
            close(pipefd[0]);
        if (err && err_len)
            snprintf(err, err_len, "spawn %s failed (errno=%d)", path, rc);
        return -1;
    }
    char buf[120] = "";
    if (have_pipe) {
        size_t used = 0;
        while (used + 1 < sizeof(buf)) {
            ssize_t n = read(pipefd[0], buf + used, sizeof(buf) - 1 - used);
            if (n <= 0)
                break;
            used += (size_t)n;
        }
        buf[used] = '\0';
        close(pipefd[0]);
        for (size_t i = 0; i < used; ++i)
            if (buf[i] == '\n' || buf[i] == '\r') {
                buf[i] = '\0';
                break;
            }
    }
    int status;
    while (waitpid(process, &status, 0) < 0)
        if (errno != EINTR)
            return -1;
    if (!WIFEXITED(status) || WEXITSTATUS(status)) {
        int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        if (err && err_len) {
            if (buf[0])
                snprintf(err, err_len, "exit %d: %s", code, buf);
            else
                snprintf(err, err_len, "exit %d", code);
        }
        return -1;
    }
    return 0;
}

static int open_utun(char ifname[IFNAMSIZ]) {
    int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0)
        return -1;
    struct ctl_info info;
    memset(&info, 0, sizeof(info));
    snprintf(info.ctl_name, sizeof(info.ctl_name), "%s", UTUN_CONTROL_NAME);
    if (ioctl(fd, CTLIOCGINFO, &info) < 0) {
        close(fd);
        return -1;
    }
    struct sockaddr_ctl addr;
    memset(&addr, 0, sizeof(addr));
    addr.sc_len = (unsigned char)sizeof(addr);
    addr.sc_family = AF_SYSTEM;
    addr.ss_sysaddr = AF_SYS_CONTROL;
    addr.sc_id = info.ctl_id;
    addr.sc_unit = 0;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    if (ifname) {
        socklen_t len = IFNAMSIZ;
        memset(ifname, 0, IFNAMSIZ);
        if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, ifname, &len) < 0 || !ifname[0]) {
            close(fd);
            return -1;
        }
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 ||
        fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void ipv4_text(char text[16], uint32_t address) {
    snprintf(text, 16, "%u.%u.%u.%u", (unsigned)(address >> 24),
             (unsigned)((address >> 16) & 255), (unsigned)((address >> 8) & 255),
             (unsigned)(address & 255));
}

static void cidr(char text[19], uint32_t address, unsigned bits) {
    snprintf(text, 19, "%u.%u.%u.%u/%u", (unsigned)(address >> 24),
             (unsigned)((address >> 16) & 255), (unsigned)((address >> 8) & 255),
             (unsigned)(address & 255), bits);
}

static int run_cmd_io(const char *path, char *const *arguments, const char *input,
                      char *out, size_t out_len) {
    if (out && out_len)
        out[0] = '\0';
    if (input && out && out_len > 1)
        return -1;
    int in_pipe[2] = {-1, -1}, out_pipe[2] = {-1, -1};
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    int use_in = 0, use_out = 0;
    if (input) {
        if (pipe(in_pipe) != 0) {
            posix_spawn_file_actions_destroy(&actions);
            return -1;
        }
        use_in = 1;
    }
    if (out && out_len > 1) {
        if (pipe(out_pipe) != 0) {
            if (use_in) {
                close(in_pipe[0]);
                close(in_pipe[1]);
            }
            posix_spawn_file_actions_destroy(&actions);
            return -1;
        }
        use_out = 1;
    }
    if (use_in) {
        (void)fcntl(in_pipe[0], F_SETFD, FD_CLOEXEC);
        (void)fcntl(in_pipe[1], F_SETFD, FD_CLOEXEC);
#ifdef F_SETNOSIGPIPE
        (void)fcntl(in_pipe[1], F_SETNOSIGPIPE, 1);
#endif
        posix_spawn_file_actions_adddup2(&actions, in_pipe[0], STDIN_FILENO);
        posix_spawn_file_actions_addclose(&actions, in_pipe[0]);
        posix_spawn_file_actions_addclose(&actions, in_pipe[1]);
    }
    if (use_out) {
        (void)fcntl(out_pipe[0], F_SETFD, FD_CLOEXEC);
        (void)fcntl(out_pipe[1], F_SETFD, FD_CLOEXEC);
        posix_spawn_file_actions_adddup2(&actions, out_pipe[1], STDOUT_FILENO);
        posix_spawn_file_actions_adddup2(&actions, out_pipe[1], STDERR_FILENO);
        posix_spawn_file_actions_addclose(&actions, out_pipe[0]);
        posix_spawn_file_actions_addclose(&actions, out_pipe[1]);
    }
    pid_t process;
    int rc = posix_spawn(&process, path, &actions, NULL, arguments, *_NSGetEnviron());
    posix_spawn_file_actions_destroy(&actions);
    if (use_in)
        close(in_pipe[0]);
    if (use_out)
        close(out_pipe[1]);
    if (rc) {
        if (use_in)
            close(in_pipe[1]);
        if (use_out)
            close(out_pipe[0]);
        return -1;
    }
    if (use_in) {
        size_t len = strlen(input), off = 0;
        while (off < len) {
            ssize_t w = write(in_pipe[1], input + off, len - off);
            if (w <= 0)
                break;
            off += (size_t)w;
        }
        close(in_pipe[1]);
    }
    if (use_out) {
        size_t used = 0;
        while (used + 1 < out_len) {
            ssize_t n = read(out_pipe[0], out + used, out_len - 1 - used);
            if (n <= 0)
                break;
            used += (size_t)n;
        }
        out[used] = '\0';
        close(out_pipe[0]);
    }
    int status;
    while (waitpid(process, &status, 0) < 0)
        if (errno != EINTR)
            return -1;
    return !WIFEXITED(status) || WEXITSTATUS(status) ? -1 : 0;
}

static int macos_route_interface(uint32_t network, unsigned bits, char out_if[IFNAMSIZ]) {
    out_if[0] = '\0';
    uint32_t probe = bits < 32 ? (network | 1u) : network;
    char target[16], output[1024];
    ipv4_text(target, probe);
    char *argv[] = {"route", "-n", "get", target, NULL};
    if (run_cmd_io("/sbin/route", argv, NULL, output, sizeof(output)))
        return -1;
    const char *p = strstr(output, "interface:");
    if (!p)
        return -1;
    p += 10;
    while (*p == ' ' || *p == '\t')
        ++p;
    size_t n = 0;
    while (p[n] && p[n] != '\n' && p[n] != '\r' && p[n] != ' ' && p[n] != '\t' && n + 1 < IFNAMSIZ) {
        out_if[n] = p[n];
        ++n;
    }
    out_if[n] = '\0';
    return n > 0 ? 0 : -1;
}

static void macos_enable_pf_nat(fp_sdwan *state) {
    if (!state || !state->subnet || !state->subnet_bits)
        return;
    if (access("/sbin/pfctl", X_OK)) {
        snprintf(state->nat_warning, sizeof(state->nat_warning),
                 "SD-WAN LocalRoutes NAT disabled: /sbin/pfctl not found");
        return;
    }
    size_t cap = (size_t)FP_SDWAN_MAX_ROUTES * 256u;
    char *rules = malloc(cap);
    if (!rules) {
        snprintf(state->nat_warning, sizeof(state->nat_warning),
                 "SD-WAN LocalRoutes NAT disabled: out of memory");
        return;
    }
    char ext_buf[FP_SDWAN_MAX_ROUTES][IFNAMSIZ];
    const char *ext_ptrs[FP_SDWAN_MAX_ROUTES];
    unsigned matched = 0;
    for (unsigned i = 0; i < state->route_count && i < FP_SDWAN_MAX_ROUTES; ++i) {
        ext_buf[i][0] = '\0';
        ext_ptrs[i] = NULL;
        const fp_sdwan_route *r = &state->routes[i];
        if (r->owner != FP_SDWAN_LOCAL || (r->bits == 32 && r->network == state->address))
            continue;
        char ext_if[IFNAMSIZ];
        if (macos_route_interface(r->network, r->bits, ext_if))
            continue;
        if (!strcmp(ext_if, state->ifname) || !strcmp(ext_if, "lo0"))
            continue;
        snprintf(ext_buf[i], sizeof(ext_buf[i]), "%s", ext_if);
        ext_ptrs[i] = ext_buf[i];
        ++matched;
    }
    size_t used = matched ? fp_sdwan_format_pf_rules(state, ext_ptrs, rules, cap) : 0;
    if (!matched || !used) {
        free(rules);
        snprintf(state->nat_warning, sizeof(state->nat_warning),
                 "SD-WAN LocalRoutes NAT disabled: could not resolve outbound interface");
        return;
    }
    char *load[] = {"pfctl", "-a", "com.apple/fastp2p", "-f", "-", NULL};
    int load_rc = run_cmd_io("/sbin/pfctl", load, rules, NULL, 0);
    free(rules);
    if (load_rc) {
        snprintf(state->nat_warning, sizeof(state->nat_warning),
                 "SD-WAN LocalRoutes NAT failed: pfctl -a com.apple/fastp2p -f - failed");
        return;
    }
    char out[512];
    char *enable[] = {"pfctl", "-E", NULL};
    if (run_cmd_io("/sbin/pfctl", enable, NULL, out, sizeof(out))) {
        char *flush[] = {"pfctl", "-a", "com.apple/fastp2p", "-F", "all", NULL};
        (void)run_cmd("/sbin/pfctl", flush, NULL, 0);
        snprintf(state->nat_warning, sizeof(state->nat_warning),
                 "SD-WAN LocalRoutes NAT failed: pfctl -E failed");
        return;
    }
    const char *tok = strstr(out, "Token");
    if (tok) {
        while (*tok && (*tok < '0' || *tok > '9'))
            ++tok;
        size_t n = 0;
        while (tok[n] >= '0' && tok[n] <= '9' && n + 1 < sizeof(state->pf_token)) {
            state->pf_token[n] = tok[n];
            ++n;
        }
        state->pf_token[n] = '\0';
    }
    state->nat_backend = 3;
}

static void macos_cleanup_pf_nat(fp_sdwan *state) {
    if (!state || state->nat_backend != 3)
        return;
    if (!access("/sbin/pfctl", X_OK)) {
        char *flush[] = {"pfctl", "-a", "com.apple/fastp2p", "-F", "all", NULL};
        (void)run_cmd("/sbin/pfctl", flush, NULL, 0);
        if (state->pf_token[0]) {
            char *release[] = {"pfctl", "-X", state->pf_token, NULL};
            (void)run_cmd("/sbin/pfctl", release, NULL, 0);
        }
    }
    state->pf_token[0] = '\0';
    state->nat_backend = 0;
}

const char *fp_sdwan_check_capability(void) {
    if (access("/sbin/ifconfig", X_OK) || access("/sbin/route", X_OK))
        return "SD-WAN requires /sbin/ifconfig and /sbin/route";
    if (geteuid() != 0)
        return "SD-WAN requires root privileges on macOS";
    return NULL;
}

const char *fp_sdwan_check(void) {
    const char *cap = fp_sdwan_check_capability();
    if (cap)
        return cap;
    char ifname[IFNAMSIZ];
    int fd = open_utun(ifname);
    if (fd < 0)
        return "SD-WAN cannot create a macOS utun interface; check root privileges";
    close(fd);
    return NULL;
}

static void macos_flush_dns_cache(void) {
    if (!access("/usr/bin/dscacheutil", X_OK)) {
        char *flush[] = {"dscacheutil", "-flushcache", NULL};
        (void)run_cmd("/usr/bin/dscacheutil", flush, NULL, 0);
    }
    if (!access("/usr/bin/killall", X_OK)) {
        char *hup[] = {"killall", "-HUP", "mDNSResponder", NULL};
        (void)run_cmd("/usr/bin/killall", hup, NULL, 0);
    }
}

static void macos_scutil_remove_dns(int flush) {
    if (!access("/usr/sbin/scutil", X_OK)) {
        char *argv[] = {"scutil", NULL};
        (void)run_cmd_io("/usr/sbin/scutil", argv,
                         "remove State:/Network/Service/com.fastp2p.sdwan/DNS\nquit\n", NULL, 0);
        if (flush)
            macos_flush_dns_cache();
    }
}

const char *fp_sdwan_start(fp_sdwan *state) {
    state->error[0] = '\0';
    state->nat_warning[0] = '\0';
    state->permanent_error = 0;
    state->dns_applied = 0;
    state->dns_backend = 0;
    state->dns_down_at = 0;
    state->dns_retry_at = 0;
    state->route_heal_at = 0;
    memset(state->route_skipped, 0, sizeof(state->route_skipped));
    memset(state->route_cache_valid, 0, sizeof(state->route_cache_valid));
    if (state->dns)
        state->dns_skipped_local = 0;
    macos_scutil_remove_dns(0);
    if (access("/sbin/ifconfig", X_OK) || access("/sbin/route", X_OK)) {
        state->permanent_error = 1;
        return "SD-WAN requires /sbin/ifconfig and /sbin/route";
    }
    char ifname[IFNAMSIZ];
    state->fd = open_utun(ifname);
    if (state->fd < 0) {
        int saved = errno;
        if (saved == EPERM || saved == EACCES)
            state->permanent_error = 1;
        snprintf(state->error, sizeof(state->error),
                 "SD-WAN cannot create a macOS utun interface (errno=%d: %s)", saved, strerror(saved));
        return state->error;
    }
    snprintf(state->ifname, sizeof(state->ifname), "%s", ifname);
    char local[16], mtu[8], detail[112];
    ipv4_text(local, state->address);
    snprintf(mtu, sizeof(mtu), "%u", FP_SDWAN_MTU);
    char *cfg[] = {"ifconfig", ifname, "inet", local, local, "mtu", mtu, "up", NULL};
    if (run_cmd("/sbin/ifconfig", cfg, detail, sizeof(detail))) {
        fp_sdwan_stop(state);
        snprintf(state->error, sizeof(state->error),
                 "SD-WAN could not configure %s (%s)", ifname, detail[0] ? detail : "ifconfig failed");
        return state->error;
    }
    memset(state->route_skipped, 0, sizeof(state->route_skipped));
    memset(state->route_installed, 0, sizeof(state->route_installed));
    memset(state->route_cache_valid, 0, sizeof(state->route_cache_valid));
    int dns_lpm = sdwan_dns_lpm_route(state);
    for (unsigned i = 0; i < state->route_count; ++i) {
        const fp_sdwan_route *route = &state->routes[i];
        if (route->owner < 0)
            continue;
        char target[19];
        if (posix_route_on_local_lan(route->network, route->bits, ifname)) {
            if (i < FP_SDWAN_MAX_ROUTES)
                state->route_skipped[i] = 1;
            if ((int)i == dns_lpm)
                state->dns_skipped_local = 1;
            cidr(target, route->network, route->bits);
            snprintf(state->nat_warning, sizeof(state->nat_warning),
                     "SD-WAN skipped peer route %s (already on local LAN)", target);
            continue;
        }
        if (i < FP_SDWAN_MAX_ROUTES && state->route_lan_bypass[i])
            continue;
        if (route->bits == 32) {
            ipv4_text(target, route->network);
            char *add[] = {"route", "-n", "add", "-host", target, "-interface", ifname, NULL};
            if (run_cmd("/sbin/route", add, detail, sizeof(detail))) {
                fp_sdwan_stop(state);
                if (fp_sdwan_is_permanent_route_error(detail))
                    state->permanent_error = 1;
                snprintf(state->error, sizeof(state->error),
                         "SD-WAN route add %s failed (%s)", target, detail[0] ? detail : "conflict");
                return state->error;
            }
            if (i < FP_SDWAN_MAX_ROUTES)
                state->route_installed[i] = 1;
        } else {
            cidr(target, route->network, route->bits);
            char *add[] = {"route", "-n", "add", "-net", target, "-interface", ifname, NULL};
            if (run_cmd("/sbin/route", add, detail, sizeof(detail))) {
                fp_sdwan_stop(state);
                if (fp_sdwan_is_permanent_route_error(detail))
                    state->permanent_error = 1;
                snprintf(state->error, sizeof(state->error),
                         "SD-WAN route add %s failed (%s)", target, detail[0] ? detail : "conflict");
                return state->error;
            }
            if (i < FP_SDWAN_MAX_ROUTES)
                state->route_installed[i] = 1;
        }
    }
    if (sdwan_has_local_routes(state)) {
        if (!access("/usr/sbin/sysctl", X_OK)) {
            char *fwd[] = {"sysctl", "-w", "net.inet.ip.forwarding=1", NULL};
            (void)run_cmd("/usr/sbin/sysctl", fwd, NULL, 0);
        }
        macos_enable_pf_nat(state);
    }
    return NULL;
}

int fp_sdwan_set_dns(fp_sdwan *state, int enable) {
    if (!state)
        return -1;
    if (!enable) {
        if (state->dns_applied)
            macos_scutil_remove_dns(1);
        state->dns_applied = 0;
        state->dns_backend = 0;
        return 0;
    }
    if (!fp_sdwan_active(state) || !state->dns || state->ignore_dns || state->dns_skipped_local)
        return 0;
    if (state->dns_applied)
        return 1;
    if (posix_ip_is_local_self(state->dns, state->ifname)) {
        state->dns_skipped_local = 1;
        return 0;
    }
    if (access("/usr/sbin/scutil", X_OK))
        return -1;
    char ip_txt[16], script[256];
    sdwan_ipv4_text(ip_txt, state->dns);
    snprintf(script, sizeof(script),
             "d.init\n"
             "d.add ServerAddresses * %s\n"
             "d.add SupplementalMatchDomains * \"\"\n"
             "set State:/Network/Service/com.fastp2p.sdwan/DNS\n"
             "quit\n",
             ip_txt);
    char *argv[] = {"scutil", NULL};
    if (run_cmd_io("/usr/sbin/scutil", argv, script, NULL, 0))
        return -1;
    macos_flush_dns_cache();
    state->dns_backend = 1;
    state->dns_applied = 1;
    return 1;
}

void fp_sdwan_stop(fp_sdwan *state) {
    if (!state)
        return;
    (void)fp_sdwan_set_dns(state, 0);
    macos_scutil_remove_dns(0);
    macos_cleanup_pf_nat(state);
    if (state->fd >= 0)
        close(state->fd);
    state->fd = -1;
}

int fp_sdwan_read(fp_sdwan *state, uint8_t packet[FP_SDWAN_MTU]) {
    for (;;) {
        uint32_t family = 0;
        struct iovec iov[2] = {
            {.iov_base = &family, .iov_len = sizeof(family)},
            {.iov_base = packet, .iov_len = FP_SDWAN_MTU},
        };
        ssize_t n = readv(state->fd, iov, 2);
        if (n <= 0)
            return (int)n;
        if (n <= (ssize_t)sizeof(family))
            continue;
        if (ntohl(family) != AF_INET)
            continue;
        return (int)(n - (ssize_t)sizeof(family));
    }
}

void fp_sdwan_write(fp_sdwan *state, const uint8_t *packet, size_t length) {
    uint32_t family = (length > 0 && (packet[0] >> 4) == 6) ? htonl(AF_INET6) : htonl(AF_INET);
    struct iovec iov[2] = {
        {.iov_base = &family, .iov_len = sizeof(family)},
        {.iov_base = (void *)packet, .iov_len = length},
    };
    (void)writev(state->fd, iov, 2);
}

int fp_sdwan_sync_routes(fp_sdwan *state) {
    if (!state || state->fd < 0 || !state->ifname[0])
        return 0;
    int changed = 0;
    for (unsigned i = 0; i < state->route_count && i < FP_SDWAN_MAX_ROUTES; ++i) {
        const fp_sdwan_route *route = &state->routes[i];
        if (route->owner < 0)
            continue;
        int want = !state->route_skipped[i] && !state->route_lan_bypass[i];
        char target[19];
        if (!want && state->route_installed[i]) {
            if (route->bits == 32) {
                ipv4_text(target, route->network);
                char *del[] = {"route", "-n", "delete", "-host", target, "-interface", state->ifname, NULL};
                (void)run_cmd("/sbin/route", del, NULL, 0);
            } else {
                cidr(target, route->network, route->bits);
                char *del[] = {"route", "-n", "delete", "-net", target, "-interface", state->ifname, NULL};
                (void)run_cmd("/sbin/route", del, NULL, 0);
            }
            state->route_installed[i] = 0;
            ++changed;
        } else if (want && !state->route_installed[i]) {
            if (posix_route_on_local_lan(route->network, route->bits, state->ifname)) {
                if (!state->route_skipped[i]) {
                    state->route_skipped[i] = 1;
                    if (route->bits == 32 && ((route->network & prefix_mask(state->subnet_bits)) == state->subnet))
                        state->vnet_host_valid = 0;
                    memset(state->route_cache_valid, 0, sizeof(state->route_cache_valid));
                }
                continue;
            }
            int rc;
            if (route->bits == 32) {
                ipv4_text(target, route->network);
                char *add[] = {"route", "-n", "add", "-host", target, "-interface", state->ifname, NULL};
                rc = run_cmd("/sbin/route", add, NULL, 0);
            } else {
                cidr(target, route->network, route->bits);
                char *add[] = {"route", "-n", "add", "-net", target, "-interface", state->ifname, NULL};
                rc = run_cmd("/sbin/route", add, NULL, 0);
            }
            if (!rc) {
                state->route_installed[i] = 1;
                ++changed;
            }
        }
    }
    return changed > 0 ? 1 : 0;
}

int fp_sdwan_pin_physical_ipv4(const fp_sdwan *state, op_socket fd, uint32_t local_ipv4) {
    if (fd == OP_INVALID_SOCKET || !local_ipv4 || (local_ipv4 >> 24) == 127u)
        return -1;
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0 || !ifap)
        return -1;
    unsigned ifidx = 0;
    const char *skip_if = (state && state->ifname[0]) ? state->ifname : "";
    for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || !ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET)
            continue;
        if (!(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK))
            continue;
        if (skip_if[0] && !strcmp(ifa->ifa_name, skip_if))
            continue;
        uint32_t addr = ntohl(((const struct sockaddr_in *)ifa->ifa_addr)->sin_addr.s_addr);
        if (addr == local_ipv4) {
            ifidx = if_nametoindex(ifa->ifa_name);
            break;
        }
    }
    freeifaddrs(ifap);
    if (!ifidx)
        return -1;
    if (op_setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &ifidx, (op_socklen)sizeof(ifidx)) != 0)
        return -1;
    return 0;
}

int fp_sdwan_bind_physical_ipv4(const fp_sdwan *state, op_socket fd, uint32_t local_ipv4) {
    if (fp_sdwan_pin_physical_ipv4(state, fd, local_ipv4) != 0)
        return -1;
    struct sockaddr_in src = {0};
    src.sin_family = AF_INET;
    src.sin_addr.s_addr = htonl(local_ipv4);
    src.sin_port = 0;
    return op_bind(fd, (const struct sockaddr *)&src, (op_socklen)sizeof(src)) == 0 ? 0 : -1;
}
#elif !defined(_WIN32)
const char *fp_sdwan_check(void) {
    return "SD-WAN TUN is unavailable on this platform";
}
const char *fp_sdwan_check_capability(void) {
    return fp_sdwan_check();
}
const char *fp_sdwan_start(fp_sdwan *state) {
    (void)state;
    return fp_sdwan_check();
}
void fp_sdwan_stop(fp_sdwan *state) { (void)state; }
int fp_sdwan_set_dns(fp_sdwan *state, int enable) {
    (void)state;
    (void)enable;
    return 0;
}
int fp_sdwan_read(fp_sdwan *state, uint8_t packet[FP_SDWAN_MTU]) {
    (void)state;
    (void)packet;
    return -1;
}
void fp_sdwan_write(fp_sdwan *state, const uint8_t *packet, size_t length) {
    (void)state;
    (void)packet;
    (void)length;
}
#endif

int fp_sdwan_attach(fp_sdwan *state, int fd) {
#if defined(__ANDROID__) || defined(__OHOS__) || defined(FASTP2P_IOS)
    if (!state || state->fd >= 0 || fd < 0)
        return -1;
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK))
        return -1;
    state->fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (state->fd >= 0)
        state->external_tun = 1;
    return state->fd >= 0 ? 0 : -1;
#else
    (void)state;
    (void)fd;
    return -1;
#endif
}

int fp_sdwan_replace(fp_sdwan *state, int fd) {
#if defined(__ANDROID__) || defined(__OHOS__) || defined(FASTP2P_IOS)
    if (!state || fd < 0)
        return -1;
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK))
        return -1;
    int next = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (next < 0)
        return -1;
    if (state->fd >= 0)
        close(state->fd);
    state->fd = next;
    state->external_tun = 1;
    state->read_errors = 0;
    return 0;
#else
    (void)state;
    (void)fd;
    return -1;
#endif
}

#if !(defined(__linux__) && !defined(__ANDROID__) && !defined(__OHOS__))
int fp_sdwan_heal(fp_sdwan *state) {
    (void)state;
    return 0;
}
#endif

#if !(defined(__linux__) && !defined(__ANDROID__) && !defined(__OHOS__)) && !defined(__APPLE__) && !defined(_WIN32)
int fp_sdwan_sync_routes(fp_sdwan *state) {
    (void)state;
    return 0;
}
int fp_sdwan_pin_physical_ipv4(const fp_sdwan *state, op_socket fd, uint32_t local_ipv4) {
    (void)state;
    (void)fd;
    (void)local_ipv4;
    return -1;
}
int fp_sdwan_bind_physical_ipv4(const fp_sdwan *state, op_socket fd, uint32_t local_ipv4) {
    (void)state;
    (void)fd;
    (void)local_ipv4;
    return -1;
}
#endif

#ifndef _WIN32
int fp_sdwan_reconfigure_inplace(fp_sdwan *old_state, fp_sdwan *new_state, const char **error_out) {
    if (error_out)
        *error_out = NULL;
#if defined(__ANDROID__) || defined(__OHOS__) || defined(FASTP2P_IOS)
    if (old_state && new_state && old_state->fd >= 0 &&
#if defined(FASTP2P_IOS)
        old_state->external_tun &&
#endif
        old_state->address == new_state->address &&
        old_state->subnet == new_state->subnet &&
        old_state->subnet_bits == new_state->subnet_bits &&
        old_state->dns == new_state->dns &&
        old_state->ignore_dns == new_state->ignore_dns &&
        old_state->route_count == new_state->route_count) {
        int same_routes = 1;
        for (unsigned i = 0; i < old_state->route_count; ++i) {
            if (old_state->routes[i].network != new_state->routes[i].network ||
                old_state->routes[i].bits != new_state->routes[i].bits ||
                (old_state->routes[i].owner < 0) != (new_state->routes[i].owner < 0)) {
                same_routes = 0;
                break;
            }
        }
        if (same_routes) {
            new_state->fd = old_state->fd;
            new_state->external_tun = old_state->external_tun;
            old_state->fd = -1;
            old_state->external_tun = 0;
            if (old_state->ifname[0] && !new_state->ifname[0])
                snprintf(new_state->ifname, sizeof(new_state->ifname), "%s", old_state->ifname);
            new_state->rx_from_peer = old_state->rx_from_peer;
            new_state->rx_packets = old_state->rx_packets;
            new_state->tx_packets = old_state->tx_packets;
            new_state->dns_applied = old_state->dns_applied;
            new_state->dns_backend = old_state->dns_backend;
            new_state->dns_skipped_local = old_state->dns_skipped_local;
            return 1;
        }
    }
#else
    (void)old_state;
    (void)new_state;
#endif
    return 0;
}
#endif
