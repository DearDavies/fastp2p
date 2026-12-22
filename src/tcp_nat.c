#include "tcp_nat.h"
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <process.h>
#endif

#define SECOND UINT64_C(1000000000)
#define PUNCH_SAMPLE_TIMEOUT UINT64_C(450000000)
#define ALLOC_SAMPLE_TIMEOUT UINT64_C(650000000)
#define TCP_RESOLVE_INTERVAL (200 * SECOND / 1000)

typedef struct {
    char host[254];
    uint16_t port;
    uint32_t tag;
    uint32_t gen;
} fp_tcp_resolve_job;
struct fp_tcp_resolver {
#ifdef _WIN32
    HANDLE thread;
    SRWLOCK lock;
    CONDITION_VARIABLE cv;
#else
    pthread_t thread;
    pthread_mutex_t lock;
    pthread_cond_t cv;
#endif
    int started, stopping, orphan;
    uint32_t generation;
    fp_tcp_resolve_fn resolve;
    void (*wake_fn)(void *);
    void *wake_user;
    fp_tcp_resolve_job jobs[FP_TCP_RESOLVE_QUEUE];
    unsigned job_head, job_count, inflight;
    fp_tcp_resolve_answer answers[FP_TCP_RESOLVE_QUEUE];
    unsigned answer_head, answer_count;
};

static void resolver_lock(fp_tcp_resolver *r) {
#ifdef _WIN32
    AcquireSRWLockExclusive(&r->lock);
#else
    pthread_mutex_lock(&r->lock);
#endif
}
static void resolver_unlock(fp_tcp_resolver *r) {
#ifdef _WIN32
    ReleaseSRWLockExclusive(&r->lock);
#else
    pthread_mutex_unlock(&r->lock);
#endif
}
static void resolver_wake(fp_tcp_resolver *r) {
#ifdef _WIN32
    WakeConditionVariable(&r->cv);
#else
    pthread_cond_signal(&r->cv);
#endif
}
static void resolver_wake_all(fp_tcp_resolver *r) {
#ifdef _WIN32
    WakeAllConditionVariable(&r->cv);
#else
    pthread_cond_broadcast(&r->cv);
#endif
}
static int platform_resolve(const char *host, uint16_t port, op_addr *out) {
    struct addrinfo hints = {0}, *addresses = NULL;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, NULL, &hints, &addresses) || !addresses)
        return -1;
    memset(out, 0, sizeof(*out));
    out->len = (op_socklen)addresses->ai_addrlen;
    if (out->len > (op_socklen)sizeof(out->u.storage))
        out->len = (op_socklen)sizeof(out->u.storage);
    memcpy(&out->u.storage, addresses->ai_addr, out->len);
    freeaddrinfo(addresses);
    op_addr_set_port(out, port);
    return 0;
}
#ifdef _WIN32
static unsigned __stdcall resolver_worker(void *arg) {
#else
static void *resolver_worker(void *arg) {
#endif
    fp_tcp_resolver *r = arg;
    for (;;) {
        char host[254];
        uint16_t port = 0;
        uint32_t tag = 0, job_gen = 0;
        int have = 0;
        resolver_lock(r);
        while (!r->stopping && !r->job_count) {
#ifdef _WIN32
            SleepConditionVariableSRW(&r->cv, &r->lock, INFINITE, 0);
#else
            pthread_cond_wait(&r->cv, &r->lock);
#endif
        }
        if (!r->stopping && r->job_count) {
            memcpy(host, r->jobs[r->job_head].host, sizeof(host));
            port = r->jobs[r->job_head].port;
            tag = r->jobs[r->job_head].tag;
            job_gen = r->jobs[r->job_head].gen;
            r->job_head = (r->job_head + 1) % FP_TCP_RESOLVE_QUEUE;
            --r->job_count;
            ++r->inflight;
            have = 1;
        }
        resolver_unlock(r);
        if (!have)
            break;
        fp_tcp_resolve_answer answer;
        memset(&answer, 0, sizeof(answer));
        answer.port = port;
        answer.tag = tag;
        answer.ok = r->resolve && !r->resolve(host, port, &answer.address);
        resolver_lock(r);
        if (r->inflight)
            --r->inflight;
        if (!r->stopping && job_gen == r->generation && r->answer_count < FP_TCP_RESOLVE_QUEUE) {
            r->answers[(r->answer_head + r->answer_count) % FP_TCP_RESOLVE_QUEUE] = answer;
            ++r->answer_count;
            if (r->wake_fn)
                r->wake_fn(r->wake_user);
        }
        resolver_unlock(r);
    }
    resolver_lock(r);
    int orphan = r->orphan;
    resolver_unlock(r);
    if (orphan) {
#ifndef _WIN32
        pthread_cond_destroy(&r->cv);
        pthread_mutex_destroy(&r->lock);
#endif
        free(r);
    }
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}
fp_tcp_resolver *fp_resolver_start(fp_tcp_resolve_fn resolve) {
    fp_tcp_resolver *r = calloc(1, sizeof(*r));
    if (!r)
        return NULL;
    r->resolve = resolve ? resolve : platform_resolve;
#ifdef _WIN32
    InitializeSRWLock(&r->lock);
    InitializeConditionVariable(&r->cv);
    r->thread = (HANDLE)_beginthreadex(NULL, 0, resolver_worker, r, 0, NULL);
    if (!r->thread) {
        free(r);
        return NULL;
    }
#else
    if (pthread_mutex_init(&r->lock, NULL)) {
        free(r);
        return NULL;
    }
    if (pthread_cond_init(&r->cv, NULL)) {
        pthread_mutex_destroy(&r->lock);
        free(r);
        return NULL;
    }
    if (pthread_create(&r->thread, NULL, resolver_worker, r)) {
        pthread_cond_destroy(&r->cv);
        pthread_mutex_destroy(&r->lock);
        free(r);
        return NULL;
    }
#endif
    r->started = 1;
    return r;
}
void fp_resolver_set_wake(fp_tcp_resolver *r, void (*wake)(void *), void *user) {
    if (!r)
        return;
    resolver_lock(r);
    r->wake_fn = wake;
    r->wake_user = user;
    resolver_unlock(r);
}
void fp_resolver_stop(fp_tcp_resolver *r, int wait) {
    if (!r)
        return;
    resolver_lock(r);
#ifdef _WIN32
    HANDLE thread = r->thread;
#else
    pthread_t thread = r->thread;
#endif
    r->stopping = 1;
    r->wake_fn = NULL;
    r->wake_user = NULL;
    if (!wait)
        r->orphan = 1;
    resolver_wake_all(r);
    resolver_unlock(r);
    if (!wait) {
#ifdef _WIN32
        CloseHandle(thread);
#else
        pthread_detach(thread);
#endif
        return;
    }
#ifdef _WIN32
    WaitForSingleObject(thread, INFINITE);
    CloseHandle(thread);
#else
    pthread_join(thread, NULL);
    pthread_cond_destroy(&r->cv);
    pthread_mutex_destroy(&r->lock);
#endif
    free(r);
}
int fp_resolver_submit(fp_tcp_resolver *r, const char *host, uint16_t port, uint32_t tag) {
    if (!r || !host || !*host)
        return 0;
    resolver_lock(r);
    int room = !r->stopping && r->job_count + r->inflight + r->answer_count < FP_TCP_RESOLVE_QUEUE;
    if (room) {
        unsigned slot = (r->job_head + r->job_count) % FP_TCP_RESOLVE_QUEUE;
        snprintf(r->jobs[slot].host, sizeof(r->jobs[slot].host), "%s", host);
        r->jobs[slot].port = port;
        r->jobs[slot].tag = tag;
        r->jobs[slot].gen = r->generation;
        ++r->job_count;
        resolver_wake(r);
    }
    resolver_unlock(r);
    return room;
}
unsigned fp_resolver_drain(fp_tcp_resolver *r, fp_tcp_resolve_answer *out, unsigned max) {
    if (!r || !out || !max)
        return 0;
    resolver_lock(r);
    unsigned n = 0;
    while (n < max && r->answer_count) {
        out[n] = r->answers[r->answer_head];
        ++n;
        r->answer_head = (r->answer_head + 1) % FP_TCP_RESOLVE_QUEUE;
        --r->answer_count;
    }
    resolver_unlock(r);
    return n;
}
int fp_resolver_running(const fp_tcp_resolver *r) {
    return r && r->started;
}
static int resolver_start(fp_tcp_nat *s) {
    if (s->resolver)
        return 1;
    s->resolver = fp_resolver_start(s->resolve);
    if (s->resolver && s->wake_fn)
        fp_resolver_set_wake(s->resolver, s->wake_fn, s->wake_user);
    return s->resolver != NULL;
}
static void resolver_stop(fp_tcp_nat *s, int wait) {
    fp_tcp_resolver *r = s->resolver;
    s->resolver = NULL;
    fp_resolver_stop(r, wait);
}
static void resolver_reset_or_detach(fp_tcp_nat *s) {
    if (!s->resolver)
        return;
    int busy = 0;
    resolver_lock(s->resolver);
    busy = s->resolver->inflight > 0;
    if (!busy) {
        s->resolver->job_head = s->resolver->job_count = 0;
        s->resolver->answer_head = s->resolver->answer_count = 0;
        ++s->resolver->generation;
    }
    resolver_unlock(s->resolver);
    if (busy)
        resolver_stop(s, 0);
}
static int resolver_submit(fp_tcp_nat *s, const fp_stun_server *servers, unsigned count) {
    fp_tcp_resolver *r = s->resolver;
    if (!r || count > FP_TCP_RESOLVE_QUEUE)
        return 0;
    resolver_lock(r);
    int room = !r->stopping &&
               r->job_count + r->inflight + r->answer_count + count <= FP_TCP_RESOLVE_QUEUE;
    for (unsigned i = 0; room && i < count; ++i) {
        unsigned slot = (r->job_head + r->job_count) % FP_TCP_RESOLVE_QUEUE;
        snprintf(r->jobs[slot].host, sizeof(r->jobs[slot].host), "%s", servers[i].host);
        r->jobs[slot].port = servers[i].port;
        r->jobs[slot].tag = i;
        r->jobs[slot].gen = r->generation;
        ++r->job_count;
    }
    if (room && count)
        resolver_wake(r);
    resolver_unlock(r);
    return room;
}
static unsigned resolver_drain(fp_tcp_nat *s, fp_tcp_resolve_answer *out, unsigned max) {
    return fp_resolver_drain(s->resolver, out, max);
}
void fp_tcp_nat_set_resolver(fp_tcp_nat *s, fp_tcp_resolve_fn resolve) {
    if (s)
        s->resolve = resolve;
}
void fp_tcp_nat_set_wake(fp_tcp_nat *s, void (*wake)(void *), void *user) {
    if (!s)
        return;
    s->wake_fn = wake;
    s->wake_user = user;
    if (s->resolver)
        fp_resolver_set_wake(s->resolver, wake, user);
}
void fp_tcp_nat_set_inline_resolution(fp_tcp_nat *s, int on) {
    if (s)
        s->inline_resolution = on;
}
int fp_tcp_nat_resolver_running(const fp_tcp_nat *s) {
    return s && s->resolver && s->resolver->started;
}
static uint16_t be16(const uint8_t *p) { return (uint16_t)((unsigned)p[0] << 8 | p[1]); }
static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0]<<24 | (uint32_t)p[1]<<16 | (uint32_t)p[2]<<8 | p[3]; }

int fp_tcp_stun_response(const uint8_t *p, size_t n, const uint8_t tid[12], struct sockaddr_in *out) {
    if (n < 20) return 0;
    size_t body = be16(p + 2);
    if (be16(p) != 0x0101 || be32(p + 4) != 0x2112a442 || memcmp(p + 8, tid, 12) ||
        (body & 3) || body > 1004) return -1;
    if (n < 20 + body) return 0;
    struct sockaddr_in mapped = {0}, plain = {0};
    int found = 0, plain_found = 0;
    for (size_t at = 20; at < 20 + body;) {
        if (20 + body - at < 4) return -1;
        unsigned type = be16(p + at), size = be16(p + at + 2);
        at += 4;
        size_t padded = ((size_t)size + 3) & ~(size_t)3;
        if (padded > 20 + body - at) return -1;
        if (type == 0x0020 || type == 0x0001) {
            if (size < 4 || p[at] != 0) return -1;
            if (p[at + 1] == 1) {
                if (size != 8) return -1;
                uint16_t port = be16(p + at + 2);
                uint32_t ip = be32(p + at + 4);
                if (type == 0x0020) { port ^= 0x2112; ip ^= 0x2112a442; }
                if (!port || !ip || ip == UINT32_MAX || (ip >> 28) == 14) return -1;
                struct sockaddr_in value = {.sin_family = AF_INET, .sin_port = htons(port),
                                             .sin_addr = {.s_addr = htonl(ip)}};
                if (type == 0x0020) {
                    if (found && (mapped.sin_port != value.sin_port || mapped.sin_addr.s_addr != value.sin_addr.s_addr)) return -1;
                    mapped = value; found = 1;
                } else { plain = value; plain_found = 1; }
            } else if (p[at + 1] != 2 || size != 20) return -1;
        }
        at += padded;
    }
    if (!found && !plain_found) return -1;
    *out = found ? mapped : plain;
    return 1;
}

static void v6_only(op_socket fd, int family) {
    if (family != OP_FAM_V6) return;
    int one = 1;
    op_setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
}

static inline unsigned slot_limit(const fp_tcp_family *k) {
    if (!k || k->slot_cap <= FP_TCP_PROBE_SLOTS)
        return FP_TCP_PROBE_SLOTS;
    return k->slot_cap <= FP_TCP_SUBPOOL_SLOTS ? k->slot_cap : FP_TCP_SUBPOOL_SLOTS;
}

static void family_close(fp_tcp_family *k) {
    if (k->fd >= 0) op_close(k->fd);
    k->fd = -1;
    for (unsigned i = 0; i < FP_TCP_PROBE_MAX; ++i) {
        if (k->held[i] >= 0) op_close(k->held[i]);
        k->held[i] = -1;
    }
    k->held_count = 0;
    unsigned sl = slot_limit(k);
    for (unsigned i = 0; i < sl; ++i) {
        if (k->slots[i].fd >= 0) op_close(k->slots[i].fd);
        k->slots[i].fd = -1;
        k->slots[i].target = -1;
        k->slots[i].phase = 0;
    }
    k->inflight = 0;
    k->phase = 0;
    k->resolving = 0;
    k->awaiting = 0;
    k->prepared = 0;
}
void fp_tcp_nat_init(fp_tcp_nat *s) {
    memset(s, 0, sizeof(*s));
    for (int f = 0; f < OP_FAM_COUNT; ++f) {
        fp_tcp_family *k = &s->family[f];
        k->fd = -1;
        k->type = FP_NAT_UNKNOWN;
        for (unsigned i = 0; i < FP_TCP_PROBE_MAX; ++i) k->held[i] = -1;
        for (unsigned i = 0; i < FP_TCP_SUBPOOL_SLOTS; ++i) {
            k->slots[i].fd = -1;
            k->slots[i].target = -1;
        }
    }
}
int fp_tcp_nat_configure(fp_tcp_nat *s, json_object *servers) {
    if (!servers) return 0;
    if (!json_object_is_type(servers, json_type_array) || json_object_array_length(servers) > FP_TCP_STUN_MAX) return -1;
    fp_stun_server parsed[FP_TCP_STUN_MAX] = {0};
    unsigned count = (unsigned)json_object_array_length(servers);
    for (unsigned i = 0; i < count; ++i) {
        json_object *entry = json_object_array_get_idx(servers, i);
        if (!json_object_is_type(entry, json_type_string)) return -1;
        const char *text = json_object_get_string(entry), *colon = strrchr(text, ':');
        size_t length = colon ? (size_t)(colon - text) : strlen(text);
        if (!length || length >= sizeof(parsed[i].host) || strlen(text) != (size_t)json_object_get_string_len(entry)) return -1;
        for (size_t k = 0; k < length; ++k) {
            unsigned char c = (unsigned char)text[k];
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '-')) return -1;
        }
        unsigned port = 3478;
        if (colon) {
            if (!colon[1]) return -1;
            port = 0;
            for (const char *p = colon + 1; *p; ++p) {
                if (*p < '0' || *p > '9' || port > 6553) return -1;
                port = port * 10 + (unsigned)(*p - '0');
            }
            if (!port || port > 65535) return -1;
        }
        memcpy(parsed[i].host, text, length); parsed[i].port = (uint16_t)port;
    }
    memcpy(s->servers, parsed, sizeof(parsed)); s->server_count = count;
    return 0;
}
void fp_tcp_nat_reset_async(fp_tcp_nat *s) {
    s->step_last_ns = s->step_max_ns = 0;
    s->step_slow = 0;
    resolver_reset_or_detach(s);
    for (int f = 0; f < OP_FAM_COUNT; ++f)
        family_close(&s->family[f]);
}
void fp_tcp_nat_close(fp_tcp_nat *s) {
    s->step_last_ns = s->step_max_ns = 0;
    s->step_slow = 0;
    resolver_stop(s, 1);
    for (int f = 0; f < OP_FAM_COUNT; ++f)
        family_close(&s->family[f]);
}
static void family_begin(fp_tcp_family *k, const op_addr *gateway, int index,
                         const fp_stun_server *servers, unsigned count, int have_worker) {
    (void)servers;
    k->samples = k->destinations = 0;
    k->collected = 0;
    k->addr_only_dep = 0;
    k->source_port = 0;
    memset(k->local_ports, 0, sizeof(k->local_ports));
    memset(k->mapped, 0, sizeof(k->mapped));
    k->next_cycle = 0;
    k->type = FP_NAT_UNKNOWN;
    k->prepared = 0;
    k->target_count = 0;
    k->resolving = 0;
    k->awaiting = 0;
    k->resolve_index = k->resolved = 0;
    k->next_resolve_at = 0;
    k->resolve_cost = 0;
    if (!gateway || !gateway->len || op_family_index(op_addr_family(gateway)) != index)
        return;
    if (op_addr_routable(gateway)) {
        for (unsigned i = 0; i < 2; ++i) {
            memset(&k->targets[i], 0, sizeof(k->targets[i]));
            op_addr_copy(&k->targets[i].address, gateway);
            op_addr_set_port(&k->targets[i].address, (uint16_t)(27180 + i));
            k->targets[i].stun = 0;
        }
        k->target_count = 2;
    }
    if (index == OP_FAM_V4 && count) {
        if (have_worker)
            k->awaiting = count;
        else
            k->resolving = 1;
        return;
    }
    if (k->target_count >= 2)
        k->prepared = 1;
}
static void family_add_target(fp_tcp_family *k, const op_addr *address, uint16_t port) {
    op_addr resolved = *address;
    op_addr_set_port(&resolved, port);
    for (unsigned q = 0; q < k->target_count; ++q)
        if (op_addr_equal(&resolved, &k->targets[q].address) &&
            op_addr_port(&resolved) == op_addr_port(&k->targets[q].address))
            return;
    if (k->target_count < FP_TCP_PROBE_MAX)
        k->targets[k->target_count++] = (fp_tcp_probe_target){.address = resolved, .stun = 1};
}
static void family_apply_answers(fp_tcp_family *k, const fp_tcp_resolve_answer *batch, unsigned n) {
    for (unsigned i = 0; i < n && k->awaiting; ++i) {
        if (batch[i].ok)
            family_add_target(k, &batch[i].address, batch[i].port);
        ++k->resolved;
        --k->awaiting;
    }
    if (!k->awaiting && !k->resolving && k->target_count >= 2)
        k->prepared = 1;
}
static void family_resolve_step(fp_tcp_family *k, int index, const fp_stun_server *servers,
                                unsigned count, uint64_t now, fp_tcp_resolve_fn resolve) {
    (void)index;
    if (!k->resolving || now < k->next_resolve_at)
        return;
    if (k->resolve_index < count) {
        const fp_stun_server *server = &servers[k->resolve_index++];
        uint64_t started = op_monotonic_ns();
        op_addr resolved;
        memset(&resolved, 0, sizeof(resolved));
        if (!resolve(server->host, server->port, &resolved))
            family_add_target(k, &resolved, server->port);
        ++k->resolved;
        k->resolve_cost = op_monotonic_ns() - started;
        uint64_t wait = k->resolve_cost > TCP_RESOLVE_INTERVAL ? k->resolve_cost : TCP_RESOLVE_INTERVAL;
        k->next_resolve_at = now + wait;
    }
    if (k->resolve_index >= count)
        k->resolving = 0;
    if (!k->resolving && k->target_count >= 2)
        k->prepared = 1;
}
void fp_tcp_nat_prepare(fp_tcp_nat *s, const op_addr gateway[OP_FAM_COUNT], int families) {
    fp_tcp_resolve_fn want_resolve = s->resolve ? s->resolve : platform_resolve;
    if (s->inline_resolution || (s->resolver && s->resolver->resolve != want_resolve)) {
        resolver_stop(s, 0);
    } else {
        resolver_reset_or_detach(s);
    }
    for (int f = 0; f < OP_FAM_COUNT; ++f) family_close(&s->family[f]);
    if (!s->inline_resolution && !resolver_start(s))
        s->resolver = NULL;
    for (int f = 0; f < OP_FAM_COUNT; ++f) {
        fp_tcp_family *k = &s->family[f];
        if (!(families & (1 << f)))
            continue;
        family_begin(k, &gateway[f], f, s->servers, s->server_count, s->resolver != NULL);
        memset(&k->bind_addr, 0, sizeof(k->bind_addr));
        if (f == OP_FAM_V6 && s->v6_bind_addr.len &&
            op_addr_family(&s->v6_bind_addr) == AF_INET6)
            k->bind_addr = s->v6_bind_addr;
        k->gateway_probe_v4 = s->gateway_probe_v4;
        k->obs_ttl = 0;
        k->init_ttl = 0;
        if (f == OP_FAM_V4 && k->awaiting && !resolver_submit(s, s->servers, s->server_count)) {
            k->awaiting = 0;
            k->resolving = 1;
        }
    }
}
void fp_tcp_nat_prepare_v6(fp_tcp_nat *s, const op_addr *gateway_v6) {
    if (!s || !gateway_v6 || !gateway_v6->len || op_addr_family(gateway_v6) != AF_INET6)
        return;
    fp_tcp_family *k = &s->family[OP_FAM_V6];
    if (k->phase || k->resolving || k->awaiting)
        return;
    family_close(k);
    family_begin(k, gateway_v6, OP_FAM_V6, NULL, 0, 0);
    memset(&k->bind_addr, 0, sizeof(k->bind_addr));
    if (s->v6_bind_addr.len && op_addr_family(&s->v6_bind_addr) == AF_INET6)
        k->bind_addr = s->v6_bind_addr;
    k->obs_ttl = 0;
    k->init_ttl = 0;
}
static int connected(op_socket fd) {
    op_pollfd poll = {.fd = fd, .events = POLLOUT};
    int ready = op_poll(&poll, 1, 0);
    if (ready <= 0) return ready;
    if ((poll.revents & (POLLERR | POLLHUP | POLLNVAL)) || !(poll.revents & POLLOUT))
        return -1;
    int error = 0; op_socklen length = sizeof(error);
    if (op_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) || error) return -1;
    return 1;
}
static fp_tcp_slot *slot_free(fp_tcp_family *k) {
    unsigned sl = slot_limit(k);
    for (unsigned i = 0; i < sl; ++i)
        if (k->slots[i].target < 0) return &k->slots[i];
    return NULL;
}
static void slot_release(fp_tcp_family *k, fp_tcp_slot *s) {
    if (s->fd >= 0) {
        if (k->held_count < FP_TCP_PROBE_MAX)
            k->held[k->held_count++] = s->fd;
        else
            op_close(s->fd);
    }
    s->fd = -1;
    s->target = -1;
    s->phase = 0;
    if (k->inflight) --k->inflight;
    ++k->index;
}
static void slot_launch(fp_tcp_family *k, int family, uint64_t now) {
    fp_tcp_slot *s = slot_free(k);
    if (!s || k->next_target >= k->target_count) return;
    unsigned index = k->next_target++;
    op_addr bind_to;
    memset(&bind_to, 0, sizeof(bind_to));
    s->fd = -1;
    if (k->source.len || (!k->fresh_source && k->source_port) || family != OP_FAM_V4) {
        int used_v6_bind = 0;
        if (k->source.len) {
            bind_to = k->source;
        } else if (family == OP_FAM_V6 && k->bind_addr.len) {
            bind_to = k->bind_addr;
            op_addr_set_port(&bind_to, (!k->fresh_source && k->source_port) ? k->source_port : 0);
            used_v6_bind = 1;
        } else if (!k->fresh_source && k->source_port) {
            if (op_addr_from_text(&bind_to, family == OP_FAM_V6 ? "::" : "0.0.0.0", k->source_port))
                return;
        } else if (op_addr_from_text(&bind_to, family == OP_FAM_V6 ? "::" : "0.0.0.0", 0)) {
            return;
        }
        s->fd = op_socket_open(op_index_family(family), SOCK_STREAM, 0);
        v6_only(s->fd, family);
        if (s->fd >= 0 && (op_reuse_socket(s->fd) || op_bind(s->fd, &bind_to.u.sa, bind_to.len))) {
            op_close(s->fd);
            s->fd = -1;
            if (used_v6_bind) {
                uint16_t bp = (!k->fresh_source && k->source_port) ? k->source_port : 0;
                if (!op_addr_from_text(&bind_to, "::", bp)) {
                    s->fd = op_socket_open(op_index_family(family), SOCK_STREAM, 0);
                    v6_only(s->fd, family);
                    if (s->fd >= 0 &&
                        (op_reuse_socket(s->fd) || op_bind(s->fd, &bind_to.u.sa, bind_to.len))) {
                        op_close(s->fd);
                        s->fd = -1;
                    }
                }
            }
        }
        if (s->fd < 0)
            return;
    } else {
        for (unsigned tr = 0; tr < 4u && s->fd < 0; ++tr) {
            uint16_t rraw = 0;
            if (RAND_bytes((unsigned char *)&rraw, sizeof(rraw)) != 1)
                break;
            uint16_t hp = (uint16_t)(42000u + (unsigned)(rraw % 13001u));
            if (op_addr_from_text(&bind_to, "0.0.0.0", hp))
                continue;
            op_socket cand = op_socket_open(op_index_family(family), SOCK_STREAM, 0);
            if (cand < 0)
                break;
            if (!op_reuse_socket(cand) && !op_bind(cand, &bind_to.u.sa, bind_to.len)) {
                s->fd = cand;
                break;
            }
            op_close(cand);
        }
        if (s->fd < 0) {
            if (op_addr_from_text(&bind_to, "0.0.0.0", 0))
                return;
            s->fd = op_socket_open(op_index_family(family), SOCK_STREAM, 0);
            if (s->fd < 0 || op_reuse_socket(s->fd) || op_bind(s->fd, &bind_to.u.sa, bind_to.len)) {
                if (s->fd >= 0) { op_close(s->fd); s->fd = -1; }
                return;
            }
        }
    }
    {
        op_addr bound;
        s->local_port = !op_addr_socketname(s->fd, &bound) ? op_addr_port(&bound) : 0;
        if (!k->source.len && !k->fresh_source && !k->source_port)
            k->source_port = s->local_port;
    }
    memset(s->request, 0, sizeof(s->request));
    if (k->targets[index].stun) {
        s->request[1] = 1; s->request[4] = 0x21; s->request[5] = 0x12;
        s->request[6] = 0xa4; s->request[7] = 0x42;
        if (RAND_bytes(s->request + 8, 12) != 1) { op_close(s->fd); s->fd = -1; return; }
        s->request_length = 20;
    } else if (k->gateway_probe_v4 && index < 2u && !k->targets[index].stun) {
        s->request[0] = '4';
        s->request_length = 1;
    } else {
        s->request[0] = '2';
        s->request_length = 1;
    }
    s->sent = s->received = 0;
    uint64_t timeout = k->slot_timeout_ns
                           ? k->slot_timeout_ns
                           : (k->source.len ? PUNCH_SAMPLE_TIMEOUT : 2800 * UINT64_C(1000000));
    s->deadline = now + timeout;
    s->target = (int)index;
    s->phase = 2;
    ++k->inflight;
    if (k->inflight > k->peak_inflight) k->peak_inflight = k->inflight;
    if (op_connect(s->fd, &k->targets[index].address.u.sa,
                   k->targets[index].address.len) && errno != EINPROGRESS)
        slot_release(k, s);
}
static void slot_step(fp_tcp_family *k, int family, fp_tcp_slot *s, uint64_t now) {
    if (s->target < 0) return;
    unsigned index = (unsigned)s->target;
    if (now >= s->deadline) { slot_release(k, s); return; }
    if (s->phase == 2) {
        int ready = connected(s->fd);
        if (ready < 0) { slot_release(k, s); return; }
        if (!ready) return;
        s->phase = 3;
    }
    if (s->phase == 3) {
        op_ssize sent = op_send(s->fd, s->request + s->sent, s->request_length - s->sent, MSG_NOSIGNAL);
        if (sent > 0) s->sent += (size_t)sent;
        else if (!sent || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) { slot_release(k, s); return; }
        if (s->sent != s->request_length) return;
        s->phase = 4;
    }
    op_ssize received = op_recv(s->fd, s->response + s->received, sizeof(s->response) - s->received, MSG_DONTWAIT);
    if (received > 0) s->received += (size_t)received;
    else if (!received || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) { slot_release(k, s); return; }
    op_addr mapped;
    memset(&mapped, 0, sizeof(mapped));
    int parsed;
    if (k->targets[index].stun) {
        struct sockaddr_in mapped4;
        memset(&mapped4, 0, sizeof(mapped4));
        parsed = fp_tcp_stun_response(s->response, s->received, s->request + 8, &mapped4);
        if (parsed > 0) {
            memset(&mapped, 0, sizeof(mapped));
            mapped.u.in = mapped4;
            mapped.len = (op_socklen)sizeof(mapped4);
        }
    } else {
        op_addr echo;
        unsigned obs_ttl = 0;
        parsed = fp_tcp_echo_response_ext(s->response, s->received, &echo, &obs_ttl);
        if (parsed > 0 && op_family_index(op_addr_family(&echo)) != family) parsed = -1;
        if (parsed > 0) {
            mapped = echo;
            if (obs_ttl >= 1u && obs_ttl <= 255u) {
                k->obs_ttl = (uint8_t)obs_ttl;
                int def_ttl = 0;
                op_socklen tlen = (op_socklen)sizeof(def_ttl);
                if (family == OP_FAM_V4 &&
                    !op_getsockopt(s->fd, IPPROTO_IP, IP_TTL, &def_ttl, &tlen) &&
                    def_ttl >= 1 && def_ttl <= 255)
                    k->init_ttl = (uint8_t)def_ttl;
#ifdef IPV6_UNICAST_HOPS
                else if (family == OP_FAM_V6 &&
                         !op_getsockopt(s->fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &def_ttl, &tlen) &&
                         def_ttl >= 1 && def_ttl <= 255)
                    k->init_ttl = (uint8_t)def_ttl;
#endif
            }
        }
    }
    if (parsed || s->received == sizeof(s->response)) {
        if (parsed > 0) {
            k->cycle_mapped[index] = mapped;
            k->cycle_local_port[index] = s->local_port;
            k->cycle_at[index] = now;
            k->cycle_ok[index] = 1;
            k->last_sample_at = now;
        }
        slot_release(k, s);
    }
}
static void cycle_finish(fp_tcp_family *k, uint64_t now) {
    for (unsigned i = 0; i < k->target_count && k->collected < FP_TCP_PROBE_MAX; ++i) {
        if (!k->cycle_ok[i]) continue;
        int known_ip = 0;
        for (unsigned q = 0; q < k->collected; ++q)
            if (op_addr_equal(&k->target_used[q], &k->targets[i].address)) known_ip = 1;
        if (!known_ip) ++k->collected_ips;
        k->target_used[k->collected] = k->targets[i].address;
        k->local_ports[k->collected] = k->cycle_local_port[i];
        k->sample_at[k->collected] = k->cycle_at[i] ? k->cycle_at[i] : now;
        k->mapped[k->collected++] = k->cycle_mapped[i];
    }
    k->samples = k->collected;
    k->destinations = k->collected_ips;
    k->type = FP_NAT_UNKNOWN;
    if (k->samples >= 2) {
        k->type = FP_NAT_STABLE;
        for (unsigned i = 1; i < k->samples; ++i)
            if (op_addr_port(&k->mapped[i]) != op_addr_port(&k->mapped[0]) ||
                !op_addr_equal(&k->mapped[i], &k->mapped[0])) k->type = FP_NAT_DEPENDENT;
        if (k->type == FP_NAT_DEPENDENT && k->samples >= 4 && k->destinations >= 3) {
            unsigned best = 0;
            for (unsigned i = 0; i < k->samples; ++i) {
                uint16_t pi = op_addr_port(&k->mapped[i]);
                if (!pi) continue;
                unsigned cnt = 0;
                for (unsigned j = 0; j < k->samples; ++j)
                    if (op_addr_port(&k->mapped[j]) == pi &&
                        op_addr_equal(&k->mapped[j], &k->mapped[i]))
                        ++cnt;
                if (cnt > best)
                    best = cnt;
            }
            if (best >= 3 && best * 3u >= k->samples * 2u)
                k->type = FP_NAT_STABLE;
        }
        int all_same_ip = 1;
        unsigned exact_local_match = 0;
        for (unsigned i = 0; i < k->samples; ++i) {
            if (i > 0 && !op_addr_equal(&k->mapped[i], &k->mapped[0]))
                all_same_ip = 0;
            uint16_t lpi = k->local_ports[i] >= 1024u ? k->local_ports[i] : k->source_port;
            if (lpi >= 1024u && op_addr_port(&k->mapped[i]) == lpi)
                ++exact_local_match;
        }
        if (k->type == FP_NAT_DEPENDENT && all_same_ip &&
            k->samples == 3 && k->destinations >= 2 && exact_local_match >= 2)
            k->type = FP_NAT_STABLE;
        if (k->type == FP_NAT_DEPENDENT && all_same_ip &&
            k->samples == 2 && exact_local_match == 1)
            k->next_cycle = now + 300 * SECOND;
        else
            k->next_cycle = 0;
    } else {
        k->next_cycle = 0;
    }
    for (unsigned i = 0; i < FP_TCP_PROBE_MAX; ++i) {
        if (k->held[i] >= 0) op_close(k->held[i]);
        k->held[i] = -1;
    }
    k->held_count = 0;
    unsigned sl = slot_limit(k);
    for (unsigned i = 0; i < sl; ++i) {
        if (k->slots[i].fd >= 0) op_close(k->slots[i].fd);
        k->slots[i].fd = -1;
        k->slots[i].target = -1;
        k->slots[i].phase = 0;
    }
    k->inflight = 0;
    k->phase = 0;
    k->measured_at = now;
    k->addr_only_dep = 0;
    if (k->type == FP_NAT_DEPENDENT) {
        unsigned pres_cnt = 0;
        for (unsigned i = 0; i < k->collected; ++i) {
            uint16_t lpi = k->local_ports[i] >= 1024u ? k->local_ports[i] : k->source_port;
            if (lpi >= 1024u && op_addr_port(&k->mapped[i]) == lpi)
                ++pres_cnt;
        }
        for (unsigned i = 0; i < k->collected && !k->addr_only_dep; ++i) {
            uint16_t lpi = k->local_ports[i] >= 1024u ? k->local_ports[i] : k->source_port;
            for (unsigned j = i + 1; j < k->collected; ++j) {
                uint16_t lpj = k->local_ports[j] >= 1024u ? k->local_ports[j] : k->source_port;
                if (lpi && lpj && lpi != lpj)
                    continue;
                if (op_addr_equal(&k->target_used[i], &k->target_used[j]) &&
                    op_addr_port(&k->target_used[i]) != op_addr_port(&k->target_used[j])) {
                    if (op_addr_equal(&k->mapped[i], &k->mapped[j]) &&
                        op_addr_port(&k->mapped[i]) == op_addr_port(&k->mapped[j])) {
                        if (!(k->collected >= 8u && lpi >= 1024u &&
                              op_addr_port(&k->mapped[i]) == lpi &&
                              pres_cnt * 4u <= k->collected))
                            k->addr_only_dep = 1;
                    }
                    break;
                }
            }
        }
    }
    if (!k->next_cycle)
        k->next_cycle = now + (k->type == FP_NAT_UNKNOWN ? 30 : 3600) * SECOND;
}
int fp_tcp_echo_response_ext(const uint8_t *p, size_t n, op_addr *out, unsigned *obs_ttl_out) {
    if (obs_ttl_out)
        *obs_ttl_out = 0;
    const uint8_t *end = memchr(p, '\n', n);
    if (!end) return n < 192 ? 0 : -1;
    size_t length = (size_t)(end - p);
    if (length >= 192 || memchr(p, 0, length)) return -1;
    if (length > 0 && p[length - 1] == '\r') --length;
    char text[192], address[INET6_ADDRSTRLEN + 1];
    memcpy(text, p, length); text[length] = 0;
    if (text[0] == '{') {
        json_object *j = json_tokener_parse(text);
        if (!j || !json_object_is_type(j, json_type_object)) {
            if (j) json_object_put(j);
            return -1;
        }
        json_object *ip_obj = NULL, *port_obj = NULL, *ttl_obj = NULL;
        const char *ip_str = NULL;
        if (json_object_object_get_ex(j, "ip", &ip_obj) &&
            json_object_is_type(ip_obj, json_type_string))
            ip_str = json_object_get_string(ip_obj);
        int64_t jport = 0;
        if (json_object_object_get_ex(j, "port", &port_obj) &&
            json_object_is_type(port_obj, json_type_int))
            jport = json_object_get_int64(port_obj);
        int64_t jttl = 0;
        if (json_object_object_get_ex(j, "obsTtl", &ttl_obj) &&
            json_object_is_type(ttl_obj, json_type_int))
            jttl = json_object_get_int64(ttl_obj);
        op_addr parsed;
        int bad = (!ip_str || !*ip_str || jport <= 0 || jport > 65535 ||
                   op_addr_from_text(&parsed, ip_str, (uint16_t)jport));
        json_object_put(j);
        if (bad) return -1;
        if (op_addr_family(&parsed) == AF_INET) {
            if (!parsed.u.in.sin_addr.s_addr) return -1;
        } else {
            static const uint8_t unspecified[16] = {0};
            if (!memcmp(parsed.u.in6.sin6_addr.s6_addr, unspecified, sizeof(unspecified)))
                return -1;
        }
        if (obs_ttl_out && jttl >= 1 && jttl <= 255)
            *obs_ttl_out = (unsigned)jttl;
        *out = parsed;
        return 1;
    }
    const char *ip, *port_text;
    if (text[0] == '[') {
        const char *close = strchr(text, ']');
        if (!close || close == text + 1 || close[1] != ':') return -1;
        size_t used = (size_t)(close - text - 1);
        if (used >= sizeof(address)) return -1;
        memcpy(address, text + 1, used); address[used] = 0;
        ip = address;
        port_text = close + 2;
    } else {
        const char *colon = strchr(text, ':');
        if (!colon || colon == text) return -1;
        size_t used = (size_t)(colon - text);
        if (used >= sizeof(address)) return -1;
        memcpy(address, text, used); address[used] = 0;
        ip = address;
        port_text = colon + 1;
    }
    unsigned port = 0;
    if (!*port_text) return -1;
    for (const char *digit = port_text; *digit; ++digit) {
        if (*digit < '0' || *digit > '9' || port > 6553) return -1;
        port = port * 10 + (unsigned)(*digit - '0');
    }
    if (!port || port > 65535) return -1;
    op_addr parsed;
    if (op_addr_from_text(&parsed, ip, (uint16_t)port)) return -1;
    if (op_addr_family(&parsed) == AF_INET) {
        if (!parsed.u.in.sin_addr.s_addr) return -1;
    } else {
        static const uint8_t unspecified[16] = {0};
        if (!memcmp(parsed.u.in6.sin6_addr.s6_addr, unspecified, sizeof(unspecified))) return -1;
    }
    *out = parsed;
    return 1;
}
int fp_tcp_echo_response(const uint8_t *p, size_t n, op_addr *out) {
    return fp_tcp_echo_response_ext(p, n, out, NULL);
}
static int family_step(fp_tcp_family *k, int family, uint64_t now) {
    if (!k->prepared) return 0;
    if (!k->phase) {
        if (now < k->next_cycle) return 0;
        k->phase = 1;
        k->index = k->collected = k->collected_ips = 0;
        k->source_port = 0;
        k->next_target = k->inflight = k->peak_inflight = k->held_count = 0;
        memset(k->cycle_ok, 0, sizeof(k->cycle_ok));
        memset(k->cycle_local_port, 0, sizeof(k->cycle_local_port));
        memset(k->local_ports, 0, sizeof(k->local_ports));
        memset(k->cycle_at, 0, sizeof(k->cycle_at));
        memset(k->sample_at, 0, sizeof(k->sample_at));
    }
    while (k->next_target < k->target_count && slot_free(k) && (!k->sequential || k->inflight == 0))
        slot_launch(k, family, now);
    unsigned sl = slot_limit(k);
    for (unsigned i = 0; i < sl; ++i) slot_step(k, family, &k->slots[i], now);
    while (k->next_target < k->target_count && slot_free(k) && (!k->sequential || k->inflight == 0))
        slot_launch(k, family, now);
    if (k->next_target == k->target_count && k->inflight == 0) {
        cycle_finish(k, now);
        return 1;
    }
    return 0;
}
int fp_tcp_nat_step(fp_tcp_nat *s, uint64_t now) {
    uint64_t entered = op_monotonic_ns();
    fp_tcp_resolve_answer batch[FP_TCP_RESOLVE_QUEUE];
    unsigned answered = resolver_drain(s, batch, FP_TCP_RESOLVE_QUEUE);
    if (answered)
        family_apply_answers(&s->family[OP_FAM_V4], batch, answered);
    int done = 0;
    for (int f = 0; f < OP_FAM_COUNT; ++f) {
        family_resolve_step(&s->family[f], f, s->servers, s->server_count, now,
                            s->resolve ? s->resolve : platform_resolve);
        if (family_step(&s->family[f], f, now)) done |= 1 << f;
    }
    uint64_t spent = op_monotonic_ns() - entered;
    s->step_last_ns = spent;
    if (spent > s->step_max_ns)
        s->step_max_ns = spent;
    if (spent > FP_TCP_STEP_SLOW_NS)
        ++s->step_slow;
    return done;
}
void fp_tcp_nat_step_stats(const fp_tcp_nat *s, uint64_t *last_ns, uint64_t *max_ns,
                           unsigned *slow) {
    if (last_ns)
        *last_ns = s ? s->step_last_ns : 0;
    if (max_ns)
        *max_ns = s ? s->step_max_ns : 0;
    if (slow)
        *slow = s ? s->step_slow : 0;
}
void fp_tcp_nat_step_stats_reset(fp_tcp_nat *s) {
    if (!s)
        return;
    s->step_max_ns = 0;
    s->step_slow = 0;
}

fp_tcp_family *fp_tcp_punch_sample_start(const fp_tcp_family *catalog, const op_addr *source,
                                       const op_addr *first_mapping) {
    if (catalog->target_count < 3)
        return NULL;
    fp_tcp_probe_target targets[FP_TCP_PROBE_MAX];
    unsigned count = 0;
    for (unsigned i = 1; i < catalog->target_count; ++i) {
        const fp_tcp_probe_target *target = &catalog->targets[i];
        int duplicate = op_addr_equal(&target->address, &catalog->targets[0].address);
        for (unsigned j = 0; j < count; ++j)
            duplicate |= op_addr_equal(&target->address, &targets[j].address);
        if (!duplicate)
            targets[count++] = *target;
    }
    if (count < 2)
        return NULL;
    fp_tcp_family *sample = calloc(1, sizeof(*sample));
    if (!sample)
        return NULL;
    sample->source = *source;
    sample->source_port = op_addr_port(source);
    sample->fd = -1;
    for (unsigned i = 0; i < FP_TCP_PROBE_MAX; ++i)
        sample->held[i] = -1;
    for (unsigned i = 0; i < FP_TCP_PROBE_SLOTS; ++i) {
        sample->slots[i].fd = -1;
        sample->slots[i].target = -1;
    }
    memcpy(sample->targets, targets, count * sizeof(targets[0]));
    sample->target_count = count;
    sample->target_used[0] = catalog->targets[0].address;
    sample->mapped[0] = *first_mapping;
    sample->sample_at[0] = op_monotonic_ns();
    sample->collected = sample->collected_ips = 1;
    sample->prepared = sample->phase = 1;
    return sample;
}

int fp_tcp_punch_sample_step(fp_tcp_family *sample, uint64_t now, unsigned *mapping, uint16_t *port) {
    unsigned local_map = FP_TCP_MAP_NONE;
    uint16_t local_port = 0;
    if (mapping)
        *mapping = FP_TCP_MAP_NONE;
    if (port)
        *port = 0;
    if (!sample)
        return 1;
    int fam = sample->target_count ? op_family_index(op_addr_family(&sample->targets[0].address))
                                   : op_family_index(op_addr_family(&sample->source));
    if (fam < 0)
        fam = OP_FAM_V4;
    if (!family_step(sample, fam, now))
        return 0;
    if (sample->samples < 2 || sample->destinations < 2)
        return 1;
    if (sample->destinations >= 3) {
        int step = (int)op_addr_port(&sample->mapped[1]) - op_addr_port(&sample->mapped[0]);
        int strict_ok = (step >= -1 && step <= 1);
        for (unsigned i = 1; strict_ok && i < sample->samples; ++i) {
            if (!op_addr_equal(&sample->mapped[i], &sample->mapped[0]) ||
                (int)op_addr_port(&sample->mapped[i]) - op_addr_port(&sample->mapped[i - 1]) != step)
                strict_ok = 0;
        }
        if (strict_ok) {
            local_map = step == 0 ? FP_TCP_MAP_STABLE : step > 0 ? FP_TCP_MAP_INCREMENT : FP_TCP_MAP_DECREMENT;
            local_port = op_addr_port(&sample->mapped[sample->samples - 1]);
            if (mapping)
                *mapping = local_map;
            if (port)
                *port = local_port;
            return 1;
        }
    }
    {
        unsigned best = 0, valid = 0;
        uint16_t best_port = 0;
        unsigned limit = sample->samples < FP_TCP_PROBE_MAX ? sample->samples : FP_TCP_PROBE_MAX;
        for (unsigned i = 0; i < limit; ++i) {
            uint16_t pi = op_addr_port(&sample->mapped[i]);
            if (!sample->mapped[i].len || !pi)
                continue;
            ++valid;
            unsigned cnt = 0;
            for (unsigned j = 0; j < limit; ++j)
                if (sample->mapped[j].len && op_addr_port(&sample->mapped[j]) == pi &&
                    op_addr_equal(&sample->mapped[j], &sample->mapped[i]))
                    ++cnt;
            if (cnt > best ||
                (cnt == best && sample->source_port && pi == sample->source_port &&
                 best_port != sample->source_port)) {
                best = cnt;
                best_port = pi;
            }
        }
        if (best_port &&
            ((valid >= 3 && best >= 2 && best * 3u >= valid * 2u) ||
             (valid >= 2 && sample->source_port && best_port == sample->source_port &&
              best * 2u >= valid))) {
            local_map = FP_TCP_MAP_STABLE;
            local_port = best_port;
            if (mapping)
                *mapping = local_map;
            if (port)
                *port = local_port;
        }
    }
    return 1;
}

int fp_tcp_alloc_delta(const op_addr *mapped, unsigned count, int *step, uint16_t *port) {
    if (step)
        *step = 0;
    if (port)
        *port = 0;
    if (count < 3 || !mapped)
        return -1;
    uint16_t last_port = op_addr_port(&mapped[count - 1]);
    if (port)
        *port = last_port;
    for (unsigned i = 1; i < count; ++i)
        if (mapped[i].len && mapped[0].len && !op_addr_equal(&mapped[i], &mapped[0]))
            return 0;
    int delta = (int)op_addr_port(&mapped[1]) - (int)op_addr_port(&mapped[0]);
    if (delta == 0 || delta > 4096 || delta < -4096)
        return 0;
    for (unsigned i = 2; i < count; ++i)
        if ((int)op_addr_port(&mapped[i]) - (int)op_addr_port(&mapped[i - 1]) != delta)
            return 0;
    if (step)
        *step = delta;
    return 1;
}

#define FP_EPHEMERAL_MIN 1024u
#define FP_EPHEMERAL_MAX 65535u
#define FP_DRIFT_MAX_JUMP 64
#define FP_DRIFT_SPIKE_MAX 256
#define FP_DRIFT_ERR_MIN 8
#define FP_DRIFT_ERR_MAX 64
#define FP_PBA_MAX_SPAN 2048u

static void sort_i32(int32_t *a, size_t n) {
    for (size_t i = 1; i < n; ++i) {
        int32_t key = a[i];
        size_t j = i;
        while (j > 0 && a[j - 1] > key) {
            a[j] = a[j - 1];
            --j;
        }
        a[j] = key;
    }
}

static int16_t clamp_i16(int32_t v, int16_t lo, int16_t hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return (int16_t)v;
}

int fp_tcp_classify_ports(const uint16_t *ports, size_t n, uint8_t addr_only_dep,
                          fp_tcp_port_model *out) {
    if (!out)
        return -1;
    memset(out, 0, sizeof(*out));
    out->kind = FP_TCP_MAP_UNPREDICTABLE;
    out->addr_only_dep = addr_only_dep;
    if (!ports || n < 3 || n > FP_TCP_PROBE_MAX)
        return -1;
    out->base_port = ports[n - 1];
    int32_t diffs[FP_TCP_PROBE_MAX];
    size_t dn = n - 1;
    uint16_t min_p = ports[0], max_p = ports[0];
    int all_equal = 1, all_zero = 1;
    size_t pos_cnt = 0, neg_cnt = 0, zero_cnt = 0;
    int32_t max_abs_diff = 0;
    for (size_t i = 0; i < n; ++i) {
        if (ports[i] < min_p) min_p = ports[i];
        if (ports[i] > max_p) max_p = ports[i];
        if (i < dn) {
            int32_t d = (int32_t)ports[i + 1] - (int32_t)ports[i];
            diffs[i] = d;
            if (d != diffs[0]) all_equal = 0;
            if (d != 0) all_zero = 0;
            if (d > 0) ++pos_cnt;
            else if (d < 0) ++neg_cnt;
            else ++zero_cnt;
            int32_t ad = d < 0 ? -d : d;
            if (ad > max_abs_diff) max_abs_diff = ad;
        }
    }
    if (all_zero) {
        out->kind = FP_TCP_MAP_STABLE;
        out->confidence = 95;
        return 0;
    }
    if (all_equal && diffs[0] >= -4096 && diffs[0] <= 4096) {
        out->kind = diffs[0] > 0 ? FP_TCP_MAP_INCREMENT : FP_TCP_MAP_DECREMENT;
        out->step = diffs[0];
        out->confidence = 90;
        return 0;
    }
    int mono_inc = (neg_cnt == 0 && pos_cnt >= 2 && zero_cnt <= 1);
    int mono_dec = (pos_cnt == 0 && neg_cnt >= 2 && zero_cnt <= 1);
    if ((mono_inc || mono_dec) && max_abs_diff <= FP_DRIFT_SPIKE_MAX) {
        int32_t sorted[FP_TCP_PROBE_MAX];
        memcpy(sorted, diffs, dn * sizeof(int32_t));
        sort_i32(sorted, dn);
        int32_t med = sorted[dn / 2];
        int32_t abs_med = med < 0 ? -med : med;
        int pba_dual_ptr_jump = (abs_med <= 2 && max_abs_diff >= 96);
        if (abs_med <= FP_DRIFT_MAX_JUMP && !pba_dual_ptr_jump) {
            int16_t err = clamp_i16(max_abs_diff * 2 + 4, FP_DRIFT_ERR_MIN, FP_DRIFT_ERR_MAX);
            out->kind = FP_TCP_MAP_DRIFT;
            out->step = med != 0 ? med : (mono_inc ? 1 : -1);
            if (mono_inc) {
                out->err_lo = 0;
                out->err_hi = err;
            } else {
                out->err_lo = (int16_t)(-err);
                out->err_hi = 0;
            }
            out->confidence = n >= 5 ? 85 : 70;
            return 0;
        }
    }
    uint32_t span = (uint32_t)max_p - (uint32_t)min_p;
    static const uint16_t pba_sizes[] = {64, 128, 256, 512, 1024, 2048, 4096};
    if (n >= 4) {
        uint16_t sorted_p[FP_TCP_PROBE_MAX + 1];
        size_t un = 0;
        for (size_t i = 0; i < n && un < FP_TCP_PROBE_MAX + 1; ++i) {
            uint16_t p = ports[i];
            size_t pos = un;
            int dup = 0;
            for (size_t j = 0; j < un; ++j) {
                if (sorted_p[j] == p) {
                    dup = 1;
                    break;
                }
                if (p < sorted_p[j]) {
                    pos = j;
                    break;
                }
            }
            if (!dup) {
                for (size_t j = un; j > pos; --j)
                    sorted_p[j] = sorted_p[j - 1];
                sorted_p[pos] = p;
                ++un;
            }
        }
        unsigned seq_adj = 0;
        uint32_t max_sorted_gap = 0;
        for (size_t i = 1; i < un; ++i) {
            uint32_t sg = (uint32_t)sorted_p[i] - (uint32_t)sorted_p[i - 1];
            if (sg <= 2u)
                ++seq_adj;
            if (sg > max_sorted_gap)
                max_sorted_gap = sg;
        }
        if (un >= 4u && span <= (uint32_t)(un * 3u) && max_sorted_gap <= 6u &&
            (un == 4u ? (seq_adj == 3u || (seq_adj == 2u && span <= 8u && max_sorted_gap <= 4u))
                      : seq_adj >= un - 2u)) {
            int32_t dir = (ports[0] == max_p && ports[n - 1] < ports[0]) ? -1 : 1;
            int16_t err = clamp_i16((int32_t)span * 2 + 4, FP_DRIFT_ERR_MIN, FP_DRIFT_ERR_MAX);
            out->kind = FP_TCP_MAP_DRIFT;
            out->step = dir;
            if (dir > 0) {
                out->err_lo = 0;
                out->err_hi = err;
            } else {
                out->err_lo = (int16_t)(-err);
                out->err_hi = 0;
            }
            out->confidence = n >= 5u ? 80 : 70;
            return 0;
        }
        int split_seq_queues = 0;
        if (un >= 4 && span >= 512u) {
            size_t cl_start = 0;
            unsigned cl_total = 0, tight_cl = 0;
            uint32_t max_gap = 0;
            for (size_t i = 1; i <= un; ++i) {
                uint32_t gap = (i < un) ? ((uint32_t)sorted_p[i] - (uint32_t)sorted_p[i - 1]) : 0u;
                if (i == un || gap >= 512u) {
                    if (i < un && gap > max_gap)
                        max_gap = gap;
                    size_t cl_end = i - 1;
                    size_t cl_cnt = cl_end - cl_start + 1;
                    uint32_t cl_span = (uint32_t)sorted_p[cl_end] - (uint32_t)sorted_p[cl_start];
                    unsigned cl_adj = 0;
                    uint32_t cl_max_d = 0;
                    for (size_t j = cl_start + 1; j <= cl_end; ++j) {
                        uint32_t d = (uint32_t)sorted_p[j] - (uint32_t)sorted_p[j - 1];
                        if (d <= 2u)
                            ++cl_adj;
                        if (d > cl_max_d)
                            cl_max_d = d;
                    }
                    ++cl_total;
                    if (cl_cnt >= 2) {
                        if (un < 6) {
                            if (cl_span <= 32u && cl_max_d <= 2u)
                                ++tight_cl;
                        } else if (cl_span <= 64u && cl_adj >= 1u && cl_max_d <= 16u) {
                            ++tight_cl;
                        }
                    }
                    cl_start = i;
                }
            }
            if (cl_total >= 2u && tight_cl == cl_total && max_gap >= 512u)
                split_seq_queues = 1;
        }
        uint32_t base_1000 = ((uint32_t)min_p / 1000u) * 1000u;
        for (size_t k = 0; k < sizeof(pba_sizes) / sizeof(pba_sizes[0]); ++k) {
            uint16_t B = pba_sizes[k];
            if (split_seq_queues && B >= 1024u)
                continue;
            uint32_t lo = (uint32_t)min_p & ~((uint32_t)B - 1u);
            uint32_t hi = lo + (uint32_t)B - 1u;
            int fit = (lo >= FP_EPHEMERAL_MIN && hi <= FP_EPHEMERAL_MAX && max_p <= hi);
            int dec_aligned = 0;
            if (B <= 512u && base_1000 >= 1000u) {
                uint32_t dlo = base_1000 + (((uint32_t)min_p - base_1000) / (uint32_t)B) * (uint32_t)B;
                uint32_t dhi = dlo + (uint32_t)B - 1u;
                uint32_t eff_lo = (dlo == 1000u && dhi >= FP_EPHEMERAL_MIN) ? FP_EPHEMERAL_MIN : dlo;
                if (eff_lo >= FP_EPHEMERAL_MIN && dhi <= FP_EPHEMERAL_MAX && max_p <= dhi &&
                    (!fit || (dlo == base_1000 && lo < base_1000 && (uint32_t)min_p - dlo <= 16u))) {
                    lo = eff_lo;
                    hi = dhi;
                    fit = 1;
                    dec_aligned = 1;
                }
            }
            if (!fit && B <= 512u && min_p > FP_EPHEMERAL_MIN) {
                uint32_t olo = (((uint32_t)min_p - 1u) & ~((uint32_t)B - 1u)) + 1u;
                uint32_t ohi = olo + (uint32_t)B - 1u;
                if (olo >= FP_EPHEMERAL_MIN && ohi <= FP_EPHEMERAL_MAX && max_p <= ohi) {
                    lo = olo;
                    hi = ohi;
                    fit = 1;
                    dec_aligned = 1;
                }
            }
            if (!fit && B == 128u) {
                uint32_t d125_lo = ((uint32_t)min_p / 125u) * 125u;
                uint32_t d125_hi = d125_lo + 124u;
                uint32_t eff_lo = (d125_lo == 1000u && d125_hi >= FP_EPHEMERAL_MIN)
                                      ? FP_EPHEMERAL_MIN
                                      : d125_lo;
                if (eff_lo >= FP_EPHEMERAL_MIN && d125_hi <= FP_EPHEMERAL_MAX && max_p <= d125_hi) {
                    lo = eff_lo;
                    hi = d125_hi;
                    fit = 1;
                    dec_aligned = 1;
                }
            }
            if (fit) {
                if (!dec_aligned && n < 6 && span < (uint32_t)(B / 3u) &&
                    !(B == 128u && seq_adj >= 2u && span >= 32u) &&
                    k + 1 < sizeof(pba_sizes) / sizeof(pba_sizes[0])) {
                    uint16_t B2 = pba_sizes[k + 1];
                    uint32_t lo2 = (uint32_t)min_p & ~((uint32_t)B2 - 1u);
                    uint32_t hi2 = lo2 + (uint32_t)B2 - 1u;
                    if (base_1000 >= 1000u && B2 == 256u &&
                        min_p >= base_1000 && max_p <= base_1000 + 255u &&
                        (max_p > hi2 || min_p - base_1000 < 64u)) {
                        B = 256u;
                        lo = base_1000 < FP_EPHEMERAL_MIN ? FP_EPHEMERAL_MIN : base_1000;
                        hi = base_1000 + 255u;
                    } else if (lo2 >= FP_EPHEMERAL_MIN && hi2 <= FP_EPHEMERAL_MAX && max_p <= hi2) {
                        B = B2;
                        lo = lo2;
                        hi = hi2;
                    }
                }
                if (B > 128u && span <= 124u && (n >= 8 || (seq_adj >= 2u && span >= 48u))) {
                    uint32_t pad = (127u - span) / 2u;
                    uint32_t tlo = (uint32_t)min_p > FP_EPHEMERAL_MIN + pad
                                       ? (uint32_t)min_p - pad
                                       : FP_EPHEMERAL_MIN;
                    if (tlo + 127u > FP_EPHEMERAL_MAX)
                        tlo = FP_EPHEMERAL_MAX - 127u;
                    B = 128u;
                    lo = tlo;
                    hi = tlo + 127u;
                } else if (B > 256u && span > 124u && span <= 248u && (n >= 8 || seq_adj >= 2u)) {
                    uint32_t pad = (255u - span) / 2u;
                    uint32_t tlo = (uint32_t)min_p > FP_EPHEMERAL_MIN + pad
                                       ? (uint32_t)min_p - pad
                                       : FP_EPHEMERAL_MIN;
                    if (tlo + 255u > FP_EPHEMERAL_MAX)
                        tlo = FP_EPHEMERAL_MAX - 255u;
                    B = 256u;
                    lo = tlo;
                    hi = tlo + 255u;
                }
                out->kind = FP_TCP_MAP_PBA_BLOCK;
                out->block_lo = (uint16_t)lo;
                out->block_hi = (uint16_t)hi;
                out->block_size = (uint16_t)(hi - lo + 1u);
                out->confidence = n >= 6 ? 85 : 70;
                return 0;
            }
        }
        if (!split_seq_queues && span <= FP_PBA_MAX_SPAN) {
            uint32_t pad = span / 2u < 64u ? 64u : span / 2u;
            uint32_t lo = min_p > FP_EPHEMERAL_MIN + pad ? (uint32_t)min_p - pad : FP_EPHEMERAL_MIN;
            uint32_t hi = (uint32_t)max_p + pad <= FP_EPHEMERAL_MAX ? (uint32_t)max_p + pad
                                                                     : FP_EPHEMERAL_MAX;
            out->kind = FP_TCP_MAP_PBA_BLOCK;
            out->block_lo = (uint16_t)lo;
            out->block_hi = (uint16_t)hi;
            out->block_size = (uint16_t)(hi - lo + 1u);
            out->confidence = 60;
            return 0;
        }
    }
    out->kind = FP_TCP_MAP_UNPREDICTABLE;
    out->confidence = 20;
    return 0;
}

fp_tcp_family *fp_tcp_alloc_sample_start(const op_addr *gateway, unsigned count) {
    if (!gateway || !gateway->len || count < 3 || count > FP_TCP_PROBE_MAX)
        return NULL;
    fp_tcp_family *sample = calloc(1, sizeof(*sample));
    if (!sample)
        return NULL;
    sample->fd = -1;
    for (unsigned i = 0; i < FP_TCP_PROBE_MAX; ++i)
        sample->held[i] = -1;
    for (unsigned i = 0; i < FP_TCP_PROBE_SLOTS; ++i) {
        sample->slots[i].fd = -1;
        sample->slots[i].target = -1;
    }
    sample->fresh_source = 1;
    sample->sequential = 1;
    sample->started_at = op_monotonic_ns();
    sample->slot_timeout_ns = ALLOC_SAMPLE_TIMEOUT;
    for (unsigned i = 0; i < count; ++i) {
        sample->targets[i].address = *gateway;
        op_addr_set_port(&sample->targets[i].address, 27180);
        sample->targets[i].stun = 0;
    }
    sample->target_count = count;
    sample->prepared = sample->phase = 1;
    return sample;
}

int fp_tcp_alloc_sample_step(fp_tcp_family *sample, uint64_t now, int *step, uint16_t *port) {
    int local_step = 0;
    uint16_t local_port = 0;
    if (step)
        *step = 0;
    if (port)
        *port = 0;
    if (!sample)
        return 1;
    int fam = sample->target_count ? op_family_index(op_addr_family(&sample->targets[0].address))
                                   : OP_FAM_V4;
    if (fam < 0)
        fam = OP_FAM_V4;
    if (!family_step(sample, fam, now))
        return 0;
    if (sample->samples >= 3) {
        fp_tcp_alloc_delta(sample->mapped, sample->samples, &local_step, &local_port);
        if (local_step == 0) {
            uint16_t ports[FP_TCP_PROBE_MAX];
            unsigned n = sample->samples < FP_TCP_PROBE_MAX ? sample->samples : FP_TCP_PROBE_MAX;
            int same_egress = 1;
            for (unsigned i = 0; i < n; ++i) {
                if (i > 0u && sample->mapped[i].len && sample->mapped[0].len &&
                    !op_addr_equal(&sample->mapped[i], &sample->mapped[0])) {
                    same_egress = 0;
                    break;
                }
                ports[i] = op_addr_port(&sample->mapped[i]);
            }
            fp_tcp_port_model model;
            if (same_egress && !fp_tcp_classify_ports(ports, n, sample->addr_only_dep, &model) &&
                model.kind == FP_TCP_MAP_DRIFT && model.step != 0) {
                local_step = model.step;
                local_port = model.base_port;
            }
        }
        if (step)
            *step = local_step;
        if (port)
            *port = local_port;
    }
    return 1;
}

fp_tcp_family *fp_tcp_blade_sample_start(const fp_tcp_family *catalog, unsigned max_blades) {
    if (!catalog || catalog->samples < 2 || max_blades < 2)
        return NULL;
    if (max_blades > FP_TCP_PROBE_MAX)
        max_blades = FP_TCP_PROBE_MAX;
    op_addr seen_ips[FP_TCP_PROBE_MAX];
    fp_tcp_probe_target targets[FP_TCP_PROBE_MAX];
    unsigned count = 0;
    unsigned limit = catalog->samples < FP_TCP_PROBE_MAX ? catalog->samples : FP_TCP_PROBE_MAX;
    for (unsigned i = 0; i < limit && count < max_blades; ++i) {
        const op_addr *mapped = &catalog->mapped[i];
        const op_addr *dest = &catalog->target_used[i];
        if (!mapped->len || !op_addr_port(mapped) || !dest->len || !op_addr_port(dest))
            continue;
        int duplicate = 0;
        for (unsigned j = 0; j < count; ++j) {
            if (op_addr_equal(mapped, &seen_ips[j])) {
                duplicate = 1;
                break;
            }
        }
        if (duplicate)
            continue;
        int is_stun = op_addr_port(dest) != 27180 && op_addr_port(dest) != 27181;
        for (unsigned t = 0; t < catalog->target_count && t < FP_TCP_PROBE_MAX; ++t) {
            if (op_addr_equal(dest, &catalog->targets[t].address) &&
                op_addr_port(dest) == op_addr_port(&catalog->targets[t].address)) {
                is_stun = catalog->targets[t].stun;
                break;
            }
        }
        seen_ips[count] = *mapped;
        targets[count].address = *dest;
        targets[count].stun = is_stun;
        ++count;
    }
    if (count < 2)
        return NULL;
    fp_tcp_family *sample = calloc(1, sizeof(*sample));
    if (!sample)
        return NULL;
    sample->fd = -1;
    for (unsigned i = 0; i < FP_TCP_PROBE_MAX; ++i)
        sample->held[i] = -1;
    for (unsigned i = 0; i < FP_TCP_PROBE_SLOTS; ++i) {
        sample->slots[i].fd = -1;
        sample->slots[i].target = -1;
    }
    if (count > FP_TCP_PROBE_SLOTS)
        fp_tcp_sample_set_slot_cap(sample, count);
    sample->fresh_source = 1;
    sample->slot_timeout_ns = 1550 * UINT64_C(1000000);
    memcpy(sample->targets, targets, count * sizeof(targets[0]));
    sample->target_count = count;
    sample->prepared = sample->phase = 1;
    return sample;
}

fp_tcp_family *fp_tcp_subpool_sample_start(const fp_tcp_family *catalog, const op_addr *gateway) {
    if (!catalog || !gateway || !gateway->len || catalog->samples < 5 || catalog->destinations < 4)
        return NULL;
    struct {
        uint16_t lo, hi;
        op_addr dests[8];
        unsigned dest_count;
        int has_gw;
        fp_tcp_probe_target stun_targets[2];
        uint64_t stun_at[2];
        unsigned stun_count;
    } cl[8];
    memset(cl, 0, sizeof(cl));
    unsigned ccount = 0;
    unsigned valid_samples = 0;
    unsigned cluster_switches = 0;
    int prev_placed = -1;
    uint16_t prev_p = 0, switch_from_p = 0, switch_to_p = 0;
    op_addr first_ip = {0};
    op_addr all_dests[FP_TCP_PROBE_MAX];
    unsigned total_dests = 0;
    uint16_t min_p = 65535u, max_p = 0u;
    unsigned limit = catalog->samples < FP_TCP_PROBE_MAX ? catalog->samples : FP_TCP_PROBE_MAX;
    for (unsigned i = 0; i < limit; ++i) {
        const op_addr *mapped = &catalog->mapped[i];
        const op_addr *dest = &catalog->target_used[i];
        uint16_t p = op_addr_port(mapped);
        uint16_t dport = op_addr_port(dest);
        if (!mapped->len || p < 1024u || !dest->len || !dport)
            continue;
        if (!first_ip.len)
            first_ip = *mapped;
        else if (!op_addr_equal(mapped, &first_ip))
            return NULL;
        if (p < min_p)
            min_p = p;
        if (p > max_p)
            max_p = p;
        int seen_global = 0;
        for (unsigned d = 0; d < total_dests; ++d) {
            if (op_addr_equal(dest, &all_dests[d])) {
                seen_global = 1;
                break;
            }
        }
        if (!seen_global && total_dests < FP_TCP_PROBE_MAX)
            all_dests[total_dests++] = *dest;
        int placed = -1;
        for (unsigned c = 0; c < ccount; ++c) {
            uint16_t nlo = p < cl[c].lo ? p : cl[c].lo;
            uint16_t nhi = p > cl[c].hi ? p : cl[c].hi;
            if ((unsigned)(nhi - nlo) <= 512u) {
                cl[c].lo = nlo;
                cl[c].hi = nhi;
                placed = (int)c;
                break;
            }
        }
        if (placed < 0) {
            if (ccount >= 8u)
                return NULL;
            placed = (int)ccount++;
            cl[placed].lo = cl[placed].hi = p;
        }
        ++valid_samples;
        if (prev_placed >= 0 && placed != prev_placed) {
            ++cluster_switches;
            if (cluster_switches == 1u) {
                switch_from_p = prev_p;
                switch_to_p = p;
            }
        }
        prev_placed = placed;
        prev_p = p;
        int seen_cl = 0;
        for (unsigned d = 0; d < cl[placed].dest_count; ++d) {
            if (op_addr_equal(dest, &cl[placed].dests[d])) {
                seen_cl = 1;
                break;
            }
        }
        if (!seen_cl && cl[placed].dest_count < 8u)
            cl[placed].dests[cl[placed].dest_count++] = *dest;
        if (op_addr_equal(dest, gateway)) {
            cl[placed].has_gw = 1;
        } else {
            int is_stun = (dport != 27180u && dport != 27181u);
            for (unsigned t = 0; t < catalog->target_count && t < FP_TCP_PROBE_MAX; ++t) {
                if (op_addr_equal(dest, &catalog->targets[t].address) &&
                    dport == op_addr_port(&catalog->targets[t].address)) {
                    is_stun = catalog->targets[t].stun;
                    break;
                }
            }
            int dup_stun = 0;
            for (unsigned s = 0; s < cl[placed].stun_count; ++s) {
                if (op_addr_equal(dest, &cl[placed].stun_targets[s].address) &&
                    dport == op_addr_port(&cl[placed].stun_targets[s].address)) {
                    dup_stun = 1;
                    break;
                }
            }
            if (!dup_stun) {
                uint64_t sat = catalog->sample_at[i];
                fp_tcp_probe_target cand;
                cand.address = *dest;
                cand.stun = is_stun;
                if (cl[placed].stun_count < 2u) {
                    unsigned si = cl[placed].stun_count++;
                    cl[placed].stun_targets[si] = cand;
                    cl[placed].stun_at[si] = sat;
                    if (si == 1u && sat > 0 && cl[placed].stun_at[0] > 0 &&
                        sat < cl[placed].stun_at[0]) {
                        fp_tcp_probe_target tmp_t = cl[placed].stun_targets[0];
                        uint64_t tmp_a = cl[placed].stun_at[0];
                        cl[placed].stun_targets[0] = cl[placed].stun_targets[1];
                        cl[placed].stun_at[0] = cl[placed].stun_at[1];
                        cl[placed].stun_targets[1] = tmp_t;
                        cl[placed].stun_at[1] = tmp_a;
                    }
                } else if (sat > 0 && cl[placed].stun_at[1] > 0 && sat < cl[placed].stun_at[1]) {
                    cl[placed].stun_targets[1] = cand;
                    cl[placed].stun_at[1] = sat;
                    if (cl[placed].stun_at[0] > 0 && sat < cl[placed].stun_at[0]) {
                        fp_tcp_probe_target tmp_t = cl[placed].stun_targets[0];
                        uint64_t tmp_a = cl[placed].stun_at[0];
                        cl[placed].stun_targets[0] = cl[placed].stun_targets[1];
                        cl[placed].stun_at[0] = cl[placed].stun_at[1];
                        cl[placed].stun_targets[1] = tmp_t;
                        cl[placed].stun_at[1] = tmp_a;
                    }
                }
            }
        }
    }
    if (ccount < 2u || ccount > 8u || max_p <= min_p || (unsigned)(max_p - min_p) <= 1024u ||
        total_dests < ccount + 2u)
        return NULL;
    if (ccount == 2u && cluster_switches == 1u &&
        (unsigned)(cl[0].hi - cl[0].lo) < 128u && (unsigned)(cl[1].hi - cl[1].lo) < 128u &&
        (valid_samples >= 8u ||
         (valid_samples >= 4u && switch_from_p >= 1024u && switch_to_p >= 1024u &&
          (switch_from_p & 63u) >= 61u && (switch_to_p & 63u) <= 2u)))
        return NULL;
    unsigned multi_dest_clusters = 0;
    for (unsigned c = 0; c < ccount; ++c) {
        if (cl[c].dest_count >= 2u)
            ++multi_dest_clusters;
    }
    if (!multi_dest_clusters)
        return NULL;
    unsigned target_cap = ccount <= 4u ? FP_TCP_PROBE_SLOTS : 10u;
    fp_tcp_probe_target targets[10];
    unsigned count = 0;
    for (unsigned g = 0; g < 2u && count < target_cap; ++g) {
        targets[count].address = *gateway;
        op_addr_set_port(&targets[count].address, 27180);
        targets[count].stun = 0;
        ++count;
    }
    for (unsigned c = 0; c < ccount && count < target_cap; ++c) {
        if (!cl[c].has_gw && cl[c].stun_count > 0u)
            targets[count++] = cl[c].stun_targets[0];
    }
    for (unsigned pass_tier = 0; pass_tier < 3u && count < target_cap; ++pass_tier) {
        for (unsigned c = 0; c < ccount && count < target_cap; ++c) {
            int match_tier = pass_tier == 0u ? (!cl[c].has_gw && cl[c].lo >= 33280u)
                           : pass_tier == 1u ? (!cl[c].has_gw && cl[c].lo < 33280u)
                                             : cl[c].has_gw;
            if (!match_tier)
                continue;
            if (cl[c].has_gw && cl[c].stun_count > 0u)
                targets[count++] = cl[c].stun_targets[0];
            else if (!cl[c].has_gw && cl[c].stun_count > 1u)
                targets[count++] = cl[c].stun_targets[1];
        }
    }
    if (count <= 2u)
        return NULL;
    fp_tcp_family *sample = calloc(1, sizeof(*sample));
    if (!sample)
        return NULL;
    sample->fd = -1;
    for (unsigned i = 0; i < FP_TCP_PROBE_MAX; ++i)
        sample->held[i] = -1;
    for (unsigned i = 0; i < FP_TCP_PROBE_SLOTS; ++i) {
        sample->slots[i].fd = -1;
        sample->slots[i].target = -1;
    }
    if (count > FP_TCP_PROBE_SLOTS)
        fp_tcp_sample_set_slot_cap(sample, count);
    sample->fresh_source = 1;
    sample->started_at = op_monotonic_ns();
    sample->slot_timeout_ns = 850 * UINT64_C(1000000);
    memcpy(sample->targets, targets, count * sizeof(targets[0]));
    sample->target_count = count;
    sample->prepared = sample->phase = 1;
    return sample;
}

void fp_tcp_sample_set_slot_cap(fp_tcp_family *sample, unsigned slot_cap) {
    if (!sample)
        return;
    unsigned cur = slot_limit(sample);
    unsigned cap = slot_cap <= FP_TCP_PROBE_SLOTS ? FP_TCP_PROBE_SLOTS
                 : (slot_cap <= FP_TCP_SUBPOOL_SLOTS ? slot_cap : FP_TCP_SUBPOOL_SLOTS);
    for (unsigned i = cur; i < cap; ++i) {
        sample->slots[i].fd = -1;
        sample->slots[i].target = -1;
        sample->slots[i].phase = 0;
    }
    sample->slot_cap = cap;
}

int fp_tcp_blade_sample_step(fp_tcp_family *sample, uint64_t now) {
    if (!sample)
        return 1;
    return family_step(sample, OP_FAM_V4, now);
}

void fp_tcp_blade_sample_finish(fp_tcp_family *sample, uint64_t now) {
    if (!sample || !sample->phase)
        return;
    cycle_finish(sample, now);
}

void fp_tcp_punch_sample_free(fp_tcp_family *sample) {
    if (sample) {
        family_close(sample);
        free(sample);
    }
}
