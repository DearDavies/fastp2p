#include "FastP2PBridge.h"
#include "bootstrap.h"
#include "rule_update.h"
#include "sdwan.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct fp_ios_bridge {
    fastp2p_client *client;
    fp_rule_update *pending_rules;
    fp_ios_event_cb on_event;
    fp_ios_config_cb on_config;
    fp_ios_restart_cb on_restart;
    void *ctx;
    int in_config_cb;
    int restart_requested;
};

static void bridge_event(fastp2p_client *client, const fastp2p_event *ev, void *user) {
    (void)client;
    fp_ios_bridge *b = (fp_ios_bridge *)user;
    if (!b || !b->on_event || !ev)
        return;
    b->on_event((int)ev->type, (int)ev->state, ev->code, ev->id,
                ev->message ? ev->message : "", b->ctx);
}

static int bridge_config(const char *fields_json, uint64_t revision, void *user) {
    fp_ios_bridge *b = (fp_ios_bridge *)user;
    if (!b || !b->on_config || !fields_json)
        return FASTP2P_EINVAL;
    b->in_config_cb = 1;
    int rc = b->on_config(b, fields_json, revision, b->ctx);
    b->in_config_cb = 0;
    if (b->pending_rules) {
        if (rc == FASTP2P_OK)
            fp_client_rules_commit(b->pending_rules);
        else
            fp_client_rules_abort(b->pending_rules);
        b->pending_rules = NULL;
    }
    return rc;
}

static void bridge_restart(void *user) {
    fp_ios_bridge *b = (fp_ios_bridge *)user;
    if (!b)
        return;
    b->restart_requested = 1;
    if (b->on_restart)
        b->on_restart(b->ctx);
}

const char *fp_ios_default_gateway_json(void) {
    return fastp2p_default_gateway();
}

const char *fp_ios_builtin_ca_hash(void) {
    return fastp2p_builtin_ca_hash();
}

const char *fp_ios_version(void) {
    return fastp2p_version();
}

fp_ios_bridge *fp_ios_bridge_create(const char *config_json,
                                    const char *token_override,
                                    const char *ca_override,
                                    fp_ios_event_cb on_event,
                                    fp_ios_config_cb on_config,
                                    fp_ios_restart_cb on_restart,
                                    void *ctx) {
    if (!config_json || !*config_json)
        return NULL;
    fp_ios_bridge *b = (fp_ios_bridge *)calloc(1, sizeof(*b));
    if (!b)
        return NULL;
    b->on_event = on_event;
    b->on_config = on_config;
    b->on_restart = on_restart;
    b->ctx = ctx;

    const char *tok = (token_override && *token_override) ? token_override : NULL;
    const char *ca = (ca_override && *ca_override) ? ca_override : NULL;
    if (fastp2p_client_create_json(config_json, tok, ca, bridge_event, b, &b->client) != FASTP2P_OK) {
        free(b);
        return NULL;
    }
    if (on_config) {
        if (fastp2p_client_set_config_handler(b->client, bridge_config, b) != FASTP2P_OK) {
            fastp2p_client_destroy(b->client);
            free(b);
            return NULL;
        }
    }
    if (on_restart || on_config) {
        if (fastp2p_client_set_restart_handler(b->client, bridge_restart, b) != FASTP2P_OK) {
            fastp2p_client_destroy(b->client);
            free(b);
            return NULL;
        }
    }
    return b;
}

int fp_ios_bridge_attach_tun(fp_ios_bridge *bridge, int fd) {
    if (!bridge || !bridge->client || fd < 0)
        return FASTP2P_EINVAL;
    return fastp2p_client_attach_sdwan_tun(bridge->client, fd);
}

int fp_ios_bridge_replace_tun(fp_ios_bridge *bridge, int fd) {
    if (!bridge || !bridge->client || fd < 0)
        return FASTP2P_EINVAL;
    return fastp2p_client_replace_sdwan_tun(bridge->client, fd);
}

int fp_ios_bridge_sdwan_dns_ready(const fp_ios_bridge *bridge) {
    if (!bridge || !bridge->client)
        return 0;
    return fastp2p_client_sdwan_dns_ready(bridge->client);
}

int fp_ios_bridge_prepare_rules(fp_ios_bridge *bridge, const char *candidate_json) {
    if (!bridge || !bridge->client || !bridge->in_config_cb || !candidate_json)
        return FASTP2P_ESTATE;
    if (bridge->pending_rules) {
        fp_client_rules_abort(bridge->pending_rules);
        bridge->pending_rules = NULL;
    }
    return fp_client_rules_prepare(bridge->client, candidate_json, &bridge->pending_rules);
}

int fp_ios_bridge_start(fp_ios_bridge *bridge) {
    if (!bridge || !bridge->client)
        return FASTP2P_EINVAL;
    bridge->restart_requested = 0;
    return fastp2p_client_start(bridge->client);
}

int fp_ios_bridge_step(fp_ios_bridge *bridge, unsigned max_wait_ms) {
    if (!bridge || !bridge->client)
        return FASTP2P_EINVAL;
    int rc = fastp2p_client_step(bridge->client, max_wait_ms);
    if (rc != FASTP2P_OK)
        return rc;
    return bridge->restart_requested ? FP_IOS_STEP_RESTART : FP_IOS_STEP_OK;
}

int fp_ios_bridge_stop(fp_ios_bridge *bridge) {
    if (!bridge || !bridge->client)
        return FASTP2P_EINVAL;
    return fastp2p_client_stop(bridge->client);
}

void fp_ios_bridge_destroy(fp_ios_bridge *bridge) {
    if (!bridge)
        return;
    if (bridge->pending_rules) {
        fp_client_rules_abort(bridge->pending_rules);
        bridge->pending_rules = NULL;
    }
    if (bridge->client) {
        fastp2p_client_stop(bridge->client);
        fastp2p_client_destroy(bridge->client);
        bridge->client = NULL;
    }
    free(bridge);
}

uint16_t fp_ios_bridge_public_port(const fp_ios_bridge *bridge) {
    return (bridge && bridge->client) ? fastp2p_client_public_port(bridge->client) : 0;
}

const char *fp_ios_bridge_node(const fp_ios_bridge *bridge) {
    const char *n = (bridge && bridge->client) ? fastp2p_client_node(bridge->client) : NULL;
    return n ? n : "";
}

const char *fp_ios_bridge_device_id(const fp_ios_bridge *bridge) {
    const char *d = (bridge && bridge->client) ? fastp2p_client_device_id(bridge->client) : NULL;
    return d ? d : "";
}

const char *fp_ios_bridge_last_error(const fp_ios_bridge *bridge) {
    const char *e = (bridge && bridge->client) ? fastp2p_client_last_error(bridge->client) : NULL;
    return e ? e : "";
}

int fp_ios_bridge_state(const fp_ios_bridge *bridge) {
    return (bridge && bridge->client) ? (int)fastp2p_client_state(bridge->client) : (int)FASTP2P_STOPPED;
}

int fp_ios_socketpair_dgram(int fds[2]) {
    if (!fds)
        return -1;
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, fds) != 0)
        return -1;
    int buf_sz = 262144;
    for (int i = 0; i < 2; ++i) {
        int fl = fcntl(fds[i], F_GETFL, 0);
        if (fl < 0 || fcntl(fds[i], F_SETFL, fl | O_NONBLOCK) != 0 ||
            fcntl(fds[i], F_SETFD, FD_CLOEXEC) != 0) {
            close(fds[0]);
            close(fds[1]);
            fds[0] = fds[1] = -1;
            return -1;
        }
        (void)setsockopt(fds[i], SOL_SOCKET, SO_SNDBUF, &buf_sz, (socklen_t)sizeof(buf_sz));
        (void)setsockopt(fds[i], SOL_SOCKET, SO_RCVBUF, &buf_sz, (socklen_t)sizeof(buf_sz));
#ifdef SO_NOSIGPIPE
        int nosig = 1;
        (void)setsockopt(fds[i], SOL_SOCKET, SO_NOSIGPIPE, &nosig, (socklen_t)sizeof(nosig));
#endif
    }
    return 0;
}

int fp_ios_check_sdwan_native(char *err_buf, size_t err_len) {
    const char *err = fp_sdwan_check();
    if (!err) {
        if (err_buf && err_len)
            err_buf[0] = '\0';
        return 0;
    }
    if (err_buf && err_len)
        snprintf(err_buf, err_len, "%s", err);
    return -1;
}
