#ifndef FASTP2P_IOS_BRIDGE_H
#define FASTP2P_IOS_BRIDGE_H

#include "fastp2p.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct fp_ios_bridge fp_ios_bridge;

#define FP_IOS_STEP_OK 0
#define FP_IOS_STEP_RESTART 1

typedef void (*fp_ios_event_cb)(int type, int state, int code, uint64_t id,
                                const char *message, void *ctx);
typedef int (*fp_ios_config_cb)(fp_ios_bridge *bridge, const char *fields_json,
                                uint64_t revision, void *ctx);
typedef void (*fp_ios_restart_cb)(void *ctx);

const char *fp_ios_default_gateway_json(void);
const char *fp_ios_builtin_ca_hash(void);
const char *fp_ios_version(void);

fp_ios_bridge *fp_ios_bridge_create(const char *config_json,
                                    const char *token_override,
                                    const char *ca_override,
                                    fp_ios_event_cb on_event,
                                    fp_ios_config_cb on_config,
                                    fp_ios_restart_cb on_restart,
                                    void *ctx);

int fp_ios_bridge_attach_tun(fp_ios_bridge *bridge, int fd);
int fp_ios_bridge_replace_tun(fp_ios_bridge *bridge, int fd);
int fp_ios_bridge_sdwan_dns_ready(const fp_ios_bridge *bridge);
int fp_ios_bridge_prepare_rules(fp_ios_bridge *bridge, const char *candidate_json);
void fp_ios_bridge_notify_network_change(fp_ios_bridge *bridge);
int fp_ios_bridge_start(fp_ios_bridge *bridge);
int fp_ios_bridge_step(fp_ios_bridge *bridge, unsigned max_wait_ms);
int fp_ios_bridge_stop(fp_ios_bridge *bridge);
void fp_ios_bridge_destroy(fp_ios_bridge *bridge);

uint16_t fp_ios_bridge_public_port(const fp_ios_bridge *bridge);
const char *fp_ios_bridge_node(const fp_ios_bridge *bridge);
const char *fp_ios_bridge_device_id(const fp_ios_bridge *bridge);
const char *fp_ios_bridge_last_error(const fp_ios_bridge *bridge);
int fp_ios_bridge_state(const fp_ios_bridge *bridge);

int fp_ios_socketpair_dgram(int fds[2]);

#ifdef __cplusplus
}
#endif

#endif
