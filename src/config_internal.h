#ifndef FASTP2P_CONFIG_INTERNAL_H
#define FASTP2P_CONFIG_INTERNAL_H
#include "fastp2p.h"
#include "rule_update.h"
#include <json-c/json.h>
int fp_client_tcp_nat_config(fastp2p_client *client, json_object *servers);
int fp_client_tcp_nat_reconfigure(fastp2p_client *client, json_object *servers);
int fp_client_stun_config(fastp2p_client *client, json_object *servers);
int fp_client_tcp_level_config(fastp2p_client *client, json_object *probe);
int fp_client_sdwan_config(fastp2p_client *client, json_object *config);
void fp_client_set_ca_pem(fastp2p_client *client, const char *pem);
void fp_client_set_tls_alias(fastp2p_client *client, const char *hostname, const char *pem);
int fp_client_set_fallback_hosts(fastp2p_client *client, const char *const *hosts, unsigned count);
void fp_client_set_auto_port_mapping(fastp2p_client *client, int enabled);
int fp_client_set_node_hint(fastp2p_client *client, const char *hint);
int fp_client_sdwan_reconfigure(fastp2p_client *client, json_object *section,
                               char *detail, size_t detail_length);
void fp_client_sdwan_disable(fastp2p_client *client);
void fp_client_validation_mode(fastp2p_client *client);
void fp_client_mark_profile_rules(fastp2p_client *client);
void fp_client_set_rule_prefer_ipv4(fastp2p_client *client, uint64_t id, int prefer_ipv4);
int fp_config_validate_json(const char *json);
int fp_config_create_validation_client(const char *json, const char *token_override,
                                       fastp2p_client **out);
#endif
