#ifndef FASTP2P_RULE_UPDATE_H
#define FASTP2P_RULE_UPDATE_H
#include "fastp2p.h"

#define FP_RULE_API FASTP2P_API

typedef struct fp_rule_update fp_rule_update;
FP_RULE_API int fp_client_rules_prepare(fastp2p_client *client, const char *json, fp_rule_update **out);
FP_RULE_API void fp_client_rules_commit(fp_rule_update *update);
FP_RULE_API void fp_client_rules_abort(fp_rule_update *update);
#ifdef __ANDROID__
enum { FP_ANDROID_WAIT_NETWORK = 2 };
FP_RULE_API int fp_android_start(fastp2p_client *client);
FP_RULE_API int fp_android_connecting(const fastp2p_client *client);
FP_RULE_API int fp_client_update_live_sdwan(fastp2p_client *client, const char *section);
#endif
FP_RULE_API void fp_client_notify_network_change(fastp2p_client *client);
#undef FP_RULE_API
#endif
