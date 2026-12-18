#ifndef FASTP2P_RULE_UPDATE_H
#define FASTP2P_RULE_UPDATE_H
#include "fastp2p.h"

#ifdef __APPLE__
#include <TargetConditionals.h>
#endif

#if defined(__ANDROID__) || (defined(__APPLE__) && TARGET_OS_IPHONE)
#define FP_RULE_API __attribute__((visibility("default")))
#else
#define FP_RULE_API
#endif

typedef struct fp_rule_update fp_rule_update;
FP_RULE_API int fp_client_rules_prepare(fastp2p_client *client, const char *json, fp_rule_update **out);
FP_RULE_API void fp_client_rules_commit(fp_rule_update *update);
FP_RULE_API void fp_client_rules_abort(fp_rule_update *update);
FP_RULE_API void fp_client_notify_network_change(fastp2p_client *client);
#undef FP_RULE_API
#endif
