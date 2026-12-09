#ifndef FASTP2P_CONFIG_MERGE_H
#define FASTP2P_CONFIG_MERGE_H
#include <json-c/json.h>
int fp_config_merge(json_object *base, json_object *fields, json_object **output);
#endif
