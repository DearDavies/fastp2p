#ifndef FASTP2P_SERVICE_UNIT_H
#define FASTP2P_SERVICE_UNIT_H

#include <stddef.h>

enum {
    FP_SERVICE_NONE = 0,
    FP_SERVICE_SYSTEMD,
    FP_SERVICE_PROCD,
    FP_SERVICE_OPENRC,
    FP_SERVICE_LAUNCHD,
    FP_SERVICE_DAEMON,
};

int fp_service_kind(const char *name);
const char *fp_service_name(int kind);

const char *fp_service_unit_path(int kind);

char *fp_service_unit_text(int kind, const char *binary, const char *profile);

#endif
