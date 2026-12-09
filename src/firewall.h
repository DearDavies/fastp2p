#ifndef FASTP2P_FIREWALL_H
#define FASTP2P_FIREWALL_H

#include <stddef.h>

enum {
    FP_FIREWALL_OK = 0,
    FP_FIREWALL_ABSENT,
    FP_FIREWALL_DENIED,
};

int fp_firewall_commands(const char *backend, unsigned port, int udp, const char *tun,
                         char *out, size_t length);

int fp_firewall_open(unsigned port, int udp, const char *tun,
                     char *detail, size_t detail_length);

int fp_firewall_try_fast(unsigned port, int udp, const char *tun,
                         char *detail, size_t detail_length);

#endif
