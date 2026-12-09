#ifndef FASTP2P_STUN_H
#define FASTP2P_STUN_H
#include "platform.h"
#include <stddef.h>
#include <stdint.h>

#define FP_STUN_MAGIC 0x2112A442u
#define FP_STUN_MAX_SERVERS 16
#define FP_STUN_NONCE 12

typedef struct {
    op_addr address;
    int valid;
    op_addr alternate;
    int has_alternate;
} fp_stun_mapped;

size_t fp_stun_request(uint8_t *out, size_t capacity, const uint8_t transaction[FP_STUN_NONCE],
                       int change_ip, int change_port);

int fp_stun_response(const uint8_t *data, size_t length, const uint8_t transaction[FP_STUN_NONCE],
                     fp_stun_mapped *mapped);
#endif
