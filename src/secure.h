#ifndef FASTP2P_SECURE_H
#define FASTP2P_SECURE_H
#include <stddef.h>
#include <stdint.h>

#define FP_SESSION_SECRET 32
#define FP_TAG 16
#define FP_AAD 10

struct evp_cipher_ctx_st;

typedef struct {
    uint8_t tx[32];
    uint8_t rx[32];
    uint64_t tx_seq;
    uint64_t rx_max;
    uint64_t rx_seen;
    int rx_started;
    int broken;
    struct evp_cipher_ctx_st *tx_ctx;
    struct evp_cipher_ctx_st *rx_ctx;
} fp_crypto;

int fp_crypto_init(fp_crypto *c, const uint8_t secret[FP_SESSION_SECRET], uint64_t session,
                   uint64_t initiator_id, uint64_t responder_id, int local_initiator);
int fp_seal(fp_crypto *c, uint16_t sub, uint64_t overlay, const void *in, size_t len, uint8_t *out,
            size_t capacity, size_t *written);
int fp_open(fp_crypto *c, uint16_t sub, uint64_t overlay, const void *in, size_t len, uint8_t *out,
            size_t capacity, size_t *written);
void fp_crypto_clear(fp_crypto *c);

void fp_join_proof(const uint64_t token, uint64_t session, uint64_t peer, uint8_t out[16]);
int fp_equal(const void *a, const void *b, size_t len);
void fp_random(void *out, size_t len);
#endif
