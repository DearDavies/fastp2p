#include "platform.h"
#include "quic.h"
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if defined(__linux__) && defined(_GNU_SOURCE) && (!defined(__ANDROID_API__) || __ANDROID_API__ >= 21)
#include <sys/uio.h>
#define FP_QUIC_HAVE_MMSG 1
#else
#define FP_QUIC_HAVE_MMSG 0
#endif
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/ssl.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#define QLIMIT (4u * 1024u * 1024u)
#define DIRECT_CID_LEN 16
#define OPQ_MTU_DEFAULT 1380u
#define OPQ_MTU_FALLBACK 1200u
#define OPQ_DGRAM_MAX 1400u
#define OPQ_DGRAM_RING 256u
#define OPQ_PRIO_DGRAM_RING 64u
#define OPQ_DGRAM_SOJOURN_MIN_NS UINT64_C(60000000)
#define OPQ_DGRAM_SOJOURN_MAX_NS UINT64_C(150000000)
#define OPQ_STEP_BURST 128
#define OPQ_TX_CHUNK_MIN 16384u
#define OPQ_SRV_REBIND_SILENCE_NS UINT64_C(1000000000)
#if defined(_MSC_VER)
#define OPQ_TLS __declspec(thread)
#else
#define OPQ_TLS __thread
#endif
static OPQ_TLS int opq_rx_auth_ok;
static OPQ_TLS uint8_t opq_rx_nonce[12];
static OPQ_TLS uint8_t opq_rx_nonce_len;
struct qchunk {
    struct qchunk *next;
    uint64_t offset;
    size_t len, sent, cap;
    uint8_t data[];
};
struct qdgram {
    uint64_t enqueued_ns;
    uint16_t len;
    uint8_t data[OPQ_DGRAM_MAX];
};
#if FP_QUIC_HAVE_MMSG
#define OPQ_TX_BATCH 16u
struct opq_tx_slot {
    uint8_t packet[1500];
    size_t len;
    int has_dg;
    struct qdgram dg;
    struct sockaddr_storage peer;
    op_socklen peer_len;
};
struct opq_tx_batch {
    struct opq_tx_slot slots[OPQ_TX_BATCH];
    struct mmsghdr msgs[OPQ_TX_BATCH];
    struct iovec iovs[OPQ_TX_BATCH];
    unsigned head;
    unsigned count;
};
#endif
struct opq {
    ngtcp2_crypto_conn_ref ref;
    ngtcp2_conn *conn;
    SSL_CTX *tls_context;
    SSL *tls;
    ngtcp2_crypto_ossl_ctx *native_tls;
    op_socket fd;
    int server, shared, failed, ready, more_tx, stream_opened;
    int quic_v2;
    int peer_fin, stream_closed;
    int datagram_allowed, migrate_allowed, has_expected_id, asymmetric_rx;
    uint8_t expected_id[OPQ_DIRECT_ID_LEN];
    uint64_t conn_created_ns;
    uint64_t total_acked;
    uint64_t big_tx_acked_snap;
    uint64_t big_tx_sent_ns;
    uint64_t last_rx_ns;
    uint64_t last_same_peer_rx_ns;
    uint64_t rx_progress_seq;
    uint64_t small_ack_recent_ns;
    uint8_t seen_nonces[32][12];
    uint8_t seen_nonce_pos;
    uint8_t seen_nonce_count;
    uint8_t big_tx_active;
    uint8_t big_tx_pto_streak;
    uint8_t big_dg_lost_streak;
    uint8_t server_rebound;
    uint8_t disable_mmsg;
    size_t tx_mtu;
    int64_t stream;
    struct sockaddr_storage local, peer;
    op_socklen local_len, peer_len;
    struct qchunk *head, *tail;
    struct qdgram *tx_dgrams, *prio_dgrams, *rx_dgrams, *fb_dgrams;
    unsigned tx_dg_head, tx_dg_count;
    unsigned prio_dg_head, prio_dg_count;
    unsigned rx_dg_head, rx_dg_count;
    unsigned fb_dg_head, fb_dg_count;
    uint64_t next_offset;
    size_t pending, rxlen, rxcap, rxoff;
    uint8_t *rx;
    uint8_t *rx_scratch;
    uint8_t blocked_packet[1500];
    size_t blocked_len;
    int blocked_has_dg;
    struct qdgram blocked_dg;
    struct sockaddr_storage blocked_peer;
    op_socklen blocked_peer_len;
#if FP_QUIC_HAVE_MMSG
    struct opq_tx_batch *tx_batch;
#endif
    char error[160];
};
static int quic_env_flag(const char *name, int def_val) {
    const char *v = getenv(name);
    if (!v || !*v)
        return def_val;
    if (!strcmp(v, "0") || !strcmp(v, "false") || !strcmp(v, "off"))
        return 0;
    return 1;
}
static int quic_migrate_enabled(void) {
    return quic_env_flag("FASTP2P_QUIC_MIGRATE", 1);
}
static int quic_mtu_1380_enabled(void) {
    return quic_env_flag("FASTP2P_QUIC_MTU_1380", 1);
}
static int quic_datagram_enabled(void) {
    return quic_env_flag("FASTP2P_QUIC_DATAGRAM", 1);
}
static int quic_bbr_enabled(void) {
    return quic_env_flag("FASTP2P_QUIC_BBR", 1);
}
static int quic_v2_enabled(void) {
    return quic_env_flag("FASTP2P_QUIC_V2", 1);
}
#if FP_QUIC_HAVE_MMSG
static int quic_sendmmsg_enabled(void) {
    return quic_env_flag("FASTP2P_QUIC_SENDMMSG", 1);
}
#endif
static int opq_version_supported(uint32_t version) {
    return version == NGTCP2_PROTO_VER_V1 || version == NGTCP2_PROTO_VER_V2;
}
static void push_oversized_datagram(opq *q, const uint8_t *data, uint16_t len) {
    if (!q || !data || !len || len > OPQ_DGRAM_MAX)
        return;
    if (!q->fb_dgrams) {
        q->fb_dgrams = malloc(OPQ_DGRAM_RING * sizeof(*q->fb_dgrams));
        if (!q->fb_dgrams)
            return;
    }
    if (q->fb_dg_count == OPQ_DGRAM_RING) {
        q->fb_dg_head = (q->fb_dg_head + 1u) % OPQ_DGRAM_RING;
        --q->fb_dg_count;
    }
    unsigned slot = (q->fb_dg_head + q->fb_dg_count) % OPQ_DGRAM_RING;
    q->fb_dgrams[slot].len = len;
    memcpy(q->fb_dgrams[slot].data, data, len);
    ++q->fb_dg_count;
}
static uint64_t now_ns(void) {
    return op_monotonic_ns();
}
static int fail(opq *q, const char *message, int code) {
    snprintf(q->error, sizeof(q->error), "%s: %s", message,
             code ? ngtcp2_strerror(code) : strerror(errno));
    q->failed = 1;
    return -1;
}
static ngtcp2_conn *get_conn(ngtcp2_crypto_conn_ref *ref) {
    return ((opq *)ref->user_data)->conn;
}
static int qrandom(uint8_t *data, size_t len) {
    return len > INT_MAX || RAND_bytes(data, (int)len) != 1 ? -1 : 0;
}
static void random_bytes(uint8_t *dst, size_t len, const ngtcp2_rand_ctx *ctx) {
    (void)ctx;
    if (qrandom(dst, len))
        abort();
}
static int new_cid(ngtcp2_conn *conn, ngtcp2_cid *cid, uint8_t *token, size_t len, void *user) {
    (void)conn;
    (void)user;
    cid->datalen = len;
    if (qrandom(cid->data, len) || qrandom(token, NGTCP2_STATELESS_RESET_TOKENLEN))
        return NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}
static int handshake_done(ngtcp2_conn *conn, void *user) {
    (void)conn;
    ((opq *)user)->ready = 1;
    return 0;
}
static int stream_open(ngtcp2_conn *conn, int64_t sid, void *user) {
    (void)conn;
    opq *q = user;
    if (sid != 0)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    q->stream = sid;
    return 0;
}
static int stream_close_cb(ngtcp2_conn *conn, uint32_t flags, int64_t sid,
                           uint64_t app_error_code, void *user, void *stream_user) {
    (void)conn;
    (void)flags;
    (void)stream_user;
    opq *q = user;
    if (sid == 0) {
        q->stream = -1;
        q->stream_closed = 1;
        if (app_error_code != 0)
            fail(q, "QUIC stream closed with error", 0);
    }
    return 0;
}
static int stream_reset_cb(ngtcp2_conn *conn, int64_t sid, uint64_t final_size,
                           uint64_t app_error_code, void *user, void *stream_user) {
    (void)conn;
    (void)final_size;
    (void)app_error_code;
    (void)stream_user;
    opq *q = user;
    if (sid == 0)
        fail(q, "QUIC stream reset", 0);
    return 0;
}
static int receive_stream(ngtcp2_conn *conn, uint32_t flags, int64_t sid, uint64_t offset,
                          const uint8_t *data, size_t len, void *user, void *stream_user) {
    opq *q = user;
    (void)offset;
    (void)stream_user;
    if (sid != 0 || (flags & NGTCP2_STREAM_DATA_FLAG_0RTT) || len > QLIMIT - q->rxlen)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    q->stream = sid;
    if (flags & NGTCP2_STREAM_DATA_FLAG_FIN) {
        q->peer_fin = 1;
        ++q->rx_progress_seq;
    }
    if (!len)
        return 0;
    ++q->rx_progress_seq;
    if (q->rxlen + len > q->rxcap) {
        size_t cap = q->rxcap ? q->rxcap : 4096;
        while (cap < q->rxlen + len)
            cap = cap > QLIMIT / 2 ? QLIMIT : cap * 2;
        uint8_t *p;
        if (!q->rxoff) {
            p = realloc(q->rx, cap);
        } else {
            p = malloc(cap);
            if (p) {
                size_t first = q->rxcap - q->rxoff;
                if (first > q->rxlen) first = q->rxlen;
                memcpy(p, q->rx + q->rxoff, first);
                if (q->rxlen > first) memcpy(p + first, q->rx, q->rxlen - first);
                free(q->rx);
            }
        }
        if (!p)
            return NGTCP2_ERR_CALLBACK_FAILURE;
        q->rx = p;
        q->rxcap = cap;
        q->rxoff = 0;
    }
    size_t tail = q->rxoff + q->rxlen;
    if (tail >= q->rxcap) tail -= q->rxcap;
    size_t first = q->rxcap - tail;
    if (first > len) first = len;
    memcpy(q->rx + tail, data, first);
    if (len > first) memcpy(q->rx, data + first, len - first);
    q->rxlen += len;
    (void)conn;
    return 0;
}
static int acknowledged(ngtcp2_conn *conn, int64_t sid, uint64_t offset, uint64_t len, void *user,
                        void *stream_user) {
    opq *q = user;
    (void)conn;
    (void)sid;
    (void)stream_user;
    uint64_t end = offset + len;
    if (end > q->total_acked) {
        q->total_acked = end;
        ++q->rx_progress_seq;
        q->small_ack_recent_ns = now_ns();
        if (q->big_tx_active && q->total_acked > q->big_tx_acked_snap) {
            q->big_tx_active = 0;
            q->big_tx_pto_streak = 0;
            q->big_tx_sent_ns = 0;
        }
    }
    while (q->head && q->head->offset + q->head->len <= offset + len) {
        struct qchunk *p = q->head;
        q->head = p->next;
        q->pending -= p->len;
        free(p);
    }
    if (!q->head)
        q->tail = NULL;
    return 0;
}
static int receive_datagram(ngtcp2_conn *conn, uint32_t flags, const uint8_t *data,
                            size_t datalen, void *user) {
    opq *q = user;
    (void)conn;
    if ((flags & NGTCP2_DATAGRAM_FLAG_0RTT) || !datalen || datalen > OPQ_DGRAM_MAX)
        return 0;
    if (!q->rx_dgrams) {
        q->rx_dgrams = malloc(OPQ_DGRAM_RING * sizeof(*q->rx_dgrams));
        if (!q->rx_dgrams)
            return 0;
    }
    if (q->rx_dg_count == OPQ_DGRAM_RING) {
        q->rx_dg_head = (q->rx_dg_head + 1u) % OPQ_DGRAM_RING;
        --q->rx_dg_count;
    }
    unsigned slot = (q->rx_dg_head + q->rx_dg_count) % OPQ_DGRAM_RING;
    q->rx_dgrams[slot].len = (uint16_t)datalen;
    memcpy(q->rx_dgrams[slot].data, data, datalen);
    ++q->rx_dg_count;
    ++q->rx_progress_seq;
    return 0;
}
static int ack_datagram_cb(ngtcp2_conn *conn, uint64_t dgram_id, void *user) {
    opq *q = user;
    (void)conn;
    ++q->rx_progress_seq;
    if (dgram_id == 1u)
        q->big_dg_lost_streak = 0;
    else
        q->small_ack_recent_ns = now_ns();
    return 0;
}
static int lost_datagram_cb(ngtcp2_conn *conn, uint64_t dgram_id, void *user) {
    opq *q = user;
    (void)conn;
    if (dgram_id == 1u && q->ready && q->tx_mtu > OPQ_MTU_FALLBACK) {
        uint64_t now = now_ns();
        if (q->big_dg_lost_streak < 255u)
            ++q->big_dg_lost_streak;
        if (q->big_dg_lost_streak >= 12u && q->small_ack_recent_ns &&
            now >= q->small_ack_recent_ns &&
            now - q->small_ack_recent_ns <= UINT64_C(1000000000)) {
            q->tx_mtu = OPQ_MTU_FALLBACK;
            q->big_dg_lost_streak = 0;
        }
    }
    return 0;
}
typedef struct {
    int ready, failed;
    uint8_t digest[32];
    EVP_PKEY *key;
    X509 *cert;
    SSL_CTX *client_ctx;
    SSL_CTX *server_ctx;
} fp_identity;
static fp_identity identity;
static op_once identity_once = OP_ONCE_INIT;
static int accept_any_certificate(int preverify_ok, X509_STORE_CTX *ctx);
static int select_alpn(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                       const unsigned char *in, unsigned int inlen, void *arg);
static SSL_CTX *make_shared_ssl_ctx(int server, X509 *cert, EVP_PKEY *key) {
    SSL_CTX *ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    if (!ctx || !SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION)) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, accept_any_certificate);
    if (SSL_CTX_use_certificate(ctx, cert) != 1 || SSL_CTX_use_PrivateKey(ctx, key) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    if (server)
        SSL_CTX_set_alpn_select_cb(ctx, select_alpn, NULL);
    return ctx;
}
static void identity_init(void) {
    EVP_PKEY_CTX *generator = NULL;
    BIGNUM *serial = NULL;
    uint8_t bytes[16];
    unsigned length = 0;
    if (qrandom(bytes, sizeof(bytes)))
        goto done;
    generator = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    identity.cert = X509_new();
    if (!generator || !identity.cert || EVP_PKEY_keygen_init(generator) <= 0 ||
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(generator, NID_X9_62_prime256v1) <= 0 ||
        EVP_PKEY_keygen(generator, &identity.key) <= 0 || !X509_set_version(identity.cert, 2))
        goto done;
    serial = BN_bin2bn(bytes, sizeof(bytes), NULL);
    if (!serial || !BN_to_ASN1_INTEGER(serial, X509_get_serialNumber(identity.cert)) ||
        !X509_gmtime_adj(X509_getm_notBefore(identity.cert), -60) ||
        !X509_gmtime_adj(X509_getm_notAfter(identity.cert), 10L * 365L * 86400L) ||
        !X509_set_pubkey(identity.cert, identity.key))
        goto done;
    X509_NAME *name = X509_get_subject_name(identity.cert);
    if (!X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)"fastp2p", -1,
                                    -1, 0) ||
        !X509_set_issuer_name(identity.cert, name) ||
        !X509_sign(identity.cert, identity.key, EVP_sha256()) ||
        !X509_digest(identity.cert, EVP_sha256(), identity.digest, &length) || length != 32)
        goto done;
    identity.client_ctx = make_shared_ssl_ctx(0, identity.cert, identity.key);
    identity.server_ctx = make_shared_ssl_ctx(1, identity.cert, identity.key);
    if (!identity.client_ctx || !identity.server_ctx)
        goto done;
    identity.ready = 1;
done:
    BN_free(serial);
    EVP_PKEY_CTX_free(generator);
    if (!identity.ready) {
        SSL_CTX_free(identity.client_ctx);
        SSL_CTX_free(identity.server_ctx);
        X509_free(identity.cert);
        EVP_PKEY_free(identity.key);
        identity.client_ctx = NULL;
        identity.server_ctx = NULL;
        identity.cert = NULL;
        identity.key = NULL;
        identity.failed = 1;
    }
}
static fp_identity *get_identity(void) {
    op_once_run(&identity_once, identity_init);
    return identity.ready ? &identity : NULL;
}
static int accept_any_certificate(int preverify_ok, X509_STORE_CTX *ctx) {
    (void)preverify_ok;
    (void)ctx;
    return 1;
}
static int select_alpn(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                       const unsigned char *in, unsigned int inlen, void *argument) {
    (void)ssl;
    (void)argument;
    static const unsigned char protocol[] = "\x09" "fastp2pv2";
    unsigned char *selected = NULL;
    if (SSL_select_next_proto(&selected, outlen, protocol, sizeof(protocol) - 1, in, inlen) !=
        OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    *out = selected;
    return SSL_TLSEXT_ERR_OK;
}
static int opq_decrypt_cb(uint8_t *dest, const ngtcp2_crypto_aead *aead,
                          const ngtcp2_crypto_aead_ctx *aead_ctx, const uint8_t *ciphertext,
                          size_t ciphertextlen, const uint8_t *nonce, size_t noncelen,
                          const uint8_t *aad, size_t aadlen) {
    int rv = ngtcp2_crypto_decrypt_cb(dest, aead, aead_ctx, ciphertext, ciphertextlen, nonce,
                                      noncelen, aad, aadlen);
    if (rv == 0) {
        opq_rx_auth_ok = 1;
        if (nonce && noncelen >= 12u) {
            memcpy(opq_rx_nonce, nonce, 12u);
            opq_rx_nonce_len = 12u;
        }
    }
    return rv;
}
static int opq_nonce_record(opq *q, const uint8_t *nonce, uint8_t len) {
    if (!q || !nonce || len < 12u)
        return 0;
    for (uint8_t i = 0; i < q->seen_nonce_count; ++i)
        if (!memcmp(q->seen_nonces[i], nonce, 12u))
            return 0;
    memcpy(q->seen_nonces[q->seen_nonce_pos], nonce, 12u);
    q->seen_nonce_pos = (uint8_t)((q->seen_nonce_pos + 1u) & 31u);
    if (q->seen_nonce_count < 32u)
        ++q->seen_nonce_count;
    return 1;
}
static int init_conn(opq *q, const ngtcp2_pkt_hd *first, const uint8_t *direct_id) {
    ngtcp2_callbacks cb = {
        .client_initial = ngtcp2_crypto_client_initial_cb,
        .recv_client_initial = ngtcp2_crypto_recv_client_initial_cb,
        .recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb,
        .handshake_completed = handshake_done,
        .stream_open = stream_open,
        .stream_close = stream_close_cb,
        .stream_reset = stream_reset_cb,
        .recv_stream_data = receive_stream,
        .acked_stream_data_offset = acknowledged,
        .recv_datagram = receive_datagram,
        .ack_datagram = ack_datagram_cb,
        .lost_datagram = lost_datagram_cb,
        .encrypt = ngtcp2_crypto_encrypt_cb,
        .decrypt = opq_decrypt_cb,
        .hp_mask = ngtcp2_crypto_hp_mask_cb,
        .recv_retry = ngtcp2_crypto_recv_retry_cb,
        .rand = random_bytes,
        .get_new_connection_id = new_cid,
        .update_key = ngtcp2_crypto_update_key_cb,
        .delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb,
        .delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb,
        .get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb,
        .version_negotiation = ngtcp2_crypto_version_negotiation_cb,
    };
    ngtcp2_settings settings;
    ngtcp2_transport_params params;
    ngtcp2_cid dcid, scid;
    ngtcp2_path path = {{(struct sockaddr *)&q->local, q->local_len},
                        {(struct sockaddr *)&q->peer, q->peer_len},
                        NULL};
    q->tx_mtu = quic_mtu_1380_enabled() ? OPQ_MTU_DEFAULT : OPQ_MTU_FALLBACK;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = now_ns();
    settings.initial_rtt = 100 * NGTCP2_MILLISECONDS;
    if (quic_bbr_enabled())
        settings.cc_algo = NGTCP2_CC_ALGO_BBR;
    settings.no_pmtud = 1;
    settings.max_tx_udp_payload_size = q->tx_mtu;
    if (q->tx_mtu > OPQ_MTU_FALLBACK)
        settings.no_tx_udp_payload_size_shaping = 1;
    ngtcp2_transport_params_default(&params);
    params.initial_max_streams_bidi = 1;
    params.initial_max_stream_data_bidi_local = QLIMIT;
    params.initial_max_stream_data_bidi_remote = QLIMIT;
    params.initial_max_data = QLIMIT;
    params.max_idle_timeout = 60 * NGTCP2_SECONDS;
    params.max_ack_delay = 5 * NGTCP2_MILLISECONDS;
    params.max_udp_payload_size = 2048;
    if (q->datagram_allowed)
        params.max_datagram_frame_size = OPQ_DGRAM_MAX;
    scid.datalen = 16;
    if (qrandom(scid.data, scid.datalen))
        return -1;
    int rv;
    static const uint32_t v2_versions[] = {NGTCP2_PROTO_VER_V2, NGTCP2_PROTO_VER_V1};
    if (q->server) {
        dcid = first->scid;
        params.original_dcid = first->dcid;
        params.original_dcid_present = 1;
        if (first->version == NGTCP2_PROTO_VER_V2) {
            settings.preferred_versions = v2_versions;
            settings.preferred_versionslen = 2;
        }
        rv = ngtcp2_conn_server_new(&q->conn, &dcid, &scid, &path, first->version, &cb, &settings,
                                    &params, NULL, q);
    } else {
        dcid.datalen = direct_id ? DIRECT_CID_LEN : NGTCP2_MIN_INITIAL_DCIDLEN;
        if (qrandom(dcid.data, dcid.datalen))
            return -1;
        if (direct_id)
            memcpy(dcid.data, direct_id, OPQ_DIRECT_ID_LEN);
        uint32_t client_version = q->quic_v2 ? NGTCP2_PROTO_VER_V2 : NGTCP2_PROTO_VER_V1;
        if (client_version == NGTCP2_PROTO_VER_V2) {
            settings.preferred_versions = v2_versions;
            settings.preferred_versionslen = 2;
        }
        rv = ngtcp2_conn_client_new(&q->conn, &dcid, &scid, &path, client_version, &cb,
                                    &settings, &params, NULL, q);
    }
    if (rv)
        return fail(q, "QUIC connection", rv);
    q->conn_created_ns = now_ns();
    ngtcp2_conn_set_tls_native_handle(q->conn, q->native_tls);
    return 0;
}
static opq *create(op_socket fd, const struct sockaddr *peer, op_socklen peer_len,
                   int server, int shared, const uint8_t *direct_id, const char *tls_host,
                   int quic_v2) {
    if ((size_t)peer_len > sizeof(struct sockaddr_storage))
        return NULL;
    opq *q = calloc(1, sizeof(*q));
    if (!q)
        return NULL;
    q->fd = fd;
    q->server = server;
    q->shared = shared;
    q->quic_v2 = (!server && quic_v2 && quic_v2_enabled()) ? 1 : 0;
    q->datagram_allowed = quic_datagram_enabled();
    q->migrate_allowed = quic_migrate_enabled();
    q->disable_mmsg = quic_env_flag("FASTP2P_QUIC_MMSG", 1) ? 0u : 1u;
    q->stream = -1;
    q->peer_len = peer_len;
    memcpy(&q->peer, peer, peer_len);
    q->local_len = sizeof(q->local);
    q->ref.get_conn = get_conn;
    q->ref.user_data = q;
    if (op_getsockname(fd, (struct sockaddr *)&q->local, &q->local_len))
        goto error;
    fp_identity *id = get_identity();
    if (!id)
        goto error;
    q->tls_context = server ? id->server_ctx : id->client_ctx;
    if (!q->tls_context)
        goto error;
    q->tls = SSL_new(q->tls_context);
    if (!q->tls || ngtcp2_crypto_ossl_ctx_new(&q->native_tls, q->tls))
        goto error;
    SSL_set_app_data(q->tls, &q->ref);
    if (server) {
        SSL_set_accept_state(q->tls);
        if (ngtcp2_crypto_ossl_configure_server_session(q->tls))
            goto error;
    } else {
        SSL_set_connect_state(q->tls);
        static const unsigned char alpn[] = "\x09" "fastp2pv2";
        if ((tls_host && SSL_set_tlsext_host_name(q->tls, tls_host) != 1) ||
            SSL_set_alpn_protos(q->tls, alpn, sizeof(alpn) - 1) ||
            ngtcp2_crypto_ossl_configure_client_session(q->tls))
            goto error;
    }
    if (!server && init_conn(q, NULL, direct_id))
        goto error;
    return q;
error:
    opq_free(q);
    return NULL;
}
opq *opq_new(op_socket fd, const struct sockaddr *peer, op_socklen peer_len, int server,
             const char *tls_host) {
    return create(fd, peer, peer_len, server, 0, NULL, tls_host, 1);
}
opq *opq_new_ex(op_socket fd, const struct sockaddr *peer, op_socklen peer_len, int server,
                const char *tls_host, int quic_v2) {
    return create(fd, peer, peer_len, server, 0, NULL, tls_host, quic_v2);
}
opq *opq_dial_listener(op_socket fd, const struct sockaddr *peer, op_socklen peer_len,
                      const uint8_t id[OPQ_DIRECT_ID_LEN], const char *tls_host) {
    return create(fd, peer, peer_len, 0, 0, id, tls_host, 1);
}
opq *opq_dial_listener_ex(op_socket fd, const struct sockaddr *peer, op_socklen peer_len,
                          const uint8_t id[OPQ_DIRECT_ID_LEN], const char *tls_host, int quic_v2) {
    return create(fd, peer, peer_len, 0, 0, id, tls_host, quic_v2);
}
opq *opq_accept_listener(op_socket fd, const struct sockaddr *peer, op_socklen peer_len) {
    return create(fd, peer, peer_len, 1, 1, NULL, NULL, 1);
}
void opq_set_expected_id(opq *q, const uint8_t id[OPQ_DIRECT_ID_LEN]) {
    if (!q || !id)
        return;
    memcpy(q->expected_id, id, OPQ_DIRECT_ID_LEN);
    q->has_expected_id = 1;
}
static int extract_v4_bytes(const struct sockaddr *sa, op_socklen len, uint8_t out[4]) {
    if (!sa || len < (op_socklen)sizeof(struct sockaddr))
        return 0;
    if (sa->sa_family == AF_INET && len >= (op_socklen)sizeof(struct sockaddr_in)) {
        memcpy(out, &((const struct sockaddr_in *)sa)->sin_addr, 4);
        return 1;
    }
    if (sa->sa_family == AF_INET6 && len >= (op_socklen)sizeof(struct sockaddr_in6)) {
        const uint8_t *b = ((const struct sockaddr_in6 *)sa)->sin6_addr.s6_addr;
        static const uint8_t v4map[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        if (!memcmp(b, v4map, 12)) {
            memcpy(out, b + 12, 4);
            return 1;
        }
    }
    return 0;
}
static int same_peer_subnet(const struct sockaddr *a, op_socklen alen, const struct sockaddr *b,
                            op_socklen blen) {
    uint8_t av4[4], bv4[4];
    int ha = extract_v4_bytes(a, alen, av4);
    int hb = extract_v4_bytes(b, blen, bv4);
    if (ha && hb)
        return av4[0] == bv4[0] && av4[1] == bv4[1] && av4[2] == bv4[2];
    if (ha || hb)
        return 0;
    if (a && b && a->sa_family == AF_INET6 && b->sa_family == AF_INET6 &&
        alen >= (op_socklen)sizeof(struct sockaddr_in6) &&
        blen >= (op_socklen)sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *x = (const struct sockaddr_in6 *)a;
        const struct sockaddr_in6 *y = (const struct sockaddr_in6 *)b;
        return x->sin6_scope_id == y->sin6_scope_id &&
               !memcmp(&x->sin6_addr, &y->sin6_addr, 8);
    }
    return 0;
}
static int reset_server_handshake(opq *q) {
    if (!q || !q->server || q->ready || !q->tls_context)
        return -1;
    if (q->conn) {
        ngtcp2_conn_del(q->conn);
        q->conn = NULL;
    }
    if (q->tls) {
        SSL_set_app_data(q->tls, NULL);
        SSL_free(q->tls);
        q->tls = NULL;
    }
    if (q->native_tls) {
        ngtcp2_crypto_ossl_ctx_del(q->native_tls);
        q->native_tls = NULL;
    }
    q->stream = -1;
    q->stream_opened = 0;
    q->more_tx = 0;
    q->blocked_len = 0;
    q->blocked_has_dg = 0;
    q->blocked_peer_len = 0;
#if FP_QUIC_HAVE_MMSG
    if (q->tx_batch) {
        q->tx_batch->head = 0u;
        q->tx_batch->count = 0u;
    }
#endif
    q->conn_created_ns = 0;
    q->total_acked = 0;
    q->big_tx_acked_snap = 0;
    q->big_tx_sent_ns = 0;
    q->last_rx_ns = 0;
    q->last_same_peer_rx_ns = 0;
    q->rx_progress_seq = 0;
    q->seen_nonce_pos = 0;
    q->seen_nonce_count = 0;
    q->big_tx_active = 0;
    q->big_tx_pto_streak = 0;
    q->big_dg_lost_streak = 0;
    q->small_ack_recent_ns = 0;
    q->server_rebound = 0;
    q->tls = SSL_new(q->tls_context);
    if (!q->tls || ngtcp2_crypto_ossl_ctx_new(&q->native_tls, q->tls))
        return -1;
    SSL_set_app_data(q->tls, &q->ref);
    SSL_set_accept_state(q->tls);
    if (ngtcp2_crypto_ossl_configure_server_session(q->tls))
        return -1;
    return 0;
}
static int can_retarget_initial(const opq *q, const uint8_t *packet, size_t length,
                                const struct sockaddr *src, op_socklen src_len) {
    uint8_t got[OPQ_DIRECT_ID_LEN];
    if (!q || !q->server || q->ready || !q->has_expected_id || !src ||
        (size_t)src_len > sizeof(q->peer))
        return 0;
    if (q->conn) {
        uint64_t now = now_ns();
        if (!q->conn_created_ns || now < q->conn_created_ns + UINT64_C(300000000))
            return 0;
    }
    if (!same_peer_subnet(src, src_len, (const struct sockaddr *)&q->peer, q->peer_len))
        return 0;
    if (!opq_initial_tunnel_id(packet, length, got))
        return 0;
    return !memcmp(got, q->expected_id, OPQ_DIRECT_ID_LEN);
}
int opq_is_initial(const uint8_t *packet, size_t length) {
    ngtcp2_pkt_hd first;
    return length >= 1200 && ngtcp2_pkt_decode_hd_long(&first, packet, length) >= 0 &&
           opq_version_supported(first.version) && first.type == NGTCP2_PKT_INITIAL;
}
int opq_initial_tunnel_id(const uint8_t *packet, size_t length, uint8_t id[OPQ_DIRECT_ID_LEN]) {
    ngtcp2_pkt_hd first;
    if (length < 1200 || ngtcp2_pkt_decode_hd_long(&first, packet, length) < 0 ||
        !opq_version_supported(first.version) || first.type != NGTCP2_PKT_INITIAL ||
        first.dcid.datalen != DIRECT_CID_LEN)
        return 0;
    memcpy(id, first.dcid.data, OPQ_DIRECT_ID_LEN);
    return 1;
}
static int is_transient_icmp_err(int err) {
    return err == ECONNREFUSED || err == ECONNRESET ||
           err == EHOSTUNREACH || err == ENETUNREACH;
}
static int send_packet_to(opq *q, const struct sockaddr *peer, op_socklen peer_len,
                          const uint8_t *data, size_t len) {
    op_ssize n;
    do {
        n = op_sendto(q->fd, data, len, MSG_DONTWAIT, peer, peer_len);
    } while (n < 0 && errno == EINTR);
    if (n < 0 && is_transient_icmp_err(errno)) {
        do {
            n = op_sendto(q->fd, data, len, MSG_DONTWAIT, peer, peer_len);
        } while (n < 0 && errno == EINTR);
        if (n < 0 && is_transient_icmp_err(errno))
            return 0;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS))
        return 1;
    if (n < 0 && errno == EMSGSIZE &&
        (q->tx_mtu > OPQ_MTU_FALLBACK || len > OPQ_MTU_FALLBACK)) {
        if (q->tx_mtu > OPQ_MTU_FALLBACK)
            q->tx_mtu = OPQ_MTU_FALLBACK;
        return 2;
    }
    if (n != (op_ssize)len)
        return fail(q, "QUIC send", 0);
    return 0;
}
#if FP_QUIC_HAVE_MMSG
static void opq_note_sent_slot(opq *q, const struct opq_tx_slot *slot, uint64_t now) {
    if (q->ready && q->tx_mtu > OPQ_MTU_FALLBACK && !slot->has_dg &&
        slot->len > OPQ_MTU_FALLBACK && !q->big_tx_active) {
        q->big_tx_active = 1;
        q->big_tx_acked_snap = q->total_acked;
        q->big_tx_sent_ns = now;
        q->big_tx_pto_streak = 0;
    }
}
static int opq_flush_tx_batch(opq *q, uint64_t now) {
    struct opq_tx_batch *b = q->tx_batch;
    if (!b || !b->count)
        return 0;
    int saw_emsgsize = 0;
    int rebind = (!q->server && q->server_rebound);
    while (b->count > 0u) {
        if (saw_emsgsize && b->slots[b->head].len > q->tx_mtu) {
            struct opq_tx_slot *s = &b->slots[b->head];
            if (s->has_dg && s->dg.len)
                push_oversized_datagram(q, s->dg.data, s->dg.len);
            ++b->head;
            --b->count;
            if (!b->count)
                b->head = 0u;
            continue;
        }
        if (!saw_emsgsize && !q->disable_mmsg && b->count > 1u) {
            unsigned n = b->count;
            memset(b->msgs, 0, n * sizeof(b->msgs[0]));
            for (unsigned k = 0; k < n; ++k) {
                struct opq_tx_slot *s = &b->slots[b->head + k];
                b->iovs[k].iov_base = s->packet;
                b->iovs[k].iov_len = s->len;
                b->msgs[k].msg_hdr.msg_name = rebind ? (void *)&q->peer : (void *)&s->peer;
                b->msgs[k].msg_hdr.msg_namelen = rebind ? q->peer_len : s->peer_len;
                b->msgs[k].msg_hdr.msg_iov = &b->iovs[k];
                b->msgs[k].msg_hdr.msg_iovlen = 1u;
            }
            int sent;
            do {
                sent = sendmmsg((int)q->fd, b->msgs, n, MSG_DONTWAIT);
            } while (sent < 0 && errno == EINTR);
            if (sent > 0) {
                unsigned done = (unsigned)sent;
                if (done > n)
                    done = n;
                for (unsigned k = 0; k < done; ++k)
                    opq_note_sent_slot(q, &b->slots[b->head + k], now);
                b->head += done;
                b->count -= done;
                if (!b->count)
                    b->head = 0u;
                continue;
            }
            int err = sent < 0 ? errno : EAGAIN;
            if (err == ENOSYS || err == EPERM || err == EACCES || err == EINVAL) {
                q->disable_mmsg = 1u;
                continue;
            }
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
            if (err == EAGAIN || err == EWOULDBLOCK || err == ENOBUFS)
#else
            if (err == EAGAIN || err == ENOBUFS)
#endif
                return 1;
        }
        struct opq_tx_slot *s = &b->slots[b->head];
        const struct sockaddr *dst = rebind ? (const struct sockaddr *)&q->peer
                                            : (const struct sockaddr *)&s->peer;
        op_socklen dlen = rebind ? q->peer_len : s->peer_len;
        int rv = send_packet_to(q, dst, dlen, s->packet, s->len);
        if (rv < 0)
            return -1;
        if (rv == 1)
            return 1;
        if (rv == 2) {
            saw_emsgsize = 1;
            q->big_tx_active = 0;
            q->big_tx_pto_streak = 0;
            q->big_tx_sent_ns = 0;
            if (s->has_dg && s->dg.len)
                push_oversized_datagram(q, s->dg.data, s->dg.len);
        } else {
            opq_note_sent_slot(q, s, now);
        }
        ++b->head;
        --b->count;
        if (!b->count)
            b->head = 0u;
    }
    return saw_emsgsize ? 2 : 0;
}
#endif
int opq_matches_dcid(const opq *q, const uint8_t *packet, size_t length) {
    if (!q || !q->conn || !packet || length < 1 + DIRECT_CID_LEN)
        return 0;
    if ((packet[0] & 0xc0u) != 0x40u)
        return 0;
    size_t n = ngtcp2_conn_get_scid(q->conn, NULL);
    if (!n || n > 16)
        return 0;
    ngtcp2_cid scids[16];
    ngtcp2_conn_get_scid(q->conn, scids);
    for (size_t i = 0; i < n; ++i) {
        if (scids[i].datalen > 0 && length >= 1 + scids[i].datalen &&
            !memcmp(packet + 1, scids[i].data, scids[i].datalen))
            return 1;
    }
    return 0;
}
static int client_matches_asymmetric_peer(const opq *q, const uint8_t *packet, size_t length,
                                          const struct sockaddr *src, op_socklen src_len) {
    if (!q || q->server || !q->conn || !packet || !length || !src)
        return 0;
    if (!same_peer_subnet(src, src_len, (const struct sockaddr *)&q->peer, q->peer_len))
        return 0;
    if (packet[0] & 0x80u) {
        ngtcp2_pkt_hd hd;
        if (ngtcp2_pkt_decode_hd_long(&hd, packet, length) < 0 || !hd.dcid.datalen)
            return 0;
        size_t n = ngtcp2_conn_get_scid(q->conn, NULL);
        if (!n || n > 16)
            return 0;
        ngtcp2_cid scids[16];
        ngtcp2_conn_get_scid(q->conn, scids);
        for (size_t i = 0; i < n; ++i)
            if (scids[i].datalen == hd.dcid.datalen &&
                !memcmp(scids[i].data, hd.dcid.data, hd.dcid.datalen))
                return 1;
        return 0;
    }
    return opq_matches_dcid(q, packet, length);
}
int opq_peer_endpoint(const opq *q, struct sockaddr_storage *out, op_socklen *out_len) {
    if (!q || !out || !out_len)
        return -1;
    *out = q->peer;
    *out_len = q->peer_len;
    return 0;
}
static int is_fatal_quic_read_err(int rv) {
    return rv == NGTCP2_ERR_DROP_CONN || rv == NGTCP2_ERR_DRAINING ||
           rv == NGTCP2_ERR_CLOSING || rv == NGTCP2_ERR_CRYPTO ||
           rv == NGTCP2_ERR_CALLBACK_FAILURE || rv == NGTCP2_ERR_NOMEM;
}
static void sync_authenticated_peer(opq *q) {
    if (!q || !q->conn || !q->ready || (!q->server && q->server_rebound))
        return;
    const ngtcp2_path *np = ngtcp2_conn_get_path(q->conn);
    if (np && np->remote.addr && np->remote.addrlen > 0 &&
        (size_t)np->remote.addrlen <= sizeof(q->peer) &&
        !op_address_equal(np->remote.addr, (op_socklen)np->remote.addrlen,
                          (const struct sockaddr *)&q->peer, q->peer_len)) {
        memcpy(&q->peer, np->remote.addr, (size_t)np->remote.addrlen);
        q->peer_len = (op_socklen)np->remote.addrlen;
    }
}
int opq_receive_from(opq *q, const uint8_t *packet, size_t length, const struct sockaddr *peer,
                     op_socklen peer_len) {
    if (!q || q->failed || !packet || !length || !(packet[0] & 0x40))
        return 0;
    const struct sockaddr *src = peer ? peer : (const struct sockaddr *)&q->peer;
    op_socklen src_len = peer ? peer_len : q->peer_len;
    int same_peer = op_address_equal(src, src_len, (const struct sockaddr *)&q->peer, q->peer_len);
    int asym = 0;
    int srv_rebind_cand = 0;
    if (!same_peer) {
        if ((!q->ready || q->asymmetric_rx) &&
            client_matches_asymmetric_peer(q, packet, length, src, src_len)) {
            asym = 1;
        } else if (!q->server && q->ready && q->migrate_allowed && !q->asymmetric_rx &&
                   !(packet[0] & 0x80u) &&
                   client_matches_asymmetric_peer(q, packet, length, src, src_len)) {
            srv_rebind_cand = 1;
        } else if (!q->ready || !q->migrate_allowed) {
            if (!can_retarget_initial(q, packet, length, src, src_len))
                return 0;
            if (q->conn && reset_server_handshake(q))
                return fail(q, "QUIC retarget reset", 0);
            memcpy(&q->peer, src, (size_t)src_len);
            q->peer_len = src_len;
            same_peer = 1;
        }
    }
    if (!q->conn) {
        ngtcp2_pkt_hd first;
        if (length < 1200 || ngtcp2_pkt_decode_hd_long(&first, packet, length) < 0 ||
            !opq_version_supported(first.version) || first.type != NGTCP2_PKT_INITIAL)
            return 0;
        if (init_conn(q, &first, NULL))
            return -1;
    }
    const struct sockaddr *path_peer = src;
    op_socklen path_peer_len = src_len;
    if (asym) {
        path_peer = (const struct sockaddr *)&q->peer;
        path_peer_len = q->peer_len;
    } else if (srv_rebind_cand || (!q->server && q->server_rebound)) {
        const ngtcp2_path *np = ngtcp2_conn_get_path(q->conn);
        if (np && np->remote.addr && np->remote.addrlen > 0) {
            path_peer = np->remote.addr;
            path_peer_len = (op_socklen)np->remote.addrlen;
        } else {
            path_peer = (const struct sockaddr *)&q->peer;
            path_peer_len = q->peer_len;
        }
    }
    ngtcp2_path path = {{(struct sockaddr *)&q->local, q->local_len},
                        {(struct sockaddr *)path_peer, path_peer_len},
                        NULL};
    ngtcp2_pkt_info pi = {0};
    uint64_t progress_before = q->rx_progress_seq;
    opq_rx_auth_ok = 0;
    opq_rx_nonce_len = 0;
    int rv = ngtcp2_conn_read_pkt(q->conn, &path, &pi, packet, length, now_ns());
    int auth_ok = opq_rx_auth_ok;
    uint8_t pkt_nonce[12];
    uint8_t pkt_nonce_len = opq_rx_nonce_len;
    if (pkt_nonce_len >= 12u)
        memcpy(pkt_nonce, opq_rx_nonce, 12u);
    opq_rx_auth_ok = 0;
    opq_rx_nonce_len = 0;
    if (rv) {
        if (!same_peer || !is_fatal_quic_read_err(rv))
            return 0;
        return fail(q, "QUIC packet", rv);
    }
    int progressed = q->rx_progress_seq != progress_before;
    int fresh_nonce = auth_ok && pkt_nonce_len >= 12u && opq_nonce_record(q, pkt_nonce, pkt_nonce_len);
    if (asym && auth_ok)
        q->asymmetric_rx = 1;
    if (q->ready && auth_ok && (progressed || fresh_nonce)) {
        uint64_t rx_now = now_ns();
        q->last_rx_ns = rx_now;
        if (same_peer) {
            q->last_same_peer_rx_ns = rx_now;
        } else if (srv_rebind_cand && progressed && (size_t)src_len <= sizeof(q->peer) &&
                   (!q->last_same_peer_rx_ns ||
                    rx_now >= q->last_same_peer_rx_ns + OPQ_SRV_REBIND_SILENCE_NS)) {
            memcpy(&q->peer, src, (size_t)src_len);
            q->peer_len = src_len;
            q->server_rebound = 1;
            q->last_same_peer_rx_ns = rx_now;
        }
    }
    sync_authenticated_peer(q);
    return 0;
}
int opq_receive(opq *q, const uint8_t *packet, size_t length) {
    return q ? opq_receive_from(q, packet, length, (const struct sockaddr *)&q->peer, q->peer_len)
             : -1;
}
static int receive_packets(opq *q) {
    enum { RX_SCRATCH_BYTES = 65536 };
    if (!q->rx_scratch) {
        q->rx_scratch = malloc(RX_SCRATCH_BYTES);
        if (!q->rx_scratch)
            return fail(q, "QUIC receive memory", 0);
    }
#if FP_QUIC_HAVE_MMSG
    if (!q->disable_mmsg) {
        enum { MMSG_BATCH = 16 };
        uint8_t (*bufs)[2048] = (uint8_t (*)[2048])q->rx_scratch;
        struct sockaddr_storage peers[MMSG_BATCH];
        struct iovec iovs[MMSG_BATCH];
        struct mmsghdr msgs[MMSG_BATCH];
        int err_budget = 16;
        int mmsg_fallback = 0;
        for (int round = 0; round < OPQ_STEP_BURST / MMSG_BATCH; ++round) {
            memset(msgs, 0, sizeof(msgs));
            for (int b = 0; b < MMSG_BATCH; ++b) {
                iovs[b].iov_base = bufs[b];
                iovs[b].iov_len = sizeof(bufs[b]);
                msgs[b].msg_hdr.msg_name = &peers[b];
                msgs[b].msg_hdr.msg_namelen = sizeof(peers[b]);
                msgs[b].msg_hdr.msg_iov = &iovs[b];
                msgs[b].msg_hdr.msg_iovlen = 1;
            }
            int got = recvmmsg((int)q->fd, msgs, MMSG_BATCH, MSG_DONTWAIT, NULL);
            if (got < 0) {
                if (errno == EINTR || is_transient_icmp_err(errno)) {
                    if (--err_budget < 0)
                        return 0;
                    --round;
                    continue;
                }
                if (errno == EAGAIN || errno == EWOULDBLOCK)
                    return 0;
                if (errno == ENOSYS || errno == EINVAL || errno == EPERM || errno == EACCES) {
                    q->disable_mmsg = 1u;
                    mmsg_fallback = 1;
                    break;
                }
                return fail(q, "QUIC receive", 0);
            }
            if (got == 0)
                return 0;
            for (int b = 0; b < got; ++b) {
                if (msgs[b].msg_hdr.msg_flags & MSG_TRUNC)
                    continue;
                op_socklen plen = (op_socklen)msgs[b].msg_hdr.msg_namelen;
                if (!q->ready && !op_address_equal((struct sockaddr *)&peers[b], plen,
                                                   (struct sockaddr *)&q->peer, q->peer_len) &&
                    !can_retarget_initial(q, bufs[b], (size_t)msgs[b].msg_len,
                                          (struct sockaddr *)&peers[b], plen) &&
                    !client_matches_asymmetric_peer(q, bufs[b], (size_t)msgs[b].msg_len,
                                                    (struct sockaddr *)&peers[b], plen))
                    continue;
                if (opq_receive_from(q, bufs[b], (size_t)msgs[b].msg_len,
                                     (struct sockaddr *)&peers[b], plen))
                    return -1;
            }
            if (got < MMSG_BATCH)
                return 0;
        }
        if (!mmsg_fallback)
            return 0;
    }
#endif
    uint8_t *packet = q->rx_scratch;
    int err_budget = 16;
    for (int i = 0; i < OPQ_STEP_BURST; ++i) {
        struct sockaddr_storage peer;
        op_socklen plen = sizeof(peer);
        op_ssize n = op_recvfrom(q->fd, packet, RX_SCRATCH_BYTES, MSG_DONTWAIT,
                                 (struct sockaddr *)&peer, &plen);
        if (n < 0) {
            if (errno == EINTR || is_transient_icmp_err(errno)) {
                if (--err_budget < 0)
                    break;
                --i;
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                break;
            return fail(q, "QUIC receive", 0);
        }
        if (!q->ready && !op_address_equal((struct sockaddr *)&peer, plen,
                                           (struct sockaddr *)&q->peer, q->peer_len) &&
            !can_retarget_initial(q, packet, (size_t)n, (struct sockaddr *)&peer, plen) &&
            !client_matches_asymmetric_peer(q, packet, (size_t)n, (struct sockaddr *)&peer, plen))
            continue;
        if (opq_receive_from(q, packet, (size_t)n, (struct sockaddr *)&peer, plen))
            return -1;
    }
    return 0;
}
size_t opq_max_datagram(const opq *q) {
    if (!q || !q->conn || !q->ready || !q->datagram_allowed)
        return 0;
    const ngtcp2_transport_params *rp = ngtcp2_conn_get_remote_transport_params(q->conn);
    if (!rp || rp->max_datagram_frame_size <= 8u)
        return 0;
    size_t peer_cap = rp->max_datagram_frame_size > OPQ_DGRAM_MAX
                          ? OPQ_DGRAM_MAX
                          : (size_t)rp->max_datagram_frame_size;
    if (peer_cap > 4u)
        peer_cap -= 4u;
    size_t path_mtu = q->tx_mtu ? q->tx_mtu : OPQ_MTU_FALLBACK;
    size_t local_cap = path_mtu > 44u ? path_mtu - 44u : 0u;
    return peer_cap < local_cap ? peer_cap : local_cap;
}
static void pop_tx_dgram(opq *q, int prio) {
    if (prio) {
        if (q->prio_dg_count > 0u) {
            q->prio_dg_head = (q->prio_dg_head + 1u) % OPQ_PRIO_DGRAM_RING;
            --q->prio_dg_count;
        }
    } else if (q->tx_dg_count > 0u) {
        q->tx_dg_head = (q->tx_dg_head + 1u) % OPQ_DGRAM_RING;
        --q->tx_dg_count;
    }
}
static int flush_packets(opq *q) {
    q->more_tx = 0;
    if (!q->conn)
        return 0;
    uint64_t now = now_ns();
    if (ngtcp2_conn_get_expiry(q->conn) <= now) {
        uint64_t pto = ngtcp2_conn_get_pto(q->conn);
        int rv = ngtcp2_conn_handle_expiry(q->conn, now);
        if (rv)
            return fail(q, "QUIC timer", rv);
        if (q->ready && q->tx_mtu > OPQ_MTU_FALLBACK && q->big_tx_active && q->pending > 0 &&
            q->total_acked == q->big_tx_acked_snap) {
            uint64_t pto_min = pto > UINT64_C(20000000) ? (pto * 3u) / 4u : pto;
            if (!q->big_tx_sent_ns || now >= q->big_tx_sent_ns + pto_min) {
                q->big_tx_sent_ns = now;
                if (++q->big_tx_pto_streak >= 2u) {
                    q->tx_mtu = OPQ_MTU_FALLBACK;
                    q->big_tx_active = 0;
                    q->big_tx_pto_streak = 0;
                    q->big_tx_sent_ns = 0;
                }
            }
        }
    }
    if (!q->server && q->stream == -1 && q->ready)
        (void)ngtcp2_conn_open_bidi_stream(q->conn, &q->stream, NULL);
    if (q->blocked_len) {
        const struct sockaddr *bpeer = (!q->server && q->server_rebound)
                                           ? (const struct sockaddr *)&q->peer
                                           : (q->blocked_peer_len
                                                  ? (const struct sockaddr *)&q->blocked_peer
                                                  : (const struct sockaddr *)&q->peer);
        op_socklen bplen = (!q->server && q->server_rebound)
                               ? q->peer_len
                               : (q->blocked_peer_len ? q->blocked_peer_len : q->peer_len);
        int rv = send_packet_to(q, bpeer, bplen, q->blocked_packet, q->blocked_len);
        if (rv < 0)
            return -1;
        if (rv == 1)
            return 0;
        if (rv == 0 && q->ready && q->tx_mtu > OPQ_MTU_FALLBACK && !q->blocked_has_dg &&
            q->blocked_len > OPQ_MTU_FALLBACK && !q->big_tx_active) {
            q->big_tx_active = 1;
            q->big_tx_acked_snap = q->total_acked;
            q->big_tx_sent_ns = now;
            q->big_tx_pto_streak = 0;
        }
        if (rv == 2) {
            q->big_tx_active = 0;
            q->big_tx_pto_streak = 0;
            q->big_tx_sent_ns = 0;
            if (q->blocked_has_dg)
                push_oversized_datagram(q, q->blocked_dg.data, q->blocked_dg.len);
        }
        q->blocked_len = 0;
        q->blocked_peer_len = 0;
        q->blocked_has_dg = 0;
    }
#if FP_QUIC_HAVE_MMSG
    if (q->tx_batch && q->tx_batch->count > 0u) {
        int frv = opq_flush_tx_batch(q, now);
        if (frv < 0)
            return -1;
        if (frv == 1)
            return 0;
    }
    int use_tx_batch = !q->disable_mmsg && q->ready && quic_sendmmsg_enabled();
    if (use_tx_batch && !q->tx_batch) {
        q->tx_batch = calloc(1, sizeof(*q->tx_batch));
        if (!q->tx_batch)
            use_tx_batch = 0;
    }
#endif
    int dg_cwnd_blocked = 0;
    int stream_idle = 0;
    uint64_t max_dg_sojourn = UINT64_C(100000000);
    if (q->ready && q->tx_dg_count > 1u) {
        ngtcp2_conn_info cinfo;
        ngtcp2_conn_get_conn_info(q->conn, &cinfo);
        if (cinfo.smoothed_rtt > 0u) {
            uint64_t cand = cinfo.smoothed_rtt * 2u;
            if (cand < OPQ_DGRAM_SOJOURN_MIN_NS)
                cand = OPQ_DGRAM_SOJOURN_MIN_NS;
            else if (cand > OPQ_DGRAM_SOJOURN_MAX_NS)
                cand = OPQ_DGRAM_SOJOURN_MAX_NS;
            max_dg_sojourn = cand;
        }
    }
    size_t pkt_cap = q->ready && q->tx_mtu >= OPQ_MTU_FALLBACK ? q->tx_mtu : OPQ_MTU_FALLBACK;
    if (pkt_cap > sizeof(q->blocked_packet))
        pkt_cap = sizeof(q->blocked_packet);
    int i = 0;
    for (; i < OPQ_STEP_BURST; ++i) {
        struct qchunk *p = q->head;
        while (p && p->sent == p->len)
            p = p->next;
        int can_send_stream = !stream_idle;
        int can_send_dg = !dg_cwnd_blocked && (q->prio_dg_count > 0 || q->tx_dg_count > 0) && q->ready;
        if (!can_send_stream && !can_send_dg)
            break;
        ngtcp2_path_storage path;
        ngtcp2_path_storage_zero(&path);
        ngtcp2_pkt_info pi = {0};
        ngtcp2_ssize accepted = -1;
        ngtcp2_ssize n = 0;
        struct qdgram *sent_dg = NULL;
        int sent_prio = 0;
        int pick_dg = can_send_dg &&
                      ((q->prio_dg_count > 0 && (!can_send_stream || !p || (i & 3) != 3)) ||
                       !can_send_stream || !p || (i & 1) == 0);
        uint8_t *out_buf = q->blocked_packet;
#if FP_QUIC_HAVE_MMSG
        struct opq_tx_slot *tx_slot = NULL;
        if (use_tx_batch && !q->disable_mmsg && q->tx_batch &&
            q->tx_batch->head == 0u && q->tx_batch->count < OPQ_TX_BATCH) {
            tx_slot = &q->tx_batch->slots[q->tx_batch->count];
            out_buf = tx_slot->packet;
        }
#endif
        if (pick_dg) {
            struct qdgram *dg;
            if (q->prio_dg_count > 0) {
                while (q->prio_dg_count > 1u) {
                    struct qdgram *cand = &q->prio_dgrams[q->prio_dg_head];
                    if (cand->enqueued_ns && now > cand->enqueued_ns &&
                        now - cand->enqueued_ns > OPQ_DGRAM_SOJOURN_MAX_NS * 2u) {
                        pop_tx_dgram(q, 1);
                    } else {
                        break;
                    }
                }
                dg = &q->prio_dgrams[q->prio_dg_head];
                sent_prio = 1;
            } else {
                while (q->tx_dg_count > 1u) {
                    struct qdgram *cand = &q->tx_dgrams[q->tx_dg_head];
                    if (cand->enqueued_ns && now > cand->enqueued_ns &&
                        now - cand->enqueued_ns > max_dg_sojourn) {
                        pop_tx_dgram(q, 0);
                    } else {
                        break;
                    }
                }
                dg = &q->tx_dgrams[q->tx_dg_head];
            }
            size_t max_dg = opq_max_datagram(q);
            if (!max_dg || dg->len > max_dg) {
                push_oversized_datagram(q, dg->data, dg->len);
                pop_tx_dgram(q, sent_prio);
                continue;
            }
            int dg_accepted = 0;
            uint64_t dg_id = dg->len > OPQ_MTU_FALLBACK - 44u ? 1u : 0u;
            ngtcp2_vec dvec = {dg->data, dg->len};
            n = ngtcp2_conn_writev_datagram(q->conn, &path.path, &pi, out_buf, pkt_cap,
                                            &dg_accepted, 0, dg_id, &dvec, 1, now_ns());
            if (n < 0)
                return fail(q, "QUIC datagram", (int)n);
            if (dg_accepted != 0) {
                sent_dg = dg;
            } else if (!n) {
                dg_cwnd_blocked = 1;
                if (can_send_stream)
                    continue;
                break;
            }
            if (!n) {
                if (sent_dg)
                    pop_tx_dgram(q, sent_prio);
                break;
            }
        } else {
            uint8_t empty = 0;
            ngtcp2_vec vec = {NULL, 0};
            int announce_stream = !q->server && q->ready && q->stream >= 0 && !q->stream_opened && !p;
            int64_t sid = (p || announce_stream) && q->stream >= 0 ? q->stream : -1;
            if (sid >= 0) {
                if (p) {
                    vec.base = p->data + p->sent;
                    vec.len = p->len - p->sent;
                } else {
                    vec.base = &empty;
                    vec.len = 0;
                }
            }
            n = ngtcp2_conn_writev_stream(q->conn, &path.path, &pi, out_buf, pkt_cap,
                                          &accepted, 0, sid, &vec, sid >= 0 ? 1 : 0, now_ns());
            if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED) {
                stream_idle = 1;
                if (can_send_dg)
                    continue;
                break;
            }
            if (n < 0)
                return fail(q, "QUIC stream", (int)n);
            if (sid >= 0 && accepted >= 0)
                q->stream_opened = 1;
            if (accepted > 0 && p)
                p->sent += (size_t)accepted;
            if (!n) {
                stream_idle = 1;
                if (can_send_dg)
                    continue;
                break;
            }
        }
        const struct sockaddr *dst =
            (!q->server && q->server_rebound)
                ? (const struct sockaddr *)&q->peer
                : ((path.path.remote.addr && path.path.remote.addrlen > 0)
                       ? path.path.remote.addr
                       : (const struct sockaddr *)&q->peer);
        op_socklen dst_len =
            (!q->server && q->server_rebound)
                ? q->peer_len
                : ((path.path.remote.addr && path.path.remote.addrlen > 0)
                       ? (op_socklen)path.path.remote.addrlen
                       : q->peer_len);
        sync_authenticated_peer(q);
#if FP_QUIC_HAVE_MMSG
        if (tx_slot && (size_t)dst_len <= sizeof(tx_slot->peer)) {
            tx_slot->len = (size_t)n;
            tx_slot->has_dg = sent_dg ? 1 : 0;
            if (sent_dg) {
                if ((size_t)n > OPQ_MTU_FALLBACK && q->tx_mtu > OPQ_MTU_FALLBACK) {
                    tx_slot->dg.enqueued_ns = sent_dg->enqueued_ns;
                    tx_slot->dg.len = sent_dg->len;
                    memcpy(tx_slot->dg.data, sent_dg->data, sent_dg->len);
                } else {
                    tx_slot->dg.len = 0u;
                }
                pop_tx_dgram(q, sent_prio);
            } else {
                tx_slot->dg.len = 0u;
            }
            memcpy(&tx_slot->peer, dst, (size_t)dst_len);
            tx_slot->peer_len = dst_len;
            ++q->tx_batch->count;
            int big_probe = q->tx_mtu > OPQ_MTU_FALLBACK && !tx_slot->has_dg &&
                            (size_t)n > OPQ_MTU_FALLBACK && !q->big_tx_active;
            if (q->tx_batch->count >= OPQ_TX_BATCH || big_probe) {
                int frv = opq_flush_tx_batch(q, now_ns());
                if (frv < 0)
                    return -1;
                if (frv == 1)
                    break;
                if (frv == 2 && pkt_cap > OPQ_MTU_FALLBACK)
                    pkt_cap = OPQ_MTU_FALLBACK;
            }
            pkt_cap = q->ready && q->tx_mtu >= OPQ_MTU_FALLBACK ? q->tx_mtu : OPQ_MTU_FALLBACK;
            if (pkt_cap > sizeof(q->blocked_packet))
                pkt_cap = sizeof(q->blocked_packet);
            continue;
        }
        if (tx_slot)
            memcpy(q->blocked_packet, tx_slot->packet, (size_t)n);
#endif
        int rv = send_packet_to(q, dst, dst_len, q->blocked_packet, (size_t)n);
        if (rv < 0)
            return -1;
        if (rv == 2 && pkt_cap > OPQ_MTU_FALLBACK) {
            pkt_cap = OPQ_MTU_FALLBACK;
            q->big_tx_active = 0;
            q->big_tx_pto_streak = 0;
            q->big_tx_sent_ns = 0;
        }
        if (rv == 1) {
            if (sent_dg) {
                q->blocked_dg = *sent_dg;
                q->blocked_has_dg = 1;
                pop_tx_dgram(q, sent_prio);
            } else {
                q->blocked_has_dg = 0;
            }
            q->blocked_len = (size_t)n;
            if ((size_t)dst_len <= sizeof(q->blocked_peer)) {
                memcpy(&q->blocked_peer, dst, (size_t)dst_len);
                q->blocked_peer_len = dst_len;
            }
            break;
        }
        if (sent_dg) {
            if (rv == 2)
                push_oversized_datagram(q, sent_dg->data, sent_dg->len);
            pop_tx_dgram(q, sent_prio);
        }
        if (rv == 0) {
            if (q->ready && q->tx_mtu > OPQ_MTU_FALLBACK && !sent_dg &&
                (size_t)n > OPQ_MTU_FALLBACK && !q->big_tx_active) {
                q->big_tx_active = 1;
                q->big_tx_acked_snap = q->total_acked;
                q->big_tx_sent_ns = now_ns();
                q->big_tx_pto_streak = 0;
            }
        }
        pkt_cap = q->ready && q->tx_mtu >= OPQ_MTU_FALLBACK ? q->tx_mtu : OPQ_MTU_FALLBACK;
        if (pkt_cap > sizeof(q->blocked_packet))
            pkt_cap = sizeof(q->blocked_packet);
    }
#if FP_QUIC_HAVE_MMSG
    if (q->tx_batch && q->tx_batch->count > 0u) {
        int frv = opq_flush_tx_batch(q, now_ns());
        if (frv < 0)
            return -1;
    }
#endif
    struct qchunk *rem_p = q->head;
    while (rem_p && rem_p->sent == rem_p->len)
        rem_p = rem_p->next;
    int more_stream = !stream_idle && rem_p != NULL;
    int more_dg = !dg_cwnd_blocked && q->ready && (q->prio_dg_count > 0 || q->tx_dg_count > 0);
    q->more_tx = (i == OPQ_STEP_BURST && !opq_write_blocked(q) && (more_stream || more_dg)) ? 1 : 0;
    return 0;
}
int opq_step(opq *q) {
    if (!q || q->failed || (!q->shared && receive_packets(q)))
        return -1;
    if (flush_packets(q))
        return -1;
    if (!q->failed && (q->peer_fin || q->stream_closed) && !q->rxlen)
        return fail(q, "QUIC stream closed by peer", 0);
    return 0;
}
int opq_flush_tx(opq *q) {
    if (!q || q->failed)
        return -1;
    return flush_packets(q);
}
int opq_write_datagram_ex(opq *q, const void *data, size_t len, int prio) {
    if (!q || q->failed)
        return -1;
    size_t max_dg = opq_max_datagram(q);
    if (!len || !max_dg || len > max_dg || len > OPQ_DGRAM_MAX)
        return -1;
    uint64_t ts = now_ns();
    if (prio) {
        if (!q->prio_dgrams) {
            q->prio_dgrams = malloc(OPQ_PRIO_DGRAM_RING * sizeof(*q->prio_dgrams));
            if (!q->prio_dgrams)
                return -1;
        }
        if (q->prio_dg_count == OPQ_PRIO_DGRAM_RING) {
            q->prio_dg_head = (q->prio_dg_head + 1u) % OPQ_PRIO_DGRAM_RING;
            --q->prio_dg_count;
        }
        unsigned slot = (q->prio_dg_head + q->prio_dg_count) % OPQ_PRIO_DGRAM_RING;
        q->prio_dgrams[slot].enqueued_ns = ts;
        q->prio_dgrams[slot].len = (uint16_t)len;
        memcpy(q->prio_dgrams[slot].data, data, len);
        ++q->prio_dg_count;
        return 0;
    }
    if (!q->tx_dgrams) {
        q->tx_dgrams = malloc(OPQ_DGRAM_RING * sizeof(*q->tx_dgrams));
        if (!q->tx_dgrams)
            return -1;
    }
    if (q->tx_dg_count == OPQ_DGRAM_RING) {
        q->tx_dg_head = (q->tx_dg_head + 1u) % OPQ_DGRAM_RING;
        --q->tx_dg_count;
    }
    unsigned slot = (q->tx_dg_head + q->tx_dg_count) % OPQ_DGRAM_RING;
    q->tx_dgrams[slot].enqueued_ns = ts;
    q->tx_dgrams[slot].len = (uint16_t)len;
    memcpy(q->tx_dgrams[slot].data, data, len);
    ++q->tx_dg_count;
    return 0;
}
int opq_write_datagram(opq *q, const void *data, size_t len) {
    return opq_write_datagram_ex(q, data, len, 0);
}
size_t opq_read_datagram(opq *q, void *data, size_t cap) {
    if (!q || (!data && cap))
        return 0;
    while (q->rx_dg_count > 0) {
        struct qdgram *dg = &q->rx_dgrams[q->rx_dg_head];
        uint16_t len = dg->len;
        q->rx_dg_head = (q->rx_dg_head + 1u) % OPQ_DGRAM_RING;
        --q->rx_dg_count;
        if (len <= cap) {
            memcpy(data, dg->data, len);
            return len;
        }
    }
    return 0;
}
size_t opq_pop_oversized_datagram(opq *q, void *data, size_t cap) {
    if (!q || (!data && cap))
        return 0;
    while (q->fb_dg_count > 0) {
        struct qdgram *dg = &q->fb_dgrams[q->fb_dg_head];
        uint16_t len = dg->len;
        q->fb_dg_head = (q->fb_dg_head + 1u) % OPQ_DGRAM_RING;
        --q->fb_dg_count;
        if (len <= cap) {
            memcpy(data, dg->data, len);
            return len;
        }
    }
    return 0;
}
size_t opq_dgram_queued(const opq *q) {
    return q ? (q->prio_dg_count + q->tx_dg_count) : 0;
}
int opq_write_blocked(const opq *q) {
    if (!q)
        return 0;
#if FP_QUIC_HAVE_MMSG
    if (q->tx_batch && q->tx_batch->count > 0u)
        return 1;
#endif
    return q->blocked_len > 0;
}
int opq_has_more_tx(const opq *q) {
    return q && q->more_tx;
}
uint64_t opq_expiry(const opq *q) {
    if (!q || !q->conn || q->failed)
        return UINT64_MAX;
    return ngtcp2_conn_get_expiry(q->conn);
}
int opq_write(opq *q, const void *data, size_t len) {
    if (!q || q->failed || len > QLIMIT - q->pending)
        return -1;
    if (!len)
        return 0;
    if (q->tail && q->tail->cap - q->tail->len >= len) {
        memcpy(q->tail->data + q->tail->len, data, len);
        q->tail->len += len;
        q->pending += len;
        q->next_offset += len;
        return 0;
    }
    size_t cap = len > OPQ_TX_CHUNK_MIN ? len : OPQ_TX_CHUNK_MIN;
    struct qchunk *p = malloc(sizeof(*p) + cap);
    if (!p)
        return -1;
    p->next = NULL;
    p->offset = q->next_offset;
    p->len = len;
    p->sent = 0;
    p->cap = cap;
    memcpy(p->data, data, len);
    if (q->tail)
        q->tail->next = p;
    else
        q->head = p;
    q->tail = p;
    q->pending += len;
    q->next_offset += len;
    return 0;
}
size_t opq_read(opq *q, void *data, size_t cap) {
    if (!q || (!data && cap))
        return 0;
    size_t n = q->rxlen < cap ? q->rxlen : cap;
    if (n) {
        size_t first = q->rxcap - q->rxoff;
        if (first > n) first = n;
        memcpy(data, q->rx + q->rxoff, first);
        if (n > first) memcpy((uint8_t *)data + first, q->rx, n - first);
        q->rxlen -= n;
        if (q->rxlen) {
            q->rxoff += n;
            if (q->rxoff >= q->rxcap) q->rxoff -= q->rxcap;
        } else q->rxoff = 0;
        if (q->conn) {
            if (q->stream >= 0 && !q->peer_fin && !q->stream_closed)
                ngtcp2_conn_extend_max_stream_offset(q->conn, q->stream, n);
            ngtcp2_conn_extend_max_offset(q->conn, n);
        }
    }
    return n;
}
size_t opq_pending(const opq *q) {
    return q ? q->pending : 0;
}
size_t opq_tx_avail(const opq *q) {
    if (!q || q->failed || q->pending >= QLIMIT)
        return 0;
    return QLIMIT - q->pending;
}
uint64_t opq_last_rx_ns(const opq *q) {
    return q ? q->last_rx_ns : 0;
}
int opq_ready(const opq *q) {
    return q && q->ready;
}
uint32_t opq_version(const opq *q) {
    if (!q || !q->conn)
        return 0;
    return ngtcp2_conn_get_negotiated_version(q->conn);
}
int opq_peer_digest(opq *q, uint8_t out[32]) {
    if (!q || !q->tls || q->failed)
        return -1;
    X509 *certificate = SSL_get1_peer_certificate(q->tls);
    if (!certificate)
        return -1;
    unsigned length = 0;
    int rv = X509_digest(certificate, EVP_sha256(), out, &length) && length == 32 ? 0 : -1;
    X509_free(certificate);
    return rv;
}
int opq_identity_digest(uint8_t out[32]) {
    fp_identity *id = get_identity();
    if (!id)
        return -1;
    memcpy(out, id->digest, 32);
    return 0;
}
const char *opq_error(const opq *q) {
    return q ? q->error : "QUIC initialization failed";
}
void opq_free(opq *q) {
    if (!q)
        return;
    if (q->conn)
        ngtcp2_conn_del(q->conn);
    if (q->tls) {
        SSL_set_app_data(q->tls, NULL);
        SSL_free(q->tls);
    }
    if (q->native_tls)
        ngtcp2_crypto_ossl_ctx_del(q->native_tls);
    q->tls_context = NULL;
    while (q->head) {
        struct qchunk *p = q->head;
        q->head = p->next;
        free(p);
    }
    free(q->tx_dgrams);
    free(q->prio_dgrams);
    free(q->rx_dgrams);
    free(q->fb_dgrams);
    free(q->rx);
    free(q->rx_scratch);
#if FP_QUIC_HAVE_MMSG
    free(q->tx_batch);
#endif
    free(q);
}
