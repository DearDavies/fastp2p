#include "platform.h"
#ifndef FASTP2P_QUIC_H
#define FASTP2P_QUIC_H
#include <stddef.h>
#include <stdint.h>

typedef struct opq opq;
#define OPQ_DIRECT_ID_LEN 8
#define OPQ_PROTO_VER_V1 UINT32_C(0x00000001)
#define OPQ_PROTO_VER_V2 UINT32_C(0x6b3343cf)
opq *opq_new(op_socket fd, const struct sockaddr *peer, op_socklen peer_len, int server,
             const char *tls_host);
opq *opq_new_ex(op_socket fd, const struct sockaddr *peer, op_socklen peer_len, int server,
                const char *tls_host, int quic_v2);
opq *opq_dial_listener(op_socket fd, const struct sockaddr *peer, op_socklen peer_len,
                      const uint8_t id[OPQ_DIRECT_ID_LEN], const char *tls_host);
opq *opq_dial_listener_ex(op_socket fd, const struct sockaddr *peer, op_socklen peer_len,
                          const uint8_t id[OPQ_DIRECT_ID_LEN], const char *tls_host, int quic_v2);
opq *opq_accept_listener(op_socket fd, const struct sockaddr *peer, op_socklen peer_len);
void opq_set_expected_id(opq *q, const uint8_t id[OPQ_DIRECT_ID_LEN]);
int opq_is_initial(const uint8_t *packet, size_t length);
int opq_initial_tunnel_id(const uint8_t *packet, size_t length, uint8_t id[OPQ_DIRECT_ID_LEN]);
int opq_matches_dcid(const opq *q, const uint8_t *packet, size_t length);
int opq_receive(opq *q, const uint8_t *packet, size_t length);
int opq_receive_from(opq *q, const uint8_t *packet, size_t length, const struct sockaddr *peer,
                     op_socklen peer_len);
int opq_peer_endpoint(const opq *q, struct sockaddr_storage *out, op_socklen *out_len);
int opq_step(opq *q);
int opq_flush_tx(opq *q);
int opq_write(opq *q, const void *data, size_t length);
size_t opq_read(opq *q, void *data, size_t capacity);
size_t opq_max_datagram(const opq *q);
int opq_write_datagram(opq *q, const void *data, size_t length);
int opq_write_datagram_ex(opq *q, const void *data, size_t length, int prio);
size_t opq_read_datagram(opq *q, void *data, size_t capacity);
size_t opq_pop_oversized_datagram(opq *q, void *data, size_t capacity);
size_t opq_dgram_queued(const opq *q);
size_t opq_pending(const opq *q);
size_t opq_tx_avail(const opq *q);
uint64_t opq_last_rx_ns(const opq *q);
int opq_write_blocked(const opq *q);
int opq_has_more_tx(const opq *q);
uint64_t opq_expiry(const opq *q);
int opq_ready(const opq *q);
uint32_t opq_version(const opq *q);
int opq_peer_digest(opq *q, uint8_t out[32]);
int opq_identity_digest(uint8_t out[32]);
const char *opq_error(const opq *q);
void opq_free(opq *q);
#endif
