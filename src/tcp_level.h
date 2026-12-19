#ifndef FASTP2P_TCP_LEVEL_H
#define FASTP2P_TCP_LEVEL_H
#include "platform.h"
#include <json-c/json.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    int phase;
    op_addr server;
    char host[254];
    uint16_t server_port;
    op_socket listener, dialer;
    uint16_t local_port;
    uint16_t fixed_port;
    uint64_t deadline;
    char line[96];
    size_t used;
    int accepted;
    int same_port, other_ip;
    int answered;
    int attempt;
    int level;
} fp_tcp_level;

int fp_tcp_level_configure(fp_tcp_level *state, const char *text);
void fp_tcp_level_start(fp_tcp_level *state);
void fp_tcp_level_start_resolved(fp_tcp_level *state, const op_addr *server_addr);
void fp_tcp_level_step(fp_tcp_level *state, uint64_t now);
void fp_tcp_level_close(fp_tcp_level *state);
#endif
