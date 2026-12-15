#ifndef FASTP2P_SDWAN_WIN_PROXY_H
#define FASTP2P_SDWAN_WIN_PROXY_H

#ifdef _WIN32

#include <stddef.h>
#include <stdint.h>
#include "sdwan.h"

struct fp_sdwan_win_proxy;

struct fp_sdwan_win_proxy *fp_sdwan_win_proxy_start(uint32_t local_ip, uint32_t subnet,
                                                    unsigned subnet_bits,
                                                    void (*wakeup)(void *user), void *wakeup_user,
                                                    char *err, size_t err_cap);
void fp_sdwan_win_proxy_set_wakeup(struct fp_sdwan_win_proxy *proxy,
                                   void (*wakeup)(void *user), void *wakeup_user);
void fp_sdwan_win_proxy_stop(struct fp_sdwan_win_proxy *proxy);
uint16_t fp_sdwan_win_proxy_tcp_port(const struct fp_sdwan_win_proxy *proxy);

int fp_sdwan_win_proxy_inbound(struct fp_sdwan_win_proxy *proxy, uint8_t *packet, size_t length);
int fp_sdwan_win_proxy_outbound_tcp(struct fp_sdwan_win_proxy *proxy, uint8_t *packet,
                                    size_t length);
int fp_sdwan_win_proxy_pop_rx(struct fp_sdwan_win_proxy *proxy, uint8_t out[FP_SDWAN_MTU]);

#endif

#endif
