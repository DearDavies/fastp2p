#ifndef FASTP2P_BOOTSTRAP_H
#define FASTP2P_BOOTSTRAP_H
const char *fastp2p_default_gateway(void);
const char *fastp2p_builtin_ca(const char *host, unsigned port);
const char *fastp2p_builtin_ca_hash(void);
const char *fastp2p_builtin_tls_host(const char *host, unsigned port);
const char *fastp2p_builtin_tls_ca(void);
unsigned fastp2p_builtin_fallback_hosts(const char *host, unsigned port,
                                        const char **out, unsigned cap);
#endif
