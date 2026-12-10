#ifndef FASTP2P_H
#define FASTP2P_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

#define FASTP2P_ABI_VERSION 1u
#define FASTP2P_VERSION "2.0.200"
#if defined(_WIN32) && !defined(FASTP2P_STATIC)
#if defined(FASTP2P_BUILDING_LIBRARY)
#define FASTP2P_API __declspec(dllexport)
#else
#define FASTP2P_API __declspec(dllimport)
#endif
#elif defined(__GNUC__)
#define FASTP2P_API __attribute__((visibility("default")))
#else
#define FASTP2P_API
#endif
typedef struct fastp2p_client fastp2p_client;
typedef enum {
    FASTP2P_OK = 0,
    FASTP2P_EINVAL = -1,
    FASTP2P_ENOMEM = -2,
    FASTP2P_ESTATE = -3,
    FASTP2P_EIO = -4,
    FASTP2P_ELIMIT = -5
} fastp2p_result;
typedef enum { FASTP2P_STOPPED, FASTP2P_CONNECTING, FASTP2P_ONLINE, FASTP2P_RECONNECTING } fastp2p_state;
typedef enum {
    FASTP2P_EVENT_STATE,
    FASTP2P_EVENT_ERROR,
    FASTP2P_EVENT_TUNNEL,
    FASTP2P_EVENT_FORWARD,
    FASTP2P_EVENT_HEARTBEAT
} fastp2p_event_type;
typedef enum { FASTP2P_TRANSPORT_TCP = 1, FASTP2P_TRANSPORT_QUIC = 2 } fastp2p_transport;
typedef struct {
    size_t struct_size;
    fastp2p_event_type type;
    fastp2p_state state;
    uint64_t id;
    int code;
    const char *message; /* Borrowed, valid only during the callback. No secrets. */
} fastp2p_event;
typedef void (*fastp2p_event_fn)(fastp2p_client *, const fastp2p_event *, void *user);
/* Authenticated gateway configuration. Borrowed JSON may contain secrets: never
 * log it. Return 0=applied, 1=saved/reload pending, negative=rejected. Handler is
 * called on the owning step thread and must not reenter the client. The library
 * never writes configuration files; the embedding host owns persistence. */
typedef int (*fastp2p_config_handler)(const char *fields_json, uint64_t revision, void *user);
FASTP2P_API int fastp2p_client_set_config_handler(fastp2p_client *, fastp2p_config_handler, void *user);
/* Where a pushed configuration may be persisted, and whether this client accepts one at all.
 * Both are optional for an embedder and deliberately so: a client that reports "no configuration
 * push support" is never sent a configuration, so an embedding layer that forgets to register a
 * handler leaves the running client on the settings it was built with - which is how a phone kept
 * the single built-in witness while the console showed six. The client therefore binds itself:
 * set_config_path binds the embedder's binder when one is registered and the built-in applier
 * otherwise, and start() binds the built-in applier if nothing was registered at all. */
typedef int (*fastp2p_config_binder)(fastp2p_client *client, const char *path, void *user);
FASTP2P_API void fastp2p_client_set_config_binder(fastp2p_config_binder binder, void *user);
FASTP2P_API int fastp2p_client_set_config_path(fastp2p_client *client, const char *path);
FASTP2P_API int fastp2p_client_config_push_supported(const fastp2p_client *client);
/* Install before start to accept restart requests from the authenticated gateway.
 * The handler runs on the owning thread. Schedule the restart after step
 * returns and leave the current instance untouched in the handler. */
typedef void (*fastp2p_restart_handler)(void *user);
FASTP2P_API int fastp2p_client_set_restart_handler(fastp2p_client *, fastp2p_restart_handler, void *user);
typedef struct {
    size_t struct_size;
    uint32_t abi_version;
    const char *gateway_host;
    uint16_t gateway_port; /* zero = 27183 */
    const char *node;      /* 8..31 ASCII; NULL/empty = hostname-based automatic name */
    uint64_t token;
    const char *ca_file;  /* NULL = system roots; chain + hostname always verified */
    uint16_t public_port; /* Peer listener port, zero = choose within 1024–9999 */
    fastp2p_event_fn on_event;
    void *user;
} fastp2p_config;

/* Automatic identity: persist the returned 32 lowercase hex digits in the host
 * application's private configuration, then set them before start on later runs.
 * A new C gateway assigns a unique name and returns it during authentication.
 * No file-system writes are performed by the C library itself. */
FASTP2P_API int fastp2p_client_set_identity(fastp2p_client *, const char *device_id);
/* Borrowed strings, valid until destroy; node contents can change on login. */
FASTP2P_API const char *fastp2p_client_device_id(const fastp2p_client *);
FASTP2P_API const char *fastp2p_client_node(const fastp2p_client *);
/* Bound peer port, or zero when the client is stopped. */
FASTP2P_API uint16_t fastp2p_client_public_port(const fastp2p_client *);
/* Attach an Android SD-WAN TUN before start. The client duplicates the fd. */
FASTP2P_API int fastp2p_client_attach_sdwan_tun(fastp2p_client *, int fd);
/* Atomically swap the attached Android SD-WAN TUN fd while running (e.g. toggling VPN DNS). */
FASTP2P_API int fastp2p_client_replace_sdwan_tun(fastp2p_client *, int fd);
/* Returns 1 when SD-WAN DNS is configured and its owning peer tunnel is currently active. */
FASTP2P_API int fastp2p_client_sdwan_dns_ready(const fastp2p_client *);
typedef struct {
    size_t struct_size;
    const char *name;
    const char *bind_ip; /* NULL = 127.0.0.1; explicit address to expose a port */
    uint16_t local_port;
    const char *peer_node;
    const char *destination_host;
    uint16_t destination_port;
    const char *protocol;     /* tcp or udp */
    fastp2p_transport transport; /* TCP punch or UDP punch + QUIC */
    /* Optional: relay this rule through a specific online node instead of
     * letting the gateway pick one. Empty/NULL keeps automatic selection. */
    const char *relay_node;
} fastp2p_forward;

typedef struct {
    size_t struct_size;
    const char *name;
    const char *bind_ip; /* NULL = 127.0.0.1 */
    uint16_t local_port;
    const char *peer_node; /* FastP2P exit node. */
    fastp2p_transport transport;
    const char *username; /* NULL/empty and password empty = no authentication. */
    const char *password; /* If supplied, both strings must be 1..255 bytes. */
    const char *relay_node; /* Optional; appended compatibly to ABI 1. */
    int no_relay;           /* Optional; 1 = never fall back to a relay. */
} fastp2p_socks5;

/* Call all functions for an instance from its owning thread. Event callbacks
 * run on that thread and may request stop, but must not reenter step, destroy,
 * or change forwards. When network.AutoPortMapping is enabled in JSON, an
 * internal router mapping worker runs between start and stop. Stop and destroy
 * wait for the worker, which has a two-second deadline for router I/O during
 * shutdown. Strings are copied by create/add_forward.
 * struct_size + abi_version permit extending the API without exposing internals. */
FASTP2P_API int fastp2p_client_create(const fastp2p_config *config, fastp2p_client **out);
/* Parse the same UTF-8 configuration as the CLI. Override strings may be NULL.
 * Token is decimal text to preserve all 64 bits through mobile language bindings. */
FASTP2P_API int fastp2p_client_create_json(const char *json_utf8, const char *token_override,
                                     const char *ca_override, fastp2p_event_fn on_event, void *user,
                                     fastp2p_client **out);
FASTP2P_API int fastp2p_client_add_forward(fastp2p_client *client, const fastp2p_forward *forward,
                                     uint64_t *id);
/* RFC 1928 CONNECT / UDP ASSOCIATE, RFC 1929 optional authentication.
 * Targets: IPv4, IPv6 and DNS names resolved at the exit. BIND and UDP fragments
 * are rejected.
 * Strings copied; listener lifetime matches add_forward. Existing ABI 1 is preserved. */
FASTP2P_API int fastp2p_client_add_socks5(fastp2p_client *client, const fastp2p_socks5 *proxy, uint64_t *id);
FASTP2P_API int fastp2p_client_start(fastp2p_client *client);
/* Service once, waiting at most min(max_wait_ms, 10) milliseconds for WSS events.
 * Call repeatedly while running. Network/peer errors are reported via events;
 * reconnect is automatic. A zero wait is nonblocking. */
FASTP2P_API int fastp2p_client_step(fastp2p_client *client, unsigned max_wait_ms);
FASTP2P_API int fastp2p_client_stop(fastp2p_client *client);
FASTP2P_API void fastp2p_client_destroy(fastp2p_client *client);
FASTP2P_API fastp2p_state fastp2p_client_state(const fastp2p_client *client);
FASTP2P_API const char *fastp2p_client_last_error(const fastp2p_client *client);
FASTP2P_API uint32_t fastp2p_abi_version(void);
FASTP2P_API const char *fastp2p_version(void);
#ifdef __cplusplus
}
#endif
#endif
