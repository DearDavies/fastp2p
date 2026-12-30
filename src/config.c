#include "fastp2p.h"
#include "update.h"
#include "config_internal.h"
#include "wire.h"
#ifdef FASTP2P_BUILTIN_TRUST
#include "bootstrap.h"
#include <stdio.h>
#endif
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#ifdef FASTP2P_BUILTIN_TRUST
static int matches_builtin_ca(const char *path, const char *pem) {
    FILE *file = pem ? fopen(path, "rb") : NULL;
    if (!file)
        return 0;
    while (*pem) {
        int ch = fgetc(file);
        if (ch == '\r' && *pem == '\n')
            ch = fgetc(file);
        if (ch != (unsigned char)*pem)
            break;
        ++pem;
    }
    int matches = !*pem && fgetc(file) == EOF && !ferror(file);
    fclose(file);
    return matches;
}
#endif

static int decimal_token(const char *s, uint64_t *value) {
    if (!s || !*s)
        return FASTP2P_EINVAL;
    for (const char *p = s; *p; ++p)
        if (*p < '0' || *p > '9')
            return FASTP2P_EINVAL;
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno || *end || !v)
        return FASTP2P_EINVAL;
    *value = (uint64_t)v;
    return FASTP2P_OK;
}
static int parse_rule_transport_pref(json_object *entry, const char *transport, int fallback_tcp,
                                     fastp2p_transport *out_transport, int *out_prefer_v4) {
    int is_tcp = fallback_tcp;
    int prefer_v4 = 0;
    int explicit_fam = 0;
    if (transport && *transport) {
        if (!strcmp(transport, "quic")) {
            is_tcp = 0;
        } else if (!strcmp(transport, "quic-v6") || !strcmp(transport, "quic_v6")) {
            is_tcp = 0;
            prefer_v4 = 0;
            explicit_fam = 1;
        } else if (!strcmp(transport, "quic-v4") || !strcmp(transport, "quic_v4")) {
            is_tcp = 0;
            prefer_v4 = 1;
            explicit_fam = 1;
        } else if (!strcmp(transport, "tcp")) {
            is_tcp = 1;
        } else if (!strcmp(transport, "tcp-v6") || !strcmp(transport, "tcp_v6")) {
            is_tcp = 1;
            prefer_v4 = 0;
            explicit_fam = 1;
        } else if (!strcmp(transport, "tcp-v4") || !strcmp(transport, "tcp_v4")) {
            is_tcp = 1;
            prefer_v4 = 1;
            explicit_fam = 1;
        } else {
            return FASTP2P_EINVAL;
        }
    }
    const char *keys[2] = {"PreferFamily", "preferFamily"};
    for (int i = 0; i < 2; ++i) {
        json_object *pf_val = NULL;
        if (entry && json_object_object_get_ex(entry, keys[i], &pf_val) && pf_val &&
            !json_object_is_type(pf_val, json_type_null)) {
            if (!json_object_is_type(pf_val, json_type_string))
                return FASTP2P_EINVAL;
            const char *pf = json_object_get_string(pf_val);
            if ((size_t)json_object_get_string_len(pf_val) != strlen(pf))
                return FASTP2P_EINVAL;
            if (*pf) {
                if (!strcmp(pf, "ipv4") || !strcmp(pf, "v4")) {
                    if (!explicit_fam)
                        prefer_v4 = 1;
                } else if (!strcmp(pf, "ipv6") || !strcmp(pf, "v6")) {
                    if (!explicit_fam)
                        prefer_v4 = 0;
                } else {
                    return FASTP2P_EINVAL;
                }
            }
        }
    }
    *out_transport = is_tcp ? FASTP2P_TRANSPORT_TCP : FASTP2P_TRANSPORT_QUIC;
    *out_prefer_v4 = prefer_v4;
    return FASTP2P_OK;
}
static int create_json(const char *text, const char *token_text, const char *ca,
                       fastp2p_event_fn callback, void *user, fastp2p_client **out, int validate) {
    if (!out)
        return FASTP2P_EINVAL;
    *out = NULL;
    if (!text)
        return FASTP2P_EINVAL;
    json_object *root = op_json(text, strlen(text));
    if (!root || !json_object_is_type(root, json_type_object)) {
        if (root)
            json_object_put(root);
        return FASTP2P_EINVAL;
    }
    json_object *network = op_get(root, "network");
    if (network && !json_object_is_type(network, json_type_object)) {
        json_object_put(root);
        return FASTP2P_EINVAL;
    }
    const char *network_strings[] = {"Node", "ServerHost", "DeviceID"};
    for (size_t i = 0; i < sizeof(network_strings) / sizeof(network_strings[0]); ++i) {
        json_object *value = op_get(network, network_strings[i]);
        if (value && (!json_object_is_type(value, json_type_string) ||
                      (size_t)json_object_get_string_len(value) != strlen(json_object_get_string(value)))) {
            json_object_put(root);
            return FASTP2P_EINVAL;
        }
    }
    const char *ports[]={"ServerPort","PublicIPPort"};
    for(unsigned i=0;i<2;++i) {
        json_object *value=op_get(network,ports[i]);
        if(value&&(!json_object_is_type(value,json_type_int)||json_object_get_int64(value)<0)) {json_object_put(root);return FASTP2P_EINVAL;}
    }
    uint64_t token = op_integer(network, "Token"), port = op_integer(network, "ServerPort"),
             public_port = op_integer(network, "PublicIPPort");
    int rv = FASTP2P_OK;
    if (token_text)
        rv = decimal_token(token_text, &token);
    else if (json_object_is_type(op_get(network, "Token"), json_type_string))
        rv = decimal_token(op_string(network, "Token"), &token);
    if (rv || port > 65535 || public_port > 65535) {
        json_object_put(root);
        return FASTP2P_EINVAL;
    }
    const char *host = op_string(network, "ServerHost");
    const char *ca_file = ca ? ca : op_string(root, "CACertFile");
    const char *ca_pem = NULL;
    json_object *builtin = NULL;
    if ((!ca || !*ca) && json_object_object_get_ex(root, "CACertBuiltin", &builtin) && builtin) {
#ifdef FASTP2P_BUILTIN_TRUST
        if (!*ca_file && json_object_is_type(builtin, json_type_string) &&
            json_object_get_string_len(builtin) == 64 &&
            !strcmp(json_object_get_string(builtin), fastp2p_builtin_ca_hash()))
            ca_pem = fastp2p_builtin_ca(host, port ? (unsigned)port : 27183);
#endif
        if (!*ca_file && !ca_pem) {
            json_object_put(root);
            return FASTP2P_EINVAL;
        }
        if (*ca_file && !json_object_is_type(builtin, json_type_string) &&
            !json_object_is_type(builtin, json_type_boolean)) {
            json_object_put(root);
            return FASTP2P_EINVAL;
        }
    }
    json_object *automatic = op_get(network, "AutoNode");
    json_object *port_mapping = NULL;
    if (network && json_object_object_get_ex(network, "AutoPortMapping", &port_mapping) &&
        port_mapping && !json_object_is_type(port_mapping, json_type_boolean)) {
        json_object_put(root);
        return FASTP2P_EINVAL;
    }
    if (automatic && !json_object_is_type(automatic, json_type_boolean)) {
        json_object_put(root);
        return FASTP2P_EINVAL;
    }
    fastp2p_config cfg = {.struct_size = sizeof(cfg),
                       .abi_version = FASTP2P_ABI_VERSION,
                       .gateway_host = *host ? host : "127.0.0.1",
                       .gateway_port = (uint16_t)port,
                       .node = automatic && json_object_get_boolean(automatic) ? NULL : op_string(network, "Node"),
                       .token = token,
                       .ca_file = *ca_file ? ca_file : NULL,
                       .public_port = (uint16_t)public_port,
                       .on_event = callback,
                       .user = user};
    rv = fastp2p_client_create(&cfg, out);
    if (!rv) {
        const char *hint = op_string(network, "NodeHint");
        if (*hint) (void)fp_client_set_node_hint(*out, hint);
    }
    if (!rv && port_mapping)
        fp_client_set_auto_port_mapping(*out, json_object_get_boolean(port_mapping));
    if (!rv && ca_pem) fp_client_set_ca_pem(*out, ca_pem);
    if (!rv) {
        json_object *fb = NULL;
        int has_fb = network && (json_object_object_get_ex(network, "FallbackHosts", &fb) ||
                                 json_object_object_get_ex(network, "fallbackHosts", &fb));
        if (has_fb && fb && !json_object_is_type(fb, json_type_null)) {
            if (!json_object_is_type(fb, json_type_array)) {
                rv = FASTP2P_EINVAL;
            } else {
                const char *hosts[4];
                unsigned count = 0;
                size_t len = json_object_array_length(fb);
                for (size_t i = 0; i < len && !rv; ++i) {
                    json_object *item = json_object_array_get_idx(fb, i);
                    if (!item || !json_object_is_type(item, json_type_string)) {
                        rv = FASTP2P_EINVAL;
                        break;
                    }
                    const char *s = json_object_get_string(item);
                    if (!*s || (size_t)json_object_get_string_len(item) != strlen(s)) {
                        rv = FASTP2P_EINVAL;
                        break;
                    }
                    if (count < 4u)
                        hosts[count++] = s;
                }
                if (!rv && count > 0)
                    rv = fp_client_set_fallback_hosts(*out, hosts, count);
            }
        }
#ifdef FASTP2P_BUILTIN_TRUST
        else if (!getenv("FASTP2P_GATEWAY_FALLBACK_HOSTS")) {
            const char *builtin_fb[4];
            unsigned fb_n = fastp2p_builtin_fallback_hosts(
                *host ? host : "127.0.0.1", port ? (unsigned)port : 27183, builtin_fb, 4u);
            if (fb_n > 0)
                (void)fp_client_set_fallback_hosts(*out, builtin_fb, fb_n);
        }
#endif
    }
#ifdef FASTP2P_BUILTIN_TRUST
    if (!rv) {
        unsigned gateway_port = port ? (unsigned)port : 27183;
        const char *tls_host = fastp2p_builtin_tls_host(host, gateway_port);
        if (tls_host && (!*ca_file || matches_builtin_ca(ca_file, fastp2p_builtin_ca(host, gateway_port))))
            fp_client_set_tls_alias(*out, tls_host, fastp2p_builtin_tls_ca());
    }
#endif
    if (!rv) rv = fp_client_tcp_nat_config(*out, op_get(network, "TCPSTUNServers"));
    if (!rv) rv = fp_client_stun_config(*out, op_get(network, "UDPSTUNServers"));
    if (!rv) rv = fp_client_tcp_level_config(*out, op_get(network, "TCPNatProbe"));
    if (!rv && validate) fp_client_validation_mode(*out);
#if defined(__ANDROID__) || defined(__OHOS__) || defined(FASTP2P_IOS)
    const char *update_dir = op_string(root, "UpdateDir");
    if (*update_dir && !validate) fp_update_set_dir(update_dir);
#endif
    const char *device = op_string(network, "DeviceID");
    if (!rv && *device && (!cfg.node || !*cfg.node))
        rv = fastp2p_client_set_identity(*out, device);
    json_object *apps = op_get(root, "apps");
    if (!rv && apps && !json_object_is_type(apps, json_type_array))
        rv = FASTP2P_EINVAL;
    for (size_t i = 0; !rv && apps && i < json_object_array_length(apps); ++i) {
        json_object *a = json_object_array_get_idx(apps, i);
        if(!json_object_is_type(a,json_type_object)) {rv=FASTP2P_EINVAL;break;}
        const char *strings[]={"AppName","BindIP","PeerNode","DstHost","Protocol","UnderlayProtocol","RelayNode"};
        for(unsigned k=0;k<sizeof(strings)/sizeof(strings[0]);++k) {
            json_object *value=NULL;
            if(json_object_object_get_ex(a,strings[k],&value)&&value&&
               (!json_object_is_type(value,json_type_string)||(size_t)json_object_get_string_len(value)!=strlen(json_object_get_string(value)))) {
                rv=FASTP2P_EINVAL;break;
            }
        }
        if(rv)break;
        json_object *enabled = op_get(a, "Enabled");
        if(json_object_object_get_ex(a,"Enabled",&enabled)&&enabled&&
           !json_object_is_type(enabled,json_type_boolean)&&!json_object_is_type(enabled,json_type_int)) {rv=FASTP2P_EINVAL;break;}
        if (enabled && !(json_object_is_type(enabled, json_type_boolean)
                             ? json_object_get_boolean(enabled)
                             : json_object_get_int64(enabled) != 0))
            continue;
        uint64_t local = op_integer(a, "SrcPort"), dst = op_integer(a, "DstPort");
        const char *transport = op_string(a, "UnderlayProtocol"), *bind_ip = op_string(a, "BindIP");
        fastp2p_transport parsed_transport = FASTP2P_TRANSPORT_QUIC;
        int prefer_v4 = 0;
        if (!local || local > 65535 || !dst || dst > 65535 ||
            parse_rule_transport_pref(a, transport, (op_integer(a, "PunchPriority") & 2) != 0,
                                      &parsed_transport, &prefer_v4)) {
            rv = FASTP2P_EINVAL;
            break;
        }
        fastp2p_forward f = {.struct_size = sizeof(f),
                          .name = op_string(a, "AppName"),
                          .bind_ip = *bind_ip ? bind_ip : NULL,
                          .local_port = (uint16_t)local,
                          .peer_node = op_string(a, "PeerNode"),
                          .destination_host = op_string(a, "DstHost"),
                          .destination_port = (uint16_t)dst,
                          .protocol = op_string(a, "Protocol"),
                          .transport = parsed_transport,
                          .relay_node = op_string(a, "RelayNode")};
        uint64_t rule_id = 0;
        rv = fastp2p_client_add_forward(*out, &f, &rule_id);
        if (!rv && prefer_v4)
            fp_client_set_rule_prefer_ipv4(*out, rule_id, 1);
    }
    json_object *proxies = op_get(root, "socks5");
    if (!rv && proxies && !json_object_is_type(proxies, json_type_array))
        rv = FASTP2P_EINVAL;
    for (size_t i = 0; !rv && proxies && i < json_object_array_length(proxies); ++i) {
        json_object *p = json_object_array_get_idx(proxies, i);
        if (!json_object_is_type(p, json_type_object)) {
            rv = FASTP2P_EINVAL;
            break;
        }
        const char *string_fields[] = {"Name",     "PeerNode", "BindIP",     "UnderlayProtocol",
                                       "Username", "Password", "PasswordEnv", "RelayNode"};
        for (size_t q = 0; q < sizeof(string_fields) / sizeof(string_fields[0]); ++q) {
            json_object *v = op_get(p, string_fields[q]);
            if (v && (!json_object_is_type(v, json_type_string) ||
                      (size_t)json_object_get_string_len(v) != strlen(json_object_get_string(v)))) {
                rv = FASTP2P_EINVAL;
                break;
            }
        }
        if (rv)
            break;
        json_object *enabled=NULL;
        if(json_object_object_get_ex(p,"Enabled",&enabled)&&
           !json_object_is_type(enabled,json_type_boolean)&&!json_object_is_type(enabled,json_type_int)) {rv=FASTP2P_EINVAL;break;}
        if (enabled && !json_object_get_boolean(enabled))
            continue;
        const char *transport = op_string(p, "UnderlayProtocol"), *bind_ip = op_string(p, "BindIP");
        uint64_t port = op_integer(p, "SrcPort");
        fastp2p_transport parsed_transport = FASTP2P_TRANSPORT_QUIC;
        int prefer_v4 = 0;
        if (!port || port > 65535 ||
            parse_rule_transport_pref(p, transport, 0, &parsed_transport, &prefer_v4)) {
            rv = FASTP2P_EINVAL;
            break;
        }
        const char *password = op_string(p, "Password"), *variable = op_string(p, "PasswordEnv");
        if (*variable) {
            password = getenv(variable);
            if (!password || !*password) {
                rv = FASTP2P_EINVAL;
                break;
            }
        }
        fastp2p_socks5 proxy = {.struct_size = sizeof(proxy),
                             .name = op_string(p, "Name"),
                             .bind_ip = *bind_ip ? bind_ip : NULL,
                             .local_port = (uint16_t)port,
                             .peer_node = op_string(p, "PeerNode"),
                             .transport = parsed_transport,
                             .username = op_string(p, "Username"),
                             .password = password,
                             .relay_node = op_string(p,"RelayNode"),
                             .no_relay = (op_flag(p,"NoRelay") || op_flag(p,"noRelay")) ? 1 : 0};
        uint64_t rule_id = 0;
        rv = fastp2p_client_add_socks5(*out, &proxy, &rule_id);
        if (!rv && prefer_v4)
            fp_client_set_rule_prefer_ipv4(*out, rule_id, 1);
    }
    json_object *sdwan = NULL;
    if (!rv && json_object_object_get_ex(root, "sdwan", &sdwan) && sdwan &&
        !json_object_is_type(sdwan, json_type_null)) {
        if (!json_object_is_type(sdwan, json_type_object))
            rv = FASTP2P_EINVAL;
        else
            rv = fp_client_sdwan_config(*out, sdwan);
    }
    if (!rv)
        fp_client_mark_profile_rules(*out);
    json_object_put(root);
    if (rv && *out) {
        fastp2p_client_destroy(*out);
        *out = NULL;
    }
    return rv;
}
int fastp2p_client_create_json(const char *text,const char *token,const char *ca,
                              fastp2p_event_fn callback,void *user,fastp2p_client **out) {
    return create_json(text,token,ca,callback,user,out,0);
}
int fp_config_create_validation_client(const char *text, const char *token_override, fastp2p_client **out) {
    return create_json(text, token_override, NULL, NULL, NULL, out, 1);
}
int fp_config_validate_json(const char *text) {
    fastp2p_client *client = NULL;
    int result = fp_config_create_validation_client(text, NULL, &client);
    if (client)
        fastp2p_client_destroy(client);
    return result;
}
