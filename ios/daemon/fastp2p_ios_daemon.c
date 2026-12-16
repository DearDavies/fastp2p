#include "FastP2PBridge.h"
#include "notices.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <json-c/json.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define LOG_RING_CAP 200
#define LOG_LINE_MAX 320
#define LOG_FILE_MAX_BYTES (2u * 1024u * 1024u)
#define IPC_BUF_MAX 8192

typedef struct {
    int rootless;
    char prefix[32];
    char etc_dir[256];
    char run_dir[256];
    char log_dir[256];
    char config_path[320];
    char managed_path[320];
    char token_path[320];
    char state_path[320];
    char sock_path[320];
    char log_path[320];
} daemon_paths;

typedef struct {
    daemon_paths paths;
    int ipc_fd;
    fp_ios_bridge *bridge;
    int enabled;
    int running;
    int client_state;
    int want_reload;
    uint64_t reload_at_ms;
    int port_saved;
    char status_text[128];
    char node_name[64];
    char device_id[64];
    char last_error[256];
    char sdwan_ip[32];
    uint16_t public_port;
    char config_source[80];
    json_object *base_config;
    json_object *managed_fields;
    json_object *effective_managed;
    uint64_t managed_revision;
    int managed_rejected;
    char token[32];
    char log_ring[LOG_RING_CAP][LOG_LINE_MAX];
    unsigned log_head;
    unsigned log_count;
} daemon_ctx;

static volatile sig_atomic_t g_stop_signal = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop_signal = 1;
}

static uint64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000l);
}

static void init_paths(daemon_paths *p) {
    memset(p, 0, sizeof(*p));
    p->rootless = (access("/var/jb", F_OK) == 0);
    snprintf(p->prefix, sizeof(p->prefix), "%s", p->rootless ? "/var/jb" : "");
    snprintf(p->etc_dir, sizeof(p->etc_dir), "%s/etc/fastp2p", p->prefix);
    snprintf(p->run_dir, sizeof(p->run_dir), "%s/var/run", p->prefix);
    snprintf(p->log_dir, sizeof(p->log_dir), "%s/var/log", p->prefix);
    snprintf(p->config_path, sizeof(p->config_path), "%s/config.json", p->etc_dir);
    snprintf(p->managed_path, sizeof(p->managed_path), "%s/managed.json", p->etc_dir);
    snprintf(p->token_path, sizeof(p->token_path), "%s/token", p->etc_dir);
    snprintf(p->state_path, sizeof(p->state_path), "%s/state.json", p->etc_dir);
    snprintf(p->sock_path, sizeof(p->sock_path), "%s/fastp2p.sock", p->run_dir);
    snprintf(p->log_path, sizeof(p->log_path), "%s/fastp2p.log", p->log_dir);
}

static int ensure_dir(const char *path, mode_t mode) {
    char tmp[320];
    int n = snprintf(tmp, sizeof(tmp), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(tmp))
        return -1;
    for (char *s = tmp + 1; *s; ++s) {
        if (*s == '/') {
            *s = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
                return -1;
            *s = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

static void daemon_log(daemon_ctx *d, const char *fmt, ...) {
    char body[260];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(body, sizeof(body), fmt, ap);
    va_end(ap);

    time_t now = time(NULL);
    struct tm tm_now;
    localtime_r(&now, &tm_now);
    char line[LOG_LINE_MAX];
    snprintf(line, sizeof(line), "%02d:%02d:%02d %s",
             tm_now.tm_hour, tm_now.tm_min, tm_now.tm_sec, body);

    if (d) {
        snprintf(d->log_ring[d->log_head], LOG_LINE_MAX, "%s", line);
        d->log_head = (d->log_head + 1u) % LOG_RING_CAP;
        if (d->log_count < LOG_RING_CAP)
            ++d->log_count;
        if (d->paths.log_path[0]) {
            struct stat st;
            if (stat(d->paths.log_path, &st) == 0 && (uint64_t)st.st_size >= LOG_FILE_MAX_BYTES) {
                char prev[340];
                snprintf(prev, sizeof(prev), "%s.1", d->paths.log_path);
                (void)rename(d->paths.log_path, prev);
            }
            FILE *fp = fopen(d->paths.log_path, "a");
            if (fp) {
                fprintf(fp, "%s\n", line);
                fclose(fp);
            }
        }
    }
    fprintf(stderr, "[fastp2p-ios] %s\n", line);
}

static char *read_entire_file(const char *path, size_t max_bytes) {
    FILE *fp = fopen(path, "rb");
    if (!fp)
        return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    long sz = ftell(fp);
    if (sz < 0 || (size_t)sz > max_bytes) {
        fclose(fp);
        return NULL;
    }
    rewind(fp);
    char *buf = (char *)malloc((size_t)sz + 1u);
    if (!buf) {
        fclose(fp);
        return NULL;
    }
    size_t rd = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    buf[rd] = '\0';
    return buf;
}

static int write_file_atomic(const char *path, const char *data, size_t len, mode_t mode) {
    char tmp[360];
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    if (n <= 0 || (size_t)n >= sizeof(tmp))
        return -1;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0)
        return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            unlink(tmp);
            return -1;
        }
        off += (size_t)w;
    }
    (void)fchmod(fd, mode);
    (void)fsync(fd);
    close(fd);
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

static int valid_token_str(const char *tok) {
    if (!tok || strlen(tok) != 16 || tok[0] < '1' || tok[0] > '9')
        return 0;
    for (size_t i = 0; i < 16; ++i)
        if (!isdigit((unsigned char)tok[i]))
            return 0;
    return 1;
}

static void sha256_hex(const char *input, char out[65]) {
    unsigned char digest[32];
    unsigned int dlen = 0;
    EVP_Digest(input, strlen(input), digest, &dlen, EVP_sha256(), NULL);
    static const char hex[] = "0123456789abcdef";
    for (unsigned i = 0; i < 32; ++i) {
        out[i * 2] = hex[digest[i] >> 4];
        out[i * 2 + 1] = hex[digest[i] & 0x0f];
    }
    out[64] = '\0';
}

static int generate_device_id(char out[33]) {
    unsigned char rnd[16];
    if (RAND_bytes(rnd, (int)sizeof(rnd)) != 1)
        return -1;
    static const char hex[] = "0123456789abcdef";
    for (unsigned i = 0; i < 16; ++i) {
        out[i * 2] = hex[rnd[i] >> 4];
        out[i * 2 + 1] = hex[rnd[i] & 0x0f];
    }
    out[32] = '\0';
    return 0;
}

static int load_enabled_state(const daemon_paths *p) {
    char *raw = read_entire_file(p->state_path, 4096);
    if (!raw)
        return 1;
    json_object *obj = json_tokener_parse(raw);
    free(raw);
    if (!obj || !json_object_is_type(obj, json_type_object)) {
        if (obj)
            json_object_put(obj);
        return 1;
    }
    json_object *en = NULL;
    int enabled = 1;
    if (json_object_object_get_ex(obj, "enabled", &en) && json_object_is_type(en, json_type_boolean))
        enabled = json_object_get_boolean(en) ? 1 : 0;
    json_object_put(obj);
    return enabled;
}

static void save_enabled_state(const daemon_paths *p, int enabled) {
    (void)ensure_dir(p->etc_dir, 0755);
    const char *txt = enabled ? "{\"enabled\":true}\n" : "{\"enabled\":false}\n";
    (void)write_file_atomic(p->state_path, txt, strlen(txt), 0644);
}

static int enroll_token_to_disk(const daemon_paths *p, const char *token, char *err, size_t err_len) {
    if (!valid_token_str(token)) {
        if (err && err_len)
            snprintf(err, err_len, "安装 Token 必须为 16 位数字");
        return -1;
    }
    const char *boot_raw = fp_ios_default_gateway_json();
    json_object *boot = boot_raw ? json_tokener_parse(boot_raw) : NULL;
    if (!boot || !json_object_is_type(boot, json_type_object)) {
        if (boot)
            json_object_put(boot);
        if (err && err_len)
            snprintf(err, err_len, "内置网关配置无效");
        return -1;
    }
    json_object *jh = NULL, *jp = NULL, *jc = NULL;
    if (!json_object_object_get_ex(boot, "host", &jh) || !json_object_object_get_ex(boot, "port", &jp)) {
        json_object_put(boot);
        if (err && err_len)
            snprintf(err, err_len, "内置网关缺少 host/port");
        return -1;
    }
    const char *host = json_object_get_string(jh);
    int port = json_object_get_int(jp);
    const char *ca_pem = (json_object_object_get_ex(boot, "ca", &jc) && jc) ? json_object_get_string(jc) : "";

    char device_id[33] = "";
    int existing_pub_port = 0;
    char *old_raw = read_entire_file(p->config_path, 65536);
    if (old_raw) {
        json_object *old = json_tokener_parse(old_raw);
        free(old_raw);
        if (old && json_object_is_type(old, json_type_object)) {
            json_object *net = NULL, *did = NULL, *pp = NULL;
            if (json_object_object_get_ex(old, "network", &net) && json_object_is_type(net, json_type_object)) {
                if (json_object_object_get_ex(net, "DeviceID", &did) && json_object_is_type(did, json_type_string)) {
                    const char *s = json_object_get_string(did);
                    if (s && strlen(s) == 32)
                        snprintf(device_id, sizeof(device_id), "%s", s);
                }
                if (json_object_object_get_ex(net, "PublicIPPort", &pp) && json_object_is_type(pp, json_type_int))
                    existing_pub_port = json_object_get_int(pp);
            }
        }
        if (old)
            json_object_put(old);
    }
    if (!device_id[0] && generate_device_id(device_id) != 0) {
        json_object_put(boot);
        if (err && err_len)
            snprintf(err, err_len, "无法生成设备 ID");
        return -1;
    }

    json_object *root = json_object_new_object();
    json_object *net = json_object_new_object();
    json_object_object_add(net, "AutoNode", json_object_new_boolean(1));
    json_object_object_add(net, "DeviceID", json_object_new_string(device_id));
    json_object_object_add(net, "ServerHost", json_object_new_string(host));
    json_object_object_add(net, "ServerPort", json_object_new_int(port));
    json_object_object_add(net, "Token", json_object_new_int(0));
    if (existing_pub_port > 0)
        json_object_object_add(net, "PublicIPPort", json_object_new_int(existing_pub_port));
    json_object_object_add(root, "product", json_object_new_string("fastp2p"));
    json_object_object_add(root, "network", net);
    if (ca_pem && *ca_pem) {
        char ca_hash[65];
        sha256_hex(ca_pem, ca_hash);
        json_object_object_add(root, "CACertBuiltin", json_object_new_string(ca_hash));
    }

    if (ensure_dir(p->etc_dir, 0755) != 0) {
        json_object_put(root);
        json_object_put(boot);
        if (err && err_len)
            snprintf(err, err_len, "无法创建配置目录 %s (%s)", p->etc_dir, strerror(errno));
        return -1;
    }
    const char *serialized = json_object_to_json_string_ext(root, JSON_C_TO_STRING_PRETTY);
    int w1 = write_file_atomic(p->config_path, serialized, strlen(serialized), 0600);
    int w2 = write_file_atomic(p->token_path, token, strlen(token), 0600);
    (void)unlink(p->managed_path);
    save_enabled_state(p, 1);

    json_object_put(root);
    json_object_put(boot);
    if (w1 != 0 || w2 != 0) {
        if (err && err_len)
            snprintf(err, err_len, "写入配置文件失败 (%s)", strerror(errno));
        return -1;
    }
    return 0;
}

static json_object *json_deep_clone(json_object *src) {
    if (!src)
        return json_object_new_object();
    const char *s = json_object_to_json_string_ext(src, JSON_C_TO_STRING_PLAIN);
    json_object *copy = s ? json_tokener_parse(s) : NULL;
    return copy ? copy : json_object_new_object();
}

static json_object *merge_managed(json_object *base, json_object *managed) {
    static const char *const keys[] = {"apps", "socks5", "sdwan"};
    json_object *out = json_deep_clone(base);
    if (!managed || !json_object_is_type(managed, json_type_object))
        return out;
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); ++i) {
        json_object *val = NULL;
        if (!json_object_object_get_ex(managed, keys[i], &val))
            continue;
        if (!strcmp(keys[i], "sdwan") && (!val || json_object_is_type(val, json_type_null)))
            json_object_object_del(out, "sdwan");
        else
            json_object_object_add(out, keys[i], json_deep_clone(val));
    }
    return out;
}

static int json_same_value(json_object *a, json_object *b) {
    if (a == b)
        return 1;
    if (!a || !b)
        return 0;
    const char *sa = json_object_to_json_string_ext(a, JSON_C_TO_STRING_PLAIN);
    const char *sb = json_object_to_json_string_ext(b, JSON_C_TO_STRING_PLAIN);
    return sa && sb && strcmp(sa, sb) == 0;
}

static void extract_sdwan_ip(daemon_ctx *d, json_object *merged) {
    d->sdwan_ip[0] = '\0';
    if (!merged)
        return;
    json_object *sd = NULL, *addr = NULL;
    if (json_object_object_get_ex(merged, "sdwan", &sd) && json_object_is_type(sd, json_type_object) &&
        json_object_object_get_ex(sd, "Address", &addr) && json_object_is_type(addr, json_type_string)) {
        snprintf(d->sdwan_ip, sizeof(d->sdwan_ip), "%s", json_object_get_string(addr));
    }
}

static void save_managed_record(daemon_ctx *d, uint64_t rev, json_object *fields,
                                json_object *fallback, int rejected) {
    json_object *rec = json_object_new_object();
    json_object_object_add(rec, "source", json_object_new_string(d->config_source));
    json_object_object_add(rec, "revision", json_object_new_int64((int64_t)rev));
    json_object_object_add(rec, "fields", json_deep_clone(fields));
    if (fallback)
        json_object_object_add(rec, "fallback", json_deep_clone(fallback));
    if (rejected)
        json_object_object_add(rec, "rejected", json_object_new_boolean(1));
    const char *txt = json_object_to_json_string_ext(rec, JSON_C_TO_STRING_PLAIN);
    if (txt)
        (void)write_file_atomic(d->paths.managed_path, txt, strlen(txt), 0600);
    json_object_put(rec);
}

static void daemon_on_event(int type, int state, int code, uint64_t id,
                            const char *message, void *ctx) {
    daemon_ctx *d = (daemon_ctx *)ctx;
    if (!d)
        return;
    d->client_state = state;
    if (type == FASTP2P_EVENT_STATE) {
        const char *st = state == FASTP2P_ONLINE ? "已连接"
                       : state == FASTP2P_RECONNECTING ? "正在重连"
                       : state == FASTP2P_CONNECTING ? "正在连接" : "已停止";
        snprintf(d->status_text, sizeof(d->status_text), "%s", st);
    }
    if (type == FASTP2P_EVENT_ERROR && message && *message)
        snprintf(d->last_error, sizeof(d->last_error), "%s", message);
    daemon_log(d, "event type=%d state=%d code=%d id=%" PRIu64 " %s",
               type, state, code, id, message ? message : "");
}

static int daemon_on_config(fp_ios_bridge *bridge, const char *fields_json,
                            uint64_t revision, void *ctx) {
    daemon_ctx *d = (daemon_ctx *)ctx;
    if (!d || !d->base_config || revision == 0)
        return FASTP2P_EINVAL;
    if (d->reload_at_ms != 0)
        return 1;

    json_object *patch = json_tokener_parse(fields_json);
    if (!patch || !json_object_is_type(patch, json_type_object)) {
        if (patch)
            json_object_put(patch);
        return FASTP2P_EINVAL;
    }
    static const char *const keys[] = {"apps", "socks5", "sdwan"};
    json_object *desired = json_deep_clone(d->effective_managed);
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); ++i) {
        json_object *val = NULL;
        if (json_object_object_get_ex(patch, keys[i], &val))
            json_object_object_add(desired, keys[i], val ? json_deep_clone(val) : NULL);
    }
    json_object_put(patch);

    if (json_same_value(desired, d->managed_fields) && revision == d->managed_revision) {
        json_object_put(desired);
        return d->managed_rejected ? FASTP2P_EINVAL : FASTP2P_OK;
    }

    json_object *candidate = merge_managed(d->base_config, desired);
    json_object *current_merged = merge_managed(d->base_config, d->effective_managed);
    json_object *cand_sd = NULL, *curr_sd = NULL;
    json_object_object_get_ex(candidate, "sdwan", &cand_sd);
    json_object_object_get_ex(current_merged, "sdwan", &curr_sd);
    int same_sdwan = json_same_value(cand_sd, curr_sd);
    json_object_put(current_merged);

    const char *cand_str = json_object_to_json_string_ext(candidate, JSON_C_TO_STRING_PLAIN);
    if (same_sdwan) {
        int rc = fp_ios_bridge_prepare_rules(bridge, cand_str);
        if (rc != FASTP2P_OK) {
            json_object_put(candidate);
            json_object_put(desired);
            return rc;
        }
        save_managed_record(d, revision, desired, NULL, 0);
        if (d->managed_fields)
            json_object_put(d->managed_fields);
        if (d->effective_managed)
            json_object_put(d->effective_managed);
        d->managed_fields = desired;
        d->effective_managed = json_deep_clone(desired);
        d->managed_revision = revision;
        d->managed_rejected = 0;
        json_object_put(candidate);
        daemon_log(d, "gateway rules hot-applied rev=%" PRIu64, revision);
        return FASTP2P_OK;
    }

    fp_ios_bridge *probe = fp_ios_bridge_create(cand_str, d->token, NULL, NULL, NULL, NULL, NULL);
    json_object_put(candidate);
    if (!probe) {
        json_object_put(desired);
        return FASTP2P_EINVAL;
    }
    fp_ios_bridge_destroy(probe);

    save_managed_record(d, revision, desired, d->effective_managed, 0);
    json_object_put(desired);
    d->reload_at_ms = mono_ms() + 200u;
    daemon_log(d, "gateway SD-WAN update rev=%" PRIu64 " staged; reloading", revision);
    return 1;
}

static void daemon_on_restart(void *ctx) {
    daemon_ctx *d = (daemon_ctx *)ctx;
    if (!d)
        return;
    daemon_log(d, "gateway requested restart");
    d->want_reload = 1;
}

static void daemon_stop_client(daemon_ctx *d) {
    if (d->bridge) {
        fp_ios_bridge_destroy(d->bridge);
        d->bridge = NULL;
    }
    if (d->base_config) {
        json_object_put(d->base_config);
        d->base_config = NULL;
    }
    if (d->managed_fields) {
        json_object_put(d->managed_fields);
        d->managed_fields = NULL;
    }
    if (d->effective_managed) {
        json_object_put(d->effective_managed);
        d->effective_managed = NULL;
    }
    d->running = 0;
    d->client_state = FASTP2P_STOPPED;
    d->reload_at_ms = 0;
    d->public_port = 0;
    d->sdwan_ip[0] = '\0';
    snprintf(d->status_text, sizeof(d->status_text), "已停止");
}

static int daemon_start_client(daemon_ctx *d) {
    daemon_stop_client(d);
    if (!d->enabled)
        return 0;

    char *tok_raw = read_entire_file(d->paths.token_path, 128);
    char *cfg_raw = read_entire_file(d->paths.config_path, 131072);
    if (!tok_raw || !cfg_raw) {
        free(tok_raw);
        free(cfg_raw);
        snprintf(d->status_text, sizeof(d->status_text), "未绑定安装 Token");
        return 0;
    }
    size_t tlen = strlen(tok_raw);
    while (tlen > 0 && isspace((unsigned char)tok_raw[tlen - 1]))
        tok_raw[--tlen] = '\0';
    if (!valid_token_str(tok_raw)) {
        free(tok_raw);
        free(cfg_raw);
        snprintf(d->status_text, sizeof(d->status_text), "安装 Token 无效");
        return -1;
    }
    snprintf(d->token, sizeof(d->token), "%s", tok_raw);
    free(tok_raw);

    d->base_config = json_tokener_parse(cfg_raw);
    free(cfg_raw);
    if (!d->base_config || !json_object_is_type(d->base_config, json_type_object)) {
        daemon_stop_client(d);
        snprintf(d->status_text, sizeof(d->status_text), "配置文件损坏");
        return -1;
    }

    char src_in[256];
    snprintf(src_in, sizeof(src_in), "%s\n%s", fp_ios_builtin_ca_hash(), d->token);
    sha256_hex(src_in, d->config_source);

    d->managed_fields = json_object_new_object();
    d->effective_managed = json_object_new_object();
    d->managed_revision = 0;
    d->managed_rejected = 0;
    json_object *saved_fallback = NULL;

    char *man_raw = read_entire_file(d->paths.managed_path, 131072);
    if (man_raw) {
        json_object *saved = json_tokener_parse(man_raw);
        free(man_raw);
        if (saved && json_object_is_type(saved, json_type_object)) {
            json_object *jsrc = NULL, *jf = NULL, *jrev = NULL, *jrej = NULL, *jfb = NULL;
            if (json_object_object_get_ex(saved, "source", &jsrc) &&
                json_object_is_type(jsrc, json_type_string) &&
                strcmp(json_object_get_string(jsrc), d->config_source) == 0 &&
                json_object_object_get_ex(saved, "fields", &jf) &&
                json_object_is_type(jf, json_type_object)) {
                json_object_put(d->managed_fields);
                d->managed_fields = json_deep_clone(jf);
                if (json_object_object_get_ex(saved, "revision", &jrev))
                    d->managed_revision = (uint64_t)json_object_get_int64(jrev);
                if (json_object_object_get_ex(saved, "rejected", &jrej))
                    d->managed_rejected = json_object_get_boolean(jrej) ? 1 : 0;
                if (json_object_object_get_ex(saved, "fallback", &jfb) &&
                    json_object_is_type(jfb, json_type_object))
                    saved_fallback = json_deep_clone(jfb);
                json_object_put(d->effective_managed);
                d->effective_managed = (d->managed_rejected && saved_fallback)
                                           ? json_deep_clone(saved_fallback)
                                           : json_deep_clone(d->managed_fields);
            }
        }
        if (saved)
            json_object_put(saved);
    }

    json_object *merged = merge_managed(d->base_config, d->effective_managed);
    extract_sdwan_ip(d, merged);
    const char *merged_str = json_object_to_json_string_ext(merged, JSON_C_TO_STRING_PLAIN);

    d->last_error[0] = '\0';
    d->bridge = fp_ios_bridge_create(merged_str, d->token, NULL,
                                     daemon_on_event, daemon_on_config, daemon_on_restart, d);
    int start_rc = d->bridge ? fp_ios_bridge_start(d->bridge) : FASTP2P_EINVAL;
    json_object_put(merged);

    if (start_rc != FASTP2P_OK && saved_fallback && !d->managed_rejected && d->managed_revision != 0) {
        daemon_log(d, "managed config rev=%" PRIu64 " failed to start; rolling back", d->managed_revision);
        if (d->bridge) {
            fp_ios_bridge_destroy(d->bridge);
            d->bridge = NULL;
        }
        d->managed_rejected = 1;
        save_managed_record(d, d->managed_revision, d->managed_fields, saved_fallback, 1);
        json_object_put(d->effective_managed);
        d->effective_managed = json_deep_clone(saved_fallback);
        json_object *fb_merged = merge_managed(d->base_config, d->effective_managed);
        extract_sdwan_ip(d, fb_merged);
        const char *fb_str = json_object_to_json_string_ext(fb_merged, JSON_C_TO_STRING_PLAIN);
        d->bridge = fp_ios_bridge_create(fb_str, d->token, NULL,
                                         daemon_on_event, daemon_on_config, daemon_on_restart, d);
        start_rc = d->bridge ? fp_ios_bridge_start(d->bridge) : FASTP2P_EINVAL;
        json_object_put(fb_merged);
    }
    if (saved_fallback)
        json_object_put(saved_fallback);

    if (start_rc != FASTP2P_OK || !d->bridge) {
        snprintf(d->last_error, sizeof(d->last_error), "%s",
                 d->bridge ? fp_ios_bridge_last_error(d->bridge) : "无法初始化客户端");
        daemon_log(d, "client start failed: %s", d->last_error);
        daemon_stop_client(d);
        snprintf(d->status_text, sizeof(d->status_text), "启动失败");
        return -1;
    }

    d->running = 1;
    d->port_saved = 0;
    d->public_port = fp_ios_bridge_public_port(d->bridge);
    snprintf(d->device_id, sizeof(d->device_id), "%s", fp_ios_bridge_device_id(d->bridge));
    snprintf(d->status_text, sizeof(d->status_text), "正在连接");
    daemon_log(d, "daemon client started (rootless=%d port=%u sdwan=%s)",
               d->paths.rootless, (unsigned)d->public_port, d->sdwan_ip[0] ? d->sdwan_ip : "off");
    return 0;
}

static void maybe_save_public_port(daemon_ctx *d) {
    if (!d->bridge || !d->base_config || d->port_saved || d->client_state != FASTP2P_ONLINE)
        return;
    uint16_t port = fp_ios_bridge_public_port(d->bridge);
    d->public_port = port;
    snprintf(d->node_name, sizeof(d->node_name), "%s", fp_ios_bridge_node(d->bridge));
    snprintf(d->device_id, sizeof(d->device_id), "%s", fp_ios_bridge_device_id(d->bridge));
    if (!port)
        return;
    json_object *net = NULL, *pp = NULL;
    if (json_object_object_get_ex(d->base_config, "network", &net) &&
        json_object_is_type(net, json_type_object)) {
        int existing = (json_object_object_get_ex(net, "PublicIPPort", &pp) && pp)
                           ? json_object_get_int(pp) : 0;
        if (existing != (int)port) {
            json_object_object_add(net, "PublicIPPort", json_object_new_int((int)port));
            const char *txt = json_object_to_json_string_ext(d->base_config, JSON_C_TO_STRING_PRETTY);
            if (txt)
                (void)write_file_atomic(d->paths.config_path, txt, strlen(txt), 0600);
        }
    }
    d->port_saved = 1;
}

static int ipc_listen(const char *sock_path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    (void)fcntl(fd, F_SETFL, O_NONBLOCK);
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -1;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    (void)unlink(sock_path);
    if (bind(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    (void)chmod(sock_path, 0666);
    if (listen(fd, 8) != 0) {
        close(fd);
        (void)unlink(sock_path);
        return -1;
    }
    return fd;
}

static void build_status_json(daemon_ctx *d, json_object *resp) {
    if (d->bridge) {
        d->client_state = fp_ios_bridge_state(d->bridge);
        d->public_port = fp_ios_bridge_public_port(d->bridge);
        const char *node = fp_ios_bridge_node(d->bridge);
        if (node && *node)
            snprintf(d->node_name, sizeof(d->node_name), "%s", node);
        const char *did = fp_ios_bridge_device_id(d->bridge);
        if (did && *did)
            snprintf(d->device_id, sizeof(d->device_id), "%s", did);
    }
    int enrolled = (access(d->paths.token_path, R_OK) == 0 && access(d->paths.config_path, R_OK) == 0);
    json_object_object_add(resp, "ok", json_object_new_boolean(1));
    json_object_object_add(resp, "daemon", json_object_new_boolean(1));
    json_object_object_add(resp, "rootless", json_object_new_boolean(d->paths.rootless));
    json_object_object_add(resp, "enrolled", json_object_new_boolean(enrolled));
    json_object_object_add(resp, "enabled", json_object_new_boolean(d->enabled));
    json_object_object_add(resp, "running", json_object_new_boolean(d->running));
    json_object_object_add(resp, "state", json_object_new_int(d->client_state));
    json_object_object_add(resp, "status", json_object_new_string(d->status_text));
    json_object_object_add(resp, "node", json_object_new_string(d->node_name));
    json_object_object_add(resp, "deviceId", json_object_new_string(d->device_id));
    json_object_object_add(resp, "publicPort", json_object_new_int((int)d->public_port));
    json_object_object_add(resp, "sdwanIp", json_object_new_string(d->sdwan_ip));
    json_object_object_add(resp, "version", json_object_new_string(fp_ios_version()));
    json_object_object_add(resp, "lastError", json_object_new_string(d->last_error));
}

static void handle_ipc_client(daemon_ctx *d, int cfd) {
    struct pollfd pfd = {.fd = cfd, .events = POLLIN};
    char req_buf[IPC_BUF_MAX];
    size_t used = 0;
    while (used + 1 < sizeof(req_buf)) {
        int pr = poll(&pfd, 1, 250);
        if (pr <= 0)
            break;
        ssize_t n = read(cfd, req_buf + used, sizeof(req_buf) - 1 - used);
        if (n <= 0)
            break;
        used += (size_t)n;
        if (memchr(req_buf, '\n', used))
            break;
    }
    req_buf[used] = '\0';

    json_object *resp = json_object_new_object();
    json_object *req = used > 0 ? json_tokener_parse(req_buf) : NULL;
    json_object *jcmd = NULL;
    const char *cmd = (req && json_object_is_type(req, json_type_object) &&
                       json_object_object_get_ex(req, "cmd", &jcmd) &&
                       json_object_is_type(jcmd, json_type_string))
                          ? json_object_get_string(jcmd) : "status";

    if (!strcmp(cmd, "status")) {
        build_status_json(d, resp);
    } else if (!strcmp(cmd, "logs")) {
        json_object_object_add(resp, "ok", json_object_new_boolean(1));
        json_object *arr = json_object_new_array();
        unsigned start = (d->log_count < LOG_RING_CAP) ? 0u : d->log_head;
        for (unsigned i = 0; i < d->log_count; ++i) {
            unsigned idx = (start + i) % LOG_RING_CAP;
            json_object_array_add(arr, json_object_new_string(d->log_ring[idx]));
        }
        json_object_object_add(resp, "logs", arr);
    } else if (!strcmp(cmd, "enroll")) {
        json_object *jtok = NULL;
        const char *tok = (req && json_object_object_get_ex(req, "token", &jtok) &&
                           json_object_is_type(jtok, json_type_string))
                              ? json_object_get_string(jtok) : "";
        if (!valid_token_str(tok)) {
            json_object_object_add(resp, "ok", json_object_new_boolean(0));
            json_object_object_add(resp, "error", json_object_new_string("安装 Token 必须为 16 位数字"));
        } else {
            char existing_tok[32] = "";
            char *tok_raw = read_entire_file(d->paths.token_path, 64);
            if (tok_raw) {
                size_t tlen = strlen(tok_raw);
                while (tlen > 0 && (tok_raw[tlen - 1] == '\n' || tok_raw[tlen - 1] == '\r' ||
                                    tok_raw[tlen - 1] == ' ' || tok_raw[tlen - 1] == '\t'))
                    tok_raw[--tlen] = '\0';
                if (valid_token_str(tok_raw))
                    snprintf(existing_tok, sizeof(existing_tok), "%s", tok_raw);
                free(tok_raw);
            }
            if (existing_tok[0] && access(d->paths.config_path, R_OK) == 0) {
                if (strcmp(existing_tok, tok) != 0) {
                    json_object_object_add(resp, "ok", json_object_new_boolean(0));
                    json_object_object_add(resp, "alreadyEnrolled", json_object_new_boolean(1));
                    json_object_object_add(resp, "error",
                                           json_object_new_string("设备已绑定其他安装 Token，请卸载后重新安装再绑定"));
                } else {
                    d->enabled = 1;
                    save_enabled_state(&d->paths, 1);
                    if (!d->running)
                        d->want_reload = 1;
                    daemon_log(d, "enroll requested with existing token; keeping active");
                    build_status_json(d, resp);
                }
            } else {
                char err[160] = "";
                if (enroll_token_to_disk(&d->paths, tok, err, sizeof(err)) != 0) {
                    json_object_object_add(resp, "ok", json_object_new_boolean(0));
                    json_object_object_add(resp, "error", json_object_new_string(err));
                } else {
                    d->enabled = 1;
                    d->want_reload = 1;
                    daemon_log(d, "enrolled new token via IPC");
                    build_status_json(d, resp);
                }
            }
        }
    } else if (!strcmp(cmd, "start")) {
        d->enabled = 1;
        save_enabled_state(&d->paths, 1);
        d->want_reload = 1;
        build_status_json(d, resp);
    } else if (!strcmp(cmd, "stop")) {
        d->enabled = 0;
        save_enabled_state(&d->paths, 0);
        daemon_stop_client(d);
        daemon_log(d, "stopped via IPC");
        build_status_json(d, resp);
    } else if (!strcmp(cmd, "restart")) {
        d->enabled = 1;
        save_enabled_state(&d->paths, 1);
        d->want_reload = 1;
        daemon_log(d, "restart requested via IPC");
        build_status_json(d, resp);
    } else if (!strcmp(cmd, "unenroll")) {
        d->enabled = 0;
        save_enabled_state(&d->paths, 0);
        daemon_stop_client(d);
        (void)unlink(d->paths.token_path);
        (void)unlink(d->paths.config_path);
        (void)unlink(d->paths.managed_path);
        d->node_name[0] = '\0';
        d->device_id[0] = '\0';
        snprintf(d->status_text, sizeof(d->status_text), "未绑定安装 Token");
        daemon_log(d, "credentials cleared via IPC");
        build_status_json(d, resp);
    } else {
        json_object_object_add(resp, "ok", json_object_new_boolean(0));
        json_object_object_add(resp, "error", json_object_new_string("unknown command"));
    }

    if (req)
        json_object_put(req);

    const char *out = json_object_to_json_string_ext(resp, JSON_C_TO_STRING_PLAIN);
    if (out) {
        size_t len = strlen(out);
        (void)write(cfd, out, len);
        (void)write(cfd, "\n", 1);
    }
    json_object_put(resp);
}

static int ipc_client_call(const char *sock_path, const char *payload) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        fprintf(stderr, "socket error: %s\n", strerror(errno));
        return 1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        fprintf(stderr, "cannot connect to daemon at %s: %s\n", sock_path, strerror(errno));
        close(fd);
        return 1;
    }
    (void)write(fd, payload, strlen(payload));
    (void)write(fd, "\n", 1);
    char buf[4096];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf) - 1)) > 0) {
        buf[n] = '\0';
        fputs(buf, stdout);
    }
    close(fd);
    return 0;
}

int main(int argc, char **argv) {
    daemon_paths paths;
    init_paths(&paths);

    if (argc >= 2) {
        if (!strcmp(argv[1], "--version") || !strcmp(argv[1], "-v")) {
            printf("fastp2p %s ABI %u ios-daemon (%s)\n",
                   fp_ios_version(), fastp2p_abi_version(),
                   paths.rootless ? "rootless" : "rootful");
            return 0;
        }
        if (!strcmp(argv[1], "--licenses")) {
            fwrite(fastp2p_notices, 1, sizeof(fastp2p_notices), stdout);
            return 0;
        }
        if (!strcmp(argv[1], "--check-sdwan")) {
            char err[256] = "";
            if (fp_ios_check_sdwan_native(err, sizeof(err)) == 0) {
                printf("iOS native utun SD-WAN: OK (%s)\n", paths.rootless ? "rootless" : "rootful");
                return 0;
            }
            fprintf(stderr, "iOS native utun SD-WAN unavailable: %s\n", err);
            return 1;
        }
        if (!strcmp(argv[1], "--enroll") && argc >= 3) {
            char err[160] = "";
            if (enroll_token_to_disk(&paths, argv[2], err, sizeof(err)) != 0) {
                fprintf(stderr, "enroll failed: %s\n", err);
                return 1;
            }
            printf("enrolled token into %s\n", paths.etc_dir);
            (void)ipc_client_call(paths.sock_path, "{\"cmd\":\"restart\"}");
            return 0;
        }
        if (!strcmp(argv[1], "--status"))
            return ipc_client_call(paths.sock_path, "{\"cmd\":\"status\"}");
        if (!strcmp(argv[1], "--start"))
            return ipc_client_call(paths.sock_path, "{\"cmd\":\"start\"}");
        if (!strcmp(argv[1], "--stop"))
            return ipc_client_call(paths.sock_path, "{\"cmd\":\"stop\"}");
        if (!strcmp(argv[1], "--restart"))
            return ipc_client_call(paths.sock_path, "{\"cmd\":\"restart\"}");
        if (!strcmp(argv[1], "--unenroll"))
            return ipc_client_call(paths.sock_path, "{\"cmd\":\"unenroll\"}");
        if (!strcmp(argv[1], "--logs"))
            return ipc_client_call(paths.sock_path, "{\"cmd\":\"logs\"}");
        if (strcmp(argv[1], "--run") != 0) {
            fprintf(stderr,
                    "Usage: fastp2p-daemon [--run | --enroll <16-digit-token> | --status | "
                    "--start | --stop | --restart | --unenroll | --logs | --check-sdwan | "
                    "--version | --licenses]\n");
            return 2;
        }
    }

    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);

    daemon_ctx d;
    memset(&d, 0, sizeof(d));
    d.paths = paths;
    d.ipc_fd = -1;
    snprintf(d.status_text, sizeof(d.status_text), "正在初始化");

    (void)ensure_dir(d.paths.etc_dir, 0755);
    (void)ensure_dir(d.paths.run_dir, 0755);
    (void)ensure_dir(d.paths.log_dir, 0755);

    d.ipc_fd = ipc_listen(d.paths.sock_path);
    if (d.ipc_fd < 0)
        daemon_log(&d, "warning: IPC socket %s unavailable (%s)", d.paths.sock_path, strerror(errno));
    else
        daemon_log(&d, "IPC socket ready at %s", d.paths.sock_path);

    d.enabled = load_enabled_state(&d.paths);
    if (d.enabled)
        (void)daemon_start_client(&d);

    while (!g_stop_signal) {
        if (d.ipc_fd >= 0) {
            struct pollfd pfd = {.fd = d.ipc_fd, .events = POLLIN};
            int timeout_ms = d.bridge ? 0 : 100;
            if (poll(&pfd, 1, timeout_ms) > 0 && (pfd.revents & POLLIN)) {
                int cfd = accept(d.ipc_fd, NULL, NULL);
                if (cfd >= 0) {
                    handle_ipc_client(&d, cfd);
                    close(cfd);
                }
            }
        } else if (!d.bridge) {
            struct timespec ts = {.tv_sec = 0, .tv_nsec = 100000000l};
            nanosleep(&ts, NULL);
        }

        if (d.reload_at_ms && mono_ms() >= d.reload_at_ms) {
            d.reload_at_ms = 0;
            d.want_reload = 1;
        }
        if (d.want_reload) {
            d.want_reload = 0;
            (void)daemon_start_client(&d);
            continue;
        }

        if (d.bridge) {
            int step = fp_ios_bridge_step(d.bridge, 10);
            if (step == FP_IOS_STEP_RESTART) {
                d.want_reload = 1;
            } else if (step < 0) {
                snprintf(d.last_error, sizeof(d.last_error), "%s", fp_ios_bridge_last_error(d.bridge));
                daemon_log(&d, "step failed (%d): %s; retrying in 3s", step, d.last_error);
                daemon_stop_client(&d);
                d.reload_at_ms = mono_ms() + 3000u;
            } else {
                maybe_save_public_port(&d);
            }
        }
    }

    daemon_log(&d, "shutting down");
    daemon_stop_client(&d);
    if (d.ipc_fd >= 0) {
        close(d.ipc_fd);
        (void)unlink(d.paths.sock_path);
    }
    return 0;
}
