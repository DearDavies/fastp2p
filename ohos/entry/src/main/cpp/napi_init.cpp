#include "napi/native_api.h"
#include "fastp2p.h"
#include <distributedhardware/device_manager/oh_device_manager.h>
#include <dlfcn.h>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>

namespace {

struct fp_rule_update;

using CreateJsonFn = int (*)(const char *, const char *, const char *, fastp2p_event_fn, void *,
                             fastp2p_client **);
using StartFn = int (*)(fastp2p_client *);
using StepFn = int (*)(fastp2p_client *, int);
using StopFn = void (*)(fastp2p_client *);
using DestroyFn = void (*)(fastp2p_client *);
using AttachTunFn = int (*)(fastp2p_client *, int);
using ReplaceTunFn = int (*)(fastp2p_client *, int);
using DnsReadyFn = int (*)(const fastp2p_client *);
using SetConfigHandlerFn = int (*)(fastp2p_client *, fastp2p_config_handler, void *);
using SetConfigPathFn = int (*)(fastp2p_client *, const char *);
using ConfigPushSupportedFn = int (*)(const fastp2p_client *);
using SetRestartHandlerFn = int (*)(fastp2p_client *, fastp2p_restart_handler, void *);
using PublicPortFn = uint16_t (*)(const fastp2p_client *);
using NodeFn = const char *(*)(const fastp2p_client *);
using VersionFn = const char *(*)();
using DefaultGatewayFn = const char *(*)();
using RulesPrepareFn = int (*)(fastp2p_client *, const char *, fp_rule_update **);
using RulesCommitFn = void (*)(fp_rule_update *);
using RulesAbortFn = void (*)(fp_rule_update *);

struct CoreApi {
    void *handle = nullptr;
    CreateJsonFn create_json = nullptr;
    StartFn start = nullptr;
    StepFn step = nullptr;
    StopFn stop = nullptr;
    DestroyFn destroy = nullptr;
    AttachTunFn attach_sdwan_tun = nullptr;
    ReplaceTunFn replace_sdwan_tun = nullptr;
    DnsReadyFn sdwan_dns_ready = nullptr;
    SetConfigHandlerFn set_config_handler = nullptr;
    SetConfigPathFn set_config_path = nullptr;
    ConfigPushSupportedFn config_push_supported = nullptr;
    SetRestartHandlerFn set_restart_handler = nullptr;
    PublicPortFn public_port = nullptr;
    NodeFn node = nullptr;
    VersionFn version = nullptr;
    DefaultGatewayFn default_gateway = nullptr;
    RulesPrepareFn rules_prepare = nullptr;
    RulesCommitFn rules_commit = nullptr;
    RulesAbortFn rules_abort = nullptr;
};

constexpr int32_t STEP_RESTART_REQUESTED = 1;

CoreApi g_api;
std::mutex g_api_mutex;
std::string g_last_load_error;

struct Binding {
    int64_t id = 0;
    napi_env env = nullptr;
    napi_ref on_event_ref = nullptr;
    napi_ref on_config_ref = nullptr;
    fastp2p_client *client = nullptr;
    fp_rule_update *rule_update = nullptr;
    int receiving_config = 0;
    int callback_failed = 0;
    int restart_requested = 0;
};

std::mutex g_bindings_mutex;
int64_t g_next_handle = 1;
std::unordered_map<int64_t, Binding *> g_bindings;

template <typename Fn>
bool LoadSym(void *handle, const char *name, Fn &out) {
    dlerror();
    void *sym = dlsym(handle, name);
    if (!sym) {
        sym = dlsym(RTLD_DEFAULT, name);
    }
    if (!sym) {
        g_last_load_error = std::string("Missing symbol in libfastp2p.so: ") + name;
        return false;
    }
    out = reinterpret_cast<Fn>(sym);
    return true;
}

bool EnsureCoreLoaded() {
    std::lock_guard<std::mutex> lock(g_api_mutex);
    if (g_api.handle != nullptr && g_api.create_json != nullptr) {
        return true;
    }
    void *h = dlopen("libfastp2p.so", RTLD_NOW | RTLD_GLOBAL);
    if (!h) {
        const char *err = dlerror();
        g_last_load_error = err ? std::string("dlopen libfastp2p.so failed: ") + err
                                : "dlopen libfastp2p.so failed";
        return false;
    }
    CoreApi tmp;
    tmp.handle = h;
    bool ok = LoadSym(h, "fastp2p_client_create_json", tmp.create_json) &&
              LoadSym(h, "fastp2p_client_start", tmp.start) &&
              LoadSym(h, "fastp2p_client_step", tmp.step) &&
              LoadSym(h, "fastp2p_client_stop", tmp.stop) &&
              LoadSym(h, "fastp2p_client_destroy", tmp.destroy) &&
              LoadSym(h, "fastp2p_client_attach_sdwan_tun", tmp.attach_sdwan_tun) &&
              LoadSym(h, "fastp2p_client_replace_sdwan_tun", tmp.replace_sdwan_tun) &&
              LoadSym(h, "fastp2p_client_sdwan_dns_ready", tmp.sdwan_dns_ready) &&
              LoadSym(h, "fastp2p_client_set_config_handler", tmp.set_config_handler) &&
              LoadSym(h, "fastp2p_client_set_config_path", tmp.set_config_path) &&
              LoadSym(h, "fastp2p_client_config_push_supported", tmp.config_push_supported) &&
              LoadSym(h, "fastp2p_client_set_restart_handler", tmp.set_restart_handler) &&
              LoadSym(h, "fastp2p_client_public_port", tmp.public_port) &&
              LoadSym(h, "fastp2p_client_node", tmp.node) &&
              LoadSym(h, "fastp2p_version", tmp.version) &&
              LoadSym(h, "fastp2p_default_gateway", tmp.default_gateway) &&
              LoadSym(h, "fp_client_rules_prepare", tmp.rules_prepare) &&
              LoadSym(h, "fp_client_rules_commit", tmp.rules_commit) &&
              LoadSym(h, "fp_client_rules_abort", tmp.rules_abort);
    if (!ok) {
        dlclose(h);
        return false;
    }
    g_api = tmp;
    g_last_load_error.clear();
    return true;
}

Binding *LookupBinding(int64_t id) {
    std::lock_guard<std::mutex> lock(g_bindings_mutex);
    auto it = g_bindings.find(id);
    return it == g_bindings.end() ? nullptr : it->second;
}

bool ReadString(napi_env env, napi_value value, std::string &out) {
    napi_valuetype type = napi_undefined;
    if (napi_typeof(env, value, &type) != napi_ok || type != napi_string) {
        return false;
    }
    size_t length = 0;
    if (napi_get_value_string_utf8(env, value, nullptr, 0, &length) != napi_ok) {
        return false;
    }
    out.resize(length + 1);
    if (napi_get_value_string_utf8(env, value, &out[0], out.size(), &length) != napi_ok) {
        return false;
    }
    out.resize(length);
    return true;
}

napi_value Int32Val(napi_env env, int32_t v) {
    napi_value out = nullptr;
    napi_create_int32(env, v, &out);
    return out;
}

napi_value Int64Val(napi_env env, int64_t v) {
    napi_value out = nullptr;
    napi_create_int64(env, v, &out);
    return out;
}

napi_value StringVal(napi_env env, const char *s) {
    napi_value out = nullptr;
    const char *text = s ? s : "";
    napi_create_string_utf8(env, text, std::strlen(text), &out);
    return out;
}

void ClearExceptionIfPending(napi_env env) {
    bool pending = false;
    if (napi_is_exception_pending(env, &pending) == napi_ok && pending) {
        napi_value ignored = nullptr;
        napi_get_and_clear_last_exception(env, &ignored);
    }
}

void RequestRestart(void *user) {
    auto *b = static_cast<Binding *>(user);
    if (b) {
        b->restart_requested = 1;
    }
}

int ReceiveConfig(const char *fields, uint64_t revision, void *user) {
    auto *b = static_cast<Binding *>(user);
    if (!b || !b->env || !b->on_config_ref || !fields) {
        return FASTP2P_EINVAL;
    }
    size_t size = std::strlen(fields);
    if (size > 65536) {
        return FASTP2P_EINVAL;
    }
    napi_handle_scope scope = nullptr;
    if (napi_open_handle_scope(b->env, &scope) != napi_ok) {
        return FASTP2P_EIO;
    }
    int result = FASTP2P_EIO;
    napi_value fn = nullptr;
    napi_value global = nullptr;
    if (napi_get_reference_value(b->env, b->on_config_ref, &fn) == napi_ok && fn != nullptr &&
        napi_get_global(b->env, &global) == napi_ok) {
        napi_value argv[3];
        argv[0] = Int64Val(b->env, b->id);
        argv[1] = StringVal(b->env, fields);
        argv[2] = Int64Val(b->env, static_cast<int64_t>(revision));
        napi_value ret = nullptr;
        b->receiving_config = 1;
        napi_status st = napi_call_function(b->env, global, fn, 3, argv, &ret);
        b->receiving_config = 0;
        if (st == napi_ok && ret != nullptr) {
            int32_t rc = FASTP2P_EIO;
            if (napi_get_value_int32(b->env, ret, &rc) == napi_ok) {
                result = rc;
            }
        } else {
            ClearExceptionIfPending(b->env);
            result = FASTP2P_EIO;
        }
    }
    if (b->rule_update != nullptr) {
        if (result == FASTP2P_OK) {
            g_api.rules_commit(b->rule_update);
        } else {
            g_api.rules_abort(b->rule_update);
        }
        b->rule_update = nullptr;
    }
    napi_close_handle_scope(b->env, scope);
    return result;
}

void NotifyEvent(fastp2p_client *client, const fastp2p_event *event, void *user) {
    (void)client;
    auto *b = static_cast<Binding *>(user);
    if (!b || !b->env || !b->on_event_ref || !event) {
        return;
    }
    napi_handle_scope scope = nullptr;
    if (napi_open_handle_scope(b->env, &scope) != napi_ok) {
        b->callback_failed = 1;
        return;
    }
    napi_value fn = nullptr;
    napi_value global = nullptr;
    if (napi_get_reference_value(b->env, b->on_event_ref, &fn) == napi_ok && fn != nullptr &&
        napi_get_global(b->env, &global) == napi_ok) {
        char id_buf[32];
        std::snprintf(id_buf, sizeof(id_buf), "%" PRIu64, event->id);
        napi_value argv[5];
        argv[0] = Int32Val(b->env, static_cast<int32_t>(event->type));
        argv[1] = Int32Val(b->env, static_cast<int32_t>(event->state));
        argv[2] = Int32Val(b->env, static_cast<int32_t>(event->code));
        argv[3] = StringVal(b->env, id_buf);
        argv[4] = StringVal(b->env, event->message ? event->message : "");
        napi_value ignored = nullptr;
        if (napi_call_function(b->env, global, fn, 5, argv, &ignored) != napi_ok) {
            ClearExceptionIfPending(b->env);
            b->callback_failed = 1;
        }
    } else {
        b->callback_failed = 1;
    }
    napi_close_handle_scope(b->env, scope);
}

int BindConfig(Binding *b) {
    if (!b || !b->client) {
        return FASTP2P_EINVAL;
    }
    if (b->on_config_ref != nullptr &&
        g_api.set_config_handler(b->client, ReceiveConfig, b) == FASTP2P_OK) {
        (void)g_api.set_config_path(b->client, "secretstore");
        return FASTP2P_OK;
    }
    return g_api.set_config_path(b->client, nullptr);
}

napi_value Create(napi_env env, napi_callback_info info) {
    if (!EnsureCoreLoaded()) {
        return Int64Val(env, 0);
    }
    size_t argc = 5;
    napi_value args[5] = {nullptr};
    if (napi_get_cb_info(env, info, &argc, args, nullptr, nullptr) != napi_ok || argc < 4) {
        return Int64Val(env, 0);
    }
    std::string json;
    std::string token;
    std::string ca;
    if (!ReadString(env, args[0], json) || json.empty() || json.size() > 1024 * 1024 ||
        !ReadString(env, args[1], token)) {
        return Int64Val(env, 0);
    }
    bool has_ca = false;
    napi_valuetype ca_type = napi_undefined;
    if (napi_typeof(env, args[2], &ca_type) == napi_ok && ca_type == napi_string) {
        ReadString(env, args[2], ca);
        has_ca = !ca.empty();
    }
    napi_valuetype fn_type = napi_undefined;
    if (napi_typeof(env, args[3], &fn_type) != napi_ok || fn_type != napi_function) {
        return Int64Val(env, 0);
    }

    auto *b = new Binding();
    b->env = env;
    if (napi_create_reference(env, args[3], 1, &b->on_event_ref) != napi_ok) {
        delete b;
        return Int64Val(env, 0);
    }
    if (argc >= 5 && napi_typeof(env, args[4], &fn_type) == napi_ok && fn_type == napi_function) {
        if (napi_create_reference(env, args[4], 1, &b->on_config_ref) != napi_ok) {
            napi_delete_reference(env, b->on_event_ref);
            delete b;
            return Int64Val(env, 0);
        }
    }

    int rc = g_api.create_json(json.c_str(), token.c_str(), has_ca ? ca.c_str() : nullptr,
                               NotifyEvent, b, &b->client);
    if (rc != FASTP2P_OK || !b->client) {
        if (b->on_config_ref) {
            napi_delete_reference(env, b->on_config_ref);
        }
        napi_delete_reference(env, b->on_event_ref);
        delete b;
        return Int64Val(env, 0);
    }

    g_api.set_restart_handler(b->client, RequestRestart, b);
    (void)BindConfig(b);

    int64_t handle_id = 0;
    {
        std::lock_guard<std::mutex> lock(g_bindings_mutex);
        handle_id = g_next_handle++;
        b->id = handle_id;
        g_bindings[handle_id] = b;
    }
    return Int64Val(env, handle_id);
}

napi_value Start(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1] = {nullptr};
    int64_t id = 0;
    if (napi_get_cb_info(env, info, &argc, args, nullptr, nullptr) != napi_ok || argc < 1 ||
        napi_get_value_int64(env, args[0], &id) != napi_ok) {
        return Int32Val(env, FASTP2P_EINVAL);
    }
    Binding *b = LookupBinding(id);
    if (!b) {
        return Int32Val(env, FASTP2P_EINVAL);
    }
    (void)BindConfig(b);
    return Int32Val(env, g_api.start(b->client));
}

napi_value AttachSdwanTun(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2] = {nullptr};
    int64_t id = 0;
    int32_t fd = -1;
    if (napi_get_cb_info(env, info, &argc, args, nullptr, nullptr) != napi_ok || argc < 2 ||
        napi_get_value_int64(env, args[0], &id) != napi_ok ||
        napi_get_value_int32(env, args[1], &fd) != napi_ok) {
        return Int32Val(env, FASTP2P_EINVAL);
    }
    Binding *b = LookupBinding(id);
    return Int32Val(env, b ? g_api.attach_sdwan_tun(b->client, fd) : FASTP2P_EINVAL);
}

napi_value ReplaceSdwanTun(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2] = {nullptr};
    int64_t id = 0;
    int32_t fd = -1;
    if (napi_get_cb_info(env, info, &argc, args, nullptr, nullptr) != napi_ok || argc < 2 ||
        napi_get_value_int64(env, args[0], &id) != napi_ok ||
        napi_get_value_int32(env, args[1], &fd) != napi_ok) {
        return Int32Val(env, FASTP2P_EINVAL);
    }
    Binding *b = LookupBinding(id);
    return Int32Val(env, b ? g_api.replace_sdwan_tun(b->client, fd) : FASTP2P_EINVAL);
}

napi_value SdwanDnsReady(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1] = {nullptr};
    int64_t id = 0;
    if (napi_get_cb_info(env, info, &argc, args, nullptr, nullptr) != napi_ok || argc < 1 ||
        napi_get_value_int64(env, args[0], &id) != napi_ok) {
        return Int32Val(env, 0);
    }
    Binding *b = LookupBinding(id);
    return Int32Val(env, b ? g_api.sdwan_dns_ready(b->client) : 0);
}

napi_value EnableConfigPush(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1] = {nullptr};
    int64_t id = 0;
    if (napi_get_cb_info(env, info, &argc, args, nullptr, nullptr) != napi_ok || argc < 1 ||
        napi_get_value_int64(env, args[0], &id) != napi_ok) {
        return Int32Val(env, FASTP2P_EINVAL);
    }
    Binding *b = LookupBinding(id);
    if (!b) {
        return Int32Val(env, FASTP2P_EINVAL);
    }
    int rc = BindConfig(b);
    return Int32Val(env, rc < 0 ? rc : (g_api.config_push_supported(b->client) ? FASTP2P_OK : FASTP2P_ESTATE));
}

napi_value PrepareGatewayRules(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2] = {nullptr};
    int64_t id = 0;
    if (napi_get_cb_info(env, info, &argc, args, nullptr, nullptr) != napi_ok || argc < 2 ||
        napi_get_value_int64(env, args[0], &id) != napi_ok) {
        return Int32Val(env, FASTP2P_EINVAL);
    }
    Binding *b = LookupBinding(id);
    if (!b || !b->receiving_config || b->rule_update != nullptr) {
        return Int32Val(env, FASTP2P_ESTATE);
    }
    std::string json;
    if (!ReadString(env, args[1], json) || json.empty() || json.size() > 1024 * 1024) {
        return Int32Val(env, FASTP2P_EINVAL);
    }
    return Int32Val(env, g_api.rules_prepare(b->client, json.c_str(), &b->rule_update));
}

napi_value Step(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1] = {nullptr};
    int64_t id = 0;
    if (napi_get_cb_info(env, info, &argc, args, nullptr, nullptr) != napi_ok || argc < 1 ||
        napi_get_value_int64(env, args[0], &id) != napi_ok) {
        return Int32Val(env, FASTP2P_EINVAL);
    }
    Binding *b = LookupBinding(id);
    if (!b) {
        return Int32Val(env, FASTP2P_EINVAL);
    }
    int rv = g_api.step(b->client, 250);
    if (b->callback_failed) {
        return Int32Val(env, FASTP2P_EIO);
    }
    return Int32Val(env, (!rv && b->restart_requested) ? STEP_RESTART_REQUESTED : rv);
}

napi_value PublicPort(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1] = {nullptr};
    int64_t id = 0;
    if (napi_get_cb_info(env, info, &argc, args, nullptr, nullptr) != napi_ok || argc < 1 ||
        napi_get_value_int64(env, args[0], &id) != napi_ok) {
        return Int32Val(env, 0);
    }
    Binding *b = LookupBinding(id);
    return Int32Val(env, b ? static_cast<int32_t>(g_api.public_port(b->client)) : 0);
}

napi_value NodeName(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1] = {nullptr};
    int64_t id = 0;
    if (napi_get_cb_info(env, info, &argc, args, nullptr, nullptr) != napi_ok || argc < 1 ||
        napi_get_value_int64(env, args[0], &id) != napi_ok) {
        return StringVal(env, "");
    }
    Binding *b = LookupBinding(id);
    const char *node = (b && b->client) ? g_api.node(b->client) : nullptr;
    return StringVal(env, node ? node : "");
}

napi_value Destroy(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1] = {nullptr};
    int64_t id = 0;
    if (napi_get_cb_info(env, info, &argc, args, nullptr, nullptr) != napi_ok || argc < 1 ||
        napi_get_value_int64(env, args[0], &id) != napi_ok) {
        return nullptr;
    }
    Binding *b = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_bindings_mutex);
        auto it = g_bindings.find(id);
        if (it != g_bindings.end()) {
            b = it->second;
            g_bindings.erase(it);
        }
    }
    if (!b) {
        return nullptr;
    }
    if (b->client) {
        g_api.stop(b->client);
        g_api.destroy(b->client);
    }
    if (b->on_config_ref) {
        napi_delete_reference(env, b->on_config_ref);
    }
    if (b->on_event_ref) {
        napi_delete_reference(env, b->on_event_ref);
    }
    delete b;
    return nullptr;
}

napi_value Version(napi_env env, napi_callback_info info) {
    (void)info;
    if (!EnsureCoreLoaded()) {
        return StringVal(env, "");
    }
    return StringVal(env, g_api.version());
}

napi_value Bootstrap(napi_env env, napi_callback_info info) {
    (void)info;
    if (!EnsureCoreLoaded()) {
        return StringVal(env, "");
    }
    return StringVal(env, g_api.default_gateway());
}

napi_value LastLoadError(napi_env env, napi_callback_info info) {
    (void)info;
    return StringVal(env, g_last_load_error.c_str());
}

napi_value GetLocalDeviceName(napi_env env, napi_callback_info info) {
    (void)info;
    char *name = nullptr;
    unsigned int length = 0;
    napi_value result = nullptr;
    if (OH_DeviceManager_GetLocalDeviceName(&name, length) == 0 && name != nullptr) {
        size_t text_len = length;
        if (text_len > 0 && name[text_len - 1] == '\0') {
            text_len--;
        }
        napi_create_string_utf8(env, name, text_len, &result);
    }
    std::free(name);
    if (result == nullptr) {
        napi_create_string_utf8(env, "", 0, &result);
    }
    return result;
}

}  // namespace

EXTERN_C_START
static napi_value Init(napi_env env, napi_value exports) {
    napi_property_descriptor desc[] = {
        {"create", nullptr, Create, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"start", nullptr, Start, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"attachSdwanTun", nullptr, AttachSdwanTun, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"replaceSdwanTun", nullptr, ReplaceSdwanTun, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"sdwanDnsReady", nullptr, SdwanDnsReady, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"enableConfigPush", nullptr, EnableConfigPush, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"prepareGatewayRules", nullptr, PrepareGatewayRules, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"step", nullptr, Step, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"publicPort", nullptr, PublicPort, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"nodeName", nullptr, NodeName, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"destroy", nullptr, Destroy, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"version", nullptr, Version, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"bootstrap", nullptr, Bootstrap, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"lastLoadError", nullptr, LastLoadError, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"getLocalDeviceName", nullptr, GetLocalDeviceName, nullptr, nullptr, nullptr, napi_default, nullptr},
    };
    napi_define_properties(env, exports, sizeof(desc) / sizeof(desc[0]), desc);
    return exports;
}
EXTERN_C_END

static napi_module demoModule = {
    .nm_version = 1,
    .nm_flags = 0,
    .nm_filename = nullptr,
    .nm_register_func = Init,
    .nm_modname = "entry",
    .nm_priv = reinterpret_cast<void *>(0),
    .reserved = {0},
};

extern "C" __attribute__((constructor)) void RegisterEntryModule(void) {
    napi_module_register(&demoModule);
}
