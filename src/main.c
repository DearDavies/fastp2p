#include "fastp2p.h"
#include "identity_file.h"
#include "install.h"
#include "config_sync.h"
#include "notices.h"
#include "update.h"
#include "platform.h"
#include "sdwan.h"
#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <json-c/json.h>
#ifndef _WIN32
#include <unistd.h>
#endif

static volatile sig_atomic_t interrupted;
static int was_online;
/* Set when this run failed before the client could be created: the profile
 * itself is unusable, so a managed reload must roll back instead of retrying. */
static int config_start_failed;
static uint64_t cleanup_online_since, cleanup_next;
static void signal_stop(int sig) {
    (void)sig;
    interrupted = 1;
}
static void request_restart(void *user) {
    *(int *)user = 1;
}
/* Beijing time for every line, independent of the host zone: the log is read across
 * machines and a bare event sequence made ordering and rate impossible to judge. */
static const char *beijing_stamp(void) {
    static char text[64];
    /* timespec_get is not declared by MinGW time.h under -std=gnu11, so the
     * milliseconds come from the platform and the seconds from time(). */
    time_t now = time(NULL);
    int millis = 0;
#ifdef _WIN32
    SYSTEMTIME system_time;
    GetSystemTime(&system_time);
    millis = system_time.wMilliseconds;
#else
    struct timespec ts;
    if (!clock_gettime(CLOCK_REALTIME, &ts))
        millis = (int)(ts.tv_nsec / 1000000);
#endif
    time_t shifted = now + 8 * 3600;
    struct tm tm;
#ifdef _WIN32
    gmtime_s(&tm, &shifted);
#else
    gmtime_r(&shifted, &tm);
#endif
    snprintf(text, sizeof(text), "%04d-%02d-%02d %02d:%02d:%02d.%03d +0800",
             tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min,
             tm.tm_sec, millis);
    return text;
}
static char persisted_node[32];
static void event(fastp2p_client *c, const fastp2p_event *e, void *user) {
    (void)user;
    static const char *types[] = {"state", "error", "tunnel", "forward", "heartbeat"};
    if (e->state == FASTP2P_ONLINE && e->type == FASTP2P_EVENT_STATE) {
        was_online = 1;
        fp_config_sync_online(fastp2p_client_public_port(c));
        cleanup_online_since=op_monotonic_ns();cleanup_next=0;
    } else if(e->type==FASTP2P_EVENT_STATE) {
        cleanup_online_since=cleanup_next=0;
    }
    json_object *j = json_object_new_object();
    json_object_object_add(j, "event", json_object_new_string(types[e->type]));
    json_object_object_add(j, "state", json_object_new_int(e->state));
    json_object_object_add(j, "id", json_object_new_uint64(e->id));
    json_object_object_add(j, "code", json_object_new_int(e->code));
    json_object_object_add(j, "message", json_object_new_string(e->message));
    json_object_object_add(j, "time", json_object_new_string(beijing_stamp()));
    puts(json_object_to_json_string_ext(j, JSON_C_TO_STRING_PLAIN));
    fflush(stdout);
    json_object_put(j);
}
static json_object *field(json_object *j, const char *name) {
    json_object *v = NULL;
    if (j)
        json_object_object_get_ex(j, name, &v);
    return v;
}
static const char *string(json_object *j, const char *name) {
    json_object *v = field(j, name);
    return v && json_object_is_type(v, json_type_string) ? json_object_get_string(v) : NULL;
}
static uint64_t number(json_object *j, const char *name) {
    json_object *v = field(j, name);
    return v && json_object_is_type(v, json_type_int) ? json_object_get_uint64(v) : 0;
}
static int integer(const char *s, uint64_t *value) {
    if (!s || !*s)
        return -1;
    for (const char *p = s; *p; ++p)
        if (*p < '0' || *p > '9')
            return -1;
    errno = 0;
    char *end;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno || *end)
        return -1;
    *value = (uint64_t)v;
    return 0;
}
static void usage(void) {
    puts("fastp2p --version                     print the client and ABI version\n"
         "fastp2p --install <16-digit token>    verify the gateway, install the client and start it at boot\n"
         "fastp2p --uninstall [--keep-config]   stop and remove the service (--keep-config keeps the profile)\n"
         "\n"
         "The host service manager starts the client; the command line it uses is not\n"
         "meant to be typed. --licenses prints the bundled open-source notices.");
}
static int client_main(int argc, char **argv) {
    optind = 1;
    was_online = 0;
    /* The operator-facing surface is exactly three commands. Everything further down
     * exists for the service manager, the self-updater and the download scripts. */
    if (argc == 2 && (!strcmp(argv[1], "--version") || !strcmp(argv[1], "-v"))) {
        printf("fastp2p %s ABI %u\n", fastp2p_version(), fastp2p_abi_version());
        return 0;
    }
    if (argc == 3 && !strcmp(argv[1], "--install")) {
#ifdef _WIN32
        /* Same path as the double-clicked installer: elevation, service registration
         * and the progress dialog all live behind this one call. */
        return fastp2p_service_install_token(argv[2]);
#else
        if (geteuid()) {
            fputs("fastp2p: --install needs root; re-run it with sudo.\n", stderr);
            return 1;
        }
        char *arguments[] = {"fastp2p", "install", "--token", argv[2], "--service", NULL};
        return fastp2p_install_command(5, arguments);
#endif
    }
    if (argc == 2 && !strcmp(argv[1], "--uninstall")) {
        char *arguments[] = {"fastp2p", "uninstall", NULL};
        return fastp2p_uninstall_command(2, arguments);
    }
    if (argc == 3 && !strcmp(argv[1], "--uninstall") && !strcmp(argv[2], "--keep-config")) {
        char *arguments[] = {"fastp2p", "uninstall", "--keep-config", NULL};
        return fastp2p_uninstall_command(3, arguments);
    }
#ifndef _WIN32
    /* Nothing else is a supported command line for a human: the service manager runs
     * "run --config ... --background", and an empty invocation used to start a client
     * from a default profile that may not exist. */
    if (argc == 1) {
        usage();
        return 2;
    }
#endif
    if(argc==2&&!strcmp(argv[1],"--installer-abi")) {puts("2");return 0;}
#ifdef __linux__
    if (argc == 2 && !strcmp(argv[1], "--root-service-abi")) {
        puts("1");
        return 0;
    }
#endif
#ifndef _WIN32
    if (argc == 2 && !strcmp(argv[1], "--service-executable")) {
        puts(FASTP2P_SYSTEM_BINARY);
        return 0;
    }
#endif
    if (argc == 2 && !strcmp(argv[1], "--check-sdwan")) {
        const char *error = fp_sdwan_check();
        if (error) {
            fprintf(stderr, "%s\n", error);
            return 1;
        }
        puts("SD-WAN dependencies verified");
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "--service-profile")) {
        char profile[4096];
        if (fastp2p_service_profile(profile)) return 1;
        puts(profile);
        return 0;
    }
    if(argc==4&&!strcmp(argv[1],"--relocate-profile"))return fastp2p_profile_relocate(argv[2],argv[3])?1:0;
    char **original_argv = argv;
    if (argc == 2 && !strcmp(argv[1], "--licenses")) {
        return fwrite(fastp2p_notices, 1, sizeof(fastp2p_notices), stdout) == sizeof(fastp2p_notices) ? 0 : 1;
    }
    if (argc > 1 && !strcmp(argv[1], "install")) return fastp2p_install_command(argc, argv);
    if (argc == 5 && !strcmp(argv[1], "--apply-update")) {
        /* Detached helper spawned by a self-update: installs the staged build
         * over the target and restarts the service. */
        return fp_update_swap(argv[2], argv[3], argv[4]) ? 1 : 0;
    }
    if (argc > 1 && !strcmp(argv[1], "stop")) {
        char profile[4096]; const char *path = NULL;
        if (argc == 4 && !strcmp(argv[2], "--config")) path = argv[3];
        else if (argc != 2) return 2;
        if (!path) { if (fastp2p_default_profile(profile)) return 2; path = profile; }
        return fastp2p_stop_installed(path) ? 1 : 0;
    }
    if (argc > 1 && !strcmp(argv[1], "format")) {
        /* The profile is JSON; one line is unreadable for an operator who has to
         * check a token or a port. Rewrite it, and let the caller keep using the
         * same file: no restart is needed because the client reads it as JSON. */
        char profile[4096];
        const char *path = NULL;
        if (argc == 4 && !strcmp(argv[2], "--config")) path = argv[3];
        else if (argc != 2) return 2;
        if (!path) {
            if (fastp2p_default_profile(profile)) return 2;
            path = profile;
        }
        if (fastp2p_format_profile(path)) {
            fprintf(stderr, "Cannot rewrite %s as readable JSON\n", path);
            return 1;
        }
        printf("formatted %s\n", path);
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "run")) { --argc; ++argv; }
    const char *config_file = NULL, *host = NULL, *node = NULL, *ca = NULL;
    const char *identity_file = NULL;
    int explicit_node = 0;
    int background = 0, verify_start = 0;
    char default_profile[4096];
    uint64_t port = 0, public_port = 0, run_seconds = 0;
    static const struct option options[] = {{"config", required_argument, 0, 'c'},
                                            {"serverhost", required_argument, 0, 's'},
                                            {"node", required_argument, 0, 'n'},
                                            {"identity-file", required_argument, 0, 'i'},
                                            {"background", no_argument, 0, 'b'},
                                            {"cacert", required_argument, 0, 'a'},
                                            {"port", required_argument, 0, 'p'},
                                            {"publicipport", required_argument, 0, 'P'},
                                            {"run-seconds", required_argument, 0, 'r'},
                                            {"verify-start", no_argument, 0, 'V'},
                                            {"version", no_argument, 0, 'v'},
                                            {"help", no_argument, 0, 'h'},
                                            {0, 0, 0, 0}};
    int opt;
    while ((opt = getopt_long_only(argc, argv, "", options, NULL)) != -1) {
        switch (opt) {
        case 'b': background = 1; break;
        case 'V': verify_start = 1; break;
        case 'c':
            config_file = optarg;
            break;
        case 's':
            host = optarg;
            break;
        case 'n':
            node = optarg;
            explicit_node = 1;
            break;
        case 'i':
            identity_file = optarg;
            break;
        case 'a':
            ca = optarg;
            break;
        case 'p':
            if (integer(optarg, &port) || !port || port > 65535)
                return 2;
            break;
        case 'P':
            if (integer(optarg, &public_port) || public_port > 65535)
                return 2;
            break;
        case 'r':
            if (integer(optarg, &run_seconds) || run_seconds > 86400 * 365)
                return 2;
            break;
        case 'v':
            printf("fastp2p %s ABI %u\n", fastp2p_version(), fastp2p_abi_version());
            return 0;
        case 'h':
            usage();
            return 0;
        default:
            usage();
            return 2;
        }
    }
    if (optind != argc) {
        usage();
        return 2;
    }
    errno = 0;
    if (!config_file && !host && !getenv("FASTP2P_TOKEN")) {
        if (fastp2p_default_profile(default_profile)) return 2;
        config_file = default_profile;
    }
    /* Installer preflight uses the exact installed profile and service account.
     * It binds the real listeners and authenticates without accepting remote
     * configuration changes or installing an upgrade during this short probe. */
    if (verify_start) {
        if (!config_file || host || explicit_node || ca || port || public_port ||
            identity_file || background || run_seconds) return 2;
        run_seconds = 25;
    }
    if (fastp2p_runtime_prepare(config_file)) {
        fputs("The system profile requires root and a private, root-owned configuration file.\n", stderr); return 1;
    }
    json_object *root = config_file ? fastp2p_profile_read(config_file) : json_object_new_object();
    if (errno == ERANGE || !root || !json_object_is_type(root, json_type_object)) {
        fputs("Invalid JSON configuration\n", stderr);
        config_start_failed = 1;
        if (root)
            json_object_put(root);
        return 2;
    }
    json_object *network = field(root, "network");
    uint64_t token = number(network, "Token");
    const char *env = verify_start ? NULL : getenv("FASTP2P_TOKEN");
    /* Explicit CLI/environment overrides are for foreground/debug embedding;
     * only file-driven sessions can truthfully acknowledge managed reloads. */
    int managed_config = !verify_start && config_file && !host && !node && !ca && !port && !public_port && !env;
    if (env && integer(env, &token)) {
        fputs("Invalid FASTP2P_TOKEN\n", stderr);
        json_object_put(root);
        return 2;
    }
    if (!host)
        host = string(network, "ServerHost");
    if (!node)
        node = string(network, "Node");
    if (!port)
        port = number(network, "ServerPort");
    if (!public_port)
        public_port = number(network, "PublicIPPort");
    if (port > 65535 || public_port > 65535) {
        config_start_failed = 1;
        json_object_put(root);
        return 2;
    }
    /* CLI and JNI use the same factory, including SOCKS5 and Enabled semantics. */
    if (!network || !json_object_is_type(network, json_type_object)) {
        network = json_object_new_object();
        json_object_object_add(root, "network", network);
    }
    if (host)
        json_object_object_add(network, "ServerHost", json_object_new_string(host));
    if (node)
        json_object_object_add(network, "Node", json_object_new_string(node));
    if (explicit_node)
        json_object_object_add(network, "AutoNode", json_object_new_boolean(!*node));
    if (port)
        json_object_object_add(network, "ServerPort", json_object_new_uint64(port));
    if (public_port)
        json_object_object_add(network, "PublicIPPort", json_object_new_uint64(public_port));
    /* Override strings may refer to root; copy CA before replacing any field. */
    fastp2p_client *client = NULL;
    fp_config_sync_bind(NULL,managed_config?config_file:NULL,root);
    int rv = fastp2p_client_create_json(json_object_to_json_string_ext(root, JSON_C_TO_STRING_PLAIN),
                                     env, ca, event, NULL, &client);
    if (rv) {
        fputs("Invalid client configuration (network, forward or SOCKS5 rule)\n", stderr);
        /* Exit 2 is the documented "this configuration cannot be used" code; the
         * flag tells the reload loop it must roll a pushed profile back. */
        config_start_failed = 1;
        json_object_put(root);
        return 2;
    }
    fp_config_sync_bind(client,managed_config?config_file:NULL,root);
    /* Tell the client which profile a pushed configuration belongs to: it logs the binding, and
     * an embedder that registers no handler of its own still gets the built-in applier. */
    fastp2p_client_set_config_path(client,managed_config?config_file:NULL);
    int restart_requested = 0;
    if (!verify_start)
        fastp2p_client_set_restart_handler(client, request_restart, &restart_requested);
    const char *configured_identity = string(network, "DeviceID");
    const char *effective_host = string(network, "ServerHost");
    if ((!configured_identity || !*configured_identity) &&
        op_cli_identity(client, identity_file, config_file,
                        effective_host && *effective_host ? effective_host : "127.0.0.1",
                        port ? (unsigned)port : 27183)) {
        fputs("Cannot read or save automatic node identity; check --identity-file and directory permissions\n", stderr);
        fastp2p_client_destroy(client);
        json_object_put(root);
        return 2;
    }
#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#endif
    signal(SIGINT, signal_stop);
    if (fastp2p_runtime_begin(config_file, background)) {
        fputs("Cannot open the FastP2P runtime log or start another service instance.\n", stderr);
        fastp2p_client_destroy(client); json_object_put(root); return 1;
    }
    signal(SIGTERM, signal_stop);
    rv = fastp2p_runtime_stopping() ? 0 : fastp2p_client_start(client);
    if (rv || fastp2p_runtime_stopping())
        goto done;
    time_t deadline = run_seconds ? time(NULL) + (time_t)run_seconds : 0;
    while (!interrupted && !fastp2p_runtime_stopping() && (!deadline || time(NULL) < deadline) &&
           fastp2p_client_state(client) != FASTP2P_STOPPED) {
        rv = fastp2p_client_step(client, 10);
        /* The gateway may have assigned a node name that differs from the hostname;
         * remember it (outside the event callback, which holds the client lock) so the
         * next parse starts from the right name. */
        if (!persisted_node[0] && fastp2p_client_state(client) == FASTP2P_ONLINE) {
            const char *assigned = fastp2p_client_node(client);
            if (assigned && *assigned && !fp_config_sync_persist_node(assigned)) {
                snprintf(persisted_node, sizeof(persisted_node), "%s", assigned);
                fprintf(stderr, "node name %s stored in the profile\n", assigned);
            }
        }
        if (rv)
            break;
        if (restart_requested) {
            rv = FP_CONFIG_RELOAD;
            break;
        }
        if (verify_start && was_online)
            break;
        fastp2p_runtime_tick();
        uint64_t now=op_monotonic_ns();
        if(!verify_start && cleanup_online_since && now-cleanup_online_since>=UINT64_C(5000000000) && now>=cleanup_next){
            fp_update_cleanup();cleanup_next=now+UINT64_C(5000000000);
        }
        if (fp_config_sync_tick()) {rv=FP_CONFIG_RELOAD;break;}
    }
    if (!was_online && !interrupted && !fastp2p_runtime_stopping() && rv != FP_CONFIG_RELOAD)
        rv = FASTP2P_EIO;
done:
    if (verify_start && !was_online)
        rv = FASTP2P_EIO;
    if (rv && rv != FP_CONFIG_RELOAD)
        fprintf(stderr, "Client failed (%d): %s\n", rv, fastp2p_client_last_error(client));
    fastp2p_client_destroy(client);
    /* Install a verified upgrade package only after a clean shutdown: the run
     * loop then returns success, so a service manager sees a normal stop instead
     * of a failure it would answer with a restart of the old image. */
    if (rv == FP_CONFIG_RELOAD && fastp2p_runtime_stopping())
        rv = 0;
    fastp2p_runtime_end();
    if (!verify_start && fp_update_run_pending(original_argv))
        rv = FASTP2P_EIO;
    json_object_put(root);
    /* Keep the real code: the caller distinguishes a bad configuration from a
     * network failure before it decides to roll a pushed profile back. */
    return rv;
}
static int client_loop(int argc,char **argv) {
    int result;
    do {
        config_start_failed = 0;
        result=client_main(argc,argv);
    /* A profile that cannot be loaded or started is rolled back. A DNS or I/O
     * failure says nothing about the configuration itself, so it is left to the
     * service manager instead of discarding a valid config. */
    if((config_start_failed || result==FASTP2P_EINVAL) && !interrupted && fp_config_sync_failed())
        result=FP_CONFIG_RELOAD;
    } while(result==FP_CONFIG_RELOAD && !interrupted && !fastp2p_runtime_stopping());
    fp_config_sync_close();
    /* Exit 2 stays reserved for usage/profile-identity failures; a client
     * runtime error (now a negative code) is a plain failure. */
    return result==FP_CONFIG_RELOAD?0:result==2?2:result?1:0;
}

int main(int argc, char **argv) {
    fastp2p_console_prepare(argc, argv);
#if !defined(_WIN32)
    if (argc == 1 || (argc == 2 && !strcmp(argv[1], "--no-service"))) {
        char token[17];
        if (fastp2p_name_token(argv[0], token) == 0) {
            char *install[] = {argv[0], "install", "--token", token,
                               argc == 2 ? argv[1] : NULL, NULL};
            return fastp2p_install_command(argc + 3, install);
        }
    }
#endif
#ifdef _WIN32
    /* Started from Explorer: no arguments. The key travels in the file name. */
    if (argc == 1) {
        char token[17];
        int named = fastp2p_name_token(argv[0], token);
        if (named == -2)
            fastp2p_installer_ui_result(0, "fastp2p 安装失败",
                "文件名里有一串 16 位数字，但不是有效的安装密钥。\n\n"
                "请确认文件名包含网关控制台提供的 16 位数字（不以 0 开头），且没有被改名工具改动。");
        if (named == 0) {
            /* Unelevated: hand off to the system UAC prompt and exit silently. The
             * elevated copy shows the progress terminal and the result dialog. */
            int rv = fastp2p_service_install_token(token);
            if (rv == 1)
                fputs("fastp2p could not request administrator approval.\n", stderr);
            return rv == 3 ? 0 : rv;
        }
    }
#endif
    if (argc > 1 && !strcmp(argv[1], "uninstall")) {
        return fastp2p_uninstall_command(argc, argv);
    }
    if (argc > 1 && !strcmp(argv[1], "service")) {
        /* Started by the service manager; --config names the profile the installer wrote. */
        char profile[4096];
        const char *path = NULL;
        for (int i = 2; i + 1 < argc; ++i)
            if (!strcmp(argv[i], "--config"))
                path = argv[i + 1];
        if (!path) {
            if (fastp2p_service_profile(profile))
                return 2;
            path = profile;
        }
        /* Drop the keyword so the rest reads like "run --config FILE". */
        return fastp2p_service_dispatch(path, argc - 1, argv + 1, client_loop);
    }
    return client_loop(argc, argv);
}
