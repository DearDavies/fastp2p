#include "service_unit.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define UNIT_SPACE 4096

int fp_service_kind(const char *name) {
    if (!name || !*name)
        return FP_SERVICE_NONE;
    if (!strcmp(name, "systemd"))
        return FP_SERVICE_SYSTEMD;
    if (!strcmp(name, "procd"))
        return FP_SERVICE_PROCD;
    if (!strcmp(name, "openrc"))
        return FP_SERVICE_OPENRC;
    if (!strcmp(name, "launchd"))
        return FP_SERVICE_LAUNCHD;
    if (!strcmp(name, "daemon"))
        return FP_SERVICE_DAEMON;
    return FP_SERVICE_NONE;
}

const char *fp_service_name(int kind) {
    switch (kind) {
    case FP_SERVICE_SYSTEMD: return "systemd";
    case FP_SERVICE_PROCD: return "procd";
    case FP_SERVICE_OPENRC: return "openrc";
    case FP_SERVICE_LAUNCHD: return "launchd";
    case FP_SERVICE_DAEMON: return "daemon";
    default: return "none";
    }
}

const char *fp_service_unit_path(int kind) {
    switch (kind) {
    case FP_SERVICE_SYSTEMD: return "/etc/systemd/system/fastp2p-client.service";
    case FP_SERVICE_PROCD:
    case FP_SERVICE_OPENRC:
    case FP_SERVICE_DAEMON: return "/etc/init.d/fastp2p";
    case FP_SERVICE_LAUNCHD: return "/Library/LaunchDaemons/top.fastp2p.plist";
    default: return NULL;
    }
}

static char *duplicate(const char *text) {
    size_t length = strlen(text);
    char *copy = malloc(length + 1);
    if (copy)
        memcpy(copy, text, length + 1);
    return copy;
}

static int render(int kind, const char *binary, const char *profile, char *out, size_t length) {
    switch (kind) {
    case FP_SERVICE_SYSTEMD:
        return snprintf(out, length,
                        "[Unit]\n"
                        "Description=FastP2P client\n"
                        "After=network-online.target\n"
                        "Wants=network-online.target\n"
                        "\n"
                        "[Service]\n"
                        "User=root\n"
                        "ExecStart=%s run --config %s --background\n"
                        "Restart=always\n"
                        "RestartSec=3\n"
                        "TimeoutStopSec=30\n"
                        "NoNewPrivileges=true\n"
                        "ProtectSystem=full\n"
                        "ProtectHome=true\n"
                        "ReadWriteDirectories=/usr/local/fastp2p /etc/fastp2p /tmp -/etc/resolv.conf\n"
                        "\n"
                        "[Install]\n"
                        "WantedBy=multi-user.target\n",
                        binary, profile) < (int)length;
    case FP_SERVICE_PROCD:
        return snprintf(out, length,
                        "#!/bin/sh /etc/rc.common\n"
                        "START=95\n"
                        "STOP=10\n"
                        "USE_PROCD=1\n"
                        "start_service() {\n"
                        "    procd_open_instance\n"
                        "    procd_set_param command %s run --config %s --background\n"
                        "    procd_set_param user root\n"
                        "    procd_set_param no_new_privs 1\n"
                        "    procd_set_param respawn 3600 3 0\n"
                        "    procd_set_param stdout 1\n"
                        "    procd_set_param stderr 1\n"
                        "    procd_close_instance\n"
                        "}\n",
                        binary, profile) < (int)length;
    case FP_SERVICE_OPENRC:
        return snprintf(out, length,
                        "#!/sbin/openrc-run\n"
                        "description=\"FastP2P client\"\n"
                        "supervisor=\"supervise-daemon\"\n"
                        "command=\"%s\"\n"
                        "command_args=\"run --config %s --background\"\n"
                        "command_user=\"root:root\"\n"
                        "pidfile=\"/run/fastp2p.pid\"\n"
                        "respawn_delay=3\n"
                        "respawn_max=0\n"
                        "depend() { need net; }\n",
                        binary, profile) < (int)length;
    case FP_SERVICE_LAUNCHD:
        return snprintf(out, length,
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
                        "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                        "<plist version=\"1.0\">\n"
                        "<dict>\n"
                        "    <key>Label</key><string>top.fastp2p</string>\n"
                        "    <key>ProgramArguments</key>\n"
                        "    <array>\n"
                        "        <string>%s</string><string>run</string>\n"
                        "        <string>--config</string><string>%s</string>"
                        "<string>--background</string>\n"
                        "    </array>\n"
                        "    <key>RunAtLoad</key><true/>\n"
                        "    <key>KeepAlive</key><true/>\n"
                        "</dict>\n"
                        "</plist>\n",
                        binary, profile) < (int)length;
    case FP_SERVICE_DAEMON:
        if (strchr(binary, '\'') || strchr(profile, '\''))
            return 0;
        return snprintf(out, length,
                        "#!/bin/sh\n"
                        "set -eu\n"
                        "binary='%s'\n"
                        "profile='%s'\n"
                        "sup_pid='/var/run/fastp2p-supervisor.pid'\n"
                        "app_pid='/var/run/fastp2p.pid'\n"
                        "pid_alive() {\n"
                        "    [ -f \"$1\" ] || return 1\n"
                        "    pid=$(cat \"$1\" 2>/dev/null || true)\n"
                        "    case \"$pid\" in ''|*[!0-9]*) return 1 ;; esac\n"
                        "    kill -0 \"$pid\" 2>/dev/null\n"
                        "}\n"
                        "app_alive() {\n"
                        "    [ -f \"$app_pid\" ] || return 1\n"
                        "    pid=$(cat \"$app_pid\" 2>/dev/null || true)\n"
                        "    case \"$pid\" in ''|*[!0-9]*) return 1 ;; esac\n"
                        "    kill -0 \"$pid\" 2>/dev/null || return 1\n"
                        "    if [ -r \"/proc/$pid/cmdline\" ]; then\n"
                        "        awk -v b=\"$binary\" 'index($0, b) {ok=1} END {exit !ok}' \"/proc/$pid/cmdline\" 2>/dev/null || return 1\n"
                        "    fi\n"
                        "    return 0\n"
                        "}\n"
                        "stop_daemon() {\n"
                        "    if pid_alive \"$sup_pid\"; then\n"
                        "        spid=$(cat \"$sup_pid\" 2>/dev/null || true)\n"
                        "        kill -TERM \"$spid\" 2>/dev/null || true\n"
                        "    fi\n"
                        "    if app_alive; then\n"
                        "        apid=$(cat \"$app_pid\" 2>/dev/null || true)\n"
                        "        kill -TERM \"$apid\" 2>/dev/null || true\n"
                        "        for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do\n"
                        "            app_alive || break\n"
                        "            sleep 0.1 2>/dev/null || sleep 1\n"
                        "        done\n"
                        "        if app_alive; then kill -KILL \"$apid\" 2>/dev/null || true; fi\n"
                        "    fi\n"
                        "    rm -f \"$app_pid\" \"$sup_pid\"\n"
                        "    return 0\n"
                        "}\n"
                        "start_daemon() {\n"
                        "    if app_alive; then return 0; fi\n"
                        "    stop_daemon >/dev/null 2>&1 || true\n"
                        "    mkdir -p /var/run\n"
                        "    (\n"
                        "        cd /\n"
                        "        child=\n"
                        "        sp=\n"
                        "        stopping=false\n"
                        "        terminate() {\n"
                        "            stopping=true\n"
                        "            if [ -n \"$child\" ]; then kill -TERM \"$child\" 2>/dev/null || true; fi\n"
                        "            if [ -n \"$sp\" ]; then kill -TERM \"$sp\" 2>/dev/null || true; fi\n"
                        "        }\n"
                        "        trap terminate TERM INT HUP\n"
                        "        while ! $stopping; do\n"
                        "            \"$binary\" run --config \"$profile\" --background </dev/null >/dev/null 2>&1 &\n"
                        "            child=$!\n"
                        "            printf '%%s\\n' \"$child\" > \"$app_pid\"\n"
                        "            if wait \"$child\"; then break; fi\n"
                        "            $stopping && break\n"
                        "            sleep 3 &\n"
                        "            sp=$!\n"
                        "            wait \"$sp\" 2>/dev/null || true\n"
                        "            sp=\n"
                        "        done\n"
                        "        rm -f \"$app_pid\" \"$sup_pid\"\n"
                        "    ) </dev/null >/dev/null 2>&1 &\n"
                        "    printf '%%s\\n' \"$!\" > \"$sup_pid\"\n"
                        "    for _ in 1 2 3 4 5 6 7 8 9 10; do\n"
                        "        if app_alive; then return 0; fi\n"
                        "        sleep 0.1 2>/dev/null || sleep 1\n"
                        "    done\n"
                        "    app_alive\n"
                        "}\n"
                        "case \"${1:-}\" in\n"
                        "    start) start_daemon ;;\n"
                        "    stop) stop_daemon ;;\n"
                        "    restart) stop_daemon; start_daemon ;;\n"
                        "    status) app_alive || exit 3 ;;\n"
                        "    enable|disable) exit 0 ;;\n"
                        "    *) printf '%%s\\n' \"Usage: $0 {start|stop|restart|status|enable|disable}\" >&2; exit 2 ;;\n"
                        "esac\n",
                        binary, profile) < (int)length;
    default:
        return 0;
    }
}

char *fp_service_unit_text(int kind, const char *binary, const char *profile) {
    if (!binary || !*binary || !profile || !*profile)
        return NULL;
    char buffer[UNIT_SPACE];
    if (!render(kind, binary, profile, buffer, sizeof(buffer)))
        return NULL;
    return duplicate(buffer);
}
