#include "firewall.h"

#include <stdio.h>
#include <string.h>

#if defined(_WIN32)
#define COBJMACROS
#include <windows.h>
#include <netfw.h>
#elif defined(__APPLE__)
#include <mach-o/dyld.h>
#include <errno.h>
#include <sys/wait.h>
#include <unistd.h>
#else
#include <errno.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#define FP_FIREWALL_RULE_PREFIX "FastP2P"

static int append(char *out, size_t length, const char *text) {
    size_t used = strlen(out);
    if (!length || used >= length - 1)
        return -1;
    int written = snprintf(out + used, length - used, "%s%s", used ? "\n" : "", text);
    return written < 0 ? -1 : 0;
}

#if defined(__ANDROID__)
/* Magisk and friends put su where they like: /system/bin/su, /system/xbin/su, /sbin/su,
 * /product/bin/su and /debug_assert/system/bin/su are all in the wild, and the app's PATH
 * does not necessarily contain the directory. Probing the known places and then naming the
 * binary in full is what makes the rule reach the device at all. */
static const char *android_su(void) {
    static const char *const candidates[] = {
        "/system/bin/su", "/system/xbin/su", "/sbin/su", "/product/bin/su",
        "/debug_assert/system/bin/su", "/su/bin/su"};
    for (size_t i = 0; i < sizeof(candidates) / sizeof(*candidates); ++i)
        if (!access(candidates[i], X_OK))
            return candidates[i];
    return NULL;
}
#endif

/* The macOS application firewall is configured per binary and the Windows rule allows the
 * program itself, so both need this executable's own path. */
#if defined(_WIN32) || defined(__APPLE__)
static int current_executable(char *out, size_t length) {
    if (!out || !length)
        return -1;
#if defined(_WIN32)
    wchar_t wide[512];
    DWORD used = GetModuleFileNameW(NULL, wide, ARRAYSIZE(wide));
    if (!used || used >= ARRAYSIZE(wide))
        return -1;
    size_t i = 0;
    for (; i + 1 < used && i + 1 < length; ++i)
        out[i] = (char)wide[i];
    out[i] = 0;
    return 0;
#elif defined(__APPLE__)
    uint32_t size = (uint32_t)length;
    return _NSGetExecutablePath(out, &size) == 0 ? 0 : -1;
#else
    ssize_t used = readlink("/proc/self/exe", out, length - 1);
    if (used <= 0)
        return -1;
    out[used] = 0;
    return 0;
#endif
}
#endif

int fp_firewall_commands(const char *backend, unsigned port, int udp, const char *tun,
                         char *out, size_t length) {
    if (!out || !length)
        return -1;
    out[0] = 0;
#if !defined(_WIN32)
    char line[256];
#endif
#if !defined(__linux__) || defined(__ANDROID__)
    /* Only the Linux netfilter rendering has two front ends. */
    (void)backend;
#endif
#if defined(_WIN32)
    /* One idempotent PowerShell invocation (instead of 3 serial powershell.exe cold starts):
     * remove only our own leftovers, then create any missing port, program, or TUN rule. */
    {
        char udp_want[48] = "";
        if (udp)
            snprintf(udp_want, sizeof(udp_want), ",'FastP2P UDP %u'", port);
        const char *protocols = udp ? "'TCP','UDP'" : "'TCP'";
        char exe[512] = "";
        char prog_part[1024] = "";
        if (current_executable(exe, sizeof(exe)) == 0 && exe[0]) {
            snprintf(prog_part, sizeof(prog_part),
                     "if (-not ($existing -contains 'FastP2P program')) { "
                     "New-NetFirewallRule -DisplayName 'FastP2P program' -Direction Inbound "
                     "-Program '%s' -Action Allow -Profile Any | Out-Null }; ",
                     exe);
        }
        char tun_part[512] = "";
        if (tun && *tun) {
            snprintf(tun_part, sizeof(tun_part),
                     "if (-not ($existing -contains 'FastP2P overlay (%s)')) { "
                     "New-NetFirewallRule -DisplayName 'FastP2P overlay (%s)' -Direction Inbound "
                     "-InterfaceAlias '%s' -Action Allow -Profile Any | Out-Null }; ",
                     tun, tun, tun);
        }
        char script[2560];
        int n = snprintf(script, sizeof(script),
                         "powershell.exe -NoProfile -NonInteractive -Command \""
                         "$want=@('FastP2P TCP %u'%s,'FastP2P program'); "
                         "$rules=@(Get-NetFirewallRule -DisplayName 'FastP2P *' -ErrorAction SilentlyContinue); "
                         "$rules | Where-Object { $want -notcontains $_.DisplayName -and "
                         "$_.DisplayName -notlike 'FastP2P overlay*' } | "
                         "Remove-NetFirewallRule -ErrorAction SilentlyContinue; "
                         "$existing=@($rules | ForEach-Object { $_.DisplayName }); "
                         "foreach ($p in @(%s)) { $n='FastP2P ' + $p + ' %u'; "
                         "if (-not ($existing -contains $n)) { "
                         "New-NetFirewallRule -DisplayName $n -Direction Inbound -Protocol $p "
                         "-LocalPort %u -Action Allow -Profile Any | Out-Null } }; "
                         "%s%s\" || exit /b 1",
                         port, udp_want, protocols, port, port, prog_part, tun_part);
        if (n < 0 || (size_t)n >= sizeof(script) || append(out, length, script))
            return -1;
    }
#elif defined(__APPLE__)
    /* macOS filters per application rather than per port; the sanctioned way to allow a
     * binary is the application firewall's unblock list. */
    (void)port;
    (void)udp;
    (void)tun;
    char executable[512];
    if (current_executable(executable, sizeof(executable)))
        return -1;
    snprintf(line, sizeof(line),
             "/usr/libexec/ApplicationFirewall/socketfilterfw --add \"%s\"", executable);
    if (append(out, length, line))
        return -1;
    snprintf(line, sizeof(line),
             "/usr/libexec/ApplicationFirewall/socketfilterfw --unblockapp \"%s\"", executable);
    if (append(out, length, line))
        return -1;
#elif defined(__ANDROID__)
    /* The Android client runs inside a VPN service; the host firewall is not the gate,
     * but a rooted device that runs its own netfilter wants the port opened too. */
    const char *su = android_su();
    if (!su)
        return -1;
    snprintf(line, sizeof(line),
             "%s -c 'iptables -C INPUT -p tcp --dport %u -j ACCEPT || "
             "iptables -I INPUT -p tcp --dport %u -j ACCEPT'", su, port, port);
    if (append(out, length, line))
        return -1;
    if (udp) {
        snprintf(line, sizeof(line),
                 "%s -c 'iptables -C INPUT -p udp --dport %u -j ACCEPT || "
                 "iptables -I INPUT -p udp --dport %u -j ACCEPT'", su, port, port);
        if (append(out, length, line))
            return -1;
    }
    if (tun && *tun) {
        snprintf(line, sizeof(line),
                 "%s -c 'iptables -C INPUT -i %s -j ACCEPT || "
                 "iptables -I INPUT -i %s -j ACCEPT'", su, tun, tun);
        if (append(out, length, line))
            return -1;
    }
#else
    /* netfilter has two front ends and a host may ship only one of them: iptables (what
     * this client has always written) and nftables (Debian 12 minimal images, RHEL 9 and
     * most container base images). Either rendering opens the same kernel, so the caller
     * picks one and falls back to the other when nothing was accepted.
     *
     * nftables owns a private table and chain: a base chain at priority -10 runs before
     * the distribution's filter chain, so an accept there wins even under a default-drop
     * policy, and flushing our own chain on every start means a changed port cannot
     * accumulate rules. Nothing outside that table is touched. */
    if (backend && !strcmp(backend, "nft")) {
        if (append(out, length, "nft list table inet fastp2p >/dev/null 2>&1 || "
                                "nft 'add table inet fastp2p'"))
            return -1;
        if (append(out, length, "nft list chain inet fastp2p input >/dev/null 2>&1 || "
                                "nft 'add chain inet fastp2p input { type filter hook input "
                                "priority -10; policy accept; }'"))
            return -1;
        if (append(out, length, "nft flush chain inet fastp2p input"))
            return -1;
        snprintf(line, sizeof(line), "nft add rule inet fastp2p input tcp dport %u accept", port);
        if (append(out, length, line))
            return -1;
        if (udp) {
            snprintf(line, sizeof(line), "nft add rule inet fastp2p input udp dport %u accept",
                     port);
            if (append(out, length, line))
                return -1;
        }
        if (tun && *tun) {
            snprintf(line, sizeof(line),
                     "nft add rule inet fastp2p input iifname \"%s\" accept", tun);
            if (append(out, length, line))
                return -1;
        }
        return 0;
    }
    /* iptables: -C makes the insert idempotent, so a restart does not add a rule per
     * start. Both families are opened because the listener binds both. The rendering does
     * not probe for the tools: the caller decides which front end to use, and a test has
     * to see the same text on a host that happens to lack them. */
    if (!backend || !strcmp(backend, "iptables")) {
        enum { kFamilies = 2 };
        for (int family = 0; family < kFamilies; ++family) {
            const char *tool = family ? "ip6tables" : "iptables";
            snprintf(line, sizeof(line),
                     "%s -C INPUT -p tcp --dport %u -j ACCEPT 2>/dev/null || "
                     "%s -I INPUT -p tcp --dport %u -j ACCEPT", tool, port, tool, port);
            if (append(out, length, line))
                return -1;
            if (udp) {
                snprintf(line, sizeof(line),
                         "%s -C INPUT -p udp --dport %u -j ACCEPT 2>/dev/null || "
                         "%s -I INPUT -p udp --dport %u -j ACCEPT", tool, port, tool, port);
                if (append(out, length, line))
                    return -1;
            }
        }
        if (tun && *tun) {
            snprintf(line, sizeof(line),
                     "iptables -C INPUT -i %s -j ACCEPT 2>/dev/null || "
                     "iptables -I INPUT -i %s -j ACCEPT", tun, tun);
            if (append(out, length, line))
                return -1;
        }
        return 0;
    }
    return -1;
#endif
    return 0;
}

#if !defined(_WIN32)
/* Run one shell command, returning its exit status (or -1). Shelling out keeps the rules
 * in the host's own tool rather than reimplementing netfilter or netsh calls. */
static int run_shell(const char *command) {
    pid_t child = fork();
    if (child < 0)
        return -1;
    if (!child) {
        execl("/bin/sh", "sh", "-c", command, (char *)NULL);
        _exit(127);
    }
    int status = 0;
    while (waitpid(child, &status, 0) < 0)
        if (errno != EINTR)
            return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}
#else
/* Start the program named at the beginning of the command line directly. A service has
 * no console and no shell, and routing netsh through cmd.exe only adds a quoting layer
 * that fails differently from an interactive run. */
/* netsh parses its own command line, and the quoting that survives an interactive
 * prompt does not survive CreateProcessW: every rule came back with status 1 while the
 * same text ran fine from a script. A temporary batch file is the representation both
 * sides agree on, and a service has no shell to build one itself. */
static int run_command_blob(const char *commands) {
    wchar_t directory[MAX_PATH];
    DWORD used = GetTempPathW(ARRAYSIZE(directory), directory);
    if (!used || used >= ARRAYSIZE(directory))
        return -1;
    wchar_t path[MAX_PATH];
    _snwprintf(path, ARRAYSIZE(path), L"%sfastp2p-firewall-%lu.cmd", directory,
               (unsigned long)GetCurrentProcessId());
    path[ARRAYSIZE(path) - 1] = 0;
    FILE *file = _wfopen(path, L"wb");
    if (!file)
        return -1;
    fputs("@echo off\r\n", file);
    fputs(commands, file);
    fputs("\r\n", file);
    fclose(file);
    wchar_t line[MAX_PATH + 16];
    _snwprintf(line, ARRAYSIZE(line), L"cmd.exe /c \"%s\"", path);
    line[ARRAYSIZE(line) - 1] = 0;
    STARTUPINFOW startup = {0};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESHOWWINDOW;
    startup.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION process = {0};
    int status = -1;
    if (CreateProcessW(NULL, line, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL,
                       &startup, &process)) {
        WaitForSingleObject(process.hProcess, 20000);
        DWORD code = 1;
        GetExitCodeProcess(process.hProcess, &code);
        status = (int)code;
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
    }
    _wremove(path);
    return status;
}

/* Sub-millisecond read-only check against Windows Defender Firewall's rule store so restarts
 * and hot-upgrades skip spawning powershell.exe + NetSecurity (~35 s) when rules already match. */
static int win_firewall_inspect_registry(unsigned port, int udp, const char *tun,
                                         int *ok_tcp_out, int *ok_udp_out,
                                         int *ok_prog_out, int *ok_tun_out,
                                         char stale_names[16][128], unsigned *stale_count_out) {
    if (stale_count_out)
        *stale_count_out = 0;
    HKEY key = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules",
                      0, KEY_READ, &key) != ERROR_SUCCESS)
        return 0;
    char exe[512] = "";
    int want_prog = (current_executable(exe, sizeof(exe)) == 0 && exe[0]);
    char tcp_tag[80], udp_tag[80], port_tag[48], tun_tag[128], app_tag[600];
    snprintf(tcp_tag, sizeof(tcp_tag), "|Name=FastP2P TCP %u|", port);
    snprintf(udp_tag, sizeof(udp_tag), "|Name=FastP2P UDP %u|", port);
    snprintf(port_tag, sizeof(port_tag), "|LPort=%u|", port);
    tun_tag[0] = 0;
    if (tun && *tun)
        snprintf(tun_tag, sizeof(tun_tag), "|Name=FastP2P overlay (%s)|", tun);
    app_tag[0] = 0;
    if (want_prog)
        snprintf(app_tag, sizeof(app_tag), "|App=%s|", exe);

    int ok_tcp = 0, ok_udp = !udp, ok_prog = !want_prog, ok_tun = !(tun && *tun), stale = 0;
    for (DWORD idx = 0;; ++idx) {
        wchar_t val_name[256];
        BYTE data_buf[4096];
        DWORD name_len = ARRAYSIZE(val_name), type = 0, data_len = sizeof(data_buf) - sizeof(wchar_t);
        LONG rc = RegEnumValueW(key, idx, val_name, &name_len, NULL, &type, data_buf, &data_len);
        if (rc == ERROR_NO_MORE_ITEMS)
            break;
        if (rc != ERROR_SUCCESS || type != REG_SZ)
            continue;
        ((wchar_t *)data_buf)[data_len / sizeof(wchar_t)] = 0;
        char utf8[2048];
        int conv = WideCharToMultiByte(CP_UTF8, 0, (const wchar_t *)data_buf, -1,
                                       utf8, sizeof(utf8), NULL, NULL);
        if (conv <= 0)
            continue;
        const char *nm = strstr(utf8, "|Name=FastP2P ");
        if (!nm)
            continue;
        int is_stale_entry = 0;
        int active_allow = strstr(utf8, "|Active=TRUE|") && strstr(utf8, "|Action=Allow|") &&
                           strstr(utf8, "|Dir=In|");
        if (strstr(utf8, tcp_tag)) {
            if (active_allow && strstr(utf8, port_tag))
                ok_tcp = 1;
            else
                is_stale_entry = 1;
        } else if (udp && strstr(utf8, udp_tag)) {
            if (active_allow && strstr(utf8, port_tag))
                ok_udp = 1;
            else
                is_stale_entry = 1;
        } else if (strstr(utf8, "|Name=FastP2P program|")) {
            const char *app_pos = strstr(utf8, "|App=");
            if (active_allow && want_prog && app_pos &&
                _strnicmp(app_pos, app_tag, strlen(app_tag)) == 0)
                ok_prog = 1;
            else
                is_stale_entry = 1;
        } else if (strstr(utf8, "|Name=FastP2P overlay")) {
            if (tun_tag[0] && strstr(utf8, tun_tag)) {
                if (active_allow)
                    ok_tun = 1;
                else
                    is_stale_entry = 1;
            }
        } else {
            is_stale_entry = 1;
        }
        if (is_stale_entry) {
            stale = 1;
            if (stale_names && stale_count_out && *stale_count_out < 16u) {
                const char *nstart = nm + 6; /* skip "|Name=" */
                const char *nend = strchr(nstart, '|');
                size_t nlen = nend ? (size_t)(nend - nstart) : strlen(nstart);
                if (nlen > 0 && nlen < 128u) {
                    char extracted[128];
                    memcpy(extracted, nstart, nlen);
                    extracted[nlen] = 0;
                    int dup = 0;
                    for (unsigned s = 0; s < *stale_count_out; ++s)
                        if (!strcmp(stale_names[s], extracted))
                            dup = 1;
                    if (!dup)
                        snprintf(stale_names[(*stale_count_out)++], 128, "%s", extracted);
                }
            }
        }
    }
    RegCloseKey(key);
    if (ok_tcp_out) *ok_tcp_out = ok_tcp;
    if (ok_udp_out) *ok_udp_out = ok_udp;
    if (ok_prog_out) *ok_prog_out = ok_prog;
    if (ok_tun_out) *ok_tun_out = ok_tun;
    return !stale && ok_tcp && ok_udp && ok_prog && ok_tun;
}

static int win_firewall_rules_satisfied(unsigned port, int udp, const char *tun) {
    return win_firewall_inspect_registry(port, udp, tun, NULL, NULL, NULL, NULL, NULL, NULL);
}

typedef HRESULT(WINAPI *fp_co_init_ex_fn)(LPVOID, DWORD);
typedef void(WINAPI *fp_co_uninit_fn)(void);
typedef HRESULT(WINAPI *fp_co_create_fn)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *);
typedef BSTR(WINAPI *fp_sys_alloc_fn)(const OLECHAR *);
typedef void(WINAPI *fp_sys_free_fn)(BSTR);
typedef SAFEARRAY *(WINAPI *fp_sa_create_vec_fn)(VARTYPE, LONG, ULONG);
typedef HRESULT(WINAPI *fp_sa_put_elem_fn)(SAFEARRAY *, LONG *, void *);
typedef HRESULT(WINAPI *fp_sa_destroy_fn)(SAFEARRAY *);
typedef void(WINAPI *fp_var_init_fn)(VARIANTARG *);
typedef HRESULT(WINAPI *fp_var_clear_fn)(VARIANTARG *);

typedef struct {
    fp_co_create_fn co_create;
    fp_sys_alloc_fn sys_alloc;
    fp_sys_free_fn sys_free;
    fp_sa_create_vec_fn sa_create_vec;
    fp_sa_put_elem_fn sa_put_elem;
    fp_sa_destroy_fn sa_destroy;
    fp_var_init_fn var_init;
    fp_var_clear_fn var_clear;
} fp_win_com_api;

static BSTR win_bstr_utf8(const fp_win_com_api *api, const char *utf8) {
    if (!utf8 || !*utf8)
        return NULL;
    wchar_t wide[512];
    if (MultiByteToWideChar(CP_UTF8, 0, utf8, -1, wide, ARRAYSIZE(wide)) <= 0)
        return NULL;
    return api->sys_alloc(wide);
}

static HRESULT win_com_add_rule(const fp_win_com_api *api, INetFwRules *rules,
                                const CLSID *clsid_rule, const IID *iid_rule,
                                const char *name, int protocol, unsigned port,
                                const char *program, const char *iface_alias) {
    INetFwRule *rule = NULL;
    HRESULT hr = api->co_create(clsid_rule, NULL, CLSCTX_INPROC_SERVER, iid_rule, (void **)&rule);
    if (FAILED(hr) || !rule)
        return FAILED(hr) ? hr : E_FAIL;
    BSTR b_name = win_bstr_utf8(api, name);
    BSTR b_ports = NULL;
    BSTR b_prog = program && *program ? win_bstr_utf8(api, program) : NULL;
    if (port > 0) {
        char ptxt[16];
        snprintf(ptxt, sizeof(ptxt), "%u", port);
        b_ports = win_bstr_utf8(api, ptxt);
    }
    hr = rule->lpVtbl->put_Name(rule, b_name);
    if (SUCCEEDED(hr))
        hr = rule->lpVtbl->put_Direction(rule, NET_FW_RULE_DIR_IN);
    if (SUCCEEDED(hr))
        hr = rule->lpVtbl->put_Action(rule, NET_FW_ACTION_ALLOW);
    if (SUCCEEDED(hr))
        hr = rule->lpVtbl->put_Profiles(rule, NET_FW_PROFILE2_ALL);
    if (SUCCEEDED(hr))
        hr = rule->lpVtbl->put_Enabled(rule, VARIANT_TRUE);
    if (SUCCEEDED(hr) && protocol > 0)
        hr = rule->lpVtbl->put_Protocol(rule, protocol);
    if (SUCCEEDED(hr) && b_ports)
        hr = rule->lpVtbl->put_LocalPorts(rule, b_ports);
    if (SUCCEEDED(hr) && b_prog)
        hr = rule->lpVtbl->put_ApplicationName(rule, b_prog);
    if (SUCCEEDED(hr) && iface_alias && *iface_alias) {
        SAFEARRAY *sa = api->sa_create_vec(VT_VARIANT, 0, 1);
        if (!sa) {
            hr = E_OUTOFMEMORY;
        } else {
            VARIANT v;
            api->var_init(&v);
            v.vt = VT_BSTR;
            v.bstrVal = win_bstr_utf8(api, iface_alias);
            LONG idx0 = 0;
            hr = v.bstrVal ? api->sa_put_elem(sa, &idx0, &v) : E_OUTOFMEMORY;
            api->var_clear(&v);
            if (SUCCEEDED(hr)) {
                VARIANT v_arr;
                api->var_init(&v_arr);
                v_arr.vt = VT_ARRAY | VT_VARIANT;
                v_arr.parray = sa;
                hr = rule->lpVtbl->put_Interfaces(rule, v_arr);
            }
            api->sa_destroy(sa);
        }
    }
    if (SUCCEEDED(hr))
        hr = rules->lpVtbl->Add(rules, rule);
    if (b_prog) api->sys_free(b_prog);
    if (b_ports) api->sys_free(b_ports);
    if (b_name) api->sys_free(b_name);
    rule->lpVtbl->Release(rule);
    return hr;
}

/* Fast in-process Windows Firewall COM configuration (~15 ms instead of 6.8 s powershell.exe).
 * Returns: 1 = applied, 0 = unavailable (caller may fall back to PowerShell), -1 = denied. */
static int win_process_is_elevated(void) {
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok))
        return 0;
    TOKEN_ELEVATION elev = {0};
    DWORD len = 0;
    BOOL ok = GetTokenInformation(tok, TokenElevation, &elev, sizeof(elev), &len);
    CloseHandle(tok);
    return ok && elev.TokenIsElevated != 0;
}

static int win_firewall_open_com(unsigned port, int udp, const char *tun, HRESULT *hr_out) {
    if (hr_out)
        *hr_out = S_OK;
    int ok_tcp = 0, ok_udp = !udp, ok_prog = 0, ok_tun = !(tun && *tun);
    char stale_names[16][128];
    unsigned stale_count = 0;
    if (win_firewall_inspect_registry(port, udp, tun, &ok_tcp, &ok_udp, &ok_prog, &ok_tun,
                                      stale_names, &stale_count))
        return 1;

    static HMODULE ole32 = NULL;
    static HMODULE oleaut = NULL;
    if (!ole32)
        ole32 = LoadLibraryExW(L"ole32.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!oleaut)
        oleaut = LoadLibraryExW(L"oleaut32.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!ole32 || !oleaut)
        return 0;
    fp_co_init_ex_fn co_init = NULL;
    fp_co_uninit_fn co_uninit = NULL;
    fp_win_com_api api = {0};
#define LOAD_FN(mod, dst, sym) do { \
    FARPROC fp_sym = GetProcAddress((mod), (sym)); \
    memcpy(&(dst), &fp_sym, sizeof(fp_sym)); \
} while (0)
    LOAD_FN(ole32, co_init, "CoInitializeEx");
    LOAD_FN(ole32, co_uninit, "CoUninitialize");
    LOAD_FN(ole32, api.co_create, "CoCreateInstance");
    LOAD_FN(oleaut, api.sys_alloc, "SysAllocString");
    LOAD_FN(oleaut, api.sys_free, "SysFreeString");
    LOAD_FN(oleaut, api.sa_create_vec, "SafeArrayCreateVector");
    LOAD_FN(oleaut, api.sa_put_elem, "SafeArrayPutElement");
    LOAD_FN(oleaut, api.sa_destroy, "SafeArrayDestroy");
    LOAD_FN(oleaut, api.var_init, "VariantInit");
    LOAD_FN(oleaut, api.var_clear, "VariantClear");
#undef LOAD_FN
    if (!co_init || !co_uninit || !api.co_create || !api.sys_alloc || !api.sys_free ||
        !api.sa_create_vec || !api.sa_put_elem || !api.sa_destroy || !api.var_init || !api.var_clear)
        return 0;

    HRESULT hr_init = co_init(NULL, COINIT_APARTMENTTHREADED);
    int need_uninit = (hr_init == S_OK || hr_init == S_FALSE);
    if (FAILED(hr_init) && hr_init != RPC_E_CHANGED_MODE)
        return 0;

    static const CLSID kClsidPolicy2 = {0xe2b3c97f, 0x6ae1, 0x41ac,
                                        {0x81, 0x7a, 0xf6, 0xf9, 0x21, 0x66, 0xd7, 0xdd}};
    static const IID kIidPolicy2 = {0x98325047, 0xc671, 0x4174,
                                    {0x8d, 0x81, 0xde, 0xfc, 0xd3, 0xf0, 0x31, 0x86}};
    static const CLSID kClsidRule = {0x2c5bc43e, 0x3369, 0x4c33,
                                     {0xab, 0x0c, 0xbe, 0x94, 0x69, 0x67, 0x7a, 0xf4}};
    static const IID kIidRule = {0xaf230d27, 0xbaba, 0x4e42,
                                 {0xac, 0xed, 0xf5, 0x24, 0xf2, 0x2c, 0xfc, 0xe2}};

    INetFwPolicy2 *policy = NULL;
    INetFwRules *rules = NULL;
    HRESULT hr = api.co_create(&kClsidPolicy2, NULL, CLSCTX_INPROC_SERVER, &kIidPolicy2,
                               (void **)&policy);
    if (SUCCEEDED(hr) && policy)
        hr = policy->lpVtbl->get_Rules(policy, &rules);
    int outcome = 0;
    if (SUCCEEDED(hr) && rules) {
        for (unsigned i = 0; i < stale_count; ++i) {
            BSTR b_del = win_bstr_utf8(&api, stale_names[i]);
            if (b_del) {
                (void)rules->lpVtbl->Remove(rules, b_del);
                api.sys_free(b_del);
            }
        }
        HRESULT first_err = S_OK;
        unsigned added_ok = 0, wanted_add = 0;
        if (!ok_tcp) {
            char rname[64];
            snprintf(rname, sizeof(rname), "FastP2P TCP %u", port);
            ++wanted_add;
            HRESULT r = win_com_add_rule(&api, rules, &kClsidRule, &kIidRule,
                                         rname, NET_FW_IP_PROTOCOL_TCP, port, NULL, NULL);
            if (SUCCEEDED(r)) ++added_ok; else if (SUCCEEDED(first_err)) first_err = r;
        }
        if (udp && !ok_udp) {
            char rname[64];
            snprintf(rname, sizeof(rname), "FastP2P UDP %u", port);
            ++wanted_add;
            HRESULT r = win_com_add_rule(&api, rules, &kClsidRule, &kIidRule,
                                         rname, NET_FW_IP_PROTOCOL_UDP, port, NULL, NULL);
            if (SUCCEEDED(r)) ++added_ok; else if (SUCCEEDED(first_err)) first_err = r;
        }
        char exe[512] = "";
        if (!ok_prog && current_executable(exe, sizeof(exe)) == 0 && exe[0]) {
            ++wanted_add;
            HRESULT r = win_com_add_rule(&api, rules, &kClsidRule, &kIidRule,
                                         "FastP2P program", 0, 0, exe, NULL);
            if (SUCCEEDED(r)) ++added_ok; else if (SUCCEEDED(first_err)) first_err = r;
        }
        if (tun && *tun && !ok_tun) {
            char rname[96];
            snprintf(rname, sizeof(rname), "FastP2P overlay (%s)", tun);
            ++wanted_add;
            HRESULT r = win_com_add_rule(&api, rules, &kClsidRule, &kIidRule,
                                         rname, 0, 0, NULL, tun);
            if (SUCCEEDED(r)) ++added_ok; else if (SUCCEEDED(first_err)) first_err = r;
        }
        if (!wanted_add || added_ok == wanted_add || (added_ok > 0 && !(tun && *tun && !ok_tun))) {
            outcome = 1;
        } else if (first_err == E_ACCESSDENIED) {
            if (hr_out)
                *hr_out = first_err;
            outcome = -1;
        }
    }
    if (rules)
        rules->lpVtbl->Release(rules);
    if (policy)
        policy->lpVtbl->Release(policy);
    if (need_uninit)
        co_uninit();
    return outcome;
}
#endif

/* Run every rendered rule and count what happened. A refused rule does not stop the
 * rest: a host without an IPv6 filter table, a missing capability for one family, or an
 * overlay interface that does not exist yet all make single rules fail while the peer
 * port is still open. */
static void run_rules(const char *commands, unsigned *ran, unsigned *done, unsigned *failed,
                      int *first_failure) {
    char scratch[4096];
    size_t used = 0;
    *ran = *done = *failed = 0;
    *first_failure = 0;
    while (commands[used]) {
        size_t end = used;
        while (commands[end] && commands[end] != '\n')
            ++end;
        size_t span = end - used;
        if (span >= sizeof(scratch))
            break;
        memcpy(scratch, commands + used, span);
        scratch[span] = 0;
        used = commands[end] ? end + 1 : end;
#if defined(_WIN32)
        int status = run_command_blob(scratch);
#else
        int status = run_shell(scratch);
#endif
        ++*ran;
        if (status == 0) {
            ++*done;
        } else {
            if (!*first_failure)
                *first_failure = status;
            ++*failed;
        }
    }
}

int fp_firewall_try_fast(unsigned port, int udp, const char *tun,
                         char *detail, size_t detail_length) {
    if (detail && detail_length)
        detail[0] = 0;
#if defined(_WIN32)
    if (!port || port > 65535)
        return FP_FIREWALL_ABSENT;
    if (win_firewall_rules_satisfied(port, udp, tun)) {
        if (detail && detail_length)
            snprintf(detail, detail_length, "allowed (cached)");
        return FP_FIREWALL_OK;
    }
    if (!win_process_is_elevated()) {
        if (detail && detail_length)
            snprintf(detail, detail_length, "refused (not elevated)");
        return FP_FIREWALL_DENIED;
    }
    return -1;
#else
    (void)port;
    (void)udp;
    (void)tun;
    return -1;
#endif
}

int fp_firewall_open(unsigned port, int udp, const char *tun, char *detail,
                     size_t detail_length) {
    if (detail && detail_length)
        detail[0] = 0;
    if (!port)
        return FP_FIREWALL_ABSENT;
    /* Which front end to render: NULL is the platform default. */
    const char *backend = NULL;
    const char *how =
#if defined(_WIN32)
        "powershell";
#elif defined(__APPLE__)
        "application firewall";
#elif defined(__ANDROID__)
        "su iptables";
#else
        "iptables";
#endif
#if defined(__linux__) && !defined(__ANDROID__)
    int have_iptables = !access("/usr/sbin/iptables", X_OK) || !access("/sbin/iptables", X_OK);
    int have_nft = !access("/usr/sbin/nft", X_OK) || !access("/sbin/nft", X_OK);
    if (!have_iptables && !have_nft)
        return FP_FIREWALL_ABSENT;
    /* Debian 12 minimal images, RHEL 9 and most container base images ship nftables
     * without iptables at all. */
    if (!have_iptables) {
        backend = "nft";
        how = "nft";
    }
#endif
    char commands[4096];
#if defined(_WIN32)
    if (win_firewall_rules_satisfied(port, udp, tun)) {
        if (detail && detail_length)
            snprintf(detail, detail_length, "allowed (cached)");
        return FP_FIREWALL_OK;
    }
    if (!win_process_is_elevated()) {
        if (detail && detail_length)
            snprintf(detail, detail_length, "refused (not elevated)");
        return FP_FIREWALL_DENIED;
    }
    {
        HRESULT hr_com = S_OK;
        int com_rc = win_firewall_open_com(port, udp, tun, &hr_com);
        if (com_rc > 0) {
            if (detail && detail_length)
                snprintf(detail, detail_length, "allowed (com)");
            return FP_FIREWALL_OK;
        }
        if (com_rc < 0) {
            if (detail && detail_length)
                snprintf(detail, detail_length, "refused (com, hr 0x%08lx)", (unsigned long)hr_com);
            return FP_FIREWALL_DENIED;
        }
    }
#endif
    if (fp_firewall_commands(backend, port, udp, tun, commands, sizeof(commands)))
        return FP_FIREWALL_ABSENT;
#if defined(_WIN32)
    /* The Windows rules go through PowerShell, so look for that; checking for netsh made
     * a working opener report "no rule tool on this host" and never run. */
    if (!strstr(commands, "powershell.exe"))
        return FP_FIREWALL_ABSENT;
#elif defined(__APPLE__)
    if (access("/usr/libexec/ApplicationFirewall/socketfilterfw", X_OK))
        return FP_FIREWALL_ABSENT;
#elif defined(__ANDROID__)
    if (!android_su())
        return FP_FIREWALL_ABSENT;
#endif
    unsigned ran = 0, done = 0, failed = 0;
    int first_failure = 0;
    run_rules(commands, &ran, &done, &failed, &first_failure);
#if defined(__linux__) && !defined(__ANDROID__)
    /* iptables present but every rule refused - a legacy front end without the kernel
     * tables, or a container without the capability for it - while nftables works. Retry
     * there instead of reporting the port closed. */
    if (!done && !backend && have_nft &&
        !fp_firewall_commands("nft", port, udp, tun, commands, sizeof(commands))) {
        unsigned retry_ran = 0, retry_done = 0, retry_failed = 0;
        int retry_first = 0;
        run_rules(commands, &retry_ran, &retry_done, &retry_failed, &retry_first);
        if (retry_done) {
            ran = retry_ran;
            done = retry_done;
            failed = retry_failed;
            first_failure = retry_first;
            how = "nft";
        } else {
            ran += retry_ran;
            failed += retry_failed;
            if (!first_failure)
                first_failure = retry_first;
        }
    }
#endif
    if (!ran)
        return FP_FIREWALL_ABSENT;
    if (detail && detail_length) {
        if (!failed)
            snprintf(detail, detail_length, "allowed (%s)", how);
        else if (done)
            snprintf(detail, detail_length, "allowed (%s, %u rule(s) refused, first rc %d)", how,
                     failed, first_failure);
        else
            snprintf(detail, detail_length, "refused (%s, rc %d)", how, first_failure);
    }
    if (!done)
        return FP_FIREWALL_DENIED;
    return FP_FIREWALL_OK;
}