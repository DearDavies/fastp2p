#include "platform.h"
#include "sdwan.h"
#include "sdwan_win_proxy.h"

#include <iphlpapi.h>
#include <netioapi.h>
#include <process.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wintun.h>

#define WINTUN_RESOURCE 101
#define WINTUN_RING_CAPACITY (2 * 1024 * 1024)

typedef struct fp_sdwan_windows {
    HMODULE library;
    WINTUN_ADAPTER_HANDLE adapter;
    WINTUN_SESSION_HANDLE session;
    HANDLE read_event;
    HANDLE stop_event;
    HANDLE armed_event;
    HANDLE wait_thread;
    NET_LUID luid;
    GUID guid;
    void (*wakeup)(void *user);
    void *wakeup_user;
    SRWLOCK wakeup_lock;
    unsigned char route_installed[FP_SDWAN_MAX_ROUTES];
    int address_installed;
    int forwarding_enabled;
    struct fp_sdwan_win_proxy *proxy;
    WINTUN_CREATE_ADAPTER_FUNC *create_adapter;
    WINTUN_OPEN_ADAPTER_FUNC *open_adapter;
    WINTUN_CLOSE_ADAPTER_FUNC *close_adapter;
    WINTUN_DELETE_DRIVER_FUNC *delete_driver;
    WINTUN_SET_LOGGER_FUNC *set_logger;
    WINTUN_GET_ADAPTER_LUID_FUNC *get_luid;
    WINTUN_START_SESSION_FUNC *start_session;
    WINTUN_END_SESSION_FUNC *end_session;
    WINTUN_GET_READ_WAIT_EVENT_FUNC *get_read_wait_event;
    WINTUN_RECEIVE_PACKET_FUNC *receive_packet;
    WINTUN_RELEASE_RECEIVE_PACKET_FUNC *release_packet;
    WINTUN_ALLOCATE_SEND_PACKET_FUNC *allocate_packet;
    WINTUN_SEND_PACKET_FUNC *send_packet;
} fp_sdwan_windows;

static SRWLOCK wintun_log_lock = SRWLOCK_INIT;
static char wintun_last_err[128];

static void wintun_clear_log(void) {
    AcquireSRWLockExclusive(&wintun_log_lock);
    wintun_last_err[0] = '\0';
    ReleaseSRWLockExclusive(&wintun_log_lock);
}

static void wintun_read_log(char *out, size_t cap) {
    if (!out || !cap)
        return;
    AcquireSRWLockShared(&wintun_log_lock);
    snprintf(out, cap, "%s", wintun_last_err);
    ReleaseSRWLockShared(&wintun_log_lock);
}

static void CALLBACK wintun_logger_cb(WINTUN_LOGGER_LEVEL level, DWORD64 timestamp, LPCWSTR message) {
    (void)timestamp;
    if (level != WINTUN_LOG_ERR && level != WINTUN_LOG_WARN)
        return;
    if (!message || !*message)
        return;
    char utf8[128];
    int n = WideCharToMultiByte(CP_UTF8, 0, message, -1, utf8, (int)sizeof(utf8), NULL, NULL);
    if (n <= 1)
        return;
    for (int i = 0; utf8[i]; ++i)
        if (utf8[i] == '\r' || utf8[i] == '\n')
            utf8[i] = ' ';
    AcquireSRWLockExclusive(&wintun_log_lock);
    snprintf(wintun_last_err, sizeof(wintun_last_err), "%s", utf8);
    ReleaseSRWLockExclusive(&wintun_log_lock);
}

static unsigned __stdcall wintun_wait_worker(void *arg) {
    fp_sdwan_windows *win = arg;
    HANDLE arm_handles[2] = {win->armed_event, win->stop_event};
    HANDLE read_handles[2] = {win->read_event, win->stop_event};
    for (;;) {
        if (WaitForMultipleObjects(2, arm_handles, FALSE, INFINITE) != WAIT_OBJECT_0)
            break;
        if (WaitForMultipleObjects(2, read_handles, FALSE, INFINITE) != WAIT_OBJECT_0)
            break;
        AcquireSRWLockShared(&win->wakeup_lock);
        void (*cb)(void *) = win->wakeup;
        void *cb_user = win->wakeup_user;
        ReleaseSRWLockShared(&win->wakeup_lock);
        if (cb)
            cb(cb_user);
    }
    return 0;
}

static const BYTE *driver_image(DWORD *size) {
    static const BYTE marker;
    HMODULE module;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            (LPCWSTR)(const void *)&marker, &module))
        return NULL;
    HRSRC resource = FindResourceW(module, MAKEINTRESOURCEW(WINTUN_RESOURCE), MAKEINTRESOURCEW(10));
    if (!resource)
        return NULL;
    *size = SizeofResource(module, resource);
    HGLOBAL data = LoadResource(module, resource);
    return *size && data ? LockResource(data) : NULL;
}

static int has_admin_rights(void) {
    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD size = sizeof(sid);
    BOOL member = FALSE;
    return CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, sid, &size) &&
           CheckTokenMembership(NULL, sid, &member) && member;
}

const char *fp_sdwan_check_capability(void) {
    return fp_sdwan_check();
}

const char *fp_sdwan_check(void) {
    DWORD size;
    if (!driver_image(&size))
        return "SD-WAN requires the Windows build bundled with Wintun";
    if (!has_admin_rights())
        return "SD-WAN requires the FastP2P Windows service or an administrator terminal";
    return NULL;
}

static int file_matches_image(const WCHAR *path, const BYTE *image, DWORD size) {
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE)
        return 0;
    LARGE_INTEGER fsize;
    int match = 0;
    if (GetFileSizeEx(f, &fsize) && fsize.QuadPart == (LONGLONG)size) {
        BYTE *buf = malloc(size);
        if (buf) {
            DWORD off = 0, got = 0;
            while (off < size && ReadFile(f, buf + off, size - off, &got, NULL) && got > 0)
                off += got;
            if (off == size && memcmp(buf, image, size) == 0)
                match = 1;
            free(buf);
        }
    }
    CloseHandle(f);
    return match;
}

static DWORD resolve_driver_path(WCHAR dir_out[MAX_PATH], WCHAR dll_out[MAX_PATH],
                                 WCHAR tmp_out[MAX_PATH]) {
    WCHAR pf[MAX_PATH];
    DWORD len = GetEnvironmentVariableW(L"ProgramFiles", pf, MAX_PATH);
    if (!len || len >= MAX_PATH) {
        wcscpy(pf, L"C:\\Program Files");
        len = (DWORD)wcslen(pf);
    }
    while (len > 3 && (pf[len - 1] == L'\\' || pf[len - 1] == L'/'))
        pf[--len] = L'\0';
    int dn = swprintf(dir_out, MAX_PATH, L"%ls\\fastp2p", pf);
    if (dn < 0 || dn >= MAX_PATH)
        return ERROR_BUFFER_OVERFLOW;
    int pn = swprintf(dll_out, MAX_PATH, L"%ls\\wintun.dll", dir_out);
    if (pn < 0 || pn >= MAX_PATH)
        return ERROR_BUFFER_OVERFLOW;
    int tn = swprintf(tmp_out, MAX_PATH, L"%ls\\wintun.dll.tmp", dir_out);
    if (tn < 0 || tn >= MAX_PATH)
        return ERROR_BUFFER_OVERFLOW;
    return ERROR_SUCCESS;
}

static DWORD ensure_driver_directory(const WCHAR *dir) {
    DWORD attrs = GetFileAttributesW(dir);
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        if (!(attrs & FILE_ATTRIBUTE_DIRECTORY) || (attrs & FILE_ATTRIBUTE_REPARSE_POINT))
            return ERROR_ACCESS_DENIED;
        return ERROR_SUCCESS;
    }
    PSECURITY_DESCRIPTOR descriptor = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)",
            SDDL_REVISION_1, &descriptor, NULL))
        return GetLastError();
    SECURITY_ATTRIBUTES permissions = {sizeof(permissions), descriptor, FALSE};
    BOOL created = CreateDirectoryW(dir, &permissions);
    DWORD error = created ? ERROR_SUCCESS : GetLastError();
    LocalFree(descriptor);
    if (error == ERROR_ALREADY_EXISTS) {
        attrs = GetFileAttributesW(dir);
        if (attrs != INVALID_FILE_ATTRIBUTES &&
            (attrs & FILE_ATTRIBUTE_DIRECTORY) && !(attrs & FILE_ATTRIBUTE_REPARSE_POINT))
            return ERROR_SUCCESS;
        return ERROR_ACCESS_DENIED;
    }
    return error;
}

static DWORD load_driver(fp_sdwan_windows *win) {
    DWORD size = 0;
    const BYTE *image = driver_image(&size);
    if (!image)
        return ERROR_RESOURCE_DATA_NOT_FOUND;
    WCHAR dir[MAX_PATH], path[MAX_PATH], tmp[MAX_PATH];
    DWORD error = resolve_driver_path(dir, path, tmp);
    if (error)
        return error;
    error = ensure_driver_directory(dir);
    if (error)
        return error;
    if (!file_matches_image(path, image, size)) {
        DWORD attrs = GetFileAttributesW(path);
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT))
            return ERROR_ACCESS_DENIED;
        HANDLE file = CreateFileW(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                  FILE_ATTRIBUTE_NORMAL, NULL);
        if (file == INVALID_HANDLE_VALUE)
            return GetLastError();
        DWORD written = 0;
        if (!WriteFile(file, image, size, &written, NULL))
            error = GetLastError();
        else if (written != size)
            error = ERROR_WRITE_FAULT;
        if (!CloseHandle(file) && !error)
            error = GetLastError();
        if (error) {
            DeleteFileW(tmp);
            return error;
        }
        if (!MoveFileExW(tmp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            DWORD merr = GetLastError();
            DeleteFileW(tmp);
            if (!file_matches_image(path, image, size))
                return merr ? merr : ERROR_GEN_FAILURE;
        }
    }
    win->library = LoadLibraryExW(path, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!win->library)
        return GetLastError();
#define BIND(member, name) do { \
    FARPROC address = GetProcAddress(win->library, "Wintun" #name); \
    if (!address) return GetLastError(); \
    memcpy(&win->member, &address, sizeof(address)); \
} while (0)
    BIND(create_adapter, CreateAdapter);
    BIND(open_adapter, OpenAdapter);
    BIND(close_adapter, CloseAdapter);
    BIND(get_luid, GetAdapterLUID);
    BIND(start_session, StartSession);
    BIND(end_session, EndSession);
    BIND(get_read_wait_event, GetReadWaitEvent);
    BIND(receive_packet, ReceivePacket);
    BIND(release_packet, ReleaseReceivePacket);
    BIND(allocate_packet, AllocateSendPacket);
    BIND(send_packet, SendPacket);
#undef BIND
    {
        FARPROC del_drv = GetProcAddress(win->library, "WintunDeleteDriver");
        if (del_drv)
            memcpy(&win->delete_driver, &del_drv, sizeof(del_drv));
        FARPROC set_log = GetProcAddress(win->library, "WintunSetLogger");
        if (set_log)
            memcpy(&win->set_logger, &set_log, sizeof(set_log));
    }
    return ERROR_SUCCESS;
}

static int win_has_local_shared_routes(const fp_sdwan *state) {
    if (!state)
        return 0;
    for (unsigned i = 0; i < state->route_count; ++i)
        if (state->routes[i].owner == FP_SDWAN_LOCAL && state->routes[i].network != state->address)
            return 1;
    return 0;
}

static int win_proxy_enabled(void) {
    const char *env = getenv("FASTP2P_SDWAN_WIN_PROXY");
    if (env && (!strcmp(env, "0") || !strcmp(env, "false") || !strcmp(env, "FALSE")))
        return 0;
    return 1;
}

static void win_sync_proxy_state(fp_sdwan *state) {
    if (!state || !state->windows)
        return;
    fp_sdwan_windows *win = state->windows;
    int has_local = win_has_local_shared_routes(state);
    int want_proxy = has_local && win_proxy_enabled();
    if (want_proxy) {
        if (!win->proxy) {
            char err[128] = "";
            win->proxy = fp_sdwan_win_proxy_start(state->address, state->subnet, state->subnet_bits,
                                                  state->wakeup, state->wakeup_user,
                                                  err, sizeof(err));
            if (!win->proxy && !state->nat_warning[0])
                snprintf(state->nat_warning, sizeof(state->nat_warning),
                         "SD-WAN Windows subnet proxy unavailable: %s",
                         err[0] ? err : "init failed");
        } else {
            fp_sdwan_win_proxy_set_wakeup(win->proxy, state->wakeup, state->wakeup_user);
        }
        state->nat_backend = win->proxy ? 1 : 0;
    } else {
        if (win->proxy) {
            fp_sdwan_win_proxy_stop(win->proxy);
            win->proxy = NULL;
        }
        state->nat_backend = 0;
        if (has_local && win->forwarding_enabled && !state->nat_warning[0])
            snprintf(state->nat_warning, sizeof(state->nat_warning),
                     "SD-WAN LocalRoutes on Windows requires host LAN forwarding or NAT to reach LAN hosts");
    }
}

static MIB_UNICASTIPADDRESS_ROW address_row(const fp_sdwan *state) {
    MIB_UNICASTIPADDRESS_ROW row;
    InitializeUnicastIpAddressEntry(&row);
    row.InterfaceLuid = state->windows->luid;
    row.Address.Ipv4.sin_family = AF_INET;
    row.Address.Ipv4.sin_addr.s_addr = htonl(state->address);
    row.OnLinkPrefixLength = 32;
    row.DadState = IpDadStatePreferred;
    return row;
}

static MIB_IPFORWARD_ROW2 route_row(const fp_sdwan *state, const fp_sdwan_route *route) {
    MIB_IPFORWARD_ROW2 row;
    InitializeIpForwardEntry(&row);
    row.InterfaceLuid = state->windows->luid;
    row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
    row.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr = htonl(route->network);
    row.DestinationPrefix.PrefixLength = (UINT8)route->bits;
    row.NextHop.Ipv4.sin_family = AF_INET;
    row.NextHop.Ipv4.sin_addr.s_addr = INADDR_ANY;
    row.Metric = route->shared ? FP_SDWAN_SHARED_METRIC_WIN : 0;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    return row;
}

static DWORD configure_link(fp_sdwan *state) {
    MIB_IPINTERFACE_ROW row;
    InitializeIpInterfaceEntry(&row);
    row.Family = AF_INET;
    row.InterfaceLuid = state->windows->luid;
    DWORD error = GetIpInterfaceEntry(&row);
    for (unsigned i = 0; i < 20 && (error == ERROR_NOT_FOUND || error == ERROR_FILE_NOT_FOUND); ++i) {
        Sleep(50);
        error = GetIpInterfaceEntry(&row);
    }
    if (error)
        return error;
    row.NlMtu = FP_SDWAN_MTU;
    int want_fwd = !win_proxy_enabled() && win_has_local_shared_routes(state);
    row.ForwardingEnabled = want_fwd ? TRUE : FALSE;
    state->windows->forwarding_enabled = want_fwd;
    row.SitePrefixLength = 0;
    row.UseAutomaticMetric = TRUE;
    row.Metric = 0;
    return SetIpInterfaceEntry(&row);
}

typedef struct fp_win_dns_interface_settings {
    ULONG Version;
    ULONG64 Flags;
    PWSTR Domain;
    PWSTR NameServer;
    PWSTR SearchList;
    ULONG RegistrationEnabled;
    ULONG RegisterAdapterName;
    ULONG EnableLLMNR;
    ULONG QueryAdapterName;
    PWSTR ProfileNameServer;
} fp_win_dns_interface_settings;

typedef DWORD(WINAPI *fp_set_iface_dns_fn)(GUID, const fp_win_dns_interface_settings *);
typedef BOOL(WINAPI *fp_dns_flush_fn)(void);

static DWORD win_set_interface_dns(GUID guid, const WCHAR *nameserver) {
    int loaded = 0;
    HMODULE iphlp = GetModuleHandleW(L"iphlpapi.dll");
    if (!iphlp) {
        iphlp = LoadLibraryExW(L"iphlpapi.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
        loaded = iphlp != NULL;
    }
    if (!iphlp)
        return ERROR_MOD_NOT_FOUND;
    FARPROC proc = GetProcAddress(iphlp, "SetInterfaceDnsSettings");
    DWORD err = ERROR_PROC_NOT_FOUND;
    if (proc) {
        fp_set_iface_dns_fn fn;
        memcpy(&fn, &proc, sizeof(proc));
        fp_win_dns_interface_settings cfg = {0};
        cfg.Version = 1;
        cfg.Flags = 1ULL;
        cfg.NameServer = (PWSTR)(nameserver ? nameserver : L"");
        err = fn(guid, &cfg);
    }
    if (loaded)
        FreeLibrary(iphlp);
    return err;
}

static void win_flush_dns_cache(void) {
    HMODULE dnsapi = LoadLibraryExW(L"dnsapi.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!dnsapi)
        return;
    FARPROC proc = GetProcAddress(dnsapi, "DnsFlushResolverCache");
    if (proc) {
        fp_dns_flush_fn fn;
        memcpy(&fn, &proc, sizeof(proc));
        (void)fn();
    }
    FreeLibrary(dnsapi);
}

static void win_set_interface_metric(NET_LUID luid, int prioritize) {
    MIB_IPINTERFACE_ROW row;
    InitializeIpInterfaceEntry(&row);
    row.Family = AF_INET;
    row.InterfaceLuid = luid;
    if (GetIpInterfaceEntry(&row) != NO_ERROR)
        return;
    row.SitePrefixLength = 0;
    if (prioritize) {
        row.UseAutomaticMetric = FALSE;
        row.Metric = 5;
    } else {
        row.UseAutomaticMetric = TRUE;
        row.Metric = 0;
    }
    (void)SetIpInterfaceEntry(&row);
}

static int win_ip_is_local_self(const fp_sdwan *state) {
    if (!state || !state->windows || !state->dns)
        return 0;
    PMIB_UNICASTIPADDRESS_TABLE table = NULL;
    if (GetUnicastIpAddressTable(AF_INET, &table) != NO_ERROR || !table)
        return 0;
    int found = 0;
    uint32_t target = htonl(state->dns);
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        if (table->Table[i].InterfaceLuid.Value == state->windows->luid.Value)
            continue;
        if (table->Table[i].Address.Ipv4.sin_addr.s_addr == target) {
            found = 1;
            break;
        }
    }
    FreeMibTable(table);
    return found;
}

static DWORD assign_address(fp_sdwan *state) {
    PMIB_UNICASTIPADDRESS_TABLE table;
    DWORD error = GetUnicastIpAddressTable(AF_INET, &table);
    if (error)
        return error;
    MIB_UNICASTIPADDRESS_ROW address = address_row(state);
    int already_ours = 0;
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        if (table->Table[i].Address.Ipv4.sin_addr.s_addr == address.Address.Ipv4.sin_addr.s_addr) {
            if (table->Table[i].InterfaceLuid.Value == state->windows->luid.Value)
                already_ours = 1;
            else
                error = ERROR_OBJECT_ALREADY_EXISTS;
            break;
        }
    }
    FreeMibTable(table);
    if (already_ours)
        return NO_ERROR;
    return error ? error : CreateUnicastIpAddressEntry(&address);
}

static DWORD add_routes(fp_sdwan *state) {
    PMIB_IPFORWARD_TABLE2 table;
    DWORD error = GetIpForwardTable2(AF_INET, &table);
    if (error)
        return error;
    int dns_lpm = -1;
    if (state->dns) {
        for (unsigned i = 0; i < state->route_count; ++i) {
            uint32_t mask = state->routes[i].bits ? (UINT32_MAX << (32 - state->routes[i].bits)) : 0;
            if ((state->dns & mask) == state->routes[i].network) {
                dns_lpm = (int)i;
                break;
            }
        }
    }
    memset(state->route_skipped, 0, sizeof(state->route_skipped));
    memset(state->route_cache_valid, 0, sizeof(state->route_cache_valid));
    for (unsigned i = 0; !error && i < state->route_count; ++i) {
        const fp_sdwan_route *route = &state->routes[i];
        if (route->owner >= 0) {
            MIB_IPFORWARD_ROW2 row = route_row(state, route);
            int skip_local = 0;
            for (ULONG j = 0; j < table->NumEntries; ++j) {
                const MIB_IPFORWARD_ROW2 *existing = &table->Table[j];
                if (existing->DestinationPrefix.PrefixLength == route->bits &&
                    existing->DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr ==
                        row.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr &&
                    existing->InterfaceLuid.Value != row.InterfaceLuid.Value) {
                    if (existing->Protocol == MIB_IPPROTO_LOCAL || existing->Loopback) {
                        skip_local = 1;
                    } else if (!route->shared) {
                        error = ERROR_OBJECT_ALREADY_EXISTS;
                        break;
                    }
                }
            }
            if (!error && skip_local) {
                if (i < FP_SDWAN_MAX_ROUTES)
                    state->route_skipped[i] = 1;
                if ((int)i == dns_lpm)
                    state->dns_skipped_local = 1;
                snprintf(state->nat_warning, sizeof(state->nat_warning),
                         "SD-WAN skipped peer route %u.%u.%u.%u/%u (already on local LAN)",
                         (unsigned)(route->network >> 24), (unsigned)((route->network >> 16) & 255),
                         (unsigned)((route->network >> 8) & 255), (unsigned)(route->network & 255),
                         route->bits);
            } else if (!error && i < FP_SDWAN_MAX_ROUTES && state->route_lan_bypass[i]) {
                state->windows->route_installed[i] = 0;
            } else if (!error) {
                error = CreateIpForwardEntry2(&row);
                if (error == ERROR_OBJECT_ALREADY_EXISTS)
                    error = NO_ERROR;
                if (!error)
                    state->windows->route_installed[i] = 1;
            }
        }
    }
    FreeMibTable(table);
    return error;
}

static const char *failure(fp_sdwan *state, const char *action, DWORD code) {
    char detail[128];
    wintun_read_log(detail, sizeof(detail));
    fp_sdwan_stop(state);
    if (detail[0])
        snprintf(state->error, sizeof(state->error), "SD-WAN %s (Windows error %lu: %s)",
                 action, (unsigned long)code, detail);
    else
        snprintf(state->error, sizeof(state->error), "SD-WAN %s (Windows error %lu)",
                 action, (unsigned long)code);
    return state->error;
}

static int wintun_exists_error(DWORD err) {
    return err == ERROR_ALREADY_EXISTS ||
           err == ERROR_OBJECT_ALREADY_EXISTS ||
           err == ERROR_DUP_NAME;
}

static void purge_reused_adapter_ip_state(NET_LUID luid, uint32_t keep_address) {
    PMIB_IPFORWARD_TABLE2 routes = NULL;
    if (GetIpForwardTable2(AF_INET, &routes) == NO_ERROR && routes) {
        for (ULONG i = 0; i < routes->NumEntries; ++i) {
            if (routes->Table[i].InterfaceLuid.Value == luid.Value &&
                routes->Table[i].Protocol == MIB_IPPROTO_NETMGMT)
                (void)DeleteIpForwardEntry2(&routes->Table[i]);
        }
        FreeMibTable(routes);
    }
    PMIB_UNICASTIPADDRESS_TABLE addrs = NULL;
    if (GetUnicastIpAddressTable(AF_INET, &addrs) == NO_ERROR && addrs) {
        uint32_t keep_be = htonl(keep_address);
        for (ULONG i = 0; i < addrs->NumEntries; ++i) {
            if (addrs->Table[i].InterfaceLuid.Value == luid.Value &&
                addrs->Table[i].Address.Ipv4.sin_addr.s_addr != keep_be)
                (void)DeleteUnicastIpAddressEntry(&addrs->Table[i]);
        }
        FreeMibTable(addrs);
    }
}

static DWORD acquire_wintun_adapter(fp_sdwan_windows *win, const GUID *adapter_id,
                                    int *reused_out, int *fallback_guid_out) {
    if (reused_out)
        *reused_out = 0;
    ULONGLONG t0 = GetTickCount64();
    win->adapter = win->create_adapter(L"fastp2p0", L"FastP2P", adapter_id);
    if (win->adapter)
        return ERROR_SUCCESS;
    DWORD err = GetLastError();
    if (err == ERROR_FILE_NOT_FOUND) {
        if (win->open_adapter) {
            WINTUN_ADAPTER_HANDLE existing = win->open_adapter(L"fastp2p0");
            if (existing) {
                WINTUN_SESSION_HANDLE session = win->start_session(existing, WINTUN_RING_CAPACITY);
                if (session) {
                    win->adapter = existing;
                    win->session = session;
                    if (reused_out)
                        *reused_out = 1;
                    return ERROR_SUCCESS;
                }
                win->close_adapter(existing);
            }
        }
        if (win->delete_driver)
            (void)win->delete_driver();
        if (fallback_guid_out)
            *fallback_guid_out = 1;
        if (GetTickCount64() - t0 < 4000ull) {
            Sleep(120);
            win->adapter = win->create_adapter(L"fastp2p0", L"FastP2P", NULL);
            if (win->adapter)
                return ERROR_SUCCESS;
            err = GetLastError();
        }
        return err ? err : ERROR_FILE_NOT_FOUND;
    }
    if (!wintun_exists_error(err))
        return err ? err : ERROR_GEN_FAILURE;
    int last_closed_stale = 0;
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        last_closed_stale = 0;
        if (win->open_adapter) {
            WINTUN_ADAPTER_HANDLE existing = win->open_adapter(L"fastp2p0");
            if (existing) {
                WINTUN_SESSION_HANDLE session = win->start_session(existing, WINTUN_RING_CAPACITY);
                if (session) {
                    win->adapter = existing;
                    win->session = session;
                    if (reused_out)
                        *reused_out = 1;
                    return ERROR_SUCCESS;
                }
                win->close_adapter(existing);
                last_closed_stale = 1;
            }
        }
        if (attempt > 0 || last_closed_stale)
            Sleep(120);
        win->adapter = win->create_adapter(L"fastp2p0", L"FastP2P", adapter_id);
        if (win->adapter)
            return ERROR_SUCCESS;
        err = GetLastError();
        if (!wintun_exists_error(err))
            return err ? err : ERROR_GEN_FAILURE;
    }
    if (!last_closed_stale) {
        win->adapter = win->create_adapter(L"fastp2p0", L"FastP2P", NULL);
        if (win->adapter)
            return ERROR_SUCCESS;
        err = GetLastError();
    }
    return err ? err : ERROR_ALREADY_EXISTS;
}

const char *fp_sdwan_start(fp_sdwan *state) {
    state->error[0] = '\0';
    state->nat_warning[0] = '\0';
    state->permanent_error = 0;
    state->dns_applied = 0;
    state->dns_backend = 0;
    state->dns_down_at = 0;
    state->dns_retry_at = 0;
    if (state->dns)
        state->dns_skipped_local = 0;
    if (state->windows)
        return "SD-WAN Wintun is already active";
    const char *unsupported = fp_sdwan_check();
    if (unsupported) {
        state->permanent_error = 1;
        return unsupported;
    }
    fp_sdwan_windows *win = calloc(1, sizeof(*win));
    if (!win)
        return "SD-WAN cannot allocate the Windows adapter state";
    InitializeSRWLock(&win->wakeup_lock);
    state->windows = win;
    DWORD error = load_driver(win);
    if (error) {
        state->permanent_error = 1;
        return failure(state, "cannot load the bundled Wintun DLL", error);
    }
    wintun_clear_log();
    if (win->set_logger)
        win->set_logger(wintun_logger_cb);
    static const GUID adapter_id = {0x2e865e8a, 0xe84b, 0x4c4b,
                                    {0x8c, 0xe5, 0x2a, 0x0f, 0x78, 0xe9, 0xbf, 0x31}};
    int reused = 0;
    int fallback_guid = state->wintun_fallback_guid;
    error = acquire_wintun_adapter(win, fallback_guid ? NULL : &adapter_id, &reused, &fallback_guid);
    state->wintun_fallback_guid = fallback_guid;
    if (error) {
        if (error == ERROR_ACCESS_DENIED)
            state->permanent_error = 1;
        return failure(state, "cannot create the Wintun adapter", error);
    }
    win->get_luid(win->adapter, &win->luid);
    if (ConvertInterfaceLuidToGuid(&win->luid, &win->guid) != NO_ERROR)
        win->guid = adapter_id;
    {
        WCHAR alias[IF_MAX_STRING_SIZE + 1];
        if (ConvertInterfaceLuidToAlias(&win->luid, alias, ARRAYSIZE(alias)) != NO_ERROR ||
            WideCharToMultiByte(CP_UTF8, 0, alias, -1, state->ifname,
                                (int)sizeof(state->ifname), NULL, NULL) <= 0)
            snprintf(state->ifname, sizeof(state->ifname), "%s", "fastp2p0");
    }
    if (reused)
        purge_reused_adapter_ip_state(win->luid, state->address);
    if (!win->session) {
        win->session = win->start_session(win->adapter, WINTUN_RING_CAPACITY);
        if (!win->session)
            return failure(state, "cannot start the Wintun packet session", GetLastError());
    }
    error = configure_link(state);
    if (error)
        return failure(state, "cannot configure the Wintun interface", error);
    (void)win_set_interface_dns(win->guid, L"");
    error = assign_address(state);
    if (error == ERROR_OBJECT_ALREADY_EXISTS) {
        state->permanent_error = 1;
        return failure(state, "virtual IPv4 address is already in use", error);
    }
    if (error)
        return failure(state, "cannot assign the virtual IPv4 address", error);
    win->address_installed = 1;
    error = add_routes(state);
    if (error == ERROR_OBJECT_ALREADY_EXISTS) {
        state->permanent_error = 1;
        return failure(state, "route conflicts with an existing Windows route", error);
    }
    if (error)
        return failure(state, "cannot install the Windows routes", error);
    win->wakeup = state->wakeup;
    win->wakeup_user = state->wakeup_user;
    win_sync_proxy_state(state);
    win->read_event = win->get_read_wait_event ? win->get_read_wait_event(win->session) : NULL;
    if (win->read_event && state->wakeup) {
        win->stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
        win->armed_event = CreateEventW(NULL, FALSE, TRUE, NULL);
        if (win->stop_event && win->armed_event)
            win->wait_thread = (HANDLE)_beginthreadex(NULL, 0, wintun_wait_worker, win, 0, NULL);
    }
    return NULL;
}

void fp_sdwan_attach_wakeup(fp_sdwan *state, void (*wakeup)(void *user), void *wakeup_user) {
    if (!state || !state->windows)
        return;
    fp_sdwan_windows *win = state->windows;
    state->wakeup = wakeup;
    state->wakeup_user = wakeup_user;
    AcquireSRWLockExclusive(&win->wakeup_lock);
    win->wakeup = wakeup;
    win->wakeup_user = wakeup_user;
    ReleaseSRWLockExclusive(&win->wakeup_lock);
    if (win->proxy)
        fp_sdwan_win_proxy_set_wakeup(win->proxy, wakeup, wakeup_user);
    if (!win->wait_thread && win->read_event && wakeup) {
        if (!win->stop_event)
            win->stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!win->armed_event)
            win->armed_event = CreateEventW(NULL, FALSE, TRUE, NULL);
        if (win->stop_event && win->armed_event)
            win->wait_thread = (HANDLE)_beginthreadex(NULL, 0, wintun_wait_worker, win, 0, NULL);
    }
}

int fp_sdwan_reconfigure_inplace(fp_sdwan *old_state, fp_sdwan *new_state, const char **error_out) {
    if (error_out)
        *error_out = NULL;
    if (!old_state || !new_state || !fp_sdwan_active(old_state))
        return 0;
    if (old_state->address != new_state->address ||
        old_state->subnet != new_state->subnet ||
        old_state->subnet_bits != new_state->subnet_bits)
        return 0;
    fp_sdwan_windows *win = old_state->windows;
    if (!win || !win->adapter || !win->session)
        return 0;

    PMIB_IPFORWARD_TABLE2 table = NULL;
    DWORD error = GetIpForwardTable2(AF_INET, &table);
    if (error || !table) {
        snprintf(new_state->error, sizeof(new_state->error),
                 "SD-WAN cannot read Windows routes (Windows error %lu)", (unsigned long)error);
        if (error_out)
            *error_out = new_state->error;
        return 1;
    }

    int dns_lpm = -1;
    if (new_state->dns) {
        for (unsigned i = 0; i < new_state->route_count; ++i) {
            uint32_t mask = new_state->routes[i].bits ? (UINT32_MAX << (32 - new_state->routes[i].bits)) : 0;
            if ((new_state->dns & mask) == new_state->routes[i].network) {
                dns_lpm = (int)i;
                break;
            }
        }
    }

    unsigned char skip_local[FP_SDWAN_MAX_ROUTES] = {0};
    unsigned char already_on_win[FP_SDWAN_MAX_ROUTES] = {0};
    for (unsigned i = 0; i < new_state->route_count && i < FP_SDWAN_MAX_ROUTES; ++i) {
        const fp_sdwan_route *nr = &new_state->routes[i];
        if (nr->owner < 0)
            continue;
        for (unsigned k = 0; k < old_state->route_count && k < FP_SDWAN_MAX_ROUTES; ++k) {
            if (win->route_installed[k] && old_state->routes[k].owner >= 0 &&
                !new_state->route_lan_bypass[i] &&
                old_state->routes[k].shared == nr->shared &&
                old_state->routes[k].network == nr->network &&
                old_state->routes[k].bits == nr->bits) {
                already_on_win[i] = 1;
                break;
            }
        }
        if (already_on_win[i])
            continue;
        uint32_t net_be = htonl(nr->network);
        for (ULONG j = 0; j < table->NumEntries; ++j) {
            const MIB_IPFORWARD_ROW2 *existing = &table->Table[j];
            if (existing->DestinationPrefix.PrefixLength == nr->bits &&
                existing->DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr == net_be &&
                existing->InterfaceLuid.Value != win->luid.Value) {
                if (existing->Protocol == MIB_IPPROTO_LOCAL || existing->Loopback) {
                    skip_local[i] = 1;
                } else if (!nr->shared) {
                    FreeMibTable(table);
                    new_state->permanent_error = 1;
                    snprintf(new_state->error, sizeof(new_state->error),
                             "SD-WAN route conflicts with an existing Windows route (Windows error %lu)",
                             (unsigned long)ERROR_OBJECT_ALREADY_EXISTS);
                    if (error_out)
                        *error_out = new_state->error;
                    return 1;
                }
            }
        }
    }
    FreeMibTable(table);

    for (unsigned k = 0; k < old_state->route_count && k < FP_SDWAN_MAX_ROUTES; ++k) {
        if (!win->route_installed[k] || old_state->routes[k].owner < 0)
            continue;
        int keep = 0;
        for (unsigned i = 0; i < new_state->route_count && i < FP_SDWAN_MAX_ROUTES; ++i) {
            if (new_state->routes[i].owner >= 0 &&
                !new_state->route_lan_bypass[i] &&
                new_state->routes[i].shared == old_state->routes[k].shared &&
                new_state->routes[i].network == old_state->routes[k].network &&
                new_state->routes[i].bits == old_state->routes[k].bits) {
                keep = 1;
                break;
            }
        }
        if (!keep) {
            MIB_IPFORWARD_ROW2 del_row = route_row(old_state, &old_state->routes[k]);
            (void)DeleteIpForwardEntry2(&del_row);
            win->route_installed[k] = 0;
        }
    }

    int dns_changed = (old_state->dns != new_state->dns) ||
                      (old_state->ignore_dns != new_state->ignore_dns);
    if (dns_changed && old_state->dns_applied)
        (void)fp_sdwan_set_dns(old_state, 0);

    old_state->windows = NULL;
    new_state->windows = win;
    AcquireSRWLockExclusive(&win->wakeup_lock);
    win->wakeup = new_state->wakeup;
    win->wakeup_user = new_state->wakeup_user;
    ReleaseSRWLockExclusive(&win->wakeup_lock);
    if (old_state->ifname[0] && !new_state->ifname[0])
        snprintf(new_state->ifname, sizeof(new_state->ifname), "%s", old_state->ifname);
    new_state->rx_from_peer = old_state->rx_from_peer;
    new_state->rx_packets = old_state->rx_packets;
    new_state->tx_packets = old_state->tx_packets;
    if (!dns_changed) {
        new_state->dns_applied = old_state->dns_applied;
        new_state->dns_backend = old_state->dns_backend;
        new_state->dns_skipped_local = old_state->dns_skipped_local;
    }

    memset(new_state->route_skipped, 0, sizeof(new_state->route_skipped));
    memset(new_state->route_cache_valid, 0, sizeof(new_state->route_cache_valid));
    unsigned char next_installed[FP_SDWAN_MAX_ROUTES] = {0};
    for (unsigned i = 0; i < new_state->route_count && i < FP_SDWAN_MAX_ROUTES; ++i) {
        const fp_sdwan_route *nr = &new_state->routes[i];
        if (nr->owner < 0)
            continue;
        if (already_on_win[i]) {
            next_installed[i] = 1;
            continue;
        }
        if (skip_local[i]) {
            new_state->route_skipped[i] = 1;
            if ((int)i == dns_lpm)
                new_state->dns_skipped_local = 1;
            snprintf(new_state->nat_warning, sizeof(new_state->nat_warning),
                     "SD-WAN skipped peer route %u.%u.%u.%u/%u (already on local LAN)",
                     (unsigned)(nr->network >> 24), (unsigned)((nr->network >> 16) & 255),
                     (unsigned)((nr->network >> 8) & 255), (unsigned)(nr->network & 255),
                     nr->bits);
            continue;
        }
        if (new_state->route_lan_bypass[i])
            continue;
        MIB_IPFORWARD_ROW2 add_row = route_row(new_state, nr);
        DWORD rc = CreateIpForwardEntry2(&add_row);
        if (rc == NO_ERROR || rc == ERROR_OBJECT_ALREADY_EXISTS) {
            next_installed[i] = 1;
        } else {
            snprintf(new_state->nat_warning, sizeof(new_state->nat_warning),
                     "SD-WAN failed to add peer route %u.%u.%u.%u/%u (Windows error %lu)",
                     (unsigned)(nr->network >> 24), (unsigned)((nr->network >> 16) & 255),
                     (unsigned)((nr->network >> 8) & 255), (unsigned)(nr->network & 255),
                     nr->bits, (unsigned long)rc);
        }
    }
    memcpy(win->route_installed, next_installed, sizeof(win->route_installed));

    int want_fwd = !win_proxy_enabled() && win_has_local_shared_routes(new_state);
    if (want_fwd != win->forwarding_enabled)
        (void)configure_link(new_state);
    win_sync_proxy_state(new_state);
    return 1;
}

int fp_sdwan_set_dns(fp_sdwan *state, int enable) {
    if (!state)
        return -1;
    if (!enable) {
        if (state->windows) {
            (void)win_set_interface_dns(state->windows->guid, L"");
            if (state->dns_applied) {
                win_set_interface_metric(state->windows->luid, 0);
                win_flush_dns_cache();
            }
        }
        state->dns_applied = 0;
        state->dns_backend = 0;
        return 0;
    }
    if (!fp_sdwan_active(state) || !state->dns || state->ignore_dns || state->dns_skipped_local)
        return 0;
    if (state->dns_applied)
        return 1;
    if (win_ip_is_local_self(state)) {
        state->dns_skipped_local = 1;
        return 0;
    }
    WCHAR ns[16];
    if (swprintf(ns, 16, L"%u.%u.%u.%u", (unsigned)(state->dns >> 24),
                 (unsigned)((state->dns >> 16) & 255), (unsigned)((state->dns >> 8) & 255),
                 (unsigned)(state->dns & 255)) < 0)
        return -1;
    if (win_set_interface_dns(state->windows->guid, ns) != NO_ERROR)
        return -1;
    win_set_interface_metric(state->windows->luid, 1);
    win_flush_dns_cache();
    state->dns_backend = 1;
    state->dns_applied = 1;
    return 1;
}

void fp_sdwan_stop(fp_sdwan *state) {
    if (!state)
        return;
    fp_sdwan_windows *win = state->windows;
    if (!win)
        return;
    (void)fp_sdwan_set_dns(state, 0);
    if (win->proxy) {
        fp_sdwan_win_proxy_stop(win->proxy);
        win->proxy = NULL;
    }
    if (win->stop_event)
        SetEvent(win->stop_event);
    if (win->wait_thread) {
        WaitForSingleObject(win->wait_thread, INFINITE);
        CloseHandle(win->wait_thread);
        win->wait_thread = NULL;
    }
    if (win->armed_event) {
        CloseHandle(win->armed_event);
        win->armed_event = NULL;
    }
    if (win->stop_event) {
        CloseHandle(win->stop_event);
        win->stop_event = NULL;
    }
    win->read_event = NULL;
    for (unsigned i = 0; i < state->route_count && i < FP_SDWAN_MAX_ROUTES; ++i) {
        if (!win->route_installed[i] || state->routes[i].owner < 0)
            continue;
        MIB_IPFORWARD_ROW2 row = route_row(state, &state->routes[i]);
        (void)DeleteIpForwardEntry2(&row);
    }
    if (win->address_installed) {
        MIB_UNICASTIPADDRESS_ROW row = address_row(state);
        (void)DeleteUnicastIpAddressEntry(&row);
    }
    if (win->session)
        win->end_session(win->session);
    if (win->adapter)
        win->close_adapter(win->adapter);
    if (win->set_logger)
        win->set_logger(NULL);
    if (win->library)
        FreeLibrary(win->library);
    free(win);
    state->windows = NULL;
}

int fp_sdwan_read(fp_sdwan *state, uint8_t packet[FP_SDWAN_MTU]) {
    fp_sdwan_windows *win = state->windows;
    if (!win || !win->session)
        return -1;
    if (win->proxy) {
        int plen = fp_sdwan_win_proxy_pop_rx(win->proxy, packet);
        if (plen > 0)
            return plen;
    }
    for (;;) {
        DWORD size = 0;
        BYTE *data = win->receive_packet(win->session, &size);
        if (!data) {
            DWORD err = GetLastError();
            if (err == ERROR_NO_MORE_ITEMS) {
                if (win->armed_event)
                    SetEvent(win->armed_event);
                if (win->proxy) {
                    int plen = fp_sdwan_win_proxy_pop_rx(win->proxy, packet);
                    if (plen > 0)
                        return plen;
                }
                errno = EAGAIN;
            } else {
                errno = EIO;
            }
            return -1;
        }
        if (size >= 20 && size <= FP_SDWAN_MTU) {
            memcpy(packet, data, size);
            win->release_packet(win->session, data);
            if (win->proxy) {
                int ob = fp_sdwan_win_proxy_outbound_tcp(win->proxy, packet, (size_t)size);
                if (ob == 0)
                    continue;
            }
            return (int)size;
        }
        ++state->drop_parse;
        win->release_packet(win->session, data);
    }
}

void fp_sdwan_write(fp_sdwan *state, const uint8_t *packet, size_t length) {
    fp_sdwan_windows *win = state->windows;
    if (!win || !win->session || length < 20 || length > FP_SDWAN_MTU)
        return;
    const uint8_t *send_ptr = packet;
    uint8_t mut_pkt[FP_SDWAN_MTU];
    if (win->proxy) {
        uint32_t dst_ip = ((uint32_t)packet[16] << 24) | ((uint32_t)packet[17] << 16) |
                          ((uint32_t)packet[18] << 8) | (uint32_t)packet[19];
        if (dst_ip != state->address) {
            memcpy(mut_pkt, packet, length);
            if (fp_sdwan_win_proxy_inbound(win->proxy, mut_pkt, length) != 1)
                return;
            send_ptr = mut_pkt;
        }
    }
    BYTE *data = win->allocate_packet(win->session, (DWORD)length);
    if (data) {
        memcpy(data, send_ptr, length);
        win->send_packet(win->session, data);
    }
}

int fp_sdwan_sync_routes(fp_sdwan *state) {
    if (!state || !state->windows)
        return 0;
    fp_sdwan_windows *win = state->windows;
    PMIB_IPFORWARD_TABLE2 table = NULL;
    int table_loaded = 0;
    int changed = 0;
    for (unsigned i = 0; i < state->route_count && i < FP_SDWAN_MAX_ROUTES; ++i) {
        const fp_sdwan_route *route = &state->routes[i];
        if (route->owner < 0)
            continue;
        int want = !state->route_skipped[i] && !state->route_lan_bypass[i];
        if (!want && win->route_installed[i]) {
            MIB_IPFORWARD_ROW2 row = route_row(state, route);
            DWORD rc = DeleteIpForwardEntry2(&row);
            if (rc == NO_ERROR || rc == ERROR_NOT_FOUND) {
                win->route_installed[i] = 0;
                ++changed;
            }
        } else if (want && !win->route_installed[i]) {
            if (!table_loaded) {
                table_loaded = 1;
                if (GetIpForwardTable2(AF_INET, &table) != NO_ERROR)
                    table = NULL;
            }
            MIB_IPFORWARD_ROW2 row = route_row(state, route);
            int local_conflict = 0;
            if (table) {
                for (ULONG j = 0; j < table->NumEntries; ++j) {
                    const MIB_IPFORWARD_ROW2 *existing = &table->Table[j];
                    if (existing->DestinationPrefix.PrefixLength == route->bits &&
                        existing->DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr ==
                            row.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr &&
                        existing->InterfaceLuid.Value != win->luid.Value &&
                        (existing->Protocol == MIB_IPPROTO_LOCAL || existing->Loopback)) {
                        local_conflict = 1;
                        break;
                    }
                }
            }
            if (local_conflict) {
                if (!state->route_skipped[i]) {
                    state->route_skipped[i] = 1;
                    if (route->bits == 32u && state->subnet_bits >= 24u && state->subnet_bits <= 30u &&
                        (route->network & (~UINT32_C(0) << (32u - state->subnet_bits))) == state->subnet)
                        state->vnet_host_valid = 0;
                    memset(state->route_cache_valid, 0, sizeof(state->route_cache_valid));
                }
                continue;
            }
            DWORD rc = CreateIpForwardEntry2(&row);
            if (rc == NO_ERROR || rc == ERROR_OBJECT_ALREADY_EXISTS) {
                win->route_installed[i] = 1;
                ++changed;
            }
        }
    }
    if (table)
        FreeMibTable(table);
    return changed > 0 ? 1 : 0;
}

int fp_sdwan_pin_physical_ipv4(const fp_sdwan *state, op_socket fd, uint32_t local_ipv4) {
    if (fd == OP_INVALID_SOCKET || !local_ipv4 || (local_ipv4 >> 24) == 127u)
        return -1;
    PMIB_UNICASTIPADDRESS_TABLE table = NULL;
    if (GetUnicastIpAddressTable(AF_INET, &table) != NO_ERROR || !table)
        return -1;
    NET_IFINDEX if_index = 0;
    uint32_t want_be = htonl(local_ipv4);
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const MIB_UNICASTIPADDRESS_ROW *row = &table->Table[i];
        if (state && state->windows && row->InterfaceLuid.Value == state->windows->luid.Value)
            continue;
        if (row->InterfaceIndex == 1u)
            continue;
        if (row->Address.Ipv4.sin_addr.s_addr == want_be) {
            if_index = row->InterfaceIndex;
            if (!if_index)
                (void)ConvertInterfaceLuidToIndex(&row->InterfaceLuid, &if_index);
            break;
        }
    }
    FreeMibTable(table);
    if (!if_index)
        return -1;
    DWORD net_if = htonl((DWORD)if_index);
    if (op_setsockopt(fd, IPPROTO_IP, IP_UNICAST_IF, &net_if, (op_socklen)sizeof(net_if)) != 0)
        return -1;
    return 0;
}

int fp_sdwan_bind_physical_ipv4(const fp_sdwan *state, op_socket fd, uint32_t local_ipv4) {
    if (fp_sdwan_pin_physical_ipv4(state, fd, local_ipv4) != 0)
        return -1;
    struct sockaddr_in src = {0};
    src.sin_family = AF_INET;
    src.sin_addr.s_addr = htonl(local_ipv4);
    src.sin_port = 0;
    return op_bind(fd, (const struct sockaddr *)&src, (op_socklen)sizeof(src)) == 0 ? 0 : -1;
}
