package top.fastp2p.cclient;

import android.Manifest;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.os.Handler;
import android.net.VpnService;
import android.os.Looper;
import android.os.PowerManager;
import android.os.SystemClock;
import java.io.File;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import org.json.JSONArray;
import org.json.JSONObject;

public final class FastP2PService extends VpnService {
    static final String STOP = "top.fastp2p.cclient.STOP";
    static final String RECONFIGURE = "top.fastp2p.cclient.RECONFIGURE";
    private static final String CHANNEL = "fastp2p-connection";
    static final String UPDATE_CHANNEL = "fastp2p-update";
    static volatile boolean running;
    static volatile int state;
    static volatile String status = "未连接";
    static volatile String nodeName = "";
    static volatile String sdwanIp = "";
    static volatile int publicPort;
    static volatile boolean dnsMountedLive;
    static volatile String tunMode = "";
    static volatile boolean vpnPermissionPending;
    static volatile String lastError = "";
    static volatile long connectedAtMs;
    private static final long RECONFIGURE_DEBOUNCE_MS = 300L;
    private static final long RECOVERY_WAKELOCK_MS = 60000L;
    private static final long TUNNEL_WAKELOCK_MS = 30000L;
    private static final long ROUTE_SETTLE_MS = 1500L;
    private final AtomicBoolean stopping = new AtomicBoolean();
    private final AtomicBoolean reconfigure = new AtomicBoolean();
    private final AtomicLong reconfigureAt = new AtomicLong();
    private volatile String reconfigureReason = "";
    private final AtomicBoolean workerExiting = new AtomicBoolean();
    private static final AtomicBoolean UPDATE_IN_PROGRESS = new AtomicBoolean();
    private final Handler main = new Handler(Looper.getMainLooper());
    private final Object nativeHandleLock = new Object();
    private long activeNativeHandle;
    private final Object networkStateLock = new Object();
    private ConnectivityManager.NetworkCallback networkCallback;
    private Network lastDefaultNetwork;
    private String lastLinkSignature = "";
    private final Object wakeLockGuard = new Object();
    private PowerManager.WakeLock recoveryWakeLock;
    private boolean wakeRequested;
    private final AtomicLong routeCheckAt = new AtomicLong();
    private final AtomicLong networkGeneration = new AtomicLong();
    private final Object retrySignal = new Object();
    private Thread worker;
    private Intent pendingStartIntent;
    private boolean explicitStop;
    private volatile boolean vpnPending;
    private volatile String sdwanStatus = "";
    private static final String[] MANAGED_FIELDS = {"apps", "socks5", "sdwan"};
    private JSONObject configurationBase, managedFields;
    private JSONObject effectiveManaged;
    private String configurationToken, configurationCa, configurationSource;
    private long managedRevision, managedReloadAt, pendingRevision;
    private JSONObject pendingManaged;
    private boolean managedReady, managedRejected;

    private static JSONObject applyManaged(JSONObject base, JSONObject managed) throws Exception {
        JSONObject config = new JSONObject(base.toString());
        for (String key : MANAGED_FIELDS) {
            if (!managed.has(key)) continue;
            Object value = managed.get(key);
            if (key.equals("sdwan") && value == JSONObject.NULL) config.remove(key);
            else config.put(key, value);
        }
        return config;
    }

    private static boolean sameJson(Object a, Object b) {
        if (a == b) return true;
        if (a instanceof JSONObject && b instanceof JSONObject) {
            JSONObject left = (JSONObject)a, right = (JSONObject)b;
            if (left.length() != right.length()) return false;
            for (java.util.Iterator<String> keys = left.keys(); keys.hasNext();) {
                String key = keys.next();
                if (!right.has(key) || !sameJson(left.opt(key), right.opt(key))) return false;
            }
            return true;
        }
        if (a instanceof JSONArray && b instanceof JSONArray) {
            JSONArray left = (JSONArray)a, right = (JSONArray)b;
            if (left.length() != right.length()) return false;
            for (int i = 0; i < left.length(); ++i) {
                if (!sameJson(left.opt(i), right.opt(i))) return false;
            }
            return true;
        }
        return a != null && b != null && a.equals(b);
    }

    private static final class NoopListener {
        public void onNativeEvent(int type, int newState, int code, String id, String message) {}
    }

    // Only policy changes can bypass rebuilding the Android VPN. Native code
    // also verifies that it can transfer the existing external TUN safely.
    static boolean policyOnly(JSONObject current, JSONObject candidate) throws Exception {
        if (!sameJson(current.opt("apps"), candidate.opt("apps")) ||
                !sameJson(current.opt("socks5"), candidate.opt("socks5"))) return false;
        JSONObject a = current.optJSONObject("sdwan");
        JSONObject b = candidate.optJSONObject("sdwan");
        if (a == null || b == null) return false;
        JSONObject oldPlan = new JSONObject(a.toString());
        JSONObject newPlan = new JSONObject(b.toString());
        for (String field : new String[]{"Transport", "PreferFamily", "Relay"}) {
            oldPlan.remove(field);
            newPlan.remove(field);
        }
        return sameJson(oldPlan, newPlan);
    }

    static JSONObject mergeManaged(JSONObject effective, JSONObject pending, JSONObject patch)
            throws Exception {
        JSONObject desired = new JSONObject((pending == null ? effective : pending).toString());
        for (String key : MANAGED_FIELDS) {
            if (patch.has(key)) desired.put(key, patch.get(key));
        }
        return desired;
    }

    private void managedApplied(JSONObject desired, long revision) {
        managedFields = effectiveManaged = desired;
        managedRevision = revision;
        managedRejected = false;
        pendingManaged = null;
        pendingRevision = managedReloadAt = 0;
    }

    public int onGatewayConfig(long handle, byte[] bytes, long revision) {
        if (revision <= 0 || configurationBase == null) return -1;
        if (pendingManaged != null && revision <= pendingRevision) return 1;
        try {
            JSONObject patch = new JSONObject(new String(bytes, StandardCharsets.UTF_8));
            JSONObject desired = mergeManaged(effectiveManaged, pendingManaged, patch);
            if (sameJson(desired, managedFields) && revision == managedRevision)
                return managedRejected ? -1 : managedReady ? 0 : 1;
            JSONObject candidate = applyManaged(configurationBase, desired);
            JSONObject record = new JSONObject().put("source", configurationSource)
                    .put("revision", revision).put("fields", desired);
            JSONObject current = applyManaged(configurationBase, effectiveManaged);
            if (managedReady && sameJson(candidate.opt("sdwan"), current.opt("sdwan"))) {
                int result = NativeClient.prepareGatewayRules(handle,
                        candidate.toString().getBytes(StandardCharsets.UTF_8));
                if (result != 0) return result;
                SecretStore.saveManaged(this, record.toString());
                managedApplied(desired, revision);
                return 0;
            }
            long test = NativeClient.create(candidate.toString().getBytes(StandardCharsets.UTF_8),
                    configurationToken, configurationCa, new NoopListener());
            if (test == 0) return -1;
            NativeClient.destroy(test);
            boolean hot = managedReady && !sdwanIp.isEmpty() && policyOnly(current, candidate);
            SecretStore.saveManaged(this, record.put("fallback", effectiveManaged).toString());
            // Merge subsequent partial pushes into this validated revision.
            // Keep a fixed deadline so continuous updates cannot starve reload.
            pendingManaged = desired;
            pendingRevision = revision;
            if (managedReloadAt == 0) managedReloadAt = SystemClock.elapsedRealtime() + 1000;
            if (hot && NativeClient.updateLiveSdwan(handle, candidate.getJSONObject("sdwan")
                    .toString().getBytes(StandardCharsets.UTF_8)) == 0) {
                managedApplied(desired, revision);
                AppLog.info(this, "SD-WAN policy applied without restarting the VPN");
                return 0;
            }
            return 1;
        } catch (Exception error) {
            AppLog.warning(this, "could not save gateway configuration", null);
            return -1;
        }
    }

    private boolean rejectManaged(JSONObject record) throws Exception {
        if (managedRejected || managedRevision == 0 || !record.has("fallback"))
            return false;
        record.put("rejected", true);
        SecretStore.saveManaged(this, record.toString());
        return true;
    }
    private Notification notification(boolean ongoing) {
        Intent open = new Intent(this, InstallActivity.class).putExtra("fromNotification", true);
        Intent stop = new Intent(this, FastP2PService.class).setAction(STOP);
        Intent rootUpdates = new Intent(this, RootUpdateActivity.class);
        Intent sdwan = new Intent(this, SdwanActivity.class).putExtra("authorize", vpnPending);
        return new Notification.Builder(this, CHANNEL).setSmallIcon(R.drawable.ic_stat_fastp2p)
            .setContentTitle("FastP2P").setContentText(sdwanStatus.isEmpty() ? status : status + " · " + sdwanStatus)
            .setOngoing(ongoing)
            .setContentIntent(PendingIntent.getActivity(this, 0, open, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE))
            .addAction(new Notification.Action.Builder(null, "断开", PendingIntent.getService(this, 1, stop, PendingIntent.FLAG_IMMUTABLE)).build())
            .addAction(new Notification.Action.Builder(null, "Root 更新",
                    PendingIntent.getActivity(this, 3, rootUpdates, PendingIntent.FLAG_IMMUTABLE)).build())
            .addAction(new Notification.Action.Builder(null, vpnPending ? "授权 VPN" : "SD-WAN",
                    PendingIntent.getActivity(this, 4, sdwan, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE)).build())
            .build();
    }
    private boolean canNotify() {
        return Build.VERSION.SDK_INT < 33 || checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED;
    }
    private void notifyUpdate(String path) {
        NotificationManager manager = getSystemService(NotificationManager.class);
        if (manager == null) return;
        manager.createNotificationChannel(
            new NotificationChannel(UPDATE_CHANNEL, "fastp2p 升级", NotificationManager.IMPORTANCE_DEFAULT));
        Intent install = new Intent(this, InstallActivity.class)
                .putExtra("install", path)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        Notification notice = new Notification.Builder(this, UPDATE_CHANNEL)
            .setSmallIcon(android.R.drawable.stat_sys_download_done)
            .setContentTitle("fastp2p 有新版本")
            .setContentText("点按安装已验证的升级包")
            .setContentIntent(PendingIntent.getActivity(this, 2, install,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE))
            .setAutoCancel(true).build();
        manager.notify(2, notice);
    }
    private void updateReady(String path) {
        if (!RootUpdateInstaller.enabled(this) || !UPDATE_IN_PROGRESS.compareAndSet(false, true)) {
            notifyUpdate(path);
            return;
        }
        new Thread(() -> {
            try {
                File snapshot = RootUpdateInstaller.snapshot(this, path);
                if (!RootUpdateInstaller.install(this, snapshot)) notifyUpdate(path);
            } catch (IOException | SecurityException error) {
                AppLog.warning(this, "cannot prepare the silent update", error);
                notifyUpdate(path);
            } finally {
                UPDATE_IN_PROGRESS.set(false);
            }
        }, "fastp2p-root-update").start();
    }
    @Override public void onCreate() {
        super.onCreate();
        getSystemService(NotificationManager.class).createNotificationChannel(
            new NotificationChannel(CHANNEL, "fastp2p 连接", NotificationManager.IMPORTANCE_LOW));
    }
    private void acquireRecoveryWakeLock(long timeoutMs) {
        if (timeoutMs <= 0L) return;
        synchronized (wakeLockGuard) {
            // One bounded lease per continuous burst. Diagnostic events
            // and a busy network loop must never extend the timeout.
            if (wakeRequested || stopping.get()) return;
            try {
                if (recoveryWakeLock == null) {
                    PowerManager pm = getSystemService(PowerManager.class);
                    if (pm == null) return;
                    recoveryWakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "FastP2P:Recovery");
                    recoveryWakeLock.setReferenceCounted(false);
                }
                recoveryWakeLock.acquire(timeoutMs);
                wakeRequested = true;
            } catch (RuntimeException ignored) { }
        }
    }
    private void releaseRecoveryWakeLock() {
        synchronized (wakeLockGuard) {
            if (!wakeRequested) return;
            wakeRequested = false;
            if (recoveryWakeLock != null) {
                try {
                    if (recoveryWakeLock.isHeld()) recoveryWakeLock.release();
                } catch (RuntimeException ignored) { }
            }
        }
    }
    private static String linkSignature(LinkProperties lp) {
        if (lp == null) return "";
        String iface = lp.getInterfaceName();
        if (iface == null) iface = "";
        Set<String> items = new HashSet<>();
        for (LinkAddress la : lp.getLinkAddresses()) {
            InetAddress addr = la == null ? null : la.getAddress();
            if (addr == null || addr.isLoopbackAddress() || addr.isLinkLocalAddress()
                    || addr.isMulticastAddress() || addr.isAnyLocalAddress()) {
                continue;
            }
            if (addr instanceof Inet4Address) {
                items.add("v4:" + addr.getHostAddress() + "/" + la.getPrefixLength());
            } else if (addr instanceof Inet6Address) {
                byte[] b = addr.getAddress();
                if (b != null && b.length == 16) {
                    StringBuilder sb = new StringBuilder("v6:");
                    for (int i = 0; i < 8; ++i) {
                        int v = b[i] & 0xFF;
                        sb.append(Character.forDigit(v >>> 4, 16));
                        sb.append(Character.forDigit(v & 0x0F, 16));
                    }
                    items.add(sb.toString());
                }
            }
        }
        List<String> sorted = new ArrayList<>(items);
        Collections.sort(sorted);
        StringBuilder out = new StringBuilder(iface).append('|');
        for (int i = 0; i < sorted.size(); ++i) {
            if (i > 0) out.append(',');
            out.append(sorted.get(i));
        }
        return out.toString();
    }
    private void wakeRetry() {
        synchronized (retrySignal) { retrySignal.notifyAll(); }
    }
    private void notifyNativeNetworkChange(String reason) {
        networkGeneration.incrementAndGet();
        wakeRetry();
        routeCheckAt.set(SystemClock.elapsedRealtime() + ROUTE_SETTLE_MS);
        boolean dispatched = false;
        synchronized (nativeHandleLock) {
            if (activeNativeHandle != 0L) {
                acquireRecoveryWakeLock(RECOVERY_WAKELOCK_MS);
                NativeClient.notifyNetworkChange(activeNativeHandle);
                dispatched = true;
            }
        }
        if (dispatched) AppLog.info(this, "network change notified: " + reason);
    }
    private void registerNetworkMonitor() {
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        if (cm == null) return;
        synchronized (networkStateLock) {
            if (networkCallback != null) return;
            lastDefaultNetwork = null;
            lastLinkSignature = "";
            try {
                Network active = cm.getActiveNetwork();
                if (active != null) {
                    NetworkCapabilities caps = cm.getNetworkCapabilities(active);
                    if (caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                        lastDefaultNetwork = active;
                        lastLinkSignature = linkSignature(cm.getLinkProperties(active));
                    }
                }
            } catch (RuntimeException ignored) { }
            ConnectivityManager.NetworkCallback cb = new ConnectivityManager.NetworkCallback() {
                @Override public void onAvailable(Network network) {
                    if (network == null) return;
                    try {
                        NetworkCapabilities caps = cm.getNetworkCapabilities(network);
                        if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return;
                    } catch (RuntimeException ignored) { }
                    String sig = "";
                    try { sig = linkSignature(cm.getLinkProperties(network)); }
                    catch (RuntimeException ignored) { }
                    boolean changed;
                    synchronized (networkStateLock) {
                        changed = !network.equals(lastDefaultNetwork);
                        lastDefaultNetwork = network;
                        if (!sig.isEmpty()) lastLinkSignature = sig;
                    }
                    if (changed) notifyNativeNetworkChange("default-network-available");
                }
                @Override public void onLost(Network network) {
                    if (network == null) return;
                    boolean changed;
                    synchronized (networkStateLock) {
                        changed = network.equals(lastDefaultNetwork);
                        if (changed) {
                            lastDefaultNetwork = null;
                            lastLinkSignature = "";
                        }
                    }
                    if (changed) notifyNativeNetworkChange("default-network-lost");
                }
                @Override public void onLinkPropertiesChanged(Network network, LinkProperties lp) {
                    if (network == null || lp == null) return;
                    try {
                        NetworkCapabilities caps = cm.getNetworkCapabilities(network);
                        if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return;
                    } catch (RuntimeException ignored) { }
                    String sig = linkSignature(lp);
                    if (sig.isEmpty()) return;
                    boolean changed;
                    synchronized (networkStateLock) {
                        boolean switched = lastDefaultNetwork != null && !network.equals(lastDefaultNetwork);
                        if (switched || lastDefaultNetwork == null) lastDefaultNetwork = network;
                        changed = switched || !sig.equals(lastLinkSignature);
                        if (changed) lastLinkSignature = sig;
                    }
                    if (changed) notifyNativeNetworkChange("link-properties-changed");
                }
            };
            try {
                cm.registerDefaultNetworkCallback(cb);
                networkCallback = cb;
            } catch (RuntimeException error) {
                AppLog.warning(this, "could not register default network callback", error);
            }
        }
    }
    private void unregisterNetworkMonitor() {
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        ConnectivityManager.NetworkCallback cb;
        synchronized (networkStateLock) {
            cb = networkCallback;
            networkCallback = null;
            lastDefaultNetwork = null;
            lastLinkSignature = "";
        }
        if (cm != null && cb != null) {
            try { cm.unregisterNetworkCallback(cb); }
            catch (RuntimeException ignored) { }
        }
    }
    private void enterForeground() {
        if (Build.VERSION.SDK_INT >= 34)
            startForeground(1, notification(true), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        else
            startForeground(1, notification(true));
    }
    private String savedToken() {
        try { return SecretStore.token(this); }
        catch (Exception error) { return ""; }
    }
    private int startWorker(Intent intent) {
        String enrollment = intent == null ? null : intent.getStringExtra("token");
        final boolean migrate = intent != null && intent.getBooleanExtra("migrate", false);
        final boolean userInitiated = intent != null && intent.getBooleanExtra("userInitiated", false);
        boolean enrolled = SecretStore.enrolled(this);
        if (enrollment == null && !enrolled) {
            try {
                enterForeground();
                stopForeground(STOP_FOREGROUND_REMOVE);
            } catch (RuntimeException ignored) { }
            stopSelf();
            return START_NOT_STICKY;
        }
        if (enrollment != null && enrolled && !migrate && !enrollment.equals(savedToken())) {
            AppLog.warning(this, "ignoring unmigrated token replacement while enrolled", null);
            enrollment = null;
        }
        final String effectiveEnrollment = enrollment;
        NotificationManager manager = getSystemService(NotificationManager.class);
        if (manager != null) manager.cancel(3);
        running = true; state = 1; status = "正在连接网关";
        lastError = ""; nodeName = ""; sdwanIp = ""; publicPort = 0;
        dnsMountedLive = false; tunMode = ""; vpnPermissionPending = false; connectedAtMs = 0L;
        stopping.set(false); reconfigure.set(false); reconfigureAt.set(0L); reconfigureReason = ""; workerExiting.set(false);
        explicitStop = false;
        enterForeground();
        registerNetworkMonitor();
        acquireRecoveryWakeLock(RECOVERY_WAKELOCK_MS);
        worker = new Thread(() -> runClient(effectiveEnrollment, migrate, userInitiated), "fastp2p-owner");
        worker.start();
        return START_STICKY;
    }
    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        if (STOP.equals(action)) {
            SecretStore.preferences(this).edit().putBoolean("enabled", false).apply();
            pendingStartIntent = null;
            explicitStop = true;
            stopping.set(true);
            wakeRetry();
            if (worker == null) stopSelf();
            return START_NOT_STICKY;
        }
        if (worker != null) {
            if (RECONFIGURE.equals(action)) {
                if (explicitStop) return START_NOT_STICKY;
                if (stopping.get() || workerExiting.get()) {
                    if (pendingStartIntent == null)
                        pendingStartIntent = new Intent(this, FastP2PService.class);
                } else {
                    reconfigureReason = "reconfigure";
                    reconfigureAt.set(Math.max(1L, SystemClock.elapsedRealtime() + RECONFIGURE_DEBOUNCE_MS));
                    reconfigure.set(true);
                    wakeRetry();
                }
                return START_STICKY;
            }
            String token = intent == null ? null : intent.getStringExtra("token");
            if (token != null) {
                boolean migrate = intent.getBooleanExtra("migrate", false);
                if (SecretStore.enrolled(this) && !migrate && !token.equals(savedToken()))
                    return START_STICKY;
                pendingStartIntent = new Intent(intent);
                explicitStop = false;
                stopping.set(true);
                wakeRetry();
                return START_STICKY;
            }
            if (stopping.get() || workerExiting.get()) {
                pendingStartIntent = intent == null ? new Intent(this, FastP2PService.class) : new Intent(intent);
                explicitStop = false;
            }
            return START_STICKY;
        }
        return startWorker(intent);
    }
    private void runClient(String enrollment, boolean migrate, boolean userInitiated) {
        long handle = 0; SdwanTun tun = null; String failure = null;
        try {
            Bootstrap pending = null;
            if (enrollment != null) {
                try {
                    pending = Bootstrap.decode(this, enrollment, migrate);
                } catch (Exception error) {
                    if (!SecretStore.enrolled(this) || userInitiated) throw error;
                    AppLog.warning(this, "invalid enrollment update, keeping saved credentials", error);
                }
            }
            boolean restart;
            long dnsBackoff = 1000L;
            do {
                restart = false;
                acquireRecoveryWakeLock(RECOVERY_WAKELOCK_MS);
                String config = pending == null ? SecretStore.config(this) : pending.config;
                String token = pending == null ? SecretStore.token(this) : pending.token;
                String ca = pending == null ? SecretStore.ca(this) : pending.ca;
                JSONObject enrollmentConfig = new JSONObject(config);
                configurationBase = new JSONObject(config);
                ca = configurationBase.has("CACertBuiltin") ? null : TrustStore.resolve(this, ca);
                JSONObject localSdwan = new JSONObject(SecretStore.sdwan(this));
                if (localSdwan.length() > 0) configurationBase.put("sdwan", localSdwan);
                configurationToken = token;
                configurationCa = ca;
                String gatewayIdentity = pending == null
                        ? SecretStore.gatewayIdentity(this) : pending.fingerprint;
                configurationSource = Bootstrap.digest(gatewayIdentity + "\n" + token);
                JSONObject saved = new JSONObject(SecretStore.managed(this));
                managedFields = configurationSource.equals(saved.optString("source"))
                        ? saved.optJSONObject("fields") : null;
                managedRevision = managedFields == null ? 0 : saved.optLong("revision");
                if (managedFields == null) managedFields = new JSONObject();
                managedRejected = managedRevision != 0 && saved.optBoolean("rejected");
                effectiveManaged = managedRejected ? saved.getJSONObject("fallback") : managedFields;
                pendingManaged = null;
                pendingRevision = managedReloadAt = 0;
                managedReady = false;
                JSONObject nativeConfig = applyManaged(configurationBase, effectiveManaged)
                        .put("UpdateDir", getCacheDir().getAbsolutePath());
                JSONObject sdwan = nativeConfig.optJSONObject("sdwan");
                vpnPending = false;
                vpnPermissionPending = false;
                sdwanStatus = "";
                sdwanIp = "";
                tunMode = "";
                dnsMountedLive = false;
                handle = NativeClient.create(nativeConfig.toString().getBytes(StandardCharsets.UTF_8), token, ca, this);
                if (handle == 0 && rejectManaged(saved)) { restart = true; continue; }
                if (handle == 0 && sdwan != null && localSdwan.length() > 0 && !effectiveManaged.has("sdwan")) {
                    nativeConfig.remove("sdwan");
                    sdwan = null;
                    sdwanStatus = "SD-WAN 配置与规则冲突，已回退基础连接";
                    handle = NativeClient.create(nativeConfig.toString().getBytes(StandardCharsets.UTF_8), token, ca, this);
                }
                if (handle == 0) {
                    if (pending != null && !userInitiated && SecretStore.enrolled(this) && !stopping.get()) {
                        AppLog.warning(this, "rejected new enrollment config, keeping saved credentials", null);
                        pending = null;
                        restart = true;
                        continue;
                    }
                    throw new IllegalArgumentException("接入配置无效");
                }
                SdwanTun.Plan plan = null;
                boolean exportingSubnet = sdwan != null && sdwan.optJSONArray("LocalRoutes") != null
                        && sdwan.optJSONArray("LocalRoutes").length() > 0;
                if (sdwan != null && sdwan.length() > 0) {
                    plan = new SdwanTun.Plan(sdwan);
                    tun = SdwanTun.tryRoot(this, plan);
                    if (tun == null && !stopping.get()) {
                        vpnPending = VpnService.prepare(this) != null;
                        if (!vpnPending) {
                            try {
                                tun = SdwanTun.vpn(this, new Builder(), plan, false);
                            } catch (Exception error) {
                                AppLog.warning(this, "VPN interface unavailable", error);
                            }
                        }
                    }
                    if (tun == null || (!tun.root && exportingSubnet)) {
                        NativeClient.destroy(handle);
                        handle = 0;
                        if (tun == null) nativeConfig.remove("sdwan");
                        else {
                            JSONObject vpnConfig = new JSONObject(sdwan.toString());
                            vpnConfig.remove("LocalRoutes");
                            if (plan.dns == null) vpnConfig.remove("DNS");
                            nativeConfig.put("sdwan", vpnConfig);
                        }
                        handle = NativeClient.create(nativeConfig.toString().getBytes(StandardCharsets.UTF_8), token, ca, this);
                        if (handle == 0) throw new IllegalArgumentException("接入配置无效");
                    }
                    vpnPermissionPending = vpnPending;
                    sdwanIp = tun != null ? plan.address : "";
                    tunMode = tun != null ? (tun.root ? "Root TUN" : exportingSubnet ? "系统 VPN · 子网需 Root" : "系统 VPN")
                            : vpnPending ? "等待 VPN 授权" : "";
                    sdwanStatus = tun != null ? (tun.root ? "SD-WAN Root" : exportingSubnet
                            ? "SD-WAN 系统 VPN，发布子网需要 Root" : "SD-WAN 系统 VPN")
                            : vpnPending ? "SD-WAN 等待 VPN 授权" : "SD-WAN 网卡不可用";
                }
                if (stopping.get()) break;
                managedReady = !effectiveManaged.has("sdwan") || sdwan == null ||
                        (tun != null && (!exportingSubnet || tun.root));
                if (NativeClient.enableConfigPush(handle) != 0) throw new IllegalStateException();
                long generation = networkGeneration.get();
                int startResult = tun == null ? 0 : NativeClient.attachSdwanTun(handle, tun.device.getFd());
                if (startResult == 0) startResult = NativeClient.start(handle);
                if (startResult == NativeClient.START_WAIT_NETWORK) {
                    // No network at boot is not a rejected config. Withdraw
                    // the TUN while offline so it cannot swallow local traffic.
                    NativeClient.destroy(handle);
                    handle = 0;
                    if (tun != null) { tun.close(); tun = null; }
                    tunMode = sdwanIp = sdwanStatus = "";
                    if (pending != null && !userInitiated && SecretStore.enrolled(this)) {
                        pending = null;
                        restart = true;
                        continue;
                    }
                    state = 3;
                    status = "等待网络恢复";
                    connectedAtMs = 0;
                    releaseRecoveryWakeLock();
                    if (dnsBackoff == 1000L) main.post(() -> {
                        if (running && state == 3 && canNotify())
                            getSystemService(NotificationManager.class).notify(1, notification(true));
                    });
                    long retryAt = SystemClock.elapsedRealtime() + dnsBackoff;
                    synchronized (retrySignal) {
                        while (!stopping.get() && !reconfigure.get() && generation == networkGeneration.get()) {
                            long delay = retryAt - SystemClock.elapsedRealtime();
                            if (delay <= 0) break;
                            retrySignal.wait(delay);
                        }
                    }
                    // The next iteration reads the updated config itself.
                    reconfigure.getAndSet(false);
                    dnsBackoff = generation == networkGeneration.get() ? Math.min(32000L, dnsBackoff * 2) : 1000L;
                    restart = true;
                    continue;
                }
                if (startResult != 0) {
                    if (rejectManaged(saved)) {
                        NativeClient.destroy(handle);
                        handle = 0;
                        if (tun != null) { tun.close(); tun = null; }
                        restart = true;
                        continue;
                    }
                    if (pending != null && !userInitiated && SecretStore.enrolled(this) && !stopping.get()) {
                        AppLog.warning(this, "could not start new enrollment, keeping saved credentials", null);
                        NativeClient.destroy(handle);
                        handle = 0;
                        if (tun != null) { tun.close(); tun = null; }
                        pending = null;
                        restart = true;
                        continue;
                    }
                    throw new IllegalStateException();
                }
                dnsBackoff = 1000L;
                JSONObject network = enrollmentConfig.getJSONObject("network");
                synchronized (nativeHandleLock) { activeNativeHandle = handle; }
                int portToSave = network.optInt("PublicIPPort") == 0 ? NativeClient.publicPort(handle) : 0;
                publicPort = NativeClient.publicPort(handle);
                long deadline = SystemClock.elapsedRealtime() + 30000;
                boolean dnsMounted = false;
                long dnsTransitionSince = 0;
                long dnsRetryAfter = 0;
                long lastInfoSync = 0;
                int lastSyncedState = -1;
                while (!stopping.get()) {
                    long loopNow = SystemClock.elapsedRealtime();
                    long checkAt = routeCheckAt.get();
                    if (checkAt != 0 && loopNow >= checkAt && routeCheckAt.compareAndSet(checkAt, 0)
                            && tun != null && plan != null) {
                        SdwanTun.Plan nextPlan = new SdwanTun.Plan(sdwan);
                        if (!plan.sameNetworkPolicy(nextPlan)) {
                            AppLog.info(this, "physical network changed SD-WAN routes or DNS");
                            restart = true;
                            break;
                        }
                    }
                    long dueReconfigure = 0L;
                    boolean doReconfigure = false;
                    if (reconfigure.get()) {
                        dueReconfigure = reconfigureAt.get();
                        doReconfigure = loopNow >= dueReconfigure;
                    }
                    boolean doManagedReload = managedReloadAt != 0 && loopNow >= managedReloadAt;
                    if (doReconfigure || doManagedReload) {
                        String why = "managed-config-reload";
                        if (doReconfigure) {
                            String reason = reconfigureReason;
                            why = (reason != null && !reason.isEmpty()) ? reason : "reconfigure";
                            reconfigureReason = "";
                            if (reconfigureAt.compareAndSet(dueReconfigure, 0L)) {
                                reconfigure.set(false);
                                if (reconfigureAt.get() != 0L)
                                    reconfigure.set(true);
                            }
                        }
                        AppLog.info(this, "client restart triggered: " + why);
                        restart = true;
                        break;
                    }
                    int step = NativeClient.step(handle);
                    if (NativeClient.connecting(handle))
                        acquireRecoveryWakeLock(state == 2 ? TUNNEL_WAKELOCK_MS : RECOVERY_WAKELOCK_MS);
                    else
                        releaseRecoveryWakeLock();
                    restart = step == NativeClient.STEP_RESTART_REQUESTED;
                    if (restart)
                        AppLog.info(this, "client restart triggered: native-restart");
                    if (step != 0 && !restart) throw new IllegalStateException();
                    long syncNow = SystemClock.elapsedRealtime();
                    int curState = state;
                    if (syncNow - lastInfoSync >= 1000L || curState != lastSyncedState) {
                        lastInfoSync = syncNow;
                        lastSyncedState = curState;
                        String n = NativeClient.nodeName(handle);
                        if (n != null && !n.isEmpty()) nodeName = n;
                        int p = NativeClient.publicPort(handle);
                        if (p > 0) publicPort = p;
                    }
                    if (!restart && tun != null && plan != null && plan.dns != null
                            && (tun.root || plan.dnsRouted)) {
                        long nowMs = SystemClock.elapsedRealtime();
                        boolean wantDns = NativeClient.sdwanDnsReady(handle) == 1;
                        if (wantDns != dnsMounted) {
                            if (dnsTransitionSince == 0) {
                                dnsTransitionSince = nowMs;
                            } else if (nowMs - dnsTransitionSince >= (wantDns ? 1000L : 4000L)
                                    && nowMs >= dnsRetryAfter) {
                                dnsTransitionSince = 0;
                                boolean switched = false;
                                if (tun.root) {
                                    switched = tun.setRootDns(wantDns);
                                } else if (VpnService.prepare(this) == null) {
                                    try {
                                        SdwanTun next = SdwanTun.vpn(this, new Builder(), plan, wantDns);
                                        if (next != null) {
                                            if (NativeClient.replaceSdwanTun(handle, next.device.getFd()) == 0) {
                                                tun.close();
                                                tun = next;
                                                switched = true;
                                            } else {
                                                next.close();
                                            }
                                        }
                                    } catch (Exception error) {
                                        AppLog.warning(this, "could not update VPN DNS state", error);
                                    }
                                }
                                if (switched) {
                                    dnsMounted = wantDns;
                                    dnsMountedLive = wantDns;
                                    AppLog.info(this, wantDns ? "SD-WAN DNS mounted (" + plan.dns + ")"
                                            : "SD-WAN DNS withdrawn");
                                } else {
                                    dnsRetryAfter = nowMs + 10000L;
                                }
                            }
                        } else {
                            dnsTransitionSince = 0;
                        }
                    }
                    if (!stopping.get() && state == 2 && (pending != null || portToSave != 0)) {
                        if (portToSave != 0) network.put("PublicIPPort", portToSave);
                        if (pending != null) { pending.commit(this, enrollmentConfig.toString()); pending = null; }
                        else SecretStore.saveConfig(this, enrollmentConfig.toString());
                        portToSave = 0;
                    } else if (pending != null && SystemClock.elapsedRealtime() > deadline) {
                        if (!userInitiated && SecretStore.enrolled(this) && !stopping.get()) {
                            AppLog.warning(this, "new enrollment verification timed out, keeping saved credentials", null);
                            pending = null;
                            restart = true;
                            break;
                        }
                        throw new IllegalArgumentException("无法校验网关证书或安装 Token");
                    }
                    if (restart) break;
                }
                synchronized (nativeHandleLock) { activeNativeHandle = 0L; }
                NativeClient.destroy(handle);
                handle = 0;
                if (tun != null) { tun.close(); tun = null; }
            } while (restart && !stopping.get());
        } catch (Exception error) {
            failure = error instanceof IllegalArgumentException ? error.getMessage() : "连接或配置保存失败";
            AppLog.warning(this, "client stopped: " + failure, error);
        } finally {
            workerExiting.set(true);
            configurationBase = null;
            configurationToken = null;
            configurationCa = null;
            synchronized (nativeHandleLock) { activeNativeHandle = 0L; }
            if (handle != 0) NativeClient.destroy(handle);
            if (tun != null) tun.close();
            final String finalStatus = failure == null ? "已停止" : failure;
            final boolean failed = failure != null;
            final Thread self = Thread.currentThread();
            main.post(() -> {
                if (worker != self) return;
                worker = null;
                Intent next = pendingStartIntent;
                pendingStartIntent = null;
                reconfigureAt.set(0L);
                reconfigureReason = "";
                boolean wantReconfigure = reconfigure.getAndSet(false);
                if (next == null && wantReconfigure && !explicitStop && SecretStore.enrolled(this)) {
                    next = new Intent(this, FastP2PService.class);
                }
                if (next != null) {
                    startWorker(next);
                    return;
                }
                unregisterNetworkMonitor();
                releaseRecoveryWakeLock();
                state = 0; status = finalStatus; running = false;
                sdwanStatus = ""; vpnPending = false; vpnPermissionPending = false;
                nodeName = ""; sdwanIp = ""; publicPort = 0; dnsMountedLive = false;
                tunMode = ""; connectedAtMs = 0L;
                lastError = failed ? finalStatus : "";
                stopForeground(STOP_FOREGROUND_REMOVE);
                if (failed && canNotify()) getSystemService(NotificationManager.class).notify(3, notification(false));
                stopSelf();
            });
        }
    }
    public void onNativeEvent(int type, int newState, int code, String id, String message) {
        AppLog.info(this, "event type=" + type + " state=" + newState + " code=" + code
                + " id=" + id + " " + message);
        state = newState;
        if (newState == 2) {
            if (connectedAtMs == 0L) connectedAtMs = SystemClock.elapsedRealtime();
            lastError = "";
        } else {
            connectedAtMs = 0L;
        }
        status = newState == 2 ? "已连接" : newState == 3 ? "正在重连网关" : newState == 1 ? "正在连接网关" : "未连接";
        if (type == 1 && message != null && !message.isEmpty()) {
            lastError = message;
        }
        if (type == 0 && code == 0 && message != null && message.startsWith("update-ready:"))
            updateReady(message.substring("update-ready:".length()));
        if (type == 0) main.post(() -> { if (running && canNotify()) getSystemService(NotificationManager.class).notify(1, notification(true)); });
    }
    @Override public void onDestroy() {
        stopping.set(true);
        wakeRetry();
        unregisterNetworkMonitor();
        releaseRecoveryWakeLock();
        super.onDestroy();
    }
    @Override public void onRevoke() {
        reconfigureReason = "vpn-revoked";
        reconfigureAt.set(1L);
        reconfigure.set(true);
        wakeRetry();
    }
}
