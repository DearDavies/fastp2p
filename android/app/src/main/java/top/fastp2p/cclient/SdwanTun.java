package top.fastp2p.cclient;

import android.content.Context;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import java.io.File;
import java.io.FileDescriptor;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.json.JSONArray;
import org.json.JSONObject;

final class SdwanTun implements AutoCloseable {
    final ParcelFileDescriptor device;
    final boolean root;
    private final LocalSocket socket;
    private final Process helper;

    SdwanTun(ParcelFileDescriptor device, LocalSocket socket, Process helper) {
        this.device = device;
        this.socket = socket;
        this.helper = helper;
        this.root = helper != null;
    }

    static final class Plan {
        final String address;
        final String dns;
        final boolean dnsRouted;
        final boolean exportingSubnet;
        final List<String> routes = new ArrayList<>();
        Plan(JSONObject config) throws Exception {
            address = ipv4(config.getString("Address"));
            long selfIp = ipv4Bits(address);
            List<Long> localIps = new ArrayList<>();
            List<String> localLanPrefixes = localPhysicalPrefixes(localIps);
            List<String> localRoutes = new ArrayList<>();
            JSONArray ownNets = config.optJSONArray("LocalRoutes");
            if (ownNets != null) {
                for (int i = 0; i < ownNets.length(); ++i)
                    localRoutes.add(prefixOrIp(ownNets.getString(i)));
            }
            exportingSubnet = !localRoutes.isEmpty();
            List<String> skippedRoutes = new ArrayList<>();
            Set<String> seenRoutes = new LinkedHashSet<>();
            JSONArray peers = config.getJSONArray("Peers");
            if (peers.length() == 0 || peers.length() > 64) throw new IllegalArgumentException("对端节点数量无效");
            for (int i = 0; i < peers.length(); ++i) {
                JSONObject peer = peers.getJSONObject(i);
                String hostRoute = ipv4(peer.getString("Address")) + "/32";
                if (seenRoutes.add(hostRoute))
                    routes.add(hostRoute);
                JSONArray networks = peer.optJSONArray("Routes");
                if (networks != null) {
                    for (int j = 0; j < networks.length(); ++j) {
                        String cidr = prefixOrIp(networks.getString(j));
                        if (localLanPrefixes.contains(cidr) || isLocalHostRoute(cidr, localIps)) {
                            skippedRoutes.add(cidr);
                            continue;
                        }
                        if (seenRoutes.add(cidr))
                            routes.add(cidr);
                    }
                }
            }
            if (routes.size() > 255) throw new IllegalArgumentException("路由数量过多");
            String parsedDns = null;
            boolean routed = false;
            if (!config.optBoolean("IgnoreDNS", false) && config.has("DNS") && !config.isNull("DNS")) {
                Object rawObj = config.get("DNS");
                String rawDns = null;
                if (rawObj instanceof String) {
                    rawDns = ((String) rawObj).trim();
                } else if (rawObj instanceof JSONArray) {
                    JSONArray arr = (JSONArray) rawObj;
                    if (arr.length() > 1) throw new IllegalArgumentException("组网 DNS 仅支持单个 IPv4");
                    if (arr.length() == 1) rawDns = arr.getString(0).trim();
                } else {
                    throw new IllegalArgumentException("组网 DNS 格式无效");
                }
                if (rawDns != null && !rawDns.isEmpty()) {
                    String checked = ipv4(rawDns);
                    long dnsIp = ipv4Bits(checked);
                    boolean ownedLocally = (dnsIp == selfIp) || localIps.contains(dnsIp)
                            || bestBits(localRoutes, dnsIp) >= 0;
                    int routeBits = bestBits(routes, dnsIp);
                    int skippedBits = bestBits(skippedRoutes, dnsIp);
                    if (!ownedLocally && (skippedBits < 0 || routeBits > skippedBits)) {
                        parsedDns = checked;
                        routed = routeBits >= 0;
                    }
                }
            }
            dns = parsedDns;
            dnsRouted = routed;
        }
        boolean sameNetworkPolicy(Plan other) {
            return address.equals(other.address) && routes.equals(other.routes)
                    && exportingSubnet == other.exportingSubnet && dnsRouted == other.dnsRouted
                    && java.util.Objects.equals(dns, other.dns);
        }
    }

    static long ipv4Bits(String text) {
        String[] parts = ipv4(text).split("\\.");
        return ((Long.parseLong(parts[0]) << 24)
                | (Long.parseLong(parts[1]) << 16)
                | (Long.parseLong(parts[2]) << 8)
                | Long.parseLong(parts[3])) & 0xffffffffL;
    }

    static long prefixMask(int bits) {
        return bits <= 0 ? 0L : (0xffffffffL << (32 - bits)) & 0xffffffffL;
    }

    static boolean prefixCovers(String cidr, long ip) {
        int slash = cidr.indexOf('/');
        long net = ipv4Bits(cidr.substring(0, slash));
        int bits = Integer.parseInt(cidr.substring(slash + 1));
        long mask = prefixMask(bits);
        return (ip & mask) == (net & mask);
    }

    private static int bestBits(List<String> prefixes, long ip) {
        int best = -1;
        for (String cidr : prefixes) {
            if (prefixCovers(cidr, ip)) {
                int bits = Integer.parseInt(cidr.substring(cidr.indexOf('/') + 1));
                if (bits > best) best = bits;
            }
        }
        return best;
    }

    private static boolean isLocalHostRoute(String cidr, List<Long> localIps) {
        if (!cidr.endsWith("/32")) return false;
        long ip = ipv4Bits(cidr.substring(0, cidr.length() - 3));
        return localIps.contains(ip);
    }

    private static List<String> localPhysicalPrefixes(List<Long> localIpsOut) {
        List<String> prefixes = new ArrayList<>();
        try {
            Enumeration<NetworkInterface> ifs = NetworkInterface.getNetworkInterfaces();
            while (ifs != null && ifs.hasMoreElements()) {
                NetworkInterface nif = ifs.nextElement();
                if (!nif.isUp() || nif.isLoopback()) continue;
                String name = nif.getName();
                if (name != null && (name.startsWith("tun") || name.startsWith("ppp")
                        || name.equals("fastp2p0"))) continue;
                for (InterfaceAddress ia : nif.getInterfaceAddresses()) {
                    if (!(ia.getAddress() instanceof Inet4Address)) continue;
                    String host = ia.getAddress().getHostAddress();
                    if (host == null) continue;
                    long ip = ipv4Bits(host);
                    localIpsOut.add(ip);
                    int plen = ia.getNetworkPrefixLength();
                    if (plen >= 1 && plen <= 32) {
                        long net = ip & prefixMask(plen);
                        prefixes.add(((net >>> 24) & 255) + "." + ((net >>> 16) & 255) + "."
                                + ((net >>> 8) & 255) + "." + (net & 255) + "/" + plen);
                    }
                }
            }
        } catch (Throwable ignored) { }
        return prefixes;
    }

    static String ipv4(String text) {
        if (!text.matches("(0|[1-9][0-9]{0,2})(\\.(0|[1-9][0-9]{0,2})){3}"))
            throw new IllegalArgumentException("IPv4 地址无效");
        for (String word : text.split("\\.")) if (Integer.parseInt(word) > 255)
            throw new IllegalArgumentException("IPv4 地址无效");
        return text;
    }

    static String prefix(String text) {
        int slash = text.indexOf('/');
        if (slash < 1 || !text.substring(slash + 1).matches("[1-9]|[12][0-9]|3[0-2]"))
            throw new IllegalArgumentException("IPv4 子网前缀无效");
        ipv4(text.substring(0, slash));
        return text;
    }

    static String prefixOrIp(String text) {
        return text.indexOf('/') < 0 ? ipv4(text) + "/32" : prefix(text);
    }

    static SdwanTun vpn(VpnService service, VpnService.Builder builder, Plan plan) throws Exception {
        return vpn(service, builder, plan, false);
    }

    static SdwanTun vpn(VpnService service, VpnService.Builder builder, Plan plan, boolean withDns)
            throws Exception {
        builder.setSession("FastP2P SD-WAN").setMtu(1280)
                .addAddress(plan.address, 32).allowFamily(OsConstants.AF_INET6)
                .addDisallowedApplication(service.getPackageName());
        for (String route : plan.routes) {
            int slash = route.indexOf('/');
            builder.addRoute(route.substring(0, slash), Integer.parseInt(route.substring(slash + 1)));
        }
        if (withDns && plan.dns != null && plan.dnsRouted)
            builder.addDnsServer(plan.dns);
        ParcelFileDescriptor fd = builder.establish();
        return fd == null ? null : new SdwanTun(fd, null, null);
    }

    private static String shellWord(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
    }

    static SdwanTun tryRoot(Context context, Plan plan) {
        if (!RootUpdateInstaller.requestRoot(context) || Build.SUPPORTED_64_BIT_ABIS.length == 0)
            return null;
        String name = "fastp2p-" + UUID.randomUUID();
        String apk = shellWord(context.getApplicationInfo().sourceDir);
        String command = "CLASSPATH=" + apk + " exec /system/bin/app_process64 /system/bin "
                + RootTunBridge.class.getName() + " " + apk + " " + shellWord(Build.SUPPORTED_64_BIT_ABIS[0])
                + " " + shellWord(name) + " " + android.os.Process.myUid() + " " + shellWord(plan.address)
                + " " + shellWord(plan.dns != null ? plan.dns : "-")
                + " " + (plan.exportingSubnet ? "1" : "0");
        for (String route : plan.routes) command += " " + shellWord(route);
        Process process = null;
        LocalSocket connection = null;
        LocalServerSocket server = null;
        boolean accepted = false;
        try {
            server = new LocalServerSocket(name);
            process = new ProcessBuilder("su", "-c", command).redirectErrorStream(true)
                    .redirectInput(new File("/dev/null")).redirectOutput(new File("/dev/null")).start();
            StructPollfd ready = new StructPollfd();
            ready.fd = server.getFileDescriptor();
            ready.events = (short) OsConstants.POLLIN;
            if (Os.poll(new StructPollfd[]{ready}, 8000) != 1 || (ready.revents & OsConstants.POLLIN) == 0)
                return null;
            connection = server.accept();
            connection.setSoTimeout(15000);
            if (connection.getPeerCredentials().getUid() != 0 || connection.getInputStream().read() != 1)
                return null;
            FileDescriptor[] received = connection.getAncillaryFileDescriptors();
            if (received == null) return null;
            try {
                if (received.length != 1) return null;
                SdwanTun session = new SdwanTun(ParcelFileDescriptor.dup(received[0]), connection, process);
                accepted = true;
                return session;
            } finally {
                for (FileDescriptor fd : received) {
                    try { Os.close(fd); } catch (ErrnoException ignored) { }
                }
            }
        } catch (IOException | SecurityException | ErrnoException error) {
            android.util.Log.i("fastp2p", "Root SD-WAN unavailable, trying the platform VPN", error);
            return null;
        } finally {
            if (server != null) try { server.close(); } catch (IOException ignored) { }
            if (!accepted) closeRoot(connection, process);
        }
    }

    private static void closeRoot(LocalSocket socket, Process process) {
        if (socket != null) try { socket.close(); } catch (IOException ignored) { }
        if (process == null) return;
        try {
            if (!process.waitFor(5, TimeUnit.SECONDS)) process.destroyForcibly();
        } catch (InterruptedException error) {
            process.destroyForcibly();
            Thread.currentThread().interrupt();
        }
    }

    boolean setRootDns(boolean enable) {
        if (!root || socket == null) return false;
        try {
            socket.setSoTimeout(6000);
            socket.getOutputStream().write(enable ? 2 : 3);
            socket.getOutputStream().flush();
            return socket.getInputStream().read() == 1;
        } catch (IOException error) {
            return false;
        }
    }

    @Override public void close() {
        try { device.close(); } catch (IOException ignored) { }
        closeRoot(socket, helper);
    }
}
