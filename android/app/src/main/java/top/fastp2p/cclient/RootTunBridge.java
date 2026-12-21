package top.fastp2p.cclient;

import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.ParcelFileDescriptor;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;

public final class RootTunBridge {
    private static final String TUN = "fastp2p0";
    private static final String TABLE = "42183";
    private static final String PRIORITY = "18500";
    private static final String DNS_RULE_PRIORITY = "10500";
    private static final String DNS_CHAIN = "FASTP2P_SDWAN_DNS";
    private static final String FWD_CHAIN = "FASTP2P_SDWAN_FWD";
    private static final String NAT_CHAIN = "FASTP2P_SDWAN_NAT";
    private RootTunBridge() {}
    private static native int openTun();

    public static void main(String[] args) throws Exception {
        if (android.os.Process.myUid() != 0 || args.length < 7 || args.length > 262 ||
            !args[1].matches("arm64-v8a|x86_64") || !args[2].matches("fastp2p-[a-f0-9-]{36}") ||
            (!"0".equals(args[6]) && !"1".equals(args[6])))
            throw new IllegalArgumentException();
        int uid = Integer.parseInt(args[3]);
        if (uid < 10000) throw new IllegalArgumentException();
        String address = SdwanTun.ipv4(args[4]);
        String dns = "-".equals(args[5]) ? null : SdwanTun.ipv4(args[5]);
        boolean exportingSubnet = "1".equals(args[6]);
        String[] routes = Arrays.copyOfRange(args, 7, args.length);
        boolean dnsInTun = false;
        long dnsIp = dns == null ? 0L : SdwanTun.ipv4Bits(dns);
        for (int i = 0; i < routes.length; ++i) {
            routes[i] = SdwanTun.prefixOrIp(routes[i]);
            if (dns != null && SdwanTun.prefixCovers(routes[i], dnsIp))
                dnsInTun = true;
        }
        System.load(args[0] + "!/lib/" + args[1] + "/libfastp2p_tun_helper.so");
        try (LocalSocket app = new LocalSocket()) {
            app.connect(new LocalSocketAddress(args[2]));
            if (app.getPeerCredentials().getUid() != uid) throw new SecurityException();
            int fd = openTun();
            if (fd < 0) throw new IOException("cannot create the root TUN");
            ParcelFileDescriptor tun = ParcelFileDescriptor.adoptFd(fd);
            try {
                boolean dnsActive = false;
                disableDns(dns, TABLE);
                disableForwardingAndNat();
                for (int i = 0; i < 4 && runIp("-4", "rule", "del", "priority", PRIORITY, "lookup", TABLE); ++i) {}
                runIp("-4", "route", "flush", "table", TABLE);
                checkIp("link", "set", "dev", TUN, "mtu", "1280", "up");
                checkIp("-4", "addr", "add", address + "/32", "dev", TUN);
                checkIpBatchRoutes(routes, address, TABLE);
                checkIp("-4", "rule", "add", "priority", PRIORITY, "lookup", TABLE);
                if (exportingSubnet)
                    enableForwardingAndNat(routes);
                app.setFileDescriptorsForSend(new FileDescriptor[]{tun.getFileDescriptor()});
                app.getOutputStream().write(1);
                app.getOutputStream().flush();
                int cmd;
                while ((cmd = app.getInputStream().read()) != -1) {
                    if (cmd == 2) {
                        if (dns != null && !dnsActive)
                            dnsActive = enableDns(dns, uid, TABLE, dnsInTun);
                        app.getOutputStream().write(dnsActive ? 1 : 0);
                        app.getOutputStream().flush();
                    } else if (cmd == 3) {
                        if (dnsActive) {
                            disableDns(dns, TABLE);
                            dnsActive = false;
                        }
                        app.getOutputStream().write(1);
                        app.getOutputStream().flush();
                    }
                }
            } finally {
                try { tun.close(); } catch (IOException ignored) { }
                try { disableDns(dns, TABLE); } catch (IOException | InterruptedException ignored) { }
                try { disableForwardingAndNat(); } catch (IOException | InterruptedException ignored) { }
                try { runIp("-4", "rule", "del", "priority", PRIORITY, "lookup", TABLE); } catch (IOException | InterruptedException ignored) { }
                try { runIp("-4", "route", "flush", "table", TABLE); } catch (IOException | InterruptedException ignored) { }
            }
        }
    }

    private static boolean enableDns(String dns, int uid, String table, boolean dnsInTun)
            throws IOException, InterruptedException {
        if (dnsInTun) {
            runIp("-4", "rule", "del", "priority", DNS_RULE_PRIORITY, "to", dns + "/32", "lookup", table);
            if (!runIp("-4", "rule", "add", "priority", DNS_RULE_PRIORITY, "to", dns + "/32", "lookup", table))
                return false;
        }
        String uidStr = Integer.toString(uid);
        String target = dns + ":53";
        runIptables("-w", "2", "-t", "nat", "-N", DNS_CHAIN);
        if (!runIptables("-w", "2", "-t", "nat", "-F", DNS_CHAIN) ||
            !runIptables("-w", "2", "-t", "nat", "-A", DNS_CHAIN, "-d", "127.0.0.0/8", "-j", "RETURN") ||
            !runIptables("-w", "2", "-t", "nat", "-A", DNS_CHAIN, "-m", "owner", "--uid-owner", uidStr, "-j", "RETURN") ||
            !runIptables("-w", "2", "-t", "nat", "-A", DNS_CHAIN, "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", target) ||
            !runIptables("-w", "2", "-t", "nat", "-A", DNS_CHAIN, "-p", "tcp", "--dport", "53", "-j", "DNAT", "--to-destination", target)) {
            disableDns(dns, table);
            return false;
        }
        if (!runIptables("-w", "2", "-t", "nat", "-C", "OUTPUT", "-j", DNS_CHAIN) &&
            !runIptables("-w", "2", "-t", "nat", "-I", "OUTPUT", "1", "-j", DNS_CHAIN)) {
            disableDns(dns, table);
            return false;
        }
        return true;
    }

    private static void disableDns(String dns, String table) throws IOException, InterruptedException {
        runIptables("-w", "2", "-t", "nat", "-D", "OUTPUT", "-j", DNS_CHAIN);
        runIptables("-w", "2", "-t", "nat", "-F", DNS_CHAIN);
        runIptables("-w", "2", "-t", "nat", "-X", DNS_CHAIN);
        if (dns != null)
            runIp("-4", "rule", "del", "priority", DNS_RULE_PRIORITY, "to", dns + "/32", "lookup", table);
        runIp("-4", "rule", "del", "priority", DNS_RULE_PRIORITY, "lookup", table);
    }

    private static void checkIpBatchRoutes(String[] routes, String srcAddr, String table)
            throws IOException, InterruptedException {
        if (routes.length == 0) return;
        StringBuilder batch = new StringBuilder(routes.length * 64);
        for (String route : routes) {
            batch.append("route replace ").append(route)
                    .append(" dev ").append(TUN)
                    .append(" src ").append(srcAddr)
                    .append(" table ").append(table).append('\n');
        }
        boolean batchOk = false;
        Process p = new ProcessBuilder("/system/bin/ip", "-4", "-batch", "-")
                .redirectErrorStream(true).redirectOutput(new File("/dev/null")).start();
        try {
            p.getOutputStream().write(batch.toString().getBytes(StandardCharsets.UTF_8));
            p.getOutputStream().close();
            batchOk = p.waitFor(5, TimeUnit.SECONDS) && p.exitValue() == 0;
        } catch (IOException ignored) {
            batchOk = false;
        } finally {
            if (p.isAlive()) p.destroyForcibly();
        }
        if (!batchOk) {
            for (String route : routes)
                checkIp("-4", "route", "replace", route, "dev", TUN, "src", srcAddr, "table", table);
        }
    }

    private static boolean runIptablesRestore(String rules) throws InterruptedException {
        try {
            Process p = new ProcessBuilder("/system/bin/iptables-restore", "--noflush", "-w", "2")
                    .redirectErrorStream(true).redirectOutput(new File("/dev/null")).start();
            try {
                p.getOutputStream().write(rules.getBytes(StandardCharsets.UTF_8));
                p.getOutputStream().close();
                return p.waitFor(5, TimeUnit.SECONDS) && p.exitValue() == 0;
            } finally {
                if (p.isAlive()) p.destroyForcibly();
            }
        } catch (IOException ignored) {
            return false;
        }
    }

    private static void enableForwardingAndNat(String[] routes) throws IOException, InterruptedException {
        try (FileOutputStream out = new FileOutputStream("/proc/sys/net/ipv4/ip_forward")) {
            out.write('1');
            out.write('\n');
        } catch (IOException ignored) { }
        runIptables("-w", "2", "-N", FWD_CHAIN);
        boolean fwdOk = runIptables("-w", "2", "-F", FWD_CHAIN)
                && runIptables("-w", "2", "-A", FWD_CHAIN, "-i", TUN, "-j", "ACCEPT")
                && runIptables("-w", "2", "-A", FWD_CHAIN, "-o", TUN, "-j", "ACCEPT")
                && (runIptables("-w", "2", "-C", "FORWARD", "-j", FWD_CHAIN)
                    || runIptables("-w", "2", "-I", "FORWARD", "1", "-j", FWD_CHAIN));
        if (!fwdOk) {
            disableForwardingAndNat();
            return;
        }
        StringBuilder natBatch = new StringBuilder(routes.length * 64 + 96);
        natBatch.append("*nat\n:").append(NAT_CHAIN).append(" - [0:0]\n-F ").append(NAT_CHAIN).append('\n');
        for (int i = 0; i < routes.length; ++i) {
            natBatch.append("-A ").append(NAT_CHAIN)
                    .append(" -s ").append(routes[i])
                    .append(" ! -o ").append(TUN)
                    .append(" -j MASQUERADE\n");
        }
        natBatch.append("COMMIT\n");
        boolean natOk = runIptablesRestore(natBatch.toString());
        if (!natOk) {
            runIptables("-w", "2", "-t", "nat", "-N", NAT_CHAIN);
            natOk = runIptables("-w", "2", "-t", "nat", "-F", NAT_CHAIN);
            for (int i = 0; natOk && i < routes.length; ++i) {
                natOk = runIptables("-w", "2", "-t", "nat", "-A", NAT_CHAIN,
                        "-s", routes[i], "!", "-o", TUN, "-j", "MASQUERADE");
            }
        }
        if (natOk && !runIptables("-w", "2", "-t", "nat", "-C", "POSTROUTING", "-j", NAT_CHAIN))
            natOk = runIptables("-w", "2", "-t", "nat", "-I", "POSTROUTING", "1", "-j", NAT_CHAIN);
        if (!natOk)
            disableNat();
    }

    private static void disableNat() throws IOException, InterruptedException {
        runIptables("-w", "2", "-t", "nat", "-D", "POSTROUTING", "-j", NAT_CHAIN);
        runIptables("-w", "2", "-t", "nat", "-F", NAT_CHAIN);
        runIptables("-w", "2", "-t", "nat", "-X", NAT_CHAIN);
    }

    private static void disableForwardingAndNat() throws IOException, InterruptedException {
        disableNat();
        runIptables("-w", "2", "-D", "FORWARD", "-j", FWD_CHAIN);
        runIptables("-w", "2", "-F", FWD_CHAIN);
        runIptables("-w", "2", "-X", FWD_CHAIN);
    }

    private static void checkIp(String... args) throws IOException, InterruptedException {
        if (!runIp(args)) throw new IOException("Android IP route setup failed");
    }

    private static boolean runIp(String... args) throws IOException, InterruptedException {
        return runTool("/system/bin/ip", args);
    }

    private static boolean runIptables(String... args) throws IOException, InterruptedException {
        return runTool("/system/bin/iptables", args);
    }

    private static boolean runTool(String binary, String... args) throws IOException, InterruptedException {
        List<String> command = new ArrayList<>();
        command.add(binary);
        command.addAll(Arrays.asList(args));
        Process process = new ProcessBuilder(command).redirectErrorStream(true)
                .redirectOutput(new File("/dev/null")).start();
        try {
            return process.waitFor(5, TimeUnit.SECONDS) && process.exitValue() == 0;
        } finally {
            if (process.isAlive()) process.destroyForcibly();
        }
    }
}
