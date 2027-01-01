package top.fastp2p.cclient;

import android.app.Instrumentation;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import java.io.File;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import org.json.JSONArray;
import org.json.JSONObject;

public final class LiveInstrumentation extends Instrumentation {
    private Bundle arguments;
    @Override public void onCreate(Bundle bundle) { arguments = bundle; start(); }
    private static void require(boolean value) { if (!value) throw new AssertionError("fastp2p device validation failed"); }
    static void checkPolicyUpdates() throws Exception {
        JSONObject base = new JSONObject("{\"apps\":[],\"sdwan\":{\"Address\":\"10.3.2.2\","
                + "\"Peers\":[{\"Node\":\"peer-a\",\"Address\":\"10.3.2.3\"}],"
                + "\"Transport\":\"tcp\",\"Relay\":\"allow\"}}");
        JSONObject policy = new JSONObject(base.toString());
        policy.getJSONObject("sdwan").put("Transport", "quic").put("PreferFamily", "ipv4")
                .put("Relay", "forbid");
        require(FastP2PService.policyOnly(base, policy));
        require("tcp".equals(base.getJSONObject("sdwan").getString("Transport")));
        for (String field : new String[]{"Address", "Peers", "DNS", "LocalRoutes", "MTU", "Unknown"}) {
            JSONObject changed = new JSONObject(policy.toString());
            changed.getJSONObject("sdwan").put(field, "changed");
            require(!FastP2PService.policyOnly(base, changed));
        }
        JSONObject pending = FastP2PService.mergeManaged(base, null,
                new JSONObject().put("sdwan", JSONObject.NULL));
        JSONObject merged = FastP2PService.mergeManaged(base, pending,
                new JSONObject().put("apps", new org.json.JSONArray().put("new-rule"))
                        .put("ignored", true));
        require(merged.isNull("sdwan") && merged.getJSONArray("apps").length() == 1);
        require(!merged.has("ignored") && pending.getJSONArray("apps").length() == 0);
        require(!base.isNull("sdwan"));
        for (String field : new String[]{"apps", "socks5", "sdwan"}) {
            JSONObject changed = new JSONObject(policy.toString()).put(field, JSONObject.NULL);
            require(!FastP2PService.policyOnly(base, changed));
        }
    }
    // Opt-in local fixture. Never change the enrollment of a real installation.
    private void checkOfflineRecovery(Context context, Bundle result) throws Exception {
        require("top.fastp2p.cclient.tuning".equals(context.getPackageName()));
        JSONObject sdwan = new JSONObject("{\"Address\":\"10.3.2.2\",\"Peers\":["
                + "{\"Address\":\"10.3.2.3\",\"Routes\":[\"10.57.0.0/16\"]}]}");
        SdwanTun.Plan plan = new SdwanTun.Plan(sdwan);
        require(plan.sameNetworkPolicy(new SdwanTun.Plan(sdwan)));
        sdwan.put("DNS", "10.3.2.3");
        require(!plan.sameNetworkPolicy(new SdwanTun.Plan(sdwan)));
        sdwan.remove("DNS");
        sdwan.getJSONArray("Peers").getJSONObject(0).remove("Routes");
        require(!plan.sameNetworkPolicy(new SdwanTun.Plan(sdwan)));
        result.putBoolean("route_and_dns_change", true);

        File ca = new File(context.getFilesDir(), "fixture-ca.crt");
        try (InputStream input = getContext().getAssets().open("fixture-ca.crt")) {
            Files.copy(input, ca.toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
        JSONObject network = new JSONObject().put("Node", "mobile-test-client").put("AutoPortMapping", false)
                .put("ServerHost", "mobile-offline.invalid").put("ServerPort", 29183);
        JSONArray rules = new JSONArray();
        for (int i = 0; i < 4; i++) {
            rules.put(new JSONObject().put("AppName", "test-" + i).put("PeerNode", "mobile-offline-" + i)
                    .put("Protocol", "tcp").put("UnderlayProtocol", "tcp").put("BindIP", "127.0.0.1")
                    .put("SrcPort", 29310 + i).put("DstHost", "127.0.0.1").put("DstPort", 12345));
        }
        JSONObject config = new JSONObject().put("network", network).put("apps", rules);
        SecretStore.saveEnrollment(context, "9876543210987654", config.toString(), ca.getPath(), "fixture");
        AppLog.clear(context);
        startActivitySync(new Intent(context, InstallActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        long end = android.os.SystemClock.elapsedRealtime() + 20000;
        while (FastP2PService.state != 3 && android.os.SystemClock.elapsedRealtime() < end) Thread.sleep(100);
        require(FastP2PService.state == 3 && FastP2PService.running);
        result.putBoolean("dns_wait", true);
        network.put("ServerHost", "127.0.0.1");
        SecretStore.saveConfig(context, config.toString());
        end = android.os.SystemClock.elapsedRealtime() + 50000;
        while (FastP2PService.state != 2 && FastP2PService.running &&
                android.os.SystemClock.elapsedRealtime() < end) Thread.sleep(100);
        require(FastP2PService.state == 2 && FastP2PService.running);
        result.putBoolean("automatic_recovery", true);
        Thread.sleep(26000);
        int offline = 0;
        for (String line : AppLog.readLines(context, 500))
            if (line.endsWith(" peer offline")) offline++;
        result.putInt("offline_errors", offline);
        require(offline == 4 && FastP2PService.state == 2);
    }
    @Override public void onStart() {
        Bundle result = new Bundle();
        Context context = getTargetContext();
        try {
            checkPolicyUpdates();
            result.putBoolean("policy_update_guard", true);
            if ("true".equals(arguments.getString("offlineRecovery"))) {
                checkOfflineRecovery(context, result);
                result.putBoolean("success", true);
                finish(-1, result);
                return;
            }
            String token = arguments.getString("token", "");
            require(token.matches("[1-9][0-9]{15}") && NativeClient.version().equals(
                context.getPackageManager().getPackageInfo(context.getPackageName(), 0).versionName));
            boolean migrate = "true".equals(arguments.getString("migrate", "false"));
            String oldIdentity = SecretStore.preferences(context).getString("deviceID", "");
            String oldGateway = SecretStore.gatewayIdentity(context);
            Bootstrap bootstrap = Bootstrap.decode(context, token, migrate);
            if (migrate && !oldGateway.isEmpty() && !oldGateway.equals(bootstrap.fingerprint)) {
                boolean refused = false;
                try { Bootstrap.decode(context, token); } catch (IllegalArgumentException expected) { refused = true; }
                require(refused);
                require(SecretStore.gatewayIdentity(context).equals(oldGateway));
                result.putBoolean("migration_requires_explicit_flag", true);
            }
            require(bootstrap.ca.isEmpty() == new JSONObject(bootstrap.config).has("CACertBuiltin"));
            Intent start = new Intent(context, InstallActivity.class).putExtra("token", token)
                .putExtra("migrate", migrate)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            if (migrate) InstallActivity.authorizeMigrate(token);
            startActivitySync(start);
            long deadline = System.currentTimeMillis() + 40000;
            while ((!SecretStore.enrolled(context) || FastP2PService.state != 2) && System.currentTimeMillis() < deadline) Thread.sleep(100);
            require(FastP2PService.running && FastP2PService.state == 2 && SecretStore.enrolled(context));
            require(!SecretStore.token(context).isEmpty() && SecretStore.configFile(context).isFile());
            require(SecretStore.gatewayIdentity(context).equals(bootstrap.fingerprint));
            if (!oldIdentity.isEmpty()) {
                require(SecretStore.preferences(context).getString("deviceID", "").equals(oldIdentity));
                result.putBoolean("existing_device_identity_preserved", true);
            }
            result.putBoolean("token_only_headless_enrollment", true);
            context.startService(new Intent(context, FastP2PService.class).setAction(FastP2PService.STOP));
            deadline = System.currentTimeMillis() + 10000;
            while (FastP2PService.running && System.currentTimeMillis() < deadline) Thread.sleep(100);
            require(!FastP2PService.running);
            startActivitySync(new Intent(context, InstallActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            deadline = System.currentTimeMillis() + 30000;
            while (FastP2PService.state != 2 && System.currentTimeMillis() < deadline) Thread.sleep(100);
            require(FastP2PService.running && FastP2PService.state == 2);
            result.putBoolean("encrypted_profile_reconnects_without_token", true);
            result.putBoolean("success", true); finish(-1, result);
        } catch (Throwable error) { result.putBoolean("success", false); finish(0, result); }
        finally { context.startService(new Intent(context, FastP2PService.class).setAction(FastP2PService.STOP)); }
    }
}
