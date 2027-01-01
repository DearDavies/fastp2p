package top.fastp2p.cclient;

import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageInstaller;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.concurrent.atomic.AtomicBoolean;

final class UpdateInstaller {
    static final String ACTION_INSTALLED = "top.fastp2p.cclient.UPDATE_INSTALLED";
    private static final String TAG = "fastp2p";
    private static final AtomicBoolean preparing = new AtomicBoolean();
    private UpdateInstaller() {}

    static File stagedPackage(Context context, String path) {
        if (path == null || path.isEmpty()) return null;
        try {
            File expected = new File(context.getCacheDir().getCanonicalFile(), "fastp2p-update.apk");
            return expected.isFile() && expected.equals(new File(path).getCanonicalFile()) ? expected : null;
        } catch (IOException error) {
            return null;
        }
    }

    @SuppressWarnings("deprecation")
    static long versionCode(PackageInfo info) {
        return Build.VERSION.SDK_INT >= 28 ? info.getLongVersionCode() : info.versionCode;
    }

    static void install(Context context, String path, Runnable onPrepared) {
        Handler main = new Handler(Looper.getMainLooper());
        if (!preparing.compareAndSet(false, true)) {
            main.post(onPrepared);
            return;
        }
        Context app = context.getApplicationContext();
        new Thread(() -> {
            try {
                prepareSession(app, path);
            } catch (RuntimeException error) {
                android.util.Log.w(TAG, "unable to prepare update", error);
            } finally {
                preparing.set(false);
                main.post(onPrepared);
            }
        }, "fastp2p-prepare-update").start();
    }

    private static void prepareSession(Context context, String path) {
        File packageFile = stagedPackage(context, path);
        if (packageFile == null) return;
        if (!context.getPackageManager().canRequestPackageInstalls()) {
            android.util.Log.w(TAG, "install unknown apps is not allowed for this app");
            openInstallSettings(context);
            return;
        }
        try {
            PackageInfo staged = context.getPackageManager().getPackageArchiveInfo(packageFile.getAbsolutePath(), 0);
            PackageInfo current = context.getPackageManager()
                    .getPackageInfo(context.getPackageName(), 0);
            if (staged == null || !context.getPackageName().equals(staged.packageName)) {
                android.util.Log.w(TAG, "update package is not a fastp2p APK");
                packageFile.delete();
                return;
            }
            long next = versionCode(staged);
            long installed = versionCode(current);
            if (next <= installed) {
                android.util.Log.w(TAG, "update package versionCode " + next
                        + " is not newer than installed " + installed + "; ignoring");
                packageFile.delete();
                return;
            }
        } catch (Exception error) {
            android.util.Log.w(TAG, "cannot compare update package versions", error);
            return;
        }
        int session = -1;
        try {
            PackageInstaller installer = context.getPackageManager().getPackageInstaller();
            PackageInstaller.SessionParams params =
                    new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL);
            params.setSize(packageFile.length());
            session = installer.createSession(params);
            try (PackageInstaller.Session writer = installer.openSession(session)) {
                try (OutputStream out = writer.openWrite("fastp2p", 0, packageFile.length());
                     FileInputStream in = new FileInputStream(packageFile)) {
                    byte[] buffer = new byte[64 * 1024];
                    int read;
                    while ((read = in.read(buffer)) > 0) out.write(buffer, 0, read);
                    writer.fsync(out);
                }
                Intent result = new Intent(context, UpdateReceiver.class).setAction(ACTION_INSTALLED);
                result.putExtra("session", session);
                PendingIntent pending = PendingIntent.getBroadcast(context, session, result,
                        PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_MUTABLE);
                writer.commit(pending.getIntentSender());
                android.util.Log.i(TAG, "update session " + session + " committed");
            }
        } catch (Exception error) {
            android.util.Log.w(TAG, "update session " + session + " failed to start", error);
            if (session >= 0) {
                try {
                    context.getPackageManager().getPackageInstaller().abandonSession(session);
                } catch (Exception ignored) {
                }
            }
        }
    }

    static void discardStagedPackage(Context context) {
        new File(context.getCacheDir(), "fastp2p-update.apk").delete();
    }

    private static void openInstallSettings(Context context) {
        try {
            Intent settings = new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:" + context.getPackageName()));
            settings.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            context.startActivity(settings);
        } catch (Exception ignored) {
        }
    }
}
