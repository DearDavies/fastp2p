package top.fastp2p.cclient;

import android.annotation.TargetApi;
import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.MediaStore;
import android.util.Log;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

final class AppLog {
    private static final long MAX_BYTES = 512L * 1024;
    static final String EXPORT_FILENAME = "fastp2p.log";
    private static volatile String latestEntry;

    static void info(Context context, String message) {
        Log.i("fastp2p", message);
        append(context, "INFO", message);
    }

    static void warning(Context context, String message, Throwable error) {
        Log.w("fastp2p", message, error);
        append(context, "WARN", message + (error == null ? "" : " (" + error.getClass().getSimpleName() + ")"));
    }

    private static File logFile(Context context) {
        return new File(new File(context.getCacheDir(), "fastp2p"), EXPORT_FILENAME);
    }

    private static synchronized void append(Context context, String level, String message) {
        String line = Instant.now() + " " + level + " " + message;
        latestEntry = line;
        File log = logFile(context);
        File directory = log.getParentFile();
        if (directory == null || (!directory.isDirectory() && !directory.mkdirs() && !directory.isDirectory())) return;
        byte[] entry = (line + "\n").getBytes(StandardCharsets.UTF_8);
        try (FileOutputStream output = new FileOutputStream(log, log.length() + entry.length <= MAX_BYTES)) {
            output.write(entry);
        } catch (IOException error) {
            Log.w("fastp2p", "Cannot write the temporary log");
        }
    }

    static String latestLine(Context context) {
        String cached = latestEntry;
        if (cached != null) return cached;
        List<String> lines = readLines(context, 1);
        String resolved = lines.isEmpty() ? "" : lines.get(lines.size() - 1);
        latestEntry = resolved;
        return resolved;
    }

    static synchronized List<String> readLines(Context context, int maxLines) {
        List<String> lines = new ArrayList<>();
        File log = logFile(context);
        if (!log.isFile()) return lines;
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(new FileInputStream(log), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (!line.isEmpty()) lines.add(line);
            }
        } catch (IOException ignored) {
        }
        if (lines.size() > maxLines) {
            return new ArrayList<>(lines.subList(lines.size() - maxLines, lines.size()));
        }
        return lines;
    }

    static synchronized void clear(Context context) {
        latestEntry = "";
        File log = logFile(context);
        if (log.exists()) log.delete();
    }

    static synchronized byte[] snapshotBytes(Context context) {
        File log = logFile(context);
        if (log.isFile() && log.length() > 0) {
            try (FileInputStream in = new FileInputStream(log)) {
                byte[] buf = new byte[(int) Math.min(log.length(), MAX_BYTES * 2)];
                int total = 0;
                int n;
                while (total < buf.length && (n = in.read(buf, total, buf.length - total)) > 0) {
                    total += n;
                }
                if (total == buf.length) return buf;
                byte[] exact = new byte[total];
                System.arraycopy(buf, 0, exact, 0, total);
                return exact;
            } catch (IOException ignored) {
            }
        }
        return (Instant.now() + " INFO FastP2P 暂无运行日志\n").getBytes(StandardCharsets.UTF_8);
    }

    static void writeToUri(Context context, Uri uri) throws IOException {
        byte[] payload = snapshotBytes(context);
        try (OutputStream out = context.getContentResolver().openOutputStream(uri, "wt")) {
            if (out == null) throw new IOException("无法打开目标文件");
            out.write(payload);
            out.flush();
        }
    }

    static boolean canExportDirectlyToDownloads() {
        return Build.VERSION.SDK_INT >= 29;
    }

    @TargetApi(29)
    static String exportToDownloads(Context context) throws IOException {
        byte[] payload = snapshotBytes(context);
        ContentResolver resolver = context.getContentResolver();
        try {
            resolver.delete(
                    MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                    MediaStore.MediaColumns.DISPLAY_NAME + "=?",
                    new String[]{EXPORT_FILENAME});
        } catch (SecurityException | IllegalArgumentException ignored) {
        }
        ContentValues values = new ContentValues();
        values.put(MediaStore.MediaColumns.DISPLAY_NAME, EXPORT_FILENAME);
        values.put(MediaStore.MediaColumns.MIME_TYPE, "text/plain");
        values.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS);
        values.put(MediaStore.MediaColumns.IS_PENDING, 1);
        Uri uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
        if (uri == null) throw new IOException("无法在下载目录创建 fastp2p.log");
        boolean ok = false;
        try {
            try (OutputStream out = resolver.openOutputStream(uri, "w")) {
                if (out == null) throw new IOException("无法写入下载目录");
                out.write(payload);
                out.flush();
            }
            ContentValues done = new ContentValues();
            done.put(MediaStore.MediaColumns.IS_PENDING, 0);
            resolver.update(uri, done, null, null);
            ok = true;
            return "Download/" + EXPORT_FILENAME;
        } finally {
            if (!ok) {
                try { resolver.delete(uri, null, null); } catch (Exception ignored) { }
            }
        }
    }
}
