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
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

final class AppLog {
    private static final long MAX_BYTES = 512L * 1024;
    private static final int MAX_PENDING = 512;
    static final String EXPORT_FILENAME = "fastp2p.log";
    private static volatile String latestEntry;
    private static final ScheduledExecutorService WRITER = Executors.newSingleThreadScheduledExecutor(
            runnable -> new Thread(runnable, "fastp2p-log-writer"));
    // Producers only lock PENDING. File operations use the class monitor and
    // may briefly take PENDING to detach a batch, never in the opposite order.
    private static final ArrayDeque<byte[]> PENDING = new ArrayDeque<>();
    private static int pendingBytes, dropped;
    private static boolean scheduled, loading;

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

    private static void append(Context context, String level, String message) {
        String line = Instant.now() + " " + level + " " + message;
        if (line.length() > MAX_BYTES / 4) line = line.substring(0, (int) (MAX_BYTES / 4)) + "…";
        byte[] entry = (line + "\n").getBytes(StandardCharsets.UTF_8);
        synchronized (PENDING) {
            latestEntry = line;
            while (PENDING.size() >= MAX_PENDING || pendingBytes + entry.length > MAX_BYTES) {
                pendingBytes -= PENDING.removeFirst().length;
                ++dropped;
            }
            PENDING.addLast(entry);
            pendingBytes += entry.length;
            if (scheduled) return;
            scheduled = true;
        }
        Context app = context.getApplicationContext();
        WRITER.schedule(() -> {
            synchronized (AppLog.class) {
                synchronized (PENDING) { scheduled = false; }
                flushLocked(logFile(app));
            }
        }, 100L, TimeUnit.MILLISECONDS);
    }

    private static void flushLocked(File log) {
        List<byte[]> batch;
        int lost;
        synchronized (PENDING) {
            if (PENDING.isEmpty()) return;
            batch = new ArrayList<>(PENDING);
            PENDING.clear();
            lost = dropped;
            dropped = pendingBytes = 0;
        }
        if (lost != 0) Log.w("fastp2p", "Temporary log queue dropped " + lost + " old entries");
        File directory = log.getParentFile();
        if (directory == null || (!directory.isDirectory() && !directory.mkdirs() && !directory.isDirectory())) return;
        // Preserve the old per-line rotation boundary even if a batch spans it.
        long size = log.length();
        int start = 0;
        boolean append = true;
        for (int i = 0; i < batch.size(); i++) {
            if (size + batch.get(i).length > MAX_BYTES) {
                size = 0;
                start = i;
                append = false;
            }
            size += batch.get(i).length;
        }
        try (OutputStream output = new BufferedOutputStream(new FileOutputStream(log, append))) {
            for (int i = start; i < batch.size(); i++) output.write(batch.get(i));
        } catch (IOException error) {
            Log.w("fastp2p", "Cannot write the temporary log");
        }
    }

    static String latestLine(Context context) {
        String cached = latestEntry;
        if (cached != null) return cached;
        synchronized (PENDING) {
            if (latestEntry != null) return latestEntry;
            if (loading) return "";
            loading = true;
        }
        Context app = context.getApplicationContext();
        WRITER.execute(() -> {
            List<String> lines = readLines(app, 1);
            synchronized (PENDING) {
                if (latestEntry == null) latestEntry = lines.isEmpty() ? "" : lines.get(0);
                loading = false;
            }
        });
        return "";
    }

    static synchronized List<String> readLines(Context context, int maxLines) {
        List<String> lines = new ArrayList<>();
        if (maxLines <= 0) return lines;
        File log = logFile(context);
        flushLocked(log);
        if (!log.isFile()) return lines;
        try (RandomAccessFile reader = new RandomAccessFile(log, "r")) {
            // Scan backwards by blocks. Position at a newline before decoding
            // UTF-8 so a multibyte character at a block boundary stays intact.
            long end = reader.length(), start = end;
            int found = 0;
            boolean nonempty = false;
            byte[] block = new byte[4096];
            scan: while (start > 0) {
                int count = (int) Math.min(start, block.length);
                start -= count;
                reader.seek(start);
                reader.readFully(block, 0, count);
                for (int i = count - 1; i >= 0; --i) {
                    if (block[i] == '\n') {
                        if (nonempty && ++found == maxLines) {
                            start += i + 1;
                            break scan;
                        }
                        nonempty = false;
                    } else if (block[i] != '\r') nonempty = true;
                }
            }
            byte[] tail = new byte[(int) (end - start)];
            reader.seek(start);
            reader.readFully(tail);
            for (String line : new String(tail, StandardCharsets.UTF_8).split("\\r?\\n"))
                if (!line.isEmpty()) lines.add(line);
        } catch (IOException ignored) {
        }
        return lines;
    }

    static synchronized void clear(Context context) {
        synchronized (PENDING) {
            PENDING.clear();
            dropped = pendingBytes = 0;
            latestEntry = "";
        }
        File log = logFile(context);
        if (log.exists()) log.delete();
    }

    static synchronized byte[] snapshotBytes(Context context) {
        File log = logFile(context);
        flushLocked(log);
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
