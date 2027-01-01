#!/usr/bin/env python3
"""Exercise the production log queue on a host JDK 11+ without touching a device."""
from pathlib import Path
import subprocess
import tempfile

SOURCE = (Path(__file__).resolve().parents[1] /
          "app/src/main/java/top/fastp2p/cclient/AppLog.java")

# Minimal platform facades. Only the cache directory and logcat are used by
# these checks. SAF and MediaStore exports use the same snapshotBytes method.
STUBS = {
    "annotation.TargetApi": "@interface TargetApi { int value(); }",
    "util.Log": """class Log {
        public static void i(String t, String msg) {}
        public static void w(String t, String msg, Throwable... error) {}
    }""",
    "content.Context": """class Context {
        public java.io.File getCacheDir() { return new java.io.File("."); }
        public Context getApplicationContext() { return this; }
        public ContentResolver getContentResolver() { throw new AssertionError(); }
    }""",
    "net.Uri": "class Uri {}",
    "os.Build": "class Build { public static class VERSION { public static int SDK_INT; } }",
    "os.Environment": 'class Environment { public static final String DIRECTORY_DOWNLOADS = ""; }',
    "content.ContentValues": "class ContentValues { public void put(String k, Object v) {} }",
    "content.ContentResolver": """abstract class ContentResolver {
        public abstract java.io.OutputStream openOutputStream(android.net.Uri u, String m);
        public abstract void delete(android.net.Uri u, String selection, String[] args);
        public abstract android.net.Uri insert(android.net.Uri u, ContentValues v);
        public abstract void update(android.net.Uri u, ContentValues v, String s, String[] args);
    }""",
    "provider.MediaStore": """class MediaStore {
        public static class Downloads { public static android.net.Uri EXTERNAL_CONTENT_URI; }
        public static class MediaColumns {
            public static String DISPLAY_NAME, MIME_TYPE, RELATIVE_PATH, IS_PENDING;
        }
    }""",
}

PROBE = r"""
package top.fastp2p.cclient;
import android.content.Context;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.List;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

class AppLogProbe {
    public static void main(String[] args) {
        try {
            Context c = new Context();
            Path file = Paths.get("fastp2p", AppLog.EXPORT_FILENAME);
            Files.createDirectories(file.getParent());
            Files.writeString(file, "old\n" + "切换".repeat(2000) + "\n末尾\n");
            assert AppLog.readLines(c, 2).equals(List.of("切换".repeat(2000), "末尾"));
            AppLog.latestLine(c); // Cold load must not overwrite a newer callback.
            AppLog.info(c, "first");
            assert AppLog.latestLine(c).endsWith("first");
            assert new String(AppLog.snapshotBytes(c), StandardCharsets.UTF_8).endsWith("first\n");
            AppLog.clear(c);
            assert AppLog.latestLine(c).isEmpty();

            // A slow export holds the file monitor. The producer must still
            // finish and retain only the most recent bounded batch.
            synchronized (AppLog.class) {
                FutureTask<Void> burst = new FutureTask<>(() -> {
                    for (int i = 0; i < 600; ++i) AppLog.info(c, "line-" + i);
                    return null;
                });
                new Thread(burst).start();
                burst.get(3, TimeUnit.SECONDS);
                List<String> tail = AppLog.readLines(c, 600);
                assert tail.size() == 512;
                assert tail.get(0).endsWith("line-88") && tail.get(511).endsWith("line-599");
                AppLog.info(c, "before-clear");
                AppLog.clear(c);
                AppLog.info(c, "after-clear");
            }
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
            while ((!Files.exists(file) || !Files.readString(file).endsWith("after-clear\n"))
                    && System.nanoTime() < deadline) Thread.sleep(10);
            assert Files.readAllLines(file).size() == 1;
            assert Files.readString(file).endsWith("after-clear\n");
            Files.write(file, new byte[512 * 1024]);
            AppLog.info(c, "rotated");
            assert AppLog.readLines(c, 200).equals(List.of(AppLog.latestLine(c)));
            assert Files.size(file) < 512 * 1024;
            System.out.println("Android log batching, UTF-8 tail, export, clear and rotation passed");
            System.exit(0);
        } catch (Throwable error) {
            error.printStackTrace();
            System.exit(1);
        }
    }
}
"""


def main():
    with tempfile.TemporaryDirectory(prefix="fastp2p-log-") as tmp:
        root = Path(tmp)
        for name, code in STUBS.items():
            package, cls = name.split(".")
            (root / (cls + ".java")).write_text(
                f"package android.{package}; public {code}", encoding="utf-8")
        (root / "AppLogProbe.java").write_text(PROBE, encoding="utf-8")
        subprocess.run(["javac", "-encoding", "UTF-8", "-d", ".", str(SOURCE),
                        *(f.name for f in root.glob("*.java"))], cwd=root, check=True)
        subprocess.run(["java", "-ea", "-cp", ".", "top.fastp2p.cclient.AppLogProbe"],
                       cwd=root, check=True, timeout=15)


if __name__ == "__main__":
    main()
