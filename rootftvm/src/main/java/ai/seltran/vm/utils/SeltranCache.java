package ai.seltran.vm.utils;

import android.content.Context;
import android.util.AtomicFile;

import androidx.annotation.Keep;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Compact key/value disk cache for Seltran rootft metadata.
 */
@Keep
public final class SeltranCache {

    private static final int MAX_ENTRIES = 512;
    private static final long MAX_BYTES = 4L * 1024L * 1024L;
    private static final int ENTRY_HEADER_BYTES = 12;
    private static final int MAX_VALUE_BYTES = 2 * 1024 * 1024;

    private static final Map<String, SeltranCache> INSTANCES = new ConcurrentHashMap<>();

    private final File directory;
    private final Object lock = new Object();

    private SeltranCache(File directory) {
        this.directory = directory;
        if (!directory.isDirectory()) {
            directory.mkdirs();
        }
    }

    public static SeltranCache open(Context context, String name) {
        Context app = context.getApplicationContext();
        if (app == null) {
            app = context;
        }
        String safeName = sanitizeName(name);
        File dir = new File(app.getCacheDir(), "seltran-cache-" + safeName);
        String key = dir.getAbsolutePath();
        SeltranCache existing = INSTANCES.get(key);
        if (existing != null) {
            return existing;
        }
        SeltranCache created = new SeltranCache(dir);
        SeltranCache raced = INSTANCES.putIfAbsent(key, created);
        return raced != null ? raced : created;
    }

    public String getString(String key) {
        if (key == null) {
            return null;
        }
        synchronized (lock) {
            File file = entryFile(key);
            if (!file.isFile()) {
                return null;
            }
            DataInputStream in = null;
            try {
                in = new DataInputStream(new FileInputStream(file));
                long savedAt = in.readLong();
                int length = in.readInt();
                if (length < 0 || length > MAX_VALUE_BYTES) {
                    file.delete();
                    return null;
                }
                byte[] payload = new byte[length];
                in.readFully(payload);
                // Touch the entry so cleanup keeps recently used labels.
                if (System.currentTimeMillis() - savedAt > 60_000L) {
                    file.setLastModified(System.currentTimeMillis());
                }
                return new String(payload, StandardCharsets.UTF_8);
            } catch (IOException ignored) {
                file.delete();
                return null;
            } finally {
                SeltranFileOps.closeSilently(in);
            }
        }
    }

    public void putString(String key, String value) {
        if (key == null || value == null) {
            return;
        }
        byte[] payload = value.getBytes(StandardCharsets.UTF_8);
        if (payload.length > MAX_VALUE_BYTES) {
            return;
        }
        synchronized (lock) {
            if (!directory.isDirectory() && !directory.mkdirs()) {
                return;
            }
            File target = entryFile(key);
            AtomicFile atomic = new AtomicFile(target);
            FileOutputStream fos = null;
            DataOutputStream out = null;
            try {
                fos = atomic.startWrite();
                out = new DataOutputStream(fos);
                out.writeLong(System.currentTimeMillis());
                out.writeInt(payload.length);
                out.write(payload);
                out.flush();
                atomic.finishWrite(fos);
                fos = null;
            } catch (IOException ignored) {
                if (fos != null) {
                    atomic.failWrite(fos);
                }
            } finally {
                SeltranFileOps.closeSilently(out);
            }
            trim();
        }
    }

    public void remove(String key) {
        if (key == null) {
            return;
        }
        synchronized (lock) {
            entryFile(key).delete();
        }
    }

    public void clear() {
        synchronized (lock) {
            File[] files = directory.listFiles();
            if (files == null) {
                return;
            }
            for (File file : files) {
                file.delete();
            }
        }
    }

    private File entryFile(String key) {
        return new File(directory, digest(key) + ".entry");
    }

    private void trim() {
        File[] files = directory.listFiles((dir, name) -> name.endsWith(".entry"));
        if (files == null || files.length == 0) {
            return;
        }
        long total = 0;
        List<File> ordered = new ArrayList<>(files.length);
        for (File file : files) {
            total += file.length();
            ordered.add(file);
        }
        if (ordered.size() <= MAX_ENTRIES && total <= MAX_BYTES) {
            return;
        }
        ordered.sort(Comparator.comparingLong(File::lastModified));
        int index = 0;
        while (index < ordered.size()
                && (ordered.size() - index > MAX_ENTRIES || total > MAX_BYTES)) {
            File candidate = ordered.get(index++);
            long size = candidate.length();
            if (candidate.delete()) {
                total -= size;
            }
        }
    }

    private static String sanitizeName(String name) {
        if (name == null || name.isEmpty()) {
            return "default";
        }
        StringBuilder builder = new StringBuilder(name.length());
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '_' || c == '-') {
                builder.append(c);
            } else {
                builder.append('_');
            }
        }
        return builder.length() == 0 ? "default" : builder.toString();
    }

    private static String digest(String key) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] bytes = md.digest(key.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(bytes.length * 2);
            for (byte b : bytes) {
                hex.append(Character.forDigit((b >>> 4) & 0x0f, 16));
                hex.append(Character.forDigit(b & 0x0f, 16));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            return Integer.toHexString(key.hashCode());
        }
    }
}
