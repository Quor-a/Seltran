package ai.seltran.vm.utils;

import androidx.annotation.Keep;

import java.io.Closeable;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;

/**
 * Small filesystem helpers used by the Seltran rootft runtime.
 */
@Keep
public final class SeltranFileOps {

    private SeltranFileOps() {
    }

    public static void ensureDirectory(File directory) {
        if (directory == null) {
            return;
        }
        if (directory.isDirectory()) {
            return;
        }
        if (!directory.mkdirs() && !directory.isDirectory()) {
            throw new IllegalStateException("cannot create directory: " + directory);
        }
    }

    public static void closeSilently(Closeable closeable) {
        if (closeable == null) {
            return;
        }
        try {
            closeable.close();
        } catch (IOException ignored) {
            // Best-effort cleanup.
        }
    }

    public static void deleteAll(List<File> files) {
        if (files == null || files.isEmpty()) {
            return;
        }
        for (File file : files) {
            if (file != null) {
                file.delete();
            }
        }
    }

    public static boolean deleteDirectory(File directory) {
        if (directory == null || !directory.exists()) {
            return true;
        }
        if (!directory.isDirectory()) {
            return directory.delete();
        }
        Path root = directory.toPath();
        try (Stream<Path> walk = Files.walk(root)) {
            walk.sorted((left, right) -> right.getNameCount() - left.getNameCount())
                    .map(Path::toFile)
                    .forEach(File::delete);
            return !directory.exists();
        } catch (IOException ignored) {
            return false;
        }
    }

    public static void writeText(File file, String text) {
        if (file == null || text == null) {
            return;
        }
        FileOutputStream out = null;
        try {
            File parent = file.getParentFile();
            if (parent != null) {
                ensureDirectory(parent);
            }
            out = new FileOutputStream(file);
            out.write(text.getBytes(StandardCharsets.UTF_8));
            out.flush();
        } catch (IOException ignored) {
            // Best-effort write.
        } finally {
            closeSilently(out);
        }
    }

    public static String readText(File file) {
        if (file == null || !file.isFile()) {
            return null;
        }
        FileInputStream in = null;
        try {
            in = new FileInputStream(file);
            byte[] data = new byte[(int) Math.min(file.length(), 16L * 1024L * 1024L)];
            int offset = 0;
            while (offset < data.length) {
                int read = in.read(data, offset, data.length - offset);
                if (read < 0) {
                    break;
                }
                offset += read;
            }
            return new String(data, 0, offset, StandardCharsets.UTF_8);
        } catch (IOException ignored) {
            return null;
        } finally {
            closeSilently(in);
        }
    }

    public static void setPermissions(String path, int mode, int uid, int gid) {
        if (path == null) {
            return;
        }
        try {
            Class<?> fileUtils = Class.forName("android.os.FileUtils");
            java.lang.reflect.Method method = fileUtils.getDeclaredMethod(
                    "setPermissions", String.class, int.class, int.class, int.class);
            method.setAccessible(true);
            method.invoke(null, path, mode, uid, gid);
        } catch (Throwable ignored) {
            // Some Android versions no longer expose this hidden API.
        }
    }
}
