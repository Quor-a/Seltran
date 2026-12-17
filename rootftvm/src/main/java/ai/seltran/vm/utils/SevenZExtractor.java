package ai.seltran.vm.utils;

import android.system.Os;
import android.util.Log;

import org.apache.commons.compress.archivers.sevenz.SevenZArchiveEntry;
import org.apache.commons.compress.archivers.sevenz.SevenZFile;

import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;

/**
 * In-process Seltran rootfs extractor. Uses streaming Apache Commons Compress
 * for the archive itself and restores POSIX metadata (mode bits and symlinks)
 * for the guest filesystem. Replaces the former native 7z wrapper.
 */
public final class SevenZExtractor {

    private static final String TAG = "SevenZExtractor";

    private SevenZExtractor() {
    }

    private static final class PendingDir {
        final String path;
        final int mode;
        final long mtime;

        PendingDir(String path, int mode, long mtime) {
            this.path = path;
            this.mode = mode;
            this.mtime = mtime;
        }
    }

    public static int extract(File archive, File outputDir) {
        long start = System.currentTimeMillis();
        if (archive == null || !archive.isFile() || outputDir == null) {
            return -1;
        }
        if (!outputDir.exists() && !outputDir.mkdirs()) {
            return -1;
        }
        final Path root = outputDir.toPath().toAbsolutePath().normalize();
        final List<PendingDir> pendingDirs = new ArrayList<>();
        int files = 0;
        int links = 0;
        int dirs = 0;

        try (SevenZFile zFile = new SevenZFile(archive)) {
            SevenZArchiveEntry entry;
            while ((entry = zFile.getNextEntry()) != null) {
                if (entry.isAntiItem()) {
                    continue;
                }
                String name = entry.getName();
                if (name == null || name.isEmpty()) {
                    continue;
                }
                String cleanName = name.endsWith("/") ? name.substring(0, name.length() - 1) : name;
                if (cleanName.isEmpty()) {
                    continue;
                }
                Path target = root.resolve(cleanName).normalize();
                if (!target.startsWith(root)) {
                    throw new IOException("Archive entry escapes output directory: " + name);
                }
                int mode = entry.getHasWindowsAttributes()
                        ? (entry.getWindowsAttributes() >>> 16) & 0xFFFF : 0;
                if (mode == 0) {
                    mode = entry.isDirectory() ? 0040755 : 0100644;
                }
                long mtime = entry.getHasLastModifiedDate() ? entry.getLastModifiedDate().getTime() : 0L;
                int type = mode & 0170000;

                if (entry.isDirectory() || type == 0040000) {
                    Files.createDirectories(target);
                    pendingDirs.add(new PendingDir(target.toString(), mode, mtime));
                    dirs++;
                    continue;
                }

                if (target.getParent() != null) {
                    Files.createDirectories(target.getParent());
                }

                if (type == 0120000) {
                    byte[] linkBytes = readEntry(zFile, entry);
                    String linkTarget = new String(linkBytes, StandardCharsets.UTF_8);
                    if (Files.exists(target, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                        Files.delete(target);
                    }
                    Files.createSymbolicLink(target, Paths.get(linkTarget));
                    links++;
                    continue;
                }

                // Ordinary file: write to a sibling temp path then replace, so
                // an interrupted upgrade never leaves a half-written file.
                Path tmp = target.resolveSibling(target.getFileName().toString() + ".seltmp");
                try (OutputStream fileOut = new BufferedOutputStream(new FileOutputStream(tmp.toFile()), 64 * 1024)) {
                    byte[] buf = new byte[64 * 1024];
                    int n;
                    while ((n = zFile.read(buf)) > 0) {
                        fileOut.write(buf, 0, n);
                    }
                }
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
                try {
                    if ((mode & 07777) != 0) {
                        Os.chmod(target.toString(), mode & 07777);
                    }
                    if (mtime > 0) {
                        target.toFile().setLastModified(mtime);
                    }
                } catch (Throwable e) {
                    Log.w(TAG, "metadata restore failed: " + target, e);
                }
                files++;
            }

            // Apply directory modes deepest-first so restrictive parent modes
            // cannot block creation of their children.
            for (int i = pendingDirs.size() - 1; i >= 0; i--) {
                PendingDir d = pendingDirs.get(i);
                try {
                    if ((d.mode & 07777) != 0) {
                        Os.chmod(d.path, d.mode & 07777);
                    }
                    if (d.mtime > 0) {
                        new File(d.path).setLastModified(d.mtime);
                    }
                } catch (Throwable e) {
                    Log.w(TAG, "dir metadata failed: " + d.path, e);
                }
            }
            Log.i(TAG, "extracted rootfs: files=" + files + " links=" + links + " dirs=" + dirs
                    + " in " + (System.currentTimeMillis() - start) + "ms");
            return 0;
        } catch (Throwable e) {
            Log.e(TAG, "extract failed", e);
            return -1;
        }
    }

    private static byte[] readEntry(SevenZFile zFile, SevenZArchiveEntry entry) throws IOException {
        long size = entry.getSize();
        if (size <= 0 || size > 64 * 1024) {
            throw new IOException("Invalid symlink size: " + size + " for " + entry.getName());
        }
        byte[] data = new byte[(int) size];
        int off = 0;
        while (off < data.length) {
            int n = zFile.read(data, off, data.length - off);
            if (n < 0) {
                break;
            }
            off += n;
        }
        if (off != data.length) {
            throw new IOException("Short read for symlink: " + entry.getName());
        }
        return data;
    }
}
