package ai.seltran.vm.utils;

import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.content.pm.ApplicationInfo;
import android.os.Build;
import android.os.Process;
import android.os.SystemClock;
import android.system.Os;
import android.util.DisplayMetrics;
import android.util.Log;

import org.apache.commons.compress.archivers.sevenz.SevenZArchiveEntry;
import org.apache.commons.compress.archivers.sevenz.SevenZFile;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileWriter;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.Writer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.LinkOption;
import java.nio.file.StandardCopyOption;
import java.util.Locale;
import java.util.Properties;
import java.util.TimeZone;

public final class RomManager {

    private static final String TAG = "RomManager";

    private static final String ROM_INFO_FILE = "rom.ini";

    private static final String DEFAULT_INFO = "unknown";

    private static final String LOADER_FILE = "libloader.so";

    private static final String CUSTOM_ROM_FILE_NAME = "rom.7z";
    private static final String LEGACY_CUSTOM_ROM_FILE_NAME = "rootfs_3rd.7z";

    private RomManager() {
    }


    /**
     * Deletes the imported ROM archive and the whole deployed guest rootfs
     * (including guest apps/data) to reclaim storage. Returns freed bytes.
     */
    public static long deleteRom(Context context) {
        killGuestProcesses(context);
        long freed = 0;

        File rootfs = getRootfsDir(context);
        freed += treeSize(rootfs);
        SeltranFileOps.deleteDirectory(rootfs);

        File imported = getImportedRomFile(context);
        if (imported.exists()) {
            freed += imported.length();
            // noinspection ResultOfMethodCallIgnored
            imported.delete();
        }
        File legacy = context.getFileStreamPath(LEGACY_CUSTOM_ROM_FILE_NAME);
        if (legacy.exists()) {
            freed += legacy.length();
            // noinspection ResultOfMethodCallIgnored
            legacy.delete();
        }
        File temp = new File(context.getCacheDir(), "rom_import.tmp");
        if (temp.exists()) {
            freed += temp.length();
            // noinspection ResultOfMethodCallIgnored
            temp.delete();
        }

        AppKV.setBooleanConfig(context, AppKV.SHOULD_USE_THIRD_PARTY_ROM, false);
        AppKV.setBooleanConfig(context, AppKV.FORCE_ROM_BE_RE_INSTALL, false);
        Log.i(TAG, "deleted rom, freed=" + freed + " rootfsExists=" + rootfs.exists()
                + " archiveExists=" + imported.exists());
        return freed;
    }

    private static long treeSize(File target) {
        if (target == null || !target.exists()) {
            return 0L;
        }
        try (java.util.stream.Stream<Path> walk = Files.walk(target.toPath())) {
            return walk.filter(p -> Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS))
                    .mapToLong(p -> {
                        try {
                            return Files.size(p);
                        } catch (IOException e) {
                            return 0L;
                        }
                    }).sum();
        } catch (Throwable e) {
            return 0L;
        }
    }

    private static void killGuestProcesses(Context context) {
        String rootfsPath = getRootfsDir(context).getAbsolutePath();
        int myPid = Process.myPid();
        for (int pass = 0; pass < 2; pass++) {
            File[] entries = new File("/proc").listFiles();
            if (entries == null) {
                break;
            }
            for (File entry : entries) {
                String name = entry.getName();
                if (name.isEmpty() || !Character.isDigit(name.charAt(0))) {
                    continue;
                }
                int pid;
                try {
                    pid = Integer.parseInt(name);
                } catch (NumberFormatException ignored) {
                    continue;
                }
                if (pid == myPid) {
                    continue;
                }
                boolean match = false;
                try {
                    String cwd = new File(entry, "cwd").getCanonicalPath();
                    if (cwd.equals(rootfsPath) || cwd.startsWith(rootfsPath + "/")) {
                        match = true;
                    }
                } catch (Throwable ignored) {
                }
                if (!match) {
                    try {
                        String exe = new File(entry, "exe").getCanonicalPath();
                        if (exe.startsWith(rootfsPath + "/")) {
                            match = true;
                        }
                    } catch (Throwable ignored) {
                    }
                }
                if (!match) {
                    try (InputStream in = new FileInputStream(new File(entry, "cmdline"))) {
                        byte[] buf = new byte[512];
                        int n = in.read(buf);
                        if (n > 0) {
                            String cmd = new String(buf, 0, n).replace('\0', ' ');
                            if (cmd.contains(rootfsPath)) {
                                match = true;
                            }
                        }
                    } catch (Throwable ignored) {
                    }
                }
                if (match) {
                    try {
                        Process.killProcess(pid);
                    } catch (Throwable ignored) {
                    }
                }
            }
            SystemClock.sleep(350);
        }
    }

    public static void initRootfs(Context context) {
        File propFile = getVendorPropFile(context);
        String language = Locale.getDefault().getLanguage();
        String country = Locale.getDefault().getCountry();

        Properties properties = new Properties();

        properties.setProperty("persist.sys.language", language);
        properties.setProperty("persist.sys.country", country);

        TimeZone timeZone = TimeZone.getDefault();
        String timeZoneID = timeZone.getID();
        Log.i(TAG, "timezone: " + timeZoneID);
        properties.setProperty("persist.sys.timezone", timeZoneID);

        properties.setProperty("ro.sf.lcd_density", String.valueOf(DisplayMetrics.DENSITY_DEVICE_STABLE));

        try (Writer writer = new FileWriter(propFile)) {
            properties.store(writer, null);
        } catch (IOException ignored) {
        }
    }

    public static void ensureBootFiles(Context context) {

        File devDir = new File(getRootfsDir(context), "dev");
        deleteRecursively(new File(devDir, "__properties__"));
        // Binder mount points must be recreated on every cold boot; stale
        // vbinder/vndbinder/hwbinder directories from a previous process can
        // leave the sandboxed binder driver in a broken state (ENOTCONN).
        for (String binderDir : new String[]{"vbinder", "vndbinder", "hwbinder"}) {
            File dir = new File(devDir, binderDir);
            deleteRecursively(dir);
            ensureDir(dir);
            try {
                Os.chmod(dir.getAbsolutePath(), 0777);
            } catch (Exception ignored) {
            }
        }
        ensureDir(new File(devDir, "input"));
        ensureDir(new File(devDir, "socket"));
        ensureDir(new File(devDir, "maps"));

        ensureDir(new File(context.getDataDir(), "socket"));

        createLoaderSymlink(context);

        killOrphanProcess();

        saveLastKmsg(context);
    }

    private static void deleteRecursively(File target) {
        if (target == null || !target.exists()) return;
        if (target.isDirectory()) {
            File[] children = target.listFiles();
            if (children != null) {
                for (File child : children) deleteRecursively(child);
            }
        }
        // noinspection ResultOfMethodCallIgnored
        target.delete();
    }

    private static void createLoaderSymlink(Context context) {
        Path loaderSymlink = new File(context.getDataDir(), "loader64").toPath();
        String loaderPath = getLoaderPath(context);
        try {
            Files.deleteIfExists(loaderSymlink);
            Files.createSymbolicLink(loaderSymlink, Paths.get(loaderPath));
        } catch (IOException e) {
            throw new RuntimeException("symlink loader failed.", e);
        }
        Path rootfsAlias = new File(context.getDataDir(), "r").toPath();
        try {
            Files.deleteIfExists(rootfsAlias);
            Files.createSymbolicLink(rootfsAlias, Paths.get("rootfs"));
        } catch (IOException ignored) {
        }
    }

    private static void killOrphanProcess() {
        for (int i = 0; i < 4; i++) {
            try {
                java.lang.Process process = new ProcessBuilder("sh", "-c",
                        "ps -ef | awk '{if($3==1) print $2}' | xargs kill -9")
                        .redirectErrorStream(true)
                        .start();
                process.waitFor();
            } catch (Throwable ignored) {
            }
            SystemClock.sleep(150);
        }
    }

    private static void saveLastKmsg(Context context) {
        File lastKmsgFile = LogEvents.getLastKmsgFile(context);
        File kmsgFile = LogEvents.getKmsgFile(context);
        try {
            Files.move(kmsgFile.toPath(), lastKmsgFile.toPath(), StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException ignored) {
        }
    }

    public static class RomInfo {
        public String author = DEFAULT_INFO;
        public String version = DEFAULT_INFO;
        public String desc = DEFAULT_INFO;
        public String md5 = "";
        public long code = 0;

        @Override
        public String toString() {
            return "RomInfo{" +
                    "author='" + author + '\'' +
                    ", version='" + version + '\'' +
                    ", md5='" + md5 + '\'' +
                    ", code=" + code +
                    '}';
        }

        public boolean isValid() {
            return this != DEFAULT_ROM_INFO;
        }
    }

    public static final RomInfo DEFAULT_ROM_INFO = new RomInfo();

    public static boolean romExist(Context context) {
        File initFile = new File(getRootfsDir(context), "init");
        return initFile.exists();
    }

    public static RomInfo getCurrentRomInfo(Context context) {
        File infoFile = new File(getRootfsDir(context), ROM_INFO_FILE);
        try (FileInputStream inputStream = new FileInputStream(infoFile)) {
            return getRomInfo(inputStream);
        } catch (Throwable e) {
            return DEFAULT_ROM_INFO;
        }
    }

    public static String getLoaderPath(Context context) {
        ApplicationInfo applicationInfo = context.getApplicationInfo();
        return new File(applicationInfo.nativeLibraryDir, LOADER_FILE).getAbsolutePath();
    }

    public static RomInfo getRomInfo(File rom) {
        try (SevenZFile zFile = new SevenZFile(rom)) {

            SevenZArchiveEntry entry;

            while ((entry = zFile.getNextEntry()) != null) {
                if (entry.getName().equals("rootfs/rom.ini")) {
                    byte[] content = new byte[(int) entry.getSize()];
                    zFile.read(content, 0, content.length);
                    ByteArrayInputStream bais = new ByteArrayInputStream(content);
                    return getRomInfo(bais);
                }
            }
        } catch (Throwable e) {
            LogEvents.trackError(e);
        }
        return DEFAULT_ROM_INFO;
    }

    public static boolean hasImportedRom(Context context) {
        File rom = getImportedRomFile(context);
        return rom.exists() && rom.length() > 0;
    }

    public static RomInfo importRom(Context context, Uri uri) throws IOException {
        if (uri == null) {
            throw new IOException("empty uri");
        }
        File temp = new File(context.getCacheDir(), "rom_import.tmp");
        File target = getImportedRomFile(context);
        // noinspection ResultOfMethodCallIgnored
        temp.delete();

        InputStream inputStream = context.getContentResolver().openInputStream(uri);
        if (inputStream == null) {
            throw new IOException("cannot open input stream");
        }
        try (InputStream in = inputStream;
             OutputStream out = new FileOutputStream(temp)) {
            byte[] buffer = new byte[64 * 1024];
            int count;
            while ((count = in.read(buffer)) > 0) {
                out.write(buffer, 0, count);
            }
        } catch (IOException e) {
            // noinspection ResultOfMethodCallIgnored
            temp.delete();
            throw e;
        }

        RomInfo info = getRomInfo(temp);
        if (!info.isValid()) {
            // noinspection ResultOfMethodCallIgnored
            temp.delete();
            return DEFAULT_ROM_INFO;
        }

        try {
            Files.move(temp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException e) {
            // noinspection ResultOfMethodCallIgnored
            temp.delete();
            throw e;
        }
        return info;
    }

    public static boolean extractImportedRootfs(Context context) {
        File rom = getImportedRomFile(context);
        if (!rom.exists()) {
            return false;
        }
        return extractRootfs(context, rom) == 0;
    }

    /**
     * Deploys the imported ROM archive into rootfs. The stock Android system image
     * is no longer bundled in the APK; a ROM package must be imported first.
     */
    public static boolean extractRootfs(Context context, boolean romExist, boolean needsUpgrade,
                                        boolean forceInstall, boolean use3rdRom) {
        if (!hasImportedRom(context)) {
            return false;
        }
        removeSystemPartition(context);
        removeVendorPartition(context);

        boolean success = extractImportedRootfs(context);
        if (success) {
            resetGuestWallpaper(context);
            resetGuestLauncherWorkspace(context);
        }
        if (forceInstall) {
            AppKV.setBooleanConfig(context, AppKV.FORCE_ROM_BE_RE_INSTALL, false);
        }
        Log.i(TAG, "deploy imported rom: success=" + success + " forceInstall=" + forceInstall);
        return success;
    }

    private static void resetGuestLauncherWorkspace(Context context) {
        File launcherData = new File(getRootfsDir(context), "data/data/com.android.launcher3");
        deleteRecursively(new File(launcherData, "databases"));
    }

    private static void resetGuestWallpaper(Context context) {
        File systemDir = new File(getRootfsDir(context), "data/system");
        deleteWallpaperEntries(systemDir, 0);
    }

    private static void deleteWallpaperEntries(File dir, int depth) {
        if (dir == null || depth > 6) return;
        File[] files = dir.listFiles();
        if (files == null) return;
        for (File f : files) {
            String name = f.getName();
            if (name.startsWith("wallpaper")) {
                if (f.isDirectory()) {
                    SeltranFileOps.deleteDirectory(f);
                } else {

                    f.delete();
                }
            } else if (f.isDirectory()) {
                deleteWallpaperEntries(f, depth + 1);
            }
        }
    }

    private static void showRootfsInstallationFailure(Context context) {

    }

    public static void reboot(Context context) {
        Intent intent = new Intent(context, ai.seltran.vm.Render2Activity.class);
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
        intent.putExtra(ai.seltran.vm.Render2Activity.EXTRA_BOOT_NOW, true);
        context.getApplicationContext().startActivity(intent);

        shutdown(context);
    }

    public static void shutdown(Context context) {
        System.exit(0);
        Process.killProcess(Process.myPid());
    }

    public static boolean extract3rdRootfs(Context context) {
        return extractImportedRootfs(context);
    }

    public static int extractRootfs(Context context, File rootfs7z) {

        return SevenZExtractor.extract(rootfs7z, context.getDataDir());
    }

    public static File getRootfsDir(Context context) {
        return new File(context.getDataDir(), "rootfs");
    }

    public static File getRomSdcardDir(Context context) {
        return new File(getRootfsDir(context), "sdcard");
    }

    public static File getVendorDir(Context context) {
        return new File(getRootfsDir(context), "vendor");
    }

    public static File getVendorPropFile(Context context) {
        return new File(getVendorDir(context), "default.prop");
    }

    public static File getImportedRomFile(Context context) {
        File target = context.getFileStreamPath(CUSTOM_ROM_FILE_NAME);
        File legacy = context.getFileStreamPath(LEGACY_CUSTOM_ROM_FILE_NAME);
        if (!target.exists() && legacy.exists()) {
            // migrate the old third-party ROM cache transparently
            if (!legacy.renameTo(target)) {
                try {
                    Files.move(legacy.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING);
                } catch (IOException ignored) {
                }
            }
        }
        return target;
    }

    public static File get3rdRootfsFile(Context context) {
        return getImportedRomFile(context);
    }

    public static boolean isAndroid12() {
        return Build.VERSION.PREVIEW_SDK_INT + Build.VERSION.SDK_INT == Build.VERSION_CODES.S;
    }

    private static void removePartition(Context context, String partition) {
        File rootfsDir = getRootfsDir(context);
        File systemDir = new File(rootfsDir, partition);

        SeltranFileOps.deleteDirectory(systemDir);
    }

    private static void removeSystemPartition(Context context) {
        removePartition(context, "system");
    }

    private static void removeVendorPartition(Context context) {
        removePartition(context, "vendor");
    }

    private static RomInfo getRomInfo(InputStream in) {
        Properties prop = new Properties();
        try {
            prop.load(in);

            RomInfo info = new RomInfo();
            info.author = prop.getProperty("author");
            info.code = Long.parseLong(prop.getProperty("code"));
            info.version = prop.getProperty("version");
            info.desc = prop.getProperty("desc", DEFAULT_INFO);
            info.md5 = prop.getProperty("md5");
            return info;
        } catch (Throwable e) {
            Log.e(TAG, "read rom info err", e);
            return DEFAULT_ROM_INFO;
        }
    }

    private static void ensureDir(File file) {
        if (file.exists()) {
            return;
        }

        file.mkdirs();
    }
}
