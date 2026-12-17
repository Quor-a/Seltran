package ai.seltran.vm.utils;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.os.Build;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

public class LogEvents {

    private static final RuntimeException BOOT_FAILURE = new RuntimeException("BootFailureException");

    public static void trackError(Throwable e) {
        Log.e("SeltranVM", "internal error", e);
    }

    public static void trackBootFailure(Context context) {
        Log.e("SeltranVM", "virtual machine boot failure");
    }

    public static File getLogcatFile(Context context) {
        return new File(context.getCacheDir(), "logcat.txt");
    }

    public static File getKmsgFile(Context context) {
        return new File(context.getDataDir(), "log.txt");
    }

    public static File getLastKmsgFile(Context context) {
        return new File(context.getDataDir(), "last_kmsg.txt");
    }

    private static class ReportItem {
        File file;
        String entry;

        public static ReportItem create(File file, String entry) {
            ReportItem item = new ReportItem();
            item.file = file;
            item.entry = entry;
            return item;
        }

        public static ReportItem create(File file) {
            return create(file, file.getName());
        }
    }

    public static byte[] getBugreport(Context context) {

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        ZipOutputStream zout = new ZipOutputStream(baos);

        List<ReportItem> reportItems = new ArrayList<>();

        File initLogFile = getKmsgFile(context);
        reportItems.add(ReportItem.create(initLogFile, "kmsg.txt"));

        File lastKmsgFile = getLastKmsgFile(context);
        reportItems.add(ReportItem.create(lastKmsgFile));

        File logcatFile = getLogcatFile(context);
        ProcessBuilder logcat = new ProcessBuilder("logcat", "-d");
        logcat.redirectOutput(logcatFile);
        try {
            Process process = logcat.start();
            process.waitFor();
        } catch (Throwable ignored) {}

        reportItems.add(ReportItem.create(logcatFile));

        File rootfsDir = RomManager.getRootfsDir(context);
        File romDataDir = new File(rootfsDir, "data");
        File tombstoneDir = new File(romDataDir, "tombstones");
        File[] tombstones = tombstoneDir.listFiles();
        if (tombstones != null) {
            for (File tombstone : tombstones) {
                reportItems.add(ReportItem.create(tombstone, "tombstones/" + tombstone.getName()));
            }
        }

        File dataSystemDir = new File(romDataDir, "system");
        File dropboxDir = new File(dataSystemDir, "dropbox");
        File[] dropboxs = dropboxDir.listFiles();
        if (dropboxs != null) {
            for (File dropbox : dropboxs) {
                reportItems.add(ReportItem.create(dropbox, "dropbox/" + dropbox.getName()));
            }
        }

        File procInfo = new File(context.getCacheDir(), "proc.txt");
        ProcessBuilder pb = new ProcessBuilder("ps", "-ef");
        pb.redirectOutput(procInfo);
        try {
            Process process = pb.start();
            process.waitFor();
            reportItems.add(ReportItem.create(procInfo));
        } catch (Throwable ignored) {
        }

        File buildInfo = new File(context.getCacheDir(), "basic.txt");
        try (PrintWriter pw = new PrintWriter(new FileWriter(buildInfo))) {
            pw.println("BRAND: " + Build.BRAND);
            pw.println("MODEL: " + Build.MODEL);
            pw.println("PRODUCT: " + Build.PRODUCT);
            pw.println("MANUFACTURER: " + Build.MANUFACTURER);
            pw.println("SDK: " + Build.VERSION.SDK_INT);
            pw.println("PREVIEW_SDK: " + Build.VERSION.PREVIEW_SDK_INT);
            pw.println("FINGERPRINT: " + Build.FINGERPRINT);
            pw.println("DEVICE: " + Build.DEVICE);

            RomManager.RomInfo romInfo = RomManager.getCurrentRomInfo(context);
            pw.println("ROM: " + romInfo.version);
            PackageInfo packageInfo = context.getPackageManager().getPackageInfo(context.getPackageName(), 0);
            pw.println("PACKAGE: " + packageInfo.packageName);
            pw.println("VERSION: " + packageInfo.versionName);
        } catch (Throwable ignored) {}

        reportItems.add(ReportItem.create(buildInfo));

        for (ReportItem item : reportItems) {
            try {
                ZipEntry ze = new ZipEntry(item.entry);
                zout.putNextEntry(ze);

                byte[] bytes = Files.readAllBytes(item.file.toPath());
                zout.write(bytes, 0, bytes.length);

                zout.closeEntry();
            } catch (IOException ignored) {
            }
        }
        SeltranFileOps.closeSilently(zout);

        return baos.toByteArray();
    }
}
