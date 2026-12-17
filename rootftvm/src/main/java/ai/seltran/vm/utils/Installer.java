package ai.seltran.vm.utils;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Handler;
import android.os.Looper;
import android.text.TextUtils;
import android.util.Log;
import android.widget.Toast;

import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import ai.seltran.vm.R;

public class Installer {

    public interface InstallResult {
        void onSuccess(List<File> files);

        void onFail(List<File> files, String msg);
    }

    private static final String TAG = "Installer";
    private static final String ADB_HOST = "127.0.0.1";
    private static final int ADB_GUEST_PORT = 22122;

    public static final int REQUEST_INSTALL_APP = 101;

    public static void installAsync(Context context, String path, InstallResult callback) {
        installAsync(context, Collections.singletonList(new File(path)), callback);
    }

    public static void installAsync(Context context, List<File> files, InstallResult callback) {
        new Thread(() -> install(context.getApplicationContext(), files, callback), "seltran-install").start();
    }

    private static void postSuccess(List<File> files, InstallResult callback) {
        if (callback == null) return;
        new Handler(Looper.getMainLooper()).post(() -> callback.onSuccess(files));
    }

    private static void postFail(List<File> files, String msg, InstallResult callback) {
        if (callback == null) return;
        new Handler(Looper.getMainLooper()).post(() -> callback.onFail(files, msg));
    }

    public static void install(Context context, List<File> files, InstallResult callback) {
        if (files == null || files.isEmpty()) {
            postFail(files, "No APK files", callback);
            return;
        }
        SeltranAdbClient adb = null;
        List<String> remotePaths = new ArrayList<>();
        try {
            adb = new SeltranAdbClient(ADB_HOST, ADB_GUEST_PORT, 5000);
            String stamp = String.valueOf(System.currentTimeMillis());
            for (int i = 0; i < files.size(); i++) {
                File f = files.get(i);
                if (!f.isFile()) throw new IllegalArgumentException("File not found: " + f.getName());
                String remote = "/data/local/tmp/seltran_" + stamp + "_" + i + ".apk";
                Log.i(TAG, "push " + f.getAbsolutePath() + " -> " + remote + " (" + f.length() + " bytes)");
                adb.pushFile(f, remote);
                remotePaths.add(remote);
            }

            StringBuilder cmd = new StringBuilder();
            if (files.size() == 1) {
                cmd.append("pm install -t -r ").append(shellQuote(remotePaths.get(0)));
            } else {
                cmd.append("pm install-multiple -t -r");
                for (String p : remotePaths) cmd.append(' ').append(shellQuote(p));
            }
            Log.i(TAG, "shell: " + cmd);
            String output = adb.shell(cmd.toString());
            Log.i(TAG, "install output: " + output);
            if (!output.contains("Success")) {
                postFail(files, output.trim(), callback);
                return;
            }
            postSuccess(files, callback);
        } catch (Throwable e) {
            Log.e(TAG, "install failed", e);
            postFail(files, e.getClass().getSimpleName() + ": " + e.getMessage(), callback);
        } finally {
            if (adb != null) {
                try {
                    StringBuilder rm = new StringBuilder("rm -f");
                    for (String p : remotePaths) rm.append(' ').append(shellQuote(p));
                    if (!remotePaths.isEmpty()) adb.shell(rm.toString());
                } catch (Throwable ignored) {
                }
                adb.close();
            }
        }
    }

    private static String shellQuote(String s) {
        return "'" + s.replace("'", "'\\''") + "'";
    }

    public static boolean checkFile(Context context, List<File> files) {
        boolean valid = true;
        for (File file : files) {
            if (!checkFile(context, file.getAbsolutePath())) {
                valid = false;
                break;
            }
        }
        return valid;
    }

    public static boolean checkFile(Context context, String path) {
        if (path == null) return false;
        PackageManager pm = context.getPackageManager();
        if (pm == null) return false;
        PackageInfo packageInfo = pm.getPackageArchiveInfo(path, 0);
        if (packageInfo == null) {
            Toast.makeText(context.getApplicationContext(), R.string.check_file_invlid_apk, Toast.LENGTH_SHORT).show();
            return false;
        }
        String packageName = packageInfo.packageName;
        if (TextUtils.equals(packageName, context.getPackageName())) {
            Toast.makeText(context.getApplicationContext(), R.string.check_file_create_self_tip, Toast.LENGTH_SHORT).show();
            return false;
        }
        return true;
    }
}
