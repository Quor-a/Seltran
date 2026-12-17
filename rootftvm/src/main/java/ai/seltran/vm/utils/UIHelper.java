package ai.seltran.vm.utils;

import android.annotation.SuppressLint;
import android.annotation.TargetApi;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.Dialog;
import android.app.ProgressDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Process;
import android.os.SystemClock;
import android.util.TypedValue;

import androidx.annotation.StringRes;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import ai.seltran.vm.R;

public class UIHelper {
    public static final ExecutorService GLOBAL_EXECUTOR = Executors.newCachedThreadPool();

    public static void dismiss(Dialog dialog) {
        if (dialog == null) {
            return;
        }

        try {
            dialog.dismiss();
        } catch (Throwable ignored) {
            ignored.printStackTrace();
        }
    }

    public static void show(Dialog dialog) {
        if (dialog == null) {
            return;
        }

        try {
            dialog.show();
        } catch (Throwable ignored) {
            ignored.printStackTrace();
        }
    }

    public static AlertDialog.Builder getDialogBuilder(Context context) {
        AlertDialog.Builder builder = new AlertDialog.Builder(context);
        builder.setIcon(R.drawable.ic_rootft_launcher);
        return builder;
    }

    public static ProgressDialog getProgressDialog(Context context) {
        ProgressDialog dialog = new ProgressDialog(context);
        dialog.setIcon(R.drawable.ic_rootft_launcher);
        dialog.setTitle(R.string.progress_dialog_title);
        return dialog;
    }

    public static ProgressDialog getNumberProgressDialog(Context context) {
        ProgressDialog dialog = new ProgressDialog(context);
        dialog.setTitle(R.string.progress_dialog_title);
        dialog.setIcon(R.drawable.ic_rootft_launcher);
        dialog.setProgressStyle(ProgressDialog.STYLE_HORIZONTAL);
        dialog.setIndeterminate(false);
        dialog.setCancelable(false);
        return dialog;
    }

    public static int dpToPx(Context context, int dp) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, dp,
                context.getResources().getDisplayMetrics());
    }

    public static List<ApplicationInfo> getInstalledApplications(PackageManager packageManager) {
        if (packageManager == null) {
            return Collections.emptyList();
        }

        @SuppressLint("WrongConstant")
        List<ApplicationInfo> installedApplications = packageManager.getInstalledApplications(PackageManager.GET_UNINSTALLED_PACKAGES
                | PackageManager.GET_DISABLED_COMPONENTS);
        int userApp = 0;
        for (ApplicationInfo installedApplication : installedApplications) {
            if ((installedApplication.flags & ApplicationInfo.FLAG_SYSTEM) == 0) {
                if (userApp++ > 3) {
                    return installedApplications;
                }
            }
        }

        List<ApplicationInfo> applicationInfos = new ArrayList<>();
        for (int uid = 0; uid <= Process.LAST_APPLICATION_UID; uid++) {
            String[] packagesForUid = packageManager.getPackagesForUid(uid);
            if (packagesForUid == null || packagesForUid.length == 0) {
                continue;
            }
            for (String pkg : packagesForUid) {
                try {
                    ApplicationInfo applicationInfo = packageManager.getApplicationInfo(pkg, 0);
                    applicationInfos.add(applicationInfo);
                } catch (PackageManager.NameNotFoundException ignored) {
                }
            }
        }

        return applicationInfos;
    }

    public static String toModuleScope(Set<String> scopes) {
        if (scopes == null || scopes.isEmpty()) {
            return "";
        }

        StringBuilder sb = new StringBuilder();
        int size = scopes.size();

        int i = 0;
        for (String scope : scopes) {
            sb.append(scope);

            if (i++ < size - 1) {
                sb.append(',');
            }

        }
        return sb.toString();
    }

    public static void shareText(Context context, @StringRes int shareTitle, String extraText) {
        Intent intent = new Intent(Intent.ACTION_SEND);
        intent.setType("text/plain");
        intent.putExtra(Intent.EXTRA_SUBJECT, context.getString(shareTitle));
        intent.putExtra(Intent.EXTRA_TEXT, extraText);
        intent.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        context.startActivity(
                Intent.createChooser(intent, context.getString(shareTitle)));
    }

    public static String paste(Context context) {
        ClipboardManager manager = (ClipboardManager) context.getSystemService(Context.CLIPBOARD_SERVICE);
        if (manager == null) {
            return null;
        }
        boolean hasPrimaryClip = manager.hasPrimaryClip();
        if (!hasPrimaryClip) {
            return null;
        }
        ClipData primaryClip = manager.getPrimaryClip();
        if (primaryClip == null) {
            return null;
        }
        if (primaryClip.getItemCount() <= 0) {
            return null;
        }
        CharSequence addedText = primaryClip.getItemAt(0).getText();
        return String.valueOf(addedText);
    }

    public static void startActivity(Context context, Class<?> clazz) {
        if (context == null) {
            return;
        }

        Intent intent = new Intent(context, clazz);

        if (!(context instanceof Activity)) {
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        }

        try {
            context.startActivity(intent);
        } catch (Throwable ignored) {
        }
    }

    @TargetApi(Build.VERSION_CODES.LOLLIPOP)
    private static boolean isVM64(Set<String> supportedABIs) {
        if (Build.SUPPORTED_64_BIT_ABIS.length == 0) {
            return false;
        }

        if (supportedABIs == null || supportedABIs.isEmpty()) {
            return true;
        }

        for (String supportedAbi : supportedABIs) {
            if ("arm64-v8a".endsWith(supportedAbi) || "x86_64".equals(supportedAbi) || "mips64".equals(supportedAbi)) {
                return true;
            }
        }

        return false;
    }

    private static Set<String> getABIsFromApk(String apk) {
        try (ZipFile apkFile = new ZipFile(apk)) {
            Enumeration<? extends ZipEntry> entries = apkFile.entries();
            Set<String> supportedABIs = new HashSet<String>();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();
                if (name.contains("../")) {
                    continue;
                }
                if (name.startsWith("lib/") && !entry.isDirectory() && name.endsWith(".so")) {
                    String supportedAbi = name.substring(name.indexOf("/") + 1, name.lastIndexOf("/"));
                    supportedABIs.add(supportedAbi);
                }
            }
            return supportedABIs;
        } catch (Exception e) {
            e.printStackTrace();
        }

        return null;
    }

    public static boolean isApk64(String apk) {
        long start = SystemClock.elapsedRealtime();
        Set<String> abIsFromApk = getABIsFromApk(apk);
        return isVM64(abIsFromApk);
    }

    @SuppressWarnings("JavaReflectionMemberAccess")
    @SuppressLint("DiscouragedPrivateApi")
    public static boolean isAppSupport64bit(ApplicationInfo info) {
        try {

            Field primaryCpuAbiField = ApplicationInfo.class.getDeclaredField("primaryCpuAbi");
            String primaryCpuAbi = (String) primaryCpuAbiField.get(info);
            if (primaryCpuAbi == null) {

                return true;
            }

            return Arrays.asList("arm64-v8a", "x86_64").contains(primaryCpuAbi.toLowerCase());
        } catch (Throwable e) {
            return isApk64(info.sourceDir);
        }
    }
}
