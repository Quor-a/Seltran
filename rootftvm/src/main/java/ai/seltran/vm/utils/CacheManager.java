package ai.seltran.vm.utils;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;

public class CacheManager {

    private static final byte[] LABEL_LOCK = new byte[0];

    private static SeltranCache sLabelCache;

    public static SeltranCache getLabelCache(Context context) {
        synchronized (LABEL_LOCK) {
            if (sLabelCache != null) {
                return sLabelCache;
            }
            Context appContext = context.getApplicationContext();
            if (appContext == null) {
                appContext = context;
            }

            sLabelCache = SeltranCache.open(appContext, "labelCache");
            return sLabelCache;
        }
    }

    public static String getLabel(Context context, ApplicationInfo info, PackageManager pm) {
        PackageManager packageManager;
        if (pm != null) {
            packageManager = pm;
        } else {
            packageManager = context.getPackageManager();
        }

        if (info == null) {
            return null;
        }

        String key = info.packageName;
        SeltranCache labelCache = getLabelCache(context);
        synchronized (LABEL_LOCK) {
            String label = labelCache.getString(key);
            if (label == null) {

                String label1 = info.loadLabel(packageManager).toString();
                labelCache.putString(key, label1);
                return label1;
            }
            return label;
        }
    }
}
