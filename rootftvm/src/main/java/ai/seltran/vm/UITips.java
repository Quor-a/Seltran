package ai.seltran.vm;

import android.app.Activity;

import ai.seltran.vm.utils.AppKV;
import ai.seltran.vm.utils.RomManager;
import ai.seltran.vm.utils.UIHelper;

public class UITips {

    public static boolean checkForAndroid12(Activity activity, Runnable bootCallback) {
        boolean showTips = AppKV.getBooleanConfig(activity, AppKV.SHOW_ANDROID12_TIPS, true);

        if (!RomManager.isAndroid12() || !showTips) {
            bootCallback.run();
            return true;
        }

        UIHelper.getDialogBuilder(activity)
                .setTitle(android.R.string.dialog_alert_title)
                .setMessage(R.string.tips_for_android12)
                .setCancelable(false)
                .setPositiveButton(R.string.i_confirm_it, (dialog, which) -> {
                    dialog.dismiss();

                    confirmForAndroid12(activity, bootCallback);
                })
                .setNegativeButton(R.string.tips_never_show, (dialog, which) -> {
                    dialog.dismiss();

                    confirmForAndroid12(activity, bootCallback);
                })
                .show();

        return false;
    }

    private static void confirmForAndroid12(Activity activity, Runnable callback) {
        UIHelper.getDialogBuilder(activity)
                .setTitle(android.R.string.dialog_alert_title)
                .setCancelable(false)
                .setMessage(R.string.confirm_for_android12)
                .setPositiveButton(R.string.i_confirm_it, (((dialog1, which1) -> {

                    dialog1.dismiss();

                    AppKV.setBooleanConfig(activity, AppKV.SHOW_ANDROID12_TIPS, false);

                    if (callback != null) {
                        callback.run();
                    }
                })))
                .setNegativeButton(android.R.string.cancel, (dialog12, which12) -> dialog12.dismiss())
                .show();
    }
}
