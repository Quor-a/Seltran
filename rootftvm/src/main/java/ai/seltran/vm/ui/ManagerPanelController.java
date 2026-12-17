package ai.seltran.vm.ui;

import android.app.Activity;
import android.app.ActivityManager;
import android.app.AlertDialog;
import android.content.Context;
import android.graphics.Color;
import android.graphics.Rect;
import android.graphics.drawable.ColorDrawable;
import android.view.Gravity;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.PopupMenu;
import android.widget.PopupWindow;
import android.widget.TextView;

import java.io.File;
import java.util.Locale;

import ai.seltran.vm.R;
import ai.seltran.vm.SeltranStatusManager;
import ai.seltran.vm.utils.AppKV;
import ai.seltran.vm.utils.RomManager;

/**
 * Compact manager home overlaid on Render2Activity's SurfaceView.
 * Keeps the host-resource card and green import FAB, with a small guest window
 * whose size is original to SeltranVM.
 */
public class ManagerPanelController {

    public interface Listener {
        void onImportRom();
        void onStartGuest();
        void onEnterFullscreen();
        void onDeleteRomConfirmed();
        void onSendLogs();
        void onOpenAbout();
        void onGuestWindowBoundsChanged(int left, int top, int width, int height);
    }

    private final Activity mActivity;
    private final Listener mListener;
    private final View mPanel;
    private final View mSurfaceView;
    private final ManagerWindowMaskView mMask;
    private final FrameLayout mWindowOverlay;
    private final View mStateCard;
    private final TextView mStateTitle;
    private final TextView mStateSubtitle;
    private final TextView mPrimaryButton;
    private final TextView mBootingPill;
    private final ImageView mFabImport;
    private final ImageView mFullscreenButton;
    private final View mHostCard;
    private final MemoryRingView mMemoryRing;
    private final TextView mAvailableMemory;
    private final TextView mGuestBudget;
    private final TextView mHostDetailToggle;
    private final TextView mHostDetailText;

    private final Rect mHoleRect = new Rect();
    private int mLastBoundsLeft = -1, mLastBoundsTop = -1, mLastBoundsW = -1, mLastBoundsH = -1;
    private boolean mVisible;
    private boolean mSurfaceReady;
    private boolean mHostDetailExpanded;

    public ManagerPanelController(Activity activity, ViewGroup rootView, View surfaceView, Listener listener) {
        mActivity = activity;
        mListener = listener;
        mSurfaceView = surfaceView;
        mPanel = LayoutInflater.from(activity).inflate(R.layout.view_manager_home, rootView, false);
        mPanel.setVisibility(View.GONE);
        rootView.addView(mPanel, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        mHostCard = mPanel.findViewById(R.id.hostResourceCard);
        mMask = mPanel.findViewById(R.id.managerWindowMask);
        mWindowOverlay = mPanel.findViewById(R.id.managerWindowOverlay);
        mStateCard = mPanel.findViewById(R.id.managerStateCard);
        mStateTitle = mPanel.findViewById(R.id.managerStateTitle);
        mStateSubtitle = mPanel.findViewById(R.id.managerStateSubtitle);
        mPrimaryButton = mPanel.findViewById(R.id.managerPrimaryButton);
        mBootingPill = mPanel.findViewById(R.id.managerBootingPill);
        mFabImport = mPanel.findViewById(R.id.btnFabImport);
        mFullscreenButton = mPanel.findViewById(R.id.btnManagerFullscreen);
        View menuButton = mPanel.findViewById(R.id.btnManagerMenu);
        mMemoryRing = mPanel.findViewById(R.id.hostMemoryRing);
        mAvailableMemory = mPanel.findViewById(R.id.tvAvailableMemory);
        mGuestBudget = mPanel.findViewById(R.id.tvGuestBudget);
        mHostDetailToggle = mPanel.findViewById(R.id.btnHostDetail);
        mHostDetailText = mPanel.findViewById(R.id.tvHostDetail);

        mPanel.addOnLayoutChangeListener((v, l, t, r, b, ol, ot, or, ob) -> {
            if (mVisible) {
                updateWindowGeometry();
            }
        });
        mPanel.post(() -> {
            if (mVisible) {
                updateWindowGeometry();
            }
        });

        mFullscreenButton.setOnClickListener(v -> mListener.onEnterFullscreen());
        mFabImport.setOnClickListener(this::showFabMenu);
        menuButton.setOnClickListener(this::showOverflowMenu);
        mHostDetailToggle.setOnClickListener(v -> toggleHostDetail());
        mPrimaryButton.setOnClickListener(v -> {
            if (hasUsableRom()) {
                mListener.onStartGuest();
            } else {
                mListener.onImportRom();
            }
        });
        applyHostDetailState();
    }

    private int dp(float value) {
        return Math.round(value * mActivity.getResources().getDisplayMetrics().density);
    }

    public View getView() {
        return mPanel;
    }

    public boolean isShown() {
        return mVisible;
    }

    public void show() {
        mVisible = true;
        mPanel.setVisibility(View.VISIBLE);
        refreshHostResources();
        mPanel.post(() -> {
            if (mVisible) {
                updateWindowGeometry();
            }
        });
    }

    public void hide() {
        mVisible = false;
        mPanel.setVisibility(View.GONE);
        resetSurfaceLayout();
    }

    public void onSurfaceReady() {
        mSurfaceReady = true;
        if (mVisible) {
            updateWindowGeometry();
        }
    }

    public void onSurfaceDestroyed() {
        mSurfaceReady = false;
    }

    public void applySurfaceTransformIfShown() {
        if (mVisible) {
            updateWindowGeometry();
        } else {
            resetSurfaceLayout();
        }
    }

    private void resetSurfaceLayout() {
        if (mSurfaceView == null) {
            return;
        }
        ViewGroup.LayoutParams raw = mSurfaceView.getLayoutParams();
        FrameLayout.LayoutParams lp;
        if (raw instanceof FrameLayout.LayoutParams) {
            lp = (FrameLayout.LayoutParams) raw;
        } else {
            lp = new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT);
        }
        lp.width = ViewGroup.LayoutParams.MATCH_PARENT;
        lp.height = ViewGroup.LayoutParams.MATCH_PARENT;
        lp.leftMargin = 0;
        lp.topMargin = 0;
        lp.rightMargin = 0;
        lp.bottomMargin = 0;
        lp.gravity = android.view.Gravity.TOP | android.view.Gravity.START;
        mSurfaceView.setLayoutParams(lp);
        mSurfaceView.setPivotX(0f);
        mSurfaceView.setPivotY(0f);
        mSurfaceView.setScaleX(1f);
        mSurfaceView.setScaleY(1f);
        mSurfaceView.setTranslationX(0f);
        mSurfaceView.setTranslationY(0f);
    }

    private void updateWindowGeometry() {
        if (!mVisible) {
            return;
        }
        int w = mPanel.getWidth();
        int h = mPanel.getHeight();
        if (w <= 0 || h <= 0) {
            return;
        }
        int fallbackTop = dp(296);
        int topStart = mHostCard != null && mHostCard.getHeight() > 0
                ? mHostCard.getBottom() + dp(48) : fallbackTop;
        int bottomMargin = dp(16);
        int sideMargin = dp(12);
        int availH = Math.max(1, h - topStart - bottomMargin);
        // SeltranVM's own compact window width: a little over half the screen,
        // never stretched edge-to-edge like the full desktop.
        float widthFraction = 0.56f;
        float scale = Math.min((w * widthFraction) / (float) w, availH / (float) h);
        int winW = Math.round(w * scale);
        int winH = Math.round(h * scale);
        if (winW > w - sideMargin * 2) {
            winW = w - sideMargin * 2;
            winH = Math.round(winW * h / (float) w);
        }
        if (topStart + winH > h - bottomMargin) {
            winH = Math.max(1, h - bottomMargin - topStart);
            winW = Math.round(winH * w / (float) h);
        }
        int left = (w - winW) / 2;
        int top = topStart + Math.max(0, (availH - winH) / 2);
        int right = left + winW;
        int bottom = top + winH;
        mHoleRect.set(left, top, right, bottom);
        mMask.setHole(mHoleRect);
        if (left != mLastBoundsLeft || top != mLastBoundsTop
                || winW != mLastBoundsW || winH != mLastBoundsH) {
            mLastBoundsLeft = left;
            mLastBoundsTop = top;
            mLastBoundsW = winW;
            mLastBoundsH = winH;
            mListener.onGuestWindowBoundsChanged(left, top, winW, winH);
        }

        ViewGroup.LayoutParams rawLp = mWindowOverlay.getLayoutParams();
        if (rawLp instanceof FrameLayout.LayoutParams) {
            FrameLayout.LayoutParams lp = (FrameLayout.LayoutParams) rawLp;
            if (lp.leftMargin != left || lp.topMargin != top
                    || lp.rightMargin != (w - right) || lp.bottomMargin != (h - bottom)) {
                lp.leftMargin = left;
                lp.topMargin = top;
                lp.rightMargin = w - right;
                lp.bottomMargin = h - bottom;
                mWindowOverlay.setLayoutParams(lp);
            }
        }

        if (mSurfaceView != null && mSurfaceReady && mSurfaceView.getParent() != null) {
            ViewGroup.LayoutParams raw = mSurfaceView.getLayoutParams();
            FrameLayout.LayoutParams lp;
            if (raw instanceof FrameLayout.LayoutParams) {
                lp = (FrameLayout.LayoutParams) raw;
            } else {
                lp = new FrameLayout.LayoutParams(winW, winH);
            }
            if (lp.width != winW || lp.height != winH
                    || lp.leftMargin != left || lp.topMargin != top) {
                lp.width = winW;
                lp.height = winH;
                lp.leftMargin = left;
                lp.topMargin = top;
                lp.rightMargin = 0;
                lp.bottomMargin = 0;
                lp.gravity = android.view.Gravity.TOP | android.view.Gravity.START;
                mSurfaceView.setLayoutParams(lp);
            }
        }
    }

    private void toggleHostDetail() {
        mHostDetailExpanded = !mHostDetailExpanded;
        applyHostDetailState();
    }

    private void applyHostDetailState() {
        mHostDetailText.setVisibility(mHostDetailExpanded ? View.VISIBLE : View.GONE);
        mHostDetailToggle.setText(mHostDetailExpanded
                ? mActivity.getString(R.string.manager_collapse_detail)
                : mActivity.getString(R.string.manager_expand_detail));
    }

    private static String formatGiB(long bytes) {
        return String.format(Locale.US, "%.1f GiB", bytes / 1073741824.0);
    }

    private void refreshHostResources() {
        long total = 0;
        long avail = 0;
        try {
            ActivityManager am = (ActivityManager) mActivity.getSystemService(Context.ACTIVITY_SERVICE);
            if (am != null) {
                ActivityManager.MemoryInfo info = new ActivityManager.MemoryInfo();
                am.getMemoryInfo(info);
                total = info.totalMem;
                avail = info.availMem;
            }
        } catch (Throwable ignored) {
        }
        if (total <= 0) {
            total = Runtime.getRuntime().maxMemory();
        }
        if (avail > total) {
            avail = total;
        }
        int usedPercent = total > 0 ? (int) Math.round((total - avail) * 100.0 / total) : 0;
        long budget = (long) (total * 0.56);
        int cpus = Runtime.getRuntime().availableProcessors();
        int workers = SeltranStatusManager.getInstance().isStarted() ? 1 : 0;

        mMemoryRing.setPercent(usedPercent);
        mAvailableMemory.setText(formatGiB(avail) + " / " + formatGiB(total));
        mGuestBudget.setText(formatGiB(budget));
        mHostDetailText.setText(
                mActivity.getString(R.string.manager_detail_total, formatGiB(total)) + "\n"
                        + mActivity.getString(R.string.manager_detail_budget, formatGiB(budget)) + "\n"
                        + mActivity.getString(R.string.manager_detail_cpu, cpus + " 核"));
    }

    private boolean hasUsableRom() {
        return RomManager.hasImportedRom(mActivity) || RomManager.romExist(mActivity);
    }

    public void refresh(boolean bootStarted, boolean extracting) {
        refreshHostResources();
        boolean started = SeltranStatusManager.getInstance().isStarted();
        boolean deployed = RomManager.romExist(mActivity);
        boolean imported = RomManager.hasImportedRom(mActivity);
        boolean hasUsable = imported || deployed;

        mWindowOverlay.setElevation(mVisible ? 1f : 0f);

        if (started) {
            mWindowOverlay.setVisibility(View.GONE);
            return;
        }
        mWindowOverlay.setVisibility(View.VISIBLE);
        if (bootStarted || extracting) {
            mStateCard.setVisibility(View.GONE);
            mBootingPill.setVisibility(View.VISIBLE);
            mBootingPill.setText(extracting ? R.string.manager_deploying : R.string.manager_status_booting);
            return;
        }

        mBootingPill.setVisibility(View.GONE);
        mStateCard.setVisibility(View.VISIBLE);
        if (!hasUsable) {
            mStateTitle.setText(R.string.manager_state_empty_title);
            mStateSubtitle.setText(R.string.manager_state_empty_subtitle);
            mPrimaryButton.setText(R.string.manager_action_import);
        } else {
            RomManager.RomInfo info = imported
                    ? RomManager.getRomInfo(RomManager.getImportedRomFile(mActivity))
                    : RomManager.getCurrentRomInfo(mActivity);
            mStateTitle.setText(R.string.manager_state_ready_title);
            if (info != null && info.isValid() && info.version != null) {
                String version = info.version;
                int dash = version.indexOf('-');
                if (dash > 0) {
                    version = version.substring(0, dash);
                }
                mStateSubtitle.setText(mActivity.getString(R.string.manager_state_ready_subtitle, version));
            } else {
                mStateSubtitle.setText(R.string.manager_state_ready_subtitle_generic);
            }
            mPrimaryButton.setText(R.string.manager_action_start);
        }
    }

    private void showOverflowMenu(View anchor) {
        PopupMenu popup = new PopupMenu(mActivity, anchor);
        popup.getMenu().add(0, 1, 0, R.string.settings_key_sendlog);
        popup.getMenu().add(0, 2, 1, R.string.settings_key_about);
        popup.setOnMenuItemClickListener(item -> {
            switch (item.getItemId()) {
                case 1:
                    mListener.onSendLogs();
                    return true;
                case 2:
                    mListener.onOpenAbout();
                    return true;
            }
            return false;
        });
        popup.show();
    }

    private void showFabMenu(View anchor) {
        View content = LayoutInflater.from(mActivity)
                .inflate(R.layout.layout_manager_action_popup, (ViewGroup) mPanel, false);
        View importRow = content.findViewById(R.id.popupImportFirmware);
        View deleteRow = content.findViewById(R.id.popupDeleteFirmware);
        boolean canDelete = hasUsableRom();
        deleteRow.setEnabled(canDelete);
        deleteRow.setClickable(canDelete);
        deleteRow.setAlpha(canDelete ? 1f : 0.38f);

        PopupWindow popup = new PopupWindow(content,
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT, true);
        popup.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
        popup.setOutsideTouchable(true);
        popup.setElevation(dp(8));

        importRow.setOnClickListener(v -> {
            popup.dismiss();
            mListener.onImportRom();
        });
        deleteRow.setOnClickListener(v -> {
            if (!hasUsableRom()) {
                return;
            }
            popup.dismiss();
            confirmDeleteRom();
        });

        int unspecified = View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED);
        content.measure(unspecified, unspecified);
        int popupH = content.getMeasuredHeight();
        popup.showAsDropDown(anchor, 0,
                -(anchor.getHeight() + popupH + dp(8)), Gravity.END);
    }

    private void confirmDeleteRom() {
        if (!hasUsableRom()) {
            return;
        }
        new AlertDialog.Builder(mActivity)
                .setTitle(R.string.manager_delete_confirm_title)
                .setMessage(R.string.manager_delete_confirm_message)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.manager_delete_action,
                        (dialog, which) -> mListener.onDeleteRomConfirmed())
                .show();
    }

    private void showDetailDialog() {
        String message;
        if (!hasUsableRom()) {
            message = mActivity.getString(R.string.manager_rom_not_imported);
        } else {
            boolean imported = RomManager.hasImportedRom(mActivity);
            RomManager.RomInfo info = imported
                    ? RomManager.getRomInfo(RomManager.getImportedRomFile(mActivity))
                    : RomManager.getCurrentRomInfo(mActivity);
            if (info == null) {
                info = RomManager.DEFAULT_ROM_INFO;
            }
            File romFile = RomManager.getImportedRomFile(mActivity);
            String packageInfo = romFile.exists()
                    ? String.format(Locale.US, "%s (%.1f MB)", romFile.getName(), romFile.length() / 1048576.0)
                    : mActivity.getString(R.string.manager_status_deployed);
            String status;
            if (SeltranStatusManager.getInstance().isStarted()) {
                status = mActivity.getString(R.string.manager_status_running);
            } else if (RomManager.romExist(mActivity)
                    && !AppKV.getBooleanConfig(mActivity, AppKV.FORCE_ROM_BE_RE_INSTALL, false)) {
                status = mActivity.getString(R.string.manager_status_booting);
            } else {
                status = mActivity.getString(R.string.manager_status_pending);
            }
            message = mActivity.getString(R.string.manager_rom_detail_message,
                    info.author, info.version, info.desc, packageInfo, status);
        }
        new AlertDialog.Builder(mActivity)
                .setTitle(R.string.manager_rom_detail_title)
                .setMessage(message)
                .setPositiveButton(android.R.string.ok, null)
                .show();
    }
}
