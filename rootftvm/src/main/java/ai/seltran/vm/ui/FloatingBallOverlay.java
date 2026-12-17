package ai.seltran.vm.ui;

import android.app.Activity;
import android.app.Application;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.provider.DocumentsContract;
import android.view.LayoutInflater;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewConfiguration;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.lang.ref.WeakReference;

import ai.seltran.vm.R;
import ai.seltran.vm.Render2Activity;
import ai.seltran.vm.utils.RomManager;
import ai.seltran.vm.utils.UIHelper;

/**
 * In-app floating quick-control menu. Attaches to the resumed Activity's content
 * root so it floats above every SeltranVM page (including Render2 virtual
 * desktop) without system overlay permission.
 *
 * Default state is a collapsed edge tab. Tapping the tab directly opens the
 * action menu (no intermediate floating-ball layer); tapping outside collapses
 * it back to the edge tab.
 */
public class FloatingBallOverlay implements Application.ActivityLifecycleCallbacks {

    private static FloatingBallOverlay sInstance;

    private static boolean sHandleOnLeft = false;
    private static float sHandleCenterFraction = 0.58f;

    private final Context mAppContext;
    private final LayoutInflater mInflater;
    private final int mTouchSlop;

    private WeakReference<Activity> mHostActivity;
    private FrameLayout mOverlayRoot;
    private View mScrim;
    private View mHandle;
    private View mHandleArrow;
    private LinearLayout mMenuContainer;
    private View mMenuView;

    private boolean mCollapsed = true;
    private boolean mHandleOnLeft = false;
    private float mHandleTop;
    private boolean mHandleDragging;
    private float mDownRawX;
    private float mDownRawY;
    private float mDownTransX;
    private float mDownTransY;

    private FloatingBallOverlay(Context context) {
        mAppContext = context.getApplicationContext();
        mInflater = LayoutInflater.from(mAppContext);
        mTouchSlop = ViewConfiguration.get(mAppContext).getScaledTouchSlop();
    }

    public static synchronized FloatingBallOverlay getInstance(Context context) {
        if (sInstance == null) {
            sInstance = new FloatingBallOverlay(context);
        }
        return sInstance;
    }

    private int dp(int value) {
        return Math.round(value * mAppContext.getResources().getDisplayMetrics().density);
    }

    private void attachTo(Activity activity) {
        if (activity == null || activity.isFinishing()) {
            return;
        }
        ViewGroup content = activity.findViewById(android.R.id.content);
        if (content == null) {
            return;
        }
        detach();
        try {
            FrameLayout root = (FrameLayout) mInflater.inflate(R.layout.layout_floating_overlay, content, false);
            mOverlayRoot = root;
            mHostActivity = new WeakReference<>(activity);
            mScrim = root.findViewById(R.id.floatingScrim);
            mHandle = root.findViewById(R.id.floatingHandle);
            mHandleArrow = root.findViewById(R.id.floatingHandleArrow);
            mMenuContainer = root.findViewById(R.id.floatingBallContainer);
            mMenuView = root.findViewById(R.id.floatingMenu);
            mMenuView.setVisibility(View.GONE);
            mMenuContainer.setVisibility(View.GONE);
            mCollapsed = true;
            mHandleOnLeft = sHandleOnLeft;
            mScrim.setOnClickListener(v -> collapseToHandle());
            mHandle.setOnClickListener(v -> expandMenu());
            setupHandleTouch();
            setupMenuActions();
            root.addOnLayoutChangeListener((v, l, t, r, b, ol, ot, or, ob) -> {
                if (mOverlayRoot == null || mHandle == null) {
                    return;
                }
                if (mCollapsed) {
                    positionHandle();
                    mHandle.setVisibility(View.VISIBLE);
                } else {
                    positionExpandedMenu();
                }
            });
            content.addView(root, new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
            root.setElevation(dp(6));
            root.post(() -> {
                if (mOverlayRoot == null) {
                    return;
                }
                if (mCollapsed) {
                    positionHandle();
                    mHandle.setVisibility(View.VISIBLE);
                }
            });
        } catch (Throwable ignored) {
            detach();
        }
    }

    private void detach() {
        if (mOverlayRoot != null && mOverlayRoot.getParent() instanceof ViewGroup) {
            try {
                ((ViewGroup) mOverlayRoot.getParent()).removeView(mOverlayRoot);
            } catch (Throwable ignored) {
            }
        }
        mOverlayRoot = null;
        mScrim = null;
        mHandle = null;
        mHandleArrow = null;
        mMenuContainer = null;
        mMenuView = null;
        mCollapsed = true;
        mHostActivity = null;
    }

    private void positionHandle() {
        if (mOverlayRoot == null || mHandle == null) {
            return;
        }
        int rootW = mOverlayRoot.getWidth();
        int rootH = mOverlayRoot.getHeight();
        int handleW = mHandle.getWidth();
        int handleH = mHandle.getHeight();
        if (rootW <= 0 || rootH <= 0) {
            return;
        }
        if (handleW <= 0) {
            handleW = dp(26);
        }
        if (handleH <= 0) {
            handleH = dp(64);
        }
        float centerY = sHandleCenterFraction * rootH;
        float top = centerY - handleH / 2f;
        top = Math.max(dp(8), Math.min(rootH - handleH - dp(8), top));
        mHandleTop = top;
        mHandle.setRotation(mHandleOnLeft ? 180f : 0f);
        mHandle.setTranslationX(mHandleOnLeft ? 0f : rootW - handleW);
        mHandle.setTranslationY(top);
        if (mHandleArrow != null) {
            mHandleArrow.setVisibility(View.VISIBLE);
        }
    }

    private void setupHandleTouch() {
        if (mHandle == null) {
            return;
        }
        mHandle.setOnTouchListener((v, event) -> {
            switch (event.getActionMasked()) {
                case MotionEvent.ACTION_DOWN:
                    mHandleDragging = false;
                    mDownRawX = event.getRawX();
                    mDownRawY = event.getRawY();
                    mDownTransX = v.getTranslationX();
                    mDownTransY = v.getTranslationY();
                    return true;
                case MotionEvent.ACTION_MOVE: {
                    float dx = event.getRawX() - mDownRawX;
                    float dy = event.getRawY() - mDownRawY;
                    if (!mHandleDragging && Math.hypot(dx, dy) > mTouchSlop) {
                        mHandleDragging = true;
                    }
                    if (mHandleDragging && mOverlayRoot != null) {
                        int rootW = mOverlayRoot.getWidth();
                        int rootH = mOverlayRoot.getHeight();
                        int handleW = v.getWidth() > 0 ? v.getWidth() : dp(26);
                        int handleH = v.getHeight() > 0 ? v.getHeight() : dp(64);
                        float tx = Math.max(0f, Math.min(rootW - handleW, mDownTransX + dx));
                        float ty = Math.max(0f, Math.min(rootH - handleH, mDownTransY + dy));
                        v.setTranslationX(tx);
                        v.setTranslationY(ty);
                    }
                    return true;
                }
                case MotionEvent.ACTION_UP:
                    if (mHandleDragging) {
                        snapHandleToEdge(v);
                        mHandleDragging = false;
                    } else {
                        v.performClick();
                    }
                    return true;
                case MotionEvent.ACTION_CANCEL:
                    if (mHandleDragging) {
                        snapHandleToEdge(v);
                        mHandleDragging = false;
                    }
                    return true;
            }
            return false;
        });
    }

    private void snapHandleToEdge(View handle) {
        if (mOverlayRoot == null || handle == null) {
            return;
        }
        int rootW = mOverlayRoot.getWidth();
        int rootH = mOverlayRoot.getHeight();
        int handleW = handle.getWidth() > 0 ? handle.getWidth() : dp(26);
        int handleH = handle.getHeight() > 0 ? handle.getHeight() : dp(64);
        if (rootW <= 0 || rootH <= 0) {
            return;
        }
        float centerX = handle.getTranslationX() + handleW / 2f;
        boolean onLeft = centerX < rootW / 2f;
        sHandleOnLeft = onLeft;
        mHandleOnLeft = onLeft;
        float centerY = handle.getTranslationY() + handleH / 2f;
        sHandleCenterFraction = Math.max(0.05f, Math.min(0.95f, centerY / rootH));
        positionHandle();
    }

    private void expandMenu() {
        if (!mCollapsed || mOverlayRoot == null || mMenuContainer == null || mMenuView == null) {
            return;
        }
        mCollapsed = false;
        if (mHandle != null) {
            mHandle.setVisibility(View.GONE);
        }
        if (mScrim != null) {
            mScrim.setVisibility(View.VISIBLE);
        }
        mMenuContainer.setVisibility(View.VISIBLE);
        mMenuView.setVisibility(View.VISIBLE);
        mMenuContainer.post(this::positionExpandedMenu);
    }

    private void positionExpandedMenu() {
        if (mCollapsed || mOverlayRoot == null || mMenuContainer == null || mMenuView == null) {
            return;
        }
        int rootW = mOverlayRoot.getWidth();
        int rootH = mOverlayRoot.getHeight();
        int menuW = mMenuView.getWidth() > 0 ? mMenuView.getWidth() : dp(164);
        int menuH = mMenuView.getHeight();
        int handleH = mHandle != null && mHandle.getHeight() > 0 ? mHandle.getHeight() : dp(64);
        if (rootW <= 0 || rootH <= 0 || menuH <= 0) {
            return;
        }
        float desiredLeft = mHandleOnLeft
                ? dp(34)
                : rootW - dp(34) - menuW;
        desiredLeft = Math.max(dp(8), Math.min(rootW - menuW - dp(8), desiredLeft));
        float desiredTop = mHandleTop + handleH / 2f - menuH / 2f;
        desiredTop = Math.max(dp(8), Math.min(rootH - menuH - dp(8), desiredTop));
        float tx = desiredLeft - mMenuContainer.getLeft();
        float ty = desiredTop - mMenuContainer.getTop();
        mMenuContainer.setTranslationX(tx);
        mMenuContainer.setTranslationY(ty);
    }

    private void collapseToHandle() {
        if (mCollapsed) {
            return;
        }
        mCollapsed = true;
        if (mScrim != null) {
            mScrim.setVisibility(View.GONE);
        }
        if (mMenuView != null) {
            mMenuView.setVisibility(View.GONE);
        }
        if (mMenuContainer != null) {
            mMenuContainer.setVisibility(View.GONE);
        }
        if (mHandle != null) {
            mHandle.setVisibility(View.VISIBLE);
            positionHandle();
        }
    }

    private void setupMenuActions() {
        mMenuView.findViewById(R.id.ballActionHome).setOnClickListener(v -> {
            collapseToHandle();
            goToHostDesktop();
        });
        mMenuView.findViewById(R.id.ballActionManager).setOnClickListener(v -> {
            collapseToHandle();
            try {
                Context ctx = context();
                Intent intent = new Intent(ctx, Render2Activity.class);
                intent.putExtra(Render2Activity.EXTRA_SHOW_MANAGER, true);
                if (ctx instanceof Activity) {
                    intent.addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
                } else {
                    intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                }
                ctx.startActivity(intent);
            } catch (Throwable ignored) {
            }
        });
        mMenuView.findViewById(R.id.ballActionReboot).setOnClickListener(v -> {
            collapseToHandle();
            RomManager.reboot(context());
        });
        mMenuView.findViewById(R.id.ballActionShutdown).setOnClickListener(v -> {
            collapseToHandle();
            RomManager.shutdown(context());
        });
        mMenuView.findViewById(R.id.ballActionFiles).setOnClickListener(v -> {
            collapseToHandle();
            openFileManager();
        });
        mMenuView.findViewById(R.id.ballActionImportApp).setOnClickListener(v -> {
            collapseToHandle();
            UIHelper.startActivity(context(), SelectAppActivity.class);
        });
    }

    private void goToHostDesktop() {
        try {
            Intent home = Intent.makeMainSelectorActivity(
                    Intent.ACTION_MAIN, Intent.CATEGORY_HOME);
            home.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            context().startActivity(home);
        } catch (Throwable ignored) {
        }
    }

    private Context context() {
        Activity activity = mHostActivity != null ? mHostActivity.get() : null;
        return activity != null ? activity : mAppContext;
    }

    private void openFileManager() {
        try {
            Intent intent = new Intent(Intent.ACTION_VIEW);
            intent.setType(DocumentsContract.Document.MIME_TYPE_DIR);
            Context ctx = context();
            if (!(ctx instanceof Activity)) {
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            }
            ctx.startActivity(intent);
        } catch (Throwable t) {
            Toast.makeText(mAppContext, R.string.settings_key_manage_files, Toast.LENGTH_SHORT).show();
        }
    }

    @Override
    public void onActivityCreated(@NonNull Activity activity, @Nullable Bundle savedInstanceState) {
    }

    @Override
    public void onActivityStarted(@NonNull Activity activity) {
    }

    /** 只服务 rootft 自己的页面；主 App 的聊天/设置等页面不挂虚拟手机把手。 */
    private static boolean isRootftActivity(Activity activity) {
        return activity != null && activity.getClass().getName().startsWith("ai.seltran.vm.");
    }

    @Override
    public void onActivityResumed(@NonNull Activity activity) {
        if (!isRootftActivity(activity)) {
            if (mHostActivity != null && mHostActivity.get() == activity) {
                detach();
            }
            return;
        }
        if (mHostActivity != null && mHostActivity.get() == activity && mOverlayRoot != null
                && mOverlayRoot.getParent() != null) {
            return;
        }
        attachTo(activity);
    }

    @Override
    public void onActivityPaused(@NonNull Activity activity) {
    }

    @Override
    public void onActivityStopped(@NonNull Activity activity) {
        if (mHostActivity != null && mHostActivity.get() == activity) {
            detach();
        }
    }

    @Override
    public void onActivitySaveInstanceState(@NonNull Activity activity, @NonNull Bundle outState) {
    }

    @Override
    public void onActivityDestroyed(@NonNull Activity activity) {
        if (mHostActivity != null && mHostActivity.get() == activity) {
            detach();
        }
    }
}
