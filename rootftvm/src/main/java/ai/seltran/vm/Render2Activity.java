package ai.seltran.vm;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.ProgressDialog;
import android.content.Intent;
import android.graphics.Matrix;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.util.DisplayMetrics;
import android.util.Log;
import android.view.Display;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.Surface;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.FrameLayout;
import android.widget.RelativeLayout;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.FileProvider;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import ai.seltran.vm.ui.AboutActivity;
import ai.seltran.vm.ui.ManagerPanelController;
import ai.seltran.vm.utils.AppKV;
import ai.seltran.vm.utils.LogEvents;
import ai.seltran.vm.utils.SeltranWindowChrome;
import ai.seltran.vm.utils.RomManager;
import ai.seltran.vm.utils.UIHelper;

public class Render2Activity extends Activity implements View.OnTouchListener {

    private static final String TAG = "Render2Activity";
    private static final int REQUEST_IMPORT_ROM = 3001;

    private SurfaceView mSurfaceView;

    private ViewGroup mRootView;
    private SeltranBootAnimationView mBootAnimView;
    private View mLoadingLayout;
    private int mSurfaceWidth;
    private int mSurfaceHeight;
    private int mGuestWidth;
    private int mGuestHeight;

    public static final String EXTRA_BOOT_NOW = "boot_now";
    public static final String EXTRA_SHOW_MANAGER = "show_manager";

    private final AtomicBoolean mIsExtracting = new AtomicBoolean(false);
    private boolean mBootNow = false;
    private boolean mBootStarted = false;
    private boolean mManagerVisible = false;
    private boolean mImporting = false;
    private ManagerPanelController mManagerPanel;

    private final Handler mHandler = new Handler(Looper.getMainLooper());
    private final Runnable mManagerPoller = new Runnable() {
        @Override
        public void run() {
            refreshManagerPanel();
            if (mManagerVisible) {
                mHandler.postDelayed(this, 800);
            }
        }
    };

    private final SurfaceHolder.Callback mSurfaceCallback = new SurfaceHolder.Callback() {
        @Override
        public void surfaceCreated(@NonNull SurfaceHolder holder) {
            Surface surface = holder.getSurface();
            WindowManager windowManager = getWindowManager();
            Display defaultDisplay = windowManager.getDefaultDisplay();
            DisplayMetrics displayMetrics = new DisplayMetrics();
            defaultDisplay.getRealMetrics(displayMetrics);

            float xdpi = displayMetrics.xdpi;
            float ydpi = displayMetrics.ydpi;

            if (mGuestWidth <= 0 || mGuestHeight <= 0) {
                int gw = mSurfaceView.getWidth();
                int gh = mSurfaceView.getHeight();
                if (gw <= 0 || gh <= 0) {
                    gw = displayMetrics.widthPixels;
                    gh = displayMetrics.heightPixels;
                }
                mGuestWidth = gw;
                mGuestHeight = gh;
            }
            Log.i(TAG, "surfaceCreated guest=" + mGuestWidth + "x" + mGuestHeight);

            Renderer.init(surface, RomManager.getLoaderPath(getApplicationContext()), xdpi, ydpi, (int) getBestFps());
            if (mManagerPanel != null) {
                mManagerPanel.onSurfaceReady();
            }
        }

        @Override
        public void surfaceChanged(@NonNull SurfaceHolder holder, int format, int width, int height) {
            mSurfaceWidth = width;
            mSurfaceHeight = height;
            Surface surface = holder.getSurface();
            int fbW = mGuestWidth > 0 ? mGuestWidth : width;
            int fbH = mGuestHeight > 0 ? mGuestHeight : height;
            Renderer.resetWindow(surface, 0, 0, width, height, fbW, fbH);
            Log.i(TAG, "surfaceChanged: " + width + "x" + height + " fb " + fbW + "x" + fbH);
            if (mManagerPanel != null) {
                mManagerPanel.applySurfaceTransformIfShown();
            }
        }

        @Override
        public void surfaceDestroyed(@NonNull SurfaceHolder holder) {
            if (mManagerPanel != null) {
                mManagerPanel.onSurfaceDestroyed();
            }
            Renderer.removeWindow(holder.getSurface());
            Log.i(TAG, "surfaceDestroyed!");
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        boolean started = SeltranStatusManager.getInstance().isStarted();
        Log.i(TAG, "onCreate: " + savedInstanceState + " isStarted: " + started);

        if (!started) {
            SeltranStatusManager.getInstance().reset();
        }

        SeltranWindowChrome.applyImmersive(getWindow());

        super.onCreate(savedInstanceState);
        // 系统回收进程后恢复 Activity 不会经过 Rootft.open()，这里补一次幂等初始化。
        Rootft.ensureInit(getApplicationContext());
        mBootNow = getIntent() != null && getIntent().getBooleanExtra(EXTRA_BOOT_NOW, false)
                && !getIntent().getBooleanExtra(EXTRA_SHOW_MANAGER, false);

        setContentView(R.layout.ac_render);
        mRootView = findViewById(R.id.root);

        mSurfaceView = new SurfaceView(this);
        mSurfaceView.getHolder().addCallback(mSurfaceCallback);
        mSurfaceView.setOnTouchListener(this);

        mLoadingLayout = findViewById(R.id.loadingLayout);
        mBootAnimView = findViewById(R.id.loading);

        mManagerPanel = new ManagerPanelController(this, mRootView, mSurfaceView,
                new ManagerPanelController.Listener() {
                    @Override
                    public void onImportRom() {
                        launchRomPicker();
                    }

                    @Override
                    public void onStartGuest() {
                        startGuestFromManager();
                    }

                    @Override
                    public void onEnterFullscreen() {
                        enterFullscreenGuest();
                    }

                    @Override
                    public void onDeleteRomConfirmed() {
                        deleteRomNow();
                    }

                    @Override
                    public void onSendLogs() {
                        shareBugreport();
                    }

                    @Override
                    public void onOpenAbout() {
                        UIHelper.startActivity(Render2Activity.this, AboutActivity.class);
                    }

                    @Override
                    public void onGuestWindowBoundsChanged(int left, int top, int width, int height) {
                        applyLoadingLayoutBounds(left, top, width, height);
                    }
                });

        UITips.checkForAndroid12(this, this::bootSystem);
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        boolean showManager = intent != null && intent.getBooleanExtra(EXTRA_SHOW_MANAGER, false);
        boolean bootNow = intent != null && intent.getBooleanExtra(EXTRA_BOOT_NOW, false);
        boolean forceInstall = AppKV.getBooleanConfig(getApplicationContext(), AppKV.FORCE_ROM_BE_RE_INSTALL, false);
        if (showManager || !bootNow) {
            mBootNow = false;
            showManagerPanel();
            boolean started = SeltranStatusManager.getInstance().isStarted();
            if (started && !forceInstall) {
                attachRunningGuest();
                refreshManagerPanel();
            } else {
                maybeSilentBootBehindManager();
            }
            return;
        }
        mBootNow = true;
        if (SeltranStatusManager.getInstance().isStarted() && !forceInstall) {
            hideManagerPanel();
            attachRunningGuest();
            return;
        }
        if (mBootStarted && !forceInstall && RomManager.romExist(this)) {
            hideManagerPanel();
            refreshSurface();
            return;
        }
        hideManagerPanel();
        bootSystem();
    }

    @Override
    protected void onRestoreInstanceState(@NonNull Bundle savedInstanceState) {
        super.onRestoreInstanceState(savedInstanceState);
        Log.i(TAG, "onRestoreInstanceState: " + savedInstanceState);
    }

    private void bootSystem() {
        boolean started = SeltranStatusManager.getInstance().isStarted();
        boolean romExist = RomManager.romExist(this);
        boolean forceInstall = AppKV.getBooleanConfig(getApplicationContext(), AppKV.FORCE_ROM_BE_RE_INSTALL, false);
        boolean hasImportedRom = RomManager.hasImportedRom(this);

        if (!mBootNow) {
            // Opening the APK always lands on the manager page with the small
            // embedded guest window. A deployed ROM silently boots behind it.
            showManagerPanel();
            if (started && !forceInstall) {
                attachRunningGuest();
            } else {
                maybeSilentBootBehindManager();
            }
            refreshManagerPanel();
            return;
        }

        if (started && !forceInstall) {
            attachRunningGuest();
            return;
        }

        if (!romExist || forceInstall) {
            if (!hasImportedRom) {
                showManagerPanel();
                refreshManagerPanel();
                return;
            }
            startRootfsExtraction(romExist, forceInstall);
        } else {
            mRootView.addView(mSurfaceView, 0);
            showBootingProcedure();
        }
    }

    private void maybeSilentBootBehindManager() {
        boolean started = SeltranStatusManager.getInstance().isStarted();
        boolean romExist = RomManager.romExist(this);
        boolean forceInstall = AppKV.getBooleanConfig(getApplicationContext(), AppKV.FORCE_ROM_BE_RE_INSTALL, false);
        if (started || mBootStarted || mIsExtracting.get()) {
            return;
        }
        if (romExist && !forceInstall) {
            Log.i(TAG, "silent boot behind manager window");
            mBootStarted = true;
            if (mSurfaceView.getParent() == null) {
                mRootView.addView(mSurfaceView, 0);
            }
            if (mManagerPanel != null) {
                mManagerPanel.applySurfaceTransformIfShown();
            }
            showBootingProcedure();
        }
    }

    private void showManagerPanel() {
        mManagerVisible = true;
        if (mManagerPanel != null) {
            mManagerPanel.show();
            refreshManagerPanel();
        }
        mRootView.post(() -> {
            if (mManagerPanel != null) {
                mManagerPanel.applySurfaceTransformIfShown();
                refreshManagerPanel();
            }
        });
        mHandler.removeCallbacks(mManagerPoller);
        mHandler.postDelayed(mManagerPoller, 500);
    }

    private void hideManagerPanel() {
        mManagerVisible = false;
        mHandler.removeCallbacks(mManagerPoller);
        if (mManagerPanel != null) {
            mManagerPanel.hide();
        }
        resetLoadingLayoutBounds();
    }

    private void showBootAnimation() {
        if (mLoadingLayout != null) {
            mLoadingLayout.setVisibility(View.VISIBLE);
        }
        if (mBootAnimView != null) {
            mBootAnimView.startAnimation();
        }
    }

    private void hideBootAnimation() {
        if (mBootAnimView != null) {
            mBootAnimView.stopAnimation();
        }
        if (mLoadingLayout != null) {
            mLoadingLayout.setVisibility(View.GONE);
        }
    }

    private void applyLoadingLayoutBounds(int left, int top, int width, int height) {
        if (mLoadingLayout == null || width <= 0 || height <= 0) return;
        ViewGroup.LayoutParams raw = mLoadingLayout.getLayoutParams();
        FrameLayout.LayoutParams lp;
        if (raw instanceof FrameLayout.LayoutParams) {
            lp = (FrameLayout.LayoutParams) raw;
        } else {
            lp = new FrameLayout.LayoutParams(width, height);
        }
        lp.width = width;
        lp.height = height;
        lp.leftMargin = left;
        lp.topMargin = top;
        lp.rightMargin = 0;
        lp.bottomMargin = 0;
        lp.gravity = android.view.Gravity.TOP | android.view.Gravity.START;
        mLoadingLayout.setLayoutParams(lp);
    }

    private void resetLoadingLayoutBounds() {
        if (mLoadingLayout == null) return;
        ViewGroup.LayoutParams raw = mLoadingLayout.getLayoutParams();
        FrameLayout.LayoutParams lp;
        if (raw instanceof FrameLayout.LayoutParams) {
            lp = (FrameLayout.LayoutParams) raw;
        } else {
            lp = new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT);
        }
        lp.width = ViewGroup.LayoutParams.MATCH_PARENT;
        lp.height = ViewGroup.LayoutParams.MATCH_PARENT;
        lp.leftMargin = 0;
        lp.topMargin = 0;
        lp.rightMargin = 0;
        lp.bottomMargin = 0;
        lp.gravity = android.view.Gravity.TOP | android.view.Gravity.START;
        mLoadingLayout.setLayoutParams(lp);
    }

    private void refreshManagerPanel() {
        if (mManagerPanel != null) {
            mManagerPanel.refresh(mBootStarted, mIsExtracting.get());
        }
    }

    private void attachRunningGuest() {
        Log.i(TAG, "reattach running guest");
        mBootStarted = true;
        hideBootAnimation();
        if (mSurfaceView.getParent() == null) {
            mRootView.addView(mSurfaceView, 0);
        } else {
            mRootView.bringChildToFront(mSurfaceView);
            if (mManagerPanel != null) {
                mManagerPanel.getView().bringToFront();
            }
        }
        refreshSurface();
        if (mManagerPanel != null) {
            mManagerPanel.applySurfaceTransformIfShown();
            refreshManagerPanel();
        }
    }

    private void startGuestFromManager() {
        boolean hasUsableRom = RomManager.hasImportedRom(this) || RomManager.romExist(this);
        if (!hasUsableRom) {
            launchRomPicker();
            return;
        }
        if (SeltranStatusManager.getInstance().isStarted()) {
            refreshManagerPanel();
            return;
        }
        boolean deployed = RomManager.romExist(this);
        boolean forceInstall = AppKV.getBooleanConfig(getApplicationContext(), AppKV.FORCE_ROM_BE_RE_INSTALL, false);
        if (deployed && !forceInstall) {
            if (!mBootStarted) {
                mBootStarted = true;
                if (mSurfaceView.getParent() == null) {
                    mRootView.addView(mSurfaceView, 0);
                }
                if (mManagerPanel != null) {
                    mManagerPanel.applySurfaceTransformIfShown();
                }
                showBootingProcedure();
            }
            refreshManagerPanel();
            return;
        }
        if (RomManager.hasImportedRom(this)) {
            AppKV.setBooleanConfig(getApplicationContext(), AppKV.SHOULD_USE_THIRD_PARTY_ROM, true);
        }
        AppKV.setBooleanConfig(getApplicationContext(), AppKV.FORCE_ROM_BE_RE_INSTALL, true);
        refreshManagerPanel();
        startRootfsExtraction(deployed, true);
    }

    private void enterFullscreenGuest() {
        boolean hasUsableRom = RomManager.hasImportedRom(this) || RomManager.romExist(this);
        if (!hasUsableRom) {
            Toast.makeText(this, R.string.manager_fullscreen_need_rom, Toast.LENGTH_SHORT).show();
            return;
        }
        boolean started = SeltranStatusManager.getInstance().isStarted();
        boolean forceInstall = AppKV.getBooleanConfig(getApplicationContext(), AppKV.FORCE_ROM_BE_RE_INSTALL, false);
        if (started && !forceInstall) {
            hideManagerPanel();
            refreshSurface();
            return;
        }
        if (mBootStarted || mIsExtracting.get()) {
            hideManagerPanel();
            if (mSurfaceView.getParent() == null) {
                mRootView.addView(mSurfaceView, 0);
            }
            refreshSurface();
            return;
        }
        boolean deployed = RomManager.romExist(this);
        if (deployed && !forceInstall) {
            hideManagerPanel();
            mBootStarted = true;
            if (mSurfaceView.getParent() == null) {
                mRootView.addView(mSurfaceView, 0);
            }
            showBootingProcedure();
            return;
        }
        hideManagerPanel();
        if (RomManager.hasImportedRom(this)) {
            AppKV.setBooleanConfig(getApplicationContext(), AppKV.SHOULD_USE_THIRD_PARTY_ROM, true);
        }
        AppKV.setBooleanConfig(getApplicationContext(), AppKV.FORCE_ROM_BE_RE_INSTALL, true);
        startRootfsExtraction(deployed, true);
    }

    private void startRootfsExtraction(boolean romExist, boolean forceInstall) {
        if (!mIsExtracting.compareAndSet(false, true)) {
            return;
        }
        Log.i(TAG, "extracting imported rom...");
        showBootAnimation();
        refreshManagerPanel();

        new Thread(() -> {
            boolean success = false;
            try {
                success = RomManager.extractRootfs(getApplicationContext(), romExist, false, forceInstall, true);
                if (success) {
                    RomManager.initRootfs(getApplicationContext());
                }
            } catch (Throwable e) {
                LogEvents.trackError(e);
            } finally {
                mIsExtracting.set(false);
            }

            final boolean result = success;
            runOnUiThread(() -> {
                if (!result) {
                    hideBootAnimation();
                    Toast.makeText(getApplicationContext(), R.string.rom_import_failed, Toast.LENGTH_SHORT).show();
                    if (!mManagerVisible) {
                        showManagerPanel();
                    }
                    refreshManagerPanel();
                    return;
                }
                mRootView.addView(mSurfaceView, 0);
                if (mManagerPanel != null) {
                    mManagerPanel.applySurfaceTransformIfShown();
                }
                showBootingProcedure();
                refreshManagerPanel();
            });
        }, "extract-rom").start();
    }

    private void launchRomPicker() {
        if (mImporting) {
            return;
        }
        Intent intent = new Intent(Intent.ACTION_GET_CONTENT);
        intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, false);
        intent.setType("*/*");
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        try {
            startActivityForResult(intent, REQUEST_IMPORT_ROM);
        } catch (Throwable e) {
            LogEvents.trackError(e);
            Toast.makeText(this, R.string.rom_import_failed, Toast.LENGTH_SHORT).show();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, @Nullable Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQUEST_IMPORT_ROM) {
            return;
        }
        if (resultCode != Activity.RESULT_OK || data == null || data.getData() == null) {
            return;
        }
        importRom(data.getData());
    }

    private void importRom(Uri uri) {
        if (mImporting) {
            return;
        }
        mImporting = true;
        ProgressDialog dialog = ProgressDialog.show(this, null,
                getString(R.string.importing_rom), true, false);
        new Thread(() -> {
            RomManager.RomInfo info = RomManager.DEFAULT_ROM_INFO;
            try {
                info = RomManager.importRom(getApplicationContext(), uri);
            } catch (Throwable e) {
                LogEvents.trackError(e);
            }
            final RomManager.RomInfo resultInfo = info;
            runOnUiThread(() -> {
                mImporting = false;
                if (!isFinishing()) {
                    dialog.dismiss();
                }
                if (!resultInfo.isValid()) {
                    Toast.makeText(getApplicationContext(), R.string.replace_rom_invalid, Toast.LENGTH_SHORT).show();
                    return;
                }
                AppKV.setBooleanConfig(getApplicationContext(), AppKV.SHOULD_USE_THIRD_PARTY_ROM, true);
                AppKV.setBooleanConfig(getApplicationContext(), AppKV.FORCE_ROM_BE_RE_INSTALL, true);
                Toast.makeText(getApplicationContext(), R.string.rom_imported_ready, Toast.LENGTH_SHORT).show();
                if (SeltranStatusManager.getInstance().isStarted() || mBootStarted) {
                    // A guest is already running on the old image; restart cleanly
                    // into the manager page so the newly imported ROM can deploy.
                    restartIntoManager();
                    return;
                }
                refreshManagerPanel();
            });
        }, "import-rom").start();
    }

    private void deleteRomNow() {
        final ProgressDialog dialog = ProgressDialog.show(this, null,
                getString(R.string.manager_delete_progress), true, false);
        new Thread(() -> {
            long freed = 0;
            boolean ok = false;
            try {
                freed = RomManager.deleteRom(getApplicationContext());
                ok = true;
            } catch (Throwable e) {
                LogEvents.trackError(e);
            }
            final long freedBytes = freed;
            final boolean success = ok;
            runOnUiThread(() -> {
                if (!isFinishing()) {
                    dialog.dismiss();
                }
                if (!success) {
                    Toast.makeText(getApplicationContext(), R.string.manager_delete_failed, Toast.LENGTH_SHORT).show();
                    return;
                }
                String size = freedBytes >= 1073741824L
                        ? String.format(Locale.US, "%.1f GiB", freedBytes / 1073741824.0)
                        : String.format(Locale.US, "%.0f MB", freedBytes / 1048576.0);
                Toast.makeText(getApplicationContext(),
                        getString(R.string.manager_delete_done, size), Toast.LENGTH_SHORT).show();
                restartIntoManager();
            });
        }, "delete-rom").start();
    }

    private void restartIntoManager() {
        Intent intent = new Intent(this, Render2Activity.class);
        intent.putExtra(EXTRA_SHOW_MANAGER, true);
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
        startActivity(intent);
        RomManager.shutdown(this);
    }

    private void showBootingProcedure() {
        mBootStarted = true;
        showBootAnimation();
        new Thread(() -> {

            if (true) {
                boolean success = false;
                try {
                    success = SeltranStatusManager.getInstance().waitBoot(300, TimeUnit.SECONDS);
                } catch (Throwable ignored) {
                }
                Log.i(TAG, "waitBoot finished: success=" + success);

                if (!success) {
                    LogEvents.trackBootFailure(getApplicationContext());

                    runOnUiThread(() -> Toast.makeText(getApplicationContext(), R.string.boot_failed, Toast.LENGTH_SHORT).show());

                    SystemClock.sleep(3000);

                    finish();
                    System.exit(0);
                    return;
                }
            }

            runOnUiThread(() -> {
                hideBootAnimation();
                refreshSurface();
                if (mManagerPanel != null) {
                    mManagerPanel.applySurfaceTransformIfShown();
                    refreshManagerPanel();
                }
                mRootView.postDelayed(Render2Activity.this::refreshSurface, 600);
                mRootView.postDelayed(Render2Activity.this::refreshSurface, 1600);
            });
        }, "waiting-boot").start();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (mManagerVisible && mManagerPanel != null) {
            mManagerPanel.applySurfaceTransformIfShown();
            refreshManagerPanel();
            mHandler.removeCallbacks(mManagerPoller);
            mHandler.postDelayed(mManagerPoller, 500);
        }
        if (mRootView != null) {
            mRootView.post(this::refreshSurface);
            mRootView.postDelayed(this::refreshSurface, 80);
            mRootView.postDelayed(this::refreshSurface, 250);
            mRootView.postDelayed(this::refreshSurface, 600);
        }
    }

    @Override
    protected void onPause() {
        super.onPause();
        mHandler.removeCallbacks(mManagerPoller);
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        mHandler.removeCallbacks(mManagerPoller);
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);

        if (hasFocus) {
            SeltranWindowChrome.applyImmersive(getWindow());
            if (mRootView != null) {
                mRootView.post(this::refreshSurface);
                mRootView.postDelayed(this::refreshSurface, 120);
            }
        }

        SeltranStatusManager.getInstance().updateVisibility(hasFocus);
    }

    @Override
    public boolean onTouch(View v, MotionEvent event) {
        int viewW = v.getWidth();
        int viewH = v.getHeight();
        float sx = 1f, sy = 1f;
        if (mGuestWidth > 0 && mGuestHeight > 0 && viewW > 0 && viewH > 0) {
            sx = mGuestWidth / (float) viewW;
            sy = mGuestHeight / (float) viewH;
        }
        int action = event.getActionMasked();
        if (action == MotionEvent.ACTION_MOVE) {
            int count = event.getPointerCount();
            for (int i = 0; i < count; i++) {
                Renderer.handleTouch(action, event.getPointerId(i),
                        event.getX(i) * sx, event.getY(i) * sy, event.getPressure(i));
            }
        } else {
            int idx = event.getActionIndex();
            Renderer.handleTouch(action, event.getPointerId(idx),
                    event.getX(idx) * sx, event.getY(idx) * sy, event.getPressure(idx));
        }
        return true;
    }

    @Override
    public boolean onKeyDown(int keyCode, KeyEvent event) {
        Log.d(TAG, "onKeyDown: " + keyCode);
        if (keyCode == KeyEvent.KEYCODE_VOLUME_UP || keyCode == KeyEvent.KEYCODE_VOLUME_DOWN) {

        }
        return super.onKeyDown(keyCode, event);
    }

    @Override
    public void onBackPressed() {
        if (mManagerVisible) {
            moveTaskToBack(true);
            return;
        }
        Renderer.sendKeycode(KeyEvent.KEYCODE_BACK);
    }

    private void refreshSurface() {
        if (mSurfaceView == null) return;
        Surface surface = mSurfaceView.getHolder().getSurface();
        int width = mSurfaceWidth;
        int height = mSurfaceHeight;
        if (width <= 0) width = mSurfaceView.getWidth();
        if (height <= 0) height = mSurfaceView.getHeight();
        if (surface != null && surface.isValid() && width > 0 && height > 0) {
            int fbW = mGuestWidth > 0 ? mGuestWidth : width;
            int fbH = mGuestHeight > 0 ? mGuestHeight : height;
            Renderer.resetWindow(surface, 0, 0, width, height, fbW, fbH);
            Log.i(TAG, "refreshSurface: " + width + "x" + height + " fb " + fbW + "x" + fbH);
        }
    }

    private void shareBugreport() {
        try {
            byte[] bugreport = LogEvents.getBugreport(getApplicationContext());
            if (bugreport == null) {
                bugreport = new byte[0];
            }
            File tmpLog = new File(getCacheDir(), "bugreport.zip");
            Files.write(tmpLog.toPath(), bugreport);
            Uri uri = FileProvider.getUriForFile(this, getPackageName() + ".rootft.fileprovider", tmpLog);
            Intent shareIntent = new Intent(Intent.ACTION_SEND);
            shareIntent.putExtra(Intent.EXTRA_STREAM, uri);
            shareIntent.setDataAndType(uri, "application/zip");
            shareIntent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(Intent.createChooser(shareIntent, getString(R.string.settings_key_sendlog)));
        } catch (Throwable e) {
            LogEvents.trackError(e);
            Toast.makeText(this, R.string.manager_send_log_failed, Toast.LENGTH_SHORT).show();
        }
    }

    private float getBestFps() {
        Display defaultDisplay = getWindowManager().getDefaultDisplay();
        float refreshRate = 60f;
        try {
            Display.Mode mode = defaultDisplay.getMode();
            if (mode != null) {
                refreshRate = mode.getRefreshRate();
            }
        } catch (Throwable ignored) {
        }

        float fps = 45f;
        for (int candidate = 60; candidate >= 45; candidate--) {
            float ratio = refreshRate / candidate;
            float rounded = Math.round(ratio);
            if (rounded >= 1f && Math.abs(ratio - rounded) / rounded <= 0.03f) {
                fps = candidate;
                break;
            }
        }

        Log.w(TAG, "current fps: " + fps + ", display refresh: " + refreshRate);
        return fps;
    }
}
