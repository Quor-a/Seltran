package ai.seltran.vm;

import android.app.Activity;
import android.app.Application;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.SystemClock;
import android.util.Log;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.concurrent.atomic.AtomicBoolean;

import ai.seltran.vm.utils.RomManager;

/**
 * rootft 手机（SeltranVM b102）并入 Seltran 主 App 后的唯一公共入口。
 *
 * 原独立 App 把初始化写在 SeltranApplication.attachBaseContext() 里，集成进主 App 后
 * 不能照搬：
 *   - RomManager.ensureBootFiles() 内含 killOrphanProcess()，会 `kill -9` 所有 PPID=1
 *     的进程 —— 在主 App 进程里执行会误杀系统/其它应用进程；
 *   - FloatingBallOverlay 是全局 ActivityLifecycleCallbacks，注册后会给主 App 的每个
 *     页面都挂上 VM 悬浮球。
 * 因此这里做「惰性、最小、仅 VM 目录」的初始化：只在用户点进 rootft 手机入口时跑一次，
 * 且只包含 guest 链路真正需要的 binder/input/socket 目录与 loader 软链。
 */
public final class Rootft {
    private static final String TAG = "Rootft";
    private static final AtomicBoolean INITED = new AtomicBoolean(false);

    private Rootft() { }

    /** 入口显示名。 */
    public static String label(Context c) {
        return c.getString(R.string.rootft_app_name);
    }

    /**
     * 打开 rootft 手机。可从任意 Context 调用（非 Activity 上下文自动加 NEW_TASK）。
     */
    public static void open(Context c) {
        ensureInit(c);
        Intent it = new Intent(c, Render2Activity.class);
        if (!(c instanceof Activity)) {
            it.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        }
        c.startActivity(it);
    }

    /**
     * 幂等初始化。除 open() 外，系统回收进程后直接恢复 Render2Activity 也会调用，
     * 避免绕过入口时目录/loader 软链/socket 服务缺失导致启动失败。
     */
    public static void ensureInit(Context c) {
        if (c == null) return;
        Context appCtx = c.getApplicationContext() != null ? c.getApplicationContext() : c;
        if (!(appCtx instanceof Application)) return;
        Application app = (Application) appCtx;
        try {
            init(app);
        } catch (Throwable e) {
            Log.e(TAG, "init failed", e);
        }
    }

    /** 是否已有 ROM（供 UI 显示状态）。 */
    public static boolean hasRom(Context c) {
        return RomManager.romExist(c) || RomManager.hasImportedRom(c);
    }

    private static void init(Application app) {
        if (!INITED.compareAndSet(false, true)) return;
        prepareGuestDirs(app);
        createLoaderSymlink(app);
        try {
            SeltranSocketServer.getInstance(app).start();
        } catch (Throwable e) {
            Log.e(TAG, "socket server start failed", e);
        }
        // 只给 rootft 自己的 Activity 挂快捷悬浮把手；FloatingBallOverlay 已按包名过滤，
        // 不会污染主 App 的聊天/设置等页面。
        try {
            app.registerActivityLifecycleCallbacks(
                    ai.seltran.vm.ui.FloatingBallOverlay.getInstance(app));
        } catch (Throwable e) {
            Log.w(TAG, "floating overlay register failed", e);
        }
    }

    /** ensureBootFiles 的最小安全子集：只建/重置目录，不 kill 进程、不写 kmsg。 */
    private static void prepareGuestDirs(Context app) {
        File dev = new File(RomManager.getRootfsDir(app), "dev");
        deleteRecursively(new File(dev, "__properties__"));
        // 与 ensureBootFiles 一致：冷启动/重启时清掉旧 binder 挂载点，避免 ENOTCONN。
        for (String b : new String[]{"vbinder", "vndbinder", "hwbinder"}) {
            File dir = new File(dev, b);
            deleteRecursively(dir);
            ensure(dir);
            try {
                android.system.Os.chmod(dir.getAbsolutePath(), 0777);
            } catch (Throwable ignored) {
            }
        }
        ensure(new File(dev, "input"));
        ensure(new File(dev, "socket"));
        ensure(new File(dev, "maps"));
        ensure(new File(app.getDataDir(), "socket"));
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

    private static void ensure(File dir) {
        if (!dir.exists() && !dir.mkdirs() && !dir.isDirectory()) {
            Log.w(TAG, "mkdir failed: " + dir);
        }
    }

    /** 与 RomManager.createLoaderSymlink 相同，但只建 guest init 需要的 loader64 软链。 */
    private static void createLoaderSymlink(Context app) {
        File linkFile = new File(app.getDataDir(), "loader64");
        try {
            Path link = linkFile.toPath();
            String loader = RomManager.getLoaderPath(app);
            Files.deleteIfExists(link);
            Files.createSymbolicLink(link, Paths.get(loader));
        } catch (Throwable e) {
            Log.w(TAG, "loader64 symlink failed, fallback to copy", e);
            try {
                File loader = new File(RomManager.getLoaderPath(app));
                if (linkFile.exists()) {
                    // noinspection ResultOfMethodCallIgnored
                    linkFile.delete();
                }
                Files.copy(loader.toPath(), linkFile.toPath());
                // noinspection ResultOfMethodCallIgnored
                linkFile.setExecutable(true, false);
            } catch (Throwable copyError) {
                Log.w(TAG, "loader64 copy fallback failed", copyError);
            }
        }
        try {
            Path alias = new File(app.getDataDir(), "r").toPath();
            Files.deleteIfExists(alias);
            Files.createSymbolicLink(alias, Paths.get("rootfs"));
        } catch (Throwable ignored) {
        }
    }
}
