package com.seltran.shell.kit.engine;

import android.Manifest;
import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.ActivityManager;
import android.app.AlarmManager;
import android.app.AppOpsManager;
import android.app.NotificationManager;
import android.content.ComponentName;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.location.LocationManager;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.os.PowerManager;
import android.os.Process;
import android.provider.Settings;
import android.speech.tts.TextToSpeech;
import android.view.accessibility.AccessibilityManager;

import java.text.SimpleDateFormat;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * 能力许可矩阵 + 系统面 —— capability / datetime / navmode / bgact / tts。
 *
 * ── 为什么 `capability` 是本项目最重要的一条命令 ──
 *
 * 之前判断「某个能力能不能用」只有 `perm self` 一条路，它走的是
 * `PackageInfo.requestedPermissions` → 只能说「manifest 声明过没有」。
 * 但手机里有一整类能力**不走 checkSelfPermission**：
 *
 *   · 悬浮窗      → Settings.canDrawOverlays()（AppOps 型）
 *   · 精确闹钟    → AlarmManager.canScheduleExactAlarms()（AppOps 型）
 *   · 电池白名单  → PowerManager.isIgnoringBatteryOptimizations()（白名单）
 *   · 使用情况    → AppOpsManager.checkOpNoThrow(OPSTR_GET_USAGE_STATS)
 *   · 所有文件    → Environment.isExternalStorageManager()
 *   · 通知监听    → Settings.Secure「enabled_notification_listeners」
 *   · 无障碍      → Settings.Secure「accessibility_enabled」+ AccessibilityManager
 *
 * 这些用 checkSelfPermission 查一律是「未授权」，于是很容易得出
 * 「系统不给我」的错结论，而真相是「用户还没在设置里打开那个开关」——
 * 能开、只是没开。本命令把判定 + 怎么开 + 一键跳转三件事绑在一起，
 * 让「接线」闭环：查得出来 → 说得清 → 点得到。
 *
 * ── 纪律 ──
 *
 * · 判定只用 public API；高版本方法一律 SDL_INT 保护（minSdk 26）。
 * · 「没有这个能力」和「有但没开」必须分开说，不能混成一句「不可用」。
 * · 键名不手抄：能在 SDK 常量里找到的用常量，找不到的（@hide 的
 *   navigation_mode / time_zone 之类）用字符串并**注明它是字符串**。
 */
public final class CmdsCapability {

    private CmdsCapability() { }

    public static void register(Shell sh) {
        sh.register(new CmdCapability());
        sh.register(new CmdDatetime());
        sh.register(new CmdNavMode());
        sh.register(new CmdBgAct());
        sh.register(new CmdTts());
    }

    // ==================================================================
    //  能力项定义：一张表，判定 + 怎么开 + 跳转，只写一遍
    // ==================================================================

    /**
     * 一个「需要用户去开」的能力项。
     *
     * 之所以做成抽象类而不是一个大 if-else 串：`capability` 列表和
     * `capability open <项>` 必须用**同一份**定义，否则两边会漂移
     * （本项目已经踩过「同一事实写两遍」的坑太多次）。
     */
    abstract static class Cap {
        /** 命令行短名，capability open <key> 用 */
        abstract String key();
        /** 中文显示名 */
        abstract String label();
        /** 现在开了没有 */
        abstract boolean ok(Context c, Shell sh);
        /** ok 时的补充细节；没开时返回「怎么开」 */
        abstract String hint(Context c, Shell sh);
        /** 跳系统设置页的 Intent；没有可跳的页面返回 null */
        abstract Intent open(Context c, Shell sh);
    }

    private static String pkg(Shell sh) {
        return sh.context().getPackageName();
    }

    private static boolean granted(Context c, String perm) {
        try {
            return c.checkSelfPermission(perm) == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable t) {
            return false;
        }
    }

    private static String secureGet(Shell sh, String key) {
        try {
            ContentResolver cr = sh.context().getContentResolver();
            return Settings.Secure.getString(cr, key);
        } catch (Throwable t) {
            return null;
        }
    }

    private static String globalGet(Shell sh, String key) {
        try {
            ContentResolver cr = sh.context().getContentResolver();
            return Settings.Global.getString(cr, key);
        } catch (Throwable t) {
            return null;
        }
    }

    /** AppOps 判定，API 29 起才推荐 unsafeCheckOpNoThrow */
    private static boolean appOpAllowed(Shell sh, String op) {
        try {
            AppOpsManager ao = (AppOpsManager) sh.context()
                    .getSystemService(Context.APP_OPS_SERVICE);
            if (ao == null) return false;
            int mode;
            if (Build.VERSION.SDK_INT >= 29) {
                mode = ao.unsafeCheckOpNoThrow(op, Process.myUid(), pkg(sh));
            } else {
                mode = ao.checkOpNoThrow(op, Process.myUid(), pkg(sh));
            }
            return mode == AppOpsManager.MODE_ALLOWED;
        } catch (Throwable t) {
            return false;
        }
    }

    /** 全部「要用户去开」的能力项 */
    static final Cap[] CAPS = {

        new Cap() {
            String key() { return "overlay"; }
            String label() { return "悬浮窗"; }
            boolean ok(Context c, Shell sh) {
                if (Build.VERSION.SDK_INT < 23) return true;
                try { return Settings.canDrawOverlays(c); } catch (Throwable t) { return false; }
            }
            String hint(Context c, Shell sh) {
                return ok(c, sh) ? "overlay show/hide 可用"
                                 : "没开。开了才能 overlay show，也才有后台弹界面豁免";
            }
            Intent open(Context c, Shell sh) {
                if (Build.VERSION.SDK_INT < 23) return null;
                return new Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                        Uri.parse("package:" + pkg(sh)));
            }
        },

        new Cap() {
            String key() { return "exactalarm"; }
            String label() { return "精确闹钟"; }
            boolean ok(Context c, Shell sh) {
                if (Build.VERSION.SDK_INT < 31) return true;
                try {
                    AlarmManager am = (AlarmManager) c.getSystemService(Context.ALARM_SERVICE);
                    return am != null && am.canScheduleExactAlarms();
                } catch (Throwable t) { return false; }
            }
            String hint(Context c, Shell sh) {
                return ok(c, sh) ? "可以排到点必响的精确闹钟"
                                 : "没开。关了之后闹钟/定时任务只能落到「大致时间」，"
                                 + "系统会把它推迟合并（Doze），不是权限被拒";
            }
            Intent open(Context c, Shell sh) {
                if (Build.VERSION.SDK_INT < 31) return null;
                // 注意: 这个 action 常量定义在 Settings 里，**不在** AlarmManager。
                // 我第一版写成 AlarmManager.ACTION_REQUEST_SCHEDULE_EXACT_ALARM，
                // 编译直接报 cannot find symbol —— 又是「凭印象记 API 归属」的坑。
                return new Intent(Settings.ACTION_REQUEST_SCHEDULE_EXACT_ALARM,
                        Uri.parse("package:" + pkg(sh)));
            }
        },

        new Cap() {
            String key() { return "battery"; }
            String label() { return "电池优化白名单"; }
            boolean ok(Context c, Shell sh) {
                try {
                    PowerManager pm = (PowerManager) c.getSystemService(Context.POWER_SERVICE);
                    return pm != null && pm.isIgnoringBatteryOptimizations(pkg(sh));
                } catch (Throwable t) { return false; }
            }
            String hint(Context c, Shell sh) {
                return ok(c, sh) ? "已豁免，后台长任务不会被 Doze 掐"
                                 : "未豁免。后台跑终端 / 长任务会被 Doze 冻结，"
                                 + "表现为「过了一会儿就没反应」——这常被误当成权限问题";
            }
            Intent open(Context c, Shell sh) {
                return new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                        Uri.parse("package:" + pkg(sh)));
            }
        },

        new Cap() {
            String key() { return "notify"; }
            String label() { return "通知"; }
            boolean ok(Context c, Shell sh) {
                try {
                    NotificationManager nm = (NotificationManager)
                            c.getSystemService(Context.NOTIFICATION_SERVICE);
                    return nm != null && nm.areNotificationsEnabled();
                } catch (Throwable t) { return false; }
            }
            String hint(Context c, Shell sh) {
                if (!ok(c, sh)) return "被关掉了，notify 命令发出去也不会显示";
                try {
                    NotificationManager nm = (NotificationManager)
                            c.getSystemService(Context.NOTIFICATION_SERVICE);
                    int imp = nm == null ? -1 : nm.getImportance();
                    return "已开，importance=" + imp + "（" + importanceName(imp) + "）";
                } catch (Throwable t) {
                    return "已开";
                }
            }
            Intent open(Context c, Shell sh) {
                Intent it = new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                        .putExtra(Settings.EXTRA_APP_PACKAGE, pkg(sh));
                return it;
            }
        },

        new Cap() {
            String key() { return "usage"; }
            String label() { return "使用情况访问"; }
            boolean ok(Context c, Shell sh) {
                return appOpAllowed(sh, AppOpsManager.OPSTR_GET_USAGE_STATS);
            }
            String hint(Context c, Shell sh) {
                return ok(c, sh) ? "usage 命令可读应用使用记录"
                                 : "没开。这是 AppOps 型授权，checkSelfPermission 查永远说没有，"
                                 + "必须在「使用情况访问」里单独给";
            }
            Intent open(Context c, Shell sh) {
                return new Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS);
            }
        },

        new Cap() {
            String key() { return "allfiles"; }
            String label() { return "所有文件访问"; }
            boolean ok(Context c, Shell sh) {
                if (Build.VERSION.SDK_INT >= 30) {
                    try { return Environment.isExternalStorageManager(); } catch (Throwable t) { return false; }
                }
                return granted(c, Manifest.permission.WRITE_EXTERNAL_STORAGE);
            }
            String hint(Context c, Shell sh) {
                return ok(c, sh) ? "可读写全盘共享存储"
                                 : (Build.VERSION.SDK_INT >= 30
                                    ? "没开。现在只能读白名单目录；全盘要 MANAGE_EXTERNAL_STORAGE"
                                    : "没给存储写权限");
            }
            Intent open(Context c, Shell sh) {
                if (Build.VERSION.SDK_INT < 30) return null;
                return new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION,
                        Uri.parse("package:" + pkg(sh)));
            }
        },

        new Cap() {
            String key() { return "notiflistener"; }
            String label() { return "通知监听"; }
            boolean ok(Context c, Shell sh) {
                String v = secureGet(sh, "enabled_notification_listeners");
                return v != null && v.contains(pkg(sh));
            }
            String hint(Context c, Shell sh) {
                return ok(c, sh) ? "可读别人的通知（本轮未接读取命令，先备着判定）"
                                 : "没开。开了才有资格读通知流水，普通权限拿不到";
            }
            Intent open(Context c, Shell sh) {
                return new Intent("android.settings.ACTION_NOTIFICATION_LISTENER_SETTINGS");
            }
        },

        new Cap() {
            String key() { return "a11y"; }
            String label() { return "无障碍"; }
            boolean ok(Context c, Shell sh) {
                boolean flag = false;
                try {
                    ContentResolver cr = sh.context().getContentResolver();
                    flag = Settings.Secure.getInt(cr,
                            Settings.Secure.ACCESSIBILITY_ENABLED, 0) == 1;
                } catch (Throwable ignored) { }
                boolean mgr = false;
                try {
                    AccessibilityManager am = (AccessibilityManager)
                            c.getSystemService(Context.ACCESSIBILITY_SERVICE);
                    mgr = am != null && am.isEnabled();
                } catch (Throwable ignored) { }
                return flag && mgr;
            }
            String hint(Context c, Shell sh) {
                if (!ok(c, sh)) return "没开。开了才能拿到无障碍服务的界面结构";
                try {
                    AccessibilityManager am = (AccessibilityManager)
                            c.getSystemService(Context.ACCESSIBILITY_SERVICE);
                    if (am == null) return "已开";
                    List<AccessibilityServiceInfo> l =
                            am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK);
                    return "已开" + (l == null ? "" : "，当前启用 " + l.size() + " 个无障碍服务");
                } catch (Throwable t) {
                    return "已开";
                }
            }
            Intent open(Context c, Shell sh) {
                return new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS);
            }
        },

        new Cap() {
            String key() { return "location"; }
            String label() { return "定位总开关"; }
            boolean ok(Context c, Shell sh) {
                try {
                    LocationManager lm = (LocationManager) c.getSystemService(Context.LOCATION_SERVICE);
                    if (lm == null) return false;
                    if (Build.VERSION.SDK_INT >= 28) return lm.isLocationEnabled();
                    return lm.isProviderEnabled(LocationManager.GPS_PROVIDER)
                        || lm.isProviderEnabled(LocationManager.NETWORK_PROVIDER);
                } catch (Throwable t) { return false; }
            }
            String hint(Context c, Shell sh) {
                return ok(c, sh) ? "已开，loc / wifi scan 可用"
                                 : "关着。wifi scan 会返回空表（Android 10+ 强制），"
                                 + "loc last 也读不到——这不是权限问题";
            }
            Intent open(Context c, Shell sh) {
                return new Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS);
            }
        },

        new Cap() {
            String key() { return "bgstart"; }
            String label() { return "后台启动界面"; }
            boolean ok(Context c, Shell sh) {
                // Android 10+ 后台启动 Activity 默认被挡；持有悬浮窗是公开的豁免条件之一
                boolean saw = false;
                try {
                    saw = Build.VERSION.SDK_INT >= 23 && Settings.canDrawOverlays(c);
                } catch (Throwable ignored) { }
                boolean restricted = false;
                if (Build.VERSION.SDK_INT >= 28) {
                    try {
                        ActivityManager am = (ActivityManager)
                                c.getSystemService(Context.ACTIVITY_SERVICE);
                        restricted = am != null && am.isBackgroundRestricted();
                    } catch (Throwable ignored) { }
                }
                return saw || !restricted;
            }
            String hint(Context c, Shell sh) {
                if (ok(c, sh)) return "bgact start 有机会成功";
                return "后台启动被限制，且没有悬浮窗豁免。bgact start 会静默失败"
                     + "（系统不抛异常、只是不显示）——先开 overlay";
            }
            Intent open(Context c, Shell sh) {
                if (Build.VERSION.SDK_INT < 23) return null;
                return new Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                        Uri.parse("package:" + pkg(sh)));
            }
        },
    };

    private static String importanceName(int imp) {
        switch (imp) {
            case NotificationManager.IMPORTANCE_NONE:        return "关";
            case NotificationManager.IMPORTANCE_MIN:         return "最低，不打扰";
            case NotificationManager.IMPORTANCE_LOW:         return "低，无声";
            case NotificationManager.IMPORTANCE_DEFAULT:     return "默认";
            case NotificationManager.IMPORTANCE_HIGH:        return "高，会弹横幅";
            case NotificationManager.IMPORTANCE_MAX:         return "最高";
            default: return "未指定";
        }
    }

    // ==================================================================
    //  capability / caps
    // ==================================================================

    static class CmdCapability implements Shell.Command {
        public String name() { return "capability"; }
        public String desc() { return "能力许可矩阵：判定 + 为什么 + 一键跳去开"; }
        public String usage() {
            return "capability                 列出所有「要用户去开」的能力，逐项判真假\n"
                 + "capability key             只列短名（脚本/分支用）\n"
                 + "capability <项>            只看一项的详情\n"
                 + "capability open <项>       直接跳系统设置页（能跳的才跳）\n"
                 + "capability perms           危险权限逐个授权状态\n"
                 + "\n"
                 + "项: overlay exactalarm battery notify usage allfiles notiflistener a11y location bgstart\n"
                 + "\n"
                 + "为什么需要这条命令:\n"
                 + "  悬浮窗 / 精确闹钟 / 电池白名单 / 使用情况 / 所有文件 / 通知监听 / 无障碍\n"
                 + "  这七类**不走 checkSelfPermission**，用 perm self 查永远说「没有」。\n"
                 + "  本命令按各自真实判据查，并区分两件不同的事:\n"
                 + "    · 设备/系统根本没有这个能力（硬件不支持、版本太低）\n"
                 + "    · 有，但用户还没在设置里打开\n"
                 + "  后者能开、只是没开 —— 说成「系统不给」会让人直接放弃。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = argv.length > 0 ? argv[0] : "list";
            if (sub.equals("key") || sub.equals("keys")) {
                StringBuilder sb = new StringBuilder();
                for (Cap c : CAPS) {
                    if (sb.length() > 0) sb.append(' ');
                    sb.append(c.key());
                }
                return sb.toString();
            }
            if (sub.equals("perms")) return perms(sh);
            if (sub.equals("open")) {
                String k = Shell.need(argv, 1, usage());
                return open(sh, k);
            }
            if (sub.equals("list")) return list(sh, null);
            // 也可能直接 capability overlay
            return list(sh, sub);
        }

        private String list(Shell sh, String only) {
            StringBuilder sb = new StringBuilder();
            int okCount = 0;
            int n = 0;
            StringBuilder tail = new StringBuilder();
            for (Cap c : CAPS) {
                if (only != null && !c.key().equals(only)) continue;
                boolean ok = c.ok(sh.context(), sh);
                n++;
                if (ok) okCount++;
                sb.append(ok ? "✔ " : "✘ ").append(Shell.padW(c.label(), 18))
                  .append(c.key().equals(only) ? "" : "(" + c.key() + ") ");
                if (c.key().equals(only)) sb.append('\n');
                sb.append(c.hint(sh.context(), sh)).append('\n');
                if (!ok) {
                    Intent it = c.open(sh.context(), sh);
                    tail.append("  ").append(Shell.padW(c.key(), 16))
                        .append(it == null ? "（没有可直接跳的设置页）"
                                           : "capability open " + c.key())
                        .append('\n');
                }
            }
            if (n == 0) {
                throw new Shell.CmdException("没有叫「" + only + "」的能力项\n" + usage());
            }
            StringBuilder head = new StringBuilder();
            if (only == null) {
                head.append("能力许可 ").append(okCount).append('/').append(n)
                    .append(" 项可用\n\n");
            }
            if (tail.length() > 0) {
                head.append("\n没开的这些可以直接跳过去开:\n").append(tail);
                head.append("\n（跳过去之后回来再跑一次 capability 复核）\n");
            }
            return head.toString() + sb;
        }

        private String open(Shell sh, String key) {
            for (Cap c : CAPS) {
                if (!c.key().equals(key)) continue;
                if (c.ok(sh.context(), sh)) {
                    return "✔ " + c.label() + " 已经是开的，不用跳。";
                }
                Intent it = c.open(sh.context(), sh);
                if (it == null) {
                    return "✘ " + c.label() + " 没有可直接跳的设置页。\n"
                         + "  " + c.hint(sh.context(), sh);
                }
                it.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                try {
                    sh.context().startActivity(it);
                } catch (Throwable t) {
                    return "✘ 跳转失败: " + t + "\n"
                         + "  可以手动去: " + it.getAction();
                }
                return "✔ 已打开「" + c.label() + "」的系统设置页\n"
                     + "  打开后回来跑 capability " + key + " 复核。";
            }
            throw new Shell.CmdException("没有叫「" + key + "」的能力项\n" + usage());
        }

        /** 危险权限逐个查 —— 这是 perm self 之外真正需要的那个视角 */
        private String perms(Shell sh) {
            String[][] ps = {
                {"相机", Manifest.permission.CAMERA},
                {"麦克风", Manifest.permission.RECORD_AUDIO},
                {"联系人读", Manifest.permission.READ_CONTACTS},
                {"联系人写", Manifest.permission.WRITE_CONTACTS},
                {"日历读", Manifest.permission.READ_CALENDAR},
                {"短信读", Manifest.permission.READ_SMS},
                {"短信发", Manifest.permission.SEND_SMS},
                {"通话记录", Manifest.permission.READ_CALL_LOG},
                {"拨打电话", Manifest.permission.CALL_PHONE},
                {"电话状态", Manifest.permission.READ_PHONE_STATE},
                {"身体传感器", Manifest.permission.BODY_SENSORS},
                {"活动识别", Manifest.permission.ACTIVITY_RECOGNITION},
                {"精确位置", Manifest.permission.ACCESS_FINE_LOCATION},
                {"粗略位置", Manifest.permission.ACCESS_COARSE_LOCATION},
                {"后台位置", Manifest.permission.ACCESS_BACKGROUND_LOCATION},
                {"通知", Manifest.permission.POST_NOTIFICATIONS},
                {"蓝牙连接", Manifest.permission.BLUETOOTH_CONNECT},
                {"蓝牙扫描", Manifest.permission.BLUETOOTH_SCAN},
                {"读图片", "android.permission.READ_MEDIA_IMAGES"},
                {"读视频", "android.permission.READ_MEDIA_VIDEO"},
                {"读音频", "android.permission.READ_MEDIA_AUDIO"},
            };
            StringBuilder sb = new StringBuilder("危险/运行时权限逐项状态:\n");
            int grant = 0;
            int total = 0;
            for (String[] p : ps) {
                boolean ok;
                try {
                    ok = sh.context().checkSelfPermission(p[1]) == PackageManager.PERMISSION_GRANTED;
                } catch (Throwable t) {
                    ok = false;
                }
                total++;
                if (ok) grant++;
                sb.append(ok ? "  ✔ " : "  ✘ ").append(Shell.padW(p[0], 14))
                  .append(p[1].replace("android.permission.", "")).append('\n');
            }
            sb.append("\n已授 ").append(grant).append('/').append(total).append('\n');
            sb.append("\n✘ 的两种可能，不要混:\n"
                    + "  · manifest 没声明 → 永远不可能授（要改代码）\n"
                    + "  · 声明了但用户没点 → 去设置里给（或 shelluid 通道 pm grant）\n"
                    + "  perm self 看声明，本命令看实际授予。\n");
            return sb.toString();
        }
    }

    // ==================================================================
    //  datetime — 时间 / 时区 / 12-24 制
    // ==================================================================

    static class CmdDatetime implements Shell.Command {
        public String name() { return "datetime"; }
        public String desc() { return "当前时间 / 时区 / 自动时间 / 12-24 制 / 时区列表"; }
        public String usage() {
            return "datetime now                  当前时间、时区、偏移、开机时长\n"
                 + "datetime auto                 自动时间 / 自动时区 开关\n"
                 + "datetime zones [关键字]       列出可用时区 ID（可按关键字过滤）\n"
                 + "datetime set <时区ID>         改时区（普通 App 会被拒，见下）\n"
                 + "\n"
                 + "权限: 读全部无需权限。写时间要 SET_TIME / 改时区要 SET_TIME_ZONE，\n"
                 + "      都是 signature|privileged —— 普通 App 声明了也拿不到，\n"
                 + "      所以 datetime set 大概率失败，失败就如实说走 shelluid 通道:\n"
                 + "        shelluid exec settings put global time_zone Asia/Shanghai\n"
                 + "\n"
                 + "注: 「时间」这一面在 perm faces 里写的就是「无系统级写时间能力」，\n"
                 + "    那是实话。本命令提供的是**读全量 + 说清为什么不能写**，不是假装能写。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            switch (sub) {
                case "now": {
                    StringBuilder sb = new StringBuilder();
                    SimpleDateFormat f = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss (EEE)", Locale.getDefault());
                    long now = System.currentTimeMillis();
                    sb.append(Shell.kv("本地时间", f.format(new Date(now))));
                    sb.append(Shell.kv("epoch 毫秒", now));
                    TimeZone tz = TimeZone.getDefault();
                    sb.append(Shell.kv("时区", tz.getID() + "  " + tz.getDisplayName()));
                    sb.append(Shell.kv("偏移", "UTC" + offsetText(tz.getOffset(now))));
                    if (Build.VERSION.SDK_INT >= 26) {
                        sb.append(Shell.kv("ZoneId", ZoneId.systemDefault().getId()));
                    }
                    sb.append(Shell.kv("12/24 制", twelve(sh)));
                    sb.append(Shell.kv("开机时长", humanMs(android.os.SystemClock.elapsedRealtime())));
                    sb.append(Shell.kv("自动时间", autoTime(sh)));
                    sb.append(Shell.kv("自动时区", autoTimezone(sh)));
                    return sb.toString();
                }
                case "auto": {
                    StringBuilder sb = new StringBuilder();
                    sb.append(Shell.kv("自动时间（网络授时）", autoTime(sh)));
                    sb.append(Shell.kv("自动时区", autoTimezone(sh)));
                    sb.append("\n注: 键是 Settings.Global.AUTO_TIME / AUTO_TIME_ZONE（public 常量）。\n");
                    return sb.toString();
                }
                case "zones": {
                    String kw = argv.length > 1 ? argv[1] : null;
                    List<String> ids = new ArrayList<>(ZoneId.getAvailableZoneIds());
                    Collections.sort(ids);
                    StringBuilder sb = new StringBuilder();
                    int n = 0;
                    for (String id : ids) {
                        if (kw != null && !id.toLowerCase(Locale.ROOT).contains(kw.toLowerCase(Locale.ROOT))) {
                            continue;
                        }
                        sb.append("  ").append(id).append('\n');
                        n++;
                        if (n >= 120) {
                            sb.append("  …（还有更多，加关键字缩小范围）\n");
                            break;
                        }
                    }
                    if (n == 0) return "没有匹配「" + kw + "」的时区。";
                    return "匹配 " + n + " 条:\n" + sb;
                }
                case "set": {
                    String id = Shell.need(argv, 1, usage());
                    if (!ZoneId.getAvailableZoneIds().contains(id)) {
                        throw new Shell.CmdException("不是合法时区 ID: " + id
                                + "\n用 datetime zones <关键字> 查，例如 datetime zones Shanghai");
                    }
                    // 先试 WRITE_SECURE_SETTINGS（声明了但是 signature|privileged，多半拿不到）
                    try {
                        if (Build.VERSION.SDK_INT >= 23
                                && !Settings.System.canWrite(sh.context())) {
                            return "✘ 改不了时区: 没有 WRITE_SETTINGS 授权（而且改时区还要更高级）。\n"
                                 + "  走 shelluid 通道: shelluid exec settings put global time_zone " + id;
                        }
                        android.app.AlarmManager am = (android.app.AlarmManager)
                                sh.context().getSystemService(Context.ALARM_SERVICE);
                        if (am != null) am.setTimeZone(id);
                        return "✔ 时区请求已提交 → " + id + "\n  （未必生效：SET_TIME_ZONE 是 signature 级，"
                             + "普通 App 调 setTimeZone 多数 ROM 会静默忽略）";
                    } catch (SecurityException se) {
                        return "✘ 改时区被拒（SecurityException）: " + se.getMessage() + "\n"
                             + "  SET_TIME_ZONE 是 signature|privileged，普通 App 拿不到。\n"
                             + "  走 shelluid 通道: shelluid exec settings put global time_zone " + id;
                    } catch (Throwable t) {
                        return "✘ 改时区失败: " + t + "\n"
                             + "  走 shelluid 通道: shelluid exec settings put global time_zone " + id;
                    }
                }
                default:
                    throw new Shell.CmdException("未知子命令: " + sub + "\n" + usage());
            }
        }

        private String autoTime(Shell sh) {
            String v = globalGet(sh, Settings.Global.AUTO_TIME);
            return v == null ? "（读不到）" : (v.equals("1") ? "开（网络授时）" : "关（手动设时间）");
        }

        private String autoTimezone(Shell sh) {
            String v = globalGet(sh, Settings.Global.AUTO_TIME_ZONE);
            return v == null ? "（读不到）" : (v.equals("1") ? "开（跟随网络）" : "关（手动选）");
        }

        private String twelve(Shell sh) {
            try {
                ContentResolver cr = sh.context().getContentResolver();
                String v = Settings.System.getString(cr, Settings.System.TIME_12_24);
                if (v == null) return "（跟随系统区域默认）";
                return v.equals("12") ? "12 小时制" : "24 小时制";
            } catch (Throwable t) {
                return "（读不到）";
            }
        }

        private String offsetText(int offMs) {
            int mins = offMs / 60000;
            int h = mins / 60;
            int m = Math.abs(mins % 60);
            return (h >= 0 ? "+" : "") + h + (m == 0 ? ":00" : String.format(Locale.ROOT, ":%02d", m));
        }
    }

    // ==================================================================
    //  navmode — 系统导航键 / 手势
    // ==================================================================

    static class CmdNavMode implements Shell.Command {
        public String name() { return "navmode"; }
        public String desc() { return "导航模式（三键/两键/手势）与手势返回灵敏度"; }
        public String usage() {
            return "navmode status                当前导航模式 + 手势返回灵敏度\n"
                 + "navmode set gesture|3button|2button   改导航模式（普通 App 会被拒，见下）\n"
                 + "\n"
                 + "权限: 读走 Settings.Secure，无需权限。写要 WRITE_SECURE_SETTINGS，\n"
                 + "      而那是 signature|privileged —— manifest 声明了也拿不到，\n"
                 + "      所以 set 会失败并提示走 shelluid 通道。\n"
                 + "\n"
                 + "⚠ 键名是**字符串**不是常量: navigation_mode 在 Settings.Secure 里是 @hide，\n"
                 + "  public SDK 没有对应常量（我核过 android-34 android.jar，没有 NAVIGATION_MODE）。\n"
                 + "  所以这里是硬写键名 —— 这是「签名层 ≠ 实现层」的又一处，不是偷懒。\n"
                 + "  取值: 0 = 三键   1 = 两键   2 = 手势导航（overlay）。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            String cur = secureGet(sh, "navigation_mode");
            switch (sub) {
                case "status": {
                    StringBuilder sb = new StringBuilder();
                    sb.append(Shell.kv("导航模式", modeName(cur)));
                    sb.append(Shell.kv("navigation_mode", cur == null ? "（读不到）" : cur));
                    String l = secureGet(sh, "back_gesture_inset_scale_left");
                    String r = secureGet(sh, "back_gesture_inset_scale_right");
                    sb.append(Shell.kv("左手势返回灵敏度", l == null ? "（未设置 = 默认）" : l));
                    sb.append(Shell.kv("右手势返回灵敏度", r == null ? "（未设置 = 默认）" : r));
                    String hint = secureGet(sh, "navigation_bar_visible");
                    if (hint != null) sb.append(Shell.kv("导航栏可见", hint));
                    sb.append("\n注: 键名是字符串（@hide），不是 SDK 常量 —— 详见 navmode 用法说明。\n");
                    return sb.toString();
                }
                case "set": {
                    String want = Shell.need(argv, 1, usage());
                    String v;
                    if (want.equals("3button") || want.equals("3") || want.equals("three")) v = "0";
                    else if (want.equals("2button") || want.equals("2") || want.equals("two")) v = "1";
                    else if (want.equals("gesture") || want.equals("overlay") || want.equals("g")) v = "2";
                    else throw new Shell.CmdException("只能是 gesture / 3button / 2button，收到: " + want);
                    try {
                        // Settings.Secure.putString 对非系统 App 会抛 SecurityException
                        boolean wrote = Settings.Secure.putString(
                                sh.context().getContentResolver(), "navigation_mode", v);
                        if (!wrote) {
                            return "✘ 写不进去（putString 返回 false）。\n"
                                 + "  WRITE_SECURE_SETTINGS 是 signature|privileged，普通 App 拿不到。\n"
                                 + "  走 shelluid 通道: shelluid exec settings put secure navigation_mode " + v;
                        }
                        return "✔ 导航模式 → " + modeName(v);
                    } catch (SecurityException se) {
                        return "✘ 改导航模式被拒（SecurityException）: " + se.getMessage() + "\n"
                             + "  走 shelluid 通道: shelluid exec settings put secure navigation_mode " + v;
                    } catch (Throwable t) {
                        return "✘ 改导航模式失败: " + t + "\n"
                             + "  走 shelluid 通道: shelluid exec settings put secure navigation_mode " + v;
                    }
                }
                default:
                    throw new Shell.CmdException("未知子命令: " + sub + "\n" + usage());
            }
        }

        private String modeName(String v) {
            if (v == null) return "（读不到 —— 该 ROM 可能不写这个键）";
            switch (v) {
                case "0": return "三键导航";
                case "1": return "两键导航";
                case "2": return "手势导航（overlay）";
                default: return "未知值 " + v;
            }
        }
    }

    // ==================================================================
    //  bgact — 后台弹界面（Android 10+ 限制 + SAW 豁免）
    // ==================================================================

    static class CmdBgAct implements Shell.Command {
        public String name() { return "bgact"; }
        public String desc() { return "后台启动界面：先判限制，再试启动（SAW 是公开豁免）"; }
        public String usage() {
            return "bgact check                    后台启动限制 / 悬浮窗豁免 现状\n"
                 + "bgact start <包名>             拉起该应用的启动页\n"
                 + "bgact start <包名>/<Activity>  拉起指定 Activity\n"
                 + "\n"
                 + "为什么这条要单列:\n"
                 + "  perm faces 的「后台弹出界面」面写着「Android 10+ 受限且**静默失败**」。\n"
                 + "  静默失败是最坑的一种 —— startActivity 不抛异常、只是界面不出现，\n"
                 + "  调用方会以为成功了。本命令先判限制再启动，并把结果说清。\n"
                 + "\n"
                 + "公开的豁免条件: 持有 SYSTEM_ALERT_WINDOW（悬浮窗）。\n"
                 + "  有悬浮窗 → 允许后台启动 Activity；没有 → 大概率静默失败。\n"
                 + "  capability overlay / capability open overlay 可以先把它开起来。\n"
                 + "\n"
                 + "边界: 不做「绕过一切限制」的私有手段。系统明文的豁免就用，\n"
                 + "      没豁免就如实报告，不假装成功。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            switch (sub) {
                case "check": {
                    StringBuilder sb = new StringBuilder();
                    boolean saw = false;
                    try {
                        saw = Build.VERSION.SDK_INT >= 23 && Settings.canDrawOverlays(sh.context());
                    } catch (Throwable ignored) { }
                    boolean restricted = false;
                    if (Build.VERSION.SDK_INT >= 28) {
                        try {
                            ActivityManager am = (ActivityManager)
                                    sh.context().getSystemService(Context.ACTIVITY_SERVICE);
                            restricted = am != null && am.isBackgroundRestricted();
                        } catch (Throwable ignored) { }
                    }
                    sb.append(Shell.kv("悬浮窗豁免", saw ? "有（后台起界面被允许）" : "无"));
                    sb.append(Shell.kv("后台限制", restricted ? "受限制" : "未受限制"));
                    if (Build.VERSION.SDK_INT >= 26) {
                        sb.append(Shell.kv("后台执行限制", "API " + Build.VERSION.SDK_INT
                                + " 起默认开启（startActivity 需要豁免）"));
                    }
                    sb.append(Shell.kv("判定", (saw || !restricted)
                            ? "✔ bgact start 有机会成功"
                            : "✘ 大概率静默失败 —— 先 capability open overlay"));
                    return sb.toString();
                }
                case "start": {
                    String target = Shell.need(argv, 1, usage());
                    Intent it;
                    String what;
                    if (target.contains("/")) {
                        String[] pr = target.split("/", 2);
                        String cls = pr[1].startsWith(".") ? pr[0] + pr[1] : pr[1];
                        it = new Intent();
                        it.setComponent(new ComponentName(pr[0], cls));
                        what = pr[0] + "/" + cls;
                    } else {
                        PackageManager pm = sh.context().getPackageManager();
                        it = pm.getLaunchIntentForPackage(target);
                        if (it == null) {
                            return "✘ 「" + target + "」没有启动页（未安装 / 被停用 / 没有 LAUNCHER 入口）\n"
                                 + "  用 pm list 确认包名，或 bgact start <包名>/<Activity> 指定组件";
                        }
                        what = target;
                    }
                    it.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    long t0 = android.os.SystemClock.elapsedRealtime();
                    try {
                        sh.context().startActivity(it);
                    } catch (Throwable t) {
                        return "✘ 启动「" + what + "」失败: " + t + "\n"
                             + "  （这次是真抛异常了，不是静默失败）";
                    }
                    long cost = android.os.SystemClock.elapsedRealtime() - t0;
                    StringBuilder sb = new StringBuilder();
                    sb.append("✔ startActivity 已提交 → ").append(what)
                      .append("（").append(cost).append(" ms）\n");
                    sb.append("\n⚠ 注意: startActivity 不抛异常**不等于**界面出现了。\n"
                            + "  Android 10+ 后台启动受限时会静默吞掉。\n"
                            + "  界面没出现的话跑 bgact check 看有没有悬浮窗豁免。\n");
                    return sb.toString();
                }
                default:
                    throw new Shell.CmdException("未知子命令: " + sub + "\n" + usage());
            }
        }
    }

    // ==================================================================
    //  tts — 文字转语音（AI 播报用）
    // ==================================================================

    static class CmdTts implements Shell.Command {
        public String name() { return "tts"; }
        public String desc() { return "文字转语音：列引擎 / 朗读一段 / 停止"; }
        public String usage() {
            return "tts engines            可用的 TTS 引擎列表\n"
                 + "tts speak <文本>       朗读一段（排队替换当前）\n"
                 + "tts stop               停止朗读\n"
                 + "tts status             当前引擎 / 语言 / 是否在播\n"
                 + "\n"
                 + "权限: 无需权限。TTS 是普通 App 能力。\n"
                 + "\n"
                 + "实现注意（踩过才知道）:\n"
                 + "  · TextToSpeech 实例必须**静态持有**，方法返回后被 GC 就立刻停播；\n"
                 + "  · 构造必须发生在有 Looper 的线程，所以这里 post 到主线程再等回调；\n"
                 + "  · 初始化是异步的，命令里用 latch 等（最多 8 秒），不是同步返回。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            switch (sub) {
                case "engines": {
                    TextToSpeech t = tts(sh.context());
                    if (t == null) return "✘ TTS 初始化失败 —— 设备可能没有装任何 TTS 引擎。";
                    List<TextToSpeech.EngineInfo> es;
                    try {
                        es = t.getEngines();
                    } catch (Throwable e) {
                        return "✘ 列引擎失败: " + e;
                    }
                    if (es == null || es.isEmpty()) return "没有可用的 TTS 引擎。";
                    StringBuilder sb = new StringBuilder("共 " + es.size() + " 个 TTS 引擎:\n");
                    for (TextToSpeech.EngineInfo e : es) {
                        sb.append("  ").append(Shell.padW(e.name, 46)).append(e.label).append('\n');
                    }
                    sb.append("\n系统默认引擎见: tts status\n");
                    return sb.toString();
                }
                case "speak": {
                    String text = joinFrom(argv, 1);
                    if (text == null || text.trim().isEmpty()) {
                        throw new Shell.CmdException("要读什么？用法: tts speak <文本>\n\n" + usage());
                    }
                    TextToSpeech t = tts(sh.context());
                    if (t == null) return "✘ TTS 初始化失败，读不了。";
                    int r;
                    try {
                        r = t.speak(text, TextToSpeech.QUEUE_FLUSH, null,
                                "seltran-" + System.currentTimeMillis());
                    } catch (Throwable e) {
                        return "✘ speak 失败: " + e;
                    }
                    if (r != TextToSpeech.SUCCESS) {
                        return "✘ speak 返回 " + r + "（非 SUCCESS）\n"
                             + "  常见原因: 引擎没初始化好 / 语言数据没下载。tts engines 看看。";
                    }
                    return "✔ 已交给系统 TTS 朗读（" + text.length() + " 字）\n"
                         + "  后台播报，命令立即返回 —— 不要用 isSpeaking 立刻判断成功。";
                }
                case "stop": {
                    TextToSpeech t = sTts;
                    if (t == null) return "当前没有在播（TTS 还没初始化过）。";
                    try {
                        t.stop();
                    } catch (Throwable e) {
                        return "✘ stop 失败: " + e;
                    }
                    return "✔ 已停止";
                }
                case "status": {
                    StringBuilder sb = new StringBuilder();
                    TextToSpeech t = tts(sh.context());
                    if (t == null) {
                        sb.append(Shell.kv("TTS", "初始化失败 / 无引擎"));
                        return sb.toString();
                    }
                    try {
                        sb.append(Shell.kv("引擎包名", t.getDefaultEngine()));
                        sb.append(Shell.kv("是否在播", t.isSpeaking()));
                        java.util.Locale l = t.getDefaultVoice() == null
                                ? null : t.getDefaultVoice().getLocale();
                        sb.append(Shell.kv("默认语音语言", l == null ? "（未设置）" : l.toLanguageTag()));
                    } catch (Throwable e) {
                        sb.append(Shell.kv("读取状态", "失败: " + e));
                    }
                    return sb.toString();
                }
                default:
                    throw new Shell.CmdException("未知子命令: " + sub + "\n" + usage());
            }
        }

        /** 把 argv[from..] 拼回一句话（文本里可能有空格） */
        private String joinFrom(String[] argv, int from) {
            if (argv.length <= from) return null;
            StringBuilder sb = new StringBuilder();
            for (int i = from; i < argv.length; i++) {
                if (sb.length() > 0) sb.append(' ');
                sb.append(argv[i]);
            }
            return sb.toString();
        }
    }

    /**
     * 全局 TTS 实例。必须静态持有 —— 局部变量被 GC 会直接掐断正在播的语音。
     * volatile 是因为构造发生在主线程、使用方在引擎线程。
     */
    private static volatile TextToSpeech sTts;

    private static TextToSpeech tts(Context ctx) {
        TextToSpeech t = sTts;
        if (t != null) return t;
        synchronized (CmdsCapability.class) {
            if (sTts != null) return sTts;
            final Context app = ctx.getApplicationContext();
            final CountDownLatch latch = new CountDownLatch(1);
            final int[] rc = {TextToSpeech.ERROR};
            final TextToSpeech[] holder = {null};
            Runnable r = new Runnable() {
                public void run() {
                    holder[0] = new TextToSpeech(app, new TextToSpeech.OnInitListener() {
                        public void onInit(int status) {
                            rc[0] = status;
                            latch.countDown();
                        }
                    });
                }
            };
            try {
                new android.os.Handler(android.os.Looper.getMainLooper()).post(r);
                latch.await(8, TimeUnit.SECONDS);
            } catch (Throwable ignored) {
            }
            if (rc[0] != TextToSpeech.SUCCESS || holder[0] == null) {
                try {
                    if (holder[0] != null) holder[0].shutdown();
                } catch (Throwable ignored) { }
                return null;
            }
            sTts = holder[0];
            return sTts;
        }
    }

    /** 毫秒转人话，供 datetime / 其它命令复用 */
    static String humanMs(long ms) {
        if (ms < 0) return "（负数，时间不一致）";
        long s = ms / 1000;
        long d = s / 86400;
        long h = (s % 86400) / 3600;
        long m = (s % 3600) / 60;
        long sec = s % 60;
        StringBuilder sb = new StringBuilder();
        if (d > 0) sb.append(d).append(" 天 ");
        if (h > 0) sb.append(h).append(" 小时 ");
        if (m > 0) sb.append(m).append(" 分 ");
        sb.append(sec).append(" 秒");
        return sb.toString();
    }
}
