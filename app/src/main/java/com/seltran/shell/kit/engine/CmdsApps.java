package com.seltran.shell.kit.engine;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.usage.UsageStats;
import android.app.usage.UsageStatsManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;

import java.util.List;

/**
 * 应用与包管理命令组。
 * 这组最能体现 Android 权限模型的分层——同样一个"看应用列表"，
 * 普通 App、有 AppOps 授权的 App、系统签名 App 看到的范围完全不同。
 */
public final class CmdsApps {

    public static void register(Shell sh) {
        sh.register(new CmdAm());
        sh.register(new CmdPm());
        sh.register(new CmdTelephony());
        sh.register(new CmdUsage());
        sh.register(new CmdNotify());
        sh.register(new CmdAppOps());
    }

    // ==================================================================
    //  am — IActivityManager
    // ==================================================================

    static class CmdAm implements Shell.Command {
        public String name() { return "am"; }
        public String desc() { return "进程管理：强停/杀后台/进程上限"; }
        public String usage() {
            return "am force-stop <包名>    强行停止应用（等于设置里的强制停止）\n"
                 + "am kill <包名>          杀掉该应用的后台进程\n"
                 + "am killall              清理全部后台进程\n"
                 + "am procs                列出当前运行的进程\n"
                 + "am limit <n>            限制系统保留的后台进程数（-1 恢复默认）\n"
                 + "\n"
                 + "权限: force-stop 需要 FORCE_STOP_PACKAGES(signature)\n"
                 + "      kill 需要 KILL_BACKGROUND_PROCESSES(normal，可用)\n"
                 + "      limit 需要 SET_PROCESS_LIMIT(signature)\n"
                 + "\n"
                 + "am selfother             ★ 传自己包名 vs 传别人包名的区别";
        }

        // ==============================================================
        //  selfother —— 「传自己包名 vs 传别人包名」的机制
        // ==============================================================

        private static String selfOther() {
            StringBuilder sb = new StringBuilder();
            sb.append("── 传自己包名 vs 传别人包名 ──\n\n");
            sb.append("  有些方法自己就能调，但传入**别人的包名**就要额外权限:\n\n");
            sb.append("      // ActivityManagerService.enforceDumpPermissionForPackage\n");
            sb.append("      int uid = ...getPackageUid(packageName, ...);\n");
            sb.append("      // If the uid is Process.INVALID_UID, the below if check\n");
            sb.append("      // will be always true\n");
            sb.append("      if (UserHandle.getAppId(uid) != UserHandle.getAppId(callingUid)) {\n");
            sb.append("          enforceCallingPermission(Manifest.permission.")
              .append(SelfVsOther.REQUIRED_PERMISSION).append(", function);\n");
            sb.append("      }\n\n");
            sb.append("  ").append(SelfVsOther.REQUIRED_PERMISSION)
              .append(" 是 signature 级，普通 App 拿不到。于是:\n\n");
            sb.append("      传自己包名        → 放行\n");
            sb.append("      传别人包名        → SecurityException\n");
            sb.append("      **传不存在的包名** → 也算「不属于你」，同样要权限\n\n");
            sb.append("  ★ 第三点最容易踩: 包名拼错时 uid == INVALID_UID(-1)，\n");
            sb.append("    和你的 appId 必然不等 —— 后果和传别人包名一模一样。\n");
            sb.append("    所以**报错不能推断出「这个包存在」**。\n\n");
            sb.append("  受这套规则约束的方法:\n\n");
            for (String m : SelfVsOther.methods()) {
                sb.append("      ").append(m).append("\n");
            }
            sb.append("\n  这两条看着很日常（查崩溃/启动历史），但很多人发现\n");
            sb.append("  传别的包名就报权限错，会以为是 ROM 限制或命令坏了。\n");
            sb.append("  其实是设计如此: 只能看自己的。");
            return sb.toString();
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            com.seltran.shell.kit.SysControl c = sh.control();
            switch (sub) {
                case "force-stop":
                    return c.forceStop(Shell.need(argv, 1, usage())).toString();
                case "kill":
                    return c.killBackgroundProcesses(Shell.need(argv, 1, usage())).toString();
                case "killall":
                    return c.killAllBackgroundProcesses().toString();
                case "procs":
                    return c.dumpRunningProcesses();
                case "limit":
                    return c.setProcessLimit(Shell.needInt(argv, 1, usage())).toString();
                case "selfother":
                    return selfOther();
                default:
                    throw new Shell.CmdException("未知子命令: " + sub);
            }
        }
    }

    // ==================================================================
    //  pm — IPackageManager
    // ==================================================================

    static class CmdPm implements Shell.Command {
        public String name() { return "pm"; }
        public String desc() { return "包管理：列表/启停/隐藏/授权/清数据"; }
        public String usage() {
            return "pm list                       列出已安装包名\n"
                 + "pm state <包名>                读取应用启用状态\n"
                 + "pm disable <包名>              停用应用（图标消失）\n"
                 + "pm enable <包名>               启用应用\n"
                 + "pm hide <包名> <on|off>        隐藏应用\n"
                 + "pm grant <包名> <权限>          授予运行时权限\n"
                 + "pm revoke <包名> <权限>         撤销运行时权限\n"
                 + "pm cache <包名>                 清除应用缓存\n"
                 + "pm clear <包名>                清除应用数据\n"
                 + "pm installer <包名>            读取安装来源\n"
                 + "\n"
                 + "权限: disable/enable/hide 需要 CHANGE_COMPONENT_ENABLED_STATE(signature)\n"
                 + "      grant 需要 GRANT_RUNTIME_PERMISSIONS(signature)\n"
                 + "      clear 需要 CLEAR_APP_USER_DATA(signature)\n"
                 + "      list 受 Android 11+ 包可见性限制，需在 manifest 声明 <queries>";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            com.seltran.shell.kit.PackageControl p = sh.packages();
            switch (sub) {
                case "list": {
                    List<String> l = p.listInstalledPackages();
                    StringBuilder sb = new StringBuilder();
                    sb.append("共 ").append(l.size()).append(" 个:\n");
                    for (String s : l) sb.append("  ").append(s).append("\n");
                    return sb.toString();
                }
                case "state":
                    return String.valueOf(
                            p.getApplicationEnabled(Shell.need(argv, 1, usage())));
                case "disable":
                    return p.setApplicationEnabled(Shell.need(argv, 1, usage()),
                            PackageManager.COMPONENT_ENABLED_STATE_DISABLED).toString();
                case "enable":
                    return p.setApplicationEnabled(Shell.need(argv, 1, usage()),
                            PackageManager.COMPONENT_ENABLED_STATE_ENABLED).toString();
                case "hide":
                    return p.setApplicationHidden(Shell.need(argv, 1, usage()),
                            Shell.needBool(argv, 2, usage())).toString();
                case "grant":
                    return p.grantRuntimePermission(
                            Shell.need(argv, 1, usage()),
                            Shell.need(argv, 2, usage())).toString();
                case "clear":
                    return p.clearAppData(Shell.need(argv, 1, usage())).toString();
                case "revoke":
                    return p.revokeRuntimePermission(
                            Shell.need(argv, 1, usage()),
                            Shell.need(argv, 2, usage())).toString();
                case "cache":
                    return p.deleteAppCache(Shell.need(argv, 1, usage())).toString();
                case "installer":
                    return String.valueOf(
                            p.getInstallerPackageName(Shell.need(argv, 1, usage())));
                default:
                    throw new Shell.CmdException("未知子命令: " + sub);
            }
        }
    }

    // ==================================================================
    //  telephony — ITelephony
    // ==================================================================

    static class CmdTelephony implements Shell.Command {
        public String name() { return "telephony"; }
        public String desc() { return "电话与移动网络：数据/射频/选网/通话 [signature]"; }
        public String usage() {
            return "telephony data <on|off|status>   移动数据开关\n"
                 + "telephony radio <on|off|status>  蜂窝射频开关\n"
                 + "telephony toggle                 翻转射频\n"
                 + "telephony net                    当前网络类型\n"
                 + "telephony state                  通话状态\n"
                 + "telephony ims                    IMS(VoLTE) 注册状态\n"
                 + "telephony code <码>              拨特殊码，如 *#06#\n"
                 + "telephony autonet                恢复自动选网\n"
                 + "telephony info                   汇总全部状态\n"
                 + "\n"
                 + "权限: 写操作需要 MODIFY_PHONE_STATE(signature)\n"
                 + "      读操作部分只需 READ_PHONE_STATE(dangerous)\n"
                 + "\n"
                 + "注意: Android 16 的 ITelephony 已经没有 endCall/answerRingingCall，\n"
                 + "      通话控制改走 TelecomManager；setDataEnabled 也已换成\n"
                 + "      setDataEnabledForReason(4 参)。旧教程普遍已失效。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            com.seltran.shell.kit.TelephonyControl t = sh.telephony();
            switch (sub) {
                case "data": {
                    String v = Shell.need(argv, 1, usage());
                    if (v.equals("status")) return t.isMobileDataEnabledRead().boolDisplay();
                    return t.setMobileData(Shell.needBool(argv, 1, usage())).toString();
                }
                case "radio": {
                    String v = Shell.need(argv, 1, usage());
                    if (v.equals("status")) return t.isRadioOnRead().boolDisplay();
                    return t.setRadio(Shell.needBool(argv, 1, usage())).toString();
                }
                case "toggle":
                    return t.toggleRadio().toString();
                case "net":
                    return t.getNetworkTypeRead().display();
                case "state":
                    return t.getCallStateText();
                case "ims":
                    return t.isImsRegisteredRead().boolDisplay();
                case "code":
                    return t.sendDialerSpecialCode(Shell.need(argv, 1, usage())).toString();
                case "autonet":
                    return t.setNetworkAuto().toString();
                case "info":
                    return t.dumpSnapshot();
                default:
                    throw new Shell.CmdException("未知子命令: " + sub);
            }
        }
    }

    // ==================================================================
    //  usage — 应用使用统计
    // ==================================================================

    static class CmdUsage implements Shell.Command {
        public String name() { return "usage"; }
        public String desc() { return "查询应用使用统计（PACKAGE_USAGE_STATS）"; }
        public String usage() {
            return "usage recent [小时]    最近 N 小时的应用使用时长（默认 24）\n"
                 + "\n"
                 + "权限: PACKAGE_USAGE_STATS —— 这是一个很特殊的权限:\n"
                 + "  · protectionLevel 含 appop，普通 App 无法弹窗申请\n"
                 + "  · 用户必须在「设置 → 特殊应用权限 → 使用情况访问」里手动开\n"
                 + "  · 也可以用 adb 授权: adb shell pm grant <包名> \\\n"
                 + "        android.permission.PACKAGE_USAGE_STATS\n"
                 + "  所以它既不是纯粹的 signature，也不完全开放给普通 App。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            if (!sub.equals("recent")) throw new Shell.CmdException("只支持 usage recent");

            int hours = argv.length > 1 ? Integer.parseInt(argv[1]) : 24;
            UsageStatsManager usm = (UsageStatsManager) sh.context()
                    .getSystemService(Context.USAGE_STATS_SERVICE);
            if (usm == null) return "✘ 拿不到 UsageStatsManager";

            long end = System.currentTimeMillis();
            long begin = end - hours * 3600L * 1000L;
            List<UsageStats> stats =
                    usm.queryUsageStats(UsageStatsManager.INTERVAL_DAILY, begin, end);
            if (stats == null || stats.isEmpty()) {
                return "✘ 没有数据。需要 PACKAGE_USAGE_STATS 权限（见 usage 帮助）\n"
                     + "  也可能是这段时间内确实没有应用使用记录。";
            }

            // 按前台时长降序
            java.util.Collections.sort(stats, (a, b) ->
                    Long.compare(b.getTotalTimeInForeground(), a.getTotalTimeInForeground()));

            StringBuilder sb = new StringBuilder();
            sb.append("── 最近 ").append(hours).append(" 小时 ──\n");
            sb.append(String.format("%-40s %12s %8s%n", "包名", "前台时长", "启动次数"));
            int n = 0;
            for (UsageStats s : stats) {
                long ms = s.getTotalTimeInForeground();
                if (ms <= 0) continue;
                sb.append(String.format("%-40s %12s %8s%n",
                        s.getPackageName(), formatDuration(ms), launchCount(s)));
                if (++n >= 30) break;
            }
            return sb.toString();
        }

        /**
         * UsageStats.getAppLaunchCount() 是 @hide（且并非所有版本都在），
         * 直接调会编译不过、运行期也可能 NoSuchMethod。这里反射读，
         * 读不到就显示 "?"——比显示 0 强：0 会被当成"确实没启动过"。
         */
        private static String launchCount(UsageStats s) {
            try {
                java.lang.reflect.Method m = UsageStats.class.getMethod("getAppLaunchCount");
                Object v = m.invoke(s);
                return v == null ? "?" : String.valueOf(v);
            } catch (Throwable t) {
                return "?";
            }
        }

        private static String formatDuration(long ms) {
            long s = ms / 1000;
            if (s < 60) return s + "秒";
            long m = s / 60;
            if (m < 60) return m + "分" + (s % 60) + "秒";
            long h = m / 60;
            return h + "时" + (m % 60) + "分";
        }
    }

    // ==================================================================
    //  notify — 发通知
    // ==================================================================

    static class CmdNotify implements Shell.Command {
        public String name() { return "notify"; }
        public String desc() { return "发通知（普通 / 全屏）[POST_NOTIFICATIONS]"; }
        public String usage() {
            return "notify <标题> <内容>          发一条普通通知\n"
                 + "notify full <标题> <内容>     发**全屏通知**（来电式：直接顶到全屏）\n"
                 + "notify list                  列出本 App 当前挂着的通知\n"
                 + "notify cancel <id>           收掉一条\n"
                 + "notify cancelall             全收\n"
                 + "notify channels              列出本 App 的通知渠道与各自重要性\n"
                 + "\n"
                 + "权限: POST_NOTIFICATIONS（Android 13+ 属 dangerous，需用户授权）；\n"
                 + "      Android 12 及以下无需授权。\n"
                 + "      full 另要 USE_FULL_SCREEN_INTENT（manifest 已声明）—— 但 Android 14+\n"
                 + "      把它变成**用户可撤销的开关**：设置 › 应用 › 通知 › 全屏通知。\n"
                 + "      发不出来先看这个开关，别当成 bug。\n"
                 + "\n"
                 + "注意: full / list / cancel 这几个词是子命令，标题别用它们开头。\n"
                 + "      每次发的 id 会打在返回里，要收掉用它。\n"
                  + "      channels 是诊断用：Android 8+ 渠道一创建，重要性只能由**用户**改，\n"
                  + "      App 再 createNotificationChannel 改重要性是无效的 —— 别指望代码改得动。";
        }

        public String exec(String[] argv, Shell sh) {
            String head = Shell.need(argv, 0, usage());
            NotificationManager nm = (NotificationManager) sh.context()
                    .getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm == null) return "✘ 拿不到 NotificationManager";

            switch (head) {
                case "list": {
                    StringBuilder sb = new StringBuilder();
                    android.service.notification.StatusBarNotification[] arr =
                            nm.getActiveNotifications();
                    sb.append("本 App 挂着 ").append(arr.length).append(" 条:\n");
                    for (android.service.notification.StatusBarNotification s : arr) {
                        sb.append("  id=").append(s.getId())
                          .append("  ").append(s.getPostTime())
                          .append("  ").append(s.getTag() == null ? "-" : s.getTag())
                          .append('\n');
                    }
                    if (arr.length == 0) sb.append("（空）\n");
                    return sb.toString();
                }
                case "cancel": {
                    int id = Shell.needInt(argv, 1, usage());
                    nm.cancel(id);
                    return "✔ 已收掉 id=" + id;
                }
                case "channels": {
                    StringBuilder sb = new StringBuilder();
                    sb.append(Shell.kv("通知总开关", nm.areNotificationsEnabled()
                            ? "开" : "关  ← 发了也不会显示（去 capability open notify）"));
                    try {
                        sb.append(Shell.kv("全局重要性", nm.getImportance()));
                    } catch (Throwable ignored) { }
                    List<NotificationChannel> cs;
                    try {
                        cs = nm.getNotificationChannels();
                    } catch (Throwable tt) {
                        return "✘ 列通知渠道失败: " + tt;
                    }
                    if (cs == null || cs.isEmpty()) {
                        sb.append("\n本 App 还没有创建过任何通知渠道。\n"
                                + "  （渠道是第一次 notify 时创建的，发一条再看）\n");
                        return sb.toString();
                    }
                    sb.append("\n共 ").append(cs.size()).append(" 个渠道:\n");
                    for (NotificationChannel c : cs) {
                        sb.append("  ").append(c.getId()).append('\n');
                        sb.append("      名称    ").append(c.getName()).append('\n');
                        sb.append("      重要性  ").append(c.getImportance())
                          .append("（").append(channelImportance(c.getImportance())).append("）");
                        if (c.getImportance() == NotificationManager.IMPORTANCE_NONE) {
                            sb.append("  ← 被用户关了");
                        }
                        sb.append('\n');
                        try {
                            sb.append("      声音    ").append(c.getSound() == null ? "无" : c.getSound())
                              .append("   振动 ").append(c.shouldVibrate()).append('\n');
                            sb.append("      绕过勿扰 ").append(c.canBypassDnd()).append('\n');
                        } catch (Throwable ignored) { }
                        if (c.getDescription() != null && !c.getDescription().isEmpty()) {
                            sb.append("      描述    ").append(c.getDescription()).append('\n');
                        }
                    }
                    sb.append("\n⚠ Android 8+ 铁律: 渠道**一创建**，重要性就归用户了。\n"
                            + "  App 再调 createNotificationChannel 改 IMPORTANCE 是无效的（系统忽略）。\n"
                            + "  所以 notify 发不出横幅/声音时先看这里，不要怀疑代码没生效。\n");
                    return sb.toString();
                }
                case "cancelall":
                    nm.cancelAll();
                    return "✔ 本 App 的通知已全部收掉";
                default:
                    break;
            }

            boolean full = head.equals("full");
            int titleIdx = full ? 1 : 0;
            String title = Shell.need(argv, titleIdx, usage());
            StringBuilder body = new StringBuilder();
            for (int i = titleIdx + 1; i < argv.length; i++) {
                if (body.length() > 0) body.append(' ');
                body.append(argv[i]);
            }
            String text = body.toString();

            Notification.Builder nb;
            if (full) {
                // 全屏通知要足够高的重要性才会顶到全屏，复用普通通道是不够的
                String chId = "seltran_shell_full";
                if (nm.getNotificationChannel(chId) == null) {
                    NotificationChannel ch = new NotificationChannel(chId, "SeltranShell 全屏",
                            NotificationManager.IMPORTANCE_HIGH);
                    ch.setBypassDnd(true);
                    nm.createNotificationChannel(ch);
                }
                nb = new Notification.Builder(sh.context(), chId)
                        .setCategory(Notification.CATEGORY_CALL)
                        .setPriority(Notification.PRIORITY_MAX);

                // 系统要求全屏通知必须带一个 PendingIntent：真到全屏时显示的就是它。
                // 走本 App 主界面 —— 不伪造别的应用的界面。
                android.app.PendingIntent pi = android.app.PendingIntent.getActivity(
                        sh.context(), 0,
                        new Intent(sh.context(), com.seltran.MainActivity.class),
                        android.app.PendingIntent.FLAG_IMMUTABLE
                                | android.app.PendingIntent.FLAG_UPDATE_CURRENT);
                nb.setFullScreenIntent(pi, true);
            } else {
                String chId = "seltran_shell";
                if (nm.getNotificationChannel(chId) == null) {
                    nm.createNotificationChannel(new NotificationChannel(
                            chId, "SeltranShell", NotificationManager.IMPORTANCE_DEFAULT));
                }
                nb = new Notification.Builder(sh.context(), chId);
            }

            android.app.Notification n = nb
                    .setContentTitle(title)
                    .setContentText(text)
                    .setSmallIcon(android.R.drawable.ic_dialog_info)
                    .setAutoCancel(!full)
                    .build();
            int id = (int) (System.currentTimeMillis() & 0x7FFFFFFF);
            nm.notify(id, n);
            return (full ? "✔ 全屏通知已发出" : "✔ 通知已发出") + "   id=" + id + "\n"
                 + (full
                    ? "  屏幕会亮起并顶出本 App 的全屏界面（来电那种）。\n"
                      + "  Android 14+ 要用户在设置里放开「全屏通知」才能真的顶出来，\n"
                      + "  没顶出来就退化成一条普通高优先级通知 —— 不是没发出去。\n"
                      + "  收掉: notify cancel " + id
                    : "  收掉: notify cancel " + id);
        }
    }

    // ==================================================================
    //  appops — AppOps 检查
    // ==================================================================

    static class CmdAppOps implements Shell.Command {
        public String name() { return "appops"; }
        public String desc() { return "查看 AppOps 操作码与自身授权状态"; }
        public String usage() {
            return "appops list              列出 AppOpsManager 里的操作码常量名\n"
                 + "appops check <操作码>     检查本 App 该项 AppOps 是否被允许\n"
                 + "\n"
                 + "AppOps 是 Android 在 manifest 权限之外的第二层控制，\n"
                 + "很多权限即使 manifest 声明了，AppOps 也可能把它设为拒绝/仅前台。\n"
                 + "WRITE_SETTINGS 就是典型：它其实是 AppOps 项，不是普通运行时权限。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            if (sub.equals("list")) {
                StringBuilder sb = new StringBuilder();
                int n = 0;
                for (java.lang.reflect.Field f : android.app.AppOpsManager.class
                        .getDeclaredFields()) {
                    String name = f.getName();
                    if (name.startsWith("OPSTR_")) {
                        try {
                            f.setAccessible(true);
                            sb.append(String.format("  %-46s %s%n",
                                    name.substring(6), f.get(null)));
                            n++;
                        } catch (Throwable ignored) { }
                    }
                }
                return "共 " + n + " 个 OPSTR 操作码:\n" + sb;
            }
            if (sub.equals("check")) {
                String op = Shell.need(argv, 1, usage());
                if (!op.startsWith("OPSTR_")) op = "OPSTR_" + op.toUpperCase();
                android.app.AppOpsManager aom = (android.app.AppOpsManager) sh.context()
                        .getSystemService(Context.APP_OPS_SERVICE);
                if (aom == null) return "✘ 拿不到 AppOpsManager";
                try {
                    java.lang.reflect.Field f = android.app.AppOpsManager.class
                            .getDeclaredField(op);
                    f.setAccessible(true);
                    String opStr = (String) f.get(null);
                    int mode = aom.unsafeCheckOpNoThrow(opStr,
                            android.os.Process.myUid(),
                            sh.context().getPackageName());
                    return "操作码: " + op + "\n模式  : " + mode + "（"
                         + modeText(mode) + "）\n"
                         + "  0=允许 1=忽略 2=拒绝 3=默认 4=仅前台";
                } catch (Throwable t) {
                    return "✘ 查不到操作码: " + op;
                }
            }
            throw new Shell.CmdException("未知子命令: " + sub);
        }

        private static String modeText(int mode) {
            switch (mode) {
                case 0: return "允许";
                case 1: return "忽略";
                case 2: return "拒绝";
                case 3: return "默认";
                case 4: return "仅前台允许";
                default: return "未知";
            }
        }
    }

    private static String channelImportance(int imp) {
        switch (imp) {
            case NotificationManager.IMPORTANCE_NONE:    return "关";
            case NotificationManager.IMPORTANCE_MIN:     return "最低";
            case NotificationManager.IMPORTANCE_LOW:     return "低（无声）";
            case NotificationManager.IMPORTANCE_DEFAULT: return "默认";
            case NotificationManager.IMPORTANCE_HIGH:    return "高（弹横幅）";
            case NotificationManager.IMPORTANCE_MAX:     return "最高";
            default: return "未指定";
        }
    }


    private CmdsApps() {
    }
}
