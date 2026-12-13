package com.seltran.shell.kit.engine;

/**
 * 能力面 → (权限名, AppOps OPSTR) 对照表。
 *
 * ── 为什么要这张表 ──
 *
 * `perm self` 走的是 `PackageInfo.requestedPermissions`：只会列出
 * **manifest 里声明过**的权限。用户在设置/系统界面里看到的那些「能力」
 * （相机、麦克风、位置、悬浮窗、画中画、全屏通知……）与 manifest 里那串
 * 权限名不是一一对应的，于是很容易得出错误结论：
 *
 *   · 某能力在 `perm self` 里看不到 → 误判成「系统不给我」，
 *     实际上是这个能力根本没有对应的 checkSelfPermission 判据；
 *   · 某权限标 ✘ → 一刀切归因为 signature，
 *     但 dangerous（用户点一下就有）和 appop 类（要看 AppOpsManager）
 *     也是 ✘，归错因就会让人放弃授权。
 *
 * `perm faces` 直接遍历这张表，把「面 / 声明状态 / 自检结果 / 权限 /
 * AppOps 操作码」并列出来，并把「未声明时 checkSelfPermission 必然
 * DENIED」这件事显式写明 —— 不再把「没申请过」说成「被拒绝」。
 *
 * ── 表的约束 ──
 *
 * 1. 每个 OPSTR 必须是真实存在的 `AppOpsManager` 常量名，不编造；
 * 2. 权限名为 "" 表示该面**没有**对应的系统级权限（不是漏填）；
 * 3. 落点说明非空，没有系统级 API 的面如实写「无」，不冒充能力；
 * 4. 声明状态**不写进这张表**——运行时从 manifest 实际读，
 *    「同一份数据写两遍会漂移」这个项目已经踩过太多次。
 *
 * ── 表外但命令已覆盖的面 ──
 *
 * 这张表是「用户可见的能力面」口径，不是「命令覆盖面」口径，两者不等：
 *   · 位置（loc）、NFC（nfc）、流量（traffic）三条命令已经接上，
 *     但原表里没有对应行 —— 表的口径不动，命令照接；
 *   · capability 命令额外覆盖了「判定 + 怎么开 + 一键跳转」这一层，
 *     它判的是**真实授权**，比这张表的「声明状态」更接近能不能用。
 */
public final class PermissionFaces {

    private PermissionFaces() { }

    /** {面, 权限名 或 "", OPSTR 常量名 或 "", 落点说明} */
    public static final String[][] FACES = {
        {"闹钟", "android.permission.SCHEDULE_EXACT_ALARM", "OPSTR_SCHEDULE_EXACT_ALARM", "alarm next/add/timer/exact 命令（AlarmClock Intent + AlarmManager）"},
        {"天气", "", "", "无系统级天气 API；索引里只有键名，不能读取天气"},
        {"电池", "", "", "battery / thermal 命令直读 BatteryManager 与 /sys，无需权限"},
        {"桌面", "", "OPSTR_WRITE_WALLPAPER", "wallpaper info/id/set/live 命令（WallpaperManager；SET_WALLPAPER 是 normal 档）"},
        {"声音与震动", "android.permission.VIBRATE", "OPSTR_VIBRATE", "audio / vibrate 命令；VIBRATE 是 normal 档"},
        {"蓝牙", "android.permission.BLUETOOTH_CONNECT", "OPSTR_BLUETOOTH_CONNECT", "bt info/devices/name 命令（BluetoothAdapter）"},
        {"开发者选项", "", "OPSTR_ACCESS_RESTRICTED_SETTINGS", "settings 只读观测；受限设置是 AppOps 项，capability 一并判定"},
        {"日期时间", "", "", "datetime now/auto/zones 只读全量；写时间要 SET_TIME(signature)，如实提示走 shelluid"},
        {"系统导航键", "", "", "navmode status/set 命令（navigation_mode 键名是字符串，public SDK 无该常量）"},
        {"显示与亮度", "", "", "bright / display / wm 命令；写亮度走 WRITE_SETTINGS(appop)"},
        {"锁屏", "", "OPSTR_TURN_SCREEN_ON", "keyguard status/dismiss 命令（KeyguardManager；dismiss 走透明承载页）"},
        {"树节点", "", "", "无 PreferenceScreen 树遍历；HiddenApiIndex 是扁平 Entry 表"},
        {"安卓系统shell", "", "", "shelluid exec / 终端控制 / 无线调试 ADB 三阶段，本项目主通道"},
        {"输入法", "", "", "ime list/current/set 命令（读全开放；写要 WRITE_SECURE_SETTINGS）"},
        {"复制", "", "OPSTR_WRITE_CLIPBOARD", "clipboard set；写剪贴板无需权限，AppOps 有对应项"},
        {"粘贴", "", "OPSTR_READ_CLIPBOARD", "clipboard get；Android 10+ 后台读会拿到空，不是权限被拒"},
        {"粘贴板", "", "OPSTR_READ_CLIPBOARD", "clipboard 命令；同「粘贴」，读/写是两条独立 AppOps"},
        {"返回", "", "", "input key 4 / injectKeyEvent；INJECT_EVENTS(signature)"},
        {"点击", "", "", "input tap / injectTap；INJECT_EVENTS(signature)"},
        {"上下滑", "", "", "input swipe / injectSwipe；INJECT_EVENTS(signature)"},
        {"设备信息", "", "OPSTR_READ_DEVICE_IDENTIFIERS", "sysinfo / sysprop / pkginfo 只读"},
        {"短信", "android.permission.READ_SMS", "OPSTR_READ_SMS", "sms send/parts 命令（SmsManager）；读走 content query sms"},
        {"电话", "android.permission.CALL_PHONE", "OPSTR_CALL_PHONE", "tel dial/call/info 命令（Intent 拨号 + TelephonyManager）"},
        {"相机", "android.permission.CAMERA", "OPSTR_CAMERA", "camera list/info/torch 命令（CameraManager）"},
        {"麦克风", "android.permission.RECORD_AUDIO", "OPSTR_RECORD_AUDIO", "mic record/devices 命令（AudioRecord，出 WAV）"},
        {"日历", "android.permission.READ_CALENDAR", "OPSTR_READ_CALENDAR", "content query calendar/calendar_list（CalendarContract）"},
        {"照片和视频", "android.permission.READ_MEDIA_IMAGES", "OPSTR_READ_MEDIA_IMAGES", "content query media_images/media_video/media_files（MediaStore）"},
        {"音乐和音频", "android.permission.READ_MEDIA_AUDIO", "OPSTR_READ_MEDIA_AUDIO", "audio devices/focus/mode/props 命令（AudioManager + AudioDeviceInfo）"},
        {"健康", "android.permission.BODY_SENSORS", "OPSTR_BODY_SENSORS", "sensor read/steps 直读传感器值（心率等 BODY_SENSORS 面）"},
        {"设备动作方向", "", "", "sensor 命令直读 SensorManager；普通 App 可用，无需权限"},
        {"联系人", "android.permission.READ_CONTACTS", "OPSTR_READ_CONTACTS", "content query contacts/contact_data（ContactsContract）"},
        {"音频文件", "android.permission.READ_MEDIA_AUDIO", "OPSTR_READ_MEDIA_AUDIO", "content query media_audio/media_files（MediaStore）"},
        {"通话记录", "android.permission.READ_CALL_LOG", "OPSTR_READ_CALL_LOG", "content query calllog（CallLog）"},
        {"健身运动", "android.permission.ACTIVITY_RECOGNITION", "OPSTR_ACTIVITY_RECOGNITION", "sensor steps/read 计步器与运动传感器直读"},
        {"apk文件提取包", "", "", "pkginfo extract 直接拷 base.apk（/data/app 下 APK 世界可读，这正是提取器可行之因）"},
        {"读取应用列表", "android.permission.QUERY_ALL_PACKAGES", "OPSTR_QUERY_ALL_PACKAGES", "pm list / pkginfo，受包可见性限制"},
        {"修改系统设置", "android.permission.WRITE_SETTINGS", "OPSTR_WRITE_SETTINGS", "settings 命令 + appops check 才是真判定"},
        {"设备和应用通知", "android.permission.POST_NOTIFICATIONS", "OPSTR_POST_NOTIFICATION", "notify 命令 + notify channels 列渠道（Android 8+ 渠道重要性归用户，代码改不动）"},
        {"使用情况访问", "android.permission.PACKAGE_USAGE_STATS", "OPSTR_GET_USAGE_STATS", "usage 命令 + capability usage 判定（AppOps 型，checkSelfPermission 查不出真值）"},
        {"所有文件访问", "android.permission.MANAGE_EXTERNAL_STORAGE", "OPSTR_MANAGE_EXTERNAL_STORAGE", "capability allfiles 判定 + storage 卷列表；全盘读写要 MANAGE_EXTERNAL_STORAGE"},
        {"WLAN", "android.permission.ACCESS_WIFI_STATE", "OPSTR_CHANGE_WIFI_STATE", "wifi state/info/scan/ip/link 命令（WifiManager + ScanResult + DhcpInfo）"},
        {"悬浮窗", "android.permission.SYSTEM_ALERT_WINDOW", "OPSTR_SYSTEM_ALERT_WINDOW", "overlay show/hide 命令 + capability overlay 判定（Settings.canDrawOverlays）"},
        {"画中画", "", "OPSTR_PICTURE_IN_PICTURE", "pip enter 命令（承载页已声明 supportsPictureInPicture）+ capability 判定"},
        {"后台弹出界面", "", "OPSTR_TOAST_WINDOW", "bgact check/start 命令；持有悬浮窗是公开豁免，没有就静默失败（不抛异常）"},
        {"发生全屏通知", "android.permission.USE_FULL_SCREEN_INTENT", "OPSTR_USE_FULL_SCREEN_INTENT", "notify full 命令（setFullScreenIntent）"},
    };

    /** 供校验与查询使用：面 → 权限名（无对应权限的面返回 ""，面不存在返回 null） */
    public static String permOf(String face) {
        for (String[] r : FACES) {
            if (r[0].equals(face)) return r[1];
        }
        return null;
    }
}
