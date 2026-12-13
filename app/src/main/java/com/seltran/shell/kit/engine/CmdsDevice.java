package com.seltran.shell.kit.engine;

import android.Manifest;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.media.AudioAttributes;
import android.media.AudioDeviceInfo;
import android.media.AudioFocusRequest;
import android.media.AudioManager;
import android.os.Build;
import android.os.PowerManager;
import android.os.storage.StorageManager;
import android.os.storage.StorageVolume;

import com.seltran.shell.kit.HiddenApi;
import com.seltran.shell.kit.SysServices;

import java.util.List;
import java.util.Locale;

/**
 * 设备与硬件命令组。
 *
 * 这一组的价值在于把「哪些硬件能力普通 App 真能拿到」这件事摊开来看：
 * 音频、振动、通知、壁纸这些大多是公开权限，普通 App 就能直接操控；
 * 而 USB 数据开关、温度详情这类则被 signature 权限挡着。
 */
public final class CmdsDevice {

    public static void register(Shell sh) {
        sh.register(new CmdUsb());
        sh.register(new CmdThermal());
        sh.register(new CmdClipboard());
        sh.register(new CmdWallpaper());
        sh.register(new CmdAudio());
        sh.register(new CmdStorage());
    }

    /** 运行时授权状态。只看「实际给了没」，不看 manifest 声明过没 —— 后者是 perm self 的事。 */
    private static boolean granted(Context c, String perm) {
        try {
            return c.checkSelfPermission(perm) == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable t) {
            return false;
        }
    }

    // ==================================================================
    //  usb — IUsbManager
    // ==================================================================

    static class CmdUsb implements Shell.Command {
        public String name() { return "usb"; }
        public String desc() { return "USB 状态与功能切换 [MANAGE_USB 为 signature]"; }
        public String usage() {
            return "usb functions       当前 USB 功能（位掩码）\n"
                 + "usb speed           当前 USB 速度\n"
                 + "usb hal             USB HAL 版本\n"
                 + "usb data <on|off>   开关 USB 数据传输\n"
                 + "\n"
                 + "权限: 读状态基本开放；写操作需要 MANAGE_USB(signature)\n"
                 + "\n"
                 + "USB 功能掩码对照（UsbManager.FUNCTION_*）:\n"
                 + "  0x000 无    0x001 MIDI   0x002 MTP   0x004 PTP\n"
                 + "  0x008 充电  0x010 ADB    0x020 RNDIS 0x040 PTP 等";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            Object usb = SysServices.asInterface("usb", "android.hardware.usb.IUsbManager");
            if (usb == null) {
                return "✘ 拿不到 IUsbManager（设备可能无 USB 主机模式，或隐藏 API 未解除）\n"
                     + "  可改用: binder call usb <方法名> —— 那条路不依赖反射";
            }
            switch (sub) {
                case "functions": {
                    Object v = HiddenApi.invoke(usb, "getCurrentFunctions", 0);
                    long fn = v instanceof Long ? (Long) v : ((Number) v).longValue();
                    return "当前功能掩码 = " + fn + " (0x" + Long.toHexString(fn) + ")";
                }
                case "speed": {
                    Object v = HiddenApi.invoke(usb, "getCurrentUsbSpeed", 0);
                    return String.valueOf(v);
                }
                case "hal": {
                    Object v = HiddenApi.invoke(usb, "getUsbHalVersion", 0);
                    return String.valueOf(v);
                }
                case "data": {
                    boolean on = Shell.needBool(argv, 1, usage());
                    HiddenApi.invoke(usb, "enableUsbData", 4, 0, on, 0, 0);
                    return "✔ USB 数据传输 → " + (on ? "开" : "关");
                }
                default:
                    throw new Shell.CmdException("未知子命令: " + sub);
            }
        }
    }

    // ==================================================================
    //  thermal — 温度与热状态
    // ==================================================================

    static class CmdThermal implements Shell.Command {
        public String name() { return "thermal"; }
        public String desc() { return "设备温度与热状态（PowerManager 公开 API）"; }
        public String usage() {
            return "thermal status      热状态等级\n"
                 + "thermal headroom    热余量(0.0~1.0，越接近 1 越接近降频)\n"
                 + "\n"
                 + "权限: 无需任何权限，普通 App 可读（API 29+/30+）。\n"
                 + "这是少数完全开放的硬件状态查询能力。\n"
                 + "\n"
                 + "热状态等级: 0=无 1=轻微 2=中等 3=严重 4=危急 5=紧急 6=关机";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            PowerManager pm = (PowerManager) sh.context()
                    .getSystemService(Context.POWER_SERVICE);
            if (pm == null) return "✘ 拿不到 PowerManager";
            if (sub.equals("status")) {
                return String.valueOf(pm.getCurrentThermalStatus());
            }
            if (sub.equals("headroom")) {
                return String.valueOf(pm.getThermalHeadroom(0));
            }
            throw new Shell.CmdException("未知子命令: " + sub);
        }
    }

    // ==================================================================
    //  clipboard — 剪切板
    // ==================================================================

    static class CmdClipboard implements Shell.Command {
        public String name() { return "clipboard"; }
        public String desc() { return "读写系统剪切板（Android 10+ 读受限）"; }
        public String usage() {
            return "clipboard set <文本>    写入剪切板\n"
                 + "clipboard get          读取剪切板\n"
                 + "\n"
                 + "权限说明（这是个很好的权限分层案例）:\n"
                 + "  · 写: 任何 App 都能写，无需权限\n"
                 + "  · 读: Android 10 起，只有「默认输入法」或「前台应用」能读\n"
                 + "        普通后台 App 读会拿到空——不是权限被拒，而是直接返回空值\n"
                 + "  所以后台偷读剪切板这条路，Google 已经堵死了。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            ClipboardManager cm = (ClipboardManager) sh.context()
                    .getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm == null) return "✘ 拿不到 ClipboardManager";

            if (sub.equals("set")) {
                cm.setPrimaryClip(ClipData.newPlainText("seltran",
                        Shell.need(argv, 1, usage())));
                return "✔ 已写入剪切板";
            }
            if (sub.equals("get")) {
                ClipData cd = cm.getPrimaryClip();
                if (cd == null || cd.getItemCount() == 0) {
                    return "（空）\n"
                         + "注意: Android 10+ 后台 App 读剪切板会拿到空，\n"
                         + "      这是系统限制，不是本工具的 bug。";
                }
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < cd.getItemCount(); i++) {
                    CharSequence t = cd.getItemAt(i).getText();
                    sb.append(t == null ? "(非文本)" : t).append("\n");
                }
                return sb.toString();
            }
            throw new Shell.CmdException("未知子命令: " + sub);
        }
    }

    // ==================================================================
    //  wallpaper — 壁纸
    // ==================================================================

    static class CmdWallpaper implements Shell.Command {
        public String name() { return "wallpaper"; }
        public String desc() { return "壁纸：信息 / ID / 设置 / 动态壁纸"; }
        public String usage() {
            return "wallpaper info        壁纸尺寸提示、是否支持、是否允许设置\n"
                 + "wallpaper id          当前壁纸 ID（system / lock / both）\n"
                 + "wallpaper set <文件> [system|lock|both]   把图片设为壁纸\n"
                 + "wallpaper live        打开动态壁纸选择器\n"
                 + "\n"
                 + "权限: info/id 基本开放；set 需 SET_WALLPAPER(normal，已声明)。\n"
                 + "      Android 7+ 还有「setWallpaper 是否被设备策略允许」这一层\n"
                 + "      (isSetWallpaperAllowed)，被策略关了会 SecurityException。\n"
                 + "\n"
                 + "注: 桌面面在 perm faces 里的落点原来只写「wallpaper 命令 + 壁纸写入是\n"
                 + "    AppOps 项」。读 ID / 写壁纸 / 动态壁纸三条现在都接上了。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            android.app.WallpaperManager wm = android.app.WallpaperManager
                    .getInstance(sh.context());
            switch (sub) {
                case "info": {
                    StringBuilder sb = new StringBuilder();
                    sb.append(Shell.kv("是否支持壁纸", wm.isWallpaperSupported()));
                    sb.append(Shell.kv("是否允许设置", wm.isSetWallpaperAllowed()));
                    sb.append(Shell.kv("宽度提示", wm.getDesiredMinimumWidth()));
                    sb.append(Shell.kv("高度提示", wm.getDesiredMinimumHeight()));
                    sb.append(Shell.kv("SET_WALLPAPER", granted(sh.context(), Manifest.permission.SET_WALLPAPER)
                            ? "已声明并授予" : "未声明/未授予"));
                    return sb.toString();
                }
                case "id": {
                    String which = argv.length > 1 ? argv[1] : "system";
                    int flag = wmFlag(which);
                    StringBuilder sb = new StringBuilder();
                    try {
                        if ((flag & android.app.WallpaperManager.FLAG_SYSTEM) != 0) {
                            sb.append(Shell.kv("system 壁纸 ID", wm.getWallpaperId(
                                    android.app.WallpaperManager.FLAG_SYSTEM)));
                        }
                        if ((flag & android.app.WallpaperManager.FLAG_LOCK) != 0) {
                            sb.append(Shell.kv("lock 壁纸 ID", wm.getWallpaperId(
                                    android.app.WallpaperManager.FLAG_LOCK)));
                        }
                    } catch (Throwable t) {
                        return "✘ 读壁纸 ID 失败: " + t;
                    }
                    sb.append("\nID 是系统内部的版本号，壁纸一换就变 —— 可以用它判断「换没换」。\n");
                    return sb.toString();
                }
                case "set": {
                    String path = Shell.need(argv, 1, usage());
                    String which = argv.length > 2 ? argv[2] : "system";
                    int flag = wmFlag(which);
                    java.io.File f = new java.io.File(path);
                    if (!f.exists()) {
                        return "✘ 文件不存在: " + path + "\n"
                             + "  相对路径是相对**引擎进程**的 cwd，建议写绝对路径";
                    }
                    if (!f.canRead()) {
                        return "✘ 文件读不了（权限）: " + path + "\n"
                             + "  共享存储里的文件可能受分区存储限制，先 cp 到本 App 私有目录";
                    }
                    java.io.InputStream in = null;
                    try {
                        in = new java.io.FileInputStream(f);
                        int id = wm.setStream(in, null, true, flag);
                        return "✔ 壁纸已设置 → " + which + "（新 ID " + id + "）\n"
                             + "  源: " + path + "（" + f.length() + " 字节）";
                    } catch (SecurityException se) {
                        return "✘ 设置壁纸被拒（SecurityException）: " + se.getMessage()
                             + "\n  可能原因: 设备策略禁止改壁纸 / SET_WALLPAPER 没声明"
                             + "\n  可跳到系统壁纸设置手动设: intent start android.intent.action.SET_WALLPAPER";
                    } catch (Throwable t) {
                        return "✘ 设置壁纸失败: " + t;
                    } finally {
                        if (in != null) {
                            try { in.close(); } catch (Throwable ignored) { }
                        }
                    }
                }
                case "live": {
                    Intent it = new Intent(android.app.WallpaperManager.ACTION_LIVE_WALLPAPER_CHOOSER)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    try {
                        sh.context().startActivity(it);
                    } catch (Throwable t) {
                        return "✘ 打不开动态壁纸选择器: " + t + "\n"
                             + "  部分 ROM 没有独立选择器，改跳桌面设置";
                    }
                    return "✔ 已打开动态壁纸选择器（选择器由系统提供，本命令不代选）";
                }
                default:
                    throw new Shell.CmdException("未知子命令: " + sub + "\n" + usage());
            }
        }

        private static int wmFlag(String which) {
            switch (which.toLowerCase(Locale.ROOT)) {
                case "system": case "home": return android.app.WallpaperManager.FLAG_SYSTEM;
                case "lock":               return android.app.WallpaperManager.FLAG_LOCK;
                case "both": case "all":   return android.app.WallpaperManager.FLAG_SYSTEM
                                                 | android.app.WallpaperManager.FLAG_LOCK;
                default:
                    throw new Shell.CmdException("位置只能是 system / lock / both，收到: " + which);
            }
        }
    }

    // ==================================================================
    //  audio — 音量与铃声模式
    // ==================================================================

    static class CmdAudio implements Shell.Command {
        public String name() { return "audio"; }
        public String desc() { return "音量 / 铃声模式 / 音频设备 / 焦点 / 模式（MODIFY_AUDIO_SETTINGS）"; }
        public String usage() {
            return "audio vol <流> [值]         读写音量，不给值就是读\n"
                 + "audio vol <流> max          该流最大音量\n"
                 + "audio ringer                铃声模式\n"
                 + "audio ringer <0|1|2>        设置铃声模式(0静音 1振动 2正常)\n"
                 + "audio devices [in|out]      音频设备列表（默认全部）\n"
                 + "audio focus <gain|transient|duck>  申请一次音频焦点并立刻释放（探测用）\n"
                 + "audio mode [值]             读写音频模式（normal/ringtone/incall/communication）\n"
                 + "audio props                 底层输出采样率 / 每缓冲帧数\n"
                 + "\n"
                 + "流: music ring alarm notification system call\n"
                 + "\n"
                 + "权限: MODIFY_AUDIO_SETTINGS(normal，manifest 声明即可)。\n"
                 + "      Android 7+ 部分机型对通知流做了限制。\n"
                 + "\n"
                 + "注: 「音乐和音频」面在 perm faces 里原来只写「audio 命令只读系统音量设置」，\n"
                 + "    设备 / 焦点 / 模式 / 底层参数这几层现在都接上了。\n"
                 + "    焦点探测会「申请到手立刻 abandon」，不会真的霸占播放。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            AudioManager am = (AudioManager) sh.context()
                    .getSystemService(Context.AUDIO_SERVICE);
            if (am == null) return "✘ 拿不到 AudioManager";

            if (sub.equals("ringer")) {
                if (argv.length > 1) {
                    am.setRingerMode(Integer.parseInt(argv[1]));
                    return "✔ 铃声模式 → " + argv[1];
                }
                return String.valueOf(am.getRingerMode());
            }

            if (sub.equals("devices")) {
                return devices(am, argv);
            }

            if (sub.equals("focus")) {
                return focus(am, argv);
            }

            if (sub.equals("mode")) {
                if (argv.length > 1) {
                    int m = modeId(argv[1]);
                    try {
                        am.setMode(m);
                        return "✔ 音频模式 → " + modeName(m);
                    } catch (Throwable t) {
                        return "✘ 改音频模式失败: " + t
                             + "\n  改 mode 需要 MODIFY_AUDIO_SETTINGS（已声明），"
                             + "部分 ROM 还要求前台服务或通话用途";
                    }
                }
                return Shell.kv("当前音频模式", modeName(am.getMode()));
            }

            if (sub.equals("props")) {
                StringBuilder sb = new StringBuilder();
                sb.append(Shell.kv("输出采样率",
                        am.getProperty(AudioManager.PROPERTY_OUTPUT_SAMPLE_RATE) + " Hz"));
                sb.append(Shell.kv("每缓冲帧数",
                        am.getProperty(AudioManager.PROPERTY_OUTPUT_FRAMES_PER_BUFFER)));
                sb.append(Shell.kv("当前模式", modeName(am.getMode())));
                sb.append("\n这两个值决定低延迟播放的缓冲长度，做实时音频时要用。\n");
                return sb.toString();
            }

            if (sub.equals("vol")) {
                String stream = Shell.need(argv, 1, usage()).toLowerCase();
                int st = streamId(stream);
                if (argv.length > 2 && argv[2].equals("max")) {
                    return String.valueOf(am.getStreamMaxVolume(st));
                }
                if (argv.length > 2) {
                    am.setStreamVolume(st, Integer.parseInt(argv[2]), 0);
                    return "✔ " + stream + " 音量 → " + argv[2];
                }
                // 🔴 读值必须说清「0 是真静音还是读失败」。
                //    旧版直接 return String.valueOf(getStreamVolume(st))，
                //    返回值 0 既可能是真 0，也可能是任何异常被吞掉后的默认 ——
                //    分不清就会误判成"系统静音了"。
                try {
                    int cur = am.getStreamVolume(st);
                    int max = am.getStreamMaxVolume(st);
                    StringBuilder sb = new StringBuilder(String.valueOf(cur));
                    sb.append("    （流 ").append(stream).append("，范围 0-").append(max);
                    try {
                        boolean mute = am.isStreamMute(st);
                        sb.append(mute ? "，当前**静音**（mute=true）" : "，未静音");
                        if (mute && cur > 0) sb.append("；注意 mute 与 volume 是两套状态");
                    } catch (Throwable ignored) { }
                    if (cur == 0) {
                        sb.append("；0 是真实值（该流确实为 0），不是读取失败");
                    }
                    sb.append("）");
                    return sb.toString();
                } catch (Throwable t) {
                    Throwable root = t;
                    while (root.getCause() != null) root = root.getCause();
                    return "✘ 读 " + stream + " 音量失败: "
                         + root.getClass().getSimpleName()
                         + (root.getMessage() == null ? "" : ": " + root.getMessage())
                         + "\n  （这条是读取异常，不是「音量=0」，别当成静音）";
                }
            }
            throw new Shell.CmdException("未知子命令: " + sub);
        }

        /** 音频设备：手机里所有输入/输出端点，含内置扬声器、麦克风、蓝牙、USB、耳机 */
        private String devices(AudioManager am, String[] argv) {
            AudioDeviceInfo[] ds;
            try {
                // 只用 GET_DEVICES_ALL 再自己筛 —— 少依赖一个常量，也不会漏
                ds = am.getDevices(AudioManager.GET_DEVICES_ALL);
            } catch (Throwable t) {
                return "✘ 列音频设备失败: " + t;
            }
            if (ds == null || ds.length == 0) return "系统没有报告任何音频设备（少见）。";
            String want = argv.length > 1 ? argv[1].toLowerCase(Locale.ROOT) : "all";
            StringBuilder sb = new StringBuilder();
            int n = 0;
            for (AudioDeviceInfo d : ds) {
                boolean in = d.isSource();
                boolean out = d.isSink();
                if (want.equals("in") && !in) continue;
                if (want.equals("out") && !out) continue;
                n++;
                sb.append("  #").append(d.getId()).append(' ')
                  .append(Shell.padW(typeName(d.getType()), 26))
                  .append(in ? "输入" : "    ").append(out ? "/输出" : "      ");
                CharSequence pn = null;
                try {
                    pn = d.getProductName();
                } catch (Throwable ignored) { }
                sb.append(pn == null ? "" : "  " + pn);
                sb.append('\n');
                int[] sr = d.getSampleRates();
                int[] ch = d.getChannelCounts();
                if (sr != null && sr.length > 0) {
                    sb.append("      采样率: ");
                    for (int k = 0; k < sr.length && k < 8; k++) {
                        if (k > 0) sb.append(", ");
                        sb.append(sr[k]);
                    }
                    if (sr.length > 8) sb.append(" …");
                    sb.append('\n');
                }
                if (ch != null && ch.length > 0) {
                    sb.append("      声道数: ");
                    for (int k = 0; k < ch.length && k < 8; k++) {
                        if (k > 0) sb.append(", ");
                        sb.append(ch[k]);
                    }
                    sb.append('\n');
                }
            }
            if (n == 0) return "没有匹配「" + want + "」的音频设备。";
            return "共 " + n + " 个音频设备:\n" + sb;
        }

        /** 设备类型名：反射 AudioDeviceInfo.TYPE_* 反查，不手抄对照表 */
        private static String typeName(int type) {
            try {
                for (java.lang.reflect.Field f : AudioDeviceInfo.class.getFields()) {
                    if (!f.getName().startsWith("TYPE_")) continue;
                    if (f.getInt(null) == type) return f.getName().substring(5);
                }
            } catch (Throwable ignored) { }
            return "TYPE_" + type;
        }

        /** 申请一次音频焦点，拿到立刻放弃 —— 纯探测，不霸占播放 */
        private String focus(AudioManager am, String[] argv) {
            String kind = argv.length > 1 ? argv[1].toLowerCase(Locale.ROOT) : "gain";
            int gain;
            switch (kind) {
                case "gain":      gain = AudioManager.AUDIOFOCUS_GAIN; break;
                case "transient": gain = AudioManager.AUDIOFOCUS_GAIN_TRANSIENT; break;
                case "duck":      gain = AudioManager.AUDIOFOCUS_GAIN_TRANSIENT_MAY_DUCK; break;
                default:
                    throw new Shell.CmdException("焦点类型只能是 gain / transient / duck，收到: " + kind);
            }
            if (Build.VERSION.SDK_INT < 26) {
                return "✘ 本机 API " + Build.VERSION.SDK_INT + " 低于 26，AudioFocusRequest 不可用";
            }
            AudioFocusRequest req;
            try {
                req = new AudioFocusRequest.Builder(gain)
                        .setAudioAttributes(new AudioAttributes.Builder()
                                .setUsage(AudioAttributes.USAGE_MEDIA)
                                .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC)
                                .build())
                        .build();
            } catch (Throwable t) {
                return "✘ 构造焦点请求失败: " + t;
            }
            int r;
            try {
                r = am.requestAudioFocus(req);
            } catch (Throwable t) {
                return "✘ 申请音频焦点失败: " + t;
            }
            String res;
            switch (r) {
                case AudioManager.AUDIOFOCUS_REQUEST_GRANTED:  res = "GRANTED（拿到了）"; break;
                case AudioManager.AUDIOFOCUS_REQUEST_FAILED:   res = "FAILED（被拒）"; break;
                case AudioManager.AUDIOFOCUS_REQUEST_DELAYED:  res = "DELAYED（排队中）"; break;
                default: res = String.valueOf(r);
            }
            try {
                am.abandonAudioFocusRequest(req);
            } catch (Throwable ignored) { }
            return "焦点申请结果: " + res + "\n"
                 + "已立刻 abandon，没有霸占播放。\n"
                 + "（FAILED 通常是系统里别的通话/语音正在占焦点，不是权限问题）";
        }

        private static int modeId(String m) {
            switch (m.toLowerCase(Locale.ROOT)) {
                case "normal": case "0":        return AudioManager.MODE_NORMAL;
                case "ringtone": case "1":      return AudioManager.MODE_RINGTONE;
                case "incall": case "2":        return AudioManager.MODE_IN_CALL;
                case "communication": case "3": return AudioManager.MODE_IN_COMMUNICATION;
                default:
                    throw new Shell.CmdException("模式只能是 normal / ringtone / incall / communication，收到: " + m);
            }
        }

        private static String modeName(int m) {
            try {
                for (java.lang.reflect.Field f : AudioManager.class.getFields()) {
                    if (!f.getName().startsWith("MODE_")) continue;
                    if (f.getInt(null) == m) return f.getName().substring(5) + "(" + m + ")";
                }
            } catch (Throwable ignored) { }
            return "MODE_" + m;
        }

        private static int streamId(String name) {
            switch (name) {
                case "music": case "media": return AudioManager.STREAM_MUSIC;
                case "ring": case "ringtone": return AudioManager.STREAM_RING;
                case "alarm": return AudioManager.STREAM_ALARM;
                case "notification": case "notif": return AudioManager.STREAM_NOTIFICATION;
                case "system": return AudioManager.STREAM_SYSTEM;
                case "call": case "voice": return AudioManager.STREAM_VOICE_CALL;
                default: throw new Shell.CmdException("未知音频流: " + name
                        + "（music/ring/alarm/notification/system/call）");
            }
        }
    }

    // ==================================================================
    //  storage — 存储卷
    // ==================================================================

    static class CmdStorage implements Shell.Command {
        public String name() { return "storage"; }
        public String desc() { return "存储卷列表与容量"; }
        public String usage() {
            return "storage volumes     列出所有存储卷\n"
                 + "storage primary     主存储信息\n"
                 + "\n"
                 + "权限: 列存储卷无需权限；\n"
                 + "      查各应用占用需要 PACKAGE_USAGE_STATS(signature|appop)。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            StorageManager sm = (StorageManager) sh.context()
                    .getSystemService(Context.STORAGE_SERVICE);
            if (sm == null) return "✘ 拿不到 StorageManager";

            if (sub.equals("volumes")) {
                List<StorageVolume> vols = sm.getStorageVolumes();
                StringBuilder sb = new StringBuilder("共 " + vols.size() + " 个存储卷:\n");
                for (StorageVolume v : vols) {
                    sb.append("── ").append(v.getDescription(sh.context())).append("\n");
                    sb.append(Shell.kv("   路径", v.getDirectory()));
                    sb.append(Shell.kv("   UUID", v.getUuid()));
                    sb.append(Shell.kv("   可移除", v.isRemovable()));
                    sb.append(Shell.kv("   已挂载",
                            v.getState()));
                }
                return sb.toString();
            }
            if (sub.equals("primary")) {
                StorageVolume v = sm.getPrimaryStorageVolume();
                StringBuilder sb = new StringBuilder();
                sb.append(Shell.kv("描述", v.getDescription(sh.context())));
                sb.append(Shell.kv("路径", v.getDirectory()));
                sb.append(Shell.kv("可移除", v.isRemovable()));
                sb.append(Shell.kv("状态", v.getState()));
                return sb.toString();
            }
            throw new Shell.CmdException("未知子命令: " + sub);
        }
    }

    private CmdsDevice() {
    }
}
