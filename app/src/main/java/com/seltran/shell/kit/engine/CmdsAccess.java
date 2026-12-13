package com.seltran.shell.kit.engine;

import android.Manifest;
import android.app.AlarmManager;
import android.app.KeyguardManager;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothManager;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.graphics.Color;
import android.graphics.PixelFormat;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.media.AudioFormat;
import android.media.AudioManager;
import android.media.AudioRecord;
import android.media.MediaRecorder;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.SystemClock;
import android.provider.AlarmClock;
import android.provider.Settings;
import android.telephony.SmsManager;
import android.telephony.SubscriptionManager;
import android.telephony.TelephonyManager;
import android.util.Size;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.WindowManager;
import android.view.inputmethod.InputMethodInfo;
import android.view.inputmethod.InputMethodManager;
import android.view.inputmethod.InputMethodSubtype;
import android.widget.TextView;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 接入面命令组 —— 把 **public SDK 里本来就有** 的 API 接进工具循环。
 *
 * ── 这一组是补什么的 ──
 *
 * `perm faces` 的 45 个能力面里，有一批面的落点写着「无 X 命令 / 无 X 查询 / 无 X 封装」。
 * 拿 API36 的 public 层逐条核对，那些类**就在 SDK 里**：
 * {@link android.provider.ContactsContract}、{@link android.provider.CalendarContract}、
 * {@link android.provider.CallLog}、{@link android.provider.MediaStore}、
 * {@link android.hardware.camera2.CameraManager}、{@link android.app.KeyguardManager}、
 * {@link android.app.AlarmManager}、{@link android.view.inputmethod.InputMethodManager}……
 *
 * 也就是说「限制太多」的大头不是 Android 不给，而是**接入面没接**：
 * 权限早就声明了（manifest 里 READ_CONTACTS / READ_CALENDAR / CAMERA / BODY_SENSORS … 一个不缺），
 * 唯一缺的是没人把这些 API 写成命令。本组就是把这条线接上。
 *
 * ── 边界（不冒充能力）──
 *
 * · 本组只接 **public API**，不动权限模型、不碰 signature 级能力。
 * · dangerous 权限仍要用户授权：调用时捕获 {@link SecurityException}，**如实说缺哪个权限**，
 *   并指到 `perm faces` 看声明状态，不把「没授权」说成「系统不给」。
 * · Android 10+ 的行为限制（后台弹界面等）如实标注，不假装能绕。
 */
public final class CmdsAccess {

    public static void register(Shell sh) {
        sh.register(new CmdContent());
        sh.register(new CmdCamera());
        sh.register(new CmdKeyguard());
        sh.register(new CmdPip());
        sh.register(new CmdAlarm());
        sh.register(new CmdIme());
        sh.register(new CmdSms());
        sh.register(new CmdTel());
        sh.register(new CmdBt());
        sh.register(new CmdMic());
        sh.register(new CmdOverlay());
    }

    private CmdsAccess() { }

    // ==================================================================
    //  content — 通用 ContentResolver 查询（联系人 / 日历 / 通话记录 / 短信 / 媒体）
    // ==================================================================

    /**
     * 内容提供者别名 → {URI, 默认列, 需要的权限, 一句话说明}。
     *
     * 权限列只用于**报错时说人话**，判定仍以真实异常为准 —— 同一份事实不写两遍：
     * 查询失败会带出真实 SecurityException 文案，这张表只补「你该去授权哪一个」。
     */
    private static final String[][] CONTENT_ALIASES = {
        {"contacts",      "content://com.android.contacts/contacts",
                "_id,display_name,last_time_contacted,times_contacted",
                Manifest.permission.READ_CONTACTS, "联系人（ContactsContract）"},
        {"contact_data",  "content://com.android.contacts/data",
                "_id,display_name,mimetype,data1",
                Manifest.permission.READ_CONTACTS, "联系人明细行：电话/邮箱/地址都在这里"},
        {"calendar",      "content://com.android.calendar/events",
                "_id,title,dtstart,dtend,calendar_id,eventLocation",
                Manifest.permission.READ_CALENDAR, "日历事件（CalendarContract）"},
        {"calendar_list", "content://com.android.calendar/calendars",
                "_id,calendar_displayName,account_name,calendar_access_level,visible",
                Manifest.permission.READ_CALENDAR, "日历账户与可见性"},
        {"calllog",       "content://call_log/calls",
                "_id,number,name,date,duration,type",
                Manifest.permission.READ_CALL_LOG, "通话记录（CallLog）"},
        {"sms",           "content://sms",
                "_id,address,date,body,type,read",
                Manifest.permission.READ_SMS, "短信收发记录"},
        {"mms",           "content://mms",
                "_id,date,read,sub",
                Manifest.permission.READ_SMS, "彩信元数据（正文要另查 part 表）"},
        {"media_images",  "content://media/external/images/media",
                "_id,display_name,date_taken,_size,width,height",
                Manifest.permission.READ_MEDIA_IMAGES, "图片（MediaStore）"},
        {"media_video",   "content://media/external/video/media",
                "_id,display_name,date_taken,_size,width,height,duration",
                Manifest.permission.READ_MEDIA_VIDEO, "视频（MediaStore）"},
        {"media_audio",   "content://media/external/audio/media",
                "_id,display_name,date_added,_size,duration",
                Manifest.permission.READ_MEDIA_AUDIO, "音频文件（MediaStore）"},
        {"media_files",   "content://media/external/file",
                "_id,display_name,mime_type,_size,date_added",
                Manifest.permission.READ_MEDIA_IMAGES, "全部媒体文件（含未归类）"},
    };

    static class CmdContent implements Shell.Command {
        public String name() { return "content"; }
        public String desc() { return "查询内容提供者：联系人/日历/通话记录/短信/媒体 [多为 dangerous]"; }
        public String usage() {
            return "content aliases                     列出内置别名\n"
                 + "content query <别名|uri> [选项]      查询，选项：\n"
                 + "      --proj  列1,列2               只取这些列（默认看别名的默认列）\n"
                 + "      --where \"条件\"                过滤，如 \"name LIKE '%张%'\"\n"
                 + "      --args  a,b                   条件里的 ? 占位符实参\n"
                 + "      --sort  列 [asc|desc]         排序\n"
                 + "      --limit N                     最多多少行（默认 50，上限 500）\n"
                 + "content call <uri> <方法> [参数]     调 ContentResolver.call()\n"
                 + "\n"
                 + "例:\n"
                 + "  content query contacts --limit 20\n"
                 + "  content query calllog --where \"duration > 60\" --sort date desc\n"
                 + "  content query sms --where \"read = 0\"\n"
                 + "  content query media_images --sort date_taken desc --limit 5\n"
                 + "\n"
                 + "权限: 按面而定，全是 dangerous 档 —— 联系人 READ_CONTACTS、日历 READ_CALENDAR、\n"
                 + "      通话记录 READ_CALL_LOG、短信 READ_SMS、媒体 READ_MEDIA_IMAGES/VIDEO/AUDIO。\n"
                 + "      manifest 已全部声明，缺的是**用户授权**这一下。查不到先跑 perm faces 看声明/自检，\n"
                 + "      别把「未授权」说成「系统不给」。\n"
                 + "      另：Android 13+ 媒体读权限分得很细，旧的 READ_EXTERNAL_STORAGE 不再够用。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            if (sub.equals("aliases")) {
                StringBuilder sb = new StringBuilder("内置别名（也可以直接给 content:// 全址）:\n");
                sb.append(String.format("%-14s %-10s %s%n", "别名", "权限", "说明"));
                for (String[] a : CONTENT_ALIASES) {
                    String p = a[3].substring(a[3].lastIndexOf('.') + 1);
                    sb.append(String.format("%-14s %-10s %s%n", a[0], p, a[4]));
                }
                return sb.toString();
            }
            if (sub.equals("query")) return query(argv, sh);
            if (sub.equals("call")) return call(argv, sh);
            throw new Shell.CmdException("未知子命令: " + sub);
        }

        private String query(String[] argv, Shell sh) {
            String key = Shell.need(argv, 1, usage());
            String[] a = lookup(key);
            String uriStr = a != null ? a[1] : key;
            String needPerm = a != null ? a[3] : "";

            String proj = null, where = null, sort = null;
            String[] args = null;
            int limit = 50;
            for (int i = 2; i < argv.length; i++) {
                String f = argv[i];
                switch (f) {
                    case "--proj":
                        proj = Shell.need(argv, ++i, usage());
                        break;
                    case "--where":
                        where = Shell.need(argv, ++i, usage());
                        break;
                    case "--args": {
                        String raw = Shell.need(argv, ++i, usage());
                        args = raw.isEmpty() ? new String[0] : raw.split(",");
                        break;
                    }
                    case "--sort": {
                        String col = Shell.need(argv, ++i, usage());
                        String dir = (i + 1 < argv.length
                                && (argv[i + 1].equalsIgnoreCase("asc")
                                    || argv[i + 1].equalsIgnoreCase("desc")))
                                ? argv[++i] : "";
                        sort = dir.isEmpty() ? col : col + " " + dir.toUpperCase(Locale.ROOT);
                        break;
                    }
                    case "--limit":
                        limit = Math.max(1, Math.min(500, Shell.needInt(argv, ++i, usage())));
                        break;
                    default:
                        throw new Shell.CmdException("未知选项: " + f + "\n用法: " + usage());
                }
            }

            ContentResolver cr = sh.context().getContentResolver();
            Uri uri;
            try {
                uri = Uri.parse(uriStr);
            } catch (Throwable t) {
                throw new Shell.CmdException("URI 解析失败: " + uriStr);
            }

            Cursor c;
            try {
                c = cr.query(uri,
                        proj == null ? null : proj.split(","),
                        where, args, sort);
            } catch (SecurityException se) {
                return "✘ 未授权，查询被拒：" + se.getMessage() + "\n"
                     + "  需要的权限: " + (needPerm.isEmpty() ? "（未知，见异常）" : needPerm) + "\n"
                     + "  这不是「系统不给」—— manifest 已声明，是用户还没授权。\n"
                     + "  先跑 perm faces 看这个面的「声明/自检」，再去设置里授权。";
            } catch (IllegalArgumentException iae) {
                return "✘ 列名或参数无效：" + iae.getMessage() + "\n"
                     + "  多半是 --proj 里的列在这个表里不存在。先用默认列跑一次看列名。";
            } catch (Throwable t) {
                return "✘ 查询失败: " + t;
            }
            if (c == null) return "✘ 查询返回 null：这个 URI 没有对应的提供者\n  URI: " + uriStr;

            try {
                int n = c.getColumnCount();
                String[] cols = c.getColumnNames();
                StringBuilder sb = new StringBuilder();
                sb.append("URI: ").append(uriStr)
                  .append("   行数: ").append(c.getCount()).append('\n');
                // 头
                for (String col : cols) sb.append(Shell.padW(col, 22));
                sb.append('\n');
                int shown = 0;
                long chars = sb.length();
                while (c.moveToNext() && shown < limit) {
                    StringBuilder row = new StringBuilder();
                    for (int i = 0; i < n; i++) {
                        row.append(Shell.padW(cell(c, i), 22));
                    }
                    if (chars + row.length() > 11_000) {
                        sb.append("…（输出已达上限，用 --limit / --where 收窄，或 --proj 只取要的列）\n");
                        break;
                    }
                    sb.append(row).append('\n');
                    chars += row.length();
                    shown++;
                }
                if (shown == 0) sb.append("（无匹配行）\n");
                else if (c.getCount() > shown) {
                    sb.append("… 只显示前 ").append(shown).append(" 行 / 共 ")
                      .append(c.getCount()).append(" 行（--limit 调整）\n");
                }
                return sb.toString();
            } finally {
                c.close();
            }
        }

        /** 单元格取值：blob 不铺开（会刷屏），只报长度。 */
        private static String cell(Cursor c, int i) {
            try {
                switch (c.getType(i)) {
                    case Cursor.FIELD_TYPE_NULL:   return "∅";
                    case Cursor.FIELD_TYPE_INTEGER: return String.valueOf(c.getLong(i));
                    case Cursor.FIELD_TYPE_FLOAT:   return String.valueOf(c.getDouble(i));
                    case Cursor.FIELD_TYPE_BLOB:    return "blob(" + c.getBlob(i).length + ")";
                    default: {
                        String s = c.getString(i);
                        if (s == null) return "∅";
                        s = s.replace('\n', ' ').replace('\r', ' ');
                        return s.length() > 64 ? s.substring(0, 64) + "…" : s;
                    }
                }
            } catch (Throwable t) {
                return "?";
            }
        }

        private String call(String[] argv, Shell sh) {
            String uri = Shell.need(argv, 1, usage());
            String method = Shell.need(argv, 2, usage());
            String arg = argv.length > 3 ? argv[3] : null;
            Bundle res;
            try {
                res = sh.context().getContentResolver()
                        .call(Uri.parse(uri), method, arg, null);
            } catch (Throwable t) {
                return "✘ call 失败: " + t + "\n"
                     + "  提示: provider call 的方法名**不分大小写**，且提供者可以拒绝未知方法。";
            }
            return res == null ? "（提供者返回 null）" : "返回 Bundle:\n" + bundleText(res);
        }

        private static String bundleText(Bundle b) {
            StringBuilder sb = new StringBuilder();
            for (String k : b.keySet()) {
                Object v = b.get(k);
                sb.append("  ").append(Shell.padW(k, 28)).append('=')
                  .append(v == null ? "null" : String.valueOf(v)).append('\n');
            }
            return sb.toString();
        }

        private static String[] lookup(String key) {
            for (String[] a : CONTENT_ALIASES) if (a[0].equals(key)) return a;
            return null;
        }
    }

    // ==================================================================
    //  camera — CameraManager（列表 / 特性 / 手电筒）
    // ==================================================================

    static class CmdCamera implements Shell.Command {
        public String name() { return "camera"; }
        public String desc() { return "相机列表、特性、手电筒 [CAMERA]"; }
        public String usage() {
            return "camera list                 列出全部相机 id 与朝向\n"
                 + "camera info <id>            单个相机的完整特性\n"
                 + "camera torch <on|off|status> [id]   手电筒\n"
                 + "\n"
                 + "权限: CAMERA(dangerous)。manifest 已声明。\n"
                 + "      手电筒 setTorchMode 不用开预览，是最轻的一档用法。\n"
                 + "      预览/拍照要 CameraDevice + Surface，属于录像封装，不在这里。\n"
                 + "\n"
                 + "硬件等级: 0=LIMITED 1=FULL 2=LEGACY 3=LEVEL_3 4=EXTERNAL";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            CameraManager cm = (CameraManager) sh.context()
                    .getSystemService(Context.CAMERA_SERVICE);
            if (cm == null) return "✘ 拿不到 CameraManager（设备无相机服务）";
            try {
                switch (sub) {
                    case "list": return list(cm);
                    case "info": return info(cm, Shell.need(argv, 1, usage()));
                    case "torch": return torch(cm, argv, sh);
                    default:
                        throw new Shell.CmdException("未知子命令: " + sub);
                }
            } catch (CameraAccessException e) {
                return "✘ CameraAccessException: " + e.getMessage() + "\n"
                     + "  reason=" + e.getReason() + "（4=CAMERA_DISABLED，多为相机被策略或别的 App 独占）";
            } catch (SecurityException e) {
                return "✘ 未授权 CAMERA：" + e.getMessage() + "\n"
                     + "  manifest 已声明，是用户还没授权 —— 先跑 perm faces 看相机面。";
            }
        }

        private static String list(CameraManager cm) throws CameraAccessException {
            String[] ids = cm.getCameraIdList();
            StringBuilder sb = new StringBuilder("共 " + ids.length + " 个相机:\n");
            sb.append(String.format("%-8s %-10s %-12s %-10s %s%n",
                    "id", "朝向", "硬件等级", "有闪光灯", "传感器朝向角"));
            for (String id : ids) {
                CameraCharacteristics ch = cm.getCameraCharacteristics(id);
                Integer facing = ch.get(CameraCharacteristics.LENS_FACING);
                Integer level = ch.get(CameraCharacteristics.INFO_SUPPORTED_HARDWARE_LEVEL);
                Boolean flash = ch.get(CameraCharacteristics.FLASH_INFO_AVAILABLE);
                Integer orient = ch.get(CameraCharacteristics.SENSOR_ORIENTATION);
                sb.append(String.format("%-8s %-10s %-12s %-10s %s%n",
                        id, facingText(facing), levelText(level),
                        flash == null ? "?" : (flash ? "有" : "无"),
                        orient == null ? "?" : orient + "°"));
            }
            return sb.toString();
        }

        private static String info(CameraManager cm, String id) throws CameraAccessException {
            CameraCharacteristics ch = cm.getCameraCharacteristics(id);
            StringBuilder sb = new StringBuilder("相机 " + id + " 特性:\n");
            sb.append(Shell.kv("朝向", facingText(ch.get(CameraCharacteristics.LENS_FACING))));
            sb.append(Shell.kv("硬件等级",
                    levelText(ch.get(CameraCharacteristics.INFO_SUPPORTED_HARDWARE_LEVEL))));
            sb.append(Shell.kv("传感器朝向",
                    ch.get(CameraCharacteristics.SENSOR_ORIENTATION) + "°"));
            sb.append(Shell.kv("有闪光灯",
                    yesNo(ch.get(CameraCharacteristics.FLASH_INFO_AVAILABLE))));
            sb.append(Shell.kv("自动曝光模式数",
                    len(ch.get(CameraCharacteristics.CONTROL_AE_AVAILABLE_MODES))));
            sb.append(Shell.kv("对焦模式",
                    modes(ch.get(CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES))));
            sb.append(Shell.kv("最大数码变焦",
                    ch.get(CameraCharacteristics.SCALER_AVAILABLE_MAX_DIGITAL_ZOOM)));

            android.util.Range<Float> zoom =
                    ch.get(CameraCharacteristics.CONTROL_ZOOM_RATIO_RANGE);
            if (zoom != null) {
                sb.append(Shell.kv("变焦比范围",
                        zoom.getLower() + "x ~ " + zoom.getUpper() + "x"));
            }
            StreamConfigurationMap map =
                    ch.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
            if (map != null) {
                Size[] sizes = map.getOutputSizes(android.graphics.SurfaceTexture.class);
                sb.append(Shell.kv("预览可用分辨率数", sizes == null ? 0 : sizes.length));
                if (sizes != null && sizes.length > 0) {
                    Size max = sizes[0];
                    for (Size s : sizes) {
                        if ((long) s.getWidth() * s.getHeight()
                                > (long) max.getWidth() * max.getHeight()) {
                            max = s;
                        }
                    }
                    sb.append(Shell.kv("预览最大分辨率",
                            max.getWidth() + "x" + max.getHeight()));
                }
                Size[] jpeg = map.getOutputSizes(android.graphics.ImageFormat.JPEG);
                sb.append(Shell.kv("拍照 JPEG 尺寸数", jpeg == null ? 0 : jpeg.length));
                if (jpeg != null && jpeg.length > 0) {
                    Size max = jpeg[0];
                    for (Size s : jpeg) {
                        if ((long) s.getWidth() * s.getHeight()
                                > (long) max.getWidth() * max.getHeight()) {
                            max = s;
                        }
                    }
                    sb.append(Shell.kv("拍照最大分辨率",
                            max.getWidth() + "x" + max.getHeight()));
                }
            }
            return sb.toString();
        }

        private String torch(CameraManager cm, String[] argv, Shell sh)
                throws CameraAccessException {
            String want = Shell.need(argv, 1, usage()).toLowerCase(Locale.ROOT);
            String id = argv.length > 2 ? argv[2] : pickTorchCamera(cm);
            if (id == null) {
                return "✘ 这台设备的相机都不带闪光灯（FLASH_INFO_AVAILABLE=false），没有手电筒可用。";
            }
            if (want.equals("status")) return torchStatus(cm, id);
            if (want.equals("strength")) {
                return "相机 " + id + " 手电筒亮度档 = " + cm.getTorchStrengthLevel(id)
                     + "（可调范围见 camera info）";
            }
            boolean on = want.equals("on") || want.equals("1") || want.equals("true");
            if (!on && !want.equals("off") && !want.equals("0") && !want.equals("false")) {
                throw new Shell.CmdException("参数只能是 on/off/status/strength，收到: " + want);
            }
            cm.setTorchMode(id, on);
            return "✔ 相机 " + id + " 手电筒 → " + (on ? "开" : "关");
        }

        /**
         * 读手电筒状态。这里有个 API 真相必须写下来：
         *
         * public SDK **没有** getTorchMode()（它是 @hide，只在系统签名层）。
         * 要拿状态唯一公开路径是挂一次 TorchCallback —— 注册瞬间系统就会
         * 回调一次当前状态。所以本方法是「等一下再回」，不是同步读。
         *
         * 这正是「签名层 ≠ 实现层」的典型：对着 @hide 能查到方法名，但 public
         * 编译不到。接线只认 public —— 能编译过才算接上。
         */
        private static String torchStatus(CameraManager cm, String id) {
            final java.util.concurrent.atomic.AtomicBoolean state =
                    new java.util.concurrent.atomic.AtomicBoolean(false);
            final java.util.concurrent.atomic.AtomicBoolean got =
                    new java.util.concurrent.atomic.AtomicBoolean(false);
            final java.util.concurrent.CountDownLatch latch =
                    new java.util.concurrent.CountDownLatch(1);
            CameraManager.TorchCallback cb = new CameraManager.TorchCallback() {
                @Override public void onTorchModeChanged(String cameraId, boolean enabled) {
                    if (cameraId == null || !cameraId.equals(id)) return;
                    state.set(enabled);
                    got.set(true);
                    latch.countDown();
                }
                @Override public void onTorchModeUnavailable(String cameraId) {
                    if (cameraId != null && cameraId.equals(id)) latch.countDown();
                }
            };
            android.os.Handler h =
                    new android.os.Handler(android.os.Looper.getMainLooper());
            try {
                cm.registerTorchCallback(cb, h);
                latch.await(1500, java.util.concurrent.TimeUnit.MILLISECONDS);
            } catch (SecurityException se) {
                return "✘ 未授权 CAMERA，读不了手电筒状态：" + se.getMessage();
            } catch (Throwable ignored) {
            } finally {
                try {
                    cm.unregisterTorchCallback(cb);
                } catch (Throwable ignored) { }
            }
            return got.get()
                    ? "相机 " + id + " 手电筒 = " + (state.get() ? "开" : "关")
                    : "相机 " + id + " 手电筒状态读不到（系统没回调，多半是当前不可用 / 被别的应用占用）";
        }

        /** 选一个带闪光灯的相机；都带就选后置。 */
        private static String pickTorchCamera(CameraManager cm) throws CameraAccessException {
            String fallback = null;
            for (String id : cm.getCameraIdList()) {
                CameraCharacteristics ch = cm.getCameraCharacteristics(id);
                Boolean flash = ch.get(CameraCharacteristics.FLASH_INFO_AVAILABLE);
                if (flash == null || !flash) continue;
                Integer facing = ch.get(CameraCharacteristics.LENS_FACING);
                if (facing != null && facing == CameraCharacteristics.LENS_FACING_BACK) return id;
                if (fallback == null) fallback = id;
            }
            return fallback;
        }

        private static String facingText(Integer f) {
            if (f == null) return "?";
            if (f == CameraCharacteristics.LENS_FACING_FRONT) return "前置";
            if (f == CameraCharacteristics.LENS_FACING_BACK) return "后置";
            return "外部";
        }

        private static String levelText(Integer lv) {
            if (lv == null) return "?";
            switch (lv) {
                case 0: return "LIMITED";
                case 1: return "FULL";
                case 2: return "LEGACY";
                case 3: return "LEVEL_3";
                case 4: return "EXTERNAL";
                default: return "lv" + lv;
            }
        }

        private static String yesNo(Boolean b) {
            return b == null ? "?" : (b ? "有" : "无");
        }

        private static String len(int[] a) {
            return a == null ? "0" : String.valueOf(a.length);
        }

        private static String modes(int[] a) {
            if (a == null || a.length == 0) return "（无）";
            StringBuilder sb = new StringBuilder();
            for (int m : a) {
                if (sb.length() > 0) sb.append(',');
                sb.append(m);
            }
            return sb.toString();
        }
    }

    // ==================================================================
    //  keyguard — KeyguardManager（锁屏状态 + 解锁）
    // ==================================================================

    static class CmdKeyguard implements Shell.Command {
        public String name() { return "keyguard"; }
        public String desc() { return "锁屏状态与解锁 [KeyguardManager]"; }
        public String usage() {
            return "keyguard status     锁屏/设备锁定/是否设了锁屏密码\n"
                 + "keyguard dismiss    请求解锁（弹系统验证，用户可取消）\n"
                 + "\n"
                 + "权限: 无需权限 —— 读状态完全开放。\n"
                 + "      dismiss 走 KeyguardManager.requestDismissKeyguard(Activity, 回调)，\n"
                 + "      由本 App 的一个透明 Activity 承载，弹的是**系统的**验证界面\n"
                 + "      （PIN / 图案 / 指纹）。App 拿不到、也不该拿到用户凭据。\n"
                 + "\n"
                 + "注意: 用户点取消是正常结果，不是失败；回调会如实报出来。\n"
                 + "      想「不解锁就把内容显示在锁屏上」用 setShowWhenLocked，那是另一件事。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            KeyguardManager km = (KeyguardManager) sh.context()
                    .getSystemService(Context.KEYGUARD_SERVICE);
            if (km == null) return "✘ 拿不到 KeyguardManager";
            switch (sub) {
                case "status":
                    return "keyguard 锁屏中   : " + (km.isKeyguardLocked() ? "是" : "否") + "\n"
                         + "设备已锁定        : " + (km.isDeviceLocked() ? "是" : "否") + "\n"
                         + "设置了锁屏凭据    : " + (km.isDeviceSecure() ? "是（PIN/图案/密码）" : "否（滑动解锁）") + "\n"
                         + "  · keyguard 锁屏中 = 当前遮罩是否挡住\n"
                         + "  · 设备已锁定      = 必须验证凭据才能进（安全模式下两者会分开）";
                case "dismiss": {
                    Intent it = new Intent(sh.context(), com.seltran.sysui.KeyguardUnlockActivity.class)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    try {
                        sh.context().startActivity(it);
                    } catch (Throwable t) {
                        return "✘ 拉不起解锁页: " + t;
                    }
                    return "✔ 已请求解锁：请在弹出的系统验证页上完成验证。\n"
                         + "  本命令只发请求，结果以系统验证为准；取消解锁不算失败。";
                }
                default:
                    throw new Shell.CmdException("未知子命令: " + sub);
            }
        }
    }

    // ==================================================================
    //  pip — 画中画
    // ==================================================================

    static class CmdPip implements Shell.Command {
        public String name() { return "pip"; }
        public String desc() { return "画中画：进入小窗"; }
        public String usage() {
            return "pip enter [文本]   进入画中画小窗（文本显示在窗里）\n"
                 + "\n"
                 + "权限: 无需任何权限。\n"
                 + "\n"
                 + "怎么接上的: enterPictureInPictureMode 是 Activity 的方法，前提有两条 ——\n"
                 + "  ① manifest 声明 supportsPictureInPicture；② 调用时页面处于 resumed。\n"
                 + "  所以这里起一个专用透明承载页（PipActivity），它只干这一件事，\n"
                 + "  不给任何现有页面加 PiP 能力、不改变它们的行为。\n"
                 + "\n"
                 + "边界（如实说）:\n"
                 + "  · 小窗里显示什么是**承载页自己的内容**，不能把别的应用的画面塞进去；\n"
                 + "    想做视频小窗，得由那个播放页自己进 PiP。\n"
                 + "  · 进不去会如实报错并收掉承载页，不假装成功。\n"
                 + "  · Android 8.0（API 26）起才支持；本 App minSdk 即 26。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            if (!sub.equals("enter")) throw new Shell.CmdException("未知子命令: " + sub);
            StringBuilder sb = new StringBuilder();
            for (int i = 1; i < argv.length; i++) {
                if (sb.length() > 0) sb.append(' ');
                sb.append(argv[i]);
            }
            Intent it = new Intent(sh.context(), com.seltran.sysui.PipActivity.class)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    .putExtra(com.seltran.sysui.PipActivity.EXTRA_TEXT,
                            sb.length() == 0 ? "Seltran" : sb.toString());
            try {
                sh.context().startActivity(it);
            } catch (Throwable t) {
                return "✘ 拉不起画中画承载页: " + t;
            }
            return "✔ 已请求进入画中画。\n"
                 + "  小窗出现与否以窗口为准：进入时机受系统调度，个别 ROM 会拒绝后台进 PiP。\n"
                 + "  从最近任务/小窗关闭后自然退出，不需要手动收。";
        }
    }

    // ==================================================================
    //  alarm — AlarmManager + 系统闹钟
    // ==================================================================

    static class CmdAlarm implements Shell.Command {
        public String name() { return "alarm"; }
        public String desc() { return "下个闹钟 / 建闹钟 / 建计时器"; }
        public String usage() {
            return "alarm next                  下一个闹钟何时响\n"
                 + "alarm add <时> <分> [标签] [skipui]   建闹钟（跳系统闹钟 App）\n"
                 + "alarm timer <分钟> [标签]            建倒计时\n"
                 + "alarm exact                 精确闹钟授权状态 + 一句话结论\n"
                 + "\n"
                 + "权限: add/timer 需 com.android.alarm.permission.SET_ALARM（normal，已声明）。\n"
                 + "      带 skipui 时系统闹钟 App 不弹编辑页，直接建好。\n"
                 + "      next 只读，无需任何权限。\n"
                 + "\n"
                 + "⚠ Android 12+ 必看: SCHEDULE_EXACT_ALARM 是**可撤销**的授权。\n"
                 + "  用户在「闹钟和提醒」里一关，AlarmManager.setExact* 静默退化成不精确，\n"
                 + "  **不抛异常**。所以排精确任务前先跑 alarm exact 确认。\n"
                 + "  这也解释了一类常见误判:「定时没到点响」很多时候不是权限被拒，是被降级。\n"
                 + "\n"
                 + "边界: 系统**没有**「列出全部闹钟」的公开 API（getAlarmClock 只给下一次），\n"
                 + "      所以这里不做假列表。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            AlarmManager am = (AlarmManager) sh.context()
                    .getSystemService(Context.ALARM_SERVICE);
            if (am == null) return "✘ 拿不到 AlarmManager";
            switch (sub) {
                case "exact": {
                    StringBuilder sb = new StringBuilder();
                    boolean okE;
                    if (Build.VERSION.SDK_INT < 31) {
                        okE = true;
                        sb.append(Shell.kv("精确闹钟", "无需授权（API " + Build.VERSION.SDK_INT
                                + " < 31，本机不限制）"));
                    } else {
                        try {
                            okE = am.canScheduleExactAlarms();
                        } catch (Throwable tt) {
                            return "✘ 查不了精确闹钟授权: " + tt;
                        }
                        sb.append(Shell.kv("精确闹钟授权", okE ? "已允许" : "未允许（被撤销或从未开）"));
                    }
                    sb.append(Shell.kv("manifest 声明", "SCHEDULE_EXACT_ALARM 已声明"));
                    sb.append("\n结论: ").append(okE
                            ? "setExact / setExactAndAllowWhileIdle 能按准点触发。\n"
                            : "排精确时间会被系统**静默降级**成不精确 —— 不抛异常、只是晚到。\n"
                              + "  开法: capability open exactalarm\n"
                              + "  或手动: 设置 → 应用 → 特殊权限 → 闹钟和提醒\n");
                    return sb.toString();
                }
                case "next": {
                    AlarmManager.AlarmClockInfo info = am.getNextAlarmClock();
                    if (info == null) return "没有排定的闹钟。";
                    SimpleDateFormat f = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss",
                            Locale.getDefault());
                    return "下一个闹钟: " + f.format(new Date(info.getTriggerTime())) + "\n"
                         + "  距现在还有 " + humanMs(info.getTriggerTime() - System.currentTimeMillis()) + "\n"
                         + "  （只返回最近一个 —— 系统公开 API 就只给这一个）";
                }
                case "add": {
                    int hour = Shell.needInt(argv, 1, usage());
                    int min = Shell.needInt(argv, 2, usage());
                    String label = argv.length > 3 && !argv[3].equals("skipui") ? argv[3] : "Seltran";
                    boolean skipUi = argv.length > 4
                            ? argv[4].equalsIgnoreCase("skipui")
                            : (argv.length > 3 && argv[3].equalsIgnoreCase("skipui"));
                    if (hour < 0 || hour > 23 || min < 0 || min > 59) {
                        throw new Shell.CmdException("时要在 0-23、分要在 0-59");
                    }
                    Intent it = new Intent(AlarmClock.ACTION_SET_ALARM)
                            .putExtra(AlarmClock.EXTRA_HOUR, hour)
                            .putExtra(AlarmClock.EXTRA_MINUTES, min)
                            .putExtra(AlarmClock.EXTRA_MESSAGE, label)
                            .putExtra(AlarmClock.EXTRA_SKIP_UI, skipUi)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    try {
                        sh.context().startActivity(it);
                    } catch (Throwable t) {
                        return "✘ 建不了闹钟: " + t + "\n"
                             + "  （设备可能卸载/停用了系统闹钟 App）";
                    }
                    return "✔ 已请求建闹钟 " + String.format(Locale.ROOT, "%02d:%02d", hour, min)
                         + "  标签「" + label + "」" + (skipUi ? "（不弹编辑页）" : "")
                         + "\n  走的是系统闹钟 App 的标准 Intent，不是私有 API。";
                }
                case "timer": {
                    int min = Shell.needInt(argv, 1, usage());
                    if (min < 1) throw new Shell.CmdException("分钟数至少 1");
                    String label = argv.length > 2 ? argv[2] : "Seltran 计时";
                    Intent it = new Intent(AlarmClock.ACTION_SET_TIMER)
                            .putExtra(AlarmClock.EXTRA_LENGTH, min * 60)
                            .putExtra(AlarmClock.EXTRA_MESSAGE, label)
                            .putExtra(AlarmClock.EXTRA_SKIP_UI, true)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    try {
                        sh.context().startActivity(it);
                    } catch (Throwable t) {
                        return "✘ 建不了计时器: " + t;
                    }
                    return "✔ 已建倒计时 " + min + " 分钟「" + label + "」";
                }
                default:
                    throw new Shell.CmdException("未知子命令: " + sub);
            }
        }

        private static String humanMs(long ms) {
            if (ms < 0) ms = 0;
            long s = ms / 1000;
            long h = s / 3600, m = (s % 3600) / 60, sec = s % 60;
            return h + " 时 " + m + " 分 " + sec + " 秒";
        }
    }

    // ==================================================================
    //  ime — InputMethodManager（输入法列表 / 当前 / 切换）
    // ==================================================================

    static class CmdIme implements Shell.Command {
        public String name() { return "ime"; }
        public String desc() { return "输入法：列表 / 当前 / 切换"; }
        public String usage() {
            return "ime list       已启用的输入法\n"
                 + "ime all        设备上全部输入法\n"
                 + "ime current    当前在用的输入法\n"
                 + "ime set <id>   切换到指定输入法\n"
                 + "\n"
                 + "权限: 读完全开放。\n"
                 + "      **切换**要写 Settings.Secure 的 input_method，需要 WRITE_SECURE_SETTINGS，\n"
                 + "      这是 signature|privileged 档：普通授权拿不到，要走 shelluid exec 通道\n"
                 + "      （返回里会如实说，不会假装写成功）。\n"
                 + "\n"
                 + "注: 旧的「InputMethodManager 切换能力」说的是没有 setCurrentInputMethod，\n"
                 + "      系统本身就只留了 Secure 设置这一条公开路径。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            InputMethodManager imm = (InputMethodManager) sh.context()
                    .getSystemService(Context.INPUT_METHOD_SERVICE);
            if (imm == null) return "✘ 拿不到 InputMethodManager";
            switch (sub) {
                case "list": return render(imm.getEnabledInputMethodList(), "已启用");
                case "all":  return render(imm.getInputMethodList(), "全部");
                case "current": {
                    String cur = Settings.Secure.getString(sh.context().getContentResolver(),
                            Settings.Secure.DEFAULT_INPUT_METHOD);
                    StringBuilder sb = new StringBuilder();
                    sb.append(Shell.kv("当前输入法", cur == null ? "(空)" : cur));
                    String enabled = Settings.Secure.getString(sh.context().getContentResolver(),
                            Settings.Secure.ENABLED_INPUT_METHODS);
                    sb.append(Shell.kv("已启用集合", enabled == null ? "(空)" : enabled));
                    return sb.toString();
                }
                case "set": {
                    String id = Shell.need(argv, 1, usage());
                    try {
                        boolean ok = Settings.Secure.putString(
                                sh.context().getContentResolver(),
                                Settings.Secure.DEFAULT_INPUT_METHOD, id);
                        if (!ok) {
                            return "✘ 系统拒绝写入（返回 false）。\n"
                                 + "  input_method 是 Secure 表项，需要 WRITE_SECURE_SETTINGS。";
                        }
                    } catch (SecurityException se) {
                        return "✘ 没有 WRITE_SECURE_SETTINGS，切换被拒：" + se.getMessage() + "\n"
                             + "  这是 signature|privileged 权限，不是用户能点一下给的。\n"
                             + "  想做成：用 shelluid exec 通道跑\n"
                             + "    settings put secure input_method " + id + "\n"
                             + "  先 shelluid channels 看有没有通道。";
                    }
                    return "✔ 当前输入法已切到 " + id;
                }
                default:
                    throw new Shell.CmdException("未知子命令: " + sub);
            }
        }

        private static String render(List<InputMethodInfo> list, String title) {
            StringBuilder sb = new StringBuilder(title + "输入法 " + list.size() + " 个:\n");
            for (InputMethodInfo imi : list) {
                sb.append("  ").append(Shell.padW(imi.getId(), 52))
                  .append(Shell.padW(imi.getServiceInfo().packageName, 34));
                StringBuilder sbSub = new StringBuilder();
                for (int k = 0; k < imi.getSubtypeCount(); k++) {
                    InputMethodSubtype s = imi.getSubtypeAt(k);
                    if (sbSub.length() > 0) sbSub.append(", ");
                    sbSub.append(s.getMode()).append(':')
                         .append(s.getLocale() == null ? "" : s.getLocale());
                }
                sb.append(sbSub.length() == 0 ? "（无子类型）" : sbSub).append('\n');
            }
            return sb.toString();
        }
    }

    // ==================================================================
    //  sms — SmsManager 发短信
    // ==================================================================

    static class CmdSms implements Shell.Command {
        public String name() { return "sms"; }
        public String desc() { return "发短信 / 算条数 [SEND_SMS]"; }
        public String usage() {
            return "sms send <号码> <内容...>   发一条短信\n"
                 + "sms parts <内容...>        这段内容会被拆成几条计费短信\n"
                 + "\n"
                 + "权限: SEND_SMS(dangerous)。manifest 已声明，仍要用户授权。\n"
                 + "      读短信不用在这里做 —— 跑 content query sms。\n"
                 + "\n"
                 + "计费口径: 一条 = 70 汉字 / 160 ASCII，超了自动拆成多条。\n"
                 + "      拆分结果用 sms parts 先看，别发完了才发现被拆。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            SmsManager sms = smsManager();
            if (sub.equals("parts")) {
                String text = joinFrom(argv, 1);
                ArrayList<String> parts = sms.divideMessage(text);
                return "会被拆成 " + parts.size() + " 条\n"
                     + "  共 " + text.length() + " 字\n"
                     + "  每条: " + parts.size() + " 个分片（按 70 汉字 / 160 ASCII 计）";
            }
            if (sub.equals("send")) {
                String to = Shell.need(argv, 1, usage());
                String text = joinFrom(argv, 2);
                if (text.isEmpty()) throw new Shell.CmdException("内容不能为空");
                if (to.replaceAll("[^0-9+]", "").length() < 5) {
                    throw new Shell.CmdException("号码看着不对: " + to);
                }
                int willParts = sms.divideMessage(text).size();
                try {
                    sms.sendTextMessage(to, null, text, null, null);
                } catch (SecurityException se) {
                    return "✘ 未授权 SEND_SMS，发送被拒：" + se.getMessage() + "\n"
                         + "  manifest 已声明，是用户还没授权 —— 先跑 perm faces 看短信面。";
                } catch (IllegalArgumentException ie) {
                    return "✘ 参数被拒: " + ie.getMessage();
                } catch (Throwable t) {
                    return "✘ 发送失败: " + t;
                }
                return "✔ 已提交发送 → " + to + "（" + willParts + " 条）\n"
                     + "  这里只交出去，不等运营商回执；要查送达去 content query sms 看 type。";
            }
            throw new Shell.CmdException("未知子命令: " + sub);
        }

        private static SmsManager smsManager() {
            // API 22+ 走订阅 id，双卡设备才拿对卡；拿不到就退默认卡。
            try {
                int sub = SubscriptionManager.getDefaultSmsSubscriptionId();
                if (sub != SubscriptionManager.INVALID_SUBSCRIPTION_ID) {
                    return SmsManager.getSmsManagerForSubscriptionId(sub);
                }
            } catch (Throwable ignored) { }
            return SmsManager.getDefault();
        }

        private static String joinFrom(String[] argv, int from) {
            StringBuilder sb = new StringBuilder();
            for (int i = from; i < argv.length; i++) {
                if (sb.length() > 0) sb.append(' ');
                sb.append(argv[i]);
            }
            return sb.toString();
        }
    }

    // ==================================================================
    //  tel — 拨号
    // ==================================================================

    static class CmdTel implements Shell.Command {
        public String name() { return "tel"; }
        public String desc() { return "拨号与电话状态 [CALL_PHONE]"; }
        public String usage() {
            return "tel dial <号码>    打开拨号盘（不用权限）\n"
                 + "tel call <号码>    直接拨出 [CALL_PHONE]\n"
                 + "tel info          SIM/运营商/网络只读\n"
                 + "\n"
                 + "权限: dial 完全开放 —— 只是把号码填进拨号盘，用户还得按绿键。\n"
                 + "      call 是真拨出，要 CALL_PHONE(dangerous)，manifest 已声明。\n"
                 + "\n"
                 + "别混: `telephony` 命令是 ITelephony 那套（开关数据/射频，要 signature），\n"
                 + "      这条 `tel` 管的是「打电话」这件事本身。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            switch (sub) {
                case "dial": {
                    String num = Shell.need(argv, 1, usage());
                    Intent it = new Intent(Intent.ACTION_DIAL, Uri.parse("tel:" + Uri.encode(num)))
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    try {
                        sh.context().startActivity(it);
                    } catch (Throwable t) {
                        return "✘ 打不开拨号盘: " + t;
                    }
                    return "✔ 已把 " + num + " 填进拨号盘（还要用户按拨出）";
                }
                case "call": {
                    String num = Shell.need(argv, 1, usage());
                    Intent it = new Intent(Intent.ACTION_CALL, Uri.parse("tel:" + Uri.encode(num)))
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    try {
                        sh.context().startActivity(it);
                    } catch (SecurityException se) {
                        return "✘ 未授权 CALL_PHONE，拨号被拒：" + se.getMessage() + "\n"
                             + "  先跑 perm faces 看电话面；也可以用 tel dial 让用户自己按。\n"
                             + "  这是 dangerous 权限，不是系统不给。";
                    } catch (Throwable t) {
                        return "✘ 拨号失败: " + t;
                    }
                    return "✔ 正在拨出 " + num;
                }
                case "info": {
                    TelephonyManager tm = (TelephonyManager) sh.context()
                            .getSystemService(Context.TELEPHONY_SERVICE);
                    if (tm == null) return "✘ 拿不到 TelephonyManager";
                    StringBuilder sb = new StringBuilder();
                    sb.append(Shell.kv("SIM 状态", simText(tm.getSimState())));
                    sb.append(Shell.kv("运营商", safe(tm::getSimOperatorName)));
                    sb.append(Shell.kv("运营商 MCC/MNC", safe(tm::getSimOperator)));
                    sb.append(Shell.kv("网络运营商", safe(tm::getNetworkOperatorName)));
                    sb.append(Shell.kv("网络类型", safe(() -> networkName(tm.getNetworkType()))));
                    sb.append(Shell.kv("手机类型", phoneType(tm.getPhoneType())));
                    sb.append(Shell.kv("数据状态", dataText(tm.getDataState())));
                    if (Build.VERSION.SDK_INT >= 33) {
                        try {
                            sb.append(Shell.kv("本机号码",
                                    tm.getLine1Number() == null ? "(拿不到)" : tm.getLine1Number()));
                        } catch (SecurityException se) {
                            sb.append(Shell.kv("本机号码", "需 READ_PHONE_NUMBERS 授权"));
                        }
                    }
                    sb.append("  · 本机号码在 Android 8+ 基本拿不到（运营商不写），不是权限问题。\n");
                    return sb.toString();
                }
                default:
                    throw new Shell.CmdException("未知子命令: " + sub);
            }
        }

        private interface Getter { String get() throws Throwable; }

        private static String safe(Getter g) {
            try {
                String v = g.get();
                return v == null || v.isEmpty() ? "(空)" : v;
            } catch (Throwable t) {
                return "(取不到: " + t.getClass().getSimpleName() + ")";
            }
        }

        /**
         * 网络类型数字 → 名字。
         *
         * 不手抄对照表（抄了就跟 SDK 漂移）：反射 TelephonyManager.NETWORK_TYPE_*
         * 反查，和 appops list / sensor types 同一个纪律 —— 名字的唯一来源是 SDK。
         */
        private static String networkName(int type) {
            for (java.lang.reflect.Field f : TelephonyManager.class.getFields()) {
                if (!f.getName().startsWith("NETWORK_TYPE_")) continue;
                try {
                    if (f.getInt(null) == type) {
                        return f.getName().substring(12) + "(" + type + ")";
                    }
                } catch (Throwable ignored) { }
            }
            return "NETWORK_TYPE_" + type;
        }

        private static String simText(int s) {
            switch (s) {
                case TelephonyManager.SIM_STATE_ABSENT: return "无卡";
                case TelephonyManager.SIM_STATE_READY: return "就绪";
                case TelephonyManager.SIM_STATE_PIN_REQUIRED: return "要 PIN";
                case TelephonyManager.SIM_STATE_PUK_REQUIRED: return "要 PUK";
                case TelephonyManager.SIM_STATE_NETWORK_LOCKED: return "网络锁";
                case TelephonyManager.SIM_STATE_NOT_READY: return "未就绪";
                default: return "state=" + s;
            }
        }

        private static String phoneType(int t) {
            switch (t) {
                case TelephonyManager.PHONE_TYPE_GSM: return "GSM";
                case TelephonyManager.PHONE_TYPE_CDMA: return "CDMA";
                case TelephonyManager.PHONE_TYPE_SIP: return "SIP";
                case TelephonyManager.PHONE_TYPE_NONE: return "无";
                default: return "type=" + t;
            }
        }

        private static String dataText(int s) {
            switch (s) {
                case TelephonyManager.DATA_DISCONNECTED: return "未连接";
                case TelephonyManager.DATA_CONNECTING: return "连接中";
                case TelephonyManager.DATA_CONNECTED: return "已连接";
                case TelephonyManager.DATA_SUSPENDED: return "挂起";
                case TelephonyManager.DATA_DISCONNECTING: return "断开中";
                default: return "state=" + s;
            }
        }
    }

    // ==================================================================
    //  bt — BluetoothAdapter
    // ==================================================================

    static class CmdBt implements Shell.Command {
        public String name() { return "bt"; }
        public String desc() { return "蓝牙：状态 / 已配对设备 / 改名 [BLUETOOTH_CONNECT]"; }
        public String usage() {
            return "bt info        蓝牙开关状态与本机名\n"
                 + "bt devices     已配对设备\n"
                 + "bt name <新名> 改本机蓝牙名\n"
                 + "\n"
                 + "权限: info 读状态基本开放。\n"
                 + "      devices / name 要 BLUETOOTH_CONNECT(dangerous)，manifest 已声明。\n"
                 + "\n"
                 + "边界（如实说）:\n"
                 + "  · 本机蓝牙 MAC 在 Android 8+ 恒为 02:00:00:00:00:00，读不到真值，不是权限问题。\n"
                 + "  · 扫描周边要 BLUETOOTH_SCAN + 位置权限，且要做一整套扫描回调，不在这里。\n"
                 + "  · 开关蓝牙 BluetoothAdapter.enable/disable 在 Android 13+ 已废止且基本无效，\n"
                 + "      所以本命令**不提供**假开关 —— 要开就跳系统设置。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            BluetoothManager bm = (BluetoothManager) sh.context()
                    .getSystemService(Context.BLUETOOTH_SERVICE);
            BluetoothAdapter ad = bm == null ? null : bm.getAdapter();
            if (ad == null) return "✘ 这台设备没有蓝牙（或没有 BLUETOOTH 权限）";
            switch (sub) {
                case "info": {
                    StringBuilder sb = new StringBuilder();
                    sb.append(Shell.kv("是否支持", "是"));
                    sb.append(Shell.kv("开关", stateText(ad.getState())));
                    sb.append(Shell.kv("本机名", safeName(ad)));
                    sb.append(Shell.kv("地址", ad.getAddress()
                            + "  （Android 8+ 固定脱敏值，读不到真地址）"));
                    sb.append(Shell.kv("扫描模式", scanText(ad.getScanMode())));
                    java.time.Duration disc = ad.getDiscoverableTimeout();
                    sb.append(Shell.kv("可发现剩余秒",
                            disc == null || disc.isZero() ? "（不设）" : disc.toSeconds() + "s"));
                    return sb.toString();
                }
                case "devices": {
                    try {
                        Set<BluetoothDevice> set = ad.getBondedDevices();
                        if (set == null || set.isEmpty()) return "（没有已配对设备）";
                        StringBuilder sb = new StringBuilder("已配对 " + set.size() + " 台:\n");
                        for (BluetoothDevice d : set) {
                            sb.append("  ").append(Shell.padW(d.getName() == null ? "(无名)" : d.getName(), 30))
                              .append(Shell.padW(d.getAddress(), 20))
                              .append(bondText(d.getBondState())).append('\n');
                        }
                        return sb.toString();
                    } catch (SecurityException se) {
                        return "✘ 未授权 BLUETOOTH_CONNECT：" + se.getMessage() + "\n"
                             + "  manifest 已声明，是用户还没授权 —— 先跑 perm faces 看蓝牙面。";
                    }
                }
                case "name": {
                    String newName = Shell.need(argv, 1, usage());
                    try {
                        boolean ok = ad.setName(newName);
                        return ok ? "✔ 蓝牙名已改为 " + newName
                                  : "✘ 系统拒绝改名（返回 false）";
                    } catch (SecurityException se) {
                        return "✘ 未授权 BLUETOOTH_CONNECT，改名被拒：" + se.getMessage();
                    }
                }
                default:
                    throw new Shell.CmdException("未知子命令: " + sub);
            }
        }

        private static String safeName(BluetoothAdapter ad) {
            try {
                String n = ad.getName();
                return n == null || n.isEmpty() ? "(空)" : n;
            } catch (SecurityException e) {
                return "(需 BLUETOOTH_CONNECT)";
            }
        }

        private static String stateText(int s) {
            switch (s) {
                case BluetoothAdapter.STATE_OFF: return "关";
                case BluetoothAdapter.STATE_TURNING_ON: return "开…中";
                case BluetoothAdapter.STATE_ON: return "开";
                case BluetoothAdapter.STATE_TURNING_OFF: return "关…中";
                default: return "state=" + s;
            }
        }

        private static String scanText(int s) {
            switch (s) {
                case BluetoothAdapter.SCAN_MODE_NONE: return "不可发现";
                case BluetoothAdapter.SCAN_MODE_CONNECTABLE: return "可连接不可发现";
                case BluetoothAdapter.SCAN_MODE_CONNECTABLE_DISCOVERABLE: return "可发现";
                default: return "mode=" + s;
            }
        }

        private static String bondText(int s) {
            switch (s) {
                case BluetoothDevice.BOND_NONE: return "未配对";
                case BluetoothDevice.BOND_BONDING: return "配对中";
                case BluetoothDevice.BOND_BONDED: return "已配对";
                default: return "bond=" + s;
            }
        }
    }

    // ==================================================================
    //  mic — AudioRecord 录音
    // ==================================================================

    static class CmdMic implements Shell.Command {
        public String name() { return "mic"; }
        public String desc() { return "录音与输入设备 [RECORD_AUDIO]"; }
        public String usage() {
            return "mic devices            列出音频输入设备\n"
                 + "mic record <秒> [文件名]   录 WAV 到应用私有目录\n"
                 + "\n"
                 + "权限: RECORD_AUDIO(dangerous)，manifest 已声明。\n"
                 + "      Android 12+ 另有传感器隐私开关（mic 总开关），关了会录到静音。\n"
                 + "\n"
                 + "输出: 16kHz / 单声道 / 16bit PCM 的 WAV，默认 mic-<时间戳>.wav\n"
                 + "      路径写在返回里，要存子目录用 shelluid exec mv。\n"
                 + "\n"
                 + "为什么是 WAV 不是 MP3: 编码要 MediaCodec 整套管线，WAV 只是给 PCM 套个头，\n"
                 + "      零依赖、任何播放器都能开。要压缩另说。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            if (sub.equals("devices")) {
                AudioManager am = (AudioManager) sh.context()
                        .getSystemService(Context.AUDIO_SERVICE);
                if (am == null) return "✘ 拿不到 AudioManager";
                android.media.AudioDeviceInfo[] ins =
                        am.getDevices(AudioManager.GET_DEVICES_INPUTS);
                StringBuilder sb = new StringBuilder("输入设备 " + ins.length + " 个:\n");
                for (android.media.AudioDeviceInfo d : ins) {
                    sb.append("  ").append(Shell.padW(String.valueOf(d.getId()), 4))
                      .append(Shell.padW(d.getProductName().toString(), 26))
                      .append(Shell.padW(String.valueOf(d.getType()), 6))
                      .append(d.isSource() ? "src" : "").append('\n');
                }
                return sb.toString();
            }
            if (sub.equals("record")) {
                int secs = Shell.needInt(argv, 1, usage());
                if (secs < 1 || secs > 60) {
                    throw new Shell.CmdException("秒数要在 1~60 之间（长录要前台服务，不在这里）");
                }
                String name = argv.length > 2 ? argv[2] : null;
                return record(sh, secs, name);
            }
            throw new Shell.CmdException("未知子命令: " + sub);
        }

        private static String record(Shell sh, int secs, String name) {
            int sampleRate = 16000;
            int channel = AudioFormat.CHANNEL_IN_MONO;
            int format = AudioFormat.ENCODING_PCM_16BIT;
            int minBuf = AudioRecord.getMinBufferSize(sampleRate, channel, format);
            if (minBuf <= 0) return "✘ 这台设备不支持 16kHz 单声道录音";

            AudioRecord rec;
            try {
                rec = new AudioRecord(MediaRecorder.AudioSource.MIC, sampleRate,
                        channel, format, Math.max(minBuf, sampleRate));
            } catch (SecurityException se) {
                return "✘ 未授权 RECORD_AUDIO：" + se.getMessage() + "\n"
                     + "  manifest 已声明，是用户还没授权 —— 先跑 perm faces 看麦克风面。";
            } catch (Throwable t) {
                return "✘ 建不了 AudioRecord: " + t;
            }
            if (rec.getState() != AudioRecord.STATE_INITIALIZED) {
                rec.release();
                return "✘ AudioRecord 初始化失败（state=" + rec.getState() + "）\n"
                     + "  常见原因：麦克风被别的 App 占用，或系统隐私开关把麦克风关了。";
            }

            long total = (long) sampleRate * secs;
            byte[] buf = new byte[Math.max(minBuf, 2048)];
            java.io.ByteArrayOutputStream pcm = new java.io.ByteArrayOutputStream();
            try {
                rec.startRecording();
                long got = 0;
                long deadline = SystemClock.elapsedRealtime() + secs * 1000L + 800;
                while (got < total && SystemClock.elapsedRealtime() < deadline) {
                    int n = rec.read(buf, 0, buf.length);
                    if (n <= 0) break;
                    pcm.write(buf, 0, n);
                    got += n / 2;   // 16bit → 采样点数
                }
                rec.stop();
            } catch (Throwable t) {
                rec.release();
                return "✘ 录音中断: " + t;
            } finally {
                rec.release();
            }

            byte[] data = pcm.toByteArray();
            File dir = new File(sh.context().getFilesDir(), "mic");
            if (!dir.exists() && !dir.mkdirs()) return "✘ 建不了目录 " + dir;
            String fileName = name != null && !name.isEmpty()
                    ? (name.endsWith(".wav") ? name : name + ".wav")
                    : "mic-" + System.currentTimeMillis() + ".wav";
            File out = new File(dir, fileName);
            try (FileOutputStream fos = new FileOutputStream(out)) {
                fos.write(wavHeader(data.length, sampleRate, 1, 16));
                fos.write(data);
            } catch (IOException e) {
                return "✘ 写文件失败: " + e;
            }
            double dur = data.length / 2.0 / sampleRate;
            return "✔ 录了 " + String.format(Locale.ROOT, "%.1f", dur) + " 秒\n"
                 + "  文件: " + out.getAbsolutePath() + "\n"
                 + "  大小: " + (data.length + 44) + " 字节（16kHz/单声道/16bit WAV）\n"
                 + "  要移到别的目录: shelluid exec cp '" + out.getAbsolutePath() + "' <目标>";
        }

        /** WAV 头：PCM 44 字节标准头。 */
        private static byte[] wavHeader(int dataLen, int rate, int channels, int bits) {
            int byteRate = rate * channels * bits / 8;
            int blockAlign = channels * bits / 8;
            byte[] h = new byte[44];
            put(h, 0, "RIFF");
            putInt(h, 4, 36 + dataLen);
            put(h, 8, "WAVE");
            put(h, 12, "fmt ");
            putInt(h, 16, 16);
            putShort(h, 20, (short) 1);
            putShort(h, 22, (short) channels);
            putInt(h, 24, rate);
            putInt(h, 28, byteRate);
            putShort(h, 32, (short) blockAlign);
            putShort(h, 34, (short) bits);
            put(h, 36, "data");
            putInt(h, 40, dataLen);
            return h;
        }

        private static void put(byte[] b, int off, String s) {
            for (int i = 0; i < s.length(); i++) b[off + i] = (byte) s.charAt(i);
        }

        private static void putInt(byte[] b, int off, int v) {
            b[off] = (byte) v;
            b[off + 1] = (byte) (v >> 8);
            b[off + 2] = (byte) (v >> 16);
            b[off + 3] = (byte) (v >> 24);
        }

        private static void putShort(byte[] b, int off, short v) {
            b[off] = (byte) v;
            b[off + 1] = (byte) (v >> 8);
        }
    }

    // ==================================================================
    //  overlay — TYPE_APPLICATION_OVERLAY 悬浮窗
    // ==================================================================

    /**
     * 悬浮窗看门狗：命令只负责加/删视图，视图本体放静态里，
     * 否则下一条 overlay 命令拿不到上次那个 view，只能重复叠加。
     */
    private static TextView sOverlayView;

    static class CmdOverlay implements Shell.Command {
        public String name() { return "overlay"; }
        public String desc() { return "悬浮窗：显示/隐藏 [SYSTEM_ALERT_WINDOW]"; }
        public String usage() {
            return "overlay show <文本>    在所有应用上方显示一行\n"
                 + "overlay hide          收掉\n"
                 + "overlay status        当前有没有挂着\n"
                 + "\n"
                 + "权限: SYSTEM_ALERT_WINDOW —— 这是 **appop 类**，不是普通运行时权限。\n"
                 + "      判定用 appops check SYSTEM_ALERT_WINDOW，checkSelfPermission 不作数；\n"
                 + "      manifest 已声明，但要在设置里点「显示在其他应用上层」。\n"
                 + "\n"
                 + "注: 这条补的就是「无 TYPE_APPLICATION_OVERLAY」那个缺口。\n"
                 + "      想画复杂 UI 就自己接 WindowManager.addView，本命令给的是最小可用样本。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            WindowManager wm = (WindowManager) sh.context()
                    .getSystemService(Context.WINDOW_SERVICE);
            if (wm == null) return "✘ 拿不到 WindowManager";
            switch (sub) {
                case "status":
                    return "悬浮窗: " + (sOverlayView == null ? "未挂" : "挂着");
                case "hide": {
                    if (sOverlayView == null) return "本来就没挂。";
                    try {
                        wm.removeView(sOverlayView);
                    } catch (Throwable ignored) { }
                    sOverlayView = null;
                    return "✔ 已收掉";
                }
                case "show": {
                    StringBuilder sb = new StringBuilder();
                    for (int i = 1; i < argv.length; i++) {
                        if (sb.length() > 0) sb.append(' ');
                        sb.append(argv[i]);
                    }
                    String text = sb.toString();
                    if (text.isEmpty()) throw new Shell.CmdException("文本不能为空");
                    if (sOverlayView != null) {
                        try {
                            wm.removeView(sOverlayView);
                        } catch (Throwable ignored) { }
                        sOverlayView = null;
                    }
                    float d = sh.context().getResources().getDisplayMetrics().density;
                    TextView tv = new TextView(sh.context());
                    tv.setText(text);
                    tv.setTextColor(Color.WHITE);
                    tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
                    tv.setPadding((int) (14 * d), (int) (10 * d), (int) (14 * d), (int) (10 * d));
                    tv.setBackgroundColor(0xE617191C);
                    WindowManager.LayoutParams lp = new WindowManager.LayoutParams(
                            WindowManager.LayoutParams.WRAP_CONTENT,
                            WindowManager.LayoutParams.WRAP_CONTENT,
                            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
                            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE
                                    | WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL,
                            PixelFormat.TRANSLUCENT);
                    lp.gravity = Gravity.TOP | Gravity.CENTER_HORIZONTAL;
                    lp.y = (int) (72 * d);
                    try {
                        wm.addView(tv, lp);
                    } catch (WindowManager.BadTokenException e) {
                        return "✘ 系统不让加悬浮窗：" + e.getMessage() + "\n"
                             + "  这是 appop 项，不是普通权限 —— 跑 appops check SYSTEM_ALERT_WINDOW。\n"
                             + "  模式不是「允许」就去设置 › 应用 › 特殊权限 › 显示在其他应用上层 打开。";
                    } catch (Throwable t) {
                        return "✘ 加不上悬浮窗: " + t;
                    }
                    sOverlayView = tv;
                    return "✔ 已挂上（overlay hide 收掉）";
                }
                default:
                    throw new Shell.CmdException("未知子命令: " + sub);
            }
        }
    }
}
