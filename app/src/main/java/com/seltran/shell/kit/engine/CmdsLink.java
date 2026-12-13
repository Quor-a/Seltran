package com.seltran.shell.kit.engine;

import android.Manifest;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.location.Location;
import android.location.LocationManager;
import android.net.ConnectivityManager;
import android.net.DhcpInfo;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.TrafficStats;
import android.net.wifi.ScanResult;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.nfc.NfcAdapter;
import android.os.Build;
import android.provider.Settings;

import java.net.InetAddress;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 连通性接入面 —— WLAN / 定位 / NFC / 流量。
 *
 * ── 为什么单独一组 ──
 *
 * 原来的 `net` 命令只覆盖 `ConnectivityManager`（链路、能力、状态），**整条 WLAN 栈没接**：
 * 拿不到 SSID、扫不到热点、看不到 DHCP 租约。而 `WifiManager` 一直是 public 类，
 * `WifiInfo` / `ScanResult` / `DhcpInfo` 也全在 public 层 —— 这又是「接入面没接」，
 * 不是 Android 不给。
 *
 * 定位同理：`LocationManager` 从 API 1 就有，manifest 里 ACCESS_FINE_LOCATION 早就声明，
 * 但 45 个能力面里连「位置」这一面都没有（这是表本身的盲区，面表不动，命令照接）。
 *
 * ── 纪律 ──
 *
 * · 只用 public API，能编译过才算接上（`getTorchMode` 那种 @hide 一律不碰）。
 * · 拿不到就如实说**为什么**（定位总开关没开 / 权限没授 / 系统从 10 起不让普通 App 改开关），
 *   绝不返回空列表让调用方自己猜。
 * · 高版本才有的方法一律 `Build.VERSION.SDK_INT` 保护，minSdk 是 26。
 */
public final class CmdsLink {

    private CmdsLink() { }

    public static void register(Shell sh) {
        sh.register(new CmdWifi());
        sh.register(new CmdLoc());
        sh.register(new CmdNfc());
        sh.register(new CmdTraffic());
    }

    // ==================================================================
    //  小工具
    // ==================================================================

    /** DHCP / WifiInfo 的 IPv4 是 int 里的小端字节序，不是普通整数 */
    private static String intToIp(int ip) {
        if (ip == 0) return "0.0.0.0（未分配）";
        return (ip & 0xFF) + "." + ((ip >> 8) & 0xFF) + "."
             + ((ip >> 16) & 0xFF) + "." + ((ip >>> 24) & 0xFF);
    }

    /** WifiInfo.getSSID() 带双引号，未连接时是 <unknown ssid> */
    private static String unquote(String s) {
        if (s == null) return "（null）";
        if (s.length() >= 2 && s.startsWith("\"") && s.endsWith("\"")) {
            return s.substring(1, s.length() - 1);
        }
        return s;
    }

    private static String bandOf(int mhz) {
        if (mhz <= 0) return "未知";
        if (mhz < 2500) return "2.4GHz";
        if (mhz < 5925) return "5GHz";
        if (mhz <= 7125) return "6GHz";
        return "未知(" + mhz + "MHz)";
    }

    /**
     * Wi-Fi 标准名。
     * 名字的唯一来源是 SDK 常量 —— 反射反查，不手抄对照表（抄了必跟 SDK 漂移）。
     */
    private static String stdOf(int std) {
        if (Build.VERSION.SDK_INT < 30) return "（本机 API " + Build.VERSION.SDK_INT + "，读不到标准）";
        try {
            for (java.lang.reflect.Field f : WifiInfo.class.getFields()) {
                if (!f.getName().startsWith("WIFI_STANDARD_")) continue;
                if (f.getInt(null) == std) return f.getName().substring(14) + "(" + std + ")";
            }
        } catch (Throwable ignored) { }
        return "WIFI_STANDARD_" + std;
    }

    private static String wlanState(int s) {
        switch (s) {
            case WifiManager.WIFI_STATE_DISABLED:  return "已关闭";
            case WifiManager.WIFI_STATE_DISABLING: return "正在关闭";
            case WifiManager.WIFI_STATE_ENABLED:   return "已开启";
            case WifiManager.WIFI_STATE_ENABLING:  return "正在开启";
            default: return "未知(" + s + ")";
        }
    }

    private static boolean granted(Context c, String perm) {
        try {
            return c.checkSelfPermission(perm) == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable t) {
            return false;
        }
    }

    private static String fmtBytes(long b) {
        if (b < 0) return "不支持（UNSUPPORTED）";
        if (b < 1024) return b + " B";
        double v = b;
        String[] u = {"KB", "MB", "GB", "TB"};
        int i = -1;
        while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
        return String.format(Locale.ROOT, "%.2f %s", v, u[i]);
    }

    private static WifiManager wm(Shell sh) {
        return (WifiManager) sh.context().getApplicationContext()
                .getSystemService(Context.WIFI_SERVICE);
    }

    private static LocationManager lm(Shell sh) {
        return (LocationManager) sh.context().getSystemService(Context.LOCATION_SERVICE);
    }

    /** 定位总开关。API 28 起才有 isLocationEnabled，26/27 用 provider 探测兜底。 */
    private static boolean locationSwitchOn(LocationManager m) {
        if (m == null) return false;
        if (Build.VERSION.SDK_INT >= 28) {
            try {
                return m.isLocationEnabled();
            } catch (Throwable ignored) { }
        }
        try {
            return m.isProviderEnabled(LocationManager.GPS_PROVIDER)
                || m.isProviderEnabled(LocationManager.NETWORK_PROVIDER);
        } catch (Throwable t) {
            return false;
        }
    }

    // ==================================================================
    //  wifi — WLAN 状态 / 连接 / 扫描 / IP / 链路
    // ==================================================================

    static class CmdWifi implements Shell.Command {
        public String name() { return "wifi"; }
        public String desc() { return "WLAN 状态 / 连接信息 / 热点扫描 / IP / 链路"; }
        public String usage() {
            return "wifi state                WLAN 开关、扫描总开关、定位总开关、权限自检\n"
                 + "wifi info                 当前连接的 SSID / BSSID / 信号 / 速率 / 频段 / IP\n"
                 + "wifi scan [条数]          扫描周边热点（按信号降序，默认 20）\n"
                 + "wifi ip                   DHCP 给的 IP / 网关 / 掩码 / DNS / 租约\n"
                 + "wifi link                 活动链路：接口名 / MTU / 地址 / DNS / 路由 / 带宽\n"
                 + "wifi set on|off           开关 WLAN（Android 10+ 普通 App 会被拒，见下）\n"
                 + "\n"
                 + "权限: state/info/link 需 ACCESS_WIFI_STATE（normal，已声明）。\n"
                 + "      scan 需 ACCESS_FINE_LOCATION 或 NEARBY_WIFI_DEVICES，\n"
                 + "      **且系统定位总开关必须开着** —— 这是 Android 10+ 的硬限制，\n"
                 + "      开关一关，扫出来就是空表，跟权限无关。\n"
                 + "      set 需 CHANGE_WIFI_STATE，但 Android 10 起 setWifiEnabled 对普通\n"
                 + "      App 直接返回 false（不抛异常）—— 系统行为变了，不是权限没给。\n"
                 + "      真要开关走 shelluid 通道：shelluid exec svc wifi enable/disable。\n"
                 + "\n"
                 + "边界: 不列「已保存网络」—— getConfiguredNetworks 在 Android 10+ 对\n"
                 + "      非系统 App 返回空表，列了就是假数据，所以不做。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            WifiManager m = wm(sh);
            if (m == null) return "✘ 拿不到 WifiManager（设备可能没有 WLAN）";
            switch (sub) {
                case "state":  return state(m, sh);
                case "info":   return info(m);
                case "scan":   return scan(m, sh, argv);
                case "ip":     return dhcp(m, true);
                case "dhcp":   return dhcp(m, false);
                case "link":   return link(sh);
                case "set":    return set(m, argv);
                default:
                    throw new Shell.CmdException("未知子命令: " + sub + "\n" + usage());
            }
        }

        private String state(WifiManager m, Shell sh) {
            StringBuilder sb = new StringBuilder();
            sb.append(Shell.kv("WLAN 开关", wlanState(m.getWifiState())));
            sb.append(Shell.kv("isWifiEnabled", m.isWifiEnabled()));
            sb.append(Shell.kv("扫描总开关", m.isScanAlwaysAvailable()
                    ? "允许（WLAN 关着也能扫）" : "关闭"));
            LocationManager l = lm(sh);
            boolean locOn = locationSwitchOn(l);
            sb.append(Shell.kv("定位总开关", locOn ? "开"
                    : "关  ← wifi scan 会拿到空表"));
            sb.append(Shell.kv("FINE 定位权限", granted(sh.context(), Manifest.permission.ACCESS_FINE_LOCATION)
                    ? "已授" : "未授"));
            boolean nearby = false;
            if (Build.VERSION.SDK_INT >= 33) {
                nearby = granted(sh.context(), "android.permission.NEARBY_WIFI_DEVICES");
            }
            sb.append(Shell.kv("NEARBY_WIFI_DEVICES", Build.VERSION.SDK_INT < 33
                    ? "（API " + Build.VERSION.SDK_INT + " 不需要）"
                    : (nearby ? "已授" : "未授")));
            sb.append(Shell.kv("扫描可行性",
                    (locOn && (granted(sh.context(), Manifest.permission.ACCESS_FINE_LOCATION) || nearby))
                            ? "✔ 可以扫" : "✘ 扫了也是空（缺上面标出来的那一项）"));
            return sb.toString();
        }

        private String info(WifiManager m) {
            WifiInfo i = m.getConnectionInfo();
            if (i == null) return "✘ 拿不到 WifiInfo";
            StringBuilder sb = new StringBuilder();
            int rssi = i.getRssi();
            int lvl = WifiManager.calculateSignalLevel(rssi, 5);
            sb.append(Shell.kv("SSID", unquote(i.getSSID())));
            sb.append(Shell.kv("BSSID", i.getBSSID()));
            sb.append(Shell.kv("networkId", i.getNetworkId() < 0
                    ? i.getNetworkId() + "（-1 = 未连接）" : String.valueOf(i.getNetworkId())));
            sb.append(Shell.kv("信号", rssi + " dBm  →  " + lvl + "/4 格"));
            sb.append(Shell.kv("频率", i.getFrequency() + " MHz  →  " + bandOf(i.getFrequency())));
            sb.append(Shell.kv("链路速率", i.getLinkSpeed() + " Mbps"));
            if (Build.VERSION.SDK_INT >= 30) {
                sb.append(Shell.kv("最大 TX 速率", i.getMaxSupportedTxLinkSpeedMbps() + " Mbps"));
                sb.append(Shell.kv("Wi-Fi 标准", stdOf(i.getWifiStandard())));
            }
            sb.append(Shell.kv("本机 IP", intToIp(i.getIpAddress())));
            sb.append(Shell.kv("隐藏 SSID", i.getHiddenSSID()));
            sb.append(Shell.kv("MAC", i.getMacAddress()
                    + "（Android 6+ 返回 02:00:00:00:00:00 或随机值，真实 MAC 读不到）"));
            if (i.getNetworkId() < 0) {
                sb.append("\n注意: networkId = -1 说明当前**没连上** WLAN，上面多是占位值。\n");
            }
            return sb.toString();
        }

        private String scan(WifiManager m, Shell sh, String[] argv) {
            int limit = argv.length > 1 ? Shell.needInt(argv, 1, usage()) : 20;
            if (limit <= 0) limit = 20;

            // 预检：把「为什么扫不到」在扫之前说清楚，而不是返回空表让人猜
            LocationManager l = lm(sh);
            if (!locationSwitchOn(l)) {
                return "✘ 系统定位总开关是关着的。\n"
                     + "  Android 10+ 起 wifi scan 强制要求定位开关开启（防位置推断），\n"
                     + "  否则 getScanResults 返回空列表。\n"
                     + "  开法: intent start android.settings.LOCATION_SOURCE_SETTINGS\n"
                     + "  或者 loc open";
            }
            boolean fine = granted(sh.context(), Manifest.permission.ACCESS_FINE_LOCATION);
            boolean nearby = Build.VERSION.SDK_INT >= 33
                    && granted(sh.context(), "android.permission.NEARBY_WIFI_DEVICES");
            if (!fine && !nearby) {
                return "✘ 缺权限: ACCESS_FINE_LOCATION"
                     + (Build.VERSION.SDK_INT >= 33 ? " 或 NEARBY_WIFI_DEVICES" : "")
                     + "\n  （manifest 里已声明，是运行时还没授权 —— 去系统设置给本 App 定位权限）";
            }
            if (!m.isWifiEnabled() && !m.isScanAlwaysAvailable()) {
                return "✘ WLAN 关着且「扫描总开关」也关着，扫不了。\n"
                     + "  wifi set on 试一下（Android 10+ 可能被拒），或 shelluid exec svc wifi enable";
            }

            boolean started;
            try {
                started = m.startScan();
            } catch (SecurityException se) {
                return "✘ startScan 被拒（SecurityException）: " + se.getMessage();
            }
            if (!started) {
                return "✘ 系统拒绝了本次扫描请求。\n"
                     + "  常见原因：Android 9+ 限频（2 分钟内最多 4 次前台扫描），\n"
                     + "  或 WLAN 正处于切换状态。等 30 秒再试。";
            }

            List<ScanResult> rs;
            try {
                rs = m.getScanResults();
            } catch (SecurityException se) {
                return "✘ getScanResults 被拒（SecurityException）: " + se.getMessage();
            }
            if (rs == null || rs.isEmpty()) {
                return "扫描已提交，但当前结果表是空的。\n"
                     + "  普通 App 只能看到自己触发的缓存结果，等 1-2 秒重试即可。\n"
                     + "  若一直为空，检查「定位总开关」和权限（wifi state 会告诉你）。";
            }

            List<ScanResult> list = new ArrayList<>(rs);
            Collections.sort(list, new Comparator<ScanResult>() {
                public int compare(ScanResult a, ScanResult b) {
                    return b.level - a.level;
                }
            });
            int n = Math.min(limit, list.size());
            StringBuilder sb = new StringBuilder("扫到 " + list.size() + " 个热点"
                    + (list.size() > n ? "，按信号列前 " + n + " 个" : "") + ":\n");
            sb.append(String.format(Locale.ROOT, "%-3s %-24s %-18s %6s %5s %-9s %s%n",
                    "#", "SSID", "BSSID", "dBm", "格", "频段", "加密"));
            for (int k = 0; k < n; k++) {
                ScanResult r = list.get(k);
                String ssid = unquote(r.SSID);
                if (ssid.isEmpty()) ssid = "（隐藏）";
                if (ssid.length() > 24) ssid = ssid.substring(0, 24);
                String caps = r.capabilities == null ? "" : r.capabilities;
                sb.append(String.format(Locale.ROOT, "%-3d %-24s %-18s %6d %5d %-9s %s%n",
                        k + 1, ssid, r.BSSID, r.level,
                        WifiManager.calculateSignalLevel(r.level, 5),
                        bandOf(r.frequency), securityOf(caps)));
            }
            sb.append("\nlevel 是 dBm，越接近 0 越强；-50 强，-70 中，-90 弱。\n");
            return sb.toString();
        }

        /** 从 capabilities 里认出加密方式（这是字符串，不是枚举） */
        private String securityOf(String caps) {
            if (caps == null || caps.isEmpty()) return "开放";
            if (caps.contains("WPA3")) return "WPA3";
            if (caps.contains("SAE")) return "WPA3-SAE";
            if (caps.contains("RSN")) return "WPA2";
            if (caps.contains("WPA")) return "WPA";
            if (caps.contains("WEP")) return "WEP";
            return "未知";
        }

        private String dhcp(WifiManager m, boolean friendly) {
            DhcpInfo d;
            try {
                d = m.getDhcpInfo();
            } catch (Throwable t) {
                return "✘ 读不到 DHCP 信息: " + t;
            }
            if (d == null) return "✘ 拿不到 DhcpInfo（WLAN 未连接时就是 null）";
            StringBuilder sb = new StringBuilder();
            sb.append(Shell.kv("IP 地址", intToIp(d.ipAddress)));
            sb.append(Shell.kv("网关", intToIp(d.gateway)));
            sb.append(Shell.kv("子网掩码", intToIp(d.netmask)));
            sb.append(Shell.kv("DNS 1", intToIp(d.dns1)));
            sb.append(Shell.kv("DNS 2", intToIp(d.dns2)));
            sb.append(Shell.kv("DHCP 服务器", intToIp(d.serverAddress)));
            sb.append(Shell.kv("租约", d.leaseDuration > 0
                    ? d.leaseDuration + " 秒（约 " + (d.leaseDuration / 3600) + " 小时）"
                    : d.leaseDuration + "（由服务器给，0 表示未提供）"));
            if (!friendly) {
                sb.append("\n原始值（小端 int，供对账）:\n");
                sb.append(Shell.kv("  ipAddress", d.ipAddress));
                sb.append(Shell.kv("  gateway", d.gateway));
                sb.append(Shell.kv("  netmask", d.netmask));
                sb.append(Shell.kv("  dns1", d.dns1));
            }
            return sb.toString();
        }

        private String link(Shell sh) {
            ConnectivityManager cm = (ConnectivityManager) sh.context()
                    .getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) return "✘ 拿不到 ConnectivityManager";
            Network net = cm.getActiveNetwork();
            if (net == null) return "当前没有活动网络。";
            LinkProperties lp = cm.getLinkProperties(net);
            NetworkCapabilities nc = cm.getNetworkCapabilities(net);
            StringBuilder sb = new StringBuilder();
            if (nc != null) {
                sb.append(Shell.kv("传输类型", transportsOf(nc)));
                sb.append(Shell.kv("下行带宽", nc.getLinkDownstreamBandwidthKbps() + " kbps"));
                sb.append(Shell.kv("上行带宽", nc.getLinkUpstreamBandwidthKbps() + " kbps"));
                sb.append(Shell.kv("按流量计费", cm.isActiveNetworkMetered() ? "是（移动网络）" : "否"));
            }
            if (lp == null) {
                sb.append("✘ 拿不到 LinkProperties（缺 ACCESS_NETWORK_STATE？）\n");
                return sb.toString();
            }
            sb.append(Shell.kv("接口名", lp.getInterfaceName()));
            sb.append(Shell.kv("MTU", lp.getMtu()));
            sb.append(Shell.kv("域名后缀", lp.getDomains()));
            List<LinkAddress> las = lp.getLinkAddresses();
            if (las != null) {
                for (LinkAddress la : las) {
                    sb.append(Shell.kv("  地址", la.getAddress() + "/" + la.getPrefixLength()));
                }
            }
            List<InetAddress> dns = lp.getDnsServers();
            if (dns != null) {
                for (InetAddress a : dns) {
                    sb.append(Shell.kv("  DNS", a.getHostAddress()));
                }
            }
            sb.append(Shell.kv("路由条数", lp.getRoutes() == null ? 0 : lp.getRoutes().size()));
            return sb.toString();
        }

        private String transportsOf(NetworkCapabilities nc) {
            StringBuilder b = new StringBuilder();
            int[] ts = {NetworkCapabilities.TRANSPORT_WIFI, NetworkCapabilities.TRANSPORT_CELLULAR,
                        NetworkCapabilities.TRANSPORT_ETHERNET, NetworkCapabilities.TRANSPORT_VPN,
                        NetworkCapabilities.TRANSPORT_BLUETOOTH, NetworkCapabilities.TRANSPORT_USB};
            String[] nm = {"WLAN", "蜂窝", "以太网", "VPN", "蓝牙", "USB"};
            for (int k = 0; k < ts.length; k++) {
                if (nc.hasTransport(ts[k])) {
                    if (b.length() > 0) b.append(" + ");
                    b.append(nm[k]);
                }
            }
            return b.length() == 0 ? "（未识别）" : b.toString();
        }

        private String set(WifiManager m, String[] argv) {
            String want = Shell.need(argv, 1, usage());
            boolean on = want.equalsIgnoreCase("on") || want.equals("1") || want.equalsIgnoreCase("true");
            if (!on && !want.equalsIgnoreCase("off") && !want.equals("0") && !want.equalsIgnoreCase("false")) {
                throw new Shell.CmdException("参数只能是 on / off，收到: " + want);
            }
            boolean ok;
            try {
                ok = m.setWifiEnabled(on);
            } catch (SecurityException se) {
                return "✘ setWifiEnabled 抛 SecurityException: " + se.getMessage()
                     + "\n  走 shelluid 通道: shelluid exec svc wifi " + (on ? "enable" : "disable");
            }
            if (!ok) {
                return "✘ setWifiEnabled 返回 false —— 请求没被接受。\n"
                     + "  这不是权限报错：Android 10（Q）起系统把普通 App 改 WLAN 开关\n"
                     + "  改成「静默返回 false」，连异常都不抛，目的是防后台偷开无线。\n"
                     + "  真开关走 shelluid 通道: shelluid exec svc wifi " + (on ? "enable" : "disable");
            }
            return "✔ WLAN → " + (on ? "开" : "关");
        }
    }

    // ==================================================================
    //  loc — 定位开关 / provider / 最后已知位置
    // ==================================================================

    static class CmdLoc implements Shell.Command {
        public String name() { return "loc"; }
        public String desc() { return "定位总开关 / provider 状态 / 最后一次已知位置"; }
        public String usage() {
            return "loc status             定位总开关 + 有无定位权限\n"
                 + "loc providers          列出全部 provider 与实际启用状态\n"
                 + "loc last [provider]    最后一次**已知**位置（可能是几小时前的缓存）\n"
                 + "loc open               跳系统「位置信息」设置页\n"
                 + "\n"
                 + "权限: ACCESS_COARSE_LOCATION 或 ACCESS_FINE_LOCATION（已声明，dangerous 需授权）。\n"
                 + "\n"
                 + "重要: getLastKnownLocation 返回的是**缓存**，不是实时定位。\n"
                 + "      看详情里的「采到时间」判断它有多新。要实时得挂 requestLocationUpdates\n"
                 + "      持续监听 —— 一次命令调用拿不到，所以本命令不做，也不假装做。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            LocationManager m = lm(sh);
            if (m == null) return "✘ 拿不到 LocationManager";
            switch (sub) {
                case "status": {
                    StringBuilder sb = new StringBuilder();
                    boolean on = locationSwitchOn(m);
                    sb.append(Shell.kv("定位总开关", on ? "开" : "关"));
                    sb.append(Shell.kv("FINE 权限", granted(sh.context(), Manifest.permission.ACCESS_FINE_LOCATION)
                            ? "已授" : "未授"));
                    sb.append(Shell.kv("COARSE 权限", granted(sh.context(), Manifest.permission.ACCESS_COARSE_LOCATION)
                            ? "已授" : "未授"));
                    sb.append(Shell.kv("后台定位", Build.VERSION.SDK_INT >= 29
                            ? (granted(sh.context(), Manifest.permission.ACCESS_BACKGROUND_LOCATION) ? "已授" : "未授")
                            : "（API " + Build.VERSION.SDK_INT + " 无单独后台权限）"));
                    sb.append(Shell.kv("能否取位置",
                            (on && (granted(sh.context(), Manifest.permission.ACCESS_FINE_LOCATION)
                                    || granted(sh.context(), Manifest.permission.ACCESS_COARSE_LOCATION)))
                                    ? "✔ 可以" : "✘ 不行（缺上面标出来的项）"));
                    return sb.toString();
                }
                case "providers": {
                    List<String> all;
                    try {
                        all = m.getAllProviders();
                    } catch (Throwable t) {
                        return "✘ 列不出 provider: " + t;
                    }
                    if (all == null || all.isEmpty()) return "设备没有报告任何定位 provider。";
                    StringBuilder sb = new StringBuilder("共 " + all.size() + " 个 provider:\n");
                    for (String p : all) {
                        boolean en;
                        try {
                            en = m.isProviderEnabled(p);
                        } catch (Throwable t) {
                            en = false;
                        }
                        sb.append(Shell.kv("  " + p, en ? "启用" : "停用"));
                    }
                    sb.append("\n注意: gps / network / passive / fused 是常见四种；\n"
                            + "      passive 只被动接收别人的定位结果，自己不会主动定位。\n");
                    return sb.toString();
                }
                case "last": {
                    String prov = argv.length > 1 ? argv[1] : null;
                    if (prov == null) {
                        try {
                            prov = m.getBestProvider(new android.location.Criteria(), true);
                        } catch (Throwable t) {
                            prov = null;
                        }
                    }
                    if (prov == null) return "✘ 没有可用的 provider（定位总开关关着？loc status 看看）";
                    Location l;
                    try {
                        l = m.getLastKnownLocation(prov);
                    } catch (SecurityException se) {
                        return "✘ 缺定位权限，读不了最后已知位置: " + se.getMessage()
                             + "\n  manifest 已声明，是运行时没授权 —— loc status 会告诉你缺哪个。";
                    } catch (Throwable t) {
                        return "✘ 读位置失败: " + t;
                    }
                    if (l == null) {
                        return "provider「" + prov + "」没有缓存位置。\n"
                             + "  说明这台设备自开机以来还没在这个 provider 上定过位。\n"
                             + "  （这是正常结果，不是权限问题）";
                    }
                    SimpleDateFormat f = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault());
                    long ageMs = System.currentTimeMillis() - l.getTime();
                    StringBuilder sb = new StringBuilder();
                    sb.append(Shell.kv("provider", l.getProvider()));
                    sb.append(Shell.kv("纬度", String.format(Locale.ROOT, "%.6f", l.getLatitude())));
                    sb.append(Shell.kv("经度", String.format(Locale.ROOT, "%.6f", l.getLongitude())));
                    sb.append(Shell.kv("精度", l.hasAccuracy()
                            ? String.format(Locale.ROOT, "±%.1f 米", l.getAccuracy()) : "未提供"));
                    sb.append(Shell.kv("海拔", l.hasAltitude()
                            ? String.format(Locale.ROOT, "%.1f 米", l.getAltitude()) : "未提供"));
                    sb.append(Shell.kv("速度", l.hasSpeed()
                            ? String.format(Locale.ROOT, "%.2f m/s", l.getSpeed()) : "未提供"));
                    sb.append(Shell.kv("采到时间", f.format(new Date(l.getTime()))));
                    sb.append(Shell.kv("距今", ageMs < 0 ? "（时间在未来？时钟不对）"
                            : (ageMs / 1000) + " 秒前"));
                    sb.append("\n这是**缓存**位置。超过几分钟就别当实时用。\n");
                    return sb.toString();
                }
                case "open": {
                    Intent it = new Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    try {
                        sh.context().startActivity(it);
                    } catch (Throwable t) {
                        return "✘ 跳设置页失败: " + t;
                    }
                    return "✔ 已打开系统「位置信息」设置页";
                }
                default:
                    throw new Shell.CmdException("未知子命令: " + sub + "\n" + usage());
            }
        }
    }

    // ==================================================================
    //  nfc — NFC 状态
    // ==================================================================

    static class CmdNfc implements Shell.Command {
        public String name() { return "nfc"; }
        public String desc() { return "NFC 硬件状态与开关"; }
        public String usage() {
            return "nfc status             NFC 硬件有无 / 开关 / 安全 NFC\n"
                 + "nfc open               跳系统 NFC 设置页\n"
                 + "\n"
                 + "权限: NFC（normal，已声明）。\n"
                 + "边界: 不做读写标签 —— 那要前台 Activity + enableReaderMode 的持续回调，\n"
                 + "      一次命令调用拿不到结果，所以不接（要读标签得写成一个带界面的插件）。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            NfcAdapter a = NfcAdapter.getDefaultAdapter(sh.context());
            switch (sub) {
                case "status": {
                    StringBuilder sb = new StringBuilder();
                    if (a == null) {
                        sb.append(Shell.kv("NFC 硬件", "没有（getDefaultAdapter 返回 null）"));
                        sb.append("\n两种情况：设备真没 NFC，或者 manifest 没声明 <uses-feature android:name=\"android.hardware.nfc\">。\n");
                        return sb.toString();
                    }
                    sb.append(Shell.kv("NFC 硬件", "有"));
                    sb.append(Shell.kv("NFC 开关", a.isEnabled() ? "开" : "关"));
                    if (Build.VERSION.SDK_INT >= 29) {
                        try {
                            sb.append(Shell.kv("安全 NFC", a.isSecureNfcEnabled() ? "开" : "关"));
                        } catch (Throwable t) {
                            sb.append(Shell.kv("安全 NFC", "读不到（" + t.getClass().getSimpleName() + "）"));
                        }
                    }
                    sb.append(Shell.kv("本机 NFC 权限", granted(sh.context(), Manifest.permission.NFC) ? "已授" : "未授"));
                    return sb.toString();
                }
                case "open": {
                    Intent it = new Intent(Settings.ACTION_NFC_SETTINGS)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    try {
                        sh.context().startActivity(it);
                    } catch (Throwable t) {
                        return "✘ 跳 NFC 设置页失败: " + t;
                    }
                    return "✔ 已打开系统 NFC 设置页";
                }
                default:
                    throw new Shell.CmdException("未知子命令: " + sub + "\n" + usage());
            }
        }
    }

    // ==================================================================
    //  traffic — 流量统计（TrafficStats，零权限）
    // ==================================================================

    static class CmdTraffic implements Shell.Command {
        public String name() { return "traffic"; }
        public String desc() { return "开机以来流量统计（TrafficStats，无需任何权限）"; }
        public String usage() {
            return "traffic total            全部网络累计收发（自开机）\n"
                 + "traffic mobile           移动数据累计收发\n"
                 + "traffic uid <uid>        指定 uid 的收发\n"
                 + "traffic top [条数]       按 uid 排流量前 N（默认 12）\n"
                 + "\n"
                 + "权限: 无 —— TrafficStats 是公开静态 API，普通 App 直接可用。\n"
                 + "      这正是「以为要权限其实不用」的典型，所以单独接一条。\n"
                 + "\n"
                 + "边界: 统计口径是**自本次开机以来**的累计，不是按月账单。\n"
                 + "      按 App 的精确历史账单要 NetworkStatsManager + PACKAGE_USAGE_STATS，\n"
                 + "      那套要用户单独授权 AppOps，本命令不混进来（要的话走 usage 命令）。";
        }

        public String exec(String[] argv, Shell sh) {
            String sub = Shell.need(argv, 0, usage());
            switch (sub) {
                case "total": {
                    long rx = TrafficStats.getTotalRxBytes();
                    long tx = TrafficStats.getTotalTxBytes();
                    StringBuilder sb = new StringBuilder();
                    sb.append(Shell.kv("接收", fmtBytes(rx)));
                    sb.append(Shell.kv("发送", fmtBytes(tx)));
                    sb.append(Shell.kv("合计", fmtBytes(rx + tx)));
                    sb.append(Shell.kv("收包数", TrafficStats.getTotalRxPackets()));
                    sb.append(Shell.kv("发包数", TrafficStats.getTotalTxPackets()));
                    sb.append("\n口径: 自本次开机以来的累计（TrafficStats 的定义）。\n");
                    return sb.toString();
                }
                case "mobile": {
                    long rx = TrafficStats.getMobileRxBytes();
                    long tx = TrafficStats.getMobileTxBytes();
                    StringBuilder sb = new StringBuilder();
                    sb.append(Shell.kv("移动数据接收", fmtBytes(rx)));
                    sb.append(Shell.kv("移动数据发送", fmtBytes(tx)));
                    sb.append(Shell.kv("合计", fmtBytes(rx + tx)));
                    if (rx < 0 || tx < 0) {
                        sb.append("\n注意: 返回 UNSUPPORTED —— 该设备/该计数没有被系统统计。\n");
                    }
                    return sb.toString();
                }
                case "uid": {
                    int uid = Shell.needInt(argv, 1, usage());
                    long rx = TrafficStats.getUidRxBytes(uid);
                    long tx = TrafficStats.getUidTxBytes(uid);
                    StringBuilder sb = new StringBuilder();
                    sb.append(Shell.kv("uid", uid));
                    sb.append(Shell.kv("接收", fmtBytes(rx)));
                    sb.append(Shell.kv("发送", fmtBytes(tx)));
                    if (rx < 0 || tx < 0) {
                        sb.append("\n注意: UNSUPPORTED(-1) 表示系统没统计这个 uid 的流量，\n"
                                + "      或者该 uid 不存在。\n");
                    }
                    return sb.toString();
                }
                case "top": {
                    int limit = argv.length > 1 ? Shell.needInt(argv, 1, usage()) : 12;
                    return top(sh, limit);
                }
                default:
                    throw new Shell.CmdException("未知子命令: " + sub + "\n" + usage());
            }
        }

        private String top(Shell sh, int limit) {
            PackageManager pm = sh.context().getPackageManager();
            List<ApplicationInfo> apps;
            try {
                apps = pm.getInstalledApplications(0);
            } catch (Throwable t) {
                return "✘ 列不出已装应用: " + t;
            }
            // 同一 uid 可能有多个包（共享 uid / 多开的），按 uid 聚一次就够
            Map<Integer, String> uidName = new LinkedHashMap<>();
            for (ApplicationInfo ai : apps) {
                if (ai == null) continue;
                if (!uidName.containsKey(ai.uid)) uidName.put(ai.uid, ai.packageName);
            }
            final Map<Integer, Long> total = new LinkedHashMap<>();
            for (Integer uid : uidName.keySet()) {
                long rx = TrafficStats.getUidRxBytes(uid);
                long tx = TrafficStats.getUidTxBytes(uid);
                if (rx < 0) rx = 0;
                if (tx < 0) tx = 0;
                long sum = rx + tx;
                if (sum > 0) total.put(uid, sum);
            }
            if (total.isEmpty()) {
                return "所有已装应用的 uid 流量都是 0（或系统不统计）。\n"
                     + "  刚开机 / 流量统计被 ROM 禁用时会这样。";
            }
            List<Map.Entry<Integer, Long>> es = new ArrayList<>(total.entrySet());
            Collections.sort(es, new Comparator<Map.Entry<Integer, Long>>() {
                public int compare(Map.Entry<Integer, Long> a, Map.Entry<Integer, Long> b) {
                    return Long.compare(b.getValue(), a.getValue());
                }
            });
            int n = Math.min(limit, es.size());
            StringBuilder sb = new StringBuilder("按流量前 " + n + "（共 " + es.size() + " 个有流量的 uid）:\n");
            sb.append(String.format(Locale.ROOT, "%-4s %-40s %-12s %-12s %s%n",
                    "#", "包名", "接收", "发送", "合计"));
            for (int k = 0; k < n; k++) {
                Map.Entry<Integer, Long> e = es.get(k);
                int uid = e.getKey();
                long rx = TrafficStats.getUidRxBytes(uid);
                long tx = TrafficStats.getUidTxBytes(uid);
                String pkg = uidName.get(uid);
                if (pkg == null) pkg = "uid " + uid;
                sb.append(String.format(Locale.ROOT, "%-4d %-40s %-12s %-12s %s%n",
                        k + 1, pkg, fmtBytes(rx), fmtBytes(tx), fmtBytes(e.getValue())));
            }
            sb.append("\n口径: 自本次开机以来的累计。系统 uid（1000/1001/…）不会出现在这里，\n"
                    + "      这里只统计已安装应用的 uid。\n");
            return sb.toString();
        }
    }
}
