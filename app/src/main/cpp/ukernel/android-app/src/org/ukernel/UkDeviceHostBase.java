package org.ukernel;

/**
 * UkDeviceHostBase — 设备真回调注册面 (phase20)。
 *
 * app 层子类实现 typed 方法 (Android 真实现见 UkAndroidDeviceHost:
 * AudioRecord/LocationManager/WifiManager/TelephonyManager/AudioTrack/
 * BiometricPrompt), 经 UkBridge.registerDeviceHost(this) 注册后,
 * native 以单方法 deviceCall(String) 线协议回调本类分发:
 *   permission\t<perm>            -> "1"/"0"
 *     perm: 0=mic 1=location 2=wifi_scan 3=phone_state 4=biometric
 *   mic\t<frames>\t<rate>\t<ch>   -> s16le PCM hex 或 "ERR <errno>"
 *   location                      -> "lat lon acc timeMs provider"
 *   wifi_scan                     -> 每行 ssid\tbssid\trssi\tfreq\tconn\tip4
 *   wifi_info                     -> 同上单行
 *   audio\t<rate>\t<ch>\t<hex>    -> 已写帧数
 *   mobile                        -> carrier\tmccMnc\tsim\tdbm\tdata\troaming\ttype
 *   fingerprint\t<challenge>      -> "<UK_FP_* code> <token>"
 * 失败一律返回 "ERR <errno>" (确定性), 不伪造真机数据; native 侧
 * 异常/空响应/解析失败同样确定性 -EIO。真机未验证不宣称真机成功。
 * GPL-3.0-or-later 同 Seltran。
 */
public abstract class UkDeviceHostBase {

    /** 运行时权限判定: perm 编号见类注释。 */
    public abstract boolean permission(int perm);

    /** 真麦克风读 PCM; 返回帧数, 失败返回负 errno。 */
    public abstract int micRead(short[] pcm, int frames, int rate, int channels);

    /** 真定位: {lat, lon, accuracyM, timeMs, provider} 或 null。 */
    public abstract double[] locationGet();

    /** 真 WiFi 扫描行 (tab 分隔, 见类注释) 或 null。 */
    public abstract String[] wifiScan();

    /** 真 WiFi 连接信息单行或 null。 */
    public abstract String wifiInfo();

    /** 真声音播放; 返回帧数, 失败返回负 errno。 */
    public abstract int audioWrite(short[] pcm, int frames, int rate, int channels);

    /** 真移动网络单行 (tab 分隔) 或 null。 */
    public abstract String mobileGet();

    /**
     * 真指纹认证 (同步形态, 子类以 latch 等待 BiometricPrompt 回调)。
     * 返回 UK_FP_* (0 成功 1 失败 2 取消 3 锁定 4 未录入),
     * 成功时 tokenOut[0] 写令牌。
     */
    public abstract int fingerprintAuthenticate(long challenge, long[] tokenOut);

    /** native 线协议入口 (勿改签名: native 按名+签名查找)。 */
    public final String deviceCall(String request) {
        try {
            String[] f = request.split("\t", -1);
            switch (f[0]) {
                case "permission":
                    return permission(Integer.parseInt(f[1])) ? "1" : "0";
                case "mic": {
                    int frames = Integer.parseInt(f[1]);
                    int rate = Integer.parseInt(f[2]);
                    int ch = Integer.parseInt(f[3]);
                    short[] pcm = new short[frames * ch];
                    int n = micRead(pcm, frames, rate, ch);
                    if (n < 0) return "ERR " + (-n);
                    return toHex(pcm, n * ch);
                }
                case "location": {
                    double[] loc = locationGet();
                    if (loc == null || loc.length < 5) return "ERR 19";
                    return loc[0] + " " + loc[1] + " " + loc[2] + " "
                            + (long) loc[3] + " " + (int) loc[4];
                }
                case "wifi_scan": {
                    String[] rows = wifiScan();
                    if (rows == null) return "ERR 19";
                    return String.join("\n", rows);
                }
                case "wifi_info": {
                    String row = wifiInfo();
                    return row == null ? "ERR 19" : row;
                }
                case "audio": {
                    int rate = Integer.parseInt(f[1]);
                    int ch = Integer.parseInt(f[2]);
                    short[] pcm = fromHex(f[3]);
                    int n = audioWrite(pcm, pcm.length / ch, rate, ch);
                    return n < 0 ? "ERR " + (-n) : Integer.toString(n);
                }
                case "mobile": {
                    String row = mobileGet();
                    return row == null ? "ERR 19" : row;
                }
                case "fingerprint": {
                    long[] tok = new long[1];
                    int code = fingerprintAuthenticate(
                            Long.parseLong(f[1]), tok);
                    return code + " " + tok[0];
                }
                default:
                    return "ERR 22";
            }
        } catch (Exception e) {
            return "ERR 5";
        }
    }

    private static String toHex(short[] pcm, int samples) {
        StringBuilder sb = new StringBuilder(samples * 4);
        for (int i = 0; i < samples; i++) {
            int v = pcm[i] & 0xffff;
            sb.append(String.format("%02x%02x", v & 0xff, (v >> 8) & 0xff));
        }
        return sb.toString();
    }

    private static short[] fromHex(String hex) {
        short[] pcm = new short[hex.length() / 4];
        for (int i = 0; i < pcm.length; i++) {
            int lo = Integer.parseInt(hex.substring(4 * i, 4 * i + 2), 16);
            int hi = Integer.parseInt(hex.substring(4 * i + 2, 4 * i + 4), 16);
            pcm[i] = (short) (lo | (hi << 8));
        }
        return pcm;
    }
}
