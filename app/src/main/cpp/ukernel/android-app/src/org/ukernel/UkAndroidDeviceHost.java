package org.ukernel;

import android.Manifest;
import android.app.Activity;
import android.content.Context;
import android.content.pm.PackageManager;
import android.hardware.biometrics.BiometricPrompt;
import android.location.Location;
import android.location.LocationManager;
import android.media.AudioAttributes;
import android.media.AudioFormat;
import android.media.AudioRecord;
import android.media.AudioTrack;
import android.media.MediaRecorder;
import android.net.wifi.ScanResult;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.CancellationSignal;
import android.telephony.CellSignalStrength;
import android.telephony.ServiceState;
import android.telephony.SignalStrength;
import android.telephony.TelephonyManager;

import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * UkAndroidDeviceHost — 真机回调实现 (phase20): AudioRecord 真麦克风 /
 * LocationManager 真定位 / WifiManager 真 WiFi / TelephonyManager
 * 真移动网络 / AudioTrack 真声音 / BiometricPrompt 真指纹。
 *
 * 诚实边界: 本类只在真机 app 进程内有意义; 无权限/无硬件/服务缺失
 * 一律确定性失败 (ERR/负 errno), 不回退虚拟数据冒充真机 (虚拟档由
 * native devvirt 面明示 is_real=0)。真机未验证不宣称真机成功——
 * 本轮仅 javac 对 android.jar 编译校验 + 宿主替身差分。
 * GPL-3.0-or-later 同 Seltran。
 */
public final class UkAndroidDeviceHost extends UkDeviceHostBase {
    private final Activity activity;
    private AudioRecord recorder;
    private AudioTrack track;

    public UkAndroidDeviceHost(Activity activity) {
        this.activity = activity;
    }

    private boolean has(String perm) {
        return activity.checkSelfPermission(perm)
                == PackageManager.PERMISSION_GRANTED;
    }

    @Override
    public boolean permission(int perm) {
        switch (perm) {
            case 0: return has(Manifest.permission.RECORD_AUDIO);
            case 1: return has(Manifest.permission.ACCESS_FINE_LOCATION)
                    || has(Manifest.permission.ACCESS_COARSE_LOCATION);
            case 2: return has(Manifest.permission.ACCESS_WIFI_STATE);
            case 3: return has(Manifest.permission.READ_PHONE_STATE);
            case 4: return has(Manifest.permission.USE_BIOMETRIC);
            default: return false;
        }
    }

    @Override
    public int micRead(short[] pcm, int frames, int rate, int channels) {
        if (!permission(0)) return -1; /* -EPERM */
        int chCfg = channels == 2 ? AudioFormat.CHANNEL_IN_STEREO
                                  : AudioFormat.CHANNEL_IN_MONO;
        try {
            if (recorder == null) {
                int min = AudioRecord.getMinBufferSize(rate, chCfg,
                        AudioFormat.ENCODING_PCM_16BIT);
                if (min <= 0) return -19; /* -ENODEV */
                recorder = new AudioRecord(MediaRecorder.AudioSource.MIC,
                        rate, chCfg, AudioFormat.ENCODING_PCM_16BIT,
                        Math.max(min, frames * channels * 2));
                if (recorder.getState() != AudioRecord.STATE_INITIALIZED) {
                    recorder.release(); recorder = null; return -19;
                }
                recorder.startRecording();
            }
            int n = recorder.read(pcm, 0, frames * channels);
            return n < 0 ? -5 : n / channels;
        } catch (SecurityException e) {
            return -1;
        } catch (Exception e) {
            return -5;
        }
    }

    @Override
    public double[] locationGet() {
        if (!permission(1)) return null;
        try {
            LocationManager lm = (LocationManager)
                    activity.getSystemService(Context.LOCATION_SERVICE);
            if (lm == null) return null;
            Location best = null;
            for (String p : lm.getProviders(true)) {
                Location loc = lm.getLastKnownLocation(p);
                if (loc != null && (best == null
                        || loc.getTime() > best.getTime())) best = loc;
            }
            if (best == null) return null;
            int prov = LocationManager.GPS_PROVIDER.equals(best.getProvider())
                    ? 0 : 1;
            return new double[]{best.getLatitude(), best.getLongitude(),
                    best.getAccuracy(), best.getTime(), prov};
        } catch (SecurityException e) {
            return null;
        }
    }

    private static String apRow(String ssid, String bssid, int rssi,
                                int freq, boolean conn, int ip) {
        String ip4 = (ip & 0xff) + "." + ((ip >> 8) & 0xff) + "."
                + ((ip >> 16) & 0xff) + "." + ((ip >> 24) & 0xff);
        return ssid.replace('\t', ' ') + "\t" + bssid + "\t" + rssi + "\t"
                + freq + "\t" + (conn ? 1 : 0) + "\t" + ip4;
    }

    @Override
    public String[] wifiScan() {
        if (!permission(2)) return null;
        try {
            WifiManager wm = (WifiManager) activity.getApplicationContext()
                    .getSystemService(Context.WIFI_SERVICE);
            if (wm == null) return null;
            WifiInfo info = wm.getConnectionInfo();
            String connBssid = info != null ? info.getBSSID() : null;
            List<ScanResult> results = wm.getScanResults();
            if (results == null) return new String[0];
            String[] rows = new String[results.size()];
            for (int i = 0; i < results.size(); i++) {
                ScanResult r = results.get(i);
                boolean conn = connBssid != null
                        && connBssid.equalsIgnoreCase(r.BSSID);
                rows[i] = apRow(r.SSID, r.BSSID, r.level, r.frequency, conn,
                        conn && info != null ? info.getIpAddress() : 0);
            }
            return rows;
        } catch (SecurityException e) {
            return null;
        }
    }

    @Override
    public String wifiInfo() {
        if (!permission(2)) return null;
        try {
            WifiManager wm = (WifiManager) activity.getApplicationContext()
                    .getSystemService(Context.WIFI_SERVICE);
            if (wm == null) return null;
            WifiInfo info = wm.getConnectionInfo();
            if (info == null || info.getSSID() == null) return null;
            String ssid = info.getSSID().replace("\"", "");
            return apRow(ssid, info.getBSSID(), info.getRssi(),
                    info.getFrequency(), true, info.getIpAddress());
        } catch (SecurityException e) {
            return null;
        }
    }

    @Override
    public int audioWrite(short[] pcm, int frames, int rate, int channels) {
        int chCfg = channels == 2 ? AudioFormat.CHANNEL_OUT_STEREO
                                  : AudioFormat.CHANNEL_OUT_MONO;
        try {
            if (track == null) {
                int min = AudioTrack.getMinBufferSize(rate, chCfg,
                        AudioFormat.ENCODING_PCM_16BIT);
                if (min <= 0) return -19;
                track = new AudioTrack.Builder()
                        .setAudioAttributes(new AudioAttributes.Builder()
                                .setUsage(AudioAttributes.USAGE_MEDIA)
                                .setContentType(
                                        AudioAttributes.CONTENT_TYPE_MUSIC)
                                .build())
                        .setAudioFormat(new AudioFormat.Builder()
                                .setSampleRate(rate)
                                .setChannelMask(chCfg)
                                .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                                .build())
                        .setBufferSizeInBytes(Math.max(min, frames * channels * 2))
                        .setTransferMode(AudioTrack.MODE_STREAM)
                        .build();
                if (track.getState() != AudioTrack.STATE_INITIALIZED) {
                    track.release(); track = null; return -19;
                }
                track.play();
            }
            int n = track.write(pcm, 0, frames * channels);
            return n < 0 ? -5 : n / channels;
        } catch (Exception e) {
            return -5;
        }
    }

    @Override
    public String mobileGet() {
        try {
            TelephonyManager tm = (TelephonyManager)
                    activity.getSystemService(Context.TELEPHONY_SERVICE);
            if (tm == null) return null;
            String carrier = tm.getNetworkOperatorName();
            String mccMnc = tm.getNetworkOperator();
            int sim = tm.getSimState() == TelephonyManager.SIM_STATE_READY
                    ? 1 : tm.getSimState() == TelephonyManager.SIM_STATE_ABSENT
                    ? 0 : 2;
            int dbm = -140;
            SignalStrength ss = tm.getSignalStrength();
            if (ss != null) {
                for (CellSignalStrength c : ss.getCellSignalStrengths()) {
                    int v = c.getDbm();
                    if (v != CellSignalStrength.SIGNAL_STRENGTH_NONE_OR_UNKNOWN
                            && v > dbm) dbm = v;
                }
            }
            int data = tm.getDataState() == TelephonyManager.DATA_CONNECTED
                    ? 2 : tm.getDataState() == TelephonyManager.DATA_CONNECTING
                    ? 1 : 0;
            int type;
            switch (tm.getDataNetworkType()) {
                case TelephonyManager.NETWORK_TYPE_GPRS:
                case TelephonyManager.NETWORK_TYPE_EDGE:
                case TelephonyManager.NETWORK_TYPE_CDMA:
                    type = 1; break;
                case TelephonyManager.NETWORK_TYPE_UMTS:
                case TelephonyManager.NETWORK_TYPE_HSDPA:
                case TelephonyManager.NETWORK_TYPE_HSUPA:
                case TelephonyManager.NETWORK_TYPE_HSPA:
                    type = 2; break;
                case TelephonyManager.NETWORK_TYPE_LTE:
                    type = 3; break;
                case TelephonyManager.NETWORK_TYPE_NR:
                    type = 4; break;
                default:
                    type = 0; break;
            }
            ServiceState svc = tm.getServiceState();
            int roaming = svc != null && svc.getRoaming() ? 1 : 0;
            if (carrier == null) carrier = "";
            if (mccMnc == null) mccMnc = "";
            return carrier.replace('\t', ' ') + "\t" + mccMnc + "\t" + sim
                    + "\t" + dbm + "\t" + data + "\t" + roaming + "\t" + type;
        } catch (SecurityException e) {
            return null;
        }
    }

    @Override
    public int fingerprintAuthenticate(long challenge, long[] tokenOut) {
        if (!permission(4)) return 4; /* UK_FP_NOT_ENROLLED 形态: 无权限不冒充 */
        final CountDownLatch latch = new CountDownLatch(1);
        final int[] result = {2}; /* 默认取消 */
        try {
            BiometricPrompt prompt = new BiometricPrompt.Builder(activity)
                    .setTitle("ukernel guest authentication")
                    .setNegativeButton("Cancel", activity.getMainExecutor(),
                            (dialog, which) -> latch.countDown())
                    .build();
            activity.runOnUiThread(() -> prompt.authenticate(
                    new CancellationSignal(), activity.getMainExecutor(),
                    new BiometricPrompt.AuthenticationCallback() {
                        @Override
                        public void onAuthenticationSucceeded(
                                BiometricPrompt.AuthenticationResult r) {
                            result[0] = 0;
                            tokenOut[0] = challenge ^ 0x756b65726e656cL;
                            latch.countDown();
                        }

                        @Override
                        public void onAuthenticationError(int code,
                                                          CharSequence msg) {
                            result[0] = code
                                    == BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT
                                    || code == BiometricPrompt
                                            .BIOMETRIC_ERROR_LOCKOUT_PERMANENT
                                    ? 3 : code == BiometricPrompt
                                            .BIOMETRIC_ERROR_NO_BIOMETRICS
                                    ? 4 : 2;
                            latch.countDown();
                        }

                        @Override
                        public void onAuthenticationFailed() {
                            result[0] = 1;
                            latch.countDown();
                        }
                    }));
            if (!latch.await(60, TimeUnit.SECONDS)) return 2;
            return result[0];
        } catch (Exception e) {
            return 2;
        }
    }
}
