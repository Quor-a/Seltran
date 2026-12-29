package org.ukernel;

import android.Manifest;
import android.app.Activity;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.res.AssetManager;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

/**
 * TerminalActivity — 安卓层 Linux 终端入口 (第六阶段 C: APK 真构建落地)。
 *
 * 一轮会话形态: 输入框脚本 -> UkBridge.terminal(PTY + uksh) -> 输出区
 * 显示 JSON 原文 (含 output 的 echo 与提示符, 长按可选复制)。
 * 首启把 APK assets/rootfs 与 assets/policies 解包到 filesDir
 * (marker 文件防重复; 解包失败如实显示错误, 不假装就绪)。
 * 双通道入口: 三个通道按钮 解释模拟(chan=0) / 机器码直调(chan=1) /
 * 自动(chan=2, 默认)。机器码直调在 app 进程受 SELinux execmem
 * neverallow 限制, 预计执行前回落解释模拟, JSON 的
 * chan_used/chan_reason 如实报告; 真机未验证, 不宣称直调成功。
 */
public final class TerminalActivity extends Activity {
    private static final String[] CHAN_LABELS = {
        "chan=interp(0)", "chan=native(1)", "chan=auto(2)"
    };

    private EditText input;
    private TextView output;
    private TextView status;
    private final Button[] chanButtons = new Button[3];
    private int chan = 2;
    private boolean assetsReady;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // phase21: identity seed app 持久化 (重启同身份; 工厂重置轮换
        // seed 并回写)。seed 只派生虚拟串号, 宿主真串号永不进入。
        // phase20: 注册设备真回调宿主 (麦克风/定位/WiFi/移动/声音/指纹);
        // 注册失败如实留在 deviceVirt caps 的 host_registered=false,
        // 不假装真机面就绪。
        try {
            UkBridge.deviceVirt("init", Long.toString(dvSeed(false)));
            UkBridge.registerDeviceHost(new UkAndroidDeviceHost(this));
        } catch (Throwable ignored) {
            // native 库未加载等: 终端面仍可用, 设备面保持虚拟档明示
        }
        requestDevicePermissions();
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);

        status = new TextView(this);
        status.setTextIsSelectable(true);
        root.addView(status);

        LinearLayout chanRow = new LinearLayout(this);
        chanRow.setOrientation(LinearLayout.HORIZONTAL);
        for (int i = 0; i < 3; i++) {
            final int c = i;
            chanButtons[i] = new Button(this);
            chanButtons[i].setText(CHAN_LABELS[i]);
            chanButtons[i].setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    chan = c;
                    refreshChanButtons();
                }
            });
            chanRow.addView(chanButtons[i]);
        }
        root.addView(chanRow);
        refreshChanButtons();

        input = new EditText(this);
        input.setText("echo hello-term\nuname -m\nexit\n");
        input.setMinLines(3);
        root.addView(input);

        LinearLayout runRow = new LinearLayout(this);
        runRow.setOrientation(LinearLayout.HORIZONTAL);
        Button run = new Button(this);
        run.setText("Run");
        run.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runSession();
            }
        });
        runRow.addView(run);
        // phase23: FINDING 逐实例快照宿主导出面 (只登记不拒绝,
        // allow-only; 输出区长按可选复制整段 JSON)
        Button finding = new Button(this);
        finding.setText("FINDING");
        finding.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showFinding();
            }
        });
        runRow.addView(finding);
        // phase21: 工厂重置轮换 identity seed (持久化回写, 重启不回旧身份)
        Button dvReset = new Button(this);
        dvReset.setText("DV RESET");
        dvReset.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                String json = UkBridge.deviceVirt(
                        "init", Long.toString(dvSeed(true)));
                output.setText(json);
                status.setText("device identity rotated (virtual serial); "
                               + "real_device_verified=false");
            }
        });
        runRow.addView(dvReset);
        root.addView(runRow);

        output = new TextView(this);
        output.setTextIsSelectable(true);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(output);
        root.addView(scroll);

        setContentView(root);

        try {
            unpackAssets();
            assetsReady = true;
            status.setText("ukernel terminal (arm64-v8a) assets ready; "
                           + CHAN_LABELS[chan]);
        } catch (IOException e) {
            assetsReady = false;
            status.setText("assets unpack FAILED: " + e);
            output.setText("rootfs/policies 解包失败, 会话未就绪: " + e);
        }
    }

    /** identity seed: 持久化于 SharedPreferences; rotate=true 生成新
     *  seed 回写 (工厂重置)。seed=0 时 native 回默认身份, 故保证非零。 */
    private long dvSeed(boolean rotate) {
        SharedPreferences sp = getSharedPreferences("ukernel-dv",
                                                    MODE_PRIVATE);
        long seed = sp.getLong("identity_seed", 0L);
        if (rotate || seed == 0L) {
            seed = new SecureRandom().nextLong();
            if (seed == 0L) seed = 1L;
            sp.edit().putLong("identity_seed", seed).apply();
        }
        return seed;
    }

    /** phase21 运行时权限请求流: 只请求未授予的危险权限 (麦克风/
     *  精确位置/电话状态; WiFi 扫描靠位置权限, 指纹 USE_BIOMETRIC
     *  为普通权限)。拒绝不回退虚拟冒充真机, native 真档 -EPERM。 */
    private void requestDevicePermissions() {
        String[] want = {
            Manifest.permission.RECORD_AUDIO,
            Manifest.permission.ACCESS_FINE_LOCATION,
            Manifest.permission.READ_PHONE_STATE,
        };
        List<String> missing = new ArrayList<String>();
        for (String perm : want) {
            if (checkSelfPermission(perm)
                    != PackageManager.PERMISSION_GRANTED) {
                missing.add(perm);
            }
        }
        if (!missing.isEmpty()) {
            requestPermissions(missing.toArray(new String[0]), 21);
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode,
                                           String[] permissions,
                                           int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions,
                                         grantResults);
        if (requestCode != 21 || status == null) return;
        int granted = 0;
        for (int r : grantResults) {
            if (r == PackageManager.PERMISSION_GRANTED) granted++;
        }
        status.setText("device permissions granted " + granted + "/"
                       + grantResults.length
                       + " (denied faces stay -EPERM, not virtual-faked)");
    }

    private void refreshChanButtons() {
        for (int i = 0; i < 3; i++) {
            chanButtons[i].setEnabled(i != chan);
        }
        if (assetsReady) {
            status.setText("ukernel terminal (arm64-v8a) assets ready; "
                           + CHAN_LABELS[chan]);
        }
    }

    /** assets/rootfs -> filesDir/rootfs, assets/policies -> filesDir/policies。 */
    private void unpackAssets() throws IOException {
        File marker = new File(getFilesDir(), ".assets-unpacked-v6");
        File uksh = new File(getFilesDir(), "rootfs/bin/uksh");
        if (marker.isFile() && uksh.isFile()) {
            return;
        }
        copyAssetTree(getAssets(), "rootfs", new File(getFilesDir(), "rootfs"));
        copyAssetTree(getAssets(), "policies",
                      new File(getFilesDir(), "policies"));
        if (!uksh.isFile()) {
            throw new IOException("rootfs/bin/uksh missing after unpack");
        }
        FileOutputStream m = new FileOutputStream(marker);
        try {
            m.write('6');
        } finally {
            m.close();
        }
    }

    private void copyAssetTree(AssetManager am, String assetPath, File dst)
            throws IOException {
        String[] children = am.list(assetPath);
        if (children != null && children.length > 0) {
            if (!dst.isDirectory() && !dst.mkdirs()) {
                throw new IOException("mkdir failed: " + dst);
            }
            for (String child : children) {
                copyAssetTree(am, assetPath + "/" + child,
                              new File(dst, child));
            }
            return;
        }
        File parent = dst.getParentFile();
        if (parent != null && !parent.isDirectory() && !parent.mkdirs()) {
            throw new IOException("mkdir failed: " + parent);
        }
        InputStream in = am.open(assetPath);
        try {
            OutputStream out = new FileOutputStream(dst);
            try {
                byte[] buf = new byte[16384];
                int n;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                }
            } finally {
                out.close();
            }
        } finally {
            in.close();
        }
    }

    private void runSession() {
        if (!assetsReady) {
            output.setText("assets 未就绪, 不启动会话 (见状态行错误)");
            return;
        }
        File rootfs = new File(getFilesDir(), "rootfs");
        File policy = new File(getFilesDir(), "policies/android37.ukp");
        String policyPath = policy.isFile() ? policy.getAbsolutePath()
                                            : "uk:minimal";
        String json = UkBridge.terminal(rootfs.getAbsolutePath(), "/bin/uksh",
                                        input.getText().toString(), 37,
                                        policyPath, chan, 24, 80);
        output.setText(json);
        status.setText("session done chan_req=" + chan
                       + "; see chan_used/chan_reason in JSON");
    }

    /** SELinux FINDING 快照 (finding_export + finding_instances
     *  逐实例段): would-deny 只登记不拒绝, guest 不可读。 */
    private void showFinding() {
        String json = UkBridge.findingExport();
        output.setText(json);
        status.setText("FINDING snapshot (allow-only, record-only); "
                       + "long-press output to copy");
    }
}
