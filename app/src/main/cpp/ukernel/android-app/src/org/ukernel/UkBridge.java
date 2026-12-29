package org.ukernel;

/**
 * UkBridge — libukernel_jni.so 的 Java 面 (第五阶段 H)。
 * native 方法集合与 jni/ukernel_jni.c 导出、jni/exports.map 三方一致,
 * 由 tools/jni_contract_check.py 机器核对。每个方法返回一个 JSON 字符串。
 * 通道 chan: 0=解释模拟 1=机器码直调 2=自动 (回落原因见 terminal JSON)。
 */
public final class UkBridge {
    static {
        System.loadLibrary("ukernel_jni");
    }

    private UkBridge() {
    }

    public static native String assemble(String src);

    public static native String run(String src, int api, String policyPath,
                                    boolean trace);

    public static native String runUkl(String src, int api, String policyPath);

    public static native String runBytes(byte[] image, int api,
                                         String policyPath, boolean elf,
                                         int entry);

    public static native String profiles();

    /**
     * Linux 终端会话一轮: rootfs 为宿主目录 (APK 内 filesDir 解包树),
     * shell 为 guest 路径 (空串 = /bin/uksh), input 为脚本输入,
     * policyPath 为 .ukp 路径或 "uk:minimal"。
     * 返回 JSON: ok/output/exit/steps/chan_req/chan_used/chan_reason/
     * api/sepolicy/policyvers/loaded_policyvers/kernel/err。
     */
    public static native String terminal(String rootfs, String shell,
                                         String input, int api,
                                         String policyPath, int chan,
                                         int rows, int cols);

    /**
     * arm64-v8a 机器面实测 (phase19): 宿主 AT_HWCAP/2 + ID/CTR/
     * DCZID/CNTFRQ 直读、一致性掩码、DC ZVA 块长。非 aarch64
     * native_present=false 如实 absent; 真机未验证不宣称直调成功。
     */
    public static native String machineCaps();

    /** SELinux FINDING 环宿主导出 (phase21/22): 最近运行 would-deny
     *  登记快照 JSON (finding_export + finding_instances 逐实例段 +
     *  finding_instance_count), 只登记不拒绝 (allow-only),
     *  guest 不可读。TerminalActivity FINDING 按钮对接 (phase23)。 */
    public static native String findingExport();

    /**
     * 设备虚拟化查询/控制面 (phase20): action = caps/identity/mobile/
     * wifi/location/mic/audio/fp_enroll/fp_auth/set_mode/property/
     * gpu/vgpu/init/factory_reset, arg 为动作参数 (可空串)。
     * 返回 JSON: ok/action/is_real/real_device_verified=false/
     * selinux=allow-only/err。is_real 只表示数据来自已注册宿主回调,
     * 真机未验证不宣称真机成功。
     */
    public static native String deviceVirt(String action, String arg);

    /**
     * 注册真回调宿主 (phase20): host 为 UkDeviceHostBase 子类
     * (Android 实现 UkAndroidDeviceHost), null 注销。
     * 返回 JSON: ok/registered/advertised/real_device_verified/err。
     */
    public static native String registerDeviceHost(Object host);

    /**
     * GPU 执行器注册面 (phase20): api=2 Vulkan/3 GLES 创建执行器
     * 并登记 ANativeWindow 句柄 surface (0=无面), api=0 查询/
     * 更新 surface, api=-1 注销。返回 JSON: ok/err_code/
     * executor_registered/device_present/is_real/backend/
     * device_name/host_features/wsi_ready/surface_registered/
     * draws/computes/real_device_verified=false/selinux/err。
     * 无驱动如实 absent 不冒充; 真机未验证不宣称上屏成功。
     */
    public static native String gpuExecutor(int api, long surface);
}
