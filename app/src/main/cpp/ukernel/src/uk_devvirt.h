/* uk_devvirt.h — 设备虚拟化/真机转发面 (岡田 2026-12-29 原话:
 * "虚拟指纹，串号，虚拟移动网络，子进程解除，真麦克风，真定位，
 *  虚拟wifi,真机wifi，真机声音" + 补充 "还真机移动网络")。
 *
 * 十项: 1虚拟指纹 2虚拟串号 3虚拟移动网络 4子进程解除
 *       5真麦克风 6真定位 7虚拟WiFi 8真机WiFi 9真机声音
 *       10真机移动网络。
 * 真/虚拟双档可切换 (UK_DV_VIRTUAL/REAL/AUTO); 宣称 = 实现 ∩ 宿主:
 * 真档无宿主回调或无权限时不宣称、调用确定性 -ENODEV/-EPERM,
 * 不拿虚拟数据冒充真机。宿主真串号永不进入本面 (串号恒虚拟派生)。
 * SELinux 只放行口径不变: 本面不做 MAC 拒绝, 权限面是 Android
 * 运行时权限的确定性形态 (宿主回调判定), 与 SELinux 无关。
 * 真机未验证不宣称真机成功: 本文件宿主侧只证逻辑/差分, 真回调
 * 由 JNI/app 层在真机注册 (AudioRecord/LocationManager/WifiManager/
 * TelephonyManager/AudioTrack), 注册口 uk_dv_set_host。
 * GPL-3.0-or-later 同 Seltran。实现 uk_devvirt.inc。 */
#ifndef UK_DEVVIRT_H
#define UK_DEVVIRT_H
#include <stdint.h>
#include <stddef.h>

#define UK_DV_EPERM 1
#define UK_DV_EIO 5
#define UK_DV_EINVAL 22
#define UK_DV_ENODEV 19
#define UK_DV_EBUSY 16
#define UK_DV_ENOSYS 38

enum { UK_DV_VIRTUAL = 0, UK_DV_REAL = 1, UK_DV_AUTO = 2 };
enum { UK_DV_FINGERPRINT = 0, UK_DV_IDENTITY, UK_DV_MOBILE, UK_DV_CHILD,
       UK_DV_MIC, UK_DV_LOCATION, UK_DV_WIFI, UK_DV_AUDIO_OUT, UK_DV_NDEV };
/* 宣称位: 每设备虚拟/真机两档 */
#define UK_DV_CLAIM(dev, real) (1u << ((dev) * 2 + ((real) ? 1 : 0)))

/* ---- 宿主真机回调 (app/JNI 层注册; NULL=宿主无此能力) ---- */
typedef struct {
    double lat, lon; float accuracy_m; int64_t time_ms; int provider; /*0gps1net*/
} uk_dv_location;
typedef struct {
    char ssid[33]; char bssid[18]; int rssi_dbm; uint32_t freq_mhz;
    int connected; uint32_t ip4; /* 网络序主机表示 a.b.c.d 打包 */
} uk_dv_wifi_ap;
typedef struct {
    char carrier[32]; char mcc_mnc[8]; int sim_state; /*0absent1ready2locked*/
    int signal_dbm; int data_state; /*0off1connecting2connected*/ int roaming;
    int network_type; /*0none1_2g2_3g3_4g4_5g*/
} uk_dv_mobile;
typedef struct {
    void *user;
    /* 权限: perm 0=mic 1=location 2=wifi_scan 3=phone_state 4=biometric; 1允许0拒绝 */
    int (*permission)(void *user, int perm);
    int (*mic_read)(void *user, int16_t *pcm, uint32_t frames,
                    uint32_t rate, uint32_t channels); /* 返回帧数或负errno */
    int (*location_get)(void *user, uk_dv_location *out);
    int (*wifi_scan)(void *user, uk_dv_wifi_ap *aps, uint32_t cap);
    int (*wifi_info)(void *user, uk_dv_wifi_ap *out);
    int (*audio_write)(void *user, const int16_t *pcm, uint32_t frames,
                       uint32_t rate, uint32_t channels);
    int (*mobile_get)(void *user, uk_dv_mobile *out);
    /* phase20 真指纹: 返回 UK_FP_*; 成功时 token_out 写宿主令牌。
     * NULL=宿主无真指纹面, REAL 档 set_mode 确定性 -ENOSYS 不冒充。 */
    int (*fp_authenticate)(void *user, uint64_t challenge, uint64_t *token_out);
} uk_dv_host;

typedef struct uk_dv uk_dv;
uk_dv *uk_dv_create(uint64_t identity_seed);
void uk_dv_destroy(uk_dv *d);
void uk_dv_set_host(uk_dv *d, const uk_dv_host *h);
int uk_dv_set_mode(uk_dv *d, int dev, int mode); /* -EINVAL 越界 */
int uk_dv_get_mode(uk_dv *d, int dev);
uint32_t uk_dv_advertised(uk_dv *d); /* 实现 ∩ 宿主, 双档位 */
/* 实际生效档: 0虚拟 1真机 负errno (真档无宿主/无权限) */
int uk_dv_effective(uk_dv *d, int dev);

/* 1 虚拟指纹: 确定性结果队列; 连续失败5次锁定, 成功清零 */
enum { UK_FP_SUCCESS = 0, UK_FP_FAIL = 1, UK_FP_CANCEL = 2,
       UK_FP_LOCKOUT = 3, UK_FP_NOT_ENROLLED = 4 };
int uk_dv_fp_enroll(uk_dv *d, uint32_t finger_id);
int uk_dv_fp_script(uk_dv *d, const int *outcomes, uint32_t n);
int uk_dv_fp_authenticate(uk_dv *d, uint64_t challenge, uint64_t *token_out);
uint32_t uk_dv_fp_enrolled(uk_dv *d);
int uk_dv_fp_remove(uk_dv *d, uint32_t finger_id); /* batch-202 remove */
int uk_dv_fp_cancel(uk_dv *d); /* batch-202: 取消进行中认证, 回调恰一次语义 */
int uk_dv_fp_begin(uk_dv *d); /* 并发串行化: 已有进行中返回 -EBUSY */
uint32_t uk_dv_fp_export(uk_dv *d); /* 录入持久化导出掩码 */
int uk_dv_fp_import(uk_dv *d, uint32_t mask);

/* 2 虚拟串号: seed 派生, IMEI Luhn 合法, 全面一致, 无宿主真值入口 */
typedef struct {
    char imei[16]; char imei2[16]; char serial[20]; char android_id[17];
    char build_fingerprint[96]; char model[32]; char brand[24];
} uk_dv_identity;
int uk_dv_identity_get(uk_dv *d, uk_dv_identity *out);
int uk_dv_imei_luhn_ok(const char *imei);
/* batch-203: 三面同读 (0 telephony 1 settings 2 HAL属性) 单源;
 * perm_ok=0 时三面同步确定性空串, 不回退另一值 */
int uk_dv_identity_view(uk_dv *d, int face, int perm_ok, char *imei_out, size_t cap);
int uk_dv_factory_reset(uk_dv *d); /* 身份轮换并审计计数+1 */
uint32_t uk_dv_reset_count(uk_dv *d);

/* 3/10 移动网络: 虚拟档确定性画像; 真档宿主转发 */
int uk_dv_mobile_set_virtual(uk_dv *d, const uk_dv_mobile *m);
int uk_dv_mobile_get(uk_dv *d, uk_dv_mobile *out, int *is_real);
int uk_dv_signal_level(int dbm); /* 0..4 */
/* batch-204/205: SIM五态一致性/飞行模式/双卡/迁移回调计数 */
int uk_dv_mobile_consistent(const uk_dv_mobile *m); /* 1自洽0矛盾 */
int uk_dv_mobile_set_airplane(uk_dv *d, int on);
int uk_dv_mobile_set_slot(uk_dv *d, int slot, const uk_dv_mobile *m);
int uk_dv_mobile_get_slot(uk_dv *d, int slot, uk_dv_mobile *out, int *is_real);
uint32_t uk_dv_mobile_events(uk_dv *d); /* 状态迁移回调计数, 恰一次/迁移 */

/* 4 子进程解除: 进程表上限与准入 (ukernel.c UK_NPROC 同值) */
#define UK_DV_MAX_PROCS 128u
int uk_dv_child_admit(uint32_t current_procs); /* 0准入 -EAGAIN(11)满 */

/* 5 麦克风: 真档宿主 PCM; 虚拟档确定性正弦 PCM (差分可复现) */
int uk_dv_mic_read(uk_dv *d, int16_t *pcm, uint32_t frames,
                   uint32_t rate, uint32_t channels, int *is_real);
/* 6 定位 */
int uk_dv_location_set_virtual(uk_dv *d, const uk_dv_location *loc);
int uk_dv_location_get(uk_dv *d, uk_dv_location *out, int *is_real);
/* batch-208: 精度档 0粗(半径>=1000m,坐标粗化) 1细; 时间戳单调 */
int uk_dv_location_get_tier(uk_dv *d, int fine, uk_dv_location *out, int *is_real);
/* 7/8 WiFi: 虚拟扫描/连接状态机; 真档宿主扫描/连接信息 */
int uk_dv_wifi_scan(uk_dv *d, uk_dv_wifi_ap *aps, uint32_t cap, int *is_real);
int uk_dv_wifi_connect(uk_dv *d, const char *ssid); /* 虚拟档 */
int uk_dv_wifi_info(uk_dv *d, uk_dv_wifi_ap *out, int *is_real);
/* 9 声音输出: 真档宿主播放; 虚拟档计数+校验和 sink */
int uk_dv_audio_write(uk_dv *d, const int16_t *pcm, uint32_t frames,
                      uint32_t rate, uint32_t channels, int *is_real);
uint64_t uk_dv_audio_virtual_frames(uk_dv *d);
uint32_t uk_dv_audio_virtual_checksum(uk_dv *d);
/* batch-207: 格式协商/争麦串行化/焦点 */
int uk_dv_audio_format_ok(uint32_t rate, uint32_t channels);
int uk_dv_mic_acquire(uk_dv *d, uint32_t owner); /* 争麦 -EBUSY */
int uk_dv_mic_release(uk_dv *d, uint32_t owner);
int uk_dv_audio_set_focus(uk_dv *d, int has_focus); /* 失焦播放暂停 */

/* phase20 guest property 面: 身份/移动/WiFi 同源导出为 Android
 * property 键值 (ro.serialno/ro.boot.serialno/ro.build.fingerprint/
 * ro.product./gsm./sys.ukernel.dv. 前缀)。ro.* 恒虚拟身份派生,
 * 宿主真串号永不进入; gsm.* 按当前生效档 (is_real 另以
 * sys.ukernel.dv.mobile_real 明示, 不拿虚拟冒充真机)。
 * cb 逐项回调, 返回导出项数或负 errno。 */
typedef int (*uk_dv_prop_cb)(void *user, const char *name, const char *value);
int uk_dv_property_list(uk_dv *d, uk_dv_prop_cb cb, void *user);

/* phase21 guest 设备 syscall 数据面: 私有号 1091 UK_DEV_CALL(op,buf,cap,arg)
 * 多路复用本面。文本单行 key=value (空格分隔, 值内空格转 '_'),
 * is_real 明示真/虚拟, real_device_verified 恒 0 (真机未验证不宣称)。
 * 返回文本长度 (不含 NUL) 或负 errno; cap 不足 -ERANGE 不截断冒充。
 * op 10/11 为控制面 (set_mode/factory_reset), guest 分派须 ctl 门控。 */
#define UK_DV_ERANGE 34
enum { UK_DV_OP_CAPS = 0, UK_DV_OP_IDENTITY, UK_DV_OP_MOBILE,
       UK_DV_OP_WIFI_INFO, UK_DV_OP_WIFI_SCAN, UK_DV_OP_LOCATION,
       UK_DV_OP_MIC, UK_DV_OP_AUDIO, UK_DV_OP_FP_ENROLL,
       UK_DV_OP_FP_AUTH, UK_DV_OP_SET_MODE, UK_DV_OP_FACTORY_RESET,
       UK_DV_OP_MIC_PCM, UK_DV_OP_AUDIO_PCM, UK_DV_OP_N };
int uk_dv_call_text(uk_dv *d, int op, uint32_t arg, char *buf, size_t cap);
/* phase22 二进制 PCM 数据面: op12 mic 直写 / op13 audio 直读 guest 缓冲。
 * 帧格式 16B 头: magic "UKPCM1\0\0" + u32le frames + u8 is_real +
 * u8 channels + u16le rate/1000? 见 uk_dv_pcm_header; 其后 s16le PCM。
 * cap 不足 -ERANGE 不截断; frames 1..4800 (arg=0 取 480)。 */
#define UK_DV_PCM_HDR 16
int uk_dv_mic_pcm(uk_dv *d, uint32_t frames, uint8_t *buf, size_t cap);
int uk_dv_audio_pcm(uk_dv *d, const uint8_t *buf, size_t len, uint32_t frames);
#endif
