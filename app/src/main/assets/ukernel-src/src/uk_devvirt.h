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
       UK_DV_MIC, UK_DV_LOCATION, UK_DV_WIFI, UK_DV_AUDIO_OUT,
       /* DEVICE-HAL phase1: 相机/传感器入双档 (旧序号不变, 尾部追加) */
       UK_DV_CAMERA, UK_DV_SENSOR, UK_DV_NDEV };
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
    /* 权限: perm 0=mic 1=location 2=wifi_scan 3=phone_state 4=biometric
     * 5=camera 6=body_sensors (DEVICE-HAL phase1); 1允许0拒绝 */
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
    /* DEVICE-HAL phase1 真相机/传感器: NULL=宿主无此面, REAL 档
     * 确定性 -ENODEV 不拿虚拟帧/采样冒充。camera_capture 写 RGB888
     * w*h*3 字节返回字节数; sensor_read 写 xyz[3]+时间戳返回 0。 */
    int (*camera_count)(void *user);
    int (*camera_capture)(void *user, uint32_t cam_id, uint32_t w,
                          uint32_t h, uint8_t *rgb, size_t cap);
    int (*sensor_read)(void *user, uint32_t sensor_id, float xyz[3],
                       int64_t *time_ms);
    /* DEVICE-HAL phase2 真相机参数: NULL=宿主无参数面, 真档
     * set_params 确定性 -ENOSYS 且不改模型值, 不冒充已应用。 */
    int (*camera_set_params)(void *user, uint32_t cam_id,
                             uint32_t zoom_permille,
                             uint32_t focus_permille,
                             int32_t exposure_permille,
                             uint32_t flash_mode);
    /* DEVICE-HAL phase3 音频格式/传感器速率协商: NULL=宿主无协商面。
     * 音频真档无回调 negotiate 确定性 -ENOSYS 不冒充已协商; 传感器
     * 真档无回调 enable 仍可 (phase2 兼容) 但 negotiated=0 明示
     * 未协商。回调写实际值, 坏实际值由本面 -EIO 拒不入账。 */
    int (*audio_negotiate)(void *user, int dev, uint32_t req_rate,
                           uint32_t req_channels, uint32_t *out_rate,
                           uint32_t *out_channels);
    int (*sensor_set_rate)(void *user, uint32_t sensor_id,
                           uint32_t req_rate_hz, int wakeup,
                           uint32_t *actual_rate_hz);
    /* DEVICE-HAL phase4 真相机编码: NULL=宿主无编码面, 真档
     * encode_configure 确定性 -ENOSYS 不入账冒充已配置。
     * 回调写编码字节返回字节数; 返回 <=0 或 >cap 由本面 -EIO。 */
    int (*camera_encode)(void *user, uint32_t cam_id, uint32_t format,
                         uint32_t w, uint32_t h, uint32_t quality,
                         uint32_t bitrate_kbps, uint32_t fps,
                         uint8_t *out, size_t cap);
} uk_dv_host;

typedef struct uk_dv uk_dv;
uk_dv *uk_dv_create(uint64_t identity_seed);
void uk_dv_destroy(uk_dv *d);
void uk_dv_set_host(uk_dv *d, const uk_dv_host *h);
/* MACHINE-DIRECT phase9: 执行证据记账入口。tier 值同
 * uk_hwbridge.h UK_ROUTE_* (0=passthrough, 4=simulate);
 * 集成层登记记账回调 (ukernel.c 登记 phase6 单一账本,
 * chan_stats 与 guest 1068 明细同源), 未登记默认无
 * 操作供独立 harness 链接。只认真完成的数据面执行:
 * 真档宿主回调真完成记 passthrough, 虚拟档确定性完成
 * 记 simulate; 回调失败/坏宿主值/权限撤销合成静音与
 * 无服务 (宿主回调未调用) 不记。只放行不变。 */
typedef void (*uk_dv_route_note_fn)(int tier);
void uk_dv_set_route_note(uk_dv_route_note_fn fn);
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
/* DEVICE-HAL phase3 音频多声道/采样率协商: 支持集采样率
 * 16000/22050/32000/44100/48000/96000, 声道 1/2/4/6/8。
 * 虚拟档确定性取最近采样率 (平局取高) + 声道向下取支持档;
 * 真档经宿主回调取实际值 (无回调 -ENOSYS, 坏实际值 -EIO,
 * 均不入账冒充)。协商结果写入状态, 后续 mic/audio 读写须
 * 与协商格式一致 (不一致 -EINVAL 响亮拒); clear 真删协商
 * 回未协商默认面, factory_reset 连带真删。 */
typedef struct {
    int negotiated; uint32_t rate; uint32_t channels;
} uk_dv_audio_format;
int uk_dv_audio_negotiate(uk_dv *d, int dev, uint32_t req_rate,
                          uint32_t req_channels, uint32_t *out_rate,
                          uint32_t *out_channels, int *is_real);
int uk_dv_audio_get_format(uk_dv *d, int dev, uk_dv_audio_format *out);
int uk_dv_audio_format_clear(uk_dv *d, int dev);

/* DEVICE-HAL phase1 相机: 虚拟档 2 路 (0后置/1前置) 确定性 RGB888
 * 渐变帧+帧序号推进; 真档宿主 Camera2 转发。尺寸 16..1920x1080,
 * cap 不足 -ERANGE 不截断; 真档无宿主/无权限 -ENODEV/-EPERM。 */
#define UK_DV_CAMERA_VIRTUAL_COUNT 2u
int uk_dv_camera_count(uk_dv *d, int *is_real);
int uk_dv_camera_capture(uk_dv *d, uint32_t cam_id, uint32_t w, uint32_t h,
                         uint8_t *rgb, size_t cap, int *is_real);
uint64_t uk_dv_camera_virtual_frames(uk_dv *d);
/* DEVICE-HAL phase2 相机预览会话: 独占 open (已开 -EBUSY), 参数
 * zoom 1000..8000/focus 0..1000/exposure -2000..2000/flash 0..2
 * 与 HAL 模型同口径; 虚拟预览帧受参数确定性影响, 真档参数经
 * 宿主回调转发 (无回调 -ENOSYS 不改值)。close 真删会话并复位
 * 参数/预览计数, 重开不冒充已配置。 */
typedef struct {
    int open; uint32_t cam_id;
    uint32_t zoom_permille; uint32_t focus_permille;
    int32_t exposure_permille; uint32_t flash_mode;
    uint64_t preview_frames;
} uk_dv_camera_params;
int uk_dv_camera_open(uk_dv *d, uint32_t cam_id, int *is_real);
int uk_dv_camera_close(uk_dv *d, uint32_t cam_id);
int uk_dv_camera_set_params(uk_dv *d, uint32_t cam_id,
                            uint32_t zoom_permille,
                            uint32_t focus_permille,
                            int32_t exposure_permille,
                            uint32_t flash_mode);
int uk_dv_camera_get_params(uk_dv *d, uint32_t cam_id,
                            uk_dv_camera_params *out);
int uk_dv_camera_preview(uk_dv *d, uint32_t cam_id, uint32_t w,
                         uint32_t h, uint8_t *rgb, size_t cap,
                         int *is_real);
/* DEVICE-HAL phase4 相机编码 + 预览流。编码须已开会话先配置:
 * JPEG quality 1..100 (bitrate/fps 须 0), H.264 bitrate
 * 64..50000kbps + fps 1..60 (quality 须 0)。虚拟档 JPEG 为真
 * baseline 编码 (DCT/量化/Huffman, 可被标准解码器解开);
 * 虚拟档无 H.264 编码器, configure 确定性 -ENOSYS 不拿假
 * NAL 冒充; 真档经宿主 camera_encode 回调 (无回调 -ENOSYS
 * 不入账, 坏返回值 -EIO 不计数)。配置写/读/删: configure
 * 写入, get 读回, clear 真删; close/factory_reset 连带真删。
 * 预览流须已开会话: start 独占 (已启 -EBUSY), fps 1..60;
 * next 按流尺寸取帧, 时间戳 frame*1000/fps 单调 (模型时钟,
 * 不冒充宿主时间戳); stop 真删流状态。 */
enum { UK_DV_CAMERA_ENC_JPEG = 0, UK_DV_CAMERA_ENC_H264 = 1 };
typedef struct {
    int configured; uint32_t format; uint32_t quality;
    uint32_t bitrate_kbps; uint32_t fps;
    uint64_t frames; uint64_t bytes;
} uk_dv_camera_encode_config;
int uk_dv_camera_encode_configure(uk_dv *d, uint32_t cam_id,
                                  uint32_t format, uint32_t quality,
                                  uint32_t bitrate_kbps, uint32_t fps);
int uk_dv_camera_get_encode_config(uk_dv *d, uint32_t cam_id,
                                   uk_dv_camera_encode_config *out);
int uk_dv_camera_encode_clear(uk_dv *d, uint32_t cam_id);
int uk_dv_camera_encode(uk_dv *d, uint32_t cam_id, uint32_t w,
                        uint32_t h, uint8_t *out, size_t cap,
                        int *is_real);
typedef struct {
    int active; uint32_t width; uint32_t height; uint32_t fps;
    uint64_t frames; int64_t last_timestamp_ms;
} uk_dv_camera_stream_info;
int uk_dv_camera_stream_start(uk_dv *d, uint32_t cam_id, uint32_t w,
                              uint32_t h, uint32_t fps);
int uk_dv_camera_stream_next(uk_dv *d, uint32_t cam_id, uint8_t *rgb,
                             size_t cap, int64_t *timestamp_ms,
                             int *is_real);
int uk_dv_camera_stream_stop(uk_dv *d, uint32_t cam_id);
int uk_dv_camera_get_stream_info(uk_dv *d, uint32_t cam_id,
                                 uk_dv_camera_stream_info *out);
/* DEVICE-HAL phase5 虚拟 JPEG EXIF + 缩略图: 元数据须已开会话
 * 写入 (orientation 1..8, 缩略图 0x0 无或 16..256, datetime
 * NULL 或 "YYYY:MM:DD HH:MM:SS"), get 读回, clear 真删;
 * close/factory_reset 连带真删, encode_clear 不连带 (独立面)。
 * 虚拟编码时注入 APP1 Exif (TIFF IFD0 Orientation/DateTime +
 * ExifIFD PixelX/YDimension + IFD1 缩略图真 baseline JPEG)。
 * 真档无宿主元数据回调: set -ENOSYS 不入账; 虚拟已设后切真档
 * encode -ENOSYS 不拿宿主字节冒充带 EXIF, 均不计数。 */
typedef struct {
    int set; uint32_t orientation;
    uint32_t thumbnail_width; uint32_t thumbnail_height;
    char datetime[20]; uint64_t exif_frames;
} uk_dv_camera_jpeg_metadata;
int uk_dv_camera_set_jpeg_metadata(uk_dv *d, uint32_t cam_id,
                                   uint32_t orientation,
                                   uint32_t thumbnail_width,
                                   uint32_t thumbnail_height,
                                   const char *datetime);
int uk_dv_camera_get_jpeg_metadata(uk_dv *d, uint32_t cam_id,
                                   uk_dv_camera_jpeg_metadata *out);
int uk_dv_camera_clear_jpeg_metadata(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase6 其余 EXIF 标签: 与 phase5 基础元数据独立面
 * (各自写/读/删, 互不连带; 任一已设虚拟编码即注入 APP1,
 * 基础未设时 Orientation 缺省 1; close/factory_reset 连带真删)。
 * Make/Model/Software 可打印 ASCII <=31 字符 (空串=缺席);
 * ExposureTime/FNumber/FocalLength 有理数 num/den 同零=缺席、
 * 同正=在场; ISO 0=缺席否则 1..65535 (SHORT); Flash -1=缺席否则
 * 0..255; GPS has_gps 时 lat/lon 微度 (-90e6..90e6 /
 * -180e6..180e6) + altitude_mm (-1e7..1e7, 负=海平面下),
 * 编码为 GPS IFD 度/分/秒有理数 + Ref。至少一项在场否则
 * -EINVAL, 坏写入不入账。真档无宿主元数据回调: set -ENOSYS
 * 不入账; 已设后切真档 encode -ENOSYS 不冒充带 EXIF。 */
typedef struct {
    int set;
    char make[32]; char model[32]; char software[32];
    uint32_t exposure_num, exposure_den;
    uint32_t fnumber_num, fnumber_den;
    uint32_t focal_num, focal_den;
    uint32_t iso; int32_t flash;
    int has_gps; int32_t gps_lat_e6, gps_lon_e6, gps_alt_mm;
    uint64_t exif_frames;
} uk_dv_camera_exif_ext;
int uk_dv_camera_set_exif_ext(uk_dv *d, uint32_t cam_id,
                              const uk_dv_camera_exif_ext *in);
int uk_dv_camera_get_exif_ext(uk_dv *d, uint32_t cam_id,
                              uk_dv_camera_exif_ext *out);
int uk_dv_camera_clear_exif_ext(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase7 EXIF 余标签: 与 phase5/6 独立面 (各自写/
 * 读/删互不连带; 任一已设虚拟编码即注入 APP1; close/
 * factory_reset 连带真删)。DateTimeOriginal 空串=缺席否则
 * "YYYY:MM:DD HH:MM:SS"; OffsetTimeOriginal 空串=缺席否则
 * "+HH:MM"/"-HH:MM" (HH<=14, HH=14 时 MM=0); MeteringMode
 * -1=缺席否则 0..6/255; WhiteBalance -1=缺席否则 0 自动/
 * 1 手动; GPS 时间戳 has_gps_time 时 UTC 时/分/秒有理数
 * (秒<60), GPSDateStamp 空串=缺席否则 "YYYY:MM:DD"; 速度
 * ref 0=缺席否则 'K'/'M'/'N' + 有理数 (num 可 0, den>0);
 * 方向 ref 0=缺席否则 'T' 真北/'M' 磁北 + 度*100 (0..35999)。
 * GPS 余标签可独立成 GPS IFD (无位置不冒充位置)。至少一项
 * 在场否则 -EINVAL, 坏写入不入账。真档 set -ENOSYS 不入账;
 * 已设后切真档 encode -ENOSYS 不冒充带 EXIF。 */
typedef struct {
    int set;
    char datetime_original[20];
    char offset_time_original[8];
    int32_t metering_mode; int32_t white_balance;
    int has_gps_time; uint32_t gps_hour, gps_minute;
    uint32_t gps_second_num, gps_second_den;
    char gps_date[12];
    char gps_speed_ref; uint32_t gps_speed_num, gps_speed_den;
    char gps_direction_ref; uint32_t gps_direction_deg_x100;
    uint64_t exif_frames;
} uk_dv_camera_exif_ext2;
int uk_dv_camera_set_exif_ext2(uk_dv *d, uint32_t cam_id,
                               const uk_dv_camera_exif_ext2 *in);
int uk_dv_camera_get_exif_ext2(uk_dv *d, uint32_t cam_id,
                               uk_dv_camera_exif_ext2 *out);
int uk_dv_camera_clear_exif_ext2(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase8 EXIF 余标签续: 与 phase5/6/7 独立面 (各自
 * 写/读/删互不连带; 任一已设虚拟编码即注入 APP1; close/
 * factory_reset 连带真删)。ExposureProgram -1=缺席否则 0..8;
 * SensingMethod -1=缺席否则 1..5/7/8; SceneCaptureType -1=
 * 缺席否则 0..3; GPS 轨迹 ref 0=缺席否则 'T'/'M' + 度*100
 * (0..35999); GPS 目的地 has_gps_dest 时 lat/lon 微度
 * (-90e6..90e6 / -180e6..180e6); 目的地方位 ref 0=缺席否则
 * 'T'/'M' + 度*100; 目的地距离 ref 0=缺席否则 'K'/'M'/'N' +
 * 有理数 (num 可 0, den>0)。GPS 余标签可独立成 GPS IFD
 * (无位置不冒充位置)。至少一项在场否则 -EINVAL, 坏写入不
 * 入账。真档 set -ENOSYS 不入账; 已设后切真档 encode
 * -ENOSYS 不冒充带 EXIF。 */
typedef struct {
    int set;
    int32_t exposure_program; int32_t sensing_method;
    int32_t scene_capture_type;
    char gps_track_ref; uint32_t gps_track_deg_x100;
    int has_gps_dest; int32_t gps_dest_lat_e6, gps_dest_lon_e6;
    char gps_dest_bearing_ref; uint32_t gps_dest_bearing_deg_x100;
    char gps_dest_distance_ref;
    uint32_t gps_dest_distance_num, gps_dest_distance_den;
    uint64_t exif_frames;
} uk_dv_camera_exif_ext3;
int uk_dv_camera_set_exif_ext3(uk_dv *d, uint32_t cam_id,
                               const uk_dv_camera_exif_ext3 *in);
int uk_dv_camera_get_exif_ext3(uk_dv *d, uint32_t cam_id,
                               uk_dv_camera_exif_ext3 *out);
int uk_dv_camera_clear_exif_ext3(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase9 EXIF 余标签续二: 与 phase5/6/7/8 独立面
 * (各自写/读/删互不连带; 任一已设虚拟编码即注入 APP1;
 * close/factory_reset 连带真删)。LightSource -1=缺席否则
 * 0..4/9..15/17..24/255; CustomRendered -1=缺席否则 0/1;
 * ExposureMode -1=缺席否则 0..2; DigitalZoomRatio num/den
 * 同零=缺席、同正=在场; FocalLengthIn35mmFilm 0=缺席否则
 * 1..65535; GainControl -1=缺席否则 0..4; Contrast/
 * Saturation/Sharpness -1=缺席否则 0..2; SubjectDistanceRange
 * -1=缺席否则 0..3; GPSMapDatum/GPSProcessingMethod/
 * GPSAreaInformation 空串=缺席否则可打印 ASCII <=31 字符
 * (后二者编码为 UNDEFINED "ASCII\0\0\0"+文本); GPSDifferential
 * -1=缺席否则 0/1; GPSHPositioningError num/den 同零=缺席、
 * den>0=在场 (num 可 0)。GPS 余标签可独立成 GPS IFD (无
 * 位置不冒充位置)。至少一项在场否则 -EINVAL, 坏写入不入账。
 * 真档 set -ENOSYS 不入账; 已设后切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int32_t light_source; int32_t custom_rendered;
    int32_t exposure_mode;
    uint32_t digital_zoom_num, digital_zoom_den;
    uint32_t focal_35mm;
    int32_t gain_control; int32_t contrast;
    int32_t saturation; int32_t sharpness;
    int32_t subject_distance_range;
    char gps_map_datum[32];
    char gps_processing_method[32];
    char gps_area_information[32];
    int32_t gps_differential;
    uint32_t gps_hpos_error_num, gps_hpos_error_den;
    uint64_t exif_frames;
} uk_dv_camera_exif_ext4;
int uk_dv_camera_set_exif_ext4(uk_dv *d, uint32_t cam_id,
                               const uk_dv_camera_exif_ext4 *in);
int uk_dv_camera_get_exif_ext4(uk_dv *d, uint32_t cam_id,
                               uk_dv_camera_exif_ext4 *out);
int uk_dv_camera_clear_exif_ext4(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase10 EXIF 余标签续三: 与 phase5-9 独立面 (各自
 * 写/读/删互不连带; 任一已设虚拟编码即注入 APP1; close/
 * factory_reset 连带真删)。ExifVersion/FlashpixVersion 空串=
 * 缺席否则恰 4 位数字 (UNDEFINED[4], 如 "0232"/"0100");
 * ComponentsConfiguration 四元全 -1=缺席否则各 0..6 且非零
 * 值互不重复 (UNDEFINED[4]); ColorSpace -1=缺席否则
 * 1 sRGB/65535 未校准; FileSource -1=缺席否则 3 (DSC);
 * SceneType -1=缺席否则 1 (直接拍摄); DeviceSettingDescription
 * 空串=缺席否则可打印 ASCII <=31 (UNDEFINED 原始文本字节,
 * 结构化厂商面不冒充解析); ImageUniqueID 空串=缺席否则恰
 * 32 位十六进制; CameraOwnerName/BodySerialNumber/LensMake/
 * LensModel/LensSerialNumber 空串=缺席否则可打印 ASCII <=31;
 * LensSpecification 四有理数 (最短/最长焦距、最短/最长光圈)
 * 全零=缺席否则全正且最短<=最长。至少一项在场否则 -EINVAL,
 * 坏写入不入账。真档 set -ENOSYS 不入账; 已设后切真档
 * encode -ENOSYS 不冒充带 EXIF。 */
typedef struct {
    int set;
    char exif_version[8];
    int32_t components[4];
    char flashpix_version[8];
    int32_t color_space;
    int32_t file_source; int32_t scene_type;
    char device_setting[32];
    char image_unique_id[40];
    char camera_owner[32]; char body_serial[32];
    uint32_t lens_spec_num[4], lens_spec_den[4];
    char lens_make[32]; char lens_model[32];
    char lens_serial[32];
    uint64_t exif_frames;
} uk_dv_camera_exif_ext5;
int uk_dv_camera_set_exif_ext5(uk_dv *d, uint32_t cam_id,
                               const uk_dv_camera_exif_ext5 *in);
int uk_dv_camera_get_exif_ext5(uk_dv *d, uint32_t cam_id,
                               uk_dv_camera_exif_ext5 *out);
int uk_dv_camera_clear_exif_ext5(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase11 EXIF 余标签续四: 与 phase5-10 独立面 (各自
 * 写/读/删互不连带; 任一已设虚拟编码即注入 APP1; close/
 * factory_reset 连带真删)。SensitivityType -1=缺席否则 0..7
 * (0 未知/1 SOS/2 REI/3 ISO/4 SOS+REI/5 SOS+ISO/6 REI+ISO/
 * 7 三者), 在场时 StandardOutputSensitivity/
 * RecommendedExposureIndex/ISOSpeed 在场面须与类型位一致;
 * 三者与 ISOSpeedLatitudeYYY/ZZZ 0=缺席否则 LONG 在场,
 * YYY/ZZZ 须成对且须有 ISOSpeed; SubjectDistance 有理数
 * 同零=缺席、den>0=在场 (num 0=未知); SubjectArea count
 * 0=缺席否则 2 (x,y)/3 (x,y,直径>0)/4 (x,y,宽>0,高>0),
 * 值 <=65535, 未用槽须 0; FlashEnergy 有理数同零=缺席否则
 * num/den 同正 (BCPS); FocalPlaneX/YResolution 有理数须成对
 * 同正且须带 FocalPlaneResolutionUnit (-1=缺席否则 2 英寸/
 * 3 厘米/4 毫米/5 微米), 单位单设亦拒; CompositeImage
 * -1=缺席否则 0 未知/1 非合成/2 一般合成/3 拍摄中合成。
 * 至少一项在场否则 -EINVAL, 坏写入不入账。真档 set -ENOSYS
 * 不入账; 已设后切真档 encode -ENOSYS 不冒充带 EXIF。 */
typedef struct {
    int set;
    int32_t sensitivity_type;
    uint32_t standard_output_sensitivity;
    uint32_t recommended_exposure_index;
    uint32_t iso_speed;
    uint32_t iso_speed_latitude_yyy;
    uint32_t iso_speed_latitude_zzz;
    uint32_t subject_distance_num, subject_distance_den;
    uint32_t subject_area_count;
    uint32_t subject_area[4];
    uint32_t flash_energy_num, flash_energy_den;
    uint32_t focal_plane_x_num, focal_plane_x_den;
    uint32_t focal_plane_y_num, focal_plane_y_den;
    int32_t focal_plane_resolution_unit;
    int32_t composite_image;
    uint64_t exif_frames;
} uk_dv_camera_exif_ext6;
int uk_dv_camera_set_exif_ext6(uk_dv *d, uint32_t cam_id,
                               const uk_dv_camera_exif_ext6 *in);
int uk_dv_camera_get_exif_ext6(uk_dv *d, uint32_t cam_id,
                               uk_dv_camera_exif_ext6 *out);
int uk_dv_camera_clear_exif_ext6(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase12 EXIF 余标签续五: 与 phase5-11 独立面 (各自
 * 写/读/删互不连带; 任一已设虚拟编码即注入 APP1; close/
 * factory_reset 连带真删)。DateTimeDigitized 空串=缺席否则
 * "YYYY:MM:DD HH:MM:SS" (ASCII[20]); OffsetTimeDigitized
 * 空串=缺席否则 "+HH:MM"/"-HH:MM" (<=14:00); SubSecTime/
 * SubSecTimeOriginal/SubSecTimeDigitized 空串=缺席否则
 * 1..9 位数字 (秒小数位, ASCII); ShutterSpeedValue/
 * ApertureValue/BrightnessValue/ExposureBiasValue/
 * MaxApertureValue 为 SRATIONAL (APEX 值): den 0 且 num 0=
 * 缺席, den 须正 (负分母拒), num 可负 (慢门/负补偿/暗亮度),
 * 但 Aperture/MaxAperture num 须 >=0。至少一项在场否则
 * -EINVAL, 坏写入不入账。真档 set -ENOSYS 不入账; 已设后切
 * 真档 encode -ENOSYS 不冒充带 EXIF。 */
typedef struct {
    int set;
    char datetime_digitized[20];
    char offset_time_digitized[8];
    char subsec_time[16];
    char subsec_time_original[16];
    char subsec_time_digitized[16];
    int32_t shutter_speed_num, shutter_speed_den;
    int32_t aperture_num, aperture_den;
    int32_t brightness_num, brightness_den;
    int32_t exposure_bias_num, exposure_bias_den;
    int32_t max_aperture_num, max_aperture_den;
    uint64_t exif_frames;
} uk_dv_camera_exif_ext7;
int uk_dv_camera_set_exif_ext7(uk_dv *d, uint32_t cam_id,
                               const uk_dv_camera_exif_ext7 *in);
int uk_dv_camera_get_exif_ext7(uk_dv *d, uint32_t cam_id,
                               uk_dv_camera_exif_ext7 *out);
int uk_dv_camera_clear_exif_ext7(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase13 EXIF 余标签续六: 与 phase5-12 独立面 (各自
 * 写/读/删互不连带; 任一已设虚拟编码即注入 APP1; close/
 * factory_reset 连带真删)。OffsetTime 空串=缺席否则
 * "+HH:MM"/"-HH:MM" (<=14:00, DateTime 本体时区); MakerNote
 * 原始字节 len 0=缺席否则 1..96 (DEVICE-HAL phase65 由 64 扩容,
 * 厂商私有面原样写入不解析,
 * len 后字节须零); UserComment 空串=缺席否则可打印 ASCII
 * <=63, 编码 UNDEFINED "ASCII\0\0\0"+文本 (字符集固定
 * ASCII 明示, 不冒充 UNICODE); RelatedSoundFile 空串=缺席
 * 否则 8.3 文件名 (基名 1..8 位字母数字/_/-, 点, 扩展名恰
 * 3 位字母数字); SourceImageNumberOfCompositeImage 两元
 * 同零=缺席否则 1<=m<=n<=65535 (SHORT[2]); Gamma 有理数
 * 同零=缺席、同正=在场。至少一项在场否则 -EINVAL, 坏写入不
 * 入账。真档 set -ENOSYS 不入账; 已设后切真档 encode
 * -ENOSYS 不冒充带 EXIF。 */
typedef struct {
    int set;
    char offset_time[8];
    uint8_t maker_note[96]; uint32_t maker_note_len;
    char user_comment[64];
    char related_sound_file[16];
    uint32_t source_image_number[2];
    uint32_t gamma_num, gamma_den;
    uint64_t exif_frames;
} uk_dv_camera_exif_ext8;
int uk_dv_camera_set_exif_ext8(uk_dv *d, uint32_t cam_id,
                               const uk_dv_camera_exif_ext8 *in);
int uk_dv_camera_get_exif_ext8(uk_dv *d, uint32_t cam_id,
                               uk_dv_camera_exif_ext8 *out);
int uk_dv_camera_clear_exif_ext8(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase14 EXIF IFD0 分辨率/色彩面: 与 phase5-13 独立
 * 面 (各自写/读/删互不连带; 任一已设虚拟编码即注入 APP1;
 * close/factory_reset 连带真删)。XResolution/YResolution 有理
 * 数同零=缺席、同正=在场; ResolutionUnit 0=缺席否则 2=英寸/
 * 3=厘米 (EXIF 口径, 1 拒); Artist 可打印 ASCII <=31 空串=
 * 缺席; WhitePoint RATIONAL[2]/PrimaryChromaticities
 * RATIONAL[6]/YCbCrCoefficients RATIONAL[3] 全零=缺席否则每元
 * num/den 同正; YCbCrPositioning 0=缺席否则 1=居中/2=同位;
 * ReferenceBlackWhite RATIONAL[6] 全零=缺席否则 den 同正、
 * num 可零 (黑电平); Copyright 可打印 ASCII <=63 空串=缺席
 * (单串面, 摄影/编辑双串 NUL 分隔未建明示)。至少一项在场
 * 否则 -EINVAL, 坏写入不入账。真档 set -ENOSYS 不入账; 已设
 * 后切真档 encode -ENOSYS 不冒充带 EXIF。 */
typedef struct {
    int set;
    uint32_t x_resolution_num, x_resolution_den;
    uint32_t y_resolution_num, y_resolution_den;
    int32_t resolution_unit;
    char artist[32];
    uint32_t white_point_num[2], white_point_den[2];
    uint32_t primary_chromaticities_num[6];
    uint32_t primary_chromaticities_den[6];
    uint32_t ycbcr_coefficients_num[3];
    uint32_t ycbcr_coefficients_den[3];
    int32_t ycbcr_positioning;
    uint32_t reference_black_white_num[6];
    uint32_t reference_black_white_den[6];
    char copyright[64];
    uint64_t exif_frames;
} uk_dv_camera_exif_ext9;
int uk_dv_camera_set_exif_ext9(uk_dv *d, uint32_t cam_id,
                               const uk_dv_camera_exif_ext9 *in);
int uk_dv_camera_get_exif_ext9(uk_dv *d, uint32_t cam_id,
                               uk_dv_camera_exif_ext9 *out);
int uk_dv_camera_clear_exif_ext9(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase15 EXIF IFD0 图像结构面 + 合成曝光时间:
 * 与 phase5-14 独立面 (各自写/读/删互不连带; 任一已设虚拟
 * 编码即注入 APP1; close/factory_reset 连带真删)。
 * ImageWidth/ImageLength 0=缺席否则 LONG 在场 (调用方声明面,
 * 未与编码帧尺寸对拍明示); BitsPerSample count 0=缺席否则
 * 1..4 元 SHORT 每元 1..32、未用槽须零; Compression 0=缺席
 * 否则 1=未压缩/6=JPEG; PhotometricInterpretation -1=缺席
 * 否则 0/1/2/3/4/5/6/8; SamplesPerPixel 0=缺席否则 1..4;
 * PlanarConfiguration 0=缺席否则 1=chunky/2=planar;
 * YCbCrSubSampling 两元同零=缺席否则横 1/2/4、纵 1/2;
 * SourceExposureTimesOfCompositeImage (0xA462) UNDEFINED
 * 原始字节 len 0=缺席否则 1..64、len 后字节须零 (标准未定
 * 详细格式, 原样写入不解析不冒充)。至少一项在场否则
 * -EINVAL, 坏写入不入账。真档 set -ENOSYS 不入账; 已设后切
 * 真档 encode -ENOSYS 不冒充带 EXIF。 */
typedef struct {
    int set;
    uint32_t image_width, image_length;
    uint32_t bits_per_sample_count;
    uint32_t bits_per_sample[4];
    int32_t compression;
    int32_t photometric_interpretation;
    int32_t samples_per_pixel;
    int32_t planar_configuration;
    uint32_t ycbcr_subsampling[2];
    uint8_t source_exposure_times[64];
    uint32_t source_exposure_times_len;
    uint64_t exif_frames;
} uk_dv_camera_exif_ext10;
int uk_dv_camera_set_exif_ext10(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext10 *in);
int uk_dv_camera_get_exif_ext10(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext10 *out);
int uk_dv_camera_clear_exif_ext10(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase16 EXIF Copyright 双串 + UserComment 字符集:
 * 与 phase5-15 独立面 (各自写/读/删互不连带; 任一已设虚拟
 * 编码即注入 APP1; close/factory_reset 连带真删)。Copyright
 * 摄影/编辑双串各可打印 ASCII <=63 空串=该半缺席, 编码
 * "摄影\0编辑\0" (仅编辑时首串空); UserComment 字符集
 * 1=UNICODE (UTF-16BE 字节, 偶长、无 BOM/孤代理/NUL 单元)
 * /2=JIS (ISO-2022-JP 字节, ESC$B/ESC$@ 汉字态与
 * ESC$(D JIS X 0212 态 (phase45 扩) 双字节 0x21..0x7E
 * 成对, 均须 ESC(B/J 回 ASCII 态收尾, 不收 SO/SI), len 1..64、
 * len 后字节须零, 编码 8B 字符集码+原始字节。ext11 在场时
 * 同标签单发覆盖 ext9 Copyright/ext8 UserComment 旧面 (不
 * 双发同 tag), 清除 ext11 后旧面恢复。至少一项在场否则
 * -EINVAL, 坏写入不入账。真档 set -ENOSYS 不入账; 已设后切
 * 真档 encode -ENOSYS 不冒充带 EXIF。 */
enum { UK_DV_EXIF_UC_UNICODE = 1, UK_DV_EXIF_UC_JIS = 2 };
typedef struct {
    int set;
    char copyright_photographer[64];
    char copyright_editor[64];
    int32_t user_comment_charset;
    uint8_t user_comment_bytes[64];
    uint32_t user_comment_len;
    uint64_t exif_frames;
} uk_dv_camera_exif_ext11;
int uk_dv_camera_set_exif_ext11(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext11 *in);
int uk_dv_camera_get_exif_ext11(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext11 *out);
int uk_dv_camera_clear_exif_ext11(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase17 EXIF 余标准标签续: 与 phase5-16 独立面
 * (各自写/读/删互不连带; 任一已设虚拟编码即注入 APP1;
 * close/factory_reset 连带真删)。DocumentName/ImageDescription
 * 可打印 ASCII <=63 空串=缺席; HostComputer/SpectralSensitivity
 * 可打印 ASCII <=31 空串=缺席; CompressedBitsPerPixel/
 * ExposureIndex 有理数同零=缺席、同正=在场; SubjectLocation
 * 两元同零=缺席否则各 1..65535 (SHORT[2] 中心坐标);
 * CFAPattern repeat_x/repeat_y 同零=缺席否则各 1..16 且乘积
 * <=64, pattern 前乘积字节各 0..6 (0红/1绿/2蓝/3青/4品红/
 * 5黄/6白), 乘积后字节须零, 编码 UNDEFINED SHORT repeat_x+
 * SHORT repeat_y+pattern 字节。至少一项在场否则 -EINVAL,
 * 坏写入不入账。真档 set -ENOSYS 不入账; 已设后切真档
 * encode -ENOSYS 不冒充带 EXIF。 */
typedef struct {
    int set;
    char document_name[64];
    char image_description[64];
    char host_computer[32];
    char spectral_sensitivity[32];
    uint32_t compressed_bits_num, compressed_bits_den;
    uint32_t subject_location[2];
    uint32_t exposure_index_num, exposure_index_den;
    uint32_t cfa_repeat_x, cfa_repeat_y;
    uint8_t cfa_pattern[64];
    uint64_t exif_frames;
} uk_dv_camera_exif_ext12;
int uk_dv_camera_set_exif_ext12(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext12 *in);
int uk_dv_camera_get_exif_ext12(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext12 *out);
int uk_dv_camera_clear_exif_ext12(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase18 EXIF TIFF-EP/IFD0 余标签续: 与 phase5-17
 * 独立面 (各自写/读/删互不连带; 任一已设虚拟编码即注入
 * APP1; close/factory_reset 连带真删)。NewSubfileType
 * -1=缺席否则 0..7; Thresholding 0=缺席否则 1..3; FillOrder
 * 0=缺席否则 1/2; PageName 可打印 ASCII <=63 空串=缺席;
 * PageNumber 两元同零=缺席否则 total>=1 且 page<total 且各
 * <=65535 (SHORT[2]); HalftoneHints 两元同零=缺席否则各
 * <=255 且 lo<=hi; CFARepeatPatternDim 两元同零=缺席否则各
 * 1..16 且乘积 <=64; BatteryLevel 有理数同零=缺席、同正=
 * 在场; InterColorProfile len 0=缺席否则 16..512 且 ICC 头
 * size 大端字段须等于 len、profile class 须为 mntr/scnr/
 * prtr/link/spac/abst/nmcl 之一、len 后字节须零 (DEVICE-HAL
 * phase37 缓冲 64->512 容纳真 ICC 头 128+tag 表, tag 表
 * 严格面见 ext32, 本面只校验头不冒充完整 ICC); OECF columns/rows 同零=
 * 缺席否则各 1..4 乘积 <=16, 前乘积项 SRATIONAL num>=0
 * den>0, 乘积后项须零, 编码 UNDEFINED SHORT columns+SHORT
 * rows+SRATIONAL 矩阵。至少一项在场否则 -EINVAL, 坏写入不
 * 入账。真档 set -ENOSYS 不入账; 已设后切真档 encode
 * -ENOSYS 不冒充带 EXIF。 */
typedef struct {
    int set;
    int32_t new_subfile_type;
    int32_t thresholding;
    int32_t fill_order;
    char page_name[64];
    uint32_t page_number[2];
    uint32_t halftone_hints[2];
    uint32_t cfa_repeat_dim[2];
    uint32_t battery_num, battery_den;
    uint8_t intercolor_profile[512]; /* DEVICE-HAL phase37 */
    uint32_t intercolor_profile_len;
    uint32_t oecf_columns, oecf_rows;
    int32_t oecf_num[16], oecf_den[16];
    uint64_t exif_frames;
} uk_dv_camera_exif_ext13;
int uk_dv_camera_set_exif_ext13(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext13 *in);
int uk_dv_camera_get_exif_ext13(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext13 *out);
int uk_dv_camera_clear_exif_ext13(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase19 EXIF TIFF-EP/IFD0 余标签续二: 与 phase5-18
 * 独立面 (各自写/读/删互不连带; 任一已设虚拟编码即注入
 * APP1; close/factory_reset 连带真删)。SubfileType 0=缺席
 * 否则 1..3; CellWidth/CellLength 同零=缺席否则各 1..65535
 * (SHORT); XPosition/YPosition 有理数同零=缺席、同正=在场;
 * GrayResponseUnit 0=缺席否则 1..5; Predictor 0=缺席否则
 * 1/2/3; InkSet 0=缺席否则 1/2; NumberOfInks 0=缺席否则
 * 1..16; TargetPrinter 可打印 ASCII <=31 空串=缺席;
 * SpatialFrequencyResponse columns/rows 同零=缺席否则各
 * 1..4 乘积 <=16, 前 columns 个列名可打印 ASCII 1..15、
 * 其余名须空, 前乘积项 SRATIONAL num>=0 den>0, 乘积后项
 * 须零, 编码 UNDEFINED SHORT columns+SHORT rows+列名各
 * NUL 终止+SRATIONAL 矩阵。至少一项在场否则 -EINVAL, 坏
 * 写入不入账。真档 set -ENOSYS 不入账; 已设后切真档
 * encode -ENOSYS 不冒充带 EXIF。 */
typedef struct {
    int set;
    int32_t subfile_type;
    uint32_t cell_width, cell_length;
    uint32_t x_position_num, x_position_den;
    uint32_t y_position_num, y_position_den;
    int32_t gray_response_unit;
    int32_t predictor;
    int32_t ink_set;
    int32_t number_of_inks;
    char target_printer[32];
    uint32_t sfr_columns, sfr_rows;
    char sfr_names[4][16];
    int32_t sfr_num[16], sfr_den[16];
    uint64_t exif_frames;
} uk_dv_camera_exif_ext14;
int uk_dv_camera_set_exif_ext14(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext14 *in);
int uk_dv_camera_get_exif_ext14(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext14 *out);
int uk_dv_camera_clear_exif_ext14(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase20 EXIF TIFF-EP/IFD0 余标签续三: 与 phase5-19
 * 独立面 (各自写/读/删互不连带; 任一已设虚拟编码即注入
 * APP1; close/factory_reset 连带真删)。GrayResponseCurve
 * count 0=缺席否则 2/4/8/16, 前 count 项 SHORT 单调不减,
 * 其余项须零; TransferFunction count 0=缺席否则 256
 * (单通道, DEVICE-HAL phase38) 或 768 (3 通道各 256
 * SHORT), 每通道单调不减, count 后项须零; ColorMap entries
 * 0=缺席否则 2 的幂 2..64, 编码 SHORT[3*entries] (R/G/B
 * 三段), 3*entries 后项须零; SampleFormat count 0=缺席否则
 * 1..4, 前 count 项各 1..6 (1无符号/2有符号/3浮点/4未定义/
 * 5复整数/6复浮点), 其余项须零; TransferRange 六元全零=
 * 缺席否则三对 lo<hi; XMLPacket len 0=缺席否则 1..256,
 * 字节须可打印 ASCII 或 tab/CR/LF, 首 '<' 尾 '>' 且含
 * "</" 或以 "/>" 结尾, len 后字节须零, 编码 BYTE[len]
 * (只校验包形, 不解析 XML 不冒充 XMP 语义)。至少一项在场
 * 否则 -EINVAL, 坏写入不入账。真档 set -ENOSYS 不入账;
 * 已设后切真档 encode -ENOSYS 不冒充带 EXIF。 */
typedef struct {
    int set;
    uint32_t gray_curve_count;
    uint16_t gray_curve[16];
    uint32_t transfer_count;
    uint16_t transfer_function[768];
    uint32_t colormap_entries;
    uint16_t colormap[192];
    uint32_t sample_format_count;
    uint16_t sample_format[4];
    uint16_t transfer_range[6];
    uint32_t xml_packet_len;
    uint8_t xml_packet[256];
    uint64_t exif_frames;
} uk_dv_camera_exif_ext15;
int uk_dv_camera_set_exif_ext15(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext15 *in);
int uk_dv_camera_get_exif_ext15(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext15 *out);
int uk_dv_camera_clear_exif_ext15(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase21 EXIF TIFF 条带/瓷砖余标签续四: 与 phase5-20
 * 独立面 (各自写/读/删互不连带; 任一已设虚拟编码即注入
 * APP1; close/factory_reset 连带真删)。RowsPerStrip 0=缺席
 * 否则 1..1000000 (LONG); Min/MaxSampleValue count 各 0=缺席
 * 否则 1..4, 两者在场 count 须等且逐项 min<=max, count 后项
 * 须零; T4Options -1=缺席否则仅 bit0/1/2 (2D/未压缩/
 * 填充位), T6Options -1=缺席否则仅 bit1 (未压缩), 保留位
 * 在场响亮拒; TileWidth/TileLength 同零=缺席否则同正、
 * 各 16 的倍数且 <=65520 (LONG, TIFF 瓷砖宽须 16 倍数);
 * InkNames 可打印 ASCII <=63 空串=缺席 (单串登记, 不冒充
 * NumberOfInks 个 NUL 分隔名全表); DotRange 双零=缺席
 * 否则 0<=lo<hi<=255 (SHORT[2]); ExtraSamples count 0=缺席
 * 否则 1..4, 前 count 项各 0..2 (0未指明/1关联 alpha/
 * 2非关联 alpha), 其余项须零。至少一项在场否则 -EINVAL,
 * 坏写入不入账。真档 set -ENOSYS 不入账; 已设后切真档
 * encode -ENOSYS 不冒充带 EXIF。 */
typedef struct {
    int set;
    uint32_t rows_per_strip;
    uint32_t min_count, max_count;
    uint16_t min_sample[4], max_sample[4];
    int32_t t4_options, t6_options;
    uint32_t tile_width, tile_length;
    char ink_names[64];
    uint16_t dot_range[2];
    uint32_t extra_count;
    uint16_t extra_samples[4];
    uint64_t exif_frames;
} uk_dv_camera_exif_ext16;
int uk_dv_camera_set_exif_ext16(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext16 *in);
int uk_dv_camera_get_exif_ext16(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext16 *out);
int uk_dv_camera_clear_exif_ext16(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase22 EXIF SMin/SMax DOUBLE + JPEG 余标签: 与
 * phase5-21 独立面 (各自写/读/删互不连带; 任一已设虚拟编码
 * 即注入 APP1; close/factory_reset 连带真删)。
 * SMinSampleValue/SMaxSampleValue count 各 0=缺席否则 1..4,
 * 两者在场 count 须等且逐项 smin<=smax, 值须有限 (NaN/Inf
 * 响亮拒), count 后项须零, 编码 DOUBLE[count] (type12);
 * JPEGProc -1=缺席否则 1 (baseline) 或 14 (lossless);
 * JPEGRestartInterval -1=缺席否则 0..65535 (0=无重启标记);
 * JPEGLosslessPredictors count 0=缺席否则 1..4, 前 count 项
 * 各 1..7, 其余项须零; JPEGPointTransforms count 同口径,
 * 前 count 项各 0..15, 两者在场 count 须等; Indexed
 * -1=缺席否则仅 1; OPIProxy 可打印 ASCII <=63 空串=缺席。
 * 至少一项在场否则 -EINVAL, 坏写入不入账。真档 set
 * -ENOSYS 不入账; 已设后切真档 encode -ENOSYS 不冒充。 */
typedef struct {
    int set;
    uint32_t smin_count, smax_count;
    double smin_sample[4], smax_sample[4];
    int32_t jpeg_proc, jpeg_restart_interval;
    uint32_t predictor_count;
    uint16_t lossless_predictors[4];
    uint32_t point_transform_count;
    uint16_t point_transforms[4];
    int32_t indexed;
    char opi_proxy[64];
    uint64_t exif_frames;
} uk_dv_camera_exif_ext17;
int uk_dv_camera_set_exif_ext17(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext17 *in);
int uk_dv_camera_get_exif_ext17(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext17 *out);
int uk_dv_camera_clear_exif_ext17(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase23 EXIF ClipPath 家族: 与 phase5-22 独立面
 * (各自写/读/删互不连带; 任一已设虚拟编码即注入 APP1;
 * close/factory_reset 连带真删)。ClipPath (0x0157) BYTE
 * 原始路径字节 len 0=缺席否则 1..128、len 后字节须零
 * (PostScript 路径编码原样写入不解析不冒充);
 * XClipPathUnits (0x0158) LONG 横跨图宽单位数, ClipPath
 * 在场时必填 1..1000000, 无 ClipPath 时须零;
 * YClipPathUnits (0x0159) LONG 纵跨图高单位数, 0=缺席
 * (读者缺省同 X) 否则 1..1000000 且须 ClipPath 在场。
 * 至少 ClipPath 在场否则 -EINVAL, 坏写入不入账。真档 set
 * -ENOSYS 不入账; 已设后切真档 encode -ENOSYS 不冒充。 */
typedef struct {
    int set;
    uint8_t clip_path[128];
    uint32_t clip_path_len;
    uint32_t x_clip_path_units, y_clip_path_units;
    uint64_t exif_frames;
} uk_dv_camera_exif_ext18;
int uk_dv_camera_set_exif_ext18(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext18 *in);
int uk_dv_camera_get_exif_ext18(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext18 *out);
int uk_dv_camera_clear_exif_ext18(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase24 EXIF TIFF/EP 余标签: 与 phase5-23 独立面
 * (各自写/读/删互不连带; 任一已设虚拟编码即注入 APP1;
 * close/factory_reset 连带真删)。ImageNumber (0x9211) LONG
 * 0=缺席否则任意正值; SecurityClassification (0x9212) ASCII
 * 单字 0=缺席否则仅 C/R/S/T/U (机密/受限/秘密/绝密/公开,
 * 编码 count=2 含 NUL); ImageHistory (0x9213) ASCII 可打印
 * <=127 空串=缺席; TIFF/EPStandardID (0x9216) BYTE[4] 全零
 * =缺席否则须恰 1.0.0.0。至少一项在场否则 -EINVAL, 坏写入
 * 不入账。真档 set -ENOSYS 不入账; 已设后切真档 encode
 * -ENOSYS 不冒充。 */
typedef struct {
    int set;
    uint32_t image_number;
    char security_classification;
    char image_history[128];
    uint8_t standard_id[4];
    uint64_t exif_frames;
} uk_dv_camera_exif_ext19;
int uk_dv_camera_set_exif_ext19(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext19 *in);
int uk_dv_camera_get_exif_ext19(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext19 *out);
int uk_dv_camera_clear_exif_ext19(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase25 EXIF 传真/CFA/时区/噪声余标签: 与 phase5-24
 * 独立面 (各自写/读/删互不连带; 任一已设虚拟编码即注入
 * APP1; close/factory_reset 连带真删)。BadFaxLines (0x0146)
 * LONG -1=缺席否则 >=0; CleanFaxData (0x0147) SHORT -1=缺席
 * 否则 0无错/1已纠正/2未纠正; ConsecutiveBadFaxLines
 * (0x0148) LONG -1=缺席否则 >=0 且不超 BadFaxLines (两者
 * 在场时); BadFaxLines=0 时 CleanFaxData 须 -1/0, 反之
 * CleanFaxData=0 时 BadFaxLines 须 -1/0, CleanFaxData>0 时
 * BadFaxLines 不得为 0。CFAPlaneColor (0x828E) BYTE count
 * 0=缺席否则 1..4, 前 count 项各 0..6 (红/绿/蓝/青/品红/
 * 黄/白) 且互不重复, 其余项须零。Interlace (0x8829) SHORT
 * -1=缺席否则 0/1; TimeZoneOffset (0x882A) SSHORT count
 * 0=缺席否则 1..2, 前 count 项各 -12..14 (GMT 时差, 首项
 * DateTime/次项 DateTimeOriginal), 其余项须零;
 * SelfTimerMode (0x882B) SHORT -1=缺席否则 0/1。Noise
 * (0x920D) UNDEFINED len 0=缺席否则 1..64 原始字节原样
 * 写入不解析, len 后字节须零。至少一项在场否则 -EINVAL,
 * 坏写入不入账。真档 set -ENOSYS 不入账; 已设后切真档
 * encode -ENOSYS 不冒充。 */
typedef struct {
    int set;
    int32_t bad_fax_lines, clean_fax_data;
    int32_t consecutive_bad_fax_lines;
    uint8_t cfa_plane_color[4];
    uint32_t cfa_plane_count;
    int32_t interlace;
    int16_t timezone_offset[2];
    uint32_t timezone_count;
    int32_t self_timer_mode;
    uint8_t noise[64];
    uint32_t noise_len;
    uint64_t exif_frames;
} uk_dv_camera_exif_ext20;
int uk_dv_camera_set_exif_ext20(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext20 *in);
int uk_dv_camera_get_exif_ext20(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext20 *out);
int uk_dv_camera_clear_exif_ext20(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase26 EXIF 计数联动严格面: 与 phase5-25 独立面
 * (各自写/读/删互不连带; 任一已设虚拟编码即注入 APP1;
 * close/factory_reset 连带真删)。本面不新增标签, 是编码期
 * 跨面一致性策略: 三严格开关各 0/1 且至少一开, 坏写入不
 * 入账。strict_sample_counts: SamplesPerPixel 在场时
 * BitsPerSample/Min/MaxSampleValue/SampleFormat/SMin/SMax/
 * JPEGLosslessPredictors/JPEGPointTransforms 在场 count 须
 * 恰等于 SamplesPerPixel, ExtraSamples count 须小于之;
 * SamplesPerPixel 缺席时上述 count 面彼此须等 (ExtraSamples
 * 须小于共同 count)。strict_cfa_counts: CFAPlaneColor 在场
 * 且 CFAPattern 在场时平面色集须恰等于图案颜色集;
 * CFARepeatPatternDim 与 CFAPattern 同在场时两元须与
 * repeat_x/repeat_y 同对 (行列序模型口径, 无序对相等)。
 * strict_frame_form: ImageWidth/ImageLength 在场须等于编码
 * 帧宽高, Compression 在场须 6 (JPEG), JPEGProc 在场须 1
 * (本编码器 baseline), JPEGRestartInterval 在场须 0 (本
 * 编码器不发 DRI/RST)。违例编码响亮 -EINVAL, rejected_
 * encodes 计数、帧不计数、不产出不一致 APP1; 清除本面后
 * 恢复声明面原口径。真档 set -ENOSYS 不入账; 已设后切真档
 * encode -ENOSYS 不冒充。 */
typedef struct {
    int set;
    int strict_sample_counts;
    int strict_cfa_counts;
    int strict_frame_form;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext21;
int uk_dv_camera_set_exif_ext21(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext21 *in);
int uk_dv_camera_get_exif_ext21(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext21 *out);
int uk_dv_camera_clear_exif_ext21(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase27 EXIF 光度/色彩联动严格面: 与 phase5-26
 * 独立面 (各自写/读/删互不连带; 任一已设虚拟编码即注入
 * APP1; close/factory_reset 连带真删)。本面不新增标签, 是
 * 编码期跨面一致性策略: 三严格开关各 0/1 且至少一开, 坏
 * 写入不入账。strict_photometric_samples:
 * PhotometricInterpretation 色彩分量数模型口径 0/1/3/4=1、
 * 2/6/8=3、5=4; SamplesPerPixel 在场须不小于分量数且
 * ExtraSamples count 须恰等于 SamplesPerPixel-分量数
 * (超出分量无 ExtraSamples、ExtraSamples 多/少均违例);
 * ExtraSamples 在场时 PhotometricInterpretation 与
 * SamplesPerPixel 须同在场。strict_bits_broadcast:
 * BitsPerSample count 在场须为 1 (单值广播全样本) 或恰等
 * 总样本数 (SamplesPerPixel, 缺席时分量数+ExtraSamples);
 * 与 ext21 strict_sample_counts 同开时 ext21 仍按恰等
 * SamplesPerPixel 拒广播形, 本面不覆盖 ext21 口径。
 * strict_color_space_tags: YCbCrSubSampling/
 * YCbCrCoefficients/YCbCrPositioning 在场须
 * PhotometricInterpretation=6; PrimaryChromaticities 在场
 * 须 =2; WhitePoint 在场须 2/6/8; ReferenceBlackWhite
 * 在场须 2/6 (色彩标签在场而光度缺席同违例)。违例编码
 * 响亮 -EINVAL, rejected_encodes 计数、帧不计数、不产出
 * 不一致 APP1; 清除本面后恢复声明面原口径。真档 set
 * -ENOSYS 不入账; 已设后切真档 encode -ENOSYS 不冒充。 */
typedef struct {
    int set;
    int strict_photometric_samples;
    int strict_bits_broadcast;
    int strict_color_space_tags;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext22;
int uk_dv_camera_set_exif_ext22(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext22 *in);
int uk_dv_camera_get_exif_ext22(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext22 *out);
int uk_dv_camera_clear_exif_ext22(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase28 EXIF 调色板/平面/位深值域联动严格面:
 * 与 phase5-27 独立面 (各自写/读/删互不连带; 任一已设虚拟
 * 编码即注入 APP1; close/factory_reset 连带真删)。本面不
 * 新增标签, 是编码期跨面一致性策略: 三严格开关各 0/1 且
 * 至少一开, 坏写入不入账。strict_palette_colormap:
 * ColorMap 在场须 PhotometricInterpretation=3 (palette),
 * 光度=3 须 ColorMap 在场; BitsPerSample 在场时色表条目
 * 须恰等于 2^bits (首元/广播值, 条目上限 64 故 bits>6
 * 恒违例); Indexed=1 在场须光度=3。strict_planar_layout:
 * PlanarConfiguration=2 (planar) 须总样本数>=2 且光度
 * 不是 palette(3) (单索引样本无平面分离, 模型口径);
 * RowsPerStrip 与 TileWidth/TileLength 不得同在场 (条带
 * 与瓷砖布局互斥)。strict_bits_value_domain: 逐样本
 * (BitsPerSample/SampleFormat count=1 广播展开) 值域联动:
 * SampleFormat=3 (浮点) 须 bits 为 16 或 32; =5/6 (复数)
 * 须 bits 为偶数; Min/MaxSampleValue 在场且 bits<16 时
 * 须不超 2^bits-1; SMin/SMax 在场时无符号(1)须
 * 0<=smin 且 smax<=2^bits-1, 有符号(2)须落在
 * [-(2^(bits-1)), 2^(bits-1)-1]。违例编码响亮 -EINVAL,
 * rejected_encodes 计数、帧不计数、不产出不一致 APP1;
 * 清除本面后恢复声明面原口径。真档 set -ENOSYS 不入账;
 * 已设后切真档 encode -ENOSYS 不冒充。 */
typedef struct {
    int set;
    int strict_palette_colormap;
    int strict_planar_layout;
    int strict_bits_value_domain;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext23;
int uk_dv_camera_set_exif_ext23(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext23 *in);
int uk_dv_camera_get_exif_ext23(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext23 *out);
int uk_dv_camera_clear_exif_ext23(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase29 EXIF 复数/未定义格式/值域一致性严格面
 * (销 ext23 还缺三面): 与 phase5-28 独立面 (各自写/读/删互
 * 不连带; 任一已设虚拟编码即注入 APP1; close/factory_reset
 * 连带真删)。本面不新增标签, 是编码期跨面一致性策略: 三
 * 严格开关各 0/1 且至少一开, 坏写入不入账。
 * strict_complex_domain: SampleFormat=5 (复数整数) 须 bits
 * 为偶数且分量位宽 bits/2>=2, SMin/SMax 在场须落在分量
 * 有符号值域 [-(2^(c-1)), 2^(c-1)-1] (c=bits/2, 模型口径:
 * SMin/SMax 声明分量域); =6 (复数浮点) 须 bits=32 (双
 * 16 位半精度分量, bits 上限 32 故双 32 分量不可声明明示),
 * SMin/SMax 须 smin<=smax 由 consistency 面执法。
 * strict_undefined_format: SampleFormat=4 (未定义) 的样本
 * 不得同在场 Min/Max/SMin/SMax 值域声明 (未定义格式无值
 * 域, 声明即不一致; count=1 广播展开逐样本)。
 * strict_domain_consistency: Min/Max、SMin/SMax 须成对
 * 在场 (单边值域声明不一致; 逐项顺序已由 ext16/ext17
 * setter 执法不重复); ColorMap 在场时 BitsPerSample
 * count>1 须全元相等 (异值时色表条目对哪一元无定义, 销
 * ext23 只认首元)。违例编码响亮 -EINVAL, rejected_encodes
 * 计数、帧不计数、不产出不一致 APP1; 清除本面后恢复声明
 * 面原口径。真档 set -ENOSYS 不入账; 已设后切真档 encode
 * -ENOSYS 不冒充。 */
typedef struct {
    int set;
    int strict_complex_domain;
    int strict_undefined_format;
    int strict_domain_consistency;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext24;
int uk_dv_camera_set_exif_ext24(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext24 *in);
int uk_dv_camera_get_exif_ext24(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext24 *out);
int uk_dv_camera_clear_exif_ext24(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase30 EXIF 响应曲线联动严格面 (销 ext24 还缺
 * 未定义格式与 TransferFunction/GrayResponseCurve 联动):
 * 与 phase5-29 独立面 (各自写/读/删互不连带; 任一已设虚拟
 * 编码即注入 APP1; close/factory_reset 连带真删)。本面不
 * 新增标签, 是编码期跨面一致性策略: 三严格开关各 0/1 且
 * 至少一开, 坏写入不入账。strict_gray_response:
 * GrayResponseCurve 在场须 PhotometricInterpretation=0/1
 * (灰度; 光度缺席同违例), GrayResponseUnit 在场须曲线
 * 同在场 (单位无曲线无所指), BitsPerSample 在场时曲线
 * 条目须恰等于 2^bits (首元/广播值, 条目上限 16 故
 * bits>4 恒违例, 模型口径)。strict_transfer_function:
 * TransferFunction 在场 (本面恒 768=3 通道) 须光度分量
 * 数=3 (2/6/8; 光度缺席同违例), SamplesPerPixel 在场
 * 须 >=3; TransferRange 在场须 TransferFunction 同在场
 * (范围无函数无所指)。strict_undefined_curves: 任一样本
 * SampleFormat=4 (未定义, count=1 广播展开) 时不得同
 * 在场 GrayResponseCurve/GrayResponseUnit/
 * TransferFunction/TransferRange (未定义样本无响应曲线)。
 * 违例编码响亮 -EINVAL, rejected_encodes 计数、帧不
 * 计数、不产出不一致 APP1; 清除本面后恢复声明面原口径。
 * 真档 set -ENOSYS 不入账; 已设后切真档 encode -ENOSYS
 * 不冒充。 */
typedef struct {
    int set;
    int strict_gray_response;
    int strict_transfer_function;
    int strict_undefined_curves;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext25;
int uk_dv_camera_set_exif_ext25(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext25 *in);
int uk_dv_camera_get_exif_ext25(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext25 *out);
int uk_dv_camera_clear_exif_ext25(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase31 EXIF 响应曲线数值联动严格面 (销 ext25
 * 还缺 TransferRange 数值与传递函数值域联动): 与 phase5-30
 * 独立面 (各自写/读/删互不连带; 任一已设虚拟编码即注入
 * APP1; close/factory_reset 连带真删)。本面不新增标签, 是
 * 编码期跨面数值一致性策略: 三严格开关各 0/1 且至少一开,
 * 坏写入不入账。strict_transfer_range_values: TransferRange
 * 在场须 TransferFunction 同在场; BitsPerSample 在场时每通道
 * range hi 须不超样本值域上限 (bits>=16 时 65535, 否则
 * 2^bits-1, 首元/广播值, 模型口径)。strict_gray_curve_
 * endpoints: GrayResponseCurve 在场须 GrayResponseUnit 同
 * 在场 (曲线数值无单位无所指), 且曲线严格递增 (相邻平坦
 * 即退化段, setter 单调不减之上收紧)。strict_transfer_
 * endpoints: TransferFunction 每通道须首<末 (非退化);
 * TransferRange 同在场时每通道端点须落在 range 按样本值域
 * 缩放到 16 位的 [lo,hi] 内 (bits 缺席按 8 位缩放, bits>=16
 * 原值, 模型口径)。违例编码响亮 -EINVAL, rejected_encodes
 * 计数、帧不计数、不产出不一致 APP1; 清除本面后恢复声明
 * 面原口径。真档 set -ENOSYS 不入账; 已设后切真档 encode
 * -ENOSYS 不冒充。 */
typedef struct {
    int set;
    int strict_transfer_range_values;
    int strict_gray_curve_endpoints;
    int strict_transfer_endpoints;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext26;
int uk_dv_camera_set_exif_ext26(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext26 *in);
int uk_dv_camera_get_exif_ext26(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext26 *out);
int uk_dv_camera_clear_exif_ext26(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase32 EXIF 逐通道/密度/码点严格面 (销 ext26
 * 还缺逐通道异 bits 只认首元、UserComment UNICODE 代理对
 * 往返未专项): 与 phase5-31 独立面 (各自写/读/删互不连带;
 * 任一已设虚拟编码即注入 APP1; close/factory_reset 连带
 * 真删)。本面不新增标签, 是编码期跨面一致性策略: 三严格
 * 开关各 0/1 且至少一开, 坏写入不入账。
 * strict_per_channel_bits: TransferFunction/TransferRange
 * 在场且 BitsPerSample count>1 时 count 须 >=3 (逐通道声明
 * 不全即违例), 每通道 range hi 须不超该通道 bits 值域
 * (bits>=16 时 65535 否则 2^bits-1), TF 端点须落在该通道
 * range 按该通道值域缩放的 [lo,hi] 内 (模型口径)。
 * strict_gray_density_values: GrayResponseCurve 在场须
 * GrayResponseUnit 同在场, 且末值密度不超 4.0 (unit
 * 1..5 缩放 10/1000/10000/100000/1000000, 模型口径)。
 * strict_usercomment_codepoints: UserComment UNICODE 在场
 * 时解码码点不得为私用区 (E000-F8FF/F0000-FFFFD/
 * 100000-10FFFD)、非字符 (FDD0-FDEF 及 xFFFE/xFFFF)
 * 或 >0x2FFFF 未分配高平面 (代理对真解码, 模型口径)。
 * 违例编码响亮 -EINVAL, rejected_encodes 计数、帧不计数;
 * 清除本面后恢复声明面原口径。真档 set -ENOSYS 不入账;
 * 已设后切真档 encode -ENOSYS 不冒充。 */
typedef struct {
    int set;
    int strict_per_channel_bits;
    int strict_gray_density_values;
    int strict_usercomment_codepoints;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext27;
int uk_dv_camera_set_exif_ext27(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext27 *in);
int uk_dv_camera_get_exif_ext27(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext27 *out);
int uk_dv_camera_clear_exif_ext27(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase33 EXIF alpha/XMP/ICC 严格面 (销 ext27
 * 还缺 bits count=4 第四通道 alpha 值域未专项、XMLPacket
 * XMP 语义未解析、InterColorProfile ICC tag 表未解析之
 * 头语义面): 与 phase5-32 独立面 (各自写/读/删互不连带;
 * 任一已设虚拟编码即注入 APP1; close/factory_reset 连带
 * 真删)。本面不新增标签, 是编码期跨面一致性策略: 三严格
 * 开关各 0/1 且至少一开, 坏写入不入账。
 * strict_alpha_channel_bits: ExtraSamples 在场 (alpha 声明)
 * 须 BitsPerSample count=4 且 SamplesPerPixel=4, 第四元
 * 为 alpha 位深; ExtraSamples 首元须 1/2 (关联/非关联
 * alpha, 0 未指明不算 alpha 声明); Min/MaxSampleValue
 * count=4 时 alpha max 须不超 alpha 值域 (bits>=16 时
 * 65535 否则 2^bits-1); 反之 bits count=4 而无
 * ExtraSamples 在场亦违例 (第四通道无所指, 模型口径)。
 * strict_xmlpacket_semantics: XMLPacket 在场须含 xmpmeta
 * 开标签与 rdf:RDF 元素且 xmpmeta 在 rdf:RDF 之前、含
 * 对应闭合 (</x:xmpmeta> 或 </rdf:RDF>), 仅包形不算
 * XMP 语义 (子串序模型口径, 不冒充完整 XML 解析)。
 * strict_icc_header_semantics: InterColorProfile 在场须
 * len>=40 (容纳签名域), 版本主号 (byte8) 须 2 或 4,
 * 数据色彩空间 (16..19) 须 RGB /GRAY/CMYK/Lab /XYZ
 * 之一, PCS (20..23) 须 XYZ /Lab 之一, 签名 (36..39)
 * 须 acsp (ICC 头语义模型口径, tag 表仍未解析)。
 * 违例编码响亮 -EINVAL, rejected_encodes 计数、帧不计数;
 * 清除本面后恢复声明面原口径。真档 set -ENOSYS 不入账;
 * 已设后切真档 encode -ENOSYS 不冒充。 */
typedef struct {
    int set;
    int strict_alpha_channel_bits;
    int strict_xmlpacket_semantics;
    int strict_icc_header_semantics;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext28;
int uk_dv_camera_set_exif_ext28(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext28 *in);
int uk_dv_camera_get_exif_ext28(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext28 *out);
int uk_dv_camera_clear_exif_ext28(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase34 EXIF MakerNote/XMP属性/ICC头扩展严格面
 * (销 ext28 还缺 MakerNote 厂商结构化解析、XMLPacket 完整
 * XMP 属性语义、ICC 头 40..63 域语义): 与 phase5-33 独立面
 * (各自写/读/删互不连带; 任一已设虚拟编码即注入 APP1;
 * close/factory_reset 连带真删)。本面不新增标签, 是编码期
 * 跨面一致性策略: 三严格开关各 0/1 且至少一开, 坏写入不入账。
 * strict_makernote_structure: MakerNote 在场须二形之一:
 * TIFF 形 (II*\0/MM\0* + IFD 偏移在界内, 条目数/条目表/
 * next 偏移在界内, 每条 tag 非零、type 1..12、count>=1)
 * 或厂商形 (>=3 位字母起头的可打印厂商 token + NUL 分隔 +
 * 其后至少一字节载荷); 无结构二进制拒 (模型口径, 不冒充
 * 各厂商私有条目语义)。
 * strict_xmp_attributes: XMLPacket 在场须带引号的
 * xmlns:x=" 与 xmlns:rdf=" 命名空间声明、含 rdf:Description
 * 元素、双引号配平 (属性语义模型口径, 不冒充完整 XML 解析)。
 * strict_icc_header_extended: InterColorProfile 在场须
 * len>=64 容纳头扩展域; 平台签名 (40..43) 全零或可打印,
 * profile flags (44..47) 仅低两位 (embedded/independent)
 * 其余保留位零, 制造商/型号签名 (48..51/52..55) 全零或
 * 可打印, device attributes (56..63) 仅低四位其余保留
 * 位零 (ICC 头扩展模型口径, tag 表仍未解析: 本面缓冲
 * 上限 64 小于真 ICC 头 128, 不冒充 tag 表)。
 * 违例编码响亮 -EINVAL, rejected_encodes 计数、帧不计数;
 * 清除本面后恢复声明面原口径。真档 set -ENOSYS 不入账;
 * 已设后切真档 encode -ENOSYS 不冒充。 */
typedef struct {
    int set;
    int strict_makernote_structure;
    int strict_xmp_attributes;
    int strict_icc_header_extended;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext29;
int uk_dv_camera_set_exif_ext29(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext29 *in);
int uk_dv_camera_get_exif_ext29(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext29 *out);
int uk_dv_camera_clear_exif_ext29(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase35 EXIF 合成曝光/XMP属性值/ICC日期严格面
 * (销 ext29 还缺 SourceExposureTimes 详细格式、XMLPacket
 * 属性值语义、ICC 头日期域): 与 phase5-34 独立面 (各自
 * 写/读/删互不连带; 任一已设虚拟编码即注入 APP1;
 * close/factory_reset 连带真删)。本面不新增标签, 是编码期
 * 跨面一致性策略: 三严格开关各 0/1 且至少一开, 坏写入不入账。
 * strict_source_exposure_times: SourceExposureTimes 在场须
 * len 为 8 的倍数且 >=8, 每 8B 为小端 u32 分子/u32 分母
 * 有理秒数, 分子分母均正且单项 <=3600 秒 (模型口径,
 * 标准未定详细格式, 不冒充厂商格式)。
 * strict_xmp_attr_values: XMLPacket 在场须 xmlns:x/xmlns:rdf
 * 声明值非空且各恰声明一次, 引号属性值内无裸 '<', '&'
 * 须为合法实体 (amp/lt/gt/quot/apos/#十进制/#x十六进制
 * 且以 ';' 收尾) (属性值模型口径, 不冒充完整 XML 解析)。
 * strict_icc_datetime: InterColorProfile 在场须 len>=36,
 * 头日期域 (24..35, 六个大端 u16 年/月/日/时/分/秒) 须
 * 年 1990..2100、月 1..12、日合当月天数 (含闰年)、
 * 时 0..23、分秒 0..59 (ICC 头日期模型口径, tag 表仍
 * 未解析: 缓冲上限 64 小于真 ICC 头 128)。
 * 违例编码响亮 -EINVAL, rejected_encodes 计数、帧不计数;
 * 清除本面后恢复声明面原口径。真档 set -ENOSYS 不入账;
 * 已设后切真档 encode -ENOSYS 不冒充。 */
typedef struct {
    int set;
    int strict_source_exposure_times;
    int strict_xmp_attr_values;
    int strict_icc_datetime;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext30;
int uk_dv_camera_set_exif_ext30(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext30 *in);
int uk_dv_camera_get_exif_ext30(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext30 *out);
int uk_dv_camera_clear_exif_ext30(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase36 EXIF XMP元素/MakerNote条目/条带瓷砖几何严格面
 * (销 ext30 还缺 XMLPacket 元素内容语义、MakerNote 条目级
 * 语义、Strip/Tile 数据几何面): 与 phase5-35 独立面 (各自
 * 写/读/删互不连带; 任一已设虚拟编码即注入 APP1;
 * close/factory_reset 连带真删)。本面不新增标签, 是编码期
 * 跨面一致性策略: 三严格开关各 0/1 且至少一开, 坏写入不入账。
 * strict_xmp_element_content: XMLPacket 在场须元素栈配平
 * (开/闭/自闭合、处理指令/注释/CDATA 形制、属性引号内
 * '>' 不误判标签尾), rdf:Description 在场且带属性或子
 * 元素/非空文本内容, 文本 '&' 须合法实体、无 ']]>' 与
 * C0 控制 (tab/LF/CR 除外) (元素内容模型口径, 不冒充
 * 完整 XML 命名空间解析)。
 * strict_makernote_entries: MakerNote 在场须 TIFF 形条目级
 * 可解析 (厂商不透明形拒): IFD 链 <=4 且不环, 每 IFD
 * 条目 >=1、tag 严格升序 (重复/乱序拒)、type 1..12、
 * count>=1, 值总长 >4 时值偏移不落表头/条目表且
 * 偏移+总长不越界 (条目模型口径, 不冒充厂商私有语义)。
 * strict_strip_tile_frame_geometry: RowsPerStrip 在场须
 * 不超编码帧高; TileWidth/TileLength 在场须各不超编码
 * 帧宽/帧高; 条带与瓷砖不得同在场 (声明几何不超帧的
 * 模型口径, 不冒充 StripOffsets/TileOffsets 数据面)。
 * 违例编码响亮 -EINVAL, rejected_encodes 计数、帧不计数;
 * 清除本面后恢复声明面原口径。真档 set -ENOSYS 不入账;
 * 已设后切真档 encode -ENOSYS 不冒充。 */
typedef struct {
    int set;
    int strict_xmp_element_content;
    int strict_makernote_entries;
    int strict_strip_tile_frame_geometry;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext31;
int uk_dv_camera_set_exif_ext31(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext31 *in);
int uk_dv_camera_get_exif_ext31(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext31 *out);
int uk_dv_camera_clear_exif_ext31(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase37 EXIF XMP命名空间/ICC tag表/条带瓷砖整除覆盖严格面
 * (销 ext31 还缺 XMLPacket 完整命名空间/属性重复语义、
 * InterColorProfile ICC tag 表解析、Strip/Tile 数据面之
 * 整除覆盖面): 与 phase5-36 独立面 (各自写/读/删互不
 * 连带; 任一已设虚拟编码即注入 APP1; close/factory_reset
 * 连带真删)。本面不新增标签, 是编码期跨面一致性策略:
 * 三严格开关各 0/1 且至少一开, 坏写入不入账。
 * strict_xmp_namespace_dupattr: XMLPacket 在场须逐元素
 * 属性名不重复 (含 xmlns 声明重复), 元素/属性前缀须由
 * 本元素或祖先 xmlns:前缀 声明 (xml 前缀隐含), 名字至多
 * 一冒号且两段非空, xmlns:xmlns 拒、xmlns:xml 须恰
 * XML 命名空间 URI、任一前缀不得绑 xmlns 命名空间 URI、
 * 前缀声明 URI 不得空 (命名空间作用域栈模型口径)。
 * strict_icc_tag_table: InterColorProfile 在场须 len>=132
 * (真 ICC 头 128+tag 计数), tag 数 1..16 且表不越界,
 * 逐 tag 签名可打印非全空不重复, 数据偏移 4 对齐且不落
 * 头/tag 表、尺寸 >=8 且不越界, 数据类型签名可打印、
 * 保留 4 字节须零, 不同 tag 数据区不得部分重叠 (完全
 * 同区共享放行) (tag 表模型口径, 不冒充各 tag 语义)。
 * strict_strip_tile_exact_coverage: RowsPerStrip 在场须
 * 整除编码帧高; TileWidth/TileLength 在场须各整除编码
 * 帧宽/帧高; 条带与瓷砖不得同在场 (整除覆盖模型口径,
 * 不冒充 StripOffsets/TileOffsets 数据偏移面)。
 * 违例编码响亮 -EINVAL, rejected_encodes 计数、帧不计数;
 * 清除本面后恢复声明面原口径。真档 set -ENOSYS 不入账;
 * 已设后切真档 encode -ENOSYS 不冒充。 */
typedef struct {
    int set;
    int strict_xmp_namespace_dupattr;
    int strict_icc_tag_table;
    int strict_strip_tile_exact_coverage;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext32;
int uk_dv_camera_set_exif_ext32(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext32 *in);
int uk_dv_camera_get_exif_ext32(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext32 *out);
int uk_dv_camera_clear_exif_ext32(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase38 EXIF ICC tag数据语义/单通道Transfer/
 * MakerNote厂商头严格面 (销 ext32 还缺 ICC 各 tag 数据语义、
 * 单通道 TransferFunction (256) 声明面、MakerNote 厂商私有
 * 条目语义之厂商头面): 与 phase5-37 独立面 (各自写/读/删
 * 互不连带; 任一已设虚拟编码即注入 APP1; close/
 * factory_reset 连带真删)。本面不新增标签, 是编码期跨面
 * 一致性策略: 三严格开关各 0/1 且至少一开, 坏写入不入账。
 * strict_icc_tag_semantics: InterColorProfile 在场须 tag 表
 * 可解析 (同 ext32 表形) 且逐 tag 数据语义成立: desc 须
 * desc/mluc 型 (desc 型 ASCII 计数在界内、串可打印 NUL
 * 终止; mluc 型记录数>=1、记录表在界内、串偏移/长在界内),
 * wtpt/bkpt/rXYZ/gXYZ/bXYZ 须 XYZ 型尺寸>=20 且三 s15Fixed16
 * 分量非负、wtpt 的 Y 在 (0,2], rTRC/gTRC/bTRC/kTRC 须
 * curv/para 型 (curv 尺寸恰 12+2*计数; para 功能型 0..4 且
 * 尺寸够参数), cprt 须 text/mluc 型 (text 可打印 NUL 终止);
 * mntr/scnr/prtr 类须 desc+wtpt 同在场 (tag 数据语义模型
 * 口径, 不冒充完整 ICC 色彩管理)。
 * strict_transfer_channel_match: TransferFunction 在场须
 * 通道数 (256=1/768=3) 与光度分量数相等 (256 须 1 分量
 * 类、768 须 3 分量类), SamplesPerPixel 在场须 >=通道数,
 * TransferRange 在场须 TransferFunction 同在场 (单通道
 * 声明面 phase38 已建, 本面执法其联动)。
 * strict_makernote_vendor_header: MakerNote 在场须已知厂商
 * 头形之一: Canon "Canon\0" 后 TIFF 形或条目计数在界内,
 * Nikon "Nikon\0" + 版本 2B + TIFF 形偏移在界内, Fujifilm
 * "FUJIFILM" + 12B 头后 IFD 偏移在界内, Olympus
 * "OLYMP\0"/"OM SYSTEM\0" 后条目计数在界内, Sony
 * "SONY DSC \0" 后条目计数在界内, Panasonic
 * "Panasonic\0" 后条目计数在界内, Pentax "PENTAX \0"/
 * "AOC\0" 后条目计数在界内 (厂商头模型口径, 不冒充各
 * 厂商私有条目全语义; 无厂商头 TIFF 形/不透明形本面拒)。
 * 违例编码响亮 -EINVAL, rejected_encodes 计数、帧不计数;
 * 清除本面后恢复声明面原口径。真档 set -ENOSYS 不入账;
 * 已设后切真档 encode -ENOSYS 不冒充。 */
typedef struct {
    int set;
    int strict_icc_tag_semantics;
    int strict_transfer_channel_match;
    int strict_makernote_vendor_header;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext33;
int uk_dv_camera_set_exif_ext33(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext33 *in);
int uk_dv_camera_get_exif_ext33(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext33 *out);
int uk_dv_camera_clear_exif_ext33(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase39 EXIF 厂商条目/mluc记录/JPEG过程严格面:
 * 与 phase5-38 独立面 (各自写/读/删互不连带; 任一已设虚拟
 * 编码即注入 APP1, 基础未设时 Orientation 缺省 1;
 * close/factory_reset 连带真删)。本面不新增标签, 是编码期
 * 跨面一致性策略: 三严格开关各 0/1 且至少一开, 坏写入不入账。
 * strict_makernote_vendor_entries: MakerNote 在场须已知厂商
 * 头形 (同 ext33) 且条目表逐条成立: tag 非零严格递增、
 * type 1..12、count>0, 值总长 >4 时值偏移在界内且不落
 * 条目表区 (计数形/Fujifilm 偏移相对 MakerNote 起点小端,
 * Nikon 相对其 TIFF 起点按 TIFF 字节序; 厂商条目模型口径,
 * 不冒充各厂商私有 tag 语义), next IFD 偏移 0 或指向界内
 * 另一条目表 (链 <=4、无环, 逐表同校验)。
 * strict_icc_mluc_records: InterColorProfile 的 desc/cprt
 * mluc 型 tag 在场须记录逐条成立: 语言码小写两字母、国家码
 * 大写两字母或双零、(语言,国家) 不重复, 串偏移不落记录表、
 * 串长偶数在界内, UTF-16BE 单元无 NUL/C0 (tab 除外)、
 * 代理对成对 (mluc 记录模型口径, 不冒充完整 ICC 色彩管理)。
 * strict_jpeg_proc_linkage: JPEGLosslessPredictors 在场须
 * JPEGProc=14, JPEGProc=14 须 predictors 在场,
 * JPEGPointTransforms 在场须 predictors 同在场,
 * JPEGRestartInterval>0 须 JPEGProc 在场。
 * 违例编码响亮 -EINVAL, rejected_encodes 计数、帧不计数;
 * 清除本面后恢复声明面原口径。真档 set -ENOSYS 不入账;
 * 已设后切真档 encode -ENOSYS 不冒充。 */
typedef struct {
    int set;
    int strict_makernote_vendor_entries;
    int strict_icc_mluc_records;
    int strict_jpeg_proc_linkage;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext34;
int uk_dv_camera_set_exif_ext34(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext34 *in);
int uk_dv_camera_get_exif_ext34(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext34 *out);
int uk_dv_camera_clear_exif_ext34(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase40 EXIF 条带/瓷砖/JPEG表数据偏移面
 * (销 ext34 还缺 StripOffsets/StripByteCounts/TileOffsets/
 * TileByteCounts/JPEGQTables/JPEGDCTables/JPEGACTables/
 * JPEGTables 数据偏移面): 与 phase5-39 独立面 (各自写/读/删
 * 互不连带; 任一已设虚拟编码即注入 APP1, 基础未设时
 * Orientation 缺省 1; close/factory_reset 连带真删)。
 * 数据真入 APP1 TIFF 数据区, 偏移标签 (LONG) 指向真数据,
 * 不声明无数据偏移: StripOffsets 0x0111/StripByteCounts
 * 0x0117 (strip_count 0=缺席否则 1..4, 每条 1..64B),
 * TileOffsets 0x0144/TileByteCounts 0x0145 (tile 同口径),
 * JPEGTables 0x015B (len 0=缺席否则 1..256B),
 * JPEGQTables 0x0207/JPEGDCTables 0x0208/JPEGACTables
 * 0x0209 (各 len 0=缺席否则 1..128B, 单表偏移 LONG)。
 * count/len 后数据须零; 至少一项在场否则 -EINVAL, 坏写入
 * 不入账 (数据为声明载荷原样入 APP1, 不冒充主图条带/
 * 瓷砖像素或编码器实际 Huffman/量化表)。
 * 真档 set -ENOSYS 不入账; 已设后切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    uint32_t strip_count;
    uint32_t strip_len[4];
    uint8_t strip_data[4][64];
    uint32_t tile_count;
    uint32_t tile_len[4];
    uint8_t tile_data[4][64];
    uint32_t jpeg_tables_len;
    uint8_t jpeg_tables[256];
    uint32_t jpeg_q_len;
    uint8_t jpeg_q_tables[128];
    uint32_t jpeg_dc_len;
    uint8_t jpeg_dc_tables[128];
    uint32_t jpeg_ac_len;
    uint8_t jpeg_ac_tables[128];
    uint64_t exif_frames;
} uk_dv_camera_exif_ext35;
int uk_dv_camera_set_exif_ext35(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext35 *in);
int uk_dv_camera_get_exif_ext35(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext35 *out);
int uk_dv_camera_clear_exif_ext35(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase41 EXIF 条带/瓷砖几何与 JPEG 表严格面:
 * 与 phase5-40 独立面 (各自写/读/删互不连带; 任一已设虚拟
 * 编码即注入 APP1, 基础未设时 Orientation 缺省 1;
 * close/factory_reset 连带真删)。本面不新增标签, 是编码期
 * 跨面一致性策略: 三严格开关各 0/1 且至少一开, 坏写入不入账。
 * strict_strip_tile_data_geometry: ext35 条带与瓷砖数据
 * 不得同在场; 条带在场须 ext16 RowsPerStrip 在场且
 * strip_count == ceil(编码高/RowsPerStrip); 瓷砖在场须
 * ext16 TileWidth/TileLength 在场且 tile_count ==
 * ceil(编码宽/TileWidth)*ceil(编码高/TileLength)
 * (几何计数模型口径, 不冒充主图像素已按条带/瓷砖编码)。
 * strict_jpeg_table_structure: JPEGTables 在场须缩略表流
 * 形 (SOI + 至少一 DQT/DHT 段逐段长度在界内 + EOI 恰收尾);
 * JPEGQTables 在场须长为 64 的倍数且逐字节非零 (8 位量化
 * 表模型口径); JPEGDCTables/JPEGACTables 在场须 Huffman
 * 形 (16 计数和 == 长-16 且和 >0)。
 * strict_jpeg_table_proc_linkage: ext35 任一 JPEG 表在场
 * 须 ext17 JPEGProc 在场 (1/14), DC/AC 表须同在场或同
 * 缺席, ext10 Compression 在场须 6/7 (JPEG 压缩)。
 * 违例编码响亮 -EINVAL, rejected_encodes 计数、帧不计数;
 * 清除本面后恢复声明面原口径。真档 set -ENOSYS 不入账;
 * 已设后切真档 encode -ENOSYS 不冒充。 */
typedef struct {
    int set;
    int strict_strip_tile_data_geometry;
    int strict_jpeg_table_structure;
    int strict_jpeg_table_proc_linkage;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext36;
int uk_dv_camera_set_exif_ext36(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext36 *in);
int uk_dv_camera_get_exif_ext36(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext36 *out);
int uk_dv_camera_clear_exif_ext36(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase42 EXIF JPEG表与编码器逐值对拍/条带瓷砖
 * 字节总数与压缩扫描数据长对拍严格面 (销 phase41 还缺
 * JPEG 表与编码器实际 Huffman/量化表逐值对拍、条带/瓷砖
 * 字节数与压缩后实际数据长对拍): 与 phase5-41 独立面
 * (各自写/读/删互不连带; 任一已设虚拟编码即注入 APP1,
 * 基础未设时 Orientation 缺省 1; close/factory_reset
 * 连带真删)。本面不新增标签, 是编码期跨面一致性策略:
 * 三严格开关各 0/1 且至少一开, 坏写入响亮 -EINVAL 不入账。
 * strict_jpeg_table_encoder_match: ext35 在场表逐值对拍
 * 本编码器实际表 (按当前 quality 步长: 亮度 qstep/色度
 * 2*qstep 钳 255 平坦量化; DC 定长 Huffman 计数[3]=12+
 * 符号 0..11 共 28B; AC 定长 Huffman 计数[7]=162+符号
 * EOB/run-size/ZRL 共 178B, ext35 AC 上限 128B 故声明
 * 须为实际表精确前缀 17..128B, 不冒充全表):
 * JPEGQTables 长 64 全亮度步长或 128 亮度+色度步长;
 * JPEGDCTables 长 28 逐字节同实际 DC 表; JPEGACTables
 * 逐字节同实际 AC 表前缀; JPEGTables 流每段对拍实际段
 * (DQT id0/1 段长 67 步长全同, DHT id0x00/0x01 段长 31
 * DC 表全同, DHT id0x10/0x11 段长 181 AC 表全同, 未知
 * id/重复段拒)。
 * strict_jpeg_table_presence_complete: 四表 (JPEGTables/
 * Q/DC/AC) 须全在场, 缺一编码拒 (完整表声明口径)。
 * strict_strip_tile_byte_total_match: ext35 条带/瓷砖在场
 * 时其字节总数 (strip_len+tile_len 和) 须恰等于本次编码
 * 熵扫描数据长 (SOS 段后至 EOI 前, 编码后对拍, 违例
 * 不计数响亮 -EINVAL; 总数上限 512B, 扫描更长帧本面
 * 不可满足如实拒, 不冒充条带内容即扫描字节)。
 * 违例 rejected_encodes 计数、帧不计数; 清除本面后恢复
 * 声明面原口径。真档 set -ENOSYS 不入账; 已设后切真档
 * encode -ENOSYS 不冒充。 */
typedef struct {
    int set;
    int strict_jpeg_table_encoder_match;
    int strict_jpeg_table_presence_complete;
    int strict_strip_tile_byte_total_match;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext37;
int uk_dv_camera_set_exif_ext37(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext37 *in);
int uk_dv_camera_get_exif_ext37(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext37 *out);
int uk_dv_camera_clear_exif_ext37(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase43 EXIF 条带/瓷砖内容逐字节对拍扫描数据/
 * AC 全表经流段声明/流 Huffman 对完整严格面 (销 phase42
 * 还缺 AC 声明表只精确前缀、条带/瓷砖只对拍字节总数):
 * 与 phase5-42 独立面 (各自写/读/删互不连带; 任一已设
 * 虚拟编码即注入 APP1, 基础未设时 Orientation 缺省 1;
 * close/factory_reset 连带真删)。本面不新增标签, 是编码期
 * 跨面一致性策略: 三严格开关各 0/1 且至少一开, 坏写入
 * 响亮 -EINVAL 不入账。严格面要求对应 ext35 声明在场,
 * 缺声明编码拒 (不空过)。
 * strict_strip_tile_content_match: ext35 条带/瓷砖数据须
 * 在场, 且条带数据按序拼接后接瓷砖数据按序拼接, 与本次
 * 编码熵扫描数据 (SOS 段后至 EOI 前) 逐字节全等 (编码后
 * 对拍, 总数上限 512B, 扫描更长帧不可满足如实拒; 内容
 * 即扫描字节的模型口径, 不冒充主图像素条带编码)。
 * strict_jpeg_ac_full_table_stream: ext35 JPEGTables 流须
 * 在场且含 DHT AC 段 (id 0x10/0x11, 段长 181) 其 178B
 * 表与编码器实际 AC 全表逐字节全等 (补 ext35 AC 声明
 * 上限 128B 只前缀的缺口), 流其余段同 phase42 逐段对拍;
 * ext35 JPEGACTables 前缀在场须与流内 AC 全表同前缀。
 * strict_jpeg_stream_huffman_pair_complete: JPEGTables 流
 * 须同时含 DC DHT 段 (0x00/0x01) 与 AC DHT 段且逐段
 * 对拍编码器实际表 (DC 段 33B + AC 段 183B + SOI/EOI
 * 220B 在 ext35 流上限 256B 内; 再加 DQT 段超上限,
 * 完整六段流不可声明如实登记)。
 * 违例 rejected_encodes 计数、帧不计数; 清除本面后恢复
 * 声明面原口径。真档 set -ENOSYS 不入账; 已设后切真档
 * encode -ENOSYS 不冒充。 */
typedef struct {
    int set;
    int strict_strip_tile_content_match;
    int strict_jpeg_ac_full_table_stream;
    int strict_jpeg_stream_huffman_pair_complete;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext38;
int uk_dv_camera_set_exif_ext38(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext38 *in);
int uk_dv_camera_get_exif_ext38(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext38 *out);
int uk_dv_camera_clear_exif_ext38(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase44 EXIF ext 数据面扩容 (销 phase43 还缺
 * 完整六段 JPEGTables 流超 ext35 流上限 256B 不可声明、
 * 条带/瓷砖内容上限 512B 扫描更长帧不可满足): 大数据面
 * 与 phase5-43 独立写/读/删 (close/factory_reset 连带真删;
 * 任一已设虚拟编码即注入 APP1, 基础未设 Orientation 缺省 1)。
 * 容量: 条带/瓷砖各 4 块 x256B, JPEGTables <=1024B,
 * JPEGQ/DC/AC 各 <=256B (AC 全表 178B 可直声明, 不再只
 * 精确前缀); 数据真入 APP1 同 ext35 标签 (StripOffsets/
 * StripByteCounts/TileOffsets/TileByteCounts/JPEGTables/
 * JPEGQTables/JPEGDCTables/JPEGACTables), 故与 ext35 同在场
 * 编码响亮 -EINVAL 不双发同标签 (rejected 计数)。
 * 三严格开关各 0/1 (可全关只作大数据声明面), 坏写入
 * -EINVAL 不入账, 至少一项数据在场, len/count 后须零:
 * strict_six_segment_stream_complete: JPEGTables 流须含
 * DQT0/1+DC0/1+AC0/1 六段全且逐段对拍编码器实际表;
 * strict_ac_full_table_direct: JPEGACTables 须 178B 全表
 * 逐字节同编码器实际 AC 表;
 * strict_large_content_match: 条带/瓷砖数据须在场且按序
 * 拼接 (条带后接瓷砖, 总数上限 2048B) 与本次编码熵扫描
 * 数据逐字节全等 (编码后对拍; 内容即扫描字节模型口径)。
 * 严格面要求对应数据在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    uint32_t strip_count;
    uint32_t strip_len[4];
    uint8_t strip_data[4][256];
    uint32_t tile_count;
    uint32_t tile_len[4];
    uint8_t tile_data[4][256];
    uint32_t jpeg_tables_len;
    uint8_t jpeg_tables[1024];
    uint32_t jpeg_q_len;
    uint8_t jpeg_q_tables[256];
    uint32_t jpeg_dc_len;
    uint8_t jpeg_dc_tables[256];
    uint32_t jpeg_ac_len;
    uint8_t jpeg_ac_tables[256];
    int strict_six_segment_stream_complete;
    int strict_ac_full_table_direct;
    int strict_large_content_match;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext39;
int uk_dv_camera_set_exif_ext39(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext39 *in);
int uk_dv_camera_get_exif_ext39(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext39 *out);
int uk_dv_camera_clear_exif_ext39(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase45 EXIF JIS X 0212/ext39 瓷砖与混合内容
 * 严格面 (销 phase44 还缺 JIS X 0212 文本面、ext39 瓷砖大
 * 内容与条带瓷砖混合拼接未门禁): 与 phase5-44 独立面
 * (各自写/读/删互不连带; 任一已设虚拟编码即注入 APP1,
 * 基础未设 Orientation 缺省 1; close/factory_reset 连带
 * 真删)。本面不新增标签, 是编码期跨面一致性策略: 三严格
 * 开关各 0/1 且至少一开, 坏写入响亮 -EINVAL 不入账。
 * strict_jis_x0212_present: ext11 UserComment 须在场且
 * 字符集 JIS, 字节含至少一段非空 ESC$(D ... ESC(B/J
 * JIS X 0212 段 (双字节 0x21..0x7E 成对; 基础 JIS 校验
 * 同步扩收 X 0212 段, 未回 ASCII 态/奇字节仍拒)。
 * strict_ext39_tile_content_match: ext39 须在场且只有
 * 瓷砖数据 (tile_count>0, strip_count=0), 瓷砖按序拼接
 * 与本次编码熵扫描数据逐字节全等 (编码后对拍)。
 * strict_ext39_mixed_content_match: ext39 须在场且条带
 * 与瓷砖数据同在场, 条带按序拼接后接瓷砖按序拼接与
 * 熵扫描数据逐字节全等 (编码后对拍; 内容即扫描字节
 * 模型口径, 不冒充主图条带/瓷砖像素编码)。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_jis_x0212_present;
    int strict_ext39_tile_content_match;
    int strict_ext39_mixed_content_match;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext40;
int uk_dv_camera_set_exif_ext40(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext40 *in);
int uk_dv_camera_get_exif_ext40(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext40 *out);
int uk_dv_camera_clear_exif_ext40(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase46 EXIF JIS 半角片假名/X0212 共存/条带
 * 独占内容严格面 (销 phase45 还缺 JIS 半角片假名 ESC(I
 * 面): 与 phase5-45 独立面 (各自写/读/删互不连带; 任一
 * 已设虚拟编码即注入 APP1, 基础未设 Orientation 缺省 1;
 * close/factory_reset 连带真删)。本面不新增标签, 是编码
 * 期跨面一致性策略: 三严格开关各 0/1 且至少一开, 坏写入
 * 响亮 -EINVAL 不入账。
 * strict_jis_halfwidth_katakana_present: ext11 UserComment
 * 须在场且字符集 JIS, 字节含至少一段非空 ESC(I ... ESC(B/J
 * JIS X 0201 半角片假名段 (单字节 0x21..0x5F; 基础 JIS
 * 校验同步扩收 ESC(I 段, 未回 ASCII 态/越界字节仍拒)。
 * strict_jis_x0212_halfwidth_coexist: ext11 UserComment
 * 须在场且字符集 JIS, 字节同时含非空 ESC$(D X 0212 段与
 * 非空 ESC(I 半角片假名段 (各以 ESC(B/J 收尾才计在场)。
 * strict_ext39_strip_content_match: ext39 须在场且只有
 * 条带数据 (strip_count>0, tile_count=0), 条带按序拼接
 * 与本次编码熵扫描数据逐字节全等 (编码后对拍; 内容即
 * 扫描字节模型口径, 不冒充主图条带像素编码)。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_jis_halfwidth_katakana_present;
    int strict_jis_x0212_halfwidth_coexist;
    int strict_ext39_strip_content_match;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext41;
int uk_dv_camera_set_exif_ext41(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext41 *in);
int uk_dv_camera_get_exif_ext41(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext41 *out);
int uk_dv_camera_clear_exif_ext41(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase47 EXIF JIS 罗马字/X0212 已分配行严格面
 * (销 phase46 登记 JIS X 0201 罗马字 ESC(J 语义面、X 0212
 * 码点分配面): 与 phase5-46 独立面 (各自写/读/删互不连带;
 * 任一已设虚拟编码即注入 APP1, 基础未设 Orientation 缺省
 * 1; close/factory_reset 连带真删)。本面不新增标签, 是
 * 编码期跨面一致性策略: 三严格开关各 0/1 且至少一开, 坏
 * 写入响亮 -EINVAL 不入账。
 * strict_jis_roman_present: ext11 UserComment 须在场且
 * 字符集 JIS, 字节含至少一段非空 ESC(J JIS X 0201 罗马字
 * 段 (可打印单字节; 基础 JIS 校验同步扩收 ESC(J 态,
 * ESC(B 回 ASCII 态, 罗马字态收尾合法; 空段不计在场)。
 * strict_jis_roman_yen_overline: 罗马字段内须含 0x5C 或
 * 0x7E 之一 (JIS X 0201 罗马字与 ASCII 差异码点: 0x5C 为
 * 日元符、0x7E 为上划线; ASCII 态同字节不计)。
 * strict_jis_x0212_allocated_rows: ext11 UserComment 须
 * 含非空 ESC$(D X 0212 段且每对区 (ku=首字节-0x20) 均在
 * 已分配区集 {2,6,7,9,10,11,16..77} 内 (行级分配模型
 * 口径, 不逐点校验位分配)。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_jis_roman_present;
    int strict_jis_roman_yen_overline;
    int strict_jis_x0212_allocated_rows;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext42;
int uk_dv_camera_set_exif_ext42(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext42 *in);
int uk_dv_camera_get_exif_ext42(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext42 *out);
int uk_dv_camera_clear_exif_ext42(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase48 EXIF 罗马字半角共存/X0212位级/ICC头尾
 * 严格面 (销 phase47 登记 X 0212 位级分配面、罗马字+半角
 * 片假名共存面、ICC 色彩管理深化之头尾域面): 与 phase5-47
 * 独立面 (各自写/读/删互不连带; 任一已设虚拟编码即注入
 * APP1, 基础未设 Orientation 缺省 1; close/factory_reset
 * 连带真删)。本面不新增标签, 是编码期跨面一致性策略:
 * 三严格开关各 0/1 且至少一开, 坏写入响亮 -EINVAL 不入账。
 * strict_jis_roman_halfwidth_coexist: ext11 UserComment 须
 * 在场且字符集 JIS, 字节同时含非空 ESC(J 罗马字段与非空
 * ESC(I 半角片假名段 (半角段以 ESC(B/J 收尾才计在场,
 * 罗马字段以任一转义或串尾收尾均计, 空段不计)。
 * strict_jis_x0212_allocated_points: ext11 UserComment 须
 * 含非空 ESC$(D X 0212 段且每对 (ku,ten) 均在已分配点集
 * 内 (宿主 iso2022_jp_2 全区位解码探针实测位级分配:
 * ku2/6/7/9/10/11 部分位、ku16..76 全位、ku77 ten1..67;
 * 已分配行内未分配位亦拒, 位级模型口径)。
 * strict_icc_header_tail: InterColorProfile 须在场且
 * len>=128 容纳真 ICC 头, 头尾域 (64..127) 语义成立:
 * rendering intent (64..67 大端 u32) 0..3, illuminant
 * XYZ (68..79 三 s15Fixed16 大端) X/Z 非负、Y 在 (0,2],
 * creator 签名 (80..83) 逐字节零或可打印, reserved
 * (100..127) 全零 (profile ID 84..99 不限, 零=未计算;
 * ICC 头尾模型口径, 不冒充完整色彩管理)。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_jis_roman_halfwidth_coexist;
    int strict_jis_x0212_allocated_points;
    int strict_icc_header_tail;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext43;
int uk_dv_camera_set_exif_ext43(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext43 *in);
int uk_dv_camera_get_exif_ext43(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext43 *out);
int uk_dv_camera_clear_exif_ext43(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase49 EXIF MakerNote私有语义/ICC chad-A2B-B2A/
 * JIS四态共存严格面 (销 phase48 登记 MakerNote 私有标签语义
 * 面、ICC tag 数据深化 chad/A2B0/B2A0 语义、JIS 汉字
 * ESC$B/ESC$@ 与罗马字/半角/X0212 四态共存面): 与 phase5-48
 * 独立面 (各自写/读/删互不连带; 任一已设虚拟编码即注入
 * APP1, 基础未设 Orientation 缺省 1; close/factory_reset
 * 连带真删)。本面不新增标签, 是编码期跨面一致性策略:
 * 三严格开关各 0/1 且至少一开, 坏写入响亮 -EINVAL 不入账。
 * strict_makernote_private_semantics: MakerNote 在场须已知
 * 厂商头形 (同 ext33/34) 且条目表逐条属该厂商私有 tag
 * 已知子集 (Canon/Nikon/Fujifilm/Olympus/Sony/Panasonic/
 * Pentax 各登记子集, 未知私有 tag 拒), 类型须与子集登记
 * 精确一致、计数合登记形 (标量恰 1、版本恰 4、ASCII
 * 可打印且 NUL 终止、尾随 NUL 填充合法); 厂商私有子集模型口径,
 * 不冒充各厂商私有 tag 全语义。
 * strict_icc_chad_a2b_b2a: InterColorProfile 在场须 tag 表
 * 可解析且 chad/A2B0/B2A0 至少一在场、无重复 tag; chad
 * 须 sf32 型尺寸恰 44 (3x3 s15Fixed16: 对角 (0,2]、非对角
 * [-1,1]、逐行和 [0.5,1.5]); A2B0/B2A0 须 mft1/mft2 型
 * (通道 1..4、网格 >=2、表项 >=2, 尺寸与 LUT 形精确相等,
 * 矩阵对角 (0,2]/非对角 [-1,1]) 或 mAB/mBA 型 (通道
 * 1..4, B/矩阵/M/CLUT/A 偏移零或 4 对齐在界内, 曲线偏移
 * 指向 curv/para 型); ICC tag 数据模型口径, 不冒充完整
 * ICC 色彩管理 (mft1 全形超 512B 缓冲面登记)。
 * strict_jis_four_state_coexist: ext11 UserComment 须在场
 * 且字符集 JIS, 字节同时含非空 ESC$B/ESC$@ 汉字段 (双字节
 * 成对)、非空 ESC(J 罗马字段、非空 ESC(I 半角片假名段、
 * 非空 ESC$(D X 0212 段 (双字节成对; 段以任一转义或串尾
 * 收尾计); 缺一态/空段均编码拒。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_private_semantics;
    int strict_icc_chad_a2b_b2a;
    int strict_jis_four_state_coexist;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext44;
int uk_dv_camera_set_exif_ext44(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext44 *in);
int uk_dv_camera_get_exif_ext44(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext44 *out);
int uk_dv_camera_clear_exif_ext44(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase50 EXIF MakerNote UNDEFINED复合/ICC mAB
 * CLUT-矩阵/JIS四态顺序重复混用严格面 (销 phase49 登记
 * MakerNote UNDEFINED 复合结构内部字段、ICC mAB CLUT 数据/
 * 矩阵 3x4 语义、JIS 四态顺序/重复段与 ESC$B/ESC$@ 混用):
 * 与 phase5-49 独立面 (各自写/读/删互不连带; 任一已设虚拟
 * 编码即注入 APP1, 基础未设 Orientation 缺省 1;
 * close/factory_reset 连带真删)。本面不新增标签, 是编码期
 * 跨面一致性策略: 三严格开关各 0/1 且至少一开, 坏写入
 * 响亮 -EINVAL 不入账。
 * strict_makernote_undefined_composite: MakerNote 在场须
 * 已知厂商头形且条目属 phase49 私有子集, 且至少一
 * UNDEFINED 条目、每 UNDEFINED 条目内部形合登记: Canon
 * CameraSettings/ShotInfo/AFInfo、Sony/Nikon 复合为 SHORT
 * 数组形 (计数偶数 8..1024, 首 SHORT 恰计数/2 字数, 其余
 * 字不全零); Nikon/Panasonic 版本恰 4 ASCII 数字且非
 * 0000。厂商复合子集模型口径, 不冒充各厂商复合全语义。
 * strict_icc_mab_clut_matrix: InterColorProfile 在场须
 * A2B0/B2A0 至少一 mAB/mBA 型 (mft/chad 单独不计, 无
 * 重复), 且矩阵与 CLUT 偏移均在场: 矩阵 3x4 s15Fixed16
 * 对角 (0,2]、非对角 [-1,1]、平移列 [-2,2]; CLUT 网格
 * 维数逐输入通道 2..16、余维零、精度 1/2、填充零、数据
 * 尺寸精确且非常量; 曲线偏移 curv 计数/para 功能型参数
 * 尺寸在界内; 五偏移互不重合。ICC tag 数据模型口径,
 * 不冒充完整 ICC 色彩管理。
 * strict_jis_four_state_order_repeat: ext11 UserComment
 * 须 JIS 四态非空段共存 (同 ext44), 且首次出现序恰
 * 汉字->罗马->半角->X 0212, 至少一重复非空段, 汉字段
 * ESC$B 与 ESC$@ 两形混用, 串尾 ESC(B 复位收尾。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_undefined_composite;
    int strict_icc_mab_clut_matrix;
    int strict_jis_four_state_order_repeat;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext45;
int uk_dv_camera_set_exif_ext45(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext45 *in);
int uk_dv_camera_get_exif_ext45(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext45 *out);
int uk_dv_camera_clear_exif_ext45(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase51 EXIF MakerNote复合逐字枚举/ICC曲线单调
 * CLUT角点/JIS段长ASCII混排严格面 (销 phase50 登记复合逐字
 * 枚举值域、mAB 曲线求值单调性/CLUT 插值角点、JIS 段长
 * 上限/转义后 ASCII 段混排): 与 phase5-50 独立面 (各自
 * 写/读/删互不连带; 任一已设虚拟编码即注入 APP1, 基础
 * 未设 Orientation 缺省 1; close/factory_reset 连带真删)。
 * 本面不新增标签, 是编码期跨面一致性策略: 三严格开关各
 * 0/1 且至少一开, 坏写入响亮 -EINVAL 不入账。
 * strict_makernote_composite_enum_ranges: MakerNote 须合
 * ext45 复合形且至少一非版本复合条目, 每复合数据字
 * (首字字数之后) 在登记值域内: Canon ShotInfo <=0x03FF,
 * 其余 Canon/Sony/Nikon 复合 <=0x00FF。厂商复合子集模型
 * 口径, 不冒充各厂商逐字枚举全语义。
 * strict_icc_mab_curve_clut_corners: 须合 ext45 mAB/mBA
 * 矩阵+CLUT 形, 且每 mAB/mBA 至少一可求值曲线: curv
 * 计数 1 时 gamma u8Fixed8 在 (0,3], 计数 >=2 时条目
 * 单调不减、首 <=0x1000、尾 >=0xF000; para gamma 参数
 * s15Fixed16 在 (0,3]、余参数绝对值 <=2。CLUT 首角点
 * 逐输出通道 <=满量程/8、尾角点 >=3*满量程/4, 沿每
 * 输入维原点边对应输出通道单调不减。ICC tag 数据模型
 * 口径, 不冒充完整色彩变换求值。
 * strict_jis_segment_limits_ascii_mix: ext11 UserComment
 * 须 JIS 四态非空段共存, 且汉字/X 0212 段 <=16 单位、
 * 罗马/半角/ASCII 段 <=32 单位, 非空段总数 <=12, 至少
 * 一可打印 ASCII 段 (串首或 ESC(B 后, 控制字节拒)。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_composite_enum_ranges;
    int strict_icc_mab_curve_clut_corners;
    int strict_jis_segment_limits_ascii_mix;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext46;
int uk_dv_camera_set_exif_ext46(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext46 *in);
int uk_dv_camera_get_exif_ext46(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext46 *out);
int uk_dv_camera_clear_exif_ext46(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase52 EXIF Canon命名枚举/ICC采样全边/JIS
 * ASCII罗马日元上划线混排严格面 (销 phase51 登记复合逐字
 * 名义枚举、mAB 曲线求值采样点/CLUT 全边单调、JIS ASCII
 * 与罗马段 0x5C/0x7E 字节域区分): 与 phase5-51 独立面
 * (各自写/读/删互不连带; 任一已设虚拟编码即注入 APP1,
 * 基础未设 Orientation 缺省 1; close/factory_reset 连带
 * 真删)。本面不新增标签, 是编码期跨面一致性策略: 三严格
 * 开关各 0/1 且至少一开, 坏写入响亮 -EINVAL 不入账。
 * strict_makernote_canon_named_enum: 须合 ext46 复合逐字
 * 枚举值域, 且 Canon CameraSettings 在场、字数 >=7, 命名
 * 字逐位在登记值集: 宏距 {0,1,2}、自拍 {0,1,2}、画质
 * 1..9、闪光 {0..6,16}、驱动 0..16、对焦 {0..10,16..26}。
 * 厂商命名子集模型口径, 不冒充 Canon 命名枚举全语义。
 * strict_icc_curve_samples_clut_edges: 须合 ext46 曲线
 * 单调/CLUT 角点, 且每可求值曲线采样合登记: curv 计数 1
 * 与 para gamma 在 [0.25,3], curv 计数 >=2 时 0.25/0.5/
 * 0.75 线性插值采样严格递增且各在登记值域, para 型 >=1
 * 时斜率参数在 (0,2]; CLUT 沿每输入维、每组其余维角点
 * 固定值的全边逐输出通道单调不减。ICC tag 数据模型口径,
 * 不冒充完整色彩变换求值。
 * strict_jis_ascii_roman_yen_overline_mix: 须合 ext46
 * 段长/ASCII 混排, 且至少一 ASCII 段同含 0x5C 与 0x7E
 * (反斜杠/波浪), 至少一罗马段同含 0x5C 与 0x7E (日元/
 * 上划线), 同字节按段状态区分, 其它段不计。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_canon_named_enum;
    int strict_icc_curve_samples_clut_edges;
    int strict_jis_ascii_roman_yen_overline_mix;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext47;
int uk_dv_camera_set_exif_ext47(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext47 *in);
int uk_dv_camera_get_exif_ext47(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext47 *out);
int uk_dv_camera_clear_exif_ext47(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase53 EXIF Canon ShotInfo/AFInfo 命名枚举/ICC
 * 矩阵曲线复合采样 CLUT 内线/JIS 罗马全字节域严格面 (销
 * phase52 登记 ShotInfo/AFInfo 逐字名义、mAB 矩阵+曲线+
 * CLUT 复合采样/CLUT 内点插值单调、JIS 罗马段全字节域):
 * 与 phase5-52 独立面 (各自写/读/删互不连带; 任一已设
 * 虚拟编码即注入 APP1, 基础未设 Orientation 缺省 1;
 * close/factory_reset 连带真删)。本面不新增标签, 是编码期
 * 跨面一致性策略: 三严格开关各 0/1 且至少一开, 坏写入
 * 响亮 -EINVAL 不入账。
 * strict_makernote_canon_shot_af_named_enum: 须合 ext47
 * CameraSettings 命名枚举, 且 Canon ShotInfo/AFInfo 至少
 * 一在场 (MakerNote 64B 上限内), 在场者字数 >=7 且命名
 * 字逐位在登记值集: ShotInfo 曝光 0..5、测光 0..4、闪光
 * 活动 0..2、闪光模式 {0,1,2,4,8}、白平衡 0..7、防抖
 * {0,1}; AFInfo AF 模式 0..3、AF 点数 {1,9,11,19,45,61}、
 * 选中点 0..60、对焦类型 0..3、跟踪 0..2、眼控 0..2。
 * 厂商命名子集模型口径, 不冒充 Canon 命名枚举全语义。
 * strict_icc_matrix_curve_clut_interior: 须合 ext47 曲线
 * 采样/CLUT 全边, 且每 mAB/mBA 的 M 曲线可求值, 其
 * 0.25/0.75 采样界 (curv 表精确插值; gamma 型以
 * [t^3,t^0.25] 保守界, para 另乘斜率) 经 3x4 矩阵复合
 * 后逐行行和为正且输出界在 [-0.25,1.25]; CLUT 沿每
 * 输入维、每组其余维任意固定坐标的全部轴平行网格线
 * (含内线, 不止角点边) 逐输出通道单调不减, 内点
 * 插值随之单调。ICC tag 数据模型口径, 不冒充完整
 * 色彩变换求值。
 * strict_jis_roman_full_byte_domain: 须合 ext47 ASCII/
 * 罗马日元上划线混排, 且至少一 ASCII 段与一罗马段各自
 * 同段覆盖数字/大写/小写/其它标点 (0x5C/0x7E 之外)/
 * 空格 (罗马另可 tab) 五类并同含 0x5C 与 0x7E; 同字节
 * 按段状态区分。段状态字节域模型口径, 不冒充 JIS
 * X 0201 全字符集语义。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_canon_shot_af_named_enum;
    int strict_icc_matrix_curve_clut_interior;
    int strict_jis_roman_full_byte_domain;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext48;
int uk_dv_camera_set_exif_ext48(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext48 *in);
int uk_dv_camera_get_exif_ext48(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext48 *out);
int uk_dv_camera_clear_exif_ext48(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase54 EXIF Canon ShotAF 双复合共存/ICC 全链
 * 复合/JIS 字节覆盖严格面 (销 phase53 登记双复合共存、
 * B-矩阵-M-CLUT-A 全链复合采样、JIS 全域不同字节覆盖率):
 * 与 phase5-53 独立面 (各自写/读/删互不连带; 任一已设
 * 虚拟编码即注入 APP1, 基础未设 Orientation 缺省 1;
 * close/factory_reset 连带真删)。本面不新增标签, 是编码期
 * 跨面一致性策略: 三严格开关各 0/1 且至少一开, 坏写入
 * 响亮 -EINVAL 不入账。
 * strict_makernote_canon_shot_af_coexist_named: Canon
 * ShotInfo (0x0004) 与 AFInfo (0x0012) 须双复合共存
 * (MakerNote 64B 上限内恰容双复合, 不要求 CameraSettings
 * 同场), 各字数 >=7 且命名字逐位在 ext48 登记值集
 * (ShotInfo 曝光/测光/闪光活动/闪光模式/白平衡/防抖,
 * AFInfo AF 模式/点数/选中点/对焦类型/跟踪/眼控)。
 * 厂商命名子集模型口径, 不冒充 Canon 命名枚举全语义。
 * strict_icc_full_chain_composite: 须合 ext48 矩阵+M 曲线
 * 复合/CLUT 内线, 且每 mAB/mBA 的 B/A 曲线在场可求值
 * (恒等/缺席拒), B 曲线 0.25/0.75 采样界在 [-0.25,1.25],
 * A 曲线在 CLUT 输出值域 (全通道 min/max 归一) 上的
 * 求值界在 [-0.25,1.25] 且下界不大于上界; curv 表精确
 * 插值, gamma 型以 [x^3,x^0.25] 保守界, para 型 >=1
 * 另乘斜率。ICC tag 数据模型口径, 不冒充完整色彩变换。
 * strict_jis_roman_byte_coverage: 须合 ext48 ASCII/罗马
 * 全字节域, 且全域 ASCII 段与罗马段各自不同字节数
 * >=16 (重复填充不计覆盖)。段状态字节域模型口径,
 * 不冒充 JIS X 0201 全字符集语义。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_canon_shot_af_coexist_named;
    int strict_icc_full_chain_composite;
    int strict_jis_roman_byte_coverage;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext49;
int uk_dv_camera_set_exif_ext49(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext49 *in);
int uk_dv_camera_get_exif_ext49(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext49 *out);
int uk_dv_camera_clear_exif_ext49(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase55 EXIF Sony/Nikon 命名枚举/ICC 全链逐点
 * 采样/JIS 逐类覆盖严格面 (销 phase54 登记 Sony/Nikon 复合
 * 命名字值集、ICC 全链逐点采样对拍、JIS 覆盖逐字节类账):
 * 与 phase5-54 独立面 (各自写/读/删互不连带; 任一已设
 * 虚拟编码即注入 APP1, 基础未设 Orientation 缺省 1;
 * close/factory_reset 连带真删)。本面不新增标签, 是编码期
 * 跨面一致性策略: 三严格开关各 0/1 且至少一开, 坏写入
 * 响亮 -EINVAL 不入账。
 * strict_makernote_sony_nikon_named_enum: 厂商须 Sony 或
 * Nikon, 且命名复合在场 (Sony 0x0114/0x0115 至少一、每
 * 在场者查; Nikon 0x0011), 字数 >=7 且命名字逐位在登记
 * 值集: Sony AF 模式 0..4、AF 点数 {1,5,9,15,25,61}、
 * 选中点 0..60、对焦类型 0..3、跟踪 0..2、眼控 {0,1};
 * Nikon 模式 0..4、测光 0..5、AF 点数 {1,9,11,19,39,51}、
 * 选中点 0..50、对焦类型 0..3、跟踪 0..2。厂商命名子集
 * 模型口径, 不冒充 Sony/Nikon 命名枚举全语义。
 * strict_icc_full_chain_pointwise: 须先合 ext49 全链复合,
 * 且三通道 mAB/mBA 在 t=0.25/0.5/0.75 均匀点逐级区间
 * 传播 B 曲线->3x4 矩阵->M 曲线->CLUT 多线性插值 (内线
 * 单调, lo/hi 角点求值)->A 曲线, B/M/CLUT/A 各级点值界
 * 在 [0,1], 矩阵级在 [-0.125,1.125], 下界不大于上界;
 * curv 表精确插值, gamma/para 保守界同 ext49。ICC tag
 * 数据模型口径, 不冒充完整色彩变换逐点真值。
 * strict_jis_roman_class_coverage: 须先合 ext49 字节覆盖,
 * 且全域 ASCII 段与罗马段各自数字/大写/小写/其它标点
 * (0x5C/0x7E 之外) 四类不同字节数各 >=3 (重复填充不计)。
 * 段状态字节域模型口径, 不冒充 JIS X 0201 全字符集语义。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_sony_nikon_named_enum;
    int strict_icc_full_chain_pointwise;
    int strict_jis_roman_class_coverage;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext50;
int uk_dv_camera_set_exif_ext50(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext50 *in);
int uk_dv_camera_get_exif_ext50(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext50 *out);
int uk_dv_camera_clear_exif_ext50(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase56 EXIF 其余厂商命名枚举/ICC 逐通道异点/
 * JIS 逐类覆盖四严格面 (销 phase55 登记其余厂商命名枚举、
 * ICC 逐通道异点采样、JIS 逐类再扩候选; Canon 三复合须
 * MakerNote 扩容未取): 与 phase5-55 独立面 (各自写/读/删
 * 互不连带; 任一已设虚拟编码即注入 APP1, 基础未设
 * Orientation 缺省 1; close/factory_reset 连带真删)。本面
 * 不新增标签, 是编码期跨面一致性策略: 三严格开关各 0/1
 * 且至少一开, 坏写入响亮 -EINVAL 不入账。
 * strict_makernote_other_named_enum: 厂商须 Fujifilm/
 * Olympus (含 OM SYSTEM)/Panasonic/Pentax (含 AOC), 且
 * 登记命名字段 (SHORT 型) 在场 >=3, 每在场命名字段值在
 * 登记值集: Fuji 0x1001/0x1002/0x1004/0x1010/0x1020
 * 0..4、0x1003 0..8、0x1030/0x1031 0..3; Olympus
 * 0x0201/0x0202 0..4、0x0203 0..3; Panasonic 0x0001/
 * 0x0003/0x000f/0x001a 0..4、0x0007/0x001c/0x001f 0..3;
 * Pentax 0x0008/0x0009/0x000c 0..4、0x000a/0x000b 0..3。
 * 厂商命名子集模型口径, 不冒充各厂商命名枚举全语义。
 * strict_icc_full_chain_channel_points: 须先合 ext50 全链
 * 逐点, 且三通道 mAB/mBA 在逐通道异 t 组合 (0.25,0.5,
 * 0.75) 与非均匀 (0.125,0.5,0.875) 各六排列逐级区间传播
 * B (逐通道异界)->矩阵->M->CLUT 多线性->A, 各级点值界
 * 同 ext50 (B/M/CLUT/A [0,1], 矩阵 [-0.125,1.125])。
 * ICC tag 数据模型口径, 不冒充完整色彩变换逐点真值。
 * strict_jis_roman_class_coverage4: 须先合 ext50 逐类
 * 覆盖, 且全域 ASCII/罗马段数字/大写/小写/其它标点四类
 * 不同字节各 >=4, ASCII 段空格在场, 罗马段空格与 tab
 * 双在场 (0x5C/0x7E 同段已由 ext49 执法)。段状态字节域
 * 模型口径, 不冒充 JIS X 0201 全字符集语义。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_other_named_enum;
    int strict_icc_full_chain_channel_points;
    int strict_jis_roman_class_coverage4;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext51;
int uk_dv_camera_set_exif_ext51(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext51 *in);
int uk_dv_camera_get_exif_ext51(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext51 *out);
int uk_dv_camera_clear_exif_ext51(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase57 EXIF 其余厂商命名唯一/ICC 端点异点/
 * JIS 半角段类账严格面 (销 phase56 登记 ICC 端点
 * 组合、JIS 半角段逐类账、其余厂商命名字段重复
 * 账/双厂商头形候选; Canon 三复合须 MakerNote 扩容未取):
 * 与 phase5-56 独立面 (各自写/读/删互不连带; 任一已设虚拟
 * 编码即注入 APP1, 基础未设 Orientation 缺省 1;
 * close/factory_reset 连带真删)。本面不新增标签, 是编码期
 * 跨面一致性策略: 三严格开关各 0/1 且至少一开, 坏写入
 * 响亮 -EINVAL 不入账。
 * strict_makernote_other_named_unique: 先合 ext51 其余厂商
 * 命名枚举, 且命名字段 tag 互不重复、不同命名字段 >=3,
 * MakerNote 内不得再嵌入第二个厂商头形 (Canon/OLYMP/
 * OM SYSTEM/SONY DSC/Panasonic/PENTAX/AOC/Nikon/FUJIFILM
 * 全文扫描恰一处)。厂商命名子集模型口径, 不冒充全语义。
 * strict_icc_full_chain_endpoint_points: 先合 ext51 逐通道
 * 异点, 且三通道 mAB/mBA 在逐通道端点 t 属于 {0,1} 八
 * 组合逐级区间传播 B->矩阵->M->CLUT 多线性->A, 各级点值
 * 界同 ext51 (B/M/CLUT/A [0,1], 矩阵 [-0.125,1.125])。
 * ICC tag 数据模型口径, 不冒充完整色彩变换逐点真值。
 * strict_jis_halfwidth_class_account: 先合 ext51 逐类覆盖
 * 四, 且 ESC(I 半角片假名段不同字节 >=4 且数字/大写/标点
 * 三类同在场、段以转义收尾 (64B 评论上限内双段逐类五
 * 不可达, 取半角段逐类账面)。段状态字节域模型口径,
 * 不冒充 JIS X 0201 全字符集语义。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_other_named_unique;
    int strict_icc_full_chain_endpoint_points;
    int strict_jis_halfwidth_class_account;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext52;
int uk_dv_camera_set_exif_ext52(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext52 *in);
int uk_dv_camera_get_exif_ext52(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext52 *out);
int uk_dv_camera_clear_exif_ext52(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase58 EXIF 其余厂商命名字段 tag 升序/ICC
 * 四通道异点端点/JIS 半角段类账二严格面 (销 phase57 登记
 * 其余厂商命名字段值序账、ICC 四通道异点/端点候选;
 * Canon 三复合与 JIS 评论扩容须同步旧门禁上限口径未取,
 * JIS 取 64B 评论上限内半角类账再扩面): 与 phase5-57
 * 独立面 (各自写/读/删互不连带; 任一已设虚拟编码即注入
 * APP1, 基础未设 Orientation 缺省 1; close/factory_reset
 * 连带真删)。本面不新增标签, 是编码期跨面一致性策略:
 * 三严格开关各 0/1 且至少一开, 坏写入响亮 -EINVAL 不入账。
 * strict_makernote_other_named_tag_order: 先合 ext52 命名
 * 唯一, 且登记命名字段 tag 跨 IFD 链严格升序 (单表内
 * 升序已由条目表结构执法, 本面执法跨链不回退/不重复)。
 * 厂商命名子集模型口径, 不冒充全语义。
 * strict_icc_four_channel_points: 先合 ext49 全链复合, 且
 * mAB/mBA 输入通道恰 4、输出 3..4, 逐通道异 t 旋转
 * (0.125/0.375/0.625/0.875) 与端点 t 属于 {0,1} 十六组合
 * 逐级区间传播 B->3x4 矩阵 (前三通道)->M (第四通道同经
 * M 曲线为 CLUT 第四坐标)->CLUT 四维多线性->A, 各级点值
 * 界同 ext52 (B/M/CLUT/A [0,1], 矩阵 [-0.125,1.125])。
 * 三通道 profile 本面拒 (ext52 面)。ICC tag 数据模型口径,
 * 不冒充完整色彩变换逐点真值。
 * strict_jis_halfwidth_class_account2: 先合 ext52 半角段
 * 类账, 且 ESC(I 半角段不同字节 >=6 且数字/大写/标点
 * 三类不同字节各 >=2、段以转义收尾。段状态字节域模型
 * 口径, 不冒充 JIS X 0201 全字符集语义。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_other_named_tag_order;
    int strict_icc_four_channel_points;
    int strict_jis_halfwidth_class_account2;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext53;
int uk_dv_camera_set_exif_ext53(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext53 *in);
int uk_dv_camera_get_exif_ext53(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext53 *out);
int uk_dv_camera_clear_exif_ext53(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase59 EXIF 其余厂商命名字段值序/ICC 四通道
 * 输出 A 逐通道/JIS 半角段类账三严格面 (销 phase58 登记
 * 其余厂商命名字段跨链值序账、ICC 四通道输出四通道 A
 * 曲线逐通道异点候选; Canon 三复合与 JIS 评论扩容须同步
 * 旧门禁上限口径未取, JIS 取 64B 评论上限内半角类账
 * 再扩面): 与 phase5-58 独立面 (各自写/读/删互不连带;
 * 任一已设虚拟编码即注入 APP1, 基础未设 Orientation
 * 缺省 1; close/factory_reset 连带真删)。本面不新增
 * 标签, 是编码期跨面一致性策略: 三严格开关各 0/1 且
 * 至少一开, 坏写入响亮 -EINVAL 不入账。
 * strict_makernote_other_named_value_order: 先合 ext53
 * tag 升序, 且登记命名字段 SHORT 值沿 tag 升序跨 IFD
 * 链非递减 (值回退拒)。厂商命名子集模型口径, 不冒充
 * 全语义。
 * strict_icc_four_channel_output_points: 先合 ext53 四
 * 通道异点/端点, 且输出通道恰 4, A 曲线逐输出通道
 * 异 t 旋转 (0.125/0.375/0.625/0.875) 求值界 [0,1]。
 * 输出三通道 profile 本面拒 (ext53 面)。ICC tag 数据
 * 模型口径, 不冒充完整色彩变换逐点真值。
 * strict_jis_halfwidth_class_account3: 先合 ext53 半角
 * 段类账二, 且 ESC(I 半角段不同字节 >=8 且数字/大写/
 * 标点三类不同字节各 >=2、段以转义收尾。段状态字节域
 * 模型口径, 不冒充 JIS X 0201 全字符集语义。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_other_named_value_order;
    int strict_icc_four_channel_output_points;
    int strict_jis_halfwidth_class_account3;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext54;
int uk_dv_camera_set_exif_ext54(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext54 *in);
int uk_dv_camera_get_exif_ext54(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext54 *out);
int uk_dv_camera_clear_exif_ext54(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase60 EXIF 其余厂商命名字段值严格递增/ICC
 * 四通道 B 逐输入异点/JIS 半角段端点严格面 (销 phase59
 * 登记 ICC 四通道 B 曲线逐输入通道异点、其余厂商命名
 * 字段值严格递增候选; Canon 三复合与 JIS 评论扩容须同步
 * 旧门禁上限口径未取, JIS 取 64B 评论上限内半角段
 * 端点面): 与 phase5-59 独立面 (各自写/读/删互不连带;
 * 任一已设虚拟编码即注入 APP1, 基础未设 Orientation
 * 缺省 1; close/factory_reset 连带真删)。本面不新增
 * 标签, 是编码期跨面一致性策略: 三严格开关各 0/1 且
 * 至少一开, 坏写入响亮 -EINVAL 不入账。
 * strict_makernote_other_named_value_strict_order: 先合
 * ext54 值序, 且登记命名字段 SHORT 值沿 tag 升序跨 IFD
 * 链严格递增 (等值拒)。厂商命名子集模型口径, 不冒充
 * 全语义。
 * strict_icc_four_channel_input_points: 先合 ext54 四
 * 通道输出, 且 B 曲线逐输入通道异 t 旋转
 * (0.125/0.375/0.625/0.875) 求值界 [0,1] 且界宽
 * <=1/4 (para/gamma 保守宽界本面拒)。ICC tag 数据
 * 模型口径, 不冒充完整色彩变换逐点真值。
 * strict_jis_halfwidth_range_endpoints: 先合 ext54 半角
 * 段类账三, 且成立类账三的 ESC(I 半角段同含端点字节
 * 0x21 与 0x5F。段状态字节域模型口径, 不冒充 JIS
 * X 0201 全字符集语义。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_other_named_value_strict_order;
    int strict_icc_four_channel_input_points;
    int strict_jis_halfwidth_range_endpoints;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext55;
int uk_dv_camera_set_exif_ext55(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext55 *in);
int uk_dv_camera_get_exif_ext55(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext55 *out);
int uk_dv_camera_clear_exif_ext55(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase61 EXIF 其余厂商命名字段值步长/ICC
 * 四通道 M 逐通道异点/JIS 半角段端点序严格面 (销
 * phase60 登记 ICC 四通道 M 曲线逐通道异点界宽、其余
 * 厂商命名字段值步长账候选; Canon 三复合与 JIS 评论
 * 扩容须同步旧门禁上限口径未取, JIS 取 64B 评论上限
 * 内半角端点序面): 与 phase5-60 独立面 (各自写/读/删
 * 互不连带; 任一已设虚拟编码即注入 APP1, 基础未设
 * Orientation 缺省 1; close/factory_reset 连带真删)。
 * 本面不新增标签, 是编码期跨面一致性策略: 三严格
 * 开关各 0/1 且至少一开, 坏写入响亮 -EINVAL 不入账。
 * strict_makernote_other_named_value_step: 先合 ext55
 * 值严格递增, 且登记命名字段 SHORT 值沿 tag 升序跨
 * IFD 链相邻差恒定 (步长账, 非恒定拒)。厂商命名
 * 子集模型口径, 不冒充全语义。
 * strict_icc_four_channel_m_points: 先合 ext55 四通道
 * 输入, 且 M 曲线逐通道异 t 旋转
 * (0.125/0.375/0.625/0.875) 求值界 [0,1] 且界宽
 * <=1/4 (para/gamma 保守宽界本面拒)。ICC tag 数据
 * 模型口径, 不冒充完整色彩变换逐点真值。
 * strict_jis_halfwidth_endpoint_order: 先合 ext55 半角
 * 段端点, 且成立端点的 ESC(I 半角段首个 0x21 在首个
 * 0x5F 之前。段状态字节域模型口径, 不冒充 JIS
 * X 0201 全字符集语义。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_other_named_value_step;
    int strict_icc_four_channel_m_points;
    int strict_jis_halfwidth_endpoint_order;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext56;
int uk_dv_camera_set_exif_ext56(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext56 *in);
int uk_dv_camera_get_exif_ext56(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext56 *out);
int uk_dv_camera_clear_exif_ext56(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase62 EXIF 其余厂商命名字段值步长上界/ICC
 * 四通道 A 逐通道异点/JIS 半角段端点间距严格面 (销
 * phase61 登记 ICC 四通道 A 曲线逐通道异点界宽、其余
 * 厂商命名字段值步长上界账候选; Canon 三复合与 JIS
 * 评论扩容须同步旧门禁上限口径未取, JIS 取 64B 评论
 * 上限内半角端点间距面): 与 phase5-61 独立面 (各自
 * 写/读/删互不连带; 任一已设虚拟编码即注入 APP1,
 * 基础未设 Orientation 缺省 1; close/factory_reset
 * 连带真删)。本面不新增标签, 是编码期跨面一致性
 * 策略: 三严格开关各 0/1 且至少一开, 坏写入响亮
 * -EINVAL 不入账。
 * strict_makernote_other_named_value_step_bound: 先合
 * ext56 值步长恒定, 且恒定步长 <=2 (步长三拒)。
 * 厂商命名子集模型口径, 不冒充全语义。
 * strict_icc_four_channel_a_points: 先合 ext56 四通道
 * M, 且 A 曲线逐通道异 t 旋转
 * (0.125/0.375/0.625/0.875) 求值界 [0,1] 且界宽
 * <=1/4 (para/gamma 保守宽界本面拒)。ICC tag 数据
 * 模型口径, 不冒充完整色彩变换逐点真值。
 * strict_jis_halfwidth_endpoint_span: 先合 ext56 半角
 * 段端点序, 且成立段首个 0x5F 与首个 0x21 间距 <=6。
 * 段状态字节域模型口径, 不冒充 JIS X 0201 全字符集
 * 语义。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_other_named_value_step_bound;
    int strict_icc_four_channel_a_points;
    int strict_jis_halfwidth_endpoint_span;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext57;
int uk_dv_camera_set_exif_ext57(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext57 *in);
int uk_dv_camera_get_exif_ext57(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext57 *out);
int uk_dv_camera_clear_exif_ext57(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase63 EXIF 其余厂商命名字段值步长恰一/ICC
 * 四通道曲线界宽联动/JIS 半角段端点间距收紧严格面 (销
 * phase62 登记 ICC 四通道 A/M/B 三曲线界宽联动账、其余
 * 厂商命名字段值步长下界账候选; Canon 三复合与 JIS
 * 评论扩容须同步旧门禁上限口径未取, JIS 取 64B 评论
 * 上限内半角端点间距收紧面): 与 phase5-62 独立面 (各自
 * 写/读/删互不连带; 任一已设虚拟编码即注入 APP1,
 * 基础未设 Orientation 缺省 1; close/factory_reset
 * 连带真删)。本面不新增标签, 是编码期跨面一致性
 * 策略: 三严格开关各 0/1 且至少一开, 坏写入响亮
 * -EINVAL 不入账。
 * strict_makernote_other_named_value_step_exact: 先合
 * ext57 值步长上界, 且恒定步长恰一 (步长二拒)。
 * 厂商命名子集模型口径, 不冒充全语义。
 * strict_icc_four_channel_curve_width_linkage: 先合
 * ext57 四通道 A, 且逐通道异 t 旋转
 * (0.125/0.375/0.625/0.875) B+M+A 三曲线求值界宽和
 * <=1/4 (单曲线各自合界宽、联动和超界本面拒)。
 * ICC tag 数据模型口径, 不冒充完整色彩变换逐点真值。
 * strict_jis_halfwidth_endpoint_span_tight: 先合 ext57
 * 半角端点间距, 且成立段首个 0x5F 与首个 0x21 间距
 * <=5。段状态字节域模型口径, 不冒充 JIS X 0201 全
 * 字符集语义。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_other_named_value_step_exact;
    int strict_icc_four_channel_curve_width_linkage;
    int strict_jis_halfwidth_endpoint_span_tight;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext58;
int uk_dv_camera_set_exif_ext58(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext58 *in);
int uk_dv_camera_get_exif_ext58(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext58 *out);
int uk_dv_camera_clear_exif_ext58(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase64 EXIF 其余厂商命名字段值步长恰一加首值
 * 零/ICC 四通道曲线界宽联动和收紧/JIS 半角段端点间距
 * 再收紧严格面 (销 phase63 登记 ICC 界宽联动和 <=1/8、
 * 其余厂商步长恰一加首值账候选; Canon 三复合与 JIS
 * 评论扩容须同步旧门禁上限口径未取, JIS 取 64B 评论
 * 上限内半角端点间距再收紧面): 与 phase5-63 独立面
 * (各自写/读/删互不连带; 任一已设虚拟编码即注入
 * APP1, 基础未设 Orientation 缺省 1; close/
 * factory_reset 连带真删)。本面不新增标签, 是编码期
 * 跨面一致性策略: 三严格开关各 0/1 且至少一开, 坏
 * 写入响亮 -EINVAL 不入账。
 * strict_makernote_other_named_value_step_exact_first_zero:
 * 先合 ext58 步长恰一, 且首个命名字段值恰零 (1,2,3
 * 首值非零拒)。厂商命名子集模型口径, 不冒充全语义。
 * strict_icc_four_channel_curve_width_linkage_eighth: 先合
 * ext58 界宽联动, 且逐通道异 t 旋转
 * (0.125/0.375/0.625/0.875) B+M+A 三曲线求值界宽和
 * <=1/8 (eighth para 两两联动、quarter para 单置本面
 * 拒)。ICC tag 数据模型口径, 不冒充完整色彩变换
 * 逐点真值。
 * strict_jis_halfwidth_endpoint_span_tighter: 先合 ext58
 * 半角端点间距收紧, 且成立段首个 0x5F 与首个 0x21
 * 间距 <=4。段状态字节域模型口径, 不冒充 JIS X 0201
 * 全字符集语义。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_other_named_value_step_exact_first_zero;
    int strict_icc_four_channel_curve_width_linkage_eighth;
    int strict_jis_halfwidth_endpoint_span_tighter;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext59;
int uk_dv_camera_set_exif_ext59(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext59 *in);
int uk_dv_camera_get_exif_ext59(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext59 *out);
int uk_dv_camera_clear_exif_ext59(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase65 EXIF 其余厂商命名字段值步长恰一首值零
 * 加末值二三/ICC 四通道曲线界宽联动和再收紧/JIS 半角段
 * 端点间距再再收紧严格面 (销 phase64 登记 ICC 界宽联动和
 * <=1/16、其余厂商步长恰一首值零加末值账候选; Canon
 * 三复合与 JIS 评论扩容须同步旧门禁上限口径未取, JIS
 * 取 64B 评论上限内半角端点间距再再收紧面): 与
 * phase5-64 独立面 (各自写/读/删互不连带; 任一已设虚拟
 * 编码即注入 APP1, 基础未设 Orientation 缺省 1; close/
 * factory_reset 连带真删)。本面不新增标签, 是编码期
 * 跨面一致性策略: 三严格开关各 0/1 且至少一开, 坏
 * 写入响亮 -EINVAL 不入账。
 * strict_makernote_other_named_value_step_exact_first_zero_last_two_three:
 * 先合 ext59 步长恰一首值零, 且末个命名字段值恰二或
 * 三 (0,1,2,3,4 末值四拒)。厂商命名子集模型口径,
 * 不冒充全语义。
 * strict_icc_four_channel_curve_width_linkage_sixteenth:
 * 先合 ext59 界宽联动收紧, 且逐通道异 t 旋转
 * (0.125/0.375/0.625/0.875) B+M+A 三曲线求值界宽和
 * <=1/16 (eighth para 单置、sixteenth para 两两联动
 * 本面拒)。ICC tag 数据模型口径, 不冒充完整色彩变换
 * 逐点真值。
 * strict_jis_halfwidth_endpoint_span_tightest: 先合 ext59
 * 半角端点间距再收紧, 且成立段首个 0x5F 与首个 0x21
 * 间距 <=3。段状态字节域模型口径, 不冒充 JIS X 0201
 * 全字符集语义。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_other_named_value_step_exact_first_zero_last_two_three;
    int strict_icc_four_channel_curve_width_linkage_sixteenth;
    int strict_jis_halfwidth_endpoint_span_tightest;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext60;
int uk_dv_camera_set_exif_ext60(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext60 *in);
int uk_dv_camera_get_exif_ext60(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext60 *out);
int uk_dv_camera_clear_exif_ext60(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase66 EXIF 其余厂商命名字段值步长恰一首值零
 * 加末值恰三/ICC 四通道曲线界宽联动和再再收紧/JIS 半角段
 * 端点间距至多二严格面 (销 phase65 登记 ICC 界宽联动和
 * <=1/32、其余厂商步长恰一首值零末值恰三账候选; Canon
 * 三复合与 JIS 评论扩容须同步旧门禁上限口径未取, JIS
 * 取 64B 评论上限内半角端点间距至多二面): 与
 * phase5-65 独立面 (各自写/读/删互不连带; 任一已设虚拟
 * 编码即注入 APP1, 基础未设 Orientation 缺省 1; close/
 * factory_reset 连带真删)。本面不新增标签, 是编码期
 * 跨面一致性策略: 三严格开关各 0/1 且至少一开, 坏
 * 写入响亮 -EINVAL 不入账。
 * strict_makernote_other_named_value_step_exact_first_zero_last_three:
 * 先合 ext60 步长恰一首值零末值二三, 且末个命名字段值
 * 恰三 (0,1,2 末值二拒)。厂商命名子集模型口径,
 * 不冒充全语义。
 * strict_icc_four_channel_curve_width_linkage_thirty_second:
 * 先合 ext60 界宽联动再收紧, 且逐通道异 t 旋转
 * (0.125/0.375/0.625/0.875) B+M+A 三曲线求值界宽和
 * <=1/32 (sixteenth para 单置、thirty-second para 两两
 * 联动本面拒)。ICC tag 数据模型口径, 不冒充完整色彩
 * 变换逐点真值。
 * strict_jis_halfwidth_endpoint_span_at_most_two: 先合
 * ext60 半角段端点间距再再收紧, 且成立段首个 0x5F 与
 * 首个 0x21 间距 <=2。段状态字节域模型口径, 不冒充
 * JIS X 0201 全字符集语义。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_other_named_value_step_exact_first_zero_last_three;
    int strict_icc_four_channel_curve_width_linkage_thirty_second;
    int strict_jis_halfwidth_endpoint_span_at_most_two;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext61;
int uk_dv_camera_set_exif_ext61(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext61 *in);
int uk_dv_camera_get_exif_ext61(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext61 *out);
int uk_dv_camera_clear_exif_ext61(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase67 EXIF Canon 三复合共存命名/ICC 四通道
 * 曲线界宽联动和再再再收紧/JIS 半角段端点间距至多一
 * 严格面 (销 phase66 登记 Canon 三复合共存 96B 夹具、
 * ICC 界宽联动和 <=1/64 候选; JIS 评论扩容双段逐类五
 * 须同步旧门禁上限口径未取, JIS 取 64B 评论上限内
 * 半角端点间距至多一面; 其余厂商字段数恰四经评估为
 * 步长恰一首值零末值恰三的冗余账未取): 与 phase5-66
 * 独立面 (各自写/读/删互不连带; 任一已设虚拟编码即
 * 注入 APP1, 基础未设 Orientation 缺省 1; close/
 * factory_reset 连带真删)。本面不新增标签, 是编码期
 * 跨面一致性策略: 三严格开关各 0/1 且至少一开, 坏
 * 写入响亮 -EINVAL 不入账。
 * strict_makernote_canon_three_composite_coexist_named:
 * MakerNote 须 Canon 头形且 CameraSettings(0x0001)+
 * ShotInfo(0x0004)+AFInfo(0x0012) 三复合共存, 逐字
 * 命名枚举值集同 ext47/ext48 登记子集, 全文恰一厂商
 * 头形 (shot+af 双复合 ext49 过本面拒)。厂商命名子集
 * 模型口径, 不冒充全语义。
 * strict_icc_four_channel_curve_width_linkage_sixty_fourth:
 * 先合 ext61 界宽联动再再收紧, 且逐通道异 t 旋转
 * (0.125/0.375/0.625/0.875) B+M+A 三曲线求值界宽和
 * <=1/64 (thirty-second para 单置、sixty-fourth para
 * 两两联动本面拒)。ICC tag 数据模型口径, 不冒充完整
 * 色彩变换逐点真值。
 * strict_jis_halfwidth_endpoint_span_at_most_one: 先合
 * ext61 半角端点间距至多二, 且成立段首个 0x5F 与
 * 首个 0x21 间距 <=1。段状态字节域模型口径, 不冒充
 * JIS X 0201 全字符集语义。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_canon_three_composite_coexist_named;
    int strict_icc_four_channel_curve_width_linkage_sixty_fourth;
    int strict_jis_halfwidth_endpoint_span_at_most_one;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext62;
int uk_dv_camera_set_exif_ext62(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext62 *in);
int uk_dv_camera_get_exif_ext62(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext62 *out);
int uk_dv_camera_clear_exif_ext62(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase68 EXIF Canon 三复合字数恰七/ICC 四通道
 * 曲线界宽联动和再再再再收紧/JIS 半角段端点首对严格面
 * (销 phase67 登记 ICC 界宽联动和 <=1/128、Canon 复合
 * 字数恰七候选; JIS 评论扩容双段逐类五须同步旧门禁上限
 * 口径未取, JIS 取 64B 评论上限内端点首对面; 其余厂商
 * tag 步长账未取): 与 phase5-67 独立面 (各自写/读/删
 * 互不连带; 任一已设虚拟编码即注入 APP1, 基础未设
 * Orientation 缺省 1; close/factory_reset 连带真删)。
 * 本面不新增标签, 是编码期跨面一致性策略: 三严格开关
 * 各 0/1 且至少一开, 坏写入响亮 -EINVAL 不入账。
 * strict_makernote_canon_three_composite_word_count_exact_seven:
 * 先合 ext62 Canon 三复合共存命名, 且三复合各恰七字
 * (任一八字复合 ext62 过本面拒, 全八字 96B)。厂商
 * 命名子集模型口径, 不冒充全语义。
 * strict_icc_four_channel_curve_width_linkage_one_twenty_eighth:
 * 先合 ext62 界宽联动再再再收紧, 且逐通道异 t 旋转
 * (0.125/0.375/0.625/0.875) B+M+A 三曲线求值界宽和
 * <=1/128 (sixty-fourth para 单置、one-twenty-eighth
 * para 两两联动本面拒)。ICC tag 数据模型口径, 不冒充
 * 完整色彩变换逐点真值。
 * strict_jis_halfwidth_endpoint_leading_pair: 先合 ext62
 * 半角端点间距至多一, 且成立段端点对居段首
 * (首个 0x21 在段位 0、0x5F 紧随; 偏移一的间距一
 * 段 ext62 过本面拒)。段状态字节域模型口径, 不冒充
 * JIS X 0201 全字符集语义。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_canon_three_composite_word_count_exact_seven;
    int strict_icc_four_channel_curve_width_linkage_one_twenty_eighth;
    int strict_jis_halfwidth_endpoint_leading_pair;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext63;
int uk_dv_camera_set_exif_ext63(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext63 *in);
int uk_dv_camera_get_exif_ext63(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext63 *out);
int uk_dv_camera_clear_exif_ext63(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase69 EXIF Canon 三复合恰七字两两互异/ICC
 * 四通道曲线界宽联动和再再再再再收紧/JIS 半角段端点
 * 首对加大写三严格面 (销 phase68 登记 ICC 界宽联动和 <=1/256
 * 候选; JIS 评论扩容双段逐类五与 Canon 第四复合 116B
 * 扩容须同步旧门禁上限口径未取, Canon 取 96B 内三复合
 * 词向量两两互异面 (条目表 tag 升序已由基础面
 * 强制, 不冒充收紧)、JIS 取 64B 评论上限内端点首对
 * 加大写三面 (首尾双对段长>=10、尾端点段长>=9
 * 均超 64B 上限未取); 其余
 * 厂商 tag 步长账未取): 与 phase5-68 独立面 (各自写/读/
 * 删互不连带; 任一已设虚拟编码即注入 APP1, 基础未设
 * Orientation 缺省 1; close/factory_reset 连带真删)。
 * 本面不新增标签, 是编码期跨面一致性策略: 三严格开关
 * 各 0/1 且至少一开, 坏写入响亮 -EINVAL 不入账。
 * strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_distinct:
 * 先合 ext63 Canon 三复合各恰七字, 且三复合
 * CameraSettings/ShotInfo/AFInfo 七字词向量两两互异
 * (任两复合全同 ext63 过本面拒)。厂商命名
 * 子集模型口径, 不冒充全语义。
 * strict_icc_four_channel_curve_width_linkage_two_hundred_fifty_sixth:
 * 先合 ext63 界宽联动再再再再收紧, 且逐通道异 t 旋转
 * (0.125/0.375/0.625/0.875) B+M+A 三曲线求值界宽和
 * <=1/256 (one-twenty-eighth para 单置、two-hundred-
 * fifty-sixth para 两两联动本面拒)。ICC tag 数据模型
 * 口径, 不冒充完整色彩变换逐点真值。
 * strict_jis_halfwidth_endpoint_leading_pair_upper_three:
 * 先合 ext63 半角端点首对, 且成立段大写类不同
 * 字节 >=3 (大写二段 ext63 过本面拒)。
 * 段状态字节域模型口径, 不冒充 JIS X 0201 全字符集语义。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_distinct;
    int strict_icc_four_channel_curve_width_linkage_two_hundred_fifty_sixth;
    int strict_jis_halfwidth_endpoint_leading_pair_upper_three;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext64;
int uk_dv_camera_set_exif_ext64(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext64 *in);
int uk_dv_camera_get_exif_ext64(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext64 *out);
int uk_dv_camera_clear_exif_ext64(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase70 EXIF Canon 三复合恰七字两两 Hamming
 * 至少三/ICC 四通道曲线界宽联动和再再再再再再收紧/JIS
 * 半角段端点首对加大写三数字三严格面 (销 phase69 登记
 * ICC 界宽联动和 <=1/512、JIS 数字类不同字节三候选;
 * Canon 第四复合 116B 与 JIS 评论扩容双段逐类五扩容须
 * 同步旧门禁上限口径未取, Canon 取 96B 内三复合词向量
 * 两两 Hamming 距离至少三面、JIS 取 64B 评论上限内
 * 端点首对加大写三数字三面 (大写三+数字三+标点三需
 * 段长>=9 超 64B 上限未取); 其余厂商 tag 步长账未取):
 * 与 phase5-69 独立面 (各自写/读/删互不连带; 任一已设
 * 虚拟编码即注入 APP1, 基础未设 Orientation 缺省 1;
 * close/factory_reset 连带真删)。本面不新增标签, 是
 * 编码期跨面一致性策略: 三严格开关各 0/1 且至少一开,
 * 坏写入响亮 -EINVAL 不入账。
 * strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_three:
 * 先合 ext64 Canon 三复合各恰七字两两互异, 且三复合
 * CameraSettings/ShotInfo/AFInfo 七字词向量两两 Hamming
 * 距离 >=3 (任两复合仅一字或两字不同 ext64 过本面拒,
 * 恰三字不同过)。厂商命名子集模型口径, 不冒充全语义。
 * strict_icc_four_channel_curve_width_linkage_five_hundred_twelfth:
 * 先合 ext64 界宽联动再再再再再收紧, 且逐通道异 t 旋转
 * (0.125/0.375/0.625/0.875) B+M+A 三曲线求值界宽和
 * <=1/512 (two-hundred-fifty-sixth para 单置、five-
 * hundred-twelfth para 两两联动本面拒)。ICC tag 数据
 * 模型口径, 不冒充完整色彩变换逐点真值。
 * strict_jis_halfwidth_endpoint_leading_pair_upper_digit_three:
 * 先合 ext64 半角端点首对加大写三, 且成立段数字类
 * 不同字节 >=3 (大写三数字二段 ext64 过本面拒)。
 * 段状态字节域模型口径, 不冒充 JIS X 0201 全字符集语义。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_three;
    int strict_icc_four_channel_curve_width_linkage_five_hundred_twelfth;
    int strict_jis_halfwidth_endpoint_leading_pair_upper_digit_three;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext65;
int uk_dv_camera_set_exif_ext65(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext65 *in);
int uk_dv_camera_get_exif_ext65(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext65 *out);
int uk_dv_camera_clear_exif_ext65(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase71 EXIF Canon 三复合恰七字两两 Hamming
 * 至少四/ICC 四通道曲线界宽联动和再再再再再再再收紧/JIS
 * 半角段端点首对加标点三取舍严格面 (销 phase70 登记
 * ICC 界宽联动和 <=1/1024、Canon Hamming 至少四、JIS
 * 标点类不同字节三候选; JIS 大写三+数字三+标点三需
 * 段长>=9 超 64B 评论上限不可达, 标点三与大写/数字三
 * 取舍: 标点二大写三数字三段 ext65 过本面拒, 标点三
 * 大写二数字三/大写三数字二段本面过 ext65 拒; Canon
 * 第四复合 116B 与 JIS 评论扩容双段逐类五扩容须同步
 * 旧门禁上限口径未取; 其余厂商 tag 步长账未取):
 * 与 phase5-70 独立面 (各自写/读/删互不连带; 任一已设
 * 虚拟编码即注入 APP1, 基础未设 Orientation 缺省 1;
 * close/factory_reset 连带真删)。本面不新增标签, 是
 * 编码期跨面一致性策略: 三严格开关各 0/1 且至少一开,
 * 坏写入响亮 -EINVAL 不入账。
 * strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_four:
 * 先合 ext65 Canon 三复合各恰七字两两 Hamming >=3, 且
 * 三复合 CameraSettings/ShotInfo/AFInfo 七字词向量两两
 * Hamming 距离 >=4 (任两复合恰三字不同 ext65 过本面
 * 拒, 恰四/常规最小五/边界六过)。厂商命名子集模型
 * 口径, 不冒充全语义。
 * strict_icc_four_channel_curve_width_linkage_one_thousand_twenty_fourth:
 * 先合 ext65 界宽联动再再再再再再收紧, 且逐通道异 t
 * 旋转 (0.125/0.375/0.625/0.875) B+M+A 三曲线求值
 * 界宽和 <=1/1024 (five-hundred-twelfth para 单置、
 * one-thousand-twenty-fourth para 两两联动本面拒)。
 * ICC tag 数据模型口径, 不冒充完整色彩变换逐点真值。
 * strict_jis_halfwidth_endpoint_leading_pair_punct_three_tradeoff:
 * 先合 ext63 半角端点首对, 且成立段标点类不同字节
 * >=3 (与 ext65 大写三数字三取舍, 非其超集)。
 * 段状态字节域模型口径, 不冒充 JIS X 0201 全字符集语义。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_four;
    int strict_icc_four_channel_curve_width_linkage_one_thousand_twenty_fourth;
    int strict_jis_halfwidth_endpoint_leading_pair_punct_three_tradeoff;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext66;
int uk_dv_camera_set_exif_ext66(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext66 *in);
int uk_dv_camera_get_exif_ext66(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext66 *out);
int uk_dv_camera_clear_exif_ext66(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase72: EXIF ext67 严格面 (三开关独立,
 * 写/读/删独立; clear/close/factory_reset 真删)。
 * strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_five:
 * 先合 ext66 Canon 三复合各恰七字两两 Hamming >=4, 且
 * 三复合 CameraSettings/ShotInfo/AFInfo 七字词向量两两
 * Hamming 距离 >=5 (任两复合恰四字不同 ext66 过本面
 * 拒, 恰五/常规最小五/边界六过)。厂商命名子集模型
 * 口径, 不冒充全语义。
 * strict_icc_four_channel_curve_width_linkage_two_thousand_forty_eighth:
 * 先合 ext66 界宽联动再再再再再再再收紧, 且逐通道异 t
 * 旋转 (0.125/0.375/0.625/0.875) B+M+A 三曲线求值
 * 界宽和 <=1/2048 (one-thousand-twenty-fourth para
 * 单置、two-thousand-forty-eighth para 两两联动本面拒)。
 * ICC tag 数据模型口径, 不冒充完整色彩变换逐点真值。
 * strict_jis_halfwidth_endpoint_leading_pair_punct_exact_three_distinct_exact_eight:
 * 先合 ext66 半角端点首对加标点三, 且成立段标点类
 * 不同字节恰三且不同字节恰八 (标点四 distinct 八段
 * ext66 过本面拒; 段长九在本夹具形下超 64B 上限
 * 不可达判别)。
 * 段状态字节域模型口径, 不冒充 JIS X 0201 全字符集语义。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_five;
    int strict_icc_four_channel_curve_width_linkage_two_thousand_forty_eighth;
    int strict_jis_halfwidth_endpoint_leading_pair_punct_exact_three_distinct_exact_eight;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext67;
int uk_dv_camera_set_exif_ext67(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext67 *in);
int uk_dv_camera_get_exif_ext67(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext67 *out);
int uk_dv_camera_clear_exif_ext67(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase73: EXIF ext68 严格面 (三开关独立,
 * 写/读/删独立; clear/close/factory_reset 真删)。
 * strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six:
 * 先合 ext67 Canon 三复合各恰七字两两 Hamming >=5, 且
 * 三复合 CameraSettings/ShotInfo/AFInfo 七字词向量两两
 * Hamming 距离 >=6 (常规最小五/恰五 ext67 过本面拒,
 * 边界最小六/恰六过; 首字同为字数七, 距离在其余
 * 六字上计, >=6 即六字全不同)。厂商命名子集模型
 * 口径, 不冒充全语义。
 * strict_icc_four_channel_curve_width_linkage_four_thousand_ninety_sixth:
 * 先合 ext67 界宽联动再再再再再再再再收紧, 且逐通道异 t
 * 旋转 (0.125/0.375/0.625/0.875) B+M+A 三曲线求值
 * 界宽和 <=1/4096 (two-thousand-forty-eighth para
 * 单置 ext67 过本面拒, four-thousand-ninety-sixth
 * 单置过, 同档两两/三联动拒, eight-thousand-one-
 * hundred-ninety-second para BM/MA 联动限内过)。
 * ICC tag 数据模型口径, 不冒充完整色彩变换逐点真值。
 * strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_three_digit_two:
 * 先合 ext67 半角端点首对标点恰三 distinct 恰八, 且
 * 成立段类分布恰标点三+大写三+数字二 (标点三+大写二+
 * 数字三段 ext67 过本面拒, 标点四/标点二拒)。
 * 段状态字节域模型口径, 不冒充 JIS X 0201 全字符集语义。
 * 严格面要求对应声明在场, 缺声明编码拒不空过。违例
 * rejected_encodes 计数、帧不计数; 清除恢复原口径。
 * 真档 set -ENOSYS 不入账; 已设切真档 encode -ENOSYS。 */
typedef struct {
    int set;
    int strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six;
    int strict_icc_four_channel_curve_width_linkage_four_thousand_ninety_sixth;
    int strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_three_digit_two;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext68;
int uk_dv_camera_set_exif_ext68(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext68 *in);
int uk_dv_camera_get_exif_ext68(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext68 *out);
int uk_dv_camera_clear_exif_ext68(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase74: EXIF ext69 strict face (three switches
 * independent, write/read/delete independent; clear/close/
 * factory_reset true delete).
 * strict_makernote_canon_three_composite_word_count_exact_
 * seven_pairwise_hamming_six_word_sum_pairwise_distinct:
 * first ext68 Canon three composites exactly seven words
 * pairwise Hamming >=6, and the three word-vector sums
 * (non-count words) pairwise distinct (Hamming-six
 * fixtures with one equal-sum pair pass ext68, rejected
 * here; boundary/exactly-six distinct-sum fixtures pass).
 * Vendor-named subset model, not full semantics.
 * strict_icc_four_channel_curve_width_linkage_eight_
 * thousand_one_hundred_ninety_second: first ext68 linkage
 * tightened again, per-channel distinct-t rotation
 * (0.125/0.375/0.625/0.875) B+M+A bound-width sum
 * <=1/8192 (four-thousand-ninety-sixth singles and
 * eight-thousand pair/triple linkage pass ext68, rejected
 * here; eight-thousand singles and sixteen-thousand
 * BM/MA linkage pass). ICC tag data model, not full
 * colour-transform point truth.
 * strict_jis_halfwidth_endpoint_leading_pair_class_exact_
 * punct_three_upper_two_digit_three_tradeoff: first ext67
 * punct exactly three distinct exactly eight, and segment
 * class distribution exactly punct3+upper2+digit3
 * (tradeoff vs ext68 punct3+upper3+digit2, not superset;
 * that segment passes ext68, rejected here).
 * Segment byte-domain model, not full JIS X 0201.
 * Strict face requires declaration present; violations
 * rejected_encodes counted, frames not counted; clear
 * restores. Real mode set -ENOSYS not stored; set then
 * real encode -ENOSYS. */
typedef struct {
    int set;
    int strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_pairwise_distinct;
    int strict_icc_four_channel_curve_width_linkage_eight_thousand_one_hundred_ninety_second;
    int strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_tradeoff;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext69;
int uk_dv_camera_set_exif_ext69(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext69 *in);
int uk_dv_camera_get_exif_ext69(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext69 *out);
int uk_dv_camera_clear_exif_ext69(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase75: EXIF ext70 strict face (three switches
 * independent, write/read/delete independent; clear/close/
 * factory_reset true delete).
 * strict_makernote_canon_three_composite_word_count_exact_
 * seven_pairwise_hamming_six_word_sum_weighted_sum_
 * pairwise_distinct: first ext69 Canon three composites
 * exactly seven words pairwise Hamming >=6 with word sums
 * pairwise distinct, and position-weighted sums
 * (sum k*w[k], k=1..6 over non-count words) pairwise
 * distinct (Hamming-six distinct-sum fixtures with one
 * equal weighted-sum pair pass ext69, rejected here;
 * boundary/exactly-six fixtures pass). Vendor-named
 * subset model, not full semantics.
 * strict_icc_four_channel_curve_width_linkage_sixteen_
 * thousand_three_hundred_eighty_fourth: first ext69
 * linkage tightened again, per-channel distinct-t
 * rotation (0.125/0.375/0.625/0.875) B+M+A bound-width
 * sum <=1/16384 (eight-thousand singles pass ext69,
 * rejected here; base/grid3 and sixteen-thousand A
 * single pass; B/M sixteen-thousand singles first rejected
 * by four-channel point face). ICC tag data model, not
 * full colour-transform point truth.
 * strict_jis_halfwidth_endpoint_leading_pair_class_exact_
 * punct_three_upper_two_digit_three_class_order_punct_
 * digit_upper: first ext69 class distribution exactly
 * punct3+upper2+digit3, and class first-appearance order
 * in the segment is punct then digit then upper
 * (punct-upper-digit order segment passes ext69,
 * rejected here). Segment byte-domain model, not full
 * JIS X 0201.
 * Strict face requires declaration present; violations
 * rejected_encodes counted, frames not counted; clear
 * restores. Real mode set -ENOSYS not stored; set then
 * real encode -ENOSYS. */
typedef struct {
    int set;
    int strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_pairwise_distinct;
    int strict_icc_four_channel_curve_width_linkage_sixteen_thousand_three_hundred_eighty_fourth;
    int strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext70;
int uk_dv_camera_set_exif_ext70(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext70 *in);
int uk_dv_camera_get_exif_ext70(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext70 *out);
int uk_dv_camera_clear_exif_ext70(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase76: EXIF ext71 strict face (three switches
 * independent, write/read/delete independent; clear/close/
 * factory_reset true delete).
 * strict_makernote_canon_three_composite_word_count_exact_
 * seven_pairwise_hamming_six_word_sum_weighted_sum_squared_
 * sum_pairwise_distinct: first ext70 Canon three composites
 * exactly seven words pairwise Hamming >=6 with word sums
 * and position-weighted sums pairwise distinct, and squared
 * sums (sum w[k]^2, k=1..6 over non-count words) pairwise
 * distinct (Hamming-six distinct-sum/weighted fixtures with
 * one equal squared-sum pair pass ext70, rejected here;
 * boundary/exactly-six fixtures pass). Vendor-named subset
 * model, not full semantics.
 * strict_icc_four_channel_curve_width_linkage_thirty_two_
 * thousand_seven_hundred_sixty_eighth: first ext70 linkage
 * tightened again, per-channel distinct-t rotation
 * (0.125/0.375/0.625/0.875) B+M+A bound-width sum
 * <=1/32768 (sixteen-thousand A single passes ext70,
 * rejected here; base/grid3 pass; B/M sixteen-thousand
 * singles first rejected by four-channel point face).
 * ICC tag data model, not full colour-transform point truth.
 * strict_jis_halfwidth_endpoint_leading_pair_class_exact_
 * punct_three_upper_two_digit_three_class_order_punct_
 * digit_upper_class_last_order_punct_upper_digit: first
 * ext70 class distribution exactly punct3+upper2+digit3
 * with class first-appearance order punct-digit-upper, and
 * class last-appearance order punct-upper-digit
 * (punct-digit-upper first-order segment whose last order
 * is upper-punct-digit passes ext70, rejected here).
 * Segment byte-domain model, not full JIS X 0201.
 * Strict face requires declaration present; violations
 * rejected_encodes counted, frames not counted; clear
 * restores. Real mode set -ENOSYS not stored; set then
 * real encode -ENOSYS. */
typedef struct {
    int set;
    int strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_pairwise_distinct;
    int strict_icc_four_channel_curve_width_linkage_thirty_two_thousand_seven_hundred_sixty_eighth;
    int strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext71;
int uk_dv_camera_set_exif_ext71(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext71 *in);
int uk_dv_camera_get_exif_ext71(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext71 *out);
int uk_dv_camera_clear_exif_ext71(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase77: EXIF ext72 strict face (three switches
 * independent, write/read/delete independent; clear/close/
 * factory_reset true delete).
 * strict_makernote_canon_three_composite_word_count_exact_
 * seven_pairwise_hamming_six_word_sum_weighted_sum_squared_
 * sum_cubed_sum_pairwise_distinct: first ext71 Canon three
 * composites exactly seven words pairwise Hamming >=6 with
 * word sums, position-weighted sums and squared sums
 * pairwise distinct, and cubed sums (sum w[k]^3, k=1..6
 * over non-count words) pairwise distinct (fixtures with
 * one equal cubed-sum pair pass ext71, rejected here;
 * boundary/exactly-six fixtures pass). Vendor-named subset
 * model, not full semantics.
 * strict_icc_four_channel_curve_width_linkage_sixty_five_
 * thousand_five_hundred_thirty_sixth: first ext71 linkage
 * tightened again, per-channel distinct-t rotation
 * (0.125/0.375/0.625/0.875) B+M+A bound-width sum
 * <=1/65536 (thirty-two-thousand A single, bound width
 * exactly 2, passes ext71, rejected here; base/grid3
 * pass; B/M thirty-two-thousand singles first rejected by
 * four-channel point face). ICC tag data model, not full
 * colour-transform point truth.
 * strict_jis_halfwidth_endpoint_leading_pair_class_exact_
 * punct_three_upper_two_digit_three_class_order_punct_
 * digit_upper_class_last_order_punct_upper_digit_class_
 * runs_at_most_four: first ext71 class distribution
 * exactly punct3+upper2+digit3 with class first-appearance
 * order punct-digit-upper and class last-appearance order
 * punct-upper-digit, and segment class runs at most four
 * (class switches at most three; interleaved six-run
 * segment passes ext71, rejected here). Segment
 * byte-domain model, not full JIS X 0201.
 * Strict face requires declaration present; violations
 * rejected_encodes counted, frames not counted; clear
 * restores. Real mode set -ENOSYS not stored; set then
 * real encode -ENOSYS. */
typedef struct {
    int set;
    int strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_pairwise_distinct;
    int strict_icc_four_channel_curve_width_linkage_sixty_five_thousand_five_hundred_thirty_sixth;
    int strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext72;
int uk_dv_camera_set_exif_ext72(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext72 *in);
int uk_dv_camera_get_exif_ext72(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext72 *out);
int uk_dv_camera_clear_exif_ext72(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase78: EXIF ext73 strict face (three switches
 * independent, write/read/delete independent; clear/close/
 * factory_reset true delete).
 * strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_pairwise_distinct:
 * first ext72 Canon three composites exactly seven words
 * pairwise Hamming >=6 with word/weighted/squared/cubed
 * sums pairwise distinct, and fourth-power sums
 * (sum w[k]^4, k=1..6 over non-count words) pairwise
 * distinct (fixtures with one equal fourth-power pair
 * pass ext72, rejected here; boundary/exactly-six pass).
 * Vendor-named subset model, not full semantics.
 * strict_icc_four_channel_curve_width_linkage_zero: first ext72 linkage
 * <=1/65536, then per-channel distinct-t rotation
 * (0.125/0.375/0.625/0.875) B+M+A bound-width sum
 * exactly zero (A para parameter 2 single, bound width
 * exactly 1, passes ext72, rejected here; base/grid3
 * width zero pass). ICC tag data model, not full
 * colour-transform point truth.
 * strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two:
 * first ext72 class distribution exactly punct3+upper2+
 * digit3, first order punct-digit-upper, last order
 * punct-upper-digit, class runs at most four, and final
 * class run length at least two (four-run segment with
 * singleton final digit run passes ext72, rejected here;
 * five-run segment is reachable but already rejected by
 * runs-at-most-four). Segment byte-domain model, not
 * full JIS X 0201.
 * Strict face requires declaration present; violations
 * rejected_encodes counted, frames not counted; clear
 * restores. Real mode set -ENOSYS not stored; set then
 * real encode -ENOSYS. */
typedef struct {
    int set;
    int strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_pairwise_distinct;
    int strict_icc_four_channel_curve_width_linkage_zero;
    int strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext73;
int uk_dv_camera_set_exif_ext73(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext73 *in);
int uk_dv_camera_get_exif_ext73(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext73 *out);
int uk_dv_camera_clear_exif_ext73(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase79: EXIF ext74 strict face (three switches
 * independent, write/read/delete independent; clear/close/
 * factory_reset true delete).
 * strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_weighted_squared_sum_pairwise_distinct:
 * first ext73 Canon three composites exactly seven words
 * pairwise Hamming >=6 with word/weighted/squared/cubed/
 * fourth-power sums pairwise distinct, and position-
 * weighted squared sums (sum k*w[k]^2, k=1..6 over
 * non-count words) pairwise distinct (fixtures with one
 * equal weighted-squared pair pass ext73, rejected here;
 * boundary/exactly-six pass). Fifth-power equality has
 * no discriminating fixture in the named value sets
 * (exhaustive pair search: equal fifth-power pairs all
 * collide on a lower account), so weighted-squared is
 * the next account. Vendor-named subset model.
 * strict_icc_four_channel_curve_width_linkage_zero_curv_only:
 * first ext73 B+M+A bound-width sum exactly zero, then
 * B/M/A curves must all be curv type (para parameter 1
 * single-curve faces have width zero and pass ext73,
 * rejected here; base/grid3 curv pass). ICC tag data
 * model, not full colour-transform point truth.
 * strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two_first_run_exact_three:
 * first ext73 class distribution/order/runs/final-run
 * face, and first class run length exactly three
 * (four-run segment with repeated-punct first run of
 * four passes ext73, rejected here). Segment
 * byte-domain model, not full JIS X 0201.
 * Strict face requires declaration present; violations
 * rejected_encodes counted, frames not counted; clear
 * restores. Real mode set -ENOSYS not stored; set then
 * real encode -ENOSYS. */
typedef struct {
    int set;
    int strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_weighted_squared_sum_pairwise_distinct;
    int strict_icc_four_channel_curve_width_linkage_zero_curv_only;
    int strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two_first_run_exact_three;
    uint64_t exif_frames;
    uint64_t rejected_encodes;
} uk_dv_camera_exif_ext74;
int uk_dv_camera_set_exif_ext74(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext74 *in);
int uk_dv_camera_get_exif_ext74(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext74 *out);
int uk_dv_camera_clear_exif_ext74(uk_dv *d, uint32_t cam_id);
/* DEVICE-HAL phase1 传感器: 0加速度 1陀螺 2磁力 3光线 4距离 5气压。
 * 虚拟档确定性采样 (静止画像+序号微扰, 时间戳单调); 写/读/删:
 * set_virtual 写入覆盖值, clear_virtual 删除覆盖回确定性画像。 */
enum { UK_DV_SENSOR_ACCEL = 0, UK_DV_SENSOR_GYRO, UK_DV_SENSOR_MAG,
       UK_DV_SENSOR_LIGHT, UK_DV_SENSOR_PROXIMITY, UK_DV_SENSOR_PRESSURE,
       UK_DV_SENSOR_N };
int uk_dv_sensor_count(uk_dv *d, int *is_real);
int uk_dv_sensor_read(uk_dv *d, uint32_t sensor_id, float xyz[3],
                      int64_t *time_ms, int *is_real);
int uk_dv_sensor_set_virtual(uk_dv *d, uint32_t sensor_id,
                             const float xyz[3]);
int uk_dv_sensor_clear_virtual(uk_dv *d, uint32_t sensor_id);
/* DEVICE-HAL phase2 传感器启用/批量/唤醒/校准: enable 速率
 * 1..200Hz + wakeup 标志 (真档无宿主/无权限 -ENODEV/-EPERM,
 * 不回退虚拟); batch 1..64 须已启用, 时间戳严格单调 (虚拟按
 * 启用周期, 真档宿主同戳单调修复明示模型口径); 校准偏移写/
 * 读/删 (set/clear, 读面同源应用, factory_reset 连带真删)。 */
typedef struct {
    int enabled; uint32_t rate_hz; int wakeup; int calibrated;
    uint64_t samples;
    /* DEVICE-HAL phase3 速率协商: requested 为请求值, rate_hz 为
     * 实际值; negotiated=1 表示实际值经虚拟确定性/宿主回调协商,
     * 真档无回调时 negotiated=0 明示未协商 (实际=请求不冒充)。 */
    uint32_t requested_rate_hz; int negotiated;
} uk_dv_sensor_info;
int uk_dv_sensor_enable(uk_dv *d, uint32_t sensor_id,
                        uint32_t rate_hz, int wakeup);
int uk_dv_sensor_disable(uk_dv *d, uint32_t sensor_id);
int uk_dv_sensor_get_info(uk_dv *d, uint32_t sensor_id,
                          uk_dv_sensor_info *out);
int uk_dv_sensor_batch(uk_dv *d, uint32_t sensor_id, uint32_t count,
                       float *xyz_out, int64_t *times_ms,
                       int *is_real);
int uk_dv_sensor_set_calibration(uk_dv *d, uint32_t sensor_id,
                                 const float offset[3]);
int uk_dv_sensor_clear_calibration(uk_dv *d, uint32_t sensor_id);
/* DEVICE-HAL phase1 设备/HAL 名单源: guest/HAL/property 同读一表,
 * 返回 0 并填 name/hal_service/mode/effective/perm_id (-1 无权限面)。 */
typedef struct {
    const char *name; const char *hal_service;
    int mode; int effective; int perm_id;
} uk_dv_device_info;
int uk_dv_device_info_get(uk_dv *d, int dev, uk_dv_device_info *out);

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
       UK_DV_OP_MIC_PCM, UK_DV_OP_AUDIO_PCM,
       /* DEVICE-HAL phase1: op14 相机帧摘要 / op15 传感器采样 (文本) */
       UK_DV_OP_CAMERA, UK_DV_OP_SENSOR,
       /* DEVICE-HAL phase2: op16 相机会话 / op17 传感器信息 (文本) */
       UK_DV_OP_CAMERA_SESSION, UK_DV_OP_SENSOR_INFO,
       /* DEVICE-HAL phase3: op18 音频协商格式 (文本, arg=dev) */
       UK_DV_OP_AUDIO_FORMAT,
       /* DEVICE-HAL phase4: op19 相机编码/预览流 (文本, arg=cam_id) */
       UK_DV_OP_CAMERA_ENCODE,
       /* DEVICE-HAL phase5: op20 相机 JPEG EXIF 元数据 (文本) */
       UK_DV_OP_CAMERA_EXIF,
       /* DEVICE-HAL phase6: op21 相机 EXIF 扩展标签 (文本) */
       UK_DV_OP_CAMERA_EXIF_EXT,
       /* DEVICE-HAL phase7: op22 相机 EXIF 余标签 (文本) */
       UK_DV_OP_CAMERA_EXIF_EXT2,
       /* DEVICE-HAL phase8: op23 相机 EXIF 余标签续 (文本) */
       UK_DV_OP_CAMERA_EXIF_EXT3,
       /* DEVICE-HAL phase9: op24 相机 EXIF 余标签续二 (文本) */
       UK_DV_OP_CAMERA_EXIF_EXT4,
       /* DEVICE-HAL phase10: op25 相机 EXIF 余标签续三 (文本) */
       UK_DV_OP_CAMERA_EXIF_EXT5,
       /* DEVICE-HAL phase11: op26 相机 EXIF 余标签续四 (文本) */
       UK_DV_OP_CAMERA_EXIF_EXT6,
       /* DEVICE-HAL phase12: op27 相机 EXIF 余标签续五 (文本) */
       UK_DV_OP_CAMERA_EXIF_EXT7,
       /* DEVICE-HAL phase13: op28 相机 EXIF 余标签续六 (文本) */
       UK_DV_OP_CAMERA_EXIF_EXT8,
       /* DEVICE-HAL phase14: op29 相机 EXIF IFD0 分辨率/色彩 (文本) */
       UK_DV_OP_CAMERA_EXIF_EXT9,
       /* DEVICE-HAL phase15: op30 相机 EXIF IFD0 图像结构 (文本) */
       UK_DV_OP_CAMERA_EXIF_EXT10,
       /* DEVICE-HAL phase16: op31 相机 EXIF 双串/字符集 (文本) */
       UK_DV_OP_CAMERA_EXIF_EXT11,
       /* DEVICE-HAL phase17: op32 相机 EXIF 余标准标签 (文本) */
       UK_DV_OP_CAMERA_EXIF_EXT12,
       /* DEVICE-HAL phase18: op33 相机 EXIF TIFF-EP 余标签 (文本) */
       UK_DV_OP_CAMERA_EXIF_EXT13,
       /* DEVICE-HAL phase19: op34 相机 EXIF TIFF-EP 余标签续二 (文本) */
       UK_DV_OP_CAMERA_EXIF_EXT14,
       /* DEVICE-HAL phase20: op35 相机 EXIF TIFF-EP 余标签续三 (文本) */
       UK_DV_OP_CAMERA_EXIF_EXT15,
       /* DEVICE-HAL phase21: op36 相机 EXIF 条带/瓷砖余标签 (文本) */
       UK_DV_OP_CAMERA_EXIF_EXT16,
       /* DEVICE-HAL phase22: op37 相机 EXIF SMin/SMax+JPEG 余标签 */
       UK_DV_OP_CAMERA_EXIF_EXT17,
       /* DEVICE-HAL phase23: op38 相机 EXIF ClipPath 家族 (文本) */
       UK_DV_OP_CAMERA_EXIF_EXT18,
       /* DEVICE-HAL phase24: op39 相机 EXIF TIFF/EP 余标签 (文本) */
       UK_DV_OP_CAMERA_EXIF_EXT19,
       /* DEVICE-HAL phase25: op40 相机 EXIF 传真/CFA/时区/噪声 */
       UK_DV_OP_CAMERA_EXIF_EXT20,
       /* DEVICE-HAL phase26: op41 相机 EXIF 计数联动严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT21,
       /* DEVICE-HAL phase27: op42 相机 EXIF 光度/色彩联动严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT22,
       /* DEVICE-HAL phase28: op43 相机 EXIF 调色板/平面/位深值域严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT23,
       /* DEVICE-HAL phase29: op44 相机 EXIF 复数/未定义/值域严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT24,
       /* DEVICE-HAL phase30: op45 相机 EXIF 响应曲线联动严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT25,
       /* DEVICE-HAL phase31: op46 相机 EXIF 响应曲线数值严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT26,
       /* DEVICE-HAL phase32: op47 相机 EXIF 逐通道/密度/码点严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT27,
       /* DEVICE-HAL phase33: op48 相机 EXIF alpha/XMP/ICC 严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT28,
       /* DEVICE-HAL phase34: op49 相机 EXIF MakerNote/XMP/ICC扩展严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT29,
       /* DEVICE-HAL phase35: op50 相机 EXIF 合成曝光/XMP值/ICC日期严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT30,
       /* DEVICE-HAL phase36: op51 相机 EXIF XMP元素/MakerNote条目/几何严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT31,
       /* DEVICE-HAL phase37: op52 相机 EXIF XMP命名空间/ICC tag表/整除覆盖严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT32,
       /* DEVICE-HAL phase38: op53 相机 EXIF ICC语义/单通道/厂商头严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT33,
       /* DEVICE-HAL phase39: op54 相机 EXIF 厂商条目/mluc/JPEG过程严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT34,
       /* DEVICE-HAL phase40: op55 相机 EXIF 条带/瓷砖/JPEG表数据面 */
       UK_DV_OP_CAMERA_EXIF_EXT35,
       /* DEVICE-HAL phase41: op56 相机 EXIF 条带/瓷砖几何与JPEG表严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT36,
       /* DEVICE-HAL phase42: op57 相机 EXIF JPEG表编码器对拍严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT37,
       /* DEVICE-HAL phase43: op58 相机 EXIF 内容/AC全表严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT38,
       /* DEVICE-HAL phase44: op59 相机 EXIF 大数据扩容面 */
       UK_DV_OP_CAMERA_EXIF_EXT39,
       /* DEVICE-HAL phase45: op60 相机 EXIF X0212/瓷砖混合严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT40,
       /* DEVICE-HAL phase46: op61 相机 EXIF 半角片假名/共存/条带严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT41,
       /* DEVICE-HAL phase47: op62 相机 EXIF 罗马字/X0212行严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT42,
       /* DEVICE-HAL phase48: op63 相机 EXIF 共存/X0212位/ICC头尾严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT43,
       /* DEVICE-HAL phase49: op64 相机 EXIF 私有/chad/四态严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT44,
       /* DEVICE-HAL phase50: op65 相机 EXIF 复合/CLUT/顺序严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT45,
       /* DEVICE-HAL phase51: op66 相机 EXIF 枚举/单调角点/段长严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT46,
       /* DEVICE-HAL phase52: op67 相机 EXIF 命名/采样全边/混排严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT47,
       /* DEVICE-HAL phase53: op68 相机 EXIF ShotAF/复合内线/全域严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT48,
       /* DEVICE-HAL phase54: op69 相机 EXIF 双复合/全链/覆盖严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT49,
       /* DEVICE-HAL phase55: op70 相机 EXIF SonyNikon/逐点/逐类严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT50,
       /* DEVICE-HAL phase56: op71 相机 EXIF 其余厂商/异点/逐类四严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT51,
       /* DEVICE-HAL phase57: op72 相机 EXIF 命名唯一/端点/半角类账严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT52,
       /* DEVICE-HAL phase58: op73 相机 EXIF tag升序/四通道/半角类账二严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT53,
       /* DEVICE-HAL phase59: op74 相机 EXIF 值序/四通道输出/半角类账三严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT54,
       /* DEVICE-HAL phase60: op75 相机 EXIF 值严格递增/四通道输入/半角端点严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT55,
       /* DEVICE-HAL phase61: op76 相机 EXIF 值步长/四通道M/半角端点序严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT56,
       /* DEVICE-HAL phase62: op77 相机 EXIF 步长上界/四通道A/半角端点间距严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT57,
       /* DEVICE-HAL phase63: op78 相机 EXIF 步长恰一/界宽联动/端点间距收紧严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT58,
       /* DEVICE-HAL phase64: op79 相机 EXIF 步长恰一首值零/界宽联动收紧/端点间距再收紧严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT59,
       /* DEVICE-HAL phase65: op80 相机 EXIF 步长恰一首值零末值二三/界宽联动再收紧/端点间距再再收紧严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT60,
       /* DEVICE-HAL phase66: op81 相机 EXIF 步长恰一首值零末值恰三/界宽联动再再收紧/端点间距至多二严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT61,
       /* DEVICE-HAL phase67: op82 相机 EXIF Canon三复合/界宽联动再再再收紧/端点间距至多一严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT62,
       /* DEVICE-HAL phase68: op83 相机 EXIF Canon三复合字数恰七/界宽联动再再再再收紧/端点首对严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT63,
       /* DEVICE-HAL phase69: op84 相机 EXIF Canon三复合恰七字tag升序/界宽联动再再再再再收紧/端点首对加大写三严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT64,
       /* DEVICE-HAL phase70: op85 相机 EXIF Canon三复合恰七字两两Hamming至少三/界宽联动再再再再再再收紧/端点首对加大写三数字三严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT65,
       /* DEVICE-HAL phase71: op86 相机 EXIF Canon三复合恰七字两两Hamming至少四/界宽联动再再再再再再再收紧/端点首对加标点三取舍严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT66,
       /* DEVICE-HAL phase72: op87 相机 EXIF Canon三复合恰七字两两Hamming至少五/界宽联动再再再再再再再收紧/端点首对标点三标点恰三distinct恰八严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT67,
       /* DEVICE-HAL phase73: op88 相机 EXIF Canon三复合恰七字两两Hamming至少六/界宽联动再再再再再再再再收紧/端点首对类分布恰标点三上三数二严格面 */
       UK_DV_OP_CAMERA_EXIF_EXT68,
       /* DEVICE-HAL phase74: op89 camera EXIF Canon Hamming six word-sum distinct/linkage eight-thousand/JIS class tradeoff strict face */
       UK_DV_OP_CAMERA_EXIF_EXT69,
       /* DEVICE-HAL phase75: op90 camera EXIF Canon weighted-sum distinct/linkage sixteen-thousand/JIS class-order strict face */
       UK_DV_OP_CAMERA_EXIF_EXT70,
       /* DEVICE-HAL phase76: op91 camera EXIF Canon squared-sum distinct/linkage thirty-two-thousand/JIS class-last-order strict face */
       UK_DV_OP_CAMERA_EXIF_EXT71,
       UK_DV_OP_CAMERA_EXIF_EXT72,
       /* DEVICE-HAL phase78: op93 camera EXIF Canon fourth-power distinct/linkage zero/JIS final-run strict face */
       UK_DV_OP_CAMERA_EXIF_EXT73,
       /* DEVICE-HAL phase79: op94 camera EXIF Canon weighted-squared distinct/linkage zero curv-only/JIS first-run strict face */
       UK_DV_OP_CAMERA_EXIF_EXT74, UK_DV_OP_N };
int uk_dv_call_text(uk_dv *d, int op, uint32_t arg, char *buf, size_t cap);
/* phase22 二进制 PCM 数据面: op12 mic 直写 / op13 audio 直读 guest 缓冲。
 * 帧格式 16B 头: magic "UKPCM1\0\0" + u32le frames + u8 is_real +
 * u8 channels + u16le rate/1000? 见 uk_dv_pcm_header; 其后 s16le PCM。
 * cap 不足 -ERANGE 不截断; frames 1..4800 (arg=0 取 480)。 */
#define UK_DV_PCM_HDR 16
int uk_dv_mic_pcm(uk_dv *d, uint32_t frames, uint8_t *buf, size_t cap);
int uk_dv_audio_pcm(uk_dv *d, const uint8_t *buf, size_t len, uint32_t frames);
#endif
