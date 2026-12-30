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
 * 原始字节 len 0=缺席否则 1..64 (厂商私有面原样写入不解析,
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
    uint8_t maker_note[64]; uint32_t maker_note_len;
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
 * /2=JIS (ISO-2022-JP 字节, ESC$B/ESC$@ 汉字态须 ESC(B/J
 * 回 ASCII 态收尾, 不收 SO/SI 与 JIS X 0212), len 1..64、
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
 * 在场; InterColorProfile len 0=缺席否则 16..64 且 ICC 头
 * size 大端字段须等于 len、profile class 须为 mntr/scnr/
 * prtr/link/spac/abst/nmcl 之一、len 后字节须零 (只校验头,
 * 不解析 tag 表不冒充完整 ICC); OECF columns/rows 同零=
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
    uint8_t intercolor_profile[64];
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
 * 其余项须零; TransferFunction count 0=缺席否则恰 768
 * (3 通道各 256 SHORT, 每通道单调不减); ColorMap entries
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
       UK_DV_OP_CAMERA_EXIF_EXT19, UK_DV_OP_N };
int uk_dv_call_text(uk_dv *d, int op, uint32_t arg, char *buf, size_t cap);
/* phase22 二进制 PCM 数据面: op12 mic 直写 / op13 audio 直读 guest 缓冲。
 * 帧格式 16B 头: magic "UKPCM1\0\0" + u32le frames + u8 is_real +
 * u8 channels + u16le rate/1000? 见 uk_dv_pcm_header; 其后 s16le PCM。
 * cap 不足 -ERANGE 不截断; frames 1..4800 (arg=0 取 480)。 */
#define UK_DV_PCM_HDR 16
int uk_dv_mic_pcm(uk_dv *d, uint32_t frames, uint8_t *buf, size_t cap);
int uk_dv_audio_pcm(uk_dv *d, const uint8_t *buf, size_t len, uint32_t frames);
#endif
