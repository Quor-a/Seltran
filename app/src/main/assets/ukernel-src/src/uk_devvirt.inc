/* uk_devvirt.inc — 设备虚拟化/真机转发实现。GPL-3.0-or-later。
 * 由 ukernel.c 与测试主程序各 include 一次 (同 uk_gpu_host.inc 例)。 */
#include <stdlib.h>
#include <string.h>
#include <math.h>

struct uk_dv {
    uint64_t seed; uint32_t reset_count;
    int mode[UK_DV_NDEV];
    uk_dv_host host; int has_host;
    /* fingerprint */
    uint32_t fp_enrolled_mask; int fp_script[16]; uint32_t fp_script_n, fp_script_pos;
    uint32_t fp_fail_streak; uint64_t fp_token_seq; int fp_busy;
    /* mobile virtual */
    uk_dv_mobile mobile_v; uk_dv_mobile mobile_slot[2]; int airplane; uint32_t mobile_events;
    /* location virtual */
    uk_dv_location loc_v; int loc_v_set; int64_t loc_last_time;
    /* wifi virtual */
    uk_dv_wifi_ap wifi_v[4]; uint32_t wifi_v_n; int wifi_conn; /* index or -1 */
    /* mic virtual phase / audio virtual sink */
    uint64_t mic_frame_pos;
    uint64_t audio_v_frames; uint32_t audio_v_checksum; uint32_t mic_owner; int audio_focus;
};

static uint64_t uk_dv_mix(uint64_t x) {
    x ^= x >> 33; x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33; x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33; return x;
}

uk_dv *uk_dv_create(uint64_t seed) {
    uk_dv *d = (uk_dv *)calloc(1, sizeof(*d));
    int i;
    if (!d) return NULL;
    d->seed = seed ? seed : 0x756b65726e656cULL; /* "ukernel" */
    for (i = 0; i < UK_DV_NDEV; i++) d->mode[i] = UK_DV_AUTO;
    d->mode[UK_DV_FINGERPRINT] = UK_DV_VIRTUAL;
    d->mode[UK_DV_IDENTITY] = UK_DV_VIRTUAL; /* 串号恒虚拟, 不泄露宿主 */
    /* 虚拟移动画像默认: SIM ready/4G/数据连通 (确定性) */
    strcpy(d->mobile_v.carrier, "ukernel-mobile");
    strcpy(d->mobile_v.mcc_mnc, "46000");
    d->mobile_v.sim_state = 1; d->mobile_v.signal_dbm = -85;
    d->mobile_v.data_state = 2; d->mobile_v.roaming = 0;
    d->mobile_v.network_type = 3;
    d->mobile_slot[0] = d->mobile_v;
    d->mobile_slot[1] = d->mobile_v; d->mobile_slot[1].sim_state = 0;
    d->mobile_slot[1].signal_dbm = -140; d->mobile_slot[1].data_state = 0;
    d->mobile_slot[1].network_type = 0; d->mobile_slot[1].carrier[0] = 0;
    /* 虚拟 WiFi 默认两 AP */
    d->audio_focus = 1; d->wifi_v_n = 2; d->wifi_conn = -1;
    strcpy(d->wifi_v[0].ssid, "ukernel-wifi");
    strcpy(d->wifi_v[0].bssid, "02:75:6b:00:00:01");
    d->wifi_v[0].rssi_dbm = -50; d->wifi_v[0].freq_mhz = 5180;
    strcpy(d->wifi_v[1].ssid, "ukernel-wifi-2g");
    strcpy(d->wifi_v[1].bssid, "02:75:6b:00:00:02");
    d->wifi_v[1].rssi_dbm = -67; d->wifi_v[1].freq_mhz = 2437;
    return d;
}
void uk_dv_destroy(uk_dv *d) { free(d); }
void uk_dv_set_host(uk_dv *d, const uk_dv_host *h) {
    if (!d) return;
    if (h) { d->host = *h; d->has_host = 1; }
    else { memset(&d->host, 0, sizeof(d->host)); d->has_host = 0; }
}
int uk_dv_set_mode(uk_dv *d, int dev, int mode) {
    uk_surface_decision("dv_device", "uk_dv_set_mode", NULL);
    uk_channel_arbitrate(UK_CD_DEVICE,
    UK_CH_BIT(UK_CH_HOST_DIRECT) |
    UK_CH_BIT(UK_CH_VIRTUAL), "dv_set_mode", NULL);
    if (!d || dev < 0 || dev >= UK_DV_NDEV ||
        mode < UK_DV_VIRTUAL || mode > UK_DV_AUTO) return -UK_DV_EINVAL;
    if (dev == UK_DV_IDENTITY && mode == UK_DV_REAL)
        return -UK_DV_EINVAL; /* 真串号永不转发, 防泄露 */
    if (dev == UK_DV_FINGERPRINT && mode == UK_DV_REAL &&
        !(d->has_host && d->host.fp_authenticate))
        return -UK_DV_ENOSYS; /* 真指纹未注册: 不冒充 (phase20 注册后可切) */
    d->mode[dev] = mode; return 0;
}
int uk_dv_get_mode(uk_dv *d, int dev) {
    if (!d || dev < 0 || dev >= UK_DV_NDEV) return -UK_DV_EINVAL;
    return d->mode[dev];
}
static int uk_dv_host_has(uk_dv *d, int dev) {
    if (!d->has_host) return 0;
    switch (dev) {
    case UK_DV_MIC: return d->host.mic_read != NULL;
    case UK_DV_LOCATION: return d->host.location_get != NULL;
    case UK_DV_WIFI: return d->host.wifi_scan != NULL || d->host.wifi_info != NULL;
    case UK_DV_AUDIO_OUT: return d->host.audio_write != NULL;
    case UK_DV_MOBILE: return d->host.mobile_get != NULL;
    case UK_DV_FINGERPRINT: return d->host.fp_authenticate != NULL;
    default: return 0;
    }
}
static int uk_dv_perm_for(int dev) {
    switch (dev) {
    case UK_DV_MIC: return 0; case UK_DV_LOCATION: return 1;
    case UK_DV_WIFI: return 2; case UK_DV_MOBILE: return 3;
    case UK_DV_FINGERPRINT: return 4;
    default: return -1;
    }
}
static int uk_dv_real_ready(uk_dv *d, int dev) {
    int p;
    if (!uk_dv_host_has(d, dev)) return -UK_DV_ENODEV;
    p = uk_dv_perm_for(dev);
    if (p >= 0 && d->host.permission && !d->host.permission(d->host.user, p))
        return -UK_DV_EPERM;
    return 1;
}
uint32_t uk_dv_advertised(uk_dv *d) {
    uint32_t m = 0; int dev;
    if (!d) return 0;
    for (dev = 0; dev < UK_DV_NDEV; dev++) {
        m |= UK_DV_CLAIM(dev, 0); /* 虚拟面全实现 */
        if (uk_dv_real_ready(d, dev) == 1) m |= UK_DV_CLAIM(dev, 1);
    }
    return m;
}
int uk_dv_effective(uk_dv *d, int dev) {
    if (!d || dev < 0 || dev >= UK_DV_NDEV) return -UK_DV_EINVAL;
    if (d->mode[dev] == UK_DV_VIRTUAL) return 0;
    if (d->mode[dev] == UK_DV_REAL) return uk_dv_real_ready(d, dev);
    return uk_dv_real_ready(d, dev) == 1 ? 1 : 0; /* AUTO: 有真用真 */
}

/* ---- 1 虚拟指纹 ---- */
int uk_dv_fp_enroll(uk_dv *d, uint32_t id) {
    if (!d || id >= 10) return -UK_DV_EINVAL;
    d->fp_enrolled_mask |= 1u << id; return 0;
}
uint32_t uk_dv_fp_enrolled(uk_dv *d) {
    uint32_t n = 0, m = d ? d->fp_enrolled_mask : 0;
    while (m) { n += m & 1u; m >>= 1; } return n;
}
int uk_dv_fp_script(uk_dv *d, const int *o, uint32_t n) {
    uint32_t i;
    if (!d || !o || n > 16) return -UK_DV_EINVAL;
    for (i = 0; i < n; i++) {
        if (o[i] < UK_FP_SUCCESS || o[i] > UK_FP_CANCEL) return -UK_DV_EINVAL;
        d->fp_script[i] = o[i];
    }
    d->fp_script_n = n; d->fp_script_pos = 0; return 0;
}
int uk_dv_fp_remove(uk_dv *d, uint32_t id) {
    if (!d || id >= 10) return -UK_DV_EINVAL;
    d->fp_enrolled_mask &= ~(1u << id); return 0;
}
int uk_dv_fp_begin(uk_dv *d) {
    if (!d) return -UK_DV_EINVAL;
    if (d->fp_busy) return -UK_DV_EBUSY;
    d->fp_busy = 1; return 0;
}
int uk_dv_fp_cancel(uk_dv *d) {
    if (!d) return -UK_DV_EINVAL;
    if (!d->fp_busy) return -UK_DV_EINVAL; /* 无进行中: 确定性失败 */
    d->fp_busy = 0; return UK_FP_CANCEL; /* 恰一次 */
}
uint32_t uk_dv_fp_export(uk_dv *d) { return d ? d->fp_enrolled_mask : 0; }
int uk_dv_fp_import(uk_dv *d, uint32_t mask) {
    if (!d || mask >> 10) return -UK_DV_EINVAL;
    d->fp_enrolled_mask = mask; return 0;
}
int uk_dv_fp_authenticate(uk_dv *d, uint64_t challenge, uint64_t *tok) {
    int r, e;
    if (!d) return -UK_DV_EINVAL;
    d->fp_busy = 0;
    e = uk_dv_effective(d, UK_DV_FINGERPRINT);
    if (e < 0) return e; /* REAL 无宿主/无权限: 确定性错误不回退虚拟 */
    if (e == 1) { /* phase20 真指纹宿主转发 (BiometricPrompt 面) */
        uint64_t ht = 0;
        r = d->host.fp_authenticate(d->host.user, challenge, &ht);
        if (r < UK_FP_SUCCESS || r > UK_FP_NOT_ENROLLED) return -UK_DV_EIO;
        if (r == UK_FP_SUCCESS && tok) *tok = ht;
        return r;
    }
    if (!d->fp_enrolled_mask) return UK_FP_NOT_ENROLLED;
    if (d->fp_fail_streak >= 5) return UK_FP_LOCKOUT;
    r = d->fp_script_pos < d->fp_script_n
        ? d->fp_script[d->fp_script_pos++] : UK_FP_SUCCESS;
    if (r == UK_FP_SUCCESS) {
        d->fp_fail_streak = 0;
        if (tok) *tok = uk_dv_mix(d->seed ^ challenge ^ ++d->fp_token_seq);
    } else if (r == UK_FP_FAIL) d->fp_fail_streak++;
    return r;
}

/* ---- 2 虚拟串号 ---- */
static void uk_dv_imei(uint64_t seed, char out[16]) {
    uint64_t x = uk_dv_mix(seed); int i, sum = 0;
    out[0] = '8'; out[1] = '6'; /* TAC 前缀固定段, 其余派生 */
    for (i = 2; i < 14; i++) { x = uk_dv_mix(x); out[i] = (char)('0' + x % 10); }
    for (i = 0; i < 14; i++) {
        int v = out[i] - '0';
        if (i % 2 == 1) { v *= 2; if (v > 9) v -= 9; }
        sum += v;
    }
    out[14] = (char)('0' + (10 - sum % 10) % 10); out[15] = 0;
}
int uk_dv_imei_luhn_ok(const char *s) {
    int i, sum = 0;
    if (!s || strlen(s) != 15) return 0;
    for (i = 0; i < 15; i++) {
        int v;
        if (s[i] < '0' || s[i] > '9') return 0;
        v = s[i] - '0';
        if (i % 2 == 1) { v *= 2; if (v > 9) v -= 9; }
        sum += v;
    }
    return sum % 10 == 0;
}
int uk_dv_identity_get(uk_dv *d, uk_dv_identity *o) {
    uk_surface_decision("dv_device", "uk_dv_identity_get", NULL);
    uk_channel_arbitrate(UK_CD_DEVICE,
    UK_CH_BIT(UK_CH_HOST_DIRECT) |
    UK_CH_BIT(UK_CH_VIRTUAL), "dv_identity_get", NULL);
    uint64_t x; int i;
    static const char hexd[] = "0123456789abcdef";
    if (!d || !o) return -UK_DV_EINVAL;
    memset(o, 0, sizeof(*o));
    uk_dv_imei(d->seed, o->imei);
    uk_dv_imei(d->seed ^ 0x5a5aULL, o->imei2);
    x = uk_dv_mix(d->seed ^ 0x5e71a1ULL);
    strcpy(o->serial, "UK");
    for (i = 0; i < 10; i++) { x = uk_dv_mix(x);
        o->serial[2 + i] = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ"[x % 34]; }
    o->serial[12] = 0;
    x = uk_dv_mix(d->seed ^ 0xa1dULL);
    for (i = 0; i < 16; i++) { x = uk_dv_mix(x); o->android_id[i] = hexd[x & 15]; }
    o->android_id[16] = 0;
    strcpy(o->brand, "ukernel"); strcpy(o->model, "ukernel-arm64");
    /* build fingerprint 与 serial/model 同源一致 */
    snprintf(o->build_fingerprint, sizeof(o->build_fingerprint),
             "ukernel/ukernel-arm64/ukernel:17/UK17.0/%s:user/release-keys",
             o->serial);
    return 0;
}

int uk_dv_identity_view(uk_dv *d, int face, int perm_ok, char *out, size_t cap) {
    uk_dv_identity id;
    if (!d || !out || cap < 16 || face < 0 || face > 2) return -UK_DV_EINVAL;
    if (!perm_ok) { out[0] = 0; return 0; }
    uk_dv_identity_get(d, &id);
    strcpy(out, id.imei); (void)face; /* 三面同源同值 */
    return 0;
}
int uk_dv_factory_reset(uk_dv *d) {
    if (!d) return -UK_DV_EINVAL;
    d->seed = uk_dv_mix(d->seed ^ 0xfa7707ULL ^ ++d->reset_count);
    d->fp_enrolled_mask = 0; d->fp_fail_streak = 0; d->wifi_conn = -1;
    return 0;
}
uint32_t uk_dv_reset_count(uk_dv *d) { return d ? d->reset_count : 0; }

/* ---- 3/10 移动网络 ---- */
int uk_dv_signal_level(int dbm) {
    if (dbm >= -85) return 4; if (dbm >= -95) return 3;
    if (dbm >= -105) return 2; if (dbm >= -115) return 1; return 0;
}
int uk_dv_mobile_set_virtual(uk_dv *d, const uk_dv_mobile *m) {
    if (!d || !m) return -UK_DV_EINVAL;
    d->mobile_v = *m; return 0;
}
int uk_dv_mobile_consistent(const uk_dv_mobile *m) {
    if (!m) return 0;
    if (m->sim_state != 1) /* 未插/锁定: 无信号无数据无制式 */
        return m->data_state == 0 && m->network_type == 0 &&
               uk_dv_signal_level(m->signal_dbm) == 0;
    if (m->data_state == 2 && m->network_type == 0) return 0;
    if (m->network_type > 0 && uk_dv_signal_level(m->signal_dbm) == 0 &&
        m->signal_dbm < -140) return 0; /* 满格无服务类矛盾 */
    return 1;
}
int uk_dv_mobile_set_airplane(uk_dv *d, int on) {
    if (!d) return -UK_DV_EINVAL;
    on = !!on;
    if (d->airplane != on) { d->airplane = on; d->mobile_events++; }
    return 0;
}
uint32_t uk_dv_mobile_events(uk_dv *d) { return d ? d->mobile_events : 0; }
int uk_dv_mobile_set_slot(uk_dv *d, int slot, const uk_dv_mobile *m) {
    if (!d || !m || slot < 0 || slot > 1) return -UK_DV_EINVAL;
    if (!uk_dv_mobile_consistent(m)) return -UK_DV_EINVAL;
    d->mobile_slot[slot] = *m; d->mobile_events++;
    if (slot == 0) d->mobile_v = *m;
    return 0;
}
int uk_dv_mobile_get(uk_dv *d, uk_dv_mobile *o, int *is_real) {
    int e;
    if (!d || !o) return -UK_DV_EINVAL;
    /* batch-205: 宿主有真移动但权限撤销 -> 确定性无服务, 不回退虚拟冒充 */
    if (d->mode[UK_DV_MOBILE] != UK_DV_VIRTUAL &&
        uk_dv_host_has(d, UK_DV_MOBILE) &&
        d->host.permission && !d->host.permission(d->host.user, 3)) {
        memset(o, 0, sizeof(*o)); o->sim_state = 1; o->signal_dbm = -140;
        if (is_real) *is_real = 1;
        return 0;
    }
    e = uk_dv_effective(d, UK_DV_MOBILE);
    if (e < 0) return e;
    if (is_real) *is_real = e;
    if (e == 1) return d->host.mobile_get(d->host.user, o);
    *o = d->mobile_v;
    if (d->airplane) { o->signal_dbm = -140; o->data_state = 0;
                       o->network_type = 0; }
    return 0;
}
int uk_dv_mobile_get_slot(uk_dv *d, int slot, uk_dv_mobile *o, int *is_real) {
    if (!d || !o || slot < 0 || slot > 1) return -UK_DV_EINVAL;
    if (slot == 0) return uk_dv_mobile_get(d, o, is_real);
    if (is_real) *is_real = 0; /* 副卡虚拟面明示 */
    *o = d->mobile_slot[1];
    if (d->airplane) { o->signal_dbm = -140; o->data_state = 0;
                       o->network_type = 0; }
    return 0;
}

/* ---- 4 子进程解除 ---- */
int uk_dv_child_admit(uint32_t cur) {
    return cur < UK_DV_MAX_PROCS ? 0 : -11; /* -EAGAIN */
}

/* ---- 5 麦克风 ---- */
int uk_dv_mic_read(uk_dv *d, int16_t *pcm, uint32_t frames,
                   uint32_t rate, uint32_t ch, int *is_real) {
    int e; uint32_t i, c;
    if (!d || !pcm || !frames || !uk_dv_audio_format_ok(rate, ch)) return -UK_DV_EINVAL;
    if (d->mode[UK_DV_MIC] != UK_DV_VIRTUAL && uk_dv_host_has(d, UK_DV_MIC) &&
        d->host.permission && !d->host.permission(d->host.user, 0) &&
        d->mic_owner) { /* 录音中途撤销: 静音帧 (batch-207) */
        memset(pcm, 0, frames * ch * sizeof(int16_t));
        if (is_real) *is_real = 1;
        return (int)frames;
    }
    e = uk_dv_effective(d, UK_DV_MIC);
    if (e < 0) return e;
    if (is_real) *is_real = e;
    if (e == 1) return d->host.mic_read(d->host.user, pcm, frames, rate, ch);
    for (i = 0; i < frames; i++) { /* 440Hz 确定性正弦 */
        double t = (double)(d->mic_frame_pos + i) / (double)rate;
        int16_t v = (int16_t)(12000.0 * sin(6.283185307179586 * 440.0 * t));
        for (c = 0; c < ch; c++) pcm[i * ch + c] = v;
    }
    d->mic_frame_pos += frames;
    return (int)frames;
}

/* ---- 6 定位 ---- */
int uk_dv_location_set_virtual(uk_dv *d, const uk_dv_location *l) {
    if (!d || !l || l->lat < -90 || l->lat > 90 ||
        l->lon < -180 || l->lon > 180 || l->accuracy_m < 0)
        return -UK_DV_EINVAL;
    d->loc_v = *l; d->loc_v_set = 1; return 0;
}
int uk_dv_location_get(uk_dv *d, uk_dv_location *o, int *is_real) {
    int e, r;
    if (!d || !o) return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_LOCATION);
    if (e < 0) return e;
    if (is_real) *is_real = e;
    if (e == 1) {
        r = d->host.location_get(d->host.user, o);
        if (r == 0 && (o->lat < -90 || o->lat > 90 ||
                       o->lon < -180 || o->lon > 180))
            return -UK_DV_EIO; /* 宿主给坏坐标大声失败不转发 */
        return r;
    }
    if (!d->loc_v_set) { /* 默认虚拟坐标 (确定性, 非真机) */
        o->lat = 31.2304; o->lon = 121.4737; o->accuracy_m = 10.0f;
        o->time_ms = 0; o->provider = 0; return 0;
    }
    *o = d->loc_v; return 0;
}

/* ---- 7/8 WiFi ---- */
int uk_dv_wifi_scan(uk_dv *d, uk_dv_wifi_ap *aps, uint32_t cap, int *is_real) {
    int e; uint32_t i, n;
    if (!d || !aps || !cap) return -UK_DV_EINVAL;
    /* batch-209: 宿主有真WiFi但权限撤销 -> 确定性错误, 不回退虚拟冒充 */
    if (d->mode[UK_DV_WIFI] != UK_DV_VIRTUAL && uk_dv_host_has(d, UK_DV_WIFI) &&
        d->host.permission && !d->host.permission(d->host.user, 2))
        return -UK_DV_EPERM;
    e = uk_dv_effective(d, UK_DV_WIFI);
    if (e < 0) return e;
    if (is_real) *is_real = e;
    if (e == 1) {
        if (!d->host.wifi_scan) return -UK_DV_ENODEV;
        return d->host.wifi_scan(d->host.user, aps, cap);
    }
    n = d->wifi_v_n < cap ? d->wifi_v_n : cap;
    for (i = 0; i < n; i++) {
        aps[i] = d->wifi_v[i];
        aps[i].connected = ((int)i == d->wifi_conn);
        aps[i].ip4 = aps[i].connected ? 0xC0A80164u : 0; /* 192.168.1.100 */
    }
    return (int)n;
}
int uk_dv_wifi_connect(uk_dv *d, const char *ssid) {
    uint32_t i;
    if (!d || !ssid) return -UK_DV_EINVAL;
    if (uk_dv_effective(d, UK_DV_WIFI) == 1)
        return -UK_DV_ENOSYS; /* 真机连接归宿主系统, guest 不代连 */
    for (i = 0; i < d->wifi_v_n; i++)
        if (!strcmp(d->wifi_v[i].ssid, ssid)) { d->wifi_conn = (int)i; return 0; }
    return -UK_DV_ENODEV;
}
int uk_dv_wifi_info(uk_dv *d, uk_dv_wifi_ap *o, int *is_real) {
    int e;
    if (!d || !o) return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_WIFI);
    if (e < 0) return e;
    if (is_real) *is_real = e;
    if (e == 1) {
        if (!d->host.wifi_info) return -UK_DV_ENODEV;
        return d->host.wifi_info(d->host.user, o);
    }
    if (d->wifi_conn < 0) { memset(o, 0, sizeof(*o)); return 0; }
    *o = d->wifi_v[d->wifi_conn]; o->connected = 1; o->ip4 = 0xC0A80164u;
    return 0;
}

/* ---- 9 声音输出 ---- */
int uk_dv_audio_write(uk_dv *d, const int16_t *pcm, uint32_t frames,
                      uint32_t rate, uint32_t ch, int *is_real) {
    int e; uint32_t i;
    if (!d || !pcm || !frames || !uk_dv_audio_format_ok(rate, ch)) return -UK_DV_EINVAL;
    if (!d->audio_focus) return 0; /* 焦点丢失暂停, 不继续出声 */
    e = uk_dv_effective(d, UK_DV_AUDIO_OUT);
    if (e < 0) return e;
    if (is_real) *is_real = e;
    if (e == 1) return d->host.audio_write(d->host.user, pcm, frames, rate, ch);
    for (i = 0; i < frames * ch; i++)
        d->audio_v_checksum = d->audio_v_checksum * 31u + (uint16_t)pcm[i];
    d->audio_v_frames += frames;
    return (int)frames;
}
uint64_t uk_dv_audio_virtual_frames(uk_dv *d) { return d ? d->audio_v_frames : 0; }
uint32_t uk_dv_audio_virtual_checksum(uk_dv *d) { return d ? d->audio_v_checksum : 0; }

int uk_dv_audio_format_ok(uint32_t rate, uint32_t ch) {
    return (rate == 44100 || rate == 48000) && (ch == 1 || ch == 2);
}
int uk_dv_mic_acquire(uk_dv *d, uint32_t owner) {
    if (!d || !owner) return -UK_DV_EINVAL;
    if (d->mic_owner && d->mic_owner != owner) return -UK_DV_EBUSY;
    d->mic_owner = owner; return 0;
}
int uk_dv_mic_release(uk_dv *d, uint32_t owner) {
    if (!d || d->mic_owner != owner) return -UK_DV_EINVAL;
    d->mic_owner = 0; return 0;
}
int uk_dv_audio_set_focus(uk_dv *d, int f) {
    if (!d) return -UK_DV_EINVAL;
    d->audio_focus = !!f; return 0;
}

int uk_dv_location_get_tier(uk_dv *d, int fine, uk_dv_location *o, int *is_real) {
    int r = uk_dv_location_get(d, o, is_real);
    if (r != 0) return r;
    if (o->time_ms < d->loc_last_time) o->time_ms = d->loc_last_time;
    d->loc_last_time = o->time_ms;
    if (!fine) { /* 粗档: 半径下限1000m + 坐标粗化到0.01度, 不回细值 */
        if (o->accuracy_m < 1000.0f) o->accuracy_m = 1000.0f;
        o->lat = (double)((int64_t)(o->lat * 100.0)) / 100.0;
        o->lon = (double)((int64_t)(o->lon * 100.0)) / 100.0;
    }
    return 0;
}

/* ---- phase20 guest property 面 ---- */
static int uk_dv_prop_emit(uk_dv_prop_cb cb, void *user, int *n,
                           const char *name, const char *value) {
    int r = cb(user, name, value);
    if (r < 0) return r;
    (*n)++;
    return 0;
}
int uk_dv_property_list(uk_dv *d, uk_dv_prop_cb cb, void *user) {
    uk_dv_identity id; uk_dv_mobile m; uk_dv_wifi_ap ap;
    char buf[96]; int n = 0, r, is_real = 0;
    if (!d || !cb) return -UK_DV_EINVAL;
    uk_dv_identity_get(d, &id);
#define UK_DV_EMIT(name, value) do { \
        r = uk_dv_prop_emit(cb, user, &n, (name), (value)); \
        if (r < 0) return r; } while (0)
    UK_DV_EMIT("ro.serialno", id.serial);
    UK_DV_EMIT("ro.boot.serialno", id.serial);
    UK_DV_EMIT("ro.build.fingerprint", id.build_fingerprint);
    UK_DV_EMIT("ro.product.model", id.model);
    UK_DV_EMIT("ro.product.brand", id.brand);
    UK_DV_EMIT("ro.product.manufacturer", id.brand);
    UK_DV_EMIT("ro.ukernel.android_id", id.android_id);
    /* gsm.* 按生效档: REAL 无宿主/无权限时 mobile_get 确定性失败,
     * 此时 gsm 面如实空值 + mobile_real=1 明示, 不填虚拟冒充。 */
    r = uk_dv_mobile_get(d, &m, &is_real);
    if (r < 0) { memset(&m, 0, sizeof(m)); m.signal_dbm = -140;
                 is_real = (d->mode[UK_DV_MOBILE] == UK_DV_REAL); }
    UK_DV_EMIT("gsm.operator.alpha", m.carrier);
    UK_DV_EMIT("gsm.operator.numeric", m.mcc_mnc);
    UK_DV_EMIT("gsm.sim.operator.alpha", m.carrier);
    UK_DV_EMIT("gsm.sim.operator.numeric", m.mcc_mnc);
    UK_DV_EMIT("gsm.sim.state",
               m.sim_state == 1 ? "READY" :
               m.sim_state == 2 ? "PIN_REQUIRED" : "ABSENT");
    snprintf(buf, sizeof(buf), "%d", m.network_type);
    UK_DV_EMIT("gsm.network.type", buf);
    UK_DV_EMIT("gsm.roaming", m.roaming ? "true" : "false");
    snprintf(buf, sizeof(buf), "%d", is_real);
    UK_DV_EMIT("sys.ukernel.dv.mobile_real", buf);
    snprintf(buf, sizeof(buf), "%d", uk_dv_signal_level(m.signal_dbm));
    UK_DV_EMIT("sys.ukernel.dv.signal_level", buf);
    r = uk_dv_wifi_info(d, &ap, &is_real);
    UK_DV_EMIT("sys.ukernel.dv.wifi_ssid", r == 0 ? ap.ssid : "");
    snprintf(buf, sizeof(buf), "%d", r == 0 ? is_real : 0);
    UK_DV_EMIT("sys.ukernel.dv.wifi_real", buf);
    snprintf(buf, sizeof(buf), "0x%08x", uk_dv_advertised(d));
    UK_DV_EMIT("sys.ukernel.dv.advertised", buf);
    snprintf(buf, sizeof(buf), "%u", uk_dv_fp_enrolled(d));
    UK_DV_EMIT("sys.ukernel.dv.fp_enrolled", buf);
#undef UK_DV_EMIT
    return n;
}

/* ---- phase21 guest 设备 syscall 数据面 (1091 UK_DEV_CALL) ---- */
#include <stdio.h>
static void uk_dv_sanitize(char *s) {
    for (; *s; s++) if (*s == ' ' || *s == '\t' || *s == '\n') *s = '_';
}
int uk_dv_call_text(uk_dv *d, int op, uint32_t arg, char *buf, size_t cap) {
    uk_surface_decision("dv_device", "uk_dv_call_text", NULL);
    uk_channel_arbitrate(UK_CD_DEVICE,
    UK_CH_BIT(UK_CH_HOST_DIRECT) |
    UK_CH_BIT(UK_CH_VIRTUAL), "dv_call_text", NULL);
    char tmp[1024]; int r, is_real = 0, n;
    if (!d || !buf || cap == 0) return -UK_DV_EINVAL;
    switch (op) {
    case UK_DV_OP_CAPS:
        n = snprintf(tmp, sizeof(tmp),
            "advertised=0x%08x fp_enrolled=%u reset_count=%u "
            "real_device_verified=0 selinux=allow-only",
            uk_dv_advertised(d), uk_dv_fp_enrolled(d),
            uk_dv_reset_count(d));
        break;
    case UK_DV_OP_IDENTITY: {
        uk_dv_identity id; uk_dv_identity_get(d, &id);
        n = snprintf(tmp, sizeof(tmp),
            "imei=%s imei2=%s serial=%s android_id=%s model=%s "
            "brand=%s is_real=0 real_device_verified=0",
            id.imei, id.imei2, id.serial, id.android_id, id.model,
            id.brand);
        break; }
    case UK_DV_OP_MOBILE: {
        uk_dv_mobile m; r = uk_dv_mobile_get(d, &m, &is_real);
        if (r < 0) return r;
        uk_dv_sanitize(m.carrier);
        n = snprintf(tmp, sizeof(tmp),
            "carrier=%s mcc_mnc=%s sim_state=%d signal_dbm=%d "
            "signal_level=%d data_state=%d roaming=%d network_type=%d "
            "is_real=%d real_device_verified=0",
            m.carrier, m.mcc_mnc, m.sim_state, m.signal_dbm,
            uk_dv_signal_level(m.signal_dbm), m.data_state, m.roaming,
            m.network_type, is_real);
        break; }
    case UK_DV_OP_WIFI_INFO: {
        uk_dv_wifi_ap ap; r = uk_dv_wifi_info(d, &ap, &is_real);
        if (r < 0) return r;
        uk_dv_sanitize(ap.ssid);
        n = snprintf(tmp, sizeof(tmp),
            "ssid=%s bssid=%s rssi_dbm=%d freq_mhz=%u connected=%d "
            "ip4=%u.%u.%u.%u is_real=%d real_device_verified=0",
            ap.ssid, ap.bssid, ap.rssi_dbm, ap.freq_mhz, ap.connected,
            (ap.ip4 >> 24) & 255, (ap.ip4 >> 16) & 255,
            (ap.ip4 >> 8) & 255, ap.ip4 & 255, is_real);
        break; }
    case UK_DV_OP_WIFI_SCAN: {
        uk_dv_wifi_ap aps[8]; int cnt, i, off;
        cnt = uk_dv_wifi_scan(d, aps, 8, &is_real);
        if (cnt < 0) return cnt;
        off = snprintf(tmp, sizeof(tmp), "count=%d is_real=%d", cnt,
                       is_real);
        for (i = 0; i < cnt && off > 0 && (size_t)off < sizeof(tmp); i++) {
            uk_dv_sanitize(aps[i].ssid);
            off += snprintf(tmp + off, sizeof(tmp) - (size_t)off,
                            " ap%d=%s,%d,%u", i, aps[i].ssid,
                            aps[i].rssi_dbm, aps[i].freq_mhz);
        }
        n = off;
        break; }
    case UK_DV_OP_LOCATION: {
        uk_dv_location loc; r = uk_dv_location_get(d, &loc, &is_real);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "lat=%.7f lon=%.7f accuracy_m=%.1f time_ms=%lld provider=%d "
            "is_real=%d real_device_verified=0",
            loc.lat, loc.lon, (double)loc.accuracy_m,
            (long long)loc.time_ms, loc.provider, is_real);
        break; }
    case UK_DV_OP_MIC: {
        static int16_t pcm[4800];
        uint32_t frames = arg ? arg : 480, i; int64_t sum = 0;
        if (frames > 4800) return -UK_DV_EINVAL;
        r = uk_dv_mic_read(d, pcm, frames, 48000, 1, &is_real);
        if (r < 0) return r;
        for (i = 0; i < (uint32_t)r; i++) sum += pcm[i];
        n = snprintf(tmp, sizeof(tmp),
            "frames=%d rate=48000 channels=1 checksum=%lld is_real=%d "
            "real_device_verified=0", r, (long long)sum, is_real);
        break; }
    case UK_DV_OP_AUDIO: {
        static int16_t pcm[4800];
        uint32_t frames = arg ? arg : 480, i;
        if (frames > 4800) return -UK_DV_EINVAL;
        for (i = 0; i < frames; i++)
            pcm[i] = (int16_t)((i % 48) * 100 - 2400);
        r = uk_dv_audio_write(d, pcm, frames, 48000, 1, &is_real);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "frames=%d rate=48000 channels=1 is_real=%d "
            "real_device_verified=0", r, is_real);
        break; }
    case UK_DV_OP_FP_ENROLL:
        r = uk_dv_fp_enroll(d, arg);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp), "fp_enrolled=%u is_real=%d "
                     "real_device_verified=0", uk_dv_fp_enrolled(d),
                     uk_dv_effective(d, UK_DV_FINGERPRINT) == 1);
        break;
    case UK_DV_OP_FP_AUTH: {
        uint64_t tok = 0;
        r = uk_dv_fp_authenticate(d, arg, &tok);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "fp_result=%d token=0x%llx is_real=%d "
            "real_device_verified=0", r, (unsigned long long)tok,
            uk_dv_effective(d, UK_DV_FINGERPRINT) == 1);
        break; }
    case UK_DV_OP_SET_MODE: /* 控制面: guest 分派 ctl 门控后才到此 */
        r = uk_dv_set_mode(d, (int)(arg >> 8), (int)(arg & 255));
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp), "dev=%u mode=%u effective=%d "
                     "real_device_verified=0", arg >> 8, arg & 255,
                     uk_dv_effective(d, (int)(arg >> 8)));
        break;
    case UK_DV_OP_FACTORY_RESET: /* 控制面同上 */
        r = uk_dv_factory_reset(d);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp), "reset_count=%u is_real=0 "
                     "real_device_verified=0", uk_dv_reset_count(d));
        break;
    default:
        return -UK_DV_EINVAL;
    }
    if (n < 0 || (size_t)n >= sizeof(tmp)) return -UK_DV_EIO;
    if ((size_t)n + 1 > cap) return -UK_DV_ERANGE;
    memcpy(buf, tmp, (size_t)n + 1);
    return n;
}

/* phase22 二进制 PCM: 头 16B magic UKPCM1 + u32le frames + u8 is_real
 * + u8 channels=1 + u16le rate_div10 (4800=48k) + u32le checksum(s16和)。
 * mic: 写头+PCM 返回总字节; audio: 校验头后把 PCM 写入 sink/宿主,
 * 返回 frames。真档无宿主/无权限沿 -ENODEV/-EPERM 不冒充。 */
static void uk_dv_pcm_put32(uint8_t *p, uint32_t v){p[0]=v;p[1]=v>>8;p[2]=v>>16;p[3]=v>>24;}
static uint32_t uk_dv_pcm_get32(const uint8_t *p){return p[0]|(p[1]<<8)|(p[2]<<16)|((uint32_t)p[3]<<24);}
int uk_dv_mic_pcm(uk_dv *d, uint32_t frames, uint8_t *buf, size_t cap){
    static int16_t pcm[4800]; int r,is_real=0; uint32_t i; int32_t sum=0;
    if(!d||!buf) return -UK_DV_EINVAL;
    if(!frames) frames=480;
    if(frames>4800) return -UK_DV_EINVAL;
    if(cap < UK_DV_PCM_HDR + (size_t)frames*2) return -UK_DV_ERANGE;
    r=uk_dv_mic_read(d,pcm,frames,48000,1,&is_real);
    if(r<0) return r;
    memset(buf,0,UK_DV_PCM_HDR); memcpy(buf,"UKPCM1",6);
    uk_dv_pcm_put32(buf+8,(uint32_t)r);
    buf[12]=(uint8_t)is_real; buf[13]=1; buf[14]=4800&255; buf[15]=4800>>8;
    for(i=0;i<(uint32_t)r;i++){ sum+=pcm[i];
        buf[UK_DV_PCM_HDR+i*2]=(uint8_t)pcm[i];
        buf[UK_DV_PCM_HDR+i*2+1]=(uint8_t)((uint16_t)pcm[i]>>8); }
    /* checksum 借头内 magic 后 2B? 不: 尾随校验放 PCM 后需 cap+4, 改为
     * 头 bytes6-7 存 checksum 低16, 全和由 guest 自算 PCM 复核。 */
    buf[6]=(uint8_t)sum; buf[7]=(uint8_t)((uint32_t)sum>>8);
    return UK_DV_PCM_HDR + r*2;
}
int uk_dv_audio_pcm(uk_dv *d, const uint8_t *buf, size_t len, uint32_t frames){
    static int16_t pcm[4800]; int is_real=0; uint32_t i,hf;
    if(!d||!buf) return -UK_DV_EINVAL;
    if(len < UK_DV_PCM_HDR || memcmp(buf,"UKPCM1",6)) return -UK_DV_EINVAL;
    hf=uk_dv_pcm_get32(buf+8);
    if(!frames) frames=hf;
    if(frames!=hf || frames>4800 || buf[13]!=1) return -UK_DV_EINVAL;
    if(len < UK_DV_PCM_HDR + (size_t)frames*2) return -UK_DV_ERANGE;
    for(i=0;i<frames;i++)
        pcm[i]=(int16_t)(buf[UK_DV_PCM_HDR+i*2]|(buf[UK_DV_PCM_HDR+i*2+1]<<8));
    return uk_dv_audio_write(d,pcm,frames,48000,1,&is_real);
}
