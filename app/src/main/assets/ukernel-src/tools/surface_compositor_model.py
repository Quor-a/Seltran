#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""surface_compositor_model.py -- SurfaceFlinger/compositor guest 面 phase19.

原创实现, 只借 Android SurfaceFlinger/BufferQueue 公开语义 (layer 树、
transaction 原子 apply、vsync latch、acquire/release、首帧), 不复制
AOSP 代码。BufferQueue 槽位机复用 input_display_model.BufferQueue,
不重复实现; GPU 侧只定义与 src/uk_vgpu.h uk_vgpu_present_vsync 同形
的 sink 接口 present_vsync(surface_handle, now_ns, plan) ->
(rc, sched_ns, frame_seq): rc=0 上屏, rc=-19 (ENODEV) 离屏合成
回退, 其余负 errno 为硬错误零推进。真绘制/真上屏属 GPU 线, 本面
只产出合成计划 (z 序/裁剪/alpha/damage) 并记账。
SELinux 只放行: 决策只登记 granted=1, 永不拒绝。
诚实标注: guest 模型面, 非真 SurfaceFlinger 进程, 真机未验证。
"""
from __future__ import annotations
from dataclasses import dataclass, field
from fractions import Fraction

from input_display_model import BufferQueue, IDError, VirtualClock

ENODEV = -19
EINVAL = -22
EBUSY = -16
ENOENT = -2
TRANSFORMS = (0, 90, 180, 270)
COLOR_SPACES = ("srgb", "bt709", "display_p3", "bt2020")
WIDE_COLOR_SPACES = ("display_p3", "bt2020")
HDR_KEYS = ("max_cll", "max_fall", "mastering_max_luminance",
            "mastering_min_luminance")
# phase5 dataspace: name -> (standard=color_space, transfer, range,
# hdr_kind) 只借 Android dataspace 公开语义 (standard/transfer/range
# 三元组), 不复制 AOSP 枚举值。pq=HDR10 形, hlg=HLG 形。
DATASPACES = {
    "srgb": ("srgb", "srgb", "full", None),
    "srgb_linear": ("srgb", "linear", "full", None),
    "display_p3": ("display_p3", "srgb", "full", None),
    "bt709": ("bt709", "bt709", "limited", None),
    "bt2020": ("bt2020", "bt2020", "limited", None),
    "bt2020_pq": ("bt2020", "pq", "limited", "pq"),
    "bt2020_hlg": ("bt2020", "hlg", "limited", "hlg"),
}
# color_space 单改时 dataspace 重置到的 SDR 缺省形
DEFAULT_DATASPACE = {"srgb": "srgb", "bt709": "bt709",
                     "display_p3": "display_p3", "bt2020": "bt2020"}
HDR10PLUS_KEYS = ("targeted_max_luminance", "max_scl",
                  "average_maxrgb", "distribution_maxrgb",
                  "fraction_bright_pixels")
FENCE_KINDS = ("acquire", "release", "present", "merged")
MAX_DEPTH = 32
# phase6 binder ISurfaceComposer 接口登记: 只借公开接口名/方法语义,
# 事务码为本模型自编顺序码 (FIRST_CALL_TRANSACTION=1 起), 非 AOSP
# 精确码表, 不冒充真 binder 协议字节面。oneway=可单向调用面。
BINDER_DESCRIPTOR = "android.gui.ISurfaceComposer"
UNKNOWN_TRANSACTION = -129
BINDER_METHODS = (
    # name, oneway_allowed, required payload keys, optional keys
    ("ping", False, (), ()),
    ("create_display", False, ("display_id", "width", "height"),
     ("hz", "surface_handle", "wide_color", "hdr", "hdr10plus",
      "supported_hz")),
    ("destroy_display", False, ("display_id",), ()),
    ("create_layer", False, ("name",),
     ("z", "frame", "max_buffer_count", "parent_id", "display_id",
      "color_space", "hdr_metadata", "dataspace",
      "hdr10plus_metadata")),
    ("destroy_layer", True, ("layer_id",), ()),
    ("set_transaction_state", True, ("ops",), ()),
    ("get_display_state", False, ("display_id",), ()),
    ("list_displays", False, (), ()),
    ("set_display_power", True, ("display_id", "mode"), ()),
    ("capture_display", False, ("display_id",), ()),
    ("get_layer_state", False, ("layer_id",), ()),
    ("get_stats", False, (), ()),
    # phase7 追加 (旧码不变): refresh rate 投票登记面
    ("vote_refresh_rate", False, ("display_id", "voter", "hz"),
     ("policy", "min_hz", "max_hz", "seamless")),  # phase8 策略面
    ("clear_refresh_vote", True, ("display_id", "voter"), ()),
    # phase12 追加 (旧码不变): 亮度投票/doze cap 登记面
    ("vote_brightness", False,
     ("display_id", "voter", "permille"),
     ("weight", "ttl_ticks", "weight_decay",
      "warn_before_ticks")),  # phase14/15/16
    ("clear_brightness_vote", True, ("display_id", "voter"), ()),
    ("set_doze_brightness_cap", False,
     ("display_id", "permille"), ()),
    # phase13 追加 (旧码不变): 亮度 ramp/HDR 档迟滞登记面
    ("set_brightness_ramp", False,
     ("display_id", "step_permille"), ()),
    ("set_hdr_tier_hysteresis", False,
     ("display_id", "band_permille"), ()),
    # phase14 追加 (旧码不变): 亮度 ramp 曲线/时长登记面
    ("set_brightness_ramp_curve", False,
     ("display_id", "curve"), ("duration_ticks",)),
    # phase15 追加 (旧码不变): ramp 预设档/计划行模式登记面
    ("set_brightness_ramp_preset", False,
     ("display_id", "preset"),
     ("hz", "duration_ms",
      "rescale_on_refresh")),  # phase16/17/18 换算/毫秒/随刷新重算
    ("set_plan_row_mode", False, ("display_id", "mode"), ()),
    # phase17 追加 (旧码不变): 投影 runs 误差阈值登记面
    ("set_plan_uv_error_threshold", False,
     ("display_id",), ("threshold",)),
    # phase18 追加 (旧码不变): 投影 runs 段数上限登记面
    ("set_plan_uv_max_runs", False,
     ("display_id",), ("max_runs",)),
    # phase22 追加 (旧码不变): 误差余量目标登记面
    ("set_plan_uv_error_margin_target", False,
     ("display_id",), ("permille",)),
)
# phase14 亮度 ramp 曲线: duration_ticks>0 时段内按曲线插值
# (linear/ease-in t^2/ease-out 1-(1-t)^2/ease-in-out smoothstep),
# =0 回 phase13 step 步进口径。模型登记, 非真面板渐变策略。
RAMP_CURVES = ("linear", "ease-in", "ease-out", "ease-in-out")
# phase15 ramp 预设时长档: preset -> (curve, duration_ticks),
# 模型登记口径非真面板渐变策略; 自定义 curve/duration/step
# 组合登记 preset=custom, 与预设逐字相符时派生预设名。
RAMP_PRESETS = {"instant": ("linear", 0),
                "fast": ("ease-out", 4),
                "standard": ("ease-in-out", 12),
                "slow": ("ease-in-out", 30)}
# phase15 计划行模式: full=逐行 spans+runs (phase13/14 口径);
# runs-only=只登记压缩 runs 省逐行面 (合计/覆盖口径不变)。
PLAN_ROW_MODES = ("full", "runs-only")
# phase16 sideband 确认超时策略: drop=phase15 回收口径;
# relatch=无新 due 帧时同帧续 latch 延确认窗 (上限封顶)。
SIDEBAND_TIMEOUT_POLICIES = ("drop", "relatch")
# phase16 呈现延迟样本保留上限 (分位统计面, 超限丢最旧登记):
SIDEBAND_LATENCY_SAMPLE_CAP = 1024
# phase17 呈现延迟直方图桶上界 (ns, 左闭右开, 末桶无上界):
SIDEBAND_LATENCY_HISTOGRAM_EDGES_NS = (
    100_000, 250_000, 500_000, 1_000_000, 2_000_000, 4_000_000,
    8_000_000, 16_000_000, 33_000_000)
BINDER_BY_NAME = {m[0]: (i + 1,) + m[1:]
                  for i, m in enumerate(BINDER_METHODS)}
BINDER_BY_CODE = {i + 1: m for i, m in enumerate(BINDER_METHODS)}
# phase6 HAL composer: device 合成可直通的 color_decision 集,
# 其余 (tonemap/gamut/降级) 须 client 合成; 旋转层同 client。
HAL_DEVICE_DECISIONS = ("passthrough", "hdr_passthrough",
                        "hdr10plus_passthrough")
HAL_MAX_DEVICE_LAYERS = 8
# phase7 IGraphicBufferProducer binder 登记面: 只借公开接口名/方法
# 语义 (connect/dequeue/queue/cancel/disconnect), 事务码自编顺序码
# 非 AOSP 码表。producer 须先 connect 才可 dequeue/queue/cancel,
# queue/cancel 只认本 producer 已 dequeue 的槽。
PRODUCER_DESCRIPTOR = "android.gui.IGraphicBufferProducer"
PRODUCER_METHODS = (
    ("ping", False, (), ()),
    ("connect", False, (),
     ("api", "width", "height", "format", "usage",
      "buffers_released_listener")),  # phase8 分配/phase12 对端
    ("disconnect", True, (), ()),
    ("dequeue_buffer", False, (),
     ("width", "height", "format", "usage")),
    ("queue_buffer", False, ("slot",),
     ("desired_present_ns", "damage", "acquire_fence_id")),
    ("cancel_buffer", True, ("slot",), ()),
    ("set_max_dequeued_buffer_count", False, ("count",), ()),
    ("get_buffer_state", False, (), ()),
    # phase8 追加 (旧码不变): 默认分配参数协商面
    ("set_default_buffer_size", False, ("width", "height"), ()),
    ("set_default_buffer_format", False, ("format",), ()),
    ("set_usage", False, ("usage",), ()),
    # phase12 追加 (旧码不变): buffers-released 对端/sideband 帧
    ("set_buffers_released_listener", False, ("listener",), ()),
    ("poll_buffers_released", False, (), ()),
    ("queue_sideband_frame", False, ("pts_ns",),
     ("duration_ns",)),
)
PRODUCER_BY_NAME = {m[0]: (i + 1,) + m[1:]
                    for i, m in enumerate(PRODUCER_METHODS)}
PRODUCER_BY_CODE = {i + 1: m for i, m in enumerate(PRODUCER_METHODS)}
PRODUCER_APIS = ("egl", "cpu", "media", "camera", "vulkan")
# phase9 IGraphicBufferConsumer binder 登记面: 只借公开接口名/方法
# 语义 (consumerConnect/acquireBuffer/releaseBuffer/attachBuffer/
# detachBuffer), 事务码自编顺序码非 AOSP 码表。consumer 独占连接,
# acquire 取走最旧已 queue 且 fence 已 signal 的帧 (移出 compositor
# pending), detach 的 FREE 槽退出 producer 流通、attach 回流通。
CONSUMER_DESCRIPTOR = "android.gui.IGraphicBufferConsumer"
CONSUMER_METHODS = (
    ("ping", False, (), ()),
    ("consumer_connect", False, (),
     ("consumer_name", "frame_available_listener",
      "buffers_released_listener", "sideband_stream")),  # phase10/11
    ("consumer_disconnect", True, (), ()),
    ("acquire_buffer", False, (), ()),
    ("release_buffer", True, ("slot",), ()),
    ("attach_buffer", False, ("slot",),
     ("width", "height", "format", "usage")),
    ("detach_buffer", False, ("slot",), ()),
    ("set_max_acquired_buffer_count", False, ("count",), ()),
    ("get_consumer_state", False, (), ()),
    # phase10 追加 (旧码不变): 帧可用回调登记/poll 与 abandon 面
    ("set_frame_available_listener", False, ("listener",), ()),
    ("poll_frame_available", False, (), ()),
    ("abandon", True, (), ()),
    # phase11 追加 (旧码不变): buffers-released 回调与 sideband 面
    ("set_buffers_released_listener", False, ("listener",), ()),
    ("poll_buffers_released", False, (), ()),
    ("set_sideband_stream", False, ("stream",), ()),
    ("get_sideband_stream", False, (), ()),
    # phase12 追加 (旧码不变): sideband 帧时序 poll/状态
    ("poll_sideband_frames", False, (), ("now_ns",)),
    ("get_sideband_timing", False, (), ()),
    # phase13 追加 (旧码不变): sideband vsync latch/丢帧策略
    ("set_sideband_drop_policy", False, ("policy",), ()),
    # phase14 追加 (旧码不变): latched 帧呈现确认/release 面
    ("confirm_sideband_presented", False, (), ("seq", "now_ns")),
    ("release_sideband_latched", False, (), ("seq",)),
    # phase15 追加 (旧码不变): latched 确认超时回收登记面
    ("set_sideband_confirm_timeout", False, ("timeout_ns",),
     ("on_timeout", "max_relatches", "relatch_backoff_ns",
      "relatch_backoff_factor",
      "relatch_backoff_factor_decay",
      "relatch_backoff_factor_decay_floor",
      "relatch_backoff_factor_decay_floor_step",
      "relatch_backoff_factor_decay_floor_step_max_raises",
      # phase23 封顶后衰减续行因子 (旧码不变)
      "relatch_backoff_factor_decay_floor_step_max_raises_decay")),
    # ph16-22
    # phase18 追加 (旧码不变): 呈现延迟直方图桶界可配面
    # phase22 追加可选键 drop_rate_alert_permille (旧码不变)
    ("set_sideband_latency_histogram_edges", False, (),
     ("edges_ns", "drop_rate_alert_permille",
      # phase23 告警迟滞带 (旧码不变)
      "drop_rate_alert_hysteresis_permille")),
)
# phase13 sideband 丢帧策略: keep=phase12 poll 口径 (tick 不 latch);
# vsync-latest=tick latch 最新 due 帧、旧 due 帧 stale 丢弃;
# vsync-queue=tick 逐拍 latch 最旧 due 帧不丢 (帧 pacing)。
SIDEBAND_DROP_POLICIES = ("keep", "vsync-latest", "vsync-queue")
CONSUMER_BY_NAME = {m[0]: (i + 1,) + m[1:]
                    for i, m in enumerate(CONSUMER_METHODS)}
CONSUMER_BY_CODE = {i + 1: m for i, m in enumerate(CONSUMER_METHODS)}
# phase8 帧率投票策略: default 向上取档 (phase7 口径); fixed 精确
# 档硬约束; range [min_hz,max_hz] 硬约束; seamless 候选须与投票率
# 成整数倍/约数 (无缝切换形)。只借公开语义, 非 AOSP 策略枚举值。
REFRESH_POLICIES = ("default", "fixed", "range")
# phase8 producer buffer 分配协商: format -> bytes/pixel (None 为
# 平面/待解析形); usage 为登记名集。stride 对齐为模型口径
# (打包格式 64B、YV12 16px), 非真 gralloc 分配。
BUFFER_FORMATS = {"RGBA_8888": 4, "RGBX_8888": 4, "BGRA_8888": 4,
                  "RGB_565": 2, "YV12": None,
                  "IMPLEMENTATION_DEFINED": None}
BUFFER_USAGES = ("GPU_TEXTURE", "GPU_RENDER_TARGET", "HW_COMPOSER",
                 "CPU_READ", "CPU_WRITE", "VIDEO_ENCODER",
                 "CAMERA_OUTPUT")
BUFFER_DEFAULT_USAGE = ("GPU_TEXTURE", "HW_COMPOSER")
BUFFER_MAX_DIM = 8192
BUFFER_MAX_PIXELS = 8192 * 4096
# phase8 transform 矩阵: 有效旋转 (顺时针, y 向下) 线性部
# (a,b,c,d) 即 x'=a*x+b*y, y'=c*x+d*y; 逆矩阵为转置。
TRANSFORM_MATRICES = {0: (1, 0, 0, 1), 90: (0, -1, 1, 0),
                      180: (-1, 0, 0, -1), 270: (0, 1, -1, 0)}


class SFError(Exception):
    def __init__(self, errno, detail=""):
        super().__init__(f"{errno}:{detail}")
        self.errno = errno
        self.detail = detail


@dataclass
class Fence:
    """phase3 sync fence 模型: signal_time_ns=None 未 signal;
    error 非 0 为错误 signal; merged 源全 signal 才 signal
    (时刻取最晚), 任一源 error 即 error。"""
    fence_id: int
    kind: str
    layer_id: object = None
    frame_no: int = 0
    signal_time_ns: object = None
    error: int = 0
    sources: tuple = ()
    used_as_acquire: bool = False


@dataclass
class Display:
    """phase4 显示: 独立几何/hz/电源/vsync 单调/sink handle 与
    wide-color/HDR 能力; 主显示 id=0。"""
    display_id: int
    width: int
    height: int
    hz: int = 60
    surface_handle: int = 1
    wide_color: bool = False
    hdr: bool = False
    hdr10plus: bool = False          # phase5, 蕴含 hdr+wide_color
    power: str = "on"
    last_tick_ns: object = None
    first_frame_ns: object = None
    supported_hz: tuple = ()         # phase7 可选刷新率集 (含 hz)
    current_hz: int = 0              # phase7 投票仲裁后现行刷新率
    refresh_votes: dict = field(default_factory=dict)  # voter -> hz
    refresh_vote_policies: dict = field(default_factory=dict)
    # phase8 voter -> {policy,min_hz,max_hz,seamless}
    refresh_arbitration: dict = field(default_factory=dict)
    # phase8 最近仲裁登记 {current_hz,conflict,candidates,desired_hz}
    # phase9 seamless 切换时序/迟滞 (默认关, phase8 即时口径不变):
    # hold_ticks=目标须稳定拍数, min_dwell_ticks=切换后最短驻留拍数
    refresh_hold_ticks: int = 0
    refresh_min_dwell_ticks: int = 0
    refresh_pending_hz: object = None
    refresh_pending_remaining: int = 0
    refresh_last_switch_tick: object = None
    refresh_switches: int = 0
    refresh_flaps_suppressed: int = 0
    # phase10 迟滞与 fixed/range 冲突 pending 语义:
    refresh_pending_reason: object = None  # hysteresis|hard-constraint
    refresh_pending_blocked_by_conflict: bool = False
    refresh_conflict_blocked: int = 0
    tick_count: int = 0
    # phase12 亮度投票 (取最小省电面) 与 doze cap (permille):
    brightness_votes: dict = field(default_factory=dict)
    brightness_vote_weights: dict = field(default_factory=dict)
    # phase14 voter -> weight 1..100 (最高档内取最小, 缺省 1)
    # phase15 投票衰减/过期: age 逐 tick 增, ttl 内 (age<=ttl)
    # 在场超期真删; 有效权重=base-decay*age, <=0 过期真删。
    brightness_vote_ages: dict = field(default_factory=dict)
    brightness_vote_ttl: dict = field(default_factory=dict)
    brightness_vote_decay: dict = field(default_factory=dict)
    brightness_votes_expired_total: int = 0
    brightness_votes_decay_expired_total: int = 0
    brightness_last_expired_voters: list = field(
        default_factory=list)
    # phase16 投票过期预警/续投提醒: warn_before 为过期前
    # 提醒拍数 (None=不提醒), warned 为本轮已计数标记。
    brightness_vote_warn: dict = field(default_factory=dict)
    brightness_vote_warned: dict = field(default_factory=dict)
    brightness_vote_warnings_total: int = 0
    brightness_last_warned_voters: list = field(
        default_factory=list)
    # phase17 多档预警: voter -> 降序阈值表 (warn 存最大档旧
    # 口径), warned 存已触发档集, by_level 为跨 voter 档计数。
    brightness_vote_warn_levels: dict = field(default_factory=dict)
    brightness_vote_warnings_by_level: dict = field(
        default_factory=dict)
    brightness_last_warned_levels: dict = field(
        default_factory=dict)
    # phase19 预警分组回调名单持久化: 逐拍新触发分组历史
    # (保留最近 64 条, voter 过期/清票后仍可查, total 全计):
    brightness_warning_group_history: list = field(
        default_factory=list)
    brightness_warning_group_history_total: int = 0
    plan_row_mode: str = "full"      # phase15 full|runs-only
    # phase17 投影 runs 分段近似误差阈值 (None=不切, 旧口径):
    plan_uv_error_threshold: object = None
    # phase18 投影 runs 段数上限 (None=不限, 超限最小误差合并):
    plan_uv_max_runs: object = None
    doze_brightness_cap_permille: int = 250
    # phase13 亮度 ramp (step=0 即时 phase12 口径, >0 逐 tick
    # 向目标步进) 与 HDR 档切换迟滞 (band=0 即时, >0 越带才
    # 在 tick 边界切换登记档):
    brightness_ramp_step_permille: int = 0
    brightness_ramp_current_permille: object = None
    brightness_ramp_steps: int = 0
    # phase14 ramp 曲线/时长段 (duration>0 段内曲线插值,
    # 改目标段重基; =0 phase13 step 口径):
    brightness_ramp_curve: str = "linear"
    brightness_ramp_duration_ticks: int = 0
    brightness_ramp_segment_from: object = None
    brightness_ramp_segment_to: object = None
    brightness_ramp_segment_elapsed: int = 0
    brightness_ramp_preset: str = "instant"  # phase15 预设档名
    # phase16 预设按刷新率换算登记 (hz=None 为 60Hz 基准口径):
    brightness_ramp_preset_hz: object = None
    brightness_ramp_preset_base_duration_ticks: int = 0
    # phase17 预设时长毫秒直设登记 (None=预设/换算口径):
    brightness_ramp_preset_duration_ms_input: object = None
    # phase18 预设时长随刷新率切换重算 (opt-in, 缺省关旧口径):
    brightness_ramp_preset_rescale_on_refresh: bool = False
    brightness_ramp_preset_rescales: int = 0
    brightness_ramp_preset_last_rescale: object = None
    # phase19 重算段进度等比缩放登记 (from/to elapsed):
    brightness_ramp_preset_last_rescale_progress: object = None
    # phase20 重算曲线形状保持登记 (shaped/value 前后差):
    brightness_ramp_preset_last_rescale_curve: object = None
    # phase21 形状保持判定阈值 permille (缺省 50=phase20):
    brightness_ramp_rescale_shape_threshold_permille: int = 50
    # phase22 按曲线档分档阈值 (curve -> permille, 缺席回全局):
    brightness_ramp_rescale_shape_thresholds_by_curve: dict = \
        field(default_factory=dict)
    # phase23 按预设档分档阈值 (preset -> permille, 优先曲线档):
    brightness_ramp_rescale_shape_thresholds_by_preset: dict = \
        field(default_factory=dict)
    # phase22 误差余量目标 permille (None=不登记反推面):
    plan_uv_error_margin_target_permille: object = None
    hdr_tier_hysteresis_permille: int = 0
    hdr_tier_current: object = None
    hdr_tier_switches: int = 0

    @property
    def period_ns(self):
        return 1_000_000_000 // (self.current_hz or self.hz)


@dataclass
class Layer:
    layer_id: int
    name: str
    z: int = 0
    alpha_permille: int = 1000
    visible: bool = True
    frame: tuple = (0, 0, 0, 0)      # x,y,w,h 显示面矩形
    crop: tuple = (0, 0, 0, 0)       # 源裁剪, w/h=0 表示全帧
    transform: int = 0
    queue: object = None             # BufferQueue
    pending: list = field(default_factory=list)  # (slot, frame_no, desired_ns, damage, acquire_fence_id)
    current_slot: object = None
    current_frame: int = 0
    userdata: dict = field(default_factory=dict)
    dropped: int = 0
    parent_id: object = None         # phase2 layer 树
    relative_to: object = None       # phase2 相对 z 目标 (父或兄弟)
    relative_z: int = 0
    current_fence_id: object = None  # phase3 当前帧 acquire fence
    display_id: int = 0              # phase4 所属显示
    color_space: str = "srgb"        # phase4
    hdr_metadata: object = None      # phase4 dict|None
    dataspace: str = "srgb"          # phase5, standard==color_space
    hdr10plus_metadata: object = None  # phase5 dict|None, 仅 bt2020_pq
    frame_rate_vote: object = None   # phase7 本层刷新率投票 hz|None
    producer_connected: bool = False  # phase7 producer binder 连接面
    producer_api: object = None
    producer_caller: object = None   # (uid, pid)
    producer_dequeued: set = field(default_factory=set)
    producer_max_dequeued: int = 0   # 0=未设, 用 queue 上限
    frame_rate_policy: object = None  # phase8 本层投票策略 dict|None
    producer_default_width: object = None   # phase8 分配协商默认面
    producer_default_height: object = None
    producer_default_format: str = "RGBA_8888"
    producer_default_usage: tuple = BUFFER_DEFAULT_USAGE
    producer_allocations: dict = field(default_factory=dict)
    # phase8 slot -> 分配参数登记 (含 generation)
    producer_reallocations: int = 0
    consumer_connected: bool = False  # phase9 consumer binder 面
    consumer_name: object = None
    consumer_caller: object = None
    consumer_acquired: dict = field(default_factory=dict)
    # phase9 slot -> frame_no (consumer 已 acquire 未 release)
    consumer_detached: set = field(default_factory=set)
    consumer_max_acquired: int = 0    # 0=未设, 用 queue 上限
    scale_permille: tuple = (1000, 1000)  # phase9 本层缩放
    translation: tuple = (0, 0)           # phase9 本层平移
    consumer_listener: object = None      # phase10 帧可用回调登记名
    consumer_events: list = field(default_factory=list)
    consumer_frame_available_total: int = 0
    consumer_abandoned: bool = False
    consumer_abandoned_frames: int = 0
    perspective: tuple = (0, 0)           # phase10 投影 permille/1000px
    consumer_buffers_released_listener: object = None  # phase11
    consumer_buffers_released_events: list = field(default_factory=list)
    consumer_buffers_released_total: int = 0
    consumer_sideband_stream: object = None  # phase11 dict|None
    consumer_sideband_sets: int = 0
    # phase12 producer buffers-released 对端登记面:
    producer_buffers_released_listener: object = None
    producer_buffers_released_events: list = field(
        default_factory=list)
    producer_buffers_released_total: int = 0
    # phase12 sideband 帧时序 (pending 按 pts 升序):
    consumer_sideband_frames: list = field(default_factory=list)
    consumer_sideband_queued: int = 0
    consumer_sideband_delivered: int = 0
    consumer_sideband_dropped: int = 0
    consumer_sideband_last_pts_ns: object = None
    consumer_sideband_next_seq: int = 1
    # phase13 sideband vsync latch/丢帧策略登记面:
    consumer_sideband_drop_policy: str = "keep"
    consumer_sideband_latched: object = None  # dict|None 当前 latch 帧
    consumer_sideband_latched_total: int = 0
    consumer_sideband_latched_replaced: int = 0
    consumer_sideband_vsync_dropped: int = 0
    # phase14 latched 帧呈现确认/release 记账:
    consumer_sideband_presented_total: int = 0
    consumer_sideband_released_total: int = 0
    consumer_sideband_unconfirmed_dropped: int = 0
    # phase15 确认超时回收 (0=关) 与呈现延迟统计:
    consumer_sideband_confirm_timeout_ns: int = 0
    consumer_sideband_confirm_timeouts: int = 0
    consumer_sideband_present_latency_count: int = 0
    consumer_sideband_present_latency_total_ns: int = 0
    consumer_sideband_present_latency_min_ns: object = None
    consumer_sideband_present_latency_max_ns: object = None
    consumer_sideband_present_latency_last_ns: object = None
    consumer_sideband_present_latency_anomalies: int = 0
    # phase16 延迟样本 (分位统计) 与超时续 latch 策略:
    consumer_sideband_present_latency_samples: list = field(
        default_factory=list)
    consumer_sideband_present_latency_samples_dropped: int = 0
    consumer_sideband_confirm_timeout_policy: str = "drop"
    consumer_sideband_confirm_timeout_max_relatches: int = 0
    consumer_sideband_confirm_relatches_total: int = 0
    # phase17 续 latch 退避: 第 n 次续后窗=timeout+backoff*n:
    consumer_sideband_confirm_timeout_relatch_backoff_ns: int = 0
    # phase18 退避指数因子 (1=phase17 线性, >1 增量逐次乘因子)
    # 与本层直方图桶界 (缺省 phase17 桶界):
    consumer_sideband_confirm_timeout_relatch_backoff_factor: \
        object = 1
    consumer_sideband_latency_histogram_edges: tuple = \
        SIDEBAND_LATENCY_HISTOGRAM_EDGES_NS
    # phase19 退避因子衰减 (1=phase18 不衰减, (0,1) 逐次衰减):
    consumer_sideband_confirm_timeout_relatch_backoff_factor_decay: \
        object = 1
    # phase20 衰减下限因子 (1=phase19 钳 1, >1 钳到下限):
    consumer_sideband_confirm_timeout_relatch_backoff_decay_floor: \
        object = 1
    # phase21 下限随续 latch 次数抬升步长 (0=phase20 恒定):
    consumer_sideband_confirm_timeout_relatch_backoff_floor_step: \
        object = 0
    # phase22 下限抬升封顶次数 (None=phase21 不封顶):
    consumer_sideband_confirm_timeout_relatch_backoff_floor_step_max_raises: \
        object = None
    # phase22 直方图丢弃率告警阈值 permille (None=不告警):
    consumer_sideband_latency_drop_rate_alert_permille: \
        object = None
    # phase23 封顶后衰减续行因子 (1=phase22 封顶恒定):
    consumer_sideband_confirm_timeout_relatch_backoff_floor_step_max_raises_decay: \
        object = 1
    # phase23 丢弃率告警迟滞带 permille/迟滞锁存状态:
    consumer_sideband_latency_drop_rate_alert_hysteresis_permille: \
        object = None
    consumer_sideband_latency_drop_rate_alert_latched: bool = False


class OffscreenSink:
    """无宿主面: 同 vgpu ENODEV 离屏回退, 合成照记不冒充上屏。"""
    def __init__(self):
        self.calls = []

    def present_vsync(self, surface_handle, now_ns, plan):
        self.calls.append((surface_handle, now_ns, plan))
        return (ENODEV, now_ns, 0)


class SurfaceCompositor:
    @staticmethod
    def _supported_hz(base_hz, supported_hz):
        """phase7 刷新率集校验: 正整数集, 基准 hz 恒入集, 排序去重。"""
        vals = {base_hz}
        if supported_hz is not None:
            if not isinstance(supported_hz, (list, tuple)) \
                    or not supported_hz:
                raise SFError(EINVAL, "supported-hz")
            for v in supported_hz:
                if not isinstance(v, int) or isinstance(v, bool) \
                        or not (1 <= v <= 480):
                    raise SFError(EINVAL, "supported-hz")
                vals.add(v)
        return tuple(sorted(vals))

    def __init__(self, width=1080, height=2400, hz=60, sink=None,
                 surface_handle=1, wide_color=False, hdr=False,
                 hdr10plus=False, supported_hz=None):
        if width <= 0 or height <= 0 or hz <= 0:
            raise SFError(EINVAL, "display-geometry")
        self.width, self.height, self.hz = width, height, hz
        self.period_ns = 1_000_000_000 // hz
        self.sink = sink if sink is not None else OffscreenSink()
        self.surface_handle = surface_handle
        self.clock = VirtualClock()
        self.layers = {}             # id -> Layer
        self._next_id = 1
        self.power = "on"            # on/off/doze
        self.txn_generation = 0
        self.last_tick_ns = None
        self.ticks = 0
        self.composites = 0
        self.presented_onscreen = 0
        self.presented_offscreen = 0
        self.missed_vsync = 0
        self.first_frame_ns = None   # 首帧合成时刻 (含离屏)
        self.first_frame_onscreen_ns = None
        self.events = []             # (kind, ns, detail)
        self.release_log = []        # (layer_id, frame_no, ns)
        self.decisions = []          # SELinux allow-only 登记
        self.fences = {}             # phase3 fence_id -> Fence
        self._next_fence_id = 1
        self.fence_blocked = 0       # 累计被 acquire fence 挡的层-拍
        self.fence_errors = 0
        self.release_fence_log = []  # (layer_id, frame_no, fence_id)
        self.displays = {0: Display(
            0, width, height, hz, surface_handle,
            bool(wide_color or hdr10plus), bool(hdr or hdr10plus),
            bool(hdr10plus),
            supported_hz=self._supported_hz(hz, supported_hz),
            current_hz=hz)}
        self.binder_log = []         # phase6 (code,name,uid,pid,oneway,status)
        self.binder_oneway_errors = []
        self.hal_validates = 0       # phase6 HAL composer 汇合面
        self.hal_presents = 0
        self.hal_presented_onscreen = 0
        self.hal_presented_offscreen = 0
        self._hal_signature = {}     # display_id -> geometry 签名
        self.producer_log = []       # phase7 producer binder 登记
        self.producer_oneway_errors = []
        self.consumer_log = []       # phase9 consumer binder 登记
        self.consumer_oneway_errors = []

    # ---- SELinux 只放行 ----
    def _decide(self, perm, target):
        self.decisions.append(
            {"class": "surfaceflinger", "perm": perm,
             "target": target, "granted": 1})

    def _producer_buffers_released(self, layer, slot, frame_no,
                                   reason, source):
        """phase12 producer buffers-released 对端登记面:
        producer 已连接且 listener 在册时逐 buffer 记事件
        (consumer 释放镜像 + compositor latch 替换/丢弃),
        poll 真排空, 非真 binder 回调跨进程。"""
        if not layer.producer_connected \
                or not layer.producer_buffers_released_listener:
            return None
        layer.producer_buffers_released_total += 1
        event = {"listener":
                 layer.producer_buffers_released_listener,
                 "slot": slot, "frame_no": frame_no,
                 "reason": reason, "source": source,
                 "seq": layer.producer_buffers_released_total}
        layer.producer_buffers_released_events.append(event)
        return event

    def _drop_sideband_frames(self, layer):
        """phase12 sideband pending 帧真删计 dropped, pts/seq
        随流 incarnation 重置 (换流/清流/断开/abandon)。
        phase13: 当前 latch 帧同清 (total 计数保留)。"""
        layer.consumer_sideband_dropped += \
            len(layer.consumer_sideband_frames)
        layer.consumer_sideband_frames = []
        layer.consumer_sideband_last_pts_ns = None
        layer.consumer_sideband_next_seq = 1
        # phase14: 未确认 latch 帧被清计 unconfirmed (total 保留)
        if layer.consumer_sideband_latched is not None \
                and not layer.consumer_sideband_latched.get(
                    "presented"):
            layer.consumer_sideband_unconfirmed_dropped += 1
        layer.consumer_sideband_latched = None

    @staticmethod
    def _latency_percentile(samples, pct):
        """phase16 最近秩分位: ceil(pct/100*n) 名次样本值,
        无样本 None 不冒充。"""
        if not samples:
            return None
        ordered = sorted(samples)
        rank = -(-pct * len(ordered) // 100)
        return ordered[max(1, rank) - 1]

    @staticmethod
    def _latency_histogram(samples, edges=None):
        """phase17 延迟直方图桶: 左闭右开桶计数 (保留样本面,
        与分位同源), 末桶 hi=None 无上界。phase18 edges 给定
        时用本层可配桶界, None 用 phase17 缺省桶界。"""
        if edges is None:
            edges = SIDEBAND_LATENCY_HISTOGRAM_EDGES_NS
        counts = [0] * (len(edges) + 1)
        for v in samples:
            idx = 0
            while idx < len(edges) and v >= edges[idx]:
                idx += 1
            counts[idx] += 1
        return [{"lo_ns": 0 if i == 0 else edges[i - 1],
                 "hi_ns": edges[i] if i < len(edges) else None,
                 "count": counts[i]}
                for i in range(len(counts))]

    def _drop_rate_alert_eval(self, layer):
        """phase23 丢弃率告警迟滞判定: 率>阈值锁存告警,
        率<=阈值-迟滞带 (缺省带 0 即 phase22 严格大于口径)
        解锁; 无阈值/seen=0 锁存清且回 None 不冒充。
        评估点为 timing/分层组登记 (幂等)。"""
        thr = layer. \
            consumer_sideband_latency_drop_rate_alert_permille
        seen = len(layer.
                   consumer_sideband_present_latency_samples) \
            + layer. \
            consumer_sideband_present_latency_samples_dropped
        if thr is None or not seen:
            layer. \
                consumer_sideband_latency_drop_rate_alert_latched \
                = False
            return None
        rate = layer. \
            consumer_sideband_present_latency_samples_dropped \
            * 1000 // seen
        hyst = layer. \
            consumer_sideband_latency_drop_rate_alert_hysteresis_permille \
            or 0
        if rate > thr:
            layer. \
                consumer_sideband_latency_drop_rate_alert_latched \
                = True
        elif rate <= thr - hyst:
            layer. \
                consumer_sideband_latency_drop_rate_alert_latched \
                = False
        return layer. \
            consumer_sideband_latency_drop_rate_alert_latched

    def _sideband_timing(self, layer):
        stream = layer.consumer_sideband_stream
        return {"stream_name": stream["name"] if stream else None,
                "pending": len(layer.consumer_sideband_frames),
                "queued": layer.consumer_sideband_queued,
                "delivered": layer.consumer_sideband_delivered,
                "dropped": layer.consumer_sideband_dropped,
                "last_pts_ns":
                    layer.consumer_sideband_last_pts_ns,
                "next_seq": layer.consumer_sideband_next_seq,
                # phase13 vsync latch/丢帧策略登记面:
                "drop_policy":
                    layer.consumer_sideband_drop_policy,
                "latched": (dict(layer.consumer_sideband_latched)
                            if layer.consumer_sideband_latched
                            else None),
                "latched_total":
                    layer.consumer_sideband_latched_total,
                "latched_replaced":
                    layer.consumer_sideband_latched_replaced,
                "vsync_dropped":
                    layer.consumer_sideband_vsync_dropped,
                # phase14 呈现确认/release 记账:
                "presented_total":
                    layer.consumer_sideband_presented_total,
                "released_total":
                    layer.consumer_sideband_released_total,
                "unconfirmed_dropped":
                    layer.consumer_sideband_unconfirmed_dropped,
                # phase15 确认超时/呈现延迟统计:
                "confirm_timeout_ns":
                    layer.consumer_sideband_confirm_timeout_ns,
                "confirm_timeouts":
                    layer.consumer_sideband_confirm_timeouts,
                "present_latency_count":
                    layer.consumer_sideband_present_latency_count,
                "present_latency_total_ns":
                    layer.consumer_sideband_present_latency_total_ns,
                "present_latency_min_ns":
                    layer.consumer_sideband_present_latency_min_ns,
                "present_latency_max_ns":
                    layer.consumer_sideband_present_latency_max_ns,
                "present_latency_last_ns":
                    layer.consumer_sideband_present_latency_last_ns,
                "present_latency_avg_ns": (
                    layer.consumer_sideband_present_latency_total_ns
                    // layer.consumer_sideband_present_latency_count
                    if layer.consumer_sideband_present_latency_count
                    else None),
                "present_latency_anomalies":
                    layer.consumer_sideband_present_latency_anomalies,
                # phase16 延迟分位/样本与续 latch 策略登记:
                "present_latency_samples": len(
                    layer.consumer_sideband_present_latency_samples),
                "present_latency_samples_dropped":
                    layer.
                    consumer_sideband_present_latency_samples_dropped,
                "present_latency_p50_ns": self._latency_percentile(
                    layer.consumer_sideband_present_latency_samples,
                    50),
                "present_latency_p90_ns": self._latency_percentile(
                    layer.consumer_sideband_present_latency_samples,
                    90),
                "present_latency_p99_ns": self._latency_percentile(
                    layer.consumer_sideband_present_latency_samples,
                    99),
                "confirm_timeout_policy":
                    layer.consumer_sideband_confirm_timeout_policy,
                "confirm_timeout_max_relatches":
                    layer.
                    consumer_sideband_confirm_timeout_max_relatches,
                "confirm_relatches_total":
                    layer.consumer_sideband_confirm_relatches_total,
                # phase17 直方图桶/续 latch 退避登记:
                "present_latency_histogram":
                    self._latency_histogram(
                        layer.
                        consumer_sideband_present_latency_samples,
                        layer.
                        consumer_sideband_latency_histogram_edges),
                "confirm_timeout_relatch_backoff_ns": layer.
                consumer_sideband_confirm_timeout_relatch_backoff_ns,
                # phase18 桶界/退避指数因子登记:
                "present_latency_histogram_edges_ns": list(
                    layer.consumer_sideband_latency_histogram_edges),
                "confirm_timeout_relatch_backoff_factor": layer.
                consumer_sideband_confirm_timeout_relatch_backoff_factor,
                # phase19 退避因子衰减登记:
                "confirm_timeout_relatch_backoff_factor_decay":
                    layer.consumer_sideband_confirm_timeout_relatch_backoff_factor_decay,
                # phase20 衰减下限因子登记:
                "confirm_timeout_relatch_backoff_factor_decay_floor":
                    layer.consumer_sideband_confirm_timeout_relatch_backoff_decay_floor,
                # phase21 下限抬升步长登记:
                "confirm_timeout_relatch_backoff_factor_decay_floor_step":
                    layer.consumer_sideband_confirm_timeout_relatch_backoff_floor_step,
                # phase22 下限抬升封顶次数/丢弃率告警阈值登记:
                "confirm_timeout_relatch_backoff_factor_decay_floor_step_max_raises":
                    layer.consumer_sideband_confirm_timeout_relatch_backoff_floor_step_max_raises,
                "present_latency_drop_rate_alert_permille":
                    layer.consumer_sideband_latency_drop_rate_alert_permille,
                # phase23 封顶后衰减/告警迟滞登记:
                "confirm_timeout_relatch_backoff_factor_decay_floor_step_max_raises_decay":
                    layer.consumer_sideband_confirm_timeout_relatch_backoff_floor_step_max_raises_decay,
                "present_latency_drop_rate_alert_hysteresis_permille":
                    layer.consumer_sideband_latency_drop_rate_alert_hysteresis_permille,
                "present_latency_drop_rate_alert_latched":
                    self._drop_rate_alert_eval(layer)}

    def set_sideband_drop_policy(self, layer_id, policy):
        """phase13 sideband 丢帧策略设置: keep/vsync-latest/
        vsync-queue (见 SIDEBAND_DROP_POLICIES); 坏参响亮拒
        策略不变, pending/latched 帧不因改策略被删。"""
        layer = self._layer(layer_id)
        if policy not in SIDEBAND_DROP_POLICIES:
            raise SFError(EINVAL, "sideband-drop-policy")
        layer.consumer_sideband_drop_policy = policy
        self._decide("consumer_sideband_drop_policy", layer.name)
        return self._sideband_timing(layer)

    def _latched_checked(self, layer, seq):
        """phase14 latched 帧校验: 无 latch ENOENT, seq 给定
        且不符/坏形 EINVAL 且状态不变。"""
        latched = layer.consumer_sideband_latched
        if latched is None:
            raise SFError(ENOENT, "sideband-latched")
        if seq is not None and (not isinstance(seq, int)
                                or isinstance(seq, bool)
                                or seq != latched["seq"]):
            raise SFError(EINVAL, "sideband-latched-seq")
        return latched

    def confirm_sideband_presented(self, layer_id, seq=None,
                                   now_ns=None):
        """phase14 latched 帧呈现确认: 标记 presented/
        presented_ns 并计数 (重复确认幂等不重计); 错 seq/
        坏 now 响亮拒不变。只登记确认面, 非真呈现回调。"""
        layer = self._layer(layer_id)
        latched = self._latched_checked(layer, seq)
        if now_ns is not None and (not isinstance(now_ns, int)
                                   or isinstance(now_ns, bool)
                                   or now_ns < 0):
            raise SFError(EINVAL, "sideband-presented-now")
        if not latched.get("presented"):
            latched["presented"] = True
            latched["presented_ns"] = now_ns
            layer.consumer_sideband_presented_total += 1
            # phase15 呈现延迟: now-latch 登记入帧; 负值
            # (确认时刻早于 latch) 计异常不入聚合不冒充。
            if now_ns is not None:
                latency = now_ns - latched["latch_ns"]
                latched["present_latency_ns"] = latency
                if latency < 0:
                    layer.consumer_sideband_present_latency_anomalies \
                        += 1
                else:
                    layer.consumer_sideband_present_latency_count += 1
                    layer.consumer_sideband_present_latency_total_ns \
                        += latency
                    layer.consumer_sideband_present_latency_last_ns \
                        = latency
                    cur_min = \
                        layer.consumer_sideband_present_latency_min_ns
                    cur_max = \
                        layer.consumer_sideband_present_latency_max_ns
                    layer.consumer_sideband_present_latency_min_ns \
                        = latency if cur_min is None \
                        else min(cur_min, latency)
                    layer.consumer_sideband_present_latency_max_ns \
                        = latency if cur_max is None \
                        else max(cur_max, latency)
                    # phase16 样本保留供分位 (超限丢最旧登记):
                    samples = layer.\
                        consumer_sideband_present_latency_samples
                    if len(samples) \
                            >= SIDEBAND_LATENCY_SAMPLE_CAP:
                        samples.pop(0)
                        layer.\
                            consumer_sideband_present_latency_samples_dropped \
                            += 1
                    samples.append(latency)
        self._decide("consumer_sideband_presented", layer.name)
        return self._sideband_timing(layer)

    def release_sideband_latched(self, layer_id, seq=None):
        """phase14 latched 帧 release: 真清当前 latch 并计数,
        回 released_seq/was_presented; 无 latch ENOENT、错
        seq EINVAL 不变。pending 帧不受影响。"""
        layer = self._layer(layer_id)
        latched = self._latched_checked(layer, seq)
        layer.consumer_sideband_latched = None
        layer.consumer_sideband_released_total += 1
        self._decide("consumer_sideband_release", layer.name)
        return dict(self._sideband_timing(layer),
                    released_seq=latched["seq"],
                    released_was_presented=bool(
                        latched.get("presented")))

    @staticmethod
    def _relatch_window_ns(layer, relatches):
        """phase18 续 latch 确认窗: timeout + backoff *
        (1+factor+...+factor^(n-1)) (n=已续次数, factor=1 即
        phase17 线性 timeout+backoff*n), Fraction 精确四舍五入。
        phase19 因子衰减 decay in (0,1]: 第 i 次增量倍率比
        =max(1, factor*decay^i), decay=1 即 phase18 口径,
        衰减后倍率比钳到 1 不反向收缩。phase20 下限因子
        floor in [1,factor]: 倍率比=max(floor, factor*decay^i),
        floor=1 即 phase19 口径。phase21 下限抬升步长 step>=0:
        第 i 次有效下限=min(factor, floor+step*i), step=0 即
        phase20 恒定下限。phase22 抬升封顶次数 max_raises
        (None=不封顶): 有效下限=min(factor,
        floor+step*min(i,max_raises))。"""
        timeout = layer.consumer_sideband_confirm_timeout_ns
        backoff = layer. \
            consumer_sideband_confirm_timeout_relatch_backoff_ns
        if not relatches or not backoff:
            return timeout
        factor = Fraction(
            layer.
            consumer_sideband_confirm_timeout_relatch_backoff_factor
        ).limit_denominator(10**6)
        decay = Fraction(
            layer.
            consumer_sideband_confirm_timeout_relatch_backoff_factor_decay
        ).limit_denominator(10**6)
        floor = Fraction(
            layer.
            consumer_sideband_confirm_timeout_relatch_backoff_decay_floor
        ).limit_denominator(10**6)  # phase20
        step = Fraction(
            layer.
            consumer_sideband_confirm_timeout_relatch_backoff_floor_step
        ).limit_denominator(10**6)  # phase21
        max_raises = layer. \
            consumer_sideband_confirm_timeout_relatch_backoff_floor_step_max_raises
        # phase23 封顶后衰减续行因子 (1=phase22):
        cap_decay = Fraction(
            layer.
            consumer_sideband_confirm_timeout_relatch_backoff_floor_step_max_raises_decay
        ).limit_denominator(10**6)
        total = Fraction(0)
        mult = Fraction(1)
        for i in range(relatches):
            total += mult
            raises = i if max_raises is None \
                else min(i, max_raises)  # phase22 封顶
            eff_floor = min(factor, floor + step * raises)
            if max_raises is not None and i > max_raises:
                # phase23 封顶后有效下限逐次衰减续行 (钳 >=1):
                eff_floor = max(
                    Fraction(1),
                    eff_floor * cap_decay ** (i - max_raises))
            mult *= max(eff_floor, factor * decay ** i)
        return timeout + int(backoff * total + Fraction(1, 2))

    def set_sideband_latency_histogram_edges(
            self, layer_id, edges_ns=None,
            drop_rate_alert_permille="keep",
            drop_rate_alert_hysteresis_permille="keep"):
        """phase18 本层呈现延迟直方图桶界可配: None 回 phase17
        缺省桶界; 列表 1..16 个严格递增正整数上界 (ns, 左闭
        右开末桶无上界)。坏参响亮拒桶界不变, 已保留样本不
        因改桶界被删 (计数按新桶界重算同源)。phase22
        drop_rate_alert_permille 丢弃率告警阈值 0..1000
        (缺省 "keep" 不动旧值、None 清除不告警); 分层组
        丢弃率严格大于组内最小已设阈值登记告警。phase23
        drop_rate_alert_hysteresis_permille 迟滞带 0..1000
        (缺省 "keep" 不动、None 清除回 0 带口径): 率>阈值
        锁存、率<=阈值-带解锁, timing/分层组登记锁存面。"""
        layer = self._layer(layer_id)
        if edges_ns is None:
            edges = SIDEBAND_LATENCY_HISTOGRAM_EDGES_NS
        elif isinstance(edges_ns, (list, tuple)) \
                and 1 <= len(edges_ns) <= 16 \
                and all(isinstance(v, int)
                        and not isinstance(v, bool)
                        and 1 <= v <= 10_000_000_000
                        for v in edges_ns) \
                and all(edges_ns[i] < edges_ns[i + 1]
                        for i in range(len(edges_ns) - 1)):
            edges = tuple(edges_ns)
        else:
            raise SFError(EINVAL, "sideband-histogram-edges")
        if drop_rate_alert_permille != "keep" and (
                drop_rate_alert_permille is not None
                and (not isinstance(drop_rate_alert_permille, int)
                     or isinstance(drop_rate_alert_permille, bool)
                     or not (0 <= drop_rate_alert_permille
                             <= 1000))):
            raise SFError(EINVAL, "sideband-histogram-edges")
        if drop_rate_alert_hysteresis_permille != "keep" and (
                drop_rate_alert_hysteresis_permille is not None
                and (not isinstance(
                    drop_rate_alert_hysteresis_permille, int)
                     or isinstance(
                         drop_rate_alert_hysteresis_permille, bool)
                     or not (0
                             <= drop_rate_alert_hysteresis_permille
                             <= 1000))):  # phase23
            raise SFError(EINVAL, "sideband-histogram-edges")
        layer.consumer_sideband_latency_histogram_edges = edges
        if drop_rate_alert_permille != "keep":  # phase22
            layer. \
                consumer_sideband_latency_drop_rate_alert_permille \
                = drop_rate_alert_permille
        if drop_rate_alert_hysteresis_permille != "keep":
            layer. \
                consumer_sideband_latency_drop_rate_alert_hysteresis_permille \
                = drop_rate_alert_hysteresis_permille  # phase23
        self._drop_rate_alert_eval(layer)  # phase23 改参即评估
        self._decide("consumer_sideband_histogram_edges",
                     layer.name)
        return self._sideband_timing(layer)

    def set_sideband_confirm_timeout(self, layer_id, timeout_ns,
                                     on_timeout="drop",
                                     max_relatches=None,
                                     relatch_backoff_ns=0,
                                     relatch_backoff_factor=1,
                                     relatch_backoff_factor_decay=1,
                                     relatch_backoff_factor_decay_floor=1,
                                     relatch_backoff_factor_decay_floor_step=0,
                                     relatch_backoff_factor_decay_floor_step_max_raises=None,
                                     relatch_backoff_factor_decay_floor_step_max_raises_decay=1):
        """phase15 latched 确认超时: timeout_ns 0=关 (缺省
        phase14 口径不变), >0 时 tick 边界回收未确认且
        now-latch>timeout 的 latch 帧 (== 不回收), 计
        confirm_timeouts + unconfirmed_dropped。phase16
        on_timeout=relatch 时无新 due 帧则同帧续 latch 延
        确认窗 (max_relatches 缺省 3, 0=不限, 达上限真回收;
        有新 due 帧让位新帧真回收); phase17
        relatch_backoff_ns 线性退避: 第 n 次续 latch 后确认窗
        =timeout+backoff*n (0=phase16 等窗口径); phase18
        relatch_backoff_factor 1..16 指数因子: 增量逐次乘
        因子 (1=phase17 线性); phase19
        relatch_backoff_factor_decay (0,1] 因子逐次衰减
        (1=phase18 不衰减); phase20
        relatch_backoff_factor_decay_floor [1,factor] 衰减
        下限 (1=phase19 钳 1); phase21
        relatch_backoff_factor_decay_floor_step [0,16] 下限
        随续次数抬升步长 (0=phase20 恒定, 有效下限钳 factor);
        phase22 relatch_backoff_factor_decay_floor_step_max_raises
        抬升封顶次数 0..100 (None=phase21 不封顶, 0=下限
        不抬升); phase23 ..._max_raises_decay (0,1] 封顶后
        有效下限逐次衰减续行 (1=phase22 封顶恒定, 钳>=1,
        max_raises 未设时惰性登记)。坏参响亮拒不变。只登记回收面,
        非真流句柄超时。"""
        layer = self._layer(layer_id)
        if not isinstance(timeout_ns, int) \
                or isinstance(timeout_ns, bool) \
                or not (0 <= timeout_ns <= 10_000_000_000) \
                or on_timeout not in SIDEBAND_TIMEOUT_POLICIES \
                or (max_relatches is not None
                    and (not isinstance(max_relatches, int)
                         or isinstance(max_relatches, bool)
                         or not (0 <= max_relatches <= 100))) \
                or not isinstance(relatch_backoff_ns, int) \
                or isinstance(relatch_backoff_ns, bool) \
                or not (0 <= relatch_backoff_ns
                        <= 10_000_000_000) \
                or not isinstance(relatch_backoff_factor,
                                  (int, float)) \
                or isinstance(relatch_backoff_factor, bool) \
                or not (1 <= relatch_backoff_factor <= 16) \
                or not isinstance(relatch_backoff_factor_decay,
                                  (int, float)) \
                or isinstance(relatch_backoff_factor_decay, bool) \
                or not (0 < relatch_backoff_factor_decay <= 1) \
                or not isinstance(
                    relatch_backoff_factor_decay_floor,
                    (int, float)) \
                or isinstance(
                    relatch_backoff_factor_decay_floor, bool) \
                or not (1 <= relatch_backoff_factor_decay_floor
                        <= relatch_backoff_factor) \
                or not isinstance(
                    relatch_backoff_factor_decay_floor_step,
                    (int, float)) \
                or isinstance(
                    relatch_backoff_factor_decay_floor_step, bool) \
                or not (0
                        <= relatch_backoff_factor_decay_floor_step
                        <= 16) \
                or (relatch_backoff_factor_decay_floor_step_max_raises
                    is not None
                    and (not isinstance(
                        relatch_backoff_factor_decay_floor_step_max_raises,
                        int)
                         or isinstance(
                             relatch_backoff_factor_decay_floor_step_max_raises,
                             bool)
                         or not (0
                                 <= relatch_backoff_factor_decay_floor_step_max_raises
                                 <= 100))) \
                or not isinstance(
                    relatch_backoff_factor_decay_floor_step_max_raises_decay,
                    (int, float)) \
                or isinstance(
                    relatch_backoff_factor_decay_floor_step_max_raises_decay,
                    bool) \
                or not (0
                        < relatch_backoff_factor_decay_floor_step_max_raises_decay
                        <= 1):  # phase23
            raise SFError(EINVAL, "sideband-confirm-timeout")
        layer.consumer_sideband_confirm_timeout_ns = timeout_ns
        layer.consumer_sideband_confirm_timeout_policy = on_timeout
        layer.consumer_sideband_confirm_timeout_max_relatches = \
            (3 if on_timeout == "relatch" else 0) \
            if max_relatches is None else max_relatches
        layer.consumer_sideband_confirm_timeout_relatch_backoff_ns \
            = relatch_backoff_ns  # phase17
        layer. \
            consumer_sideband_confirm_timeout_relatch_backoff_factor \
            = relatch_backoff_factor  # phase18
        layer. \
            consumer_sideband_confirm_timeout_relatch_backoff_factor_decay \
            = relatch_backoff_factor_decay  # phase19
        layer. \
            consumer_sideband_confirm_timeout_relatch_backoff_decay_floor \
            = relatch_backoff_factor_decay_floor  # phase20
        layer. \
            consumer_sideband_confirm_timeout_relatch_backoff_floor_step \
            = relatch_backoff_factor_decay_floor_step  # phase21
        layer. \
            consumer_sideband_confirm_timeout_relatch_backoff_floor_step_max_raises \
            = relatch_backoff_factor_decay_floor_step_max_raises
        # phase22
        layer. \
            consumer_sideband_confirm_timeout_relatch_backoff_floor_step_max_raises_decay \
            = relatch_backoff_factor_decay_floor_step_max_raises_decay
        # phase23
        self._decide("consumer_sideband_confirm_timeout",
                     layer.name)
        return self._sideband_timing(layer)

    def _reclaim_sideband_timeouts(self, disp, now_ns):
        """phase15 tick 提交段先于新 latch 回收确认超时帧:
        同拍新 latch 不把超时帧计 replaced。已确认帧不回收,
        timeout=0 不回收。"""
        out = []
        for layer in self.layers.values():
            if layer.display_id != disp.display_id:
                continue
            latched = layer.consumer_sideband_latched
            timeout = layer.consumer_sideband_confirm_timeout_ns
            if latched is None or timeout <= 0 \
                    or latched.get("presented"):
                continue
            age = now_ns - latched["latch_ns"]
            # phase17/18 退避窗 (指数因子同源 helper):
            effective_timeout = self._relatch_window_ns(
                layer, latched.get("relatch_count", 0))
            if age <= effective_timeout:
                continue
            layer.consumer_sideband_confirm_timeouts += 1
            # phase16 续 latch: 无新 due 帧且未达上限时同帧
            # 延确认窗 (不计 unconfirmed), 有新帧让位真回收。
            due_pending = \
                layer.consumer_sideband_drop_policy != "keep" \
                and any(f["pts_ns"] <= now_ns
                        for f in layer.consumer_sideband_frames)
            max_rel = layer.\
                consumer_sideband_confirm_timeout_max_relatches
            relatches = latched.get("relatch_count", 0)
            if layer.consumer_sideband_confirm_timeout_policy \
                    == "relatch" and not due_pending \
                    and (max_rel == 0 or relatches < max_rel):
                latched["latch_ns"] = now_ns
                latched["relatch_count"] = relatches + 1
                latched["presented"] = False
                latched["presented_ns"] = None
                latched["present_latency_ns"] = None
                layer.consumer_sideband_confirm_relatches_total += 1
                out.append({"layer_id": layer.layer_id,
                            "seq": latched["seq"],
                            "latch_ns": now_ns,
                            "age_ns": age,
                            "timeout_ns": timeout,
                            "effective_timeout_ns":
                                effective_timeout,
                            "next_timeout_ns":
                                self._relatch_window_ns(
                                    layer, relatches + 1),
                            "action": "relatch",
                            "relatch_count": relatches + 1})
                continue
            layer.consumer_sideband_latched = None
            layer.consumer_sideband_unconfirmed_dropped += 1
            out.append({"layer_id": layer.layer_id,
                        "seq": latched["seq"],
                        "latch_ns": latched["latch_ns"],
                        "age_ns": age,
                        "timeout_ns": timeout,
                        "effective_timeout_ns": effective_timeout,
                        "next_timeout_ns": None,
                        "action": "drop",
                        "relatch_count": relatches})
        return out

    def _latch_sideband_frames(self, disp, now_ns):
        """phase13 sideband 帧 vsync latch 对齐: 策略 keep 时
        tick 不 latch (phase12 poll 口径不变); vsync-latest
        latch 最新 due 帧、旧 due 帧 stale 真删计 dropped;
        vsync-queue 逐拍 latch 最旧 due 帧、余帧保留 pending
        (帧 pacing)。latched 帧移出 pending 不进 poll, 替换
        前一 latch 帧登记 replaced_seq。只登记时序非真流。"""
        out = []
        for layer in self.layers.values():
            if layer.display_id != disp.display_id \
                    or layer.consumer_sideband_stream is None \
                    or layer.consumer_sideband_drop_policy \
                    == "keep":
                continue
            due = [f for f in layer.consumer_sideband_frames
                   if f["pts_ns"] <= now_ns]
            if not due:
                continue
            if layer.consumer_sideband_drop_policy \
                    == "vsync-latest":
                chosen, stale = due[-1], due[:-1]
            else:  # vsync-queue
                chosen, stale = due[0], []
            gone = {id(f) for f in stale} | {id(chosen)}
            layer.consumer_sideband_frames = [
                f for f in layer.consumer_sideband_frames
                if id(f) not in gone]
            layer.consumer_sideband_dropped += len(stale)
            layer.consumer_sideband_vsync_dropped += len(stale)
            replaced = layer.consumer_sideband_latched
            if replaced is not None:
                layer.consumer_sideband_latched_replaced += 1
                if not replaced.get("presented"):  # phase14
                    layer.consumer_sideband_unconfirmed_dropped \
                        += 1
            latched = dict(
                chosen, latch_ns=now_ns,
                overdue=now_ns >= chosen["end_ns"],
                late_ns=max(0, now_ns - chosen["end_ns"]),
                policy=layer.consumer_sideband_drop_policy,
                presented=False, presented_ns=None,  # phase14
                present_latency_ns=None,  # phase15
                relatch_count=0)  # phase16
            layer.consumer_sideband_latched = latched
            layer.consumer_sideband_latched_total += 1
            out.append({
                "layer_id": layer.layer_id,
                "seq": chosen["seq"],
                "pts_ns": chosen["pts_ns"],
                "latch_ns": now_ns,
                "overdue": latched["overdue"],
                "late_ns": latched["late_ns"],
                "dropped_stale": len(stale),
                "replaced_seq":
                    replaced["seq"] if replaced else None,
                "policy": layer.consumer_sideband_drop_policy})
        return out

    # ---- phase4 多显示面 ----
    def _display(self, display_id):
        disp = self.displays.get(display_id)
        if disp is None:
            raise SFError(ENOENT, "display")
        return disp

    @staticmethod
    def _hdr_tier_raw(effective):
        return "hdr10plus" if effective > 500 else \
            "hdr10" if effective > 250 else "sdr"

    @staticmethod
    def _vote_expiry_in(disp, voter):
        """phase16 距过期拍数: ttl 面 ttl-age+1 (age>ttl 那拍
        过期), decay 面 ceil(有效权重/decay); 双面取小, 无
        过期面 None。"""
        age = disp.brightness_vote_ages.get(voter, 0)
        cands = []
        ttl = disp.brightness_vote_ttl.get(voter)
        if ttl is not None:
            cands.append(ttl - age + 1)
        decay = disp.brightness_vote_decay.get(voter, 0)
        if decay > 0:
            eff = disp.brightness_vote_weights.get(voter, 1) \
                - decay * age
            cands.append(-(-eff // decay) if eff > 0 else 0)
        return min(cands) if cands else None

    @classmethod
    def _brightness_state(cls, disp):
        """phase12 亮度仲裁登记: 请求面取投票最小值 (无票
        1000), 电源 cap off=0/doze=doze cap/on=1000, 目标值
        取二者最小。phase13: ramp 开启 (step>0) 时有效值逐
        tick 向目标步进 (off 有效 0、ramp 当前值冻结保留,
        回 on 续步进), 关时有效=目标即时口径不变。HDR 档随
        有效亮度: >500 全 HDR10+, 251..500 HDR10, <=250 SDR
        tonemap; 迟滞 band>0 时登记档越带才在 tick 边界切换
        (hdr_tier_raw 为即时档, pending 登记未切换面)。
        模型登记口径, 非真面板亮度/HDR 策略。"""
        # phase14 投票权重: 最高权重档内取最小 (缺省全 1 时
        # 与 phase12 全体取最小逐字同口径); phase15 有效权重
        # =base-decay*age (tick 边界衰减/过期真删, 见
        # _brightness_tick), 无衰减时与 phase14 逐字同口径。
        base_weights = {v: disp.brightness_vote_weights.get(v, 1)
                        for v in disp.brightness_votes}
        weights = {
            v: base_weights[v]
            - disp.brightness_vote_decay.get(v, 0)
            * disp.brightness_vote_ages.get(v, 0)
            for v in disp.brightness_votes}
        winning_weight = max(weights.values()) if weights else None
        tier_votes = {v: p for v, p in disp.brightness_votes.items()
                      if weights[v] == winning_weight}
        requested = min(tier_votes.values()) if tier_votes else 1000
        cap = 0 if disp.power == "off" else \
            disp.doze_brightness_cap_permille \
            if disp.power == "doze" else 1000
        target = min(requested, cap)
        step = disp.brightness_ramp_step_permille
        duration = disp.brightness_ramp_duration_ticks
        current = disp.brightness_ramp_current_permille
        if disp.power == "off":
            effective = 0
        elif (step == 0 and duration == 0) or current is None:
            effective = target
        else:
            effective = current
        raw_tier = cls._hdr_tier_raw(effective)
        band = disp.hdr_tier_hysteresis_permille
        tier = disp.hdr_tier_current \
            if band > 0 and disp.hdr_tier_current else raw_tier
        return {"votes": dict(disp.brightness_votes),
                "vote_weights": weights,  # phase14 有效权重
                # phase15 衰减/过期登记面:
                "vote_base_weights": base_weights,
                "vote_ages": {
                    v: disp.brightness_vote_ages.get(v, 0)
                    for v in disp.brightness_votes},
                "vote_ttl_ticks": {
                    v: disp.brightness_vote_ttl.get(v)
                    for v in disp.brightness_votes},
                "vote_ttl_remaining": {
                    v: (disp.brightness_vote_ttl[v]
                        - disp.brightness_vote_ages.get(v, 0)
                        if disp.brightness_vote_ttl.get(v)
                        is not None else None)
                    for v in disp.brightness_votes},
                "vote_weight_decay": {
                    v: disp.brightness_vote_decay.get(v, 0)
                    for v in disp.brightness_votes},
                "votes_expired_total":
                    disp.brightness_votes_expired_total,
                "votes_decay_expired_total":
                    disp.brightness_votes_decay_expired_total,
                "last_expired_voters":
                    list(disp.brightness_last_expired_voters),
                # phase16 过期预警/续投提醒登记:
                "vote_warn_before_ticks": {
                    v: disp.brightness_vote_warn.get(v)
                    for v in disp.brightness_votes},
                "vote_expiry_in_ticks": {
                    v: cls._vote_expiry_in(disp, v)
                    for v in disp.brightness_votes},
                "vote_expiry_warnings": sorted(
                    v for v in disp.brightness_votes
                    if disp.brightness_vote_warn.get(v) is not None
                    and cls._vote_expiry_in(disp, v) is not None
                    and cls._vote_expiry_in(disp, v)
                    <= disp.brightness_vote_warn[v]),
                "vote_expiry_warnings_total":
                    disp.brightness_vote_warnings_total,
                "last_warned_voters":
                    list(disp.brightness_last_warned_voters),
                # phase17 多档预警登记:
                "vote_warn_levels": {
                    v: list(disp.brightness_vote_warn_levels.get(
                        v) or [])
                    for v in disp.brightness_votes},
                "vote_warned_levels": {
                    v: sorted(
                        disp.brightness_vote_warned.get(v) or [],
                        reverse=True)
                    for v in disp.brightness_votes},
                "vote_warning_level": {
                    v: (min(disp.brightness_vote_warned[v])
                        if disp.brightness_vote_warned.get(v)
                        else None)
                    for v in disp.brightness_votes},
                "vote_expiry_warnings_by_level": dict(
                    disp.brightness_vote_warnings_by_level),
                "last_warned_levels": {
                    k: list(v) for k, v in
                    disp.brightness_last_warned_levels.items()},
                # phase18 预警按档分组: 当前各档提醒区 voter 名单
                # (expiry_in<=档) 与最近一拍各档新触发名单:
                "vote_expiry_warning_groups": {
                    lv: sorted(
                        v for v in disp.brightness_votes
                        if lv in (disp.
                                  brightness_vote_warn_levels.get(v)
                                  or [])
                        and cls._vote_expiry_in(disp, v)
                        is not None
                        and cls._vote_expiry_in(disp, v) <= lv)
                    for lv in sorted({
                        lv for levels in disp.
                        brightness_vote_warn_levels.values()
                        for lv in levels}, reverse=True)
                    if any(
                        lv in (disp.
                               brightness_vote_warn_levels.get(v)
                               or [])
                        and cls._vote_expiry_in(disp, v)
                        is not None
                        and cls._vote_expiry_in(disp, v) <= lv
                        for v in disp.brightness_votes)},
                "last_warned_voters_by_level": {
                    lv: sorted(
                        v for v, levels in disp.
                        brightness_last_warned_levels.items()
                        if lv in levels)
                    for lv in sorted({
                        lv for levels in disp.
                        brightness_last_warned_levels.values()
                        for lv in levels}, reverse=True)},
                # phase19 预警分组历史持久化 (深拷贝, 过期/
                # 清票不删, 最近 64 条 + total/dropped 计数):
                "vote_expiry_warning_group_history": [
                    {"seq": e["seq"], "tick": e["tick"],
                     "groups": {lv: list(vs) for lv, vs
                                in e["groups"].items()},
                     "voters": list(e["voters"])}
                    for e in disp.
                    brightness_warning_group_history],
                "vote_expiry_warning_group_history_total":
                    disp.brightness_warning_group_history_total,
                "vote_expiry_warning_group_history_dropped":
                    disp.brightness_warning_group_history_total
                    - len(disp.brightness_warning_group_history),
                # phase20 历史按 voter/档计数 (保留条目口径):
                "vote_expiry_warning_group_history_by_voter": {
                    v: sum(1 for e in disp.
                           brightness_warning_group_history
                           if v in e["voters"])
                    for v in sorted({
                        v for e in disp.
                        brightness_warning_group_history
                        for v in e["voters"]})},
                "vote_expiry_warning_group_history_by_level": {
                    lv: sum(1 for e in disp.
                            brightness_warning_group_history
                            if lv in e["groups"])
                    for lv in sorted({
                        lv for e in disp.
                        brightness_warning_group_history
                        for lv in e["groups"]}, reverse=True)},
                "winning_weight": winning_weight,
                "requested_permille": requested,
                "winning_voters": sorted(
                    v for v, p in tier_votes.items()
                    if p == requested),
                "cap_permille": cap,
                "doze_cap_permille":
                    disp.doze_brightness_cap_permille,
                "target_permille": target,
                "effective_permille": effective,
                "ramp_step_permille": step,
                "ramp_current_permille":
                    current if current is not None else target,
                "ramp_pending": bool(
                    (step > 0 or duration > 0)
                    and disp.power != "off"
                    and effective != target),
                "ramp_steps": disp.brightness_ramp_steps,
                # phase14 曲线/时长段登记:
                "ramp_curve": disp.brightness_ramp_curve,
                "ramp_duration_ticks": duration,
                # phase15 预设档登记:
                "ramp_preset": disp.brightness_ramp_preset,
                # phase16 预设刷新率换算登记:
                "ramp_preset_hz":
                    disp.brightness_ramp_preset_hz,
                "ramp_preset_base_duration_ticks":
                    disp.brightness_ramp_preset_base_duration_ticks,
                "ramp_preset_duration_ms": (
                    disp.brightness_ramp_preset_duration_ms_input
                    if disp.
                    brightness_ramp_preset_duration_ms_input
                    is not None else
                    round(disp.
                          brightness_ramp_preset_base_duration_ticks
                          * 1000 / 60, 3)
                    if disp.
                    brightness_ramp_preset_base_duration_ticks
                    else 0),
                # phase17 毫秒直设输入登记:
                "ramp_preset_duration_ms_input": disp.
                brightness_ramp_preset_duration_ms_input,
                # phase18 随刷新率重算登记:
                "ramp_preset_rescale_on_refresh": disp.
                brightness_ramp_preset_rescale_on_refresh,
                "ramp_preset_rescales": disp.
                brightness_ramp_preset_rescales,
                "ramp_preset_last_rescale": (
                    dict(disp.brightness_ramp_preset_last_rescale)
                    if disp.brightness_ramp_preset_last_rescale
                    else None),
                # phase19 重算段进度等比缩放登记:
                "ramp_preset_last_rescale_progress": (
                    dict(disp.
                         brightness_ramp_preset_last_rescale_progress)
                    if disp.
                    brightness_ramp_preset_last_rescale_progress
                    else None),
                # phase20 重算曲线形状保持登记:
                "ramp_preset_last_rescale_curve": (
                    dict(disp.
                         brightness_ramp_preset_last_rescale_curve)
                    if disp.
                    brightness_ramp_preset_last_rescale_curve
                    else None),
                # phase21 形状保持判定阈值登记:
                "ramp_rescale_shape_threshold_permille": disp.
                brightness_ramp_rescale_shape_threshold_permille,
                # phase22 按曲线档分档阈值/现行曲线有效阈值:
                "ramp_rescale_shape_thresholds_by_curve": dict(
                    disp.
                    brightness_ramp_rescale_shape_thresholds_by_curve),
                "ramp_rescale_shape_threshold_effective_permille":
                    disp.
                    brightness_ramp_rescale_shape_thresholds_by_preset
                    .get(disp.brightness_ramp_preset, disp.
                         brightness_ramp_rescale_shape_thresholds_by_curve
                         .get(disp.brightness_ramp_curve, disp.
                              brightness_ramp_rescale_shape_threshold_permille)),
                # phase23 按预设档分档阈值登记:
                "ramp_rescale_shape_thresholds_by_preset": dict(
                    disp.
                    brightness_ramp_rescale_shape_thresholds_by_preset),
                "ramp_presets": {
                    k: {"curve": v[0], "duration_ticks": v[1]}
                    for k, v in RAMP_PRESETS.items()},
                "ramp_segment_from":
                    disp.brightness_ramp_segment_from,
                "ramp_segment_to":
                    disp.brightness_ramp_segment_to,
                "ramp_segment_elapsed":
                    disp.brightness_ramp_segment_elapsed,
                "ramp_progress_permille": (
                    min(1000, disp.brightness_ramp_segment_elapsed
                        * 1000 // duration)
                    if duration > 0
                    and disp.brightness_ramp_segment_to is not None
                    else None),
                "power": disp.power, "hdr_tier": tier,
                "hdr_tier_raw": raw_tier,
                "hdr_tier_hysteresis_permille": band,
                "hdr_tier_pending": tier != raw_tier,
                "hdr_tier_switches": disp.hdr_tier_switches,
                "hdr_downgraded": tier != "hdr10plus"}

    @staticmethod
    def _ramp_preset_name(curve, duration_ticks, step_permille=0):
        """phase15 预设名派生: step>0 或组合不与预设逐字相符
        登记 custom。"""
        if step_permille > 0:
            return "custom"
        for name, spec in RAMP_PRESETS.items():
            if spec == (curve, duration_ticks):
                return name
        return "custom"

    @staticmethod
    def _ramp_curve_shaped(curve, frac):
        """phase20 ramp 曲线 shaped 分数单源 (tick 插值与
        重算形状登记同口径): linear/ease-in t^2/ease-out
        1-(1-t)^2/ease-in-out smoothstep, Fraction 精确。"""
        if curve == "ease-in":
            return frac * frac
        if curve == "ease-out":
            return 1 - (1 - frac) * (1 - frac)
        if curve == "ease-in-out":
            return frac * frac * (3 - 2 * frac)
        return frac  # linear

    def _rescale_ramp_preset(self, disp, from_hz, to_hz):
        """phase18 刷新率切换重算预设时长: 仅 opt-in 且预设
        非 custom 时, 毫秒直设按新 hz 换算拍数 (无毫秒按
        60Hz 基准拍数等比), phase19 段 elapsed 按新旧时长
        等比缩放 (进度 permille 近似不变, 四舍五入钳新时长;
        无活动段 elapsed=0), 登记 rescales/last_rescale 与
        last_rescale_progress。缺省关时 phase17 口径不变。"""
        if not disp.brightness_ramp_preset_rescale_on_refresh \
                or disp.brightness_ramp_preset \
                not in RAMP_PRESETS or from_hz == to_hz:
            return
        ms = disp.brightness_ramp_preset_duration_ms_input
        if ms is not None:
            ms_frac = Fraction(ms).limit_denominator(10**6)
            duration = 0 if not ms_frac else max(
                1, int(ms_frac * to_hz / 1000 + Fraction(1, 2)))
        else:
            base = disp.brightness_ramp_preset_base_duration_ticks
            duration = 0 if not base else max(
                1, int(Fraction(base * to_hz, 60)
                       + Fraction(1, 2)))
        old = disp.brightness_ramp_duration_ticks
        old_elapsed = disp.brightness_ramp_segment_elapsed
        disp.brightness_ramp_duration_ticks = duration
        disp.brightness_ramp_preset_hz = to_hz
        if old > 0 and disp.brightness_ramp_segment_to \
                is not None:
            new_elapsed = int(
                Fraction(old_elapsed * duration, old)
                + Fraction(1, 2))
        else:
            new_elapsed = min(old_elapsed, duration)
        disp.brightness_ramp_segment_elapsed = \
            max(0, min(duration, new_elapsed))  # phase19 等比
        disp.brightness_ramp_preset_last_rescale_progress = {
            "from_duration_ticks": old,
            "to_duration_ticks": duration,
            "from_elapsed_ticks": old_elapsed,
            "to_elapsed_ticks":
                disp.brightness_ramp_segment_elapsed,
            "from_progress_permille": (
                min(1000, old_elapsed * 1000 // old)
                if old > 0 else None),
            "to_progress_permille": (
                min(1000, disp.brightness_ramp_segment_elapsed
                    * 1000 // duration)
                if duration > 0 else None)}
        # phase20 曲线形状保持登记: shaped/value 前后差
        # (无活动段 shaped/value 为 None 不冒充保持):
        seg_from = disp.brightness_ramp_segment_from
        seg_to = disp.brightness_ramp_segment_to
        active = seg_from is not None and seg_to is not None \
            and old > 0 and duration > 0

        def _shaped_value(elapsed, dur):
            if not active:
                return None, None
            shaped = self._ramp_curve_shaped(
                disp.brightness_ramp_curve,
                Fraction(min(elapsed, dur), dur))
            value = seg_from + (seg_to - seg_from) * shaped
            return (int(shaped * 1000 + Fraction(1, 2)),
                    int(value + Fraction(1, 2)) if value >= 0
                    else -int(-value + Fraction(1, 2)))

        from_shaped, from_value = _shaped_value(old_elapsed, old)
        to_shaped, to_value = _shaped_value(
            disp.brightness_ramp_segment_elapsed, duration)
        # phase22 分档阈值优先于全局 (缺席回全局);
        # phase23 预设档优先于曲线档:
        shape_threshold = disp. \
            brightness_ramp_rescale_shape_thresholds_by_preset.get(
                disp.brightness_ramp_preset, disp.
                brightness_ramp_rescale_shape_thresholds_by_curve.get(
                    disp.brightness_ramp_curve, disp.
                    brightness_ramp_rescale_shape_threshold_permille))
        disp.brightness_ramp_preset_last_rescale_curve = {
            "curve": disp.brightness_ramp_curve,
            "segment_from_permille": seg_from,
            "segment_to_permille": seg_to,
            "from_shaped_permille": from_shaped,
            "to_shaped_permille": to_shaped,
            "shaped_delta_permille": (
                to_shaped - from_shaped if active else None),
            "from_value_permille": from_value,
            "to_value_permille": to_value,
            "value_delta_permille": (
                to_value - from_value if active else None),
            "shape_preserved": (
                abs(to_shaped - from_shaped) <= shape_threshold
                if active else None),
            # phase22 本次判定阈值/来源登记:
            "shape_threshold_permille": shape_threshold,
            "shape_threshold_source": (
                "preset" if disp.brightness_ramp_preset in disp.
                brightness_ramp_rescale_shape_thresholds_by_preset
                else "curve" if disp.brightness_ramp_curve in disp.
                brightness_ramp_rescale_shape_thresholds_by_curve
                else "global"),
            # phase23 本次预设档登记:
            "preset": disp.brightness_ramp_preset}
        disp.brightness_ramp_preset_rescales += 1
        disp.brightness_ramp_preset_last_rescale = {
            "from_hz": from_hz, "to_hz": to_hz,
            "from_duration_ticks": old,
            "to_duration_ticks": duration,
            "duration_ms": ms}

    def set_brightness_ramp_preset(self, display_id, preset,
                                   hz=None, duration_ms=None,
                                   rescale_on_refresh=False):
        """phase15 ramp 预设时长档: instant/fast/standard/
        slow (见 RAMP_PRESETS), 等价 set_brightness_ramp_curve
        对应 curve/duration; phase16 hz 给定时基准 60Hz 时长
        按刷新率等比换算拍数 (hz="current" 取现行刷新率,
        instant 恒 0, 非 instant 至少 1 拍, 四舍五入); phase17
        duration_ms 毫秒直设覆盖预设时长 (0..60000, 按 hz
        换算拍数, hz 缺省 60 基准, 0ms=0 拍, >0 至少 1 拍,
        curve 仍取预设档); phase18 rescale_on_refresh=True
        时其后刷新率切换按新 hz 重算时长 (缺省关); 坏参
        响亮拒不变。"""
        disp = self._display(display_id)
        if preset not in RAMP_PRESETS:
            raise SFError(EINVAL, "brightness-ramp-preset")
        if hz == "current":
            hz = disp.current_hz or disp.hz
        if hz is not None and (not isinstance(hz, int)
                               or isinstance(hz, bool)
                               or not (1 <= hz <= 480)):
            raise SFError(EINVAL, "brightness-ramp-preset-hz")
        if duration_ms is not None and (
                not isinstance(duration_ms, (int, float))
                or isinstance(duration_ms, bool)
                or not (0 <= duration_ms <= 60000)):
            raise SFError(EINVAL, "brightness-ramp-preset-ms")
        if not isinstance(rescale_on_refresh, bool):
            raise SFError(EINVAL, "brightness-ramp-preset-rescale")
        curve, base_duration = RAMP_PRESETS[preset]
        if duration_ms is not None:  # phase17 毫秒直设
            eff_hz = hz if hz is not None else 60
            ms_frac = Fraction(duration_ms).limit_denominator(10**6)
            duration = 0 if not ms_frac else max(
                1, int(ms_frac * eff_hz / 1000 + Fraction(1, 2)))
            base_duration = 0 if not ms_frac else max(
                1, int(ms_frac * 60 / 1000 + Fraction(1, 2)))
        else:
            duration = base_duration \
                if hz is None or not base_duration \
                else max(1, int(Fraction(base_duration * hz, 60)
                                + Fraction(1, 2)))
        out = self.set_brightness_ramp_curve(
            display_id, curve, duration_ticks=duration)
        disp.brightness_ramp_preset = preset
        disp.brightness_ramp_preset_hz = hz
        disp.brightness_ramp_preset_base_duration_ticks = \
            base_duration
        disp.brightness_ramp_preset_duration_ms_input = \
            duration_ms  # phase17
        disp.brightness_ramp_preset_rescale_on_refresh = \
            rescale_on_refresh  # phase18
        self._decide("brightness_ramp_preset", str(display_id))
        return dict(self._brightness_state(disp),
                    display_id=display_id)

    def set_brightness_ramp_rescale_shape_threshold(
            self, display_id, threshold_permille, curve=None,
            preset=None):
        """phase21 重算形状保持判定阈值: shaped 差绝对值
        <=threshold_permille (0..1000, 缺省 50=phase20 口径)
        判 shape_preserved; 只影响其后重算登记, 已登记
        last_rescale_curve 不追溯改判。坏参响亮拒不变。
        phase22 curve 给定时按曲线档分档 (RAMP_CURVES,
        threshold_permille=None 清除该档回全局; curve 缺省
        设全局且 threshold 不可为 None)。phase23 preset
        给定时按预设档分档 (RAMP_PRESETS, 优先于曲线档,
        None 清档; curve 与 preset 同给响亮拒)。"""
        disp = self._display(display_id)
        if (curve is not None and curve not in RAMP_CURVES) \
                or (preset is not None
                    and preset not in RAMP_PRESETS) \
                or (curve is not None and preset is not None):
            raise SFError(
                EINVAL, "brightness-ramp-rescale-shape-threshold")
        if threshold_permille is None:
            if curve is None and preset is None:
                raise SFError(
                    EINVAL,
                    "brightness-ramp-rescale-shape-threshold")
            if preset is not None:  # phase23 清预设档
                disp. \
                    brightness_ramp_rescale_shape_thresholds_by_preset \
                    .pop(preset, None)
            else:
                disp. \
                    brightness_ramp_rescale_shape_thresholds_by_curve \
                    .pop(curve, None)  # phase22 清档回全局
        elif not isinstance(threshold_permille, int) \
                or isinstance(threshold_permille, bool) \
                or not (0 <= threshold_permille <= 1000):
            raise SFError(
                EINVAL, "brightness-ramp-rescale-shape-threshold")
        elif preset is not None:  # phase23 预设分档
            disp. \
                brightness_ramp_rescale_shape_thresholds_by_preset[
                    preset] = threshold_permille
        elif curve is not None:
            disp. \
                brightness_ramp_rescale_shape_thresholds_by_curve[
                    curve] = threshold_permille  # phase22 分档
        else:
            disp.brightness_ramp_rescale_shape_threshold_permille \
                = threshold_permille
        self._decide("brightness_ramp_rescale_shape_threshold",
                     str(display_id))
        return dict(self._brightness_state(disp),
                    display_id=display_id)

    def set_plan_row_mode(self, display_id, mode):
        """phase15 计划行模式: full 逐行+runs (缺省口径不
        变), runs-only 只登记压缩 runs 省逐行面。坏参响亮
        拒不变。"""
        disp = self._display(display_id)
        if mode not in PLAN_ROW_MODES:
            raise SFError(EINVAL, "plan-row-mode")
        disp.plan_row_mode = mode
        self._decide("plan_row_mode", str(display_id))
        return {"display_id": display_id, "plan_row_mode": mode}

    def set_plan_uv_error_threshold(self, display_id,
                                    threshold=None):
        """phase17 投影 runs 分段线性近似阈值: None=不切
        (phase16 口径), 数值 >=0 时同宽连续行合并以
        uv_interp_max_error<=threshold 为界切 run (quad 与
        damage 同口径, 矩形快路误差 0 不受影响)。坏参响亮
        拒不变。"""
        disp = self._display(display_id)
        if threshold is not None and (
                not isinstance(threshold, (int, float))
                or isinstance(threshold, bool)
                or not (0 <= threshold <= 1000)):
            raise SFError(EINVAL, "plan-uv-error-threshold")
        disp.plan_uv_error_threshold = threshold
        self._decide("plan_uv_error_threshold", str(display_id))
        return {"display_id": display_id,
                "plan_uv_error_threshold": threshold}

    def set_plan_uv_max_runs(self, display_id, max_runs=None):
        """phase18 投影 runs 段数上限: None=不限 (phase17
        口径), 正整数时阈值切分后超限相邻同宽 run 按合并
        后误差最小逐次合并至上限 (宽度不连续的强制 run 不
        合并, 上限低于强制数时登记 capped=False 不冒充);
        误差/段数权衡登记入计划项 tradeoff。坏参响亮拒不变。"""
        disp = self._display(display_id)
        if max_runs is not None and (
                not isinstance(max_runs, int)
                or isinstance(max_runs, bool)
                or not (1 <= max_runs <= 100000)):
            raise SFError(EINVAL, "plan-uv-max-runs")
        disp.plan_uv_max_runs = max_runs
        self._decide("plan_uv_max_runs", str(display_id))
        return {"display_id": display_id,
                "plan_uv_max_runs": max_runs}

    def set_plan_uv_error_margin_target(self, display_id,
                                        permille=None):
        """phase22 误差余量目标: permille 0..999 时 tradeoff
        登记反推阈值 (足够上限误差/(1-target/1000), 达此
        阈值余量占阈值比恰为目标) 与目标是否已达/阈值
        差额; None=不登记反推面 (phase21 口径)。坏参
        响亮拒不变。"""
        disp = self._display(display_id)
        if permille is not None and (
                not isinstance(permille, int)
                or isinstance(permille, bool)
                or not (0 <= permille <= 999)):
            raise SFError(EINVAL, "plan-uv-error-margin-target")
        disp.plan_uv_error_margin_target_permille = permille
        self._decide("plan_uv_error_margin_target",
                     str(display_id))
        return {"display_id": display_id,
                "plan_uv_error_margin_target_permille": permille}

    def set_brightness_ramp(self, display_id, step_permille):
        """phase13 亮度渐变 ramp: step 0..1000 permille/拍,
        0=关 (有效值即时 snap 目标, phase12 口径); 开启时
        ramp 当前值锚定开启时刻目标不跳变, 其后投票/cap
        变化只改目标, vsync tick 逐拍步进。坏参响亮拒不变。"""
        disp = self._display(display_id)
        if not isinstance(step_permille, int) \
                or isinstance(step_permille, bool) \
                or not (0 <= step_permille <= 1000):
            raise SFError(EINVAL, "brightness-ramp")
        target = self._brightness_state(disp)["target_permille"]
        if (step_permille == 0
                and disp.brightness_ramp_duration_ticks == 0) \
                or (disp.brightness_ramp_step_permille == 0
                    and disp.brightness_ramp_duration_ticks == 0) \
                or disp.brightness_ramp_current_permille is None:
            disp.brightness_ramp_current_permille = target
        disp.brightness_ramp_step_permille = step_permille
        disp.brightness_ramp_preset = self._ramp_preset_name(
            disp.brightness_ramp_curve,
            disp.brightness_ramp_duration_ticks,
            step_permille)  # phase15
        disp.brightness_ramp_preset_hz = None  # phase16
        disp.brightness_ramp_preset_duration_ms_input = None
        disp.brightness_ramp_preset_rescale_on_refresh = False
        disp.brightness_ramp_preset_last_rescale_progress = None
        disp.brightness_ramp_preset_last_rescale_curve = None
        disp.brightness_ramp_preset_base_duration_ticks = \
            RAMP_PRESETS.get(disp.brightness_ramp_preset,
                             (None, 0))[1]
        self._decide("brightness_ramp", str(display_id))
        return dict(self._brightness_state(disp),
                    display_id=display_id)

    def set_brightness_ramp_curve(self, display_id, curve,
                                  duration_ticks=0):
        """phase14 ramp 曲线/时长: curve 见 RAMP_CURVES,
        duration_ticks 0..10000; >0 时段内按曲线插值逐 tick
        推进 (改目标段重基, 恰 duration 拍到达), =0 且 step
        =0 时有效值即时 snap。开启时当前值锚定目标不跳变。
        坏参响亮拒不变。"""
        disp = self._display(display_id)
        if curve not in RAMP_CURVES \
                or not isinstance(duration_ticks, int) \
                or isinstance(duration_ticks, bool) \
                or not (0 <= duration_ticks <= 10000):
            raise SFError(EINVAL, "brightness-ramp-curve")
        target = self._brightness_state(disp)["target_permille"]
        was_active = disp.brightness_ramp_step_permille > 0 \
            or disp.brightness_ramp_duration_ticks > 0
        if not was_active \
                or disp.brightness_ramp_current_permille is None \
                or (duration_ticks == 0
                    and disp.brightness_ramp_step_permille == 0):
            disp.brightness_ramp_current_permille = target
        disp.brightness_ramp_curve = curve
        disp.brightness_ramp_duration_ticks = duration_ticks
        disp.brightness_ramp_preset = self._ramp_preset_name(
            curve, duration_ticks,
            disp.brightness_ramp_step_permille)  # phase15
        disp.brightness_ramp_preset_hz = None  # phase16
        disp.brightness_ramp_preset_duration_ms_input = None
        disp.brightness_ramp_preset_rescale_on_refresh = False
        disp.brightness_ramp_preset_last_rescale_progress = None
        disp.brightness_ramp_preset_last_rescale_curve = None
        disp.brightness_ramp_preset_base_duration_ticks = \
            RAMP_PRESETS.get(disp.brightness_ramp_preset,
                             (None, 0))[1]
        disp.brightness_ramp_segment_from = None
        disp.brightness_ramp_segment_to = None
        disp.brightness_ramp_segment_elapsed = 0
        self._decide("brightness_ramp_curve", str(display_id))
        return dict(self._brightness_state(disp),
                    display_id=display_id)

    def set_hdr_tier_hysteresis(self, display_id, band_permille):
        """phase13 HDR 档切换迟滞: band 0..250 permille, 0=关
        (登记档即时随有效亮度); 开启时登记档锚定当前即时
        档, 其后升档须有效值越阈值+band、降档须落阈值-band
        以下才在 tick 边界切换, 带内 pending 登记不切换。
        坏参响亮拒不变。"""
        disp = self._display(display_id)
        if not isinstance(band_permille, int) \
                or isinstance(band_permille, bool) \
                or not (0 <= band_permille <= 250):
            raise SFError(EINVAL, "hdr-tier-hysteresis")
        if band_permille == 0 \
                or disp.hdr_tier_hysteresis_permille == 0 \
                or disp.hdr_tier_current is None:
            disp.hdr_tier_current = \
                self._brightness_state(disp)["hdr_tier_raw"]
        disp.hdr_tier_hysteresis_permille = band_permille
        self._decide("hdr_tier_hysteresis", str(display_id))
        return dict(self._brightness_state(disp),
                    display_id=display_id)

    def _brightness_tick(self, disp):
        """phase13 vsync tick 边界推进: ramp 当前值向目标步进
        一步 (off 时 tick 已 EBUSY 不调用); HDR 登记档按迟滞
        带判定切换并计数 (多档跳变一步到位)。
        phase15 先推进投票 age/衰减/过期 (age<=ttl 在场,
        有效权重<=0 衰减过期), 过期票真删计数, 本拍目标即
        按过期后仲裁; sink 硬错误整拍回滚含本面。"""
        expired = []
        for voter in list(disp.brightness_votes):
            age = disp.brightness_vote_ages.get(voter, 0) + 1
            disp.brightness_vote_ages[voter] = age
            ttl = disp.brightness_vote_ttl.get(voter)
            decay = disp.brightness_vote_decay.get(voter, 0)
            effective_weight = \
                disp.brightness_vote_weights.get(voter, 1) \
                - decay * age
            if ttl is not None and age > ttl:
                expired.append((voter, False))
            elif decay > 0 and effective_weight <= 0:
                expired.append((voter, True))
        if expired:
            for voter, by_decay in expired:
                disp.brightness_votes.pop(voter, None)
                disp.brightness_vote_weights.pop(voter, None)
                disp.brightness_vote_ages.pop(voter, None)
                disp.brightness_vote_ttl.pop(voter, None)
                disp.brightness_vote_decay.pop(voter, None)
                disp.brightness_vote_warn.pop(voter, None)
                disp.brightness_vote_warned.pop(voter, None)
                disp.brightness_vote_warn_levels.pop(voter, None)
                disp.brightness_votes_expired_total += 1
                if by_decay:
                    disp.brightness_votes_decay_expired_total += 1
            disp.brightness_last_expired_voters = sorted(
                v for v, _ in expired)
        # phase16/17 过期预警: 逐档进入提醒区
        # (expiry_in<=档阈值) 首拍计数登记, 已触发档不重计,
        # 续投重置 warned 集; 单档与 phase16 同口径。
        newly_warned = {}
        for voter in list(disp.brightness_votes):
            levels = disp.brightness_vote_warn_levels.get(voter)
            if not levels:
                continue
            expiry_in = self._vote_expiry_in(disp, voter)
            if expiry_in is None:
                continue
            fired = disp.brightness_vote_warned.setdefault(
                voter, set())
            hit = [lv for lv in levels
                   if expiry_in <= lv and lv not in fired]
            for lv in hit:
                fired.add(lv)
                disp.brightness_vote_warnings_total += 1
                disp.brightness_vote_warnings_by_level[lv] = \
                    disp.brightness_vote_warnings_by_level.get(
                        lv, 0) + 1
            if hit:
                newly_warned[voter] = hit
        if newly_warned:
            disp.brightness_last_warned_voters = sorted(
                newly_warned)
            disp.brightness_last_warned_levels = {
                k: list(v) for k, v in newly_warned.items()}
            # phase19 分组名单持久化: 本拍新触发按档分组入
            # 历史 (最近 64 条, total 全计, 过期/清票不删):
            disp.brightness_warning_group_history_total += 1
            disp.brightness_warning_group_history.append({
                "seq": disp.
                brightness_warning_group_history_total,
                "tick": disp.tick_count + 1,
                "groups": {
                    lv: sorted(v for v, levels
                               in newly_warned.items()
                               if lv in levels)
                    for lv in sorted({
                        lv for levels in newly_warned.values()
                        for lv in levels}, reverse=True)},
                "voters": sorted(newly_warned)})
            del disp.brightness_warning_group_history[:-64]
        state = self._brightness_state(disp)
        step = disp.brightness_ramp_step_permille
        duration = disp.brightness_ramp_duration_ticks
        if duration > 0 and disp.power != "off":
            # phase14 时长段曲线插值: 段 (from,to,elapsed),
            # 目标变化段重基; Fraction 精确插值四舍五入,
            # 末拍恰到达目标。steps 计推进拍数。
            current = disp.brightness_ramp_current_permille
            target = state["target_permille"]
            if current is None:
                current = target
            if disp.brightness_ramp_segment_to != target \
                    or disp.brightness_ramp_segment_from is None:
                disp.brightness_ramp_segment_from = current
                disp.brightness_ramp_segment_to = target
                disp.brightness_ramp_segment_elapsed = 0
            if disp.brightness_ramp_segment_elapsed < duration:
                disp.brightness_ramp_segment_elapsed += 1
                disp.brightness_ramp_steps += 1
                frac = Fraction(
                    disp.brightness_ramp_segment_elapsed, duration)
                shaped = self._ramp_curve_shaped(
                    disp.brightness_ramp_curve, frac)  # phase20
                value = disp.brightness_ramp_segment_from + (
                    target - disp.brightness_ramp_segment_from) \
                    * shaped
                current = int(value + Fraction(1, 2)) \
                    if value >= 0 else -int(-value
                                            + Fraction(1, 2))
                if disp.brightness_ramp_segment_elapsed \
                        >= duration:
                    current = target
            disp.brightness_ramp_current_permille = current
            state = self._brightness_state(disp)
        elif step > 0 and disp.power != "off":
            current = disp.brightness_ramp_current_permille
            if current is None:
                current = state["target_permille"]
            target = state["target_permille"]
            if current < target:
                current = min(target, current + step)
                disp.brightness_ramp_steps += 1
            elif current > target:
                current = max(target, current - step)
                disp.brightness_ramp_steps += 1
            disp.brightness_ramp_current_permille = current
            state = self._brightness_state(disp)
        band = disp.hdr_tier_hysteresis_permille
        if band <= 0:
            return
        if disp.hdr_tier_current is None:
            disp.hdr_tier_current = state["hdr_tier_raw"]
            return
        rank = {"sdr": 0, "hdr10": 1, "hdr10plus": 2}
        raw, held = state["hdr_tier_raw"], disp.hdr_tier_current
        if raw == held:
            return
        effective = state["effective_permille"]
        if rank[raw] > rank[held]:
            threshold = 500 if raw == "hdr10plus" else 250
            if effective > threshold + band:
                disp.hdr_tier_current = raw
                disp.hdr_tier_switches += 1
        else:
            threshold = 500 if held == "hdr10plus" else 250
            if effective <= threshold - band:
                disp.hdr_tier_current = raw
                disp.hdr_tier_switches += 1

    @staticmethod
    def _warn_levels(warn_before_ticks):
        """phase17 预警档归一: None->[], int->[int], 列表/
        元组去重降序。"""
        if warn_before_ticks is None:
            return []
        if isinstance(warn_before_ticks, int):
            return [warn_before_ticks]
        return sorted(set(warn_before_ticks), reverse=True)

    @classmethod
    def _warn_levels_ok(cls, warn_before_ticks):
        if warn_before_ticks is None:
            return True
        if isinstance(warn_before_ticks, int) \
                and not isinstance(warn_before_ticks, bool):
            return 0 <= warn_before_ticks <= 10000
        return isinstance(warn_before_ticks, (list, tuple)) \
            and 1 <= len(warn_before_ticks) <= 8 \
            and all(isinstance(v, int)
                    and not isinstance(v, bool)
                    and 0 <= v <= 10000
                    for v in warn_before_ticks)

    def vote_brightness(self, display_id, voter, permille,
                        weight=1, ttl_ticks=None, weight_decay=0,
                        warn_before_ticks=None):
        """phase12 亮度投票: permille 0..1000, 多投票取最小;
        phase14 weight 1..100 权重档 (最高档内取最小, 缺省
        1 口径不变); phase15 ttl_ticks None=不过期/1..10000
        tick 在场期, weight_decay 0..100/拍有效权重衰减
        (<=0 过期), 重投重置 age/ttl/decay; phase16
        warn_before_ticks None=不提醒/0..10000 单档或至多 8 档
        列表 (去重降序归一, expiry_in<=档逐档进入预警登记,
        续投重置; phase17)。doze/off 时
        请求面照登记、有效面被电源 cap 压住, 回 on 后按原
        投票恢复 (off tick 不推进 age)。坏参响亮拒不变。"""
        disp = self._display(display_id)
        if not isinstance(voter, str) or not voter \
                or not isinstance(permille, int) \
                or isinstance(permille, bool) \
                or not (0 <= permille <= 1000) \
                or not isinstance(weight, int) \
                or isinstance(weight, bool) \
                or not (1 <= weight <= 100) \
                or (ttl_ticks is not None
                    and (not isinstance(ttl_ticks, int)
                         or isinstance(ttl_ticks, bool)
                         or not (1 <= ttl_ticks <= 10000))) \
                or not isinstance(weight_decay, int) \
                or isinstance(weight_decay, bool) \
                or not (0 <= weight_decay <= 100) \
                or not self._warn_levels_ok(warn_before_ticks):
            raise SFError(EINVAL, "brightness-vote")
        disp.brightness_votes[voter] = permille
        disp.brightness_vote_weights[voter] = weight
        disp.brightness_vote_ages[voter] = 0      # phase15
        disp.brightness_vote_ttl[voter] = ttl_ticks
        disp.brightness_vote_decay[voter] = weight_decay
        levels = self._warn_levels(warn_before_ticks)
        disp.brightness_vote_warn_levels[voter] = levels
        disp.brightness_vote_warn[voter] = \
            levels[0] if levels else None  # 最大档旧口径
        disp.brightness_vote_warned[voter] = set()  # phase17
        self._decide("vote_brightness", str(display_id))
        return dict(self._brightness_state(disp),
                    display_id=display_id, voter=voter)

    def clear_brightness_vote(self, display_id, voter):
        disp = self._display(display_id)
        existed = disp.brightness_votes.pop(voter, None) is not None
        disp.brightness_vote_weights.pop(voter, None)  # phase14
        disp.brightness_vote_ages.pop(voter, None)     # phase15
        disp.brightness_vote_ttl.pop(voter, None)
        disp.brightness_vote_decay.pop(voter, None)
        disp.brightness_vote_warn.pop(voter, None)   # phase16
        disp.brightness_vote_warned.pop(voter, None)
        disp.brightness_vote_warn_levels.pop(voter, None)  # ph17
        self._decide("clear_brightness_vote", str(display_id))
        return dict(self._brightness_state(disp),
                    display_id=display_id, voter=voter,
                    existed=existed)

    def brightness_warning_history(self, display_id, voter=None,
                                   level=None, limit=None,
                                   seq_from=None, seq_to=None,
                                   cursor=None, page_size=None,
                                   snapshot_seq_max=None,
                                   snapshot_ttl_generations=None):
        """phase20 预警分组历史过滤查询/导出: voter/level
        任一或组合过滤 (条目 groups/voters 按过滤面修剪,
        深拷贝不污染), limit 1..64 取最近匹配条目; 回
        matched (limit 前匹配数)/returned/total/dropped 与
        filter 登记。坏参响亮拒, 纯查询不改状态。历史只
        保留最近 64 条, dropped 如实不冒充全量导出。
        phase21 seq 区间/分页游标: seq_from/seq_to 闭区间
        过滤 (matched 为区间+过滤后、分页前匹配数);
        page_size 1..64 时按 seq 升序取 cursor 之后
        (seq>cursor, cursor 缺省 0) 一页, page 登记
        next_cursor/has_more/remaining_after_cursor,
        末页 next_cursor=None; limit 与 page_size 同给
        响亮拒 (尾取与分页两口径不混)。phase22 快照代际:
        snapshot_seq_max 给定时只及 seq<=该值条目 (分页间
        新条目不入后续页), 回 snapshot 登记 seq_max/
        applied/generation (现行 total)/保留区间/dropped/
        excluded_after_snapshot; 缺省 seq_max=现行 total。
        phase23 快照过期判定: snapshot_ttl_generations 给定
        (0..10^9) 时 generations_behind=generation-seq_max
        超 ttl 判 expired (只登记不拒查, 条目照回); 未给
        expired=None 不冒充, stale=behind>0。"""
        disp = self._display(display_id)
        def _bad_int(v, lo, hi):
            return v is not None and (
                not isinstance(v, int) or isinstance(v, bool)
                or not (lo <= v <= hi))
        if (voter is not None
                and (not isinstance(voter, str) or not voter)) \
                or _bad_int(level, 0, 10000) \
                or _bad_int(limit, 1, 64) \
                or _bad_int(seq_from, 1, 10**9) \
                or _bad_int(seq_to, 1, 10**9) \
                or _bad_int(cursor, 0, 10**9) \
                or _bad_int(page_size, 1, 64) \
                or _bad_int(snapshot_seq_max, 0, 10**9) \
                or _bad_int(snapshot_ttl_generations, 0, 10**9) \
                or (seq_from is not None and seq_to is not None
                    and seq_from > seq_to) \
                or (limit is not None and page_size is not None):
            raise SFError(EINVAL, "brightness-warning-history")
        entries = []
        for e in disp.brightness_warning_group_history:
            if seq_from is not None and e["seq"] < seq_from:
                continue
            if seq_to is not None and e["seq"] > seq_to:
                continue
            groups = {}
            for lv, vs in e["groups"].items():
                if level is not None and lv != level:
                    continue
                kept = [v for v in vs
                        if voter is None or v == voter]
                if kept:
                    groups[lv] = kept
            if not groups:
                continue
            entries.append({
                "seq": e["seq"], "tick": e["tick"],
                "groups": groups,
                "voters": sorted({v for vs in groups.values()
                                   for v in vs})})
        # phase22 快照代际: seq 超快照条目不入本查询:
        excluded_after_snapshot = 0
        if snapshot_seq_max is not None:
            excluded_after_snapshot = sum(
                1 for e in entries
                if e["seq"] > snapshot_seq_max)
            entries = [e for e in entries
                       if e["seq"] <= snapshot_seq_max]
        matched = len(entries)
        # phase21 分页: cursor 后升序一页; 无 page_size 时
        # cursor 只作下界过滤、limit 尾取口径不变。
        after = [e for e in entries
                 if cursor is None or e["seq"] > cursor]
        if page_size is not None:
            page_entries = after[:page_size]
            has_more = len(after) > page_size
            next_cursor = (page_entries[-1]["seq"]
                           if has_more and page_entries
                           else None)
            entries = page_entries
        else:
            has_more = False
            next_cursor = None
            entries = after
            if limit is not None:
                entries = entries[-limit:]
        return {"display_id": display_id,
                "filter": {"voter": voter, "level": level,
                           "limit": limit},
                # phase21 seq 区间/分页登记:
                "page": {"seq_from": seq_from, "seq_to": seq_to,
                         "cursor": cursor,
                         "page_size": page_size,
                         "next_cursor": next_cursor,
                         "has_more": has_more,
                         "remaining_after_cursor": len(after)},
                "matched": matched, "returned": len(entries),
                "total": disp.
                brightness_warning_group_history_total,
                "dropped": disp.
                brightness_warning_group_history_total
                - len(disp.brightness_warning_group_history),
                # phase22 快照代际登记:
                "snapshot": {
                    "seq_max": (snapshot_seq_max
                                if snapshot_seq_max is not None
                                else disp.
                                brightness_warning_group_history_total),
                    "applied": snapshot_seq_max is not None,
                    "generation": disp.
                    brightness_warning_group_history_total,
                    "retained_from_seq": (
                        disp.brightness_warning_group_history[0]
                        ["seq"]
                        if disp.brightness_warning_group_history
                        else None),
                    "retained_to_seq": (
                        disp.brightness_warning_group_history[-1]
                        ["seq"]
                        if disp.brightness_warning_group_history
                        else None),
                    "dropped": disp.
                    brightness_warning_group_history_total
                    - len(disp.brightness_warning_group_history),
                    "excluded_after_snapshot":
                        excluded_after_snapshot,
                    # phase23 快照过期判定登记:
                    "generations_behind": max(
                        0, disp.
                        brightness_warning_group_history_total
                        - (snapshot_seq_max
                           if snapshot_seq_max is not None
                           else disp.
                           brightness_warning_group_history_total)),
                    "stale": (
                        snapshot_seq_max is not None
                        and disp.
                        brightness_warning_group_history_total
                        > snapshot_seq_max),
                    "ttl_generations":
                        snapshot_ttl_generations,
                    "expired": (
                        disp.
                        brightness_warning_group_history_total
                        - snapshot_seq_max
                        > snapshot_ttl_generations
                        if snapshot_seq_max is not None
                        and snapshot_ttl_generations is not None
                        else None)},
                "entries": entries}

    def set_doze_brightness_cap(self, display_id, permille):
        disp = self._display(display_id)
        if not isinstance(permille, int) \
                or isinstance(permille, bool) \
                or not (0 <= permille <= 1000):
            raise SFError(EINVAL, "doze-brightness-cap")
        disp.doze_brightness_cap_permille = permille
        self._decide("doze_brightness_cap", str(display_id))
        return dict(self._brightness_state(disp),
                    display_id=display_id)

    def add_display(self, display_id, width, height, hz=60,
                    surface_handle=None, wide_color=False, hdr=False,
                    hdr10plus=False, supported_hz=None):
        if display_id in self.displays:
            raise SFError(-17, "display-exists")  # EEXIST
        if not isinstance(display_id, int) or display_id < 0 \
                or width <= 0 or height <= 0 or hz <= 0:
            raise SFError(EINVAL, "display-geometry")
        self.displays[display_id] = Display(
            display_id, width, height, hz,
            display_id + 1 if surface_handle is None else surface_handle,
            bool(wide_color or hdr10plus), bool(hdr or hdr10plus),
            bool(hdr10plus),
            supported_hz=self._supported_hz(hz, supported_hz),
            current_hz=hz)
        self._decide("add_display", str(display_id))
        return display_id

    def remove_display(self, display_id):
        self._display(display_id)
        if display_id == 0:
            raise SFError(EINVAL, "display-primary")
        if any(l.display_id == display_id
               for l in self.layers.values()):
            raise SFError(EBUSY, "display-in-use")
        del self.displays[display_id]  # 真删, 同 id 可重建
        self._decide("remove_display", str(display_id))
        return display_id

    def list_displays(self):
        return sorted(self.displays)

    def display_state(self, display_id):
        d = self._display(display_id)
        return {"id": d.display_id, "width": d.width,
                "height": d.height, "hz": d.hz,
                "period_ns": d.period_ns,
                "surface_handle": d.surface_handle,
                "wide_color": d.wide_color, "hdr": d.hdr,
                "hdr10plus": d.hdr10plus,
                "power": d.power, "last_tick_ns": d.last_tick_ns,
                "first_frame_ns": d.first_frame_ns,
                "supported_hz": list(d.supported_hz or (d.hz,)),
                "current_hz": d.current_hz or d.hz,
                "refresh_votes": dict(d.refresh_votes),
                "refresh_vote_policies": {
                    k: dict(v) for k, v
                    in d.refresh_vote_policies.items()},
                "refresh_arbitration": dict(
                    d.refresh_arbitration) if
                d.refresh_arbitration else {
                    "current_hz": d.current_hz or d.hz,
                    "target_hz": d.current_hz or d.hz,
                    "pending_hz": None,
                    "pending_ticks_remaining": 0,
                    "pending_reason": None,
                    "pending_blocked_by_conflict": False,
                    "pending_frozen": False,
                    "pending_frozen_reason": None,
                    "power": d.power,
                    "hard_violated": False,
                    "conflict": False,
                    "candidates": list(d.supported_hz or (d.hz,)),
                    "desired_hz": None},
                "refresh_hysteresis": {
                    "hold_ticks": d.refresh_hold_ticks,
                    "min_dwell_ticks": d.refresh_min_dwell_ticks},
                "brightness": self._brightness_state(d),
                "plan_row_mode": d.plan_row_mode,  # phase15
                "plan_uv_error_threshold":
                    d.plan_uv_error_threshold,  # phase17
                "plan_uv_max_runs": d.plan_uv_max_runs,  # ph18
                "plan_uv_error_margin_target_permille":
                    d.plan_uv_error_margin_target_permille,  # ph22
                "refresh_switches": d.refresh_switches,
                "refresh_flaps_suppressed":
                    d.refresh_flaps_suppressed,
                "layers": sum(1 for l in self.layers.values()
                              if l.display_id == display_id)}

    # ---- phase7/8 refresh rate 投票仲裁 ----
    @staticmethod
    def _validate_refresh_vote(disp, hz, policy="default",
                               min_hz=None, max_hz=None,
                               seamless=False, strict_supported=True):
        """phase8 投票策略校验: fixed 须为支持档、range 区间须含
        支持档 (strict_supported 时, 直接投票面); 移显示后旧票
        不再满足时不拒迁移, 由仲裁登记冲突回落。"""
        if not isinstance(hz, int) or isinstance(hz, bool) \
                or not (1 <= hz <= 480) \
                or policy not in REFRESH_POLICIES \
                or not isinstance(seamless, bool):
            raise SFError(EINVAL, "refresh-vote")
        if policy == "range":
            if not isinstance(min_hz, int) \
                    or isinstance(min_hz, bool) \
                    or not isinstance(max_hz, int) \
                    or isinstance(max_hz, bool) \
                    or not (1 <= min_hz <= hz <= max_hz <= 480):
                raise SFError(EINVAL, "refresh-vote-range")
            if strict_supported and not any(
                    min_hz <= h <= max_hz
                    for h in (disp.supported_hz or (disp.hz,))):
                raise SFError(EINVAL, "refresh-vote-range-empty")
        elif min_hz is not None or max_hz is not None:
            raise SFError(EINVAL, "refresh-vote-range-fields")
        elif policy == "fixed" and strict_supported \
                and hz not in (disp.supported_hz or (disp.hz,)):
            raise SFError(EINVAL, "refresh-vote-fixed-unsupported")
        return {"policy": policy,
                "min_hz": min_hz if policy == "range" else None,
                "max_hz": max_hz if policy == "range" else None,
                "seamless": seamless}

    def _arbitrate_refresh(self, disp):
        """phase8 策略仲裁 + phase9 切换时序/迟滞: fixed/range/
        seamless 硬约束筛候选得 target (候选内取 >= 最高期望最小
        档, 无共同候选登记 conflict 回落最近档)。迟滞默认关时
        target 即时落 current (phase8 口径); 开启后 target 先
        pending, 稳定 hold_ticks 拍且距上次切换满 min_dwell_ticks
        拍才在 vsync tick 边界落 current, pending 期间目标回落
        现行档或改档计 flap 抑制不切换。phase10: 现行档违反
        fixed/range 硬约束时 pending_reason=hard-constraint,
        绕 hold/dwell 下一拍边界落; 冲突 (无共同候选) 时回落档
        不满足任何硬约束, 不向其 pending 切换 (pending 真取消,
        pending_blocked_by_conflict 登记, 每冲突段计一次
        refresh_conflict_blocked), 冲突解除后重新满程 hold 不续
        旧倒计时。迟滞关时冲突回落即时落 (phase8 口径不变)。
        phase11 电源交互: power=off 全部 pending 冻结 (tick 本就
        EBUSY 零推进, hold 不消费); power=doze 普通 pending
        冻结不消费 hold, fixed/range 硬约束 pending 不冻结、
        doze tick 边界落; 迟滞关时 off/doze 投票亦不即时落,
        回 on 时电源边界即时落。冲突 blocked 不算冻结。
        只改刷新率/周期登记, 非真面板模式切换。"""
        supported = disp.supported_hz or (disp.hz,)
        if not disp.refresh_votes:
            target, conflict, hard, desired = disp.hz, False, \
                list(supported), None
        else:
            desired = max(disp.refresh_votes.values())
            hard = []
            for cand in supported:
                ok = True
                for voter, hz in disp.refresh_votes.items():
                    pol = disp.refresh_vote_policies.get(voter) or {
                        "policy": "default", "min_hz": None,
                        "max_hz": None, "seamless": False}
                    if pol["policy"] == "fixed" and cand != hz:
                        ok = False
                    elif pol["policy"] == "range" and not (
                            pol["min_hz"] <= cand <= pol["max_hz"]):
                        ok = False
                    if pol["seamless"] and cand % hz and hz % cand:
                        ok = False
                    if not ok:
                        break
                if ok:
                    hard.append(cand)
            if hard:
                target = next((h for h in hard if h >= desired),
                              hard[-1])
                conflict = False
            else:
                fixed = [hz for voter, hz
                         in disp.refresh_votes.items()
                         if (disp.refresh_vote_policies.get(voter)
                             or {}).get("policy") == "fixed"]
                want = max(fixed) if fixed else desired
                target = min(supported,
                             key=lambda h: (abs(h - want), -h))
                conflict = True
        # phase10: fixed/range 硬约束被现行档违反 (seamless 单独
        # 不绕迟滞, 其切换时序正是迟滞对象)
        hard_violated = bool(
            disp.refresh_votes and hard
            and disp.current_hz not in hard and any(
                (disp.refresh_vote_policies.get(v) or {}).get(
                    "policy") in ("fixed", "range")
                for v in disp.refresh_votes))
        if not disp.refresh_hold_ticks \
                and not disp.refresh_min_dwell_ticks \
                and disp.power == "on":
            if target != disp.current_hz:
                disp.refresh_switches += 1
                disp.refresh_last_switch_tick = disp.tick_count
                self._rescale_ramp_preset(
                    disp, disp.current_hz, target)  # phase18
            disp.current_hz = target
            disp.refresh_pending_hz = None
            disp.refresh_pending_remaining = 0
            disp.refresh_pending_reason = None
            disp.refresh_pending_blocked_by_conflict = False
        elif conflict:
            # 回落档不满足硬约束: 不 pending 向其切换, 现行档
            # 保持; 已有 pending 真取消, 冲突段只计一次 blocked
            if target != disp.current_hz and not \
                    disp.refresh_pending_blocked_by_conflict:
                disp.refresh_conflict_blocked += 1
            disp.refresh_pending_blocked_by_conflict = \
                target != disp.current_hz
            disp.refresh_pending_hz = None
            disp.refresh_pending_remaining = 0
            disp.refresh_pending_reason = None
        elif target == disp.current_hz:
            if disp.refresh_pending_hz is not None:
                disp.refresh_flaps_suppressed += 1
            disp.refresh_pending_hz = None
            disp.refresh_pending_remaining = 0
            disp.refresh_pending_reason = None
            disp.refresh_pending_blocked_by_conflict = False
        elif hard_violated:
            disp.refresh_pending_hz = target
            disp.refresh_pending_remaining = 0
            disp.refresh_pending_reason = "hard-constraint"
            disp.refresh_pending_blocked_by_conflict = False
        elif disp.refresh_pending_hz != target:
            if disp.refresh_pending_hz is not None:
                disp.refresh_flaps_suppressed += 1
            disp.refresh_pending_hz = target
            disp.refresh_pending_remaining = disp.refresh_hold_ticks
            disp.refresh_pending_reason = "hysteresis"
            disp.refresh_pending_blocked_by_conflict = False
        elif disp.refresh_pending_reason == "hard-constraint":
            # 同目标但硬约束已解除: 重新满程 hold, 不借旧绕行
            disp.refresh_pending_remaining = disp.refresh_hold_ticks
            disp.refresh_pending_reason = "hysteresis"
            disp.refresh_pending_blocked_by_conflict = False
        else:
            disp.refresh_pending_blocked_by_conflict = False
        frozen_reason = None
        if disp.refresh_pending_hz is not None:
            if disp.power == "off":
                frozen_reason = "power-off"
            elif disp.power == "doze" and \
                    disp.refresh_pending_reason != "hard-constraint":
                frozen_reason = "doze"
        disp.refresh_arbitration = {
            "current_hz": disp.current_hz, "target_hz": target,
            "pending_hz": disp.refresh_pending_hz,
            "pending_ticks_remaining":
                disp.refresh_pending_remaining,
            "pending_reason": disp.refresh_pending_reason,
            "pending_blocked_by_conflict":
                disp.refresh_pending_blocked_by_conflict,
            "pending_frozen": frozen_reason is not None,
            "pending_frozen_reason": frozen_reason,
            "power": disp.power,
            "hard_violated": hard_violated,
            "conflict": conflict, "candidates": hard,
            "desired_hz": desired}
        if disp.display_id == 0:
            self.period_ns = disp.period_ns
        return disp.current_hz

    def set_refresh_hysteresis(self, display_id, hold_ticks=0,
                               min_dwell_ticks=0):
        """phase9 迟滞配置: hold/min_dwell 为非负整数拍数 (0=关,
        即时仲裁); 关迟滞时已有 pending 立即落 current。坏参
        响亮拒且配置不变。"""
        disp = self._display(display_id)
        for v in (hold_ticks, min_dwell_ticks):
            if not isinstance(v, int) or isinstance(v, bool) \
                    or not (0 <= v <= 600):
                raise SFError(EINVAL, "refresh-hysteresis")
        disp.refresh_hold_ticks = hold_ticks
        disp.refresh_min_dwell_ticks = min_dwell_ticks
        self._decide("refresh_hysteresis", str(display_id))
        self._arbitrate_refresh(disp)
        return {"display_id": display_id,
                "hold_ticks": hold_ticks,
                "min_dwell_ticks": min_dwell_ticks,
                "current_hz": disp.current_hz,
                "arbitration": dict(disp.refresh_arbitration)}

    def _refresh_tick(self, disp):
        """vsync tick 边界推进 pending 切换: hold 倒计时, 到期且
        dwell 满才落 current (周期随之更新)。phase11: doze 中
        普通 pending 冻结不消费 hold (硬约束 pending 照落);
        off 时 vsync_tick 已 EBUSY 零推进, 本面不被调用。"""
        if disp.refresh_pending_hz is None:
            return
        if disp.power == "doze" and \
                disp.refresh_pending_reason != "hard-constraint":
            return
        if disp.refresh_pending_remaining > 0:
            disp.refresh_pending_remaining -= 1
        # phase10 hard-constraint pending 绕 dwell, 本拍边界落
        dwell_ok = disp.refresh_pending_reason == "hard-constraint" \
            or disp.refresh_last_switch_tick is None or \
            disp.tick_count - disp.refresh_last_switch_tick \
            >= disp.refresh_min_dwell_ticks
        if disp.refresh_pending_remaining == 0 and dwell_ok:
            self._rescale_ramp_preset(
                disp, disp.current_hz,
                disp.refresh_pending_hz)  # phase18
            disp.current_hz = disp.refresh_pending_hz
            disp.refresh_pending_hz = None
            disp.refresh_pending_reason = None
            disp.refresh_switches += 1
            disp.refresh_last_switch_tick = disp.tick_count
            if disp.display_id == 0:
                self.period_ns = disp.period_ns
        if disp.refresh_arbitration:
            disp.refresh_arbitration["current_hz"] = disp.current_hz
            disp.refresh_arbitration["pending_hz"] = \
                disp.refresh_pending_hz
            disp.refresh_arbitration["pending_ticks_remaining"] = \
                disp.refresh_pending_remaining
            disp.refresh_arbitration["pending_reason"] = \
                disp.refresh_pending_reason
            disp.refresh_arbitration["pending_frozen"] = False
            disp.refresh_arbitration["pending_frozen_reason"] = None
            disp.refresh_arbitration["power"] = disp.power

    def vote_refresh_rate(self, display_id, voter, hz,
                          policy="default", min_hz=None, max_hz=None,
                          seamless=False):
        disp = self._display(display_id)
        if not isinstance(voter, str) or not voter:
            raise SFError(EINVAL, "refresh-vote")
        spec = self._validate_refresh_vote(
            disp, hz, policy, min_hz, max_hz, seamless)
        disp.refresh_votes[voter] = hz
        disp.refresh_vote_policies[voter] = spec
        self._decide("vote_refresh_rate", str(display_id))
        return {"display_id": display_id, "voter": voter, "hz": hz,
                "policy": dict(spec),
                "current_hz": self._arbitrate_refresh(disp),
                "arbitration": dict(disp.refresh_arbitration),
                "period_ns": disp.period_ns}

    def clear_refresh_vote(self, display_id, voter):
        disp = self._display(display_id)
        existed = disp.refresh_votes.pop(voter, None) is not None
        disp.refresh_vote_policies.pop(voter, None)
        self._decide("clear_refresh_vote", str(display_id))
        return {"display_id": display_id, "voter": voter,
                "existed": existed,
                "current_hz": self._arbitrate_refresh(disp),
                "arbitration": dict(disp.refresh_arbitration),
                "period_ns": disp.period_ns}

    def set_layer_frame_rate(self, layer_id, hz, policy="default",
                             min_hz=None, max_hz=None,
                             seamless=False):
        """本层投票 (voter=layer:<id>); hz=None 真删投票与策略。"""
        layer = self._layer(layer_id)
        voter = "layer:%d" % layer_id
        if hz is None:
            layer.frame_rate_vote = None
            layer.frame_rate_policy = None
            return self.clear_refresh_vote(layer.display_id, voter)
        result = self.vote_refresh_rate(
            layer.display_id, voter, hz, policy, min_hz, max_hz,
            seamless)
        layer.frame_rate_vote = hz
        layer.frame_rate_policy = dict(result["policy"])
        return result

    @staticmethod
    def _validate_hdr(value):
        if value is None:
            return None
        if not isinstance(value, dict) or not value \
                or set(value) - set(HDR_KEYS):
            raise SFError(EINVAL, "hdr-metadata")
        for v in value.values():
            if not isinstance(v, (int, float)) or isinstance(v, bool) \
                    or v < 0:
                raise SFError(EINVAL, "hdr-metadata")
        if value.get("max_cll") and value.get("max_fall", 0) \
                > value["max_cll"]:
            raise SFError(EINVAL, "hdr-fall-gt-cll")
        return dict(value)

    @staticmethod
    def _num(value, lo, hi):
        return isinstance(value, (int, float)) \
            and not isinstance(value, bool) and lo <= value <= hi

    @classmethod
    def _validate_hdr10plus(cls, value):
        """phase5 HDR10+ 动态元数据模型校验 (nits 口径): 必填
        targeted_max_luminance (1..10000) 与 max_scl 三分量
        (各 0..10000); 可选 average_maxrgb 0..10000、
        distribution_maxrgb [[百分位 0..100 严格升序, 值
        0..10000], ...]、fraction_bright_pixels 0..1。未知键/
        越界/bool 冒充数值响亮拒, None 清除。"""
        if value is None:
            return None
        if not isinstance(value, dict) \
                or set(value) - set(HDR10PLUS_KEYS) \
                or "targeted_max_luminance" not in value \
                or "max_scl" not in value:
            raise SFError(EINVAL, "hdr10plus-metadata")
        if not cls._num(value["targeted_max_luminance"], 1, 10000):
            raise SFError(EINVAL, "hdr10plus-targeted")
        scl = value["max_scl"]
        if not isinstance(scl, (list, tuple)) or len(scl) != 3 \
                or any(not cls._num(v, 0, 10000) for v in scl):
            raise SFError(EINVAL, "hdr10plus-max-scl")
        out = {"targeted_max_luminance":
               value["targeted_max_luminance"],
               "max_scl": list(scl)}
        if "average_maxrgb" in value:
            if not cls._num(value["average_maxrgb"], 0, 10000):
                raise SFError(EINVAL, "hdr10plus-average")
            out["average_maxrgb"] = value["average_maxrgb"]
        if "distribution_maxrgb" in value:
            dist = value["distribution_maxrgb"]
            if not isinstance(dist, (list, tuple)) or not dist:
                raise SFError(EINVAL, "hdr10plus-distribution")
            rows, prev = [], -1
            for row in dist:
                if not isinstance(row, (list, tuple)) \
                        or len(row) != 2 \
                        or not cls._num(row[0], 0, 100) \
                        or not cls._num(row[1], 0, 10000) \
                        or row[0] <= prev:
                    raise SFError(EINVAL, "hdr10plus-distribution")
                prev = row[0]
                rows.append([row[0], row[1]])
            out["distribution_maxrgb"] = rows
        if "fraction_bright_pixels" in value:
            if not cls._num(value["fraction_bright_pixels"], 0, 1):
                raise SFError(EINVAL, "hdr10plus-fraction")
            out["fraction_bright_pixels"] = \
                value["fraction_bright_pixels"]
        return out

    @staticmethod
    def _resolve_color(color_space, dataspace):
        """phase5 color_space/dataspace 一致解析: 任一缺省由另一
        推导 (dataspace standard / color 缺省 SDR dataspace),
        双给标准不符响亮拒。-> (color_space, dataspace)"""
        if dataspace is not None and dataspace not in DATASPACES:
            raise SFError(EINVAL, "dataspace")
        if color_space is not None \
                and color_space not in COLOR_SPACES:
            raise SFError(EINVAL, "color-space")
        if dataspace is not None:
            standard = DATASPACES[dataspace][0]
            if color_space is not None and color_space != standard:
                raise SFError(EINVAL, "dataspace-color-mismatch")
            return standard, dataspace
        color_space = color_space or "srgb"
        return color_space, DEFAULT_DATASPACE[color_space]

    # ---- phase3 fence 面 ----
    def _new_fence(self, kind, layer_id=None, frame_no=0,
                   signal_time_ns=None, sources=()):
        fence = Fence(self._next_fence_id, kind, layer_id, frame_no,
                      signal_time_ns, 0, tuple(sources))
        self.fences[fence.fence_id] = fence
        self._next_fence_id += 1
        return fence.fence_id

    def create_fence(self, kind="acquire", signal_time_ns=None):
        if kind not in ("acquire",):
            raise SFError(EINVAL, "fence-kind")
        if signal_time_ns is not None and signal_time_ns < 0:
            raise SFError(EINVAL, "fence-time")
        return self._new_fence(kind, signal_time_ns=signal_time_ns)

    def _fence(self, fence_id):
        fence = self.fences.get(fence_id)
        if fence is None:
            raise SFError(ENOENT, "fence")
        return fence

    def _fence_eval(self, fence, now_ns):
        """-> (status, signal_time_ns, error); status 为
        signaled/pending/error, 以 now_ns 为观察时刻。"""
        if fence.sources:
            evals = [self._fence_eval(self.fences[i], now_ns)
                     for i in fence.sources]
            for status, _t, err in evals:
                if status == "error":
                    return ("error", None, err)
            if all(e[0] == "signaled" for e in evals):
                return ("signaled", max(e[1] for e in evals), 0)
            return ("pending", None, 0)
        if fence.error:
            return ("error", fence.signal_time_ns, fence.error)
        if fence.signal_time_ns is not None \
                and fence.signal_time_ns <= now_ns:
            return ("signaled", fence.signal_time_ns, 0)
        return ("pending", None, 0)

    def fence_state(self, fence_id, now_ns=None):
        fence = self._fence(fence_id)
        now = self._now_ns() if now_ns is None else now_ns
        status, sig_t, err = self._fence_eval(fence, now)
        return {"id": fence.fence_id, "kind": fence.kind,
                "layer_id": fence.layer_id,
                "frame_no": fence.frame_no, "status": status,
                "signal_time_ns": sig_t, "error": err,
                "sources": list(fence.sources)}

    def signal_fence(self, fence_id, now_ns=None):
        fence = self._fence(fence_id)
        if fence.sources:
            raise SFError(EINVAL, "fence-merged-signal")
        if fence.error:
            raise SFError(EINVAL, "fence-errored")
        now = self._now_ns() if now_ns is None else now_ns
        if fence.signal_time_ns is None:
            fence.signal_time_ns = now
        return self.fence_state(fence_id, now)

    def error_fence(self, fence_id, errno=-5, now_ns=None):
        fence = self._fence(fence_id)
        if fence.sources or not errno:
            raise SFError(EINVAL, "fence-error")
        now = self._now_ns() if now_ns is None else now_ns
        if fence.signal_time_ns is not None \
                and fence.signal_time_ns <= now and not fence.error:
            raise SFError(EINVAL, "fence-already-signaled")
        fence.error = errno
        fence.signal_time_ns = now
        return self.fence_state(fence_id, now)

    def merge_fences(self, fence_ids):
        if not fence_ids:
            raise SFError(EINVAL, "fence-merge-empty")
        kinds = set()
        for fid in fence_ids:
            fence = self._fence(fid)
            kinds.add("acquire" if fence.kind in ("acquire", "merged")
                      else fence.kind)
        if len(kinds) != 1:
            raise SFError(EINVAL, "fence-merge-kind")
        return self._new_fence("merged", sources=tuple(fence_ids))

    def wait_fence(self, fence_id, now_ns, timeout_ns):
        """虚拟 wait: 不推进时钟, 只判 timeout 内是否 signal。"""
        if timeout_ns < 0:
            raise SFError(EINVAL, "fence-timeout")
        fence = self._fence(fence_id)
        status, sig_t, err = self._fence_eval(
            fence, now_ns + timeout_ns)
        if status == "signaled":
            return {"status": "signaled", "signal_time_ns": sig_t,
                    "waited_ns": max(0, sig_t - now_ns)}
        if status == "error":
            return {"status": "error", "error": err,
                    "waited_ns": 0}
        return {"status": "timeout", "waited_ns": timeout_ns}

    def _release_fence(self, layer_id, frame_no, signal_time_ns,
                       out):
        fid = self._new_fence("release", layer_id, frame_no,
                              signal_time_ns)
        self.release_fence_log.append((layer_id, frame_no, fid))
        out.append({"layer_id": layer_id, "frame_no": frame_no,
                    "fence_id": fid,
                    "signal_time_ns": signal_time_ns})
        return fid

    # ---- layer 生命周期 (写/读/删/重建保留) ----
    def create_layer(self, name, z=0, frame=None, max_buffer_count=3,
                     parent_id=None, display_id=0,
                     color_space=None, hdr_metadata=None,
                     dataspace=None, hdr10plus_metadata=None):
        if not name:
            raise SFError(EINVAL, "layer-name")
        if any(l.name == name for l in self.layers.values()):
            raise SFError(-17, "layer-exists")  # EEXIST
        disp = self._display(display_id)
        color_space, dataspace = self._resolve_color(
            color_space, dataspace)
        hdr_metadata = self._validate_hdr(hdr_metadata)
        hdr10plus_metadata = self._validate_hdr10plus(
            hdr10plus_metadata)
        if hdr10plus_metadata is not None \
                and DATASPACES[dataspace][3] != "pq":
            raise SFError(EINVAL, "hdr10plus-needs-pq")
        if parent_id is not None:
            parent = self._layer(parent_id)
            if parent.display_id != display_id:
                raise SFError(EINVAL, "child-display-mismatch")
            if self._depth(parent) + 1 > MAX_DEPTH:
                raise SFError(EINVAL, "layer-depth")
        layer = Layer(self._next_id, name, z=z,
                      frame=frame or (0, 0, disp.width, disp.height),
                      parent_id=parent_id, display_id=display_id,
                      color_space=color_space,
                      hdr_metadata=hdr_metadata,
                      dataspace=dataspace,
                      hdr10plus_metadata=hdr10plus_metadata)
        layer.queue = BufferQueue(self.clock,
                                  max_buffer_count=max_buffer_count)
        self.layers[layer.layer_id] = layer
        self._next_id += 1
        self._decide("create", name)
        return layer.layer_id

    def _layer(self, layer_id):
        layer = self.layers.get(layer_id)
        if layer is None:
            raise SFError(ENOENT, "layer")
        return layer

    # ---- phase2 layer 树 ----
    def _ancestors(self, layer):
        out, seen, cur = [], set(), layer.parent_id
        while cur is not None and cur in self.layers \
                and cur not in seen:
            seen.add(cur)
            out.append(self.layers[cur])
            cur = self.layers[cur].parent_id
        return out

    def _depth(self, layer):
        return len(self._ancestors(layer))

    def _children(self, layer_id):
        return [l for l in self.layers.values()
                if l.parent_id == layer_id]

    def _validate_tree(self, parent_map, relative_map):
        """parent_map/relative_map: id->parent_id / id->(to,rz)|None
        全图校验: 父存在、无环、深度、相对目标为父或兄弟。"""
        for lid, pid in parent_map.items():
            if pid is not None and pid not in parent_map:
                raise SFError(ENOENT, "parent")
            seen, cur, depth = {lid}, pid, 0
            while cur is not None:
                if cur in seen:
                    raise SFError(EINVAL, "layer-cycle")
                seen.add(cur)
                depth += 1
                if depth > MAX_DEPTH:
                    raise SFError(EINVAL, "layer-depth")
                cur = parent_map[cur]
        for lid, rel in relative_map.items():
            if rel is None:
                continue
            to, rz = rel
            if to == lid or to not in parent_map \
                    or not isinstance(rz, int):
                raise SFError(EINVAL, "relative-z")
            if to != parent_map[lid] \
                    and parent_map[to] != parent_map[lid]:
                raise SFError(EINVAL, "relative-not-sibling")

    def _tree_maps(self):
        return ({l.layer_id: l.parent_id
                 for l in self.layers.values()},
                {l.layer_id: ((l.relative_to, l.relative_z)
                              if l.relative_to is not None else None)
                 for l in self.layers.values()})

    def reparent(self, layer_id, parent_id):
        layer = self._layer(layer_id)
        if parent_id is not None:
            self._layer(parent_id)
        pmap, rmap = self._tree_maps()
        pmap[layer_id] = parent_id
        # 换父后相对目标不再是父/兄弟则清相对, 不留悬空引用
        if rmap[layer_id] is not None:
            to = rmap[layer_id][0]
            if to != parent_id and pmap.get(to) != parent_id:
                rmap[layer_id] = None
        self._validate_tree(pmap, rmap)
        layer.parent_id = parent_id
        if rmap[layer_id] is None:
            layer.relative_to, layer.relative_z = None, 0
        self._decide("reparent", layer.name)
        return layer_id

    def set_relative_z(self, layer_id, relative_to, relative_z=0):
        layer = self._layer(layer_id)
        pmap, rmap = self._tree_maps()
        rmap[layer_id] = (None if relative_to is None
                          else (relative_to, relative_z))
        self._validate_tree(pmap, rmap)
        layer.relative_to = relative_to
        layer.relative_z = relative_z if relative_to is not None else 0
        self._decide("relative_z", layer.name)
        return layer_id

    def delete_layer(self, layer_id):
        layer = self._layer(layer_id)
        if layer.current_slot is not None:
            layer.queue.release(layer.current_slot)
            self.release_log.append(
                (layer_id, layer.current_frame, self._now_ns()))
            self._release_fence(layer_id, layer.current_frame,
                                self._now_ns(), [])
        layer.queue.abandon()
        # phase2: 子层提升到被删层父级 (不连带删), 指向被删层的
        # 相对 z 清除, 不留悬空引用
        for child in self._children(layer_id):
            child.parent_id = layer.parent_id
            if child.relative_to == layer_id:
                child.relative_to, child.relative_z = None, 0
        for other in self.layers.values():
            if other.relative_to == layer_id:
                other.relative_to, other.relative_z = None, 0
        # phase7/8: 删层连带真删本层刷新率投票/策略并重新仲裁
        disp = self.displays.get(layer.display_id)
        if disp is not None:
            disp.refresh_vote_policies.pop(
                "layer:%d" % layer_id, None)
            if disp.refresh_votes.pop(
                    "layer:%d" % layer_id, None) is not None:
                self._arbitrate_refresh(disp)
        del self.layers[layer_id]   # 真删, 同名可重建新 id
        self._decide("delete", layer.name)
        return layer_id

    def set_userdata(self, layer_id, key, value):
        self._layer(layer_id).userdata[key] = value

    def get_userdata(self, layer_id, key):
        return self._layer(layer_id).userdata.get(key)

    def delete_userdata(self, layer_id, key):
        self._layer(layer_id).userdata.pop(key, None)

    def layer_state(self, layer_id):
        l = self._layer(layer_id)
        return {"id": l.layer_id, "name": l.name, "z": l.z,
                "alpha_permille": l.alpha_permille,
                "visible": l.visible, "frame": l.frame,
                "crop": l.crop, "transform": l.transform,
                "pending": len(l.pending),
                "current_frame": l.current_frame,
                "dropped": l.dropped,
                "parent_id": l.parent_id,
                "relative_to": l.relative_to,
                "relative_z": l.relative_z,
                "depth": self._depth(l),
                "current_fence_id": l.current_fence_id,
                "display_id": l.display_id,
                "color_space": l.color_space,
                "hdr_metadata": (dict(l.hdr_metadata)
                                 if l.hdr_metadata else None),
                "dataspace": l.dataspace,
                "hdr10plus_metadata": (
                    self._validate_hdr10plus(l.hdr10plus_metadata)
                    if l.hdr10plus_metadata else None),
                "frame_rate_vote": l.frame_rate_vote,
                "frame_rate_policy": (
                    dict(l.frame_rate_policy)
                    if l.frame_rate_policy else None),
                "producer_connected": l.producer_connected,
                "producer_api": l.producer_api,
                "producer_dequeued": sorted(l.producer_dequeued),
                "producer_default_buffer":
                    self._producer_default_buffer(l),
                "producer_allocations": {
                    str(k): dict(v) for k, v
                    in l.producer_allocations.items()},
                "producer_reallocations": l.producer_reallocations,
                "producer_buffers_released_listener":
                    l.producer_buffers_released_listener,
                "producer_unread_buffers_released":
                    len(l.producer_buffers_released_events),
                "consumer_connected": l.consumer_connected,
                "consumer_name": l.consumer_name,
                "consumer_acquired": sorted(l.consumer_acquired),
                "consumer_detached": sorted(l.consumer_detached),
                "consumer_max_acquired":
                    l.consumer_max_acquired
                    or l.queue.max_buffer_count,
                "scale_permille": l.scale_permille,
                "translation": l.translation,
                "perspective": l.perspective,
                "consumer_listener": l.consumer_listener,
                "consumer_unread_frame_available":
                    len(l.consumer_events),
                "consumer_buffers_released_listener":
                    l.consumer_buffers_released_listener,
                "consumer_unread_buffers_released":
                    len(l.consumer_buffers_released_events),
                "consumer_sideband_stream": (
                    dict(l.consumer_sideband_stream)
                    if l.consumer_sideband_stream else None),
                "consumer_sideband_timing":
                    self._sideband_timing(l),
                "consumer_abandoned": l.consumer_abandoned,
                "consumer_abandoned_frames":
                    l.consumer_abandoned_frames,
                "children": [c.layer_id
                             for c in self._children(l.layer_id)]}

    # ---- transaction 原子 apply ----
    def apply_transaction(self, ops):
        """ops: [(layer_id, field, value)]; 全校验后才提交, 坏 op
        整批拒绝不改状态 (同 SF transaction 原子语义)。"""
        staged = []
        for layer_id, fname, value in ops:
            layer = self._layer(layer_id)
            if fname == "z":
                if not isinstance(value, int):
                    raise SFError(EINVAL, "z")
            elif fname == "alpha_permille":
                if not (0 <= value <= 1000):
                    raise SFError(EINVAL, "alpha")
            elif fname == "visible":
                value = bool(value)
            elif fname in ("frame", "crop"):
                if len(value) != 4 or value[2] < 0 or value[3] < 0:
                    raise SFError(EINVAL, fname)
                value = tuple(value)
            elif fname == "transform":
                if value not in TRANSFORMS:
                    raise SFError(EINVAL, "transform")
            elif fname == "scale":
                # phase9 本层缩放 permille 双轴, 1..8000
                if not isinstance(value, (list, tuple)) \
                        or len(value) != 2 or any(
                            not isinstance(v, int)
                            or isinstance(v, bool)
                            or not (1 <= v <= 8000) for v in value):
                    raise SFError(EINVAL, "scale")
                value = tuple(value)
            elif fname == "translation":
                if not isinstance(value, (list, tuple)) \
                        or len(value) != 2 or any(
                            not isinstance(v, int)
                            or isinstance(v, bool) for v in value):
                    raise SFError(EINVAL, "translation")
                value = tuple(value)
            elif fname == "perspective":
                # phase10 投影 permille/1000px 双轴, -2000..2000
                if not isinstance(value, (list, tuple)) \
                        or len(value) != 2 or any(
                            not isinstance(v, int)
                            or isinstance(v, bool)
                            or not (-2000 <= v <= 2000)
                            for v in value):
                    raise SFError(EINVAL, "perspective")
                value = tuple(value)
            elif fname == "parent":
                if value is not None:
                    self._layer(value)
            elif fname == "display":
                self._display(value)
            elif fname == "color_space":
                if value not in COLOR_SPACES:
                    raise SFError(EINVAL, "color-space")
            elif fname == "hdr_metadata":
                value = self._validate_hdr(value)
            elif fname == "dataspace":
                if value not in DATASPACES:
                    raise SFError(EINVAL, "dataspace")
            elif fname == "hdr10plus_metadata":
                value = self._validate_hdr10plus(value)
            elif fname == "relative":
                if value is not None:
                    if len(value) != 2:
                        raise SFError(EINVAL, "relative")
                    value = tuple(value)
            elif fname == "frame_rate_hz":
                # phase7 int/None 形不变; phase8 dict 策略形
                # {hz,policy,min_hz,max_hz,seamless}, 未知键响亮拒。
                # 归一为 (hz, spec) 或 None, spec 对终态显示校验
                # 在整批模拟面 (同批移显示按终态判)。
                if value is None:
                    pass
                elif isinstance(value, dict):
                    if set(value) - {"hz", "policy", "min_hz",
                                     "max_hz", "seamless"} \
                            or "hz" not in value:
                        raise SFError(EINVAL, "frame-rate-hz")
                    value = (value["hz"], {
                        "policy": value.get("policy", "default"),
                        "min_hz": value.get("min_hz"),
                        "max_hz": value.get("max_hz"),
                        "seamless": value.get("seamless", False)})
                elif isinstance(value, int) \
                        and not isinstance(value, bool):
                    value = (value, {"policy": "default",
                                     "min_hz": None, "max_hz": None,
                                     "seamless": False})
                else:
                    raise SFError(EINVAL, "frame-rate-hz")
            else:
                raise SFError(EINVAL, "txn-field:" + fname)
            staged.append((layer, fname, value))
        # phase2: 树字段整批模拟校验 (环/深度/相对目标), 坏批零提交
        pmap, rmap = self._tree_maps()
        for layer, fname, value in staged:
            if fname == "parent":
                pmap[layer.layer_id] = value
                if rmap[layer.layer_id] is not None:
                    to = rmap[layer.layer_id][0]
                    if to != value and pmap.get(to) != value:
                        rmap[layer.layer_id] = None
            elif fname == "relative":
                rmap[layer.layer_id] = value
        self._validate_tree(pmap, rmap)
        # phase4: 父子显示整批一致 (移父须整子树同移)
        dmap = {l.layer_id: l.display_id
                for l in self.layers.values()}
        for layer, fname, value in staged:
            if fname == "display":
                dmap[layer.layer_id] = value
        for lid, pid in pmap.items():
            if pid is not None and dmap[lid] != dmap[pid]:
                raise SFError(EINVAL, "child-display-mismatch")
        # phase5: color/dataspace/hdr10plus 终态整批模拟: dataspace
        # 单改推导 color, color 单改重置 SDR dataspace, 双改须
        # 标准一致; HDR10+ 终态非 PQ 响亮拒 (同批清除可), 坏批
        # 零提交。
        color_final = {}
        for layer in self.layers.values():
            ops = [(f, v) for l, f, v in staged
                   if l is layer and f in ("color_space", "dataspace",
                                           "hdr10plus_metadata")]
            if not ops:
                continue
            last = {}
            for fname, value in ops:
                last[fname] = value
            if "dataspace" in last and "color_space" in last:
                color, dataspace = self._resolve_color(
                    last["color_space"], last["dataspace"])
            elif "dataspace" in last:
                color, dataspace = self._resolve_color(
                    None, last["dataspace"])
            elif "color_space" in last:
                color, dataspace = self._resolve_color(
                    last["color_space"], None)
            else:
                color, dataspace = layer.color_space, layer.dataspace
            hdr10plus = last.get("hdr10plus_metadata",
                                 layer.hdr10plus_metadata)
            if hdr10plus is not None \
                    and DATASPACES[dataspace][3] != "pq":
                raise SFError(EINVAL, "hdr10plus-needs-pq")
            color_final[layer.layer_id] = (color, dataspace, hdr10plus)
        # phase7/8: 投票终态按终态显示落账 (同批移显示+投票不
        # 分序); 新投票策略对终态显示严格校验 (fixed 须支持档/
        # range 须含支持档), 坏批零提交。旧票仅移显示不重验,
        # 不满足时仲裁登记冲突回落。
        vote_final = {}
        for layer, fname, value in staged:
            if fname == "frame_rate_hz":
                if value is None:
                    vote_final[layer.layer_id] = None
                else:
                    hz, spec = value
                    spec = self._validate_refresh_vote(
                        self.displays[dmap[layer.layer_id]], hz,
                        spec["policy"], spec["min_hz"],
                        spec["max_hz"], spec["seamless"])
                    vote_final[layer.layer_id] = (hz, spec)
        for layer, fname, value in staged:
            if fname == "parent":
                layer.parent_id = value
                if rmap[layer.layer_id] is None:
                    layer.relative_to, layer.relative_z = None, 0
            elif fname == "relative":
                if value is None:
                    layer.relative_to, layer.relative_z = None, 0
                else:
                    layer.relative_to, layer.relative_z = value
            elif fname == "display":
                layer.display_id = value
            elif fname in ("color_space", "dataspace",
                           "hdr10plus_metadata"):
                (layer.color_space, layer.dataspace,
                 layer.hdr10plus_metadata) = \
                    color_final[layer.layer_id]
            elif fname == "scale":
                layer.scale_permille = value
            elif fname == "frame_rate_hz":
                pass            # 终态统一落账, 见下
            else:
                setattr(layer, fname, value)
        # phase7: 移显示的层投票随迁, 新投票落终态显示, 双面仲裁
        touched = set()
        for layer, fname, value in staged:
            if fname != "display":
                continue
            voter = "layer:%d" % layer.layer_id
            for disp in self.displays.values():
                if voter in disp.refresh_votes \
                        and disp.display_id != value:
                    del disp.refresh_votes[voter]
                    disp.refresh_vote_policies.pop(voter, None)
                    touched.add(disp.display_id)
            if layer.frame_rate_vote is not None \
                    and layer.layer_id not in vote_final:
                self.displays[value].refresh_votes[voter] = \
                    layer.frame_rate_vote
                if layer.frame_rate_policy:
                    self.displays[value] \
                        .refresh_vote_policies[voter] = \
                        dict(layer.frame_rate_policy)
                touched.add(value)
        for lid, vote in vote_final.items():
            layer = self.layers[lid]
            voter = "layer:%d" % lid
            for disp in self.displays.values():
                disp.refresh_vote_policies.pop(voter, None)
                if disp.refresh_votes.pop(voter, None) is not None:
                    touched.add(disp.display_id)
            if vote is None:
                layer.frame_rate_vote = None
                layer.frame_rate_policy = None
            else:
                hz, spec = vote
                layer.frame_rate_vote = hz
                layer.frame_rate_policy = dict(spec)
                disp = self.displays[layer.display_id]
                disp.refresh_votes[voter] = hz
                disp.refresh_vote_policies[voter] = dict(spec)
                touched.add(layer.display_id)
        for did in touched:
            self._arbitrate_refresh(self.displays[did])
        self.txn_generation += 1
        self._decide("transaction", str(self.txn_generation))
        return self.txn_generation

    # ---- producer 面: dequeue/queue/cancel ----
    def _now_ns(self):
        return self.clock.now_ns

    def dequeue_buffer(self, layer_id):
        layer = self._layer(layer_id)
        try:
            return layer.queue.dequeue()
        except IDError as e:
            raise SFError(EBUSY if e.kind == "WouldBlock" else ENODEV,
                          e.kind)

    def queue_buffer(self, layer_id, slot, desired_present_ns=None,
                     damage=None, acquire_fence_id=None):
        layer = self._layer(layer_id)
        fence = None
        if acquire_fence_id is not None:
            fence = self._fence(acquire_fence_id)
            if fence.kind not in ("acquire", "merged"):
                raise SFError(EINVAL, "acquire-fence-kind")
            if fence.used_as_acquire:
                raise SFError(EINVAL, "acquire-fence-reused")
        try:
            frame_no = layer.queue.queue(slot)
        except IDError as e:
            raise SFError(EINVAL, e.kind)
        if fence is not None:
            fence.used_as_acquire = True
            fence.layer_id, fence.frame_no = layer_id, frame_no
        layer.pending.append(
            (slot, frame_no,
             self._now_ns() if desired_present_ns is None
             else desired_present_ns,
             tuple(damage) if damage else None,
             acquire_fence_id))
        # phase10 帧可用回调登记: 已连接且 listener 在册才记事件
        self._consumer_frame_available(layer, frame_no)
        self._decide("queue_buffer", layer.name)
        return frame_no

    def cancel_buffer(self, layer_id, slot):
        layer = self._layer(layer_id)
        try:
            return layer.queue.cancel(slot)
        except IDError as e:
            raise SFError(EINVAL, e.kind)

    # ---- vsync latch + composite ----
    def set_power(self, mode, display_id=0):
        if mode not in ("on", "off", "doze"):
            raise SFError(EINVAL, "power")
        disp = self._display(display_id)
        disp.power = mode
        if display_id == 0:
            self.power = mode
        # phase11: 电源边界重新仲裁登记冻结面; 回 on 且迟滞关时
        # deferred pending 即时落, 迟滞开时 hold 续原倒计时。
        self._decide("set_power", str(display_id))
        self._arbitrate_refresh(disp)
        return mode

    def _clip(self, frame, disp=None):
        x, y, w, h = frame
        dw = disp.width if disp else self.width
        dh = disp.height if disp else self.height
        x0, y0 = max(0, x), max(0, y)
        x1 = min(dw, x + w)
        y1 = min(dh, y + h)
        if x1 <= x0 or y1 <= y0:
            return None
        return (x0, y0, x1 - x0, y1 - y0)

    def _order_group(self, group):
        """兄弟组排序: 非相对层按 (z,id); 相对兄弟层按 relative_z
        插到目标前 (<0) / 后 (>=0), 同目标按 relative_z/id。"""
        base = sorted([l for l in group
                       if l.relative_to is None
                       or l.relative_to == l.parent_id],
                      key=lambda l: (l.z, l.layer_id))
        rel = [l for l in group if l not in base]
        out = list(base)
        for layer in sorted(rel, key=lambda l: (l.relative_z,
                                                l.layer_id)):
            idx = next((i for i, l in enumerate(out)
                        if l.layer_id == layer.relative_to), None)
            if idx is None:            # 目标不在本组: 按 z 兜底
                out.append(layer)
                continue
            pos = idx if layer.relative_z < 0 else idx + 1
            while pos < len(out) and out[pos].relative_to == \
                    layer.relative_to and \
                    (out[pos].relative_z < 0) == \
                    (layer.relative_z < 0) and \
                    out[pos].relative_z <= layer.relative_z:
                pos += 1
            out.insert(pos, layer)
        return out

    def _flatten(self, group):
        """DFS 展开: 相对父 relative_z<0 的子层在父前, 其余子层
        在父后按兄弟序递归。"""
        out = []
        for layer in self._order_group(group):
            children = self._children(layer.layer_id)
            below = sorted([c for c in children
                            if c.relative_to == layer.layer_id
                            and c.relative_z < 0],
                           key=lambda c: (c.relative_z, c.layer_id))
            rest = [c for c in children if c not in below]
            for child in below:
                out.extend(self._flatten([child]))
            out.append(layer)
            out.extend(self._flatten(rest))
        return out

    @classmethod
    def _color_decision(cls, layer, disp, apply_brightness=True):
        """phase5 决策登记 (非真像素转换): HDR10+ 三态
        passthrough/to_hdr10/tonemap; 静态 HDR 或 PQ/HLG
        dataspace 落 HDR 显示 passthrough、落 SDR tonemap;
        广色域落非 wide 显示 gamut_map; 其余 passthrough。
        phase12: 有效亮度档压低 HDR 能力面 (doze cap/低亮度
        投票), apply_brightness=False 得未降级原决策对照。"""
        tier = cls._brightness_state(disp)["hdr_tier"] \
            if apply_brightness else "hdr10plus"
        hdr10plus_ok = disp.hdr10plus and tier == "hdr10plus"
        hdr_ok = disp.hdr and tier in ("hdr10plus", "hdr10")
        if layer.hdr10plus_metadata:
            if hdr10plus_ok:
                return "hdr10plus_passthrough"
            return "hdr10plus_to_hdr10" if hdr_ok \
                else "hdr_tonemap_sdr"
        if layer.hdr_metadata \
                or DATASPACES[layer.dataspace][3] is not None:
            return "hdr_passthrough" if hdr_ok \
                else "hdr_tonemap_sdr"
        if layer.color_space in WIDE_COLOR_SPACES \
                and not disp.wide_color:
            return "gamut_map_srgb"
        return "passthrough"

    @staticmethod
    def _int_rect(x, y, w, h):
        """Fraction 矩形取整: 原点向下、远边向上 (登记口径)。"""
        import math
        x0, y0 = math.floor(x), math.floor(y)
        return (x0, y0, math.ceil(x + w) - x0,
                math.ceil(y + h) - y0)

    def _layer_geometry(self, layer):
        """phase7/9 几何复合: 本层 frame+translation、尺寸乘本层
        scale; 自近祖先向根逐级: 先乘祖先 scale, 再在祖先缩放后
        frame 界内顺时针旋转 (无面积只叠偏移), 再叠祖先
        frame 偏移+translation。-> (rect Fraction 四元, 有效旋转,
        累计 scale_x/y Fraction, ancestors)"""
        ancestors = self._ancestors(layer)
        sx = Fraction(layer.scale_permille[0], 1000)
        sy = Fraction(layer.scale_permille[1], 1000)
        cum_x, cum_y = sx, sy
        x = Fraction(layer.frame[0] + layer.translation[0])
        y = Fraction(layer.frame[1] + layer.translation[1])
        w = Fraction(layer.frame[2]) * sx
        h = Fraction(layer.frame[3]) * sy
        for a in ancestors:
            asx = Fraction(a.scale_permille[0], 1000)
            asy = Fraction(a.scale_permille[1], 1000)
            cum_x *= asx
            cum_y *= asy
            x, y, w, h = x * asx, y * asy, w * asx, h * asy
            aw = Fraction(a.frame[2]) * asx
            ah = Fraction(a.frame[3]) * asy
            if a.transform and aw > 0 and ah > 0:
                if a.transform == 90:
                    x, y, w, h = ah - y - h, x, h, w
                elif a.transform == 180:
                    x, y = aw - x - w, ah - y - h
                elif a.transform == 270:
                    x, y, w, h = y, aw - x - w, h, w
            x += a.frame[0] + a.translation[0]
            y += a.frame[1] + a.translation[1]
        effective = (layer.transform
                     + sum(a.transform for a in ancestors)) % 360
        return (x, y, w, h), effective, cum_x, cum_y, ancestors

    def _source_size(self, layer, latched):
        slot = (latched[layer.layer_id][0]
                if layer.layer_id in latched
                else layer.current_slot)
        alloc = layer.producer_allocations.get(slot) \
            if slot is not None else None
        if alloc:
            return (alloc["width"], alloc["height"])
        return (layer.frame[2], layer.frame[3])

    @staticmethod
    def _effective_crop(layer, effective_transform, source_size):
        """crop 与 source 相交后按有效旋转得 effective_crop;
        不相交回 None。-> (effective_crop, rotated_source)"""
        sw, sh = source_size
        cx, cy, cw, ch = layer.crop
        if cw == 0 and ch == 0:
            cx, cy, cw, ch = 0, 0, sw, sh
        elif sw > 0 and sh > 0:
            x0, y0 = max(0, cx), max(0, cy)
            x1, y1 = min(sw, cx + cw), min(sh, cy + ch)
            if x1 <= x0 or y1 <= y0:
                return None
            cx, cy, cw, ch = x0, y0, x1 - x0, y1 - y0
        if effective_transform == 90:
            return (sh - cy - ch, cx, ch, cw), (sh, sw)
        if effective_transform == 180:
            return (sw - cx - cw, sh - cy - ch, cw, ch), (sw, sh)
        if effective_transform == 270:
            return (cy, sw - cx - cw, ch, cw), (sh, sw)
        return (cx, cy, cw, ch), (sw, sh)

    def _ancestor_crop_clip(self, ancestors, latched):
        """phase9 祖先 crop 裁剪: 每祖先显式 crop 按比例映射到其
        dst 矩形得可见区, 全部取交。-> (clip|None, empty);
        无祖先显式 crop 时 clip=None。"""
        clip = None
        for a in ancestors:
            if a.crop[2] == 0 and a.crop[3] == 0:
                continue
            rect, a_eff, _cx, _cy, _anc = self._layer_geometry(a)
            dst = self._int_rect(*rect)
            got = self._effective_crop(
                a, a_eff, self._source_size(a, latched))
            if got is None:
                return None, True
            (ex, ey, ew, eh), (rsw, rsh) = got
            if rsw <= 0 or rsh <= 0:
                return None, True
            dx, dy, dw, dh = dst
            x0 = dx + dw * ex // rsw
            y0 = dy + dh * ey // rsh
            x1 = dx + -(-dw * (ex + ew) // rsw)
            y1 = dy + -(-dh * (ey + eh) // rsh)
            region = (x0, y0, x1 - x0, y1 - y0)
            if clip is None:
                clip = region
            else:
                nx, ny = max(clip[0], region[0]), \
                    max(clip[1], region[1])
                nx1 = min(clip[0] + clip[2], region[0] + region[2])
                ny1 = min(clip[1] + clip[3], region[1] + region[3])
                if nx1 <= nx or ny1 <= ny:
                    return None, True
                clip = (nx, ny, nx1 - nx, ny1 - ny)
        return clip, False

    @staticmethod
    def _quad_row_spans(pts, clip):
        """phase13 逐行扫描线跨度: quad (Fraction 四点) 与裁剪
        矩形交集逐行登记 (y, x0, x1, count), 像素中心在 quad
        内才计; 无覆盖行 count=0/x0=x1=None 不省略。非真
        GPU 栅格化。"""
        rows = []
        for row_y in range(clip[1], clip[1] + clip[3]):
            yc = Fraction(2 * row_y + 1, 2)
            xs = []
            for j in range(4):
                x1, y1 = pts[j]
                x2, y2 = pts[(j + 1) % 4]
                if (y1 <= yc < y2) or (y2 <= yc < y1):
                    xs.append(x1 + (yc - y1) * (x2 - x1)
                              / (y2 - y1))
            if len(xs) < 2:
                rows.append((row_y, None, None, 0))
                continue
            lo, hi = min(xs), max(xs)
            px0 = max(clip[0], -(-(2 * lo - 1) // 2))
            px1 = min(clip[0] + clip[2] - 1, (2 * hi - 1) // 2)
            if px1 < px0:
                rows.append((row_y, None, None, 0))
                continue
            rows.append((row_y, int(px0), int(px1),
                         int(px1 - px0 + 1)))
        return rows

    @staticmethod
    def _run_uv_step(first, last, rows):
        """phase15/16 run 端点 UV 线性步长 (单行/无 UV None)。"""
        if rows <= 1 or first is None or last is None:
            return None
        out = []
        for a, b in zip(first, last):
            d = Fraction(b).limit_denominator(10**9) \
                - Fraction(a).limit_denominator(10**9)
            d /= (rows - 1)
            out.append(d.numerator if d.denominator == 1
                       else round(float(d), 3))
        return tuple(out)

    @classmethod
    def _rect_run(cls, y0, y1, x0, x1, uv_left_first,
                  uv_right_first, uv_left_last, uv_right_last):
        """phase16 矩形 runs 直出: 无投影矩形逐行同跨度且 UV
        随行线性, 单 run 与逐行压缩同形, 不建逐行表。插值
        误差登记 0 (舍入前线性精确)。"""
        rows = y1 - y0 + 1
        count = x1 - x0 + 1
        return {"y0": y0, "y1": y1, "rows": rows,
                "x0": x0, "x1": x1, "count_per_row": count,
                "total_pixels": count * rows,
                "uv_left_first": uv_left_first,
                "uv_right_first": uv_right_first,
                "uv_left_last": uv_left_last,
                "uv_right_last": uv_right_last,
                "uv_left_step": cls._run_uv_step(
                    uv_left_first, uv_left_last, rows),
                "uv_right_step": cls._run_uv_step(
                    uv_right_first, uv_right_last, rows),
                "uv_interp_max_error": 0}

    @staticmethod
    def _run_interp_error(spans):
        """phase17 一段 spans 端点线性插值最大偏差 (Fraction
        精确, 单行/无 UV 为 0), 与 phase16 登记口径同源。"""
        err = Fraction(0)
        rows_n = len(spans)
        if rows_n <= 1:
            return err
        y0 = spans[0]["y"]
        for span in spans:
            frac = Fraction(span["y"] - y0, rows_n - 1)
            for key, first, last in (
                    ("uv_left", spans[0]["uv_left"],
                     spans[-1]["uv_left"]),
                    ("uv_right", spans[0]["uv_right"],
                     spans[-1]["uv_right"])):
                val = span[key]
                if val is None or first is None or last is None:
                    continue
                for got, a, b in zip(val, first, last):
                    fa = Fraction(a).limit_denominator(10**9)
                    interp = fa + (
                        Fraction(b).limit_denominator(10**9)
                        - fa) * frac
                    diff = abs(Fraction(got)
                               .limit_denominator(10**9) - interp)
                    if diff > err:
                        err = diff
        return err

    @staticmethod
    def _row_span_runs(spans, max_error=None, max_runs=None):
        """phase14 行跨度压缩: 连续行同 (x0,x1,count) 合并为
        run (y0..y1/rows/count_per_row/total_pixels + 首末行
        UV 端点), rows 合计=原行数、total 合计=covered。
        UV 逐行不同故首末端点登记不冒充逐行值。phase15
        追加 uv_left_step/uv_right_step 端点线性插值步长
        ((last-first)/(rows-1), 单行/无 UV 为 None), 插值
        为登记近似非逐行真值 (投影面逐行 UV 非线性)。
        phase16 追加 uv_interp_max_error: 端点线性插值与
        逐行登记 UV 的最大分量偏差 (单行/无 UV 为 0)。
        phase17 max_error 给定时分段线性近似: 同宽连续行
        扩展使段误差超阈值则切新 run (贪心最长段, 每 run
        误差<=阈值, rows/total 合计不变); None 旧口径。
        phase18 max_runs 段数上限: 超限时相邻同宽连续 run
        按合并后插值误差最小逐次合并 (同分取最前), 宽度
        不连续的强制 run 不合并; 合并后误差可超阈值, 由
        计划项 tradeoff 登记不冒充达标。"""
        threshold = None if max_error is None else \
            Fraction(max_error).limit_denominator(10**9)
        runs = []
        for span in spans:
            if runs and span["y"] == runs[-1]["y1"] + 1 \
                    and span["x0"] == runs[-1]["x0"] \
                    and span["x1"] == runs[-1]["x1"] \
                    and span["count"] == runs[-1]["count_per_row"] \
                    and (threshold is None
                         or SurfaceCompositor._run_interp_error(
                             runs[-1]["_spans"] + [span])
                         <= threshold):
                run = runs[-1]
                run["y1"] = span["y"]
                run["rows"] += 1
                run["total_pixels"] += span["count"]
                run["uv_left_last"] = span["uv_left"]
                run["uv_right_last"] = span["uv_right"]
                run["_spans"].append(span)
            else:
                runs.append({
                    "y0": span["y"], "y1": span["y"], "rows": 1,
                    "x0": span["x0"], "x1": span["x1"],
                    "count_per_row": span["count"],
                    "total_pixels": span["count"],
                    "uv_left_first": span["uv_left"],
                    "uv_right_first": span["uv_right"],
                    "uv_left_last": span["uv_left"],
                    "uv_right_last": span["uv_right"],
                    "_spans": [span]})
        # phase18 段数上限: 最小误差相邻合并 (强制 run 不合,
        # 相邻对误差缓存只重算合并邻居, 同分取最前)
        if max_runs is not None and len(runs) > max_runs:
            def _pair_err(i):
                a, b = runs[i], runs[i + 1]
                if b["y0"] != a["y1"] + 1 or b["x0"] != a["x0"] \
                        or b["x1"] != a["x1"] \
                        or b["count_per_row"] \
                        != a["count_per_row"]:
                    return None
                return SurfaceCompositor._run_interp_error(
                    a["_spans"] + b["_spans"])
            pair_err = [_pair_err(i)
                        for i in range(len(runs) - 1)]
            while len(runs) > max_runs:
                cand = [(e, i) for i, e in enumerate(pair_err)
                        if e is not None]
                if not cand:
                    break
                i = min(cand)[1]
                a, b = runs[i], runs[i + 1]
                a["y1"] = b["y1"]
                a["rows"] += b["rows"]
                a["total_pixels"] += b["total_pixels"]
                a["uv_left_last"] = b["uv_left_last"]
                a["uv_right_last"] = b["uv_right_last"]
                a["_spans"] += b["_spans"]
                del runs[i + 1]
                del pair_err[i]
                if i > 0:
                    pair_err[i - 1] = _pair_err(i - 1)
                if i < len(pair_err):
                    pair_err[i] = _pair_err(i)
        for run in runs:
            run["uv_left_step"] = SurfaceCompositor._run_uv_step(
                run["uv_left_first"], run["uv_left_last"],
                run["rows"])
            run["uv_right_step"] = SurfaceCompositor._run_uv_step(
                run["uv_right_first"], run["uv_right_last"],
                run["rows"])
            # phase16/17 插值误差登记 (helper 同源):
            err = SurfaceCompositor._run_interp_error(
                run["_spans"])
            run["uv_interp_max_error"] = \
                round(float(err), 3) if err else 0
            del run["_spans"]
        return runs

    @staticmethod
    def _uv_approx_tradeoff(threshold, max_runs, runs_before,
                            runs, err_before_cap=None,
                            margin_target_permille=None):
        """phase18 误差/段数权衡登记: 阈值切分段数、上限、
        合并后段数/最大误差、是否达上限与是否仍达阈值。
        phase19 联合求解登记: achievable_threshold 为给定
        上限下合并后最大误差 (以此为阈值重切可达上限面,
        上限低于强制段数时 None 不冒充), threshold_gap 为
        现阈值与可达阈值差, floor_runs/runs_over_cap 登记
        强制下限面, joint_satisfied=上限与阈值同时满足。
        phase20 给定阈值反推上限: min_sufficient_cap 为
        阈值切分段数 (上限达此值不合并、阈值必满足的
        足够上限, 贪心口径非全局最小证明), cap_shortfall
        为现上限距足够上限差, sufficient_cap_reached 登记
        现上限是否已达足够面 (无阈值时三者 None/0/True)。
        phase21 足够上限下误差余量: err_before_cap 为阈值
        切分 (未合并) 最大误差, 登记 max_error_at_sufficient
        与 threshold-该误差的余量及占阈值 permille (无阈值
        /未给 err_before_cap 为 None 不冒充, 阈值 0 时
        permille 为 None)。phase22 余量目标反推:
        margin_target_permille 给定时登记目标、反推阈值
        err_before_cap/(1-target/1000) (达此阈值余量占比
        恰为目标, 贪心切分口径)、目标是否已达与现阈值
        距反推阈值差额; 无目标/无 err_before_cap 反推面
        None 不冒充。"""
        err = max([r["uv_interp_max_error"] for r in runs],
                  default=0)
        capped = max_runs is None or len(runs) <= max_runs
        threshold_met = threshold is None or err <= threshold
        # phase22 余量目标反推阈值 (Fraction 精确, 3 位登记):
        margin_threshold = None
        if margin_target_permille is not None \
                and err_before_cap is not None:
            margin_threshold = round(float(
                Fraction(err_before_cap).limit_denominator(10**9)
                / (1 - Fraction(margin_target_permille, 1000))), 3)
        margin_permille = (
            int((threshold - err_before_cap) * 1000 // threshold)
            if threshold and err_before_cap is not None else None)
        # phase23 余量目标多档反推表 (固定档 + 已设目标并入):
        margin_table = []
        for tgt in sorted({0, 250, 500, 750, 900}
                          | ({margin_target_permille}
                             if margin_target_permille is not None
                             else set())):
            thr_t = round(float(
                Fraction(err_before_cap).limit_denominator(10**9)
                / (1 - Fraction(tgt, 1000))), 3) \
                if err_before_cap is not None else None
            margin_table.append({
                "target_permille": tgt,
                "threshold_for_margin_target": thr_t,
                "error_margin_target_met": (
                    margin_permille >= tgt
                    if margin_permille is not None else None),
                "threshold_shortfall_for_margin_target": (
                    round(max(0, thr_t - threshold), 3)
                    if thr_t is not None
                    and threshold is not None else None)})
        return {"threshold": threshold, "max_runs": max_runs,
                "runs_before_cap": runs_before,
                "runs": len(runs), "max_error": err,
                "capped": capped,
                "threshold_met": threshold_met,
                # phase19 联合求解:
                "achievable_threshold": err if capped else None,
                "threshold_gap": (
                    round(max(0, err - threshold), 3)
                    if threshold is not None else None),
                "floor_runs": (len(runs) if max_runs is not None
                               and not capped else None),
                "runs_over_cap": (
                    max(0, len(runs) - max_runs)
                    if max_runs is not None else 0),
                "joint_satisfied": bool(capped
                                        and threshold_met),
                # phase20 阈值反推足够上限:
                "min_sufficient_cap_for_threshold": (
                    runs_before if threshold is not None
                    else None),
                "cap_shortfall_to_sufficient": (
                    max(0, runs_before - max_runs)
                    if threshold is not None
                    and max_runs is not None else 0),
                "sufficient_cap_reached": bool(
                    threshold is None or max_runs is None
                    or max_runs >= runs_before),
                # phase21 足够上限下误差余量:
                "max_error_at_sufficient_cap": (
                    err_before_cap
                    if threshold is not None
                    and err_before_cap is not None else None),
                "error_margin_at_sufficient_cap": (
                    round(threshold - err_before_cap, 3)
                    if threshold is not None
                    and err_before_cap is not None else None),
                "error_margin_permille_of_threshold":
                    margin_permille,
                # phase22 余量目标反推登记:
                "error_margin_target_permille":
                    margin_target_permille,
                "threshold_for_margin_target": margin_threshold,
                "error_margin_target_met": (
                    margin_permille >= margin_target_permille
                    if margin_target_permille is not None
                    and margin_permille is not None else None),
                "threshold_shortfall_for_margin_target": (
                    round(max(0, margin_threshold - threshold), 3)
                    if margin_threshold is not None
                    and threshold is not None else None),
                # phase23 多档反推表登记:
                "error_margin_target_table": margin_table}

    @staticmethod
    def interpolate_run_uv(run, y):
        """phase15 run 端点 UV 线性插值登记: y 在 run 行域内
        回 (uv_left, uv_right) 端点线性插值 (端点精确),
        域外/无 UV 回 None 不冒充。投影面逐行真值非线性,
        本面为 runs-only 省逐行时的登记近似。"""
        try:
            y0, y1 = run["y0"], run["y1"]
            lf, ll = run["uv_left_first"], run["uv_left_last"]
            rf, rl = run["uv_right_first"], run["uv_right_last"]
        except (KeyError, TypeError):
            return None
        if not isinstance(y, int) or isinstance(y, bool) \
                or not (y0 <= y <= y1) \
                or lf is None or ll is None \
                or rf is None or rl is None:
            return None
        if y1 == y0:
            return (lf, rf)
        frac = Fraction(y - y0, y1 - y0)

        def _lerp(a, b):
            out = []
            for u, v in zip(a, b):
                val = Fraction(u).limit_denominator(10**9) + (
                    Fraction(v).limit_denominator(10**9)
                    - Fraction(u).limit_denominator(10**9)) * frac
                out.append(val.numerator if val.denominator == 1
                           else round(float(val), 3))
            return tuple(out)

        return (_lerp(lf, ll), _lerp(rf, rl))

    def _plan(self, latched, disp=None):
        """latched: {layer_id: (slot, frame_no, damage)} 本 tick 新
        latch 面; 计划含未更新但仍显示的 current 帧。phase2:
        树序展开, 祖先隐藏/alpha0 整子树跳过, 有效 alpha 连乘,
        子 frame 叠加祖先偏移后裁剪。"""
        items = []
        disp = disp or self.displays[0]
        brightness = self._brightness_state(disp)  # phase12
        roots = [l for l in self.layers.values()
                 if l.parent_id is None
                 and l.display_id == disp.display_id]
        for layer in self._flatten(roots):
            ancestors = self._ancestors(layer)
            if not layer.visible or layer.alpha_permille == 0 or \
                    any(not a.visible or a.alpha_permille == 0
                        for a in ancestors):
                continue
            frame_no = (latched[layer.layer_id][1]
                        if layer.layer_id in latched
                        else layer.current_frame)
            if not frame_no:
                continue
            alpha = layer.alpha_permille
            for a in ancestors:
                alpha = alpha * a.alpha_permille // 1000
            if alpha == 0:
                continue
            # phase7/9 几何复合 (旋转/祖先偏移 + 平移/缩放) 与
            # 祖先 crop 裁剪; crop/source 复合 phase8 口径不变。
            rect, effective_transform, cum_x, cum_y, _anc = \
                self._layer_geometry(layer)
            unclipped = self._int_rect(*rect)
            # phase10 投影 + phase11 复合次序: perspective 为
            # 本地坐标梯度 (permille/1000px), 先于 scale/rotate/
            # translate 复合 -- 本层梯度除以累计 scale 并按有效
            # 旋转转轴; 祖先梯度除以该祖先及其上方累计 scale,
            # 按其上方旋转转轴 (raw own/ancestor 登记不变)。
            # 绕 rect 原点透视除法 w=1+(px*dx+py*dy)/1e6,
            # w<0.1 钳制登记; dst 为投影 quad 包围盒裁剪面,
            # 无投影时 quad 即 rect 四角、dst 口径逐字不变。
            own_persp = layer.perspective
            anc_persp = (sum(a.perspective[0] for a in ancestors),
                         sum(a.perspective[1] for a in ancestors))

            def _rot_vec(vx, vy, deg):
                if deg == 90:
                    return (-vy, vx)
                if deg == 180:
                    return (-vx, -vy)
                if deg == 270:
                    return (vy, -vx)
                return (vx, vy)

            eff_x, eff_y = _rot_vec(
                Fraction(own_persp[0]) / cum_x,
                Fraction(own_persp[1]) / cum_y,
                effective_transform)
            for i, a in enumerate(ancestors):
                div_x = Fraction(1)
                div_y = Fraction(1)
                for up in ancestors[i:]:
                    div_x *= Fraction(up.scale_permille[0], 1000)
                    div_y *= Fraction(up.scale_permille[1], 1000)
                above = sum(up.transform
                            for up in ancestors[i + 1:]) % 360
                rx, ry = _rot_vec(
                    Fraction(a.perspective[0]) / div_x,
                    Fraction(a.perspective[1]) / div_y, above)
                eff_x += rx
                eff_y += ry

            def _pnum(fr):
                return fr.numerator if fr.denominator == 1 \
                    else float(fr)

            eff_persp = (_pnum(eff_x), _pnum(eff_y))
            proj_clamped = False
            quad_pts = []
            for dx_, dy_ in ((0, 0), (unclipped[2], 0),
                             (unclipped[2], unclipped[3]),
                             (0, unclipped[3])):
                wgt = Fraction(1000000 + eff_persp[0] * dx_
                               + eff_persp[1] * dy_, 1000000)
                if wgt < Fraction(1, 10):
                    wgt = Fraction(1, 10)
                    proj_clamped = True
                quad_pts.append((unclipped[0] + dx_ / wgt,
                                 unclipped[1] + dy_ / wgt))
            proj_x0 = min(q[0] for q in quad_pts)
            proj_y0 = min(q[1] for q in quad_pts)
            proj_x1 = max(q[0] for q in quad_pts)
            proj_y1 = max(q[1] for q in quad_pts)
            proj_bbox = self._int_rect(proj_x0, proj_y0,
                                       proj_x1 - proj_x0,
                                       proj_y1 - proj_y0)
            clipped = self._clip(proj_bbox, disp)
            if clipped is None:
                continue
            ancestor_clip, clip_empty = self._ancestor_crop_clip(
                ancestors, latched)
            if clip_empty:
                continue
            if ancestor_clip is not None:
                nx = max(clipped[0], ancestor_clip[0])
                ny = max(clipped[1], ancestor_clip[1])
                nx1 = min(clipped[0] + clipped[2],
                          ancestor_clip[0] + ancestor_clip[2])
                ny1 = min(clipped[1] + clipped[3],
                          ancestor_clip[1] + ancestor_clip[3])
                if nx1 <= nx or ny1 <= ny:
                    continue    # 祖先 crop 外整层不进计划
                clipped = (nx, ny, nx1 - nx, ny1 - ny)
            source_size = self._source_size(layer, latched)
            got = self._effective_crop(
                layer, effective_transform, source_size)
            if got is None:
                continue        # crop 与 source 不相交
            effective_crop, rotated_source = got
            rsw, rsh = rotated_source
            cw, ch = effective_crop[2], effective_crop[3]
            if rsw > 0 and rsh > 0 and cw > 0 and ch > 0:
                dx, dy, dw, dh = clipped
                ex, ey, ew, eh = effective_crop
                cx0 = dx + dw * ex // rsw
                cy0 = dy + dh * ey // rsh
                cx1 = dx + -(-dw * (ex + ew) // rsw)
                cy1 = dy + -(-dh * (ey + eh) // rsh)
                crop_dst = (cx0, cy0, max(0, cx1 - cx0),
                            max(0, cy1 - cy0))
            else:
                crop_dst = clipped
            # phase10 复合采样面: sample_crop 为 effective_crop 中
            # 实际可见子区 (dst 经显示/祖先 crop 裁剪的可见比例
            # 映射回源, 精确 Fraction 后原点向下/远边向上并钳入
            # effective_crop); alpha_chain 根->本层逐级登记,
            # ancestor_alpha 为祖先连乘面。
            if proj_x1 > proj_x0 and proj_y1 > proj_y0 and cw > 0 \
                    and ch > 0:
                ex, ey, ew, eh = effective_crop
                fx0 = (Fraction(clipped[0]) - proj_x0) \
                    / (proj_x1 - proj_x0)
                fy0 = (Fraction(clipped[1]) - proj_y0) \
                    / (proj_y1 - proj_y0)
                fx1 = (Fraction(clipped[0] + clipped[2]) - proj_x0) \
                    / (proj_x1 - proj_x0)
                fy1 = (Fraction(clipped[1] + clipped[3]) - proj_y0) \
                    / (proj_y1 - proj_y0)
                sample_crop = self._int_rect(
                    ex + fx0 * ew, ey + fy0 * eh,
                    (fx1 - fx0) * ew, (fy1 - fy0) * eh)
                sx0 = min(max(sample_crop[0], ex), ex + ew)
                sy0 = min(max(sample_crop[1], ey), ey + eh)
                sx1 = min(max(sample_crop[0] + sample_crop[2], sx0),
                          ex + ew)
                sy1 = min(max(sample_crop[1] + sample_crop[3], sy0),
                          ey + eh)
                sample_crop = (sx0, sy0, sx1 - sx0, sy1 - sy0)
            else:
                sample_crop = effective_crop
            ancestor_alpha = 1000
            for a in ancestors:
                ancestor_alpha = ancestor_alpha \
                    * a.alpha_permille // 1000
            alpha_chain = [{"layer_id": a.layer_id,
                            "alpha_permille": a.alpha_permille}
                           for a in reversed(ancestors)] + [
                {"layer_id": layer.layer_id,
                 "alpha_permille": layer.alpha_permille}]
            # phase11 quad 采样栅格面: quad_uv_corners 为 quad
            # 四角对应的 effective_crop 源坐标; quad_coverage
            # 按像素中心扫描线精确计 quad 与裁剪 dst 交集覆盖
            # (无投影矩形走全覆盖快路), 非真 GPU 栅格化。
            ex, ey, ew, eh = effective_crop
            quad_uv_corners = ((ex, ey), (ex + ew, ey),
                               (ex + ew, ey + eh), (ex, ey + eh))
            dst_area = clipped[2] * clipped[3]
            if eff_persp == (0, 0):
                covered = dst_area
                first_row = (clipped[1], clipped[0],
                             clipped[0] + clipped[2] - 1,
                             clipped[2])
                last_row = (clipped[1] + clipped[3] - 1,
                            clipped[0],
                            clipped[0] + clipped[2] - 1,
                            clipped[2])
                max_row_width = clipped[2]
                # phase16 runs-only 矩形短路: 不建逐行表,
                # runs 由 _rect_run 直出 (见下)。
                quad_rows = [] if disp.plan_row_mode \
                    == "runs-only" else [
                    (row_y, clipped[0],
                     clipped[0] + clipped[2] - 1, clipped[2])
                    for row_y in range(
                        clipped[1], clipped[1] + clipped[3])]
            else:
                # phase13: 逐行跨度与 coverage 同一扫描线单源
                quad_rows = self._quad_row_spans(quad_pts, clipped)
                covered = sum(r[3] for r in quad_rows)
                nonzero = [r for r in quad_rows if r[3]]
                first_row = nonzero[0] if nonzero else None
                last_row = nonzero[-1] if nonzero else None
                max_row_width = max([r[3] for r in quad_rows],
                                    default=0)
            quad_coverage = {
                "rows": clipped[3],
                "covered_pixels": covered,
                "bbox_pixels": dst_area,
                "coverage_permille": (covered * 1000 // dst_area
                                      if dst_area else 0),
                "first_row": first_row, "last_row": last_row,
                "max_row_width": max_row_width}
            # phase9 矩阵含缩放: M=R*diag(cum), 逆=diag(1/cum)*R^T;
            # 整数值保持 int (phase8 无缩放口径逐字不变)
            def _num(fr):
                return fr.numerator if fr.denominator == 1 \
                    else float(fr)
            a_, b_, c_, d_ = TRANSFORM_MATRICES[effective_transform]
            matrix = (_num(a_ * cum_x), _num(b_ * cum_y),
                      _num(c_ * cum_x), _num(d_ * cum_y))
            matrix_inv = (_num(Fraction(a_) / cum_x),
                          _num(Fraction(c_) / cum_x),
                          _num(Fraction(b_) / cum_y),
                          _num(Fraction(d_) / cum_y))
            # phase10 3x3 投影矩阵 (局部 dx,dy -> 显示面齐次):
            # X=(dx+tx*w)/w, Y=(dy+ty*w)/w, w=1+px*dx+py*dy
            # (px,py 为 eff_persp/1e6); 线性部取 matrix 四元。
            def _qnum(fr):
                return fr.numerator if fr.denominator == 1 \
                    else round(float(fr), 3)
            pxs = Fraction(eff_persp[0], 1000000)
            pys = Fraction(eff_persp[1], 1000000)
            tx_, ty_ = unclipped[0], unclipped[1]
            matrix3x3 = (
                _qnum(Fraction(matrix[0]).limit_denominator(10**9)
                      + tx_ * pxs) if isinstance(matrix[0], float)
                else _qnum(matrix[0] + tx_ * pxs),
                _qnum(Fraction(matrix[1]).limit_denominator(10**9)
                      + tx_ * pys) if isinstance(matrix[1], float)
                else _qnum(matrix[1] + tx_ * pys),
                tx_,
                _qnum(Fraction(matrix[2]).limit_denominator(10**9)
                      + ty_ * pxs) if isinstance(matrix[2], float)
                else _qnum(matrix[2] + ty_ * pxs),
                _qnum(Fraction(matrix[3]).limit_denominator(10**9)
                      + ty_ * pys) if isinstance(matrix[3], float)
                else _qnum(matrix[3] + ty_ * pys),
                ty_, _qnum(pxs), _qnum(pys), 1)
            projected_quad = tuple(
                (_qnum(q[0]), _qnum(q[1])) for q in quad_pts)
            # phase12 quad UV 采样面: 3x3 网格登记 (u/v permille
            # -> 显示坐标/源 UV, perspective-correct 正投影);
            # 逐像素面由 sample_plan_uv 对任意像素中心逆投影,
            # 不在计划内展开全像素 (大层计划不膨胀)。
            def _forward(dx_, dy_):
                wgt = Fraction(1000000 + eff_persp[0] * dx_
                               + eff_persp[1] * dy_, 1000000)
                if wgt < Fraction(1, 10):
                    wgt = Fraction(1, 10)
                return (unclipped[0] + dx_ / wgt,
                        unclipped[1] + dy_ / wgt)

            quad_uv_samples = []
            for fv in (Fraction(0), Fraction(1, 2), Fraction(1)):
                for fu in (Fraction(0), Fraction(1, 2),
                           Fraction(1)):
                    disp_pt = _forward(fu * unclipped[2],
                                       fv * unclipped[3])
                    quad_uv_samples.append({
                        "u_permille": int(fu * 1000),
                        "v_permille": int(fv * 1000),
                        "display": (_qnum(disp_pt[0]),
                                    _qnum(disp_pt[1])),
                        "uv": (_qnum(ex + fu * ew),
                               _qnum(ey + fv * eh))})
            # phase13 quad UV 行跨度: 逐 dst 行登记覆盖跨度与
            # 两端像素中心逆投影 UV (与 quad_coverage 同一
            # 扫描线单源, count 合计即 covered_pixels); 无覆盖
            # 行 count=0/uv=None 不省略。非真 GPU 采样。
            def _uv_at(px_, py_):
                if unclipped[2] <= 0 or unclipped[3] <= 0:
                    return None
                rx_ = Fraction(2 * px_ + 1, 2) - tx_
                ry_ = Fraction(2 * py_ + 1, 2) - ty_
                denom = 1 - pxs * rx_ - pys * ry_
                if denom <= 0:
                    return None
                return (_qnum(ex + rx_ / denom * ew
                              / unclipped[2]),
                        _qnum(ey + ry_ / denom * eh
                              / unclipped[3]))

            quad_uv_row_spans = [{
                "y": r[0], "x0": r[1], "x1": r[2],
                "count": r[3],
                "uv_left": _uv_at(r[1], r[0]) if r[3] else None,
                "uv_right": _uv_at(r[2], r[0]) if r[3] else None,
            } for r in quad_rows]
            # phase16 runs-only 矩形快路直出单 run; 投影面仍
            # 扫描线压缩 (误差登记入 run)。full 口径不变。
            runs_only_mode = disp.plan_row_mode == "runs-only"
            quad_fast = runs_only_mode and eff_persp == (0, 0)
            if quad_fast:
                qx1 = clipped[0] + clipped[2] - 1
                qy1 = clipped[1] + clipped[3] - 1
                quad_runs = [self._rect_run(
                    clipped[1], qy1, clipped[0], qx1,
                    _uv_at(clipped[0], clipped[1]),
                    _uv_at(qx1, clipped[1]),
                    _uv_at(clipped[0], qy1),
                    _uv_at(qx1, qy1))]
            else:
                quad_runs = self._row_span_runs(
                    quad_uv_row_spans,
                    max_error=disp.plan_uv_error_threshold,
                    max_runs=disp.plan_uv_max_runs)  # phase18
            quad_uncapped = self._row_span_runs(
                quad_uv_row_spans,
                max_error=disp.plan_uv_error_threshold) \
                if disp.plan_uv_max_runs is not None \
                and not quad_fast else quad_runs
            quad_runs_before_cap = len(quad_uncapped)
            quad_tradeoff = self._uv_approx_tradeoff(
                disp.plan_uv_error_threshold,
                disp.plan_uv_max_runs, quad_runs_before_cap,
                quad_runs,
                err_before_cap=max(
                    [r["uv_interp_max_error"]
                     for r in quad_uncapped], default=0),
                margin_target_permille=disp.
                plan_uv_error_margin_target_permille)  # ph22
            quad_interp_error = max(
                [r["uv_interp_max_error"] for r in quad_runs],
                default=0)
            # phase12 damage 投影面: damage 为源 buffer 坐标,
            # 先与 crop/source 取交, 经有效旋转/effective_crop
            # 比例/投影到显示面得 damage_quad 与裁剪后
            # damage_dst; 无 damage/crop 外登记不可见不冒充。
            raw_damage = (latched[layer.layer_id][2]
                          if layer.layer_id in latched else None)
            damage_source_clipped = None
            damage_quad = None
            damage_dst = None
            damage_pts = None
            if raw_damage is not None and len(raw_damage) == 4 \
                    and all(isinstance(v, (int, float))
                            and not isinstance(v, bool)
                            for v in raw_damage) \
                    and raw_damage[2] > 0 and raw_damage[3] > 0 \
                    and ew > 0 and eh > 0:
                sw_, sh_ = source_size
                crop_rect = layer.crop if layer.crop[2] \
                    and layer.crop[3] else (0, 0, sw_, sh_)
                ix0 = max(raw_damage[0], crop_rect[0], 0)
                iy0 = max(raw_damage[1], crop_rect[1], 0)
                ix1 = min(raw_damage[0] + raw_damage[2],
                          crop_rect[0] + crop_rect[2], sw_)
                iy1 = min(raw_damage[1] + raw_damage[3],
                          crop_rect[1] + crop_rect[3], sh_)
                if ix1 > ix0 and iy1 > iy0:
                    damage_source_clipped = (
                        ix0, iy0, ix1 - ix0, iy1 - iy0)
                    pts = []
                    for sx_, sy_ in ((ix0, iy0), (ix1, iy0),
                                     (ix1, iy1), (ix0, iy1)):
                        if effective_transform == 90:
                            rx_, ry_ = sh_ - sy_, sx_
                        elif effective_transform == 180:
                            rx_, ry_ = sw_ - sx_, sh_ - sy_
                        elif effective_transform == 270:
                            rx_, ry_ = sy_, sw_ - sx_
                        else:
                            rx_, ry_ = sx_, sy_
                        pts.append(_forward(
                            Fraction(rx_ - ex) * unclipped[2] / ew,
                            Fraction(ry_ - ey) * unclipped[3] / eh))
                    damage_quad = tuple(
                        (_qnum(q[0]), _qnum(q[1])) for q in pts)
                    bbox = self._int_rect(
                        min(q[0] for q in pts),
                        min(q[1] for q in pts),
                        max(q[0] for q in pts)
                        - min(q[0] for q in pts),
                        max(q[1] for q in pts)
                        - min(q[1] for q in pts))
                    nx = max(bbox[0], clipped[0])
                    ny = max(bbox[1], clipped[1])
                    nx1 = min(bbox[0] + bbox[2],
                              clipped[0] + clipped[2])
                    ny1 = min(bbox[1] + bbox[3],
                              clipped[1] + clipped[3])
                    if nx1 > nx and ny1 > ny:
                        damage_dst = (nx, ny, nx1 - nx, ny1 - ny)
                        damage_pts = pts
                    else:
                        damage_quad = None
                        damage_source_clipped = None
            # phase13 damage 逐行覆盖: damage_quad 扫描线逐行
            # 跨度 (像素中心口径) 与 damage_dst 包围盒对照;
            # 无 damage/crop 外 rows 空/covered=0 不冒充。
            if damage_dst is not None and damage_pts is not None:
                # phase16 runs-only 整数矩形 damage 短路: quad
                # 四角恰为 damage_dst 整数角时逐行全宽, 单
                # run 直出不扫描; 分数/投影形仍扫描线。
                dmg_corners = {
                    (Fraction(damage_dst[0]),
                     Fraction(damage_dst[1])),
                    (Fraction(damage_dst[0] + damage_dst[2]),
                     Fraction(damage_dst[1])),
                    (Fraction(damage_dst[0] + damage_dst[2]),
                     Fraction(damage_dst[1] + damage_dst[3])),
                    (Fraction(damage_dst[0]),
                     Fraction(damage_dst[1] + damage_dst[3]))}
                dmg_fast = runs_only_mode \
                    and eff_persp == (0, 0) \
                    and {(Fraction(q[0]), Fraction(q[1]))
                         for q in damage_pts} == dmg_corners
                dmg_bbox = damage_dst[2] * damage_dst[3]
                if dmg_fast:
                    dx1 = damage_dst[0] + damage_dst[2] - 1
                    dy1 = damage_dst[1] + damage_dst[3] - 1
                    dmg_rows = []
                    dmg_uv_spans = []
                    dmg_covered = dmg_bbox
                    dmg_nonzero = [
                        (damage_dst[1], damage_dst[0], dx1,
                         damage_dst[2]),
                        (dy1, damage_dst[0], dx1,
                         damage_dst[2])]
                    dmg_runs = [self._rect_run(
                        damage_dst[1], dy1, damage_dst[0], dx1,
                        _uv_at(damage_dst[0], damage_dst[1]),
                        _uv_at(dx1, damage_dst[1]),
                        _uv_at(damage_dst[0], dy1),
                        _uv_at(dx1, dy1))]
                else:
                    dmg_rows = self._quad_row_spans(
                        damage_pts, damage_dst)
                    dmg_covered = sum(r[3] for r in dmg_rows)
                    dmg_nonzero = [r for r in dmg_rows if r[3]]
                    # phase14 damage 行 UV 登记 + runs 压缩 (与
                    # quad 行跨度同一 _uv_at/_row_span_runs 单源):
                    dmg_uv_spans = [{
                        "y": r[0], "x0": r[1], "x1": r[2],
                        "count": r[3],
                        "uv_left": _uv_at(r[1], r[0])
                        if r[3] else None,
                        "uv_right": _uv_at(r[2], r[0])
                        if r[3] else None,
                    } for r in dmg_rows]
                    dmg_runs = self._row_span_runs(
                        dmg_uv_spans,
                        max_error=disp.plan_uv_error_threshold,
                        max_runs=disp.plan_uv_max_runs)  # ph18
                # phase15 runs-only 省逐行面 (runs/合计不变),
                # row_runs 端点插值登记面同源:
                runs_only = runs_only_mode
                dmg_uncapped = self._row_span_runs(
                    dmg_uv_spans,
                    max_error=disp.plan_uv_error_threshold) \
                    if disp.plan_uv_max_runs is not None \
                    and not dmg_fast else dmg_runs
                dmg_tradeoff = self._uv_approx_tradeoff(
                    disp.plan_uv_error_threshold,
                    disp.plan_uv_max_runs,
                    len(dmg_uncapped), dmg_runs,
                    err_before_cap=max(
                        [r["uv_interp_max_error"]
                         for r in dmg_uncapped],
                        default=0),
                    margin_target_permille=disp.
                    plan_uv_error_margin_target_permille)  # ph22
                damage_row_coverage = {
                    "rows": [] if runs_only else dmg_rows,
                    "uv_row_spans": [] if runs_only
                    else dmg_uv_spans,
                    "row_runs": dmg_runs,
                    # phase16 短路/插值误差登记:
                    "fast_path": dmg_fast,
                    "uv_interp_max_error": max(
                        [r["uv_interp_max_error"]
                         for r in dmg_runs], default=0),
                    "row_runs_uv_interpolation":
                        "linear-endpoints",
                    "uv_approx_tradeoff": dmg_tradeoff,  # ph18
                    "covered_pixels": dmg_covered,
                    "bbox_pixels": dmg_bbox,
                    "coverage_permille": (
                        dmg_covered * 1000 // dmg_bbox
                        if dmg_bbox else 0),
                    "first_row": (dmg_nonzero[0]
                                  if dmg_nonzero else None),
                    "last_row": (dmg_nonzero[-1]
                                 if dmg_nonzero else None),
                    "max_row_width": max(
                        [r[3] for r in dmg_rows], default=0)}
            else:
                damage_row_coverage = {
                    "rows": [], "uv_row_spans": [], "row_runs": [],
                    "fast_path": False,  # phase16
                    "uv_interp_max_error": 0,
                    "uv_approx_tradeoff":
                        self._uv_approx_tradeoff(
                            disp.plan_uv_error_threshold,
                            disp.plan_uv_max_runs, 0, [],
                            err_before_cap=0,
                            margin_target_permille=disp.
                            plan_uv_error_margin_target_permille),
                    # phase22
                    "row_runs_uv_interpolation":
                        "linear-endpoints",  # phase15
                    "covered_pixels": 0,
                    "bbox_pixels": 0, "coverage_permille": 0,
                    "first_row": None, "last_row": None,
                    "max_row_width": 0}
            color_decision = self._color_decision(layer, disp)
            original_decision = self._color_decision(
                layer, disp, apply_brightness=False)
            items.append({
                "layer_id": layer.layer_id, "name": layer.name,
                "z": layer.z, "alpha_permille": alpha,
                "frame_no": frame_no, "dst": clipped,
                "crop": layer.crop,
                "source_size": source_size,
                "effective_crop": effective_crop,
                "crop_dst": crop_dst,
                "transform_matrix": matrix,
                "transform_matrix_inv": matrix_inv,
                "scale_permille": (_num(cum_x * 1000),
                                   _num(cum_y * 1000)),
                "transform_translation": (unclipped[0],
                                          unclipped[1]),
                "ancestor_crop_clip": ancestor_clip,
                "perspective": eff_persp,
                "own_perspective": own_persp,
                "ancestor_perspective": anc_persp,
                "projected_quad": projected_quad,
                "projection_clamped": proj_clamped,
                "projection_composite_order":
                    "perspective-local>scale>rotate>translate",
                "quad_uv_corners": quad_uv_corners,
                "quad_uv_samples": quad_uv_samples,
                "quad_uv_sampling": {
                    "mode": "perspective-correct",
                    "grid": (3, 3),
                    "per_pixel_api": "sample_plan_uv"},
                "quad_origin": (unclipped[0], unclipped[1]),
                "quad_local_size": (unclipped[2], unclipped[3]),
                "quad_coverage": quad_coverage,
                # phase15 runs-only 省逐行 spans 只留 runs:
                "plan_row_mode": disp.plan_row_mode,
                # phase16 行计划短路/插值误差登记:
                "row_plan_fast_path": (
                    "rect-runs" if quad_fast else
                    "scanline-approx" if runs_only_mode
                    and disp.plan_uv_error_threshold is not None
                    else "scanline" if runs_only_mode else "full"),
                "plan_uv_error_threshold":
                    disp.plan_uv_error_threshold,  # phase17
                "plan_uv_max_runs":
                    disp.plan_uv_max_runs,  # phase18
                "quad_uv_approx_tradeoff": quad_tradeoff,
                "quad_uv_interp_max_error": quad_interp_error,
                "quad_uv_row_spans": (
                    [] if disp.plan_row_mode == "runs-only"
                    else quad_uv_row_spans),
                # phase14 同宽连续行压缩 runs:
                "quad_uv_row_span_runs": quad_runs,
                "transform_matrix3x3": matrix3x3,
                "sample_crop": sample_crop,
                "alpha_chain": alpha_chain,
                "ancestor_alpha_permille": ancestor_alpha,
                "transform": effective_transform,
                "own_transform": layer.transform,
                "ancestor_transform": (
                    effective_transform - layer.transform) % 360,
                "damage": raw_damage,
                "damage_visible": damage_dst is not None,
                "damage_source_clipped": damage_source_clipped,
                "damage_quad": damage_quad,
                "damage_dst": damage_dst,
                "damage_row_coverage": damage_row_coverage,
                "acquire_fence_id": (
                    latched[layer.layer_id][3]
                    if layer.layer_id in latched else None),
                "new": layer.layer_id in latched,
                "parent_id": layer.parent_id,
                "depth": len(ancestors),
                "relative_to": layer.relative_to,
                "relative_z": layer.relative_z,
                "display_id": disp.display_id,
                "color_space": layer.color_space,
                "hdr_metadata": (dict(layer.hdr_metadata)
                                 if layer.hdr_metadata else None),
                "dataspace": layer.dataspace,
                "transfer": DATASPACES[layer.dataspace][1],
                "range": DATASPACES[layer.dataspace][2],
                "hdr10plus_metadata": (
                    self._validate_hdr10plus(
                        layer.hdr10plus_metadata)
                    if layer.hdr10plus_metadata else None),
                "brightness_permille":
                    brightness["effective_permille"],
                "brightness_requested_permille":
                    brightness["requested_permille"],
                "brightness_target_permille":
                    brightness["target_permille"],
                "brightness_ramp_pending":
                    brightness["ramp_pending"],
                "hdr_tier": brightness["hdr_tier"],
                "hdr_tier_raw": brightness["hdr_tier_raw"],
                "hdr_tier_pending":
                    brightness["hdr_tier_pending"],
                "hdr_downgraded":
                    color_decision != original_decision,
                "original_color_decision": original_decision,
                "color_decision": color_decision})
        return items

    @staticmethod
    def sample_plan_uv(item, x, y):
        """phase12 逐像素 UV 插值采样: 对计划项任意显示坐标
        (像素中心传 x+0.5/y+0.5) 做 perspective-correct 逆
        投影回 effective_crop 源 UV; 点在裁剪 dst 外或 quad
        外回 None。旧计划项缺 quad 字段亦回 None 不冒充。
        w 钳制区 (projection_clamped) 逆投影按未钳制式登记,
        非真 GPU 采样。"""
        try:
            dst = item["dst"]
            ox, oy = item["quad_origin"]
            lw, lh = item["quad_local_size"]
            ex, ey, ew, eh = item["effective_crop"]
            px, py = item["perspective"]
        except (KeyError, TypeError, ValueError):
            return None
        if lw <= 0 or lh <= 0 or ew <= 0 or eh <= 0:
            return None
        if not (dst[0] <= x < dst[0] + dst[2]
                and dst[1] <= y < dst[1] + dst[3]):
            return None
        rx, ry = Fraction(x).limit_denominator(10**9) - ox, \
            Fraction(y).limit_denominator(10**9) - oy
        denom = 1 - Fraction(px, 1000000) * rx \
            - Fraction(py, 1000000) * ry
        if denom <= 0:
            return None
        dx, dy = rx / denom, ry / denom
        if not (0 <= dx <= lw and 0 <= dy <= lh):
            return None

        def _q(fr):
            return fr.numerator if fr.denominator == 1 \
                else round(float(fr), 3)
        return (_q(ex + dx * ew / lw), _q(ey + dy * eh / lh))

    def vsync_tick(self, now_ns, display_id=0):
        """一拍 vsync: latch 到期且 acquire fence 已 signal 的
        buffer (同层多帧取最新 ready, 旧 ready 帧 release 计
        dropped; fence 未 signal 的旧帧留待 signal 后作 stale
        丢弃, 不回退 current; fence error 帧丢弃计
        fence_errors)。被替换 current 与 dropped 帧产 release
        fence (signal 时刻=sched/now), 合成产 present fence。
        power=off: -EBUSY 零推进。sink 硬错误: 整拍回滚不
        latch 不计数不产 fence。无可见帧: 只记 tick 不 present,
        但 stale/error 丢弃照常提交。"""
        disp = self._display(display_id)
        if disp.power == "off":
            raise SFError(EBUSY, "display-off")
        if disp.last_tick_ns is not None \
                and now_ns <= disp.last_tick_ns:
            raise SFError(EINVAL, "vsync-not-monotonic")
        # phase13: 亮度 ramp/HDR 档迟滞在 tick 边界先推进,
        # 本拍计划即用推进后有效亮度/登记档; sink 硬错误整拍
        # 回滚含本面 (快照恢复, 零推进口径不变)。
        bright_snapshot = (
            disp.brightness_ramp_current_permille,
            disp.brightness_ramp_steps,
            disp.hdr_tier_current, disp.hdr_tier_switches,
            # phase14 曲线段状态同回滚:
            disp.brightness_ramp_segment_from,
            disp.brightness_ramp_segment_to,
            disp.brightness_ramp_segment_elapsed,
            # phase15 投票 age/衰减/过期面同回滚:
            dict(disp.brightness_votes),
            dict(disp.brightness_vote_weights),
            dict(disp.brightness_vote_ages),
            dict(disp.brightness_vote_ttl),
            dict(disp.brightness_vote_decay),
            disp.brightness_votes_expired_total,
            disp.brightness_votes_decay_expired_total,
            list(disp.brightness_last_expired_voters),
            # phase16 预警面同回滚:
            dict(disp.brightness_vote_warn),
            {k: set(v) for k, v in
             disp.brightness_vote_warned.items()},
            disp.brightness_vote_warnings_total,
            list(disp.brightness_last_warned_voters),
            # phase17 多档预警面同回滚:
            {k: list(v) for k, v in
             disp.brightness_vote_warn_levels.items()},
            dict(disp.brightness_vote_warnings_by_level),
            {k: list(v) for k, v in
             disp.brightness_last_warned_levels.items()},
            # phase19 预警分组历史同回滚:
            [{"seq": e["seq"], "tick": e["tick"],
              "groups": {lv: list(vs) for lv, vs
                         in e["groups"].items()},
              "voters": list(e["voters"])}
             for e in disp.brightness_warning_group_history],
            disp.brightness_warning_group_history_total)
        self._brightness_tick(disp)
        latched, stale, blocked = {}, [], 0
        for layer in self.layers.values():
            if layer.display_id != display_id:
                continue
            ready = []
            for pend in layer.pending:
                if pend[2] > now_ns:
                    continue
                fid = pend[4]
                status = "signaled" if fid is None else \
                    self._fence_eval(self.fences[fid], now_ns)[0]
                if status == "pending":
                    if pend[1] > layer.current_frame:
                        blocked += 1
                    continue
                if status == "error" or \
                        pend[1] < layer.current_frame:
                    stale.append((layer.layer_id, pend, status))
                else:
                    ready.append(pend)
            if ready:
                latched[layer.layer_id] = ready[-1]
        plan = self._plan({lid: (p[0], p[1], p[3], p[4])
                           for lid, p in latched.items()}, disp)
        rc = sched = seq = None
        if plan:
            rc, sched, seq = self.sink.present_vsync(
                disp.surface_handle, now_ns, plan)
            if rc not in (0, ENODEV):
                (disp.brightness_ramp_current_permille,
                 disp.brightness_ramp_steps,
                 disp.hdr_tier_current,
                 disp.hdr_tier_switches,
                 disp.brightness_ramp_segment_from,
                 disp.brightness_ramp_segment_to,
                 disp.brightness_ramp_segment_elapsed,
                 disp.brightness_votes,
                 disp.brightness_vote_weights,
                 disp.brightness_vote_ages,
                 disp.brightness_vote_ttl,
                 disp.brightness_vote_decay,
                 disp.brightness_votes_expired_total,
                 disp.brightness_votes_decay_expired_total,
                 disp.brightness_last_expired_voters,
                 disp.brightness_vote_warn,
                 disp.brightness_vote_warned,
                 disp.brightness_vote_warnings_total,
                 disp.brightness_last_warned_voters,
                 disp.brightness_vote_warn_levels,
                 disp.brightness_vote_warnings_by_level,
                 disp.brightness_last_warned_levels,
                 disp.brightness_warning_group_history,
                 disp.brightness_warning_group_history_total) \
                    = bright_snapshot
                raise SFError(rc, "gpu-sink")  # 零推进, 可重试
        # 提交拍: 时钟/计数/latch/release/fence
        disp.tick_count += 1
        self._refresh_tick(disp)   # phase9 pending 切换 tick 边界落
        # phase15 确认超时先回收 (提交段), 再 phase13 latch:
        sideband_timeouts = self._reclaim_sideband_timeouts(
            disp, now_ns)
        # phase13 sideband vsync latch (提交段, sink 失败不 latch)
        sideband_latched = self._latch_sideband_frames(disp, now_ns)
        if disp.last_tick_ns is not None:
            gap = (now_ns - disp.last_tick_ns) // disp.period_ns
            if gap > 1:
                self.missed_vsync += gap - 1
        disp.last_tick_ns = now_ns
        if display_id == 0:
            self.last_tick_ns = now_ns
        self.clock.now_ms = now_ns // 1_000_000
        self.ticks += 1
        self.fence_blocked += blocked
        release_fences = []
        sig_t = sched if (plan and rc == 0 and sched) else now_ns
        for layer_id, pend, status in stale:
            layer = self.layers[layer_id]
            if pend not in layer.pending:
                continue
            layer.pending.remove(pend)
            layer.queue.acquire(pend[0])
            layer.queue.release(pend[0])
            layer.dropped += 1
            if status == "error":
                self.fence_errors += 1
            self.release_log.append((layer_id, pend[1], now_ns))
            self._producer_buffers_released(
                layer, pend[0], pend[1], "stale-drop",
                "compositor")  # phase12 对端
            self._release_fence(layer_id, pend[1], now_ns,
                                release_fences)
        for layer_id, (slot, frame_no, _d, _dmg, fid) in \
                latched.items():
            layer = self.layers[layer_id]
            kept = []
            for old in layer.pending:
                if old[1] < frame_no and old[4] is not None and \
                        self._fence_eval(self.fences[old[4]],
                                         now_ns)[0] == "pending":
                    kept.append(old)   # signal 后 stale 丢弃
                elif old[1] < frame_no:
                    layer.queue.acquire(old[0])
                    layer.queue.release(old[0])
                    layer.dropped += 1
                    self.release_log.append(
                        (layer_id, old[1], now_ns))
                    self._producer_buffers_released(
                        layer, old[0], old[1], "dropped",
                        "compositor")  # phase12 对端
                    self._release_fence(layer_id, old[1], now_ns,
                                        release_fences)
                elif old[1] > frame_no:
                    kept.append(old)
            layer.pending = kept
            layer.queue.acquire(slot)
            if layer.current_slot is not None:
                layer.queue.release(layer.current_slot)
                self.release_log.append(
                    (layer_id, layer.current_frame, now_ns))
                self._producer_buffers_released(
                    layer, layer.current_slot,
                    layer.current_frame, "replaced",
                    "compositor")  # phase12 对端
                self._release_fence(layer_id, layer.current_frame,
                                    sig_t, release_fences)
            layer.current_slot = slot
            layer.current_frame = frame_no
            layer.current_fence_id = fid
        if not plan:
            return {"tick": self.ticks, "plan": [],
                    "display_id": display_id,
                    "presented": None, "first_frame": False,
                    "release_fences": release_fences,
                    "present_fence_id": None,
                    "sideband_latched": sideband_latched,
                    "sideband_confirm_timeouts":
                        sideband_timeouts,  # phase15
                    "fence_blocked": blocked}
        present_fence_id = self._new_fence(
            "present", frame_no=seq or 0, signal_time_ns=sig_t)
        self.composites += 1
        onscreen = rc == 0
        if onscreen:
            self.presented_onscreen += 1
            if self.first_frame_onscreen_ns is None:
                self.first_frame_onscreen_ns = now_ns
                self.events.append(("first_frame_onscreen", now_ns, seq))
        else:
            self.presented_offscreen += 1
        first = self.first_frame_ns is None
        if first:
            self.first_frame_ns = now_ns
            self.events.append(("first_frame", now_ns, seq))
        if disp.first_frame_ns is None:
            disp.first_frame_ns = now_ns
        self._decide("composite", str(self.composites))
        return {"tick": self.ticks, "plan": plan,
                "display_id": display_id,
                "presented": "onscreen" if onscreen else "offscreen",
                "sched_ns": sched, "frame_seq": seq,
                "first_frame": first,
                "release_fences": release_fences,
                "present_fence_id": present_fence_id,
                "sideband_latched": sideband_latched,
                "sideband_confirm_timeouts":
                    sideband_timeouts,  # phase15
                "fence_blocked": blocked}

    # ---- phase6 binder ISurfaceComposer 接口登记/分发 ----
    @staticmethod
    def binder_interface():
        """接口登记表: descriptor + 方法/模型事务码/oneway 面。"""
        return {"descriptor": BINDER_DESCRIPTOR,
                "methods": [{"code": i + 1, "name": m[0],
                             "oneway_allowed": m[1],
                             "required": list(m[2]),
                             "optional": list(m[3])}
                            for i, m in enumerate(BINDER_METHODS)]}

    def _binder_dispatch(self, name, payload):
        if name == "ping":
            return {"descriptor": BINDER_DESCRIPTOR, "alive": True}
        if name == "create_display":
            return {"display_id": self.add_display(**payload)}
        if name == "destroy_display":
            return {"display_id":
                    self.remove_display(payload["display_id"])}
        if name == "create_layer":
            if "frame" in payload and payload["frame"] is not None:
                payload = dict(payload,
                               frame=tuple(payload["frame"]))
            return {"layer_id": self.create_layer(**payload)}
        if name == "destroy_layer":
            return {"layer_id":
                    self.delete_layer(payload["layer_id"])}
        if name == "set_transaction_state":
            ops = []
            for op in payload["ops"]:
                if not isinstance(op, (list, tuple)) or len(op) != 3:
                    raise SFError(EINVAL, "txn-op-shape")
                ops.append((op[0], op[1], op[2]))
            return {"txn_generation": self.apply_transaction(ops)}
        if name == "get_display_state":
            return self.display_state(payload["display_id"])
        if name == "list_displays":
            return {"display_ids": self.list_displays()}
        if name == "set_display_power":
            return {"mode": self.set_power(payload["mode"],
                                           payload["display_id"])}
        if name == "capture_display":
            disp = self._display(payload["display_id"])
            if disp.power == "off":
                raise SFError(EBUSY, "display-off")
            plan = self._plan({}, disp)   # 只快照 current, 不 present
            return {"display_id": disp.display_id, "plan": plan,
                    "layer_count": len(plan),
                    "first_frame_ns": disp.first_frame_ns}
        if name == "get_layer_state":
            return self.layer_state(payload["layer_id"])
        if name == "get_stats":
            return self.stats()
        if name == "vote_refresh_rate":
            return self.vote_refresh_rate(
                payload["display_id"], payload["voter"],
                payload["hz"],
                policy=payload.get("policy", "default"),
                min_hz=payload.get("min_hz"),
                max_hz=payload.get("max_hz"),
                seamless=payload.get("seamless", False))
        if name == "clear_refresh_vote":
            return self.clear_refresh_vote(
                payload["display_id"], payload["voter"])
        if name == "vote_brightness":  # phase12/14/15
            return self.vote_brightness(
                payload["display_id"], payload["voter"],
                payload["permille"],
                weight=payload.get("weight", 1),
                ttl_ticks=payload.get("ttl_ticks"),
                weight_decay=payload.get("weight_decay", 0),
                warn_before_ticks=payload.get(
                    "warn_before_ticks"))  # phase16
        if name == "clear_brightness_vote":
            return self.clear_brightness_vote(
                payload["display_id"], payload["voter"])
        if name == "set_doze_brightness_cap":
            return self.set_doze_brightness_cap(
                payload["display_id"], payload["permille"])
        if name == "set_brightness_ramp":  # phase13
            return self.set_brightness_ramp(
                payload["display_id"], payload["step_permille"])
        if name == "set_hdr_tier_hysteresis":
            return self.set_hdr_tier_hysteresis(
                payload["display_id"], payload["band_permille"])
        if name == "set_brightness_ramp_curve":  # phase14
            return self.set_brightness_ramp_curve(
                payload["display_id"], payload["curve"],
                duration_ticks=payload.get("duration_ticks", 0))
        if name == "set_brightness_ramp_preset":  # phase15
            return self.set_brightness_ramp_preset(
                payload["display_id"], payload["preset"],
                hz=payload.get("hz"),
                duration_ms=payload.get("duration_ms"),
                rescale_on_refresh=payload.get(
                    "rescale_on_refresh", False))  # phase18
        if name == "set_plan_row_mode":  # phase15
            return self.set_plan_row_mode(
                payload["display_id"], payload["mode"])
        if name == "set_plan_uv_error_threshold":  # phase17
            return self.set_plan_uv_error_threshold(
                payload["display_id"],
                threshold=payload.get("threshold"))
        if name == "set_plan_uv_max_runs":  # phase18
            return self.set_plan_uv_max_runs(
                payload["display_id"],
                max_runs=payload.get("max_runs"))
        if name == "set_plan_uv_error_margin_target":  # ph22
            return self.set_plan_uv_error_margin_target(
                payload["display_id"],
                permille=payload.get("permille"))
        raise SFError(UNKNOWN_TRANSACTION, "binder-method")

    def binder_transact(self, code_or_name, payload=None,
                        caller_uid=0, caller_pid=0, oneway=False,
                        descriptor=None):
        """模型 binder transact: interface token 校验、未知事务码
        UNKNOWN_TRANSACTION、payload 必填/未知键严格校验 (parcel
        面)、caller 身份登记、SELinux 只放行。oneway 仅登记面
        允许, 执行错误只登记 binder_oneway_errors 不回抛、无
        result 回包; 同步面错误原样抛 SFError。"""
        if descriptor is not None and descriptor != BINDER_DESCRIPTOR:
            raise SFError(EINVAL, "interface-token")
        if isinstance(code_or_name, str):
            spec = BINDER_BY_NAME.get(code_or_name)
            if spec is None:
                raise SFError(UNKNOWN_TRANSACTION, "binder-method")
            code, oneway_ok, required, optional = spec
            name = code_or_name
        else:
            method = BINDER_BY_CODE.get(code_or_name)
            if method is None:
                raise SFError(UNKNOWN_TRANSACTION, "binder-code")
            code = code_or_name
            name, oneway_ok, required, optional = method
        if oneway and not oneway_ok:
            raise SFError(EINVAL, "binder-oneway-not-allowed")
        payload = {} if payload is None else payload
        if not isinstance(payload, dict) \
                or set(required) - set(payload) \
                or set(payload) - set(required) - set(optional):
            raise SFError(EINVAL, "binder-payload")
        self.decisions.append(
            {"class": "surfaceflinger", "perm": "binder:" + name,
             "target": BINDER_DESCRIPTOR, "granted": 1,
             "caller_uid": caller_uid, "caller_pid": caller_pid})
        try:
            result = self._binder_dispatch(name, dict(payload))
        except SFError as e:
            self.binder_log.append(
                (code, name, caller_uid, caller_pid, bool(oneway),
                 e.errno))
            if oneway:
                self.binder_oneway_errors.append(
                    {"code": code, "name": name, "errno": e.errno,
                     "detail": e.detail, "caller_uid": caller_uid,
                     "caller_pid": caller_pid})
                return {"code": code, "name": name, "oneway": True,
                        "status": e.errno, "result": None}
            raise
        self.binder_log.append(
            (code, name, caller_uid, caller_pid, bool(oneway), 0))
        return {"code": code, "name": name, "oneway": bool(oneway),
                "status": 0, "result": None if oneway else result}

    # ---- phase7 IGraphicBufferProducer binder 登记/分发 ----
    @staticmethod
    def producer_interface():
        return {"descriptor": PRODUCER_DESCRIPTOR,
                "methods": [{"code": i + 1, "name": m[0],
                             "oneway_allowed": m[1],
                             "required": list(m[2]),
                             "optional": list(m[3])}
                            for i, m in enumerate(PRODUCER_METHODS)]}

    def _negotiate_buffer(self, layer, width=None, height=None,
                          fmt=None, usage=None):
        """phase8 分配参数协商: 缺省取层默认面 (默认尺寸缺省为
        frame 尺寸, frame 无面积取所属显示尺寸); format/usage
        未知、尺寸越界、YV12 奇数尺寸响亮拒。IMPLEMENTATION_
        DEFINED 按 usage 解析 (编码/相机 -> YV12, 余 -> RGBA_8888)。
        stride/分配字节为模型登记口径, 非真 gralloc。"""
        disp = self.displays[layer.display_id]
        width = layer.producer_default_width if width is None \
            else width
        height = layer.producer_default_height if height is None \
            else height
        if width is None:
            width = layer.frame[2] or disp.width
        if height is None:
            height = layer.frame[3] or disp.height
        fmt = layer.producer_default_format if fmt is None else fmt
        if usage is None:
            usage = layer.producer_default_usage
        elif isinstance(usage, str):
            usage = tuple(u for u in usage.split("|") if u)
        elif isinstance(usage, (list, tuple)):
            usage = tuple(usage)
        else:
            raise SFError(EINVAL, "buffer-usage")
        if not usage or any(u not in BUFFER_USAGES for u in usage):
            raise SFError(EINVAL, "buffer-usage")
        usage = tuple(u for u in BUFFER_USAGES if u in usage)
        if fmt not in BUFFER_FORMATS:
            raise SFError(EINVAL, "buffer-format")
        for dim in (width, height):
            if not isinstance(dim, int) or isinstance(dim, bool) \
                    or not (1 <= dim <= BUFFER_MAX_DIM):
                raise SFError(EINVAL, "buffer-size")
        if width * height > BUFFER_MAX_PIXELS:
            raise SFError(EINVAL, "buffer-size")
        resolved = fmt
        if fmt == "IMPLEMENTATION_DEFINED":
            resolved = "YV12" if ("VIDEO_ENCODER" in usage
                                  or "CAMERA_OUTPUT" in usage) \
                else "RGBA_8888"
        if resolved == "YV12":
            if width % 2 or height % 2:
                raise SFError(EINVAL, "buffer-yv12-even")
            stride = (width + 15) // 16 * 16
            allocation = stride * height * 3 // 2
        else:
            bpp = BUFFER_FORMATS[resolved]
            stride = (width * bpp + 63) // 64 * 64
            allocation = stride * height
        return {"width": width, "height": height, "format": fmt,
                "resolved_format": resolved,
                "usage": list(usage), "stride_bytes": stride,
                "allocation_bytes": allocation}

    def _producer_default_buffer(self, layer):
        return self._negotiate_buffer(layer)

    def _producer_dispatch(self, layer, name, payload, caller):
        if name == "ping":
            return {"descriptor": PRODUCER_DESCRIPTOR,
                    "alive": True, "layer_id": layer.layer_id}
        if name == "connect":
            api = payload.get("api", "egl")
            if api not in PRODUCER_APIS:
                raise SFError(EINVAL, "producer-api")
            if layer.producer_connected:
                raise SFError(EBUSY, "producer-already-connected")
            # phase8: connect 可带分配参数, 先协商校验坏参不连接
            # phase12: 可带 buffers-released 对端 listener
            rel_listener = self._validate_listener(
                payload.get("buffers_released_listener"),
                "producer-buffers-released-listener")
            params = self._negotiate_buffer(
                layer, payload.get("width"), payload.get("height"),
                payload.get("format"), payload.get("usage"))
            layer.producer_connected = True
            layer.producer_buffers_released_listener = rel_listener
            layer.producer_api = api
            layer.producer_caller = caller
            layer.producer_default_width = params["width"]
            layer.producer_default_height = params["height"]
            layer.producer_default_format = params["format"]
            layer.producer_default_usage = tuple(params["usage"])
            return {"connected": True, "api": api,
                    "buffers_released_listener": rel_listener,
                    "max_buffer_count":
                        layer.queue.max_buffer_count,
                    "default_buffer": params}
        if name == "get_buffer_state":
            return {"layer_id": layer.layer_id,
                    "connected": layer.producer_connected,
                    "api": layer.producer_api,
                    "dequeued": sorted(layer.producer_dequeued),
                    "max_dequeued": layer.producer_max_dequeued
                    or layer.queue.max_buffer_count,
                    "max_buffer_count":
                        layer.queue.max_buffer_count,
                    "pending": len(layer.pending),
                    "current_frame": layer.current_frame,
                    "default_buffer":
                        self._producer_default_buffer(layer),
                    "allocations": {
                        str(k): dict(v) for k, v
                        in layer.producer_allocations.items()},
                    "reallocations": layer.producer_reallocations,
                    "buffers_released_listener":
                        layer.producer_buffers_released_listener,
                    "unread_buffers_released":
                        len(layer.producer_buffers_released_events)}
        if not layer.producer_connected:
            raise SFError(ENODEV, "producer-not-connected")
        if name == "disconnect":
            cancelled = sorted(layer.producer_dequeued)
            for slot in cancelled:
                layer.queue.cancel(slot)   # 未 queue 槽真回 FREE
            layer.producer_dequeued.clear()
            layer.producer_connected = False
            layer.producer_api = None
            layer.producer_caller = None
            # phase8: 默认分配参数重置, 已分配登记保留 (重连同槽
            # 参数变化计重分配, 不冒充新分配)
            layer.producer_default_width = None
            layer.producer_default_height = None
            layer.producer_default_format = "RGBA_8888"
            layer.producer_default_usage = BUFFER_DEFAULT_USAGE
            # phase12: 对端 listener/未读事件真清 (total 保留)
            layer.producer_buffers_released_listener = None
            layer.producer_buffers_released_events.clear()
            return {"connected": False, "cancelled": cancelled}
        if name in ("set_default_buffer_size",
                    "set_default_buffer_format", "set_usage"):
            # 先按合并后参数协商校验, 坏参默认面不变
            params = self._negotiate_buffer(
                layer,
                payload.get("width"), payload.get("height"),
                payload.get("format"), payload.get("usage"))
            layer.producer_default_width = params["width"]
            layer.producer_default_height = params["height"]
            layer.producer_default_format = params["format"]
            layer.producer_default_usage = tuple(params["usage"])
            return {"default_buffer": params}
        if name == "set_max_dequeued_buffer_count":
            count = payload["count"]
            if not isinstance(count, int) \
                    or isinstance(count, bool) \
                    or not (1 <= count
                            <= layer.queue.max_buffer_count):
                raise SFError(EINVAL, "max-dequeued")
            if count < len(layer.producer_dequeued):
                raise SFError(EBUSY, "max-dequeued-below-outstanding")
            layer.producer_max_dequeued = count
            return {"max_dequeued": count}
        if name == "dequeue_buffer":
            # phase8: 先协商校验 (坏参不消费槽), 再取槽登记分配;
            # 同槽参数变化 generation+1 计重分配, 同参复用不计。
            params = self._negotiate_buffer(
                layer, payload.get("width"), payload.get("height"),
                payload.get("format"), payload.get("usage"))
            limit = layer.producer_max_dequeued \
                or layer.queue.max_buffer_count
            if len(layer.producer_dequeued) >= limit:
                raise SFError(EBUSY, "max-dequeued-reached")
            slot = self.dequeue_buffer(layer.layer_id)
            layer.producer_dequeued.add(slot)
            old = layer.producer_allocations.get(slot)
            keys = ("width", "height", "format", "resolved_format",
                    "usage")
            reallocated = old is not None and any(
                old[k] != params[k] for k in keys)
            generation = (old["generation"] + 1 if reallocated
                          else old["generation"] if old else 1)
            if reallocated:
                layer.producer_reallocations += 1
            params = dict(params, generation=generation)
            layer.producer_allocations[slot] = params
            return dict(params, slot=slot,
                        usage="|".join(params["usage"]),
                        reallocated=reallocated)
        if name in ("queue_buffer", "cancel_buffer"):
            slot = payload["slot"]
            if slot not in layer.producer_dequeued:
                raise SFError(EINVAL, "slot-not-dequeued-by-producer")
            if name == "cancel_buffer":
                self.cancel_buffer(layer.layer_id, slot)
                layer.producer_dequeued.discard(slot)
                return {"slot": slot, "cancelled": True}
            damage = payload.get("damage")
            frame_no = self.queue_buffer(
                layer.layer_id, slot,
                desired_present_ns=payload.get("desired_present_ns"),
                damage=tuple(damage) if damage else None,
                acquire_fence_id=payload.get("acquire_fence_id"))
            layer.producer_dequeued.discard(slot)
            return {"slot": slot, "frame_no": frame_no,
                    "buffer": dict(
                        layer.producer_allocations.get(slot) or {})}
        if name == "set_buffers_released_listener":  # phase12
            listener = self._validate_listener(
                payload["listener"],
                "producer-buffers-released-listener")
            layer.producer_buffers_released_listener = listener
            self._decide("producer_buffers_released_listener",
                         layer.name)
            return {"listener": listener,
                    "unread_buffers_released":
                        len(layer.producer_buffers_released_events)}
        if name == "poll_buffers_released":
            events = [dict(e) for e in
                      layer.producer_buffers_released_events]
            layer.producer_buffers_released_events.clear()
            return {"count": len(events), "events": events}
        if name == "queue_sideband_frame":
            # phase12 sideband 帧时序入队: 须 consumer 已设
            # sideband 流, pts 严格单调, duration 缺省按流 fps
            # (无 fps 取所属显示周期); 只登记时序非真流帧。
            stream = layer.consumer_sideband_stream
            if stream is None:
                raise SFError(ENODEV, "sideband-stream-absent")
            pts = payload["pts_ns"]
            duration = payload.get("duration_ns")
            if duration is None:
                duration = 1_000_000_000 // stream["fps"] \
                    if stream.get("fps") else \
                    self.displays[layer.display_id].period_ns
            if not isinstance(pts, int) or isinstance(pts, bool) \
                    or pts < 0 \
                    or not isinstance(duration, int) \
                    or isinstance(duration, bool) or duration <= 0:
                raise SFError(EINVAL, "sideband-frame-timing")
            if layer.consumer_sideband_last_pts_ns is not None \
                    and pts <= layer.consumer_sideband_last_pts_ns:
                raise SFError(EINVAL, "sideband-pts-not-monotonic")
            frame = {"seq": layer.consumer_sideband_next_seq,
                     "pts_ns": pts, "duration_ns": duration,
                     "end_ns": pts + duration,
                     "stream_name": stream["name"]}
            layer.consumer_sideband_frames.append(frame)
            layer.consumer_sideband_last_pts_ns = pts
            layer.consumer_sideband_next_seq += 1
            layer.consumer_sideband_queued += 1
            self._decide("producer_sideband_frame", layer.name)
            return dict(frame,
                        pending=len(layer.consumer_sideband_frames))
        raise SFError(UNKNOWN_TRANSACTION, "producer-method")

    def producer_transact(self, layer_id, code_or_name, payload=None,
                          caller_uid=0, caller_pid=0, oneway=False,
                          descriptor=None):
        """模型 producer transact: token/未知码/payload 严格校验、
        caller 登记、只放行; oneway 仅 disconnect/cancel, 错误
        只登记不回抛。层不存在 ENOENT (oneway 同登记面)。"""
        layer = self._layer(layer_id)
        if descriptor is not None \
                and descriptor != PRODUCER_DESCRIPTOR:
            raise SFError(EINVAL, "interface-token")
        if isinstance(code_or_name, str):
            spec = PRODUCER_BY_NAME.get(code_or_name)
            if spec is None:
                raise SFError(UNKNOWN_TRANSACTION, "producer-method")
            code, oneway_ok, required, optional = spec
            name = code_or_name
        else:
            method = PRODUCER_BY_CODE.get(code_or_name)
            if method is None:
                raise SFError(UNKNOWN_TRANSACTION, "producer-code")
            code = code_or_name
            name, oneway_ok, required, optional = method
        if oneway and not oneway_ok:
            raise SFError(EINVAL, "producer-oneway-not-allowed")
        payload = {} if payload is None else payload
        if not isinstance(payload, dict) \
                or set(required) - set(payload) \
                or set(payload) - set(required) - set(optional):
            raise SFError(EINVAL, "producer-payload")
        self.decisions.append(
            {"class": "surfaceflinger", "perm": "producer:" + name,
             "target": PRODUCER_DESCRIPTOR, "granted": 1,
             "caller_uid": caller_uid, "caller_pid": caller_pid})
        try:
            result = self._producer_dispatch(
                layer, name, dict(payload), (caller_uid, caller_pid))
        except SFError as e:
            self.producer_log.append(
                (layer_id, code, name, caller_uid, caller_pid,
                 bool(oneway), e.errno))
            if oneway:
                self.producer_oneway_errors.append(
                    {"layer_id": layer_id, "code": code,
                     "name": name, "errno": e.errno,
                     "detail": e.detail,
                     "caller_uid": caller_uid,
                     "caller_pid": caller_pid})
                return {"code": code, "name": name, "oneway": True,
                        "status": e.errno, "result": None}
            raise
        self.producer_log.append(
            (layer_id, code, name, caller_uid, caller_pid,
             bool(oneway), 0))
        return {"code": code, "name": name, "oneway": bool(oneway),
                "status": 0, "result": None if oneway else result}

    # ---- phase9 IGraphicBufferConsumer binder 登记/分发 ----
    @staticmethod
    def consumer_interface():
        return {"descriptor": CONSUMER_DESCRIPTOR,
                "methods": [{"code": i + 1, "name": m[0],
                             "oneway_allowed": m[1],
                             "required": list(m[2]),
                             "optional": list(m[3])}
                            for i, m in enumerate(CONSUMER_METHODS)]}

    @staticmethod
    def _validate_listener(listener, detail="frame-available-listener"):
        if listener is not None and (not isinstance(listener, str)
                                     or not listener):
            raise SFError(EINVAL, detail)
        return listener

    @staticmethod
    def _validate_sideband(stream):
        """phase11 sideband stream 登记校验: None 真清; dict 须
        name 非空, 可选 format (已知格式名) 与 width/height
        正整数, 未知键响亮拒。phase12 可选 fps 1..240 作
        sideband 帧缺省时长面。只登记不建真流。"""
        if stream is None:
            return None
        if not isinstance(stream, dict) \
                or set(stream) - {"name", "format", "width",
                                  "height", "fps"} \
                or not isinstance(stream.get("name"), str) \
                or not stream["name"]:
            raise SFError(EINVAL, "sideband-stream")
        if "format" in stream \
                and stream["format"] not in BUFFER_FORMATS:
            raise SFError(EINVAL, "sideband-format")
        for key in ("width", "height"):
            if key in stream and (not isinstance(stream[key], int)
                                  or isinstance(stream[key], bool)
                                  or not (1 <= stream[key]
                                          <= BUFFER_MAX_DIM)):
                raise SFError(EINVAL, "sideband-geometry")
        if "fps" in stream and (not isinstance(stream["fps"], int)
                                or isinstance(stream["fps"], bool)
                                or not (1 <= stream["fps"] <= 240)):
            raise SFError(EINVAL, "sideband-fps")
        return dict(stream)

    def _consumer_buffers_released(self, layer, slot, frame_no,
                                   reason):
        """phase11 onBuffersReleased 登记面: listener 在册时逐
        buffer 记事件入未读队列 (poll 真排空), 非真 binder
        回调跨进程。disconnect/abandon 释放亦记, 事件随回包
        与 stats 可见, 断开后未读队列真清。phase12 同步镜像
        producer 对端 (consumer listener 缺席亦镜像)。"""
        self._producer_buffers_released(
            layer, slot, frame_no, reason, "consumer")
        if not layer.consumer_buffers_released_listener:
            return None
        layer.consumer_buffers_released_total += 1
        event = {"listener":
                 layer.consumer_buffers_released_listener,
                 "slot": slot, "frame_no": frame_no,
                 "reason": reason,
                 "seq": layer.consumer_buffers_released_total}
        layer.consumer_buffers_released_events.append(event)
        return event

    def _consumer_frame_available(self, layer, frame_no,
                                  initial=False):
        """phase10 onFrameAvailable 登记面: listener 在册时逐帧记
        事件入未读队列 (poll 真排空), 非真 binder 回调跨进程。"""
        if not layer.consumer_connected or not layer.consumer_listener:
            return None
        layer.consumer_frame_available_total += 1
        event = {"listener": layer.consumer_listener,
                 "frame_no": frame_no,
                 "pending_count": len(layer.pending),
                 "initial": bool(initial),
                 "seq": layer.consumer_frame_available_total}
        layer.consumer_events.append(event)
        return event

    def _consumer_state(self, layer):
        return {"layer_id": layer.layer_id,
                "connected": layer.consumer_connected,
                "consumer_name": layer.consumer_name,
                "acquired": sorted(layer.consumer_acquired),
                "detached": sorted(layer.consumer_detached),
                "max_acquired": layer.consumer_max_acquired
                or layer.queue.max_buffer_count,
                "pending": len(layer.pending),
                "current_frame": layer.current_frame,
                "listener": layer.consumer_listener,
                "unread_frame_available": len(layer.consumer_events),
                "buffers_released_listener":
                    layer.consumer_buffers_released_listener,
                "unread_buffers_released":
                    len(layer.consumer_buffers_released_events),
                "sideband_stream": (
                    dict(layer.consumer_sideband_stream)
                    if layer.consumer_sideband_stream else None),
                "sideband_timing": self._sideband_timing(layer),
                "abandoned": layer.consumer_abandoned,
                "abandoned_frames": layer.consumer_abandoned_frames}

    def _consumer_dispatch(self, layer, name, payload, caller):
        if name == "ping":
            return {"descriptor": CONSUMER_DESCRIPTOR,
                    "alive": True, "layer_id": layer.layer_id}
        if name == "get_consumer_state":
            return self._consumer_state(layer)
        if name == "consumer_connect":
            if layer.consumer_connected:
                raise SFError(EBUSY, "consumer-already-connected")
            cname = payload.get("consumer_name")
            if cname is not None and not isinstance(cname, str):
                raise SFError(EINVAL, "consumer-name")
            listener = self._validate_listener(
                payload.get("frame_available_listener"))
            rel_listener = self._validate_listener(
                payload.get("buffers_released_listener"),
                "buffers-released-listener")
            sideband = self._validate_sideband(
                payload.get("sideband_stream"))
            layer.consumer_connected = True
            layer.consumer_name = cname
            layer.consumer_caller = caller
            layer.consumer_listener = listener
            layer.consumer_buffers_released_listener = rel_listener
            layer.consumer_sideband_stream = sideband
            if sideband is not None:
                layer.consumer_sideband_sets += 1
            layer.consumer_abandoned = False
            if listener and layer.pending:
                self._consumer_frame_available(
                    layer, layer.pending[0][1], initial=True)
            return {"connected": True, "consumer_name": cname,
                    "listener": listener,
                    "buffers_released_listener": rel_listener,
                    "sideband_stream": (dict(sideband)
                                        if sideband else None),
                    "max_buffer_count":
                        layer.queue.max_buffer_count}
        if not layer.consumer_connected:
            raise SFError(ENODEV, "consumer-not-connected")
        if name == "consumer_disconnect":
            # 自动释放已 acquire (产 release fence) 并重挂 detached,
            # 不留悬空槽; 计数登记回包 (oneway 时不回包)
            released = sorted(layer.consumer_acquired)
            out, rel_events = [], []
            for slot in released:
                frame_no = layer.consumer_acquired.pop(slot)
                layer.queue.release(slot)
                self.release_log.append(
                    (layer.layer_id, frame_no, self._now_ns()))
                self._release_fence(layer.layer_id, frame_no,
                                    self._now_ns(), out)
                ev = self._consumer_buffers_released(
                    layer, slot, frame_no, "disconnect")
                if ev:
                    rel_events.append(dict(ev))
            reattached = sorted(layer.consumer_detached)
            for slot in reattached:
                if layer.queue.slots.get(slot) == "DETACHED":
                    layer.queue.slots[slot] = "FREE"
            layer.consumer_detached.clear()
            layer.consumer_connected = False
            layer.consumer_name = None
            layer.consumer_caller = None
            layer.consumer_max_acquired = 0
            layer.consumer_listener = None
            layer.consumer_events.clear()
            layer.consumer_buffers_released_listener = None
            layer.consumer_buffers_released_events.clear()
            layer.consumer_sideband_stream = None
            self._drop_sideband_frames(layer)  # phase12
            return {"connected": False, "released": released,
                    "reattached": reattached,
                    "buffers_released": rel_events}
        if name == "set_max_acquired_buffer_count":
            count = payload["count"]
            if not isinstance(count, int) \
                    or isinstance(count, bool) \
                    or not (1 <= count
                            <= layer.queue.max_buffer_count):
                raise SFError(EINVAL, "max-acquired")
            if count < len(layer.consumer_acquired):
                raise SFError(EBUSY, "max-acquired-below-outstanding")
            layer.consumer_max_acquired = count
            return {"max_acquired": count}
        if name == "acquire_buffer":
            limit = layer.consumer_max_acquired \
                or layer.queue.max_buffer_count
            if len(layer.consumer_acquired) >= limit:
                raise SFError(EBUSY, "max-acquired-reached")
            now = self._now_ns()
            ready = [pend for pend in layer.pending
                     if pend[2] <= now and (
                         pend[4] is None or self._fence_eval(
                             self.fences[pend[4]], now)[0]
                         == "signaled")]
            if not ready:
                raise SFError(EBUSY, "no-buffer-available")
            pend = min(ready, key=lambda q: q[1])
            layer.pending.remove(pend)
            layer.queue.acquire(pend[0])
            layer.consumer_acquired[pend[0]] = pend[1]
            self._decide("consumer_acquire", layer.name)
            return {"slot": pend[0], "frame_no": pend[1],
                    "damage": pend[3],
                    "acquire_fence_id": pend[4],
                    "buffer": dict(
                        layer.producer_allocations.get(pend[0])
                        or {})}
        if name == "release_buffer":
            slot = payload["slot"]
            if slot not in layer.consumer_acquired:
                raise SFError(EINVAL, "slot-not-acquired-by-consumer")
            frame_no = layer.consumer_acquired.pop(slot)
            layer.queue.release(slot)
            self.release_log.append(
                (layer.layer_id, frame_no, self._now_ns()))
            out = []
            fid = self._release_fence(layer.layer_id, frame_no,
                                      self._now_ns(), out)
            self._consumer_buffers_released(
                layer, slot, frame_no, "release")
            self._decide("consumer_release", layer.name)
            return {"slot": slot, "frame_no": frame_no,
                    "released": True, "release_fence_id": fid}
        if name == "detach_buffer":
            slot = payload["slot"]
            if layer.queue.slots.get(slot) != "FREE" \
                    or slot in layer.consumer_detached:
                raise SFError(EINVAL, "slot-not-detachable")
            layer.queue.slots[slot] = "DETACHED"
            layer.consumer_detached.add(slot)
            self._decide("consumer_detach", layer.name)
            return {"slot": slot, "detached": True,
                    "buffer": dict(
                        layer.producer_allocations.get(slot)
                        or {})}
        if name == "attach_buffer":
            slot = payload["slot"]
            if slot not in layer.consumer_detached:
                raise SFError(EINVAL, "slot-not-detached")
            # 先协商校验 (坏参不重挂), 参数变化计重分配 generation+1
            params = self._negotiate_buffer(
                layer, payload.get("width"), payload.get("height"),
                payload.get("format"), payload.get("usage"))
            old = layer.producer_allocations.get(slot)
            keys = ("width", "height", "format", "resolved_format",
                    "usage")
            reallocated = old is not None and any(
                old[k] != params[k] for k in keys)
            generation = (old["generation"] + 1 if reallocated
                          else old["generation"] if old else 1)
            if reallocated:
                layer.producer_reallocations += 1
            params = dict(params, generation=generation)
            layer.producer_allocations[slot] = params
            layer.queue.slots[slot] = "FREE"
            layer.consumer_detached.discard(slot)
            self._decide("consumer_attach", layer.name)
            return {"slot": slot, "attached": True,
                    "buffer": dict(params),
                    "reallocated": reallocated}
        if name == "set_frame_available_listener":
            # phase10: listener 真设/真删; 新设时已有 pending 补
            # 一 initial 事件 (同名重设不重复补)
            listener = self._validate_listener(payload["listener"])
            changed = listener != layer.consumer_listener
            layer.consumer_listener = listener
            if listener and changed and layer.pending:
                self._consumer_frame_available(
                    layer, layer.pending[0][1], initial=True)
            self._decide("consumer_listener", layer.name)
            return {"listener": listener,
                    "pending": len(layer.pending),
                    "unread_frame_available":
                        len(layer.consumer_events)}
        if name == "poll_frame_available":
            events = [dict(e) for e in layer.consumer_events]
            layer.consumer_events.clear()   # poll 真排空
            return {"count": len(events), "events": events}
        if name == "abandon":
            # phase10 abandon: pending 帧真丢弃 (槽回 FREE/计
            # dropped/产 release fence), acquired 真释放, detached
            # 重挂, listener/未读事件真清并断开; current 已 latch
            # 帧不动。重连后旧帧不可再取, abandoned 标记真清。
            discarded = list(layer.pending)
            out, rel_events = [], []
            for pend in discarded:
                layer.queue.acquire(pend[0])
                layer.queue.release(pend[0])
                layer.dropped += 1
                self.release_log.append(
                    (layer.layer_id, pend[1], self._now_ns()))
                self._release_fence(layer.layer_id, pend[1],
                                    self._now_ns(), out)
                ev = self._consumer_buffers_released(
                    layer, pend[0], pend[1], "abandon-discard")
                if ev:
                    rel_events.append(dict(ev))
            layer.pending = []
            released = sorted(layer.consumer_acquired)
            for slot in released:
                frame_no = layer.consumer_acquired.pop(slot)
                layer.queue.release(slot)
                self.release_log.append(
                    (layer.layer_id, frame_no, self._now_ns()))
                self._release_fence(layer.layer_id, frame_no,
                                    self._now_ns(), out)
                ev = self._consumer_buffers_released(
                    layer, slot, frame_no, "abandon-release")
                if ev:
                    rel_events.append(dict(ev))
            reattached = sorted(layer.consumer_detached)
            for slot in reattached:
                if layer.queue.slots.get(slot) == "DETACHED":
                    layer.queue.slots[slot] = "FREE"
            layer.consumer_detached.clear()
            layer.consumer_connected = False
            layer.consumer_name = None
            layer.consumer_caller = None
            layer.consumer_max_acquired = 0
            layer.consumer_listener = None
            layer.consumer_events.clear()
            layer.consumer_buffers_released_listener = None
            layer.consumer_buffers_released_events.clear()
            layer.consumer_sideband_stream = None
            self._drop_sideband_frames(layer)  # phase12
            layer.consumer_abandoned = True
            layer.consumer_abandoned_frames += len(discarded)
            self._decide("consumer_abandon", layer.name)
            return {"abandoned": True,
                    "discarded_frames": len(discarded),
                    "released": released,
                    "reattached": reattached,
                    "buffers_released": rel_events}
        if name == "set_buffers_released_listener":
            listener = self._validate_listener(
                payload["listener"], "buffers-released-listener")
            layer.consumer_buffers_released_listener = listener
            self._decide("consumer_buffers_released_listener",
                         layer.name)
            return {"listener": listener,
                    "unread_buffers_released":
                        len(layer.consumer_buffers_released_events)}
        if name == "poll_buffers_released":
            events = [dict(e) for e in
                      layer.consumer_buffers_released_events]
            layer.consumer_buffers_released_events.clear()
            return {"count": len(events), "events": events}
        if name == "set_sideband_stream":
            stream = self._validate_sideband(payload["stream"])
            # phase12: 换流 (name 变) /清流真删 pending 帧计
            # dropped 并重置 pts/seq; 同名重设保留 pending。
            old = layer.consumer_sideband_stream
            if (old is None) != (stream is None) or (
                    old is not None and stream is not None
                    and old["name"] != stream["name"]):
                self._drop_sideband_frames(layer)
            layer.consumer_sideband_stream = stream
            if stream is not None:
                layer.consumer_sideband_sets += 1
            self._decide("consumer_sideband", layer.name)
            return {"sideband_stream": (dict(stream)
                                        if stream else None),
                    "sideband_timing":
                        self._sideband_timing(layer)}
        if name == "get_sideband_stream":
            stream = layer.consumer_sideband_stream
            return {"sideband_stream": (dict(stream)
                                        if stream else None)}
        if name == "poll_sideband_frames":  # phase12
            now = payload.get("now_ns")
            if now is None:
                now = self._now_ns()
            if not isinstance(now, int) or isinstance(now, bool) \
                    or now < 0:
                raise SFError(EINVAL, "sideband-poll-now")
            due = [f for f in layer.consumer_sideband_frames
                   if f["pts_ns"] <= now]
            layer.consumer_sideband_frames = [
                f for f in layer.consumer_sideband_frames
                if f["pts_ns"] > now]
            frames = []
            for f in due:
                late = max(0, now - f["end_ns"])
                frames.append(dict(f, overdue=now >= f["end_ns"],
                                   late_ns=late))
            layer.consumer_sideband_delivered += len(frames)
            return {"count": len(frames), "frames": frames,
                    "pending":
                        len(layer.consumer_sideband_frames),
                    "now_ns": now}
        if name == "get_sideband_timing":
            return self._sideband_timing(layer)
        if name == "set_sideband_drop_policy":  # phase13
            return self.set_sideband_drop_policy(
                layer.layer_id, payload["policy"])
        if name == "confirm_sideband_presented":  # phase14
            return self.confirm_sideband_presented(
                layer.layer_id, seq=payload.get("seq"),
                now_ns=payload.get("now_ns"))
        if name == "release_sideband_latched":  # phase14
            return self.release_sideband_latched(
                layer.layer_id, seq=payload.get("seq"))
        if name == "set_sideband_confirm_timeout":  # phase15
            return self.set_sideband_confirm_timeout(
                layer.layer_id, payload["timeout_ns"],
                on_timeout=payload.get("on_timeout", "drop"),
                max_relatches=payload.get("max_relatches"),
                relatch_backoff_ns=payload.get(
                    "relatch_backoff_ns", 0),
                relatch_backoff_factor=payload.get(
                    "relatch_backoff_factor", 1),  # phase18
                relatch_backoff_factor_decay=payload.get(
                    "relatch_backoff_factor_decay", 1),  # ph19
                relatch_backoff_factor_decay_floor=payload.get(
                    "relatch_backoff_factor_decay_floor",
                    1),  # phase20
                relatch_backoff_factor_decay_floor_step=payload.get(
                    "relatch_backoff_factor_decay_floor_step",
                    0),  # phase21
                relatch_backoff_factor_decay_floor_step_max_raises=payload.get(
                    "relatch_backoff_factor_decay_floor_step_max_raises"),
                relatch_backoff_factor_decay_floor_step_max_raises_decay=payload.get(
                    "relatch_backoff_factor_decay_floor_step_max_raises_decay",
                    1))  # phase23
            # phase22
        if name == "set_sideband_latency_histogram_edges":
            return self.set_sideband_latency_histogram_edges(
                layer.layer_id,
                edges_ns=payload.get("edges_ns"),  # phase18
                drop_rate_alert_permille=payload.get(
                    "drop_rate_alert_permille", "keep"),
                drop_rate_alert_hysteresis_permille=payload.get(
                    "drop_rate_alert_hysteresis_permille",
                    "keep"))  # ph23
        raise SFError(UNKNOWN_TRANSACTION, "consumer-method")

    def consumer_transact(self, layer_id, code_or_name, payload=None,
                          caller_uid=0, caller_pid=0, oneway=False,
                          descriptor=None):
        """模型 consumer transact: token/未知码/payload 严格校验、
        caller 登记、只放行; oneway 仅 disconnect/release, 错误
        只登记不回抛。层不存在 ENOENT。"""
        layer = self._layer(layer_id)
        if descriptor is not None \
                and descriptor != CONSUMER_DESCRIPTOR:
            raise SFError(EINVAL, "interface-token")
        if isinstance(code_or_name, str):
            spec = CONSUMER_BY_NAME.get(code_or_name)
            if spec is None:
                raise SFError(UNKNOWN_TRANSACTION, "consumer-method")
            code, oneway_ok, required, optional = spec
            name = code_or_name
        else:
            method = CONSUMER_BY_CODE.get(code_or_name)
            if method is None:
                raise SFError(UNKNOWN_TRANSACTION, "consumer-code")
            code = code_or_name
            name, oneway_ok, required, optional = method
        if oneway and not oneway_ok:
            raise SFError(EINVAL, "consumer-oneway-not-allowed")
        payload = {} if payload is None else payload
        if not isinstance(payload, dict) \
                or set(required) - set(payload) \
                or set(payload) - set(required) - set(optional):
            raise SFError(EINVAL, "consumer-payload")
        self.decisions.append(
            {"class": "surfaceflinger", "perm": "consumer:" + name,
             "target": CONSUMER_DESCRIPTOR, "granted": 1,
             "caller_uid": caller_uid, "caller_pid": caller_pid})
        try:
            result = self._consumer_dispatch(
                layer, name, dict(payload), (caller_uid, caller_pid))
        except SFError as e:
            self.consumer_log.append(
                (layer_id, code, name, caller_uid, caller_pid,
                 bool(oneway), e.errno))
            if oneway:
                self.consumer_oneway_errors.append(
                    {"layer_id": layer_id, "code": code,
                     "name": name, "errno": e.errno,
                     "detail": e.detail,
                     "caller_uid": caller_uid,
                     "caller_pid": caller_pid})
                return {"code": code, "name": name, "oneway": True,
                        "status": e.errno, "result": None}
            raise
        self.consumer_log.append(
            (layer_id, code, name, caller_uid, caller_pid,
             bool(oneway), 0))
        return {"code": code, "name": name, "oneway": bool(oneway),
                "status": 0, "result": None if oneway else result}

    # ---- phase6 HAL composer / vgpu 汇合规格 ----
    def hal_validate(self, display_id=0, plan=None,
                     max_device_layers=HAL_MAX_DEVICE_LAYERS):
        """HAL composer validate 模型: 逐层分 DEVICE/CLIENT 合成
        (color 决策非直通或旋转 -> CLIENT, device 层数超上限
        余层 CLIENT), geometry 签名变化登记。只登记决策不改
        层状态, power=off EBUSY。"""
        disp = self._display(display_id)
        if disp.power == "off":
            raise SFError(EBUSY, "display-off")
        if max_device_layers < 0:
            raise SFError(EINVAL, "hal-max-device-layers")
        plan = self._plan({}, disp) if plan is None else plan
        layers, device = [], 0
        seen = set()
        for item in plan:
            lid = item["layer_id"]
            if lid in seen:
                raise SFError(EINVAL, "hal-duplicate-layer")
            seen.add(lid)
            if item["color_decision"] not in HAL_DEVICE_DECISIONS:
                comp, reason = "CLIENT", "color-" + \
                    item["color_decision"]
            elif item.get("perspective", (0, 0)) != (0, 0):
                comp, reason = "CLIENT", "projection"
            elif item["transform"]:
                comp, reason = "CLIENT", "transform"
            elif device >= max_device_layers:
                comp, reason = "CLIENT", "device-layer-limit"
            else:
                comp, reason = "DEVICE", "passthrough"
                device += 1
            layers.append({"layer_id": lid, "composition": comp,
                           "reason": reason,
                           "frame_no": item["frame_no"]})
        signature = tuple((i["layer_id"], i["dst"], i["crop"],
                           i["transform"], i["alpha_permille"],
                           i["dataspace"]) for i in plan)
        changed = self._hal_signature.get(display_id) != signature
        self._hal_signature[display_id] = signature
        self.hal_validates += 1
        self._decide("hal_validate", str(display_id))
        return {"display_id": display_id, "layers": layers,
                "device_count": device,
                "client_count": len(layers) - device,
                "geometry_changed": changed}

    def hal_present(self, now_ns, display_id=0):
        """已 latch 计划经 HAL validate 后走同一 sink present
        (vgpu present_vsync 同形): 空计划不 present, ENODEV
        离屏登记不冒充上屏, 硬错误整拍零推进可重试。独立
        hal 计数, 不写 vsync 首帧账。"""
        disp = self._display(display_id)
        plan = self._plan({}, disp)
        verdict = self.hal_validate(display_id, plan)
        if not plan:
            return {"display_id": display_id, "presented": None,
                    "validate": verdict, "frame_seq": None}
        annotated = [dict(item, composition=verdict["layers"][i]
                          ["composition"])
                     for i, item in enumerate(plan)]
        rc, sched, seq = self.sink.present_vsync(
            disp.surface_handle, now_ns, annotated)
        if rc not in (0, ENODEV):
            raise SFError(rc, "gpu-sink")
        self.hal_presents += 1
        if rc == 0:
            self.hal_presented_onscreen += 1
        else:
            self.hal_presented_offscreen += 1
        self._decide("hal_present", str(display_id))
        return {"display_id": display_id,
                "presented": "onscreen" if rc == 0 else "offscreen",
                "validate": verdict, "sched_ns": sched,
                "frame_seq": seq}

    def vgpu_present_spec(self, plan, display_id=0):
        """合成计划 -> vgpu present 规格转换 (与 uk_vgpu
        present_vsync 入参对齐的登记面): surface_handle/层数/
        damage 并集/acquire fence 集/color 决策集, dst 越显示
        面响亮拒。不真调用 C 面。"""
        disp = self._display(display_id)
        damage, fences, decisions = None, [], set()
        damage_covered = 0  # phase13 逐行覆盖像素合计
        quad_row_runs = 0    # phase14 压缩 runs 合计
        damage_row_runs = 0
        runs_only_layers = 0  # phase15
        runs_fast_path_layers = 0  # phase16
        uv_approx_layers = 0       # phase17
        uv_capped_layers = 0       # phase18
        uv_interp_max_error = 0
        for item in plan:
            x, y, w, h = item["dst"]
            if x < 0 or y < 0 or x + w > disp.width \
                    or y + h > disp.height:
                raise SFError(EINVAL, "vgpu-dst-outside-display")
            # phase12: damage 并集取投影后 damage_dst (旧计划
            # 项缺该字段时回落原始 damage 登记面)
            dmg = item.get("damage_dst", item.get("damage"))
            if dmg:
                dx, dy, dw, dh = dmg
                damage = (dx, dy, dw, dh) if damage is None else (
                    min(damage[0], dx), min(damage[1], dy),
                    max(damage[0] + damage[2], dx + dw)
                    - min(damage[0], dx),
                    max(damage[1] + damage[3], dy + dh)
                    - min(damage[1], dy))
            damage_covered += (
                item.get("damage_row_coverage") or {}
            ).get("covered_pixels", 0)
            quad_row_runs += len(
                item.get("quad_uv_row_span_runs") or [])
            damage_row_runs += len((
                item.get("damage_row_coverage") or {}
            ).get("row_runs") or [])
            if item.get("plan_row_mode") == "runs-only":
                runs_only_layers += 1  # phase15
            if item.get("row_plan_fast_path") == "rect-runs":
                runs_fast_path_layers += 1  # phase16
            if item.get("plan_uv_error_threshold") is not None:
                uv_approx_layers += 1  # phase17
            if item.get("plan_uv_max_runs") is not None and (
                    item.get("quad_uv_approx_tradeoff")
                    or {}).get("capped"):
                uv_capped_layers += 1  # phase18
            uv_interp_max_error = max(
                uv_interp_max_error,
                item.get("quad_uv_interp_max_error", 0),
                (item.get("damage_row_coverage") or {}).get(
                    "uv_interp_max_error", 0))
            if item.get("acquire_fence_id") is not None:
                fences.append(item["acquire_fence_id"])
            decisions.add(item["color_decision"])
        return {"surface_handle": disp.surface_handle,
                "display_id": display_id,
                "width": disp.width, "height": disp.height,
                "layer_count": len(plan),
                "damage_union": damage,
                "damage_covered_pixels": damage_covered,
                "quad_row_runs": quad_row_runs,      # phase14
                "damage_row_runs": damage_row_runs,
                "runs_only_layers": runs_only_layers,  # phase15
                "runs_fast_path_layers":
                    runs_fast_path_layers,  # phase16
                "uv_approx_layers": uv_approx_layers,  # phase17
                "uv_capped_layers": uv_capped_layers,  # phase18
                "uv_interp_max_error": uv_interp_max_error,
                "acquire_fence_ids": fences,
                "color_decisions": sorted(decisions),
                "brightness_permille":
                    self._brightness_state(disp)
                    ["effective_permille"],
                "brightness_target_permille":
                    self._brightness_state(disp)
                    ["target_permille"],
                "hdr_tier": self._brightness_state(disp)
                ["hdr_tier"],
                "hdr_tier_raw": self._brightness_state(disp)
                ["hdr_tier_raw"],
                "hdr": any(d != "passthrough"
                           and d != "gamut_map_srgb"
                           for d in decisions)}

    def _latency_histogram_by_edges(self):
        """phase19 全层延迟直方图按桶界分层: 相同桶界的层
        样本合并计数, 缺省桶界组在前、自定义组按桶界元组
        序, 每组登记层名单/样本数/桶计数 (与本层 timing
        同源, 聚合缺省桶界口径不变)。phase20 每组追加
        样本上限/丢弃分层登记: 单层 cap、组容量
        (cap*层数)、保留/丢弃样本数与丢弃层名单。phase21
        每组追加 seen (保留+丢弃)/丢弃率 permille (seen=0
        为 None 不冒充)/容量利用率 permille。phase22 每组
        追加丢弃率告警: 组内已设阈值最小值登记, 组丢弃率
        严格大于阈值 alert=True (无阈值/seen=0 为 None
        不冒充), alert_layers 为本层率超本层阈值的层。"""
        groups = {}
        for layer in sorted(self.layers.values(),
                            key=lambda l: l.layer_id):
            edges = layer.\
                consumer_sideband_latency_histogram_edges
            group = groups.setdefault(
                edges, {"edges_ns": list(edges),
                        "custom": edges
                        != SIDEBAND_LATENCY_HISTOGRAM_EDGES_NS,
                        "layers": [], "samples": [],
                        "samples_dropped": 0,
                        "dropped_layers": [],
                        "alert_thresholds": [],
                        "alert_layers": [],
                        # phase23 迟滞带/锁存层:
                        "alert_hysteresis": [],
                        "alert_latched_layers": []})  # phase22
            group["layers"].append(layer.layer_id)
            group["samples"].extend(
                layer.consumer_sideband_present_latency_samples)
            dropped = layer.\
                consumer_sideband_present_latency_samples_dropped
            group["samples_dropped"] += dropped  # phase20
            if dropped:
                group["dropped_layers"].append(layer.layer_id)
            # phase22 本层告警阈值/超阈登记:
            alert_thr = layer. \
                consumer_sideband_latency_drop_rate_alert_permille
            if alert_thr is not None:
                group["alert_thresholds"].append(alert_thr)
                seen = len(layer.
                           consumer_sideband_present_latency_samples) \
                    + dropped
                if seen and dropped * 1000 // seen > alert_thr:
                    group["alert_layers"].append(layer.layer_id)
            # phase23 迟滞带/锁存评估登记:
            hyst = layer. \
                consumer_sideband_latency_drop_rate_alert_hysteresis_permille
            if hyst is not None:
                group["alert_hysteresis"].append(hyst)
            if self._drop_rate_alert_eval(layer):
                group["alert_latched_layers"].append(
                    layer.layer_id)
        ordered = sorted(
            groups.values(),
            key=lambda g: (g["custom"], tuple(g["edges_ns"])))
        return [{"edges_ns": g["edges_ns"],
                 "custom": g["custom"],
                 "layers": g["layers"],
                 "layer_count": len(g["layers"]),
                 "sample_count": len(g["samples"]),
                 # phase20 样本上限/丢弃分层:
                 "sample_cap_per_layer":
                     SIDEBAND_LATENCY_SAMPLE_CAP,
                 "sample_capacity":
                     SIDEBAND_LATENCY_SAMPLE_CAP
                     * len(g["layers"]),
                 "samples_retained": len(g["samples"]),
                 "samples_dropped": g["samples_dropped"],
                 "dropped_layers": g["dropped_layers"],
                 # phase21 丢弃率/容量利用率:
                 "samples_seen": len(g["samples"])
                 + g["samples_dropped"],
                 "samples_drop_rate_permille": (
                     g["samples_dropped"] * 1000
                     // (len(g["samples"])
                         + g["samples_dropped"])
                     if len(g["samples"])
                     + g["samples_dropped"] else None),
                 "sample_capacity_utilization_permille":
                     len(g["samples"]) * 1000
                     // (SIDEBAND_LATENCY_SAMPLE_CAP
                         * len(g["layers"])),
                 # phase22 丢弃率告警登记:
                 "samples_drop_rate_alert_threshold_permille": (
                     min(g["alert_thresholds"])
                     if g["alert_thresholds"] else None),
                 "samples_drop_rate_alert": (
                     g["samples_dropped"] * 1000
                     // (len(g["samples"])
                         + g["samples_dropped"])
                     > min(g["alert_thresholds"])
                     if g["alert_thresholds"]
                     and len(g["samples"])
                     + g["samples_dropped"] else None),
                 "samples_drop_rate_alert_layers":
                     g["alert_layers"],
                 # phase23 告警迟滞登记 (组内最大带/锁存层):
                 "samples_drop_rate_alert_hysteresis_permille": (
                     max(g["alert_hysteresis"])
                     if g["alert_hysteresis"] else None),
                 "samples_drop_rate_alert_latched": (
                     bool(g["alert_latched_layers"])
                     if g["alert_thresholds"]
                     and len(g["samples"])
                     + g["samples_dropped"] else None),
                 "samples_drop_rate_alert_latched_layers":
                     g["alert_latched_layers"],
                 "histogram": self._latency_histogram(
                     g["samples"], tuple(g["edges_ns"]))}
                for g in ordered]

    def stats(self):
        return {"ticks": self.ticks, "composites": self.composites,
                "presented_onscreen": self.presented_onscreen,
                "presented_offscreen": self.presented_offscreen,
                "missed_vsync": self.missed_vsync,
                "first_frame_ns": self.first_frame_ns,
                "first_frame_onscreen_ns":
                    self.first_frame_onscreen_ns,
                "layers": len(self.layers),
                "max_depth": max([self._depth(l)
                                  for l in self.layers.values()],
                                 default=0),
                "txn_generation": self.txn_generation,
                "dropped": sum(l.dropped
                               for l in self.layers.values()),
                "fences": len(self.fences),
                "fence_blocked": self.fence_blocked,
                "fence_errors": self.fence_errors,
                "release_fences": len(self.release_fence_log),
                "period_ns": self.period_ns, "power": self.power,
                "displays": len(self.displays),
                "display_ids": self.list_displays(),
                "hdr_layers": sum(1 for l in self.layers.values()
                                  if l.hdr_metadata),
                "wide_color_layers": sum(
                    1 for l in self.layers.values()
                    if l.color_space in WIDE_COLOR_SPACES),
                "hdr10plus_layers": sum(
                    1 for l in self.layers.values()
                    if l.hdr10plus_metadata),
                "pq_layers": sum(
                    1 for l in self.layers.values()
                    if DATASPACES[l.dataspace][3] == "pq"),
                "hlg_layers": sum(
                    1 for l in self.layers.values()
                    if DATASPACES[l.dataspace][3] == "hlg"),
                "binder_calls": len(self.binder_log),
                "binder_oneway_errors":
                    len(self.binder_oneway_errors),
                "hal_validates": self.hal_validates,
                "hal_presents": self.hal_presents,
                "hal_presented_onscreen":
                    self.hal_presented_onscreen,
                "hal_presented_offscreen":
                    self.hal_presented_offscreen,
                "producer_calls": len(self.producer_log),
                "producer_oneway_errors":
                    len(self.producer_oneway_errors),
                "producer_connected_layers": sum(
                    1 for l in self.layers.values()
                    if l.producer_connected),
                "refresh_votes": sum(
                    len(d.refresh_votes)
                    for d in self.displays.values()),
                "refresh_policy_votes": sum(
                    1 for d in self.displays.values()
                    for v in d.refresh_vote_policies.values()
                    if v["policy"] != "default" or v["seamless"]),
                "refresh_arbitration_conflicts": sum(
                    1 for d in self.displays.values()
                    if d.refresh_arbitration.get("conflict")),
                "producer_allocations": sum(
                    len(l.producer_allocations)
                    for l in self.layers.values()),
                "producer_reallocations": sum(
                    l.producer_reallocations
                    for l in self.layers.values()),
                "refresh_pending_switches": sum(
                    1 for d in self.displays.values()
                    if d.refresh_pending_hz is not None),
                "refresh_switches": sum(
                    d.refresh_switches
                    for d in self.displays.values()),
                "refresh_flaps_suppressed": sum(
                    d.refresh_flaps_suppressed
                    for d in self.displays.values()),
                "consumer_calls": len(self.consumer_log),
                "consumer_oneway_errors":
                    len(self.consumer_oneway_errors),
                "consumer_connected_layers": sum(
                    1 for l in self.layers.values()
                    if l.consumer_connected),
                "consumer_acquired": sum(
                    len(l.consumer_acquired)
                    for l in self.layers.values()),
                "consumer_detached": sum(
                    len(l.consumer_detached)
                    for l in self.layers.values()),
                "refresh_conflict_blocked": sum(
                    d.refresh_conflict_blocked
                    for d in self.displays.values()),
                "refresh_pending_frozen": sum(
                    1 for d in self.displays.values()
                    if d.refresh_arbitration.get(
                        "pending_frozen")),
                "consumer_frame_available_events": sum(
                    len(l.consumer_events)
                    for l in self.layers.values()),
                "consumer_frame_available_total": sum(
                    l.consumer_frame_available_total
                    for l in self.layers.values()),
                "consumer_abandoned_layers": sum(
                    1 for l in self.layers.values()
                    if l.consumer_abandoned),
                "consumer_abandoned_frames": sum(
                    l.consumer_abandoned_frames
                    for l in self.layers.values()),
                "consumer_buffers_released_events": sum(
                    len(l.consumer_buffers_released_events)
                    for l in self.layers.values()),
                "consumer_buffers_released_total": sum(
                    l.consumer_buffers_released_total
                    for l in self.layers.values()),
                "consumer_sideband_layers": sum(
                    1 for l in self.layers.values()
                    if l.consumer_sideband_stream),
                "perspective_layers": sum(
                    1 for l in self.layers.values()
                    if l.perspective != (0, 0)),
                "brightness_votes": sum(
                    len(d.brightness_votes)
                    for d in self.displays.values()),
                "hdr_downgraded_displays": sum(
                    1 for d in self.displays.values()
                    if (d.hdr10plus and self._brightness_state(d)
                        ["hdr_tier"] != "hdr10plus")
                    or (d.hdr and not d.hdr10plus
                        and self._brightness_state(d)
                        ["hdr_tier"] == "sdr")),
                "producer_buffers_released_events": sum(
                    len(l.producer_buffers_released_events)
                    for l in self.layers.values()),
                "producer_buffers_released_total": sum(
                    l.producer_buffers_released_total
                    for l in self.layers.values()),
                "consumer_sideband_pending": sum(
                    len(l.consumer_sideband_frames)
                    for l in self.layers.values()),
                "consumer_sideband_queued": sum(
                    l.consumer_sideband_queued
                    for l in self.layers.values()),
                "consumer_sideband_delivered": sum(
                    l.consumer_sideband_delivered
                    for l in self.layers.values()),
                "consumer_sideband_dropped": sum(
                    l.consumer_sideband_dropped
                    for l in self.layers.values()),
                "consumer_sideband_latched_total": sum(
                    l.consumer_sideband_latched_total
                    for l in self.layers.values()),
                "consumer_sideband_latched_layers": sum(
                    1 for l in self.layers.values()
                    if l.consumer_sideband_latched),
                "consumer_sideband_vsync_dropped": sum(
                    l.consumer_sideband_vsync_dropped
                    for l in self.layers.values()),
                "consumer_sideband_presented_total": sum(
                    l.consumer_sideband_presented_total
                    for l in self.layers.values()),
                "consumer_sideband_released_total": sum(
                    l.consumer_sideband_released_total
                    for l in self.layers.values()),
                "consumer_sideband_unconfirmed_dropped": sum(
                    l.consumer_sideband_unconfirmed_dropped
                    for l in self.layers.values()),
                # phase15 确认超时/呈现延迟聚合:
                "consumer_sideband_confirm_timeouts": sum(
                    l.consumer_sideband_confirm_timeouts
                    for l in self.layers.values()),
                "consumer_sideband_present_latency_count": sum(
                    l.consumer_sideband_present_latency_count
                    for l in self.layers.values()),
                "consumer_sideband_present_latency_total_ns": sum(
                    l.consumer_sideband_present_latency_total_ns
                    for l in self.layers.values()),
                # phase16 续 latch/延迟分位/投票预警聚合:
                "consumer_sideband_confirm_relatches_total": sum(
                    l.consumer_sideband_confirm_relatches_total
                    for l in self.layers.values()),
                "consumer_sideband_present_latency_p50_ns":
                    self._latency_percentile(
                        [v for l in self.layers.values()
                         for v in l.
                         consumer_sideband_present_latency_samples],
                        50),
                "consumer_sideband_present_latency_p99_ns":
                    self._latency_percentile(
                        [v for l in self.layers.values()
                         for v in l.
                         consumer_sideband_present_latency_samples],
                        99),
                # phase17 延迟直方图聚合 (全层保留样本同源):
                "consumer_sideband_present_latency_histogram":
                    self._latency_histogram(
                        [v for l in self.layers.values()
                         for v in l.
                         consumer_sideband_present_latency_samples]),
                # phase18 自定义桶界层数/ramp 重算聚合:
                "consumer_sideband_latency_histogram_custom_layers":
                    sum(1 for l in self.layers.values()
                        if l.
                        consumer_sideband_latency_histogram_edges
                        != SIDEBAND_LATENCY_HISTOGRAM_EDGES_NS),
                "brightness_ramp_preset_rescales": sum(
                    d.brightness_ramp_preset_rescales
                    for d in self.displays.values()),
                # phase19 聚合直方图按桶界分层登记 (同桶界
                # 层合并样本, 缺省组在前, 自定义组按桶界序):
                "consumer_sideband_latency_histogram_by_edges":
                    self._latency_histogram_by_edges(),
                "brightness_vote_expiry_warning_group_history_total":
                    sum(d.brightness_warning_group_history_total
                        for d in self.displays.values()),
                "brightness_vote_expiry_warning_group_history_entries":
                    sum(len(d.brightness_warning_group_history)
                        for d in self.displays.values()),
                # phase20 延迟样本丢弃聚合 (分层组同源):
                "consumer_sideband_present_latency_samples_dropped":
                    sum(l.
                        consumer_sideband_present_latency_samples_dropped
                        for l in self.layers.values()),
                "consumer_sideband_present_latency_samples_retained":
                    sum(len(l.
                            consumer_sideband_present_latency_samples)
                        for l in self.layers.values()),
                # phase21 样本 seen/丢弃率/容量利用率聚合:
                "consumer_sideband_present_latency_samples_seen":
                    sum(len(l.
                            consumer_sideband_present_latency_samples)
                        + l.
                        consumer_sideband_present_latency_samples_dropped
                        for l in self.layers.values()),
                "consumer_sideband_present_latency_drop_rate_permille":
                    (sum(l.
                         consumer_sideband_present_latency_samples_dropped
                         for l in self.layers.values()) * 1000
                     // sum(len(l.
                                consumer_sideband_present_latency_samples)
                            + l.
                            consumer_sideband_present_latency_samples_dropped
                            for l in self.layers.values())
                     if sum(len(l.
                                consumer_sideband_present_latency_samples)
                            + l.
                            consumer_sideband_present_latency_samples_dropped
                            for l in self.layers.values())
                     else None),
                "consumer_sideband_present_latency_capacity_utilization_permille":
                    (sum(len(l.
                             consumer_sideband_present_latency_samples)
                         for l in self.layers.values()) * 1000
                     // (SIDEBAND_LATENCY_SAMPLE_CAP
                         * len(self.layers))
                     if self.layers else None),
                # phase22 丢弃率告警聚合 (分层组同源):
                "consumer_sideband_present_latency_drop_rate_alert_groups":
                    sum(1 for g in
                        self._latency_histogram_by_edges()
                        if g["samples_drop_rate_alert"]),
                "consumer_sideband_present_latency_drop_rate_alert_layers":
                    sum(len(g["samples_drop_rate_alert_layers"])
                        for g in
                        self._latency_histogram_by_edges()),
                # phase23 迟滞锁存聚合:
                "consumer_sideband_present_latency_drop_rate_alert_latched_layers":
                    sum(len(g[
                        "samples_drop_rate_alert_latched_layers"])
                        for g in
                        self._latency_histogram_by_edges()),
                "brightness_vote_expiry_warnings_total": sum(
                    d.brightness_vote_warnings_total
                    for d in self.displays.values()),
                "brightness_votes_expired_total": sum(
                    d.brightness_votes_expired_total
                    for d in self.displays.values()),
                "brightness_ramp_displays": sum(
                    1 for d in self.displays.values()
                    if d.brightness_ramp_step_permille > 0
                    or d.brightness_ramp_duration_ticks > 0),
                "brightness_ramp_steps": sum(
                    d.brightness_ramp_steps
                    for d in self.displays.values()),
                "hdr_tier_switches": sum(
                    d.hdr_tier_switches
                    for d in self.displays.values()),
                "hdr_tier_pending_displays": sum(
                    1 for d in self.displays.values()
                    if self._brightness_state(d)
                    ["hdr_tier_pending"]),
                "current_hz": self.displays[0].current_hz
                or self.hz}
