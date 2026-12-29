#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""peripheral_model.py -- android-ukernel 外围面可执行规格模型 (第四阶段 B).

依据 batch-49 (audio/camera/power/location 三态与失败形态).
原创实现, Apache-2.0 只借语义/常量形状. 诚实标注: 规格模型非真
HAL/AudioFlinger/CameraService; 服务端仲裁数值 src-L3 推断, 只建模
脚本指定结果; 真机未验证. 三态 absent/present-idle/scripted 每面独立,
失败不静默成功 (不喂零 PCM/黑帧/0% 电量/(0,0) 坐标冒充).
"""
from __future__ import annotations
import hashlib, json, math
from dataclasses import dataclass, field

TRI_STATES = ("absent", "present-idle", "scripted")
AUDIOFOCUS = {"GAIN": 1, "LOSS": -1, "LOSS_TRANSIENT": -2,
              "LOSS_TRANSIENT_CAN_DUCK": -3}
FOCUS_REQUEST = {"FAILED": 0, "GRANTED": 1, "DELAYED": 2}
THERMAL = ("NONE", "LIGHT", "MODERATE", "SEVERE", "CRITICAL",
           "EMERGENCY", "SHUTDOWN")
ORACLE_GAPS = [
    "真机未验证: 三态形态只对 batch-49 文本自洽, absent 格子部分 src-L3 推断",
    "服务端仲裁 (焦点栈策略/相机抢占优先级数值/融合算法) 未下载, 脚本指定结果",
    "duck 衰减量入画像参数, 不写死推断值",
    "scripted 帧/轨迹/电量曲线为脚本产物非真实传感 (D-periph-1), mock 默认标记",
]


class PeriphError(Exception):
    def __init__(self, kind, detail=""):
        super().__init__(kind + (":" + detail if detail else ""))
        self.kind = kind


class VirtualClock:
    def __init__(self):
        self.now_ms = 0
        self.suspended_ms = 0
        self.wakelocks = {}        # name -> {refcounted, count, expiry}
    def advance(self, ms):
        self.now_ms += ms
        for wl in list(self.wakelocks.values()):
            if wl["expiry"] is not None and self.now_ms >= wl["expiry"]:
                wl["count"] = 0    # 超时自动释放
        return self.now_ms
    @property
    def elapsed_realtime_ms(self):
        return self.now_ms + self.suspended_ms
    def suspend(self, ms):
        if any(w["count"] > 0 for w in self.wakelocks.values()):
            return "BlockedByWakelock"   # wakelock 期间 suspend 差不推进
        self.suspended_ms += ms
        return "Suspended"


# ------------------------------------------------------------------ Audio
class Audio:
    def __init__(self, clock, state="scripted", devices=("speaker",),
                 duck_db=-14, output_latency_ms=20, sample_rate=48000,
                 frames_per_buffer=192, record_permission=True,
                 android_new_record_form=True):
        assert state in TRI_STATES
        self.clock = clock
        self.state = state
        self.devices = [] if state == "absent" else list(devices)
        self.duck_db = duck_db
        self.output_latency_ms = output_latency_ms
        self.sample_rate = sample_rate
        self.frames_per_buffer = frames_per_buffer
        self.record_permission = record_permission
        self.android_new_record_form = android_new_record_form
        self.focus_stack = []      # (client, gain_type, listener, accepts_delayed)
        self.focus_blocked = False # 脚本触发 REQUEST_FAILED (如通话独占)
        self.routed_device = self.devices[0] if self.devices else None
        self.routing_listeners = []
        self.mode = "MODE_NORMAL"
        self.ringer_mode = 2       # NORMAL=2
        self.privacy_indicator = False
    def get_devices(self):
        return list(self.devices)
    def get_property(self, name):
        # 与画像自洽: guest 用它算低延迟缓冲, 撒谎即 underrun 漂移
        return {"PROPERTY_OUTPUT_SAMPLE_RATE": self.sample_rate,
                "PROPERTY_OUTPUT_FRAMES_PER_BUFFER": self.frames_per_buffer}[name]
    def request_focus(self, client, gain_type, listener=None,
                      accepts_delayed=False):
        if self.focus_blocked:
            return FOCUS_REQUEST["FAILED"]
        if self.focus_stack and self.focus_stack[-1][1] == "GAIN_TRANSIENT_EXCLUSIVE" \
                and accepts_delayed:
            # DELAYED 只在声明 acceptsDelayed 时出现, 未声明永不返回
            return FOCUS_REQUEST["DELAYED"]
        if self.focus_stack:
            prev_client, prev_gain, prev_listener, _ = self.focus_stack[-1]
            if prev_listener:
                loss = "LOSS_TRANSIENT_CAN_DUCK" \
                    if prev_gain == "GAIN_TRANSIENT_MAY_DUCK" else "LOSS_TRANSIENT" \
                    if gain_type.startswith("GAIN_TRANSIENT") else "LOSS"
                prev_listener(AUDIOFOCUS[loss])
        self.focus_stack.append((client, gain_type, listener, accepts_delayed))
        return FOCUS_REQUEST["GRANTED"]
    def abandon_focus(self, client):
        self.focus_stack = [f for f in self.focus_stack if f[0] != client]
        if self.focus_stack and self.focus_stack[-1][2]:
            self.focus_stack[-1][2](AUDIOFOCUS["GAIN"])
        return "Abandoned"
    def play_without_focus(self):
        return "Playing"           # 焦点是协作协议非强制门, 不做硬门禁
    def plug_device(self, device):
        if device not in self.devices:
            self.devices.append(device)
        self.routed_device = device
        for fn in self.routing_listeners:
            fn(device)
        return device


class AudioTrack:
    STATE_UNINITIALIZED = 0
    STATE_INITIALIZED = 1
    ERROR_INVALID_OPERATION = -3
    ERROR_DEAD_OBJECT = -6
    def __init__(self, audio, buffer_frames=4800, init_ok=True):
        self.audio = audio
        self.buffer_frames = buffer_frames
        # absent 档: 设备表空但可初始化走虚拟 sink (batch-49 §6)
        self.state = self.STATE_INITIALIZED if init_ok else self.STATE_UNINITIALIZED
        self.dead = False
        self.buffered = 0
        self.played_frames = 0
        self.underruns = 0
        self.playing = False
        self._last_consume_ms = audio.clock.now_ms
    def get_state(self):
        return self.state
    def write(self, frames, blocking=True):
        if self.dead:
            return self.ERROR_DEAD_OBJECT
        if self.state == self.STATE_UNINITIALIZED:
            return self.ERROR_INVALID_OPERATION   # 两错误码不可混用
        self._consume()
        space = self.buffer_frames - self.buffered
        if frames <= space:
            self.buffered += frames
            return frames
        if blocking:
            # 阻塞至消费推进 (虚拟时钟推进消费)
            need_ms = int((frames - space) * 1000 / self.audio.sample_rate) + 1
            self.audio.clock.advance(need_ms)
            self._consume()
            self.buffered = min(self.buffer_frames, self.buffered + frames)
            return frames
        written = max(0, space)    # non-blocking 部分写
        self.buffered += written
        return written
    def _consume(self):
        now = self.audio.clock.now_ms
        if self.playing:
            elapsed = now - self._last_consume_ms
            consume = int(elapsed * self.audio.sample_rate / 1000)
            if consume > self.buffered and elapsed > 0:
                self.underruns += 1   # 消费需求超过缓冲即 underrun
                self.played_frames += self.buffered
                self.buffered = 0
            else:
                self.buffered -= consume
                self.played_frames += consume
        self._last_consume_ms = now
    def play(self):
        self.playing = True
        self._last_consume_ms = self.audio.clock.now_ms
    def stop(self):
        self._consume()
        self.playing = False
    def flush(self):
        self.buffered = 0
        self.played_frames = 0     # flush/stop 后位置重置形态
    def get_playback_head_position(self):
        self._consume()
        return self.played_frames  # 单调递增 (flush 除外)
    def get_timestamp(self):
        if not self.playing:
            return ("Failed", None)   # STOPPED/FLUSHED 不返回陈旧值
        return ("Ok", self.audio.clock.now_ms)
    def get_latency_ms(self):
        return self.buffer_frames * 1000 // self.audio.sample_rate \
            + self.audio.output_latency_ms   # 与消费推进同源


class AudioRecord:
    def __init__(self, audio, buffer_size):
        self.audio = audio
        self.min_buffer = 4096
        if buffer_size < self.min_buffer:
            self.state = AudioTrack.STATE_UNINITIALIZED
        elif not audio.record_permission and not audio.android_new_record_form:
            self.state = AudioTrack.STATE_UNINITIALIZED   # 旧版: 初始化失败
        else:
            self.state = AudioTrack.STATE_INITIALIZED
            if not audio.record_permission:
                audio.privacy_indicator = True  # 新版: 喂静音+隐私指示
    def get_min_buffer_size(self):
        return self.min_buffer     # absent 档仍返回合法值
    def read(self, frames):
        if self.state == AudioTrack.STATE_UNINITIALIZED:
            return AudioTrack.ERROR_INVALID_OPERATION
        if not self.audio.record_permission:
            return bytes(frames)   # 静音帧 (登记档行为, 非静默漂移)
        return b"\x01" * frames    # scripted 信号


# ------------------------------------------------------------------ Camera
class Camera:
    def __init__(self, clock, state="scripted", cameras=None,
                 permission=True, privacy_disabled=False):
        assert state in TRI_STATES
        self.clock = clock
        self.state = state
        self.cameras = {} if state == "absent" else {
            c["id"]: c for c in (cameras or [
                {"id": "0", "facing": "BACK", "level": "FULL",
                 "streams": [(1920, 1080, "YUV_420_888", 30)],
                 "flash": True, "timestamp_source": "REALTIME"}])}
        self.permission = permission
        self.privacy_disabled = privacy_disabled
        self.open_cameras = {}     # id -> (client, priority, on_disconnected)
        self.availability_cbs = []
        self.torch_on = False
        self.max_concurrent = 1
    def get_camera_id_list(self):
        return sorted(self.cameras)    # absent: 空数组 (不是异常)
    def register_availability(self, cb):
        self.availability_cbs.append(cb)
        # 初始投递: 先收到当前不可用集
        for cid in self.cameras:
            if cid in self.open_cameras or self.privacy_disabled:
                cb(cid, False)
        return "Registered"
    def characteristics(self, camera_id):
        if camera_id not in self.cameras:
            raise PeriphError("IllegalArgumentException", camera_id)
        return dict(self.cameras[camera_id])
    def open(self, camera_id, client="app", priority=0, on_disconnected=None,
             preempt=False):
        if camera_id not in self.cameras:
            raise PeriphError("IllegalArgumentException", camera_id)  # 不存在
        if not self.permission:
            raise PeriphError("SecurityException", "CAMERA")  # 与五码正交
        if self.privacy_disabled:
            raise PeriphError("CameraAccessException:CAMERA_DISABLED")
        if camera_id in self.open_cameras:
            holder = self.open_cameras[camera_id]
            if preempt and priority > holder[1]:
                if holder[2]:
                    holder[2](camera_id)       # 低优先级 onDisconnected
                del self.open_cameras[camera_id]
            else:
                raise PeriphError("CameraAccessException:CAMERA_IN_USE")
        if len(self.open_cameras) >= self.max_concurrent:
            raise PeriphError("CameraAccessException:MAX_CAMERAS_IN_USE")
        self.open_cameras[camera_id] = (client, priority, on_disconnected)
        for cb in self.availability_cbs:
            cb(camera_id, False)
        return ("Opened", camera_id)
    def disconnect(self, camera_id):
        holder = self.open_cameras.pop(camera_id, None)
        if holder and holder[2]:
            holder[2](camera_id)
        for cb in self.availability_cbs:
            cb(camera_id, True)
        return "Disconnected"
    def create_session(self, camera_id, stream):
        """特性表与流配置同源: 声明支持必出帧, 不支持必失败."""
        cam = self.characteristics(camera_id)
        if tuple(stream) not in [tuple(s) for s in cam["streams"]]:
            return ("ConfigureFailed", stream)
        return ("Configured", stream)
    def capture_frame(self, camera_id, frame_number=0):
        cam = self.characteristics(camera_id)
        if camera_id not in self.open_cameras:
            raise PeriphError("CameraAccessException:CAMERA_DISCONNECTED")
        # 时间戳域声明与实际一致: REALTIME 锚 elapsedRealtime
        ts = self.clock.elapsed_realtime_ms * 1_000_000 \
            if cam["timestamp_source"] == "REALTIME" else frame_number * 33_000_000
        return {"frame": frame_number, "sensor_timestamp_ns": ts,
                "af_state": "FOCUSED", "ae_state": "CONVERGED"}
    def set_torch(self, camera_id, on):
        cam = self.characteristics(camera_id)
        if not cam["flash"]:
            raise PeriphError("IllegalArgumentException", "no-flash")
        if camera_id in self.open_cameras:
            raise PeriphError("CameraAccessException:CAMERA_IN_USE", "torch-mutex")
        self.torch_on = on
        return on


# ------------------------------------------------------------------ Power
class Power:
    def __init__(self, clock, state="scripted", level=80, scale=100,
                 status="DISCHARGING", plugged=0, low_threshold=15,
                 supported_props=("CAPACITY",)):
        assert state in TRI_STATES
        self.clock = clock
        self.state = state
        if state == "absent":
            level, scale, status, plugged = 100, 100, "CHARGING", 1  # 固定档登记
        self.level, self.scale = level, scale
        self.status, self.plugged = status, plugged
        self.low_threshold = low_threshold
        self.supported_props = set(supported_props)
        self.power_save = False
        self.interactive = True
        self.thermal_status = "NONE"
        self.thermal_supported = state != "absent"
        self.broadcasts = []
        self._battery_listeners = []
        self._thermal_listeners = []
        self.whitelist = set()
    def percent(self):
        return self.level * 100 // self.scale   # scale 不恒 100
    def register_battery(self, cb):
        self._battery_listeners.append(cb)
        cb(self.battery_intent())      # sticky: 注册即收到当前值
        return "Registered"
    def battery_intent(self):
        return {"action": "ACTION_BATTERY_CHANGED", "level": self.level,
                "scale": self.scale, "status": self.status,
                "plugged": self.plugged}
    def set_level(self, level):
        old_pct = self.percent()
        self.level = level
        for cb in self._battery_listeners:
            cb(self.battery_intent())
        if self.percent() <= self.low_threshold < old_pct:
            self.broadcasts.append("ACTION_BATTERY_LOW")
        if old_pct <= self.low_threshold < self.percent():
            self.broadcasts.append("ACTION_BATTERY_OKAY")
    def get_int_property(self, name):
        if name not in self.supported_props:
            return -2**31              # Integer.MIN_VALUE, 不返回 0 冒充
        return {"CAPACITY": self.percent(),
                "CHARGE_COUNTER": self.level * 1000}[name]
    def compute_charge_time_remaining(self):
        return -1 if "CHARGE_TIME" not in self.supported_props else 3600000
    def set_power_save(self, on):
        self.power_save = on
        self.broadcasts.append("ACTION_POWER_SAVE_MODE_CHANGED")
        return on
    def background_restrictions(self):
        # 省电限制形态逐项, 不只翻布尔值
        return {"job_delayed": self.power_save,
                "location_throttled": self.power_save,
                "network_restricted": self.power_save}
    def set_interactive(self, on):
        self.interactive = on
        self.broadcasts.append("ACTION_SCREEN_ON" if on else "ACTION_SCREEN_OFF")
    def is_ignoring_battery_optimizations(self, pkg):
        return pkg in self.whitelist
    def acquire_wakelock(self, name, timeout_ms=None, refcounted=True):
        wl = self.clock.wakelocks.setdefault(
            name, {"count": 0, "expiry": None, "refcounted": refcounted})
        wl["count"] = wl["count"] + 1 if refcounted else 1
        wl["expiry"] = self.clock.now_ms + timeout_ms if timeout_ms else None
        return wl["count"]
    def release_wakelock(self, name):
        wl = self.clock.wakelocks.get(name)
        if not wl or wl["count"] == 0:
            raise PeriphError("RuntimeException", "wakelock-underflow")
        wl["count"] -= 1
        return wl["count"]
    def process_died(self, names):
        for n in names:
            if n in self.clock.wakelocks:
                self.clock.wakelocks[n]["count"] = 0   # 进程死亡释放
    def register_thermal(self, cb):
        self._thermal_listeners.append(cb)
        cb(self.thermal_status)        # 注册即回调当前值
    def set_thermal(self, status):
        if status not in THERMAL:
            raise PeriphError("IllegalArgumentException", status)
        self.thermal_status = status if self.thermal_supported else "NONE"
        for cb in self._thermal_listeners:
            cb(self.thermal_status)
    def get_thermal_headroom(self):
        return float("nan") if not self.thermal_supported else 0.5


# ------------------------------------------------------------------ Location
class Location:
    def __init__(self, clock, state="scripted",
                 providers=("gps", "network", "fused", "passive"),
                 permission="fine", enabled=True, mock_marking=True,
                 coarse_grid_m=2000, background=False,
                 background_permission=True, mock_appop=False):
        assert state in TRI_STATES
        self.clock = clock
        self.state = state
        self.providers = [] if state == "absent" else list(providers)
        self.permission = permission   # none/coarse/fine
        self.enabled = enabled
        self.provider_enabled = {p: True for p in self.providers}
        self.mock_marking = mock_marking
        self.coarse_grid_m = coarse_grid_m
        self.background = background
        self.background_permission = background_permission
        self.mock_appop = mock_appop
        self.listeners = {}            # provider -> [cb]
        self.last_known = {}
        self.broadcasts = []
        self.min_interval_ms = 0
        self._last_delivered_ms = -10**9
        self.pending_batch = []
    def get_providers(self):
        return list(self.providers)    # absent: 空列表
    def is_location_enabled(self):
        return self.enabled
    def is_provider_enabled(self, provider):
        return self.provider_enabled.get(provider, False)
    def set_enabled(self, on):
        self.enabled = on
        self.broadcasts.append("MODE_CHANGED_ACTION")
    def request_updates(self, provider, cb, min_interval_ms=0):
        """三形态分开: 不存在 IAE / 无权限 Security / 关闭注册成功无回调."""
        if provider not in self.providers:
            raise PeriphError("IllegalArgumentException", provider)
        if self.permission == "none":
            raise PeriphError("SecurityException", "location")
        self.listeners.setdefault(provider, []).append(cb)
        self.min_interval_ms = min_interval_ms
        return "Registered"
    def _shape(self, provider, lat, lng, accuracy, mock=False):
        if self.permission == "coarse":
            grid_deg = self.coarse_grid_m / 111000.0   # 网格化近似+精度放大
            lat = round(lat / grid_deg) * grid_deg
            lng = round(lng / grid_deg) * grid_deg
            accuracy = max(accuracy, self.coarse_grid_m)
        return {"provider": provider, "lat": lat, "lng": lng,
                "accuracy": accuracy, "time_ms": self.clock.now_ms,
                "elapsed_realtime_ns": self.clock.elapsed_realtime_ms * 1_000_000,
                "is_mock": bool(mock or (self.mock_marking
                                         and self.state == "scripted")),
                "has_accuracy": True}
    def inject(self, provider, lat, lng, accuracy=5):
        """脚本轨迹注入; provider 关闭/后台无权限静默无回调 (guest 同形)."""
        loc = self._shape(provider, lat, lng, accuracy)
        self.last_known[provider] = loc
        if not self.enabled or not self.provider_enabled.get(provider, False):
            return "NoCallbackProviderOff"
        if self.background and not self.background_permission:
            return "NoCallbackBackground"
        if self.clock.now_ms - self._last_delivered_ms < self.min_interval_ms:
            return "Throttled"         # minInterval 节流丢弃
        self._last_delivered_ms = self.clock.now_ms
        for cb in self.listeners.get(provider, []):
            cb(loc)
        return "Delivered"
    def inject_batch(self, provider, points):
        """maxWaitTime 批投递: 多条一次回调."""
        locs = [self._shape(provider, la, ln, ac) for la, ln, ac in points]
        if locs:
            self.last_known[provider] = locs[-1]
        for cb in self.listeners.get(provider, []):
            cb(locs)
        return len(locs)
    def get_last_known(self, provider):
        if self.permission == "none":
            raise PeriphError("SecurityException", "location")
        return self.last_known.get(provider)   # 无缓存 null; 陈旧带旧时间戳
    def add_test_provider(self, name):
        if not self.mock_appop:
            raise PeriphError("SecurityException", "mock-location-appop")
        if name not in self.providers:
            self.providers.append(name)
            self.provider_enabled[name] = True
        return name
    def set_test_provider_location(self, name, lat, lng):
        if not self.mock_appop:
            raise PeriphError("SecurityException", "mock-location-appop")
        loc = self._shape(name, lat, lng, 5, mock=True)  # isMock 如实标记
        self.last_known[name] = loc
        return loc
    @staticmethod
    def derive_speed(p1, p2):
        """速度由相邻点推导自洽, 不独立撒谎."""
        dt = (p2["time_ms"] - p1["time_ms"]) / 1000.0
        if dt <= 0:
            return 0.0
        dlat = (p2["lat"] - p1["lat"]) * 111000
        dlng = (p2["lng"] - p1["lng"]) * 111000
        return math.hypot(dlat, dlng) / dt


class PeripheralWorld:
    """四面三态独立入画像; 事件脚本确定性 (同脚本同种子哈希一致)."""
    def __init__(self, states=None):
        states = states or {}
        self.clock = VirtualClock()
        self.audio = Audio(self.clock, states.get("audio", "scripted"))
        self.camera = Camera(self.clock, states.get("camera", "scripted"))
        self.power = Power(self.clock, states.get("power", "scripted"))
        self.location = Location(self.clock, states.get("location", "scripted"))
        self.event_log = []
    def run_script(self, script):
        """script: [(virtual_time, surface, event, payload)] 队列."""
        for t, surface, event, payload in sorted(script, key=lambda e: e[0]):
            if t > self.clock.now_ms:
                self.clock.advance(t - self.clock.now_ms)
            self.event_log.append((t, surface, event, payload))
            if surface == "power" and event == "set_level":
                self.power.set_level(payload)
            elif surface == "camera" and event == "privacy":
                self.camera.privacy_disabled = payload
            elif surface == "location" and event == "inject":
                self.location.inject(*payload)
        return self.event_log
    def event_hash(self):
        blob = json.dumps(self.event_log, sort_keys=True, default=str)
        return hashlib.sha256(blob.encode()).hexdigest()
