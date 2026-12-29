#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""input_display_model.py -- android-ukernel 输入/显示可执行规格模型 (第四阶段 B).

依据 batch-66 (输入/显示落地规格, AOSP android-15.0.0_r1 锚点).
原创实现, Apache-2.0 只借语义. 诚实标注: 规格模型非真 InputDispatcher/
SurfaceFlinger; 真机未验证; NUM_BUFFER_SLOTS/ANR 基数/evdev ioctl/IME
管线 src-L3, 数值画像化不写死猜测. 虚拟时钟单源, 失败不静默成功.
"""
from __future__ import annotations
import itertools
from dataclasses import dataclass, field

CALLBACK_ORDER = ("INPUT", "ANIMATION", "INSETS_ANIMATION", "TRAVERSAL", "COMMIT")
CANCEL_TRIGGERS = ("focus_loss", "system_intercept", "out_of_bounds",
                   "window_destroyed", "config_change")
ORACLE_GAPS = [
    "真机未验证: 事件序/ANR/帧时序只对 batch-66 文本自洽",
    "NUM_BUFFER_SLOTS 数值未核 (BufferQueueDefs.h 404), 槽位上限画像化",
    "ANR 基数数值画像采集, 模型只定构成式 基数×倍率",
    "evdev ioctl 形态与 IME 管线 src-L3, 只定接缝二形态",
    "同时刻投递序 输入<vsync<定时器 为推断登记, 待真机校准",
]


class IDError(Exception):
    def __init__(self, kind, detail=""):
        super().__init__(kind + (":" + detail if detail else ""))
        self.kind = kind


class VirtualClock:
    """单源: eventTime/downTime 用 MONOTONIC, frameTimeNanos 同时钟纳秒域."""
    def __init__(self):
        self.now_ms = 0
    def advance(self, ms):
        self.now_ms += ms
        return self.now_ms
    @property
    def now_ns(self):
        return self.now_ms * 1_000_000


class InputDevices:
    """画像声明面: 未声明设备不存在, 查询空集/明确错误, 不编造默认设备."""
    def __init__(self, profiles=()):
        self.profiles = {p["id"]: dict(p) for p in profiles}
    def get_ids(self):
        return sorted(self.profiles)
    def get(self, device_id):
        if device_id not in self.profiles:
            raise IDError("NoSuchDevice", str(device_id))
        return dict(self.profiles[device_id])
    def motion_range(self, device_id, axis):
        p = self.get(device_id)
        for a in p.get("axes", []):
            if a["code"] == axis:
                return dict(a)
        return None                    # 画像外轴: 空, 不编造量程
    def ioctl_capability(self, device_id, capability):
        p = self.get(device_id)
        return capability in p.get("capabilities", set())  # 画像外能力位清零


class TouchPipeline:
    """原始帧->mapper->通知: SYN_REPORT 帧原子, SYN_DROPPED 重同步;
    MT slot 号不泄漏为 pointer id; 手势内 id 稳定, 结束后才复用."""
    def __init__(self, clock, batch_window_ms=0):
        self.clock = clock
        self.batch_window_ms = batch_window_ms   # 0=逐事件, 合法档须登记
        self.slots = {}                # slot -> {tracking_id, x, y}
        self.pointer_ids = {}          # slot -> pointer_id
        self._free_ids = []
        self._next_id = itertools.count()
        self.gesture_active = False
        self.down_time = None
        self.history = []              # MOVE 历史采样 (时间单调)
        self.resync_count = 0
    def _alloc_id(self, slot):
        pid = self._free_ids.pop(0) if self._free_ids else next(self._next_id)
        self.pointer_ids[slot] = pid
        return pid
    def process_frame(self, raw_events):
        """raw_events: [(type, code, value)] 一帧; 无 SYN_REPORT 不生效."""
        types = [e[0] for e in raw_events]
        if "SYN_DROPPED" in types:
            self.slots.clear()         # 丢弃半帧, 重读当前轴状态
            self.resync_count += 1
            return [{"action": "RESYNC"}]
        if "SYN_REPORT" not in types:
            return []                  # 半帧不原子生效
        out = []
        for typ, code, value in raw_events:
            if typ == "SLOT":
                self._cur_slot = code
            elif typ == "TRACKING_ID":
                slot = getattr(self, "_cur_slot", 0)
                if value == -1:
                    pid = self.pointer_ids.pop(slot, None)
                    self.slots.pop(slot, None)
                    if pid is not None:
                        out.append(self._event("POINTER_UP", pid, slot))
                        self._free_ids.append(pid)
                else:
                    self.slots[slot] = {"tracking_id": value, "x": 0, "y": 0}
                    pid = self._alloc_id(slot)
                    if not self.gesture_active:
                        self.gesture_active = True
                        self.down_time = self.clock.now_ms
                        out.append(self._event("DOWN", pid, slot))
                    else:
                        out.append(self._event("POINTER_DOWN", pid, slot))
            elif typ in ("X", "Y"):
                slot = getattr(self, "_cur_slot", 0)
                if slot in self.slots:
                    self.slots[slot][typ.lower()] = value
        if out and all(e["action"] == "POINTER_UP" for e in out) \
                and not self.slots:
            out[-1]["action"] = "UP"
            self.gesture_active = False
        return out
    def _event(self, action, pointer_id, slot):
        # pointer index 与 id 严格区分: index=当前活跃序, id=手势稳定标识
        index = sorted(self.pointer_ids.values()).index(pointer_id) \
            if pointer_id in self.pointer_ids.values() else 0
        return {"action": action, "pointer_id": pointer_id,
                "pointer_index": index, "slot": slot,
                "event_time": self.clock.now_ms,   # 采样时刻非投递时刻
                "down_time": self.down_time}
    def move(self, x, y):
        if not self.gesture_active:
            return None
        self.history.append((self.clock.now_ms, x, y))
        hist = list(self.history) if self.batch_window_ms else []
        return {"action": "MOVE", "x": x, "y": y,
                "event_time": self.clock.now_ms, "down_time": self.down_time,
                "historical": hist}
    def cancel_gesture(self):
        self.slots.clear()
        for pid in self.pointer_ids.values():
            self._free_ids.append(pid)
        self.pointer_ids.clear()
        was = self.gesture_active
        self.gesture_active = False
        return was


class Dispatcher:
    """焦点/取消/ANR/背压: CANCEL 恰一次, 后续不投; 无焦点走 ANR 路径."""
    def __init__(self, clock, anr_base_ms=5000, hw_timeout_multiplier=1,
                 channel_capacity=16, drop_policy="drop_new"):
        self.clock = clock
        self.anr_timeout_ms = anr_base_ms * hw_timeout_multiplier  # 构成式
        self.focus_window = None
        self.focus_app = None
        self.delivered = []            # (window, event)
        self.gesture_window = None
        self.cancel_sent = False
        self.anr_log = []
        self.channel_capacity = channel_capacity
        self.drop_policy = drop_policy
        self.channel = []
        self.dropped_count = 0
        self.stale_dropped = 0
        self.inject_permission = True
    def set_focus(self, window, app=None):
        old = self.focus_window
        self.focus_window = window
        self.focus_app = app or window
        if old and old != window and self.gesture_window == old:
            self.inject_cancel("focus_loss")
    def begin_gesture(self, window):
        self.gesture_window = window
        self.cancel_sent = False
    def inject_cancel(self, trigger):
        """五触发枚举; CANCEL 恰一次, 后该手势 MOVE/UP 不再投递."""
        if trigger not in CANCEL_TRIGGERS:
            raise IDError("UnknownCancelTrigger", trigger)
        if self.gesture_window is None or self.cancel_sent:
            return False
        self.cancel_sent = True
        self.delivered.append((self.gesture_window,
                               {"action": "ACTION_CANCEL", "trigger": trigger}))
        self.gesture_window = None
        return True
    def dispatch(self, event, wait_ms=0):
        """返回 Delivered|ANR|DroppedAfterCancel|Queued; 不静默吞."""
        if event.get("action") in ("MOVE", "UP") and self.cancel_sent \
                and self.gesture_window is None:
            return "DroppedAfterCancel"
        if self.focus_window is None:
            # 无焦点: ANR 计时, 超时前焦点到达不报 ANR (最终状态复查)
            if wait_ms >= self.anr_timeout_ms:
                kind = "no_focus_app" if self.focus_app is None else "no_focus_window"
                self.anr_log.append(kind)
                return "ANR:" + kind
            return "WaitingForFocus"
        if len(self.channel) >= self.channel_capacity:
            self.dropped_count += 1    # 背压丢弃计数可观察
            if self.drop_policy == "drop_oldest":
                self.channel.pop(0)
            else:
                return "DroppedChannelFull"
        self.channel.append(event)
        self.delivered.append((self.focus_window, event))
        return "Delivered"
    def dispatch_stale_check(self, event, age_ms, stale_timeout_ms):
        if age_ms > stale_timeout_ms:
            self.stale_dropped += 1
            return "DroppedStale"
        return self.dispatch(event)
    def inject_input(self, event):
        if not self.inject_permission:
            raise IDError("SecurityException", "injectInputEvent")
        return self.dispatch(event)


class KeyPipeline:
    def __init__(self, clock, long_press_ms=400):
        self.clock = clock
        self.long_press_ms = long_press_ms
        self._down_at = {}
        self._repeat = {}
    def key_down(self, keycode, scan_code=0):
        now = self.clock.now_ms
        if keycode in self._down_at:
            self._repeat[keycode] += 1
        else:
            self._down_at[keycode] = now
            self._repeat[keycode] = 0
        return {"action": "ACTION_DOWN", "keycode": keycode,
                "scan_code": scan_code,   # 未知键码不丢弃
                "repeat_count": self._repeat[keycode],
                "flags": ["FLAG_LONG_PRESS"]
                if now - self._down_at[keycode] >= self.long_press_ms else []}
    def key_up(self, keycode):
        self._down_at.pop(keycode, None)
        self._repeat.pop(keycode, None)
        return {"action": "ACTION_UP", "keycode": keycode}


class Choreographer:
    """回调序 INPUT->ANIMATION->INSETS_ANIMATION->TRAVERSAL->COMMIT 写死;
    frameTime=vsync 时刻; 跳帧对齐最新 vsync 不补跑; 不倒退投递."""
    def __init__(self, clock, period_ms=16):
        self.clock = clock
        self.period_ms = period_ms
        self.callbacks = {t: [] for t in CALLBACK_ORDER}
        self._pending_next = []
        self.last_frame_time_ns = -1
        self.skipped_frames = 0
        self.screen_on = True
        self.input_queue = []          # (event_time_ms, event)
        self.frame_log = []
    def post(self, cb_type, fn):
        if cb_type not in CALLBACK_ORDER:
            raise IDError("UnknownCallbackType", cb_type)
        self.callbacks[cb_type].append(fn)
    def set_period(self, period_ms):
        self.period_ms = period_ms     # 模式变更重算周期, frameTime 不回退
    def do_frame(self, vsync_ms):
        if not self.screen_on:
            return "ScreenOffNoVsync"  # 息屏停 vsync 回调
        frame_ns = vsync_ms * 1_000_000
        if frame_ns <= self.last_frame_time_ns:
            return "WaitNextVsync"     # frameTime 倒退不投递
        if self.last_frame_time_ns >= 0:
            gap = (frame_ns - self.last_frame_time_ns) // (self.period_ms * 1_000_000)
            if gap > 1:
                self.skipped_frames += gap - 1   # 跳帧计数, 不补跑中间帧
        # 输入在 INPUT 回调前完成分发; 晚于本帧 vsync 的归下一帧
        ready = [e for t, e in self.input_queue if t <= vsync_ms]
        self.input_queue = [(t, e) for t, e in self.input_queue if t > vsync_ms]
        order = []
        for cb_type in CALLBACK_ORDER:
            fns, self.callbacks[cb_type] = self.callbacks[cb_type], []
            for fn in fns:             # 同类型按注册序
                order.append(cb_type)
                fn(frame_ns)
        # 回调内注册的新回调进下一帧 (post 期间写入 callbacks, 本帧已取走)
        self.last_frame_time_ns = frame_ns
        self.frame_log.append((frame_ns, tuple(order), len(ready)))
        return ("Frame", frame_ns, order, ready)


class BufferQueue:
    """槽位 FREE->DEQUEUED->QUEUED->ACQUIRED->FREE; cancel 回 FREE;
    记账 maxDequeued+maxAcquired+(async||cannotBlock?1:0)<=maxBufferCount."""
    def __init__(self, clock, max_buffer_count=3, async_mode=False,
                 cannot_block=False, vsync_period_ms=16):
        self.clock = clock
        self.max_buffer_count = max_buffer_count   # 画像化 (src-L3 数值)
        self.async_mode = async_mode
        self.cannot_block = cannot_block
        self.vsync_period_ms = vsync_period_ms
        self.slots = {}                # slot -> state
        self._next_slot = itertools.count()
        self.frame_number = 0
        self.presented = []            # (frame, present_ms) 单调
        self.dropped_frames = 0
        self.abandoned = False
        self.producer_connected = True
        self.fences = {}               # slot -> signal_time_ms or None
    def _count(self, state):
        return sum(1 for s in self.slots.values() if s == state)
    def accounting_ok(self, max_dequeued, max_acquired):
        extra = 1 if (self.async_mode or self.cannot_block) else 0
        return max_dequeued + max_acquired + extra <= self.max_buffer_count
    def dequeue(self):
        if self.abandoned:
            raise IDError("Abandoned")
        if not self.producer_connected:
            raise IDError("NoConnectedProducer")   # 与 abandoned 分开
        for slot, state in self.slots.items():
            if state == "FREE":
                self.slots[slot] = "DEQUEUED"
                return slot
        if len(self.slots) < self.max_buffer_count:
            slot = next(self._next_slot)
            self.slots[slot] = "DEQUEUED"
            return slot
        if self.async_mode or self.cannot_block:
            # 异步档: 丢最旧 QUEUED 帧或明确错误 (本档=丢最旧+计数)
            for slot, state in self.slots.items():
                if state == "QUEUED":
                    self.slots[slot] = "DEQUEUED"
                    self.dropped_frames += 1
                    return slot
            raise IDError("WouldBlock")
        raise IDError("WouldBlock")    # 同步档无空槽: 阻塞形态显式
    def queue(self, slot, desired_present_ms=None):
        if self.abandoned:
            raise IDError("Abandoned")
        if self.slots.get(slot) != "DEQUEUED":
            raise IDError("IllegalTransition", "queue-not-dequeued")
        self.slots[slot] = "QUEUED"
        self.frame_number += 1
        # 呈现按 vsync 网格取整, 迟到顺延不回填过去, 时间戳单调
        want = desired_present_ms if desired_present_ms is not None else self.clock.now_ms
        grid = ((want + self.vsync_period_ms - 1) // self.vsync_period_ms) \
            * self.vsync_period_ms
        last = self.presented[-1][1] if self.presented else 0
        present = max(grid, last)
        self.presented.append((self.frame_number, present))
        return self.frame_number
    def cancel(self, slot):
        if self.slots.get(slot) != "DEQUEUED":
            raise IDError("IllegalTransition", "cancel-not-dequeued")
        self.slots[slot] = "FREE"
        return slot
    def acquire(self, slot, fence_signal_ms=None):
        if self.slots.get(slot) != "QUEUED":
            raise IDError("IllegalTransition", "acquire-not-queued")
        self.slots[slot] = "ACQUIRED"
        self.fences[slot] = fence_signal_ms
        return slot
    def wait_fence(self, slot, timeout_ms):
        """fence 未 signal 等待; 永不 signal 超时形态, 不恒 signal 冒充."""
        sig = self.fences.get(slot)
        if sig is not None and sig <= self.clock.now_ms + timeout_ms:
            self.clock.advance(max(0, sig - self.clock.now_ms))
            return "Signaled"
        self.clock.advance(timeout_ms)
        return "FenceTimeout"
    def release(self, slot):
        if self.slots.get(slot) != "ACQUIRED":
            raise IDError("IllegalTransition", "release-not-acquired")
        self.slots[slot] = "FREE"
        return slot
    def abandon(self):
        self.abandoned = True


class Surface:
    """生命周期: surfaceChanged 先于新尺寸首帧; lock/post 配对校验."""
    def __init__(self, clock):
        self.clock = clock
        self.alive = True
        self.width = self.height = 0
        self.locked = False
        self.events = []
        self.queue = BufferQueue(clock)
    def changed(self, w, h):
        if not self.alive:
            raise IDError("SurfaceDestroyed")
        self.width, self.height = w, h
        self.events.append(("surfaceChanged", w, h))
    def lock_canvas(self):
        if not self.alive:
            raise IDError("SurfaceDestroyed", "lockCanvas")  # 不返回伪 Canvas
        if self.locked:
            raise IDError("AlreadyLocked")
        self.locked = True
        return {"canvas": True, "w": self.width, "h": self.height}
    def unlock_and_post(self):
        if not self.locked:
            raise IDError("NotLocked")
        self.locked = False
        self.events.append(("posted", self.clock.now_ms))
        return "Posted"
    def destroy(self):
        self.alive = False
        self.queue.abandon()
        self.events.append(("surfaceDestroyed",))


class DisplayProfile:
    """显示画像: apps/system 两视图过滤分开; 画像外模式不编造."""
    def __init__(self, modes, system_extra_modes=()):
        self.modes = list(modes)
        self.system_modes = list(modes) + list(system_extra_modes)
        self.active = modes[0] if modes else None
        self.state = "ON"
    def supported_modes(self, system_view=False):
        return list(self.system_modes if system_view else self.modes)
    def set_mode(self, mode):
        if mode not in self.system_modes:
            raise IDError("UnsupportedMode", str(mode))
        self.active = mode
        return mode
