#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""boot_chain_model.py -- android-ukernel 启动链可执行规格模型 (第四阶段 B).

依据 batch-64 (启动链落地规格, AOSP android-15.0.0_r1 锚点) + batch-16.
原创实现, Apache-2.0 侧只借语义/顺序形状, 未复制源码. GPL 无涉.
诚实标注: 可执行规格模型, 不是真 init/servicemanager/zygote; 真机未验证;
.rc 实物/property_contexts 全表/hwservicemanager/真机启动轨迹未下载,
触发器集合与服务清单按画像注入, 本模型只定机制与顺序 (batch-64 §0).
失败形态显式返回/抛错, 不静默成功.
"""
from __future__ import annotations
import itertools
from dataclasses import dataclass, field

STAGES = ("first-stage", "PropertyInit", "selinux-label", "early-init",
          "init", "late-init", "post-fs", "post-fs-data", "zygote-start",
          "boot", "boot_completed")
PROP_VALUE_MAX = 92          # 含终止符: 值长 >=92 拒绝不截断 (batch-64 §3)
PROP_NAME_MAX = 31           # 画像档 (逐档登记, 模型取此档)
ZYGOTE_STEPS = ("drop_privileges", "mount_namespace", "selinux_domain",
                "seccomp_install", "target_sdk_switch")  # 顺序写死 §5
ORACLE_GAPS = [
    "真机未验证: 顺序/失败窗口只对 batch-64 文本自洽, 无真机启动轨迹差分",
    ".rc 实物与 property/service_contexts 全表未下载, 清单为画像注入",
    "hwservicemanager/vintf 未下载 (src-L3): HAL 注册面只建 absent 拒绝形态",
    "critical 后果默认登记 recovery 语义不真重启; 退避时长为画像参数",
    "getService 超时数值入画像, 模型只定三形态分工不写死真机数值",
]


class BootError(Exception):
    def __init__(self, kind, detail=""):
        super().__init__(kind + (":" + detail if detail else ""))
        self.kind = kind


class VirtualClock:
    """虚拟时钟单源: 全部阶段/退避/wait 读同一源, 宿主墙钟不进入."""
    def __init__(self):
        self.now_ms = 0
        self._events = []          # (time, seq, fn)
        self._seq = itertools.count()
    def schedule(self, delay_ms, fn):
        self._events.append((self.now_ms + delay_ms, next(self._seq), fn))
        self._events.sort(key=lambda e: (e[0], e[1]))
    def advance(self, ms):
        target = self.now_ms + ms
        while self._events and self._events[0][0] <= target:
            t, _, fn = self._events.pop(0)
            self.now_ms = t
            fn()
        self.now_ms = target
    def advance_to_next(self):
        if not self._events:
            return False
        self.advance(self._events[0][0] - self.now_ms)
        return True


@dataclass
class _Prop:
    value: str
    serial: int = 1


class PropertyService:
    """property: 读无 IPC (trie 模型), 写单写者; set 原子提交点四合一."""
    def __init__(self, boot, contexts=None):
        self.boot = boot
        self.props = {}
        self.contexts = contexts or {}     # prefix -> context_file
        self.denied_read_prefixes = set()
        self.denied_write_prefixes = set()
        self.waiters = []                  # (name, old_serial, callback)
        self.persist_loaded = False
        self.persist_disk = {}             # 落盘值 (post-fs-data 加载)
        self.persist_pending = {}          # 未加载时内存暂存
        self.ctl_handler = None            # ctl.* 转服务控制, 不是属性
    def _ctx_file(self, name):
        for pfx, f in sorted(self.contexts.items(), key=lambda kv: -len(kv[0])):
            if name.startswith(pfx):
                return f
        return "property_contexts"
    def get(self, name):
        if name.startswith("ctl."):
            return ("NotFound", None)      # ctl.* get 读不到
        for pfx in self.denied_read_prefixes:
            if name.startswith(pfx):
                # denial 只暴露上下文文件名, 不暴露属性名
                return ("Denied", self._ctx_file(name))
        p = self.props.get(name)
        return ("Found", (p.value, p.serial)) if p else ("NotFound", None)
    def set(self, name, value, caller="init"):
        """返回 Ok(serial)|Denied|ReadOnly|TooLong|InvalidName; 失败零副作用."""
        if name.startswith("ctl."):
            if self.ctl_handler is None:
                return ("Denied", "ctl")
            return self.ctl_handler(name[4:], caller)
        if not name or len(name) > PROP_NAME_MAX or any(
                not (c.isalnum() or c in "._-") for c in name):
            return ("InvalidName", name)
        if len(value) >= PROP_VALUE_MAX:   # 92 含终止符, 超长拒绝不截断
            return ("TooLong", len(value))
        for pfx in self.denied_write_prefixes:
            if name.startswith(pfx):
                self.boot.avc_log.append({"action": "property_service set",
                                          "name": name, "caller": caller})
                return ("Denied", name)    # 写 denial 带属性名 (与读不同)
        cur = self.props.get(name)
        if name.startswith("ro.") and cur is not None:
            return ("ReadOnly", cur.value)  # ro.* 只写一次, 不改值
        # 原子提交: 值可见+serial 递增+waiters 唤醒+触发器入队同一提交点
        serial = (cur.serial + 1) if cur else 1
        self.props[name] = _Prop(value, serial)
        if name.startswith("persist.") and not self.persist_loaded:
            self.persist_pending[name] = value
        elif name.startswith("persist."):
            self.persist_disk[name] = value
        for wname, old, cb in list(self.waiters):
            if wname == name and serial != old:
                self.waiters.remove((wname, old, cb))
                cb(serial)
        self.boot.enqueue_trigger("property:%s=%s" % (name, value))
        return ("Ok", serial)
    def load_build_prop(self, pairs):
        """build.prop 加载序先到先得 (ro 一次性), 返回被拒的后续键."""
        rejected = []
        for k, v in pairs:
            if self.set(k, v)[0] != "Ok":
                rejected.append(k)
        return rejected
    def load_persist(self, conflict_winner="disk"):
        """post-fs-data 加载: 落盘 vs 内存冲突胜负入画像; 早期读空窗口已复刻."""
        self.persist_loaded = True
        for k, v in self.persist_disk.items():
            if k in self.persist_pending and conflict_winner == "memory":
                self.persist_disk[k] = self.persist_pending[k]
            else:
                cur = self.props.get(k)
                self.props[k] = _Prop(v, (cur.serial + 1) if cur else 1)
        self.persist_pending.clear()
    def wait(self, name, old_serial, timeout_ms, clock):
        """wait 允许虚假唤醒形态登记; 返回 Changed(serial)|Timeout."""
        p = self.props.get(name)
        if p and p.serial != old_serial:
            return ("Changed", p.serial)
        result = []
        self.waiters.append((name, old_serial, lambda s: result.append(s)))
        clock.schedule(timeout_ms, lambda: None)
        while not result and clock.advance_to_next():
            p = self.props.get(name)
            if p and p.serial != old_serial:
                return ("Changed", p.serial)
        return ("Changed", result[0]) if result else ("Timeout", None)


@dataclass
class ServiceDef:
    name: str
    svc_class: str = "main"        # core/main/late_start
    oneshot: bool = False
    disabled: bool = False
    critical_window_ms: int = 60000
    critical_max_crashes: int = 4  # "exited 4 times" 形态
    exec_ok: bool = True
    sockets: list = field(default_factory=list)   # (name, persist)
    onrestart: list = field(default_factory=list)


class InitCore:
    """init 服务管理: 单线程事件循环, 动作队列串行, 状态+属性+触发器原子."""
    def __init__(self, boot):
        self.boot = boot
        self.defs = {}
        self.state = {}            # name -> Stopped/Running/Restarting/Disabled
        self.crashes = {}          # name -> [virtual times]
        self.backoff_until = {}
        self.bound_sockets = {}    # socket name -> service (init 预创建传 fd)
        self.recovery_triggered = []
        self.onrestart_ran = []
    def define(self, svc):
        self.defs[svc.name] = svc
        self.state[svc.name] = "Disabled" if svc.disabled else "Stopped"
        self.boot.props.props["init.svc." + svc.name] = _Prop(self.state[svc.name].lower())
    def _set_state(self, name, state):
        self.state[name] = state
        # 状态变+属性变+触发器入队三者原子, 轮询不到中间态
        p = self.boot.props.props.get("init.svc." + name)
        serial = (p.serial + 1) if p else 1
        self.boot.props.props["init.svc." + name] = _Prop(state.lower(), serial)
        self.boot.enqueue_trigger("property:init.svc.%s=%s" % (name, state.lower()))
    def start(self, name, explicit=True):
        if name not in self.defs:
            return "NoSuch"
        if self.state[name] == "Running":
            return "AlreadyRunning"
        if self.state[name] == "Disabled" and not explicit:
            return "Disabled"              # class 启动跳过 disabled
        if self.boot.clock.now_ms < self.backoff_until.get(name, 0):
            return "BackoffRejected"       # 退避期间 start 拒绝 (写死登记)
        svc = self.defs[name]
        for sock, _persist in svc.sockets:
            if sock in self.bound_sockets and self.bound_sockets[sock] != name:
                return "EADDRINUSE"        # 服务自 bind 同名失败形态
        if not svc.exec_ok:
            self._set_state(name, "Stopped")   # exec 失败: 不跑 onrestart
            return "ExecFailed"
        for sock, _ in svc.sockets:
            self.bound_sockets[sock] = name
        self._set_state(name, "Running")
        return "Started"
    def start_class(self, svc_class):
        return {n: self.start(n, explicit=False)
                for n, d in self.defs.items() if d.svc_class == svc_class}
    def stop(self, name):
        if name not in self.defs:
            return "NoSuch"
        svc = self.defs[name]
        for sock, persist in svc.sockets:
            if not persist:
                self.bound_sockets.pop(sock, None)   # 非 persist 停服删除
        self._set_state(name, "Stopped")
        return "Stopped"
    def restart(self, name):
        self.stop(name)                    # stop 后等退出再 start
        return self.start(name)
    def service_exit(self, name, crash=False):
        svc = self.defs[name]
        if svc.oneshot and not crash:
            self._set_state(name, "Disabled")   # oneshot 退出转 disabled
            return "Disabled"
        if crash:
            now = self.boot.clock.now_ms
            hist = [t for t in self.crashes.get(name, [])
                    if now - t < svc.critical_window_ms] + [now]
            self.crashes[name] = hist
            if len(hist) >= svc.critical_max_crashes:
                self._set_state(name, "Stopped")
                self.recovery_triggered.append(name)  # 禁止静默无限重启
                return "CriticalRecovery"
            self._set_state(name, "Restarting")
            self.backoff_until[name] = now + self.boot.restart_backoff_ms
            self.boot.clock.schedule(
                self.boot.restart_backoff_ms,
                lambda: self.state[name] == "Restarting" and self.start(name))
            for act in svc.onrestart:
                self.onrestart_ran.append((name, act))
            return "Restarting"
        self._set_state(name, "Stopped")
        return "Stopped"
    def ctl(self, cmd, name, caller):
        """ctl.start/stop/restart 属性通道, UKP 判定; 权限形态与属性 denial 区分."""
        if caller not in self.boot.ctl_allowed_callers:
            return ("Denied", "ctl-permission")
        fn = {"start": self.start, "stop": self.stop,
              "restart": self.restart}.get(cmd)
        if fn is None:
            return ("InvalidName", cmd)
        return ("Ok", fn(name))


class ServiceManager:
    """servicemanager 三形态: check 不阻塞 / get 等待 / waitForService."""
    def __init__(self, boot, duplicate_policy="reject", ready=True,
                 get_timeout_ms=5000):
        self.boot = boot
        self.registry = {}         # name -> (binder_id, owner_pid)
        self.ready = ready
        self.duplicate_policy = duplicate_policy
        self.get_timeout_ms = get_timeout_ms
        self.subscribers = {}      # name -> [cb]
        self.denied_add = set()
        self.denied_find = set()
        self.event_log = []
        self.registry["manager"] = ("manager-binder", 0)  # 自注册 manager
    def add_service(self, name, binder_id, owner_pid, caller="system"):
        if not self.ready:
            return "NotReady"
        if caller in self.denied_add:
            return "Denied"
        if name in self.registry and self.duplicate_policy == "reject":
            return "AlreadyExists"         # 禁止默认覆盖静默成功
        self.registry[name] = (binder_id, owner_pid)
        self.event_log.append(("registered", name))
        for cb in self.subscribers.get(name, []):
            cb(name, binder_id)
        return "Ok"
    def check_service(self, name, caller="app"):
        """不阻塞: 未注册/未就绪早期 check 空."""
        if caller in self.denied_find:
            return ("Denied", None)
        if not self.ready:
            return ("Ok", None)
        ent = self.registry.get(name)
        return ("Ok", ent[0] if ent else None)
    def get_service(self, name, caller="app"):
        """等待语义: 虚拟时钟推进至注册或超时 (超时形态入画像)."""
        status, val = self.check_service(name, caller)
        if status != "Ok" or val is not None:
            return (status, val)
        deadline = self.boot.clock.now_ms + self.get_timeout_ms
        while self.boot.clock.now_ms < deadline:
            if not self.boot.clock.advance_to_next():
                self.boot.clock.advance(deadline - self.boot.clock.now_ms)
                break
            status, val = self.check_service(name, caller)
            if val is not None:
                return ("Ok", val)
        return ("Timeout", None)
    def wait_for_service(self, name, caller="app"):
        return self.get_service(name, caller)
    def register_for_notifications(self, name, cb):
        self.subscribers.setdefault(name, []).append(cb)
        return "Ok"
    def owner_died(self, owner_pid):
        """死亡清理因果序: 移除 -> 通知订阅者 -> 后续 check 空."""
        for name, (binder_id, owner) in list(self.registry.items()):
            if owner == owner_pid:
                del self.registry[name]
                self.event_log.append(("removed", name))
                for cb in self.subscribers.get(name, []):
                    cb(name, None)
                self.event_log.append(("notified", name))
    def find_hal(self, name):
        """hwservicemanager absent 档: 拒绝形态同形, 不冒充已规格化."""
        return ("Denied", "hwservicemanager-absent")


class Zygote:
    """zygote: preload 后 fork; specialization 五步顺序写死, 任一步失败杀子."""
    def __init__(self, boot, usap_size=0):
        self.boot = boot
        self.preloaded = False
        self.usap_size = usap_size
        self.usap_available = usap_size
        self._pids = itertools.count(1000)
        self.children = {}         # pid -> args
        self.system_server_pid = None
        self.fd_whitelist = {0, 1, 2}
        self.open_fds = {0, 1, 2}
        self.timing_log = []
    def preload(self):
        self.preloaded = True
    def fork_system_server(self):
        if not self.preloaded:
            raise BootError("zygote-not-preloaded")
        pid = next(self._pids)
        self.system_server_pid = pid
        self.children[pid] = {"system_server": True}
        return pid
    def fork_app(self, args, fail_step=None):
        """返回 ChildPid 或 ('SpecializeFailed', step); 未知字段拒绝不忽略."""
        known = {"uid", "gids", "seinfo", "nice_name", "rlimits",
                 "mount_mode", "seccomp", "bind_mounts"}
        unknown = set(args) - known
        if unknown:
            return ("RejectedUnknownField", sorted(unknown))
        if not self.open_fds <= self.fd_whitelist:
            return ("SpecializeFailed", "fd_whitelist")  # 裸 fd 泄漏杀进程
        pid = next(self._pids)
        done = []
        for step in ZYGOTE_STEPS:
            if step == fail_step:
                # 任一步失败杀子进程, 父收到失败形态, pid 不登记
                return ("SpecializeFailed", step, tuple(done))
            done.append(step)
        via = "usap" if self.usap_available > 0 else "fork"
        if via == "usap":
            self.usap_available -= 1
        self.timing_log.append(via)        # USAP 耗尽回退普通 fork, 时序可观察
        self.children[pid] = dict(args)
        return pid
    def refill_usap(self):
        self.usap_available = self.usap_size


class BootChain:
    """阶段机: 顺序本身是规格, 画像可增触发器不可重排已有序."""
    def __init__(self, restart_backoff_ms=1000):
        self.clock = VirtualClock()
        self.stage_index = -1
        self.probe = []            # BootProbe{stage, seq, virtual_time}
        self._seq = itertools.count()
        self.trigger_queue = []
        self.trigger_handlers = {}
        self.executed_triggers = []
        self.avc_log = []
        self.ctl_allowed_callers = {"init", "system"}
        self.restart_backoff_ms = restart_backoff_ms
        self.props = PropertyService(self)
        self.init = InitCore(self)
        self.sm = ServiceManager(self)
        self.zygote = Zygote(self)
        self.props.ctl_handler = self._ctl
        self.data_mounted = False
        self.labels_ready = False
        self.devices_ready = False
    @property
    def stage(self):
        return STAGES[self.stage_index] if self.stage_index >= 0 else None
    def advance_stage(self, stage=None):
        nxt = STAGES[self.stage_index + 1] if self.stage_index + 1 < len(STAGES) else None
        if stage is not None and stage != nxt:
            raise BootError("stage-out-of-order", "%s != %s" % (stage, nxt))
        if nxt is None:
            raise BootError("boot-already-complete")
        self.stage_index += 1
        self.probe.append({"stage": nxt, "seq": next(self._seq),
                           "virtual_time": self.clock.now_ms})
        if nxt == "selinux-label":
            self.labels_ready = True
        if nxt == "early-init":
            self.devices_ready = True
        if nxt == "post-fs-data":
            self.data_mounted = True
            self.props.load_persist()
        if nxt == "zygote-start":
            self.zygote.preload()
        if nxt == "boot_completed":
            self.props.set("sys.boot_completed", "1")
        return nxt
    def run_to(self, stage):
        while self.stage != stage:
            self.advance_stage()
        return self.stage
    # 失败窗口探针 (batch-64 §6): 什么可用/什么失败逐格
    def window(self, resource):
        """返回 Available|Unavailable 形态; 未规格化标 Uncovered 不默认可用."""
        idx = self.stage_index
        def at(name):
            return idx >= STAGES.index(name)
        table = {
            "property_read": at("PropertyInit"),
            "device_node": at("early-init") and self.devices_ready,
            "selinux_label": at("selinux-label"),
            "data_partition": at("post-fs-data"),
            "apex": at("post-fs"),
            "zygote_socket": at("zygote-start"),
            "boot_completed_prop": at("boot_completed"),
        }
        if resource not in table:
            return "Uncovered"
        return "Available" if table[resource] else "Unavailable"
    def enqueue_trigger(self, trigger):
        self.trigger_queue.append(trigger)   # 入队序=执行序, 不合并默认
    def on_trigger(self, trigger, fn):
        self.trigger_handlers.setdefault(trigger, []).append(fn)
    def pump_triggers(self, wait_for_prop=None):
        """单线程串行执行; wait_for_prop 阻塞队列是语义不是 bug."""
        ran = []
        while self.trigger_queue:
            if wait_for_prop:
                name, value = wait_for_prop
                cur = self.props.get(name)
                if not (cur[0] == "Found" and cur[1][0] == value):
                    break                  # 阻塞: 后续动作不并行越过
            trig = self.trigger_queue.pop(0)
            self.executed_triggers.append(trig)
            ran.append(trig)
            for fn in self.trigger_handlers.get(trig, []):
                fn()
        return ran
    def _ctl(self, rest, caller):
        # ctl.start.<name> 形态
        parts = rest.split(".", 1)
        if len(parts) != 2:
            return ("InvalidName", rest)
        return self.init.ctl(parts[0], parts[1], caller)
