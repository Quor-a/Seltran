#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""binder_model.py -- android-ukernel binder 等价**规格模型** (第三阶段子任务 D).

依据: 共享研究 batch-35 (binder 等价规格) 与 batch-17 (binder 等价实现).
原创实现, 未复制 AOSP / 内核源码; 只借语义与接口形状.

======================================================================
诚实标注 (必读, 不得删改后冒充真机结论)
======================================================================
* 这是**可执行规格模型**, 不是真 binder: 没有 /dev/binder、没有内核
  驱动、没有 mmap 事务缓冲、没有真实线程调度; 同步阻塞 / 线程池 /
  死亡通知时序均为单线程确定性模拟, 只复刻 guest 可观察的语义形状.
* **驱动源码 oracle 缺口**: batch-35 下载的 binder.c 实为 14 字节
  `404: Not Found` 占位, 内核驱动源码未下载成功. 本模型驱动侧结论
  只依据 uapi 头与 libbinder 可见行为 (Parcel.cpp / IPCThreadState.cpp /
  Binder.cpp / ProcessState.cpp, Apache-2.0) 推导; 凡涉及驱动内部
  实现/时序处均标 ``ORACLE_GAP`` 并登记在 ``ORACLE_GAPS`` 中,
  待补下载驱动源码后复核, 不冒充已核对.
* **真机未验证**: 本模型全部断言只对规格文本自洽, 未在真机 / 真
  Android 上跑过差分; 与真机分歧的可能性逐项见 ORACLE_GAPS.
* 许可证: 本文件不引入 LICENSE (项目级决定未拍板); GPL 侧只学语义
  不抄代码, Apache 侧借鉴接口形状并保留此归属说明.

覆盖 (batch-35 §1-§8 / batch-17 §1-§6):
  引用即能力 / 身份恢复 / 强弱引用与提升失败 / 同进程短路 /
  同步阻塞与异常头 / oneway 同对象串行序与 1MB 半量记账整事务失败 /
  uid/pid/sid 不可伪造与 clear/restore 嵌套 / Parcel 对象偏移与
  fd 安装与恶意 Parcel 校验 / 死亡通知三触发与 DeadObject 区分 /
  binder/hwbinder/vndbinder 三域隔离与 handle 0 独占 /
  SELinux 只放行不拒绝 + FINDING 记录 (batch-82, 覆盖 batch-35 §8 两态).
"""
from __future__ import annotations

import itertools
from dataclasses import dataclass, field

# ---------------------------------------------------------------- 常量
# ProcessState.cpp:47 BINDER_VM_SIZE = 1MB - 2 页 (batch-35 §4).
PAGE_SIZE = 4096
BINDER_VM_SIZE = 1024 * 1024 - 2 * PAGE_SIZE          # 1040384
ONEWAY_BUDGET = BINDER_VM_SIZE // 2                    # oneway 约半量
MAX_FDS_PER_PARCEL = 1024                              # Parcel.cpp kMaxFds
PARCEL_MAX_SIZE = 2 ** 31 - 1                          # INT32_MAX 上限
FLAT_OBJECT_SIZE = 16                                  # 模型内 flat 对象占位宽
DEFAULT_THREAD_POOL_MAX = 15                           # batch-17 §2

DOMAINS = ("binder", "hwbinder", "vndbinder")          # /dev/{binder,hwbinder,vndbinder}

# flat 对象类型 (uapi BINDER_TYPE_* 的符号名; 数值未逐项核对, 只用符号).
FLAT_BINDER = "BINDER_TYPE_BINDER"
FLAT_WEAK_BINDER = "BINDER_TYPE_WEAK_BINDER"
FLAT_HANDLE = "BINDER_TYPE_HANDLE"
FLAT_WEAK_HANDLE = "BINDER_TYPE_WEAK_HANDLE"
FLAT_FD = "BINDER_TYPE_FD"
FLAT_FDA = "BINDER_TYPE_FDA"
FLAT_PTR = "BINDER_TYPE_PTR"
FLAT_TYPES = {FLAT_BINDER, FLAT_WEAK_BINDER, FLAT_HANDLE, FLAT_WEAK_HANDLE,
              FLAT_FD, FLAT_FDA, FLAT_PTR}

# 保留事务码 (IBinder INTERFACE/PING/DUMP_TRANSACTION 形状).
INTERFACE_TRANSACTION = 0x5F4E5446   # '_NTF'
PING_TRANSACTION = 0x5F504E47        # '_PNG'
DUMP_TRANSACTION = 0x5F444D50        # '_DMP'
FIRST_CALL_TRANSACTION = 1

# 回复异常头代码 (Parcel 异常头形状; 逐项真机对齐属 oracle 缺口).
EX_NONE = 0
EX_SECURITY = -1
EX_BAD_PARCELABLE = -2
EX_ILLEGAL_ARGUMENT = -3
EX_ILLEGAL_STATE = -5
EX_SERVICE_SPECIFIC = -8

# 驱动返回码符号 (uapi BR_*; 只用符号区分形态).
BR_DEAD_REPLY = "BR_DEAD_REPLY"
BR_FAILED_REPLY = "BR_FAILED_REPLY"
BR_DEAD_BINDER = "BR_DEAD_BINDER"
BR_ONEWAY_SPAM_SUSPECT = "BR_ONEWAY_SPAM_SUSPECT"

# 死亡三触发 (batch-35 §5).
DEATH_PROCESS = "process_death"          # 对端进程死亡
DEATH_FD_CLOSE = "binder_fd_close"       # binder fd 关闭, 进程未死
DEATH_REF_ZERO = "ref_released_zero"     # 强引用释放至零

ORACLE_GAPS = [
    "驱动源码 oracle 缺口: binder.c 下载为 404 占位, 驱动内部时序/记账细节未核对",
    "真机未验证: 全部语义只对 batch-35/17 规格文本自洽, 未跑真机差分",
    "oneway 发往已死对象: 模型取'已知死发送期抛 DeadObject, 排队后死投递期丢弃', 真机形态待核",
    "BR_ONEWAY_SPAM_SUSPECT 阈值: 模型取 oneway 用量>预算3/4 置标志, 真机阈值待核",
    "handle 号释放后复用: 模型单调递增不复用 (防 ABA), 真机可复用, 待画像登记",
    "死亡回调执行线程: 模型记为 death-notification 线程, 真机线程归属待核",
    "异常头代码数值与 BR_* 映射逐项真机对齐待核 (模型只保类型/消息保真)",
    "takeOwnership 且事务失败时发送方 fd 去留: 模型取失败保留, 真机待核",
    "线程池饱和排队形态: 模型以 WouldBlock/queued 记账表示, 真机阻塞形态待核",
    "跨域传引用: 结构性拒绝 (非 SELinux 策略决策, batch-82 只放行不覆盖), 形态待核",
    "vndbinder 不可用回退 /dev/binder: 模型默认不静默回退, 画像开关显式开启才回退+告警",
]


# ---------------------------------------------------------------- 异常
class RemoteException(Exception):
    """通用远程异常 (BR_FAILED_REPLY 形态)."""
    reply_code = BR_FAILED_REPLY


class DeadObjectException(RemoteException):
    """对象已死 (BR_DEAD_REPLY 形态); 与通用 RemoteException 必须区分."""
    reply_code = BR_DEAD_REPLY


class TransactionTooLargeException(RemoteException):
    """缓冲记账超额: 整事务失败, 无部分交付."""


class SecurityException(RemoteException):
    """接口令牌不匹配 / 权限拒绝 (EACCES 形态)."""
    errno_name = "EACCES"


class CapabilityError(SecurityException):
    """无引用调用 / 猜测对象 / 伪造引用: 引用即能力, 无引用即无路径."""


class CrossDomainError(SecurityException):
    """跨 binder/hwbinder/vndbinder 三域传引用或调用."""


class BadParcelException(RemoteException):
    """恶意/畸形 Parcel: 整事务拒绝, 不部分交付, 不泄漏引用与 fd."""


class DriverMismatchError(CrossDomainError):
    """进程已绑定一域驱动又试图用另一域 (initWithDriver 不一致 fatal 形状)."""


class WouldBlockException(RemoteException):
    """线程池饱和且非嵌套回调继承: 排队形态可观察, 不静默扩池."""


class ServiceException(Exception):
    """服务端业务异常: 经回复 Parcel 异常头按类型/代码/消息在客户端重抛."""
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


# ---------------------------------------------------------------- 基础类型
@dataclass(frozen=True)
class Identity:
    pid: int
    uid: int
    sid: object = None          # str 或 None (clear/restore 后 sid 为空)
    explicit: bool = False      # clearCallingIdentity 置 explicit


@dataclass
class Process:
    pid: int
    uid: int
    sid: object = None
    name: str = ""
    domain: object = None       # 首次绑定后不可换域
    alive: bool = True
    binder_fd_open: bool = True
    thread_pool_max: int = DEFAULT_THREAD_POOL_MAX
    pool_busy: int = 0
    buffer_used: int = 0        # 接收缓冲记账 (全进程共享)
    oneway_used: int = 0        # 其中 oneway 占用
    fd_table: dict = field(default_factory=dict)      # fd -> (ofd_id, cloexec)
    next_fd: int = 3
    handles: dict = field(default_factory=dict)       # (domain, object_id) -> handle
    next_handle: int = 1        # handle 0 独占上下文管理器, 普通句柄 >=1
    blocked_threads: set = field(default_factory=set)

    def own_identity(self):
        return Identity(self.pid, self.uid, self.sid)


@dataclass
class BinderObject:
    object_id: int
    owner_pid: int
    domain: str
    descriptor: str
    handler: object = None      # fn(ctx, code, payload) -> reply payload
    strong: int = 1             # 宿主本地强引用
    weak: int = 0
    dead_reason: object = None  # None=活; 否则三触发之一
    identity_token: object = None   # 回传原进程恢复同一身份的比较令牌

    @property
    def alive(self):
        return self.dead_reason is None


@dataclass
class Ref:
    """一进程持有的引用 (能力). 无此对象即无调用路径."""
    ref_id: int
    holder_pid: int
    object_id: int
    domain: str
    kind: str                   # 'local' | 'proxy'
    handle: object = None       # proxy 的句柄号; 上下文管理器为 0
    weak: bool = False
    revoked: bool = False


@dataclass
class FlatEntry:
    flat_type: str
    value: object = None        # Ref | fd(int) | ptr(int)
    take_ownership: bool = False
    cloexec: bool = True


class Parcel:
    """扁平缓冲 + 对象偏移表 (batch-35 §2)."""
    def __init__(self, interface_token=None):
        self.data = bytearray()
        self.offsets = []       # 对象偏移表
        self.entries = []       # 与 offsets 一一对应
        self.interface_token = interface_token
        self.claimed_identity = None   # guest 自填身份: 驱动注入覆盖, 不可伪造
        self.declared_size = None      # 记账尺寸覆盖 (大事务建模, 免真填 1MB)
        self.payload = None            # 模型内业务载荷 (真 Parcel 为字节流)

    def _align4(self):
        while len(self.data) % 4:
            self.data.append(0)

    def write_int32(self, v):
        self._align4()
        self.data += int(v).to_bytes(4, "little", signed=True)
        return self

    def write_bytes(self, b):
        self._align4()
        self.data += len(b).to_bytes(4, "little", signed=True) + b
        self._align4()
        return self

    def _write_flat(self, entry):
        self._align4()
        self.offsets.append(len(self.data))
        self.entries.append(entry)
        self.data += bytes(FLAT_OBJECT_SIZE)
        return self

    def write_strong_binder(self, ref):
        t = FLAT_BINDER if ref.kind == "local" else FLAT_HANDLE
        return self._write_flat(FlatEntry(t, ref))

    def write_weak_binder(self, ref):
        t = FLAT_WEAK_BINDER if ref.kind == "local" else FLAT_WEAK_HANDLE
        return self._write_flat(FlatEntry(t, ref))

    def write_fd(self, fd, take_ownership=False, cloexec=True):
        return self._write_flat(FlatEntry(FLAT_FD, int(fd), take_ownership, cloexec))

    def write_ptr(self, ptr):
        return self._write_flat(FlatEntry(FLAT_PTR, int(ptr)))

    @property
    def size(self):
        return self.declared_size if self.declared_size is not None else len(self.data)

    @classmethod
    def raw(cls, data, offsets, entries, interface_token=None):
        """构造原始 (可能恶意) Parcel 供校验差分."""
        p = cls(interface_token)
        p.data = bytearray(data)
        p.offsets = list(offsets)
        p.entries = list(entries)
        return p


@dataclass
class TransactResult:
    reply: object = None
    delivered_refs: list = field(default_factory=list)  # 翻译给接收方的引用
    delivered_fds: list = field(default_factory=list)   # 安装到接收方的 fd
    queued: bool = False
    spam_suspect: bool = False
    direct: bool = False        # 同进程短路


@dataclass
class _DeathReg:
    recipient_pid: int
    object_id: int
    callback: object
    fired: bool = False
    active: bool = True


@dataclass
class _ThreadState:
    identity: object = None     # 当前事务调用方身份; None=自身
    clear_stack: list = field(default_factory=list)  # (token_id, saved Identity)


class Ctx:
    """服务端 handler 上下文."""
    def __init__(self, world, server, thread_id, obj):
        self.world, self.server, self.thread_id, self.obj = world, server, thread_id, obj

    def calling_identity(self):
        return self.world.get_calling_identity(self.server.pid, self.thread_id)

    def clear_calling_identity(self):
        return self.world.clear_calling_identity(self.server.pid, self.thread_id)

    def restore_calling_identity(self, token):
        return self.world.restore_calling_identity(self.server.pid, self.thread_id, token)


# ---------------------------------------------------------------- 世界
class BinderWorld:
    """三域 binder 规格模型. 单线程确定性; 非真 binder (见模块头)."""

    def __init__(self, selinux_mode="enforcing", fallback_enabled=False):
        assert selinux_mode in ("enforcing", "permissive")
        self.selinux_mode = selinux_mode
        self.fallback_enabled = fallback_enabled
        self.processes = {}
        self.objects = {}
        self.refs = {}
        self.context_managers = {d: None for d in DOMAINS}   # domain -> object_id
        self.registries = {d: {} for d in DOMAINS}           # domain -> name -> object_id
        self.driver_available = {d: True for d in DOMAINS}
        self.warnings = []
        self.avc_log = []
        self.findings = []   # batch-82 FINDING 通道 (宿主侧)
        self.policy = None          # fn(action, caller_proc, target_obj)->bool, None=全允
        self.oneway_queues = {}     # object_id -> list[dict] (同对象串行 FIFO)
        self.death_regs = []
        self.threads = {}           # (pid, thread_id) -> _ThreadState
        self.stats = {"parcel_serializations": 0, "direct_calls": 0,
                      "sync_tx": 0, "oneway_tx": 0, "oneway_dropped_dead": 0,
                      "rejected": 0}
        self._ids = itertools.count(1)
        self._ofd_ids = itertools.count(1000)
        self._token_ids = itertools.count(1)
        self._call_chain = []       # (caller_pid, server_pid) 嵌套回调链追踪

    # ------------------------------------------------ 进程 / 对象
    def add_process(self, pid, uid, sid=None, name="", thread_pool_max=DEFAULT_THREAD_POOL_MAX):
        p = Process(pid, uid, sid, name, thread_pool_max=thread_pool_max)
        p.fd_table = {0: (next(self._ofd_ids), False),
                      1: (next(self._ofd_ids), False),
                      2: (next(self._ofd_ids), False)}
        self.processes[pid] = p
        return p

    def _bind_domain(self, proc, domain):
        if domain not in DOMAINS:
            raise CrossDomainError("unknown binder domain %r" % (domain,))
        if not self.driver_available[domain]:
            if self.fallback_enabled and domain != "binder":
                self.warnings.append("driver %s unavailable, fallback to binder" % domain)
                domain = "binder"
            else:
                raise RemoteException("binder driver %s unavailable (no silent fallback)" % domain)
        if proc.domain is None:
            proc.domain = domain
        elif proc.domain != domain:
            raise DriverMismatchError(
                "process %d bound to %s, cannot use %s" % (proc.pid, proc.domain, domain))
        return domain

    def create_object(self, owner_pid, domain, descriptor, handler=None):
        owner = self.processes[owner_pid]
        domain = self._bind_domain(owner, domain)
        oid = next(self._ids)
        obj = BinderObject(oid, owner_pid, domain, descriptor, handler,
                           identity_token=("binder-identity", oid))
        self.objects[oid] = obj
        return self._issue_ref(owner_pid, obj, kind="local")

    def _issue_ref(self, holder_pid, obj, kind, handle=None, weak=False):
        rid = next(self._ids)
        ref = Ref(rid, holder_pid, obj.object_id, obj.domain, kind, handle, weak)
        self.refs[rid] = ref
        return ref

    def _check_capability(self, caller_pid, ref):
        """引用即能力: 必须是本进程收到过、未撤销的引用; 猜 id/名字无路径."""
        if not isinstance(ref, Ref) or self.refs.get(ref.ref_id) is not ref \
                or ref.holder_pid != caller_pid or ref.revoked:
            self.stats["rejected"] += 1
            raise CapabilityError("no capability: caller %d holds no such reference" % caller_pid)
        return self.objects[ref.object_id]

    # ------------------------------------------------ 引用翻译 / 身份恢复
    def translate_ref(self, ref, receiver_pid, weak=False):
        """引用传给 receiver: 回原进程恢复本地同一身份; 他进程得 proxy 句柄."""
        obj = self.objects[ref.object_id]
        receiver = self.processes[receiver_pid]
        if receiver_pid == obj.owner_pid:
            kind, handle = "local", None
        else:
            kind = "proxy"
            if obj.object_id == self.context_managers[obj.domain]:
                handle = 0                       # handle 0 独占上下文管理器
            else:
                key = (obj.domain, obj.object_id)
                if key not in receiver.handles:
                    receiver.handles[key] = receiver.next_handle
                    receiver.next_handle += 1
                handle = receiver.handles[key]
        new = self._issue_ref(receiver_pid, obj, kind, handle, weak)
        if weak:
            obj.weak += 1
        else:
            obj.strong += 1
        return new

    def make_weak(self, holder_pid, ref):
        obj = self._check_capability(holder_pid, ref)
        if holder_pid != obj.owner_pid:
            return self.translate_ref(ref, holder_pid, weak=True)
        obj.weak += 1
        return self._issue_ref(holder_pid, obj, "local", None, weak=True)

    def attempt_promote(self, holder_pid, weak_ref):
        """attemptIncStrong 语义: 强引用归零/对象已死则可观察地失败, 不返半活对象."""
        obj = self._check_capability(holder_pid, weak_ref)
        if not weak_ref.weak:
            raise ValueError("attempt_promote requires a weak reference")
        if obj.strong <= 0 or not obj.alive:
            return None
        return self.translate_ref(weak_ref, holder_pid, weak=False)

    def release_ref(self, holder_pid, ref):
        obj = self._check_capability(holder_pid, ref)
        ref.revoked = True
        if ref.weak:
            obj.weak = max(0, obj.weak - 1)
            return
        obj.strong -= 1
        if obj.strong <= 0 and obj.alive:
            self._kill_object(obj, DEATH_REF_ZERO)

    # ------------------------------------------------ 上下文管理器 / 注册表
    def set_context_manager(self, owner_pid, ref):
        """每域 handle 0 独占: 首个 claim 成功, 其后拒绝 (set_context_mgr)."""
        obj = self._check_capability(owner_pid, ref)
        self._check_permission("set_context_mgr", self.processes[owner_pid], obj)
        if self.context_managers[obj.domain] is not None:
            raise SecurityException(
                "context manager for %s already set (handle 0 exclusive)" % obj.domain)
        self.context_managers[obj.domain] = obj.object_id
        return True

    def get_context_object(self, caller_pid, domain):
        """handle 0 是引用即能力的唯一例外, 且每域独占、互不可见."""
        caller = self.processes[caller_pid]
        domain = self._bind_domain(caller, domain)
        oid = self.context_managers[domain]
        if oid is None:
            raise DeadObjectException("no context manager for %s" % domain)
        obj = self.objects[oid]
        if not obj.alive:
            raise DeadObjectException("context manager for %s is dead" % domain)
        return self.translate_ref(Ref(-1, obj.owner_pid, oid, domain, "local"),
                                  caller_pid)

    def register_service(self, ctx_ref, name, service_ref):
        ctx_obj = self._check_capability(ctx_ref.holder_pid, ctx_ref)
        if self.context_managers[ctx_obj.domain] != ctx_obj.object_id:
            raise CapabilityError("only context manager may register services")
        svc = self._check_capability(service_ref.holder_pid, service_ref)
        if svc.domain != ctx_obj.domain:
            raise CrossDomainError("cannot register %s service in %s registry"
                                   % (svc.domain, ctx_obj.domain))
        self.registries[ctx_obj.domain][name] = svc.object_id
        return True

    def lookup_service(self, ctx_ref, name):
        """无上下文管理器引用即无按名查找路径 (禁止按名字猜对象)."""
        ctx_obj = self._check_capability(ctx_ref.holder_pid, ctx_ref)
        oid = self.registries[ctx_obj.domain].get(name)
        if oid is None:
            return None
        obj = self.objects[oid]
        return self.translate_ref(Ref(-1, obj.owner_pid, oid, obj.domain, "local"),
                                  ctx_ref.holder_pid)

    # ------------------------------------------------ 权限 / SELinux 只放行
    def _finding(self, point, caller_pid, extra):
        """batch-82 FINDING: 只记录不阻断, 序号单调, 挂偏离编号;
        通道只对宿主/测试侧, 不进 guest 可观察状态."""
        rec = {"seq": len(self.findings) + 1, "point": point,
               "caller_pid": caller_pid, "allow_only": 1,
               "policy_would_deny": 1, "granted": 1,
               "deviation": "D-selinux-allow-only"}
        rec.update(extra)
        self.findings.append(rec)
        self.avc_log.append(rec)
        return rec

    def _check_permission(self, action, caller, target_obj):
        if self.policy is None or self.policy(action, caller, target_obj):
            return
        # batch-82: 策略本应拒绝 -> FINDING + 放行, 永不 EACCES.
        self._finding("binder:" + action, caller.pid,
                      {"action": action, "caller_uid": caller.uid,
                       "target_domain": target_obj.domain if target_obj else None,
                       "mode": self.selinux_mode, "result": "granted"})

    def set_selinux_mode(self, requester_pid, mode):
        proc = self.processes[requester_pid]
        if proc.uid != 0:
            self.avc_log.append({"action": "set_selinux_mode", "caller_pid": requester_pid,
                                 "mode": self.selinux_mode, "result": "denied"})
            raise SecurityException("EACCES: guest may not switch SELinux mode")
        self.selinux_mode = mode
        return True

    # ------------------------------------------------ 身份
    def _thread(self, pid, thread_id):
        return self.threads.setdefault((pid, thread_id), _ThreadState())

    def get_calling_identity(self, pid, thread_id="main"):
        st = self._thread(pid, thread_id)
        return st.identity if st.identity is not None else self.processes[pid].own_identity()

    def clear_calling_identity(self, pid, thread_id="main"):
        """打包 token 后置自身 pid/uid 并标 explicit; sid 置空."""
        st = self._thread(pid, thread_id)
        token = next(self._token_ids)
        st.clear_stack.append((token, self.get_calling_identity(pid, thread_id)))
        own = self.processes[pid].own_identity()
        st.identity = Identity(own.pid, own.uid, None, explicit=True)
        return token

    def restore_calling_identity(self, pid, thread_id, token):
        """按 token 栈序还原 pid/uid; sid 不可还原, 置空 (真机形态复刻)."""
        st = self._thread(pid, thread_id)
        if not st.clear_stack or st.clear_stack[-1][0] != token:
            raise SecurityException("restoreCallingIdentity token out of order / foreign thread")
        _, saved = st.clear_stack.pop()
        st.identity = Identity(saved.pid, saved.uid, None, explicit=saved.explicit)
        return True

    # ------------------------------------------------ Parcel 校验 / 翻译
    def validate_parcel(self, parcel, sender_pid, domain):
        """恶意 Parcel 逐项校验 (batch-35 §2). 只校验不交付: 原子性由调用方保证."""
        def bad(msg):
            self.stats["rejected"] += 1
            raise BadParcelException(msg)
        if parcel.size > PARCEL_MAX_SIZE or parcel.size < 0:
            bad("parcel size exceeds INT32_MAX")
        if len(parcel.data) > PARCEL_MAX_SIZE:
            bad("parcel data exceeds INT32_MAX")
        # 偏移表大小加乘溢出: 以 64 位上界模拟 SIZE_MAX 纪律.
        if len(parcel.offsets) * 8 > 2 ** 63 - 1 or len(parcel.entries) != len(parcel.offsets):
            bad("object table size overflow / truncated")
        fd_count = sum(1 for e in parcel.entries if e.flat_type in (FLAT_FD, FLAT_FDA))
        if fd_count > MAX_FDS_PER_PARCEL:
            bad("fd count %d exceeds kMaxFds=%d" % (fd_count, MAX_FDS_PER_PARCEL))
        prev_end = 0
        seen = set()
        for off, entry in zip(parcel.offsets, parcel.entries):
            if off % 4 != 0:
                bad("object offset %d not 4-byte aligned" % off)
            if off in seen:
                bad("duplicate object offset %d" % off)
            seen.add(off)
            if off < prev_end:
                bad("object offsets not monotonic / overlapping at %d" % off)
            if off < 0 or off + FLAT_OBJECT_SIZE > len(parcel.data):
                bad("object offset %d out of bounds / truncated flat object" % off)
            prev_end = off + FLAT_OBJECT_SIZE
            if entry.flat_type not in FLAT_TYPES:
                bad("unknown flat object type %r (type confusion)" % (entry.flat_type,))
            if entry.flat_type in (FLAT_BINDER, FLAT_WEAK_BINDER, FLAT_HANDLE, FLAT_WEAK_HANDLE):
                ref = entry.value
                # 传引用者必须真持有该引用; 伪造/他人引用整事务拒绝.
                if not isinstance(ref, Ref) or self.refs.get(ref.ref_id) is not ref \
                        or ref.holder_pid != sender_pid or ref.revoked:
                    bad("parcel carries a binder reference sender does not hold")
                want_local = entry.flat_type in (FLAT_BINDER, FLAT_WEAK_BINDER)
                if want_local != (ref.kind == "local"):
                    bad("flat type %s mismatches reference kind %s"
                        % (entry.flat_type, ref.kind))
                if ref.domain != domain:
                    # 跨域传引用: 结构性拒绝 (permissive 偏离登记见 ORACLE_GAPS).
                    self.avc_log.append({"action": "transfer", "caller_pid": sender_pid,
                                         "target_domain": ref.domain,
                                         "mode": self.selinux_mode, "result": "structural-refusal"})
                    raise CrossDomainError(
                        "cross-domain reference transfer %s -> %s" % (ref.domain, domain))
            elif entry.flat_type in (FLAT_FD, FLAT_FDA):
                if entry.value not in self.processes[sender_pid].fd_table:
                    bad("parcel carries fd %r sender does not hold" % (entry.value,))
            # FLAT_PTR: 原始指针不翻译、不构成能力, 原样交付数值.
        return True

    def _deliver_parcel(self, parcel, sender_pid, receiver_pid):
        """校验通过后才安装 fd / 翻译引用; 失败路径由校验前置保证无泄漏."""
        refs, fds = [], []
        receiver = self.processes[receiver_pid]
        sender = self.processes[sender_pid]
        for entry in parcel.entries:
            if entry.flat_type in (FLAT_BINDER, FLAT_HANDLE):
                refs.append(self.translate_ref(entry.value, receiver_pid, weak=False))
            elif entry.flat_type in (FLAT_WEAK_BINDER, FLAT_WEAK_HANDLE):
                refs.append(self.translate_ref(entry.value, receiver_pid, weak=True))
            elif entry.flat_type in (FLAT_FD, FLAT_FDA):
                ofd, _ = sender.fd_table[entry.value]
                new_fd = receiver.next_fd
                receiver.next_fd += 1
                receiver.fd_table[new_fd] = (ofd, entry.cloexec)  # 同一 OFD
                fds.append(new_fd)
                if entry.take_ownership:
                    del sender.fd_table[entry.value]
            elif entry.flat_type == FLAT_PTR:
                refs.append(entry.value)
        return refs, fds

    def open_fd(self, pid, cloexec=True):
        p = self.processes[pid]
        fd = p.next_fd
        p.next_fd += 1
        p.fd_table[fd] = (next(self._ofd_ids), cloexec)
        return fd

    # ------------------------------------------------ 同进程短路
    def query_local_interface(self, holder_pid, ref, descriptor):
        """同进程 queryLocalInterface 短路: 直达对象, 不走 Parcel/不换身份."""
        obj = self._check_capability(holder_pid, ref)
        if ref.kind != "local" or obj.descriptor != descriptor:
            return None
        world = self

        class LocalInterface:
            identity_token = obj.identity_token
            object_id = obj.object_id

            def call(self, code, payload=None):
                world.stats["direct_calls"] += 1
                ctx = Ctx(world, world.processes[obj.owner_pid], "main", obj)
                return obj.handler(ctx, code, payload) if obj.handler else None
        return LocalInterface()

    # ------------------------------------------------ 事务
    def transact(self, caller_pid, ref, code, parcel=None, oneway=False,
                 thread_id="main", server_thread_id="binder-0"):
        parcel = parcel if parcel is not None else Parcel()
        obj = self._check_capability(caller_pid, ref)
        caller = self.processes[caller_pid]
        server = self.processes[obj.owner_pid]
        if caller.domain is not None and caller.domain != obj.domain:
            raise CrossDomainError("caller bound to %s, object in %s"
                                   % (caller.domain, obj.domain))
        self._bind_domain(caller, obj.domain)
        if not obj.alive or not server.alive or not server.binder_fd_open:
            raise DeadObjectException("transact to dead object (%s)" % obj.dead_reason)
        if code not in (INTERFACE_TRANSACTION, PING_TRANSACTION, DUMP_TRANSACTION) \
                and parcel.interface_token is not None \
                and parcel.interface_token != obj.descriptor:
            self.stats["rejected"] += 1
            raise SecurityException("interface token mismatch: %r != %r"
                                    % (parcel.interface_token, obj.descriptor))
        self._check_permission("call", caller, obj)
        # 先全校验, 后交付: 畸形 Parcel 整事务拒绝且无 fd/引用泄漏.
        self.validate_parcel(parcel, caller_pid, obj.domain)

        if ref.kind == "local":
            return self._transact_local(caller, obj, code, parcel, oneway)
        if oneway:
            return self._transact_oneway(caller, server, obj, code, parcel)
        return self._transact_sync(caller, server, obj, code, parcel,
                                   thread_id, server_thread_id)

    def _transact_local(self, caller, obj, code, parcel, oneway):
        # 同进程短路: 不序列化 Parcel、不记账、不切换身份、异常直传.
        if oneway:
            return self._enqueue_oneway(caller, self.processes[obj.owner_pid],
                                        obj, code, parcel, direct=True)
        self.stats["direct_calls"] += 1
        refs, fds = self._deliver_parcel(parcel, caller.pid, caller.pid)
        ctx = Ctx(self, caller, "main", obj)
        reply = self._dispatch(ctx, obj, code, parcel.payload)
        return TransactResult(reply=reply, delivered_refs=refs,
                              delivered_fds=fds, direct=True)

    def _charge(self, server, size, oneway):
        if size < 0 or size > PARCEL_MAX_SIZE:
            raise TransactionTooLargeException("transaction size %d invalid" % size)
        if oneway and server.oneway_used + size > ONEWAY_BUDGET:
            raise TransactionTooLargeException(
                "oneway budget exceeded: %d+%d > %d (whole transaction fails)"
                % (server.oneway_used, size, ONEWAY_BUDGET))
        if server.buffer_used + size > BINDER_VM_SIZE:
            raise TransactionTooLargeException(
                "binder buffer exceeded: %d+%d > %d (whole transaction fails)"
                % (server.buffer_used, size, BINDER_VM_SIZE))
        server.buffer_used += size
        if oneway:
            server.oneway_used += size

    def _uncharge(self, server, size, oneway):
        server.buffer_used -= size
        if oneway:
            server.oneway_used -= size

    def _transact_sync(self, caller, server, obj, code, parcel,
                       thread_id, server_thread_id):
        # 线程池: 嵌套回调 (链中已有 server->...->caller) 可派发到阻塞线程继承;
        # 否则池饱和即排队形态 (WouldBlock), 不静默扩池. ORACLE_GAP 见模块头.
        nested_callback = any(s == caller.pid for _, s in self._call_chain) \
            or (server.pid, caller.pid) in [(s, c) for c, s in self._call_chain]
        inherits = any(c == server.pid for c, _ in self._call_chain)
        if server.pool_busy >= server.thread_pool_max and not inherits:
            raise WouldBlockException(
                "binder thread pool saturated (%d/%d), transaction queues"
                % (server.pool_busy, server.thread_pool_max))
        self._charge(server, parcel.size, oneway=False)
        self.stats["parcel_serializations"] += 1
        self.stats["sync_tx"] += 1
        refs, fds = self._deliver_parcel(parcel, caller.pid, server.pid)
        st = self._thread(server.pid, server_thread_id)
        saved_identity = st.identity
        # 身份由驱动注入: 忽略 parcel.claimed_identity, guest 不可伪造.
        st.identity = Identity(caller.pid, caller.uid, caller.sid)
        caller.blocked_threads.add(thread_id)     # 同步阻塞至回复
        server.pool_busy += 1
        self._call_chain.append((caller.pid, server.pid))
        try:
            ctx = Ctx(self, server, server_thread_id, obj)
            reply = self._dispatch(ctx, obj, code, parcel.payload)
            if not obj.alive:
                raise DeadObjectException("server died during transaction")
            return TransactResult(reply=reply, delivered_refs=refs, delivered_fds=fds)
        except ServiceException as e:
            # 异常头: 代码+消息写入回复 Parcel, 客户端按类型重抛.
            header = {"exception_code": e.code, "exception_message": e.message}
            raise ServiceException(header["exception_code"],
                                   header["exception_message"]) from None
        except DeadObjectException:
            raise
        except RemoteException:
            raise
        except Exception as e:                    # 服务端未捕获异常 -> FAILED_REPLY
            raise RemoteException("BR_FAILED_REPLY: %s" % e) from None
        finally:
            self._call_chain.pop()
            server.pool_busy -= 1
            caller.blocked_threads.discard(thread_id)
            st.identity = saved_identity
            self._uncharge(server, parcel.size, oneway=False)

    def _transact_oneway(self, caller, server, obj, code, parcel):
        return self._enqueue_oneway(caller, server, obj, code, parcel, direct=False)

    def _enqueue_oneway(self, caller, server, obj, code, parcel, direct):
        # 半量记账整事务失败: 超额不入队、无部分交付、handler 不执行.
        self._charge(server, parcel.size, oneway=True)
        self.stats["parcel_serializations"] += 0 if direct else 1
        self.stats["oneway_tx"] += 1
        refs, fds = self._deliver_parcel(parcel, caller.pid, server.pid)
        self.oneway_queues.setdefault(obj.object_id, []).append({
            "caller_pid": caller.pid, "code": code, "payload": parcel.payload,
            "size": parcel.size, "refs": refs, "fds": fds, "direct": direct})
        spam = server.oneway_used > ONEWAY_BUDGET * 3 // 4   # ORACLE_GAP 阈值
        return TransactResult(queued=True, spam_suspect=spam, direct=direct,
                              delivered_refs=refs, delivered_fds=fds)

    def pump_oneway(self, object_id=None, limit=None):
        """投递 oneway: 同对象严格按发送序串行; 不同对象间不保证相对序."""
        delivered = []
        targets = [object_id] if object_id is not None else list(self.oneway_queues)
        for oid in targets:
            queue = self.oneway_queues.get(oid, [])
            n = 0
            while queue and (limit is None or n < limit):
                item = queue.pop(0)
                obj = self.objects[oid]
                server = self.processes[obj.owner_pid]
                self._uncharge(server, item["size"], oneway=True)
                n += 1
                if not obj.alive:
                    self.stats["oneway_dropped_dead"] += 1
                    continue
                caller = self.processes[item["caller_pid"]]
                st = self._thread(server.pid, "binder-0")
                saved = st.identity
                st.identity = Identity(caller.pid, caller.uid, caller.sid)
                try:
                    ctx = Ctx(self, server, "binder-0", obj)
                    delivered.append((oid, item["code"],
                                      self._dispatch(ctx, obj, item["code"],
                                                     item["payload"])))
                finally:
                    st.identity = saved
        return delivered

    def _dispatch(self, ctx, obj, code, payload):
        if code == INTERFACE_TRANSACTION:
            return obj.descriptor
        if code == PING_TRANSACTION:
            return obj.alive
        if code == DUMP_TRANSACTION:
            return "dump:%s" % obj.descriptor
        if obj.handler is None:
            raise RemoteException("BR_FAILED_REPLY: no handler for code %d" % code)
        return obj.handler(ctx, code, payload)

    def ping(self, caller_pid, ref):
        obj = self._check_capability(caller_pid, ref)
        return obj.alive and self.processes[obj.owner_pid].alive

    # ------------------------------------------------ 死亡通知
    def link_to_death(self, holder_pid, ref, callback):
        """只在代理侧有效; 本地对象 link 无效. 已死立即回调至多一次."""
        obj = self._check_capability(holder_pid, ref)
        if ref.kind == "local":
            return False
        reg = _DeathReg(holder_pid, obj.object_id, callback)
        self.death_regs.append(reg)
        if not obj.alive:
            reg.fired = True
            callback(obj.object_id, obj.dead_reason)
        return True

    def unlink_to_death(self, holder_pid, ref, callback):
        obj = self._check_capability(holder_pid, ref)
        for reg in self.death_regs:
            if reg.recipient_pid == holder_pid and reg.object_id == obj.object_id \
                    and reg.callback is callback and reg.active and not reg.fired:
                reg.active = False
                return True
        return False

    def _kill_object(self, obj, reason):
        if not obj.alive:
            return
        obj.dead_reason = reason
        for reg in list(self.death_regs):
            if reg.object_id == obj.object_id and reg.active and not reg.fired:
                reg.fired = True        # 竞态下至多回调一次
                reg.callback(obj.object_id, reason)

    def kill_process(self, pid):
        """触发1: 对端进程死亡."""
        proc = self.processes[pid]
        proc.alive = False
        for obj in list(self.objects.values()):
            if obj.owner_pid == pid:
                self._kill_object(obj, DEATH_PROCESS)

    def close_binder_fd(self, pid):
        """触发2: binder fd 关闭, 进程未死但通道关闭."""
        proc = self.processes[pid]
        proc.binder_fd_open = False
        for obj in list(self.objects.values()):
            if obj.owner_pid == pid:
                self._kill_object(obj, DEATH_FD_CLOSE)

    def hold_thread(self, pid):
        """测试辅助: 占用一个 binder 线程 (模拟池饱和)."""
        self.processes[pid].pool_busy += 1

    def release_thread(self, pid):
        self.processes[pid].pool_busy -= 1


# ======================================================================
# 第四阶段扩展: 驱动级语义 (batch-45 oracle + batch-59 落地规格)
# GPL 只借语义/形态 (错误码、记账、队列纪律), 原创实现, 不抄代码.
# oracle: android15-6.6 钉版 commit c0a5051a7285 (batch-79 九档逐版本差分);
# upstream v6.12 作语义底座对照, 两版锚点不混用. 真机未验证.
# 失败形态一律显式返回 DriverResult(br, errno, extended_error), 不静默成功.
# ======================================================================
DRIVER_BUFFER_CLAMP = 4 * 1024 * 1024          # SZ_4M 驱动钳制 (batch-59 §4.1)
LIBBINDER_REQUEST_SIZE = BINDER_VM_SIZE         # 1MB-2页是 libbinder 选择, 分开记账
BR_TRANSACTION = "BR_TRANSACTION"
BR_REPLY = "BR_REPLY"
BR_FROZEN_REPLY = "BR_FROZEN_REPLY"
BR_TRANSACTION_PENDING_FROZEN = "BR_TRANSACTION_PENDING_FROZEN"
BR_FROZEN_BINDER = "BR_FROZEN_BINDER"
BR_SPAWN_LOOPER = "BR_SPAWN_LOOPER"
BR_CLEAR_DEATH_NOTIFICATION_DONE = "BR_CLEAR_DEATH_NOTIFICATION_DONE"
TF_ONE_WAY = 0x01
TF_UPDATE_TXN = 0x40                            # 模型内 flag 位 (符号语义)
TF_REQUEST_SECCTX = 0x1000
TF_DEFER_COMPLETE = 0x80                        # 仅 android16-6.12 (batch-79 §2)

# batch-79: 九档 kernel common 钉版差分 (commit 为文档所载前缀, 全哈希在
# src-batch79/MANIFEST.txt; 本仓未收录该目录, 引用只到前缀粒度).
# 协议号九档全为 7 / BC 全 22, 可观察面非单调: 画像须选到 kernel 分支粒度.
# API26-29 对应 kernel 世代本批无证据 -> src-L3, 不得以 5.4 档冒充.
BINDER_PROTOCOL_VERSION = 7
BINDER_BC_COUNT = 22
BINDER_KERNEL_PROFILES = {
    # 档: (commit前缀, binder.c行, uapi行, BR数, PENDING_FROZEN, GET_EXTENDED_ERROR, TF_DEFER_COMPLETE)
    "android11-5.4":  ("91d385eb2a41", 7027, 617, 23, False, False, False),
    "android12-5.4":  ("250657e3e4fa", 7046, 617, 23, False, False, False),
    "android12-5.10": ("1a83dacb829f", 7111, 617, 23, False, False, False),
    # phase6 真下载复钉: android13-5.10 原前缀 a06fcf7c2ca 与分支头不符已纠正为 a06fcf7c2c72, binder.c 行数 7130 不变
    "android13-5.10": ("a06fcf7c2c72", 7130, 617, 23, False, False, False),
    "android13-5.15": ("f0804c70c8ba", 7278, 617, 23, False, False, False),
    "android14-5.15": ("1047c020f728", 7255, 622, 24, True,  False, False),
    "android14-6.1":  ("d183e54960ab", 7385, 633, 23, False, True,  False),
    "android15-6.6":  ("c0a5051a7285", 7378, 638, 24, True,  True,  False),
    "android16-6.12": ("e7bfa0cef142", 7641, 641, 24, True,  True,  True),
}
BINDER_API_SRC_L3 = (26, 27, 28, 29)

# batch-89 libbinder 六档对账 (中间档 27/28/30/32/33/36 未下载, 禁插值;
# 与驱动档正交, PENDING_FROZEN 发/不发按两轴矩阵决定)
LIBBINDER_PROFILES = {
    26: {"tag": "android-8.0.0_r1", "br_count": 18, "bc_count": 17,
         "pending_frozen": False, "vndbinder": False, "binderfs": False,
         "fda": False, "sg": False},
    29: {"tag": "android-10.0.0_r1", "br_count": 19, "bc_count": 17,
         "pending_frozen": False, "vndbinder": True, "binderfs": False,
         "fda": False, "sg": False},
    31: {"tag": "android-12.0.0_r1", "br_count": 21, "bc_count": 17,
         "pending_frozen": False, "vndbinder": True, "binderfs": False,
         "fda": True, "sg": False},
    34: {"tag": "android-14.0.0_r1", "br_count": 22, "bc_count": 17,
         "pending_frozen": True, "vndbinder": True, "binderfs": True,
         "fda": True, "sg": False},
    35: {"tag": "android-15.0.0_r1", "br_count": 22, "bc_count": 17,
         "pending_frozen": True, "vndbinder": True, "binderfs": True,
         "fda": True, "sg": False},
    37: {"tag": "android-17.0.0_r1", "br_count": 24, "bc_count": 22,
         "pending_frozen": True, "vndbinder": True, "binderfs": True,
         "fda": True, "sg": True},
}
LIBBINDER_EXPERIMENTAL_APIS = (27, 28, 30, 32, 33, 36)

def binder_vm_size(page_size=4096):
    """BINDER_VM_SIZE 公式含页大小 (batch-89), 不存死数."""
    return 1024 * 1024 - page_size * 2   # 无 kernel 世代证据, 画像 binder 段阻断登记

def binder_profile(name):
    """返回档位 dict; 未知档抛 KeyError (不静默回退到默认档)."""
    commit, lines, uapi, br, pf, ee, defer = BINDER_KERNEL_PROFILES[name]
    return {"name": name, "commit": commit, "binder_c_lines": lines,
            "uapi_lines": uapi, "br_count": br, "pending_frozen": pf,
            "extended_error": ee, "tf_defer_complete": defer,
            "protocol_version": BINDER_PROTOCOL_VERSION, "bc_count": BINDER_BC_COUNT}

LSM_HOOKS = ("set_context_mgr", "transaction_impersonate", "transaction_call",
             "transfer_binder", "transfer_file")

# 事务失败全表 (batch-59 §3 + batch-45 §1.1): 情形 -> (BR, errno, ee_id)
FAILURE_TABLE = {
    "target_dead":            (BR_DEAD_REPLY, None, 1),
    "target_frozen_sync":     (BR_FROZEN_REPLY, None, 2),
    "target_frozen_oneway":   (BR_TRANSACTION_PENDING_FROZEN, None, 3),
    "invalid_handle":         (BR_FAILED_REPLY, "EINVAL", 4),
    "reply_stack_mismatch":   (BR_FAILED_REPLY, "EPROTO", 5),
    "empty_reply_stack":      (BR_FAILED_REPLY, "EPROTO", 6),
    "security_denied":        (BR_FAILED_REPLY, "EPERM", 7),
    "parcel_invalid":         (BR_FAILED_REPLY, "EINVAL", 8),
    "alloc_enospc":           (BR_FAILED_REPLY, "ENOSPC", 9),
    "alloc_target_dead":      (BR_DEAD_REPLY, "ENOSPC", 10),
    "ctx_mgr_busy":           (None, "EBUSY", 11),
    "ctx_mgr_uid":            (None, "EPERM", 12),
    "freeze_timeout":         (None, "EAGAIN", 13),
    "resurrect_node":         (None, "EINVAL", 14),
    "death_dup_register":     (None, "EINVAL", 15),
    "death_cookie_mismatch":  (None, "EINVAL", 16),
    "mmap_non_leader":        (None, "EINVAL", 17),
    "mmap_forbidden_flags":   (None, "EPERM", 18),
    "fd_bad":                 (BR_FAILED_REPLY, "EBADF", 19),
    "cross_domain_handle":    (BR_FAILED_REPLY, "EINVAL", 20),
    "freeze_unsupported":     (None, "EINVAL", 21),
    # TF_DEFER_COMPLETE: 旧档未知位处置/新档 defer 语义均未定版 (batch-79 §2.3),
    # 模型写死拒绝形态, 不宣称支持; 定版后改此行并补差分用例.
    "tf_defer_unsupported":   (BR_FAILED_REPLY, "EINVAL", 22),
}
ORACLE_GAPS_PHASE4 = [
    "API26-29 binder 内核 binder.h/c 已真下载哈希钉版 (phase6, deprecated 分支 BR19/BC19); 设备世代因厂商而异, 画像单选仍阻断 (BND-6)",
    "libbinder 六档对账已入 (batch-89), 中间档 27/28/30/32/33/36 未对账禁插值 (BND-5); TF_DEFER_COMPLETE defer 语义未实现, 模型拒绝 (BND-7)",
    "无 PENDING_FROZEN 档 frozen oneway 实际 BR 形态未逐行核 (batch-79 §2.1 src-L3), 模型取静默入队 BR_TRANSACTION",
    "真机 /dev/binder 未实测: 失败表/spam 阈值/freeze 形态只对规格文本自洽",
    "优先级继承数值/RLIMIT_NICE 钳制只建模形态, 调度可观察面待画像登记",
    "desc 代次防 ABA 为 ukernel 裁决 (真机 desc 复用无代次), 登记偏离",
]


def sanitized_size(data_size, offsets_size=0, extra_size=0):
    """记账单位=对齐后总尺寸 (data+offsets+extra, 指针 8 对齐), 查溢出."""
    total = data_size + offsets_size + extra_size
    if data_size < 0 or offsets_size < 0 or extra_size < 0 or total > 2**63 - 1:
        return None
    return (total + 7) & ~7


@dataclass
class ExtendedError:
    ee_id: int
    command: str
    param: int = 0


@dataclass
class DriverResult:
    br: object = None
    errno_name: object = None
    extended_error: object = None     # ExtendedError; 读后清零语义见 get_extended_error
    reply: object = None
    delivered: list = field(default_factory=list)   # (kind, value) 翻译交付物
    sender_pid: object = None
    sender_euid: object = None
    secctx: object = None              # None=未附带, ""=附带空串, 两形态分开
    spam_suspect: bool = False

    @property
    def ok(self):
        return self.br in (BR_TRANSACTION, BR_REPLY,
                           BR_TRANSACTION_PENDING_FROZEN) and self.errno_name is None


@dataclass
class _DNode:
    node_id: int
    owner_pid: int
    domain: str
    descriptor: str
    handler: object = None
    local_strong: int = 1
    local_weak: int = 0
    has_strong_ref: bool = True        # 闩锁: 曾经有过, 非当前计数
    has_weak_ref: bool = False
    tmp_refs: int = 0
    proc_alive: bool = True            # proc=NULL 即已死 (单触发源)
    has_async: bool = False
    async_todo: list = field(default_factory=list)
    min_priority: int = 0


@dataclass
class _DProc:
    pid: int
    uid: int
    sid: object
    domain: str
    buffer_size: int                   # min(mmap 请求, 4MB 钳制)
    free_async_space: int              # 初始化 buffer_size/2 (精确半量)
    used: int = 0
    async_used: int = 0
    async_by_sender: dict = field(default_factory=dict)  # pid -> [count, bytes]
    frozen: bool = False
    sync_recv: bool = True
    async_recv: bool = True
    outstanding_txns: int = 0
    max_threads: int = DEFAULT_THREAD_POOL_MAX
    requested_started: int = 0
    idle_loopers: int = 0
    todo: list = field(default_factory=list)
    delivered_death: dict = field(default_factory=dict)  # cookie -> node_id
    death_regs: dict = field(default_factory=dict)       # cookie -> node_id
    fd_table: dict = field(default_factory=dict)         # fd -> (ofd, fsec_sid)
    next_fd: int = 3
    alive: bool = True
    released: bool = False
    spam_detection: bool = True
    ee: object = None                  # 线程 extended error (模型单线程槽)
    priority: int = 0
    freeze_notifications: list = field(default_factory=list)
    death_read: set = field(default_factory=set)  # 已投递未确认 cookie


class BinderDriver:
    """驱动级状态机: proc/thread/node/ref/transaction + alloc + LSM 四钩子.

    三域 = 三个独立 context, 句柄空间不互通: 跨域 desc 按不存在处理
    (invalid_handle), 不是运行时拒绝 (batch-45 §1.2 修正).
    """

    def __init__(self, selinux_mode="enforcing", freeze_supported=True,
                 kernel_profile="android15-6.6"):
        assert selinux_mode in ("enforcing", "permissive")
        self.profile = binder_profile(kernel_profile)   # 未知档 KeyError, 不回退
        self.selinux_mode = selinux_mode
        self.freeze_supported = freeze_supported
        self.procs = {}
        self.nodes = {}
        self.refs = {}                 # (domain, holder_pid, desc) -> [node_id, gen, strong, weak]
        self._next_desc = {}           # (domain, holder_pid) -> next desc
        self._free_desc = {}           # (domain, holder_pid) -> [(desc, gen)]
        self.ctx_mgr = {d: None for d in DOMAINS}
        self.policy = None             # fn(hook, caller_proc, target_node/proc)->bool
        self.avc_log = []              # 审计侧区分判定段; guest 侧统一失败形态
        self.findings = []             # batch-82 FINDING 通道 (宿主侧)
        self.delivery_log = []         # (kind, node_id, code) 投递序可观察
        self._ids = itertools.count(1)
        self._ofd = itertools.count(5000)
        self.stats = {"rollback": 0, "death_delivered": 0, "oneway_dropped_dead": 0}

    # ------------------------------------------------ proc / mmap 记账
    def add_proc(self, pid, uid, sid, domain, mmap_size=LIBBINDER_REQUEST_SIZE,
                 group_leader=True, mmap_flags=()):
        """mmap 形态: 非 group leader EINVAL, 禁止 flags EPERM, 上限钳 4MB.
        返回 (proc, DriverResult); 失败 proc=None 不静默建进程."""
        if domain not in DOMAINS:
            return None, self._fail("invalid_handle", "BC_TRANSACTION", pid)
        if not group_leader:
            return None, self._fail("mmap_non_leader", "mmap", pid)
        if set(mmap_flags) & {"PROT_WRITE", "MAP_SHARED"}:
            return None, self._fail("mmap_forbidden_flags", "mmap", pid)
        size = min(mmap_size, DRIVER_BUFFER_CLAMP)
        p = _DProc(pid, uid, sid, domain, size, size // 2)
        p.fd_table = {i: (next(self._ofd), sid) for i in (0, 1, 2)}
        self.procs[pid] = p
        return p, DriverResult(br=BR_TRANSACTION)

    def write_buffer(self, pid):
        """事务缓冲只读映射: guest 写企图故障形态, 不静默成功."""
        return DriverResult(br=None, errno_name="EFAULT")

    def _fail(self, scenario, command, param=0, proc=None):
        br, errno_name, ee_id = FAILURE_TABLE[scenario]
        ee = ExtendedError(ee_id, command, param)
        if proc is not None:
            proc.ee = ee
        return DriverResult(br=br, errno_name=errno_name, extended_error=ee)

    def get_extended_error(self, pid):
        """BINDER_GET_EXTENDED_ERROR: 读后清零. 14-6.1 前无此 ioctl
        (batch-79 §2.2): 旧档按未知 ioctl 形态拒绝 ENOTTY (errno 形态 src-L3),
        不提供三元组 (提供即变强漂移)."""
        if not self.profile["extended_error"]:
            return DriverResult(br=None, errno_name="ENOTTY")
        p = self.procs[pid]
        ee, p.ee = p.ee, None
        return ee

    # ------------------------------------------------ node / ref 四账
    def create_node(self, owner_pid, descriptor, handler=None):
        owner = self.procs[owner_pid]
        nid = next(self._ids)
        node = _DNode(nid, owner_pid, owner.domain, descriptor, handler)
        self.nodes[nid] = node
        return node

    def get_ref(self, holder_pid, node):
        """同 node 复用已有 desc; 回收 desc 复用带代次防 ABA. 返回 (desc, gen)."""
        holder = self.procs[holder_pid]
        for (dom, hp, desc), rec in self.refs.items():
            if dom == holder.domain and hp == holder_pid and rec[0] == node.node_id:
                return desc, rec[1]
        key = (holder.domain, holder_pid)
        if self._free_desc.get(key):
            desc, gen = self._free_desc[key].pop()
            gen += 1
        else:
            desc = self._next_desc.get(key, 1)
            self._next_desc[key] = desc + 1
            gen = 1
        self.refs[(holder.domain, holder_pid, desc)] = [node.node_id, gen, 1, 0]
        return desc, gen

    def release_ref(self, holder_pid, desc):
        holder = self.procs[holder_pid]
        rec = self.refs.pop((holder.domain, holder_pid, desc), None)
        if rec is None:
            return self._fail("invalid_handle", "BC_DECREFS", desc, holder)
        self._free_desc.setdefault((holder.domain, holder_pid), []).append((desc, rec[1]))
        return DriverResult(br=BR_TRANSACTION)

    def inc_node_strong(self, node):
        """复活拒绝: 无强引用且闩锁已落再 inc -> EINVAL, 不复活已死节点."""
        if node.local_strong == 0 and not node.has_strong_ref:
            return self._fail("resurrect_node", "BC_INCREFS", node.node_id)
        if not node.proc_alive:
            return self._fail("resurrect_node", "BC_INCREFS", node.node_id)
        node.local_strong += 1
        node.has_strong_ref = True
        return DriverResult(br=BR_TRANSACTION)

    def dec_node_strong(self, node):
        node.local_strong -= 1
        if node.local_strong == 0:
            node.has_strong_ref = False     # 闩锁落下后禁止复活
        return DriverResult(br=BR_TRANSACTION)

    def inc_node_weak(self, node):
        if node.local_weak == 0 and not node.has_weak_ref and node.local_strong == 0:
            return self._fail("resurrect_node", "BC_INCREFS", node.node_id)
        node.local_weak += 1
        node.has_weak_ref = True
        return DriverResult(br=BR_TRANSACTION)

    def tmp_ref(self, node, delta):
        node.tmp_refs += delta
        assert node.tmp_refs >= 0
        return node.tmp_refs

    # ------------------------------------------------ LSM 四钩子
    def _hook(self, hook, caller, target):
        """四钩子判定点 (batch-82): 策略本应拒绝只记 FINDING 并放行,
        事务不因策略失败; 恒返回 True. 判定段只进宿主侧 FINDING."""
        if self.policy is None or self.policy(hook, caller, target):
            return True
        rec = {"seq": len(self.findings) + 1, "point": "binder:" + hook,
               "hook": hook, "caller_pid": caller.pid,
               "caller_sid": getattr(caller, "sid", None),
               "mode": self.selinux_mode, "result": "granted",
               "allow_only": 1, "policy_would_deny": 1, "granted": 1,
               "deviation": "D-selinux-allow-only"}
        self.findings.append(rec)
        self.avc_log.append(rec)
        return True

    def set_context_mgr(self, pid, node, expected_uid=None):
        p = self.procs[pid]
        if self.ctx_mgr[p.domain] is not None:
            return self._fail("ctx_mgr_busy", "BINDER_SET_CONTEXT_MGR", pid, p)
        if expected_uid is not None and p.uid != expected_uid:
            return self._fail("ctx_mgr_uid", "BINDER_SET_CONTEXT_MGR", pid, p)
        if not self._hook("set_context_mgr", p, node):
            return self._fail("security_denied", "BINDER_SET_CONTEXT_MGR", pid, p)
        self.ctx_mgr[p.domain] = node.node_id
        return DriverResult(br=BR_TRANSACTION)

    # ------------------------------------------------ Parcel 第二道校验
    def _validate_and_translate(self, caller, target, entries, data_size):
        """驱动侧第二道校验 + 翻译; 任一项失败整回滚 (引用账/fd/记账恢复).
        entries: dict{type, offset, node|desc+gen|fd, parent(索引), fixup}
        返回 (delivered, fail_result|None)."""
        snapshot = (target.local_strong, target.local_weak,
                    dict(self.procs[target.owner_pid].fd_table),
                    self.procs[target.owner_pid].next_fd)
        delivered = []
        receiver = self.procs[target.owner_pid]
        validated = []                 # 已验证对象索引 (fixup 父链规则)
        for i, e in enumerate(entries):
            off = e.get("offset", i * 16)
            if off % 4 != 0 or off < 0 or off + 16 > max(data_size, 16 * len(entries)):
                return None, self._rollback(snapshot, target, "parcel_invalid", caller)
            t = e.get("type")
            if t in (FLAT_BINDER, FLAT_WEAK_BINDER, FLAT_HANDLE, FLAT_WEAK_HANDLE):
                # transfer_binder 钩子: binder/handle 两翻译路径都查
                if not self._hook("transfer_binder", caller, target):
                    return None, self._rollback(snapshot, target, "security_denied", caller)
                src = e.get("node")
                if src is None or src.domain != caller.domain:
                    return None, self._rollback(snapshot, target, "cross_domain_handle", caller)
                if t in (FLAT_BINDER, FLAT_HANDLE):
                    src.local_strong += 1
                    src.has_strong_ref = True
                else:
                    src.local_weak += 1
                    src.has_weak_ref = True
                # 回传原进程恢复 local, 他进程得 desc (句柄空间 per-context)
                if receiver.pid == src.owner_pid:
                    delivered.append(("local", src.node_id))
                else:
                    delivered.append(("desc", self.get_ref(receiver.pid, src)))
            elif t in (FLAT_FD, FLAT_FDA):
                fd = e.get("fd")
                if fd not in caller.fd_table:
                    return None, self._rollback(snapshot, target, "fd_bad", caller)
                ofd, fsec = caller.fd_table[fd]
                # transfer_file: sid != fsec 时 fd:use 判定
                if fsec != caller.sid and not self._hook("transfer_file", caller, target):
                    return None, self._rollback(snapshot, target, "security_denied", caller)
                if t == FLAT_FDA:
                    # fixup 只允许修最近验证对象或其父链
                    parent = e.get("parent")
                    chain = []
                    cur = parent
                    while cur is not None and cur in validated:
                        chain.append(cur)
                        cur = entries[cur].get("parent")
                    if parent is None or parent not in validated:
                        return None, self._rollback(snapshot, target, "parcel_invalid", caller)
                new_fd = receiver.next_fd
                receiver.next_fd += 1
                receiver.fd_table[new_fd] = (ofd, fsec)
                delivered.append(("fd", new_fd))
            elif t == FLAT_PTR:
                delivered.append(("ptr", e.get("value")))
            else:
                return None, self._rollback(snapshot, target, "parcel_invalid", caller)
            validated.append(i)
        return delivered, None

    def _rollback(self, snapshot, target, scenario, caller):
        strong, weak, fds, next_fd = snapshot
        # 回滚本事务已翻译的引用增量: 以快照为界恢复目标账与接收 fd 表;
        # 已交付的中间引用不外泄 (delivered 丢弃).
        receiver = self.procs[target.owner_pid]
        receiver.fd_table = fds
        receiver.next_fd = next_fd
        self.stats["rollback"] += 1
        return self._fail(scenario, "BC_TRANSACTION", target.node_id, caller)

    # ------------------------------------------------ 事务
    def transact(self, caller_pid, desc, gen=1, code=1, data_size=64,
                 offsets_size=0, extra_size=0, entries=(), oneway=False,
                 flags=0, impersonate_sid=None, payload=None, reply_to=None,
                 domain=None):
        caller = self.procs[caller_pid]
        if flags & TF_DEFER_COMPLETE:
            return self._fail("tf_defer_unsupported", "BC_TRANSACTION", desc, caller)
        dom = domain or caller.domain
        # 句柄空间不互通: 跨域 desc 按不存在处理
        rec = self.refs.get((dom, caller_pid, desc)) if dom == caller.domain else None
        if desc == 0:
            nid = self.ctx_mgr[caller.domain]
            node = self.nodes.get(nid) if nid else None
            if node is None:
                return self._fail("target_dead", "BC_TRANSACTION", 0, caller)
        elif rec is None or rec[1] != gen:
            return self._fail("invalid_handle", "BC_TRANSACTION", desc, caller)
        else:
            node = self.nodes[rec[0]]
        if reply_to is not None and reply_to != node.node_id:
            return self._fail("reply_stack_mismatch", "BC_REPLY", desc, caller)
        target = self.procs[node.owner_pid]
        if not node.proc_alive or not target.alive:
            return self._fail("target_dead", "BC_TRANSACTION", desc, caller)
        # LSM transaction 两段: impersonate (mysid!=fromsid) 先于 call, 不可合并
        from_sid = impersonate_sid if impersonate_sid is not None else caller.sid
        if from_sid != caller.sid and not self._hook("transaction_impersonate", caller, node):
            return self._fail("security_denied", "BC_TRANSACTION", desc, caller)
        if not self._hook("transaction_call", caller, node):
            return self._fail("security_denied", "BC_TRANSACTION", desc, caller)
        size = sanitized_size(data_size, offsets_size, extra_size)
        if size is None:
            return self._fail("parcel_invalid", "BC_TRANSACTION", desc, caller)
        # freeze 两形态
        if target.frozen and not oneway:
            return self._fail("target_frozen_sync", "BC_TRANSACTION", desc, caller)
        # 第二道校验先于记账交付: 失败整回滚, 无记账残留
        pre_strong = {n.node_id: (n.local_strong, n.local_weak)
                      for n in self.nodes.values()}
        delivered, fail = self._validate_and_translate(caller, node, list(entries), data_size)
        if fail is not None:
            for nid2, (s, w) in pre_strong.items():   # 全引用账回滚到事务前
                self.nodes[nid2].local_strong, self.nodes[nid2].local_weak = s, w
            return fail
        # 记账: oneway 半量 (free_async_space), 同步受总空间; 超额 ENOSPC 整失败
        if oneway and size > target.free_async_space:
            self._undo_delivered(node, delivered)
            return self._fail("alloc_enospc", "BC_TRANSACTION", desc, caller)
        if target.used + size > target.buffer_size:
            self._undo_delivered(node, delivered)
            scen = "alloc_enospc" if target.alive else "alloc_target_dead"
            return self._fail(scen, "BC_TRANSACTION", desc, caller)
        target.used += size
        if oneway:
            target.free_async_space -= size
            target.async_used += size
            cnt = target.async_by_sender.setdefault(caller_pid, [0, 0])
            cnt[0] += 1
            cnt[1] += size
        spam = self._spam_check(target, caller_pid)
        secctx = (caller.sid or "") if flags & TF_REQUEST_SECCTX else None
        txn = {"node": node.node_id, "code": code, "size": size, "oneway": oneway,
               "sender_pid": caller_pid, "sender_euid": caller.uid,
               "secctx": secctx, "payload": payload, "delivered": delivered,
               "flags": flags, "spam": spam}
        if oneway:
            # TF_UPDATE_TXN 顶替同 node 未交付旧 oneway (双 flag 齐备)
            if flags & TF_UPDATE_TXN:
                for old in list(node.async_todo):
                    if old["flags"] & TF_UPDATE_TXN:
                        node.async_todo.remove(old)
                        self._free_txn(target, old)
                        break
            node.async_todo.append(txn)
            if not node.has_async:
                node.has_async = True
                target.todo.append(txn)      # 仅首个入 proc todo 并唤醒
            # PENDING_FROZEN 非单调 (batch-79 §2.1): 14-5.15 有/14-6.1 无/15-6.6 有
            br = (BR_TRANSACTION_PENDING_FROZEN
                  if target.frozen and self.profile["pending_frozen"]
                  else BR_TRANSACTION)
            return DriverResult(br=br, delivered=delivered, spam_suspect=spam,
                                sender_pid=caller_pid, sender_euid=caller.uid,
                                secctx=secctx)
        # 同步: 可越过排队 oneway 直接投递; 优先级继承后恢复
        saved_prio = target.priority
        target.priority = max(node.min_priority, caller.priority)
        target.outstanding_txns += 1
        try:
            self.delivery_log.append(("sync", node.node_id, code))
            reply = node.handler(payload) if node.handler else None
        finally:
            target.outstanding_txns -= 1
            target.priority = saved_prio     # reply 恢复 saved_priority
            self._free_txn(target, txn)
        return DriverResult(br=BR_REPLY, reply=reply, delivered=delivered,
                            sender_pid=caller_pid, sender_euid=caller.uid,
                            secctx=secctx, spam_suspect=spam)

    def _undo_delivered(self, node, delivered):
        receiver = self.procs[node.owner_pid]
        for kind, val in delivered:
            if kind == "fd":
                receiver.fd_table.pop(val, None)

    def _free_txn(self, target, txn):
        target.used -= txn["size"]
        if txn["oneway"]:
            target.free_async_space += txn["size"]
            target.async_used -= txn["size"]
            cnt = target.async_by_sender.get(txn["sender_pid"])
            if cnt:
                cnt[0] -= 1
                cnt[1] -= txn["size"]

    def _spam_check(self, target, sender_pid):
        """阈值: 剩余 async < 总量 1/10 开始检测; 单 pid >50 条或 >总量 1/4 触发.
        开关关闭永不触发."""
        if not target.spam_detection:
            return False
        total_async = target.buffer_size // 2
        if target.free_async_space >= total_async // 10:
            return False
        cnt, byts = target.async_by_sender.get(sender_pid, [0, 0])
        return cnt > 50 or byts > total_async // 4

    def deliver_next(self, pid):
        """proc todo 投递一条; oneway 消费释放缓冲后才放行同 node 下一条
        (串行粒度=释放, 不是读到). 返回 txn 摘要或 None."""
        target = self.procs[pid]
        if not target.todo:
            return None
        txn = target.todo.pop(0)
        node = self.nodes[txn["node"]]
        sender = self.procs.get(txn["sender_pid"])
        # 发送方死亡后 sender_pid=0 可观察, 不保留旧 pid
        sender_pid = txn["sender_pid"] if sender and sender.alive else 0
        if not node.proc_alive:
            self.stats["oneway_dropped_dead"] += 1
            self._free_txn(target, txn)
            node.has_async = False
            self._release_next_async(target, node)
            return {"dropped_dead": True, "sender_pid": sender_pid}
        self.delivery_log.append(("oneway", node.node_id, txn["code"]))
        if node.handler:
            node.handler(txn["payload"])
        return {"code": txn["code"], "sender_pid": sender_pid,
                "sender_euid": txn["sender_euid"], "secctx": txn["secctx"],
                "_txn": txn, "_node": node}

    def free_buf(self, pid, delivered):
        """接收方释放缓冲: 回补记账并放行同 node 下一条 oneway."""
        target = self.procs[pid]
        txn, node = delivered["_txn"], delivered["_node"]
        self._free_txn(target, txn)
        if txn in node.async_todo:
            node.async_todo.remove(txn)
        self._release_next_async(target, node)

    def _release_next_async(self, target, node):
        if node.async_todo:
            nxt = node.async_todo[0]
            if nxt not in target.todo:
                target.todo.append(nxt)
            node.has_async = True
        else:
            node.has_async = False

    def reply(self, pid, stack_top_node=None):
        """reply 无对应栈帧 -> BR_FAILED_REPLY + EPROTO."""
        p = self.procs[pid]
        if stack_top_node is None:
            return self._fail("empty_reply_stack", "BC_REPLY", pid, p)
        return DriverResult(br=BR_REPLY)

    # ------------------------------------------------ 线程池 / poll
    def spawn_looper_needed(self, pid):
        """BR_SPAWN_LOOPER 条件: 有 proc work、无空闲线程、未达 max_threads.
        饱和=工作滞留 todo, 不拒绝事务."""
        p = self.procs[pid]
        return bool(p.todo) and p.idle_loopers == 0 \
            and p.requested_started < p.max_threads

    def poll_readable(self, pid):
        return bool(self.procs[pid].todo)

    def set_max_threads(self, pid, n):
        self.procs[pid].max_threads = n
        return DriverResult(br=BR_TRANSACTION)

    # ------------------------------------------------ freeze
    def freeze(self, pid, timeout_ms=0):
        """freeze: 清 sync/async_recv; outstanding 未排空且超时 -> EAGAIN 回滚
        (失败不留半冻结). 画像不支持 -> EINVAL 不静默成功."""
        p = self.procs[pid]
        if not self.freeze_supported:
            return self._fail("freeze_unsupported", "BINDER_FREEZE", pid, p)
        saved = (p.frozen, p.sync_recv, p.async_recv)
        p.frozen, p.sync_recv, p.async_recv = True, False, False
        if p.outstanding_txns > 0:
            p.frozen, p.sync_recv, p.async_recv = saved   # 回滚
            return self._fail("freeze_timeout", "BINDER_FREEZE", pid, p)
        return DriverResult(br=BR_TRANSACTION)

    def unfreeze(self, pid):
        p = self.procs[pid]
        p.frozen, p.sync_recv, p.async_recv = False, True, True
        p.freeze_notifications.append(BR_FROZEN_BINDER)
        return DriverResult(br=BR_TRANSACTION)

    def read_freeze_notification(self, pid):
        """BR_FROZEN_BINDER 投递后立即返回, 不与普通工作合并; 恰一次."""
        p = self.procs[pid]
        return p.freeze_notifications.pop(0) if p.freeze_notifications else None

    # ------------------------------------------------ 死亡通知 (单触发源, 恰一次)
    def request_death(self, holder_pid, node, cookie):
        p = self.procs[holder_pid]
        if cookie in p.death_regs:
            return self._fail("death_dup_register", "BC_REQUEST_DEATH_NOTIFICATION",
                              cookie, p)
        p.death_regs[cookie] = node.node_id
        if not node.proc_alive:
            p.delivered_death[cookie] = node.node_id
        return DriverResult(br=BR_TRANSACTION)

    def clear_death(self, holder_pid, cookie):
        p = self.procs[holder_pid]
        if cookie not in p.death_regs:
            return self._fail("death_cookie_mismatch",
                              "BC_CLEAR_DEATH_NOTIFICATION", cookie, p)
        del p.death_regs[cookie]
        if cookie in p.delivered_death:
            del p.delivered_death[cookie]
            p.death_read.discard(cookie)
            return DriverResult(br=BR_CLEAR_DEATH_NOTIFICATION_DONE)
        return DriverResult(br=BR_TRANSACTION)

    def release_proc(self, pid):
        """单触发源: 进程死亡与 fd 关闭最终都走 proc release, 只触发一次.
        node->proc=NULL 后 refs 入队死亡工作; 未交付通知在 recipient
        释放时丢弃不补发."""
        p = self.procs[pid]
        if p.released:
            return DriverResult(br=BR_TRANSACTION)   # 重复释放不重复回调
        p.released = True
        p.alive = False
        p.delivered_death.clear()                    # 未交付丢弃
        for node in self.nodes.values():
            if node.owner_pid == pid and node.proc_alive:
                node.proc_alive = False
                for other in self.procs.values():
                    for cookie, nid in list(other.death_regs.items()):
                        if nid == node.node_id and cookie not in other.delivered_death:
                            other.delivered_death[cookie] = nid
        return DriverResult(br=BR_TRANSACTION)

    def read_death(self, holder_pid):
        """交付 BR_DEAD_BINDER; BC_DEAD_BINDER_DONE 确认前不重复投递."""
        p = self.procs[holder_pid]
        for cookie, nid in p.delivered_death.items():
            if cookie in p.death_read:
                continue            # 确认前不重复投递 (恰一次)
            p.death_read.add(cookie)
            self.stats["death_delivered"] += 1
            return (BR_DEAD_BINDER, cookie, nid)
        return None

    def dead_binder_done(self, holder_pid, cookie):
        p = self.procs[holder_pid]
        if cookie not in p.delivered_death:
            return self._fail("death_cookie_mismatch", "BC_DEAD_BINDER_DONE",
                              cookie, p)
        del p.delivered_death[cookie]
        p.death_read.discard(cookie)
        p.death_regs.pop(cookie, None)
        return DriverResult(br=BR_TRANSACTION)
