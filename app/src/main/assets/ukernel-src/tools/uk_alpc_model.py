#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ukernel 自有 ALPC 式 Port/Message 生命周期模型 (POCKETNT-OWN phase1-2).

Clean-room: 只借架构概念 (三类 Port / 同 id 消息往返复用 / disconnect
分档 / holders+in_flight 双条件销毁), 代码自写, 不抄 PocketNT 源码,
不用其名称/图标。修其已登记缺口:
  1. 消息 destroy 统一回收附带物 (view refs / attached 保活句柄),
     多次 put 覆盖旧 view 先降 refs —— 单一 destroy 入口做全。
  2. max_message 强制 + per-port 队列配额, 超限只失败单请求。
  3. id 绑 (session, 代际), 回复/cancel/accept 校验调用方是会话一端,
     第三方凭猜测 id 操作响亮拒绝。
  4. 超时放弃打弃答标记, 迟到回复直接销毁不入队污染下一次 receive。
  5. Connection 关闭半开显式建模 (listener_closed 标志): 只断新请求,
     已建立会话在途回复仍直达; 常驻口显式登记表, 不靠无主泄漏。
  6. in_flight 带租约: encode 失败回滚 / 租约到期回收, permanent
     显式标志+登记, 不用故意泄漏; disconnect 走 per-client 索引。
SELinux 只放行: 决策恒 granted, would_deny 只登记不拒绝 (归属校验
是协议校验, 与 SELinux 决策分开记账)。写/读/删保留。
phase2 安全面: token 静态/dynamic 双捕获 (静态在 connect 时快照,
dynamic 查询读活 token, token 撤销后 dynamic 响亮拒)、
RequiredServerSid 在 connect 与 accept 两点校验、命名口 ACL
(allowed_sids/groups, 协议校验非 SELinux)、安全上下文表上限
+ 空闲 LRU 回收关句柄 (满且无空闲 accept 响亮 ENOSPC 不丢
connect 消息)、模拟栈 (disconnect 自动还原)、received 缓存
LRU 上限 (淘汰关 attached 句柄/降 view, 修缓存只增不关)。
phase3: win32k 式 session slot 全表 (最低空槽/代际防旧引用/
断开保留槽重连须同身份/注销真释放连带断开绑定口/表满响亮
ENOSPC) + zygote/BootSpec 自有形 (固定 fd 槽 0/1/2/3=
stdin/stdout/stderr/control、版本+长度+CRC32 握手帧、argv/env
上限、session 槽+代际绑定、spawn pending 带租约: ack 才
decode cell 建 holders, fail/超时 rollback in_flight 不泄漏)。
phase4: session 内 desktop 切换/焦点与输入路由 (锁定只收
unlock、断开输入响亮拒、隐藏 desktop 窗不可聚焦、关焦点窗
MRU 回落)、BootSpec fd 真传递面 (begin_spawn 按 fd 槽 dup
句柄入子表, fail/超时/exit 统一回收子 dup 源句柄不动,
reap_spawns 清终端残留记录)、ALPC 口与 session disconnect
联动分档 (retain 保留口/drain 断口保槽/close 关口保槽)。
phase5: desktop 切换与合成器 layer 可见性联动 (当前 desktop
可见/隐藏与断开全隐/锁定只剩锁定面)、输入事件队列与注入
权限 (属主或显式授权者可注入, 队列上限响亮拒, FIFO 派发)、
spawn 进程组与孤儿回收 (父退出子转孤儿重定亲、整组终止单
入口收尾、只清终端孤儿记录)、session 槽与 ALPC 命名口
命名空间隔离 (同名不同命名空间互不可见、跨命名空间查找
ENOENT 不泄漏存在性、绑定口须同命名空间)。
phase6: layer damage 区域合并与 present 节拍账本 (只呈现
可见窗损伤、无损伤不冒充帧、节拍未到损伤保留)、输入队列
优先级与 key-repeat/pointer-move 合并 (同优先级 FIFO 不变)、
孤儿 session refs 与 logoff 联动 (缺省仍 EBUSY, 显式
kill/detach 分档且有非孤儿存活时不部分执行)、命名口跨
命名空间显式共享授权 (仅属主可共享/撤销, 同空间精确命中
优先于共享命中)。
phase7: damage 按 layer z 序遮挡裁剪 (上层窗几何裁下层损伤,
被遮余量保留不丢) + present 关键帧全帧损伤 (无损伤亦出全帧,
无几何窗不冒充) + 输入合并跨优先级 (合并条目升至较高优先级)
与注入者分账 + detach 孤儿再绑定新 session (refs 真转移) +
命名口共享到期/只读共享 (到期自动不可见, 只读可 lookup/connect
不可 bind)。
phase8: 窗透明度遮挡分档 (不透明才裁剪, 半透明只登记覆盖面积
不裁下层, 全透明不遮挡) + present 节拍配置与 deferred 损伤
合并帧账 + 输入注入者配额/限流 (深度配额 ENOSPC、窗口限流
EAGAIN, 合并不占深度) + 再绑定孤儿进程组迁移 (单孤儿或整组
存活 detached 孤儿同迁) + 共享授权续期与审计账本 (share/
unshare/renew/expire 全入账, 上限环保留)。
phase9: 半透明损伤透传合并 (下层损伤透到半透明上层同区待
重合成, 不透明中间层隔断) + present 节拍自适应 (大损伤面积
缩短有效间隔, 显式 min_interval 覆盖) + 注入配额高优先预留
(低优先不可占预留槽) + logoff 整组 detach (组内有他 session
非孤儿存活成员整组 EBUSY 不部分执行) + 共享审计账本导出/
导入/持久化 (JSON 版本化校验, 坏形响亮拒不半导入)。
phase10: 单窗关键帧透传联动 (半透明上层同区入帧, 不透明
隔断) + 自适应滞回 (缩短后滞回窗内保短间隔防抖动) +
预留借用回收 (低优先借空闲预留槽, 高优先到回收借用条目) +
整组 detach 再绑定/自动再绑定 (整组 EBUSY 不部分执行) +
审计导出校验和/HMAC 签名 (篡改/错钥响亮拒不半导入)。
"""
import errno as _errno
import hashlib as _hashlib
import hmac as _hmac
import json as _json
import struct as _struct
import zlib as _zlib
from collections import OrderedDict


class AlpcError(Exception):
    def __init__(self, err, msg):
        super().__init__(msg)
        self.errno = err


def _err(err, msg):
    raise AlpcError(err, msg)


class _Token:
    __slots__ = ("tid", "sid", "groups", "privileges", "integrity",
                 "version", "revoked")

    def __init__(self, tid, sid, groups, privileges, integrity):
        self.tid = tid
        self.sid = sid
        self.groups = set(groups)
        self.privileges = set(privileges)
        self.integrity = integrity
        self.version = 1
        self.revoked = False

    def snapshot(self):
        return {"sid": self.sid, "groups": sorted(self.groups),
                "privileges": sorted(self.privileges),
                "integrity": self.integrity, "version": self.version}


class _SecurityContext:
    __slots__ = ("cid", "client_pid", "server_pid", "token_id",
                 "capture", "snapshot", "refs", "handle", "released")

    def __init__(self, cid, client_pid, token_id, capture, snapshot,
                 handle):
        self.cid = cid
        self.client_pid = client_pid
        self.server_pid = None
        self.token_id = token_id
        self.capture = capture      # static | dynamic
        self.snapshot = snapshot
        self.refs = 1               # 会话持有; 0 = 空闲可 LRU 回收
        self.handle = handle        # 回收时关闭 (不只增不关)
        self.released = False


class _Port:
    __slots__ = ("pid", "kind", "name", "queue", "peer", "connection",
                 "refs", "disconnected", "listener_closed", "max_message",
                 "quota", "arrivals", "answers", "taken", "owner",
                 "accepted", "permanent", "server_sid", "allowed_sids",
                 "allowed_groups", "client_token", "capture",
                 "required_server_sid", "connect_snapshot",
                 "security_context", "impersonation", "namespace",
                 "shared_namespaces")

    def __init__(self, pid, kind, name, owner, max_message, quota):
        self.pid = pid
        self.kind = kind            # connection | client | server
        self.name = name
        self.queue = []             # server 口恒空 (不变量)
        self.peer = None
        self.connection = None
        self.refs = 1               # 句柄所有权
        self.disconnected = False
        self.listener_closed = False
        self.max_message = max_message
        self.quota = quota
        self.arrivals = 0
        self.answers = 0
        self.taken = 0
        self.owner = owner
        self.accepted = 0           # client: 0 未决, 1 已接受, -1 被拒
        self.permanent = False
        self.server_sid = None      # connection: 服务端身份
        self.allowed_sids = None    # connection 命名 ACL (None=不限)
        self.allowed_groups = None
        self.client_token = None    # client: 呈现的 token id
        self.capture = "static"     # client: static | dynamic
        self.required_server_sid = None
        self.connect_snapshot = None  # 静态捕获在 connect 时定格
        self.security_context = None  # server: 上下文 id
        self.impersonation = []     # server: 模拟栈 (上下文 id)
        self.namespace = None       # connection: 命名空间 (None=全局)
        self.shared_namespaces = {}  # phase6/7 ns -> {expires,readonly}


class _Message:
    __slots__ = ("mid", "generation", "client", "server", "to_server",
                 "data", "waited", "arrived", "failed", "queued_on",
                 "view", "attached", "answer_discarded", "final",
                 "kind", "destroyed")

    def __init__(self, mid, generation, client):
        self.mid = mid
        self.generation = generation
        self.client = client
        self.server = None
        self.to_server = True
        self.data = b""
        self.waited = {"client": False, "server": False}
        self.arrived = False
        self.failed = False
        self.queued_on = None
        self.view = None            # view id 或 None
        self.attached = []          # 保活句柄 id 列表 (发送方侧)
        self.answer_discarded = False
        self.final = False
        self.kind = "request"       # request | port_closed | connect
        self.destroyed = False


class _Cell:
    __slots__ = ("cid", "generation", "holders", "in_flight", "leases",
                 "permanent", "name", "destroyed")

    def __init__(self, cid, generation, name):
        self.cid = cid
        self.generation = generation
        self.holders = 0            # slot 位掩码 (<=64)
        self.in_flight = 0
        self.leases = {}            # token -> 到期 tick
        self.permanent = False
        self.name = name
        self.destroyed = False


class UkAlpc:
    """单 session 模型。tick 为逻辑时钟 (租约到期判定)。"""

    def __init__(self, default_max_message=65536, default_quota=64,
                 security_context_cap=128, received_cache_cap=128,
                 session_slot_cap=64, spawn_cap=16):
        if security_context_cap <= 0 or received_cache_cap <= 0 \
                or session_slot_cap <= 0 or spawn_cap <= 0:
            _err(_errno.EINVAL, "caps must be positive")
        self.session_slot_cap = session_slot_cap
        self.spawn_cap = spawn_cap
        self.session_slots = {}     # slot -> session dict (phase3)
        self._session_generations = {}  # slot -> 上一代际 (复用递增)
        self._port_session = {}     # port pid -> (slot, generation)
        self.spawns = {}            # spawn id -> spawn dict (phase3)
        self._next_spawn = 1
        self._spawn_holder_slots = set()  # cell holder 位占用登记
        self.default_max_message = default_max_message
        self.default_quota = default_quota
        self.security_context_cap = security_context_cap
        self.received_cache_cap = received_cache_cap
        self.tokens = {}
        self._next_token = 1
        self.security_contexts = OrderedDict()  # LRU: 旧 -> 新
        self._next_context = 1
        self.received_cache = OrderedDict()     # (mid,gen) -> entry
        self.ports = {}
        self._next_port = 1
        self.messages = {}          # mid -> _Message
        self._by_client = {}        # client pid -> set(mid) per-client 索引
        self._next_mid = 4
        self._generation = 0
        self.views = {}             # view id -> refs
        self._next_view = 1
        self.handles = {}           # handle id -> {"owner":, "open":bool}
        self._next_handle = 1
        self.cells = {}
        self._next_cell = 1
        self._next_lease = 1
        self.permanent_ports = {}   # pid -> reason (显式常驻登记)
        self.permanent_cells = {}   # cid -> reason
        self.tick = 0
        self.stats = {"destroyed": 0, "views_reclaimed": 0,
                      "handles_closed": 0, "late_reply_destroyed": 0,
                      "quota_rejected": 0, "too_long_rejected": 0,
                      "foreign_rejected": 0, "lease_reclaimed": 0,
                      "encode_rolled_back": 0, "would_deny": 0,
                      "sid_rejected": 0, "acl_rejected": 0,
                      "context_evicted": 0, "context_rejected": 0,
                      "received_evicted": 0, "impersonations": 0,
                      "session_rejected": 0, "spawn_rejected": 0,
                      "spawn_timed_out": 0, "spawn_failed": 0,
                      "input_routed": 0, "input_dropped": 0,
                      "desktop_rejected": 0, "fd_reclaimed": 0,
                      "disconnect_drain": 0, "disconnect_close": 0,
                      "layer_visibility_changes": 0,
                      "input_queued": 0, "input_injection_rejected": 0,
                      "input_queue_full": 0,
                      "orphans_reparented": 0, "group_killed": 0,
                      "namespace_rejected": 0,
                      "damage_rects": 0, "damage_merged": 0,
                      "frames_presented": 0, "present_skipped": 0,
                      "present_deferred": 0, "input_coalesced": 0,
                      "orphan_logoff_killed": 0,
                      "orphan_logoff_detached": 0,
                      "namespace_shared": 0,
                      "namespace_share_rejected": 0,
                      "present_occluded": 0, "keyframes_presented": 0,
                      "orphan_rebound": 0,
                      "namespace_share_expired": 0,
                      "input_coalesced_cross_priority": 0,
                      "present_translucent": 0,
                      "damage_cadence_merged": 0,
                      "present_cadence_merged_frames": 0,
                      "input_quota_rejected": 0,
                      "input_rate_limited": 0,
                      "orphan_group_migrated": 0,
                      "namespace_share_renewed": 0,
                      "damage_translucent_passthrough": 0,
                      "present_adaptive_shortened": 0,
                      "input_quota_reserved_rejected": 0,
                      "orphan_group_detached": 0,
                      "share_audit_exported": 0,
                      "share_audit_imported": 0,
                      "keyframe_passthrough": 0,
                      "present_adaptive_hysteresis_held": 0,
                      "input_reserve_borrowed": 0,
                      "input_reserve_reclaimed": 0,
                      "orphan_group_rebound": 0,
                      "orphan_group_auto_rebound": 0,
                      "share_audit_signed_exported": 0,
                      "share_audit_signature_verified": 0}
        self.input_injector_stats = {}  # sid -> {queued,coalesced,...}
        self.share_audit = []       # phase8 共享审计账本 (环上限 64)
        self.userdata = {}          # 写/读/删保留面

    # ---------- SELinux 只放行 ----------
    def selinux_decide(self, subject, obj, perm, would_deny=False):
        if would_deny:
            self.stats["would_deny"] += 1
        return {"granted": True, "allow_only": 1,
                "policy_would_deny": 1 if would_deny else 0}

    # ---------- 写/读/删 ----------
    def write_data(self, key, value):
        self.userdata[key] = value

    def read_data(self, key):
        if key not in self.userdata:
            _err(_errno.ENOENT, "no such key")
        return self.userdata[key]

    def delete_data(self, key):
        if key not in self.userdata:
            _err(_errno.ENOENT, "no such key")
        del self.userdata[key]

    # ---------- Token (phase2) ----------
    def create_token(self, sid, groups=(), privileges=(),
                     integrity="medium"):
        if not sid or not isinstance(sid, str):
            _err(_errno.EINVAL, "sid must be non-empty string")
        tid = self._next_token
        self._next_token += 1
        self.tokens[tid] = _Token(tid, sid, groups, privileges, integrity)
        return tid

    def _token(self, tid):
        t = self.tokens.get(tid)
        if t is None or t.revoked:
            _err(_errno.EPERM, "token revoked or unknown")
        return t

    def token_info(self, tid):
        return self._token(tid).snapshot()

    def mutate_token(self, tid, add_groups=(), remove_groups=(),
                     add_privileges=(), remove_privileges=(),
                     integrity=None):
        """token 活变更: dynamic 捕获可见, 静态快照不变。"""
        t = self._token(tid)
        t.groups |= set(add_groups)
        t.groups -= set(remove_groups)
        t.privileges |= set(add_privileges)
        t.privileges -= set(remove_privileges)
        if integrity is not None:
            t.integrity = integrity
        t.version += 1
        return t.version

    def revoke_token(self, tid):
        t = self.tokens.get(tid)
        if t is None:
            _err(_errno.ENOENT, "no such token")
        t.revoked = True

    # ---------- Port ----------
    def _new_port(self, kind, name, owner, max_message, quota):
        p = _Port(self._next_port, kind, name, owner,
                  self.default_max_message if max_message is None
                  else max_message,
                  self.default_quota if quota is None else quota)
        if p.max_message <= 0 or p.quota <= 0:
            _err(_errno.EINVAL, "max_message/quota must be positive")
        self.ports[p.pid] = p
        self._next_port += 1
        return p

    def create_connection(self, name, owner, max_message=None, quota=None,
                          permanent_reason=None, server_sid=None,
                          allowed_sids=None, allowed_groups=None,
                          namespace=None):
        # 命名空间隔离 (phase5): 同名只在同一命名空间内冲突,
        # 不同 session 命名空间可各建同名口互不可见。
        for p in self.ports.values():
            if p.kind == "connection" and p.name == name \
                    and p.namespace == namespace \
                    and not p.listener_closed:
                _err(_errno.EEXIST, "connection name in use")
        p = self._new_port("connection", name, owner, max_message, quota)
        p.namespace = namespace
        p.server_sid = owner if server_sid is None else server_sid
        p.allowed_sids = None if allowed_sids is None \
            else set(allowed_sids)
        p.allowed_groups = None if allowed_groups is None \
            else set(allowed_groups)
        if permanent_reason is not None:
            p.permanent = True
            self.permanent_ports[p.pid] = permanent_reason
        return p.pid

    @staticmethod
    def session_namespace(slot, generation):
        """session 槽命名空间名 (代际入名, 槽复用旧口不可见)。"""
        return "session:%d:%d" % (slot, generation)

    def lookup_connection(self, name, namespace=None):
        """按名查找只在同命名空间内命中; 跨命名空间回 ENOENT
        不泄漏对方同名口存在性。phase6: 属主显式共享到本
        命名空间的口次优先命中 (同空间精确命中优先)。"""
        shared = None
        for p in self.ports.values():
            if p.kind == "connection" and p.name == name \
                    and not p.listener_closed:
                if p.namespace == namespace:
                    return p.pid
                if namespace is not None \
                        and self._share_entry(p, namespace) is not None:
                    shared = p.pid
        if shared is not None:
            return shared
        self.stats["namespace_rejected"] += 1
        _err(_errno.ENOENT, "no such connection in namespace")

    def _share_entry(self, p, namespace):
        """共享条目 (phase7 到期): expires 到 tick 即失效并
        惰性清除计数, 过期后跨空间恢复不可见不冒充仍共享。"""
        entry = p.shared_namespaces.get(namespace)
        if entry is None:
            return None
        if entry.get("expires") is not None \
                and self.tick >= entry["expires"]:
            del p.shared_namespaces[namespace]
            self.stats["namespace_share_expired"] += 1
            self._share_audit("expire", p, namespace, None, entry)
            return None
        return entry

    def _share_audit(self, action, p, namespace, by_owner, entry,
                     existed=True):
        """共享审计账本 (phase8): share/unshare/renew/expire
        全入账, 环上限 64 丢最旧, 不带内容只带授权形状。"""
        self.share_audit.append({
            "tick": self.tick, "action": action, "port": p.pid,
            "name": p.name, "namespace": namespace,
            "by_owner": by_owner, "existed": bool(existed),
            "readonly": bool(entry.get("readonly")) if entry else None,
            "expires": entry.get("expires") if entry else None})
        del self.share_audit[:-64]

    def share_audit_log(self, port_pid=None):
        return [dict(x) for x in self.share_audit
                if port_pid is None or x["port"] == port_pid]

    _AUDIT_ACTIONS = ("share", "unshare", "renew", "expire")

    @staticmethod
    def _audit_canonical(doc):
        return _json.dumps(
            {"version": doc.get("version"),
             "exported_tick": doc.get("exported_tick"),
             "entries": doc.get("entries")},
            sort_keys=True, separators=(",", ":")).encode("utf-8")

    @staticmethod
    def _audit_key(signing_key):
        if isinstance(signing_key, str):
            signing_key = signing_key.encode("utf-8")
        if not isinstance(signing_key, (bytes, bytearray)) \
                or not signing_key:
            _err(_errno.EINVAL, "bad audit signing key")
        return bytes(signing_key)

    def export_share_audit(self, signing_key=None):
        """审计账本导出 (phase9/10): 版本化 JSON 字节, 只带
        授权形状不带内容; phase10 附 sha256 校验和, 给
        signing_key 再附 HMAC-SHA256 签名。导入侧逐条校验。"""
        doc = {"version": 1, "exported_tick": self.tick,
               "entries": [dict(x) for x in self.share_audit]}
        canonical = self._audit_canonical(doc)
        doc["checksum"] = _hashlib.sha256(canonical).hexdigest()
        if signing_key is not None:
            doc["signature"] = _hmac.new(
                self._audit_key(signing_key), canonical,
                _hashlib.sha256).hexdigest()
            self.stats["share_audit_signed_exported"] += 1
        self.stats["share_audit_exported"] += 1
        return _json.dumps(doc, sort_keys=True).encode("utf-8")

    def import_share_audit(self, data, mode="replace",
                           signing_key=None):
        """审计账本导入 (phase9/10): 全量校验后才落账, 坏形
        EINVAL 不半导入不破坏既有账本; replace 换账本,
        append 追加并按环上限 64 丢最旧。phase10: checksum
        在场必验 (旧导出无校验和仍可导入); signature 在场
        须给 signing_key 验签, 给钥则导出必须带签名。"""
        if mode not in ("replace", "append"):
            _err(_errno.EINVAL, "audit import mode replace|append")
        try:
            if isinstance(data, (bytes, bytearray)):
                data = bytes(data).decode("utf-8")
            doc = _json.loads(data)
        except Exception:
            _err(_errno.EINVAL, "bad audit export")
        if not isinstance(doc, dict) or doc.get("version") != 1 \
                or not isinstance(doc.get("entries"), list):
            _err(_errno.EINVAL, "bad audit export version/entries")
        canonical = self._audit_canonical(doc)
        signature_verified = False
        checksum = doc.get("checksum")
        if checksum is not None and (
                not isinstance(checksum, str)
                or not _hmac.compare_digest(
                    checksum,
                    _hashlib.sha256(canonical).hexdigest())):
            _err(_errno.EINVAL, "audit checksum mismatch")
        signature = doc.get("signature")
        if signing_key is not None:
            key = self._audit_key(signing_key)
            if not isinstance(signature, str) \
                    or not _hmac.compare_digest(
                        signature,
                        _hmac.new(key, canonical,
                                  _hashlib.sha256).hexdigest()):
                _err(_errno.EINVAL, "audit signature mismatch")
            signature_verified = True
        elif signature is not None:
            _err(_errno.EINVAL,
                 "signed audit export requires signing key")
        entries = []
        for x in doc["entries"]:
            if not isinstance(x, dict) \
                    or x.get("action") not in self._AUDIT_ACTIONS \
                    or not isinstance(x.get("tick"), int) \
                    or isinstance(x.get("tick"), bool) \
                    or x["tick"] < 0 \
                    or not isinstance(x.get("port"), int) \
                    or isinstance(x.get("port"), bool) \
                    or not (x.get("name") is None
                            or isinstance(x.get("name"), str)) \
                    or not isinstance(x.get("namespace"), str) \
                    or not x["namespace"] \
                    or not (x.get("by_owner") is None
                            or isinstance(x.get("by_owner"), str)) \
                    or not isinstance(x.get("existed"), bool) \
                    or not (x.get("readonly") is None
                            or isinstance(x.get("readonly"), bool)) \
                    or not (x.get("expires") is None
                            or (isinstance(x.get("expires"), int)
                                and not isinstance(x.get("expires"),
                                                   bool))):
                _err(_errno.EINVAL, "bad audit entry")
            entries.append({k: x[k] for k in (
                "tick", "action", "port", "name", "namespace",
                "by_owner", "existed", "readonly", "expires")})
        if signature_verified:
            self.stats["share_audit_signature_verified"] += 1
        if mode == "replace":
            self.share_audit = entries[-64:]
        else:
            self.share_audit = (self.share_audit + entries)[-64:]
        self.stats["share_audit_imported"] += len(entries)
        return len(entries)

    def save_share_audit(self, key, signing_key=None):
        """审计账本持久化 (phase9/10): 经 userdata 写面存
        导出字节 (可签名), 删走 delete_data 真删。"""
        self.write_data(
            key, self.export_share_audit(signing_key=signing_key))
        return key

    def load_share_audit(self, key, mode="replace",
                         signing_key=None):
        return self.import_share_audit(
            self.read_data(key), mode=mode,
            signing_key=signing_key)

    def share_connection(self, connection_pid, to_namespace, by_owner,
                         ttl_ticks=None, readonly=False):
        """跨命名空间显式共享 (phase6): 仅口属主可授权, 目标
        命名空间须非空且异于口自身; 未共享前跨空间仍不可见。
        phase7: ttl_ticks 到期自动失效; readonly 只许
        lookup/connect, 不许 bind_port_session 入对方 session。"""
        p = self._port(connection_pid)
        if p.kind != "connection":
            _err(_errno.EINVAL, "not a connection port")
        if by_owner != p.owner:
            self.stats["namespace_share_rejected"] += 1
            _err(_errno.EPERM, "only port owner shares connection")
        if not isinstance(to_namespace, str) or not to_namespace \
                or to_namespace == p.namespace:
            _err(_errno.EINVAL, "bad share target namespace")
        if ttl_ticks is not None and (not isinstance(ttl_ticks, int)
                                      or isinstance(ttl_ticks, bool)
                                      or ttl_ticks <= 0):
            _err(_errno.EINVAL, "bad ttl_ticks")
        if to_namespace not in p.shared_namespaces:
            self.stats["namespace_shared"] += 1
        p.shared_namespaces[to_namespace] = {
            "expires": None if ttl_ticks is None
            else self.tick + ttl_ticks,
            "readonly": bool(readonly)}
        self._share_audit("share", p, to_namespace, by_owner,
                          p.shared_namespaces[to_namespace])
        return sorted(p.shared_namespaces)

    def renew_share_connection(self, connection_pid, to_namespace,
                               by_owner, ttl_ticks, readonly=None):
        """共享续期 (phase8): 仅属主、条目须存在且未到期
        (到期先惰性清除回 ENOENT 不复活); 新到期 = 旧到期
        (或当前 tick 取大) + ttl, 不缩短既有授权; 永久共享
        (expires=None) 续期保持永久; readonly 缺省保留。"""
        p = self._port(connection_pid)
        if p.kind != "connection":
            _err(_errno.EINVAL, "not a connection port")
        if by_owner != p.owner:
            self.stats["namespace_share_rejected"] += 1
            _err(_errno.EPERM, "only port owner renews share")
        if not isinstance(ttl_ticks, int) \
                or isinstance(ttl_ticks, bool) or ttl_ticks <= 0:
            _err(_errno.EINVAL, "bad ttl_ticks")
        entry = self._share_entry(p, to_namespace)
        if entry is None:
            _err(_errno.ENOENT, "no such share to renew")
        if entry.get("expires") is not None:
            entry["expires"] = max(entry["expires"],
                                   self.tick) + ttl_ticks
        if readonly is not None:
            entry["readonly"] = bool(readonly)
        self.stats["namespace_share_renewed"] += 1
        self._share_audit("renew", p, to_namespace, by_owner, entry)
        return dict(entry)

    def unshare_connection(self, connection_pid, to_namespace,
                           by_owner):
        """撤销共享: 撤销后跨命名空间立即恢复不可见。"""
        p = self._port(connection_pid)
        if p.kind != "connection":
            _err(_errno.EINVAL, "not a connection port")
        if by_owner != p.owner:
            self.stats["namespace_share_rejected"] += 1
            _err(_errno.EPERM, "only port owner unshares connection")
        entry = p.shared_namespaces.pop(to_namespace, None)
        self._share_audit("unshare", p, to_namespace, by_owner,
                          entry, existed=entry is not None)
        return sorted(p.shared_namespaces)

    def connect_named(self, name, owner, namespace=None, **kw):
        return self.connect(
            self.lookup_connection(name, namespace), owner, **kw)

    def set_server_sid(self, connection_pid, server_sid):
        """服务端身份变更 (accept 时 RequiredServerSid 复核)。"""
        conn = self._port(connection_pid)
        if conn.kind != "connection":
            _err(_errno.EINVAL, "not a connection port")
        conn.server_sid = server_sid

    def connect(self, connection_pid, owner, max_message=None, quota=None,
                client_token=None, capture="static",
                required_server_sid=None):
        conn = self._port(connection_pid)
        if conn.kind != "connection":
            _err(_errno.EINVAL, "not a connection port")
        if conn.listener_closed:
            _err(_errno.ECONNREFUSED, "listener closed")
        if capture not in ("static", "dynamic"):
            _err(_errno.EINVAL, "capture must be static|dynamic")
        token = None
        if client_token is not None:
            token = self._token(client_token)
        # RequiredServerSid: client 核服务端身份, 不符不建口不泄漏
        if required_server_sid is not None \
                and required_server_sid != conn.server_sid:
            self.stats["sid_rejected"] += 1
            _err(_errno.EPERM, "required server sid mismatch")
        # 命名口 ACL (协议校验, 与 SELinux 只放行分开记账)
        if conn.allowed_sids is not None or \
                conn.allowed_groups is not None:
            sid = token.sid if token else owner
            groups = token.groups if token else set()
            if not ((conn.allowed_sids and sid in conn.allowed_sids)
                    or (conn.allowed_groups
                        and groups & conn.allowed_groups)):
                self.stats["acl_rejected"] += 1
                _err(_errno.EACCES, "named port ACL denied")
        client = self._new_port("client", conn.name, owner,
                                max_message, quota)
        client.connection = conn
        client.client_token = client_token
        client.capture = capture
        client.required_server_sid = required_server_sid
        if token is not None:
            # 静态捕获在 connect 时定格; dynamic 上下文查询读活 token
            client.connect_snapshot = token.snapshot()
        conn.refs += 1              # client 持 connection
        msg = self._new_message(client)
        msg.kind = "connect"
        self._deliver(msg, to_server=True)
        return client.pid, msg.mid

    def accept(self, connection_pid, mid, owner, accept=True,
               max_message=None, quota=None):
        conn = self._port(connection_pid)
        msg = self.messages.get(mid)
        # 归属校验: accept 必须凭本 connection 队列里的 connect 消息,
        # 第三方凭猜测 id / 错 connection 抢 accept 响亮拒绝。
        if msg is None or msg.kind != "connect" or msg.queued_on is not conn \
                or msg.client.connection is not conn:
            self.stats["foreign_rejected"] += 1
            _err(_errno.EPERM, "accept: message not on this connection")
        client = msg.client
        # RequiredServerSid accept 复核: connect 后身份被换不冒充
        if accept and client.required_server_sid is not None \
                and client.required_server_sid != conn.server_sid:
            self._dequeue(msg)
            client.accepted = -1
            client.disconnected = True
            self.stats["sid_rejected"] += 1
            self._destroy_message(msg)
            _err(_errno.EPERM, "server sid changed before accept")
        # 安全上下文表上限: 先回收空闲 LRU, 满且全在用响亮拒,
        # connect 消息保留在队列不丢 (排空/释放后可重试 accept)
        ctx = None
        if accept:
            ctx = self._make_security_context(client)
        self._dequeue(msg)
        if not accept:
            client.accepted = -1
            client.disconnected = True
            self._destroy_message(msg)
            return None
        server = self._new_port("server", conn.name, owner,
                                max_message, quota)
        ctx.server_pid = server.pid
        server.security_context = ctx.cid
        server.connection = conn
        conn.refs += 1              # server 持 connection
        # 先发布 server 句柄 (已入 ports 表), 再通知 client; peer 互持。
        server.peer = client
        client.peer = server
        server.refs += 1
        client.refs += 1
        msg.server = server
        client.accepted = 1
        self._destroy_message(msg)
        return server.pid

    # ---------- 安全上下文 (phase2) ----------
    def _make_security_context(self, client):
        while len(self.security_contexts) >= self.security_context_cap:
            idle = [c for c in self.security_contexts.values()
                    if c.refs == 0]
            if not idle:
                self.stats["context_rejected"] += 1
                _err(_errno.ENOSPC, "security context table full")
            self._evict_context(idle[0])   # LRU 最旧空闲
        if client.client_token is not None:
            snapshot = client.connect_snapshot
        else:
            snapshot = {"sid": client.owner, "groups": [],
                        "privileges": [], "integrity": "medium",
                        "version": 0}
        cid = self._next_context
        self._next_context += 1
        ctx = _SecurityContext(cid, client.pid, client.client_token,
                               client.capture, snapshot,
                               self.create_handle("security-context"))
        self.security_contexts[cid] = ctx
        return ctx

    def _evict_context(self, ctx):
        self.security_contexts.pop(ctx.cid, None)
        self._close_handle(ctx.handle)
        self.stats["context_evicted"] += 1

    def _context_of(self, server_pid):
        server = self._port(server_pid)
        if server.kind != "server" or server.security_context is None:
            _err(_errno.EPERM, "no security context on this port")
        ctx = self.security_contexts.get(server.security_context)
        if ctx is None:
            _err(_errno.ENOENT, "security context evicted")
        return server, ctx

    def query_security_context(self, server_pid):
        """静态回 connect 快照; dynamic 读活 token (撤销响亮拒)。"""
        server, ctx = self._context_of(server_pid)
        self.security_contexts.move_to_end(ctx.cid)
        if ctx.capture == "dynamic" and ctx.token_id is not None:
            snap = self._token(ctx.token_id).snapshot()
        else:
            snap = dict(ctx.snapshot)
            snap["groups"] = list(snap["groups"])
            snap["privileges"] = list(snap["privileges"])
        snap.update({"context": ctx.cid, "capture": ctx.capture,
                     "refs": ctx.refs})
        return snap

    def release_security_context(self, server_pid):
        """会话结束释放: 转空闲入 LRU 待回收, 幂等; 模拟栈清空。"""
        server = self._port(server_pid)
        server.impersonation = []
        if server.security_context is None:
            return False
        ctx = self.security_contexts.get(server.security_context)
        if ctx is None or ctx.released:
            return False
        ctx.released = True
        ctx.refs = max(0, ctx.refs - 1)
        return True

    def purge_security_contexts(self):
        """回收全部空闲上下文并关句柄; 在用不动。返回回收数。"""
        idle = [c for c in self.security_contexts.values()
                if c.refs == 0]
        for ctx in idle:
            self._evict_context(ctx)
        return len(idle)

    def security_context_stats(self):
        return {"contexts": len(self.security_contexts),
                "cap": self.security_context_cap,
                "idle": sum(1 for c in self.security_contexts.values()
                            if c.refs == 0)}

    def impersonate(self, server_pid):
        server, ctx = self._context_of(server_pid)
        server.impersonation.append(ctx.cid)
        self.stats["impersonations"] += 1
        return self.current_identity(server_pid)

    def revert_impersonation(self, server_pid):
        server = self._port(server_pid)
        if not server.impersonation:
            _err(_errno.EINVAL, "not impersonating")
        server.impersonation.pop()
        return self.current_identity(server_pid)

    def current_identity(self, server_pid):
        server = self._port(server_pid)
        if server.impersonation:
            return self.query_security_context(server_pid)["sid"]
        conn = server.connection
        return conn.server_sid if conn is not None else server.owner

    def _port(self, pid):
        p = self.ports.get(pid)
        if p is None:
            _err(_errno.EBADF, "no such port")
        return p

    def port_info(self, pid):
        p = self._port(pid)
        return {"kind": p.kind, "name": p.name, "refs": p.refs,
                "queue_len": len(p.queue),
                "disconnected": p.disconnected,
                "listener_closed": p.listener_closed,
                "arrivals": p.arrivals, "answers": p.answers,
                "taken": p.taken, "accepted": p.accepted,
                "permanent": p.permanent, "server_sid": p.server_sid,
                "namespace": p.namespace,
                "shared_namespaces": sorted(p.shared_namespaces),
                "shared_detail": {ns: dict(e) for ns, e in
                                  p.shared_namespaces.items()},
                "security_context": p.security_context,
                "impersonating": bool(p.impersonation),
                "signaled": bool(p.queue) or p.disconnected
                or p.listener_closed}

    # ---------- 附带物 ----------
    def create_view(self):
        vid = self._next_view
        self._next_view += 1
        self.views[vid] = 1
        return vid

    def view_refs(self, vid):
        return self.views.get(vid, 0)

    def create_handle(self, owner):
        hid = self._next_handle
        self._next_handle += 1
        self.handles[hid] = {"owner": owner, "open": True}
        return hid

    def handle_open(self, hid):
        h = self.handles.get(hid)
        return bool(h and h["open"])

    def _drop_view(self, vid):
        if vid is None:
            return
        self.views[vid] -= 1
        self.stats["views_reclaimed"] += 1
        if self.views[vid] <= 0:
            del self.views[vid]

    def _close_handle(self, hid):
        h = self.handles.get(hid)
        if h and h["open"]:
            h["open"] = False
            self.stats["handles_closed"] += 1

    # ---------- Message ----------
    def _new_message(self, client):
        while self._next_mid in self.messages:
            self._next_mid += 4
        mid = self._next_mid
        self._next_mid += 4
        self._generation += 1
        msg = _Message(mid, self._generation, client)
        msg.server = client.peer
        self.messages[mid] = msg
        self._by_client.setdefault(client.pid, set()).add(mid)
        client.refs += 1            # 每条消息持 client
        return msg

    def _dequeue(self, msg):
        if msg.queued_on is not None:
            if msg in msg.queued_on.queue:
                msg.queued_on.queue.remove(msg)
            msg.queued_on = None

    def _destroy_message(self, msg):
        """单一 destroy 入口: 附带物统一回收 (修 view/保活句柄泄漏)。"""
        if msg.destroyed:
            return
        msg.destroyed = True
        self._dequeue(msg)
        self._drop_view(msg.view)
        msg.view = None
        for hid in msg.attached:
            self._close_handle(hid)
        msg.attached = []
        self.messages.pop(msg.mid, None)
        s = self._by_client.get(msg.client.pid)
        if s is not None:
            s.discard(msg.mid)
        self._unref(msg.client)
        self.stats["destroyed"] += 1

    def _unref(self, port):
        port.refs -= 1
        if port.refs > 0:
            return
        # 级联: connection / peer 各降一, 再删自身
        conn, peer = port.connection, port.peer
        port.connection = None
        port.peer = None
        self.ports.pop(port.pid, None)
        self.permanent_ports.pop(port.pid, None)
        if conn is not None and conn is not port:
            self._unref(conn)
        if peer is not None and peer is not port:
            if peer.peer is port:
                peer.peer = None
            self._unref(peer)

    def _deliver(self, msg, to_server):
        """投递三路: 等待者直达 / 入队 (配额强制) / 目标已亡 failed。
        返回 'direct'|'queued'|'failed'。超配额响亮拒单请求。"""
        msg.to_server = to_server
        side = "server" if to_server else "client"
        if msg.waited[side]:
            msg.arrived = True
            msg.waited[side] = False
            target = msg.server if to_server else msg.client
            if target is not None:
                target.answers += 1
            return "direct"
        queue_port = msg.client.connection if to_server else msg.client
        if queue_port is None or (to_server and queue_port.listener_closed
                                  and msg.kind == "request"):
            # 半开显式: listener 关闭后新请求明确 failed, 不静默
            msg.failed = True
            return "failed"
        if len(queue_port.queue) >= queue_port.quota:
            self.stats["quota_rejected"] += 1
            _err(_errno.ENOSPC, "per-port queue quota exceeded")
        queue_port.queue.append(msg)
        msg.queued_on = queue_port
        queue_port.arrivals += 1
        return "queued"

    def _check_size(self, port, data):
        if len(data) > port.max_message:
            self.stats["too_long_rejected"] += 1
            _err(_errno.EMSGSIZE, "message exceeds max_message")

    def send_request(self, client_pid, data=b"", view=None, attached=(),
                     wait_reply=False):
        client = self._port(client_pid)
        if client.kind != "client":
            _err(_errno.EINVAL, "send_request needs client port")
        if client.disconnected or client.accepted != 1:
            _err(_errno.EPIPE, "client not connected")
        self._check_size(client, data)
        msg = self._new_message(client)
        msg.data = bytes(data)
        if view is not None:
            if view not in self.views:
                self._destroy_message(msg)
                _err(_errno.EINVAL, "no such view")
            self.views[view] += 1   # put: view refs++
            msg.view = view
        for hid in attached:
            if not self.handle_open(hid):
                self._destroy_message(msg)
                _err(_errno.EBADF, "attached handle not open")
            msg.attached.append(hid)
        if wait_reply:
            msg.waited["client"] = True
        try:
            result = self._deliver(msg, to_server=True)
        except AlpcError:
            self._destroy_message(msg)   # 配额拒: 附带物随 destroy 回收
            raise
        if result == "failed":
            # 新请求撞已关闭 listener: 明确失败并回收, 不留僵尸消息
            self._destroy_message(msg)
            _err(_errno.EPIPE, "listener closed: new request refused")
        return msg.mid

    def put_view(self, mid, caller_pid, view):
        """同消息再次 put view: 旧 view 先降 refs (修覆盖泄漏)。"""
        msg = self._owned_message(mid, caller_pid)
        if view not in self.views:
            _err(_errno.EINVAL, "no such view")
        self._drop_view(msg.view)
        self.views[view] += 1
        msg.view = view

    def _owned_message(self, mid, caller_pid):
        msg = self.messages.get(mid)
        if msg is None:
            _err(_errno.ENOENT, "no such message")
        ends = {msg.client.pid}
        if msg.server is not None:
            ends.add(msg.server.pid)
        if caller_pid not in ends:
            self.stats["foreign_rejected"] += 1
            _err(_errno.EPERM, "caller is not an end of this session")
        return msg

    def receive(self, port_pid):
        """从 connection (server 侧) 或 client 队列取一条; server 口
        自身队列恒空, 对 server 口 receive 响亮拒 (别误加队列语义)。"""
        port = self._port(port_pid)
        if port.kind == "server":
            _err(_errno.EINVAL, "server port has no queue")
        if not port.queue:
            return None
        msg = port.queue[0]
        return self._take(port, msg)

    def _take(self, port, msg):
        self._dequeue(msg)
        port.taken += 1
        out = {"mid": msg.mid, "generation": msg.generation,
               "kind": msg.kind, "data": msg.data,
               "view": msg.view, "attached": list(msg.attached),
               "final": msg.final}
        # take 交出附带物所有权: view refs 转移给接收方 (不降),
        # attached 句柄由接收方拉取关闭 —— 此处登记转移, 消息侧清空。
        # phase2: 登记 received 缓存 (LRU 上限), 淘汰关句柄/降 view,
        # pull_received 显式拉取后不再淘汰 (修缓存只增不关)。
        self._cache_received(msg, port)
        msg.view = None
        msg.attached = []
        if msg.final or msg.kind == "port_closed":
            self._destroy_message(msg)
        else:
            msg.arrived = False     # 非 final 保留对象, 同 id 复用
        return out

    # ---------- received 缓存 LRU (phase2) ----------
    def _cache_received(self, msg, port):
        key = (msg.mid, msg.generation)
        old = self.received_cache.pop(key, None)
        if old is not None:
            self._evict_received(old)   # 同 id 复用覆盖先回收旧条目
        self.received_cache[key] = {"view": msg.view,
                                    "attached": list(msg.attached),
                                    "port": port.pid, "kind": msg.kind}
        while len(self.received_cache) > self.received_cache_cap:
            _, entry = self.received_cache.popitem(last=False)
            self._evict_received(entry)

    def _evict_received(self, entry):
        for hid in entry["attached"]:
            self._close_handle(hid)
        self._drop_view(entry["view"])
        self.stats["received_evicted"] += 1

    def pull_received(self, mid):
        """拉取 received 条目: 所有权完全交接收方, 不再被淘汰关。"""
        keys = [k for k in self.received_cache if k[0] == mid]
        if not keys:
            _err(_errno.ENOENT, "no received entry")
        entry = self.received_cache.pop(keys[-1])
        return {"view": entry["view"], "attached": entry["attached"]}

    def purge_received_cache(self):
        n = len(self.received_cache)
        while self.received_cache:
            _, entry = self.received_cache.popitem(last=False)
            self._evict_received(entry)
        return n

    def received_cache_info(self):
        return {"entries": len(self.received_cache),
                "cap": self.received_cache_cap}

    def reply(self, server_pid, mid, data=b"", final=True):
        server = self._port(server_pid)
        msg = self._owned_message(mid, server_pid)
        if msg.server is not server:
            self.stats["foreign_rejected"] += 1
            _err(_errno.EPERM, "reply: not the session server")
        self._check_size(server, data)
        if msg.answer_discarded:
            # 弃答标记: 迟到回复直接销毁, 不入队污染下一次 receive
            self.stats["late_reply_destroyed"] += 1
            self._destroy_message(msg)
            return "discarded"
        msg.data = bytes(data)
        msg.final = final
        result = self._deliver(msg, to_server=False)
        if result == "failed":
            self._destroy_message(msg)
            return "failed"
        return result

    def wait_reply(self, client_pid, mid):
        """登记等待者; 已 arrived 直达取走, failed 明确报错。"""
        msg = self._owned_message(mid, client_pid)
        if msg.failed:
            self._destroy_message(msg)
            _err(_errno.EPIPE, "message failed (disconnect)")
        if msg.arrived:
            return self._take(msg.client, msg)
        msg.waited["client"] = True
        return None

    def timeout_wait(self, client_pid, mid):
        """超时放弃: 清等待 + 打弃答标记 (迟到回复销毁, 不入队)。"""
        msg = self._owned_message(mid, client_pid)
        msg.waited["client"] = False
        msg.answer_discarded = True

    def cancel(self, caller_pid, mid):
        msg = self._owned_message(mid, caller_pid)   # 归属校验
        self._destroy_message(msg)   # 附带物统一回收
        return True

    # ---------- disconnect / close 分档 ----------
    def disconnect(self, port_pid):
        """逻辑断开 != 引用释放。等待者 failed / 已入队保留排空 /
        既未入队又无人等 destroy / final PORT_CLOSED 通知。"""
        port = self._port(port_pid)
        if port.kind == "connection":
            return "noop"           # 对 connection 口 disconnect 空操作
        client = port if port.kind == "client" else port.peer
        server = port if port.kind == "server" else port.peer
        if client is not None:
            client.disconnected = True
        if server is not None:
            server.disconnected = True
            # phase2: disconnect 自动还原模拟 + 上下文转空闲待回收
            self.release_security_context(server.pid)
        if client is None:
            return "done"
        # per-client 索引扫描, 非全表
        for mid in list(self._by_client.get(client.pid, ())):
            msg = self.messages.get(mid)
            if msg is None or msg.kind != "request":
                continue
            if msg.queued_on is not None:
                continue            # 已入队保留供对端排空
            if msg.waited["client"] or msg.waited["server"]:
                if not msg.arrived:
                    msg.failed = True
                    msg.waited = {"client": False, "server": False}
            elif not msg.arrived:
                self._destroy_message(msg)
        # final PORT_CLOSED: client 侧仅 accepted>0, server 侧恒发
        notify = None
        if port.kind == "server" or client.accepted > 0:
            notify = self._new_message(client)
            notify.kind = "port_closed"
            notify.final = True
            notify.server = server
            target_queue = client if port.kind == "server" \
                else client.connection
            if target_queue is not None:
                target_queue.queue.append(notify)
                notify.queued_on = target_queue
                target_queue.arrivals += 1
        return "done"

    def close_listener(self, connection_pid):
        """关闭 connection 口: 显式半开。排空其队列 (等连接回复者
        failed), 已建立会话不 disconnect, 在途回复仍可直达,
        新请求明确 EPIPE。"""
        conn = self._port(connection_pid)
        if conn.kind != "connection":
            _err(_errno.EINVAL, "not a connection port")
        conn.listener_closed = True
        for msg in list(conn.queue):
            self._dequeue(msg)
            if msg.kind == "connect":
                msg.client.accepted = -1
                msg.client.disconnected = True
                self._destroy_message(msg)
            elif msg.waited["client"]:
                msg.failed = True
                msg.waited["client"] = False
            else:
                self._destroy_message(msg)
        return "half_open"

    def close_port(self, port_pid):
        """引用释放: refs 归零级联。permanent 口须先显式注销常驻。"""
        port = self._port(port_pid)
        if port.permanent:
            _err(_errno.EBUSY, "permanent port: unregister first")
        if port.kind in ("client", "server"):
            self.disconnect(port_pid)
            # 打破 peer 互持环的一边: 本端释放对 peer 的持有
            # (peer 对本端的持有待 peer 关闭时释放, 两端先后关安全)
            peer = port.peer
            if peer is not None:
                port.peer = None
                if peer.peer is port:
                    peer.peer = None
                self._unref(peer)   # 本端对 peer 的持有
                self._unref(port)   # peer 对本端的持有 (gone 打破环)
        elif port.kind == "connection":
            self.close_listener(port_pid)
        if port_pid in self.ports:
            self._unref(port)
        return True

    def unregister_permanent(self, port_pid):
        port = self._port(port_pid)
        port.permanent = False
        self.permanent_ports.pop(port_pid, None)

    # ---------- arena cell: holders + in_flight 租约 ----------
    def create_cell(self, name=None, permanent_reason=None):
        cid = self._next_cell
        self._next_cell += 1
        self._generation += 1
        cell = _Cell(cid, self._generation, name)
        self.cells[cid] = cell
        if permanent_reason is not None:
            cell.permanent = True
            self.permanent_cells[cid] = permanent_reason
        return cid

    def _cell(self, cid, generation=None):
        cell = self.cells.get(cid)
        if cell is None or cell.destroyed:
            _err(_errno.ENOENT, "no such cell")
        if generation is not None and generation != cell.generation:
            self.stats["foreign_rejected"] += 1
            _err(_errno.EPERM, "stale generation")
        return cell

    def cell_info(self, cid):
        c = self._cell(cid)
        return {"holders": c.holders, "in_flight": c.in_flight,
                "permanent": c.permanent, "generation": c.generation,
                "leases": len(c.leases)}

    def acquire_holder(self, cid, slot, generation=None):
        if not 0 <= slot < 64:
            _err(_errno.EINVAL, "slot out of range")
        c = self._cell(cid, generation)
        c.holders |= (1 << slot)

    def release_holder(self, cid, slot):
        c = self._cell(cid)
        c.holders &= ~(1 << slot)
        self._maybe_drop_cell(c)

    def encode_cell(self, cid, lease_ticks=100):
        """在途引用 +1 带租约 token; 发送失败须 rollback_encode。"""
        c = self._cell(cid)
        token = self._next_lease
        self._next_lease += 1
        c.in_flight += 1
        c.leases[token] = self.tick + lease_ticks
        return token

    def decode_cell(self, cid, token, slot, generation=None):
        """先建 holders 再减 in_flight, 不出现双零窗口; 代际校验。"""
        c = self._cell(cid, generation)
        if token not in c.leases:
            _err(_errno.EINVAL, "unknown lease token")
        self.acquire_holder(cid, slot, generation)
        del c.leases[token]
        c.in_flight -= 1

    def rollback_encode(self, cid, token):
        """发送失败/对端死亡: 显式回滚 in_flight 并尝试 drop。"""
        c = self._cell(cid)
        if token not in c.leases:
            _err(_errno.EINVAL, "unknown lease token")
        del c.leases[token]
        c.in_flight -= 1
        self.stats["encode_rolled_back"] += 1
        self._maybe_drop_cell(c)

    def advance_tick(self, ticks=1):
        """推进逻辑时钟; 租约到期回收 in_flight (防 encode 后对端
        死亡泄漏), 回收后尝试 drop。"""
        self.tick += ticks
        reclaimed = 0
        for c in list(self.cells.values()):
            expired = [t for t, exp in c.leases.items() if exp <= self.tick]
            for t in expired:
                del c.leases[t]
                c.in_flight -= 1
                reclaimed += 1
            if expired:
                self._maybe_drop_cell(c)
        self.stats["lease_reclaimed"] += reclaimed
        return reclaimed

    def _maybe_drop_cell(self, c):
        if c.holders == 0 and c.in_flight == 0 and not c.permanent \
                and not c.destroyed:
            c.destroyed = True
            self.cells.pop(c.cid, None)
            self.permanent_cells.pop(c.cid, None)
            return True
        return False

    def drop_cell(self, cid):
        c = self._cell(cid)
        if c.permanent:
            _err(_errno.EBUSY, "permanent cell: unregister first")
        return self._maybe_drop_cell(c)

    def unregister_permanent_cell(self, cid):
        c = self._cell(cid)
        c.permanent = False
        self.permanent_cells.pop(cid, None)
        return self._maybe_drop_cell(c)

    # ---------- session slot 全表 (phase3, win32k 式) ----------
    def create_session(self, owner_sid, station="WinSta0",
                       desktop="Default"):
        """最低空槽分配; 槽复用代际递增, 旧 (slot,gen) 引用失效。
        表满响亮 ENOSPC 不静默挤掉既有会话。"""
        for slot in range(self.session_slot_cap):
            if slot not in self.session_slots:
                gen = self._session_generations.get(slot, 0) + 1
                self._session_generations[slot] = gen
                self.session_slots[slot] = {
                    "generation": gen, "owner_sid": owner_sid,
                    "station": station, "desktop": desktop,
                    "state": "active", "refs": 0, "ports": set(),
                    "input_queue": [], "input_injectors": set(),
                    "input_seq": 0, "damage": {}, "geometry": {},
                    "opacity": {}, "present_cadence": 0,
                    "present_adaptive": None,
                    "deferred_since_frame": 0,
                    "input_quotas": {}, "input_rate": {},
                    "frame_seq": 0, "last_present_tick": None,
                    "frame_ledger": [],
                    "layers": {},
                    "desktops": {desktop: {"windows": [],
                                           "focus": None}}}
                return slot, gen
        self.stats["session_rejected"] += 1
        _err(_errno.ENOSPC, "session slot table full")

    def _session(self, slot, generation=None):
        s = self.session_slots.get(slot)
        if s is None:
            _err(_errno.ENOENT, "no such session slot")
        if generation is not None and generation != s["generation"]:
            self.stats["foreign_rejected"] += 1
            _err(_errno.EPERM, "stale session generation")
        return s

    def session_info(self, slot, generation=None):
        s = self._session(slot, generation)
        cur = s["desktops"].get(s["desktop"], {})
        live = [sid for sid, sp in sorted(self.spawns.items())
                if sp.get("session") == [slot, s["generation"]]
                and sp["state"] in ("pending", "running")]
        return {"slot": slot, "generation": s["generation"],
                "owner_sid": s["owner_sid"], "station": s["station"],
                "desktop": s["desktop"], "state": s["state"],
                "refs": s["refs"], "ports": sorted(s["ports"]),
                "desktops": sorted(s["desktops"]),
                "focus": cur.get("focus"),
                "live_spawns": live,
                "orphan_spawns": [sid for sid in live
                                  if self.spawns[sid].get("orphaned")],
                "frame_seq": s.get("frame_seq", 0),
                "damaged_windows": sorted(
                    w for w, r in (s.get("damage") or {}).items() if r)}

    def session_table_stats(self):
        by_state = {}
        for s in self.session_slots.values():
            by_state[s["state"]] = by_state.get(s["state"], 0) + 1
        return {"cap": self.session_slot_cap,
                "used": len(self.session_slots),
                "free": self.session_slot_cap - len(self.session_slots),
                "by_state": by_state}

    def lock_session(self, slot, generation):
        s = self._session(slot, generation)
        if s["state"] != "active":
            _err(_errno.EINVAL, "only active session can lock")
        s["state"] = "locked"
        self._sync_layers(s)
        return s["state"]

    def unlock_session(self, slot, generation, owner_sid):
        s = self._session(slot, generation)
        if owner_sid != s["owner_sid"]:
            self.stats["foreign_rejected"] += 1
            _err(_errno.EPERM, "unlock by non-owner")
        if s["state"] != "locked":
            _err(_errno.EINVAL, "session not locked")
        s["state"] = "active"
        self._sync_layers(s)
        return s["state"]

    def disconnect_session(self, slot, generation, tier="retain"):
        """断开保留槽可重连, 不释放槽。联动分档 (phase4):
        retain 绑定口不动 (phase3 口径); drain 绑定口逐一
        disconnect (已入队保留排空/等待者 failed, 同口分档)
        但保留绑定登记; close 绑定口逐一 close_port 真关并
        解绑。未知档响亮拒, 不静默按 retain。"""
        if tier not in ("retain", "drain", "close"):
            _err(_errno.EINVAL, "disconnect tier retain|drain|close")
        s = self._session(slot, generation)
        if s["state"] == "disconnected":
            _err(_errno.EINVAL, "already disconnected")
        s["state"] = "disconnected"
        if tier == "drain":
            self.stats["disconnect_drain"] += 1
            for pid in sorted(s["ports"]):
                p = self.ports.get(pid)
                if p is not None and not p.disconnected:
                    self.disconnect(pid)
        elif tier == "close":
            self.stats["disconnect_close"] += 1
            for pid in sorted(s["ports"]):
                self._port_session.pop(pid, None)
                if pid in self.ports:
                    self.close_port(pid)
            s["ports"] = set()
        self._sync_layers(s)
        return s["state"]

    def reconnect_session(self, slot, generation, owner_sid):
        s = self._session(slot, generation)
        if owner_sid != s["owner_sid"]:
            self.stats["foreign_rejected"] += 1
            _err(_errno.EPERM, "reconnect by non-owner")
        if s["state"] != "disconnected":
            _err(_errno.EINVAL, "session not disconnected")
        s["state"] = "active"
        self._sync_layers(s)
        return s["state"]

    def bind_port_session(self, port_pid, slot, generation):
        s = self._session(slot, generation)
        if s["state"] == "disconnected":
            _err(_errno.EPIPE, "bind to disconnected session")
        port = self._port(port_pid)  # 不存在响亮 ENOENT
        # 命名空间隔离: 带命名空间的口只许绑同 session 槽+代际,
        # 全局口 (namespace=None) 维持 phase3/4 口径可绑。
        if port.namespace is not None and port.namespace != \
                self.session_namespace(slot, generation):
            entry = self._share_entry(
                port, self.session_namespace(slot, generation))
            if entry is None or entry.get("readonly"):
                # 只读共享 (phase7) 可 lookup/connect 不可 bind
                self.stats["namespace_rejected"] += 1
                _err(_errno.EPERM, "port namespace mismatch")
        old = self._port_session.get(port_pid)
        if old is not None and old != (slot, generation):
            prev = self.session_slots.get(old[0])
            if prev is not None and prev["generation"] == old[1]:
                prev["ports"].discard(port_pid)
        self._port_session[port_pid] = (slot, generation)
        s["ports"].add(port_pid)

    def logoff_session(self, slot, generation, orphan_policy="block",
                       rebind_to=None):
        """注销真释放槽: 绑定口逐一 disconnect, 代际留档防旧引用
        命中复用槽。有 spawn 引用 (refs>0) 缺省响亮 EBUSY 不
        强拆。phase6 孤儿联动: orphan_policy=kill 整杀存活
        孤儿后注销、detach 孤儿脱离 session 保留存活后注销;
        有非孤儿存活引用时两档均 EBUSY 且不部分执行。
        phase9 detach-group: 整组 detach, 本 session 孤儿所属
        进程组若有他 session 非孤儿存活成员则整组 EBUSY
        不部分执行 (已 detached 孤儿成员不阻断); 成功后
        组保留可整组迁移。phase10 rebind_to=(slot,gen):
        detach/detach-group 后孤儿自动再绑定目标 session
        (组保留), 目标预检在任何 detach 前, 坏目标不部分
        执行; 与 block/kill 同给响亮 EINVAL。"""
        if orphan_policy not in ("block", "kill", "detach",
                                 "detach-group"):
            _err(_errno.EINVAL,
                 "orphan_policy block|kill|detach|detach-group")
        if rebind_to is not None and orphan_policy not in (
                "detach", "detach-group"):
            _err(_errno.EINVAL,
                 "rebind_to requires detach/detach-group")
        s = self._session(slot, generation)
        target = None
        if rebind_to is not None:
            if not isinstance(rebind_to, (list, tuple)) \
                    or len(rebind_to) != 2 \
                    or tuple(rebind_to) == (slot, generation):
                _err(_errno.EINVAL, "bad rebind_to target")
            target = self._session(rebind_to[0], rebind_to[1])
            if target["state"] == "disconnected":
                _err(_errno.EPIPE,
                     "rebind into disconnected session")
        if s["refs"] > 0:
            live = [sid for sid, sp in sorted(self.spawns.items())
                    if sp.get("session") == [slot, generation]
                    and sp["state"] in ("pending", "running")]
            orphans = [sid for sid in live
                       if self.spawns[sid].get("orphaned")]
            if orphan_policy == "block" or len(orphans) != len(live) \
                    or not live:
                _err(_errno.EBUSY, "session has live spawn refs")
            if orphan_policy == "detach-group":
                # 整组预检: 组内他 session 非孤儿存活成员阻断,
                # 预检在任何 detach 前, 不部分执行
                groups = {self.spawns[sid].get("process_group")
                          for sid in orphans}
                groups.discard(None)
                for sp in self.spawns.values():
                    if sp.get("process_group") in groups \
                            and sp["state"] in ("pending", "running") \
                            and not (sp.get("orphaned")
                                     and (sp.get("session") is None
                                          or sp.get("session")
                                          == [slot, generation])):
                        _err(_errno.EBUSY,
                             "process group has live non-orphan "
                             "member in another session")
            if orphan_policy == "kill":
                for sid in orphans:
                    sp = self.spawns[sid]
                    self._finish_spawn(
                        sp, "failed" if sp["state"] == "pending"
                        else "exited", -9)
                    self.stats["orphan_logoff_killed"] += 1
            else:  # detach: 孤儿脱离 session, refs 归还, 本体存活
                for sid in orphans:
                    self.spawns[sid]["session"] = None
                    if s["refs"] > 0:
                        s["refs"] -= 1
                    self.stats["orphan_logoff_detached"] += 1
                    if orphan_policy == "detach-group":
                        self.stats["orphan_group_detached"] += 1
                if target is not None:
                    # 自动再绑定 (phase10): 组保留, refs 真转移
                    for sid in orphans:
                        self.spawns[sid]["session"] = \
                            [rebind_to[0], rebind_to[1]]
                        self.spawns[sid]["orphaned"] = False
                        target["refs"] += 1
                        self.stats["orphan_rebound"] += 1
                        self.stats["orphan_group_auto_rebound"] += 1
            if s["refs"] > 0:
                _err(_errno.EBUSY, "session has live spawn refs")
        for pid in sorted(s["ports"]):
            self._port_session.pop(pid, None)
            p = self.ports.get(pid)
            if p is not None and not p.disconnected:
                self.disconnect(pid)
        del self.session_slots[slot]
        return True

    # ---------- BootSpec 自有形 + spawn 租约 (phase3) ----------
    _BOOT_MAGIC = b"UKBS"
    _BOOT_VERSION = 1
    _FD_ROLES = {0: "stdin", 1: "stdout", 2: "stderr", 3: "control"}

    def build_boot_spec(self, argv, env=None, fd_slots=None,
                        session=None, cwd="/", flags=0):
        """固定 fd 槽握手帧: 0/1/2/3 必须 stdin/stdout/stderr/
        control, extra 槽 >=4 角色 extra/alpc。帧=magic+version+
        generation+len+crc32+canonical JSON。校验全响亮 EINVAL。"""
        env = env or {}
        if fd_slots is None:
            fd_slots = [(0, "stdin"), (1, "stdout"), (2, "stderr"),
                        (3, "control")]
        if not isinstance(argv, (list, tuple)) or not argv \
                or len(argv) > 256 \
                or any(not isinstance(x, str) or len(x) > 4096
                       for x in argv):
            _err(_errno.EINVAL, "bad argv")
        if not isinstance(env, dict) or len(env) > 256 or any(
                not isinstance(k, str) or not k or "=" in k
                or not isinstance(v, str) or len(k) + len(v) > 4096
                for k, v in env.items()):
            _err(_errno.EINVAL, "bad env")
        pairs = list(fd_slots.items()) if isinstance(fd_slots, dict) \
            else list(fd_slots)
        seen, norm = set(), []
        for slot, role in pairs:
            if not isinstance(slot, int) or not 0 <= slot < 64 \
                    or slot in seen:
                _err(_errno.EINVAL, "bad/duplicate fd slot")
            seen.add(slot)
            want = self._FD_ROLES.get(slot)
            if want is not None and role != want:
                _err(_errno.EINVAL, "fixed fd slot role mismatch")
            if want is None and role not in ("extra", "alpc"):
                _err(_errno.EINVAL, "bad extra fd role")
            norm.append([slot, role])
        if seen & {0, 1, 2, 3} != {0, 1, 2, 3}:
            _err(_errno.EINVAL, "fixed fd slots 0..3 required")
        if session is not None:
            slot, gen = session
            self._session(slot, gen)  # 旧代际/不存在响亮拒
            session = [slot, gen]
        self._generation += 1
        payload = _json.dumps(
            {"argv": list(argv), "env": env, "fd_slots": sorted(norm),
             "session": session, "cwd": cwd, "flags": flags},
            sort_keys=True, separators=(",", ":")).encode()
        head = _struct.pack(">4sHHII", self._BOOT_MAGIC,
                            self._BOOT_VERSION, 0, self._generation,
                            len(payload))
        crc = _zlib.crc32(head + payload) & 0xFFFFFFFF
        return head + _struct.pack(">I", crc) + payload

    def parse_boot_spec(self, data):
        if not isinstance(data, (bytes, bytearray)) \
                or len(data) < 20:
            _err(_errno.EINVAL, "boot spec truncated")
        magic, version, _res, gen, plen = _struct.unpack(
            ">4sHHII", bytes(data[:16]))
        if magic != self._BOOT_MAGIC:
            _err(_errno.EINVAL, "boot spec bad magic")
        if version != self._BOOT_VERSION:
            _err(_errno.EINVAL, "boot spec unsupported version")
        if len(data) != 20 + plen:
            _err(_errno.EINVAL, "boot spec length mismatch")
        crc, = _struct.unpack(">I", bytes(data[16:20]))
        if crc != _zlib.crc32(bytes(data[:16]) + bytes(data[20:])) \
                & 0xFFFFFFFF:
            _err(_errno.EINVAL, "boot spec crc mismatch")
        try:
            spec = _json.loads(bytes(data[20:]).decode())
        except Exception:
            _err(_errno.EINVAL, "boot spec payload not json")
        # 复用 build 校验面: 重建比对字段 (不信任帧内自述)
        self.build_boot_spec(spec.get("argv"), spec.get("env"),
                             [tuple(x) for x in spec.get("fd_slots", [])],
                             session=tuple(spec["session"])
                             if spec.get("session") else None,
                             cwd=spec.get("cwd", "/"),
                             flags=spec.get("flags", 0))
        spec["generation"] = gen
        spec["version"] = version
        return spec

    def begin_spawn(self, spec_bytes, cell_id=None, lease_ticks=100,
                    fd_handles=None, parent_spawn=None,
                    process_group=None):
        """pending spawn: session 须非 disconnected, 并发上限,
        cell 先 encode 记 in_flight 租约 (ack 才 decode)。
        fd_handles={fd槽: 源句柄} 真传递面 (phase4): 槽须在
        BootSpec fd_slots 内、源句柄须开, 逐槽 dup 新句柄入
        子表 (源不动); fail/超时/exit 统一关子 dup 回收。"""
        spec = self.parse_boot_spec(spec_bytes)
        pending = sum(1 for s in self.spawns.values()
                      if s["state"] == "pending")
        if pending >= self.spawn_cap:
            self.stats["spawn_rejected"] += 1
            _err(_errno.ENOSPC, "spawn concurrency cap")
        sess = None
        if spec.get("session"):
            sess = self._session(spec["session"][0],
                                 spec["session"][1])
            if sess["state"] == "disconnected":
                self.stats["spawn_rejected"] += 1
                _err(_errno.EPIPE, "spawn into disconnected session")
        # 进程组/父子 (phase5): 父须存活 (pending/running),
        # 跨 session 父子响亮拒; 组缺省继承父组, 无父自成组。
        parent = None
        if parent_spawn is not None:
            parent = self._spawn(parent_spawn)
            if parent["state"] not in ("pending", "running"):
                self.stats["spawn_rejected"] += 1
                _err(_errno.EINVAL, "parent spawn not live")
            if parent.get("session") and spec.get("session") \
                    and list(parent["session"]) != list(spec["session"]):
                self.stats["spawn_rejected"] += 1
                _err(_errno.EPERM, "parent in other session")
        if process_group is not None and (
                not isinstance(process_group, int)
                or process_group <= 0):
            _err(_errno.EINVAL, "bad process group")
        fd_handles = fd_handles or {}
        spec_slots = {x[0] for x in spec["fd_slots"]}
        for fslot, hid in fd_handles.items():
            if fslot not in spec_slots:
                self.stats["spawn_rejected"] += 1
                _err(_errno.EINVAL, "fd slot not in boot spec")
            if not self.handle_open(hid):
                self.stats["spawn_rejected"] += 1
                _err(_errno.EBADF, "fd source handle not open")
        holder_slot = None
        lease = None
        if cell_id is not None:
            free = [i for i in range(64)
                    if i not in self._spawn_holder_slots]
            if not free:
                self.stats["spawn_rejected"] += 1
                _err(_errno.ENOSPC, "no cell holder slot")
            holder_slot = free[0]
            lease = self.encode_cell(cell_id, lease_ticks)
            self._spawn_holder_slots.add(holder_slot)
        sid = self._next_spawn
        self._next_spawn += 1
        if sess is not None:
            sess["refs"] += 1
        fd_table = {fslot: self.create_handle("spawn-fd")
                    for fslot in sorted(fd_handles)}
        self.spawns[sid] = {
            "generation": spec["generation"], "state": "pending",
            "argv": spec["argv"], "session": spec.get("session"),
            "cell_id": cell_id, "lease": lease,
            "holder_slot": holder_slot, "fd_table": fd_table,
            "parent": parent_spawn, "orphaned": False,
            "process_group": process_group if process_group is not None
            else (parent["process_group"] if parent is not None
                  else sid),
            "deadline": self.tick + lease_ticks, "exit_code": None}
        return sid

    def _spawn(self, sid, generation=None):
        s = self.spawns.get(sid)
        if s is None:
            _err(_errno.ENOENT, "no such spawn")
        if generation is not None and generation != s["generation"]:
            self.stats["foreign_rejected"] += 1
            _err(_errno.EPERM, "stale spawn generation")
        return s

    def spawn_info(self, sid):
        s = self._spawn(sid)
        out = {k: s[k] for k in ("generation", "state", "argv",
                                 "session", "cell_id", "exit_code")}
        out["parent"] = s.get("parent")
        out["orphaned"] = bool(s.get("orphaned"))
        out["process_group"] = s.get("process_group")
        out["fd_table"] = dict(s.get("fd_table") or {})
        return out

    def _finish_spawn(self, s, state, exit_code=None):
        """pending/running 收尾单源: 未 ack 回滚租约, 已 ack 释放
        holder, session refs 递减, holder 位归还。"""
        if s["cell_id"] is not None and s["lease"] is not None:
            if s["state"] == "pending":
                self.rollback_encode(s["cell_id"], s["lease"])
            else:
                self.release_holder(s["cell_id"], s["holder_slot"])
            s["lease"] = None
        if s["holder_slot"] is not None:
            self._spawn_holder_slots.discard(s["holder_slot"])
            s["holder_slot"] = None
        # fd 子 dup 统一回收 (fail/超时/exit 同一入口), 源句柄不动
        for hid in (s.get("fd_table") or {}).values():
            if self.handle_open(hid):
                self._close_handle(hid)
                self.stats["fd_reclaimed"] += 1
        s["fd_table"] = {}
        if s["session"]:
            sess = self.session_slots.get(s["session"][0])
            if sess is not None \
                    and sess["generation"] == s["session"][1] \
                    and sess["refs"] > 0:
                sess["refs"] -= 1
        s["state"] = state
        s["exit_code"] = exit_code
        # 孤儿重定亲 (phase5): 存活子进程父指针清零标 orphaned,
        # 进程组保留 (组长退出组不散), 终端子不改账。
        my_sid = next((k for k, v in self.spawns.items() if v is s),
                      None)
        if my_sid is not None:
            for child in self.spawns.values():
                if child.get("parent") == my_sid and child["state"] \
                        in ("pending", "running"):
                    child["parent"] = None
                    child["orphaned"] = True
                    self.stats["orphans_reparented"] += 1

    def process_group_info(self, process_group):
        members = [sid for sid, s in sorted(self.spawns.items())
                   if s.get("process_group") == process_group]
        if not members:
            _err(_errno.ENOENT, "no such process group")
        return {"process_group": process_group, "members": members,
                "live": [sid for sid in members
                         if self.spawns[sid]["state"]
                         in ("pending", "running")],
                "orphans": [sid for sid in members
                            if self.spawns[sid].get("orphaned")]}

    def kill_process_group(self, process_group, exit_code=-9):
        """整组终止: pending->failed、running->exited 同一
        _finish_spawn 入口收尾 (fd/cell/session refs 全回收),
        终端成员不动; 未知组 ENOENT。"""
        info = self.process_group_info(process_group)
        killed = []
        for sid in info["live"]:
            s = self.spawns[sid]
            self._finish_spawn(
                s, "failed" if s["state"] == "pending" else "exited",
                exit_code)
            killed.append(sid)
        self.stats["group_killed"] += len(killed)
        return killed

    def reap_orphans(self):
        """只清终端孤儿记录, 存活孤儿与非孤儿终端不动。"""
        dead = [sid for sid, s in self.spawns.items()
                if s.get("orphaned")
                and s["state"] in ("failed", "timeout", "exited")]
        for sid in dead:
            del self.spawns[sid]
        return len(dead)

    def rebind_orphan_spawn(self, sid, slot, generation,
                            process_group=None, migrate_group=False):
        """detach 孤儿再绑定新 session (phase7): 须存活孤儿且
        已脱离原 session (session=None); 新 session 须非
        disconnected, refs 真增, 绑定后不再是孤儿, 退出时
        只扣新 session refs。未 detach/非孤儿/终端响亮拒。
        phase8 进程组迁移: process_group 给定则孤儿迁入该组
        (可加入既有组或自成新组); migrate_group=True 时同组
        其余存活 detached 孤儿同迁 (非孤儿/未 detach 成员
        不动, 不部分绑 session 只迁组), 迁移数入账。"""
        sp = self._spawn(sid)
        if sp["state"] not in ("pending", "running"):
            _err(_errno.EINVAL, "spawn not live")
        if not sp.get("orphaned") or sp.get("session") is not None:
            _err(_errno.EINVAL, "spawn is not a detached orphan")
        if process_group is not None and (
                not isinstance(process_group, int)
                or isinstance(process_group, bool)
                or process_group <= 0):
            _err(_errno.EINVAL, "bad process group")
        sess = self._session(slot, generation)
        if sess["state"] == "disconnected":
            _err(_errno.EPIPE, "rebind into disconnected session")
        old_group = sp.get("process_group")
        sp["session"] = [slot, generation]
        sp["orphaned"] = False
        sess["refs"] += 1
        self.stats["orphan_rebound"] += 1
        if process_group is not None \
                and process_group != old_group:
            moved = [sp]
            if migrate_group:
                moved += [x for x in self.spawns.values()
                          if x is not sp
                          and x.get("process_group") == old_group
                          and x["state"] in ("pending", "running")
                          and x.get("orphaned")
                          and x.get("session") is None]
            for x in moved:
                x["process_group"] = process_group
            self.stats["orphan_group_migrated"] += len(moved)
        return self.spawn_info(sid)

    def rebind_detached_group(self, process_group, slot, generation,
                              new_process_group=None):
        """整组 detach 后再绑定 (phase10): 组内全部存活
        detached 孤儿同绑新 session (refs 真增, 不再孤儿),
        可同迁新组; 组内有存活非 detached 成员整组 EBUSY
        不部分绑定, 终端成员不阻断; 未知组 ENOENT, 无可绑
        孤儿 EINVAL, 目标断开 EPIPE。回绑定 sid 表。"""
        if new_process_group is not None and (
                not isinstance(new_process_group, int)
                or isinstance(new_process_group, bool)
                or new_process_group <= 0):
            _err(_errno.EINVAL, "bad process group")
        members = [sid for sid, sp in sorted(self.spawns.items())
                   if sp.get("process_group") == process_group]
        if not members:
            _err(_errno.ENOENT, "no such process group")
        sess = self._session(slot, generation)
        if sess["state"] == "disconnected":
            _err(_errno.EPIPE, "rebind into disconnected session")
        live = [sid for sid in members
                if self.spawns[sid]["state"]
                in ("pending", "running")]
        detached = [sid for sid in live
                    if self.spawns[sid].get("orphaned")
                    and self.spawns[sid].get("session") is None]
        if len(detached) != len(live):
            _err(_errno.EBUSY,
                 "process group has live non-detached member")
        if not detached:
            _err(_errno.EINVAL, "no detached orphan in group")
        for sid in detached:
            sp = self.spawns[sid]
            sp["session"] = [slot, generation]
            sp["orphaned"] = False
            if new_process_group is not None:
                sp["process_group"] = new_process_group
            sess["refs"] += 1
            self.stats["orphan_rebound"] += 1
            self.stats["orphan_group_rebound"] += 1
        if new_process_group is not None \
                and new_process_group != process_group:
            self.stats["orphan_group_migrated"] += len(detached)
        return detached

    def ack_spawn(self, sid, generation):
        """子进程握手 ack: decode cell (holders 先建再减
        in_flight), pending->running。重复 ack 响亮拒。"""
        s = self._spawn(sid, generation)
        if s["state"] != "pending":
            _err(_errno.EINVAL, "spawn not pending")
        if s["cell_id"] is not None:
            self.decode_cell(s["cell_id"], s["lease"],
                             s["holder_slot"])
        s["state"] = "running"
        return s["state"]

    def fail_spawn(self, sid, generation):
        s = self._spawn(sid, generation)
        if s["state"] != "pending":
            _err(_errno.EINVAL, "spawn not pending")
        self._finish_spawn(s, "failed")
        self.stats["spawn_failed"] += 1
        return s["state"]

    def exit_spawn(self, sid, generation, exit_code=0):
        s = self._spawn(sid, generation)
        if s["state"] != "running":
            _err(_errno.EINVAL, "spawn not running")
        self._finish_spawn(s, "exited", exit_code)
        return s["state"]

    def expire_spawns(self):
        """pending 超 deadline: 回滚租约标 timeout (advance_tick
        后调用; cell 租约同 tick 到期先回收时不重复回滚)。"""
        n = 0
        for s in list(self.spawns.values()):
            if s["state"] == "pending" and s["deadline"] <= self.tick:
                if s["cell_id"] is not None and s["lease"] is not None:
                    cell = self.cells.get(s["cell_id"])
                    if cell is None or s["lease"] not in cell.leases:
                        s["lease"] = None  # 已被 advance_tick 回收
                self._finish_spawn(s, "timeout")
                self.stats["spawn_timed_out"] += 1
                n += 1
        return n

    # ---------- desktop 切换/焦点/输入路由 (phase4) ----------
    # ---------- 合成器 layer 联动 + 输入队列 (phase5) ----------
    _DESKTOP_CAP = 16
    _WINDOW_CAP = 128
    _INPUT_QUEUE_CAP = 64

    def _sync_layers(self, s):
        """合成器 layer 可见性单源重算: active 只当前 desktop
        窗可见, locked 只锁定面可见, disconnected 全隐。
        可见性翻转计数登记, 不冒充真合成器 damage/present。"""
        layers, z = {}, 0
        for name, d in s["desktops"].items():
            for w in d["windows"]:
                layers[w] = {
                    "window": w, "desktop": name, "z": z,
                    "visible": s["state"] == "active"
                    and name == s["desktop"],
                    "focus": d["focus"] == w}
                z += 1
        if s["state"] == "locked":
            layers["__lock__"] = {"window": None, "desktop": "lock",
                                  "z": z, "visible": True,
                                  "focus": True}
        old = s.get("layers") or {}
        self.stats["layer_visibility_changes"] += sum(
            1 for k in set(old) | set(layers)
            if (old.get(k) or {}).get("visible")
            != (layers.get(k) or {}).get("visible"))
        s["layers"] = layers
        return layers

    def compositor_layers(self, slot, generation, visible_only=False):
        s = self._session(slot, generation)
        layers = [dict(x) for x in sorted(
            self._sync_layers(s).values(), key=lambda x: x["z"])]
        return [x for x in layers if x["visible"]] \
            if visible_only else layers

    # ---------- layer damage / present 账本 (phase6) ----------
    _DAMAGE_RECT_CAP = 16
    _FRAME_LEDGER_CAP = 64

    @staticmethod
    def _rects_touch(a, b):
        return not (a[0] + a[2] < b[0] or b[0] + b[2] < a[0]
                    or a[1] + a[3] < b[1] or b[1] + b[3] < a[1])

    @staticmethod
    def _rect_union(a, b):
        x = min(a[0], b[0])
        y = min(a[1], b[1])
        return [x, y, max(a[0] + a[2], b[0] + b[2]) - x,
                max(a[1] + a[3], b[1] + b[3]) - y]

    def _add_damage_rect(self, s, window, rect):
        """损伤矩形合并单源 (phase9 抽出供透传复用): 重叠/
        相邻合并, 超上限退化包围盒不丢损伤。"""
        rects = s.setdefault("damage", {}).setdefault(window, [])
        new = [int(v) for v in rect]
        merged = True
        while merged:
            merged = False
            for old in list(rects):
                if self._rects_touch(old, new):
                    rects.remove(old)
                    new = self._rect_union(old, new)
                    self.stats["damage_merged"] += 1
                    merged = True
        rects.append(new)
        if len(rects) > self._DAMAGE_RECT_CAP:
            box = rects[0]
            for r in rects[1:]:
                box = self._rect_union(box, r)
            rects[:] = [box]
            self.stats["damage_merged"] += 1
        return rects

    @staticmethod
    def _rect_intersect(a, b):
        x0, y0 = max(a[0], b[0]), max(a[1], b[1])
        x1 = min(a[0] + a[2], b[0] + b[2])
        y1 = min(a[1] + a[3], b[1] + b[3])
        if x0 >= x1 or y0 >= y1:
            return None
        return [x0, y0, x1 - x0, y1 - y0]

    def damage_window(self, slot, generation, window, rect):
        """登记窗损伤矩形 [x,y,w,h]: 重叠/相邻合并, 超上限
        退化包围盒不丢损伤; 隐藏窗损伤保留待切入呈现。
        phase9 半透明透传合并: 同 desktop 上层半透明窗覆盖
        区同步登记损伤待重合成 (与既有损伤合并去重), 不透明
        中间层覆盖区隔断透传, 全透明不透传。"""
        s = self._session(slot, generation)
        desktop = next((d for d in s["desktops"].values()
                        if window in d["windows"]), None)
        if desktop is None:
            _err(_errno.ENOENT, "no such window")
        if not isinstance(rect, (list, tuple)) or len(rect) != 4 \
                or any(not isinstance(v, int)
                       or isinstance(v, bool) for v in rect) \
                or rect[0] < 0 or rect[1] < 0 \
                or rect[2] <= 0 or rect[3] <= 0:
            _err(_errno.EINVAL, "bad damage rect")
        rects = self._add_damage_rect(s, window, rect)
        self.stats["damage_rects"] += 1
        # 半透明透传 (phase9): 自下而上扫同 desktop 上层窗,
        # 不透明层从透传区扣除, 半透明层交集登记损伤
        geometry = s.get("geometry") or {}
        opacity = s.get("opacity") or {}
        windows = desktop["windows"]
        through = [[int(v) for v in rect]]
        for upper in windows[windows.index(window) + 1:]:
            if upper not in geometry or not through:
                continue
            op = opacity.get(upper, 255)
            if op == 255:
                through = [piece for r in through
                           for piece in self._rect_subtract(
                               r, geometry[upper])]
            elif 0 < op < 255:
                for r in through:
                    hit = self._rect_intersect(r, geometry[upper])
                    if hit is not None:
                        self._add_damage_rect(s, upper, hit)
                        self.stats[
                            "damage_translucent_passthrough"] += 1
        # 节拍合并账 (phase8): 节拍窗内新损伤并入待呈现帧
        cadence = s.get("present_cadence", 0)
        last = s.get("last_present_tick")
        if cadence > 0 and last is not None \
                and self.tick - last < cadence:
            self.stats["damage_cadence_merged"] += 1
        return [list(r) for r in rects]

    def set_window_geometry(self, slot, generation, window, rect):
        """窗几何登记 (phase7 遮挡裁剪/全帧损伤依据); 无几何
        窗不遮挡下层、也不被裁剪, 不虚构尺寸。"""
        s = self._session(slot, generation)
        if not any(window in d["windows"]
                   for d in s["desktops"].values()):
            _err(_errno.ENOENT, "no such window")
        if not isinstance(rect, (list, tuple)) or len(rect) != 4 \
                or any(not isinstance(v, int)
                       or isinstance(v, bool) for v in rect) \
                or rect[0] < 0 or rect[1] < 0 \
                or rect[2] <= 0 or rect[3] <= 0:
            _err(_errno.EINVAL, "bad window geometry")
        s.setdefault("geometry", {})[window] = [int(v) for v in rect]
        return list(s["geometry"][window])

    def window_geometry(self, slot, generation, window):
        s = self._session(slot, generation)
        rect = (s.get("geometry") or {}).get(window)
        return list(rect) if rect else None

    def set_window_opacity(self, slot, generation, window, opacity):
        """窗透明度分档 (phase8): 255 不透明 (遮挡裁剪下层),
        1..254 半透明 (不裁下层, 只登记覆盖面积), 0 全透明
        (不遮挡)。缺省 255 保 phase7 口径; 坏值/无窗响亮拒。"""
        s = self._session(slot, generation)
        if not any(window in d["windows"]
                   for d in s["desktops"].values()):
            _err(_errno.ENOENT, "no such window")
        if not isinstance(opacity, int) \
                or isinstance(opacity, bool) \
                or not 0 <= opacity <= 255:
            _err(_errno.EINVAL, "opacity 0..255")
        s.setdefault("opacity", {})[window] = opacity
        return opacity

    def window_opacity(self, slot, generation, window):
        s = self._session(slot, generation)
        return (s.get("opacity") or {}).get(window, 255)

    def set_present_cadence(self, slot, generation, min_interval):
        """present 节拍配置 (phase8): present_frame 未显式给
        min_interval 时用此节拍; 0=不限。deferred 期间损伤
        合并入下一帧并入账 merged_deferred。"""
        s = self._session(slot, generation)
        if not isinstance(min_interval, int) \
                or isinstance(min_interval, bool) \
                or min_interval < 0:
            _err(_errno.EINVAL, "bad cadence")
        s["present_cadence"] = min_interval
        return min_interval

    def present_cadence(self, slot, generation):
        s = self._session(slot, generation)
        adaptive = s.get("present_adaptive")
        return {"min_interval": s.get("present_cadence", 0),
                "adaptive": dict(adaptive) if adaptive else None,
                "last_present_tick": s.get("last_present_tick"),
                "deferred_since_frame":
                    s.get("deferred_since_frame", 0)}

    def set_present_cadence_adaptive(self, slot, generation,
                                     area_threshold,
                                     floor_interval=1, hysteresis=0):
        """present 节拍自适应 (phase9): 待呈现损伤面积超过
        area_threshold 时有效间隔按面积比缩短 (下限
        floor_interval, 永不长于基准节拍), 小损伤保基准
        合并; area_threshold=None 清除。显式 min_interval
        仍覆盖自适应。坏值响亮拒。phase10 hysteresis=ticks:
        缩短后滞回窗内小损伤保短间隔防间隔抖动, 过窗回
        基准; 清除/重设自适应连带清滞回状态。"""
        s = self._session(slot, generation)
        if area_threshold is None:
            s["present_adaptive"] = None
            s["present_adaptive_hold"] = None
            return None
        for v in (area_threshold, floor_interval):
            if not isinstance(v, int) or isinstance(v, bool) \
                    or v <= 0:
                _err(_errno.EINVAL, "bad adaptive cadence value")
        if not isinstance(hysteresis, int) \
                or isinstance(hysteresis, bool) or hysteresis < 0:
            _err(_errno.EINVAL, "bad adaptive hysteresis")
        s["present_adaptive"] = {
            "area_threshold": area_threshold,
            "floor_interval": floor_interval}
        if hysteresis:
            s["present_adaptive"]["hysteresis"] = hysteresis
        s["present_adaptive_hold"] = None
        return dict(s["present_adaptive"])

    def invalidate_window(self, slot, generation, window):
        """全帧损伤: 按窗几何整窗 damage; 无几何响亮拒。"""
        rect = self.window_geometry(slot, generation, window)
        if rect is None:
            _err(_errno.EINVAL, "window has no geometry")
        return self.damage_window(slot, generation, window, rect)

    @staticmethod
    def _rect_subtract(rect, cut):
        """rect 减 cut 回剩余矩形表 (至多 4 条边带)。"""
        x, y, w, h = rect
        cx, cy, cw, ch = cut
        ix0, iy0 = max(x, cx), max(y, cy)
        ix1, iy1 = min(x + w, cx + cw), min(y + h, cy + ch)
        if ix0 >= ix1 or iy0 >= iy1:
            return [list(rect)]
        out = []
        if iy0 > y:
            out.append([x, y, w, iy0 - y])
        if iy1 < y + h:
            out.append([x, iy1, w, y + h - iy1])
        if ix0 > x:
            out.append([x, iy0, ix0 - x, iy1 - iy0])
        if ix1 < x + w:
            out.append([ix1, iy0, x + w - ix1, iy1 - iy0])
        return out

    def damage_info(self, slot, generation, window=None):
        s = self._session(slot, generation)
        damage = s.get("damage") or {}
        if window is not None:
            rects = [list(r) for r in damage.get(window, [])]
            return {"window": window, "rects": rects,
                    "area": sum(r[2] * r[3] for r in rects)}
        return {w: [list(r) for r in rects]
                for w, rects in damage.items() if rects}

    def present_frame(self, slot, generation, window=None,
                      min_interval=None, keyframe=False):
        """present 节拍: 只呈现可见窗损伤并清之, 隐藏窗损伤
        保留; 无可见损伤回 None 不冒充帧; 距上帧 tick 不足
        min_interval 回 None 且损伤保留 (deferred 计数);
        断开 EPIPE、锁定只呈现锁定面 (无窗损伤即 None)。
        phase7: 下层窗损伤被上层可见窗几何遮挡裁剪, 被遮
        余量保留为损伤待遮挡移开后呈现 (全遮不冒充帧);
        keyframe=True 强制可见有几何窗全帧损伤出帧。
        phase10: 单窗关键帧透传联动——同 desktop 半透明
        上层覆盖区同入帧待重合成 (不透明中间层隔断),
        帧登记 keyframe_passthrough; 全窗关键帧不冒充
        透传扩展。自适应滞回见 set_present_cadence_adaptive。"""
        s = self._session(slot, generation)
        if s["state"] == "disconnected":
            _err(_errno.EPIPE, "present in disconnected session")
        explicit_interval = min_interval is not None
        if min_interval is None:
            min_interval = s.get("present_cadence", 0)
        if not isinstance(min_interval, int) \
                or isinstance(min_interval, bool) or min_interval < 0:
            _err(_errno.EINVAL, "bad min_interval")
        effective_interval = min_interval
        cadence_adaptive = False
        cadence_hysteresis = False
        keyframe_passthrough = []
        layer_list = self.compositor_layers(slot, generation)
        layers = {x["window"]: x for x in layer_list}
        if window is not None and window not in layers:
            _err(_errno.ENOENT, "no such window")
        damage = s.setdefault("damage", {})
        geometry = s.get("geometry") or {}
        if keyframe:
            targets = [w for w in sorted(geometry)
                       if layers.get(w, {}).get("visible")
                       and (window is None or w == window)]
            for w in targets:
                damage[w] = [list(geometry[w])]
            if window is not None and targets:
                # 单窗关键帧透传 (phase10): 半透明上层同区入帧
                opacity0 = s.get("opacity") or {}
                desktop = next(
                    (d for d in s["desktops"].values()
                     if window in d["windows"]), None)
                if desktop is not None:
                    through = [list(geometry[window])]
                    windows = desktop["windows"]
                    for upper in windows[
                            windows.index(window) + 1:]:
                        if upper not in geometry or not through:
                            continue
                        op = opacity0.get(upper, 255)
                        if op == 255:
                            through = [
                                piece for r in through
                                for piece in self._rect_subtract(
                                    r, geometry[upper])]
                        elif 0 < op < 255 and layers.get(
                                upper, {}).get("visible"):
                            hit_any = False
                            for r in through:
                                hit = self._rect_intersect(
                                    r, geometry[upper])
                                if hit is not None:
                                    self._add_damage_rect(
                                        s, upper, hit)
                                    hit_any = True
                            if hit_any:
                                keyframe_passthrough.append(upper)
                                if upper not in targets:
                                    targets.append(upper)
        else:
            targets = [window] if window is not None else sorted(
                w for w in damage if damage[w])
        ready = [w for w in targets
                 if damage.get(w) and layers.get(w, {}).get("visible")]
        if not ready:
            self.stats["present_skipped"] += 1
            return None
        # 节拍自适应 (phase9): 非显式间隔且损伤面积超阈值时
        # 有效间隔按面积比缩短, 下限 floor, 永不长于基准
        adaptive = s.get("present_adaptive")
        if adaptive and not explicit_interval and min_interval > 0:
            ready_area = sum(r[2] * r[3] for w in ready
                             for r in damage[w])
            if ready_area > adaptive["area_threshold"]:
                effective_interval = min(
                    min_interval,
                    max(adaptive["floor_interval"],
                        min_interval * adaptive["area_threshold"]
                        // ready_area))
                if effective_interval < min_interval:
                    cadence_adaptive = True
                    self.stats["present_adaptive_shortened"] += 1
                    if adaptive.get("hysteresis"):
                        s["present_adaptive_hold"] = {
                            "interval": effective_interval,
                            "until_tick": self.tick
                            + adaptive["hysteresis"]}
            else:
                # 滞回 (phase10): 窗内小损伤保短间隔防抖动
                hold = s.get("present_adaptive_hold")
                if hold and adaptive.get("hysteresis") \
                        and self.tick <= hold["until_tick"] \
                        and hold["interval"] < min_interval:
                    effective_interval = hold["interval"]
                    cadence_adaptive = True
                    cadence_hysteresis = True
                    self.stats[
                        "present_adaptive_hysteresis_held"] += 1
                elif hold and self.tick > hold["until_tick"]:
                    s["present_adaptive_hold"] = None
        last = s.get("last_present_tick")
        if last is not None \
                and self.tick - last < effective_interval:
            self.stats["present_deferred"] += 1
            s["deferred_since_frame"] = \
                s.get("deferred_since_frame", 0) + 1
            return None
        # z 序遮挡裁剪: 上层 (z 大) 可见有几何窗裁下层损伤;
        # phase8 分档: 仅不透明 (255) 裁剪, 半透明只登记
        # 覆盖面积不裁, 全透明不遮挡。
        opacity = s.get("opacity") or {}
        occluders = [(x["z"], geometry[x["window"]])
                     for x in layer_list
                     if x["visible"] and x["window"] in geometry
                     and opacity.get(x["window"], 255) == 255]
        translucent = [(x["z"], geometry[x["window"]])
                       for x in layer_list
                       if x["visible"] and x["window"] in geometry
                       and 0 < opacity.get(x["window"], 255) < 255]
        frame_windows = []
        for w in ready:
            rects = [list(r) for r in damage[w]]
            orig_area = sum(r[2] * r[3] for r in rects)
            visible_rects = rects
            for z, cut in occluders:
                if z <= layers[w]["z"]:
                    continue
                visible_rects = [piece for r in visible_rects
                                 for piece in
                                 self._rect_subtract(r, cut)]
            vis_area = sum(r[2] * r[3] for r in visible_rects)
            occluded = orig_area - vis_area
            if occluded > 0:
                self.stats["present_occluded"] += 1
            # 半透明覆盖面积: 原损伤被任一半透明上层覆盖部分
            uncovered = rects
            for z, cut in translucent:
                if z <= layers[w]["z"]:
                    continue
                uncovered = [piece for r in uncovered
                             for piece in
                             self._rect_subtract(r, cut)]
            translucent_area = orig_area - sum(
                r[2] * r[3] for r in uncovered)
            if translucent_area > 0:
                self.stats["present_translucent"] += 1
            if not visible_rects:
                continue    # 全遮: 损伤原样保留, 不入帧
            # 被遮余量 = 原损伤减已呈现部分, 保留待后续呈现
            remainder = rects
            for shown in visible_rects:
                remainder = [piece for r in remainder
                             for piece in
                             self._rect_subtract(r, shown)]
            if remainder:
                damage[w] = remainder
            else:
                damage.pop(w, None)
            frame_windows.append({
                "window": w, "desktop": layers[w]["desktop"],
                "rects": visible_rects, "area": vis_area,
                "occluded_area": occluded,
                "translucent_area": translucent_area})
        if not frame_windows:
            self.stats["present_skipped"] += 1
            return None
        s["frame_seq"] = s.get("frame_seq", 0) + 1
        merged_deferred = s.get("deferred_since_frame", 0)
        if merged_deferred > 0:
            self.stats["present_cadence_merged_frames"] += 1
        s["deferred_since_frame"] = 0
        frame = {"seq": s["frame_seq"], "tick": self.tick,
                 "keyframe": bool(keyframe),
                 "merged_deferred": merged_deferred,
                 "effective_min_interval": effective_interval,
                 "cadence_adaptive": cadence_adaptive,
                 "windows": frame_windows,
                 "total_area": sum(x["area"] for x in frame_windows)}
        ledger = s.setdefault("frame_ledger", [])
        ledger.append(frame)
        del ledger[:-self._FRAME_LEDGER_CAP]
        s["last_present_tick"] = self.tick
        self.stats["frames_presented"] += 1
        if keyframe:
            self.stats["keyframes_presented"] += 1
        return {"seq": frame["seq"], "tick": frame["tick"],
                "keyframe": bool(keyframe),
                "merged_deferred": merged_deferred,
                "effective_min_interval": effective_interval,
                "cadence_adaptive": cadence_adaptive,
                "windows": [dict(x, rects=[list(r) for r in x["rects"]])
                            for x in frame_windows],
                "total_area": frame["total_area"]}

    def frame_ledger(self, slot, generation):
        s = self._session(slot, generation)
        return [dict(f) for f in s.get("frame_ledger", [])]

    def clear_frame_ledger(self, slot, generation):
        s = self._session(slot, generation)
        n = len(s.get("frame_ledger", []))
        s["frame_ledger"] = []
        return n

    def grant_input_injection(self, slot, generation, sid, by_sid):
        """注入权限: 只有 session 属主可授权他人注入输入。"""
        s = self._session(slot, generation)
        if by_sid != s["owner_sid"]:
            self.stats["input_injection_rejected"] += 1
            _err(_errno.EPERM, "only session owner grants injection")
        s["input_injectors"].add(sid)
        return sorted(s["input_injectors"])

    def revoke_input_injection(self, slot, generation, sid, by_sid):
        s = self._session(slot, generation)
        if by_sid != s["owner_sid"]:
            self.stats["input_injection_rejected"] += 1
            _err(_errno.EPERM, "only session owner revokes injection")
        s["input_injectors"].discard(sid)
        return sorted(s["input_injectors"])

    def set_input_injector_quota(self, slot, generation, sid, by_sid,
                                 max_queued=None, max_per_window=None,
                                 window_ticks=None,
                                 priority_reserve=None):
        """注入者配额/限流 (phase8): 仅 session 属主可设;
        max_queued=该注入者在队深度上限 (超 ENOSPC),
        max_per_window+window_ticks=滑动窗接受数上限
        (超 EAGAIN); 全 None 清除该注入者配额。坏值响亮拒。
        phase9 priority_reserve: max_queued 内为高优先
        (priority=2) 预留的槽数, 低优先不可占, 须配
        max_queued 且不超之。"""
        s = self._session(slot, generation)
        if by_sid != s["owner_sid"]:
            self.stats["input_injection_rejected"] += 1
            _err(_errno.EPERM, "only session owner sets quota")
        for v in (max_queued, max_per_window, window_ticks):
            if v is not None and (not isinstance(v, int)
                                  or isinstance(v, bool) or v <= 0):
                _err(_errno.EINVAL, "bad quota value")
        if priority_reserve is not None and (
                not isinstance(priority_reserve, int)
                or isinstance(priority_reserve, bool)
                or priority_reserve < 0
                or max_queued is None
                or priority_reserve > max_queued):
            _err(_errno.EINVAL, "bad priority_reserve")
        if (max_per_window is None) != (window_ticks is None):
            _err(_errno.EINVAL,
                 "max_per_window and window_ticks together")
        quotas = s.setdefault("input_quotas", {})
        if max_queued is None and max_per_window is None:
            quotas.pop(sid, None)
            return None
        quotas[sid] = {"max_queued": max_queued,
                       "max_per_window": max_per_window,
                       "window_ticks": window_ticks,
                       "priority_reserve": priority_reserve or 0}
        return dict(quotas[sid])

    def queue_input(self, slot, generation, event, injector_sid,
                    priority=0):
        """输入入队: 属主或已授权注入者才可注入, 其余 EPERM
        计数; 队列满 ENOSPC 响亮拒不丢旧事件; 断开 EPIPE。
        phase6: priority 0..2 (高优先先派发, 同级 FIFO);
        key repeat (同 type+code 且 repeat) 与 pointer-move
        与队内同类合并计数不增深, 满队亦可合并。"""
        s = self._session(slot, generation)
        if injector_sid != s["owner_sid"] \
                and injector_sid not in s["input_injectors"]:
            self.stats["input_injection_rejected"] += 1
            _err(_errno.EPERM, "input injection not authorized")
        if not isinstance(event, dict) or not event.get("type"):
            _err(_errno.EINVAL, "bad input event")
        if not isinstance(priority, int) \
                or isinstance(priority, bool) \
                or not 0 <= priority <= 2:
            _err(_errno.EINVAL, "priority 0..2")
        if s["state"] == "disconnected":
            self.stats["input_dropped"] += 1
            _err(_errno.EPIPE, "input to disconnected session")
        # 配额/限流 (phase8): 限流计接受注入 (含合并),
        # 深度配额只计新增条目 (合并在下方绕过深度检查)
        quota = (s.get("input_quotas") or {}).get(injector_sid)
        rate_hist = None
        if quota and quota.get("max_per_window") is not None:
            rate_hist = s.setdefault("input_rate", {}).setdefault(
                injector_sid, [])
            cutoff = self.tick - quota["window_ticks"]
            rate_hist[:] = [t for t in rate_hist if t > cutoff]
            if len(rate_hist) >= quota["max_per_window"]:
                self.stats["input_rate_limited"] += 1
                self._injector_stat(injector_sid, "rate_limited")
                _err(_errno.EAGAIN, "input injector rate limited")
        for queued in s["input_queue"]:
            coalesce = (
                event.get("repeat") and queued.get("repeat")
                and queued.get("type") == event.get("type")
                and queued.get("code") == event.get("code")) or (
                event.get("type") == "pointer-move"
                and queued.get("type") == "pointer-move")
            if coalesce:
                # phase7 跨优先级合并: 条目升至较高优先级,
                # 原 seq 保留 (同级 FIFO 序不变)
                if queued.get("_priority", 0) != priority:
                    self.stats["input_coalesced_cross_priority"] += 1
                    queued["_priority"] = max(
                        queued.get("_priority", 0), priority)
                queued["repeat_count"] = \
                    queued.get("repeat_count", 1) + 1
                for k in ("x", "y"):
                    if k in event:
                        queued[k] = event[k]
                self.stats["input_coalesced"] += 1
                self._injector_stat(injector_sid, "coalesced")
                if rate_hist is not None:
                    rate_hist.append(self.tick)
                return len(s["input_queue"])
        if quota and quota.get("max_queued") is not None:
            depth = sum(1 for e in s["input_queue"]
                        if e.get("_injector") == injector_sid)
            # 高优先预留 (phase9): 低优先上限扣预留槽
            reserve = quota.get("priority_reserve") or 0
            limit = quota["max_queued"] - (
                reserve if priority < 2 else 0)
            if depth >= limit:
                self.stats["input_quota_rejected"] += 1
                self._injector_stat(injector_sid, "quota_rejected")
                if priority < 2 and reserve \
                        and depth < quota["max_queued"]:
                    self.stats["input_quota_reserved_rejected"] += 1
                    self._injector_stat(injector_sid,
                                        "reserved_rejected")
                _err(_errno.ENOSPC, "input injector quota full")
        if len(s["input_queue"]) >= self._INPUT_QUEUE_CAP:
            self.stats["input_queue_full"] += 1
            _err(_errno.ENOSPC, "input queue full")
        entry = dict(event)
        s["input_seq"] = s.get("input_seq", 0) + 1
        entry["_priority"] = priority
        entry["_seq"] = s["input_seq"]
        entry["_injector"] = injector_sid
        entry.setdefault("repeat_count", 1)
        s["input_queue"].append(entry)
        self.stats["input_queued"] += 1
        self._injector_stat(injector_sid, "queued")
        if rate_hist is not None:
            rate_hist.append(self.tick)
        return len(s["input_queue"])

    def _injector_stat(self, sid, field):
        entry = self.input_injector_stats.setdefault(
            sid, {"queued": 0, "coalesced": 0,
                  "quota_rejected": 0, "rate_limited": 0})
        entry[field] = entry.get(field, 0) + 1

    def dispatch_input_queue(self, slot, generation, max_events=None):
        """派发经 route_input 同口径 (锁定分档/无焦点丢弃回
        None); 高优先级先行、同级 FIFO (phase6); 断开响亮
        拒且队列保留不丢。"""
        s = self._session(slot, generation)
        if s["state"] == "disconnected":
            _err(_errno.EPIPE, "dispatch in disconnected session")
        if max_events is not None and (not isinstance(max_events, int)
                                       or max_events < 0):
            _err(_errno.EINVAL, "bad max_events")
        s["input_queue"].sort(
            key=lambda e: (-e.get("_priority", 0), e.get("_seq", 0)))
        n = len(s["input_queue"]) if max_events is None \
            else min(max_events, len(s["input_queue"]))
        out = []
        for _ in range(n):
            entry = s["input_queue"].pop(0)
            event = {k: v for k, v in entry.items()
                     if not k.startswith("_")}
            out.append(self.route_input(slot, generation, event))
        return out

    def input_queue_info(self, slot, generation):
        s = self._session(slot, generation)
        by_priority = {}
        by_injector = {}
        for e in s["input_queue"]:
            pr = e.get("_priority", 0)
            by_priority[pr] = by_priority.get(pr, 0) + 1
            inj = e.get("_injector")
            if inj is not None:
                by_injector[inj] = by_injector.get(inj, 0) + 1
        return {"depth": len(s["input_queue"]),
                "cap": self._INPUT_QUEUE_CAP,
                "by_priority": by_priority,
                "by_injector": by_injector,
                "injector_stats": {k: dict(v) for k, v in
                                   self.input_injector_stats.items()},
                "quotas": {k: dict(v) for k, v in
                           (s.get("input_quotas") or {}).items()},
                "injectors": sorted(s["input_injectors"])}

    def clear_input_queue(self, slot, generation):
        s = self._session(slot, generation)
        n = len(s["input_queue"])
        s["input_queue"] = []
        return n

    def create_desktop(self, slot, generation, name):
        s = self._session(slot, generation)
        if not isinstance(name, str) or not name or len(name) > 64 \
                or "/" in name or "\\" in name:
            _err(_errno.EINVAL, "bad desktop name")
        if name in s["desktops"]:
            _err(_errno.EEXIST, "desktop exists")
        if len(s["desktops"]) >= self._DESKTOP_CAP:
            self.stats["desktop_rejected"] += 1
            _err(_errno.ENOSPC, "desktop cap")
        s["desktops"][name] = {"windows": [], "focus": None}
        return name

    def delete_desktop(self, slot, generation, name, migrate_to=None):
        """真删 desktop: 有窗须 migrate_to 迁移否则 EBUSY;
        删当前 desktop 切回首个剩余; 最后一个不可删。"""
        s = self._session(slot, generation)
        d = s["desktops"].get(name)
        if d is None:
            _err(_errno.ENOENT, "no such desktop")
        if len(s["desktops"]) == 1:
            _err(_errno.EBUSY, "last desktop")
        if d["windows"]:
            if migrate_to is None or migrate_to == name \
                    or migrate_to not in s["desktops"]:
                _err(_errno.EBUSY, "desktop has windows")
            tgt = s["desktops"][migrate_to]
            for w in d["windows"]:
                if w not in tgt["windows"]:
                    tgt["windows"].append(w)
            if tgt["focus"] is None and tgt["windows"]:
                tgt["focus"] = tgt["windows"][-1]
        del s["desktops"][name]
        if s["desktop"] == name:
            s["desktop"] = sorted(s["desktops"])[0]
        self._sync_layers(s)
        return True

    def switch_desktop(self, slot, generation, name):
        """切换当前 desktop: 断开 EPIPE、锁定 EPERM 响亮拒
        (锁定面不许切走), 不存在 ENOENT。返回原 desktop。"""
        s = self._session(slot, generation)
        if name not in s["desktops"]:
            _err(_errno.ENOENT, "no such desktop")
        if s["state"] == "disconnected":
            self.stats["desktop_rejected"] += 1
            _err(_errno.EPIPE, "switch in disconnected session")
        if s["state"] == "locked":
            self.stats["desktop_rejected"] += 1
            _err(_errno.EPERM, "switch while locked")
        prev = s["desktop"]
        s["desktop"] = name
        self._sync_layers(s)
        return prev

    def register_window(self, slot, generation, window, desktop=None,
                        focus=False):
        s = self._session(slot, generation)
        name = s["desktop"] if desktop is None else desktop
        d = s["desktops"].get(name)
        if d is None:
            _err(_errno.ENOENT, "no such desktop")
        for other in s["desktops"].values():
            if window in other["windows"]:
                _err(_errno.EEXIST, "window already registered")
        if len(d["windows"]) >= self._WINDOW_CAP:
            self.stats["desktop_rejected"] += 1
            _err(_errno.ENOSPC, "window cap")
        d["windows"].append(window)
        if focus or d["focus"] is None:
            d["focus"] = window   # 本 desktop 焦点, 切入即投递
        self._sync_layers(s)
        return window

    def close_window(self, slot, generation, window):
        """关窗真删登记; 关焦点窗焦点回落 MRU 末窗。"""
        s = self._session(slot, generation)
        for d in s["desktops"].values():
            if window in d["windows"]:
                d["windows"].remove(window)
                (s.get("damage") or {}).pop(window, None)
                (s.get("geometry") or {}).pop(window, None)
                (s.get("opacity") or {}).pop(window, None)
                if d["focus"] == window:
                    d["focus"] = d["windows"][-1] if d["windows"] \
                        else None
                self._sync_layers(s)
                return True
        _err(_errno.ENOENT, "no such window")

    def focus_window(self, slot, generation, window):
        """只许聚焦当前 desktop 的窗; 隐藏 desktop 窗 EINVAL。"""
        s = self._session(slot, generation)
        d = s["desktops"][s["desktop"]]
        if window not in d["windows"]:
            for name, other in s["desktops"].items():
                if window in other["windows"]:
                    self.stats["desktop_rejected"] += 1
                    _err(_errno.EINVAL,
                         "window on hidden desktop " + name)
            _err(_errno.ENOENT, "no such window")
        d["windows"].remove(window)
        d["windows"].append(window)     # MRU 末位
        d["focus"] = window
        self._sync_layers(s)
        return window

    def route_input(self, slot, generation, event):
        """输入只投当前 desktop 焦点窗。锁定只收 unlock 事件
        (投锁定面), 其余丢弃计数; 断开响亮 EPIPE; 无焦点
        丢弃计数回 None, 不冒充已投递。"""
        s = self._session(slot, generation)
        if s["state"] == "disconnected":
            self.stats["input_dropped"] += 1
            _err(_errno.EPIPE, "input to disconnected session")
        if s["state"] == "locked":
            if isinstance(event, dict) and event.get("type") == "unlock":
                self.stats["input_routed"] += 1
                return {"desktop": "lock", "window": None,
                        "event": event}
            self.stats["input_dropped"] += 1
            return None
        d = s["desktops"][s["desktop"]]
        if d["focus"] is None:
            self.stats["input_dropped"] += 1
            return None
        self.stats["input_routed"] += 1
        return {"desktop": s["desktop"], "window": d["focus"],
                "event": event}

    # ---------- spawn 残留回收 (phase4) ----------
    def reap_spawns(self):
        """清终端 (failed/timeout/exited) spawn 记录残留;
        pending/running 不动。返回回收数。"""
        dead = [sid for sid, s in self.spawns.items()
                if s["state"] in ("failed", "timeout", "exited")]
        for sid in dead:
            del self.spawns[sid]
        return len(dead)
