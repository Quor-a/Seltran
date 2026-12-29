#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fs_net_time_model.py -- android-ukernel FS/网络/时间可执行规格模型 (第四阶段 B).

依据 batch-65 (FS/网络/时间落地规格). GPL 材料只借语义/形态, 原创实现.
诚实标注: 规格模型非真内核/netd/AlarmManager; 真机未验证; ext4/f2fs、
netd/fwmark 用户态、tzdata 实物未下载标 src-L3. DNS 由画像脚本注入,
禁止直查宿主 DNS. 虚拟时钟单源, 失败不静默成功、不编造数值.
"""
from __future__ import annotations
import itertools, math
from dataclasses import dataclass, field

CLOCKS = ("REALTIME", "MONOTONIC", "BOOTTIME", "MONOTONIC_RAW",
          "THREAD_CPUTIME", "ALARM")
# 时钟映射写死进画像 (batch-65 §1.3)
CLOCK_MAP = {"elapsedRealtime": "BOOTTIME", "uptimeMillis": "MONOTONIC",
             "currentThreadTimeMillis": "THREAD_CPUTIME"}
EVENT_ORDER = {"signal": 0, "timer": 1, "network": 2, "fs": 3}  # §5.1 裁决
ORACLE_GAPS = [
    "真机未验证: errno/时序只对 batch-65 文本自洽",
    "ext4/f2fs/netd/AlarmManager/tzdata 未下载 (src-L3), 相关形态为推断",
    "三面接缝投递序为 ukernel 裁决, 待真机校准",
    "DAC/UKP 判定顺序按 denial 形态登记档, 真机定版待证据",
]


class FNTError(Exception):
    def __init__(self, errno_name, detail=""):
        super().__init__(errno_name + (":" + detail if detail else ""))
        self.errno_name = errno_name


class VirtualClock:
    """虚拟时钟单源: FS 时间戳/TCP/epoll/futex/Doze 全读同一源."""
    def __init__(self):
        self.mono_ms = 0           # MONOTONIC (不含挂起)
        self.boot_ms = 0           # BOOTTIME (含挂起)
        self.wall_ms = 1700000000000
        self.cpu_ms = 0
        self.suspended = False
        self.wakelocks = 0
        self._events = []          # (boot_time, order, seq, kind, fn)
        self._seq = itertools.count()
        self.delivered = []
        self.doze = False
    def now(self, clockid):
        return {"REALTIME": self.wall_ms, "MONOTONIC": self.mono_ms,
                "BOOTTIME": self.boot_ms, "MONOTONIC_RAW": self.mono_ms,
                "THREAD_CPUTIME": self.cpu_ms, "ALARM": self.boot_ms}[clockid]
    def now_mapped(self, api):
        return self.now(CLOCK_MAP[api])
    def resolution_ms(self, clockid):
        return 1                   # 不虚报纳秒分辨率
    def schedule(self, delay_ms, kind, fn):
        self._events.append((self.boot_ms + delay_ms, EVENT_ORDER[kind],
                             next(self._seq), kind, fn))
        self._events.sort(key=lambda e: (e[0], e[1], e[2]))
    def advance(self, ms):
        """执行推进; 跳跃不得越过未投递事件点 (逐点停靠投递)."""
        target = self.boot_ms + ms
        while self._events and self._events[0][0] <= target:
            t, _, _, kind, fn = self._events.pop(0)
            self._move(t - self.boot_ms)
            self.delivered.append(kind)
            fn()
        self._move(target - self.boot_ms)
    def _move(self, ms):
        if ms <= 0:
            return
        self.boot_ms += ms
        self.wall_ms += ms
        if not self.suspended:
            self.mono_ms += ms
            self.cpu_ms += ms
    def suspend(self, ms):
        """挂起: MONOTONIC 冻结, BOOTTIME 继续; wakelock 阻止挂起."""
        if self.wakelocks > 0:
            return "BlockedByWakelock"
        self.suspended = True
        self._move(ms)
        self.suspended = False
        return "Suspended"
    def set_wall(self, new_wall_ms):
        """墙钟跳变: 触发 TFD_TIMER_CANCEL_ON_SET 取消形态 (见 TimerFd)."""
        self.wall_ms = new_wall_ms
        self.delivered.append("TIME_SET")
        for fn in list(getattr(self, "_wall_listeners", [])):
            fn()
    def on_wall_set(self, fn):
        self.__dict__.setdefault("_wall_listeners", []).append(fn)
    @staticmethod
    def ceil_timeout(ms):
        """超时向上取整不早醒."""
        return int(math.ceil(ms))


class TimerFd:
    """timerfd: 8 字节过期计数, 周期绝对表不漂移, 取消读 ECANCELED."""
    def __init__(self, clock, clockid="MONOTONIC", cancel_on_set=False):
        self.clock = clock
        self.clockid = clockid
        self.cancel_on_set = cancel_on_set
        self.expirations = 0
        self.canceled = False
        self._next_abs = None
        self._period = None
        if cancel_on_set and clockid == "REALTIME":
            clock.on_wall_set(self._on_wall_set)
    def _on_wall_set(self):
        if self._next_abs is not None:
            self.canceled = True
    def arm(self, first_delay_ms, period_ms=None):
        base = self.clock.boot_ms
        self._next_abs = base + first_delay_ms
        self._period = period_ms
        self.canceled = False
        self._schedule()
    def _schedule(self):
        delay = max(0, self._next_abs - self.clock.boot_ms)
        def fire():
            if self.canceled:
                return
            self.expirations += 1
            if self._period:
                self._next_abs += self._period   # 绝对表: 不漂移
                self._schedule()
        self.clock.schedule(delay, "timer", fire)
    def read(self):
        if self.canceled:
            raise FNTError("ECANCELED")
        n, self.expirations = self.expirations, 0
        return n


# ------------------------------------------------------------------ FS
@dataclass
class _Inode:
    name: str
    is_dir: bool = False
    data: bytearray = field(default_factory=bytearray)
    children: dict = field(default_factory=dict)   # key -> inode
    orig_names: dict = field(default_factory=dict) # key -> 原始名 (casefold 双存)
    symlink: object = None
    label: str = "u:object_r:app_data_file:s0"
    mtime_ms: int = 0


@dataclass
class _OFD:
    inode: object
    offset: int = 0
    append: bool = False
    errseq_cursor: int = 0


class FileSystem:
    """VFS 形状: 逐段解析, casefold 按挂载开关, 偏移存 OFD 单一事实源."""
    def __init__(self, clock, casefold=False, quota_bytes=10**9,
                 dac_first=True, fbe_locked=False):
        self.clock = clock
        self.casefold = casefold
        self.quota = quota_bytes
        self.used = 0
        self.dac_first = dac_first
        self.fbe_locked = fbe_locked
        self.root = _Inode("", is_dir=True)
        self.fds = {}
        self._next_fd = itertools.count(3)
        self.ukp_denied_prefixes = set()
        self.dac_denied_prefixes = set()
        self.app_domain = True
        self.sys_nodes = {"/sys/kernel": "dir"}   # 画像清单, 缺失即 ENOENT
        self.dev_nodes = {"/dev/null", "/dev/zero", "/dev/random",
                          "/dev/binder", "/dev/hwbinder", "/dev/vndbinder"}
        self._tmpfiles = []
    def _key(self, name):
        return name.casefold() if self.casefold else name
    def _check_external_name(self, name):
        if len(name) > 255 or any(c in name for c in '<>:"|?*') \
                or name.endswith((".", " ")):
            raise FNTError("EINVAL", "external-storage-name")
    def _resolve(self, path, follow_final=True, dirfd_path=None, _hops=0):
        if dirfd_path and not path.startswith("/"):
            path = dirfd_path.rstrip("/") + "/" + path
        parts = [p for p in path.split("/") if p not in ("", ".")]
        node = self.root
        hops = _hops
        for i, part in enumerate(parts):
            if part == "..":
                continue            # .. 不越挂载根 (模型根内钳制)
            if not node.is_dir:
                raise FNTError("ENOTDIR")
            key = self._key(part)
            child = node.children.get(key)
            if child is None:
                raise FNTError("ENOENT", path)
            last = i == len(parts) - 1
            if child.symlink is not None and (follow_final or not last):
                hops += 1
                if hops > 40:
                    raise FNTError("ELOOP", path)
                target = child.symlink
                rest = "/".join(parts[i + 1:])
                return self._resolve(target + ("/" + rest if rest else ""),
                                     follow_final, _hops=hops)
            node = child
        return node
    def _parent(self, path):
        parts = [p for p in path.split("/") if p]
        if not parts:
            raise FNTError("EINVAL", "root")
        parent = self._resolve("/" + "/".join(parts[:-1])) if len(parts) > 1 else self.root
        return parent, parts[-1]
    def _permission(self, path):
        """DAC+UKP 顺序写死 (dac_first 画像档); denial 形态可区分."""
        checks = [("EACCES-dac", self.dac_denied_prefixes),
                  ("EACCES-ukp", self.ukp_denied_prefixes)]
        if not self.dac_first:
            checks.reverse()
        for kind, prefixes in checks:
            if any(path.startswith(p) for p in prefixes):
                raise FNTError(kind, path)
        if self.fbe_locked and path.startswith("/data/user/"):
            raise FNTError("ENOENT", "fbe-ce-locked")   # 未解锁形态逐档
    def mkdir(self, path):
        parent, name = self._parent(path)
        key = self._key(name)
        if key in parent.children:
            raise FNTError("EEXIST", path)     # casefold 冲突创建失败
        node = _Inode(name, is_dir=True)
        parent.children[key] = node
        parent.orig_names[key] = name
        return path
    def create(self, path, external=False):
        if external:
            self._check_external_name(path.rsplit("/", 1)[-1])
        self._permission(path)
        parent, name = self._parent(path)
        key = self._key(name)
        if key in parent.children:
            raise FNTError("EEXIST", path)
        node = _Inode(name)
        node.mtime_ms = self.clock.now("BOOTTIME")
        parent.children[key] = node
        parent.orig_names[key] = name
        return self._open_inode(node)
    def symlink(self, target, path):
        parent, name = self._parent(path)
        node = _Inode(name, symlink=target)
        parent.children[self._key(name)] = node
        parent.orig_names[self._key(name)] = name
        return path
    def _open_inode(self, node, append=False):
        fd = next(self._next_fd)
        self.fds[fd] = _OFD(node, append=append)
        return fd
    def open(self, path, append=False, nofollow=False, direct=False,
             dirfd_path=None):
        if path.startswith("/sys/") and path not in self.sys_nodes:
            raise FNTError("ENOENT", path)     # /sys 缺失不编造数值
        if path.startswith("/dev/") and path not in self.dev_nodes:
            raise FNTError("ENOENT", path)     # 不存在硬件 ENOENT
        self._permission(path)
        if path in self.dev_nodes or path in self.sys_nodes:
            return self._open_inode(_Inode(path.rsplit("/", 1)[-1]), append)
        try:
            node = self._resolve(path, follow_final=not nofollow,
                                 dirfd_path=dirfd_path)
        except FNTError:
            raise
        if nofollow and node.symlink is not None:
            raise FNTError("ELOOP", path)      # O_NOFOLLOW errno 区分
        return self._open_inode(node, append)
    def dup(self, fd):
        new = next(self._next_fd)
        self.fds[new] = self.fds[fd]           # dup 共享 OFD 偏移
        return new
    def write(self, fd, data, offset=None, direct_align=None):
        ofd = self.fds[fd]
        if direct_align is not None and (len(data) % direct_align
                                         or (offset or 0) % direct_align):
            raise FNTError("EINVAL", "O_DIRECT-alignment")  # 不静默回退缓冲
        if self.used + len(data) > self.quota:
            raise FNTError("ENOSPC", "write")
        pos = len(ofd.inode.data) if ofd.append else (
            offset if offset is not None else ofd.offset)
        end = pos + len(data)
        if end > len(ofd.inode.data):
            ofd.inode.data.extend(bytes(end - len(ofd.inode.data)))
        ofd.inode.data[pos:end] = data
        self.used += len(data)
        ofd.inode.mtime_ms = self.clock.now("BOOTTIME")  # 同一时钟源
        if offset is None:
            ofd.offset = end                   # pwrite 不动偏移
        return len(data)
    def read(self, fd, n, offset=None):
        ofd = self.fds[fd]
        pos = offset if offset is not None else ofd.offset
        chunk = bytes(ofd.inode.data[pos:pos + n])
        if offset is None:
            ofd.offset = pos + len(chunk)
        return chunk
    def listdir(self, path):
        node = self._resolve(path)
        return [node.orig_names[k] for k in node.children]  # 原始名呈现
    def rename(self, src, dst, no_replace=False, cross_mount=False):
        if cross_mount:
            raise FNTError("EXDEV", src)
        sp, sname = self._parent(src)
        dp, dname = self._parent(dst)
        skey, dkey = self._key(sname), self._key(dname)
        if skey not in sp.children:
            raise FNTError("ENOENT", src)
        if no_replace and dkey in dp.children:
            raise FNTError("EEXIST", dst)      # RENAME_NOREPLACE
        node = sp.children.pop(skey)           # 原子替换: 读者见旧或新
        sp.orig_names.pop(skey, None)
        node.name = dname
        dp.children[dkey] = node
        dp.orig_names[dkey] = dname
        return dst
    def link(self, src, dst, cross_mount=False):
        if cross_mount:
            raise FNTError("EXDEV", src)
        if self.app_domain:
            raise FNTError("EPERM", "protected_hardlinks")
        node = self._resolve(src)
        dp, dname = self._parent(dst)
        dp.children[self._key(dname)] = node
        dp.orig_names[self._key(dname)] = dname
        return dst
    def fallocate(self, fd, mode, offset, length):
        ofd = self.fds[fd]
        if mode == "PUNCH_HOLE":
            end = min(len(ofd.inode.data), offset + length)
            ofd.inode.data[offset:end] = bytes(max(0, end - offset))
            return 0                           # 读回零
        if mode == "COLLAPSE_RANGE":
            raise FNTError("EOPNOTSUPP", mode)  # 支持面逐项, 不静默成功
        if self.used + length > self.quota:
            raise FNTError("ENOSPC", "fallocate")
        if mode == "KEEP_SIZE":
            self.used += length
            return 0
        raise FNTError("EINVAL", mode)
    def mmap_read(self, fd, offset):
        ofd = self.fds[fd]
        if offset >= len(ofd.inode.data):
            raise FNTError("SIGBUS", "beyond-eof")  # 截断后 SIGBUS 形态
        return ofd.inode.data[offset]
    def statvfs(self):
        return {"blocks_total": self.quota // 4096,
                "blocks_free": max(0, (self.quota - self.used) // 4096),
                "reserved": 0}                 # 画像口径, 不报宿主容量
    def open_tmpfile(self):
        node = _Inode("")
        fd = self._open_inode(node)
        self._tmpfiles.append(fd)
        return fd
    def close(self, fd):
        ofd = self.fds.pop(fd, None)
        if ofd is None:
            raise FNTError("EBADF")
        if fd in self._tmpfiles:
            self._tmpfiles.remove(fd)          # 末引用关闭即回收
            ofd.inode.data = bytearray()
        return 0


# ------------------------------------------------------------------ 网络
class Network:
    """拓扑/DNS 脚本注入; socket 选项单一事实源; 失败由虚拟对端注入."""
    FAMILIES = {"INET", "INET6", "UNIX", "NETLINK"}
    def __init__(self, clock, topology=None, dns_script=None,
                 has_internet_permission=True):
        self.clock = clock
        self.topology = topology or {
            "networks": [{"netId": 100, "ifname": "wlan0",
                          "addrs": ["192.0.2.2"], "dns": ["192.0.2.53"],
                          "mtu": 1500}],
            "default_net": 100, "vpn": None}
        self.dns_script = dns_script or {}     # name -> [addrs] 或 ("error", code)
        self.has_internet = has_internet_permission
        self.sockets = {}
        self._next = itertools.count(3)
        self.bound_network = None
        self.dns_cache = {}                    # name -> (addrs, expiry_boot_ms)
        self.dns_ttl_ms = 60000
    def interfaces(self):
        return [dict(n) for n in self.topology["networks"]]
    def resolve(self, name, ai_flags=()):
        """DNS 经代理模型: 脚本注入, 禁止直查宿主; TTL 缓存可观察."""
        ent = self.dns_cache.get(name)
        if ent and self.clock.boot_ms < ent[1]:
            return list(ent[0])
        if name not in self.dns_script:
            raise FNTError("EAI_NONAME", name)
        val = self.dns_script[name]
        if isinstance(val, tuple) and val[0] == "error":
            raise FNTError(val[1], name)       # gai 错误码分类
        addrs = list(val)
        self.dns_cache[name] = (addrs, self.clock.boot_ms + self.dns_ttl_ms)
        return addrs
    def socket(self, family, sock_type="STREAM", raw=False):
        if family not in self.FAMILIES:
            raise FNTError("EAFNOSUPPORT", family)
        if raw and True:
            raise FNTError("EPERM", "raw-socket-app-domain")
        if family in ("INET", "INET6") and not self.has_internet:
            raise FNTError("EACCES", "INTERNET-permission-at-create")
        fd = next(self._next)
        self.sockets[fd] = {"family": family, "type": sock_type,
                            "opts": {}, "state": "created", "so_error": 0,
                            "recv_buf": bytearray(), "peer": None,
                            "write_shutdown": False, "read_shutdown": False}
        return fd
    def setsockopt(self, fd, opt, value):
        s = self.sockets[fd]
        if opt in ("SO_RCVBUF", "SO_SNDBUF"):
            if value < 0:
                raise FNTError("EINVAL", opt)
            clamped = min(max(value, 1024), 4 * 1024 * 1024)
            s["opts"][opt] = clamped * 2       # 内部值翻倍记账 (sock.c 形状)
            return clamped * 2
        if opt in ("SO_REUSEADDR", "TCP_NODELAY", "IPV6_V6ONLY"):
            s["opts"][opt] = bool(value)
            return bool(value)
        raise FNTError("ENOPROTOOPT", opt)     # 非法选项不静默成功
    def getsockopt(self, fd, opt):
        s = self.sockets[fd]
        if opt not in s["opts"]:
            raise FNTError("ENOPROTOOPT", opt)
        return s["opts"][opt]                  # 读回内部值, 不冒充原值
    def connect(self, fd, addr, outcome="ok", nonblocking=False):
        """失败三分由虚拟对端注入; Doze 冻结形态同源判定."""
        if self.clock.doze:
            raise FNTError("ENETUNREACH", "doze-frozen")
        if self.bound_network is not None and addr.get("netId") not in (
                None, self.bound_network):
            raise FNTError("ENETUNREACH", "wrong-network-fwmark")
        s = self.sockets[fd]
        if nonblocking and outcome == "pending":
            s["state"] = "connecting"
            def finish():
                s["state"] = "connected"
            self.clock.schedule(100, "network", finish)
            raise FNTError("EINPROGRESS")
        if outcome != "ok":
            raise FNTError({"refused": "ECONNREFUSED", "timeout": "ETIMEDOUT",
                            "unreach": "EHOSTUNREACH"}[outcome])
        s["state"] = "connected"
        s["peer"] = addr
        return 0
    def so_error(self, fd):
        s = self.sockets[fd]
        err, s["so_error"] = s["so_error"], 0  # SO_ERROR 取清
        return err
    def accept(self, fd):
        """accept 继承清单固定: 缓冲选项继承, 状态不继承."""
        parent = self.sockets[fd]
        new = next(self._next)
        self.sockets[new] = {"family": parent["family"], "type": parent["type"],
                             "opts": dict(parent["opts"]), "state": "connected",
                             "so_error": 0, "recv_buf": bytearray(),
                             "peer": None, "write_shutdown": False,
                             "read_shutdown": False}
        return new
    def shutdown(self, fd, how):
        s = self.sockets[fd]
        if how in ("WR", "RDWR"):
            s["write_shutdown"] = True
        if how in ("RD", "RDWR"):
            s["read_shutdown"] = True
        return 0
    def send(self, fd, data):
        s = self.sockets[fd]
        if s["write_shutdown"]:
            raise FNTError("EPIPE")
        if s["state"] != "connected" and s["type"] == "STREAM":
            raise FNTError("ENOTCONN")
        return len(data)
    def recv_udp(self, fd, bufsize, datagram):
        """UDP 边界与 MSG_TRUNC: 返回 (bytes, truncated_flag)."""
        return datagram[:bufsize], len(datagram) > bufsize
    def sendmsg_rights(self, fd, payload_fds, sender_cred):
        """SCM_RIGHTS 翻译 + SCM_CREDENTIALS 身份注入不可伪造."""
        return {"fds": list(payload_fds),
                "cred": {"pid": sender_cred["pid"], "uid": sender_cred["uid"]}}
    def bind_process_to_network(self, net_id):
        if net_id not in [n["netId"] for n in self.topology["networks"]]:
            raise FNTError("EINVAL", "unknown-netId")
        self.bound_network = net_id
        return net_id


class FNTWorld:
    """三面共用单一状态与虚拟时钟; Doze 同时作用网络与闹钟 (§5.2)."""
    def __init__(self, **kw):
        self.clock = VirtualClock()
        self.fs = FileSystem(self.clock, casefold=kw.get("casefold", False),
                             quota_bytes=kw.get("quota_bytes", 10**9))
        self.net = Network(self.clock, dns_script=kw.get("dns_script"),
                           has_internet_permission=kw.get("internet", True))
        self.alarms = []       # (fire_boot_ms, name, allow_while_idle)
        self.exact_alarm_permission = True
    def set_doze(self, on):
        self.clock.doze = on   # 同一状态迁移: 网络冻结+闹钟推迟同源
    def set_alarm(self, delay_ms, name, exact=False, allow_while_idle=False):
        if exact and not self.exact_alarm_permission:
            raise FNTError("EACCES", "exact-alarm-permission")
        fire = self.clock.boot_ms + delay_ms
        self.alarms.append((fire, name, allow_while_idle))
        def deliver():
            if self.clock.doze and not allow_while_idle:
                return         # Doze 推迟, 维护窗口再投 (见 exit_doze)
            self.clock.delivered.append("alarm:" + name)
        self.clock.schedule(delay_ms, "timer", deliver)
        return fire
    def exit_doze(self):
        self.set_doze(False)
        for fire, name, awi in self.alarms:
            if fire <= self.clock.boot_ms and not awi:
                self.clock.delivered.append("alarm:" + name)
    def restart(self):
        """重启事件四面同注入: 闹钟清空, socket 全断 (形态逐档登记)."""
        self.alarms.clear()
        for s in self.net.sockets.values():
            s["state"] = "closed"
            s["so_error"] = "ECONNRESET"
        return "restarted"
