#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""syscall_desc.py — ukernel 已实现 Linux arm64 syscall 的声明式描述 + 差分 oracle。

设计来源（只借设计思想，未下载/未抄任何上游代码）：
  * syzkaller 的 syzlang 声明式 syscall 描述（号/参数类型/资源依赖，如 fd 由
    openat 产生、被 read/close 消费）与差分测试思路：
    https://github.com/google/syzkaller （Apache-2.0）
  * Box64 / FEX 的桥生成桩 + 签名校验 + 未实现显式失败（见 gen_bridge_stubs.py）：
    https://github.com/ptitSeb/box64 （MIT）
    https://github.com/FEX-Emu/FEX （MIT）

本文件是「单一事实源」：DESCS 描述 ukernel 已实现的 Linux arm64 (asm-generic)
syscall 子集（号/名/参数类型/资源依赖/API 可用区间/可比性），UNIMPLEMENTED
描述明确未实现、必须返回 -ENOSYS 的调用。描述经 src/ukernel.c 的 uk_sys()
switch 与 README 的 Linux ABI 表核对（2026-12-27）。

差分 oracle：build_sequence() 给出一条确定性序列（资源依赖顺序固定），
generate_ukl() 把它生成 .ukl 程序在 ukernel 上跑，host_run() 用 Python os /
ctypes libc 在宿主上跑对等语义，逐项比对返回值 / errno / 副作用快照。
可比性分三档，绝不假装全等：
  exact        —— 数值必须相等（含负 errno 精确相等）；
  category     —— 只比类别（fd>=0、pid>0、地址非零、accmode 位等），
                  因为客体身份/地址/时钟与宿主必然不同；
  incomparable —— 明确标注不可比并写明原因，此时只断言客体的文档化行为
                  （如未实现必须 -ENOSYS、accmode=3 客体 -EINVAL 而宿主放行）。

注意一个实测到的客体怪癖：write(1,...) 走 fputs，含 NUL 的二进制会在首个
NUL 处截断。因此结果通道不用二进制，而是把每个 int32 结果编码成 8 个
'a'..'p' 字符（每 nibble 一字）再 write 出来，宿主侧解码。副作用快照同法。

用法：
  python3 tools/syscall_desc.py                 # 自检（默认），退出码 0=全过
  python3 tools/syscall_desc.py --list          # 打印描述表
  python3 tools/syscall_desc.py --emit-ukl -    # 打印生成的确定性 .ukl
  python3 tools/syscall_desc.py --bin build/ukernel --api 37
"""
import argparse
import ctypes
import errno
import hashlib
import os
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field

DESC_VERSION = "1"          # 描述格式/内容版本，桥桩版本戳的一部分
API_MIN, API_MAX = 26, 37   # ukernel 版本画像区间（Android 8..17）
ENOSYS = 38

# ---------------------------------------------------------------- 描述层
# 参数类型词表（syzlang 式）：fd/dirfd 是资源，*_ptr 是客体内存指针，
# 其余为标量。资源依赖：produces/consumes 取值 "fd" / "addr" / None。
@dataclass(frozen=True)
class Param:
    name: str
    type: str

@dataclass(frozen=True)
class SyscallDesc:
    nr: int
    name: str
    params: tuple          # tuple[Param]
    ret: str               # 返回类型词
    produces: str = None   # 产生的资源: "fd" / "addr" / None
    consumes: str = None   # 消费的资源（首参通常为 fd）
    api_min: int = API_MIN
    api_max: int = API_MAX
    comparable: str = "exact"   # exact / category / incomparable（整体口径）
    note: str = ""

    def signature(self):
        ps = ",".join("%s:%s" % (p.name, p.type) for p in self.params)
        return "%s(%s)->%s" % (self.name, ps, self.ret)

    def signature_hash(self):
        return hashlib.sha256(self.signature().encode()).hexdigest()[:16]

def _d(nr, name, params, ret, **kw):
    return SyscallDesc(nr, name, tuple(Param(n, t) for n, t in params), ret, **kw)

# 已实现子集：与 uk_sys() 的 case 一一对应（私有 1024..1057 非 Linux ABI，不在此列）。
DESCS = [
    _d(17,  "getcwd",        [("buf","buf_ptr_out"),("size","size_t")], "long",
       comparable="category", note="客体 cwd 恒为 /，宿主路径不同，只比 >0"),
    _d(23,  "dup",           [("oldfd","fd")], "fd", produces="fd", consumes="fd"),
    _d(24,  "dup3",          [("oldfd","fd"),("newfd","fd"),("flags","flags")], "fd",
       produces="fd", consumes="fd"),
    _d(25,  "fcntl",         [("fd","fd"),("cmd","int"),("arg","long")], "long",
       consumes="fd", comparable="category",
       note="仅 F_GETFD/F_SETFD/F_GETFL/F_SETFL；F_GETFL 宿主多 O_LARGEFILE 位，只比 accmode/append 位"),
    _d(35,  "unlinkat",      [("dirfd","dirfd"),("path","path_ptr"),("flags","flags")], "int",
       comparable="category", note="实测客体策略拒绝 untrusted_app unlink app_data_file（-EACCES），与宿主不可比"),
    _d(46,  "ftruncate",     [("fd","fd"),("length","off_t")], "int", consumes="fd"),
    _d(48,  "faccessat",     [("dirfd","dirfd"),("path","path_ptr"),("mode","int"),("flags","flags")], "int"),
    _d(56,  "openat",        [("dirfd","dirfd"),("path","path_ptr"),("flags","flags"),("mode","mode_t")], "fd",
       produces="fd", note="fd 数值不可比（客体从 0 分配，只比 >=0）；实测怪癖：客体 fd 表"
       "初始为空、openat 可拿到 0/1/2，而 write 对 fd=1/2 无条件走 stdout/stderr 特判，"
       "故拿到 1/2 的文件 fd 写不进文件——序列中先 dup 占住 1/2 再开文件绕开并在此明示"),
    _d(57,  "close",         [("fd","fd")], "int", consumes="fd"),
    _d(62,  "lseek",         [("fd","fd"),("offset","off_t"),("whence","int")], "off_t", consumes="fd"),
    _d(63,  "read",          [("fd","fd"),("buf","buf_ptr_out"),("count","size_t")], "ssize_t", consumes="fd"),
    _d(64,  "write",         [("fd","fd"),("buf","buf_ptr"),("count","size_t")], "ssize_t", consumes="fd",
       note="客体 count=0 时按 C 串求长（非 Linux 语义），序列中不用 0 长写文件"),
    _d(65,  "readv",         [("fd","fd"),("iov","iovec_ptr"),("iovcnt","int")], "ssize_t", consumes="fd"),
    _d(66,  "writev",        [("fd","fd"),("iov","iovec_ptr"),("iovcnt","int")], "ssize_t", consumes="fd"),
    _d(67,  "pread64",       [("fd","fd"),("buf","buf_ptr_out"),("count","size_t"),("offset","off_t")], "ssize_t", consumes="fd"),
    _d(68,  "pwrite64",      [("fd","fd"),("buf","buf_ptr"),("count","size_t"),("offset","off_t")], "ssize_t", consumes="fd"),
    _d(79,  "newfstatat",    [("dirfd","dirfd"),("path","path_ptr"),("buf","stat_ptr"),("flags","flags")], "int"),
    _d(80,  "fstat",         [("fd","fd"),("buf","stat_ptr")], "int", consumes="fd"),
    _d(93,  "exit",          [("status","int")], "noreturn", comparable="category",
       note="终止序列，单独探针验证退出码，不进差分序列"),
    _d(94,  "exit_group",    [("status","int")], "noreturn", comparable="category",
       note="同 exit，单独探针"),
    _d(96,  "set_tid_address",[("tidptr","buf_ptr")], "pid", comparable="incomparable",
       note="宿主调用会改 clear_child_tid，不在宿主进程执行；客体返回其 pid"),
    _d(101, "nanosleep",     [("req","timespec_ptr"),("rem","timespec_ptr")], "int",
       note="客体睡眠上限 100ms（防 guest 挂死宿主）"),
    _d(113, "clock_gettime", [("clockid","clockid"),("tp","timespec_ptr")], "int",
       comparable="category", note="时钟值不可比，只比返回码与 sec>0"),
    _d(124, "sched_yield",   [], "int"),
    _d(153, "times",         [("buf","tms_ptr")], "clock_t", comparable="category",
       note="客体以步数折算 ticks（明示近似），只比 >=0"),
    _d(160, "uname",         [("buf","utsname_ptr")], "int", comparable="category",
       note="sysname 同为 Linux 可比；nodename/release/machine 客体合成值不可比"),
    _d(166, "umask",         [("mask","mode_t")], "mode_t"),
    _d(167, "prctl",         [("option","int"),("arg2","long"),("arg3","long"),("arg4","long"),("arg5","long")], "int",
       note="仅 PR_SET_NAME(15)/PR_GET_NAME(16)，其余 -EINVAL"),
    _d(168, "getcpu",        [("cpu","buf_ptr_out"),("node","buf_ptr_out"),("tcache","buf_ptr")], "int",
       comparable="category", note="客体恒写 cpu=0/node=0，宿主为真实 CPU 号，只比 >=0"),
    _d(169, "gettimeofday",  [("tv","timeval_ptr"),("tz","buf_ptr")], "int",
       comparable="category", note="时间值不可比，只比返回码"),
    _d(172, "getpid",        [], "pid", comparable="category", note="客体 pid=1000"),
    _d(173, "getppid",       [], "pid", comparable="category", note="客体记为 init(1)"),
    _d(174, "getuid",        [], "uid_t", comparable="category", note="客体 uid=10000"),
    _d(175, "geteuid",       [], "uid_t", comparable="category"),
    _d(176, "getgid",        [], "gid_t", comparable="category", note="客体 gid=10000"),
    _d(177, "getegid",       [], "gid_t", comparable="category"),
    _d(178, "gettid",        [], "pid", comparable="category"),
    _d(179, "sysinfo",       [("info","sysinfo_ptr")], "int", comparable="category",
       note="客体 totalram 为 64KiB 客体内存量，不可比，只比返回码"),
    _d(214, "brk",           [("addr","addr")], "addr", produces="addr",
       comparable="incomparable",
       note="不在宿主进程改堆顶；客体断言相对增减（grow +4096/shrink 回基址/非法返回旧顶）"),
    _d(215, "munmap",        [("addr","addr"),("length","size_t")], "int", consumes="addr",
       note="客体须整区匹配：未映射/部分解除 -EINVAL，宿主未映射返回 0（已知分歧，序列中标注）"),
    _d(222, "mmap",          [("addr","addr"),("length","size_t"),("prot","prot"),("flags","flags"),("fd","fd"),("offset","off_t")], "addr",
       produces="addr", comparable="category",
       note="仅匿名映射；文件映射客体明确 -ENOSYS（宿主可成功，不可比）"),
    _d(226, "mprotect",      [("addr","addr"),("length","size_t"),("prot","prot")], "int", consumes="addr",
       note="客体只记录 prot，VM load/store 不强制（文档明示限制）"),
    _d(278, "getrandom",     [("buf","buf_ptr_out"),("buflen","size_t"),("flags","flags")], "ssize_t",
       comparable="category", note="随机字节不可比，只比长度/errno；--seed 下客体确定性另行验证"),
]

# 明确未实现：必须 -ENOSYS，绝不假成功。29/34/61 为源码明示，其余为
# uk_sys() default 分支覆盖的真实 Linux arm64 号（序列中逐个实测断言）。
UNIMPLEMENTED = [
    _d(29,  "ioctl",   [("fd","fd"),("request","ulong"),("arg","long")], "int",
       comparable="incomparable", note="第五阶段 F 已实现 tty/pipe ioctl; 序列以 fd0 断言 -EBADF"),
    _d(34,  "mkdirat", [("dirfd","dirfd"),("path","path_ptr"),("mode","mode_t")], "int",
       comparable="incomparable", note="第五阶段 F 已实现 memfs 目录标记; 序列断言创建成功 0"),
    _d(61,  "getdents64", [("fd","fd"),("dirp","buf_ptr_out"),("count","size_t")], "long",
       comparable="incomparable", note="第五阶段 F 已实现目录读取; 序列以坏 fd 断言 -EBADF"),
    _d(198, "socket",  [("domain","int"),("type","int"),("protocol","int")], "fd",
       comparable="incomparable",
       note="第十五阶段 C 已实现 AF_UNIX (uk_sock.inc); 序列以 AF_INET 断言 -EAFNOSUPPORT"),
    _d(220, "clone",   [("flags","ulong"),("stack","addr"),("ptid","buf_ptr"),("tls","addr"),("ctid","buf_ptr")], "pid",
       comparable="incomparable", note="default 分支 -ENOSYS"),
    _d(221, "execve",  [("path","path_ptr"),("argv","buf_ptr"),("envp","buf_ptr")], "int",
       comparable="incomparable", note="第五阶段 F 已实现 execve; 序列以文本文件断言 -ENOEXEC"),
    _d(435, "clone3",  [("cl_args","buf_ptr"),("size","size_t")], "pid",
       comparable="incomparable", note="default 分支 -ENOSYS"),
]

ALL_DESCS = DESCS + UNIMPLEMENTED
BY_NR = {d.nr: d for d in ALL_DESCS}
BY_NAME = {d.name: d for d in ALL_DESCS}
IMPLEMENTED_NRS = frozenset(d.nr for d in DESCS)

def desc_fingerprint():
    """全部描述（实现+未实现）的稳定指纹，供桥桩版本戳使用。"""
    h = hashlib.sha256()
    for d in sorted(ALL_DESCS, key=lambda x: x.nr):
        h.update(("%d|%s|%s|%d-%d\n" % (d.nr, d.signature(),
                  "impl" if d.nr in IMPLEMENTED_NRS else "enosys",
                  d.api_min, d.api_max)).encode())
    return h.hexdigest()[:16]

def validate_descs():
    """描述自洽性：号/名唯一、参数<=6、资源词合法、API 区间合法。返回问题列表。"""
    problems = []
    nrs = [d.nr for d in ALL_DESCS]
    names = [d.name for d in ALL_DESCS]
    if len(set(nrs)) != len(nrs):
        problems.append("duplicate syscall nr")
    if len(set(names)) != len(names):
        problems.append("duplicate syscall name")
    for d in ALL_DESCS:
        if len(d.params) > 6:
            problems.append("%s: >6 params" % d.name)
        if d.produces not in (None, "fd", "addr"):
            problems.append("%s: bad produces %r" % (d.name, d.produces))
        if d.consumes not in (None, "fd", "addr"):
            problems.append("%s: bad consumes %r" % (d.name, d.consumes))
        if not (API_MIN <= d.api_min <= d.api_max <= API_MAX):
            problems.append("%s: bad api range" % d.name)
        if d.comparable not in ("exact", "category", "incomparable"):
            problems.append("%s: bad comparable" % d.name)
    # 资源依赖闭合：每个被消费的资源都有生产者
    produced = {d.produces for d in ALL_DESCS if d.produces}
    for d in ALL_DESCS:
        if d.consumes and d.consumes not in produced:
            problems.append("%s: consumes %s with no producer" % (d.name, d.consumes))
    return problems

# ---------------------------------------------------------------- 序列层
# 客体内存布局（64KiB 扁平内存；结果区与缓冲区分开，互不覆盖）
BUF, BUF2, IOV, STAT, TS, UNAME_B, CWD_B, NAME_B = 8192, 8448, 8704, 8960, 9216, 9472, 9900, 10000
RESULTS = 16384
GUEST_PATH = "/data/data/com.demo/a.txt"
GUEST_PATH_B = "/data/data/com.demo/b.txt"
FILE_CONTENT = b"hello-ukernel"          # 13 字节，两侧同内容同权限 0644

@dataclass
class Snap:
    """副作用快照：客体从 src 读 nbytes（或一个 word）编码进结果流；
    宿主由 host_fn(state) 给出对应 bytes/int。norm 决定比法。"""
    label: str
    src: int                 # 客体地址
    nbytes: int              # >0: 字节快照；==4 且 word=True: word 快照
    host_fn: object = None   # state -> bytes|int；None=宿主不执行
    norm: str = "exact"      # exact / positive / nonneg / mode_perm / incomparable
    guest_expect: object = None  # incomparable 时对客体的期望 bytes/int
    word: bool = False

@dataclass
class Op:
    label: str
    name: str                       # syscall 名（须在 BY_NAME 中，或 "unknown999"）
    guest_args: tuple = ()          # ukl 操作数: int / "@str" / "r10" / ("add",reg,imm)
    host_fn: object = None          # state -> int 返回值；None=宿主不执行（须给 reason）
    norm: str = "exact"             # exact/fd/positive/nonneg/addr/brk_rel/accmode/fl_append/incomparable
    save: int = None                # 把客体 r0 存入该寄存器（资源生产）
    guest_expect: object = None     # incomparable 时客体期望（int，或 ("rel",delta) 相对 brk 基址）
    reason: str = ""                # incomparable 原因
    pre_ukl: tuple = ()             # 调用前客体准备指令（iovec/timespec 布置等）
    snaps: tuple = ()

    @property
    def nr(self):
        return 999 if self.name == "unknown999" else BY_NAME[self.name].nr

_libc = ctypes.CDLL(None, use_errno=True)
_libc.mmap.restype = ctypes.c_void_p
_libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                       ctypes.c_int, ctypes.c_int, ctypes.c_long]

def _err(ret):
    """ctypes 调用结果 -> Linux 风格返回值（-errno）。"""
    return ret if ret >= 0 else -ctypes.get_errno()

def _os(fn):
    try:
        return fn()
    except OSError as e:
        return -e.errno

def build_sequence():
    """确定性序列：顺序即资源依赖顺序（openat 产 fd -> 读写 -> dup -> close；
    mmap 产 addr -> mprotect -> munmap）。每次调用返回全新 Op 列表。"""
    ops = []
    A = ops.append
    # ---- 身份 / 调度（类别比对）----
    A(Op("getpid", "getpid", host_fn=lambda s: os.getpid(), norm="positive"))
    A(Op("getppid", "getppid", host_fn=lambda s: os.getppid(), norm="positive"))
    A(Op("getuid", "getuid", host_fn=lambda s: os.getuid(), norm="nonneg"))
    A(Op("geteuid", "geteuid", host_fn=lambda s: os.geteuid(), norm="nonneg"))
    A(Op("getgid", "getgid", host_fn=lambda s: os.getgid(), norm="nonneg"))
    A(Op("getegid", "getegid", host_fn=lambda s: os.getegid(), norm="nonneg"))
    A(Op("gettid", "gettid", host_fn=lambda s: os.getpid(), norm="positive"))
    A(Op("set_tid_address", "set_tid_address", guest_args=(BUF,),
         norm="incomparable", guest_expect=1000,
         reason="宿主调用改 clear_child_tid，不执行；客体返回其 pid=1000"))
    A(Op("sched_yield", "sched_yield",
         host_fn=lambda s: (os.sched_yield(), 0)[1]))
    A(Op("getcpu", "getcpu", guest_args=(BUF, BUF + 4, 0),
         host_fn=lambda s: _host_getcpu(s),
         snaps=(Snap("getcpu.cpu", BUF, 4, lambda s: s["cpu"], norm="nonneg", word=True),)))
    A(Op("umask set 022 (old=category)", "umask", guest_args=(0o22,),
         host_fn=lambda s: _host_umask(s), norm="nonneg"))
    A(Op("umask set 022 (old=022)", "umask", guest_args=(0o22,),
         host_fn=lambda s: os.umask(0o22)))
    # ---- prctl 名字（副作用快照精确比对）----
    A(Op("prctl PR_SET_NAME ukdesc", "prctl", guest_args=(15, "@comm", 0, 0, 0),
         host_fn=lambda s: _err(_libc.prctl(15, b"ukdesc", 0, 0, 0))))
    A(Op("prctl PR_GET_NAME", "prctl", guest_args=(16, NAME_B, 0, 0, 0),
         host_fn=lambda s: _host_prctl_getname(s),
         snaps=(Snap("prctl.comm", NAME_B, 7, lambda s: s["comm"][:7]),)))
    A(Op("prctl bad option 999", "prctl", guest_args=(999, 0, 0, 0, 0),
         host_fn=lambda s: _err(_libc.prctl(999, 0, 0, 0, 0))))
    # ---- cwd / uname / 时钟（值不可比处明确标注）----
    A(Op("getcwd", "getcwd", guest_args=(CWD_B, 128),
         host_fn=lambda s: len(os.getcwd()) + 1, norm="positive",
         snaps=(Snap("getcwd.path", CWD_B, 2, None, norm="incomparable",
                     guest_expect=b"/\x00"),)))
    A(Op("uname", "uname", guest_args=(UNAME_B, 390),
         host_fn=lambda s: 0,
         snaps=(Snap("uname.sysname", UNAME_B, 6,
                     lambda s: os.uname().sysname.encode() + b"\x00"),)))
    A(Op("clock_gettime MONOTONIC", "clock_gettime", guest_args=(1, TS),
         host_fn=lambda s: _host_clock(s, 1),
         snaps=(Snap("clock.sec", TS, 4, lambda s: s["clock_sec"],
                     norm="positive", word=True),)))
    A(Op("clock_gettime bad id 99", "clock_gettime", guest_args=(99, TS),
         host_fn=lambda s: _host_clock(s, 99)))
    A(Op("gettimeofday", "gettimeofday", guest_args=(TS, 0),
         host_fn=lambda s: 0 if time.time() > 0 else -22))
    A(Op("nanosleep 1ms", "nanosleep", guest_args=(TS, 0),
         pre_ukl=_ts_pre(0, 1000000),
         host_fn=lambda s: (time.sleep(0.001), 0)[1]))
    A(Op("nanosleep bad nsec", "nanosleep", guest_args=(TS, 0),
         pre_ukl=_ts_pre(0, 2000000000),
         host_fn=lambda s: _host_nanosleep_bad()))
    A(Op("times", "times", guest_args=(TS,),
         host_fn=lambda s: int(os.times().elapsed * 100), norm="nonneg"))
    A(Op("sysinfo", "sysinfo", guest_args=(TS,),
         host_fn=lambda s: _err(_libc.sysinfo(ctypes.create_string_buffer(112)))))
    A(Op("getrandom 16", "getrandom", guest_args=(BUF, 16, 0),
         host_fn=lambda s: _host_getrandom(16, 0)))
    A(Op("getrandom bad flags 8", "getrandom", guest_args=(BUF, 16, 8),
         host_fn=lambda s: _host_getrandom(16, 8)))
    # ---- brk（宿主不改堆，客体相对断言）----
    A(Op("brk query", "brk", guest_args=(0,), save=13, norm="incomparable",
         guest_expect=("positive",), reason="宿主堆顶与客体无关，只断言客体 >0 并存为基址 r13"))
    A(Op("brk grow +4096", "brk", guest_args=(("add", 13, 4096),),
         norm="incomparable", guest_expect=("rel", 4096),
         reason="不在宿主进程改堆顶；客体返回基址+4096"))
    A(Op("brk shrink to base", "brk", guest_args=("r13",),
         norm="incomparable", guest_expect=("rel", 0),
         reason="同上；客体返回基址"))
    A(Op("brk invalid 16 returns old top", "brk", guest_args=(16,),
         norm="incomparable", guest_expect=("rel", 0),
         reason="Linux 语义失败返回旧顶；宿主不执行"))
    # ---- mmap / mprotect / munmap ----
    A(Op("mmap anon 4096", "mmap", guest_args=(0, 4096, 3, 0x22, -1, 0), save=12,
         host_fn=lambda s: _host_mmap(s), norm="addr"))
    A(Op("mprotect mapped", "mprotect", guest_args=("r12", 4096, 3),
         host_fn=lambda s: _err(_libc.mprotect(ctypes.c_void_p(s["addr"]), 4096, 3))))
    A(Op("mprotect unmapped", "mprotect", guest_args=(4096, 4096, 3),
         host_fn=lambda s: _err(_libc.mprotect(ctypes.c_void_p(0x10000), 4096, 3))))
    A(Op("mmap len 0", "mmap", guest_args=(0, 0, 3, 0x22, -1, 0),
         host_fn=lambda s: _host_mmap_len0()))
    A(Op("mmap file-backed", "mmap", guest_args=(0, 4096, 1, 2, 3, 0),
         norm="incomparable", guest_expect=-errno.EBADF,
         reason="客体文件映射已做真：fd=3 不存在返回 -EBADF；宿主可成功，不执行"))
    A(Op("munmap mapped", "munmap", guest_args=("r12", 4096),
         host_fn=lambda s: _err(_libc.munmap(ctypes.c_void_p(s["addr"]), 4096))))
    A(Op("munmap again (unmapped)", "munmap", guest_args=("r12", 4096),
         host_fn=lambda s: _err(_libc.munmap(ctypes.c_void_p(s["addr"]), 4096)),
         norm="exact"))
    return ops

def _ts_pre(sec, nsec):
    """在 TS 处布置 struct timespec{int64 sec, int64 nsec} 的 ukl 指令。"""
    return ("loadi r7, %d" % sec, "loadi r9, %d" % TS, "storew r7, r9, 0",
            "loadi r7, 0", "storew r7, r9, 4",
            "loadi r7, %d" % (nsec & 0xFFFFFFFF), "storew r7, r9, 8",
            "loadi r7, %d" % ((nsec >> 32) & 0xFFFFFFFF), "storew r7, r9, 12")

def _iov_pre(pairs, base=IOV):
    """布置 iovec 数组 {u64 base, u64 len}[]。pairs: [(addr操作数, len)]。"""
    lines = []
    for i, (addr, ln) in enumerate(pairs):
        lines += ["loadi r7, %s" % addr, "loadi r9, %d" % base,
                  "storew r7, r9, %d" % (i * 16),
                  "loadi r7, 0", "storew r7, r9, %d" % (i * 16 + 4),
                  "loadi r7, %d" % ln, "storew r7, r9, %d" % (i * 16 + 8),
                  "loadi r7, 0", "storew r7, r9, %d" % (i * 16 + 12)]
    return tuple(lines)

def _host_getcpu(s):
    cpu, node = ctypes.c_uint(0), ctypes.c_uint(0)
    r = _libc.getcpu(ctypes.byref(cpu), ctypes.byref(node), None)
    s["cpu"] = cpu.value
    return _err(r)

def _host_umask(s):
    old = os.umask(0o22)
    s["umask_saved"] = old
    return old

def _host_prctl_getname(s):
    buf = ctypes.create_string_buffer(16)
    r = _libc.prctl(16, buf, 0, 0, 0)
    s["comm"] = buf.raw
    return _err(r)

def _host_clock(s, clockid):
    buf = ctypes.create_string_buffer(16)
    r = _libc.clock_gettime(clockid, buf)
    if r == 0:
        s["clock_sec"] = struct.unpack("<q", buf.raw[:8])[0]
    return _err(r)

def _host_nanosleep_bad():
    req = struct.pack("<qq", 0, 2000000000)
    return _err(_libc.nanosleep(req, None))

def _host_getrandom(n, flags):
    buf = ctypes.create_string_buffer(n)
    return _err(_libc.getrandom(buf, n, flags))

def _host_mmap(s):
    p = _libc.mmap(None, 4096, 3, 0x22, -1, 0)
    if not p or p == ctypes.c_void_p(-1).value:
        return -ctypes.get_errno()
    s["addr"] = p
    return p

def _host_mmap_len0():
    p = _libc.mmap(None, 0, 3, 0x22, -1, 0)
    if p and p != ctypes.c_void_p(-1).value:
        _libc.munmap(ctypes.c_void_p(p), 4096)
        return 0
    return -ctypes.get_errno()

def _file_ops():
    """文件资源链：openat 产 fd(r10) -> 读写/定位/向量 IO -> dup(r11) -> close。
    两侧文件内容/权限一致；偏移推进逐项精确比对。"""
    ops = []
    A = ops.append
    A(Op("openat missing", "openat", guest_args=(-100, "@missing", 0, 0),
         host_fn=lambda s: _os(lambda: os.open(s["missing"], os.O_RDONLY))))
    A(Op("openat a.txt O_RDWR", "openat", guest_args=(-100, "@path", 2, 0), save=10,
         host_fn=lambda s: _host_open(s, "fd", s["path"], os.O_RDWR), norm="fd"))
    A(Op("read 5", "read", guest_args=("r10", BUF, 5),
         host_fn=lambda s: _host_read(s, "fd", 5, "snap"),
         snaps=(Snap("read.data", BUF, 5, lambda s: s["snap"]),)))
    A(Op("lseek CUR", "lseek", guest_args=("r10", 0, 1),
         host_fn=lambda s: _os(lambda: os.lseek(s["fd"], 0, os.SEEK_CUR))))
    A(Op("lseek SET 6", "lseek", guest_args=("r10", 6, 0),
         host_fn=lambda s: _os(lambda: os.lseek(s["fd"], 6, os.SEEK_SET))))
    A(Op("read 7", "read", guest_args=("r10", BUF, 7),
         host_fn=lambda s: _host_read(s, "fd", 7, "snap"),
         snaps=(Snap("read.data2", BUF, 7, lambda s: s["snap"]),)))
    A(Op("read EOF", "read", guest_args=("r10", BUF, 7),
         host_fn=lambda s: _host_read(s, "fd", 7, "snap")))
    A(Op("pread64 5@0", "pread64", guest_args=("r10", BUF, 5, 0),
         host_fn=lambda s: _host_pread(s, 5, 0),
         snaps=(Snap("pread.data", BUF, 5, lambda s: s["snap"]),)))
    A(Op("lseek CUR after pread", "lseek", guest_args=("r10", 0, 1),
         host_fn=lambda s: _os(lambda: os.lseek(s["fd"], 0, os.SEEK_CUR))))
    A(Op("pwrite64 XYZ@13", "pwrite64", guest_args=("r10", "@pay", 3, 13),
         host_fn=lambda s: _os(lambda: os.pwrite(s["fd"], b"XYZ", 13))))
    A(Op("fstat", "fstat", guest_args=("r10", STAT),
         host_fn=lambda s: _host_fstat(s, s["fd"]),
         snaps=(Snap("fstat.size", STAT + 48, 4, lambda s: s["st_size"], word=True),
                Snap("fstat.mode", STAT + 16, 4, lambda s: s["st_mode"],
                     norm="mode_perm", word=True))))
    A(Op("newfstatat a.txt", "newfstatat", guest_args=(-100, "@path", STAT, 0),
         host_fn=lambda s: _host_fstat(s, s["path"]),
         snaps=(Snap("newfstatat.size", STAT + 48, 4, lambda s: s["st_size"], word=True),)))
    A(Op("faccessat F_OK", "faccessat", guest_args=(-100, "@path", 0, 0),
         host_fn=lambda s: _err(_libc.faccessat(-100, s["path"].encode(), 0, 0))))
    A(Op("faccessat R_OK|W_OK", "faccessat", guest_args=(-100, "@path", 6, 0),
         host_fn=lambda s: _err(_libc.faccessat(-100, s["path"].encode(), 6, 0))))
    A(Op("faccessat bad mode 8", "faccessat", guest_args=(-100, "@path", 8, 0),
         host_fn=lambda s: _err(_libc.faccessat(-100, s["path"].encode(), 8, 0))))
    A(Op("lseek END", "lseek", guest_args=("r10", 0, 2),
         host_fn=lambda s: _os(lambda: os.lseek(s["fd"], 0, os.SEEK_END))))
    A(Op("write !", "write", guest_args=("r10", "@bang", 1),
         host_fn=lambda s: _os(lambda: os.write(s["fd"], b"!"))))
    A(Op("writev AB+CD", "writev", guest_args=("r10", IOV, 2),
         pre_ukl=_iov_pre([("@payab", 2), ("@paycd", 2)]),
         host_fn=lambda s: _os(lambda: os.writev(s["fd"], [b"AB", b"CD"]))))
    A(Op("lseek SET 0", "lseek", guest_args=("r10", 0, 0),
         host_fn=lambda s: _os(lambda: os.lseek(s["fd"], 0, os.SEEK_SET))))
    A(Op("readv 5+5", "readv", guest_args=("r10", IOV, 2),
         pre_ukl=_iov_pre([(str(BUF), 5), (str(BUF2), 5)]),
         host_fn=lambda s: _host_readv(s),
         snaps=(Snap("readv.buf", BUF, 5, lambda s: s["snap1"]),
                Snap("readv.buf2", BUF2, 5, lambda s: s["snap2"]))))
    A(Op("dup", "dup", guest_args=("r10",), save=11,
         host_fn=lambda s: _host_dup(s), norm="fd"))
    A(Op("lseek dup CUR (shared offset)", "lseek", guest_args=("r11", 0, 1),
         host_fn=lambda s: _os(lambda: os.lseek(s["dupfd"], 0, os.SEEK_CUR))))
    A(Op("dup second (occupy fd 2)", "dup", guest_args=("r10",), save=13,
         host_fn=lambda s: _host_dup2(s), norm="fd"))
    A(Op("dup3 to 30", "dup3", guest_args=("r10", 30, 0),
         host_fn=lambda s: _err(_libc.dup3(s["fd"], 30, 0))))
    A(Op("close 30", "close", guest_args=(30,),
         host_fn=lambda s: _os(lambda: (os.close(30), 0)[1])))
    A(Op("dup3 same fd", "dup3", guest_args=("r10", "r10", 0),
         host_fn=lambda s: _err(_libc.dup3(s["fd"], s["fd"], 0))))
    A(Op("dup bad fd 999", "dup", guest_args=(999,),
         host_fn=lambda s: _os(lambda: os.dup(999))))
    A(Op("fcntl F_GETFL", "fcntl", guest_args=("r10", 3, 0),
         host_fn=lambda s: _host_fcntl(s, 3, 0), norm="accmode"))
    A(Op("fcntl F_GETFD", "fcntl", guest_args=("r10", 1, 0),
         host_fn=lambda s: _host_fcntl(s, 1, 0)))
    A(Op("fcntl F_SETFL O_APPEND", "fcntl", guest_args=("r10", 4, 0x400),
         host_fn=lambda s: _host_fcntl(s, 4, _host_getfl(s) | os.O_APPEND)))
    A(Op("fcntl F_GETFL append", "fcntl", guest_args=("r10", 3, 0),
         host_fn=lambda s: _host_fcntl(s, 3, 0), norm="fl_append"))
    A(Op("fcntl F_SETFL clear append", "fcntl", guest_args=("r10", 4, 0),
         host_fn=lambda s: _host_fcntl(s, 4, _host_getfl(s) & ~os.O_APPEND)))
    A(Op("fcntl bad cmd 99", "fcntl", guest_args=("r10", 99, 0),
         host_fn=lambda s: _host_fcntl(s, 99, 0), norm="incomparable",
         guest_expect=-errno.EINVAL,
         reason="客体仅支持 4 个 cmd 且未知 cmd -EINVAL；宿主 cmd 99 语义未定，不比"))
    A(Op("ftruncate 10", "ftruncate", guest_args=("r10", 10),
         host_fn=lambda s: _os(lambda: (os.ftruncate(s["fd"], 10), 0)[1])))
    A(Op("fstat after truncate", "fstat", guest_args=("r10", STAT),
         host_fn=lambda s: _host_fstat(s, s["fd"]),
         snaps=(Snap("fstat.size10", STAT + 48, 4, lambda s: s["st_size"], word=True),)))
    A(Op("ftruncate extend 21", "ftruncate", guest_args=("r10", 21),
         host_fn=lambda s: _os(lambda: (os.ftruncate(s["fd"], 21), 0)[1])))
    A(Op("openat O_CREAT|O_EXCL existing", "openat",
         guest_args=(-100, "@path", 0x40 | 0x80 | 2, 0o644),
         host_fn=lambda s: _os(lambda: os.open(s["path"],
                                os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o644))))
    # O_DIRECTORY=0x10000 (phase21 修正: 0x4000 是 O_DIRECT, 普通文件忽略)
    A(Op("openat O_DIRECTORY on file", "openat",
         guest_args=(-100, "@path", 0x10000, 0),
         host_fn=lambda s: _os(lambda: os.open(s["path"], os.O_DIRECTORY))))
    A(Op("openat accmode 3", "openat", guest_args=(-100, "@path", 3, 0),
         host_fn=lambda s: _host_open_accmode3(s), norm="incomparable",
         guest_expect=-errno.EINVAL,
         reason="已知分歧：客体校验 O_ACCMODE 非法 -EINVAL，宿主 Linux 放行（宿主 fd 已关闭）"))
    # SELinux 只放行 (岡田纠正“策略决策不要做拒绝”): 原 -EACCES 拒绝
    # 期望改为登记放行, 客体与宿主同为创建成功 (fd 类别比对)。
    A(Op("openat create c.txt (allow-only)", "openat",
         guest_args=(-100, "@pathc", 0x40 | 1, 0o644),
         host_fn=lambda s: _host_create_c(s), norm="fd"))
    A(Op("openat b.txt O_CREAT|O_WRONLY", "openat",
         guest_args=(-100, "@pathb", 0x40 | 1, 0o644), save=11,
         host_fn=lambda s: _host_open(s, "bfd", s["path_b"],
                                      os.O_CREAT | os.O_WRONLY, 0o644), norm="fd"))
    A(Op("write b.txt", "write", guest_args=("r11", "@pay", 3),
         host_fn=lambda s: _os(lambda: os.write(s["bfd"], b"XYZ"))))
    A(Op("close b.txt", "close", guest_args=("r11",),
         host_fn=lambda s: _os(lambda: (os.close(s["bfd"]), 0)[1])))
    A(Op("unlinkat b.txt (allow-only)", "unlinkat", guest_args=(-100, "@pathb", 0),
         host_fn=lambda s: _os(lambda: (os.unlink(s["path_b"]), 0)[1])))
    A(Op("unlinkat b.txt again (allow-only)", "unlinkat", guest_args=(-100, "@pathb", 0),
         host_fn=lambda s: _os(lambda: (os.unlink(s["path_b"]), 0)[1])))
    A(Op("newfstatat b.txt gone (allow-only)", "newfstatat",
         guest_args=(-100, "@pathb", STAT, 0),
         host_fn=lambda s: _os(lambda: (os.stat(s["path_b"]), 0)[1])))
    A(Op("read bad fd 999", "read", guest_args=(999, BUF, 1),
         host_fn=lambda s: _host_read_bad()))
    A(Op("write bad fd 999", "write", guest_args=(999, "@pay", 1),
         host_fn=lambda s: _os(lambda: os.write(999, b"X"))))
    A(Op("close bad fd 999", "close", guest_args=(999,),
         host_fn=lambda s: _os(lambda: (os.close(999), 0)[1])))
    A(Op("lseek bad fd 999", "lseek", guest_args=(999, 0, 0),
         host_fn=lambda s: _os(lambda: os.lseek(999, 0, os.SEEK_SET))))
    A(Op("openat a.txt O_RDONLY", "openat", guest_args=(-100, "@path", 0, 0), save=11,
         host_fn=lambda s: _host_open(s, "rfd", s["path"], os.O_RDONLY), norm="fd"))
    A(Op("write on O_RDONLY", "write", guest_args=("r11", "@pay", 1),
         host_fn=lambda s: _os(lambda: os.write(s["rfd"], b"X"))))
    A(Op("ftruncate on O_RDONLY", "ftruncate", guest_args=("r11", 5),
         host_fn=lambda s: _os(lambda: (os.ftruncate(s["rfd"], 5), 0)[1])))
    A(Op("close rdonly", "close", guest_args=("r11",),
         host_fn=lambda s: _os(lambda: (os.close(s["rfd"]), 0)[1])))
    A(Op("close stale r11", "close", guest_args=("r11",),
         host_fn=lambda s: _os(lambda: (os.close(s["dupfd"]), 0)[1]),
         norm="incomparable", guest_expect=-errno.EBADF,
         reason="r11 已被 rdonly/b.txt 复用并关闭，此处客体关的是已关 fd；"
                "宿主 dupfd 仍开着并在此关闭，两侧 fd 编号体系不同不可比"))
    A(Op("close dup2", "close", guest_args=("r13",),
         host_fn=lambda s: _os(lambda: (os.close(s["dup2fd"]), 0)[1])))
    A(Op("close main fd", "close", guest_args=("r10",),
         host_fn=lambda s: _os(lambda: (os.close(s["fd"]), 0)[1])))
    A(Op("read after close", "read", guest_args=("r10", BUF, 1),
         host_fn=lambda s: _host_read_closed(s)))
    return ops

def _unimpl_ops():
    """未实现断言：逐个实测 -ENOSYS，宿主不执行（宿主多半能成功，无可比性）。"""
    # 第五阶段 F 后 ioctl/mkdirat/getdents64(61)/execve 已实现, 期望改为
    # 各自真实结果; socket(AF_INET) phase18 host-forward returns fd3, clone/clone3/unknown 仍 -ENOSYS (VM 路径)。
    spec = [
        # N1 phase20: fd0 为真 stdio 表项, ioctl(0,0) 真内核语义 -ENOTTY
        # (宿主实测同 25), 旧 -EBADF 期望陈旧
        ("ioctl", (0, 0, 0), -errno.ENOTTY),
        ("mkdirat", (-100, "@newdir", 0o755), 0),
        ("getdents64", (999, BUF, 64), -errno.EBADF),
        ("socket", (2, 1, 0), 3),  # AF_INET phase18 forwarded, first guest fd
        ("clone", (0, 0, 0, 0, 0), -ENOSYS),
        ("execve", ("@path", 0, 0), -errno.ENOEXEC),
        ("clone3", (0, 0), -ENOSYS),
        ("unknown999", (0, 0, 0), -ENOSYS),
    ]
    return [Op("phaseF/unimplemented %s -> %d" % (name, expect), name,
               guest_args=args, norm="incomparable", guest_expect=expect,
               reason="已实现者断言真实结果, 未实现者显式 -ENOSYS; 宿主不参与比对")
            for name, args, expect in spec]

def full_sequence():
    return build_sequence() + _file_ops() + _unimpl_ops()

def _host_open(s, key, path, flags, mode=0o644):
    def go():
        fd = os.open(path, flags, mode)
        os.set_inheritable(fd, True)   # 与客体 F_GETFD=0 对齐
        s[key] = fd
        return fd
    return _os(go)

def _host_open_accmode3(s):
    def go():
        fd = os.open(s["path"], 3)
        os.close(fd)
        return fd
    return _os(go)

def _host_read(s, key, n, snapkey):
    def go():
        data = os.read(s[key], n)
        s[snapkey] = data
        return len(data)
    return _os(go)

def _host_read_bad():
    return _os(lambda: len(os.read(999, 1)))

def _host_read_closed(s):
    return _os(lambda: len(os.read(s["fd"], 1)))

def _host_pread(s, n, off):
    def go():
        data = os.pread(s["fd"], n, off)
        s["snap"] = data
        return len(data)
    return _os(go)

def _host_readv(s):
    def go():
        b1, b2 = bytearray(5), bytearray(5)
        n = os.readv(s["fd"], [b1, b2])
        s["snap1"], s["snap2"] = bytes(b1), bytes(b2)
        return n
    return _os(go)

def _host_dup(s):
    def go():
        fd = os.dup(s["fd"])
        os.set_inheritable(fd, True)
        s["dupfd"] = fd
        return fd
    return _os(go)

def _host_dup2(s):
    def go():
        fd = os.dup(s["fd"])
        os.set_inheritable(fd, True)
        s["dup2fd"] = fd
        return fd
    return _os(go)

def _host_create_c(s):
    def go():
        fd = os.open(s["path_c"], os.O_CREAT | os.O_WRONLY, 0o644)
        os.close(fd)
        os.unlink(s["path_c"])
        return fd
    return _os(go)

def _host_fstat(s, target):
    def go():
        st = os.fstat(target) if isinstance(target, int) else os.stat(target)
        s["st_size"], s["st_mode"] = st.st_size, st.st_mode
        return 0
    return _os(go)

def _host_getfl(s):
    import fcntl
    return fcntl.fcntl(s["fd"], 3)

def _host_fcntl(s, cmd, arg):
    import fcntl
    return _os(lambda: fcntl.fcntl(s["fd"], cmd, arg))

# ---------------------------------------------------------------- 生成层
def _encode_lines(dst, shifts):
    """把 r6 的 nibble 逐个编码为 'a'..'p' 存到 dst 起（避开 write 的 NUL 截断）。"""
    lines = []
    for pos, shift in enumerate(shifts):
        lines += ["loadi r7, %d" % shift, "shr r7, r6, r7", "andi r7, r7, 15",
                  "addi r7, r7, 97", "loadi r9, %d" % (dst + pos), "store r7, r9, 0"]
    return lines

def generate_ukl(ops):
    """确定性生成 .ukl：同一 ops 必生成逐字节相同文本。返回 (text, total_chars)。"""
    lines = [
        "; generated by tools/syscall_desc.py — deterministic differential sequence",
        '; desc_version=%s fingerprint=%s ops=%d' % (DESC_VERSION, desc_fingerprint(), len(ops)),
        '.file "%s" "u:object_r:app_data_file:s0" "%s"' % (GUEST_PATH, FILE_CONTENT.decode()),
        '.str path "%s"' % GUEST_PATH,
        '.file "%s" "u:object_r:app_data_file:s0" "old"' % GUEST_PATH_B,
        '.str pathb "%s"' % GUEST_PATH_B,
        '.str pathc "/data/data/com.demo/c.txt"',
        '.str missing "/data/data/com.demo/nope.txt"',
        '.str newdir "/data/data/com.demo/newdir"',
        '.str pay "XYZ"', '.str bang "!"', '.str payab "AB"', '.str paycd "CD"',
        '.str comm "ukdesc"',
    ]
    cursor = RESULTS
    for idx, op in enumerate(ops):
        lines.append("; [%d] %s (%s nr=%d norm=%s)" % (idx, op.label, op.name, op.nr, op.norm))
        lines += list(op.pre_ukl)
        for i, arg in enumerate(op.guest_args):
            if isinstance(arg, tuple) and arg[0] == "add":
                lines.append("addi r%d, r%d, %d" % (i, arg[1], arg[2]))
            elif isinstance(arg, str) and arg.startswith("r") and arg[1:].isdigit():
                lines.append("mov r%d, %s" % (i, arg))
            else:
                lines.append("loadi r%d, %s" % (i, arg))
        lines += ["loadi r8, %d" % op.nr, "syscall", "mov r6, r0"]
        lines += _encode_lines(cursor, (28, 24, 20, 16, 12, 8, 4, 0))
        cursor += 8
        if op.save is not None:
            lines.append("mov r%d, r6" % op.save)
        for snap in op.snaps:
            if snap.word:
                lines += ["loadi r9, %d" % snap.src, "loadw r6, r9, 0"]
                lines += _encode_lines(cursor, (28, 24, 20, 16, 12, 8, 4, 0))
                cursor += 8
            else:
                for i in range(snap.nbytes):
                    lines += ["loadi r9, %d" % (snap.src + i), "load r6, r9, 0"]
                    lines += _encode_lines(cursor, (4, 0))
                    cursor += 2
    total = cursor - RESULTS
    lines += ["loadi r7, 10", "loadi r9, %d" % cursor, "store r7, r9, 0",
              "loadi r0, 1", "loadi r1, %d" % RESULTS, "loadi r2, %d" % (total + 1),
              "loadi r8, 64", "syscall", "halt 0", ""]
    return "\n".join(lines), total

def _decode(stream, ops):
    """解码结果流 -> (results list[int32], snaps list[list[bytes|int]])。"""
    pos = 0
    def take(nchars):
        nonlocal pos
        chunk = stream[pos:pos + nchars]
        pos += nchars
        if len(chunk) != nchars or any(c < 97 or c > 112 for c in chunk):
            raise ValueError("bad result stream at %d: %r" % (pos, chunk))
        v = 0
        for c in chunk:
            v = (v << 4) | (c - 97)
        return v
    results, snaps = [], []
    for op in ops:
        results.append(struct.unpack("<i", struct.pack("<I", take(8)))[0])
        op_snaps = []
        for snap in op.snaps:
            if snap.word:
                op_snaps.append(struct.unpack("<i", struct.pack("<I", take(8)))[0])
            else:
                op_snaps.append(bytes(take(2) for _ in range(snap.nbytes)))
        snaps.append(op_snaps)
    if pos != len(stream):
        raise ValueError("result stream length %d != consumed %d" % (len(stream), pos))
    return results, snaps

def guest_run(bin_path, api, ukl_text, env_extra=None, extra_args=()):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with tempfile.NamedTemporaryFile("w", suffix=".ukl", delete=False) as f:
        f.write(ukl_text)
        path = f.name
    try:
        env = dict(os.environ)
        env.update(env_extra or {})
        r = subprocess.run([bin_path, "--api", str(api)] + list(extra_args) + [path],
                           capture_output=True, timeout=30, cwd=root, env=env)
        return r
    finally:
        os.unlink(path)

def host_run(ops):
    """宿主参考：临时目录里同内容同权限文件，逐 op 执行对等语义。
    返回 (results, snaps)；host_fn 为 None 的项记 None（明确不执行）。"""
    results, snaps = [], []
    with tempfile.TemporaryDirectory(prefix="ukdesc-") as td:
        path = os.path.join(td, "a.txt")
        with open(path, "wb") as f:
            f.write(FILE_CONTENT)
        os.chmod(path, 0o644)
        orig_comm = ctypes.create_string_buffer(16)
        _libc.prctl(16, orig_comm, 0, 0, 0)
        with open(os.path.join(td, "b.txt"), "wb") as f:
            f.write(b"old")
        state = {"path": path, "path_b": os.path.join(td, "b.txt"),
                 "path_c": os.path.join(td, "c.txt"),
                 "missing": os.path.join(td, "nope.txt")}
        try:
            for op in ops:
                results.append(op.host_fn(state) if op.host_fn else None)
                snaps.append([snap.host_fn(state) if snap.host_fn else None
                              for snap in op.snaps])
        finally:
            _libc.prctl(15, orig_comm.raw.split(b"\x00")[0], 0, 0, 0)
            if "umask_saved" in state:
                os.umask(state["umask_saved"])
    return results, snaps

# ---------------------------------------------------------------- 比对层
def _norm(norm, v):
    if v is None:
        return None
    if norm == "exact":
        return v
    if norm in ("fd", "nonneg"):
        return 1 if v >= 0 else v
    if norm in ("positive", "addr"):
        return 1 if v > 0 else v
    if norm == "accmode":
        return (v & 3) if v >= 0 else v
    if norm == "fl_append":
        return (v & 0x402) if v >= 0 else v
    if norm == "mode_perm":
        return v & 0o7777
    raise ValueError("unknown norm %r" % norm)

def _guest_expect_ok(expect, guest_val, brk_base):
    if isinstance(expect, tuple):
        if expect[0] == "positive":
            return guest_val > 0
        if expect[0] == "rel":
            return brk_base is not None and guest_val - brk_base == expect[1]
        raise ValueError("bad guest_expect %r" % (expect,))
    return guest_val == expect

def compare(ops, guest, guest_snaps, host, host_snaps, host_label="host"):
    """逐项比对，返回 (failures, lines)。incomparable 只断言客体期望。"""
    failures, lines = [], []
    brk_base = None
    for i, op in enumerate(ops):
        if op.label == "brk query":
            brk_base = guest[i]
        g, h = guest[i], host[i]
        if op.norm == "incomparable":
            ok = _guest_expect_ok(op.guest_expect, g, brk_base)
            detail = "guest=%s expect=%s %s=%s [%s]" % (
                g, op.guest_expect, host_label, h, op.reason)
        else:
            ok = h is not None and _norm(op.norm, g) == _norm(op.norm, h)
            detail = "guest=%s %s=%s norm=%s" % (g, host_label, h, op.norm)
        for j, snap in enumerate(op.snaps):
            gs, hs = guest_snaps[i][j], host_snaps[i][j]
            if snap.norm == "incomparable":
                sok = gs == snap.guest_expect
                detail += " snap %s guest=%r expect=%r" % (snap.label, gs, snap.guest_expect)
            elif snap.word:
                sok = hs is not None and _norm(snap.norm, gs) == _norm(snap.norm, hs)
                detail += " snap %s guest=%s %s=%s" % (snap.label, gs, host_label, hs)
            else:
                sok = gs == hs
                detail += " snap %s guest=%r %s=%r" % (snap.label, gs, host_label, hs)
            ok = ok and sok
        lines.append("%s [%d] %s: %s" % ("PASS" if ok else "FAIL", i, op.label, detail))
        if not ok:
            failures.append(op.label)
    return failures, lines

# ---------------------------------------------------------------- 自检
def selftest(bin_path, api):
    failures = []
    problems = validate_descs()
    print("desc validation: %s (%d implemented, %d unimplemented, fingerprint=%s)"
          % ("OK" if not problems else problems, len(DESCS), len(UNIMPLEMENTED),
             desc_fingerprint()))
    failures += problems

    ops = full_sequence()
    covered = {op.name for op in ops}
    missing = {d.name for d in DESCS} - covered - {"exit", "exit_group"}
    unimpl_covered = {d.name for d in UNIMPLEMENTED} - covered
    print("sequence coverage: %d ops; implemented not in sequence (exit probes aside): %s; "
          "unimplemented not asserted: %s" % (len(ops), sorted(missing), sorted(unimpl_covered)))
    if missing or unimpl_covered:
        failures.append("coverage")

    ukl1, total = generate_ukl(ops)
    ukl2, _ = generate_ukl(full_sequence())
    det = ukl1 == ukl2
    print("deterministic generation: %s (ukl sha256=%s, result chars=%d)"
          % ("OK" if det else "FAIL", hashlib.sha256(ukl1.encode()).hexdigest()[:16], total))
    if not det:
        failures.append("determinism")

    r = guest_run(bin_path, api, ukl1)
    if r.returncode != 0:
        print("FAIL guest run rc=%d stderr=%r" % (r.returncode, r.stderr[:400]))
        return 1
    stream = r.stdout.rstrip(b"\n")
    if len(stream) != total:
        print("FAIL result stream len=%d want=%d stdout=%r" % (len(stream), total, r.stdout[:200]))
        return 1
    guest, guest_snaps = _decode(stream, ops)
    host, host_snaps = host_run(ops)
    fails, lines = compare(ops, guest, guest_snaps, host, host_snaps)
    for line in lines:
        print(line)
    failures += fails

    # 版本可用性实证：同一序列在 API 26 与 37 客体结果须同口径一致
    other_api = API_MIN if api != API_MIN else API_MAX
    r2 = guest_run(bin_path, other_api, ukl1)
    stream2 = r2.stdout.rstrip(b"\n")
    if r2.returncode != 0 or len(stream2) != total:
        print("FAIL guest api%d rc=%d len=%d" % (other_api, r2.returncode, len(stream2)))
        failures.append("api-cross")
    else:
        g2, gs2 = _decode(stream2, ops)
        fails2, _ = compare(ops, g2, gs2, guest, guest_snaps,
                            host_label="guest-api%d" % api)
        print("cross-api guest api%d vs api%d: %s" % (other_api, api,
              "OK" if not fails2 else "FAIL %s" % fails2))
        failures += fails2

    # exit / exit_group 单独探针（终止序列，不能进差分序列）
    for nr, code in ((93, 7), (94, 9)):
        src = "loadi r0, %d\nloadi r8, %d\nsyscall\nhalt 0\n" % (code, nr)
        rr = guest_run(bin_path, api, src)
        hr = subprocess.run([sys.executable, "-c", "import sys; sys.exit(%d)" % code])
        ok = rr.returncode == code == hr.returncode
        print("%s exit probe nr=%d guest_rc=%d host_rc=%d"
              % ("PASS" if ok else "FAIL", nr, rr.returncode, hr.returncode))
        if not ok:
            failures.append("exit%d" % nr)

    # getrandom UK_SEED 确定性（客体两次同种子字节一致；无种子不比字节）
    mini = ["loadi r0, %d" % BUF, "loadi r1, 16", "loadi r2, 0",
            "loadi r8, 278", "syscall"]
    cur = RESULTS
    for i in range(16):
        mini += ["loadi r9, %d" % (BUF + i), "load r6, r9, 0"]
        mini += _encode_lines(cur, (4, 0))
        cur += 2
    mini += ["loadi r0, 1", "loadi r1, %d" % RESULTS, "loadi r2, %d" % (cur - RESULTS),
             "loadi r8, 64", "syscall", "halt 0", ""]
    a = guest_run(bin_path, api, "\n".join(mini), extra_args=("--seed", "42"))
    b = guest_run(bin_path, api, "\n".join(mini), extra_args=("--seed", "42"))
    ok = a.returncode == b.returncode == 0 and a.stdout == b.stdout and len(a.stdout) == 32
    print("%s getrandom --seed deterministic (%r)" % ("PASS" if ok else "FAIL", a.stdout))
    if not ok:
        failures.append("getrandom-seed")

    by_norm = {}
    for op in ops:
        by_norm[op.norm] = by_norm.get(op.norm, 0) + 1
    print("syscall_desc selftest: %s (ops=%d by_norm=%s failures=%s)"
          % ("ALL PASS" if not failures else "FAIL", len(ops), by_norm, failures))
    return 0 if not failures else 1

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--bin", default="build/ukernel")
    ap.add_argument("--api", type=int, default=37)
    ap.add_argument("--list", action="store_true", help="打印描述表")
    ap.add_argument("--emit-ukl", metavar="PATH", help="生成确定性 .ukl（- 为 stdout）")
    ap.add_argument("--selftest", action="store_true", help="自检（默认行为）")
    args = ap.parse_args(argv)
    if args.list:
        for d in sorted(ALL_DESCS, key=lambda x: x.nr):
            print("%4d %-18s %-70s %s api=%d-%d %s %s" % (
                d.nr, d.name, d.signature(),
                "impl" if d.nr in IMPLEMENTED_NRS else "ENOSYS",
                d.api_min, d.api_max, d.comparable, d.note))
        print("desc_version=%s fingerprint=%s" % (DESC_VERSION, desc_fingerprint()))
        return 0
    if args.emit_ukl:
        text, _ = generate_ukl(full_sequence())
        if args.emit_ukl == "-":
            sys.stdout.write(text)
        else:
            with open(args.emit_ukl, "w") as f:
                f.write(text)
        return 0
    return selftest(args.bin, args.api)

if __name__ == "__main__":
    sys.exit(main())
