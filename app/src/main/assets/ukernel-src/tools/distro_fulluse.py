#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""distro_fulluse.py — 第十八阶段: 发行版完整使用七面规格与宿主模型。

口径 (batch-025): Alpine/Ubuntu/Debian 不只要能跑、要完整能跑和
使用, 冒烟不算。七面: 包管理 / 工具链 / 网络DNS / 用户权限 /
init服务 / 证书时区locale / 完整场景。本模块是宿主侧可执行的规格
模型 (resolv.conf 注入、服务确定语义、包锁、conffile 策略、官方
校验数据登记), 门禁 tests/distro_fulluse_phase18_check.py 用真实
rootfs (build/rootfs, 官方源+哈希链, tools/rootfs_fetch.py) 在
ukernel 终端与 QEMU linux-user 对照下逐面真实执行宿主可验部分。

诚实边界: 宿主门禁通过 != 完整使用已真机验证。真机 (Android app
上下文 seccomp/SELinux/网络权限/W^X) 未验; 无网络时 apk/apt 在线
装包未验; 工具链 gcc/python3 不在现 rootfs 基线内 (需装包),
不冒充已可用。QEMU 只作行为对照不并入代码 (batch-033 许可逐
文件: syscall.c GPL-2.0-or-later, elfload.c 无声明行只借行为,
linux-user 接受 GPLv2-only 贡献须逐文件评估)。
"""
import base64
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import urllib.request

# 官方校验数据 (研究批次实测, 与本仓现钉 rootfs 版本分开登记不混用):
# batch-026 Alpine 3.24.4 / batch-027 Ubuntu 24.04.5 / batch-028
# Debian mmdebstrap 生成规格 (实际生成未做)。本仓现钉: Alpine
# 3.22.2 / Ubuntu 24.04.3 / Debian 13.8 组装 (rootfs_fetch.py)。
OFFICIAL_PINS = {
    "alpine": {"research": {"version": "3.24.4", "size": 4029843,
                            "sha256": "4b14c18f7e90a063b61462ea1462a5732c"
                                      "154bf6adad594974fe6487cd98a8de",
                            "entries": 515, "batch": "026"},
               "tree": {"version": "3.22.2", "branch": "v3.22"}},
    "ubuntu": {"research": {"version": "24.04.5", "size": 29936675,
                            "sha256": "a91d5a93010193712d346d761372b7c9"
                                      "db6dfcf093893161c64ca107f05914f2",
                            "entries": 3413, "batch": "027"},
               "tree": {"version": "24.04.3", "codename": "noble"}},
    "debian": {"research": {"version": "trixie (mmdebstrap 生成规格, "
                                        "实际生成未做)", "batch": "028",
                            "variant": "standard 或 minbase+include 二选一写死",
                            "mode": "构建机 unshare / guest 内 proot",
                            "pin": "钉 suite 代号 trixie + snapshot 时间点"},
               "tree": {"version": "13.8", "codename": "trixie"}},
}

# 终端/tmux (batch-034, tmux 85f6027): 本体 ISC 式许可 (COPYING
# 13 行) 与 ukernel GPL-3.0-or-later 无冲突, 保留声明可并入/借鉴;
# compat.h (489 行) ISC, Nicholas Marriott, 是 compat 层总开关;
# compat/ 子目录清单拉取超时未取得, BSD 变体逐文件许可未销账,
# 不冒充已核。bionic 缺口 (imsg/strlcpy 类) 正是 compat 补的面,
# ukernel 终端层自带 tmux 时 compat 选择即 bionic 缺口差分检查表。
# 安卓层用户态口径不变: tmux 在 ukernel 终端会话内执行
# (tests/tmux_phase15_check.py 三发行版真跑), rootfs 只是文件来源。
TMUX_LICENSE = {"pin": "85f6027", "body": "ISC (COPYING)",
                "compat_h": "ISC, Nicholas Marriott, 489 lines",
                "compat_dir": "逐文件未销账 (清单拉取超时)"}

# 安卓层用户态执行总原则 (batch-035, 岡田纠正口径): guest 程序在
# ukernel 模拟层执行 (arm64 直调/解释或 x86 翻译), syscall 进
# dispatcher 分类 (模拟层自答/转发 host 且放行/确定失败); 文件
# 系统是模拟 guest 视图 (路径虚拟化/属主权限/设备节点/proc/sys/
# dev 全由模拟层呈现), rootfs 只是初始文件来源, 不依赖 host
# chroot/proot 路径重写。判定标准: 安卓层用户态完整使用成立,
# 差分在 ukernel 里跑; batch-026/027/028 下载验证是文件来源
# 核对, 不构成能跑证据。七面落点: 包管理 guest 程序在模拟层跑
# (锁靠模拟 flock/fcntl, 签名 guest 内验模拟层不代验); 工具链
# 编译产 guest 代码再在模拟层运行; resolv.conf 模拟层注入更新;
# uid0/sudo/su 全模拟视图 host 恒 app uid; 服务模型模拟 PID1
# 回收/日志落 guest 文件/自启清单会话存储; 注入文件与包更新
# 共存、guest 时钟与 host 同步由模拟层维护; 常用软件逐个模拟
# 层验。差分场景七条 + 负例 (坏签名/篡改/snap 确定失败) 全在
# 模拟层给确定形态 (batch-035 §3)。
EXEC_PRINCIPLE = {
    "layer": "安卓层用户态 ukernel 模拟层",
    "rootfs_role": "文件来源 (初始内容), 非运行依托",
    "fs": "模拟 guest 视图, 不借 host chroot/proot",
    "judge": "差分在 ukernel 里跑, 不以别处解包能跑为准",
    "batch": "035",
}

SEVEN_FACES = ("包管理", "工具链", "网络DNS", "用户权限", "init服务",
               "证书时区locale", "完整场景")

# 每面: 规格要点 (batch-025) + 宿主可验 / 待真机或联网 分界。
FACE_SPEC = {
    "包管理": {
        "alpine": "apk 签名索引+包, 密钥 /etc/apk/keys, repositories 钉"
                  "具体分支; apk-tools 3 选项缩写坑脚本写全名; 数据库"
                  "锁并发排队; 中断 apk fix/audit; 安装脚本调 "
                  "rc-service/adduser/modprobe 逐个兜底不整体失败",
        "debian": "apt 选包 + dpkg maintainer 脚本幂等非交互, debconf "
                  "noninteractive 预置; InRelease+哈希链, signed-by; "
                  "dpkg/apt 锁分开, 中断 dpkg --configure -a/--audit; "
                  "conffile 预置 force-confold/confdef",
        "ubuntu": "同 Debian + deb822 .sources 与 .list 并存; snap 相关"
                  "包确定失败不挂死; apt-daily timer 不假装在跑",
        "host_verifiable": "包管理器版本/数据库查询/仓库钉版/密钥与 "
                           "keyring 在场/锁模型/本地 .deb 元数据",
        "pending": "在线 apk update/apt update 签名链与装包 (需网络+"
                   "guest 网络面), maintainer 脚本全程 (需装包实测)",
    },
    "工具链": {
        "spec": "gcc/clang 产 guest 架构代码 rootfs 内自洽; make/cmake "
                "jobserver+mtime 粒度; python wheel 平台标签对齐 libc "
                "(musllinux/manylinux); git 锁/fsync; shell 作业控制/"
                "编辑器终端/ssh/curl TLS/tar 稀疏与 xattr",
        "host_verifiable": "基线工具在场与缺失如实登记, shell 管道/"
                           "awk/sed/grep/tar 真实执行",
        "pending": "装 build-base/gcc/python3/git 后编译运行自举项目",
    },
    "网络DNS": {
        "spec": "resolv.conf 由 ukernel 注入随 Android 网络变化更新, "
                "防包升级覆盖 (重注入+记录); TLS 证书链与系统时间; "
                "IPv4/IPv6 双栈 getaddrinfo 顺序; localhost 端口"
                "可见性与冲突错误形态; INTERNET 权限/VPN 边界",
        "host_verifiable": "注入模型生成/解析/重注入, /etc/hosts "
                           "localhost, 宿主 loopback socket",
        "pending": "真机 DNS/私有 DNS DoT/IPv6/端口转发",
    },
    "用户权限": {
        "spec": "uid0 视图与 passwd/group 对齐; adduser 同步 "
                "passwd/shadow/group; sudo/su setuid 模拟视图语义; "
                "chown/chmod/ACL/xattr 呈现与 stat 一致; /tmp 粘滞"
                "位与 ~/.ssh 700 校验",
        "host_verifiable": "guest id/passwd 对齐, 会话内 adduser/su "
                           "往返, chmod/stat 一致, /tmp 位实测登记",
        "pending": "sudo 时间戳/tty 票据, ssh 登录密钥校验 (需装包)",
    },
    "init服务": {
        "alpine": "OpenRC (BSD-2-Clause) 脚本+conf.d, 非常驻, "
                  "rc-service/rc-update 语义可直接实现, depend() 排序",
        "debian": "systemd (LGPL-2.1+) 子集或 policy-rc.d 确定替代, "
                  "postinst systemctl 不挂死不假成功",
        "ubuntu": "同 Debian + timers (apt-daily 等) 确定不自动跑",
        "host_verifiable": "unit/init 脚本在场盘点, 服务注册表模型"
                           "start/stop/status/enable 确定语义",
        "pending": "真服务 (nginx/sshd) 启停+端口+会话重启恢复",
    },
    "证书时区locale": {
        "spec": "ca-certificates 更新重建 hash 链接, 注入 CA 放 local "
                "参与重建; /etc/localtime+TZ 随 host 同步 tzdata 不"
                "覆盖注入; locale-gen/musl-locales, LANG=C.UTF-8 与"
                "目标 locale 两档差分",
        "host_verifiable": "证书包在场盘点, guest date/LANG 实测, "
                           "tzdata 缺失如实登记不假装同步",
        "pending": "TLS 实连校验, 时区注入面落地后夏令时差分",
    },
    "完整场景": {
        "spec": "batch-025 §7 七场景替代冒烟: 装包+编译+pip / apt 装"
                "gcc+git clone+curl TLS / snap 确定失败 / 用户面 / "
                "服务面 / 网络面 / 中断恢复",
        "host_verifiable": "离线完整脚本场景 (写文件/管道/归档/校验"
                           "和/后台作业/退出码) 三发行版 + QEMU 对照",
        "pending": "联网装包场景与中断恢复 (杀进程后 fix/configure)",
    },
}


def resolv_conf(nameservers, search=()):
    """ukernel 注入的 resolv.conf 内容 (batch-025 §3)。注入文件被包
    管理升级覆盖的防线: 每次启动重注入并记录, 本函数即重注入的
    单一事实源, 生成内容确定可比对。"""
    lines = ["# generated by ukernel (injected, re-injected each start)"]
    for ns in nameservers:
        lines.append("nameserver %s" % ns)
    if search:
        lines.append("search %s" % " ".join(search))
    return "\n".join(lines) + "\n"


def parse_resolv_conf(text):
    ns, search = [], []
    for line in text.splitlines():
        parts = line.split("#", 1)[0].split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            ns.append(parts[1])
        elif len(parts) >= 2 and parts[0] == "search":
            search = parts[1:]
    return ns, search


class ServiceRegistry:
    """init 服务确定语义模型 (batch-025 §5): systemctl/rc-service
    常用子集的状态机。postinst 调用不得挂死或假成功后服务不存在:
    未注册服务 start 明确失败 (rc=5 形), 已注册服务状态可查,
    enable 清单持久化为列表供会话重启恢复规格使用。本模型不冒充
    systemd/OpenRC 本体; 真服务进程管理待 guest 面落地。"""

    def __init__(self):
        self.units = {}      # name -> {"state": inactive|active, "enabled": bool}
        self.log = []

    def register(self, name):
        self.units.setdefault(name, {"state": "inactive", "enabled": False})
        return 0

    def start(self, name):
        if name not in self.units:
            self.log.append("start %s: not-found" % name)
            return 5
        self.units[name]["state"] = "active"
        self.log.append("start %s: active" % name)
        return 0

    def stop(self, name):
        if name not in self.units:
            return 5
        self.units[name]["state"] = "inactive"
        self.log.append("stop %s: inactive" % name)
        return 0

    def status(self, name):
        if name not in self.units:
            return (4, "not-found")
        st = self.units[name]["state"]
        return (0 if st == "active" else 3, st)

    def enable(self, name):
        if name not in self.units:
            return 5
        self.units[name]["enabled"] = True
        return 0

    def enabled_list(self):
        return sorted(n for n, u in self.units.items() if u["enabled"])


class PackageLock:
    """包管理锁模型 (batch-025 §1): apk 数据库锁 / dpkg 锁与 apt 锁
    分开。并发 add 排队或明确失败, 不许静默并发写数据库; 中断后
    锁可由 fix/configure 路径回收 (release_stale 显式调用并记录)。"""

    def __init__(self):
        self.holders = {}    # lock name -> owner
        self.events = []

    def acquire(self, lock, owner):
        if lock in self.holders:
            self.events.append("busy %s held by %s, %s refused"
                               % (lock, self.holders[lock], owner))
            return False
        self.holders[lock] = owner
        return True

    def release(self, lock, owner):
        if self.holders.get(lock) != owner:
            return False
        del self.holders[lock]
        return True

    def release_stale(self, lock, reason):
        owner = self.holders.pop(lock, None)
        if owner is not None:
            self.events.append("stale %s from %s released: %s"
                               % (lock, owner, reason))
        return owner


CONFFILE_POLICY = "--force-confold --force-confdef"  # batch-025 §1 预置
DEBCONF_FRONTEND = "noninteractive"


def tree_facts(rootfs):
    """rootfs 树事实盘点 (只读): os-release/包管理器/证书/tzdata 等
    在场与否, 供门禁与文档同源引用, 缺失如实返回 False 不推断。"""
    def has(*parts):
        return os.path.exists(os.path.join(rootfs, *parts))

    def read(*parts):
        try:
            with open(os.path.join(rootfs, *parts), encoding="utf-8",
                      errors="replace") as f:
                return f.read()
        except OSError:
            return ""

    return {
        "os_release": read("etc", "os-release"),
        "alpine_release": read("etc", "alpine-release").strip(),
        "apk": has("sbin", "apk"), "dpkg": has("usr", "bin", "dpkg"),
        "apt_get": has("usr", "bin", "apt-get"),
        "gcc": has("usr", "bin", "gcc"),
        "python3": has("usr", "bin", "python3"),
        "git": has("usr", "bin", "git"),
        "curl": has("usr", "bin", "curl"),
        "systemctl": has("usr", "bin", "systemctl"),
        "rc_service": has("sbin", "rc-service"),
        "ca_bundle": has("etc", "ssl", "certs", "ca-certificates.crt"),
        "zoneinfo_shanghai": has("usr", "share", "zoneinfo", "Asia",
                                 "Shanghai"),
        "resolv_conf": has("etc", "resolv.conf"),
        "passwd": read("etc", "passwd"),
        "repositories": read("etc", "apk", "repositories"),
    }


# ---- 第十八阶段 P0 真机缺口 (发行版完整可用+持久FS) ----
# 真机: Ubuntu 只有 12 命令, 无 apt/dpkg/sudo/useradd 与 tr/grep/
# sed/awk/tail/yes/dd/env; 5.4MB tar 30 项, reset 覆盖不持久, 不挂
# /workspace 看不到 /sdcard; Alpine 终端是 proot+真机内核跑的不是
# ukernel 功劳不冒充。宿主全量树 (Alpine 318/Ubuntu 413/Debian 123
# 命令名) 证明缺口是打包子集 + 模拟层 fs/net 缺口, 不是命令清单。
# 完整规格/取包校验/持久 overlay 模型/挂载视图/缺口登记在
# 本文件完整可用节 (串行合并约束: 只改 distro_fulluse.py), 门禁 tests/distro_complete_phase18_check.py,
# 文档 DISTRO-COMPLETE-phase18.md。batch-078: bash 闭包根集 57 包
# 82073KB Installed-Size, awk 虚拟包登记, bash 脚本/交互/闭包/内存
# 四档差分。batch-079: 包管理四档门 (dpkg unpack/configure/apt
# online/full kill 恢复 + apk 同档, proot 对照不算数), 不用
# apt --version 算完整可用。SELinux 只放行。
DEVICE_GAP_P0 = {
    "ubuntu_commands_12": ["echo", "cat", "dash", "sh", "id", "uname",
                           "head", "wc", "ls", "pwd", "seq", "bash"],
    "module": "tools/distro_fulluse.py",
    "gate": "tests/distro_complete_phase18_check.py",
    "doc": "DISTRO-COMPLETE-phase18.md",
    "batches": ["025", "035", "046", "047", "048", "049", "078", "079"],
}

# =====================================================================
# 完整可用节 (第十八阶段 P0: 发行版完整可用 + 持久 FS)
# 真机: Ubuntu 12 命令/5.4MB tar 30 项/reset 不持久/无 workspace/
# sdcard; Alpine proot 不冒充。口径安卓层用户态 ukernel, rootfs 只
# 是文件来源。宿主全量树命令名 Alpine 318/Ubuntu 413/Debian 123,
# 缺口是打包子集 + 模拟层 fs/net。补齐: 官方源取 .deb/.apk 哈希链
# 校验缓存不入包 -> staging 文件来源; guest 内 dpkg/apk 装包四档门
# (batch-079) 单独真实执行登记。持久 overlay 模型 batch-080,
# bash 闭包 batch-078 (57 包 82073KB 复现)。SELinux 只放行。
# =====================================================================

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE = os.path.join(ROOT, "build", "rootfs-cache", "distro-complete")

# ---------------------------------------------------------------- 真机现状
DEVICE_STATE = {
    "ubuntu_commands": ["echo", "cat", "dash", "sh", "id", "uname",
                        "head", "wc", "ls", "pwd", "seq", "bash"],
    "ubuntu_missing_named": ["apt", "dpkg", "sudo", "useradd", "tr",
                             "grep", "sed", "awk", "tail", "yes", "dd",
                             "env"],
    "tar_size_mb": 5.4, "tar_entries": 30,
    "reset": "覆盖不持久 (用户文件随 reset 丢)",
    "mounts": "不挂 /workspace, 看不到 /sdcard",
    "alpine_proot": "Alpine 终端是 proot+真机内核跑的, 不是 ukernel "
                    "功劳, 不许冒充 (对照证据不计入 ukernel 面)",
    "host_tree_commands": {"alpine": 318, "ubuntu": 413, "debian": 123},
    "diagnosis": "真机 12 命令是打包子集 (极小 tar) 问题; 宿主全量树"
                 "同一批 arm64 二进制在 ukernel 解释通道可跑 (门禁"
                 "证明), 补齐 = 打包带全量树/官方源补包 + 模拟层"
                 "缺口逐项修, 不是借 proot",
}

# ---------------------------------------------------------------- 命令集
# (name, tier, guest probe, 期望子串)。probe 在 guest shell 里跑,
# 期望子串是真实输出标记 (不是命令回显: 标记由命令产出)。
# tier1 核心常用 / tier2 管理与包管理 / tier3 工具链网络编辑器。
COMMANDS = [
    # tier1
    ("sh", 1, "sh -c 'echo UKC-sh-ok'", "UKC-sh-ok"),
    ("echo", 1, "echo UKC-echo-ok", "UKC-echo-ok"),
    ("cat", 1, "printf 'UKC-cat-ok\\n' > /tmp/ukc.txt; cat /tmp/ukc.txt",
     "UKC-cat-ok"),
    ("ls", 1, "ls /tmp/ukc.txt", "ukc.txt"),
    ("pwd", 1, "cd /tmp; pwd; cd /", "/tmp"),
    ("id", 1, "id", "uid=0"),
    ("uname", 1, "uname -m", "aarch64"),
    ("head", 1, "printf 'h1\\nh2\\n' | head -1", "h1"),
    ("tail", 1, "printf 't1\\nt2\\n' | tail -1", "t2"),
    ("wc", 1, "printf 'a\\nb\\nc\\n' | wc -l", "3"),
    ("seq", 1, "seq 1 3 | tr '\\n' ' '; echo", "1 2 3"),
    ("tr", 1, "printf 'abc\\n' | tr a-z A-Z", "ABC"),
    ("grep", 1, "printf 'foo\\nbar\\n' | grep bar", "bar"),
    ("sed", 1, "printf 'foo\\n' | sed 's/foo/UKC-sed-ok/'", "UKC-sed-ok"),
    ("awk", 1, "printf 'x 42\\n' | awk '{print $2}'", "42"),
    ("sort", 1, "printf 'b\\na\\n' | sort | tr '\\n' ' '; echo", "a b"),
    ("uniq", 1, "printf 'x\\nx\\n' | uniq | wc -l", "1"),
    ("cut", 1, "printf 'a:b:c\\n' | cut -d: -f2", "b"),
    ("find", 1, "find /tmp -name ukc.txt", "/tmp/ukc.txt"),
    ("xargs", 1, "printf '/tmp/ukc.txt\\n' | xargs cat", "UKC-cat-ok"),
    ("env", 1, "env UKC_V=42 sh -c 'echo UKC-env-$UKC_V'", "UKC-env-42"),
    ("dd", 1, "printf 'UKC-dd-ok\\n' | dd bs=4 count=1 2>/dev/null; echo",
     "UKC-"),
    ("yes", 1, "yes UKC-yes-ok | head -1", "UKC-yes-ok"),
    ("date", 1, "date -u +%Y", "202"),
    ("touch", 1, "touch /tmp/ukc-touch; ls /tmp/ukc-touch", "ukc-touch"),
    ("mkdir", 1, "mkdir -p /tmp/ukc-dir; ls -d /tmp/ukc-dir", "ukc-dir"),
    ("rm", 1, "rm /tmp/ukc-touch; ls /tmp/ukc-touch 2>&1; echo rm-done",
     "rm-done"),
    ("cp", 1, "cp /tmp/ukc.txt /tmp/ukc-cp; cat /tmp/ukc-cp", "UKC-cat-ok"),
    ("mv", 1, "mv /tmp/ukc-cp /tmp/ukc-mv; cat /tmp/ukc-mv", "UKC-cat-ok"),
    ("ln", 1, "ln -sf /tmp/ukc.txt /tmp/ukc-ln; cat /tmp/ukc-ln",
     "UKC-cat-ok"),
    ("chmod", 1, "chmod 700 /tmp/ukc.txt; ls -l /tmp/ukc.txt",
     "-rwx------"),
    ("chown", 1, "chown 0:0 /tmp/ukc.txt; echo chown-rc=$?", "chown-rc=0"),
    ("stat", 1, "stat -c %s /tmp/ukc.txt 2>/dev/null || stat /tmp/ukc.txt",
     "11"),
    ("df", 1, "df /tmp >/dev/null 2>&1; echo df-rc=$?", "df-rc=0"),
    ("du", 1, "du -s /tmp 2>/dev/null | cut -f1", None),  # 数字, 门禁正则
    ("basename", 1, "basename /a/b/c.txt", "c.txt"),
    ("dirname", 1, "dirname /a/b/c.txt", "/a/b"),
    ("readlink", 1, "readlink /tmp/ukc-ln", "/tmp/ukc.txt"),
    ("mktemp", 1, "mktemp /tmp/ukc-XXXXXX", "/tmp/ukc-"),
    ("sleep", 1, "sleep 0; echo sleep-rc=$?", "sleep-rc=0"),
    ("true", 1, "true; echo true-rc=$?", "true-rc=0"),
    ("false", 1, "false; echo false-rc=$?", "false-rc=1"),
    ("test", 1, "test -f /tmp/ukc.txt; echo test-rc=$?", "test-rc=0"),
    ("printf", 1, "printf 'UKC-printf-%d\\n' 7", "UKC-printf-7"),
    ("expr", 1, "expr 40 + 2", "42"),
    ("od", 1, "printf 'AB' | od -An -tx1", "41 42"),
    ("tee", 1, "printf 'UKC-tee-ok\\n' | tee /tmp/ukc-tee", "UKC-tee-ok"),
    ("diff", 1, "printf 'a\\n' > /tmp/ukc-d1; printf 'b\\n' > /tmp/ukc-d2; "
                "diff /tmp/ukc-d1 /tmp/ukc-d2; echo diff-rc=$?", "diff-rc=1"),
    ("cmp", 1, "cmp /tmp/ukc-d1 /tmp/ukc-d1; echo cmp-rc=$?", "cmp-rc=0"),
    ("md5sum", 1, "printf 'abc' | md5sum", "900150983cd24fb0d6963f7d28e17f72"),
    ("sha256sum", 1, "printf 'abc' | sha256sum",
     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    ("gzip", 1, "printf 'UKC-gzip-ok\\n' | gzip | gzip -d", "UKC-gzip-ok"),
    ("tar", 1, "tar -cf - -C /tmp ukc.txt 2>/dev/null | wc -c", None),
    ("hostname", 1, "hostname; echo hostname-rc=$?", "hostname-rc=0"),
    ("ps", 1, "ps >/dev/null 2>&1; echo ps-rc=$?", "ps-rc=0"),
    ("kill", 1, "sleep 5 & KPID=$!; kill $KPID; wait $KPID 2>/dev/null; "
                "echo kill-done", "kill-done"),
    ("mount", 1, "mount 2>/dev/null | head -1; echo mount-done",
     "mount-done"),
    ("free", 1, "free >/dev/null 2>&1; echo free-rc=$?", "free-rc=0"),
    ("which", 1, "which sh || command -v sh", "sh"),
    ("getent", 1, "getent hosts localhost; echo getent-rc=$?", None),
    # tier2
    ("bash", 2, "bash -c 'echo UKC-bash-ok'", "UKC-bash-ok"),
    ("apt", 2, "apt --version 2>/dev/null | head -1", "apt"),
    ("apt-get", 2, "apt-get --version 2>/dev/null | head -1", "apt"),
    ("dpkg", 2, "dpkg --version 2>/dev/null | head -1", "dpkg"),
    ("apk", 2, "apk --version", "apk-tools"),
    ("sudo", 2, "sudo -n true 2>/dev/null; echo sudo-rc=$?", "sudo-rc=0"),
    ("useradd", 2, "useradd --help >/dev/null 2>&1; echo useradd-rc=$?",
     "useradd-rc=0"),
    ("adduser", 2, "adduser --help >/dev/null 2>&1; echo adduser-rc=$?",
     "adduser-rc=0"),
    ("su", 2, "timeout 20 su root -c 'echo UKC-su-ok' </dev/null 2>&1; "
              "echo su-rc=$?", "UKC-su-ok"),
    ("systemctl", 2, "systemctl --version 2>/dev/null | head -1", None),
    ("rc-service", 2, "rc-service --help >/dev/null 2>&1; echo rcs-rc=$?",
     None),
    # tier3
    ("curl", 3, "curl --version 2>/dev/null | head -1", "curl"),
    ("wget", 3, "wget --help >/dev/null 2>&1; echo wget-rc=$?",
     "wget-rc=0"),
    ("python3", 3, "python3 -c 'print(\"UKC-py-ok\")'", "UKC-py-ok"),
    ("gcc", 3, "gcc --version 2>/dev/null | head -1", "gcc"),
    ("make", 3, "make --version 2>/dev/null | head -1", "Make"),
    ("git", 3, "git --version", "git version"),
    ("ssh", 3, "ssh -V 2>&1 | head -1", "OpenSSH"),
    ("vi", 3, "vi --version >/dev/null 2>&1; echo vi-rc=$?", None),
    ("nano", 3, "nano --version 2>/dev/null | head -1", "nano"),
    ("less", 3, "less --version 2>/dev/null | head -1", "less"),
    ("file", 3, "file /tmp/ukc.txt", "ukc.txt"),
    ("ping", 3, "ping -c1 -W1 127.0.0.1 2>&1 | head -2; echo ping-done",
     "ping-done"),
    ("nslookup", 3, "nslookup localhost 2>&1 | head -2; echo ns-done",
     "ns-done"),
    ("ip", 3, "ip addr >/dev/null 2>&1; echo ip-rc=$?", None),
]

# 每发行版补齐包集 (官方源取, 闭包自动解析, 树内已有跳过)。
# 目标: tier1 全覆盖 + tier2 管理面 + 证书/时区; 工具链大闭包
# (gcc/build-base) 只算闭包体积登记, 不默认下载 (见 CLOSURE_SPEC)。
FILL_PACKAGES = {
    # Debian 组装树只有 17 包 (dpkg+coreutils+dash+libs), 缺口最大。
    "debian": ["grep", "sed", "mawk", "findutils", "hostname", "procps",
               "tar", "gzip", "base-passwd", "passwd", "adduser", "bash",
               "apt", "sudo", "ca-certificates", "tzdata", "diffutils",
               "libssl3t64", "util-linux", "ncurses-bin", "less", "file",
               "iputils-ping", "iproute2", "curl", "wget", "vim-tiny",
               "python3", "libc-bin", "nano", "which", "perl-base"],  # adduser 脚本解释器 (Essential 假设, 组装树缺)
    # Ubuntu base 91 包, tier1 基本齐; 缺 sudo/adduser/证书/时区/工具。
    "ubuntu": ["sudo", "adduser", "ca-certificates", "tzdata", "curl",
               "wget", "less", "file", "iputils-ping", "iproute2",
               "vim-tiny", "nano", "python3"],
    # Alpine busybox 覆盖 tier1 大半; 缺 bash/sudo/curl/openrc/时区。
    "alpine": ["bash", "sudo", "curl", "openrc", "tzdata", "less",
               "file", "nano", "python3"],
}

# 大闭包规格登记: 只算官方索引闭包下载体积, 不冒充已装可用。
CLOSURE_SPEC = {
    "debian": ["gcc", "build-essential", "git", "openssh-client",
               "systemd"],
    "ubuntu": ["gcc", "build-essential", "git", "openssh-client",
               "systemd"],
    "alpine": ["gcc", "build-base", "git", "openssh-client"],
}

OFFICIAL = {
    "debian": {
        "release": "https://deb.debian.org/debian/dists/trixie/Release",
        "packages": "https://deb.debian.org/debian/dists/trixie/main/"
                    "binary-arm64/Packages.gz",
        "packages_rel": "main/binary-arm64/Packages.gz",
        "pool_base": "https://deb.debian.org/debian/",
        "kind": "deb",
    },
    "ubuntu": {
        "release": "http://ports.ubuntu.com/ubuntu-ports/dists/noble/"
                   "Release",
        "packages": "http://ports.ubuntu.com/ubuntu-ports/dists/noble/"
                    "main/binary-arm64/Packages.gz",
        "packages_rel": "main/binary-arm64/Packages.gz",
        "pool_base": "http://ports.ubuntu.com/ubuntu-ports/",
        "kind": "deb",
    },
    "alpine": {
        "indexes": [
            "https://dl-cdn.alpinelinux.org/alpine/v3.22/main/aarch64/"
            "APKINDEX.tar.gz",
            "https://dl-cdn.alpinelinux.org/alpine/v3.22/community/"
            "aarch64/APKINDEX.tar.gz",
        ],
        "kind": "apk",
    },
}
OFFICIAL_HOSTS = ("deb.debian.org", "ports.ubuntu.com",
                  "dl-cdn.alpinelinux.org")


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _download(url, dest, fetch=True):
    if os.path.exists(dest) and os.path.getsize(dest) > 0:
        return dest
    if not fetch:
        return None
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    req = urllib.request.Request(
        url, headers={"User-Agent": "ukernel-distro-complete"})
    with urllib.request.urlopen(req, timeout=120) as r, \
            open(dest + ".part", "wb") as f:
        shutil.copyfileobj(r, f, 1 << 20)
    os.replace(dest + ".part", dest)
    return dest


def tree_installed(rootfs, distro):
    """树内已装包名集合 (dpkg status / apk installed), 闭包跳过用。"""
    names = set()
    if distro == "alpine":
        path = os.path.join(rootfs, "lib/apk/db/installed")
        try:
            for line in open(path, encoding="utf-8", errors="replace"):
                if line.startswith("P:"):
                    names.add(line[2:].strip())
        except OSError:
            pass
    else:
        path = os.path.join(rootfs, "var/lib/dpkg/status")
        try:
            cur, ok = None, False
            for line in open(path, encoding="utf-8", errors="replace"):
                if line.startswith("Package: "):
                    cur = line.split(None, 1)[1].strip()
                elif line.startswith("Status: "):
                    ok = "install ok installed" in line
                    if cur and ok:
                        names.add(cur)
        except OSError:
            pass
    return names


# ---------------------------------------------------------------- deb 索引
def _parse_deb_index(text):
    pkgs, cur, key = {}, {}, None
    for line in text.splitlines() + [""]:
        if not line.strip():
            if cur.get("Package"):
                pkgs[cur["Package"]] = cur
            cur, key = {}, None
        elif line[0] in " \t" and key:
            cur[key] += "\n" + line
        elif ": " in line:
            key, val = line.split(": ", 1)
            cur[key] = val
    return pkgs


def _deb_depends(entry):
    out = []
    for field in ("Pre-Depends", "Depends"):
        for part in entry.get(field, "").split(","):
            part = part.strip()
            if not part:
                continue
            alt = part.split("|")[0].strip()
            name = re.split(r"[\s(]", alt)[0].strip()
            name = name.split(":")[0]  # 去 arch qualifier
            if name:
                out.append(name)
    return out


def deb_index(distro, fetch=True):
    """官方 Packages 索引, Release 哈希链校验后解析。返回 (pkgs, meta)。"""
    spec = OFFICIAL[distro]
    cdir = os.path.join(CACHE, distro)
    rel = _download(spec["release"], os.path.join(cdir, "Release"), fetch)
    pkgz = _download(spec["packages"],
                     os.path.join(cdir, "Packages.gz"), fetch)
    if not rel or not pkgz:
        return None, {"error": "index not in cache and fetch off/failed"}
    want = None
    in_sha = False
    for line in open(rel, encoding="utf-8", errors="replace"):
        if line.startswith("SHA256:"):
            in_sha = True
            continue
        if in_sha:
            if line and not line[0].isspace():
                break
            parts = line.split()
            if len(parts) == 3 and parts[2] == spec["packages_rel"]:
                want = parts[0]
    data = open(pkgz, "rb").read()
    if not want or _sha256(data) != want:
        raise ValueError("%s Packages.gz 哈希链校验失败 (fail-closed)"
                         % distro)
    pkgs = _parse_deb_index(gzip.decompress(data).decode("utf-8", "replace"))
    return pkgs, {"release_sha256_of_packages": want,
                  "packages": len(pkgs),
                  "verification": "Release SHA256 -> Packages.gz -> "
                                  "per-package SHA256 (HTTPS 哈希链, "
                                  "非 GPG 验签, 如实标注)"}


def _provides_map_deb(pkgs):
    prov = {}
    for name, e in pkgs.items():
        for p in e.get("Provides", "").split(","):
            p = re.split(r"[\s(]", p.strip())[0].split(":")[0]
            if p:
                prov.setdefault(p, name)
    return prov


def deb_closure(pkgs, targets, installed):
    """依赖闭包 (跳过已装/essential 基础集), 返回 (ordered, missing)。"""
    prov = _provides_map_deb(pkgs)
    # essential + 已装视为满足; libc6 等基础库在树内已装集合里。
    seen, order, missing, stack = set(), [], [], list(targets)
    while stack:
        name = stack.pop()
        real = name if name in pkgs else prov.get(name)
        if real is None:
            if name not in installed:
                missing.append(name)
            continue
        if real in seen or real in installed:
            continue
        seen.add(real)
        order.append(real)
        stack.extend(_deb_depends(pkgs[real]))
    return sorted(order), sorted(set(missing))


# ---------------------------------------------------------------- apk 索引
def _parse_apk_index(text):
    pkgs, cur = {}, {}
    for line in text.splitlines() + [""]:
        if not line.strip():
            if cur.get("P"):
                pkgs[cur["P"]] = cur
            cur = {}
        elif len(line) > 2 and line[1] == ":":
            cur[line[0]] = line[2:]
    return pkgs


def apk_index(fetch=True):
    pkgs, meta = {}, {"repos": []}
    for url in OFFICIAL["alpine"]["indexes"]:
        repo = url.split("/v3.22/")[1].split("/")[0]
        dest = os.path.join(CACHE, "alpine", "APKINDEX-%s.tar.gz" % repo)
        if not _download(url, dest, fetch):
            return None, {"error": "apk index not cached"}
        with tarfile.open(dest, "r:gz") as tf:
            text = tf.extractfile("APKINDEX").read().decode(
                "utf-8", "replace")
        for name, e in _parse_apk_index(text).items():
            e["_repo"] = repo
            pkgs.setdefault(name, e)
        meta["repos"].append(repo)
    meta["packages"] = len(pkgs)
    meta["verification"] = ("APKINDEX C: SHA1 校验和逐包校验; guest 内 "
                            "apk add 另验 RSA 签名 (密钥 /etc/apk/keys)")
    return pkgs, meta


def apk_closure(pkgs, targets, installed):
    prov = {}
    for name, e in pkgs.items():
        for p in e.get("p", "").split():
            prov.setdefault(re.split(r"[=<>]", p)[0], name)
    seen, order, missing, stack = set(), [], [], list(targets)
    while stack:
        name = re.split(r"[=<>~]", stack.pop())[0]
        if name.startswith("!"):
            continue
        real = name if name in pkgs else prov.get(name)
        if real is None:
            if name not in installed:
                missing.append(name)
            continue
        if real in seen or real in installed:
            continue
        seen.add(real)
        order.append(real)
        stack.extend(pkgs[real].get("D", "").split())
    return sorted(order), sorted(set(missing))


# ---------------------------------------------------------------- 取包校验
def apk_control_checksum(data):
    """APKINDEX C: 值: Q1+base64(sha1(control gzip 流))。

    apk v2 包 = 签名流 + 控制流(.PKGINFO) + 数据流三段拼接 gzip;
    C 只覆盖控制流 (bash-5.2.37-r0 实测: 整文件 sha1 不符, 控制流
    相符)。无签名流时控制流为第一段。"""
    import zlib
    streams, off = [], 0
    while off < len(data) and len(streams) < 3:
        d = zlib.decompressobj(31)
        try:
            d.decompress(data[off:])
        except zlib.error:
            break
        used = len(data[off:]) - len(d.unused_data)
        if used <= 0:
            break
        streams.append(data[off:off + used])
        off += used
    if not streams:
        return ""
    ctrl = streams[1] if len(streams) > 1 else streams[0]
    return "Q1" + base64.b64encode(hashlib.sha1(ctrl).digest()).decode()



def fetch_fill(distro, rootfs, fetch=True, targets=None):
    """取补齐闭包到缓存并逐包校验, 返回 manifest dict。

    缓存 build/rootfs-cache/distro-complete/<distro>/ 不入包 (.gitignore
    外的 build/ 缓存区, 打包清单不含)。校验失败 fail-closed 抛错。
    """
    targets = targets or FILL_PACKAGES[distro]
    installed = tree_installed(rootfs, distro)
    cdir = os.path.join(CACHE, distro)
    os.makedirs(cdir, exist_ok=True)
    files = []
    if OFFICIAL[distro]["kind"] == "deb":
        pkgs, meta = deb_index(distro, fetch)
        if pkgs is None:
            return {"distro": distro, "error": meta["error"], "files": []}
        order, missing = deb_closure(pkgs, targets, installed)
        for name in order:
            e = pkgs[name]
            fname = os.path.basename(e["Filename"])
            dest = os.path.join(cdir, fname)
            url = OFFICIAL[distro]["pool_base"] + e["Filename"]
            if not _download(url, dest, fetch):
                return {"distro": distro, "error": "fetch failed " + url,
                        "files": files}
            data = open(dest, "rb").read()
            if _sha256(data) != e["SHA256"]:
                raise ValueError("%s %s SHA256 不符 (fail-closed)"
                                 % (distro, fname))
            files.append({"package": name, "version": e.get("Version"),
                          "file": fname, "size": len(data),
                          "sha256": e["SHA256"], "url": url})
    else:
        pkgs, meta = apk_index(fetch)
        if pkgs is None:
            return {"distro": distro, "error": meta["error"], "files": []}
        order, missing = apk_closure(pkgs, targets, installed)
        for name in order:
            e = pkgs[name]
            fname = "%s-%s.apk" % (name, e["V"])
            dest = os.path.join(cdir, fname)
            url = ("https://dl-cdn.alpinelinux.org/alpine/v3.22/%s/"
                   "aarch64/%s" % (e["_repo"], fname))
            if not _download(url, dest, fetch):
                return {"distro": distro, "error": "fetch failed " + url,
                        "files": files}
            data = open(dest, "rb").read()
            # APKINDEX C: = Q1 + base64(sha1(control 流))。apk 是三段
            # 拼接 gzip 流 (签名/控制/数据), C 只覆盖控制流
            # (.PKGINFO 段), 不是整文件 (实测 bash 包验证)。
            want = e.get("C", "")
            got = apk_control_checksum(data)
            if want and got != want:
                raise ValueError("alpine %s APKINDEX 校验和不符 "
                                 "(fail-closed)" % fname)
            files.append({"package": name, "version": e["V"],
                          "file": fname, "size": len(data),
                          "sha256": _sha256(data), "url": url,
                          "apkindex_checksum": want})
    manifest = {"distro": distro, "targets": targets, "files": files,
                "missing_deps": missing, "index": meta,
                "total_bytes": sum(f["size"] for f in files),
                "cache": cdir, "in_package": False}
    with open(os.path.join(cdir, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
    return manifest


def closure_size(distro, rootfs, targets, fetch=True):
    """大闭包体积规格: 只算索引闭包下载字节, 不下载不冒充已装。"""
    installed = tree_installed(rootfs, distro)
    if OFFICIAL[distro]["kind"] == "deb":
        pkgs, _ = deb_index(distro, fetch)
        if pkgs is None:
            return None
        order, missing = deb_closure(pkgs, targets, installed)
        total = sum(int(pkgs[n].get("Size", 0)) for n in order)
    else:
        pkgs, _ = apk_index(fetch)
        if pkgs is None:
            return None
        order, missing = apk_closure(pkgs, targets, installed)
        total = sum(int(pkgs[n].get("S", 0)) for n in order)
    return {"targets": targets, "packages": len(order),
            "download_bytes": total, "missing": missing}


# ---------------------------------------------------------------- 解包 staging
def _safe_target(dest, name):
    name = name.lstrip("./")
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if ".." in parts:
        raise ValueError("unsafe path %r" % name)
    return os.path.join(dest, *parts) if parts else dest


def _extract_tar(tf, dest):
    n = 0
    for m in tf.getmembers():
        if m.name.startswith(".SIGN") or m.name in (".PKGINFO",
                                                    ".pre-install",
                                                    ".post-install",
                                                    ".pre-upgrade",
                                                    ".post-upgrade",
                                                    ".pre-deinstall",
                                                    ".post-deinstall",
                                                    ".trigger"):
            continue  # apk 元数据/脚本: staging 只取文件, 脚本语义见登记
        target = _safe_target(dest, m.name)
        if m.isdir():
            os.makedirs(target, exist_ok=True)
        elif m.issym():
            os.makedirs(os.path.dirname(target), exist_ok=True)
            if os.path.lexists(target):
                os.unlink(target)
            os.symlink(m.linkname, target)
            n += 1
        elif m.islnk():
            src = _safe_target(dest, m.linkname)
            if os.path.exists(src):
                if os.path.lexists(target):
                    os.unlink(target)
                os.link(src, target)
                n += 1
        elif m.isreg():
            os.makedirs(os.path.dirname(target), exist_ok=True)
            data = tf.extractfile(m).read()
            if os.path.lexists(target):
                os.unlink(target)  # 硬链接 staging 时不截断 base inode
            with open(target, "wb") as f:
                f.write(data)
            os.chmod(target, m.mode & 0o7777)
            n += 1
        # 设备节点/FIFO 跳过不创建
    return n


def apply_package(pkg_path, dest_tree):
    """把 .deb/.apk 文件内容解到 staging 树副本 (文件来源准备)。

    这不是 guest 内装包: maintainer 脚本不执行, 包数据库不更新,
    登记在 GAP_REGISTRY。guest 内 dpkg -i/apk add 是另一条真实
    语义路径, 门禁单独执行并登记成败。
    """
    if pkg_path.endswith(".deb"):
        # ar 容器: 取 data.tar.* 成员 (xz/zst/gz), zst 用宿主 unzstd。
        data = open(pkg_path, "rb").read()
        assert data[:8] == b"!<arch>\n", "not a .deb"
        off, payload, comp = 8, None, None
        while off + 60 <= len(data):
            hdr = data[off:off + 60]
            name = hdr[:16].decode("utf-8", "replace").strip().rstrip("/")
            size = int(hdr[48:58].decode().strip())
            body = data[off + 60:off + 60 + size]
            if name.startswith("data.tar"):
                payload, comp = body, name.rsplit(".", 1)[-1]
            off += 60 + size + (size & 1)
        if payload is None:
            raise ValueError("deb 无 data.tar: " + pkg_path)
        if comp == "zst":
            payload = subprocess.run(["unzstd", "-q", "-c"],
                                     input=payload,
                                     capture_output=True).stdout
            mode = "r:"
        elif comp == "xz":
            mode = "r:xz"
        elif comp == "gz":
            mode = "r:gz"
        else:
            mode = "r:"
        with tarfile.open(fileobj=io.BytesIO(payload), mode=mode) as tf:
            return _extract_tar(tf, dest_tree)
    elif pkg_path.endswith(".apk"):
        with tarfile.open(pkg_path, "r:gz") as tf:
            return _extract_tar(tf, dest_tree)
    raise ValueError("unknown package " + pkg_path)


# ---------------------------------------------------------------- 持久 FS
# 持久区规格: reset 只换系统 base, upper 持久层保留。guest 写路径
# 按区分类; 临时区不进 upper; 注入区由 ukernel 每次启动重注入且
# 包升级不覆盖 (batch-025/035/048)。
PERSIST_ZONES = {
    "persistent": ["/root", "/home", "/workspace", "/usr/local", "/opt",
                   "/srv", "/var/lib/dpkg", "/var/lib/apt", "/lib/apk/db",
                   "/var/cache/apt", "/var/cache/apk", "/etc"],
    "system": ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot"],
    "ephemeral": ["/tmp", "/run", "/proc", "/sys", "/dev"],
    # resolv.conf/localtime 每启动重注入优先; hosts/hostname 注入
    # 仅补缺, 用户编辑走 persistent 不被覆盖。
    "injected": ["/etc/resolv.conf", "/etc/localtime"],
}
# /etc 在 persistent 内但 conffile 语义: 包升级 force-confold 保用户
# 版; injected 文件例外, ukernel 重注入优先并记录 (distro_fulluse
# resolv_conf 单一事实源)。


def classify_path(guest):
    guest = "/" + guest.strip("/")
    for zone in ("injected", "ephemeral", "persistent", "system"):
        for prefix in PERSIST_ZONES[zone]:
            if guest == prefix or guest.startswith(prefix + "/"):
                return zone
    return "persistent"  # 未列顶层目录默认持久 (用户数据优先不丢)


class PersistentOverlay:
    """宿主 overlay 模型: base 系统树 + upper 持久层 + whiteout。

    reset(new_base): 系统区换新 base, upper 原样保留 -> 用户文件、
    /etc 编辑、包数据库、已装包文件 (upper 里的 /usr 新文件) 都不
    丢; 被删系统文件的 whiteout 继续生效; ephemeral 区写入被拒
    收进 upper (会话临时)。materialize() 合并出 guest 可见视图树
    供终端真实执行。真机接线: upper 落 filesDir/upper/<distro>,
    base 是 APK assets 解包树, reset = 换 base 目录指针, 不删 upper。
    """

    WHITEOUT = ".wh."

    def __init__(self, base, upper, quota_bytes=None):
        self.base, self.upper = base, upper
        self.quota_bytes = quota_bytes
        os.makedirs(upper, exist_ok=True)
        self._meta_path = os.path.join(upper, ".uk-meta.json")
        self.meta = {}
        if os.path.exists(self._meta_path):
            try:
                self.meta = json.load(open(self._meta_path))
            except (OSError, ValueError):
                self.meta = {}

    def write(self, guest, data):
        zone = classify_path(guest)
        if zone == "ephemeral":
            return zone  # 不进持久层
        target = _safe_target(self.upper, guest)
        blob = data if isinstance(data, bytes) else data.encode()
        if self.quota_bytes is not None:
            cur = self.upper_bytes()
            old = os.path.getsize(target) if os.path.exists(target) else 0
            if cur - old + len(blob) > self.quota_bytes:
                raise OSError(28, "No space left on device (guest 配额)")
        os.makedirs(os.path.dirname(target), exist_ok=True)
        # 原子写: 临时文件 + fsync + rename + fsync 目录 (batch-080)
        tmp = target + ".uk-tmp"
        with open(tmp, "wb") as f:
            f.write(blob)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, target)
        dfd = os.open(os.path.dirname(target), os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
        wh = os.path.join(os.path.dirname(target),
                          self.WHITEOUT + os.path.basename(target))
        if os.path.lexists(wh):
            os.unlink(wh)
        return zone

    def delete(self, guest):
        target = _safe_target(self.upper, guest)
        if os.path.lexists(target):
            os.unlink(target)
        if os.path.lexists(_safe_target(self.base, guest)):
            wh = os.path.join(os.path.dirname(target),
                              self.WHITEOUT + os.path.basename(target))
            os.makedirs(os.path.dirname(wh), exist_ok=True)
            open(wh, "w").close()
        return classify_path(guest)

    def reset(self, new_base):
        """换系统 base, upper 不动。返回保留的 upper 文件数。"""
        self.base = new_base
        n = 0
        for _, _, files in os.walk(self.upper):
            n += len(files)
        return n

    def upper_bytes(self):
        total = 0
        for dirpath, _, files in os.walk(self.upper):
            for name in files:
                if name == ".uk-meta.json":
                    continue
                total += os.path.getsize(os.path.join(dirpath, name))
        return total

    def set_meta(self, guest, uid=0, gid=0, mode=0o644):
        """元数据旁路 (batch-080): 宿主存不下的 owner/mode/setuid。"""
        self.meta["/" + guest.strip("/")] = {"uid": uid, "gid": gid,
                                             "mode": mode}
        with open(self._meta_path, "w") as f:
            json.dump(self.meta, f, sort_keys=True)

    def reconcile(self):
        """对账: 以文件存在为准, 元数据缺失给默认并计数 (batch-080)。"""
        missing = orphan = 0
        seen = set()
        for dirpath, _, files in os.walk(self.upper):
            for name in files:
                if name == ".uk-meta.json" or name.startswith(".wh."):
                    continue
                rel = "/" + os.path.relpath(
                    os.path.join(dirpath, name), self.upper)
                seen.add(rel)
                if rel not in self.meta:
                    missing += 1
        for guest in self.meta:
            if guest not in seen:
                orphan += 1
        return {"files": len(seen), "meta_missing_defaulted": missing,
                "meta_orphan": orphan}

    def factory_reset(self):
        """工厂重置: 显式清上层 (与重启保留上层严格分开, batch-080)。"""
        shutil.rmtree(self.upper, ignore_errors=True)
        os.makedirs(self.upper, exist_ok=True)
        self.meta = {}
        return 0

    def export_upper(self, tar_path):
        """上层打包导出, 元数据随包 (batch-080 备份/换设备)。"""
        with tarfile.open(tar_path, "w:gz") as tf:
            tf.add(self.upper, arcname="upper")
        return tar_path

    def import_upper(self, tar_path):
        with tarfile.open(tar_path, "r:gz") as tf:
            for m in tf.getmembers():
                if m.name.startswith("upper/"):
                    m.name = m.name[len("upper/"):]
                    if m.name:
                        tf.extract(m, self.upper)
        if os.path.exists(self._meta_path):
            self.meta = json.load(open(self._meta_path))
        return self.reconcile()


    def materialize(self, view):
        """base + upper 合并视图 (whiteout 删, upper 覆盖)。"""
        if os.path.isdir(view):
            shutil.rmtree(view)
        shutil.copytree(self.base, view, symlinks=True)
        for dirpath, dirnames, filenames in os.walk(self.upper):
            rel = os.path.relpath(dirpath, self.upper)
            for name in filenames:
                if name == ".uk-meta.json":
                    continue
                src = os.path.join(dirpath, name)
                if name.startswith(self.WHITEOUT):
                    victim = os.path.join(view, rel,
                                          name[len(self.WHITEOUT):])
                    if os.path.lexists(victim):
                        os.unlink(victim)
                    continue
                dst = os.path.join(view, rel, name)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                if os.path.lexists(dst):
                    os.unlink(dst)
                if os.path.islink(src):
                    os.symlink(os.readlink(src), dst)
                else:
                    shutil.copy2(src, dst)
            for name in dirnames:
                src = os.path.join(dirpath, name)
                dst = os.path.join(view, rel, name)
                if os.path.islink(src) and not os.path.lexists(dst):
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    os.symlink(os.readlink(src), dst)
        return view


# ---------------------------------------------------------------- 挂载视图
# 安卓层路径映射规格。权限面诚实: ukernel SELinux 只放行是 guest
# 视图决策, 不绕 Android app 沙箱/SELinux/scoped storage; host
# 进程只有 app uid 权限, 映射能给的上限就是 app 能读写的范围。
MOUNT_VIEWS = [
    {"guest": "/workspace", "host": "<filesDir>/workspace",
     "mode": "rw", "persistent": True,
     "permission": "app 私有目录, 无需运行时权限; reset 不动, "
                   "卸载 app 才删; 用户文件默认落这里"},
    {"guest": "/sdcard/Android/data/<pkg>/files",
     "host": "/storage/emulated/0/Android/data/<pkg>/files",
     "mode": "rw", "persistent": True,
     "permission": "app 专属外部目录, 无需权限 (getExternalFilesDir), "
                   "文件管理器可见"},
    {"guest": "/sdcard", "host": "/storage/emulated/0",
     "mode": "permission-gated", "persistent": True,
     "permission": "scoped storage: 无 MANAGE_EXTERNAL_STORAGE 时 "
                   "app 只能经 SAF/MediaStore 访问共享文件, 不能把"
                   "整个 /sdcard 裸映射 rw; 授权后才 rw, 未授权必须"
                   "确定失败/只读子集, 不许假装全盘可写"},
    {"guest": "/mnt/host-download", "host": "<SAF tree uri>",
     "mode": "saf", "persistent": True,
     "permission": "用户经 SAF 选目录后映射, 权限可撤销, 撤销后 "
                   "guest 侧确定 EACCES"},
]


def resolve_mount(guest, granted_sdcard=False):
    """guest 路径 -> (host 模板, mode)。最长前缀, .. 逃逸拒绝。"""
    parts = [p for p in guest.split("/") if p not in ("", ".")]
    if ".." in parts:
        return None, "escape-rejected"
    guest = "/" + "/".join(parts)
    best = None
    for view in MOUNT_VIEWS:
        g = view["guest"]
        if guest == g or guest.startswith(g + "/"):
            if best is None or len(g) > len(best["guest"]):
                best = view
    if best is None:
        return None, "rootfs-overlay"
    mode = best["mode"]
    if mode == "permission-gated":
        mode = "rw" if granted_sdcard else "denied-scoped-storage"
    rest = guest[len(best["guest"]):]
    return best["host"] + rest, mode


# ---------------------------------------------------------------- 缺口登记
# 逐项定位: layer = packaging(打包子集)/fs(模拟FS)/syscall/elf/mem/
# net/user/init/toolchain。evidence 是实测形态, fix 是修复路径。
GAP_REGISTRY = [
    {"id": "device-12-commands", "layer": "packaging",
     "symptom": "真机 Ubuntu 只有 12 命令, 5.4MB tar 30 项",
     "evidence": "宿主全量树 Ubuntu 413 命令名, 同批二进制 ukernel "
                 "解释通道跑通 (门禁); 缺的是打包不是模拟层",
     "fix": "APK 带全量 rootfs 树 (或首启官方源下载+校验), 不带极小"
            "子集 tar; Debian 组装清单补 FILL_PACKAGES"},
    {"id": "memfs-96x8k", "layer": "fs",
     "symptom": "guest 写文件上限 8192 字节 ENOSPC, 最多 96 个 memfs "
                "文件, 路径 128 字节",
     "evidence": "dd 64KiB 只写 8192; GNU tar -cf 短写 8192/10240; "
                 "dpkg/apk 装包 unpack 大文件/多文件必撞",
     "fix": "upper 持久层落宿主目录 (PersistentOverlay 接线), memfs "
            "只留 /tmp 小文件; 单文件上限取消或 MB 级"},
    {"id": "session-write-loss", "layer": "fs",
     "symptom": "guest 写 /root/keep.txt 会话内可读, 下一会话消失; "
                "reset 覆盖更丢",
     "evidence": "rootfs 只读 overlay + copy-up 内存 memfs, 无落盘",
     "fix": "upper 落 filesDir/upper/<distro>, reset 只换 base "
            "(本模块模型, src 接线待 A/集成)"},
    {"id": "no-bind-mount-view", "layer": "fs",
     "symptom": "不挂 /workspace 看不到 /sdcard; 终端无 --bind 选项",
     "evidence": "guest ls /sdcard ENOENT; --help 无 bind/workspace",
     "fix": "终端加 mount view 接线 (MOUNT_VIEWS 规格), /sdcard 按 "
            "scoped storage 授权面给, 不假装全盘 rw"},
    {"id": "af-inet-eafnosupport", "layer": "net",
     "symptom": "guest wget/ping/curl 联网全失败",
     "evidence": "socket(AF_INET): Address family not supported; "
                 "仅 AF_UNIX guest 内部 socket",
     "fix": "guest socket 转发 host (batch-048: sockaddr/cmsg 转换, "
            "INTERNET 权限内); 在此之前 apt/apk 在线装包不可能, "
            "只能本地包/文件来源补齐"},
    {"id": "getent-localhost-ubuntu", "layer": "net",
     "symptom": "Ubuntu getent hosts localhost 空 rc=2 (Alpine ::1 正常)",
     "evidence": "Ubuntu 树无 /etc/hosts; Debian 无 hosts/resolv/"
                 "nsswitch; Alpine hosts 在场",
     "fix": "注入 /etc/hosts+resolv.conf (injected 区重注入), Debian "
            "补 base-files 全量 etc"},
    {"id": "hostname-erange-ubuntu", "layer": "syscall",
     "symptom": "Ubuntu hostname: Numerical result out of range rc=1 "
                "(Alpine hostname=ukernel 正常)",
     "evidence": "原 glibc ERANGE; 2026-12-29 专职线更新后 Debian/"
                 "Ubuntu hostname=ukernel 已通, 本项关闭待真机复核",
     "fix": "已修 (宿主实测), 真机复核后销账"},
    {"id": "adduser-lock-einval", "layer": "user",
     "symptom": "useradd 锁 /etc/passwd 失败; Alpine adduser 已可建用户",
     "evidence": "2026-12-29 复核 (专职线 src 更新后): Alpine adduser "
                 "-D 建 uid1000 成功但 home EINVAL; Debian/Ubuntu "
                 "useradd 报 /etc/passwd.1001 lock file already used "
                 "(nlink:1) cannot lock, 硬链接锁语义未通",
     "fix": "模拟 flock/fcntl 锁语义 + copy-up 大文件 (passwd 锁文件"
            "与 memfs 交互), batch-046/048"},
    {"id": "debian-assembled-gaps", "layer": "packaging",
     "symptom": "Debian 组装树 17 包: 无 grep/sed/awk/find/tar/apt/"
                "passwd/group/hostname/ps/getent, sha256sum 缺 libcrypto",
     "evidence": "rootfs_fetch DEBIAN_PACKAGES 只有 dpkg+coreutils+"
                 "dash+libs; 本工具 FILL_PACKAGES 官方源补齐后 tier1 跑通",
     "fix": "组装清单并入 FILL_PACKAGES 或 mmdebstrap standard 生成 "
            "(batch-028)"},
    {"id": "systemctl-absent", "layer": "init",
     "symptom": "Ubuntu/Debian 无 systemctl (systemd 未入 base 树), "
                "Alpine 无 rc-service (openrc 未入 minirootfs)",
     "evidence": "which systemctl 空; multi-user wants 在但无本体",
     "fix": "Alpine 补 openrc 包 (本工具); Debian/Ubuntu systemd 闭包"
            "体积登记后决定入树或 policy-rc.d 确定替代 (batch-049: "
            "不挂不假成功, apt-daily 不假装跑, snap 确定失败)"},
    {"id": "toolchain-closure", "layer": "toolchain",
     "symptom": "三树无 gcc/make/git/ssh (python3 本工具补齐验证)",
     "evidence": "CLOSURE_SPEC 官方索引闭包体积登记; gcc 编译在解释"
                "通道步数/内存未验",
     "fix": "联网面通后 guest 内装 build-essential/build-base 差分 "
            "(batch-047), 或文件来源预装闭包入树"},
    {"id": "bash-procsub-devfd", "layer": "fs",
     "symptom": "bash 进程替换 cat <(echo) 报 /dev/fd/63 ENOENT",
     "evidence": "bashdiff 其余全过 (数组/递归/管道/替换/heredoc/"
                 "子shell/trap), 仅 procsub 失败 (batch-078 差分)",
     "fix": "/dev/fd/N 与 /proc/self/fd 一致映射到 guest fd 表"},
    {"id": "memfs-symlink", "layer": "fs",
     "symptom": "guest ln -sf 后 cat 链接读到目标路径字符串, readlink 空",
     "evidence": "原三树异常; 2026-12-29 复核 Debian/Ubuntu ln+"
                 "readlink 已通, Alpine ln 仍读到路径串 (readlink 已通)",
     "fix": "Alpine busybox ln 路径剩余, 真机复核"},
    {"id": "apt3-python-exec", "layer": "elf",
     "symptom": "python3 三树 guest exec 失败 (apt 已修)",
     "evidence": "2026-12-29 复核: Debian apt 3.0.4/Ubuntu apt 2.8.3 "
                 "--version 已通; python3.13/3.12 静默 127, Alpine "
                 "python3 输出空; sha256sum glibc 两树输出空",
     "fix": "定位 python execve/loader (EXEC bias/大二进制), 专职线"
            "第二轮工具链在做"},
    {"id": "sudo-su-pam", "layer": "user",
     "symptom": "Debian sudo -n true / su 报 PAM Critical error abort",
     "evidence": "sudo --version 正常, PAM 初始化失败; /etc/pam.d 与 "
                 "pam_unix 模块 staging 在场但模拟层语义未通",
     "fix": "PAM 会话模拟视图 (batch-048: sudo/su 全模拟, host 恒 app uid)"},
    {"id": "ping-cap-ip", "layer": "syscall",
     "symptom": "ping cap_get_proc ENOSYS, ip addr rc=1",
     "evidence": "Debian staging probe; AF_INET 本就 EAFNOSUPPORT",
     "fix": "capability syscall 确定回答 + netlink 模拟视图或确定错误形态"},
    {"id": "staging-not-guest-install", "layer": "packaging",
     "symptom": "本工具 staging 解包不跑 maintainer 脚本/不更新包数据库",
     "evidence": "apply_package 只解 data.tar 文件; dpkg status/apk "
                 "installed 不含补齐包",
     "fix": "guest 内 dpkg -i/apk add 路径修通 (memfs 上限先修) 后以"
            "装包为正道, staging 只作文件来源规格"},
]

# 包管理/服务确定语义规格 (batch-046~049 消化, 模型在 distro_fulluse)。
PKG_SEMANTICS = {
    "lock": "apk db 锁 / dpkg 锁 / apt 锁分开, 并发第二个明确失败, "
            "进程死锁释放, 中断 fix/configure 回收 (batch-046)",
    "signature": "签名 guest 内验, 模拟层不代验不预拒; 坏包 guest 内"
                 "拒绝 (batch-046)",
    "conffile": "force-confold+confdef 预置, debconf noninteractive",
    "maintainer": "脚本是 guest shell 进程, 调 systemctl/rc-service/"
                  "adduser/modprobe 确定语义不挂不假成功",
    "snap": "snap 相关包确定失败不挂死 (batch-025/049)",
    "timers": "apt-daily 等 timer 不自动跑, 不假装运行 (batch-049)",
    "statvfs": "guest 配额视图, 写满确定失败形态 (batch-046)",
}

# ---------------------------------------------------------------- 批次078
# bash 闭包实测 (Ubuntu noble main arm64 Packages.gz 5977 包): 根集
# bash/coreutils/grep/sed/gawk/findutils/diffutils/tar/gzip/dpkg/apt
# Pre-Depends+Depends 传递闭包 alternatives 取第一 = 57 包,
# Installed-Size 合计 82073KB; 未解析虚拟包 awk 一个 (gawk/mawk
# 提供, 解析器响亮报告)。本工具闭包解析器用 Provides 解析 awk,
# 与批次解析器口径差异登记, 不静默。关键版本: bash 5.2.21-2ubuntu4
# Essential Pre-Depends libc6+libtinfo6; coreutils 9.4-3ubuntu6
# Pre-Depends libacl1/libattr1/libc6/libgmp10/libselinux1/libssl3t64;
# dpkg 1.22.6 Depends tar; apt 2.7.14 Depends gpgv/libapt-pkg/
# ubuntu-keyring/libgnutls/libseccomp2/libstdc++/libsystemd0。
# 结论: 12 命令离闭包差一个数量级, 缺的不是命令清单是整包文件
# 来源 + 依赖库在模拟层可执行; 文件来源 ubuntu-base (batch-027),
# 执行在模拟层 (batch-035)。bash 源码站 savannah 本批 502 未取得,
# 需求按 POSIX 语义与 batch-016/035 写, 不冒充读过源码。
BASH_CLOSURE_078 = {
    "roots": ["bash", "coreutils", "grep", "sed", "gawk", "findutils",
              "diffutils", "tar", "gzip", "dpkg", "apt"],
    "index_packages": 5977, "closure_packages": 57,
    "installed_kb": 82073, "unresolved_virtual": ["awk"],
    "versions": {"bash": "5.2.21-2ubuntu4", "coreutils": "9.4-3ubuntu6",
                 "dpkg": "1.22.6", "apt": "2.7.14"},
}
BASH_SIM_REQUIREMENTS = {
    "process": "fork/execve/waitpid WUNTRACED|WCONTINUED, setpgid/"
               "getpgrp, kill 进程组, pipe+dup2+close-on-exec, "
               "here-doc 临时文件或管道, 进程替换 /dev/fd/N 与 "
               "/proc/self/fd 一致, coproc 双向管道",
    "job_control": "tcgetpgrp/tcsetpgrp, SIGCHLD, SIGINT/SIGQUIT 前台"
                   "组, SIGTSTP/SIGTTIN/SIGTTOU 停止与 fg/bg SIGCONT, "
                   "SIGWINCH; sigprocmask fork 继承 exec 重置捕获",
    "terminal": "readline 原始模式 termios, /dev/tty, isatty, "
                "TIOCGWINSZ; 非交互脚本不需要作业控制, 脚本/交互两档分开测",
    "files": ".bashrc/profile, 历史追加, 补全 getdents, glob stat/"
             "lstat, test access/stat; 文件不持久则历史配置每次重置, "
             "持久化是 bash 完整可用前提",
    "memory": "bash+libc6+libtinfo+readline 映射, 堆随变量/数组/命令"
              "替换增长, 栈上限 8MiB; guest 32MiB 时复杂脚本+子进程 "
              "coreutils 并发易顶格 (与 FORTIFY 方向 batch-077 关联)",
    "differential": ["脚本档: 管道三段/命令替换/here-doc/进程替换/"
                     "数组/函数递归/trap EXIT|INT/子shell隔离",
                     "交互档: Ctrl-C/Z, fg, jobs, 窗口尺寸",
                     "闭包档: 57 包逐包校验, awk 虚拟包登记, DT_NEEDED "
                     "在模拟文件视图可达 (ldd 等价)",
                     "内存档: 32MiB 与放大配置对照峰值"],
}


def bash_closure_078(fetch=True):
    """复现 batch-078 闭包计数: 全闭包 (不跳过树内已装), 返回包数/
    Installed-Size 合计/虚拟包解析登记。索引已滚动时数字以实测为准,
    与批次值差分登记不硬凑。"""
    pkgs, meta = deb_index("ubuntu", fetch)
    if pkgs is None:
        return None
    order, missing = deb_closure(pkgs, BASH_CLOSURE_078["roots"], set())
    return {"packages": len(order),
            "installed_kb": sum(int(pkgs[n].get("Installed-Size", 0))
                                for n in order),
            "missing": missing, "index_packages": meta["packages"],
            "batch078": BASH_CLOSURE_078}


# ---------------------------------------------------------------- 批次079
# 包管理四档门 (分档, 不是冒烟; 每档不过不进下一档, 档位结果登记,
# 不用 apt --version 算数)。dpkg 上游 lib/dpkg/dbmodify.c 564 行
# 原文 (salsa, GPL-2.0-or-later 逐文件); apk-tools 上游路径本批 404
# 未取得, apk 按 batch-025/026 规格并注明。
PKG_TIERS_079 = [
    {"tier": 1, "name": "dpkg-unpack",
     "spec": "dpkg --unpack 无 maintainer script 包, 文件落模拟文件"
             "视图, dpkg -l/--status 读回一致, --remove 后文件消失"},
    {"tier": 2, "name": "dpkg-configure",
     "spec": "带 postinst 包 configure 成功 (guest shell 执行), 失败"
             "进 half-configured, --configure -a 恢复, --audit 一致"},
    {"tier": 3, "name": "apt-online",
     "spec": "apt update 拉 InRelease+Packages, gpgv guest 内验签, "
             "apt install 小包下载/解包/configure/triggers 全程"},
    {"tier": 4, "name": "full-kill-recovery",
     "spec": "apt install build-essential 类大闭包, 中途 kill 后 "
             "dpkg --configure -a 恢复 (batch-025 kill 差分)"},
    {"tier": 1, "name": "apk-add-plain",
     "spec": "apk add 无脚本包 (ukernel 内验收, proot 能跑不算数)"},
    {"tier": 2, "name": "apk-add-script",
     "spec": "apk add 带脚本包, 签名 guest 内验 /etc/apk/keys; "
             "apk-tools 3 数据库格式与 2 不兼容, 版本钉死 (现钉 2.14.9)"},
    {"tier": 3, "name": "apk-upgrade",
     "spec": "apk upgrade + kill 恢复, /lib/apk/db/installed 与 "
             "scripts/triggers 一致"},
]
PKG_SEMANTICS_079 = {
    "dpkg_lock": "/var/lib/dpkg/lock 与 lock-frontend flock/fcntl, "
                 "持有者 guest 进程, 进程死释放, 并发第二个真实形状"
                 "锁错误 (dbmodify.c lock 出现 65 次)",
    "status_atomic": "status 写临时文件+fsync+rename+fsync 目录; "
                     "rename 原子与 fsync 持久是前提, 与持久化同源",
    "unpack": "tar mode/owner/symlink/hardlink/setuid 呈现, conffile "
              "保留与 .dpkg-new, diversions/alternatives, triggers "
              "队列; owner 呈现 guest uid 不泄漏 host app uid",
    "maintainer_env": "DEBIAN_FRONTEND 注入, PATH 含 /usr/sbin, "
                      "systemctl/adduser/ldconfig 确定回答, ldconfig "
                      "更新模拟视图动态链接缓存 guest ld.so 读同一份",
    "apt_methods": "/usr/lib/apt/methods/http 经 guest socket 出网, "
                   "DNS/TLS batch-048, 代理 env 透传登记",
    "apt_sandbox": "默认降权 _apt + 可能 seccomp (libseccomp2 在闭包); "
                   "模拟层 setuid/seccomp 回答确定: 模拟成功或 "
                   "APT::Sandbox::User=root 确定路径登记, 不挂不假成功",
    "apt_cache": "/var/cache/apt/archives 与 lists 持久化, reset 不丢",
    "negatives": "坏签名拒绝/锁冲突/statvfs 配额满确定失败/conffile "
                 "修改后升级保留; 每档后 dpkg --audit 空或预期一致; "
                 "同包 proot 与 ukernel 安装后文件清单/mode/owner 对比 "
                 "(proot 只作对照)",
}

# ---------------------------------------------------------------- 批次080
# 持久 FS 方案: 推荐 overlay (rootfs 只读下层 + 可写上层宿主目录)
# + 元数据旁路 (guest owner/mode/setuid/设备节点存旁路索引, 数据面
# 零拷贝 fsync 直落宿主); 镜像文件自管 FS 只在需要快照/回滚时评估。
# 一致性: rename 原子落宿主 rename; dpkg status 写临时+fsync+
# rename+fsync 目录, 崩溃要么旧要么新; fsync/fdatasync/sync 透传
# 不假装成功 (默认真 fsync, 包管理正确性优先); hardlink 落宿主,
# 不支持时模拟层登记链接组 stat nlink/ino 一致; symlink 原样落
# 宿主目标不改写, 绝对链接 guest 内解析; sparse/ftruncate/
# fallocate 登记; statvfs 报 guest 配额非宿主分区; 大小写/编码
# 原样字节, 宿主名冲突转义登记。元数据对账: 以文件存在为准,
# 元数据缺失给默认并响亮计数。生命周期: 首启 rootfs 解包只读下层
# 校验和 (batch-026/027); 重启保留上层 vs 工厂重置显式清上层不能
# 混; app 被杀/设备重启后对账计数; 上层打包导出/导入元数据随包;
# 配额上限超限 ENOSPC 确定, apt 预检 statvfs 同一配额。差分: 写+
# reset 读回 mode/owner, apt install 后 reset dpkg -l 仍在, kill -9
# dpkg configure 中途 status 旧/新二选一 audit 可恢复, rename 覆盖/
# hardlink 双见/symlink guest 解析/whiteout reset 不复活, 配额满
# ENOSPC, fsync 后杀进程数据在。五项真机缺口研究齐 (077-080)。
PERSIST_SPEC_080 = {
    "scheme": "overlay 只读下层 + 上层宿主目录 + 元数据旁路 (方案3+1)",
    "rejected": "镜像文件自管 FS (方案2) 只在快照/回滚需求时评估",
    "rename_fsync": "rename 落宿主原子; status 临时+fsync+rename+"
                    "fsync 目录; fsync 透传不假成功",
    "metadata": "owner/mode/setuid/设备节点旁路索引; 对账以文件存在"
                "为准, 缺失默认+响亮计数",
    "lifecycle": "重启保留上层; 工厂重置显式清上层; 两者 UI/命令分开",
    "quota": "上层总量上限, 超限 ENOSPC 确定, statvfs 同一配额",
    "export": "上层打包导出/导入, 元数据随包, 换设备恢复差分",
}


def staging_fixups(stage, distro):
    """staging 树 maintainer-script 等价物 (如实标注, 非 guest 装包)。

    - ca-certificates: bundle 由 postinst update-ca-certificates
      生成, staging 等价 = 拼接 /usr/share/ca-certificates/**/*.crt。
    - base-passwd: /etc/passwd|group 由 postinst 从 .master 生成。
    - alternatives: awk->mawk, vi->vim.tiny 链接由 update-alternatives
      在 postinst 建, staging 等价 = 建 symlink。
    - injected: /etc/hosts + resolv.conf 由 ukernel 注入 (injected 区)。
    返回已做 fixup 清单, 门禁逐项核对, 不冒充 maintainer 已在 guest 跑。
    """
    done = []
    if distro in ("ubuntu", "debian"):
        certs = []
        base = os.path.join(stage, "usr/share/ca-certificates")
        for dirpath, _, files in os.walk(base):
            for name in sorted(files):
                if name.endswith(".crt"):
                    certs.append(os.path.join(dirpath, name))
        if certs:
            dst = os.path.join(stage, "etc/ssl/certs/ca-certificates.crt")
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(dst, "wb") as out:
                for cert in certs:
                    out.write(open(cert, "rb").read())
            done.append("ca-bundle:%d" % len(certs))
        for link, target in (("usr/bin/awk", "mawk"),
                             ("usr/bin/vi", "vim.tiny"),
                             ("usr/bin/which", "which.gnu")):
            path = os.path.join(stage, link)
            if not os.path.lexists(path) and os.path.lexists(
                    os.path.join(stage, "usr/bin", target)):
                os.symlink(target, path)
                done.append("alternatives:%s->%s" % (link, target))
    if distro == "debian":
        for name in ("passwd", "group"):
            dst = os.path.join(stage, "etc", name)
            master = os.path.join(stage, "usr/share/base-passwd",
                                  name + ".master")
            if not os.path.exists(dst) and os.path.exists(master):
                shutil.copy(master, dst)
                done.append("base-passwd:%s" % name)
    hosts = os.path.join(stage, "etc/hosts")
    if not os.path.exists(hosts) or "localhost" not in open(
            hosts, errors="replace").read():
        with open(hosts, "w") as f:
            f.write("127.0.0.1 localhost\n::1 localhost ip6-localhost\n")
        done.append("injected:hosts")
    with open(os.path.join(stage, "etc/resolv.conf"), "w") as f:
        f.write(resolv_conf(["127.0.0.53"]))  # DNS stub, 不绕过写死公网 DNS (串行合并修正)
    done.append("injected:resolv.conf")
    return done
