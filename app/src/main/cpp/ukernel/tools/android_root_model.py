#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""android-root phase1: 自有 root 完整安卓12-17 凭据模型。

口径 (岡田 2026-12-30): guest 自有 root (UID0 身份) 对齐
安卓12-17 root 语义, 不是宿主真 root、不绕过宿主授权。
资料分离只读: research/android-root/ (AOSP
android_filesystem_config.h AID 表、init README、SELinux 页、
bionic api-level.h; Apache-2.0/BSD 署名保留, clean-room
只借语义不抄代码)。下载失败如实: fs_config.h 与旧路径
android_ids.h 404, 已换现行路径取得 AID 表。

模型面: AID 身份表、app/isolated/shared uid 解码、root/
system/shell/init 凭据、capability 五集与 uid 转换代数
(capabilities(7) 同 ukernel.c uk_cap_uid_transition 口径)、
ambient/bounding/securebits、su 域转换、root 环境、root
下写入/读取/删除保留。真机未验证。
"""
import hashlib
from dataclasses import dataclass, field, replace

CAP_LAST = 40                     # CAP_CHECKPOINT_RESTORE
CAP_FULL = (1 << (CAP_LAST + 1)) - 1
MSG_MORE = 0x8000  # phase41 send flags (Linux 值)
CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH = 0, 1, 2
CAP_FOWNER, CAP_FSETID, CAP_KILL, CAP_SETGID = 3, 4, 5, 6
CAP_SETUID, CAP_SETPCAP, CAP_SYS_ADMIN, CAP_SYS_RESOURCE = 7, 8, 21, 24
CAP_SYS_CHROOT, CAP_MKNOD, CAP_AUDIT_WRITE = 18, 27, 29

# 安卓版本 -> API (12=31/32 双 API, 17=37 为项目 --api 37
# 口径; 下载的 api-level.h main 只到 V=35, 36/37 如实标注)
ANDROID_API = {12: (31, 32), 13: (33,), 14: (34,), 15: (35,),
               16: (36,), 17: (37,)}

# AID 表 (android_filesystem_config.h 实测子集, 值逐字)
AID = {
    "root": 0, "system": 1000, "radio": 1001, "bluetooth": 1002,
    "graphics": 1003, "input": 1004, "audio": 1005, "camera": 1006,
    "log": 1007, "wifi": 1010, "adb": 1011, "install": 1012,
    "media": 1013, "dhcp": 1014, "sdcard_rw": 1015, "vpn": 1016,
    "keystore": 1017, "drm": 1019, "mdnsr": 1020, "gps": 1021,
    "media_rw": 1023, "mtp": 1024, "nfc": 1027, "sdcard_r": 1028,
    "package_info": 1032, "logd": 1036, "audioserver": 1041,
    "cameraserver": 1047, "webview_zygote": 1053,
    "tombstoned": 1058, "statsd": 1066, "shell": 2000,
    "diag": 2002, "inet": 3003, "net_raw": 3004, "net_admin": 3005,
    "net_bw_stats": 3006, "net_bw_acct": 3007, "readproc": 3009,
    "shared_relro": 1037, "secure_element": 1068,
    "network_stack": 1073, "sdk_sandbox": 1090,
    "everybody": 9997, "nobody": 9999,
}
AID_APP_START = 10000
AID_CACHE_GID_START = 20000
AID_EXT_GID_START = 30000
AID_SHARED_GID_START = 50000
AID_ISOLATED_START = 90000
AID_USER_OFFSET = 100000
AID_OEM_RESERVED = (2900, 2999)
AID_SYSTEM_RESERVED = (6000, 6499)


class RootError(Exception):
    def __init__(self, kind, msg=""):
        super().__init__(msg or kind)
        self.kind = kind


def aid_name(uid):
    """uid -> 安卓身份名; app/isolated/shared 解码, 未知响亮。"""
    if not isinstance(uid, int) or uid < 0:
        raise RootError("bad-uid", repr(uid))
    user, appid = divmod(uid, AID_USER_OFFSET)
    for name, val in AID.items():
        if appid == val:
            return name if user == 0 else "%s@user%d" % (name, user)
    if AID_ISOLATED_START <= appid < AID_USER_OFFSET:
        return "isolated_%d@user%d" % (appid - AID_ISOLATED_START, user)
    if AID_SHARED_GID_START <= appid < AID_ISOLATED_START:
        return "shared_gid_%d@user%d" % (appid - AID_SHARED_GID_START, user)
    if AID_EXT_GID_START <= appid < AID_SHARED_GID_START:
        return "ext_gid_%d@user%d" % (appid - AID_EXT_GID_START, user)
    if AID_CACHE_GID_START <= appid < AID_EXT_GID_START:
        return "cache_gid_%d@user%d" % (appid - AID_CACHE_GID_START, user)
    if AID_APP_START <= appid < AID_CACHE_GID_START:
        return "app_%d@user%d" % (appid - AID_APP_START, user)
    if AID_OEM_RESERVED[0] <= appid <= AID_OEM_RESERVED[1]:
        return "oem_reserved_%d" % appid
    if AID_SYSTEM_RESERVED[0] <= appid <= AID_SYSTEM_RESERVED[1]:
        return "system_reserved_%d" % appid
    raise RootError("unknown-aid", str(uid))


def app_uid(user, app_index):
    if user < 0 or app_index < 0:
        raise RootError("bad-uid")
    return user * AID_USER_OFFSET + AID_APP_START + app_index


@dataclass
class Credential:
    uid: int = 10000
    euid: int = 10000
    suid: int = 10000
    fsuid: int = 10000
    gid: int = 10000
    egid: int = 10000
    sgid: int = 10000
    fsgid: int = 10000
    groups: tuple = ()
    cap_eff: int = 0
    cap_prm: int = 0
    cap_inh: int = 0
    cap_bnd: int = CAP_FULL
    cap_amb: int = 0
    securebits: int = 0          # NOROOT1 NO_SETUID_FIXUP4 KEEP16
    keepcaps: bool = False
    context: str = "u:r:untrusted_app:s0"
    comm: str = "app"
    android_user: int = 0        # phase3: 多用户 id (root 全局)
    # phase6 attr 面 (空=未设置, 同 /proc/self/attr/* 空读)
    exec_context: str = ""
    fscreate_context: str = ""
    keycreate_context: str = ""
    sockcreate_context: str = ""

    def has_cap(self, cap):
        return bool(self.cap_eff >> cap & 1)

    def is_root(self):
        return self.euid == 0


def root_credential(comm="init", context="u:r:init:s0", user=0):
    """guest 自有 root: UID0 四元组 + cap 全集 eff/prm/bnd,
    inh/amb 空 (同 uk_cap_ensure euid0 派生)。phase3:
    多用户下 root 仍全局 UID0, user 只记调用用户。"""
    return Credential(uid=0, euid=0, suid=0, fsuid=0,
                      gid=0, egid=0, sgid=0, fsgid=0, groups=(0,),
                      cap_eff=CAP_FULL, cap_prm=CAP_FULL,
                      cap_inh=0, cap_bnd=CAP_FULL, cap_amb=0,
                      context=context, comm=comm, android_user=user)


def system_credential():
    """system_server: uid1000 非 root (安卓真口径)。"""
    return Credential(uid=1000, euid=1000, suid=1000, fsuid=1000,
                      gid=1000, egid=1000, sgid=1000, fsgid=1000,
                      groups=(1000,), context="u:r:system_server:s0",
                      comm="system_server")


def shell_credential():
    return Credential(uid=2000, euid=2000, suid=2000, fsuid=2000,
                      gid=2000, egid=2000, sgid=2000, fsgid=2000,
                      groups=(2000, AID["inet"], AID["log"],
                              AID["readproc"]),
                      context="u:r:shell:s0", comm="sh")


def su_transition(cred):
    """guest su: 转自有 root + u:r:su:s0 (同终端/直通入口
    口径); 宿主凭据不触碰。"""
    return root_credential(comm="su", context="u:r:su:s0",
                           user=cred.android_user)


def root_env():
    return {"PATH": "/bin:/usr/bin:/sbin:/usr/sbin",
            "HOME": "/root", "USER": "root", "LOGNAME": "root",
            "SHELL": "/bin/uksh", "TERM": "xterm-256color",
            "LANG": "C.UTF-8"}


def _uid_transition(old, new):
    """capabilities(7) uid 变换, 同 uk_cap_uid_transition。"""
    c = replace(old, uid=new.uid, euid=new.euid, suid=new.suid,
                fsuid=new.euid)
    if (old.uid, old.euid, old.suid) != (c.uid, c.euid, c.suid):
        c.cap_amb = 0
    if c.securebits & 4:                      # NO_SETUID_FIXUP
        return c
    if (0 in (old.uid, old.euid, old.suid)
            and c.uid and c.euid and c.suid):
        c.cap_eff = 0
        if not c.keepcaps:
            c.cap_prm = 0
    elif old.euid == 0 and c.euid:
        c.cap_eff = 0
    elif old.euid and c.euid == 0 and not (c.securebits & 1):
        c.cap_eff = c.cap_prm                 # NOROOT 关闭恢复
    return c


def seteuid(cred, euid):
    if cred.euid != 0 and euid not in (cred.uid, cred.euid, cred.suid):
        raise RootError("eperm", "seteuid")
    return _uid_transition(cred, replace(cred, euid=euid))


def setuid(cred, uid):
    if cred.euid == 0:
        return _uid_transition(
            cred, replace(cred, uid=uid, euid=uid, suid=uid))
    if uid not in (cred.uid, cred.suid):
        raise RootError("eperm", "setuid")
    return _uid_transition(cred, replace(cred, euid=uid))


def setgroups(cred, groups):
    if cred.euid != 0 and not cred.has_cap(CAP_SETGID):
        raise RootError("eperm", "setgroups")
    if len(groups) > 32:
        raise RootError("einval", "groups>32 guest cap")
    return replace(cred, groups=tuple(groups))


def capset(cred, eff=None, prm=None, inh=None):
    """capset 集代数: 新 prm 须旧 prm 子集且不超 bnd;
    新 inh 须 (旧 inh|prm) 子集; eff 须新 prm 子集;
    ambient 同步收窄为 prm&inh。"""
    eff = cred.cap_eff if eff is None else eff
    prm = cred.cap_prm if prm is None else prm
    inh = cred.cap_inh if inh is None else inh
    if prm & ~cred.cap_prm or prm & ~cred.cap_bnd:
        raise RootError("eperm", "prm not subset")
    if inh & ~(cred.cap_inh | cred.cap_prm):
        raise RootError("eperm", "inh not subset")
    if eff & ~prm:
        raise RootError("eperm", "eff not subset of prm")
    return replace(cred, cap_eff=eff, cap_prm=prm, cap_inh=inh,
                   cap_amb=cred.cap_amb & prm & inh)


def cap_ambient_raise(cred, cap):
    if cred.securebits & 64:                  # NO_CAP_AMBIENT_RAISE
        raise RootError("eperm", "no_cap_ambient_raise")
    if not (cred.cap_inh >> cap & 1 and cred.cap_prm >> cap & 1):
        raise RootError("eperm", "ambient needs inh+prm")
    return replace(cred, cap_amb=cred.cap_amb | (1 << cap))


def cap_bset_drop(cred, cap):
    if not cred.has_cap(CAP_SETPCAP):
        raise RootError("eperm", "bset drop needs CAP_SETPCAP")
    return replace(cred, cap_bnd=cred.cap_bnd & ~(1 << cap))


def status_lines(cred):
    """同 C /proc status 六线口径 (Groups/Cap 五线)。"""
    return {
        "Uid": "%d\t%d\t%d\t%d" % (cred.uid, cred.euid,
                                   cred.suid, cred.fsuid),
        "Gid": "%d\t%d\t%d\t%d" % (cred.gid, cred.egid,
                                   cred.sgid, cred.fsgid),
        "Groups": "".join("%d " % g for g in cred.groups),
        "CapInh": "%016x" % cred.cap_inh,
        "CapPrm": "%016x" % cred.cap_prm,
        "CapEff": "%016x" % cred.cap_eff,
        "CapBnd": "%016x" % cred.cap_bnd,
        "CapAmb": "%016x" % cred.cap_amb,
    }


class RootFs:
    """root 下写入/读取/删除保留面 (删不存在响亮, 删后重建)。"""

    def __init__(self):
        self.files = {}

    def write(self, cred, path, data):
        self.files[path] = (cred.euid, bytes(data))

    def read(self, cred, path):
        if path not in self.files:
            raise RootError("enoent", path)
        return self.files[path][1]

    def delete(self, cred, path):
        if path not in self.files:
            raise RootError("enoent", path)
        del self.files[path]


# ---- phase2: init 服务凭据 / adb root 同步 / app_process 身份 /
# file capabilities exec 组合 / 分区面 ----
# 资料分离 research/android-root/ phase2 新增 zygote.html +
# app-sandbox.html (source.android.com) + capabilities7.html
# (man7) 只读 clean-room, sha256 见 SOURCES.md。init 服务
# user/group/capabilities 与 adb root 门控同
# tools/android_init_boot_model.py phase3/4 口径同步, 不另立。

CAP_NAMES = (
    "CHOWN DAC_OVERRIDE DAC_READ_SEARCH FOWNER FSETID KILL "
    "SETGID SETUID SETPCAP LINUX_IMMUTABLE NET_BIND_SERVICE "
    "NET_BROADCAST NET_ADMIN NET_RAW IPC_LOCK IPC_OWNER "
    "SYS_MODULE SYS_RAWIO SYS_CHROOT SYS_PTRACE SYS_PACCT "
    "SYS_ADMIN SYS_BOOT SYS_NICE SYS_RESOURCE SYS_TIME "
    "SYS_TTY_CONFIG MKNOD LEASE AUDIT_WRITE AUDIT_CONTROL "
    "SETFCAP MAC_OVERRIDE MAC_ADMIN SYSLOG WAKE_ALARM "
    "BLOCK_SUSPEND AUDIT_READ PERFMON BPF CHECKPOINT_RESTORE"
).split()
assert len(CAP_NAMES) == CAP_LAST + 1


def cap_mask(names):
    mask = 0
    for n in names:
        if n == "ALL":
            return CAP_FULL
        if n not in CAP_NAMES:
            raise RootError("bad-capability", n)
        mask |= 1 << CAP_NAMES.index(n)
    return mask


def service_credential(user="root", groups=("root",),
                       capabilities=None,
                       seclabel="u:r:init:s0", comm="svc"):
    """init 服务凭据真应用 (同 init-boot _apply_service_options):
    未声明 user 即 root; 无 capabilities 选项 root 全有、
    非 root 全丢; 有选项 eff/prm/inh/amb 同集、bnd 收窄同集
    (ambient 须 inh&prm, init 以 ambient 保非 root 服务能力)。"""
    uid = AID.get(user)
    if uid is None:
        raise RootError("unknown-aid", user)
    gids = []
    for g in groups:
        if g not in AID:
            raise RootError("unknown-aid", g)
        gids.append(AID[g])
    if capabilities is None:
        caps = CAP_FULL if uid == 0 else 0
        bnd = CAP_FULL
        inh = amb = 0
    else:
        caps = cap_mask(capabilities)
        bnd = inh = amb = caps
    return Credential(uid=uid, euid=uid, suid=uid, fsuid=uid,
                      gid=gids[0], egid=gids[0], sgid=gids[0],
                      fsgid=gids[0], groups=tuple(gids),
                      cap_eff=caps, cap_prm=caps, cap_inh=inh,
                      cap_bnd=bnd, cap_amb=amb,
                      context=seclabel, comm=comm)


ADBD_GROUPS = (2000, 1004, 1007, 1011, 3003, 1015, 1028, 3009)


def adb_credential(props):
    """adb root 门控同 init-boot phase4: ro.secure 默认降权,
    ro.debuggable=1 且 service.adb.root=1 才保留 guest 自有
    root (u:r:su:s0); unroot 强制降 shell; 非 debuggable
    丢 bounding。user 构建不冒充 root。"""
    ro_secure = props.get("ro.secure", "1") not in ("0", "false")
    debuggable = props.get("ro.debuggable", "0") == "1"
    drop = ro_secure
    prop = props.get("service.adb.root", "")
    if debuggable and prop == "1":
        drop = False
    if prop == "0":
        drop = True
    if not drop:
        return root_credential(comm="adbd", context="u:r:su:s0")
    return Credential(uid=2000, euid=2000, suid=2000, fsuid=2000,
                      gid=2000, egid=2000, sgid=2000, fsgid=2000,
                      groups=ADBD_GROUPS,
                      cap_bnd=CAP_FULL if debuggable else 0,
                      context="u:r:adbd:s0", comm="adbd")


def app_process_credential(user=0, app_index=0, isolated=False,
                           internet=False):
    """zygote(root) fork 后 specialization: app uid
    (10000+ / isolated 90000+ + user offset), cap 全丢
    bnd 空, 组集 cache/ext/shared gid 派生 + inet 可选,
    untrusted_app 域。root 不带入 app。"""
    if isolated:
        uid = user * AID_USER_OFFSET + AID_ISOLATED_START + app_index
        groups = (uid,)
        ctx = "u:r:isolated_app:s0"
    else:
        uid = app_uid(user, app_index)
        groups = (uid,
                  user * AID_USER_OFFSET + AID_CACHE_GID_START
                  + app_index,
                  user * AID_USER_OFFSET + AID_EXT_GID_START
                  + app_index)
        if internet:
            groups = groups + (AID["inet"],)
        ctx = "u:r:untrusted_app:s0"
    return Credential(uid=uid, euid=uid, suid=uid, fsuid=uid,
                      gid=uid, egid=uid, sgid=uid, fsgid=uid,
                      groups=groups, cap_bnd=0, context=ctx,
                      comm="app_process", android_user=user)


def exec_file_caps(cred, file_prm=0, file_inh=0, file_eff=False,
                   owner_uid=None, setuid=False, nosuid=False):
    """capabilities(7) exec 变换同 C uk_file_caps_lookup 面:
    P'(prm) = (amb & bnd) | (inh & file_inh) | (file_prm & bnd);
    root 特殊: ruid/euid 0 时 file_prm 视全集、file_eff 视 1
    (NOROOT 关闭时); eff' = prm' if file_eff else amb&bnd。
    setuid owner 生效 (nosuid 挂载剥 setuid+file caps)。
    uid 变换后 ambient 清 (同 _uid_transition)。"""
    c = replace(cred)
    if setuid and not nosuid and owner_uid is not None:
        c = _uid_transition(c, replace(c, euid=owner_uid,
                                       suid=owner_uid))
    if nosuid:
        file_prm = file_inh = 0
        file_eff = False
    root_special = (0 in (c.uid, c.euid)
                    and not (c.securebits & 1))
    if root_special:
        file_prm = CAP_FULL
        file_eff = True
    amb = c.cap_amb & c.cap_bnd
    prm = amb | (c.cap_inh & file_inh) | (file_prm & c.cap_bnd)
    c.cap_prm = prm
    c.cap_eff = prm if file_eff else amb
    c.cap_amb = amb
    return c


class PartitionRootFs(RootFs):
    """分区面同步: userdata rw 自有 root 写/读/删/重建保留;
    system ro 挂载面写删响亮拒, 不连带只读化 userdata;
    flash 面 (分区表) 对 ro 分区照常可写。"""

    RO = ("system", "vendor", "product", "system_ext")

    def __init__(self):
        super().__init__()
        self.flash = {}

    def _part(self, path):
        return path.strip("/").split("/", 1)[0]

    def write(self, cred, path, data):
        if self._part(path) in self.RO:
            raise RootError("erofs", path)
        super().write(cred, path, data)

    def delete(self, cred, path):
        if self._part(path) in self.RO:
            raise RootError("erofs", path)
        super().delete(cred, path)

    def flash_write(self, part, data):
        self.flash[part] = bytes(data)

    def flash_read(self, part):
        if part not in self.flash:
            raise RootError("enoent", part)
        return self.flash[part]

    def flash_delete(self, part):
        if part not in self.flash:
            raise RootError("enoent", part)
        del self.flash[part]


# ---- phase3: seapp_contexts 类别 / 多用户 root / root 组集 ----
# 资料分离 research/android-root/seapp-multiuser-phase3-notes.md
# 只读 clean-room (AOSP seapp_contexts + UserHandle 语义,
# Apache-2.0 署名在笔记)。同 init-boot seapp 解析面口径同步
# (key=value 行), 本面补优先级查找与 level 计算。

MIN_SECONDARY_USER_ID = 10
USER_SENTINELS = {-1: "USER_ALL", -2: "USER_CURRENT",
                  -3: "USER_CURRENT_OR_SELF", -10000: "USER_NULL"}


def check_user_id(user):
    """真用户 id: 0 系统/owner 或 >=10 次用户; 哨兵/1-9 响亮拒。"""
    if not isinstance(user, int) or isinstance(user, bool):
        raise RootError("bad-user", repr(user))
    if user in USER_SENTINELS:
        raise RootError("sentinel-user", USER_SENTINELS[user])
    if user != 0 and user < MIN_SECONDARY_USER_ID:
        raise RootError("bad-user", str(user))
    if user > 2**31 // AID_USER_OFFSET - 1:
        raise RootError("bad-user", str(user))
    return user


def get_uid(user, appid):
    check_user_id(user)
    if not isinstance(appid, int) or not 0 <= appid < AID_USER_OFFSET:
        raise RootError("bad-appid", repr(appid))
    return user * AID_USER_OFFSET + appid


def user_id_of(uid):
    if not isinstance(uid, int) or uid < 0:
        raise RootError("bad-uid", repr(uid))
    return uid // AID_USER_OFFSET


def app_id_of(uid):
    if not isinstance(uid, int) or uid < 0:
        raise RootError("bad-uid", repr(uid))
    return uid % AID_USER_OFFSET


def su_for_user(cred, user):
    """多用户 su: 目标用户校验后仍全局 UID0 自有 root
    (不做 user*100000+0 假 root), 调用用户记 android_user。"""
    check_user_id(user)
    return root_credential(comm="su", context="u:r:su:s0", user=user)


def resolve_groups(names, user=0):
    """root 组集全口径: AID 名 / app|cache|ext|shared 偏移名
    (u<user>_a<n> 形亦收) / 数字 gid; 去重保序, 上限 32
    guest cap, 未知响亮拒。"""
    check_user_id(user)
    out = []
    for n in names:
        if isinstance(n, int):
            gid = n
        elif n in AID:
            gid = AID[n]
        else:
            gid = None
            for prefix, base in (("app_", AID_APP_START),
                                 ("cache_gid_", AID_CACHE_GID_START),
                                 ("ext_gid_", AID_EXT_GID_START),
                                 ("shared_gid_", AID_SHARED_GID_START),
                                 ("isolated_", AID_ISOLATED_START)):
                if n.startswith(prefix) and n[len(prefix):].isdigit():
                    gid = get_uid(user, base + int(n[len(prefix):]))
                    break
            if gid is None and n.startswith("u") and "_a" in n:
                u, a = n[1:].split("_a", 1)
                if u.isdigit() and a.isdigit():
                    gid = get_uid(int(u), AID_APP_START + int(a))
            if gid is None:
                raise RootError("unknown-aid", str(n))
        if gid < 0:
            raise RootError("bad-gid", str(n))
        if gid not in out:
            out.append(gid)
    if len(out) > 32:
        raise RootError("einval", "groups>32 guest cap")
    return tuple(out)


def root_with_groups(names, user=0, comm="su"):
    c = su_for_user(root_credential(), user)
    return replace(c, groups=resolve_groups(names, user), comm=comm)


SEAPP_SELECTORS = ("isSystemServer", "isEphemeralApp", "user",
                   "seinfo", "name", "isPrivApp",
                   "minTargetSdkVersion", "fromRunAs",
                   "isIsolatedComputeApp", "isSdkSandboxNext",
                   "isSdkSandboxAudit")
SEAPP_OUTPUTS = ("domain", "type", "levelFrom", "level")


def parse_seapp_contexts(text):
    """seapp_contexts 行解析: key=value 空格分隔, # 注释,
    neverallow 行登记跳过 (构建期断言不入查找), 坏行/
    未知键/重复选择器条目响亮拒。"""
    entries, seen = [], set()
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.lower().startswith("neverallow"):
            continue
        entry = {}
        for tok in line.split():
            if "=" not in tok:
                raise RootError("bad-seapp", raw)
            k, v = tok.split("=", 1)
            if k not in SEAPP_SELECTORS + SEAPP_OUTPUTS:
                raise RootError("bad-seapp-key", k)
            if k in entry:
                raise RootError("bad-seapp", raw)
            entry[k] = v
        sel = tuple(sorted((k, entry[k]) for k in entry
                           if k in SEAPP_SELECTORS))
        if sel in seen:
            raise RootError("duplicate-seapp", raw)
        seen.add(sel)
        if entry.get("levelFrom", "none") not in (
                "none", "all", "app", "user"):
            raise RootError("bad-seapp-level", raw)
        entries.append(entry)
    return entries


# phase4: 默认条目全表 46 条 (research/android-root/
# seapp_contexts.aosp.txt 实测转录数据面, 厂商条不在内)
DEFAULT_SEAPP = parse_seapp_contexts("""
isSystemServer=true domain=system_server_startup
user=_app seinfo=platform name=com.android.traceur domain=traceur_app type=app_data_file levelFrom=all
user=system seinfo=platform domain=system_app type=system_app_data_file
user=system seinfo=platform isPrivApp=true name=com.android.DeviceAsWebcam domain=device_as_webcam type=system_app_data_file levelFrom=all
user=bluetooth seinfo=bluetooth domain=bluetooth type=bluetooth_data_file
user=network_stack seinfo=network_stack domain=network_stack type=radio_data_file
user=nfc seinfo=platform domain=nfc type=nfc_data_file
user=nfc seinfo=nfc domain=nfc type=nfc_data_file
user=secure_element seinfo=platform domain=secure_element levelFrom=all
user=radio seinfo=platform domain=radio type=radio_data_file
user=shared_relro domain=shared_relro levelFrom=all
user=shell seinfo=platform domain=shell name=com.android.shell type=shell_data_file
user=webview_zygote seinfo=webview_zygote domain=webview_zygote
user=_isolated domain=isolated_app levelFrom=user
user=_isolated isIsolatedComputeApp=true domain=isolated_compute_app levelFrom=user
user=_sdksandbox domain=sdk_sandbox_34 type=sdk_sandbox_data_file levelFrom=all
user=_sdksandbox isSdkSandboxNext=true domain=sdk_sandbox_next type=sdk_sandbox_data_file levelFrom=all
user=_sdksandbox isSdkSandboxAudit=true domain=sdk_sandbox_audit type=sdk_sandbox_data_file levelFrom=all
user=_app seinfo=app_zygote domain=app_zygote levelFrom=user
user=_app seinfo=media domain=mediaprovider type=app_data_file levelFrom=user
user=_app seinfo=platform domain=platform_app type=app_data_file levelFrom=user
user=_app isEphemeralApp=true domain=ephemeral_app type=app_data_file levelFrom=all
user=_app isPrivApp=true domain=priv_app type=privapp_data_file levelFrom=user
user=_app isPrivApp=true name=com.google.android.permissioncontroller domain=permissioncontroller_app type=privapp_data_file levelFrom=all
user=_app seinfo=media isPrivApp=true name=com.android.providers.media.module domain=mediaprovider_app type=privapp_data_file levelFrom=all
user=_app seinfo=media isPrivApp=true name=com.android.providers.media.module:* domain=mediaprovider_app type=privapp_data_file levelFrom=all
user=_app isPrivApp=true name=com.google.android.providers.media.module domain=mediaprovider_app type=privapp_data_file levelFrom=all
user=_app isPrivApp=true name=com.google.android.providers.media.module:* domain=mediaprovider_app type=privapp_data_file levelFrom=all
user=_app seinfo=platform isPrivApp=true name=com.android.permissioncontroller domain=permissioncontroller_app type=privapp_data_file levelFrom=all
user=_app isPrivApp=true name=com.android.vzwomatrigger domain=vzwomatrigger_app type=privapp_data_file levelFrom=all
user=_app isPrivApp=true name=com.android.rkpdapp domain=rkpdapp type=privapp_data_file levelFrom=all
user=_app isPrivApp=true name=com.google.android.rkpdapp domain=rkpdapp type=privapp_data_file levelFrom=all
user=_app isPrivApp=true name=com.google.android.gms domain=gmscore_app type=privapp_data_file levelFrom=user
user=_app isPrivApp=true name=com.google.android.gms.* domain=gmscore_app type=privapp_data_file levelFrom=user
user=_app isPrivApp=true name=com.google.android.gms:* domain=gmscore_app type=privapp_data_file levelFrom=user
user=_app isPrivApp=true name=com.google.android.gsf domain=gmscore_app type=privapp_data_file levelFrom=user
user=_app minTargetSdkVersion=34 domain=untrusted_app type=app_data_file levelFrom=all
user=_app minTargetSdkVersion=32 domain=untrusted_app_32 type=app_data_file levelFrom=all
user=_app minTargetSdkVersion=30 domain=untrusted_app_30 type=app_data_file levelFrom=all
user=_app minTargetSdkVersion=29 domain=untrusted_app_29 type=app_data_file levelFrom=all
user=_app minTargetSdkVersion=28 domain=untrusted_app_27 type=app_data_file levelFrom=all
user=_app minTargetSdkVersion=26 domain=untrusted_app_27 type=app_data_file levelFrom=user
user=_app domain=untrusted_app_25 type=app_data_file levelFrom=user
user=_app minTargetSdkVersion=28 fromRunAs=true domain=runas_app levelFrom=all
user=_app fromRunAs=true domain=runas_app levelFrom=user
user=_app isPrivApp=true name=com.android.virtualization.terminal domain=vmlauncher_app type=privapp_data_file levelFrom=all
""")


def _str_match(pat, val):
    if pat.endswith("*"):
        return val.lower().startswith(pat[:-1].lower())
    return pat.lower() == val.lower()


def _seapp_precedence(e):
    """官方优先级序 -> 排序键 (小者先): systemServer,
    ephemeral 指定, user 指定/具体, seinfo, name 指定/具体,
    privApp 指定, minTargetSdk 高, fromRunAs,
    isolatedCompute, sdkSandboxNext。"""
    def spec(k):
        v = e.get(k)
        if v is None:
            return (1, 0)
        return (0, -(len(v) - v.endswith("*")))
    return (e.get("isSystemServer") != "true",
            "isEphemeralApp" not in e,
            spec("user"), "seinfo" not in e, spec("name"),
            "isPrivApp" not in e,
            -int(e.get("minTargetSdkVersion", "0")),
            e.get("fromRunAs") != "true",
            e.get("isIsolatedComputeApp") != "true",
            e.get("isSdkSandboxNext") != "true",
            e.get("isSdkSandboxAudit") != "true")


def mcs_level(uid, level_from):
    """levelFrom -> s0 类别串: app 偏移低/高字节落
    c0-255/c256-511, user 落 c512-767/c768-1023
    (uid10141 all -> c141,c256,c512,c768 形)。"""
    if level_from == "none":
        return "s0"
    user, appid = divmod(uid, AID_USER_OFFSET)
    cats = []
    if level_from in ("app", "all"):
        off = appid - AID_APP_START
        if off < 0:
            off = appid
        cats += [off % 256, 256 + (off // 256) % 256]
    if level_from in ("user", "all"):
        cats += [512 + user % 256, 768 + (user // 256) % 256]
    return "s0:" + ",".join("c%d" % c for c in cats)


def seapp_lookup(uid, seinfo="default", name="", is_priv=False,
                 target_sdk=34, is_system_server=False,
                 is_ephemeral=False, from_runas=False,
                 isolated_compute=False, sdk_sandbox_next=False, sdk_sandbox_audit=False,
                 entries=None):
    """首匹配条目 -> (domain, type, level 串); 无匹配响亮拒。
    user 类别由 uid 派生 (_app/_isolated/_sdksandbox/AID 名)。"""
    appid = app_id_of(uid)
    if AID_SDK_SANDBOX_START <= appid <= AID_SDK_SANDBOX_END:
        user_cat = "_sdksandbox"
    elif AID_ISOLATED_START <= appid < AID_USER_OFFSET:
        user_cat = "_isolated"
    elif AID_APP_START <= appid < AID_CACHE_GID_START:
        user_cat = "_app"
    else:
        try:
            user_cat = aid_name(appid)
        except RootError:
            user_cat = ""
    bools = {"isSystemServer": is_system_server,
             "isEphemeralApp": is_ephemeral, "isPrivApp": is_priv,
             "fromRunAs": from_runas,
             "isIsolatedComputeApp": isolated_compute,
             "isSdkSandboxNext": sdk_sandbox_next,
             "isSdkSandboxAudit": sdk_sandbox_audit}
    for e in sorted(entries or DEFAULT_SEAPP, key=_seapp_precedence):
        if "domain" not in e:
            continue
        ok = True
        # phase4: 无默认布尔未指定=任意, 有默认 false 的
        # (isSystemServer/fromRunAs/isIsolatedComputeApp/
        # isSdkSandboxNext/Audit, 全表头实测) 未指定只匹 false
        for k in ("isSystemServer", "fromRunAs",
                  "isIsolatedComputeApp", "isSdkSandboxNext",
                  "isSdkSandboxAudit"):
            if k not in e and bools[k]:
                ok = False
        for k, v in e.items():
            if k in SEAPP_OUTPUTS:
                continue
            if k == "user":
                ok &= _str_match(v, user_cat)
            elif k == "seinfo":
                ok &= _str_match(v, seinfo)
            elif k == "name":
                ok &= _str_match(v, name)
            elif k == "minTargetSdkVersion":
                ok &= target_sdk >= int(v)
            elif k in bools:
                ok &= bools[k] == (v == "true")
            else:
                ok = False
            if not ok:
                break
        if ok:
            level = e.get("level") or mcs_level(
                uid, e.get("levelFrom", "none"))
            check_seapp_neverallow(uid, e["domain"],
                                   e.get("type", ""),
                                   is_system_server)
            return e["domain"], e.get("type", ""), level
    raise RootError("no-seapp-match", str(uid))


def app_credential_seapp(user=0, app_index=0, **kw):
    """app_process 身份 + seapp 域/类别真接: cap 全丢不变,
    context 由 seapp_lookup 定 (root 不带入 app)。"""
    isolated = kw.pop("isolated", False)
    internet = kw.pop("internet", False)
    c = app_process_credential(user, app_index, isolated, internet)
    domain, _type, level = seapp_lookup(c.uid, **kw)
    return replace(c, context="u:r:%s:%s" % (domain, level),
                   android_user=user)


# ---- phase4: seapp 全表 / sdk sandbox uid / neverallow 断言 ----
# 资料分离 research/android-root/ phase4 新增
# seapp_contexts.aosp.txt (system/sepolicy private 全表 46 条)
# + Process.java.txt (frameworks/base, Apache-2.0) 只读
# clean-room; libselinux android_platform.c 多路径 404 如实
# 登记 SOURCES.md, MCS 公式仍未原文对拍。岡田 2026-12-30
# 02:53 续令 SELinux 可执行机制/API 覆盖删读写入门执行
# 身份请求证明: 本面 seapp 域定版即执行身份门, 只放行
# (would-deny 不拒绝), 读写删保留。

AID_SDK_SANDBOX_START = 20000     # Process.FIRST_SDK_SANDBOX_UID
AID_SDK_SANDBOX_END = 29999       # Process.LAST_SDK_SANDBOX_UID
AID_APP_END = 19999               # Process.LAST_APPLICATION_UID


def is_sdk_sandbox_uid(uid):
    return AID_SDK_SANDBOX_START <= app_id_of(uid) <= AID_SDK_SANDBOX_END


def is_application_uid(uid):
    return AID_APP_START <= app_id_of(uid) <= AID_APP_END


def sdk_sandbox_uid_for_app(uid):
    """app uid -> sdk sandbox uid (+10000, 多用户 offset 保留);
    非 app uid 响亮拒 (Process.getSdkSandboxUidForAppUid 形)。"""
    if not is_application_uid(uid):
        raise RootError("bad-uid", "not application uid %d" % uid)
    return uid + (AID_SDK_SANDBOX_START - AID_APP_START)


def app_uid_for_sdk_sandbox(uid):
    if not is_sdk_sandbox_uid(uid):
        raise RootError("bad-uid", "not sdk sandbox uid %d" % uid)
    return uid - (AID_SDK_SANDBOX_START - AID_APP_START)


def uid_name(uid):
    """uid 身份名 (sdk sandbox 优先于 cache gid 同号段);
    gid 语境仍用 aid_name 的 cache_gid 解码, 两面不混。"""
    if is_sdk_sandbox_uid(uid):
        return "sdk_sandbox_%d@user%d" % (
            app_id_of(uid) - AID_SDK_SANDBOX_START, user_id_of(uid))
    return aid_name(uid)


def sdk_sandbox_credential(user=0, app_index=0, next_=False,
                           audit=False):
    """sdk sandbox 进程凭据: uid=app+10000 (+user offset),
    cap 全丢 bnd 空, 无关联 gid (Process 注: 存储归属走
    project id), seapp 域 sdk_sandbox_34/next/audit 定版,
    root 不带入。"""
    check_user_id(user)
    uid = sdk_sandbox_uid_for_app(app_uid(user, app_index))
    domain, _t, level = seapp_lookup(
        uid, sdk_sandbox_next=next_, sdk_sandbox_audit=audit)
    return Credential(uid=uid, euid=uid, suid=uid, fsuid=uid,
                      gid=uid, egid=uid, sgid=uid, fsgid=uid,
                      groups=(), cap_bnd=0,
                      context="u:r:%s:%s" % (domain, level),
                      comm="sdk_sandbox", android_user=user)


def check_seapp_neverallow(uid, domain, type_="",
                           is_system_server=False):
    """seapp neverallow 构建期断言子集 (全表尾部实测形):
    system_server(_startup) 域仅 systemServer, system_app
    域/类型仅 user=system。违例响亮拒, 不冒充全 PCRE。"""
    if domain in ("system_server", "system_server_startup") \
            and not is_system_server:
        raise RootError("seapp-neverallow", domain)
    if (domain == "system_app" or type_ == "system_app_data_file") \
            and app_id_of(uid) != AID["system"]:
        raise RootError("seapp-neverallow", domain or type_)
    return True


# ---- phase5: SELinux 可执行机制/API (岡田 2026-12-30
# 02:53 续令: API/删/读/写/门/执行/身份/请求/证明) ----
# 资料分离 research/android-root/selinux.h.aosp.txt
# (AOSP external/selinux libselinux 头, 只读 clean-room,
# 函数面 getcon/setcon/getfilecon/setfilecon/
# security_compute_av/security_check_context/
# security_canonicalize_context/matchpathcon 语义借鉴,
# 不抄代码)。机制: 策略 allow 规则真评估, 只放行
# (would-deny FINDING granted=1, 永不拒绝), 每次请求
# 产证明记录并哈希链防篡改; 删/读/写/执行经门真执行,
# 读写删保留, ro 分区 erofs 非 SELinux 拒绝不混。
import hashlib as _hashlib
import re as _re

_CTX_RE = _re.compile(
    r"^([a-z][a-z0-9_]*):([a-z][a-z0-9_]*):"
    r"([a-z][a-z0-9_]*):(s\d+(?:-s\d+)?"
    r"(?::c\d+(?:\.c\d+)?(?:,c\d+(?:\.c\d+)?)*)?)$")
FILE_PERMS = ("read", "write", "append", "unlink", "execute",
              "getattr", "setattr", "create", "rename",
              "entrypoint", "relabelfrom", "relabelto",
              "execute_no_trans", "ioctl", "lock", "open")


def parse_context(con):
    """身份上下文 u:r:类型:级别 真解析; 坏形响亮拒。"""
    m = _CTX_RE.match(con or "")
    if not m:
        raise RootError("bad-context", str(con))
    user, role, typ, level = m.groups()
    cats = set()
    if ":c" in level:
        for part in level.split(":", 1)[1].split(","):
            if ".c" in part:
                a, b = part.split(".c")
                lo, hi = int(a[1:]), int(b)
                if hi < lo or hi > 1023:
                    raise RootError("bad-context", con)
                cats.update(range(lo, hi + 1))
            else:
                c = int(part[1:])
                if c > 1023:
                    raise RootError("bad-context", con)
                cats.add(c)
    sens = level.split(":")[0]
    return {"user": user, "role": role, "type": typ,
            "sensitivity": sens, "categories": sorted(cats)}


def security_check_context(con):
    parse_context(con)
    return True


def security_canonicalize_context(con):
    """类别排序去重、连续段不压缩 (逐字形), 级别规范化。"""
    p = parse_context(con)
    lvl = p["sensitivity"]
    if p["categories"]:
        lvl += ":" + ",".join("c%d" % c for c in p["categories"])
    return "%s:%s:%s:%s" % (p["user"], p["role"], p["type"], lvl)


class SelinuxPolicy:
    """可执行策略: allow 规则 + type_transition +
    file_contexts + permissive 域。评估只放行。"""

    def __init__(self):
        self.allow_rules = []      # (src,tgt,class,frozenset)
        self.transitions = {}      # (src,filetype,class)->newtype
        self.file_contexts = []    # (regex, context)
        self.permissive = set()
        self.audit = []            # 请求证明链
        self._prev = "0" * 64
        # phase6: enforce 标志只记录, 判定恒只放行 (岡田口径);
        # boolean pending/active 两段 (commit 才生效)
        self.enforce = 1
        self.booleans = {}         # name -> [active, pending]

    def allow(self, src, tgt, cls, perms):
        bad = set(perms) - set(FILE_PERMS) - {
            "transition", "dyntransition", "fork", "signal",
            "search", "add_name", "remove_name", "rmdir",
            "setexec", "setfscreate", "setkeycreate",
            "setsockcreate", "execmem", "execmod", "execstack",
            # phase7 socket/key 类权限面
            "bind", "connect", "listen", "accept", "send_msg",
            "recv_msg", "getopt", "setopt", "shutdown",
            "name_bind", "node_bind", "view", "search", "link"}
        if bad:
            raise RootError("bad-perm", ",".join(sorted(bad)))
        self.allow_rules.append((src, tgt, cls, frozenset(perms)))

    def type_transition(self, src, filetype, cls, newtype):
        self.transitions[(src, filetype, cls)] = newtype

    def add_file_context(self, pattern, con):
        security_check_context(con)
        self.file_contexts.append((_re.compile(pattern), con))

    def matchpathcon(self, path):
        """最长 pattern 胜 (file_contexts 语义子集)。"""
        best = None
        for rx, con in self.file_contexts:
            if rx.fullmatch(path) and (
                    best is None or len(rx.pattern) > len(best[0])):
                best = (rx.pattern, con)
        if best is None:
            raise RootError("no-file-context", path)
        return best[1]

    def security_compute_av(self, scon, tcon, cls, requested):
        """真评估: 命中规则 allowed 含请求集; 未命中
        would_deny=True 但 granted 恒 1 (只放行)。"""
        s, t = parse_context(scon), parse_context(tcon)
        req = frozenset(requested)
        allowed, matched = set(), None
        for src, tgt, c, perms in self.allow_rules:
            if (src, tgt, c) == (s["type"], t["type"], cls):
                allowed |= perms
                if req <= allowed:
                    matched = (src, tgt, c, sorted(perms))
        would_deny = not req <= allowed
        if s["type"] in self.permissive:
            would_deny = False
        return {"allowed": sorted(allowed),
                "requested": sorted(req), "class": cls,
                "scon": scon, "tcon": tcon,
                "matched_rule": matched,
                "would_deny": would_deny, "granted": 1}

    def check_access(self, scon, tcon, cls, requested, op=""):
        """请求门: 评估 + 证明入链, 恒放行返回证明。"""
        d = self.security_compute_av(scon, tcon, cls, requested)
        d["op"] = op
        d["seq"] = len(self.audit)
        canon = "|".join([self._prev, scon, tcon, cls,
                          ",".join(d["requested"]), op,
                          str(d["would_deny"]), "granted=1"])
        d["proof"] = _hashlib.sha256(canon.encode()).hexdigest()
        d["prev"] = self._prev
        self._prev = d["proof"]
        self.audit.append(d)
        return d

    def verify_proof_chain(self):
        prev = "0" * 64
        for d in self.audit:
            canon = "|".join([prev, d["scon"], d["tcon"],
                              d["class"], ",".join(d["requested"]),
                              d["op"], str(d["would_deny"]),
                              "granted=1"])
            if d["prev"] != prev or d["proof"] != \
                    _hashlib.sha256(canon.encode()).hexdigest():
                return False
            prev = d["proof"]
        return True

    def compute_create(self, scon, tcon, cls):
        """执行/创建身份请求: type_transition 定新域,
        无规则维持源域; 证明入链。"""
        s, t = parse_context(scon), parse_context(tcon)
        new = self.transitions.get((s["type"], t["type"], cls),
                                   s["type"])
        con = "%s:%s:%s:%s" % (s["user"], s["role"], new,
                               scon.split(":", 3)[3])
        self.check_access(scon, tcon, cls, ("transition",),
                          op="compute_create")
        return security_canonicalize_context(con)

    # ---- phase6: relabel/member/initial/enforce/boolean/收据
    def security_compute_relabel(self, scon, tcon, cls="file"):
        """relabel 身份请求: type_transition 规则定新类型,
        无规则维持目标上下文; 证明入链, 只放行。"""
        s, t = parse_context(scon), parse_context(tcon)
        new = self.transitions.get(
            (s["type"], t["type"], cls),
            self.transitions.get((s["type"], t["type"],
                                  "process"), t["type"]))
        con = "%s:%s:%s:%s" % (t["user"], t["role"], new,
                               tcon.split(":", 3)[3])
        self.check_access(scon, tcon, cls, ("relabelto",),
                          op="compute_relabel")
        return security_canonicalize_context(con)

    def security_compute_member(self, scon, tcon, cls="file"):
        """polyinstantiation member: 目标类型 + 源类别级别;
        证明入链, 只放行。"""
        s, t = parse_context(scon), parse_context(tcon)
        lvl = scon.split(":", 3)[3]
        con = "%s:%s:%s:%s" % (t["user"], t["role"],
                               t["type"], lvl)
        self.check_access(scon, tcon, cls, ("transition",),
                          op="compute_member")
        return security_canonicalize_context(con)

    def security_get_initial_context(self, name):
        """initial SID 面 (kernel/init/file/unlabeled 等);
        未知响亮拒, 不冒充全 SID 表。"""
        table = {"kernel": "u:r:kernel:s0",
                 "init": "u:r:init:s0",
                 "file": "u:object_r:file:s0",
                 "unlabeled": "u:object_r:unlabeled:s0",
                 "security": "u:object_r:security:s0",
                 "selinux": "u:object_r:selinuxfs:s0"}
        if name not in table:
            raise RootError("unknown-initial-context", name)
        self.check_access("u:r:init:s0", table[name],
                          "security", ("read",),
                          op="initial_context")
        return table[name]

    def security_getenforce(self):
        return self.enforce

    def security_setenforce(self, value):
        """enforce 标志真记录; 判定恒只放行不随标志拒绝
        (岡田口径), 切换请求出证明。"""
        if value not in (0, 1):
            raise RootError("bad-enforce", repr(value))
        self.enforce = value
        return self.check_access(
            "u:r:init:s0", "u:object_r:security:s0",
            "security", ("write",), op="setenforce")

    def add_boolean(self, name, active=0):
        if active not in (0, 1):
            raise RootError("bad-boolean", name)
        self.booleans[name] = [active, active]

    def security_get_boolean_names(self):
        return sorted(self.booleans)

    def _boolean(self, name):
        if name not in self.booleans:
            raise RootError("unknown-boolean", name)
        return self.booleans[name]

    def security_get_boolean_active(self, name):
        return self._boolean(name)[0]

    def security_get_boolean_pending(self, name):
        return self._boolean(name)[1]

    def security_set_boolean(self, name, value):
        """只写 pending, commit 前 active 不变。"""
        if value not in (0, 1):
            raise RootError("bad-boolean", name)
        self._boolean(name)[1] = value
        return self.check_access(
            "u:r:init:s0", "u:object_r:security:s0",
            "security", ("write",), op="set_boolean")

    def security_commit_booleans(self):
        for pair in self.booleans.values():
            pair[0] = pair[1]
        return self.check_access(
            "u:r:init:s0", "u:object_r:security:s0",
            "security", ("write",), op="commit_booleans")

    def export_proof(self, seq):
        """单条证明收据导出 (副本, 改副本不伤链)。"""
        if not 0 <= seq < len(self.audit):
            raise RootError("enoent", "proof %s" % seq)
        return dict(self.audit[seq])

    def verify_proof_receipt(self, receipt):
        """收据自洽复验: prev+字段重算 sha256 对 proof。"""
        try:
            canon = "|".join([receipt["prev"], receipt["scon"],
                              receipt["tcon"], receipt["class"],
                              ",".join(receipt["requested"]),
                              receipt["op"],
                              str(receipt["would_deny"]),
                              "granted=1"])
        except (KeyError, TypeError):
            return False
        return receipt.get("granted") == 1 and \
            receipt.get("proof") == \
            _hashlib.sha256(canon.encode()).hexdigest()

    def audit_since(self, seq):
        return [dict(d) for d in self.audit[seq:]]


def default_policy():
    """自有 root 默认策略子集: su/init 全文件面, shell/
    untrusted_app userdata 面, 执行入口面。"""
    p = SelinuxPolicy()
    for dom in ("su", "init", "system_server"):
        for typ in ("userdata_file", "system_file", "shell_data_file",
                    "app_data_file", "exec_file"):
            p.allow(dom, typ, "file", FILE_PERMS)
        p.allow(dom, dom, "process",
                ("transition", "dyntransition", "fork", "signal"))
    for dom, typ in (("shell", "shell_data_file"),
                     ("untrusted_app", "app_data_file"),
                     ("priv_app", "app_data_file")):
        p.allow(dom, typ, "file",
                ("read", "write", "append", "unlink", "create",
                 "getattr", "rename", "open"))
        p.allow(dom, "exec_file", "file",
                ("read", "execute", "entrypoint", "getattr"))
    p.type_transition("shell", "exec_file", "process", "su")
    p.add_file_context(r"/userdata/.*", "u:object_r:userdata_file:s0")
    p.add_file_context(r"/system/.*", "u:object_r:system_file:s0")
    p.add_file_context(r"/data/app/.*", "u:object_r:app_data_file:s0")
    p.add_file_context(r"/bin/.*", "u:object_r:exec_file:s0")
    # phase6: dir 门 + attr 面 + execute_no_trans + boolean
    for part, typ in (("userdata", "userdata_file"),
                      ("system", "system_file"),
                      ("bin", "exec_file")):
        p.add_file_context(r"/" + part,
                           "u:object_r:%s:s0" % typ)
    dir_perms = ("read", "write", "search", "add_name",
                 "remove_name", "create", "rmdir", "getattr",
                 "rename", "open")
    for dom in ("su", "init", "system_server"):
        for typ in ("userdata_file", "system_file",
                    "shell_data_file", "app_data_file",
                    "exec_file"):
            p.allow(dom, typ, "dir", dir_perms)
    for dom, typ in (("shell", "shell_data_file"),
                     ("shell", "userdata_file"),
                     ("untrusted_app", "app_data_file"),
                     ("priv_app", "app_data_file")):
        p.allow(dom, typ, "dir", dir_perms)
        p.allow(dom, typ, "file", ("execute_no_trans",))
    for dom in ("su", "init", "system_server", "shell",
                "untrusted_app", "priv_app"):
        p.allow(dom, dom, "process",
                ("setexec", "setfscreate", "setkeycreate",
                 "setsockcreate", "execmem", "transition",
                 "dyntransition"))
    p.add_boolean("allow_execmem", 0)
    p.add_boolean("allow_execstack", 0)
    # phase7: execmod/socket/key 门默认规则子集 (只放行,
    # 未命中 would-deny FINDING granted=1 照常执行)
    for dom in ("su", "init", "system_server", "shell"):
        p.allow(dom, "exec_file", "file", ("execmod",))
    sock_perms = ("create", "bind", "connect", "listen",
                  "accept", "send_msg", "recv_msg", "getopt",
                  "setopt", "shutdown", "read", "write")
    for dom in ("su", "init", "system_server", "shell",
                "untrusted_app", "priv_app"):
        for cls in ("socket", "tcp_socket", "udp_socket",
                    "unix_stream_socket", "unix_dgram_socket",
                    "rawip_socket", "netlink_socket"):
            p.allow(dom, dom, cls, sock_perms)
        p.allow(dom, dom, "key",
                ("create", "view", "read", "write", "search",
                 "link", "setattr"))
        p.allow(dom, dom, "process", ("execstack",))
    return p


# 身份 API (getcon/setcon/getpidcon 形)
def getcon(cred):
    security_check_context(cred.context)
    return cred.context


def setcon(policy, cred, con):
    """身份请求: 坏上下文响亮拒; 域转换经门评估只放行,
    新身份真生效 (uid 不变, root 不伪造)。"""
    con = security_canonicalize_context(con)
    policy.check_access(cred.context, con, "process",
                        ("dyntransition",), op="setcon")
    return replace(cred, context=con)


# phase6 attr 身份面 (get/set exec/fscreate/keycreate/
# sockcreate con, 同 libselinux 函数面语义; 空串=清除)
_ATTR_FIELDS = {"exec": "exec_context",
                "fscreate": "fscreate_context",
                "keycreate": "keycreate_context",
                "sockcreate": "sockcreate_context"}


def _get_attr_con(cred, kind):
    return getattr(cred, _ATTR_FIELDS[kind])


def _set_attr_con(policy, cred, kind, con):
    if con:
        con = security_canonicalize_context(con)
        policy.check_access(cred.context, con, "process",
                            ("set" + kind,), op="set" + kind + "con")
    return replace(cred, **{_ATTR_FIELDS[kind]: con or ""})


def getexeccon(cred):
    return _get_attr_con(cred, "exec")


def setexeccon(policy, cred, con):
    """下一次 exec 身份请求; exec 后消费清除。"""
    return _set_attr_con(policy, cred, "exec", con)


def getfscreatecon(cred):
    return _get_attr_con(cred, "fscreate")


def setfscreatecon(policy, cred, con):
    """新建文件标签请求; gated_create 真采用。"""
    return _set_attr_con(policy, cred, "fscreate", con)


def getkeycreatecon(cred):
    return _get_attr_con(cred, "keycreate")


def setkeycreatecon(policy, cred, con):
    return _set_attr_con(policy, cred, "keycreate", con)


def getsockcreatecon(cred):
    return _get_attr_con(cred, "sockcreate")


def setsockcreatecon(policy, cred, con):
    return _set_attr_con(policy, cred, "sockcreate", con)


def fork_credential(cred):
    """fork 身份继承: context 与 attr 面全继承 (exec 才清
    exec_context); uid 不变不伪造 root。"""
    return replace(cred)


class ProcessTable:
    def __init__(self):
        self.procs = {}

    def register(self, pid, cred):
        self.procs[int(pid)] = cred

    def getpidcon(self, pid):
        if int(pid) not in self.procs:
            raise RootError("enoent", "pid %s" % pid)
        return getcon(self.procs[int(pid)])

    def delete(self, pid):
        if int(pid) not in self.procs:
            raise RootError("enoent", "pid %s" % pid)
        del self.procs[int(pid)]


# 文件标签 + 门执行 (删/读/写/执行)
class LabeledFs(PartitionRootFs):
    def __init__(self, policy):
        super().__init__()
        self.policy = policy
        self.labels = {}
        self.dirs = set()          # phase6 dir 门面

    def setfilecon(self, cred, path, con):
        con = security_canonicalize_context(con)
        old = self.labels.get(path, self.policy.matchpathcon(path))
        self.policy.check_access(cred.context, old, "file",
                                 ("relabelfrom",), op="setfilecon")
        self.policy.check_access(cred.context, con, "file",
                                 ("relabelto",), op="setfilecon")
        self.labels[path] = con
        return con

    def getfilecon(self, path):
        if path in self.labels:
            return self.labels[path]
        return self.policy.matchpathcon(path)

    def restorecon(self, cred, path):
        return self.setfilecon(cred, path,
                               self.policy.matchpathcon(path))

    def _gate(self, cred, path, perm, op):
        return self.policy.check_access(
            cred.context, self.getfilecon(path), "file",
            (perm,), op=op)

    def gated_write(self, cred, path, data):
        proof = self._gate(cred, path, "write", "write")
        self.write(cred, path, data)   # ro 面 erofs 照常
        return proof

    def gated_read(self, cred, path):
        proof = self._gate(cred, path, "read", "read")
        return self.read(cred, path), proof

    def gated_delete(self, cred, path):
        proof = self._gate(cred, path, "unlink", "delete")
        self.delete(cred, path)
        self.labels.pop(path, None)
        return proof

    # ---- phase6: create/append/rename/dir 门 (删读写入保留)
    def _parent(self, path):
        parent = path.rsplit("/", 1)[0]
        return parent or "/"

    def _dir_gate(self, cred, path, perm, op):
        return self.policy.check_access(
            cred.context, self.getfilecon(path), "dir",
            (perm,), op=op)

    def gated_create(self, cred, path, data):
        """独占创建门: 已存在响亮拒; fscreatecon 标签真采用,
        无则 matchpathcon; 父目录 add_name 门。"""
        if path in self.files or path in self.dirs:
            raise RootError("eexist", path)
        self._dir_gate(cred, self._parent(path),
                       "add_name", "create")
        proof = self._gate(cred, path, "create", "create")
        self.write(cred, path, data)   # ro 面 erofs 照常
        if cred.fscreate_context:
            self.labels[path] = cred.fscreate_context
        return proof

    def gated_append(self, cred, path, data):
        proof = self._gate(cred, path, "append", "append")
        old = self.read(cred, path)    # 不存在响亮拒
        self.write(cred, path, old + bytes(data))
        return proof

    def gated_rename(self, cred, old, new):
        """改名门: file rename + 父目录 remove/add_name;
        标签随文件走, 目标已存在响亮拒。"""
        if new in self.files or new in self.dirs:
            raise RootError("eexist", new)
        data = self.read(cred, old)
        proof = self._gate(cred, old, "rename", "rename")
        self._dir_gate(cred, self._parent(old),
                       "remove_name", "rename")
        self._dir_gate(cred, self._parent(new),
                       "add_name", "rename")
        label = self.labels.pop(old, None)
        self.delete(cred, old)         # ro 面 erofs 照常
        self.write(cred, new, data)
        if label:
            self.labels[new] = label
        return proof

    def gated_mkdir(self, cred, path):
        if path in self.files or path in self.dirs:
            raise RootError("eexist", path)
        self._dir_gate(cred, self._parent(path),
                       "add_name", "mkdir")
        proof = self._dir_gate(cred, path, "create", "mkdir")
        if self._part(path) in self.RO:
            raise RootError("erofs", path)
        self.dirs.add(path)
        if cred.fscreate_context:
            self.labels[path] = cred.fscreate_context
        return proof

    def gated_listdir(self, cred, path):
        """目录读门: search+read 评估, 真列子项。"""
        proof = self._dir_gate(cred, path, "search", "listdir")
        self._dir_gate(cred, path, "read", "listdir")
        prefix = path.rstrip("/") + "/"
        names = sorted(
            p[len(prefix):].split("/", 1)[0]
            for p in list(self.files) + list(self.dirs)
            if p.startswith(prefix))
        return sorted(set(names)), proof

    def gated_rmdir(self, cred, path):
        """删目录门: 非空/不存在响亮拒; 删后可重建。"""
        if path not in self.dirs:
            raise RootError("enoent", path)
        names, _ = self.gated_listdir(cred, path)
        if names:
            raise RootError("enotempty", path)
        proof = self._dir_gate(cred, path, "rmdir", "rmdir")
        self._dir_gate(cred, self._parent(path),
                       "remove_name", "rmdir")
        if self._part(path) in self.RO:
            raise RootError("erofs", path)
        self.dirs.discard(path)
        self.labels.pop(path, None)
        return proof

    def gated_exec(self, cred, path):
        """执行门 (phase6 补齐): execute 评估; 域转换走
        entrypoint 门, 无转换走 execute_no_trans 门;
        setexeccon 身份优先且 exec 后消费清除。文件不
        存在响亮拒, uid 不变不伪造 root。"""
        data, _ = self.gated_read(cred, path)
        proof = self._gate(cred, path, "execute", "exec")
        fcon = self.getfilecon(path)
        src = parse_context(cred.context)["type"]
        if cred.exec_context:
            new_con = cred.exec_context
            self.policy.check_access(
                cred.context, new_con, "process",
                ("transition",), op="exec_transition")
        else:
            new_con = self.policy.compute_create(
                cred.context, fcon, "process")
        if parse_context(new_con)["type"] != src:
            self.policy.check_access(
                new_con, fcon, "file", ("entrypoint",),
                op="exec_entrypoint")
        else:
            self._gate(cred, path, "execute_no_trans",
                       "exec_no_trans")
        proof = dict(proof)
        proof["file_sha256"] = _hashlib.sha256(data).hexdigest()
        proof["new_context"] = new_con
        return replace(cred, context=new_con, exec_context="",
                       comm=path.rsplit("/", 1)[-1]), proof, data


# ---- phase7: execmem/execmod/execstack 门 + sockcreate
# 真 socket 标签 + keycreate 真 keyring (销 phase6 边界)。
# 口径不变: 只放行 would-deny FINDING granted=1, 结构错误
# (不存在/重复/坏参数) 响亮拒, 删真删可重建, uid 不伪造。
def gated_mmap_exec(policy, cred, size, fs=None, path=None):
    """匿名可执行映射请求: process execmem 门; 文件映射
    另过 file execmod 门 (改可执行文件面)。返回证明,
    granted 恒 1, 不冒充真 mmap/真机内存。"""
    if not isinstance(size, int) or size <= 0:
        raise RootError("einval", "mmap size %r" % (size,))
    proof = policy.check_access(cred.context, cred.context,
                                "process", ("execmem",),
                                op="mmap_exec")
    out = dict(proof)
    out["size"] = size
    out["boolean_allow_execmem"] = \
        policy.security_get_boolean_active("allow_execmem") \
        if "allow_execmem" in policy.booleans else None
    if path is not None:
        if fs is None:
            raise RootError("einval", "execmod needs fs")
        out["execmod"] = fs._gate(cred, path, "execmod",
                                  "execmod")
    return out


def gated_execstack(policy, cred):
    """可执行栈请求: process execstack 门, 只放行。"""
    proof = policy.check_access(cred.context, cred.context,
                                "process", ("execstack",),
                                op="execstack")
    out = dict(proof)
    out["boolean_allow_execstack"] = \
        policy.security_get_boolean_active("allow_execstack") \
        if "allow_execstack" in policy.booleans else None
    return out


def gated_execmod_write(fs, cred, path, data):
    """写可执行文件: execmod 门 + write 门后真写, 读回/
    删除/重建保留 (ro 面 erofs 照常非 SELinux 拒绝)。"""
    proof = fs._gate(cred, path, "execmod", "execmod_write")
    fs.gated_write(cred, path, data)
    return proof


_SOCK_CLASSES = {"tcp": "tcp_socket", "udp": "udp_socket",
                 "unix_stream": "unix_stream_socket",
                 "unix_dgram": "unix_dgram_socket",
                 "raw": "rawip_socket", "socket": "socket",
                 "netlink": "netlink_socket"}  # phase8


class SocketTable:
    """sockcreate 真标签 socket 面: 创建标签=sockcreatecon
    或当前身份; bind/connect/listen/accept/send/recv 经门
    真排队字节; close 真删地址可重建。模型面不冒充真
    网络栈/真机 socket。"""

    def __init__(self, policy):
        self.policy = policy
        self.socks = {}            # id -> dict
        self._next = 1
        self.waiters = []          # phase11 poll 等待队列
        self.now = 0               # phase11 模型时钟 (秒)
        self.woken = []            # phase11 唤醒记录
        self.epolls = {}           # phase12 epoll id -> dict
        self._next_epoll = 1
        self.time_wait = []        # phase17 TIME_WAIT 元组
        self.fin_wait2_orphans = []  # phase63 孤儿 FIN_WAIT2
        # phase69 孤儿接收字节回放日志: 孤儿消亡
        # (转 TIME_WAIT/超时/abort) 时未读字节
        # 不静默消亡, 按 sid 登记可回放核对
        self.orphan_rx_replay_log = []
        # phase70 回放日志有界回收: 条数/字节上限
        # + 过期秒数 (模型时钟), 缺省有限不无界
        # 增长; 0=该面不限 (显式配置才关),
        # 淘汰/过期计数真面不静默丢弃
        self.orphan_rx_replay_max_entries = 128
        self.orphan_rx_replay_max_bytes = 1048576
        self.orphan_rx_replay_ttl_s = 3600
        self.orphan_rx_replay_evicted = 0
        self.orphan_rx_replay_expired = 0
        # phase71 硬字节上限模式 (显式开启): 单条
        # 超限截断登记 truncated_bytes, 总量恒不
        # 超 max_bytes; 缺省软面保留整条并登记
        # over_bytes 超限量不静默
        self.orphan_rx_replay_hard_bytes = False
        # phase72 硬上限截断保留端: 缺省 head
        # (phase71 口径), tail 保留尾部诊断最新
        # 字节, 截头/截尾分别登记不冒充完整
        self.orphan_rx_replay_hard_bytes_keep = "head"
        # phase73 逐条保留端: sid -> head/tail 覆盖
        self.orphan_rx_replay_hard_bytes_keep_by_sid = {}
        # phase44 全局挑战 ACK 限速 (真内核 sysctl
        # tcp_challenge_ack_limit 形, 缺省 100/秒全表共享)
        self.challenge_ack_global_limit = 100
        self.challenge_ack_global_bucket = None
        self.challenge_ack_global_bucket_count = 0
        self.challenge_ack_global_acks = 0
        self.challenge_ack_global_suppressed = 0
        # phase46 挑战 ACK 随机化限速 (显式开启才生效,
        # 缺省 0 关旧语义; 开启后全局有效上限逐模型秒
        # 在 [ceil(limit/2), limit] 内由种子确定性伪随机,
        # 防外部计数推断桶余量; 模型种子非真熵源)
        self.challenge_ack_random_seed = 0
    MSL = 30                       # phase17 模型 MSL (秒)
    RTO = 1                        # phase17 模型重传超时

    def _sock(self, sid):
        if sid not in self.socks:
            raise RootError("enoent", "socket %s" % sid)
        return self.socks[sid]

    def _sid_of(self, s):
        for k, v in self.socks.items():
            if v is s:
                return k
        return None

    # phase42 TSopt 时钟/回显样本单源: TSval=
    # (offset+now*hz) mod 2^32 (缺省 1000Hz/offset0,
    # 双端显式开启才协商; 真内核缺省开为登记差异)
    def _ts_now(self, s):
        return (s["options"].get("tcp_ts_offset", 0)
                + int(self.now * s["options"].get(
                    "tcp_ts_clock_hz", 1000))) & 0xffffffff

    @staticmethod
    def _ts_serial_diff(new, old):
        d = (new - old) & 0xffffffff
        return d if d < (1 << 31) else d - (1 << 32)

    # phase48 seq/ack 32 位 serial 差 (RFC1982 形,
    # 同 TSval serial 单源): 平坦序号内部保留单调,
    # 入线判定按 mod 2^32 serial 比较跨回绕
    _seq_serial_diff = _ts_serial_diff

    @classmethod
    def _seq_wire_to_flat(cls, una, value):
        """phase49 SACK/drop_sent seq 归一: 32 位 wire
        值以 snd_una 为锚 serial 差映射平坦内部面
        (跨回绕/部分确认原段首同面); >=2^32 旧平坦
        形兼容原样; bool/非 int/负值回 None 响亮拒。"""
        if not isinstance(value, int) \
                or isinstance(value, bool) or value < 0:
            return None
        if value >= (1 << 32):
            return value
        return una + cls._seq_serial_diff(
            value, una & 0xffffffff)

    def _isn_derive(self, s, sid, peer, peer_sid):
        """phase50 ISN 生成 (RFC6528 形自有实现):
        ISN = M + F(四元组, 秘密) mod 2^32, M 为
        单调时钟分量 (模型时钟 4us tick=250000/s),
        F 为 sha256 哈希低 32 位绑定方向四元组
        (addr+sid) 与显式种子; 无种子回 None 缺省
        旧语义不生成。种子只入哈希不外露真面。"""
        secret = s["options"].get("tcp_isn_secret", 0)
        if not secret:
            return None
        h = int(hashlib.sha256(
            ("isn|%d|%s|%s|%s|%s" % (
                secret, s.get("addr"), sid,
                peer.get("addr"), peer_sid)).encode()
        ).hexdigest()[:8], 16)
        return (int(self.now * 250000) + h) & 0xffffffff

    def _isn_apply(self, s, sid, peer, peer_sid):
        """phase50 生成 ISN 落 snd_una/snd_nxt 平坦面
        (其后发送平坦单调, 32 位面取 mod); 显式
        tcp_initial_seq 已设时不覆盖 (互斥校验在
        setsockopt 面)。回生成值或 None。"""
        if "tcp_initial_seq" in s["options"]:
            return None
        isn = self._isn_derive(s, sid, peer, peer_sid)
        if isn is None:
            return None
        s["isn_generated"] = isn
        s["snd_una"] = isn
        s["snd_nxt"] = isn
        return isn

    def _ts_echo_sample(self, s, tsecr):
        """phase42 TSecr 回显 RTT 样本: 时钟差 serial
        口径跨回绕; 同刻/旧回显不编造样本计数真面。
        回显区分重传段, 样本不经 Karn 歧义忽略。"""
        s["ts_last_tsecr"] = tsecr
        s["ts_acks_received"] = \
            s.get("ts_acks_received", 0) + 1
        diff = self._ts_serial_diff(self._ts_now(s), tsecr)
        if diff <= 0:
            s["ts_echo_no_sample"] = \
                s.get("ts_echo_no_sample", 0) + 1
            return False
        ms = diff * 1000 / s["options"].get(
            "tcp_ts_clock_hz", 1000)
        s["ts_rtt_samples"] = s.get("ts_rtt_samples", 0) + 1
        s["ts_rtt_last_ms"] = ms
        self._rtt_sample(s, ms, False, "auto")
        return True

    # phase43 PAWS ts_recent 老化 (RFC7323 形: 空闲
    # 超 24 日清 ts_recent 防回绕误丢; 可配
    # tcp_paws_aging_s 缺省 2073600, 0 关) 与挑战
    # ACK 限速 (RFC5961 形, 每秒上限可配缺省 100)
    _TS_STASH_KEYS = ("ts_recent", "ts_recent_at",
                      "ts_recent_expired",
                      "paws_dropped",
                      "paws_dropped_bytes",
                      "challenge_acks",
                      "challenge_ack_suppressed",
                      "challenge_ack_bucket",
                      "challenge_ack_bucket_count",
                      "challenge_ack_last_reason",
                      "rst_dropped", "rst_accepted",
                      "rst_out_of_window",
                      "segment_dropped",
                      "syn_dropped", "syn_out_of_window",
                      "blind_ack_dropped", "ack_accepted",
                      "ack_out_of_window")

    def _ts_set_recent(self, s, val):
        s["ts_recent"] = val
        s["ts_recent_at"] = self.now if val is not None \
            else None

    def _ts_age_expire(self, s, aging=None):
        if s.get("ts_recent") is None \
                or s.get("ts_recent_at") is None:
            return False
        if aging is None:
            aging = s.get("options", {}).get(
                "tcp_paws_aging_s", 2073600)
        if not aging or self.now - s["ts_recent_at"] \
                <= aging:
            return False
        s["ts_recent"] = None
        s["ts_recent_at"] = None
        s["ts_recent_expired"] = \
            s.get("ts_recent_expired", 0) + 1
        return True

    def _challenge_ack_effective_limit(self, bucket=None,
                                       limit=None, seed=None,
                                       salt=0):
        """phase46 全局有效上限: 随机关闭或名义 0 时
        恒名义值 (0 不随机放行); 开启时逐秒种子哈希
        落 [ceil(limit/2), limit], 同种子同秒可复现。
        phase47 per-socket 面同源: limit/seed 取逐
        socket 选项, salt 混 socket 序号使同种子不同
        socket 序列去相关 (salt=0 全局序列不变)。"""
        if limit is None:
            limit = self.challenge_ack_global_limit
        if seed is None:
            seed = self.challenge_ack_random_seed
        if not seed or limit <= 1:
            return limit
        if bucket is None:
            bucket = int(self.now)
        x = (seed ^ salt
             ^ (bucket * 2654435761)) & 0xffffffff
        for _ in range(3):  # LCG 搅拌, 模型伪随机
            x = (x * 1664525 + 1013904223) & 0xffffffff
            x ^= x >> 16
        low = (limit + 1) // 2
        return low + x % (limit - low + 1)

    def _challenge_ack_socket_effective_limit(
            self, s, bucket=None):
        """phase47 per-socket 有效上限: 选项
        tcp_challenge_ack_random_seed 显式开启才随机
        (缺省 0 关旧语义), 名义 tcp_challenge_ack_limit,
        盐=socket 序号混散。"""
        sid = self._sid_of(s) or 0
        return self._challenge_ack_effective_limit(
            bucket,
            limit=s.get("options", {}).get(
                "tcp_challenge_ack_limit", 100),
            seed=s.get("options", {}).get(
                "tcp_challenge_ack_random_seed", 0),
            salt=(sid * 2246822519) & 0xffffffff)

    def _challenge_ack(self, s, reason):
        """phase43 挑战 ACK 限速: 模型秒桶计数,
        超上限抑制计数不冒充已发; 上限 0 全抑制。
        phase44 全局桶全表共享 (缺省 100/秒): 任一
        上限触顶即抑制, 被抑制面不消费另一桶。
        phase46 全局面按随机有效上限判定 (缺省关);
        phase47 per-socket 面同按逐 socket 随机有效
        上限判定 (选项显式开启, 缺省关)。"""
        bucket = int(self.now)
        if s.get("challenge_ack_bucket") != bucket:
            s["challenge_ack_bucket"] = bucket
            s["challenge_ack_bucket_count"] = 0
        if self.challenge_ack_global_bucket != bucket:
            self.challenge_ack_global_bucket = bucket
            self.challenge_ack_global_bucket_count = 0
        limit = self._challenge_ack_socket_effective_limit(
            s, bucket)
        if s.get("challenge_ack_bucket_count", 0) \
                >= limit:
            s["challenge_ack_suppressed"] = \
                s.get("challenge_ack_suppressed", 0) + 1
            return False
        if self.challenge_ack_global_bucket_count \
                >= self._challenge_ack_effective_limit(
                    bucket):
            s["challenge_ack_suppressed"] = \
                s.get("challenge_ack_suppressed", 0) + 1
            self.challenge_ack_global_suppressed += 1
            return False
        s["challenge_ack_bucket_count"] = \
            s.get("challenge_ack_bucket_count", 0) + 1
        self.challenge_ack_global_bucket_count += 1
        self.challenge_ack_global_acks += 1
        s["challenge_acks"] = \
            s.get("challenge_acks", 0) + 1
        s["challenge_ack_last_reason"] = reason
        return True

    def set_challenge_ack_global_limit(self, cred, value):
        """phase44 全局挑战 ACK 上限写面 (sysctl 形,
        全表共享; 0 全抑制)。回 (上限, proof)。"""
        if not isinstance(value, int) \
                or isinstance(value, bool) \
                or not 0 <= value <= 1000000:
            raise RootError(
                "einval", "tcp_challenge_ack_global_limit")
        proof = self.policy.check_access(
            cred.context, cred.context, "process",
            ("setattr",),
            op="socket_challenge_ack_global_limit")
        self.challenge_ack_global_limit = value
        return value, proof

    def set_challenge_ack_global_random(self, cred, seed):
        """phase46 全局挑战 ACK 随机化写面 (sysctl 形):
        seed 1..2^32-1 开启逐秒随机有效上限, 0 关
        恢复名义上限。回 (seed, proof)。"""
        if not isinstance(seed, int) \
                or isinstance(seed, bool) \
                or not 0 <= seed < (1 << 32):
            raise RootError(
                "einval", "tcp_challenge_ack_random_seed")
        proof = self.policy.check_access(
            cred.context, cred.context, "process",
            ("setattr",),
            op="socket_challenge_ack_global_random")
        self.challenge_ack_random_seed = seed
        return seed, proof

    def _rcv_nxt(self, s):
        if s.get("rcv_expected") is not None:
            return s["rcv_expected"]
        peer = self.socks.get(s.get("peer"))
        return peer.get("snd_nxt", 0) if peer else 0

    def _stash(self, peer, client_id):
        """phase23 逐连接队列: 已完成未 accept 连接的
        已到达字节/乱序面按连接分离存监听端 conn_stash,
        不再多连接共用监听队列移交。"""
        if peer.get("listening") and client_id in \
                peer.get("completed_queue", []):
            return peer.setdefault("conn_stash", {}) \
                .setdefault(client_id,
                            dict({"queue": bytearray(),
                                  "rcv_ooo": {},
                                  "rcv_expected": None},
                                 **{k: (None if k in (
                                     "ts_recent",
                                     "ts_recent_at",
                                     "challenge_ack_bucket",
                                     "challenge_ack_last_reason")
                                     else 0)
                                     for k in
                                     self._TS_STASH_KEYS}))
        return None

    def _swap_stash(self, peer, client_id):
        st = self._stash(peer, client_id)
        if st is None:
            return None
        saved = (peer["queue"], peer.get("rcv_ooo", {}),
                 peer.get("rcv_expected"),
                 {k: peer.get(k)
                  for k in self._TS_STASH_KEYS})
        peer["queue"] = st["queue"]
        peer["rcv_ooo"] = st["rcv_ooo"]
        peer["rcv_expected"] = st["rcv_expected"]
        # phase42/43 逐连接 TS/PAWS/挑战计数随 stash 换入
        for k in self._TS_STASH_KEYS:
            peer[k] = st.get(k)
        return (st, saved)

    def _unswap_stash(self, peer, token):
        if token is None:
            return
        st, saved = token
        st["queue"] = peer["queue"]
        st["rcv_ooo"] = peer.get("rcv_ooo", {})
        st["rcv_expected"] = peer.get("rcv_expected")
        for k in self._TS_STASH_KEYS:
            st[k] = peer.get(k)
        peer["queue"], peer["rcv_ooo"], \
            peer["rcv_expected"] = saved[:3]
        for k in self._TS_STASH_KEYS:
            peer[k] = saved[3].get(k)

    def create(self, cred, kind="tcp"):
        if kind not in _SOCK_CLASSES:
            raise RootError("einval", "socket kind %s" % kind)
        cls = _SOCK_CLASSES[kind]
        label = cred.sockcreate_context or cred.context
        label = security_canonicalize_context(label)
        proof = self.policy.check_access(
            cred.context, label, cls, ("create",),
            op="socket_create")
        sid = self._next
        self._next += 1
        # phase74 新 sid 不继承陈旧逐条保留端
        self.orphan_rx_replay_hard_bytes_keep_by_sid \
            .pop(sid, None)
        self.socks[sid] = {"kind": kind, "class": cls,
                           "label": label, "addr": None,
                           "listening": False, "peer": None,
                           "queue": bytearray(), "owner": cred,
                           "options": {}, "shutdown_rd": False,
                           "shutdown_wr": False, "groups": set(),
                           "nonblocking": False,
                           "pending_error": None,
                           "peer_fin": False,
                           "peer_closed": False,
                           "peer_rd_closed": False,
                           "unacked": 0, "retransmits": 0,
                           "last_send_at": None,
                           "handshake": None,
                           "syn_retries": 0,
                           "syn_next_at": None,
                           "snd_una": 0, "snd_nxt": 0,
                           "segments": [],
                           "sack_blocks": [],
                           "fast_retransmits": 0,
                           "rcv_ooo": {}, "rcv_expected": None,
                           "dup_acks": 0, "dup_ack_gen": 0,
                           "loss_armed": False,
                           "loss_dropped": 0, "loss_rng": 1,
                           "syn_cookie": None,
                           "syn_cookie_window": None,
                           "cubic_wmax": None,
                           "cubic_epoch": None,
                           "accept_queue": [],
                           "completed_queue": [],
                           "hystart_min_rtt": None,
                           "hystart_delay_count": 0,
                           "hystart_exited": False,
                           "conn_stash": {},
                           "cubic_acked": 0,
                           "cubic_acked_segs": 0,
                           "hystart_round": None,
                           "hystart_round_min": None,
                           "hystart_prev_round_min": None,
                           "bbr_min_rtt": None,
                           "bbr_round": None,
                           "bbr_probe_rtt": False,
                           "bbr_delivery_rate": None,
                           "bbr_delivery_rate_max": None,
                           "bbr_delivered": 0,
                           "bbr_min_rtt_at": None,
                           "bbr_delivery_samples": [],
                           "bbr_pacing_credit": 0,
                           "bbr_round_acked": 0,
                           "bbr_last_ack_at": None,
                           "bbr_delivery_interval_ms": None,
                           "syn_cookie_key_epoch": None,
                           "hystart_train_bytes": 0,
                           "hystart_train_acks": 0,
                           "hystart_last_ack_at": None,
                           "hystart_exit_reason": None}
        return sid, proof

    def getcon(self, sid):
        return self._sock(sid)["label"]

    def bind(self, cred, sid, addr):
        s = self._sock(sid)
        if not addr:
            raise RootError("einval", "bind addr")
        for other in self.socks.values():
            # phase54 shutdown 停听面地址已释放,
            # 其 socket 仍开也可重绑 (宿主实测)
            if other["addr"] == addr and not other.get(
                    "listen_shutdown"):
                raise RootError("eaddrinuse", str(addr))
        self._expire_time_wait()   # phase17
        self._expire_fin_wait2_orphans()  # phase63
        if any(t["addr"] == addr for t in self.time_wait) \
                and not s["options"].get("so_reuseaddr"):
            raise RootError("eaddrinuse",
                            "time_wait %s" % (addr,))
        # phase63 孤儿 FIN_WAIT2 地址仍占, 同 TIME_WAIT
        # 挡重绑 (so_reuseaddr 旧面同放行)
        if any(t["addr"] == addr
               for t in self.fin_wait2_orphans) \
                and not s["options"].get("so_reuseaddr"):
            raise RootError("eaddrinuse",
                            "fin_wait2 %s" % (addr,))
        proof = self.policy.check_access(
            cred.context, s["label"], s["class"], ("bind",),
            op="socket_bind")
        s["addr"] = addr
        return proof

    def listen(self, cred, sid, backlog=None):
        s = self._sock(sid)
        if s["addr"] is None:
            raise RootError("einval", "listen unbound")
        if backlog is not None and (
                not isinstance(backlog, int) or backlog < 0):
            raise RootError("einval", "listen backlog")
        proof = self.policy.check_access(
            cred.context, s["label"], s["class"], ("listen",),
            op="socket_listen")
        if s.get("listen_shutdown"):
            # phase54 宿主实测: shutdown rd 后再 listen
            # 成功但不复活, 新连接仍 econnrefused
            return proof
        s["listening"] = True
        if backlog is not None:  # phase19 accept 队列深度
            s["options"]["tcp_backlog"] = backlog
        return proof

    def connect(self, cred, sid, peer_sid):
        s, peer = self._sock(sid), self._sock(peer_sid)
        proof = self.policy.check_access(
            cred.context, peer["label"], s["class"],
            ("connect",), op="socket_connect")
        # phase50 直连 ISN 生成: 双端各自按方向四元组
        # 派生 (无种子缺省不生成旧语义)
        self._isn_apply(s, sid, peer, peer_sid)
        self._isn_apply(peer, peer_sid, s, sid)
        s["peer"] = peer_sid
        peer["peer"] = sid
        # phase42 直连协商: 双端显式开启才协商,
        # 单端开启不冒充 TS 面; 互记对方当前 TSval
        _neg = bool(s["options"].get("tcp_timestamps")) \
            and bool(peer["options"].get("tcp_timestamps"))
        s["ts_negotiated"] = _neg
        peer["ts_negotiated"] = _neg
        if _neg:
            s["ts_last_sent"] = self._ts_now(s)
            peer["ts_last_sent"] = self._ts_now(peer)
            self._ts_set_recent(s, peer["ts_last_sent"])
            self._ts_set_recent(peer, s["ts_last_sent"])
        return proof

    def accept(self, cred, sid):
        """accept 新 socket 继承监听标签 (非 sockcreate)。"""
        s = self._sock(sid)
        if not s["listening"]:
            raise RootError("einval", "accept not listening")
        proof = self.policy.check_access(
            cred.context, s["label"], s["class"], ("accept",),
            op="socket_accept")
        # phase22 accept 与完成队列逐个绑定: 已完成未
        # accept 连接按序出队, 新 socket 为其服务端面
        # (peer/已到达队列/乱序面随连接移交, 监听面
        # 指向下一 pending/completed); 无完成连接时
        # 保持旧面新建未连接 socket
        completed = s.setdefault("completed_queue", [])
        client_id = completed.pop(0) if completed else None
        nid = self._next
        self._next += 1
        # phase74 accept 新 sid 同面不继承陈旧映射
        self.orphan_rx_replay_hard_bytes_keep_by_sid \
            .pop(nid, None)
        self.socks[nid] = {"kind": s["kind"],
                           "class": s["class"],
                           "label": s["label"],
                           "addr": s["addr"] if client_id
                           is not None else None,
                           "listening": False,
                           "peer": client_id,
                           "queue": bytearray(), "owner": cred,
                           "options": {}, "shutdown_rd": False,
                           "shutdown_wr": False, "groups": set(),
                           "nonblocking": False,
                           "pending_error": None,
                           "peer_fin": False,
                           "peer_closed": False,
                           "peer_rd_closed": False,
                           "unacked": 0, "retransmits": 0,
                           "last_send_at": None,
                           "handshake": None,
                           "syn_retries": 0,
                           "syn_next_at": None,
                           "snd_una": 0, "snd_nxt": 0,
                           "segments": [],
                           "sack_blocks": [],
                           "fast_retransmits": 0,
                           "rcv_ooo": {}, "rcv_expected": None,
                           "dup_acks": 0, "dup_ack_gen": 0,
                           "loss_armed": False,
                           "loss_dropped": 0, "loss_rng": 1,
                           "syn_cookie": None,
                           "syn_cookie_window": None,
                           "cubic_wmax": None,
                           "cubic_epoch": None,
                           "accept_queue": [],
                           "completed_queue": [],
                           "hystart_min_rtt": None,
                           "hystart_delay_count": 0,
                           "hystart_exited": False,
                           "conn_stash": {},
                           "cubic_acked": 0,
                           "cubic_acked_segs": 0,
                           "hystart_round": None,
                           "hystart_round_min": None,
                           "hystart_prev_round_min": None,
                           "bbr_min_rtt": None,
                           "bbr_round": None,
                           "bbr_probe_rtt": False,
                           "bbr_delivery_rate": None,
                           "bbr_delivery_rate_max": None,
                           "bbr_delivered": 0,
                           "bbr_min_rtt_at": None,
                           "bbr_delivery_samples": [],
                           "bbr_pacing_credit": 0,
                           "bbr_round_acked": 0,
                           "bbr_last_ack_at": None,
                           "bbr_delivery_interval_ms": None,
                           "syn_cookie_key_epoch": None,
                           "hystart_train_bytes": 0,
                           "hystart_train_acks": 0,
                           "hystart_last_ack_at": None,
                           "hystart_exit_reason": None}
        if client_id is not None and client_id in self.socks:
            ns = self.socks[nid]
            stash = s.get("conn_stash", {}).pop(
                client_id, None)  # phase23 逐连接移交
            if stash is not None:
                ns["queue"] = stash["queue"]
                ns["rcv_ooo"] = stash["rcv_ooo"]
                ns["rcv_expected"] = stash["rcv_expected"]
                # phase42 accept 继承协商面/时钟/PAWS 计数
                if stash.get("ts_negotiated"):
                    ns["ts_negotiated"] = True
                    for _k in self._TS_STASH_KEYS:
                        ns[_k] = stash.get(_k)
                    ns["ts_last_sent"] = \
                        stash.get("ts_last_sent")
                    ns["ts_last_tsecr"] = \
                        stash.get("ts_last_tsecr")
                    ns["ts_rtt_samples"] = \
                        stash.get("ts_rtt_samples", 0)
                    ns["ts_rtt_last_ms"] = \
                        stash.get("ts_rtt_last_ms")
                    ns["ts_acks_received"] = \
                        stash.get("ts_acks_received", 0)
                    ns["ts_echo_no_sample"] = \
                        stash.get("ts_echo_no_sample", 0)
                    for _k in ("tcp_timestamps",
                               "tcp_ts_clock_hz",
                               "tcp_ts_offset", "tcp_paws",
                               "tcp_paws_aging_s",
                               "tcp_challenge_ack_limit",
                               "tcp_challenge_ack_random_seed"):
                        if _k in s["options"]:
                            ns["options"][_k] = \
                                s["options"][_k]
            else:
                ns["queue"] = s["queue"]
                s["queue"] = bytearray()
                ns["rcv_ooo"] = s.get("rcv_ooo", {})
                s["rcv_ooo"] = {}
                ns["rcv_expected"] = s.get("rcv_expected")
                s["rcv_expected"] = None
            # phase50 accept 承接握手期服务端 ISN
            # (pending 逐连接登记, 监听面 snd 不污染);
            # phase51 种子/代次承接生成时面而非监听
            # 面当前值 (轮换不改写已生成连接)
            _pend = s.get("isn_pending", {}).pop(
                client_id, None)
            if _pend is not None:
                _isn = _pend["isn"] \
                    if isinstance(_pend, dict) else _pend
                ns["isn_generated"] = _isn
                ns["snd_una"] = _isn
                ns["snd_nxt"] = _isn
                if isinstance(_pend, dict):
                    ns["options"]["tcp_isn_secret"] = \
                        _pend["secret"]
                    ns["isn_secret_epoch"] = _pend["epoch"]
                elif s["options"].get("tcp_isn_secret"):
                    ns["options"]["tcp_isn_secret"] = \
                        s["options"]["tcp_isn_secret"]
            self.socks[client_id]["peer"] = nid
            q = s.get("accept_queue", [])
            s["peer"] = q[0] if q else (
                completed[0] if completed else None)
            s["handshake"] = "SYN_RECV" if q else None
        return nid, proof

    def send(self, cred, sid, data, flags=0):
        s = self._sock(sid)
        # phase41 send flags: 只认 MSG_MORE, 坏值响亮拒
        # 且不入线 (不静默忽略未知标志冒充已处理)
        if not isinstance(flags, int) \
                or isinstance(flags, bool) \
                or flags & ~MSG_MORE:
            raise RootError("einval", "send flags")
        if s.get("listening"):  # phase24 监听面真拒
            # Linux 监听 socket send 回 EPIPE (宿主实测),
            # 不再指向最新完成连接冒充已连接面
            raise RootError("epipe", "listening socket %s"
                            % sid)
        # phase66 FIN abort pending etimedout 先于
        # shutdown_wr epipe 面消费 (abort 真错误不被吞)
        if s.get("fin_aborted") and s.get("pending_error"):
            err, s["pending_error"] = s["pending_error"], None
            raise RootError(err, "socket %s" % sid)
        if s["shutdown_wr"]:
            raise RootError("epipe", "socket %s" % sid)
        if s.get("pending_error"):  # phase15 SO_ERROR 面
            # phase60 pending 先于 peer 解绑面: close
            # 未读/排队 RST 形 peer 已解绑, 首 send 仍
            # 回 pending econnreset 消费 (宿主实测
            # 104, 次 send 才 epipe 32), 不被 epipe 吞
            err, s["pending_error"] = s["pending_error"], None
            raise RootError(err, "socket %s" % sid)
        if s.get("fin_rst_pending"):
            # phase61 首发触发 RST 后次 send epipe
            # 消费 pending (宿主 32, poll ERR 随清)
            s["fin_rst_pending"] = None
            raise RootError("epipe", "socket %s" % sid)
        if s.get("peer_fin_closed") \
                and not s.get("rst_received"):
            # phase61 FIN close 后 CLOSE_WAIT 首发:
            # 空 send 回 0 不触发; cork/MORE 扣留期
            # 不触发 (解 cork 放行才 RST 形); 其余
            # 首发成功受理后 RST 形 pending epipe
            # (宿主实测首 send 成功/次 send 32)
            proof = self.policy.check_access(
                cred.context, s["label"], s["class"],
                ("send_msg",), op="socket_send")
            if not data:
                return 0, proof
            if s["options"].get("tcp_cork") \
                    or flags & MSG_MORE:
                _buf = bytes(s.get("nagle_buf", b"")) \
                    + bytes(data)
                _mss = s["options"].get("tcp_mss", 1460)
                if len(_buf) < _mss:
                    if not s.get("nagle_buf"):
                        s["cork_held_since"] = self.now
                        _to = s["options"].get(
                            "tcp_cork_timeout_ms", 200)
                        s["cork_due"] = self.now + _to / 1000 \
                            if _to else None
                    s["nagle_buf"] = bytearray(_buf)
                    s["held_kind"] = "cork"
                    s["cork_held_sends"] = s.get(
                        "cork_held_sends", 0) + 1
                    s["cork_pending_sends"] = s.get(
                        "cork_pending_sends", 0) + 1
                    return len(data), proof
                s["nagle_buf"] = bytearray()
                s["held_kind"] = None
                s["cork_pending_sends"] = 0
                s["cork_due"] = None
            self._fin_rst(s)
            return len(data), proof
        if s["peer"] is None:
            # phase16: 对端已关/拒收后 send 真 EPIPE
            if s.get("peer_closed") or s.get("peer_rd_closed"):
                raise RootError("epipe", "socket %s" % sid)
            raise RootError("enotconn", "socket %s" % sid)
        if s.get("rst_received"):  # phase43 RST 已接受
            # phase59 pending 已由首 recv/send/SO_ERROR
            # 消费后 send 回 epipe (宿主 linger0 RST
            # 实测首 send 104/次 send 32), 不恒 reset
            raise RootError("epipe", "socket %s" % sid)
        if s["peer"] not in self.socks:
            # phase67 延迟 FIN 孤儿在途期对端数据:
            # FIN 未达对端照常发, 孤儿内核受理记账
            # (不 abort 孤儿, 不冒充对端应用已读)
            _orph67 = self._fin_pending_orphan_for(sid)
            if _orph67 is None:
                raise RootError(
                    "enoent", "socket %s" % s["peer"])
            proof = self.policy.check_access(
                cred.context, s["label"], s["class"],
                ("send_msg",), op="socket_send")
            # phase68 孤儿接收队列真面: 字节入孤儿
            # 内核队列 (cap=孤儿 so_rcvbuf 快照),
            # 溢出部分 dropped 记账只回受理字节,
            # 队列满 eagain 不冒充全受理
            _cap68 = _orph67.get("rx_buf_cap", 1048576)
            _room68 = _cap68 - len(
                _orph67.get("rx_queue", b""))
            if _room68 <= 0 and data:
                raise RootError(
                    "eagain", "orphan rx queue full")
            _take68 = bytes(data[:max(_room68, 0)])
            _orph67.setdefault(
                "rx_queue", bytearray())
            _orph67["rx_queue"] += _take68
            _orph67["rx_bytes"] = _orph67.get(
                "rx_bytes", 0) + len(_take68)
            _orph67["rx_dropped"] = _orph67.get(
                "rx_dropped", 0) + len(data) \
                - len(_take68)
            _orph67["rx_segments"] = _orph67.get(
                "rx_segments", 0) + 1
            _seq68 = s.get("snd_nxt", 0)
            s["snd_nxt"] = _seq68 + len(_take68)
            if _take68:
                self._note_tx(s, _seq68, len(_take68))
            return len(_take68), proof
        peer = self._sock(s["peer"])
        if peer["shutdown_rd"] \
                or peer.get("rst_received"):
            # phase16 对端拒收 / phase43 对端 RST
            raise RootError("epipe", "socket %s" % sid)
        if s.get("handshake"):  # phase18 握手未完不可发
            raise RootError("enotconn",
                            "handshake %s" % s["handshake"])
        proof = self.policy.check_access(
            cred.context, peer["label"], s["class"],
            ("send_msg",), op="socket_send")
        # phase41 MSG_MORE/TCP_CORK: 与 Nagle 同扣留
        # 缓冲单源 (held_kind 区分 cork/nagle, 字节序
        # 不串)。cork/MORE 期只发满 MSS 倍数余部扣留
        # (无未确认亦扣, 压过 Nagle 首段即发); 无
        # MORE 发送且未 cork 时整包放行 (msg_more_end),
        # 尾部小包遇 Nagle 未确认转 Nagle 扣留; cork
        # 期 ACK/NODELAY 不放行, 解 cork/超时 (缺省
        # 200ms, 首扣留钉版不顺延)/shutdown/close
        # 放行。扣留字节已受理计入 send 返回。
        _more = bool(flags & MSG_MORE)
        if _more:
            s["msg_more_sends"] = s.get(
                "msg_more_sends", 0) + 1
        _kind = s.get("held_kind") or (
            "nagle" if s.get("nagle_buf") else None)
        if data and (s["options"].get("tcp_cork")
                     or _more):
            _mss = s["options"].get("tcp_mss", 1460)
            _old = bytes(s.get("nagle_buf", b""))
            _buf = _old + bytes(data)
            _wire = len(_buf) // _mss * _mss
            if len(_buf) - _wire > s["options"].get(
                    "so_sndbuf", 1048576):
                raise RootError(
                    "eagain", "cork buffer full")
            _taken = 0
            if _wire:
                try:
                    _taken = self._transmit(
                        s, peer, sid, _buf[:_wire])
                except RootError as _e:
                    if _e.kind != "eagain":
                        raise
            _rest = _buf[_taken:]
            if _rest and len(_rest) > s["options"].get(
                    "so_sndbuf", 1048576):
                raise RootError(
                    "eagain", "cork buffer full")
            s["nagle_buf"] = bytearray(_rest)
            if _rest:
                if _kind != "cork":
                    s["cork_pending_sends"] = 0
                    s["nagle_pending_sends"] = 0
                    s["cork_held_since"] = self.now
                    _to = s["options"].get(
                        "tcp_cork_timeout_ms", 200)
                    s["cork_due"] = self.now + _to / 1000 \
                        if _to else None
                elif _old:
                    s["cork_coalesced_sends"] = s.get(
                        "cork_coalesced_sends", 0) + 1
                s["held_kind"] = "cork"
                s["cork_held_sends"] = s.get(
                    "cork_held_sends", 0) + 1
                s["cork_pending_sends"] = s.get(
                    "cork_pending_sends", 0) + 1
            else:
                s["held_kind"] = None
                s["cork_pending_sends"] = 0
                s["cork_due"] = None
            if _taken:
                s["cork_flushes"] = s.get(
                    "cork_flushes", 0) + 1
                s["cork_last_flush_reason"] = "mss"
                s["cork_last_flush_bytes"] = _taken
            return len(data), proof
        if data and _kind == "cork" \
                and s.get("nagle_buf"):
            _old = bytes(s["nagle_buf"])
            _buf = _old + bytes(data)
            _mss = s["options"].get("tcp_mss", 1460)
            if s["options"].get("tcp_nagle") and not \
                    s["options"].get("tcp_nodelay") \
                    and s.get("unacked") \
                    and len(_buf) < _mss:
                # MORE 结尾小尾转 Nagle 扣留同缓冲
                s["nagle_buf"] = bytearray(_buf)
                s["held_kind"] = "nagle"
                s["nagle_pending_sends"] = s.get(
                    "cork_pending_sends", 0) + 1
                s["cork_pending_sends"] = 0
                s["cork_due"] = None
                s["nagle_held_sends"] = s.get(
                    "nagle_held_sends", 0) + 1
                s["nagle_coalesced_sends"] = s.get(
                    "nagle_coalesced_sends", 0) + 1
                return len(data), proof
            try:
                _taken = self._transmit(
                    s, peer, sid, _buf)
            except RootError as _e:
                if _e.kind != "eagain":
                    raise
                _taken = 0
            _rest = _buf[_taken:]
            s["nagle_buf"] = bytearray(_rest)
            if _rest:
                s["held_kind"] = "cork"
                s["cork_pending_sends"] = 1
            else:
                s["held_kind"] = None
                s["cork_pending_sends"] = 0
                s["cork_due"] = None
            if _taken:
                s["cork_flushes"] = s.get(
                    "cork_flushes", 0) + 1
                s["cork_last_flush_reason"] = \
                    "msg_more_end"
                s["cork_last_flush_bytes"] = _taken
            return len(data), proof
        # phase40 Nagle (发送端显式开启 tcp_nagle=1,
        # 缺省关旧语义; tcp_nodelay=1 压过 Nagle):
        # 无未确认且无扣留时首段即发; 未确认期小包
        # (<MSS) 扣留合并, 累积满 MSS 只发满段倍数
        # 余部继续扣留; ACK 到达/NODELAY/显式 flush/
        # 关 Nagle/shutdown/close 放行 (见 _flush_nagle
        # 与 _apply_ack)。扣留字节已受理计入 send
        # 返回, 不占 snd_nxt/unacked, 不冒充已发。
        if s["options"].get("tcp_nagle") and not \
                s["options"].get("tcp_nodelay") and data:
            _mss = s["options"].get("tcp_mss", 1460)
            _old = bytes(s.get("nagle_buf", b""))
            _buf = _old + bytes(data)
            s["held_kind"] = "nagle"
            if _old and not s.get("unacked"):
                # 扣留期未确认已清 (ACK 面已放行旧扣留
                # 时不至此): 整包即发不悬空
                s["nagle_buf"] = bytearray()
                s["nagle_pending_sends"] = 0
                _taken = self._transmit(
                    s, peer, sid, _buf)
                if _taken < len(_buf):
                    s["nagle_buf"] = bytearray(
                        _buf[_taken:])
                    s["nagle_pending_sends"] = 1
                if _taken:
                    s["nagle_flushes"] = s.get(
                        "nagle_flushes", 0) + 1
                    s["nagle_last_flush_reason"] = "ack"
                    s["nagle_last_flush_bytes"] = _taken
                return len(data), proof
            if s.get("unacked") and len(_buf) < _mss:
                if len(_buf) > s["options"].get(
                        "so_sndbuf", 1048576):
                    raise RootError(
                        "eagain", "nagle buffer full")
                if _old:
                    s["nagle_coalesced_sends"] = s.get(
                        "nagle_coalesced_sends", 0) + 1
                s["nagle_held_sends"] = s.get(
                    "nagle_held_sends", 0) + 1
                s["nagle_pending_sends"] = s.get(
                    "nagle_pending_sends", 0) + 1
                s["nagle_buf"] = bytearray(_buf)
                return len(data), proof
            if s.get("unacked") or _old:
                _wire = len(_buf) // _mss * _mss
                try:
                    _taken = self._transmit(
                        s, peer, sid, _buf[:_wire])
                except RootError as _e:
                    if _e.kind != "eagain":
                        raise
                    _taken = 0
                _rest = _buf[_taken:]
                s["nagle_buf"] = bytearray(_rest)
                s["nagle_pending_sends"] = \
                    1 if _rest else 0
                if _rest:
                    if _old:
                        s["nagle_coalesced_sends"] = \
                            s.get("nagle_coalesced_sends",
                                  0) + 1
                    s["nagle_held_sends"] = s.get(
                        "nagle_held_sends", 0) + 1
                if _taken:
                    s["nagle_flushes"] = s.get(
                        "nagle_flushes", 0) + 1
                    s["nagle_last_flush_reason"] = "mss"
                    s["nagle_last_flush_bytes"] = _taken
                return len(data), proof
        return self._transmit(s, peer, sid, data), proof

    @staticmethod
    def _prefix_run_segments(run):
        # phase71 run 展开段数: 普通 run count 段,
        # 周期 run count 周期 x len(lens) 段
        if run.get("lens"):
            # phase74 周期 >128 部分周期吸收面
            return run["count"] * len(run["lens"]) \
                + run.get("partial", 0)
        return run["count"]

    @staticmethod
    def _min_period(seq):
        # phase75 KMP 最小周期: seq[i]==seq[i-p]
        # 全 i>=p 的最小 p (部分周期亦成立)
        pi=[0]*len(seq)
        for i in range(1,len(seq)):
            j=pi[i-1]
            while j and seq[i]!=seq[j]:
                j=pi[j-1]
            if seq[i]==seq[j]:
                j+=1
            pi[i]=j
        return len(seq)-pi[-1] if seq else 0

    def _bound_prefix_runs(self, s, threshold=64,
                           defer=True):
        """phase71 截尾前缀 run 有界: run 数超阈值
        先周期压缩 (phase90 周期 <=1048576, lens 逐段
        长/count 周期数, plain 头周期 129..1048576
        重复 >=17 段早折+partial), 再等差段长序
        (>=8 项 delta!=0) 折 delta run, 再差分
        周期序 (phase90 diffs 周期 <=524288) 折
        diffs run, 展开逐段一致不丢回放; 压不动
        且超 128 run 淘汰最旧并登记 dropped,
        replayable 随之假不冒充。周期优先于等差,
        已折 delta 后显周期形时直接折周期。
        defer (批生长中) plain 头证据未满暂缓
        淘汰至 1048593 run (phase90 扩界); phase80 FIN 定版
        defer=False 时周期/差分重复 >=8 段
        即折 (phase87 地板降至重复 >=4,
        phase91 地板再降至重复 >=1,
        phase92 FIN 定版周期/差分周期取消
        上限, phase93 批生长中 defer 早折
        同取消上限 (plain 1048576/差分
        524288 只剩暂缓淘汰界 1048593;
        lens/diffs 存储不超过已逐段登记的
        run 表本身, 证据地板 plain 重复
        >=17/diff len>=q+17 不变, 证据整表
        在场即折无任意上限再淘汰丢回放;
        逐段生长未满证据前仍受暂缓淘汰界
        约束登记),
        批生长中仍须 >=17/16, 定版后
        无后续段可等证据, 折的只是已逐段
        核合前缀展开逐字一致, 重复 1 段已证
        周期非平凡自拟合且 lens/diffs 存储
        仍真省 run), 重复 0 照旧
        淘汰至 128 登记不冒充。phase76 候选
        未证伪 (最小周期 >128) 且未达上限时
        跳过逐 p/q 暴力扫描 (FIN/达上限全扫,
        最终折叠面不变, 只延后中间压缩)。
        phase82 defer 全扫节流: run 数每满 128
        或达暂缓上限+128 才全扫, 其余生长步
        直接返回 (中间 run 数可暂超阈值/128,
        上界 1048593+128; FIN defer=False 全扫
        不变, 最终折叠/淘汰面同口径), 免逐段
        O(n) 扫描随批长平方膨胀。phase88 候选
        未证伪 (pend) 时 defer 全扫再节流至
        每 8192 run 里程碑或达暂缓上限才扫
        (中间上界 1048593+8192, 折叠/淘汰只
        延后不改变终态, FIN 全扫收口);
        pend 判定只看前 1024 段 (前缀最小
        周期 >128 则全序亦 >128, 前缀 <=128
        只多扫不漏折)。"""
        _runs = s.get("tx_batch_prefix_runs") or []
        # phase82 defer 节流 (见 docstring)
        if defer and len(_runs) > threshold \
                and len(_runs) % 128 \
                and len(_runs) < 1048593 + 128:
            return
        while len(_runs) > threshold:
            _done = False
            # phase76 候选未证伪跳过暴力扫描面
            _pend76 = False
            if defer and len(_runs) < 1048593 and _runs \
                    and not _runs[0].get("lens") \
                    and not _runs[0].get("delta") \
                    and not _runs[0].get("diffs"):
                _pre76 = []
                for _r in _runs:
                    if _r.get("lens") or \
                            _r.get("delta") or \
                            _r.get("diffs") or \
                            _r["count"] != 1 or \
                            _r["at"] != _runs[0]["at"] or \
                            _r["len"] <= 0:
                        break
                    _pre76.append(_r["len"])
                    if len(_pre76) >= 1024:
                        # phase88 pend 前缀判定
                        # (见 docstring) 免全序扫描
                        break
                if len(_pre76) >= 146:
                    _d76 = [_pre76[_i + 1]
                            - _pre76[_i]
                            for _i in range(
                                len(_pre76) - 1)]
                    _pend76 = self._min_period(
                        _pre76) > 128 or \
                        self._min_period(_d76) > 128
            # phase88 候选未证伪 defer 里程碑节流:
            # 未达 8192 里程碑/暂缓上限直接返回,
            # 折叠/淘汰延后至里程碑或 FIN 全扫
            if defer and _pend76 and \
                    len(_runs) < 1048593 and \
                    len(_runs) % 8192:
                return
            # 周期 run 头部续接
            if _runs and _runs[0].get("lens"):
                _lens = _runs[0]["lens"]
                _p = len(_lens)
                _match = 0
                for _r in _runs[1:]:
                    if _r.get("lens") or \
                            _r.get("delta") or \
                            _r.get("diffs") or \
                            _r["count"] != 1 or \
                            _r["len"] != _lens[
                                _match % _p] or \
                            _r["at"] != _runs[0]["at"]:
                        break
                    _match += 1
                _cycles = _match // _p
                if _cycles:
                    _runs[0]["count"] += _cycles
                    del _runs[1:1 + _cycles * _p]
                    _done = True
            # phase74 周期 >128 lens 头部分周期吸收:
            # 后续 plain 逐段合周期前缀即吸入
            # partial (满周期进 count), run 数不
            # 随周期长撑爆上限淘汰丢回放; 周期
            # <=128 旧面逐字不变不吸 partial
            if not _done and _runs and \
                    _runs[0].get("lens") and \
                    len(_runs[0]["lens"]) > 128:
                _lens74 = _runs[0]["lens"]
                _p74 = len(_lens74)
                _part74 = _runs[0].get("partial", 0)
                _abs74 = 0
                for _r in _runs[1:]:
                    if _r.get("lens") or \
                            _r.get("delta") or \
                            _r.get("diffs") or \
                            _r["count"] != 1 or \
                            _r["len"] != _lens74[
                                _part74 % _p74] or \
                            _r["at"] != _runs[0]["at"]:
                        break
                    _part74 += 1
                    _abs74 += 1
                    if _part74 == _p74:
                        _runs[0]["count"] += 1
                        _part74 = 0
                if _abs74:
                    _runs[0]["partial"] = _part74
                    del _runs[1:1 + _abs74]
                    _done = True
            # 周期形新建 (优先于等差)
            if not _done and not _pend76 and _runs \
                    and not _runs[0].get("lens") \
                    and not _runs[0].get("delta"):
                for _p in range(2, 1025):
                    if len(_runs) < 3 * _p:
                        break
                    _head = _runs[:3 * _p]
                    if any(_r.get("lens") or
                           _r.get("delta") or
                           _r.get("diffs") or
                           _r["count"] != 1
                           for _r in _head):
                        continue
                    _lens = [_r["len"]
                             for _r in _runs[:_p]]
                    if any(_head[_i]["len"] !=
                           _lens[_i % _p]
                           for _i in range(3 * _p)):
                        continue
                    _at = _runs[0]["at"]
                    _match = 0
                    for _r in _runs:
                        if _r.get("lens") or \
                                _r.get("delta") or \
                                _r.get("diffs") or \
                                _r["count"] != 1 or \
                                _r["len"] != _lens[
                                    _match % _p] or \
                                _r["at"] != _at:
                            break
                        _match += 1
                    _cycles = _match // _p
                    _runs[:_cycles * _p] = [{
                        "seq": _runs[0]["seq"],
                        "len": sum(_lens),
                        "count": _cycles,
                        "lens": _lens, "at": _at}]
                    _done = True
                    break
            # phase90 plain 头周期 129..1048576 早折:
            # 重复 >=17 段 (phase80 FIN 定版
            # defer=False 周期 2..1048576 重复
            # >=8, phase87 地板降至 >=4,
            # phase91 地板再降至 >=1)
            # 且最小周期在界内即折
            # lens+partial (不必等三周期撑爆淘汰;
            # 非 delta 头形同面), 折的只是已逐段
            # 核合前缀不冒充后续
            if not _done and _runs and not \
                    _runs[0].get("lens") and not \
                    _runs[0].get("delta") and not \
                    _runs[0].get("diffs"):
                _at75 = _runs[0]["at"]
                _pre75 = []
                for _r in _runs:
                    if _r.get("lens") or \
                            _r.get("delta") or \
                            _r.get("diffs") or \
                            _r["count"] != 1 or \
                            _r["at"] != _at75:
                        break
                    _pre75.append(_r["len"])
                if len(_pre75) >= (146 if defer
                                   else 129):
                    _p75 = self._min_period(_pre75)
                    # phase92/93 FIN/批生长中
                    # 均无周期上限 (证据地板不变)
                    if (129 if defer else 2) <= _p75 \
                            and \
                            len(_pre75) >= _p75 + (
                                17 if defer else 1):
                        _lens75 = _pre75[:_p75]
                        _runs[:len(_pre75)] = [{
                            "seq": _runs[0]["seq"],
                            "len": sum(_lens75),
                            "count": len(_pre75) // _p75,
                            "partial": len(_pre75) % _p75,
                            "lens": _lens75,
                            "at": _at75}]
                        _done = True
            # 等差 run 头部续接 / 展开回周期
            if not _done and _runs and \
                    _runs[0].get("delta"):
                _d = _runs[0]["delta"]
                _next = _runs[0]["len"] + _d * \
                    _runs[0]["count"]
                _match = 0
                for _r in _runs[1:]:
                    if _r.get("lens") or \
                            _r.get("delta") or \
                            _r.get("diffs") or \
                            _r["count"] != 1 or \
                            _r["len"] != _next + \
                            _d * _match or \
                            _r["at"] != _runs[0]["at"]:
                        break
                    _match += 1
                if _match:
                    _runs[0]["total_len"] = _runs[0].get(
                        "total_len", 0) + sum(
                        _next + _d * _i
                        for _i in range(_match))
                    _runs[0]["count"] += _match
                    del _runs[1:1 + _match]
                    _done = True
                else:
                    # 展开预检: 展开后头部呈周期形
                    # 才展开, 否则保留 delta 不丢压缩
                    _flat = [_runs[0]["len"] + _d * _i
                             for _i in range(
                                 _runs[0]["count"])]
                    for _r in _runs[1:]:
                        if _r.get("lens") or \
                                _r.get("delta") or \
                                _r.get("diffs") or \
                                _r["count"] != 1 or \
                                _r["at"] != \
                                _runs[0]["at"]:
                            break
                        _flat.append(_r["len"])
                    # phase74/75 delta 头+后续 plain
                    # 呈周期前缀 (周期<=1048576, 含未满
                    # 三周期) 直接折 lens run, 余段
                    # plain 保留待头部续接/partial
                    # 吸收, 不展开撑爆上限丢回放;
                    # 最小周期即旧逐 p 扫描首命中
                    _p = self._min_period(_flat)
                    # phase92/93 delta 头 FIN/批
                    # 生长中均无周期上限
                    if 2 <= _p and \
                            len(_flat) > _p:
                        _cycles = len(_flat) // _p
                        _used = _cycles * _p
                        _head_n = _runs[0]["count"]
                        _plain_used = max(
                            0, _used - _head_n)
                        _lens = _flat[:_p]
                        _runs[:1 + _plain_used] = [{
                            "seq": _runs[0]["seq"],
                            "len": sum(_lens),
                            "count": _cycles,
                            "lens": _lens,
                            "at": _runs[0]["at"]}]
                        _done = True
            # 等差形新建
            if not _done and len(_runs) >= 8 and all(
                    not _r.get("lens") and
                    not _r.get("delta") and
                    not _r.get("diffs") and
                    _r["count"] == 1
                    for _r in _runs[:8]) and \
                    _runs[1]["len"] - _runs[0]["len"]:
                _d = _runs[1]["len"] - _runs[0]["len"]
                _at = _runs[0]["at"]
                _match = 0
                for _r in _runs:
                    if _r.get("lens") or \
                            _r.get("delta") or \
                            _r.get("diffs") or \
                            _r["count"] != 1 or \
                            _r["len"] != _runs[0]["len"] \
                            + _d * _match or \
                            _r["at"] != _at or \
                            _r["len"] <= 0:
                        break
                    _match += 1
                if _match >= 8:
                    _runs[:_match] = [{
                        "seq": _runs[0]["seq"],
                        "len": _runs[0]["len"],
                        "count": _match, "delta": _d,
                        "total_len": sum(
                            _runs[0]["len"] + _d * _i
                            for _i in range(_match)),
                        "at": _at}]
                    _done = True
            # phase73 差分周期 run 头部续接
            if not _done and _runs and \
                    _runs[0].get("diffs"):
                _diffs = _runs[0]["diffs"]
                _q = len(_diffs)
                _last = _runs[0]["len"] + sum(
                    _diffs[_i % _q] for _i in range(
                        _runs[0]["count"] - 1))
                _match = 0
                _expect = _last
                for _r in _runs[1:]:
                    _expect += _diffs[(
                        _runs[0]["count"] - 1
                        + _match) % _q]
                    if _r.get("lens") or \
                            _r.get("delta") or \
                            _r.get("diffs") or \
                            _r["count"] != 1 or \
                            _r["len"] != _expect or \
                            _r["at"] != _runs[0]["at"]:
                        break
                    _match += 1
                if _match:
                    _runs[0]["total_len"] = _runs[0].get(
                        "total_len", 0) + sum(
                        _r["len"] for _r in
                        _runs[1:1 + _match])
                    _runs[0]["count"] += _match
                    del _runs[1:1 + _match]
                    _done = True
            # phase73 差分周期形新建 (周期/等差后)
            if not _done and not _pend76 and _runs \
                    and not _runs[0].get("lens") \
                    and not _runs[0].get("delta") \
                    and not _runs[0].get("diffs"):
                for _q in range(2, 65):
                    if len(_runs) < 3 * _q + 1:
                        break
                    _head = _runs[:3 * _q + 1]
                    if any(_r.get("lens") or
                           _r.get("delta") or
                           _r.get("diffs") or
                           _r["count"] != 1
                           for _r in _head):
                        continue
                    _diffs = [
                        _head[_i + 1]["len"]
                        - _head[_i]["len"]
                        for _i in range(_q)]
                    if not any(_diffs) or any(
                            _head[_i + 1]["len"]
                            - _head[_i]["len"]
                            != _diffs[_i % _q]
                            for _i in range(3 * _q)):
                        continue
                    _at = _runs[0]["at"]
                    _match = 1
                    for _i in range(1, len(_runs)):
                        _r = _runs[_i]
                        if _r.get("lens") or \
                                _r.get("delta") or \
                                _r.get("diffs") or \
                                _r["count"] != 1 or \
                                _r["len"] - _runs[
                                    _i - 1]["len"] != \
                                _diffs[(_i - 1) % _q] or \
                                _r["at"] != _at or \
                                _r["len"] <= 0:
                            break
                        _match += 1
                    if _match >= 3 * _q + 1:
                        _runs[:_match] = [{
                            "seq": _runs[0]["seq"],
                            "len": _runs[0]["len"],
                            "count": _match,
                            "diffs": _diffs,
                            "total_len": sum(
                                _r["len"] for _r in
                                _runs[:_match]),
                            "at": _at}]
                        _done = True
                        break
            # phase74 差分周期 65..128 早折: 可见
            # diffs 已重复 >=16 次且全合周期即折
            # (不必等 3q+1 run 撑爆上限淘汰),
            # 尾部续接同 phase73 diffs 面; 折的
            # 只是已逐段核合的前缀不冒充后续
            if not _done and not _pend76 and _runs \
                    and not _runs[0].get("lens") \
                    and not _runs[0].get("delta") \
                    and not _runs[0].get("diffs"):
                for _q in range(65, 129):
                    if len(_runs) < _q + 17:
                        break
                    _head = _runs[:_q + 17]
                    if any(_r.get("lens") or
                           _r.get("delta") or
                           _r.get("diffs") or
                           _r["count"] != 1
                           for _r in _head):
                        continue
                    _diffs = [
                        _head[_i + 1]["len"]
                        - _head[_i]["len"]
                        for _i in range(_q)]
                    if not any(_diffs) or any(
                            _head[_i + 1]["len"]
                            - _head[_i]["len"]
                            != _diffs[_i % _q]
                            for _i in range(_q + 16)):
                        continue
                    _at = _runs[0]["at"]
                    _match = 1
                    for _i in range(1, len(_runs)):
                        _r = _runs[_i]
                        if _r.get("lens") or \
                                _r.get("delta") or \
                                _r.get("diffs") or \
                                _r["count"] != 1 or \
                                _r["len"] - _runs[
                                    _i - 1]["len"] != \
                                _diffs[(_i - 1) % _q] or \
                                _r["at"] != _at or \
                                _r["len"] <= 0:
                            break
                        _match += 1
                    if _match >= _q + 17:
                        _runs[:_match] = [{
                            "seq": _runs[0]["seq"],
                            "len": _runs[0]["len"],
                            "count": _match,
                            "diffs": _diffs,
                            "total_len": sum(
                                _r["len"] for _r in
                                _runs[:_match]),
                            "at": _at}]
                        _done = True
                        break
            # phase90 差分周期 129..524288 早折:
            # diffs 最小周期在界内且重复 >=16
            # (phase80 FIN 定版 q2..524288 >=8,
            # phase87 地板降至重复 >=4 即
            # len>=q+5, phase91 地板再降至
            # 重复 >=1 即 len>=q+2) 即折
            # (同 phase74 早折口径扩界)
            if not _done and _runs and not \
                    _runs[0].get("lens") and not \
                    _runs[0].get("delta") and not \
                    _runs[0].get("diffs"):
                _at75 = _runs[0]["at"]
                _pre75 = []
                for _r in _runs:
                    if _r.get("lens") or \
                            _r.get("delta") or \
                            _r.get("diffs") or \
                            _r["count"] != 1 or \
                            _r["at"] != _at75 or \
                            _r["len"] <= 0:
                        break
                    _pre75.append(_r["len"])
                if len(_pre75) >= (146 if defer
                                   else 129):
                    _diffs75 = [
                        _pre75[_i + 1] - _pre75[_i]
                        for _i in range(len(_pre75) - 1)]
                    _q75 = self._min_period(_diffs75)
                    # phase92/93 FIN/批生长中
                    # 均无差分周期上限
                    if (129 if defer else 2) <= _q75 \
                            and \
                            len(_pre75) >= _q75 + (
                                17 if defer else 2) and \
                            any(_diffs75[:_q75]):
                        _runs[:len(_pre75)] = [{
                            "seq": _runs[0]["seq"],
                            "len": _pre75[0],
                            "count": len(_pre75),
                            "diffs": _diffs75[:_q75],
                            "total_len": sum(_pre75),
                            "at": _at75}]
                        _done = True
            if not _done:
                break
        while len(_runs) > 128:
            # phase82 周期/差分证据未满暂缓
            # 淘汰: plain 头未达证据上限 1048593
            # (phase90 周期1048576+17) 且最小周期仍 >128
            # (候选未被证伪) 时保留待早折;
            # 超上限同候选批量淘汰至上限
            # (同旧逐个淘汰终态, 免逐个重扫);
            # FIN 定版 defer=False/证据破照旧
            # 淘汰登记不冒充可回放
            if defer and _runs and all(
                        not _r.get("lens") and
                        not _r.get("diffs") and
                        (_r["count"] == 1
                         or _r is _runs[0])
                        for _r in _runs) and all(
                        not _r.get("delta")
                        for _r in _runs[1:]):
                # phase75 短 delta 头+plain 续段
                # 展开同候选面 (置换周期形)
                if _runs[0].get("delta"):
                    _lens75 = [
                        _runs[0]["len"]
                        + _runs[0]["delta"] * _i
                        for _i in range(
                            _runs[0]["count"])] + [
                        _r["len"] for _r in _runs[1:]]
                else:
                    _lens75 = [_r["len"]
                               for _r in _runs]
                _diffs75 = [
                    _lens75[_i + 1] - _lens75[_i]
                    for _i in range(len(_lens75) - 1)]
                if self._min_period(_lens75) > 128 \
                        or self._min_period(
                            _diffs75) > 128:
                    if len(_runs) > 1048593:
                        # phase90 超上限批量淘汰
                        _excess86 = len(_runs) - 1048593
                        for _drop in _runs[:_excess86]:
                            s["tx_batch_prefix_dropped_segments"] = \
                                s.get(
                                    "tx_batch_prefix_dropped_segments",
                                    0) + self._prefix_run_segments(
                                        _drop)
                        s["tx_batch_prefix_dropped_runs"] = \
                            s.get(
                                "tx_batch_prefix_dropped_runs",
                                0) + _excess86
                        del _runs[:_excess86]
                    break
            # phase92 批量淘汰至 128 (旧逐个
            # pop(0) 大前缀平方慢, 终态同口径)
            _excess92 = len(_runs) - 128
            for _drop in _runs[:_excess92]:
                s["tx_batch_prefix_dropped_segments"] = \
                    s.get(
                        "tx_batch_prefix_dropped_segments",
                        0) + self._prefix_run_segments(
                            _drop)
            s["tx_batch_prefix_dropped_runs"] = \
                s.get("tx_batch_prefix_dropped_runs",
                      0) + _excess92
            del _runs[:_excess92]
        s["tx_batch_prefix_runs"] = _runs

    def _note_tx(self, s, seq, length):
        """phase68 同刻出线段批登记: 同一模型时刻
        连续段成批 (时刻变/序号断即新批), 上限
        128 段保留尾部, 供 FIN+data 整批合并面。
        phase69 段表截尾不丢总量: 整批段数/字节/
        首序号聚合单源登记, 表只保留尾部 128 段,
        fin_data_len/seq 按整批不按保留段。
        phase70 截尾前缀逐段可回放: 被挤出尾部
        表的段按 run 编码登记 (seq/len/count/at,
        同长同刻连续段合并一 run, 异长逐 run),
        展开与原逐段表逐字一致, 不冒充尾部表
        本身含全段。"""
        _batch = s.get("tx_batch") or []
        if _batch and (_batch[-1]["at"] != self.now
                       or _batch[-1]["seq"]
                       + _batch[-1]["len"] != seq):
            _batch = []
            s["tx_batch_total_segments"] = 0
            s["tx_batch_total_len"] = 0
            s["tx_batch_first_seq"] = None
            s["tx_batch_prefix_runs"] = []
            s["tx_batch_prefix_dropped_segments"] = 0
            s["tx_batch_prefix_dropped_runs"] = 0
        if not _batch and not s.get(
                "tx_batch_total_segments"):
            s["tx_batch_first_seq"] = seq
            s["tx_batch_prefix_runs"] = []
            s["tx_batch_prefix_dropped_segments"] = 0
            s["tx_batch_prefix_dropped_runs"] = 0
        _batch.append({"seq": seq, "len": length,
                       "at": self.now})
        while len(_batch) > 128:
            _ev = _batch.pop(0)
            _runs = s.setdefault(
                "tx_batch_prefix_runs", [])
            _diff_next73 = None
            if _runs and _runs[-1].get("diffs"):
                _d73 = _runs[-1]["diffs"]
                _c73 = _runs[-1]["count"]
                _diff_next73 = _runs[-1]["len"] + sum(
                    _d73[_i % len(_d73)]
                    for _i in range(_c73 - 1)) + _d73[
                    (_c73 - 1) % len(_d73)]
            if _diff_next73 is not None \
                    and _ev["len"] == _diff_next73 \
                    and _runs[-1]["at"] == _ev["at"] \
                    and _runs[-1]["seq"] + _runs[-1].get(
                        "total_len", 0) == _ev["seq"]:
                # phase73 差分周期 run 尾部续接同源
                _runs[-1]["count"] += 1
                _runs[-1]["total_len"] = _runs[-1].get(
                    "total_len", 0) + _ev["len"]
            elif _runs and _runs[-1].get("delta") \
                    and _ev["len"] == _runs[-1]["len"] \
                    + _runs[-1]["delta"] * \
                    _runs[-1]["count"] \
                    and _runs[-1]["at"] == _ev["at"] \
                    and _runs[-1]["seq"] + _runs[-1].get(
                        "total_len", 0) == _ev["seq"]:
                # phase72 等差 run 尾部续接同源
                _runs[-1]["count"] += 1
                _runs[-1]["total_len"] = _runs[-1].get(
                    "total_len", 0) + _ev["len"]
            elif _runs and not _runs[-1].get("lens") \
                    and not _runs[-1].get("delta") \
                    and not _runs[-1].get("diffs") \
                    and _runs[-1]["len"] == _ev["len"] \
                    and _runs[-1]["at"] == _ev["at"] \
                    and _runs[-1]["seq"] + _runs[-1][
                        "len"] * _runs[-1]["count"] \
                    == _ev["seq"]:
                _runs[-1]["count"] += 1
            else:
                _runs.append(
                    {"seq": _ev["seq"],
                     "len": _ev["len"], "count": 1,
                     "at": _ev["at"]})
        # phase71 前缀 run 周期压缩/上限淘汰有界
        self._bound_prefix_runs(s)
        s["tx_batch"] = _batch
        s["tx_batch_total_segments"] = s.get(
            "tx_batch_total_segments", 0) + 1
        s["tx_batch_total_len"] = s.get(
            "tx_batch_total_len", 0) + length
        s["tx_batch_at"] = self.now
        s["last_tx_seq"] = seq
        s["last_tx_len"] = length
        s["last_tx_at"] = self.now

    def _stamp_peer_fin(self, peer, source):
        """phase68 FIN+data 面同源盖章单源: len/seq/
        段数/段表 (副本) 一并登记对端。"""
        peer["peer_fin_data_len"] = source.get(
            "fin_data_len", 0)
        peer["peer_fin_data_seq"] = source.get(
            "fin_data_seq")
        peer["peer_fin_segments"] = source.get(
            "fin_segments", 0)
        peer["peer_fin_segment_table"] = [
            dict(x) for x in source.get(
                "fin_segment_table", [])]
        # phase69 段表截尾面同源: 保留/截尾段数
        peer["peer_fin_segments_retained"] = \
            source.get("fin_segments_retained",
                       len(peer[
                           "peer_fin_segment_table"]))
        peer["peer_fin_segments_truncated"] = \
            source.get("fin_segments_truncated", 0)
        # phase70 截尾前缀 run 面同源盖章
        peer["peer_fin_segment_prefix_runs"] = [
            dict(x) for x in source.get(
                "fin_segment_prefix_runs", [])]
        peer["peer_fin_segments_replayable"] = bool(
            source.get("fin_segments_replayable"))
        # phase71 前缀 run 淘汰面同源盖章
        peer["peer_fin_segment_prefix_dropped_segments"] = \
            source.get(
                "fin_segment_prefix_dropped_segments",
                0)
        peer["peer_fin_segment_prefix_dropped_runs"] = \
            source.get(
                "fin_segment_prefix_dropped_runs", 0)

    def _transmit(self, s, peer, sid, data):
        """phase40 发送线上单源: Nagle 放行与普通
        send 共用窗口/pacing/段登记/丢包/入队面,
        回实际入线字节; 门评估在 send 面已做。"""
        _tok = self._swap_stash(peer, sid)
        try:
            # phase17 发送窗口: 未确认字节占窗, 对端 recv 即 ACK
            # 释窗; 窗满部分发送, 零窗 eagain (模型不阻塞登记)
            # phase18: 有效窗 = sndbuf<<wscale, 拥塞开启时再与
            # cwnd 取小 (cwnd 缺省 initcwnd=10*mss)
            wnd = s["options"].get("so_sndbuf", 1048576) \
                << s["options"].get("tcp_wscale", 0)
            if s["options"].get("tcp_congestion"):
                mss = s["options"].get("tcp_mss", 1460)
                cwnd = s["options"].get("tcp_cwnd", 10 * mss)
                wnd = min(wnd, cwnd)
            room = wnd - s.get("unacked", 0)
            # phase28 BBR pacing 定时器: 显式开启时发送
            # 受 pacing credit 限 (advance_clock 按
            # pacing_rate 累积, 上限 cwnd), 无 credit
            # eagain 不冒充已发; 缺省关旧语义不变
            _pacing = bool(s["options"].get(
                "tcp_bbr_pacing")) and s["options"].get(
                "tcp_congestion_algo") == "bbr"
            if _pacing:
                room = min(room, int(s.get(
                    "bbr_pacing_credit", 0)))
            if room <= 0 and data:
                raise RootError("eagain", "snd window full")
            take = bytes(data[:max(room, 0)])
            if take:  # phase18 段登记 (seq 供 SACK/累积 ACK)
                seg = {"seq": s.get("snd_nxt", 0),
                       "len": len(take), "sacked": False,
                       "retxed": False, "lost": False,
                       "data": None,
                       # phase38 段发送时刻供 recv ACK
                       # 自动 RTT 样本 (模型时钟秒)
                       "sent_at": self.now}
                # phase42 协商段带 TSval (override 探针面
                # tcp_tsval_next 一次性消费, 供 PAWS 旧段
                # 验证; 未协商段无 TSval)
                seg["tsval"] = None
                if s.get("ts_negotiated"):
                    seg["tsval"] = s["options"].pop(
                        "tcp_tsval_next", None)
                    if seg["tsval"] is None:
                        seg["tsval"] = self._ts_now(s)
                    s["ts_last_sent"] = seg["tsval"]
                    s["ts_segments_sent"] = \
                        s.get("ts_segments_sent", 0) + 1
                s.setdefault("segments", []).append(seg)
                # phase67/68 末段+同刻批登记供
                # FIN+data 出线整批合并面
                self._note_tx(s, seg["seq"], len(take))
                s["snd_nxt"] = s.get("snd_nxt", 0) + len(take)
                # phase19 真丢包: 武装段不入对端队列 (字节留段
                # 内待重传), 后续段入对端乱序缓冲不冒充可读,
                # 每段生成 dupACK, 3 次触发快重传补洞后按序
                # 释放乱序字节, 流序完整不重复。
                # phase20 随机丢包率 (permille, 确定性 LCG 种子
                # 可复现) 与武装丢包同面; 每段抽一次
                rate = s["options"].get("tcp_loss_rate", 0)
                rand_lost = False
                if rate:
                    s["loss_rng"] = (1103515245
                                     * s.get("loss_rng", 1)
                                     + 12345) & 0x7fffffff
                    rand_lost = s["loss_rng"] % 1000 < rate
                if s.get("loss_armed") or rand_lost:
                    s["loss_armed"] = False
                    s["loss_dropped"] = \
                        s.get("loss_dropped", 0) + 1
                    if peer.get("rcv_expected") is None:
                        # phase20 新洞代次; phase21 同时多洞:
                        # 已有更早洞时不重置其 dupACK 代次
                        s["dup_ack_gen"] = 0
                    seg["lost"] = True
                    seg["data"] = take
                    if peer.get("rcv_expected") is None:
                        peer["rcv_expected"] = seg["seq"]
                elif seg.get("tsval") is not None \
                        and not self._ts_age_expire(peer) \
                        and peer.get("ts_recent") is not None \
                        and peer["options"].get(
                            "tcp_paws", 1) \
                        and self._ts_serial_diff(
                            seg["tsval"],
                            peer["ts_recent"]) < 0:
                    # phase42 PAWS: 旧 TSval 段真丢弃不入
                    # 队列/乱序面, 记洞入既有恢复面
                    # (dupACK 快重传/RTO 补洞, 重传带
                    # 当前 TSval); PAWS 关照常投递
                    seg["lost"] = True
                    seg["data"] = take
                    peer["paws_dropped"] = \
                        peer.get("paws_dropped", 0) + 1
                    peer["paws_dropped_bytes"] = \
                        peer.get("paws_dropped_bytes", 0) \
                        + len(take)
                    if peer.get("rcv_expected") is None \
                            or seg["seq"] < \
                            peer["rcv_expected"]:
                        peer["rcv_expected"] = seg["seq"]
                        s["dup_ack_gen"] = 0
                elif peer.get("rcv_expected") is not None \
                        and seg["seq"] > peer["rcv_expected"]:
                    peer.setdefault("rcv_ooo", {})[
                        seg["seq"]] = take
                    s["dup_acks"] = s.get("dup_acks", 0) + 1
                    s["dup_ack_gen"] = \
                        s.get("dup_ack_gen", 0) + 1
                    if s["dup_ack_gen"] == 3:
                        self._fast_retransmit_lost(s, peer)
                else:
                    peer["queue"] += take
                    # phase42 按序段推进 ts_recent (serial
                    # 口径, PAWS 关时旧段不使其回退)
                    if seg.get("tsval") is not None and (
                            peer.get("ts_recent") is None
                            or self._ts_serial_diff(
                                seg["tsval"],
                                peer["ts_recent"]) >= 0):
                        self._ts_set_recent(
                            peer, seg["tsval"])
            if _pacing and take:
                s["bbr_pacing_credit"] = s.get(
                    "bbr_pacing_credit", 0) - len(take)
            s["unacked"] = s.get("unacked", 0) + len(take)
            if take:
                s["last_send_at"] = self.now
            self._wake(s["peer"])     # phase11
            return len(take)
        finally:
            self._unswap_stash(peer, _tok)

    def _mark_fin_closed(self, peer, source=None):
        """phase61 close 无未读 FIN 形单源: 对端已
        close 且 FIN 已达, 本端 CLOSE_WAIT 形 (宿主
        poll 8197), 非 CLOSED/HUP 半形; 本端 wr 先于
        对端 close 为双 FIN TIME_WAIT 序, 后 wr 为
        LAST_ACK 序, 标记区分。phase67 source 在场
        时 peer_fin_seq/data 同源登记 FIN+data 面。"""
        peer["peer_fin"] = True
        peer["peer_fin_closed"] = True
        if source is not None and source.get(
                "fin_seq") is not None:
            peer["peer_fin_seq"] = source["fin_seq"]
            self._stamp_peer_fin(peer, source)
        peer["fin_close_after_wr"] = bool(
            peer["shutdown_wr"])
        # phase62 FIN 携带 ACK: 本端已收数据全确认,
        # 未确认清零 (延迟 ACK 期对端 close 同面),
        # Nagle 小包不因陈旧 unacked 扣留
        peer["unacked"] = 0
        if peer["fin_close_after_wr"] and not (
                peer["options"].get("tcp_fin_seq_ack")
                and peer.get("fin_seq") is not None
                and not peer.get("fin_acked")):
            # phase62 双 FIN 本端主动端入 TIME_WAIT:
            # 表项即刻登记 (宿主 ss TIME-WAIT 条目),
            # 非等 close 才记; 2MSL 本端 MSL。
            # phase65 FIN 未确认时 CLOSING 驻留,
            # ACK fin_seq+1 到达才登记不提前
            self._register_time_wait(
                peer, self._sid_of(peer))

    def _register_time_wait(self, s, sid):
        """phase62 TIME_WAIT 表项单源: 同 sid 只记
        一笔, 到期 now+2MSL (主动端 MSL), 活 socket
        记 tw_expires 供状态到期转 CLOSED。"""
        if s.get("tw_recorded"):
            return False
        _exp = self.now + 2 * self._msl(s)
        self.time_wait.append(
            {"addr": s["addr"], "sid": sid,
             "expires": _exp})
        s["tw_recorded"] = True
        s["tw_expires"] = _exp
        return True

    def _fin_rst(self, s, pending="epipe"):
        """phase61 FIN close 后首发数据触发 RST 形:
        状态 CLOSED/poll 全形 (宿主 8221); pending
        epipe 只 send/SO_ERROR 消费, recv EOF 不消费
        (宿主实测), 故与 pending_error 分开登记;
        shutdown/close 放行扣留面 pending econnreset
        (宿主 104) 走 pending_error 旧消费面。"""
        s["rst_received"] = True
        s["peer_fin"] = False
        s["peer_fin_closed"] = False
        # phase64 孤儿 FIN_WAIT2 期对端数据入线:
        # 孤儿 abort 消亡不入 TIME_WAIT 地址释放
        # (宿主实测首 send 成功后 ss 孤儿条目消失),
        # 计数真面登记本端 tcp_info
        _sid = self._sid_of(s)
        _n0 = len(self.fin_wait2_orphans)
        for t in self.fin_wait2_orphans:
            if t["peer_sid"] == _sid:
                self._preserve_orphan_rx(
                    t, "orphan_abort_rst")
        self.fin_wait2_orphans = [
            t for t in self.fin_wait2_orphans
            if t["peer_sid"] != _sid]
        if len(self.fin_wait2_orphans) != _n0:
            s["fin_wait2_orphan_aborted"] = \
                s.get("fin_wait2_orphan_aborted", 0) \
                + _n0 - len(self.fin_wait2_orphans)
        if pending == "epipe":
            s["fin_rst_pending"] = "epipe"
        elif not s.get("pending_error"):
            s["pending_error"] = pending
        self._wake(self._sid_of(s))

    def _drop_held(self, s, reason):
        """phase56 扣留丢弃记账单源: 对端消失/接收面
        拆除时扣留字节清 pending 入 dropped, 不留
        幽灵 pending 冒充待发。回丢弃字节数。"""
        if not s.get("nagle_buf"):
            return 0
        kind = s.get("held_kind") or "nagle"
        n = len(s["nagle_buf"])
        s["nagle_buf"] = bytearray()
        s["held_kind"] = None
        s["nagle_pending_sends"] = 0
        s["cork_pending_sends"] = 0
        s["cork_due"] = None
        s[kind + "_dropped_bytes"] = s.get(
            kind + "_dropped_bytes", 0) + n
        s[kind + "_last_flush_reason"] = reason
        s[kind + "_last_flush_bytes"] = 0
        return n

    def _flush_held(self, sid, reason, force_cork=False):
        """phase40/41 扣留放行单源: nagle 扣留经
        ack/nodelay/flush/disable 放行; cork 扣留只经
        uncork/timeout/shutdown/close (force_cork)
        放行, ACK/NODELAY 不解 cork。窗口满保留不丢,
        对端消失记 dropped 不编造投递。"""
        s = self.socks.get(sid)
        if s is None or not s.get("nagle_buf"):
            return False
        kind = s.get("held_kind") or "nagle"
        if kind == "cork" and not force_cork:
            return False
        buf = bytes(s["nagle_buf"])
        peer = self.socks.get(s.get("peer"))
        if peer is None and s.get("peer_fin_closed") \
                and not s.get("rst_received"):
            # phase61 FIN close 后扣留放行即首发:
            # 字节入线触发 RST 形 (uncork/timeout
            # pending epipe, shutdown/close 放行
            # pending econnreset, 宿主实测钉版),
            # flush 记账不记 dropped 冒充未发
            s["nagle_buf"] = bytearray()
            s["held_kind"] = None
            s["nagle_pending_sends"] = 0
            s["cork_pending_sends"] = 0
            s["cork_due"] = None
            s[kind + "_flushes"] = s.get(
                kind + "_flushes", 0) + 1
            s[kind + "_last_flush_reason"] = reason
            s[kind + "_last_flush_bytes"] = len(buf)
            self._fin_rst(s, "econnreset" if reason
                          in ("shutdown", "close")
                          else "epipe")
            return True
        # phase58 RST 已接受 (本端或对端) 连接已 reset,
        # 扣留不得经解 cork/超时/shutdown/close 再投递,
        # dropped 记账清 pending 不留幽灵
        if peer is None or peer.get("shutdown_rd") \
                or s.get("rst_received") \
                or peer.get("rst_received"):
            self._drop_held(s, reason)
            return False
        try:
            taken = self._transmit(s, peer, sid, buf)
        except RootError as _e:
            if _e.kind != "eagain":
                raise
            return False
        rest = buf[taken:]
        s["nagle_buf"] = bytearray(rest)
        if not rest:
            s["held_kind"] = None
            s["nagle_pending_sends"] = 0
            s["cork_pending_sends"] = 0
            s["cork_due"] = None
        elif kind == "cork":
            # 窗口满余部续扣, 超时重新计时不悬空
            _to = s["options"].get(
                "tcp_cork_timeout_ms", 200)
            s["cork_due"] = self.now + _to / 1000 \
                if _to else None
        if taken:
            s[kind + "_flushes"] = s.get(
                kind + "_flushes", 0) + 1
            s[kind + "_last_flush_reason"] = reason
            s[kind + "_last_flush_bytes"] = taken
        return taken > 0

    def _flush_nagle(self, sid, reason):
        return self._flush_held(sid, reason)

    def _congestion_loss(self, s, rto=False):
        """phase19 丢包窗响应: reno 减半; cubic beta=0.7
        记 Wmax/epoch 供 ACK 面三次函数增长; RTO cwnd=mss。"""
        if not s["options"].get("tcp_congestion"):
            return
        mss = s["options"].get("tcp_mss", 1460)
        cwnd = s["options"].get("tcp_cwnd", 10 * mss)
        if s["options"].get("tcp_congestion_algo") == "bbr":
            # phase25 BBR 非丢包驱动 (公开语义自有实现):
            # 普通丢包不减窗/ssthresh 不动, RTO 才 cwnd=mss
            if rto:
                s["options"]["tcp_cwnd"] = mss
            return
        if s["options"].get("tcp_congestion_algo") == "cubic":
            if cwnd > mss or not s.get("cubic_wmax"):
                s["cubic_wmax"] = cwnd
                s["cubic_epoch"] = self.now
            ssth = max(int(cwnd * 0.7), mss)
            s["cubic_acked"] = 0  # phase23 friendly 区起算
            s["cubic_acked_segs"] = 0  # phase24 段口径
        else:
            ssth = max(cwnd // 2, mss)
        s["options"]["tcp_ssthresh"] = ssth
        s["options"]["tcp_cwnd"] = mss if rto else ssth

    def _karn_mark_retx(self, s, lo, hi):
        """phase37 Karn 段级对账: 重传区间 [lo,hi)
        登记合并 (相邻/重叠并段), 供 ACK 序号样本
        判新确认区间是否相交; 只登记不拒绝。"""
        if hi <= lo:
            return
        ranges = s.setdefault("karn_retx_ranges", [])
        ranges.append([lo, hi])
        ranges.sort()
        merged = []
        for r in ranges:
            if merged and r[0] <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], r[1])
            else:
                merged.append(list(r))
        s["karn_retx_ranges"] = merged

    def _deliver_lost(self, s, peer):
        """phase19 重传补洞: 丢失段字节入对端队列, 乱序
        缓冲按 seq 连续释放; 无洞回 0 不编造。phase21
        同时多洞: 释放乱序后若下一期望仍是丢失段, 同轮
        继续补 (SACK 形多段恢复), 回补洞段数; 仍有洞时
        dupACK 代次为新最早洞清零重计, 无洞亦清。"""
        exp = peer.get("rcv_expected")
        if exp is None:
            return 0
        delivered = 0
        while True:
            hit = None
            for g in s.get("segments", []):
                if g.get("lost") and g["seq"] == exp:
                    hit = g
                    break
            if hit is None:
                break
            peer["queue"] += hit["data"]
            exp += hit["len"]
            hit["lost"] = False
            hit["data"] = None
            hit["retxed"] = True
            # phase37 快重传/RTO 补洞段登记 Karn 区间
            self._karn_mark_retx(
                s, hit["seq"], hit["seq"] + hit["len"])
            delivered += 1
            ooo = peer.setdefault("rcv_ooo", {})
            while exp in ooo:
                chunk = ooo.pop(exp)
                peer["queue"] += chunk
                exp += len(chunk)
        if not delivered:
            return 0
        # phase42 重传段带当前 TSval, ts_recent 随之推进
        if s.get("ts_negotiated"):
            s["ts_last_sent"] = self._ts_now(s)
            self._ts_set_recent(peer, s["ts_last_sent"])
        peer["rcv_expected"] = None \
            if exp >= s.get("snd_nxt", 0) else exp
        s["dup_ack_gen"] = 0  # 洞已补/新最早洞代次清
        self._wake(s["peer"])
        return delivered

    def _fast_retransmit_lost(self, s, peer):
        n = self._deliver_lost(s, peer)
        if n:  # phase21 多洞同轮补段数计入重传计数
            s["fast_retransmits"] = \
                s.get("fast_retransmits", 0) + n
            s["retransmits"] = s.get("retransmits", 0) + n
            self._congestion_loss(s)

    def inject_loss(self, cred, sid):
        """phase19 丢包注入: 武装下一发送段真丢失 (不入
        对端队列), 供 dupACK/SACK/RTO 三路恢复验证。
        非 tcp/已武装响亮拒, 门只放行。"""
        s = self._sock(sid)
        if s["kind"] != "tcp" or s.get("loss_armed"):
            raise RootError("einval", "inject_loss state")
        proof = self.policy.check_access(
            cred.context, s["label"], s["class"],
            ("setopt",), op="socket_inject_loss")
        s["loss_armed"] = True
        return proof

    def drop_sent(self, cred, sid, seq=None):
        """phase21 已发段追溯丢弃: 把已入对端队列/乱序
        缓冲但未被 recv 确认的段真撤下记丢失 (字节留段
        内待 dupACK/SACK/RTO 补洞), 其后已排队字节按段
        边界移入乱序缓冲不冒充可读。seq 缺省最早未确认
        未丢失段; 已确认 (recv 过)/未知/已丢失/未连接
        响亮拒不编造。门只放行。phase23 对端为监听面
        时作用于该连接逐连接 stash。"""
        s = self._sock(sid)
        if s["kind"] != "tcp" or s["peer"] not in self.socks:
            raise RootError("einval", "drop_sent state")
        peer = self.socks[s["peer"]]
        una = s.get("snd_una", 0)
        cand = [g for g in s.get("segments", [])
                if not g.get("lost")
                and g["seq"] + g["len"] > una]
        if seq is None:
            if not cand:
                raise RootError("einval", "drop_sent none")
            seg = cand[0]
        else:
            # phase22 部分确认段: seq 可为原段首或
            # snd_una (未确认余部起点); phase49 seq
            # 可为 32 位 wire 值, 以 una 为锚归一平坦
            seq = self._seq_wire_to_flat(una, seq)
            hit = [g for g in cand if seq is not None
                   and (g["seq"] == seq
                        or (g["seq"] < seq == una
                            < g["seq"] + g["len"]))]
            if not hit:
                raise RootError("einval",
                                "drop_sent seq %r" % (seq,))
            seg = hit[0]
        proof = self.policy.check_access(
            cred.context, s["label"], s["class"],
            ("setopt",), op="socket_drop_sent")
        _tok = self._swap_stash(peer, sid)
        try:
            ooo = peer.setdefault("rcv_ooo", {})
            acked_prefix = 0
            if seg["seq"] in ooo:
                seg["data"] = ooo.pop(seg["seq"])
            else:
                # phase22 部分确认: 已 recv 前缀不撤, 只撤
                # [snd_una, 段尾) 余部并把段收窄到余部,
                # 补洞 recv 时 snd_una 只推进余部不重复计
                start = max(seg["seq"], una)
                acked_prefix = start - seg["seq"]
                rem = seg["len"] - acked_prefix
                off = start - una
                if rem <= 0 or off + rem > len(peer["queue"]):
                    raise RootError("einval", "drop_sent queued")
                seg["data"] = bytes(peer["queue"][off:off + rem])
                tail = bytes(peer["queue"][off + rem:])
                del peer["queue"][off:]
                seg["seq"] = start
                seg["len"] = rem
                # 尾部按后续段边界入乱序缓冲 (段长逐个切)
                pos = start + rem
                for g in sorted(s.get("segments", []),
                                key=lambda g: g["seq"]):
                    if g["seq"] < pos or not tail:
                        continue
                    if g["seq"] != pos:
                        break
                    chunk, tail = tail[:g["len"]], tail[g["len"]:]
                    if chunk and not g.get("lost"):
                        ooo[g["seq"]] = chunk
                    pos += g["len"]
                if tail:  # 无段登记的尾字节不丢弃, 回队列尾
                    peer["queue"] += tail
            seg["lost"] = True
            seg["retxed"] = False
            s["loss_dropped"] = s.get("loss_dropped", 0) + 1
            if peer.get("rcv_expected") is None or \
                    seg["seq"] < peer["rcv_expected"]:
                peer["rcv_expected"] = seg["seq"]
                s["dup_ack_gen"] = 0
            out = {"seq": seg["seq"], "len": seg["len"]}
            if acked_prefix:
                out["acked_prefix"] = acked_prefix
            return out, proof
        finally:
            self._unswap_stash(peer, _tok)

    def _wake(self, sid):
        """phase11: 数据到达唤醒该 socket 的 poll 等待者。"""
        hit = [w for w in self.waiters if w["sid"] == sid]
        self.waiters = [w for w in self.waiters
                        if w["sid"] != sid]
        for w in hit:
            w["woken"] = True
            self.woken.append((sid, w["deadline"]))

    def _apply_ack(self, ack_sid, nbytes, tsecr=None):
        """phase39 累积 ACK 单源: 即时 ACK (缺省旧语义)
        与延迟 ACK flush 共用 snd_una/unacked/段裁剪/
        自动 RTT 样本/拥塞窗/HyStart train 全面, 不双源。"""
        if nbytes <= 0 or ack_sid not in self.socks:
            return False
        snd = self.socks[ack_sid]
        snd["unacked"] = max(
            0, snd.get("unacked", 0) - nbytes)
        # phase18 累积 ACK 推 snd_una, 清已确认段/SACK,
        # 拥塞窗增长: 慢启动 cwnd+=acked, 拥塞避免
        # cwnd+=mss^2/cwnd (每 ACK 事件, 模型口径)
        _old_una = snd.get("snd_una", 0)
        snd["snd_una"] = _old_una + nbytes
        if tsecr is not None and snd.get("ts_negotiated"):
            # phase42 TSecr 回显样本单源: 不与 phase38
            # 自动样本双计; 序号/Karn 区间仍随确认推进
            self._ts_echo_sample(snd, tsecr)
            _last = snd.get("rtt_last_ack_seq", 0)
            if snd["snd_una"] > _last:
                snd["karn_retx_ranges"] = [
                    [max(a, snd["snd_una"]), b]
                    for a, b in snd.get(
                        "karn_retx_ranges", [])
                    if b > snd["snd_una"]]
                snd["rtt_last_ack_seq"] = snd["snd_una"]
                snd.pop("rto_sample_retransmitted", None)
        else:
            # phase38 累积 ACK 自动 RTT 样本 (须在
            # 段表裁剪前取 sent_at, 估计器开才生成)
            self._rtt_auto_ack(
                snd, _old_una, snd["snd_una"])
        snd["segments"] = [
            g for g in snd.get("segments", [])
            if g["seq"] + g["len"] > snd["snd_una"]]
        snd["sack_blocks"] = [
            b for b in snd.get("sack_blocks", [])
            if b[1] > snd["snd_una"]]
        if snd["options"].get("tcp_congestion"):
            mss = snd["options"].get("tcp_mss", 1460)
            cwnd = snd["options"].get("tcp_cwnd", 10 * mss)
            ssth = snd["options"].get(
                "tcp_ssthresh", 1 << 30)
            if snd["options"].get(
                    "tcp_congestion_algo") == "bbr" \
                    and snd.get("bbr_min_rtt") \
                    and (snd["options"].get("tcp_bbr_bw")
                         or snd["options"].get(
                             "tcp_bbr_delivery_feedback")):
                # phase27 交付率样本先登记: acked/
                # min_rtt (B/s) last/max/累计, 并入
                # 10 轮 max 滤波窗 (轮号标记); 缺省
                # 不回喂 bw (phase26 口径), 显式开
                # tcp_bbr_delivery_feedback 才以窗内
                # 最大交付率作有效 bw
                # phase28 交付率 ACK 时序真测: 间隔
                # 取距上次 ACK (首 ACK 距发送) 的模型
                # 时钟差, >0 按 acked/间隔, 同刻回落
                # min_rtt 口径 (phase26/27 不变)
                _base = snd.get("bbr_last_ack_at")
                if _base is None:
                    _base = snd.get("last_send_at")
                _iv = (self.now - _base) \
                    if _base is not None else 0
                snd["bbr_last_ack_at"] = self.now
                if _iv > 0:
                    snd["bbr_delivery_interval_ms"] = \
                        _iv * 1000
                    rate = int(nbytes / _iv)
                else:
                    snd["bbr_delivery_interval_ms"] = \
                        snd["bbr_min_rtt"]
                    rate = int(nbytes * 1000
                               / snd["bbr_min_rtt"])
                snd["bbr_delivery_rate"] = rate
                snd["bbr_delivery_rate_max"] = max(
                    rate, snd.get(
                        "bbr_delivery_rate_max") or 0)
                snd["bbr_delivered"] = snd.get(
                    "bbr_delivered", 0) + nbytes
                snd.setdefault(
                    "bbr_delivery_samples", []).append(
                    [snd.get("bbr_round") or 0, rate])
                # phase28 ProbeBW 轮次自动推进: 显式
                # 开启时本轮 ACK 累计达 cwnd 即进
                # 下一轮 (packet round 模型), 余数
                # 带入下轮; 缺省关显式轮号不变
                if snd["options"].get(
                        "tcp_bbr_auto_round"):
                    snd["bbr_round_acked"] = snd.get(
                        "bbr_round_acked", 0) + nbytes
                    while cwnd > 0 and snd[
                            "bbr_round_acked"] >= cwnd:
                        snd["bbr_round_acked"] -= cwnd
                        snd["bbr_round"] = (
                            snd.get("bbr_round") or 0) + 1
                # phase25 BBR: BDP=bw*min_rtt, cwnd 目标
                # =2*BDP (cwnd_gain), ACK 面向目标收敛
                # 不超目标, 超目标按 acked 回落不低于目标
                target = self._bbr_target(snd, mss)
                if target is not None and cwnd < target:
                    cwnd = min(target, cwnd + nbytes)
                elif target is not None and cwnd > target:
                    cwnd = max(target, cwnd - nbytes)
            elif cwnd < ssth:
                cwnd += nbytes
            elif snd["options"].get(
                    "tcp_congestion_algo") == "cubic" \
                    and snd.get("cubic_wmax"):
                # phase19 CUBIC (RFC8312 公开语义自有
                # 实现): W(t)=C(t-K)^3+Wmax, C=0.4,
                # beta=0.7, 段口径, 模型时钟 t=now-epoch
                wmax_seg = snd["cubic_wmax"] / mss
                k = (wmax_seg * 0.3 / 0.4) ** (1 / 3)
                t = self.now - (snd.get("cubic_epoch")
                                or self.now)
                target = (0.4 * (t - k) ** 3
                          + wmax_seg) * mss
                # phase23 TCP-friendly 区 (RFC8312 公开
                # 语义自有实现): W_est=beta*Wmax+
                # 3(1-beta)/(1+beta)*acked_since_loss,
                # 与三次函数取大, 不低于 Reno 等价增长
                snd["cubic_acked"] = snd.get(
                    "cubic_acked", 0) + nbytes
                # phase24 friendly 段口径: ACK 段数
                # 按 ceil(acked/mss) 累计真面
                snd["cubic_acked_segs"] = snd.get(
                    "cubic_acked_segs", 0) + (
                    nbytes + mss - 1) // mss
                friendly = 0.7 * snd["cubic_wmax"] \
                    + (3 * 0.3 / 1.7) * snd["cubic_acked"]
                target = max(target, friendly)
                if target > cwnd:
                    cwnd += max(1, int(
                        (target - cwnd) * nbytes
                        / max(cwnd, 1)))
                else:
                    cwnd += max(1, mss * mss
                                // max(cwnd, 1))
            else:
                cwnd += max(1, mss * mss // max(cwnd, 1))
            snd["options"]["tcp_cwnd"] = cwnd
            # phase29 HyStart ACK train (公开语义自有
            # 实现): 显式开启后间隔 <=2ms 的连续 ACK
            # 累计 train 字节/个数, 间隔超限重置;
            # train 达 8*mss 退出慢启动 ssthresh=cwnd;
            # 缺省关旧语义不变
            if snd["options"].get(
                    "tcp_hystart_ack_train") \
                    and snd["options"].get(
                        "tcp_congestion_algo") == "cubic" \
                    and snd["options"].get("tcp_hystart") \
                    and not snd.get("hystart_exited") \
                    and cwnd < snd["options"].get(
                        "tcp_ssthresh", 1 << 30):
                _last = snd.get("hystart_last_ack_at")
                # phase30 train 间隔/阈值可配 (缺省
                # 2ms/8*mss 旧口径不变)
                _gap = snd["options"].get(
                    "tcp_hystart_train_gap_ms", 2) / 1000
                if _last is None or \
                        self.now - _last > _gap:
                    snd["hystart_train_bytes"] = 0
                    snd["hystart_train_acks"] = 0
                snd["hystart_train_bytes"] = snd.get(
                    "hystart_train_bytes", 0) + nbytes
                snd["hystart_train_acks"] = snd.get(
                    "hystart_train_acks", 0) + 1
                snd["hystart_last_ack_at"] = self.now
                if snd["hystart_train_bytes"] >= snd["options"].get(
                        "tcp_hystart_train_mss", 8) * mss:
                    snd["options"]["tcp_ssthresh"] = cwnd
                    snd["hystart_exited"] = True
                    snd["hystart_exit_reason"] = \
                        "ack_train"
        if not snd["unacked"]:
            snd["last_send_at"] = None
        self._wake(ack_sid)
        # phase40 ACK 时钟放行 Nagle 扣留 (含 phase39
        # 延迟 ACK 到期 flush 的累积 ACK: 经典 Nagle/
        # 延迟 ACK 互等在此解开, 不等下一发送)
        self._flush_nagle(ack_sid, "ack")
        return True

    def _flush_pending_ack(self, s, reason):
        """phase39 延迟 ACK flush: pending 合并字节一次
        累积 ACK (ACK 压缩); 对端已消失记 dropped
        不编造确认。timer 计 delayed, 其余 immediate。"""
        nbytes = s.get("ack_pending_bytes", 0)
        if not nbytes:
            return False
        peer = s.get("ack_pending_peer")
        s["ack_pending_bytes"] = 0
        s["ack_pending_recvs"] = 0
        s["ack_pending_due"] = None
        s["ack_pending_peer"] = None
        if reason == "timer":
            s["ack_delayed_flushes"] = \
                s.get("ack_delayed_flushes", 0) + 1
        else:
            s["ack_immediate_flushes"] = \
                s.get("ack_immediate_flushes", 0) + 1
        s["ack_last_flush_reason"] = reason
        s["ack_last_flush_bytes"] = nbytes
        # phase42 延迟 ACK 回显 flush 时刻 ts_recent
        _tsecr = s.get("ts_recent") \
            if s.get("ts_negotiated") else None
        if not self._apply_ack(peer, nbytes, _tsecr):
            s["ack_dropped_bytes"] = \
                s.get("ack_dropped_bytes", 0) + nbytes
        return True

    def recv(self, cred, sid, size=None):
        s = self._sock(sid)
        proof = self.policy.check_access(
            cred.context, s["label"], s["class"],
            ("recv_msg",), op="socket_recv")
        if s.get("listening"):  # phase24 监听面真拒
            # Linux 监听 socket recv 回 ENOTCONN (宿主
            # 实测), 完成连接数据只经 accept 移交,
            # 不再排空最老 stash 冒充已连接面
            raise RootError("enotconn",
                            "listening socket %s" % sid)
        if s["shutdown_rd"]:
            return b"", proof
        q = s["queue"]
        ack_sid = s["peer"]
        if s.get("pending_error") and not q:
            err, s["pending_error"] = s["pending_error"], None
            raise RootError(err, "socket %s" % sid)
        if not q and (s.get("peer_fin")
                      or s.get("peer_closed")):
            return b"", proof  # phase16 FIN 后 EOF (非 eagain)
        if s.get("nonblocking") and not q:
            raise RootError("eagain", "socket %s" % sid)
        if size is None:
            size = len(q)
        data = bytes(q[:size])
        del q[:size]
        if data and ack_sid in self.socks:  # phase17 ACK
            _delay = s["options"].get(
                "tcp_delayed_ack_ms", 0)
            if _delay:
                # phase39 延迟 ACK (接收端显式开启):
                # 首 recv 挂到期, 窗内后续 recv 合并
                # pending 不顺延 (ACK 压缩); pending
                # 达阈值段数即时 flush; 缺省 0 即时旧语义
                if s.get("ack_pending_bytes") and \
                        s.get("ack_pending_peer") != ack_sid:
                    self._flush_pending_ack(s, "peer")
                if not s.get("ack_pending_bytes"):
                    s["ack_pending_due"] = \
                        self.now + _delay / 1000
                    s["ack_pending_peer"] = ack_sid
                    s["ack_pending_recvs"] = 0
                s["ack_pending_bytes"] = s.get(
                    "ack_pending_bytes", 0) + len(data)
                s["ack_pending_recvs"] = s.get(
                    "ack_pending_recvs", 0) + 1
                if s["ack_pending_recvs"] > 1:
                    s["ack_coalesced_recvs"] = s.get(
                        "ack_coalesced_recvs", 0) + 1
                _thresh = s["options"].get(
                    "tcp_delayed_ack_mss", 2) * \
                    s["options"].get("tcp_mss", 1460)
                if s["ack_pending_bytes"] >= _thresh:
                    self._flush_pending_ack(
                        s, "threshold")
            else:
                # phase42 即时 ACK 回显 ts_recent (TSecr)
                self._apply_ack(
                    ack_sid, len(data),
                    s.get("ts_recent")
                    if s.get("ts_negotiated") else None)
        return data, proof

    # ---- phase8: peer 标签/身份 + sockopt + shutdown
    def getpeercon(self, cred, sid):
        """对端标签请求 (getpeercon 形): 未连接响亮拒;
        门评估只放行, 回对端真标签。"""
        s = self._sock(sid)
        if s["peer"] is None:
            raise RootError("enotconn", "socket %s" % sid)
        peer = self._sock(s["peer"])
        proof = self.policy.check_access(
            cred.context, peer["label"], s["class"],
            ("getopt",), op="socket_getpeercon")
        return peer["label"], proof

    def peercred(self, cred, sid):
        """SO_PEERCRED 形: 对端 uid/gid/context 真身份,
        不伪造 root; 未连接响亮拒。"""
        s = self._sock(sid)
        if s["peer"] is None:
            raise RootError("enotconn", "socket %s" % sid)
        owner = self._sock(s["peer"])["owner"]
        proof = self.policy.check_access(
            cred.context, self._sock(s["peer"])["label"],
            s["class"], ("getopt",), op="socket_peercred")
        return {"uid": owner.euid, "gid": owner.egid,
                "context": owner.context}, proof

    def setsockopt(self, cred, sid, name, value):
        s = self._sock(sid)
        if not name or name == "so_error":  # phase15 只读
            raise RootError("einval", "sockopt name")
        if name == "so_sndbuf" and (  # phase17 窗口校验
                not isinstance(value, int) or value <= 0):
            raise RootError("einval", "so_sndbuf")
        # phase18 TCP 选项校验: wscale 0..14 (RFC7323),
        # mss/cwnd/ssthresh 正整数, congestion 0/1
        if name == "tcp_wscale" and (
                not isinstance(value, int)
                or not 0 <= value <= 14):
            raise RootError("einval", "tcp_wscale")
        if name in ("tcp_mss", "tcp_cwnd",
                    "tcp_ssthresh") and (
                not isinstance(value, int) or value <= 0):
            raise RootError("einval", name)
        if name == "tcp_congestion" and value not in (0, 1):
            raise RootError("einval", "tcp_congestion")
        # phase19: 拥塞算法/SYN cookie/backlog 校验
        if name == "tcp_congestion_algo" and value not in (
                "reno", "cubic", "bbr"):
            raise RootError("einval", "tcp_congestion_algo")
        if name == "tcp_syncookies" and value not in (0, 1):
            raise RootError("einval", "tcp_syncookies")
        if name == "tcp_backlog" and (
                not isinstance(value, int) or value < 0):
            raise RootError("einval", "tcp_backlog")
        # phase20 随机丢包率 permille/种子校验
        if name == "tcp_loss_rate" and (
                not isinstance(value, int)
                or not 0 <= value <= 1000):
            raise RootError("einval", "tcp_loss_rate")
        if name == "tcp_loss_seed" and (
                not isinstance(value, int) or value < 0):
            raise RootError("einval", "tcp_loss_seed")
        # phase22 HyStart 开关/RTT 样本 (ms) 校验
        if name == "tcp_hystart" and value not in (0, 1):
            raise RootError("einval", "tcp_hystart")
        if name == "tcp_rtt_ms" and (
                not isinstance(value, (int, float))
                or isinstance(value, bool) or value <= 0):
            raise RootError("einval", "tcp_rtt_ms")
        # phase24 HyStart 轮次窗: 轮号非负单调
        if name == "tcp_hystart_round" and (
                not isinstance(value, int)
                or isinstance(value, bool) or value < 0
                or (s.get("hystart_round") is not None
                    and value < s["hystart_round"])):
            raise RootError("einval", "tcp_hystart_round")
        # phase25 BBR 带宽样本 (B/s) / 完成队列 RST 面
        if name == "tcp_bbr_bw" and (
                not isinstance(value, int)
                or isinstance(value, bool) or value <= 0):
            raise RootError("einval", "tcp_bbr_bw")
        if name == "tcp_completed_rst" and value not in (0, 1):
            raise RootError("einval", "tcp_completed_rst")
        # phase26 BBR 轮次/ProbeRTT, cookie 密钥轮换,
        # backlog 完成队列上限显式面校验
        if name == "tcp_bbr_round" and (
                not isinstance(value, int)
                or isinstance(value, bool) or value < 0
                or (s.get("bbr_round") is not None
                    and value < s["bbr_round"])):
            raise RootError("einval", "tcp_bbr_round")
        if name == "tcp_bbr_probe_rtt" and (
                value not in (0, 1)
                or (value == 1 and s["options"].get(
                    "tcp_congestion_algo") != "bbr")):
            raise RootError("einval", "tcp_bbr_probe_rtt")
        if name == "tcp_syn_cookie_key_epoch" and (
                not isinstance(value, int)
                or isinstance(value, bool) or value < 0
                or value < s["options"].get(
                    "tcp_syn_cookie_key_epoch", 0)):
            raise RootError(
                "einval", "tcp_syn_cookie_key_epoch")
        if name == "tcp_backlog_completed" and \
                value not in (0, 1):
            raise RootError(
                "einval", "tcp_backlog_completed")
        # phase27 交付率回喂开关 / cwnd 段口径写面
        if name == "tcp_bbr_delivery_feedback" and \
                value not in (0, 1):
            raise RootError(
                "einval", "tcp_bbr_delivery_feedback")
        # phase28 pacing 定时器/轮次自动推进开关
        if name in ("tcp_bbr_pacing",
                    "tcp_bbr_auto_round") and (
                value not in (0, 1)
                or (value == 1 and s["options"].get(
                    "tcp_congestion_algo") != "bbr")):
            raise RootError("einval", name)
        # phase29 HyStart ACK train / BBR 闭环单开关
        if name == "tcp_hystart_ack_train" and (
                value not in (0, 1)
                or (value == 1 and (
                    s["options"].get(
                        "tcp_congestion_algo") != "cubic"
                    or not s["options"].get(
                        "tcp_hystart")))):
            raise RootError(
                "einval", "tcp_hystart_ack_train")
        if name == "tcp_bbr_closed_loop" and (
                value not in (0, 1)
                or (value == 1 and s["options"].get(
                    "tcp_congestion_algo") != "bbr")):
            raise RootError(
                "einval", "tcp_bbr_closed_loop")
        # phase30 train 参数/回喂窗可配校验
        if name == "tcp_hystart_train_gap_ms" and (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or not 0 < value <= 1000):
            raise RootError(
                "einval", "tcp_hystart_train_gap_ms")
        if name == "tcp_hystart_train_mss" and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not 1 <= value <= 64):
            raise RootError(
                "einval", "tcp_hystart_train_mss")
        if name == "tcp_bbr_feedback_window" and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not 1 <= value <= 100):
            raise RootError(
                "einval", "tcp_bbr_feedback_window")
        # phase31 ProbeRTT 过期/cookie 窗可配校验
        if name == "tcp_bbr_probe_rtt_ms" and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not 100 <= value <= 60000):
            raise RootError(
                "einval", "tcp_bbr_probe_rtt_ms")
        if name == "tcp_syn_cookie_window_s" and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not 1 <= value <= 3600):
            raise RootError(
                "einval", "tcp_syn_cookie_window_s")
        # phase32 ProbeRTT cwnd 倍数/HyStart 延迟样本数/
        # cookie 宽限窗数可配校验 (缺省旧口径)
        if name == "tcp_bbr_probe_rtt_cwnd_mss" and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not 1 <= value <= 64):
            raise RootError(
                "einval", "tcp_bbr_probe_rtt_cwnd_mss")
        if name == "tcp_hystart_delay_samples" and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not 1 <= value <= 64):
            raise RootError(
                "einval", "tcp_hystart_delay_samples")
        if name == "tcp_syn_cookie_grace_windows" and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not 0 <= value <= 8):
            raise RootError(
                "einval", "tcp_syn_cookie_grace_windows")
        # phase33 RTO/MSL/SYN 重试上限可配校验
        # (缺省 1s/30s/3 旧口径)
        if name == "tcp_rto_s" and (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or not 0 < value <= 60):
            raise RootError("einval", "tcp_rto_s")
        if name == "tcp_msl_s" and (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or not 0 < value <= 300):
            raise RootError("einval", "tcp_msl_s")
        if name == "tcp_syn_retries_max" and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not 0 <= value <= 10):
            raise RootError(
                "einval", "tcp_syn_retries_max")
        # phase63 孤儿 FIN_WAIT2 超时可配 (缺省 60s
        # 宿主 tcp_fin_timeout sysctl 形, 非孤儿不作用)
        if name == "tcp_fin_timeout_s" and (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or not 0 < value <= 3600):
            raise RootError("einval", "tcp_fin_timeout_s")
        # phase65 FIN seq/ack 面显式开启 (缺省 0 旧
        # 同步语义不变): 开启后 FIN 占 snd_nxt 序号,
        # 须 ACK fin_seq+1 才确认, FIN_WAIT1/
        # CLOSING/LAST_ACK 驻留区分
        if name == "tcp_fin_seq_ack" and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or value not in (0, 1)):
            raise RootError("einval", "tcp_fin_seq_ack")
        # phase66 FIN 重传退避显式开启 (缺省 0 逐
        # RTO 旧口径) / 重传上限 tcp_retries2 形
        # (缺省 15, 0 首截止即 abort) / FIN 延迟
        # 投递 (真同时关双 FIN 在途交叉)
        if name in ("tcp_fin_retx_backoff",
                    "tcp_fin_defer_delivery") and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or value not in (0, 1)):
            raise RootError("einval", name)
        if name == "tcp_fin_retries_max" and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not 0 <= value <= 30):
            raise RootError(
                "einval", "tcp_fin_retries_max")
        # phase34 RTO 地板/上限/估计器/Karn 可配校验
        # (缺省 0/0/关/Karn 开, 旧口径不变)
        if name == "tcp_rto_min_s" and (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or not 0 <= value <= 60):
            raise RootError("einval", "tcp_rto_min_s")
        if name == "tcp_rto_max_s" and (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or not 0 <= value <= 3600):
            raise RootError("einval", "tcp_rto_max_s")
        if name in ("tcp_rto_estimator", "tcp_rto_karn") \
                and (not isinstance(value, int)
                     or isinstance(value, bool)
                     or value not in (0, 1)):
            raise RootError("einval", name)
        # phase35 估计器粒度/样本老化可配校验
        # (缺省 0/0 不生效, 旧口径不变)
        if name == "tcp_rto_granularity_ms" and (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or not 0 <= value <= 10000):
            raise RootError(
                "einval", "tcp_rto_granularity_ms")
        if name == "tcp_rto_estimator_idle_s" and (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or not 0 <= value <= 3600):
            raise RootError(
                "einval", "tcp_rto_estimator_idle_s")
        # phase36 估计器半衰期渐进衰减可配校验
        # (缺省 0 关, 旧口径不变)
        if name == "tcp_rto_estimator_half_life_s" and (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or not 0 <= value <= 3600):
            raise RootError(
                "einval",
                "tcp_rto_estimator_half_life_s")
        # phase37 Karn ACK 序号样本声明校验: 累积
        # ACK 端点须推进且不越 snd_nxt, 坏值响亮拒
        if name == "tcp_rtt_ack_seq" and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or value <= s.get("rtt_last_ack_seq", 0)
                or value > s.get("snd_nxt", 0)):
            raise RootError("einval", "tcp_rtt_ack_seq")
        # phase39 延迟 ACK 可配校验 (接收端, 缺省
        # 0 关/阈值 2 段旧语义): 延迟 0..1000ms,
        # 阈值 1..64 段, flush 0/1
        if name == "tcp_delayed_ack_ms" and (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or not 0 <= value <= 1000):
            raise RootError(
                "einval", "tcp_delayed_ack_ms")
        if name == "tcp_delayed_ack_mss" and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not 1 <= value <= 64):
            raise RootError(
                "einval", "tcp_delayed_ack_mss")
        if name == "tcp_ack_flush" and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or value not in (0, 1)):
            raise RootError("einval", "tcp_ack_flush")
        # phase40 Nagle/NODELAY/flush 校验 (发送端,
        # 缺省 0/0 旧语义; 真内核 Nagle 缺省开为
        # 模型登记差异, 显式开启才扣留小包)
        if name in ("tcp_nagle", "tcp_nodelay",
                    "tcp_nagle_flush") and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or value not in (0, 1)):
            raise RootError("einval", name)
        # phase41 TCP_CORK/超时校验 (缺省 0/200ms;
        # 超时 0 关定时器为模型口径)
        if name == "tcp_cork" and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or value not in (0, 1)):
            raise RootError("einval", "tcp_cork")
        if name == "tcp_cork_timeout_ms" and (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or not 0 <= value <= 10000):
            raise RootError(
                "einval", "tcp_cork_timeout_ms")
        # phase42 TSopt 校验 (双端显式开启才协商,
        # 缺省关/1000Hz/offset0/PAWS 开; 真内核时间戳
        # 缺省开为模型登记差异): 协商面/时钟/offset
        # 只许连接建立前改, 已连接/握手期响亮拒;
        # PAWS 可随时开关; tsval_next 探针面只许
        # 已协商连接一次性声明下一段 TSval
        if name in ("tcp_timestamps", "tcp_paws") and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or value not in (0, 1)):
            raise RootError("einval", name)
        if name == "tcp_ts_clock_hz" and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not 1 <= value <= 100000):
            raise RootError("einval", "tcp_ts_clock_hz")
        if name in ("tcp_ts_offset", "tcp_tsval_next") \
                and (not isinstance(value, int)
                     or isinstance(value, bool)
                     or not 0 <= value < (1 << 32)):
            raise RootError("einval", name)
        if name in ("tcp_timestamps", "tcp_ts_clock_hz",
                    "tcp_ts_offset") and (
                s.get("peer") is not None
                or s.get("handshake")
                or s.get("ts_negotiated")
                or s.get("accept_queue")
                or s.get("completed_queue")):
            raise RootError("einval", name + " connected")
        if name == "tcp_tsval_next" \
                and not s.get("ts_negotiated"):
            raise RootError(
                "einval", "tcp_tsval_next unnegotiated")
        # phase43 PAWS 老化/挑战 ACK 限速校验
        # (缺省 24 日/100 次每秒; 老化 0 关)
        if name == "tcp_paws_aging_s" and (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or not 0 <= value <= 2592000):
            raise RootError("einval", "tcp_paws_aging_s")
        if name == "tcp_challenge_ack_limit" and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not 0 <= value <= 100000):
            raise RootError(
                "einval", "tcp_challenge_ack_limit")
        # phase47 per-socket 挑战随机种子 (0 关,
        # 1..2^32-1 开逐 socket 随机有效上限)
        if name == "tcp_challenge_ack_random_seed" and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not 0 <= value < (1 << 32)):
            raise RootError(
                "einval", "tcp_challenge_ack_random_seed")
        # phase48 ISN 探针面 (非真 sockopt): 连接建立
        # 前声明初始 seq 供回绕验证, 已连接/握手期/
        # 已有队列响亮拒; 连接前可改末值胜
        if name == "tcp_initial_seq" and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not 0 <= value < (1 << 32)
                or s["options"].get("tcp_isn_secret")
                or s.get("peer") is not None
                or s.get("handshake")
                or s.get("accept_queue")
                or s.get("completed_queue")
                or s.get("unacked")
                or s.get("segments")):
            raise RootError("einval", "tcp_initial_seq")
        # phase50 ISN 生成种子 (显式开启, 0 关缺省旧
        # 语义): 连接前声明, 与显式 tcp_initial_seq
        # 互斥; 已连接/握手期/已有队列响亮拒不改状态。
        # phase51 监听面轮换例外: pending/完成队列期
        # 可轮换供新连接, 已生成 pending 保留旧种子
        # /代次 (accept 承接生成时面, 不被轮换改写)
        if name == "tcp_isn_secret" and (
                not isinstance(value, int)
                or isinstance(value, bool)
                or not 0 <= value < (1 << 32)
                or (value and "tcp_initial_seq"
                    in s["options"])
                or (not s.get("listening") and (
                    s.get("peer") is not None
                    or s.get("handshake")
                    or s.get("accept_queue")
                    or s.get("completed_queue")
                    or s.get("unacked")
                    or s.get("segments")))):
            raise RootError("einval", "tcp_isn_secret")
        if name in ("tcp_rto_min_s", "tcp_rto_max_s"):
            _lo = value if name == "tcp_rto_min_s" else \
                s["options"].get("tcp_rto_min_s", 0)
            _hi = value if name == "tcp_rto_max_s" else \
                s["options"].get("tcp_rto_max_s", 0)
            if _lo and _hi and _lo > _hi:
                raise RootError("einval", "tcp_rto_min_max")
        if name == "tcp_cwnd_segs" and (
                not isinstance(value, int)
                or isinstance(value, bool) or value <= 0):
            raise RootError("einval", "tcp_cwnd_segs")
        # phase23 完成队列独立上限 (缺省不限)
        if name == "tcp_completed_max" and (
                not isinstance(value, int)
                or isinstance(value, bool) or value < 0):
            raise RootError("einval", "tcp_completed_max")
        proof = self.policy.check_access(
            cred.context, s["label"], s["class"],
            ("setopt",), op="socket_setsockopt")
        _isn_old = s["options"].get("tcp_isn_secret", 0)
        s["options"][name] = value
        if name == "tcp_isn_secret" and value != _isn_old:
            # phase51 种子代次: 真变化才推进 (同值
            # 重设不推进), 真面只报代次不外露种子值
            s["isn_secret_epoch"] = \
                s.get("isn_secret_epoch", 0) + 1
        if name == "tcp_initial_seq":
            # phase48 ISN 探针: snd_una/snd_nxt 平坦面
            # 同步置 ISN, 其后发送平坦单调跨 2^32,
            # 32 位面取 mod (tcp_info/inject serial)
            s["snd_una"] = value
            s["snd_nxt"] = value
        if name == "tcp_cwnd_segs":
            # phase27 段口径写面: 按当前 mss 换算字节
            # cwnd 单源, 其后改 mss 不回溯改字节窗
            s["options"]["tcp_cwnd"] = value * \
                s["options"].get("tcp_mss", 1460)
        if name == "tcp_loss_seed":  # phase20 种子重置 LCG
            s["loss_rng"] = value or 1
        if name == "tcp_hystart_round" and \
                value != s.get("hystart_round"):
            # phase24 新轮: 上轮最小 RTT 成延迟基线,
            # 本轮最小/连续延迟计数清零重计
            s["hystart_prev_round_min"] = \
                s.get("hystart_round_min")
            s["hystart_round_min"] = None
            s["hystart_delay_count"] = 0
            s["hystart_round"] = value
        if name == "tcp_bbr_round":
            s["bbr_round"] = value  # phase26 ProbeBW 轮次
        if name == "tcp_bbr_auto_round" and value:
            if s.get("bbr_round") is None:
                s["bbr_round"] = 0
            s["bbr_round_acked"] = 0
        if name == "tcp_bbr_closed_loop":
            # phase29 闭环单开关: pacing+自动轮次+交付率
            # 回喂同开同关; 其后单项开关仍可改, 闭环真面
            # 随三项实际状态走 (见下)
            for _k in ("tcp_bbr_pacing",
                       "tcp_bbr_auto_round",
                       "tcp_bbr_delivery_feedback"):
                s["options"][_k] = value
            if value:
                if s.get("bbr_round") is None:
                    s["bbr_round"] = 0
                s["bbr_round_acked"] = 0
        if name in ("tcp_bbr_pacing", "tcp_bbr_auto_round",
                    "tcp_bbr_delivery_feedback"):
            s["options"]["tcp_bbr_closed_loop"] = int(all(
                s["options"].get(_k) for _k in (
                    "tcp_bbr_pacing", "tcp_bbr_auto_round",
                    "tcp_bbr_delivery_feedback")))
        if name == "tcp_hystart_ack_train" and value:
            s["hystart_train_bytes"] = 0
            s["hystart_train_acks"] = 0
            s["hystart_last_ack_at"] = None
        if name == "tcp_bbr_probe_rtt":
            # phase26 ProbeRTT: cwnd 压到倍数*mss
            # (phase32 倍数可配, 缺省 4 旧口径), 下一
            # RTT 样本重置 min_rtt 并退出探针
            s["bbr_probe_rtt"] = bool(value)
            if value:
                _mss = s["options"].get("tcp_mss", 1460)
                _cw = s["options"].get("tcp_cwnd", 10 * _mss)
                s["options"]["tcp_cwnd"] = min(
                    _cw, s["options"].get(
                        "tcp_bbr_probe_rtt_cwnd_mss", 4)
                    * _mss)
        if name == "tcp_rtt_ack_seq":
            # phase37 声明下一样本的累积 ACK 端点,
            # 由紧随的 tcp_rtt_ms 样本消费
            s["rtt_ack_seq_pending"] = value
        if name == "tcp_rtt_ms":
            # phase34 Jacobson 估计器 (显式开启才生效):
            # Karn 开时重传段样本不入估计 (歧义样本),
            # 计数真面; 样本仍供 HyStart/BBR 旧面
            _retx = s.pop("rto_sample_retransmitted", False)
            _ack_seq = s.pop("rtt_ack_seq_pending", None)
            if _ack_seq is not None:
                # phase37 段级对账: 新确认区间
                # [rtt_last_ack_seq, ack_seq) 与任一
                # 重传区间相交才算歧义样本; 干净段
                # 样本不因他段重传被误忽略, 重传段
                # 样本不因前一样本消费标记被误放行。
                # 区间随确认推进裁剪, 部分确认余部
                # 仍污。声明面 supersede 旧布尔标记。
                _last = s.get("rtt_last_ack_seq", 0)
                _retx = any(
                    lo < _ack_seq and _last < hi
                    for lo, hi in s.get(
                        "karn_retx_ranges", []))
                s["karn_retx_ranges"] = [
                    [max(lo, _ack_seq), hi]
                    for lo, hi in s.get(
                        "karn_retx_ranges", [])
                    if hi > _ack_seq]
                s["rtt_last_ack_seq"] = _ack_seq
            self._rtt_sample(s, value, _retx)
        if name == "tcp_ack_flush" and value == 1:
            # phase39 显式 flush pending 延迟 ACK
            self._flush_pending_ack(s, "flush")
        if name == "tcp_delayed_ack_ms" and value == 0:
            # phase39 关延迟先 flush 已挂 pending,
            # 不让已 recv 字节的 ACK 悬空
            self._flush_pending_ack(s, "disable")
        if name == "tcp_nagle_flush" and value == 1:
            self._flush_nagle(sid, "flush")
        if name == "tcp_nagle" and value == 0:
            # phase40 关 Nagle 先放行已扣留小包
            self._flush_nagle(sid, "disable")
        if name == "tcp_nodelay" and value == 1:
            # phase40 NODELAY 开启即放行 Nagle 扣留
            # (phase41 不解 cork)
            self._flush_nagle(sid, "nodelay")
        if name == "tcp_cork" and value == 0:
            # phase41 解 cork 整包放行 cork 扣留
            # (Nagle 扣留不受影响)
            if s.get("held_kind") == "cork":
                self._flush_held(sid, "uncork",
                                 force_cork=True)
        if name == "tcp_cork_timeout_ms":
            # phase41 已挂到期不顺延; 关超时取消,
            # 由关转开按首扣留时刻补挂
            if not value:
                s["cork_due"] = None
            elif s.get("held_kind") == "cork" \
                    and s.get("nagle_buf") \
                    and s.get("cork_due") is None:
                s["cork_due"] = s.get(
                    "cork_held_since", self.now) \
                    + value / 1000
        # phase67 RTO 配置/上限/退避开关变化同联动
        # 在途 FIN 截止 (无在途 FIN 无-op)
        if name in ("tcp_rto_s", "tcp_rto_min_s",
                    "tcp_rto_max_s",
                    "tcp_fin_retx_backoff",
                    # phase77 估计器开关/老化窗/
                    # 半衰期/粒度同联动 (旧面关
                    # 估计器间隔停估计值陈旧)
                    "tcp_rto_estimator",
                    "tcp_rto_estimator_idle_s",
                    "tcp_rto_estimator_half_life_s",
                    "tcp_rto_granularity_ms"):
            self._fin_reschedule(
                s, "config_" + name)
        return proof

    _BBR_PACING_GAINS = (1.25, 0.75, 1.0, 1.0,
                         1.0, 1.0, 1.0, 1.0)

    def _rtt_sample(self, s, value, retx,
                    origin="manual"):
        """phase38 RTT 样本单源: 手工 tcp_rtt_ms 与
        recv/SYN ACK 自动样本同入 Jacobson 估计器
        (显式开启才生效, Karn 开时重传歧义样本
        忽略计数) + HyStart/BBR 旧面。"""
        if s["options"].get("tcp_rto_estimator"):
            # phase78 估计对 (srtt, rttvar) 同捕:
            # 同值样本只改 rttvar 亦是估计真变化
            _est78 = (s.get("srtt_ms"),
                      s.get("rttvar_ms"))
            # phase35 样本老化: 空闲过期先清旧估计,
            # 本样本按首样本重建 (Karn 忽略则不重建)
            self._estimator_expire(s)
            if retx and s["options"].get(
                    "tcp_rto_karn", 1):
                s["karn_ignored"] = \
                    s.get("karn_ignored", 0) + 1
            elif s.get("srtt_ms") is None:
                s["srtt_ms"] = float(value)
                s["rttvar_ms"] = float(value) / 2
            else:
                # phase36 新样本入估计前先把半衰期
                # 衰减物化到存量估计, 陈旧估计不以
                # 全权重与新样本混合 (缺省关原值)
                _es, _ev, _ew = \
                    self._estimator_effective(s)
                if _es is not None:
                    s["srtt_ms"] = _es
                    s["rttvar_ms"] = _ev
                _err = abs(s["srtt_ms"] - value)
                s["rttvar_ms"] = \
                    0.75 * s["rttvar_ms"] + 0.25 * _err
                s["srtt_ms"] = \
                    0.875 * s["srtt_ms"] + 0.125 * value
            if not (retx and s["options"].get(
                    "tcp_rto_karn", 1)):
                s["srtt_at"] = self.now
            # phase67 估计真变化才重算在途 FIN 截止
            # (Karn 忽略样本估计不变不重算不计数);
            # phase78 判据扩至估计对: 同值样本
            # srtt 不变而 rttvar 收敛, RTO 已变,
            # 旧面只看 srtt 漏重算间隔停陈旧值
            if (s.get("srtt_ms"),
                    s.get("rttvar_ms")) != _est78:
                self._fin_reschedule(
                    s, "sample_" + origin)
        self._hystart_sample(s, value)
        if s["options"].get(
                "tcp_congestion_algo") == "bbr" and (
                s.get("bbr_probe_rtt")
                or s.get("bbr_min_rtt") is None
                or value < s["bbr_min_rtt"]):
            s["bbr_min_rtt"] = value  # phase25/26
            # phase27 min_rtt 采样时刻 (模型时钟秒),
            # 10s 未刷新由 advance_clock 自动探针
            s["bbr_min_rtt_at"] = self.now
            s["bbr_probe_rtt"] = False

    def _rtt_auto_ack(self, s, old_una, new_una):
        """phase38 recv 累积 ACK 自动 RTT 样本:
        估计器显式开启才生成 (缺省旧语义不变);
        新确认区间 [max(old_una,rtt_last_ack_seq),
        new_una) 以最早重叠段 sent_at 计样本,
        与重传区间相交 Karn 忽略; 手工已覆盖
        区间不重复, 同刻零样本不编造但序号推进,
        区间随确认裁剪。"""
        if not s["options"].get("tcp_rto_estimator"):
            return
        last = s.get("rtt_last_ack_seq", 0)
        lo = max(old_una, last)
        if new_una <= lo:
            return
        ranges = s.get("karn_retx_ranges", [])
        retx = any(a < new_una and lo < b
                   for a, b in ranges)
        s["karn_retx_ranges"] = [
            [max(a, new_una), b] for a, b in ranges
            if b > new_una]
        s["rtt_last_ack_seq"] = new_una
        sent = [g["sent_at"] for g in
                s.get("segments", [])
                if g.get("sent_at") is not None
                and g["seq"] < new_una
                and lo < g["seq"] + g["len"]]
        if not sent:
            return
        ms = (self.now - min(sent)) * 1000
        if ms <= 0:
            return
        s["rtt_auto_samples"] = \
            s.get("rtt_auto_samples", 0) + 1
        s["rtt_auto_last_ms"] = ms
        s["rtt_auto_last_ack_seq"] = new_una
        # 自动样本已段级对账, 旧布尔标记不重复消费
        s.pop("rto_sample_retransmitted", None)
        self._rtt_sample(s, ms, retx, "auto")

    def _rtt_auto_syn(self, s):
        """phase38 SYN ACK 自动 RTT 样本: 估计器
        开启才生成, 样本=now-syn_sent_at; SYN
        重传过则歧义 Karn 忽略 (不冒充干净样本),
        同刻零样本不编造。"""
        if not s["options"].get("tcp_rto_estimator"):
            return
        if s.get("syn_sent_at") is None:
            return
        ms = (self.now - s["syn_sent_at"]) * 1000
        if ms <= 0:
            return
        s["rtt_auto_samples"] = \
            s.get("rtt_auto_samples", 0) + 1
        s["rtt_auto_last_ms"] = ms
        s.pop("rto_sample_retransmitted", None)
        self._rtt_sample(
            s, ms, bool(s.get("syn_retries", 0)),
            "auto")

    def _estimator_expire(self, s):
        """phase35 估计器样本老化: tcp_rto_estimator_
        idle_s 显式设置且距上一样本超空闲窗, 清
        srtt/rttvar 并计数; 缺省 0 永不过期旧口径。
        _rto/tcp_rtt_ms 双面同源调用。"""
        _idle = s["options"].get(
            "tcp_rto_estimator_idle_s", 0)
        if (_idle and s.get("srtt_ms") is not None
                and s.get("srtt_at") is not None
                and self.now - s["srtt_at"] > _idle):
            s["srtt_ms"] = None
            s["rttvar_ms"] = None
            s["srtt_at"] = None
            s["estimator_expired"] = \
                s.get("estimator_expired", 0) + 1
            return True
        return False

    def _estimator_effective(self, s):
        """phase36 半衰期渐进衰减有效估计: 半衰期
        tcp_rto_estimator_half_life_s 显式设置时,
        样本权重 w=0.5^(age/H), srtt/rttvar 向
        配置 RTO 先验 (srtt=配置/3, var=配置/6,
        与首样本 rto=3*srtt 同形, 衰减到底回配置
        RTO) 渐进回归; 缺省 0 关 w=1 原值旧口径。
        估计器关/无样本回 (None, None, None)。
        调用前须先 _estimator_expire (空闲整清优先)。"""
        if not s["options"].get("tcp_rto_estimator") \
                or s.get("srtt_ms") is None:
            return None, None, None
        _hl = s["options"].get(
            "tcp_rto_estimator_half_life_s", 0)
        if not _hl or s.get("srtt_at") is None:
            return s["srtt_ms"], s["rttvar_ms"], 1.0
        _age = max(0.0, self.now - s["srtt_at"])
        _w = 0.5 ** (_age / _hl)
        _prior_ms = s["options"].get(
            "tcp_rto_s", self.RTO) * 1000
        return (_w * s["srtt_ms"]
                + (1 - _w) * _prior_ms / 3,
                _w * s["rttvar_ms"]
                + (1 - _w) * _prior_ms / 6,
                _w)

    def _rto(self, s):
        """phase33/34 per-socket RTO 单源 (缺省 1s 旧
        口径): 估计器开启且有样本时 Jacobson
        srtt+4*rttvar 为基, 再夹地板/上限 (缺省
        0=不夹); SYN 首发/退避与数据重传同源。"""
        base = s["options"].get("tcp_rto_s", self.RTO)
        self._estimator_expire(s)
        _srtt, _var, _w = self._estimator_effective(s)
        if _srtt is not None:
            # phase35 粒度下限 G: srtt+max(G,4*rttvar),
            # 缺省 G=0 旧口径逐字不变; phase36 取
            # 半衰期衰减后有效估计 (缺省关即原值)
            base = (_srtt + max(
                s["options"].get(
                    "tcp_rto_granularity_ms", 0),
                4 * _var)) / 1000
        eff = max(base, s["options"].get(
            "tcp_rto_min_s", 0))
        _cap = s["options"].get("tcp_rto_max_s", 0)
        if _cap:
            eff = min(eff, _cap)
        return eff

    def _syn_interval(self, s, exp):
        """phase34 SYN 退避间隔: RTO*2^exp, 上限
        tcp_rto_max_s 夹 (缺省 0 不夹旧口径)。"""
        iv = self._rto(s) * (1 << exp)
        _cap = s["options"].get("tcp_rto_max_s", 0)
        return min(iv, _cap) if _cap else iv

    def _msl(self, s):
        """phase33 per-socket MSL 单源 (缺省 30s 旧口径):
        TIME_WAIT 保留 2MSL 按主动关闭方取值。"""
        return s["options"].get("tcp_msl_s", self.MSL)

    def _fin_timeout(self, s):
        """phase63 孤儿 FIN_WAIT2 超时单源 (缺省 60s
        宿主 tcp_fin_timeout 形): 只作用 close 后
        孤儿, 活 socket FIN_WAIT2 不超时。"""
        return s["options"].get("tcp_fin_timeout_s", 60)

    def _fin_seq_ack_on(self, s):
        return bool(s["options"].get("tcp_fin_seq_ack"))

    def _send_fin(self, s):
        """phase65 FIN 发送登记单源: 显式开启才占
        snd_nxt 序号 (平坦面, 32 位取 mod), 未确认
        前 RTO 重传; 缺省关不登记旧语义不变。
        重复 wr 不重发不改序号。"""
        if not self._fin_seq_ack_on(s) \
                or s.get("fin_seq") is not None:
            return False
        s["fin_seq"] = s.get("snd_nxt", 0)
        s["fin_sent_at"] = self.now
        s["fin_last_tx_at"] = self.now
        s["fin_acked"] = False
        s["fin_retransmits_out"] = 0
        s["fin_retx_exp"] = 0
        s["fin_aborted"] = False
        s["fin_reschedules"] = 0
        # phase71 重算分账重置: 事件/固定点小步
        s["fin_reschedule_events"] = 0
        s["fin_reschedule_fixedpoint_steps"] = 0
        # phase72 重算来源分账重置
        s["fin_reschedule_source_sample"] = 0
        s["fin_reschedule_source_config"] = 0
        s["fin_reschedule_source_event"] = 0
        # phase73 来源细分重置 (和=粗分账)
        for _dk73 in self._FIN_SOURCE_DETAIL:
            s["fin_reschedule_source_" + _dk73] = 0
        s["_fin_resched_last_at"] = None
        # phase67/68 FIN+data 出线同段登记: 同刻
        # 连续段批尾恰 fin_seq 整批合并 (多段同刻
        # send 后 shutdown 段表全登记, 非只末段);
        # 数据早发/序号断 FIN 独段不冒充合并
        _table68 = []
        _end68 = s["fin_seq"]
        for _seg68 in reversed(s.get("tx_batch", [])):
            if _seg68["at"] != self.now or \
                    _seg68["seq"] + _seg68["len"] \
                    != _end68:
                break
            _table68.append(dict(_seg68))
            _end68 = _seg68["seq"]
        _table68.reverse()
        _coal = bool(_table68)
        s["fin_coalesced"] = _coal
        s["fin_segment_table"] = _table68
        # phase69 整批聚合优先: 批尾恰 fin_seq 且
        # 整批同刻连续 (首序号+整批长=fin_seq) 时
        # 段数/长/首序号按整批, 段表只保留尾部
        # 128 段并登记截尾数, 不冒充全表
        _tot69 = s.get("tx_batch_total_segments", 0)
        _whole69 = _coal and _tot69 > len(_table68) \
            and s.get("tx_batch_at") == self.now \
            and s.get("tx_batch_first_seq") is not None \
            and s["tx_batch_first_seq"] \
            + s.get("tx_batch_total_len", 0) \
            == s["fin_seq"]
        if _whole69:
            s["fin_segments"] = _tot69
            s["fin_data_len"] = s["tx_batch_total_len"]
            s["fin_data_seq"] = \
                s["tx_batch_first_seq"]
        else:
            s["fin_segments"] = len(_table68)
            s["fin_data_len"] = sum(
                x["len"] for x in _table68)
            s["fin_data_seq"] = _table68[0]["seq"] \
                if _coal else None
        s["fin_segments_retained"] = len(_table68)
        s["fin_segments_truncated"] = \
            s["fin_segments"] - len(_table68)
        # phase70 整批时截尾前缀 run 随 FIN 登记,
        # 展开段数须恰截尾数才称逐段可回放;
        # 非整批/未合并前缀不串入不冒充
        if _whole69:
            # phase71 FIN 登记前低阈值再压一轮,
            # 周期前缀收成周期 run+小余量
            self._bound_prefix_runs(
                s, threshold=8, defer=False)
        s["fin_segment_prefix_runs"] = [
            dict(x) for x in s.get(
                "tx_batch_prefix_runs", [])] \
            if _whole69 else []
        # phase71 淘汰面随 FIN 登记, 有淘汰不可
        # 称逐段可回放; 周期 run 按展开段数计
        s["fin_segment_prefix_dropped_segments"] = \
            s.get(
                "tx_batch_prefix_dropped_segments",
                0) if _whole69 else 0
        s["fin_segment_prefix_dropped_runs"] = \
            s.get("tx_batch_prefix_dropped_runs",
                  0) if _whole69 else 0
        s["fin_segments_replayable"] = bool(
            _coal and not s[
                "fin_segment_prefix_dropped_segments"]
            and sum(
                self._prefix_run_segments(x) for x in
                s["fin_segment_prefix_runs"])
            == s["fin_segments_truncated"])
        s["fin_current_interval"] = self._rto(s)
        s["fin_next_retx"] = self.now + self._rto(s)
        return True

    # phase73 重算来源细分面 (粗分账下钻)
    _FIN_SOURCE_DETAIL = (
        "sample_manual", "sample_auto",
        "config_tcp_rto_s", "config_tcp_rto_min_s",
        "config_tcp_rto_max_s",
        "config_tcp_fin_retx_backoff",
        # phase77 估计器面配置细分
        "config_tcp_rto_estimator",
        "config_tcp_rto_estimator_idle_s",
        "config_tcp_rto_estimator_half_life_s",
        "config_tcp_rto_granularity_ms",
        # phase74 event 细分截止到期/终点评估
        "event_deadline", "event_endpoint",
        # phase75 截止内老化/半衰期/plain 三分
        # (和=event_deadline)
        "event_deadline_aging",
        "event_deadline_half_life",
        "event_deadline_plain",
        # phase76 终点内老化/半衰期/plain 三分
        # (和=event_endpoint)
        "event_endpoint_aging",
        "event_endpoint_half_life",
        "event_endpoint_plain")

    @staticmethod
    def _note_fin_reschedule(d, at, base=None,
                             source="event"):
        """phase71 FIN 截止重算分账单源: 总数
        fin_reschedules 不变口径; 同一 FIN 发送
        基点 (一代重传) 内的重复重算为固定点
        收敛小步, 基点推进首算为事件重算,
        活/孤儿同面。phase72 来源分账:
        sample (RTT 样本) / config (setsockopt
        配置) / event (advance_clock 事件序
        估计评估) 三面和恒 = 总数, 同基点
        不同来源不再合并不可分。"""
        d["fin_reschedules"] = d.get(
            "fin_reschedules", 0) + 1
        _coarse = source.split("_", 1)[0]
        if _coarse not in ("sample", "config",
                           "event"):
            _coarse = "event"
            source = "event"
        _sk = "fin_reschedule_source_" + _coarse
        d[_sk] = d.get(_sk, 0) + 1
        # phase73 细分面与粗分账同源递增
        if source != _coarse:
            _dk = "fin_reschedule_source_" + source
            d[_dk] = d.get(_dk, 0) + 1
        # phase75/76 截止/终点三分同源递增父面
        for _par76 in ("event_deadline",
                       "event_endpoint"):
            if source.startswith(_par76 + "_"):
                _dk = "fin_reschedule_source_" + _par76
                d[_dk] = d.get(_dk, 0) + 1
        _key = at if base is None else base
        _last = d.get("_fin_resched_last_at")
        if _last is not None and \
                abs(_key - _last) <= 1e-12:
            d["fin_reschedule_fixedpoint_steps"] = \
                d.get(
                    "fin_reschedule_fixedpoint_steps",
                    0) + 1
        else:
            d["fin_reschedule_events"] = d.get(
                "fin_reschedule_events", 0) + 1
            d["_fin_resched_last_at"] = _key

    @staticmethod
    def _event_deadline_source(options, expired_before,
                               expired_after,
                               srtt_present,
                               kind="event_deadline"):
        # phase75/76 截止/终点评估触发归因:
        # 空闲老化整清 (本轮过期或已过期样本
        # 已清) 优先, 次半衰期衰减, 余 plain
        if options.get("tcp_rto_estimator_idle_s") \
                and (expired_after > expired_before
                     or (expired_after
                         and not srtt_present)):
            return kind + "_aging"
        if options.get(
                "tcp_rto_estimator_half_life_s"):
            return kind + "_half_life"
        return kind + "_plain"

    def _fin_reschedule(self, s, source="config"):
        """phase67 退避与 RTO 估计器联动: 估计 RTO
        变化 (样本/配置/上限/退避开关) 时在途 FIN
        截止按末次 FIN 发送时刻 + 当前间隔重算
        (间隔=RTO*2^exp 退避形/逐 RTO 旧形, 上限
        夹), 不等下一重传才生效; 新截止已过则
        下一 advance_clock 即重传不静默顺延。
        无在途 FIN 不动回 False。"""
        if not self._fin_unacked(s) or s.get(
                "fin_next_retx") is None:
            return False
        _base = s.get("fin_last_tx_at")
        if _base is None:
            _base = s.get("fin_sent_at", self.now)
        _iv = self._fin_interval(
            self._rto(s), s.get("fin_retx_exp", 0),
            s["options"].get("tcp_fin_retx_backoff"),
            s["options"].get("tcp_rto_max_s", 0))
        s["fin_current_interval"] = _iv
        _new = _base + _iv
        if _new == s["fin_next_retx"]:
            return False
        s["fin_next_retx"] = _new
        self._note_fin_reschedule(
            s, self.now, _base, source)
        return True

    def _fin_pending_orphan_for(self, peer_sid):
        """phase67 延迟 FIN 孤儿在途面: 对端 sid 名下
        有未投递 FIN 孤儿回表项, 否则 None。"""
        for t in self.fin_wait2_orphans:
            if t["peer_sid"] == peer_sid and t.get(
                    "fin_delivery_pending"):
                return t
        return None

    def _fin_unacked(self, s):
        return self._fin_seq_ack_on(s) \
            and s.get("fin_seq") is not None \
            and not s.get("fin_acked") \
            and not s.get("fin_aborted")

    def _fin_interval(self, rto, exp, backoff, cap):
        """phase66 FIN 重传间隔: 退避开启 RTO*2^exp
        (tcp_rto_max_s 夹), 缺省逐 RTO 旧口径。"""
        iv = rto * (1 << exp) if backoff else rto
        return min(iv, cap) if cap else iv

    def _fin_abort_peer(self, peer_sid):
        """phase66 FIN 达限 abort RST 形单源 (同孤儿
        fin_timeout 到期面): 对端未 TIME_WAIT/最终
        ACK 时 CLOSED + pending econnreset。"""
        _peer = self.socks.get(peer_sid)
        if _peer is not None and not _peer.get(
                "rst_received") and not _peer.get(
                "fin_final_acked") and not _peer.get(
                "tw_recorded"):
            _peer["rst_received"] = True
            _peer["peer_fin"] = False
            _peer["peer_fin_closed"] = False
            _peer["peer_closed"] = True
            _peer["queue"] = bytearray()
            if not _peer.get("pending_error"):
                _peer["pending_error"] = "econnreset"
            self._wake(peer_sid)

    def _bbr_bw(self, s):
        """phase27 有效 bw 单源: 缺省手动样本; 显式开
        交付率回喂时取最近 10 轮交付率样本最大值
        (过期样本剪除), 窗空回落手动样本。"""
        manual = s["options"].get("tcp_bbr_bw")
        if not s["options"].get(
                "tcp_bbr_delivery_feedback"):
            return manual
        cur = s.get("bbr_round") or 0
        # phase30 回喂窗可配 (缺省 10 轮旧口径)
        _win = s["options"].get(
            "tcp_bbr_feedback_window", 10)
        samples = [x for x in s.get(
            "bbr_delivery_samples", [])
            if x[0] > cur - _win]
        s["bbr_delivery_samples"] = samples
        if samples:
            return max(x[1] for x in samples)
        return manual

    def _bbr_target(self, s, mss):
        """phase26 BBR cwnd 目标单源: 2*BDP, ProbeRTT
        期压到倍数*mss (phase32 可配缺省 4);
        无 bw/min_rtt 回 None。"""
        bw = self._bbr_bw(s)
        if not bw or not s.get("bbr_min_rtt"):
            return None
        target = max(mss, int(2 * bw
                              * s["bbr_min_rtt"] / 1000))
        if s.get("bbr_probe_rtt"):
            target = min(target, s["options"].get(
                "tcp_bbr_probe_rtt_cwnd_mss", 4) * mss)
        return target

    def _bbr_pacing_rate(self, s):
        """phase28 pacing_rate 单源: 有效 bw x 当前
        ProbeBW 增益 (无轮号增益 1), 无 bw 回 None。"""
        bw = self._bbr_bw(s)
        if not bw:
            return None
        gain = self._BBR_PACING_GAINS[
            s["bbr_round"] % 8] \
            if s.get("bbr_round") is not None else 1.0
        return int(bw * gain)

    def _hystart_sample(self, s, rtt_ms):
        """phase22 CUBIC HyStart 延迟退出慢启动 (公开
        HyStart 语义自有实现): 仅 cubic+hystart 开启
        且慢启动期; RTT 样本连续 N 次
        (phase32 N 可配缺省 8) >= min_rtt+eta
        (eta=clamp(min_rtt/8,4,16)ms) 则 ssthresh=cwnd
        退出慢启动; 新低样本更新 min 并清计数。"""
        if s["options"].get("tcp_congestion_algo") != "cubic" \
                or not s["options"].get("tcp_hystart") \
                or s.get("hystart_exited"):
            return
        mss = s["options"].get("tcp_mss", 1460)
        cwnd = s["options"].get("tcp_cwnd", 10 * mss)
        if cwnd >= s["options"].get("tcp_ssthresh", 1 << 30):
            return
        if s.get("hystart_round") is not None:
            # phase24 轮次窗: 本轮最小 RTT 独立跟踪,
            # 延迟只对上轮最小基线判 (首轮只建基线
            # 不退出), 全局最小仍更新真面不冒充基线
            if s.get("hystart_min_rtt") is None or \
                    rtt_ms < s["hystart_min_rtt"]:
                s["hystart_min_rtt"] = rtt_ms
            if s.get("hystart_round_min") is None or \
                    rtt_ms < s["hystart_round_min"]:
                s["hystart_round_min"] = rtt_ms
            base = s.get("hystart_prev_round_min")
            if base is None:
                return
            eta = min(max(base / 8.0, 4.0), 16.0)
            if rtt_ms >= base + eta:
                s["hystart_delay_count"] = \
                    s.get("hystart_delay_count", 0) + 1
            else:
                s["hystart_delay_count"] = 0
            if s["hystart_delay_count"] >= s["options"].get(
                "tcp_hystart_delay_samples", 8):
                s["options"]["tcp_ssthresh"] = cwnd
                s["hystart_exited"] = True
                s["hystart_exit_reason"] = "delay"
            return
        cur_min = s.get("hystart_min_rtt")
        if cur_min is None or rtt_ms < cur_min:
            s["hystart_min_rtt"] = rtt_ms
            s["hystart_delay_count"] = 0
            return
        eta = min(max(cur_min / 8.0, 4.0), 16.0)
        if rtt_ms >= cur_min + eta:
            s["hystart_delay_count"] = \
                s.get("hystart_delay_count", 0) + 1
        else:
            s["hystart_delay_count"] = 0
        if s["hystart_delay_count"] >= s["options"].get(
                "tcp_hystart_delay_samples", 8):
            s["options"]["tcp_ssthresh"] = cwnd
            s["hystart_exited"] = True
            s["hystart_exit_reason"] = "delay"

    def getsockopt(self, cred, sid, name):
        s = self._sock(sid)
        if name == "so_error":  # phase15 读后清 (Linux 语义)
            proof = self.policy.check_access(
                cred.context, s["label"], s["class"],
                ("getopt",), op="socket_so_error")
            err, s["pending_error"] = s.get("pending_error"), None
            if not err:
                # phase61 FIN 首发 RST pending epipe
                # 同 SO_ERROR 读后清 (宿主 32)
                err, s["fin_rst_pending"] = \
                    s.get("fin_rst_pending"), None
            return err or 0, proof
        if name not in s["options"]:
            raise RootError("enoent", "sockopt %s" % name)
        proof = self.policy.check_access(
            cred.context, s["label"], s["class"],
            ("getopt",), op="socket_getsockopt")
        return s["options"][name], proof

    def inject_error(self, cred, sid, err):
        """phase15 真错误源: 挂 pending error (SO_ERROR 形),
        poll/epoll POLLERR 恒报, recv/send/SO_ERROR 消费清;
        坏错误名响亮拒, 唤醒等待者。门只放行。"""
        s = self._sock(sid)
        if err not in ("econnreset", "econnrefused",
                       "etimedout", "ehostunreach",
                       "enetunreach", "epipe"):
            raise RootError("einval", "socket error %s" % err)
        proof = self.policy.check_access(
            cred.context, s["label"], s["class"],
            ("setopt",), op="socket_inject_error")
        s["pending_error"] = err
        self._wake(sid)
        return proof

    def shutdown(self, cred, sid, how):
        """半关真语义: rd 后 recv 回空, wr 后 send EPIPE;
        双关后 close 仍真删。坏 how 响亮拒。"""
        s = self._sock(sid)
        if how not in ("rd", "wr", "rdwr"):
            raise RootError("einval", "shutdown %s" % how)
        # phase54 宿主实测钉版: 已 shutdown 停听面
        # 二次 shutdown/未连接面 shutdown enotconn
        # 响亮拒不改状态; phase55 RST 已接受面同
        # enotconn (宿主实测三形 107), 不污染对端;
        # phase56 TIME_WAIT 形 (本端 shutdown_wr 且
        # 对端 FIN 已达, 双 FIN) 同 enotconn (宿主
        # 实测三形 107; CLOSE_WAIT/FIN_WAIT2 单形
        # 仍 ok 不误拒)
        if s.get("listen_shutdown") \
                or s.get("rst_received") or (
                s["shutdown_wr"] and s.get("peer_fin")) or (
                not s["listening"] and s["peer"] is None
                and not s.get("peer_fin_closed")):
            # phase61 FIN close CLOSE_WAIT 形 shutdown
            # rd/wr 仍 ok (宿主实测), wr 后 LAST_ACK
            # 三形 enotconn 由 shutdown_wr+peer_fin
            # 面挡; 首发 RST 后 rst 面挡不消费 pending
            raise RootError("enotconn",
                            "shutdown %s" % sid)
        proof = self.policy.check_access(
            cred.context, s["label"], s["class"],
            ("shutdown",), op="socket_shutdown")
        if s["listening"]:
            # phase54 监听面: wr 无-op 不停听不 FIN
            # 排队客户端; rd/rdwr 停听, 半开/完成
            # 排队全 RST (同 phase53 close 面),
            # accept einval/新连接 econnrefused/
            # poll HUP+OUT/state CLOSED, 地址释放
            if how == "wr":
                return proof
            _queued = list(dict.fromkeys(
                list(s.get("accept_queue", []))
                + list(s.get("completed_queue", []))))
            for _cid in _queued:
                _c = self.socks.get(_cid)
                if _c is None:
                    continue
                _c["handshake"] = None
                _c["syn_next_at"] = None
                _c["syn_cookie"] = None
                _c["syn_cookie_window"] = None
                _c["syn_cookie_window_s"] = None
                _c["syn_cookie_grace_windows"] = None
                _c["syn_cookie_key_epoch"] = None
                _c["peer"] = None
                _c["peer_closed"] = True
                _c["peer_fin"] = False
                _c["rst_received"] = True
                _c["queue"] = bytearray()
                _c["rcv_ooo"] = {}
                _c["rcv_expected"] = None
                if not _c.get("pending_error"):
                    _c["pending_error"] = "econnreset"
                self._wake(_cid)
            s["accept_queue"] = []
            s["completed_queue"] = []
            s["conn_stash"] = {}
            s["isn_pending"] = {}
            s["ts_pending"] = {}
            if s["peer"] in _queued:
                s["peer"] = None
            elif s["peer"] in self.socks:
                # phase55 直连 peer 非排队连接: 沿
                # phase53 close 面 FIN/RST 口径通知
                # (监听队列有未读 -> RST 形清对端
                # 队列+pending, 无未读 -> FIN 形),
                # 双向解绑不留幽灵 send/recv 面;
                # wr 无-op 面不进此分支不通知。
                # phase56 直连 peer Nagle/cork 扣留
                # 字节未达接收面计未读同 RST 形,
                # 扣留 dropped 记账清 pending 不留
                # 幽灵待发 (wr 无-op 不动扣留)
                _peer = self.socks[s["peer"]]
                _peer["peer_closed"] = True
                _held = self._drop_held(
                    _peer, "listen_shutdown")
                if s["queue"] or _held:
                    # phase60 RST 形打闩同排队面: 状态
                    # CLOSED/poll 全形含 OUT (宿主 8221)
                    _peer["rst_received"] = True
                    _peer["peer_fin"] = False
                    _peer["queue"] = bytearray()
                    if not _peer.get("pending_error"):
                        _peer["pending_error"] = \
                            "econnreset"
                else:
                    # phase61 FIN 形 CLOSE_WAIT 同面
                    self._mark_fin_closed(_peer, s)
                _peer["peer"] = None
                self._wake(s["peer"])
                s["peer"] = None
            s["queue"] = bytearray()
            s["handshake"] = None
            s["listening"] = False
            s["listen_shutdown"] = True
            self._wake(sid)
            return proof
        # phase39 半关前 flush pending 延迟 ACK
        # (FIN/RST 面不吞已 recv 字节的确认)
        self._flush_pending_ack(s, "shutdown")
        # phase40/41 半关前放行 Nagle/cork 扣留
        # (FIN 不吞已受理小包字节)
        self._flush_held(sid, "shutdown",
                         force_cork=True)
        if how in ("rd", "rdwr"):
            s["shutdown_rd"] = True
        if how in ("wr", "rdwr"):
            if not s.get("peer_fin"):
                s["active_closer"] = True  # phase17 FIN 先发
            s["shutdown_wr"] = True
            self._send_fin(s)  # phase65 FIN 序号登记
        # phase62 最终 ACK 时序: 对端 FIN 先达后本端
        # wr (含对端已 close 的 FIN close 形) 为被动端,
        # 主动端内核同步回最终 ACK, LAST_ACK 不驻留
        # 直达 CLOSED (宿主 ss 无条目 poll 8213);
        # 对端仍在时主动端同刻入 TIME_WAIT 登记表项。
        # phase65 显式 FIN seq/ack 面: 本端 FIN 未确认
        # 时 LAST_ACK/CLOSING 驻留不冒充最终 ACK,
        # 主动端 FIN 未确认时亦不提前入 TIME_WAIT
        if how in ("wr", "rdwr") and s.get("peer_fin"):
            if not self._fin_unacked(s):
                s["fin_final_acked"] = True
            _peer0 = self.socks.get(s.get("peer"))
            if _peer0 is not None and \
                    _peer0.get("active_closer") and \
                    not self._fin_unacked(_peer0):
                self._register_time_wait(
                    _peer0, s["peer"])
            # phase63 孤儿 FIN_WAIT2 对端 FIN 到达转
            # TIME_WAIT (主动端已 close 无活 socket)
            self._convert_fin_wait2_orphan(sid)
        # phase16 协议面自动生成: wr 半关 -> 对端 FIN/EOF;
        # rd 半关 -> 对端 pending econnreset (RST 形)
        if s["peer"] in self.socks:
            peer = self.socks[s["peer"]]
            if how in ("wr", "rdwr"):
                # phase66 FIN 延迟投递显式面: FIN 在途
                # 未达对端, 双端同 wr 双 FIN_WAIT1,
                # deliver_fin 交叉投递后双 CLOSING
                # (真同时关, 非同步 CLOSING/LAST_ACK)
                if s["options"].get(
                        "tcp_fin_defer_delivery") and \
                        not peer.get("peer_fin"):
                    s["fin_delivery_pending"] = True
                else:
                    peer["peer_fin"] = True
                    if s.get("fin_seq") is not None:
                        peer["peer_fin_seq"] = \
                            s["fin_seq"]
                        # phase67/68 FIN+data 合并面同源
                        self._stamp_peer_fin(peer, s)
            if how in ("rd", "rdwr"):
                peer["peer_rd_closed"] = True
                # phase57 非监听 rd/rdwr 接收面拆除:
                # 对端 Nagle/cork 扣留未达字节即
                # dropped 记账清 pending, 不留幽灵
                # 待发等解 cork 才丢 (wr 不动扣留,
                # 本端扣留已在上方放行不误丢)
                self._drop_held(peer, "peer_shutdown_rd")
                if not peer.get("pending_error"):
                    peer["pending_error"] = "econnreset"
            self._wake(s["peer"])
        return proof

    def deliver_fin(self, cred, sid):
        """phase66 延迟 FIN 投递: 在途 FIN 到达对端
        (peer_fin/peer_fin_seq 同源登记); 对端已 wr
        主动端 FIN 已确认时入 TIME_WAIT, 未确认
        CLOSING 驻留。无在途 FIN einval 不冒充。
        phase67: 发送端已 close 成孤儿时按孤儿 sid
        投递 (对端此前不提前 CLOSE_WAIT); 对端已
        消亡则清在途回 delivered=False peer_gone,
        孤儿/活面 FIN 重传 abort 面照旧不冒充已达。"""
        s = self.socks.get(sid)
        if s is not None and s.get(
                "fin_delivery_pending"):
            peer = self.socks.get(s.get("peer"))
            if peer is None:
                proof = self.policy.check_access(
                    cred.context, s["label"], s["class"],
                    ("shutdown",),
                    op="socket_deliver_fin")
                s["fin_delivery_pending"] = False
                return {"delivered": False,
                        "reason": "peer_gone",
                        "peer_fin_seq": s.get(
                            "fin_seq")}, proof
            proof = self.policy.check_access(
                cred.context, s["label"], s["class"],
                ("shutdown",), op="socket_deliver_fin")
            s["fin_delivery_pending"] = False
            peer["peer_fin"] = True
            peer["peer_fin_seq"] = s["fin_seq"] \
                if s.get("fin_seq") is not None \
                else self._rcv_nxt(peer)
            self._stamp_peer_fin(peer, s)
            if peer["shutdown_wr"] and peer.get(
                    "active_closer") and \
                    not self._fin_unacked(peer):
                self._register_time_wait(
                    peer, s["peer"])
            self._wake(s["peer"])
            return {"delivered": True,
                    "orphan": False,
                    "peer_fin_seq":
                        peer["peer_fin_seq"]}, proof
        for t in self.fin_wait2_orphans:
            if t["sid"] == sid and t.get(
                    "fin_delivery_pending"):
                peer = self.socks.get(t["peer_sid"])
                if peer is None:
                    proof = self.policy.check_access(
                        cred.context, cred.context,
                        "process", ("getattr",),
                        op="socket_deliver_fin")
                    t["fin_delivery_pending"] = False
                    return {"delivered": False,
                            "reason": "peer_gone",
                            "orphan": True,
                            "peer_fin_seq":
                                t.get("fin_seq")}, proof
                proof = self.policy.check_access(
                    cred.context, peer["label"],
                    peer["class"], ("shutdown",),
                    op="socket_deliver_fin")
                t["fin_delivery_pending"] = False
                peer["peer_fin"] = True
                peer["peer_fin_seq"] = t.get("fin_seq")
                self._stamp_peer_fin(peer, t)
                if peer["shutdown_wr"]:
                    # 双 FIN: 孤儿 FIN 未确认 CLOSING
                    # 驻留, 对端 FIN 已确认入 TIME_WAIT
                    t["state"] = "CLOSING"
                    if peer.get("active_closer") and \
                            not self._fin_unacked(peer):
                        self._register_time_wait(
                            peer, t["peer_sid"])
                self._wake(t["peer_sid"])
                return {"delivered": True,
                        "orphan": True,
                        "orphan_state": t["state"],
                        "peer_fin_seq":
                            peer["peer_fin_seq"]}, proof
        if s is None:
            raise RootError("enoent", "socket %s" % sid)
        raise RootError("einval", "deliver_fin")

    # ---- phase9: 多播/广播组面
    def join_group(self, cred, sid, group):
        s = self._sock(sid)
        if not group:
            raise RootError("einval", "group")
        proof = self.policy.check_access(
            cred.context, s["label"], s["class"],
            ("setopt",), op="socket_join_group")
        s["groups"].add(group)
        return proof

    def leave_group(self, cred, sid, group):
        s = self._sock(sid)
        if group not in s["groups"]:
            raise RootError("eaddrnotavail", str(group))
        proof = self.policy.check_access(
            cred.context, s["label"], s["class"],
            ("setopt",), op="socket_leave_group")
        s["groups"].discard(group)
        return proof

    def send_group(self, cred, sid, group, data):
        """多播真投递: 组内除发送者外逐个入队, 无成员
        回 0 不冒充投递; 广播 group='broadcast' 投全部
        其他 socket。门只放行。"""
        s = self._sock(sid)
        if s["shutdown_wr"]:
            raise RootError("epipe", "socket %s" % sid)
        proof = self.policy.check_access(
            cred.context, s["label"], s["class"],
            ("send_msg",), op="socket_send_group")
        n = 0
        for oid, o in self.socks.items():
            if oid == sid or o["shutdown_rd"]:
                continue
            if group == "broadcast" or group in o["groups"]:
                o["queue"] += bytes(data); n += 1
                self._wake(oid)   # phase11
        return n, proof

    # ---- phase10: poll/非阻塞/peek
    def set_nonblocking(self, cred, sid, on=True):
        s = self._sock(sid)
        proof = self.policy.check_access(
            cred.context, s["label"], s["class"],
            ("setopt",), op="socket_nonblocking")
        s["nonblocking"] = bool(on)
        return proof

    def poll(self, cred, sid):
        """就绪面: queue 非空 POLLIN, 未 shutdown_wr
        POLLOUT, 对端关/半关 POLLHUP; 门只放行。"""
        s = self._sock(sid)
        proof = self.policy.check_access(
            cred.context, s["label"], s["class"],
            ("getopt",), op="socket_poll")
        if s.get("listen_shutdown"):
            # phase54 宿主实测 poll=20 (HUP|OUT)
            ev = {"POLLHUP", "POLLOUT"}
            if s.get("pending_error"):
                ev.add("POLLERR")
            return ev, proof
        ev = set()
        if s["queue"] or s["shutdown_rd"] \
                or s.get("peer_fin") or s.get("peer_closed") \
                or (s["listening"]
                    and s.get("completed_queue")):
            ev.add("POLLIN")  # phase22 完成连接待 accept
        if s.get("peer_fin") or s.get("peer_closed"):
            ev.add("POLLRDHUP")  # phase16 对端 FIN
        if (not s["shutdown_wr"]
                or s.get("peer_fin_closed")
                or s.get("fin_final_acked")
                or (s["shutdown_wr"]
                    and s.get("peer_fin"))
                # phase63 FIN_WAIT2 活面 poll OUT=4
                # (宿主实测, send 仍 epipe 不冒充可写
                # 数据面, 仅就绪形同宿主)
                or (s["shutdown_wr"]
                    and not s["shutdown_rd"]
                    and not s.get("peer_fin")
                    and s.get("peer") in self.socks)
                or s.get("rst_received")) and (
                not s.get("peer_closed")
                or s.get("rst_received")
                or s.get("peer_fin_closed")) \
                and not s.get("peer_rd_closed"):
            # phase61 FIN close 形 poll 含 POLLOUT
            # (宿主 CLOSE_WAIT 8197/LAST_ACK 与双
            # FIN TIME_WAIT 8213 均含 OUT)
            # phase59 RST 接收端 poll 含 POLLOUT
            # (宿主实测 8221=IN|OUT|ERR|HUP|RDHUP,
            # SO_ERROR 消费后 8213 ERR 清余不变)
            # phase29 pacing 就绪面: pacing 开且 credit
            # <1 时 send 必 eagain, poll 不报 POLLOUT
            # 冒充可写; credit>=1 部分发送可写照报
            if not (s["options"].get("tcp_bbr_pacing")
                    and s["options"].get(
                        "tcp_congestion_algo") == "bbr"
                    and s.get("bbr_pacing_credit", 0) < 1):
                ev.add("POLLOUT")
        if (s["shutdown_rd"] and s["shutdown_wr"]) or \
                (s["shutdown_wr"] and s.get("peer_fin")) or \
                (s.get("peer_closed") and not s["queue"]
                 and (s.get("rst_received")
                      or s["shutdown_wr"]
                      or not s.get("peer_fin_closed"))):
            # phase61 FIN close CLOSE_WAIT 无 HUP
            # (8197), LAST_ACK/双 FIN/RST 形有 HUP
            ev.add("POLLHUP")
        if s.get("pending_error") \
                or s.get("fin_rst_pending"):  # phase15/61
            ev.add("POLLERR")
        return ev, proof

    def peek(self, cred, sid, size=None):
        """MSG_PEEK 形: 读不消费队列。"""
        s = self._sock(sid)
        proof = self.policy.check_access(
            cred.context, s["label"], s["class"],
            ("recv_msg",), op="socket_peek")
        if s.get("nonblocking") and not s["queue"] \
                and not s["shutdown_rd"] \
                and not s.get("peer_fin") \
                and not s.get("peer_closed"):
            raise RootError("eagain", "socket %s" % sid)
        data = bytes(s["queue"] if size is None
                     else s["queue"][:size])
        return data, proof

    # ---- phase11: poll 等待队列/超时 (模型时钟)
    def poll_wait(self, cred, sid, timeout=0, on_wait=None,
                  events=None):
        """等待就绪: 已就绪 (POLLIN/POLLHUP) 立回 waited=0;
        timeout=0 未就绪 eagain; timeout>0 入等待队列,
        on_wait 回调期间数据到达即唤醒回就绪, 否则模型
        时钟推进 timeout 回空集 timed_out=True。坏 timeout
        响亮拒。门只放行出证明。
        phase30 events 指定等待面 (如 POLLOUT 等 pacing
        credit 跨门唤醒); 缺省旧面仅 POLLIN/HUP/ERR,
        POLLERR/POLLHUP 恒报不因未登记而漏。"""
        s = self._sock(sid)
        if not isinstance(timeout, (int, float)) or timeout < 0:
            raise RootError("einval", "poll timeout")
        if events is None:
            want = {"POLLIN", "POLLHUP", "POLLERR"}
        elif isinstance(events, (set, frozenset, list,
                                 tuple)) and events and \
                set(events) <= {"POLLIN", "POLLOUT",
                                "POLLHUP", "POLLERR",
                                "POLLRDHUP"}:
            want = set(events) | {"POLLHUP", "POLLERR"}
        else:
            raise RootError("einval", "poll_wait events")
        ev, proof = self.poll(cred, sid)
        if ev & want:
            return ev, {"waited": 0, "timed_out": False}, proof
        if timeout == 0:
            raise RootError("eagain", "poll_wait %s" % sid)
        _start = self.now
        waiter = {"sid": sid, "deadline": self.now + timeout,
                  "woken": False}
        self.waiters.append(waiter)
        if on_wait is not None:
            on_wait()
        if waiter["woken"]:
            ev, proof = self.poll(cred, sid)
            if events is None or ev & want:
                return ev, {"waited": self.now - _start,
                            "timed_out": False}, proof
        if waiter in self.waiters:
            self.waiters.remove(waiter)
        # phase31 on_wait 已推进的模型时钟不双计:
        # 只补到 deadline, 超过则 waited 为实测
        if self.now < waiter["deadline"]:
            self.now = waiter["deadline"]
        return set(), {"waited": self.now - _start,
                       "timed_out": True}, proof

    # ---- phase12: epoll 面 (level/edge, 模型时钟)
    def epoll_create(self, cred):
        proof = self.policy.check_access(
            cred.context, cred.context, "process",
            ("getattr",), op="epoll_create")
        eid = self._next_epoll
        self._next_epoll += 1
        self.epolls[eid] = {"interest": {}, "seen": {}}
        return eid, proof

    def _epoll(self, eid):
        if eid not in self.epolls:
            raise RootError("enoent", "epoll %s" % eid)
        return self.epolls[eid]

    def epoll_ctl(self, cred, eid, op, sid, events=None,
                  edge=False, oneshot=False):  # phase13
        ep = self._epoll(eid)
        s = self._sock(sid)
        if op not in ("add", "mod", "del"):
            raise RootError("einval", "epoll op %s" % op)
        if op == "add" and sid in ep["interest"]:
            raise RootError("eexist", "epoll sid %s" % sid)
        if op in ("mod", "del") and sid not in ep["interest"]:
            raise RootError("enoent", "epoll sid %s" % sid)
        ev = set(events or {"POLLIN"})
        if not ev <= {"POLLIN", "POLLOUT", "POLLHUP",
                      "POLLERR", "POLLRDHUP"}:  # phase14
            raise RootError("einval", "epoll events")
        proof = self.policy.check_access(
            cred.context, s["label"], s["class"],
            ("getopt",), op="epoll_ctl")
        if op == "del":
            del ep["interest"][sid]
            ep["seen"].pop(sid, None)
        else:
            ep["interest"][sid] = {"events": ev,
                                   "edge": bool(edge),
                                   "oneshot": bool(oneshot),
                                   "armed": True}  # p13 mod 重武装
            if op == "add":
                ep["seen"][sid] = set()
        return proof

    def epoll_wait(self, cred, eid, timeout=0, on_wait=None):
        """level: 就绪恒报; edge: 只报新就绪边沿, 消费后
        不再报直至再次到达。timeout 同 poll_wait 模型时钟。"""
        ep = self._epoll(eid)
        if not isinstance(timeout, (int, float)) or timeout < 0:
            raise RootError("einval", "epoll timeout")
        def ready():
            out = []
            for sid, want in ep["interest"].items():
                if sid not in self.socks:
                    continue
                if want.get("oneshot") and \
                        not want.get("armed", True):
                    continue  # phase13 oneshot 已触发未重武装
                ev, _ = self.poll(cred, sid)
                if self.socks[sid]["shutdown_rd"]:
                    ev = ev | {"POLLRDHUP"}  # phase14 半关
                # phase14: POLLERR/POLLHUP 恒报, 未登记亦报
                hit = (ev & want["events"]) | \
                    (ev & {"POLLERR", "POLLHUP"})
                if want["edge"]:
                    hit = hit - ep["seen"].get(sid, set())
                if hit:
                    out.append((sid, hit))
            return out
        proof = self.policy.check_access(
            cred.context, cred.context, "process",
            ("getattr",), op="epoll_wait")
        out = ready()
        waited = 0
        if not out and timeout > 0:
            _start = self.now
            if on_wait is not None:
                on_wait()
            out = ready()
            if not out:
                # phase31 同 poll_wait 不双计 on_wait
                # 已推进的模型时钟, 只补到 deadline
                if self.now < _start + timeout:
                    self.now = _start + timeout
                waited = self.now - _start
            else:
                waited = self.now - _start
        for sid, hit in out:
            if ep["interest"][sid].get("oneshot"):
                ep["interest"][sid]["armed"] = False  # p13
            if ep["interest"][sid]["edge"]:
                ep["seen"][sid] = ep["seen"].get(sid, set()) | hit
        # phase30 边沿记忆只保留仍就绪面: 队列排空清
        # POLLIN 边沿再次到达可再报, POLLOUT 边沿不因
        # 队列空误清重复报 (credit 耗尽面消失才清)
        for sid in list(ep["seen"]):
            if sid in self.socks:
                _ev, _ = self.poll(cred, sid)
                if self.socks[sid]["shutdown_rd"]:
                    _ev = _ev | {"POLLRDHUP"}
                ep["seen"][sid] = ep["seen"][sid] & _ev
        return out, {"waited": waited,
                     "timed_out": not out and timeout > 0}, proof

    # ---- phase17: TCP 状态机 / TIME_WAIT / 窗口重传
    def _expire_time_wait(self):
        # phase62 到期表项对应活 socket 转 CLOSED
        # (TIME_WAIT 不驻留), poll 8213 形保留
        _keep = []
        for t in self.time_wait:
            if t["expires"] > self.now:
                _keep.append(t)
            else:
                _s = self.socks.get(t["sid"])
                if _s is not None and \
                        _s.get("tw_expires") == t["expires"]:
                    _s["tw_expired"] = True
        self.time_wait = _keep

    def _expire_fin_wait2_orphans(self):
        """phase63 孤儿 FIN_WAIT2 到期 abort: 表项回收,
        对端 RST 形 (CLOSED/poll 全形/pending
        econnreset, 宿主超时 abort 口径); 未到期不动。
        回回收数。"""
        _keep = []
        _reaped = 0
        for t in self.fin_wait2_orphans:
            if t["expires"] > self.now:
                _keep.append(t)
                continue
            _reaped += 1
            self._preserve_orphan_rx(t, "fin_timeout")
            _peer = self.socks.get(t["peer_sid"])
            if _peer is not None and not _peer.get(
                    "rst_received") and not _peer.get(
                    "fin_final_acked") and not _peer.get(
                    "tw_recorded"):
                _peer["rst_received"] = True
                _peer["peer_fin"] = False
                _peer["peer_fin_closed"] = False
                _peer["peer_closed"] = True
                _peer["queue"] = bytearray()
                if not _peer.get("pending_error"):
                    _peer["pending_error"] = "econnreset"
                self._wake(t["peer_sid"])
        self.fin_wait2_orphans = _keep
        return _reaped

    def _convert_fin_wait2_orphan(self, peer_sid):
        """phase63 孤儿期对端 FIN 到达 (shutdown wr/
        close): 孤儿转 TIME_WAIT 2MSL (主动端 MSL
        登记值), 不等 fin_timeout; 无孤儿回 False。"""
        for t in list(self.fin_wait2_orphans):
            # phase67 FIN 尚在途未投递不提前转
            # TIME_WAIT (对端 close 亦然, 投递后
            # peer_gone/重传 abort 面处置)
            if t["peer_sid"] == peer_sid and not t.get(
                    "fin_delivery_pending"):
                self.fin_wait2_orphans.remove(t)
                # phase69 转 TIME_WAIT/LAST_ACK 消亡
                # 前未读孤儿字节入回放日志不消亡
                self._preserve_orphan_rx(
                    t, "time_wait" if t.get(
                        "tw_on_peer_fin", True)
                    else "last_ack_close")
                # phase65 LAST_ACK 孤儿 (被动端) 对端
                # close 消亡不入 TIME_WAIT 不占 2MSL
                if t.get("tw_on_peer_fin", True):
                    self.time_wait.append(
                        {"addr": t["addr"], "sid": t["sid"],
                         "expires": self.now
                         + 2 * t["msl"]})
                return True
        return False

    def _prune_keep_by_sid(self):
        """phase74 逐条保留端映射自动清: sid 已
        无活 socket/孤儿/回放日志条目引用即删
        映射, sid 复用/预埋未来 sid 不继承陈旧
        保留端; 仍有引用面逐字保留。"""
        _live = set(self.socks)
        _live.update(t["sid"] for t in
                     self.fin_wait2_orphans)
        _live.update(x["sid"] for x in
                     self.orphan_rx_replay_log)
        self.orphan_rx_replay_hard_bytes_keep_by_sid = {
            _k: _v for _k, _v in
            self.orphan_rx_replay_hard_bytes_keep_by_sid
            .items() if _k in _live}

    def _prune_orphan_rx_replay(self):
        """phase70 回放日志回收单源: 先按模型时钟
        过期 (at+ttl<=now, ttl=0 不过期), 再按
        条数/字节上限淘汰最旧; 最新一条永不淘汰
        (单条超字节上限保留并登记超限面, 不截
        数据冒充完整)。回 (淘汰, 过期) 本轮数。"""
        _exp = 0
        _ttl = self.orphan_rx_replay_ttl_s
        if _ttl:
            _keep = []
            for x in self.orphan_rx_replay_log:
                if x["at"] + _ttl <= self.now:
                    _exp += 1
                else:
                    _keep.append(x)
            self.orphan_rx_replay_log = _keep
            self.orphan_rx_replay_expired += _exp
        _ev = 0
        while len(self.orphan_rx_replay_log) > 1 and (
                (self.orphan_rx_replay_max_entries
                 and len(self.orphan_rx_replay_log)
                 > self.orphan_rx_replay_max_entries)
                or (self.orphan_rx_replay_max_bytes
                    and sum(x["queued"] for x in
                            self.orphan_rx_replay_log)
                    > self.orphan_rx_replay_max_bytes)):
            self.orphan_rx_replay_log.pop(0)
            _ev += 1
        self.orphan_rx_replay_evicted += _ev
        # phase71 硬字节上限: 淘汰后仍超限 (单条
        # 超限) 截断保留头 max_bytes, 截掉字节
        # 登记 truncated_bytes 不冒充完整, 总量
        # 恒 <= max_bytes; 软面不截, 超限量由
        # _replay_over_bytes 真面登记
        if self.orphan_rx_replay_hard_bytes and \
                self.orphan_rx_replay_max_bytes:
            _cap = self.orphan_rx_replay_max_bytes
            while sum(x["queued"] for x in
                      self.orphan_rx_replay_log) \
                    > _cap and \
                    self.orphan_rx_replay_log:
                _x = self.orphan_rx_replay_log[-1]
                _over = sum(
                    x["queued"] for x in
                    self.orphan_rx_replay_log) - _cap
                _cut = min(_over, _x["queued"])
                # phase72 保留端: head 截尾 (旧口径)
                # / tail 截头保留最新尾部, 分别登记
                if _x.get("hard_bytes_keep",
                          self
                          .orphan_rx_replay_hard_bytes_keep) \
                        == "tail":
                    _x["data"] = _x["data"][_cut:]
                    _x["truncated_head_bytes"] = \
                        _x.get("truncated_head_bytes",
                               0) + _cut
                else:
                    _x["data"] = _x["data"][
                        :_x["queued"] - _cut]
                    _x["truncated_tail_bytes"] = \
                        _x.get("truncated_tail_bytes",
                               0) + _cut
                _x["queued"] -= _cut
                _x["truncated_bytes"] = _x.get(
                    "truncated_bytes", 0) + _cut
                if not _x["queued"]:
                    self.orphan_rx_replay_log.pop()
        # phase74 回收后清无引用 sid 映射
        self._prune_keep_by_sid()
        return _ev, _exp

    def _replay_over_bytes(self):
        # phase71 软面超限量真面 (硬面恒 0)
        if not self.orphan_rx_replay_max_bytes:
            return 0
        return max(0, sum(
            x["queued"] for x in
            self.orphan_rx_replay_log)
            - self.orphan_rx_replay_max_bytes)

    def orphan_rx_replay_configure(
            self, cred, max_entries=None,
            max_bytes=None, ttl_s=None,
            hard_bytes=None, hard_bytes_keep=None,
            hard_bytes_keep_by_sid=None):
        """phase70 回放日志上限/过期配置面 (模型
        诊断面): 给定面校验后生效并立即回收,
        未给面不变; 0=该面不限, 负/非数/bool
        einval 不部分生效。回配置+计数真面。"""
        for _v in (max_entries, max_bytes):
            if _v is not None and (
                    not isinstance(_v, int)
                    or isinstance(_v, bool) or _v < 0):
                raise RootError(
                    "einval",
                    "orphan_rx_replay_configure cap")
        if ttl_s is not None and (
                not isinstance(ttl_s, (int, float))
                or isinstance(ttl_s, bool)
                or ttl_s < 0):
            raise RootError(
                "einval",
                "orphan_rx_replay_configure ttl_s")
        if hard_bytes is not None and not isinstance(
                hard_bytes, bool):
            raise RootError(
                "einval",
                "orphan_rx_replay_configure hard_bytes")
        # phase72 保留端坏值整拒不部分生效
        if hard_bytes_keep is not None and \
                hard_bytes_keep not in ("head", "tail"):
            raise RootError(
                "einval",
                "orphan_rx_replay_configure "
                "hard_bytes_keep")
        # phase73 逐条保留端坏值整拒不部分生效
        if hard_bytes_keep_by_sid is not None and (
                not isinstance(
                    hard_bytes_keep_by_sid, dict)
                or any(not isinstance(_k, int)
                       or isinstance(_k, bool)
                       or _v not in ("head", "tail")
                       for _k, _v in
                       hard_bytes_keep_by_sid.items())):
            raise RootError(
                "einval",
                "orphan_rx_replay_configure "
                "hard_bytes_keep_by_sid")
        proof = self.policy.check_access(
            cred.context, cred.context, "process",
            ("setattr",),
            op="socket_orphan_rx_replay_configure")
        if max_entries is not None:
            self.orphan_rx_replay_max_entries = \
                max_entries
        if max_bytes is not None:
            self.orphan_rx_replay_max_bytes = max_bytes
        if ttl_s is not None:
            self.orphan_rx_replay_ttl_s = ttl_s
        if hard_bytes is not None:
            self.orphan_rx_replay_hard_bytes = \
                hard_bytes
        if hard_bytes_keep is not None:
            self.orphan_rx_replay_hard_bytes_keep = \
                hard_bytes_keep
        if hard_bytes_keep_by_sid is not None:
            self.orphan_rx_replay_hard_bytes_keep_by_sid \
                = dict(hard_bytes_keep_by_sid)
            # phase73 存量条目逐条改保留端后回收
            for _x in self.orphan_rx_replay_log:
                if _x["sid"] in \
                        hard_bytes_keep_by_sid:
                    _x["hard_bytes_keep"] = \
                        hard_bytes_keep_by_sid[
                            _x["sid"]]
        _ev, _exp = self._prune_orphan_rx_replay()
        return {
            "max_entries":
                self.orphan_rx_replay_max_entries,
            "max_bytes":
                self.orphan_rx_replay_max_bytes,
            "ttl_s": self.orphan_rx_replay_ttl_s,
            "entries": len(self.orphan_rx_replay_log),
            "bytes": sum(
                x["queued"]
                for x in self.orphan_rx_replay_log),
            "evicted": self.orphan_rx_replay_evicted,
            "expired": self.orphan_rx_replay_expired,
            # phase71 硬/软超限真面
            "hard_bytes":
                self.orphan_rx_replay_hard_bytes,
            "over_bytes": self._replay_over_bytes(),
            "oversize_entries": sum(
                1 for x in self.orphan_rx_replay_log
                if self.orphan_rx_replay_max_bytes
                and x["queued"]
                > self.orphan_rx_replay_max_bytes),
            "truncated_bytes": sum(
                x.get("truncated_bytes", 0)
                for x in self.orphan_rx_replay_log),
            # phase72 保留端/截头截尾分账真面
            "hard_bytes_keep":
                self.orphan_rx_replay_hard_bytes_keep,
            "hard_bytes_keep_by_sid": dict(
                self
                .orphan_rx_replay_hard_bytes_keep_by_sid),
            "truncated_head_bytes": sum(
                x.get("truncated_head_bytes", 0)
                for x in self.orphan_rx_replay_log),
            "truncated_tail_bytes": sum(
                x.get("truncated_tail_bytes", 0)
                for x in self.orphan_rx_replay_log),
            "pruned_evicted": _ev,
            "pruned_expired": _exp}, proof

    def _preserve_orphan_rx(self, t, reason):
        """phase69 孤儿消亡字节保全单源: 未读队列/
        dropped/段数/drained 入回放日志 (有字节或
        有 dropped 才记), 队列清零防重复保全。"""
        _q = bytes(t.get("rx_queue", b""))
        if not _q and not t.get("rx_dropped"):
            return False
        self.orphan_rx_replay_log.append({
            "sid": t["sid"], "peer_sid": t["peer_sid"],
            "addr": t.get("addr"), "data": _q,
            "queued": len(_q),
            "dropped": t.get("rx_dropped", 0),
            "segments": t.get("rx_segments", 0),
            "drained": t.get("rx_drained", 0),
            "reason": reason, "at": self.now,
            "truncated_bytes": 0,
            "truncated_head_bytes": 0,
            "truncated_tail_bytes": 0,
            # phase73 入日志盖逐条保留端
            "hard_bytes_keep":
                self
                .orphan_rx_replay_hard_bytes_keep_by_sid
                .get(t["sid"],
                     self
                     .orphan_rx_replay_hard_bytes_keep)})
        t["rx_queue"] = bytearray()
        # phase70 入日志即按上限/过期回收有界
        self._prune_orphan_rx_replay()
        return True

    def orphan_rx_drain(self, cred, sid,
                        max_bytes=None):
        """phase69 孤儿接收队列读面 (模型诊断面,
        孤儿无应用不冒充应用已读): 按字节序取走
        至多 max_bytes (缺省全取), 释放 cap 供对端
        续发, drained 记账; 无孤儿 enoent, 坏
        max_bytes einval 不动队列。只放行。"""
        if max_bytes is not None and (
                not isinstance(max_bytes, int)
                or isinstance(max_bytes, bool)
                or max_bytes <= 0):
            raise RootError(
                "einval", "orphan_rx_drain max_bytes")
        for t in self.fin_wait2_orphans:
            if t["sid"] == sid:
                proof = self.policy.check_access(
                    cred.context, cred.context,
                    "process", ("getattr",),
                    op="socket_orphan_rx_drain")
                _q = t.setdefault(
                    "rx_queue", bytearray())
                _n = len(_q) if max_bytes is None \
                    else min(max_bytes, len(_q))
                _data = bytes(_q[:_n])
                del _q[:_n]
                t["rx_drained"] = t.get(
                    "rx_drained", 0) + _n
                return {"data": _data,
                        "queued": len(_q),
                        "dropped": t.get(
                            "rx_dropped", 0),
                        "drained": t["rx_drained"],
                        "segments": t.get(
                            "rx_segments", 0)}, proof
        raise RootError("enoent", "orphan %s" % sid)

    def orphan_rx_replay(self, cred, sid=None):
        """phase69 孤儿消亡字节回放面: 回日志副本
        (sid 给定只回该孤儿), 原日志不消费。"""
        proof = self.policy.check_access(
            cred.context, cred.context, "process",
            ("getattr",), op="socket_orphan_rx_replay")
        # phase70 回放读前先过期回收, 不回陈旧条目
        self._prune_orphan_rx_replay()
        return [dict(x) for x in
                self.orphan_rx_replay_log
                if sid is None or x["sid"] == sid], proof

    def inject_segment(self, cred, sid, seq=None,
                       tsval=None, rst=False, syn=False,
                       ack=None, fin=False, data=None):
        """phase43 入线段探针 (对端发来): PAWS 旧
        TSval 段/RST 真丢弃+挑战 ACK (限速), RST
        只认精确 rcv_nxt seq (窗内非精确挑战 ACK,
        窗外静默丢弃), 窗口外数据段挑战 ACK 不入队
        不推进 ts_recent; 精确 RST 真 reset (队列清/
        pending econnreset/双向 send 拒)。seq 缺省
        rcv_nxt, tsval 缺省对端当前 TSval (协商时);
        未协商带 tsval 响亮拒。回 (结果, proof)。
        phase44 SYN 入线 (RFC5961 盲 SYN 形): 已同步
        连接窗内 SYN (含精确 rcv_nxt) 一律丢弃+挑战
        ACK 不 reset 不推进 ts_recent, 窗外静默丢弃
        (模型口径同 RST 窗外); syn+rst 同置响亮拒。
        phase45 盲 ACK 入线 (RFC5961 形): ack>snd_nxt
        确认未发数据一律丢弃+挑战 ACK (reason=
        blind_ack), 不推进 snd_una/ts_recent; ack<=
        snd_nxt (含旧 dup ACK) 接受不挑战, 探针面不
        重复推进 snd_una (recv 累积 ACK 已推进);
        seq 窗外 ACK 段丢弃+挑战计 ack_out_of_window;
        ack 与 syn/rst 同置响亮拒。
        phase48 seq/ack 32 位 serial 判定: 窗口/盲
        ACK/RST 精确/SYN 窗内全按 mod 2^32 serial 差
        (平坦内部序号跨回绕不误判), 回 rcv_nxt 为
        32 位面; ack 恰 snd_nxt+2^31 serial 差为负
        按旧 ACK 接受 (同内核 after() 口径)。
        phase63 FIN 入线: seq 须 rcv_nxt 精确,
        ESTABLISHED 到达 CLOSE_WAIT, TIME_WAIT
        重传 FIN 刷新 2MSL (最终 ACK 丢失形),
        CLOSE_WAIT 重传计数不改状态; fin 与
        rst/syn/ack 同置响亮拒。"""
        s = self._sock(sid)
        # phase67 对端已 close 成孤儿 (含延迟 FIN
        # 投递后) 入线 ACK/FIN 重传仍可达本端
        _orph_inject67 = any(
            t["peer_sid"] == sid
            for t in self.fin_wait2_orphans)
        if s["kind"] != "tcp" or s.get("listening") \
                or s.get("handshake") \
                or (s.get("peer") not in self.socks
                    and not _orph_inject67):
            raise RootError("einval", "inject_segment state")
        if seq is not None and (
                not isinstance(seq, int)
                or isinstance(seq, bool)
                or not 0 <= seq < (1 << 32)):
            raise RootError("einval", "inject_segment seq")
        if tsval is not None and (
                not isinstance(tsval, int)
                or isinstance(tsval, bool)
                or not 0 <= tsval < (1 << 32)):
            raise RootError("einval", "inject_segment tsval")
        if not isinstance(rst, bool):
            raise RootError("einval", "inject_segment rst")
        if not isinstance(syn, bool) or (syn and rst):
            raise RootError("einval", "inject_segment syn")
        if ack is not None and (
                not isinstance(ack, int)
                or isinstance(ack, bool)
                or not 0 <= ack < (1 << 32)
                or syn or rst):
            raise RootError("einval", "inject_segment ack")
        if not isinstance(fin, bool) or (
                fin and (rst or syn or ack is not None)):
            raise RootError("einval", "inject_segment fin")
        # phase66 FIN+data 同段: data 只随 FIN 入线
        # (seq=数据首, fin_seq=数据尾), 坏形响亮拒
        if data is not None and (
                not fin
                or not isinstance(data, (bytes, bytearray))):
            raise RootError("einval", "inject_segment data")
        data = bytes(data) if data is not None else b""
        if tsval is not None and not s.get("ts_negotiated"):
            raise RootError(
                "einval", "inject_segment tsval unnegotiated")
        proof = self.policy.check_access(
            cred.context, s["label"], s["class"],
            ("setopt",), op="socket_inject_segment")
        peer = self.socks.get(s["peer"], s)
        self._ts_age_expire(s)
        rcv_nxt = self._rcv_nxt(s) & 0xffffffff
        if seq is None:
            seq = rcv_nxt
        if tsval is None and s.get("ts_negotiated"):
            tsval = self._ts_now(peer)
        wnd = s["options"].get("so_rcvbuf", 1048576)
        in_window = 0 <= self._seq_serial_diff(
            seq, rcv_nxt) < wnd
        # PAWS 先于 seq 面: 旧 TSval 段/RST 一律丢弃
        if tsval is not None and s.get("ts_recent") \
                is not None and s["options"].get(
                    "tcp_paws", 1) and \
                self._ts_serial_diff(
                    tsval, s["ts_recent"]) < 0:
            if rst:
                s["rst_dropped"] = \
                    s.get("rst_dropped", 0) + 1
            elif fin:
                s["fin_dropped"] = \
                    s.get("fin_dropped", 0) + 1
            elif syn:
                s["syn_dropped"] = \
                    s.get("syn_dropped", 0) + 1
            elif ack is not None:
                s["blind_ack_dropped"] = \
                    s.get("blind_ack_dropped", 0) + 1
            else:
                s["segment_dropped"] = \
                    s.get("segment_dropped", 0) + 1
            return {"action": "dropped", "reason": "paws",
                    "challenge_ack": self._challenge_ack(
                        s, "paws"),
                    "rcv_nxt": rcv_nxt}, proof
        if fin:
            # phase66 FIN+data 同段重传: seq=数据首
            # (peer_fin_seq-data_len) 同段再达不重复
            # 入队, 计重传不改状态
            if s.get("peer_fin") and \
                    s.get("peer_fin_seq") is not None and \
                    seq == (s["peer_fin_seq"] - s.get(
                        "peer_fin_data_len", 0)) \
                    & 0xffffffff:
                s["fin_retransmits"] = \
                    s.get("fin_retransmits", 0) + 1
                if s["shutdown_wr"] and \
                        s.get("tw_recorded") and \
                        not s.get("tw_expired"):
                    _exp = self.now + 2 * self._msl(s)
                    s["tw_expires"] = _exp
                    for t in self.time_wait:
                        if t["sid"] == sid:
                            t["expires"] = _exp
                return {"action": "accepted",
                        "reason": "fin_retransmit",
                        "challenge_ack": False,
                        "data_len": 0,
                        "peer_fin_seq":
                            s["peer_fin_seq"],
                        "rcv_nxt": rcv_nxt}, proof
            # phase63 FIN seq 精确才接受; 窗内非精确
            # 挑战 ACK, 窗外静默丢弃同 RST 口径
            if seq != rcv_nxt:
                s["fin_dropped"] = \
                    s.get("fin_dropped", 0) + 1
                if in_window:
                    return {"action": "dropped",
                            "reason": "fin_seq",
                            "challenge_ack":
                                self._challenge_ack(
                                    s, "fin_seq"),
                            "rcv_nxt": rcv_nxt}, proof
                return {"action": "dropped",
                        "reason": "out_of_window",
                        "challenge_ack": False,
                        "rcv_nxt": rcv_nxt}, proof
            if s.get("peer_fin"):
                # TIME_WAIT/CLOSE_WAIT 重传 FIN: 前者
                # 刷新 2MSL 表项与活面到期单源
                s["fin_retransmits"] = \
                    s.get("fin_retransmits", 0) + 1
                if s["shutdown_wr"] and \
                        s.get("tw_recorded") and \
                        not s.get("tw_expired"):
                    _exp = self.now + 2 * self._msl(s)
                    s["tw_expires"] = _exp
                    for t in self.time_wait:
                        if t["sid"] == sid:
                            t["expires"] = _exp
                return {"action": "accepted",
                        "reason": "fin_retransmit",
                        "challenge_ack": False,
                        "rcv_nxt": rcv_nxt}, proof
            s["peer_fin"] = True
            # phase65 入线 FIN 序号同源登记; 本端 FIN
            # 已确认的主动端入 TIME_WAIT 登记, 未确认
            # 时 CLOSING 驻留等 FIN ACK 不提前登记。
            # phase66 FIN+data: 数据真入队可读,
            # fin_seq=数据尾 (rcv_nxt+len), rcv 期望
            # 同步推进不冒充未达
            if data:
                s["queue"] += data
            s["peer_fin_data_len"] = len(data)
            s["peer_fin_seq"] = self._rcv_nxt(s) + len(data)
            if data:
                s["rcv_expected"] = s["peer_fin_seq"]
            if s["shutdown_wr"] and s.get("active_closer") \
                    and not self._fin_unacked(s):
                self._register_time_wait(s, sid)
            self._wake(sid)
            return {"action": "accepted",
                    "reason": "fin",
                    "challenge_ack": False,
                    "data_len": len(data),
                    "peer_fin_seq": s["peer_fin_seq"],
                    "rcv_nxt": rcv_nxt}, proof
        if syn:
            s["syn_dropped"] = s.get("syn_dropped", 0) + 1
            if in_window:
                return {"action": "dropped",
                        "reason": "syn",
                        "challenge_ack":
                            self._challenge_ack(s, "syn"),
                        "rcv_nxt": rcv_nxt}, proof
            s["syn_out_of_window"] = \
                s.get("syn_out_of_window", 0) + 1
            return {"action": "dropped",
                    "reason": "out_of_window",
                    "challenge_ack": False,
                    "rcv_nxt": rcv_nxt}, proof
        if ack is not None:
            if not in_window:
                s["blind_ack_dropped"] = \
                    s.get("blind_ack_dropped", 0) + 1
                s["ack_out_of_window"] = \
                    s.get("ack_out_of_window", 0) + 1
                return {"action": "dropped",
                        "reason": "out_of_window",
                        "challenge_ack":
                            self._challenge_ack(
                                s, "out_of_window"),
                        "ack": ack,
                        "rcv_nxt": rcv_nxt}, proof
            # phase65 FIN ACK: ack 恰 fin_seq+1 (32 位
            # 面) 确认 FIN 本身, 非盲 ACK; 主动端双
            # FIN 入 TIME_WAIT 登记, 被动端最终 ACK
            # 直达 CLOSED; ack=fin_seq 只确认数据
            if self._fin_unacked(s) and ack == (
                    s["fin_seq"] + 1) & 0xffffffff:
                s["fin_acked"] = True
                s["fin_ack_at"] = self.now
                s["ack_accepted"] = \
                    s.get("ack_accepted", 0) + 1
                if s.get("peer_fin"):
                    if s.get("active_closer"):
                        self._register_time_wait(s, sid)
                    else:
                        s["fin_final_acked"] = True
                self._wake(sid)
                return {"action": "accepted",
                        "reason": "fin_ack",
                        "challenge_ack": False,
                        "ack": ack,
                        "rcv_nxt": rcv_nxt}, proof
            if self._seq_serial_diff(
                    ack, s.get("snd_nxt", 0)
                    & 0xffffffff) > 0:
                s["blind_ack_dropped"] = \
                    s.get("blind_ack_dropped", 0) + 1
                return {"action": "dropped",
                        "reason": "blind_ack",
                        "challenge_ack":
                            self._challenge_ack(
                                s, "blind_ack"),
                        "ack": ack,
                        "rcv_nxt": rcv_nxt}, proof
            s["ack_accepted"] = \
                s.get("ack_accepted", 0) + 1
            return {"action": "accepted", "reason": "ack",
                    "challenge_ack": False, "ack": ack,
                    "rcv_nxt": rcv_nxt}, proof
        if rst:
            if seq == rcv_nxt:
                s["rst_accepted"] = \
                    s.get("rst_accepted", 0) + 1
                s["rst_received"] = True
                # phase58 精确 RST 接受即 reset: 本端与
                # 对端 Nagle/cork 扣留未达字节双向
                # dropped 记账清 pending, 解 cork/超时
                # 不复活不投递 (非精确/PAWS 丢弃面
                # 不进此分支扣留不动)
                self._drop_held(s, "rst_received")
                self._drop_held(peer, "peer_rst_received")
                s["queue"] = bytearray()
                s["rcv_ooo"] = {}
                s["rcv_expected"] = None
                s["peer_closed"] = True
                s["peer_fin"] = False
                if not s.get("pending_error"):
                    s["pending_error"] = "econnreset"
                self._wake(sid)
                return {"action": "accepted",
                        "reason": "rst",
                        "challenge_ack": False,
                        "rcv_nxt": rcv_nxt}, proof
            s["rst_dropped"] = s.get("rst_dropped", 0) + 1
            if in_window:
                return {"action": "dropped",
                        "reason": "rst_seq",
                        "challenge_ack":
                            self._challenge_ack(s, "rst_seq"),
                        "rcv_nxt": rcv_nxt}, proof
            s["rst_out_of_window"] = \
                s.get("rst_out_of_window", 0) + 1
            return {"action": "dropped",
                    "reason": "out_of_window",
                    "challenge_ack": False,
                    "rcv_nxt": rcv_nxt}, proof
        if not in_window:
            s["segment_dropped"] = \
                s.get("segment_dropped", 0) + 1
            return {"action": "dropped",
                    "reason": "out_of_window",
                    "challenge_ack": self._challenge_ack(
                        s, "out_of_window"),
                    "rcv_nxt": rcv_nxt}, proof
        if tsval is not None and (
                s.get("ts_recent") is None
                or self._ts_serial_diff(
                    tsval, s["ts_recent"]) >= 0):
            self._ts_set_recent(s, tsval)
        return {"action": "accepted", "reason": "in_window",
                "challenge_ack": False,
                "rcv_nxt": rcv_nxt}, proof

    def advance_clock(self, cred, seconds):
        """模型时钟推进: TIME_WAIT 到期回收, 未确认数据超
        RTO 记重传 (字节不重复入队, 对端队列不变)。"""
        if not isinstance(seconds, (int, float)) \
                or seconds < 0:
            raise RootError("einval", "advance_clock")
        proof = self.policy.check_access(
            cred.context, cred.context, "process",
            ("getattr",), op="socket_advance_clock")
        self.now += seconds
        # phase43 PAWS ts_recent 老化到期清 (含完成
        # 队列逐连接 stash, 按监听端老化选项)
        for s in list(self.socks.values()):
            self._ts_age_expire(s)
            for _st in s.get("conn_stash", {}).values():
                self._ts_age_expire(
                    _st, s["options"].get(
                        "tcp_paws_aging_s", 2073600))
        # phase27 BBR min_rtt 过期自动 ProbeRTT
        # (phase31 过期可配 tcp_bbr_probe_rtt_ms,
        # 缺省 10000ms 旧口径): cwnd 压倍数*mss
        # (phase32 倍数可配缺省 4),
        # 下一 RTT 样本重置 min 并退出
        for s in list(self.socks.values()):
            if s["options"].get(
                    "tcp_congestion_algo") == "bbr" \
                    and s.get("bbr_min_rtt_at") is not None \
                    and not s.get("bbr_probe_rtt") \
                    and self.now - s["bbr_min_rtt_at"] >= \
                    s["options"].get(
                        "tcp_bbr_probe_rtt_ms",
                        10000) / 1000:
                s["bbr_probe_rtt"] = True
                _mss = s["options"].get("tcp_mss", 1460)
                _cw = s["options"].get(
                    "tcp_cwnd", 10 * _mss)
                s["options"]["tcp_cwnd"] = min(
                    _cw, s["options"].get(
                        "tcp_bbr_probe_rtt_cwnd_mss", 4)
                    * _mss)
        # phase28 pacing credit 随模型时钟累积:
        # credit += pacing_rate*dt, 上限 cwnd 防久置
        # 后突发超窗; 无 bw 不累积不编造
        _pacing_ready = []
        for s in list(self.socks.values()):
            if s["options"].get("tcp_bbr_pacing") \
                    and s["options"].get(
                        "tcp_congestion_algo") == "bbr":
                _rate = self._bbr_pacing_rate(s)
                if _rate:
                    _mss = s["options"].get(
                        "tcp_mss", 1460)
                    _cap = s["options"].get(
                        "tcp_cwnd", 10 * _mss)
                    _was = s.get("bbr_pacing_credit", 0)
                    s["bbr_pacing_credit"] = min(
                        _cap, _was + _rate * seconds)
                    # phase29 credit 跨过可写门唤醒等待者
                    if _was < 1 <= s["bbr_pacing_credit"]:
                        _sid = self._sid_of(s)
                        _pacing_ready.append(_sid)
                        self._wake(_sid)
        # phase39 延迟 ACK 到期 flush: 按到期时刻
        # (非推进终点) 应用 ACK, RTT 样本含延迟
        # 不含推进跳步; 且先于下方 RTO 判定, 到期
        # ACK 已确认不误记重传
        _ack_flushes = 0
        _target = self.now
        _due = sorted(
            (s["ack_pending_due"], id(s), s)
            for s in list(self.socks.values())
            if s.get("ack_pending_bytes")
            and s.get("ack_pending_due") is not None
            and s["ack_pending_due"] <= _target)
        for _at, _id, _s in _due:
            if _s.get("ack_pending_bytes"):
                self.now = _at
                if self._flush_pending_ack(_s, "timer"):
                    _ack_flushes += 1
        self.now = _target
        # phase41 cork 超时到期放行: 按到期时刻应用,
        # 先于 RTO 判定; 无 MORE 结尾久置不悬空
        _cork_flushes = 0
        _cdue = sorted(
            (s["cork_due"], id(s), s)
            for s in list(self.socks.values())
            if s.get("held_kind") == "cork"
            and s.get("nagle_buf")
            and s.get("cork_due") is not None
            and s["cork_due"] <= _target)
        for _at, _id, _s in _cdue:
            if _s.get("held_kind") == "cork" \
                    and _s.get("nagle_buf"):
                self.now = _at
                if self._flush_held(
                        self._sid_of(_s), "timeout",
                        force_cork=True):
                    _cork_flushes += 1
        self.now = _target
        before = len(self.time_wait)
        self._expire_time_wait()
        # phase63 孤儿 FIN_WAIT2 超时 abort 回收计数
        _orphan_reaped = self._expire_fin_wait2_orphans()
        retx = 0
        syn_retx = 0
        for s in list(self.socks.values()):
            # phase18 SYN 重传: 指数退避 RTO/2RTO/4RTO
            # (phase33 RTO/重试上限可配, 缺省 1s/3 次
            # 旧口径), 超上限 etimedout 关握手
            # (对端 SYN_RECV 同清)
            if s.get("handshake") == "SYN_SENT" and \
                    s.get("syn_next_at") is not None and \
                    self.now >= s["syn_next_at"]:
                if s.get("syn_retries", 0) >= s["options"].get(
                        "tcp_syn_retries_max", 3):
                    peer = self.socks.get(s["peer"])
                    if peer is not None:
                        q = peer.get("accept_queue", [])
                        # sid 未知于此循环变量, 按对象身份找
                        for cid in list(q):
                            if self.socks.get(cid) is s:
                                q.remove(cid)
                        if q:
                            peer["peer"] = q[0]
                            peer["handshake"] = "SYN_RECV"
                        elif peer["peer"] is not None and \
                                self.socks.get(
                                    peer["peer"]) is s:
                            peer["peer"] = None
                            peer["handshake"] = None
                    s["peer"] = None
                    s["handshake"] = None
                    s["pending_error"] = "etimedout"
                    s["syn_next_at"] = None
                else:
                    s["syn_retries"] = \
                        s.get("syn_retries", 0) + 1
                    syn_retx += 1
                    # phase34 重传段标记供 Karn 判样本
                    s["rto_sample_retransmitted"] = True
                    s["syn_next_at"] = self.now + \
                        self._syn_interval(
                            s, s["syn_retries"])
            _rto = self._rto(s)
            if s.get("unacked") and \
                    s.get("last_send_at") is not None and \
                    self.now - s["last_send_at"] >= _rto:
                n = int((self.now - s["last_send_at"])
                        // _rto)
                s["retransmits"] = s.get("retransmits", 0) + n
                s["rto_sample_retransmitted"] = True
                # phase37 RTO 重传污全部未确认段区间
                for _g in s.get("segments", []):
                    _lo = max(_g["seq"],
                              s.get("snd_una", 0))
                    if _g["seq"] + _g["len"] > _lo:
                        _g["retxed"] = True
                        self._karn_mark_retx(
                            s, _lo, _g["seq"] + _g["len"])
                s["last_send_at"] = self.now
                retx += n
                # phase19 RTO 补真丢包洞 (乱序按序释放)
                peer = self.socks.get(s.get("peer"))
                if peer is not None:
                    _tok = self._swap_stash(
                        peer, self._sid_of(s))
                    try:
                        self._deliver_lost(s, peer)
                    finally:
                        self._unswap_stash(peer, _tok)
                # phase18/19 RTO 窗响应 (reno/cubic)
                self._congestion_loss(s, rto=True)
        # phase65 FIN 未确认 RTO 重传 (活 socket 与
        # close 后孤儿同面): 逐 RTO 计数, FIN ACK
        # 到达即停; 字节不重复入队不冒充对端收到。
        # phase66 退避显式开启间隔 RTO*2^exp (上限
        # tcp_rto_max_s 夹), 重传达 tcp_fin_retries_max
        # (缺省 15) 后下一截止 abort: 活 socket
        # CLOSED/etimedout + 对端 RST 形, 孤儿表项
        # 消亡不入 TIME_WAIT 地址释放
        _fin_retx = 0
        _fin_aborted = 0
        _target70 = self.now
        for s in list(self.socks.values()):
            # phase70 活 socket FIN 估计联动逐事件序
            # (同 phase69 孤儿面): 大步跨多截止时
            # 每截止先按该时刻估计 RTO 重算截止
            # 再判重传/abort, 重传后下一间隔亦按
            # 事件时刻估计, 不按推进终点一次算;
            # 截止未到期终点评估一次 (收缩提前到
            # 已过期回事件序不漏重传)。估计器关
            # 旧口径逐字不变。
            def _eval_live70(at, kind="event_endpoint", s=s):
                # phase75 样本已老化整清亦评估:
                # 间隔回配置 RTO 的重算计 aging
                if not s["options"].get(
                        "tcp_rto_estimator") \
                        or s.get("fin_next_retx") is None:
                    return False
                self.now = at
                _exp75 = s.get("estimator_expired", 0)
                _iv = self._fin_interval(
                    self._rto(s),
                    s.get("fin_retx_exp", 0),
                    s["options"].get(
                        "tcp_fin_retx_backoff"),
                    s["options"].get(
                        "tcp_rto_max_s", 0))
                _new = s.get(
                    "fin_last_tx_at", at) + _iv
                if abs(_new - s["fin_next_retx"]) \
                        <= 1e-12:
                    return False
                s["fin_current_interval"] = _iv
                s["fin_next_retx"] = _new
                self._note_fin_reschedule(
                    s, at, s.get("fin_last_tx_at", at),
                    self._event_deadline_source(
                        s["options"], _exp75,
                        s.get("estimator_expired", 0),
                        s.get("srtt_ms") is not None,
                        kind))
                return True
            _guard70 = 0
            for _pass70 in range(1000):
                while self._fin_unacked(s) and \
                        s.get("fin_next_retx") \
                        is not None \
                        and s["fin_next_retx"] \
                        <= _target70:
                    _guard70 += 1
                    if _guard70 > 100000:
                        break
                    _event70 = s["fin_next_retx"]
                    if _eval_live70(_event70, "event_deadline"):
                        if s["fin_next_retx"] \
                                > _event70 + 1e-9:
                            continue
                        _event70 = s["fin_next_retx"]
                    self.now = _event70
                    if s.get("fin_retransmits_out",
                             0) >= s["options"].get(
                            "tcp_fin_retries_max", 15):
                        s["fin_aborted"] = True
                        s["fin_next_retx"] = None
                        if not s.get("pending_error"):
                            s["pending_error"] = \
                                "etimedout"
                        _fin_aborted += 1
                        self._fin_abort_peer(
                            s.get("peer"))
                        self._wake(self._sid_of(s))
                        break
                    s["fin_retransmits_out"] = \
                        s.get("fin_retransmits_out",
                              0) + 1
                    s["fin_retx_exp"] = \
                        s.get("fin_retx_exp", 0) + 1
                    # phase67 重传时刻=到期截止 (非
                    # 推进终点), 供估计联动重算基点
                    s["fin_last_tx_at"] = _event70
                    s["fin_current_interval"] = \
                        self._fin_interval(
                            self._rto(s),
                            s["fin_retx_exp"],
                            s["options"].get(
                                "tcp_fin_retx_backoff"),
                            s["options"].get(
                                "tcp_rto_max_s", 0))
                    s["fin_next_retx"] = _event70 \
                        + s["fin_current_interval"]
                    _fin_retx += 1
                if not self._fin_unacked(s) \
                        or s.get("fin_next_retx") is None:
                    break
                if not _eval_live70(_target70):
                    break
                if s["fin_next_retx"] > _target70:
                    break
            self.now = _target70
        # phase70 时钟推进后回放日志过期回收
        self._prune_orphan_rx_replay()
        _orphans66 = []
        _target69 = self.now
        for t in self.fin_wait2_orphans:
            # phase69 孤儿估计联动逐事件序: 大步推进
            # 跨多截止时, 每个截止时刻先按该时刻
            # 估计 RTO 重算截止 (老化/半衰期衰减),
            # 再判重传/abort, 不按推进终点 RTO
            # 一次重算全部 (phase68 终点口径退役);
            # 无截止到期时终点评估一次同 phase68
            def _eval_est69(at, kind="event_endpoint"):
                _est = t.get("fin_est")
                if not _est or t.get(
                        "fin_next_retx") is None:
                    return False
                self.now = at
                _exp75 = _est.get(
                    "estimator_expired", 0)
                _pseudo = {
                    "options": dict(_est["options"]),
                    "srtt_ms": _est["srtt_ms"],
                    "rttvar_ms": _est["rttvar_ms"],
                    "srtt_at": _est["srtt_at"],
                    "estimator_expired": _est.get(
                        "estimator_expired", 0)}
                _rto = self._rto(_pseudo)
                _est["srtt_ms"] = _pseudo["srtt_ms"]
                _est["rttvar_ms"] = \
                    _pseudo["rttvar_ms"]
                _est["srtt_at"] = _pseudo["srtt_at"]
                _est["estimator_expired"] = \
                    _pseudo["estimator_expired"]
                if _rto == t.get("fin_rto"):
                    return False
                t["fin_rto"] = _rto
                _iv = self._fin_interval(
                    _rto, t.get("fin_retx_exp", 0),
                    t.get("fin_retx_backoff"),
                    t.get("fin_rto_max", 0))
                _new = t.get("fin_last_tx_at", at) + _iv
                if _new == t["fin_next_retx"]:
                    return False
                t["fin_next_retx"] = _new
                self._note_fin_reschedule(
                    t, at, t.get("fin_last_tx_at", at),
                    self._event_deadline_source(
                        _est["options"], _exp75,
                        _est.get("estimator_expired", 0),
                        _est.get("srtt_ms") is not None,
                        kind))
                return True
            _dead66 = False
            _guard69 = 0
            for _pass69 in range(1000):
                while t.get("fin_next_retx") is not None \
                        and t["fin_next_retx"] <= _target69:
                    _guard69 += 1
                    if _guard69 > 100000:
                        break
                    _event69 = t["fin_next_retx"]
                    if _eval_est69(_event69, "event_deadline"):
                        # 估计变化顺延截止: 新截止未到
                        # 不重传, 回到事件序再评估; 提前
                        # 截止按新时刻到期处置
                        if t["fin_next_retx"] \
                                > _event69 + 1e-9:
                            continue
                        _event69 = t["fin_next_retx"]
                    self.now = _event69
                    if t.get("fin_retransmits_out", 0) >= \
                            t.get("fin_retries_max", 15):
                        _dead66 = True
                        _fin_aborted += 1
                        self._preserve_orphan_rx(
                            t, "fin_retries_abort")
                        self._fin_abort_peer(t["peer_sid"])
                        break
                    t["fin_retransmits_out"] = \
                        t.get("fin_retransmits_out", 0) + 1
                    t["fin_retx_exp"] = \
                        t.get("fin_retx_exp", 0) + 1
                    t["fin_last_tx_at"] = _event69
                    t["fin_next_retx"] = _event69 \
                        + self._fin_interval(
                            t.get("fin_rto", self.RTO),
                            t["fin_retx_exp"],
                            t.get("fin_retx_backoff"),
                            t.get("fin_rto_max", 0))
                    _fin_retx += 1
                if _dead66:
                    break
                # 终点评估: 截止未到期亦按终点估计
                # 顺延/提前 (phase68 面保留); 提前到
                # 已过期则回事件序处置不漏重传
                if not _eval_est69(_target69):
                    break
                if t.get("fin_next_retx") is None \
                        or t["fin_next_retx"] > _target69:
                    break
            if not _dead66:
                _orphans66.append(t)
            self.now = _target69
        self.fin_wait2_orphans = _orphans66
        return {"now": self.now,
                "fin_retransmits": _fin_retx,
                "fin_aborted": _fin_aborted,
                "fin_wait2_orphans_reaped": _orphan_reaped,
                "time_wait_reaped": before - len(self.time_wait),
                "retransmits": retx,
                "syn_retransmits": syn_retx,
                "delayed_ack_flushes": _ack_flushes,
                "cork_flushes": _cork_flushes,
                "pacing_ready": _pacing_ready}, proof

    def tcp_state(self, cred, sid):
        """TCP 状态面: LISTEN/ESTABLISHED/CLOSE_WAIT/
        FIN_WAIT2/TIME_WAIT/CLOSED, 由真标志推导不编造。"""
        s = self._sock(sid)
        proof = self.policy.check_access(
            cred.context, s["label"], s["class"],
            ("getopt",), op="socket_tcp_state")
        self._expire_time_wait()  # phase62 到期懒回收
        if s.get("listen_shutdown") \
                or s.get("rst_received") \
                or s.get("fin_final_acked") \
                or s.get("fin_aborted") \
                or s.get("tw_expired"):
            # phase54 shutdown 停听面状态消失形 CLOSED;
            # phase59 RST 已接受接收端同 CLOSED
            # (非 CLOSE_WAIT 幽灵半关形); phase62
            # 最终 ACK 到达/TIME_WAIT 到期同 CLOSED
            state = "CLOSED"
        elif s.get("handshake"):  # phase18 SYN_SENT/SYN_RECV
            state = s["handshake"]
        elif s.get("peer_fin_closed"):
            # phase61 FIN close 序面: 未 wr CLOSE_WAIT,
            # wr 先于 close 双 FIN TIME_WAIT; phase62
            # close 后 wr 最终 ACK 同步 CLOSED (上方
            # fin_final_acked 面), LAST_ACK 不驻留
            if not s["shutdown_wr"]:
                state = "CLOSE_WAIT"
            elif self._fin_unacked(s):
                # phase65 双 FIN 本端 FIN 未确认:
                # 主动端 CLOSING/被动端 LAST_ACK
                state = "CLOSING" if s.get(
                    "active_closer") else "LAST_ACK"
            else:
                state = "TIME_WAIT"
        elif s["peer"] is None:
            # phase18 已连接的 listen 端回 ESTABLISHED 面,
            # 无 peer 才 LISTEN/CLOSED
            state = "LISTEN" if s["listening"] else "CLOSED"
        elif s["shutdown_wr"] and s.get("peer_fin"):
            state = ("CLOSING" if s.get("active_closer")
                     else "LAST_ACK") \
                if self._fin_unacked(s) else "TIME_WAIT"
        elif s["shutdown_wr"]:
            # phase65 FIN 未确认 FIN_WAIT1, 已确认
            # 或缺省旧语义 FIN_WAIT2
            state = "FIN_WAIT1" \
                if self._fin_unacked(s) else "FIN_WAIT2"
        elif s.get("peer_fin") or (
                s.get("peer_closed") and not
                self._fin_pending_orphan_for(sid)):
            # phase67 延迟 FIN 孤儿在途对端未达
            # 不提前 CLOSE_WAIT
            state = "CLOSE_WAIT"
        else:
            state = "ESTABLISHED"
        return state, proof

    def tcp_info(self, cred, sid):
        """窗口/未确认/重传计数真面 (模型 RTO/MSL)。"""
        s = self._sock(sid)
        state, proof = self.tcp_state(cred, sid)
        mss = s["options"].get("tcp_mss", 1460)
        sack_acked = sum(g["len"] for g in
                         s.get("segments", []) if g["sacked"])
        # phase75 保留端映射读面先清无引用陈旧
        # sid (无回收事件亦不回陈旧映射)
        self._prune_keep_by_sid()
        # phase36 半衰期有效估计真面 (过期整清优先)
        self._estimator_expire(s)
        self._ts_age_expire(s)  # phase43 懒老化
        _es, _ev, _ew = self._estimator_effective(s)
        return {"state": state,
                # phase62 最终 ACK/TIME_WAIT 到期真面
                "fin_final_acked": bool(
                    s.get("fin_final_acked")),
                "time_wait_expires_in": (
                    max(0.0, s["tw_expires"] - self.now)
                    if s.get("tw_expires") is not None
                    and not s.get("tw_expired") else None),
                # phase63 fin_timeout/孤儿到期 (对端面)/
                # FIN 重传计数真面
                "fin_timeout": self._fin_timeout(s),
                "fin_wait2_orphan_expires_in": next(
                    (max(0.0, t["expires"] - self.now)
                     for t in self.fin_wait2_orphans
                     if t["peer_sid"] == sid), None),
                "fin_retransmits":
                    s.get("fin_retransmits", 0),
                # phase64 本端数据 abort 孤儿计数真面
                "fin_wait2_orphan_aborted":
                    s.get("fin_wait2_orphan_aborted", 0),
                # phase65 FIN seq/ack 真面 (缺省关
                # fin_seq/peer_fin_seq 为 None 不冒充)
                "fin_seq_ack": int(
                    self._fin_seq_ack_on(s)),
                "fin_seq": s.get("fin_seq"),
                "fin_seq32": (s["fin_seq"] & 0xffffffff
                              if s.get("fin_seq")
                              is not None else None),
                "fin_acked": bool(s.get("fin_acked")),
                "peer_fin_seq": s.get("peer_fin_seq"),
                "fin_retransmits_out":
                    s.get("fin_retransmits_out", 0),
                # phase66 FIN 退避/上限/abort/延迟投递/
                # FIN+data 真面 (缺省旧口径不冒充)
                "fin_retries_max": s["options"].get(
                    "tcp_fin_retries_max", 15),
                "fin_retx_backoff": s["options"].get(
                    "tcp_fin_retx_backoff", 0),
                "fin_aborted": bool(s.get("fin_aborted")),
                "fin_next_retx_in": (
                    max(0.0, s["fin_next_retx"] - self.now)
                    if self._fin_unacked(s) and
                    s.get("fin_next_retx") is not None
                    else None),
                "fin_delivery_pending": bool(
                    s.get("fin_delivery_pending")),
                "peer_fin_data_len": s.get(
                    "peer_fin_data_len", 0),
                # phase67 FIN+data 出线/估计联动/
                # 延迟孤儿真面 (缺省不冒充)
                "fin_data_len": s.get("fin_data_len", 0),
                "fin_data_seq": s.get("fin_data_seq"),
                "fin_coalesced": bool(
                    s.get("fin_coalesced")),
                "peer_fin_data_seq": s.get(
                    "peer_fin_data_seq"),
                "fin_current_interval": s.get(
                    "fin_current_interval"),
                "fin_reschedules": s.get(
                    "fin_reschedules", 0),
                # phase71 重算事件/固定点分账真面
                "fin_reschedule_events": s.get(
                    "fin_reschedule_events", 0),
                "fin_reschedule_fixedpoint_steps":
                    s.get(
                        "fin_reschedule_fixedpoint_steps",
                        0),
                # phase72 重算来源分账真面
                "fin_reschedule_source_sample": s.get(
                    "fin_reschedule_source_sample", 0),
                "fin_reschedule_source_config": s.get(
                    "fin_reschedule_source_config", 0),
                "fin_reschedule_source_event": s.get(
                    "fin_reschedule_source_event", 0),
                # phase73 来源细分真面
                "fin_reschedule_source_sample_manual": s.get(
                    "fin_reschedule_source_sample_manual", 0),
                "fin_reschedule_source_sample_auto": s.get(
                    "fin_reschedule_source_sample_auto", 0),
                "fin_reschedule_source_config_tcp_rto_s": s.get(
                    "fin_reschedule_source_config_tcp_rto_s", 0),
                "fin_reschedule_source_config_tcp_rto_min_s": s.get(
                    "fin_reschedule_source_config_tcp_rto_min_s", 0),
                "fin_reschedule_source_config_tcp_rto_max_s": s.get(
                    "fin_reschedule_source_config_tcp_rto_max_s", 0),
                "fin_reschedule_source_config_tcp_fin_retx_backoff": s.get(
                    "fin_reschedule_source_config_tcp_fin_retx_backoff", 0),
                "fin_reschedule_source_config_tcp_rto_estimator": s.get(
                    "fin_reschedule_source_config_tcp_rto_estimator", 0),
                "fin_reschedule_source_config_tcp_rto_estimator_idle_s": s.get(
                    "fin_reschedule_source_config_tcp_rto_estimator_idle_s", 0),
                "fin_reschedule_source_config_tcp_rto_estimator_half_life_s": s.get(
                    "fin_reschedule_source_config_tcp_rto_estimator_half_life_s", 0),
                "fin_reschedule_source_config_tcp_rto_granularity_ms": s.get(
                    "fin_reschedule_source_config_tcp_rto_granularity_ms", 0),
                # phase74 event 细分真面
                "fin_reschedule_source_event_deadline": s.get(
                    "fin_reschedule_source_event_deadline", 0),
                "fin_reschedule_source_event_endpoint": s.get(
                    "fin_reschedule_source_event_endpoint", 0),
                # phase75 截止三分真面
                "fin_reschedule_source_event_deadline_aging": s.get(
                    "fin_reschedule_source_event_deadline_aging", 0),
                "fin_reschedule_source_event_deadline_half_life": s.get(
                    "fin_reschedule_source_event_deadline_half_life", 0),
                "fin_reschedule_source_event_deadline_plain": s.get(
                    "fin_reschedule_source_event_deadline_plain", 0),
                # phase76 终点三分真面
                "fin_reschedule_source_event_endpoint_aging": s.get(
                    "fin_reschedule_source_event_endpoint_aging", 0),
                "fin_reschedule_source_event_endpoint_half_life": s.get(
                    "fin_reschedule_source_event_endpoint_half_life", 0),
                "fin_reschedule_source_event_endpoint_plain": s.get(
                    "fin_reschedule_source_event_endpoint_plain", 0),
                # phase68 整批合并段表/孤儿队列真面
                "fin_segments": s.get("fin_segments", 0),
                "fin_segment_table": [
                    dict(x) for x in s.get(
                        "fin_segment_table", [])],
                "peer_fin_segments": s.get(
                    "peer_fin_segments", 0),
                "peer_fin_segment_table": [
                    dict(x) for x in s.get(
                        "peer_fin_segment_table", [])],
                # phase69 段表截尾/孤儿读面回放真面
                "fin_segments_retained": s.get(
                    "fin_segments_retained", 0),
                "fin_segments_truncated": s.get(
                    "fin_segments_truncated", 0),
                "peer_fin_segments_retained": s.get(
                    "peer_fin_segments_retained", 0),
                "peer_fin_segments_truncated": s.get(
                    "peer_fin_segments_truncated", 0),
                # phase70 截尾前缀 run/可回放真面
                "fin_segment_prefix_runs": [
                    dict(x) for x in s.get(
                        "fin_segment_prefix_runs",
                        [])],
                "peer_fin_segment_prefix_runs": [
                    dict(x) for x in s.get(
                        "peer_fin_segment_prefix_runs",
                        [])],
                "fin_segments_replayable": bool(
                    s.get(
                        "fin_segments_replayable")),
                "peer_fin_segments_replayable": bool(
                    s.get(
                        "peer_fin_segments_replayable")),
                # phase71 前缀 run 淘汰真面
                "fin_segment_prefix_dropped_segments":
                    s.get(
                        "fin_segment_prefix_dropped_segments",
                        0),
                "fin_segment_prefix_dropped_runs":
                    s.get(
                        "fin_segment_prefix_dropped_runs",
                        0),
                "peer_fin_segment_prefix_dropped_segments":
                    s.get(
                        "peer_fin_segment_prefix_dropped_segments",
                        0),
                "peer_fin_segment_prefix_dropped_runs":
                    s.get(
                        "peer_fin_segment_prefix_dropped_runs",
                        0),
                # phase70 回放日志上限/回收真面
                "orphan_rx_replay_entries": len(
                    self.orphan_rx_replay_log),
                "orphan_rx_replay_max_entries":
                    self.orphan_rx_replay_max_entries,
                "orphan_rx_replay_max_bytes":
                    self.orphan_rx_replay_max_bytes,
                "orphan_rx_replay_ttl_s":
                    self.orphan_rx_replay_ttl_s,
                "orphan_rx_replay_evicted":
                    self.orphan_rx_replay_evicted,
                "orphan_rx_replay_expired":
                    self.orphan_rx_replay_expired,
                # phase71 回放硬/软超限真面
                "orphan_rx_replay_hard_bytes":
                    self.orphan_rx_replay_hard_bytes,
                "orphan_rx_replay_over_bytes":
                    self._replay_over_bytes(),
                "orphan_rx_replay_oversize_entries":
                    sum(1 for x in
                        self.orphan_rx_replay_log
                        if self.orphan_rx_replay_max_bytes
                        and x["queued"] > self
                        .orphan_rx_replay_max_bytes),
                "orphan_rx_replay_truncated_bytes":
                    sum(x.get("truncated_bytes", 0)
                        for x in
                        self.orphan_rx_replay_log),
                # phase72 保留端/截头截尾真面
                "orphan_rx_replay_hard_bytes_keep":
                    self.orphan_rx_replay_hard_bytes_keep,
                "orphan_rx_replay_hard_bytes_keep_by_sid":
                    dict(self
                         .orphan_rx_replay_hard_bytes_keep_by_sid),
                "orphan_rx_replay_truncated_head_bytes":
                    sum(x.get("truncated_head_bytes", 0)
                        for x in
                        self.orphan_rx_replay_log),
                "orphan_rx_replay_truncated_tail_bytes":
                    sum(x.get("truncated_tail_bytes", 0)
                        for x in
                        self.orphan_rx_replay_log),
                "orphan_rx_drained": next(
                    (t.get("rx_drained", 0)
                     for t in self.fin_wait2_orphans
                     if t["peer_sid"] == sid), 0),
                "orphan_rx_replay_bytes": sum(
                    x["queued"] for x in
                    self.orphan_rx_replay_log
                    if x["peer_sid"] == sid),
                "orphan_rx_queued": len(next(
                    (t.get("rx_queue", b"")
                     for t in self.fin_wait2_orphans
                     if t["peer_sid"] == sid), b"")),
                "orphan_rx_dropped": next(
                    (t.get("rx_dropped", 0)
                     for t in self.fin_wait2_orphans
                     if t["peer_sid"] == sid), 0),
                "orphan_fin_rto": next(
                    (t.get("fin_rto")
                     for t in self.fin_wait2_orphans
                     if t["peer_sid"] == sid), None),
                "orphan_fin_reschedules": next(
                    (t.get("fin_reschedules", 0)
                     for t in self.fin_wait2_orphans
                     if t["peer_sid"] == sid), 0),
                "orphan_fin_reschedule_events": next(
                    (t.get("fin_reschedule_events", 0)
                     for t in self.fin_wait2_orphans
                     if t["peer_sid"] == sid), 0),
                "orphan_fin_reschedule_fixedpoint_steps":
                    next(
                        (t.get(
                            "fin_reschedule_fixedpoint_steps",
                            0)
                         for t in
                         self.fin_wait2_orphans
                         if t["peer_sid"] == sid), 0),
                # phase72 孤儿重算来源分账真面
                "orphan_fin_reschedule_source_sample":
                    next(
                        (t.get(
                            "fin_reschedule_source_sample",
                            0)
                         for t in
                         self.fin_wait2_orphans
                         if t["peer_sid"] == sid), 0),
                "orphan_fin_reschedule_source_config":
                    next(
                        (t.get(
                            "fin_reschedule_source_config",
                            0)
                         for t in
                         self.fin_wait2_orphans
                         if t["peer_sid"] == sid), 0),
                "orphan_fin_reschedule_source_event":
                    next(
                        (t.get(
                            "fin_reschedule_source_event",
                            0)
                         for t in
                         self.fin_wait2_orphans
                         if t["peer_sid"] == sid), 0),
                # phase73 孤儿来源细分真面
                "orphan_fin_reschedule_source_sample_manual":
                    next(
                        (t.get(
                            "fin_reschedule_source_sample_manual",
                            0)
                         for t in
                         self.fin_wait2_orphans
                         if t["peer_sid"] == sid), 0),
                "orphan_fin_reschedule_source_sample_auto":
                    next(
                        (t.get(
                            "fin_reschedule_source_sample_auto",
                            0)
                         for t in
                         self.fin_wait2_orphans
                         if t["peer_sid"] == sid), 0),
                "orphan_fin_reschedule_source_config_tcp_rto_s":
                    next(
                        (t.get(
                            "fin_reschedule_source_config_tcp_rto_s",
                            0)
                         for t in
                         self.fin_wait2_orphans
                         if t["peer_sid"] == sid), 0),
                "orphan_fin_reschedule_source_config_tcp_rto_min_s":
                    next(
                        (t.get(
                            "fin_reschedule_source_config_tcp_rto_min_s",
                            0)
                         for t in
                         self.fin_wait2_orphans
                         if t["peer_sid"] == sid), 0),
                "orphan_fin_reschedule_source_config_tcp_rto_max_s":
                    next(
                        (t.get(
                            "fin_reschedule_source_config_tcp_rto_max_s",
                            0)
                         for t in
                         self.fin_wait2_orphans
                         if t["peer_sid"] == sid), 0),
                "orphan_fin_reschedule_source_config_tcp_fin_retx_backoff":
                    next(
                        (t.get(
                            "fin_reschedule_source_config_tcp_fin_retx_backoff",
                            0)
                         for t in
                         self.fin_wait2_orphans
                         if t["peer_sid"] == sid), 0),
                "orphan_fin_reschedule_source_config_tcp_rto_estimator":
                    next(
                        (t.get(
                            "fin_reschedule_source_config_tcp_rto_estimator",
                            0)
                         for t in
                         self.fin_wait2_orphans
                         if t["peer_sid"] == sid), 0),
                "orphan_fin_reschedule_source_config_tcp_rto_estimator_idle_s":
                    next(
                        (t.get(
                            "fin_reschedule_source_config_tcp_rto_estimator_idle_s",
                            0)
                         for t in
                         self.fin_wait2_orphans
                         if t["peer_sid"] == sid), 0),
                "orphan_fin_reschedule_source_config_tcp_rto_estimator_half_life_s":
                    next(
                        (t.get(
                            "fin_reschedule_source_config_tcp_rto_estimator_half_life_s",
                            0)
                         for t in
                         self.fin_wait2_orphans
                         if t["peer_sid"] == sid), 0),
                "orphan_fin_reschedule_source_config_tcp_rto_granularity_ms":
                    next(
                        (t.get(
                            "fin_reschedule_source_config_tcp_rto_granularity_ms",
                            0)
                         for t in
                         self.fin_wait2_orphans
                         if t["peer_sid"] == sid), 0),
                # phase74 孤儿 event 细分真面
                "orphan_fin_reschedule_source_event_deadline":
                    next(
                        (t.get(
                            "fin_reschedule_source_event_deadline",
                            0)
                         for t in
                         self.fin_wait2_orphans
                         if t["peer_sid"] == sid), 0),
                "orphan_fin_reschedule_source_event_endpoint":
                    next(
                        (t.get(
                            "fin_reschedule_source_event_endpoint",
                            0)
                         for t in
                         self.fin_wait2_orphans
                         if t["peer_sid"] == sid), 0),
                # phase75 孤儿截止三分真面
                "orphan_fin_reschedule_source_event_deadline_aging":
                    next(
                        (t.get(
                            "fin_reschedule_source_event_deadline_aging",
                            0)
                         for t in
                         self.fin_wait2_orphans
                         if t["peer_sid"] == sid), 0),
                "orphan_fin_reschedule_source_event_deadline_half_life":
                    next(
                        (t.get(
                            "fin_reschedule_source_event_deadline_half_life",
                            0)
                         for t in
                         self.fin_wait2_orphans
                         if t["peer_sid"] == sid), 0),
                "orphan_fin_reschedule_source_event_deadline_plain":
                    next(
                        (t.get(
                            "fin_reschedule_source_event_deadline_plain",
                            0)
                         for t in
                         self.fin_wait2_orphans
                         if t["peer_sid"] == sid), 0),
                # phase76 孤儿终点三分真面
                "orphan_fin_reschedule_source_event_endpoint_aging":
                    next(
                        (t.get(
                            "fin_reschedule_source_event_endpoint_aging",
                            0)
                         for t in
                         self.fin_wait2_orphans
                         if t["peer_sid"] == sid), 0),
                "orphan_fin_reschedule_source_event_endpoint_half_life":
                    next(
                        (t.get(
                            "fin_reschedule_source_event_endpoint_half_life",
                            0)
                         for t in
                         self.fin_wait2_orphans
                         if t["peer_sid"] == sid), 0),
                "orphan_fin_reschedule_source_event_endpoint_plain":
                    next(
                        (t.get(
                            "fin_reschedule_source_event_endpoint_plain",
                            0)
                         for t in
                         self.fin_wait2_orphans
                         if t["peer_sid"] == sid), 0),
                "peer_fin_delivery_pending": bool(
                    self._fin_pending_orphan_for(sid)
                    or (self.socks.get(s.get("peer"))
                        or {}).get(
                            "fin_delivery_pending")),
                "snd_wnd": s["options"].get("so_sndbuf",
                                            1048576)
                << s["options"].get("tcp_wscale", 0),
                "unacked": s.get("unacked", 0),
                "retransmits": s.get("retransmits", 0),
                # phase33 RTO/MSL/重试上限真面 (缺省旧口径)
                "rto": self._rto(s),
                "msl": self._msl(s),
                "syn_retries_max": s["options"].get(
                    "tcp_syn_retries_max", 3),
                # phase34 地板/上限/估计器/Karn 真面
                "rto_min": s["options"].get(
                    "tcp_rto_min_s", 0),
                "rto_max": s["options"].get(
                    "tcp_rto_max_s", 0),
                "rto_estimator": s["options"].get(
                    "tcp_rto_estimator", 0),
                "rto_karn": s["options"].get(
                    "tcp_rto_karn", 1),
                "srtt_ms": s.get("srtt_ms"),
                "rttvar_ms": s.get("rttvar_ms"),
                "karn_ignored": s.get("karn_ignored", 0),
                # phase35 粒度/老化真面
                "rto_granularity_ms": s["options"].get(
                    "tcp_rto_granularity_ms", 0),
                "rto_estimator_idle_s": s["options"].get(
                    "tcp_rto_estimator_idle_s", 0),
                "srtt_age_s": (self.now - s["srtt_at"]
                               if s.get("srtt_at")
                               is not None else None),
                "estimator_expired": s.get(
                    "estimator_expired", 0),
                # phase36 半衰期衰减真面
                "rto_estimator_half_life_s":
                    s["options"].get(
                        "tcp_rto_estimator_half_life_s",
                        0),
                "srtt_eff_ms": _es,
                "rttvar_eff_ms": _ev,
                "estimator_decay_weight": _ew,
                # phase37 Karn 段级对账真面
                "karn_retx_ranges": [list(r) for r in
                    s.get("karn_retx_ranges", [])],
                "rtt_last_ack_seq": s.get(
                    "rtt_last_ack_seq", 0),
                "rtt_ack_seq_pending": s.get(
                    "rtt_ack_seq_pending"),
                # phase38 自动 RTT 样本真面
                "rtt_auto_samples": s.get(
                    "rtt_auto_samples", 0),
                "rtt_auto_last_ms": s.get(
                    "rtt_auto_last_ms"),
                "rtt_auto_last_ack_seq": s.get(
                    "rtt_auto_last_ack_seq"),
                # phase39 延迟 ACK/压缩真面 (接收端)
                "delayed_ack_ms": s["options"].get(
                    "tcp_delayed_ack_ms", 0),
                "delayed_ack_mss": s["options"].get(
                    "tcp_delayed_ack_mss", 2),
                "ack_pending_bytes": s.get(
                    "ack_pending_bytes", 0),
                "ack_pending_recvs": s.get(
                    "ack_pending_recvs", 0),
                "ack_pending_due_in_ms": (
                    max(0.0, (s["ack_pending_due"]
                              - self.now) * 1000)
                    if s.get("ack_pending_due")
                    is not None else None),
                "ack_delayed_flushes": s.get(
                    "ack_delayed_flushes", 0),
                "ack_immediate_flushes": s.get(
                    "ack_immediate_flushes", 0),
                "ack_coalesced_recvs": s.get(
                    "ack_coalesced_recvs", 0),
                "ack_last_flush_reason": s.get(
                    "ack_last_flush_reason"),
                "ack_last_flush_bytes": s.get(
                    "ack_last_flush_bytes"),
                "ack_dropped_bytes": s.get(
                    "ack_dropped_bytes", 0),
                # phase40 Nagle/NODELAY 真面 (发送端)
                "nagle": s["options"].get("tcp_nagle", 0),
                "nodelay": s["options"].get(
                    "tcp_nodelay", 0),
                "nagle_pending_bytes": len(
                    s.get("nagle_buf", b""))
                if (s.get("held_kind") or "nagle")
                == "nagle" else 0,
                "nagle_pending_sends": s.get(
                    "nagle_pending_sends", 0),
                "nagle_held_sends": s.get(
                    "nagle_held_sends", 0),
                "nagle_coalesced_sends": s.get(
                    "nagle_coalesced_sends", 0),
                "nagle_flushes": s.get("nagle_flushes", 0),
                "nagle_last_flush_reason": s.get(
                    "nagle_last_flush_reason"),
                "nagle_last_flush_bytes": s.get(
                    "nagle_last_flush_bytes"),
                "nagle_dropped_bytes": s.get(
                    "nagle_dropped_bytes", 0),
                # phase41 MSG_MORE/TCP_CORK 真面
                "cork": s["options"].get("tcp_cork", 0),
                "cork_timeout_ms": s["options"].get(
                    "tcp_cork_timeout_ms", 200),
                "cork_pending_bytes": len(
                    s.get("nagle_buf", b""))
                if s.get("held_kind") == "cork" else 0,
                "cork_pending_sends": s.get(
                    "cork_pending_sends", 0),
                "cork_held_sends": s.get(
                    "cork_held_sends", 0),
                "cork_coalesced_sends": s.get(
                    "cork_coalesced_sends", 0),
                "msg_more_sends": s.get(
                    "msg_more_sends", 0),
                "cork_flushes": s.get("cork_flushes", 0),
                "cork_last_flush_reason": s.get(
                    "cork_last_flush_reason"),
                "cork_last_flush_bytes": s.get(
                    "cork_last_flush_bytes"),
                "cork_dropped_bytes": s.get(
                    "cork_dropped_bytes", 0),
                "cork_due_in_ms": (
                    max(0.0, (s["cork_due"]
                              - self.now) * 1000)
                    if s.get("held_kind") == "cork"
                    and s.get("cork_due") is not None
                    else None),
                # phase42 TSopt/PAWS 真面
                "timestamps": s["options"].get(
                    "tcp_timestamps", 0),
                "ts_negotiated": bool(
                    s.get("ts_negotiated")),
                "ts_clock_hz": s["options"].get(
                    "tcp_ts_clock_hz", 1000),
                "ts_offset": s["options"].get(
                    "tcp_ts_offset", 0),
                "ts_now": self._ts_now(s),
                "ts_last_sent": s.get("ts_last_sent"),
                "ts_recent": s.get("ts_recent"),
                "ts_last_tsecr": s.get("ts_last_tsecr"),
                "ts_segments_sent": s.get(
                    "ts_segments_sent", 0),
                "ts_acks_received": s.get(
                    "ts_acks_received", 0),
                "ts_rtt_samples": s.get(
                    "ts_rtt_samples", 0),
                "ts_rtt_last_ms": s.get("ts_rtt_last_ms"),
                "ts_echo_no_sample": s.get(
                    "ts_echo_no_sample", 0),
                "tsval_next": s["options"].get(
                    "tcp_tsval_next"),
                "paws": s["options"].get("tcp_paws", 1),
                "paws_dropped": s.get("paws_dropped", 0),
                "paws_dropped_bytes": s.get(
                    "paws_dropped_bytes", 0),
                # phase43 老化/RST/挑战 ACK 真面
                "paws_aging_s": s["options"].get(
                    "tcp_paws_aging_s", 2073600),
                "ts_recent_age_s": (
                    self.now - s["ts_recent_at"]
                    if s.get("ts_recent_at") is not None
                    else None),
                "ts_recent_expired": s.get(
                    "ts_recent_expired", 0) or 0,
                "challenge_ack_limit": s["options"].get(
                    "tcp_challenge_ack_limit", 100),
                "challenge_acks": s.get(
                    "challenge_acks", 0) or 0,
                "challenge_ack_suppressed": s.get(
                    "challenge_ack_suppressed", 0) or 0,
                "challenge_ack_last_reason": s.get(
                    "challenge_ack_last_reason"),
                "rst_dropped": s.get("rst_dropped", 0) or 0,
                "rst_accepted": s.get(
                    "rst_accepted", 0) or 0,
                "rst_out_of_window": s.get(
                    "rst_out_of_window", 0) or 0,
                "segment_dropped": s.get(
                    "segment_dropped", 0) or 0,
                # phase44 SYN 入线/全局挑战 ACK 真面
                "syn_dropped": s.get("syn_dropped", 0) or 0,
                "syn_out_of_window": s.get(
                    "syn_out_of_window", 0) or 0,
                "challenge_ack_global_limit":
                    self.challenge_ack_global_limit,
                "challenge_ack_global_acks":
                    self.challenge_ack_global_acks,
                "challenge_ack_global_suppressed":
                    self.challenge_ack_global_suppressed,
                # phase46 随机化限速真面
                "challenge_ack_random_seed":
                    self.challenge_ack_random_seed,
                "challenge_ack_global_effective_limit":
                    self._challenge_ack_effective_limit(),
                # phase47 per-socket 随机化限速真面
                "challenge_ack_socket_random_seed":
                    s["options"].get(
                        "tcp_challenge_ack_random_seed", 0),
                "challenge_ack_socket_effective_limit":
                    self._challenge_ack_socket_effective_limit(
                        s),
                # phase45 盲 ACK 入线真面
                "blind_ack_dropped":
                    s.get("blind_ack_dropped", 0) or 0,
                "ack_accepted":
                    s.get("ack_accepted", 0) or 0,
                "ack_out_of_window":
                    s.get("ack_out_of_window", 0) or 0,
                "rcv_nxt": self._rcv_nxt(s),
                # phase48 ISN 探针/32 位 serial 真面
                # (平坦面保留单调, 32 面取 mod 2^32);
                # phase50 生成 ISN 同面 (显式优先),
                # 种子只报有无不外露值
                "initial_seq": s["options"].get(
                    "tcp_initial_seq",
                    s.get("isn_generated")),
                "isn_secret_set": bool(
                    s["options"].get("tcp_isn_secret")),
                # phase51 种子代次真面 (值不外露)
                "isn_secret_epoch":
                    s.get("isn_secret_epoch", 0),
                "isn_pending_count": len(
                    s.get("isn_pending", {})),
                "rcv_nxt32": self._rcv_nxt(s)
                & 0xffffffff,
                "snd_una32": s.get("snd_una", 0)
                & 0xffffffff,
                "snd_nxt32": s.get("snd_nxt", 0)
                & 0xffffffff,
                "rcv_wnd": s["options"].get(
                    "so_rcvbuf", 1048576),
                "rx_queue": len(s["queue"]),
                # phase18 拥塞/SACK/缩放真面
                "wscale": s["options"].get("tcp_wscale", 0),
                "mss": mss,
                "cwnd": s["options"].get("tcp_cwnd", 10 * mss)
                if s["options"].get("tcp_congestion") else None,
                "ssthresh": s["options"].get("tcp_ssthresh")
                if s["options"].get("tcp_congestion") else None,
                "snd_una": s.get("snd_una", 0),
                "snd_nxt": s.get("snd_nxt", 0),
                "sack_blocks": [list(b) for b in
                                s.get("sack_blocks", [])],
                # phase49 SACK wire 面同源取 mod 2^32
                "sack_blocks32": [
                    [lo & 0xffffffff, hi & 0xffffffff]
                    for lo, hi in s.get("sack_blocks", [])],
                "sack_acked": sack_acked,
                "fast_retransmits":
                    s.get("fast_retransmits", 0),
                "syn_retries": s.get("syn_retries", 0),
                # phase19 丢包/dupACK/cookie/cubic 真面
                "dup_acks": s.get("dup_acks", 0),
                "rcv_ooo_bytes": sum(
                    len(v) for v in
                    s.get("rcv_ooo", {}).values()),
                "loss_armed": bool(s.get("loss_armed")),
                "syn_cookie": s.get("syn_cookie"),
                "congestion_algo": s["options"].get(
                    "tcp_congestion_algo", "reno"),
                "cubic_wmax": s.get("cubic_wmax"),
                # phase20 代次/随机丢包/cookie 窗真面
                "dup_ack_gen": s.get("dup_ack_gen", 0),
                "loss_rate": s["options"].get(
                    "tcp_loss_rate", 0),
                "loss_dropped": s.get("loss_dropped", 0),
                "syn_cookie_window":
                    s.get("syn_cookie_window"),
                # phase21 accept 队列多半开真面
                "accept_pending": len(
                    s.get("accept_queue", [])),
                # phase54 shutdown 停听真面
                "listen_shutdown": bool(
                    s.get("listen_shutdown")),
                "backlog": s["options"].get(
                    "tcp_backlog", 128),
                # phase22 完成队列/HyStart 真面
                "accept_completed": len(
                    s.get("completed_queue", [])),
                "hystart": bool(
                    s["options"].get("tcp_hystart")),
                "hystart_min_rtt":
                    s.get("hystart_min_rtt"),
                "hystart_delay_count":
                    s.get("hystart_delay_count", 0),
                "hystart_exited":
                    bool(s.get("hystart_exited")),
                # phase23 stash/完成上限/cubic friendly 真面
                "accept_stash_bytes": sum(
                    len(v["queue"]) for v in
                    s.get("conn_stash", {}).values()),
                "completed_max": s["options"].get(
                    "tcp_completed_max"),
                "cubic_acked": s.get("cubic_acked", 0),
                "cubic_friendly": (
                    0.7 * s["cubic_wmax"]
                    + (3 * 0.3 / 1.7)
                    * s.get("cubic_acked", 0))
                if s.get("cubic_wmax") else None,
                # phase24 段口径/HyStart 轮次真面
                "cubic_acked_segs":
                    s.get("cubic_acked_segs", 0),
                "cubic_friendly_segs": (
                    0.7 * s["cubic_wmax"] / mss
                    + (3 * 0.3 / 1.7)
                    * s.get("cubic_acked_segs", 0))
                if s.get("cubic_wmax") else None,
                "hystart_round": s.get("hystart_round"),
                "hystart_round_min":
                    s.get("hystart_round_min"),
                "hystart_prev_round_min":
                    s.get("hystart_prev_round_min"),
                # phase25 BBR/段口径/cookie ISN 真面
                "cwnd_segs": (
                    (s["options"].get("tcp_cwnd", 10 * mss)
                     + mss - 1) // mss)
                if s["options"].get("tcp_congestion")
                else None,
                "bbr_bw": s["options"].get("tcp_bbr_bw"),
                "bbr_min_rtt": s.get("bbr_min_rtt"),
                "bbr_bdp": (
                    int(self._bbr_bw(s)
                        * s["bbr_min_rtt"] / 1000)
                    if self._bbr_bw(s)
                    and s.get("bbr_min_rtt") else None),
                # phase27 有效 bw/回喂窗/min_rtt 年龄真面
                "bbr_bw_effective": self._bbr_bw(s),
                "bbr_delivery_feedback": bool(
                    s["options"].get(
                        "tcp_bbr_delivery_feedback")),
                "bbr_delivery_window_samples": len(
                    s.get("bbr_delivery_samples", [])),
                "bbr_min_rtt_at": s.get("bbr_min_rtt_at"),
                "bbr_min_rtt_age": (
                    self.now - s["bbr_min_rtt_at"]
                    if s.get("bbr_min_rtt_at") is not None
                    else None),
                "bbr_cwnd_target": self._bbr_target(s, mss),
                # phase26 ProbeBW/ProbeRTT/交付率真面
                "bbr_round": s.get("bbr_round"),
                "bbr_probe_bw_phase": (
                    s["bbr_round"] % 8
                    if s.get("bbr_round") is not None
                    else None),
                "bbr_pacing_gain": (
                    self._BBR_PACING_GAINS[
                        s["bbr_round"] % 8]
                    if s.get("bbr_round") is not None
                    else None),
                "bbr_pacing_rate": (
                    int(self._bbr_bw(s)
                        * self._BBR_PACING_GAINS[
                            s["bbr_round"] % 8])
                    if s.get("bbr_round") is not None
                    and self._bbr_bw(s)
                    else None),
                # phase28 pacing/自动轮次/ACK 时序真面
                "bbr_pacing": bool(s["options"].get(
                    "tcp_bbr_pacing")),
                "bbr_pacing_credit": s.get(
                    "bbr_pacing_credit", 0),
                "bbr_pacing_next_at": (
                    self.now if s.get(
                        "bbr_pacing_credit", 0) >= mss
                    else self.now + (mss - s.get(
                        "bbr_pacing_credit", 0))
                    / self._bbr_pacing_rate(s)
                    if self._bbr_pacing_rate(s) else None),
                "bbr_auto_round": bool(s["options"].get(
                    "tcp_bbr_auto_round")),
                "bbr_round_acked": s.get(
                    "bbr_round_acked", 0),
                "bbr_delivery_interval_ms": s.get(
                    "bbr_delivery_interval_ms"),
                # phase29 ACK train/闭环真面
                "hystart_ack_train": bool(s["options"].get(
                    "tcp_hystart_ack_train")),
                "hystart_train_bytes": s.get(
                    "hystart_train_bytes", 0),
                "hystart_train_acks": s.get(
                    "hystart_train_acks", 0),
                "hystart_exit_reason": s.get(
                    "hystart_exit_reason"),
                "bbr_closed_loop": bool(
                    s["options"].get(
                        "tcp_bbr_closed_loop")),
                # phase30 train 参数/回喂窗真面
                "hystart_train_gap_ms": s["options"].get(
                    "tcp_hystart_train_gap_ms", 2),
                "hystart_train_mss": s["options"].get(
                    "tcp_hystart_train_mss", 8),
                "bbr_delivery_feedback_window":
                    s["options"].get(
                        "tcp_bbr_feedback_window", 10),
                "bbr_probe_rtt": bool(
                    s.get("bbr_probe_rtt")),
                # phase31 ProbeRTT 过期/cookie 窗真面
                "bbr_probe_rtt_ms": s["options"].get(
                    "tcp_bbr_probe_rtt_ms", 10000),
                "bbr_probe_rtt_due_in_s": (
                    max(0.0, s["options"].get(
                        "tcp_bbr_probe_rtt_ms", 10000)
                        / 1000
                        - (self.now - s["bbr_min_rtt_at"]))
                    if s.get("bbr_min_rtt_at") is not None
                    else None),
                "syn_cookie_window_s": (
                    s.get("syn_cookie_window_s")
                    if s.get("syn_cookie_window_s")
                    is not None
                    else s["options"].get(
                        "tcp_syn_cookie_window_s", 60)),
                # phase32 倍数/样本数/宽限窗真面
                "bbr_probe_rtt_cwnd_mss":
                    s["options"].get(
                        "tcp_bbr_probe_rtt_cwnd_mss", 4),
                "hystart_delay_samples":
                    s["options"].get(
                        "tcp_hystart_delay_samples", 8),
                "syn_cookie_grace_windows": (
                    s.get("syn_cookie_grace_windows")
                    if s.get("syn_cookie_grace_windows")
                    is not None
                    else s["options"].get(
                        "tcp_syn_cookie_grace_windows", 1)),
                "bbr_delivery_rate":
                    s.get("bbr_delivery_rate"),
                "bbr_delivery_rate_max":
                    s.get("bbr_delivery_rate_max"),
                "bbr_delivered": s.get("bbr_delivered", 0),
                "syn_cookie_key_epoch":
                    s.get("syn_cookie_key_epoch"),
                "backlog_completed": bool(s["options"].get(
                    "tcp_backlog_completed")),
                "syn_cookie_mss": (
                    self._COOKIE_MSS[
                        (s["syn_cookie"] >> 24) & 7]
                    if isinstance(s.get("syn_cookie"), int)
                    else None)}, proof

    _COOKIE_MSS = (536, 1024, 1460, 2048, 4096, 8192,
                   16384, 32768)

    @classmethod
    def _syn_cookie_value(cls, sid, addr, window, mss=1460,
                          key_epoch=0):
        """phase25 cookie ISN 编码 (公开 SYN cookie 形
        自有实现): 32 位 = 时间窗低5位 | MSS 索引3位 |
        哈希24位 (绑定 sid/addr/窗/MSS 索引), ack 面
        按窗+MSS 索引解码重算对拍, 非厂商真 ISN。"""
        idx = max(i for i, v in enumerate(cls._COOKIE_MSS)
                  if v <= max(mss, cls._COOKIE_MSS[0]))
        h = int(hashlib.sha256(
            ("%s|%s|%d|%d|%d" % (sid, addr, window, idx,
                                  key_epoch))
            .encode()).hexdigest()[:6], 16)
        return ((window & 31) << 27) | (idx << 24) | h

    # ---- phase18: 三次握手时序 + SACK 记分牌
    def connect_handshake(self, cred, sid, peer_sid):
        """SYN: 本端 SYN_SENT, 对端 (须 listen) SYN_RECV;
        未 ack_handshake 前 send enotconn, 状态真推导。
        对端未 listen econnrefused 不冒充连接。"""
        s, peer = self._sock(sid), self._sock(peer_sid)
        if s["kind"] != "tcp" or peer["kind"] != "tcp":
            raise RootError("einval", "handshake kind")
        if s["peer"] is not None:
            raise RootError("eisconn", "handshake busy")
        # phase21: 监听端可同时多半开 (accept_queue),
        # 不再因已有 pending 误报 eisconn
        if not peer["listening"]:
            raise RootError("econnrefused", "peer not listen")
        # phase19 accept 队列溢出: backlog 满 (模型单 pending
        # 面, backlog=0 即满) 无 SYN cookie 响亮拒; 开
        # cookie 无状态发 cookie (SYNACK seq 形, 客户端经
        # tcp_info 知悉), ack 须带回对 cookie 才建立。
        backlog = peer["options"].get("tcp_backlog", 128)
        cookie_window = None
        cookie = None
        if len(peer.get("accept_queue", [])) >= backlog:
            if not peer["options"].get("tcp_syncookies"):
                raise RootError("econnrefused",
                                "accept queue overflow")
            # phase31 cookie 窗可配 (缺省 60s 旧口径),
            # 签发窗长随 cookie 登记供 ack 同源校验
            _win_s = peer["options"].get(
                "tcp_syn_cookie_window_s", 60)
            cookie_window = int(self.now // _win_s)
            cookie = self._syn_cookie_value(
                sid, peer["addr"], cookie_window,
                peer["options"].get("tcp_mss", 1460),
                peer["options"].get(
                    "tcp_syn_cookie_key_epoch", 0))
        proof = self.policy.check_access(
            cred.context, peer["label"], s["class"],
            ("connect",), op="socket_connect_handshake")
        # phase50 握手 ISN 生成 (拒收面已过才生成,
        # 被拒不消费): 客户端落本端 snd 面; 服务端
        # 逐连接 pending 登记供 accept 承接, 监听面
        # snd 不污染; SYN cookie 签发时 cookie 即
        # 服务端 ISN 同源登记
        self._isn_apply(s, sid, peer, peer_sid)
        if peer["options"].get("tcp_isn_secret"):
            # phase51 pending 连生成时种子/代次登记,
            # 其后监听面轮换不改写已生成面
            peer.setdefault("isn_pending", {})[sid] = {
                "isn": cookie if cookie is not None else
                self._isn_derive(peer, peer_sid, s, sid),
                "secret":
                    peer["options"]["tcp_isn_secret"],
                "epoch": peer.get("isn_secret_epoch", 0)}
        s["syn_cookie"] = cookie
        peer["syn_cookie"] = cookie
        s["syn_cookie_window"] = cookie_window
        peer["syn_cookie_window"] = cookie_window
        s["syn_cookie_window_s"] = (
            peer["options"].get(
                "tcp_syn_cookie_window_s", 60)
            if cookie is not None else None)
        peer["syn_cookie_window_s"] = \
            s["syn_cookie_window_s"]
        # phase32 宽限窗数随 cookie 登记 (缺省 1
        # 旧口径: 签发窗+下一窗), ack 同源校验
        s["syn_cookie_grace_windows"] = (
            peer["options"].get(
                "tcp_syn_cookie_grace_windows", 1)
            if cookie is not None else None)
        peer["syn_cookie_grace_windows"] = \
            s["syn_cookie_grace_windows"]
        # phase26 签发密钥代次随 cookie 登记, 轮换后
        # 旧代次宽限内仍可 ack, 新签发用新代次
        s["syn_cookie_key_epoch"] = (
            peer["options"].get(
                "tcp_syn_cookie_key_epoch", 0)
            if cookie is not None else None)
        peer["syn_cookie_key_epoch"] = \
            s["syn_cookie_key_epoch"]
        # phase42 SYN TSopt offer: 本端开启才带 TSval,
        # 监听端开启才回 SYNACK TSval 并协商; 逐连接
        # pending 登记供 ack/accept 同源, 单端不协商
        _offer = bool(s["options"].get("tcp_timestamps"))
        _neg = _offer and bool(
            peer["options"].get("tcp_timestamps"))
        s["ts_offered"] = _offer
        s["ts_syn_tsval"] = self._ts_now(s) if _offer \
            else None
        if _offer:
            s["ts_last_sent"] = s["ts_syn_tsval"]
        _synack = self._ts_now(peer) if _neg else None
        if _neg:
            peer["ts_last_sent"] = _synack
        peer.setdefault("ts_pending", {})[sid] = {
            "negotiated": _neg,
            "syn_tsval": s["ts_syn_tsval"],
            "synack_tsval": _synack}
        s["peer"] = peer_sid
        if peer["peer"] is None:
            peer["peer"] = sid
        peer.setdefault("accept_queue", []).append(sid)
        s["handshake"] = "SYN_SENT"
        peer["handshake"] = "SYN_RECV"
        s["syn_retries"] = 0
        # phase38 SYN 首发时刻供 ack 自动 RTT 样本
        s["syn_sent_at"] = self.now
        # phase33/34 首发 SYN 重传时刻按本端有效 RTO
        s["syn_next_at"] = self.now + \
            self._syn_interval(s, 0)
        return proof

    def ack_handshake(self, cred, sid, cookie=None):
        """第三次 ACK: SYN_SENT -> 双端 ESTABLISHED;
        phase19 cookie 面 ack 须带回对 cookie, 错/缺响亮拒
        且握手不建立。"""
        s = self._sock(sid)
        if s.get("handshake") != "SYN_SENT":
            raise RootError("einval", "ack_handshake state")
        if s.get("syn_cookie") is not None:
            # phase20 时间窗轮换: cookie 只在签发窗与
            # 宽限窗内有效 (phase32 宽限窗数可配,
            # 缺省 1=下一窗旧口径), 过期响亮拒不
            # 建立; 按 sid/addr/窗重算对拍不只比存储值
            peer0 = self.socks.get(s["peer"])
            addr = peer0["addr"] if peer0 else None
            # phase31 按签发登记窗长校验 (缺省 60s)
            cur = int(self.now // (
                s.get("syn_cookie_window_s") or 60))
            _cmss = self._COOKIE_MSS[
                (s["syn_cookie"] >> 24) & 7]
            _grace = s.get("syn_cookie_grace_windows")
            if _grace is None:
                _grace = 1
            valid = {self._syn_cookie_value(
                sid, addr, w, _cmss,
                s.get("syn_cookie_key_epoch") or 0)
                for w in range(cur - _grace, cur + 1)}
            if cookie != s["syn_cookie"] \
                    or cookie not in valid:
                raise RootError(
                    "einval", "syn cookie mismatch/expired")
        # phase23 完成队列独立上限: 满时 ack 响亮拒且
        # 握手保持 SYN_SENT, accept 释放后可重试
        _peer_cap = self.socks.get(s["peer"])
        if _peer_cap is not None:
            _cap = _peer_cap["options"].get(
                "tcp_completed_max")
            if _cap is None and _peer_cap["options"].get(
                    "tcp_backlog_completed"):
                # phase26 显式开启才以 backlog 作完成
                # 队列上限 (真 Linux accept 队列口径);
                # 缺省维持 phase21 多完成超 backlog
                # 旧语义不静默改判
                _cap = _peer_cap["options"].get(
                    "tcp_backlog", 128)
            if _cap is not None and len(_peer_cap.get(
                    "completed_queue", [])) >= _cap:
                if _peer_cap["options"].get(
                        "tcp_completed_rst"):
                    # phase25 RST 面 (显式开启): 完成队列
                    # 满时 ack 遭 RST, 半开真清/pending
                    # econnreset, 不入完成队列不冒充重试
                    q = _peer_cap.get("accept_queue", [])
                    if sid in q:
                        q.remove(sid)
                    _peer_cap["handshake"] = \
                        "SYN_RECV" if q else None
                    if _peer_cap.get("peer") == sid:
                        _peer_cap["peer"] = q[0] if q else (
                            _peer_cap["completed_queue"][0]
                            if _peer_cap.get(
                                "completed_queue") else None)
                    s["handshake"] = None
                    s["syn_next_at"] = None
                    s["syn_cookie"] = None
                    s["syn_cookie_window"] = None
                    s["syn_cookie_window_s"] = None
                    s["syn_cookie_grace_windows"] = None
                    s["syn_cookie_key_epoch"] = None
                    _peer_cap.get("ts_pending", {}).pop(
                        sid, None)
                    _peer_cap.get("isn_pending", {}).pop(
                        sid, None)  # phase50
                    s["peer"] = None
                    s["pending_error"] = "econnreset"
                    raise RootError(
                        "econnreset",
                        "accept completed queue full rst")
                raise RootError(
                    "eagain", "accept completed queue full")
        proof = self.policy.check_access(
            cred.context, s["label"], s["class"],
            ("connect",), op="socket_ack_handshake")
        peer = self.socks.get(s["peer"])
        _tsp = peer.get("ts_pending", {}).pop(sid, None) \
            if peer is not None else None
        if _tsp and _tsp.get("negotiated"):
            # phase42 协商成立: 本端 ts_recent=SYNACK
            # TSval, SYN 回显样本单源 (不双计 SYN 自动)
            s["ts_negotiated"] = True
            self._ts_set_recent(s, _tsp["synack_tsval"])
            self._ts_echo_sample(s, _tsp["syn_tsval"])
        else:
            # phase38 SYN ACK 自动 RTT 样本 (估计器开)
            self._rtt_auto_syn(s)
        s["handshake"] = None
        s["syn_next_at"] = None
        s["syn_cookie"] = None
        s["syn_cookie_window"] = None
        s["syn_cookie_window_s"] = None
        s["syn_cookie_grace_windows"] = None
        s["syn_cookie_key_epoch"] = None
        if peer is not None:
            # phase21 出队释放 backlog 槽; 仍有半开则监听
            # 面保持 SYN_RECV 并指向下一 pending, 否则
            # ESTABLISHED 面指向本端
            q = peer.get("accept_queue", [])
            if sid in q:
                q.remove(sid)
            # phase22 完成连接入完成队列待 accept 绑定
            peer.setdefault("completed_queue", []).append(sid)
            if _tsp and _tsp.get("negotiated"):
                # phase42 服务端面入逐连接 stash 待 accept
                # 继承: ts_recent=SYN TSval, 第三次 ACK
                # 回显 SYNACK TSval 样本同源登记
                _stash = self._stash(peer, sid)
                _stash["ts_negotiated"] = True
                _stash["ts_recent"] = _tsp["syn_tsval"]
                _stash["ts_recent_at"] = self.now
                _stash["ts_last_sent"] = \
                    _tsp["synack_tsval"]
                _stash["ts_last_tsecr"] = \
                    _tsp["synack_tsval"]
                _stash["ts_acks_received"] = 1
                _diff = self._ts_serial_diff(
                    self._ts_now(peer),
                    _tsp["synack_tsval"])
                if _diff > 0:
                    _stash["ts_rtt_samples"] = 1
                    _stash["ts_rtt_last_ms"] = _diff * 1000 \
                        / peer["options"].get(
                            "tcp_ts_clock_hz", 1000)
                else:
                    _stash["ts_rtt_samples"] = 0
                    _stash["ts_echo_no_sample"] = 1
            peer["handshake"] = "SYN_RECV" if q else None
            peer["peer"] = q[0] if q else sid
            if not q:
                peer["syn_cookie"] = None
                peer["syn_cookie_window"] = None
                peer["syn_cookie_window_s"] = None
                peer["syn_cookie_grace_windows"] = None
                peer["syn_cookie_key_epoch"] = None
        return proof

    def sack(self, cred, sid, blocks):
        """SACK 记分牌: blocks=[lo,hi) 须在 [snd_una,
        snd_nxt) 内升序不重叠, 坏块响亮拒; 标记段 sacked,
        最高块下有洞 (未 ack 未 sack 段) 触发一次快速
        重传/洞段 + Reno 减窗 (ssthresh=cwnd/2,
        cwnd=ssthresh), 字节不重复入队。phase49 块界
        可为 32 位 wire 值 (跨回绕块同面), 以 una 为
        锚归一平坦内部面, 旧平坦形兼容。"""
        s = self._sock(sid)
        una, nxt = s.get("snd_una", 0), s.get("snd_nxt", 0)
        norm = []
        for b in blocks or []:
            flat = None
            if isinstance(b, (list, tuple)) and len(b) == 2:
                flat = tuple(
                    self._seq_wire_to_flat(una, v)
                    for v in b)
            if (flat is None or None in flat
                    or not una <= flat[0] < flat[1] <= nxt):
                raise RootError("einval", "sack block %r"
                                % (b,))
            norm.append(flat)
        if norm != sorted(norm) or any(
                norm[i][1] > norm[i + 1][0]
                for i in range(len(norm) - 1)):
            raise RootError("einval", "sack order/overlap")
        proof = self.policy.check_access(
            cred.context, s["label"], s["class"],
            ("getopt",), op="socket_sack")
        s["sack_blocks"] = norm
        for g in s.get("segments", []):
            if any(lo <= g["seq"]
                   and g["seq"] + g["len"] <= hi
                   for lo, hi in norm):
                g["sacked"] = True
        holes = [g for g in s.get("segments", [])
                 if not g["sacked"] and not g["retxed"]
                 and norm and g["seq"] + g["len"] <= norm[-1][1]
                 and g["seq"] >= una]
        if holes:
            for g in holes:
                g["retxed"] = True
                # phase37 SACK 洞重传登记 Karn 区间
                self._karn_mark_retx(
                    s, g["seq"], g["seq"] + g["len"])
            s["fast_retransmits"] = \
                s.get("fast_retransmits", 0) + len(holes)
            s["retransmits"] = s.get("retransmits", 0) \
                + len(holes)
            # phase19 SACK 快重传补真丢包洞
            peer = self.socks.get(s.get("peer"))
            if peer is not None:
                _tok = self._swap_stash(peer, sid)
                try:
                    self._deliver_lost(s, peer)
                finally:
                    self._unswap_stash(peer, _tok)
            self._congestion_loss(s)
        return {"sack_blocks": [list(b) for b in norm],
                # phase49 wire 面与平坦面同源取 mod
                "sack_blocks32": [
                    [lo & 0xffffffff, hi & 0xffffffff]
                    for lo, hi in norm],
                "holes": len(holes),
                "fast_retransmits":
                    s.get("fast_retransmits", 0)}, proof

    def proc_net_tcp(self, cred):
        """proc/net/tcp 形: 活 socket 状态行 + TIME_WAIT
        元组行 (到期懒回收), uid 为属主真 euid。"""
        proof = self.policy.check_access(
            cred.context, cred.context, "process",
            ("getattr",), op="proc_net_tcp")
        self._expire_time_wait()
        self._expire_fin_wait2_orphans()  # phase63
        rows = []
        for sid, s in sorted(self.socks.items()):
            if s["kind"] != "tcp":
                continue
            rows.append({"sid": sid, "addr": s["addr"],
                         "state": self.tcp_state(cred, sid)[0],
                         "uid": s["owner"].euid,
                         "rx_queue": len(s["queue"]),
                         "tx_unacked": s.get("unacked", 0)})
        for t in self.time_wait:
            if t["sid"] in self.socks:
                # phase62 活 TIME_WAIT socket 已有活行,
                # 表项不重复出第二行
                continue
            rows.append({"sid": t["sid"], "addr": t["addr"],
                         "state": "TIME_WAIT", "uid": None,
                         "rx_queue": 0, "tx_unacked": 0,
                         "expires_in": t["expires"] - self.now})
        # phase63 孤儿 FIN_WAIT2 行 (uid 无属主面);
        # phase65 孤儿状态单源 FIN_WAIT1/CLOSING/
        # LAST_ACK 同表出真行不冒充 FIN_WAIT2
        for t in self.fin_wait2_orphans:
            rows.append({"sid": t["sid"], "addr": t["addr"],
                         "state": t.get("state",
                                        "FIN_WAIT2"),
                         "uid": None,
                         "rx_queue": 0, "tx_unacked": 0,
                         "expires_in": t["expires"] - self.now})
        return rows, proof

    def close(self, cred, sid):
        """关 socket 真删: 地址释放可重绑, 对端 peer 清。"""
        s = self._sock(sid)
        proof = self.policy.check_access(
            cred.context, s["label"], s["class"],
            ("shutdown",), op="socket_close")
        # phase39 关闭前 flush pending 延迟 ACK
        self._flush_pending_ack(s, "close")
        # phase40/41 关闭前放行 Nagle/cork 扣留
        self._flush_held(sid, "close", force_cork=True)
        if s.get("listening"):
            # phase53 监听面自身 close: 半开/完成队列
            # 全部连接 RST 通知 (不只 peer 指向的一个,
            # 其余半开其后 ack 不得建立到已删监听面
            # 的幽灵连接); 监听地址不入 TIME_WAIT
            # 立即释放可重绑; 已 accept 连接 peer 为
            # accept 面不在队列, 不受影响
            _queued = list(dict.fromkeys(
                list(s.get("accept_queue", []))
                + list(s.get("completed_queue", []))))
            for _cid in _queued:
                _c = self.socks.get(_cid)
                if _c is None:
                    continue
                _c["handshake"] = None
                _c["syn_next_at"] = None
                _c["syn_cookie"] = None
                _c["syn_cookie_window"] = None
                _c["syn_cookie_window_s"] = None
                _c["syn_cookie_grace_windows"] = None
                _c["syn_cookie_key_epoch"] = None
                _c["peer"] = None
                _c["peer_closed"] = True
                _c["peer_fin"] = False
                _c["rst_received"] = True
                _c["queue"] = bytearray()
                _c["rcv_ooo"] = {}
                _c["rcv_expected"] = None
                if not _c.get("pending_error"):
                    _c["pending_error"] = "econnreset"
                self._wake(_cid)
            if s["peer"] in self.socks \
                    and s["peer"] not in _queued:
                # 直连面 peer 非排队连接: 沿 phase16
                # FIN/RST 口径通知, 仍不入 TIME_WAIT。
                # phase56 同 shutdown 面: 直连 peer
                # Nagle/cork 扣留计未读 RST 形 +
                # dropped 记账, 双向解绑 (peer 清,
                # 其后 shutdown enotconn 不留幽灵)
                _peer = self.socks[s["peer"]]
                _peer["peer_closed"] = True
                _held = self._drop_held(
                    _peer, "listen_close")
                if s["queue"] or _held:
                    # phase60 RST 形打闩同排队面 (上)
                    _peer["rst_received"] = True
                    _peer["peer_fin"] = False
                    _peer["queue"] = bytearray()
                    if not _peer.get("pending_error"):
                        _peer["pending_error"] = \
                            "econnreset"
                else:
                    # phase61 FIN 形 CLOSE_WAIT 同面
                    self._mark_fin_closed(_peer, s)
                _peer["peer"] = None
                self._wake(s["peer"])
            del self.socks[sid]
            # phase76 close 即清无引用保留端映射
            self._prune_keep_by_sid()
            return proof
        # phase63 本端 close 为孤儿 FIN_WAIT2 对端:
        # 无未读 FIN 到达转 TIME_WAIT, 有未读 RST 形
        # 孤儿直接消亡不入 TIME_WAIT
        if s["queue"]:
            for t in self.fin_wait2_orphans:
                if t["peer_sid"] == sid:
                    self._preserve_orphan_rx(
                        t, "peer_unread_close")
            self.fin_wait2_orphans = [
                t for t in self.fin_wait2_orphans
                if t["peer_sid"] != sid]
        else:
            self._convert_fin_wait2_orphan(sid)
        # phase63 FIN_WAIT2 活面 close 成孤儿: 已
        # shutdown wr 且对端 FIN 未达, 不入 TIME_WAIT
        # (宿主 ss FIN-WAIT-2 条目), fin_timeout 到期
        # abort。phase64 直接 close 未 shutdown 同序
        # (宿主实测 ss FIN-WAIT-2 非 TIME_WAIT, 旧
        # TIME_WAIT 快捷面修正; rd 半关后 close 同形,
        # 已发数据对端未读同形): 对端活且 FIN 未达、
        # 本端无未读 (未读 RST 形不入孤儿)、对端无
        # 扣留 (扣留 RST 形)、非握手/排队面才成孤儿
        _peer64 = self.socks.get(s["peer"])
        # phase65 FIN 未确认 close 同成孤儿 (状态
        # FIN_WAIT1/CLOSING/LAST_ACK 单源登记,
        # 对端 FIN 已达亦然), 不提前入 TIME_WAIT;
        # 直接 close 未 shutdown 时 FIN 序号此刻登记
        _orphan63 = s["kind"] == "tcp" \
            and (not s.get("peer_fin")
                 or self._fin_unacked(s)) \
            and _peer64 is not None \
            and not s.get("rst_received") \
            and not s.get("tw_recorded") \
            and not s["queue"] \
            and not _peer64.get("nagle_buf") \
            and not s.get("handshake") \
            and sid not in _peer64.get("accept_queue", []) \
            and sid not in _peer64.get(
                "completed_queue", [])
        # phase67 延迟投递期 close: FIN 在途随孤儿
        # 登记, 对端不提前通知 (见下方通知抑制)
        _fin_pending67 = bool(
            s.get("fin_delivery_pending"))
        if _orphan63:
            self._send_fin(s)
            _ostate65 = "FIN_WAIT2"
            if self._fin_unacked(s):
                _ostate65 = ("CLOSING" if s.get(
                    "active_closer") else "LAST_ACK") \
                    if s.get("peer_fin") else "FIN_WAIT1"
                if not _fin_pending67:
                    _peer64["peer_fin_seq"] = \
                        s["fin_seq"]
            self.fin_wait2_orphans.append(
                {"addr": s["addr"], "sid": sid,
                 "peer_sid": s["peer"],
                 "msl": self._msl(s),
                 "state": _ostate65,
                 "fin_seq": s.get("fin_seq"),
                 "fin_rto": self._rto(s),
                 "fin_next_retx": s.get("fin_next_retx")
                 if self._fin_unacked(s) else None,
                 "fin_retransmits_out":
                     s.get("fin_retransmits_out", 0),
                 "fin_retx_exp": s.get("fin_retx_exp", 0),
                 "fin_retries_max": s["options"].get(
                     "tcp_fin_retries_max", 15),
                 "fin_retx_backoff": s["options"].get(
                     "tcp_fin_retx_backoff", 0),
                 "fin_rto_max": s["options"].get(
                     "tcp_rto_max_s", 0),
                 "fin_delivery_pending":
                     _fin_pending67,
                 "fin_data_len": s.get(
                     "fin_data_len", 0),
                 "fin_data_seq": s.get("fin_data_seq"),
                 "fin_coalesced": bool(
                     s.get("fin_coalesced")),
                 "fin_segments": s.get(
                     "fin_segments", 0),
                 "fin_segment_table": [
                     dict(x) for x in s.get(
                         "fin_segment_table", [])],
                 "fin_segments_retained": s.get(
                     "fin_segments_retained", 0),
                 "fin_segments_truncated": s.get(
                     "fin_segments_truncated", 0),
                 # phase70 孤儿截尾前缀 run 同源登记
                 "fin_segment_prefix_runs": [
                     dict(x) for x in s.get(
                         "fin_segment_prefix_runs",
                         [])],
                 "fin_segments_replayable": bool(
                     s.get(
                         "fin_segments_replayable")),
                 # phase71 孤儿前缀淘汰/重算分账同源
                 "fin_segment_prefix_dropped_segments":
                     s.get(
                         "fin_segment_prefix_dropped_segments",
                         0),
                 "fin_segment_prefix_dropped_runs":
                     s.get(
                         "fin_segment_prefix_dropped_runs",
                         0),
                 "fin_last_tx_at": s.get(
                     "fin_last_tx_at"),
                 "fin_reschedules": s.get(
                     "fin_reschedules", 0),
                 "fin_reschedule_events": s.get(
                     "fin_reschedule_events", 0),
                 "fin_reschedule_fixedpoint_steps":
                     s.get(
                         "fin_reschedule_fixedpoint_steps",
                         0),
                 # phase72 孤儿重算来源同源登记
                 "fin_reschedule_source_sample":
                     s.get(
                         "fin_reschedule_source_sample",
                         0),
                 "fin_reschedule_source_config":
                     s.get(
                         "fin_reschedule_source_config",
                         0),
                 "fin_reschedule_source_event":
                     s.get(
                         "fin_reschedule_source_event",
                         0),
                 # phase73 孤儿来源细分同源
                 "fin_reschedule_source_sample_manual":
                     s.get(
                         "fin_reschedule_source_sample_manual",
                         0),
                 "fin_reschedule_source_sample_auto":
                     s.get(
                         "fin_reschedule_source_sample_auto",
                         0),
                 "fin_reschedule_source_config_tcp_rto_s":
                     s.get(
                         "fin_reschedule_source_config_tcp_rto_s",
                         0),
                 "fin_reschedule_source_config_tcp_rto_min_s":
                     s.get(
                         "fin_reschedule_source_config_tcp_rto_min_s",
                         0),
                 "fin_reschedule_source_config_tcp_rto_max_s":
                     s.get(
                         "fin_reschedule_source_config_tcp_rto_max_s",
                         0),
                 "fin_reschedule_source_config_tcp_fin_retx_backoff":
                     s.get(
                         "fin_reschedule_source_config_tcp_fin_retx_backoff",
                         0),
                 "fin_reschedule_source_config_tcp_rto_estimator":
                     s.get(
                         "fin_reschedule_source_config_tcp_rto_estimator",
                         0),
                 "fin_reschedule_source_config_tcp_rto_estimator_idle_s":
                     s.get(
                         "fin_reschedule_source_config_tcp_rto_estimator_idle_s",
                         0),
                 "fin_reschedule_source_config_tcp_rto_estimator_half_life_s":
                     s.get(
                         "fin_reschedule_source_config_tcp_rto_estimator_half_life_s",
                         0),
                 "fin_reschedule_source_config_tcp_rto_granularity_ms":
                     s.get(
                         "fin_reschedule_source_config_tcp_rto_granularity_ms",
                         0),
                 # phase74 孤儿 event 细分同源
                 "fin_reschedule_source_event_deadline":
                     s.get(
                         "fin_reschedule_source_event_deadline",
                         0),
                 "fin_reschedule_source_event_endpoint":
                     s.get(
                         "fin_reschedule_source_event_endpoint",
                         0),
                 # phase75 孤儿截止三分同源
                 "fin_reschedule_source_event_deadline_aging":
                     s.get(
                         "fin_reschedule_source_event_deadline_aging",
                         0),
                 "fin_reschedule_source_event_deadline_half_life":
                     s.get(
                         "fin_reschedule_source_event_deadline_half_life",
                         0),
                 "fin_reschedule_source_event_deadline_plain":
                     s.get(
                         "fin_reschedule_source_event_deadline_plain",
                         0),
                 # phase76 孤儿终点三分同源
                 "fin_reschedule_source_event_endpoint_aging":
                     s.get(
                         "fin_reschedule_source_event_endpoint_aging",
                         0),
                 "fin_reschedule_source_event_endpoint_half_life":
                     s.get(
                         "fin_reschedule_source_event_endpoint_half_life",
                         0),
                 "fin_reschedule_source_event_endpoint_plain":
                     s.get(
                         "fin_reschedule_source_event_endpoint_plain",
                         0),
                 "_fin_resched_last_at": s.get(
                     "_fin_resched_last_at"),
                 # phase68 孤儿估计器快照: 估计器开启
                 # 才带样本/选项, advance_clock 老化/
                 # 衰减联动重算截止; 关则 None 冻结
                 "fin_est": ({
                     "options": {
                         k: s["options"].get(k)
                         for k in (
                             "tcp_rto_estimator",
                             "tcp_rto_s",
                             "tcp_rto_min_s",
                             "tcp_rto_max_s",
                             "tcp_rto_granularity_ms",
                             "tcp_rto_estimator_idle_s",
                             "tcp_rto_estimator_half_life_s")
                         if s["options"].get(k)
                         is not None},
                     "srtt_ms": s.get("srtt_ms"),
                     "rttvar_ms": s.get("rttvar_ms"),
                     "srtt_at": s.get("srtt_at"),
                     "estimator_expired": s.get(
                         "estimator_expired", 0)}
                     if s["options"].get(
                         "tcp_rto_estimator")
                     and s.get("srtt_ms") is not None
                     else None),
                 "rx_bytes": 0,
                 "rx_queue": bytearray(),
                 "rx_dropped": 0,
                 "rx_drained": 0,
                 "rx_segments": 0,
                 "rx_buf_cap": s["options"].get(
                     "so_rcvbuf", 1048576),
                 "tw_on_peer_fin":
                     _ostate65 != "LAST_ACK",
                 "expires": self.now
                 + self._fin_timeout(s)})
        # phase17 主动关闭已连接 tcp -> TIME_WAIT 元组保留
        # 2MSL (被动关闭/未连接不入); 地址期满前不可重绑
        # phase64 未读/对端扣留 RST 形 close 不入
        # TIME_WAIT (宿主 ss 无条目)
        if s["kind"] == "tcp" and s["peer"] is not None \
                and not s.get("peer_closed") \
                and not s.get("tw_recorded") \
                and not _orphan63 \
                and not s["queue"] \
                and not (_peer64 is not None
                         and _peer64.get("nagle_buf")) \
                and (s.get("active_closer")
                     or not s.get("peer_fin")):
            # phase33/62 2MSL 按主动关闭方 MSL 单源登记
            self._register_time_wait(s, sid)
        # 对端为主动关闭方且本端已发 FIN: 本端关闭即最终
        # ACK, 对端此刻入 TIME_WAIT (其后 close 不重复记)
        if s["peer"] in self.socks:
            peer0 = self.socks[s["peer"]]
            if peer0.get("active_closer") and s["shutdown_wr"] \
                    and not _fin_pending67 \
                    and not peer0.get("tw_recorded"):
                # phase33/62 2MSL 按主动端 (peer0) MSL
                self._register_time_wait(peer0, s["peer"])
        if s["peer"] in self.socks:
            peer = self.socks[s["peer"]]
            q = peer.get("accept_queue", [])
            done = peer.get("completed_queue", [])
            was_queued = sid in q or sid in done
            if sid in q:  # phase21 半开关闭释放槽
                q.remove(sid)
            if sid in done:  # phase22 完成未 accept 关闭出队
                done.remove(sid)
                peer.get("conn_stash", {}).pop(sid, None)
            if was_queued:
                # phase52 逐连接登记随出队同清: 半开/
                # 完成客户端 close 不留陈旧 isn/ts
                # pending (计数真面不泄漏, 不串给
                # 后续连接 accept)
                peer.get("isn_pending", {}).pop(sid, None)
                peer.get("ts_pending", {}).pop(sid, None)
            if peer["peer"] == sid and not (
                    _orphan63 and _fin_pending67):
                peer["peer"] = q[0] if q else (
                    done[0] if done else None)
                peer["handshake"] = "SYN_RECV" if q else None
            if was_queued and peer["listening"]:
                # 未 accept 连接关闭只出队, 不污染监听面
                self._wake(s["peer"])
                del self.socks[sid]
                # phase76 close 即清无引用保留端映射
                self._prune_keep_by_sid()
                return proof
            if _orphan63 and _fin_pending67:
                # phase67 FIN 在途: 对端不提前
                # peer_closed/CLOSE_WAIT, deliver_fin
                # 按孤儿 sid 投递后才通知
                self._wake(s["peer"])
                del self.socks[sid]
                # phase76 close 即清无引用保留端映射
                self._prune_keep_by_sid()
                return proof
            peer["peer_closed"] = True
            # phase57 对端 Nagle/cork 扣留未达字节计
            # 未读同 RST 形 + dropped 记账清 pending
            # (同 phase56 监听 close 面; 无扣留无未读
            # 维持 FIN 排空 EOF 不误 RST)
            _held = self._drop_held(peer, "peer_close")
            # phase16: 关时有未读数据 -> RST (丢对端队列+
            # pending econnreset); 无未读 -> FIN (排空后 EOF)
            if s["queue"] or _held:
                # phase60 close 未读 RST 形打闩同
                # inject/排队面: 状态 CLOSED/poll
                # 全形含 OUT (宿主 close 未读实测
                # 8221, 消费后 8213), 非无 OUT 半形
                peer["rst_received"] = True
                peer["peer_fin"] = False
                peer["queue"] = bytearray()
                if not peer.get("pending_error"):
                    peer["pending_error"] = "econnreset"
            else:
                # phase61 FIN 形 CLOSE_WAIT 同面
                self._mark_fin_closed(peer, s)
            self._wake(s["peer"])
        del self.socks[sid]
        # phase76 close 即清无引用保留端映射
        self._prune_keep_by_sid()
        return proof


class Keyring:
    """keycreate 真标签 keyring 面: 创建标签=keycreatecon
    或当前身份; view/read/write/search/link/delete 经门
    真存字节; 删真删可重建。模型面不冒充真内核 keyring/
    硬件密钥, 不伪造证明。"""

    def __init__(self, policy):
        self.policy = policy
        self.keys = {}             # (ring,name) -> dict
        self.rings = {"session": None}  # ring -> parent
        self.now = 0               # 模型时钟 (秒)
        self._next_serial = 1      # phase13 key serial
        self.quota = None          # phase10 (keys, bytes)
        self.uid_quotas = {}       # phase11 uid -> (keys, bytes)
        # phase12 /proc/sys/kernel/keys sysctl 面 (公开默认形)
        self.sysctl = {"maxkeys": 200, "maxbytes": 20000,
                       "root_maxkeys": 1000,
                       "root_maxbytes": 25000,
                       "gc_delay": 300,
                       "persistent_keyring_expiry": 259200}

    def _key(self, ring, name):
        if (ring, name) not in self.keys:
            raise RootError("enoent", "%s/%s" % (ring, name))
        return self.keys[(ring, name)]

    def create_key(self, cred, name, data, ring="session",
                   perms=None):
        if not name:
            raise RootError("einval", "key name")
        if (ring, name) in self.keys:
            raise RootError("eexist", "%s/%s" % (ring, name))
        if self.quota is not None:
            mk, mb = self.quota
            if len(self.keys) + 1 > mk or \
                    sum(len(v["data"]) for v in
                        self.keys.values()) + len(data) > mb:
                raise RootError("edquot", "key quota")
        if cred.euid in self.uid_quotas:   # phase11 per-uid
            mk, mb = self.uid_quotas[cred.euid]
            mine = [v for v in self.keys.values()
                    if v["owner_uid"] == cred.euid]
            if len(mine) + 1 > mk or \
                    sum(len(v["data"]) for v in mine) \
                    + len(data) > mb:
                raise RootError("edquot",
                                "key uid quota %d" % cred.euid)
        if cred.euid not in self.uid_quotas:  # phase12 sysctl
            pre = "root_" if cred.euid == 0 else ""
            mk = self.sysctl[pre + "maxkeys"]
            mb = self.sysctl[pre + "maxbytes"]
            mine = [v for v in self.keys.values()
                    if v["owner_uid"] == cred.euid]
            if len(mine) + 1 > mk or \
                    sum(len(v["data"]) for v in mine) \
                    + len(data) > mb:
                raise RootError("edquot", "key sysctl quota")
        label = cred.keycreate_context or cred.context
        label = security_canonicalize_context(label)
        proof = self.policy.check_access(
            cred.context, label, "key", ("create",),
            op="key_create")
        self.keys[(ring, name)] = {
            "label": label, "data": bytes(data),
            "owner_uid": cred.euid, "owner_gid": cred.egid,
            "perms": _key_perms_norm(perms),  # phase8
            "expires": None, "revoked": False,  # phase9/10
            "serial": self._next_serial}        # phase13
        self._next_serial += 1
        return proof

    def getcon(self, name, ring="session"):
        return self._key(ring, name)["label"]

    def read_key(self, cred, name, ring="session"):
        k = self._key(ring, name)
        if k.get("revoked"):
            raise RootError("ekeyrevoked", name)
        if self._expired(k):
            raise RootError("ekeyexpired", name)
        _key_perm_check(cred, k, ring, ("view", "read"))
        proof = self.policy.check_access(
            cred.context, k["label"], "key", ("view", "read"),
            op="key_read")
        return k["data"], proof

    def write_key(self, cred, name, data, ring="session"):
        k = self._key(ring, name)
        if k.get("revoked"):
            raise RootError("ekeyrevoked", name)
        if self._expired(k):
            raise RootError("ekeyexpired", name)
        _key_perm_check(cred, k, ring, ("write",))
        if k["owner_uid"] in self.uid_quotas:  # phase11 扩写
            mb = self.uid_quotas[k["owner_uid"]][1]
            used = sum(len(v["data"]) for v in
                       self.keys.values()
                       if v["owner_uid"] == k["owner_uid"])
            if used - len(k["data"]) + len(data) > mb:
                raise RootError("edquot", "key uid quota bytes")
        proof = self.policy.check_access(
            cred.context, k["label"], "key", ("write",),
            op="key_write")
        k["data"] = bytes(data)
        return proof

    def search(self, cred, ring="session"):
        proof = self.policy.check_access(
            cred.context, cred.context, "key", ("search",),
            op="key_search")
        return sorted(
            n for (r, n), k in self.keys.items()
            if r == ring and not k.get("revoked") and not self._expired(k)
            and _key_perm_ok(cred, k, ring,
                                          ("search",))), proof

    def link(self, cred, name, ring, to_ring):
        k = self._key(ring, name)
        _key_perm_check(cred, k, ring, ("link",))
        if (to_ring, name) in self.keys:
            raise RootError("eexist",
                            "%s/%s" % (to_ring, name))
        proof = self.policy.check_access(
            cred.context, k["label"], "key", ("link",),
            op="key_link")
        self.keys[(to_ring, name)] = dict(k)
        return proof

    def delete_key(self, cred, name, ring="session"):
        k = self._key(ring, name)
        _key_perm_check(cred, k, ring, ("write",))
        proof = self.policy.check_access(
            cred.context, k["label"], "key", ("write",),
            op="key_delete")
        del self.keys[(ring, name)]
        return proof


    # ---- phase9: keyring 嵌套 + 超时过期
    def create_ring(self, cred, name, parent="session"):
        if not name or name in self.rings:
            raise RootError("eexist", "ring %s" % name)
        if parent not in self.rings:
            raise RootError("enoent", "ring %s" % parent)
        proof = self.policy.check_access(
            cred.context, cred.context, "key", ("create",),
            op="keyring_create")
        self.rings[name] = parent
        return proof

    def link_ring(self, cred, name, parent):
        """嵌套重挂: 成环响亮拒。"""
        if name not in self.rings or parent not in self.rings:
            raise RootError("enoent", "ring link")
        cur = parent
        while cur is not None:
            if cur == name:
                raise RootError("eloop", "ring cycle")
            cur = self.rings[cur]
        proof = self.policy.check_access(
            cred.context, cred.context, "key", ("link",),
            op="keyring_link")
        self.rings[name] = parent
        return proof

    def _expired(self, k):
        return k.get("expires") is not None and \
            self.now >= k["expires"]

    def set_timeout(self, cred, name, seconds,
                    ring="session"):
        k = self._key(ring, name)
        _key_perm_check(cred, k, ring, ("setattr",))
        if not isinstance(seconds, int) or seconds < 0:
            raise RootError("einval", "timeout")
        proof = self.policy.check_access(
            cred.context, k["label"], "key", ("setattr",),
            op="key_set_timeout")
        k["expires"] = None if seconds == 0 \
            else self.now + seconds
        return proof

    def advance_clock(self, seconds):
        if seconds < 0:
            raise RootError("einval", "clock")
        self.now += seconds
        return self.now

    def reap_expired(self, cred):
        gone = [kn for kn, k in self.keys.items()
                if self._expired(k)]
        for kn in gone:
            del self.keys[kn]
        return sorted("%s/%s" % kn for kn in gone)

    def search_recursive(self, cred, ring="session"):
        """嵌套递归 search: 本环+子环, 过期过滤。"""
        if ring not in self.rings:
            raise RootError("enoent", "ring %s" % ring)
        proof = self.policy.check_access(
            cred.context, cred.context, "key", ("search",),
            op="key_search_recursive")
        want, stack = set(), [ring]
        while stack:
            cur = stack.pop(); want.add(cur)
            stack += [n for n, par in self.rings.items()
                      if par == cur and n not in want]
        return sorted("%s/%s" % (r, n)
                      for (r, n), k in self.keys.items()
                      if r in want and not k.get("revoked") and not self._expired(k)
                      and _key_perm_ok(cred, k, r,
                                       ("search",))), proof

    # ---- phase10: 撤销/配额/删环/描述
    def revoke_key(self, cred, name, ring="session"):
        """KEYCTL_REVOKE 形: 撤销后读/写 ekeyrevoked,
        search 过滤, delete 真删可重建。"""
        k = self._key(ring, name)
        _key_perm_check(cred, k, ring, ("setattr",))
        proof = self.policy.check_access(
            cred.context, k["label"], "key", ("setattr",),
            op="key_revoke")
        k["revoked"] = True
        return proof

    def set_quota(self, cred, max_keys, max_bytes):
        if not isinstance(max_keys, int) or max_keys < 0 \
                or not isinstance(max_bytes, int) \
                or max_bytes < 0:
            raise RootError("einval", "key quota")
        proof = self.policy.check_access(
            cred.context, cred.context, "key",
            ("setattr",), op="key_set_quota")
        self.quota = (max_keys, max_bytes)
        return proof

    # ---- phase11: per-uid 配额
    def set_quota_uid(self, cred, uid, max_keys, max_bytes):
        """per-uid 配额 (同 /proc/sys/kernel/keys 形):
        只按 owner uid 计, 他 uid 不连带; 坏值响亮拒。"""
        if not isinstance(uid, int) or uid < 0 \
                or not isinstance(max_keys, int) or max_keys < 0 \
                or not isinstance(max_bytes, int) \
                or max_bytes < 0:
            raise RootError("einval", "key uid quota")
        proof = self.policy.check_access(
            cred.context, cred.context, "key",
            ("setattr",), op="key_set_quota_uid")
        self.uid_quotas[uid] = (max_keys, max_bytes)
        return proof

    def quota_usage(self, uid):
        mine = [v for v in self.keys.values()
                if v["owner_uid"] == uid]
        return {"uid": uid, "keys": len(mine),
                "bytes": sum(len(v["data"]) for v in mine),
                "quota": self.uid_quotas.get(uid)}

    def describe_key(self, cred, name, ring="session"):
        """KEYCTL_DESCRIBE 形: 元数据不回 payload。"""
        k = self._key(ring, name)
        _key_perm_check(cred, k, ring, ("view",))
        proof = self.policy.check_access(
            cred.context, k["label"], "key", ("view",),
            op="key_describe")
        return {"serial": k.get("serial"),  # phase13
                "ring": ring, "name": name,
                "label": k["label"], "uid": k["owner_uid"],
                "gid": k["owner_gid"], "size": len(k["data"]),
                "revoked": bool(k.get("revoked")),
                "expired": self._expired(k)}, proof

    # ---- phase13: /proc/keys 视图 (serial/flags/perm)
    def proc_keys(self, cred):
        """ID Flags Usage Timeout Perm UID GID Type Desc 形;
        非 root 只见自有 uid key, root 见全集; payload
        不回。flags: I instantiated/R revoked/E expired。"""
        proof = self.policy.check_access(
            cred.context, cred.context, "key",
            ("view",), op="proc_keys")
        lines = []
        seen_serial = set()  # phase14 一 serial 一行
        for (ring, name), k in sorted(
                self.keys.items(),
                key=lambda kv: kv[1].get("serial", 0)):
            if cred.euid != 0 and \
                    k["owner_uid"] != cred.euid:
                continue
            if k.get("serial") in seen_serial:
                continue
            seen_serial.add(k.get("serial"))
            usage = sum(1 for v in self.keys.values()
                        if v.get("serial") == k.get("serial"))
            flags = "R" if k.get("revoked") else \
                "E" if self._expired(k) else "I"
            timeout = "perm" if k.get("expires") is None \
                else str(max(0, int(k["expires"] - self.now)))
            perm = 0
            bit = {"view": 1, "read": 2, "write": 4,
                   "search": 8, "link": 16, "setattr": 32}
            for who, names in k["perms"].items():
                shift = {"possessor": 24, "user": 16,
                         "group": 8, "other": 0}.get(who, 0)
                perm |= sum(bit[n] for n in names) << shift
            lines.append(
                "%08x %s %d %s %08x %5d %5d user %s:%s" % (
                    k.get("serial", 0), flags, usage, timeout,
                    perm, k["owner_uid"], k["owner_gid"],
                    ring, name))  # phase14 usage=链接计数
        return lines, proof

    # ---- phase12: /proc/sys/kernel/keys sysctl 面
    def sysctl_read(self, cred, name):
        if name not in self.sysctl:
            raise RootError("enoent", "keys sysctl %s" % name)
        proof = self.policy.check_access(
            cred.context, cred.context, "key",
            ("view",), op="key_sysctl_read")
        return self.sysctl[name], proof

    def sysctl_write(self, cred, name, value):
        """写 sysctl: 自有 root uid0 才可写 (DAC 面 eperm
        与只放行分开), 坏名/坏值响亮拒, 写后真生效于
        create_key 配额判定, 出证明。"""
        if name not in self.sysctl:
            raise RootError("enoent", "keys sysctl %s" % name)
        if cred.euid != 0:
            raise RootError("eperm", "keys sysctl not root")
        if not isinstance(value, int) or value < 0:
            raise RootError("einval", "keys sysctl value")
        proof = self.policy.check_access(
            cred.context, cred.context, "key",
            ("setattr",), op="key_sysctl_write")
        self.sysctl[name] = value
        return proof

    def sysctl_list(self, cred):
        proof = self.policy.check_access(
            cred.context, cred.context, "key",
            ("view",), op="key_sysctl_list")
        return dict(self.sysctl), proof

    def delete_ring(self, cred, name):
        """删环子树: 环内 key 与子环真删, session 拒删,
        删后同名可重建。"""
        if name == "session":
            raise RootError("einval", "delete session ring")
        if name not in self.rings:
            raise RootError("enoent", "ring %s" % name)
        proof = self.policy.check_access(
            cred.context, cred.context, "key", ("write",),
            op="keyring_delete")
        want, stack = set(), [name]
        while stack:
            cur = stack.pop(); want.add(cur)
            stack += [n for n, par in self.rings.items()
                      if par == cur and n not in want]
        gone = sorted("%s/%s" % kn for kn in self.keys
                      if kn[0] in want)
        for kn in [kn for kn in self.keys if kn[0] in want]:
            del self.keys[kn]
        for rn in want:
            del self.rings[rn]
        return gone, proof

    # ---- phase8: key 权限位细分 (possessor/user/group/
    # other x view/read/write/search/link/setattr)。
    # 权限位为 DAC 面真判定 (缺位 eacces 响亮拒), 与
    # SELinux 只放行分开; root 自有 UID0 旁路记录。
    def getperm(self, cred, name, ring="session"):
        k = self._key(ring, name)
        _key_perm_check(cred, k, ring, ("view",))
        return {c: sorted(v) for c, v in k["perms"].items()}

    def setperm(self, cred, name, perms, ring="session"):
        k = self._key(ring, name)
        if cred.euid not in (0, k["owner_uid"]):
            raise RootError("eperm", "key setperm not owner")
        norm = _key_perms_norm(perms)
        proof = self.policy.check_access(
            cred.context, k["label"], "key", ("setattr",),
            op="key_setperm")
        k["perms"] = norm
        return proof


KEY_PERMS = ("view", "read", "write", "search", "link",
             "setattr")
KEY_CATEGORIES = ("possessor", "user", "group", "other")


def _key_perms_norm(perms):
    """权限位规范化: None=possessor/user 全位 group/other
    空; 坏类别/坏权限响亮拒。"""
    if perms is None:
        return {"possessor": set(KEY_PERMS),
                "user": set(KEY_PERMS),
                "group": set(), "other": set()}
    out = {c: set() for c in KEY_CATEGORIES}
    for cat, vals in dict(perms).items():
        if cat not in out:
            raise RootError("einval", "key category %s" % cat)
        bad = set(vals) - set(KEY_PERMS)
        if bad:
            raise RootError("einval",
                            "key perm %s" % sorted(bad))
        out[cat] = set(vals)
    return out


def _key_perm_ok(cred, key, ring, needed):
    if cred.euid == 0:             # 自有 root DAC 旁路
        return True
    cats = {"other"}
    if cred.euid == key["owner_uid"]:
        cats.add("user")
        if ring == "session":
            cats.add("possessor")
    if cred.egid == key["owner_gid"] or \
            key["owner_gid"] in cred.groups:
        cats.add("group")
    have = set()
    for c in cats:
        have |= key["perms"][c]
    return set(needed) <= have


def _key_perm_check(cred, key, ring, needed):
    if not _key_perm_ok(cred, key, ring, needed):
        raise RootError("eacces",
                        "key perm %s" % ",".join(needed))


# ---- phase8: execmem 真 mmap 区域面 (PROT 位真语义)。
# PROT_EXEC 映射/mprotect 加执行经 execmem 门 (文件面另
# execmod 门) 只放行; PROT_READ/WRITE 缺位为内存保护面
# 真判定 eacces, 与 SELinux 分开; munmap 真删可重建。
PROT_NONE, PROT_READ, PROT_WRITE, PROT_EXEC = 0, 1, 2, 4


class MmapSystem:
    """phase17 全系统映射登记: 多进程 (多 MmapTable) 同
    文件 shared 映射共同分摊 Pss, 非只计本表。"""

    def __init__(self):
        self.tables = []

    def register(self, table):
        if table not in self.tables:
            self.tables.append(table)

    def unregister(self, table):
        """phase18 进程退出注销: 表离系统登记, 其 shared
        映射不再参与他表 Pss 分摊; 未登记响亮拒。"""
        if table not in self.tables:
            raise RootError("enoent", "mmap system table")
        self.tables.remove(table)
        if table.system is self:
            table.system = None

    def smaps_rollup(self, cred):
        """phase18 全系统 rollup (smaps_rollup 形): 汇总
        同 system 全部进程表 Size/Rss/Pss/Swap/SwapPss,
        Pss 已按跨进程 sharers 分摊故汇总不重复计。"""
        if not self.tables:
            raise RootError("enoent", "mmap system empty")
        tot = {"Size": 0, "Rss": 0, "Pss": 0, "Swap": 0,
               "SwapPss": 0, "tables": len(self.tables),
               "regions": 0}
        proof = None
        for t in list(self.tables):
            for mid in list(t.regions):
                row, proof = t.smaps(cred, mid)
                tot["regions"] += 1
                for k in ("Size", "Rss", "Pss", "Swap",
                          "SwapPss"):
                    tot[k] += row[k]
        return tot, proof


class MmapTable:
    """模型 mmap 面: 区域真存字节, 不冒充真机内存/
    真 PROT_EXEC 硬件执行。"""

    def __init__(self, policy, system=None):
        self.policy = policy
        self.system = system       # phase17 跨进程登记
        if system is not None:
            system.register(self)
        self.regions = {}
        self._next = 1
        self._next_pfn = 0x1000  # phase16 模型 PFN 分配器

    def _region(self, mid):
        if mid not in self.regions:
            raise RootError("enoent", "mmap %s" % mid)
        return self.regions[mid]

    def _alloc_pfn(self, size):
        """phase16: 单调分配模型 PFN 段, munmap 后不复用,
        跨区域不重叠 (非真物理帧号不冒充)。"""
        base = self._next_pfn
        self._next_pfn += (size + self.PAGE - 1) // self.PAGE
        return base

    def _exec_gate(self, cred, fs, path):
        proof = self.policy.check_access(
            cred.context, cred.context, "process",
            ("execmem",), op="mmap_prot_exec")
        out = dict(proof)
        out["boolean_allow_execmem"] = \
            self.policy.security_get_boolean_active(
                "allow_execmem") \
            if "allow_execmem" in self.policy.booleans else None
        if path is not None:
            if fs is None:
                raise RootError("einval", "execmod needs fs")
            out["execmod"] = fs._gate(cred, path, "execmod",
                                      "mmap_execmod")
        return out

    def mmap(self, cred, size, prot=PROT_READ | PROT_WRITE,
              fs=None, path=None, data=b"", shared=False):
        if not isinstance(size, int) or size <= 0:
            raise RootError("einval", "mmap size %r" % (size,))
        if prot & ~7:
            raise RootError("einval", "prot %r" % (prot,))
        if len(data) > size:
            raise RootError("einval", "mmap data > size")
        proof = None
        if prot & PROT_EXEC:
            proof = self._exec_gate(cred, fs, path)
        mid = self._next
        self._next += 1
        buf = bytearray(size)
        buf[:len(data)] = data
        self.regions[mid] = {
            "buf": buf, "prot": prot, "owner_uid": cred.euid,
            "label": (fs.getfilecon(path) if path and fs
                      else cred.context), "path": path,
            "shared": bool(shared), "fs": fs,  # phase9
            "dirty": set(),        # phase11 脏页集
            "wp": set(), "soft_dirty": set(),
            "wp_faults": 0,        # phase12 软脏页
            "swapped": set(), "swap": {},  # phase14 换出页
            "pfn_base": self._alloc_pfn(size)}  # phase16
        return mid, proof

    def mprotect(self, cred, mid, prot, fs=None):
        r = self._region(mid)
        if prot & ~7:
            raise RootError("einval", "prot %r" % (prot,))
        proof = None
        if prot & PROT_EXEC and not r["prot"] & PROT_EXEC:
            proof = self._exec_gate(cred, fs, r["path"])
        r["prot"] = prot
        return proof

    def _fault_in(self, r, pages):
        """phase14: 换出页访问真换入, 内容自 swap 面恢复。"""
        for pg in pages:
            if pg in r.get("swapped", set()):
                r["swapped"].discard(pg)
                saved = r.get("swap", {}).pop(pg, b"")
                lo = pg * self.PAGE
                r["buf"][lo:lo + len(saved)] = saved

    def write(self, cred, mid, data, offset=0):
        r = self._region(mid)
        if not r["prot"] & PROT_WRITE:
            raise RootError("eacces", "mmap not writable")
        if offset < 0 or offset + len(data) > len(r["buf"]):
            raise RootError("einval", "mmap write range")
        if data:
            self._fault_in(r, range(
                offset // self.PAGE,
                (offset + len(data) - 1) // self.PAGE + 1))
        r["buf"][offset:offset + len(data)] = data
        if data:                   # phase11 脏页标记
            pages = range(offset // self.PAGE,
                          (offset + len(data) - 1)
                          // self.PAGE + 1)
            r.setdefault("dirty", set()).update(pages)
            # phase12 写保护页首写 fault: 记软脏并解保护
            for pg in pages:
                if pg in r.get("wp", set()):
                    r["wp"].discard(pg)
                    r.setdefault("soft_dirty", set()).add(pg)
                    r["wp_faults"] = r.get("wp_faults", 0) + 1
        return len(data)

    def dirty_pages(self, cred, mid):
        """phase11: 脏页集查询 (页号升序), 门只放行。"""
        r = self._region(mid)
        proof = self.policy.check_access(
            cred.context, r["label"], "process",
            ("getattr",), op="mmap_dirty_pages")
        return sorted(r.get("dirty", set())), proof

    def read(self, cred, mid, size=None, offset=0):
        r = self._region(mid)
        if not r["prot"] & PROT_READ:
            raise RootError("eacces", "mmap not readable")
        if offset < 0 or offset > len(r["buf"]):
            raise RootError("einval", "mmap read range")
        end = len(r["buf"]) if size is None \
            else min(len(r["buf"]), offset + size)
        if end > offset:           # phase14 读换入
            self._fault_in(r, range(
                offset // self.PAGE,
                (end - 1) // self.PAGE + 1))
        return bytes(r["buf"][offset:end])

    def exec_digest(self, cred, mid):
        """可执行区域身份证明摘要: 非 EXEC 响亮拒, 回
        内容 sha256 + 标签, 不冒充真执行。"""
        r = self._region(mid)
        if not r["prot"] & PROT_EXEC:
            raise RootError("eacces", "mmap not executable")
        proof = self.policy.check_access(
            cred.context, r["label"], "process",
            ("execmem",), op="mmap_exec_digest")
        return {"sha256": _hashlib.sha256(
                    bytes(r["buf"])).hexdigest(),
                "label": r["label"], "proof": proof}

    def msync(self, cred, mid):
        """MAP_SHARED 真回写文件 (经 gated_write 门只
        放行); 私有映射响亮拒不冒充回写。"""
        r = self._region(mid)
        if not r.get("shared") or not r["path"] \
                or r.get("fs") is None:
            raise RootError("einval", "msync not shared")
        data = bytes(r["buf"]).rstrip(b"\x00")
        out = r["fs"].gated_write(cred, r["path"], data)
        r["dirty"] = set()         # phase11 全量回写清脏
        return out

    # ---- phase10: 页粒度 msync/mremap/madvise
    PAGE = 4096

    def msync_range(self, cred, mid, offset, length):
        """页粒度部分回写: offset 须页对齐, 只回写
        [offset, offset+length) 段, 文件其余字节保留;
        私有/无文件响亮拒。"""
        r = self._region(mid)
        if not r.get("shared") or not r["path"] \
                or r.get("fs") is None:
            raise RootError("einval", "msync not shared")
        if offset < 0 or offset % self.PAGE or length <= 0 \
                or offset + length > len(r["buf"]):
            raise RootError("einval", "msync range")
        try:
            cur = r["fs"].gated_read(cred, r["path"])[0]
        except RootError as e:
            if e.kind != "enoent":
                raise
            cur = b""
        if len(cur) < offset + length:
            cur = cur + b"\x00" * (offset + length - len(cur))
        new = cur[:offset] + bytes(
            r["buf"][offset:offset + length]) + \
            cur[offset + length:]
        out = r["fs"].gated_write(cred, r["path"], new)
        r["dirty"] = {p for p in r.get("dirty", set())  # p11
                      if not offset // self.PAGE <= p
                      <= (offset + length - 1) // self.PAGE}
        return out

    def mremap(self, cred, mid, new_size):
        """扩/缩区域保内容: 扩零填, 缩截断; 坏尺寸拒。"""
        r = self._region(mid)
        if not isinstance(new_size, int) or new_size <= 0:
            raise RootError("einval", "mremap size")
        proof = self.policy.check_access(
            cred.context, r["label"], "process",
            ("execmem",) if r["prot"] & PROT_EXEC
            else ("setattr",), op="mremap")
        if new_size > len(r["buf"]):  # phase16 扩容换新 PFN 段
            r["pfn_base"] = self._alloc_pfn(new_size)
        buf = bytearray(new_size)
        n = min(new_size, len(r["buf"]))
        buf[:n] = r["buf"][:n]
        r["buf"] = buf
        r["dirty"] = {p for p in r.get("dirty", set())  # p11
                      if p * self.PAGE < new_size}
        r["swapped"] = {p for p in r.get("swapped", set())
                        if p * self.PAGE < new_size}  # p14
        r["swap"] = {p: v for p, v in r.get("swap", {}).items()
                     if p * self.PAGE < new_size}
        return proof

    def madvise(self, cred, mid, advice):
        r = self._region(mid)
        if advice not in ("normal", "random", "sequential",
                          "willneed", "dontneed", "pageout"):
            raise RootError("einval", "madvise %s" % advice)
        proof = self.policy.check_access(
            cred.context, r["label"], "process",
            ("setattr",), op="madvise")
        if advice == "pageout":    # phase14 MADV_PAGEOUT 形
            npages = (len(r["buf"]) + self.PAGE - 1) \
                // self.PAGE
            for pg in range(npages):
                if pg in r.get("swapped", set()):
                    continue
                lo = pg * self.PAGE
                r.setdefault("swap", {})[pg] = bytes(
                    r["buf"][lo:lo + self.PAGE])
                r["buf"][lo:lo + self.PAGE] = \
                    b"\x00" * len(r["buf"][lo:lo + self.PAGE])
                r.setdefault("swapped", set()).add(pg)
        if advice == "willneed":   # phase14 预换入
            self._fault_in(r, list(r.get("swapped", set())))
        if advice == "dontneed":
            r["buf"] = bytearray(len(r["buf"]))
            r["swapped"] = set(); r["swap"] = {}  # p14
            r["dirty"] = set(range(  # phase11 清零即脏
                (len(r["buf"]) + self.PAGE - 1) // self.PAGE))
        r["advice"] = advice
        return proof

    # ---- phase12: 软脏页 (clear_refs 形)
    def clear_refs(self, cred, mid):
        """清软脏并对全区域页武装写保护 (同 clear_refs=4
        形); 之后首写每页记 wp fault + 软脏。"""
        r = self._region(mid)
        proof = self.policy.check_access(
            cred.context, r["label"], "process",
            ("setattr",), op="mmap_clear_refs")
        npages = (len(r["buf"]) + self.PAGE - 1) // self.PAGE
        r["soft_dirty"] = set()
        r["wp"] = set(range(npages))
        r["wp_faults"] = 0
        return proof

    def soft_dirty_pages(self, cred, mid):
        r = self._region(mid)
        proof = self.policy.check_access(
            cred.context, r["label"], "process",
            ("getattr",), op="mmap_soft_dirty")
        return {"soft_dirty": sorted(r.get("soft_dirty", set())),
                "wp_armed": sorted(r.get("wp", set())),
                "wp_faults": r.get("wp_faults", 0)}, proof

    # ---- phase13: pagemap 快照 (present/file/soft-dirty)
    def pagemap(self, cred, mid):
        """每页 64 位项形: bit63 present, bit62 swapped,
        bit61 file/shared, bit56 exclusive, bit55 soft-dirty,
        低位模型 PFN/swap 偏移 (mid<<20|page, 非真物理帧号
        不冒充); dontneed 清零页仍 present 形。"""
        r = self._region(mid)
        proof = self.policy.check_access(
            cred.context, r["label"], "process",
            ("getattr",), op="mmap_pagemap")
        npages = (len(r["buf"]) + self.PAGE - 1) // self.PAGE
        out = []
        for pg in range(npages):
            base = r.get("pfn_base", mid << 20)  # phase16
            if pg in r.get("swapped", set()):  # phase14
                # Linux swapped 形: bit62 + type[0:5] +
                # offset[5:] (模型 swap type=0)
                v = (1 << 62) | ((base + pg) << 5)
            else:
                v = (1 << 63) | (base + pg)
                if not r.get("shared"):
                    v |= 1 << 56   # exclusive 私有页
            if r.get("shared") and r.get("path"):
                v |= 1 << 61
            if pg in r.get("soft_dirty", set()):
                v |= 1 << 55
            out.append(v)
        return out, proof

    @staticmethod
    def pagemap_decode(entry):
        """phase16: pagemap 项解码面 (present/swapped/file/
        exclusive/soft_dirty + pfn 或 swap type/offset)。"""
        if not isinstance(entry, int) or entry < 0 \
                or entry >> 64:
            raise RootError("einval", "pagemap entry")
        out = {"present": bool(entry & (1 << 63)),
               "swapped": bool(entry & (1 << 62)),
               "file": bool(entry & (1 << 61)),
               "exclusive": bool(entry & (1 << 56)),
               "soft_dirty": bool(entry & (1 << 55))}
        if out["swapped"] and not out["present"]:
            out["swap_type"] = entry & 0x1f
            out["swap_offset"] = (entry >> 5) & ((1 << 50) - 1)
        else:
            out["pfn"] = entry & ((1 << 55) - 1)
        return out

    # ---- phase15: madvise 逐页范围 + mincore/smaps
    def madvise_range(self, cred, mid, advice, offset, length):
        """逐页范围形: offset 页对齐, 只作用范围内页;
        pageout/willneed/dontneed 真换出/换入/清零该段,
        其余页不动; 坏范围/坏 advice 响亮拒。"""
        r = self._region(mid)
        if advice not in ("normal", "random", "sequential",
                          "willneed", "dontneed", "pageout"):
            raise RootError("einval", "madvise %s" % advice)
        if offset < 0 or offset % self.PAGE or length <= 0 \
                or offset + length > len(r["buf"]):
            raise RootError("einval", "madvise range")
        proof = self.policy.check_access(
            cred.context, r["label"], "process",
            ("setattr",), op="madvise_range")
        pages = range(offset // self.PAGE,
                      (offset + length - 1) // self.PAGE + 1)
        if advice == "pageout":
            for pg in pages:
                if pg in r.get("swapped", set()):
                    continue
                lo = pg * self.PAGE
                seg = r["buf"][lo:lo + self.PAGE]
                r.setdefault("swap", {})[pg] = bytes(seg)
                r["buf"][lo:lo + self.PAGE] = \
                    b"\x00" * len(seg)
                r.setdefault("swapped", set()).add(pg)
        elif advice == "willneed":
            self._fault_in(r, list(pages))
        elif advice == "dontneed":
            for pg in pages:
                lo = pg * self.PAGE
                seg = r["buf"][lo:lo + self.PAGE]
                r["buf"][lo:lo + self.PAGE] = \
                    b"\x00" * len(seg)
                r.get("swapped", set()).discard(pg)
                r.get("swap", {}).pop(pg, None)
            r.setdefault("dirty", set()).update(pages)
        return proof

    def mincore(self, cred, mid):
        """驻留向量: present 页 1, swapped 页 0。"""
        r = self._region(mid)
        proof = self.policy.check_access(
            cred.context, r["label"], "process",
            ("getattr",), op="mmap_mincore")
        npages = (len(r["buf"]) + self.PAGE - 1) // self.PAGE
        return [0 if pg in r.get("swapped", set()) else 1
                for pg in range(npages)], proof

    def smaps(self, cred, mid):
        """smaps 形汇总 (KiB): Size/Rss/Pss/Swap/Dirty 按
        真页集计; phase16 shared 同文件多映射 Pss/SwapPss
        按映射数分摊, 私有全额。"""
        r = self._region(mid)
        proof = self.policy.check_access(
            cred.context, r["label"], "process",
            ("getattr",), op="mmap_smaps")
        npages = (len(r["buf"]) + self.PAGE - 1) // self.PAGE
        swap = len(r.get("swapped", set()))
        rss = npages - swap
        kib = self.PAGE // 1024
        sharers = 1
        if r.get("shared") and r.get("path"):
            # phase17: 同 system 内各进程表共同分摊
            tables = self.system.tables if self.system \
                else [self]
            sharers = sum(
                1 for t in tables
                for o in t.regions.values()
                if o.get("shared")
                and o.get("path") == r["path"]
                and o.get("fs") is r.get("fs")) or 1
        return {"Size": npages * kib, "Rss": rss * kib,
                "Pss": rss * kib / sharers,
                "Sharers": sharers, "Swap": swap * kib,
                "Private_Dirty": len(r.get("dirty", set()))
                * kib if not r.get("shared") else 0,
                "Shared_Dirty": len(r.get("dirty", set()))
                * kib if r.get("shared") else 0,
                "SwapPss": swap * kib / sharers}, proof

    def smaps_rollup(self, cred):
        """phase18 本表 rollup: 全部区域汇总 (Pss 含跨
        进程分摊口径同 smaps)。"""
        tot = {"Size": 0, "Rss": 0, "Pss": 0, "Swap": 0,
               "SwapPss": 0, "regions": 0}
        proof = None
        for mid in list(self.regions):
            row, proof = self.smaps(cred, mid)
            tot["regions"] += 1
            for k in ("Size", "Rss", "Pss", "Swap",
                      "SwapPss"):
                tot[k] += row[k]
        if proof is None:
            proof = self.policy.check_access(
                cred.context, cred.context, "process",
                ("getattr",), op="mmap_smaps_rollup")
        return tot, proof

    def munmap(self, cred, mid):
        self._region(mid)
        del self.regions[mid]
