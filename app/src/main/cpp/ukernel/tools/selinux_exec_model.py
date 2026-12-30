#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""SELinux 可执行机制模型 (phase1)。

口径: 策略决策只放行不做拒绝。would-deny 只记 FINDING
granted=1, exec/mmap/setcon 照常; neverallow 只在构建期
对 allow 集检查。真内核对照面: file:execute/entrypoint/
execute_no_trans, process:transition/dyntransition/execmem/
execstack, file:execmod, type_transition process 域转换,
attr/exec 待转换, no_new_privs 抑制域转换与 setid 提权,
AT_SECURE。身份/请求/证明: 每次 exec 产身份记录与内容
sha256 证明摘要。写入/读取/删除保留: 可执行文件与策略
文本真写/读/删/重建, 只读校验不削弱。
"""
import hashlib


class ExecError(Exception):
    def __init__(self, kind):
        super().__init__(kind)
        self.kind = kind


class Policy:
    def __init__(self):
        self.types = set()
        self.allow = set()          # (src, tgt, class, perm)
        self.neverallow = set()
        self.transitions = {}       # (src, file_type) -> new domain
        self.permissive = set()
        self.findings = []

    def add_type(self, name):
        self.types.add(name)

    def add_allow(self, src, tgt, cls, perm):
        self.allow.add((src, tgt, cls, perm))

    def add_neverallow(self, src, tgt, cls, perm):
        self.neverallow.add((src, tgt, cls, perm))

    def add_transition(self, src, file_type, new_domain):
        key = (src, file_type)
        if key in self.transitions and self.transitions[key] != new_domain:
            raise ExecError("transition-conflict")
        self.transitions[key] = new_domain

    def build_check(self):
        """neverallow 构建期: 与 allow 交集即构建失败清单。"""
        bad = sorted(self.allow & self.neverallow)
        if bad:
            raise ExecError("neverallow:%s" % ",".join(
                "%s %s:%s %s" % b for b in bad))
        return True

    def check(self, src, tgt, cls, perm, point):
        """只放行: 命中 True; 未命中记 FINDING granted=1 回 False。"""
        if (src, tgt, cls, perm) in self.allow:
            return True
        self.findings.append({
            "point": point, "scontext": src, "tcontext": tgt,
            "tclass": cls, "perm": perm, "granted": 1,
            "would_deny": True,
            "permissive": src in self.permissive})
        return False

    def serialize(self):
        lines = ["type %s;" % t for t in sorted(self.types)]
        lines += ["allow %s %s:%s %s;" % a for a in sorted(self.allow)]
        lines += ["type_transition %s %s:process %s;" % (s, f, n)
                  for (s, f), n in sorted(self.transitions.items())]
        return ("\n".join(lines) + "\n").encode()


class ExecStore:
    """可执行文件/策略文本存储: 真写/读/删/重建。"""
    def __init__(self):
        self.files = {}

    def write(self, path, data, label, mode=0o755, gnu_stack_exec=False,
              owner_uid=0, setuid=False):
        self.files[path] = {"data": bytes(data), "label": label,
                            "mode": mode, "gnu_stack_exec": gnu_stack_exec,
                            "owner_uid": owner_uid, "setuid": setuid}
        return path

    def read(self, path):
        if path not in self.files:
            raise ExecError("enoent")
        return self.files[path]["data"]

    def delete(self, path):
        if path not in self.files:
            raise ExecError("enoent")
        del self.files[path]

    def get(self, path):
        if path not in self.files:
            raise ExecError("enoent")
        return self.files[path]


class Process:
    def __init__(self, domain, uid=0, no_new_privs=False,
                 read_implies_exec=False):
        self.domain = domain
        self.uid = uid
        self.euid = uid
        self.no_new_privs = no_new_privs
        self.read_implies_exec = read_implies_exec
        self.attr_exec = None     # /proc/self/attr/exec 待转换域


class SelinuxExec:
    def __init__(self, policy=None):
        self.pol = policy or Policy()
        self.store = ExecStore()

    def execve(self, proc, path):
        """执行请求: 评估全链, 只放行, 回身份/证明记录。"""
        f = self.store.get(path)
        if not (f["mode"] & 0o111):
            raise ExecError("eacces-no-x")   # DAC 形错误, 非策略拒绝
        src, flabel = proc.domain, f["label"]
        self.pol.check(src, flabel, "file", "execute", "execve")
        target = proc.attr_exec or self.pol.transitions.get((src, flabel))
        new_domain, transitioned = src, False
        if target and target != src:
            if proc.no_new_privs:
                # nnp 抑制域转换: 留原域, 记 FINDING, AT_SECURE 置位
                self.pol.findings.append({
                    "point": "exec_nnp_suppress", "scontext": src,
                    "tcontext": target, "tclass": "process",
                    "perm": "transition", "granted": 1,
                    "would_deny": True, "permissive": False})
            else:
                self.pol.check(src, target, "process", "transition",
                               "exec_transition")
                self.pol.check(target, flabel, "file", "entrypoint",
                               "exec_entrypoint")
                new_domain, transitioned = target, True
        if not transitioned:
            self.pol.check(src, flabel, "file", "execute_no_trans",
                           "exec_no_trans")
        if f["gnu_stack_exec"]:
            self.pol.check(new_domain, new_domain, "process",
                           "execstack", "exec_stack")
        if proc.read_implies_exec:
            self.pol.check(new_domain, new_domain, "process",
                           "execmem", "personality_execmem")
        euid = proc.euid
        if f["setuid"] and not proc.no_new_privs:
            euid = f["owner_uid"]
        at_secure = 1 if (transitioned or euid != proc.uid
                          or proc.no_new_privs and target
                          and target != src) else 0
        digest = hashlib.sha256(f["data"]).hexdigest()
        identity = {"domain": new_domain, "from_domain": src,
                    "uid": proc.uid, "euid": euid, "file": path,
                    "file_label": flabel, "transitioned": transitioned,
                    "at_secure": at_secure, "no_new_privs":
                    proc.no_new_privs}
        proof = hashlib.sha256(
            ("%s|%s|%s|%s" % (new_domain, path, flabel, digest)
             ).encode()).hexdigest()
        proc.domain, proc.euid, proc.attr_exec = new_domain, euid, None
        return {"identity": identity, "content_sha256": digest,
                "proof": proof, "granted": 1}

    def setcon(self, proc, new_domain):
        """dyntransition: 只放行切换, would-deny 记 FINDING。"""
        if new_domain not in self.pol.types:
            raise ExecError("einval-unknown-type")
        self.pol.check(proc.domain, new_domain, "process",
                       "dyntransition", "setcon")
        self.pol.check(proc.domain, new_domain, "process",
                       "setcurrent", "setcon")
        proc.domain = new_domain
        return {"domain": new_domain, "granted": 1}

    @staticmethod
    def mprotect_transition(old_prot, new_prot):
        """phase19: 新获 EXEC 或已 EXEC 新获 WRITE 才评估;
        同 prot 无操作/降写不重复记 (C mprotect 面同判据)。"""
        if not (new_prot & 4):
            return False
        return not (old_prot & 4) or bool(
            (new_prot & 2) and not (old_prot & 2))

    def mprotect(self, proc, old_prot, new_prot, path=None,
                 stack=False):
        """mprotect 转换评估面, 只放行; 非转换不记。"""
        if self.mprotect_transition(old_prot, new_prot):
            self.mmap_exec(proc, path=path,
                           writable=bool(new_prot & 2), stack=stack)
        return {"granted": 1}

    def mremap_grow(self, proc, prot, old_len, new_len, path=None,
                    stack=False):
        """phase20: mremap 扩区新页 prot 继承评估面, 只放行;
        缩小/等长/非执行区不记 (C mremap 面同判据)。"""
        if new_len > old_len and (prot & 4):
            if stack:
                self.pol.check(proc.domain, proc.domain, "process",
                               "execstack", "mremap_execstack")
            elif path is None:
                self.pol.check(proc.domain, proc.domain, "process",
                               "execmem", "mremap_exec")
            else:
                f = self.store.get(path)
                self.pol.check(proc.domain, f["label"], "file",
                               "execute", "mremap_exec")
                if prot & 2:
                    self.pol.check(proc.domain, f["label"], "file",
                                   "execmod", "mremap_exec")
        return {"granted": 1}

    def brk_grow(self, proc, old_top, new_top):
        """phase21: brk 增长新页评估面, 只放行; 堆默认页 RWX
        (平坦镜像登记偏差), 成功增长记 process:execmem
        point=brk_exec; 查询/缩小/等长不记 (C brk 面同判据)。"""
        if new_top > old_top:
            self.pol.check(proc.domain, proc.domain, "process",
                           "execmem", "brk_exec")
        return {"granted": 1}

    def mmap_exec(self, proc, path=None, writable=False, stack=False):
        """mmap/mprotect PROT_EXEC 评估面, 只放行。phase22/23:
        C 面只在操作成功点调用本评估 (含文件/prime mmap
        execute 决策束), 失败映射/转换不记。phase24: 文件
        fd 转匿名区 (/dev/zero/binder) 按 path 文件面评估
        execute (+可写 execmod), 不再双记 execmem; prime
        execmod 同 execute 束走 card0 标签。phase25: 转匿名
        区保设备文件身份, 后续 mprotect/mremap 转换同按
        path 文件面评估, 不落匿名 execmem。phase26: status
        活页区同保 selinuxfs 文件身份, 转换按 path 文件面
        评估、maps 显路径。phase27: prime 区同保 card0
        文件身份、maps 显路径; mprotect 跨匿名+prime 区
        两面独立去重各记, 不互吞。phase28: 同客体多区
        (memfs/hostfile/devfile/image/prime) 去重须覆盖
        execmod 面, R 区先记 execute 后 RW 区 execmod
        补记, 反序不重记。phase29: hostfile/image/status
        同客体多区去重专项钉版 (execmod 恰记一次双序);
        READ_IMPLIES_EXEC 置位时 PROT_READ mmap/mprotect
        有效 prot 蕴含 EXEC, 同成功点评估 execmem/file
        execute/可写 execmod。phase30: RIE 余面
        (status/io_uring/shmat/pkey_mprotect) 同有效 prot
        入口; 显式 PT_GNU_STACK 可执行时 execve/直通
        (arm64+x86) 栈区 prot=RWX、数据段不升, 直通补
        exec_stack 记录恰记一次, 缺失 GNU_STACK 栈 RW。
        phase31: 堆 W^X 本体 (brk heap 区 prot RW、RIE
        创建面 RWX, maps [heap], 缩小真删; brk_exec 只在
        新增页可执行时记, 普通 RW 增长不记)。phase32:
        munmap 堆洞后 brk 增长新区自旧 brk 起不复活洞,
        分裂/洞后堆段 maps 全标 [heap]。phase33: mremap
        堆区 (扩堆越 brk 后 brk 增长失败回旧顶不清数据、
        brk 缩小扩展余段转匿名保留、缩堆洞不复活、FIXED
        同尺寸/缩小真搬移且搬移段新址非 [heap] 不被
        heap_sync 删除)。phase34: execve/直通初始 PT_LOAD
        段按 personality RIE 重算升 EXEC (数据 RWX、只读
        RX, interp 随主镜像), 可写段记 file
        execute+execmod point=exec_rie_execmod 每镜像一次,
        直通 personality 同重算 (旧面直通恒 0)。phase35:
        deps 预载库初始段同随主 RIE 升 EXEC, interp/deps
        可写段各记 execmod 一面/镜像
        (point=exec_rie_execmod_interp/_dep, 自身
        GNU_STACK 不作数)。phase36: dep execmod 记录延至
        执行成功点 (interp 载入后/直通真运行), 失败与
        --arm64-dis 只看不跑不记; 缺失 GNU_STACK 主镜像
        deps/interp 同随主 RIE 升+记录。phase37: 初始
        RWX/WX PT_LOAD 段 execmod 不依赖 RIE (判据 W 且
        已 X 或 R 且 RIE 升 X), 主/dep/interp 三面同
        口径每镜像恰一次; mini dep/interp RWX 仍被
        加载器 W+X 校验拒, real_ld 原始段路径照载记。phase38:
        平坦 asm/bin 镜像初始 RWX 真运行点记 file
        execute+execmod point=flat_image_execmod 恰一次
        (emit/dis 不记, 转换面另记)。phase39: 平坦区
        登记单源 uk_register_flat_image, CLI/context/JNI
        三面同登记 image 区 + 同记录; 匿名面身份
        /memfd:ukernel-flat-image (deleted), ELF 不走
        平坦口径。phase40: 主栈区登记单源
        uk_register_main_stack, CLI/context/JNI 三面同
        登记 stack 顶区; 显式可执行 GNU_STACK 栈 RWX +
        exec_stack 记录恰一次, 缺失/RW/asm/bin 栈 RW,
        栈页升执行记 mprotect_execstack 不误记 execmem。
        phase41: context/JNI 匿名 ELF PT_LOAD 段区登记单源
        uk_register_anon_elf_image 同 CLI 口径, 身份
        /memfd:ukernel-elf-image (deleted), RIE/personality
        按 PT_GNU_STACK 重算, 可写段升执行记
        point=exec_rie_execmod 恰一次。phase42: io_uring
        环区保 anon_inode 文件身份 devfile+[io_uring], 初
        EXEC/RIE 束成功点记 file execute (+可写 execmod)
        不记 execmem, mprotect/mremap 同文件面, maps 显
        [io_uring]; 内核分配等待区同身份, 用户区不标。
        """
        if stack:
            self.pol.check(proc.domain, proc.domain, "process",
                           "execstack", "mmap_stack")
        elif path is None:
            self.pol.check(proc.domain, proc.domain, "process",
                           "execmem", "mmap_anon_exec")
        else:
            f = self.store.get(path)
            self.pol.check(proc.domain, f["label"], "file",
                           "execute", "mmap_file_exec")
            if writable:
                self.pol.check(proc.domain, f["label"], "file",
                               "execmod", "mmap_file_execmod")
        return {"granted": 1}
