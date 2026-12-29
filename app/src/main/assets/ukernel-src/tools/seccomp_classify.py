#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""seccomp_classify.py — 第十八阶段: bionic seccomp 分类表数据驱动模型。

数据来源 (研究批次, 阿部 ひかり一方回传):
  batch-007 生成模型: 放行集 = (base - blocklist) | allowlist, 按
    (android_version, arch) 存四元组 (base/allow/block/priority),
    不存拍平表; priority 前置快捷判定。
  batch-008 (修正版 batch-008-allowed-db2470ce.json): Android 8.0-17
    逐 tag app 放行集名字层; statx 自 Android 11 入名单 (纠正 007 的 9),
    clone3/epoll_pwait2 自 15, openat2/faccessat2/fchmodat2/*xattrat 自 17,
    rseq/io_uring 家族截至 17 仍不在 app 放行集。
  batch-010 (batch-010-syscall-numbers-bc01397b.json): 号层映射 +
    system/app 差集 (system 多约 21-23 个特权调用); host 转发判定
    恒用 app 表, system 表只作 guest personality 语义。
  batch-012: clone 全版本全架构放行 (解析器漏行修正, 本数据已含);
    clone 参数顺序两架构互换: x86_64 (flags,stack,parent_tid,
    child_tid,tls) vs arm64 (flags,stack,parent_tid,tls,child_tid);
    arm64 无 fork/vfork 号, x86 fork/vfork 翻译 clone。
  batch-024: SECCOMP_PRIORITY 自 Android 11 存在, 内容 11-17 未变:
    [futex, ioctl] 顺序固定, 只影响判定性能不影响放行集。

诚实边界: 手头数据是 batch-008 计算出的放行集 (名字层), 不是 bionic
逐 tag 的 SYSCALLS.TXT/ALLOWLIST/BLOCKLIST 原文四文件。四元组在此
按公式反推分解 (derived quadruple): block = app 层挡出的特权集 +
block_common(swapon/swapoff), allow = app-only 追加 (renameat 自
api34 转 app allow; x86_64 getdents api29-36), base = (allowed -
allow) | block。分解满足 (base-block)|allow == allowed 逐
(版本 x 架构) 精确成立, 门禁全量验证; 但 base/allow/block 的原始
文件归属未经原文逐行核对, 不冒充原文四元组。原文拉取销账列剩余项。

分类语义 (host 转发恒用 app 表, batch-007/010):
  FORWARD     在该 (api,arch) app 放行集内, 可翻译号后发 host。
  TRANSLATE   x86_64 guest 旧调用 (open/poll/fork/access/readlink/
              dup2/rmdir/vfork), dispatcher 翻译成新调用再发 host;
              arm64 host 无此号, 永不原样转发 (open/readlink 虽在
              x86_64 Android 10+ 名单内, guest->arm64 host 仍翻译)。
  SIM_ENOSYS  模拟层自答 ENOSYS (或模拟状态回答), 绝不转发:
              rseq/io_uring 家族等 never-forward 家族 (任何版本),
              以及未入该版本名单的调用 (如 api<30 的 statx、
              api<35 的 clone3) —— 转发即 SIGSYS 杀进程, guest
              libc 靠 ENOSYS 回退。guest personality 模拟 Android
              app 时的 SIGSYS 语义是另一层 (uk_seccomp_gate),
              本分类表只管 host 转发决策, 两者不混。

许可: bionic 名单数据 Apache-2.0 (标注 tag 来源); 内核号表
GPL-2.0 WITH Linux-syscall-note, 号数据可引用; 本文件原创实现,
ukernel GPL-3.0-or-later。QEMU linux-user 只作行为对照不并入
(批次033: syscall.c GPL-2.0-or-later 逐文件核, elfload.c 无许可
声明行按整体 GPLv2 只借行为; linux-user 接受 GPLv2-only 贡献,
逐文件评估, 不整目录推定)。

用法:
  python3 tools/seccomp_classify.py --import-batches DIR  # 生成数据文件
  python3 tools/seccomp_classify.py --check               # 四元组公式自检
  python3 tools/seccomp_classify.py --classify API ARCH NAME
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DATA_PATH = os.path.join(HERE, "seccomp_data.json")
ARCHES = ("arm64", "x86_64")
# Android 版本 -> API level, 与 profiles.json api 档对齐:
# 8.0=26 8.1=27 9=28 10=29 11=30 12=31 13=33 14=34 15=35 16=36 17=37
VER_API = {"8.0": 26, "8.1": 27, "9": 28, "10": 29, "11": 30, "12": 31,
           "13": 33, "14": 34, "15": 35, "16": 36, "17": 37}
# 12L=API32 无独立 bionic tag 数据, 分类时按 12 (api31) 档保守判定。

# batch-010 system-app 特权差集 (9 起被 app blocklist 挡出, 8.x 在集内)
PRIVILEGED = ["acct", "adjtimex", "chroot", "clock_adjtime",
              "clock_settime", "delete_module", "init_module", "mount",
              "umount2", "reboot", "setdomainname", "sethostname",
              "setfsgid", "setfsuid", "setgid", "setgroups", "setregid",
              "setresgid", "setreuid", "settimeofday", "setuid", "syslog"]
BLOCK_COMMON = ["swapon", "swapoff"]  # profiles.json block_common
PRIORITY = ["futex", "ioctl"]         # batch-024, api>=30
PRIORITY_MIN_API = 30

# batch-008 §4: 截至 Android 17 仍不在 app 放行集, 模拟层 ENOSYS 绝不转发。
# 号: x86_64 取宿主 UAPI 头实测, arm64 取 asm-generic (rseq=293 与
# batch-010 "rseq 334/293" 对齐; 其余通用号 425+ 两架构同号)。
NEVER_FORWARD = {
    # name: (arm64_nr, x86_64_nr); -1 = 该架构无此号
    "rseq": (293, 334),
    "io_uring_setup": (425, 425), "io_uring_enter": (426, 426),
    "io_uring_register": (427, 427),
    "set_robust_list": (99, 273), "get_robust_list": (100, 274),
    "add_key": (217, 248), "request_key": (218, 249), "keyctl": (219, 250),
    "shmget": (194, 29), "shmat": (196, 30), "shmctl": (195, 31),
    "semget": (190, 64), "semop": (193, 65), "semctl": (191, 66),
    "msgget": (186, 68), "msgsnd": (189, 69), "msgrcv": (188, 70),
    "msgctl": (187, 71),
    "mq_open": (180, 240), "mq_unlink": (181, 241),
    "mq_timedsend": (182, 242), "mq_timedreceive": (183, 243),
    "mq_notify": (184, 244), "mq_getsetattr": (185, 245),
    "mbind": (235, 237), "set_mempolicy": (237, 238),
    "get_mempolicy": (236, 239), "migrate_pages": (238, 256),
    "move_pages": (239, 279),
    "pkey_alloc": (289, 330), "pkey_mprotect": (288, 329),
    "pkey_free": (290, 331),
    "kcmp": (272, 312), "memfd_secret": (447, 447),
    "cachestat": (451, 451), "io_pgetevents": (292, 333),
    "open_by_handle_at": (265, 304), "name_to_handle_at": (264, 303),
    "kexec_load": (104, 246), "kexec_file_load": (294, 320),
    "finit_module": (273, 313),
    "listmount": (458, 458), "statmount": (457, 457),
    "mount_setattr": (442, 442),
}
# x86_64 guest 旧调用 -> 翻译目标 (batch-007/012); arm64 无这些号。
TRANSLATE_X86 = {
    "open": "openat", "poll": "ppoll", "fork": "clone",
    "vfork": "clone", "access": "faccessat", "readlink": "readlinkat",
    "dup2": "dup3", "rmdir": "unlinkat",
}
TRANSLATE_NR_X86 = {"open": 2, "poll": 7, "fork": 57, "vfork": 58,
                    "access": 21, "readlink": 89, "dup2": 33, "rmdir": 84}

FORWARD, TRANSLATE, SIM_ENOSYS = "FORWARD", "TRANSLATE", "SIM_ENOSYS"


def import_batches(shared_dir):
    """从研究批次修正版 JSON 生成 tools/seccomp_data.json (一次性导入,
    运行时只读数据文件, 不依赖 shared 目录存在)。"""
    allowed = json.load(open(os.path.join(
        shared_dir, "batch-008-allowed-db2470ce.json"), encoding="utf-8"))
    numbers = json.load(open(os.path.join(
        shared_dir, "batch-010-syscall-numbers-bc01397b.json"),
        encoding="utf-8"))
    data = {
        "provenance": {
            "allowed": "batch-008-allowed-db2470ce.json (clone 修正版, "
                       "batch-012); bionic Apache-2.0 名单数据",
            "numbers": "batch-010-syscall-numbers-bc01397b.json; 内核 "
                       "UAPI GPL-2.0 WITH Linux-syscall-note",
            "priority": "batch-024: [futex, ioctl], Android 11+",
            "quadruple": "derived: (base-block)|allow==allowed 精确成立; "
                         "原始四文件归属未逐行核对, 不冒充原文",
        },
        "ver_api": VER_API,
        "allowed": {},   # api(str) -> arch -> [names sorted]
        "numbers": {a: {} for a in ARCHES},  # arch -> name -> nr
    }
    for ver, api in sorted(VER_API.items(), key=lambda kv: kv[1]):
        data["allowed"][str(api)] = {}
        for arch in ARCHES:
            names = sorted(allowed[ver][arch])
            data["allowed"][str(api)][arch] = names
            for name, nr in numbers[ver][arch].items():
                prev = data["numbers"][arch].get(name)
                if prev is not None and prev != nr:
                    raise ValueError("nr conflict %s %s %d!=%d"
                                     % (arch, name, prev, nr))
                data["numbers"][arch][name] = nr
            missing = [n for n in names if n not in numbers[ver][arch]]
            if missing:
                raise ValueError("allowed without nr %s %s %s"
                                 % (ver, arch, missing))
    with open(DATA_PATH, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, sort_keys=True, indent=1)
        f.write("\n")
    return data


def load():
    with open(DATA_PATH, encoding="utf-8") as f:
        return json.load(f)


def api_tier(api):
    """api -> 数据档 api: 32(12L) 按 31 保守; 超界钳到 [26,37] 并由
    调用方感知 (classify 对界外 api 直接 SIM_ENOSYS 保守)。"""
    if api == 32:
        return 31
    return api


def quadruple(data, api, arch):
    """派生四元组 (base, allow, block, priority) 名字集, 见模块 docstring。"""
    tier = api_tier(api)
    allowed = set(data["allowed"][str(tier)][arch])
    block = set(BLOCK_COMMON)
    if tier >= 28:  # 9 起 app blocklist 生效; 8.x 特权集在放行集内
        block |= set(PRIVILEGED)
    block -= allowed
    allow = set()
    if tier >= 34 and "renameat" in allowed:
        allow.add("renameat")  # api34 common 移除转 app allow (batch-010)
    if arch == "x86_64" and 29 <= tier <= 36 and "getdents" in allowed:
        allow.add("getdents")  # x86_64 app-only (batch-010)
    base = (allowed - allow) | block
    priority = list(PRIORITY) if tier >= PRIORITY_MIN_API else []
    return base, allow, block, priority


def classify(data, api, arch, name):
    """host 转发决策 (恒用 app 表)。返回 (action, target_or_None)。"""
    if arch == "x86_64" and name in TRANSLATE_X86:
        return TRANSLATE, TRANSLATE_X86[name]
    if name in NEVER_FORWARD:
        return SIM_ENOSYS, None
    if api < 26 or api > 37:
        return SIM_ENOSYS, None  # 未知 host 版本保守不转发
    base, allow, block, _prio = quadruple(data, api, arch)
    if name in (base - block) | allow:
        return FORWARD, None
    return SIM_ENOSYS, None


def intro_api(data, arch, name):
    """首入 app 放行集的 api (None=截至 17 未入)。"""
    for api in sorted(int(k) for k in data["allowed"]):
        if name in data["allowed"][str(api)][arch]:
            return api
    return None


def dictionary(data):
    """C 表字典: 放行集并集 + never-forward + 翻译源/目标, 排序稳定。"""
    names = set(NEVER_FORWARD) | set(TRANSLATE_X86) | set(
        TRANSLATE_X86.values())
    for per_arch in data["allowed"].values():
        for names_list in per_arch.values():
            names |= set(names_list)
    names |= set(PRIVILEGED) | set(BLOCK_COMMON)
    return sorted(names)


def numbers_for(data, arch, name):
    nr = data["numbers"][arch].get(name)
    if nr is not None:
        return nr
    if name in NEVER_FORWARD:
        return NEVER_FORWARD[name][0 if arch == "arm64" else 1]
    if arch == "x86_64" and name in TRANSLATE_NR_X86:
        return TRANSLATE_NR_X86[name]
    return -1


def emit_c(data):
    """生成 uk_profiles.h 的 seccomp 分类表片段 (gen_profiles.py 调用)。
    字典 + 每 (api_tier x arch) 放行位图 + 号表 + 分类函数 + clone 参数
    顺序互换函数。priority 名字在字典中前置? 不: 字典排序稳定供
    二分, priority 快捷判定在 classify 里先行比较 (batch-024 顺序)。"""
    names = dictionary(data)
    idx = {n: i for i, n in enumerate(names)}
    apis = sorted(int(k) for k in data["allowed"])
    words = (len(names) + 63) // 64
    o = []
    o.append("/* ---- 第十八阶段 seccomp 分类表 (数据驱动, 勿手改) ----")
    o.append(" * 来源: tools/seccomp_data.json (batch-008 修正版放行集 +")
    o.append(" * batch-010 号表 + batch-012 clone 修正 + batch-024 priority);")
    o.append(" * 生成器 tools/seccomp_classify.py emit_c, 经 gen_profiles.py")
    o.append(" * 写入本文件。四元组为派生分解: (base-block)|allow==allowed")
    o.append(" * 逐 (api x arch) 精确成立, 原始四文件归属未逐行核对不冒充。")
    o.append(" * host 转发恒用 app 表; rseq/io_uring 等 never-forward 家族")
    o.append(" * 模拟层 ENOSYS 绝不转发; x86 旧调用翻译; statx 自 api30")
    o.append(" * (Android 11) 入名单; clone 全档放行, 参数顺序两架构互换。")
    o.append(" * bionic 名单 Apache-2.0; 号表 GPL-2.0 WITH Linux-syscall-note。 */")
    o.append("#define UK_SC_ARCH_ARM64 0")
    o.append("#define UK_SC_ARCH_X86_64 1")
    o.append("#define UK_SC_FORWARD 0")
    o.append("#define UK_SC_TRANSLATE 1")
    o.append("#define UK_SC_SIM_ENOSYS 2")
    o.append("#define UK_SC_NNAMES %d" % len(names))
    o.append("#define UK_SC_WORDS %d" % words)
    o.append("#define UK_SC_NAPI %d" % len(apis))
    o.append("static const int uk_sc_apis[UK_SC_NAPI] = {%s};"
             % ",".join(str(a) for a in apis))
    o.append("static const char *const uk_sc_names[UK_SC_NNAMES] = {")
    for i in range(0, len(names), 6):
        o.append("  " + ",".join('"%s"' % n for n in names[i:i + 6]) + ",")
    o.append("};")
    for arch_i, arch in enumerate(ARCHES):
        o.append("static const int16_t uk_sc_nr_%s[UK_SC_NNAMES] = {"
                 % arch)
        nrs = [numbers_for(data, arch, n) for n in names]
        for i in range(0, len(nrs), 16):
            o.append("  " + ",".join(str(x) for x in nrs[i:i + 16]) + ",")
        o.append("};")
    # 放行位图 [api_idx][arch][word]; block/allow 派生集合同样入表,
    # 使四元组在 C 侧可查 (base = (allowed-allow)|block 由门禁验)。
    for kind in ("allowset", "blockset", "allowadd"):
        o.append("static const uint64_t uk_sc_%s[UK_SC_NAPI][2][UK_SC_WORDS]"
                 " = {" % kind)
        for api in apis:
            row = []
            for arch in ARCHES:
                base, allow, block, _p = quadruple(data, api, arch)
                sel = {"allowset": (base - block) | allow,
                       "blockset": block, "allowadd": allow}[kind]
                bits = [0] * words
                for n in sel:
                    bits[idx[n] // 64] |= 1 << (idx[n] % 64)
                row.append("{" + ",".join("0x%016xULL" % b for b in bits)
                           + "}")
            o.append("  {%s}," % ",".join(row))
        o.append("};")
    # never-forward / translate 位图与目标索引
    for kind, sel in (("never", set(NEVER_FORWARD)),
                      ("translate", set(TRANSLATE_X86))):
        bits = [0] * words
        for n in sel:
            bits[idx[n] // 64] |= 1 << (idx[n] % 64)
        o.append("static const uint64_t uk_sc_%s[UK_SC_WORDS] = {%s};"
                 % (kind, ",".join("0x%016xULL" % b for b in bits)))
    tgt = [-1] * len(names)
    for src, dst in TRANSLATE_X86.items():
        tgt[idx[src]] = idx[dst]
    o.append("static const int16_t uk_sc_translate_tgt[UK_SC_NNAMES] = {")
    for i in range(0, len(tgt), 16):
        o.append("  " + ",".join(str(x) for x in tgt[i:i + 16]) + ",")
    o.append("};")
    o.append("/* priority (batch-024): api>=30 时 [futex, ioctl] 前置快捷")
    o.append(" * 判定, 顺序固定; api<30 无 priority 文件。 */")
    o.append("static const int16_t uk_sc_priority[2] = {%d,%d};"
             % (idx["futex"], idx["ioctl"]))
    o.append("#if defined(__GNUC__)")
    o.append("#define UK_SC_UNUSED __attribute__((unused))")
    o.append("#else")
    o.append("#define UK_SC_UNUSED")
    o.append("#endif")
    o.append("static UK_SC_UNUSED int uk_sc_name_index(const char *name) {")
    o.append("  int lo = 0, hi = UK_SC_NNAMES - 1;")
    o.append("  if (!name) return -1;")
    o.append("  while (lo <= hi) { int mid = (lo + hi) / 2, c = 0;")
    o.append("    const char *a = name, *b = uk_sc_names[mid];")
    o.append("    while (*a && *a == *b) { a++; b++; }")
    o.append("    c = (int)(unsigned char)*a - (int)(unsigned char)*b;")
    o.append("    if (!c) return mid;")
    o.append("    if (c < 0) hi = mid - 1; else lo = mid + 1; }")
    o.append("  return -1;")
    o.append("}")
    o.append("static UK_SC_UNUSED int uk_sc_api_index(int api) {")
    o.append("  int i; if (api == 32) api = 31; /* 12L 按 12 档保守 */")
    o.append("  for (i = 0; i < UK_SC_NAPI; i++)")
    o.append("    if (uk_sc_apis[i] == api) return i;")
    o.append("  return -1;")
    o.append("}")
    o.append("/* host 转发分类 (恒用 app 表): 返回 UK_SC_*; TRANSLATE 时")
    o.append(" * *tgt_idx 为目标调用字典索引。未知名字/版本保守 ENOSYS。 */")
    o.append("static UK_SC_UNUSED int uk_sc_classify(int api, int arch,")
    o.append("                                      const char *name,")
    o.append("                                      int *tgt_idx) {")
    o.append("  int ni = uk_sc_name_index(name), ai, pi;")
    o.append("  if (tgt_idx) *tgt_idx = -1;")
    o.append("  if (ni < 0 || arch < 0 || arch > 1) return UK_SC_SIM_ENOSYS;")
    o.append("  if (arch == UK_SC_ARCH_X86_64 &&")
    o.append("      (uk_sc_translate[ni / 64] >> (ni % 64)) & 1ULL) {")
    o.append("    if (tgt_idx) *tgt_idx = uk_sc_translate_tgt[ni];")
    o.append("    return UK_SC_TRANSLATE; }")
    o.append("  if ((uk_sc_never[ni / 64] >> (ni % 64)) & 1ULL)")
    o.append("    return UK_SC_SIM_ENOSYS; /* rseq/io_uring 等绝不转发 */")
    o.append("  ai = uk_sc_api_index(api);")
    o.append("  if (ai < 0) return UK_SC_SIM_ENOSYS;")
    o.append("  if (api >= %d) /* priority 前置 (futex, ioctl 顺序) */"
             % PRIORITY_MIN_API)
    o.append("    for (pi = 0; pi < 2; pi++)")
    o.append("      if (ni == uk_sc_priority[pi]) return UK_SC_FORWARD;")
    o.append("  return ((uk_sc_allowset[ai][arch][ni / 64] >> (ni % 64))")
    o.append("          & 1ULL) ? UK_SC_FORWARD : UK_SC_SIM_ENOSYS;")
    o.append("}")
    o.append("/* clone 参数顺序互换 (batch-012): x86_64 (flags,stack,")
    o.append(" * parent_tid,child_tid,tls) <-> arm64 (flags,stack,")
    o.append(" * parent_tid,tls,child_tid), 末两位互换, 其余不变。")
    o.append(" * in/out 为 uint64_t[5], 可同址。 */")
    o.append("static UK_SC_UNUSED void uk_sc_clone_args_swap(")
    o.append("    const uint64_t in[5], uint64_t out[5]) {")
    o.append("  uint64_t a3 = in[3], a4 = in[4];")
    o.append("  out[0] = in[0]; out[1] = in[1]; out[2] = in[2];")
    o.append("  out[3] = a4; out[4] = a3;")
    o.append("}")
    return "\n".join(o) + "\n"


def selfcheck(data):
    bad = 0
    for api_s, per_arch in data["allowed"].items():
        for arch in ARCHES:
            base, allow, block, prio = quadruple(data, int(api_s), arch)
            if (base - block) | allow != set(per_arch[arch]):
                bad += 1
                print("FAIL quadruple api%s %s" % (api_s, arch))
            if prio and prio != PRIORITY:
                bad += 1
    print("seccomp_classify selfcheck: %d combos, %d bad, dict=%d names"
          % (len(data["allowed"]) * 2, bad, len(dictionary(data))))
    return 1 if bad else 0


if __name__ == "__main__":
    args = sys.argv[1:]
    if args[:1] == ["--import-batches"] and len(args) == 2:
        d = import_batches(args[1])
        print("imported: apis=%s dict=%d"
              % (sorted(d["allowed"], key=int), len(dictionary(d))))
        sys.exit(selfcheck(d))
    if args[:1] == ["--check"]:
        sys.exit(selfcheck(load()))
    if args[:1] == ["--classify"] and len(args) == 4:
        print(classify(load(), int(args[1]), args[2], args[3]))
        sys.exit(0)
    print(__doc__)
    sys.exit(2)
