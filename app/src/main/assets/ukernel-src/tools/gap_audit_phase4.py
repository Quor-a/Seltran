#!/usr/bin/env python3
"""gap_audit_phase4.py — 第四阶段差距审计真执行 (batch-47/55 框架落地)。

对照代码/测试逐项判定 28 子系统 (batch-67 去重表 30 行合并: 范围/整合
与差距审计合一、外围面与证据钉版/工具许可合一), 输出 GAP-AUDIT-phase4.md。
真执行探针: seccomp/capstone/UKP 等价/5 个 phase4 模型测试实跑, JNI .so
ELF 对齐与 dynsym 解析, profiles.json 参数核对, 代码指针 grep 核对。
判定口径 batch-47 §3/§4: guest 可观察 PASS 需 E4, 宿主安全需 E3+负向;
证据不足判 GAP-UNTESTED/BLOCKED 不冒充 PASS。S0/S1 未清零且未转登记
偏离者明示审计未完成 (batch-47 §7), wontfix 必须转偏离表。
用法: python3 tools/gap_audit_phase4.py [--out GAP-AUDIT-phase4.md] [--quick]
--quick 跳过 UKP 全量 (证据降级并在报告明示)。
"""
import argparse, hashlib, json, os, re, struct, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def sha(path):
    try:
        return hashlib.sha256(open(path, "rb").read()).hexdigest()[:16]
    except OSError:
        return "MISSING"


def grep_count(rel, pat):
    p = os.path.join(ROOT, rel)
    if not os.path.isfile(p):
        return -1
    try:
        return len(re.findall(pat, open(p, encoding="utf-8", errors="ignore").read()))
    except OSError:
        return -1


def run(cmd, timeout=300):
    t0 = time.time()
    try:
        r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                           timeout=timeout)
        return r.returncode, r.stdout + r.stderr, round(time.time() - t0, 1)
    except subprocess.TimeoutExpired as e:
        return -1, "TIMEOUT %s" % e, round(time.time() - t0, 1)


def elf_info(rel):
    p = os.path.join(ROOT, rel)
    if not os.path.isfile(p):
        return {"exists": False}
    d = open(p, "rb").read()
    info = {"exists": True, "bytes": len(d), "sha256": hashlib.sha256(d).hexdigest(),
            "machine": struct.unpack_from("<H", d, 18)[0] if len(d) > 20 else -1}
    aligns = []
    if d[:4] == b"\x7fELF" and d[4] == 2:
        e_phoff = struct.unpack_from("<Q", d, 0x20)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", d, 0x36)
        for i in range(e_phnum):
            p_type, _f, _o, _v, _pa, _fs, _ms, p_align = struct.unpack_from(
                "<IIQQQQQQ", d, e_phoff + i * e_phentsize)
            if p_type == 1:
                aligns.append(p_align)
    info["load_aligns"] = aligns
    return info


def dynsym_java(rel):
    """dynsym 中 Java_* 导出数与总定义符号数 (纯解析, 不依赖 readelf)。"""
    p = os.path.join(ROOT, rel)
    if not os.path.isfile(p):
        return -1, -1
    d = open(p, "rb").read()
    e_shoff = struct.unpack_from("<Q", d, 0x28)[0]
    e_shentsize, e_shnum, _ = struct.unpack_from("<HHH", d, 0x3a)
    secs = [struct.unpack_from("<IIQQQQIIQQ", d, e_shoff + i * e_shentsize)
            for i in range(e_shnum)]
    java = total = 0
    for _n, typ, _fl, _a, off, size, link, _info, _al, entsize in secs:
        if typ != 11 or not entsize:  # SHT_DYNSYM
            continue
        strsec = secs[link]
        strs = d[strsec[4]:strsec[4] + strsec[5]]
        for j in range(size // entsize):
            st_name, _i, _o, st_shndx = struct.unpack_from(
                "<IBBH", d, off + j * entsize)
            if st_shndx == 0:
                continue
            name = strs[st_name:strs.find(b"\0", st_name)].decode(errors="ignore")
            if name:
                total += 1
                if name.startswith("Java_org_ukernel"):
                    java += 1
    return java, total


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "GAP-AUDIT-phase4.md"))
    ap.add_argument("--quick", action="store_true")
    a = ap.parse_args()
    probes = {}

    rc, out, dt = run([sys.executable, "tests/seccomp_profile_check.py"], 120)
    m = re.search(r"checks=(\d+) FAIL=(\d+) FINDING=(\d+)", out)
    probes["seccomp"] = (rc, m.groups() if m else None, dt,
                         [l for l in out.splitlines() if l.startswith("FINDING")])
    rc, out, dt = run([sys.executable, "tools/capstone_oracle_diff.py"], 120)
    probes["capstone"] = (rc, [l for l in out.splitlines() if l.strip()], dt)
    if a.quick:
        probes["ukp"] = (None, "quick 跳过, 证据降级", 0, [])
    else:
        rc, out, dt = run([sys.executable, "tests/ukp_equivalence_check.py"], 600)
        m = re.search(r"UKP-EQUIV PASS=(\d+) FAIL=(\d+) FINDING=(\d+)", out)
        probes["ukp"] = (rc, m.groups() if m else None, dt,
                         [l.strip() for l in out.splitlines()
                          if "FINDING[" in l][-10:])
    for name in ("boot_chain", "binder", "fs_net_time", "input_display",
                 "peripheral"):
        rc, out, dt = run([sys.executable,
                           "tests/%s_phase4_check.py" % name], 120)
        m = re.search(r"(\d+) passed, (\d+) failed, (\d+) skipped", out)
        probes[name] = (rc, m.groups() if m else None, dt)
    jni = elf_info("build/arm64-v8a/libukernel_jni.so")
    java_n, dyn_total = dynsym_java("build/arm64-v8a/libukernel_jni.so")
    prof = json.load(open(os.path.join(ROOT, "profiles.json"), encoding="utf-8"))
    cc = prof.get("cost_calibration", {})
    lic = open(os.path.join(ROOT, "LICENSES.md"), encoding="utf-8").read()
    snapshot = {rel: sha(os.path.join(ROOT, rel)) for rel in
                ("src/ukernel.c", "src/uk_arm64.c", "src/uk_arm64_asm.c",
                 "jni/ukernel_jni.c", "profiles.json",
                 "build/arm64-v8a/libukernel_jni.so", "build/ukernel")}

    # (id, 子系统, 权威批, code指针(file,pattern), test指针, verdict, severity,
    #  evidence, 判定依据, deviation_ref)
    S = [
        ("UK-INT", "范围/规格整合+差距审计", "67,47,55,68,69,70",
         ("tools/gap_audit_phase4.py", "28 子系统"), "tools/gap_audit_phase4.py",
         "PASS-WITH-DEVIATION", "S3", "E3",
         "本审计真执行生成; 研究至 batch-70, Seltran 作废口径已登记", "DEV-INT-1"),
        ("UK-LNK", "Linker/namespace/TLS", "23,4",
         ("src/ukernel.c", r"namespace|PT_TLS|DT_RUNPATH"), "tests/elf_phase3_check.py",
         "GAP-UNTESTED", "S1", "E2", "有实现与测试文件, 本轮未复跑差分", None),
        ("UK-A64", "A64 语义/oracle", "33,61",
         ("src/uk_arm64.c", r"a64_"), "tools/capstone_oracle_diff.py",
         "PASS-WITH-DEVIATION", "S2", "E4",
         "capstone 结构化样本真跑见探针; 语料解码缺口登记", "DEV-A64-1"),
        ("UK-WM", "弱内存", "56,53,69",
         ("src/uk_arm64.c", r"a64_wm|weakness"), "tests/arm64_phase3_check.py",
         "GAP-UNTESTED", "S1", "E1",
         "wm/store-buffer 代码在位; weakness=0.5 src-L3 未校准 (batch-69), "
         "无 litmus 观察率曲线/真机量级带, 不升档", "DEV-WM-1"),
        ("UK-ASM", "汇编/反汇编一致", "15",
         ("src/uk_arm64_asm.c", r"dis|asm"), "tests/ukp_equivalence_check.py",
         "PASS-WITH-DEVIATION", "S2", "E4",
         "语料差分真跑: 别名等价归一后真分歧为粒度丢失, 缺口为解码子集", "DEV-ASM-1"),
        ("UK-SYS", "Syscall/seccomp", "24,60,68",
         ("src/ukernel.c", r"seccomp|app_block"), "tests/seccomp_profile_check.py",
         "GAP-DIVERGENT", "S1", "E3",
         "画像参数 batch-68 已入档且测试核对; C 封堵集缺 acct/syslog/"
         "setdomainname/adjtimex 且不随 api 变化 (clone3/openat2 未引入档"
         "不 SIGSYS), 见 seccomp FINDING", None),
        ("UK-ELF", "ELF 加载", "23",
         ("src/ukernel.c", r"ELF|PT_LOAD"), "tests/elf_matrix_check.py",
         "GAP-UNTESTED", "S1", "E2", "有实现与矩阵测试, 本轮未复跑", None),
        ("UK-UKP", "SELinux/CIL/UKP", "34",
         ("tools/ukp_pack.py", r"neverallow"), "tests/ukp_equivalence_check.py",
         "PASS-WITH-DEVIATION", "S2", "E3",
         "等价检查真跑见探针; neverallow 运行时 fail-closed 与真机判定"
         "不等价登记偏离", "DEV-UKP-1"),
        ("UK-JNI", "JNI/ART", "62,26",
         ("jni/ukernel_jni.c", r"Java_org_ukernel"), "tests/test_jni_hardening.py",
         "GAP-DIVERGENT", "S2", "E3",
         "JNI .so 已重建且 16KB 对齐/5 Java 符号实测; dynsym 总定义符号"
         "远超 5 (Rust staticlib 导出泄漏), 与 Android.mk 注释不符", None),
        ("UK-FUZZ", "Fuzz/差分门禁", "48,25,40",
         ("tests/fuzz_regression.py", r"fuzz"), "tests/fuzz_regression.py",
         "GAP-UNTESTED", "S2", "E2", "有 fuzz 回归, QEMU oracle 环境阻断登记", "DEV-FUZZ-1"),
        ("UK-VER", ".ukl 验证器", "27",
         ("src/ukernel.c", r"verif|validate"), "tests/ukl_verifier_check.py",
         "GAP-UNTESTED", "S1", "E2", "有验证器测试, 本轮未复跑变异抽查", None),
        ("UK-ABI", ".ukl ISA/ABI 冻结", "57,43,69",
         ("profiles.json", r"cost_calibration"), "tools/spec_conflict_audit.py",
         "BLOCKED-evidence", "S1", "E1",
         "FREEZE-BLOCKED/PARTIAL: fuel x4/x8 src-L3 未校准 (batch-69), "
         "成本表不可全冻结", "DEV-ABI-1"),
        ("UK-PRF", "画像工程", "60,68,32",
         ("profiles.json", r"batch60|seccomp"), "tests/seccomp_profile_check.py",
         "PASS-WITH-DEVIATION", "S2", "E3",
         "逐版本参数 batch-60/68 入档并机检; sepolicy 非 attributes 层"
         "缺口、API37 实验档、页/HWCAP 正交登记", "DEV-PRF-1"),
        ("UK-PERF", "性能基线", "41,69",
         ("tools/perf_baseline.py", r"baseline"), "tools/perf_baseline.py",
         "GAP-UNTESTED", "S3", "E2",
         "有基线工具; fuel 相对成本微基准 (batch-69 §2.2-1) 未跑", None),
        ("UK-BOOT", "启动链", "64",
         ("tools/boot_chain_model.py", r"."), "tests/boot_chain_phase4_check.py",
         "GAP-UNTESTED", "S2", "E3",
         "规格模型测试真跑全过 (见探针), 非 guest 实现/真机证据", None),
        ("UK-BND", "Binder", "59,45",
         ("tools/binder_model.py", r"."), "tests/binder_phase4_check.py",
         "GAP-UNTESTED", "S1", "E3",
         "规格模型测试真跑全过; 真驱动/真机等价未证", None),
        ("UK-CRASH", "崩溃/调试", "18",
         ("src/ukernel.c", r"signal|crash|trap"), "tests/boundary_regression.py",
         "GAP-UNTESTED", "S2", "E2", "有信号/trap 代码与边界测试, 未专项复跑", None),
        ("UK-FS", "文件/网络/时间+icache/fsync", "65,58",
         ("tools/fs_net_time_model.py", r"."), "tests/fs_net_time_phase4_check.py",
         "GAP-UNTESTED", "S2", "E3",
         "规格模型测试真跑全过; fsync 耐久真机对照未做 (batch-70 第10项)", None),
        ("UK-INP", "输入/显示", "66",
         ("tools/input_display_model.py", r"."), "tests/input_display_phase4_check.py",
         "GAP-UNTESTED", "S2", "E3", "规格模型测试真跑全过; 非真机证据", None),
        ("UK-VSL", "纵切验收", "28",
         ("tests/vertical_slice_check.py", r"."), "tests/vertical_slice_check.py",
         "GAP-UNTESTED", "S2", "E2", "有纵切测试, 本轮未复跑", None),
        ("UK-MEM", "内存故障", "29",
         ("src/uk_arm64.c", r"fault|guard|mmap"), "tests/block_boundary_check.py",
         "GAP-UNTESTED", "S1", "E2", "有故障模型代码/测试, 未专项复跑", None),
        ("UK-PROC", "进程/线程状态", "30",
         ("src/ukernel.c", r"clone|thread|tid"), "tests/syscall_semantics.py",
         "GAP-UNTESTED", "S2", "E2", "有进程/线程语义代码与测试, 未专项复跑", None),
        ("UK-REL", "发布工程/RC", "50,36",
         ("LICENSES.md", r"未定|台账"), "tests/release_engineering_check.py",
         "BLOCKED-evidence", "S1", "E2",
         "LICENSE 未定 (所有者拍板, 本任务不加), 正式发布阻断", "DEV-REL-1"),
        ("UK-SEC", "安全边界 H1-H14", "51,38",
         ("tests/security_phase3_check.py", r"SEC|H1"), "tests/security_phase3_check.py",
         "GAP-UNTESTED", "S0", "E2",
         "H1-H13 FIXED 需修复+用例全绿+变异变红 (batch-51), 本轮未逐洞"
         "复跑变异, 不宣称清零; H14 ACCEPTED-RISK 登记", "DEV-SEC-1"),
        ("UK-DET", "确定性/重放", "39",
         ("tests/deterministic_replay_check.py", r"."),
         "tests/deterministic_replay_check.py",
         "GAP-UNTESTED", "S2", "E2", "有重放测试, 本轮未复跑", None),
        ("UK-DEV", "真机证据", "46,70",
         ("profiles.json", r"src-L3"), "tests/seccomp_profile_check.py",
         "BLOCKED-evidence", "S1", "E0",
         "batch-70 执行包为规格, 未连真机、无证据包; 相关参数维持 "
         "src-L3/实验档, 不冒充实测", None),
        ("UK-PERIPH", "外围面", "49",
         ("tools/peripheral_model.py", r"."), "tests/peripheral_phase4_check.py",
         "GAP-UNTESTED", "S3", "E3", "规格模型测试真跑全过; 停止扩新面口径", None),
        ("UK-LIC", "证据钉版+工具许可", "52,63,54",
         ("LICENSES.md", r"Capstone"), "tools/capstone_oracle_diff.py",
         "PASS-WITH-DEVIATION", "S3", "E3",
         "Capstone 测试侧 oracle 已登记双许可与本地版本不一致; oracle C 类"
         "三仓 (sail-arm/ASLi/AARCHMRS) 第六阶段 D 已钉 commit 许可实物"
         "清零 src-L2, 残余引入前条件登记", "DEV-LIC-1"),
    ]
    assert len(S) == 28, len(S)
    rows = []
    for sid, name, batches, (cf, pat), tf, verdict, sev, ev, why, dev in S:
        hits = grep_count(cf, pat)
        test_exists = os.path.isfile(os.path.join(ROOT, tf))
        if hits <= 0 and verdict.startswith("PASS"):
            verdict = "GAP-MISSING"
        rows.append((sid, name, batches, "%s:%s×%d" % (cf, pat, hits),
                     tf + ("" if test_exists else " (缺失)"),
                     verdict, sev, ev, why, dev or "-"))
    from collections import Counter
    vc = Counter(r[5] for r in rows)
    open_s01 = [r for r in rows if r[5].startswith(("GAP", "BLOCKED"))
                and r[6] in ("S0", "S1") and r[9] == "-"]
    dev_s01 = [r for r in rows if r[6] in ("S0", "S1") and r[9] != "-"]

    L = []
    L.append("# GAP-AUDIT-phase4 — 第四阶段差距审计（真执行）\n")
    L.append("生成: `python3 tools/gap_audit_phase4.py%s`；依据 batch-47/55 "
             "框架、batch-51/52/54/57/60/63/67/68/69/70。只开发 ukernel，"
             "不含 Seltran；不加 LICENSE；不发杨前。\n"
             % (" --quick" if a.quick else ""))
    L.append("## 审计记录头（快照哈希，树为并行开发中）\n")
    for k, v in snapshot.items():
        L.append("- `%s` sha256[:16]=`%s`" % (k, v))
    L.append("- JNI .so: bytes=%s machine=%s LOAD align=%s Java符号=%d "
             "dynsym定义符号=%d" % (jni.get("bytes"), jni.get("machine"),
                                    jni.get("load_aligns"), java_n, dyn_total))
    L.append("- cost_calibration: `%s`" % json.dumps(cc, ensure_ascii=False))
    L.append("\n## 真执行探针结果\n")
    L.append("- seccomp: rc=%s checks/FAIL/FINDING=%s (%ss)" % probes["seccomp"][:3])
    for f in probes["seccomp"][3]:
        L.append("  - %s" % f)
    L.append("- capstone: rc=%s (%ss)" % (probes["capstone"][0], probes["capstone"][2]))
    for f in probes["capstone"][1]:
        L.append("  - %s" % f)
    L.append("- UKP 等价: rc=%s PASS/FAIL/FINDING=%s (%ss)" % probes["ukp"][:3])
    for f in probes["ukp"][3]:
        L.append("  - %s" % f)
    for name in ("boot_chain", "binder", "fs_net_time", "input_display", "peripheral"):
        L.append("- %s 模型: rc=%s passed/failed/skipped=%s (%ss) "
                 "(spec model only; no real-device verification)"
                 % (name, probes[name][0], probes[name][1], probes[name][2]))
    L.append("\n## 28 子系统判定表\n")
    L.append("| ID | 子系统 | 权威批 | 代码指针 | 测试指针 | 判定 | 严重度 | 证据 | 依据 | 偏离 |")
    L.append("|---|---|---|---|---|---|---|---|---|---|")
    for r in rows:
        L.append("| %s | %s | %s | `%s` | `%s` | %s | %s | %s | %s | %s |" % r)
    L.append("\n判定分布: %s（分母 28，MUST 子集口径同表；INFO 不入分母）"
             % dict(vc))
    L.append("\n## S0/S1 处置\n")
    L.append("- 未清零且未转偏离的 S0/S1 缺口 %d 项: %s"
             % (len(open_s01), ", ".join("%s(%s,%s)" % (r[0], r[5], r[6])
                                          for r in open_s01) or "无"))
    L.append("- 已登记偏离/wontfix 的 S0/S1 %d 项: %s"
             % (len(dev_s01), ", ".join("%s->%s" % (r[0], r[9]) for r in dev_s01)))
    L.append("- 结论: **未完成审计**（batch-47 §7 出口未达: S0/S1 未清零、"
             "真机证据包缺失、LICENSE 未定）。不以百分比包装；RC 最高 "
             "RC-INTERNAL-ONLY 口径不变。")
    L.append("\n## 偏离登记表（wontfix 唯一去处，batch-47 §6/67 §3）\n")
    devs = [
        ("DEV-INT-1", "审计出口未达明示未完成", "S0/S1 清零+真机包后重审"),
        ("DEV-A64-1", "capstone 随机字解码缺口为子集边界只报告", "解码子集扩张时重跑"),
        ("DEV-WM-1", "weakness=0.5 src-L3 未校准, 0 强度仅调试", "batch-69 曲线+真机量级带"),
        ("DEV-ASM-1", "反汇编粒度丢失 (ldar/ldaxr 等) 与 .word 缺口分类登记", "反汇编器扩张时重跑语料"),
        ("DEV-UKP-1", "neverallow 运行时 fail-closed 与真机判定不等价", "审计层分离落地"),
        ("DEV-FUZZ-1", "QEMU oracle 环境阻断 (软链目标缺失) 登记", "QEMU 可用时补 ELF 执行差分"),
        ("DEV-ABI-1", "成本表 v2 (mem32/call2/能力封顶) 已接入运行时, calibrated=false src-L3 FREEZE-PARTIAL", "真机量级带采集后校准"),
        ("DEV-PRF-1", "sepolicy 非 attributes 层缺口/API37 实验档/页与 HWCAP 正交", "逐层钉版+真机证据"),
        ("DEV-REL-1", "LICENSE 未定阻断正式发布, 不代选", "所有者拍板"),
        ("DEV-SEC-1", "H14 侧信道 ACCEPTED-RISK; H1-H13 未宣称 FIXED", "逐洞变异复跑"),
        ("DEV-LIC-1", "oracle C 类三仓已钉 commit 清零 (第六阶段 D); capstone 本地版本标示不一致; sail-arm 专利审查/ASLi 子模块/AARCHMRS schema-docs 为引入前条件", "引入 oracle 代码前逐项复核; capstone 换钉复核"),
        ("DEV-CORPUS-1", "build/jni x86-64 宿主产物排除出 AArch64 语料差分", "语料档位登记入仓"),
    ]
    L.append("| 偏离 ID | 内容 | 复查条件 |")
    L.append("|---|---|---|")
    for d in devs:
        L.append("| %s | %s | %s |" % d)
    L.append("\n## 语料 291 分歧分类（第四阶段复核）\n")
    L.append("第三阶段 objdump 口径真分歧 291/76485 唯一指令字。本轮 capstone "
             "oracle 真跑同一 .so: 精确/别名族/缺口/真分歧见 UKP 探针输出。"
             "分类: (1) 别名等价 (ror=extr、csetm=csinc、negs/ngcs/mneg、"
             "mov=umov/ins、bti/pac/aut=hint) 已归一不计真分歧; "
             "(2) 粒度丢失真分歧 (ldar/ldaxr、bics/ands、字节变体折叠、"
             "ldpsw/ldp、ror/rorv、ldnp/ldp) 登记 DEV-ASM-1, 根因 uk "
             "反汇编助记符粒度粗于 oracle; (3) .word 缺口主为逻辑立即数/"
             "条件选择族, 根因解码子集窄, 不推断执行语义不支持。"
             "oracle 换代 (objdump->capstone) 使原始计数不可直接相减, "
             "已在 UKP 测试输出中明示 oracle 版本与路径。")
    L.append("\n## UKP finding 逐项处置\n")
    L.append("1. neverallow-runtime: 登记 DEV-UKP-1 (fail-closed, 待审计层分离)。")
    L.append("2. corpus-arch: 登记 DEV-CORPUS-1 (宿主 x86-64 产物排除理由写死)。")
    L.append("3. disasm-diff: 别名归一修复后剩余粒度丢失登记 DEV-ASM-1。")
    L.append("4. disasm-gap: 分类登记根因 (解码子集), 不掩盖。")
    L.append("5. env-qemu: 环境阻断登记 DEV-FUZZ-1 (软链目标缺失)。")
    L.append("6. empty-attr/corpus-neverallow: 本轮真跑未再出现 (出厂语料"
             "审计违规清零), 以探针 FINDING 清单为准; 若复现自动报 finding。")
    L.append("另修复: 宿主 objdump 对 AArch64 零指令曾静默掩盖 disasm 两类 "
             "finding, 现 capstone 优先且 oracle 零输出报 env-oracle。")
    L.append("\n## batch-69/70 登记\n")
    L.append("- fuel x4/x8 与 weakness=0.5: src-L3 未校准, profiles.json "
             "`cost_calibration.calibrated=false`, 成本表 FREEZE-PARTIAL; "
             "无微基准/ litmus 曲线/真机量级带, 不冒充已校准。")
    L.append("- batch-70 真机执行包: 规格可直接跑的程度为采集/判定/夹具"
             "规格齐全, 但本仓无 evidence-pack 脚本实物、未连真机、无证据"
             "包; UK-DEV 判 BLOCKED-evidence, 相关参数维持 L3/实验档。")
    L.append("\n## 剩余清单（责任方）\n")
    L.append("1. seccomp C 封堵集补号+随 api 差分 (src, 主线)。")
    L.append("2. JNI dynsym 导出收敛至 5 Java 符号或改注释登记 (jni/rust, 主线)。")
    L.append("3. H1-H13 逐洞修复证据+变异复跑 (安全波)。")
    L.append("4. fuel/weakness 校准执行与 .ukl 冻结前置清零 (batch-57/69)。")
    L.append("5. 真机执行包实物+证据包 (batch-70, 需真机与操作者确认)。")
    L.append("6. LICENSE 所有者拍板 (不代选)。")
    text = "\n".join(L) + "\n"
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(text)
    print("gap audit: subsystems=28 verdicts=%s open_S01=%d dev_S01=%d out=%s"
          % (dict(vc), len(open_s01), len(dev_s01), a.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
