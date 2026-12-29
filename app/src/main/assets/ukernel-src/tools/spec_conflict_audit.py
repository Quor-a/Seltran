#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""spec_conflict_audit.py — 规格整合/冲突审计 + 安全边界 PoC（第三阶段 C）。

只读审计：扫 README / DEVELOPMENT-REPORT / AUDIT-code / VERSIONS /
RESEARCH-community / LICENSES / PACKING-MANIFEST / upstream/*.md /
profiles.json / src 常量，以及研究批次目录（--shared，可缺席），
提取关键规格主张（API 范围、policyvers、私有 syscall 区间、测试数字、
fuzz 轮数、批次计数、UKP 上限、neverallow/handleunknown/mapping/
expandtypeattribute/否定构造的规格 vs 实现），逐条给出冲突清单与裁决建议。
不修改任何原文。

安全边界 PoC（--poc，默认开）：只报不修 src。每条 PoC 实跑
ukp_pack + build/ukernel，给出期望（batch-34/安全模型）与实际。

退出码：0；--strict 时有冲突/PoC 命中 -> 1。
用法: python3 tools/spec_conflict_audit.py [--shared DIR] [--no-poc] [--strict]
"""
import argparse, glob, json, os, re, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UK = os.path.join(ROOT, "build", "ukernel")
CONFLICTS = []   # (id, severity, title, evidence, adjudication)
NOTES = []


def conflict(cid, sev, title, evidence, adjudication):
    CONFLICTS.append((cid, sev, title, evidence, adjudication))
    print("[%s|%s] %s\n  证据: %s\n  裁决建议: %s" % (cid, sev, title, evidence, adjudication))


def note(msg):
    NOTES.append(msg)
    print("NOTE %s" % msg)


def read(rel):
    p = os.path.join(ROOT, rel)
    return open(p, encoding="utf-8", errors="replace").read() if os.path.exists(p) else ""


def claims(text, fname, pattern, label):
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        for m in re.finditer(pattern, line):
            out.append((fname, i, m.group(0), line.strip()[:110]))
    if out:
        print("主张[%s] %s" % (label, "; ".join("%s:%d %s" % (f, i, v) for f, i, v, _ in out[:12])))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--shared", default=None, help="研究批次目录（缺省自动探测）")
    ap.add_argument("--no-poc", action="store_true")
    ap.add_argument("--strict", action="store_true")
    a = ap.parse_args()

    docs = {f: read(f) for f in ("README.md", "DEVELOPMENT-REPORT.md", "AUDIT-code.md",
                                 "VERSIONS.md", "RESEARCH-community.md", "LICENSES.md",
                                 "PACKING-MANIFEST.md")}
    upstream = {os.path.relpath(p, ROOT): open(p, encoding="utf-8", errors="replace").read()
                for p in sorted(glob.glob(os.path.join(ROOT, "upstream", "*.md")))}
    src = read("src/ukernel.c")
    pack = read("tools/ukp_pack.py")
    profiles = json.load(open(os.path.join(ROOT, "profiles.json"), encoding="utf-8"))
    prof = profiles["profiles"]

    shared = a.shared
    if not shared:
        for cand in (os.path.join(ROOT, "..", "..", "side-chats",
                                  "df2c763b-0b50-4824-84f9-ba3e1bd4a1c7", "shared"),):
            if os.path.isdir(cand):
                shared = os.path.normpath(cand)
    batches = sorted(glob.glob(os.path.join(shared, "*batch-*.md"))) if shared else []
    print("== 规格来源: 仓内文档 %d + upstream %d + 研究批次 %d（%s） ==" %
          (len(docs), len(upstream), len(batches), shared or "未找到"))

    # ---- 1. API / policyvers 画像：profiles.json 为准，文档对照 ----
    apis = [p["api"] for p in prof]
    pv = {p["api"]: p["policyvers"] for p in prof}
    print("profiles: api %d..%d 共 %d 代 policyvers=%s" %
          (min(apis), max(apis), len(apis), sorted(set(pv.values()))))
    for f, t in docs.items():
        claims(t, f, r"API ?\d+\.\.\d+|api ?\d+~ ?\d+|Android \d+~ ?\d+|Android \d+（API \d+）到 Android \d+（API \d+）", "API范围")
    if len(apis) != 12 or min(apis) != 26 or max(apis) != 37:
        conflict("SPEC-API", "high", "profiles 画像代际与文档 26..37/12 代不一致",
                 "profiles api=%s" % apis, "以 profiles.json 为单一事实源，文档改引用生成表")
    # README policyvers 典型值声明 vs profiles
    if "30~33" in docs["README.md"] and set(pv.values()) != {30, 31, 32, 33}:
        conflict("SPEC-PV", "mid", "README policyvers 30~33 与 profiles 不符",
                 str(pv), "同步 profiles 或注明典型值")

    # ---- 2. 私有 syscall 区间：src case 号 vs 文档 ----
    cases = sorted({int(x) for x in re.findall(r"case (1[0-9]{3}):", src)})
    priv = [c for c in cases if c >= 1024]
    print("src 私有 syscall case: %d..%d 共 %d 个 %s" %
          (min(priv), max(priv), len(priv), priv))
    doc_ranges = set()
    for f, t in list(docs.items()):
        for m in re.finditer(r"1024\.\.(\d+)", t):
            doc_ranges.add((f, int(m.group(1))))
    print("文档私有 syscall 区间上界: %s" % sorted(doc_ranges))
    if doc_ranges and max(v for _, v in doc_ranges) != max(priv):
        conflict("SPEC-SYSCALL", "mid", "私有 syscall 上界文档与 src 不一致",
                 "src max=%d docs=%s" % (max(priv), sorted(doc_ranges)),
                 "以 src case 表生成文档表（syscall_desc.py 已有描述表，可扩展私有段）")
    missing = [n for n in range(min(priv), max(priv) + 1) if n not in priv]
    if missing:
        note("私有 syscall 区间内空号 %s（文档称连续区间时应注明空号语义：未知号返回码）" % missing)

    # ---- 3. 测试数字：多处主张并存，必须带条件 ----
    nums = []
    for f in ("README.md", "DEVELOPMENT-REPORT.md"):
        for i, line in enumerate(docs[f].splitlines(), 1):
            for m in re.finditer(r"(\d{3,4}) passed|passed[ /，]*(\d{3,4})|(\d{3,4})/(\d{3,4})|fuzz (\d+) 轮|模糊\s*\n?\s*(\d+) 轮|(\d+) 轮 0 bad|cargo test (\d+)|SME[^\n]*?(\d{4})", line):
                nums.append((f, i, line.strip()[:120]))
    for f, i, line in nums:
        print("数字主张 %s:%d %s" % (f, i, line))
    passed_vals = set()
    for f in ("README.md", "DEVELOPMENT-REPORT.md"):
        passed_vals |= {int(x) for x in re.findall(r"(\d{3,4}) passed", docs[f]) if int(x) > 200}
    if len(passed_vals) > 1:
        conflict("SPEC-TESTNUM", "mid",
                 "make test 通过数多值并存 %s" % sorted(passed_vals),
                 "888（缺工具链+SKIP）与 955（工具链在位 0 SKIP）条件不同但同文件并列，"
                 "读者易误读为当前值；报告首节仍以 888 为结论",
                 "裁决：保留历史数字但每处标注日期+工具链条件，结论节只留最新一次；"
                 "第三阶段整合后以当次实测替换结论数字")
    fuzz_vals = set()
    for f in ("README.md", "DEVELOPMENT-REPORT.md"):
        fuzz_vals |= {int(x) for ln in docs[f].splitlines() if "修复前" not in ln and "泄漏" not in ln for x in re.findall(r"(\d{3,5}) 轮", ln)}
    if len(fuzz_vals) > 1:
        conflict("SPEC-FUZZNUM", "low", "fuzz 轮数多值并存 %s" % sorted(fuzz_vals),
                 "800（第一阶段）/5000（第二阶段）", "同 SPEC-TESTNUM：标注阶段，结论只留最新")

    # ---- 4. 研究批次计数 ----
    batch_claims = []
    for f, t in docs.items():
        for m in re.finditer(r"1-(\d+) 批|(\d+) 批|batch-(\d+)", t):
            batch_claims.append((f, m.group(0)))
    print("批次计数主张: %s；实际批次文件=%d" % (batch_claims, len(batches)))
    maxbatch = max([int(m.group(1)) for b in batches
                    for m in [re.search(r"batch-(\d+)", b)] if m] or [0])
    if maxbatch > 32:
        conflict("SPEC-BATCH", "low",
                 "报告称研究批次 1-32，实际已到 batch-%d（%d 文件）" % (maxbatch, len(batches)),
                 "DEVELOPMENT-REPORT 研究批次落地节 vs shared 目录",
                 "第三阶段整合时更新批次范围并逐批标注落地/未落地")

    # ---- 5. batch-34 规格 vs 实现（grep 级 + 等价检查实测引用） ----
    spec_checks = [
        ("否定/补集物化", r"negset|complement|materiali", pack + src,
         "转换器无否定构造支持；(typeattributeset a (not b)) 被误读为类型 'not'（等价检查 complement-inversion）"),
        ("neverallow 审计层分离", r"disable_neverallow", pack + src,
         "neverallow 存运行时 UKP、加载期检查且跳过条件/auditallow；无 disable 开关与 manifest 登记"),
        ("handleunknown", r"handleunknown|handle_unknown", pack + src,
         "构造被 warn ignored 静默丢弃，UKP 无字段，未知固定 -EINVAL"),
        ("expandtypeattribute 登记", r"expandtypeattribute", pack + src,
         "构造被静默丢弃，画像未登记展开模式（判定等价已由等价检查证明，差可见性登记）"),
        ("mapping 绑定", r"\bmapping\b", pack,
         "无 mapping 文件/版本绑定；引用已删除类型明确报错（合规），typealias 静默丢弃（不合规）"),
        ("optional", r"\boptional\b", pack,
         "optional 块静默丢弃，内含 allow 不进 UKP"),
        ("neverallowxperm", r"neverallowxperm", pack + src,
         "构造静默丢弃；allowxperm 与 neverallow(ioctl) 交集无人审计"),
    ]
    for name, pat, hay, evidence in spec_checks:
        found = bool(re.search(pat, hay))
        print("batch34规格 %-24s 实现痕迹=%s" % (name, found))
        if not found:
            conflict("SPEC-B34-" + name, "high" if "否定" in name or "neverallow" in name else "mid",
                     "batch-34 规格未落地: %s" % name, evidence,
                     "裁决：转换器对未支持构造一律明确拒绝（删 warn-ignored 通道）为最低线；"
                     "完整物化/审计层分离按 SPEC-AUDIT-phase3.md 路线排期")

    # ---- 6. UKP 上限与格式主张 ----
    for label, pat, hay in [
            ("nattr<=64", r"nattr > 64", src), ("nperm<=64", r"nperm > 64", src),
            ("策略文件<=64MiB", r"64L << 20", src),
            ("未知 flags 拒绝", r"flags & ~0x1f", src),
            ("尾部多余字节拒绝", r"r\.o != r\.n", src)]:
        print("UKP 上限 %-16s src 实现=%s" % (label, bool(re.search(pat, hay))))
    if "uint64" not in docs["README.md"] and "64" not in docs["README.md"]:
        note("README 未写 UKP nattr/nperm<=64 上限（真实 sepolicy 类型/属性数远超，导入边界应明示）")

    # ---- 7. LICENSE / 许可台账 ----
    has_license = os.path.exists(os.path.join(ROOT, "LICENSE"))
    print("LICENSE 文件存在=%s；LICENSES.md 存在=%s" %
          (has_license, bool(docs["LICENSES.md"])))
    if not has_license:
        conflict("SPEC-LICENSE", "mid", "仓库无 LICENSE（所有者待定）与可分发主张并存",
                 "README/报告均已明示无 LICENSE；batch-34 要求 libsepol LGPL 只学语义不抄",
                 "裁决：维持现状（本任务不加 LICENSE）；分发前由所有者拍板，台账 LICENSES.md 保留")

    # ---- 8. 环境主张 vs 当次环境 ----
    for tool in ("qemu-aarch64-static", "capstone"):
        if tool == "capstone":
            try:
                import capstone  # noqa
                avail = True
            except ImportError:
                avail = False
        else:
            avail = subprocess.run(["which", tool], capture_output=True).returncode == 0
        print("环境 %s 可用=%s（文档称第二阶段已在位；当次环境不同则 955/0SKIP 不可复现）" % (tool, avail))
        if not avail:
            conflict("SPEC-ENV-" + tool, "low",
                     "%s 当次环境不可用，0 SKIP 数字不可复现" % tool,
                     "which/import 失败", "报告数字必须带环境条件；整合时注明当次环境")

    # ---- 9. 安全边界 PoC ----
    poc_hits = []
    if not a.no_poc:
        print("\n== 安全边界 PoC（只报不修） ==")
        poc_hits = run_pocs()

    print("\nSPEC-AUDIT conflicts=%d notes=%d poc_hits=%d" %
          (len(CONFLICTS), len(NOTES), len(poc_hits)))
    for cid, sev, title, _, _ in CONFLICTS:
        print("  [%s|%s] %s" % (cid, sev, title))
    for h in poc_hits:
        print("  POC-HIT %s" % h)
    return 1 if (a.strict and (CONFLICTS or poc_hits)) else 0


BASE_CIL = """(policyvers 33) (flags 1)
(type a_t) (type b_t) (type c_t)
(attribute dom) (typeattributeset dom (a_t c_t))
(class file (read write getattr ioctl))
(context u:r:a_t:s0 a_t)
(context u:object_r:b_t:s0 b_t)
(context u:object_r:c_t:s0 c_t)
(allow a_t b_t (file (read ioctl)))
"""


def pack(cil, tmp, name):
    src = os.path.join(tmp, name + ".cil")
    out = os.path.join(tmp, name + ".ukp")
    open(src, "w").write(cil)
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "ukp_pack.py"),
                        "--api", "37", "--no-inject", "--no-av-check", "-o", out, src],
                       capture_output=True, text=True, timeout=30)
    return r, out


def avc_ukl(perm="write", nr=1026, arg3=None):
    return """\
.str sc "u:r:a_t:s0"
.str tc "u:object_r:b_t:s0"
.str cl "file"
.str pm "%s"
loadi r0, @sc
loadi r1, @tc
loadi r2, @cl
loadi r3, %s
loadi r8, %d
syscall
addi r0, r0, 48
loadi r9, 9000
store r0, r9, 0
loadi r0, 10
store r0, r9, 1
loadi r0, 1
loadi r1, 9000
loadi r2, 2
loadi r8, 64
syscall
halt 0
""" % (perm, arg3 if arg3 is not None else "@pm", nr)


def run_uk(policy, ukl, tmp, name, cwd=None, extra=()):
    prog = os.path.join(tmp, name + ".ukl")
    open(prog, "w").write(ukl)
    cmd = [UK, "--api", "37"] + list(extra)
    if policy:
        cmd += ["--policy", policy]
    cmd.append(prog)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30,
                          cwd=cwd or ROOT)


def run_pocs():
    hits = []
    tmp = tempfile.mkdtemp(prefix="spec-poc-")
    if not os.path.exists(UK):
        print("POC 环境缺 build/ukernel，全部未跑")
        return ["env-no-binary"]

    def poc(pid, title, cond, evidence):
        print("POC %-28s %s %s" % (pid, "HIT" if cond else "ok ", evidence))
        if cond:
            hits.append("%s %s" % (pid, title))

    # S1 条件 allow 绕 neverallow
    r, out = pack(BASE_CIL + "(neverallow a_t b_t (file (write)))\n(boolean uk_on true)\n"
                  "(if uk_on (allow a_t b_t (file (write))))\n", tmp, "s1")
    run = run_uk(out, avc_ukl(), tmp, "s1")
    poc("S1-cond-neverallow", "条件 allow 绕过 neverallow 且运行时放行",
        r.returncode == 0 and run.returncode == 0 and run.stdout.strip() == "1",
        "pack rc=%d load rc=%d AVC write=%r" % (r.returncode, run.returncode, run.stdout.strip()))
    # S2 auditallow 绕 neverallow
    r, out = pack(BASE_CIL + "(neverallow a_t b_t (file (write)))\n"
                  "(auditallow a_t b_t (file (write)))\n", tmp, "s2")
    run = run_uk(out, avc_ukl(), tmp, "s2")
    poc("S2-auditallow-neverallow", "auditallow 绕过 neverallow 且运行时放行",
        r.returncode == 0 and run.returncode == 0 and run.stdout.strip() == "1",
        "pack rc=%d load rc=%d AVC write=%r" % (r.returncode, run.returncode, run.stdout.strip()))
    # S3 补集误读为类型 not
    r, out = pack(BASE_CIL + "(typeattributeset dom (not a_t))\n", tmp, "s3")
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    from ukp_format import Policy
    q = Policy(out) if r.returncode == 0 else None
    poc("S3-complement-inversion", "(not a_t) 被误读为新类型 not 且 a_t 入 dom",
        bool(q) and "not" in q.types,
        "pack rc=%d types=%s" % (r.returncode, q.types if q else None))
    # S4 静默丢弃通道：warn 后仍 rc=0 产出 UKP
    for name, extra in [("optional", "(optional o (allow a_t b_t (file (write))))"),
                        ("handleunknown", "(handleunknown allow)"),
                        ("neverallowxperm", "(neverallowxperm a_t b_t (file (ioctl (0x5401))))")]:
        r, out = pack(BASE_CIL + extra + "\n", tmp, "s4-" + name)
        poc("S4-silent-" + name, "%s 静默丢弃且打包成功" % name,
            r.returncode == 0 and "warn: ignored" in r.stderr,
            "rc=%d stderr=%r" % (r.returncode, r.stderr.strip()[:80]))
    # S5 allowxperm 与 neverallow(ioctl) 交集无人审计，运行时放行
    # 基础 ioctl 用 auditallow（绕 S2）+ allowxperm：neverallow(ioctl) 两层都无人拦
    base5 = BASE_CIL.replace("(context u:r:a_t:s0 a_t)\n(context u:object_r:b_t:s0 b_t)",
                             "(context u:object_r:b_t:s0 b_t)\n(context u:r:a_t:s0 a_t)")
    r, out = pack(base5.replace("(allow a_t b_t (file (read ioctl)))",
                                   "(allow a_t b_t (file (read)))\n(auditallow a_t b_t (file (ioctl)))")
                  + "(neverallow a_t b_t (file (ioctl)))\n"
                  "(allowxperm a_t b_t (file (ioctl (0x5401))))\n", tmp, "s5")
    # UK_AVC_XPERM_CHECK(tctx, class, cmd): r0=tctx r1=class r2=cmd
    ukl = avc_ukl().replace('loadi r0, @sc\nloadi r1, @tc\nloadi r2, @cl\nloadi r3, @pm\nloadi r8, 1026',
                            'loadi r0, @tc\nloadi r1, @cl\nloadi r2, 21505\nloadi r8, 1050')
    run = run_uk(out, ukl, tmp, "s5")
    poc("S5-xperm-neverallow", "allowxperm 0x5401 绕过 neverallow(file ioctl) 运行时放行(0)",
        r.returncode == 0 and run.returncode == 0 and run.stdout.strip() == "0",
        "pack rc=%d load rc=%d xperm ret=%r（0=放行）" % (r.returncode, run.returncode, run.stdout.strip()))
    # S6 默认策略路径依赖 cwd：异地运行静默降级最小策略（stderr 有提示但继续运行）
    run = run_uk(None, avc_ukl(perm="read"), tmp, "s6", cwd=tmp)
    poc("S6-cwd-fallback", "cwd 无 policies/ 时降级内建最小策略继续运行（非 fail-closed）",
        run.returncode == 0 and "minimal" in run.stderr,
        "rc=%d stderr=%r" % (run.returncode, run.stderr.strip()[:110]))
    # S7 显式坏策略 fail-closed（对照组，应 ok）
    bad = os.path.join(tmp, "bad.ukp")
    open(bad, "wb").write(b"UKP!" + b"\x00" * 64)
    run = run_uk(bad, avc_ukl(), tmp, "s7")
    poc("S7-explicit-failopen", "显式 --policy 坏文件未 fail-closed",
        run.returncode == 0, "rc=%d stderr=%r" % (run.returncode, run.stderr.strip()[:80]))
    # S8 guest 控制面默认拒绝（对照组）
    ukl = ('.str b "uk_debug"\nloadi r0, @b\nloadi r1, 1\nloadi r8, 1027\nsyscall\n'
           'addi r0, r0, 48\nloadi r9, 9000\nstore r0, r9, 0\nloadi r0, 10\nstore r0, r9, 1\n'
           'loadi r0, 1\nloadi r1, 9000\nloadi r2, 2\nloadi r8, 64\nsyscall\nhalt 0\n')
    run = run_uk(os.path.join(ROOT, "policies", "android37.ukp"), ukl, tmp, "s8")
    poc("S8-guest-setbool", "guest 无授权 SETBOOL 成功",
        run.stdout.strip() == "0", "SETBOOL ret=%r（-EPERM=-1 -> '/'）" % run.stdout.strip())
    # S9 UKP 篡改：尾部字节/未知 flags/巨计数（对照组，应拒绝）
    orig = open(os.path.join(ROOT, "policies", "android37.ukp"), "rb").read()
    for name, data in [("trailing", orig + b"X"),
                       ("badflags", orig[:12] + (0x80000000).to_bytes(4, "little") + orig[16:]),
                       ("hugecount", orig[:16] + (0xFFFFFFFF).to_bytes(4, "little") + orig[20:])]:
        p = os.path.join(tmp, "s9-" + name + ".ukp")
        open(p, "wb").write(data)
        run = run_uk(p, avc_ukl(perm="read"), tmp, "s9-" + name)
        poc("S9-ukp-" + name, "篡改 UKP(%s) 被接受" % name,
            run.returncode == 0, "rc=%d" % run.returncode)
    # S10 filecon 正则：嵌套量词模式打包/加载/查找耗时（ReDoS 面）
    import time
    cil = BASE_CIL + '(filecon "/data/(a+)+$" u:object_r:b_t:s0)\n'
    r, out = pack(cil, tmp, "s10")
    if r.returncode == 0:
        path = "/data/" + "a" * 28 + "b"
        ukl = ('.str p "%s"\nloadi r0, @p\nloadi r1, 9000\nloadi r2, 128\n'
               'loadi r8, 1057\nsyscall\nhalt 0\n' % path)
        t0 = time.time()
        try:
            run = subprocess.run([UK, "--api", "37", "--policy", out,
                                  os.path.join(tmp, "s10.ukl") if False else _w(tmp, "s10", ukl)],
                                 capture_output=True, text=True, timeout=10, cwd=ROOT)
            dt = time.time() - t0
            poc("S10-regex-redos", "filecon 嵌套量词正则查找 >2s",
                dt > 2, "pack rc=0 查找耗时=%.2fs rc=%d" % (dt, run.returncode))
        except subprocess.TimeoutExpired:
            poc("S10-regex-redos", "filecon 嵌套量词正则查找超时>10s", True, "timeout")
    else:
        print("POC S10-regex-redos             ok  模式在打包期被拒绝 rc=%d %r" %
              (r.returncode, r.stderr.strip()[:80]))
    return hits


def _w(tmp, name, text):
    p = os.path.join(tmp, name + ".ukl")
    open(p, "w").write(text)
    return p


if __name__ == "__main__":
    sys.exit(main())
