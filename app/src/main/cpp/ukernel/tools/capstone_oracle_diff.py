#!/usr/bin/env python3
"""Capstone 反汇编差分 oracle (第二阶段, 资料批次1 §7)。

Capstone (BSD-3-Clause, LLVM 派生部分 University of Illinois/NCSA) 只作
测试 oracle, 不链接进产品; Keystone 为 GPL 系, 明确不使用。capstone 未
安装时 SKIP 并明示 (pip install capstone, 或 PYTHONPATH 指向本地 pylibs)。

方法: 结构化样本 (各指令族代表编码) + 确定性随机 32 位字, 同一编码喂
ukernel --arm64-dis 与 Capstone, 比对助记符 (别名归一表内)。ukernel 输出
.word 且 Capstone 能解 = 解码缺口计数; 两边都拒 = 一致。缺口只报告不
掩盖, 退出码: 样本族全一致且随机缺口率只报告。capstone 版本与来源在输出头登记。
"""
import os, random, re, struct, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UK = os.path.join(ROOT, "build", "ukernel")

try:
    import capstone
except ImportError:
    # 本地 pylibs 自动发现 (第四阶段 SKIP 清零): UK_PYLIBS 或
    # ~/workspace/tools/pylibs 含 capstone 时真跑, 不要求预设 PYTHONPATH。
    for _cand in (os.environ.get("UK_PYLIBS"),
                  os.path.expanduser("~/workspace/tools/pylibs")):
        if _cand and os.path.isdir(os.path.join(_cand, "capstone")):
            sys.path.insert(0, _cand)
            break
    try:
        import capstone
    except ImportError:
        print("SKIP capstone 未安装 (pip install capstone 或 UK_PYLIBS 指向含 capstone 的 pylibs); 反汇编 oracle 未跑")
        sys.exit(0)

# 结构化样本: 汇编文本 -> ukernel 汇编 -> 编码 -> 双反汇编
SAMPLE_ASM = [
    "nop", "yield", "wfe", "wfi", "sev", "sevl", "hint #3", "dmb sy",
    "dsb ish", "isb", "svc #0", "hlt #0", "brk #1", "adc x0, x1, x2",
    "sbc w0, w1, w2", "ngc x0, x1", "ccmp x0, x1, #5, eq",
    "ccmn x0, #3, #0, ne", "neg x0, x1", "mvn x0, x1",
    "prfm pldl1keep, [sp]", "prfum pstl1keep, [sp, #-8]",
    "dc zva, sp", "dc cvau, x1", "ic ivau, x2", "ic iallu",
    "mrs x0, nzcv", "msr nzcv, x0", "mrs x1, ctr_el0",
    "add x0, x1, x2", "sub x0, x1, #8", "ldr x0, [x1]", "str x0, [x1, #8]",
    "ldp x0, x1, [sp]", "ret", "b L\nL: nop", "cbz x0, L\nL: nop", "movz x0, #1",
    "and x0, x1, x2", "orr x0, x1, x2", "mul x0, x1, x2",
    "udiv x0, x1, x2", "csel x0, x1, x2, eq", "clz x0, x1",
    "ins v0.b[0], w1", "umov w2, v0.b[0]", "mov v0.b[0], w1",
    "fadd s0, s1, s2", "fadd d0, d1, d2", "add v0.16b, v1.16b, v2.16b",
    "cas x0, x1, [x2]", "ldadd x0, x1, [x2]", "ldxr x0, [x1]",
]
ALIAS = {"mov": {"mov", "orr", "add"}, "orr": {"orr", "mov"},
         "add": {"add", "mov"}, "sub": {"sub", "neg"}, "neg": {"neg", "sub"},
         "orn": {"orn", "mvn"}, "mvn": {"mvn", "orn"},
         "ands": {"ands", "tst"}, "tst": {"tst", "ands"},
         "subs": {"subs", "cmp", "negs"}, "cmp": {"cmp", "subs"},
         "adds": {"adds", "cmn"}, "cmn": {"cmn", "adds"},
         "sbc": {"sbc", "ngc"}, "ngc": {"ngc", "sbc"},
         "ins": {"ins", "mov"}, "umov": {"umov", "mov"},
         "orr": {"orr", "mvn"}, "movz": {"movz", "mov"},
         "madd": {"madd", "mul"}, "mul": {"mul", "madd"}}


def uk_disasm(words):
    """把编码字写成 raw bin, 用 ukernel --arm64-bin --arm64-dis 反汇编。"""
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
        f.write(b"".join(struct.pack("<I", w) for w in words))
        path = f.name
    try:
        r = subprocess.run([UK, "--api", "37", "--arm64-bin", "--arm64-dis",
                            "--arm64-entry", "0", path],
                           capture_output=True, text=True, timeout=30)
        out = {}
        for ln in (r.stdout + r.stderr).splitlines():
            m = re.match(r"\s*0x([0-9a-f]+)\s+([0-9a-f]{8})\s+(\S+)", ln)
            if m:
                out[int(m.group(1), 16) // 4] = m.group(3).lower()
        return out
    finally:
        os.unlink(path)


def assemble(text):
    with tempfile.NamedTemporaryFile("w", suffix=".s", delete=False) as f:
        f.write(text + "\n"); path = f.name
    binp = path + ".bin"
    try:
        r = subprocess.run([UK, "--arm64", "--arm64-emit", binp, path],
                           capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            return None
        d = open(binp, "rb").read()
        return [struct.unpack_from("<I", d, i)[0] for i in range(0, len(d) - 3, 4)]
    finally:
        os.unlink(path)
        if os.path.exists(binp):
            os.unlink(binp)


def main():
    print("capstone %s (%s) oracle 真跑, 非 SKIP" % (capstone.__version__, capstone.__file__))
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    words, labels = [], []
    for asm in SAMPLE_ASM:
        ws = assemble(asm)
        if not ws:
            print("FAIL 样本汇编失败:", asm); return 1
        words.append(ws[0]); labels.append(asm)
    uk = uk_disasm(words)
    bad = 0
    for i, (w, asm) in enumerate(zip(words, labels)):
        cs = list(md.disasm(struct.pack("<I", w), 0))
        cs_mn = cs[0].mnemonic.lower() if cs else ".word"
        uk_mn = uk.get(i, "?")
        ok = uk_mn == cs_mn or cs_mn in ALIAS.get(uk_mn, set()) \
            or uk_mn in ALIAS.get(cs_mn, set())
        if not ok:
            bad += 1
            print("DIFF %-28s word=%08x ukernel=%s capstone=%s" % (asm, w, uk_mn, cs_mn))
    print("结构化样本 %d, 助记符分歧 %d" % (len(words), bad))

    rng = random.Random(20261227)
    rand_words = [rng.getrandbits(32) for _ in range(2000)]
    uk = uk_disasm(rand_words)
    gap = both_reject = agree = 0
    for i, w in enumerate(rand_words):
        cs = list(md.disasm(struct.pack("<I", w), 0))
        uk_mn = uk.get(i, ".word")
        if not cs and uk_mn == ".word":
            both_reject += 1
        elif cs and uk_mn == ".word":
            gap += 1
        elif cs and (uk_mn == cs[0].mnemonic.lower()
                     or cs[0].mnemonic.lower() in ALIAS.get(uk_mn, set())):
            agree += 1
    print("随机 2000 字: 一致 %d, 双拒 %d, ukernel 解码缺口 %d (%.1f%%)"
          % (agree, both_reject, gap, gap / 20.0))
    if bad:
        print("capstone oracle: 结构化样本有分歧")
        return 1
    print("capstone oracle: 结构化样本全一致 (随机缺口为已知子集边界, 只报告)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
