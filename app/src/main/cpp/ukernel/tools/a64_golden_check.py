#!/usr/bin/env python3
"""a64_golden_check.py — 全量官方位图夹具校验 (供 tests/run_tests.sh 调用)

历史: run_tests.sh 曾把每个夹具的期望 word 表硬编码在脚本正文里; 一次正则
替换误删中段后, 改为从夹具自身的**行尾内联原文锚点**读取
(`; 4E284820` 这类 LLVM MC / ISA Database / Arm DDI 编码), 无锚点的行用
`tests/arm64_frozen_words.txt` 冻结值。这样就不再把权威数据藏在脚本里,
且覆盖 3694 个锚点 (旧脚本正文表只覆盖其中一部分)。

每项检查输出一行 `PASS 描述` / `FAIL 描述`, 由 shell 侧累加计数。
用法: python3 tools/a64_golden_check.py [--ukernel <path>] [--tmp <dir>]
"""
import sys, os, re, glob, struct, subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UK = os.path.join(ROOT, 'build/ukernel')
TMP = os.path.join(ROOT, 'build/testtmp')
FROZEN = os.path.join(ROOT, 'tests/arm64_frozen_words.txt')

def arg(name, default):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default

results = []
def check(cond, desc):
    results.append((bool(cond), desc))
    print(('PASS ' if cond else 'FAIL ') + desc)

def frozen():
    d = {}
    if os.path.isfile(FROZEN):
        for l in open(FROZEN):
            l = l.strip()
            if not l or l.startswith('#') or ':' not in l: continue
            k, v = l.split(':', 1)
            d[k] = [int(x, 16) for x in v.split(',') if x.strip()]
    return d

ALIAS = {'sxtl':'sshll', 'sxtl2':'sshll2', 'uxtl':'ushll', 'uxtl2':'ushll2',
         'mov':'mova',
         # 整数位域/移位别名 -> 官方规范助记符 (反汇编按位图输出规范名)
         'ubfx':'ubfm', 'ubfiz':'ubfm', 'uxtb':'ubfm', 'uxth':'ubfm',
         'lsl':'ubfm', 'lsr':'ubfm',
         'sbfx':'sbfm', 'sbfiz':'sbfm', 'sxtb':'sbfm', 'sxth':'sbfm',
         'sxtw':'sbfm', 'asr':'sbfm',
         'bfi':'bfm', 'bfxil':'bfm', 'bfc':'bfm',
         'lslv':'lsl', 'lsrv':'lsr', 'asrv':'asr', 'rorv':'ror',
         'mneg':'msub', 'mul':'madd',
         'smaddl':'smull', 'smsubl':'smull',
         'umaddl':'umull', 'umsubl':'umull'}
def canon(mn, src_mn):
    """反汇编规范名 vs 源助记符: LLVM/llvm-mc 别名与 LSE 尺寸后缀简写。"""
    if ALIAS.get(src_mn) == mn: return True
    if src_mn.startswith(mn):
        rest = src_mn[len(mn):]
        if set(rest) <= set('bhwalb'): return True   # LSE trace 把尺寸后缀单列
    return False

def ins_lines(path):
    out = []
    for l in open(path, encoding='utf-8'):
        t = l.strip()
        if not t or t.startswith(';') or t.endswith(':') or t.startswith('.'): continue
        out.append(t)
    return out

def emit(uk, src, out):
    return subprocess.run([uk, '--arm64', '--arm64-emit', out, src],
                          capture_output=True, text=True)

def disasm(uk, src):
    r = subprocess.run([uk, '--arm64', '--arm64-dis', src], capture_output=True, text=True)
    return r.stdout + r.stderr   # 反汇编正文与 rc=2 提示都走 stderr

def dis_lines(text):
    out = []
    for l in text.splitlines():
        m = re.match(r'\s*0x[0-9a-f]+\s+([0-9a-f]{8})\s+(\S+)\s*(.*)$', l)
        if m: out.append((m.group(1), m.group(2), m.group(3)))
    return out

def main():
    uk = arg('--ukernel', UK)
    tmp = arg('--tmp', TMP)
    os.makedirs(tmp, exist_ok=True)
    froz = frozen()
    fixtures = sorted(glob.glob(os.path.join(ROOT, 'tests/arm64_*golden.s')))
    check(len(fixtures) == 29, '黄金夹具共 29 个')
    total_anchor = 0
    for f in fixtures:
        name = os.path.basename(f)
        src = ins_lines(f)
        binp = os.path.join(tmp, name + '.bin')
        r = emit(uk, f, binp)
        if r.returncode:
            check(False, name + ': 汇编发射成功')
            continue
        check(True, name + ': 汇编发射成功')
        d = open(binp, 'rb').read()
        w = [struct.unpack_from('<I', d, i)[0] for i in range(0, len(d), 4)]
        fw = froz.get(name, [])
        check(len(w) == len(src), name + ': 指令条数 %d 与夹具一致' % len(src))
        if len(w) != len(src): continue
        # (1) 内联官方锚点, 每 64 个一组做真实分组断言
        anchors = []
        for i, l in enumerate(src):
            m = re.search(r';\s*([0-9A-Fa-f]{8})\s*$', l)
            if m: anchors.append((i, int(m.group(1), 16)))
        total_anchor += len(anchors)
        badanch = [(i, hex(a), hex(w[i])) for i, a in anchors if w[i] != a]
        for s in range(0, len(anchors), 64):
            grp = anchors[s:s + 64]
            bg = [x for x in grp if w[x[0]] != x[1]]
            check(not bg, '%s: 官方锚点 [%d..%d] 逐字一致' %
                  (name, s, s + len(grp) - 1) if grp else name + ': 空锚点组')
        check(not badanch, name + ': 全部 %d 个内联官方锚点一致' % len(anchors))
        # (2) 无锚点行用冻结值
        fz = [(i, x) for i, x in enumerate(w)
              if not re.search(r';\s*[0-9A-Fa-f]{8}\s*$', src[i])]
        if fz:
            check(fw == w, name + ': %d 条无锚点行编码与冻结值一致' % len(fz))
        # (3) 反汇编: 全部行识别 + 助记符一致 + raw bin 等价
        dt = disasm(uk, f)
        dl = dis_lines(dt)
        check(len(dl) == len(src) and all(m != '.word' for _, m, _ in dl),
              name + ': 反汇编 %d 行全部识别 (无 .word)' % len(src))
        mn_ok = len(dl) == len(src) and all(
            dl[i][1] == src[i].split()[0].split(',')[0] or
            canon(dl[i][1], src[i].split()[0].split(',')[0]) for i in range(len(src)))
        check(mn_ok, name + ': 反汇编助记符与源逐行一致')
        # raw bin 反汇编与源反汇编等价
        rb = os.path.join(tmp, name + '.dis')
        r2 = subprocess.run([uk, '--arm64', '--arm64-bin', '--arm64-dis', binp],
                            capture_output=True, text=True)
        check(dis_lines(r2.stdout + r2.stderr) == dl,
              name + ': raw bin 反汇编与源等价')
    check(total_anchor >= 3694, '累计核验内联官方锚点 %d 条' % total_anchor)
    return 0 if all(c for c, _ in results) else 1

if __name__ == '__main__':
    sys.exit(main())
