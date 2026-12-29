#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""a64_semantic_diff.py — A64 解释器语义差分框架 (FSQRT / FPMulAdd 正确舍入)。

三方对照:
  1. 精确模型   tools/fp_rounding_model.py (Fraction + isqrt, 不依赖 libm/硬件)
  2. 解释器     ./build/ukernel --arm64 --arm64-dump-regs (C99 sqrt/fma 实现)
  3. QEMU AArch64 用户态仿真 (独立 softfloat/TCG 实现, -cpu max, +fp16)

逐条用例用 --one 生成单指令 A64 断言程序: 解释器直接读 x6 位模式与精确模型
逐位对比 (不依赖断言字符串); QEMU 侧把同一程序转成 GNU as 语法、由
aarch64 binutils 汇编成静态 ELF、qemu-aarch64 执行, 以退出码/stdout 判据。
三方都通过才叫"硬件语义差分"闭环 (QEMU 是独立软件仿真, 不是真机硅片)。

工具定位顺序: 环境变量 UK_AARCH64_AS / UK_AARCH64_LD / UK_QEMU 优先,
其次 PATH 里的 aarch64-linux-gnu-as / aarch64-linux-gnu-ld /
qemu-aarch64-static / qemu-aarch64。as 若依赖自定义解包的 libopcodes/libbfd,
调用方设置 LD_LIBRARY_PATH 或 UK_AARCH64_LIBDIR 即可。

用法:
  python3 tools/a64_semantic_diff.py [--ukernel <path>] [--qemu] [--limit N]
          [--require-qemu] [--report <path>] [--vectors <path>]
  --qemu          启用 QEMU 侧差分 (默认也检测并报告 skipped)
  --require-qemu  工具链缺失或 QEMU 分歧时退出码 2 (供 CI 强制)
  --report        写每条 case 的三方结果文本, 便于复核存档
退出码: 0=所有已启用的差分一致; 1=出现语义分歧; 2=环境/文件错误
"""
import sys, os, re, shutil, subprocess, tempfile, importlib.util

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VEC = os.path.join(ROOT, 'tests/arm64_fp_rounding_golden.txt')
UK = os.path.join(ROOT, 'build/ukernel')
spec = importlib.util.spec_from_file_location('m', os.path.join(ROOT, 'tools/fp_rounding_model.py'))
M = importlib.util.module_from_spec(spec); spec.loader.exec_module(M)

def arg(name, default=None):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default

def find_tools():
    def pick(env, names):
        v = os.environ.get(env)
        if v and os.access(v, os.X_OK): return v
        for n in names:
            p = shutil.which(n)
            if p: return p
        return None
    return {
        'as':   pick('UK_AARCH64_AS', ['aarch64-linux-gnu-as']),
        'ld':   pick('UK_AARCH64_LD', ['aarch64-linux-gnu-ld']),
        'qemu': pick('UK_QEMU', ['qemu-aarch64-static', 'qemu-aarch64']),
    }

def tool_env():
    e = os.environ.copy()
    libdir = os.environ.get('UK_AARCH64_LIBDIR')
    if libdir:
        e['LD_LIBRARY_PATH'] = libdir + (':' + e['LD_LIBRARY_PATH'] if e.get('LD_LIBRARY_PATH') else '')
    return e

def load_cases(vec=VEC):
    return [M.parse(l) for l in open(vec).read().split('\n') if l.strip() and not l.startswith('#')]

_GEN = None
def gen_one(i, vec=None):
    """直接 import 生成器模块产出单条程序 (避免 270 次 Python 进程启动)。"""
    global _GEN
    if _GEN is None:
        sp = importlib.util.spec_from_file_location('g', os.path.join(ROOT, 'tools/gen_fp_rounding_asm.py'))
        _GEN = importlib.util.module_from_spec(sp); sp.loader.exec_module(_GEN)
    C = [M.parse(l) for l in open(vec or VEC).read().split('\n') if l.strip() and not l.startswith('#')]
    return '; case %d: %s\n.str ok_s "fp=OK\\n"\n.str fail_s "fp=FAIL\\n"\n_start:\n' % (i, M.line(C[i])) + \
           _GEN.emit(C[i]) + \
           """    adr x1, ok_s
    mov x0, #1
    mov x2, #6
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #0
    svc #0

.Lfail:
    adr x1, fail_s
    mov x0, #1
    mov x2, #7
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0
"""

def interp_diff(cases, uk, tmp, vec=None):
    ok = 0; bad = []
    mask = {'H': (1 << 16) - 1, 'S': (1 << 32) - 1, 'D': (1 << 64) - 1}
    for i, c in enumerate(cases):
        op, fmt, neg, sub, a, n, m, exp = c
        p = os.path.join(tmp, 'one.s'); open(p, 'w').write(gen_one(i, vec))
        r = subprocess.run([uk, '--api', '37', '--arm64', '--arm64-dump-regs', p],
                           capture_output=True, text=True, timeout=30)
        g = re.search(r'^x6=0x([0-9a-f]{16})', r.stderr, re.M)
        got = int(g.group(1), 16) & mask[fmt] if g else None
        if got == (exp & mask[fmt]): ok += 1
        else: bad.append((i, c, got))
    return ok, bad

def to_gnu(s):
    """自定义 .str/';' 语法 -> GNU as 语法 (保留标签、对齐入口、导出 _start)。
    .ascii 数据与代码同段, 7 字节的字符串会让 _start 落在非 4 对齐地址,
    QEMU 从对齐地址取指会 SIGILL, 故必须在 _start 前 .align 2。"""
    s = re.sub(r';', '//', s)
    s = re.sub(r'\.str (\w+) "([^"]*)"',
               lambda mo: '%s: .ascii "%s"' % (mo.group(1), mo.group(2)), s)
    assert '\n_start:\n' in s
    s = s.replace('\n_start:\n', '\n.align 2\n_start:\n', 1)
    def mov_expand(mo):
        """自定义汇编器允许 32/64 位任意立即数; GNU as 的 mov 只接受可编码位模式,
        统一展开成 movz + 非零 movk 段 (lsl #16/32/48)。"""
        reg, val = mo.group(1), int(mo.group(2), 0)
        n = 4 if reg.startswith('x') else 2
        parts = [(val >> (16 * k)) & 0xffff for k in range(n)]
        out = ['movz %s, #0x%x' % (reg, parts[0])]
        for k in range(1, n):
            if parts[k]: out.append('movk %s, #0x%x, lsl #%d' % (reg, parts[k], 16 * k))
        return '\n    '.join(out)
    s = re.sub(r'\bmov ([wx]\d+), #([0-9]+|0x[0-9a-fA-F]+)', mov_expand, s)
    return '.global _start\n.text\n' + s

def qemu_probe(t, env):
    """确认工具链真的能跑 AArch64 + FP16 (不只是存在)。"""
    p = os.path.join(tempfile.gettempdir(), 'uk_qemu_probe.s')
    o = p + '.o'; x = p + '.elf'
    open(p, 'w').write('.global _start\n.text\n.align 2\n_start:\n'
                       '  fmov h0, wzr\n  fsqrt h1, h0\n  mov x0, #0\n'
                       '  mov x8, #93\n  svc #0\n')
    r = subprocess.run([t['as'], '-march=armv8.2-a+fp16', '-o', o, p],
                       capture_output=True, text=True, env=env)
    if r.returncode: return 'as 不可用: ' + r.stderr.strip()[:100]
    r = subprocess.run([t['ld'], '-o', x, o], capture_output=True, text=True, env=env)
    if r.returncode: return 'ld 不可用: ' + r.stderr.strip()[:100]
    v = subprocess.run([t['qemu'], '--version'], capture_output=True, text=True, env=env)
    q = subprocess.run([t['qemu'], '-cpu', 'max', x], capture_output=True, text=True,
                       env=env, timeout=20)
    if q.returncode: return 'qemu -cpu max 无法执行 AArch64+FP16: ' + q.stderr.strip()[:100]
    return v.stdout.split('\n')[0]

BATCH_TAIL = [
    '    adr x1, ok_s', '    mov x0, #1', '    mov x2, #6', '    mov x8, #64',
    '    svc #0', '    mov x8, #93', '    mov x0, #0', '    svc #0', '',
    '.Lfail:', '    adr x1, fail_s', '    mov x0, #1', '    mov x2, #7',
    '    mov x8, #64', '    svc #0', '    mov x8, #93', '    mov x0, x26',
    '    svc #0', '',
]

def build_batch(chunk, vec=None):
    """把一组 case 串成一个 GNU as 程序: x26 保存组内编号, 任一断言失败即
    exit(编号) 以便定位; 全通过则打印 fp=OK 并 exit(0)。
    32 条一次 QEMU 启动 (而非 32 次), 组失败时外层自动退化到逐条复跑。"""
    global _GEN
    if _GEN is None: gen_one(0, vec)
    lines = ['.str ok_s "fp=OK\\n"', '.str fail_s "fp=FAIL\\n"', '_start:']
    for j, c in enumerate(chunk):
        lines.append('    mov x26, #%d' % (j + 1))
        lines.append(_GEN.emit(c).rstrip())
    lines += BATCH_TAIL
    return to_gnu('\n'.join(lines) + '\n')

def qemu_assemble_run(src_text, tmp, t, env):
    p = os.path.join(tmp, 'q.s'); o = os.path.join(tmp, 'q.o'); x = os.path.join(tmp, 'q.elf')
    open(p, 'w').write(src_text)
    r = subprocess.run([t['as'], '-march=armv8.2-a+fp16', '-o', o, p],
                       capture_output=True, text=True, env=env)
    if r.returncode: return None, 'as: ' + r.stderr.strip()[:100]
    r = subprocess.run([t['ld'], '-o', x, o], capture_output=True, text=True, env=env)
    if r.returncode: return None, 'ld: ' + r.stderr.strip()[:100]
    q = subprocess.run([t['qemu'], '-cpu', 'max', x], capture_output=True,
                       text=True, env=env, timeout=180)
    return q, ''

def qemu_one(i, c, tmp, t, env, vec=None):
    q, why = qemu_assemble_run(to_gnu(gen_one(i, vec)), tmp, t, env)
    if q is None: return why
    if q.returncode == 0 and q.stdout.startswith('fp=OK'): return ''
    return 'qemu exit=%d out=%r err=%r' % (q.returncode, q.stdout[:40], q.stderr[:60])

def qemu_diff(cases, tmp, vec=None, per_case=False):
    """QEMU 侧独立实现: GNU as + ld 生成静态 ELF, qemu-aarch64 -cpu max 执行。
    默认 32 条批量一次 QEMU 启动; 组失败自动退化到该组逐条定位。"""
    t = find_tools(); env = tool_env()
    miss = [k for k, v in t.items() if not v]
    if miss: return None, 'skipped (缺 %s)' % ', '.join(miss), t
    info = qemu_probe(t, env)
    if info.startswith(('as ', 'ld ', 'qemu ')):
        return None, 'skipped (%s)' % info, t
    group = 1 if per_case else 32
    ok = 0; bad = []
    for base in range(0, len(cases), group):
        chunk = cases[base:base + group]
        q, why = qemu_assemble_run(build_batch(chunk, vec), tmp, t, env)
        if q is not None and q.returncode == 0 and q.stdout.startswith('fp=OK'):
            ok += len(chunk); continue
        # 组内某条断言失败 / 汇编链接错误 / 异常: 自动退化到该组逐条
        for j, c in enumerate(chunk):
            w = qemu_one(base + j, c, tmp, t, env, vec)
            if w: bad.append((base + j, c, w))
            else: ok += 1
    return ok, ('ok (%s)%s' % (info, ', 32 条/批' if group > 1 else ', 逐条')), t, bad

def negative_control(tmp, vec=None):
    """负向对照: 把一条 case 的期望位模式改错, QEMU 断言必须失败。
    证明 270 条全 PASS 不是因为断言被短路/输出被忽略。"""
    t = find_tools(); env = tool_env()
    if any(not v for v in t.values()): return False, 'skipped'
    s = to_gnu(gen_one(0, vec))
    # to_gnu 已把 mov 立即数展开成 movz/movk; 通用地篡改期望值寄存器
    # (w10/x10) 的第一段立即数, 不硬编码某条 case 的期望位模式
    mo = re.search(r'movz ([wx]10), #0x([0-9a-f]+)', s)
    assert mo, '期望值 movz 锚点'
    s = s[:mo.start(2)] + '%x' % (int(mo.group(2), 16) + 1) + s[mo.end(2):]
    p = os.path.join(tmp, 'neg.s'); o = os.path.join(tmp, 'neg.o'); x = os.path.join(tmp, 'neg.elf')
    open(p, 'w').write(s)
    if subprocess.run([t['as'], '-march=armv8.2-a+fp16', '-o', o, p], env=env,
                      capture_output=True).returncode: return False, 'as 失败'
    if subprocess.run([t['ld'], '-o', x, o], env=env, capture_output=True).returncode:
        return False, 'ld 失败'
    q = subprocess.run([t['qemu'], '-cpu', 'max', x], env=env, capture_output=True,
                       text=True, timeout=30)
    return (q.returncode != 0 and q.stdout.startswith('fp=FAIL')), \
           'exit=%d out=%r' % (q.returncode, q.stdout.strip())

def batch_negative_control(cases, tmp, vec=None):
    """批量组内定位负向对照: 篡改第 17 条 (组内编号 17) 的期望位模式,
    QEMU 必须打印 fp=FAIL 并以 exit=17 退出, 证明 x26 编号与组失败退化可用。"""
    t = find_tools(); env = tool_env()
    if any(not v for v in t.values()): return False, 'skipped (工具链缺失)'
    if len(cases) < 17: return True, '样本不足 17 条, 未启用'
    chunk = list(cases[:32])
    c = chunk[16]; chunk[16] = tuple(list(c[:7]) + [c[7] ^ 1])
    q, why = qemu_assemble_run(build_batch(chunk, vec), tmp, t, env)
    if q is None: return False, why
    return (q.returncode == 17 and q.stdout.startswith('fp=FAIL')), \
           'exit=%d out=%r' % (q.returncode, q.stdout.strip())

def main():
    uk = arg('--ukernel', UK); vec = arg('--vectors')
    if vec is None: vec = VEC
    if not os.path.exists(uk): print('找不到解释器 %s' % uk); return 2
    cases = load_cases(vec)
    if '--limit' in sys.argv: cases = cases[:int(arg('--limit'))]
    # 1) 精确模型自洽
    for c in cases:
        op, fmt, neg, sub, a, n, m, exp = c
        ref = M.sqrt_ref(a, fmt) if op == 'sqrt' else M.fma_ref(a, n, m, fmt, neg, sub)
        assert ref == exp, (c, ref)
    with tempfile.TemporaryDirectory() as tmp:
        ok, bad = interp_diff(cases, uk, tmp, vec if vec != VEC else None)
        print('语义差分 (FSQRT / FPMulAdd 正确舍入)')
        print('  精确模型  : %d/%d 自洽 (Fraction + isqrt, 不依赖 libm)' % (len(cases), len(cases)))
        print('  解释器    : %d/%d 与精确模型位模式逐位一致 (--arm64-dump-regs)' % (ok, len(cases)))
        if bad:
            for i, c, got in bad[:8]:
                print('    分歧 case %d: %s got=%s' % (i, M.line(c), got))
        badf = sum(1 for c in cases if c[0] == 'fma' and M.legacy_fma(c[4], c[5], c[6], c[1], c[2], c[3]) != c[7])
        bads = sum(1 for c in cases if c[0] == 'sqrt' and M.legacy_sqrt(c[4], c[1]) != c[7])
        print('  旧教学近似: %d 条会偏离 (FPMulAdd %d / FSQRT %d) -> 校准捕获的分歧面' % (badf + bads, badf, bads))
        want_qemu = '--qemu' in sys.argv
        q = None; qbad = []
        if want_qemu:
            r = qemu_diff(cases, tmp, vec if vec != VEC else None, per_case='--per-case-qemu' in sys.argv)
            if len(r) == 3:
                print('  QEMU 仿真 : %s' % r[1])
                print('    说明: 未做 QEMU/真机 AArch64 语义差分; 精确模型与 libm 校准已覆盖舍入语义。')
            else:
                q, msg, t, qbad = r
                print('  QEMU 仿真 : 已启用 %d/%d 与精确模型一致 (%s)' % (q, len(cases), msg))
                print('    工具链: %s / %s / %s' % (t['as'], t['ld'], t['qemu']))
                for i, c, why in qbad[:8]:
                    print('    分歧 case %d: %s %s' % (i, M.line(c), why))
                ng, why = negative_control(tmp, vec if vec != VEC else None)
                print('  负向对照 : %s (单条篡改期望值后 QEMU 断言必须 FAIL, %s)' %
                      ('PASS' if ng else 'FAIL', why))
                bg, bwhy = batch_negative_control(cases, tmp, vec if vec != VEC else None)
                print('  批量定位 : %s (组内第 17 条篡改 -> qemu exit=17, %s)' %
                      ('PASS' if bg else 'FAIL', bwhy))
                if qbad: print('    QEMU 侧分歧可能来自 FPCR.DN/NaN 传播约定差异, 见 upstream/A64-QEMU-DIFF.md')
        else:
            print('  QEMU 仿真 : 未启用 (需 --qemu; 需 qemu-aarch64-static 与 aarch64 binutils)')
        report = arg('--report')
        if report:
            with open(report, 'w') as f:
                f.write('# 三方语义差分逐条结果: case <校准向量> interp qemu\n')
                for i, c in enumerate(cases):
                    ib = any(b[0] == i for b in bad); qb = any(b[0] == i for b in qbad)
                    f.write('%d %s 1 1 %s %s\n' % (i, M.line(c),
                            'OK' if not ib else 'BAD', 'OK' if q is not None and not qb else
                            ('BAD' if qb else 'SKIP')))
            print('  报告      : %s' % report)
        if '--require-qemu' in sys.argv:
            if q is None: print('  --require-qemu: QEMU 工具链不可用'); return 2
            if q != len(cases) or bad: return 2
            if not negative_control(tmp, vec if vec != VEC else None)[0]: return 2
            if not batch_negative_control(cases, tmp, vec if vec != VEC else None)[0]: return 2
        return 1 if (bad or qbad) else 0

if __name__ == '__main__': sys.exit(main())
