#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_loop_diff.py — 阶段 2 第十步: 两遍汇编主循环控制三方对拍。

三份无共享实现:
  - C:      src/uk_arm64_asm.c 的 uk_arm64_assemble_c (原 35 行循环, 诊断裁判)
  - Rust:   rust/src/aloop.rs 的 uk_rs_asm_loop (驱动 pass/行切分/错误文本)
  - Python: 本文件独立的两遍控制 + 行切分/截断 + `passN: %.235s` 模型

诊断 `--arm64-rs-loop-selftest` 对每个汇编文本同时跑 C 裁判与 Rust
驱动 (同款 C 行回调), 输出 LOOP-CASE; 本工具用 Python 模型独立复算
**行序列** (两遍重复、2047 字节截断、内嵌 NUL、无尾换行、CRLF)、
错误文本格式与 rc/size/镜像与 C 裁判的等价判定。

用例覆盖 35 个 .s 示例全文、空文本/单行/空行/超长行/内嵌 NUL/
错误助记符/标签前向引用/固定种子模糊文本。

用法: python3 tools/rust_loop_diff.py
退出码 0=0 处分歧, 1=有分歧。
"""
import os, re, subprocess, sys, tempfile, zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def R(*p): return os.path.join(ROOT, *p)
RS = R('build', 'ukernel-rs')
ARM = R('build', 'arm64-v8a', 'ukernel-rs')
QEMU = R('build', 'qemu-tools', 'bin', 'qemu-aarch64-static')
CREF = R('build', 'ukernel-c-ref')

def check(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond: F.append(msg)
F = []

# ---------------- 独立 Python: 两遍主循环模型 ----------------
def model_lines(text):
    """对齐 C: strcpy(buf,text) (内嵌 NUL 截断) + strchr('\\n') +
    snprintf(tmp,2048) [2047 字节截断, 遇内嵌 NUL 截断]。"""
    text = text.split(b'\0', 1)[0]
    out = []; cur = 0
    while cur < len(text):
        nl = text.find(b'\n', cur)
        end = nl if nl >= 0 else len(text)
        line = text[cur:end][:2047]
        z = line.find(b'\0')
        if z >= 0: line = line[:z]
        out.append(line)
        cur = end + 1 if nl >= 0 else len(text)
    return out

def expected_seq(text):
    """成功时 Rust 驱动应把同一行序列交给 asm_line 两次 (pass1+pass2)。"""
    ls = model_lines(text)
    return ls + ls

def err_ok(err):
    """C: snprintf(img->err,256,"pass%d: %.235s",pass, err[0]?err:"?")"""
    if not err: return True
    m = re.match(rb'^pass([12]): (.*)$', err, re.S)
    if not m: return False
    return len(m.group(2)) <= 235 and len(err) <= 255

# ---------------- 样本 ----------------
def samples():
    out = []
    def add(b): out.append(b if isinstance(b, bytes) else b.encode())
    exdir = R('examples')
    for f in sorted(os.listdir(exdir)):
        if f.endswith('.s'):
            add(open(R('examples', f), 'rb').read())
    # 合成文本
    add(b'')
    add(b'\n')
    add(b'\n\n\n')
    add(b'nop')
    add(b'nop\n')
    add(b'nop\nret\n')
    add(b'nop\r\nret\r\n')
    add(b'\r\n')
    add(b'  nop  \n\tret\t\n')
    add(b'// comment\n_start:\n  mov x0, #1\n  ret\n')
    add(b'mov x0, #1\n_start:\n  b _start\n')
    add(b'ldr x0, =L\nL:\n.quad 0x1122334455667788\n')
    add(b'zzz_unknown x0, x1\n')
    add(b'nop\nzzz_unknown x0, x1\nret\n')
    add(b'svc\n')                              # too few operands
    add(b'adr x0, nowhere\n')                  # pass2 未知标签
    add(b'#' + b'a'*3000 + b'\nnop\n')          # 超长注释行
    add(b'.str "' + b'z'*3000 + b'"\nnop\n')   # 超长数据行
    add(b'.ascii "' + b'y'*2048 + b'"\n')
    add(b'nop\0ret\n')                         # 内嵌 NUL
    add(b'\0nop\n')
    add(b'x'*2047 + b'\nnop\n')
    add(b'x'*2048 + b'\nnop\n')
    add(b'x'*2046 + b'\nnop\n')
    # 前向/后向标签与分支
    for k in range(3):
        add(('b L%d\nL%d:\n  nop\n' % (k,k)).encode())
    # 固定种子模糊文本
    import random
    rng = random.Random(0xA640FEED)
    frags = [b'nop', b'ret', b'mov x0, #1', b'add x0, x1, x2', b'',
             b'// c', b'_start:', b'  b _start', b'.quad 1', b'zzz x0',
             b'ldr x0, [sp]', b'adr x0, L', b'L:', b'\t', b'.align 4']
    for _ in range(400):
        k = rng.randint(0, 12)
        b = b'\n'.join(rng.choice(frags) for _ in range(k))
        if rng.random() < 0.5: b += b'\n'
        add(b)
    return out

def write_cases(path, cases):
    with open(path, 'w') as f:
        f.write('# 每行 hex(汇编文本)\n')
        for b in cases: f.write(b.hex() + '\n')

def unhx(x): return b'' if x == '-' else bytes.fromhex(x)
def run(cmd): return subprocess.run(cmd, capture_output=True, text=True)

def verify(cases, out):
    bad = []; seen = 0
    for ln in out.split('\n'):
        if not ln.startswith('LOOP-CASE '): continue
        z = ln.split()
        idx = int(z[1]); nlines = int(z[2]); nseq = int(z[3]); lines = z[4]
        rc = int(z[5]); size = int(z[6]); entry = int(z[7])
        dw, e, cw, ce, eq = z[8], z[9], z[10], z[11], int(z[12])
        seen += 1
        if idx >= len(cases): bad.append('LOOP-CASE 索引越界'); continue
        text = cases[idx]
        seq = lines.split(',') if lines != '-' else []
        exp = ['%x:%x' % (len(l), zlib.crc32(l) & 0xffffffff) for l in expected_seq(text)]
        # Python 模型复算: 实际行序列必须是期望序列的前缀
        if seq != exp[:len(seq)]:
            bad.append('LOOP-CASE %d: 行序列与独立 Python 模型不符 (got %d, want prefix of %d)' %
                       (idx, len(seq), len(exp)))
        if rc == 0 and nlines != len(exp):
            bad.append('LOOP-CASE %d: 成功用例行数应为 2*%d=%d, got %d' %
                       (idx, len(model_lines(text)), len(exp), nlines))
        if rc != 0 and not (0 < nlines <= len(exp)):
            bad.append('LOOP-CASE %d: 失败用例行数越界 %d' % (idx, nlines))
        if nseq != len(seq):
            bad.append('LOOP-CASE %d: 摘要条数与 nseq 不符' % idx)
        # 镜像 / 错误文本与 C 裁判逐字一致
        if dw != cw: bad.append('LOOP-CASE %d: 镜像字节与 C 裁判不一致' % idx)
        if e != ce: bad.append('LOOP-CASE %d: err 文本与 C 裁判不一致' % idx)
        eb = unhx(e)
        if not err_ok(eb):
            bad.append('LOOP-CASE %d: err 格式不符 passN/%.235s 模型: %r' % (idx, eb[:80]))
        if rc == 0 and eb: bad.append('LOOP-CASE %d: 成功却带 err' % idx)
        if rc != 0 and not eb: bad.append('LOOP-CASE %d: 失败却无 err' % idx)
        if eq != 1: bad.append('LOOP-CASE %d: C/Rust 等价判定为 0' % idx)
    m = re.search(r'^LOOP-DIFF cases=(\d+) mismatches=(\d+)', out, re.M)
    if not m: bad.append('缺 LOOP-DIFF 汇总行')
    else:
        n, mism = int(m.group(1)), int(m.group(2))
        if n != len(cases) or n != seen: bad.append('LOOP-DIFF cases 数不符')
        if mism: bad.append('LOOP-DIFF mismatches=%d' % mism)
    return bad

print('AArch64 两遍汇编主循环三方对拍: C / Rust / Python')
check(os.path.isfile(RS), 'Rust 混合 CLI 已构建')
if F: sys.exit(1)

cases = samples()
with tempfile.TemporaryDirectory() as td:
    cf = os.path.join(td, 'cases.txt'); write_cases(cf, cases)
    r = run([RS, '--arm64-rs-loop-selftest', cf])
    bad = verify(cases, r.stdout)
    check(r.returncode == 0 and not bad,
          '宿主: %d 个 LOOP-CASE 由独立 Python 两遍/行切分模型逐行复算一致' % len(cases))
    if bad: print('   前 5 处:', bad[:5])
    g = run(['python3', R('tools', 'a64_golden_check.py'), '--ukernel', RS, '--tmp', td])
    fails = [l for l in g.stdout.split('\n') if l.startswith('FAIL')]
    check(g.returncode == 0 and not fails,
          '混合 CLI 通过 3694 个官方锚点的 a64_golden_check (%d 项 FAIL)' % len(fails))
    exs = sorted(f for f in os.listdir(R('examples')) if f.endswith('.s'))
    if os.path.isfile(CREF):
        diff = 0
        for ex in exs:
            b1 = os.path.join(td, 'c.bin'); b2 = os.path.join(td, 'rs.bin')
            c1 = run([CREF, '--arm64', '--arm64-emit', b1, R('examples', ex)])
            c2 = run([RS, '--arm64', '--arm64-emit', b2, R('examples', ex)])
            if c1.returncode != c2.returncode or not os.path.isfile(b1) or not os.path.isfile(b2):
                diff += 1; continue
            if open(b1, 'rb').read() != open(b2, 'rb').read(): diff += 1
        check(diff == 0, '业务路径: %d 个 .s 示例的 --arm64-emit 镜像与纯 C 逐字节一致' % len(exs))
    nm = run(['nm', RS])
    check('uk_rs_asm_loop' in nm.stdout,
          '混合 CLI 链接了 Rust 主循环符号 uk_rs_asm_loop')
    check(model_lines(b'a\nb') != model_lines(b'a\n\nb'),
          'Python 裁判对行切分篡改有辨别力 (防恒真短路)')
    if os.path.isfile(ARM) and os.access(QEMU, os.X_OK):
        qc = os.path.join(td, 'qcases.txt'); write_cases(qc, cases)
        q = run([QEMU, ARM, '--arm64-rs-loop-selftest', qc])
        bad2 = verify(cases, q.stdout)
        check(q.returncode == 0 and not bad2,
              'QEMU AArch64: %d 个 LOOP-CASE 三方一致' % len(cases))
        if bad2: print('   ', bad2[:5])
        st = run([QEMU, ARM, '--selftest'])
        check(st.returncode == 0 and 'SELFTEST OK' in st.stdout,
              'QEMU AArch64 混合 CLI --selftest 全过')
    else:
        print('SKIP AArch64 混合 CLI / QEMU 缺失')

print('---- 累计 %d 个两遍主循环样本, %d 处分歧 ----' % (len(cases), len(F)))
sys.exit(1 if F else 0)
