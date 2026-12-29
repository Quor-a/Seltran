#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_ukp_diff.py — 阶段 1 第一步: UKP v1 三方对拍 (Rust / C / Python)。

裁判链 (三份无共享代码的实现):
  - Rust: rust/src/ukp.rs 的 parse() + check(), 经 build/ukernel-rs 的
          --ukp-rs-check 暴露 (C 主程序以 -DUK_WITH_RUST_UKP 接入)
  - C:    src/ukernel.c 的 uk_policy_load(), 经 --verbose 摘要暴露
  - Python: tools/ukp_format.py / ukp_dump.py --check

对 12 个官方策略 (build/policies/android26..37.ukp) 要求:
  - Python OK 行与 Rust 的 OK 行逐字一致
  - C 侧 --verbose 摘要里的 rules= 与 Python/Rust 的 nrule 一致
  - Rust 混合 CLI 的 --selftest 仍全过 (证明 C 业务代码未被破坏)

再做 6 类字节级篡改负向对照, 要求 Rust 与 Python **两边都拒绝**:
  magic / fmt / 截断 / trailing bytes / nattr>64 / 伪造 XPERM 尾段标志。

用法: python3 tools/rust_ukp_diff.py [--rust build/ukernel-rs] [--c build/ukernel]
退出码 0=0 处分歧, 1=有分歧。
"""
import argparse, os, re, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def R(*p): return os.path.join(ROOT, *p)

ap = argparse.ArgumentParser()
ap.add_argument('--rust', default=R('build', 'ukernel-rs'))
ap.add_argument('--c', default=R('build', 'ukernel'))
ap.add_argument('--qemu', default=R('build', 'qemu-tools', 'bin', 'qemu-aarch64-static'))
ap.add_argument('--arm', default=R('build', 'arm64-v8a', 'ukernel-rs'))
A = ap.parse_args()

def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)

def check(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond: F.append(msg)

F = []
PY_CHECK = [sys.executable, R('tools', 'ukp_dump.py'), '--check']

print('UKP v1 三方对拍: Rust / C / Python')
check(os.path.isfile(A.rust), 'Rust 混合 CLI 已构建 (%s)' % A.rust)
check(os.path.isfile(A.c), '纯 C CLI 已构建 (%s)' % A.c)
if F: sys.exit(1)

# ---- 12 个官方策略: 三方一致 ----
okn = 0
for api in range(26, 38):
    p = R('build', 'policies', 'android%d.ukp' % api)
    if not os.path.isfile(p):
        check(False, '缺策略 android%d.ukp' % api); continue
    py = run(PY_CHECK + [p])
    rs = run([A.rust, '--ukp-rs-check', p])
    # Rust OK 行 = "ukp-rs(v2): " + Python 的 OK 行
    py_ok = py.stdout.strip()
    rs_ok = re.sub(r'^ukp-rs\(v\d+\): ', '', rs.stdout.strip())
    good = (py.returncode == 0 and rs.returncode == 0 and
            py_ok.startswith('OK ') and py_ok.endswith('all references valid') and
            py_ok == rs_ok)
    if good:
        # C 侧 --verbose 摘要里的 rules= 与 Python/Rust 的 nrule 一致
        m = re.search(r'(\d+) rules', py_ok)
        nrule = int(m.group(1)) if m else -1
        cv = run([A.c, '--api', str(api), '--policy', p, '--verbose',
                  R('examples', 'hello.ukl')])
        good = ('rules=%d' % nrule) in cv.stderr and cv.returncode == 0
    check(good, 'android%d: Python/Rust OK 行逐字一致 + C verbose rules 一致' % api)
    if good: okn += 1

# ---- Rust 混合 CLI 的 C 业务自检未被破坏 ----
st = run([A.rust, '--selftest'])
check(st.returncode == 0 and 'SELFTEST OK' in st.stdout,
      'Rust 混合 CLI 的 --selftest 仍全过 (C 业务代码未破坏)')

# ---- 6 类篡改: Rust 与 Python 两边都必须拒绝 ----
base = open(R('build', 'policies', 'android37.ukp'), 'rb').read()
def tamper_magic(d): return bytes([d[0] ^ 1]) + d[1:]
def tamper_fmt(d): return d[:4] + b'\x02\x00\x00\x00' + d[8:]
def tamper_trunc(d): return d[:80]
def tamper_tail(d): return d + b'\x00'
def tamper_nattr(d):
    b = bytearray(d); b[20:24] = (65).to_bytes(4, 'little'); return bytes(b)
def tamper_flag(d):
    b = bytearray(d); b[12:16] = (int.from_bytes(b[12:16], 'little') | 2).to_bytes(4, 'little')
    return bytes(b)

TAMPERS = [('magic 错', tamper_magic), ('fmt=2', tamper_fmt),
           ('截断 80 字节', tamper_trunc), ('trailing bytes', tamper_tail),
           ('nattr=65 > 64', tamper_nattr), ('伪造 XPERM 尾段标志', tamper_flag)]
with tempfile.TemporaryDirectory() as td:
    neg = 0
    for name, fn in TAMPERS:
        f = os.path.join(td, 'bad.ukp')
        open(f, 'wb').write(fn(base))
        py = run(PY_CHECK + [f])
        rs = run([A.rust, '--ukp-rs-check', f])
        # 两边都拒绝: 非零退出且不打印 OK 行 (Rust 打印 ERROR, Python 打印 ERROR/traceback)
        bad_py = py.returncode != 0 and 'all references valid' not in py.stdout
        bad_rs = rs.returncode != 0 and 'ERROR' in rs.stdout
        check(bad_py and bad_rs,
              '负向对照 %s: Python 拒绝=%s / Rust 拒绝=%s' %
              (name, py.returncode != 0, rs.returncode != 0))
        if bad_py and bad_rs: neg += 1

# ---- registry 样本 (SELinux 机制 phase28, DEV-RUST-1 销账) ----
# constraints/validatetrans 登记 kind 9/10 尾段 6: 有效样本 Rust 须
# 接受 (陈旧二进制在此红, 不再登记偏差冒充), kind=11/重复登记
# Rust 与 Python 两边都拒绝。只登记不决策, 放行结论不变。
with tempfile.TemporaryDirectory() as td:
    cil = os.path.join(td, 'reg.cil')
    reg = os.path.join(td, 'reg.ukp')
    open(cil, 'w').write(
        '(type app_data_file)\n(class file (open read write))\n'
        '(role object_r)\n'
        '(constraint file "perms=0x6[read,write] expr=attr:l1l2:domby" '
        '"expr_tree=attr:l1l2:domby")\n'
        '(validatetrans file "perms=0x0[] expr=names:xtarget:eq:names=2" '
        '"expr_tree=names:xtarget:eq:names=2")\n')
    pk = run([sys.executable, R('tools', 'ukp_pack.py'), '--api', '37',
              '--no-av-check', '--no-inject', '-o', reg, cil])
    check(pk.returncode == 0, 'registry 样本打包 (kind 9/10)')
    if pk.returncode == 0:
        raw = open(reg, 'rb').read()
        rs = run([A.rust, '--ukp-rs-check', reg])
        py = run(PY_CHECK + [reg])
        check(rs.returncode == 0 and py.returncode == 0,
              'registry 有效样本 Rust/Python 均接受 (尾段 6 已识)')
        pat = bytes([10, 4, 0]) + b'file'
        idx = raw.rfind(pat)
        kind11 = bytearray(raw)
        if idx >= 0:
            kind11[idx] = 11
        # 重复: 尾段 6 计数在首条记录前 4 字节; 由末条记录回溯
        # 首条长度 = kind + 4 个 u16 串, 串长从样本串本身算。
        sys.path.insert(0, R('tools'))
        import ukp_format
        q0 = ukp_format.Policy(reg)
        rec_lens = [1 + sum(2 + len(s.encode()) for s in rec[1:])
                    for rec in q0.registry]
        tail6 = len(raw) - sum(rec_lens) - 4
        dup = bytearray(raw)
        dup[tail6:tail6 + 4] = (len(q0.registry) + 1).to_bytes(4, 'little')
        dup = bytes(dup) + raw[idx:]
        # phase34: c 槽树叶同长篡改 (domby->dombz) 树-RPN 漂移,
        # Python/Rust 加载期均须拒绝 (陈旧 Rust 二进制在此红)
        drift = raw.replace(b'expr_tree=attr:l1l2:domby',
                            b'expr_tree=attr:l1l2:dombz')
        for name, blob in [('registry kind=11', bytes(kind11)),
                           ('registry 重复登记', dup),
                           ('registry 树-RPN 漂移', drift)]:
            f = os.path.join(td, 'reg-bad.ukp')
            open(f, 'wb').write(blob)
            py = run(PY_CHECK + [f])
            rs = run([A.rust, '--ukp-rs-check', f])
            check(py.returncode != 0 and rs.returncode != 0,
                  '负向对照 %s: Python 拒绝=%s / Rust 拒绝=%s' %
                  (name, py.returncode != 0, rs.returncode != 0))

# ---- AArch64 目标上的 Rust UKP 校验 (QEMU 实跑) ----
if os.path.isfile(A.arm) and os.access(A.qemu, os.X_OK):
    q = run([A.qemu, A.arm, '--ukp-rs-check', R('build', 'policies', 'android37.ukp')])
    py = run(PY_CHECK + [R('build', 'policies', 'android37.ukp')])
    check(q.returncode == 0 and
          re.sub(r'^ukp-rs\(v\d+\): ', '', q.stdout.strip()) == py.stdout.strip(),
          'QEMU AArch64 混合 CLI 的 Rust UKP 校验与 Python 逐字一致')
    st = run([A.qemu, A.arm, '--selftest'])
    check(st.returncode == 0 and 'SELFTEST OK' in st.stdout,
          'QEMU AArch64 混合 CLI --selftest 全过')
else:
    print('SKIP AArch64 混合 CLI / QEMU 缺失: 跳过目标 ABI 实跑')

print('---- %d 个官方策略 + %d 个篡改样本, %d 处分歧 ----' % (okn, neg, len(F)))
sys.exit(1 if F else 0)
