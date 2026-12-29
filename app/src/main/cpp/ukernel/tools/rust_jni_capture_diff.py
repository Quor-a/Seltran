#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_jni_capture_diff.py — 阶段 3 第二步: JNI 输出捕获层三方对拍。

三份无共享实现:
  - C:      jni_sink_c / jb_read_file_c / jni_capture_begin_c
  - Rust:   uk_rs_jni_sink / uk_rs_jb_read_file / uk_rs_jni_capture_begin
  - Python: 本文件独立 jbuf 增长 + 64KB 截断 + fread/rewind 追加模型

覆盖 6 个新增 C ABI 入口: sink 回调 (UK_JNI_OUTMAX=65536 截断)、
capture_begin 的 free+清零、out/out_len/out_cap getter、read_file 的
rewind + fread(t,1024) 循环。诊断二进制 build/jni/jni_capture_diff 由
本工具按需编译, 输出 JC-CASE (C 的 n/cap/字节 与 Rust 的 n/cap/字节
+ eq) 与 JC-DIFF 汇总, 由独立 Python 模型逐行复算。

输入每行是若干 `hex(op)|hex(arg)` 对: begin / sink / readfile。
用法: python3 tools/rust_jni_capture_diff.py
退出码 0=0 处分歧, 1=有分歧。
"""
import os, re, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def R(*p): return os.path.join(ROOT, *p)
BIN = R('build', 'jni', 'jni_capture_diff')
RSLIB = R('rust', 'target', 'release', 'libukernel_rust_poc.a')

def check(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond: F.append(msg)
F = []
OUTMAX = 65536

# ---------------- 独立 Python jbuf / 捕获层模型 ----------------
class Buf:
    def __init__(self): self.p = None; self.n = 0; self.cap = 0
    def need(self, extra):
        if self.n + extra + 1 <= self.cap: return
        c = self.cap or 256
        while c < self.n + extra + 1: c *= 2
        if self.p is None: self.p = bytearray(c)
        else: self.p.extend(b'\0' * (c - len(self.p)))
        self.cap = c
    def put(self, s, n=None):
        if s is None: return
        if n is None: n = len(s)
        self.need(n)
        if self.p is None or self.n + n + 1 > self.cap: return
        self.p[self.n:self.n+n] = bytes(s[:n])
        self.n += n
        self.p[self.n] = 0
    def free(self): self.p = None; self.n = 0; self.cap = 0
    def bytes(self): return bytes(self.p[:self.n]) if self.p else b''

class Model:
    """复刻 C 的 g_out + jni_sink_c + jni_capture_begin_c + jb_read_file_c。"""
    def __init__(self): self.out = Buf(); self.rf = Buf()
    def begin(self):
        self.out.free(); self.rf.free()
    def sink(self, data, n=None):
        if n is None: n = len(data)
        if self.out.n >= OUTMAX: return
        if n > OUTMAX - self.out.n: n = OUTMAX - self.out.n
        self.out.put(data, n)
    def read_file(self, content):
        # rewind + fread(t,1,1024) 循环, 每块追加到 rf
        i = 0
        while i < len(content):
            self.rf.put(content[i:i+1024])
            i += 1024
    def result(self, has_rf): return self.rf if has_rf else self.out

def model(case):
    """case: [(op_bytes, arg_bytes)]; 返回 (n, cap, bytes)。"""
    m = Model()
    m.begin()                       # dispatcher 每 case 从零状态开始
    has_rf = False
    for op, arg in case:
        if op == b'begin': m.begin()
        elif op == b'sink': m.sink(arg)
        elif op == b'readfile': m.read_file(arg); has_rf = True
    b = m.result(has_rf)
    return (b.n, b.cap, b.bytes())

# ---------------- 样本 ----------------
def samples():
    out = []
    def add(*pairs): out.append(list(pairs))
    payloads = [
        b'', b'a', b'\0', b'\0\0', b'a\0b', b'"', b'\\', b'\n\r\t',
        bytes(range(0, 32)), bytes(range(0x20, 0x80)), bytes([0x80, 0xff]),
        b'A' * 255, b'B' * 256, b'C' * 511, b'D' * 512, b'E' * 1000,
        b'F' * 1023, b'G' * 1024, b'H' * 1025, b'I' * 4095, b'J' * 4096,
        b'K' * 65535, b'L' * 65536, b'M' * 65537, b'N' * 70000,
        b'O' * 131072,
        b'{"ok":true,"output":"hello\\n"}', b'ukernel: hello from Android-layer interpreter + kernel\n',
    ]
    # 单次 sink: 全长度/内容覆盖 (含正好 64KB 与超限)
    for p in payloads:
        add((b'begin', b''), (b'sink', p))
    # sink 序列: 多次追加跨 64KB 边界、截断后丢弃、begin 重置
    for a, b in [(b'x' * 100, b'y' * 100),
                 (b'x' * 65000, b'y' * 1000),
                 (b'x' * 65535, b'y' * 2),
                 (b'x' * 65536, b'y' * 1),
                 (b'x' * 65536, b'y' * 70000),
                 (b'a', b'b' * 70000),
                 (b'p' * 30000, b'q' * 30000),
                 (b'\0' * 100, b'z' * 65500)]:
        add((b'begin', b''), (b'sink', a), (b'sink', b))
        add((b'begin', b''), (b'sink', a), (b'begin', b''), (b'sink', b))
        add((b'begin', b''), (b'sink', a), (b'sink', b), (b'sink', a), (b'sink', b))
    # readfile: 全长度内容、含 NUL、多次追加、begin 后
    for c in payloads:
        add((b'begin', b''), (b'readfile', c))
    for a, b in [(b'x' * 1024, b'y' * 1024),
                 (b'x' * 1023, b'y'),
                 (b'x' * 65536, b'z' * 100),
                 (b'\0' * 2048, b'q' * 1025),
                 (b'a' * 70000, b'b' * 3)]:
        add((b'begin', b''), (b'readfile', a), (b'readfile', b))
        add((b'begin', b''), (b'readfile', a), (b'begin', b''), (b'readfile', b))
    # sink 与 readfile 混用 (比较对象仍是 rf, 但 sink 改变 out/cap 分配)
    for a, c in [(b'x' * 100, b'y' * 1024), (b'x' * 70000, b'y' * 100000)]:
        add((b'begin', b''), (b'sink', a), (b'readfile', c))
        add((b'begin', b''), (b'readfile', c), (b'sink', a))
    # 固定种子模糊: 混合 op 序列
    import random
    rng = random.Random(0xA640DA22)
    blob = bytes(range(256)) + b'ABCDEFGHIJKLMNOPQRSTUVWXYZ' * 40
    ops = [b'sink', b'readfile', b'begin']
    for _ in range(700):
        seq = [(b'begin', b'')]
        for _ in range(rng.randrange(1, 7)):
            op = rng.choice(ops)
            if op == b'begin': seq.append((op, b''))
            else:
                n = rng.choice([0, 1, 7, 255, 256, 1023, 1024, 1025,
                                4096, 65535, 65536, 65537, 70000, 131072])
                if n <= len(blob) * 2:
                    data = bytes(rng.choice(blob) for _ in range(n))
                else:
                    data = (blob * ((n // len(blob)) + 1))[:n]
                seq.append((op, data))
        add(*seq)
    return out

def write_cases(path, cases):
    with open(path, 'w') as f:
        f.write('# hex(op)|hex(arg)|...\n')
        for case in cases:
            f.write('|'.join(x.hex() for pair in case for x in pair) + '\n')

def hxb(b): return b.hex() if b else '-'
def build_bin():
    cmd = ['gcc','-std=c99','-O2','-Wall','-Wextra','-Wno-misleading-indentation',
           '-Wno-format-truncation','-Wno-unused-function',
           '-D_POSIX_C_SOURCE=200809L','-DUK_WITH_RUST_UKP','-DUK_JNI_DIAG','-Dmain=ukernel_cli_main',
           '-Isrc','-Itools/jni_stubs','-Irust/include',
           'tools/jni_capture_diff_main.c','src/uk_arm64.c','src/uk_arm64_asm.c',
           RSLIB,'-lm','-ldl','-lpthread','-o','build/jni/jni_capture_diff']
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    return r.returncode, r.stderr

def run(cmd): return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)

def verify(cases, out):
    bad = []; seen = 0
    for ln in out.split('\n'):
        if not ln.startswith('JC-CASE '): continue
        z = ln.split()
        idx = int(z[1]); cn, ccap, cb, rn, rcap, rb, eq = (
            int(z[2]), int(z[3]), z[4], int(z[5]), int(z[6]), z[7], int(z[8]))
        seen += 1
        if idx >= len(cases): bad.append('JC-CASE 索引越界'); continue
        mn, mcap, mb = model(cases[idx])
        exp = hxb(mb)
        if (cn, ccap, cb) != (mn, mcap, exp):
            bad.append('JC-CASE %d: C 裁判与 Python 模型不符 want=(%d,%d,%s) got=(%d,%d,%s)' %
                       (idx, mn, mcap, exp[:40], cn, ccap, cb[:40]))
        if (rn, rcap, rb) != (mn, mcap, exp):
            bad.append('JC-CASE %d: Rust 与 Python 模型不符 want=(%d,%d,%s) got=(%d,%d,%s)' %
                       (idx, mn, mcap, exp[:40], rn, rcap, rb[:40]))
        if eq != 1: bad.append('JC-CASE %d: C/Rust 等价判定为 0' % idx)
    m = re.search(r'^JC-DIFF cases=(\d+) mismatches=(\d+)', out, re.M)
    if not m: bad.append('缺 JC-DIFF 汇总行')
    else:
        n, mism = int(m.group(1)), int(m.group(2))
        if n != len(cases) or n != seen: bad.append('JC-DIFF cases 数不符')
        if mism: bad.append('JC-DIFF mismatches=%d' % mism)
    return bad

print('阶段 3 第二步: JNI 输出捕获层三方对拍 C / Rust / Python')
check(os.path.isfile(RSLIB), 'Rust staticlib 已构建 (cargo build --release)')
if F: sys.exit(1)
if not os.path.isfile(BIN):
    rc, err = build_bin()
    check(rc == 0, '诊断二进制按需编译 (gcc + Rust staticlib): %s' % err[-200:])
    if F: sys.exit(1)
check(os.access(BIN, os.X_OK), 'build/jni/jni_capture_diff 可执行')

cases = samples()
with tempfile.TemporaryDirectory() as td:
    cf = os.path.join(td, 'cases.txt'); write_cases(cf, cases)
    r = run([BIN, cf])
    bad = verify(cases, r.stdout)
    check(r.returncode == 0 and not bad,
          '宿主: %d 个 JC-CASE 由独立 Python jbuf/64KB 截断/fread 追加模型逐行复算一致' % len(cases))
    if bad: print('   前 5 处:', bad[:5])
    stat = {}
    for case in cases:
        ops = tuple(p[0] for p in case)
        stat[len(ops)] = stat.get(len(ops), 0) + 1
    print('   序列长度分布:', stat)
    # 防恒真短路: 截断常量改变后模型必须给出不同结果
    probe = [(b'begin', b''), (b'sink', b'Z' * 70000)]
    big = model(probe)
    save = OUTMAX
    globals()['OUTMAX'] = 100
    small = model(probe)
    globals()['OUTMAX'] = save
    check(big[0] == OUTMAX and small[0] == 100 and big != small,
          'Python 裁判对 64KB 截断常量有辨别力 (防恒真短路)')
    # 业务链路静态契约
    c = run(['python3', R('tools','jni_contract_check.py')])
    fails = [l for l in c.stdout.split('\n') if l.startswith('FAIL')]
    check(c.returncode == 0 and not fails,
          'jni_contract_check 全通过 (5 个 native 方法/JSON 字段/ABI 契约), %d 项 FAIL' % len(fails))
    h = run(['python3', R('tools','rust_poc_header.py'), '--check'])
    m = re.search(r'的 (\d+) 个 C ABI 导出一致', h.stdout)
    check(h.returncode == 0 and m is not None and int(m.group(1)) >= 66,
          'cbindgen 头与 lib.rs 的 C ABI 导出一致 (当前 %s 个, 含 6 个捕获层入口)' %
          (m.group(1) if m else '?'))
    # 宿主混合 harness 5 个 native 方法
    JH = R('build','jni','jni_harness')
    if os.path.isfile(JH) and os.access(JH, os.X_OK):
        probes = [(['profiles'], '"count":12'),
                  (['assemble','examples/arm64_alu.s'], '"size":360'),
                  (['run','examples/arm64_alu.s','37'], '"regs":{"x"'),
                  (['ukl','examples/hello.ukl','37'], 'hello from Android-layer interpreter'),
                  (['bytes','tests/arm64_elf_exec.elf','0','elf','37'], 'PT_DYNAMIC')]
        ok = 0
        for args, needle in probes:
            p = run([JH] + args)
            if p.returncode == 0 and needle in p.stdout: ok += 1
        check(ok == 5, '宿主混合 JNI harness: 5 个 native 方法 JSON 字段全通过 (%d/5)' % ok)

print('---- 累计 %d 个 JNI 输出捕获层样本, %d 处分歧 ----' % (len(cases), len(F)))
sys.exit(1 if F else 0)
