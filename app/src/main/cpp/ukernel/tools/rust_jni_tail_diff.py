#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_jni_tail_diff.py — 阶段 3 第三步: JNI 尾部字段编排三方对拍。

三份无共享实现:
  - C:      jni_run_tail_fields_c 纯 C 裁判
  - Rust:   uk_rs_jni_run_tail
  - Python: 本文件独立 jbuf 增长 / JSON 转义 / 字段格式化 / 数值语义模型

覆盖 `jni_run_tail` 的固定字段序列 (`output` → 可选 `trace` →
`steps` → `exit` → `err` → `}`): 显式长度字段 (可含内嵌 NUL)、
strlen 语义的 err、`(unsigned)(int)` 的 32 位 exit 截断、
U64_MAX 数值边界、jbuf cap 256 起翻倍、逗号与右括号顺序。
诊断二进制 build/jni/jni_tail_diff 由本工具按需编译, 输出
JT-CASE (C 的 n/cap/字节 与 Rust 的 n/cap/字节 + eq) 与 JT-DIFF
汇总, 由独立 Python 模型逐行复算。

用法: python3 tools/rust_jni_tail_diff.py
退出码 0=0 处分歧, 1=有分歧。
"""
import os, re, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def R(*p): return os.path.join(ROOT, *p)
BIN = R('build', 'jni', 'jni_tail_diff')
RSLIB = R('rust', 'target', 'release', 'libukernel_rust_poc.a')

def check(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond: F.append(msg)
F = []
U64 = (1 << 64) - 1

# ---------------- 独立 Python jbuf / 字段编排模型 ----------------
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
    def bytes(self): return bytes(self.p[:self.n]) if self.p else b''

def fmt(b, s):
    """第二阶段: jb_fmt 测长+堆分配, 不再 512 截断。"""
    b.put(s)

def json_escape(b, s, n):
    # 第二阶段: 严格 UTF-8 校验, 非法字节 -> \ufffd, 4 字节 -> 代理对
    if s is None: return
    data = bytes(s[:n]); i = 0
    while i < len(data):
        c = data[i]
        if c < 0x80:
            if c == 0x22: b.put(b'\\"')
            elif c == 0x5c: b.put(b'\\\\')
            elif c == 0x0a: b.put(b'\\n')
            elif c == 0x0d: b.put(b'\\r')
            elif c == 0x09: b.put(b'\\t')
            elif c < 0x20: b.put(('\\u%04x' % c).encode())
            else: b.put(bytes([c]))
            i += 1; continue
        length = 0; cp = 0; lo, hi = 0x80, 0xbf
        if 0xc2 <= c <= 0xdf: length, cp = 2, c & 0x1f
        elif 0xe0 <= c <= 0xef:
            length, cp = 3, c & 0x0f
            if c == 0xe0: lo = 0xa0
            if c == 0xed: hi = 0x9f
        elif 0xf0 <= c <= 0xf4:
            length, cp = 4, c & 0x07
            if c == 0xf0: lo = 0x90
            if c == 0xf4: hi = 0x8f
        if (not length or i + length > len(data) or
                not lo <= data[i+1] <= hi or
                (length > 2 and data[i+2] & 0xc0 != 0x80) or
                (length > 3 and data[i+3] & 0xc0 != 0x80)):
            b.put(b'\\ufffd'); i += 1; continue
        cp = (cp << 6) | (data[i+1] & 0x3f)
        if length > 2: cp = (cp << 6) | (data[i+2] & 0x3f)
        if length > 3: cp = (cp << 6) | (data[i+3] & 0x3f)
        if length == 4:
            v = cp - 0x10000
            b.put(('\\u%04x\\u%04x' % (0xd800 + (v >> 10), 0xdc00 + (v & 0x3ff))).encode())
        else:
            b.put(data[i:i+length])
        i += length

def field_str(b, key, s, n, comma):
    fmt(b, b'"' + key + b'":"')
    json_escape(b, s, n)
    b.put(b'",' if comma else b'"')

def field_cstr(b, key, s, comma):
    # C 的 strlen 语义: 内嵌 NUL 处截断
    k = s.find(b'\0') if s is not None else 0
    z = (s[:k] if k >= 0 else s) or b''
    field_str(b, key, z, len(z), comma)

def field_num(b, key, v, comma):
    fmt(b, b'"' + key + b'":' + str(v & U64).encode() + (b',' if comma else b''))

def model(case):
    """case = (has_trace, steps, exit, output, trace, err); 返回 (n,cap,bytes)。"""
    has_trace, steps, exitcode, out, tr, err = case
    b = Buf()
    field_str(b, b'output', out, len(out), 1)
    if has_trace: field_str(b, b'trace', tr, len(tr), 1)
    field_num(b, b'steps', steps, 1)
    fmt(b, b'"exit":' + str(exitcode).encode() + b',')   # 第二阶段: exit 有符号
    field_cstr(b, b'err', err, 0)
    b.put(b'}')
    return (b.n, b.cap, b.bytes())

# ---------------- 样本 ----------------
def samples():
    out = []
    texts = [
        b'', b'a', b'\0', b'\0\0', b'a\0b', b'"', b'\\', b'\n\r\t',
        bytes(range(0, 32)), bytes(range(0x20, 0x80)), bytes([0x80, 0xff]),
        b'A' * 255, b'B' * 256, b'C' * 511, b'D' * 512, b'E' * 1000,
        b'F' * 4095, b'G' * 4096, b'H' * 65536,
        b'{"ok":true,"output":"hello\\n"}',
        b'ukernel: hello from Android-layer interpreter + kernel\n',
        b'0x0020  d100c3ff  sub      x31, x31, #0x30\n',
    ]
    steps = [0, 1, 10, 5000000, 4294967295, 4294967296, U64]
    exits = [0, 1, 7, 42, 127, 255, 2147483647, -1, -2, -2147483648]
    errs = [b'', b'null source', b'unknown api 99 (26..37)',
            b'bad "quoted"\nmsg', b'\\', b'x\0y', bytes(range(1, 16)),
            b'x' * 300, b'\xff\xfe', b'arm64: image too large']
    # 系统组合: 每个文本 × 有/无 trace × 典型数值/err
    for t in texts:
        for ht in (0, 1):
            out.append((ht, 10, -1, t, t[:200], b''))
    # 数值边界全交叉
    for st in steps:
        for ex in exits:
            out.append((1, st, ex, b'hello\n', b'0x20 add\n', b''))
    # err 全交叉 (含 strlen 截断)
    for er in errs:
        for ht in (0, 1):
            out.append((ht, 5000000, 0, b'out', b'tr', er))
    # trace 与 output 长度/内容独立组合 (含 jbuf 跨 cap 增长)
    short = texts[:12] + texts[12:]
    for o in short:
        for tr in short[:8]:
            out.append((1, 10, -1, o, tr, b''))
    # 固定种子模糊
    import random
    rng = random.Random(0xA640DA23)
    blob = bytes(range(256)) + b'ABCDEFGHIJKLMNOPQRSTUVWXYZ' * 30
    for _ in range(900):
        def rb(maxn):
            n = rng.choice([0, 1, 2, 7, 31, 255, 256, 511, 512, 1023, 1024,
                            4095, 4096, maxn])
            return bytes(rng.choice(blob) for _ in range(min(n, maxn)))
        out.append((rng.randrange(0, 2),
                    rng.choice(steps + [rng.randrange(0, U64 + 1)]),
                    rng.choice(exits), rb(6000), rb(6000), rb(600)))
    return out

def write_cases(path, cases):
    with open(path, 'w') as f:
        f.write('# tail|<has_trace>|<steps>|<exit>|<output hex>|<trace hex>|<err hex>\n')
        for ht, st, ex, o, tr, er in cases:
            f.write('tail|%d|%d|%d|%s|%s|%s\n' %
                    (ht, st, ex, o.hex(), tr.hex(), er.hex()))

def hxb(b): return b.hex() if b else '-'
def build_bin():
    cmd = ['gcc','-std=c99','-O2','-Wall','-Wextra','-Wno-misleading-indentation',
           '-Wno-format-truncation','-Wno-unused-function',
           '-D_POSIX_C_SOURCE=200809L','-DUK_WITH_RUST_UKP','-DUK_JNI_DIAG','-Dmain=ukernel_cli_main',
           '-Isrc','-Itools/jni_stubs','-Irust/include',
           'tools/jni_tail_diff_main.c','src/uk_arm64.c','src/uk_arm64_asm.c',
           RSLIB,'-lm','-ldl','-lpthread','-o','build/jni/jni_tail_diff']
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    return r.returncode, r.stderr

def run(cmd): return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)

def verify(cases, out):
    bad = []; seen = 0
    for ln in out.split('\n'):
        if not ln.startswith('JT-CASE '): continue
        z = ln.split()
        idx = int(z[1]); cn, ccap, cb, rn, rcap, rb, eq = (
            int(z[2]), int(z[3]), z[4], int(z[5]), int(z[6]), z[7], int(z[8]))
        seen += 1
        if idx >= len(cases): bad.append('JT-CASE 索引越界'); continue
        mn, mcap, mb = model(cases[idx])
        exp = hxb(mb)
        if (cn, ccap, cb) != (mn, mcap, exp):
            bad.append('JT-CASE %d: C 裁判与 Python 模型不符 want=(%d,%d,%s) got=(%d,%d,%s)' %
                       (idx, mn, mcap, exp[:40], cn, ccap, cb[:40]))
        if (rn, rcap, rb) != (mn, mcap, exp):
            bad.append('JT-CASE %d: Rust 与 Python 模型不符 want=(%d,%d,%s) got=(%d,%d,%s)' %
                       (idx, mn, mcap, exp[:40], rn, rcap, rb[:40]))
        if eq != 1: bad.append('JT-CASE %d: C/Rust 等价判定为 0' % idx)
    m = re.search(r'^JT-DIFF cases=(\d+) mismatches=(\d+)', out, re.M)
    if not m: bad.append('缺 JT-DIFF 汇总行')
    else:
        n, mism = int(m.group(1)), int(m.group(2))
        if n != len(cases) or n != seen: bad.append('JT-DIFF cases 数不符')
        if mism: bad.append('JT-DIFF mismatches=%d' % mism)
    return bad

print('阶段 3 第三步: JNI 尾部字段编排三方对拍 C / Rust / Python')
check(os.path.isfile(RSLIB), 'Rust staticlib 已构建 (cargo build --release)')
if F: sys.exit(1)
if not os.path.isfile(BIN):
    rc, err = build_bin()
    check(rc == 0, '诊断二进制按需编译 (gcc + Rust staticlib): %s' % err[-200:])
    if F: sys.exit(1)
check(os.access(BIN, os.X_OK), 'build/jni/jni_tail_diff 可执行')

cases = samples()
with tempfile.TemporaryDirectory() as td:
    cf = os.path.join(td, 'cases.txt'); write_cases(cf, cases)
    r = run([BIN, cf])
    bad = verify(cases, r.stdout)
    check(r.returncode == 0 and not bad,
          '宿主: %d 个 JT-CASE 由独立 Python 字段编排/转义/数值模型逐行复算一致' % len(cases))
    if bad: print('   前 5 处:', bad[:5])
    stat = {'has_trace': sum(c[0] for c in cases),
            'no_trace': len(cases) - sum(c[0] for c in cases)}
    print('   trace 分布:', stat)
    # 防恒真短路: 改变字段顺序的模型必须与 C 裁判分歧
    probe = (1, 7, -1, b'out\n', b'tr\n', b'e')
    normal = model(probe)
    def swapped(c):
        has_trace, st, ex, o, tr, er = c
        b = Buf(); field_num(b, b'steps', st, 1)
        field_str(b, b'output', o, len(o), 1)
        if has_trace: field_str(b, b'trace', tr, len(tr), 1)
        field_num(b, b'exit', ex & 0xffffffff, 1)
        field_cstr(b, b'err', er, 0); b.put(b'}')
        return (b.n, b.cap, b.bytes())
    check(normal != swapped(probe),
          'Python 裁判对字段顺序有辨别力 (防恒真短路)')
    # 业务链路静态契约
    c = run(['python3', R('tools','jni_contract_check.py')])
    fails = [l for l in c.stdout.split('\n') if l.startswith('FAIL')]
    check(c.returncode == 0 and not fails,
          'jni_contract_check 全通过 (5 个 native 方法/JSON 字段/ABI 契约), %d 项 FAIL' % len(fails))
    h = run(['python3', R('tools','rust_poc_header.py'), '--check'])
    check(h.returncode == 0 and '67 个 C ABI 导出一致' in h.stdout,
          'cbindgen 头与 lib.rs 的 67 个 C ABI 导出一致 (新增 uk_rs_jni_run_tail)')
    JH = R('build','jni','jni_harness')
    if os.path.isfile(JH) and os.access(JH, os.X_OK):
        probes = [(['profiles'], '"count":12'),
                  (['assemble','examples/arm64_alu.s'], '"size":360'),
                  (['run','examples/arm64_alu.s','37'], '"output":"'),
                  (['run','examples/arm64_alu.s','37','trace'], '"trace":"0x00000020'),
                  (['ukl','examples/hello.ukl','37'], 'hello from Android-layer interpreter'),
                  (['bytes','tests/arm64_elf_exec.elf','0','elf','37'], 'PT_DYNAMIC')]
        ok = 0
        for args, needle in probes:
            p = run([JH] + args)
            if p.returncode == 0 and needle in p.stdout: ok += 1
        check(ok == 6, '宿主混合 JNI harness: output/trace/steps/exit/err 尾部字段与 5 个 native 方法全通过 (%d/6)' % ok)

print('---- 累计 %d 个 JNI 尾部字段编排样本, %d 处分歧 ----' % (len(cases), len(F)))
sys.exit(1 if F else 0)
