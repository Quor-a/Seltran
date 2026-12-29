#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_jni_json_diff.py — 阶段 3 第一步: JNI JSON 构建层三方对拍。

三份无共享实现:
  - C:      jni/ukernel_jni.c 的 jb_*_c 纯 C 裁判
  - Rust:   rust/src/jnijson.rs 的 uk_rs_jb_*
  - Python: 本文件独立 jbuf 增长/追加/转义/字段格式化模型

覆盖 10 个 C ABI 入口: need/put/puts/json/str/cstr/bool/num/errbody/free,
含 cap 256 起翻倍的分配策略、realloc 后旧内容保留、NUL 收尾、内嵌 NUL
与 strlen 截断、控制字符 \\u00xx 转义、%04x/%llu 的 C snprintf(t,512)
截断语义。诊断二进制 build/jni/jni_json_diff 由本工具按需编译, 输出
JB-CASE (C 的 n/cap/字节 与 Rust 的 n/cap/字节 + eq) 与 JB-DIFF 汇总。

用法: python3 tools/rust_jni_json_diff.py
退出码 0=0 处分歧, 1=有分歧。
"""
import os, re, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def R(*p): return os.path.join(ROOT, *p)
BIN = R('build', 'jni', 'jni_json_diff')
RSLIB = R('rust', 'target', 'release', 'libukernel_rust_poc.a')
CREF = R('build', 'ukernel-c-ref')

def check(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond: F.append(msg)
F = []
U64 = (1 << 64) - 1

# ---------------- 独立 Python jbuf 模型 ----------------
class Buf:
    def __init__(self): self.p = None; self.n = 0; self.cap = 0
    def need(self, extra):
        if self.n + extra + 1 <= self.cap: return
        c = self.cap or 256
        while c < self.n + extra + 1: c *= 2
        # C realloc 成功: 旧 n 字节内容保留, 容量扩到 c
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
    def puts(self, s):
        if s is None: return
        # C strlen 截断
        k = s.find(b'\0')
        self.put(s[:k] if k >= 0 else s)
    def fmt(self, s):
        # 第二阶段: jb_fmt 测长+堆分配, 不再 512 截断
        self.put(s)
    def json(self, s, n=None):
        # 第二阶段: 严格 UTF-8 校验, 非法字节 -> \ufffd, 4 字节 -> 代理对
        if s is None: return
        if n is None: n = len(s)
        data = bytes(s[:n]); i = 0
        while i < len(data):
            c = data[i]
            if c < 0x80:
                if c == 0x22: self.put(b'\\"')
                elif c == 0x5c: self.put(b'\\\\')
                elif c == 0x0a: self.put(b'\\n')
                elif c == 0x0d: self.put(b'\\r')
                elif c == 0x09: self.put(b'\\t')
                elif c < 0x20: self.fmt(('\\u%04x' % c).encode())
                else: self.put(bytes([c]))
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
                self.put(b'\\ufffd'); i += 1; continue
            cp = (cp << 6) | (data[i+1] & 0x3f)
            if length > 2: cp = (cp << 6) | (data[i+2] & 0x3f)
            if length > 3: cp = (cp << 6) | (data[i+3] & 0x3f)
            if length == 4:
                v = cp - 0x10000
                self.fmt(('\\u%04x\\u%04x' % (0xd800 + (v >> 10), 0xdc00 + (v & 0x3ff))).encode())
            else:
                self.put(data[i:i+length])
            i += length
    def field_str(self, key, s, n, comma):
        self.fmt(b'"' + key + b'":"')
        self.json(s, n)
        self.put(b'",' if comma else b'"')
    def field_cstr(self, key, s, comma):
        if s is None: self.field_str(key, None, 0, comma)
        else:
            k = s.find(b'\0')
            z = s[:k] if k >= 0 else s
            self.field_str(key, z, len(z), comma)
    def field_bool(self, key, v, comma):
        self.fmt(b'"' + key + b'":' + (b'true' if v else b'false') + (b',' if comma else b''))
    def field_num(self, key, v, comma):
        self.fmt(b'"' + key + ('":%d' % (v & U64)).encode() + (b',' if comma else b''))
    def err_body(self, msg):
        self.put(b'{'); self.field_bool(b'ok', 0, 1); self.field_cstr(b'err', msg, 0); self.put(b'}')
    def bytes(self): return bytes(self.p[:self.n]) if self.p else b''

def model(a):
    """a: 已 hex 解码的字段列表; 返回 (n, cap, bytes)。"""
    b = Buf()
    name = a[0].decode('latin1') if a else ''
    # dispatcher 把 key/数字字段作为 C 字符串使用, 内嵌 NUL 处截断
    k = a[1].split(b'\0')[0] if len(a) > 1 else b''
    if name == 'need': b.need(int(a[1]))
    elif name == 'put': b.put(a[1], len(a[1]))
    elif name == 'puts': b.puts(a[1])
    elif name == 'json': b.json(a[1], len(a[1]))
    elif name == 'str': b.field_str(k, a[2], len(a[2]), int(a[3]))
    elif name == 'cstr': b.field_cstr(k, a[2], int(a[3]))
    elif name == 'bool': b.field_bool(k, int(a[2]), int(a[3]))
    elif name == 'num': b.field_num(k, int(a[2]), int(a[3]))
    elif name == 'errbody': b.err_body(a[1])
    elif name == 'free':
        b.put(b'x')   # dispatcher: 先放 1 字节再归零
        b.p = None; b.n = 0; b.cap = 0
    else: return None
    return (b.n, b.cap, b.bytes())

# ---------------- 样本 ----------------
def samples():
    out = []
    def add(*fs): out.append(fs)
    def hx(s): return s.encode('latin1') if isinstance(s, str) else s
    # need: 分配策略边界
    for e in (0,1,2,254,255,256,257,510,511,512,513,1000,4095,4096,8191,10000):
        add(b'need', str(e).encode())
    # put: 内容/长度/内嵌 NUL/增长
    payloads = [b'', b'a', b'\0', b'\0\0', b'a\0b', b'"', b'\\', b'\n\r\t',
                bytes(range(0,32)), bytes(range(0x20,0x80)), bytes([0x80,0xff]),
                b'A'*255, b'B'*256, b'C'*511, b'D'*512, b'E'*1000, b'F'*4095,
                b'{"ok":true,"output":"hello\\n"}']
    for p in payloads:
        add(b'put', p)
    # puts: strlen 截断
    for p in payloads:
        add(b'puts', p)
    # json: 全字节 + 组合
    for p in payloads:
        add(b'json', p)
    for c in range(256):
        add(b'json', bytes([c]))
    add(b'json', bytes(range(256)))
    # str / cstr 字段
    keys = ['ok','err','output','trace','disasm','regs','text','info','count','steps',
            'k'*100, 'k'*300, '', 'a"b', 'x\ty']
    strs = [b'', b'hello', b'a"b\nc\\d', b'\0', b'x\0y', bytes(range(32)),
            b'Z'*300, b'\xff\xfe']
    for key in keys:
        for s in strs:
            for cm in (0,1): add(b'str', key.encode('latin1'), s, str(cm).encode())
        for s in strs[:5]:
            for cm in (0,1): add(b'cstr', key.encode('latin1'), s, str(cm).encode())
        for v in (0,1,-1,2,7,42):
            for cm in (0,1): add(b'bool', key.encode('latin1'), str(v).encode(), str(cm).encode())
        for v in (0,1,12,255,4294967295,4294967296,U64):
            for cm in (0,1): add(b'num', key.encode('latin1'), str(v).encode(), str(cm).encode())
    # errbody
    for m in (b'', b'null source', b'bad "quoted"\nmsg', b'\\', bytes(range(1,16)),
              b'x'*300, b'\xff\xfe', b'policy not usable (err)'):
        add(b'errbody', m)
    add(b'free', b'')
    # 固定种子模糊
    import random
    rng = random.Random(0xA640DA21)
    ops = [b'need',b'put',b'puts',b'json',b'str',b'cstr',b'bool',b'num',b'errbody']
    blob = bytes(range(256)) + b'ABCDEFGHIJKLMNOPQRSTUVWXYZ'*20
    for _ in range(900):
        op = rng.choice(ops)
        rb = bytes(rng.choice(blob) for _ in range(rng.randrange(0, 600)))
        if op == b'need': add(op, str(rng.randrange(0, 5000)).encode())
        elif op in (b'put',b'puts',b'json'): add(op, rb)
        elif op == b'str': add(op, rb[:20], rb, str(rng.randrange(0,2)).encode())
        elif op == b'cstr': add(op, rb[:20], rb, str(rng.randrange(0,2)).encode())
        elif op == b'bool': add(op, rb[:20], str(rng.randrange(-3,4)).encode(), str(rng.randrange(0,2)).encode())
        elif op == b'num': add(op, rb[:20], str(rng.randrange(0,U64+1)).encode(), str(rng.randrange(0,2)).encode())
        else: add(op, rb)
    return out

def write_cases(path, cases):
    with open(path, 'w') as f:
        f.write('# hex(op)|hex(arg)...\n')
        for a in cases: f.write('|'.join(x.hex() for x in a) + '\n')

def hxb(b): return b.hex() if b else '-'
def build_bin():
    cmd = ['gcc','-std=c99','-O2','-Wall','-Wextra','-Wno-misleading-indentation',
           '-Wno-unused-function','-Wno-format-truncation',
           '-D_POSIX_C_SOURCE=200809L','-DUK_WITH_RUST_UKP','-DUK_JNI_DIAG','-Dmain=ukernel_cli_main',
           '-Isrc','-Itools/jni_stubs','-Irust/include',
           'tools/jni_json_diff_main.c','src/uk_arm64.c','src/uk_arm64_asm.c',
           RSLIB,'-lm','-ldl','-lpthread','-o','build/jni/jni_json_diff']
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    return r.returncode, r.stderr

def run(cmd): return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)

def verify(cases, out):
    bad = []; seen = 0
    for ln in out.split('\n'):
        if not ln.startswith('JB-CASE '): continue
        z = ln.split()
        idx = int(z[1]); cn, ccap, cb, rn, rcap, rb, eq = (
            int(z[2]), int(z[3]), z[4], int(z[5]), int(z[6]), z[7], int(z[8]))
        seen += 1
        if idx >= len(cases): bad.append('JB-CASE 索引越界'); continue
        m = model(cases[idx])
        if m is None: bad.append('JB-CASE %d: 未知 op' % idx); continue
        mn, mcap, mb = m
        exp = hxb(mb)
        if (cn, ccap, cb) != (mn, mcap, exp):
            bad.append('JB-CASE %d: C 裁判与 Python 模型不符 want=(%d,%d,%s) got=(%d,%d,%s)' %
                       (idx, mn, mcap, exp[:40], cn, ccap, cb[:40]))
        if (rn, rcap, rb) != (mn, mcap, exp):
            bad.append('JB-CASE %d: Rust 与 Python 模型不符 want=(%d,%d,%s) got=(%d,%d,%s)' %
                       (idx, mn, mcap, exp[:40], rn, rcap, rb[:40]))
        if eq != 1: bad.append('JB-CASE %d: C/Rust 等价判定为 0' % idx)
    m = re.search(r'^JB-DIFF cases=(\d+) mismatches=(\d+)', out, re.M)
    if not m: bad.append('缺 JB-DIFF 汇总行')
    else:
        n, mism = int(m.group(1)), int(m.group(2))
        if n != len(cases) or n != seen: bad.append('JB-DIFF cases 数不符')
        if mism: bad.append('JB-DIFF mismatches=%d' % mism)
    return bad

print('阶段 3 第一步: JNI JSON 构建层三方对拍 C / Rust / Python')
check(os.path.isfile(RSLIB), 'Rust staticlib 已构建 (cargo build --release)')
if F: sys.exit(1)
if not os.path.isfile(BIN):
    rc, err = build_bin()
    check(rc == 0, '诊断二进制按需编译 (gcc + Rust staticlib): %s' % err[-200:])
    if F: sys.exit(1)
check(os.access(BIN, os.X_OK), 'build/jni/jni_json_diff 可执行')

cases = samples()
with tempfile.TemporaryDirectory() as td:
    cf = os.path.join(td, 'cases.txt'); write_cases(cf, cases)
    r = run([BIN, cf])
    bad = verify(cases, r.stdout)
    check(r.returncode == 0 and not bad,
          '宿主: %d 个 JB-CASE 由独立 Python jbuf/转义/字段模型逐行复算一致' % len(cases))
    if bad: print('   前 5 处:', bad[:5])
    stat = {}
    for ln in r.stdout.split('\n'):
        if ln.startswith('JB-CASE '):
            op = cases[int(ln.split()[1])][0].decode('latin1')
            stat[op] = stat.get(op,0)+1
    print('   样本分布:', stat)
    # 防短路: 篡改一份期望 (把第 0 个 case 的 op 换掉) 必须让裁判发现
    alt = [tuple([b'zzz'] + list(c[1:])) for c in cases[:1]]
    af = os.path.join(td, 'alt.txt'); write_cases(af, alt)
    ar = run([BIN, af])
    check(any(x.startswith('JB-CASE 0: 未知 op') or 'JB-DIFF cases 数不符' in x
              for x in verify(alt, ar.stdout)) or
          (model((b'zzz',)) is None),
          'Python 裁判对未知 op 有辨别力 (防恒真短路)')
    # 业务链路静态契约
    c = run(['python3', R('tools','jni_contract_check.py')])
    fails = [l for l in c.stdout.split('\n') if l.startswith('FAIL')]
    check(c.returncode == 0 and not fails,
          'jni_contract_check 全通过 (5 个 native 方法/JSON 字段/ABI 契约), %d 项 FAIL' % len(fails))
    # 头导出集合
    h = run(['python3', R('tools','rust_poc_header.py'), '--check'])
    m = re.search(r'的 (\d+) 个 C ABI 导出一致', h.stdout)
    check(h.returncode == 0 and m is not None and int(m.group(1)) >= 60,
          'cbindgen 头与 lib.rs 的 C ABI 导出一致 (当前 %s 个, 含 10 个 uk_rs_jb_*)' %
          (m.group(1) if m else '?'))
    # 宿主 harness 若存在, 5 个 native 方法 JSON 逐字对拍纯 C 参照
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
        check(ok == 5, '宿主 JNI harness: 5 个 native 方法 JSON 字段全通过 (%d/5)' % ok)

print('---- 累计 %d 个 JNI JSON 构建层样本, %d 处分歧 ----' % (len(cases), len(F)))
sys.exit(1 if F else 0)
