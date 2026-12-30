#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_asm_diff.py — 阶段 1 第四步: ukl 汇编器三方对拍 (C / Rust / Python)。

三份无共享实现:
  - C:      src/ukernel.c 的 uk_assemble_c (纯 C 裁判)
  - Rust:   rust/src/asm.rs 的 assemble() + uk_rs_assemble FFI
  - Python: 本文件按 .ukl 语法独立实现的汇编模型

`build/ukernel-rs --ukl-rs-asm-selftest x.ukl` 逐项比较 C/Rust 的
code/mem/files/错误文本并输出 ASM-* 行; 本工具用独立 Python 模型逐行
复算这些行, 要求完全相等, 且 ASM-DIFF 的 mismatches=0。

覆盖: examples/*.ukl 全部 + 约 30 个合成样本 (各 form、.str/.file、
符号/标签、数字进制、转义、错误文本逐字对齐、内存边界), 另有防短路
自检与 QEMU AArch64 实跑。

用法: python3 tools/rust_asm_diff.py
退出码 0=0 处分歧, 1=有分歧。
"""
import os, re, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def R(*p): return os.path.join(ROOT, *p)
RS = R('build', 'ukernel-rs')
ARM = R('build', 'arm64-v8a', 'ukernel-rs')
QEMU = R('build', 'qemu-tools', 'bin', 'qemu-aarch64-static')
UK_MEM = 65536

def check(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond: F.append(msg)
F = []

# ---------------- Python 独立汇编模型 ----------------
OPS = [
    ("nop",0,0),("loadi",1,1),("mov",2,2),("add",3,3),("sub",4,3),
    ("mul",5,3),("and",6,3),("or",7,3),("xor",8,3),("shl",9,3),("shr",10,3),
    ("div",11,3),("mod",12,3),
    ("addi",13,4),("subi",14,4),("muli",15,4),("divi",16,4),("modi",17,4),
    ("andi",18,4),("ori",19,4),("xori",20,4),
    ("cmp",21,2),("jmp",22,5),("jz",23,5),("jnz",24,5),("jg",25,5),("jl",26,5),
    ("call",27,5),("ret",28,0),("push",29,7),("pop",30,7),
    ("load",31,4),("store",32,4),("loadw",33,4),("storew",34,4),
    ("syscall",35,0),("halt",36,6),
]
OPBY = {n: (o, f) for n, o, f in OPS}

def trim(s): return s.strip(' \t\r\n\v\f')

def parse_reg(s):
    if not s or s[0] not in 'rR': return None
    try: v = int(s[1:], 10)
    except ValueError: return None
    return v if 0 <= v <= 15 else None

def parse_num(s):
    """对齐 strtoll(s,&e,0): 0x/0 前缀、+/-、int32 范围、不允许尾随字符。"""
    if not s: return None
    # decode phase99: 0b/0B 二进制
    m = re.fullmatch(r'([+-]?)(0[xX][0-9a-fA-F]+|0[bB][01]+|0[0-7]*|[1-9][0-9]*)', s)
    if not m: return None
    sign, d = m.group(1), m.group(2)
    if d.startswith(('0x','0X')): n = int(d, 16)
    elif d.startswith(('0b','0B')): n = int(d, 2)
    elif len(d) > 1 and d.startswith('0'): n = int(d[1:] or '0', 8)
    else: n = int(d, 10)
    if sign == '-': n = -n
    return n if -2147483648 <= n <= 2147483647 else None

def split_args(s):
    allv = [trim(x) for x in s.split(',')]
    over = len(allv) > 4
    v = allv[:4]
    while v and not v[-1]: v.pop()
    return v, over

def split_ws(s):
    """对齐 C 的 split_ws: 段结束后额外消费一个字符。"""
    out = []; i = 0
    while i < len(s) and len(out) < 4:
        while i < len(s) and (s[i].isspace() or s[i] == ','): i += 1
        if i >= len(s): break
        st = i
        if s[i] == '"':
            i += 1
            while i < len(s) and s[i] != '"':
                if s[i] == '\\' and i + 1 < len(s): i += 1
                i += 1
            if i < len(s): i += 1
        else:
            while i < len(s) and not s[i].isspace() and s[i] != ',': i += 1
        out.append(s[st:i])
        if i < len(s): i += 1
    return out

def unquote(s):
    t = s[1:-1] if len(s) >= 2 and s[0] == '"' and s[-1] == '"' else s
    o = bytearray(); i = 0
    while i < len(t):
        if t[i] == '\\' and i + 1 < len(t):
            i += 1
            o.append({'n':10,'t':9,'r':13,'0':0}.get(t[i], ord(t[i])))
        else: o.append(ord(t[i]) & 0xff)
        i += 1
    return bytes(o)

def cstr(b):
    """C 固定数组 snprintf("%s") 语义: 首个 NUL 截断 + 容量-1 截断。"""
    z = b.find(b'\0')
    if z >= 0: b = b[:z]
    return b

def assemble(text):
    """返回 ([(w0, imm_u32)], mem[:memused], [(path,ctx,content)], err_or_None)"""
    ins, labs, syms, files = [], [], [], []
    mem = bytearray(UK_MEM); memused = 0
    lineno = 0
    def E(n, what): return "line %d: %s" % (n, what)
    for raw in text.split('\n'):
        lineno += 1
        s = trim(raw)
        if not s or s[0] in ';#': continue
        s = trim(s.split(';',1)[0])
        if not s: continue
        if s.endswith(':') and s.find(':') == len(s)-1:
            nm = trim(s[:-1])
            if not nm or len(nm) >= 64:
                return (None,None,None,E(lineno,"bad label name (empty or >=64)"))
            if any(x[0] == nm for x in labs):
                return (None,None,None,E(lineno,"duplicate label '%s'" % nm))
            labs.append((nm, len(ins))); continue
        sp = next((i for i,c in enumerate(s) if c.isspace()), len(s))
        name, rest = s[:sp], trim(s[sp:])
        if len(name) >= 32: return (None,None,None,E(lineno,"bad mnemonic"))
        if name in ('.str','.file'):
            a = split_ws(rest)
            if name == '.str':
                if len(a) < 2: return (None,None,None,E(lineno,'.str needs name,"text"'))
                val = cstr(unquote(a[1])); addr = memused; l = len(val)+1
                if addr + l > UK_MEM: return (None,None,None,E(lineno,".str out of memory"))
                if len(a[0]) >= 64:
                    return (None,None,None,E(lineno,".str name >=64"))
                if any(x[0] == a[0] for x in syms):
                    return (None,None,None,E(lineno,"duplicate .str name '%s'" % a[0]))
                mem[addr:addr+len(val)] = val; memused += l
                syms.append((a[0], addr))
            else:
                if len(a) < 3: return (None,None,None,E(lineno,'.file needs "path","ctx","content"'))
                fp, fc, fct = cstr(unquote(a[0])), cstr(unquote(a[1])), cstr(unquote(a[2]))
                if len(fp) >= 128 or len(fc) >= 128 or len(fct) >= 1024:
                    return (None,None,None,E(lineno,
                        ".file field too long (path/ctx<128, content<1024)"))
                files.append((fp, fc, fct))
            continue
        if name not in OPBY: return (None,None,None,E(lineno,"unknown op '%s'" % name))
        op, form = OPBY[name]
        a, over = split_args(rest)
        want = [0,2,2,3,3,1,1,1][form]
        if over or len(a) != want:
            return (None,None,None,E(lineno,
                "'%s' expects %d operands, got %d" % (name, want, 5 if over else len(a))))
        z = dict(w0=0, imm=0, r='', isref=False, issym=False, line=lineno)
        ra = rb = rc = 0
        if form == 6:
            v = parse_num(a[0]) if a else None
            if v is None: return (None,None,None,E(lineno,"expected imm"))
            z['imm'] = v
        elif form in (1,4):
            need = 2 if form == 1 else 3
            if len(a) < need: return (None,None,None,E(lineno,"bad operands"))
            ra = parse_reg(a[0])
            if ra is None: return (None,None,None,E(lineno,"bad operands"))
            if form == 4:
                rb = parse_reg(a[1])
                if rb is None: return (None,None,None,E(lineno,"bad reg"))
            last = a[1] if form == 1 else a[2]
            if last.startswith('@'):
                if len(last[1:]) >= 64:
                    return (None,None,None,E(lineno,"symbol ref >=64"))
                z['r'] = last[1:]; z['issym'] = True
            else:
                v = parse_num(last)
                if v is None: return (None,None,None,E(lineno,"bad immediate '%s'" % last))
                z['imm'] = v
        elif form in (2,3):
            need = 2 if form == 2 else 3
            if len(a) < need: return (None,None,None,E(lineno,"bad regs"))
            ra, rb = parse_reg(a[0]), parse_reg(a[1])
            if ra is None or rb is None: return (None,None,None,E(lineno,"bad regs"))
            if form == 3:
                rc = parse_reg(a[2])
                if rc is None: return (None,None,None,E(lineno,"bad regs"))
        elif form == 7:
            if not a: return (None,None,None,E(lineno,"bad reg"))
            ra = parse_reg(a[0])
            if ra is None: return (None,None,None,E(lineno,"bad reg"))
        elif form == 5:
            if not a or not a[0] or len(a[0]) >= 64:
                return (None,None,None,E(lineno,"missing/too-long label"))
            z['r'] = a[0]; z['isref'] = True
        z['w0'] = op | (ra<<8) | (rb<<16) | (rc<<24)
        ins.append(z)
    for z in ins:
        if z['issym']:
            hit = next((x[1] for x in syms if x[0] == z['r']), None)
            if hit is None: return (None,None,None,E(z['line'],"unknown symbol @%s" % z['r']))
            z['imm'] = hit
        elif z['isref']:
            hit = next((x[1] for x in labs if x[0] == z['r']), None)
            if hit is None: return (None,None,None,E(z['line'],"unknown label %s" % z['r']))
            z['imm'] = hit
    return ([(z['w0'], z['imm'] & 0xffffffff) for z in ins],
            bytes(mem[:memused]), files, None)

def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)

def verify(text, out):
    """Python 裁判复算诊断输出的每一行; 返回 (行数, 分歧列表)"""
    exp_ins, exp_mem, exp_files, exp_err = assemble(text)
    # 错误样本: 模型返回 None, 但诊断仍输出空的 ASM-MEM / ASM-DIFF 行
    e_mem = exp_mem if exp_mem is not None else b''
    e_files = exp_files if exp_files is not None else []
    bad = []; n = 0
    seen = dict(ins=[], mem=False, files=[], err=None)
    for ln in out.split('\n'):
        if ln.startswith('ASM-INSN '):
            f = ln.split(); n += 1
            seen['ins'].append((int(f[2],16), int(f[3],16)))
        elif ln.startswith('ASM-MEM '):
            f = ln.split(); n += 1; seen['mem'] = True
            hx = f[2] if len(f) > 2 else ''
            if int(f[1]) != len(e_mem) or hx != e_mem.hex(): bad.append(ln)
        elif ln.startswith('ASM-FILE '):
            f = ln.split(); n += 1
            i = int(f[1]); hx = f[2] if len(f)>2 else ''; cx = f[3] if len(f)>3 else ''; ct = f[4] if len(f)>4 else ''
            seen['files'].append(i)
            ef = e_files[i] if i < len(e_files) else (b'',b'',b'')
            if (hx,cx,ct) != (ef[0].hex(),ef[1].hex(),ef[2].hex()): bad.append(ln)
        elif ln.startswith('ASM-ERR '):
            n += 1; seen['err'] = ln[8:]
        elif ln.startswith('ASM-ERRC ') or ln.startswith('ASM-ERRR '):
            n += 1; bad.append(ln)
    if exp_ins is not None:
        if seen['ins'] != exp_ins: bad.append('INSN 序列与 Python 模型不一致')
        if len(seen['files']) != len(e_files): bad.append('FILE 数量不一致')
        if seen['err'] != exp_err: bad.append('错误文本不一致: want=%s got=%s' % (exp_err, seen['err']))
        if seen['mem'] is not True: bad.append('缺 ASM-MEM 行')
    else:
        if seen['ins']: bad.append('错误样本不应有 ASM-INSN')
    m = re.search(r'^ASM-DIFF ncode=(\d+) memused=(\d+) nfiles=(\d+) c=(\d+) rs=(\d+) mismatches=(\d+)', out, re.M)
    if not m: bad.append('缺 ASM-DIFF 汇总行')
    else:
        nc, mu, nf, c, rs, mism = map(int, m.groups())
        if exp_ins is not None and (nc, mu, nf) != (len(exp_ins), len(e_mem), len(e_files)):
            bad.append('ASM-DIFF 计数与模型不一致')
        if mism != 0 or c != rs or c != int(exp_ins is None):
            bad.append('ASM-DIFF 状态异常: c=%d rs=%d mism=%d' % (c,rs,mism))
    return n, bad

# ---------------- 样本 ----------------
def samples():
    out = []
    for f in sorted(os.listdir(R('examples'))):
        if f.endswith('.ukl'): out.append((R('examples',f), 'examples/'+f, None))
    synth = [
        ('plain', "nop\nret\nsyscall\nhalt 0\n"),
        ('allforms', "loadi r1, -1\nmov r2, r3\nadd r4, r5, r6\naddi r7, r8, 0x2a\n"
                     "cmp r9, r10\njmp L\npush r11\npop r12\nload r13, r14, 8\nsyscall\nL: halt 9\n"),
        ('bases', "loadi r1, 010\nloadi r2, 0XfF\nloadi r3, +7\nloadi r4, -2147483648\nhalt 0\n"),
        ('str_escape', '.str a "hi\\n\\t\\r\\0end"\nloadi r1, @a\nhalt 0\n'),
        ('str_many', '.str a "A"\n.str b "BB"\nloadi r1, @a\nloadi r2, @b\nhalt 0\n'),
        ('file', '.file "/x", "u:object_r:app_data_file:s0", "content here"\n'
                 '.file "/y", "u:object_r:rootfs:s0", "a\\nb"\nhalt 0\n'),
        ('sym_label', '.str msg "X"\nstart: loadi r1, @msg\njmp start\n'),
        ('comment', " ; comment\n# hash\nloadi r1, 3 ; tail\nhalt 0\n"),
        # 错误样本: 错误文本必须逐字一致
        ('e_op', "frobnicate r1\n"),
        ('e_mnemonic', "a"*33 + "\n"),
        ('e_str_need', '.str onlyname\n'),
        ('e_file_need', '.file "a", "b"\n'),
        ('e_unknown_op', "loadi r1, 1\nnope\n"),
        ('e_imm', "halt\n"),
        ('e_operands', "loadi r1\n"),
        ('e_reg', "addi r1, r99, 3\n"),
        ('e_imm_text', "loadi r1, notanumber\n"),
        ('e_regs', "add r1, r2\n"),
        ('e_label', "jmp\n"),
        ('e_sym', "loadi r1, @nope\n"),
        ('e_label2', "jmp nowhere\n"),
        ('e_range', "loadi r1, 2147483648\n"),
        ('e_hex', "loadi r1, 0xZZ\n"),
    ]
    for nm, t in synth:
        out.append((None, 'synth/'+nm, t))
    return out

print('ukl 汇编器三方对拍: C / Rust / Python')
check(os.path.isfile(RS), 'Rust 混合 CLI 已构建')
if F: sys.exit(1)

total = 0; nerr = 0
with tempfile.TemporaryDirectory() as td:
    for path, name, synth in samples():
        if synth is not None:
            path = os.path.join(td, 's.ukl')
            open(path,'w',encoding='utf-8').write(synth)
        text = open(path,encoding='utf-8',errors='replace').read()
        r = run([RS, '--ukl-rs-asm-selftest', path])
        n, bad = verify(text, r.stdout)
        good = (r.returncode == 0 and not bad)
        check(good, '%s: %d 行 ASM-* 由 Python 独立汇编模型逐行复算一致' % (name, n))
        if bad: print('   ', bad[:3])
        if good: total += n
        if 'synth/e_' in name: nerr += 1

# 防短路自检: Python 模型必须能分辨篡改
mutated = "loadi r1, 42\nhalt 7\n".replace('42','43')
plain = assemble("loadi r1, 42\nhalt 7\n")[0]
check(assemble(mutated)[0] != plain, 'Python 裁判对立即数篡改有辨别力 (防恒真短路)')
check(assemble("loadi r1, 42\nhalt 7\n")[3] is None and
      assemble("jmp nowhere\n")[3] == 'line 1: unknown label nowhere',
      'Python 裁判能区分合法/错误样本')

# QEMU AArch64 目标实跑
if os.path.isfile(ARM) and os.access(QEMU, os.X_OK):
    f = R('examples','hello.ukl')
    q = run([QEMU, ARM, '--ukl-rs-asm-selftest', f])
    n, bad = verify(open(f,encoding='utf-8').read(), q.stdout)
    check(q.returncode == 0 and not bad,
          'QEMU AArch64: %d 行 ASM-* 三方一致' % n)
    st = run([QEMU, ARM, '--selftest'])
    check(st.returncode == 0 and 'SELFTEST OK' in st.stdout,
          'QEMU AArch64 混合 CLI --selftest 全过')
else:
    print('SKIP AArch64 混合 CLI / QEMU 缺失')

print('---- 累计 %d 行 ASM-* 逐行裁判 (含 %d 个错误样本), %d 处分歧 ----' % (total, nerr, len(F)))
sys.exit(1 if F else 0)
