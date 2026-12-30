#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_line_diff.py — 阶段 2 第四步: 行级前端三方对拍 (C/Rust/Python)。

三份无共享实现:
  - C:      src/uk_arm64_asm.c 的 asm_line_c (内部用 *_c 工具, 独立于 Rust)
  - Rust:   rust/src/line.rs + uk_rs_asm_line FFI
  - Python: 本文件独立实现的行解析模型

样本覆盖注释剥离(引号保护)、标签与 4 字节对齐、.align/.space/.equ/
.str/.ascii/.quad/.word/.byte 伪指令、转义、固定缓冲截断、pass/pos 组合
与符号表。cases 文件交给 `build/ukernel-rs --arm64-rs-line-selftest`,
诊断输出 LINE-CASE / LINE-FIELDS / LINE-DIFF; 本工具用 Python 模型逐行
复算 Rust out 的每个字段, 并要求 C 侧等价判定 eq=1。

另验证业务路径不变: 3694 官方锚点、36 个 .s 镜像逐字节一致、QEMU 实跑。

用法: python3 tools/rust_line_diff.py
退出码 0=0 处分歧, 1=有分歧。
"""
import os, re, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def R(*p): return os.path.join(ROOT, *p)
RS = R('build', 'ukernel-rs')
ARM = R('build', 'arm64-v8a', 'ukernel-rs')
QEMU = R('build', 'qemu-tools', 'bin', 'qemu-aarch64-static')
CREF = R('build', 'ukernel-c-ref')
M64 = (1 << 64) - 1

def check(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond: F.append(msg)
F = []

# ---------------- 独立 Python 行解析模型 ----------------
WS = ' \t\n\v\f\r'
def trim(s): return s.strip(WS)
def skipws(s): return s.lstrip(WS)
def is_space(c): return c in WS

def parse_num(s):
    neg = inner = False; i = 0
    if i < len(s) and s[i] in '-+': neg = s[i] == '-'; i += 1
    if i < len(s) and s[i] in '-+': inner = s[i] == '-'; i += 1
    if i + 1 < len(s) and s[i] == '0' and s[i+1] in 'xX': radix = 16; i += 2
    elif i + 1 < len(s) and s[i] == '0' and s[i+1] in 'bB': radix = 2; i += 2  # decode phase99
    elif i < len(s) and s[i] == '0': radix = 8
    else: radix = 10
    ds = i
    while i < len(s):
        c = s[i]
        ok = c in '0123456789abcdefABCDEF' if radix == 16 else \
             c in '01' if radix == 2 else c in '01234567' if radix == 8 else (c.isdigit() and c.isascii())
        if not ok: break
        i += 1
    if i == ds:
        if radix == 8 and s.startswith('0'): return 0
        return None
    if i != len(s): return None
    v = 0
    for c in s[ds:i]:
        v = v * radix + (int(c, 16) if radix == 16 else int(c))
        if v > M64: return None  # ERANGE 拒绝
    if inner: v = (-v) & M64
    return (-v) & M64 if neg else v

def char_lit_len(s, i):
    # decode phase66: 字符字面量 'x'/'\\x' 长度, 非字面量 0
    if i >= len(s) or s[i] != "'": return 0
    if i + 2 < len(s) and s[i+1] and s[i+2] == "'": return 3
    if i + 3 < len(s) and s[i+1] == '\\' and s[i+2] and s[i+3] == "'":
        return 4
    return 0

def parse_expr(s0, syms, pass_):
    s = s0[1:] if s0.startswith('#') else s0
    buf = skipws(s)[:159]
    while buf and is_space(buf[-1]): buf = buf[:-1]
    minus = None if buf.startswith('-') else buf.find('-', 1)
    if minus is not None and minus > 0:
        a = parse_expr(trim(buf[:minus]), syms, pass_)
        b = parse_expr(skipws(buf[minus+1:]), syms, pass_)
        return None if a is None or b is None else (a - b) & M64
    v = parse_num(buf)
    if v is not None: return v
    # decode phase66: 字符字面量 / "." (合成符号注入)
    if len(buf) >= 3 and buf[0] == "'" and buf[-1] == "'":
        inner = buf[1:-1]
        if len(inner) == 1: return ord(inner)
        if len(inner) == 2 and inner[0] == '\\':
            return {'n':10,'r':13,'t':9,'b':8,'f':12}.get(
                inner[1], ord(inner[1]))
        return None
    n = trim(buf)
    if n in syms: return syms[n]
    if pass_ == 1: return 0
    return None

def expr_known(e, syms):
    # decode phase67: 标识符全在符号表才已知 (同 Rust line.rs)
    if not trim(e): return False
    i = 0
    while i < len(e):
        l = char_lit_len(e, i)
        if l: i += l; continue
        c = e[i]
        if c.isdigit() and c.isascii():
            st = i
            while i < len(e) and e[i].isascii() and e[i].isalnum(): i += 1
            if i - st >= 2 and e[i-1] in 'fb' and e[st:i-1].isdigit():
                return False
            continue
        if (c.isalpha() and c.isascii()) or c in '_$' or \
           (c == '.' and i+1 < len(e) and (e[i+1].isalnum() or e[i+1] in '_.$')):
            st = i
            while i < len(e) and ((e[i].isalnum() and e[i].isascii())
                                  or e[i] in '_.$'): i += 1
            if e[st:i] not in syms: return False
            continue
        i += 1
    return True

def py_line(text, pos0, pass_, syms):
    """返回 dict: rc,err,pad,labels,consts,setconst,bytes,has_instr,mn,rest"""
    relax = pass_ == 3   # decode phase73: 布局松弛重演
    if relax: pass_ = 1
    o = dict(rc=0, err='', pad=0, labels=[], consts=[], setconst=[],
             bytes=b'', has_instr=0, mn='', rest='')
    def bad(e): o['rc'] = -1; o['err'] = e; return o
    b = list(text); instr = False; cut = None
    i = 0
    while i < len(b):
        c = b[i]
        if not instr:   # phase66: 字面量内 ;// 不作注释
            l = char_lit_len(text, i)
            if l: i += l; continue
        if c == '"': instr = not instr
        if not instr and (c == ';' or (c == '/' and i+1 < len(b) and b[i+1] == '/')):
            cut = i; break
        i += 1
    s = trim(''.join(b[:cut] if cut is not None else b))
    if not s: return o
    p = s; pos = pos0
    while True:
        inq = False; colon = None
        j = 0
        while j < len(p):
            if not inq:   # phase66: ':' 字面量不作冒号
                l = char_lit_len(p, j)
                if l: j += l; continue
            c = p[j]
            if c == '"': inq = not inq
            elif c == ':' and not inq: colon = j; break
            j += 1
        if colon is None: break
        if colon >= 80: return bad('label too long')
        name = trim(p[:colon])
        if not name or ' ' in name or '\t' in name: break
        # decode phase65: 数字起头标签须纯数字 (1f:/1a: 同 clang 拒)
        if name[0].isdigit() and not name.isdigit():
            return bad("bad label '%s'" % name)
        pad = (4 - pos % 4) % 4
        pos += pad
        if pad > 0: o['pad'] = pad
        if pass_ == 1:
            # decode phase65: 数字本地标签可重用, 不作重复拒绝
            if not name.isdigit() and not relax and name in syms:
                return bad("duplicate label '%s'" % name)
            o['labels'].append((name, pos))
        p = skipws(p[colon+1:])
        if not p: return o
    # decode phase68: 赋值形 name = expr 转写 .equ 形 (同 C/Rust)
    q = 0
    if q < len(p) and ((p[q].isalpha() and p[q].isascii()) or p[q] in '_$'
            or (p[q] == '.' and q+1 < len(p)
                and (p[q+1].isalnum() or p[q+1] in '_$'))):
        while q < len(p) and ((p[q].isalnum() and p[q].isascii())
                              or p[q] in '_.$'): q += 1
        r = skipws(p[q:])
        if r[:1] == '=' and r[1:2] != '=' and q < 80:
            p = '.equ %s, %s' % (p[:q], skipws(r[1:]))
    buf = p[:1023]
    sp = 0
    while sp < len(buf) and not is_space(buf[sp]): sp += 1
    mn = buf[:sp]; rest = skipws(buf[sp+1:]) if sp < len(buf) else ''
    # decode phase73: 尺寸伪指令族 (同 C/Rust 行模型)
    if mn in ('.align', '.space', '.skip', '.zero', '.fill', '.org',
              '.p2align', '.balign'):
        args = []
        if trim(rest):
            st = 0; depth = 0; i = 0
            while True:
                at_end = i >= len(rest)
                if not at_end:
                    l = char_lit_len(rest, i)
                    if l: i += l; continue
                    if rest[i] in '([': depth += 1
                    elif rest[i] in ')]': depth = max(0, depth - 1)
                if at_end or (depth == 0 and rest[i] == ','):
                    args.append(trim(rest[st:i]))
                    if at_end: break
                    st = i + 1
                i += 1
        def ev(e): return parse_expr(e, syms, pass_)
        def s64(v): return v - (1 << 64) if v >= (1 << 63) else v
        if mn in ('.space', '.skip', '.zero'):
            if not 1 <= len(args) <= 2: return bad('bad ' + mn)
            v = ev(args[0])
            if v is None: return bad('bad ' + mn)
            fill = 0
            if len(args) == 2:
                if not expr_known(args[1], syms): return bad('bad ' + mn)
                fill = ev(args[1])
                if fill is None: return bad('bad ' + mn)
            if s64(v) < 0: return bad(mn + ' size is negative')
            if v > 2048: return bad('image too large')
            o['bytes'] = bytes([fill & 0xff]) * v
            return o
        if mn == '.fill':
            if not 1 <= len(args) <= 3: return bad('bad .fill')
            rep = ev(args[0])
            if rep is None: return bad('bad .fill')
            sz = 1; val = 0
            if len(args) >= 2:
                if not expr_known(args[1], syms): return bad('bad .fill')
                sz = ev(args[1])
                if sz is None: return bad('bad .fill')
            if len(args) >= 3:
                if not expr_known(args[2], syms): return bad('bad .fill')
                val = ev(args[2])
                if val is None: return bad('bad .fill')
            if s64(rep) < 0: return o
            if sz == 0: return bad('bad .fill')
            if s64(sz) < 0: return o
            sz = min(sz, 8)
            if rep > 2048 // sz: return bad('image too large')
            o['bytes'] = bytes((val >> (8 * k)) & 0xff
                               for _ in range(rep) for k in range(sz))
            return o
        if mn == '.org':
            if not 1 <= len(args) <= 2: return bad('bad .org')
            v = ev(args[0])
            if v is None: return bad('bad .org')
            fill = 0
            if len(args) == 2:
                if not expr_known(args[1], syms): return bad('bad .org')
                fill = ev(args[1])
                if fill is None: return bad('bad .org')
            if v < pos:
                if pass_ == 1 and not expr_known(args[0], syms): return o
                return bad('.org moves backwards')
            if v - pos > 2048: return bad('image too large')
            o['bytes'] = bytes([fill & 0xff]) * (v - pos)
            return o
        if not 1 <= len(args) <= 3: return bad('bad ' + mn)
        if not expr_known(args[0], syms): return bad('bad ' + mn)
        v = ev(args[0])
        if v is None: return bad('bad ' + mn)
        fill = 0
        if len(args) >= 2:
            if not expr_known(args[1], syms): return bad('bad ' + mn)
            fill = ev(args[1])
            if fill is None: return bad('bad ' + mn)
        has_max = False; mx = 0
        if len(args) >= 3:
            if mn == '.align': return bad('bad .align')
            if not expr_known(args[2], syms): return bad('bad ' + mn)
            mx = ev(args[2])
            if mx is None: return bad('bad ' + mn)
            has_max = True
        if mn == '.p2align':
            if v > 20: return bad('.p2align too large')
            a = 1 << v
        else:
            if v > (1 << 20): return bad(mn + ' too large')
            if mn == '.balign' and v == 0: return o
            if v == 0 or (v & (v - 1)): return bad(mn + ' must be power of 2')
            a = v
        pad = a if (mn == '.align' and pos == 0 and a > 4) \
            else (a - pos % a) % a
        if has_max and pad > mx: return o
        if fill & 0xff == 0: o['pad'] += pad
        else: o['bytes'] = bytes([fill & 0xff]) * pad
        return o
    if mn in ('.equ', '.set'):  # decode phase68: .set 同 .equ
        q = 0
        while q < len(rest) and not is_space(rest[q]) and rest[q] != ',': q += 1
        if q >= 80 or q == 0: return bad('bad .equ')
        name = trim(rest[:q])
        e = skipws(rest[q + (1 if q < len(rest) and rest[q] == ',' else 0):])
        if pass_ == 1:
            # decode phase67: 已知表达式当场求值 + setconst 标 known
            v = parse_expr(e, syms, pass_) if expr_known(e, syms) else None
            if v is not None:
                o['consts'].append((name, v)); o['setconst'].append((name, v))
            else:
                o['consts'].append((name, 0))
        else:
            v = parse_expr(e, syms, pass_)
            if v is None: return bad("bad .equ expression '%s'" % e)
            o['setconst'].append((name, v))
        return o
    DATA = ('.str', '.ascii', '.quad', '.word', '.byte')
    if mn in DATA:
        q = 0
        while q < len(rest) and not is_space(rest[q]): q += 1
        if q >= 80 or q == 0: return bad('%s: need name' % mn)
        name = trim(rest[:q]); e = skipws(rest[q:])
        if pass_ == 1:
            if not relax and name in syms: return bad('duplicate symbol')
            o['labels'].append((name, pos))
        if mn in ('.str', '.ascii'):
            tmp = bytearray(); j = 0
            if not e.startswith('"'): return bad('%s: expected "string"' % mn)
            j = 1
            while j < len(e) and e[j] != '"' and len(tmp)+1 < 1024:
                ch = ord(e[j]); j += 1
                if ch == ord('\\') and j < len(e):
                    c2 = e[j]; j += 1
                    ch = {'n':10,'t':9,'r':13,'0':0}.get(c2, ord(c2))
                tmp.append(ch & 0xff)
            tmp.append(0)
            if pass_ == 1:
                o['consts'].append((name+'_len', len(tmp)-1))
                o['setconst'].append((name+'_len', len(tmp)-1))  # phase67 known
            o['bytes'] = bytes(tmp)
            return o
        for t in e.split(','):
            t = t.strip(WS)
            if not t: continue
            v = parse_expr(t, syms, pass_)
            if v is None: return bad("%s: bad value '%s'" % (mn, t))
            if mn == '.quad': bs = bytes((v >> (8*i)) & 0xff for i in range(8))
            elif mn == '.word': bs = bytes((v >> (8*i)) & 0xff for i in range(4))
            else: bs = bytes([v & 0xff])
            o['bytes'] += bs
        return o
    o['has_instr'] = 1; o['mn'] = mn; o['rest'] = rest
    return o

# ---------------- 样本 ----------------
def samples():
    out = []
    def add(text, pass_=2, pos=0, syms=None): out.append((pass_, pos, text, syms or {}))
    sym = {'foo':0x100, 'K':7, 'msg_len':4}
    lines = [
        '', '   ', '; comment only', '// comment only',
        '.word 1,2,3', '.byte 0xff, 0x10', '.quad 0x1122334455667788',
        '.word foo', '.word K+1', '.word 4-3', '.word missing',
        '.byte "x"', '.align 4', '.align 8', '.align 3', '.align 0',
        '.space 5', '.space 0', '.space foo', '.space bad',
        '.equ K 9', '.equ NEW 0x20', '.equ NEW foo', '.equ NEW missing',
        '.str msg "hello"', '.ascii txt "a\\nb\\tc\\r\\0z"',
        '.str msg "a\\qb"', '.str msg bad', '.str msg ""',
        '.str q "hi" ; tail', '.ascii s "//not comment"',
        'label:', 'L1: .word 1', 'a: b: .word 2',
        'x y: .word 1', ': .word 1', '.Lfoo: .align 8',
        'loop: add x0, x0, #1', '  movz x0, #0x2a // c',
        '.word 1 ; .byte 2', '"quoted; text"',
        'a'*90 + ': .word 1', '.word ' + '9'*200,
        '.str m "' + 'z'*1100 + '"',
        '.equ ' + 'n'*90 + ' 1',
    ]
    for p in (1,2):
        for t in lines:
            for pos in (0, 1, 5, 0x40):
                add(t, pass_=p, pos=pos, syms=sym)
    # decode phase65: 数字本地标签定义 (可重用, syms 已含 '1')
    for p in (1, 2):
        add('1: nop', pass_=p, pos=0, syms={'1': 0x40})
        add('1: 1: nop', pass_=p, pos=0, syms={'1': 0x40})
        add('01: b 1b', pass_=p, pos=4, syms={'1': 0x40})
        # decode phase66: 字符字面量注释/冒号保护 + .equ 字面量
        add("add x0, x0, #';' // c", pass_=p, pos=0, syms=sym)
        add("movz x0, #':'", pass_=p, pos=0, syms=sym)
        add(".equ NEW 'a'", pass_=p, pos=0, syms=sym)
        # decode phase67: 条件指令行前端透传 (状态在 C 层) + equ 逗号形
        add(".if 1", pass_=p, pos=0, syms=sym)
        add(".else", pass_=p, pos=0, syms=sym)
        add(".endif", pass_=p, pos=0, syms=sym)
        add(".equ NEW, 1", pass_=p, pos=0, syms=sym)
        # decode phase68: .set + 赋值形
        add(".set NEW, 1", pass_=p, pos=0, syms=sym)
        add(".set NEW foo", pass_=p, pos=0, syms=sym)
        add("NEW = 5", pass_=p, pos=0, syms=sym)
        add("NEW=foo", pass_=p, pos=0, syms=sym)
        add("NEW == 5", pass_=p, pos=0, syms=sym)
        # decode phase69: 宏指令行前端透传 (状态在 C 层)
        add(".macro foo a", pass_=p, pos=0, syms=sym)
        add(".endmacro", pass_=p, pos=0, syms=sym)
        add(".exitm", pass_=p, pos=0, syms=sym)
        add(".purgem foo", pass_=p, pos=0, syms=sym)
        # decode phase70: 重复指令行前端透传 (状态在 C 层)
        add(".rept 3", pass_=p, pos=0, syms=sym)
        add(".irp v, 1,2", pass_=p, pos=0, syms=sym)
        add(".irpc c, ab", pass_=p, pos=0, syms=sym)
        add(".endr", pass_=p, pos=0, syms=sym)
        # decode phase71: altmacro 指令行前端透传 (状态在 C 层)
        # decode phase74: vararg <>/% 与显式空实参状态在 C 层
        # decode phase75: .ifdef 定义点判定状态在 C 层
        # decode phase76: .equ 绝对差已定义与 fill 绝对判定在 C 层
        # decode phase77: 符号声明/节伪指令不定义符号在 C 层
        # decode phase78: 当场绝对表达式系数判定在 C 层
        # decode phase79: 数据别名/LEB128 发射在 C 层
        # decode phase80: LEB128 前向表达式布局松弛在 C 层
        # decode phase81: LEB128 自位置振荡有界拒绝在 C 层
        # decode phase82: 字符串转义/多串判定在 C 层
        # decode phase83: 超长行缓冲放宽在 C 层
        # decode phase84: 宏/rept 展开超长行在 C 层
        # decode phase85: 编译器元数据伪指令在 C 层
        # decode phase86: .arch/.cpu/.arch_extension 校验在 C 层
        # decode phase87: 节栈/.ltorg/.symver/.weakref 在 C 层
        # decode phase88: .inst/.pool/.memtag/诊断/.reloc 在 C 层
        # decode phase89: .dword/.int/.octa/.balignw/l/.lcomm/.common/.line/.tlsdesccall 在 C 层
        # decode phase90: .ifc/.ifnc/.ifeqs/.ifnes 字符串条件在 C 层
        # decode phase91: .float/.single/.double/.equiv/.end/.extern 在 C 层
        # decode phase92: .req/.unreq 寄存器别名在 C 层
        # decode phase93: .p2alignw/l + 对齐族 ,,max/.align max 在 C 层
        # decode phase94: .file/.loc 状态机在 C 层
        # decode phase95: 特殊寄存器 .req 别名在 C 层
        # decode phase96: .section 节名/flags/type 与 .octa 128 位在 C 层
        # decode phase97: .section 注册表/已知节/数字 flags 在 C 层
        # decode phase98: .section extra 语义/nobits 内容在 C 层
        # decode phase99: 0b 二进制字面量三方 parse_num 同改
        # decode phase100: .section 注册表动态扩容/全名在 C 层
        # decode phase101: .incbin/.include 文件面在 C 层
        # decode phase102: .ifb/.ifnb/比较条件族在 C 层
        # decode phase103: .dc 数据族在 C 层
        # decode phase104: 数据字符串零值/浮点前导零在 C 层
        # decode phase105: 引号符号名在 C 层
        # decode phase106: 含逗号引号名切分保护在 C 层
        # decode phase107: 数据伪指令范围检查在 C 层
        # decode phase108: 对齐上限 2^28 在 C 层
        # decode phase109: $a 形 .req 定义名在 C 层
        # decode phase110: 条件伪指令大小写/.elseifeq 变体在 C 层
        # decode phase111: 通用伪指令大小写不敏感/目标面敏感在 C 层
        # decode phase112: 指令面大小写不敏感/符号名保留在 C 层
        # decode phase113: fp别名/spsel寄存器形/mov向量与SVE别名在 C 层
        # decode phase114: EL1/EL2 sysreg名与通用s形在 C 层
        # decode phase116: GIC/调试/ID余名 sysreg 在 C 层
        # decode phase117: PMU/SPE/TRBE/RAS/MPAM sysreg 在 C 层
        # decode phase118: AMU/GCS/POR/PIRE/MTE-tag sysreg 在 C 层
        # decode phase119: PAC/ZCR/HFG/MEC/PSTATE sysreg 在 C 层
        # decode phase120: ICC/EL12/DBS/SPSR-mode sysreg 在 C 层
        # decode phase121: A32 ID/cnthps/brbcr/allint/EL12余 sysreg 在 C 层
        # decode phase122: EL12余/cnt-el02/BRBE记录/SPM/AMEV1x sysreg 在 C 层
        # decode phase123: EL12余2/GPC/LOR/PM/SPE-TRBE状态 sysreg 在 C 层
        # decode phase124: TRC/ETE裸名/mair2/scr2/tpidr3/icc-icv sysreg 在 C 层
        # decode phase125: MRRS/MSRR/SYSP 128位对形 在 C 层
        # decode phase126: GSB/BRB/GCS-x/DCPS/ERETAB 命名SYS形 在 C 层
        # decode phase127: GCSPUSHM/GCSPOPM/GCSSS1/GCSSS2 Xt 在 C 层
        # decode phase128: TSTART/TTEST/TCOMMIT/TCANCEL TME形 在 C 层
        # decode phase129: SETF8/SETF16/RMIF FlagM形 在 C 层
        # decode phase130: STG/STZG/ST2G/STZ2G/LDG MTE tag访存形 在 C 层
        # decode phase131: SWPP/LDCLRP/LDSETP LSE128原子对形 在 C 层
        # decode phase132: RCWCLR/RCWSET/RCWSWP THE RCW形 在 C 层
        # decode phase133: CB/CBB/CBH<cond> CMPBR比较分支形 在 C 层
        # decode phase134: GCSSTR/GCSSTTR GCS内存形 在 C 层
        # decode phase135: STGP/LDGM/STGM/STZGM MTE tag余形 在 C 层
        # decode phase136: RCW执行语义 THE RCW形 在 C 层
        # decode phase137: RCWP对形128位执行语义 THE RCW形 在 C 层
        # decode phase138: RCWCAS/RCWCASP THE RCW形 在 C 层
        # decode phase139: SWPP/LDCLRP/LDSETP LSE128执行面 在 C 层
        # decode phase140: LDGM/STGM/STZGM+GCSSTR/GCSSTTR执行面 在 C 层
        # decode phase141: GCSPUSHM/POPM/GCSSS1/2+GCSPR执行面 在 C 层
        # decode phase142: GCSPUSHX/POPCX/POPX异常记录形EL0 UNDEF 在 C 层
        # decode phase143: GSB/BRB特权形EL0 UNDEF+反汇编命名 在 C 层
        # decode phase144: GIC CD/VD/LD+GICR特权形EL0 UNDEF 在 C 层
        # decode phase145: TLBI/PLBI/AT特权形EL0 UNDEF 在 C 层
        # decode phase146: DC特权/未建模形EL0 UNDEF 在 C 层
        # decode phase147: APAS特权形EL0 UNDEF+TRCIT NOP 在 C 层
        # decode phase148: SYS网格全扫表外22命名形三面 在 C 层
        # decode phase149: is/os广播all形36例Rt口径翻llvm 在 C 层
        # decode phase150: 编号.file登记表动态扩容 在 C 层
        # decode phase151: 编号.file登记表哈希化 在 C 层
        # decode phase152: .section注册表哈希索引 在 C 层
        # decode phase153: 符号/数字标签表堆动态扩容+符号哈希索引 在 C 层
        # decode phase154: GOT/.req/.if栈/.ifdef判定表堆动态扩容+GOT哈希索引 在 C 层
        # decode phase155: 宏表指针化堆扩容+名称哈希/节栈堆扩容 在 C 层
        # decode phase156: .req名称哈希/本地标签链哈希+sym_table单遍 在 C 层
        # decode phase115: EL3/EL2 sysreg余名与dfr0/afr0编码修正 在 C 层
        add(".altmacro", pass_=p, pos=0, syms=sym)
        add(".noaltmacro", pass_=p, pos=0, syms=sym)
        # decode phase72: GOT 修饰符指令行前端透传 (状态在 C 层)
        add("adrp x0, :got:foo", pass_=p, pos=0, syms=sym)
        add("ldr x0, [x0, :got_lo12:foo]", pass_=p, pos=0, syms=sym)
        add("movz x0, :prel_g0:foo", pass_=p, pos=0, syms=sym)
        # decode phase73: 尺寸伪指令族行级模型
        for t in (".skip 4, 0x41", ".zero 4", ".fill 2, 2, 0x1234",
                  ".fill 4", ".org 16, 0x41", ".p2align 4, 0x41, 8",
                  ".balign 16", ".space 3, 0x41", ".space -1",
                  ".fill 2, 0, 0x41"):
            add(t, pass_=p, pos=4, syms=sym)
    # 固定种子模糊行 (字符集不含 | 与换行)
    import random
    rng = random.Random(0xA64FEED)
    alpha = ' .;:"\\,#-+xw0123456789abcdefABCDEF_lstrqwordbyequalignspace'
    for p in (1,2):
        for _ in range(120):
            t = ''.join(rng.choice(alpha) for _ in range(rng.randint(1, 60)))
            add(t, pass_=p, pos=rng.choice((0,1,5,0x40)), syms=sym)
    return out

def write_cases(path, cases):
    with open(path,'w') as f:
        f.write('# pass|pos|hex(text)|name:isconst:val,...\n')
        for p,pos,t,sy in cases:
            sym = ','.join('%s:1:0x%x'%(n,v) for n,v in sy.items())
            f.write('%d|0x%x|%s|%s\n' % (p, pos, t.encode().hex(), sym))

def run(cmd): return subprocess.run(cmd, capture_output=True, text=True)

def verify(cases, out):
    bad = []; seen = 0
    field_lines = {}
    # LINE-CASE 先于 LINE-FIELDS 打印, 先单独收集明细
    for ln in out.split('\n'):
        m = re.match(r'^LINE-FIELDS (\d+)(.*)$', ln)
        if m: field_lines[int(m.group(1))] = m.group(2).strip()
    for ln in out.split('\n'):
        m = re.match(r'^LINE-CASE (\d+) (-?\d+) (\S+) (\d+) (\d+) (\d+) (\d+) (\d+) (-?\d+) (\d+) (-?\d+) (\d+) (\d+) (\d+)$', ln)
        if not m: continue
        idx = int(m.group(1)); seen += 1
        if idx >= len(cases): bad.append('LINE-CASE 索引越界'); continue
        p,pos,t,sy = cases[idx]
        exp = py_line(t, pos, p, sy)
        rc = int(m.group(2)); err = m.group(3)
        pad,nl,nc,ns,nb,hi,rl,crc,cerrf,cl,eq = (int(m.group(i)) for i in range(4,15))
        want = (exp['rc'], exp['pad'], len(exp['labels']), len(exp['consts']),
                len(exp['setconst']), len(exp['bytes']), exp['has_instr'])
        got = (rc, pad, nl, nc, ns, nb, hi)
        if got != want: bad.append('LINE-CASE %d: 字段与模型不符 want=%s got=%s' % (idx,want,got))
        try: got_err = '-' if err == '-' else bytes.fromhex(err).decode('utf-8','replace')
        except ValueError: got_err = err
        if got_err != (exp['err'] or '-'):
            bad.append('LINE-CASE %d: err 不符 want=%r got=%r' % (idx,exp['err'],got_err))
        if eq != 1: bad.append('LINE-CASE %d: C/Rust 等价判定 eq=%d (文本=%r)' % (idx,eq,t[:60]))
        # 明细
        fl = field_lines.get(idx)
        if fl is None: bad.append('LINE-FIELDS %d 缺失' % idx)
        else:
            want_items = (['L:%s:0x%x'%(n,a) for n,a in exp['labels']] +
                          ['C:%s:0x%x'%(n,v) for n,v in exp['consts']] +
                          ['S:%s:0x%x'%(n,v) for n,v in exp['setconst']])
            body = fl
            bm = re.search(r' B:([0-9a-f]*)$', body)
            # 实际格式末尾还有 M:/R:/E:, 用分段解析
            parts = body.split()
            got_items = [x for x in parts if x.startswith(('L:','C:','S:'))]
            gb = ''; gm = '-'; gr = '-'; ge = '-'
            for x in parts:
                if x.startswith('B:'): gb = x[2:]
                elif x.startswith('M:'): gm = x[2:]
                elif x.startswith('R:'): gr = x[2:]
                elif x.startswith('E:'): ge = x[2:]
            if got_items != want_items: bad.append('LINE-FIELDS %d: 符号明细不符 want=%s got=%s' % (idx,want_items,got_items))
            if gb != exp['bytes'].hex(): bad.append('LINE-FIELDS %d: 字节明细不符 (文本=%r)' % (idx,t[:50]))
            def hd(x):
                try: return bytes.fromhex(x).decode('utf-8', 'replace')
                except ValueError: return x
            if hd(gm) != (exp['mn'] or '-') or hd(gr) != (exp['rest'] or '-'):
                bad.append('LINE-FIELDS %d: mn/rest 不符 want=%r/%r got=%r/%r' %
                           (idx, exp['mn'], exp['rest'], hd(gm), hd(gr)))
            if hd(ge) != (exp['err'] or '-'):
                bad.append('LINE-FIELDS %d: err 明细不符' % idx)
    m = re.search(r'^LINE-DIFF cases=(\d+) mismatches=(\d+)', out, re.M)
    if not m: bad.append('缺 LINE-DIFF 汇总行')
    else:
        n, mism = int(m.group(1)), int(m.group(2))
        if n != len(cases) or n != seen: bad.append('LINE-DIFF cases 数不符')
        if mism: bad.append('LINE-DIFF mismatches=%d' % mism)
    return bad

print('AArch64 行级前端三方对拍: C / Rust / Python')
check(os.path.isfile(RS), 'Rust 混合 CLI 已构建')
if F: sys.exit(1)

cases = samples()
with tempfile.TemporaryDirectory() as td:
    cf = os.path.join(td,'cases.txt'); write_cases(cf, cases)
    r = run([RS, '--arm64-rs-line-selftest', cf])
    bad = verify(cases, r.stdout)
    check(r.returncode == 0 and not bad,
          '宿主: %d 个 LINE-CASE 由独立 Python 行解析模型逐行复算一致' % len(cases))
    if bad: print('   前 3 处:', bad[:3])

    g = run(['python3', R('tools','a64_golden_check.py'), '--ukernel', RS, '--tmp', td])
    fails = [l for l in g.stdout.split('\n') if l.startswith('FAIL')]
    check(g.returncode == 0 and not fails,
          '混合 CLI 通过 3694 个官方锚点的 a64_golden_check (%d 项 FAIL)' % len(fails))
    exs = sorted(f for f in os.listdir(R('examples')) if f.endswith('.s'))
    if os.path.isfile(CREF):
        diff = 0
        for ex in exs:
            b1 = os.path.join(td,'c.bin'); b2 = os.path.join(td,'rs.bin')
            c1 = run([CREF,'--arm64','--arm64-emit',b1,R('examples',ex)])
            c2 = run([RS,'--arm64','--arm64-emit',b2,R('examples',ex)])
            if c1.returncode != c2.returncode or not os.path.isfile(b1) or not os.path.isfile(b2):
                diff += 1; continue
            if open(b1,'rb').read() != open(b2,'rb').read(): diff += 1
        check(diff == 0, '业务路径: %d 个 .s 示例的 --arm64-emit 镜像与纯 C 逐字节一致' % len(exs))
    nm = run(['nm', RS])
    check('uk_rs_asm_line' in nm.stdout, '混合 CLI 链接了 Rust 行级前端符号 uk_rs_asm_line')
    a = py_line('.str m "hi"',0,1,{}); b = py_line('.str m "hj"',0,1,{})
    check(a != b, 'Python 裁判对字符串篡改有辨别力 (防恒真短路)')

    if os.path.isfile(ARM) and os.access(QEMU, os.X_OK):
        qc = os.path.join(td,'qcases.txt'); write_cases(qc, cases)
        q = run([QEMU, ARM, '--arm64-rs-line-selftest', qc])
        bad2 = verify(cases, q.stdout)
        check(q.returncode == 0 and not bad2,
              'QEMU AArch64: %d 个 LINE-CASE 三方一致' % len(cases))
        if bad2: print('   ', bad2[:3])
        st = run([QEMU, ARM, '--selftest'])
        check(st.returncode == 0 and 'SELFTEST OK' in st.stdout,
              'QEMU AArch64 混合 CLI --selftest 全过')
    else:
        print('SKIP AArch64 混合 CLI / QEMU 缺失')

print('---- 累计 %d 个行级样本, %d 处分歧 ----' % (len(cases), len(F)))
sys.exit(1 if F else 0)
