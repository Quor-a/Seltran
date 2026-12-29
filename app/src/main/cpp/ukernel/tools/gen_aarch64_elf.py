#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gen_aarch64_elf.py — 构造教学用 AArch64 ELF64 小端文件 (含动态段与重定位)。
用法:
  python3 tools/gen_aarch64_elf.py --payload <raw-bin> --out <elf> --type exec|pie
  [--bias N] [--bad CLASS|DATA|MACHINE|TYPE|PHSEG|VADDR|FILESZ|RELOC|SYMENT|RELASZ]
  [--undef-sym] [--emit-expect <txt>]
布局 (pie): 文件偏移 == p_vaddr, 段 1 R+X 0..0x1000, 段 2 R+W 0x1000..0x1600,
节头表置于 0x2000 (不映射)。ELF64 结构按 SysV gABI / Arm ELF64 的字段布局,
可用 readelf -h -l -S -d -r -s 完整核验。生成物用于 tests/run_tests.sh 的 ELF 加载器夹具。
"""
import argparse, struct, os, sys

# ---- ELF64 常量 (SysV gABI / ELF for the Arm 64-bit Architecture) ----
EI_NIDENT = 16
ET_EXEC, ET_DYN = 2, 3
EM_AARCH64 = 183
EV_CURRENT = 1
PT_LOAD, PT_DYNAMIC = 1, 2
PF_X, PF_W, PF_R = 1, 2, 4
SHT_NULL, SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_RELA, SHT_DYNAMIC, SHT_DYNSYM = 0, 1, 2, 3, 4, 6, 11
SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 1, 2, 4
SHN_UNDEF, SHN_ABS = 0, 0xfff1
DT_NULL, DT_NEEDED, DT_PLTRELSZ, DT_STRTAB, DT_SYMTAB, DT_RELA = 0, 1, 2, 5, 6, 7
DT_RELASZ, DT_RELAENT, DT_STRSZ, DT_SYMENT, DT_PLTREL, DT_JMPREL = 8, 9, 10, 11, 20, 23
# AArch64 ELF 重定位类型 (AAELF64 §4.6)
R_AARCH64_NONE, R_AARCH64_ABS64, R_AARCH64_COPY = 0, 257, 1024
R_AARCH64_GLOB_DAT, R_AARCH64_JUMP_SLOT, R_AARCH64_RELATIVE = 1025, 1026, 1027

def Ehdr(entry, phoff, shoff, phnum, shnum, shstrndx, etype=ET_EXEC,
         machine=EM_AARCH64, cls=2, data=1):
    ident = bytearray(EI_NIDENT)
    ident[0:4] = b'\x7fELF'; ident[4] = cls; ident[5] = data; ident[6] = EV_CURRENT
    ident[7] = 0  # ELFOSABI_SYSV
    return bytes(ident) + struct.pack('<HHIQQQIHHHHHH',
        etype, machine, EV_CURRENT, entry, phoff, shoff, 0,
        64, 56, phnum, 64, shnum, shstrndx)

def Phdr(ptype, flags, off, va, pa, filesz, memsz, align):
    return struct.pack('<IIQQQQQQ', ptype, flags, off, va, pa, filesz, memsz, align)

def Shdr(name, typ, flags, addr, off, size, link, info, align, entsize):
    return struct.pack('<IIQQQQIIQQ', name, typ, flags, addr, off, size, link, info, align, entsize)

def Dyn(tag, val):
    return struct.pack('<qQ', tag, val)

def Sym(name, info, other, shndx, value, size):
    return struct.pack('<IBBHQQ', name, info, other, shndx, value, size)

def Rela(off, info, addend):
    return struct.pack('<QQq', off, info, addend)

def strtab(names):
    buf = bytearray(b'\0'); offs = {}
    for s in names:
        offs[s] = len(buf); buf += s.encode() + b'\0'
    return bytes(buf), offs

class Builder:
    def __init__(self, size=0x4000):
        self.b = bytearray(size)
    def put(self, off, data, what='data'):
        if off < 0 or off + len(data) > len(self.b):
            raise ValueError('%s out of range at 0x%x + %d' % (what, off, len(data)))
        self.b[off:off+len(data)] = data
    def bytes(self): return bytes(self.b)

def build(args, payload):
    etype = ET_DYN if args.type == 'pie' else ET_EXEC
    has_dyn = (args.type == 'pie')
    B = Builder(0x4000)
    # --- 节名字符串表 (节头用) ---
    shnames = (['.text', '.dynamic', '.dynsym', '.dynstr', '.rela.dyn',
                '.rela.plt', '.got', '.data', '.shstrtab'] if has_dyn
               else ['.text', '.data', '.shstrtab'])
    shstr, sho = strtab(shnames)
    SHSTRTAB_OFF = 0x1f00
    B.put(SHSTRTAB_OFF, shstr, '.shstrtab')
    # --- 动态符号 / 字符串 ---
    dynsyms = ['uk_data', 'uk_func', 'uk_abs']
    dynstr, dso = strtab(dynsyms + ['libuk.so'])
    DYNSTR_OFF, DYNSYM_OFF = 0x1180, 0x1100
    TEXT_OFF, TEXT_VA = 0x200, 0x200
    DATA_OFF, DATA_VA = 0x1500, 0x1500
    GOT_OFF, GOT_VA, GOT_N = 0x1400, 0x1400, 8
    DYN_OFF, DYN_VA = 0x1000, 0x1000
    RELA_OFF, RELA_VA = 0x1200, 0x1200
    PLT_OFF, PLT_VA = 0x1300, 0x1300
    # 符号 0=NULL, 1=uk_data(定义), 2=uk_func(定义), 3=uk_abs(SHN_ABS)
    syms = [Sym(0,0,0,0,0,0),
            Sym(dso['uk_data'], 0x11, 0, 1, DATA_VA, 8),
            Sym(dso['uk_func'], 0x12, 0, 1, TEXT_VA, len(payload) - TEXT_OFF),
            Sym(dso['uk_abs'],  0x11, 0, SHN_ABS, 0x7000, 0)]
    if has_dyn:
        B.put(DYNSYM_OFF, b''.join(syms), '.dynsym')
        B.put(DYNSTR_OFF, dynstr, '.dynstr')
    # --- GOT 哨兵 (重定位前) ---
    SENT = 0xAAAAAAAAAAAAAAAA
    if has_dyn:
        B.put(GOT_OFF, b''.join(struct.pack('<Q', SENT) for _ in range(GOT_N)), '.got')
    # --- .data ---
    MAGIC = 0x1122334455667788
    B.put(DATA_OFF, struct.pack('<Q', MAGIC), '.data')
    # --- 重定位表 ---
    relas = [
        Rela(GOT_VA + 0*8, (0 << 32) | R_AARCH64_RELATIVE, DATA_VA),   # GOT[0] -> &uk_data
        Rela(GOT_VA + 1*8, (1 << 32) | R_AARCH64_ABS64, 0x10),          # GOT[1] -> uk_data+0x10
        Rela(GOT_VA + 2*8, (2 << 32) | R_AARCH64_GLOB_DAT, 0),          # GOT[2] -> uk_func
        Rela(GOT_VA + 3*8, (0 << 32) | R_AARCH64_NONE, 0),               # GOT[3] 保持哨兵
        Rela(GOT_VA + 4*8, (3 << 32) | R_AARCH64_ABS64, 0),              # GOT[4] -> uk_abs (SHN_ABS)
    ]
    pltrela = [Rela(GOT_VA + 5*8, (2 << 32) | R_AARCH64_JUMP_SLOT, 0)]   # GOT[5] -> uk_func
    if args.bad == 'RELOC':
        relas[1] = Rela(GOT_VA + 1*8, (1 << 32) | 9999, 0x10)            # 未支持重定位类型
    if args.undef_sym:
        # 让 GLOB_DAT 引用一个 SHN_UNDEF 外部符号 (动态链接缺失依赖)
        syms.append(Sym(dso['uk_data'], 0x12, 0, SHN_UNDEF, 0, 0))
        B.put(DYNSYM_OFF + 24*4, syms[4], '.dynsym[4]')
        relas[2] = Rela(GOT_VA + 2*8, (4 << 32) | R_AARCH64_GLOB_DAT, 0)
    if has_dyn:
        B.put(RELA_OFF, b''.join(relas), '.rela.dyn')
        B.put(PLT_OFF, b''.join(pltrela), '.rela.plt')
    # --- .dynamic ---
    dyn = [Dyn(DT_NEEDED, dso['libuk.so']),
           Dyn(DT_PLTRELSZ, len(pltrela)*24),
           Dyn(DT_PLTREL, DT_RELA),
           Dyn(DT_JMPREL, PLT_VA),
           Dyn(DT_STRTAB, DYNSTR_OFF), Dyn(DT_SYMTAB, DYNSYM_OFF),
           Dyn(DT_STRSZ, len(dynstr)), Dyn(DT_SYMENT, 24),
           Dyn(DT_RELA, RELA_OFF), Dyn(DT_RELASZ, len(relas)*24),
           Dyn(DT_RELAENT, 24), Dyn(DT_NULL, 0)]
    if args.bad == 'RELASZ': dyn[9] = Dyn(DT_RELASZ, len(relas)*24 + 7)    # 非 24 整数倍
    if args.bad == 'SYMENT': dyn[7] = Dyn(DT_SYMENT, 16)                    # 非 24
    if has_dyn:
        B.put(DYN_OFF, b''.join(dyn), '.dynamic')
    # --- 代码: payload 前 TEXT_OFF 字节是 .space 占位 (Ehdr/Phdr 区), 不写入文件 ---
    if len(payload) <= TEXT_OFF:
        raise ValueError('payload 必须含 .space 0x200 前缀 (len=%d)' % len(payload))
    text = payload[TEXT_OFF:]
    B.put(TEXT_OFF, text, '.text')
    # --- 程序头 ---
    phs = [Phdr(PT_LOAD, PF_R | PF_X, 0, 0, 0, 0x1000, 0x1000, 0x1000),
           Phdr(PT_LOAD, PF_R | PF_W, 0x1000, 0x1000, 0x1000, 0x600, 0x600 + args.bss, 0x1000)]
    if has_dyn:
        phs.append(Phdr(PT_DYNAMIC, PF_R | PF_W, DYN_OFF, DYN_VA, DYN_VA, len(dyn)*16, len(dyn)*16, 8))
    if args.bad == 'VADDR': phs[1] = Phdr(PT_LOAD, PF_R|PF_W, 0x1000, 0x40000000, 0x40000000, 0x600, 0x600, 0x1000)  # 内存线: 超 1GiB-8MiB 上限
    if args.bad == 'PHSEG': phs[1] = Phdr(PT_LOAD, PF_R|PF_W, 0x1000, 0x1001, 0x1001, 0x600, 0x600, 0x1000)  # 不对齐
    if args.bad == 'FILESZ': phs[1] = Phdr(PT_LOAD, PF_R|PF_W, 0x1000, 0x1000, 0x1000, 0x700, 0x600, 0x1000)
    PHOFF, PHNUM = 0x40, len(phs)
    B.put(PHOFF, b''.join(phs), 'Phdr')
    # --- 节头表 ---
    SHOFF = 0x2000
    S = [Shdr(0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0)]
    def sh(nm, typ, fl, a, o, sz, link=0, info=0, al=1, ent=0):
        S.append(Shdr(sho[nm], typ, fl, a, o, sz, link, info, al, ent))
    sh('.text',      SHT_PROGBITS, SHF_ALLOC|SHF_EXECINSTR, TEXT_VA, TEXT_OFF, len(text), al=4)
    if has_dyn:
        sh('.dynamic',   SHT_DYNAMIC,  SHF_ALLOC|SHF_WRITE, DYN_VA, DYN_OFF, len(dyn)*16, link=4, ent=16, al=8)
        sh('.dynsym',    SHT_DYNSYM,   SHF_ALLOC, DYNSYM_OFF, DYNSYM_OFF, 24*(5 if args.undef_sym else 4), link=4, info=1, al=8, ent=24)
        sh('.dynstr',    SHT_STRTAB,   SHF_ALLOC, DYNSTR_OFF, DYNSTR_OFF, len(dynstr))
        sh('.rela.dyn',  SHT_RELA,     SHF_ALLOC, RELA_VA, RELA_OFF, len(relas)*24, link=3, ent=24, al=8)
        sh('.rela.plt',  SHT_RELA,     SHF_ALLOC, PLT_VA, PLT_OFF, len(pltrela)*24, link=3, ent=24, al=8)
        sh('.got',       SHT_PROGBITS, SHF_ALLOC|SHF_WRITE, GOT_VA, GOT_OFF, GOT_N*8, al=8)
    sh('.data',      SHT_PROGBITS, SHF_ALLOC|SHF_WRITE, DATA_VA, DATA_OFF, 8, al=8)
    sh('.shstrtab',  SHT_STRTAB,   0, 0, SHSTRTAB_OFF, len(shstr))
    B.put(SHOFF, b''.join(S), 'Shdr')
    # --- Ehdr (最后写, 允许 --bad 篡改) ---
    cls, data, mach = 2, 1, EM_AARCH64
    if args.bad == 'CLASS': cls = 1
    if args.bad == 'DATA': data = 2
    if args.bad == 'MACHINE': mach = 62
    if args.bad == 'TYPE': etype = 1  # ET_REL
    B.put(0, Ehdr(TEXT_VA, PHOFF, SHOFF,
                  PHNUM, len(S), len(S) - 1, etype=etype, machine=mach, cls=cls, data=data), 'Ehdr')
    expect = {
        'type': args.type, 'entry': TEXT_VA, 'phnum': PHNUM, 'shnum': len(S),
        'dyn_entries': len(dyn) if has_dyn else 0, 'relas': len(relas) if has_dyn else 0,
        'pltrelas': len(pltrela) if has_dyn else 0,
        'got': GOT_VA, 'syms': len(syms), 'strsz': len(dynstr), 'text_size': len(text),
        'needed': 'libuk.so', 'magic': MAGIC, 'sentinel': SENT,
        'bias': args.bias, 'bss': args.bss,
    }
    return B.bytes(), expect

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--payload', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--type', choices=['exec', 'pie'], default='pie')
    ap.add_argument('--bias', type=lambda x: int(x, 0), default=0)
    ap.add_argument('--bad', default='')
    ap.add_argument('--undef-sym', action='store_true')
    ap.add_argument('--bss', type=lambda x: int(x, 0), default=0)
    ap.add_argument('--emit-expect', default='')
    a = ap.parse_args()
    payload = open(a.payload, 'rb').read()
    data, exp = build(a, payload)
    open(a.out, 'wb').write(data)
    if a.emit_expect:
        with open(a.emit_expect, 'w') as f:
            for k, v in exp.items(): f.write('%s=%s\n' % (k, v))
    print('wrote %s (%d bytes, type=%s, %d phdr, %d shdr)' %
          (a.out, len(data), a.type, exp['phnum'], exp['shnum']))

if __name__ == '__main__': main()
