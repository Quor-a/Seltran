#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""arm64_elf_check.py — 对照 tests/arm64_elf_{exec,pie}.elf 的 ELF64 结构字节。
期望值按 SysV gABI ELF64 字段布局、AAELF64 重定位类型与 LLVM readelf 输出写死,
不依赖生成工具; 任一字段不符即 exit(1)。用法:
  python3 tests/arm64_elf_check.py <elf> exec|pie
"""
import struct, sys

def u16(p, o): return struct.unpack_from('<H', p, o)[0]
def u32(p, o): return struct.unpack_from('<I', p, o)[0]
def u64(p, o): return struct.unpack_from('<Q', p, o)[0]
def chk(cond, what, got=None):
    if not cond:
        print('MISMATCH %s: %r' % (what, got)); sys.exit(1)

def main():
    p = open(sys.argv[1], 'rb').read(); typ = sys.argv[2]; pie = typ == 'pie'
    chk(p[:4] == b'\x7fELF', 'e_ident magic', p[:4])
    chk(p[4] == 2 and p[5] == 1 and p[6] == 1, 'ELFCLASS64/LSB/EV_CURRENT', p[4:7])
    chk(u16(p, 16) == (3 if pie else 2), 'e_type=ET_DYN/ET_EXEC', u16(p, 16))
    chk(u16(p, 18) == 183, 'e_machine=EM_AARCH64', u16(p, 18))
    chk(u32(p, 20) == 1, 'e_version')
    chk(u64(p, 24) == 0x200, 'e_entry=0x200', hex(u64(p, 24)))
    chk(u64(p, 32) == 0x40, 'e_phoff')
    chk(u64(p, 40) == 0x2000, 'e_shoff')
    chk(u16(p, 52) == 64 and u16(p, 54) == 56 and u16(p, 58) == 64, 'eh/ph/sh sizes')
    phnum, shnum, shstr = u16(p, 56), u16(p, 60), u16(p, 62)
    chk(phnum == (3 if pie else 2), 'e_phnum', phnum)
    chk(shnum == (10 if pie else 4), 'e_shnum', shnum)
    chk(shstr == shnum - 1, 'e_shstrndx', shstr)
    # 程序头 (Elf64_Phdr, 56B)
    ph = [p[0x40 + 56*k:0x40 + 56*(k+1)] for k in range(phnum)]
    def phf(h): return (u32(h, 0), u32(h, 4), u64(h, 8), u64(h, 16), u64(h, 32), u64(h, 40), u64(h, 48))
    chk(phf(ph[0]) == (1, 5, 0, 0, 0x1000, 0x1000, 0x1000), 'PT_LOAD[0] (R+X)', phf(ph[0]))
    chk(phf(ph[1]) == (1, 6, 0x1000, 0x1000, 0x600, (0x600 if pie else 0x700), 0x1000),
        'PT_LOAD[1] (R+W, exec 含 0x100 BSS)', phf(ph[1]))
    if pie: chk(phf(ph[2]) == (2, 6, 0x1000, 0x1000, 0xc0, 0xc0, 8), 'PT_DYNAMIC', phf(ph[2]))
    # 节头 (Elf64_Shdr, 64B)
    sh = [p[0x2000 + 64*k:0x2000 + 64*(k+1)] for k in range(shnum)]
    names = p[0x1f00:0x1f00 + 0x49]
    def nm(h):
        o = u32(h, 0); e = names.find(b'\0', o); return names[o:e].decode()
    byname = {nm(h): h for h in sh}
    chk(nm(sh[0]) == '' and u32(sh[0], 4) == 0, 'SHT_NULL')
    def shf(h): return (u32(h, 4), u64(h, 16), u64(h, 24), u64(h, 32), u64(h, 56))
    text_size = 202 if pie else 126
    chk(shf(byname['.text']) == (1, 0x200, 0x200, text_size, 0), '.text', shf(byname['.text']))
    chk(shf(byname['.data']) == (1, 0x1500, 0x1500, 8, 0), '.data', shf(byname['.data']))
    chk(shf(byname['.shstrtab'])[0] == 3, '.shstrtab')
    if not pie:
        chk(set(byname) == {'', '.text', '.data', '.shstrtab'}, '静态 ELF 无动态节', sorted(byname))
        chk(u64(p, 0x1500) == 0x1122334455667788, '.data MAGIC')
        print('%s: 静态 ET_EXEC 结构 %d 项全部一致' % (sys.argv[1], 21))
        return
    # --- ET_DYN: 动态段 / 符号 / 重定位 ---
    chk(shf(byname['.dynamic']) == (6, 0x1000, 0x1000, 0xc0, 16), '.dynamic', shf(byname['.dynamic']))
    chk(shf(byname['.dynsym']) == (11, 0x1100, 0x1100, 0x60, 24), '.dynsym', shf(byname['.dynsym']))
    chk(shf(byname['.dynstr']) == (3, 0x1180, 0x1180, 33, 0), '.dynstr', shf(byname['.dynstr']))
    chk(shf(byname['.rela.dyn']) == (4, 0x1200, 0x1200, 120, 24), '.rela.dyn', shf(byname['.rela.dyn']))
    chk(shf(byname['.rela.plt']) == (4, 0x1300, 0x1300, 24, 24), '.rela.plt', shf(byname['.rela.plt']))
    chk(shf(byname['.got']) == (1, 0x1400, 0x1400, 64, 0), '.got', shf(byname['.got']))
    dyn = [struct.unpack_from('<qQ', p, 0x1000 + 16*k) for k in range(12)]
    DT = {t: v for t, v in dyn if t != 0}
    chk(DT[1] == 24 and p[0x1180 + 24:].startswith(b'libuk.so\0'), 'DT_NEEDED=libuk.so', DT[1])
    exp_dyn = {2: 24, 5: 0x1180, 6: 0x1100, 7: 0x1200, 8: 120, 9: 24,
               10: 33, 11: 24, 20: 7, 23: 0x1300}
    for t, v in exp_dyn.items(): chk(DT.get(t) == v, 'DT_%d' % t, DT.get(t))
    chk(dyn[-1] == (0, 0), 'DT_NULL')
    # dynsym (Elf64_Sym, 24B)
    syms = [struct.unpack_from('<IBBHQQ', p, 0x1100 + 24*k) for k in range(4)]
    def sname(i):
        o = syms[i][0]; return p[0x1180 + o:p.index(b'\0', 0x1180 + o)].decode()
    chk(sname(1) == 'uk_data' and syms[1][1] == 0x11 and syms[1][3] == 1 and syms[1][4] == 0x1500, 'sym1 uk_data')
    chk(sname(2) == 'uk_func' and syms[2][1] == 0x12 and syms[2][3] == 1 and syms[2][4] == 0x200, 'sym2 uk_func')
    chk(sname(3) == 'uk_abs' and syms[3][3] == 0xfff1 and syms[3][4] == 0x7000, 'sym3 uk_abs SHN_ABS')
    # RELA (Elf64_Rela, 24B): (r_offset, type, sym, addend)
    def rela(off, k):
        r_off, r_info, add = struct.unpack_from('<QQq', p, off + 24*k)
        return (r_off, r_info & 0xffffffff, r_info >> 32, add)
    exp_rela = [(0x1400, 1027, 0, 0x1500),   # R_AARCH64_RELATIVE
                (0x1408, 257, 1, 0x10),      # R_AARCH64_ABS64 uk_data+0x10
                (0x1410, 1025, 2, 0),        # R_AARCH64_GLOB_DAT uk_func
                (0x1418, 0, 0, 0),           # R_AARCH64_NONE
                (0x1420, 257, 3, 0)]         # R_AARCH64_ABS64 uk_abs (SHN_ABS)
    for k, e in enumerate(exp_rela): chk(rela(0x1200, k) == e, '.rela.dyn[%d]' % k, rela(0x1200, k))
    chk(rela(0x1300, 0) == (0x1428, 1026, 2, 0), '.rela.plt[0] JUMP_SLOT', rela(0x1300, 0))
    chk(all(u64(p, 0x1400 + 8*k) == 0xAAAAAAAAAAAAAAAA for k in range(8)), 'GOT 文件哨兵')
    chk(u64(p, 0x1500) == 0x1122334455667788, '.data MAGIC')
    print('%s: ET_DYN 结构 + 动态段 + 符号 + RELA %d 项全部一致' % (sys.argv[1], 45))

if __name__ == '__main__': main()
