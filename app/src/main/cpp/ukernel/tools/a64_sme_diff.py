#!/usr/bin/env python3
"""a64_sme_diff.py — FEAT_SME ZA 子集编码对拍 (本项目汇编器 vs LLVM/clang 14)

独立 oracle: NDK r25c 的 aarch64-linux-android26-clang
`-march=armv9-a+sme` 汇编器, 与本项目 --arm64-emit 的 raw bin 逐 4 字节比对。
样本覆盖 SMSTART/SMSTOP、ZERO、MOVA 两方向 x B/H/S x H/V x 各字段、
FMOPA/SMOPA/UMOPA、LD1B/ST1B ZA tile slice。

用法: python3 tools/a64_sme_diff.py [--ukernel <path>] [--limit N] [--report <path>]
退出码: 0=全一致; 1=出现分歧; 2=工具/环境错误
"""
import sys, os, re, subprocess, itertools, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UK = os.path.join(ROOT, 'build/ukernel')
NDK = os.environ.get('UK_NDK', os.environ.get('ANDROID_NDK_HOME',''))
CC = NDK + '/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang'
OD = NDK + '/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-objdump'

def arg(name, default=None):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default

def gen():
    lines = []
    T = ['b', 'h', 's', 'd']
    lines += ['smstart sm', 'smstart za', 'smstop sm', 'smstop za']
    lines += ['zero {za}', 'zero {za0.b}', 'zero {za0.h}', 'zero {za1.h}',
              'zero {za0.s}', 'zero {za1.s}', 'zero {za2.s}', 'zero {za3.s}',
              'zero {za0.d}', 'zero {za7.d}']
    for sz, t in enumerate(T[:3]):
        for d, v, pg, rs, imm, z in itertools.product(
                [0, 1], [0, 1], [0, 3, 7], [0, 1, 2, 3], [0, 1, 7, 15], [0, 5, 17, 31]):
            if (t == 's' and imm > 3) or (t == 'h' and imm > 7):
                continue
            tile = 'za0%s.%s' % ('h' if v == 0 else 'v', t)
            if d:
                lines.append('mova z%d.%s, p%d/m, %s[w%d, #%d]' % (z, t, pg, tile, 12 + rs, imm))
            else:
                lines.append('mova %s[w%d, #%d], p%d/m, z%d.%s' % (tile, 12 + rs, imm, pg, z, t))
    for op, zn, zm, pg, pm, za in itertools.product(
            ['fmopa', 'smopa', 'umopa'], [0, 4, 17, 31], [1, 5, 7], [0, 2, 7], [1, 3, 7], [0, 1, 2, 3]):
        q = 's' if op == 'fmopa' else 'b'
        lines.append('%s za%d.s, p%d/m, p%d/m, z%d.%s, z%d.%s' % (op, za, pg, pm, zn, q, zm, q))
    for ins, pg, rn, rm, v, rs, imm in itertools.product(
            ['ld1b', 'st1b'], [0, 3, 7], [0, 1, 20], [31, 2], [0, 1], [0, 1, 2, 3], [0, 1, 7, 15]):
        tile = '{za0%s.b[w%d, %d]}' % ('h' if v == 0 else 'v', 12 + rs, imm)
        addr = '[x%d]' % rn if rm == 31 else '[x%d, x%d]' % (rn, rm)
        lines.append('%s %s, p%d%s, %s' %
                     (ins, tile, pg, '/z' if ins == 'ld1b' else '', addr))
    return lines

def _elf_text_words(path):
    # Minimal ELF64 section scan: return .text as little-endian u32 words.
    import struct
    d = open(path, 'rb').read()
    if len(d) < 64 or d[:4] != b'\x7fELF' or d[4] != 2:
        return None
    e_shoff, = struct.unpack_from('<Q', d, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', d, 0x3a)
    def sh(i):
        off = e_shoff + i * e_shentsize
        name, typ = struct.unpack_from('<II', d, off)
        addr, offset, size = struct.unpack_from('<QQQ', d, off + 0x10)
        return name, typ, offset, size
    _, _, stroff, strsize = sh(e_shstrndx)
    strtab = d[stroff:stroff + strsize]
    for i in range(e_shnum):
        name, typ, offset, size = sh(i)
        end = strtab.find(b'\0', name)
        if strtab[name:end] == b'.text':
            return [struct.unpack_from('<I', d, offset + j)[0]
                    for j in range(0, size - size % 4, 4)]
    return None

def clang_words(lines, tmp):
    f = os.path.join(tmp, 'clang.s')
    o = os.path.join(tmp, 'clang.o')
    open(f, 'w').write('.text\n' + '\n'.join(lines) + '\n')
    import shutil
    cc = CC if os.path.isfile(CC) else shutil.which('clang')
    if not cc:
        return None, '工具缺失: NDK clang 与系统 clang 均不可用'
    r = subprocess.run([cc, '-target', 'aarch64-linux-android26', '-march=armv9-a+sme',
                        '-c', '-o', o, f], capture_output=True, text=True)
    if r.returncode:
        return None, 'clang 汇编失败: ' + r.stderr.strip()[:300]
    words = _elf_text_words(o)
    if words is None:
        return None, '无法从 clang 产物提取 .text'
    return words, ''

def main():
    uk = arg('--ukernel', UK)
    lines = gen()
    lim = arg('--limit')
    if lim:
        lines = lines[:int(lim)]
    if not os.path.isfile(uk):
        print('工具缺失: %s' % uk)
        return 2
    with tempfile.TemporaryDirectory(prefix='uk-sme-diff-') as tmp:
        f = os.path.join(tmp, 'proj.s')
        binp = os.path.join(tmp, 'proj.bin')
        open(f, 'w').write('\n'.join(lines) + '\n')
        r = subprocess.run([uk, '--arm64', '--arm64-emit', binp, f], capture_output=True, text=True)
        if r.returncode:
            print('本项目汇编失败: ' + (r.stdout + r.stderr).strip()[:400])
            return 1
        data = open(binp, 'rb').read()
        import struct
        proj = [struct.unpack_from('<I', data, i)[0] for i in range(0, len(data), 4)]
        ref, err = clang_words(lines, tmp)
        if ref is None:
            print(err)
            return 2
        if len(proj) != len(lines) or len(ref) != len(lines):
            print('条数不符: proj=%d clang=%d lines=%d' % (len(proj), len(ref), len(lines)))
            return 1
        bad = [(i, lines[i], proj[i], ref[i]) for i in range(len(lines)) if proj[i] != ref[i]]
        rep = arg('--report')
        if rep:
            with open(rep, 'w') as o:
                for i, s, p, c in bad:
                    o.write('%d %s proj=0x%08X clang=0x%08X\n' % (i, s, p, c))
        print('SME 编码对拍: %d 条, %d 分歧' % (len(lines), len(bad)))
        for i, s, p, c in bad[:10]:
            print('  %d %-56s proj=0x%08X clang=0x%08X' % (i, s, p, c))
        return 1 if bad else 0

if __name__ == '__main__':
    sys.exit(main())
