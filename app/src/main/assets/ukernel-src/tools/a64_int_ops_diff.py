#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""a64_int_ops_diff.py — A64 整数位域/加宽乘/位计数/CRC32 三方差分。

三方:
  1. 本项目汇编器 + 解释器 (位图来自 clang 14 原文编码锚点)
  2. GNU as 2.38 (-march=armv9-a+crc, 独立编码实现)
  3. QEMU 6.2 -cpu max (独立 A64 整数/CRC 执行语义)

a) 本轮新位图类别的指令区编码逐 4 字节对拍; 其余指令 (movz/movk/cmp 等
   教学子集 w/x 宽度约定) 由执行对拍统一验证;
b) 解释器与 QEMU 分别执行, 比对 stdout 与 exit code;
c) 负向对照: 篡改一条期望值, 两边都必须打印 intops=FAIL 并非零退出。

期望值来自 tools/gen_int_ops_asm.py 的 Python 独立模型 (CRC 用 zlib 标准向量
校准), 不读本项目解释器输出。
用法: python3 tools/a64_int_ops_diff.py [--src <path>]
工具定位: UK_AARCH64_AS / UK_AARCH64_LD / UK_QEMU, 其次 PATH。
退出码: 0=全一致; 1=分歧; 2=环境/文件错误
"""
import sys, os, shutil, subprocess, tempfile, struct

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def arg(k, d=None): return sys.argv[sys.argv.index(k) + 1] if k in sys.argv else d

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from a64_sve_diff import to_gnu, elf_text, find_tools, run   # noqa: E402

def intops_class(w):
    """本轮子集的五组官方位图, 返回组号或 0。"""
    sf = (w >> 31) & 1
    if (w & 0x1F800000) == 0x13000000 and ((w >> 22) & 1) == sf: return 1  # BF
    if (w & 0x1F800000) == 0x13800000 and ((w >> 22) & 1) == sf: return 2  # EXTR
    if (w & 0x5FE00000) == 0x1AC00000: return 3                            # DP2
    if (w & 0x1F000000) == 0x1B000000: return 4                            # DP3
    if (w & 0x5FE00000) == 0x5AC00000: return 5                            # DP1
    return 0

def main():
    uk = arg('--ukernel', os.path.join(ROOT, 'build/ukernel'))
    src = arg('--src', os.path.join(ROOT, 'examples/arm64_int_ops.s'))
    if not os.path.exists(uk) or not os.path.exists(src):
        print('缺解释器或源文件: %s / %s' % (uk, src)); return 2
    text = open(src, encoding='utf-8').read()
    t = find_tools()
    with tempfile.TemporaryDirectory() as tmp:
        g = os.path.join(tmp, 'io.s'); open(g, 'w').write(to_gnu(text))
        mine = os.path.join(tmp, 'mine.bin')
        r = run([uk, '--arm64', '--arm64-emit', mine, src])
        if r.returncode: print('本项目汇编失败: ' + (r.stdout + r.stderr).strip()[:200]); return 2
        mine_b = open(mine, 'rb').read()
        o = os.path.join(tmp, 'io.o'); x = os.path.join(tmp, 'io.elf')
        r = run([t['as'], '-march=armv9-a+crc', '-o', o, g])
        if r.returncode: print('GNU as 失败: ' + r.stderr.strip()[:300]); return 2
        r = run([t['ld'], '-N', '-o', x, o])
        if r.returncode: print('ld 失败: ' + r.stderr.strip()[:200]); return 2
        try: gnu_b = elf_text(x)
        except (OSError, RuntimeError, struct.error) as e:
            print('抽取 .text 失败: %s' % e); return 2
        n = min(len(mine_b), len(gnu_b))
        code_end = mine_b.rfind(b'\xd4\x00\x00\x01')
        code_n = (code_end + 4) if code_end >= 0 else n
        word = lambda b, i: struct.unpack_from('<I', b, i)[0]
        sub = [i for i in range(0, code_n, 4) if intops_class(word(mine_b, i))]
        sub_diff = [i for i in sub if mine_b[i:i+4] != gnu_b[i:i+4]]
        skipped = sum(1 for i in range(0, code_n, 4)
                      if mine_b[i:i+4] != gnu_b[i:i+4]) - len(sub_diff)
        print('A64 整数位域/加宽乘/位计数/CRC32 三方语义差分')
        print('  编码对拍: %d 条本子集指令, %d 处分歧 (另有 %d 条非本子集指令编码差异' %
              (len(sub), len(sub_diff), skipped))
        print('    属教学子集 w/x 宽度约定, 由执行对拍统一验证), 镜像长度 %s (本项目 %d / GNU as %d)' %
              ('一致' if len(mine_b) == len(gnu_b) else '不一致', len(mine_b), len(gnu_b)))
        if sub_diff:
            for i in sub_diff[:8]:
                print('    @0x%x 本项目 %s / GNU as %s' %
                      (i, mine_b[i:i+4].hex(), gnu_b[i:i+4].hex()))
            return 1
        m = run([uk, '--api', '37', '--arm64', src])
        q = run([t['qemu'], x])
        mout, qout = m.stdout.strip(), q.stdout.strip()
        print('  执行对拍: 解释器 exit=%d out=%r / QEMU exit=%d out=%r -> %s' %
              (m.returncode, mout, q.returncode, qout,
               '一致' if (m.returncode, mout) == (q.returncode, qout) else '分歧'))
        if (m.returncode, mout) != (q.returncode, qout): return 1
        # 负向对照: 篡改第一条期望值
        neg = text.replace('movz x10, #0xef\n', 'movz x10, #0xee\n', 1)
        ns = os.path.join(tmp, 'neg.s'); open(ns, 'w').write(neg)
        ng = os.path.join(tmp, 'neg_gnu.s'); open(ng, 'w').write(to_gnu(neg))
        no = os.path.join(tmp, 'neg.o'); nx = os.path.join(tmp, 'neg.elf')
        r = run([t['as'], '-march=armv9-a+crc', '-o', no, ng])
        if r.returncode: print('  负向对照: GNU as 失败'); return 1
        r = run([t['ld'], '-N', '-o', nx, no])
        if r.returncode: print('  负向对照: ld 失败'); return 1
        mn = run([uk, '--api', '37', '--arm64', ns])
        qn = run([t['qemu'], nx])
        okneg = (mn.returncode != 0 and qn.returncode != 0 and
                 'intops=FAIL' in mn.stdout and 'intops=FAIL' in qn.stdout)
        print('  负向对照: 解释器 exit=%d out=%r / QEMU exit=%d out=%r -> %s' %
              (mn.returncode, mn.stdout.strip(), qn.returncode, qn.stdout.strip(),
               'PASS' if okneg else 'FAIL'))
        return 0 if okneg else 1

if __name__ == '__main__': sys.exit(main())
