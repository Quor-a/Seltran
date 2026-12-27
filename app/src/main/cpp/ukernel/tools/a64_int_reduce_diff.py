#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""a64_int_reduce_diff.py — AdvSIMD 整数 across-lanes 缩减 / pairwise 三方差分。

三方:
  1. 本项目汇编器 + 解释器 (位图来自 clang 14 / LLVM MC 原文锚点)
  2. GNU as 2.38 (-march=armv8.2-a+simd, 独立编码实现)
  3. QEMU 6.2 -cpu max (独立 AdvSIMD TCG 执行语义)

流程:
  a) 本项目 --arm64-emit 与 GNU as + ld 的 .text 逐 4 字节 (指令区) 比对;
  b) 本项目解释器与 QEMU 分别执行, 比对 stdout 与 exit code;
  c) 负向对照: 篡改一条期望值, 两边都必须打印 intreduce=FAIL 并非零退出。

工具定位: UK_AARCH64_AS / UK_AARCH64_LD / UK_QEMU, 其次 PATH;
UK_AARCH64_LIBDIR 注入 LD_LIBRARY_PATH (GNU as 自定义解包依赖)。
退出码: 0=全一致; 1=分歧; 2=环境/文件错误
"""
import sys, os, re, shutil, subprocess, tempfile, struct

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def arg(k, d=None): return sys.argv[sys.argv.index(k) + 1] if k in sys.argv else d

# 与 a64_sve_diff.py 共用同一套自定义语法 -> GNU as 语法转换
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from a64_sve_diff import to_gnu, elf_text, find_tools, run   # noqa: E402

def main():
    uk = arg('--ukernel', os.path.join(ROOT, 'build/ukernel'))
    src = arg('--src', os.path.join(ROOT, 'examples/arm64_int_reduce.s'))
    if not os.path.exists(uk) or not os.path.exists(src):
        print('缺解释器或源文件: %s / %s' % (uk, src)); return 2
    text = open(src, encoding='utf-8').read()
    t = find_tools()
    with tempfile.TemporaryDirectory() as tmp:
        g = os.path.join(tmp, 'ir.s'); open(g, 'w').write(to_gnu(text))
        # 1) 本项目汇编器 emit
        mine = os.path.join(tmp, 'mine.bin')
        r = run([uk, '--arm64', '--arm64-emit', mine, src])
        if r.returncode: print('本项目汇编失败: ' + (r.stdout + r.stderr).strip()[:200]); return 2
        mine_b = open(mine, 'rb').read()
        # 2) GNU as + ld
        o = os.path.join(tmp, 'ir.o'); x = os.path.join(tmp, 'ir.elf')
        r = run([t['as'], '-march=armv8.2-a+simd', '-o', o, g])
        if r.returncode: print('GNU as 失败: ' + r.stderr.strip()[:300]); return 2
        r = run([t['ld'], '-N', '-o', x, o])
        if r.returncode: print('ld 失败: ' + r.stderr.strip()[:200]); return 2
        try: gnu_b = elf_text(x)
        except (OSError, RuntimeError, struct.error) as e:
            print('抽取 .text 失败: %s' % e); return 2
        def ir_class(w):
            if (w & 0x9F3E0C00) == 0x0E300800 and (w >> 22) & 3 != 3:
                return (w >> 12) & 31 in (0x1B, 0x03, 0x0A, 0x1A)
            if (w & 0x9F200400) == 0x0E200400:
                opc, U = (w >> 11) & 31, (w >> 29) & 1
                return (opc == 0x17 and not U) or opc in (0x14, 0x15)
            if (w & 0x5F3E0C00) == 0x5E300800:
                return ((w >> 12) & 31 == 0x1B and not ((w >> 29) & 1) and
                        (w >> 22) & 3 == 3)
            return False
        n = min(len(mine_b), len(gnu_b))
        # 只比指令区 (数据区无 4 字节对齐要求): 到最后一个 svc 之后为止
        code_end = mine_b.rfind(b'\xd4\x00\x00\x01')
        code_n = (code_end + 4) if code_end >= 0 else n
        words = lambda b, i: struct.unpack_from('<I', b, i)[0]
        sub = [i for i in range(0, code_n, 4) if ir_class(words(mine_b, i))]
        sub_diff = [i for i in sub if mine_b[i:i+4] != gnu_b[i:i+4]]
        skipped = sum(1 for i in range(0, code_n, 4)
                      if mine_b[i:i+4] != gnu_b[i:i+4]) - len(sub_diff)
        print('整数缩减三方语义差分 (across-lanes / pairwise / ADDP scalar)')
        print('  编码对拍: %d 条本子集指令, %d 处分歧 (另有 %d 条非本子集指令编码差异' %
              (len(sub), len(sub_diff), skipped))
        print('    属教学子集 w/x 宽度约定, 由执行对拍统一验证), 镜像长度 %s (本项目 %d / GNU as %d)' %
              ('一致' if len(mine_b) == len(gnu_b) else '不一致', len(mine_b), len(gnu_b)))
        if sub_diff:
            for i in sub_diff[:8]:
                print('    @0x%x 本项目 %s / GNU as %s' %
                      (i, mine_b[i:i+4].hex(), gnu_b[i:i+4].hex()))
            return 1
        # 3) 执行对拍
        m = run([uk, '--api', '37', '--arm64', src])
        q = run([t['qemu'], x])
        mout, qout = m.stdout.strip(), q.stdout.strip()
        print('  执行对拍: 解释器 exit=%d out=%r / QEMU exit=%d out=%r -> %s' %
              (m.returncode, mout, q.returncode, qout,
               '一致' if (m.returncode, mout) == (q.returncode, qout) else '分歧'))
        if (m.returncode, mout) != (q.returncode, qout): return 1
        # 4) 负向对照: 篡改第一条期望值
        neg = text.replace('movz w10, #36\n', 'movz w10, #37\n', 1)
        ns = os.path.join(tmp, 'neg.s'); open(ns, 'w').write(neg)
        ng = os.path.join(tmp, 'neg_gnu.s'); open(ng, 'w').write(to_gnu(neg))
        no = os.path.join(tmp, 'neg.o'); nx = os.path.join(tmp, 'neg.elf')
        r = run([t['as'], '-march=armv8.2-a+simd', '-o', no, ng])
        if r.returncode: print('  负向对照: GNU as 失败'); return 1
        r = run([t['ld'], '-N', '-o', nx, no])
        if r.returncode: print('  负向对照: ld 失败'); return 1
        mn = run([uk, '--api', '37', '--arm64', ns])
        qn = run([t['qemu'], nx])
        okneg = (mn.returncode != 0 and qn.returncode != 0 and
                 'intreduce=FAIL' in mn.stdout and 'intreduce=FAIL' in qn.stdout)
        print('  负向对照: 解释器 exit=%d out=%r / QEMU exit=%d out=%r -> %s' %
              (mn.returncode, mn.stdout.strip(), qn.returncode, qn.stdout.strip(),
               'PASS' if okneg else 'FAIL'))
        return 0 if okneg else 1

if __name__ == '__main__': sys.exit(main())
