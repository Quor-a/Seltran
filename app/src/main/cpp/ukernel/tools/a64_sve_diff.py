#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""a64_sve_diff.py — FEAT_SVE 固定 VL=128 教学子集的三方语义差分。

三方:
  1. 本项目汇编器   uk_arm64_assemble (位图来自 LLVM MC 原文锚点)
  2. GNU as 2.38    -march=armv8.2-a+sve (独立编码实现)
  3. QEMU 6.2       -cpu max 的 SVE/TCG 软实现 (独立执行语义)

流程:
  a) 把 examples/arm64_sve.s 的自定义汇编语法转成 GNU as 语法;
  b) 本项目 --arm64-emit 与 GNU as + objcopy 的 .text 逐 4 字节比对;
  c) 本项目解释器与 QEMU 分别执行, 比对 stdout 与 exit code;
  d) 负向对照: 篡改一条期望值, 两边都必须打印 sve=FAIL 并非零退出。

用法:
  python3 tools/a64_sve_diff.py [--ukernel <path>] [--src <path>] [--no-qemu]
工具定位: UK_AARCH64_AS / UK_AARCH64_LD / UK_AARCH64_OBJCOPY / UK_QEMU,
          其次 PATH; UK_AARCH64_LIBDIR 注入 LD_LIBRARY_PATH。
退出码: 0=全一致; 1=分歧; 2=环境/文件错误
"""
import sys, os, re, shutil, subprocess, tempfile, struct

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def arg(k, d=None): return sys.argv[sys.argv.index(k) + 1] if k in sys.argv else d

def elf_text(path):
    """从 ELF64 小端文件抽 .text 段内容 (不依赖 objcopy, 保持工具链最小化)。"""
    d = open(path, 'rb').read()
    if d[:4] != b'\x7fELF' or d[4] != 2 or d[5] != 1:
        raise RuntimeError('不是 ELF64 小端文件')
    shoff, = struct.unpack_from('<Q', d, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', d, 0x3A)
    def sh(i):
        o = shoff + i * shentsize
        name, typ = struct.unpack_from('<II', d, o)
        flags, addr, off, size = struct.unpack_from('<QQQQ', d, o + 8)
        return name, typ, flags, off, size
    _, _, _, stroff, strsz = sh(shstrndx)
    names = d[stroff:stroff + strsz]
    for i in range(shnum):
        name, typ, flags, off, size = sh(i)
        nm = names[name:names.index(b'\0', name)].decode('ascii', 'replace')
        if nm == '.text':
            return d[off:off + size]
    raise RuntimeError('ELF 无 .text 段')

def find_tools():
    def pick(env, names, default=None):
        v = os.environ.get(env)
        if v and os.access(v, os.X_OK): return v
        for n in names:
            p = shutil.which(n)
            if p: return p
        return default
    return {
        'as': pick('UK_AARCH64_AS', ['aarch64-linux-gnu-as'], '/usr/bin/false'),
        'ld': pick('UK_AARCH64_LD', ['aarch64-linux-gnu-ld'], '/usr/bin/false'),
        'qemu': pick('UK_QEMU', ['qemu-aarch64-static', 'qemu-aarch64'], '/usr/bin/false'),
    }

def tool_env():
    e = os.environ.copy()
    d = os.environ.get('UK_AARCH64_LIBDIR')
    if d: e['LD_LIBRARY_PATH'] = d + (':' + e['LD_LIBRARY_PATH'] if e.get('LD_LIBRARY_PATH') else '')
    return e

def to_gnu(text):
    """自定义汇编语法 -> GNU as 语法。
    .str/.byte 的 'name' 变成标签; 注释 ';' 变 '//'; 入口补 .align/.global。"""
    out = ['.global _start', '.text', '.align 2']
    for line in text.split('\n'):
        # 注释 (保护字符串)
        instr = False; cut = len(line)
        for i, c in enumerate(line):
            if c == '"': instr = not instr
            if not instr and (c == ';' or (c == '/' and i + 1 < len(line) and line[i + 1] == '/')):
                cut = i; break
        l = line[:cut].rstrip()
        if not l.strip(): continue
        m = re.match(r'^(\s*)\.(str|ascii|byte|word|quad)\s+(\w+)\s+(.*)$', l)
        if m:
            kind = m.group(2)
            if kind in ('str', 'ascii'):
                # 本项目 .str 会附加 NUL; GNU as 侧补 .byte 0 保持镜像布局一致,
                # 否则 ADR/ADRP 的 PC 相对立即数与数据地址会对不上。
                out.append('%s%s: .ascii %s' % (m.group(1), m.group(3), m.group(4)))
                out.append('%s.byte 0' % m.group(1))
            else:
                out.append('%s%s: .%s %s' % (m.group(1), m.group(3), kind, m.group(4)))
            continue
        if re.match(r'^\s*_start:', l):
            out.append('.align 2')
            out.append('_start:')
            continue
        out.append(l)
    return '\n'.join(out) + '\n'

def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, env=tool_env(), **kw)

def main():
    uk = arg('--ukernel', os.path.join(ROOT, 'build/ukernel'))
    src = arg('--src', os.path.join(ROOT, 'examples/arm64_sve.s'))
    no_qemu = '--no-qemu' in sys.argv
    if not os.path.exists(uk) or not os.path.exists(src):
        print('缺解释器或源文件: %s / %s' % (uk, src)); return 2
    text = open(src, encoding='utf-8').read()
    gnu = to_gnu(text)
    t = find_tools()
    with tempfile.TemporaryDirectory() as tmp:
        g = os.path.join(tmp, 'sve.s'); open(g, 'w').write(gnu)
        # 1) 本项目汇编器 emit
        mine = os.path.join(tmp, 'mine.bin')
        r = run([uk, '--arm64', '--arm64-emit', mine, src])
        if r.returncode: print('本项目汇编失败: ' + r.stderr.strip()[:200]); return 2
        mine_b = open(mine, 'rb').read()
        # 2) GNU as + objcopy
        o = os.path.join(tmp, 'sve.o'); x = os.path.join(tmp, 'sve.elf')
        r = run([t['as'], '-march=armv8.2-a+sve', '-o', o, g])
        if r.returncode: print('GNU as 失败: ' + r.stderr.strip()[:300]); return 2
        r = run([t['ld'], '-N', '-o', x, o])   # -N: .text 可写 (数据放在代码段内)
        if r.returncode: print('ld 失败: ' + r.stderr.strip()[:200]); return 2
        try:
            gnu_b = elf_text(x)
        except (OSError, RuntimeError, struct.error) as e:
            print('抽取 .text 失败: %s' % e); return 2
        n = min(len(mine_b), len(gnu_b))
        diff = [i for i in range(0, n, 4) if mine_b[i:i+4] != gnu_b[i:i+4]]
        same_len = len(mine_b) == len(gnu_b)
        print('SVE 三方语义差分 (固定 VL=128)')
        print('  编码对拍: %d 条指令, %d 处分歧, 长度 %s (本项目 %d / GNU as %d)' %
              (n // 4, len(diff), '一致' if same_len else '不一致', len(mine_b), len(gnu_b)))
        for i in diff[:6]:
            print('    @0x%x 本项目 %s / GNU as %s' %
                  (i, mine_b[i:i+4].hex(), gnu_b[i:i+4].hex()))
        # 3) 解释器 vs QEMU 执行
        a = run([uk, '--api', '37', '--arm64', src], timeout=60)
        if not no_qemu:
            b = run([t['qemu'], '-cpu', 'max,sve128=on', x], timeout=60)
            qok = (a.returncode == b.returncode and a.stdout == b.stdout)
            print('  执行对拍: 解释器 exit=%d out=%r / QEMU exit=%d out=%r -> %s' %
                  (a.returncode, a.stdout.strip(), b.returncode, b.stdout.strip(),
                   '一致' if qok else '分歧'))
        else:
            qok = True
            print('  执行对拍: QEMU 未启用, 仅解释器 exit=%d out=%r' % (a.returncode, a.stdout.strip()))
        # 4) 负向对照: 篡改一条期望值
        bad_text = text.replace('movz x10, #16\n    cmp x5, x10\n    b.ne .Lfail',
                                'movz x10, #17\n    cmp x5, x10\n    b.ne .Lfail', 1)
        assert bad_text != text, '负向对照锚点未命中'
        bad_src = os.path.join(tmp, 'bad.s'); open(bad_src, 'w').write(bad_text)
        bad_gnu = os.path.join(tmp, 'bad_gnu.s'); open(bad_gnu, 'w').write(to_gnu(bad_text))
        bad_o = os.path.join(tmp, 'bad.o'); bad_x = os.path.join(tmp, 'bad.elf')
        c = run([uk, '--api', '37', '--arm64', bad_src], timeout=60)
        neg_ok = (c.returncode != 0 and c.stdout.startswith('sve=FAIL'))
        if not no_qemu:
            r = run([t['as'], '-march=armv8.2-a+sve', '-o', bad_o, bad_gnu])
            if r.returncode: print('  负向对照: GNU as 失败'); return 1
            run([t['ld'], '-N', '-o', bad_x, bad_o])
            d = run([t['qemu'], '-cpu', 'max,sve128=on', bad_x], timeout=60)
            neg_ok = neg_ok and (d.returncode != 0 and d.stdout.startswith('sve=FAIL'))
            print('  负向对照: 解释器 exit=%d out=%r / QEMU exit=%d out=%r -> %s' %
                  (c.returncode, c.stdout.strip(), d.returncode, d.stdout.strip(),
                   'PASS' if neg_ok else 'FAIL'))
        else:
            print('  负向对照: 解释器 exit=%d out=%r -> %s' %
                  (c.returncode, c.stdout.strip(), 'PASS' if neg_ok else 'FAIL'))
        ok = (not diff and same_len and qok and neg_ok and a.returncode == 0)
        return 0 if ok else 1

if __name__ == '__main__': sys.exit(main())
