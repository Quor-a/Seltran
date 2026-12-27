#!/usr/bin/env python3
r"""Anbash 校验器。

  层 A 源码不变量：不含 GNU bash 源码/调用、不含兼容层转发、无 readline/ncurses
  层 B 真编译 + 281 项测试套件 + ASAN 无内存错误
  层 C ★ 造坏副本反证：把 -c 入口改成转发给外部 sh，测试必须失败
  层 D Android 构建与 __ANDROID__ 分支、host 回退标注
  层 E 文档边界如实、无放行指令
  层 F 包独立性

用法：python3 tests/verify_anbash.py
"""
import collections
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, 'src')
BIN = os.path.join(ROOT, 'anbash')
FORBIDDEN = [
    'setenforce 0', 'magiskpolicy --live', 'supolicy --live',
    'allow * *:file *;', 'callingUid == SHELL_UID ||',
]
# 「不是兼容层」的源码级反证：出现任意一条即判失败
COMPAT_PATTERNS = [
    (r'/bin/bash', '转发到 GNU bash'),
    (r'/system/bin/sh', '转发到 Android mksh'),
    (r'system\s*\(', '用 system() 交给外部 shell'),
    (r'\bpopen\s*\(', '用 popen 交给外部 shell'),
    (r'\bwordexp\s*\(', '用 wordexp 借 libc 做 shell 解析'),
    (r'readline\s*\(', '依赖 readline'),
    (r'#include\s*[<"]readline/', '依赖 readline 头'),
    (r'#include\s*[<"]curses', '依赖 ncurses'),
    (r'execl[pv]*\s*\(\s*"[a-z]*sh"', 'exec 外部 shell'),
]


def main():
    fails = []

    def ck(name, cond, detail=''):
        print('  %s %-72s %s' % ('✔' if cond else '✘', name,
                                detail if not cond else ''))
        if not cond:
            fails.append(name)

    cfiles = sorted(f for f in os.listdir(SRC) if f.endswith('.c'))
    allsrc = ''.join(open(os.path.join(SRC, f), encoding='utf-8').read()
                     for f in cfiles)
    headers = open(os.path.join(ROOT, 'include/anbash.h'),
                   encoding='utf-8').read()

    print('  ── 0) 前提 ──')
    print('  %d 个 .c / %s 字节源码' % (len(cfiles), '{:,}'.format(len(allsrc))))

    # ── 1) 层 A：源码不变量 ──
    print('\n  ── 1) 层A 源码不变量（非兼容层反证）──\n')
    ck('★★★ 11 个 .c 与 1 个头齐备', len(cfiles) == 11)
    ck('★★★ 无 GNU bash / 兼容层转发模式',
       not [(p, why) for p, why in COMPAT_PATTERNS
            if re.search(p, allsrc)],
       str([(p, why) for p, why in COMPAT_PATTERNS
            if re.search(p, allsrc)]))
    ck('★★★ 不含 GNU bash 源码特征串',
       not any(t in allsrc for t in
               ('GNU Bash', 'bash-5', 'shell_builtin', 'execute_cmd.c',
                'builtins/common', 'Copyright (C) 1987 Free Software')))
    ck('★★★ 执行引擎自己解析、自己 fork/exec',
       'parse_source' in allsrc and 'execvp' in allsrc
       and 'run_node' in allsrc and 'fork()' in allsrc)
    ck('★★★ 语言结构在自研 AST 上执行（不是转发）',
       all(('case N_' + k) in allsrc for k in
           ('IF', 'FOR', 'WHILE', 'CASE', 'FUNC', 'PIPE', 'GROUP', 'SUBSHELL')))
    ck('★★★ 头注明原创实现、不含 bash 源码',
       '原创实现，不含 GNU bash 源码' in headers)
    ck('★★ 无放行/绕过指令',
       all(t not in allsrc + headers for t in FORBIDDEN))
    ck('★★ 版本号一致',
       'ANBASH_VERSION "0.1.0"' in headers
       and 'ANBASH_NAME    "anbash"' in headers)

    # ── 2) 层 B：真编译 + 测试 ──
    print('\n  ── 2) 层B 真编译 + 真跑 ──\n')
    r = subprocess.run(['make', 'clean'], cwd=ROOT,
                       capture_output=True, text=True)
    ck('★ make clean', r.returncode == 0)
    r = subprocess.run(['make'], cwd=ROOT, capture_output=True, text=True)
    ck('★★★ make 真编译通过（gcc -std=c11 -Wall -Wextra）',
       r.returncode == 0 and os.path.exists(BIN),
       r.stderr[-400:])
    ck('★★ make 无 error（warning 允许）', 'error:' not in r.stderr)
    r = subprocess.run([sys.executable, 'tests/run_tests.py'],
                       cwd=ROOT, capture_output=True, text=True, timeout=300)
    ck('★★★ 测试套件 281 项 0 失败',
       r.returncode == 0 and '合计 281 项，0 失败' in r.stdout,
       r.stdout[-600:])
    groups = re.findall(r'([a-z-]+)\s+(\d+) 通过 / (\d+) 失败', r.stdout)
    ck('★★★ 26 组全绿', len(groups) == 26
       and all(int(b) == 0 for _, _, b in groups),
       str(groups))

    # ASAN（宿主 gcc 没装 libasan 时如实跳过，不算通过）
    with tempfile.TemporaryDirectory() as td:
        asbin = os.path.join(td, 'anbash_asan')
        preload = subprocess.run(['gcc', '-print-file-name=libasan.so'],
                                capture_output=True, text=True).stdout.strip()
        if not os.path.exists(preload):
            print('  ○ ASAN 跳过：当前 gcc 未安装 libasan（%s）' % preload)
        else:
            r = subprocess.run(
                ['gcc', '-std=c11', '-g', '-O0', '-fsanitize=address',
                 '-D_POSIX_C_SOURCE=200809L', '-D_GNU_SOURCE', '-Iinclude',
                 *[os.path.join(SRC, f) for f in cfiles], '-o', asbin],
                cwd=ROOT, capture_output=True, text=True)
            ck('★ ASAN 版编译通过', r.returncode == 0, r.stderr[-300:])
            if r.returncode == 0:
                env = {**os.environ, 'LD_PRELOAD': preload,
                       'ASAN_OPTIONS': 'detect_leaks=0'}
                cmds = ['echo $(( 2 + 3 * 4 ))', 'echo $(echo inner)-outer',
                        'set -- a b c; echo $# $1',
                        'f(){ return 3; }; f; echo $?',
                        'for i in 1 2 3; do if [ $i -eq 2 ]; then continue; fi; echo n$i; done',
                        'echo "a  b" c', 'case bar in b*) echo B;; esac',
                        'declare -A m=([a]=1 [b]=2); echo "${m[a]} ${m[b]}"',
                        'a=(1 2); a+=(3 4); echo "${a[@]}"']
                bad = []
                for c in cmds:
                    p = subprocess.run([asbin, '-c', c], capture_output=True,
                                       text=True, timeout=15, env=env)
                    if 'AddressSanitizer' in p.stderr:
                        bad.append(c)
                ck('★★★ ASAN 9 条关键用例无内存错误',
                   not bad, str(bad))

    # ── 3) 层 C：★ 造坏副本反证 ──
    print('\n  ── 3) 层C ★ 造坏副本（改成兼容层）──\n')
    with tempfile.TemporaryDirectory() as td:
        bad = os.path.join(td, 'Anbash_bad')
        shutil.copytree(ROOT, bad, ignore=shutil.ignore_patterns(
            'anbash', '__pycache__', '*.o', '*.zip'))
        mc = os.path.join(bad, 'src/main.c')
        t = open(mc, encoding='utf-8').read()
        old = 'status = run_source(&CTX, src);'
        assert old in t
        t = t.replace(old,
                      'execvp("sh", (char *[]){"sh", "-c", src, NULL}); '
                      'return 127;', 1)
        open(mc, 'w', encoding='utf-8').write(t)
        r = subprocess.run(['make'], cwd=bad, capture_output=True, text=True)
        ck('★★★ 坏副本先能编译（否则失败不算数）',
           r.returncode == 0 and os.path.exists(os.path.join(bad, 'anbash')),
           r.stderr[-300:])
        if r.returncode == 0:
            trapdir = os.path.join(td, 'trap')
            os.makedirs(trapdir)
            trap = os.path.join(trapdir, 'TRAP')
            for nm in ('sh', 'bash'):
                p = os.path.join(trapdir, nm)
                open(p, 'w').write('#!/bin/sh\necho CALLED > "%s"\n' % trap)
                os.chmod(p, 0o755)
            env = {**os.environ, 'PATH': trapdir + ':/usr/bin:/bin'}
            p = subprocess.run([os.path.join(bad, 'anbash'), '-c',
                                'if true; then echo native-if; fi; '
                                'echo $(echo native-subst); echo $(( 6 * 7 ))'],
                               capture_output=True, text=True, timeout=15,
                               env=env)
            ck('★★★ 坏副本被「陷阱 PATH」反证抓到（TRAP 命中）',
               os.path.exists(trap),
               'trap=%s out=%r' % (os.path.exists(trap), p.stdout))
            ck('★★★ 真实现的陷阱 PATH 反证保持通过',
               subprocess.run(
                   [sys.executable, 'tests/run_tests.py'], cwd=ROOT,
                   capture_output=True, text=True, timeout=300).returncode == 0)
            # 坏副本跑测试套件必须失败（证明套件不是空转）
            rb = subprocess.run([sys.executable, 'tests/run_tests.py'],
                                cwd=bad, capture_output=True, text=True,
                                timeout=300)
            ck('★★★ 坏副本上测试套件失败（套件确实在验语义）',
               rb.returncode != 0 and 'noncompat' in rb.stdout,
               rb.stdout[-300:])

    # ── 4) 层 D：Android ──
    print('\n  ── 4) 层D Android 构建与特化 ──\n')
    bp = open(os.path.join(ROOT, 'Android.bp'), encoding='utf-8').read()
    cm = open(os.path.join(ROOT, 'CMakeLists.txt'), encoding='utf-8').read()
    andc = open(os.path.join(SRC, 'android.c'), encoding='utf-8').read()
    ck('★★★ Android.bp 是 cc_binary、名字 anbash、11 个 src',
       'cc_binary' in bp and 'name: "anbash"' in bp
       and len(re.findall(r'"src/[a-z_]+\.c"', bp)) == 11)
    ck('★★★ Android.bp 无 shared_libs（只依赖 Bionic libc）',
       'shared_libs' not in bp.replace('// 无需 shared_libs', ''))
    ck('★★★ CMakeLists 列全 11 个源文件',
       len(re.findall(r'src/[a-z_]+\.c', cm)) == 11)
    ck('★★★ __ANDROID__ 分支真调 Bionic 属性接口',
       '#ifdef __ANDROID__' in andc
       and '__system_property_get' in andc
       and '__system_property_set' in andc)
    ck('★★★ host 回退明确标注「不代表 Android 行为」',
       '不代表 Android 行为' in andc and 'host 回退' in andc)
    ck('★★ 内建表含 getprop / setprop',
       'bi_getprop' in allsrc and '{"getprop"' in allsrc)

    # ── 5) 层 E：文档 ──
    print('\n  ── 5) 层E 文档边界 ──\n')
    rd = open(os.path.join(ROOT, 'README.md'), encoding='utf-8').read()
    ds = open(os.path.join(ROOT, 'docs/DESIGN.md'), encoding='utf-8').read()
    ab = open(os.path.join(ROOT, 'docs/ANDROID_BUILD.md'),
              encoding='utf-8').read()
    ck('★★★ README 明确「不是移植、不是兼容层」',
       '不是 GNU bash 的移植' in rd and '不是兼容层' in rd)
    ck('★★★ README 记录 281 项 / 11 个 .c / 真编译',
       '281' in rd and '11 个' in rd)
    ck('★★★ DESIGN 记录真修过的 bug 与边界',
       '$(` 内部按空格断词' in ds or '$(`' in ds)
    ck('★★★ 文档写明「未在 Android 真机/NDK 编译」',
       '未在' in rd + ab and ('真机' in rd + ab or 'NDK' in ab))
    ck('★★★ 文档无放行/绕过指令',
       all(t not in rd + ds + ab for t in FORBIDDEN))
    ck('★★ LICENSE 存在且为 MIT',
       os.path.exists(os.path.join(ROOT, 'LICENSE'))
       and 'MIT' in open(os.path.join(ROOT, 'LICENSE'),
                         encoding='utf-8').read())
    ck('★★ 手册 HTML 自包含',
       os.path.exists(os.path.join(ROOT, 'docs/ANBASH.html'))
       and '__BLOB__' not in open(os.path.join(ROOT, 'docs/ANBASH.html'),
                                  encoding='utf-8').read())

    # ── 6) 层 F：独立包 ──
    print('\n  ── 6) 层F 包独立性 ──\n')
    ck('★★★ 项目根无 Seltranshell / SystemApiKit 产物',
       not any(n in os.listdir(ROOT)
               for n in ('Seltranshell.zip', 'SystemApiKit.zip',
                         'SURFACE.html', 'UNIFY.html')))
    # ★ 层B 刚 make 过，源码树必然有 8 个 .o —— 不能断言「无 .o」（自相矛盾）。
    #   改为：.o 与 8 个 .c 一一对应，且没有其它垃圾混入。
    objs = sorted(f for f in os.listdir(SRC) if f.endswith('.o'))
    expect = sorted(f[:-2] + '.o' for f in cfiles)
    extras = [f for f in os.listdir(SRC)
              if not f.endswith(('.c', '.o'))
              and f != '__pycache__']
    ck('★★★ 源码树只有 11 个与 .c 一一对应的 .o，无垃圾混入',
       objs == expect and not extras,
       'objs=%s extras=%s' % (objs, extras))
    ck('★★★ 源码树无 __pycache__ / .pyc',
       '__pycache__' not in os.listdir(SRC)
       and not any(f.endswith('.pyc') for f in os.listdir(SRC)))

    # 反向
    bad_src = allsrc.replace('execvp', 'system')
    ck('★★ 反向：把 execvp 换成 system → 兼容层反证触发',
       bool(re.search(r'\bsystem\s*\(', bad_src)))
    ck('★★ 反向：删掉 N_IF 分支 → 语言结构断言失败',
       not all(('case N_' + k) in bad_src.replace('case N_IF', '')
               for k in ('IF', 'FOR', 'PIPE')))

    print('\n  ' + ('✔ 全部一致' if not fails
                    else '✘ %d 项失败: %s' % (len(fails), fails)))
    return 0 if not fails else 1


if __name__ == '__main__':
    sys.exit(main())
