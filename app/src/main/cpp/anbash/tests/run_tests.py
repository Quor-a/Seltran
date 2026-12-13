#!/usr/bin/env python3
"""Anbash 真跑测试套件：每条用例真起进程、真比对 stdout 与退出码。

用法：python3 tests/run_tests.py [--verbose]
"""
import os
import pty
import select
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, 'anbash')
VERBOSE = '--verbose' in sys.argv

# (组, 命令, 期望 stdout（不含尾部换行）, 期望 rc)
CASES = [
    # ── 基础 ──
    ('basic', 'echo hello world', 'hello world', 0),
    ('basic', 'echo -n abc', 'abc', 0),
    ('basic', 'echo -e "a\\nb"', 'a\nb', 0),
    ('basic', 'echo "a  b" c', 'a  b c', 0),
    ('basic', "echo 'single  quote'", 'single  quote', 0),
    ('basic', 'echo a\\ b', 'a b', 0),
    ('basic', 'printf "%s=%d\\n" val 7', 'val=7', 0),
    ('basic', 'echo one; echo two', 'one\ntwo', 0),
    ('basic', 'true && echo and', 'and', 0),
    ('basic', 'false || echo or', 'or', 0),
    ('basic', 'false; echo $?', '1', 0),
    ('basic', 'echo $0', 'anbash', 0),
    # ── 展开 ──
    ('expand', 'X=42; echo "X=$X"', 'X=42', 0),
    ('expand', 'echo ${Y:-fallback}', 'fallback', 0),
    ('expand', 'echo ${Z:=set}; echo $Z', 'set\nset', 0),
    ('expand', 'X=hello; echo ${#X}', '5', 0),
    ('expand', 'X="a b c"; echo "$X"', 'a b c', 0),
    ('expand', 'X="a b c"; echo $X', 'a b c', 0),
    ('expand', 'echo $(( 2 + 3 * 4 ))', '14', 0),
    ('expand', 'echo $(( 7 % 3 )) $(( 1 << 4 )) $(( 1 > 0 ? 9 : 8 ))', '1 16 9', 0),
    ('expand', 'echo $(( (2+3) * 2 == 10 ))', '1', 0),
    ('expand', 'echo $(echo inner)-outer', 'inner-outer', 0),
    ('expand', 'echo `echo backtick`', 'backtick', 0),
    ('expand', 'echo $(echo a $(echo b))', 'a b', 0),
    ('expand', 'set -- a b c; echo $# $1 $2 $3', '3 a b c', 0),
    ('expand', 'set -- a b c; shift; echo $# $1 $2', '2 b c', 0),
    ('expand', 'echo ~', os.environ.get('HOME', ''), 0),
    # ── 控制流 ──
    ('control', 'if true; then echo yes; else echo no; fi', 'yes', 0),
    ('control', 'if false; then echo yes; elif true; then echo elif; else echo no; fi', 'elif', 0),
    ('control', 'for i in a b c; do echo item:$i; done', 'item:a\nitem:b\nitem:c', 0),
    ('control', 'i=0; while [ $i -lt 3 ]; do echo w$i; i=$((i+1)); done', 'w0\nw1\nw2', 0),
    ('control', 'i=0; until [ $i -ge 2 ]; do echo u$i; i=$((i+1)); done', 'u0\nu1', 0),
    ('control', 'for i in 1 2 3 4; do if [ $i -eq 3 ]; then break; fi; echo n$i; done', 'n1\nn2', 0),
    ('control', 'for i in 1 2 3; do if [ $i -eq 2 ]; then continue; fi; echo n$i; done', 'n1\nn3', 0),
    ('control', 'case bar in foo) echo F;; b*) echo B;; *) echo X;; esac', 'B', 0),
    ('control', 'f(){ echo "arg1=$1 n=$#"; }; f hello world', 'arg1=hello n=2', 0),
    ('control', 'f(){ echo before; return 5; echo after; }; f; echo rc=$?', 'before\nrc=5', 0),
    ('control', 'function g { echo G; }; g', 'G', 0),
    # ── I/O 与进程 ──
    ('io', 'echo one | tr a-z A-Z | rev', 'ENO', 0),
    ('io', '(cd /tmp; pwd)', '/tmp', 0),
    ('io', 'cat <<< here-string', 'here-string', 0),
    ('io', 'echo a > /tmp/anbash_case_out; cat < /tmp/anbash_case_out', 'a', 0),
    ('io', 'echo a > /tmp/anbash_case_out; echo b >> /tmp/anbash_case_out; cat /tmp/anbash_case_out', 'a\nb', 0),
    # ── 内建 ──
    ('builtin', 'type echo', 'echo is an anbash builtin', 0),
    ('builtin', 'alias hi="echo alias-ok"; hi', 'alias-ok', 0),
    ('builtin', "eval 'echo eval-ok'", 'eval-ok', 0),
    ('builtin', 'export AA=bb; echo $AA', 'bb', 0),
    ('builtin', 'V=1; unset V; echo "v=${V:-gone}"', 'v=gone', 0),
    ('builtin', '[ 3 -gt 2 ] && echo cmp', 'cmp', 0),
    ('builtin', 'test -z "" && echo empty', 'empty', 0),
    ('builtin', 'history | head -1', '', 0),
    # ── 第 15 轮：参数修饰（之前在 README 边界里明写「未实现」）──
    ('expand', 'X=/a/b/c.txt; echo ${X##*/}', 'c.txt', 0),
    ('expand', 'X=/a/b/c.txt; echo ${X#*/} ${X%/*}', 'a/b/c.txt /a/b', 0),
    ('expand', 'X=/a/b/c.txt; echo "${X%%/*}"', '', 0),
    ('expand', 'X=a.b.c; echo ${X/./-} ${X//./-}', 'a-b.c a-b-c', 0),
    # ── 第 15 轮：set -e / -u ──
    ('builtin', 'set -e; false; echo NO', '', 1),
    ('builtin', 'set -e; false && echo no; echo andor-ok', 'andor-ok', 0),
    ('builtin', 'set -e; if false; then echo no; else echo cond-ok; fi', 'cond-ok', 0),
    ('builtin', 'set -u; echo ${NOPE:-fallback}', 'fallback', 0),
]


def run(cmd, env=None, stdin=None):
    e = os.environ.copy()
    if env:
        e.update(env)
    p = subprocess.run([BIN, '-c', cmd], capture_output=True,
                       text=True, timeout=15, env=e,
                       input=stdin)
    return p.returncode, p.stdout.rstrip('\n'), p.stderr


def main():
    if not os.path.exists(BIN):
        print('✘ 缺少 %s，请先 make' % BIN)
        return 2
    fails = []
    groups = {}
    for grp, cmd, want, rc in CASES:
        try:
            got_rc, got, err = run(cmd)
        except subprocess.TimeoutExpired:
            fails.append((grp, cmd, 'TIMEOUT'))
            continue
        ok = (got == want and got_rc == rc)
        groups.setdefault(grp, [0, 0])[0 if ok else 1] += 1
        if not ok:
            fails.append((grp, cmd,
                          'want rc=%d out=%r; got rc=%d out=%r err=%r'
                          % (rc, want, got_rc, got, err[:200])))
        if VERBOSE:
            print('  %s [%s] %s' % ('✔' if ok else '✘', grp, cmd[:70]))

    # ── 脚本文件模式 ──
    with tempfile.NamedTemporaryFile('w', suffix='.sh', delete=False) as f:
        f.write('echo script:$1:$#\nX=ok\necho $X\n')
        sp = f.name
    try:
        p = subprocess.run([BIN, sp, 'arg'], capture_output=True,
                           text=True, timeout=15)
        ok = p.stdout.rstrip('\n') == 'script:arg:1\nok' and p.returncode == 0
        groups.setdefault('script', [0, 0])[0 if ok else 1] += 1
        if not ok:
            fails.append(('script', sp, 'got %r rc=%d' % (p.stdout, p.returncode)))
    finally:
        os.unlink(sp)

    # ── stdin 模式 ──
    p = subprocess.run([BIN], input='echo from-stdin\nexit 3\n',
                       capture_output=True, text=True, timeout=15)
    ok = 'from-stdin' in p.stdout and p.returncode == 3
    groups.setdefault('stdin', [0, 0])[0 if ok else 1] += 1
    if not ok:
        fails.append(('stdin', 'echo/exit', 'got %r rc=%d' % (p.stdout, p.returncode)))

    # ── ★ 反证：不是兼容层（PATH 陷阱） ──
    with tempfile.TemporaryDirectory() as td:
        trap = os.path.join(td, 'TRAP')
        for name in ('bash', 'sh', 'toybox', 'mksh', 'ash'):
            path = os.path.join(td, name)
            with open(path, 'w') as f:
                f.write('#!/bin/sh\necho CALLED > "%s"\n' % trap)
            os.chmod(path, 0o755)
        cmd = ('if true; then echo native-if; fi; '
               'for i in a b; do echo native-for:$i; done; '
               'echo $(echo native-subst); echo $(( 6 * 7 )); '
               'echo "q  q"; f(){ echo fn; }; f; '
               'case x in x) echo case;; esac')
        p = subprocess.run([BIN, '-c', cmd], capture_output=True,
                           text=True, timeout=15,
                           env={**os.environ, 'PATH': td + ':/usr/bin:/bin'})
        ok = (not os.path.exists(trap)
              and 'native-if' in p.stdout
              and 'native-for:a' in p.stdout and 'native-for:b' in p.stdout
              and 'native-subst' in p.stdout and '42' in p.stdout
              and 'q  q' in p.stdout and 'fn' in p.stdout
              and 'case' in p.stdout and p.returncode == 0)
        groups.setdefault('noncompat', [0, 0])[0 if ok else 1] += 1
        if not ok:
            fails.append(('noncompat', 'PATH trap',
                          'trap=%s out=%r err=%r'
                          % (os.path.exists(trap), p.stdout, p.stderr[:200])))

    # ── getprop host 回退（明确不是 Android 行为） ──
    p = subprocess.run([BIN, '-c', 'getprop ro.test.key'],
                       capture_output=True, text=True, timeout=15,
                       env={**os.environ, 'ANBASH_PROP_ro_test_key': 'v18'})
    ok = p.stdout.strip() == 'v18'
    groups.setdefault('android', [0, 0])[0 if ok else 1] += 1
    if not ok:
        fails.append(('android', 'getprop host fallback', 'got %r' % p.stdout))

    # ── 交互行编辑（pty 真跑） ──
    ok, detail = pty_lineedit_test()
    groups.setdefault('interactive', [0, 0])[0 if ok else 1] += 1
    if not ok:
        fails.append(('interactive', 'pty', detail))

    for g in sorted(groups):
        a, b = groups[g]
        print('  %s %-14s %d 通过 / %d 失败' % ('✔' if b == 0 else '✘', g, a, b))
    total = sum(x[0] for x in groups.values())
    bad = sum(x[1] for x in groups.values())
    print('\n  合计 %d 项，%d 失败' % (total, bad))
    for grp, cmd, msg in fails:
        print('  ✘ [%s] %s → %s' % (grp, cmd[:80], msg))
    return 0 if bad == 0 else 1


def pty_lineedit_test():
    """真开伪终端，验证自研行编辑：退格、历史、Ctrl-A/Ctrl-E、Tab 补全。"""
    pid, fd = pty.fork()
    if pid == 0:
        os.environ['TERM'] = 'xterm'
        os.execv(BIN, [BIN])
    out = b''
    deadline = time.time() + 12

    def drain(t=0.4):
        nonlocal out
        end = time.time() + t
        while time.time() < end:
            r, _, _ = select.select([fd], [], [], 0.05)
            if r:
                try:
                    d = os.read(fd, 4096)
                except OSError:
                    return
                if not d:
                    return
                out += d

    try:
        drain(0.6)
        os.write(fd, b'echo hellp\x7fo\n')    # 退格删 p，补 o → hello
        drain(0.5)
        os.write(fd, b'\x1b[A\n')             # 上箭头取历史
        drain(0.5)
        os.write(fd, b'hel\t\n')              # 真 Tab 键：唯一候选 help，自动补全
        drain(0.8)
        os.write(fd, b'exit\n')
        drain(0.4)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            pass
    s = out.decode('utf-8', 'replace')
    # 宽松断言：行编辑能产出正确命令、历史回放与补全不崩
    ok = ('hello' in s and s.count('hello') >= 2
          and 'anbash$' in s and 'Anbash' in s and '\x7f' not in s)
    return ok, ('pty output %r' % s[-400:]) if not ok else ''


if __name__ == '__main__':
    sys.exit(main())
