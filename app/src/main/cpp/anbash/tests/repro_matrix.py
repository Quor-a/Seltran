#!/usr/bin/env python3
"""真机形态复现矩阵：stdin=PIPE 保持打开（AnbashRunner 的 ProcessBuilder 形态）。

用法：python3 tests/repro_matrix.py [筛选子串]
每一项都带 6 秒超时护栏，超时即复现「挂死」。
"""
import os
import subprocess
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, 'anbash')
FILTER = sys.argv[1] if len(sys.argv) > 1 else ''

def run_argv(argv, data=None, hold_stdin=False, timeout=6, env=None):
    """真机形态：stdin=PIPE 且永不关闭（等价 AnbashRunner 的 ProcessBuilder）。"""
    e = os.environ.copy()
    if env:
        e.update(env)
    p = subprocess.Popen(argv, stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=e)
    if data is not None:
        p.stdin.write(data)
        p.stdin.flush()
        if not hold_stdin:
            p.stdin.close()
    # hold_stdin=True：p.stdin 保持打开，绝不 close —— 与 Kotlin 侧一致
    out_buf, err_buf = [], []
    def rd(f, buf):
        try:
            while True:
                d = f.read(4096)
                if not d:
                    break
                buf.append(d)
        except Exception:
            pass
    t1 = threading.Thread(target=rd, args=(p.stdout, out_buf), daemon=True)
    t2 = threading.Thread(target=rd, args=(p.stderr, err_buf), daemon=True)
    t1.start(); t2.start()
    try:
        rc = p.wait(timeout=timeout)
        st = 'OK'
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
        rc, st = -99, 'TIMEOUT'
    t1.join(1); t2.join(1)
    try:
        p.stdin.close()
    except Exception:
        pass
    return rc, b''.join(out_buf).decode('utf-8', 'replace'), \
        b''.join(err_buf).decode('utf-8', 'replace'), st

def show(tag, rc, out, err, st):
    mark = '☠' if st == 'TIMEOUT' else '✔'
    print('%s %-28s rc=%-4s out=%r err=%r' % (mark, tag, rc, out[:120], err[:120]))

def main():
    cases = []

    # ── A. heredoc ──
    hd3 = 'cat <<E > /tmp/hd_out\nlineA\nlineB\nlineC\nE\nwc -l < /tmp/hd_out\n'
    cases.append(('hd-inline-c', [BIN, '-c', hd3], None, True))
    with tempfile.NamedTemporaryFile('w', suffix='.sh', delete=False) as f:
        f.write(hd3)
        sh1 = f.name
    cases.append(('hd-script-file', [BIN, sh1], None, True))
    cases.append(('hd-script-source', [BIN, '-c', 'source ' + sh1], None, True))
    cases.append(('hd-script-dot', [BIN, '-c', '. ' + sh1], None, True))
    cases.append(('hd-stdin-pipe', [BIN], hd3.encode(), True))  # REPL 行模式
    with tempfile.NamedTemporaryFile('wb', suffix='.sh', delete=False) as f:
        f.write(hd3.replace('\n', '\r\n').encode())
        shc = f.name
    cases.append(('hd-script-crlf', [BIN, shc], None, True))
    hd_term_sp = 'cat <<E > /tmp/hd_out\nlineA\nE \nwc -l < /tmp/hd_out\n'
    cases.append(('hd-term-trailsp', [BIN, '-c', hd_term_sp], None, True))
    hd_noend = 'cat <<E > /tmp/hd_out\nlineA\nlineB\n'
    cases.append(('hd-no-terminator', [BIN, '-c', hd_noend], None, True))
    hd_in_fn = 'f(){ cat <<E > /tmp/hd_out\ninner1\ninner2\nE\n}\nf\nwc -l < /tmp/hd_out\n'
    cases.append(('hd-in-function', [BIN, '-c', hd_in_fn], None, True))
    hd_in_if = 'if true; then\ncat <<E > /tmp/hd_out\nia\nib\nE\nfi\nwc -l < /tmp/hd_out\n'
    cases.append(('hd-in-if', [BIN, '-c', hd_in_if], None, True))
    hd_tail = 'cat <<E | tr a-z A-Z\nabc\ndef\nE\n'
    cases.append(('hd-tail-pipe', [BIN, '-c', hd_tail], None, True))
    hd_two = 'cat <<E1 > /tmp/hd_o1\na\nb\nE1\ncat <<E2 > /tmp/hd_o2\nc\nd\ne\nE2\nwc -l < /tmp/hd_o1\nwc -l < /tmp/hd_o2\n'
    cases.append(('hd-two', [BIN, '-c', hd_two], None, True))
    hd_var = 'V=xyz\ncat <<E > /tmp/hd_out\nval=$V\n$(echo cmdsub)\nE\ncat /tmp/hd_out\n'
    cases.append(('hd-expand', [BIN, '-c', hd_var], None, True))
    # 管道喂脚本（cat f.sh | anbash 形态，stdin 写完即关）
    cases.append(('hd-pipe-stdin', [BIN], hd3.encode(), False))
    big = 'cat <<E > /tmp/hd_big\n' + ('x' * 131072) + '\nE\nwc -c < /tmp/hd_big\n'
    with tempfile.NamedTemporaryFile('w', suffix='.sh', delete=False) as f:
        f.write(big)
        shbig = f.name
    cases.append(('hd-big-script', [BIN, shbig], None, True))

    # ── B. wait ──
    cases.append(('wait-bg-echo', [BIN, '-c', 'echo s & wait; echo done'], None, True))
    cases.append(('wait-bg-sleep', [BIN, '-c', 'sleep 1 & echo no-wait-done; wait; echo wait-done'], None, True))
    cases.append(('wait-nojobs', [BIN, '-c', 'wait; echo done'], None, True))
    cases.append(('wait-pid', [BIN, '-c', 'sleep 1 & wait $!; echo done'], None, True))
    cases.append(('wait-multi', [BIN, '-c', 'sleep 1 & sleep 2 & wait; echo done'], None, True))
    cases.append(('wait-cmd1-cmd2', [BIN, '-c', 'sleep 1 & echo mid; wait; echo done'], None, True))

    # ── C. USR1 trap ──
    cases.append(('usr1-tail', [BIN, '-c', "trap 'echo x' USR1; kill -USR1 $$; echo done"], None, True))
    cases.append(('usr1-notail', [BIN, '-c', "trap 'echo x' USR1; kill -USR1 $$"], None, True))
    cases.append(('usr2-tail', [BIN, '-c', "trap 'echo x' USR2; kill -USR2 $$; echo done"], None, True))
    cases.append(('usr1-sleep', [BIN, '-c', "trap 'echo x' USR1; kill -USR1 $$; sleep 1; echo done"], None, True))
    cases.append(('usr1-dashs', [BIN, '-c', "trap 'echo x' USR1; kill -s USR1 $$; sleep 0.3; echo done"], None, True))
    cases.append(('usr1-num', [BIN, '-c', "trap 'echo x' USR1; kill -10 $$; sleep 0.3; echo done"], None, True))
    cases.append(('term-during', [BIN, '-c', "trap 'echo x' TERM; kill -TERM $$; sleep 1; echo done"], None, True))

    # ── D. 嵌套命令替换 ──
    cases.append(('nest-inner', [BIN, '-c', 'echo $(echo inner $(echo deep))'], None, True))
    cases.append(('nest-sibling', [BIN, '-c', 'echo $(echo A) $(echo B)'], None, True))
    cases.append(('nest-assign', [BIN, '-c', 'x=$(echo inner $(echo deep)); echo "[$x]"'], None, True))
    cases.append(('nest-multi', [BIN, '-c', 'echo $(echo A $(echo B) $(echo C))'], None, True))
    cases.append(('nest-3level', [BIN, '-c', 'echo $(echo 1 $(echo 2 $(echo 3)))'], None, True))
    cases.append(('nest-quoted', [BIN, '-c', 'echo "$(echo inner $(echo deep))"'], None, True))
    cases.append(('nest-embed', [BIN, '-c', 'echo a$(echo b$(echo c))d'], None, True))
    cases.append(('nest-inpipe', [BIN, '-c', 'echo $(echo A $(echo B)) | tr a-z A-Z'], None, True))

    n_ok = n_bad = 0
    for tag, argv, data, hold in cases:
        if FILTER and FILTER not in tag:
            continue
        rc, out, err, st = run_argv(argv, data=data, hold_stdin=hold)
        show(tag, rc, out, err, st)
        if st == 'TIMEOUT':
            n_bad += 1
        else:
            n_ok += 1
    print('\nOK/无超时 %d，超时 %d' % (n_ok, n_bad))

if __name__ == '__main__':
    main()
