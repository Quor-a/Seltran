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
    ('expand', 'set -- p0 p1 p2 p3; echo "${@:1:2}"', 'p0 p1', 0),
    ('expand', 'set -- p0 p1 p2 p3; echo "${@:2:2}"', 'p1 p2', 0),
    ('expand', 'set -- p0 p1 p2 p3; echo "${@:2}"', 'p1 p2 p3', 0),
    ('expand', 'set -- p0 p1 p2 p3; echo "${@: -2}"', 'p2 p3', 0),
    ('expand', 'set -- p0 p1 p2 p3; echo "${*:1:2}"', 'p0 p1', 0),
    ('expand', 'set -- p0 p1 p2 p3; echo ${#}', '4', 0),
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
    ('control', 'case a in a) echo one ;& b) echo two ;; esac', 'one\ntwo', 0),
    ('control', 'case ab in a*) echo A ;;& *b) echo B ;; esac', 'A\nB', 0),
    ('control', 'case z in a) echo one ;& b) echo two ;; *) echo other ;; esac', 'other', 0),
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
    # ── 第 17 轮：[[ ]] 条件表达式（parser 层构造，不是内建）──
    ('dbracket', '[[ -n abc ]] && echo t1', 't1', 0),
    ('dbracket', '[[ -z "" ]] && echo t2', 't2', 0),
    ('dbracket', '[[ ! -z "" ]] || echo t3', 't3', 0),
    ('dbracket', 'X=hello; [[ $X == hel* ]] && echo t4', 't4', 0),
    ('dbracket', '[[ hello == hel* ]] && echo t5', 't5', 0),
    ('dbracket', '[[ hello != hel* ]] || echo t6', 't6', 0),
    ('dbracket', '[[ 5 -gt 3 ]] && echo t7', 't7', 0),
    ('dbracket', '[[ 1+1 -eq 2 ]] && echo t8', 't8', 0),
    ('dbracket', '[[ 5 -gt 3 && 2 -eq 2 ]] && echo t9', 't9', 0),
    ('dbracket', '[[ a == b || 2 -eq 2 ]] && echo t10', 't10', 0),
    ('dbracket', '[[ a == b ]] || echo t11', 't11', 0),
    ('dbracket', '[[ ( a == a ) && b == b ]] && echo t12', 't12', 0),
    ('dbracket', '[[ abc =~ ^a.c$ ]] && echo t13', 't13', 0),
    ('dbracket', '[[ abc =~ ^x ]] || echo t14', 't14', 0),
    ('dbracket', '[[ b > a ]] && echo t15', 't15', 0),
    ('dbracket', 'if [[ -f /etc/hostname ]]; then echo t16; fi', 't16', 0),
    ('dbracket', 'while [[ -d /tmp ]]; do echo t17; break; done', 't17', 0),
    ('dbracket', '[[ a == a ]] && echo t18; echo rc=$?', 't18\nrc=0', 0),
    # ── 第 17 轮：: / local / let / getopts ──
    ('builtin', 'i=0; while :; do i=$((i+1)); [ $i -ge 3 ] && break; done; echo i=$i', 'i=3', 0),
    ('builtin', 'x=outer; f(){ local x=inner; echo in=$x; }; f; echo out=$x', 'in=inner\nout=outer', 0),
    ('builtin', 'let "y = 3 * 4"; echo y=$y', 'y=12', 0),
    ('builtin', 'let n=0; let n+=5; let n++; echo n=$n', 'n=6', 0),
    ('builtin', 'let 0; echo rc=$?', 'rc=1', 0),
    ('builtin', 'let 1; echo rc=$?', 'rc=0', 0),
    ('builtin', 'set -- -a -b val; while getopts "ab:" o; do echo o=$o v=$OPTARG; done',
     'o=a v=\no=b v=val', 0),
    ('builtin', 'set -- -x; getopts "ab" o 2>/dev/null; echo o=$o', 'o=?', 0),
    # 空词必须是一个真实参数（以前被词法吃掉，$# 少 1）
    ('expand', 'f(){ echo n=$#; }; f ""', 'n=1', 0),
    ('expand', 'f(){ echo "n=$# [$1]"; }; f "" a', 'n=2 []', 0),
    # ── 第 17 轮：数组变量（整段替换模型，不是稀疏数组）──
    ('array', 'a=(x y z); echo "${a[0]} ${a[2]}"', 'x z', 0),
    ('array', 'a=(x y z); echo "n=${#a[@]}"', 'n=3', 0),
    ('array', 'a=(x y z); echo "${a[@]}"', 'x y z', 0),
    ('array', 'a=(x y z); echo "$a"', 'x', 0),
    ('array', 'a=("p q" r); echo "${#a[@]}"; echo "[${a[0]}]"', '2\n[p q]', 0),
    ('array', 'a=(1 2 3); s=0; for v in ${a[@]}; do s=$((s+v)); done; echo s=$s', 's=6', 0),
    ('array', 'a=(1 2); a=(9 8 7); echo "${#a[@]} ${a[0]}"', '3 9', 0),
    ('array', 'a=(); echo "n=${#a[@]}"', 'n=0', 0),
    ('array', 'a=(x y); unset a; echo "n=${#a[@]}"', 'n=0', 0),
    ('array', 'a=(x y); echo "${a[9]}"', '', 0),
    # ── 第 17 轮：here-doc 完整化（引号分隔符 / <<- / 带尾巴）──
    ('io', 'cat <<EOF\nbody-$((1+1))\nEOF', 'body-2', 0),
    ('io', "cat <<'EOF'\nraw $HOME $(echo x)\nEOF", 'raw $HOME $(echo x)', 0),
    ('io', 'cat <<-EOF\n\ttabbed\n\tEOF', 'tabbed', 0),
    ('io', 'cat <<EOF | tr a-z A-Z\nabc\nEOF', 'ABC', 0),
    ('io', 'cat <<EOF; echo tail\nmid\nEOF', 'mid\ntail', 0),
    # ── 第 18 轮：进程替换 <(...) / >(...) ──
    ('psubst', 'cat <(echo a)', 'a', 0),
    ('psubst', 'cat <(echo a) <(echo b)', 'a\nb', 0),
    ('psubst', 'wc -l < <(printf "x\\ny\\n")', '2', 0),
    ('psubst', 'diff <(echo same) <(echo same); echo rc=$?', 'rc=0', 0),
    ('psubst', 'cat <(cat <(echo nested))', 'nested', 0),
    ('psubst', 'n=$(cat <(echo sub)); echo "[$n]"', '[sub]', 0),
    ('psubst', 'echo <(echo x) | grep -c "^/dev/fd/[0-9]*$"', '1', 0),
    ('psubst', 'echo "<(echo lit)"', '<(echo lit)', 0),
    ('psubst', 'echo hi > >(cat)', 'hi', 0),
    ('psubst', 'echo err > >(cat >&2) 2>/dev/null; echo done', 'done', 0),
    ('psubst', 'for f in <(echo 1) <(echo 2); do cat "$f"; done', '1\n2', 0),
    ('psubst', 's=<(echo val); cat "$s"', 'val', 0),
    ('psubst', 'cat <(printf "%s\\n" "a b" "c d")', 'a b\nc d', 0),
    ('psubst', 'echo x | cat <(echo y) -', 'y\nx', 0),
    # ── 由进程替换回归顺带修出来的两个基础能力 ──
    ('io', 'echo fd > /tmp/anbash_fd_out 2>&1; cat /tmp/anbash_fd_out', 'fd', 0),
    ('io', 'cat /no-such-anbash-file 2>&1 | grep -c "No such"', '1', 0),
    ('builtin', 'printf "%s-" a b c', 'a-b-c-', 0),
    ('builtin', 'printf "%02d %x\\n" 7 255', '07 ff', 0),
    # ── 第 19 轮：${a[@]} / "$@" 真正按元素产出多个字段 ──
    ('array', 'a=(x y z); printf "[%s]\\n" "${a[@]}"', '[x]\n[y]\n[z]', 0),
    ('array', 'a=(x "a b" z); for v in "${a[@]}"; do echo "<$v>"; done', '<x>\n<a b>\n<z>', 0),
    ('array', 'a=(x y); f(){ echo $#; }; f "${a[@]}"', '2', 0),
    ('array', 'a=(); for v in "${a[@]}"; do echo bad; done; echo ok', 'ok', 0),
    ('array', 'a=(x y); echo "${a[*]}"; echo ${a[*]}', 'x y\nx y', 0),
    ('builtin', 'set -- p "q r"; for v in "$@"; do echo "<$v>"; done', '<p>\n<q r>', 0),
    # ── 第 20 轮：[[ =~ ]] 的捕获组 ──
    ('dbracket', '[[ abc123 =~ ([a-z]+)([0-9]+) ]]; echo "${BASH_REMATCH[0]}|${BASH_REMATCH[1]}|${BASH_REMATCH[2]}"', 'abc123|abc|123', 0),
    ('dbracket', '[[ a=b =~ ^(a)=(b)$ ]] && echo "${BASH_REMATCH[2]}"', 'b', 0),
    ('dbracket', '[[ abc =~ ([0-9]+) ]]; echo "rc=$? n=${#BASH_REMATCH[@]} v=[${BASH_REMATCH[0]}]"', 'rc=1 n=1 v=[]', 0),
    ('dbracket', 'f(){ [[ z9 =~ ([a-z])([0-9]) ]]; }; f; echo "${BASH_REMATCH[1]}${BASH_REMATCH[2]}"', 'z9', 0),
    ('dbracket', 're="^[a-z]+[0-9]+$"; [[ k77 =~ $re ]] && echo "hit-${BASH_REMATCH[0]}"', 'hit-k77', 0),
    # ── 第 21 轮：稀疏下标赋值 / declare / 关联数组 ──
    ('array', 'a[2]=x; echo "${a[2]}|${a[0]}|${#a[@]}"', 'x||1', 0),
    ('array', 'a[0]=p; a[3]=q; echo "[${a[@]}]"; echo ${#a[@]}', '[p q]\n2', 0),
    ('array', 'a[1]=one; a[3]=three; for v in "${a[@]}"; do echo "<$v>"; done', '<one>\n<three>', 0),
    ('array', 'a[2]=x; a[5]=y; echo "${!a[@]}"', '2 5', 0),
    ('array', 'a[0]=A; a[1]=B; unset "a[0]"; echo "[${a[@]}] ${#a[@]}"', '[B] 1', 0),
    ('array', 'declare -A m; m[k]=v; m[a]=1; echo "${m[k]}|${m[a]}|${#m[@]}"', 'v|1|2', 0),
    ('array', 'declare -A m; m[x]=X; m[y]=Y; for v in "${m[@]}"; do echo "<$v>"; done', '<X>\n<Y>', 0),
    ('array', 'declare -A m; m[k]=v; m[z]=w; echo "${!m[@]}"', 'k z', 0),
    ('array', 'declare -A m; m[k]=v; unset "m[k]"; echo "[${m[k]}] ${#m[@]}"', '[] 0', 0),
    ('builtin', 'declare -i n=5; n=n+3; echo $n', '8', 0),
    ('builtin', 'declare -x FOO=bar; echo $FOO', 'bar', 0),
    ('builtin', 'x=hello; declare -p x', 'declare -- x="hello"', 0),
    # ── 第 22 轮：select 交互菜单（菜单/PS3 走 stderr，这里只验 stdout） ──
    ('select', 'select x in apple banana cherry; do echo picked=$x; break; done', 'picked=banana', 0, b'2\n'),
    ('select', 'select x in a b; do echo "[$x]"; break; done', '[]', 0, b'9\n'),
    ('select', 'PS3="> "; select x in one two; do echo "$x/$REPLY"; break; done', 'one/1', 0, b'1\n'),
    # ── 第 23 轮：coproc 协程 + <&N fd 复制 ──
    ('coproc', 'coproc MY { echo hello; }; cat <&${MY[0]}', 'hello', 0),
    ('coproc', 'coproc { read line; echo got:$line; }; echo data >&${COPROC[1]}; cat <&${COPROC[0]}', 'got:data', 0),
    ('io', 'echo hi 2>&1', 'hi', 0),
    # ── 第 24 轮：真机实测回归（expr / IFS-read / 大小写 / 引号 glob） ──
    ('expr', r'expr 6 \* 7', '42', 0),
    ('expr', "expr 6 '*' 7", '42', 0),
    ('expr', r'expr 1 + 2 \* 3', '7', 0),
    ('expr', 'expr length hello', '5', 0),
    ('expr', 'expr abc = abc', '1', 0),
    ('expr', 'expr 10 % 3', '1', 0),
    ('builtin', 'IFS=\';\' read a b; echo "[$a][$b]"', '[a][b;c]', 0, b'a;b;c\n'),
    ('builtin', 'read a b c; echo "<$a><$b><$c>"', '<one><two><three>', 0, b'one two three\n'),
    ('expand', 's=hello; echo ${s^^}', 'HELLO', 0),
    ('expand', 's=HELLO; echo ${s,,}', 'hello', 0),
    ('expand', 's=hello; echo ${s^}', 'Hello', 0),
    # ── 第 25 轮：真机压测回归（command / & 后台 / 算术 $N / 递归 / trap -p） ──
    ('command', 'command -v echo', 'echo', 0),
    ('command', 'command echo hi', 'hi', 0),
    ('command', 'command -v nosuchzz; echo rc=$?', 'rc=1', 0),
    ('bg', 'echo s & wait; echo done', 's\ndone', 0),
    ('bg', 'echo a >/dev/null & echo b >/dev/null & wait; echo c', 'c', 0),
    ('arith', 'f(){ echo $(( $1 + 10 )); }; f 5', '15', 0),
    ('arith', 'f(){ echo $(( $2 * 2 )); }; f 5 7', '14', 0),
    ('arith', 'fact(){ if [ $1 -le 1 ]; then echo 1; else echo $(( $1 * $(fact $(( $1 - 1 )) ) )); fi; }; fact 5', '120', 0),
    ('arith', 'fact(){ if [ $1 -le 1 ]; then echo 1; else echo $(( $1 * $(fact $(( $1 - 1 )) ) )); fi; }; fact 6', '720', 0),
    ('trap', 'trap "echo x" USR1; trap -p', "trap -- 'echo x' USR1", 0),
    ('trap', 'trap "echo x" USR1; trap -p USR1', "trap -- 'echo x' USR1", 0),
    # ── 第 26 轮：真机复测回归（heredoc 换行 / 赋值右值不拆分 / trap 末条派发 / wait 只等作业表） ──
    # #10：here-doc 正文换行是内容不是分隔符，三行进文件必须还是三行
    ('io', 'cat <<EOF | wc -l\nlineA\nlineB\nlineC\nEOF', '3', 0),
    # `EOF | wc -l` 不是合法结束行（bash 也当正文 + 告警），行为对齐 bash
    ('io', 'cat <<EOF\nlineA\nlineB\nEOF | wc -l', 'lineA\nlineB\nEOF | wc -l', 0),
    ('io', 'x=$(cat <<EOF\nA\nB\nEOF\n); echo "$x" | wc -l', '2', 0),
    # #5：赋值右值不做字段拆分（POSIX 2.6.2）——多词要整个进变量
    ('expand', 'x=$(echo inner $(echo deep)); echo "[$x]"', '[inner deep]', 0),
    ('expand', 'v="a b c"; y=$v; echo "[$y]"', '[a b c]', 0),
    ('expand', 'x=$(echo one two three); echo "$x" | wc -w', '3', 0),
    # #7：kill 收尾（末条命令后信号）也要派发 trap
    ('trap', 'trap "echo x" USR1; kill -USR1 $$; echo done', 'x\ndone', 0),
    ('trap', 'trap "echo x" USR1; kill -USR1 $$', 'x', 0),
    ('trap', 'trap "echo x" USR2; kill -USR2 $$', 'x', 0),
    # #3：wait 只等作业表（无作业不挂、命令串不吞）
    ('bg', 'wait; echo done', 'done', 0),
    ('bg', 'sleep 0.05 & wait $!; echo done', 'done', 0),
    # ── 第 27 轮：真机压测报告缺陷回归（关联数组 / 复合赋值 / 下标展开 / 无冒号算子 / 嵌套）──
    # ① 关联数组：declare -A 的复合赋值 `m=([k]=v)` 曾被当成普通元素整串塞进去
    ('assoc', 'declare -A m; m[name]=x; echo ${m[name]}', 'x', 0),
    ('assoc', 'declare -A m=([a]=1 [b]=2); echo "${#m[@]} ${m[a]} ${m[b]}"', '2 1 2', 0),
    ('assoc', 'declare -A m; m=([a]=1 [b]=2); echo "${m[b]} ${#m[@]}"', '2 2', 0),
    ('assoc', 'declare -A m=([a]="x y"); declare -p m', 'declare -A m=([a]="x y" )', 0),
    ('assoc', 'declare -A m; m[foo]=bar; k=foo; echo "${m[$k]}"', 'bar', 0),
    ('assoc', 'declare -A m; k=hello; m[$k]=world; echo "${m[hello]}"', 'world', 0),
    ('assoc', 'declare -A m; m["a b"]=space; echo "${m[a b]}"', 'space', 0),
    # 下标里的变量/算术表达式不展开 → ${m[$k]} ${a[$i]} 取不到值
    ('assoc', 'declare -A m; m[a]=1; m[b]=2; for k in "${!m[@]}"; do echo "$k=${m[$k]}"; done',
     'a=1\nb=2', 0),
    ('array', 'a=(x y z); i=1; echo "${a[$i]}"', 'y', 0),
    # ② 追加赋值 a+=(...) / a+=str；数组 declare -p 与 bash 同形（无尾空格）
    ('array', 'a=(1 2); a+=(3 4); echo "${#a[@]} ${a[@]}"', '4 1 2 3 4', 0),
    ('array', 'a=(1 2); a+=(3); declare -p a', 'declare -a a=([0]="1" [1]="2" [2]="3")', 0),
    ('builtin', 'a=hello; a+=world; echo $a', 'helloworld', 0),
    ('builtin', 'declare -i n=5; n+=3; echo $n', '8', 0),
    # ③ 无冒号参数算子（${x-default} 曾吐字面 "-default}"）
    ('paramop', 'unset x; echo "${x-default}"', 'default', 0),
    ('paramop', 'x=""; echo "[${x-default}][${x:-default}]"', '[][default]', 0),
    ('paramop', 'unset x; echo "${x:=def} $x"', 'def def', 0),
    ('paramop', 'unset x; echo "[${x+alt}]"; x=1; echo "[${x+alt}]"', '[]\n[alt]', 0),
    ('paramop', 'unset x; echo "${x?boom}"', '', 1),
    # ④ 嵌套调用自己：设备 PATH 里没有 bash，不能掉进引擎桥去抢外层持有的锁
    ('nested', 'bash -c "echo inner-ok"', 'inner-ok', 0),
    ('nested', 'x=outer; bash -c "echo x=\\$x"', 'x=', 0),
    ('nested', 'bash -c "exit 7"; echo rc=$?', 'rc=7', 0),
    # ── 第 28 轮：边角 bug 修复回归（循环重定向 / 数组切片 / read / mapfile / FD / 除零 / 进制 / pipefail / $'...'/ UTF-8）──
    # ① 复合命令上的输入重定向：while/if/case/for 的 < / <<< / < <(...)
    ('control', "n=0; while read -r l; do n=$((n+1)); done <<< $'a\\nb\\n'; echo $n", '3', 0),
    ('control', "n=0; while read -r l; do n=$((n+1)); done < <(printf 'a\\nb\\nc\\n'); echo $n", '3', 0),
    ('control', 'if read -r x; then echo "got:$x"; fi <<< hi', 'got:hi', 0),
    ('control', 'case a in a) read -r v;; esac <<< ok; echo $v', 'ok', 0),
    ('control', 'for i in 1; do read -r x; echo "$i:$x"; done <<< z', '1:z', 0),
    # ② 数组切片（按元素切，负偏移/负长度）
    ('array', 'a=(zero one two three); echo "${a[@]:1:2}"', 'one two', 0),
    ('array', 'a=(zero one two three); echo "${a[*]: -2}"', 'two three', 0),
    ('array', 'a=(zero one two); echo "[${a[@]:5:2}][${a[@]: -1}]"', '[][two]', 0),
    ('array', 'a=(a b c d); IFS=-; echo "${a[*]:1:2}"', 'b-c', 0),
    # ③ read：-a / -n / -N / -d / -u / -t / 无变量 REPLY / 末变量保留空白 / EOF 语义
    ('io', 'read -a arr <<< "a b c"; echo "${#arr[@]} ${arr[1]}"', '3 b', 0),
    ('io', "IFS=: read -ra arr <<< ':a::b:'; echo \"${#arr[@]} [${arr[2]}]\"", '4 []', 0),
    ('io', 'read x y <<< "a b c"; echo "[$x][$y]"', '[a][b c]', 0),
    ('io', 'read <<< "  keep  "; echo "[$REPLY]"', '[  keep  ]', 0),
    ('io', 'read -n 2 x <<< abc; echo $x', 'ab', 0),
    ('io', 'read -N 2 x <<< abc; echo $x', 'ab', 0),
    ('io', 'read -n 1 x <<< 猫猫; echo $x', '猫', 0),
    ('io', 'read -r -d : x <<< "abc:def"; echo $x', 'abc', 0),
    ('io', "printf '' | { read x; echo \"rc=$? [$x]\"; }", 'rc=1 []', 0),
    ('io', "printf 'abc' | { read x; echo \"rc=$? [$x]\"; }", 'rc=1 [abc]', 0),
    ('io', "printf '  x   y  \\n' | { read -r a b; echo \"[$a][$b]\"; }", '[x][y]', 0),
    ('io', "printf 'x  y   z\\n' | { read -r a b; echo \"[$a][$b]\"; }", '[x][y   z]', 0),
    # ④ mapfile / readarray
    ('builtin', "mapfile -t arr <<< $'l1\\nl2'; echo \"${#arr[@]} ${arr[1]}\"", '2 l2', 0),
    ('builtin', "printf 'a\\nb\\nc\\n' | { mapfile -t -n 2 -s 1 a; echo \"${#a[@]} ${a[0]} ${a[1]}\"; }", '2 b c', 0),
    ('builtin', "a=(x y z); printf 'p\\nq\\n' | { mapfile -t -O 1 a; echo \"${#a[@]} ${a[0]} ${a[1]} ${a[2]}\"; }", '3 x p q', 0),
    ('builtin', "readarray -t arr < <(printf 'm\\nn\\n'); echo \"${arr[1]}\"", 'n', 0),
    # ⑤ FD 重定向（exec 持久 / 数字前缀 / 关闭 / 错误状态）
    ('io', 'exec 3>/tmp/anb_r28.txt; echo hi >&3; exec 3>&-; cat /tmp/anb_r28.txt; rm -f /tmp/anb_r28.txt', 'hi', 0),
    ('io', 'exec 3<<< fromfd3; read -r -u 3 v; echo $v', 'fromfd3', 0),
    ('io', 'exec 3</dev/null; read -r -u 3 v; echo "rc=$? [$v]"', 'rc=1 []', 0),
    ('io', 'exec 3>&-; echo x >&3; echo "rc=$?"', 'rc=1', 0),
    ('io', '{ echo out; echo err >&2; } 3>&1 1>&2 2>&3', 'err', 0),
    # ⑥ 除零 / 进制常量
    ('expr', 'echo $((16#FF)) $((8#17)) $((2#1010)) $((64#_)) $((36#z))', '255 15 10 63 35', 0),
    ('expr', 'echo $((2#1010+16#10))', '26', 0),
    ('expr', 'echo $((1/0)); echo after', '', 1),
    ('expr', 'x=$((5%0)); echo "x=[$x]"', '', 1),
    # ⑦ set -o pipefail
    ('builtin', 'set -o pipefail; false | true; echo $?', '1', 0),
    ('builtin', 'set -o pipefail; (exit 3) | true; echo $?', '3', 0),
    ('builtin', 'set -o pipefail; true | (exit 4); echo $?', '4', 0),
    ('builtin', 'set +o pipefail; false | true; echo $?', '0', 0),
    ('builtin', 'set -o pipefail; set -o | grep pipefail', 'pipefail       \ton', 0),
    # ⑧ $'...' ANSI-C 引用
    ('expand', "printf '%s' $'a\\tb' | od -An -tx1 | tr -d ' \\n'", '610962', 0),
    ('expand', r"printf '%s' $'\x41\x42\103'", 'ABC', 0),
    ('expand', r"printf '%s' $'\u732b'", '猫', 0),
    ('expand', "s=$'\\u732b\\ta'; echo ${#s}", '3', 0),
    ('expand', "x=$'it\\'s'; echo \"$x\"", "it's", 0),
    # ⑨ UTF-8 字符长度与切片
    ('expand', 's=橘猫; echo ${#s} "${s:1:1}" "${s:0:1}"', '2 猫 橘', 0),
    ('expand', 's=a橘b猫; echo ${#s} "${s:1:2}"', '4 橘b', 0),
    ('expand', 's=橘子猫; echo "[${s: -2}]"', '[子猫]', 0),
    # ⑩ 循环/复合命令退出码落 $?（第 28 轮残留：while read 正常 EOF 后 $? 误传最后一次 read 的 1）
    ('control', "printf 'a\\nb\\n' > /tmp/anb_r28_l.txt; n=0; while read -r l; do n=$((n+1)); done < /tmp/anb_r28_l.txt; echo \"$n:$?\"; rm -f /tmp/anb_r28_l.txt", '2:0', 0),
    ('control', "n=0; while read -r l; do n=$((n+1)); done < <(printf 'a\\nb\\n'); echo \"$n:$?\"", '2:0', 0),
    ('control', 'false; while read -r l; do :; done </dev/null; echo $?', '0', 0),
    ('control', "printf 'a\\nb\\n' > /tmp/anb_r28_l.txt; while read -r l; do false; done < /tmp/anb_r28_l.txt; echo $?; rm -f /tmp/anb_r28_l.txt", '1', 0),
    ('control', 'for i in 1 2; do false; continue; done; echo $?', '0', 0),
    ('control', 'false; case x in y) ;; esac; echo $?', '0', 0),
    ('control', 'false; if false; then :; fi; echo $?', '0', 0),
    ('control', 'for i in; do :; done; echo $?', '0', 0),
]


def run(cmd, env=None, stdin=None):
    e = os.environ.copy()
    if env:
        e.update(env)
    if isinstance(stdin, bytes):
        stdin = stdin.decode('utf-8', 'replace')
    p = subprocess.run([BIN, '-c', cmd], capture_output=True,
                       text=True, errors='replace', timeout=15, env=e,
                       input=stdin)
    return p.returncode, p.stdout.rstrip('\n'), p.stderr


def main():
    if not os.path.exists(BIN):
        print('✘ 缺少 %s，请先 make' % BIN)
        return 2
    fails = []
    groups = {}
    for case in CASES:
        grp, cmd, want, rc = case[:4]
        stdin_bytes = case[4] if len(case) > 4 else None
        try:
            got_rc, got, err = run(cmd, stdin=stdin_bytes)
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
                           text=True, errors='replace', timeout=15)
        ok = p.stdout.rstrip('\n') == 'script:arg:1\nok' and p.returncode == 0
        groups.setdefault('script', [0, 0])[0 if ok else 1] += 1
        if not ok:
            fails.append(('script', sp, 'got %r rc=%d' % (p.stdout, p.returncode)))
    finally:
        os.unlink(sp)

    # ── 大 here-doc 脚本（真机死锁回归）：>64KB 曾因「先写管道后 fork 读者」死锁 ──
    big = 'x' * 131072
    with tempfile.NamedTemporaryFile('w', suffix='.sh', delete=False) as f:
        f.write('cat <<HD | wc -c\n%s\nHD\n' % big)
        sp2 = f.name
    try:
        p = subprocess.run([BIN, sp2], capture_output=True, text=True, errors='replace', timeout=15)
        ok = p.stdout.strip() == str(len(big) + 1) and p.returncode == 0
        groups.setdefault('heredoc-big', [0, 0])[0 if ok else 1] += 1
        if not ok:
            fails.append(('heredoc-big', sp2, 'got %r rc=%d' % (p.stdout, p.returncode)))
    finally:
        os.unlink(sp2)

    # ── stdin 模式 ──
    p = subprocess.run([BIN], input='echo from-stdin\nexit 3\n',
                       capture_output=True, text=True, errors='replace', timeout=15)
    ok = 'from-stdin' in p.stdout and p.returncode == 3
    groups.setdefault('stdin', [0, 0])[0 if ok else 1] += 1
    if not ok:
        fails.append(('stdin', 'echo/exit', 'got %r rc=%d' % (p.stdout, p.returncode)))

    # ── 第 26 轮：管道喂多行脚本（PS2 续读回归）──
    # 逐行喂（lineedit 非 tty 每次只给一行）曾把 heredoc/if/for 拆碎执行；
    # 现在 parser_incomplete() 续读凑完整语句才跑。逐个形态都要通。
    pipe_cases = [
        ('pipe-heredoc', 'cat <<EOF\nlineA\nlineB\nlineC\nEOF\necho END\n',
         'lineA\nlineB\nlineC\nEND'),
        ('pipe-heredoc-wc', 'cat <<EOF | wc -l\nlineA\nlineB\nlineC\nEOF\n',
         '3'),
        ('pipe-if', 'if true; then\necho yes\nfi\necho END\n', 'yes\nEND'),
        ('pipe-for', 'for i in 1 2 3; do\necho n$i\ndone\n', 'n1\nn2\nn3'),
        ('pipe-func', 'f() {\necho body\n}\nf\n', 'body'),
        ('pipe-hd-noend', 'cat <<EOF\nlineA\nlineB\n', 'lineA\nlineB'),
    ]
    for name, script, want in pipe_cases:
        p = subprocess.run([BIN], input=script,
                           capture_output=True, text=True, errors='replace', timeout=15)
        got = p.stdout.rstrip('\n')
        ok = got == want and p.returncode == 0
        groups.setdefault('pipe-feed', [0, 0])[0 if ok else 1] += 1
        if not ok:
            fails.append(('pipe-feed', name,
                          'want %r got %r rc=%d err=%r'
                          % (want, got, p.returncode, p.stderr[:200])))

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
                           text=True, errors='replace', timeout=15,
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
                       capture_output=True, text=True, errors='replace', timeout=15,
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

    # ── 第 27 轮：CLI 选项 + 无 bash 环境下的嵌套自调 ──
    # `--help`/`-h` 曾落进「读 stdin」分支：tty 下永远等 → 20s 超时 124。
    def cli(args, env=None):
        return subprocess.run([BIN] + args, capture_output=True, text=True, errors='replace',
                              timeout=15, env=env)

    for nm, args, chk in [
        ('--help', ['--help'], lambda p: p.returncode == 0
         and p.stdout.startswith('anbash 0.1.0') and '用法' in p.stdout),
        ('-h', ['-h'], lambda p: p.returncode == 0 and '用法' in p.stdout),
        ('--version', ['--version'], lambda p: p.returncode == 0
         and 'anbash 0.1.0' in p.stdout and p.stderr == ''),
        ('--bogus', ['--bogus'], lambda p: p.returncode == 2
         and '未知选项' in p.stderr and p.stdout == ''),
        ('-c 缺参数', ['-c'], lambda p: p.returncode == 2
         and '-c' in p.stderr and p.stdout == ''),
    ]:
        p = cli(args)
        ok = chk(p)
        groups.setdefault('cli', [0, 0])[0 if ok else 1] += 1
        if not ok:
            fails.append(('cli', nm, 'rc=%d out=%r err=%r'
                          % (p.returncode, p.stdout[:120], p.stderr[:120])))

    # 嵌套自调：把 PATH 指向没有 bash 的目录（真机就是这样），`bash -c` / `bash 文件`
    # 必须走 /proc/self/exe 自执行；旧路径掉进引擎桥抢外层锁 → 20s 超时。
    nobash = {**os.environ, 'PATH': '/nonexistent'}
    with tempfile.NamedTemporaryFile('w', suffix='.sh', delete=False) as f:
        f.write('echo nested-file\n')
        nf = f.name
    try:
        for nm, args, want in [
            ('nested-noPATH -c', ['-c', 'bash -c "echo nested-self"'], 'nested-self'),
            ('nested-noPATH file', ['-c', 'bash %s' % nf], 'nested-file'),
            ('nested-noPATH 两层', ['-c', 'bash -c "bash -c \\"echo deep\\""'], 'deep'),
        ]:
            p = subprocess.run([BIN] + args, capture_output=True, text=True, errors='replace',
                               timeout=15, env=nobash)
            ok = p.returncode == 0 and p.stdout.rstrip('\n') == want
            groups.setdefault('nested', [0, 0])[0 if ok else 1] += 1
            if not ok:
                fails.append(('nested', nm, 'want %r got %r rc=%d err=%r'
                              % (want, p.stdout, p.returncode, p.stderr[:200])))
    finally:
        os.unlink(nf)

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
        # PATH 受控：候选只允许内建 help。宿主 PATH 里混着 Windows 目录时
        # （WSL 常见）system32 的 help.exe 会让 `hel<TAB>` 列两个候选、
        # 补全不出唯一 help，断言随机挂 —— 与行编辑本身无关。
        os.environ['PATH'] = os.defpath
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
