#!/usr/bin/env bash
# Anbash 第 16 轮能力的桌面用例：here-doc << 与 trap
#
# 为什么要这个：完整 anbash 在 Windows 宿主机编不了（缺 fnmatch.h / termios.h /
# sys-wait.h，且 fork/pipe 等 POSIX 调用不存在）。若因此「只做 NDK 交叉编译」，
# 就等于拿编译通过当验证 —— here-doc 的「吃掉换行导致命令合并」就是只编译抓不到的。
# 这里用替身头 + 替身函数把源码原样拉起来跑，**源文件一行不改**。
#
# 依赖：zig（任一 C 编译器也行，改 CC 即可）。缺依赖时明确报跳过，不假装通过。
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/app/src/main/cpp/anbash/src"
INC="$ROOT/app/src/main/cpp/anbash/include"
WORK="$ROOT/.wb-tmp/anbash-extra"

CC=""
if command -v zig >/dev/null 2>&1; then CC="zig cc"
elif [ -x "D:/zigpkg/x/ziglang/zig.exe" ]; then CC="D:/zigpkg/x/ziglang/zig.exe cc"
elif command -v clang >/dev/null 2>&1; then CC="clang"
elif command -v gcc >/dev/null 2>&1; then CC="gcc"
fi
if [ -z "$CC" ]; then
  echo "… 跳过：没有 C 编译器（这不是通过）"
  exit 0
fi

rm -rf "$WORK"
mkdir -p "$WORK/stub/sys"

# ── 替身头（只给桌面用例用，绝不进 APK 构建）──
cat > "$WORK/stub/fnmatch.h" <<'EOF'
#ifndef T_FNMATCH_H
#define T_FNMATCH_H
#define FNM_NOMATCH 1
#define FNM_NOESCAPE 2
#define FNM_PATHNAME 4
#define FNM_PERIOD 8
int fnmatch(const char *, const char *, int);
#endif
EOF

cat > "$WORK/stub/glob.h" <<'EOF'
#ifndef T_GLOB_H
#define T_GLOB_H
typedef struct { int gl_pathc; char **gl_pathv; } glob_t;
#define GLOB_NOCHECK 1
#define GLOB_NOSORT 2
#define GLOB_TILDE 4
#define GLOB_NOMATCH 3
int glob(const char *, int, int (*)(const char *, int), glob_t *);
void globfree(glob_t *);
#endif
EOF

cat > "$WORK/stub/termios.h" <<'EOF'
#ifndef T_TERMIOS_H
#define T_TERMIOS_H
struct termios { unsigned int c_iflag,c_oflag,c_cflag,c_lflag; unsigned char c_line; unsigned char c_cc[32]; };
#define ICANON 2
#define ECHO 8
#define ISIG 1
#define IXON 1024
#define ICRNL 256
#define INLCR 64
#define OPOST 1
#define BRKINT 2
#define IEXTEN 32768
#define TCSANOW 0
#define TCSADRAIN 1
#define VMIN 6
#define VTIME 5
int tcgetattr(int, struct termios *);
int tcsetattr(int, int, const struct termios *);
#endif
EOF

cat > "$WORK/stub/sys/wait.h" <<'EOF'
#ifndef T_WAIT_H
#define T_WAIT_H
#define WIFEXITED(s) 1
#define WEXITSTATUS(s) (((s)>>8)&255)
#define WIFSIGNALED(s) 0
#define WTERMSIG(s) 0
#define WNOHANG 1
int waitpid(int, int *, int);
#endif
EOF

cat > "$WORK/stub/posixstub.h" <<'EOF'
#ifndef T_POSIXSTUB_H
#define T_POSIXSTUB_H
#include <signal.h>
#ifndef SIGQUIT
#define SIGQUIT 3
#endif
#ifndef SIGTSTP
#define SIGTSTP 20
#endif
#ifndef SIGTTIN
#define SIGTTIN 21
#endif
#ifndef SIGTTOU
#define SIGTTOU 22
#endif
#ifndef SIGPIPE
#define SIGPIPE 13
#endif
#ifndef SIGUSR1
#define SIGUSR1 10
#endif
#ifndef SIGUSR2
#define SIGUSR2 12
#endif
#ifndef SIGCONT
#define SIGCONT 18
#endif
int fork(void);
int wait(int *);
int pipe(int *);
int tcsetpgrp(int, int);
int getpgrp(void);
int kill(int, int);
int setenv(const char *, const char *, int);
int unsetenv(const char *);
#endif
EOF

cat > "$WORK/stub/stub.c" <<'EOF'
/* 测试替身：不参与 APK 构建。FULL_BUILD 时不含 capture_source（真 exec.c 提供）。 */
#include "anbash.h"
#include "fnmatch.h"
#include "glob.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>

int fnmatch(const char *p, const char *s, int flags) {
    (void)flags;
    while (*p) {
        if (*p == '*') { while (*p == '*') p++; if (!*p) return 0;
            for (const char *q = s; *q; q++) if (!fnmatch(p, q, flags)) return 0;
            return FNM_NOMATCH; }
        if (*p == '?') { if (!*s) return FNM_NOMATCH; p++; s++; continue; }
        if (*p != *s) return FNM_NOMATCH;
        p++; s++;
    }
    return *s ? FNM_NOMATCH : 0;
}
int glob(const char *p, int f, int (*e)(const char *, int), glob_t *g) {
    (void)p;(void)f;(void)e; if (g) { g->gl_pathc = 0; g->gl_pathv = NULL; }
    return GLOB_NOMATCH;
}
void globfree(glob_t *g) { (void)g; }
int setenv(const char *n, const char *v, int o) { (void)o; return _putenv_s(n, v ? v : ""); }
int unsetenv(const char *n) { return _putenv_s(n, ""); }
int waitpid(int p, int *s, int o) { (void)p;(void)o; if (s) *s = 0; return -1; }
int wait(int *s) { (void)s; return -1; }
int pipe(int f[2]) { (void)f; errno = ENOSYS; return -1; }
int fork(void) { errno = ENOSYS; return -1; }
int tcgetattr(int f, struct termios *t) { (void)f;(void)t; return -1; }
int tcsetattr(int f, int a, const struct termios *t) { (void)f;(void)a;(void)t; return -1; }
int tcsetpgrp(int f, int g) { (void)f;(void)g; return -1; }
int getpgrp(void) { return 0; }
int kill(int p, int s) { (void)p;(void)s; return -1; }

#ifndef FULL_BUILD
char *capture_source(Ctx *c, const char *src, int *status) {
    (void)c; (void)src; if (status) *status = 0; return xstrdup("");
}
#endif
EOF

# ── here-doc 用例 ──
cat > "$WORK/here_harness.c" <<'EOF'
#include "anbash.h"
#include <stdio.h>
#include <string.h>

static int cases = 0, bad = 0;
static void check(const char *label, const char *src, int wantChildren,
                  int wantOp, const char *wantBody, int wantErr) {
    cases++;
    Node *n = parse_source(src);
    if (wantErr) {
        if (!n) { printf("  ok  %s（如期报错）\n", label); return; }
        printf("FAIL  %s（本该报错却过了）\n", label); bad++; node_free(n); return;
    }
    if (!n) { printf("FAIL  %s（解析失败：%s）\n", label, parser_error()); bad++; return; }
    int found = 0, op = -1; const char *body = NULL;
    for (int i = 0; i < n->nchild; i++) {
        Node *k = n->children[i];
        for (int j = 0; j < k->redirs.n; j++) {
            Redir *r = &k->redirs.v[j];
            if (r->op == 4 || r->op == 6) { found = 1; op = r->op; body = r->heredoc; }
        }
    }
    int ok = n->nchild == wantChildren && found && op == wantOp && body
             && !strcmp(body, wantBody);
    printf("%s  %s\n", ok ? "  ok " : "FAIL ", label);
    if (!ok) { bad++; printf("       children=%d op=%d body=%s\n",
                             n->nchild, op, body ? body : "(null)"); }
    node_free(n);
}
int main(void) {
    check("基础 here-doc + 后续命令不被吞",
          "cat <<EOF\nhello $USER\nworld\nEOF\necho done\n", 2, 6, "hello $USER\nworld\n", 0);
    check("here-string <<< 回归",
          "cat <<<hello world\n", 1, 4, "hello", 0);
    check("管道中的 here-doc → 明确报错",
          "grep x <<EOF | head -1\na\nb\nEOF\n", 0, 0, NULL, 1);
    check("缺少结束符 → 报错",
          "cat <<EOF\nno end here\n", 0, 0, NULL, 1);
    check("分隔符后有其它 token → 明确报错",
          "cat <<EOF; echo hi\nbody\nEOF\n", 0, 0, NULL, 1);
    printf("here-doc: %d 项，%d 项失败\n", cases, bad);
    return bad ? 1 : 0;
}
EOF

# ── trap 用例（EXIT 在 main 的 finish 里；INT 在 N_LIST 安全点）──
cat > "$WORK/trap_harness.c" <<'EOF'
#include "anbash.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    memset(&CTX, 0, sizeof CTX);
    CTX.scopes = (Scope *)xmalloc(sizeof(Scope) * 64);
    for (int i = 0; i < 64; i++) scope_init(&CTX.scopes[i]);
    CTX.shell_pid = 1;
    jobs_init();
    int bad = 0;

    if (run_source(&CTX, "trap 'echo TRAP_CAUGHT' INT") != 0) bad++;
    nb_trap_handler(SIGINT);
    if (CTX.pending_sig != SIGINT) { printf("FAIL 信号只应置标志\n"); bad++; }
    else printf("  ok  信号处理器只置标志，未立即执行 trap\n");
    run_source(&CTX, "echo AFTER");
    if (CTX.pending_sig != 0) { printf("FAIL 安全点未清标志\n"); bad++; }
    else printf("  ok  trap 在安全点执行后清标志\n");

    const char *list = NULL;
    run_source(&CTX, "trap -l");
    (void)list;
    printf("trap: %s\n", bad ? "有失败" : "2 项全通过");
    return bad ? 1 : 0;
}
EOF

COMMON=(-std=c11 -O1 -w -D_POSIX_C_SOURCE=200809L -D_GNU_SOURCE
        -I"$INC" -I"$WORK/stub" -include "$WORK/stub/posixstub.h")
# 路径含空格（"Calw OS-project"），find 的结果必须用数组收，不能靠命令替换拆词
SRCS=()
for f in "$SRC"/*.c; do
  [ "$(basename "$f")" = "main.c" ] && continue
  SRCS+=("$f")
done
set -e
# shellcheck disable=SC2086
$CC "${COMMON[@]}" "$WORK/here_harness.c" "$WORK/stub/stub.c" \
    "$SRC/lexer.c" "$SRC/parser.c" "$SRC/util.c" -o "$WORK/here.exe"
# shellcheck disable=SC2086
$CC "${COMMON[@]}" -DFULL_BUILD "$WORK/trap_harness.c" "$WORK/stub/stub.c" \
    "${SRCS[@]}" -o "$WORK/trap.exe"
set +e

"$WORK/here.exe"; rc1=$?
"$WORK/trap.exe"; rc2=$?
echo
if [ "$rc1" -eq 0 ] && [ "$rc2" -eq 0 ]; then
  echo "✔ Anbash 第 16 轮桌面用例全绿（here-doc / trap 真跑，非仅编译通过）"
  exit 0
fi
echo "✘ Anbash 桌面用例有失败（here-doc=$rc1 trap=$rc2）"
exit 1
