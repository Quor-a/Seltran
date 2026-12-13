/* Anbash — 安卓自研 shell 的公共头。
 * 纯 C11 + POSIX；不依赖 readline / ncurses / glibc 专有扩展。
 * 本文件及本项目所有源码均为原创实现，不含 GNU bash 源码。
 */
#ifndef ANBASH_H
#define ANBASH_H

#include <stddef.h>
#include <stdio.h>
#include <sys/types.h>

#define ANBASH_NAME    "anbash"
#define ANBASH_VERSION "0.1.0"

/* ── 通用工具 ── */
void  *xmalloc(size_t n);
void  *xrealloc(void *p, size_t n);
char  *xstrdup(const char *s);
char  *xasprintf(const char *fmt, ...);
void   die(const char *fmt, ...);       /* 致命错误，写 stderr 并 exit */
char **strvec_new(void);
void   strvec_push(char ***v, char *s);
void   strvec_free(char **v);
int    strvec_len(char **v);

/* ── 文本匹配（ansi 大小写不敏感子串） ──
 * selapi 与 rga 共用这一份：同一件事写两遍，早晚有一边改了一边没改。 */
int    nb_icontains(const char *hay, const char *needle);

/* ── 变量表（全局 + 函数局部层） ── */
typedef struct Var Var;
struct Var { char *name, *val; int exported; Var *next; };
typedef struct { Var *head; } Scope;

void   scope_init(Scope *s);
void   scope_set(Scope *s, const char *name, const char *val, int exported);
const char *scope_get(Scope *s, const char *name);
void   scope_unset(Scope *s, const char *name);
char **scope_env(Scope *s);           /* 生成 execvp 用 environ 数组 */

/* 全局执行上下文 */
typedef struct {
    Scope   *scopes;        /* 作用域栈，底为全局 */
    int      last_status;   /* $? */
    pid_t    last_bg;       /* $! */
    pid_t    shell_pid;
    int      interactive;
    int      exit_requested;
    /* 第 15 轮：set -e / -u 与「条件上下文」豁免。
     * in_cond > 0 时（if / while / until 的条件）不触发 errexit，
     * 与 bash 一致；N_ANDOR 的子节点不经过 N_LIST 循环，天然豁免。 */
    int      opt_errexit, opt_nounset, opt_xtrace, in_cond, nounset_hit;
    /* 第 16 轮：trap。索引 0 = EXIT，其余按 signo。
     * 信号处理函数**只置 pending_sig**；真正的 trap 命令在 N_LIST 的安全点执行 ——
     * 在信号上下文里跑 run_source 会踩到不可重入的 malloc / stdio。 */
    char    *traps[32];
    volatile int pending_sig;
    int      loop_depth;    /* break / continue 用 */
    int      break_n, continue_n, return_n;
    int      fun_depth;
    char   **argv0;         /* $0..$n 由函数/脚本设置 */
    int      argc0;
    int      argv0_owned;   /* set -- 复制过的数组需要释放 */
    char   **argv0_base;    /* 上述数组基址（shift 后 argv0 会偏移） */
} Ctx;

extern Ctx CTX;

/* ── 词法 / 展开（lexer.c） ──
 * quoted mask 与 text 等长 +1：'s'单引 'd'双引 'e'转义/字面 0 未引
 */
typedef struct {
    char  *text;
    char  *quoted;
} Word;

typedef struct { Word *v; int n, cap; } Words;

typedef enum { T_WORD, T_OP, T_NEWLINE, T_EOF } TokKind;
typedef struct {
    TokKind kind;
    Word    word;       /* T_WORD */
    char    op[8];      /* T_OP */
    int     line;
} Token;
typedef struct {
    const char *p;
    int    line;
    Token  look;
    int    has_look;
} Lexer;

void   lex_init(Lexer *l, const char *src);
Token  lex_next(Lexer *l);
void   lex_unget(Lexer *l, Token t);
void   token_free(Token *t);
void   words_add(Words *w, Word x);
void   words_free(Words *w);

Words  lex_line(const char *line);       /* 供测试：单行切词 */
/* 把一个 Word 展开为字段数组（变量/命令替换/算术/波浪号/glob/字段拆分） */
char **expand_word(Ctx *c, const Word *w, int *n);
char **expand_words(Ctx *c, Words *ws, int *n);
char  *expand_to_string(Ctx *c, const Word *w); /* 赋值/这里串，不拆分 */
long   eval_arith(Ctx *c, const char *s, int *ok);
const char *ctx_var_get(Ctx *c, const char *n);
void   ctx_var_set(Ctx *c, const char *n, const char *v, int exported);
char  *capture_source(Ctx *c, const char *src, int *status);

/* ── 语法树（parser.c） ── */
typedef enum {
    N_LIST, N_ANDOR, N_PIPE, N_CMD, N_IF, N_FOR, N_WHILE,
    N_CASE, N_FUNC, N_GROUP, N_SUBSHELL, N_ASSIGN
} NodeKind;

typedef struct Node Node;
typedef struct {
    char  *file;        /* NULL 表示无重定向 */
    int    fd;          /* 目标 fd，默认 0/1 */
    int    flags;       /* O_* */
    int    op;          /* 0 '>' 1 '>>' 2 '<' 3 '>&' 4 '<<<' 5 '&>' */
    char  *heredoc;     /* here-string 内容 */
} Redir;

typedef struct { Redir *v; int n, cap; } Redirs;

struct Node {
    NodeKind kind;
    Words    words;         /* N_CMD / N_ASSIGN / N_FOR / N_CASE 用 */
    Redirs   redirs;
    Node   **children;      /* 依 kind 而定 */
    int      nchild, ccap;
    int      background;    /* N_LIST/N_ANDOR/N_PIPE/N_CMD */
    int      op;            /* N_ANDOR: 0 && 1 || ; N_WHILE: 0 while 1 until */
    char    *name;          /* N_FUNC / N_FOR 变量 / N_CASE 主语（已展开模板） */
    Words    patterns;      /* N_CASE 每个 clause 的模式，与 children 一一对应 */
};

Node  *parse_source(const char *src);   /* 完整脚本/一行，返回 N_LIST */
void   node_free(Node *n);
const char *parser_error(void);

/* ── 执行（exec.c） ── */
int    run_node(Ctx *c, Node *n);       /* 返回退出状态 */
int    run_source(Ctx *c, const char *src);   /* 解析 + 执行 */
void   nb_trap_handler(int sig);              /* 只置 pending_sig，不做实际工作 */
void   jobs_init(void);
void   jobs_add(pid_t pid, const char *cmd, int bg);
void   jobs_reap(void);
int    builtin_jobs(char **argv);
int    builtin_fg(char **argv);
int    builtin_bg(char **argv);

/* ── 内建（builtin.c） ── */
int    is_builtin(const char *name);
int    call_builtin(Ctx *c, char **argv);
void   builtin_list(FILE *out);
char **alias_expand(char **argv);          /* 返回新数组或 NULL（未改） */

/* ── 行编辑（lineedit.c） ── */
char  *lineedit_read(const char *prompt);  /* NULL = EOF */
void   lineedit_history_add(const char *line);
void   history_dump(FILE *out);

/* ── Android 特化（android.c） ── */
int    an_prop_get(const char *key, char *out, size_t n);
int    an_prop_set(const char *key, const char *val);
int    an_is_android(void);

#endif
