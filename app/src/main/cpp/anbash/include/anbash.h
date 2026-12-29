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
struct Var { char *name, *val; int exported, readonly; int integer; Var *next;
             /* 索引数组：arr[0..alen-1]，NULL 槽 = 稀疏空洞（a[5]=x 时 0..4 为 NULL）。
              * val 同步为 arr[0]，与 bash 的 `$a` ≡ `${a[0]}` 一致。 */
             char **arr; int alen;
             /* 关联数组（declare -A）：akeys[i] ↔ avals[i]，按插入顺序；arr 不用。 */
             int assoc; char **akeys; char **avals; int an, acap; };
typedef struct { Var *head; } Scope;

void   scope_init(Scope *s);
void   scope_set(Scope *s, const char *name, const char *val, int exported);
const char *scope_get(Scope *s, const char *name);
void   scope_unset(Scope *s, const char *name);
char **scope_env(Scope *s);           /* 生成 execvp 用 environ 数组 */
void   scope_set_arr(Scope *s, const char *name, char **vals, int n);
char **scope_arr_get(Scope *s, const char *name, int *n);
/* 稀疏下标 / 关联数组：
 * arr_set_at 按下标写索引数组（idx>=0），空洞填 NULL；arr_get_at 读取，
 * 越界或空洞返回 NULL。map_* 用于关联数组（declare -A）；无则按索引处理。
 * arr_assoc 返回该变量是否为关联数组。arr_unset_at/map_unset 删除单元素。 */
void   scope_arr_set_at(Scope *s, const char *name, int idx, const char *val);
const char *scope_arr_get_at(Scope *s, const char *name, int idx);
void   scope_arr_unset_at(Scope *s, const char *name, int idx);
void   scope_arr_make_assoc(Scope *s, const char *name);
void   scope_map_set(Scope *s, const char *name, const char *key, const char *val);
const char *scope_map_get(Scope *s, const char *name, const char *key);
void   scope_map_unset(Scope *s, const char *name, const char *key);
void   scope_map_clear(Scope *s, const char *name);   /* 清空关联数组但保留 -A 属性 */
char **scope_map_keys(Scope *s, const char *name, int *n);   /* 调用方 strvec_free */
int    scope_arr_is_assoc(Scope *s, const char *name);
int    scope_arr_exists(Scope *s, const char *name);   /* 变量存在且是索引/关联数组 */
int    scope_arr_count(Scope *s, const char *name);    /* 实际元素数（跳过空洞） */
/* declare 属性：返回 0=成功，-1=只读拒绝。flags 位: 1 exported 2 readonly 4 integer */
int    scope_set_attr(Scope *s, const char *name, int flags, int mask);
int    scope_get_attr(Scope *s, const char *name);
/* 打印作用域内所有变量（declare -p），out 为 FILE*（anbash.h 已含 stdio） */
void   scope_dump(Scope *s, FILE *out);
/* 打印单个变量（declare -p NAME），带 -A/-a/-x/-i/-r 属性与数组内容 */
void   scope_dump_var(Scope *s, const char *name, FILE *out);

/* 全局执行上下文 */
typedef struct {
    Scope   *scopes;        /* 作用域栈，底为全局 */
    int      last_status;   /* $? */
    int      subst_status;  /* 本条命令内最近一次 $(...)/`...` 命令替换的退出码 */
    int      subst_seen;    /* 本条命令是否发生过命令替换（纯赋值据此定 $?） */
    pid_t    last_bg;       /* $! */
    pid_t    shell_pid;
    int      interactive;
    int      exit_requested;
    /* 第 27 轮：set -e / -u 与「条件上下文」豁免。
     * in_cond > 0 时（if / while / until 的条件）不触发 errexit，
     * 与 bash 一致；N_ANDOR 的子节点不经过 N_LIST 循环，天然豁免。 */
    int      opt_errexit, opt_nounset, opt_xtrace, in_cond, nounset_hit;
    int      opt_pipefail;   /* set -o pipefail：管道取最右非 0 状态 */
    int      arith_err;      /* 最近一次 eval_arith 的错误：0 无 / 2 除以零 */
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
    /* 展开模式开关（位）：1 = 不做 IFS 字段拆分，2 = 不做 glob。
     * `[[ ... ]]` 里的操作数必须保持原样：`[[ $x == a* ]]` 的 a* 是模式，
     * 拿去 glob 目录就成了"碰巧有同名文件就判错"。 */
    int      expand_flags;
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
    /* here-doc 的「同一行剩余部分」跳板：
     * 主体在下面几行，但 `cat <<EOF | tr a-z A-Z` 的 `| tr` 必须先读、
     * 主体才能插进管道。做法是：读完主体后记住 resume，等词法走到 stop
     * （本行那个换行）就跳过去。没有这两字段就只能拒绝带尾巴的 here-doc。 */
    const char *resume;
    const char *stop;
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
/* 不拆分 + 不 glob 的展开（flags=3）：
 *   赋值右值（`x=$v` 的空格必须留在值里）、here-doc/here-string 正文
 *   （换行是内容不是分隔符）、case 主语与模式用。
 * 这里刻意不动 Ctx.expand_flags —— 那样会漏进命令替换的子进程，
 * 把 `$(ls *.txt)` 的 glob 也一起关掉。 */
char **expand_word_nosplit(Ctx *c, const Word *w, int *n);
char  *expand_text_nosplit(Ctx *c, const char *s);
long   eval_arith(Ctx *c, const char *s, int *ok);
const char *ctx_var_get(Ctx *c, const char *n);
void   ctx_var_set(Ctx *c, const char *n, const char *v, int exported);
char  *capture_source(Ctx *c, const char *src, int *status);

/* ── 语法树（parser.c） ── */
typedef enum {
    N_LIST, N_ANDOR, N_PIPE, N_CMD, N_IF, N_FOR, N_WHILE,
    N_CASE, N_FUNC, N_GROUP, N_SUBSHELL, N_ASSIGN, N_COPROC,
    N_ARITH            /* (( ... )) 算术命令：name = 表达式原文 */
} NodeKind;

typedef struct Node Node;
typedef struct {
    char  *file;        /* NULL 表示无重定向 */
    int    fd;          /* 目标 fd，默认 0/1 */
    int    flags;       /* O_* */
    int    op;          /* 0 '>' 1 '>>' 2 '<' 3 '>&' 4 '<<<' 5 '&>' */
    char  *heredoc;     /* here-string 内容 */
    int    noexpand;    /* here-doc 分隔符被引号包过 → 主体不做变量/命令展开 */
} Redir;

typedef struct { Redir *v; int n, cap; } Redirs;

struct Node {
    NodeKind kind;
    Words    words;         /* N_CMD / N_ASSIGN / N_FOR / N_CASE 用 */
    Redirs   redirs;
    Node   **children;      /* 依 kind 而定 */
    int      nchild, ccap;
    int      background;    /* N_LIST/N_ANDOR/N_PIPE/N_CMD */
    int      arrassign;     /* N_ASSIGN：name=(a b c) 的数组赋值形态；op=1 表示 += 追加 */
    int      op;            /* N_ANDOR: 0 && 1 || ; N_WHILE: 0 while 1 until ; N_ASSIGN arrassign: 1 append */
    char    *name;          /* N_FUNC / N_FOR 变量 / N_CASE 主语（已展开模板） */
    Words    patterns;      /* N_CASE 每个 clause 的模式，与 children 一一对应 */
    /* N_CMD 里的声明类复合数组赋值：declare -A m=(...) / local a=(...) */
    char    *arr_name;      /* 数组变量名；NULL = 本命令没有 */
    Words    arr_words;     /* 括号内元素（执行期展开） */
    int      arr_append;    /* 1 = NAME+=(...) 追加 */
};

Node  *parse_source(const char *src);   /* 完整脚本/一行，返回 N_LIST */
void   node_free(Node *n);
const char *parser_error(void);
/* 词是不是赋值词（NAME=... 未引用 =）——赋值右值不做字段拆分，见 POSIX 2.6.2 */
int    word_is_assign(const Word *w);
/* 刚才这次 parse 是否「输入不完整」（here-doc 没读到结束行 / if 没 then …）。
 * REPL/管道喂脚本时靠它决定要不要续读下一行（bash 的 PS2 语义）。 */
int    parser_incomplete(void);
/* 非致命告警（here-doc 缺结束行），无则返回 NULL。run_source 执行前统一打。 */
const char *parser_warning(void);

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
/* wait 内建的腿：只等作业表里的后台任务（bash 语义），
 * 不用裸 wait() —— 那会把任何滞留子进程（卡住的 cat、协程）一起等进来，永久挂死。
 * wait_all 返回 0；wait_pid 返回该作业退出码，pid 无效/已被收走返回 127。 */
int    jobs_wait_all(void);
int    jobs_wait_pid(pid_t pid);

/* ── 内建（builtin.c） ── */
int    is_builtin(const char *name);
int    call_builtin(Ctx *c, char **argv);
int    exec_external(Ctx *c, char **cmd);   /* fork+execvp，ENOENT 走引擎桥 */
void   builtin_list(FILE *out);
char **alias_expand(char **argv);          /* 返回新数组或 NULL（未改） */

/* `[[ ... ]]` 求值（builtin.c 实现；由 exec.c 在 N_CMD 上直接调）。
 * argv 是 `[[` 之后、`]]` 之前的操作数与运算符（已按「不拆分/不 glob」展开）。
 * 返回 0 真 / 1 假 / 2 语法错误。 */
int    dbracket_eval(Ctx *c, char **argv, int argc);

/* ── 行编辑（lineedit.c） ── */
char  *lineedit_read(const char *prompt);  /* NULL = EOF */
void   lineedit_history_add(const char *line);
void   history_dump(FILE *out);

/* ── Android 特化（android.c） ── */
int    an_prop_get(const char *key, char *out, size_t n);
int    an_prop_set(const char *key, const char *val);
int    an_is_android(void);

/* ── SeltranShell 引擎桥（bridge.c）：让 anbash 能调 100+ 引擎命令 ── */
int    bridge_exec(const char *command_line, int out_fd);  /* -1 = 桥未配置/不可用 */
int    bridge_configured(void);

/* ── 进程替换 <(...) / >(...)（exec.c 实现，lexer.c 在展开阶段调用）
 * want_read = 1 是 `<(body)`：返回一个「读它就得到 body 输出」的路径；
 * want_read = 0 是 `>(body)`：返回一个「写进去就喂给 body  stdin」的路径。
 * 返回的字符串由调用方 free；失败返 NULL（当作普通字符处理）。 */
char  *procsubst_start(Ctx *c, const char *body, int want_read);
/* 一条命令跑完回收：关掉替换句柄并收尸。必须在 fd 不再被需要之后调。
 * 「按水位回收」是为了 `for f in <(a) <(b); do cat "$f"; done` 这种形态：
 * 两个替换属于 for 语句，循环体只该回收它自己新建的那份。 */
unsigned long procsubst_mark(void);
void   procsubst_reap_from(unsigned long mark);
void   procsubst_reap(void);

#endif
