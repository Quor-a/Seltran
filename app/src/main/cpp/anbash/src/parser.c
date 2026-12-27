/* Anbash 语法分析器：自研递归下降，构造 AST。
 * 不看 GNU bash 语法实现，按 POSIX shell 语法规则独立编写。
 */
#include "anbash.h"
#include <ctype.h>
#include <stdlib.h>
#include <string.h>

static char ERRTXT[256];
const char *parser_error(void) { return ERRTXT[0] ? ERRTXT : "syntax error"; }
static void perr(const char *fmt, const char *s) {
    snprintf(ERRTXT, sizeof(ERRTXT), fmt, s ? s : "");
}

/* ── 输入完整性（REPL/管道喂脚本的 PS2 续读依据） ──
 * P_INCOMPLETE：这次 parse 是因为「输入到头了还没等到收尾」而失败/截断，
 *   调用方（main.c）应该续读下一行再整体重解析，而不是报错丢弃。
 * P_WARN：非致命告警（here-doc 缺结束行），照常出 AST；由 run_source 在
 *   真正执行前统一打出来 —— 探查性 parse 不打，免得每续读一行刷一条。 */
static int P_INCOMPLETE;
static char P_WARN[192];
int parser_incomplete(void) { return P_INCOMPLETE; }
const char *parser_warning(void) { return P_WARN[0] ? P_WARN : NULL; }

/* 「缺配对收尾符」类错误的统一出口：输入到头（T_EOF）算不完整，
 * 中途就缺（真喂错了）算语法错误。 */
typedef struct { Lexer lx; Token cur; int err; } P;
static void pmiss(P *p, const char *fmt, const char *s) {
    perr(fmt, s);
    p->err = 1;
    if (p->cur.kind == T_EOF) P_INCOMPLETE = 1;
}

static Node *nnew(NodeKind k) {
    Node *n = xmalloc(sizeof(Node));
    memset(n, 0, sizeof(*n));
    n->kind = k;
    return n;
}
static void nadd(Node *n, Node *c) {
    n->children = xrealloc(n->children,
                           sizeof(Node *) * (size_t)(n->nchild + 1));
    n->children[n->nchild++] = c;
}
static void radd(Node *n, Redir r) {
    n->redirs.v = xrealloc(n->redirs.v,
                           sizeof(Redir) * (size_t)(n->redirs.n + 1));
    n->redirs.v[n->redirs.n++] = r;
}
void node_free(Node *n) {
    if (!n) return;
    for (int i = 0; i < n->nchild; i++) node_free(n->children[i]);
    free(n->children);
    words_free(&n->words);
    words_free(&n->patterns);
    words_free(&n->arr_words);
    free(n->arr_name);
    for (int i = 0; i < n->redirs.n; i++) {
        free(n->redirs.v[i].file);
        free(n->redirs.v[i].heredoc);
    }
    free(n->redirs.v);
    free(n->name);
    free(n);
}

static int is_kw(Token *t, const char *kw) {
    if (t->kind != T_WORD) return 0;
    if (strcmp(t->word.text, kw)) return 0;
    for (size_t i = 0; t->word.quoted[i]; i++)
        if (t->word.quoted[i] != 0) return 0;   /* 必须全未引用 */
    return 1;
}
static int is_op(Token *t, const char *op) {
    return t->kind == T_OP && !strcmp(t->op, op);
}
static int is_varname(const char *s) {
    if (!(isalpha((unsigned char)*s) || *s == '_')) return 0;
    for (const char *p = s + 1; *p; p++)
        if (!(isalnum((unsigned char)*p) || *p == '_')) return 0;
    return 1;
}
int word_is_assign(const Word *w) {
    /* 未引用的 '=' 且左侧是合法变量名（NAME= / NAME+= / NAME[...]= / NAME[...]+=）。
     * 赋值右值不做字段拆分（POSIX 2.6.2），exec.c 靠这个判定走不拆分展开。 */
    const char *p = w->text;
    size_t i = 0;
    while (p[i] && p[i] != '=') {
        if (w->quoted[i] != 0) return 0;
        i++;
    }
    if (p[i] != '=' || w->quoted[i] != 0 || i == 0) return 0;
    size_t nl = i;                       /* '=' 前的长度 */
    if (nl >= 2 && p[nl - 1] == '+') {   /* NAME+= 追加赋值 */
        if (w->quoted[nl - 1] != 0) return 0;
        nl--;
    }
    if (nl >= 2 && p[nl - 1] == ']') {   /* NAME[...]= 形态 */
        size_t b = nl - 1;
        while (b > 0 && p[b] != '[') b--;
        if (b == 0 || b == nl - 1) return 0;          /* 无 '[' 或空下标 */
        for (size_t k = b; k < nl; k++)
            if (w->quoted[k] != 0) return 0;          /* 下标里有引用 → 不是赋值 */
        nl = b;
    }
    if (nl == 0) return 0;
    char *n = xmalloc(nl + 1);
    memcpy(n, p, nl); n[nl] = 0;
    int ok = is_varname(n);
    free(n);
    return ok;
}

static void pnext(P *p) {
    token_free(&p->cur);
    p->cur = lex_next(&p->lx);
}
static void skip_nl(P *p) {
    while (p->cur.kind == T_NEWLINE) pnext(p);
}

static Node *parse_list(P *p, int stop_kw);
static Node *parse_andor(P *p);
static Node *parse_pipeline(P *p);
static Node *parse_command(P *p);
static void split_semi3(const char *e, char **parts);   /* for ((; ; )) 拆三段 */
static char *collect_arith(P *p);                       /* (( ... )) 表达式收集 */

/**
 * 读 here-doc 主体（原创实现，不转发外部 shell）。
 *
 * 调用时机：分隔符 token 刚被消费，lexer 指针停在「命令那一行」的分隔符之后。
 * 主体从**下一行**开始，逐行找与 delim 完全相等的行；之间的原文（含 $VAR）全部收进来，
 * 变量展开留到执行期由 exec.c 的 expand_plain 做 —— 与 here-string 走同一条路。
 *
 * 这里刻意不支持在分隔符后接其他 token：`cat <<EOF; echo hi` 的 POSIX 语义要求
 * 先解析完本行的 echo、再回头读主体，需要两遍扫描。半吊子实现会静默吞掉 echo，
 * 那比明确报错更糟。所以遇到这种情况直接给语法错误。
 *
 * 没等到结束行就到源尾：bash 语义是「告警 + 正文读到文件尾 + 照常执行」。
 * 这里把「还想要更多输入」记进 P_INCOMPLETE —— REPL/管道逐行喂脚本时靠它续读
 * （否则 `cat <<EOF` 单独一行就会被拆碎执行）；告警攒到 P_WARN，由 run_source
 * 在最终执行前统一打，探查性 parse 不打。
 */
static char *read_heredoc(Lexer *lx, const char *delim, int strip_tabs) {
    const char *p = lx->p;
    int hline = lx->line;                /* 命令所在行号，告警用 */
    while (*p && *p != '\n') p++;
    if (*p == '\n') p++;

    size_t cap = 256, n = 0;
    char *buf = (char *)xmalloc(cap);
    buf[0] = 0;
    size_t dl = strlen(delim);

    while (*p) {
        const char *e = strchr(p, '\n');
        size_t len = e ? (size_t)(e - p) : strlen(p);
        if (len && p[len - 1] == '\r') len--;        /* CRLF 脚本兼容 */
        const char *line = p;
        size_t ll = len;
        if (strip_tabs) while (ll && *line == '\t') { line++; ll--; }

        if (ll == dl && !strncmp(line, delim, dl)) {
            /* 结束行：lexer 推到它后面。
             * 命令行的「收尾换行」由调用方用 stop/resume 跳板补回来
             * （parse_redir），这里不再伪造 T_NEWLINE —— 伪造的那一个会
             * 抢在 `|` 前面被取走，于是 `cat <<EOF | tr` 静默丢管道。 */
            lx->p = e ? e + 1 : p + len;
            if (e) lx->line++;
            return buf;
        }
        size_t need = n + ll + 2;
        if (need > cap) {
            while (cap < need) cap *= 2;
            buf = (char *)xrealloc(buf, cap);
        }
        /* 收**剥过行首 tab 的正文**（<<- 语义：正文行首 tab 一律去掉，
         * 否则 `cat <<-EOF` 收进来的是 "\ttabbed"，不是 "tabbed"）。
         * 从前这里拷的是原始行 p/len —— tab 靠展开拆字段「歪打正着」吃掉，
         * #10 修好换行保留后就露馅了。 */
        memcpy(buf + n, line, ll);
        n += ll;
        buf[n++] = '\n';
        buf[n] = 0;
        if (!e) { p += len; break; }     /* 收掉最后一行（源尾无换行） */
        p = e + 1;
        lx->line++;
    }
    /* 没等到结束行就到源尾：正文读到文件尾、照常执行（bash 语义）。
     * lx->p 必须推到源尾 —— parse_redir 会拿它当 resume 跳板，
     * 留在原地就会把本行尾巴重新扫一遍，token 重复、解析死循环。 */
    lx->p = p;
    P_INCOMPLETE = 1;
    snprintf(P_WARN, sizeof(P_WARN),
             "warning: here-document at line %d delimited by end-of-file (wanted `%s')",
             hline, delim);
    return buf;
}

/* 真正的重定向操作符白名单。
 * 🔴 旧实现在「复合命令后的重定向」里判 `op[0] ∈ {'<','>','2','&'}`：
 *    裸 `&`（后台标记）与 `&&`（and-or）同样以 '&' 开头、也属于 T_OP，于是
 *    `(echo bg) & echo fg` / `{ ...; } && cmd` / `if…fi &` 都会被当作重定向交给
 *    [parse_redir]；而它在 `else return;` 分支**不消费 token**，外层 while 条件
 *    恒真 → 解析器死循环（零系统调用，整条调用链挂死到超时强杀）。
 *    这里统一成白名单：只有表里的操作符才算重定向。 */
static int is_redir_op(const char *op) {
    static const char *const ops[] = {
        "<", ">", ">>", "<<", "<<-", "<<<", ">&", "<&", "&>", NULL
    };
    if (!op || !*op) return 0;
    const char *q = op;
    while (isdigit((unsigned char)*q)) q++;     /* 可选的 fd 前缀：3> / 12>> / 3<& */
    if (q == op + strlen(op)) return 0;         /* 纯数字不是重定向 */
    for (int i = 0; ops[i]; i++) if (!strcmp(q, ops[i])) return 1;
    return 0;
}

static void parse_redir(P *p, Node *n) {
    Token t = p->cur;
    Redir r; memset(&r, 0, sizeof(r));
    r.fd = 1; r.flags = 0;
    /* 拆出 fd 前缀（`3>file` 的 3）与操作符本体 */
    const char *op = t.op;
    int explicit_fd = 0;
    if (isdigit((unsigned char)*op)) {
        char *e = NULL;
        long fdnum = strtol(op, &e, 10);
        if (e && *e && fdnum >= 0 && fdnum < 1024) { r.fd = (int)fdnum; explicit_fd = 1; op = e; }
    }
    if (!strcmp(op, "<"))       { if (!explicit_fd) r.fd = 0; r.op = 2; }
    else if (!strcmp(op, ">"))  { r.op = 0; }
    else if (!strcmp(op, ">>")) { r.op = 1; }
    else if (!strcmp(op, "<<<")){ if (!explicit_fd) r.fd = 0; r.op = 4; }
    else if (!strcmp(op, ">&")) { r.op = 3; }   /* >&N / >&- / >&file */
    else if (!strcmp(op, "<&")) { if (!explicit_fd) r.fd = 0; r.op = 3; }
    else if (!strcmp(op, "&>")) { r.fd = 1; r.op = 5; }
    else if (!strcmp(op, "<<-")){ if (!explicit_fd) r.fd = 0; r.op = 6; }
    else if (!strcmp(op, "<<")) { if (!explicit_fd) r.fd = 0; r.op = 6; }
    else return;
    pnext(p);
    if (p->cur.kind != T_WORD) { perr("redirection target missing after %s", t.op); p->err = 1; return; }
    char *delim = xstrdup(p->cur.word.text);
    if (r.op == 6) {
        /* 分隔符被引号包过 → 主体按字面，不做 $展开 / 命令替换 / 反斜杠转义。
         * 这是 `cat <<'EOF'` 的用途（贴代码块、写脚本模板），不做就等于没有。 */
        for (size_t k = 0; k < strlen(p->cur.word.quoted); k++) {
            char qm = p->cur.word.quoted[k];
            if (qm == 's' || qm == 'd' || qm == 'e') { r.noexpand = 1; break; }
        }
        /* 尾巴（`| tr` / `; echo hi`）不拒绝，但要按 POSIX 的顺序做：
         *   ① 记下「本行剩余部分」的起点与行尾；
         *   ② 去下一行读主体；
         *   ③ 把词法指针拨回本行剩余部分，读到行尾换行后跳回主体之后。
         * 靠 Lexer 的 stop/resume 两个字段完成，见 lex_next 开头。 */
        Lexer *lx = &p->lx;
        if (lx->stop) {                 /* 同一行两个 here-doc：跳板只有一个槽 */
            perr("同一行暂不支持多个 here-doc: %s", delim);
            p->err = 1;
            free(delim);
            return;
        }
        const char *rest = lx->p;
        const char *lineEnd = rest;
        while (*lineEnd && *lineEnd != '\n') lineEnd++;
        int savedLine = lx->line;
        r.heredoc = read_heredoc(lx, delim, !strcmp(op, "<<-"));
        r.file = NULL;                 /* 没有文件名，只有主体 */
        lx->resume = lx->p;            /* 主体之后 */
        lx->stop = lineEnd;            /* 读到本行换行就跳过去 */
        lx->p = rest;                  /* 先继续本行剩下的 token */
        lx->line = savedLine;
    } else {
        r.file = delim;
        delim = NULL;
        if (r.op == 4) r.heredoc = xstrdup(r.file);  /* <<< here-string：整段就是这一行 */
    }
    free(delim);
    pnext(p);
    radd(n, r);
}

/**
 * `[[ ... ]]` —— 语法构造，不是内建命令。
 *
 * 为什么必须在 parser 层吃掉整段：
 *   ① 里面的 `&&` `||` `(` `)` `!` `<` `>` 是**条件运算符**，不是控制符。
 *      交给通用词法就会把 `[[ -f a && -d b ]]` 切成一个 N_ANDOR，
 *      左半边 `[[ -f a` 直接语法错。
 *   ② 操作数里的 `a*` / `[abc]` 是**匹配模式**，不能先被 glob 成文件名。
 *
 * 所以这里把到 `]]` 为止的 token（含 OP）全部收成词，节点仍标 N_CMD，
 * 首个词是 `[[`；exec.c 看到它就走 dbracket_eval，并按「不拆分/不 glob」展开。
 */
/* 把一段文本连到「正在拼的词」后面，mask 逐字符跟着走。 */
static void db_append(char **t, char **m, size_t *len, size_t *cap,
                      const char *s, const char *mask) {
    size_t sl = strlen(s);
    while (*len + sl + 2 > *cap) {
        *cap *= 2;
        *t = xrealloc(*t, *cap); *m = xrealloc(*m, *cap);
    }
    for (size_t i = 0; i < sl; i++) {
        (*t)[*len] = s[i];
        /* mask[i]==0 是「未引用」，必须原样保留：$re 还要在展开阶段求值；
         * 一并改成 'e' 会让正则里的 $re 变成字面量，永远匹配不上。 */
        (*m)[*len] = mask ? mask[i] : 'e';
        (*len)++;
    }
    (*t)[*len] = (*m)[*len] = 0;
}

static Node *parse_dbracket(P *p) {
    Node *n = nnew(N_CMD);
    words_add(&n->words, p->cur.word);          /* "[[”：留作标记 */
    memset(&p->cur.word, 0, sizeof(p->cur.word));
    pnext(p);
    while (p->cur.kind != T_EOF) {
        /* ★ `=~` 的右值是正则：`^(a|b)[0-9]+$` 会被通用词法切成
         * 好几个 WORD/OP（`(` `|` `)` 都是操作符）。这里把到 `]]` 或
         * 逻辑运算符为止的片段**原样拼回一个词**，否则 dbracket_eval
         * 拿到的操作数数量完全错乱，连 `[[ x =~ a ]]` 之后的判断都跑偏。 */
        if (p->cur.kind == T_WORD && !strcmp(p->cur.word.text, "=~")) {
            words_add(&n->words, p->cur.word);
            memset(&p->cur.word, 0, sizeof(p->cur.word));
            pnext(p);
            size_t cap = 64, len = 0;
            char *txt = xmalloc(cap), *msk = xmalloc(cap);
            txt[0] = msk[0] = 0;
            while (p->cur.kind == T_WORD || p->cur.kind == T_OP) {
                if (p->cur.kind == T_WORD) {
                    if (!strcmp(p->cur.word.text, "]]")) break;
                    db_append(&txt, &msk, &len, &cap,
                              p->cur.word.text, p->cur.word.quoted);
                } else {
                    const char *o = p->cur.op;
                    if (!strcmp(o, "&&") || !strcmp(o, "||") || !strcmp(o, ";")) break;
                    db_append(&txt, &msk, &len, &cap, o, NULL);
                }
                if (p->cur.kind == T_WORD) {
                    free(p->cur.word.text); free(p->cur.word.quoted);
                    memset(&p->cur.word, 0, sizeof(p->cur.word));
                }
                pnext(p);
            }
            Word rw = { txt, msk };
            words_add(&n->words, rw);           /* 没有右值就给个空词，保持操作数个数 */
            continue;
        }
        if (p->cur.kind == T_WORD) {
            int close = !strcmp(p->cur.word.text, "]]");
            words_add(&n->words, p->cur.word);
            memset(&p->cur.word, 0, sizeof(p->cur.word));
            pnext(p);
            if (close) return n;
            continue;
        }
        if (p->cur.kind == T_OP) {
            /* && || ( ) ! < > =~ 之类：原样变成操作数 */
            Word w;
            w.text = xstrdup(p->cur.op);
            size_t len = strlen(p->cur.op);
            w.quoted = xmalloc(len + 2);
            memset(w.quoted, 'e', len);         /* 'e' = 字面，别再展开/glob */
            w.quoted[len] = 0;
            words_add(&n->words, w);
            pnext(p);
            continue;
        }
        break;
    }
    pmiss(p, "[[ 缺少配对的 ]]", NULL);
    node_free(n);
    return NULL;
}

/**
 * `NAME=(a b c)` / `NAME+=(a b c)` —— 数组赋值。
 *
 * 为什么必须在 parse_simple 里吃掉：`(` 是操作符，如果不在这里接住，
 * `arr=(1 2)` 会被拆成「赋值 arr=」+「子 shell (1 2)」，报的错跟数组毫无关系，
 * 人根本看不出来问题在哪。
 *
 * 元素按普通词保存（n->words 或 n->arr_words），执行期走正常的展开（含 glob /
 * 变量），所以 `a=($PWD *.txt)` 与 bash 行为一致。
 *
 * 两种落点：
 *   ① 纯赋值 `a=(...)` / `a+=(...)` → N_ASSIGN arrassign；
 *   ② 声明类内建前缀 `declare -A m=(...)` / `local a=(...)` → 保留 N_CMD，
 *      去掉 NAME= 词、补一个纯 NAME 词给内建，括号元素挂到 n->arr_words，
 *      执行完内建后再做数组赋值（旧实现无条件把首词当 NAME= 删掉，把
 *      `declare -A` 整条命令词吃没了 —— 2026-12-26 修）。
 */
static Node *take_array_assign(P *p, Node *n, const char *name_eq) {
    size_t len = strlen(name_eq);
    int append = (len >= 2 && name_eq[len - 2] == '+') ? 1 : 0;
    size_t nl = len - 1 - (append ? 1 : 0);
    char *vname = xmalloc(nl + 1);
    memcpy(vname, name_eq, nl); vname[nl] = 0;

    /* 删掉刚加进来的 NAME=（或 NAME+=）词（它一定是当前最后一个词） */
    if (n->words.n > 0) {
        int li = n->words.n - 1;
        free(n->words.v[li].text);
        free(n->words.v[li].quoted);
        n->words.n--;
    }

    Words els = {0};
    pnext(p);                              /* 吃掉 '(' */
    while (p->cur.kind == T_WORD) {
        words_add(&els, p->cur.word);
        memset(&p->cur.word, 0, sizeof(p->cur.word));
        pnext(p);
    }
    if (!is_op(&p->cur, ")")) {
        pmiss(p, "数组赋值 %s=( ... 缺少 )", vname);
        words_free(&els);
        free(vname);
        return n;
    }
    pnext(p);                              /* 吃掉 ')' */

    if (n->words.n == 0) {
        /* 纯赋值 */
        n->kind = N_ASSIGN;
        n->arrassign = 1;
        n->name = vname;
        n->words = els;
        n->op = append;
        return n;
    }
    /* 声明类内建：把 NAME 作为普通参数补回 argv，元素挂在节点上 */
    n->arr_name = vname;
    n->arr_words = els;
    n->arr_append = append;
    Word w;
    memset(&w, 0, sizeof(w));
    w.text = xstrdup(vname);
    w.quoted = xmalloc(nl + 1);
    memset(w.quoted, 'l', nl);
    w.quoted[nl] = 0;
    words_add(&n->words, w);
    return n;
}

static Node *parse_simple(P *p) {
    Node *n = nnew(N_CMD);
    while (1) {
        if (p->cur.kind == T_WORD) {
            int is_eq_name = 0;
            const char *wt = p->cur.word.text;
            size_t wl = strlen(wt);
            if (wl >= 2 && wt[wl - 1] == '=') {
                size_t nl = wl - 1;
                if (nl >= 2 && wt[nl - 1] == '+') nl--;   /* NAME+= 形态 */
                is_eq_name = 1;
                for (size_t k = 0; k < nl; k++) {
                    char ch = wt[k];
                    if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
                          || (ch >= '0' && ch <= '9') || ch == '_')) { is_eq_name = 0; break; }
                }
                if (nl == 0 || (wt[0] >= '0' && wt[0] <= '9')) is_eq_name = 0;
            }
            words_add(&n->words, p->cur.word);
            memset(&p->cur.word, 0, sizeof(p->cur.word));  /* 所有权转给 AST */
            pnext(p);
            if (is_eq_name && is_op(&p->cur, "(")) {
                return take_array_assign(p, n, n->words.v[n->words.n - 1].text);
            }
            continue;
        }
        if (p->cur.kind == T_OP && is_redir_op(p->cur.op)) {
            parse_redir(p, n);
            if (p->err) break;
            continue;
        }
        break;
    }
    if (n->words.n == 0 && n->redirs.n == 0) { node_free(n); return NULL; }
    /* 全是赋值词 → N_ASSIGN */
    int allassign = 1;
    for (int i = 0; i < n->words.n; i++)
        if (!word_is_assign(&n->words.v[i])) { allassign = 0; break; }
    if (allassign) n->kind = N_ASSIGN;
    return n;
}

static Node *parse_if(P *p) {
    pnext(p);                              /* if */
    Node *n = nnew(N_IF);
    Node *cond = parse_list(p, 1);
    if (!cond || p->err) { pmiss(p, "if: condition missing", NULL); return n; }
    if (!is_kw(&p->cur, "then")) { pmiss(p, "if: expected 'then', got '%s'", p->cur.kind == T_WORD ? p->cur.word.text : p->cur.op); return n; }
    pnext(p);
    Node *body = parse_list(p, 2);
    nadd(n, cond); nadd(n, body ? body : nnew(N_LIST));
    while (is_kw(&p->cur, "elif")) {
        pnext(p);
        Node *c2 = parse_list(p, 1);
        if (!is_kw(&p->cur, "then")) { pmiss(p, "elif: expected 'then'", NULL); break; }
        pnext(p);
        Node *b2 = parse_list(p, 2);
        nadd(n, c2); nadd(n, b2 ? b2 : nnew(N_LIST));
    }
    if (is_kw(&p->cur, "else")) {
        pnext(p);
        Node *e = parse_list(p, 3);
        nadd(n, e ? e : nnew(N_LIST));
        n->op = 1;
    }
    if (!is_kw(&p->cur, "fi")) { pmiss(p, "if: expected 'fi'", NULL); }
    else pnext(p);
    return n;
}

static Node *parse_for(P *p) {
    pnext(p);
    /* ★ for ((init;cond;inc)) —— C 风格算术循环（bash）。
     * 三段表达式存 patterns；执行期由 run_node 的 N_FOR.op==3 分支驱动：
     * 先 init，再每轮判 cond（0/语法错 → 离开）、跑 body、最后 inc
     * （continue 也必须走到 inc，否则死循环）。 */
    if (is_op(&p->cur, "((")) {
        pnext(p);
        char *expr = collect_arith(p);
        if (!expr) return nnew(N_LIST);
        Node *n = nnew(N_FOR);
        n->op = 3;
        char *parts[3];
        split_semi3(expr, parts);
        free(expr);
        for (int i = 0; i < 3; i++) {
            Word w;
            w.text = parts[i];
            size_t l = strlen(parts[i]);
            w.quoted = (char *)xmalloc(l + 1);
            memset(w.quoted, 0, l + 1);
            words_add(&n->patterns, w);
        }
        if (is_op(&p->cur, ";")) pnext(p);
        skip_nl(p);
        if (!is_kw(&p->cur, "do")) { pmiss(p, "for: expected 'do'", NULL); return n; }
        pnext(p);
        Node *body = parse_list(p, 4);
        if (!is_kw(&p->cur, "done")) pmiss(p, "for: expected 'done'", NULL);
        else pnext(p);
        nadd(n, body ? body : nnew(N_LIST));
        return n;
    }
    if (p->cur.kind != T_WORD || !is_varname(p->cur.word.text)) {
        pmiss(p, "for: variable name expected", NULL); return nnew(N_LIST);
    }
    Node *n = nnew(N_FOR);
    n->name = xstrdup(p->cur.word.text);
    pnext(p); skip_nl(p);
    if (is_kw(&p->cur, "in")) {
        pnext(p);
        while (p->cur.kind == T_WORD) {
            words_add(&n->words, p->cur.word);
            memset(&p->cur.word, 0, sizeof(p->cur.word));
            pnext(p);
        }
        if (p->cur.kind == T_NEWLINE || is_op(&p->cur, ";")) pnext(p);
        skip_nl(p);
    }
    if (!is_kw(&p->cur, "do")) { pmiss(p, "for: expected 'do'", NULL); return n; }
    pnext(p);
    Node *body = parse_list(p, 4);
    if (!is_kw(&p->cur, "done")) { pmiss(p, "for: expected 'done'", NULL); }
    else pnext(p);
    nadd(n, body ? body : nnew(N_LIST));
    return n;
}

static Node *parse_while(P *p) {
    int until = is_kw(&p->cur, "until");
    pnext(p);
    Node *n = nnew(N_WHILE); n->op = until;
    nadd(n, parse_list(p, 1));
    if (!is_kw(&p->cur, "do")) { pmiss(p, "while: expected 'do'", NULL); return n; }
    pnext(p);
    nadd(n, parse_list(p, 4));
    if (!is_kw(&p->cur, "done")) { pmiss(p, "while: expected 'done'", NULL); }
    else pnext(p);
    return n;
}

static Node *parse_case(P *p) {
    pnext(p);
    Node *n = nnew(N_CASE);
    if (p->cur.kind != T_WORD) { pmiss(p, "case: subject missing", NULL); return n; }
    n->name = xstrdup(p->cur.word.text);
    /* 主语模板可能带引号 mask，简化：只存文本，执行时按字面展开 */
    pnext(p); skip_nl(p);
    if (!is_kw(&p->cur, "in")) { pmiss(p, "case: expected 'in'", NULL); return n; }
    pnext(p); skip_nl(p);
    while (!is_kw(&p->cur, "esac") && p->cur.kind != T_EOF) {
        if (is_op(&p->cur, "(")) pnext(p);
        if (p->cur.kind != T_WORD) { skip_nl(p); if (is_kw(&p->cur, "esac")) break; pnext(p); continue; }
        Words pats = {0};
        while (p->cur.kind == T_WORD || is_op(&p->cur, "|")) {
            if (is_op(&p->cur, "|")) { pnext(p); continue; }
            words_add(&pats, p->cur.word);
            memset(&p->cur.word, 0, sizeof(p->cur.word));
            pnext(p);
        }
        if (!is_op(&p->cur, ")")) { pmiss(p, "case: expected ')'", NULL); break; }
        pnext(p);
        Node *body = parse_list(p, 5);
        nadd(n, body ? body : nnew(N_LIST));
        n->patterns.v = xrealloc(n->patterns.v, sizeof(Word) * (size_t)(n->patterns.n + pats.n));
        for (int i = 0; i < pats.n; i++) n->patterns.v[n->patterns.n++] = pats.v[i];
        free(pats.v);
        /* 记录该 clause 的模式个数 + 结束方式：借用 redirs 的两个字段。
         * op: 0 = ;;（退出 case）、1 = ;&（无条件落穿）、2 = ;;&（继续试后面模式）。 */
        Redir mark; memset(&mark, 0, sizeof(mark));
        mark.fd = pats.n;
        if      (is_op(&p->cur, ";;&")) { mark.op = 2; pnext(p); }
        else if (is_op(&p->cur, ";&"))  { mark.op = 1; pnext(p); }
        else if (is_op(&p->cur, ";;"))  { pnext(p); }
        radd(n, mark);
        skip_nl(p);
    }
    if (is_kw(&p->cur, "esac")) pnext(p);
    else { pmiss(p, "case: expected 'esac'", NULL); }
    return n;
}

static Node *parse_compound(P *p);   /* 前向：coproc body 可能是复合命令 */

/* (( ... )) 的表达式原文：token 重新拼接 —— 词与词之间补空格，其余直接连缀。
 * eval_arith 的 ar_skip 认识空格，`y = 2 + 3`、`i<3`、`i <= 3` 都能还原求值。
 * `((` 已被调用方吃掉，depth 从 2 起数，收到配对的 `))` 为止（收尾括号不进表达式）。 */
static char *collect_arith(P *p) {
    size_t cap = 64, len = 0;
    char *s = (char *)xmalloc(cap);
    s[0] = 0;
    int depth = 2;
    int prev_word = 0;
    while (p->cur.kind != T_EOF && depth > 0) {
        const char *piece = NULL;
        int is_word = 0;
        if (p->cur.kind == T_WORD) {
            piece = p->cur.word.text;
            is_word = 1;
        } else if (p->cur.kind == T_OP) {
            if (!strcmp(p->cur.op, "((")) { depth += 2; piece = "(("; }
            else if (!strcmp(p->cur.op, "(")) { depth++; piece = "("; }
            else if (!strcmp(p->cur.op, ")")) {
                depth--;
                if (depth == 0) { pnext(p); break; }
                /* 只有 depth>=2 的 ')' 属于表达式内部括号；
                 * depth<2 的是 (( 自己的收尾，吃掉但不进表达式文本
                 * （piece 保持 NULL 时必须跳过拼接，strlen(NULL) 会段错误）。 */
                if (depth >= 2) piece = ")";
                else { pnext(p); continue; }
            } else piece = p->cur.op;
        } else if (p->cur.kind == T_NEWLINE) { pnext(p); continue; }
        else break;
        size_t pl = strlen(piece);
        if (len + pl + 2 > cap) { while (cap < len + pl + 2) cap *= 2; s = (char *)xrealloc(s, cap); }
        if (is_word && prev_word) s[len++] = ' ';
        memcpy(s + len, piece, pl);
        len += pl;
        s[len] = 0;
        prev_word = is_word;
        pnext(p);
    }
    if (depth != 0) {
        free(s);
        pmiss(p, "(( 缺少配对的 ))", NULL);
        return NULL;
    }
    return s;
}

/* (( ... )) 算术命令（bash 复合命令）。
 * `((` 相邻双括号在词法层已与 `( (`（嵌套子 shell）区分开（bash 同规则）。
 * 求值结果非 0 → 状态 0；为 0 或语法错 → 状态 1。 */
static Node *parse_dparen(P *p) {
    pnext(p);                       /* 吃掉 (( */
    char *expr = collect_arith(p);
    if (!expr) return NULL;
    Node *n = nnew(N_ARITH);
    n->name = expr;
    return n;
}

/* for ((init;cond;inc))：按顶层 ; 拆三段（`;;` 是两个 ; → 三段全空 = 死循环，
 * 与 bash 的 `for ((;;))` 一致）。引号/括号内的 ; 不拆。 */
static void split_semi3(const char *e, char **parts) {
    int depth = 0, pi = 0;
    char q = 0;
    size_t start = 0;
    for (size_t i = 0;; i++) {
        char ch = e[i];
        int brk = 0;
        if (q) {
            if (ch == '\\' && e[i + 1]) i++;
            else if (ch == q) q = 0;
        } else if (ch == '\'' || ch == '"') q = ch;
        else if (ch == '(' || ch == '[') depth++;
        else if (ch == ')' || ch == ']') { if (depth) depth--; }
        else if ((ch == ';' && depth == 0) || ch == 0) brk = 1;
        if (brk) {
            size_t seg = i - start;
            if (pi < 3) {
                parts[pi] = (char *)xmalloc(seg + 1);
                memcpy(parts[pi], e + start, seg);
                parts[pi][seg] = 0;
                pi++;
            }
            start = i + 1;
            if (ch == 0 || pi >= 3) break;
        }
    }
    while (pi < 3) parts[pi++] = xstrdup("");
}

/* coproc [NAME] { list; } | coproc [NAME] simple_command
 * 变量名存 n->name（默认 COPROC），body 作为第一个子节点。 */
static Node *parse_coproc(P *p) {
    pnext(p);                                  /* 吃掉 coproc */
    skip_nl(p);
    Node *n = nnew(N_COPROC);
    n->name = xstrdup("COPROC");               /* 默认名 */
    /* 可选 NAME：一个未引用的合法标识符，且其后不是命令起点歧义。
     * bash: `coproc NAME { …; }` / `coproc NAME cmd` 里的 NAME 都可省。
     * 判据：当前词后面紧跟 `{` → 当前词是 NAME；否则当前词就是命令本身。 */
    if (p->cur.kind == T_WORD && is_varname(p->cur.word.text)) {
        Lexer save = p->lx;
        Token t2 = lex_next(&p->lx);
        int isname = is_op(&t2, "{");
        token_free(&t2);
        p->lx = save;
        if (isname) {
            free(n->name);
            n->name = xstrdup(p->cur.word.text);
            pnext(p); skip_nl(p);
        }
    }
    Node *body = parse_compound(p);            /* { …; } 或 ( … ) */
    if (!body) body = parse_simple(p);
    if (body) nadd(n, body);
    else { pmiss(p, "coproc: command expected", NULL); }
    return n;
}

static Node *parse_compound(P *p) {
    if (is_kw(&p->cur, "coproc")) return parse_coproc(p);
    if (is_kw(&p->cur, "if")) return parse_if(p);
    if (is_kw(&p->cur, "select")) {          /* select NAME in …; do …; done —— 与 for 同构 */
        Node *n = parse_for(p);
        if (n->kind == N_FOR) n->op = 2;      /* N_FOR.op: 0/1 while/until 不用；2 = select */
        return n;
    }
    if (is_kw(&p->cur, "for")) return parse_for(p);
    if (is_kw(&p->cur, "while") || is_kw(&p->cur, "until")) return parse_while(p);
    if (is_kw(&p->cur, "case")) return parse_case(p);
    if (is_op(&p->cur, "{")) {
        pnext(p); skip_nl(p);
        Node *n = nnew(N_GROUP);
        nadd(n, parse_list(p, 6));
        if (!is_op(&p->cur, "}")) { pmiss(p, "{: expected '}'", NULL); }
        else pnext(p);
        return n;
    }
    if (is_op(&p->cur, "((")) return parse_dparen(p);
    if (is_op(&p->cur, "(")) {
        pnext(p);
        Node *n = nnew(N_SUBSHELL);
        nadd(n, parse_list(p, 7));
        if (!is_op(&p->cur, ")")) { pmiss(p, "(: expected ')'", NULL); }
        else pnext(p);
        return n;
    }
    return NULL;
}

static Node *parse_command(P *p) {
    /* 函数定义：NAME () { ... } 或 function NAME { ... } */
    if (is_kw(&p->cur, "function")) {
        pnext(p);
        if (p->cur.kind != T_WORD) { pmiss(p, "function: name missing", NULL); return NULL; }
        Node *n = nnew(N_FUNC);
        n->name = xstrdup(p->cur.word.text);
        pnext(p);
        skip_nl(p);
        if (is_op(&p->cur, "(")) { pnext(p); if (is_op(&p->cur, ")")) pnext(p); }
        skip_nl(p);
        if (!is_op(&p->cur, "{")) { pmiss(p, "function: expected '{'", NULL); return n; }
        pnext(p);
        nadd(n, parse_list(p, 6));
        if (is_op(&p->cur, "}")) pnext(p);
        return n;
    }
    if (p->cur.kind == T_WORD && !p->err) {
        /* [[ ... ]] 先说，别让它进「name () 函数定义」的前瞻 */
        if (!strcmp(p->cur.word.text, "[[")) return parse_dbracket(p);
        /* 赋值词不可能是函数名：`a=()` 的 "(" ")" 会被下面的前瞻认成函数定义，
         * 报出「function: expected '{'」这种和数组毫无关系的错。 */
        const char *w0 = p->cur.word.text;
        size_t w0l = strlen(w0);
        if (w0l > 0 && w0[w0l - 1] == '=') {
            Node *c0 = parse_compound(p);
            if (c0) return c0;
            return parse_simple(p);
        }
        /* 前瞻 NAME () —— 只保存 Lexer，p->cur 不动 */
        Lexer save = p->lx;
        Token t2 = lex_next(&p->lx);
        Token t3 = lex_next(&p->lx);
        if (is_op(&t2, "(") && is_op(&t3, ")")) {
            char *fname = xstrdup(p->cur.word.text);
            token_free(&t2); token_free(&t3);
            /* p->lx 已经越过 '(' ')'，直接丢弃 name */
            pnext(p);
            skip_nl(p);
            Node *n = nnew(N_FUNC);
            n->name = fname;
            if (!is_op(&p->cur, "{")) {
                pmiss(p, "function: expected '{'", NULL); return n;
            }
            pnext(p);
            nadd(n, parse_list(p, 6));
            if (is_op(&p->cur, "}")) pnext(p);
            return n;
        }
        token_free(&t2); token_free(&t3);
        p->lx = save;   /* 恢复：p->cur 仍是 name */
    }
    Node *c = parse_compound(p);
    if (c) {
        /* 复合命令后的重定向：只吃白名单里的重定向操作符。
         * 旧条件 `op[0]=='&'` 把后台 `&`/`&&` 也吞进来 → parse_redir 不消费 → 死循环。 */
        while (p->cur.kind == T_OP && is_redir_op(p->cur.op)) {
            parse_redir(p, c);
            if (p->err) break;
        }
        return c;
    }
    Node *s = parse_simple(p);
    return s;
}

static Node *parse_pipeline(P *p) {
    Node *n = nnew(N_PIPE);
    Node *c = parse_command(p);
    if (!c) return nnew(N_LIST);
    nadd(n, c);
    while (is_op(&p->cur, "|")) {
        pnext(p); skip_nl(p);
        Node *c2 = parse_command(p);
        if (!c2) { pmiss(p, "pipeline: command expected", NULL); break; }
        nadd(n, c2);
    }
    if (n->nchild == 1) { free(n->children); free(n); return c; }
    return n;
}

static Node *parse_andor(P *p) {
    Node *left = parse_pipeline(p);
    while (is_op(&p->cur, "&&") || is_op(&p->cur, "||")) {
        int op = p->cur.op[0] == '&' ? 0 : 1;
        pnext(p); skip_nl(p);
        Node *right = parse_pipeline(p);
        Node *n = nnew(N_ANDOR); n->op = op;
        nadd(n, left); nadd(n, right);
        left = n;
    }
    return left;
}

/* stop: 1=then/do 前 2=elif/else/fi 3=fi 4=done 5=;; /esac 6=} 7=) 0=EOF */
static int at_stop(P *p, int stop) {
    if (p->cur.kind == T_EOF) return 1;
    if (p->cur.kind == T_OP) {
        if (!strcmp(p->cur.op, "}") && stop == 6) return 1;
        if (!strcmp(p->cur.op, ")") && stop == 7) return 1;
        if (stop == 5 && (!strcmp(p->cur.op, ";;")
                          || !strcmp(p->cur.op, ";&") || !strcmp(p->cur.op, ";;&"))) return 1;
        return 0;
    }
    if (p->cur.kind != T_WORD) return 0;
    switch (stop) {
    case 1: return is_kw(&p->cur, "then") || is_kw(&p->cur, "do");
    case 2: return is_kw(&p->cur, "elif") || is_kw(&p->cur, "else") || is_kw(&p->cur, "fi");
    case 3: return is_kw(&p->cur, "fi");
    case 4: return is_kw(&p->cur, "done");
    case 5: return is_kw(&p->cur, "esac");
    default: return 0;
    }
}

static Node *parse_list(P *p, int stop) {
    Node *n = nnew(N_LIST);
    for (;;) {
        skip_nl(p);
        if (p->cur.kind == T_EOF || at_stop(p, stop)) break;
        if (is_op(&p->cur, ";") || is_op(&p->cur, "&")) { pnext(p); continue; }
        Node *a = parse_andor(p);
        if (p->err) break;
        int bg = 0;
        if (a) {
            /* `&` 既是后台标记，也和 `;` 一样是命令分隔符：
             * `cmd1 & cmd2` 里 cmd2 必须照常解析执行。原来这里把 `&` 当终结，
             * 一个 break 就把同行后续命令全丢了。 */
            if (is_op(&p->cur, "&")) { a->background = 1; bg = 1; pnext(p); }
            nadd(n, a);
        }
        if (p->cur.kind == T_NEWLINE || is_op(&p->cur, ";")) { pnext(p); continue; }
        if (p->cur.kind == T_EOF || at_stop(p, stop)) break;
        if (bg) continue;   /* `cmd1 & cmd2`：后台后继续解析下一条 */
        /* 没有分隔符却还在，避免死循环 */
        break;
    }
    return n;
}

Node *parse_source(const char *src) {
    ERRTXT[0] = 0;
    P_INCOMPLETE = 0;
    P_WARN[0] = 0;
    P p; memset(&p, 0, sizeof(p));
    lex_init(&p.lx, src);
    p.cur = lex_next(&p.lx);
    Node *n = parse_list(&p, 0);
    if (p.err) {
        node_free(n);
        return NULL;
    }
    token_free(&p.cur);
    return n;
}
