/* Anbash 词法器与展开引擎
 * 自研：引号 mask、参数展开、命令替换、算术展开、波浪号、字段拆分、glob。
 */
#include "anbash.h"
#include <ctype.h>
#include <errno.h>
#include <fnmatch.h>
#include <glob.h>
#include <stdlib.h>
#include <string.h>

/* ── 动态缓冲：text 与 mask 同步增长 ── */
typedef struct { char *s, *m; size_t n, cap; } Buf;
static void binit(Buf *b) {
    b->cap = 32; b->n = 0;
    b->s = xmalloc(b->cap); b->m = xmalloc(b->cap);
    b->s[0] = b->m[0] = 0;
}
static void badd(Buf *b, char c, char m) {
    if (b->n + 2 > b->cap) {
        b->cap *= 2;
        b->s = xrealloc(b->s, b->cap);
        b->m = xrealloc(b->m, b->cap);
    }
    b->s[b->n] = c; b->m[b->n] = m; b->n++;
    b->s[b->n] = b->m[b->n] = 0;
}
static void badds(Buf *b, const char *s, char m) {
    if (!s) return;
    for (; *s; s++) badd(b, *s, m);
}
static Word bword(Buf *b) {
    Word w; w.text = b->s; w.quoted = b->m; return w;
}
static void wfree(Word *w) { free(w->text); free(w->quoted); w->text = w->quoted = NULL; }

static int is_meta(char c) {
    return c == '|' || c == '&' || c == ';' || c == '<' || c == '>'
        || c == '(' || c == ')' || c == '\n';
}
static int is_blank(char c) { return c == ' ' || c == '\t' || c == '\r'; }

/* ── UTF-8 辅助：按字符计数/定位（${#s} / ${s:off:len} 用）──
 * Android 与终端环境都是 UTF-8；旧实现按字节算，`${#s}` 把「橘猫」算成 6、
 * `${s:1:1}` 从汉字中间切开成乱码。 */
static int u8_seq(unsigned char c) {
    if (c < 0x80) return 1;
    if ((c & 0xE0) == 0xC0) return 2;
    if ((c & 0xF0) == 0xE0) return 3;
    if ((c & 0xF8) == 0xF0) return 4;
    return 1;
}
static int u8_count(const char *s) {
    int n = 0;
    if (!s) return 0;
    while (*s) { s += u8_seq((unsigned char)*s); n++; }
    return n;
}
/* 字符下标 idx（>=0）对应的字节偏移；越过末尾返回 strlen(s) */
static size_t u8_off(const char *s, long idx) {
    const char *p = s;
    if (idx <= 0) return 0;
    while (*p && idx > 0) { p += u8_seq((unsigned char)*p); idx--; }
    return (size_t)(p - s);
}

void lex_init(Lexer *l, const char *src) {
    l->p = src; l->line = 1; l->has_look = 0;
    memset(&l->look, 0, sizeof(l->look));
}

/* 扫描一个词，返回 Word；*p 前进到 metachar / blank / 结尾 */
/* $(...) / $((...)) 整段收进词（含嵌套括号/引号/空格），mask 统一用 m。
 * 内部的引号是**替换体自己的语法**（`$(expr 6 "*" 7)` 的 "*"），绝不参与
 * 外层引号的收尾判定 —— 旧实现只在外层词的主循环里做括号配平，双引号内
 * 一遇 `$(` 就直接把内层的 `"` 当收尾，`"[$(expr 6 "*" 7)]"` 被截成两半，
 * 参数凭空蒸发（真机「$() 里带引号的 * 丢参」的真凶）。 */
static void scan_cmdsub(Buf *b, const char **pp, int *line, char m) {
    const char *p = *pp;               /* 指向 '$' */
    badd(b, '$', m); badd(b, '(', m);
    p += 2;
    int depth = 1; char q = 0;
    while (*p && depth) {
        if (q) {
            if (*p == '\\' && p[1]) { badd(b, *p, m); badd(b, p[1], m); p += 2; continue; }
            if (*p == q) q = 0;
            badd(b, *p, m); p++; continue;
        }
        if (*p == '\'' || *p == '"') { q = *p; badd(b, *p, m); p++; continue; }
        if (*p == '\\') { if (p[1]) { badd(b, *p, m); badd(b, p[1], m); p += 2; continue; }
                          badd(b, *p, m); p++; continue; }
        if (*p == '(') depth++;
        else if (*p == ')') { depth--; if (!depth) { badd(b, ')', m); p++; break; } }
        if (*p == '\n') (*line)++;
        badd(b, *p, m);
        p++;
    }
    *pp = p;
}
/* `...` 整段收进词，内部转义/引号同样不参与外层收尾判定。 */
static void scan_backtick(Buf *b, const char **pp, int *line, char m) {
    const char *p = *pp;
    badd(b, '`', m); p++;
    while (*p && *p != '`') {
        if (*p == '\\' && p[1]) { badd(b, *p, m); badd(b, p[1], m); p += 2; continue; }
        if (*p == '\n') (*line)++;
        badd(b, *p, m); p++;
    }
    if (*p == '`') { badd(b, '`', m); p++; }
    *pp = p;
}
/* 把一个 Unicode 码点按 UTF-8 编码追加进 Buf（$'\uXXXX' / $'\UXXXXXXXX' 用）。 */
static void badd_utf8(Buf *b, unsigned long cp, char m) {
    if (cp < 0x80) badd(b, (char)cp, m);
    else if (cp < 0x800) {
        badd(b, (char)(0xC0 | (cp >> 6)), m);
        badd(b, (char)(0x80 | (cp & 0x3F)), m);
    } else if (cp < 0x10000) {
        badd(b, (char)(0xE0 | (cp >> 12)), m);
        badd(b, (char)(0x80 | ((cp >> 6) & 0x3F)), m);
        badd(b, (char)(0x80 | (cp & 0x3F)), m);
    } else if (cp <= 0x10FFFF) {
        badd(b, (char)(0xF0 | (cp >> 18)), m);
        badd(b, (char)(0x80 | ((cp >> 12) & 0x3F)), m);
        badd(b, (char)(0x80 | ((cp >> 6) & 0x3F)), m);
        badd(b, (char)(0x80 | (cp & 0x3F)), m);
    }
}
/* 解析 $'...' 里反斜杠后的转义序列（*pp 指向反斜杠之后）；结果按 's' 字面追加。
 * 2026-12-26 补：旧词法把 $'...' 当「$ + 单引号串」，\t \n \x41 \101 全是字面，
 * 前面还多出一个孤立的 $，整条 ANSI-C 引用不可用。 */
static void ansi_c_escape(Buf *b, const char **pp, char m) {
    const char *p = *pp;
    char c = *p;
    if (!c) return;
    p++;
    switch (c) {
    case 'a': badd(b, '\a', m); break;
    case 'b': badd(b, '\b', m); break;
    case 'e': case 'E': badd(b, 27, m); break;
    case 'f': badd(b, '\f', m); break;
    case 'n': badd(b, '\n', m); break;
    case 'r': badd(b, '\r', m); break;
    case 't': badd(b, '\t', m); break;
    case 'v': badd(b, '\v', m); break;
    case '\\': case '\'': case '"': case '?': badd(b, c, m); break;
    case 'x': {
        int v = 0, k = 0;
        while (k < 2 && isxdigit((unsigned char)*p)) {
            char h = *p;
            int d = isdigit((unsigned char)h) ? h - '0'
                  : (tolower((unsigned char)h) - 'a' + 10);
            v = v * 16 + d; p++; k++;
        }
        if (k) badd(b, (char)v, m); else { badd(b, '\\', m); badd(b, 'x', m); }
        break;
    }
    case 'u': case 'U': {
        int maxd = (c == 'u') ? 4 : 8;
        unsigned long v = 0; int k = 0;
        while (k < maxd && isxdigit((unsigned char)*p)) {
            char h = *p;
            int d = isdigit((unsigned char)h) ? h - '0'
                  : (tolower((unsigned char)h) - 'a' + 10);
            v = v * 16 + (unsigned long)d; p++; k++;
        }
        if (k) badd_utf8(b, v, m);
        else { badd(b, '\\', m); badd(b, c, m); }
        break;
    }
    case 'c': {
        if (*p) {
            char k = *p++;
            if (k == '\\' && *p == '\\') p++;
            badd(b, (char)(toupper((unsigned char)k) & 0x1F), m);
        } else { badd(b, '\\', m); badd(b, 'c', m); }
        break;
    }
    default:
        if (c >= '0' && c <= '7') {          /* \nnn 八进制（1~3 位） */
            int v = c - '0', k = 1;
            while (k < 3 && *p >= '0' && *p <= '7') { v = v * 8 + (*p - '0'); p++; k++; }
            badd(b, (char)(v & 0xFF), m);
        } else {
            /* 未知转义：bash 原样保留反斜杠与字符 */
            badd(b, '\\', m); badd(b, c, m);
        }
        break;
    }
    *pp = p;
}
static Word scan_word(const char **pp, int *line) {
    Buf b; binit(&b);
    const char *p = *pp;
    while (*p) {
        char c = *p;
        if (c == '\\') {
            if (p[1]) { badd(&b, p[1], 'e'); p += 2; }
            else { p++; }              /* 行尾续行：忽略 */
            continue;
        }
        if (c == '\'') {
            p++;
            while (*p && *p != '\'') {
                if (*p == '\n') (*line)++;
                badd(&b, *p++, 's');
            }
            if (*p == '\'') p++;
            continue;
        }
        /* ★ $'...' ANSI-C 引用：转义当场解码，整体按单引号字面（不展开/不拆分/不 glob）。 */
        if (c == '$' && p[1] == '\'') {
            p += 2;
            while (*p && *p != '\'') {
                if (*p == '\\' && p[1]) { p++; ansi_c_escape(&b, &p, 's'); continue; }
                if (*p == '\n') (*line)++;
                badd(&b, *p++, 's');
            }
            if (*p == '\'') p++;
            continue;
        }
        /* $"..." 本地化引用：等价于普通双引号（项目不做 gettext） */
        if (c == '$' && p[1] == '"') { p++; continue; }
        if (c == '"') {
            p++;
            while (*p && *p != '"') {
                if (*p == '\\') {
                    /* 双引号内只对 $ ` " \ 换行作转义 */
                    if (p[1] && strchr("$`\"\\\n", p[1])) {
                        if (p[1] == '\n') { p += 2; continue; }
                        badd(&b, p[1], 'e'); p += 2; continue;
                    }
                    badd(&b, '\\', 'd'); p++; continue;
                }
                /* ★ 双引号里的 $( ) / ` ` 是独立语法上下文：整段吞进来，
                 * 其内部引号是替换体自己的语法，绝不能当成外层引号收尾。 */
                if (*p == '$' && p[1] == '(') { scan_cmdsub(&b, &p, line, 'd'); continue; }
                if (*p == '`') { scan_backtick(&b, &p, line, 'd'); continue; }
                if (*p == '\n') (*line)++;
                badd(&b, *p, 'd');
                p++;
            }
            if (*p == '"') p++;
            continue;
        }
        /* ★ 进程替换 <(...) / >(...)：整段收进同一个词。
         * 与 $( ) 一样是独立语法上下文（空格不切词），但**不做**引号剥离 ——
         * 主体要原样交给子 shell 去解析，剥掉引号就改了语义。
         * 这里必须排在 is_meta 之前：`<` 本来是 metachar，走不到这里就成了
         * 「重定向 + 子 shell」，`cat <(echo x)` 会变成语法错。 */
        if ((c == '<' || c == '>') && p[1] == '(') {
            badd(&b, c, 0); badd(&b, '(', 0); p += 2;
            int depth = 1; char q = 0;
            while (*p) {
                if (q) {
                    if (*p == '\\' && p[1]) { badd(&b, *p, 'e'); badd(&b, p[1], 'e'); p += 2; continue; }
                    if (*p == q) q = 0;
                    badd(&b, *p, 'e'); p++; continue;
                }
                if (*p == '\\' && p[1]) { badd(&b, *p, 'e'); badd(&b, p[1], 'e'); p += 2; continue; }
                if (*p == '\'' || *p == '"') { q = *p; badd(&b, *p, 'l'); p++; continue; }
                if (*p == '\n') (*line)++;
                if (*p == '(') depth++;
                else if (*p == ')') { depth--; if (!depth) { badd(&b, ')', 0); p++; break; } }
                badd(&b, *p, 'l'); p++;
            }
            continue;
        }
        if (c == '$' && p[1] == '(') {
            /* ★ $(...) 内部是独立语法上下文：空格不切词、引号是替换体的语法。
             * 整段（含嵌套括号/引号/空格）进同一个 Word，
             * 由展开阶段的 param_expand 递归解析。 */
            scan_cmdsub(&b, &p, line, 0);
            continue;
        }
        if (c == '`') {
            scan_backtick(&b, &p, line, 0);
            continue;
        }
        if (is_meta(c) || is_blank(c)) break;
        /* 未引用的 $ ` 保留字符，mask 0 让展开阶段识别 */
        badd(&b, c, 0);
        p++;
    }
    *pp = p;
    return bword(&b);
}

/* 操作符优先匹配表 */
static const char *OPS[] = {
    /* 长的排前面：2>& 必须先于 2>，>& 必须先于 >，否则 fds 复制会被
     * 切成「重定向到名叫 &1 的文件」。
     * ★ `((` 必须先于 `(`：相邻双括号是算术命令（bash 同规则），
     *   `( (cmd) )`（有空格）才是嵌套子 shell。
     * ★ `{` `}` 不在表里：独立成词才当分组操作符（见 lex_next 前面的判定），
     *   `{a,b}` 是普通词，由花括号展开处理。 */
    "<<<", "<<-", "2>>", "2>&", "&&", "||", ">>", "<<", ";;&", ";;", ";&",
    "2>", "&>", ">&", "<&",
    "|", "&", ";", "<", ">", "((", "(", ")", NULL
};

Token lex_next(Lexer *l) {
    if (l->has_look) { l->has_look = 0; return l->look; }
    /* 必须用「已越过」而不是「已到达」：stop 指向本行那个 '
'，
     * 那个换行本身还要作为 T_NEWLINE 交给语法分析（否则命令不结束）。 */
    if (l->stop && l->p > l->stop) {           /* 本行已读完 → 跳到 here-doc 之后的正文 */
        l->p = l->resume ? l->resume : l->stop;
        l->stop = l->resume = NULL;
    }
    Token t; memset(&t, 0, sizeof(t));
    t.line = l->line;
    const char *p = l->p;
    while (is_blank(*p)) p++;
    if (!*p) { t.kind = T_EOF; l->p = p; return t; }
    if (*p == '#') {
        while (*p && *p != '\n') p++;
        /* 注释后交给换行处理 */
    }
    if (*p == '\n') {
        p++; l->line++;
        t.kind = T_NEWLINE; l->p = p; return t;
    }
    /* ★ `{` `}` 只有独立成词（后跟空白/操作符/结尾）时才是分组操作符；
     * `{a,b}` / `x{1,2}` 是一个普通词 —— 花括号展开在展开阶段做，与 bash
     * （`{` 是保留字、只在独立成词时生效）一致。旧实现见 `{` 就切操作符，
     * `echo {a,b}` 被拆成「{ + 词 a,b + }」再静默丢弃（裸词花括号不展开的真凶）。 */
    if (*p == '{' || *p == '}') {
        char nx = p[1];
        if (nx == 0 || is_blank(nx) || nx == '\n' || nx == ';' || nx == '|'
            || nx == '&' || nx == '<' || nx == '>' || nx == '(' || nx == ')'
            || nx == '#' || nx == '}') {
            t.kind = T_OP;
            t.op[0] = *p; t.op[1] = 0;
            p++;
            l->p = p;
            return t;
        }
    }
    /* ★ 带 fd 前缀的重定向：`3>file` / `3<&-` / `12>>log`。
     * 旧词法只认写死的 2> / 2>> / 2>&，fd≥3 被切成「数字词 + 重定向」，
     * 于是 `exec 3>f` 变成 exec 的实参 "3"（报 No such file），FD 重定向整体不可用。
     * 判定与 bash 一致：纯数字必须**紧贴** < 或 > 才算 fd 前缀。 */
    if (isdigit((unsigned char)*p)) {
        const char *q = p;
        while (isdigit((unsigned char)*q)) q++;
        if (*q == '<' || *q == '>') {
            static const char *const rops[] = {
                "<<<", "<<-", "<<", ">>", ">&", "<&", "<", ">", NULL
            };
            for (int i = 0; rops[i]; i++) {
                size_t rn = strlen(rops[i]);
                if (!strncmp(q, rops[i], rn)) {
                    size_t dn = (size_t)(q - p);
                    if (dn + rn < sizeof(t.op)) {
                        memcpy(t.op, p, dn);
                        memcpy(t.op + dn, rops[i], rn);
                        t.op[dn + rn] = 0;
                        t.kind = T_OP;
                        p = q + rn;
                        l->p = p;
                        return t;
                    }
                }
            }
        }
    }
    /* `{` `}` 只有独立成词时才是操作符；这里按 metachar 处理足够。
     * 例外：`<(` / `>(` 是进程替换的开头，必须当成词的起始、
     * 交给 scan_word 整段吞掉，否则会被切成「重定向 + 括号」。 */
    if (!((*p == '<' || *p == '>') && p[1] == '(')) {
        for (int i = 0; OPS[i]; i++) {
            size_t n = strlen(OPS[i]);
            if (!strncmp(p, OPS[i], n)) {
                t.kind = T_OP;
                snprintf(t.op, sizeof(t.op), "%s", OPS[i]);
                p += n;
                l->p = p;
                return t;
            }
        }
    }
    t.kind = T_WORD;
    const char *start = p;
    t.word = scan_word(&p, &l->line);
    l->p = p;
    /* 空词分两种，必须区别对待：
     *   ① 一个字符都没吃掉（p 没动）→ 说明这里是别的东西，跳过防止死循环；
     *   ② 吃掉了 `""` / `''` 但展开后是空 → **必须保留**。
     *      以前一律丢掉，于是 `f ""` 的 $# 是 0、`[[ -z "" ]]` 少一个操作数
     *      直接报语法错 —— 现象很像"双括号坏了"，实际是词法把空参数吃了。 */
    if (t.word.text[0] == 0 && p == start) {
        wfree(&t.word);
        return lex_next(l);
    }
    return t;
}
void lex_unget(Lexer *l, Token t) { l->look = t; l->has_look = 1; }
void token_free(Token *t) { if (t->kind == T_WORD) wfree(&t->word); }
void words_add(Words *w, Word x) {
    if (w->n + 1 > w->cap) {
        w->cap = w->cap ? w->cap * 2 : 8;
        w->v = xrealloc(w->v, sizeof(Word) * (size_t)w->cap);
    }
    w->v[w->n++] = x;
}
void words_free(Words *w) {
    for (int i = 0; i < w->n; i++) wfree(&w->v[i]);
    free(w->v); w->v = NULL; w->n = w->cap = 0;
}
Words lex_line(const char *line) {
    Lexer l; lex_init(&l, line);
    Words w = {0};
    for (;;) {
        Token t = lex_next(&l);
        if (t.kind == T_WORD) words_add(&w, t.word);
        else { token_free(&t); if (t.kind == T_EOF || t.kind == T_NEWLINE) break; }
    }
    return w;
}

long eval_arith(Ctx *c, const char *s, int *ok);   /* 前向：declare -i 赋值用 */
static char *param_expand(Ctx *c, const char *src, const char **end);  /* 前向：ar_primary 的 $ 展开用 */

/* ── 变量查找：从局部层往全局层 ── */
static const char *var_get(Ctx *c, const char *name) {
    for (int i = c->fun_depth; i >= 0; i--) {
        const char *v = scope_get(&c->scopes[i], name);
        if (v) return v;
    }
    return NULL;
}
static void var_set(Ctx *c, const char *name, const char *val, int exp) {
    /* 若局部层已存在同名则改局部，否则改全局 */
    for (int i = c->fun_depth; i >= 0; i--) {
        if (scope_get(&c->scopes[i], name)) {
            /* declare -i：赋值按算术表达式求值（n=5; n=n+3 → 8） */
            if (scope_get_attr(&c->scopes[i], name) & 4) {
                int ok = 0;
                long v = eval_arith(c, val, &ok);
                char buf[40]; snprintf(buf, sizeof(buf), "%ld", ok ? v : 0);
                scope_set(&c->scopes[i], name, buf, exp);
            } else scope_set(&c->scopes[i], name, val, exp);
            return;
        }
    }
    scope_set(&c->scopes[0], name, val, exp);
}
const char *ctx_var_get(Ctx *c, const char *n) { return var_get(c, n); }
void ctx_var_set(Ctx *c, const char *n, const char *v, int e) { var_set(c, n, v, e); }

/* ── 算术展开 ── */
typedef struct { const char *p; Ctx *c; int ok; int err; } Ar;   /* err: 0 普通 / 2 除以零 */
static long ar_expr(Ar *a);
static long ar_assign(Ar *a);
static void ar_skip(Ar *a) { while (*a->p == ' ' || *a->p == '\t') a->p++; }
static int ar_eat(Ar *a, const char *op) {
    ar_skip(a);
    size_t n = strlen(op);
    if (!strncmp(a->p, op, n)) { a->p += n; return 1; }
    return 0;
}
/* ── 算术左值：NAME 或 NAME[idx]（索引/关联数组按下标读写）── */
static long ar_lv_get(Ar *a, const char *name, long idx, int is_arr, int *found) {
    *found = 1;
    if (is_arr) {
        for (int i = a->c->fun_depth; i >= 0; i--)
            if (scope_arr_exists(&a->c->scopes[i], name)) {
                const char *v = scope_arr_get_at(&a->c->scopes[i], name, (int)idx);
                if (!v) { *found = 0; return 0; }
                char *e; return strtol(v, &e, 10);
            }
        *found = 0;
        return 0;
    }
    const char *v = var_get(a->c, name);
    if (!v) { *found = 0; return 0; }
    char *e; return strtol(v, &e, 10);
}
static void ar_lv_set(Ar *a, const char *name, long idx, int is_arr, long val) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%ld", val);
    if (is_arr) {
        /* 写到最近存在的层，否则全局（与 exec.c assign_scope 同规则） */
        int placed = 0;
        for (int i = a->c->fun_depth; i >= 1; i--)
            if (scope_arr_exists(&a->c->scopes[i], name)) {
                scope_arr_set_at(&a->c->scopes[i], name, (int)idx, buf);
                placed = 1; break;
            }
        if (!placed) scope_arr_set_at(&a->c->scopes[0], name, (int)idx, buf);
    } else {
        var_set(a->c, name, buf, -1);
    }
}
/* 解析名字[下标]；不是名字开头返回 0。 */
static int ar_parse_name(Ar *a, char *name, int nmax, long *idx, int *is_arr) {
    ar_skip(a);
    if (!(isalpha((unsigned char)*a->p) || *a->p == '_')) return 0;
    int n = 0;
    while (isalnum((unsigned char)*a->p) || *a->p == '_') {
        if (n < nmax - 1) name[n++] = *a->p;
        a->p++;
    }
    name[n] = 0;
    *is_arr = 0; *idx = 0;
    if (*a->p == '[') {
        a->p++;
        long i = ar_expr(a);
        ar_skip(a);
        if (*a->p != ']') { a->ok = 0; return 1; }
        a->p++;
        *is_arr = 1; *idx = i;
    }
    return 1;
}
static long ar_primary(Ar *a) {
    ar_skip(a);
    if (ar_eat(a, "(")) {
        long v = ar_expr(a);
        if (!ar_eat(a, ")")) a->ok = 0;
        return v;
    }
    /* 前缀 ++ / --（必须排在一元 +/- 之前，否则 ++i 会被拆成 +(+i)） */
    if ((a->p[0] == '+' && a->p[1] == '+') || (a->p[0] == '-' && a->p[1] == '-')) {
        int d = (a->p[0] == '+') ? 1 : -1;
        a->p += 2;
        char name[128]; long idx = 0; int is_arr = 0;
        if (!ar_parse_name(a, name, sizeof(name), &idx, &is_arr)) { a->ok = 0; return 0; }
        int found; long v = ar_lv_get(a, name, idx, is_arr, &found);
        v += d;
        ar_lv_set(a, name, idx, is_arr, v);
        return v;
    }
    if (*a->p == '!' ) { a->p++; return !ar_primary(a); }
    if (*a->p == '-') { a->p++; return -ar_primary(a); }
    if (*a->p == '~') { a->p++; return ~ar_primary(a); }
    if (*a->p == '+') { a->p++; return ar_primary(a); }
    if (isdigit((unsigned char)*a->p)) {
        /* ★ base#数字 进制常量（$((16#FF))=255、$((2#1010))=10、$((36#z))=35、
         * $((64#@))=62）。旧实现直接 strtol(base 0)，把 "16#FF" 读成 16 ——
         * 十六进制/二进制字面量全部静默算错。
         * 位值规则同 bash：base<=36 时 a-z/A-Z 都表示 10..35；base>36 时
         * 小写 a-z=10..35、大写 A-Z=36..61、@=62、_=63（故 `16#F_F` 非法）。 */
        const char *q = a->p;
        while (isdigit((unsigned char)*q)) q++;
        if (*q == '#') {
            int base = 0;
            for (const char *r = a->p; r < q; r++) base = base * 10 + (*r - '0');
            q++;
            if (base < 2 || base > 64) { a->ok = 0; a->p = q; return 0; }
            unsigned long v = 0; int any = 0;
            while (*q) {
                int d;
                unsigned char uc = (unsigned char)*q;
                if (uc >= '0' && uc <= '9') d = uc - '0';
                else if (uc >= 'a' && uc <= 'z') d = 10 + (uc - 'a');
                else if (uc >= 'A' && uc <= 'Z')
                    d = (base <= 36) ? 10 + (uc - 'A') : 36 + (uc - 'A');
                else if (base > 36 && uc == '@') d = 62;
                else if (base > 36 && uc == '_') d = 63;
                else break;
                if (d >= base) break;
                v = v * (unsigned long)base + (unsigned long)d;
                any = 1; q++;
            }
            if (!any) { a->ok = 0; a->p = q; return 0; }
            a->p = q;
            return (long)v;
        }
        char *e; long v = strtol(a->p, &e, 0); a->p = e; return v;
    }
    if (*a->p == '$') {
        /* 算术里的 $ 是参数展开：$1、${1}、$var、${var}、$(...) 都先展开成
         * 再取数值。原来只跳过一个 `$`，导致 $1 里的数字 1 匹配不到变量名
         * 分支、整体返回 0（递归/位置参数进算术全废）。 */
        const char *endp = NULL;
        char *val = param_expand(a->c, a->p + 1, &endp);
        a->p = endp;
        long r = 0;
        if (val) { char *e; r = strtol(val, &e, 10); free(val); }
        return r;
    }
    if (isalpha((unsigned char)*a->p) || *a->p == '_') {
        char name[128]; long idx = 0; int is_arr = 0;
        if (!ar_parse_name(a, name, sizeof(name), &idx, &is_arr)) { a->ok = 0; return 0; }
        int found;
        long r = ar_lv_get(a, name, idx, is_arr, &found);
        return r;
    }
    a->ok = 0;
    if (*a->p) a->p++;
    return 0;
}
/* 优先级从低到高逐层 */
static long ar_or(Ar *a);
static long ar_and(Ar *a);
static long ar_bitor(Ar *a);
static long ar_bitxor(Ar *a);
static long ar_bitand(Ar *a);
static long ar_eq(Ar *a);
static long ar_rel(Ar *a);
static long ar_shift(Ar *a);
static long ar_add(Ar *a);
static long ar_mul(Ar *a);
static long ar_expr(Ar *a) {
    long v = ar_or(a);
    if (ar_eat(a, "?")) {
        long x = ar_expr(a);
        if (!ar_eat(a, ":")) a->ok = 0;
        long y = ar_expr(a);
        return v ? x : y;
    }
    return v;
}
static long ar_or(Ar *a) {
    long v = ar_and(a);
    while (1) { if (ar_eat(a, "||")) v = ar_and(a) ? 1 : (v ? 1 : 0);
                else return v; }
}
static long ar_and(Ar *a) {  /* 需前置声明 */
    long v = ar_bitor(a);
    while (1) { if (ar_eat(a, "&&")) { long r = ar_bitor(a); v = (v && r) ? 1 : 0; }
                else return v; }
}
static long ar_bitor(Ar *a) {
    long v = ar_bitxor(a);
    for (;;) { if (ar_eat(a, "|") && !strchr("|", *a->p)) v |= ar_bitxor(a); else return v; }
}
static long ar_bitxor(Ar *a) {
    long v = ar_bitand(a);
    while (ar_eat(a, "^")) v ^= ar_bitand(a);
    return v;
}
static long ar_bitand(Ar *a) {
    long v = ar_eq(a);
    for (;;) { if (ar_eat(a, "&") && *a->p != '&') v &= ar_eq(a); else return v; }
}
static long ar_eq(Ar *a) {
    long v = ar_rel(a);
    for (;;) {
        if (ar_eat(a, "==")) v = (v == ar_rel(a));
        else if (ar_eat(a, "!=")) v = (v != ar_rel(a));
        else return v;
    }
}
static long ar_rel(Ar *a) {
    long v = ar_shift(a);
    for (;;) {
        if (ar_eat(a, "<=")) v = (v <= ar_shift(a));
        else if (ar_eat(a, ">=")) v = (v >= ar_shift(a));
        else if (ar_eat(a, "<") && *a->p != '<') v = (v < ar_shift(a));
        else if (ar_eat(a, ">") && *a->p != '>') v = (v > ar_shift(a));
        else return v;
    }
}
static long ar_shift(Ar *a) {
    long v = ar_add(a);
    for (;;) {
        if (ar_eat(a, "<<")) v <<= ar_add(a);
        else if (ar_eat(a, ">>")) v >>= ar_add(a);
        else return v;
    }
}
static long ar_add(Ar *a) {
    long v = ar_mul(a);
    for (;;) {
        if (ar_eat(a, "+")) v += ar_mul(a);
        else if (ar_eat(a, "-")) v -= ar_mul(a);
        else return v;
    }
}
static long ar_mul(Ar *a) {
    long v = ar_primary(a);
    for (;;) {
        if (ar_eat(a, "**")) {              /* 幂（左结合近似，够用） */
            long e = ar_primary(a), base = v, r = 1;
            if (e < 0) {
                r = 0;
            } else {
                for (long k = 0; k < e; k++) r *= base;
            }
            v = r;
        }
        else if (ar_eat(a, "*")) v *= ar_primary(a);
        else if (ar_eat(a, "/")) { long d = ar_primary(a); if (!d) { a->ok = 0; a->err = 2; return 0; } v /= d; }
        else if (ar_eat(a, "%")) { long d = ar_primary(a); if (!d) { a->ok = 0; a->err = 2; return 0; } v %= d; }
        else return v;
    }
}
/* ── 赋值与自增减（(( ... )) / for (( )) 的核心）──
 * a = b = 3 右结合；a[i] = x / a[i]++ 支持数组下标。 */
static long ar_assign(Ar *a) {
    ar_skip(a);
    char name[128]; long idx = 0; int is_arr = 0;
    const char *save = a->p;
    if (!ar_parse_name(a, name, sizeof(name), &idx, &is_arr))
        return ar_expr(a);
    ar_skip(a);
    /* 后缀 ++ / --：返回旧值 */
    if (a->p[0] == '+' && a->p[1] == '+') {
        a->p += 2;
        int f; long v = ar_lv_get(a, name, idx, is_arr, &f);
        ar_lv_set(a, name, idx, is_arr, v + 1);
        return v;
    }
    if (a->p[0] == '-' && a->p[1] == '-') {
        a->p += 2;
        int f; long v = ar_lv_get(a, name, idx, is_arr, &f);
        ar_lv_set(a, name, idx, is_arr, v - 1);
        return v;
    }
    /* 复合赋值（长的先试） */
    static const struct { const char *op; char kind; } CO[] = {
        {"<<=", 'L'}, {">>=", 'R'}, {"**=", 'P'}, {"+=", '+'}, {"-=", '-'},
        {"*=", '*'}, {"/=", '/'}, {"%=", '%'}, {"&=", '&'}, {"|=", '|'},
        {"^=", '^'}, {NULL, 0}
    };
    for (int k = 0; CO[k].op; k++) {
        size_t ol = strlen(CO[k].op);
        if (!strncmp(a->p, CO[k].op, ol)) {
            a->p += ol;
            long rhs = ar_assign(a);
            int f; long cur = ar_lv_get(a, name, idx, is_arr, &f);
            long nv = cur;
            switch (CO[k].kind) {
            case 'L': nv = cur << rhs; break;
            case 'R': nv = cur >> rhs; break;
            case 'P': {
                nv = 1;
                if (rhs < 0) nv = 0;
                else for (long k2 = 0; k2 < rhs; k2++) nv *= cur;
                break;
            }
            case '+': nv = cur + rhs; break;
            case '-': nv = cur - rhs; break;
            case '*': nv = cur * rhs; break;
            case '/': if (!rhs) { a->ok = 0; a->err = 2; return 0; } nv = cur / rhs; break;
            case '%': if (!rhs) { a->ok = 0; a->err = 2; return 0; } nv = cur % rhs; break;
            case '&': nv = cur & rhs; break;
            case '|': nv = cur | rhs; break;
            case '^': nv = cur ^ rhs; break;
            }
            ar_lv_set(a, name, idx, is_arr, nv);
            return nv;
        }
    }
    if (a->p[0] == '=' && a->p[1] != '=') {
        a->p++;
        long rhs = ar_assign(a);
        ar_lv_set(a, name, idx, is_arr, rhs);
        return rhs;
    }
    /* 不是赋值/自增 → 当普通表达式重解析（a == b、a < 3、a + 1 都走这里） */
    a->p = save;
    return ar_expr(a);
}
static long ar_comma(Ar *a) {
    long v = ar_assign(a);
    while (ar_eat(a, ",")) v = ar_assign(a);
    return v;
}
long eval_arith(Ctx *c, const char *s, int *ok) {
    Ar a = { s, c, 1, 0 };
    long v = ar_comma(&a);
    ar_skip(&a);
    if (*a.p) a.ok = 0;          /* 尾巴有残渣 = 语法错 */
    if (ok) *ok = a.ok;
    if (c) c->arith_err = a.ok ? 0 : (a.err ? a.err : 1);
    return v;
}

/* ── `${name<op><word>}` 的四种算子：- 默认值 / = 空时赋值 / + 备选值 / ? 报错 ──
 * colon=1 表示 `${name:<op><word>}`（空串也算「未设」）；colon=0 是 `${name<op><word>}`
 * （只有未定义才触发；已定义但为空是「已设」）。2026-12-26 补：旧实现只认带冒号的形式，
 * `${x-default}` / `${m[k]-none}` 会把 `-default}` 原样当文本吐出来。
 * 调用时 *pp 指向 <word> 起点，结束时 pp 与 endp 都推到 '}' 之后；返回新的 out（旧 out 已释放）。 */
static char *param_default_op(Ctx *c, const char *name, char *out, int is_set,
                              char op, int colon, const char **pp, const char **endp) {
    const char *q = *pp;
    const char *s0 = q;
    int depth = 0;
    while (*q) {
        if (q[0] == '$' && q[1] == '{') { depth++; q += 2; continue; }
        if (*q == '}') {
            if (depth == 0) break;
            depth--; q++; continue;
        }
        q++;
    }
    char *alt = xmalloc((size_t)(q - s0) + 1);
    memcpy(alt, s0, (size_t)(q - s0));
    alt[q - s0] = 0;
    if (*q == '}') q++;
    *pp = q;
    if (endp) *endp = q;

    int unset = !is_set;
    int empty = !out[0];
    int trig = colon ? (unset || empty) : unset;
    if (op == '-') {
        if (trig) {
            free(out);
            char *r = expand_text_nosplit(c, alt);
            free(alt);
            return r;
        }
        free(alt);
        return out;
    }
    if (op == '=') {
        if (trig) {
            char *r = expand_text_nosplit(c, alt);
            if (name && name[0]) var_set(c, name, r, -1);
            free(alt); free(out);
            return r;
        }
        free(alt);
        return out;
    }
    if (op == '+') {
        if (trig) { free(alt); free(out); return xstrdup(""); }
        char *r = expand_text_nosplit(c, alt);
        free(alt); free(out);
        return r;
    }
    /* op == '?'：未设时报错并请求退出 */
    if (trig) {
        char *msg = alt[0] ? expand_text_nosplit(c, alt) : NULL;
        fprintf(stderr, "anbash: %s: %s\n", name[0] ? name : "(parameter)",
                (msg && msg[0]) ? msg : "parameter null or not set");
        free(msg); free(alt); free(out);
        c->exit_requested = 1;
        c->nounset_hit = 1;
        return xstrdup("");
    }
    free(alt);
    return out;
}

static char *param_expand(Ctx *c, const char *src, const char **end) {
    const char *p = src; /* 指向 $ 之后 */
    char *out = NULL;
    /* 孤立的 `$`：正则结尾锚点 `[[ x =~ a$ ]]` 或字面 `$`，不能吞掉。 */
    if (!*p || *p == ' ' || *p == '\t' || *p == ')' || *p == ';' || *p == '|') {
        *end = p;
        return xstrdup("$");
    }
    if (*p == '(') {
        if (p[1] == '(') {              /* $(( 算术 )) */
            const char *q = p + 2; int depth = 1;
            while (*q && depth) {
                if (q[0] == '(' && q[1] == '(') { depth++; q += 2; continue; }
                if (q[0] == ')' && q[1] == ')') { depth--; q += 2; continue; }
                q++;
            }
            if (depth) { *end = q; return xstrdup(""); }
            char *expr = xmalloc((size_t)(q - (p + 2)) + 1);
            memcpy(expr, p + 2, (size_t)(q - (p + 2) - 2));
            expr[q - (p + 2) - 2] = 0;
            int ok = 1; long v = eval_arith(c, expr, &ok);
            if (!ok) {
                /* bash：算术展开出错（除以零等）报错并中止当前脚本、退出码 1。
                 * 旧实现只看 v 不看 ok —— `echo $((1/0))` 打印 0 且 rc=0，
                 * 静默算错（最危险的一类）。 */
                fprintf(stderr, "anbash: %s: %s\n", expr,
                        c->arith_err == 2 ? "除以零" : "算术表达式错误");
                free(expr);
                *end = q;
                c->exit_requested = 1;
                c->nounset_hit = 1;     /* 复用 unbound 的出口让 run_source 返回 1 */
                return xstrdup("");
            }
            free(expr);
            *end = q;
            return xasprintf("%ld", v);
        }
        /* $( 命令替换 )：找匹配的 ) */
        const char *q = p + 1; int depth = 1; char quote = 0;
        while (*q && depth) {
            if (quote) {
                if (*q == '\\' && q[1]) { q += 2; continue; }
                if (*q == quote) quote = 0;
                q++; continue;
            }
            if (*q == '\'' || *q == '"') { quote = *q++; continue; }
            if (*q == '(') depth++;
            else if (*q == ')') depth--;
            if (depth) q++;
        }
        if (depth) { *end = p + 1; return xstrdup(""); }
        char *body = xmalloc((size_t)(q - (p + 1)) + 1);
        memcpy(body, p + 1, (size_t)(q - (p + 1)));
        body[q - (p + 1)] = 0;
        *end = q + 1;
        /* ★ $(<file)：bash 的「读文件」语法糖（等价 $(cat file)，不 fork）。
         * 只认「< + 单个文件名词、后面什么都没有」的形态，其余照常当命令跑。
         * 旧实现把 `<file` 交给 capture_source 当命令解析（= 无命令的重定向），
         * 输出恒空 —— 「$(<file) 返回空」的真凶。 */
        {
            const char *bp = body;
            while (*bp == ' ' || *bp == '\t') bp++;
            if (*bp == '<') {
                const char *fp = bp + 1;
                while (*fp == ' ' || *fp == '\t') fp++;
                int dummy = 0;
                const char *after = fp;
                Word fw = scan_word(&after, &dummy);
                const char *ap = after;
                while (*ap == ' ' || *ap == '\t') ap++;
                if (fw.text[0] && !*ap) {
                    int nn = 0;
                    char **fv = expand_word_nosplit(c, &fw, &nn);
                    const char *fn = (nn == 1) ? fv[0] : NULL;
                    if (fn && *fn) {
                        FILE *rf = fopen(fn, "rb");
                        if (rf) {
                            size_t cap2 = 512, n2 = 0;
                            char *rb = xmalloc(cap2);
                            size_t got;
                            while ((got = fread(rb + n2, 1, cap2 - n2 - 1, rf)) > 0) {
                                n2 += got;
                                if (n2 + 1 >= cap2) { cap2 *= 2; rb = xrealloc(rb, cap2); }
                            }
                            fclose(rf);
                            rb[n2] = 0;
                            while (n2 && rb[n2 - 1] == '\n') rb[--n2] = 0;
                            strvec_free(fv); wfree(&fw); free(body);
                            return rb;
                        }
                        fprintf(stderr, "anbash: %s: %s\n", fn, strerror(errno));
                    }
                    strvec_free(fv);
                }
                wfree(&fw);
            }
        }
        extern char *capture_source(Ctx *, const char *, int *);
        int st = 0;
        char *r = capture_source(c, body, &st);
        free(body);
        return r ? r : xstrdup("");
    }
    /* 参数名 */
    char name[128]; int n = 0;
    int braced = (*p == '{');
    if (braced) p++;
    int indirect = 0;                       /* ${!name} 间接展开 */
    int p_set = 1;                          /* 参数是否已定义（无冒号算子 -/+/=/?: 判据） */
    if (*p == '!' && braced) {  /* ${!arr[@]} / ${!m[@]}：列出下标/键，\x01 分隔 */
        const char *save = p + 1;
        p++;
        int sn = 0; char sub[120];
        while (*p && *p != '}' && sn < 119) sub[sn++] = *p++;
        sub[sn] = 0;
        char *br = strstr(sub, "[@]");
        if (!br) br = strstr(sub, "[*]");
        if (br) {
            if (*p == '}') p++;
            *end = p;
            *br = 0;
            Scope *src = NULL;
            for (int i = c->fun_depth; i >= 0; i--)
                if (scope_arr_exists(&c->scopes[i], sub)) { src = &c->scopes[i]; break; }
            int kn = 0; char **keys = src ? scope_map_keys(src, sub, &kn) : NULL;
            Buf b; binit(&b);
            for (int i = 0; keys && keys[i]; i++) {
                if (i) badd(&b, '\x01', 0);
                badds(&b, keys[i], 0);
            }
            strvec_free(keys);
            return b.s;
        }
        /* 无括号 → ${!name} 间接展开（bash）：name 的值当变量名再取值。
         * 回退到正常解析，让后缀操作符链（# % / :- @…）照常作用于结果。 */
        p = save;
        indirect = 1;
    }
    if (*p == '#' && braced) {  /* ${#VAR} 或 ${#arr[@]} */
        p++;
        while (*p && *p != '}' && n < 120) name[n++] = *p++;
        name[n] = 0;
        if (*p == '}') p++;
        *end = p;
        if (!name[0])   /* ${#} = $#（位置参数个数）；空名不能落到 var_get("") 得 0 */
            return xasprintf("%d", c->argc0 > 0 ? c->argc0 - 1 : 0);
        /* ${#arr[@]} / ${#arr[*]} = 元素个数；这两个形态写错会静默给 0，
         * 因为 var_get("arr[@]") 当然找不到 —— 必须先按数组识别。 */
        char *br = strstr(name, "[@]");
        if (!br) br = strstr(name, "[*]");
        if (br) {
            *br = 0;
            int cnt = 0;
            for (int i = c->fun_depth; i >= 0; i--) {
                if (scope_arr_exists(&c->scopes[i], name)) {
                    cnt = scope_arr_count(&c->scopes[i], name);
                    break;
                }
            }
            return xasprintf("%d", cnt);
        }
        const char *v = var_get(c, name);
        return xasprintf("%d", u8_count(v));   /* 按字符数（不是字节数） */
    }
    if (isdigit((unsigned char)*p) || strchr("#?@*!$-0", *p)) {
        name[n++] = *p++;
    } else if (isalpha((unsigned char)*p) || *p == '_') {
        while ((isalnum((unsigned char)*p) || *p == '_') && n < 120)
            name[n++] = *p++;
    }
    name[n] = 0;
    const char *v = NULL;
    if (!strcmp(name, "?")) v = xasprintf("%d", c->last_status), out = (char *)v;
    else if (!strcmp(name, "$")) v = xasprintf("%ld", (long)c->shell_pid), out = (char *)v;
    else if (!strcmp(name, "!")) out = c->last_bg ? xasprintf("%ld", (long)c->last_bg) : xstrdup("");   /* 无后台任务时 bash 为空串而非 0 */
    else if (!strcmp(name, "#")) v = xasprintf("%d", c->argc0 > 0 ? c->argc0 - 1 : 0), out = (char *)v;
    else if (!strcmp(name, "0")) v = c->argv0 && c->argv0[0] ? c->argv0[0] : ANBASH_NAME, out = xstrdup(v);
    else if (!strcmp(name, "*") || !strcmp(name, "@")) {
        int at = !strcmp(name, "@");
        /* ${@:off[:len]} / ${*:off[:len]} 位置参数切片：按**参数**切（下标 0=$0），
         * 不再落到通用字符串子串分支按字节切（旧实现 ${@:1:2} 输出 "0 "）。 */
        if (braced && *p == ':') {
            p++;
            const char *s0 = p, *mid = NULL;
            int dep = 0;
            while (*p && *p != '}') {
                if (*p == '(') dep++;
                else if (*p == ')' && dep) dep--;
                else if (*p == ':' && dep == 0 && !mid) mid = p;
                p++;
            }
            size_t olen = (size_t)((mid ? mid : p) - s0);
            char *os = xmalloc(olen + 1);
            memcpy(os, s0, olen); os[olen] = 0;
            int ok1 = 1, ok2 = 1, has_len = 0;
            long off = eval_arith(c, os, &ok1);
            free(os);
            long ln = 0;
            if (mid) {
                const char *ls = mid + 1;
                size_t ll2 = (size_t)(p - ls);
                char *lss = xmalloc(ll2 + 1);
                memcpy(lss, ls, ll2); lss[ll2] = 0;
                ln = eval_arith(c, lss, &ok2);
                free(lss);
                has_len = 1;
            }
            if (*p == '}') p++;
            *end = p;
            long i0 = 0, i1 = 0;
            int ne = c->argc0;
            if (ok1 && (!has_len || ok2)) {
                if (off < 0) off += ne;
                long endp = !has_len ? ne : (ln < 0 ? ne + ln : off + ln);
                if (endp > ne) endp = ne;
                if (endp < 0) endp = 0;
                i0 = off < 0 ? 0 : off;
                i1 = endp;
                if (i0 > ne) i0 = ne;
                if (i1 < i0) i1 = i0;
            }
            const char *ifs_v = ctx_var_get(c, "IFS");
            char join_c = (ifs_v && *ifs_v) ? ifs_v[0] : ' ';
            int join_none = (ifs_v && !*ifs_v);
            Buf b; binit(&b);
            int first = 1;
            for (long i = i0; i < i1; i++) {
                if (!first) {
                    if (at) badd(&b, '\x01', 0);
                    else if (!join_none) badd(&b, join_c, 0);
                }
                first = 0;
                if (i >= 0 && i < c->argc0 && c->argv0[i]) badds(&b, c->argv0[i], 0);
            }
            free(out);
            return b.s;
        }
        /* `$*` 用空格拼成一个字段；`$@` 每个位置参数是一个字段 —— 用
         * \x01 作内部边界标记，expand_word/finish_fields 认识它。 */
        Buf b; binit(&b);
        for (int i = 1; i < c->argc0; i++) {
            if (i > 1) badd(&b, at ? '\x01' : ' ', 0);
            badds(&b, c->argv0[i], 0);
        }
        out = b.s; free(b.m);
    } else if (name[0] >= '1' && name[0] <= '9') {
        int i = name[0] - '0';
        v = (i < c->argc0 && c->argv0[i]) ? c->argv0[i] : "";
        out = xstrdup(v);
    } else if (braced && *p == '[') {
        /* ${arr[0]} / ${arr[@]} / ${arr[*]} / ${m[key]}（关联）。
         * 下标先展开：关联键允许 $k/${k}；索引按算术求值（$i / i+1）。
         * [@] 元素间插 \x01 供 finish_fields 切片，[*] 拼成空格串；
         * 索引数组的稀疏空洞跳过（bash 的 `${a[@]}` 只列已赋值下标）。 */
        const char *q = p + 1;
        char rawkey[256]; int kn = 0;
        while (*q && *q != ']' && kn < 250) rawkey[kn++] = *q++;
        rawkey[kn] = 0;
        if (*q == ']') {
            p = q + 1;
            int all = !strcmp(rawkey, "@") || !strcmp(rawkey, "*");
            int at = !strcmp(rawkey, "@");
            Scope *src = NULL;
            for (int i = c->fun_depth; i >= 0; i--)
                if (scope_arr_exists(&c->scopes[i], name)) { src = &c->scopes[i]; break; }
            Buf b; binit(&b);
            if (all) {
                int alen = 0;
                char **av = src ? scope_arr_get(src, name, &alen) : NULL;
                /* ★ ${a[@]:off[:len]} 数组切片：按**元素**切，不是按字符串字节切。
                 * 旧实现把 [@] 已拼成的串（含 \x01 分隔）丢给通用字符串子串分支，
                 * `${a[@]:1:2}` 于是切出 "er" 而不是 "one two"。 */
                int has_slice = 0, has_alen = 0;
                long aoff = 0, alen2 = 0;
                if (*p == ':') {
                    has_slice = 1;
                    p++;
                    const char *s0 = p, *mid = NULL;
                    int dep = 0;
                    while (*p && *p != '}') {
                        if (*p == '(') dep++;
                        else if (*p == ')' && dep) dep--;
                        else if (*p == ':' && dep == 0 && !mid) mid = p;
                        p++;
                    }
                    size_t olen = (size_t)((mid ? mid : p) - s0);
                    char *os = xmalloc(olen + 1);
                    memcpy(os, s0, olen); os[olen] = 0;
                    int ok1 = 1, ok2 = 1;
                    aoff = eval_arith(c, os, &ok1);
                    free(os);
                    if (mid) {
                        const char *ls = mid + 1;
                        size_t ll2 = (size_t)(p - ls);
                        char *lss = xmalloc(ll2 + 1);
                        memcpy(lss, ls, ll2); lss[ll2] = 0;
                        alen2 = eval_arith(c, lss, &ok2);
                        free(lss);
                        has_alen = 1;
                    }
                    if (!ok1 || (has_alen && !ok2)) { aoff = 0; has_alen = 0; }
                }
                const char **elems = xmalloc(sizeof(const char *) * (size_t)(alen + 1));
                int ne = 0;
                for (int i = 0; av && i < alen; i++)
                    if (av[i]) elems[ne++] = av[i];           /* 稀疏空洞跳过 */
                long i0 = 0, i1 = ne;
                if (has_slice) {
                    if (aoff < 0) aoff += ne;
                    long endp = !has_alen ? ne : (alen2 < 0 ? ne + alen2 : aoff + alen2);
                    if (endp > ne) endp = ne;
                    if (endp < 0) endp = 0;
                    i0 = aoff < 0 ? 0 : aoff;
                    i1 = endp;
                    if (i0 > ne) i0 = ne;
                    if (i1 < i0) i1 = i0;
                }
                const char *ifs_v = ctx_var_get(c, "IFS");
                char join_c = (ifs_v && *ifs_v) ? ifs_v[0] : ' ';
                int join_none = (ifs_v && !*ifs_v);      /* IFS= 时 ${a[*]} 直接拼接 */
                int first = 1;
                for (long i = i0; i < i1; i++) {
                    if (!first) {
                        if (at) badd(&b, '\x01', 0);
                        else if (!join_none) badd(&b, join_c, 0);
                    }
                    first = 0;
                    badds(&b, elems[i], 0);
                }
                free(elems);
                p_set = 1;
            } else {
                /* 下标展开：${m[$k]} / ${m[${k}]} / ${a[$i]} / ${a[i+1]} */
                char *kx = expand_text_nosplit(c, rawkey);
                size_t kl = strlen(kx);
                if (kl >= 2 && ((kx[0] == '"' && kx[kl - 1] == '"')
                                || (kx[0] == '\'' && kx[kl - 1] == '\''))) {
                    memmove(kx, kx + 1, kl - 2);
                    kx[kl - 2] = 0;
                }
                const char *e = NULL;
                if (src && !scope_arr_is_assoc(src, name)) {
                    int ok = 0;
                    long idx = eval_arith(c, kx, &ok);
                    if (!ok) { char *ep = NULL; idx = strtol(kx, &ep, 10); }
                    if (idx >= 0) e = scope_arr_get_at(src, name, (int)idx);
                } else if (src) {
                    e = scope_map_get(src, name, kx);
                }
                if (e) badds(&b, e, 0);
                p_set = (e != NULL);
                free(kx);
            }
            out = b.s; free(b.m);
            v = out;
        } else {
            v = "";
            out = xstrdup("");
            p_set = 0;
        }
    } else {
        v = var_get(c, name);
        p_set = (v != NULL);
        /* ★ 第 15 轮 set -u：未定义（且是合法变量名）时真报错并请求退出。
         * name 为空 / 特殊参数不走这里，避免 ${#} ${?} 之类被误判；
         * ${VAR:-w} ${VAR#pat} 等带后续操作符的形式按 bash 语义豁免。 */
        /* ★ strchr(s, '\0') 返回指向末尾 '\0' 的指针而非 NULL，必须先判 *p */
        int has_op = braced && *p && strchr(":#%/^,@-+=?", *p) != NULL;
        if (c->opt_nounset && !v && name[0] && !has_op) {
            fprintf(stderr, "anbash: %s: unbound variable\n", name);
            c->exit_requested = 1;
            c->nounset_hit = 1;
        }
        out = xstrdup(v ? v : "");
        if (indirect) {
            const char *iv = var_get(c, out);
            free(out);
            out = xstrdup(iv ? iv : "");
            v = out;
        }
    }
    /* ${VAR@Q} 单引号引用 / @U 全大写 / @L 全小写（bash 参数变换）。
     * 其余 @ 算子（A/a/K/k/E/P…）暂不支持：原样返回值本身。 */
    if (braced && *p == '@' && p[1]) {
        char aop = p[1];
        p += 2;
        if (*p == '}') p++;
        *end = p;
        if (aop == 'Q') {
            Buf b; binit(&b);
            badd(&b, '\'', 0);
            for (char *q = out; *q; q++) {
                if (*q == '\'') badds(&b, "'\\''", 0);
                else badd(&b, *q, 0);
            }
            badd(&b, '\'', 0);
            free(out);
            out = b.s; free(b.m);
        } else if (aop == 'U' || aop == 'L') {
            for (char *q = out; *q; q++)
                *q = (char)(aop == 'U' ? toupper((unsigned char)*q)
                                       : tolower((unsigned char)*q));
        }
        return out;
    }
    /* ★ 第 15 轮：${VAR#pat} / ## / % / %% / ${VAR/pat/rep} / //pat/rep。
     * 修饰词按字面取（不二次展开，见边界）；#/% 用 fnmatch(3) 与 case 同语义，
     * / 替换是 strstr 字面子串（不是 glob）。 */
    if (braced && (*p == '#' || *p == '%' || *p == '/')) {
        char op = *p++;
        int longest = 0, all = 0;
        if ((op == '#' || op == '%') && *p == op) { longest = 1; p++; }
        if (op == '/' && *p == '/') { all = 1; p++; }
        const char *as = p;
        while (*p && *p != '}') p++;
        char *arg = xmalloc((size_t)(p - as) + 1);
        memcpy(arg, as, (size_t)(p - as)); arg[p - as] = 0;
        if (*p == '}') p++;
        *end = p;
        char *r = NULL;
        if (op == '#' || op == '%') {
            size_t vl = strlen(out);
            size_t best = 0;
            int found = 0;
            for (size_t i = 0; i <= vl; i++) {
                char *cand = xmalloc(i + 1);
                memcpy(cand, op == '#' ? out : out + (vl - i), i);
                cand[i] = 0;
                int m = fnmatch(arg, cand, 0) == 0;
                free(cand);
                if (m) {
                    best = i; found = 1;
                    if (!longest) break;      /* # 最短匹配 */
                }
            }
            (void)found;
            if (op == '#') r = xstrdup(out + best);
            else {
                r = xmalloc(vl - best + 1);
                memcpy(r, out, vl - best); r[vl - best] = 0;
            }
        } else {
            char *slash = strchr(arg, '/');
            char *pat = arg, *rep = slash ? slash + 1 : "";
            if (slash) *slash = 0;
            /* ${VAR/#pat/rep} 锚定起点、${VAR/%pat/rep} 锚定终点（bash 语义，
             * 2026-12-14 oracle 定谳）：只在单斜杠形态生效（`//` 后的 # 是字面量），
             * 贪婪最长前/后缀 fnmatch 匹配，空模式在锚点处插入。 */
            int anchor = 0;
            if (!all && (pat[0] == '#' || pat[0] == '%')) {
                anchor = pat[0];
                memmove(pat, pat + 1, strlen(pat));
            }
            if (!anchor && !*pat) { r = xstrdup(out); free(arg); free(out); return r; }
            if (anchor) {
                size_t vl = strlen(out);
                size_t best = (size_t)-1;
                for (size_t i = vl + 1; i-- > 0; ) {   /* 从长到短 = 贪婪 */
                    char *cand = xmalloc(i + 1);
                    if (anchor == '#') memcpy(cand, out, i);
                    else memcpy(cand, out + (vl - i), i);
                    cand[i] = 0;
                    int m = fnmatch(pat, cand, 0) == 0;
                    free(cand);
                    if (m) { best = i; break; }
                }
                if (best == (size_t)-1) { r = xstrdup(out); }
                else {
                    size_t rl = strlen(rep);
                    r = xmalloc(vl - best + rl + 1);
                    if (anchor == '#') {
                        memcpy(r, rep, rl);
                        memcpy(r + rl, out + best, vl - best);
                        r[rl + vl - best] = 0;
                    } else {
                        memcpy(r, out, vl - best);
                        memcpy(r + vl - best, rep, rl);
                        r[vl - best + rl] = 0;
                    }
                }
                free(arg); free(out);
                return r;
            }
            Buf b; binit(&b);
            const char *cur = out;
            while (*cur) {
                char *hit = strstr(cur, pat);
                if (!hit) { badds(&b, cur, 0); break; }
                for (const char *q = cur; q < hit; q++) badd(&b, *q, 0);
                badds(&b, rep, 0);
                cur = hit + strlen(pat);
                if (!all) { badds(&b, cur, 0); break; }
            }
            r = b.s; free(b.m);
        }
        free(arg); free(out);
        return r;
    }
    /* ${VAR^} / ${VAR^^} / ${VAR,} / ${VAR,,} —— bash 4 大小写转换。
     * 单符号只转首字符，双符号转全部；只对 ASCII 生效（与 to*per 一致）。 */
    if (braced && (*p == '^' || *p == ',')) {
        char op = *p++;
        int all = 0;
        if (*p == op) { all = 1; p++; }
        if (*p == '}') p++;
        *end = p;
        if (op == '^') {
            if (all) for (char *q = out; *q; q++) *q = (char)toupper((unsigned char)*q);
            else if (*out) *out = (char)toupper((unsigned char)*out);
        } else {
            if (all) for (char *q = out; *q; q++) *q = (char)tolower((unsigned char)*q);
            else if (*out) *out = (char)tolower((unsigned char)*out);
        }
        return out;
    }
    /* ${VAR:-word} / ${VAR:=word} / ${VAR:+word} / ${VAR:?msg} / ${VAR:off[:len]}
     * ★ 第 27 轮：旧实现把所有 `:` 后缀都当默认值分支 —— `${s:2}` 的 "2" 被
     * 当成 :- 的默认值（永远不用），子串展开整体缺失，原样返回整串。
     * bash 语义：`:-` 空时用 word；`:=` 空时赋值；`:+` 非空时用 word；
     * `:?` 空/未设时报错；`:` 后跟数字/负号/表达式才是子串。 */
    if (braced && *p == ':' && (p[1] == '-' || p[1] == '=' || p[1] == '+' || p[1] == '?')) {
        char op = p[1];
        p += 2;
        return param_default_op(c, name, out, p_set, op, 1, &p, end);
    }
    if (braced && (*p == '-' || *p == '=' || *p == '+' || *p == '?')) {
        char op = *p;
        p += 1;
        return param_default_op(c, name, out, p_set, op, 0, &p, end);
    }
    if (braced && (*p == ':' || *p == '}')) {
        if (*p == ':') {
            /* 子串 ${VAR:offset[:len]}：offset/len 都按算术表达式求值。
             * 负 offset 从尾部数；越界返回空（bash 实测 ${s: -100} → 空）；
             * 负 len 表示「到倒数 |len| 处为止」。 */
            p++;
            const char *s0 = p, *mid = NULL;
            int depth = 0;
            while (*p && *p != '}') {
                if (*p == '(') depth++;
                else if (*p == ')' && depth) depth--;
                else if (*p == ':' && depth == 0 && !mid) mid = p;
                p++;
            }
            size_t off_len = (size_t)((mid ? mid : p) - s0);
            char *off_s = xmalloc(off_len + 1);
            memcpy(off_s, s0, off_len); off_s[off_len] = 0;
            char *len_s = NULL;
            if (mid) {
                const char *ls = mid + 1;
                size_t ll2 = (size_t)(p - ls);
                len_s = xmalloc(ll2 + 1);
                memcpy(len_s, ls, ll2); len_s[ll2] = 0;
            }
            if (*p == '}') p++;
            *end = p;
            int ok1 = 1, ok2 = 1, has_len = len_s != NULL;
            long off = eval_arith(c, off_s, &ok1);
            long ln = has_len ? eval_arith(c, len_s, &ok2) : 0;
            free(off_s); free(len_s);
            long slen = (long)u8_count(out);   /* 按字符（UTF-8 码点）不是字节 */
            char *r = NULL;
            if (!ok1 || (has_len && !ok2)) {
                r = xstrdup("");
            } else {
                if (off < 0) off += slen;
                long endpos;
                if (!has_len) endpos = slen;
                else endpos = (ln < 0) ? slen + ln : off + ln;
                if (endpos > slen) endpos = slen;
                if (endpos < 0) endpos = 0;
                if (off < 0 || off >= slen || endpos <= off) {
                    r = xstrdup("");
                } else {
                    size_t bo = u8_off(out, off), be = u8_off(out, endpos);
                    r = xmalloc(be - bo + 1);
                    memcpy(r, out + bo, be - bo);
                    r[be - bo] = 0;
                }
            }
            free(out);
            return r;
        }
        p++;
        *end = p;
        return out;
    }
    *end = p;
    return out;
}

/* 展开一个 Word 到「带 mask 的字符串」：mask 'u'=需拆分/glob, 'l'=字面
 * flags 位：1 = 不拆分 2 = 不 glob（`[[ ... ]]` 的操作数走这一档） */
typedef struct { char *s, *m; size_t n, cap; } XBuf;

/** 当前生效的展开开关，由 expand_word 从 Ctx.expand_flags 同步进来。 */
static int finish_flags = 0;

static char **finish_fields(XBuf x, int *n) {
    char **v = strvec_new();
    int *field_glob = NULL; int nf = 0, fcap = 0;   /* 每个字段是否含「未引用」glob 元字符 */
    Buf cur; binit(&cur);
    int has_glob = 0;
    /* flags 从调用链传进来（见 expand_word），这里通过静态变量承接：
     * 展开是纯函数式递归，没有并发，用一个文件内静态开关足够，且不必改
     * expand_word 的签名（它被 5 处调用，改签名就得同时改头文件）。 */
    int flags = finish_flags;
    /* 缓存长度：原来循环条件每次 strlen(x.s) 是 O(n²)，大 here-doc 直接超时。 */
    size_t xlen = strlen(x.s);
#define PUSH_FIELD() do {                                            \
        strvec_push(&v, xstrdup(cur.s));                              \
        if (nf >= fcap) { fcap = fcap ? fcap * 2 : 8;                 \
            field_glob = xrealloc(field_glob, sizeof(int)*(size_t)fcap); } \
        field_glob[nf++] = has_glob;                                  \
        free(cur.m); binit(&cur); has_glob = 0;                        \
    } while (0)
    for (size_t i = 0; i <= xlen; i++) {
        char c = x.s[i], m = x.m[i];
        int end = (i == xlen);
        /* ★ 只有未引用展开区('u')参与 IFS 字段拆分；
         *   'q'(双引号内展开) 与 'l'(字面/单引/转义) 里的空格必须保留。 */
        if (!(flags & 1) && !end && m == 'u' && (c == ' ' || c == '\t' || c == '\n')) {
            if (cur.n) PUSH_FIELD();
            continue;
        }
        if (end) {
            if (cur.n) PUSH_FIELD();
            break;
        }
        /* ★ `${arr[@]}` / `"$@"` 的字段边界。展开器用一个控制字节标记
         * 「这里切一个字段」；mask 'a' 表示它不是普通文本。
         * quoted `"${arr[@]}"` 也要切（bash 的 @ 就是干这个的），
         * 所以边界不受 flags&1 影响 —— 那一位只关 IFS 拆分。
         * `[[ ... ]]` 里按 flags&1 关掉，免得一个数组被拆成多个操作数。 */
        if (m == 'a') {
            if (flags & 1) {
                /* 不拆分模式下 `${arr[@]}` 的字段边界退化成一个空格：
                 * `x=${arr[@]}`（arr=a b c）该得 "a b c"，不是把元素焊成 "abc"。
                 * 边界仍只由 'a' 标记产生，与 IFS 拆分互不干扰。 */
                if (cur.n) badd(&cur, ' ', 'q');
                continue;
            }
            if (cur.n) PUSH_FIELD();
            continue;
        }
        badd(&cur, c, m);
        /* ★ 只有「未引用」('u') 的 glob 元字符才参与路径展开。
         * 单引/双引/反斜杠产生的 'l' 是字面量：'*.txt' / \*.txt / "*.txt"
         * 必须原样保留，否则 expr '6' '*' '7' 会把 * glob 成当前目录文件名，
         * 这正是真机上 `expr 6 \* 7` 报「Unexpected extra input」的根因。 */
        if (m == 'u' && strchr("*?[", c)) has_glob = 1;
    }
    free(cur.s);
    /* glob 展开：逐字段看它自己的 has_glob，不用再 strchr（那样会误伤字面 *） */
    if (!(flags & 2)) {
        char **out = strvec_new();
        for (int i = 0; v[i]; i++) {
            if (!field_glob[i]) { strvec_push(&out, xstrdup(v[i])); continue; }
            glob_t gl; memset(&gl, 0, sizeof(gl));
            if (glob(v[i], 0, NULL, &gl) == 0 && gl.gl_pathc) {
                for (size_t k = 0; k < gl.gl_pathc; k++)
                    strvec_push(&out, xstrdup(gl.gl_pathv[k]));
            } else strvec_push(&out, xstrdup(v[i]));
            globfree(&gl);
        }
        strvec_free(v); v = out;
    }
    free(field_glob);
    free(x.s); free(x.m);
    *n = strvec_len(v);
    return v;
}

/* 容量倍增：原来每个字符 xrealloc 两次，长 here-doc / 长变量展开是 O(n²)
 * （1M 文本要 200 万次 realloc，真机上几百 KB 就要十几秒甚至超时）。
 * n 只在这里维护；finish_fields 仍按 strlen 遍历，不受影响。 */
static void xinit(XBuf *x) {
    x->cap = 64; x->n = 0;
    x->s = xmalloc(x->cap); x->m = xmalloc(x->cap);
    x->s[0] = x->m[0] = 0;
}
static void xadd(XBuf *x, char c, char m) {
    if (x->n + 2 > x->cap) {
        while (x->n + 2 > x->cap) x->cap *= 2;
        x->s = xrealloc(x->s, x->cap); x->m = xrealloc(x->m, x->cap);
    }
    x->s[x->n] = c; x->m[x->n] = m;
    x->s[++x->n] = 0; x->m[x->n] = 0;
}
static void xadds(XBuf *x, const char *s, char m) { for (; s && *s; s++) xadd(x, *s, m); }

/* 从 '(' 起找配对的 ')'：跳过引号内容、跳过嵌套括号、跳过转义。
 * scan_word 阶段已经保证括号是配平的，这里只是复核，配不上就当普通字符。 */
static const char *match_paren(const char *p) {
    int depth = 0; char q = 0;
    for (; *p; p++) {
        if (q) {
            if (*p == '\\' && p[1]) { p++; continue; }
            if (*p == q) q = 0;
            continue;
        }
        if (*p == '\\' && p[1]) { p++; continue; }
        if (*p == '\'' || *p == '"') { q = *p; continue; }
        if (*p == '(') depth++;
        else if (*p == ')') { if (--depth == 0) return p; }
    }
    return NULL;
}

/* ── 花括号展开 {a,b} / {1..5[..step]}（bash：参数展开之前的纯文本级展开）──
 * 只动「未引用」的 { } 与顶层逗号；$()、` `、${}、<()、>(  区域整段跳过 ——
 * 里面的花括号是替换体自己的语法（`$(echo {a,b})` 由子 shell 自己展开）。
 * 赋值右值 / [[ ]] / case 模式 / here-doc 不做（bash 同），由 expand_word_core
 * 的 brace_ok 开关控制。展开顺序取「open 最小的有效模式」：
 * {a{b,c}} 先展内层（外层无逗号），{a,b{c,d}} 先展外层 —— 与 bash 实测一致。 */

/* 从 i 处跳过一个替换区（s[i] 是区头 ` $ 或 <( > (），返回区外下标。 */
static size_t brace_skip_region(const char *s, size_t i, size_t len) {
    char c = s[i];
    if (c == '`') {
        i++;
        while (i < len && s[i] != '`') { if (s[i] == '\\' && i + 1 < len) i++; i++; }
        return i < len ? i + 1 : i;
    }
    if (c == '$') {
        i++;
        if (i < len && s[i] == '{') {
            int depth = 0;
            while (i < len) {
                if (s[i] == '{') depth++;
                else if (s[i] == '}') { depth--; if (!depth) return i + 1; }
                i++;
            }
            return i;
        }
        if (i < len && s[i] == '(') {
            int depth = 0; char q = 0;
            while (i < len) {
                char ch = s[i];
                if (q) {
                    if (ch == '\\' && i + 1 < len) i++;
                    else if (ch == q) q = 0;
                    i++; continue;
                }
                if (ch == '\\' && i + 1 < len) { i += 2; continue; }
                if (ch == '\'' || ch == '"') { q = ch; i++; continue; }
                if (ch == '(') depth++;
                else if (ch == ')') { depth--; if (!depth) return i + 1; }
                i++;
            }
            return i;
        }
        if (i < len && (isalnum((unsigned char)s[i]) || s[i] == '_')) {
            while (i < len && (isalnum((unsigned char)s[i]) || s[i] == '_')) i++;
            return i;
        }
        return i < len ? i + 1 : i;
    }
    i += 2;                              /* <( 或 >( */
    int depth = 1; char q = 0;
    while (i < len && depth) {
        char ch = s[i];
        if (q) {
            if (ch == '\\' && i + 1 < len) i++;
            else if (ch == q) q = 0;
            i++; continue;
        }
        if (ch == '\\' && i + 1 < len) { i += 2; continue; }
        if (ch == '\'' || ch == '"') { q = ch; i++; continue; }
        if (ch == '(') depth++;
        else if (ch == ')') { depth--; if (!depth) return i + 1; }
        i++;
    }
    return i;
}

/* {X..Y[..S]} 判定：X/Y 同为整数（可带负号）或同为单字母。返回 1 有效。 */
static int brace_range_parse(const char *ct, size_t clen,
                             int *is_char, long *v1, long *v2, long *step) {
    /* 找两个 ".." 分隔点 */
    size_t dots[2]; int nd = 0;
    for (size_t i = 0; i + 1 < clen && nd < 2; i++)
        if (ct[i] == '.' && ct[i + 1] == '.') { dots[nd++] = i; i++; }
    if (nd == 0) return 0;
    size_t p1 = 0, p2 = dots[0], p3 = (nd > 1) ? dots[1] : clen, p4 = clen;
    size_t a_len = p2 - p1;
    size_t b_len = p3 - (p2 + 2);
    size_t s_len = (nd > 1) ? p4 - (p3 + 2) : 0;
    if (!a_len || !b_len) return 0;
    *step = 1;
    if (nd > 1) {
        char *tmp = xmalloc(s_len + 1);
        memcpy(tmp, ct + p3 + 2, s_len); tmp[s_len] = 0;
        char *e; *step = strtol(tmp, &e, 10);
        int bad = (*e != 0) || (*step == 0);
        free(tmp);
        if (bad) return 0;
    }
    /* 单字母范围 */
    if (a_len == 1 && b_len == 1 &&
        isalpha((unsigned char)ct[p1]) && isalpha((unsigned char)ct[p2 + 2])) {
        *is_char = 1;
        *v1 = (unsigned char)ct[p1];
        *v2 = (unsigned char)ct[p2 + 2];
        return 1;
    }
    /* 整数范围 */
    char *ta = xmalloc(a_len + 1), *tb = xmalloc(b_len + 1);
    memcpy(ta, ct + p1, a_len); ta[a_len] = 0;
    memcpy(tb, ct + p2 + 2, b_len); tb[b_len] = 0;
    char *ea, *eb;
    *v1 = strtol(ta, &ea, 10);
    *v2 = strtol(tb, &eb, 10);
    int ok = (*ea == 0) && (*eb == 0) && a_len && b_len;
    free(ta); free(tb);
    if (!ok) return 0;
    *is_char = 0;
    return 1;
}

typedef struct { size_t open, close; size_t commas[64]; int ncomma; } BracePair;

static Word *brace_expand(const Word *w, int *nout) {
    const char *s = w->text;
    const char *mk = w->quoted;
    size_t len = strlen(s);
    if (!len) return NULL;
    size_t stack[32]; int sp = 0;
    BracePair pairs[64]; int np = 0;
    struct { size_t pos, owner; } commas[64]; int nc = 0;
    for (size_t i = 0; i < len; i++) {
        if (mk[i] != 0) continue;                 /* 引号/转义区字面 */
        char c = s[i];
        if (c == '`' || c == '$'
            || ((c == '<' || c == '>') && i + 1 < len && s[i + 1] == '(')) {
            i = brace_skip_region(s, i, len) - 1;
            continue;
        }
        if (c == '{') {
            if (sp < 32) stack[sp++] = i;
            continue;
        }
        if (c == ',') {
            if (sp > 0 && nc < 64) { commas[nc].pos = i; commas[nc].owner = stack[sp - 1]; nc++; }
            continue;
        }
        if (c == '}') {
            if (sp == 0) continue;
            sp--;
            if (np < 64) {
                pairs[np].open = stack[sp];
                pairs[np].close = i;
                pairs[np].ncomma = 0;
                for (int k = 0; k < nc; k++)
                    if (commas[k].owner == stack[sp] && pairs[np].ncomma < 64)
                        pairs[np].commas[pairs[np].ncomma++] = commas[k].pos;
                np++;
            }
        }
    }
    /* 选 open 最小的有效模式 */
    BracePair *best = NULL;
    int best_range = 0;
    for (int i = 0; i < np; i++) {
        int valid = pairs[i].ncomma > 0, is_range = 0;
        if (!valid) {
            int ic; long v1, v2, st;
            size_t clen = pairs[i].close - pairs[i].open - 1;
            if (clen > 0 && brace_range_parse(s + pairs[i].open + 1, clen, &ic, &v1, &v2, &st))
                valid = 1, is_range = 1;
        }
        if (valid && (!best || pairs[i].open < best->open)) {
            best = &pairs[i]; best_range = is_range;
        }
    }
    if (!best) return NULL;

    /* 生成替代串 */
    char **alt_t = strvec_new();
    char **alt_m = strvec_new();
    int nalt = 0;
    if (best_range) {
        int ic; long v1, v2, st;
        size_t clen = best->close - best->open - 1;
        brace_range_parse(s + best->open + 1, clen, &ic, &v1, &v2, &st);
        long cur = v1;
        int dir = (v2 >= v1) ? 1 : -1;
        long step = st > 0 ? st : -st;
        for (int guard = 0; guard < 4096; guard++) {
            if (dir > 0 ? cur > v2 : cur < v2) break;
            char buf[32];
            if (ic) { buf[0] = (char)cur; buf[1] = 0; }
            else snprintf(buf, sizeof(buf), "%ld", cur);
            strvec_push(&alt_t, xstrdup(buf));
            size_t bl = strlen(buf);
            char *mm = xmalloc(bl + 1);
            memset(mm, 0, bl + 1);
            strvec_push(&alt_m, mm);
            nalt++;
            cur += dir * step;
        }
    } else {
        size_t seg = best->open + 1;
        for (int k = 0; k <= best->ncomma; k++) {
            size_t e = (k < best->ncomma) ? best->commas[k] : best->close;
            size_t al = e - seg;
            char *at = xmalloc(al + 1), *am = xmalloc(al + 1);
            memcpy(at, s + seg, al); at[al] = 0;
            memcpy(am, mk + seg, al); am[al] = 0;
            strvec_push(&alt_t, at);
            strvec_push(&alt_m, am);
            nalt++;
            seg = e + 1;
        }
    }

    /* 前缀 + 替代 + 后缀 组装 */
    size_t pre = best->open;
    size_t suf_start = best->close + 1;
    size_t suf_len = len - suf_start;
    Word *out = xmalloc(sizeof(Word) * (size_t)nalt);
    for (int k = 0; k < nalt; k++) {
        size_t al = strlen(alt_t[k]);
        size_t total = pre + al + suf_len;
        out[k].text = xmalloc(total + 1);
        out[k].quoted = xmalloc(total + 1);
        memcpy(out[k].text, s, pre);
        memcpy(out[k].quoted, mk, pre);
        memcpy(out[k].text + pre, alt_t[k], al);
        memcpy(out[k].quoted + pre, alt_m[k], al);
        memcpy(out[k].text + pre + al, s + suf_start, suf_len);
        memcpy(out[k].quoted + pre + al, mk + suf_start, suf_len);
        out[k].text[total] = 0;
        out[k].quoted[total] = 0;
    }
    strvec_free(alt_t);
    strvec_free(alt_m);
    *nout = nalt;
    return out;
}

static char **expand_word_core(Ctx *c, const Word *w, int *n, int flags, int brace_ok) {
    /* 空词必须产生**一个空参数**，不能凭空消失。
     *   触发场景：`f ""`（$# 应为 1）、`[[ -z "" ]]`（少一个操作数就变语法错）。
     *   区分依据：Word 存在但 text 为空 = 源码里确实写了 `""` 或 `''`；
     *   而 `$UNSET` 的 text 是 "$UNSET"，走到下面照常展开成 0 个字段。 */
    if (!w->text || !w->text[0]) {
        char **v = strvec_new();
        strvec_push(&v, xstrdup(""));
        if (n) *n = 1;
        return v;
    }
    /* 花括号展开在最前面（bash 语义：先于参数展开）；展开出的每个词递归走
     * 同一条展开流水线（变量/命令替换/glob 照常）。 */
    if (brace_ok) {
        int nb = 0;
        Word *bw = brace_expand(w, &nb);
        if (bw && nb > 0) {
            char **out = strvec_new();
            for (int i = 0; i < nb; i++) {
                int m = 0;
                char **fp = expand_word_core(c, &bw[i], &m, flags, 1);
                for (int k = 0; k < m; k++) strvec_push(&out, xstrdup(fp[k]));
                strvec_free(fp);
                wfree(&bw[i]);
            }
            free(bw);
            if (n) *n = strvec_len(out);
            return out;
        }
        if (bw) free(bw);
    }
    int saved_flags = finish_flags;
    finish_flags = flags;
    XBuf x; xinit(&x);
    const char *p = w->text;
    size_t idx = 0;
    int first = 1;
    while (*p) {
        char mask = w->quoted[idx];
        char ch = *p;
        /* 未引用且词首的 ~ */
        if (first && ch == '~' && (mask == 0)) {
            const char *home = getenv("HOME");
            const char *hv = var_get(c, "HOME");
            if (hv) home = hv;
            if (home && (!p[1] || p[1] == '/')) {
                xadds(&x, home, 'u'); p++; idx++; first = 0; continue;
            }
        }
        first = 0;
        /* ★ 进程替换：mask == 0 才算 —— bash 里 `"<(cmd)"` 是字面文本，
         * 双引号内的 `<(` 不做替换。这里同一标准。 */
        if ((ch == '<' || ch == '>') && p[1] == '(' && mask == 0) {
            const char *close = match_paren(p + 1);
            if (close) {
                size_t blen = (size_t)(close - (p + 2));
                char *body = xmalloc(blen + 1);
                memcpy(body, p + 2, blen); body[blen] = 0;
                char *path = procsubst_start(c, body, ch == '<');
                free(body);
                if (path) { xadds(&x, path, 'l'); free(path); }
                else       { xadds(&x, "", 'l'); }   /* 失败 → 空串，别让路径错位 */
                idx += (size_t)(close - p) + 1;
                p = close + 1;
                continue;
            }
        }
        if (ch == '$' && mask != 's' && mask != 'e') {
            const char *end = p + 1;
            char *r = param_expand(c, p + 1, &end);
            /* 双引号内不拆分 → 'q'(等同字面保留)。
             * 但 @ 系列展开返回的 \x01 是字段边界，必须单独标 'a'：
             * 一律按 'q' 塞进去的话 `"${arr[@]}"` 就只会得到一个拼接字段。 */
            char em = mask == 'd' ? 'q' : 'u';
            for (const char *q = r; *q; q++) xadd(&x, *q, *q == '\x01' ? 'a' : em);
            free(r);
            idx += (size_t)(end - p);
            p = end;
            continue;
        }
        if (ch == '`' && mask != 's' && mask != 'e') {
            const char *q = p + 1;
            while (*q && *q != '`') q++;
            char *body = xmalloc((size_t)(q - (p + 1)) + 1);
            memcpy(body, p + 1, (size_t)(q - (p + 1)));
            body[q - (p + 1)] = 0;
            extern char *capture_source(Ctx *, const char *, int *);
            int st = 0; char *r = capture_source(c, body, &st);
            if (r) { xadds(&x, r, mask == 'd' ? 'q' : 'u'); free(r); }
            free(body);
            idx += (size_t)(q - p) + (*q ? 1 : 0);
            p = *q ? q + 1 : q;
            continue;
        }
        /* 普通字符：单引/转义 → 字面；双引 → 字面；未引 → 可能拆分/glob */
        xadd(&x, ch, (mask == 's' || mask == 'e' || mask == 'd') ? 'l' : 'u');
        p++; idx++;
    }
    {
        char **out = finish_fields(x, n);
        finish_flags = saved_flags;
        return out;
    }
}

char **expand_word(Ctx *c, const Word *w, int *n) {
    return expand_word_core(c, w, n, c ? c->expand_flags : 0, 1);
}

char **expand_word_nosplit(Ctx *c, const Word *w, int *n) {
    /* flags=3：不 IFS 拆分、不 glob；brace_ok=0：赋值右值/[[ ]]/case 模式
     * 不做花括号展开（bash 实测 `x={a,b}` 右值就是字面 {a,b}）。
     * flags 走参数传进内核、不写 Ctx.expand_flags ——
     * 写 Ctx 会漏进命令替换 fork 出来的子进程，把 `$(ls *.txt)` 的 glob 也关掉。 */
    return expand_word_core(c, w, n, 3, 0);
}

char *expand_text_nosplit(Ctx *c, const char *s) {
    /* 纯文本（无 quoted mask 信息）的不拆分展开：here-doc/here-string 正文、
     * case 主语这类「换行/空格是内容不是分隔符」的场合。 */
    size_t len = strlen(s);
    Word w; w.text = xstrdup(s); w.quoted = xmalloc(len + 1);
    memset(w.quoted, 0, len + 1);
    int m = 0;
    char **v = expand_word_core(c, &w, &m, 3, 0);   /* here-doc/主语：无花括号展开 */
    free(w.text); free(w.quoted);
    char *out = xstrdup(m > 0 ? v[0] : "");
    strvec_free(v);
    return out;
}

char *expand_to_string(Ctx *c, const Word *w) {
    int n = 0;
    char **v = expand_word(c, w, &n);
    Buf b; binit(&b);
    for (int i = 0; i < n; i++) {
        if (i) badd(&b, ' ', 0);
        badds(&b, v[i], 0);
    }
    char *s = b.s; free(b.m);
    strvec_free(v);
    return s;
}

char **expand_words(Ctx *c, Words *ws, int *n) {
    char **v = strvec_new();
    for (int i = 0; i < ws->n; i++) {
        int m = 0;
        char **p = expand_word(c, &ws->v[i], &m);
        for (int k = 0; k < m; k++) strvec_push(&v, xstrdup(p[k]));
        strvec_free(p);
    }
    *n = strvec_len(v);
    return v;
}
