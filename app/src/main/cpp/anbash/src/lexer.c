/* Anbash 词法器与展开引擎
 * 自研：引号 mask、参数展开、命令替换、算术展开、波浪号、字段拆分、glob。
 */
#include "anbash.h"
#include <ctype.h>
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

void lex_init(Lexer *l, const char *src) {
    l->p = src; l->line = 1; l->has_look = 0;
    memset(&l->look, 0, sizeof(l->look));
}

/* 扫描一个词，返回 Word；*p 前进到 metachar / blank / 结尾 */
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
                if (*p == '\n') (*line)++;
                if (*p == '$' || *p == '`') badd(&b, *p, 'd');
                else badd(&b, *p, 'd');
                p++;
            }
            if (*p == '"') p++;
            continue;
        }
        if (c == '$' && p[1] == '(') {
            /* ★ $(...) 内部是独立语法上下文：空格不切词。
             * 整段（含嵌套括号/引号/空格）进同一个 Word，
             * 由展开阶段的 param_expand 递归解析。
             */
            badd(&b, '$', 0); badd(&b, '(', 0); p += 2;
            int depth = 1; char quote = 0;
            while (*p && depth) {
                if (quote) {
                    if (*p == '\\' && p[1]) {
                        badd(&b, *p, 'e'); badd(&b, p[1], 'e'); p += 2; continue;
                    }
                    if (*p == quote) quote = 0;
                    badd(&b, *p, 'e'); p++; continue;
                }
                if (*p == '\'' || *p == '"') {
                    quote = *p; badd(&b, *p, 'd'); p++; continue;
                }
                if (*p == '(') depth++;
                else if (*p == ')') {
                    depth--;
                    if (!depth) { badd(&b, ')', 0); p++; break; }
                }
                if (*p == '\n') (*line)++;
                badd(&b, *p, 0);
                p++;
            }
            continue;
        }
        if (c == '`') {
            badd(&b, '`', 0); p++;
            while (*p && *p != '`') {
                if (*p == '\n') (*line)++;
                badd(&b, *p, 'e'); p++;
            }
            if (*p == '`') { badd(&b, '`', 0); p++; }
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
    "<<<", "2>>", "&&", "||", ">>", "<<", ";;", "2>", "&>",
    "|", "&", ";", "<", ">", "(", ")", "{", "}", NULL
};

Token lex_next(Lexer *l) {
    if (l->has_look) { l->has_look = 0; return l->look; }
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
    /* `{` `}` 只有独立成词时才是操作符；这里按 metachar 处理足够 */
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
    t.kind = T_WORD;
    t.word = scan_word(&p, &l->line);
    l->p = p;
    if (t.word.text[0] == 0) { /* 空词（理论上不会发生） */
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
    for (int i = c->fun_depth; i >= 1; i--) {
        if (scope_get(&c->scopes[i], name)) {
            scope_set(&c->scopes[i], name, val, exp); return;
        }
    }
    scope_set(&c->scopes[0], name, val, exp);
}
const char *ctx_var_get(Ctx *c, const char *n) { return var_get(c, n); }
void ctx_var_set(Ctx *c, const char *n, const char *v, int e) { var_set(c, n, v, e); }

/* ── 算术展开 ── */
typedef struct { const char *p; Ctx *c; int ok; } Ar;
static long ar_expr(Ar *a);
static void ar_skip(Ar *a) { while (*a->p == ' ' || *a->p == '\t') a->p++; }
static int ar_eat(Ar *a, const char *op) {
    ar_skip(a);
    size_t n = strlen(op);
    if (!strncmp(a->p, op, n)) { a->p += n; return 1; }
    return 0;
}
static long ar_primary(Ar *a) {
    ar_skip(a);
    if (ar_eat(a, "(")) {
        long v = ar_expr(a);
        if (!ar_eat(a, ")")) a->ok = 0;
        return v;
    }
    if (*a->p == '!' ) { a->p++; return !ar_primary(a); }
    if (*a->p == '-') { a->p++; return -ar_primary(a); }
    if (*a->p == '~') { a->p++; return ~ar_primary(a); }
    if (*a->p == '+') { a->p++; return ar_primary(a); }
    if (isdigit((unsigned char)*a->p)) {
        char *e; long v = strtol(a->p, &e, 0); a->p = e; return v;
    }
    if (*a->p == '$') { a->p++; }
    if (isalpha((unsigned char)*a->p) || *a->p == '_') {
        const char *s = a->p;
        while (isalnum((unsigned char)*a->p) || *a->p == '_') a->p++;
        char *n = xmalloc((size_t)(a->p - s) + 1);
        memcpy(n, s, (size_t)(a->p - s)); n[a->p - s] = 0;
        const char *v = var_get(a->c, n);
        free(n);
        if (!v) return 0;
        char *e; long r = strtol(v, &e, 10);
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
        if (ar_eat(a, "*")) v *= ar_primary(a);
        else if (ar_eat(a, "/")) { long d = ar_primary(a); if (!d) { a->ok = 0; return 0; } v /= d; }
        else if (ar_eat(a, "%")) { long d = ar_primary(a); if (!d) { a->ok = 0; return 0; } v %= d; }
        else return v;
    }
}
long eval_arith(Ctx *c, const char *s, int *ok) {
    Ar a = { s, c, 1 };
    long v = ar_expr(&a);
    if (ok) *ok = a.ok;
    return v;
}

/* ── 展开核心 ── */
static char *param_expand(Ctx *c, const char *src, const char **end) {
    const char *p = src; /* 指向 $ 之后 */
    char *out = NULL;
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
    if (*p == '#' && braced) {  /* ${#VAR} */
        p++;
        while (*p && *p != '}' && n < 120) name[n++] = *p++;
        name[n] = 0;
        const char *v = var_get(c, name);
        if (*p == '}') p++;
        *end = p;
        return xasprintf("%zu", v ? strlen(v) : 0);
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
    else if (!strcmp(name, "!")) v = xasprintf("%ld", (long)c->last_bg), out = (char *)v;
    else if (!strcmp(name, "#")) v = xasprintf("%d", c->argc0 > 0 ? c->argc0 - 1 : 0), out = (char *)v;
    else if (!strcmp(name, "0")) v = c->argv0 && c->argv0[0] ? c->argv0[0] : ANBASH_NAME, out = xstrdup(v);
    else if (!strcmp(name, "*") || !strcmp(name, "@")) {
        Buf b; binit(&b);
        for (int i = 1; i < c->argc0; i++) {
            if (i > 1) badd(&b, ' ', 0);
            badds(&b, c->argv0[i], 0);
        }
        out = b.s; free(b.m);
    } else if (name[0] >= '1' && name[0] <= '9') {
        int i = name[0] - '0';
        v = (i < c->argc0 && c->argv0[i]) ? c->argv0[i] : "";
        out = xstrdup(v);
    } else {
        v = var_get(c, name);
        /* ★ 第 15 轮 set -u：未定义（且是合法变量名）时真报错并请求退出。
         * name 为空 / 特殊参数不走这里，避免 ${#} ${?} 之类被误判；
         * ${VAR:-w} ${VAR#pat} 等带后续操作符的形式按 bash 语义豁免。 */
        /* ★ strchr(s, '\0') 返回指向末尾 '\0' 的指针而非 NULL，必须先判 *p */
        int has_op = braced && *p && strchr(":#%/", *p) != NULL;
        if (c->opt_nounset && !v && name[0] && !has_op) {
            fprintf(stderr, "anbash: %s: unbound variable\n", name);
            c->exit_requested = 1;
            c->nounset_hit = 1;
        }
        out = xstrdup(v ? v : "");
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
            if (!*pat) { r = xstrdup(out); free(arg); free(out); return r; }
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
    /* ${VAR:-word} / ${VAR:=word} */
    if (braced && (*p == ':' || *p == '}')) {
        int assign = 0, use_alt = 0;
        char *alt = NULL;
        if (*p == ':') {
            p++;
            if (*p == '-' || *p == '=') { assign = (*p == '='); p++; use_alt = 1; }
            const char *s = p;
            while (*p && *p != '}') p++;
            alt = xmalloc((size_t)(p - s) + 1);
            memcpy(alt, s, (size_t)(p - s)); alt[p - s] = 0;
        }
        if (*p == '}') p++;
        *end = p;
        if (use_alt && (!out[0])) {
            if (assign && name[0]) var_set(c, name, alt, -1);
            free(out); return alt;
        }
        free(alt);
        return out;
    }
    *end = p;
    return out;
}

/* 展开一个 Word 到「带 mask 的字符串」：mask 'u'=需拆分/glob, 'l'=字面 */
typedef struct { char *s, *m; } XBuf;
static char **finish_fields(XBuf x, int *n) {
    char **v = strvec_new();
    Buf cur; binit(&cur);
    int has_glob = 0;
    for (size_t i = 0; i <= strlen(x.s); i++) {
        char c = x.s[i], m = x.m[i];
        int end = (i == strlen(x.s));
        /* ★ 只有未引用展开区('u')参与 IFS 字段拆分；
         *   'q'(双引号内展开) 与 'l'(字面/单引/转义) 里的空格必须保留。 */
        if (!end && m == 'u' && (c == ' ' || c == '\t' || c == '\n')) {
            if (cur.n) { strvec_push(&v, xstrdup(cur.s)); free(cur.m); binit(&cur); has_glob = 0; }
            continue;
        }
        if (end) {
            if (cur.n) { strvec_push(&v, xstrdup(cur.s)); free(cur.m); }
            break;
        }
        badd(&cur, c, m);
        if (m == 'u' || m == 'l') { if (strchr("*?[", c)) has_glob = 1; }
    }
    free(cur.s);
    /* glob 展开 */
    if (has_glob) {
        char **out = strvec_new();
        for (int i = 0; v[i]; i++) {
            int g = 0;
            for (size_t k = 0; v[i][k]; k++)
                if (strchr("*?[", v[i][k])) { g = 1; break; }
            if (!g) { strvec_push(&out, xstrdup(v[i])); continue; }
            glob_t gl; memset(&gl, 0, sizeof(gl));
            if (glob(v[i], 0, NULL, &gl) == 0 && gl.gl_pathc) {
                for (size_t k = 0; k < gl.gl_pathc; k++)
                    strvec_push(&out, xstrdup(gl.gl_pathv[k]));
            } else strvec_push(&out, xstrdup(v[i]));
            globfree(&gl);
        }
        strvec_free(v); v = out;
    }
    free(x.s); free(x.m);
    *n = strvec_len(v);
    return v;
}

static void xadd(XBuf *x, char c, char m) {
    size_t n = strlen(x->s);
    x->s = xrealloc(x->s, n + 2); x->m = xrealloc(x->m, n + 2);
    x->s[n] = c; x->m[n] = m;
    x->s[n + 1] = x->m[n + 1] = 0;
}
static void xadds(XBuf *x, const char *s, char m) { for (; s && *s; s++) xadd(x, *s, m); }

char **expand_word(Ctx *c, const Word *w, int *n) {
    XBuf x = { xstrdup(""), xstrdup("") };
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
        if (ch == '$' && mask != 's' && mask != 'e') {
            const char *end = p + 1;
            char *r = param_expand(c, p + 1, &end);
            /* 双引号内不拆分 → 'q'(等同字面保留) */
            xadds(&x, r, mask == 'd' ? 'q' : 'u');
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
    return finish_fields(x, n);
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
