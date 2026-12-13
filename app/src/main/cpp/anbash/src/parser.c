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
static int is_assign_word(Word *w) {
    /* 未引用的 '=' 且左侧是合法变量名 */
    const char *p = w->text;
    size_t i = 0;
    while (p[i] && p[i] != '=') {
        if (w->quoted[i] != 0) return 0;
        i++;
    }
    if (p[i] != '=' || w->quoted[i] != 0 || i == 0) return 0;
    char *n = xmalloc(i + 1);
    memcpy(n, p, i); n[i] = 0;
    int ok = is_varname(n);
    free(n);
    return ok;
}

typedef struct { Lexer lx; Token cur; int err; } P;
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

static void parse_redir(P *p, Node *n) {
    Token t = p->cur;
    Redir r; memset(&r, 0, sizeof(r));
    r.fd = 1; r.flags = 0;
    if (!strcmp(t.op, "<"))      { r.fd = 0; r.op = 2; }
    else if (!strcmp(t.op, ">"))  { r.op = 0; }
    else if (!strcmp(t.op, ">>")) { r.op = 1; }
    else if (!strcmp(t.op, "<<<")){ r.op = 4; }
    else if (!strcmp(t.op, "2>")) { r.fd = 2; r.op = 0; }
    else if (!strcmp(t.op, "2>>")){ r.fd = 2; r.op = 1; }
    else if (!strcmp(t.op, "&>")) { r.op = 5; }
    else if (!strcmp(t.op, "<<")) { r.op = 6; }
    else return;
    pnext(p);
    if (p->cur.kind != T_WORD) { perr("redirection target missing after %s", t.op); p->err = 1; return; }
    r.file = xstrdup(p->cur.word.text);
    if (r.op == 4 || r.op == 6) r.heredoc = xstrdup(r.file);
    pnext(p);
    radd(n, r);
}

static Node *parse_simple(P *p) {
    Node *n = nnew(N_CMD);
    while (1) {
        if (p->cur.kind == T_WORD) {
            words_add(&n->words, p->cur.word);
            memset(&p->cur.word, 0, sizeof(p->cur.word));  /* 所有权转给 AST */
            pnext(p);
            continue;
        }
        if (p->cur.kind == T_OP &&
            (!strcmp(p->cur.op, "<") || !strcmp(p->cur.op, ">")
             || !strcmp(p->cur.op, ">>") || !strcmp(p->cur.op, "<<<")
             || !strcmp(p->cur.op, "2>") || !strcmp(p->cur.op, "2>>")
             || !strcmp(p->cur.op, "&>") || !strcmp(p->cur.op, "<<"))) {
            parse_redir(p, n);
            continue;
        }
        break;
    }
    if (n->words.n == 0 && n->redirs.n == 0) { node_free(n); return NULL; }
    /* 全是赋值词 → N_ASSIGN */
    int allassign = 1;
    for (int i = 0; i < n->words.n; i++)
        if (!is_assign_word(&n->words.v[i])) { allassign = 0; break; }
    if (allassign) n->kind = N_ASSIGN;
    return n;
}

static Node *parse_if(P *p) {
    pnext(p);                              /* if */
    Node *n = nnew(N_IF);
    Node *cond = parse_list(p, 1);
    if (!cond || p->err) { perr("if: condition missing", NULL); p->err = 1; return n; }
    if (!is_kw(&p->cur, "then")) { perr("if: expected 'then', got '%s'", p->cur.kind == T_WORD ? p->cur.word.text : p->cur.op); p->err = 1; return n; }
    pnext(p);
    Node *body = parse_list(p, 2);
    nadd(n, cond); nadd(n, body ? body : nnew(N_LIST));
    while (is_kw(&p->cur, "elif")) {
        pnext(p);
        Node *c2 = parse_list(p, 1);
        if (!is_kw(&p->cur, "then")) { perr("elif: expected 'then'", NULL); p->err = 1; break; }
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
    if (!is_kw(&p->cur, "fi")) { perr("if: expected 'fi'", NULL); p->err = 1; }
    else pnext(p);
    return n;
}

static Node *parse_for(P *p) {
    pnext(p);
    if (p->cur.kind != T_WORD || !is_varname(p->cur.word.text)) {
        perr("for: variable name expected", NULL); p->err = 1; return nnew(N_LIST);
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
    if (!is_kw(&p->cur, "do")) { perr("for: expected 'do'", NULL); p->err = 1; return n; }
    pnext(p);
    Node *body = parse_list(p, 4);
    if (!is_kw(&p->cur, "done")) { perr("for: expected 'done'", NULL); p->err = 1; }
    else pnext(p);
    nadd(n, body ? body : nnew(N_LIST));
    return n;
}

static Node *parse_while(P *p) {
    int until = is_kw(&p->cur, "until");
    pnext(p);
    Node *n = nnew(N_WHILE); n->op = until;
    nadd(n, parse_list(p, 1));
    if (!is_kw(&p->cur, "do")) { perr("while: expected 'do'", NULL); p->err = 1; return n; }
    pnext(p);
    nadd(n, parse_list(p, 4));
    if (!is_kw(&p->cur, "done")) { perr("while: expected 'done'", NULL); p->err = 1; }
    else pnext(p);
    return n;
}

static Node *parse_case(P *p) {
    pnext(p);
    Node *n = nnew(N_CASE);
    if (p->cur.kind != T_WORD) { perr("case: subject missing", NULL); p->err = 1; return n; }
    n->name = xstrdup(p->cur.word.text);
    /* 主语模板可能带引号 mask，简化：只存文本，执行时按字面展开 */
    pnext(p); skip_nl(p);
    if (!is_kw(&p->cur, "in")) { perr("case: expected 'in'", NULL); p->err = 1; return n; }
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
        if (!is_op(&p->cur, ")")) { perr("case: expected ')'", NULL); p->err = 1; break; }
        pnext(p);
        Node *body = parse_list(p, 5);
        nadd(n, body ? body : nnew(N_LIST));
        n->patterns.v = xrealloc(n->patterns.v, sizeof(Word) * (size_t)(n->patterns.n + pats.n));
        for (int i = 0; i < pats.n; i++) n->patterns.v[n->patterns.n++] = pats.v[i];
        free(pats.v);
        /* 记录该 clause 的模式个数：用 name 不行，借 redirs 存计数 */
        Redir mark; memset(&mark, 0, sizeof(mark)); mark.fd = pats.n;
        radd(n, mark);
        if (is_op(&p->cur, ";;")) pnext(p);
        skip_nl(p);
    }
    if (is_kw(&p->cur, "esac")) pnext(p);
    else { perr("case: expected 'esac'", NULL); p->err = 1; }
    return n;
}

static Node *parse_compound(P *p) {
    if (is_kw(&p->cur, "if")) return parse_if(p);
    if (is_kw(&p->cur, "for")) return parse_for(p);
    if (is_kw(&p->cur, "while") || is_kw(&p->cur, "until")) return parse_while(p);
    if (is_kw(&p->cur, "case")) return parse_case(p);
    if (is_op(&p->cur, "{")) {
        pnext(p); skip_nl(p);
        Node *n = nnew(N_GROUP);
        nadd(n, parse_list(p, 6));
        if (!is_op(&p->cur, "}")) { perr("{: expected '}'", NULL); p->err = 1; }
        else pnext(p);
        return n;
    }
    if (is_op(&p->cur, "(")) {
        pnext(p);
        Node *n = nnew(N_SUBSHELL);
        nadd(n, parse_list(p, 7));
        if (!is_op(&p->cur, ")")) { perr("(: expected ')'", NULL); p->err = 1; }
        else pnext(p);
        return n;
    }
    return NULL;
}

static Node *parse_command(P *p) {
    /* 函数定义：NAME () { ... } 或 function NAME { ... } */
    if (is_kw(&p->cur, "function")) {
        pnext(p);
        if (p->cur.kind != T_WORD) { perr("function: name missing", NULL); p->err = 1; return NULL; }
        Node *n = nnew(N_FUNC);
        n->name = xstrdup(p->cur.word.text);
        pnext(p);
        skip_nl(p);
        if (is_op(&p->cur, "(")) { pnext(p); if (is_op(&p->cur, ")")) pnext(p); }
        skip_nl(p);
        if (!is_op(&p->cur, "{")) { perr("function: expected '{'", NULL); p->err = 1; return n; }
        pnext(p);
        nadd(n, parse_list(p, 6));
        if (is_op(&p->cur, "}")) pnext(p);
        return n;
    }
    if (p->cur.kind == T_WORD && !p->err) {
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
                perr("function: expected '{'", NULL); p->err = 1; return n;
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
        /* 复合命令后的重定向 */
        while (p->cur.kind == T_OP && (p->cur.op[0] == '<' || p->cur.op[0] == '>'
               || p->cur.op[0] == '2' || p->cur.op[0] == '&')) {
            parse_redir(p, c);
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
        if (!c2) { perr("pipeline: command expected", NULL); p->err = 1; break; }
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
        if (!strcmp(p->cur.op, ";;") && stop == 5) return 1;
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
        if (is_op(&p->cur, ";")) { pnext(p); continue; }
        Node *a = parse_andor(p);
        if (p->err) break;
        if (a) {
            if (is_op(&p->cur, "&")) { a->background = 1; pnext(p); }
            nadd(n, a);
        }
        if (p->cur.kind == T_NEWLINE || is_op(&p->cur, ";")) { pnext(p); continue; }
        if (p->cur.kind == T_EOF || at_stop(p, stop)) break;
        /* 没有分隔符却还在，避免死循环 */
        break;
    }
    return n;
}

Node *parse_source(const char *src) {
    ERRTXT[0] = 0;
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
