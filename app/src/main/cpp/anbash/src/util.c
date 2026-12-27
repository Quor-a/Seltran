/* Anbash 通用工具与变量表 */
#include "anbash.h"
#include <ctype.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

Ctx CTX;

void *xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) die("out of memory");
    return p;
}
void *xrealloc(void *p, size_t n) {
    void *q = realloc(p, n ? n : 1);
    if (!q) die("out of memory");
    return q;
}
char *xstrdup(const char *s) {
    size_t n = strlen(s) + 1;
    char *p = xmalloc(n);
    memcpy(p, s, n);
    return p;
}
char *xasprintf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) die("vsnprintf");
    char *p = xmalloc((size_t)n + 1);
    va_start(ap, fmt);
    vsnprintf(p, (size_t)n + 1, fmt, ap);
    va_end(ap);
    return p;
}
void die(const char *fmt, ...) {
    va_list ap;
    fputs("anbash: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(127);
}

char **strvec_new(void) {
    char **v = xmalloc(sizeof(char *));
    *v = NULL;
    return v;
}
void strvec_push(char ***v, char *s) {
    int n = strvec_len(*v);
    *v = xrealloc(*v, sizeof(char *) * (size_t)(n + 2));
    (*v)[n] = s;
    (*v)[n + 1] = NULL;
}
void strvec_free(char **v) {
    if (!v) return;
    for (int i = 0; v[i]; i++) free(v[i]);
    free(v);
}
int strvec_len(char **v) {
    int n = 0;
    if (v) while (v[n]) n++;
    return n;
}

/* ASCII 大小写不敏感子串包含。
 *
 * 只折 A-Z / a-z，不做 Unicode 折叠 —— 中文关键词原样比较即可（中文没有大小写），
 * 而 locale 相关的 tolower 在设备上会引入平台差异，反而让两端对照失真。 */
int nb_icontains(const char *hay, const char *needle) {
    if (!needle || !*needle) return 1;
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nl && p[i]
               && tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) i++;
        if (i == nl) return 1;
    }
    return 0;
}

void scope_init(Scope *s) { s->head = NULL; }

void scope_set(Scope *s, const char *name, const char *val, int exported) {
    for (Var *p = s->head; p; p = p->next) {
        if (!strcmp(p->name, name)) {
            free(p->val);
            p->val = xstrdup(val ? val : "");
            if (exported >= 0) p->exported = exported;
            return;
        }
    }
    Var *v = xmalloc(sizeof(Var));
    v->name = xstrdup(name);
    v->val = xstrdup(val ? val : "");
    v->exported = exported > 0;
    v->next = s->head;
    v->arr = NULL;
    v->alen = 0;
    v->readonly = 0; v->integer = 0;
    v->assoc = 0; v->akeys = NULL; v->avals = NULL; v->an = v->acap = 0;
    s->head = v;
}

/* 释放一个 Var 里的数组/映射内容（不释放 name/val/Var 本身） */
static void var_free_array(Var *p) {
    if (p->arr) { for (int i = 0; i < p->alen; i++) free(p->arr[i]); free(p->arr); }
    p->arr = NULL; p->alen = 0;
    for (int i = 0; i < p->an; i++) { free(p->akeys[i]); free(p->avals[i]); }
    free(p->akeys); free(p->avals);
    p->akeys = p->avals = NULL; p->an = p->acap = 0;
}
const char *scope_get(Scope *s, const char *name) {
    for (Var *p = s->head; p; p = p->next)
        if (!strcmp(p->name, name)) return p->val;
    return NULL;
}
/**
 * 设为数组。val 同步成 arr[0]，这样 `$a` 与 `${a[0]}` 是同一个值
 * （bash 里 `a=(x y); echo $a` 就是 x）。传 n==0 表示空数组。
 */
void scope_set_arr(Scope *s, const char *name, char **vals, int n) {
    Var *p = s->head;
    for (; p; p = p->next) if (!strcmp(p->name, name)) break;
    if (!p) {
        p = xmalloc(sizeof(Var));
        p->name = xstrdup(name);
        p->val = xstrdup("");
        p->exported = 0;
        p->next = s->head;
        /* 🔴 不能只填用到的那几个字段：后面 `a=(...)` 重赋值 / `unset a` 都会走
         *    var_free_array()，它按 p->an 遍历 akeys/avals；这几个没初始化时是
         *    堆上垃圾值 → free(垃圾指针) 段错误（实测 `a=(1 2); a=(9)`、
         *    `a=(x y); unset a` 必崩）。与 var_ensure() 保持同一套全字段初始化。 */
        p->arr = NULL; p->alen = 0;
        p->readonly = 0; p->integer = 0;
        p->assoc = 0; p->akeys = NULL; p->avals = NULL; p->an = p->acap = 0;
        s->head = p;
    } else {
        free(p->val);
        var_free_array(p);
    }
    p->assoc = 0;
    p->arr = xmalloc(sizeof(char *) * (size_t)(n > 0 ? n : 1));
    for (int i = 0; i < n; i++) p->arr[i] = xstrdup(vals[i] ? vals[i] : "");
    p->alen = n;
    p->val = xstrdup(n > 0 ? vals[0] : "");
}

/* 找到变量；关联数组时返回 vals（值与索引数组同构，方便统一展开），n=元素个数。
 * 索引数组返回 arr，n=alen（含空洞，调用方需自行跳过 NULL）。 */
char **scope_arr_get(Scope *s, const char *name, int *n) {
    for (Var *p = s->head; p; p = p->next) {
        if (!strcmp(p->name, name)) {
            if (p->assoc) { if (n) *n = p->an; return p->avals; }
            if (n) *n = p->alen;
            return p->arr;
        }
    }
    if (n) *n = 0;
    return NULL;
}

void scope_unset(Scope *s, const char *name) {
    Var **pp = &s->head;
    while (*pp) {
        if (!strcmp((*pp)->name, name)) {
            Var *d = *pp;
            *pp = d->next;
            free(d->name); free(d->val);
            var_free_array(d);
            free(d);
            return;
        }
        pp = &(*pp)->next;
    }
}

/* ── 稀疏索引数组：arr[idx]=val，空洞填 NULL ── */
static Var *var_ensure(Scope *s, const char *name) {
    for (Var *p = s->head; p; p = p->next) if (!strcmp(p->name, name)) return p;
    Var *v = xmalloc(sizeof(Var));
    v->name = xstrdup(name); v->val = xstrdup(""); v->exported = 0;
    v->next = s->head; v->arr = NULL; v->alen = 0;
    v->readonly = 0; v->integer = 0;
    v->assoc = 0; v->akeys = NULL; v->avals = NULL; v->an = v->acap = 0;
    s->head = v;
    return v;
}

int scope_set_attr(Scope *s, const char *name, int flags, int mask) {
    Var *p = var_ensure(s, name);
    if (p->readonly && (mask & 2) == 0) return -1;
    if (mask & 1) p->exported = flags & 1;
    if (mask & 2) p->readonly = flags & 2;
    if (mask & 4) p->integer = flags & 4;
    return 0;
}
int scope_get_attr(Scope *s, const char *name) {
    for (Var *p = s->head; p; p = p->next) if (!strcmp(p->name, name))
        return (p->exported ? 1 : 0) | (p->readonly ? 2 : 0) | (p->integer ? 4 : 0);
    return 0;
}
/* declare -p 的值引号：与 bash 一样双引号包起来，转义 " \ $ ` */
static void dump_quoted(FILE *out, const char *s) {
    fputc('"', out);
    for (; s && *s; s++) {
        if (*s == '"' || *s == '\\' || *s == '$' || *s == '`') fputc('\\', out);
        fputc(*s, out);
    }
    fputc('"', out);
}
/* 下标/键是否含需要引号的特殊字符（bash：普通词不加引号，有空白/元字符才加） */
static int dump_key_needs_quote(const char *k) {
    if (!k || !*k) return 1;
    for (const char *p = k; *p; p++) {
        unsigned char ch = (unsigned char)*p;
        if (!(isalnum(ch) || strchr("_@%+=:,./-", (int)ch))) return 1;
    }
    return 0;
}
/* 打印单个变量的 declare 形态（bash `declare -p` 格式）：
 *   declare -A m=([k]="v" [k2]="v2" )
 *   declare -a a=([0]="x" [2]="z" )
 *   declare -- x="hello" / declare -x FOO="bar" / declare -i n="5" */
static void dump_var(FILE *out, Var *p) {
    if (p->assoc) {
        fprintf(out, "declare -A %s=(", p->name);
        for (int i = 0; i < p->an; i++) {
            if (dump_key_needs_quote(p->akeys[i])) {
                fputc('[', out); dump_quoted(out, p->akeys[i]); fputc(']', out);
            } else fprintf(out, "[%s]", p->akeys[i]);
            fputc('=', out);
            dump_quoted(out, p->avals[i]);
            fputc(' ', out);
        }
        fprintf(out, ")\n");
        return;
    }
    if (p->arr) {
        fprintf(out, "declare -a %s=(", p->name);
        int first = 1;
        for (int i = 0; i < p->alen; i++) {
            if (!p->arr[i]) continue;
            if (!first) fputc(' ', out);
            first = 0;
            fprintf(out, "[%d]=", i);
            dump_quoted(out, p->arr[i]);
        }
        fprintf(out, ")\n");
        return;
    }
    char flags[8]; int fn = 0;
    if (p->integer) flags[fn++] = 'i';
    if (p->readonly) flags[fn++] = 'r';
    if (p->exported) flags[fn++] = 'x';
    if (fn == 0) { flags[fn++] = '-'; }
    flags[fn] = 0;
    fprintf(out, "declare -%s %s=", flags, p->name);
    dump_quoted(out, p->val);
    fputc('\n', out);
}
void scope_dump(Scope *s, FILE *out) {
    for (Var *p = s->head; p; p = p->next) dump_var(out, p);
}
void scope_dump_var(Scope *s, const char *name, FILE *out) {
    for (Var *p = s->head; p; p = p->next)
        if (!strcmp(p->name, name)) { dump_var(out, p); return; }
}

void scope_arr_set_at(Scope *s, const char *name, int idx, const char *val) {
    Var *p = var_ensure(s, name);
    if (p->assoc) { scope_map_set(s, name, "0", val); return; }   /* 退化保护 */
    if (idx < 0) return;
    if (idx >= p->alen) {
        int old = p->alen;
        p->arr = xrealloc(p->arr, sizeof(char *) * (size_t)(idx + 1));
        for (int i = old; i <= idx; i++) p->arr[i] = NULL;
        p->alen = idx + 1;
    }
    free(p->arr[idx]);
    p->arr[idx] = xstrdup(val ? val : "");
    if (idx == 0) { free(p->val); p->val = xstrdup(p->arr[0]); }
}

const char *scope_arr_get_at(Scope *s, const char *name, int idx) {
    for (Var *p = s->head; p; p = p->next) if (!strcmp(p->name, name)) {
        if (p->assoc) return scope_map_get(s, name, "0");
        if (idx < 0 || idx >= p->alen || !p->arr[idx]) return NULL;
        return p->arr[idx];
    }
    return NULL;
}

void scope_arr_unset_at(Scope *s, const char *name, int idx) {
    for (Var *p = s->head; p; p = p->next) if (!strcmp(p->name, name)) {
        if (p->assoc) { scope_map_unset(s, name, "0"); return; }
        if (idx >= 0 && idx < p->alen && p->arr[idx]) {
            free(p->arr[idx]); p->arr[idx] = NULL;
            if (idx == 0) { free(p->val); p->val = xstrdup(""); }
        }
        return;
    }
}

/* ── 关联数组（declare -A）── */
void scope_arr_make_assoc(Scope *s, const char *name) {
    Var *p = var_ensure(s, name);
    if (p->assoc) return;
    var_free_array(p);
    p->assoc = 1;
}

int scope_arr_is_assoc(Scope *s, const char *name) {
    for (Var *p = s->head; p; p = p->next)
        if (!strcmp(p->name, name)) return p->assoc;
    return 0;
}

void scope_map_set(Scope *s, const char *name, const char *key, const char *val) {
    Var *p = var_ensure(s, name);
    if (!p->assoc) {                 /* 未 declare -A 就 m[k]=v：bash 会当索引数组，k 需为数字 */
        char *end = NULL;
        long i = strtol(key, &end, 10);
        if (end != key && !*end && i >= 0) scope_arr_set_at(s, name, (int)i, val);
        return;
    }
    for (int i = 0; i < p->an; i++) if (!strcmp(p->akeys[i], key)) {
        free(p->avals[i]); p->avals[i] = xstrdup(val ? val : "");
        if (!strcmp(key, "0")) { free(p->val); p->val = xstrdup(p->avals[i]); }
        return;
    }
    if (p->an >= p->acap) {
        p->acap = p->acap ? p->acap * 2 : 8;
        p->akeys = xrealloc(p->akeys, sizeof(char *) * (size_t)p->acap);
        p->avals = xrealloc(p->avals, sizeof(char *) * (size_t)p->acap);
    }
    p->akeys[p->an] = xstrdup(key);
    p->avals[p->an] = xstrdup(val ? val : "");
    p->an++;
    if (!strcmp(key, "0")) { free(p->val); p->val = xstrdup(p->avals[p->an - 1]); }
}

const char *scope_map_get(Scope *s, const char *name, const char *key) {
    for (Var *p = s->head; p; p = p->next) if (!strcmp(p->name, name)) {
        if (!p->assoc) {
            char *end = NULL; long i = strtol(key, &end, 10);
            if (end != key && !*end && i >= 0) return scope_arr_get_at(s, name, (int)i);
            return NULL;
        }
        for (int i = 0; i < p->an; i++) if (!strcmp(p->akeys[i], key)) return p->avals[i];
        return NULL;
    }
    return NULL;
}

void scope_map_unset(Scope *s, const char *name, const char *key) {
    for (Var *p = s->head; p; p = p->next) if (!strcmp(p->name, name)) {
        if (!p->assoc) {
            char *end = NULL; long i = strtol(key, &end, 10);
            if (end != key && !*end && i >= 0) scope_arr_unset_at(s, name, (int)i);
            return;
        }
        for (int i = 0; i < p->an; i++) if (!strcmp(p->akeys[i], key)) {
            free(p->akeys[i]); free(p->avals[i]);
            for (int j = i + 1; j < p->an; j++) {
                p->akeys[j - 1] = p->akeys[j]; p->avals[j - 1] = p->avals[j];
            }
            p->an--;
            if (!strcmp(key, "0")) { free(p->val); p->val = xstrdup(""); }
            return;
        }
    }
}

/* 清空关联数组但保留「-A 关联」属性：m=([a]=1) 这类整体重赋值用。 */
void scope_map_clear(Scope *s, const char *name) {
    for (Var *p = s->head; p; p = p->next) if (!strcmp(p->name, name)) {
        if (!p->assoc) return;
        for (int i = 0; i < p->an; i++) { free(p->akeys[i]); free(p->avals[i]); }
        p->an = 0;
        free(p->val); p->val = xstrdup("");
        return;
    }
}

int scope_arr_exists(Scope *s, const char *name) {
    for (Var *p = s->head; p; p = p->next)
        if (!strcmp(p->name, name)) return (p->assoc || p->arr) ? 1 : 0;
    return 0;
}

int scope_arr_count(Scope *s, const char *name) {
    for (Var *p = s->head; p; p = p->next) if (!strcmp(p->name, name)) {
        if (p->assoc) return p->an;
        int c = 0; for (int i = 0; i < p->alen; i++) if (p->arr[i]) c++;
        return c;
    }
    return 0;
}

char **scope_map_keys(Scope *s, const char *name, int *n) {
    char **v = strvec_new();
    for (Var *p = s->head; p; p = p->next) if (!strcmp(p->name, name)) {
        if (p->assoc) for (int i = 0; i < p->an; i++) strvec_push(&v, xstrdup(p->akeys[i]));
        else for (int i = 0; i < p->alen; i++)
            if (p->arr[i]) strvec_push(&v, xasprintf("%d", i));
        break;
    }
    if (n) *n = strvec_len(v);
    return v;
}
char **scope_env(Scope *s) {
    char **v = strvec_new();
    /* 局部层在前，全局覆盖之：这里只导出全局层与显式 export 的局部项 */
    for (Var *p = s->head; p; p = p->next) {
        if (!p->exported) continue;
        int dup = 0;
        for (int i = 0; v[i]; i++) {
            if (!strncmp(v[i], p->name, strlen(p->name))
                && v[i][strlen(p->name)] == '=') { dup = 1; break; }
        }
        if (!dup) strvec_push(&v, xasprintf("%s=%s", p->name, p->val));
    }
    return v;
}
