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
    s->head = v;
}
const char *scope_get(Scope *s, const char *name) {
    for (Var *p = s->head; p; p = p->next)
        if (!strcmp(p->name, name)) return p->val;
    return NULL;
}
void scope_unset(Scope *s, const char *name) {
    Var **pp = &s->head;
    while (*pp) {
        if (!strcmp((*pp)->name, name)) {
            Var *d = *pp;
            *pp = d->next;
            free(d->name); free(d->val); free(d);
            return;
        }
        pp = &(*pp)->next;
    }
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
