/* Anbash 自研行编辑：不依赖 readline / ncurses / libedit。
 * 只用 termios + VT100 转义序列，Bionic 与 glibc 均可编译。
 */
#include "anbash.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#define HIST_MAX 512
static char *HIST[HIST_MAX];
static int NHIST = 0;

void history_dump(FILE *out) {
    for (int i = 0; i < NHIST; i++) fprintf(out, "%4d  %s\n", i + 1, HIST[i]);
}
void lineedit_history_add(const char *line) {
    if (!line || !*line) return;
    for (int i = 0; i < NHIST; i++) if (!strcmp(HIST[i], line)) return;
    if (NHIST == HIST_MAX) { free(HIST[0]); for (int i = 1; i < NHIST; i++) HIST[i - 1] = HIST[i]; NHIST--; }
    HIST[NHIST++] = xstrdup(line);
}

/* ── 补全候选 ── */
static char **completions(const char *prefix, int *n) {
    char **v = strvec_new();
    size_t pl = strlen(prefix);
    /* 内建名 */
    static const char *bi[] = {"cd","pwd","echo","printf","export","unset","set","read",
        "test","true","false","type","help","exit","eval","exec","source","jobs","fg",
        "bg","wait","umask","shift","break","continue","return","history","alias",
        "unalias","getprop","setprop",NULL};
    for (int i = 0; bi[i]; i++)
        if (!strncmp(bi[i], prefix, pl)) strvec_push(&v, xstrdup(bi[i]));
    /* PATH 可执行文件 */
    const char *path = getenv("PATH");
    if (path && !strchr(prefix, '/')) {
        char *cp = xstrdup(path);
        for (char *t = strtok(cp, ":"); t; t = strtok(NULL, ":")) {
            DIR *d = opendir(t);
            if (!d) continue;
            struct dirent *e;
            while ((e = readdir(d))) {
                if (!strncmp(e->d_name, prefix, pl) && e->d_name[0] != '.') {
                    char *full = xasprintf("%s/%s", t, e->d_name);
                    if (access(full, X_OK) == 0) {
                        int dup = 0;
                        for (int k = 0; v[k]; k++) if (!strcmp(v[k], e->d_name)) { dup = 1; break; }
                        if (!dup) strvec_push(&v, xstrdup(e->d_name));
                    }
                    free(full);
                }
            }
            closedir(d);
        }
        free(cp);
    }
    /* 文件名（含 / 前缀） */
    if (strchr(prefix, '/')) {
        char *slash = strrchr(prefix, '/');
        size_t dl = (size_t)(slash - prefix) + 1;
        char *dir = xmalloc(dl + 1);
        memcpy(dir, prefix, dl); dir[dl] = 0;
        const char *base = slash + 1;
        DIR *d = opendir(dir);
        if (d) {
            struct dirent *e;
            while ((e = readdir(d))) {
                if (!strncmp(e->d_name, base, strlen(base)) && e->d_name[0] != '.') {
                    char *full = xasprintf("%s%s", dir, e->d_name);
                    strvec_push(&v, full);
                }
            }
            closedir(d);
        }
        free(dir);
    }
    *n = strvec_len(v);
    return v;
}

static void redraw(const char *prompt, const char *buf, size_t cur, size_t len) {
    fputs("\r\033[K", stdout);
    fputs(prompt, stdout);
    fwrite(buf, 1, len, stdout);
    size_t col = strlen(prompt) + cur;
    fputs("\r", stdout);
    for (size_t i = 0; i < col; i++) fputs("\033[C", stdout);
    fflush(stdout);
}

static int raw_on(struct termios *old) {
    if (tcgetattr(0, old)) return 0;
    struct termios t = *old;
    t.c_lflag &= ~(ICANON | ECHO | ISIG);
    t.c_iflag &= ~(IXON | ICRNL);
    t.c_cc[VMIN] = 1; t.c_cc[VTIME] = 0;
    if (tcsetattr(0, TCSANOW, &t)) return 0;
    return 1;
}
static void raw_off(struct termios *old) { tcsetattr(0, TCSANOW, old); }

static int read_key(void) {
    unsigned char c;
    ssize_t r = read(0, &c, 1);
    if (r <= 0) return -1;
    if (c != 27) return c;
    unsigned char a, b;
    if (read(0, &a, 1) <= 0) return 27;
    if (a != '[' && a != 'O') return 27;
    if (read(0, &b, 1) <= 0) return 27;
    switch (b) {
    case 'A': return 1000; /* up */
    case 'B': return 1001; /* down */
    case 'C': return 1002; /* right */
    case 'D': return 1003; /* left */
    case 'H': return 1004; /* home */
    case 'F': return 1005; /* end */
    case '3': { unsigned char z; if (read(0, &z, 1) > 0 && z == '~') return 1006; return 27; }
    default: return 27;
    }
}

static void do_complete(const char *prompt, char **buf, size_t *cur, size_t *len, size_t *cap) {
    /* 取当前光标前的最后一个词 */
    size_t s = *cur;
    while (s > 0 && (*buf)[s - 1] != ' ' && (*buf)[s - 1] != '\t') s--;
    char *prefix = xmalloc(*cur - s + 1);
    memcpy(prefix, *buf + s, *cur - s); prefix[*cur - s] = 0;
    int n = 0;
    char **v = completions(prefix, &n);
    free(prefix);
    if (n == 1) {
        /* 唯一候选：补齐剩余部分 */
        char *cand = v[0];
        size_t plen = *cur - s;
        size_t add = strlen(cand) > plen ? strlen(cand) - plen : 0;
        if (add) {
            if (*len + add + 2 > *cap) { *cap = (*len + add + 2) * 2; *buf = xrealloc(*buf, *cap); }
            memmove(*buf + *cur + add, *buf + *cur, *len - *cur + 1);
            memcpy(*buf + *cur, cand + strlen(cand) - add, add);
            *cur += add; *len += add;
            redraw(prompt, *buf, *cur, *len);
        }
    } else if (n > 1) {
        fputc('\n', stdout);
        for (int i = 0; i < n && i < 40; i++) { printf("%s  ", v[i]); }
        fputc('\n', stdout);
        redraw(prompt, *buf, *cur, *len);
    }
    strvec_free(v);
}

char *lineedit_read(const char *prompt) {
    if (!isatty(0)) {
        size_t cap = 256, n = 0;
        char *b = xmalloc(cap);
        int c;
        while ((c = fgetc(stdin)) != EOF) {
            if (c == '\n') break;
            if (n + 2 > cap) { cap *= 2; b = xrealloc(b, cap); }
            b[n++] = (char)c;
        }
        if (c == EOF && n == 0) { free(b); return NULL; }
        b[n] = 0;
        return b;
    }
    struct termios old;
    int raw = raw_on(&old);
    size_t cap = 256, len = 0, cur = 0;
    char *buf = xmalloc(cap); buf[0] = 0;
    int hidx = NHIST;
    char *saved = NULL;
    fputs(prompt, stdout); fflush(stdout);
    for (;;) {
        int k = read_key();
        if (k < 0) { if (len) break; free(saved); if (raw) raw_off(&old); free(buf); return NULL; }
        if (k == '\r' || k == '\n') { fputc('\n', stdout); break; }
        if (k == 4) { /* Ctrl-D */
            if (len == 0) { fputc('\n', stdout); free(saved); if (raw) raw_off(&old); free(buf); return NULL; }
        }
        if (k == 3) { /* Ctrl-C */
            fputs("^C\n", stdout); free(saved);
            free(buf); buf = xmalloc(cap); buf[0] = 0; len = cur = 0;
            fputs(prompt, stdout); fflush(stdout);
            continue;
        }
        if (k == 12) { fputs("\033[2J\033[H", stdout); redraw(prompt, buf, cur, len); continue; }
        if (k == 1 || k == 1004) { cur = 0; redraw(prompt, buf, cur, len); continue; }
        if (k == 5 || k == 1005) { cur = len; redraw(prompt, buf, cur, len); continue; }
        if (k == 1003) { if (cur) cur--; redraw(prompt, buf, cur, len); continue; }
        if (k == 1002) { if (cur < len) cur++; redraw(prompt, buf, cur, len); continue; }
        if (k == 1000 || k == 1001) { /* 历史 */
            if (k == 1000 && hidx > 0) {
                if (hidx == NHIST) { free(saved); saved = xstrdup(buf); }
                hidx--;
            } else if (k == 1001 && hidx < NHIST) {
                hidx++;
            } else continue;
            const char *h = (hidx == NHIST) ? (saved ? saved : "") : HIST[hidx];
            size_t nl = strlen(h);
            if (nl + 1 > cap) { cap = (nl + 1) * 2; buf = xrealloc(buf, cap); }
            memcpy(buf, h, nl + 1); len = cur = nl;
            redraw(prompt, buf, cur, len);
            continue;
        }
        if (k == 127 || k == 8 || k == 1006) {
            if (cur > 0) { memmove(buf + cur - 1, buf + cur, len - cur + 1); cur--; len--; redraw(prompt, buf, cur, len); }
            continue;
        }
        if (k == 11) { /* Ctrl-K */
            buf[cur] = 0; len = cur; redraw(prompt, buf, cur, len); continue;
        }
        if (k == 21) { /* Ctrl-U */
            memmove(buf, buf + cur, len - cur + 1); len -= cur; cur = 0; redraw(prompt, buf, cur, len); continue;
        }
        if (k == '\t') { do_complete(prompt, &buf, &cur, &len, &cap); continue; }
        if (k >= 32 && k < 127) {
            if (len + 2 > cap) { cap *= 2; buf = xrealloc(buf, cap); }
            memmove(buf + cur + 1, buf + cur, len - cur + 1);
            buf[cur++] = (char)k; len++;
            redraw(prompt, buf, cur, len);
        }
    }
    if (raw) raw_off(&old);
    free(saved);
    buf[len] = 0;
    return buf;
}
