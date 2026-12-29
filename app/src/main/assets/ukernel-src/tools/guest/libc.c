/* libc.c — ukernel guest 最小 libc (libc-uk.so.6, UKLIBC_1.0).
 * 同一份二进制在 ukernel AArch64 与 QEMU linux-user 下运行。
 * 登记的简化: errno 全局无 TLS; malloc 首次适配 mmap arena; FILE 无缓冲;
 * sleep 用 clock_gettime+sched_yield 轮询 (让 ukernel 控制台 ^C
 * 脚本输入能在前台作业运行期间被喂入并投递信号)。 */
#include "uklibc.h"

int errno;
char **environ;
static FILE f_in = {0}, f_out = {1}, f_err = {2};
FILE *stdin = &f_in, *stdout = &f_out, *stderr = &f_err;

long syscall6(long nr, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc 0" : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
}
static long sc(long nr, long a, long b, long c, long d, long e, long f) {
    long r = syscall6(nr, a, b, c, d, e, f);
    if (r < 0 && r >= -4095) { errno = (int)-r; return -1; }
    return r;
}
#define SC1(n,a) sc(n,(long)(a),0,0,0,0,0)
#define SC2(n,a,b) sc(n,(long)(a),(long)(b),0,0,0,0)
#define SC3(n,a,b,c) sc(n,(long)(a),(long)(b),(long)(c),0,0,0)
#define SC4(n,a,b,c,d) sc(n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define SC5(n,a,b,c,d,e) sc(n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),0)

/* ---- string/memory ---- */
size_t strlen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
int strcmp(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; } return (unsigned char)*a - (unsigned char)*b;
}
int strncmp(const char *a, const char *b, size_t n) {
    while (n && *a && *a == *b) { a++; b++; n--; }
    return n ? (unsigned char)*a - (unsigned char)*b : 0;
}
char *strcpy(char *d, const char *s) { char *r = d; while ((*d++ = *s++)) {} return r; }
char *strncpy(char *d, const char *s, size_t n) {
    size_t i; for (i = 0; i < n && s[i]; i++) d[i] = s[i];
    for (; i < n; i++) d[i] = 0; return d;
}
char *strchr(const char *s, int c) {
    for (;; s++) { if (*s == c) return (char *)s; if (!*s) return NULL; }
}
char *strrchr(const char *s, int c) {
    const char *r = NULL;
    for (;; s++) { if (*s == c) r = s; if (!*s) return (char *)r; }
}
void *memcpy(void *d, const void *s, size_t n) {
    unsigned char *dd = d; const unsigned char *ss = s;
    while (n--) *dd++ = *ss++; return d;
}
void *memset(void *d, int c, size_t n) {
    unsigned char *dd = d; while (n--) *dd++ = (unsigned char)c; return d;
}
int memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *x = a, *y = b;
    while (n--) { if (*x != *y) return *x - *y; x++; y++; } return 0;
}
int isdigit(int c) { return c >= '0' && c <= '9'; }
int isspace(int c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }
int isalpha(int c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
long strtol(const char *s, char **end, int base) {
    long v = 0; int neg = 0;
    while (isspace((unsigned char)*s)) s++;
    if (*s == '-') { neg = 1; s++; } else if (*s == '+') s++;
    if (!base) base = (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) ? 16 : 10;
    if (base == 16 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    for (;; s++) {
        int d;
        if (*s >= '0' && *s <= '9') d = *s - '0';
        else if (*s >= 'a' && *s <= 'f') d = *s - 'a' + 10;
        else if (*s >= 'A' && *s <= 'F') d = *s - 'A' + 10;
        else break;
        if (d >= base) break;
        v = v * base + d;
    }
    if (end) *end = (char *)s;
    return neg ? -v : v;
}
int atoi(const char *s) { return (int)strtol(s, NULL, 10); }
long atol(const char *s) { return strtol(s, NULL, 10); }
char *strerror(int e) {
    switch (e) {
    case 1: return "Operation not permitted";
    case 2: return "No such file or directory";
    case 3: return "No such process";
    case 4: return "Interrupted system call";
    case 5: return "Input/output error";
    case 9: return "Bad file descriptor";
    case 10: return "No child processes";
    case 11: return "Resource temporarily unavailable";
    case 12: return "Cannot allocate memory";
    case 13: return "Permission denied";
    case 17: return "File exists";
    case 20: return "Not a directory";
    case 21: return "Is a directory";
    case 22: return "Invalid argument";
    case 28: return "No space left on device";
    case 30: return "Read-only file system";
    case 32: return "Broken pipe";
    case 36: return "File name too long";
    case 38: return "Function not implemented";
    case 39: return "Directory not empty";
    case 40: return "Too many levels of symbolic links";
    case 95: return "Operation not supported";
    default: return "Unknown error";
    }
}
void perror(const char *s) {
    if (s && *s) { write(2, s, strlen(s)); write(2, ": ", 2); }
    { const char *m = strerror(errno); write(2, m, strlen(m)); write(2, "\n", 1); }
}

/* ---- printf ---- */
static int fmt_num(char *out, unsigned long v, int base, int upper) {
    char tmp[24]; int n = 0, i;
    if (!v) tmp[n++] = '0';
    while (v) {
        int d = (int)(v % (unsigned)base);
        tmp[n++] = (char)(d < 10 ? '0' + d : (upper ? 'A' : 'a') + d - 10);
        v /= (unsigned)base;
    }
    for (i = 0; i < n; i++) out[i] = tmp[n - 1 - i];
    return n;
}
int vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap) {
    size_t o = 0;
    #define EMIT(ch) do { if (o + 1 < cap) buf[o] = (char)(ch); o++; } while (0)
    while (*fmt) {
        if (*fmt != '%') { EMIT(*fmt++); continue; }
        fmt++;
        if (*fmt == '%') { EMIT('%'); fmt++; continue; }
        { int zero = 0, width = 0, lng = 0, i;
          char num[32]; int nl = 0, neg = 0;
          if (*fmt == '0') { zero = 1; fmt++; }
          while (isdigit((unsigned char)*fmt)) width = width * 10 + (*fmt++ - '0');
          while (*fmt == 'l') { lng++; fmt++; }
          if (*fmt == 'z') { lng = 1; fmt++; }
          switch (*fmt) {
          case 's': { const char *s = va_arg(ap, const char *);
                      if (!s) s = "(null)";
                      nl = (int)strlen(s);
                      for (i = nl; i < width; i++) EMIT(' ');
                      while (*s) EMIT(*s++);
                      break; }
          case 'c': EMIT(va_arg(ap, int)); break;
          case 'd': case 'i': {
              long v = lng ? va_arg(ap, long) : va_arg(ap, int);
              if (v < 0) { neg = 1; v = -v; }
              nl = fmt_num(num, (unsigned long)v, 10, 0);
              goto padnum; }
          case 'u': { unsigned long v = lng ? va_arg(ap, unsigned long)
                                            : va_arg(ap, unsigned int);
              nl = fmt_num(num, v, 10, 0); goto padnum; }
          case 'x': case 'X': {
              unsigned long v = lng ? va_arg(ap, unsigned long)
                                    : va_arg(ap, unsigned int);
              nl = fmt_num(num, v, 16, *fmt == 'X'); goto padnum; }
          case 'o': { unsigned long v = lng ? va_arg(ap, unsigned long)
                                            : va_arg(ap, unsigned int);
              nl = fmt_num(num, v, 8, 0); goto padnum; }
          case 'p': { unsigned long v = (unsigned long)va_arg(ap, void *);
              EMIT('0'); EMIT('x');
              nl = fmt_num(num, v, 16, 0);
              for (i = 0; i < nl; i++) EMIT(num[i]);
              break; }
          default: EMIT('%'); if (*fmt) EMIT(*fmt); break;
          padnum:
              if (neg) EMIT('-');
              for (i = nl + neg; i < width; i++) EMIT(zero ? '0' : ' ');
              for (i = 0; i < nl; i++) EMIT(num[i]);
              break;
          }
          if (*fmt) fmt++;
        }
    }
    if (cap) buf[o < cap ? o : cap - 1] = 0;
    return (int)o;
    #undef EMIT
}
int snprintf(char *buf, size_t cap, const char *fmt, ...) {
    va_list ap; int r; va_start(ap, fmt);
    r = vsnprintf(buf, cap, fmt, ap); va_end(ap); return r;
}
static int vfprintf_fd(int fd, const char *fmt, va_list ap) {
    char buf[512]; int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    if (n > (int)sizeof(buf) - 1) n = (int)sizeof(buf) - 1;
    if (n > 0) write(fd, buf, (size_t)n);
    return n;
}
int printf(const char *fmt, ...) {
    va_list ap; int r; va_start(ap, fmt);
    r = vfprintf_fd(1, fmt, ap); va_end(ap); return r;
}
int fprintf(FILE *f, const char *fmt, ...) {
    va_list ap; int r; va_start(ap, fmt);
    r = vfprintf_fd(f->fd, fmt, ap); va_end(ap); return r;
}

/* ---- malloc (mmap arena, 首次适配) ----
 * 布局预算: guest 64KiB = main 5 页 + libc 5 页 + ld 3 页 +
 * fork 子栈 1 页 + arena 1 页 + 主栈 1 页。libc span 必须
 * <=0x5000, 故未被 guest userland 使用的 helper 不导出。 */
typedef struct blk { size_t size; struct blk *next; int used; } blk_t;
static blk_t *heap_head;
static char *arena, *arena_end;
void *malloc(size_t n) {
    blk_t *b;
    n = (n + 15) & ~(size_t)15;
    if (!n) n = 16;
    for (b = heap_head; b; b = b->next)
        if (!b->used && b->size >= n) { b->used = 1; return b + 1; }
    { size_t need = sizeof(blk_t) + n;
      if (!arena || (size_t)(arena_end - arena) < need) {
          size_t chunk = need > 4096 ? (need + 4095) & ~(size_t)4095 : 4096;
          long r = syscall6(222, 0, (long)chunk, 3, 0x22, -1, 0);
          if (r < 0 && r >= -4095) { errno = ENOMEM; return NULL; }
          arena = (char *)r; arena_end = arena + chunk;
      }
      b = (blk_t *)arena; arena += need;
      b->size = n; b->next = heap_head; b->used = 1;
      heap_head = b;
      return b + 1; }
}
void free(void *p) { if (p) ((blk_t *)p - 1)->used = 0; }
char *strdup(const char *s) {
    char *p = malloc(strlen(s) + 1);
    if (p) strcpy(p, s);
    return p;
}

/* ---- fd/文件 ---- */
int open(const char *path, int flags, ...) {
    va_list ap; int mode = 0666;
    va_start(ap, flags);
    if (flags & O_CREAT) mode = va_arg(ap, int);
    va_end(ap);
    return (int)SC4(56, AT_FDCWD, path, flags, mode);
}
int close(int fd) { return (int)SC1(57, fd); }
ssize_t read(int fd, void *buf, size_t n) { return SC3(63, fd, buf, n); }
ssize_t write(int fd, const void *buf, size_t n) { return SC3(64, fd, buf, n); }
off_t lseek(int fd, off_t off, int whence) { return SC3(62, fd, off, whence); }
int dup(int fd) { return (int)SC1(23, fd); }
int dup2(int a, int b) { return (int)SC3(24, a, b, 0); }
int pipe(int fds[2]) { return (int)SC2(59, fds, 0); }
int access(const char *path, int mode) { return (int)SC4(48, AT_FDCWD, path, mode, 0); }
int unlink(const char *path) { return (int)SC3(35, AT_FDCWD, path, 0); }
int mkdir(const char *path, mode_t mode) { return (int)SC3(34, AT_FDCWD, path, mode); }
int rmdir(const char *path) { return (int)SC3(35, AT_FDCWD, path, 0x200); }
int rename(const char *a, const char *b) {
    return (int)SC5(276, AT_FDCWD, a, AT_FDCWD, b, 0);
}
int symlink(const char *a, const char *b) { return (int)SC3(36, a, AT_FDCWD, b); }
ssize_t readlink(const char *path, char *buf, size_t n) {
    return SC4(78, AT_FDCWD, path, buf, n);
}
int chdir(const char *path) { return (int)SC1(49, path); }
char *getcwd(char *buf, size_t n) {
    long r = SC2(17, buf, n);
    return r < 0 ? NULL : buf;
}
int fcntl(int fd, int cmd, ...) {
    va_list ap; long arg; va_start(ap, cmd);
    arg = va_arg(ap, long); va_end(ap);
    return (int)SC3(25, fd, cmd, arg);
}
int ioctl(int fd, unsigned long req, ...) {
    va_list ap; long arg; va_start(ap, req);
    arg = va_arg(ap, long); va_end(ap);
    return (int)SC3(29, fd, req, arg);
}
int stat(const char *path, struct stat *st) {
    return (int)SC4(79, AT_FDCWD, path, st, 0);
}
int lstat(const char *path, struct stat *st) {
    return (int)SC4(79, AT_FDCWD, path, st, 0x100);
}
int fstat(int fd, struct stat *st) { return (int)SC2(80, fd, st); }
DIR *opendir(const char *path) {
    int fd = open(path, O_RDONLY | O_DIRECTORY);
    DIR *d;
    if (fd < 0) return NULL;
    d = malloc(sizeof(DIR));
    if (!d) { close(fd); return NULL; }
    d->fd = fd; d->pos = d->len = 0;
    return d;
}
struct dirent64 *readdir(DIR *d) {
    for (;;) {
        if (d->pos < d->len) {
            struct dirent64 *e = (struct dirent64 *)(d->buf + d->pos);
            d->pos += e->d_reclen;
            return e;
        }
        { ssize_t r = SC3(61, d->fd, d->buf, sizeof(d->buf));
          if (r <= 0) return NULL;
          d->len = (int)r; d->pos = 0; }
    }
}
int closedir(DIR *d) { int r = close(d->fd); free(d); return r; }

/* ---- 进程/信号 ---- */
pid_t getpid(void) { return (pid_t)SC1(172, 0); }
pid_t getppid(void) { return (pid_t)SC1(173, 0); }
uid_t getuid(void) { return (uid_t)SC1(174, 0); }
uid_t geteuid(void) { return (uid_t)SC1(175, 0); }
gid_t getgid(void) { return (gid_t)SC1(176, 0); }
gid_t getegid(void) { return (gid_t)SC1(177, 0); }
pid_t fork(void) {
    /* clone(SIGCHLD, 0, 0, 0, 0): ukernel fork 形 / Linux 真 fork */
    return (pid_t)SC5(220, 17, 0, 0, 0, 0);
}
int execve(const char *path, char *const argv[], char *const envp[]) {
    return (int)SC3(221, path, argv, envp);
}
int execv(const char *path, char *const argv[]) {
    return execve(path, argv, environ);
}
int execvp(const char *file, char *const argv[]) {
    char cand[256]; const char *path, *p;
    if (strchr(file, '/')) return execv(file, argv);
    path = getenv("PATH");
    if (!path) path = "/bin:/usr/bin";
    p = path;
    for (;;) {
        const char *colon = strchr(p, ':');
        size_t dl = colon ? (size_t)(colon - p) : strlen(p);
        if (dl + 1 + strlen(file) < sizeof(cand)) {
            memcpy(cand, p, dl); cand[dl] = '/';
            strcpy(cand + dl + 1, file);
            execv(cand, argv);
            if (errno != ENOENT && errno != ENOTDIR) return -1;
        }
        if (!colon) break;
        p = colon + 1;
    }
    errno = ENOENT;
    return -1;
}
void _exit(int code) {
    syscall6(94, code, 0, 0, 0, 0, 0);
    for (;;) {}
}
void exit(int code) { _exit(code); }
pid_t waitpid(pid_t pid, int *status, int options) {
    return (pid_t)SC4(260, pid, status, options, 0);
}
int kill(pid_t pid, int sig) { return (int)SC2(129, pid, sig); }
int setpgid(pid_t pid, pid_t pgid) { return (int)SC2(154, pid, pgid); }
pid_t getpgid(pid_t pid) { return (pid_t)SC1(155, pid); }
pid_t getsid(pid_t pid) { return (pid_t)SC1(156, pid); }
pid_t setsid(void) { return (pid_t)SC1(157, 0); }
pid_t tcgetpgrp(int fd) {
    int p = 0;
    if (ioctl(fd, TIOCGPGRP, &p)) return -1;
    return p;
}
int tcsetpgrp(int fd, pid_t pgrp) { return ioctl(fd, TIOCSPGRP, &pgrp); }
static void uk_sig_restorer(void) {
    syscall6(139, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
int sigaction(int sig, const struct sigaction *act, struct sigaction *old) {
    struct sigaction a;
    if (act) {
        a = *act;
        if (!a.sa_restorer) a.sa_restorer = uk_sig_restorer;
        return (int)SC4(134, sig, &a, old, 8);
    }
    return (int)SC4(134, sig, NULL, old, 8);
}
sighandler_t signal(int sig, sighandler_t h) {
    struct sigaction a, o;
    memset(&a, 0, sizeof(a));
    a.sa_handler = h; a.sa_flags = SA_RESTART;
    if (sigaction(sig, &a, &o)) return (sighandler_t)-1;
    return o.sa_handler;
}
int sigprocmask(int how, const unsigned long *set, unsigned long *old) {
    return (int)SC4(135, how, set, old, 8);
}
int pause(void) {
    unsigned long mask = 0;
    return (int)SC2(133, &mask, 8);
}

/* ---- 环境 ---- */
static int env_n(void) { int n = 0; if (environ) while (environ[n]) n++; return n; }
char *getenv(const char *name) {
    size_t nl = strlen(name); int i;
    for (i = 0; environ && environ[i]; i++)
        if (!strncmp(environ[i], name, nl) && environ[i][nl] == '=')
            return environ[i] + nl + 1;
    return NULL;
}
int setenv(const char *name, const char *value, int overwrite) {
    size_t nl = strlen(name); int i, n;
    char *kv;
    for (i = 0; environ && environ[i]; i++)
        if (!strncmp(environ[i], name, nl) && environ[i][nl] == '=') {
            if (!overwrite) return 0;
            kv = malloc(nl + strlen(value) + 2);
            if (!kv) return -1;
            memcpy(kv, name, nl); kv[nl] = '=';
            strcpy(kv + nl + 1, value);
            environ[i] = kv;
            return 0;
        }
    n = env_n();
    { char **ne = malloc(sizeof(char *) * (n + 2));
      if (!ne) return -1;
      for (i = 0; i < n; i++) ne[i] = environ[i];
      kv = malloc(nl + strlen(value) + 2);
      if (!kv) return -1;
      memcpy(kv, name, nl); kv[nl] = '=';
      strcpy(kv + nl + 1, value);
      ne[n] = kv; ne[n + 1] = NULL;
      environ = ne; }
    return 0;
}
int unsetenv(const char *name) {
    size_t nl = strlen(name); int i, w = 0;
    for (i = 0; environ && environ[i]; i++)
        if (strncmp(environ[i], name, nl) || environ[i][nl] != '=')
            environ[w++] = environ[i];
    if (environ) environ[w] = NULL;
    return 0;
}

/* ---- 时间/tty/杂项 ---- */
int clock_gettime(int clk, struct timespec *ts) { return (int)SC2(113, clk, ts); }
int sched_yield(void) { return (int)SC1(124, 0); }
static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
unsigned int sleep(unsigned int sec) {
    long end = now_ms() + (long)sec * 1000;
    while (now_ms() < end) sched_yield();
    return 0;
}
int usleep(unsigned int usec) {
    long end = now_ms() + (long)(usec / 1000) + (usec % 1000 ? 1 : 0);
    while (now_ms() < end) sched_yield();
    return 0;
}
int isatty(int fd) {
    struct termios t;
    return ioctl(fd, TCGETS, &t) == 0;
}
int tcgetattr(int fd, struct termios *t) { return ioctl(fd, TCGETS, t); }
int tcsetattr(int fd, int act, const struct termios *t) {
    (void)act;
    return ioctl(fd, TCSETS, t);
}
static char pts_name_buf[32];
char *ptsname(int fd) {
    unsigned int n = 0;
    if (ioctl(fd, TIOCGPTN, &n)) return NULL;
    snprintf(pts_name_buf, sizeof(pts_name_buf), "/dev/pts/%u", n);
    return pts_name_buf;
}
int unlockpt(int fd) { int z = 0; return ioctl(fd, TIOCSPTLCK, &z); }
int grantpt(int fd) { (void)fd; return 0; }
int posix_openpt(int flags) { return open("/dev/ptmx", flags); }
char *ttyname(int fd) {
    static char buf[64];
    if (!isatty(fd)) return NULL;
    snprintf(buf, sizeof(buf), "/dev/tty");
    return buf;
}
int poll(struct pollfd *fds, unsigned long nfds, int timeout_ms) {
    struct timespec ts, *tsp = NULL;
    long r;
    if (timeout_ms >= 0) {
        ts.tv_sec = timeout_ms / 1000;
        ts.tv_nsec = (long)(timeout_ms % 1000) * 1000000;
        tsp = &ts;
    }
    r = SC5(73, fds, nfds, tsp, NULL, 8);
    if (r == -1 && errno == 110) return 0;  /* ukernel ppoll 超时唤醒登记 */
    return (int)r;
}
int uname(struct utsname *u) { return (int)SC1(160, u); }
int mount(const char *src, const char *tgt, const char *type,
          unsigned long flags, const void *data) {
    return (int)SC5(40, src, tgt, type, flags, data);
}
int umount(const char *tgt) { return (int)SC2(39, tgt, 0); }
int chroot(const char *path) { return (int)SC1(51, path); }
int pivot_root(const char *new_root, const char *put_old) {
    return (int)SC2(41, new_root, put_old);
}
