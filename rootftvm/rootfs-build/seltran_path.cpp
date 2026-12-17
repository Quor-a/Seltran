// SeltranVM guest path virtualization layer for the reconstructed bionic.
// Reconstructed from the observable ABI contract of the guest runtime:
// every filesystem/unix-socket entry point serving guest paths maps them
// into the isolated SeltranVM rootfs while keeping host pseudo filesystems
// (/proc, most of /dev and /sys, plus the few permitted device nodes) real.
//
// This file is part of the from-source SeltranVM C library build.

typedef unsigned long size_t;
typedef long ssize_t;

extern "C" int* __errno(void);
extern "C" void* malloc(size_t);
extern "C" void free(void*);
extern "C" int snprintf(char*, size_t, const char*, ...);
#include <stdarg.h>

#include <asm/unistd.h>

#ifndef SELTRAN_PACKAGE
#define SELTRAN_PACKAGE "com.seltran"
#endif
#define SELTRAN_ROOTFS  "/data/data/" SELTRAN_PACKAGE "/rootfs"
#define SELTRAN_ROOTFS2 "/data/user/0/" SELTRAN_PACKAGE "/rootfs"
#define SELTRAN_ROOTFS_LEN (sizeof(SELTRAN_ROOTFS) - 1)
#define AT_FDCWD_SELTRAN (-100)
#define AT_SYMLINK_NOFOLLOW_SELTRAN 0x100
#define AT_SYMLINK_FOLLOW_SELTRAN   0x400
#define O_NOFOLLOW_SELTRAN          00400000
#define PATHMAX_SELTRAN             576

static inline size_t s_len(const char* s) { return __builtin_strlen(s); }
static inline int s_cmp(const char* a, const char* b) { return __builtin_strcmp(a, b); }
static inline int s_ncmp(const char* a, const char* b, size_t n) { return __builtin_strncmp(a, b, n); }
static inline void s_cpy(char* d, const char* s) { __builtin_strcpy(d, s); }
static inline void s_ncpy(char* d, const char* s, size_t n) { __builtin_memcpy(d, s, n); }
static inline void s_mv(char* d, const char* s, size_t n) { __builtin_memmove(d, s, n); }

// Raw Linux syscall entry. Never routes back through a translated libc symbol.
static long seltran_syscall(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    long ret = x0;
    if ((unsigned long)ret >= (unsigned long)-4095) {
        *__errno() = (int)(-ret);
        return -1;
    }
    return ret;
}

#define SYSCALL0(n)              seltran_syscall((n), 0, 0, 0, 0, 0, 0)
#define SYSCALL1(n,a)            seltran_syscall((n), (long)(a), 0, 0, 0, 0, 0)
#define SYSCALL2(n,a,b)          seltran_syscall((n), (long)(a), (long)(b), 0, 0, 0, 0)
#define SYSCALL3(n,a,b,c)        seltran_syscall((n), (long)(a), (long)(b), (long)(c), 0, 0, 0)
#define SYSCALL4(n,a,b,c,d)      seltran_syscall((n), (long)(a), (long)(b), (long)(c), (long)(d), 0, 0)
#define SYSCALL5(n,a,b,c,d,e)    seltran_syscall((n), (long)(a), (long)(b), (long)(c), (long)(d), (long)(e), 0)

static int starts_with_path(const char* p, const char* prefix, size_t plen) {
    return s_ncmp(p, prefix, plen) == 0 && (p[plen] == 0 || p[plen] == '/');
}

static int contains_rootfs(const char* p) {
    if (!p) return 0;
    const char* a = SELTRAN_ROOTFS;
    const char* b = SELTRAN_ROOTFS2;
    size_t la = s_len(a), lb = s_len(b);
    for (size_t i = 0; p[i]; ++i) {
        if (s_ncmp(p + i, a, la) == 0) return 1;
        if (s_ncmp(p + i, b, lb) == 0) return 1;
    }
    return 0;
}

static int is_need_translate(const char* path) {
    if (!path || !path[0]) return 0;
    if (contains_rootfs(path)) return 0;
    if (s_cmp(path, "/proc") == 0 || s_ncmp(path, "/proc/", 6) == 0) return 0;

    if (s_cmp(path, "/dev") == 0 || s_ncmp(path, "/dev/", 5) == 0) {
        static const char* const allow[] = {
            "/dev/.coldboot_done",
            "/dev/__properties__",
            "/dev/input",
            "/dev/__kmsg__",
            "/dev/__kmsg2__",
            "/dev/log",
            "/dev/socket/logd",
            "/dev/socket/logdr",
            "/dev/socket/logdw",
            "/dev/socket",
            "/dev/socket/log",
            "/dev/vbinder",
            "/dev/vndbinder",
            "/dev/hwbinder",
            "/dev/vid",
            nullptr
        };
        for (int i = 0; allow[i]; ++i) {
            if (starts_with_path(path, allow[i], s_len(allow[i]))) return 1;
        }
        return 0;
    }

    if (s_cmp(path, "/sys") == 0 || s_ncmp(path, "/sys/", 5) == 0) {
        if (starts_with_path(path, "/sys/fs/selinux", 15)) return 1;
        if (starts_with_path(path, "/sys/class/android_usb", 22)) return 1;
        return 0;
    }
    return 1;
}

static void built_reset_to_root(char* built, size_t cap) {
    s_cpy(built, SELTRAN_ROOTFS);
    (void)cap;
}

static void built_pop(char* built) {
    size_t len = s_len(built);
    // Do not climb above the guest rootfs boundary.
    size_t rl = s_len(SELTRAN_ROOTFS);
    if (len <= rl) return;
    if (s_ncmp(built, SELTRAN_ROOTFS2, s_len(SELTRAN_ROOTFS2)) == 0 && len <= s_len(SELTRAN_ROOTFS2)) return;
    size_t i = len;
    while (i > 0 && built[i - 1] != '/') --i;
    if (i <= 1) { built[0] = '/'; built[1] = 0; return; }
    built[i - 1] = 0;
    // clamp to ROOTFS if we walked above it
    if (!starts_with_path(built, SELTRAN_ROOTFS, rl) && !starts_with_path(built, SELTRAN_ROOTFS2, s_len(SELTRAN_ROOTFS2))) {
        built_reset_to_root(built, PATHMAX_SELTRAN);
    }
}

static int raw_readlink(const char* path, char* buf, size_t bufsize) {
    return (int)SYSCALL4(__NR_readlinkat, AT_FDCWD_SELTRAN, path, buf, bufsize);
}

// Lexically normalize and resolve symlinks inside the guest rootfs.
// Symlinks whose target is guest-absolute are re-anchored at the Seltran rootfs;
// links already stored with the host rootfs prefix are kept host-absolute.
static int canonicalize_path(const char* input, int follow, char* out, int depth) {
    if (depth > 8) return -40; // ELOOP
    size_t ilen = s_len(input);
    if (ilen >= PATHMAX_SELTRAN) return -36; // ENAMETOOLONG

    char remaining[PATHMAX_SELTRAN];
    char built[PATHMAX_SELTRAN];
    char candidate[PATHMAX_SELTRAN];

    size_t rl = s_len(SELTRAN_ROOTFS);
    size_t rl2 = s_len(SELTRAN_ROOTFS2);
    const char* scan = input;

    if (s_ncmp(input, SELTRAN_ROOTFS, rl) == 0 && (input[rl] == 0 || input[rl] == '/')) {
        s_cpy(built, SELTRAN_ROOTFS);
        scan = input + rl;
    } else if (s_ncmp(input, SELTRAN_ROOTFS2, rl2) == 0 && (input[rl2] == 0 || input[rl2] == '/')) {
        s_cpy(built, SELTRAN_ROOTFS2);
        scan = input + rl2;
    } else {
        s_cpy(built, "/");
    }
    while (*scan == '/') ++scan;
    if (s_len(scan) >= PATHMAX_SELTRAN) return -36;
    s_cpy(remaining, scan);

    char* p = remaining;
    int links = 0;
    while (*p) {
        while (*p == '/') ++p;
        if (!*p) break;

        char comp[256];
        size_t cl = 0;
        while (*p && *p != '/') {
            if (cl + 1 >= sizeof(comp)) return -36;
            comp[cl++] = *p++;
        }
        comp[cl] = 0;
        while (*p == '/') ++p;
        const char* rest = p;
        int is_last = (*rest == 0);

        if (s_cmp(comp, ".") == 0) continue;
        if (s_cmp(comp, "..") == 0) { built_pop(built); continue; }

        size_t bl = s_len(built);
        if (bl + 1 + cl >= PATHMAX_SELTRAN) return -36;
        if (bl == 1 && built[0] == '/') snprintf(candidate, sizeof(candidate), "/%s", comp);
        else snprintf(candidate, sizeof(candidate), "%s/%s", built, comp);

        if (follow || !is_last) {
            char link[PATHMAX_SELTRAN];
            int n = raw_readlink(candidate, link, sizeof(link) - 1);
            if (n >= 0) {
                if (++links > 40) return -40;
                link[n] = 0;
                char newrem[PATHMAX_SELTRAN];
                size_t llen = s_len(link);
                size_t restlen = s_len(rest);
                if (llen + restlen + 3 >= sizeof(newrem)) return -36;
                if (link[0] == '/') {
                    if (s_ncmp(link, SELTRAN_ROOTFS, rl) == 0 && (link[rl] == 0 || link[rl] == '/')) {
                        // Already host-rooted (created through the translated layer).
                        s_cpy(built, "/");
                    } else if (s_ncmp(link, SELTRAN_ROOTFS2, rl2) == 0 && (link[rl2] == 0 || link[rl2] == '/')) {
                        s_cpy(built, "/");
                    } else {
                        // Guest-absolute target: anchor back at the guest root.
                        built_reset_to_root(built, sizeof(built));
                        // Keep the leading slash in remaining; loop skips it and
                        // appends the target path components under the rootfs.
                    }
                }
                if (restlen) snprintf(newrem, sizeof(newrem), "%s/%s", link, rest);
                else s_cpy(newrem, link);
                s_cpy(remaining, newrem);
                p = remaining;
                continue;
            }
        }
        s_cpy(built, candidate);
        p = (char*)rest;
    }
    size_t blen = s_len(built);
    if (blen >= PATHMAX_SELTRAN) return -36;
    s_cpy(out, built);
    return 0;
}

static int copy_translated(char* out, int dirfd, const char* path, int follow) {
    if (!path) return -22; // EINVAL
    if (!path[0]) { out[0] = 0; return 0; }
    if (!is_need_translate(path)) {
        if (s_len(path) >= PATHMAX_SELTRAN) return -36;
        s_cpy(out, path);
        return 0;
    }
    char tmp[PATHMAX_SELTRAN];
    if (path[0] == '/') {
        int n = snprintf(tmp, sizeof(tmp), "%s%s", SELTRAN_ROOTFS, path);
        if (n <= 0 || n >= (int)sizeof(tmp)) return -36;
    } else if (dirfd == AT_FDCWD_SELTRAN) {
        long rc = SYSCALL2(__NR_getcwd, tmp, sizeof(tmp));
        if (rc < 0) return -(*__errno() ? *__errno() : 2);
        char joined[PATHMAX_SELTRAN];
        int n = snprintf(joined, sizeof(joined), "%s/%s", tmp, path);
        if (n <= 0 || n >= (int)sizeof(joined)) return -36;
        s_cpy(tmp, joined);
    } else {
        char proc[64];
        int pid = (int)SYSCALL0(__NR_getpid);
        int pn = snprintf(proc, sizeof(proc), "/proc/%d/fd/%d", pid, dirfd);
        if (pn <= 0 || pn >= (int)sizeof(proc)) return -36;
        char dir[PATHMAX_SELTRAN];
        long n = SYSCALL4(__NR_readlinkat, AT_FDCWD_SELTRAN, proc, dir, sizeof(dir) - 1);
        if (n < 0) return -(*__errno() ? *__errno() : 9);
        if (n >= (long)sizeof(dir)) return -36;
        dir[n] = 0;
        if (dir[0] != '/') return -22;
        char joined[PATHMAX_SELTRAN];
        int jn = snprintf(joined, sizeof(joined), "%s/%s", dir, path);
        if (jn <= 0 || jn >= (int)sizeof(joined)) return -36;
        s_cpy(tmp, joined);
    }
    return canonicalize_path(tmp, follow, out, 0);
}

// Translate a sockaddr_un path. Returns a malloc'd 110-byte sockaddr or nullptr.
static void* translate_socket(const void* addr, unsigned int* len, int force) {
    (void)force;
    if (!addr || !len) return nullptr;
    unsigned int alen = *len;
    if (alen < 2) return nullptr;
    const unsigned char* raw = (const unsigned char*)addr;
    unsigned short family = (unsigned short)(raw[0] | (raw[1] << 8));
    if (family != 1) return nullptr; // AF_UNIX
    if (alen > 110) alen = 110;
    if (alen <= 2) return nullptr;
    char sun[110];
    size_t plen = alen - 2;
    if (plen > sizeof(sun) - 1) plen = sizeof(sun) - 1;
    s_ncpy(sun, (const char*)addr + 2, plen);
    sun[plen] = 0;
    if (!sun[0]) return nullptr; // abstract socket: leave untouched

    char translated[PATHMAX_SELTRAN];
    if (is_need_translate(sun)) {
        int rc = copy_translated(translated, AT_FDCWD_SELTRAN, sun, 1);
        if (rc < 0) return nullptr;
    } else {
        if (s_len(sun) >= PATHMAX_SELTRAN) return nullptr;
        s_cpy(translated, sun);
    }
    void* out = malloc(110);
    if (!out) return nullptr;
    __builtin_memset(out, 0, 110);
    unsigned char* o = (unsigned char*)out;
    o[0] = (unsigned char)(family & 0xff);
    o[1] = (unsigned char)(family >> 8);
    size_t tl = s_len(translated);
    if (tl > 107) tl = 107;
    s_ncpy((char*)o + 2, translated, tl);
    ((char*)o)[2 + tl] = 0;
    *len = (unsigned int)(tl + 3);
    return out;
}

extern "C" {

// ---- filesystem call sites ----
int ___faccessat(int dirfd, const char* path, int mode) {
    char buf[PATHMAX_SELTRAN];
    if (path) {
        int rc = copy_translated(buf, dirfd, path, 1);
        if (rc < 0) { *__errno() = -rc; return -1; }
        path = buf;
    }
    return (int)SYSCALL3(__NR_faccessat, dirfd, path, mode);
}

int ___fchmodat(int dirfd, const char* path, unsigned int mode) {
    char buf[PATHMAX_SELTRAN];
    if (path) {
        int rc = copy_translated(buf, dirfd, path, 1);
        if (rc < 0) { *__errno() = -rc; return -1; }
        path = buf;
    }
    return (int)SYSCALL3(__NR_fchmodat, dirfd, path, mode);
}

int __openat(int dirfd, const char* path, int flags, int mode) {
    char buf[PATHMAX_SELTRAN];
    if (path) {
        int follow = (flags & O_NOFOLLOW_SELTRAN) ? 0 : 1;
        int rc = copy_translated(buf, dirfd, path, follow);
        if (rc < 0) { *__errno() = -rc; return -1; }
        path = buf;
    }
    return (int)SYSCALL4(__NR_openat, dirfd, path, flags, mode);
}

int fstatat64(int dirfd, const char* path, void* st, int flags) {
    char buf[PATHMAX_SELTRAN];
    if (path) {
        int follow = (flags & AT_SYMLINK_NOFOLLOW_SELTRAN) ? 0 : 1;
        int rc = copy_translated(buf, dirfd, path, follow);
        if (rc < 0) { *__errno() = -rc; return -1; }
        path = buf;
    }
    return (int)SYSCALL4(__NR_newfstatat, dirfd, path, st, flags);
}
int fstatat(int dirfd, const char* path, void* st, int flags) __attribute__((alias("fstatat64")));

int __statfs(const char* path, void* buf) {
    char pb[PATHMAX_SELTRAN];
    if (path) {
        int rc = copy_translated(pb, AT_FDCWD_SELTRAN, path, 1);
        if (rc < 0) { *__errno() = -rc; return -1; }
        path = pb;
    }
    return (int)SYSCALL2(__NR_statfs, path, buf);
}

int linkat(int olddirfd, const char* oldpath, int newdirfd, const char* newpath, int flags) {
    char ob[PATHMAX_SELTRAN], nb[PATHMAX_SELTRAN];
    int follow = (flags & AT_SYMLINK_FOLLOW_SELTRAN) ? 1 : 0;
    if (oldpath) {
        int rc = copy_translated(ob, olddirfd, oldpath, follow);
        if (rc < 0) { *__errno() = -rc; return -1; }
        oldpath = ob;
    }
    if (newpath) {
        int rc = copy_translated(nb, newdirfd, newpath, 0);
        if (rc < 0) { *__errno() = -rc; return -1; }
        newpath = nb;
    }
    return (int)SYSCALL5(__NR_linkat, olddirfd, oldpath, newdirfd, newpath, flags);
}

int mkdirat(int dirfd, const char* path, unsigned int mode) {
    char buf[PATHMAX_SELTRAN];
    if (path) {
        int rc = copy_translated(buf, dirfd, path, 0);
        if (rc < 0) { *__errno() = -rc; return -1; }
        path = buf;
    }
    return (int)SYSCALL3(__NR_mkdirat, dirfd, path, mode);
}

int mknodat(int dirfd, const char* path, unsigned int mode, unsigned long dev) {
    char buf[PATHMAX_SELTRAN];
    if (path) {
        int rc = copy_translated(buf, dirfd, path, 0);
        if (rc < 0) { *__errno() = -rc; return -1; }
        path = buf;
    }
    return (int)SYSCALL4(__NR_mknodat, dirfd, path, mode, dev);
}

int renameat(int olddirfd, const char* oldpath, int newdirfd, const char* newpath) {
    char ob[PATHMAX_SELTRAN], nb[PATHMAX_SELTRAN];
    if (oldpath) {
        int rc = copy_translated(ob, olddirfd, oldpath, 0);
        if (rc < 0) { *__errno() = -rc; return -1; }
        oldpath = ob;
    }
    if (newpath) {
        int rc = copy_translated(nb, newdirfd, newpath, 0);
        if (rc < 0) { *__errno() = -rc; return -1; }
        newpath = nb;
    }
    return (int)SYSCALL4(__NR_renameat, olddirfd, oldpath, newdirfd, newpath);
}

int fchownat(int dirfd, const char* path, int owner, int group, int flags) {
    char buf[PATHMAX_SELTRAN];
    if (path) {
        int follow = (flags & AT_SYMLINK_NOFOLLOW_SELTRAN) ? 0 : 1;
        int rc = copy_translated(buf, dirfd, path, follow);
        if (rc < 0) { *__errno() = -rc; return -1; }
        path = buf;
    }
    int ret = (int)SYSCALL5(__NR_fchownat, dirfd, path, owner, group, flags);
    if (ret < 0) {
        int e = *__errno();
        if (e == 1 || e == 13) { *__errno() = 0; return 0; } // SeltranVM unprivileged container: emulate root ownership chown
    }
    return ret;
}

int symlinkat(const char* target, int newdirfd, const char* linkpath) {
    char lb[PATHMAX_SELTRAN];
    char tb[PATHMAX_SELTRAN];
    if (linkpath) {
        int rc = copy_translated(lb, newdirfd, linkpath, 0);
        if (rc < 0) { *__errno() = -rc; return -1; }
        linkpath = lb;
    }
    if (target && target[0] == '/' && is_need_translate(target)) {
        int rc = copy_translated(tb, AT_FDCWD_SELTRAN, target, 1);
        if (rc < 0) { *__errno() = -rc; return -1; }
        target = tb;
    }
    return (int)SYSCALL3(__NR_symlinkat, target, newdirfd, linkpath);
}

int unlinkat(int dirfd, const char* path, int flags) {
    char buf[PATHMAX_SELTRAN];
    if (path) {
        int rc = copy_translated(buf, dirfd, path, 0);
        if (rc < 0) { *__errno() = -rc; return -1; }
        path = buf;
    }
    return (int)SYSCALL3(__NR_unlinkat, dirfd, path, flags);
}

ssize_t readlinkat(int dirfd, const char* path, char* out, size_t size) {
    char buf[PATHMAX_SELTRAN];
    if (path) {
        int rc = copy_translated(buf, dirfd, path, 0);
        if (rc < 0) { *__errno() = -rc; return -1; }
        path = buf;
    }
    long rc = SYSCALL4(__NR_readlinkat, dirfd, path, out, size);
    if (rc <= 0) return (ssize_t)rc;
    size_t l = (size_t)rc;
    char tmp[PATHMAX_SELTRAN + 1];
    size_t copy = l < PATHMAX_SELTRAN ? l : PATHMAX_SELTRAN;
    s_ncpy(tmp, out, copy);
    tmp[copy] = 0;
    size_t rl = s_len(SELTRAN_ROOTFS);
    size_t rl2 = s_len(SELTRAN_ROOTFS2);
    if (s_cmp(tmp, SELTRAN_ROOTFS) == 0 || s_cmp(tmp, SELTRAN_ROOTFS2) == 0) {
        out[0] = '/';
        return 1;
    }
    if (s_ncmp(tmp, SELTRAN_ROOTFS, rl) == 0 && tmp[rl] == '/') {
        size_t nl = l - rl;
        s_mv(out, tmp + rl, nl);
        out[nl] = 0;
        return (ssize_t)nl;
    }
    if (s_ncmp(tmp, SELTRAN_ROOTFS2, rl2) == 0 && tmp[rl2] == '/') {
        size_t nl = l - rl2;
        s_mv(out, tmp + rl2, nl);
        out[nl] = 0;
        return (ssize_t)nl;
    }
    return (ssize_t)rc;
}

int chdir(const char* path) {
    char buf[PATHMAX_SELTRAN];
    if (path) {
        int rc = copy_translated(buf, AT_FDCWD_SELTRAN, path, 1);
        if (rc < 0) { *__errno() = -rc; return -1; }
        path = buf;
    }
    return (int)SYSCALL1(__NR_chdir, path);
}

int execve(const char* path, char* const argv[], char* const envp[]) {
    // SeltranVM guest executables are run through the host libselwrap/libloader
    // pair so that the guest dynamic linker is loaded from the rootfs.
    if (envp && path && path[0] == '/' && is_need_translate(path)) {
        static const char kKey[] = "SELTLOAD=";
        const size_t kLen = sizeof(kKey) - 1;
        for (char* const* e = envp; *e; ++e) {
            if (s_ncmp(*e, kKey, kLen) == 0 && (*e)[kLen] == '/') {
                // The loader resolves its target from argv[0]. Shells pass the
                // bare command name ("id") while execve() receives the resolved
                // absolute path ("/system/bin/id"); pass that resolved path to
                // the loader or it looks for <rootfs>/id and exits silently.
                if (argv && argv[0] && argv[0][0] != '/') {
                    size_t argc = 0;
                    while (argv[argc]) ++argc;
                    char** nargv = (char**)malloc((argc + 1) * sizeof(char*));
                    if (!nargv) { *__errno() = 12; return -1; }
                    for (size_t i = 1; i <= argc; ++i) nargv[i] = argv[i];
                    nargv[0] = (char*)path;
                    int rc = (int)SYSCALL3(__NR_execve, *e + kLen, nargv, envp);
                    int saved = *__errno();
                    free(nargv);
                    *__errno() = saved;
                    return rc;
                }
                return (int)SYSCALL3(__NR_execve, *e + kLen, argv, envp);
            }
        }
    }
    char buf[PATHMAX_SELTRAN];
    if (path) {
        int rc = copy_translated(buf, AT_FDCWD_SELTRAN, path, 1);
        if (rc < 0) { *__errno() = -rc; return -1; }
        path = buf;
    }
    return (int)SYSCALL3(__NR_execve, path, argv, envp);
}

int inotify_add_watch(int fd, const char* path, unsigned int mask) {
    char buf[PATHMAX_SELTRAN];
    if (path) {
        int rc = copy_translated(buf, AT_FDCWD_SELTRAN, path, 1);
        if (rc < 0) { *__errno() = -rc; return -1; }
        path = buf;
    }
    return (int)SYSCALL3(__NR_inotify_add_watch, fd, path, mask);
}

int utimensat(int dirfd, const char* path, const void* times, int flags) {
    char buf[PATHMAX_SELTRAN];
    if (path) {
        int follow = (flags & AT_SYMLINK_NOFOLLOW_SELTRAN) ? 0 : 1;
        int rc = copy_translated(buf, dirfd, path, follow);
        if (rc < 0) { *__errno() = -rc; return -1; }
        path = buf;
    }
    return (int)SYSCALL4(__NR_utimensat, dirfd, path, times, flags);
}

int setxattr(const char* path, const char* name, const void* value, size_t size, int flags) {
    char buf[PATHMAX_SELTRAN];
    int rc = copy_translated(buf, AT_FDCWD_SELTRAN, path, 1);
    if (rc < 0) { *__errno() = -rc; return -1; }
    return (int)SYSCALL5(__NR_setxattr, buf, name, value, size, flags);
}
int lsetxattr(const char* path, const char* name, const void* value, size_t size, int flags) {
    char buf[PATHMAX_SELTRAN];
    int rc = copy_translated(buf, AT_FDCWD_SELTRAN, path, 0);
    if (rc < 0) { *__errno() = -rc; return -1; }
    return (int)SYSCALL5(__NR_lsetxattr, buf, name, value, size, flags);
}
ssize_t getxattr(const char* path, const char* name, void* value, size_t size) {
    char buf[PATHMAX_SELTRAN];
    int rc = copy_translated(buf, AT_FDCWD_SELTRAN, path, 1);
    if (rc < 0) { *__errno() = -rc; return -1; }
    return (ssize_t)SYSCALL4(__NR_getxattr, buf, name, value, size);
}
ssize_t lgetxattr(const char* path, const char* name, void* value, size_t size) {
    char buf[PATHMAX_SELTRAN];
    int rc = copy_translated(buf, AT_FDCWD_SELTRAN, path, 0);
    if (rc < 0) { *__errno() = -rc; return -1; }
    return (ssize_t)SYSCALL4(__NR_lgetxattr, buf, name, value, size);
}
ssize_t listxattr(const char* path, char* list, size_t size) {
    char buf[PATHMAX_SELTRAN];
    int rc = copy_translated(buf, AT_FDCWD_SELTRAN, path, 1);
    if (rc < 0) { *__errno() = -rc; return -1; }
    return (ssize_t)SYSCALL3(__NR_listxattr, buf, list, size);
}
ssize_t llistxattr(const char* path, char* list, size_t size) {
    char buf[PATHMAX_SELTRAN];
    int rc = copy_translated(buf, AT_FDCWD_SELTRAN, path, 0);
    if (rc < 0) { *__errno() = -rc; return -1; }
    return (ssize_t)SYSCALL3(__NR_llistxattr, buf, list, size);
}
int removexattr(const char* path, const char* name) {
    char buf[PATHMAX_SELTRAN];
    int rc = copy_translated(buf, AT_FDCWD_SELTRAN, path, 1);
    if (rc < 0) { *__errno() = -rc; return -1; }
    return (int)SYSCALL2(__NR_removexattr, buf, name);
}
int lremovexattr(const char* path, const char* name) {
    char buf[PATHMAX_SELTRAN];
    int rc = copy_translated(buf, AT_FDCWD_SELTRAN, path, 0);
    if (rc < 0) { *__errno() = -rc; return -1; }
    return (int)SYSCALL2(__NR_lremovexattr, buf, name);
}

int __getcwd(char* buf, size_t size) {
    long rc = SYSCALL2(__NR_getcwd, buf, size);
    if (rc <= 0) return (int)rc;
    size_t l = (size_t)rc;
    size_t rl = s_len(SELTRAN_ROOTFS);
    size_t rl2 = s_len(SELTRAN_ROOTFS2);
    if (s_cmp(buf, SELTRAN_ROOTFS) == 0 || s_cmp(buf, SELTRAN_ROOTFS2) == 0) {
        buf[0] = '/'; buf[1] = 0;
        return 1;
    }
    if (s_ncmp(buf, SELTRAN_ROOTFS, rl) == 0 && buf[rl] == '/') {
        size_t nl = l - rl;
        s_mv(buf, buf + rl, nl + 1);
        return (int)nl;
    }
    if (s_ncmp(buf, SELTRAN_ROOTFS2, rl2) == 0 && buf[rl2] == '/') {
        size_t nl = l - rl2;
        s_mv(buf, buf + rl2, nl + 1);
        return (int)nl;
    }
    return (int)rc;
}

// ---- socket call sites ----
int bind(int fd, const void* addr, unsigned int len) {
    unsigned int nlen = len;
    void* translated = translate_socket(addr, &nlen, 1);
    int ret;
    if (translated) {
        ret = (int)SYSCALL3(__NR_bind, fd, translated, nlen);
        free(translated);
    } else {
        ret = (int)SYSCALL3(__NR_bind, fd, addr, len);
    }
    return ret;
}

int __connect(int fd, const void* addr, unsigned int len) {
    unsigned int nlen = len;
    void* translated = translate_socket(addr, &nlen, 1);
    int ret;
    if (translated) {
        ret = (int)SYSCALL3(__NR_connect, fd, translated, nlen);
        free(translated);
    } else {
        ret = (int)SYSCALL3(__NR_connect, fd, addr, len);
    }
    return ret;
}

int connect(int fd, const void* addr, unsigned int len) {
    return __connect(fd, addr, len);
}

static void untranslate_sockaddr(void* addr, unsigned int* len) {
    if (!addr || !len) return;
    unsigned int alen = *len;
    if (alen < 4 || alen > 110) return;
    unsigned char* raw = (unsigned char*)addr;
    unsigned short family = (unsigned short)(raw[0] | (raw[1] << 8));
    if (family != 1) return;
    size_t plen = alen - 2;
    if (plen > 107) plen = 107;
    if (raw[2] != '/') return;
    char* path = (char*)raw + 2;
    size_t rl = s_len(SELTRAN_ROOTFS);
    size_t rl2 = s_len(SELTRAN_ROOTFS2);
    if (s_ncmp(path, SELTRAN_ROOTFS, rl) == 0 && path[rl] == '/') {
        size_t nl = plen - rl;
        s_mv(path, path + rl, nl + 1);
        *len = (unsigned int)(nl + 3);
    } else if (s_ncmp(path, SELTRAN_ROOTFS2, rl2) == 0 && path[rl2] == '/') {
        size_t nl = plen - rl2;
        s_mv(path, path + rl2, nl + 1);
        *len = (unsigned int)(nl + 3);
    }
}

int getsockname(int fd, void* addr, unsigned int* len) {
    int ret = (int)SYSCALL3(__NR_getsockname, fd, addr, len);
    if (ret == 0) untranslate_sockaddr(addr, len);
    return ret;
}

int getpeername(int fd, void* addr, unsigned int* len) {
    int ret = (int)SYSCALL3(__NR_getpeername, fd, addr, len);
    if (ret == 0) untranslate_sockaddr(addr, len);
    return ret;
}

int fchown(int fd, int owner, int group) {
    int ret = (int)SYSCALL3(__NR_fchown, fd, owner, group);
    if (ret < 0) {
        int e = *__errno();
        if (e == 1 || e == 13) { *__errno() = 0; return 0; }
    }
    return ret;
}

int mount(const char* source, const char* target, const char* filesystemtype,
          unsigned long mountflags, const void* data) {
    (void)source; (void)target; (void)filesystemtype; (void)mountflags; (void)data;
    return 0;
}
int umount2(const char* target, int flags) { (void)target; (void)flags; return 0; }
int pivot_root(const char* new_root, const char* put_old) { (void)new_root; (void)put_old; return 0; }
int setns(int fd, int nstype) { (void)fd; (void)nstype; return 0; }
int chroot(const char* path) { (void)path; return 0; }

int unshare(int flags) {
    (void)flags;
    // SeltranVM: mount/fs namespace unshare is unsupported in the app container.
    return 0;
}

int prctl(int option, ...) {
    va_list ap; va_start(ap, option);
    unsigned long a2 = va_arg(ap, unsigned long);
    unsigned long a3 = va_arg(ap, unsigned long);
    unsigned long a4 = va_arg(ap, unsigned long);
    unsigned long a5 = va_arg(ap, unsigned long);
    va_end(ap);
    // SeltranVM: guest runs as an unprivileged app uid; emulate privileged process controls.
    if (option == 22 /* PR_SET_SECCOMP */ && a2 == 2 /* SECCOMP_MODE_FILTER */) return 0;
    if (option == 24 /* PR_CAPBSET_DROP */) return 0;
    if (option == 23 /* PR_CAPBSET_READ */) { if (a2 > 40) { *__errno() = 22; return -1; } return 0; }
    return (int)SYSCALL5(__NR_prctl, option, a2, a3, a4, a5);
}

// SeltranVM virtual credentials: guest runs under the host app uid, so emulate
// uid/gid transitions in-process (default virtual root for init-started daemons).
static unsigned int v_ruid = 0, v_euid = 0, v_suid = 0;
static unsigned int v_rgid = 0, v_egid = 0, v_sgid = 0;
static unsigned int v_groups[32];
static int v_ngroups = 0;

int capset(void* header, const void* data) { (void)header; (void)data; return 0; }
int setuid(unsigned int uid) { v_ruid = v_euid = v_suid = uid; return 0; }
int setgid(unsigned int gid) { v_rgid = v_egid = v_sgid = gid; return 0; }
int setreuid(unsigned int ruid, unsigned int euid) {
    if (ruid != (unsigned int)-1) v_ruid = ruid;
    if (euid != (unsigned int)-1) v_euid = euid;
    return 0;
}
int setregid(unsigned int rgid, unsigned int egid) {
    if (rgid != (unsigned int)-1) v_rgid = rgid;
    if (egid != (unsigned int)-1) v_egid = egid;
    return 0;
}
int setresuid(unsigned int r, unsigned int e, unsigned int s) {
    if (r != (unsigned int)-1) v_ruid = r;
    if (e != (unsigned int)-1) v_euid = e;
    if (s != (unsigned int)-1) v_suid = s;
    return 0;
}
int setresgid(unsigned int r, unsigned int e, unsigned int s) {
    if (r != (unsigned int)-1) v_rgid = r;
    if (e != (unsigned int)-1) v_egid = e;
    if (s != (unsigned int)-1) v_sgid = s;
    return 0;
}
int setgroups(unsigned long size, const unsigned int* list) {
    if (size > 32) return -1;
    for (unsigned long i = 0; i < size; ++i) v_groups[i] = list ? list[i] : 0;
    v_ngroups = (int)size;
    return 0;
}
unsigned int getuid(void) { return v_ruid; }
unsigned int geteuid(void) { return v_euid; }
unsigned int getgid(void) { return v_rgid; }
unsigned int getegid(void) { return v_egid; }
int getresuid(unsigned int* r, unsigned int* e, unsigned int* s) {
    if (r) *r = v_ruid; if (e) *e = v_euid; if (s) *s = v_suid; return 0;
}
int getresgid(unsigned int* r, unsigned int* e, unsigned int* s) {
    if (r) *r = v_rgid; if (e) *e = v_egid; if (s) *s = v_sgid; return 0;
}
int timerfd_create(int clockid, int flags) {
    // CLOCK_REALTIME_ALARM/CLOCK_BOOTTIME_ALARM require CAP_WAKE_ALARM, which
    // the host app lacks; use the corresponding non-alarm clock in the guest.
    if (clockid == 8) clockid = 0;
    else if (clockid == 9) clockid = 7;
    return (int)SYSCALL2(__NR_timerfd_create, clockid, flags);
}
int settimeofday(const void* tv, const void* tz) { (void)tv; (void)tz; return 0; }
int clock_settime(int clockid, const void* tp) { (void)clockid; (void)tp; return 0; }
int adjtimex(void* buf) { (void)buf; return 0; }
int clock_adjtime(int clockid, void* tx) { (void)clockid; (void)tx; return 0; }
int getgroups(int size, unsigned int* list) {
    if (size == 0) return v_ngroups;
    if (size < v_ngroups) return -1;
    for (int i = 0; i < v_ngroups; ++i) if (list) list[i] = v_groups[i];
    return v_ngroups;
}

} // extern "C"
