/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uk_real_kernel_channel.h - Ubuntu real-kernel channel
 * (phase1 file/socket face, phase2 process/mmap/pipe-epoll face
 * + per-component IN_ROOT parent resolution, phase3 signalfd/
 * inotify/memfd fd face + mremap/mincore + wait4 rusage and
 * process-group guest view + exec env guest-ization, phase4
 * PWD guest-ization + session/tty + io_uring fd face, phase5
 * tcsetpgrp foreground switch + getrusage/times accounting +
 * io_uring read/write SQE, phase6 SIGTTIN/tcsetattr background
 * job control + priority/sched accounting + io_uring fixed-file
 * registry and linked SQE, phase7 prlimit/rlimit accounting +
 * guest uid ledger + sched_setscheduler realtime face +
 * io_uring fixed-index SQE + cgroup accounting, phase8 guest
 * gid ledger + supplementary groups/chown translation + hard-
 * limit raise never-clamped face + RLIMIT_RTPRIO accounting +
 * cgroup guest-view parse, phase9 setgroups guest face linked
 * to the gid ledger + cgroup v2 writable-subtree probe (probe
 * only, no child cgroup created) + RLIMIT_NPROC vs fork-ledger
 * reconciliation, phase10 setuid/setgid family guest face
 * linked to the uid/gid ledgers + cgroup v2 child true
 * create/read-limit/remove where writable, loud otherwise).
 *
 * 岡田 2027-01-01: "Ubuntu 24.04 LTS缺少真机内核通道，双通道
 * ukernel内核和真机内核" - the Ubuntu line must not have only the
 * ukernel (self-built user-space kernel) channel; it needs the
 * real-kernel channel beside it, dual channel coexisting, unified
 * probe then best channel (standing caliber, not serial try-one).
 *
 * This header is the real-kernel channel body:
 *   - guest fd / guest path -> host fd / host path translation;
 *   - host direct syscall bridge: the APP process issues real
 *     Linux syscalls to the real (Android) kernel - real files,
 *     real sockets, real dev/ino. File face first (openat/read/
 *     write/close/lseek/stat/...), socket face second;
 *   - guest paths map under the APP public-directory rootfs
 *     (host_root, e.g. /sdcard/ukernel/rootfs on device; the
 *     caller supplies it, this header never hard-codes a device
 *     path and never uses the APP private directory);
 *   - write/read/delete whole; permission failure is loud: host
 *     errno is propagated as -errno and counted, never silently
 *     fallen back to the ukernel channel or to a clamped view;
 *   - same guest view as the ukernel channel: dev/ino presented
 *     here are the host truth for the file under rootfs, and
 *     uk_rkc_reconcile() checks a ukernel-channel-presented
 *     (dev,ino) pair against that truth so the dual-channel bus
 *     can adjudicate divergence instead of guessing.
 *
 * Path resolution: openat2 with RESOLVE_IN_ROOT|RESOLVE_NO_MAGICLINKS
 * against the rootfs dirfd is preferred, so guest-absolute symlinks
 * (e.g. /usr/lib/...) resolve inside the guest root exactly as the
 * ukernel channel resolves them, and ".." cannot escape. When
 * openat2 is unavailable (old kernel / seccomp EPERM), the fallback
 * is plain openat plus /proc/self/fd beneath-root verification;
 * an escaping symlink then fails loud with -EACCES instead of
 * being silently followed to the host path (registered divergence
 * from the ukernel channel, for the differential line to judge).
 * Non-open path ops verify the parent realpath stays beneath the
 * root before issuing the *at syscall.
 *
 * This is legal host syscall use by the APP process. It is not
 * host root, not a privilege bypass: the guest sees exactly the
 * files the APP itself may access under its public rootfs, with
 * the host kernel enforcing permissions and SELinux as usual.
 * The ukernel-side SELinux policy face stays allow-only
 * (uk_rkc_selinux_check always grants, would_deny is a finding).
 *
 * Boundary: standalone header, not yet wired into the guest
 * syscall dispatch hot path (dual-channel bus wiring is its own
 * line); single-threaded caller-owned state; guest fds 0/1/2 are
 * reserved stdio and not in the table. Real device unverified:
 * host-side gate evidence only, no on-device claim.
 *
 * Includers should define _GNU_SOURCE before libc headers.
 */
#ifndef UK_REAL_KERNEL_CHANNEL_H
#define UK_REAL_KERNEL_CHANNEL_H
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <sys/un.h>
#include <sys/syscall.h>
#include <sys/resource.h> /* phase5 rusage face */
#include <sys/times.h>    /* phase5 times face */
#include <sched.h>        /* phase6 sched face */
#include <grp.h>          /* phase9 setgroups face */

#define UK_RKC_AT_FDCWD (-100)
#define UK_RKC_MAX_FD 1024 /* phase3: was 256 */
#define UK_RKC_GUEST_PATH_MAX 512
#define UK_RKC_HOST_PATH_MAX 1024

#define UK_RKC_FD_FREE 0
#define UK_RKC_FD_FILE 1
#define UK_RKC_FD_DIR 2
#define UK_RKC_FD_SOCKET 3
#define UK_RKC_FD_PIPE 4
#define UK_RKC_FD_EVENTFD 5
#define UK_RKC_FD_TIMERFD 6
#define UK_RKC_FD_EPOLL 7
#define UK_RKC_FD_SIGNALFD 8
#define UK_RKC_FD_INOTIFY 9
#define UK_RKC_FD_MEMFD 10
#define UK_RKC_FD_PTY_MASTER 11 /* phase4 */
#define UK_RKC_FD_PTY_SLAVE 12
#define UK_RKC_FD_IO_URING 13

/* unified-probe support bits for the dual-channel bus */
#define UK_RKC_CAP_FILE (1u << 0)
#define UK_RKC_CAP_SOCKET (1u << 1)
#define UK_RKC_CAP_OPENAT2_IN_ROOT (1u << 2)
#define UK_RKC_CAP_PROC_FD_VERIFY (1u << 3)
#define UK_RKC_CAP_UNIX_PATH_XLATE (1u << 4)
#define UK_RKC_CAP_PROCESS (1u << 5)
#define UK_RKC_CAP_MMAP (1u << 6)
#define UK_RKC_CAP_PIPE_EPOLL (1u << 7)
#define UK_RKC_CAP_INROOT_PARENT (1u << 8)
#define UK_RKC_CAP_FD_FACE3 (1u << 9)
#define UK_RKC_CAP_MREMAP_MINCORE (1u << 10)
#define UK_RKC_CAP_WAIT4_PGRP (1u << 11)
#define UK_RKC_CAP_EXEC_ENV (1u << 12)
#define UK_RKC_CAP_SESSION_TTY (1u << 13) /* phase4 */
#define UK_RKC_CAP_IO_URING (1u << 14)
#define UK_RKC_CAP_PWD_GUEST (1u << 15)
#define UK_RKC_CAP_FG_RUSAGE (1u << 16) /* phase5 */
#define UK_RKC_CAP_IOURING_RW (1u << 17)
#define UK_RKC_CAP_JOBCTL_PRIO (1u << 18) /* phase6 */
#define UK_RKC_CAP_IOURING_FIXED_LINK (1u << 19)
#define UK_RKC_CAP_RLIMIT_UID (1u << 20) /* phase7 */
#define UK_RKC_CAP_IOURING_FIXED_SQE (1u << 21)
#define UK_RKC_CAP_GID_CGROUP8 (1u << 22) /* phase8 */
#define UK_RKC_CAP_SETGROUPS_CG9 (1u << 23) /* phase9 */
#define UK_RKC_CAP_SETID_CG10 (1u << 24)    /* phase10 */
#define UK_RKC_MAX_MAP 128 /* phase3: was 64 */
#define UK_RKC_MAX_PROC 256 /* phase3: was 128 */

#ifndef SYS_openat2
#define SYS_openat2 437
#endif
#ifndef SYS_getdents64
#if defined(__aarch64__)
#define SYS_getdents64 61
#else
#define SYS_getdents64 217
#endif
#endif
#define UK_RKC_RESOLVE_NO_MAGICLINKS 0x02ull
#define UK_RKC_RESOLVE_IN_ROOT 0x10ull

struct uk_rkc_open_how {
  uint64_t flags;
  uint64_t mode;
  uint64_t resolve;
};

struct uk_rkc_fd {
  int host_fd;
  int kind;
  int cloexec; /* guest-view FD_CLOEXEC (phase2 exec face) */
  uint64_t dev;
  uint64_t ino;
  char guest_path[UK_RKC_GUEST_PATH_MAX];
};

struct uk_rkc_mapping {
  void *addr;
  size_t len;
  int prot;
  int flags;
  int gfd; /* backing guest fd, -1 anonymous */
};

struct uk_rkc_proc {
  int host_pid;
  int guest_pid;
  int alive;
  int host_pgid;  /* phase3 process-group guest view */
  int guest_pgid;
  int host_sid;   /* phase4 session guest view */
  int guest_sid;
};

struct uk_rkc_id { /* phase7 guest uid ledger row */
  int guest_uid;
  int host_uid;
  int alive;
};
struct uk_rkc_gid { /* phase8 guest gid ledger row */
  int guest_gid;
  int host_gid;
  int alive;
};
#define UK_RKC_MAX_ID 64

struct uk_rkc {
  char host_root[UK_RKC_HOST_PATH_MAX];
  char host_root_real[UK_RKC_HOST_PATH_MAX];
  int root_host_fd;
  char cwd[UK_RKC_GUEST_PATH_MAX]; /* guest absolute */
  struct uk_rkc_fd fds[UK_RKC_MAX_FD];
  int openat2_ok;
  int proc_fd_ok;
  uint64_t n_open, n_read, n_write, n_unlink, n_socket;
  uint64_t n_escape_blocked, n_perm_fail, n_selinux_would_deny;
  uint64_t n_openat2_fallback;
  /* phase2: process / mmap / pipe-epoll face */
  int self_guest_pid;
  int next_guest_pid;
  struct uk_rkc_proc procs[UK_RKC_MAX_PROC];
  struct uk_rkc_mapping maps[UK_RKC_MAX_MAP];
  uint64_t n_fork, n_exec, n_mmap, n_pipe, n_epoll;
  /* phase3 */
  int self_guest_pgid;
  uint64_t n_signalfd, n_inotify, n_memfd, n_mremap, n_wait4;
  /* phase4 */
  int self_guest_sid;
  int pty_ok;
  int iouring_ok;
  uint64_t n_setsid, n_pty, n_iouring;
  /* phase5 */
  uint64_t n_tcsetpgrp, n_rusage, n_iouring_rw;
  /* phase6 */
  uint64_t n_prio, n_sched, n_iouring_fixed, n_termios6;
  /* phase7 */
  int self_guest_uid;
  struct uk_rkc_id ids[UK_RKC_MAX_ID];
  uint64_t n_rlimit, n_uid, n_cgroup;
  /* phase8 */
  int self_guest_gid;
  struct uk_rkc_gid gids[UK_RKC_MAX_ID];
  uint64_t n_gid, n_hardlimit, n_cgroup_view;
  /* phase9 */
  uint64_t n_setgroups, n_cgroup_probe, n_nproc;
  /* phase10 */
  uint64_t n_setid, n_cgroup_child;
};

/* ---- internal helpers ---- */

static inline int uk_rkc_fail(struct uk_rkc *ch, int e) {
  if (e == EACCES || e == EPERM) ch->n_perm_fail++;
  return -e;
}

static inline int uk_rkc_escape(struct uk_rkc *ch) {
  ch->n_escape_blocked++;
  return uk_rkc_fail(ch, EACCES);
}

/* Normalize guest path (absolute, or relative to base guest-abs dir)
 * into out as guest-absolute. ".." above the guest root is an escape
 * attempt: loud -EACCES, never a silent clamp (phase1 caliber; the
 * differential line adjudicates against the ukernel channel). */
static inline int uk_rkc_normalize(struct uk_rkc *ch, const char *base,
                                   const char *path, char *out,
                                   size_t cap) {
  char stack[UK_RKC_GUEST_PATH_MAX];
  size_t len = 0;
  const char *srcs[2];
  int nsrc = 0;
  if (!path || !*path) return -ENOENT;
  if (path[0] != '/') {
    if (!base || base[0] != '/') return -EINVAL;
    srcs[nsrc++] = base;
  }
  srcs[nsrc++] = path;
  stack[0] = '\0';
  for (int s = 0; s < nsrc; s++) {
    const char *p = srcs[s];
    while (*p) {
      while (*p == '/') p++;
      if (!*p) break;
      const char *e = p;
      while (*e && *e != '/') e++;
      size_t clen = (size_t)(e - p);
      if (clen == 1 && p[0] == '.') {
        /* skip */
      } else if (clen == 2 && p[0] == '.' && p[1] == '.') {
        if (len == 0) return uk_rkc_escape(ch);
        while (len > 0 && stack[len - 1] != '/') len--;
        if (len > 0) len--; /* drop the '/' too */
        stack[len] = '\0';
      } else {
        if (len + 1 + clen >= sizeof stack) return -ENAMETOOLONG;
        stack[len++] = '/';
        memcpy(stack + len, p, clen);
        len += clen;
        stack[len] = '\0';
      }
      p = e;
    }
  }
  if (len == 0) {
    if (cap < 2) return -ENAMETOOLONG;
    out[0] = '/';
    out[1] = '\0';
    return 0;
  }
  if (len + 1 > cap) return -ENAMETOOLONG;
  memcpy(out, stack, len + 1);
  return 0;
}

/* guest-abs normalized -> host path under rootfs */
static inline int uk_rkc_host_path(struct uk_rkc *ch, const char *norm,
                                   char *out, size_t cap) {
  size_t rl = strlen(ch->host_root_real);
  size_t nl = strlen(norm);
  if (nl == 1) { /* guest "/" is the rootfs itself */
    if (rl + 1 > cap) return -ENAMETOOLONG;
    memcpy(out, ch->host_root_real, rl + 1);
    return 0;
  }
  if (rl + nl + 1 > cap) return -ENAMETOOLONG;
  memcpy(out, ch->host_root_real, rl);
  memcpy(out + rl, norm, nl + 1);
  return 0;
}

/* public: translate any guest path (relative to cwd) to host path */
static inline int uk_rkc_translate(struct uk_rkc *ch, const char *guest_path,
                                   char *host_out, size_t cap) {
  char norm[UK_RKC_GUEST_PATH_MAX];
  int rc = uk_rkc_normalize(ch, ch->cwd, guest_path, norm, sizeof norm);
  if (rc) return rc;
  return uk_rkc_host_path(ch, norm, host_out, cap);
}

static inline int uk_rkc_beneath_root(struct uk_rkc *ch, const char *real) {
  size_t rl = strlen(ch->host_root_real);
  if (!strcmp(real, ch->host_root_real)) return 1;
  return !strncmp(real, ch->host_root_real, rl) && real[rl] == '/';
}

/* Verify the parent directory of a normalized guest path resolves
 * (host realpath) beneath the rootfs. Catches intermediate symlink
 * escape for non-open path ops. */
static inline int uk_rkc_verify_parent(struct uk_rkc *ch, const char *norm) {
  const char *slash = strrchr(norm, '/');
  if (!slash || slash == norm) return 0; /* parent is guest root */
  char parent[UK_RKC_GUEST_PATH_MAX];
  size_t pl = (size_t)(slash - norm);
  if (pl + 1 > sizeof parent) return -ENAMETOOLONG;
  memcpy(parent, norm, pl);
  parent[pl] = '\0';
  char hostp[UK_RKC_HOST_PATH_MAX];
  int rc = uk_rkc_host_path(ch, parent, hostp, sizeof hostp);
  if (rc) return rc;
  char real[UK_RKC_HOST_PATH_MAX];
  if (!realpath(hostp, real)) return uk_rkc_fail(ch, errno);
  if (!uk_rkc_beneath_root(ch, real)) return uk_rkc_escape(ch);
  return 0;
}

/* Verify an opened host fd really lives beneath the rootfs
 * (fallback path when openat2 RESOLVE_IN_ROOT is unavailable). */
static inline int uk_rkc_verify_fd(struct uk_rkc *ch, int host_fd) {
  char linkpath[64], real[UK_RKC_HOST_PATH_MAX];
  snprintf(linkpath, sizeof linkpath, "/proc/self/fd/%d", host_fd);
  ssize_t n = readlink(linkpath, real, sizeof real - 1);
  if (n < 0) return 0; /* cannot verify here; openat2 cap governs */
  real[n] = '\0';
  static const char deleted[] = " (deleted)";
  size_t rl = strlen(real), dl = sizeof deleted - 1;
  if (rl > dl && !strcmp(real + rl - dl, deleted)) real[rl - dl] = '\0';
  if (real[0] != '/') return 0; /* socket/pipe anon inode */
  if (!uk_rkc_beneath_root(ch, real)) return uk_rkc_escape(ch);
  return 0;
}

/* Open a normalized guest path on the host. Returns host fd or
 * -errno. This is the one place file opens reach the real kernel. */
static inline int uk_rkc_host_open_norm(struct uk_rkc *ch, const char *norm,
                                        int flags, mode_t mode) {
  const char *rel = norm[1] ? norm + 1 : ".";
  if (ch->openat2_ok) {
    struct uk_rkc_open_how how;
    memset(&how, 0, sizeof how);
    how.flags = (uint64_t)(flags | O_CLOEXEC);
    how.mode = (uint64_t)mode;
    how.resolve = UK_RKC_RESOLVE_IN_ROOT | UK_RKC_RESOLVE_NO_MAGICLINKS;
    long fd = syscall(SYS_openat2, ch->root_host_fd, rel, &how,
                      sizeof how);
    if (fd >= 0) return (int)fd;
    int e = errno;
    if (e != ENOSYS && e != EPERM && e != EINVAL)
      return uk_rkc_fail(ch, e);
    /* kernel/seccomp withdrew openat2: loud-counted fallback */
    ch->openat2_ok = 0;
    ch->n_openat2_fallback++;
  }
  int fd = openat(ch->root_host_fd, rel, flags | O_CLOEXEC, mode);
  if (fd < 0) return uk_rkc_fail(ch, errno);
  int rc = uk_rkc_verify_fd(ch, fd);
  if (rc) {
    close(fd);
    return rc;
  }
  return fd;
}

/* Phase2: open the parent directory of a normalized guest path
 * through the same IN_ROOT resolution as open, returning its host
 * fd and the leaf name. Non-open ops then issue *at syscalls
 * relative to that fd, so a guest-absolute symlink directory
 * component resolves inside the guest root exactly as open does
 * (phase1 verify_parent realpath diverged loud there). Fallback
 * without openat2: host_open_norm verifies the parent fd beneath
 * the root, escape stays loud -EACCES, never silent host follow. */
static inline int uk_rkc_parent_fd(struct uk_rkc *ch, const char *norm,
                                   char *leaf, size_t leaf_cap) {
  const char *slash = strrchr(norm, '/');
  if (!slash) return -EINVAL;
  const char *name = slash + 1;
  if (!*name) name = ".";
  if (strlen(name) + 1 > leaf_cap) return -ENAMETOOLONG;
  strcpy(leaf, name);
  char parent[UK_RKC_GUEST_PATH_MAX];
  if (slash == norm) {
    strcpy(parent, "/");
  } else {
    size_t pl = (size_t)(slash - norm);
    if (pl + 1 > sizeof parent) return -ENAMETOOLONG;
    memcpy(parent, norm, pl);
    parent[pl] = '\0';
  }
  return uk_rkc_host_open_norm(ch, parent,
                               O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
}

static inline int uk_rkc_alloc_fd(struct uk_rkc *ch, int host_fd, int kind,
                                  const char *guest_path) {
  for (int i = 3; i < UK_RKC_MAX_FD; i++) {
    if (ch->fds[i].kind == UK_RKC_FD_FREE) {
      struct stat st;
      ch->fds[i].host_fd = host_fd;
      ch->fds[i].kind = kind;
      ch->fds[i].cloexec = 0;
      ch->fds[i].dev = 0;
      ch->fds[i].ino = 0;
      if (fstat(host_fd, &st) == 0) {
        ch->fds[i].dev = (uint64_t)st.st_dev;
        ch->fds[i].ino = (uint64_t)st.st_ino;
        if (kind == UK_RKC_FD_FILE && S_ISDIR(st.st_mode))
          ch->fds[i].kind = UK_RKC_FD_DIR;
      }
      snprintf(ch->fds[i].guest_path, UK_RKC_GUEST_PATH_MAX, "%s",
               guest_path ? guest_path : "");
      return i;
    }
  }
  close(host_fd);
  return -EMFILE;
}

static inline struct uk_rkc_fd *uk_rkc_lookup(struct uk_rkc *ch, int gfd) {
  if (gfd < 3 || gfd >= UK_RKC_MAX_FD) return NULL;
  if (ch->fds[gfd].kind == UK_RKC_FD_FREE) return NULL;
  return &ch->fds[gfd];
}

/* Resolve (dirfd, path) to a normalized guest-absolute path. */
static inline int uk_rkc_resolve_at(struct uk_rkc *ch, int guest_dirfd,
                                    const char *path, char *norm,
                                    size_t cap) {
  if (!path || !*path) return -ENOENT;
  if (path[0] == '/')
    return uk_rkc_normalize(ch, "/", path, norm, cap);
  const char *base = ch->cwd;
  if (guest_dirfd != UK_RKC_AT_FDCWD) {
    struct uk_rkc_fd *d = uk_rkc_lookup(ch, guest_dirfd);
    if (!d) return -EBADF;
    if (d->kind != UK_RKC_FD_DIR) return -ENOTDIR;
    base = d->guest_path;
  }
  return uk_rkc_normalize(ch, base, path, norm, cap);
}

/* ---- lifecycle / probe ---- */

static inline int uk_rkc_init(struct uk_rkc *ch, const char *host_root) {
  if (!ch || !host_root || !*host_root) return -EINVAL;
  memset(ch, 0, sizeof *ch);
  ch->root_host_fd = -1;
  if (strlen(host_root) + 1 > sizeof ch->host_root) return -ENAMETOOLONG;
  strcpy(ch->host_root, host_root);
  /* APP public-dir rootfs: create if missing (parents must exist,
   * failure is loud - the caller owns provisioning the public dir) */
  if (mkdir(host_root, 0755) != 0 && errno != EEXIST)
    return uk_rkc_fail(ch, errno);
  if (!realpath(host_root, ch->host_root_real))
    return uk_rkc_fail(ch, errno);
  int fd = open(ch->host_root_real, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd < 0) return uk_rkc_fail(ch, errno);
  ch->root_host_fd = fd;
  strcpy(ch->cwd, "/");
  ch->self_guest_pid = 1; /* guest init view */
  ch->self_guest_pgid = 1;
  ch->self_guest_sid = 1;
  ch->next_guest_pid = 2;
  ch->self_guest_uid = 0; /* phase7: guest root view, host euid */
  ch->ids[0].guest_uid = 0;
  ch->ids[0].host_uid = (int)geteuid();
  ch->ids[0].alive = 1;
  ch->self_guest_gid = 0; /* phase8: guest root group, host egid */
  ch->gids[0].guest_gid = 0;
  ch->gids[0].host_gid = (int)getegid();
  ch->gids[0].alive = 1;
  /* probe openat2 RESOLVE_IN_ROOT once (unified probe input) */
  struct uk_rkc_open_how how;
  memset(&how, 0, sizeof how);
  how.flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
  how.resolve = UK_RKC_RESOLVE_IN_ROOT | UK_RKC_RESOLVE_NO_MAGICLINKS;
  long pfd = syscall(SYS_openat2, fd, ".", &how, sizeof how);
  if (pfd >= 0) {
    close((int)pfd);
    ch->openat2_ok = 1;
  }
  char linkpath[64], real[UK_RKC_HOST_PATH_MAX];
  snprintf(linkpath, sizeof linkpath, "/proc/self/fd/%d", fd);
  ch->proc_fd_ok = readlink(linkpath, real, sizeof real - 1) > 0;
  /* phase4 unified-probe inputs: trial pty + io_uring, closed
   * immediately; failure just clears the cap bit, never faked. */
  {
    int m = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (m >= 0) { ch->pty_ok = 1; close(m); }
#ifndef SYS_io_uring_setup
#define SYS_io_uring_setup 425
#endif
    struct { uint32_t sq_entries, cq_entries, flags, sq_thread_cpu,
             sq_thread_idle, features, wq_fd, resv[3];
             struct { uint32_t head,tail,ring_mask,ring_entries,flags,
                      dropped,array,resv1; uint64_t resv2; } sq_off;
             struct { uint32_t head,tail,ring_mask,ring_entries,overflow,
                      cqes,flags,resv1; uint64_t resv2; } cq_off;
           } prm;
    memset(&prm, 0, sizeof prm);
    long ufd = syscall(SYS_io_uring_setup, 2, &prm);
    if (ufd >= 0) { ch->iouring_ok = 1; close((int)ufd); }
  }
  return 0;
}

static inline void uk_rkc_close_all(struct uk_rkc *ch) {
  for (int i = 3; i < UK_RKC_MAX_FD; i++) {
    if (ch->fds[i].kind != UK_RKC_FD_FREE) {
      close(ch->fds[i].host_fd);
      ch->fds[i].kind = UK_RKC_FD_FREE;
      ch->fds[i].host_fd = -1;
    }
  }
  if (ch->root_host_fd >= 0) close(ch->root_host_fd);
  ch->root_host_fd = -1;
}

static inline unsigned uk_rkc_probe(struct uk_rkc *ch) {
  unsigned caps = UK_RKC_CAP_FILE | UK_RKC_CAP_SOCKET |
                  UK_RKC_CAP_UNIX_PATH_XLATE | UK_RKC_CAP_PROCESS |
                  UK_RKC_CAP_MMAP | UK_RKC_CAP_PIPE_EPOLL |
                  UK_RKC_CAP_FD_FACE3 | UK_RKC_CAP_MREMAP_MINCORE |
                  UK_RKC_CAP_WAIT4_PGRP | UK_RKC_CAP_EXEC_ENV |
                  UK_RKC_CAP_PWD_GUEST | UK_RKC_CAP_FG_RUSAGE |
                  UK_RKC_CAP_JOBCTL_PRIO | UK_RKC_CAP_RLIMIT_UID |
                  UK_RKC_CAP_GID_CGROUP8 |
                  UK_RKC_CAP_SETGROUPS_CG9 |
                  UK_RKC_CAP_SETID_CG10;
  if (ch->pty_ok) caps |= UK_RKC_CAP_SESSION_TTY;
  if (ch->iouring_ok)
    caps |= UK_RKC_CAP_IO_URING | UK_RKC_CAP_IOURING_RW |
            UK_RKC_CAP_IOURING_FIXED_LINK |
            UK_RKC_CAP_IOURING_FIXED_SQE;
  if (ch->openat2_ok)
    caps |= UK_RKC_CAP_OPENAT2_IN_ROOT | UK_RKC_CAP_INROOT_PARENT;
  if (ch->proc_fd_ok) caps |= UK_RKC_CAP_PROC_FD_VERIFY;
  return caps;
}

/* SELinux policy face: allow-only, would_deny is a finding. The
 * host kernel still enforces its own SELinux on the real syscall;
 * a host denial comes back loud as -EACCES/-EPERM above. */
static inline int uk_rkc_selinux_check(struct uk_rkc *ch, int would_deny) {
  if (would_deny) ch->n_selinux_would_deny++;
  return 1;
}

/* ---- file face ---- */

static inline int uk_rkc_openat(struct uk_rkc *ch, int guest_dirfd,
                                const char *path, int flags, mode_t mode) {
  char norm[UK_RKC_GUEST_PATH_MAX];
  int rc = uk_rkc_resolve_at(ch, guest_dirfd, path, norm, sizeof norm);
  if (rc) return rc;
  int host_fd = uk_rkc_host_open_norm(ch, norm, flags, mode);
  if (host_fd < 0) return host_fd;
  int gfd = uk_rkc_alloc_fd(ch, host_fd, UK_RKC_FD_FILE, norm);
  if (gfd >= 0) {
    ch->fds[gfd].cloexec = !!(flags & O_CLOEXEC);
    ch->n_open++;
  }
  return gfd;
}

static inline int uk_rkc_close(struct uk_rkc *ch, int gfd) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  int host_fd = f->host_fd;
  f->kind = UK_RKC_FD_FREE;
  f->host_fd = -1;
  if (close(host_fd) != 0) return uk_rkc_fail(ch, errno);
  return 0;
}

static inline ssize_t uk_rkc_read(struct uk_rkc *ch, int gfd, void *buf,
                                  size_t n) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  ssize_t r = read(f->host_fd, buf, n);
  if (r < 0) return uk_rkc_fail(ch, errno);
  ch->n_read++;
  return r;
}

static inline ssize_t uk_rkc_write(struct uk_rkc *ch, int gfd,
                                   const void *buf, size_t n) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  ssize_t r = write(f->host_fd, buf, n);
  if (r < 0) return uk_rkc_fail(ch, errno);
  ch->n_write++;
  return r;
}

static inline ssize_t uk_rkc_pread(struct uk_rkc *ch, int gfd, void *buf,
                                   size_t n, off_t off) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  ssize_t r = pread(f->host_fd, buf, n, off);
  if (r < 0) return uk_rkc_fail(ch, errno);
  ch->n_read++;
  return r;
}

static inline ssize_t uk_rkc_pwrite(struct uk_rkc *ch, int gfd,
                                    const void *buf, size_t n, off_t off) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  ssize_t r = pwrite(f->host_fd, buf, n, off);
  if (r < 0) return uk_rkc_fail(ch, errno);
  ch->n_write++;
  return r;
}

static inline off_t uk_rkc_lseek(struct uk_rkc *ch, int gfd, off_t off,
                                 int whence) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  off_t r = lseek(f->host_fd, off, whence);
  if (r < 0) return uk_rkc_fail(ch, errno);
  return r;
}

static inline int uk_rkc_dup(struct uk_rkc *ch, int gfd) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  int host_fd = dup(f->host_fd);
  if (host_fd < 0) return uk_rkc_fail(ch, errno);
  return uk_rkc_alloc_fd(ch, host_fd, f->kind, f->guest_path);
}

static inline int uk_rkc_dup2(struct uk_rkc *ch, int gfd, int target) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  if (target < 3 || target >= UK_RKC_MAX_FD) return -EBADF;
  if (gfd == target) return target;
  int host_fd = dup(f->host_fd);
  if (host_fd < 0) return uk_rkc_fail(ch, errno);
  if (ch->fds[target].kind != UK_RKC_FD_FREE)
    close(ch->fds[target].host_fd);
  ch->fds[target] = *f;
  ch->fds[target].host_fd = host_fd;
  ch->fds[target].cloexec = 0;
  return target;
}

static inline int uk_rkc_fstat(struct uk_rkc *ch, int gfd, struct stat *st) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  if (fstat(f->host_fd, st) != 0) return uk_rkc_fail(ch, errno);
  f->dev = (uint64_t)st->st_dev;
  f->ino = (uint64_t)st->st_ino;
  return 0;
}

static inline int uk_rkc_stat(struct uk_rkc *ch, const char *path,
                              struct stat *st) {
  char norm[UK_RKC_GUEST_PATH_MAX];
  int rc = uk_rkc_resolve_at(ch, UK_RKC_AT_FDCWD, path, norm, sizeof norm);
  if (rc) return rc;
  int host_fd = uk_rkc_host_open_norm(ch, norm, O_PATH | O_CLOEXEC, 0);
  if (host_fd < 0) return host_fd;
  rc = fstat(host_fd, st) == 0 ? 0 : uk_rkc_fail(ch, errno);
  close(host_fd);
  return rc;
}

static inline int uk_rkc_lstat(struct uk_rkc *ch, const char *path,
                               struct stat *st) {
  char norm[UK_RKC_GUEST_PATH_MAX];
  int rc = uk_rkc_resolve_at(ch, UK_RKC_AT_FDCWD, path, norm, sizeof norm);
  if (rc) return rc;
  char leaf[UK_RKC_GUEST_PATH_MAX];
  int pfd = uk_rkc_parent_fd(ch, norm, leaf, sizeof leaf);
  if (pfd < 0) return pfd;
  rc = fstatat(pfd, leaf, st, AT_SYMLINK_NOFOLLOW) == 0
           ? 0
           : uk_rkc_fail(ch, errno);
  close(pfd);
  return rc;
}

/* Dual-channel reconciliation: does a (dev,ino) pair presented by
 * the ukernel channel for this guest path match the host truth? */
static inline int uk_rkc_reconcile(struct uk_rkc *ch, const char *path,
                                   uint64_t view_dev, uint64_t view_ino,
                                   int *match) {
  struct stat st;
  int rc = uk_rkc_stat(ch, path, &st);
  if (rc) return rc;
  *match = ((uint64_t)st.st_dev == view_dev &&
            (uint64_t)st.st_ino == view_ino)
               ? 1
               : 0;
  return 0;
}

static inline int uk_rkc_access(struct uk_rkc *ch, const char *path,
                                int mode) {
  char norm[UK_RKC_GUEST_PATH_MAX];
  int rc = uk_rkc_resolve_at(ch, UK_RKC_AT_FDCWD, path, norm, sizeof norm);
  if (rc) return rc;
  int host_fd = uk_rkc_host_open_norm(ch, norm, O_PATH | O_CLOEXEC, 0);
  if (host_fd < 0) return host_fd;
  char procpath[64];
  snprintf(procpath, sizeof procpath, "/proc/self/fd/%d", host_fd);
  rc = faccessat(AT_FDCWD, procpath, mode, 0) == 0
           ? 0
           : uk_rkc_fail(ch, errno);
  close(host_fd);
  return rc;
}

static inline int uk_rkc_chmod(struct uk_rkc *ch, const char *path,
                               mode_t mode) {
  char norm[UK_RKC_GUEST_PATH_MAX];
  int rc = uk_rkc_resolve_at(ch, UK_RKC_AT_FDCWD, path, norm, sizeof norm);
  if (rc) return rc;
  int host_fd = uk_rkc_host_open_norm(
      ch, norm, O_RDONLY | O_NONBLOCK | O_CLOEXEC, 0);
  if (host_fd < 0) return host_fd;
  rc = fchmod(host_fd, mode) == 0 ? 0 : uk_rkc_fail(ch, errno);
  close(host_fd);
  return rc;
}

static inline int uk_rkc_fchmod(struct uk_rkc *ch, int gfd, mode_t mode) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  if (fchmod(f->host_fd, mode) != 0) return uk_rkc_fail(ch, errno);
  return 0;
}

static inline int uk_rkc_truncate(struct uk_rkc *ch, const char *path,
                                  off_t len) {
  char norm[UK_RKC_GUEST_PATH_MAX];
  int rc = uk_rkc_resolve_at(ch, UK_RKC_AT_FDCWD, path, norm, sizeof norm);
  if (rc) return rc;
  int host_fd = uk_rkc_host_open_norm(
      ch, norm, O_WRONLY | O_NONBLOCK | O_CLOEXEC, 0);
  if (host_fd < 0) return host_fd;
  rc = ftruncate(host_fd, len) == 0 ? 0 : uk_rkc_fail(ch, errno);
  close(host_fd);
  return rc;
}

static inline int uk_rkc_ftruncate(struct uk_rkc *ch, int gfd, off_t len) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  if (ftruncate(f->host_fd, len) != 0) return uk_rkc_fail(ch, errno);
  return 0;
}

static inline int uk_rkc_mkdir(struct uk_rkc *ch, const char *path,
                               mode_t mode) {
  char norm[UK_RKC_GUEST_PATH_MAX];
  int rc = uk_rkc_resolve_at(ch, UK_RKC_AT_FDCWD, path, norm, sizeof norm);
  if (rc) return rc;
  if (!strcmp(norm, "/")) return -EEXIST;
  char leaf[UK_RKC_GUEST_PATH_MAX];
  int pfd = uk_rkc_parent_fd(ch, norm, leaf, sizeof leaf);
  if (pfd < 0) return pfd;
  rc = mkdirat(pfd, leaf, mode) == 0 ? 0 : uk_rkc_fail(ch, errno);
  close(pfd);
  return rc;
}

static inline int uk_rkc_unlink(struct uk_rkc *ch, const char *path) {
  char norm[UK_RKC_GUEST_PATH_MAX];
  int rc = uk_rkc_resolve_at(ch, UK_RKC_AT_FDCWD, path, norm, sizeof norm);
  if (rc) return rc;
  if (!strcmp(norm, "/")) return -EISDIR;
  char leaf[UK_RKC_GUEST_PATH_MAX];
  int pfd = uk_rkc_parent_fd(ch, norm, leaf, sizeof leaf);
  if (pfd < 0) return pfd;
  rc = unlinkat(pfd, leaf, 0) == 0 ? 0 : uk_rkc_fail(ch, errno);
  close(pfd);
  if (rc) return rc;
  ch->n_unlink++;
  return 0;
}

static inline int uk_rkc_rmdir(struct uk_rkc *ch, const char *path) {
  char norm[UK_RKC_GUEST_PATH_MAX];
  int rc = uk_rkc_resolve_at(ch, UK_RKC_AT_FDCWD, path, norm, sizeof norm);
  if (rc) return rc;
  if (!strcmp(norm, "/")) return -EBUSY;
  char leaf[UK_RKC_GUEST_PATH_MAX];
  int pfd = uk_rkc_parent_fd(ch, norm, leaf, sizeof leaf);
  if (pfd < 0) return pfd;
  rc = unlinkat(pfd, leaf, AT_REMOVEDIR) == 0
           ? 0
           : uk_rkc_fail(ch, errno);
  close(pfd);
  if (rc) return rc;
  ch->n_unlink++;
  return 0;
}

static inline int uk_rkc_rename(struct uk_rkc *ch, const char *old_path,
                                const char *new_path) {
  char onorm[UK_RKC_GUEST_PATH_MAX], nnorm[UK_RKC_GUEST_PATH_MAX];
  int rc = uk_rkc_resolve_at(ch, UK_RKC_AT_FDCWD, old_path, onorm,
                             sizeof onorm);
  if (rc) return rc;
  rc = uk_rkc_resolve_at(ch, UK_RKC_AT_FDCWD, new_path, nnorm,
                         sizeof nnorm);
  if (rc) return rc;
  if (!strcmp(onorm, "/") || !strcmp(nnorm, "/")) return -EBUSY;
  char oleaf[UK_RKC_GUEST_PATH_MAX], nleaf[UK_RKC_GUEST_PATH_MAX];
  int opfd = uk_rkc_parent_fd(ch, onorm, oleaf, sizeof oleaf);
  if (opfd < 0) return opfd;
  int npfd = uk_rkc_parent_fd(ch, nnorm, nleaf, sizeof nleaf);
  if (npfd < 0) {
    close(opfd);
    return npfd;
  }
  rc = renameat(opfd, oleaf, npfd, nleaf) == 0
           ? 0
           : uk_rkc_fail(ch, errno);
  close(opfd);
  close(npfd);
  return rc;
}

static inline int uk_rkc_link(struct uk_rkc *ch, const char *old_path,
                              const char *new_path) {
  char onorm[UK_RKC_GUEST_PATH_MAX], nnorm[UK_RKC_GUEST_PATH_MAX];
  int rc = uk_rkc_resolve_at(ch, UK_RKC_AT_FDCWD, old_path, onorm,
                             sizeof onorm);
  if (rc) return rc;
  rc = uk_rkc_resolve_at(ch, UK_RKC_AT_FDCWD, new_path, nnorm,
                         sizeof nnorm);
  if (rc) return rc;
  char oleaf[UK_RKC_GUEST_PATH_MAX], nleaf[UK_RKC_GUEST_PATH_MAX];
  int opfd = uk_rkc_parent_fd(ch, onorm, oleaf, sizeof oleaf);
  if (opfd < 0) return opfd;
  int npfd = uk_rkc_parent_fd(ch, nnorm, nleaf, sizeof nleaf);
  if (npfd < 0) {
    close(opfd);
    return npfd;
  }
  rc = linkat(opfd, oleaf, npfd, nleaf, 0) == 0
           ? 0
           : uk_rkc_fail(ch, errno);
  close(opfd);
  close(npfd);
  return rc;
}

static inline int uk_rkc_symlink(struct uk_rkc *ch, const char *target,
                                 const char *link_path) {
  char norm[UK_RKC_GUEST_PATH_MAX];
  int rc = uk_rkc_resolve_at(ch, UK_RKC_AT_FDCWD, link_path, norm,
                             sizeof norm);
  if (rc) return rc;
  if (!strcmp(norm, "/")) return -EEXIST;
  char leaf[UK_RKC_GUEST_PATH_MAX];
  int pfd = uk_rkc_parent_fd(ch, norm, leaf, sizeof leaf);
  if (pfd < 0) return pfd;
  /* target stored verbatim in guest form; resolution stays inside
   * the guest root via RESOLVE_IN_ROOT on open */
  rc = symlinkat(target, pfd, leaf) == 0 ? 0 : uk_rkc_fail(ch, errno);
  close(pfd);
  return rc;
}

static inline ssize_t uk_rkc_readlink(struct uk_rkc *ch, const char *path,
                                      char *buf, size_t cap) {
  char norm[UK_RKC_GUEST_PATH_MAX];
  int rc = uk_rkc_resolve_at(ch, UK_RKC_AT_FDCWD, path, norm, sizeof norm);
  if (rc) return rc;
  char leaf[UK_RKC_GUEST_PATH_MAX];
  int pfd = uk_rkc_parent_fd(ch, norm, leaf, sizeof leaf);
  if (pfd < 0) return pfd;
  ssize_t n = readlinkat(pfd, leaf, buf, cap);
  int e = errno;
  close(pfd);
  if (n < 0) return uk_rkc_fail(ch, e);
  return n;
}

static inline int uk_rkc_chdir(struct uk_rkc *ch, const char *path) {
  char norm[UK_RKC_GUEST_PATH_MAX];
  int rc = uk_rkc_resolve_at(ch, UK_RKC_AT_FDCWD, path, norm, sizeof norm);
  if (rc) return rc;
  struct stat st;
  rc = uk_rkc_stat(ch, norm, &st);
  if (rc) return rc;
  if (!S_ISDIR(st.st_mode)) return -ENOTDIR;
  strcpy(ch->cwd, norm);
  return 0;
}

static inline int uk_rkc_getcwd(struct uk_rkc *ch, char *buf, size_t cap) {
  size_t len = strlen(ch->cwd);
  if (len + 1 > cap) return -ERANGE;
  memcpy(buf, ch->cwd, len + 1);
  return 0;
}

static inline ssize_t uk_rkc_getdents64(struct uk_rkc *ch, int gfd,
                                        void *buf, size_t cap) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  long r = syscall(SYS_getdents64, f->host_fd, buf, cap);
  if (r < 0) return uk_rkc_fail(ch, errno);
  return (ssize_t)r;
}

static inline int uk_rkc_fsync(struct uk_rkc *ch, int gfd) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  if (fsync(f->host_fd) != 0) return uk_rkc_fail(ch, errno);
  return 0;
}

static inline int uk_rkc_fdatasync(struct uk_rkc *ch, int gfd) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  if (fdatasync(f->host_fd) != 0) return uk_rkc_fail(ch, errno);
  return 0;
}

static inline int uk_rkc_fcntl(struct uk_rkc *ch, int gfd, int cmd,
                               long arg) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  int r = fcntl(f->host_fd, cmd, arg);
  if (r < 0) return uk_rkc_fail(ch, errno);
  return r;
}

/* ---- socket face ---- */

/* Translate an AF_UNIX sockaddr guest path to its host path.
 * Abstract sockets (sun_path[0]=='\0') pass through unchanged:
 * the host abstract namespace is the real one (registered: guest
 * abstract names share the host namespace). Returns 0 when the
 * address needs no translation, 1 when out was filled, -errno. */
static inline int uk_rkc_unix_xlate(struct uk_rkc *ch,
                                    const struct sockaddr *addr,
                                    socklen_t len, struct sockaddr_un *out,
                                    socklen_t *out_len) {
  if (!addr || len < (socklen_t)sizeof(sa_family_t)) return 0;
  if (addr->sa_family != AF_UNIX) return 0;
  const struct sockaddr_un *un = (const struct sockaddr_un *)addr;
  size_t max_path = sizeof un->sun_path;
  size_t avail = len > (socklen_t)offsetof(struct sockaddr_un, sun_path)
                     ? (size_t)len - offsetof(struct sockaddr_un, sun_path)
                     : 0;
  if (avail == 0 || un->sun_path[0] == '\0') return 0; /* abstract */
  char guest[UK_RKC_GUEST_PATH_MAX];
  size_t gl = 0;
  while (gl < avail && gl < max_path && un->sun_path[gl]) gl++;
  if (gl >= sizeof guest) return -ENAMETOOLONG;
  memcpy(guest, un->sun_path, gl);
  guest[gl] = '\0';
  char hostp[UK_RKC_HOST_PATH_MAX];
  int rc = uk_rkc_translate(ch, guest, hostp, sizeof hostp);
  if (rc) return rc;
  size_t hl = strlen(hostp);
  if (hl >= max_path) return -ENAMETOOLONG; /* loud, never truncate */
  memset(out, 0, sizeof *out);
  out->sun_family = AF_UNIX;
  memcpy(out->sun_path, hostp, hl + 1);
  *out_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + hl + 1);
  return 1;
}

/* Back-translate a host AF_UNIX path to guest form in place. */
static inline void uk_rkc_unix_unxlate(struct uk_rkc *ch,
                                       struct sockaddr *addr,
                                       socklen_t *len) {
  if (!addr || !len || *len < (socklen_t)sizeof(sa_family_t)) return;
  if (addr->sa_family != AF_UNIX) return;
  struct sockaddr_un *un = (struct sockaddr_un *)addr;
  if (un->sun_path[0] == '\0') return; /* abstract: unchanged */
  size_t rl = strlen(ch->host_root_real);
  if (!strncmp(un->sun_path, ch->host_root_real, rl) &&
      (un->sun_path[rl] == '/' || un->sun_path[rl] == '\0')) {
    const char *guest = un->sun_path[rl] ? un->sun_path + rl : "/";
    size_t gl = strlen(guest);
    memmove(un->sun_path, guest, gl + 1);
    *len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + gl + 1);
  }
  /* outside rootfs: host path left as-is (documented phase1) */
}

static inline int uk_rkc_socket(struct uk_rkc *ch, int domain, int type,
                                int protocol) {
  int host_fd = socket(domain, type | SOCK_CLOEXEC, protocol);
  if (host_fd < 0) return uk_rkc_fail(ch, errno);
  int gfd = uk_rkc_alloc_fd(ch, host_fd, UK_RKC_FD_SOCKET, "");
  if (gfd >= 0) {
    ch->fds[gfd].cloexec = !!(type & SOCK_CLOEXEC);
    ch->n_socket++;
  }
  return gfd;
}

static inline int uk_rkc_bind(struct uk_rkc *ch, int gfd,
                              const struct sockaddr *addr, socklen_t len) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  struct sockaddr_un xlated;
  socklen_t xlen = 0;
  int x = uk_rkc_unix_xlate(ch, addr, len, &xlated, &xlen);
  if (x < 0) return x;
  if (x == 1) {
    char norm[UK_RKC_GUEST_PATH_MAX];
    const struct sockaddr_un *un = (const struct sockaddr_un *)addr;
    int rc = uk_rkc_resolve_at(ch, UK_RKC_AT_FDCWD, un->sun_path, norm,
                               sizeof norm);
    if (rc) return rc;
    char leaf[UK_RKC_GUEST_PATH_MAX];
    int pfd = uk_rkc_parent_fd(ch, norm, leaf, sizeof leaf);
    if (pfd < 0) return pfd;
    close(pfd); /* parent resolves inside guest root (IN_ROOT) */
    addr = (const struct sockaddr *)&xlated;
    len = xlen;
  }
  if (bind(f->host_fd, addr, len) != 0) return uk_rkc_fail(ch, errno);
  return 0;
}

static inline int uk_rkc_connect(struct uk_rkc *ch, int gfd,
                                 const struct sockaddr *addr,
                                 socklen_t len) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  struct sockaddr_un xlated;
  socklen_t xlen = 0;
  int x = uk_rkc_unix_xlate(ch, addr, len, &xlated, &xlen);
  if (x < 0) return x;
  if (x == 1) {
    addr = (const struct sockaddr *)&xlated;
    len = xlen;
  }
  if (connect(f->host_fd, addr, len) != 0) return uk_rkc_fail(ch, errno);
  return 0;
}

static inline int uk_rkc_listen(struct uk_rkc *ch, int gfd, int backlog) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  if (listen(f->host_fd, backlog) != 0) return uk_rkc_fail(ch, errno);
  return 0;
}

static inline int uk_rkc_accept(struct uk_rkc *ch, int gfd,
                                struct sockaddr *addr, socklen_t *len) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  int host_fd = accept4(f->host_fd, addr, len, SOCK_CLOEXEC);
  if (host_fd < 0) return uk_rkc_fail(ch, errno);
  if (addr && len) uk_rkc_unix_unxlate(ch, addr, len);
  int ngfd = uk_rkc_alloc_fd(ch, host_fd, UK_RKC_FD_SOCKET, "");
  if (ngfd >= 0) ch->n_socket++;
  return ngfd;
}

static inline ssize_t uk_rkc_send(struct uk_rkc *ch, int gfd,
                                  const void *buf, size_t n, int flags) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  ssize_t r = send(f->host_fd, buf, n, flags);
  if (r < 0) return uk_rkc_fail(ch, errno);
  ch->n_write++;
  return r;
}

static inline ssize_t uk_rkc_recv(struct uk_rkc *ch, int gfd, void *buf,
                                  size_t n, int flags) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  ssize_t r = recv(f->host_fd, buf, n, flags);
  if (r < 0) return uk_rkc_fail(ch, errno);
  ch->n_read++;
  return r;
}

static inline ssize_t uk_rkc_sendto(struct uk_rkc *ch, int gfd,
                                    const void *buf, size_t n, int flags,
                                    const struct sockaddr *addr,
                                    socklen_t len) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  struct sockaddr_un xlated;
  socklen_t xlen = 0;
  int x = addr ? uk_rkc_unix_xlate(ch, addr, len, &xlated, &xlen) : 0;
  if (x < 0) return x;
  if (x == 1) {
    addr = (const struct sockaddr *)&xlated;
    len = xlen;
  }
  ssize_t r = sendto(f->host_fd, buf, n, flags, addr, len);
  if (r < 0) return uk_rkc_fail(ch, errno);
  ch->n_write++;
  return r;
}

static inline ssize_t uk_rkc_recvfrom(struct uk_rkc *ch, int gfd, void *buf,
                                      size_t n, int flags,
                                      struct sockaddr *addr,
                                      socklen_t *len) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  ssize_t r = recvfrom(f->host_fd, buf, n, flags, addr, len);
  if (r < 0) return uk_rkc_fail(ch, errno);
  if (addr && len) uk_rkc_unix_unxlate(ch, addr, len);
  ch->n_read++;
  return r;
}

static inline int uk_rkc_shutdown(struct uk_rkc *ch, int gfd, int how) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  if (shutdown(f->host_fd, how) != 0) return uk_rkc_fail(ch, errno);
  return 0;
}

static inline int uk_rkc_getsockname(struct uk_rkc *ch, int gfd,
                                     struct sockaddr *addr,
                                     socklen_t *len) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  if (getsockname(f->host_fd, addr, len) != 0)
    return uk_rkc_fail(ch, errno);
  uk_rkc_unix_unxlate(ch, addr, len);
  return 0;
}

static inline int uk_rkc_getpeername(struct uk_rkc *ch, int gfd,
                                     struct sockaddr *addr,
                                     socklen_t *len) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  if (getpeername(f->host_fd, addr, len) != 0)
    return uk_rkc_fail(ch, errno);
  uk_rkc_unix_unxlate(ch, addr, len);
  return 0;
}

static inline int uk_rkc_setsockopt(struct uk_rkc *ch, int gfd, int level,
                                    int optname, const void *optval,
                                    socklen_t optlen) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  if (setsockopt(f->host_fd, level, optname, optval, optlen) != 0)
    return uk_rkc_fail(ch, errno);
  return 0;
}

static inline int uk_rkc_getsockopt(struct uk_rkc *ch, int gfd, int level,
                                    int optname, void *optval,
                                    socklen_t *optlen) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  if (getsockopt(f->host_fd, level, optname, optval, optlen) != 0)
    return uk_rkc_fail(ch, errno);
  return 0;
}


/* ---- phase2: pipe / eventfd / timerfd / epoll fd face ----
 * Host fds direct from the real kernel, registered in the same
 * guest fd table so read/write/close/dup/epoll compose. */

#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/timerfd.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <signal.h>
#include <time.h>

static inline int uk_rkc_pipe2(struct uk_rkc *ch, int guest_fds[2],
                               int flags) {
  int host_fds[2];
  if (pipe2(host_fds, flags | O_CLOEXEC) != 0)
    return uk_rkc_fail(ch, errno);
  int r = uk_rkc_alloc_fd(ch, host_fds[0], UK_RKC_FD_PIPE, "");
  if (r < 0) {
    close(host_fds[1]);
    return r;
  }
  int w = uk_rkc_alloc_fd(ch, host_fds[1], UK_RKC_FD_PIPE, "");
  if (w < 0) {
    uk_rkc_close(ch, r);
    return w;
  }
  ch->fds[r].cloexec = !!(flags & O_CLOEXEC);
  ch->fds[w].cloexec = !!(flags & O_CLOEXEC);
  guest_fds[0] = r;
  guest_fds[1] = w;
  ch->n_pipe++;
  return 0;
}

static inline int uk_rkc_eventfd(struct uk_rkc *ch, unsigned initval,
                                 int flags) {
  int host_fd = eventfd(initval, flags | EFD_CLOEXEC);
  if (host_fd < 0) return uk_rkc_fail(ch, errno);
  int gfd = uk_rkc_alloc_fd(ch, host_fd, UK_RKC_FD_EVENTFD, "");
  if (gfd >= 0) ch->fds[gfd].cloexec = !!(flags & EFD_CLOEXEC);
  return gfd;
}

static inline int uk_rkc_timerfd_create(struct uk_rkc *ch, int clockid,
                                        int flags) {
  int host_fd = timerfd_create(clockid, flags | TFD_CLOEXEC);
  if (host_fd < 0) return uk_rkc_fail(ch, errno);
  int gfd = uk_rkc_alloc_fd(ch, host_fd, UK_RKC_FD_TIMERFD, "");
  if (gfd >= 0) ch->fds[gfd].cloexec = !!(flags & TFD_CLOEXEC);
  return gfd;
}

static inline int uk_rkc_timerfd_settime(struct uk_rkc *ch, int gfd,
                                         int flags,
                                         const struct itimerspec *new_value,
                                         struct itimerspec *old_value) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  if (timerfd_settime(f->host_fd, flags, new_value, old_value) != 0)
    return uk_rkc_fail(ch, errno);
  return 0;
}

static inline int uk_rkc_timerfd_gettime(struct uk_rkc *ch, int gfd,
                                         struct itimerspec *curr_value) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  if (timerfd_gettime(f->host_fd, curr_value) != 0)
    return uk_rkc_fail(ch, errno);
  return 0;
}

static inline int uk_rkc_epoll_create1(struct uk_rkc *ch, int flags) {
  int host_fd = epoll_create1(flags | EPOLL_CLOEXEC);
  if (host_fd < 0) return uk_rkc_fail(ch, errno);
  int gfd = uk_rkc_alloc_fd(ch, host_fd, UK_RKC_FD_EPOLL, "");
  if (gfd >= 0) {
    ch->fds[gfd].cloexec = !!(flags & EPOLL_CLOEXEC);
    ch->n_epoll++;
  }
  return gfd;
}

/* epoll_ctl with guest fds on both sides; event.data is the
 * caller's own cookie, passed through unchanged. */
static inline int uk_rkc_epoll_ctl(struct uk_rkc *ch, int guest_epfd,
                                   int op, int guest_fd,
                                   struct epoll_event *event) {
  struct uk_rkc_fd *ep = uk_rkc_lookup(ch, guest_epfd);
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, guest_fd);
  if (!ep || !f) return -EBADF;
  if (epoll_ctl(ep->host_fd, op, f->host_fd, event) != 0)
    return uk_rkc_fail(ch, errno);
  return 0;
}

static inline int uk_rkc_epoll_wait(struct uk_rkc *ch, int guest_epfd,
                                    struct epoll_event *events,
                                    int maxevents, int timeout) {
  struct uk_rkc_fd *ep = uk_rkc_lookup(ch, guest_epfd);
  if (!ep) return -EBADF;
  int r = epoll_wait(ep->host_fd, events, maxevents, timeout);
  if (r < 0) return uk_rkc_fail(ch, errno);
  return r;
}

/* ---- phase2: host mmap memory face ----
 * Real host mmap direct to the real kernel. Guest VA is the host
 * VA (same APP process); the mapping table is the guest-view
 * ledger the dual-channel bus reconciles against the ukernel
 * channel's VA view. File-backed MAP_SHARED writes go through
 * the real page cache to the rootfs file. */

static inline void *uk_rkc_mmap(struct uk_rkc *ch, void *addr, size_t len,
                                int prot, int flags, int guest_fd,
                                off_t off) {
  int host_fd = -1;
  if (guest_fd >= 0) {
    struct uk_rkc_fd *f = uk_rkc_lookup(ch, guest_fd);
    if (!f) {
      errno = EBADF;
      return MAP_FAILED;
    }
    host_fd = f->host_fd;
  }
  void *r = mmap(addr, len, prot, flags, host_fd, off);
  if (r == MAP_FAILED) {
    uk_rkc_fail(ch, errno);
    return MAP_FAILED;
  }
  for (int i = 0; i < UK_RKC_MAX_MAP; i++) {
    if (ch->maps[i].addr == NULL) {
      ch->maps[i].addr = r;
      ch->maps[i].len = len;
      ch->maps[i].prot = prot;
      ch->maps[i].flags = flags;
      ch->maps[i].gfd = guest_fd;
      ch->n_mmap++;
      return r;
    }
  }
  munmap(r, len);
  errno = ENOMEM; /* ledger full: loud, never untracked mapping */
  return MAP_FAILED;
}

static inline int uk_rkc_mmap_lookup(struct uk_rkc *ch, const void *addr,
                                     struct uk_rkc_mapping *out) {
  /* newest first: a MAP_FIXED remap shadows the older ledger row */
  for (int i = UK_RKC_MAX_MAP - 1; i >= 0; i--) {
    const char *base = (const char *)ch->maps[i].addr;
    if (base && (const char *)addr >= base &&
        (const char *)addr < base + ch->maps[i].len) {
      if (out) *out = ch->maps[i];
      return 0;
    }
  }
  return -ENOENT;
}

static inline int uk_rkc_munmap(struct uk_rkc *ch, void *addr, size_t len) {
  if (munmap(addr, len) != 0) return uk_rkc_fail(ch, errno);
  for (int i = 0; i < UK_RKC_MAX_MAP; i++) {
    char *base = (char *)ch->maps[i].addr;
    if (!base) continue;
    char *end = base + ch->maps[i].len;
    char *uend = (char *)addr + len;
    if ((char *)addr <= base && uend >= end) {
      ch->maps[i].addr = NULL; /* whole row gone */
      ch->maps[i].len = 0;
    } else if ((char *)addr == base && uend < end) {
      ch->maps[i].addr = uend; /* prefix trim */
      ch->maps[i].len = (size_t)(end - uend);
    } else if ((char *)addr > base && uend == end) {
      ch->maps[i].len = (size_t)((char *)addr - base); /* suffix */
    }
    /* middle punch-out keeps the row (registered ledger limit) */
  }
  return 0;
}

static inline int uk_rkc_mprotect(struct uk_rkc *ch, void *addr, size_t len,
                                  int prot) {
  if (mprotect(addr, len, prot) != 0) return uk_rkc_fail(ch, errno);
  for (int i = 0; i < UK_RKC_MAX_MAP; i++)
    if (ch->maps[i].addr == addr) ch->maps[i].prot = prot;
  return 0;
}

static inline int uk_rkc_madvise(struct uk_rkc *ch, void *addr, size_t len,
                                 int advice) {
  if (madvise(addr, len, advice) != 0) return uk_rkc_fail(ch, errno);
  return 0;
}

static inline int uk_rkc_msync(struct uk_rkc *ch, void *addr, size_t len,
                               int flags) {
  if (msync(addr, len, flags) != 0) return uk_rkc_fail(ch, errno);
  return 0;
}

/* ---- phase2: true fork/exec process face ----
 * Real host fork: the child is a real process of the real kernel
 * inheriting the guest fd table's host fds and guest cwd. Guest
 * pid view: self is guest 1 (init view), children get allocated
 * guest pids; the proc table reconciles guest<->host pid for the
 * dual-channel bus (ukernel channel presents its own pid view).
 * This is legal host process creation by the APP, not host root.
 * Registered divergence: an exec'd host-format program sees host
 * /proc and host paths in pwd; guest-ELF exec stays ukernel
 * channel work (interpreter), execve here is for host-format
 * binaries/scripts under the rootfs (shebang interpreter is
 * resolved by the host kernel in the host fs). */

static inline int uk_rkc_getpid_guest(struct uk_rkc *ch) {
  return ch->self_guest_pid;
}

static inline int uk_rkc_host_pid(struct uk_rkc *ch, int guest_pid) {
  for (int i = 0; i < UK_RKC_MAX_PROC; i++)
    if (ch->procs[i].guest_pid == guest_pid && ch->procs[i].host_pid > 0)
      return ch->procs[i].host_pid;
  return -ESRCH;
}

static inline int uk_rkc_guest_pid(struct uk_rkc *ch, int host_pid) {
  for (int i = 0; i < UK_RKC_MAX_PROC; i++)
    if (ch->procs[i].host_pid == host_pid && ch->procs[i].guest_pid > 0)
      return ch->procs[i].guest_pid;
  return -ESRCH;
}

/* Returns guest pid in parent, 0 in child, -errno on failure. */
static inline int uk_rkc_fork(struct uk_rkc *ch) {
  int guest_pid = ch->next_guest_pid;
  pid_t host_pid = fork();
  if (host_pid < 0) return uk_rkc_fail(ch, errno);
  ch->n_fork++;
  if (host_pid == 0) {
    ch->self_guest_pid = guest_pid;
    /* phase5: advance past our own guest pid, else a child that
     * forks again reissues its own pid to the grandchild and
     * guest pid/pgid resolution collides with the leader */
    if (ch->next_guest_pid <= guest_pid)
      ch->next_guest_pid = guest_pid + 1;
    return 0;
  }
  ch->next_guest_pid++;
  for (int i = 0; i < UK_RKC_MAX_PROC; i++) {
    if (ch->procs[i].host_pid == 0) {
      ch->procs[i].host_pid = (int)host_pid;
      ch->procs[i].guest_pid = guest_pid;
      ch->procs[i].alive = 1;
      ch->procs[i].guest_pgid = ch->self_guest_pgid;
      ch->procs[i].host_pgid = (int)getpgrp();
      ch->procs[i].guest_sid = ch->self_guest_sid;
      ch->procs[i].host_sid = (int)getsid(0);
      break;
    }
  }
  return guest_pid;
}

static inline int uk_rkc_waitpid(struct uk_rkc *ch, int guest_pid,
                                 int *status, int options) {
  int host_pid = -1, slot = -1;
  for (int i = 0; i < UK_RKC_MAX_PROC; i++) {
    if (ch->procs[i].guest_pid == guest_pid &&
        ch->procs[i].host_pid > 0) {
      host_pid = ch->procs[i].host_pid;
      slot = i;
      if (!ch->procs[i].alive) return -ECHILD; /* already reaped */
      break;
    }
  }
  if (host_pid < 0) return -ECHILD;
  pid_t r = waitpid((pid_t)host_pid, status, options);
  if (r < 0) return uk_rkc_fail(ch, errno);
  if (r == 0) return 0; /* WNOHANG, still running */
  ch->procs[slot].alive = 0;
  return guest_pid;
}

static inline int uk_rkc_kill(struct uk_rkc *ch, int guest_pid, int sig) {
  for (int i = 0; i < UK_RKC_MAX_PROC; i++) {
    if (ch->procs[i].guest_pid == guest_pid &&
        ch->procs[i].host_pid > 0) {
      if (!ch->procs[i].alive) return -ESRCH;
      if (kill((pid_t)ch->procs[i].host_pid, sig) != 0)
        return uk_rkc_fail(ch, errno);
      return 0;
    }
  }
  return -ESRCH;
}

/* execve a host-format program under the rootfs. The guest path
 * is opened IN_ROOT and exec'd via its /proc/self/fd path, so no
 * host rootfs path string is ever constructed for the program
 * itself (execveat AT_EMPTY_PATH cannot run #! scripts: the
 * interpreter needs a pathname, ENOENT - probed phase2). The
 * protected exec fd stays open in the child for the interpreter
 * to read the script (registered fd leak, high number).
 * Guest fds are remapped onto their guest numbers (dup2 clears
 * host CLOEXEC), guest CLOEXEC fds are closed, cwd becomes the
 * host dir backing the guest cwd. Returns only on failure. */
static inline int uk_rkc_execve(struct uk_rkc *ch, const char *path,
                                char *const argv[], char *const envp[]) {
  char norm[UK_RKC_GUEST_PATH_MAX];
  int rc = uk_rkc_resolve_at(ch, UK_RKC_AT_FDCWD, path, norm, sizeof norm);
  if (rc) return rc;
  int host_fd = uk_rkc_host_open_norm(ch, norm, O_RDONLY | O_CLOEXEC, 0);
  if (host_fd < 0) return host_fd;
  int cwd_fd = uk_rkc_host_open_norm(
      ch, ch->cwd, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
  /* protect exec/cwd fds from guest-number remap collisions */
  int efd = fcntl(host_fd, F_DUPFD, UK_RKC_MAX_FD + 64); /* above guest numbers (phase3 table), no CLOEXEC: see above */
  close(host_fd);
  if (efd < 0) return uk_rkc_fail(ch, errno);
  int cfd = -1;
  if (cwd_fd >= 0) {
    cfd = fcntl(cwd_fd, F_DUPFD_CLOEXEC, UK_RKC_MAX_FD + 65);
    close(cwd_fd);
  }
  int tmp[UK_RKC_MAX_FD];
  for (int i = 0; i < UK_RKC_MAX_FD; i++) tmp[i] = -1;
  for (int g = 3; g < UK_RKC_MAX_FD; g++) {
    if (ch->fds[g].kind == UK_RKC_FD_FREE || ch->fds[g].cloexec)
      continue;
    tmp[g] = dup(ch->fds[g].host_fd);
  }
  for (int g = 3; g < UK_RKC_MAX_FD; g++) {
    if (ch->fds[g].kind != UK_RKC_FD_FREE)
      close(ch->fds[g].host_fd);
  }
  for (int g = 3; g < UK_RKC_MAX_FD; g++) {
    if (tmp[g] >= 0) {
      dup2(tmp[g], g); /* guest fd number, host CLOEXEC cleared */
      close(tmp[g]);
    }
  }
  if (cfd >= 0) {
    if (fchdir(cfd) != 0) { /* loud via exec failure path below */ }
    close(cfd);
  }
  ch->n_exec++;
  char procpath[64];
  snprintf(procpath, sizeof procpath, "/proc/self/fd/%d", efd);
  execve(procpath, argv, envp);
  return uk_rkc_fail(ch, errno);
}

/* fork + exec convenience: stdout_guest_fd >= 0 redirects the
 * child's stdout to that guest fd. Child exec failure exits 127
 * loud (parent sees it in wait status, never silent success). */
static inline int uk_rkc_fork_exec(struct uk_rkc *ch, const char *path,
                                   char *const argv[], char *const envp[],
                                   int stdout_guest_fd) {
  int guest_pid = uk_rkc_fork(ch);
  if (guest_pid != 0) {
    if (guest_pid > 0) ch->n_exec++; /* attempt counted parent-side */
    return guest_pid;
  }
  if (stdout_guest_fd >= 0) {
    struct uk_rkc_fd *f = uk_rkc_lookup(ch, stdout_guest_fd);
    if (f) dup2(f->host_fd, STDOUT_FILENO);
  }
  uk_rkc_execve(ch, path, argv, envp);
  _exit(127);
}


/* ---- phase3: signalfd / inotify / memfd fd face ----
 * Same shape as phase2 fd face: host fd direct from the real
 * kernel, registered in the guest fd table so read/write/close/
 * dup/epoll compose. inotify watches resolve the guest path
 * IN_ROOT (opened O_PATH, watch via /proc/self/fd) so a watch can
 * never land on a host path outside the guest root. */

#include <sys/signalfd.h>
#include <sys/inotify.h>
#include <sys/resource.h>

static inline int uk_rkc_signalfd(struct uk_rkc *ch, int guest_fd,
                                  const sigset_t *mask, int flags) {
  int host_fd = -1;
  if (guest_fd >= 0) {
    struct uk_rkc_fd *f = uk_rkc_lookup(ch, guest_fd);
    if (!f || f->kind != UK_RKC_FD_SIGNALFD) return -EBADF;
    host_fd = f->host_fd;
  }
  int r = signalfd(host_fd, mask, flags | SFD_CLOEXEC);
  if (r < 0) return uk_rkc_fail(ch, errno);
  if (guest_fd >= 0) return guest_fd; /* mask updated in place */
  int gfd = uk_rkc_alloc_fd(ch, r, UK_RKC_FD_SIGNALFD, "");
  if (gfd >= 0) {
    ch->fds[gfd].cloexec = !!(flags & SFD_CLOEXEC);
    ch->n_signalfd++;
  }
  return gfd;
}

static inline int uk_rkc_inotify_init1(struct uk_rkc *ch, int flags) {
  int host_fd = inotify_init1(flags | IN_CLOEXEC);
  if (host_fd < 0) return uk_rkc_fail(ch, errno);
  int gfd = uk_rkc_alloc_fd(ch, host_fd, UK_RKC_FD_INOTIFY, "");
  if (gfd >= 0) {
    ch->fds[gfd].cloexec = !!(flags & IN_CLOEXEC);
    ch->n_inotify++;
  }
  return gfd;
}

static inline int uk_rkc_inotify_add_watch(struct uk_rkc *ch,
                                           int guest_ifd,
                                           const char *path,
                                           uint32_t mask) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, guest_ifd);
  if (!f || f->kind != UK_RKC_FD_INOTIFY) return -EBADF;
  char norm[UK_RKC_GUEST_PATH_MAX];
  int rc = uk_rkc_resolve_at(ch, UK_RKC_AT_FDCWD, path, norm,
                             sizeof norm);
  if (rc) return rc;
  int host_fd = uk_rkc_host_open_norm(ch, norm, O_PATH | O_CLOEXEC, 0);
  if (host_fd < 0) return host_fd;
  char procpath[64];
  snprintf(procpath, sizeof procpath, "/proc/self/fd/%d", host_fd);
  int wd = inotify_add_watch(f->host_fd, procpath, mask);
  int e = errno;
  close(host_fd);
  if (wd < 0) return uk_rkc_fail(ch, e);
  return wd;
}

static inline int uk_rkc_inotify_rm_watch(struct uk_rkc *ch,
                                          int guest_ifd, int wd) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, guest_ifd);
  if (!f || f->kind != UK_RKC_FD_INOTIFY) return -EBADF;
  if (inotify_rm_watch(f->host_fd, wd) != 0)
    return uk_rkc_fail(ch, errno);
  return 0;
}

static inline int uk_rkc_memfd_create(struct uk_rkc *ch,
                                      const char *name,
                                      unsigned int flags) {
  int host_fd = memfd_create(name ? name : "uk_rkc",
                             flags | MFD_CLOEXEC);
  if (host_fd < 0) return uk_rkc_fail(ch, errno);
  int gfd = uk_rkc_alloc_fd(ch, host_fd, UK_RKC_FD_MEMFD, "");
  if (gfd >= 0) {
    ch->fds[gfd].cloexec = !!(flags & MFD_CLOEXEC);
    ch->n_memfd++;
  }
  return gfd;
}

static inline int uk_rkc_memfd_add_seals(struct uk_rkc *ch, int gfd,
                                         int seals) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  if (fcntl(f->host_fd, F_ADD_SEALS, seals) != 0)
    return uk_rkc_fail(ch, errno);
  return 0;
}

static inline int uk_rkc_memfd_get_seals(struct uk_rkc *ch, int gfd) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  int r = fcntl(f->host_fd, F_GET_SEALS);
  if (r < 0) return uk_rkc_fail(ch, errno);
  return r;
}

/* ---- phase3: mremap / mincore ----
 * mremap moves the real mapping and the ledger row with it, so
 * uk_rkc_mmap_lookup keeps reconciling the guest VA view. A
 * mapping with no ledger row (foreign) gets a row if one is
 * free; the move itself already happened on the real kernel and
 * cannot be rolled back (registered ledger limit). */

static inline void *uk_rkc_mremap(struct uk_rkc *ch, void *old_addr,
                                  size_t old_len, size_t new_len,
                                  int flags) {
  void *r = mremap(old_addr, old_len, new_len, flags);
  if (r == MAP_FAILED) {
    uk_rkc_fail(ch, errno);
    return MAP_FAILED;
  }
  ch->n_mremap++;
  int found = 0;
  for (int i = 0; i < UK_RKC_MAX_MAP; i++) {
    if (ch->maps[i].addr == old_addr) {
      ch->maps[i].addr = r;
      ch->maps[i].len = new_len;
      found = 1;
      break;
    }
  }
  if (!found) {
    for (int i = 0; i < UK_RKC_MAX_MAP; i++) {
      if (ch->maps[i].addr == NULL) {
        ch->maps[i].addr = r;
        ch->maps[i].len = new_len;
        ch->maps[i].prot = PROT_READ | PROT_WRITE;
        ch->maps[i].flags = 0;
        ch->maps[i].gfd = -1;
        break;
      }
    }
  }
  return r;
}

static inline int uk_rkc_mincore(struct uk_rkc *ch, void *addr,
                                 size_t len, unsigned char *vec) {
  if (mincore(addr, len, vec) != 0) return uk_rkc_fail(ch, errno);
  return 0;
}

/* ---- phase3: wait4 rusage + process-group guest view ----
 * wait4 is waitpid plus real-kernel rusage; guest_pid -1 waits
 * any child and maps the reaped host pid back to its guest pid.
 * Process groups: guest pgid is the guest pid of the leader
 * (self group is guest 1); host pgid reconciles in the proc
 * table. killpg signals the real host group. Unknown/reaped
 * guest pids and groups fail loud -ESRCH/-ECHILD. */

static inline struct uk_rkc_proc *uk_rkc_proc_of(struct uk_rkc *ch,
                                                 int guest_pid) {
  for (int i = 0; i < UK_RKC_MAX_PROC; i++)
    if (ch->procs[i].guest_pid == guest_pid &&
        ch->procs[i].host_pid > 0)
      return &ch->procs[i];
  return NULL;
}

static inline int uk_rkc_wait4(struct uk_rkc *ch, int guest_pid,
                               int *status, int options,
                               struct rusage *ru) {
  if (guest_pid == -1) {
    pid_t r = wait4(-1, status, options, ru);
    if (r < 0) return uk_rkc_fail(ch, errno);
    if (r == 0) return 0; /* WNOHANG */
    ch->n_wait4++;
    int gp = uk_rkc_guest_pid(ch, (int)r);
    struct uk_rkc_proc *pr = gp > 0 ? uk_rkc_proc_of(ch, gp) : NULL;
    /* phase5: a stopped/continued report (WUNTRACED/WCONTINUED,
     * e.g. SIGTTOU job control) is not death - keep the ledger
     * entry alive so later wait/kill by guest pid still resolve */
    if (pr && !(status && (WIFSTOPPED(*status) ||
                           WIFCONTINUED(*status))))
      pr->alive = 0;
    return gp > 0 ? gp : -ECHILD;
  }
  struct uk_rkc_proc *pr = uk_rkc_proc_of(ch, guest_pid);
  if (!pr || !pr->alive) return -ECHILD;
  pid_t r = wait4((pid_t)pr->host_pid, status, options, ru);
  if (r < 0) return uk_rkc_fail(ch, errno);
  if (r == 0) return 0;
  if (!(status && (WIFSTOPPED(*status) || WIFCONTINUED(*status))))
    pr->alive = 0;
  ch->n_wait4++;
  return guest_pid;
}

/* Resolve a guest pgid to the host pgid. 0 means the caller's
 * own guest group. Returns -ESRCH when no live member is known. */
static inline int uk_rkc_host_pgid(struct uk_rkc *ch, int guest_pgid) {
  if (guest_pgid == 0 || guest_pgid == ch->self_guest_pgid)
    return (int)getpgrp();
  /* phase5: own guest pid as pgid resolves to own host pid - a
   * forked child is not in its own copied ledger, so without
   * this its own group (tcsetpgrp/setpgid target) is -ESRCH */
  if (guest_pgid == ch->self_guest_pid) return (int)getpid();
  struct uk_rkc_proc *leader = uk_rkc_proc_of(ch, guest_pgid);
  if (leader && leader->alive) return leader->host_pid;
  for (int i = 0; i < UK_RKC_MAX_PROC; i++)
    if (ch->procs[i].guest_pgid == guest_pgid &&
        ch->procs[i].alive && ch->procs[i].host_pgid > 0)
      return ch->procs[i].host_pgid;
  return -ESRCH;
}

static inline int uk_rkc_getpgid_guest(struct uk_rkc *ch,
                                       int guest_pid) {
  if (guest_pid == 0 || guest_pid == ch->self_guest_pid)
    return ch->self_guest_pgid;
  struct uk_rkc_proc *pr = uk_rkc_proc_of(ch, guest_pid);
  if (!pr || !pr->alive) return -ESRCH;
  /* refresh from the real kernel: the child may have setpgid'd
   * itself; reconcile host pgid back to the guest view */
  pid_t hp = getpgid((pid_t)pr->host_pid);
  if (hp < 0) return uk_rkc_fail(ch, errno);
  pr->host_pgid = (int)hp;
  int gp = uk_rkc_guest_pid(ch, (int)hp);
  if (gp > 0) pr->guest_pgid = gp;
  else if ((int)hp == (int)getpgrp())
    pr->guest_pgid = ch->self_guest_pgid;
  return pr->guest_pgid;
}

/* guest_pid 0 = self; guest_pgid 0 = guest_pid's own group. */
static inline int uk_rkc_setpgid(struct uk_rkc *ch, int guest_pid,
                                 int guest_pgid) {
  int host_pid, host_pgid;
  struct uk_rkc_proc *pr = NULL;
  if (guest_pid == 0 || guest_pid == ch->self_guest_pid) {
    host_pid = 0;
    guest_pid = ch->self_guest_pid;
  } else {
    pr = uk_rkc_proc_of(ch, guest_pid);
    if (!pr || !pr->alive) return -ESRCH;
    host_pid = pr->host_pid;
  }
  if (guest_pgid == 0) {
    guest_pgid = guest_pid;
    host_pgid = host_pid; /* 0 = own pid on the host too */
  } else {
    host_pgid = uk_rkc_host_pgid(ch, guest_pgid);
    if (host_pgid < 0) return host_pgid;
  }
  if (setpgid((pid_t)host_pid, (pid_t)host_pgid) != 0)
    return uk_rkc_fail(ch, errno);
  if (pr) {
    pr->guest_pgid = guest_pgid;
    pr->host_pgid = host_pgid ? host_pgid : pr->host_pid;
  } else {
    ch->self_guest_pgid = guest_pgid;
  }
  return 0;
}

static inline int uk_rkc_killpg(struct uk_rkc *ch, int guest_pgid,
                                int sig) {
  int host_pgid = uk_rkc_host_pgid(ch, guest_pgid);
  if (host_pgid < 0) return host_pgid;
  if (kill(-(pid_t)host_pgid, sig) != 0)
    return uk_rkc_fail(ch, errno);
  return 0;
}

/* ---- phase3: exec environment guest-ization ----
 * Build a guest-shaped envp: PATH/HOME/PWD/USER/LOGNAME/SHELL/
 * LANG in guest form (no host rootfs path leaks into the guest
 * view), caller extras first and winning on key collision.
 * Strings are packed into the caller's buf; too-small buf or
 * envp table fails loud -ENOMEM/-EINVAL, never truncation. */

static inline int uk_rkc_env_key_eq(const char *a, const char *b) {
  while (*a && *b && *a == *b && *a != '=') { a++; b++; }
  return *a == '=' && *b == '=';
}

static inline int uk_rkc_build_guest_env(struct uk_rkc *ch,
                                         const char *guest_home,
                                         char *const extra[],
                                         char *buf, size_t cap,
                                         char **out_envp,
                                         int max_envp) {
  if (!buf || !out_envp || max_envp < 2) return -EINVAL;
  char home_kv[UK_RKC_GUEST_PATH_MAX + 8];
  char pwd_kv[UK_RKC_GUEST_PATH_MAX + 8];
  snprintf(home_kv, sizeof home_kv, "HOME=%s",
           guest_home && *guest_home ? guest_home : "/root");
  snprintf(pwd_kv, sizeof pwd_kv, "PWD=%s", ch->cwd);
  const char *defaults[] = {
      "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:"
      "/sbin:/bin",
      home_kv, pwd_kv, "USER=root", "LOGNAME=root",
      "SHELL=/bin/sh", "LANG=C.UTF-8", NULL};
  size_t used = 0;
  int n = 0;
  for (int pass = 0; pass < 2; pass++) {
    for (int i = 0;; i++) {
      const char *kv = pass == 0 ? (extra ? extra[i] : NULL)
                                 : defaults[i];
      if (!kv) break;
      if (pass == 1 && extra) {
        int shadowed = 0;
        for (int j = 0; extra[j]; j++)
          if (uk_rkc_env_key_eq(extra[j], kv)) { shadowed = 1; break; }
        if (shadowed) continue;
      }
      size_t kl = strlen(kv) + 1;
      if (n + 1 >= max_envp) return -ENOMEM;
      if (used + kl > cap) return -ENOMEM;
      memcpy(buf + used, kv, kl);
      out_envp[n++] = buf + used;
      used += kl;
    }
  }
  out_envp[n] = NULL;
  return n;
}

/* fork + exec with a guest-ized environment (extras win). */
static inline int uk_rkc_fork_exec_guest_env(struct uk_rkc *ch,
                                             const char *path,
                                             char *const argv[],
                                             const char *guest_home,
                                             char *const extra[],
                                             int stdout_guest_fd) {
  char envbuf[4096];
  char *envp[64];
  int n = uk_rkc_build_guest_env(ch, guest_home, extra, envbuf,
                                 sizeof envbuf, envp, 64);
  if (n < 0) return n;
  return uk_rkc_fork_exec(ch, path, argv, envp, stdout_guest_fd);
}

/* Shebang assessment: read the guest file's first line IN_ROOT
 * and report the interpreter in guest form, so the bus can judge
 * whether the interpreter path resolves inside the guest root
 * (ukernel channel) or only on the host (real-kernel exec runs
 * the host interpreter - registered phase2 divergence).
 * Returns 1 shebang found, 0 none, -errno. */
static inline int uk_rkc_peek_shebang(struct uk_rkc *ch,
                                      const char *path,
                                      char *interp, size_t interp_cap,
                                      char *arg, size_t arg_cap) {
  if (interp && interp_cap) interp[0] = '\0';
  if (arg && arg_cap) arg[0] = '\0';
  char norm[UK_RKC_GUEST_PATH_MAX];
  int rc = uk_rkc_resolve_at(ch, UK_RKC_AT_FDCWD, path, norm,
                             sizeof norm);
  if (rc) return rc;
  int host_fd = uk_rkc_host_open_norm(ch, norm, O_RDONLY | O_CLOEXEC, 0);
  if (host_fd < 0) return host_fd;
  char line[512];
  ssize_t r = read(host_fd, line, sizeof line - 1);
  int e = errno;
  close(host_fd);
  if (r < 0) return uk_rkc_fail(ch, e);
  line[r] = '\0';
  if (r < 2 || line[0] != '#' || line[1] != '!') return 0;
  char *p = line + 2;
  while (*p == ' ' || *p == '\t') p++;
  char *nl = strchr(p, '\n');
  if (nl) *nl = '\0';
  char *sp = p;
  while (*sp && *sp != ' ' && *sp != '\t') sp++;
  char *a = sp;
  while (*a == ' ' || *a == '\t') a++;
  *sp = '\0';
  if (!*p) return 0;
  if (interp) {
    if (strlen(p) + 1 > interp_cap) return -ENAMETOOLONG;
    strcpy(interp, p);
  }
  if (arg && *a) {
    if (strlen(a) + 1 > arg_cap) return -ENAMETOOLONG;
    strcpy(arg, a);
  }
  return 1;
}

/* ---- phase4: PWD guest-ization close-out, session + tty face,
 * io_uring fd face ----
 * PWD: guest cwd is already the single source (uk_rkc_chdir /
 * uk_rkc_getcwd / build_guest_env PWD=guest cwd). The remaining
 * divergence is an exec'd host program reporting its host cwd
 * (getcwd / shell-recomputed PWD = host_root_real + guest cwd).
 * uk_rkc_pwd_classify() adjudicates a reported path: 0 = already
 * guest form, 1 = host-root-prefixed (guest form written to out),
 * 2 = outside the guest root (loud divergence, out untouched),
 * -errno on bad args. It never silently rewrites an outside path
 * into the guest view. /proc itself stays host view for exec'd
 * host programs (registered; guest /proc is ukernel-channel
 * virtualization, dual-channel bus routes it there). */

static inline int uk_rkc_pwd_classify(struct uk_rkc *ch,
                                      const char *reported,
                                      char *out, size_t cap) {
  if (!reported || !*reported || reported[0] != '/') return -EINVAL;
  size_t rl = strlen(ch->host_root_real);
  if (!strncmp(reported, ch->host_root_real, rl) &&
      (reported[rl] == '/' || reported[rl] == '\0')) {
    const char *guest = reported[rl] ? reported + rl : "/";
    if (out) {
      if (strlen(guest) + 1 > cap) return -ERANGE;
      strcpy(out, guest);
    }
    return 1;
  }
  /* already guest form: normalized guest path that exists under
   * the root, or exactly the guest cwd */
  if (!strcmp(reported, ch->cwd)) {
    if (out) {
      if (strlen(reported) + 1 > cap) return -ERANGE;
      strcpy(out, reported);
    }
    return 0;
  }
  struct stat st;
  if (uk_rkc_stat(ch, reported, &st) == 0) {
    if (out) {
      if (strlen(reported) + 1 > cap) return -ERANGE;
      strcpy(out, reported);
    }
    return 0;
  }
  return 2;
}

/* ---- session guest view ----
 * uk_rkc_setsid() is for the calling (child) process: real host
 * setsid(), guest sid/pgid become its own guest pid. The parent
 * reconciles a child's session through uk_rkc_getsid_guest(),
 * which queries the real kernel (getsid on the host pid) and maps
 * the leader back: leader==child -> guest sid is the child's
 * guest pid; leader==self host pid -> self guest sid; otherwise
 * the recorded guest sid if the host sid still matches the
 * record, else loud -ESRCH (unknown session, never guessed). */

static inline int uk_rkc_setsid(struct uk_rkc *ch) {
  pid_t r = setsid();
  if (r < 0) return uk_rkc_fail(ch, errno);
  ch->self_guest_sid = ch->self_guest_pid;
  ch->self_guest_pgid = ch->self_guest_pid;
  ch->n_setsid++;
  return ch->self_guest_sid;
}

static inline int uk_rkc_getsid_guest(struct uk_rkc *ch, int guest_pid) {
  if (guest_pid == 0 || guest_pid == ch->self_guest_pid) {
    pid_t hs = getsid(0);
    if (hs < 0) return uk_rkc_fail(ch, errno);
    if ((int)hs == (int)getpid()) return ch->self_guest_pid;
    return ch->self_guest_sid;
  }
  struct uk_rkc_proc *pr = uk_rkc_proc_of(ch, guest_pid);
  if (!pr || !pr->alive) return -ESRCH;
  pid_t hs = getsid((pid_t)pr->host_pid);
  if (hs < 0) return uk_rkc_fail(ch, errno);
  pr->host_sid = (int)hs;
  if ((int)hs == pr->host_pid) pr->guest_sid = guest_pid;
  else if ((int)hs == (int)getpid()) pr->guest_sid = ch->self_guest_sid;
  else if (pr->guest_sid <= 0) return -ESRCH;
  return pr->guest_sid;
}

/* ---- tty face: real pty pair from the real kernel, both ends in
 * the guest fd table. Slave guest path is presented as
 * /dev/pts/<n> guest form (host pts number kept: same-view
 * numbering is the bus's to adjudicate, registered). Controlling
 * tty acquisition is the caller's session child doing
 * uk_rkc_setsid + uk_rkc_tiocsctty on the slave. */

static inline int uk_rkc_openpty(struct uk_rkc *ch, int *guest_master,
                                 int *guest_slave) {
  if (!guest_master || !guest_slave) return -EINVAL;
  int m = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
  if (m < 0) return uk_rkc_fail(ch, errno);
  if (grantpt(m) != 0 || unlockpt(m) != 0) {
    int e = errno; close(m); return uk_rkc_fail(ch, e);
  }
  char *name = ptsname(m);
  if (!name) { int e = errno; close(m); return uk_rkc_fail(ch, e); }
  char guest_path[UK_RKC_GUEST_PATH_MAX];
  const char *base = strrchr(name, '/');
  snprintf(guest_path, sizeof guest_path, "/dev/pts/%s",
           base ? base + 1 : name);
  int s = open(name, O_RDWR | O_NOCTTY | O_CLOEXEC);
  if (s < 0) { int e = errno; close(m); return uk_rkc_fail(ch, e); }
  int gm = uk_rkc_alloc_fd(ch, m, UK_RKC_FD_PTY_MASTER, "/dev/ptmx");
  if (gm < 0) { close(s); return gm; }
  int gs = uk_rkc_alloc_fd(ch, s, UK_RKC_FD_PTY_SLAVE, guest_path);
  if (gs < 0) { uk_rkc_close(ch, gm); return gs; }
  ch->fds[gm].cloexec = 1;
  ch->fds[gs].cloexec = 1;
  *guest_master = gm;
  *guest_slave = gs;
  ch->n_pty++;
  return 0;
}

static inline int uk_rkc_isatty(struct uk_rkc *ch, int gfd) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  return isatty(f->host_fd) ? 1 : 0;
}

static inline int uk_rkc_tcgetattr(struct uk_rkc *ch, int gfd,
                                   struct termios *tio) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  if (tcgetattr(f->host_fd, tio) != 0) return uk_rkc_fail(ch, errno);
  return 0;
}

static inline int uk_rkc_tcsetattr(struct uk_rkc *ch, int gfd, int act,
                                   const struct termios *tio) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  if (tcsetattr(f->host_fd, act, tio) != 0)
    return uk_rkc_fail(ch, errno);
  return 0;
}

static inline int uk_rkc_tiocgwinsz(struct uk_rkc *ch, int gfd,
                                    struct winsize *ws) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  if (ioctl(f->host_fd, TIOCGWINSZ, ws) != 0)
    return uk_rkc_fail(ch, errno);
  return 0;
}

static inline int uk_rkc_tiocswinsz(struct uk_rkc *ch, int gfd,
                                    const struct winsize *ws) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  if (ioctl(f->host_fd, TIOCSWINSZ, ws) != 0)
    return uk_rkc_fail(ch, errno);
  return 0;
}

/* Acquire controlling tty (session leader child only; host kernel
 * enforces, failure loud). steal=1 passes TIOCSCTTY arg 1. */
static inline int uk_rkc_tiocsctty(struct uk_rkc *ch, int gfd, int steal) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  if (ioctl(f->host_fd, TIOCSCTTY, steal ? 1 : 0) != 0)
    return uk_rkc_fail(ch, errno);
  return 0;
}

static inline int uk_rkc_tcgetpgrp_guest(struct uk_rkc *ch, int gfd) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  pid_t hp = tcgetpgrp(f->host_fd);
  if (hp < 0) return uk_rkc_fail(ch, errno);
  if ((int)hp == (int)getpid()) return ch->self_guest_pid;
  if ((int)hp == (int)getpgrp()) return ch->self_guest_pgid;
  int gp = uk_rkc_guest_pid(ch, (int)hp);
  return gp > 0 ? gp : -ESRCH;
}

/* ---- io_uring fd face ----
 * Real io_uring_setup/enter against the real kernel; ring fd in
 * the guest fd table. Minimal true submission path: NOP SQE
 * submit + CQE reap with user_data round-trip, so the face is
 * proven executing, not just setup. Ring mmaps are host mappings
 * owned by the caller struct (not guest VA ledger: registered,
 * guest-VA ring presentation is bus/interpreter work). Kernel
 * without io_uring (or seccomp EPERM): loud -errno, cap bit was
 * already cleared by the init probe. */

#ifndef SYS_io_uring_setup
#define SYS_io_uring_setup 425
#endif
#ifndef SYS_io_uring_enter
#define SYS_io_uring_enter 426
#endif
#define UK_RKC_IORING_OFF_SQ_RING 0ull
#define UK_RKC_IORING_OFF_CQ_RING 0x8000000ull
#define UK_RKC_IORING_OFF_SQES 0x10000000ull
#define UK_RKC_IORING_ENTER_GETEVENTS 1u
#define UK_RKC_IORING_OP_NOP 0

struct uk_rkc_iouring_params {
  uint32_t sq_entries, cq_entries, flags, sq_thread_cpu,
           sq_thread_idle, features, wq_fd, resv[3];
  struct { uint32_t head, tail, ring_mask, ring_entries, flags,
                    dropped, array, resv1; uint64_t resv2; } sq_off;
  struct { uint32_t head, tail, ring_mask, ring_entries, overflow,
                    cqes, flags, resv1; uint64_t resv2; } cq_off;
};
struct uk_rkc_iouring_sqe {
  uint8_t opcode, flags; uint16_t ioprio; int32_t fd;
  uint64_t off, addr; uint32_t len, op_flags; uint64_t user_data;
  uint16_t buf_index, personality; int32_t splice_fd_in;
  uint64_t addr3; uint64_t resv;
};
struct uk_rkc_iouring_cqe {
  uint64_t user_data; int32_t res; uint32_t flags;
};
struct uk_rkc_iouring {
  int guest_fd;
  struct uk_rkc_iouring_params params;
  void *sq_ring; size_t sq_ring_len;
  void *cq_ring; size_t cq_ring_len;
  struct uk_rkc_iouring_sqe *sqes; size_t sqes_len;
};

static inline int uk_rkc_iouring_setup(struct uk_rkc *ch, unsigned entries,
                                       struct uk_rkc_iouring *ring) {
  if (!ring || entries == 0) return -EINVAL;
  memset(ring, 0, sizeof *ring);
  ring->guest_fd = -1;
  long fd = syscall(SYS_io_uring_setup, entries, &ring->params);
  if (fd < 0) return uk_rkc_fail(ch, errno);
  struct uk_rkc_iouring_params *p = &ring->params;
  ring->sq_ring_len = p->sq_off.array + p->sq_entries * sizeof(uint32_t);
  ring->cq_ring_len = p->cq_off.cqes +
                      p->cq_entries * sizeof(struct uk_rkc_iouring_cqe);
  ring->sqes_len = p->sq_entries * sizeof(struct uk_rkc_iouring_sqe);
  ring->sq_ring = mmap(NULL, ring->sq_ring_len, PROT_READ | PROT_WRITE,
                       MAP_SHARED | MAP_POPULATE, (int)fd,
                       (off_t)UK_RKC_IORING_OFF_SQ_RING);
  ring->cq_ring = mmap(NULL, ring->cq_ring_len, PROT_READ | PROT_WRITE,
                       MAP_SHARED | MAP_POPULATE, (int)fd,
                       (off_t)UK_RKC_IORING_OFF_CQ_RING);
  ring->sqes = mmap(NULL, ring->sqes_len, PROT_READ | PROT_WRITE,
                    MAP_SHARED | MAP_POPULATE, (int)fd,
                    (off_t)UK_RKC_IORING_OFF_SQES);
  if (ring->sq_ring == MAP_FAILED || ring->cq_ring == MAP_FAILED ||
      ring->sqes == MAP_FAILED) {
    int e = errno;
    if (ring->sq_ring != MAP_FAILED)
      munmap(ring->sq_ring, ring->sq_ring_len);
    if (ring->cq_ring != MAP_FAILED)
      munmap(ring->cq_ring, ring->cq_ring_len);
    if (ring->sqes != MAP_FAILED) munmap(ring->sqes, ring->sqes_len);
    close((int)fd);
    return uk_rkc_fail(ch, e);
  }
  int gfd = uk_rkc_alloc_fd(ch, (int)fd, UK_RKC_FD_IO_URING, "");
  if (gfd < 0) {
    munmap(ring->sq_ring, ring->sq_ring_len);
    munmap(ring->cq_ring, ring->cq_ring_len);
    munmap(ring->sqes, ring->sqes_len);
    return gfd;
  }
  ring->guest_fd = gfd;
  ch->n_iouring++;
  return gfd;
}

/* Submit one NOP with user_data, reap its CQE. Returns CQE res
 * (>=0) and writes user_data out; -errno loud on any failure,
 * -EAGAIN if no CQE arrived (never fakes completion). */
static inline int uk_rkc_iouring_nop(struct uk_rkc *ch,
                                     struct uk_rkc_iouring *ring,
                                     uint64_t user_data,
                                     uint64_t *out_user_data) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, ring->guest_fd);
  if (!f || f->kind != UK_RKC_FD_IO_URING) return -EBADF;
  struct uk_rkc_iouring_params *p = &ring->params;
  uint32_t *sq_tail = (uint32_t *)((char *)ring->sq_ring + p->sq_off.tail);
  uint32_t *sq_mask = (uint32_t *)((char *)ring->sq_ring +
                                   p->sq_off.ring_mask);
  uint32_t *sq_array = (uint32_t *)((char *)ring->sq_ring + p->sq_off.array);
  uint32_t tail = __atomic_load_n(sq_tail, __ATOMIC_ACQUIRE);
  uint32_t idx = tail & *sq_mask;
  struct uk_rkc_iouring_sqe *sqe = &ring->sqes[idx];
  memset(sqe, 0, sizeof *sqe);
  sqe->opcode = UK_RKC_IORING_OP_NOP;
  sqe->fd = -1;
  sqe->user_data = user_data;
  sq_array[idx] = idx;
  __atomic_store_n(sq_tail, tail + 1, __ATOMIC_RELEASE);
  long r = syscall(SYS_io_uring_enter, f->host_fd, 1, 1,
                   UK_RKC_IORING_ENTER_GETEVENTS, NULL, 0);
  if (r < 0) return uk_rkc_fail(ch, errno);
  uint32_t *cq_head = (uint32_t *)((char *)ring->cq_ring + p->cq_off.head);
  uint32_t *cq_tail = (uint32_t *)((char *)ring->cq_ring + p->cq_off.tail);
  uint32_t *cq_mask = (uint32_t *)((char *)ring->cq_ring +
                                   p->cq_off.ring_mask);
  uint32_t head = __atomic_load_n(cq_head, __ATOMIC_ACQUIRE);
  uint32_t ctail = __atomic_load_n(cq_tail, __ATOMIC_ACQUIRE);
  if (head == ctail) return -EAGAIN;
  struct uk_rkc_iouring_cqe *cqes =
      (struct uk_rkc_iouring_cqe *)((char *)ring->cq_ring + p->cq_off.cqes);
  struct uk_rkc_iouring_cqe *cqe = &cqes[head & *cq_mask];
  if (out_user_data) *out_user_data = cqe->user_data;
  int res = cqe->res;
  __atomic_store_n(cq_head, head + 1, __ATOMIC_RELEASE);
  return res;
}

static inline int uk_rkc_iouring_close(struct uk_rkc *ch,
                                       struct uk_rkc_iouring *ring) {
  if (ring->sq_ring && ring->sq_ring != MAP_FAILED)
    munmap(ring->sq_ring, ring->sq_ring_len);
  if (ring->cq_ring && ring->cq_ring != MAP_FAILED)
    munmap(ring->cq_ring, ring->cq_ring_len);
  if (ring->sqes && ring->sqes != MAP_FAILED)
    munmap(ring->sqes, ring->sqes_len);
  ring->sq_ring = ring->cq_ring = NULL;
  ring->sqes = NULL;
  if (ring->guest_fd >= 0) {
    int gfd = ring->guest_fd;
    ring->guest_fd = -1;
    return uk_rkc_close(ch, gfd);
  }
  return 0;
}

/* ---- phase5: foreground process-group switch + process
 * accounting + io_uring read/write SQE ----
 *
 * tcsetpgrp guest view: the guest pgid is resolved to the host
 * pgid through the process ledger (unknown group loud -ESRCH,
 * never guessed) and the real tcsetpgrp runs on the host tty
 * fd. Job-control semantics are the real kernel's: a background
 * group calling tcsetpgrp/tcsetattr without SIGTTOU blocked or
 * ignored is stopped by SIGTTOU; the session leader ignores
 * SIGTTOU to switch foreground back. The wait4 ledger keeps a
 * stopped child alive (phase5 fix above) so the parent can
 * SIGCONT / re-wait it by guest pid.
 *
 * getrusage/times: real kernel accounting for self/children.
 * Values are host truth for the APP process tree (registered:
 * guest-init view does not rescale them; the bus adjudicates
 * presentation). who: 0 = RUSAGE_SELF, -1 = RUSAGE_CHILDREN,
 * anything else loud -EINVAL.
 *
 * io_uring read/write: IORING_OP_READ/WRITE SQE with the guest
 * fd translated to its host fd before submission (bad guest fd
 * loud -EBADF, nothing submitted). Buffer is caller host memory
 * (guest-VA staging is bus/interpreter work, registered).
 * Completion is the real CQE res (bytes moved or -errno);
 * no CQE is -EAGAIN, never a faked completion. On a host where
 * io_uring_setup is seccomp-blocked the setup already failed
 * loud in phase4 shape and these faces stay unproven there. */

static inline int uk_rkc_tcsetpgrp_guest(struct uk_rkc *ch, int gfd,
                                         int guest_pgid) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  int host_pgid = uk_rkc_host_pgid(ch, guest_pgid);
  if (host_pgid < 0) return host_pgid;
  if (tcsetpgrp(f->host_fd, (pid_t)host_pgid) != 0)
    return uk_rkc_fail(ch, errno);
  ch->n_tcsetpgrp++;
  return 0;
}

static inline int uk_rkc_getrusage(struct uk_rkc *ch, int who,
                                   struct rusage *ru) {
  if (!ru) return -EINVAL;
  int host_who;
  if (who == 0) host_who = RUSAGE_SELF;
  else if (who == -1) host_who = RUSAGE_CHILDREN;
  else return -EINVAL;
  if (getrusage(host_who, ru) != 0) return uk_rkc_fail(ch, errno);
  ch->n_rusage++;
  return 0;
}

/* Returns elapsed clock ticks (real times(2)) or -errno. */
static inline long uk_rkc_times(struct uk_rkc *ch, struct tms *t) {
  if (!t) return -EINVAL;
  clock_t r = times(t);
  if (r == (clock_t)-1) return uk_rkc_fail(ch, errno);
  ch->n_rusage++;
  return (long)r;
}

#define UK_RKC_IORING_OP_READ 22
#define UK_RKC_IORING_OP_WRITE 23

static inline int uk_rkc_iouring_rw(struct uk_rkc *ch,
                                    struct uk_rkc_iouring *ring,
                                    int opcode, int guest_fd,
                                    void *buf, unsigned len,
                                    uint64_t off, uint64_t user_data,
                                    uint64_t *out_user_data) {
  if (!ring || !buf) return -EINVAL;
  struct uk_rkc_fd *rf = uk_rkc_lookup(ch, ring->guest_fd);
  if (!rf || rf->kind != UK_RKC_FD_IO_URING) return -EBADF;
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, guest_fd);
  if (!f) return -EBADF;
  struct uk_rkc_iouring_params *p = &ring->params;
  uint32_t *sq_tail = (uint32_t *)((char *)ring->sq_ring + p->sq_off.tail);
  uint32_t *sq_mask = (uint32_t *)((char *)ring->sq_ring +
                                   p->sq_off.ring_mask);
  uint32_t *sq_array = (uint32_t *)((char *)ring->sq_ring + p->sq_off.array);
  uint32_t tail = __atomic_load_n(sq_tail, __ATOMIC_ACQUIRE);
  uint32_t idx = tail & *sq_mask;
  struct uk_rkc_iouring_sqe *sqe = &ring->sqes[idx];
  memset(sqe, 0, sizeof *sqe);
  sqe->opcode = (uint8_t)opcode;
  sqe->fd = f->host_fd; /* guest fd translated before submission */
  sqe->off = off;
  sqe->addr = (uint64_t)(uintptr_t)buf;
  sqe->len = len;
  sqe->user_data = user_data;
  sq_array[idx] = idx;
  __atomic_store_n(sq_tail, tail + 1, __ATOMIC_RELEASE);
  long r = syscall(SYS_io_uring_enter, rf->host_fd, 1, 1,
                   UK_RKC_IORING_ENTER_GETEVENTS, NULL, 0);
  if (r < 0) return uk_rkc_fail(ch, errno);
  uint32_t *cq_head = (uint32_t *)((char *)ring->cq_ring + p->cq_off.head);
  uint32_t *cq_tail = (uint32_t *)((char *)ring->cq_ring + p->cq_off.tail);
  uint32_t *cq_mask = (uint32_t *)((char *)ring->cq_ring +
                                   p->cq_off.ring_mask);
  uint32_t head = __atomic_load_n(cq_head, __ATOMIC_ACQUIRE);
  uint32_t ctail = __atomic_load_n(cq_tail, __ATOMIC_ACQUIRE);
  if (head == ctail) return -EAGAIN;
  struct uk_rkc_iouring_cqe *cqes =
      (struct uk_rkc_iouring_cqe *)((char *)ring->cq_ring + p->cq_off.cqes);
  struct uk_rkc_iouring_cqe *cqe = &cqes[head & *cq_mask];
  if (out_user_data) *out_user_data = cqe->user_data;
  int res = cqe->res;
  __atomic_store_n(cq_head, head + 1, __ATOMIC_RELEASE);
  ch->n_iouring_rw++;
  return res;
}

static inline int uk_rkc_iouring_read(struct uk_rkc *ch,
                                      struct uk_rkc_iouring *ring,
                                      int guest_fd, void *buf,
                                      unsigned len, uint64_t off,
                                      uint64_t user_data,
                                      uint64_t *out_user_data) {
  return uk_rkc_iouring_rw(ch, ring, UK_RKC_IORING_OP_READ, guest_fd,
                           buf, len, off, user_data, out_user_data);
}

static inline int uk_rkc_iouring_write(struct uk_rkc *ch,
                                       struct uk_rkc_iouring *ring,
                                       int guest_fd, const void *buf,
                                       unsigned len, uint64_t off,
                                       uint64_t user_data,
                                       uint64_t *out_user_data) {
  return uk_rkc_iouring_rw(ch, ring, UK_RKC_IORING_OP_WRITE, guest_fd,
                           (void *)buf, len, off, user_data,
                           out_user_data);
}

/* ---- phase6: background job-control termios faces +
 * priority/sched accounting + io_uring fixed files / linked SQE
 *
 * SIGTTIN/SIGTTOU are the real kernel's: a background process
 * group reading its controlling tty is stopped by SIGTTIN, and
 * tcsetattr/tcdrain/tcflush/tcflow from a background group is
 * stopped by SIGTTOU (unless blocked/ignored). This channel adds
 * the remaining termios faces (tcdrain/tcflush/tcflow/tcsendbreak)
 * on guest fds; read/tcsetattr already existed. The gate proves
 * the stop -> foreground switch -> SIGCONT -> completion chain
 * for both signals. After SIGCONT in the foreground the stopped
 * call may complete or return -EINTR (kernel restart semantics);
 * callers retry, the face never fakes success.
 *
 * Priority/sched: guest pid/pgid resolved through the ledger
 * (unknown loud -ESRCH), 0 = self. PRIO_USER has no guest uid
 * ledger yet: id 0 means the host euid, nonzero loud -EINVAL
 * (registered, never guessed). Nice values are host truth for
 * the APP process tree; raising priority may fail loud -EACCES
 * on an unprivileged host, propagated, never clamped.
 *
 * io_uring fixed files: guest fds translated to host fds before
 * IORING_REGISTER_FILES (any bad guest fd loud -EBADF, nothing
 * registered); unregister loud on a dead ring. Linked SQE: a
 * write SQE with IOSQE_IO_LINK chained to a read SQE, both
 * submitted together, both CQEs reaped and matched by user_data;
 * missing CQE is -EAGAIN, never a faked completion. On a
 * seccomp-blocked host these stay loud-form only (registered). */

static inline int uk_rkc_tcdrain(struct uk_rkc *ch, int gfd) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  if (tcdrain(f->host_fd) != 0) return uk_rkc_fail(ch, errno);
  ch->n_termios6++;
  return 0;
}

static inline int uk_rkc_tcflush(struct uk_rkc *ch, int gfd, int queue) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  if (tcflush(f->host_fd, queue) != 0) return uk_rkc_fail(ch, errno);
  ch->n_termios6++;
  return 0;
}

static inline int uk_rkc_tcflow(struct uk_rkc *ch, int gfd, int act) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  if (tcflow(f->host_fd, act) != 0) return uk_rkc_fail(ch, errno);
  ch->n_termios6++;
  return 0;
}

static inline int uk_rkc_tcsendbreak(struct uk_rkc *ch, int gfd,
                                     int dur) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  if (tcsendbreak(f->host_fd, dur) != 0)
    return uk_rkc_fail(ch, errno);
  ch->n_termios6++;
  return 0;
}

/* Resolve a guest pid (0/self/ledger) to a host pid, -ESRCH. */
static inline int uk_rkc_host_pid6(struct uk_rkc *ch, int guest_pid) {
  if (guest_pid == 0 || guest_pid == ch->self_guest_pid)
    return (int)getpid();
  return uk_rkc_host_pid(ch, guest_pid);
}

static inline int uk_rkc_prio_who6(struct uk_rkc *ch, int which,
                                   int guest_id, id_t *host_id) {
  if (which == PRIO_PROCESS) {
    int hp = uk_rkc_host_pid6(ch, guest_id);
    if (hp < 0) return hp;
    *host_id = (id_t)hp;
    return 0;
  }
  if (which == PRIO_PGRP) {
    int hg = uk_rkc_host_pgid(ch, guest_id);
    if (hg < 0) return hg;
    *host_id = (id_t)hg;
    return 0;
  }
  if (which == PRIO_USER) {
    /* phase7 guest uid ledger; unregistered is loud, never guessed */
    for (int i = 0; i < UK_RKC_MAX_ID; i++)
      if (ch->ids[i].alive && ch->ids[i].guest_uid == guest_id) {
        *host_id = (id_t)ch->ids[i].host_uid;
        return 0;
      }
    return -EINVAL;
  }
  return -EINVAL;
}

/* Returns nice value -20..19 or -errno (getpriority may return
 * -1 legitimately; errno is cleared first to tell them apart). */
static inline int uk_rkc_getpriority_guest(struct uk_rkc *ch, int which,
                                           int guest_id) {
  id_t host_id;
  int r = uk_rkc_prio_who6(ch, which, guest_id, &host_id);
  if (r < 0) return r;
  errno = 0;
  int v = getpriority(which, host_id);
  if (v == -1 && errno != 0) return uk_rkc_fail(ch, errno);
  ch->n_prio++;
  return v;
}

static inline int uk_rkc_setpriority_guest(struct uk_rkc *ch, int which,
                                           int guest_id, int prio) {
  id_t host_id;
  int r = uk_rkc_prio_who6(ch, which, guest_id, &host_id);
  if (r < 0) return r;
  if (setpriority(which, host_id, prio) != 0)
    return uk_rkc_fail(ch, errno);
  ch->n_prio++;
  return 0;
}

static inline int uk_rkc_sched_getscheduler_guest(struct uk_rkc *ch,
                                                  int guest_pid) {
  int hp = uk_rkc_host_pid6(ch, guest_pid);
  if (hp < 0) return hp;
  int v = sched_getscheduler((pid_t)hp);
  if (v < 0) return uk_rkc_fail(ch, errno);
  ch->n_sched++;
  return v;
}

static inline int uk_rkc_sched_getparam_guest(
    struct uk_rkc *ch, int guest_pid, struct sched_param *param) {
  if (!param) return -EINVAL;
  int hp = uk_rkc_host_pid6(ch, guest_pid);
  if (hp < 0) return hp;
  if (sched_getparam((pid_t)hp, param) != 0)
    return uk_rkc_fail(ch, errno);
  ch->n_sched++;
  return 0;
}

static inline int uk_rkc_sched_setparam_guest(
    struct uk_rkc *ch, int guest_pid,
    const struct sched_param *param) {
  if (!param) return -EINVAL;
  int hp = uk_rkc_host_pid6(ch, guest_pid);
  if (hp < 0) return hp;
  if (sched_setparam((pid_t)hp, param) != 0)
    return uk_rkc_fail(ch, errno);
  ch->n_sched++;
  return 0;
}

static inline int uk_rkc_sched_getaffinity_guest(struct uk_rkc *ch,
                                                 int guest_pid,
                                                 cpu_set_t *mask) {
  if (!mask) return -EINVAL;
  int hp = uk_rkc_host_pid6(ch, guest_pid);
  if (hp < 0) return hp;
  if (sched_getaffinity((pid_t)hp, sizeof *mask, mask) != 0)
    return uk_rkc_fail(ch, errno);
  ch->n_sched++;
  return CPU_COUNT(mask);
}

static inline int uk_rkc_sched_setaffinity_guest(
    struct uk_rkc *ch, int guest_pid, const cpu_set_t *mask) {
  if (!mask || CPU_COUNT(mask) == 0) return -EINVAL;
  int hp = uk_rkc_host_pid6(ch, guest_pid);
  if (hp < 0) return hp;
  if (sched_setaffinity((pid_t)hp, sizeof *mask, mask) != 0)
    return uk_rkc_fail(ch, errno);
  ch->n_sched++;
  return 0;
}

static inline int uk_rkc_sched_yield(struct uk_rkc *ch) {
  if (sched_yield() != 0) return uk_rkc_fail(ch, errno);
  ch->n_sched++;
  return 0;
}

static inline int uk_rkc_sched_rr_interval_guest(
    struct uk_rkc *ch, int guest_pid, struct timespec *ts) {
  if (!ts) return -EINVAL;
  int hp = uk_rkc_host_pid6(ch, guest_pid);
  if (hp < 0) return hp;
  if (sched_rr_get_interval((pid_t)hp, ts) != 0)
    return uk_rkc_fail(ch, errno);
  ch->n_sched++;
  return 0;
}

#ifndef SYS_io_uring_register
#define SYS_io_uring_register 427
#endif
#define UK_RKC_IORING_REGISTER_FILES 2u
#define UK_RKC_IORING_UNREGISTER_FILES 3u
#define UK_RKC_IOSQE_IO_LINK 4u
#define UK_RKC_IORING_FIXED_MAX 64

struct uk_rkc_iouring_fixed {
  int guest_fds[UK_RKC_IORING_FIXED_MAX];
  int host_fds[UK_RKC_IORING_FIXED_MAX];
  int n;
  int registered;
};

/* Translate every guest fd first; any bad one registers nothing. */
static inline int uk_rkc_iouring_register_files(
    struct uk_rkc *ch, struct uk_rkc_iouring *ring,
    const int *guest_fds, int n, struct uk_rkc_iouring_fixed *fx) {
  if (!ring || !guest_fds || !fx || n <= 0 ||
      n > UK_RKC_IORING_FIXED_MAX)
    return -EINVAL;
  struct uk_rkc_fd *rf = uk_rkc_lookup(ch, ring->guest_fd);
  if (!rf || rf->kind != UK_RKC_FD_IO_URING) return -EBADF;
  memset(fx, 0, sizeof *fx);
  for (int i = 0; i < n; i++) {
    struct uk_rkc_fd *f = uk_rkc_lookup(ch, guest_fds[i]);
    if (!f) return -EBADF;
    fx->guest_fds[i] = guest_fds[i];
    fx->host_fds[i] = f->host_fd;
  }
  fx->n = n;
  long r = syscall(SYS_io_uring_register, rf->host_fd,
                   UK_RKC_IORING_REGISTER_FILES, fx->host_fds,
                   (unsigned)n);
  if (r < 0) return uk_rkc_fail(ch, errno);
  fx->registered = 1;
  ch->n_iouring_fixed++;
  return 0;
}

static inline int uk_rkc_iouring_unregister_files(
    struct uk_rkc *ch, struct uk_rkc_iouring *ring,
    struct uk_rkc_iouring_fixed *fx) {
  if (!ring || !fx || !fx->registered) return -EINVAL;
  struct uk_rkc_fd *rf = uk_rkc_lookup(ch, ring->guest_fd);
  if (!rf || rf->kind != UK_RKC_FD_IO_URING) return -EBADF;
  long r = syscall(SYS_io_uring_register, rf->host_fd,
                   UK_RKC_IORING_UNREGISTER_FILES, NULL, 0u);
  if (r < 0) return uk_rkc_fail(ch, errno);
  fx->registered = 0;
  ch->n_iouring_fixed++;
  return 0;
}

/* Linked write->read chain on one guest fd: SQE0 WRITE with
 * IOSQE_IO_LINK, SQE1 READ; both CQEs reaped, res returned via
 * out params, user_data matched as a set. -EAGAIN if a CQE is
 * missing, -EBADF on a dead ring / bad guest fd (nothing
 * submitted), other -errno loud. */
static inline int uk_rkc_iouring_linked_rw(
    struct uk_rkc *ch, struct uk_rkc_iouring *ring, int guest_fd,
    const void *wbuf, unsigned wlen, void *rbuf, unsigned rlen,
    uint64_t off, uint64_t ud_write, uint64_t ud_read,
    int *out_wres, int *out_rres) {
  if (!ring || !wbuf || !rbuf) return -EINVAL;
  struct uk_rkc_fd *rf = uk_rkc_lookup(ch, ring->guest_fd);
  if (!rf || rf->kind != UK_RKC_FD_IO_URING) return -EBADF;
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, guest_fd);
  if (!f) return -EBADF;
  struct uk_rkc_iouring_params *p = &ring->params;
  uint32_t *sq_tail = (uint32_t *)((char *)ring->sq_ring + p->sq_off.tail);
  uint32_t *sq_mask = (uint32_t *)((char *)ring->sq_ring +
                                   p->sq_off.ring_mask);
  uint32_t *sq_array = (uint32_t *)((char *)ring->sq_ring + p->sq_off.array);
  uint32_t tail = __atomic_load_n(sq_tail, __ATOMIC_ACQUIRE);
  for (int i = 0; i < 2; i++) {
    uint32_t idx = (tail + (uint32_t)i) & *sq_mask;
    struct uk_rkc_iouring_sqe *sqe = &ring->sqes[idx];
    memset(sqe, 0, sizeof *sqe);
    sqe->opcode = (uint8_t)(i == 0 ? UK_RKC_IORING_OP_WRITE
                                   : UK_RKC_IORING_OP_READ);
    sqe->flags = (uint8_t)(i == 0 ? UK_RKC_IOSQE_IO_LINK : 0);
    sqe->fd = f->host_fd; /* guest fd translated before submission */
    sqe->off = off;
    sqe->addr = (uint64_t)(uintptr_t)(i == 0 ? wbuf : rbuf);
    sqe->len = i == 0 ? wlen : rlen;
    sqe->user_data = i == 0 ? ud_write : ud_read;
    sq_array[idx] = idx;
  }
  __atomic_store_n(sq_tail, tail + 2, __ATOMIC_RELEASE);
  long r = syscall(SYS_io_uring_enter, rf->host_fd, 2, 2,
                   UK_RKC_IORING_ENTER_GETEVENTS, NULL, 0);
  if (r < 0) return uk_rkc_fail(ch, errno);
  uint32_t *cq_head = (uint32_t *)((char *)ring->cq_ring + p->cq_off.head);
  uint32_t *cq_tail = (uint32_t *)((char *)ring->cq_ring + p->cq_off.tail);
  uint32_t *cq_mask = (uint32_t *)((char *)ring->cq_ring +
                                   p->cq_off.ring_mask);
  uint32_t head = __atomic_load_n(cq_head, __ATOMIC_ACQUIRE);
  uint32_t ctail = __atomic_load_n(cq_tail, __ATOMIC_ACQUIRE);
  if (ctail - head < 2) return -EAGAIN;
  struct uk_rkc_iouring_cqe *cqes =
      (struct uk_rkc_iouring_cqe *)((char *)ring->cq_ring + p->cq_off.cqes);
  int got_w = 0, got_r = 0;
  for (int i = 0; i < 2; i++) {
    struct uk_rkc_iouring_cqe *cqe = &cqes[(head + (uint32_t)i) & *cq_mask];
    if (cqe->user_data == ud_write) {
      if (out_wres) *out_wres = cqe->res;
      got_w = 1;
    } else if (cqe->user_data == ud_read) {
      if (out_rres) *out_rres = cqe->res;
      got_r = 1;
    }
  }
  __atomic_store_n(cq_head, head + 2, __ATOMIC_RELEASE);
  if (!got_w || !got_r) return -EIO;
  ch->n_iouring_fixed++;
  return 0;
}

/* ---- phase7: guest uid ledger + prlimit/rlimit + realtime
 * sched + io_uring fixed-index SQE + cgroup accounting ---- */

/* Register guest_uid -> host_uid. Re-registering the same guest
 * uid updates its host uid; a full ledger is loud -ENOSPC. The
 * ledger never grants anything: host syscalls still run with the
 * APP process credentials, this only names the guest view. */
static inline int uk_rkc_uid_register(struct uk_rkc *ch, int guest_uid,
                                      int host_uid) {
  if (guest_uid < 0 || host_uid < 0) return -EINVAL;
  int slot = -1;
  for (int i = 0; i < UK_RKC_MAX_ID; i++) {
    if (ch->ids[i].alive && ch->ids[i].guest_uid == guest_uid) {
      ch->ids[i].host_uid = host_uid;
      ch->n_uid++;
      return 0;
    }
    if (!ch->ids[i].alive && slot < 0) slot = i;
  }
  if (slot < 0) return -ENOSPC;
  ch->ids[slot].guest_uid = guest_uid;
  ch->ids[slot].host_uid = host_uid;
  ch->ids[slot].alive = 1;
  ch->n_uid++;
  return 0;
}

static inline int uk_rkc_uid_host(struct uk_rkc *ch, int guest_uid) {
  for (int i = 0; i < UK_RKC_MAX_ID; i++)
    if (ch->ids[i].alive && ch->ids[i].guest_uid == guest_uid)
      return ch->ids[i].host_uid;
  return -EINVAL;
}

static inline int uk_rkc_uid_guest(struct uk_rkc *ch, int host_uid) {
  for (int i = 0; i < UK_RKC_MAX_ID; i++)
    if (ch->ids[i].alive && ch->ids[i].host_uid == host_uid)
      return ch->ids[i].guest_uid;
  return -EINVAL;
}

static inline int uk_rkc_uid_unregister(struct uk_rkc *ch,
                                        int guest_uid) {
  if (guest_uid == ch->self_guest_uid) return -EPERM; /* self stays */
  for (int i = 0; i < UK_RKC_MAX_ID; i++)
    if (ch->ids[i].alive && ch->ids[i].guest_uid == guest_uid) {
      ch->ids[i].alive = 0;
      ch->n_uid++;
      return 0;
    }
  return -EINVAL;
}

static inline int uk_rkc_rlimit_res_ok(int resource) {
  return resource >= 0 && resource < RLIM_NLIMITS;
}

/* prlimit(2) on a guest pid (0/self = this process). Either of
 * new_lim/old_lim may be NULL, not both. Bad resource -EINVAL,
 * unknown guest pid -ESRCH, host denial loud -errno (raising a
 * hard limit without privilege is -EPERM, never clamped). */
static inline int uk_rkc_prlimit_guest(struct uk_rkc *ch, int guest_pid,
                                       int resource,
                                       const struct rlimit *new_lim,
                                       struct rlimit *old_lim) {
  if (!uk_rkc_rlimit_res_ok(resource) || (!new_lim && !old_lim))
    return -EINVAL;
  int hp = uk_rkc_host_pid6(ch, guest_pid);
  if (hp < 0) return hp;
  if (prlimit((pid_t)hp, resource, new_lim, old_lim) != 0)
    return uk_rkc_fail(ch, errno);
  ch->n_rlimit++;
  return 0;
}

static inline int uk_rkc_getrlimit_guest(struct uk_rkc *ch,
                                         int guest_pid, int resource,
                                         struct rlimit *lim) {
  if (!lim) return -EINVAL;
  return uk_rkc_prlimit_guest(ch, guest_pid, resource, NULL, lim);
}

static inline int uk_rkc_setrlimit_guest(struct uk_rkc *ch,
                                         int guest_pid, int resource,
                                         const struct rlimit *lim) {
  if (!lim) return -EINVAL;
  return uk_rkc_prlimit_guest(ch, guest_pid, resource, lim, NULL);
}

/* sched_setscheduler realtime face. Policy pre-validated; a host
 * denial (no CAP_SYS_NICE / RLIMIT_RTPRIO) is loud -EPERM and
 * counted, never silently downgraded to SCHED_OTHER. */
static inline int uk_rkc_sched_setscheduler_guest(
    struct uk_rkc *ch, int guest_pid, int policy,
    const struct sched_param *param) {
  if (!param) return -EINVAL;
#ifdef SCHED_DEADLINE
  if (policy != SCHED_OTHER && policy != SCHED_FIFO &&
      policy != SCHED_RR && policy != SCHED_BATCH &&
      policy != SCHED_IDLE && policy != SCHED_DEADLINE)
    return -EINVAL;
#else
  if (policy != SCHED_OTHER && policy != SCHED_FIFO &&
      policy != SCHED_RR && policy != SCHED_BATCH &&
      policy != SCHED_IDLE)
    return -EINVAL;
#endif
  int hp = uk_rkc_host_pid6(ch, guest_pid);
  if (hp < 0) return hp;
  if (sched_setscheduler((pid_t)hp, policy, param) != 0)
    return uk_rkc_fail(ch, errno);
  ch->n_sched++;
  return 0;
}

static inline int uk_rkc_sched_priority_range(struct uk_rkc *ch,
                                              int policy, int *lo,
                                              int *hi) {
  if (!lo || !hi) return -EINVAL;
  int a = sched_get_priority_min(policy);
  if (a < 0) return uk_rkc_fail(ch, errno);
  int b = sched_get_priority_max(policy);
  if (b < 0) return uk_rkc_fail(ch, errno);
  *lo = a;
  *hi = b;
  ch->n_sched++;
  return 0;
}

#define UK_RKC_IOSQE_FIXED_FILE 1u

/* Fixed-index write->read chain: SQEs carry IOSQE_FIXED_FILE and
 * fd = fixed index into the phase6 registered table, no host fd
 * in the SQE. Unregistered table / bad index loud -EINVAL, dead
 * ring -EBADF (nothing submitted); missing CQE -EAGAIN. */
static inline int uk_rkc_iouring_fixed_rw(
    struct uk_rkc *ch, struct uk_rkc_iouring *ring,
    const struct uk_rkc_iouring_fixed *fx, int fixed_index,
    const void *wbuf, unsigned wlen, void *rbuf, unsigned rlen,
    uint64_t off, uint64_t ud_write, uint64_t ud_read,
    int *out_wres, int *out_rres) {
  if (!ring || !fx || !wbuf || !rbuf) return -EINVAL;
  if (!fx->registered || fixed_index < 0 || fixed_index >= fx->n)
    return -EINVAL;
  struct uk_rkc_fd *rf = uk_rkc_lookup(ch, ring->guest_fd);
  if (!rf || rf->kind != UK_RKC_FD_IO_URING) return -EBADF;
  struct uk_rkc_iouring_params *p = &ring->params;
  uint32_t *sq_tail = (uint32_t *)((char *)ring->sq_ring + p->sq_off.tail);
  uint32_t *sq_mask = (uint32_t *)((char *)ring->sq_ring +
                                   p->sq_off.ring_mask);
  uint32_t *sq_array = (uint32_t *)((char *)ring->sq_ring + p->sq_off.array);
  uint32_t tail = __atomic_load_n(sq_tail, __ATOMIC_ACQUIRE);
  for (int i = 0; i < 2; i++) {
    uint32_t idx = (tail + (uint32_t)i) & *sq_mask;
    struct uk_rkc_iouring_sqe *sqe = &ring->sqes[idx];
    memset(sqe, 0, sizeof *sqe);
    sqe->opcode = (uint8_t)(i == 0 ? UK_RKC_IORING_OP_WRITE
                                   : UK_RKC_IORING_OP_READ);
    sqe->flags = (uint8_t)(UK_RKC_IOSQE_FIXED_FILE |
                           (i == 0 ? UK_RKC_IOSQE_IO_LINK : 0));
    sqe->fd = fixed_index; /* fixed-table index, not a host fd */
    sqe->off = off;
    sqe->addr = (uint64_t)(uintptr_t)(i == 0 ? wbuf : rbuf);
    sqe->len = i == 0 ? wlen : rlen;
    sqe->user_data = i == 0 ? ud_write : ud_read;
    sq_array[idx] = idx;
  }
  __atomic_store_n(sq_tail, tail + 2, __ATOMIC_RELEASE);
  long r = syscall(SYS_io_uring_enter, rf->host_fd, 2, 2,
                   UK_RKC_IORING_ENTER_GETEVENTS, NULL, 0);
  if (r < 0) return uk_rkc_fail(ch, errno);
  uint32_t *cq_head = (uint32_t *)((char *)ring->cq_ring + p->cq_off.head);
  uint32_t *cq_tail = (uint32_t *)((char *)ring->cq_ring + p->cq_off.tail);
  uint32_t *cq_mask = (uint32_t *)((char *)ring->cq_ring +
                                   p->cq_off.ring_mask);
  uint32_t head = __atomic_load_n(cq_head, __ATOMIC_ACQUIRE);
  uint32_t ctail = __atomic_load_n(cq_tail, __ATOMIC_ACQUIRE);
  if (ctail - head < 2) return -EAGAIN;
  struct uk_rkc_iouring_cqe *cqes =
      (struct uk_rkc_iouring_cqe *)((char *)ring->cq_ring + p->cq_off.cqes);
  int got_w = 0, got_r = 0;
  for (int i = 0; i < 2; i++) {
    struct uk_rkc_iouring_cqe *cqe = &cqes[(head + (uint32_t)i) & *cq_mask];
    if (cqe->user_data == ud_write) {
      if (out_wres) *out_wres = cqe->res;
      got_w = 1;
    } else if (cqe->user_data == ud_read) {
      if (out_rres) *out_rres = cqe->res;
      got_r = 1;
    }
  }
  __atomic_store_n(cq_head, head + 2, __ATOMIC_RELEASE);
  if (!got_w || !got_r) return -EIO;
  ch->n_iouring_fixed++;
  return 0;
}

/* cgroup accounting face: host /proc/self/cgroup verbatim. This
 * is the APP process's real cgroup (host view, registered
 * divergence from any guest cgroup view); read failure loud. */
static inline int uk_rkc_cgroup_self(struct uk_rkc *ch, char *buf,
                                     size_t cap) {
  if (!buf || cap < 2) return -EINVAL;
  int fd = open("/proc/self/cgroup", O_RDONLY | O_CLOEXEC);
  if (fd < 0) return uk_rkc_fail(ch, errno);
  ssize_t n = read(fd, buf, cap - 1);
  int e = errno;
  close(fd);
  if (n < 0) return uk_rkc_fail(ch, e);
  buf[n] = '\0';
  ch->n_cgroup++;
  return (int)n;
}

/* ---- phase8: guest gid ledger + groups/chown translation +
 * hard-limit raise face + RTPRIO accounting + cgroup guest
 * view ---- */

/* Mirror of the phase7 uid ledger for groups. Names the guest
 * view only; host syscalls still run with APP credentials. */
static inline int uk_rkc_gid_register(struct uk_rkc *ch, int guest_gid,
                                      int host_gid) {
  if (guest_gid < 0 || host_gid < 0) return -EINVAL;
  int slot = -1;
  for (int i = 0; i < UK_RKC_MAX_ID; i++) {
    if (ch->gids[i].alive && ch->gids[i].guest_gid == guest_gid) {
      ch->gids[i].host_gid = host_gid;
      ch->n_gid++;
      return 0;
    }
    if (!ch->gids[i].alive && slot < 0) slot = i;
  }
  if (slot < 0) return -ENOSPC;
  ch->gids[slot].guest_gid = guest_gid;
  ch->gids[slot].host_gid = host_gid;
  ch->gids[slot].alive = 1;
  ch->n_gid++;
  return 0;
}

static inline int uk_rkc_gid_host(struct uk_rkc *ch, int guest_gid) {
  for (int i = 0; i < UK_RKC_MAX_ID; i++)
    if (ch->gids[i].alive && ch->gids[i].guest_gid == guest_gid)
      return ch->gids[i].host_gid;
  return -EINVAL;
}

static inline int uk_rkc_gid_guest(struct uk_rkc *ch, int host_gid) {
  for (int i = 0; i < UK_RKC_MAX_ID; i++)
    if (ch->gids[i].alive && ch->gids[i].host_gid == host_gid)
      return ch->gids[i].guest_gid;
  return -EINVAL;
}

static inline int uk_rkc_gid_unregister(struct uk_rkc *ch,
                                        int guest_gid) {
  if (guest_gid == ch->self_guest_gid) return -EPERM;
  for (int i = 0; i < UK_RKC_MAX_ID; i++)
    if (ch->gids[i].alive && ch->gids[i].guest_gid == guest_gid) {
      ch->gids[i].alive = 0;
      ch->n_gid++;
      return 0;
    }
  return -EINVAL;
}

/* Supplementary groups in guest view: every host gid must be in
 * the ledger first; an unregistered host gid is loud -EINVAL,
 * never passed through raw (that would leak the host view) and
 * never guessed. Returns count, or -errno. cap too small is
 * -ENOSPC with nothing written beyond cap. */
static inline int uk_rkc_groups_guest(struct uk_rkc *ch,
                                      int *guest_gids, int cap) {
  if (cap < 0 || (cap > 0 && !guest_gids)) return -EINVAL;
  gid_t host[128];
  int n = getgroups(128, host);
  if (n < 0) return uk_rkc_fail(ch, errno);
  if (n > cap) return -ENOSPC;
  for (int i = 0; i < n; i++) {
    int g = uk_rkc_gid_guest(ch, (int)host[i]);
    if (g < 0) return -EINVAL;
    guest_gids[i] = g;
  }
  ch->n_gid++;
  return n;
}

/* fchown in guest ids (-1 = keep, either side). Unregistered
 * guest uid/gid loud -EINVAL before any host call; host denial
 * loud -errno. Ledger translation only, no credential change. */
static inline int uk_rkc_fchown_guest(struct uk_rkc *ch, int gfd,
                                      int guest_uid, int guest_gid) {
  struct uk_rkc_fd *f = uk_rkc_lookup(ch, gfd);
  if (!f) return -EBADF;
  uid_t hu = (uid_t)-1;
  gid_t hg = (gid_t)-1;
  if (guest_uid != -1) {
    int h = uk_rkc_uid_host(ch, guest_uid);
    if (h < 0) return -EINVAL;
    hu = (uid_t)h;
  }
  if (guest_gid != -1) {
    int h = uk_rkc_gid_host(ch, guest_gid);
    if (h < 0) return -EINVAL;
    hg = (gid_t)h;
  }
  if (fchown(f->host_fd, hu, hg) != 0) return uk_rkc_fail(ch, errno);
  ch->n_gid++;
  return 0;
}

/* Hard-limit raise face for the bus: attempt exactly the
 * requested (cur,max); success is verified by readback equality,
 * denial verifies the old limit is untouched. A clamped or
 * partially applied result is -EIO, never reported as success.
 * cur>max is -EINVAL before any host call. Privileged hosts
 * (CAP_SYS_RESOURCE) may succeed; unprivileged denial is loud
 * -EPERM. Either outcome is exact, neither is faked. */
static inline int uk_rkc_prlimit_hard_set_guest(
    struct uk_rkc *ch, int guest_pid, int resource,
    const struct rlimit *want) {
  if (!want || !uk_rkc_rlimit_res_ok(resource)) return -EINVAL;
  if (want->rlim_cur > want->rlim_max) return -EINVAL;
  struct rlimit before;
  int r = uk_rkc_prlimit_guest(ch, guest_pid, resource, NULL, &before);
  if (r < 0) return r;
  r = uk_rkc_prlimit_guest(ch, guest_pid, resource, want, NULL);
  struct rlimit after;
  int r2 = uk_rkc_prlimit_guest(ch, guest_pid, resource, NULL, &after);
  if (r2 < 0) return r2;
  ch->n_hardlimit++;
  if (r == 0)
    return (after.rlim_cur == want->rlim_cur &&
            after.rlim_max == want->rlim_max) ? 0 : -EIO;
  if (after.rlim_cur != before.rlim_cur ||
      after.rlim_max != before.rlim_max)
    return -EIO; /* denial must not half-apply */
  return r;
}

/* RLIMIT_RTPRIO accounting: the ceiling that decides whether
 * the phase7 realtime sched face can succeed unprivileged.
 * Read-only ledger face, values are host truth. */
static inline int uk_rkc_rtprio_account(struct uk_rkc *ch,
                                        int guest_pid,
                                        struct rlimit *lim) {
#ifdef RLIMIT_RTPRIO
  return uk_rkc_getrlimit_guest(ch, guest_pid, RLIMIT_RTPRIO, lim);
#else
  (void)ch; (void)guest_pid; (void)lim;
  return -ENOSYS;
#endif
}

/* cgroup guest view: parse /proc/self/cgroup text. The unified
 * (v2) line "0::/host/path" maps to guest "/" - the APP process
 * cgroup is the guest root cgroup; the host path is registered
 * separately, never presented as a guest path. v1 lines are
 * counted with controllers of the first v1 line recorded.
 * Malformed text is loud -EINVAL, no partial view. */
struct uk_rkc_cgroup_view {
  int unified;         /* v2 line present */
  int n_hierarchies;   /* total lines parsed */
  char guest_path[UK_RKC_GUEST_PATH_MAX];
  char host_path[UK_RKC_HOST_PATH_MAX];
  char controllers[256]; /* first v1 line controllers, or "" */
};

static inline int uk_rkc_cgroup_parse(struct uk_rkc *ch,
                                      const char *text,
                                      struct uk_rkc_cgroup_view *v) {
  if (!text || !*text || !v) return -EINVAL;
  memset(v, 0, sizeof *v);
  const char *p = text;
  while (*p) {
    const char *eol = strchr(p, '\n');
    size_t len = eol ? (size_t)(eol - p) : strlen(p);
    if (len == 0) return -EINVAL;
    const char *c1 = memchr(p, ':', len);
    if (!c1) return -EINVAL;
    const char *c2 = memchr(c1 + 1, ':', len - (size_t)(c1 + 1 - p));
    if (!c2) return -EINVAL;
    /* hierarchy id must be decimal */
    if (c1 == p) return -EINVAL;
    for (const char *q = p; q < c1; q++)
      if (*q < '0' || *q > '9') return -EINVAL;
    const char *path = c2 + 1;
    size_t plen = len - (size_t)(path - p);
    if (plen == 0 || path[0] != '/') return -EINVAL;
    v->n_hierarchies++;
    int is_unified = (c1 - p == 1 && p[0] == '0' && c2 == c1 + 1);
    if (is_unified) {
      if (plen + 1 > sizeof v->host_path) return -ENAMETOOLONG;
      memcpy(v->host_path, path, plen);
      v->host_path[plen] = '\0';
      strcpy(v->guest_path, "/");
      v->unified = 1;
    } else if (!v->controllers[0]) {
      size_t clen = (size_t)(c2 - (c1 + 1));
      if (clen == 0 || clen + 1 > sizeof v->controllers)
        return -EINVAL;
      memcpy(v->controllers, c1 + 1, clen);
      v->controllers[clen] = '\0';
    }
    p = eol ? eol + 1 : p + len;
  }
  if (v->n_hierarchies == 0) return -EINVAL;
  if (!v->unified) { /* v1-only: guest root, host path unregistered */
    strcpy(v->guest_path, "/");
    v->host_path[0] = '\0';
  }
  ch->n_cgroup_view++;
  return 0;
}

static inline int uk_rkc_cgroup_guest_view(
    struct uk_rkc *ch, struct uk_rkc_cgroup_view *v) {
  char buf[2048];
  int n = uk_rkc_cgroup_self(ch, buf, sizeof buf);
  if (n < 0) return n;
  return uk_rkc_cgroup_parse(ch, buf, v);
}

/* ---- phase9: setgroups guest face + cgroup v2 writable-
 * subtree probe + RLIMIT_NPROC/fork-ledger reconciliation ---- */

/* getgid/getegid in guest view: the host gid must be in the
 * phase8 ledger first; unregistered is loud -EINVAL, the host
 * view is never passed through raw. */
static inline int uk_rkc_getgid_guest(struct uk_rkc *ch) {
  return uk_rkc_gid_guest(ch, (int)getgid());
}

static inline int uk_rkc_getegid_guest(struct uk_rkc *ch) {
  return uk_rkc_gid_guest(ch, (int)getegid());
}

/* setgroups in guest gids, linked to the phase8 ledger: every
 * guest gid is translated before any host call, so an
 * unregistered guest gid is loud -EINVAL with the host group
 * set untouched (no half-apply). n=0 clears (list may be
 * NULL). Host denial (unprivileged APP process) is loud
 * -errno and counted, never clamped to a subset. This changes
 * the calling process's real supplementary groups; callers
 * that must not disturb the leader fork first. The ledger
 * only names the guest view, it grants no privilege. */
#define UK_RKC_MAX_SETGROUPS 128
static inline int uk_rkc_setgroups_guest(struct uk_rkc *ch,
                                         const int *guest_gids,
                                         int n) {
  if (n < 0 || n > UK_RKC_MAX_SETGROUPS) return -EINVAL;
  if (n > 0 && !guest_gids) return -EINVAL;
  gid_t host[UK_RKC_MAX_SETGROUPS];
  for (int i = 0; i < n; i++) {
    int h = uk_rkc_gid_host(ch, guest_gids[i]);
    if (h < 0) return -EINVAL; /* nothing applied yet */
    host[i] = (gid_t)h;
  }
  if (setgroups((size_t)n, host) != 0)
    return uk_rkc_fail(ch, errno);
  ch->n_setgroups++;
  return 0;
}

/* cgroup v2 mount point from /proc/mounts text: first cgroup2
 * line wins, mount field octal escapes (\040 space etc.) are
 * unescaped. No cgroup2 line is loud -ENOENT (v1-only or no
 * cgroupfs: the guest hierarchy face does not exist here,
 * never invented). */
static inline int uk_rkc_cgroup_mount_parse(struct uk_rkc *ch,
                                            const char *text,
                                            char *mount, size_t cap) {
  (void)ch;
  if (!text || !mount || cap < 2) return -EINVAL;
  const char *p = text;
  while (*p) {
    const char *eol = strchr(p, '\n');
    size_t len = eol ? (size_t)(eol - p) : strlen(p);
    /* fields: source mount fstype ... */
    const char *f[3];
    size_t fl[3];
    const char *q = p, *end = p + len;
    int nf = 0;
    while (nf < 3 && q < end) {
      while (q < end && *q == ' ') q++;
      if (q >= end) break;
      f[nf] = q;
      while (q < end && *q != ' ') q++;
      fl[nf] = (size_t)(q - f[nf]);
      nf++;
    }
    if (nf == 3 && fl[2] == 7 && !memcmp(f[2], "cgroup2", 7)) {
      size_t o = 0;
      for (size_t i = 0; i < fl[1]; i++) {
        char c = f[1][i];
        if (c == '\\' && i + 3 < fl[1] && f[1][i + 1] >= '0' &&
            f[1][i + 1] <= '7' && f[1][i + 2] >= '0' &&
            f[1][i + 2] <= '7' && f[1][i + 3] >= '0' &&
            f[1][i + 3] <= '7') {
          c = (char)(((f[1][i + 1] - '0') << 6) |
                     ((f[1][i + 2] - '0') << 3) |
                     (f[1][i + 3] - '0'));
          i += 3;
        }
        if (o + 1 >= cap) return -ENAMETOOLONG;
        mount[o++] = c;
      }
      mount[o] = '\0';
      if (mount[0] != '/') return -EINVAL;
      return 0;
    }
    p = eol ? eol + 1 : p + len;
  }
  return -ENOENT;
}

/* Writable-subtree probe for a future guest cgroup hierarchy:
 * PROBE ONLY - no child cgroup is created, no limit is
 * written, nothing is moved. Reports whether the APP
 * process's own unified cgroup directory (mount + host_path
 * from the phase8 guest view) and its cgroup.subtree_control
 * / cgroup.procs files are writable by this process, which is
 * what child creation would need. create_child_would mirrors
 * dir_writable as a probe result, not a created hierarchy.
 * No cgroup2 mount is loud -ENOENT with mount_found=0. */
struct uk_rkc_cgroup_probe9 {
  int mount_found;
  int unified;
  char mount[UK_RKC_HOST_PATH_MAX];
  char host_path[UK_RKC_HOST_PATH_MAX]; /* own cgroup under mount */
  char guest_path[UK_RKC_GUEST_PATH_MAX];
  int dir_writable;
  int subtree_control_writable;
  int procs_writable;
  int create_child_would; /* probe inference only, nothing made */
  char controllers[256];  /* cgroup.controllers content, or "" */
};

static inline int uk_rkc_cgroup_probe(struct uk_rkc *ch,
                                      struct uk_rkc_cgroup_probe9 *out) {
  if (!out) return -EINVAL;
  memset(out, 0, sizeof *out);
  /* stream /proc/mounts line by line: a fixed buffer truncates
   * on hosts with many mounts and the cgroup2 line falls off
   * the end (probed phase9), which would fake -ENOENT. */
  FILE *mf = fopen("/proc/mounts", "r");
  if (!mf) return uk_rkc_fail(ch, errno);
  char *line = NULL;
  size_t line_cap = 0;
  int rc = -ENOENT;
  while (getline(&line, &line_cap, mf) > 0) {
    rc = uk_rkc_cgroup_mount_parse(ch, line, out->mount,
                                   sizeof out->mount);
    if (rc == 0) break;
    if (rc != -ENOENT) break;
  }
  free(line);
  fclose(mf);
  if (rc < 0) return rc; /* -ENOENT: no unified hierarchy here */
  out->mount_found = 1;
  struct uk_rkc_cgroup_view v;
  rc = uk_rkc_cgroup_guest_view(ch, &v);
  if (rc < 0) return rc;
  out->unified = v.unified;
  snprintf(out->host_path, sizeof out->host_path, "%s",
           v.host_path[0] ? v.host_path : "/");
  snprintf(out->guest_path, sizeof out->guest_path, "%s",
           v.guest_path);
  char dir[UK_RKC_HOST_PATH_MAX];
  if (!strcmp(out->host_path, "/")) {
    snprintf(dir, sizeof dir, "%s", out->mount);
  } else {
    size_t ml = strlen(out->mount), hl = strlen(out->host_path);
    if (ml + hl + 1 > sizeof dir) return -ENAMETOOLONG;
    memcpy(dir, out->mount, ml);
    memcpy(dir + ml, out->host_path, hl + 1);
  }
  out->dir_writable = access(dir, W_OK | X_OK) == 0;
  char path[UK_RKC_HOST_PATH_MAX + 64];
  snprintf(path, sizeof path, "%s/cgroup.subtree_control", dir);
  out->subtree_control_writable = access(path, W_OK) == 0;
  snprintf(path, sizeof path, "%s/cgroup.procs", dir);
  out->procs_writable = access(path, W_OK) == 0;
  out->create_child_would = out->dir_writable;
  snprintf(path, sizeof path, "%s/cgroup.controllers", dir);
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd >= 0) {
    ssize_t m = read(fd, out->controllers,
                     sizeof out->controllers - 1);
    close(fd);
    if (m > 0) {
      out->controllers[m] = '\0';
      while (m > 0 && (out->controllers[m - 1] == '\n' ||
                       out->controllers[m - 1] == ' '))
        out->controllers[--m] = '\0';
    }
  }
  ch->n_cgroup_probe++;
  return 0;
}

/* Child cgroup name assessment for the future hierarchy face:
 * single component, not "."/"..", no '/', not in the reserved
 * cgroup.* namespace. Assessment only, creates nothing. */
static inline int uk_rkc_cgroup_child_name_check(struct uk_rkc *ch,
                                                 const char *name) {
  (void)ch;
  if (!name || !*name) return -EINVAL;
  if (!strcmp(name, ".") || !strcmp(name, "..")) return -EINVAL;
  if (strchr(name, '/')) return -EINVAL;
  if (!strncmp(name, "cgroup.", 7)) return -EINVAL;
  if (strlen(name) > 255) return -ENAMETOOLONG;
  return 0;
}

/* RLIMIT_NPROC accounting reconciled with the fork ledger:
 * the limit is host truth for the guest pid; fork_total is
 * this channel's fork count, procs_recorded/alive are the
 * process-table rows. Invariant alive <= recorded <=
 * fork_total (a full table records fewer rows than forks,
 * never more). Read-only face, nothing is clamped. */
struct uk_rkc_nproc_account {
  struct rlimit lim;
  uint64_t fork_total;
  int procs_alive;
  int procs_recorded;
  int next_guest_pid;
};

static inline int uk_rkc_nproc_account(
    struct uk_rkc *ch, int guest_pid,
    struct uk_rkc_nproc_account *out) {
  if (!out) return -EINVAL;
#ifdef RLIMIT_NPROC
  int rc = uk_rkc_getrlimit_guest(ch, guest_pid, RLIMIT_NPROC,
                                  &out->lim);
  if (rc < 0) return rc;
#else
  (void)guest_pid;
  return -ENOSYS;
#endif
  out->fork_total = ch->n_fork;
  out->procs_alive = 0;
  out->procs_recorded = 0;
  for (int i = 0; i < UK_RKC_MAX_PROC; i++) {
    if (ch->procs[i].host_pid > 0) {
      out->procs_recorded++;
      if (ch->procs[i].alive) out->procs_alive++;
    }
  }
  out->next_guest_pid = ch->next_guest_pid;
  ch->n_nproc++;
  return 0;
}

/* ---- phase10: setuid/setgid family guest face + cgroup v2
 * child true create/read-limit/remove ---- */

/* getuid/geteuid in guest view: host uid must be in the phase7
 * ledger first; unregistered is loud -EINVAL, never raw host. */
static inline int uk_rkc_getuid_guest(struct uk_rkc *ch) {
  return uk_rkc_uid_guest(ch, (int)getuid());
}

static inline int uk_rkc_geteuid_guest(struct uk_rkc *ch) {
  return uk_rkc_uid_guest(ch, (int)geteuid());
}

/* Translate one set*id argument: -1 is the keep-unchanged form
 * only where allow_keep (setreuid/setresuid family); plain
 * setuid/setgid take no -1. Anything below -1, or an
 * unregistered guest id, is loud -EINVAL before any host call,
 * so credentials are never half-changed. */
static inline int uk_rkc_id_arg10(int host_or_err, int guest_id,
                                  int allow_keep) {
  if (guest_id == -1 && allow_keep) return -1;
  if (guest_id < 0) return -EINVAL;
  return host_or_err; /* ledger lookup result, may be -EINVAL */
}

static inline int uk_rkc_setuid_guest(struct uk_rkc *ch,
                                      int guest_uid) {
  int h = uk_rkc_id_arg10(guest_uid < 0 ? -EINVAL
                                        : uk_rkc_uid_host(ch, guest_uid),
                          guest_uid, 0);
  if (h < 0) return -EINVAL;
  if (setuid((uid_t)h) != 0) return uk_rkc_fail(ch, errno);
  ch->n_setid++;
  return 0;
}

static inline int uk_rkc_setgid_guest(struct uk_rkc *ch,
                                      int guest_gid) {
  int h = uk_rkc_id_arg10(guest_gid < 0 ? -EINVAL
                                        : uk_rkc_gid_host(ch, guest_gid),
                          guest_gid, 0);
  if (h < 0) return -EINVAL;
  if (setgid((gid_t)h) != 0) return uk_rkc_fail(ch, errno);
  ch->n_setid++;
  return 0;
}

/* setreuid/setregid in guest ids: both halves translated
 * before the host call (-1 keeps that half). Host denial
 * (regaining a dropped id without privilege) is loud -errno
 * and counted, never clamped to the current id. This changes
 * the calling process's real credentials; fork first when the
 * leader must not be disturbed. The ledgers only name the
 * guest view, they grant no privilege: this is the APP
 * process dropping/keeping its own ids, not host root. */
static inline int uk_rkc_setreuid_guest(struct uk_rkc *ch,
                                        int guest_ruid,
                                        int guest_euid) {
  int hr = uk_rkc_id_arg10(
      guest_ruid < 0 ? -EINVAL : uk_rkc_uid_host(ch, guest_ruid),
      guest_ruid, 1);
  int he = uk_rkc_id_arg10(
      guest_euid < 0 ? -EINVAL : uk_rkc_uid_host(ch, guest_euid),
      guest_euid, 1);
  if (hr < -1 || he < -1) return -EINVAL;
  if (setreuid((uid_t)hr, (uid_t)he) != 0)
    return uk_rkc_fail(ch, errno);
  ch->n_setid++;
  return 0;
}

static inline int uk_rkc_setregid_guest(struct uk_rkc *ch,
                                        int guest_rgid,
                                        int guest_egid) {
  int hr = uk_rkc_id_arg10(
      guest_rgid < 0 ? -EINVAL : uk_rkc_gid_host(ch, guest_rgid),
      guest_rgid, 1);
  int he = uk_rkc_id_arg10(
      guest_egid < 0 ? -EINVAL : uk_rkc_gid_host(ch, guest_egid),
      guest_egid, 1);
  if (hr < -1 || he < -1) return -EINVAL;
  if (setregid((gid_t)hr, (gid_t)he) != 0)
    return uk_rkc_fail(ch, errno);
  ch->n_setid++;
  return 0;
}

static inline int uk_rkc_setresuid_guest(struct uk_rkc *ch,
                                         int guest_ruid,
                                         int guest_euid,
                                         int guest_suid) {
  int hr = uk_rkc_id_arg10(
      guest_ruid < 0 ? -EINVAL : uk_rkc_uid_host(ch, guest_ruid),
      guest_ruid, 1);
  int he = uk_rkc_id_arg10(
      guest_euid < 0 ? -EINVAL : uk_rkc_uid_host(ch, guest_euid),
      guest_euid, 1);
  int hs = uk_rkc_id_arg10(
      guest_suid < 0 ? -EINVAL : uk_rkc_uid_host(ch, guest_suid),
      guest_suid, 1);
  if (hr < -1 || he < -1 || hs < -1) return -EINVAL;
  if (setresuid((uid_t)hr, (uid_t)he, (uid_t)hs) != 0)
    return uk_rkc_fail(ch, errno);
  ch->n_setid++;
  return 0;
}

static inline int uk_rkc_setresgid_guest(struct uk_rkc *ch,
                                         int guest_rgid,
                                         int guest_egid,
                                         int guest_sgid) {
  int hr = uk_rkc_id_arg10(
      guest_rgid < 0 ? -EINVAL : uk_rkc_gid_host(ch, guest_rgid),
      guest_rgid, 1);
  int he = uk_rkc_id_arg10(
      guest_egid < 0 ? -EINVAL : uk_rkc_gid_host(ch, guest_egid),
      guest_egid, 1);
  int hs = uk_rkc_id_arg10(
      guest_sgid < 0 ? -EINVAL : uk_rkc_gid_host(ch, guest_sgid),
      guest_sgid, 1);
  if (hr < -1 || he < -1 || hs < -1) return -EINVAL;
  if (setresgid((gid_t)hr, (gid_t)he, (gid_t)hs) != 0)
    return uk_rkc_fail(ch, errno);
  ch->n_setid++;
  return 0;
}

/* getresuid/getresgid in guest view: every host id must be in
 * the ledger; an unregistered one is loud -EINVAL with no
 * output written (register the drop target before dropping). */
static inline int uk_rkc_getresuid_guest(struct uk_rkc *ch, int *gr,
                                         int *ge, int *gs) {
  if (!gr || !ge || !gs) return -EINVAL;
  uid_t r, e, s;
  if (getresuid(&r, &e, &s) != 0) return uk_rkc_fail(ch, errno);
  int vr = uk_rkc_uid_guest(ch, (int)r);
  int ve = uk_rkc_uid_guest(ch, (int)e);
  int vs = uk_rkc_uid_guest(ch, (int)s);
  if (vr < 0 || ve < 0 || vs < 0) return -EINVAL;
  *gr = vr;
  *ge = ve;
  *gs = vs;
  return 0;
}

static inline int uk_rkc_getresgid_guest(struct uk_rkc *ch, int *gr,
                                         int *ge, int *gs) {
  if (!gr || !ge || !gs) return -EINVAL;
  gid_t r, e, s;
  if (getresgid(&r, &e, &s) != 0) return uk_rkc_fail(ch, errno);
  int vr = uk_rkc_gid_guest(ch, (int)r);
  int ve = uk_rkc_gid_guest(ch, (int)e);
  int vs = uk_rkc_gid_guest(ch, (int)s);
  if (vr < 0 || ve < 0 || vs < 0) return -EINVAL;
  *gr = vr;
  *ge = ve;
  *gs = vs;
  return 0;
}

/* Own unified cgroup directory (mount + host_path), shared by
 * the phase10 child faces. -ENOENT when no cgroup2 hierarchy. */
static inline int uk_rkc_cgroup_own_dir10(struct uk_rkc *ch,
                                          char *dir, size_t cap) {
  struct uk_rkc_cgroup_probe9 cp;
  int rc = uk_rkc_cgroup_probe(ch, &cp);
  if (rc < 0) return rc;
  int n;
  if (!strcmp(cp.host_path, "/"))
    n = snprintf(dir, cap, "%s", cp.mount);
  else
    n = snprintf(dir, cap, "%s%s", cp.mount, cp.host_path);
  if (n < 0 || (size_t)n >= cap) return -ENAMETOOLONG;
  return 0;
}

static inline int uk_rkc_cgroup_child_path10(struct uk_rkc *ch,
                                             const char *name,
                                             char *path, size_t cap) {
  int rc = uk_rkc_cgroup_child_name_check(ch, name);
  if (rc < 0) return rc;
  char dir[UK_RKC_HOST_PATH_MAX];
  rc = uk_rkc_cgroup_own_dir10(ch, dir, sizeof dir);
  if (rc < 0) return rc;
  int n = snprintf(path, cap, "%s/%s", dir, name);
  if (n < 0 || (size_t)n >= cap) return -ENAMETOOLONG;
  return 0;
}

/* True child cgroup creation under the APP process's own
 * unified cgroup, where that directory is writable (phase9
 * probe). Unwritable / read-only / no hierarchy is loud
 * -errno and nothing is created; an existing child is loud
 * -EEXIST, never adopted silently. No process is moved in.
 * On Android the APP cgroup is usually not writable, so the
 * loud-denial face is the expected on-device outcome until
 * proven otherwise; this host's writable root cgroup proves
 * only the mechanism. Caller must remove the child. */
static inline int uk_rkc_cgroup_child_create(struct uk_rkc *ch,
                                             const char *name,
                                             char *out_path,
                                             size_t cap) {
  if (!out_path || cap < 2) return -EINVAL;
  char path[UK_RKC_HOST_PATH_MAX + 288];
  int rc = uk_rkc_cgroup_child_path10(ch, name, path, sizeof path);
  if (rc < 0) return rc;
  if (mkdir(path, 0755) != 0) return uk_rkc_fail(ch, errno);
  /* verify it is a real cgroup dir, not a plain directory */
  char procs[UK_RKC_HOST_PATH_MAX + 320];
  int n = snprintf(procs, sizeof procs, "%s/cgroup.procs", path);
  if (n < 0 || (size_t)n >= sizeof procs || access(procs, F_OK) != 0) {
    int e = errno ? errno : EIO;
    rmdir(path); /* do not leave a non-cgroup dir behind */
    return uk_rkc_fail(ch, e);
  }
  n = snprintf(out_path, cap, "%s", path);
  if (n < 0 || (size_t)n >= cap) {
    rmdir(path);
    return -ENAMETOOLONG;
  }
  ch->n_cgroup_child++;
  return 0;
}

/* Remove a child created above. Missing child loud -ENOENT,
 * non-empty (processes still inside) loud -EBUSY from rmdir;
 * nothing is force-emptied. */
static inline int uk_rkc_cgroup_child_remove(struct uk_rkc *ch,
                                             const char *name) {
  char path[UK_RKC_HOST_PATH_MAX + 288];
  int rc = uk_rkc_cgroup_child_path10(ch, name, path, sizeof path);
  if (rc < 0) return rc;
  if (rmdir(path) != 0) return uk_rkc_fail(ch, errno);
  ch->n_cgroup_child++;
  return 0;
}

/* Whitelisted child files only: no arbitrary path reaches the
 * cgroupfs through this face. */
static inline int uk_rkc_cgroup_file_ok10(const char *file,
                                          int writable) {
  if (!file) return 0;
  if (!strcmp(file, "cgroup.controllers") ||
      !strcmp(file, "cgroup.procs") ||
      !strcmp(file, "cgroup.subtree_control"))
    return !writable;
  if (!strcmp(file, "memory.max") || !strcmp(file, "cpu.max") ||
      !strcmp(file, "pids.max") || !strcmp(file, "memory.current") ||
      !strcmp(file, "pids.current"))
    return 1;
  return 0;
}

static inline int uk_rkc_cgroup_child_read_file(
    struct uk_rkc *ch, const char *name, const char *file, char *buf,
    size_t cap) {
  if (!buf || cap < 2) return -EINVAL;
  if (!uk_rkc_cgroup_file_ok10(file, 0)) return -EINVAL;
  char path[UK_RKC_HOST_PATH_MAX + 288];
  int rc = uk_rkc_cgroup_child_path10(ch, name, path, sizeof path);
  if (rc < 0) return rc;
  char full[UK_RKC_HOST_PATH_MAX + 352];
  int n = snprintf(full, sizeof full, "%s/%s", path, file);
  if (n < 0 || (size_t)n >= sizeof full) return -ENAMETOOLONG;
  int fd = open(full, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return uk_rkc_fail(ch, errno); /* -ENOENT: no such
                                              * controller here */
  ssize_t m = read(fd, buf, cap - 1);
  int e = errno;
  close(fd);
  if (m < 0) return uk_rkc_fail(ch, e);
  buf[m] = '\0';
  while (m > 0 && (buf[m - 1] == '\n' || buf[m - 1] == ' '))
    buf[--m] = '\0';
  ch->n_cgroup_child++;
  return (int)m;
}

/* Write a limit file (memory.max/cpu.max/pids.max) with a
 * validated value: "max" or a plain unsigned decimal (cpu.max
 * also takes "<quota> <period>" / "max <period>"). Anything
 * else is loud -EINVAL before opening. Absent controller file
 * is loud -ENOENT, unwritable loud -errno; the previous value
 * is never silently kept as if written. */
static inline int uk_rkc_cgroup_limit_value_ok10(const char *file,
                                                 const char *value) {
  if (!value || !*value) return 0;
  const char *p = value;
  int words = 0;
  while (*p) {
    words++;
    if (words > 2) return 0;
    if (!strncmp(p, "max", 3) && (p[3] == '\0' || p[3] == ' ')) {
      if (words == 2) return 0; /* period must be numeric */
      p += 3;
    } else {
      if (*p < '0' || *p > '9') return 0;
      while (*p >= '0' && *p <= '9') p++;
    }
    if (*p == ' ') {
      p++;
      if (!*p) return 0;
    } else if (*p != '\0') {
      return 0;
    }
  }
  if (words == 2 && strcmp(file, "cpu.max") != 0) return 0;
  return 1;
}

static inline int uk_rkc_cgroup_child_write_limit(
    struct uk_rkc *ch, const char *name, const char *file,
    const char *value) {
  if (!uk_rkc_cgroup_file_ok10(file, 1) ||
      !strcmp(file, "memory.current") ||
      !strcmp(file, "pids.current"))
    return -EINVAL;
  if (!uk_rkc_cgroup_limit_value_ok10(file, value)) return -EINVAL;
  char path[UK_RKC_HOST_PATH_MAX + 288];
  int rc = uk_rkc_cgroup_child_path10(ch, name, path, sizeof path);
  if (rc < 0) return rc;
  char full[UK_RKC_HOST_PATH_MAX + 352];
  int n = snprintf(full, sizeof full, "%s/%s", path, file);
  if (n < 0 || (size_t)n >= sizeof full) return -ENAMETOOLONG;
  int fd = open(full, O_WRONLY | O_CLOEXEC);
  if (fd < 0) return uk_rkc_fail(ch, errno);
  size_t len = strlen(value);
  ssize_t w = write(fd, value, len);
  int e = errno;
  close(fd);
  if (w != (ssize_t)len) return uk_rkc_fail(ch, w < 0 ? e : EIO);
  ch->n_cgroup_child++;
  return 0;
}

#endif /* UK_REAL_KERNEL_CHANNEL_H */
