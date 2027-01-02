/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uk_dual_kernel.h - Ubuntu dual kernel channel bus (phase1).
 *
 * 岡田 2027-01-01: "Ubuntu 24.04 LTS缺少真机内核通道，双通道
 * ukernel内核和真机内核" (Ubuntu lacks a real-device kernel
 * channel; dual channel: ukernel kernel + real-device kernel).
 *
 * Inventory of the existing Ubuntu dispatch face (phase1 probe):
 *   src/ukernel.c uk_sys_inner() is the single guest syscall entry:
 *   seccomp profile gate -> fanotify perm hooks -> wide-VA faces ->
 *   uk_f_handles/uk_sock_handles/uk_extra_handles slices -> main
 *   switch (376 case labels). Every guest syscall is served by the
 *   ukernel (user-space) channel today; host real syscalls appear
 *   only as scattered internal calls (7 syscall() sites in
 *   ukernel.c), with no routing table and no decision ledger.
 *   uk_hwbridge.inc uk_route_* routes CPU/GPU execution tiers, not
 *   Ubuntu syscalls. This header is the missing syscall bus.
 *
 * Two channels:
 *   UK_DUAL_CH_UKERNEL - virtualization semantics: guest root /
 *     identity (uid/gid/caps), /proc+/sys synthesis, mount
 *     namespace, overlay/rootfs path translation, guest VA,
 *     guest pid namespace, SELinux allow-only decisions.
 *   UK_DUAL_CH_REAL - semantic-consistent faces served by the
 *     host app process issuing real Linux syscalls to the real
 *     device kernel: real file/socket/process/memory objects
 *     whose semantics already match the guest request once the
 *     caller has translated fds/paths/buffers. This is lawful
 *     host syscall use from inside the app process; it is not
 *     host root and never bypasses Android authorization.
 *
 * Routing caliber (standing rule): probe support of BOTH channels
 * in one unified pass, then take the best - never serial
 * try-one-fail-then-next. uk_dual_decide() scores both channels
 * from the table + caller context + host capability in a single
 * evaluation and records both scores in the decision ledger.
 * The non-picked channel is recorded as the precomputed second
 * choice; it is not an execution-time fallback chain.
 *
 * Safety invariants (gate-enforced):
 *   - virtual-only faces (identity/mount/proc-synthesis/SELinux
 *     context/module/seccomp/namespace) NEVER route real, even
 *     if the host kernel supports the number;
 *   - unknown syscall numbers NEVER route real (no blind
 *     passthrough); they stay on ukernel, which answers ENOSYS;
 *   - real routing requires the caller context to prove semantic
 *     consistency (host-backed fd, translated path, host buffer);
 *     without that proof the score collapses to ukernel;
 *   - SELinux is allow-only: granted is always 1, would-deny is
 *     recorded as a finding, routing is never blocked by policy.
 * Write/read/delete faces are retained (ledger write/read/delete
 * plus real-channel file write/read/unlink in the gate).
 *
 * Boundary: standalone header, not yet wired into uk_sys_inner
 * hot path (phase2 candidate: read-only decision note first).
 * phase2: read-only decision note wired into uk_sys_inner
 * (env UK_DUAL_NOTE gated, default off, dispatch unchanged),
 * fd/path/buf context autofill, picked-distribution reconcile,
 * real-exec subset extended sendmsg/recvmsg/epoll_pwait2/statx.
 * Real-channel execution here covers a translated-argument subset
 * and is host-tested only; Android real-device direct execution
 * is NOT verified and not claimed.
 */
#ifndef UK_DUAL_KERNEL_H
#define UK_DUAL_KERNEL_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#if defined(__linux__)
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h> /* phase13 regular-file proof */
#include <sys/syscall.h>
#endif

#define UK_DUAL_E_INVAL (-1)
#define UK_DUAL_E_NOTFOUND (-2)
#define UK_DUAL_E_UNSUPPORTED (-3)
#define UK_DUAL_E_NOSPACE (-4)

enum uk_dual_channel {
    UK_DUAL_CH_NONE = 0,
    UK_DUAL_CH_UKERNEL = 1, /* virtualization semantics */
    UK_DUAL_CH_REAL = 2     /* real-device kernel, host syscall */
};

enum uk_dual_class {
    UK_DUAL_CLS_UNKNOWN = 0,     /* not in table: ukernel ENOSYS */
    UK_DUAL_CLS_VIRTUAL = 1,     /* ukernel only, never real */
    UK_DUAL_CLS_UK_PREF = 2,     /* ukernel preferred, real possible */
    UK_DUAL_CLS_REAL_PREF = 3,   /* real preferred when consistent */
    UK_DUAL_CLS_EITHER = 4       /* score decides */
};

/* Caller context: proof of semantic consistency / virtualization
 * sensitivity for this one call. The bus never guesses these. */
#define UK_DUAL_CTX_FD_HOST_BACKED   (1u << 0) /* fd maps to real fd */
#define UK_DUAL_CTX_FD_GUEST_VIRTUAL (1u << 1) /* proc/pty/memfs fd */
#define UK_DUAL_CTX_PATH_TRANSLATED  (1u << 2) /* path already host path */
#define UK_DUAL_CTX_PATH_PROC_SYS    (1u << 3) /* /proc or /sys face */
#define UK_DUAL_CTX_PATH_OVERLAY     (1u << 4) /* overlay/rootfs path */
#define UK_DUAL_CTX_BUF_HOST         (1u << 5) /* buffer is host memory */
#define UK_DUAL_CTX_BUF_GUEST_VA     (1u << 6) /* buffer is guest VA */
#define UK_DUAL_CTX_IDENTITY         (1u << 7) /* guest uid/gid/cap face */
#define UK_DUAL_CTX_SELINUX_CTX      (1u << 8) /* security.* xattr/context */
#define UK_DUAL_CTX_MOUNT_NS         (1u << 9) /* guest mount namespace */
#define UK_DUAL_CTX_GUEST_PID        (1u << 10) /* guest pid namespace */
#define UK_DUAL_CTX_HOST_SOCKET      (1u << 11) /* socket is real socket */

/* Context bits that force the ukernel channel regardless of score. */
#define UK_DUAL_CTX_FORCE_UK \
    (UK_DUAL_CTX_FD_GUEST_VIRTUAL | UK_DUAL_CTX_PATH_PROC_SYS | \
     UK_DUAL_CTX_PATH_OVERLAY | UK_DUAL_CTX_BUF_GUEST_VA | \
     UK_DUAL_CTX_IDENTITY | UK_DUAL_CTX_SELINUX_CTX | \
     UK_DUAL_CTX_MOUNT_NS | UK_DUAL_CTX_GUEST_PID)

/* Host capability, probed once (unified probe input). */
#define UK_DUAL_HOST_LINUX      (1u << 0) /* host is Linux/Android */
#define UK_DUAL_HOST_SYSCALL_FN (1u << 1) /* syscall() available */
#define UK_DUAL_HOST_FILE       (1u << 2)
#define UK_DUAL_HOST_SOCKET     (1u << 3)
#define UK_DUAL_HOST_PROCESS    (1u << 4)
#define UK_DUAL_HOST_MEMORY     (1u << 5)
#define UK_DUAL_HOST_TIME       (1u << 6)
#define UK_DUAL_HOST_RANDOM     (1u << 7)

typedef struct {
    uint32_t nr;          /* aarch64 generic syscall number */
    const char *name;
    uint8_t cls;          /* enum uk_dual_class */
    int16_t uk_score;     /* base score, ukernel channel */
    int16_t real_score;   /* base score, real channel */
    uint32_t real_needs;  /* ctx bits required for real routing */
    uint32_t host_needs;  /* host capability bits required */
} uk_dual_route;

/* Routing table. Scores are relative quality when both channels
 * support the call: semantic fidelity + throughput. Virtual-only
 * entries carry real_score -1 (unsupported by construction). */
static const uk_dual_route uk_dual_routes[] = {
    /* ---- virtualization semantics: ukernel only ---- */
    { 40, "mount", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 39, "umount2", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 41, "pivot_root", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 51, "chroot", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 428, "open_tree", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 429, "move_mount", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 430, "fsopen", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 431, "fsconfig", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 432, "fsmount", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 433, "fspick", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 442, "mount_setattr", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 146, "setuid", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 144, "setgid", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 145, "setreuid", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 143, "setregid", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 147, "setresuid", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 149, "setresgid", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 151, "setfsuid", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 152, "setfsgid", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 159, "setgroups", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 174, "getuid", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 175, "geteuid", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 176, "getgid", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 177, "getegid", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 148, "getresuid", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 150, "getresgid", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 158, "getgroups", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 90, "capget", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 91, "capset", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 172, "getpid", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 173, "getppid", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 178, "gettid", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 160, "uname", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 161, "sethostname", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 162, "setdomainname", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 179, "sysinfo", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 97, "unshare", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 268, "setns", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 277, "seccomp", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 105, "init_module", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 273, "finit_module", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 106, "delete_module", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 280, "bpf", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 444, "landlock_create_ruleset", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 445, "landlock_add_rule", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 446, "landlock_restrict_self", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 459, "lsm_get_self_attr", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 460, "lsm_set_self_attr", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 461, "lsm_list_modules", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 117, "ptrace", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 89, "acct", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 92, "personality", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 104, "kexec_load", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 294, "kexec_file_load", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 224, "swapon", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 225, "swapoff", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 112, "clock_settime", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 170, "settimeofday", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 171, "adjtimex", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    { 266, "clock_adjtime", UK_DUAL_CLS_VIRTUAL, 100, -1, 0, 0 },
    /* xattr: security.* is SELinux context face -> virtual via ctx;
     * plain xattr on translated path may go real (see below). */

    /* ---- ukernel preferred: translation/identity usually wins ---- */
    { 56, "openat", UK_DUAL_CLS_UK_PREF, 80, 60,
      UK_DUAL_CTX_PATH_TRANSLATED, UK_DUAL_HOST_FILE },
    { 437, "openat2", UK_DUAL_CLS_UK_PREF, 80, 55,
      UK_DUAL_CTX_PATH_TRANSLATED, UK_DUAL_HOST_FILE },
    { 79, "newfstatat", UK_DUAL_CLS_UK_PREF, 80, 50,
      UK_DUAL_CTX_PATH_TRANSLATED, UK_DUAL_HOST_FILE },
    { 291, "statx", UK_DUAL_CLS_UK_PREF, 80, 55,
      UK_DUAL_CTX_PATH_TRANSLATED, UK_DUAL_HOST_FILE },
    { 80, "fstat", UK_DUAL_CLS_UK_PREF, 75, 65,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 43, "statfs", UK_DUAL_CLS_UK_PREF, 85, 40,
      UK_DUAL_CTX_PATH_TRANSLATED, UK_DUAL_HOST_FILE },
    { 44, "fstatfs", UK_DUAL_CLS_UK_PREF, 85, 45,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 61, "getdents64", UK_DUAL_CLS_UK_PREF, 80, 60,
      UK_DUAL_CTX_FD_HOST_BACKED | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_FILE },
    { 78, "readlinkat", UK_DUAL_CLS_UK_PREF, 80, 55,
      UK_DUAL_CTX_PATH_TRANSLATED | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_FILE },
    { 17, "getcwd", UK_DUAL_CLS_UK_PREF, 90, 30,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_FILE },
    { 49, "chdir", UK_DUAL_CLS_UK_PREF, 90, 30,
      UK_DUAL_CTX_PATH_TRANSLATED, UK_DUAL_HOST_FILE },
    { 50, "fchdir", UK_DUAL_CLS_UK_PREF, 90, 35,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 48, "faccessat", UK_DUAL_CLS_UK_PREF, 80, 55,
      UK_DUAL_CTX_PATH_TRANSLATED, UK_DUAL_HOST_FILE },
    { 439, "faccessat2", UK_DUAL_CLS_UK_PREF, 80, 55,
      UK_DUAL_CTX_PATH_TRANSLATED, UK_DUAL_HOST_FILE },
    { 221, "execve", UK_DUAL_CLS_UK_PREF, 95, 20,
      UK_DUAL_CTX_PATH_TRANSLATED, UK_DUAL_HOST_PROCESS },
    { 281, "execveat", UK_DUAL_CLS_UK_PREF, 95, 20,
      UK_DUAL_CTX_PATH_TRANSLATED, UK_DUAL_HOST_PROCESS },
    { 220, "clone", UK_DUAL_CLS_UK_PREF, 90, 40,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_PROCESS },
    { 435, "clone3", UK_DUAL_CLS_UK_PREF, 90, 40,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_PROCESS },
    { 260, "wait4", UK_DUAL_CLS_UK_PREF, 90, 35,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_PROCESS },
    { 95, "waitid", UK_DUAL_CLS_UK_PREF, 90, 35,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_PROCESS },
    { 129, "kill", UK_DUAL_CLS_UK_PREF, 90, 30,
      0, UK_DUAL_HOST_PROCESS },
    { 130, "tkill", UK_DUAL_CLS_UK_PREF, 90, 30,
      0, UK_DUAL_HOST_PROCESS },
    { 131, "tgkill", UK_DUAL_CLS_UK_PREF, 90, 30,
      0, UK_DUAL_HOST_PROCESS },
    { 434, "pidfd_open", UK_DUAL_CLS_UK_PREF, 85, 45,
      0, UK_DUAL_HOST_PROCESS },
    { 424, "pidfd_send_signal", UK_DUAL_CLS_UK_PREF, 85, 45,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_PROCESS },
    { 222, "mmap", UK_DUAL_CLS_UK_PREF, 85, 70,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_MEMORY },
    { 214, "brk", UK_DUAL_CLS_UK_PREF, 90, 30,
      0, UK_DUAL_HOST_MEMORY },
    { 98, "futex", UK_DUAL_CLS_UK_PREF, 85, 60,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_MEMORY },
    { 449, "futex_waitv", UK_DUAL_CLS_UK_PREF, 85, 55,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_MEMORY },
    { 29, "ioctl", UK_DUAL_CLS_UK_PREF, 80, 55,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 425, "io_uring_setup", UK_DUAL_CLS_UK_PREF, 85, 50,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_FILE },
    { 426, "io_uring_enter", UK_DUAL_CLS_UK_PREF, 85, 55,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 427, "io_uring_register", UK_DUAL_CLS_UK_PREF, 85, 50,
      UK_DUAL_CTX_FD_HOST_BACKED | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_FILE },
    { 262, "fanotify_init", UK_DUAL_CLS_UK_PREF, 90, 30,
      0, UK_DUAL_HOST_FILE },
    { 263, "fanotify_mark", UK_DUAL_CLS_UK_PREF, 90, 30,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 26, "inotify_init1", UK_DUAL_CLS_UK_PREF, 75, 65,
      0, UK_DUAL_HOST_FILE },
    { 27, "inotify_add_watch", UK_DUAL_CLS_UK_PREF, 75, 60,
      UK_DUAL_CTX_FD_HOST_BACKED | UK_DUAL_CTX_PATH_TRANSLATED,
      UK_DUAL_HOST_FILE },
    { 28, "inotify_rm_watch", UK_DUAL_CLS_UK_PREF, 75, 65,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 5, "setxattr", UK_DUAL_CLS_UK_PREF, 85, 45,
      UK_DUAL_CTX_PATH_TRANSLATED | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_FILE },
    { 7, "fsetxattr", UK_DUAL_CLS_UK_PREF, 85, 50,
      UK_DUAL_CTX_FD_HOST_BACKED | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_FILE },
    { 8, "getxattr", UK_DUAL_CLS_UK_PREF, 85, 50,
      UK_DUAL_CTX_PATH_TRANSLATED | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_FILE },
    { 10, "fgetxattr", UK_DUAL_CLS_UK_PREF, 85, 55,
      UK_DUAL_CTX_FD_HOST_BACKED | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_FILE },
    { 167, "prctl", UK_DUAL_CLS_UK_PREF, 85, 40,
      0, UK_DUAL_HOST_PROCESS },
    { 163, "getrlimit", UK_DUAL_CLS_UK_PREF, 80, 55,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_PROCESS },
    { 164, "setrlimit", UK_DUAL_CLS_UK_PREF, 85, 40,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_PROCESS },
    { 261, "prlimit64", UK_DUAL_CLS_UK_PREF, 85, 45,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_PROCESS },
    { 166, "umask", UK_DUAL_CLS_UK_PREF, 90, 30,
      0, UK_DUAL_HOST_PROCESS },
    { 93, "exit", UK_DUAL_CLS_UK_PREF, 95, 10,
      0, UK_DUAL_HOST_PROCESS },
    { 94, "exit_group", UK_DUAL_CLS_UK_PREF, 95, 10,
      0, UK_DUAL_HOST_PROCESS },

    /* ---- real preferred: semantics already match ---- */
    { 63, "read", UK_DUAL_CLS_REAL_PREF, 60, 95,
      UK_DUAL_CTX_FD_HOST_BACKED | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_FILE },
    { 64, "write", UK_DUAL_CLS_REAL_PREF, 60, 95,
      UK_DUAL_CTX_FD_HOST_BACKED | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_FILE },
    { 65, "readv", UK_DUAL_CLS_REAL_PREF, 60, 92,
      UK_DUAL_CTX_FD_HOST_BACKED | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_FILE },
    { 66, "writev", UK_DUAL_CLS_REAL_PREF, 60, 92,
      UK_DUAL_CTX_FD_HOST_BACKED | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_FILE },
    { 67, "pread64", UK_DUAL_CLS_REAL_PREF, 60, 95,
      UK_DUAL_CTX_FD_HOST_BACKED | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_FILE },
    { 68, "pwrite64", UK_DUAL_CLS_REAL_PREF, 60, 95,
      UK_DUAL_CTX_FD_HOST_BACKED | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_FILE },
    { 69, "preadv", UK_DUAL_CLS_REAL_PREF, 60, 90,
      UK_DUAL_CTX_FD_HOST_BACKED | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_FILE },
    { 70, "pwritev", UK_DUAL_CLS_REAL_PREF, 60, 90,
      UK_DUAL_CTX_FD_HOST_BACKED | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_FILE },
    { 286, "preadv2", UK_DUAL_CLS_REAL_PREF, 60, 90,
      UK_DUAL_CTX_FD_HOST_BACKED | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_FILE },
    { 287, "pwritev2", UK_DUAL_CLS_REAL_PREF, 60, 90,
      UK_DUAL_CTX_FD_HOST_BACKED | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_FILE },
    { 62, "lseek", UK_DUAL_CLS_REAL_PREF, 65, 92,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 57, "close", UK_DUAL_CLS_REAL_PREF, 65, 90,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 436, "close_range", UK_DUAL_CLS_REAL_PREF, 65, 85,
      0, UK_DUAL_HOST_FILE },
    { 23, "dup", UK_DUAL_CLS_REAL_PREF, 65, 88,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 24, "dup3", UK_DUAL_CLS_REAL_PREF, 65, 88,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 25, "fcntl", UK_DUAL_CLS_REAL_PREF, 65, 85,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 32, "flock", UK_DUAL_CLS_REAL_PREF, 65, 88,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 82, "fsync", UK_DUAL_CLS_REAL_PREF, 60, 95,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 83, "fdatasync", UK_DUAL_CLS_REAL_PREF, 60, 95,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 84, "sync_file_range", UK_DUAL_CLS_REAL_PREF, 60, 90,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 46, "ftruncate", UK_DUAL_CLS_REAL_PREF, 65, 92,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 47, "fallocate", UK_DUAL_CLS_REAL_PREF, 65, 90,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 71, "sendfile", UK_DUAL_CLS_REAL_PREF, 55, 95,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 76, "splice", UK_DUAL_CLS_REAL_PREF, 55, 92,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 77, "tee", UK_DUAL_CLS_REAL_PREF, 55, 92,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 75, "vmsplice", UK_DUAL_CLS_REAL_PREF, 55, 92,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 285, "copy_file_range", UK_DUAL_CLS_REAL_PREF, 55, 95,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 213, "readahead", UK_DUAL_CLS_REAL_PREF, 60, 90,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 223, "fadvise64", UK_DUAL_CLS_REAL_PREF, 60, 90,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 59, "pipe2", UK_DUAL_CLS_REAL_PREF, 65, 90,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_FILE },
    { 19, "eventfd2", UK_DUAL_CLS_REAL_PREF, 65, 90,
      0, UK_DUAL_HOST_FILE },
    { 279, "memfd_create", UK_DUAL_CLS_REAL_PREF, 65, 90,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_MEMORY },
    { 34, "mkdirat", UK_DUAL_CLS_REAL_PREF, 65, 88,
      UK_DUAL_CTX_PATH_TRANSLATED, UK_DUAL_HOST_FILE },
    { 35, "unlinkat", UK_DUAL_CLS_REAL_PREF, 65, 88,
      UK_DUAL_CTX_PATH_TRANSLATED, UK_DUAL_HOST_FILE },
    { 36, "symlinkat", UK_DUAL_CLS_REAL_PREF, 65, 85,
      UK_DUAL_CTX_PATH_TRANSLATED, UK_DUAL_HOST_FILE },
    { 37, "linkat", UK_DUAL_CLS_REAL_PREF, 65, 85,
      UK_DUAL_CTX_PATH_TRANSLATED, UK_DUAL_HOST_FILE },
    { 38, "renameat", UK_DUAL_CLS_REAL_PREF, 65, 88,
      UK_DUAL_CTX_PATH_TRANSLATED, UK_DUAL_HOST_FILE },
    { 276, "renameat2", UK_DUAL_CLS_REAL_PREF, 65, 88,
      UK_DUAL_CTX_PATH_TRANSLATED, UK_DUAL_HOST_FILE },
    { 45, "truncate", UK_DUAL_CLS_REAL_PREF, 65, 88,
      UK_DUAL_CTX_PATH_TRANSLATED, UK_DUAL_HOST_FILE },
    { 88, "utimensat", UK_DUAL_CLS_REAL_PREF, 65, 88,
      UK_DUAL_CTX_PATH_TRANSLATED | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_FILE },
    { 198, "socket", UK_DUAL_CLS_REAL_PREF, 60, 95,
      0, UK_DUAL_HOST_SOCKET },
    { 199, "socketpair", UK_DUAL_CLS_REAL_PREF, 60, 92,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_SOCKET },
    { 200, "bind", UK_DUAL_CLS_REAL_PREF, 60, 92,
      UK_DUAL_CTX_HOST_SOCKET | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_SOCKET },
    { 201, "listen", UK_DUAL_CLS_REAL_PREF, 60, 92,
      UK_DUAL_CTX_HOST_SOCKET, UK_DUAL_HOST_SOCKET },
    { 202, "accept", UK_DUAL_CLS_REAL_PREF, 60, 92,
      UK_DUAL_CTX_HOST_SOCKET | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_SOCKET },
    { 242, "accept4", UK_DUAL_CLS_REAL_PREF, 60, 92,
      UK_DUAL_CTX_HOST_SOCKET | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_SOCKET },
    { 203, "connect", UK_DUAL_CLS_REAL_PREF, 60, 95,
      UK_DUAL_CTX_HOST_SOCKET | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_SOCKET },
    { 206, "sendto", UK_DUAL_CLS_REAL_PREF, 55, 95,
      UK_DUAL_CTX_HOST_SOCKET | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_SOCKET },
    { 207, "recvfrom", UK_DUAL_CLS_REAL_PREF, 55, 95,
      UK_DUAL_CTX_HOST_SOCKET | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_SOCKET },
    { 211, "sendmsg", UK_DUAL_CLS_REAL_PREF, 55, 93,
      UK_DUAL_CTX_HOST_SOCKET | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_SOCKET },
    { 212, "recvmsg", UK_DUAL_CLS_REAL_PREF, 55, 93,
      UK_DUAL_CTX_HOST_SOCKET | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_SOCKET },
    { 269, "sendmmsg", UK_DUAL_CLS_REAL_PREF, 55, 93,
      UK_DUAL_CTX_HOST_SOCKET | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_SOCKET },
    { 243, "recvmmsg", UK_DUAL_CLS_REAL_PREF, 55, 93,
      UK_DUAL_CTX_HOST_SOCKET | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_SOCKET },
    { 208, "setsockopt", UK_DUAL_CLS_REAL_PREF, 60, 90,
      UK_DUAL_CTX_HOST_SOCKET | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_SOCKET },
    { 209, "getsockopt", UK_DUAL_CLS_REAL_PREF, 60, 90,
      UK_DUAL_CTX_HOST_SOCKET | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_SOCKET },
    { 204, "getsockname", UK_DUAL_CLS_REAL_PREF, 60, 90,
      UK_DUAL_CTX_HOST_SOCKET | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_SOCKET },
    { 205, "getpeername", UK_DUAL_CLS_REAL_PREF, 60, 90,
      UK_DUAL_CTX_HOST_SOCKET | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_SOCKET },
    { 210, "shutdown", UK_DUAL_CLS_REAL_PREF, 60, 92,
      UK_DUAL_CTX_HOST_SOCKET, UK_DUAL_HOST_SOCKET },
    { 20, "epoll_create1", UK_DUAL_CLS_REAL_PREF, 60, 90,
      0, UK_DUAL_HOST_FILE },
    { 21, "epoll_ctl", UK_DUAL_CLS_REAL_PREF, 60, 90,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 22, "epoll_pwait", UK_DUAL_CLS_REAL_PREF, 60, 90,
      UK_DUAL_CTX_FD_HOST_BACKED | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_FILE },
    { 441, "epoll_pwait2", UK_DUAL_CLS_REAL_PREF, 60, 88,
      UK_DUAL_CTX_FD_HOST_BACKED | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_FILE },
    { 72, "pselect6", UK_DUAL_CLS_REAL_PREF, 60, 88,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_FILE },
    { 73, "ppoll", UK_DUAL_CLS_REAL_PREF, 60, 88,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_FILE },
    { 113, "clock_gettime", UK_DUAL_CLS_REAL_PREF, 70, 95,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_TIME },
    { 114, "clock_getres", UK_DUAL_CLS_REAL_PREF, 70, 92,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_TIME },
    { 169, "gettimeofday", UK_DUAL_CLS_REAL_PREF, 70, 92,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_TIME },
    { 101, "nanosleep", UK_DUAL_CLS_REAL_PREF, 65, 90,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_TIME },
    { 115, "clock_nanosleep", UK_DUAL_CLS_REAL_PREF, 65, 90,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_TIME },
    { 278, "getrandom", UK_DUAL_CLS_REAL_PREF, 65, 95,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_RANDOM },
    { 215, "munmap", UK_DUAL_CLS_REAL_PREF, 65, 88,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_MEMORY },
    { 226, "mprotect", UK_DUAL_CLS_REAL_PREF, 65, 88,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_MEMORY },
    { 227, "msync", UK_DUAL_CLS_REAL_PREF, 60, 90,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_MEMORY },
    { 216, "mremap", UK_DUAL_CLS_REAL_PREF, 60, 85,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_MEMORY },
    { 233, "madvise", UK_DUAL_CLS_REAL_PREF, 65, 88,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_MEMORY },
    { 232, "mincore", UK_DUAL_CLS_REAL_PREF, 60, 88,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_MEMORY },
    { 228, "mlock", UK_DUAL_CLS_REAL_PREF, 60, 85,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_MEMORY },
    { 229, "munlock", UK_DUAL_CLS_REAL_PREF, 60, 85,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_MEMORY },
    { 124, "sched_yield", UK_DUAL_CLS_REAL_PREF, 70, 90,
      0, UK_DUAL_HOST_PROCESS },
    { 168, "getcpu", UK_DUAL_CLS_REAL_PREF, 70, 88,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_PROCESS },
    { 123, "sched_getaffinity", UK_DUAL_CLS_REAL_PREF, 70, 85,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_PROCESS },
    { 165, "getrusage", UK_DUAL_CLS_REAL_PREF, 70, 85,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_PROCESS },
    { 153, "times", UK_DUAL_CLS_REAL_PREF, 70, 85,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_TIME },

    /* ---- either: score decides, context breaks ties ---- */
    { 85, "timerfd_create", UK_DUAL_CLS_EITHER, 70, 80,
      0, UK_DUAL_HOST_TIME },
    { 86, "timerfd_settime", UK_DUAL_CLS_EITHER, 70, 80,
      UK_DUAL_CTX_FD_HOST_BACKED | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_TIME },
    { 87, "timerfd_gettime", UK_DUAL_CLS_EITHER, 70, 80,
      UK_DUAL_CTX_FD_HOST_BACKED | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_TIME },
    { 74, "signalfd4", UK_DUAL_CLS_EITHER, 75, 70,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_PROCESS },
    { 134, "rt_sigaction", UK_DUAL_CLS_EITHER, 80, 65,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_PROCESS },
    { 135, "rt_sigprocmask", UK_DUAL_CLS_EITHER, 80, 65,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_PROCESS },
    { 122, "sched_setaffinity", UK_DUAL_CLS_EITHER, 75, 70,
      UK_DUAL_CTX_BUF_HOST, UK_DUAL_HOST_PROCESS },
    { 140, "setpriority", UK_DUAL_CLS_EITHER, 75, 65,
      0, UK_DUAL_HOST_PROCESS },
    { 141, "getpriority", UK_DUAL_CLS_EITHER, 75, 70,
      0, UK_DUAL_HOST_PROCESS },
    { 267, "syncfs", UK_DUAL_CLS_EITHER, 65, 85,
      UK_DUAL_CTX_FD_HOST_BACKED, UK_DUAL_HOST_FILE },
    { 451, "cachestat", UK_DUAL_CLS_EITHER, 70, 80,
      UK_DUAL_CTX_FD_HOST_BACKED | UK_DUAL_CTX_BUF_HOST,
      UK_DUAL_HOST_FILE },
};

#define UK_DUAL_NROUTES \
    (sizeof(uk_dual_routes) / sizeof(uk_dual_routes[0]))

static inline const uk_dual_route *uk_dual_route_lookup(uint32_t nr) {
    size_t i;
    for (i = 0; i < UK_DUAL_NROUTES; i++)
        if (uk_dual_routes[i].nr == nr) return &uk_dual_routes[i];
    return NULL;
}

static inline const char *uk_dual_channel_name(int ch) {
    return ch == UK_DUAL_CH_UKERNEL ? "ukernel" :
           ch == UK_DUAL_CH_REAL ? "real" : "none";
}

static inline const char *uk_dual_class_name(int cls) {
    switch (cls) {
    case UK_DUAL_CLS_VIRTUAL: return "virtual";
    case UK_DUAL_CLS_UK_PREF: return "uk-pref";
    case UK_DUAL_CLS_REAL_PREF: return "real-pref";
    case UK_DUAL_CLS_EITHER: return "either";
    default: return "unknown";
    }
}

/* Unified host probe: one pass, both channels' support known
 * before any decision. On non-Linux hosts the real channel is
 * unsupported and everything stays ukernel. */
static inline uint32_t uk_dual_probe_host(void) {
#if defined(__linux__) && defined(SYS_getpid)
    uint32_t caps = UK_DUAL_HOST_LINUX | UK_DUAL_HOST_SYSCALL_FN |
                    UK_DUAL_HOST_FILE | UK_DUAL_HOST_SOCKET |
                    UK_DUAL_HOST_PROCESS | UK_DUAL_HOST_MEMORY |
                    UK_DUAL_HOST_TIME;
    /* getrandom exists on every kernel Ubuntu 24.04 targets;
     * probe it without consuming entropy (len 0). */
    if (syscall(SYS_getrandom, NULL, (size_t)0, 0u) == 0)
        caps |= UK_DUAL_HOST_RANDOM;
    return caps;
#else
    return 0;
#endif
}

enum uk_dual_why {
    UK_DUAL_WHY_BEST_SCORE = 0,   /* unified probe, best taken */
    UK_DUAL_WHY_VIRTUAL_ONLY = 1, /* virtualization semantics */
    UK_DUAL_WHY_CTX_FORCE_UK = 2, /* context forces ukernel */
    UK_DUAL_WHY_CTX_MISSING = 3,  /* real needs unproven ctx */
    UK_DUAL_WHY_HOST_MISSING = 4, /* host capability absent */
    UK_DUAL_WHY_UNKNOWN_NR = 5,   /* not in table, no passthrough */
    UK_DUAL_WHY_TIE_UK = 6        /* tie: virtualization safety */
};

typedef struct {
    uint64_t seq;
    uint32_t nr;
    const char *name;      /* table name or "unknown" */
    uint8_t cls;
    uint8_t picked;        /* enum uk_dual_channel */
    uint8_t second;        /* precomputed second choice */
    uint8_t why;           /* enum uk_dual_why */
    int16_t uk_score;      /* -1 = unsupported */
    int16_t real_score;    /* -1 = unsupported */
    uint32_t ctx;
    uint32_t host_caps;
    uint8_t selinux_granted;   /* always 1 (allow-only) */
    uint8_t selinux_would_deny; /* finding, never blocks */
    uint8_t deleted;       /* ledger tombstone */
} uk_dual_decision;

/*
 * Unified decision: both channels scored in one evaluation from
 * table + context + host capability; best score wins, tie goes
 * ukernel. selinux_would_deny is the caller's policy finding;
 * granted is always 1 and routing proceeds (allow-only).
 */
static inline int uk_dual_decide(uint32_t nr, uint32_t ctx,
                                 uint32_t host_caps,
                                 int selinux_would_deny,
                                 uk_dual_decision *out) {
    const uk_dual_route *r;
    if (!out) return UK_DUAL_E_INVAL;
    memset(out, 0, sizeof(*out));
    out->nr = nr;
    out->ctx = ctx;
    out->host_caps = host_caps;
    out->selinux_granted = 1;
    out->selinux_would_deny = selinux_would_deny ? 1 : 0;
    r = uk_dual_route_lookup(nr);
    if (!r) {
        out->name = "unknown";
        out->cls = UK_DUAL_CLS_UNKNOWN;
        out->uk_score = 50;      /* ukernel answers ENOSYS */
        out->real_score = -1;    /* never blind passthrough */
        out->picked = UK_DUAL_CH_UKERNEL;
        out->second = UK_DUAL_CH_NONE;
        out->why = UK_DUAL_WHY_UNKNOWN_NR;
        return 0;
    }
    out->name = r->name;
    out->cls = r->cls;
    out->uk_score = r->uk_score;
    out->real_score = r->real_score;
    if (r->cls == UK_DUAL_CLS_VIRTUAL) {
        out->real_score = -1;
        out->picked = UK_DUAL_CH_UKERNEL;
        out->second = UK_DUAL_CH_NONE;
        out->why = UK_DUAL_WHY_VIRTUAL_ONLY;
        return 0;
    }
    if (ctx & UK_DUAL_CTX_FORCE_UK) {
        out->real_score = -1;
        out->picked = UK_DUAL_CH_UKERNEL;
        out->second = UK_DUAL_CH_NONE;
        out->why = UK_DUAL_WHY_CTX_FORCE_UK;
        return 0;
    }
    if ((ctx & r->real_needs) != r->real_needs) {
        out->real_score = -1;
        out->picked = UK_DUAL_CH_UKERNEL;
        out->second = UK_DUAL_CH_NONE;
        out->why = UK_DUAL_WHY_CTX_MISSING;
        return 0;
    }
    if ((host_caps & r->host_needs) != r->host_needs ||
        !(host_caps & UK_DUAL_HOST_LINUX)) {
        out->real_score = -1;
        out->picked = UK_DUAL_CH_UKERNEL;
        out->second = UK_DUAL_CH_NONE;
        out->why = UK_DUAL_WHY_HOST_MISSING;
        return 0;
    }
    /* Both channels supported: best of the unified probe wins. */
    if (out->real_score > out->uk_score) {
        out->picked = UK_DUAL_CH_REAL;
        out->second = UK_DUAL_CH_UKERNEL;
        out->why = UK_DUAL_WHY_BEST_SCORE;
    } else if (out->uk_score > out->real_score) {
        out->picked = UK_DUAL_CH_UKERNEL;
        out->second = UK_DUAL_CH_REAL;
        out->why = UK_DUAL_WHY_BEST_SCORE;
    } else {
        out->picked = UK_DUAL_CH_UKERNEL;
        out->second = UK_DUAL_CH_REAL;
        out->why = UK_DUAL_WHY_TIE_UK;
    }
    return 0;
}

/* ---- decision ledger (write/read/delete retained) ---- */
#define UK_DUAL_LEDGER_CAP 256

typedef struct {
    uk_dual_decision ring[UK_DUAL_LEDGER_CAP];
    uint64_t next_seq;       /* seq of next write, starts 1 */
    uint64_t total;
    uint64_t picked_ukernel;
    uint64_t picked_real;
    uint64_t virtual_only;
    uint64_t ctx_forced;
    uint64_t ctx_missing;
    uint64_t host_missing;
    uint64_t unknown_nr;
    uint64_t selinux_findings;
    uint64_t deleted_count;
} uk_dual_ledger;

static inline void uk_dual_ledger_init(uk_dual_ledger *l) {
    if (!l) return;
    memset(l, 0, sizeof(*l));
    l->next_seq = 1;
}

/* Write one decision; returns its seq (>0) or negative error. */
static inline int64_t uk_dual_ledger_write(uk_dual_ledger *l,
                                           const uk_dual_decision *d) {
    uk_dual_decision *slot;
    if (!l || !d) return UK_DUAL_E_INVAL;
    slot = &l->ring[(l->next_seq - 1) % UK_DUAL_LEDGER_CAP];
    *slot = *d;
    slot->seq = l->next_seq;
    slot->deleted = 0;
    l->total++;
    if (d->picked == UK_DUAL_CH_REAL) l->picked_real++;
    else l->picked_ukernel++;
    switch (d->why) {
    case UK_DUAL_WHY_VIRTUAL_ONLY: l->virtual_only++; break;
    case UK_DUAL_WHY_CTX_FORCE_UK: l->ctx_forced++; break;
    case UK_DUAL_WHY_CTX_MISSING: l->ctx_missing++; break;
    case UK_DUAL_WHY_HOST_MISSING: l->host_missing++; break;
    case UK_DUAL_WHY_UNKNOWN_NR: l->unknown_nr++; break;
    default: break;
    }
    if (d->selinux_would_deny) l->selinux_findings++;
    return (int64_t)l->next_seq++;
}

/* Decide + write in one call; returns seq or negative error. */
static inline int64_t uk_dual_route_call(uk_dual_ledger *l, uint32_t nr,
                                    uint32_t ctx, uint32_t host_caps,
                                    int selinux_would_deny,
                                    uk_dual_decision *out) {
    uk_dual_decision d;
    int rc = uk_dual_decide(nr, ctx, host_caps,
                            selinux_would_deny, &d);
    int64_t seq;
    if (rc != 0) return rc;
    if (out) *out = d;
    if (!l) return 0;
    seq = uk_dual_ledger_write(l, &d);
    if (out && seq > 0) out->seq = (uint64_t)seq;
    return seq;
}

/* Read by seq; tombstoned or evicted entries are NOTFOUND. */
static inline int uk_dual_ledger_read(const uk_dual_ledger *l,
                                      uint64_t seq,
                                      uk_dual_decision *out) {
    const uk_dual_decision *slot;
    if (!l || !out || seq == 0) return UK_DUAL_E_INVAL;
    slot = &l->ring[(seq - 1) % UK_DUAL_LEDGER_CAP];
    if (slot->seq != seq || slot->deleted) return UK_DUAL_E_NOTFOUND;
    *out = *slot;
    return 0;
}

/* Delete (tombstone) one entry; counters keep history. */
static inline int uk_dual_ledger_delete(uk_dual_ledger *l,
                                        uint64_t seq) {
    uk_dual_decision *slot;
    if (!l || seq == 0) return UK_DUAL_E_INVAL;
    slot = &l->ring[(seq - 1) % UK_DUAL_LEDGER_CAP];
    if (slot->seq != seq || slot->deleted) return UK_DUAL_E_NOTFOUND;
    slot->deleted = 1;
    l->deleted_count++;
    return 0;
}

/* Audit live entries against the safety invariants; returns the
 * number of violations (0 = clean). */
static inline int uk_dual_ledger_audit(const uk_dual_ledger *l) {
    int bad = 0;
    size_t i;
    if (!l) return -1;
    for (i = 0; i < UK_DUAL_LEDGER_CAP; i++) {
        const uk_dual_decision *d = &l->ring[i];
        if (d->seq == 0 || d->deleted) continue;
        if (!d->selinux_granted) bad++;
        if (d->picked == UK_DUAL_CH_REAL) {
            if (d->cls == UK_DUAL_CLS_VIRTUAL ||
                d->cls == UK_DUAL_CLS_UNKNOWN) bad++;
            if (d->ctx & UK_DUAL_CTX_FORCE_UK) bad++;
            if (d->real_score <= d->uk_score) bad++;
            if (!(d->host_caps & UK_DUAL_HOST_LINUX)) bad++;
        }
        if (d->picked != UK_DUAL_CH_UKERNEL &&
            d->picked != UK_DUAL_CH_REAL) bad++;
    }
    return bad;
}

/* One-line decision format for logs/reports. Returns length
 * written (excluding NUL) or negative error. */
static inline int uk_dual_decision_format(const uk_dual_decision *d,
                                          char *buf, size_t cap) {
    static const char *why_names[] = {
        "best-score", "virtual-only", "ctx-force-uk",
        "ctx-missing", "host-missing", "unknown-nr", "tie-uk"
    };
    const char *why = (d && d->why < 7) ? why_names[d->why] : "?";
    int n;
    if (!d || !buf || cap == 0) return UK_DUAL_E_INVAL;
#if defined(__linux__) || defined(__APPLE__)
    n = snprintf(buf, cap,
        "dual seq=%llu nr=%u name=%s class=%s picked=%s second=%s "
        "uk=%d real=%d why=%s ctx=0x%x host=0x%x "
        "selinux_granted=%u would_deny=%u",
        (unsigned long long)d->seq, d->nr, d->name ? d->name : "?",
        uk_dual_class_name(d->cls), uk_dual_channel_name(d->picked),
        uk_dual_channel_name(d->second), d->uk_score, d->real_score,
        why, d->ctx, d->host_caps, d->selinux_granted,
        d->selinux_would_deny);
#else
    (void)why; n = -1;
#endif
    if (n < 0) return UK_DUAL_E_INVAL;
    if ((size_t)n >= cap) return UK_DUAL_E_NOSPACE;
    return n;
}

/* ---- phase2: fd/path/buf context autofill ----
 * The note hook in uk_sys_inner derives context from the live
 * guest state instead of guessing: fd face from the fd table
 * kind, path face from the guest path string (untranslated
 * guest paths still need overlay/rootfs translation, so they
 * force ukernel; only an already-translated host path proves
 * PATH_TRANSLATED), buffer face from whether the pointer is
 * guest VA (raw syscall args always are; a staged host copy
 * is what proves BUF_HOST). Conservative by construction:
 * unknown faces prove nothing. */
enum uk_dual_fd_face {
    UK_DUAL_FD_UNKNOWN = 0,   /* no proof either way */
    UK_DUAL_FD_HOSTFILE = 1,  /* backed by a real host fd */
    UK_DUAL_FD_HOSTDIR = 2,   /* backed by a real host dir fd */
    UK_DUAL_FD_MEMFS = 3,     /* ukernel memfs file */
    UK_DUAL_FD_PROC = 4,      /* /proc+/sys synthesis */
    UK_DUAL_FD_PTY = 5,
    UK_DUAL_FD_PIPE = 6,      /* guest pipe object */
    UK_DUAL_FD_SOCK_GUEST = 7, /* guest-internal socket */
    UK_DUAL_FD_SOCK_HOST = 8,  /* real host socket */
    UK_DUAL_FD_EPOLL = 9,     /* guest epoll object */
    UK_DUAL_FD_EVENTFD = 10,  /* guest eventfd object */
    UK_DUAL_FD_STDIO = 11,
    UK_DUAL_FD_DEVNULL = 12,
    UK_DUAL_FD_DEVICE = 13    /* binder/gpu/ns/other device */
};

static inline uint32_t uk_dual_ctx_from_fd_face(int face) {
    switch (face) {
    case UK_DUAL_FD_HOSTFILE:
    case UK_DUAL_FD_HOSTDIR:
        return UK_DUAL_CTX_FD_HOST_BACKED;
    case UK_DUAL_FD_SOCK_HOST:
        return UK_DUAL_CTX_HOST_SOCKET |
               UK_DUAL_CTX_FD_HOST_BACKED;
    case UK_DUAL_FD_UNKNOWN:
        return 0;
    default:
        return UK_DUAL_CTX_FD_GUEST_VIRTUAL;
    }
}

/* guest_path may be NULL (no path arg / unreadable): proves
 * nothing. translated=1 means caller already mapped the path
 * to a host path under the app public rootfs. */
static inline uint32_t uk_dual_ctx_from_path(const char *guest_path,
                                             int translated) {
    if (!guest_path || !guest_path[0]) return 0;
    if ((guest_path[0] == '/' &&
         ((guest_path[1] == 'p' && guest_path[2] == 'r' &&
           guest_path[3] == 'o' && guest_path[4] == 'c' &&
           (guest_path[5] == '/' || guest_path[5] == '\0')) ||
          (guest_path[1] == 's' && guest_path[2] == 'y' &&
           guest_path[3] == 's' &&
           (guest_path[4] == '/' || guest_path[4] == '\0')))))
        return UK_DUAL_CTX_PATH_PROC_SYS;
    if (translated) return UK_DUAL_CTX_PATH_TRANSLATED;
    return UK_DUAL_CTX_PATH_OVERLAY;
}

static inline uint32_t uk_dual_ctx_from_buf(int buf_is_guest_va) {
    return buf_is_guest_va ? UK_DUAL_CTX_BUF_GUEST_VA
                           : UK_DUAL_CTX_BUF_HOST;
}

/* Argument roles per syscall number: which arg index carries
 * the fd / guest path / buffer pointer. -1 = role absent.
 * Faces not listed prove no context (conservative). ioctl arg
 * is value-or-pointer, so no buf role is claimed for it. */
static inline void uk_dual_arg_shape(uint32_t nr, int *fd_arg,
                                     int *path_arg, int *buf_arg) {
    int f = -1, p = -1, b = -1;
    switch (nr) {
    case 63: case 64: case 65: case 66:   /* read/write/readv/writev */
    case 67: case 68: case 69: case 70:   /* pread/pwrite/v */
    case 286: case 287:                   /* preadv2/pwritev2 */
    case 61:                              /* getdents64 */
    case 200: case 203:                   /* bind/connect */
    case 202: case 242:                   /* accept/accept4 */
    case 206: case 207:                   /* sendto/recvfrom */
    case 211: case 212:                   /* sendmsg/recvmsg */
    case 269: case 243:                   /* sendmmsg/recvmmsg */
    case 208: case 209: case 204: case 205: /* sockopt/name */
    case 22: case 441:                    /* epoll_pwait/pwait2 */
        f = 0; b = 1; break;
    case 57: case 62: case 82: case 83:   /* close/lseek/fsync/fdatasync */
    case 84: case 267:                    /* sync_file_range/syncfs */
    case 46: case 47: case 23: case 32:   /* ftruncate/fallocate/dup/flock */
    case 201: case 210:                   /* listen/shutdown */
    case 29:                              /* ioctl: arg2 value-or-ptr */
        f = 0; break;
    case 25:                              /* fcntl: arg2 value-or-ptr */
        f = 0; break;
    case 80: case 44:                     /* fstat/fstatfs */
        f = 0; b = 1; break;
    case 21:                              /* epoll_ctl event ptr */
        f = 0; b = 3; break;
    case 71:                              /* sendfile off ptr arg2 */
        f = 0; b = 2; break;
    case 76: case 285:                    /* splice/cfr off ptr arg1 */
        f = 0; b = 1; break;
    case 77:                              /* tee: two fds, no ptr */
        f = 0; break;
    case 56: case 437:                    /* openat/openat2 */
    case 34: case 35: case 38: case 276:  /* mkdirat/unlinkat/renameat/2 */
    case 48: case 439:                    /* faccessat/faccessat2 */
        f = 0; p = 1; break;
    case 79: case 78:                     /* newfstatat/readlinkat */
        f = 0; p = 1; b = 2; break;
    case 291:                             /* statx buf is arg4 */
        f = 0; p = 1; b = 4; break;
    case 221: case 49: case 45:           /* execve/chdir/truncate */
        p = 0; break;
    case 17: case 113: case 114: case 169: /* getcwd/clock/timeofday */
        b = 0; break;
    case 278: case 101: case 59: case 279: /* getrandom/nanosleep/pipe2/memfd */
        b = 0; break;
    case 222:                             /* mmap fd is arg4 */
        f = 4; break;
    case 215: case 226: case 233: case 98: /* munmap/mprotect/madvise/futex */
        b = 0; break;
    case 75:                              /* vmsplice iov ptr arg1 */
        f = 0; b = 1; break;
    default:
        break;
    }
    if (fd_arg) *fd_arg = f;
    if (path_arg) *path_arg = p;
    if (buf_arg) *buf_arg = b;
}

/* Autofill context for one raw guest syscall from live faces.
 * Only roles the shape claims contribute; buf_is_guest_va is
 * 1 for raw uk_sys_inner args (staging copy not yet made). */
static inline uint32_t uk_dual_ctx_autofill(uint32_t nr, int fd_face,
                                            const char *guest_path,
                                            int path_translated,
                                            int buf_is_guest_va) {
    int f, p, b;
    uint32_t ctx = 0;
    uk_dual_arg_shape(nr, &f, &p, &b);
    if (f >= 0) ctx |= uk_dual_ctx_from_fd_face(fd_face);
    if (p >= 0) ctx |= uk_dual_ctx_from_path(guest_path,
                                             path_translated);
    if (b >= 0) ctx |= uk_dual_ctx_from_buf(buf_is_guest_va);
    return ctx;
}

/* Picked-distribution reconcile: cumulative counters must
 * partition total exactly. Returns 0 when reconciled. */
static inline int uk_dual_ledger_reconcile(const uk_dual_ledger *l) {
    if (!l) return UK_DUAL_E_INVAL;
    if (l->picked_ukernel + l->picked_real != l->total)
        return UK_DUAL_E_INVAL;
    if (l->virtual_only + l->ctx_forced + l->ctx_missing +
        l->host_missing + l->unknown_nr > l->picked_ukernel)
        return UK_DUAL_E_INVAL;
    if (l->selinux_findings > l->total) return UK_DUAL_E_INVAL;
    return 0;
}

/* One-line distribution export for stage reports. */
static inline int uk_dual_ledger_distribution(const uk_dual_ledger *l,
                                              char *buf, size_t cap) {
    int n;
    if (!l || !buf || cap == 0) return UK_DUAL_E_INVAL;
#if defined(__linux__) || defined(__APPLE__)
    n = snprintf(buf, cap,
        "dual-dist total=%llu ukernel=%llu real=%llu "
        "real_permille=%llu virtual=%llu ctx_forced=%llu "
        "ctx_missing=%llu host_missing=%llu unknown=%llu "
        "selinux_findings=%llu deleted=%llu reconciled=%d",
        (unsigned long long)l->total,
        (unsigned long long)l->picked_ukernel,
        (unsigned long long)l->picked_real,
        (unsigned long long)(l->total
            ? l->picked_real * 1000 / l->total : 0),
        (unsigned long long)l->virtual_only,
        (unsigned long long)l->ctx_forced,
        (unsigned long long)l->ctx_missing,
        (unsigned long long)l->host_missing,
        (unsigned long long)l->unknown_nr,
        (unsigned long long)l->selinux_findings,
        (unsigned long long)l->deleted_count,
        uk_dual_ledger_reconcile(l) == 0 ? 1 : 0);
#else
    n = -1;
#endif
    if (n < 0) return UK_DUAL_E_INVAL;
    if ((size_t)n >= cap) return UK_DUAL_E_NOSPACE;
    return n;
}

/*
 * Real-channel execution subset: caller has already translated
 * arguments to host semantics (host fd/path/buffer) and the bus
 * picked REAL. Maps the aarch64 number to the host number and
 * issues the real Linux syscall from this (app) process.
 * Returns the raw syscall result; on failure returns -errno.
 * Numbers outside the subset return UK_DUAL_E_UNSUPPORTED -
 * the caller must then use the precomputed second choice,
 * not retry blindly. Host-tested only; Android real-device
 * direct execution unverified.
 */
static inline int64_t uk_dual_real_exec(uint32_t nr, int64_t a0,
                                        int64_t a1, int64_t a2,
                                        int64_t a3, int64_t a4,
                                        int64_t a5) {
#if defined(__linux__) && defined(SYS_read)
    long host_nr;
    long rc;
    switch (nr) {
    case 63: host_nr = SYS_read; break;
    case 64: host_nr = SYS_write; break;
    case 56: host_nr = SYS_openat; break;
    case 57: host_nr = SYS_close; break;
    case 62: host_nr = SYS_lseek; break;
    case 35: host_nr = SYS_unlinkat; break;
    case 34: host_nr = SYS_mkdirat; break;
    case 82: host_nr = SYS_fsync; break;
    case 83: host_nr = SYS_fdatasync; break;
    case 46: host_nr = SYS_ftruncate; break;
    case 198: host_nr = SYS_socket; break;
    case 203: host_nr = SYS_connect; break;
    case 206: host_nr = SYS_sendto; break;
    case 207: host_nr = SYS_recvfrom; break;
    case 113: host_nr = SYS_clock_gettime; break;
    case 278: host_nr = SYS_getrandom; break;
    case 124: host_nr = SYS_sched_yield; break;
    case 101: host_nr = SYS_nanosleep; break;
    case 59: host_nr = SYS_pipe2; break;
    case 23: host_nr = SYS_dup; break;
    case 24: host_nr = SYS_dup3; break;
    case 25: host_nr = SYS_fcntl; break;
    case 20: host_nr = SYS_epoll_create1; break;
    case 21: host_nr = SYS_epoll_ctl; break;
    case 22: host_nr = SYS_epoll_pwait; break;
    case 279: host_nr = SYS_memfd_create; break;
    case 19: host_nr = SYS_eventfd2; break;
    case 276: host_nr = SYS_renameat2; break;
    /* phase2 expansion: msg/epoll2/statx faces. statx stays
     * UK_PREF in the routing table; exec-subset membership
     * does not change the pick, it only proves the real
     * channel can serve it when context/score ever select it. */
    case 211: host_nr = SYS_sendmsg; break;
    case 212: host_nr = SYS_recvmsg; break;
#ifdef SYS_epoll_pwait2
    case 441: host_nr = SYS_epoll_pwait2; break;
#endif
#ifdef SYS_statx
    case 291: host_nr = SYS_statx; break;
#endif
    /* phase4 expansion: vector/positional + sync faces.
     * preadv2/pwritev2 flags pass through a5; the staged
     * faces below use plain read/write per chunk instead. */
    case 65: host_nr = SYS_readv; break;
    case 66: host_nr = SYS_writev; break;
    case 67: host_nr = SYS_pread64; break;
    case 68: host_nr = SYS_pwrite64; break;
#ifdef SYS_preadv
    case 69: host_nr = SYS_preadv; break;
#endif
#ifdef SYS_pwritev
    case 70: host_nr = SYS_pwritev; break;
#endif
#ifdef SYS_preadv2
    case 286: host_nr = SYS_preadv2; break;
#endif
#ifdef SYS_pwritev2
    case 287: host_nr = SYS_pwritev2; break;
#endif
    case 84: host_nr = SYS_sync_file_range; break;
    case 267: host_nr = SYS_syncfs; break;
    /* phase5 expansion: zero-copy copy faces. Both fds must
     * already be host fds and offset pointers host pointers
     * (or NULL); the yield plan below requires the caller's
     * BOTH_FD proof before dispatch may skip ukernel. */
#ifdef SYS_sendfile
    case 71: host_nr = SYS_sendfile; break;
#endif
#ifdef SYS_splice
    case 76: host_nr = SYS_splice; break;
#endif
#ifdef SYS_tee
    case 77: host_nr = SYS_tee; break;
#endif
#ifdef SYS_vmsplice
    case 75: host_nr = SYS_vmsplice; break;
#endif
#ifdef SYS_copy_file_range
    case 285: host_nr = SYS_copy_file_range; break;
#endif
    default: return UK_DUAL_E_UNSUPPORTED;
    }
    rc = syscall(host_nr, (long)a0, (long)a1, (long)a2,
                 (long)a3, (long)a4, (long)a5);
    if (rc < 0) return -(int64_t)errno;
    return (int64_t)rc;
#else
    (void)nr; (void)a0; (void)a1; (void)a2;
    (void)a3; (void)a4; (void)a5;
    return UK_DUAL_E_UNSUPPORTED;
#endif
}

/* ---- phase3: picked=real execution wiring + buf staging ----
 * uk_dual_dispatch3 is the bus execution entry: decide once
 * (unified probe, best channel -- not serial try-one-by-one),
 * write the ledger, and execute on the real kernel only when
 * picked=real AND the face is in the uk_dual_real_exec
 * subset. Otherwise nothing executes here and
 * fallback_channel reports the precomputed second choice
 * (picked=real outside the subset) or the picked ukernel
 * channel; the caller runs that channel, never a blind
 * retry of the real one. Real errors pass through as
 * -errno in result with executed=1. */
typedef struct {
    uk_dual_decision decision;
    int executed;         /* 1 = real kernel ran it */
    int64_t result;       /* raw result or -errno when executed */
    int fallback_channel; /* channel caller must run if !executed */
} uk_dual_exec_result3;

/* Exec-subset census; must mirror uk_dual_real_exec above. */
static inline int uk_dual_real_exec_supported3(uint32_t nr) {
    switch (nr) {
    case 63: case 64: case 56: case 57: case 62: case 35:
    case 34: case 82: case 83: case 46: case 198: case 203:
    case 206: case 207: case 113: case 278: case 124:
    case 101: case 59: case 23: case 24: case 25: case 20:
    case 21: case 22: case 279: case 19: case 276:
    case 211: case 212:
#ifdef SYS_epoll_pwait2
    case 441:
#endif
#ifdef SYS_statx
    case 291:
#endif
    case 65: case 66: case 67: case 68:
#ifdef SYS_preadv
    case 69:
#endif
#ifdef SYS_pwritev
    case 70:
#endif
#ifdef SYS_preadv2
    case 286:
#endif
#ifdef SYS_pwritev2
    case 287:
#endif
    case 84: case 267:
#ifdef SYS_sendfile
    case 71:
#endif
#ifdef SYS_splice
    case 76:
#endif
#ifdef SYS_tee
    case 77:
#endif
#ifdef SYS_vmsplice
    case 75:
#endif
#ifdef SYS_copy_file_range
    case 285:
#endif
        return 1;
    default:
        return 0;
    }
}

static inline int uk_dual_dispatch3(uk_dual_ledger *l, uint32_t nr,
                                    uint32_t ctx, uint32_t host_caps,
                                    int selinux_would_deny,
                                    int64_t a0, int64_t a1,
                                    int64_t a2, int64_t a3,
                                    int64_t a4, int64_t a5,
                                    uk_dual_exec_result3 *out) {
    uk_dual_exec_result3 r;
    int rc;
    if (!out) return UK_DUAL_E_INVAL;
    memset(&r, 0, sizeof(r));
    rc = uk_dual_decide(nr, ctx, host_caps, selinux_would_deny,
                        &r.decision);
    if (rc != 0) { *out = r; return rc; }
    if (l) {
        int64_t seq = uk_dual_ledger_write(l, &r.decision);
        if (seq > 0) r.decision.seq = (uint64_t)seq;
    }
    if (r.decision.picked == UK_DUAL_CH_REAL &&
        uk_dual_real_exec_supported3(nr)) {
        r.result = uk_dual_real_exec(nr, a0, a1, a2, a3, a4, a5);
        r.executed = 1;
        r.fallback_channel = UK_DUAL_CH_NONE;
    } else {
        r.executed = 0;
        r.result = UK_DUAL_E_UNSUPPORTED;
        r.fallback_channel =
            r.decision.picked == UK_DUAL_CH_REAL
                ? r.decision.second : r.decision.picked;
    }
    *out = r;
    return 0;
}

/* Buffer staging face for read(63)/write(64): the raw guest
 * buffer is guest VA, which forces ukernel. Staging copies
 * through a host buffer in bounded chunks, so context proves
 * BUF_HOST and a host-backed fd picks the real kernel:
 * write copies guest->staging->real write, read copies
 * real read->staging->guest (only bytes actually read).
 * Bounds are loud: guest_va+len past guest_mem_len returns
 * -EFAULT unexecuted, fd untouched. A guest-virtual fd face
 * (memfs/pty/...) still forces ukernel even staged --
 * staging never overrides fd identity. One ledger entry per
 * call however many chunks. Returns bytes moved, -errno on
 * real error (partial progress wins), UK_DUAL_E_UNSUPPORTED
 * when unexecuted, UK_DUAL_E_INVAL for a non-rw nr. */
#define UK_DUAL_STAGE_CHUNK3 8192u
static inline int64_t uk_dual_staged_rw3(uk_dual_ledger *l,
                                         uint32_t nr, int host_fd,
                                         uint8_t *guest_mem,
                                         uint64_t guest_mem_len,
                                         uint64_t guest_va,
                                         uint64_t len, int fd_face,
                                         uint32_t host_caps,
                                         uk_dual_exec_result3 *out) {
    uk_dual_exec_result3 r;
    uint32_t ctx;
    uint64_t done = 0;
    uint8_t stage[UK_DUAL_STAGE_CHUNK3];
    if (!out) return UK_DUAL_E_INVAL;
    memset(&r, 0, sizeof(r));
    r.fallback_channel = UK_DUAL_CH_UKERNEL;
    if (nr != 63 && nr != 64) { *out = r; return UK_DUAL_E_INVAL; }
    if (!guest_mem || guest_va > guest_mem_len ||
        len > guest_mem_len - guest_va) {
        *out = r;
        return -14; /* -EFAULT, loud, nothing executed */
    }
    ctx = uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0);
    if (uk_dual_decide(nr, ctx, host_caps, 0, &r.decision) != 0) {
        *out = r;
        return UK_DUAL_E_INVAL;
    }
    if (l) {
        int64_t seq = uk_dual_ledger_write(l, &r.decision);
        if (seq > 0) r.decision.seq = (uint64_t)seq;
    }
    if (r.decision.picked != UK_DUAL_CH_REAL ||
        !uk_dual_real_exec_supported3(nr)) {
        r.result = UK_DUAL_E_UNSUPPORTED;
        r.fallback_channel =
            r.decision.picked == UK_DUAL_CH_REAL
                ? r.decision.second : r.decision.picked;
        *out = r;
        return UK_DUAL_E_UNSUPPORTED;
    }
    r.executed = 1;
    r.fallback_channel = UK_DUAL_CH_NONE;
    while (done < len) {
        uint64_t chunk = len - done;
        int64_t n;
        if (chunk > UK_DUAL_STAGE_CHUNK3)
            chunk = UK_DUAL_STAGE_CHUNK3;
        if (nr == 64)
            memcpy(stage, guest_mem + guest_va + done,
                   (size_t)chunk);
        n = uk_dual_real_exec(nr, host_fd, (int64_t)stage,
                              (int64_t)chunk, 0, 0, 0);
        if (n < 0) {
            r.result = done ? (int64_t)done : n;
            *out = r;
            return r.result;
        }
        if (nr == 63 && n > 0)
            memcpy(guest_mem + guest_va + done, stage, (size_t)n);
        done += (uint64_t)n;
        if ((uint64_t)n < chunk) break; /* EOF / short write */
    }
    r.result = (int64_t)done;
    *out = r;
    return (int64_t)done;
}

/* ---- phase4: staged positional/vector + fd-state sync ----
 * pread64(67)/pwrite64(68) staging: same host-staging copy
 * discipline as phase3 read/write, plus an explicit file
 * offset; the host fd position never moves. Negative offset
 * is -EINVAL and out-of-bounds guest VA is -EFAULT, both
 * loud and unexecuted. One ledger entry per call. */
static inline int64_t uk_dual_staged_prw4(uk_dual_ledger *l,
                                          uint32_t nr, int host_fd,
                                          uint8_t *guest_mem,
                                          uint64_t guest_mem_len,
                                          uint64_t guest_va,
                                          uint64_t len,
                                          int64_t offset, int fd_face,
                                          uint32_t host_caps,
                                          uk_dual_exec_result3 *out) {
    uk_dual_exec_result3 r;
    uint32_t ctx;
    uint64_t done = 0;
    uint8_t stage[UK_DUAL_STAGE_CHUNK3];
    if (!out) return UK_DUAL_E_INVAL;
    memset(&r, 0, sizeof(r));
    r.fallback_channel = UK_DUAL_CH_UKERNEL;
    if (nr != 67 && nr != 68) { *out = r; return UK_DUAL_E_INVAL; }
    if (offset < 0) { *out = r; return -22; /* -EINVAL */ }
    if (!guest_mem || guest_va > guest_mem_len ||
        len > guest_mem_len - guest_va) {
        *out = r;
        return -14; /* -EFAULT, loud, nothing executed */
    }
    ctx = uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0);
    if (uk_dual_decide(nr, ctx, host_caps, 0, &r.decision) != 0) {
        *out = r;
        return UK_DUAL_E_INVAL;
    }
    if (l) {
        int64_t seq = uk_dual_ledger_write(l, &r.decision);
        if (seq > 0) r.decision.seq = (uint64_t)seq;
    }
    if (r.decision.picked != UK_DUAL_CH_REAL ||
        !uk_dual_real_exec_supported3(nr)) {
        r.result = UK_DUAL_E_UNSUPPORTED;
        r.fallback_channel =
            r.decision.picked == UK_DUAL_CH_REAL
                ? r.decision.second : r.decision.picked;
        *out = r;
        return UK_DUAL_E_UNSUPPORTED;
    }
    r.executed = 1;
    r.fallback_channel = UK_DUAL_CH_NONE;
    while (done < len) {
        uint64_t chunk = len - done;
        int64_t n;
        if (chunk > UK_DUAL_STAGE_CHUNK3)
            chunk = UK_DUAL_STAGE_CHUNK3;
        if (nr == 68)
            memcpy(stage, guest_mem + guest_va + done,
                   (size_t)chunk);
        n = uk_dual_real_exec(nr, host_fd, (int64_t)stage,
                              (int64_t)chunk,
                              offset + (int64_t)done, 0, 0);
        if (n < 0) {
            r.result = done ? (int64_t)done : n;
            *out = r;
            return r.result;
        }
        if (nr == 67 && n > 0)
            memcpy(guest_mem + guest_va + done, stage, (size_t)n);
        done += (uint64_t)n;
        if ((uint64_t)n < chunk) break; /* EOF / short write */
    }
    r.result = (int64_t)done;
    *out = r;
    return (int64_t)done;
}

/* Staged readv(65)/writev(66): caller lists guest segments;
 * EVERY segment is bounds-checked before anything executes,
 * so one bad segment is -EFAULT with the fd untouched (no
 * partial vector). Execution stages segment by segment in
 * order; a short read fills earlier segments first and
 * leaves later segment bytes untouched. niov outside
 * 1..1024 (IOV_MAX) is -EINVAL unexecuted. One ledger
 * entry per call however many segments/chunks. */
typedef struct {
    uint64_t va;   /* guest VA of the segment */
    uint64_t len;
} uk_dual_iov4;

static inline int64_t uk_dual_staged_iov4(uk_dual_ledger *l,
                                          uint32_t nr, int host_fd,
                                          uint8_t *guest_mem,
                                          uint64_t guest_mem_len,
                                          const uk_dual_iov4 *segs,
                                          uint32_t niov, int fd_face,
                                          uint32_t host_caps,
                                          uk_dual_exec_result3 *out) {
    uk_dual_exec_result3 r;
    uint32_t ctx, i;
    uint64_t done = 0;
    uint8_t stage[UK_DUAL_STAGE_CHUNK3];
    if (!out) return UK_DUAL_E_INVAL;
    memset(&r, 0, sizeof(r));
    r.fallback_channel = UK_DUAL_CH_UKERNEL;
    if (nr != 65 && nr != 66) { *out = r; return UK_DUAL_E_INVAL; }
    if (!segs || niov == 0 || niov > 1024) {
        *out = r;
        return -22; /* -EINVAL */
    }
    if (!guest_mem) { *out = r; return -14; }
    for (i = 0; i < niov; i++) {
        if (segs[i].va > guest_mem_len ||
            segs[i].len > guest_mem_len - segs[i].va) {
            *out = r;
            return -14; /* -EFAULT, nothing executed */
        }
    }
    ctx = uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0);
    if (uk_dual_decide(nr, ctx, host_caps, 0, &r.decision) != 0) {
        *out = r;
        return UK_DUAL_E_INVAL;
    }
    if (l) {
        int64_t seq = uk_dual_ledger_write(l, &r.decision);
        if (seq > 0) r.decision.seq = (uint64_t)seq;
    }
    if (r.decision.picked != UK_DUAL_CH_REAL ||
        !uk_dual_real_exec_supported3(nr)) {
        r.result = UK_DUAL_E_UNSUPPORTED;
        r.fallback_channel =
            r.decision.picked == UK_DUAL_CH_REAL
                ? r.decision.second : r.decision.picked;
        *out = r;
        return UK_DUAL_E_UNSUPPORTED;
    }
    r.executed = 1;
    r.fallback_channel = UK_DUAL_CH_NONE;
    for (i = 0; i < niov; i++) {
        uint64_t seg_done = 0;
        while (seg_done < segs[i].len) {
            uint64_t chunk = segs[i].len - seg_done;
            int64_t n;
            if (chunk > UK_DUAL_STAGE_CHUNK3)
                chunk = UK_DUAL_STAGE_CHUNK3;
            if (nr == 66)
                memcpy(stage,
                       guest_mem + segs[i].va + seg_done,
                       (size_t)chunk);
            n = uk_dual_real_exec(nr == 65 ? 63 : 64, host_fd,
                                  (int64_t)stage, (int64_t)chunk,
                                  0, 0, 0);
            if (n < 0) {
                r.result = done ? (int64_t)done : n;
                *out = r;
                return r.result;
            }
            if (nr == 65 && n > 0)
                memcpy(guest_mem + segs[i].va + seg_done, stage,
                       (size_t)n);
            seg_done += (uint64_t)n;
            done += (uint64_t)n;
            if ((uint64_t)n < chunk) {
                r.result = (int64_t)done;
                *out = r;
                return (int64_t)done; /* EOF / short write */
            }
        }
    }
    r.result = (int64_t)done;
    *out = r;
    return (int64_t)done;
}

/* Guest fd-state sync for lseek(62)/close(57): the reason
 * these faces are not wired into uk_sys_inner yet is that
 * real execution must move the guest-visible offset/open
 * state in lockstep. This state block is that contract:
 * guest_off updates only on real lseek success (error keeps
 * the old offset), guest_open clears only on real close
 * success, and a closed guest fd answers -EBADF without
 * re-executing on the real kernel (no double close). A
 * guest-virtual face stays unexecuted, state untouched. */
typedef struct {
    int host_fd;      /* translated host fd, -1 when closed */
    int guest_open;   /* guest-visible open flag */
    int64_t guest_off; /* guest-visible file offset */
} uk_dual_fd_state4;

static inline int64_t uk_dual_lseek_sync4(uk_dual_ledger *l,
                                          uk_dual_fd_state4 *st,
                                          int64_t offset, int whence,
                                          int fd_face,
                                          uint32_t host_caps,
                                          uk_dual_exec_result3 *out) {
    uk_dual_exec_result3 r;
    if (!out || !st) return UK_DUAL_E_INVAL;
    memset(&r, 0, sizeof(r));
    r.fallback_channel = UK_DUAL_CH_UKERNEL;
    if (!st->guest_open || st->host_fd < 0) {
        *out = r;
        return -9; /* -EBADF, unexecuted */
    }
    if (uk_dual_dispatch3(l, 62,
            uk_dual_ctx_autofill(62, fd_face, NULL, 0, 1),
            host_caps, 0, st->host_fd, offset, whence, 0, 0, 0,
            &r) != 0) {
        *out = r;
        return UK_DUAL_E_INVAL;
    }
    if (r.executed && r.result >= 0)
        st->guest_off = r.result;
    *out = r;
    return r.executed ? r.result : UK_DUAL_E_UNSUPPORTED;
}

static inline int64_t uk_dual_close_sync4(uk_dual_ledger *l,
                                          uk_dual_fd_state4 *st,
                                          int fd_face,
                                          uint32_t host_caps,
                                          uk_dual_exec_result3 *out) {
    uk_dual_exec_result3 r;
    if (!out || !st) return UK_DUAL_E_INVAL;
    memset(&r, 0, sizeof(r));
    r.fallback_channel = UK_DUAL_CH_UKERNEL;
    if (!st->guest_open || st->host_fd < 0) {
        *out = r;
        return -9; /* -EBADF, never double-close real fd */
    }
    if (uk_dual_dispatch3(l, 57,
            uk_dual_ctx_autofill(57, fd_face, NULL, 0, 1),
            host_caps, 0, st->host_fd, 0, 0, 0, 0, 0,
            &r) != 0) {
        *out = r;
        return UK_DUAL_E_INVAL;
    }
    if (r.executed && r.result == 0) {
        st->guest_open = 0;
        st->host_fd = -1;
    }
    *out = r;
    return r.executed ? r.result : UK_DUAL_E_UNSUPPORTED;
}

/* ---- phase5: dispatch-yield design ----
 * Why read/write/lseek/close are not wired into uk_sys_inner
 * yet: the phase3/4 hook pre-executes on the real kernel and
 * then ukernel dispatch runs the same face again, which would
 * double-advance the file offset / double-close the fd. The
 * yield contract fixes the dispatch shape:
 *   YIELD_NONE5  caller runs ukernel dispatch as today;
 *   YIELD_REAL5  real channel executes exactly once, caller
 *                MUST skip ukernel same-face dispatch and
 *                return guest_result to the guest;
 *   YIELD_DUAL5  idempotent durability faces (fsync/
 *                fdatasync/syncfs): real channel runs for
 *                durability, ukernel dispatch still runs for
 *                its virtual semantics (errseq/persist).
 * A face yields only when the bus picked REAL *and* the
 * caller proves the state-sync precondition for that face:
 * staging copy for buf faces, fd-state block for lseek/close,
 * both fds host-backed for two-fd copy faces. Missing proof
 * is YIELD_NONE5, never a blind real execution. This phase
 * proves the contract in the bus header; uk_sys_inner wiring
 * (env-gated, guest fd table -> fd_state) is the next phase.
 * Android real-device direct execution unverified. */
enum uk_dual_yield5 {
    UK_DUAL_YIELD_NONE5 = 0,
    UK_DUAL_YIELD_REAL5 = 1,
    UK_DUAL_YIELD_DUAL5 = 2
};
#define UK_DUAL_PROOF_STAGING5  (1u << 0) /* buf staging ready */
#define UK_DUAL_PROOF_FD_STATE5 (1u << 1) /* fd_state sync held */
#define UK_DUAL_PROOF_BOTH_FD5  (1u << 2) /* both fds host fds */

static inline int uk_dual_yield_plan5(uint32_t nr, uint32_t ctx,
                                      uint32_t host_caps,
                                      uint32_t proof,
                                      uk_dual_decision *out_decision) {
    uk_dual_decision d;
    if (uk_dual_decide(nr, ctx, host_caps, 0, &d) != 0)
        return UK_DUAL_YIELD_NONE5;
    if (out_decision) *out_decision = d;
    if (d.picked != UK_DUAL_CH_REAL) return UK_DUAL_YIELD_NONE5;
    switch (nr) {
    case 82: case 83: case 267: /* fsync/fdatasync/syncfs */
        return UK_DUAL_YIELD_DUAL5;
    case 63: case 64: case 65: case 66: /* read/write/readv/writev */
    case 67: case 68:                   /* pread64/pwrite64 */
    case 69: case 70:    /* phase11 preadv/pwritev */
    case 286: case 287: /* phase10 preadv2/pwritev2 */
        return (proof & UK_DUAL_PROOF_STAGING5)
                   ? UK_DUAL_YIELD_REAL5 : UK_DUAL_YIELD_NONE5;
    case 62: case 57:                   /* lseek/close */
        return (proof & UK_DUAL_PROOF_FD_STATE5)
                   ? UK_DUAL_YIELD_REAL5 : UK_DUAL_YIELD_NONE5;
    case 75: /* phase20 vmsplice: staged guest iov */
        return (proof & UK_DUAL_PROOF_STAGING5)
                   ? UK_DUAL_YIELD_REAL5 : UK_DUAL_YIELD_NONE5;
    case 71: case 76: case 77: case 285: /* sendfile/splice/tee/cfr */
        return (proof & UK_DUAL_PROOF_BOTH_FD5)
                   ? UK_DUAL_YIELD_REAL5 : UK_DUAL_YIELD_NONE5;
    default: /* picked real but no yield contract yet */
        return UK_DUAL_YIELD_NONE5;
    }
}

typedef struct {
    int plan;             /* enum uk_dual_yield5 */
    int yielded;          /* 1 = caller must skip ukernel face */
    int64_t guest_result; /* return value for the guest */
    uk_dual_exec_result3 exec;
} uk_dual_yield_result5;

/* Yield executor for read(63)/write(64)/lseek(62)/close(57).
 * len_or_offset is the byte count for read/write and the
 * offset for lseek; whence only for lseek. On YIELD_REAL5
 * the face executes exactly once (staged rw / fd-state sync)
 * and guest_off/guest_open move in lockstep; yielded=1 even
 * when the real result is a loud -errno (bounds -EFAULT,
 * double-close -EBADF), because that result IS the guest
 * result and ukernel must not run the face again. On
 * YIELD_NONE5 nothing executes and UK_DUAL_E_UNSUPPORTED is
 * returned for the caller to run ukernel dispatch. Copy
 * faces (71/76/77/285) have a plan but no executor yet:
 * UK_DUAL_E_INVAL, yielded=0. One ledger entry per call via
 * the underlying staged/sync helper. */
static inline int64_t uk_dual_yield_exec5(
        uk_dual_ledger *l, uint32_t nr, uk_dual_fd_state4 *st,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        uint64_t guest_va, int64_t len_or_offset, int whence,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    uint32_t ctx;
    int64_t n;
    if (!out || !st) return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (nr != 63 && nr != 64 && nr != 62 && nr != 57) {
        *out = yr;
        return UK_DUAL_E_INVAL;
    }
    ctx = uk_dual_ctx_autofill(nr, fd_face, NULL, 0,
                               (nr == 63 || nr == 64) ? 0 : 1);
    yr.plan = uk_dual_yield_plan5(nr, ctx, host_caps, proof,
                                  &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    yr.yielded = 1;
    if (nr == 63 || nr == 64) {
        if (!st->guest_open || st->host_fd < 0) {
            yr.guest_result = -9; /* -EBADF */
            *out = yr;
            return yr.guest_result;
        }
        n = uk_dual_staged_rw3(l, nr, st->host_fd, guest_mem,
                               guest_mem_len,
                               guest_va,
                               len_or_offset < 0
                                   ? 0 : (uint64_t)len_or_offset,
                               fd_face, host_caps, &yr.exec);
        if (n > 0) st->guest_off += n; /* single advance */
    } else if (nr == 62) {
        n = uk_dual_lseek_sync4(l, st, len_or_offset, whence,
                                fd_face, host_caps, &yr.exec);
    } else {
        n = uk_dual_close_sync4(l, st, fd_face, host_caps,
                                &yr.exec);
    }
    yr.guest_result = n;
    *out = yr;
    return n;
}

/* ---- phase6: yield executors prw / iov / copy faces ----
 * Same contract as uk_dual_yield_exec5: YIELD_REAL5 executes
 * exactly once on the real kernel, yielded=1 even on loud
 * -errno; YIELD_NONE5 executes nothing and returns
 * UK_DUAL_E_UNSUPPORTED for ukernel dispatch. Positional
 * pread64(67)/pwrite64(68) never move guest_off. Vector
 * readv(65)/writev(66) advance guest_off once by the byte
 * total. Two-fd copy faces sendfile(71)/splice(76)/tee(77)/
 * copy_file_range(285) take guest offset-pointer VAs
 * (-1 = NULL): a non-NULL offset is copied in from guest
 * memory, the real kernel updates it, and the new value is
 * copied back; guest_off of that side does not move (Linux
 * semantics). A NULL offset advances that side's guest_off
 * by the byte total (tee has no offsets). A bad offset VA
 * is -EFAULT yielded with nothing executed. Android
 * real-device direct execution unverified. */
static inline int64_t uk_dual_yield_exec_prw6(
        uk_dual_ledger *l, uint32_t nr, uk_dual_fd_state4 *st,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        uint64_t guest_va, int64_t len, int64_t offset,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    int64_t n;
    if (!out || !st) return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (nr != 67 && nr != 68) { *out = yr; return UK_DUAL_E_INVAL; }
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    yr.yielded = 1;
    if (!st->guest_open || st->host_fd < 0) {
        yr.guest_result = -9; /* -EBADF */
        *out = yr;
        return yr.guest_result;
    }
    n = uk_dual_staged_prw4(l, nr, st->host_fd, guest_mem,
                            guest_mem_len, guest_va,
                            len < 0 ? 0 : (uint64_t)len, offset,
                            fd_face, host_caps, &yr.exec);
    yr.guest_result = n; /* guest_off untouched: positional */
    *out = yr;
    return n;
}

static inline int64_t uk_dual_yield_exec_iov6(
        uk_dual_ledger *l, uint32_t nr, uk_dual_fd_state4 *st,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        const uk_dual_iov4 *segs, uint32_t niov,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    int64_t n;
    if (!out || !st) return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (nr != 65 && nr != 66) { *out = yr; return UK_DUAL_E_INVAL; }
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    yr.yielded = 1;
    if (!st->guest_open || st->host_fd < 0) {
        yr.guest_result = -9; /* -EBADF */
        *out = yr;
        return yr.guest_result;
    }
    n = uk_dual_staged_iov4(l, nr, st->host_fd, guest_mem,
                            guest_mem_len, segs, niov,
                            fd_face, host_caps, &yr.exec);
    if (n > 0) st->guest_off += n; /* single advance */
    yr.guest_result = n;
    *out = yr;
    return n;
}

/* phase9: append-out proof lives in the phase7 section
 * below; forward-declared for the copy6 guard. */
static inline int uk_dual_hostfd_append7(int host_fd);

static inline int64_t uk_dual_yield_exec_copy6(
        uk_dual_ledger *l, uint32_t nr,
        uk_dual_fd_state4 *st_in, uk_dual_fd_state4 *st_out,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        int64_t off_in_va, int64_t off_out_va,
        int64_t len, int64_t flags,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    int64_t n, off_in = 0, off_out = 0;
    int use_in, use_out;
    if (!out || !st_in || !st_out) return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (nr != 71 && nr != 76 && nr != 77 && nr != 285) {
        *out = yr;
        return UK_DUAL_E_INVAL;
    }
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* phase9 append-out guard: sendfile(71)/cfr(285) into
     * an O_APPEND out fd do not compose with yield - the
     * real kernel refuses (host probe 2027-01-02: sendfile
     * -EINVAL, copy_file_range -EBADF) while ukernel
     * dispatch copies, so executing would change the guest
     * result. Decline here too, not only in the hook, with
     * nothing executed. splice/tee keep their hook decline
     * (guest pipe has no host fd proof). */
    if ((nr == 71 || nr == 285) && st_out->host_fd >= 0 &&
        uk_dual_hostfd_append7(st_out->host_fd)) {
        yr.plan = UK_DUAL_YIELD_NONE5;
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    yr.yielded = 1;
    if (!st_in->guest_open || st_in->host_fd < 0 ||
        !st_out->guest_open || st_out->host_fd < 0) {
        yr.guest_result = -9; /* -EBADF */
        *out = yr;
        return yr.guest_result;
    }
    use_in = (nr != 77 && off_in_va >= 0);
    use_out = ((nr == 76 || nr == 285) && off_out_va >= 0);
    if ((use_in && (!guest_mem ||
                    (uint64_t)off_in_va > guest_mem_len ||
                    guest_mem_len - (uint64_t)off_in_va < 8)) ||
        (use_out && (!guest_mem ||
                     (uint64_t)off_out_va > guest_mem_len ||
                     guest_mem_len - (uint64_t)off_out_va < 8))) {
        yr.guest_result = -14; /* -EFAULT, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (use_in) memcpy(&off_in, guest_mem + off_in_va, 8);
    if (use_out) memcpy(&off_out, guest_mem + off_out_va, 8);
    if (nr == 71)        /* sendfile(out, in, off_in*, len) */
        n = uk_dual_dispatch3(l, nr,
                uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
                host_caps, 0, st_out->host_fd, st_in->host_fd,
                use_in ? (int64_t)&off_in : 0, len, 0, 0,
                &yr.exec);
    else if (nr == 77)   /* tee(in, out, len, flags) */
        n = uk_dual_dispatch3(l, nr,
                uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
                host_caps, 0, st_in->host_fd, st_out->host_fd,
                len, flags, 0, 0, &yr.exec);
    else                 /* splice/cfr(in, off_in*, out,
                          * off_out*, len, flags) */
        n = uk_dual_dispatch3(l, nr,
                uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
                host_caps, 0, st_in->host_fd,
                use_in ? (int64_t)&off_in : 0, st_out->host_fd,
                use_out ? (int64_t)&off_out : 0, len, flags,
                &yr.exec);
    if (n == UK_DUAL_E_UNSUPPORTED || !yr.exec.executed) {
        yr.yielded = 0; /* bus declined: ukernel dispatch runs */
        yr.guest_result = UK_DUAL_E_UNSUPPORTED;
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    n = yr.exec.result;
    if (n > 0) {
        if (use_in) memcpy(guest_mem + off_in_va, &off_in, 8);
        else if (nr != 77) st_in->guest_off += n;
        if (use_out) memcpy(guest_mem + off_out_va, &off_out, 8);
        else if (nr != 77) st_out->guest_off += n;
    }
    yr.guest_result = n;
    *out = yr;
    return n;
}

/* ---- phase7: hostfd writable/append proof ----
 * Write-side yield faces (write/writev/pwrite and the out
 * side of sendfile/copy_file_range) may only execute on the
 * real kernel when the host fd itself is writable. Hostfiles
 * are opened O_RDONLY today and the ukernel face answers
 * -EROFS; an unguarded real write would turn that into
 * -EBADF (measured) or, if a lower-layer fd ever became
 * writable without guest write semantics, write through the
 * overlay. The proof is the fd's own F_GETFL accmode, not
 * the guest flags. Append state is reported separately:
 * append faces do not yield yet, because guest and host
 * append state must match and the guest offset must resync
 * from the real end-of-file after the write (assessed in
 * phase7, deferred until a writable host-backed face
 * exists). Bad fds prove nothing: both return 0. Android
 * real-device direct execution unverified. */
static inline int uk_dual_hostfd_writable7(int host_fd) {
#if defined(__linux__)
    int fl;
    if (host_fd < 0) return 0;
    fl = fcntl(host_fd, F_GETFL);
    if (fl < 0) return 0;
    return (fl & O_ACCMODE) != O_RDONLY;
#else
    (void)host_fd;
    return 0;
#endif
}

static inline int uk_dual_hostfd_append7(int host_fd) {
#if defined(__linux__)
    int fl;
    if (host_fd < 0) return 0;
    fl = fcntl(host_fd, F_GETFL);
    if (fl < 0) return 0;
    return (fl & O_APPEND) != 0;
#else
    (void)host_fd;
    return 0;
#endif
}

/* ---- phase8: append-write yield with EOF resync ----
 * phase7 deferred append faces: guest and host append state
 * must match, and after an append write the guest offset
 * must resync from the real end of file, because the file
 * may have grown externally since the guest offset was
 * taken (byte-count advance would fork the offset). The
 * executor enforces the host half of the match itself:
 * the host fd must prove writable AND O_APPEND (F_GETFL),
 * otherwise YIELD_NONE5 with nothing executed - the caller
 * (hook) enforces the guest append bit the same way, so a
 * mismatch either way stays on ukernel dispatch. On yield,
 * write(64)/writev(66) execute exactly once through the
 * staged helpers and guest_off resyncs to the true EOF
 * (lseek SEEK_END, which also leaves the host fd position
 * at the same end the append write left it). Resync runs
 * on any non-negative result, including a zero write, so
 * guest_off always names the real tail after the face.
 * pwrite64 append and sendfile/cfr append-out keep
 * declining in the hook: their offset arguments do not
 * compose with append state. Android real-device direct
 * execution unverified. */
static inline int uk_dual_append_resync8(uk_dual_fd_state4 *st) {
#if defined(__linux__)
    off_t end;
    if (!st || st->host_fd < 0) return 0;
    end = lseek(st->host_fd, 0, SEEK_END);
    if (end < 0) return 0;
    st->guest_off = (int64_t)end;
    return 1;
#else
    (void)st;
    return 0;
#endif
}

static inline int64_t uk_dual_yield_exec_append8(
        uk_dual_ledger *l, uint32_t nr, uk_dual_fd_state4 *st,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        uint64_t guest_va, int64_t len,
        const uk_dual_iov4 *segs, uint32_t niov,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    int64_t n;
    if (!out || !st) return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (nr != 64 && nr != 66) { *out = yr; return UK_DUAL_E_INVAL; }
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* host half of the append match, proven on the fd */
    if (!st->guest_open || st->host_fd < 0 ||
        !uk_dual_hostfd_writable7(st->host_fd) ||
        !uk_dual_hostfd_append7(st->host_fd)) {
        yr.plan = UK_DUAL_YIELD_NONE5;
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    yr.yielded = 1;
    if (nr == 64)
        n = uk_dual_staged_rw3(l, nr, st->host_fd, guest_mem,
                               guest_mem_len, guest_va,
                               len < 0 ? 0 : (uint64_t)len,
                               fd_face, host_caps, &yr.exec);
    else
        n = uk_dual_staged_iov4(l, nr, st->host_fd, guest_mem,
                                guest_mem_len, segs, niov,
                                fd_face, host_caps, &yr.exec);
    if (n >= 0) (void)uk_dual_append_resync8(st);
    yr.guest_result = n;
    *out = yr;
    return n;
}

/* ---- phase9: pwrite64 append yield ----
 * phase8 left pwrite64(68) append declining on the guess
 * that its offset argument does not compose with append
 * state. Host probe (2027-01-02, host Linux) settles it:
 * pwrite on an O_APPEND fd appends at the true EOF and
 * ignores the offset argument entirely (far offset too),
 * the fd position does not move, and a negative offset is
 * -EINVAL. That composes cleanly: the executor enforces
 * the host half of the append match (writable + O_APPEND
 * by F_GETFL) and declines negative offsets, the hook
 * enforces the guest append bit, mismatch either way
 * stays on ukernel dispatch with nothing executed. On
 * yield the staged positional helper runs exactly once -
 * chunk offsets are ignored by the real kernel under
 * O_APPEND, chunks append in order - and guest_off is
 * untouched (positional face, no EOF resync: unlike
 * write/writev the guest offset never claimed the tail).
 * Copy append-out is the opposite shape and keeps
 * declining (copy6 guard above). Android real-device
 * direct execution unverified. */
static inline int64_t uk_dual_yield_exec_pwrite_append9(
        uk_dual_ledger *l, uint32_t nr, uk_dual_fd_state4 *st,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        uint64_t guest_va, int64_t len, int64_t offset,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    int64_t n;
    if (!out || !st) return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (nr != 68) { *out = yr; return UK_DUAL_E_INVAL; }
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* host half of the append match, proven on the fd;
     * negative offset keeps ukernel -EINVAL semantics */
    if (offset < 0 || !st->guest_open || st->host_fd < 0 ||
        !uk_dual_hostfd_writable7(st->host_fd) ||
        !uk_dual_hostfd_append7(st->host_fd)) {
        yr.plan = UK_DUAL_YIELD_NONE5;
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    yr.yielded = 1;
    n = uk_dual_staged_prw4(l, nr, st->host_fd, guest_mem,
                            guest_mem_len, guest_va,
                            len < 0 ? 0 : (uint64_t)len, offset,
                            fd_face, host_caps, &yr.exec);
    yr.guest_result = n; /* guest_off untouched: positional */
    *out = yr;
    return n;
}

/* ---- phase10: preadv2/pwritev2 vector-positional yield ----
 * 286/287 were REAL_PREF in the routing table with real-exec
 * support since phase4, but had no yield contract, so the
 * hook never offered them. Host probe (2027-01-02, host
 * Linux): positional vector faces do not move the fd
 * position; pwritev on an O_APPEND fd appends at the true
 * EOF ignoring the offset; RWF_APPEND(16) appends on a
 * plain fd; offset -2 is -EINVAL; unknown flags are
 * -EOPNOTSUPP. Only the plain face composes with yield:
 * flags==0 and offset>=0, plus host accmode proof on the
 * fd itself (readable for 286, writable and NOT append for
 * 287 - an append host fd would silently retarget the
 * write to EOF). RWF flags, offset -1 (current-position
 * face), append either side, and accmode mismatch all
 * decline to ukernel dispatch, which owns those semantics,
 * with nothing executed. On yield every segment is bounds
 * checked before anything runs (one bad segment is -EFAULT
 * yielded, fd untouched, mirroring staged iov4), then
 * staged positional chunks run exactly once in segment
 * order at offset+done; a short read fills earlier
 * segments first. guest_off never moves. One ledger entry
 * per call. Android real-device direct unverified. */
static inline int uk_dual_hostfd_readable10(int host_fd) {
#if defined(__linux__)
    int fl;
    if (host_fd < 0) return 0;
    fl = fcntl(host_fd, F_GETFL);
    if (fl < 0) return 0;
    return (fl & O_ACCMODE) != O_WRONLY;
#else
    (void)host_fd;
    return 0;
#endif
}

static inline int64_t uk_dual_yield_exec_prwv10(
        uk_dual_ledger *l, uint32_t nr, uk_dual_fd_state4 *st,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        const uk_dual_iov4 *segs, uint32_t niov,
        int64_t offset, uint32_t flags,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    uint64_t done = 0;
    uint32_t i;
    uint8_t stage[UK_DUAL_STAGE_CHUNK3];
    if (!out || !st) return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (nr != 286 && nr != 287) {
        *out = yr;
        return UK_DUAL_E_INVAL;
    }
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* plain face only; host half proven on the fd itself */
    if (flags != 0 || offset < 0 || !st->guest_open ||
        st->host_fd < 0 ||
        (nr == 286 && !uk_dual_hostfd_readable10(st->host_fd)) ||
        (nr == 287 &&
         (!uk_dual_hostfd_writable7(st->host_fd) ||
          uk_dual_hostfd_append7(st->host_fd)))) {
        yr.plan = UK_DUAL_YIELD_NONE5;
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    yr.yielded = 1;
    if (!segs || niov == 0 || niov > 1024) {
        yr.guest_result = -22; /* -EINVAL, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (!guest_mem) {
        yr.guest_result = -14; /* -EFAULT */
        *out = yr;
        return yr.guest_result;
    }
    for (i = 0; i < niov; i++) {
        if (segs[i].va > guest_mem_len ||
            segs[i].len > guest_mem_len - segs[i].va) {
            yr.guest_result = -14; /* -EFAULT, fd untouched */
            *out = yr;
            return yr.guest_result;
        }
    }
    if (l) {
        int64_t seq = uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.exec.executed = 1;
    yr.exec.fallback_channel = UK_DUAL_CH_NONE;
    for (i = 0; i < niov; i++) {
        uint64_t seg_done = 0;
        while (seg_done < segs[i].len) {
            uint64_t chunk = segs[i].len - seg_done;
            int64_t n;
            if (chunk > UK_DUAL_STAGE_CHUNK3)
                chunk = UK_DUAL_STAGE_CHUNK3;
            if (nr == 287)
                memcpy(stage,
                       guest_mem + segs[i].va + seg_done,
                       (size_t)chunk);
            n = uk_dual_real_exec(nr == 286 ? 67 : 68,
                                  st->host_fd, (int64_t)stage,
                                  (int64_t)chunk,
                                  offset + (int64_t)done, 0, 0);
            if (n < 0) {
                yr.exec.result = done ? (int64_t)done : n;
                yr.guest_result = yr.exec.result;
                *out = yr;
                return yr.guest_result;
            }
            if (nr == 286 && n > 0)
                memcpy(guest_mem + segs[i].va + seg_done, stage,
                       (size_t)n);
            seg_done += (uint64_t)n;
            done += (uint64_t)n;
            if ((uint64_t)n < chunk) {
                yr.exec.result = (int64_t)done;
                yr.guest_result = (int64_t)done;
                *out = yr;
                return yr.guest_result; /* EOF / short write */
            }
        }
    }
    yr.exec.result = (int64_t)done;
    yr.guest_result = (int64_t)done; /* guest_off untouched */
    *out = yr;
    return yr.guest_result;
}

/* ---- phase11: preadv/pwritev + double-append yield ----
 * 69/70 were absent from the routing table (unknown face,
 * never real) although arg-shape already claimed them.
 * Host probe (2027-01-02, host Linux): preadv/pwritev
 * offset<0 is -EINVAL -- the ukernel -1 current-position
 * face is a ukernel-owned divergence and never yields;
 * pwritev on an O_APPEND fd appends at true EOF ignoring
 * offset; pwritev2 RWF_APPEND(16) on an append fd appends,
 * RWF_NOAPPEND(0x20) writes at offset. This executor
 * generalizes prwv10 to 69/70/286/287 and adds the
 * double-append write face: guest append bit or RWF_APPEND
 * AND host writable+append, offset>=0 ignored, staged
 * append writes exactly once in segment order, guest_off
 * untouched (pwrite-append face, phase9). Plain face as
 * phase10. Append mismatch either side, RWF_NOAPPEND or
 * other flags, offset<0 all decline to ukernel dispatch
 * with nothing executed. Bounds pre-checked whole-table
 * before anything runs. One ledger entry per call.
 * Android real-device direct unverified. */
static inline int64_t uk_dual_yield_exec_prwv11(
        uk_dual_ledger *l, uint32_t nr, uk_dual_fd_state4 *st,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        const uk_dual_iov4 *segs, uint32_t niov,
        int64_t offset, uint32_t flags, int guest_append,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    uint64_t done = 0;
    uint32_t i;
    int is_write, append_face;
    uint8_t stage[UK_DUAL_STAGE_CHUNK3];
    if (!out || !st) return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (nr != 69 && nr != 70 && nr != 286 && nr != 287) {
        *out = yr;
        return UK_DUAL_E_INVAL;
    }
    is_write = (nr == 70 || nr == 287);
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    append_face = is_write &&
        (guest_append || flags == 16u) &&
        (flags == 0 || flags == 16u);
    if (offset < 0 || !st->guest_open || st->host_fd < 0 ||
        (!is_write && flags != 0) ||
        (!is_write &&
         !uk_dual_hostfd_readable10(st->host_fd)) ||
        (is_write && !append_face &&
         (guest_append || flags != 0 ||
          !uk_dual_hostfd_writable7(st->host_fd) ||
          uk_dual_hostfd_append7(st->host_fd))) ||
        (append_face &&
         (!uk_dual_hostfd_writable7(st->host_fd) ||
          !uk_dual_hostfd_append7(st->host_fd)))) {
        yr.plan = UK_DUAL_YIELD_NONE5;
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    yr.yielded = 1;
    if (!segs || niov == 0 || niov > 1024) {
        yr.guest_result = -22; /* -EINVAL, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (!guest_mem) {
        yr.guest_result = -14; /* -EFAULT */
        *out = yr;
        return yr.guest_result;
    }
    for (i = 0; i < niov; i++) {
        if (segs[i].va > guest_mem_len ||
            segs[i].len > guest_mem_len - segs[i].va) {
            yr.guest_result = -14; /* -EFAULT, fd untouched */
            *out = yr;
            return yr.guest_result;
        }
    }
    if (l) {
        int64_t seq = uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.exec.executed = 1;
    yr.exec.fallback_channel = UK_DUAL_CH_NONE;
    for (i = 0; i < niov; i++) {
        uint64_t seg_done = 0;
        while (seg_done < segs[i].len) {
            uint64_t chunk = segs[i].len - seg_done;
            int64_t n;
            if (chunk > UK_DUAL_STAGE_CHUNK3)
                chunk = UK_DUAL_STAGE_CHUNK3;
            if (is_write)
                memcpy(stage,
                       guest_mem + segs[i].va + seg_done,
                       (size_t)chunk);
            if (append_face)
                n = uk_dual_real_exec(64, st->host_fd,
                                      (int64_t)stage,
                                      (int64_t)chunk, 0, 0, 0);
            else
                n = uk_dual_real_exec(is_write ? 68 : 67,
                                      st->host_fd,
                                      (int64_t)stage,
                                      (int64_t)chunk,
                                      offset + (int64_t)done,
                                      0, 0);
            if (n < 0) {
                yr.exec.result = done ? (int64_t)done : n;
                yr.guest_result = yr.exec.result;
                *out = yr;
                return yr.guest_result;
            }
            if (!is_write && n > 0)
                memcpy(guest_mem + segs[i].va + seg_done, stage,
                       (size_t)n);
            seg_done += (uint64_t)n;
            done += (uint64_t)n;
            if ((uint64_t)n < chunk) {
                yr.exec.result = (int64_t)done;
                yr.guest_result = (int64_t)done;
                *out = yr;
                return yr.guest_result; /* EOF / short write */
            }
        }
    }
    yr.exec.result = (int64_t)done;
    yr.guest_result = (int64_t)done; /* guest_off untouched */
    *out = yr;
    return yr.guest_result;
}

/* ---- phase12: RWF_NOAPPEND / RWF_HIPRI yield faces ----
 * Host probe (2027-01-02, host Linux): pwritev2
 * RWF_NOAPPEND(0x20) on an O_APPEND fd writes at offset
 * (size unchanged), on a plain fd writes at offset;
 * APPEND|NOAPPEND is -EINVAL; preadv2/pwritev2
 * RWF_NOWAIT(8) on a regular file is fs-dependent
 * (-EOPNOTSUPP tmpfs, read ok / write -EAGAIN btrfs);
 * RWF_DSYNC(2) write succeeds; RWF_HIPRI(1) read
 * succeeds. ukernel dispatch matches (NOAPPEND clears
 * guest O_APPEND for the call, APPEND|NOAPPEND -EINVAL,
 * NOWAIT regular -95, unknown bits -95). NOAPPEND thus
 * composes with yield as a staged positional write for
 * ANY guest/host append combination given host writable
 * proof on the fd itself (double-plain is the subset;
 * append is overridden both sides, guest_off untouched).
 * HIPRI is a hint with no result semantics and yields on
 * the plain face (286 read / 287 guest-plain host-plain
 * write; HIPRI|NOAPPEND write likewise). NOWAIT never
 * yields (staged pread/pwrite would succeed where both
 * kernels return -EOPNOTSUPP on regular files
 * (ukernel always, host fs-dependent),, DSYNC/
 * SYNC never yield (staged pwrite drops durability),
 * APPEND|NOAPPEND and other flags decline to ukernel
 * dispatch with nothing executed. Bounds pre-checked
 * whole-table. One ledger entry per call. Android
 * real-device direct unverified. */
static inline int64_t uk_dual_yield_exec_prwv12(
        uk_dual_ledger *l, uint32_t nr, uk_dual_fd_state4 *st,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        const uk_dual_iov4 *segs, uint32_t niov,
        int64_t offset, uint32_t flags, int guest_append,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    uint64_t done = 0;
    uint32_t i;
    int is_write, noappend_face;
    uint8_t stage[UK_DUAL_STAGE_CHUNK3];
    if (!out || !st) return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (nr != 286 && nr != 287) {
        *out = yr;
        return UK_DUAL_E_INVAL;
    }
    is_write = (nr == 287);
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    noappend_face = is_write &&
        (flags == 0x20u || flags == 0x21u);
    if (offset < 0 || !st->guest_open || st->host_fd < 0 ||
        (!is_write && flags != 0 && flags != 1u) ||
        (!is_write &&
         !uk_dual_hostfd_readable10(st->host_fd)) ||
        (is_write && !noappend_face &&
         (flags != 0 && flags != 1u)) ||
        (is_write && !noappend_face &&
         (guest_append ||
          !uk_dual_hostfd_writable7(st->host_fd) ||
          uk_dual_hostfd_append7(st->host_fd))) ||
        (noappend_face &&
         (!uk_dual_hostfd_writable7(st->host_fd) ||
          !uk_dual_real_exec_supported3(287)))) {
        yr.plan = UK_DUAL_YIELD_NONE5;
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    yr.yielded = 1;
    if (!segs || niov == 0 || niov > 1024) {
        yr.guest_result = -22; /* -EINVAL, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (!guest_mem) {
        yr.guest_result = -14; /* -EFAULT */
        *out = yr;
        return yr.guest_result;
    }
    for (i = 0; i < niov; i++) {
        if (segs[i].va > guest_mem_len ||
            segs[i].len > guest_mem_len - segs[i].va) {
            yr.guest_result = -14; /* -EFAULT, fd untouched */
            *out = yr;
            return yr.guest_result;
        }
    }
    if (l) {
        int64_t seq = uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.exec.executed = 1;
    yr.exec.fallback_channel = UK_DUAL_CH_NONE;
    for (i = 0; i < niov; i++) {
        uint64_t seg_done = 0;
        while (seg_done < segs[i].len) {
            uint64_t chunk = segs[i].len - seg_done;
            int64_t n;
            if (chunk > UK_DUAL_STAGE_CHUNK3)
                chunk = UK_DUAL_STAGE_CHUNK3;
            if (is_write)
                memcpy(stage,
                       guest_mem + segs[i].va + seg_done,
                       (size_t)chunk);
            if (noappend_face) {
                /* staged pwrite on an O_APPEND host fd
                 * would still append; only the true
                 * pwritev2 NOAPPEND face overrides it */
                struct { void *base; size_t len; } iov12;
                iov12.base = stage;
                iov12.len = (size_t)chunk;
                /* pwritev2 syscall ABI splits loff_t
                 * into lo/hi registers, flags last */
                n = uk_dual_real_exec(287, st->host_fd,
                                      (int64_t)&iov12, 1,
                                      (int64_t)(uint32_t)
                                          (offset +
                                           (int64_t)done),
                                      (offset + (int64_t)done) >> 32,
                                      0x20);
            } else
            n = uk_dual_real_exec(is_write ? 68 : 67,
                                  st->host_fd,
                                  (int64_t)stage,
                                  (int64_t)chunk,
                                  offset + (int64_t)done,
                                  0, 0);
            if (n < 0) {
                yr.exec.result = done ? (int64_t)done : n;
                yr.guest_result = yr.exec.result;
                *out = yr;
                return yr.guest_result;
            }
            if (!is_write && n > 0)
                memcpy(guest_mem + segs[i].va + seg_done, stage,
                       (size_t)n);
            seg_done += (uint64_t)n;
            done += (uint64_t)n;
            if ((uint64_t)n < chunk) {
                yr.exec.result = (int64_t)done;
                yr.guest_result = (int64_t)done;
                *out = yr;
                return yr.guest_result; /* EOF / short write */
            }
        }
    }
    yr.exec.result = (int64_t)done;
    yr.guest_result = (int64_t)done; /* guest_off untouched */
    *out = yr;
    return yr.guest_result;
}

/* ---- phase13: RWF_DSYNC / RWF_SYNC yield faces ----
 * Host probe (2027-01-02, host Linux): pwritev2
 * DSYNC(2)/SYNC(4)/DSYNC|SYNC/HIPRI combos write ok;
 * DSYNC|NOAPPEND(0x22) on an append fd writes at
 * offset; DSYNC on an append fd appends at true EOF;
 * DSYNC|RWF_APPEND(0x12) on a plain fd appends;
 * DSYNC|NOWAIT(0x0a) is -EAGAIN here (fs-dependent,
 * ukernel regular file always -95); DSYNC/SYNC
 * preadv2 read ok (durability bits inert on read);
 * APPEND|NOAPPEND|DSYNC is -EINVAL. ukernel dispatch
 * (uk_va_piov6) accepts mask 0x3f, APPEND|NOAPPEND
 * -EINVAL, NOWAIT regular -95, APPEND/NOAPPEND toggle
 * guest O_APPEND for the call. Phase12 declined
 * DSYNC/SYNC because a staged plain pwrite drops the
 * durability face; here every staged chunk runs the
 * TRUE preadv2/pwritev2 syscall carrying the guest
 * flags verbatim, so the real kernel serves data and
 * durability together exactly once per chunk (chunk
 * durability is at least the whole-call face). Yield
 * face: flags subset of HIPRI|DSYNC|SYNC|APPEND|
 * NOAPPEND (0x37) with DSYNC|SYNC present (plain/
 * HIPRI/NOAPPEND-only faces stay with prwv10/11/12),
 * never APPEND|NOAPPEND, never NOWAIT/unknown bits.
 * Write needs host writable AND regular-file proof on
 * the fd itself; append agreement is required unless
 * an APPEND/NOAPPEND flag decides both sides (flag
 * appends/positionals regardless of either append
 * state, matching ukernel's temporary toggle). Read
 * needs host readable + regular proof; append bits
 * are inert on read both kernels. Non-regular host
 * fds (pipe/socket/device) decline: offset and
 * durability faces diverge there and ukernel owns
 * them. Exec subset must carry 286/287 or decline
 * with nothing executed. Bounds pre-checked
 * whole-table; guest_off never moves. One ledger
 * entry per call. Android real-device direct
 * unverified. */
static inline int uk_dual_hostfd_regular13(int host_fd) {
#if defined(__linux__)
    struct stat st13;
    if (host_fd < 0) return 0;
    if (fstat(host_fd, &st13) != 0) return 0;
    return S_ISREG(st13.st_mode);
#else
    (void)host_fd;
    return 0;
#endif
}

static inline int64_t uk_dual_yield_exec_prwv13(
        uk_dual_ledger *l, uint32_t nr, uk_dual_fd_state4 *st,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        const uk_dual_iov4 *segs, uint32_t niov,
        int64_t offset, uint32_t flags, int guest_append,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    uint64_t done = 0;
    uint32_t i;
    int is_write, flag_decides_append;
    uint8_t stage[UK_DUAL_STAGE_CHUNK3];
    if (!out || !st) return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (nr != 286 && nr != 287) {
        *out = yr;
        return UK_DUAL_E_INVAL;
    }
    is_write = (nr == 287);
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    flag_decides_append = (flags & 0x30u) != 0;
    if (offset < 0 || !st->guest_open || st->host_fd < 0 ||
        (flags & ~0x37u) != 0 || (flags & 0x06u) == 0 ||
        (flags & 0x30u) == 0x30u ||
        !uk_dual_hostfd_regular13(st->host_fd) ||
        !uk_dual_real_exec_supported3(nr) ||
        (!is_write &&
         !uk_dual_hostfd_readable10(st->host_fd)) ||
        (is_write &&
         !uk_dual_hostfd_writable7(st->host_fd)) ||
        (is_write && !flag_decides_append &&
         !!guest_append !=
             !!uk_dual_hostfd_append7(st->host_fd))) {
        yr.plan = UK_DUAL_YIELD_NONE5;
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    yr.yielded = 1;
    if (!segs || niov == 0 || niov > 1024) {
        yr.guest_result = -22; /* -EINVAL, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (!guest_mem) {
        yr.guest_result = -14; /* -EFAULT */
        *out = yr;
        return yr.guest_result;
    }
    for (i = 0; i < niov; i++) {
        if (segs[i].va > guest_mem_len ||
            segs[i].len > guest_mem_len - segs[i].va) {
            yr.guest_result = -14; /* -EFAULT, fd untouched */
            *out = yr;
            return yr.guest_result;
        }
    }
    if (l) {
        int64_t seq = uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.exec.executed = 1;
    yr.exec.fallback_channel = UK_DUAL_CH_NONE;
    for (i = 0; i < niov; i++) {
        uint64_t seg_done = 0;
        while (seg_done < segs[i].len) {
            uint64_t chunk = segs[i].len - seg_done;
            int64_t n;
            struct { void *base; size_t len; } iov13;
            if (chunk > UK_DUAL_STAGE_CHUNK3)
                chunk = UK_DUAL_STAGE_CHUNK3;
            if (is_write)
                memcpy(stage,
                       guest_mem + segs[i].va + seg_done,
                       (size_t)chunk);
            iov13.base = stage;
            iov13.len = (size_t)chunk;
            /* true preadv2/pwritev2 carrying guest flags:
             * durability face served by the real kernel,
             * not dropped by a staged plain pread/pwrite.
             * Syscall ABI splits loff_t lo/hi, flags last.
             * Append faces ignore offset both kernels. */
            n = uk_dual_real_exec(nr, st->host_fd,
                                  (int64_t)&iov13, 1,
                                  (int64_t)(uint32_t)
                                      (offset + (int64_t)done),
                                  (offset + (int64_t)done) >> 32,
                                  (int64_t)flags);
            if (n < 0) {
                yr.exec.result = done ? (int64_t)done : n;
                yr.guest_result = yr.exec.result;
                *out = yr;
                return yr.guest_result;
            }
            if (!is_write && n > 0)
                memcpy(guest_mem + segs[i].va + seg_done, stage,
                       (size_t)n);
            seg_done += (uint64_t)n;
            done += (uint64_t)n;
            if ((uint64_t)n < chunk) {
                yr.exec.result = (int64_t)done;
                yr.guest_result = (int64_t)done;
                *out = yr;
                return yr.guest_result; /* EOF / short write */
            }
        }
    }
    yr.exec.result = (int64_t)done;
    yr.guest_result = (int64_t)done; /* guest_off untouched */
    *out = yr;
    return yr.guest_result;
}

/* ---- phase14: RWF_APPEND plain-face generalization ----
 * Before, flags==16 write yielded only double-append
 * (guest append or RWF_APPEND AND host O_APPEND, prwv11
 * staged append); RWF_APPEND on a plain host fd and
 * HIPRI|APPEND(0x11) declined. Host probe (2027-01-02,
 * host Linux): pwritev2 RWF_APPEND and HIPRI|APPEND on
 * plain and O_APPEND fds append at true EOF ignoring
 * offset; preadv2 APPEND/HIPRI|APPEND read positionally
 * (append bit inert on read). ukernel dispatch
 * (uk_va_piov6) toggles guest O_APPEND on for the write
 * call and restores it, read side untouched, so the flag
 * decides both sides for ANY guest/host append
 * combination. Yield face: flags exactly APPEND(0x10)
 * or HIPRI|APPEND(0x11), regular-file proof on the host
 * fd, write host writable, read host readable; every
 * staged chunk runs the TRUE preadv2/pwritev2 carrying
 * guest flags verbatim (staged plain pwrite on a plain
 * host fd would land at offset, not EOF), guest_off
 * untouched. NOWAIT never yields (differential guard):
 * host NOWAIT regular read may succeed / write -EAGAIN
 * fs-dependent while ukernel regular is always -95;
 * host pipe NOWAIT needs offset -1 (empty -EAGAIN,
 * ready reads, offset>=0 -ESPIPE) but guest pipes have
 * no host-backed proof. DSYNC/SYNC stay prwv13,
 * NOAPPEND prwv12, plain prwv10/11 contracts unchanged.
 * Exec subset must carry 286/287 or decline with
 * nothing executed. Bounds pre-checked whole-table.
 * One ledger entry per call. Android real-device
 * direct unverified. */
static inline int64_t uk_dual_yield_exec_prwv14(
        uk_dual_ledger *l, uint32_t nr, uk_dual_fd_state4 *st,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        const uk_dual_iov4 *segs, uint32_t niov,
        int64_t offset, uint32_t flags, int guest_append,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    uint64_t done = 0;
    uint32_t i;
    int is_write;
    uint8_t stage[UK_DUAL_STAGE_CHUNK3];
    (void)guest_append; /* flag decides both sides */
    if (!out || !st) return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (nr != 286 && nr != 287) {
        *out = yr;
        return UK_DUAL_E_INVAL;
    }
    is_write = (nr == 287);
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (offset < 0 || !st->guest_open || st->host_fd < 0 ||
        (flags != 0x10u && flags != 0x11u) ||
        !uk_dual_hostfd_regular13(st->host_fd) ||
        !uk_dual_real_exec_supported3(nr) ||
        (!is_write &&
         !uk_dual_hostfd_readable10(st->host_fd)) ||
        (is_write &&
         !uk_dual_hostfd_writable7(st->host_fd))) {
        yr.plan = UK_DUAL_YIELD_NONE5;
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    yr.yielded = 1;
    if (!segs || niov == 0 || niov > 1024) {
        yr.guest_result = -22; /* -EINVAL, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (!guest_mem) {
        yr.guest_result = -14; /* -EFAULT */
        *out = yr;
        return yr.guest_result;
    }
    for (i = 0; i < niov; i++) {
        if (segs[i].va > guest_mem_len ||
            segs[i].len > guest_mem_len - segs[i].va) {
            yr.guest_result = -14; /* -EFAULT, fd untouched */
            *out = yr;
            return yr.guest_result;
        }
    }
    if (l) {
        int64_t seq = uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.exec.executed = 1;
    yr.exec.fallback_channel = UK_DUAL_CH_NONE;
    for (i = 0; i < niov; i++) {
        uint64_t seg_done = 0;
        while (seg_done < segs[i].len) {
            uint64_t chunk = segs[i].len - seg_done;
            int64_t n;
            struct { void *base; size_t len; } iov14;
            if (chunk > UK_DUAL_STAGE_CHUNK3)
                chunk = UK_DUAL_STAGE_CHUNK3;
            if (is_write)
                memcpy(stage,
                       guest_mem + segs[i].va + seg_done,
                       (size_t)chunk);
            iov14.base = stage;
            iov14.len = (size_t)chunk;
            /* true preadv2/pwritev2 carrying guest flags:
             * APPEND lands at true EOF on any host append
             * state, read side positional. Syscall ABI
             * splits loff_t lo/hi, flags last. */
            n = uk_dual_real_exec(nr, st->host_fd,
                                  (int64_t)&iov14, 1,
                                  (int64_t)(uint32_t)
                                      (offset + (int64_t)done),
                                  (offset + (int64_t)done) >> 32,
                                  (int64_t)flags);
            if (n < 0) {
                yr.exec.result = done ? (int64_t)done : n;
                yr.guest_result = yr.exec.result;
                *out = yr;
                return yr.guest_result;
            }
            if (!is_write && n > 0)
                memcpy(guest_mem + segs[i].va + seg_done, stage,
                       (size_t)n);
            seg_done += (uint64_t)n;
            done += (uint64_t)n;
            if ((uint64_t)n < chunk) {
                yr.exec.result = (int64_t)done;
                yr.guest_result = (int64_t)done;
                *out = yr;
                return yr.guest_result; /* EOF / short write */
            }
        }
    }
    yr.exec.result = (int64_t)done;
    yr.guest_result = (int64_t)done; /* guest_off untouched */
    *out = yr;
    return yr.guest_result;
}

/* ---- phase15: splice/tee guarded executor ----
 * copy6 could dispatch splice(76)/tee(77) but with no pipe
 * proof, no flags validation and no append-out guard:
 * file->file, bad flags, append-out and pipe-offset faces
 * would execute on the real kernel and change the guest
 * result vs ukernel dispatch (which moves bytes through a
 * guest buffer). Host probe (2027-01-02, host Linux):
 * splice file->pipe offset ptr updates the offset, NULL
 * offset advances the fd position; file->file -EINVAL;
 * pipe offset ptr either side -ESPIPE; bad flags 0x40
 * -EINVAL both faces; len0 returns 0; flags MOVE(1)|
 * NONBLOCK(2)|MORE(4)|GIFT(8) accepted; pipe->O_APPEND
 * file -EINVAL (same face as sendfile phase9);
 * pipe->readonly file -EBADF; negative offset -EINVAL;
 * tee pipe->pipe duplicates and keeps the source, tee
 * file->pipe -EINVAL. Yield face: BOTH_FD proof, flags
 * subset 0x0f, splice exactly one side FIFO with the
 * other regular, tee both FIFO, offset ptr only on the
 * regular side, regular out host writable and not
 * O_APPEND, regular in host readable; true splice/tee
 * exactly once via dispatch3, offset copy-in/back,
 * NULL-offset guest_off single advance (tee none), bad
 * offset VA -EFAULT yielded with nothing executed.
 * Everything else declines with nothing executed for
 * ukernel dispatch. The uk_sys_inner hook still declines
 * 76/77: guest pipes are pure buffers with no host fd,
 * so no both-fd proof exists there yet; this executor is
 * ready for guest-pipe host backing. Android real-device
 * direct unverified. */
static inline int uk_dual_hostfd_fifo15(int host_fd) {
#if defined(__linux__)
    struct stat st15;
    if (host_fd < 0) return 0;
    if (fstat(host_fd, &st15) != 0) return 0;
    return S_ISFIFO(st15.st_mode) ? 1 : 0;
#else
    (void)host_fd;
    return 0;
#endif
}

static inline int64_t uk_dual_yield_exec_splice15(
        uk_dual_ledger *l, uint32_t nr,
        uk_dual_fd_state4 *st_in, uk_dual_fd_state4 *st_out,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        int64_t off_in_va, int64_t off_out_va,
        int64_t len, int64_t flags,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    int64_t n, off_in = 0, off_out = 0;
    int in_fifo, out_fifo, use_in, use_out;
    if (!out || !st_in || !st_out) return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (nr != 76 && nr != 77) {
        *out = yr;
        return UK_DUAL_E_INVAL;
    }
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    in_fifo = uk_dual_hostfd_fifo15(st_in->host_fd);
    out_fifo = uk_dual_hostfd_fifo15(st_out->host_fd);
    use_in = (nr == 76 && off_in_va >= 0);
    use_out = (nr == 76 && off_out_va >= 0);
    if (!st_in->guest_open || !st_out->guest_open ||
        st_in->host_fd < 0 || st_out->host_fd < 0 ||
        len < 0 || (flags & ~0x0f) != 0 ||
        !uk_dual_real_exec_supported3(nr) ||
        (nr == 77 && (!in_fifo || !out_fifo)) ||
        (nr == 76 && in_fifo == out_fifo) ||
        (nr == 76 && !in_fifo &&
         !uk_dual_hostfd_regular13(st_in->host_fd)) ||
        (nr == 76 && !out_fifo &&
         !uk_dual_hostfd_regular13(st_out->host_fd)) ||
        (use_in && in_fifo) || (use_out && out_fifo) ||
        (nr == 76 && !in_fifo &&
         !uk_dual_hostfd_readable10(st_in->host_fd)) ||
        (nr == 76 && !out_fifo &&
         (!uk_dual_hostfd_writable7(st_out->host_fd) ||
          uk_dual_hostfd_append7(st_out->host_fd)))) {
        yr.plan = UK_DUAL_YIELD_NONE5;
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if ((use_in && (!guest_mem ||
                    (uint64_t)off_in_va > guest_mem_len ||
                    guest_mem_len - (uint64_t)off_in_va < 8)) ||
        (use_out && (!guest_mem ||
                     (uint64_t)off_out_va > guest_mem_len ||
                     guest_mem_len - (uint64_t)off_out_va < 8))) {
        yr.yielded = 1;
        yr.guest_result = -14; /* -EFAULT, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (use_in) memcpy(&off_in, guest_mem + off_in_va, 8);
    if (use_out) memcpy(&off_out, guest_mem + off_out_va, 8);
    if ((use_in && off_in < 0) || (use_out && off_out < 0)) {
        yr.plan = UK_DUAL_YIELD_NONE5;
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (nr == 77)        /* tee(in, out, len, flags) */
        n = uk_dual_dispatch3(l, nr,
                uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
                host_caps, 0, st_in->host_fd, st_out->host_fd,
                len, flags, 0, 0, &yr.exec);
    else                 /* splice(in, off_in*, out,
                          * off_out*, len, flags) */
        n = uk_dual_dispatch3(l, nr,
                uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
                host_caps, 0, st_in->host_fd,
                use_in ? (int64_t)&off_in : 0, st_out->host_fd,
                use_out ? (int64_t)&off_out : 0, len, flags,
                &yr.exec);
    if (n == UK_DUAL_E_UNSUPPORTED || !yr.exec.executed) {
        yr.yielded = 0; /* bus declined: ukernel dispatch runs */
        yr.guest_result = UK_DUAL_E_UNSUPPORTED;
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    yr.yielded = 1;
    n = yr.exec.result;
    if (n > 0 && nr == 76) {
        if (use_in) memcpy(guest_mem + off_in_va, &off_in, 8);
        else if (!in_fifo) st_in->guest_off += n;
        if (use_out) memcpy(guest_mem + off_out_va, &off_out, 8);
        else if (!out_fifo) st_out->guest_off += n;
    }
    yr.guest_result = n;
    *out = yr;
    return n;
}

/* ---- phase16: splice hostfile<->guest-pipe ephemeral
 * host-pipe backing ----
 * phase15 left splice15 ready but the uk_sys_inner hook
 * still declined 76/77: guest pipes are pure ring buffers
 * with no host fd, so no both-fd proof existed there.
 * phase16 materializes a temporary host pipe per yielded
 * splice(76) between a hostfile and a guest pipe ring:
 * file->guest-pipe splices hostfile->tmp pipe in 8192
 * chunks through the splice15 guarded executor and drains
 * each chunk into the guest ring; guest-pipe->file peeks
 * ring bytes into the tmp pipe, splices tmp->hostfile and
 * consumes only the bytes the real splice moved, so guest
 * bytes survive a failed/short splice. Transfer is capped
 * at guest pipe space / guest pipe length, matching
 * ukernel partial-return semantics. Empty guest pipe,
 * full guest pipe, len0, bad flags, readonly/append
 * out-file and no-proof decline with nothing executed, so
 * blocking/EOF/SIGPIPE semantics stay on ukernel
 * dispatch; bad offset VA yields -EFAULT (splice15
 * caliber), negative offset declines. tee(77)
 * both-guest-pipe still declines at the hook: no hostfile
 * side, ephemeral backing would be a pure copy. Android
 * real-device direct unverified. */
typedef struct {
    uint8_t *buf;         /* guest pipe ring storage */
    uint32_t cap;         /* physical ring capacity */
    uint32_t *head;       /* ring head index */
    uint32_t *len;        /* bytes currently in ring */
    uint32_t logical_cap; /* logical pipe capacity */
} uk_dual_guest_pipe16;

static inline uint32_t uk_dual_ring16_put(
        uk_dual_guest_pipe16 *gp, const uint8_t *src,
        uint32_t n) {
    uint32_t i, space = gp->cap - *gp->len;
    if (n > space) n = space;
    for (i = 0; i < n; i++)
        gp->buf[(*gp->head + *gp->len + i) % gp->cap] = src[i];
    *gp->len += n;
    return n;
}

static inline int64_t uk_dual_yield_exec_splice16(
        uk_dual_ledger *l, int dir_in_file,
        uk_dual_fd_state4 *st_file, uk_dual_guest_pipe16 *gp,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        int64_t off_va, int64_t len, int64_t flags,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    uint32_t space, want, total = 0;
    int tmp[2];
    if (!out || !st_file || !gp || !gp->buf || !gp->head ||
        !gp->len || !gp->cap || gp->logical_cap > gp->cap ||
        *gp->len > gp->logical_cap)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    space = gp->logical_cap - *gp->len;
    want = dir_in_file ? space : *gp->len;
    if ((uint64_t)len < (uint64_t)want) want = (uint32_t)len;
    if (!st_file->guest_open || st_file->host_fd < 0 ||
        len <= 0 || (flags & ~0x0f) != 0 || !want ||
        !uk_dual_hostfd_regular13(st_file->host_fd) ||
        (dir_in_file &&
         !uk_dual_hostfd_readable10(st_file->host_fd)) ||
        (!dir_in_file &&
         (!uk_dual_hostfd_writable7(st_file->host_fd) ||
          uk_dual_hostfd_append7(st_file->host_fd)))) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (off_va >= 0 && (!guest_mem ||
                        (uint64_t)off_va > guest_mem_len ||
                        guest_mem_len - (uint64_t)off_va < 8)) {
        yr.yielded = 1;
        yr.guest_result = -14; /* -EFAULT, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (off_va >= 0) {
        int64_t offv;
        memcpy(&offv, guest_mem + off_va, 8);
        if (offv < 0) {
            *out = yr;
            return UK_DUAL_E_UNSUPPORTED;
        }
    }
#if defined(__linux__)
    if (pipe(tmp) != 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    fcntl(tmp[0], F_SETFD, FD_CLOEXEC);
    fcntl(tmp[1], F_SETFD, FD_CLOEXEC);
    fcntl(tmp[0], F_SETFL, O_NONBLOCK);
    fcntl(tmp[1], F_SETFL, O_NONBLOCK);
    while (total < want) {
        uint32_t chunk = want - total;
        uint8_t bounce[8192];
        uk_dual_fd_state4 st_tmp;
        int64_t n;
        if (chunk > sizeof(bounce)) chunk = sizeof(bounce);
        st_tmp.guest_open = 1;
        st_tmp.guest_off = 0;
        if (dir_in_file) {
            uint32_t drained = 0;
            st_tmp.host_fd = tmp[1];
            n = uk_dual_yield_exec_splice15(l, 76, st_file,
                    &st_tmp, guest_mem, guest_mem_len,
                    off_va, -1, (int64_t)chunk, flags | 2,
                    fd_face, host_caps, proof, &yr);
            if (!yr.yielded) break;
            if (n <= 0) break;
            while (drained < (uint32_t)n) {
                ssize_t r = read(tmp[0], bounce,
                                 (size_t)((uint32_t)n - drained));
                if (r <= 0) break;
                uk_dual_ring16_put(gp, bounce, (uint32_t)r);
                drained += (uint32_t)r;
            }
            total += drained;
            if (drained < (uint32_t)n) break; /* cannot happen:
                chunk < tmp pipe capacity, drained each round */
            if ((uint32_t)n < chunk) break; /* EOF/short */
        } else {
            uint32_t i, fed = 0;
            for (i = 0; i < chunk; i++)
                bounce[i] =
                    gp->buf[(*gp->head + i) % gp->cap];
            while (fed < chunk) {
                ssize_t w = write(tmp[1], bounce + fed,
                                  (size_t)(chunk - fed));
                if (w <= 0) break;
                fed += (uint32_t)w;
            }
            if (!fed) break;
            st_tmp.host_fd = tmp[0];
            n = uk_dual_yield_exec_splice15(l, 76, &st_tmp,
                    st_file, guest_mem, guest_mem_len,
                    -1, off_va, (int64_t)fed, flags | 2,
                    fd_face, host_caps, proof, &yr);
            if (!yr.yielded) break;
            if (n <= 0) break;
            if ((uint32_t)n > fed) n = fed;
            *gp->head = (*gp->head + (uint32_t)n) % gp->cap;
            *gp->len -= (uint32_t)n;
            total += (uint32_t)n;
            if ((uint32_t)n < fed) break; /* short: rest kept */
        }
    }
    close(tmp[0]);
    close(tmp[1]);
#else
    (void)tmp;
#endif
    if (!total && !yr.yielded) {
        yr.plan = UK_DUAL_YIELD_NONE5;
        yr.guest_result = UK_DUAL_E_UNSUPPORTED;
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    yr.yielded = 1;
    if (total) yr.guest_result = (int64_t)total;
    *out = yr;
    return yr.guest_result;
}

/* ---- phase17: preadv2/pwritev2 offset=-1 yield face ----
 * The hook declined every offset<0, so current-position
 * preadv2/pwritev2 (the form glibc uses for readv/writev
 * equivalents on regular files) never yielded. Host probe
 * (2027-01-02, host Linux): offset -1 plain/HIPRI(1)/
 * DSYNC(2)/SYNC(4) and their combos read/write at the
 * current fd position and advance it, matching ukernel
 * dispatch (uk_va_piov6 off<0 current-position face);
 * offset -2 is -EINVAL. RWF_APPEND(0x10)/NOAPPEND(0x20)
 * with offset -1 DIVERGE from ukernel: host APPEND -1 on
 * a plain fd writes at current position (not EOF) and
 * NOAPPEND -1 on an O_APPEND fd still appends, while
 * ukernel toggles guest O_APPEND for the call and then
 * runs the current-position face, so APPEND/NOAPPEND
 * offset -1 declines and stays on ukernel. RWF_NOWAIT(8)
 * regular-file host read succeeds while ukernel returns
 * -95: NOWAIT never yields (differential guard kept).
 * Unknown bits decline. Write side requires guest/host
 * append-state agreement (plain -1 on an append fd
 * appends on both sides; mismatch would fork), read
 * side append state is inert. Caller aligns the host fd
 * position to guest_off before the call (hook lseek);
 * staged chunks run the TRUE preadv2/pwritev2 carrying
 * offset -1 and guest flags verbatim, guest_off
 * single-advances by bytes moved (append write resyncs
 * to the true host position/EOF). Bounds pre-checked
 * whole-table, bad segment -EFAULT yielded with nothing
 * executed. One ledger entry per call. Android
 * real-device direct unverified. */
static inline int64_t uk_dual_yield_exec_prwv17(
        uk_dual_ledger *l, uint32_t nr, uk_dual_fd_state4 *st,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        const uk_dual_iov4 *segs, uint32_t niov,
        int64_t offset, uint32_t flags, int guest_append,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    uint64_t done = 0;
    uint32_t i;
    int is_write;
    uint8_t stage[UK_DUAL_STAGE_CHUNK3];
    if (!out || !st) return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (nr != 286 && nr != 287) {
        *out = yr;
        return UK_DUAL_E_INVAL;
    }
    is_write = (nr == 287);
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (offset != -1 || !st->guest_open || st->host_fd < 0 ||
        (flags & ~7u) != 0 ||
        !uk_dual_hostfd_regular13(st->host_fd) ||
        !uk_dual_real_exec_supported3(nr) ||
        (!is_write &&
         !uk_dual_hostfd_readable10(st->host_fd)) ||
        (is_write &&
         (!uk_dual_hostfd_writable7(st->host_fd) ||
          !!guest_append !=
              !!uk_dual_hostfd_append7(st->host_fd)))) {
        yr.plan = UK_DUAL_YIELD_NONE5;
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    yr.yielded = 1;
    if (!segs || niov == 0 || niov > 1024) {
        yr.guest_result = -22; /* -EINVAL, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (!guest_mem) {
        yr.guest_result = -14; /* -EFAULT */
        *out = yr;
        return yr.guest_result;
    }
    for (i = 0; i < niov; i++) {
        if (segs[i].va > guest_mem_len ||
            segs[i].len > guest_mem_len - segs[i].va) {
            yr.guest_result = -14; /* -EFAULT, fd untouched */
            *out = yr;
            return yr.guest_result;
        }
    }
    if (l) {
        int64_t seq = uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.exec.executed = 1;
    yr.exec.fallback_channel = UK_DUAL_CH_NONE;
    for (i = 0; i < niov; i++) {
        uint64_t seg_done = 0;
        while (seg_done < segs[i].len) {
            uint64_t chunk = segs[i].len - seg_done;
            int64_t n;
            struct { void *base; size_t len; } iov17;
            if (chunk > UK_DUAL_STAGE_CHUNK3)
                chunk = UK_DUAL_STAGE_CHUNK3;
            if (is_write)
                memcpy(stage,
                       guest_mem + segs[i].va + seg_done,
                       (size_t)chunk);
            iov17.base = stage;
            iov17.len = (size_t)chunk;
            /* true preadv2/pwritev2, offset -1 current
             * position, guest flags verbatim; syscall ABI
             * splits loff_t lo/hi, flags last, and lo must
             * stay sign-extended -1 (zero-extended
             * 0xffffffff reads as a huge offset/EOF on
             * the host, probe-pinned phase17). */
            n = uk_dual_real_exec(nr, st->host_fd,
                                  (int64_t)&iov17, 1,
                                  (int64_t)-1, (int64_t)-1,
                                  (int64_t)flags);
            if (n < 0) {
                if (done) {
                    if (is_write && guest_append) {
                        int64_t pos17 = (int64_t)lseek(
                            st->host_fd, 0, SEEK_CUR);
                        if (pos17 >= 0) st->guest_off = pos17;
                        else st->guest_off += (int64_t)done;
                    } else
                        st->guest_off += (int64_t)done;
                }
                yr.exec.result = done ? (int64_t)done : n;
                yr.guest_result = yr.exec.result;
                *out = yr;
                return yr.guest_result;
            }
            if (!is_write && n > 0)
                memcpy(guest_mem + segs[i].va + seg_done, stage,
                       (size_t)n);
            seg_done += (uint64_t)n;
            done += (uint64_t)n;
            if ((uint64_t)n < chunk) {
                if (is_write && guest_append) {
                    int64_t pos17 = (int64_t)lseek(
                        st->host_fd, 0, SEEK_CUR);
                    if (pos17 >= 0) st->guest_off = pos17;
                    else st->guest_off += (int64_t)done;
                } else
                    st->guest_off += (int64_t)done;
                yr.exec.result = (int64_t)done;
                yr.guest_result = (int64_t)done;
                *out = yr;
                return yr.guest_result; /* EOF / short write */
            }
        }
    }
    if (is_write && guest_append) {
        int64_t pos17 = (int64_t)lseek(st->host_fd, 0, SEEK_CUR);
        if (pos17 >= 0) st->guest_off = pos17;
        else st->guest_off += (int64_t)done;
    } else
        st->guest_off += (int64_t)done;
    yr.exec.result = (int64_t)done;
    yr.guest_result = (int64_t)done;
    *out = yr;
    return yr.guest_result;
}

/* ---- phase18: tee both-guest-pipe ephemeral host-pipe
 * backing ----
 * phase16/17 left tee(77) declining at the hook: both
 * guest pipes are pure ring buffers with no host fd, so
 * no both-fd proof existed there. phase18 materializes
 * two temporary host pipes per yielded tee: src ring
 * bytes are peeked (never consumed) into the tmp-in pipe
 * in 8192 chunks, the TRUE tee(77) runs through the
 * splice15 guarded executor tmp-in -> tmp-out, tmp-out
 * is drained into the dst ring and the tmp-in copy is
 * discarded, so the source ring is byte-identical after
 * the call (tee keeps the source). Transfer is capped
 * at min(len, src length, dst space), matching ukernel
 * partial-return semantics. Empty src, full dst, len0,
 * bad flags, same-ring and no-proof decline with nothing
 * executed, so blocking/EAGAIN/SIGPIPE semantics stay on
 * ukernel dispatch. Android real-device direct
 * unverified. */
static inline int64_t uk_dual_yield_exec_tee18(
        uk_dual_ledger *l, uk_dual_guest_pipe16 *gs,
        uk_dual_guest_pipe16 *gd, int64_t len, int64_t flags,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    uint32_t space, want, total = 0;
    int tmp_in[2], tmp_out[2];
    if (!out || !gs || !gd || !gs->buf || !gd->buf ||
        !gs->head || !gs->len || !gd->head || !gd->len ||
        !gs->cap || !gd->cap ||
        gs->logical_cap > gs->cap ||
        gd->logical_cap > gd->cap ||
        *gs->len > gs->logical_cap ||
        *gd->len > gd->logical_cap)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    space = gd->logical_cap - *gd->len;
    want = *gs->len < space ? *gs->len : space;
    if ((uint64_t)len < (uint64_t)want) want = (uint32_t)len;
    if (len <= 0 || (flags & ~0x0f) != 0 || !want ||
        (gs->buf == gd->buf && gs->head == gd->head)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
#if defined(__linux__)
    if (pipe(tmp_in) != 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (pipe(tmp_out) != 0) {
        close(tmp_in[0]);
        close(tmp_in[1]);
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    fcntl(tmp_in[0], F_SETFD, FD_CLOEXEC);
    fcntl(tmp_in[1], F_SETFD, FD_CLOEXEC);
    fcntl(tmp_out[0], F_SETFD, FD_CLOEXEC);
    fcntl(tmp_out[1], F_SETFD, FD_CLOEXEC);
    fcntl(tmp_in[0], F_SETFL, O_NONBLOCK);
    fcntl(tmp_in[1], F_SETFL, O_NONBLOCK);
    fcntl(tmp_out[0], F_SETFL, O_NONBLOCK);
    fcntl(tmp_out[1], F_SETFL, O_NONBLOCK);
    while (total < want) {
        uint32_t chunk = want - total, i, fed = 0, drained = 0;
        uint8_t bounce[8192];
        uk_dual_fd_state4 st_in, st_out;
        int64_t n;
        if (chunk > sizeof(bounce)) chunk = sizeof(bounce);
        for (i = 0; i < chunk; i++)
            bounce[i] =
                gs->buf[(*gs->head + total + i) % gs->cap];
        while (fed < chunk) {
            ssize_t w = write(tmp_in[1], bounce + fed,
                              (size_t)(chunk - fed));
            if (w <= 0) break;
            fed += (uint32_t)w;
        }
        if (!fed) break;
        st_in.host_fd = tmp_in[0];
        st_in.guest_open = 1;
        st_in.guest_off = 0;
        st_out.host_fd = tmp_out[1];
        st_out.guest_open = 1;
        st_out.guest_off = 0;
        n = uk_dual_yield_exec_splice15(l, 77, &st_in, &st_out,
                NULL, 0, -1, -1, (int64_t)fed, flags | 2,
                fd_face, host_caps, proof, &yr);
        if (!yr.yielded) break;
        if (n <= 0) break;
        if ((uint32_t)n > fed) n = fed;
        while (drained < (uint32_t)n) {
            ssize_t r = read(tmp_out[0], bounce,
                             (size_t)((uint32_t)n - drained));
            if (r <= 0) break;
            uk_dual_ring16_put(gd, bounce, (uint32_t)r);
            drained += (uint32_t)r;
        }
        /* discard the tmp-in copy tee kept: src guest ring
         * was only peeked, tmp pipes must be empty for the
         * next chunk */
        { uint32_t dropped = 0;
          while (dropped < fed) {
              ssize_t r = read(tmp_in[0], bounce,
                               (size_t)(fed - dropped));
              if (r <= 0) break;
              dropped += (uint32_t)r;
          } }
        total += drained;
        if (drained < (uint32_t)n) break; /* cannot happen:
            chunk < tmp pipe capacity, drained each round */
        if ((uint32_t)n < fed) break; /* short: rest kept */
    }
    close(tmp_in[0]);
    close(tmp_in[1]);
    close(tmp_out[0]);
    close(tmp_out[1]);
#else
    (void)tmp_in;
    (void)tmp_out;
#endif
    if (!total && !yr.yielded) {
        yr.plan = UK_DUAL_YIELD_NONE5;
        yr.guest_result = UK_DUAL_E_UNSUPPORTED;
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    yr.yielded = 1;
    if (total) yr.guest_result = (int64_t)total;
    *out = yr;
    return yr.guest_result;
}


/* ---- phase19: splice both-guest-pipe ephemeral host-pipe
 * backing ----
 * phase16 wired hostfile<->guest pipe and phase18 wired
 * tee both-guest-pipe, but splice(76) pipe->pipe still
 * declined at the hook: neither side is a hostfile, so
 * no both-fd proof existed there. phase19 materializes
 * two temporary host pipes per yielded splice: src ring
 * bytes are peeked into tmp-in in 8192 chunks, the TRUE
 * splice(76) runs through the bus plan + dispatch
 * tmp-in -> tmp-out (splice15 guard declines both-FIFO),
 * tmp-out is drained into the dst
 * ring, and the src ring head/len advance by exactly
 * the drained count (splice consumes the source, unlike
 * tee18). Transfer is capped at min(len, src length,
 * dst space), matching ukernel partial-return semantics.
 * Empty src, full dst, len0, bad flags, same-ring and
 * no-proof decline with nothing executed, so blocking/
 * EAGAIN/SIGPIPE/ESPIPE semantics stay on ukernel
 * dispatch. Android real-device direct unverified. */
static inline int64_t uk_dual_yield_exec_splice19(
        uk_dual_ledger *l, uk_dual_guest_pipe16 *gs,
        uk_dual_guest_pipe16 *gd, int64_t len, int64_t flags,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    uint32_t space, want, total = 0;
    int tmp_in[2], tmp_out[2];
    if (!out || !gs || !gd || !gs->buf || !gd->buf ||
        !gs->head || !gs->len || !gd->head || !gd->len ||
        !gs->cap || !gd->cap ||
        gs->logical_cap > gs->cap ||
        gd->logical_cap > gd->cap ||
        *gs->len > gs->logical_cap ||
        *gd->len > gd->logical_cap)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    space = gd->logical_cap - *gd->len;
    want = *gs->len < space ? *gs->len : space;
    if ((uint64_t)len < (uint64_t)want) want = (uint32_t)len;
    if (len <= 0 || (flags & ~0x0f) != 0 || !want ||
        (gs->buf == gd->buf && gs->head == gd->head)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
#if defined(__linux__)
    if (pipe(tmp_in) != 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (pipe(tmp_out) != 0) {
        close(tmp_in[0]);
        close(tmp_in[1]);
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    fcntl(tmp_in[0], F_SETFD, FD_CLOEXEC);
    fcntl(tmp_in[1], F_SETFD, FD_CLOEXEC);
    fcntl(tmp_out[0], F_SETFD, FD_CLOEXEC);
    fcntl(tmp_out[1], F_SETFD, FD_CLOEXEC);
    fcntl(tmp_in[0], F_SETFL, O_NONBLOCK);
    fcntl(tmp_in[1], F_SETFL, O_NONBLOCK);
    fcntl(tmp_out[0], F_SETFL, O_NONBLOCK);
    fcntl(tmp_out[1], F_SETFL, O_NONBLOCK);
    while (total < want) {
        uint32_t chunk = want - total, i, fed = 0, drained = 0;
        uint8_t bounce[8192];
        uk_dual_fd_state4 st_in, st_out;
        int64_t n;
        if (chunk > sizeof(bounce)) chunk = sizeof(bounce);
        /* peek only: src advances below by drained count,
         * so the window always starts at the live head */
        for (i = 0; i < chunk; i++)
            bounce[i] =
                gs->buf[(*gs->head + i) % gs->cap];
        while (fed < chunk) {
            ssize_t w = write(tmp_in[1], bounce + fed,
                              (size_t)(chunk - fed));
            if (w <= 0) break;
            fed += (uint32_t)w;
        }
        if (!fed) break;
        st_in.host_fd = tmp_in[0];
        st_in.guest_open = 1;
        st_in.guest_off = 0;
        st_out.host_fd = tmp_out[1];
        st_out.guest_open = 1;
        st_out.guest_off = 0;
        /* splice15 guard declines both-FIFO (it assumed
         * one regular side); true splice pipe->pipe is
         * legal, so run the bus plan + dispatch directly
         * here, zero deletion of the splice15 guard */
        (void)st_in; (void)st_out;
        yr.plan = uk_dual_yield_plan5(76,
            uk_dual_ctx_autofill(76, fd_face, NULL, 0, 0),
            host_caps, proof, &yr.exec.decision);
        if (yr.plan != UK_DUAL_YIELD_REAL5) break;
        n = uk_dual_dispatch3(l, 76,
                uk_dual_ctx_autofill(76, fd_face, NULL, 0, 0),
                host_caps, 0, tmp_in[0], 0, tmp_out[1], 0,
                (int64_t)fed, flags | 2, &yr.exec);
        if (n == UK_DUAL_E_UNSUPPORTED ||
            !yr.exec.executed) break;
        yr.yielded = 1;
        n = yr.exec.result;
        if (n <= 0) break;
        if ((uint32_t)n > fed) n = fed;
        while (drained < (uint32_t)n) {
            ssize_t r = read(tmp_out[0], bounce,
                             (size_t)((uint32_t)n - drained));
            if (r <= 0) break;
            uk_dual_ring16_put(gd, bounce, (uint32_t)r);
            drained += (uint32_t)r;
        }
        if (!drained) break;
        /* splice consumes: advance src by drained only,
         * any shortfall stays in the src ring */
        *gs->head = (*gs->head + drained) % gs->cap;
        *gs->len -= drained;
        total += drained;
        if (drained < (uint32_t)n) break; /* cannot happen:
            chunk < tmp pipe capacity, drained each round */
        if ((uint32_t)n < fed) break; /* short: rest kept */
    }
    close(tmp_in[0]);
    close(tmp_in[1]);
    close(tmp_out[0]);
    close(tmp_out[1]);
#else
    (void)tmp_in;
    (void)tmp_out;
#endif
    if (!total && !yr.yielded) {
        yr.plan = UK_DUAL_YIELD_NONE5;
        yr.guest_result = UK_DUAL_E_UNSUPPORTED;
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    yr.yielded = 1;
    if (total) yr.guest_result = (int64_t)total;
    *out = yr;
    return yr.guest_result;
}

/* ---- phase20: vmsplice guest-iovec -> guest-pipe
 * ephemeral host-pipe backing ----
 * phase16/18/19 wired splice/tee guest-pipe faces, but
 * vmsplice(75) declined everywhere: nr75 was absent from
 * the routing table, arg shape, real-exec subset and
 * yield plan (unknown numbers never route real). phase20
 * adds those bus entries (REAL_PREF like splice/tee,
 * staging proof: the guest iovec is staged as a host
 * iovec over guest memory) and materializes a temporary
 * host pipe per yielded vmsplice: segments are presented
 * in 8192 chunks, the TRUE vmsplice(75) runs through the
 * bus plan + dispatch into the tmp pipe, and the tmp
 * pipe is drained into the guest ring. Transfer is
 * capped at guest pipe space (partial return), except
 * the <=PIPE_BUF atomic face: total<=4096 with
 * insufficient space declines with nothing landed,
 * preserving ukernel atomic EAGAIN/waiter semantics.
 * SPLICE_F_GIFT declines (guest page ownership transfer
 * has no staging equivalent), as do bad flags, zero
 * total, full ring, out-of-bounds segments and
 * no-proof, so blocking/EAGAIN/EPIPE/SIGPIPE semantics
 * stay on ukernel dispatch. Android real-device direct
 * unverified. */
typedef struct {
    void *iov_base; /* host pointer into guest memory */
    size_t iov_len;
} uk_dual_iovec20;

static inline int64_t uk_dual_yield_exec_vmsplice20(
        uk_dual_ledger *l, uk_dual_guest_pipe16 *gd,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        const uk_dual_iov4 *segs, uint32_t nsegs,
        int64_t flags, int fd_face, uint32_t host_caps,
        uint32_t proof, uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    uint64_t total = 0, want, done = 0;
    uint32_t i, seg_idx = 0;
    uint64_t seg_off = 0;
    int tmp[2];
    if (!out || !gd || !gd->buf || !gd->head || !gd->len ||
        !gd->cap || gd->logical_cap > gd->cap ||
        *gd->len > gd->logical_cap || !guest_mem || !segs)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (!nsegs || nsegs > 16 || (flags & ~0x0f) != 0 ||
        (flags & 8) != 0) { /* bad flags / GIFT decline */
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    for (i = 0; i < nsegs; i++) {
        if (segs[i].va > guest_mem_len ||
            segs[i].len > guest_mem_len - segs[i].va) {
            *out = yr; /* OOB segment: ukernel EFAULT order */
            return UK_DUAL_E_UNSUPPORTED;
        }
        total += segs[i].len;
        if (total > 0x7ffff000ull) {
            *out = yr;
            return UK_DUAL_E_UNSUPPORTED;
        }
    }
    want = gd->logical_cap - *gd->len;
    if (total < want) want = total;
    if (!want || (total <= 4096 && want < total)) {
        *out = yr; /* full ring / atomic face decline */
        return UK_DUAL_E_UNSUPPORTED;
    }
#if defined(__linux__)
    if (pipe(tmp) != 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    fcntl(tmp[0], F_SETFD, FD_CLOEXEC);
    fcntl(tmp[1], F_SETFD, FD_CLOEXEC);
    fcntl(tmp[0], F_SETFL, O_NONBLOCK);
    fcntl(tmp[1], F_SETFL, O_NONBLOCK);
    while (done < want) {
        uint64_t chunk = want - done, built = 0;
        uint32_t niov = 0, drained = 0;
        uk_dual_iovec20 iov[16];
        uint8_t bounce[8192];
        int64_t n;
        if (chunk > sizeof(bounce)) chunk = sizeof(bounce);
        { uint32_t si = seg_idx; uint64_t so = seg_off;
          while (built < chunk && si < nsegs) {
              uint64_t avail = segs[si].len - so;
              uint64_t take = chunk - built;
              if (!avail) { si++; so = 0; continue; }
              if (take > avail) take = avail;
              iov[niov].iov_base =
                  guest_mem + segs[si].va + so;
              iov[niov].iov_len = (size_t)take;
              niov++;
              built += take;
              so += take;
              if (so >= segs[si].len) { si++; so = 0; }
          } }
        if (!built) break;
        yr.plan = uk_dual_yield_plan5(75,
            uk_dual_ctx_autofill(75, fd_face, NULL, 0, 0),
            host_caps, proof, &yr.exec.decision);
        if (yr.plan != UK_DUAL_YIELD_REAL5) break;
        n = uk_dual_dispatch3(l, 75,
                uk_dual_ctx_autofill(75, fd_face, NULL, 0, 0),
                host_caps, 0, tmp[1], (int64_t)iov,
                (int64_t)niov, flags | 2, 0, 0, &yr.exec);
        if (n == UK_DUAL_E_UNSUPPORTED ||
            !yr.exec.executed) break;
        yr.yielded = 1;
        n = yr.exec.result;
        if (n <= 0) break;
        if ((uint64_t)n > built) n = (int64_t)built;
        while (drained < (uint32_t)n) {
            ssize_t r = read(tmp[0], bounce,
                             (size_t)((uint32_t)n - drained));
            if (r <= 0) break;
            uk_dual_ring16_put(gd, bounce, (uint32_t)r);
            drained += (uint32_t)r;
        }
        if (!drained) break;
        /* advance the segment cursor by drained only */
        { uint64_t adv = drained;
          while (adv && seg_idx < nsegs) {
              uint64_t avail =
                  segs[seg_idx].len - seg_off;
              if (adv < avail) {
                  seg_off += adv;
                  adv = 0;
              } else {
                  adv -= avail;
                  seg_idx++;
                  seg_off = 0;
              }
          } }
        done += drained;
        if (drained < (uint32_t)n) break; /* cannot happen:
            chunk < tmp pipe capacity, drained each round */
    }
    close(tmp[0]);
    close(tmp[1]);
#else
    (void)tmp; (void)seg_idx; (void)seg_off; (void)done;
#endif
    if (!done && !yr.yielded) {
        yr.plan = UK_DUAL_YIELD_NONE5;
        yr.guest_result = UK_DUAL_E_UNSUPPORTED;
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    yr.yielded = 1;
    if (done) yr.guest_result = (int64_t)done;
    *out = yr;
    return yr.guest_result;
}

/* ---- phase21: sendfile hostfile -> guest pipe yield ----
 * phase16/18/19/20 wired splice/tee/vmsplice guest-pipe
 * faces, but sendfile(71) still declined whenever the out
 * side was a guest pipe: the hook required both sides
 * hostfile for the dual-fd proof, and the out hostfile is
 * read-only today so even that face keeps EROFS. Here a
 * temporary host pipe backs the guest pipe per yielded
 * sendfile: the TRUE sendfile(71) runs through the bus
 * copy executor (copy6, BOTH_FD proof, unified probe picks
 * real) from the hostfile into the tmp pipe in 8192
 * chunks, and the tmp pipe is drained into the guest ring.
 * Transfer is capped at guest pipe space (partial return,
 * ukernel caliber). Offset-pointer form updates the guest
 * offset word per chunk (copy6 write-back) and leaves
 * guest_off alone; NULL-offset form advances guest_off by
 * bytes moved (caller aligns the host fd position to
 * guest_off first, hook lseek). EOF yields 0 with nothing
 * landed. len0, full ring, no-proof, negative offset,
 * non-regular or unreadable in-fd decline with nothing
 * executed, so blocking/EOF/EINVAL semantics stay on
 * ukernel dispatch; bad offset VA yields -EFAULT with
 * nothing executed (copy6/splice16 caliber). One ledger
 * entry per chunk via copy6. Android real-device direct
 * unverified. */
static inline int64_t uk_dual_yield_exec_sendfile21(
        uk_dual_ledger *l, uk_dual_fd_state4 *st_in,
        uk_dual_guest_pipe16 *gd, uint8_t *guest_mem,
        uint64_t guest_mem_len, int64_t off_va, int64_t len,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    uint32_t space, want, total = 0;
    int tmp[2];
    if (!out || !st_in || !gd || !gd->buf || !gd->head ||
        !gd->len || !gd->cap || gd->logical_cap > gd->cap ||
        *gd->len > gd->logical_cap)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    space = gd->logical_cap - *gd->len;
    want = space;
    if (len > 0 && (uint64_t)len < (uint64_t)want)
        want = (uint32_t)len;
    if (!st_in->guest_open || st_in->host_fd < 0 ||
        len <= 0 || !want ||
        !uk_dual_hostfd_regular13(st_in->host_fd) ||
        !uk_dual_hostfd_readable10(st_in->host_fd)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (off_va >= 0 && (!guest_mem ||
                        (uint64_t)off_va > guest_mem_len ||
                        guest_mem_len - (uint64_t)off_va < 8)) {
        yr.yielded = 1;
        yr.guest_result = -14; /* -EFAULT, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (off_va >= 0) {
        int64_t offv;
        memcpy(&offv, guest_mem + off_va, 8);
        if (offv < 0) {
            *out = yr;
            return UK_DUAL_E_UNSUPPORTED;
        }
    }
#if defined(__linux__)
    if (pipe(tmp) != 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    fcntl(tmp[0], F_SETFD, FD_CLOEXEC);
    fcntl(tmp[1], F_SETFD, FD_CLOEXEC);
    fcntl(tmp[0], F_SETFL, O_NONBLOCK);
    fcntl(tmp[1], F_SETFL, O_NONBLOCK);
    while (total < want) {
        uint32_t chunk = want - total, drained = 0;
        uint8_t bounce[8192];
        uk_dual_fd_state4 st_tmp;
        int64_t n;
        if (chunk > sizeof(bounce)) chunk = sizeof(bounce);
        st_tmp.host_fd = tmp[1];
        st_tmp.guest_open = 1;
        st_tmp.guest_off = 0;
        n = uk_dual_yield_exec_copy6(l, 71, st_in, &st_tmp,
                guest_mem, guest_mem_len, off_va, -1,
                (int64_t)chunk, 0, fd_face, host_caps, proof,
                &yr);
        if (!yr.yielded) break;
        if (n <= 0) break; /* EOF 0 / loud -errno in yr */
        while (drained < (uint32_t)n) {
            ssize_t r = read(tmp[0], bounce,
                             (size_t)((uint32_t)n - drained));
            if (r <= 0) break;
            uk_dual_ring16_put(gd, bounce, (uint32_t)r);
            drained += (uint32_t)r;
        }
        total += drained;
        if (drained < (uint32_t)n) break; /* cannot happen:
            chunk < tmp pipe capacity, drained each round */
        if ((uint32_t)n < chunk) break; /* EOF/short */
    }
    close(tmp[0]);
    close(tmp[1]);
#else
    (void)tmp;
#endif
    if (!total && !yr.yielded) {
        yr.plan = UK_DUAL_YIELD_NONE5;
        yr.guest_result = UK_DUAL_E_UNSUPPORTED;
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    yr.yielded = 1;
    if (total) yr.guest_result = (int64_t)total;
    *out = yr;
    return yr.guest_result;
}

/* ---- phase22: sendfile guest-memfs file -> guest pipe
 * yield, pipe-in differential pins ----
 * phase21 wired sendfile(71) hostfile-in -> guest-pipe-out,
 * but a guest memfs regular file in-side still declined:
 * no host fd, so no dual-fd proof existed there. phase22
 * stages only the bounded slice [offset, offset+want)
 * into an ephemeral memfd and runs the phase21 executor
 * over it: the TRUE sendfile(71) moves staged-file ->
 * tmp host pipe -> guest ring in 8192 chunks, capped at
 * min(len, dst space, bytes to EOF), partial return.
 * Offset-pointer form updates the guest offset word by
 * bytes moved; NULL form reads cur_off and the caller
 * advances the guest file offset by the returned total.
 * EOF (offset at/past end) yields 0 with nothing landed.
 * len0, full dst, negative offset and no-proof decline
 * with nothing executed; bad offset VA yields -EFAULT
 * with nothing executed (copy6/splice16 caliber).
 * Pipe-in faces deliberately do NOT yield (host probe
 * 2027-01-02: sendfile pipe->pipe and copy_file_range
 * file->pipe / pipe->file all -EINVAL on the real
 * kernel, while ukernel dispatch copies): tmp-backed
 * true syscalls there would change the guest result, so
 * those divergences stay registered on ukernel dispatch.
 * Android real-device direct unverified. */
static inline int64_t uk_dual_yield_exec_sendfile22(
        uk_dual_ledger *l, const uint8_t *data,
        uint64_t data_len, uk_dual_guest_pipe16 *gd,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        int64_t off_va, int64_t cur_off, int64_t len,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    uint32_t space;
    uint64_t want, avail;
    int64_t off;
    int mfd;
    uk_dual_fd_state4 st;
    int64_t n;
    if (!out || !gd || !gd->buf || !gd->head || !gd->len ||
        !gd->cap || gd->logical_cap > gd->cap ||
        *gd->len > gd->logical_cap ||
        (data_len && !data))
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    space = gd->logical_cap - *gd->len;
    if (len <= 0 || !space ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (off_va >= 0 && (!guest_mem ||
                        (uint64_t)off_va > guest_mem_len ||
                        guest_mem_len - (uint64_t)off_va < 8)) {
        yr.yielded = 1;
        yr.guest_result = -14; /* -EFAULT, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (off_va >= 0) memcpy(&off, guest_mem + off_va, 8);
    else off = cur_off;
    if (off < 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    avail = (uint64_t)off < data_len
                ? data_len - (uint64_t)off : 0;
    want = avail;
    if ((uint64_t)len < want) want = (uint64_t)len;
    if ((uint64_t)space < want) want = space;
    if (!want) { /* EOF: yielded 0, nothing landed */
        yr.plan = uk_dual_yield_plan5(71,
            uk_dual_ctx_autofill(71, fd_face, NULL, 0, 0),
            host_caps, proof, &yr.exec.decision);
        if (yr.plan != UK_DUAL_YIELD_REAL5) {
            *out = yr;
            return UK_DUAL_E_UNSUPPORTED;
        }
        if (l) {
            int64_t seq =
                uk_dual_ledger_write(l, &yr.exec.decision);
            if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
        }
        yr.yielded = 1;
        yr.exec.executed = 1;
        yr.exec.result = 0;
        yr.guest_result = 0;
        *out = yr;
        return 0;
    }
#if defined(__linux__) && defined(SYS_memfd_create)
    mfd = (int)syscall(SYS_memfd_create, "uk-dual22", 1);
    if (mfd < 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    { uint64_t done_w = 0;
      while (done_w < want) {
          ssize_t w = write(mfd, data + off + done_w,
                            (size_t)(want - done_w));
          if (w <= 0) break;
          done_w += (uint64_t)w;
      }
      if (done_w < want || lseek(mfd, 0, SEEK_SET) < 0) {
          close(mfd);
          *out = yr;
          return UK_DUAL_E_UNSUPPORTED;
      } }
    st.host_fd = mfd;
    st.guest_open = 1;
    st.guest_off = 0;
    n = uk_dual_yield_exec_sendfile21(l, &st, gd, guest_mem,
            guest_mem_len, -1, (int64_t)want, fd_face,
            host_caps, proof, &yr);
    close(mfd);
    if (yr.yielded && n > 0 && off_va >= 0) {
        int64_t nv = off + n;
        memcpy(guest_mem + off_va, &nv, 8);
    }
    *out = yr;
    return n;
#else
    (void)mfd; (void)st; (void)n;
    *out = yr;
    return UK_DUAL_E_UNSUPPORTED;
#endif
}

/* ---- phase23: splice guest-memfs file -> guest pipe
 * staged backing. phase16 wired hostfile <-> guest pipe
 * and phase22 wired sendfile memfs-in, but splice(76)
 * with a guest memfs regular file in-side still declined
 * (no host fd, no dual-fd proof). Stage only the bounded
 * slice [offset, offset+want) into an ephemeral memfd
 * and run the phase16 executor over it: the TRUE
 * splice(76) moves staged-file -> tmp host pipe -> guest
 * ring, capped at min(len, dst space, bytes to EOF),
 * partial return. Offset-pointer form updates the guest
 * offset word by the moved total; NULL form leaves the
 * word alone and the caller advances the guest file
 * offset. EOF yields 0. len0, full dst, negative
 * offset, bad flags and no-proof decline with nothing
 * executed; bad offset VA yields -EFAULT, nothing
 * executed. Staging is a bounded copy, not zero-copy;
 * guest-pipe -> memfs-file write side still declines
 * (guest file growth/append semantics stay ukernel). */
static inline int64_t uk_dual_yield_exec_splice23(
        uk_dual_ledger *l, const uint8_t *data,
        uint64_t data_len, uk_dual_guest_pipe16 *gd,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        int64_t off_va, int64_t cur_off, int64_t len,
        int64_t flags, int fd_face, uint32_t host_caps,
        uint32_t proof, uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    uint32_t space;
    uint64_t want, avail;
    int64_t off;
    int mfd;
    uk_dual_fd_state4 st;
    int64_t n;
    if (!out || !gd || !gd->buf || !gd->head || !gd->len ||
        !gd->cap || gd->logical_cap > gd->cap ||
        *gd->len > gd->logical_cap ||
        (data_len && !data))
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    space = gd->logical_cap - *gd->len;
    if (len <= 0 || !space || (flags & ~0x0f) != 0 ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (off_va >= 0 && (!guest_mem ||
                        (uint64_t)off_va > guest_mem_len ||
                        guest_mem_len - (uint64_t)off_va < 8)) {
        yr.yielded = 1;
        yr.guest_result = -14; /* -EFAULT, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (off_va >= 0) memcpy(&off, guest_mem + off_va, 8);
    else off = cur_off;
    if (off < 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    avail = (uint64_t)off < data_len
                ? data_len - (uint64_t)off : 0;
    want = avail;
    if ((uint64_t)len < want) want = (uint64_t)len;
    if ((uint64_t)space < want) want = space;
    if (!want) { /* EOF: yielded 0, nothing landed */
        yr.plan = uk_dual_yield_plan5(76,
            uk_dual_ctx_autofill(76, fd_face, NULL, 0, 0),
            host_caps, proof, &yr.exec.decision);
        if (yr.plan != UK_DUAL_YIELD_REAL5) {
            *out = yr;
            return UK_DUAL_E_UNSUPPORTED;
        }
        if (l) {
            int64_t seq =
                uk_dual_ledger_write(l, &yr.exec.decision);
            if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
        }
        yr.yielded = 1;
        yr.exec.executed = 1;
        yr.exec.result = 0;
        yr.guest_result = 0;
        *out = yr;
        return 0;
    }
#if defined(__linux__) && defined(SYS_memfd_create)
    mfd = (int)syscall(SYS_memfd_create, "uk-dual23", 1);
    if (mfd < 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    { uint64_t done_w = 0;
      while (done_w < want) {
          ssize_t w = write(mfd, data + off + done_w,
                            (size_t)(want - done_w));
          if (w <= 0) break;
          done_w += (uint64_t)w;
      }
      if (done_w < want || lseek(mfd, 0, SEEK_SET) < 0) {
          close(mfd);
          *out = yr;
          return UK_DUAL_E_UNSUPPORTED;
      } }
    st.host_fd = mfd;
    st.guest_open = 1;
    st.guest_off = 0;
    n = uk_dual_yield_exec_splice16(l, 1, &st, gd,
            guest_mem, guest_mem_len, -1, (int64_t)want,
            flags, fd_face, host_caps, proof, &yr);
    close(mfd);
    if (yr.yielded && n > 0 && off_va >= 0) {
        int64_t nv = off + n;
        memcpy(guest_mem + off_va, &nv, 8);
    }
    *out = yr;
    return n;
#else
    (void)mfd; (void)st; (void)n;
    *out = yr;
    return UK_DUAL_E_UNSUPPORTED;
#endif
}

/* ---- phase24: splice guest pipe -> guest-memfs file
 * staged backing. phase23 wired memfs-in -> guest pipe
 * but the write side guest-pipe -> memfs file still
 * declined (guest file growth/append semantics). Stage
 * through an ephemeral memfd: the phase16 executor
 * peeks the guest ring, the TRUE splice(76) moves tmp
 * host pipe -> staged memfd consuming exactly the
 * moved bytes, then the landed bytes are copied into
 * the caller-ensured dst buffer at the splice offset,
 * zero gap filled, dst length grown. Capped at
 * min(len, src stock, dst capacity past offset),
 * partial return. Offset-pointer form updates the
 * guest offset word by the landed total; NULL form
 * leaves the word alone and the caller advances the
 * guest file offset. len0, empty src, negative offset,
 * bad flags, no-proof and offset at/past ensured
 * capacity decline with nothing executed/consumed;
 * bad offset VA yields -EFAULT, nothing executed.
 * O_APPEND dst never reaches here (hook declines:
 * ukernel/host pipe->O_APPEND splice is EINVAL).
 * Staging is a bounded copy, not zero-copy. */
static inline int64_t uk_dual_yield_exec_splice24(
        uk_dual_ledger *l, uk_dual_guest_pipe16 *gs,
        uint8_t *dst_data, uint32_t *dst_len,
        uint32_t dst_cap, uint8_t *guest_mem,
        uint64_t guest_mem_len, int64_t off_va,
        int64_t cur_off, int64_t len, int64_t flags,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    uint64_t want;
    int64_t off;
    int mfd;
    uk_dual_fd_state4 st;
    int64_t n;
    if (!out || !gs || !gs->buf || !gs->head || !gs->len ||
        !gs->cap || gs->logical_cap > gs->cap ||
        *gs->len > gs->logical_cap || !dst_len ||
        *dst_len > dst_cap || (dst_cap && !dst_data))
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (len <= 0 || !*gs->len || (flags & ~0x0f) != 0 ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (off_va >= 0 && (!guest_mem ||
                        (uint64_t)off_va > guest_mem_len ||
                        guest_mem_len - (uint64_t)off_va < 8)) {
        yr.yielded = 1;
        yr.guest_result = -14; /* -EFAULT, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (off_va >= 0) memcpy(&off, guest_mem + off_va, 8);
    else off = cur_off;
    if (off < 0 || (uint64_t)off >= (uint64_t)dst_cap) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    want = (uint64_t)dst_cap - (uint64_t)off;
    if ((uint64_t)len < want) want = (uint64_t)len;
    if ((uint64_t)*gs->len < want) want = *gs->len;
    if (!want) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
#if defined(__linux__) && defined(SYS_memfd_create)
    mfd = (int)syscall(SYS_memfd_create, "uk-dual24", 1);
    if (mfd < 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    st.host_fd = mfd;
    st.guest_open = 1;
    st.guest_off = 0;
    n = uk_dual_yield_exec_splice16(l, 0, &st, gs,
            guest_mem, guest_mem_len, -1, (int64_t)want,
            flags, fd_face, host_caps, proof, &yr);
    if (yr.yielded && n > 0) {
        uint64_t done_r = 0;
        while (done_r < (uint64_t)n) {
            ssize_t r = pread(mfd,
                dst_data + off + done_r,
                (size_t)((uint64_t)n - done_r),
                (off_t)done_r);
            if (r <= 0) break;
            done_r += (uint64_t)r;
        }
        /* short readback cannot happen on a memfd just
         * spliced into; landed count is what counts */
        if (done_r) {
            if ((uint64_t)off > (uint64_t)*dst_len)
                memset(dst_data + *dst_len, 0,
                       (size_t)((uint64_t)off - *dst_len));
            if ((uint64_t)off + done_r > (uint64_t)*dst_len)
                *dst_len = (uint32_t)((uint64_t)off + done_r);
        }
        n = (int64_t)done_r;
        yr.guest_result = n;
        if (n > 0 && off_va >= 0) {
            int64_t nv = off + n;
            memcpy(guest_mem + off_va, &nv, 8);
        }
    }
    close(mfd);
    *out = yr;
    return n;
#else
    (void)mfd; (void)st; (void)n;
    *out = yr;
    return UK_DUAL_E_UNSUPPORTED;
#endif
}

/* ---- phase25: copy_file_range guest-memfs file ->
 * guest-memfs file staged backing. phase22-24 wired
 * sendfile/splice memfs<->guest-pipe faces, but
 * copy_file_range(285) between two guest memfs regular
 * files still declined (no host fd either side, no
 * dual-fd proof). Stage the bounded source slice
 * [off_in, off_in+want) into an ephemeral memfd, run
 * the TRUE copy_file_range(285) memfd -> ephemeral
 * memfd through copy6, then copy the landed bytes
 * into the caller-ensured dst buffer at off_out, zero
 * gap filled, dst length grown. Capped at min(len,
 * src bytes to EOF, dst capacity past off_out),
 * partial return. Both offset-pointer forms update
 * their guest offset words by the landed total; NULL
 * forms leave the words alone and the caller advances
 * the guest file offsets. EOF yields 0. len0,
 * flags!=0, negative offsets, no-proof, same-buffer
 * overlapping ranges and off_out at/past ensured
 * capacity decline with nothing executed; bad offset
 * VA yields -EFAULT, nothing executed. Pipe faces
 * deliberately do NOT yield (host probe 2027-01-02:
 * copy_file_range file->pipe and pipe->file both
 * -EINVAL on the real kernel while ukernel dispatch
 * copies): tmp-backed true syscalls there would
 * change the guest result, so those divergences stay
 * registered on ukernel dispatch. Staging is a
 * bounded copy, not zero-copy. Android real-device
 * direct unverified. */
static inline int64_t uk_dual_yield_exec_cfr25(
        uk_dual_ledger *l, const uint8_t *src_data,
        uint64_t src_len, uint8_t *dst_data,
        uint32_t *dst_len, uint32_t dst_cap,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        int64_t off_in_va, int64_t cur_in,
        int64_t off_out_va, int64_t cur_out,
        int64_t len, int64_t flags, int fd_face,
        uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    uint64_t want, avail;
    int64_t off_in, off_out;
    int mfd_in, mfd_out;
    uk_dual_fd_state4 st_in, st_out;
    int64_t n;
    if (!out || !dst_len || *dst_len > dst_cap ||
        (src_len && !src_data) || (dst_cap && !dst_data))
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (len <= 0 || flags != 0 ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if ((off_in_va >= 0 && (!guest_mem ||
            (uint64_t)off_in_va > guest_mem_len ||
            guest_mem_len - (uint64_t)off_in_va < 8)) ||
        (off_out_va >= 0 && (!guest_mem ||
            (uint64_t)off_out_va > guest_mem_len ||
            guest_mem_len - (uint64_t)off_out_va < 8))) {
        yr.yielded = 1;
        yr.guest_result = -14; /* -EFAULT, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (off_in_va >= 0) memcpy(&off_in, guest_mem + off_in_va, 8);
    else off_in = cur_in;
    if (off_out_va >= 0)
        memcpy(&off_out, guest_mem + off_out_va, 8);
    else off_out = cur_out;
    if (off_in < 0 || off_out < 0 ||
        (uint64_t)off_out >= (uint64_t)dst_cap) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    avail = (uint64_t)off_in < src_len
                ? src_len - (uint64_t)off_in : 0;
    want = avail;
    if ((uint64_t)len < want) want = (uint64_t)len;
    if ((uint64_t)dst_cap - (uint64_t)off_out < want)
        want = (uint64_t)dst_cap - (uint64_t)off_out;
    /* same-buffer overlapping ranges stay ukernel
     * (EINVAL face); non-overlapping same buffer is
     * staged from a snapshot slice, so it composes */
    if (src_data == dst_data && want &&
        (uint64_t)off_in < (uint64_t)off_out + want &&
        (uint64_t)off_out < (uint64_t)off_in + want) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (!want) { /* EOF: yielded 0, nothing landed */
        yr.plan = uk_dual_yield_plan5(285,
            uk_dual_ctx_autofill(285, fd_face, NULL, 0, 0),
            host_caps, proof, &yr.exec.decision);
        if (yr.plan != UK_DUAL_YIELD_REAL5) {
            *out = yr;
            return UK_DUAL_E_UNSUPPORTED;
        }
        if (l) {
            int64_t seq =
                uk_dual_ledger_write(l, &yr.exec.decision);
            if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
        }
        yr.yielded = 1;
        yr.exec.executed = 1;
        yr.exec.result = 0;
        yr.guest_result = 0;
        *out = yr;
        return 0;
    }
#if defined(__linux__) && defined(SYS_memfd_create)
    mfd_in = (int)syscall(SYS_memfd_create, "uk-dual25-in", 1);
    if (mfd_in < 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    mfd_out = (int)syscall(SYS_memfd_create, "uk-dual25-out", 1);
    if (mfd_out < 0) {
        close(mfd_in);
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    { uint64_t done_w = 0;
      while (done_w < want) {
          ssize_t w = write(mfd_in,
              src_data + off_in + done_w,
              (size_t)(want - done_w));
          if (w <= 0) break;
          done_w += (uint64_t)w;
      }
      if (done_w < want || lseek(mfd_in, 0, SEEK_SET) < 0) {
          close(mfd_in);
          close(mfd_out);
          *out = yr;
          return UK_DUAL_E_UNSUPPORTED;
      } }
    st_in.host_fd = mfd_in;
    st_in.guest_open = 1;
    st_in.guest_off = 0;
    st_out.host_fd = mfd_out;
    st_out.guest_open = 1;
    st_out.guest_off = 0;
    n = uk_dual_yield_exec_copy6(l, 285, &st_in, &st_out,
            guest_mem, guest_mem_len, -1, -1,
            (int64_t)want, 0, fd_face, host_caps, proof,
            &yr);
    if (yr.yielded && n > 0) {
        uint64_t done_r = 0;
        while (done_r < (uint64_t)n) {
            ssize_t r = pread(mfd_out,
                dst_data + off_out + done_r,
                (size_t)((uint64_t)n - done_r),
                (off_t)done_r);
            if (r <= 0) break;
            done_r += (uint64_t)r;
        }
        /* short readback cannot happen on a memfd just
         * copied into; landed count is what counts */
        if (done_r) {
            if ((uint64_t)off_out > (uint64_t)*dst_len)
                memset(dst_data + *dst_len, 0,
                       (size_t)((uint64_t)off_out - *dst_len));
            if ((uint64_t)off_out + done_r > (uint64_t)*dst_len)
                *dst_len = (uint32_t)((uint64_t)off_out + done_r);
        }
        n = (int64_t)done_r;
        yr.guest_result = n;
        if (n > 0 && off_in_va >= 0) {
            int64_t nv = off_in + n;
            memcpy(guest_mem + off_in_va, &nv, 8);
        }
        if (n > 0 && off_out_va >= 0) {
            int64_t nv = off_out + n;
            memcpy(guest_mem + off_out_va, &nv, 8);
        }
    }
    close(mfd_in);
    close(mfd_out);
    *out = yr;
    return n;
#else
    (void)mfd_in; (void)mfd_out; (void)st_in; (void)st_out;
    (void)n;
    *out = yr;
    return UK_DUAL_E_UNSUPPORTED;
#endif
}

/* ---- phase26: sendfile guest-memfs file ->
 * guest-memfs file staged backing. phase21/22 wired
 * sendfile(71) into guest pipes and phase25 wired
 * copy_file_range memfs->memfs, but sendfile between
 * two guest memfs regular files still declined (no
 * host fd either side, no dual-fd proof). Stage the
 * bounded source slice [off_in, off_in+want) into an
 * ephemeral memfd, run the TRUE sendfile(71)
 * memfd -> ephemeral memfd through copy6, then copy
 * the landed bytes into the caller-ensured dst
 * buffer at cur_out (sendfile has no out offset
 * pointer; the guest out file offset is the landing
 * point), zero gap filled, dst length grown. Capped
 * at min(len, src bytes to EOF, dst capacity past
 * cur_out), partial return. Offset-pointer form
 * updates the guest in-offset word by the landed
 * total; NULL form leaves it alone and the caller
 * advances both guest file offsets. EOF yields 0.
 * len0, negative in offset, no-proof, same-buffer
 * overlapping ranges (ukernel chunked copy
 * replicates there; a snapshot stage would diverge)
 * and cur_out at/past ensured capacity decline with
 * nothing executed; bad offset VA yields -EFAULT,
 * nothing executed. Pipe-in faces deliberately do
 * NOT yield (host sendfile pipe->pipe -EINVAL while
 * ukernel dispatch copies). Staging is a bounded
 * copy, not zero-copy. Android real-device direct
 * unverified. */
static inline int64_t uk_dual_yield_exec_sendfile26(
        uk_dual_ledger *l, const uint8_t *src_data,
        uint64_t src_len, uint8_t *dst_data,
        uint32_t *dst_len, uint32_t dst_cap,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        int64_t off_in_va, int64_t cur_in, int64_t cur_out,
        int64_t len, int fd_face, uint32_t host_caps,
        uint32_t proof, uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    uint64_t want, avail;
    int64_t off_in;
    int mfd_in, mfd_out;
    uk_dual_fd_state4 st_in, st_out;
    int64_t n;
    if (!out || !dst_len || *dst_len > dst_cap ||
        (src_len && !src_data) || (dst_cap && !dst_data))
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (len <= 0 || !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (off_in_va >= 0 && (!guest_mem ||
            (uint64_t)off_in_va > guest_mem_len ||
            guest_mem_len - (uint64_t)off_in_va < 8)) {
        yr.yielded = 1;
        yr.guest_result = -14; /* -EFAULT, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (off_in_va >= 0) memcpy(&off_in, guest_mem + off_in_va, 8);
    else off_in = cur_in;
    if (off_in < 0 || cur_out < 0 ||
        (uint64_t)cur_out >= (uint64_t)dst_cap) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    avail = (uint64_t)off_in < src_len
                ? src_len - (uint64_t)off_in : 0;
    want = avail;
    if ((uint64_t)len < want) want = (uint64_t)len;
    if ((uint64_t)dst_cap - (uint64_t)cur_out < want)
        want = (uint64_t)dst_cap - (uint64_t)cur_out;
    /* same-buffer overlapping ranges stay ukernel
     * (chunked copy replicates; snapshot would
     * diverge); non-overlapping same buffer is staged
     * from a snapshot slice, so it composes */
    if (src_data == dst_data && want &&
        (uint64_t)off_in < (uint64_t)cur_out + want &&
        (uint64_t)cur_out < (uint64_t)off_in + want) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (!want) { /* EOF: yielded 0, nothing landed */
        yr.plan = uk_dual_yield_plan5(71,
            uk_dual_ctx_autofill(71, fd_face, NULL, 0, 0),
            host_caps, proof, &yr.exec.decision);
        if (yr.plan != UK_DUAL_YIELD_REAL5) {
            *out = yr;
            return UK_DUAL_E_UNSUPPORTED;
        }
        if (l) {
            int64_t seq =
                uk_dual_ledger_write(l, &yr.exec.decision);
            if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
        }
        yr.yielded = 1;
        yr.exec.executed = 1;
        yr.exec.result = 0;
        yr.guest_result = 0;
        *out = yr;
        return 0;
    }
#if defined(__linux__) && defined(SYS_memfd_create)
    mfd_in = (int)syscall(SYS_memfd_create, "uk-dual26-in", 1);
    if (mfd_in < 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    mfd_out = (int)syscall(SYS_memfd_create, "uk-dual26-out", 1);
    if (mfd_out < 0) {
        close(mfd_in);
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    { uint64_t done_w = 0;
      while (done_w < want) {
          ssize_t w = write(mfd_in,
              src_data + off_in + done_w,
              (size_t)(want - done_w));
          if (w <= 0) break;
          done_w += (uint64_t)w;
      }
      if (done_w < want || lseek(mfd_in, 0, SEEK_SET) < 0) {
          close(mfd_in);
          close(mfd_out);
          *out = yr;
          return UK_DUAL_E_UNSUPPORTED;
      } }
    st_in.host_fd = mfd_in;
    st_in.guest_open = 1;
    st_in.guest_off = 0;
    st_out.host_fd = mfd_out;
    st_out.guest_open = 1;
    st_out.guest_off = 0;
    n = uk_dual_yield_exec_copy6(l, 71, &st_in, &st_out,
            guest_mem, guest_mem_len, -1, -1,
            (int64_t)want, 0, fd_face, host_caps, proof,
            &yr);
    if (yr.yielded && n > 0) {
        uint64_t done_r = 0;
        while (done_r < (uint64_t)n) {
            ssize_t r = pread(mfd_out,
                dst_data + cur_out + done_r,
                (size_t)((uint64_t)n - done_r),
                (off_t)done_r);
            if (r <= 0) break;
            done_r += (uint64_t)r;
        }
        /* short readback cannot happen on a memfd just
         * copied into; landed count is what counts */
        if (done_r) {
            if ((uint64_t)cur_out > (uint64_t)*dst_len)
                memset(dst_data + *dst_len, 0,
                       (size_t)((uint64_t)cur_out - *dst_len));
            if ((uint64_t)cur_out + done_r > (uint64_t)*dst_len)
                *dst_len = (uint32_t)((uint64_t)cur_out + done_r);
        }
        n = (int64_t)done_r;
        yr.guest_result = n;
        if (n > 0 && off_in_va >= 0) {
            int64_t nv = off_in + n;
            memcpy(guest_mem + off_in_va, &nv, 8);
        }
    }
    close(mfd_in);
    close(mfd_out);
    *out = yr;
    return n;
#else
    (void)mfd_in; (void)mfd_out; (void)st_in; (void)st_out;
    (void)n;
    *out = yr;
    return UK_DUAL_E_UNSUPPORTED;
#endif
}

/* ---- phase27: sendfile guest-memfs file -> guest
 * /dev/null|/dev/zero sink staged backing. phase26
 * wired sendfile memfs->memfs, but sendfile from a
 * guest memfs regular file into a guest devnull sink
 * still declined (no host fd either side, no dual-fd
 * proof). Host probe 2027-01-02: true sendfile
 * memfd->/dev/null and ->/dev/zero move bytes and
 * advance the in offset; ->/dev/full is -EINVAL,
 * matching ukernel dispatch; splice file->file is
 * -EINVAL on host and ukernel alike, so splice
 * memfs->memfs deliberately does not yield a copy
 * (that would change the guest result). Stage the
 * bounded source slice [off_in, off_in+want) into an
 * ephemeral memfd, open the host sink
 * /dev/null (dev0) or /dev/zero (dev1) O_WRONLY, and
 * run the TRUE sendfile(71) memfd -> sink through
 * copy6; the sink discards exactly as ukernel
 * dispatch discards. Capped at min(len, src bytes to
 * EOF), partial return. Offset-pointer form updates
 * the guest in-offset word by the landed total; NULL
 * form leaves it alone and the caller advances the
 * guest in offset. EOF yields 0. len0, negative in
 * offset, no-proof and dev other than 0/1 decline
 * with nothing executed: dev2 full keeps the ukernel
 * -EINVAL face, dev3/4 random/urandom decline
 * because host sink writes would mix host entropy
 * while ukernel discards. Bad offset VA yields
 * -EFAULT, nothing executed. Staging is a bounded
 * copy, not zero-copy. Android real-device direct
 * unverified. */
static inline int64_t uk_dual_yield_exec_sendfile27(
        uk_dual_ledger *l, const uint8_t *src_data,
        uint64_t src_len, int dev,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        int64_t off_in_va, int64_t cur_in, int64_t len,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    uint64_t want, avail;
    int64_t off_in;
    int mfd_in, dfd;
    uk_dual_fd_state4 st_in, st_out;
    int64_t n;
    if (!out || (src_len && !src_data))
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (len <= 0 || (dev != 0 && dev != 1) ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (off_in_va >= 0 && (!guest_mem ||
            (uint64_t)off_in_va > guest_mem_len ||
            guest_mem_len - (uint64_t)off_in_va < 8)) {
        yr.yielded = 1;
        yr.guest_result = -14; /* -EFAULT, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (off_in_va >= 0) memcpy(&off_in, guest_mem + off_in_va, 8);
    else off_in = cur_in;
    if (off_in < 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    avail = (uint64_t)off_in < src_len
                ? src_len - (uint64_t)off_in : 0;
    want = avail;
    if ((uint64_t)len < want) want = (uint64_t)len;
    if (!want) { /* EOF: yielded 0, nothing landed */
        yr.plan = uk_dual_yield_plan5(71,
            uk_dual_ctx_autofill(71, fd_face, NULL, 0, 0),
            host_caps, proof, &yr.exec.decision);
        if (yr.plan != UK_DUAL_YIELD_REAL5) {
            *out = yr;
            return UK_DUAL_E_UNSUPPORTED;
        }
        if (l) {
            int64_t seq =
                uk_dual_ledger_write(l, &yr.exec.decision);
            if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
        }
        yr.yielded = 1;
        yr.exec.executed = 1;
        yr.exec.result = 0;
        yr.guest_result = 0;
        *out = yr;
        return 0;
    }
#if defined(__linux__) && defined(SYS_memfd_create)
    mfd_in = (int)syscall(SYS_memfd_create, "uk-dual27-in", 1);
    if (mfd_in < 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    dfd = open(dev == 0 ? "/dev/null" : "/dev/zero",
               O_WRONLY | O_CLOEXEC);
    if (dfd < 0) {
        close(mfd_in);
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    { uint64_t done_w = 0;
      while (done_w < want) {
          ssize_t w = write(mfd_in,
              src_data + off_in + done_w,
              (size_t)(want - done_w));
          if (w <= 0) break;
          done_w += (uint64_t)w;
      }
      if (done_w < want || lseek(mfd_in, 0, SEEK_SET) < 0) {
          close(mfd_in);
          close(dfd);
          *out = yr;
          return UK_DUAL_E_UNSUPPORTED;
      } }
    st_in.host_fd = mfd_in;
    st_in.guest_open = 1;
    st_in.guest_off = 0;
    st_out.host_fd = dfd;
    st_out.guest_open = 1;
    st_out.guest_off = 0;
    n = uk_dual_yield_exec_copy6(l, 71, &st_in, &st_out,
            guest_mem, guest_mem_len, -1, -1,
            (int64_t)want, 0, fd_face, host_caps, proof,
            &yr);
    if (yr.yielded && n > 0 && off_in_va >= 0) {
        int64_t nv = off_in + n;
        memcpy(guest_mem + off_in_va, &nv, 8);
    }
    close(mfd_in);
    close(dfd);
    *out = yr;
    return n;
#else
    (void)mfd_in; (void)dfd; (void)st_in; (void)st_out;
    (void)n;
    *out = yr;
    return UK_DUAL_E_UNSUPPORTED;
#endif
}

/* ---- phase28: sendfile guest-memfs file -> guest
 * AF_UNIX stream socket staged backing. phase27
 * wired sendfile memfs->devnull sink, but sendfile
 * from a guest memfs regular file into a guest
 * stream socket still declined (no host fd either
 * side, no dual-fd proof). Host probe 2027-01-02:
 * true sendfile memfd->socketpair moves bytes in
 * both offset forms; copy_file_range memfd->socket
 * and splice memfd->socket are -EINVAL, and
 * copy_file_range memfd->/dev/null|/dev/zero|
 * /dev/full are all -EINVAL while ukernel dispatch
 * copies into the devnull sink, so cfr
 * memfs->devnull sink deliberately does not yield
 * (executing would change the guest result;
 * registered differential, same caliber as splice
 * memfs->memfs phase27). Stage the bounded source
 * slice [off_in, off_in+want) into an ephemeral
 * memfd, run the TRUE sendfile(71) memfd -> tmp
 * socketpair through copy6 in 8192 chunks, draining
 * each chunk into the caller staging buffer; the
 * hook enqueues the landed bytes into the guest
 * peer queue through uk_sock_send_core. Capped at
 * min(len, src bytes to EOF, dst space = guest peer
 * queue space), partial return. Offset-pointer form
 * updates the guest in-offset word by the landed
 * total; NULL form leaves it alone and the caller
 * advances the guest in offset. EOF yields 0. len0,
 * negative in offset, no-proof and zero dst space
 * decline with nothing executed (full peer queue
 * keeps the ukernel block/EAGAIN face). Bad offset
 * VA yields -EFAULT, nothing executed. Staging is a
 * bounded copy, not zero-copy. Android real-device
 * direct unverified. */
static inline int64_t uk_dual_yield_exec_sendfile28(
        uk_dual_ledger *l, const uint8_t *src_data,
        uint64_t src_len, uint8_t *dst_data,
        uint64_t dst_space, uint8_t *guest_mem,
        uint64_t guest_mem_len, int64_t off_in_va,
        int64_t cur_in, int64_t len, int fd_face,
        uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    uint64_t want, avail, total = 0;
    int64_t off_in;
    int mfd_in, tmp[2];
    uk_dual_fd_state4 st_in;
    if (!out || (src_len && !src_data) ||
        (dst_space && !dst_data))
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (len <= 0 || !dst_space ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (off_in_va >= 0 && (!guest_mem ||
            (uint64_t)off_in_va > guest_mem_len ||
            guest_mem_len - (uint64_t)off_in_va < 8)) {
        yr.yielded = 1;
        yr.guest_result = -14; /* -EFAULT, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (off_in_va >= 0) memcpy(&off_in, guest_mem + off_in_va, 8);
    else off_in = cur_in;
    if (off_in < 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    avail = (uint64_t)off_in < src_len
                ? src_len - (uint64_t)off_in : 0;
    want = avail;
    if ((uint64_t)len < want) want = (uint64_t)len;
    if (dst_space < want) want = dst_space;
    if (!want) { /* EOF: yielded 0, nothing landed */
        yr.plan = uk_dual_yield_plan5(71,
            uk_dual_ctx_autofill(71, fd_face, NULL, 0, 0),
            host_caps, proof, &yr.exec.decision);
        if (yr.plan != UK_DUAL_YIELD_REAL5) {
            *out = yr;
            return UK_DUAL_E_UNSUPPORTED;
        }
        if (l) {
            int64_t seq =
                uk_dual_ledger_write(l, &yr.exec.decision);
            if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
        }
        yr.yielded = 1;
        yr.exec.executed = 1;
        yr.exec.result = 0;
        yr.guest_result = 0;
        *out = yr;
        return 0;
    }
#if defined(__linux__) && defined(SYS_memfd_create) && \
    defined(SYS_socketpair)
    mfd_in = (int)syscall(SYS_memfd_create, "uk-dual28-in", 1);
    if (mfd_in < 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* AF_UNIX=1, SOCK_STREAM=1 | SOCK_NONBLOCK=2048 |
     * SOCK_CLOEXEC=524288 (public Linux values) */
    if (syscall(SYS_socketpair, 1, 1 | 2048 | 524288, 0,
                tmp) != 0) {
        close(mfd_in);
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    { uint64_t done_w = 0;
      while (done_w < want) {
          ssize_t w = write(mfd_in,
              src_data + off_in + done_w,
              (size_t)(want - done_w));
          if (w <= 0) break;
          done_w += (uint64_t)w;
      }
      if (done_w < want || lseek(mfd_in, 0, SEEK_SET) < 0) {
          close(mfd_in);
          close(tmp[0]);
          close(tmp[1]);
          *out = yr;
          return UK_DUAL_E_UNSUPPORTED;
      } }
    st_in.host_fd = mfd_in;
    st_in.guest_open = 1;
    st_in.guest_off = 0;
    while (total < want) {
        uint64_t chunk = want - total, drained = 0;
        uk_dual_fd_state4 st_tmp;
        int64_t n;
        if (chunk > 8192) chunk = 8192;
        st_tmp.host_fd = tmp[0];
        st_tmp.guest_open = 1;
        st_tmp.guest_off = 0;
        n = uk_dual_yield_exec_copy6(l, 71, &st_in, &st_tmp,
                guest_mem, guest_mem_len, -1, -1,
                (int64_t)chunk, 0, fd_face, host_caps, proof,
                &yr);
        if (!yr.yielded || n <= 0) break;
        while (drained < (uint64_t)n) {
            ssize_t r = read(tmp[1], dst_data + total + drained,
                             (size_t)((uint64_t)n - drained));
            if (r <= 0) break;
            drained += (uint64_t)r;
        }
        total += drained;
        if (drained < (uint64_t)n) break; /* cannot happen:
            chunk drained each round, tmp pair nonblocking */
        if ((uint64_t)n < chunk) break; /* EOF/short */
    }
    close(mfd_in);
    close(tmp[0]);
    close(tmp[1]);
    if (!total && !yr.yielded) {
        yr.plan = UK_DUAL_YIELD_NONE5;
        yr.guest_result = UK_DUAL_E_UNSUPPORTED;
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    yr.yielded = 1;
    yr.guest_result = (int64_t)total;
    if (total && off_in_va >= 0) {
        int64_t nv = off_in + (int64_t)total;
        memcpy(guest_mem + off_in_va, &nv, 8);
    }
    *out = yr;
    return yr.guest_result;
#else
    (void)mfd_in; (void)tmp; (void)st_in; (void)total;
    *out = yr;
    return UK_DUAL_E_UNSUPPORTED;
#endif
}

/* ---- phase29: sendfile guest-memfs file -> guest
 * AF_INET/AF_INET6 stream socket host fd staged
 * backing. phase28 wired sendfile memfs -> guest
 * AF_UNIX stream socket, but sendfile from a guest
 * memfs regular file into an AF_INET hostfd socket
 * still declined. Host probe 2027-01-02 (TCP
 * loopback): true sendfile memfd->TCP moves bytes
 * in both offset forms; copy_file_range memfd->TCP
 * and splice memfd->TCP are -EINVAL while ukernel
 * dispatch copies through the send core, so
 * cfr/splice memfs->hostfd socket deliberately do
 * not yield (executing would change the guest
 * result; registered differential, same caliber as
 * cfr memfs->devnull phase28). Nonblocking
 * sendfile into a full TCP send buffer returns a
 * partial count, then -EAGAIN with the in offset
 * unchanged; after shutdown(WR) it is -EPIPE.
 * AF_INET hostfds are created SOCK_NONBLOCK in
 * ukernel, so the true sendfile never blocks the
 * host thread; this executor proves O_NONBLOCK on
 * the host fd itself (F_GETFL) and declines a
 * blocking host fd with nothing executed. The hook
 * yields only the guest O_NONBLOCK face; a blocking
 * guest fd keeps the ukernel cooperative block_req
 * face. Stage the bounded source slice
 * [off_in, off_in+want) into an ephemeral memfd and
 * run the TRUE sendfile(71) memfd -> host fd
 * through copy6. Capped at min(len, src bytes to
 * EOF), partial return preserved. Offset-pointer
 * form updates the guest in-offset word by the
 * landed total on a positive result only; NULL
 * form leaves it alone and the caller advances the
 * guest in offset. -EAGAIN/-EPIPE are yielded
 * results with the offset word untouched. EOF
 * yields 0. len0, negative in offset and no-proof
 * decline with nothing executed. Bad offset VA
 * yields -EFAULT, nothing executed. Staging is a
 * bounded copy, not zero-copy. Android real-device
 * direct unverified. */
static inline int64_t uk_dual_yield_exec_sendfile29(
        uk_dual_ledger *l, const uint8_t *src_data,
        uint64_t src_len, int host_fd,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        int64_t off_in_va, int64_t cur_in, int64_t len,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    uint64_t want, avail;
    int64_t off_in;
    int mfd_in;
    uk_dual_fd_state4 st_in, st_out;
    int64_t n;
    if (!out || (src_len && !src_data))
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (len <= 0 || host_fd < 0 ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
#if defined(__linux__)
    { int fl29 = fcntl(host_fd, F_GETFL);
      if (fl29 < 0 || !(fl29 & O_NONBLOCK)) {
          /* blocking host fd: true sendfile could block
           * the host thread; nothing executed */
          *out = yr;
          return UK_DUAL_E_UNSUPPORTED;
      } }
#endif
    if (off_in_va >= 0 && (!guest_mem ||
            (uint64_t)off_in_va > guest_mem_len ||
            guest_mem_len - (uint64_t)off_in_va < 8)) {
        yr.yielded = 1;
        yr.guest_result = -14; /* -EFAULT, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (off_in_va >= 0) memcpy(&off_in, guest_mem + off_in_va, 8);
    else off_in = cur_in;
    if (off_in < 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    avail = (uint64_t)off_in < src_len
                ? src_len - (uint64_t)off_in : 0;
    want = avail;
    if ((uint64_t)len < want) want = (uint64_t)len;
    if (!want) { /* EOF: yielded 0, nothing landed */
        yr.plan = uk_dual_yield_plan5(71,
            uk_dual_ctx_autofill(71, fd_face, NULL, 0, 0),
            host_caps, proof, &yr.exec.decision);
        if (yr.plan != UK_DUAL_YIELD_REAL5) {
            *out = yr;
            return UK_DUAL_E_UNSUPPORTED;
        }
        if (l) {
            int64_t seq =
                uk_dual_ledger_write(l, &yr.exec.decision);
            if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
        }
        yr.yielded = 1;
        yr.exec.executed = 1;
        yr.exec.result = 0;
        yr.guest_result = 0;
        *out = yr;
        return 0;
    }
#if defined(__linux__) && defined(SYS_memfd_create)
    mfd_in = (int)syscall(SYS_memfd_create, "uk-dual29-in", 1);
    if (mfd_in < 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    { uint64_t done_w = 0;
      while (done_w < want) {
          ssize_t w = write(mfd_in,
              src_data + off_in + done_w,
              (size_t)(want - done_w));
          if (w <= 0) break;
          done_w += (uint64_t)w;
      }
      if (done_w < want || lseek(mfd_in, 0, SEEK_SET) < 0) {
          close(mfd_in);
          *out = yr;
          return UK_DUAL_E_UNSUPPORTED;
      } }
    st_in.host_fd = mfd_in;
    st_in.guest_open = 1;
    st_in.guest_off = 0;
    st_out.host_fd = host_fd;
    st_out.guest_open = 1;
    st_out.guest_off = 0;
    n = uk_dual_yield_exec_copy6(l, 71, &st_in, &st_out,
            guest_mem, guest_mem_len, -1, -1,
            (int64_t)want, 0, fd_face, host_caps, proof,
            &yr);
    if (yr.yielded && n > 0 && off_in_va >= 0) {
        int64_t nv = off_in + n;
        memcpy(guest_mem + off_in_va, &nv, 8);
    }
    close(mfd_in);
    *out = yr;
    return n;
#else
    (void)mfd_in; (void)st_in; (void)st_out; (void)n;
    *out = yr;
    return UK_DUAL_E_UNSUPPORTED;
#endif
}

/* ---- phase30: sendfile memfs -> AF_INET hostfd socket,
 * BLOCKING guest face with block_req linkage ----
 * phase29 yielded only the guest O_NONBLOCK face: a
 * blocking guest fd declined wholesale to ukernel
 * dispatch, even when the send buffer had room. The
 * host fd is always SOCK_NONBLOCK (executor29 proves
 * it with F_GETFL), so one true sendfile attempt
 * never blocks the host thread. For a blocking guest
 * fd, partial progress is a correct result, EOF 0
 * and -EPIPE are terminal results, and -EAGAIN means
 * exactly zero bytes landed -- converting only that
 * face to a decline lets the hook fall back to
 * ukernel dispatch, whose copy_range socket face
 * enqueues the cooperative block_req waiter
 * (options=11) for a blocking guest fd instead of
 * surfacing -EAGAIN to the guest. The attempt runs
 * with a NULL ledger so the converted decline books
 * no distribution entry; every yielded executed
 * result books exactly one entry from the same
 * decision. Bad offset VA keeps the yielded
 * -EFAULT face with nothing executed and no entry.
 * Android real-device direct execution unverified. */
static inline int64_t uk_dual_yield_exec_sendfile30(
        uk_dual_ledger *l, const uint8_t *src_data,
        uint64_t src_len, int host_fd,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        int64_t off_in_va, int64_t cur_in, int64_t len,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    int64_t n;
    if (!out) return UK_DUAL_E_INVAL;
    n = uk_dual_yield_exec_sendfile29(NULL, src_data,
            src_len, host_fd, guest_mem, guest_mem_len,
            off_in_va, cur_in, len, fd_face, host_caps,
            proof, &yr);
    if (yr.yielded && yr.guest_result == -11) {
        /* -EAGAIN: zero landed; decline so ukernel
         * dispatch enqueues block_req for the
         * blocking guest fd. Nothing booked. */
        memset(&yr, 0, sizeof(yr));
        yr.plan = UK_DUAL_YIELD_NONE5;
        yr.guest_result = UK_DUAL_E_UNSUPPORTED;
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (yr.yielded && yr.exec.executed && l) {
        int64_t seq =
            uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    *out = yr;
    return n;
}

/* ---- phase31: sendfile memfs -> AF_UNIX stream
 * socket, blocking guest face same-method linkage
 * plus terminal EOF faces ----
 * phase28 capped the yield at peer queue space and
 * the hook declined wholesale when the queue was
 * full or the peer was closed / shutdown, so even
 * a source already at EOF fell back to ukernel
 * dispatch (which returns 0, but the face was
 * never yielded or booked). Host probe 2027-01-02:
 * true sendfile from an EOF source returns 0 even
 * into a full socketpair, a closed peer, after
 * shutdown(WR), unconnected and listening; with
 * data remaining those faces are -EAGAIN / -EPIPE
 * / -ENOTCONN. This executor yields the EOF face
 * as 0 (booked exactly once through executor28's
 * EOF path, offset word untouched) even at zero
 * dst space, declines data-at-zero-space with
 * nothing executed or booked so the hook keeps
 * the ukernel block_req / EAGAIN face for a
 * blocking / nonblocking guest fd respectively,
 * and delegates every data-with-space face to
 * executor28 unchanged. len0, negative in offset
 * and no-proof decline; bad offset VA yields
 * -EFAULT with nothing executed or booked.
 * Android real-device direct execution unverified. */
static inline int64_t uk_dual_yield_exec_sendfile31(
        uk_dual_ledger *l, const uint8_t *src_data,
        uint64_t src_len, uint8_t *dst_data,
        uint64_t dst_space, uint8_t *guest_mem,
        uint64_t guest_mem_len, int64_t off_in_va,
        int64_t cur_in, int64_t len, int fd_face,
        uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    int64_t off_in;
    uint8_t dummy31 = 0;
    if (!out || (src_len && !src_data) ||
        (dst_space && !dst_data))
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (len <= 0 || !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (off_in_va >= 0 && (!guest_mem ||
            (uint64_t)off_in_va > guest_mem_len ||
            guest_mem_len - (uint64_t)off_in_va < 8)) {
        yr.yielded = 1;
        yr.guest_result = -14; /* -EFAULT, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (off_in_va >= 0) memcpy(&off_in, guest_mem + off_in_va, 8);
    else off_in = cur_in;
    if (off_in < 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if ((uint64_t)off_in >= src_len) {
        /* EOF terminal face: yielded 0 even at zero
         * dst space (full queue / closed peer /
         * shutdown), booked through executor28's
         * single-source EOF path. */
        return uk_dual_yield_exec_sendfile28(l, src_data,
                src_len, &dummy31, 1, guest_mem,
                guest_mem_len, off_in_va, cur_in, len,
                fd_face, host_caps, proof, out);
    }
    if (!dst_space) {
        /* data remaining, no peer queue space:
         * decline so ukernel dispatch enqueues
         * block_req (blocking guest) or returns
         * -EAGAIN (nonblocking guest). Nothing
         * executed or booked. */
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    return uk_dual_yield_exec_sendfile28(l, src_data,
            src_len, dst_data, dst_space, guest_mem,
            guest_mem_len, off_in_va, cur_in, len,
            fd_face, host_caps, proof, out);
}

/* ---- phase32: sendfile memfs -> stream socket in
 * a terminal dst state, terminal EOF face ----
 * The phase28/29 hooks declined wholesale on
 * listening / unconnected / conn_pending dst, so
 * even a source already at EOF fell back to ukernel
 * dispatch (returns 0, never yielded or booked).
 * Host probe 2027-01-02: true sendfile from an EOF
 * source returns 0 into unconnected and listening
 * AF_UNIX and TCP sockets, offset word untouched;
 * with data remaining AF_UNIX is -ENOTCONN and TCP
 * is -EPIPE. dst_state: 0 connected (delegates to
 * executor31 unchanged), 1 unconnected, 2
 * listening, 3 connect-pending. Terminal states
 * yield only the EOF face as 0, booked exactly
 * once through executor31's single-source EOF
 * path; the data face declines with nothing
 * executed or booked so ukernel dispatch keeps its
 * ENOTCONN/EPIPE face. Unknown dst state, len0,
 * negative in offset and no-proof decline; bad
 * offset VA yields -EFAULT with nothing executed
 * or booked. Android real-device direct execution
 * unverified. */
static inline int64_t uk_dual_yield_exec_sendfile32(
        uk_dual_ledger *l, const uint8_t *src_data,
        uint64_t src_len, uint8_t *dst_data,
        uint64_t dst_space, uint8_t *guest_mem,
        uint64_t guest_mem_len, int64_t off_in_va,
        int64_t cur_in, int64_t len, int dst_state,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    int64_t off_in;
    if (!out || (src_len && !src_data) ||
        (dst_space && !dst_data))
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (dst_state < 0 || dst_state > 3 ||
        len <= 0 || !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (off_in_va >= 0 && (!guest_mem ||
            (uint64_t)off_in_va > guest_mem_len ||
            guest_mem_len - (uint64_t)off_in_va < 8)) {
        yr.yielded = 1;
        yr.guest_result = -14; /* -EFAULT, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (off_in_va >= 0) memcpy(&off_in, guest_mem + off_in_va, 8);
    else off_in = cur_in;
    if (off_in < 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (dst_state != 0 &&
        (uint64_t)off_in < src_len) {
        /* terminal dst with data remaining: decline
         * so ukernel dispatch keeps ENOTCONN/EPIPE.
         * Nothing executed or booked. */
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* connected: executor31 unchanged; terminal EOF:
     * executor31 zero-space EOF face yields 0 booked
     * once, offset word untouched. */
    return uk_dual_yield_exec_sendfile31(l, src_data,
            src_len, dst_state ? NULL : dst_data,
            dst_state ? 0 : dst_space, guest_mem,
            guest_mem_len, off_in_va, cur_in, len,
            fd_face, host_caps, proof, out);
}

/* ---- phase33: sendfile memfs -> stream socket,
 * len0 face ----
 * The phase28/29 hooks required a nonzero count
 * wholesale, so sendfile with count 0 fell back to
 * ukernel dispatch in every dst state (returns 0,
 * never yielded or booked). Host probe 2027-01-02:
 * true sendfile with count 0 returns 0 into
 * unconnected, listening, connected, shutdown(WR)
 * and peer-closed AF_UNIX/TCP sockets whether data
 * remains or the source is at EOF, offset word
 * untouched; negative *offset is -EINVAL and a bad
 * offset pointer is -EFAULT. dst_state as in
 * executor32 (0 connected, 1 unconnected, 2
 * listening, 3 connect-pending). The len0 face
 * yields 0 for every known dst state, booked
 * exactly once through executor31's single-source
 * EOF booking path with nothing copied and the
 * offset word untouched; negative in offset,
 * negative len, no-proof and unknown dst state
 * decline with nothing executed or booked so
 * ukernel dispatch keeps its face; bad offset VA
 * yields -EFAULT with nothing executed or booked.
 * len>0 delegates to executor32 unchanged.
 * Android real-device direct execution unverified. */
static inline int64_t uk_dual_yield_exec_sendfile33(
        uk_dual_ledger *l, const uint8_t *src_data,
        uint64_t src_len, uint8_t *dst_data,
        uint64_t dst_space, uint8_t *guest_mem,
        uint64_t guest_mem_len, int64_t off_in_va,
        int64_t cur_in, int64_t len, int dst_state,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    int64_t off_in;
    uint8_t dummy33 = 0;
    /* len0 copies nothing: dst staging may be NULL
     * even when peer queue space is nonzero. */
    if (!out || (src_len && !src_data) ||
        (len > 0 && dst_space && !dst_data))
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (dst_state < 0 || dst_state > 3 || len < 0 ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (len > 0)
        return uk_dual_yield_exec_sendfile32(l, src_data,
                src_len, dst_data, dst_space, guest_mem,
                guest_mem_len, off_in_va, cur_in, len,
                dst_state, fd_face, host_caps, proof, out);
    /* len0 face: host returns 0 in every dst state,
     * data remaining or EOF, offset word untouched. */
    if (off_in_va >= 0 && (!guest_mem ||
            (uint64_t)off_in_va > guest_mem_len ||
            guest_mem_len - (uint64_t)off_in_va < 8)) {
        yr.yielded = 1;
        yr.guest_result = -14; /* -EFAULT, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (off_in_va >= 0) memcpy(&off_in, guest_mem + off_in_va, 8);
    else off_in = cur_in;
    if (off_in < 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* Book exactly once through executor31's EOF
     * path (zero-length source): yielded 0, nothing
     * copied, offset word untouched. */
    return uk_dual_yield_exec_sendfile31(l, &dummy33, 0,
            NULL, 0, guest_mem, guest_mem_len,
            off_in_va, cur_in, 1, fd_face, host_caps,
            proof, out);
}

/* ---- phase34: sendfile memfs -> file/sink/pipe
 * out, len0 face ----
 * The phase26/27 hooks required a nonzero count
 * wholesale and no pipe-out hook existed, so
 * sendfile with count 0 into a guest memfs file,
 * /dev/null, /dev/zero, /dev/full or a guest pipe
 * fell back to ukernel dispatch in every case
 * (returns 0, never yielded or booked). Host probe
 * 2027-01-02: true sendfile with count 0 returns 0
 * into a regular file, /dev/null, /dev/zero,
 * /dev/full and a pipe whether data remains or the
 * source is at EOF, offset word untouched; negative
 * *offset is -EINVAL, an O_APPEND dst is -EINVAL
 * even at count 0 and a read-only dst is -EBADF
 * (hook guards keep those dispatch faces, as does
 * len>0 /dev/full EINVAL). dst_kind: 0 memfs file,
 * 1 devnull, 2 devzero, 3 devfull, 4 pipe. The
 * len0 face yields 0 for every known dst kind,
 * booked exactly once through executor31's
 * single-source EOF booking path with nothing
 * copied and the offset word untouched; len != 0,
 * negative in offset, no-proof and unknown dst
 * kind decline with nothing executed or booked so
 * executors26/27 and ukernel dispatch keep the
 * data face; bad offset VA yields -EFAULT with
 * nothing executed or booked. Android real-device
 * direct execution unverified. */
static inline int64_t uk_dual_yield_exec_sendfile34(
        uk_dual_ledger *l, const uint8_t *src_data,
        uint64_t src_len, uint8_t *guest_mem,
        uint64_t guest_mem_len, int64_t off_in_va,
        int64_t cur_in, int64_t len, int dst_kind,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    int64_t off_in;
    uint8_t dummy34 = 0;
    if (!out || (src_len && !src_data))
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (dst_kind < 0 || dst_kind > 4 || len != 0 ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (off_in_va >= 0 && (!guest_mem ||
            (uint64_t)off_in_va > guest_mem_len ||
            guest_mem_len - (uint64_t)off_in_va < 8)) {
        yr.yielded = 1;
        yr.guest_result = -14; /* -EFAULT, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (off_in_va >= 0) memcpy(&off_in, guest_mem + off_in_va, 8);
    else off_in = cur_in;
    if (off_in < 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* Book exactly once through executor31's EOF
     * path (zero-length source): yielded 0, nothing
     * copied, offset word untouched. */
    return uk_dual_yield_exec_sendfile31(l, &dummy34, 0,
            NULL, 0, guest_mem, guest_mem_len,
            off_in_va, cur_in, 1, fd_face, host_caps,
            proof, out);
}

/* ---- phase35: sendfile memfs -> hostfile out,
 * len0 face ----
 * No hook covered a hostfile dst from a memfs src,
 * so sendfile with count 0 fell back to ukernel
 * dispatch (returns 0, never yielded or booked);
 * hostfile->hostfile len0 already books through
 * copy6 when the dst proves writable. Host probe
 * 2027-01-02: true sendfile with count 0 into a
 * writable non-append regular file returns 0
 * whether data remains or the source is at/beyond
 * EOF, offset word untouched; a read-only dst is
 * -EBADF and an O_APPEND dst is -EINVAL even at
 * count 0, negative *offset is -EINVAL and a bad
 * offset pointer is -EFAULT. Guest dispatch
 * returns 0 at len0 for a hostfile dst (EROFS
 * model), so this executor yields/books only
 * where the real kernel also returns 0: the dst
 * host fd must prove writable and non-append
 * (F_GETFL, enforced here, not only in the hook).
 * Read-only/append/bad dst, len != 0, negative in
 * offset and no-proof decline with nothing
 * executed or booked so ukernel dispatch keeps its
 * face (including the len>0 EROFS data face); bad
 * offset VA yields -EFAULT with nothing booked.
 * The len0 face books exactly once through
 * executor31's single-source EOF booking path
 * with nothing copied and the offset word
 * untouched. Android real-device direct execution
 * unverified. */
static inline int64_t uk_dual_yield_exec_sendfile35(
        uk_dual_ledger *l, const uint8_t *src_data,
        uint64_t src_len, uint8_t *guest_mem,
        uint64_t guest_mem_len, int64_t off_in_va,
        int64_t cur_in, int64_t len, int dst_host_fd,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    int64_t off_in;
    uint8_t dummy35 = 0;
    if (!out || (src_len && !src_data))
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (len != 0 ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5) ||
        !uk_dual_hostfd_writable7(dst_host_fd) ||
        uk_dual_hostfd_append7(dst_host_fd)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (off_in_va >= 0 && (!guest_mem ||
            (uint64_t)off_in_va > guest_mem_len ||
            guest_mem_len - (uint64_t)off_in_va < 8)) {
        yr.yielded = 1;
        yr.guest_result = -14; /* -EFAULT, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (off_in_va >= 0) memcpy(&off_in, guest_mem + off_in_va, 8);
    else off_in = cur_in;
    if (off_in < 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* Book exactly once through executor31's EOF
     * path (zero-length source): yielded 0, nothing
     * copied, offset word untouched. */
    return uk_dual_yield_exec_sendfile31(l, &dummy35, 0,
            NULL, 0, guest_mem, guest_mem_len,
            off_in_va, cur_in, 1, fd_face, host_caps,
            proof, out);
}

/* ---- phase36: sendfile hostfile in -> guest
 * memfs/sink/pipe/socket out, len0 face ----
 * Earlier len0 hooks covered a memfs src
 * (phases33-35) and copy6 covers
 * hostfile->hostfile, so sendfile with count 0
 * from a guest hostfile into a guest memfs file,
 * /dev/null, /dev/zero, /dev/full, a guest pipe
 * or a guest socket fell back to ukernel dispatch
 * (returns 0, never yielded or booked). Host
 * probe 2027-01-02: true sendfile with count 0
 * from a readable regular file returns 0 into a
 * writable regular file, /dev/null, /dev/zero,
 * /dev/full, a pipe write end and stream/datagram
 * sockets (connected, unconnected, listening,
 * shutdown(WR)) whether data remains or the
 * source is at/beyond EOF, offset word untouched;
 * a write-only src, read-only dst or pipe read
 * end is -EBADF, an O_APPEND dst is -EINVAL even
 * at count 0, negative *offset is -EINVAL, and a
 * pipe with no readers is -EPIPE with SIGPIPE
 * even at count 0 (guest dispatch returns 0
 * there, so the hook declines that face). Guest
 * dispatch returns 0 at len0 for these dst kinds,
 * so this executor yields/books only where the
 * real kernel also returns 0: the src host fd
 * must prove readable (F_GETFL, enforced here,
 * not only in the hook) and dst_kind must be
 * known (0 memfs file, 1 devnull, 2 devzero,
 * 3 devfull, 4 pipe, 5 socket). Write-only/bad
 * src, len != 0, negative in offset, unknown dst
 * kind and no-proof decline with nothing executed
 * or booked so ukernel dispatch keeps its face
 * (including the len>0 data face); bad offset VA
 * yields -EFAULT with nothing booked. The len0
 * face books exactly once through executor31's
 * single-source EOF booking path with nothing
 * copied and the offset word untouched. Android
 * real-device direct execution unverified. */
static inline int64_t uk_dual_yield_exec_sendfile36(
        uk_dual_ledger *l, int src_host_fd,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        int64_t off_in_va, int64_t cur_in, int64_t len,
        int dst_kind, int fd_face, uint32_t host_caps,
        uint32_t proof, uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    int64_t off_in;
    uint8_t dummy36 = 0;
    if (!out)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (dst_kind < 0 || dst_kind > 5 || len != 0 ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5) ||
        !uk_dual_hostfd_readable10(src_host_fd)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (off_in_va >= 0 && (!guest_mem ||
            (uint64_t)off_in_va > guest_mem_len ||
            guest_mem_len - (uint64_t)off_in_va < 8)) {
        yr.yielded = 1;
        yr.guest_result = -14; /* -EFAULT, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (off_in_va >= 0) memcpy(&off_in, guest_mem + off_in_va, 8);
    else off_in = cur_in;
    if (off_in < 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* Book exactly once through executor31's EOF
     * path (zero-length source): yielded 0, nothing
     * copied, offset word untouched. */
    return uk_dual_yield_exec_sendfile31(l, &dummy36, 0,
            NULL, 0, guest_mem, guest_mem_len,
            off_in_va, cur_in, 1, fd_face, host_caps,
            proof, out);
}

/* ---- phase37: copy_file_range memfs -> hostfile
 * out, len0 face ----
 * phase35 wired the sendfile form of this face and
 * phase25 wired copy_file_range memfs->memfs for
 * len>0, but copy_file_range with count 0 from a
 * guest memfs regular file into a guest hostfile
 * fell back to ukernel dispatch (returns 0, never
 * yielded or booked); the both-hostfile form
 * already books through copy6. Host probe
 * 2027-01-02: true copy_file_range with count 0
 * from a readable regular file into a writable
 * non-append regular file returns 0 whether data
 * remains or the source is at/beyond EOF, both
 * offset words untouched; a read-only or O_APPEND
 * dst and a write-only src are -EBADF, /dev/null
 * and pipe dst and flags != 0 are -EINVAL,
 * negative in/out *offset is -EINVAL. Guest
 * dispatch returns 0 at len0 for a hostfile dst
 * (EROFS model), so this executor yields/books
 * only where the real kernel also returns 0: the
 * dst host fd must prove writable and non-append
 * (F_GETFL, enforced here, not only in the hook),
 * len == 0 and flags == 0. Read-only/append/bad
 * dst, len != 0, flags != 0, negative in/out
 * offset and no-proof decline with nothing
 * executed or booked so ukernel dispatch keeps its
 * face (including the len>0 EROFS data face); bad
 * in/out offset VA yields -EFAULT with nothing
 * booked. The len0 face books exactly one nr285
 * decision (same single-source booking shape as
 * cfr25's EOF path) with nothing copied and both
 * offset words untouched. Android real-device
 * direct execution unverified. */
static inline int64_t uk_dual_yield_exec_cfr37(
        uk_dual_ledger *l, const uint8_t *src_data,
        uint64_t src_len, uint8_t *guest_mem,
        uint64_t guest_mem_len, int64_t off_in_va,
        int64_t cur_in, int64_t off_out_va,
        int64_t cur_out, int64_t len, int64_t flags,
        int dst_host_fd, int fd_face,
        uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    int64_t off_in, off_out;
    if (!out || (src_len && !src_data))
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (len != 0 || flags != 0 ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5) ||
        !uk_dual_hostfd_writable7(dst_host_fd) ||
        uk_dual_hostfd_append7(dst_host_fd)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if ((off_in_va >= 0 && (!guest_mem ||
            (uint64_t)off_in_va > guest_mem_len ||
            guest_mem_len - (uint64_t)off_in_va < 8)) ||
        (off_out_va >= 0 && (!guest_mem ||
            (uint64_t)off_out_va > guest_mem_len ||
            guest_mem_len - (uint64_t)off_out_va < 8))) {
        yr.yielded = 1;
        yr.guest_result = -14; /* -EFAULT, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (off_in_va >= 0) memcpy(&off_in, guest_mem + off_in_va, 8);
    else off_in = cur_in;
    if (off_out_va >= 0)
        memcpy(&off_out, guest_mem + off_out_va, 8);
    else off_out = cur_out;
    if (off_in < 0 || off_out < 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* Book exactly one nr285 decision: yielded 0,
     * nothing copied, offset words untouched. */
    yr.plan = uk_dual_yield_plan5(285,
        uk_dual_ctx_autofill(285, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (l) {
        int64_t seq =
            uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.yielded = 1;
    yr.exec.executed = 1;
    yr.exec.result = 0;
    yr.guest_result = 0;
    *out = yr;
    return 0;
}

/* ---- phase38: copy_file_range len0 remaining
 * faces: memfs -> memfs and hostfile -> memfs ----
 * phase25 wired copy_file_range memfs->memfs for
 * len>0, phase37 wired memfs -> hostfile at len0,
 * and copy6 books both-hostfile, but count 0 into
 * a guest memfs dst (from a guest memfs or a guest
 * hostfile src) fell back to ukernel dispatch
 * (returns 0, never yielded or booked). Host probe
 * 2027-01-02: true copy_file_range with count 0
 * from a readable regular file into a writable
 * non-append regular file returns 0 whether data
 * remains or the source is at/beyond EOF, both
 * offset words untouched, same-file len0 also 0;
 * a read-only or O_APPEND dst and a write-only
 * src are -EBADF, /dev/null and pipe dst, pipe
 * src and flags != 0 are -EINVAL, negative in/out
 * *offset is -EINVAL. Guest dispatch at len0
 * returns 0 for a memfs dst except O_APPEND dst
 * -EBADF (accmode mismatch is only checked inside
 * the copy loop), so this executor yields/books
 * only where the real kernel also returns 0:
 * len == 0, flags == 0, src readable, dst
 * writable non-append. A hostfile src
 * (src_host_fd >= 0) proves readable here via
 * F_GETFL (append host src is write-only, so it
 * declines on the same check); a memfs src
 * (src_host_fd == -2) and the memfs dst are
 * attested by the hook's guest accmode / append
 * bit / FIFO / O_PATH checks through src_ok /
 * dst_ok, and a missing attestation declines.
 * Any other src_host_fd declines. len != 0,
 * flags != 0, negative in/out offset and no-proof
 * decline with nothing executed or booked so
 * ukernel dispatch keeps its face; bad in/out
 * offset VA yields -EFAULT with nothing booked.
 * The len0 face books exactly one nr285 decision
 * (same single-source booking shape as cfr37)
 * with nothing copied and both offset words
 * untouched. Android real-device direct
 * execution unverified. */
static inline int64_t uk_dual_yield_exec_cfr38(
        uk_dual_ledger *l, uint8_t *guest_mem,
        uint64_t guest_mem_len, int64_t off_in_va,
        int64_t cur_in, int64_t off_out_va,
        int64_t cur_out, int64_t len, int64_t flags,
        int src_host_fd, int src_ok, int dst_ok,
        int fd_face, uint32_t host_caps,
        uint32_t proof, uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    int64_t off_in, off_out;
    int src_proven;
    if (!out)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (src_host_fd >= 0)
        src_proven =
            uk_dual_hostfd_readable10(src_host_fd);
    else if (src_host_fd == -2)
        src_proven = !!src_ok;
    else
        src_proven = 0;
    if (len != 0 || flags != 0 ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5) ||
        !src_proven || !dst_ok) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if ((off_in_va >= 0 && (!guest_mem ||
            (uint64_t)off_in_va > guest_mem_len ||
            guest_mem_len - (uint64_t)off_in_va < 8)) ||
        (off_out_va >= 0 && (!guest_mem ||
            (uint64_t)off_out_va > guest_mem_len ||
            guest_mem_len - (uint64_t)off_out_va < 8))) {
        yr.yielded = 1;
        yr.guest_result = -14; /* -EFAULT, nothing executed */
        *out = yr;
        return yr.guest_result;
    }
    if (off_in_va >= 0) memcpy(&off_in, guest_mem + off_in_va, 8);
    else off_in = cur_in;
    if (off_out_va >= 0)
        memcpy(&off_out, guest_mem + off_out_va, 8);
    else off_out = cur_out;
    if (off_in < 0 || off_out < 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* Book exactly one nr285 decision: yielded 0,
     * nothing copied, offset words untouched. */
    yr.plan = uk_dual_yield_plan5(285,
        uk_dual_ctx_autofill(285, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (l) {
        int64_t seq =
            uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.yielded = 1;
    yr.exec.executed = 1;
    yr.exec.result = 0;
    yr.guest_result = 0;
    *out = yr;
    return 0;
}

/* ---- phase39: splice(76)/tee(77) len0 faces ----
 * Prior splice (phase16/19/23/24) and tee
 * (phase18) hook blocks all require len > 0, so
 * count 0 fell back to ukernel dispatch (returns
 * 0, never yielded or booked). Host probe
 * 2027-01-02: true splice/tee with len 0 return
 * 0 for file<->pipe and pipe<->pipe, empty, full
 * and no-reader pipes, packet pipes, O_PATH,
 * write-only src, read-only/O_APPEND dst,
 * pipe-side offset pointers, negative/bad offset
 * pointers, same pipe and even bad fds; splice
 * len0 bad flags also returns 0 while tee len0
 * bad flags is -EINVAL. Guest dispatch at len0
 * returns 0 only after its own validation: bad
 * flags -EINVAL, splice bad fd -EBADF, splice
 * with neither side a pipe -EINVAL, splice
 * pipe-side offset pointer -ESPIPE, tee non-pipe
 * side -EINVAL. This executor therefore
 * yields/books only where the guest also returns
 * 0: nr 76/77, len == 0, flags within SPLICE_F_*
 * 0xf, and a hook-attested shape (splice: both
 * fds used, at least one pipe, no pipe-side
 * offset pointer; tee: both fds used pipes).
 * len != 0, bad flags, unattested shape, other
 * nr and no-proof decline with nothing executed
 * or booked so ukernel dispatch keeps its face.
 * The len0 face books exactly one nr76/nr77
 * decision (same single-source booking shape as
 * cfr38) with nothing copied and pipe contents
 * untouched. Android real-device direct
 * execution unverified. */
static inline int64_t uk_dual_yield_exec_splice_tee39(
        uk_dual_ledger *l, int nr, int64_t len,
        int64_t flags, int shape_ok, int fd_face,
        uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    if (!out)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if ((nr != 76 && nr != 77) || len != 0 ||
        (flags & ~0xfl) || !shape_ok ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* Book exactly one nr76/nr77 decision: yielded
     * 0, nothing copied. */
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (l) {
        int64_t seq =
            uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.yielded = 1;
    yr.exec.executed = 1;
    yr.exec.result = 0;
    yr.guest_result = 0;
    *out = yr;
    return 0;
}

/* ---- phase40: vmsplice(75) len0/iovcnt0 faces ----
 * Prior vmsplice phase20 executor declines zero
 * total, so count 0 fell back to ukernel dispatch
 * (returns 0, never yielded or booked). Host probe
 * 2027-01-02: true vmsplice with iovcnt 0 (NULL or
 * bad iovec pointer) and with all-zero-length
 * segments (bad segment base included) returns 0
 * for pipe write end, read end, regular file,
 * packet pipe, no-reader pipe and full pipe, flags
 * within SPLICE_F_* 0xf including GIFT (no pages
 * gifted at zero total); bad flags is -EINVAL,
 * O_PATH and bad fd -EBADF, negative or
 * over-IOV_MAX iovcnt -EINVAL. Guest dispatch at
 * zero total returns 0 only after its own
 * validation: bad flags -EINVAL, bad fd -EBADF,
 * non-pipe -EINVAL, iovcnt > 16 -EINVAL,
 * unreadable iovec table -EFAULT (zero-length
 * segment bases unchecked). This executor therefore
 * yields/books only where the guest also returns 0:
 * nr 75, iovcnt 0..16, total length 0, flags within
 * 0xf, and a hook-attested shape (fd used pipe,
 * iovec table readable when iovcnt > 0, every
 * segment length 0). Positive total, bad flags,
 * iovcnt outside 0..16, unattested shape, other nr
 * and missing STAGING proof decline with nothing
 * executed or booked so ukernel dispatch keeps its
 * face. The len0 face books exactly one nr75
 * decision (same single-source booking shape as
 * splice_tee39) with nothing copied and pipe
 * contents untouched. Android real-device direct
 * execution unverified. */
static inline int64_t uk_dual_yield_exec_vmsplice40(
        uk_dual_ledger *l, int nr, int64_t iovcnt,
        int64_t total, int64_t flags, int shape_ok,
        int fd_face, uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    if (!out)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (nr != 75 || iovcnt < 0 || iovcnt > 16 ||
        total != 0 || (flags & ~0xfl) || !shape_ok ||
        !(proof & UK_DUAL_PROOF_STAGING5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* Book exactly one nr75 decision: yielded 0,
     * nothing copied. */
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (l) {
        int64_t seq =
            uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.yielded = 1;
    yr.exec.executed = 1;
    yr.exec.result = 0;
    yr.guest_result = 0;
    *out = yr;
    return 0;
}

/* ---- phase41: vmsplice(75) len>0 rewiring ----
 * phase20 landed uk_dual_yield_exec_vmsplice20
 * plus its nr75 hook block, but the hook block
 * is absent from the live tree (phase20 gate
 * yield7-vmsplice20-wired red 17/1 measured
 * 2027-01-02), so len>0 vmsplice fell back to
 * ukernel dispatch unbooked while phase40
 * booked len0. This executor is the attested
 * shape wrapper the rewired hook calls: shape_ok
 * attests fd used pipe, not O_PATH/packet,
 * writable accmode, readers present (EPIPE/
 * SIGPIPE stays on dispatch), not the blocking
 * whole-wait face (total <= cap with
 * insufficient space and neither SPLICE_F_
 * NONBLOCK nor fd O_NONBLOCK; guest dispatch
 * enqueues a kind8 waiter there), iovec table
 * and segments in guest bounds, no synthetic
 * VA. Unattested shape declines with nothing
 * executed or booked; everything else defers
 * to vmsplice20 guards (GIFT, bad flags, zero
 * total, <=PIPE_BUF atomic insufficient space,
 * full ring, OOB segments, STAGING proof) and
 * its tmp-host-pipe true-vmsplice staging,
 * capped at guest pipe space. Android
 * real-device direct execution unverified. */
static inline int64_t uk_dual_yield_exec_vmsplice41(
        uk_dual_ledger *l, uk_dual_guest_pipe16 *gd,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        const uk_dual_iov4 *segs, uint32_t nsegs,
        int64_t flags, int shape_ok, int fd_face,
        uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    if (!out)
        return UK_DUAL_E_INVAL;
    if (!shape_ok) {
        memset(out, 0, sizeof(*out));
        out->plan = UK_DUAL_YIELD_NONE5;
        out->guest_result = UK_DUAL_E_UNSUPPORTED;
        return UK_DUAL_E_UNSUPPORTED;
    }
    return uk_dual_yield_exec_vmsplice20(l, gd,
        guest_mem, guest_mem_len, segs, nsegs, flags,
        fd_face, host_caps, proof, out);
}

/* ---- phase42: splice(76)/tee(77) len>0
 * O_PATH faces + hook integrity audit ----
 * Prior splice/tee hook blocks decline O_PATH
 * sides unbooked. Host probe 2027-01-02: true
 * splice/tee len>0 with an O_PATH side return
 * -EBADF in all four directions, source bytes
 * untouched. Packet pipes measured same probe:
 * splice pkt->pipe moves both packets (n=9,
 * reads keep buffer boundaries), splice len3
 * splits a packet, tee pkt len3 copies 3
 * leaving the packet whole; guest pipes have
 * no packet-mode object (fd O_DIRECT flag
 * only, stream ring), so packet faces stay
 * dispatch-side, registered not yielded.
 * Guest dispatch both-pipe splice/tee with an
 * O_PATH side reaches inner read/write -EBADF
 * only after the out-pipe no-reader/full
 * checks, so shape_ok attests: both fds used
 * guest pipes, at least one O_PATH, out pipe
 * readers>0 and space>0, splice no offset
 * pointers. This executor yields/books only
 * nr 76/77, len > 0, flags within SPLICE_F_*
 * 0xf, attested shape, BOTH_FD proof: exactly
 * one decision, guest_result -EBADF, nothing
 * copied. len0 stays phase39, bad flags,
 * unattested shape, other nr and no-proof
 * decline with nothing executed or booked.
 * Audit same round: every executor in this
 * header reachable from the yield7 hook
 * directly or via delegates sendfile28/
 * sendfile32/splice15, hook phase markers
 * 8..42, nr coverage pinned by gate. Android
 * real-device direct execution unverified. */
static inline int64_t uk_dual_yield_exec_splice_tee42(
        uk_dual_ledger *l, int nr, int64_t len,
        int64_t flags, int shape_ok, int fd_face,
        uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    if (!out)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if ((nr != 76 && nr != 77) || len <= 0 ||
        (flags & ~0xfl) || !shape_ok ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* Book exactly one nr76/nr77 decision:
     * yielded -EBADF, nothing copied. */
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (l) {
        int64_t seq =
            uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.yielded = 1;
    yr.exec.executed = 1;
    yr.exec.result = -9; /* -EBADF */
    yr.guest_result = -9; /* -EBADF */
    *out = yr;
    return -9;
}

/* ---- phase43: splice(76) len>0 single-pipe
 * file-side O_PATH faces + cfr len0 sink
 * differential registration ----
 * phase42 yielded both-pipe O_PATH sides; the
 * single-pipe file-side face fell back to
 * ukernel dispatch unbooked. Host probe
 * 2027-01-02: true splice len>0 with an O_PATH
 * regular-file/dir side and a pipe other side
 * returns -EBADF both directions, source bytes
 * untouched, and -EBADF precedes bad/valid
 * offset pointers, empty source (NONBLOCK),
 * no-reader and full out pipe. Guest dispatch
 * order differs: offset-pointer EFAULT, out
 * pipe no-reader EPIPE/full block and empty
 * source block precede the inner O_PATH
 * read/write -EBADF, and pipe->O_PATH
 * consumes the source before the write fails.
 * Shape_ok therefore attests the conservative
 * shape only: exactly one guest pipe, other
 * side used FILE/HOSTFILE/DIR with UK_O_PATH,
 * no offset pointers, out pipe readers>0 and
 * space>0 when O_PATH is the source, source
 * pipe len>0 when O_PATH is the sink. This
 * executor yields/books only nr 76, len > 0,
 * flags within SPLICE_F_* 0xf, attested shape,
 * BOTH_FD proof: exactly one decision,
 * guest_result -EBADF, nothing copied or
 * consumed. len0 stays phase39, bad flags,
 * unattested shape, tee/other nr and no-proof
 * decline with nothing executed or booked.
 * copy_file_range len0 sink faces measured
 * same probe: file->pipe/devnull/socket,
 * pipe->devnull and devzero->devnull are host
 * -EINVAL, O_PATH either side host -EBADF,
 * while guest dispatch returns 0; divergent
 * face registered here, NOT yielded (the bus
 * yields only semantically identical faces).
 * Android real-device direct execution
 * unverified. */
static inline int64_t uk_dual_yield_exec_splice43(
        uk_dual_ledger *l, int nr, int64_t len,
        int64_t flags, int shape_ok, int fd_face,
        uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    if (!out)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (nr != 76 || len <= 0 ||
        (flags & ~0xfl) || !shape_ok ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* Book exactly one nr76 decision: yielded
     * -EBADF, nothing copied or consumed. */
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (l) {
        int64_t seq =
            uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.yielded = 1;
    yr.exec.executed = 1;
    yr.exec.result = -9; /* -EBADF */
    yr.guest_result = -9; /* -EBADF */
    *out = yr;
    return -9;
}

/* ---- phase44: copy_file_range(285) len0
 * sink/non-regular faces, guest dispatch fixed
 * first, then yielded/booked ----
 * phase43 registered the divergence: host
 * copy_file_range len0 into pipe/devnull/socket
 * (and pipe/devzero src, O_PATH either side)
 * is -EINVAL/-EBADF while guest dispatch
 * returned 0, so the face was NOT yielded.
 * Host probe 2027-01-02 widened the face:
 * file->pipe/devnull/socket/fifo/full/ptmx
 * -EINVAL, pipe/devzero/devnull/socket/fifo/
 * ptmx src -EINVAL, dir either side -EISDIR,
 * O_PATH either side -EBADF beating dir/pipe,
 * pipe->append/read-only dst -EINVAL (non-
 * regular beats accmode/append), bad offset
 * pointer -EFAULT, negative offset -EINVAL,
 * flags!=0 -EINVAL. Guest dispatch
 * (uk_copy_range, dual44) now returns the same
 * -EBADF/-EISDIR/-EINVAL for is_cfr count0
 * after bad-fd and offset checks, precedence
 * O_PATH > DIR > non-regular/FIFO, so the
 * face is semantically identical and this
 * executor yields/books it: only nr 285,
 * len 0, flags 0, guest_err one of
 * -EBADF/-EISDIR/-EINVAL, attested shape
 * (both fds used, offset pointers null or
 * readable non-negative), BOTH_FD proof:
 * exactly one decision, guest_result =
 * guest_err, nothing copied. Regular-file
 * both sides stay phase37/38 (guest_err 0
 * declines), len>0/flags/other err/other nr/
 * unattested/no-proof decline unbooked.
 * Android real-device direct execution
 * unverified. */
static inline int64_t uk_dual_yield_exec_cfr44(
        uk_dual_ledger *l, int nr, int64_t len,
        int64_t flags, int64_t guest_err,
        int shape_ok, int fd_face,
        uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    if (!out)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (nr != 285 || len != 0 || flags != 0 ||
        (guest_err != -9 && guest_err != -21 &&
         guest_err != -22) ||
        !shape_ok ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* Book exactly one nr285 decision: yielded
     * guest_err, nothing copied. */
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (l) {
        int64_t seq =
            uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.yielded = 1;
    yr.exec.executed = 1;
    yr.exec.result = guest_err;
    yr.guest_result = guest_err;
    *out = yr;
    return guest_err;
}

/* ---- phase45: splice(76)/tee(77) len>0 O_PATH
 * host-precedence face, guest dispatch fixed
 * first, then yielded/booked ----
 * phase42/43 yielded only conservative shapes
 * (out pipe readers>0+space, no offset pointers,
 * source pipe non-empty) because guest dispatch
 * order differed. Host probe 2027-01-02: len>0
 * O_PATH either side is -EBADF preceding bad/
 * negative offset pointers, pipe-side offset
 * pointer (ESPIPE face), empty source, no-reader
 * and full out pipe, no-pipe-side EINVAL and
 * accmode mismatch, source bytes untouched; bad
 * flags -EINVAL still precedes, len0 returns 0
 * (phase39). Guest dispatch (uk_sys_extra.inc
 * dual45) now returns -EBADF right after the
 * flags check when want>0 and either used fd is
 * O_PATH, before bad-fd/no-pipe/ESPIPE and the
 * transfer loop, so the face is semantically
 * identical at any kinds/offset pointers/pipe
 * state and this executor yields/books it: only
 * nr 76/77, len > 0, flags within 0xf, attested
 * shape (both fds used, either O_PATH), BOTH_FD
 * proof: exactly one decision, guest_result
 * -EBADF, nothing copied or consumed. len0,
 * bad flags, unattested, other nr and no-proof
 * decline unbooked. Android real-device direct
 * execution unverified. */
static inline int64_t uk_dual_yield_exec_splice_tee45(
        uk_dual_ledger *l, int nr, int64_t len,
        int64_t flags, int shape_ok, int fd_face,
        uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    if (!out)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if ((nr != 76 && nr != 77) || len <= 0 ||
        (flags & ~0xfl) || !shape_ok ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* Book exactly one nr76/nr77 decision:
     * yielded -EBADF, nothing copied/consumed. */
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (l) {
        int64_t seq =
            uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.yielded = 1;
    yr.exec.executed = 1;
    yr.exec.result = -9; /* -EBADF */
    yr.guest_result = -9; /* -EBADF */
    *out = yr;
    return -9;
}

/* ---- phase46: splice(76)/tee(77) len0 full
 * face, guest dispatch fixed first, then
 * yielded/booked ----
 * phase39 yielded only where guest dispatch also
 * returned 0; phase45 registered the splice len0
 * bad-flags divergence (host 0, guest -EINVAL).
 * Host probe 2027-01-02: splice len0 returns 0
 * unconditionally (bad flags incl ~0, bad/
 * negative fds, file->file, O_PATH, pipe-side/
 * bad/negative offset pointers, socket/devnull
 * sides, accmode mismatch, same pipe); tee len0
 * bad flags is -EINVAL first, otherwise 0
 * unconditionally (bad fds, non-pipe sides,
 * O_PATH, same pipe). Guest dispatch diverged
 * (bad flags -EINVAL both, splice bad fd -EBADF/
 * no-pipe -EINVAL/pipe-side offset -ESPIPE, tee
 * non-pipe -EINVAL). Guest dispatch
 * (uk_sys_extra.inc dual46) now returns the host
 * face at want==0 before the flags check (splice
 * 0 any flags, tee bad flags -EINVAL else 0), so
 * the face is semantically identical and this
 * executor yields/books it: only nr 76/77, len 0,
 * attested shape (both fds used, any kinds/
 * offset pointers/pipe state), BOTH_FD proof,
 * guest_result matching the host face (splice 0
 * any flags; tee 0 flags within 0xf, -EINVAL bad
 * flags): exactly one decision, nothing copied
 * or consumed. Unused-fd faces dispatch to the
 * host result unbooked (no BOTH_FD proof).
 * len>0 stays phase45/16-19, unattested, other
 * nr, no-proof and result mismatch decline
 * unbooked. Android real-device direct
 * execution unverified. */
static inline int64_t uk_dual_yield_exec_splice_tee46(
        uk_dual_ledger *l, int nr, int64_t len,
        int64_t flags, int64_t guest_result,
        int shape_ok, int fd_face,
        uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    if (!out)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if ((nr != 76 && nr != 77) || len != 0 ||
        !shape_ok ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5) ||
        (nr == 76 && guest_result != 0) ||
        (nr == 77 && ((flags & ~0xfl)
            ? guest_result != -22
            : guest_result != 0))) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* Book exactly one nr76/nr77 decision: yielded
     * guest_result, nothing copied/consumed. */
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (l) {
        int64_t seq =
            uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.yielded = 1;
    yr.exec.executed = 1;
    yr.exec.result = guest_result;
    yr.guest_result = guest_result;
    *out = yr;
    return guest_result;
}

/* ---- phase47: vmsplice(75) len0/iovcnt0
 * bad-flags/bad-fd full face, guest dispatch
 * fixed first, then yielded/booked ----
 * phase40 yielded only pipe fd, iovcnt<=16,
 * flags within 0xf, zero total. Host probe
 * 2027-01-02 ordering: bad flags -EINVAL first
 * (before fd); bad/O_PATH fd -EBADF next
 * (before iovcnt range and iovec pointer);
 * iovcnt <0 or >1024 -EINVAL; unreadable
 * iovec table -EFAULT (before pipe-kind check,
 * regular file included); zero total then 0
 * for any fd kind (pipe read end, regular
 * file, devnull, directory, socket), iovcnt 0
 * with NULL/bad pointer, all-zero segments
 * with bad/NULL base, 17..1024 zero segments.
 * Guest dispatch diverged (non-pipe zero total
 * -EINVAL, O_PATH pipe zero total 0, iovcnt>16
 * zero total -EINVAL, iovcnt0 bad pointer
 * -EFAULT, non-pipe bad table -EINVAL before
 * -EFAULT). Guest dispatch (uk_sys_extra.inc
 * dual47) now follows the host order, so the
 * face is semantically identical and this
 * executor yields/books it: only nr 75, iovcnt
 * 0..1024, zero total, attested shape (fd used
 * any kind, table readable when iovcnt > 0,
 * every segment length 0), STAGING proof,
 * guest_result matching the host face (bad
 * flags -EINVAL first, else O_PATH -EBADF,
 * else 0): exactly one decision, nothing
 * copied. Unused-fd/bad-table/over-range faces
 * dispatch to the host result unbooked.
 * Positive total stays phase41/20, unattested,
 * other nr, no-proof and result mismatch
 * decline unbooked. phase40 face is a subset,
 * retained. Android real-device direct
 * execution unverified. */
static inline int64_t uk_dual_yield_exec_vmsplice47(
        uk_dual_ledger *l, int nr, int64_t iovcnt,
        int64_t total, int64_t flags,
        int64_t guest_result, int shape_ok,
        int opath, int fd_face, uint32_t host_caps,
        uint32_t proof, uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    int64_t want;
    if (!out)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    want = (flags & ~0xfl) ? -22 : opath ? -9 : 0;
    if (nr != 75 || iovcnt < 0 || iovcnt > 1024 ||
        total != 0 || !shape_ok ||
        !(proof & UK_DUAL_PROOF_STAGING5) ||
        guest_result != want) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* Book exactly one nr75 decision: yielded
     * guest_result, nothing copied. */
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (l) {
        int64_t seq =
            uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.yielded = 1;
    yr.exec.executed = 1;
    yr.exec.result = guest_result;
    yr.guest_result = guest_result;
    *out = yr;
    return guest_result;
}

/* ---- phase48: vmsplice(75) len>0 segment-count
 * 17..1024 expansion, guest dispatch fixed
 * first, then yielded/booked ----
 * phase41 yielded only iovcnt 1..16 and guest
 * dispatch capped iovcnt at 16 (snap[16],
 * block_req iov[16]), so 17..1024 positive-total
 * faces returned -EINVAL guest-side. Host probe
 * 2027-01-02 caliber: 17x1 and 1024x1 return
 * 16, 32x100 returns 1600 (each nonzero segment
 * takes one of the pipe's 16 buffers, the
 * remainder is a partial return the caller
 * retries), 16 zero segments + one 5-byte
 * segment returns 5 (zero segments take no
 * buffer), bad segment after 3 good returns 3,
 * full pipe nonblock -EAGAIN, no readers
 * -EPIPE, bad flags / huge segment -EINVAL,
 * non-pipe positive -EBADF (guest keeps its
 * existing -EINVAL non-pipe caliber for every
 * count, registered divergence). Guest dispatch
 * (uk_sys_extra.inc dual48) now takes the
 * effective face of the first 16 nonzero
 * segments for iovcnt 17..1024 positive total
 * (atomic/blocking waiter face compacts those
 * <=16 nonzero segments into the existing kind8
 * options5 snapshot; immediate face writes
 * segment by segment stopping after the 16th
 * nonzero), so this executor yields/books the
 * identical effective face: only iovcnt
 * 17..1024, attested shape (fd used pipe, not
 * O_PATH/packet, writable accmode, readers
 * present, not the blocking whole-wait face,
 * table and effective segments in guest
 * bounds, no synthetic VA), STAGING proof,
 * tmp host pipe true vmsplice in chunks whose
 * iov count is capped at 16, drained into the
 * guest ring, capped at guest ring space,
 * <=PIPE_BUF atomic insufficient space declines
 * with nothing landed. Segments past the 16th
 * nonzero are not validated or moved this call,
 * matching the host partial return. iovcnt
 * <=16 stays phase41, >1024 / GIFT / bad flags
 * / zero effective total / OOB effective
 * segment / full ring / unattested / no-proof
 * decline unbooked. Pipe buffer-occupancy state
 * is not modeled guest-side (byte ring only),
 * so a partially buffer-full guest pipe still
 * takes 16 nonzero segments; registered.
 * Android real-device direct unverified. */
static inline int64_t uk_dual_yield_exec_vmsplice48(
        uk_dual_ledger *l, uk_dual_guest_pipe16 *gd,
        uint8_t *guest_mem, uint64_t guest_mem_len,
        const uk_dual_iov4 *segs, uint32_t nsegs,
        int64_t flags, int shape_ok, int fd_face,
        uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    uint64_t eff_total = 0, want, done = 0;
    uint32_t i, eff_end = 0, nz = 0, seg_idx = 0;
    uint64_t seg_off = 0;
    int tmp[2];
    if (!out)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (!shape_ok || !gd || !gd->buf || !gd->head ||
        !gd->len || !gd->cap ||
        gd->logical_cap > gd->cap ||
        *gd->len > gd->logical_cap || !guest_mem ||
        !segs || nsegs < 17 || nsegs > 1024 ||
        (flags & ~0x0f) != 0 || (flags & 8) != 0 ||
        !(proof & UK_DUAL_PROOF_STAGING5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    for (i = 0; i < nsegs && nz < 16; i++) {
        if (!segs[i].len) continue;
        if (segs[i].va > guest_mem_len ||
            segs[i].len > guest_mem_len - segs[i].va) {
            *out = yr; /* OOB effective: EFAULT order */
            return UK_DUAL_E_UNSUPPORTED;
        }
        eff_total += segs[i].len;
        if (eff_total > 0x7ffff000ull) {
            *out = yr;
            return UK_DUAL_E_UNSUPPORTED;
        }
        nz++;
        eff_end = i + 1;
    }
    want = gd->logical_cap - *gd->len;
    if (eff_total < want) want = eff_total;
    if (!want || (eff_total <= 4096 && want < eff_total)) {
        *out = yr; /* full ring / atomic decline */
        return UK_DUAL_E_UNSUPPORTED;
    }
#if defined(__linux__)
    if (pipe(tmp) != 0) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    fcntl(tmp[0], F_SETFD, FD_CLOEXEC);
    fcntl(tmp[1], F_SETFD, FD_CLOEXEC);
    fcntl(tmp[0], F_SETFL, O_NONBLOCK);
    fcntl(tmp[1], F_SETFL, O_NONBLOCK);
    while (done < want) {
        uint64_t chunk = want - done, built = 0;
        uint32_t niov = 0, drained = 0;
        uk_dual_iovec20 iov[16];
        uint8_t bounce[8192];
        int64_t n;
        if (chunk > sizeof(bounce)) chunk = sizeof(bounce);
        { uint32_t si = seg_idx; uint64_t so = seg_off;
          while (built < chunk && si < eff_end &&
                 niov < 16) {
              uint64_t avail = segs[si].len - so;
              uint64_t take = chunk - built;
              if (!avail) { si++; so = 0; continue; }
              if (take > avail) take = avail;
              iov[niov].iov_base =
                  guest_mem + segs[si].va + so;
              iov[niov].iov_len = (size_t)take;
              niov++;
              built += take;
              so += take;
              if (so >= segs[si].len) { si++; so = 0; }
          } }
        if (!built) break;
        yr.plan = uk_dual_yield_plan5(75,
            uk_dual_ctx_autofill(75, fd_face, NULL, 0, 0),
            host_caps, proof, &yr.exec.decision);
        if (yr.plan != UK_DUAL_YIELD_REAL5) break;
        n = uk_dual_dispatch3(l, 75,
                uk_dual_ctx_autofill(75, fd_face, NULL, 0, 0),
                host_caps, 0, tmp[1], (int64_t)iov,
                (int64_t)niov, flags | 2, 0, 0, &yr.exec);
        if (n == UK_DUAL_E_UNSUPPORTED ||
            !yr.exec.executed) break;
        yr.yielded = 1;
        n = yr.exec.result;
        if (n <= 0) break;
        if ((uint64_t)n > built) n = (int64_t)built;
        while (drained < (uint32_t)n) {
            ssize_t r = read(tmp[0], bounce,
                             (size_t)((uint32_t)n - drained));
            if (r <= 0) break;
            uk_dual_ring16_put(gd, bounce, (uint32_t)r);
            drained += (uint32_t)r;
        }
        if (!drained) break;
        { uint64_t adv = drained;
          while (adv && seg_idx < eff_end) {
              uint64_t avail =
                  segs[seg_idx].len - seg_off;
              if (adv < avail) {
                  seg_off += adv;
                  adv = 0;
              } else {
                  adv -= avail;
                  seg_idx++;
                  seg_off = 0;
              }
          } }
        done += drained;
        if (drained < (uint32_t)n) break;
    }
    close(tmp[0]);
    close(tmp[1]);
#else
    (void)tmp; (void)seg_idx; (void)seg_off; (void)done;
#endif
    if (!done && !yr.yielded) {
        yr.plan = UK_DUAL_YIELD_NONE5;
        yr.guest_result = UK_DUAL_E_UNSUPPORTED;
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    yr.yielded = 1;
    if (done) yr.guest_result = (int64_t)done;
    *out = yr;
    return yr.guest_result;
}

/* ---- phase49: vmsplice(75) len>0 non-pipe
 * face, guest dispatch fixed first, then
 * yielded/booked ----
 * phase48 registered the divergence: host
 * vmsplice positive total into a non-pipe is
 * -EBADF, guest dispatch returned -EINVAL at
 * every segment count. Host probe 2027-01-02:
 * regular file (read/write, read-only,
 * append), directory, /dev/null, /dev/zero,
 * socket, eventfd and memfd all -EBADF,
 * segment counts 1 and 17, flags GIFT/
 * NONBLOCK/MORE included, bad segment base
 * does not precede -EBADF; bad flags -EINVAL
 * first, a single segment length > INT64_MAX
 * is -EINVAL and a segment-length sum
 * overflowing INT64_MAX is -EFAULT, both
 * preceding -EBADF. Pipe read-end positive
 * vmsplice blocks host-side (probe timeout),
 * registered not touched. Guest dispatch
 * (uk_sys_extra.inc dual49) now returns the
 * host face for non-pipe positive total after
 * the dual47 zero-total face (length scan:
 * >INT64_MAX -EINVAL, sum overflow -EFAULT,
 * else -EBADF), so the face is semantically
 * identical and this executor yields/books
 * it: only nr 75, iovcnt 1..1024, positive
 * total within INT64_MAX, flags within 0xf,
 * attested shape (fd used non-pipe, not
 * O_PATH, table readable, no segment length
 * > INT64_MAX and no sum overflow), STAGING
 * proof, guest_result -EBADF: exactly one
 * decision, nothing copied. Zero total stays
 * phase47, pipe stays phase41/48, bad flags/
 * huge/overflow/unattested/other nr/no-proof
 * and result mismatch decline unbooked.
 * Android real-device direct execution
 * unverified. */
static inline int64_t uk_dual_yield_exec_vmsplice49(
        uk_dual_ledger *l, int nr, int64_t iovcnt,
        int64_t total, int64_t flags,
        int64_t guest_result, int shape_ok,
        int fd_face, uint32_t host_caps,
        uint32_t proof, uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    if (!out)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (nr != 75 || iovcnt < 1 || iovcnt > 1024 ||
        total <= 0 || (flags & ~0xfl) || !shape_ok ||
        !(proof & UK_DUAL_PROOF_STAGING5) ||
        guest_result != -9) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* Book exactly one nr75 decision: yielded
     * -EBADF, nothing copied. */
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (l) {
        int64_t seq =
            uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.yielded = 1;
    yr.exec.executed = 1;
    yr.exec.result = -9; /* -EBADF */
    yr.guest_result = -9; /* -EBADF */
    *out = yr;
    return -9;
}

/* ---- phase50: copy_file_range(285) len0
 * dual-regular cross-filesystem face, guest
 * dispatch fixed first, then yielded/booked ----
 * Host probe 2027-01-02: len0 between regular
 * files on different st_dev (btrfs -> tmpfs,
 * -> memfd, memfd -> btrfs) is -EXDEV, len>0
 * likewise, offset words untouched; same-dev
 * len0 returns 0. Order: bad/O_PATH fd -EBADF,
 * bad offset pointer -EFAULT, directory
 * -EISDIR, non-regular -EINVAL, accmode/append
 * mismatch -EBADF, then -EXDEV preceding
 * negative-offset -EINVAL (same-dev negative
 * offset is -EINVAL), flags != 0 -EINVAL.
 * Guest dispatch returned 0 for dual-hostfile
 * len0 regardless of device. Guest dispatch
 * (uk_copy_range dual50) now returns -EXDEV
 * for the attested shape before the offset-
 * value checks (both hostfile regular by
 * fstat, guest accmode in readable / out
 * writable non-append, offset pointers readable
 * else -EFAULT, st_dev differ), so the face is
 * semantically identical and this executor
 * yields/books it: only nr 285, len 0, flags 0,
 * attested shape, BOTH_FD proof, guest_result
 * -EXDEV: exactly one decision, nothing copied.
 * Same-dev stays phase37/38/copy6, len>0 stays
 * copy6/EROFS, memfs<->hostfile staging faces
 * unchanged, unattested/other nr/no-proof and
 * result mismatch decline unbooked. Android
 * real-device direct execution unverified. */
static inline int64_t uk_dual_yield_exec_cfr50(
        uk_dual_ledger *l, int nr, int64_t len,
        int64_t flags, int64_t guest_result,
        int shape_ok, int fd_face,
        uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    if (!out)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (nr != 285 || len != 0 || flags != 0 ||
        guest_result != -18 || !shape_ok ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* Book exactly one nr285 decision: yielded
     * -EXDEV, nothing copied. */
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (l) {
        int64_t seq =
            uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.yielded = 1;
    yr.exec.executed = 1;
    yr.exec.result = -18; /* -EXDEV */
    yr.guest_result = -18; /* -EXDEV */
    *out = yr;
    return -18;
}


/* ---- phase51: copy_file_range(285) len>0
 * dual-regular cross-filesystem face, guest
 * dispatch fixed first, then yielded/booked ----
 * Host probe 2027-01-02: len>0 between regular
 * files on different st_dev (btrfs -> memfd,
 * memfd -> btrfs) is -EXDEV, offset words
 * untouched, nothing copied; same-dev len5
 * copies 5. Order: bad offset pointer -EFAULT,
 * accmode/append mismatch -EBADF, then -EXDEV
 * preceding negative-offset checks, flags != 0
 * -EINVAL, offset past EOF still -EXDEV. Guest
 * dispatch len>0 dual-hostfile fell into the
 * copy loop (copy6/EROFS) regardless of
 * device. Guest dispatch (uk_copy_range
 * dual51) now returns -EXDEV for the attested
 * shape before the offset-value checks (both
 * hostfile regular by fstat, guest accmode in
 * readable / out writable non-append, offset
 * pointers readable else -EFAULT, st_dev
 * differ), so the face is semantically
 * identical and this executor yields/books it:
 * only nr 285, len > 0, flags 0, attested
 * shape, BOTH_FD proof, guest_result -EXDEV:
 * exactly one decision, nothing copied. Len0
 * stays phase50, same-dev stays copy6,
 * memfs<->hostfile staging faces unchanged,
 * unattested/other nr/no-proof and result
 * mismatch decline unbooked. Android
 * real-device direct execution unverified. */
static inline int64_t uk_dual_yield_exec_cfr51(
        uk_dual_ledger *l, int nr, int64_t len,
        int64_t flags, int64_t guest_result,
        int shape_ok, int fd_face,
        uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    if (!out)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (nr != 285 || len <= 0 || flags != 0 ||
        guest_result != -18 || !shape_ok ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* Book exactly one nr285 decision: yielded
     * -EXDEV, nothing copied. */
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (l) {
        int64_t seq =
            uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.yielded = 1;
    yr.exec.executed = 1;
    yr.exec.result = -18; /* -EXDEV */
    yr.guest_result = -18; /* -EXDEV */
    *out = yr;
    return -18;
}

/* ---- phase52: copy_file_range(285) len>0
 * O_PATH/DIR face, guest dispatch fixed first,
 * then yielded/booked ----
 * Phase44 fixed the len0 sink/non-regular face;
 * len>0 O_PATH/DIR remained: host probe
 * 2027-01-02 len5 O_PATH either side -EBADF
 * (beats bad offset pointer, negative offset,
 * append, pipe, dir), DIR either side -EISDIR
 * (beats negative offset, accmode/append, pipe;
 * bad offset pointer -EFAULT beats DIR), bad fd
 * -EBADF first, data untouched. Guest dispatch
 * len>0 had no O_PATH/DIR pre-check: O_PATH
 * regular in-side fell into the copy loop and
 * copied, DIR out-side hit accmode -EBADF
 * before -EISDIR. Guest dispatch (uk_copy_range
 * dual52) now returns the host face before the
 * offset checks (O_PATH either -EBADF; else DIR
 * either, offset pointers readable else -EFAULT,
 * then -EISDIR), so the face is semantically
 * identical and this executor yields/books it:
 * only nr 285, len > 0, flags 0, guest_err in
 * {-EBADF,-EISDIR}, attested shape, BOTH_FD
 * proof: exactly one decision, nothing copied.
 * Len0 stays phase44, pipe/socket/dev len>0
 * guest copy faces stay distro-pinned and are
 * not touched, unattested/other err/other nr/
 * no-proof decline unbooked. Android
 * real-device direct execution unverified. */
static inline int64_t uk_dual_yield_exec_cfr52(
        uk_dual_ledger *l, int nr, int64_t len,
        int64_t flags, int64_t guest_err,
        int shape_ok, int fd_face,
        uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    if (!out)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (nr != 285 || len <= 0 || flags != 0 ||
        (guest_err != -9 && guest_err != -21) ||
        !shape_ok ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* Book exactly one nr285 decision: yielded
     * guest_err, nothing copied. */
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (l) {
        int64_t seq =
            uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.yielded = 1;
    yr.exec.executed = 1;
    yr.exec.result = guest_err;
    yr.guest_result = guest_err;
    *out = yr;
    return guest_err;
}

/* ---- phase53: sendfile(71) O_PATH/DIR face,
 * guest dispatch fixed first, then
 * yielded/booked ----
 * Phase52 fixed cfr len>0 O_PATH/DIR; sendfile
 * ordering differs: host probe 2027-01-02
 * O_PATH in-side -EBADF (beats negative
 * offset, append out, len0 too), O_PATH/DIR
 * out-side -EBADF but negative offset -EINVAL
 * first, DIR in-side -EINVAL len>0 (not
 * -EISDIR; len0 returns 0 into writable
 * non-append out, -EBADF into read-only/O_PATH
 * out, -EINVAL into append out), bad offset
 * pointer -EFAULT first, pipe/socket in-side
 * with offset pointer -ESPIPE before O_PATH
 * out/negative, bad fd -EBADF first, data
 * untouched. Guest dispatch had no sendfile
 * O_PATH/DIR pre-check: O_PATH regular in-side
 * copied, DIR in-side -EISDIR, O_PATH len0
 * returned 0, negative offset beat O_PATH
 * in-side. Guest dispatch (uk_copy_range
 * dual53) now returns the host face, so the
 * error face is semantically identical and
 * this executor yields/books it: only nr 71,
 * len >= 0, guest_err in {-EBADF,-EINVAL},
 * attested shape, BOTH_FD proof: exactly one
 * decision, nothing copied. Regular sendfile
 * faces unchanged, unattested/other err/other
 * nr/no-proof decline unbooked. Android
 * real-device direct execution unverified. */
static inline int64_t uk_dual_yield_exec_sendfile53(
        uk_dual_ledger *l, int nr, int64_t len,
        int64_t guest_err, int shape_ok, int fd_face,
        uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    if (!out)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if (nr != 71 || len < 0 ||
        (guest_err != -9 && guest_err != -22) ||
        !shape_ok ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* Book exactly one nr71 decision: yielded
     * guest_err, nothing copied. */
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (l) {
        int64_t seq =
            uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.yielded = 1;
    yr.exec.executed = 1;
    yr.exec.result = guest_err;
    yr.guest_result = guest_err;
    *out = yr;
    return guest_err;
}

/* ---- phase54: splice(76)/tee(77) len>0 DIR
 * face, guest dispatch fixed first, then
 * yielded/booked ----
 * Phase53 fixed sendfile O_PATH/DIR; splice/tee
 * O_PATH was dual45 and len0 dual46, DIR
 * remained: host probe 2027-01-02 bad flags
 * -EINVAL first, bad fd -EBADF, bad offset
 * pointer -EFAULT, pipe-side offset pointer
 * -ESPIPE, out accmode not writable -EBADF
 * (DIR out, pipe read end out, read-only out;
 * beats negative offset), DIR in-side into
 * writable out -EINVAL (pipe/socket/append/
 * file; not -EISDIR), data untouched. Guest
 * dispatch had no DIR pre-check: splice
 * DIR-in fell to inner read -EISDIR, splice/
 * tee DIR-out hit no-pipe/non-pipe -EINVAL.
 * Guest dispatch (uk_sys_extra.inc dual54)
 * now returns the host face, so the error
 * face is semantically identical and this
 * executor yields/books it: only nr 76/77,
 * len > 0, flags within 0xf, guest_err in
 * {-EBADF,-EINVAL}, attested shape, BOTH_FD
 * proof: exactly one decision, nothing
 * copied. Regular splice/tee faces unchanged,
 * unattested/other err/other nr/bad flags/
 * no-proof decline unbooked. Android
 * real-device direct execution unverified. */
static inline int64_t uk_dual_yield_exec_splice_tee54(
        uk_dual_ledger *l, int nr, int64_t len,
        int64_t flags, int64_t guest_err,
        int shape_ok, int fd_face,
        uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    if (!out)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if ((nr != 76 && nr != 77) || len <= 0 ||
        (flags & ~0xfull) ||
        (guest_err != -9 && guest_err != -22) ||
        !shape_ok ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* Book exactly one nr76/77 decision: yielded
     * guest_err, nothing copied. */
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (l) {
        int64_t seq =
            uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.yielded = 1;
    yr.exec.executed = 1;
    yr.exec.result = guest_err;
    yr.guest_result = guest_err;
    *out = yr;
    return guest_err;
}

/* ---- phase55: splice(76)/tee(77) len>0
 * accmode-mismatch non-DIR face, guest
 * dispatch fixed first, then yielded/booked
 * ----
 * Phase54 fixed splice/tee DIR; accmode
 * mismatch remained: host probe 2027-01-02
 * in-side write-only or out-side read-only
 * is -EBADF, beating no-pipe -EINVAL, tee
 * non-pipe -EINVAL, negative offset,
 * append-out/dev-full/dev-null -EINVAL
 * faces, empty source and out-pipe
 * no-reader; bad flags -EINVAL, bad offset
 * pointer -EFAULT and pipe-side offset
 * pointer -ESPIPE still first, source data
 * untouched. Guest dispatch diverged:
 * no-pipe/tee-non-pipe mismatch hit
 * -EINVAL, pipe->read-only consumed source
 * before inner write -EBADF, empty pipe->
 * read-only blocked/EAGAIN, write-only in
 * hit out-pipe no-reader/full first. Guest
 * dispatch (uk_sys_extra.inc dual55,
 * accmode-faithful kinds only) now returns
 * the host face, so the error face is
 * semantically identical and this executor
 * yields/books it: only nr 76/77, len > 0,
 * flags within 0xf, guest_err -EBADF,
 * attested shape, BOTH_FD proof: exactly
 * one decision, nothing copied. Regular
 * splice/tee faces unchanged, unattested/
 * other err/other nr/bad flags/no-proof
 * decline unbooked. Android real-device
 * direct execution unverified. */
static inline int64_t uk_dual_yield_exec_splice_tee55(
        uk_dual_ledger *l, int nr, int64_t len,
        int64_t flags, int64_t guest_err,
        int shape_ok, int fd_face,
        uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    if (!out)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if ((nr != 76 && nr != 77) || len <= 0 ||
        (flags & ~0xfull) || guest_err != -9 ||
        !shape_ok ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* Book exactly one nr76/77 decision: yielded
     * -EBADF, nothing copied. */
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (l) {
        int64_t seq =
            uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.yielded = 1;
    yr.exec.executed = 1;
    yr.exec.result = guest_err;
    yr.guest_result = guest_err;
    *out = yr;
    return guest_err;
}

/* ---- phase56: splice(76)/tee(77) len>0
 * heterogeneous anon-kind face, guest
 * dispatch fixed first, then yielded/booked
 * ----
 * Phase55 fixed accmode mismatch between
 * accmode-faithful kinds; heterogeneous
 * anon kinds (epoll/eventfd/inotify/
 * signalfd/timerfd/mq/pidfd, guest flags
 * low bits are creation flags, not
 * accmode) remained. Host probe 2027-01-02:
 * those fds (accmode O_RDWR, inotify
 * O_RDONLY) have no splice ops: either
 * side -EINVAL, except known accmode
 * mismatch beats it -EBADF (write-only
 * faithful in, read-only faithful out,
 * inotify out); bad offset pointer
 * -EFAULT and pipe-side offset pointer
 * -ESPIPE still first, negative offset
 * beats neither face, source pipe data
 * untouched. Guest dispatch diverged:
 * pipe->anon consumed source before inner
 * write, anon->pipe hit inner read faces,
 * no-pipe anon combos hit -EINVAL where
 * host is -EBADF, tee pipe->inotify hit
 * -EINVAL. Guest dispatch (uk_sys_extra.inc
 * dual56) now returns the host face, so
 * the error face is semantically identical
 * and this executor yields/books it: only
 * nr 76/77, len > 0, flags within 0xf,
 * guest_err -EBADF or -EINVAL, attested
 * shape, BOTH_FD proof: exactly one
 * decision, nothing copied. Other
 * heterogeneous kinds remain registered.
 * Android real-device direct unverified. */
static inline int64_t uk_dual_yield_exec_splice_tee56(
        uk_dual_ledger *l, int nr, int64_t len,
        int64_t flags, int64_t guest_err,
        int shape_ok, int fd_face,
        uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    if (!out)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if ((nr != 76 && nr != 77) || len <= 0 ||
        (flags & ~0xfull) ||
        (guest_err != -9 && guest_err != -22) ||
        !shape_ok ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* Book exactly one nr76/77 decision: yielded
     * -EBADF/-EINVAL, nothing copied. */
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (l) {
        int64_t seq =
            uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.yielded = 1;
    yr.exec.executed = 1;
    yr.exec.result = guest_err;
    yr.guest_result = guest_err;
    *out = yr;
    return guest_err;
}

/* ---- phase57: splice(76)/tee(77) len>0
 * remaining heterogeneous-kind face plus
 * DIR+heterogeneous combination, guest
 * dispatch fixed first, then yielded/booked
 * ----
 * Phase56 fixed the anon set (epoll/
 * eventfd/inotify/signalfd/timerfd/mq/
 * pidfd); remaining creation-flag kinds
 * (mountapi/io_uring/fanotify/perf/bpf/
 * userfaultfd/landlock, guest flags low
 * bits are creation flags, not accmode)
 * and the DIR+heterogeneous combination
 * remained. Host probe 2027-01-02:
 * landlock/fsopen fds are accmode O_RDWR
 * with no splice ops: either side
 * -EINVAL, known accmode mismatch beats
 * it -EBADF; fanotify/perf/bpf/
 * userfaultfd/io_uring creation blocked
 * in the host container (EPERM/EACCES),
 * registered not host-measured. DIR in
 * -> heterogeneous out -EINVAL (inotify
 * out -EBADF), heterogeneous in -> DIR
 * out -EBADF; bad offset pointer -EFAULT
 * and pipe-side offset pointer -ESPIPE
 * still first, negative offset beats
 * neither face, source pipe data
 * untouched. Guest dispatch diverged:
 * dual54 read heterogeneous out flags
 * low bits as accmode (0) returning
 * -EBADF for DIR->epoll/landlock, pure
 * set57 kinds fell through to inner
 * read/write consuming source. Guest
 * dispatch (uk_sys_extra.inc dual57,
 * before dual54) now returns the host
 * face, so the error face is semantically
 * identical and this executor yields/books
 * it: only nr 76/77, len > 0, flags
 * within 0xf, guest_err -EBADF or
 * -EINVAL, attested shape, BOTH_FD proof:
 * exactly one decision, nothing copied.
 * Device kinds remain registered.
 * Android real-device direct unverified. */
static inline int64_t uk_dual_yield_exec_splice_tee57(
        uk_dual_ledger *l, int nr, int64_t len,
        int64_t flags, int64_t guest_err,
        int shape_ok, int fd_face,
        uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    if (!out)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if ((nr != 76 && nr != 77) || len <= 0 ||
        (flags & ~0xfull) ||
        (guest_err != -9 && guest_err != -22) ||
        !shape_ok ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* Book exactly one nr76/77 decision: yielded
     * -EBADF/-EINVAL, nothing copied. */
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (l) {
        int64_t seq =
            uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.yielded = 1;
    yr.exec.executed = 1;
    yr.exec.result = guest_err;
    yr.guest_result = guest_err;
    *out = yr;
    return guest_err;
}

/* ---- phase58: splice(76)/tee(77) len>0
 * device-kind face, guest dispatch fixed
 * first, then yielded/booked ----
 * Phase57 registered the device kinds
 * (binder/input/periph/display/gpu/ns/
 * dmaheap/swsync/syncfile; guest flags
 * low bits are the faithful open accmode,
 * syncfile RDWR, ns read-only; ashmem
 * lands on a FILE backing, not in the
 * set). These are ioctl/legacy-read-write
 * faces with no splice_read/splice_write
 * and no read_iter/write_iter, so either
 * side is -EINVAL and a known accmode
 * mismatch beats it -EBADF (write-only
 * in, read-only out, inotify out, DIR
 * out); bad offset pointer -EFAULT and
 * pipe-side offset pointer -ESPIPE still
 * first, negative offset beats neither
 * face, source pipe data untouched. Host
 * probe 2027-01-02 with no-iter char
 * device proxies (/dev/full out side,
 * /dev/null in side, /dev/ptmx in side):
 * pipe->full, null->pipe, ptmx->pipe and
 * every tee device form -EINVAL;
 * pipe->full(ro), null(wo)->pipe,
 * wo->full, full->ro -EBADF; ro->full
 * and full->wo -EINVAL (no pipe side).
 * The Android device nodes themselves
 * are absent in the host container,
 * registered not host-measured. Guest
 * dispatch diverged: device kinds fell
 * through dual54/55/56/57 into the inner
 * read/write loop, pipe->device consumed
 * the source into the device write face,
 * device->pipe read the device face, and
 * no-pipe accmode mismatch hit the
 * neither-pipe -EINVAL instead of
 * -EBADF. Guest dispatch
 * (uk_sys_extra.inc dual58, before
 * dual57) now returns the host face, so
 * the error face is semantically
 * identical and this executor
 * yields/books it: only nr 76/77,
 * len > 0, flags within 0xf, guest_err
 * -EBADF or -EINVAL, attested shape,
 * BOTH_FD proof: exactly one decision,
 * nothing copied. Android real-device
 * direct unverified. */
static inline int64_t uk_dual_yield_exec_splice_tee58(
        uk_dual_ledger *l, int nr, int64_t len,
        int64_t flags, int64_t guest_err,
        int shape_ok, int fd_face,
        uint32_t host_caps, uint32_t proof,
        uk_dual_yield_result5 *out) {
    uk_dual_yield_result5 yr;
    if (!out)
        return UK_DUAL_E_INVAL;
    memset(&yr, 0, sizeof(yr));
    yr.plan = UK_DUAL_YIELD_NONE5;
    yr.guest_result = UK_DUAL_E_UNSUPPORTED;
    if ((nr != 76 && nr != 77) || len <= 0 ||
        (flags & ~0xfull) ||
        (guest_err != -9 && guest_err != -22) ||
        !shape_ok ||
        !(proof & UK_DUAL_PROOF_BOTH_FD5)) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    /* Book exactly one nr76/77 decision: yielded
     * -EBADF/-EINVAL, nothing copied. */
    yr.plan = uk_dual_yield_plan5(nr,
        uk_dual_ctx_autofill(nr, fd_face, NULL, 0, 0),
        host_caps, proof, &yr.exec.decision);
    if (yr.plan != UK_DUAL_YIELD_REAL5) {
        *out = yr;
        return UK_DUAL_E_UNSUPPORTED;
    }
    if (l) {
        int64_t seq =
            uk_dual_ledger_write(l, &yr.exec.decision);
        if (seq > 0) yr.exec.decision.seq = (uint64_t)seq;
    }
    yr.yielded = 1;
    yr.exec.executed = 1;
    yr.exec.result = guest_err;
    yr.guest_result = guest_err;
    *out = yr;
    return guest_err;
}

#endif /* UK_DUAL_KERNEL_H */


