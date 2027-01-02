/* uk_pe_nt_bridge.c — NT Object phase8 PE 消费接线实现。
 * 见 uk_pe_nt_bridge.h。clean-room, GPL-3.0-or-later。 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <dirent.h>
#include <sys/stat.h>
#include "uk_pe_nt_bridge.h"
#include "uk_nt_bridge.h"

static uk_ntb_context g_ntb;
static long g_deletes;
static long g_path_translated; /* phase9 路径面翻译成功数 */
static long g_path_refused;    /* phase9 路径面拒绝数 */
static long g_moves;           /* phase10 MoveFile 成功数 */
static long g_copies;          /* phase10 CopyFile 成功数 */
static long g_move_copy_refused; /* phase10 move/copy 拒绝数 */
static long g_sync_creates;      /* phase12 同步跨店创建数 */
static long g_sync_opens;        /* phase12 同步跨店打开数 */
static long g_sync_refused;      /* phase12 同步跨店拒绝数 */
static long g_sync_anon_counter; /* phase12 匿名同步名计数 */
static long g_progress_callbacks; /* phase13 进度回调数 */
static long g_progress_cancels;   /* phase13 进度取消数 */
static long g_finds;              /* phase14 find 成功数 */
static long g_find_refused;       /* phase14 find 拒绝数 */
static long g_copy_symlink16;     /* phase16 链接拷贝成功数 */
static long g_copy_flag_refused16; /* phase16 flag 拒绝数 */
static long g_copy_resumes21; /* phase21 restartable 续拷数 */
static long g_copy_kept21;    /* phase21 保留部分目标数 */
static long g_copy_srcchg22;  /* phase22 源变更拒绝数 */
/* phase8: fd 写绕过 Native 内存店, 关句柄时镜像回写会覆盖
 * 宿主字节 (门禁 reopen-read 实测); 登记宿主路径+访问位,
 * uk_pe_nt_close 先把宿主文件同步回 Native 店再关。 */
static struct { uint64_t nth; char host[1024]; uint32_t access; }
    g_open[64];

int uk_pe_nt_set_rootfs(const char *rootfs) {
    if (!rootfs) {
        if (g_ntb.ready) uk_ntb_destroy(&g_ntb);
        memset(&g_ntb, 0, sizeof g_ntb);
        memset(g_open, 0, sizeof g_open);
        g_deletes = 0;
        g_path_translated = g_path_refused = 0;
        g_moves = g_copies = g_move_copy_refused = 0;
        g_sync_creates = g_sync_opens = g_sync_refused = 0;
    g_progress_callbacks = g_progress_cancels = 0;
        g_progress_callbacks = g_progress_cancels = 0;
        g_finds = g_find_refused = 0;
        g_copy_symlink16 = g_copy_flag_refused16 = 0;
    g_copy_resumes21 = g_copy_kept21 = 0;
    g_copy_srcchg22 = 0;
        return 0;
    }
    /* 上下文含双句柄表/注册表且有自指针 (ns_owner), 栈上
     * 放不下、拷贝后自指针悬空 (phase8 两次实测 segfault);
     * 直接在静态上下文重起, 失败即 inactive 响亮。 */
    if (g_ntb.ready) uk_ntb_destroy(&g_ntb);
    memset(&g_ntb, 0, sizeof g_ntb);
    if (uk_ntb_init(&g_ntb, rootfs, 1000) != 0) {
        memset(&g_ntb, 0, sizeof g_ntb);
        return -1;
    }
    g_deletes = 0;
    g_path_translated = g_path_refused = 0;
    g_moves = g_copies = g_move_copy_refused = 0;
    g_sync_creates = g_sync_opens = g_sync_refused = 0;
    g_finds = g_find_refused = 0;
    g_copy_symlink16 = g_copy_flag_refused16 = 0;
    g_copy_resumes21 = g_copy_kept21 = 0;
    g_copy_srcchg22 = 0;
    return 0;
}

int uk_pe_nt_active(void) { return g_ntb.ready; }

/* PE 相对/根相对路径补卷根; \\?\ 前缀剥除后仍须过命名空间
 * 校验 (异盘在此不剥, 交命名空间响亮拒绝)。 */
static int dos_normalize(const char *in, char *out, size_t cap) {
    if (!in || !*in) return -1;
    const char *p = in;
    if (!strncmp(p, "\\\\?\\", 4)) p += 4;
    int w;
    if (p[0] && p[1] == ':')
        w = snprintf(out, cap, "%s", p);
    else if (p[0] == '\\' || p[0] == '/')
        w = snprintf(out, cap, "C:%s", p);
    else
        w = snprintf(out, cap, "C:\\%s", p);
    return (w < 0 || (size_t)w >= cap) ? -1 : 0;
}

static uint32_t status_to_win(uk_ntstatus st) {
    switch (st) {
    case UK_STATUS_OBJECT_NAME_NOT_FOUND: return 2;
    case UK_STATUS_OBJECT_PATH_NOT_FOUND: return 3;
    case UK_STATUS_ACCESS_DENIED: return 5;
    case UK_STATUS_OBJECT_NAME_COLLISION: return 80;
    case UK_STATUS_SHARING_VIOLATION: return 32;
    case UK_STATUS_INVALID_PARAMETER: return 87;
    default: return 5;
    }
}

int uk_pe_nt_create_file(const char *dos_path, uint32_t access,
                         uint32_t share, uint32_t win_disposition,
                         uint64_t *nt_handle, uint32_t *win_error) {
    uint32_t dummy_err;
    if (!win_error) win_error = &dummy_err;
    *win_error = 87;
    if (nt_handle) *nt_handle = 0;
    if (!g_ntb.ready || !dos_path || !nt_handle) return -1;
    uint32_t disposition;
    switch (win_disposition) {
    case 1: disposition = UK_FILE_CREATE; break;
    case 2: disposition = UK_FILE_OVERWRITE_IF; break;
    case 3: disposition = UK_FILE_OPEN; break;
    case 4: disposition = UK_FILE_OPEN_IF; break;
    case 5: disposition = UK_FILE_OVERWRITE; break;
    default: return -1;
    }
    char dos[512];
    if (dos_normalize(dos_path, dos, sizeof dos) != 0) return -1;
    uk_nt_handle h = 0;
    uk_ntstatus st = uk_ntb_create_file_dos(
        &g_ntb, dos, access, share & 7u, disposition, &h);
    if (!UK_NT_SUCCESS(st)) {
        *win_error = status_to_win(st);
        return -1;
    }
    /* Native 已建/截断并写穿 rootfs; 宿主 fd 供 PE I/O 面。 */
    char host[UK_NTO_PATH_MAX];
    st = uk_ntb_translate_dos_path(&g_ntb, dos, host, sizeof host);
    int want_r = (access & 0x80000000u) != 0;
    int want_w = (access & 0x40000000u) != 0;
    int flags = want_r && want_w ? O_RDWR :
                want_w ? O_WRONLY : O_RDONLY;
    int fd = UK_NT_SUCCESS(st) ? open(host, flags) : -1;
    if (fd < 0) {
        uk_nt_close(&g_ntb.proc, h);
        *win_error = errno == ENOENT ? 2 : 5;
        return -1;
    }
    int slot = -1;
    for (int i = 0; i < 64; i++)
        if (!g_open[i].nth) { slot = i; break; }
    if (slot < 0) {
        close(fd);
        uk_nt_close(&g_ntb.proc, h);
        *win_error = 4;
        return -1;
    }
    g_open[slot].nth = (uint64_t)h;
    g_open[slot].access = access;
    snprintf(g_open[slot].host, sizeof g_open[slot].host,
             "%s", host);
    *nt_handle = (uint64_t)h;
    *win_error = 0;
    return fd;
}

int uk_pe_nt_close(uint64_t nt_handle) {
    if (!g_ntb.ready || !nt_handle) return -1;
    int sync_rc = 0;
    for (int i = 0; i < 64; i++) {
        if (g_open[i].nth != nt_handle) continue;
        if (g_open[i].access & 0x40000000u) {
            int fd = open(g_open[i].host, O_RDONLY);
            struct stat st;
            if (fd < 0 || fstat(fd, &st) < 0) {
                sync_rc = -1;
            } else {
                char buf[8192];
                int64_t off = 0;
                ssize_t r;
                while ((r = read(fd, buf, sizeof buf)) > 0) {
                    uk_nt_io_status_block iosb;
                    if (uk_nt_write_file(&g_ntb.proc,
                            (uk_nt_handle)nt_handle, &iosb, buf,
                            (uint32_t)r, &off) != 0) {
                        sync_rc = -1; break;
                    }
                    off += r;
                }
                if (r < 0) sync_rc = -1;
                uk_nt_io_status_block iosb;
                int64_t eof = (int64_t)st.st_size;
                if (uk_nt_set_information_file(&g_ntb.proc,
                        (uk_nt_handle)nt_handle, &iosb, &eof,
                        sizeof eof,
                        UK_FILE_END_OF_FILE_INFORMATION) != 0)
                    sync_rc = -1;
            }
            if (fd >= 0) close(fd);
        }
        memset(&g_open[i], 0, sizeof g_open[i]);
        break;
    }
    int rc = uk_nt_close(&g_ntb.proc, (uk_nt_handle)nt_handle);
    return (rc == 0 && sync_rc == 0) ? 0 : -1;
}

int uk_pe_nt_delete_file(const char *dos_path, uint32_t *win_error) {
    uint32_t dummy_err;
    if (!win_error) win_error = &dummy_err;
    *win_error = 87;
    if (!g_ntb.ready || !dos_path) return 0;
    char dos[512];
    if (dos_normalize(dos_path, dos, sizeof dos) != 0) return 0;
    uk_ntstatus st = uk_ntb_delete_file_dos(&g_ntb, dos);
    if (!UK_NT_SUCCESS(st)) {
        /* phase10: 宿主侧先存文件 (rootfs 预置/copy 产物同步前)
         * Native 店无登记时, 经命名空间翻译后真 unlink 宿主
         * 文件, 不因双店分叉报缺失 (目录不走此面)。 */
        if (st == UK_STATUS_OBJECT_NAME_NOT_FOUND) {
            char host[UK_NTO_PATH_MAX];
            struct stat hst;
            if (UK_NT_SUCCESS(uk_ntb_translate_dos_path(
                    &g_ntb, dos, host, sizeof host)) &&
                lstat(host, &hst) == 0 && !S_ISDIR(hst.st_mode) &&
                unlink(host) == 0) {
                g_deletes++;
                *win_error = 0;
                return 1;
            }
        }
        *win_error = status_to_win(st);
        return 0;
    }
    g_deletes++;
    *win_error = 0;
    return 1;
}

void uk_pe_nt_stats(long *creates, long *refused, long *deletes) {
    if (creates) *creates = g_ntb.stat_dos_create;
    if (refused) *refused = g_ntb.stat_dos_refused;
    if (deletes) *deletes = g_deletes;
}

/* ---- phase9 其余 PE 路径面 ---- */
int uk_pe_nt_translate_path(const char *dos_path, char *host_out,
                            size_t cap, uint32_t *win_error) {
    uint32_t dummy_err;
    if (!win_error) win_error = &dummy_err;
    *win_error = 87;
    if (!g_ntb.ready || !dos_path || !host_out || !cap) {
        g_path_refused++;
        return 0;
    }
    char dos[512];
    if (dos_normalize(dos_path, dos, sizeof dos) != 0) {
        g_path_refused++;
        return 0;
    }
    uk_ntstatus st =
        uk_ntb_translate_dos_path(&g_ntb, dos, host_out, cap);
    if (!UK_NT_SUCCESS(st)) {
        *win_error = status_to_win(st);
        g_path_refused++;
        return 0;
    }
    g_path_translated++;
    *win_error = 0;
    return 1;
}

int uk_pe_nt_get_attributes(const char *dos_path, uint32_t *attrs,
                            uint32_t *win_error) {
    uint32_t dummy_err;
    if (!win_error) win_error = &dummy_err;
    if (!attrs) { *win_error = 87; g_path_refused++; return 0; }
    char host[UK_NTO_PATH_MAX];
    if (!uk_pe_nt_translate_path(dos_path, host, sizeof host,
                                 win_error))
        return 0;
    struct stat st;
    if (stat(host, &st) < 0) {
        *win_error = errno == ENOENT ? 2 :
                     errno == ENOTDIR ? 3 : 5;
        g_path_refused++;
        return 0;
    }
    *attrs = S_ISDIR(st.st_mode) ? 0x10 : 0x80;
    *win_error = 0;
    return 1;
}

int uk_pe_nt_create_directory(const char *dos_path,
                              uint32_t *win_error) {
    uint32_t dummy_err;
    if (!win_error) win_error = &dummy_err;
    char host[UK_NTO_PATH_MAX];
    if (!uk_pe_nt_translate_path(dos_path, host, sizeof host,
                                 win_error))
        return 0;
    if (mkdir(host, 0755) < 0) {
        *win_error = errno == EEXIST ? 183 :
                     errno == ENOENT ? 3 :
                     errno == ENOTDIR ? 267 : 5;
        g_path_refused++;
        return 0;
    }
    *win_error = 0;
    return 1;
}

int uk_pe_nt_remove_directory(const char *dos_path,
                              uint32_t *win_error) {
    uint32_t dummy_err;
    if (!win_error) win_error = &dummy_err;
    char host[UK_NTO_PATH_MAX];
    if (!uk_pe_nt_translate_path(dos_path, host, sizeof host,
                                 win_error))
        return 0;
    if (rmdir(host) < 0) {
        *win_error = errno == ENOTEMPTY || errno == EEXIST ? 145 :
                     errno == ENOENT ? 2 :
                     errno == ENOTDIR ? 267 : 5;
        g_path_refused++;
        return 0;
    }
    *win_error = 0;
    return 1;
}

void uk_pe_nt_path_stats(long *translated, long *refused) {
    if (translated) *translated = g_path_translated;
    if (refused) *refused = g_path_refused;
}

/* ---- phase10 MoveFile/CopyFile 路径面 ---- */
static int host_is_open10(const char *host) {
    for (int i = 0; i < 64; i++)
        if (g_open[i].nth && !strcmp(g_open[i].host, host)) return 1;
    return 0;
}
static uint32_t errno_to_win10(int e) {
    switch (e) {
    case ENOENT: return 3;   /* 目标父目录缺失面 */
    case EACCES: case EPERM: case EISDIR: return 5;
    case ENOTDIR: return 267;
    case ENOTEMPTY: case EEXIST: return 145;
    case EINVAL: return 87;
    case EXDEV: return 17;   /* ERROR_NOT_SAME_DEVICE */
    default: return 5;
    }
}
/* phase10 双店同步: move/copy 宿主产物入 Native 店 (内容+
 * EOF 定长), 否则 DeleteFile/Reopen 经 Native 面查不到或读
 * 旧镜像 (门禁 delete-retained 首跑实测)。目录跳过。 */
static void sync_dst_to_native10(const char *dst_dos,
                                 const char *dst_host) {
    struct stat st;
    if (stat(dst_host, &st) < 0 || S_ISDIR(st.st_mode)) return;
    /* 先读宿主内容入内存: Native 开店写穿会截断宿主文件
     * (首跑 copy/move 内容被清零实测), 开店后再读已晚。 */
    if (st.st_size > (off_t)(64 << 20)) return; /* 大文件登记未同步 */
    char *data = malloc(st.st_size ? (size_t)st.st_size : 1);
    if (!data) return;
    int fd = open(dst_host, O_RDONLY);
    ssize_t got = fd >= 0 ? read(fd, data, (size_t)st.st_size) : -1;
    if (fd >= 0) close(fd);
    if (got != (ssize_t)st.st_size) { free(data); return; }
    char dos[512];
    if (dos_normalize(dst_dos, dos, sizeof dos) != 0) {
        free(data); return;
    }
    uk_nt_handle h = 0;
    if (!UK_NT_SUCCESS(uk_ntb_create_file_dos(
            &g_ntb, dos, 0x40000000u, 7, UK_FILE_OPEN_IF, &h))) {
        free(data); return;
    }
    int64_t off = 0;
    while (off < (int64_t)st.st_size) {
        uk_nt_io_status_block iosb;
        uint32_t chunk = (uint32_t)((int64_t)st.st_size - off > 8192
            ? 8192 : (int64_t)st.st_size - off);
        if (uk_nt_write_file(&g_ntb.proc, h, &iosb, data + off,
                             chunk, &off) != 0)
            break;
        off += chunk;
    }
    uk_nt_io_status_block iosb;
    int64_t eof = (int64_t)st.st_size;
    uk_nt_set_information_file(&g_ntb.proc, h, &iosb, &eof,
                               sizeof eof,
                               UK_FILE_END_OF_FILE_INFORMATION);
    uk_nt_close(&g_ntb.proc, h);
    free(data);
}
static int translate_pair10(const char *src_dos, const char *dst_dos,
                            char *src_host, char *dst_host,
                            size_t cap, uint32_t *win_error) {
    if (!g_ntb.ready || !src_dos || !dst_dos) {
        *win_error = 87;
        g_move_copy_refused++;
        return 0;
    }
    if (!uk_pe_nt_translate_path(src_dos, src_host, cap, win_error) ||
        !uk_pe_nt_translate_path(dst_dos, dst_host, cap, win_error)) {
        g_move_copy_refused++;
        return 0;
    }
    return 1;
}

int uk_pe_nt_move_file(const char *src_dos, const char *dst_dos,
                       uint32_t flags, uint32_t *win_error) {
    uint32_t dummy_err;
    if (!win_error) win_error = &dummy_err;
    *win_error = 87;
    /* 只认 REPLACE/COPY_ALLOWED/WRITE_THROUGH; DELAY/HARDLINK/
     * TRACKABLE 与未知位响亮拒绝, 不静默忽略未建语义。 */
    if (flags & ~0xbu) { g_move_copy_refused++; return 0; }
    char src_host[UK_NTO_PATH_MAX], dst_host[UK_NTO_PATH_MAX];
    if (!translate_pair10(src_dos, dst_dos, src_host, dst_host,
                          sizeof src_host, win_error))
        return 0;
    struct stat sst, dst_st;
    if (lstat(src_host, &sst) < 0) {
        *win_error = errno == ENOTDIR ? 267 : 2;
        g_move_copy_refused++;
        return 0;
    }
    if (!strcmp(src_host, dst_host)) {
        *win_error = 0; g_moves++;
        return 1; /* 同路径 rename 无操作成功口径登记 */
    }
    if (host_is_open10(src_host)) {
        *win_error = 32; /* ERROR_SHARING_VIOLATION */
        g_move_copy_refused++;
        return 0;
    }
    if (S_ISDIR(sst.st_mode)) {
        size_t sl = strlen(src_host);
        if (!strncmp(dst_host, src_host, sl) && dst_host[sl] == '/') {
            *win_error = 5; /* 目录移入自身 */
            g_move_copy_refused++;
            return 0;
        }
    }
    if (lstat(dst_host, &dst_st) == 0) {
        if (!(flags & 0x1u)) {
            *win_error = 183; /* ERROR_ALREADY_EXISTS */
            g_move_copy_refused++;
            return 0;
        }
        if (S_ISDIR(sst.st_mode) != S_ISDIR(dst_st.st_mode)) {
            *win_error = 5;
            g_move_copy_refused++;
            return 0;
        }
        if (host_is_open10(dst_host)) {
            *win_error = 32;
            g_move_copy_refused++;
            return 0;
        }
    }
    if (rename(src_host, dst_host) < 0) {
        *win_error = errno_to_win10(errno);
        g_move_copy_refused++;
        return 0;
    }
    /* 源旧 Native 登记清除 (宿主源已 rename 走), 目标入店 */
    {
        char dos[512];
        if (dos_normalize(src_dos, dos, sizeof dos) == 0)
            uk_ntb_delete_file_dos(&g_ntb, dos);
    }
    sync_dst_to_native10(dst_dos, dst_host);
    if (flags & 0x8u) { /* WRITE_THROUGH: 父目录落盘 */
        char parent[UK_NTO_PATH_MAX];
        snprintf(parent, sizeof parent, "%s", dst_host);
        char *slash = strrchr(parent, '/');
        if (slash && slash != parent) *slash = 0;
        int dfd = open(slash ? parent : ".", O_RDONLY);
        if (dfd >= 0) { fsync(dfd); close(dfd); }
    }
    *win_error = 0;
    g_moves++;
    return 1;
}

int uk_pe_nt_copy_file(const char *src_dos, const char *dst_dos,
                       int fail_if_exists, uint32_t *win_error) {
    uint32_t dummy_err;
    if (!win_error) win_error = &dummy_err;
    *win_error = 87;
    char src_host[UK_NTO_PATH_MAX], dst_host[UK_NTO_PATH_MAX];
    if (!translate_pair10(src_dos, dst_dos, src_host, dst_host,
                          sizeof src_host, win_error))
        return 0;
    struct stat sst, dst_st;
    if (stat(src_host, &sst) < 0) {
        *win_error = errno == ENOTDIR ? 267 : 2;
        g_move_copy_refused++;
        return 0;
    }
    if (S_ISDIR(sst.st_mode)) {
        *win_error = 5;
        g_move_copy_refused++;
        return 0;
    }
    int dst_existed = lstat(dst_host, &dst_st) == 0;
    if (dst_existed && fail_if_exists) {
        *win_error = 80; /* ERROR_FILE_EXISTS */
        g_move_copy_refused++;
        return 0;
    }
    if (dst_existed && S_ISDIR(dst_st.st_mode)) {
        *win_error = 5;
        g_move_copy_refused++;
        return 0;
    }
    if (dst_existed && host_is_open10(dst_host)) {
        *win_error = 32;
        g_move_copy_refused++;
        return 0;
    }
    if (!strcmp(src_host, dst_host)) {
        *win_error = 32; /* 自拷贝截断自身, 共享冲突面拒绝 */
        g_move_copy_refused++;
        return 0;
    }
    int in = open(src_host, O_RDONLY);
    if (in < 0) {
        *win_error = errno_to_win10(errno);
        g_move_copy_refused++;
        return 0;
    }
    int out = open(dst_host, O_WRONLY | O_CREAT | O_TRUNC,
                   (mode_t)(sst.st_mode & 0777));
    if (out < 0) {
        *win_error = errno_to_win10(errno);
        close(in);
        g_move_copy_refused++;
        return 0;
    }
    char buf[8192];
    ssize_t r;
    int bad = 0;
    while ((r = read(in, buf, sizeof buf)) > 0) {
        ssize_t off = 0;
        while (off < r) {
            ssize_t w = write(out, buf + off, (size_t)(r - off));
            if (w <= 0) { bad = 1; break; }
            off += w;
        }
        if (bad) break;
    }
    if (r < 0) bad = 1;
    if (!bad && fchmod(out, (mode_t)(sst.st_mode & 0777)) < 0)
        bad = 1;
    if (!bad && fsync(out) < 0) bad = 1;
    close(in);
    if (close(out) < 0) bad = 1;
    if (bad) {
        if (!dst_existed) unlink(dst_host); /* 半成品不留 */
        *win_error = 5;
        g_move_copy_refused++;
        return 0;
    }
    sync_dst_to_native10(dst_dos, dst_host);
    *win_error = 0;
    g_copies++;
    return 1;
}

void uk_pe_nt_move_copy_stats(long *moves, long *copies,
                              long *refused) {
    if (moves) *moves = g_moves;
    if (copies) *copies = g_copies;
    if (refused) *refused = g_move_copy_refused;
}

/* ---- phase12 PE Win32 同步店跨店真接线 ----
 * 命名同步对象落 Object 命名空间 \BaseNamedObjects\<name>,
 * 与 NtCreateEvent/NtOpenMutant 等 Object 面同对象; 打开走
 * phase11 uk_nt_open_sync_object 通用原语。PE 私有 g_sync
 * 店在 inactive (未设 rootfs) 时仍是旧面, 本面只在 active
 * 时服务, 不冒充已接线。 */
static int sync_path12(const char *name, char *out, size_t cap) {
    if (!name) { /* 匿名: 命名空间匿名名, 不可按名打开 */
        int w = snprintf(out, cap,
                         "\\BaseNamedObjects\\ukpe-sync-%ld-%ld",
                         (long)getpid(), ++g_sync_anon_counter);
        return (w < 0 || (size_t)w >= cap) ? -1 : 0;
    }
    const char *p = name;
    if (!strncmp(p, "Global\\", 7)) p += 7;
    else if (!strncmp(p, "Local\\", 6)) p += 6;
    if (!*p || strchr(p, '\\') || strchr(p, '/') ||
        strchr(p, ':'))
        return -1;
    int w = snprintf(out, cap, "\\BaseNamedObjects\\%s", p);
    return (w < 0 || (size_t)w >= cap) ? -1 : 0;
}
static int sync_kind_type12(int kind) {
    switch (kind) {
    case UK_PE_NT_SYNC_EVENT:     return UK_NTO_OBJ_EVENT;
    case UK_PE_NT_SYNC_MUTEX:     return UK_NTO_OBJ_MUTANT;
    case UK_PE_NT_SYNC_SEMAPHORE: return UK_NTO_OBJ_SEMAPHORE;
    default: return 0;
    }
}

uint64_t uk_pe_nt_sync_create(int kind, const char *name,
                              long a, long b, int *already,
                              uint32_t *win_error) {
    uint32_t dummy_err;
    if (!win_error) win_error = &dummy_err;
    *win_error = 87;
    if (already) *already = 0;
    if (!g_ntb.ready || !sync_kind_type12(kind)) {
        g_sync_refused++;
        return 0;
    }
    char path[512];
    if (sync_path12(name, path, sizeof path) != 0) {
        g_sync_refused++;
        return 0;
    }
    /* OBJ_OPENIF (0x80): 已存同名同类回已有对象 +
     * STATUS_OBJECT_NAME_EXISTS, Win32 already 口径。 */
    uk_nto_handle h = 0;
    uk_nto_status st;
    switch (kind) {
    case UK_PE_NT_SYNC_EVENT:
        st = uk_nto_create_event(&g_ntb.ns, &h, path,
                                 a != 0, b != 0, 0x80u);
        break;
    case UK_PE_NT_SYNC_MUTEX:
        st = uk_nto_create_mutant(&g_ntb.ns, &h, path,
                                  a != 0, 0x80u);
        break;
    default:
        st = uk_nto_create_semaphore(&g_ntb.ns, &h, path,
                                     a, b, 0x80u);
        break;
    }
    if (st == (uk_nto_status)0x40000000) { /* NAME_EXISTS */
        if (already) *already = 1;
        *win_error = 183;
        g_sync_creates++;
        return (uint64_t)h;
    }
    if (st != 0 || !h) {
        *win_error = st == (uk_nto_status)0xC0000035 ? 6 :
                     status_to_win((uk_ntstatus)st);
        g_sync_refused++;
        return 0;
    }
    *win_error = 0;
    g_sync_creates++;
    return (uint64_t)h;
}

uint64_t uk_pe_nt_sync_open(int kind, const char *name,
                            uint32_t *win_error) {
    uint32_t dummy_err;
    if (!win_error) win_error = &dummy_err;
    *win_error = 87;
    if (!g_ntb.ready || !sync_kind_type12(kind) || !name) {
        g_sync_refused++;
        return 0;
    }
    char path[512];
    if (sync_path12(name, path, sizeof path) != 0) {
        g_sync_refused++;
        return 0;
    }
    uk_nto_handle h = 0;
    int type = 0;
    uk_nto_status st = uk_nt_open_sync_object(&g_ntb.ns, &h,
                                              path, &type);
    if (st != 0 || !h) {
        *win_error = status_to_win((uk_ntstatus)st);
        g_sync_refused++;
        return 0;
    }
    if (type != sync_kind_type12(kind)) {
        uk_nto_close(&g_ntb.ns, h);
        *win_error = 6; /* ERROR_INVALID_HANDLE: 异类同名 */
        g_sync_refused++;
        return 0;
    }
    *win_error = 0;
    g_sync_opens++;
    return (uint64_t)h;
}

int uk_pe_nt_sync_event_op(uint64_t handle, int op, int *prev,
                           uint32_t *win_error) {
    uint32_t dummy_err;
    if (!win_error) win_error = &dummy_err;
    *win_error = 87;
    if (!g_ntb.ready || !handle) { g_sync_refused++; return 0; }
    uk_nto_status st;
    switch (op) {
    case 1: st = uk_nto_set_event(&g_ntb.ns,
                                  (uk_nto_handle)handle, prev);
        break;
    case 2: st = uk_nto_reset_event(&g_ntb.ns,
                                    (uk_nto_handle)handle, prev);
        break;
    case 3: st = uk_nt_pulse_event(&g_ntb.ns,
                                   (uk_nto_handle)handle, prev);
        break;
    default: g_sync_refused++; return 0;
    }
    if (st != 0) {
        *win_error = 6;
        g_sync_refused++;
        return 0;
    }
    *win_error = 0;
    return 1;
}

int uk_pe_nt_sync_release(uint64_t handle, long count,
                          long *prev, uint32_t *win_error) {
    uint32_t dummy_err;
    if (!win_error) win_error = &dummy_err;
    *win_error = 87;
    if (!g_ntb.ready || !handle) { g_sync_refused++; return 0; }
    int type = 0, signaled = 0;
    long cur = 0;
    if (uk_nt_query_sync_state(&g_ntb.ns, (uk_nto_handle)handle,
                               &type, &signaled, &cur) != 0) {
        *win_error = 6;
        g_sync_refused++;
        return 0;
    }
    uk_nto_status st;
    if (type == UK_NTO_OBJ_MUTANT)
        st = uk_nto_release_mutant(&g_ntb.ns,
                                   (uk_nto_handle)handle, prev);
    else if (type == UK_NTO_OBJ_SEMAPHORE)
        st = uk_nto_release_semaphore(&g_ntb.ns,
                                      (uk_nto_handle)handle,
                                      count, prev);
    else {
        *win_error = 6;
        g_sync_refused++;
        return 0;
    }
    if (st != 0) {
        *win_error = st == (uk_nto_status)0xC0000047 ? 298 : 288;
        g_sync_refused++;
        return 0;
    }
    *win_error = 0;
    return 1;
}

int uk_pe_nt_sync_query(uint64_t handle, int *signaled,
                        long *count, uint32_t *win_error) {
    uint32_t dummy_err;
    if (!win_error) win_error = &dummy_err;
    *win_error = 87;
    if (!g_ntb.ready || !handle) { g_sync_refused++; return 0; }
    int type = 0;
    if (uk_nt_query_sync_state(&g_ntb.ns, (uk_nto_handle)handle,
                               &type, signaled, count) != 0) {
        *win_error = 6;
        g_sync_refused++;
        return 0;
    }
    *win_error = 0;
    return 1;
}

int uk_pe_nt_sync_close(uint64_t handle) {
    if (!g_ntb.ready || !handle) return 0;
    return uk_nto_close(&g_ntb.ns, (uk_nto_handle)handle) == 0;
}

void uk_pe_nt_sync_stats(long *creates, long *opens,
                         long *refused) {
    if (creates) *creates = g_sync_creates;
    if (opens) *opens = g_sync_opens;
    if (refused) *refused = g_sync_refused;
}

/* ---- phase13 MoveFileWithProgress / CopyFileEx 进度面 ---- */
static uint32_t progress_call13(uk_pe_nt_progress_cb cb,
                                uint64_t total,
                                uint64_t transferred,
                                uint32_t reason, void *data,
                                int *quiet)
{
    if (!cb || *quiet) return UK_PE_NT_PROGRESS_CONTINUE;
    g_progress_callbacks++;
    uint32_t r = cb(total, transferred, reason, data);
    if (r == UK_PE_NT_PROGRESS_QUIET) {
        *quiet = 1;
        return UK_PE_NT_PROGRESS_CONTINUE;
    }
    return r;
}

/* phase14: cancel_flag 形参入内核, phase13 面为 NULL 包装
 * (见文件尾 uk_pe_nt_copy_file_ex / _ex2)。 */
static int copy_file_ex_impl14(const char *src_dos,
                          const char *dst_dos,
                          int fail_if_exists,
                          uk_pe_nt_progress_cb cb, void *data,
                          volatile int *cancel_flag,
                          int open_source_for_write16,
                          int restartable21,
                          uint32_t *win_error) {
    uint32_t dummy_err;
    if (!win_error) win_error = &dummy_err;
    *win_error = 87;
    char src_host[UK_NTO_PATH_MAX], dst_host[UK_NTO_PATH_MAX];
    if (!translate_pair10(src_dos, dst_dos, src_host, dst_host,
                          sizeof src_host, win_error))
        return 0;
    struct stat sst, dst_st;
    if (stat(src_host, &sst) < 0) {
        *win_error = errno == ENOTDIR ? 267 : 2;
        g_move_copy_refused++;
        return 0;
    }
    if (S_ISDIR(sst.st_mode)) {
        *win_error = 5;
        g_move_copy_refused++;
        return 0;
    }
    int dst_existed = lstat(dst_host, &dst_st) == 0;
    if ((dst_existed && fail_if_exists) ||
        (dst_existed && S_ISDIR(dst_st.st_mode))) {
        *win_error = dst_existed && fail_if_exists ? 80 : 5;
        g_move_copy_refused++;
        return 0;
    }
    if ((dst_existed && host_is_open10(dst_host)) ||
        !strcmp(src_host, dst_host)) {
        *win_error = 32;
        g_move_copy_refused++;
        return 0;
    }
    /* phase16 OPEN_SOURCE_FOR_WRITE: 源写访问真请求 */
    int in = open(src_host, open_source_for_write16
                                ? O_RDWR : O_RDONLY);
    if (in < 0) {
        *win_error = errno_to_win10(errno);
        g_move_copy_refused++;
        return 0;
    }
    uint64_t total = (uint64_t)sst.st_size, done = 0;
    int quiet = 0, cancelled = 0, bad = 0;
    /* phase21 RESTARTABLE: an existing regular destination
     * no longer than the source whose bytes match the source
     * prefix exactly resumes from its length; anything else
     * restarts from zero (truncating, the plain face). */
    uint64_t resume21 = 0;
    if (restartable21 && dst_existed &&
        S_ISREG(dst_st.st_mode) && dst_st.st_size > 0 &&
        (uint64_t)dst_st.st_size <= total) {
        int chk = open(dst_host, O_RDONLY);
        if (chk >= 0) {
            uint64_t left = (uint64_t)dst_st.st_size;
            int match21 = 1;
            char b1[8192], b2[8192];
            while (left > 0 && match21) {
                size_t want = left > sizeof b1
                    ? sizeof b1 : (size_t)left;
                ssize_t r1 = read(in, b1, want);
                ssize_t r2 = read(chk, b2, want);
                if (r1 != (ssize_t)want ||
                    r2 != (ssize_t)want ||
                    memcmp(b1, b2, want))
                    match21 = 0;
                else
                    left -= want;
            }
            close(chk);
            if (match21)
                resume21 = (uint64_t)dst_st.st_size;
        }
        lseek(in, 0, SEEK_SET);
    }
    done = resume21;
    if (cancel_flag && *cancel_flag) {
        /* phase14 预置位: 目标不触碰、回调零次 */
        close(in);
        *win_error = 1235;
        g_progress_cancels++;
        g_move_copy_refused++;
        return 0;
    }
    {
        /* STREAM_SWITCH 先于打开目标: 此处 cancel 不触碰
         * 目标 (既存目标内容保留)。 */
        uint32_t pr0 = progress_call13(
            cb, total, done, UK_PE_NT_PROGRESS_STREAM_SWITCH,
            data, &quiet);
        if (pr0 == UK_PE_NT_PROGRESS_CANCEL ||
            pr0 == UK_PE_NT_PROGRESS_STOP) {
            close(in);
            *win_error = 1235;
            g_progress_cancels++;
            g_move_copy_refused++;
            return 0;
        }
    }
    if (cancel_flag && *cancel_flag) {
        /* phase14: STREAM_SWITCH 回调内置位, 目标仍不触碰 */
        close(in);
        *win_error = 1235;
        g_progress_cancels++;
        g_move_copy_refused++;
        return 0;
    }
    int out = open(dst_host,
                   resume21 ? (O_WRONLY | O_CREAT)
                            : (O_WRONLY | O_CREAT | O_TRUNC),
                   (mode_t)(sst.st_mode & 0777));
    if (out >= 0 && resume21) {
        lseek(in, (off_t)resume21, SEEK_SET);
        lseek(out, (off_t)resume21, SEEK_SET);
        g_copy_resumes21++;
    }
    if (out < 0) {
        *win_error = errno_to_win10(errno);
        close(in);
        g_move_copy_refused++;
        return 0;
    }
    char buf[8192];
    ssize_t r = 0;
    while (!cancelled && !bad &&
           (r = read(in, buf, sizeof buf)) > 0) {
        ssize_t off = 0;
        while (off < r) {
            ssize_t w = write(out, buf + off, (size_t)(r - off));
            if (w <= 0) { bad = 1; break; }
            off += w;
        }
        if (bad) break;
        done += (uint64_t)r;
        uint32_t pr = progress_call13(
            cb, total, done,
            UK_PE_NT_PROGRESS_CHUNK_FINISHED, data, &quiet);
        if (pr == UK_PE_NT_PROGRESS_CANCEL ||
            pr == UK_PE_NT_PROGRESS_STOP)
            cancelled = 1;
        /* phase14: 回调内置位/别线程置位, QUIET 亦生效 */
        if (cancel_flag && *cancel_flag)
            cancelled = 1;
    }
    if (!cancelled && r < 0) bad = 1;
    /* phase22 source-change fingerprint: recheck the
     * source dev/ino/size/mtime captured in sst against
     * both the open fd (in-place mutation) and the path
     * (rename replacement); a changed source fails loudly
     * through the bad path instead of silently delivering
     * a torn copy. */
    if (!cancelled && !bad) {
        struct stat fst22, pst22;
        if (fstat(in, &fst22) < 0 || stat(src_host, &pst22) < 0 ||
            fst22.st_dev != sst.st_dev ||
            fst22.st_ino != sst.st_ino ||
            fst22.st_size != sst.st_size ||
            fst22.st_mtim.tv_sec != sst.st_mtim.tv_sec ||
            fst22.st_mtim.tv_nsec != sst.st_mtim.tv_nsec ||
            pst22.st_dev != sst.st_dev ||
            pst22.st_ino != sst.st_ino ||
            pst22.st_size != sst.st_size ||
            pst22.st_mtim.tv_sec != sst.st_mtim.tv_sec ||
            pst22.st_mtim.tv_nsec != sst.st_mtim.tv_nsec) {
            bad = 1;
            g_copy_srcchg22++;
        }
    }
    if (!cancelled && !bad &&
        fchmod(out, (mode_t)(sst.st_mode & 0777)) < 0)
        bad = 1;
    if (!cancelled && !bad && fsync(out) < 0) bad = 1;
    close(in);
    if (close(out) < 0 && !cancelled) bad = 1;
    if (cancelled) {
        if (!dst_existed && !restartable21) unlink(dst_host);
        if (restartable21) g_copy_kept21++;
        *win_error = 1235; /* ERROR_REQUEST_ABORTED */
        g_progress_cancels++;
        g_move_copy_refused++;
        return 0;
    }
    if (bad) {
        if (!dst_existed && !restartable21) unlink(dst_host);
        if (restartable21) g_copy_kept21++;
        *win_error = 5;
        g_move_copy_refused++;
        return 0;
    }
    sync_dst_to_native10(dst_dos, dst_host);
    *win_error = 0;
    g_copies++;
    return 1;
}

int uk_pe_nt_move_file_ex(const char *src_dos,
                          const char *dst_dos, uint32_t flags,
                          uk_pe_nt_progress_cb cb, void *data,
                          uint32_t *win_error) {
    uint32_t dummy_err;
    if (!win_error) win_error = &dummy_err;
    *win_error = 87;
    if (!g_ntb.ready || !src_dos || !dst_dos) {
        g_move_copy_refused++;
        return 0;
    }
    char src_host[UK_NTO_PATH_MAX];
    if (!uk_pe_nt_translate_path(src_dos, src_host,
                                 sizeof src_host, win_error)) {
        g_move_copy_refused++;
        return 0;
    }
    struct stat sst;
    uint64_t total = 0;
    if (stat(src_host, &sst) == 0 && !S_ISDIR(sst.st_mode))
        total = (uint64_t)sst.st_size;
    int quiet = 0;
    uint32_t pr = progress_call13(
        cb, total, 0, UK_PE_NT_PROGRESS_STREAM_SWITCH,
        data, &quiet);
    if (pr == UK_PE_NT_PROGRESS_CANCEL ||
        pr == UK_PE_NT_PROGRESS_STOP) {
        *win_error = 1235;
        g_progress_cancels++;
        g_move_copy_refused++;
        return 0;
    }
    if (!uk_pe_nt_move_file(src_dos, dst_dos, flags, win_error))
        return 0;
    /* rename 已完成: 终局回调的 cancel 返回忽略 (登记) */
    progress_call13(cb, total, total,
                    UK_PE_NT_PROGRESS_CHUNK_FINISHED,
                    data, &quiet);
    *win_error = 0;
    return 1;
}

void uk_pe_nt_progress_stats(long *callbacks, long *cancels) {
    if (callbacks) *callbacks = g_progress_callbacks;
    if (cancels) *cancels = g_progress_cancels;
}

/* ---- phase14 CopyFileEx cancel flag + Find 通配展开 ---- */
int uk_pe_nt_copy_file_ex(const char *src_dos,
                          const char *dst_dos,
                          int fail_if_exists,
                          uk_pe_nt_progress_cb cb, void *data,
                          uint32_t *win_error) {
    return copy_file_ex_impl14(src_dos, dst_dos, fail_if_exists,
                               cb, data, NULL, 0, 0, win_error);
}
int uk_pe_nt_copy_file_ex2(const char *src_dos,
                           const char *dst_dos,
                           int fail_if_exists,
                           uk_pe_nt_progress_cb cb, void *data,
                           volatile int *cancel_flag,
                           uint32_t *win_error) {
    return copy_file_ex_impl14(src_dos, dst_dos, fail_if_exists,
                               cb, data, cancel_flag, 0, 0,
                               win_error);
}

#define UK_PE_NT_FIND_MAX14 256
typedef struct { char *dos; uint32_t attrs; } find_ent14;
static struct { int in_use; find_ent14 *ents; int n, idx;
                int bare; /* phase15: 裸名形 */ }
    g_find14[16];

static int find_lower14(int c) {
    return (c >= 'A' && c <= 'Z') ? c + 32 : c;
}
/* Win32 通配匹配: * ? 大小写不敏感 ASCII; *.* 匹配全部
 * (含无扩展名, DOS 口径)。迭代回溯, 无递归。 */
static int find_match14(const char *pat, const char *name) {
    if (!strcmp(pat, "*.*") || !strcmp(pat, "*")) return 1;
    /* phase15 DOS 余形 *. / a*. 只匹配无扩展名条目;
     * phase16 泛化字面尾点: 分量以尾点 (可多个) 结尾且
     * 尾点前无其它点时, 只匹配无扩展名条目, 去尾点后
     * 按普通通配/字面继续匹配 (foo. / a?. / subA.)。 */
    size_t plen15 = strlen(pat);
    if (plen15 >= 2 && pat[plen15 - 1] == '.') {
        size_t base16 = plen15;
        while (base16 > 0 && pat[base16 - 1] == '.') base16--;
        if (base16 > 0 && !memchr(pat, '.', base16)) {
            if (strchr(name, '.')) return 0;
            char pat2[256];
            if (base16 >= sizeof pat2) return 0;
            memcpy(pat2, pat, base16);
            pat2[base16] = 0;
            return find_match14(pat2, name);
        }
    }
    const char *star = NULL, *retry = NULL;
    while (*name) {
        if (*pat == '*') { star = pat++; retry = name; }
        else if (*pat == '?' ||
                 find_lower14((unsigned char)*pat) ==
                     find_lower14((unsigned char)*name)) {
            pat++; name++;
        } else if (star) { pat = star + 1; name = ++retry; }
        else return 0;
    }
    while (*pat == '*') pat++;
    return *pat == 0;
}
static int find_has_wild14(const char *s) {
    return strchr(s, '*') || strchr(s, '?');
}
/* phase16 字面尾点分量须走目录扫描匹配 (宿主路径 foo.
 * 本身不存在), 同 find_match14 尾点口径。 */
static int find_trailing_dot16(const char *s) {
    size_t len = strlen(s);
    if (len < 2 || s[len - 1] != '.') return 0;
    size_t base = len;
    while (base > 0 && s[base - 1] == '.') base--;
    return base > 0 && !memchr(s, '.', base);
}
static void find_join14(char *out, size_t cap, const char *base,
                        const char *comp, char sep) {
    size_t bl = strlen(base);
    if (bl && (base[bl - 1] == sep ||
               (sep == '/' && base[bl - 1] == '\\')))
        snprintf(out, cap, "%s%s", base, comp);
    else
        snprintf(out, cap, "%s%c%s", base, sep, comp);
}
typedef struct { char host[UK_NTO_PATH_MAX]; char dos[512]; }
    find_cur14;
static int find_cmp14(const void *a, const void *b) {
    return strcmp(((const find_ent14 *)a)->dos,
                  ((const find_ent14 *)b)->dos);
}

/* phase15: 裸名 = DOS 全路径末分量 (点项原样)。 */
static const char *find_bare15(const char *dos) {
    const char *bs = strrchr(dos, '\\');
    return bs ? bs + 1 : dos;
}
/* phase19: phase18 8.3 别名面在文件后段定义, Find
 * MATCH_SHORT 先声明后用 (同源别名口径)。 */
static void short_alias18(const char *name,
                          char (*sibs)[256], int nsib,
                          char *out, size_t cap);
static int short_collect18(const char *host_dir,
                           char (*sibs)[256]);
static int find_first_impl15(const char *pattern_dos,
                             uint32_t flags,
                             char *name_out, size_t cap,
                             uint32_t *attrs_out,
                             uint64_t *find_handle,
                             uint32_t *win_error) {
    uint32_t dummy_err;
    if (!win_error) win_error = &dummy_err;
    *win_error = 87;
    if (find_handle) *find_handle = 0;
    if (!g_ntb.ready || !pattern_dos || !*pattern_dos ||
        !name_out || !cap || !find_handle ||
        (flags & ~(UK_PE_NT_FIND_BARE_NAME |
                   UK_PE_NT_FIND_DOT_ENTRIES |
                   UK_PE_NT_FIND_MATCH_SHORT |
                   UK_PE_NT_FIND_ECHO_SHORT)) ||
        /* phase22: ECHO_SHORT without MATCH_SHORT is loud */
        ((flags & UK_PE_NT_FIND_ECHO_SHORT) &&
         !(flags & UK_PE_NT_FIND_MATCH_SHORT))) {
        g_find_refused++;
        return 0;
    }
    char dos[512] = {0};
    if (dos_normalize(pattern_dos, dos, sizeof dos) != 0 ||
        dos[1] != ':' ||
        (dos[0] != 'C' && dos[0] != 'c')) {
        /* 异盘不剥盘符: 同其余路径面响亮拒绝 */
        *win_error = dos[1] == ':' ? 2 : 87;
        g_find_refused++;
        return 0;
    }
    /* 分量切分 (\\ 与 / 均分隔; . 与 .. 响亮拒绝防越卷) */
    char comps[32][256];
    int ncomp = 0;
    const char *p = dos + 2;
    while (*p) {
        while (*p == '\\' || *p == '/') p++;
        if (!*p) break;
        const char *e = p;
        while (*e && *e != '\\' && *e != '/') e++;
        size_t len = (size_t)(e - p);
        if (ncomp >= 32 || len == 0 || len >= 256 ||
            (len == 1 && p[0] == '.') ||
            (len == 2 && p[0] == '.' && p[1] == '.')) {
            g_find_refused++;
            return 0;
        }
        memcpy(comps[ncomp], p, len);
        comps[ncomp][len] = 0;
        ncomp++;
        p = e;
    }
    if (ncomp == 0) { g_find_refused++; return 0; }
    char root_host[UK_NTO_PATH_MAX];
    if (!uk_pe_nt_translate_path("C:\\", root_host,
                                 sizeof root_host, win_error)) {
        g_find_refused++;
        return 0;
    }
    static find_cur14 cur[UK_PE_NT_FIND_MAX14];
    static find_cur14 nxt[UK_PE_NT_FIND_MAX14];
    int ncur = 1, saw_wild = 0, literal_missing = 0;
    snprintf(cur[0].host, sizeof cur[0].host, "%s", root_host);
    snprintf(cur[0].dos, sizeof cur[0].dos, "C:");
    for (int ci = 0; ci < ncomp && ncur > 0; ci++) {
        int last = ci == ncomp - 1;
        int wild = find_has_wild14(comps[ci]) ||
                   find_trailing_dot16(comps[ci]) ||
                   (flags & UK_PE_NT_FIND_MATCH_SHORT);
        if (wild) saw_wild = 1;
        int nnxt = 0;
        for (int i = 0; i < ncur; i++) {
            if (!wild) {
                if (nnxt >= UK_PE_NT_FIND_MAX14) break;
                find_join14(nxt[nnxt].host,
                            sizeof nxt[nnxt].host,
                            cur[i].host, comps[ci], '/');
                find_join14(nxt[nnxt].dos,
                            sizeof nxt[nnxt].dos,
                            cur[i].dos, comps[ci], '\\');
                struct stat st;
                if (stat(nxt[nnxt].host, &st) < 0 ||
                    (!last && !S_ISDIR(st.st_mode))) {
                    if (!saw_wild) literal_missing = 1;
                    continue;
                }
                nnxt++;
            } else {
                /* phase19 MATCH_SHORT: sibling set first so
                 * each entry's 8.3 alias is the phase18
                 * same-source alias; a component matches the
                 * long name or the alias. */
                static char sibs19[512][256];
                int nsib19 = -1;
                if (flags & UK_PE_NT_FIND_MATCH_SHORT)
                    nsib19 = short_collect18(cur[i].host,
                                             sibs19);
                DIR *d = opendir(cur[i].host);
                if (!d) continue;
                struct dirent *de;
                while ((de = readdir(d)) != NULL &&
                       nnxt < UK_PE_NT_FIND_MAX14) {
                    if (!strcmp(de->d_name, ".") ||
                        !strcmp(de->d_name, ".."))
                        continue;
                    const char *echo22 = de->d_name;
                    char alias22[64];
                    if (!find_match14(comps[ci], de->d_name)) {
                        int alias_hit19 = 0;
                        if (nsib19 >= 0) {
                            short_alias18(de->d_name, sibs19,
                                          nsib19, alias22,
                                          sizeof alias22);
                            alias_hit19 = find_match14(
                                comps[ci], alias22);
                        }
                        if (!alias_hit19) continue;
                        /* phase22 ECHO_SHORT: matched only
                         * through the alias, echo it; a
                         * long-name hit echoes the long
                         * name (echo22 stays d_name). */
                        if (flags & UK_PE_NT_FIND_ECHO_SHORT)
                            echo22 = alias22;
                    }
                    find_join14(nxt[nnxt].host,
                                sizeof nxt[nnxt].host,
                                cur[i].host, de->d_name, '/');
                    find_join14(nxt[nnxt].dos,
                                sizeof nxt[nnxt].dos,
                                cur[i].dos, echo22, '\\');
                    struct stat st;
                    if (stat(nxt[nnxt].host, &st) < 0 ||
                        (!last && !S_ISDIR(st.st_mode)))
                        continue;
                    nnxt++;
                }
                closedir(d);
            }
        }
        memcpy(cur, nxt, sizeof(find_cur14) * (size_t)nnxt);
        ncur = nnxt;
    }
    /* phase15 点项: 末分量 * 或 *.*、目录分量无通配且该
     * 目录真存在时回 . 与 .. (空目录亦回, 同 Win32);
     * 目录通配多目录点项归属不明, 不造 (登记)。
     * phase20: DOT_ENTRIES+MATCH_SHORT 时目录分量按长名
     * 或 8.3 别名扫描解析 (同 phase19 同源别名), 恰解析
     * 到一个真目录才造点项 (别名目录面); 解析到零个或
     * 多个目录不造。无 MATCH_SHORT 时旧面逐字不变。 */
    int want_dots15 = 0;
    if ((flags & UK_PE_NT_FIND_DOT_ENTRIES) &&
        (!strcmp(comps[ncomp - 1], "*") ||
         !strcmp(comps[ncomp - 1], "*.*"))) {
        if (flags & UK_PE_NT_FIND_MATCH_SHORT) {
            static char dirs20[8][UK_NTO_PATH_MAX];
            static char ndirs20[8][UK_NTO_PATH_MAX];
            int ndir20 = 1, over20 = 0;
            snprintf(dirs20[0], sizeof dirs20[0], "%s",
                     root_host);
            for (int ci = 0; ci + 1 < ncomp && ndir20 > 0;
                 ci++) {
                int nn20 = 0;
                for (int i = 0; i < ndir20; i++) {
                    static char sibs20[512][256];
                    int nsib20 = short_collect18(dirs20[i],
                                                 sibs20);
                    DIR *d20 = opendir(dirs20[i]);
                    if (!d20) continue;
                    struct dirent *de20;
                    while ((de20 = readdir(d20)) != NULL) {
                        if (!strcmp(de20->d_name, ".") ||
                            !strcmp(de20->d_name, ".."))
                            continue;
                        if (!find_match14(comps[ci],
                                          de20->d_name)) {
                            int alias_hit20 = 0;
                            if (nsib20 >= 0) {
                                char alias20[64];
                                short_alias18(
                                    de20->d_name, sibs20,
                                    nsib20, alias20,
                                    sizeof alias20);
                                alias_hit20 = find_match14(
                                    comps[ci], alias20);
                            }
                            if (!alias_hit20) continue;
                        }
                        char cand20[UK_NTO_PATH_MAX];
                        find_join14(cand20, sizeof cand20,
                                    dirs20[i], de20->d_name,
                                    '/');
                        struct stat cst20;
                        if (stat(cand20, &cst20) < 0 ||
                            !S_ISDIR(cst20.st_mode))
                            continue;
                        int dup20 = 0;
                        for (int j = 0; j < nn20; j++)
                            if (!strcmp(ndirs20[j], cand20))
                                dup20 = 1;
                        if (dup20) continue;
                        if (nn20 >= 8) { over20 = 1; break; }
                        snprintf(ndirs20[nn20],
                                 sizeof ndirs20[nn20], "%s",
                                 cand20);
                        nn20++;
                    }
                    closedir(d20);
                    if (over20) break;
                }
                memcpy(dirs20, ndirs20,
                       sizeof dirs20[0] * (size_t)nn20);
                ndir20 = nn20;
            }
            if (!over20 && ndir20 == 1) want_dots15 = 1;
        } else {
            int dir_wild15 = 0;
            char dir_host15[UK_NTO_PATH_MAX];
            snprintf(dir_host15, sizeof dir_host15, "%s",
                     root_host);
            for (int ci = 0; ci + 1 < ncomp; ci++) {
                if (find_has_wild14(comps[ci]))
                    dir_wild15 = 1;
                char joined15[UK_NTO_PATH_MAX];
                find_join14(joined15, sizeof joined15,
                            dir_host15, comps[ci], '/');
                snprintf(dir_host15, sizeof dir_host15, "%s",
                         joined15);
            }
            struct stat dst15;
            if (!dir_wild15 &&
                stat(dir_host15, &dst15) == 0 &&
                S_ISDIR(dst15.st_mode))
                want_dots15 = 1;
        }
    }
    if (ncur == 0 && !want_dots15) {
        *win_error = literal_missing ? 3 : 2;
        g_find_refused++;
        return 0;
    }
    int slot = -1;
    for (int i = 0; i < 16; i++)
        if (!g_find14[i].in_use) { slot = i; break; }
    if (slot < 0) {
        *win_error = 4; /* ERROR_TOO_MANY_OPEN_FILES */
        g_find_refused++;
        return 0;
    }
    int ndots15 = want_dots15 ? 2 : 0;
    find_ent14 *ents = calloc((size_t)(ncur + ndots15),
                               sizeof *ents);
    if (!ents) { *win_error = 8; g_find_refused++; return 0; }
    int n = 0;
    if (want_dots15) {
        ents[0].dos = strdup(".");
        ents[1].dos = strdup("..");
        ents[0].attrs = ents[1].attrs = 0x10;
        if (!ents[0].dos || !ents[1].dos) {
            free(ents[0].dos); free(ents[1].dos); free(ents);
            *win_error = 8; g_find_refused++; return 0;
        }
        n = 2;
    }
    for (int i = 0; i < ncur; i++) {
        struct stat st;
        ents[n].dos = strdup(cur[i].dos);
        if (!ents[n].dos) break;
        ents[n].attrs =
            stat(cur[i].host, &st) == 0 && S_ISDIR(st.st_mode)
                ? 0x10 : 0x80;
        n++;
    }
    if (n == 0) {
        free(ents);
        *win_error = 8;
        g_find_refused++;
        return 0;
    }
    /* 点项恒居首不参与排序; 其余字典序去重同 phase14 */
    qsort(ents + ndots15, (size_t)(n - ndots15), sizeof *ents,
          find_cmp14);
    int w = ndots15 + 1; /* 去重 (同目录通配展开可重达) */
    if (n == ndots15) w = n;
    for (int i = ndots15 + 1; i < n; i++) {
        if (!strcmp(ents[i].dos, ents[w - 1].dos)) {
            free(ents[i].dos);
            continue;
        }
        ents[w++] = ents[i];
    }
    n = w;
    const char *first15 = (flags & UK_PE_NT_FIND_BARE_NAME)
        ? find_bare15(ents[0].dos) : ents[0].dos;
    if (cap <= strlen(first15)) {
        for (int i = 0; i < n; i++) free(ents[i].dos);
        free(ents);
        *win_error = 122; /* ERROR_INSUFFICIENT_BUFFER */
        g_find_refused++;
        return 0;
    }
    g_find14[slot].in_use = 1;
    g_find14[slot].ents = ents;
    g_find14[slot].n = n;
    g_find14[slot].idx = 1;
    g_find14[slot].bare =
        (flags & UK_PE_NT_FIND_BARE_NAME) ? 1 : 0;
    snprintf(name_out, cap, "%s", first15);
    if (attrs_out) *attrs_out = ents[0].attrs;
    *find_handle = (uint64_t)(slot + 1);
    *win_error = 0;
    g_finds++;
    return 1;
}

int uk_pe_nt_find_next(uint64_t find_handle,
                       char *name_out, size_t cap,
                       uint32_t *attrs_out,
                       uint32_t *win_error) {
    uint32_t dummy_err;
    if (!win_error) win_error = &dummy_err;
    *win_error = 6; /* ERROR_INVALID_HANDLE */
    if (!g_ntb.ready || !name_out || !cap ||
        find_handle < 1 || find_handle > 16 ||
        !g_find14[find_handle - 1].in_use) {
        g_find_refused++;
        return 0;
    }
    int slot = (int)find_handle - 1;
    if (g_find14[slot].idx >= g_find14[slot].n) {
        *win_error = 18; /* ERROR_NO_MORE_FILES */
        return 0;
    }
    find_ent14 *e = &g_find14[slot].ents[g_find14[slot].idx];
    const char *shown15 = g_find14[slot].bare
        ? find_bare15(e->dos) : e->dos;
    if (cap <= strlen(shown15)) {
        *win_error = 122;
        g_find_refused++;
        return 0;
    }
    snprintf(name_out, cap, "%s", shown15);
    if (attrs_out) *attrs_out = e->attrs;
    g_find14[slot].idx++;
    *win_error = 0;
    return 1;
}

int uk_pe_nt_find_close(uint64_t find_handle) {
    if (find_handle < 1 || find_handle > 16 ||
        !g_find14[find_handle - 1].in_use)
        return 0;
    int slot = (int)find_handle - 1;
    for (int i = 0; i < g_find14[slot].n; i++)
        free(g_find14[slot].ents[i].dos);
    free(g_find14[slot].ents);
    memset(&g_find14[slot], 0, sizeof g_find14[slot]);
    return 1;
}

void uk_pe_nt_find_stats(long *finds, long *refused) {
    if (finds) *finds = g_finds;
    if (refused) *refused = g_find_refused;
}

/* phase15: phase14 面为 flags=0 包装, 行为逐字不变。 */
int uk_pe_nt_find_first(const char *pattern_dos,
                        char *name_out, size_t cap,
                        uint32_t *attrs_out,
                        uint64_t *find_handle,
                        uint32_t *win_error) {
    return find_first_impl15(pattern_dos, 0, name_out, cap,
                             attrs_out, find_handle, win_error);
}
int uk_pe_nt_find_first_ex(const char *pattern_dos,
                           uint32_t flags,
                           char *name_out, size_t cap,
                           uint32_t *attrs_out,
                           uint64_t *find_handle,
                           uint32_t *win_error) {
    return find_first_impl15(pattern_dos, flags, name_out, cap,
                             attrs_out, find_handle, win_error);
}

/* ---- phase16 CopyFileEx flags face ---- */
int uk_pe_nt_copy_file_ex3(const char *src_dos,
                           const char *dst_dos,
                           uint32_t flags,
                           uk_pe_nt_progress_cb cb, void *data,
                           volatile int *cancel_flag,
                           uint32_t *win_error) {
    uint32_t dummy_err;
    if (!win_error) win_error = &dummy_err;
    *win_error = 87;
    if (!g_ntb.ready || !src_dos || !dst_dos) {
        g_move_copy_refused++;
        return 0;
    }
    const uint32_t known16 = UK_PE_NT_COPY_FAIL_IF_EXISTS |
        UK_PE_NT_COPY_RESTARTABLE |
        UK_PE_NT_COPY_OPEN_SOURCE_FOR_WRITE |
        UK_PE_NT_COPY_ALLOW_DECRYPTED_DESTINATION |
        UK_PE_NT_COPY_SYMLINK;
    if (flags & ~known16) {
        /* NO_BUFFERING / unknown: loud, the destination is
         * never touched (RESTARTABLE landed phase21) */
        g_copy_flag_refused16++;
        g_move_copy_refused++;
        return 0;
    }
    int fail_if_exists =
        (flags & UK_PE_NT_COPY_FAIL_IF_EXISTS) != 0;
    if (flags & UK_PE_NT_COPY_SYMLINK) {
        char src_host[UK_NTO_PATH_MAX], dst_host[UK_NTO_PATH_MAX];
        if (!translate_pair10(src_dos, dst_dos, src_host,
                              dst_host, sizeof src_host,
                              win_error))
            return 0;
        struct stat lst;
        if (lstat(src_host, &lst) < 0) {
            *win_error = errno == ENOTDIR ? 267 : 2;
            g_move_copy_refused++;
            return 0;
        }
        if (S_ISLNK(lst.st_mode)) {
            char target[UK_NTO_PATH_MAX];
            ssize_t tl = readlink(src_host, target,
                                  sizeof target - 1);
            if (tl < 0) {
                *win_error = errno_to_win10(errno);
                g_move_copy_refused++;
                return 0;
            }
            target[tl] = 0;
            struct stat dst_st;
            int dst_existed = lstat(dst_host, &dst_st) == 0;
            if (dst_existed && fail_if_exists) {
                *win_error = 80;
                g_move_copy_refused++;
                return 0;
            }
            if (dst_existed && S_ISDIR(dst_st.st_mode)) {
                *win_error = 5;
                g_move_copy_refused++;
                return 0;
            }
            if (!strcmp(src_host, dst_host) ||
                (dst_existed && host_is_open10(dst_host))) {
                *win_error = 32;
                g_move_copy_refused++;
                return 0;
            }
            if (cancel_flag && *cancel_flag) {
                *win_error = 1235;
                g_progress_cancels++;
                g_move_copy_refused++;
                return 0;
            }
            int quiet = 0;
            uint32_t pr0 = progress_call13(
                cb, (uint64_t)tl, 0,
                UK_PE_NT_PROGRESS_STREAM_SWITCH, data, &quiet);
            if (pr0 == UK_PE_NT_PROGRESS_CANCEL ||
                pr0 == UK_PE_NT_PROGRESS_STOP ||
                (cancel_flag && *cancel_flag)) {
                *win_error = 1235;
                g_progress_cancels++;
                g_move_copy_refused++;
                return 0;
            }
            if (dst_existed && unlink(dst_host) < 0) {
                *win_error = errno_to_win10(errno);
                g_move_copy_refused++;
                return 0;
            }
            if (symlink(target, dst_host) < 0) {
                *win_error = errno_to_win10(errno);
                g_move_copy_refused++;
                return 0;
            }
            progress_call13(cb, (uint64_t)tl, (uint64_t)tl,
                            UK_PE_NT_PROGRESS_CHUNK_FINISHED,
                            data, &quiet);
            /* Native 店无链接模型, 不同步 (写穿会经链接
             * 截断目标文件); 链接只落 rootfs 登记。 */
            *win_error = 0;
            g_copies++;
            g_copy_symlink16++;
            return 1;
        }
        /* COPY_SYMLINK on a non-link source copies the file
         * itself, same as the plain face */
    }
    return copy_file_ex_impl14(
        src_dos, dst_dos, fail_if_exists, cb, data, cancel_flag,
        (flags & UK_PE_NT_COPY_OPEN_SOURCE_FOR_WRITE) != 0,
        (flags & UK_PE_NT_COPY_RESTARTABLE) != 0,
        win_error);
}
void uk_pe_nt_copy_flags_stats(long *symlink_copies,
                               long *flag_refused) {
    if (symlink_copies) *symlink_copies = g_copy_symlink16;
    if (flag_refused) *flag_refused = g_copy_flag_refused16;
}
void uk_pe_nt_copy_restartable_stats(long *resumes,
                                     long *kept_partials) {
    if (resumes) *resumes = g_copy_resumes21;
    if (kept_partials) *kept_partials = g_copy_kept21;
}
void uk_pe_nt_copy_source_changed_stats(long *changed) {
    if (changed) *changed = g_copy_srcchg22;
}

/* ---- phase18 Find 8.3 alternate names ---- */
static long g_short18_ok;
static long g_short18_refused;
#define UK_PE_NT_SHORT_SIB18 512
static int short_upper18(int c) {
    return (c >= 'a' && c <= 'z') ? c - 32 : c;
}
static int short_conformant_char18(int c) {
    if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
        return 1;
    return strchr("$%'-_@~`!(){}^#&", c) != NULL;
}
/* Split at the last dot that is neither leading nor the
 * whole name; a trailing dot means an empty extension. */
static void short_split18(const char *name, char *base,
                          size_t bcap, char *ext, size_t ecap) {
    const char *dot = strrchr(name, '.');
    if (!dot || dot == name) {
        snprintf(base, bcap, "%s", name);
        ext[0] = 0;
        return;
    }
    size_t bl = (size_t)(dot - name);
    if (bl >= bcap) bl = bcap - 1;
    memcpy(base, name, bl);
    base[bl] = 0;
    snprintf(ext, ecap, "%s", dot + 1);
}
static int short_is_conformant18(const char *name) {
    char base[256], ext[256];
    short_split18(name, base, sizeof base, ext, sizeof ext);
    size_t bl = strlen(base), el = strlen(ext);
    if (bl == 0 || bl > 8 || el > 3) return 0;
    for (size_t i = 0; i < bl; i++)
        if (!short_conformant_char18((unsigned char)base[i]))
            return 0;
    for (size_t i = 0; i < el; i++)
        if (!short_conformant_char18((unsigned char)ext[i]))
            return 0;
    return 1;
}
/* Cleaned alias family: prefix = first 6 cleaned base
 * characters, ext = first 3 cleaned extension characters. */
static void short_family18(const char *name, char *prefix,
                           size_t pcap, char *ext, size_t ecap) {
    char base[256], raw_ext[256], cleaned[256];
    short_split18(name, base, sizeof base,
                  raw_ext, sizeof raw_ext);
    size_t w = 0;
    for (size_t i = 0; base[i] && w + 1 < sizeof cleaned; i++) {
        unsigned char c = (unsigned char)base[i];
        if (c == ' ' || c == '.') continue;
        c = (unsigned char)short_upper18(c);
        cleaned[w++] = short_conformant_char18(c)
            ? (char)c : '_';
    }
    cleaned[w] = 0;
    if (!w) snprintf(cleaned, sizeof cleaned, "_");
    snprintf(prefix, pcap, "%.6s", cleaned);
    w = 0;
    for (size_t i = 0; raw_ext[i] && w < 3 && w + 1 < ecap;
         i++) {
        unsigned char c = (unsigned char)raw_ext[i];
        if (c == ' ' || c == '.') continue;
        c = (unsigned char)short_upper18(c);
        ext[w++] = short_conformant_char18(c) ? (char)c : '_';
    }
    ext[w] = 0;
}
static int short_ieq18(const char *a, const char *b) {
    while (*a && *b) {
        if (short_upper18((unsigned char)*a) !=
            short_upper18((unsigned char)*b))
            return 0;
        a++; b++;
    }
    return *a == *b;
}
static int short_cmp18(const void *a, const void *b) {
    return strcmp((const char *)a, (const char *)b);
}
/* Alias of name among its siblings (sorted in place).
 * Conformant names answer themselves; otherwise ~N follows
 * sorted order inside the same family, skipping candidates
 * that collide with a conformant sibling name. */
static void short_alias18(const char *name,
                          char (*sibs)[256], int nsib,
                          char *out, size_t cap) {
    if (short_is_conformant18(name)) {
        snprintf(out, cap, "%s", name);
        return;
    }
    char prefix[16], ext[8];
    short_family18(name, prefix, sizeof prefix,
                   ext, sizeof ext);
    qsort(sibs, (size_t)nsib, sizeof sibs[0], short_cmp18);
    long next_n = 1, my_n = 1;
    for (int i = 0; i < nsib; i++) {
        if (short_is_conformant18(sibs[i])) continue;
        char p2[16], e2[8];
        short_family18(sibs[i], p2, sizeof p2, e2, sizeof e2);
        if (strcmp(p2, prefix) || strcmp(e2, ext)) continue;
        for (;;) {
            char cand[32];
            if (ext[0])
                snprintf(cand, sizeof cand, "%s~%ld.%s",
                         prefix, next_n, ext);
            else
                snprintf(cand, sizeof cand, "%s~%ld",
                         prefix, next_n);
            int clash = 0;
            for (int j = 0; j < nsib; j++)
                if (short_is_conformant18(sibs[j]) &&
                    short_ieq18(cand, sibs[j]))
                    clash = 1;
            if (!clash) break;
            next_n++;
        }
        if (!strcmp(sibs[i], name)) { my_n = next_n; break; }
        next_n++;
    }
    if (ext[0])
        snprintf(out, cap, "%s~%ld.%s", prefix, my_n, ext);
    else
        snprintf(out, cap, "%s~%ld", prefix, my_n);
}
static int short_collect18(const char *host_dir,
                           char (*sibs)[256]) {
    DIR *d = opendir(host_dir);
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL &&
           n < UK_PE_NT_SHORT_SIB18) {
        if (!strcmp(de->d_name, ".") ||
            !strcmp(de->d_name, ".."))
            continue;
        snprintf(sibs[n], sizeof sibs[n], "%s", de->d_name);
        n++;
    }
    closedir(d);
    return n;
}
int uk_pe_nt_short_name(const char *dos_path,
                        char *short_out, size_t cap,
                        uint32_t *win_error) {
    uint32_t dummy_err;
    if (!win_error) win_error = &dummy_err;
    *win_error = 87;
    if (!g_ntb.ready || !dos_path || !short_out || !cap) {
        g_short18_refused++;
        return 0;
    }
    char host[UK_NTO_PATH_MAX];
    if (!uk_pe_nt_translate_path(dos_path, host, sizeof host,
                                 win_error)) {
        g_short18_refused++;
        return 0;
    }
    struct stat st;
    if (stat(host, &st) < 0) {
        *win_error = errno == ENOTDIR ? 3 : 2;
        g_short18_refused++;
        return 0;
    }
    char *slash = strrchr(host, '/');
    const char *base = slash ? slash + 1 : host;
    char parent[UK_NTO_PATH_MAX];
    if (slash && slash != host)
        snprintf(parent, sizeof parent, "%.*s",
                 (int)(slash - host), host);
    else
        snprintf(parent, sizeof parent, "%s", slash ? "/" : ".");
    static char sibs[UK_PE_NT_SHORT_SIB18][256];
    int nsib = short_collect18(parent, sibs);
    if (nsib < 0) {
        *win_error = 3;
        g_short18_refused++;
        return 0;
    }
    char alias[64];
    short_alias18(base, sibs, nsib, alias, sizeof alias);
    if (cap <= strlen(alias)) {
        *win_error = 122; /* ERROR_INSUFFICIENT_BUFFER */
        g_short18_refused++;
        return 0;
    }
    snprintf(short_out, cap, "%s", alias);
    *win_error = 0;
    g_short18_ok++;
    return 1;
}
int uk_pe_nt_resolve_short_name(const char *dir_dos,
                                const char *short_name,
                                char *long_out, size_t cap,
                                uint32_t *win_error) {
    uint32_t dummy_err;
    if (!win_error) win_error = &dummy_err;
    *win_error = 87;
    if (!g_ntb.ready || !dir_dos || !short_name ||
        !*short_name || !long_out || !cap ||
        strchr(short_name, '\\') || strchr(short_name, '/')) {
        g_short18_refused++;
        return 0;
    }
    char host[UK_NTO_PATH_MAX];
    if (!uk_pe_nt_translate_path(dir_dos, host, sizeof host,
                                 win_error)) {
        g_short18_refused++;
        return 0;
    }
    static char sibs[UK_PE_NT_SHORT_SIB18][256];
    int nsib = short_collect18(host, sibs);
    if (nsib < 0) {
        *win_error = 3;
        g_short18_refused++;
        return 0;
    }
    /* Sort once up front: short_alias18 re-sorts in place,
     * which is then a no-op and cannot skip a sibling. */
    qsort(sibs, (size_t)nsib, sizeof sibs[0], short_cmp18);
    for (int i = 0; i < nsib; i++) {
        char alias[64];
        char nm[256];
        snprintf(nm, sizeof nm, "%s", sibs[i]);
        short_alias18(nm, sibs, nsib, alias, sizeof alias);
        if (!short_ieq18(alias, short_name)) continue;
        if (cap <= strlen(nm)) {
            *win_error = 122;
            g_short18_refused++;
            return 0;
        }
        snprintf(long_out, cap, "%s", nm);
        *win_error = 0;
        g_short18_ok++;
        return 1;
    }
    *win_error = 2;
    g_short18_refused++;
    return 0;
}
void uk_pe_nt_short_name_stats(long *ok, long *refused) {
    if (ok) *ok = g_short18_ok;
    if (refused) *refused = g_short18_refused;
}
