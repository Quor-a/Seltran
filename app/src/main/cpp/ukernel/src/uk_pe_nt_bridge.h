/* uk_pe_nt_bridge.h — NT Object/注册表 phase8: PE 消费真接线。
 *
 * phase7 桥接头 (uk_nt_bridge.h) 让 Native 与 Object Manager
 * 双包含共存, 但 PE 加载器 (uk_pe_arm64.c) 的 CreateFileA/W
 * 仍走 win_path 剥任意盘符 + 相对宿主 cwd 的旧面, 命名空间
 * 校验 (只有 C:、.. 越卷拒绝) 不生效。本面把 PE 文件面接
 * 到桥接: DOS 路径经 Object 命名空间校验翻译, Native
 * NtCreateFile 真服务 + rootfs 写穿, 再把宿主 fd 交回 PE 的
 * ReadFile/WriteFile/SetFilePointer 面, Native 句柄随
 * CloseHandle 一并关。独立 TU 是为了不把双 NT 头拉进
 * uk_pe_arm64.c (其 uk_arm64.h 已 11MB)。
 *
 * 未设 rootfs 时 inactive, PE 保持旧宿主 cwd 面 (登记边界);
 * 设了 rootfs 后 D: 等异盘响亮拒绝不再静默剥盘符。相对
 * 路径按 guest cwd = C:\ 卷根解析 (SetCurrentDirectory 宿主
 * chdir 面未桥接, 登记)。单进程单线程, 同 PE 串行口径。
 * clean-room 公开 NT/Win32 语义, 不抄 Wine/ReactOS 代码。
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef UK_PE_NT_BRIDGE_H
#define UK_PE_NT_BRIDGE_H
#include <stdint.h>

/* 设 guest rootfs 并起桥接上下文; NULL 清除回 inactive。
 * 成功 0, 失败 -1 且 inactive (不冒充旧上下文仍在)。 */
int uk_pe_nt_set_rootfs(const char *rootfs);
int uk_pe_nt_active(void);

/* Win32 CreateFile 形: access/share 为 Win32 位 (GENERIC_READ
 * 0x80000000 / GENERIC_WRITE 0x40000000 与 NT 同值, share 低
 * 3 位同 NT), win_disposition 1..5 (CREATE_NEW..TRUNCATE_
 * EXISTING)。成功回宿主 fd >=0 且 *nt_handle 为 Native 句柄
 * (须 uk_pe_nt_close), *win_error=0; 失败回 -1 且 *win_error
 * 为 Win32 错误码。 */
int uk_pe_nt_create_file(const char *dos_path, uint32_t access,
                         uint32_t share, uint32_t win_disposition,
                         uint64_t *nt_handle, uint32_t *win_error);
/* 关 Native 句柄 (宿主 fd 由调用方 close)。成功 0。 */
int uk_pe_nt_close(uint64_t nt_handle);
/* Win32 DeleteFile 形: 成功 1, 失败 0 且 *win_error 置码。 */
int uk_pe_nt_delete_file(const char *dos_path, uint32_t *win_error);
void uk_pe_nt_stats(long *creates, long *refused, long *deletes);

/* phase9 其余 PE 路径面: DOS 路径经 Object 命名空间校验翻译
 * 为 rootfs 宿主路径 (只有 C:、越卷拒绝, 不再 win_path 剥
 * 任意盘符落宿主 cwd)。成功 1 且 host_out 为宿主路径,
 * 失败 0 且 *win_error 置码 (异盘 2 / 越卷 5 / 坏参 87)。
 * FindFirstFile 只翻译目录部, 通配 pattern 留 PE 面匹配。 */
int uk_pe_nt_translate_path(const char *dos_path, char *host_out,
                            size_t cap, uint32_t *win_error);
/* Win32 GetFileAttributes 形: 成功 1 且 *attrs 为
 * FILE_ATTRIBUTE_DIRECTORY 0x10 / NORMAL 0x80。 */
int uk_pe_nt_get_attributes(const char *dos_path, uint32_t *attrs,
                            uint32_t *win_error);
/* Win32 CreateDirectory/RemoveDirectory 形: 成功 1; 已存
 * 183 / 父缺失 3 / 非空 145 / 缺失 2。 */
int uk_pe_nt_create_directory(const char *dos_path,
                              uint32_t *win_error);
int uk_pe_nt_remove_directory(const char *dos_path,
                              uint32_t *win_error);
void uk_pe_nt_path_stats(long *translated, long *refused);

/* phase10 MoveFile/CopyFile 路径面: 双路径经 Object 命名空间
 * 校验后在 rootfs 内真 rename/真拷贝。Move flags 只认
 * REPLACE_EXISTING 0x1 / COPY_ALLOWED 0x2 (同卷无操作) /
 * WRITE_THROUGH 0x8 (父目录 fsync); DELAY_UNTIL_REBOOT 0x4、
 * CREATE_HARDLINK 0x10、FAIL_IF_NOT_TRACKABLE 0x20 与未知位
 * 响亮 87 不静默忽略。目标已存且无 REPLACE 回 183; 源打开
 * 中 (g_open 登记) 回 32 共享冲突; 目录移入自身回 5。
 * Copy fail_if_exists 且目标已存回 80; 源为目录回 5; 内容
 * 与权限位真拷贝。成功 1, 失败 0 且 *win_error 置码。 */
int uk_pe_nt_move_file(const char *src_dos, const char *dst_dos,
                       uint32_t flags, uint32_t *win_error);
int uk_pe_nt_copy_file(const char *src_dos, const char *dst_dos,
                       int fail_if_exists, uint32_t *win_error);
void uk_pe_nt_move_copy_stats(long *moves, long *copies,
                              long *refused);

/* phase12 PE Win32 同步店跨店真接线: 命名 Event/Mutex/
 * Semaphore 不再只活在 PE 私有 g_sync 表, 经本桥落 Object
 * 命名空间 \BaseNamedObjects\<name> (Global\ 前缀剥除同
 * Win32 口径, 含路径分隔符/冒号的名字响亮 87), 与
 * NtCreateEvent 等 Object 面同对象互见; 打开走 phase11
 * 通用 uk_nt_open_sync_object 原语并校验类型。kind:
 * 1=Event 2=Mutex 3=Semaphore。create 形参: Event
 * a=manual_reset b=initial_state; Mutex a=initial_owner;
 * Semaphore a=initial b=maximum。已存同名同类回已有句柄
 * 且 *already=1 (Win32 ERROR_ALREADY_EXISTS 183 口径由
 * 调用方置), 异类同名回 0 且 *win_error=6。name=NULL
 * 为匿名 (命名空间匿名名, 不可按名打开)。inactive
 * (未设 rootfs) 回 0 且 *win_error=87, PE 保持私有店旧面。
 * 句柄为 Object 命名空间句柄, uk_pe_nt_sync_close 关。 */
#define UK_PE_NT_SYNC_EVENT     1
#define UK_PE_NT_SYNC_MUTEX     2
#define UK_PE_NT_SYNC_SEMAPHORE 3
uint64_t uk_pe_nt_sync_create(int kind, const char *name,
                              long a, long b, int *already,
                              uint32_t *win_error);
uint64_t uk_pe_nt_sync_open(int kind, const char *name,
                            uint32_t *win_error);
/* Event set/reset/pulse; 成功 1 且 *prev 为旧信号态。 */
int uk_pe_nt_sync_event_op(uint64_t handle, int op, int *prev,
                           uint32_t *win_error);
/* Mutex release (tid=1 口径同 Object 面 plain wrapper) /
 * Semaphore release count; *prev 为旧计数。 */
int uk_pe_nt_sync_release(uint64_t handle, long count,
                          long *prev, uint32_t *win_error);
/* 状态查询: *signaled 为当前可等待满足, *count 为信号量
 * 计数/互斥递归。 */
int uk_pe_nt_sync_query(uint64_t handle, int *signaled,
                        long *count, uint32_t *win_error);
int uk_pe_nt_sync_close(uint64_t handle);
void uk_pe_nt_sync_stats(long *creates, long *opens,
                         long *refused);

/* phase13 MoveFileWithProgress / CopyFileEx 进度面:
 * 回调形同 Win32 LPPROGRESS_ROUTINE 子集 (total/transferred
 * 字节、reason 0=CHUNK_FINISHED 1=STREAM_SWITCH); 返回
 * 0=CONTINUE 1=CANCEL 2=STOP(同 cancel 中止) 3=QUIET
 * (后续不再回调, 操作继续)。Copy 真分块拷贝逐块回调,
 * cancel 中止且新建目标半成品删除、回 1235
 * (ERROR_REQUEST_ABORTED), 源保留; 既存目标被 cancel 时
 * 留部分内容登记 (同 Win32 部分文件面)。Move 同卷 rename
 * 瞬时完成: 先 STREAM_SWITCH 回调 (cancel 则不移动、源
 * 保留、回 1235), rename 成功后 CHUNK_FINISHED
 * total/total 回调 (其 cancel 返回忽略, 已完成登记)。
 * cb=NULL 等价 phase10 面。inactive/坏参响亮 87。 */
#define UK_PE_NT_PROGRESS_CHUNK_FINISHED 0u
#define UK_PE_NT_PROGRESS_STREAM_SWITCH  1u
#define UK_PE_NT_PROGRESS_CONTINUE 0u
#define UK_PE_NT_PROGRESS_CANCEL   1u
#define UK_PE_NT_PROGRESS_STOP     2u
#define UK_PE_NT_PROGRESS_QUIET    3u
typedef uint32_t (*uk_pe_nt_progress_cb)(uint64_t total,
                                         uint64_t transferred,
                                         uint32_t reason,
                                         void *data);
int uk_pe_nt_copy_file_ex(const char *src_dos,
                          const char *dst_dos,
                          int fail_if_exists,
                          uk_pe_nt_progress_cb cb, void *data,
                          uint32_t *win_error);
int uk_pe_nt_move_file_ex(const char *src_dos,
                          const char *dst_dos, uint32_t flags,
                          uk_pe_nt_progress_cb cb, void *data,
                          uint32_t *win_error);
void uk_pe_nt_progress_stats(long *callbacks, long *cancels);

/* phase14 CopyFileEx cancel-flag pointer (pbCancel shape):
 * *cancel_flag 非零即取消, 在打开目标前、每块回调后与每块
 * 读取前检查 (回调内或别线程置位均生效, QUIET 不豁免);
 * 预置位时目标不触碰、回调零次。取消回 1235, 新建目标
 * 半成品删除, 同 phase13 cancel 面。cancel_flag=NULL 等价
 * uk_pe_nt_copy_file_ex。 */
int uk_pe_nt_copy_file_ex2(const char *src_dos,
                           const char *dst_dos,
                           int fail_if_exists,
                           uk_pe_nt_progress_cb cb, void *data,
                           volatile int *cancel_flag,
                           uint32_t *win_error);

/* phase14 FindFirstFile 通配展开: pattern 为 DOS 路径, 末分量
 * 与目录分量均可带 * ? 通配 (目录分量逐级展开、只匹配
 * 目录; 末分量匹配文件与目录), 大小写不敏感 ASCII,
 * *.* 匹配全部 (含无扩展名), . 与 .. 不返回 (登记)。
 * 结果为 guest DOS 全路径 (C:\...), 字典序去重, 上限 256
 * 条 (超限截断登记)。attrs 同 GetFileAttributes 口径
 * (目录 0x10 / 其余 0x80)。无匹配回 0 且 *win_error=2;
 * 字面目录不存在回 3; 坏 pattern/inactive 回 87。
 * find_next 耗尽回 0 且 *win_error=18; 坏句柄回 6。 */
int uk_pe_nt_find_first(const char *pattern_dos,
                        char *name_out, size_t cap,
                        uint32_t *attrs_out,
                        uint64_t *find_handle,
                        uint32_t *win_error);
int uk_pe_nt_find_next(uint64_t find_handle,
                       char *name_out, size_t cap,
                       uint32_t *attrs_out,
                       uint32_t *win_error);
int uk_pe_nt_find_close(uint64_t find_handle);
void uk_pe_nt_find_stats(long *finds, long *refused);

/* phase15 Find 裸名 / . .. / DOS 通配余形: find_first_ex 的
 * flags 选结果形 -- BARE_NAME 回 cFileName 裸名 (末分量,
 * 同 Win32 WIN32_FIND_DATA 口径) 而非全路径; DOT_ENTRIES
 * 在末分量为 * 或 *.* 且目录分量无通配 (单目录) 时于结果
 * 首部回 . 与 .. 两条目录项 (同 Win32), 其余 pattern 不
 * 造点项。未知 flag 位响亮 87。DOS 余形 *. (星点) 匹配
 * 无扩展名条目, 两面同生效 (phase14 面此前 *. 无匹配,
 * 无旧期望被推翻)。find_next 沿句柄所选形继续。 */
#define UK_PE_NT_FIND_BARE_NAME   1u
#define UK_PE_NT_FIND_DOT_ENTRIES 2u
/* phase19 MATCH_SHORT: each pattern component matches the
 * long name or its phase18 deterministic 8.3 alias (literal
 * alias components and alias directory traversal included);
 * results stay long names.  A component with no match in an
 * existing directory answers 2 (the scan face), where the
 * plain literal face answers 3.  Alias numbering uses the
 * same 512-sibling scan bound as the short-name face. */
#define UK_PE_NT_FIND_MATCH_SHORT 4u
/* phase22 ECHO_SHORT (requires MATCH_SHORT, else loud 87):
 * a component matched only through its 8.3 alias echoes
 * the alias in the result path (full and bare forms, every
 * component independently); a component that also matches
 * the long name echoes the long name.  Without this flag
 * results stay long names (phase19 face unchanged). */
#define UK_PE_NT_FIND_ECHO_SHORT  8u
int uk_pe_nt_find_first_ex(const char *pattern_dos,
                           uint32_t flags,
                           char *name_out, size_t cap,
                           uint32_t *attrs_out,
                           uint64_t *find_handle,
                           uint32_t *win_error);

/* phase16 CopyFileEx flags face (public COPY_FILE_* values,
 * subset): FAIL_IF_EXISTS 同 fail_if_exists; COPY_SYMLINK
 * 源为符号链接时拷贝链接本身 (readlink+symlink, 进度
 * STREAM_SWITCH+CHUNK total=链接目标长, cancel 预置位
 * 目标不触碰回 1235, 既存目标无 FAIL 时替换为链接,
 * 目标为目录回 5), 无此 flag 时跟随链接同旧面;
 * ALLOW_DECRYPTED_DESTINATION 本面无加密模型、目标恒
 * 明文, 接受 (登记); OPEN_SOURCE_FOR_WRITE 源以
 * O_RDWR 打开 (写访问真请求)。phase21 RESTARTABLE 0x2
 * 真续传: cancel/失败保留部分目标, 后续同旗标调用逐字节
 * 核对既存前缀与源前缀一致才从其长度续拷 (进度
 * transferred 自续点起), 前缀不符/超长则自零重拷;
 * FAIL_IF_EXISTS 对既存部分仍回 80。NO_BUFFERING 0x1000
 * 与其余未知位响亮 87 不静默忽略 (无缓冲未建模登记)。 */
#define UK_PE_NT_COPY_FAIL_IF_EXISTS              0x00000001u
#define UK_PE_NT_COPY_RESTARTABLE                 0x00000002u
#define UK_PE_NT_COPY_OPEN_SOURCE_FOR_WRITE       0x00000004u
#define UK_PE_NT_COPY_ALLOW_DECRYPTED_DESTINATION 0x00000008u
#define UK_PE_NT_COPY_SYMLINK                     0x00000800u
int uk_pe_nt_copy_file_ex3(const char *src_dos,
                           const char *dst_dos,
                           uint32_t flags,
                           uk_pe_nt_progress_cb cb, void *data,
                           volatile int *cancel_flag,
                           uint32_t *win_error);
void uk_pe_nt_copy_flags_stats(long *symlink_copies,
                               long *flag_refused);
/* phase21 restartable accounting: resumes = calls that
 * continued from a verified nonzero prefix, kept_partials =
 * cancelled/failed restartable copies that left a partial
 * destination for a later resume. */
void uk_pe_nt_copy_restartable_stats(long *resumes,
                                     long *kept_partials);
/* phase22 source-change fingerprint: the source
 * dev/ino/size/mtime captured before the copy is rechecked
 * at the end against both the open fd and the source path;
 * a source mutated or replaced mid-copy fails with 5
 * instead of silently producing a torn copy (a new
 * non-restartable partial is deleted, a restartable partial
 * is kept for a verified resume against the current
 * source).  changed counts such refusals.  A mutation that
 * restores size and mtime exactly is undetectable by this
 * fingerprint (recorded). */
void uk_pe_nt_copy_source_changed_stats(long *changed);

/* phase18 Find 8.3 alternate names: uk_pe_nt_short_name
 * answers the bare 8.3 alias of an existing guest file or
 * directory (WIN32_FIND_DATA cAlternateFileName shape);
 * an already-conformant name answers itself.  Alias
 * generation is deterministic: spaces and extra dots are
 * stripped, invalid characters become '_', letters fold to
 * upper case, and ~N numbering follows sorted sibling order
 * within the same cleaned prefix+extension family, skipping
 * candidates that collide with a conformant sibling.
 * uk_pe_nt_resolve_short_name maps an alias (or conformant
 * name, case-insensitive) back to the long bare name in a
 * guest directory.  Missing file/alias answers 2, small
 * buffer 122, inactive/bad args 87.  Sibling scan is capped
 * at 512 entries (registered bound). */
int uk_pe_nt_short_name(const char *dos_path,
                        char *short_out, size_t cap,
                        uint32_t *win_error);
int uk_pe_nt_resolve_short_name(const char *dir_dos,
                                const char *short_name,
                                char *long_out, size_t cap,
                                uint32_t *win_error);
void uk_pe_nt_short_name_stats(long *ok, long *refused);

#endif /* UK_PE_NT_BRIDGE_H */
