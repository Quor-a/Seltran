/* SPDX-License-Identifier: GPL-3.0-or-later
 * uk_darwin_syscall.h — iOS 真内核执行 phase1: Darwin arm64
 * syscall/BSD 面真实现 (clean-room)。
 *
 * 背景: iOS 线此前只有模型层 (tools/ios_*_model.py), 未接入
 * 执行面: 装机版无 iOS 命令/XNU 入口/Mach-O 加载器。本头在
 * ukernel C 侧真实现 Darwin BSD syscall 分发, 与 Linux 面
 * (x8 号 + svc #0 + -errno) 分开路由:
 *   - 入口: svc #0x80, 调用号在 x16, 参数 x0..x5;
 *   - 号段: BSD 类 (class 2 << 24) 或裸 BSD 号均收, Mach
 *     trap 为负号 (x16<0) 回 kern_return 不置 carry, platform
 *     call x16=0x80000000 (cthread/TSD 面);
 *   - 错误口径: PSTATE.C=1 且 x0=正 errno (Darwin errno 号,
 *     与 Linux 不同值处按 Darwin 表), 成功 C=0 x0=返回值,
 *     第二返回值在 x1 (pipe 写端/fork 标记面);
 *   - indirect: x16=0 时号在 x0, 参数从 x1 起。
 * 号与 errno/flag 值取公开 XNU syscalls.master / sys/errno.h /
 * sys/fcntl.h 的公开常数面 clean-room 重写, 不抄 XNU 代码。
 *
 * 执行语义: guest fd 表落宿主 fd, guest 路径映射调用方传入
 * 的 rootfs (APP 公有目录口径, 不硬编码/不用私有目录), 符号
 * 链接按 guest 根解析 (绝对目标回 guest 根, 不逃逸宿主),
 * guest 缓冲经平坦 guest 内存 copyin/out 边界校验, mmap/
 * sbrk 在 guest 内存竞技场真分配。身份为 guest 虚拟身份
 * (uid/gid 可变, 不碰宿主身份, 非宿主 root)。SELinux 只
 * 放行: would-deny 只记 finding 不拦。写/读/删完整保留。
 *
 * 边界: 单进程单线程面; fork/execve/Mach IPC/dyld 未做
 * (execve 响亮 ENOEXEC/ENOENT, Mach trap 未实现回
 * KERN_NOT_SUPPORTED 不假成功); stat 旧面与 stat64 同走
 * 144 字节 Darwin struct stat 布局 (登记); 真机未验证。
 *
 * iOS 真内核执行 phase2: fork2/vfork66/wait4 7 进程面
 * (真宿主 fork, 调用方 allow_fork opt-in 才开, 默认响亮
 * ENOSYS 不复制宿主 app; Darwin 回值父 x0=子 pid x1=0,
 * 子 x0=父 pid x1=1), socket 族真执行 (socket97/connect98/
 * bind104/setsockopt105/listen106/getsockopt118/sendto133/
 * shutdown134/socketpair135/recvmsg27/sendmsg28/recvfrom29/
 * accept30/getpeername31/getsockname32, Darwin sockaddr
 * sa_len/sa_family 形翻译, AF_UNIX 路径按 guest 根解析落
 * rootfs, AF_INET6 号 30 翻译), select93/poll230, 信号面
 * (sigaction286/sigprocmask48/sigpending52/sigaltstack53/
 * sigsuspend111, Darwin 信号号 USR1=30 等与宿主分账翻译,
 * kill37 自身处置/掩码/待决队列真账本, 子进程真发宿主
 * 信号; handler 队列待决不冒充已执行 guest trampoline),
 * getpgrp81/setpgid82/setsid147/getpgid151/getrusage117/
 * mkfifo132/utimes138/thread_selfid372。execve/Mach IPC/
 * dyld/kqueue/SCM_RIGHTS 仍未做响亮登记; 真机未验证。
 *
 * iOS 真内核执行 phase3: openat 族 (openat463/
 * openat_nocancel464/renameat465/faccessat466/fchmodat467/
 * fchownat468/fstatat469/fstatat64 470/linkat471/unlinkat472/
 * readlinkat473/symlinkat474/mkdirat475, Darwin AT_FDCWD=-2,
 * dirfd 经 fd guest 路径账本解析、绝对路径忽略 dirfd、
 * .. 在 guest 根收口不逃逸; fchdir 回查 cwd 形销 phase1
 * 登记), kqueue362/kevent363/kevent64 369 经 poll 翻译
 * (EVFILT_READ/WRITE 真 poll、TIMER 单调时钟、USER
 * NOTE_TRIGGER、SIGNAL 待决面; struct kevent 32B/
 * kevent64_s 48B; 其余 filter 响亮 EINVAL 不假成功),
 * SCM_RIGHTS control 面 (cmsghdr 12B, SOL_SOCKET=0xffff
 * SCM_RIGHTS=1, guest fd<->宿主 fd 真传递, 坏 fd 响亮),
 * 信号投递账本 uk_darwin_sig_deliver + sigreturn184 +
 * pthread_sigmask329 (handler/SA 掩码/RESETHAND/NODEFER/
 * ONSTACK 帧面; guest PC 重定向需 trap next-pc 接缝,
 * 本头不冒充已执行 guest trampoline), fork 守卫拒绝
 * 账本 n_fork_denied (allow_fork 默认关口径维持)。
 * execve/Mach IPC/dyld/kevent_qos 仍未做响亮登记;
 * 真机未验证, 不宣称 iOS 应用可运行。
 *
 * iOS 真内核执行 phase4: EVFILT_VNODE(-4) 经宿主 inotify
 * 翻译 (NOTE_DELETE/WRITE/EXTEND/ATTRIB/RENAME/REVOKE,
 * ident=guest fd, 注册即建 watch, 事件累积 fflags 投递后
 * 清账), EVFILT_PROC(-5) NOTE_EXIT 经 waitid WNOWAIT 窥
 * 子进程退出 (不抢 wait4 回收), xattr 族 getxattr234/
 * fgetxattr235/setxattr236/fsetxattr237/removexattr238/
 * fremovexattr239/listxattr240/flistxattr241 真执行
 * (Darwin 名映射宿主 user.* 命名空间, list 回剥前缀,
 * XATTR_CREATE/REPLACE/NOFOLLOW 面, 缺失 ENOATTR=93)。
 * kevent_qos374 ABI 未核实维持响亮 ENOSYS 不假造;
 * execve/dyld/Mach IPC 仍未做; 真机未验证。
 *
 * iOS 真内核执行 phase5: futimes139 真执行 (fd + timeval[2],
 * NULL=现在, usec 越界响亮 EINVAL; Darwin 无 utimensat/
 * futimens syscall 号, 该面在 libSystem 经 setattrlist,
 * 本头不虚构号), EVFILT_PROC NOTE_FORK/NOTE_SIGNAL
 * (watch 自身 pid 的 fork 投递 data=子 guest pid, kill
 * 自身/子进程投递 data=Darwin 信号号; NOTE_EXEC/NOTE_REAP
 * 因 execve 未接响亮 EINVAL 不假投递), execve59 Mach-O
 * 校验扩充 (目录 EISDIR、无执行位 EACCES、Mach-O 64/fat
 * 魔数识别后仍 ENOEXEC 登记加载面未接、非 Mach-O
 * ENOEXEC, argv/envp 指针阵列边界校验 EFAULT)。
 * kevent_qos374/trampoline/dyld/Mach IPC 仍未做响亮登记;
 * 真机未验证, 不宣称 iOS 应用可运行。
 *
 * iOS 真内核执行 phase6: getattrlist220/setattrlist221
 * 真执行 (attrlist 24B bitmapcount=5; common NAME/DEVID/
 * FSID/OBJTYPE/OBJTAG/OBJID/PAROBJID/CRTIME/MODTIME/
 * CHGTIME/ACCTIME/BKUPTIME/FNDRINFO/OWNERID/GRPID/
 * ACCESSMASK/NAMEDATTRCOUNT/FLAGS/USERACCESS/FILEID/
 * PARENTID/FULLPATH/ADDEDTIME, dir LINKCOUNT/ENTRYCOUNT/
 * MOUNTSTATUS, file LINKCOUNT/TOTALSIZE/ALLOCSIZE/
 * DATALENGTH/DATAALLOCSIZE/RSRCLENGTH/RSRCALLOCSIZE;
 * 首 u32 总长, attrref 变长串尾随, 缓冲不足回所需长 +
 * ERANGE; setattrlist MODTIME/ACCTIME 经 utimensat 落
 * 真文件, ACCESSMASK 经 chmod, OWNERID/GRPID guest
 * 身份面同 chown 口径, CRTIME/BKUPTIME/ADDEDTIME/
 * FNDRINFO/FLAGS 经内部 xattr 持久 (listxattr 面过滤
 * 内部名不外泄); vol/fork 组与未支持位响亮 EINVAL
 * 不假造), posix_spawn244/posix_spawnp442 校验面
 * (pid 指针/argv/envp 阵列/path 存在与执行位同 execve
 * 口径, 加载未接响亮 ENOEXEC 不写 pid 不假 spawn)。
 * kevent_qos374/trampoline/dyld/Mach IPC 仍未做响亮登记;
 * 真机未验证, 不宣称 iOS 应用可运行, 装机版仍旧版。
 *
 * iOS 真内核执行 phase7: vol 属性组只读面进 getattrlist220
 * (FSTYPE/SIGNATURE 登记未知 0, SIZE/SPACEFREE/SPACEAVAIL/
 * MINALLOCATION/ALLOCATIONCLUMP/IOBLOCKSIZE/OBJCOUNT/
 * MAXOBJCOUNT 经宿主 statvfs 真值, MOUNTPOINT=/ 与 NAME/
 * MOUNTEDDEVICE 合成卷名登记, MOUNTFLAGS=0; FILECOUNT/
 * DIRCOUNT/ENCODINGSUSED/UUID 等未支持位响亮 EINVAL,
 * setattrlist vol 组仍响亮), getattrlistbulk461 目录批量
 * 属性真执行 (dirfd 须目录, 条目字典序快照 + dir_cookie
 * 续读索引, 每项 u32 长 + 可选 RETURNED_ATTRS 20B +
 * common/vol/dir/file 固定面 + attrref 串尾随 4 对齐,
 * 缓冲装不下整项时回已装项数续读、首项装不下回 0,
 * dir/file 组与条目类型不符时零填充保留面且
 * returned_attrs 不含该组位 (PACK_INVAL 未接响亮),
 * options 仅 NOFOLLOW)。kevent_qos374/trampoline/dyld/
 * Mach IPC 仍未做响亮登记; 真机未验证, 不宣称 iOS 应用
 * 可运行, 装机版仍旧版无此面。
 *
 * iOS 真内核执行 phase8: getattrlistbulk461 common 子集扩至
 * getattrlist220 全集 (DEVID/FSID/OBJTAG/OBJID/PAROBJID/
 * CRTIME/CHGTIME/ACCTIME/BKUPTIME/FNDRINFO/NAMEDATTRCOUNT/
 * FLAGS/USERACCESS/PARENTID/FULLPATH/ADDEDTIME 等, FULLPATH
 * 为 dirfd guest 路径 + 条目名, 父 id 为目录自身 inode,
 * CRTIME/FLAGS 等经内部 xattr 同 220 口径), FSOPT_PACK_
 * INVAL_ATTRS=8 接线 220/461 (类型不符 dir/file 组整组省略
 * 不零填充, returned_attrs 不含该组位; 无 PACK 时 461 零
 * 填充/220 响亮 EINVAL 旧口径维持), ATTR_CMN_RETURNED_
 * ATTRS 进 getattrlist220 (首 u32 长后 20B 五组, 同 bulk
 * 形)。REPORT_FULLSIZE=4 仍响亮 EINVAL 不假造; kevent_
 * qos374/trampoline/dyld/Mach IPC 仍未做; 真机未验证,
 * 不宣称 iOS 应用可运行, 装机版仍旧版无此面。
 *
 * iOS 真内核执行 phase9: FSOPT_REPORT_FULLSIZE=4 接线
 * getattrlist220/fgetattrlist228 并修正小缓冲语义 (公开
 * getattrlist(2): 静默截断成功, 首 u32 为实际拷贝长,
 * REPORT 时为全所需长; 此前 ERANGE+仅首长为偏差已改,
 * buf<4 响亮 EINVAL 为登记口径), FSOPT_PACK_INVAL_ATTRS
 * 须 ATTR_CMN_RETURNED_ATTRS (attr.h/man) 于 220/461 收紧,
 * fgetattrlist228/fsetattrlist229 fd 面同源 220/221 打包
 * (guest_path 账本 + fstat, NOFOLLOW 对 fd 无效忽略,
 * 已删仍打开经 /proc/self/fd 回退, 无账本 fd 响亮
 * EINVAL, 坏 fd EBADF)。bulk461 的 REPORT_FULLSIZE 非
 * 其定义选项维持响亮; setattrlist/fsetattrlist 的
 * REPORT/PACK 维持响亮。kevent_qos374/trampoline/dyld/
 * Mach IPC 仍未做; 真机未验证, 不宣称 iOS 应用可运行,
 * 装机版仍旧版无此面。
 *
 * iOS 真内核执行 phase10: getattrlistat476/setattrlistat477
 * dirfd 面同源 220/221 打包 (参数 dirfd/path/alist/buf/
 * bufSize/options 左移一格入既有面): 相对路径以 dirfd 的
 * guest 路径账本为基 (AT_FDCWD=-2 以 cwd 为基, 坏 dirfd
 * EBADF、非目录 ENOTDIR、空路径 ENOENT), 绝对路径忽略
 * dirfd, .. 在 guest 根收口不逃逸; NOFOLLOW 保链接本体
 * (OBJTYPE=VLNK/NAME=链接名), 跟随展开目标形; REPORT/
 * PACK/静默截断语义同 phase9, 账本 n_attr_at。vol INFO
 * 前置/组互斥仍未收紧登记; kevent_qos374/trampoline/
 * dyld/Mach IPC 仍未做; 真机未验证, 不宣称 iOS 应用可
 * 运行, 装机版仍旧版无此面。
 *
 * iOS 真内核执行 phase11: vol INFO 前置/组互斥收紧
 * (ATTR_VOL_INFO=0x80000000 须伴随其它 vol 位, INFO 本身
 * 不产生数据; vol 与 dir/file/fork 组及 common
 * EXTENDED_SECURITY/UUID/GRPUUID/FILEID/PARENTID 互斥
 * 响亮 EINVAL, 普通 common 可共存), getattrlistbulk461
 * ATTR_CMN_ERROR=0x20000000 逐条错误面 (RETURNED_ATTRS
 * 后 u32 错误码, 条目级失败如悬空链接跟随 ENOENT 发
 * 错误条目而非跳过, 无 ERROR 维持跳过口径; bulk 须
 * NAME+RETURNED_ATTRS, vol 组在 bulk 响亮 EINVAL),
 * 已删/改名/被替换 dirfd 相对解析 (账本路径与 dirfd
 * inode 身份失配时 ./../单分量面改走宿主 dirfd 本体,
 * 单分量链接跟随经 readlinkat 回 guest 解析不逃逸;
 * 多分量失配面与 cwd 已删面仍登记未做)。
 * kevent_qos374/trampoline/dyld/Mach IPC 仍未做;
 * 真机未验证, 不宣称 iOS 应用可运行, 装机版仍旧版。
 *
 * iOS 真内核执行 phase12: 多分量失配 dirfd 逐分量 fd 链
 * 解析 (uk_darwin_resolve_mismatch: 改名目录下 sub/deep、
 * ./sub/../a、中间/末端符号链接分量逐个走查, 相对目标按
 * guest 逻辑展开记 guest_out、绝对目标与越 guest 根目标回
 * guest 根重解, 实际目标经 /proc/self/fd 回查须在 rootfs
 * 内否则回 guest 展开重解不逃逸宿主; 已删/被替换目录多
 * 分量 ENOENT 不误入同名新目录; .. 按账本深度收口且实际
 * 上行在 rootfs inode 处钳制), cwd 身份面 (chdir/fchdir
 * 留宿主 cwd_fd, cwd 已删/改名/被替换时相对路径与
 * AT_FDCWD 以 cwd inode 为基同源解析, chdir .. 回 guest
 * 根)。kevent_qos374/trampoline/dyld/Mach IPC 仍未做;
 * 真机未验证, 不宣称 iOS 应用可运行, 装机版仍旧版。
 *
 * iOS 真内核执行 phase13: kevent_qos374 接线 (公开 kqueue(2)
 * ABI 核实: 8 参 kq/changelist/nchanges/eventlist/nevents/
 * data_out/data_available/flags, struct kevent_qos_s 72B
 * ident/filter/flags/qos/udata/fflags/xflags/data/ext[4];
 * 与 kevent363/kevent64 369 共用注册账本跨形投递, qos/
 * xflags/ext[4] 注册保留投递回填), KEVENT_FLAG_IMMEDIATE=1
 * 轮询语义进 kevent64+kevent_qos (此前 369 flags 被忽略、
 * timeout 空会无限等), KEVENT_FLAG_STACK_DATA=4 数据池面
 * 校验 (本面 filter 不产额外数据, data_available 原样回,
 * 坏指针 EFAULT、avail>0 无 data_out 响亮 EINVAL 登记),
 * ERROR_EVENTS=2 与未知 flags 位响亮 EINVAL 不假造。
 * trampoline/dyld/Mach IPC 仍未做; 真机未验证, 不宣称
 * iOS 应用可运行, 装机版仍旧版。
 *
 * iOS 真内核执行 phase14: EV_RECEIPT/ERROR_EVENTS 语义面
 * (公开 kqueue(2) 核实: EV_RECEIPT=0x0040 输入强制 EV_ERROR
 * =0x4000 返回、成功 data=0; KEVENT_FLAG_ERROR_EVENTS=2 时
 * changelist 失败条目写入 eventlist, flags 保留动作位并 OR
 * EV_ERROR、data=Darwin errno, 后续条目继续应用; 无
 * eventlist 余量回失败 errno 并停; 无 receipt/error-events
 * 的普通错误维持 phase13 失败即停口径; EV_RECEIPT 成功无
 * 余量时变更照常应用、回执不投递为自有口径登记; 回执/错误
 * 条目占 eventlist 前段, 其后只做非阻塞就绪扫描不无限等)。
 * trampoline/dyld/Mach IPC 仍未做; 真机未验证, 不宣称
 * iOS 应用可运行, 装机版仍旧版。
 *
 * iOS 真内核执行 phase15: EV_UDATA_SPECIFIC 语义面
 * (公开 kqueue(2) 核实: kevent 以 (ident, filter, 可选
 * udata) 元组识别, udata 是否参与唯一性由
 * EV_UDATA_SPECIFIC=0x0100 控制; 同 ident/filter 不同
 * specific udata 可共存并独立触发/删除/禁用, 同 specific
 * 元组重加为替换不重复, 非 specific 注册为自身元组与
 * specific 共存且只匹配非 specific 面, wrong-udata
 * 删除/启用 ENOENT; 投递 flags 保留 EV_UDATA_SPECIFIC,
 * 与 EV_RECEIPT 组合回执面同带。账本
 * n_kevent_udata_specific 计成功应用的 specific 变更)。
 * trampoline/dyld/Mach IPC 仍未做; 真机未验证, 不宣称
 * iOS 应用可运行, 装机版仍旧版。
 */
#ifndef UK_DARWIN_SYSCALL_H
#define UK_DARWIN_SYSCALL_H

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <limits.h>
#include <time.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/statvfs.h> /* phase7 vol 属性组宿主面 */
#include <sys/types.h>
#include <sys/time.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#if defined(__linux__)
#include <sys/inotify.h> /* phase4 EVFILT_VNODE 翻译面 */
#include <sys/xattr.h>   /* phase4 xattr 族宿主面 */
#endif

#define UK_DARWIN_FN static inline __attribute__((unused))

/* ---- Darwin errno (sys/errno.h 公开值, 与 Linux 分账) ---- */
enum {
    UK_DEPERM = 1, UK_DENOENT = 2, UK_DESRCH = 3, UK_DEINTR = 4,
    UK_DEIO = 5, UK_DENXIO = 6, UK_DE2BIG = 7, UK_DENOEXEC = 8,
    UK_DEBADF = 9, UK_DECHILD = 10, UK_DEDEADLK = 11,
    UK_DENOMEM = 12, UK_DEACCES = 13, UK_DEFAULT = 14,
    UK_DENOTBLK = 15, UK_DEBUSY = 16, UK_DEEXIST = 17,
    UK_DEXDEV = 18, UK_DENODEV = 19, UK_DENOTDIR = 20,
    UK_DEISDIR = 21, UK_DEINVAL = 22, UK_DENFILE = 23,
    UK_DEMFILE = 24, UK_DENOTTY = 25, UK_DETXTBSY = 26,
    UK_DEFBIG = 27, UK_DENOSPC = 28, UK_DESPIPE = 29,
    UK_DEROFS = 30, UK_DEMLINK = 31, UK_DEPIPE = 32,
    UK_DEDOM = 33, UK_DERANGE = 34, UK_DEAGAIN = 35,
    UK_DEINPROGRESS = 36, UK_DEALREADY = 37, UK_DENOTSOCK = 38,
    UK_DEDESTADDRREQ = 39, UK_DEMSGSIZE = 40, UK_DEPROTOTYPE = 41,
    UK_DENOPROTOOPT = 42, UK_DEPROTONOSUPPORT = 43,
    UK_DESOCKTNOSUPPORT = 44, UK_DENOTSUP = 45,
    UK_DEPFNOSUPPORT = 46, UK_DEAFNOSUPPORT = 47,
    UK_DEADDRINUSE = 48, UK_DEADDRNOTAVAIL = 49, UK_DENETDOWN = 50,
    UK_DENETUNREACH = 51, UK_DENETRESET = 52, UK_DECONNABORTED = 53,
    UK_DECONNRESET = 54, UK_DENOBUFS = 55, UK_DEISCONN = 56,
    UK_DENOTCONN = 57, UK_DESHUTDOWN = 58, UK_DETOOMANYREFS = 59,
    UK_DETIMEDOUT = 60, UK_DECONNREFUSED = 61, UK_DELOOP = 62,
    UK_DENAMETOOLONG = 63, UK_DEHOSTDOWN = 64, UK_DEHOSTUNREACH = 65,
    UK_DENOTEMPTY = 66, UK_DEPROCLIM = 67, UK_DEUSERS = 68,
    UK_DEDQUOT = 69, UK_DESTALE = 70, UK_DEREMOTE = 71,
    UK_DEBADRPC = 72, UK_DERPCMISMATCH = 73, UK_DEPROGUNAVAIL = 74,
    UK_DEPROGMISMATCH = 75, UK_DEPROCUNAVAIL = 76, UK_DENOLCK = 77,
    UK_DENOSYS = 78, UK_DEFTYPE = 79, UK_DEAUTH = 80,
    UK_DENEEDAUTH = 81, UK_DEPWROFF = 82, UK_DEDEVERR = 83,
    UK_DEOVERFLOW = 84, UK_DEBADEXEC = 85, UK_DEBADARCH = 86,
    UK_DESHLIBVERS = 87, UK_DEBADMACHO = 88, UK_DECANCELED = 89,
    UK_DEIDRM = 90, UK_DENOMSG = 91, UK_DEILSEQ = 92,
    UK_DENOATTR = 93, UK_DEBADMSG = 94, UK_DEMULTIHOP = 95,
    UK_DENODATA = 96, UK_DENOLINK = 97, UK_DENOSR = 98,
    UK_DENOSTR = 99, UK_DEPROTO = 100, UK_DETIME = 101,
    UK_DEOPNOTSUPP = 102, UK_DENOPOLICY = 103,
    UK_DENOTRECOVERABLE = 104, UK_DEOWNERDEAD = 105, UK_DEQFULL = 106
};

/* 宿主 errno -> Darwin errno (同名异值处显式映射, 未知回 EIO
 * 不冒充; EAGAIN/EWOULDBLOCK Darwin 同 35)。 */
UK_DARWIN_FN int uk_darwin_errno_from_host(int e) {
    switch (e) {
    case EPERM: return UK_DEPERM;
    case ENOENT: return UK_DENOENT;
    case ESRCH: return UK_DESRCH;
    case EINTR: return UK_DEINTR;
    case EIO: return UK_DEIO;
    case ENXIO: return UK_DENXIO;
    case E2BIG: return UK_DE2BIG;
    case ENOEXEC: return UK_DENOEXEC;
    case EBADF: return UK_DEBADF;
    case ECHILD: return UK_DECHILD;
    case ENOMEM: return UK_DENOMEM;
    case EACCES: return UK_DEACCES;
    case EFAULT: return UK_DEFAULT;
    case EBUSY: return UK_DEBUSY;
    case EEXIST: return UK_DEEXIST;
    case EXDEV: return UK_DEXDEV;
    case ENODEV: return UK_DENODEV;
    case ENOTDIR: return UK_DENOTDIR;
    case EISDIR: return UK_DEISDIR;
    case EINVAL: return UK_DEINVAL;
    case ENFILE: return UK_DENFILE;
    case EMFILE: return UK_DEMFILE;
    case ENOTTY: return UK_DENOTTY;
    case ETXTBSY: return UK_DETXTBSY;
    case EFBIG: return UK_DEFBIG;
    case ENOSPC: return UK_DENOSPC;
    case ESPIPE: return UK_DESPIPE;
    case EROFS: return UK_DEROFS;
    case EMLINK: return UK_DEMLINK;
    case EPIPE: return UK_DEPIPE;
    case EDOM: return UK_DEDOM;
    case ERANGE: return UK_DERANGE;
    case EAGAIN: return UK_DEAGAIN;
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
    case EWOULDBLOCK: return UK_DEAGAIN;
#endif
    case EINPROGRESS: return UK_DEINPROGRESS;
    case EALREADY: return UK_DEALREADY;
    case ENOTSOCK: return UK_DENOTSOCK;
    case EDESTADDRREQ: return UK_DEDESTADDRREQ;
    case EMSGSIZE: return UK_DEMSGSIZE;
    case EPROTOTYPE: return UK_DEPROTOTYPE;
    case ENOPROTOOPT: return UK_DENOPROTOOPT;
    case EPROTONOSUPPORT: return UK_DEPROTONOSUPPORT;
    case EAFNOSUPPORT: return UK_DEAFNOSUPPORT;
    case EADDRINUSE: return UK_DEADDRINUSE;
    case EADDRNOTAVAIL: return UK_DEADDRNOTAVAIL;
    case ENETDOWN: return UK_DENETDOWN;
    case ENETUNREACH: return UK_DENETUNREACH;
    case ENETRESET: return UK_DENETRESET;
    case ECONNABORTED: return UK_DECONNABORTED;
    case ECONNRESET: return UK_DECONNRESET;
    case ENOBUFS: return UK_DENOBUFS;
    case EISCONN: return UK_DEISCONN;
    case ENOTCONN: return UK_DENOTCONN;
    case ESHUTDOWN: return UK_DESHUTDOWN;
    case ETIMEDOUT: return UK_DETIMEDOUT;
    case ECONNREFUSED: return UK_DECONNREFUSED;
    case ELOOP: return UK_DELOOP;
    case ENAMETOOLONG: return UK_DENAMETOOLONG;
    case EHOSTUNREACH: return UK_DEHOSTUNREACH;
    case ENOTEMPTY: return UK_DENOTEMPTY;
    case EDQUOT: return UK_DEDQUOT;
    case ESTALE: return UK_DESTALE;
    case ENOLCK: return UK_DENOLCK;
    case ENOSYS: return UK_DENOSYS;
    case EOVERFLOW: return UK_DEOVERFLOW;
    case ECANCELED: return UK_DECANCELED;
    case EIDRM: return UK_DEIDRM;
    case ENOMSG: return UK_DENOMSG;
    case EILSEQ: return UK_DEILSEQ;
#ifdef ENODATA
    case ENODATA: return UK_DENODATA;
#endif
#ifdef EPROTO
    case EPROTO: return UK_DEPROTO;
#endif
#ifdef ETIME
    case ETIME: return UK_DETIME;
#endif
    case EOPNOTSUPP: return UK_DEOPNOTSUPP;
    case EDEADLK: return UK_DEDEADLK;
    default: return UK_DEIO;
    }
}

/* ---- Darwin open/mmap 常数 (sys/fcntl.h, sys/mman.h 公开值) ---- */
enum {
    UK_D_O_RDONLY = 0x0000, UK_D_O_WRONLY = 0x0001,
    UK_D_O_RDWR = 0x0002, UK_D_O_NONBLOCK = 0x0004,
    UK_D_O_APPEND = 0x0008, UK_D_O_SHLOCK = 0x0010,
    UK_D_O_EXLOCK = 0x0020, UK_D_O_ASYNC = 0x0040,
    UK_D_O_SYNC = 0x0080, UK_D_O_NOFOLLOW = 0x0100,
    UK_D_O_CREAT = 0x0200, UK_D_O_TRUNC = 0x0400,
    UK_D_O_EXCL = 0x0800, UK_D_O_EVTONLY = 0x8000,
    UK_D_O_NOCTTY = 0x20000, UK_D_O_DIRECTORY = 0x100000,
    UK_D_O_SYMLINK = 0x200000, UK_D_O_DSYNC = 0x400000,
    UK_D_O_CLOEXEC = 0x1000000, UK_D_O_ACCMODE = 0x0003
};
enum {
    UK_D_MAP_SHARED = 0x0001, UK_D_MAP_PRIVATE = 0x0002,
    UK_D_MAP_FIXED = 0x0010, UK_D_MAP_ANON = 0x1000,
    UK_D_MAP_JIT = 0x0800, UK_D_PROT_NONE = 0, UK_D_PROT_READ = 1,
    UK_D_PROT_WRITE = 2, UK_D_PROT_EXEC = 4
};
#define UK_DARWIN_PAGE 16384u /* iOS arm64 页大小口径 */

#define UK_DARWIN_NFD 256
#define UK_DARWIN_NREGION 64
#define UK_DARWIN_PATH_CAP 1024

typedef struct {
    int used;
    int host_fd;
    int cloexec;
    uint64_t dir_cookie; /* getdirentries64 续读位置 */
    /* phase3: kind 0=普通 1=kqueue; host_fd2 为 kqueue 占位
     * pipe 写端; guest_path 为 open 解析后 guest 绝对形
     * (dirfd/fchdir 账本, 非文件面为空)。 */
    int kind;
    int host_fd2;
    char guest_path[UK_DARWIN_PATH_CAP];
} uk_darwin_fd;

/* phase3: kqueue 注册账本 (kevent 经 poll 翻译)。 */
typedef struct {
    int used;
    int kq_gfd;
    uint64_t ident;
    int16_t filter;
    uint16_t flags;
    uint32_t fflags;
    int64_t data;
    uint64_t udata;
    uint64_t ext[4];     /* phase13 kevent_qos ext[4] (64 面用前二) */
    uint32_t qos;        /* phase13 kevent_qos_s qos */
    uint32_t xflags;     /* phase13 kevent_qos_s xflags */
    int enabled;
    int triggered;       /* EVFILT_USER/SIGNAL 待投递 */
    uint64_t deadline_ms; /* EVFILT_TIMER 单调截止 */
    int64_t last_data;   /* EV_CLEAR 边沿账 */
    int reported;
    int ino_fd;          /* phase4 VNODE inotify 实例 (-1 无) */
    int ino_wd;          /* phase4 VNODE watch 描述符 */
    int ino_wd_dir;      /* phase4 父目录 watch (unlink 面) */
    char ino_name[256];  /* phase4 父目录事件名过滤 */
    uint32_t pending_fflags; /* phase4 VNODE 累积 NOTE_* */
    int64_t pending_data;    /* phase5 PROC 待投递 data */
} uk_darwin_kev_reg;
/* phase4: Darwin EVFILT/NOTE 公开常数 (sys/event.h) */
enum {
    UK_D_EVFILT_READ = -1, UK_D_EVFILT_WRITE = -2,
    UK_D_EVFILT_VNODE = -4, UK_D_EVFILT_PROC = -5,
    UK_D_EVFILT_SIGNAL = -6, UK_D_EVFILT_TIMER = -7,
    UK_D_EVFILT_USER = -10
};
enum {
    UK_D_NOTE_DELETE = 0x00000001u, UK_D_NOTE_WRITE = 0x00000002u,
    UK_D_NOTE_EXTEND = 0x00000004u, UK_D_NOTE_ATTRIB = 0x00000008u,
    UK_D_NOTE_LINK = 0x00000010u, UK_D_NOTE_RENAME = 0x00000020u,
    UK_D_NOTE_REVOKE = 0x00000040u,
    UK_D_NOTE_EXIT = 0x80000000u,
    UK_D_NOTE_FORK = 0x40000000u, /* phase5 EVFILT_PROC */
    UK_D_NOTE_EXEC = 0x20000000u,
    UK_D_NOTE_REAP = 0x10000000u,
    UK_D_NOTE_SIGNAL = 0x08000000u
};
/* phase13: kevent64/kevent_qos flags 公开常数 (sys/event.h) */
enum {
    UK_D_KEVENT_FLAG_IMMEDIATE = 0x000001u,
    UK_D_KEVENT_FLAG_ERROR_EVENTS = 0x000002u,
    UK_D_KEVENT_FLAG_STACK_DATA = 0x000004u
};
/* phase14: EV_RECEIPT/EV_ERROR 公开常数 (sys/event.h) */
enum {
    UK_D_EV_RECEIPT = 0x0040u,
    UK_D_EV_ERROR = 0x4000u
};
/* phase15: EV_UDATA_SPECIFIC 公开常数 (sys/event.h) */
enum {
    UK_D_EV_UDATA_SPECIFIC = 0x0100u
};
#define UK_DARWIN_NKEV 128

/* phase3: 信号投递帧 (trampoline 账本面)。token 为
 * sigreturn184 校验凭据, saved_mask 为投递前掩码。 */
typedef struct {
    int sig;
    uint64_t handler;
    uint64_t token;
    uint32_t saved_mask;
    int on_altstack;
} uk_darwin_sig_frame;

typedef struct {
    int used;
    uint64_t va, len;
    int prot;
    int shared_file;     /* MAP_SHARED 文件面: munmap/msync 写回 */
    int host_fd;         /* 写回源 (-1 无) */
    uint64_t file_off;
    uint64_t file_len;   /* 写回长度 (原始 len, 非页对齐长) */
} uk_darwin_region;

typedef struct uk_darwin_proc {
    uint8_t *mem;        /* 平坦 guest 内存 (VA == 偏移) */
    uint64_t memsz;
    char rootfs[UK_DARWIN_PATH_CAP]; /* 宿主 rootfs 目录 */
    char cwd[UK_DARWIN_PATH_CAP];    /* guest cwd (绝对) */
    int cwd_fd;          /* phase12 cwd 宿主目录 fd (-1 无) */
    uk_darwin_fd fds[UK_DARWIN_NFD];
    uk_darwin_region regions[UK_DARWIN_NREGION];
    uint64_t mmap_base, mmap_next, mmap_end; /* mmap 竞技场 */
    uint64_t heap_base, heap_brk, heap_end;  /* sbrk 竞技场 */
    uint32_t pid, ppid, uid, gid, euid, egid;
    uint32_t umask_v;
    /* phase2 进程/信号账本 */
    uint32_t pgid, sid, next_pid;
    int allow_fork;      /* 调用方 opt-in 才真宿主 fork */
    struct { uint32_t guest_pid; int host_pid; int reaped; }
        children[64];
    uint64_t sig_handler[32]; /* 0=DFL 1=IGN 其余 guest VA */
    uint32_t sig_flags[32], sig_amask[32];
    uint32_t sig_mask, sig_pending; /* bit sig-1, Darwin 号 */
    uint64_t altstack_sp, altstack_size;
    int32_t altstack_flags;
    uint64_t tsd;        /* platform cthread/TSD 面 */
    uint64_t mach_ticks; /* Mach 时间 trap 计数面 */
    /* 输出汇: fd 1/2 写经此 (NULL 时直写宿主 fd) */
    void (*out_sink)(void *opaque, int fd, const char *buf, size_t len);
    void *out_opaque;
    /* 账本 */
    uk_darwin_kev_reg kev_regs[UK_DARWIN_NKEV]; /* phase3 */
    uint64_t sig_frame_token;  /* 在途投递帧凭据 (0=无) */
    uint32_t sig_frame_mask;   /* 投递前掩码 */
    uint64_t n_total, n_bsd, n_mach, n_platform, n_indirect, n_err;
    uint64_t n_enosys, findings; /* SELinux would-deny finding 计数 */
    uint64_t n_fork, n_socket, n_signal;
    uint64_t n_fork_denied, n_kqueue, n_kevent, n_rights;
    uint64_t n_sig_deliver, n_openat;
    uint64_t n_xattr; /* phase4 */
    uint64_t n_time, n_proc_note; /* phase5 */
    uint64_t n_attr, n_spawn_denied; /* phase6 */
    uint64_t n_attr_bulk, n_vol; /* phase7 */
    uint64_t n_attr_pack; /* phase8 PACK_INVAL 省略组计数 */
    uint64_t n_attr_trunc, n_attr_report; /* phase9 截断/REPORT */
    uint64_t n_attr_at; /* phase10 getattrlistat/setattrlistat */
    uint64_t n_bulk_error; /* phase11 bulk CMN_ERROR 条目 */
    uint64_t n_resolve_mismatch; /* phase12 失配解析次数 */
    uint64_t n_kevent_qos; /* phase13 kevent_qos374 次数 */
    uint64_t n_kevent_receipt; /* phase14 EV_RECEIPT 回执条目 */
    uint64_t n_kevent_error_events; /* phase14 ERROR_EVENTS 条目 */
    uint64_t n_kevent_udata_specific; /* phase15 specific 变更 */
    int last_nr, last_errno;
} uk_darwin_proc;

UK_DARWIN_FN void uk_darwin_proc_init(uk_darwin_proc *p, uint8_t *mem,
                                      uint64_t memsz, const char *rootfs) {
    int i;
    memset(p, 0, sizeof(*p));
    p->mem = mem; p->memsz = memsz;
    snprintf(p->rootfs, sizeof(p->rootfs), "%s",
             rootfs && rootfs[0] ? rootfs : ".");
    snprintf(p->cwd, sizeof(p->cwd), "/");
    p->cwd_fd = -1; /* phase12 */
    for (i = 0; i < UK_DARWIN_NFD; i++) {
        p->fds[i].host_fd = -1; p->fds[i].host_fd2 = -1;
    }
    for (i = 0; i < 3; i++) {
        p->fds[i].used = 1; p->fds[i].host_fd = i;
    }
    /* 竞技场默认: guest 内存上半 mmap, heap 紧随其下四分之一;
     * 调用方可改字段后用 (须在首次 mmap/sbrk 前)。 */
    p->mmap_base = p->mmap_next = memsz / 2;
    p->mmap_end = memsz;
    p->heap_base = p->heap_brk = memsz / 4;
    p->heap_end = memsz / 2;
    p->pid = 1000; p->ppid = 1;
    p->uid = p->euid = 501; p->gid = p->egid = 501; /* iOS mobile */
    p->umask_v = 022;
    p->pgid = p->sid = p->pid;
    p->next_pid = p->pid + 1;
    p->altstack_flags = 0x0004; /* SS_DISABLE */
}

UK_DARWIN_FN void uk_darwin_proc_close(uk_darwin_proc *p) {
    int i;
    for (i = 3; i < UK_DARWIN_NFD; i++) {
        if (p->fds[i].used && p->fds[i].host_fd >= 3)
            close(p->fds[i].host_fd);
        if (p->fds[i].used && p->fds[i].host_fd2 >= 3)
            close(p->fds[i].host_fd2);
    }
    for (i = 0; i < UK_DARWIN_NKEV; i++)
        if (p->kev_regs[i].used && p->kev_regs[i].ino_fd >= 3)
            close(p->kev_regs[i].ino_fd); /* phase4 VNODE */
    if (p->cwd_fd >= 3) close(p->cwd_fd); /* phase12 */
    p->cwd_fd = -1;
    memset(p->fds, 0, sizeof(p->fds));
    memset(p->kev_regs, 0, sizeof(p->kev_regs));
}

/* ---- guest 内存 copyin/out (边界 + PROT_NONE 区校验) ---- */
UK_DARWIN_FN int uk_darwin_mem_ok(uk_darwin_proc *p, uint64_t va,
                                  uint64_t len, int write) {
    int i;
    if (va > p->memsz || len > p->memsz - va) return 0;
    for (i = 0; i < UK_DARWIN_NREGION; i++) {
        uk_darwin_region *r = &p->regions[i];
        if (!r->used || !len) continue;
        if (va < r->va + r->len && va + len > r->va) {
            if (r->prot == UK_D_PROT_NONE) return 0;
            if (write && !(r->prot & UK_D_PROT_WRITE)) return 0;
            if (!write && !(r->prot & UK_D_PROT_READ) &&
                !(r->prot & UK_D_PROT_WRITE)) return 0;
        }
    }
    return 1;
}
UK_DARWIN_FN int uk_darwin_copyin(uk_darwin_proc *p, uint64_t va,
                                  void *dst, uint64_t len) {
    if (!uk_darwin_mem_ok(p, va, len, 0)) return UK_DEFAULT;
    if (len) memcpy(dst, p->mem + va, (size_t)len);
    return 0;
}
UK_DARWIN_FN int uk_darwin_copyout(uk_darwin_proc *p, uint64_t va,
                                   const void *src, uint64_t len) {
    if (!uk_darwin_mem_ok(p, va, len, 1)) return UK_DEFAULT;
    if (len) memcpy(p->mem + va, src, (size_t)len);
    return 0;
}
UK_DARWIN_FN int uk_darwin_copyinstr(uk_darwin_proc *p, uint64_t va,
                                     char *dst, size_t cap) {
    uint64_t i;
    if (!cap) return UK_DENAMETOOLONG;
    for (i = 0; i + 1 < cap; i++) {
        char c;
        int e = uk_darwin_copyin(p, va + i, &c, 1);
        if (e) return e;
        dst[i] = c;
        if (!c) return 0;
    }
    return UK_DENAMETOOLONG;
}

/* ---- guest 路径 -> 宿主路径 ----
 * 词法规范化在 guest 根内收口 (.. 不越 guest 根, chroot 形);
 * 符号链接逐分量按 guest 语义展开: 绝对目标回 guest 根重解,
 * 相对目标以链接所在 guest 目录为基; 末分量是否展开由
 * follow_last 决定 (lstat/readlink/unlink 不展开)。展开后
 * 宿主路径恒在 rootfs 之下, 逃逸链接不静默跟随到宿主。 */
UK_DARWIN_FN int uk_darwin_norm_guest(const char *in, char *out,
                                      size_t cap) {
    /* in 须为绝对 guest 路径; 输出规范形 (无尾斜杠, 根为 /) */
    char tmp[UK_DARWIN_PATH_CAP];
    char *parts[128];
    int n = 0, i;
    size_t len;
    if (strlen(in) >= sizeof(tmp)) return UK_DENAMETOOLONG;
    snprintf(tmp, sizeof(tmp), "%s", in);
    {
        char *save = NULL, *tok = strtok_r(tmp, "/", &save);
        while (tok) {
            if (!strcmp(tok, ".")) { /* skip */ }
            else if (!strcmp(tok, "..")) { if (n > 0) n--; }
            else {
                if (n >= 128) return UK_DENAMETOOLONG;
                parts[n++] = tok;
            }
            tok = strtok_r(NULL, "/", &save);
        }
    }
    len = 0;
    if (cap < 2) return UK_DENAMETOOLONG;
    out[len++] = '/'; out[len] = 0;
    for (i = 0; i < n; i++) {
        size_t pl = strlen(parts[i]);
        if (len + pl + 2 > cap) return UK_DENAMETOOLONG;
        if (len > 1) out[len++] = '/';
        memcpy(out + len, parts[i], pl); len += pl; out[len] = 0;
    }
    return 0;
}

UK_DARWIN_FN int uk_darwin_join_host(uk_darwin_proc *p,
                                     const char *guest_abs, char *out,
                                     size_t cap) {
    size_t rl = strlen(p->rootfs);
    while (rl > 1 && p->rootfs[rl - 1] == '/') rl--;
    if (!strcmp(guest_abs, "/")) {
        if (rl + 1 > cap) return UK_DENAMETOOLONG;
        memcpy(out, p->rootfs, rl); out[rl] = 0;
        return 0;
    }
    if (rl + strlen(guest_abs) + 1 > cap) return UK_DENAMETOOLONG;
    memcpy(out, p->rootfs, rl);
    snprintf(out + rl, cap - rl, "%s", guest_abs);
    return 0;
}

/* phase12: 失配解析前置声明 (定义在 uk_darwin_resolve 后) */
UK_DARWIN_FN int uk_darwin_dir_mismatch(uk_darwin_proc *p, int hfd,
                                        const char *base);
UK_DARWIN_FN int uk_darwin_resolve_mismatch(
    uk_darwin_proc *p, int hfd, const char *base, const char *path,
    int follow_last, char *host_out, size_t hcap, char *guest_out,
    size_t gcap, int depth);

/* 解析 guest 路径 (可相对 cwd) 到宿主路径; guest_out 回规范
 * guest 绝对形 (展开后)。返回 Darwin errno 或 0。 */
UK_DARWIN_FN int uk_darwin_resolve(uk_darwin_proc *p, const char *path,
                                   int follow_last, char *host_out,
                                   size_t hcap, char *guest_out,
                                   size_t gcap) {
    char cur[UK_DARWIN_PATH_CAP], joined[UK_DARWIN_PATH_CAP * 2];
    int hops;
    if (!path || !path[0]) return UK_DENOENT;
    if (path[0] == '/')
        snprintf(joined, sizeof(joined), "%s", path);
    else if (p->cwd_fd >= 0 &&
             uk_darwin_dir_mismatch(p, p->cwd_fd, p->cwd))
        /* phase12: cwd 已删/改名/被替换, 以 cwd inode 为基 */
        return uk_darwin_resolve_mismatch(
            p, p->cwd_fd, p->cwd, path, follow_last, host_out, hcap,
            guest_out, gcap, 0);
    else
        snprintf(joined, sizeof(joined), "%s/%s", p->cwd, path);
    {
        int e = uk_darwin_norm_guest(joined, cur, sizeof(cur));
        if (e) return e;
    }
    for (hops = 0; hops < 40; hops++) {
        /* 逐分量查链接: 找最左的链接分量 */
        char probe[UK_DARWIN_PATH_CAP];
        size_t cl = strlen(cur), i;
        int restarted = 0;
        for (i = 1; i <= cl; i++) {
            struct stat st;
            char host[UK_DARWIN_PATH_CAP];
            int last = (i == cl);
            if (!last && cur[i] != '/') continue;
            if (i >= sizeof(probe)) return UK_DENAMETOOLONG;
            memcpy(probe, cur, i); probe[i] = 0;
            if (last && !follow_last) break;
            {
                int e = uk_darwin_join_host(p, probe, host, sizeof(host));
                if (e) return e;
            }
            if (lstat(host, &st) != 0) break; /* 不存在: 余下词法面 */
            if (!S_ISLNK(st.st_mode)) continue;
            {
                char target[UK_DARWIN_PATH_CAP];
                char rest[UK_DARWIN_PATH_CAP];
                char next[UK_DARWIN_PATH_CAP * 2];
                ssize_t tl = readlink(host, target, sizeof(target) - 1);
                const char *slash;
                if (tl < 0) return uk_darwin_errno_from_host(errno);
                target[tl] = 0;
                snprintf(rest, sizeof(rest), "%s", cur + i);
                if (target[0] == '/') {
                    snprintf(next, sizeof(next), "%s%s", target, rest);
                } else {
                    char dir[UK_DARWIN_PATH_CAP];
                    snprintf(dir, sizeof(dir), "%s", probe);
                    slash = strrchr(dir, '/');
                    if (slash && slash != dir) *(char *)slash = 0;
                    else snprintf(dir, sizeof(dir), "/");
                    snprintf(next, sizeof(next), "%s/%s%s", dir, target,
                             rest);
                }
                {
                    int e = uk_darwin_norm_guest(next, cur, sizeof(cur));
                    if (e) return e;
                }
                restarted = 1;
                break;
            }
        }
        if (!restarted) break;
    }
    if (hops >= 40) return UK_DELOOP;
    if (guest_out) {
        if (strlen(cur) + 1 > gcap) return UK_DENAMETOOLONG;
        snprintf(guest_out, gcap, "%s", cur);
    }
    return uk_darwin_join_host(p, cur, host_out, hcap);
}

/* ---- phase12: 失配 dirfd/cwd 逐分量解析 ----
 * 账本 guest 路径与目录 inode 身份失配 (已删/改名/被同名
 * 替换/被移动) 时, 相对路径以宿主目录 fd 本体为基逐分量
 * 走查 (openat/fstatat/readlinkat fd 链): 普通分量下行,
 * 符号链接分量相对目标按 guest 逻辑目录展开 (guest_out
 * 记展开形), 绝对目标与越 guest 根的相对目标回 guest 根
 * 重解; 实际链接目标经 /proc/self/fd 回查不在 rootfs 内
 * (目录被移到浅层时相对目标实际越界) 同样回 guest 展开
 * 重解, 不逃逸宿主。走查通过后宿主路径回词法形
 * /proc/self/fd/<hfd>/[../]<分量...>, 宿主内核按同一
 * inode 链解析; 不存在分量余下词法面由宿主回 ENOENT
 * (创建面落改名目录、已删/被替换面不误入新目录)。
 * .. 先按账本深度收口, 实际 上行在 rootfs inode 处钳制。 */
#ifndef O_PATH
#define O_PATH 0 /* 非 Linux 宿主回退普通只读目录面 */
#endif
UK_DARWIN_FN int uk_darwin_dup3(int fd) {
    if (fd < 0) return -1;
    return fcntl(fd, F_DUPFD_CLOEXEC, 3);
}
UK_DARWIN_FN int uk_darwin_dir_mismatch(uk_darwin_proc *p, int hfd,
                                        const char *base) {
    char base_host[UK_DARWIN_PATH_CAP];
    struct stat st, bst;
    if (hfd < 0 || fstat(hfd, &st) < 0) return 0;
    if (uk_darwin_join_host(p, base, base_host,
                            sizeof(base_host)) != 0)
        return 1;
    return !(stat(base_host, &bst) == 0 &&
             bst.st_dev == st.st_dev && bst.st_ino == st.st_ino);
}
UK_DARWIN_FN int uk_darwin_host_within_rootfs(uk_darwin_proc *p,
                                              int fd) {
    char actual[UK_DARWIN_PATH_CAP], root_real[UK_DARWIN_PATH_CAP];
    char proc[64];
    ssize_t n;
    size_t rl;
    if (!realpath(p->rootfs, root_real)) return 0;
    snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
    n = readlink(proc, actual, sizeof(actual) - 1);
    if (n < 0) return 0;
    actual[n] = 0;
    rl = strlen(actual);
    if (rl > 10 && !strcmp(actual + rl - 10, " (deleted)"))
        actual[rl - 10] = 0;
    if (!strcmp(root_real, "/")) return actual[0] == '/';
    rl = strlen(root_real);
    return !strcmp(actual, root_real) ||
           (strncmp(actual, root_real, rl) == 0 && actual[rl] == '/');
}
UK_DARWIN_FN int uk_darwin_guest_depth(const char *g) {
    int d = 0;
    const char *s;
    if (!strcmp(g, "/")) return 0;
    for (s = g; *s; s++) if (*s == '/') d++;
    return d;
}
UK_DARWIN_FN int uk_darwin_gdir_append(char *gdir, size_t cap,
                                       const char *comp) {
    char ng[UK_DARWIN_PATH_CAP];
    if (snprintf(ng, sizeof(ng), "%s%s%s", gdir,
                 strcmp(gdir, "/") ? "/" : "", comp) >=
        (int)sizeof(ng))
        return UK_DENAMETOOLONG;
    if (strlen(ng) + 1 > cap) return UK_DENAMETOOLONG;
    snprintf(gdir, cap, "%s", ng);
    return 0;
}
UK_DARWIN_FN int uk_darwin_resolve_mismatch(
    uk_darwin_proc *p, int hfd, const char *base, const char *path,
    int follow_last, char *host_out, size_t hcap, char *guest_out,
    size_t gcap, int depth) {
    char tmp[UK_DARWIN_PATH_CAP];
    char *comps[128];
    int n = 0, up = 0, up_actual = 0, i, cur, done = 0;
    int base_depth;
    char gdir[UK_DARWIN_PATH_CAP]; /* cur 的 guest 逻辑目录 */
    char glog[UK_DARWIN_PATH_CAP]; /* 最终 guest 逻辑形 */
    if (depth > 40) return UK_DELOOP;
    if (strlen(path) >= sizeof(tmp)) return UK_DENAMETOOLONG;
    snprintf(tmp, sizeof(tmp), "%s", path);
    base_depth = uk_darwin_guest_depth(base);
    {
        char *save = NULL, *tok = strtok_r(tmp, "/", &save);
        while (tok) {
            if (!strcmp(tok, ".")) { /* skip */ }
            else if (!strcmp(tok, "..")) {
                if (n > 0) n--;
                else if (up < base_depth) up++;
            } else {
                if (n >= 128) return UK_DENAMETOOLONG;
                comps[n++] = tok;
            }
            tok = strtok_r(NULL, "/", &save);
        }
    }
    snprintf(gdir, sizeof(gdir), "%s", base);
    for (i = 0; i < up; i++) {
        char *sl = strrchr(gdir, '/');
        if (sl && sl != gdir) *sl = 0;
        else snprintf(gdir, sizeof(gdir), "/");
    }
    p->n_resolve_mismatch++;
    cur = uk_darwin_dup3(hfd);
    if (cur < 0) return uk_darwin_errno_from_host(errno);
    for (i = 0; i < up; i++) {
        char root_host[UK_DARWIN_PATH_CAP];
        struct stat cst, rst;
        int parent;
        if (uk_darwin_join_host(p, "/", root_host,
                                sizeof(root_host)) == 0 &&
            stat(root_host, &rst) == 0 && fstat(cur, &cst) == 0 &&
            cst.st_dev == rst.st_dev && cst.st_ino == rst.st_ino)
            break; /* 实际已在 rootfs, .. 钳制不逃逸 */
        parent = openat(cur, "..", O_PATH | O_DIRECTORY | O_CLOEXEC);
        if (parent < 0) break;
        close(cur); cur = parent; up_actual++;
    }
    for (i = 0; i < n && !done; i++) {
        struct stat lst;
        int last = (i == n - 1), j, e;
        if (fstatat(cur, comps[i], &lst, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno == ENOENT || errno == ENOTDIR) {
                snprintf(glog, sizeof(glog), "%s", gdir);
                for (j = i; j < n; j++) {
                    e = uk_darwin_gdir_append(glog, sizeof(glog),
                                              comps[j]);
                    if (e) { close(cur); return e; }
                }
                done = 1; break;
            }
            e = uk_darwin_errno_from_host(errno);
            close(cur); return e;
        }
        if (S_ISLNK(lst.st_mode) && (!last || follow_last)) {
            char target[UK_DARWIN_PATH_CAP];
            char rest[UK_DARWIN_PATH_CAP];
            char expanded[UK_DARWIN_PATH_CAP * 2];
            char norm[UK_DARWIN_PATH_CAP];
            ssize_t tl = readlinkat(cur, comps[i], target,
                                    sizeof(target) - 1);
            if (tl < 0) {
                e = uk_darwin_errno_from_host(errno);
                close(cur); return e;
            }
            target[tl] = 0;
            rest[0] = 0;
            for (j = i + 1; j < n; j++) {
                size_t l = strlen(rest);
                if (snprintf(rest + l, sizeof(rest) - l, "/%s",
                             comps[j]) >= (int)(sizeof(rest) - l)) {
                    close(cur); return UK_DENAMETOOLONG;
                }
            }
            if (target[0] == '/') {
                if (snprintf(expanded, sizeof(expanded), "%s%s",
                             target, rest) >= (int)sizeof(expanded)) {
                    close(cur); return UK_DENAMETOOLONG;
                }
                close(cur);
                return uk_darwin_resolve(p, expanded, follow_last,
                                         host_out, hcap, guest_out,
                                         gcap);
            }
            if (snprintf(expanded, sizeof(expanded), "%s/%s%s",
                         gdir, target, rest) >=
                (int)sizeof(expanded)) {
                close(cur); return UK_DENAMETOOLONG;
            }
            {
                /* 相对目标越 guest 根, 或实际目标越 rootfs
                 * (目录被移到浅层), 均回 guest 展开重解 */
                int d = uk_darwin_guest_depth(gdir), esc = 0, tfd;
                char ttmp[UK_DARWIN_PATH_CAP];
                char *save = NULL, *tok;
                snprintf(ttmp, sizeof(ttmp), "%s", target);
                tok = strtok_r(ttmp, "/", &save);
                while (tok) {
                    if (!strcmp(tok, "..")) {
                        if (d > 0) d--; else esc = 1;
                    } else if (strcmp(tok, ".")) d++;
                    tok = strtok_r(NULL, "/", &save);
                }
                if (!esc) {
                    tfd = openat(cur, comps[i],
                                 O_PATH | O_CLOEXEC);
                    if (tfd >= 0) {
                        if (!uk_darwin_host_within_rootfs(p, tfd))
                            esc = 1;
                        close(tfd);
                    }
                }
                if (esc) {
                    e = uk_darwin_norm_guest(expanded, norm,
                                             sizeof(norm));
                    close(cur);
                    if (e) return e;
                    return uk_darwin_resolve(p, norm, follow_last,
                                             host_out, hcap,
                                             guest_out, gcap);
                }
            }
            {
                char dirpart[UK_DARWIN_PATH_CAP * 2];
                if (snprintf(dirpart, sizeof(dirpart), "%s/%s",
                             gdir, target) >= (int)sizeof(dirpart)) {
                    close(cur); return UK_DENAMETOOLONG;
                }
                e = uk_darwin_norm_guest(dirpart, norm, sizeof(norm));
                if (e) { close(cur); return e; }
            }
            if (last) {
                snprintf(glog, sizeof(glog), "%s", norm);
                done = 1; break;
            }
            snprintf(gdir, sizeof(gdir), "%s", norm);
            {
                int next = openat(cur, comps[i],
                                  O_PATH | O_DIRECTORY | O_CLOEXEC);
                if (next < 0) {
                    if (errno == ENOTDIR || errno == ENOENT) {
                        snprintf(glog, sizeof(glog), "%s%s", gdir,
                                 rest);
                        done = 1; break;
                    }
                    e = uk_darwin_errno_from_host(errno);
                    close(cur); return e;
                }
                close(cur); cur = next;
            }
            continue;
        }
        if (last) {
            snprintf(glog, sizeof(glog), "%s", gdir);
            e = uk_darwin_gdir_append(glog, sizeof(glog), comps[i]);
            if (e) { close(cur); return e; }
            done = 1; break;
        }
        if (!S_ISDIR(lst.st_mode)) {
            snprintf(glog, sizeof(glog), "%s", gdir);
            for (j = i; j < n; j++) {
                e = uk_darwin_gdir_append(glog, sizeof(glog),
                                          comps[j]);
                if (e) { close(cur); return e; }
            }
            done = 1; break;
        }
        {
            int next = openat(cur, comps[i],
                              O_PATH | O_DIRECTORY | O_CLOEXEC);
            if (next < 0) {
                if (errno == EACCES) { /* 仅搜索权限: 词法面 */
                    snprintf(glog, sizeof(glog), "%s", gdir);
                    for (j = i; j < n; j++) {
                        e = uk_darwin_gdir_append(glog,
                                                  sizeof(glog),
                                                  comps[j]);
                        if (e) { close(cur); return e; }
                    }
                    done = 1; break;
                }
                e = uk_darwin_errno_from_host(errno);
                close(cur); return e;
            }
            close(cur); cur = next;
            e = uk_darwin_gdir_append(gdir, sizeof(gdir), comps[i]);
            if (e) { close(cur); return e; }
        }
    }
    if (!done) snprintf(glog, sizeof(glog), "%s", gdir);
    close(cur);
    if (guest_out) {
        if (strlen(glog) + 1 > gcap) return UK_DENAMETOOLONG;
        snprintf(guest_out, gcap, "%s", glog);
    }
    {
        char rel[UK_DARWIN_PATH_CAP];
        rel[0] = 0;
        for (i = 0; i < up_actual; i++) {
            size_t l = strlen(rel);
            if (snprintf(rel + l, sizeof(rel) - l, "../") >=
                (int)(sizeof(rel) - l))
                return UK_DENAMETOOLONG;
        }
        for (i = 0; i < n; i++) {
            size_t l = strlen(rel);
            if (snprintf(rel + l, sizeof(rel) - l, "%s%s", comps[i],
                         i + 1 < n ? "/" : "") >=
                (int)(sizeof(rel) - l))
                return UK_DENAMETOOLONG;
        }
        if (!rel[0]) {
            if (snprintf(host_out, hcap, "/proc/self/fd/%d", hfd) >=
                (int)hcap)
                return UK_DENAMETOOLONG;
        } else if (snprintf(host_out, hcap, "/proc/self/fd/%d/%s",
                            hfd, rel) >= (int)hcap) {
            return UK_DENAMETOOLONG;
        }
    }
    return 0;
}

UK_DARWIN_FN int uk_darwin_fd_alloc(uk_darwin_proc *p, int host_fd,
                                    int cloexec) {
    int i;
    for (i = 0; i < UK_DARWIN_NFD; i++) {
        if (!p->fds[i].used) {
            p->fds[i].used = 1; p->fds[i].host_fd = host_fd;
            p->fds[i].cloexec = cloexec; p->fds[i].dir_cookie = 0;
            p->fds[i].kind = 0; p->fds[i].host_fd2 = -1;
            p->fds[i].guest_path[0] = 0;
            return i;
        }
    }
    return -1;
}
UK_DARWIN_FN int uk_darwin_fd_host(uk_darwin_proc *p, uint64_t gfd) {
    if (gfd >= UK_DARWIN_NFD || !p->fds[gfd].used) return -1;
    return p->fds[gfd].host_fd;
}

/* ---- phase3: openat 族 dirfd 解析 ----
 * Darwin AT 常数 (sys/fcntl.h 公开值): AT_FDCWD=-2 (与 Linux
 * -100 分账), AT_EACCESS=0x10, AT_SYMLINK_FOLLOW=0x40,
 * AT_REMOVEDIR=0x80, AT_SYMLINK_NOFOLLOW=0x20。绝对路径
 * 忽略 dirfd; 相对路径以 dirfd 的 guest 路径账本为基
 * (AT_FDCWD 以 cwd 为基), .. 在 guest 根收口不逃逸。 */
enum {
    UK_D_AT_FDCWD = -2, UK_D_AT_EACCESS = 0x0010,
    UK_D_AT_SYMLINK_NOFOLLOW = 0x0020,
    UK_D_AT_SYMLINK_FOLLOW = 0x0040, UK_D_AT_REMOVEDIR = 0x0080
};
UK_DARWIN_FN int uk_darwin_resolve_at_depth(uk_darwin_proc *p,
                                            int64_t dirfd,
                                            const char *path,
                                            int follow_last,
                                            char *host_out,
                                            size_t hcap,
                                            char *guest_out,
                                            size_t gcap, int depth) {
    char joined[UK_DARWIN_PATH_CAP * 2];
    const char *base;
    if (depth > 40) return UK_DELOOP;
    if (!path || !path[0]) return UK_DENOENT;
    if (path[0] == '/')
        return uk_darwin_resolve(p, path, follow_last, host_out,
                                 hcap, guest_out, gcap);
    if (dirfd == UK_D_AT_FDCWD) {
        base = p->cwd;
        /* phase12: cwd 失配时 AT_FDCWD 以 cwd inode 为基 */
        if (p->cwd_fd >= 0 &&
            uk_darwin_dir_mismatch(p, p->cwd_fd, base))
            return uk_darwin_resolve_mismatch(
                p, p->cwd_fd, base, path, follow_last, host_out,
                hcap, guest_out, gcap, depth);
    } else {
        struct stat st;
        if (dirfd < 0 || dirfd >= UK_DARWIN_NFD ||
            !p->fds[dirfd].used)
            return UK_DEBADF;
        if (p->fds[dirfd].kind != 0 ||
            fstat(p->fds[dirfd].host_fd, &st) < 0)
            return UK_DEBADF;
        if (!S_ISDIR(st.st_mode)) return UK_DENOTDIR;
        if (!p->fds[dirfd].guest_path[0]) return UK_DENOTDIR;
        base = p->fds[dirfd].guest_path;
        /* phase11/12: 账本路径与 dirfd inode 身份失配 (目录
         * 已删/改名/被同名替换/被移动) 时, 相对路径改走
         * 宿主 dirfd 本体逐分量解析 (phase11 ./../单分量面
         * 同源, phase12 扩多分量/链接分量), 不再按账本
         * 路径误入新目录或误报 ENOENT。 */
        if (uk_darwin_dir_mismatch(p, p->fds[dirfd].host_fd, base))
            return uk_darwin_resolve_mismatch(
                p, p->fds[dirfd].host_fd, base, path, follow_last,
                host_out, hcap, guest_out, gcap, depth);
    }
    if (snprintf(joined, sizeof(joined), "%s/%s", base, path) >=
        (int)sizeof(joined))
        return UK_DENAMETOOLONG;
    return uk_darwin_resolve(p, joined, follow_last, host_out,
                             hcap, guest_out, gcap);
}
UK_DARWIN_FN int uk_darwin_resolve_at(uk_darwin_proc *p, int64_t dirfd,
                                      const char *path, int follow_last,
                                      char *host_out, size_t hcap,
                                      char *guest_out, size_t gcap) {
    return uk_darwin_resolve_at_depth(p, dirfd, path, follow_last,
                                      host_out, hcap, guest_out,
                                      gcap, 0);
}

/* ---- phase3: 信号投递账本 ----
 * 取最低号待决且未掩且有 handler 的信号, 建投递帧:
 * 清待决, 掩码 |= sa_mask + (NODEFER 外) 本信号,
 * SA_RESETHAND 复位 handler, SA_ONSTACK 记 altstack 面。
 * 回信号号, 无可投递回 0。guest PC 重定向到 handler 需
 * trap next-pc 接缝 (uk_arm64 trap 只回 x[]), 本面只建帧
 * 不冒充已执行 guest trampoline; sigreturn184 凭 token
 * 恢复投递前掩码。SA 常数 (sys/signal.h 公开值)。 */
enum {
    UK_D_SA_ONSTACK = 0x0001, UK_D_SA_RESTART = 0x0002,
    UK_D_SA_RESETHAND = 0x0004, UK_D_SA_NODEFER = 0x0010,
    UK_D_SA_SIGINFO = 0x0040
};
UK_DARWIN_FN int uk_darwin_sig_deliver(uk_darwin_proc *p,
                                       uk_darwin_sig_frame *fr) {
    int dsig;
    for (dsig = 1; dsig <= 31; dsig++) {
        uint32_t bit = 1u << (dsig - 1);
        uint64_t h = p->sig_handler[dsig];
        if (!(p->sig_pending & bit)) continue;
        if (p->sig_mask & bit) continue;
        if (h == 0 || h == 1) continue;
        p->sig_pending &= ~bit;
        fr->sig = dsig;
        fr->handler = h;
        fr->saved_mask = p->sig_mask;
        fr->on_altstack = !!(p->sig_flags[dsig] & UK_D_SA_ONSTACK) &&
                          !(p->altstack_flags & 0x0004);
        p->sig_mask |= p->sig_amask[dsig];
        if (!(p->sig_flags[dsig] & UK_D_SA_NODEFER))
            p->sig_mask |= bit;
        p->sig_mask &= ~((1u << 8) | (1u << 16));
        if (p->sig_flags[dsig] & UK_D_SA_RESETHAND)
            p->sig_handler[dsig] = 0;
        fr->token = 0x73696700ull | (uint64_t)dsig |
                    ((uint64_t)(++p->n_sig_deliver) << 16);
        p->sig_frame_token = fr->token;
        p->sig_frame_mask = fr->saved_mask;
        return dsig;
    }
    return 0;
}

UK_DARWIN_FN uint64_t uk_darwin_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull +
           (uint64_t)ts.tv_nsec / 1000000ull;
}

/* phase4: EVFILT_VNODE inotify 翻译。注册时按 guest fd 的
 * guest_path 账本解析宿主路径建 watch (无账本时 /proc/self/fd
 * 面); 事件排空累积 NOTE_* 到 pending_fflags, 投递后清账。
 * 非 Linux 宿主响亮 EOPNOTSUPP 不假成功。 */
UK_DARWIN_FN uint32_t uk_darwin_note_mask_to_in(uint32_t ff) {
#if defined(__linux__)
    uint32_t m = 0;
    if (ff & UK_D_NOTE_DELETE) m |= IN_DELETE_SELF | IN_MOVE_SELF;
    if (ff & UK_D_NOTE_WRITE) m |= IN_MODIFY;
    if (ff & UK_D_NOTE_EXTEND) m |= IN_MODIFY;
    if (ff & UK_D_NOTE_ATTRIB) m |= IN_ATTRIB;
    if (ff & UK_D_NOTE_LINK) m |= IN_ATTRIB;
    if (ff & UK_D_NOTE_RENAME) m |= IN_MOVE_SELF;
    if (ff & UK_D_NOTE_REVOKE) m |= IN_DELETE_SELF;
    return m ? m : IN_MODIFY;
#else
    (void)ff; return 0;
#endif
}
UK_DARWIN_FN int uk_darwin_vnode_watch(uk_darwin_proc *p,
                                       uk_darwin_kev_reg *reg) {
#if defined(__linux__)
    char host[UK_DARWIN_PATH_CAP];
    int ifd, wd, e;
    if (reg->ino_fd >= 3) return 0; /* 已建 watch, 更新面 */
    ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (ifd < 0) return uk_darwin_errno_from_host(errno);
    if (p->fds[reg->ident].guest_path[0]) {
        e = uk_darwin_resolve(p, p->fds[reg->ident].guest_path, 1,
                              host, sizeof(host), NULL, 0);
        if (e) { close(ifd); return e; }
    } else {
        snprintf(host, sizeof(host), "/proc/self/fd/%d",
                 p->fds[reg->ident].host_fd);
    }
    wd = inotify_add_watch(ifd, host,
                           uk_darwin_note_mask_to_in(reg->fflags) |
                           IN_DELETE_SELF | IN_MOVE_SELF);
    if (wd < 0) {
        e = uk_darwin_errno_from_host(errno);
        close(ifd);
        return e;
    }
    reg->ino_fd = ifd;
    reg->ino_wd = wd;
    reg->ino_wd_dir = -1;
    reg->ino_name[0] = 0;
    /* fd 打开时 unlink 不触发 IN_DELETE_SELF (inode 存活),
     * 另 watch 父目录按名收 IN_DELETE/IN_MOVED_FROM。 */
    {
        char dir[UK_DARWIN_PATH_CAP];
        const char *slash = strrchr(host, '/');
        if (slash && slash != host &&
            (size_t)(slash - host) < sizeof(dir) &&
            strlen(slash + 1) < sizeof(reg->ino_name)) {
            memcpy(dir, host, (size_t)(slash - host));
            dir[slash - host] = 0;
            snprintf(reg->ino_name, sizeof(reg->ino_name),
                     "%s", slash + 1);
            reg->ino_wd_dir = inotify_add_watch(
                ifd, dir, IN_DELETE | IN_MOVED_FROM);
        }
    }
    reg->pending_fflags = 0;
    return 0;
#else
    (void)p; (void)reg;
    return UK_DEOPNOTSUPP;
#endif
}
UK_DARWIN_FN void uk_darwin_vnode_drain(uk_darwin_kev_reg *reg) {
#if defined(__linux__)
    char buf[4096];
    ssize_t n;
    int burst = 0;
    if (reg->ino_fd < 3) return;
    for (;;) {
        n = read(reg->ino_fd, buf, sizeof(buf));
        if (n <= 0) {
            /* 同一操作多事件 (如 unlink 的 ATTRIB 后 DELETE_SELF)
             * 合并窗: 首批后等 5ms 再排一次, 同 kqueue 合并面 */
            struct pollfd pfd;
            if (!burst) break;
            burst = 0;
            pfd.fd = reg->ino_fd; pfd.events = POLLIN;
            pfd.revents = 0;
            if (poll(&pfd, 1, 5) <= 0) break;
            continue;
        }
        burst = 1;
        ssize_t off = 0;
        while (off + (ssize_t)sizeof(struct inotify_event) <= n) {
            struct inotify_event *ev =
                (struct inotify_event *)(buf + off);
            if (ev->wd == reg->ino_wd_dir && ev->len &&
                !strcmp(ev->name, reg->ino_name)) {
                if (ev->mask & IN_DELETE)
                    reg->pending_fflags |= UK_D_NOTE_DELETE;
                if (ev->mask & IN_MOVED_FROM)
                    reg->pending_fflags |= UK_D_NOTE_RENAME |
                                           UK_D_NOTE_DELETE;
            } else if (ev->wd == reg->ino_wd) {
            if (ev->mask & IN_MODIFY)
                reg->pending_fflags |= UK_D_NOTE_WRITE |
                                       UK_D_NOTE_EXTEND;
            if (ev->mask & IN_ATTRIB)
                reg->pending_fflags |= UK_D_NOTE_ATTRIB |
                                       UK_D_NOTE_LINK;
            if (ev->mask & IN_DELETE_SELF)
                reg->pending_fflags |= UK_D_NOTE_DELETE |
                                       UK_D_NOTE_REVOKE;
            if (ev->mask & IN_MOVE_SELF)
                reg->pending_fflags |= UK_D_NOTE_RENAME |
                                       UK_D_NOTE_DELETE;
            }
            off += (ssize_t)sizeof(struct inotify_event) +
                   (ssize_t)ev->len;
        }
    }
#else
    (void)reg;
#endif
}
UK_DARWIN_FN void uk_darwin_kev_reg_clear(uk_darwin_kev_reg *reg) {
    if (reg->ino_fd >= 3) close(reg->ino_fd);
    reg->ino_fd = -1;
    reg->ino_wd = -1;
    reg->ino_wd_dir = -1;
    reg->ino_name[0] = 0;
    reg->pending_fflags = 0;
    reg->used = 0;
}
/* phase5: EVFILT_PROC 待投递账本。fork/kill 真事件发生时
 * 向 ident 匹配且 fflags 含该 NOTE 的注册累积 pending,
 * kevent 投递后清账; 无注册时零动作不造事件。 */
UK_DARWIN_FN void uk_darwin_proc_notify(uk_darwin_proc *p,
                                        uint64_t ident,
                                        uint32_t note,
                                        int64_t data) {
    int i;
    for (i = 0; i < UK_DARWIN_NKEV; i++) {
        uk_darwin_kev_reg *reg = &p->kev_regs[i];
        if (!reg->used || reg->filter != UK_D_EVFILT_PROC ||
            reg->ident != ident || !(reg->fflags & note))
            continue;
        reg->pending_fflags |= note;
        reg->pending_data = data;
        p->n_proc_note++;
    }
}
/* phase4: xattr 名映射。Darwin 名无命名空间前缀要求, 宿主
 * Linux 普通文件只许 user.*; 已带 user./trusted./security./
 * system. 前缀者原样, 其余加 user. 前缀, list 回剥。 */
UK_DARWIN_FN int uk_darwin_xattr_name(const char *name, char *out,
                                      size_t cap) {
    if (!name[0]) return UK_DEINVAL;
    if (!strncmp(name, "user.", 5) ||
        !strncmp(name, "trusted.", 8) ||
        !strncmp(name, "security.", 9) ||
        !strncmp(name, "system.", 7)) {
        if (snprintf(out, cap, "%s", name) >= (int)cap)
            return UK_DENAMETOOLONG;
    } else if (snprintf(out, cap, "user.%s", name) >= (int)cap)
        return UK_DENAMETOOLONG;
    return 0;
}

/* ---- phase6: getattrlist/setattrlist 属性面 ----
 * attrlist 24B: u16 bitmapcount(=5) u16 reserved, u32
 * common/vol/dir/file/fork 五组位图 (sys/attr.h 公开值)。
 * 返回缓冲首 u32 总长, 属性按 common/dir/file 位序,
 * attrref (i32 offset 自 attrref 起, u32 len 含 NUL)
 * 变长串尾随固定面。未支持组/位响亮 EINVAL 不假造。 */
enum {
    UK_D_ATTR_CMN_NAME = 0x00000001u, UK_D_ATTR_CMN_DEVID = 0x2u,
    UK_D_ATTR_CMN_FSID = 0x4u, UK_D_ATTR_CMN_OBJTYPE = 0x8u,
    UK_D_ATTR_CMN_OBJTAG = 0x10u, UK_D_ATTR_CMN_OBJID = 0x20u,
    UK_D_ATTR_CMN_OBJPERMANENTID = 0x40u,
    UK_D_ATTR_CMN_PAROBJID = 0x80u, UK_D_ATTR_CMN_SCRIPT = 0x100u,
    UK_D_ATTR_CMN_CRTIME = 0x200u, UK_D_ATTR_CMN_MODTIME = 0x400u,
    UK_D_ATTR_CMN_CHGTIME = 0x800u, UK_D_ATTR_CMN_ACCTIME = 0x1000u,
    UK_D_ATTR_CMN_BKUPTIME = 0x2000u,
    UK_D_ATTR_CMN_FNDRINFO = 0x4000u,
    UK_D_ATTR_CMN_OWNERID = 0x8000u, UK_D_ATTR_CMN_GRPID = 0x10000u,
    UK_D_ATTR_CMN_ACCESSMASK = 0x20000u,
    UK_D_ATTR_CMN_NAMEDATTRCOUNT = 0x40000u,
    UK_D_ATTR_CMN_FLAGS = 0x100000u,
    UK_D_ATTR_CMN_USERACCESS = 0x200000u,
    UK_D_ATTR_CMN_FILEID = 0x2000000u,
    UK_D_ATTR_CMN_PARENTID = 0x4000000u,
    UK_D_ATTR_CMN_FULLPATH = 0x8000000u,
    UK_D_ATTR_CMN_ADDEDTIME = 0x10000000u
};
enum {
    UK_D_ATTR_DIR_LINKCOUNT = 0x1u, UK_D_ATTR_DIR_ENTRYCOUNT = 0x2u,
    UK_D_ATTR_DIR_MOUNTSTATUS = 0x4u,
    UK_D_ATTR_FILE_LINKCOUNT = 0x1u, UK_D_ATTR_FILE_TOTALSIZE = 0x2u,
    UK_D_ATTR_FILE_ALLOCSIZE = 0x4u,
    UK_D_ATTR_FILE_DATALENGTH = 0x200u,
    UK_D_ATTR_FILE_DATAALLOCSIZE = 0x400u,
    UK_D_ATTR_FILE_RSRCLENGTH = 0x1000u,
    UK_D_ATTR_FILE_RSRCALLOCSIZE = 0x2000u
};
#define UK_D_ATTR_CMN_GET_OK \
    (UK_D_ATTR_CMN_NAME | UK_D_ATTR_CMN_DEVID | UK_D_ATTR_CMN_FSID | \
     UK_D_ATTR_CMN_OBJTYPE | UK_D_ATTR_CMN_OBJTAG | \
     UK_D_ATTR_CMN_OBJID | UK_D_ATTR_CMN_OBJPERMANENTID | \
     UK_D_ATTR_CMN_PAROBJID | UK_D_ATTR_CMN_SCRIPT | \
     UK_D_ATTR_CMN_CRTIME | UK_D_ATTR_CMN_MODTIME | \
     UK_D_ATTR_CMN_CHGTIME | UK_D_ATTR_CMN_ACCTIME | \
     UK_D_ATTR_CMN_BKUPTIME | UK_D_ATTR_CMN_FNDRINFO | \
     UK_D_ATTR_CMN_OWNERID | UK_D_ATTR_CMN_GRPID | \
     UK_D_ATTR_CMN_ACCESSMASK | UK_D_ATTR_CMN_NAMEDATTRCOUNT | \
     UK_D_ATTR_CMN_FLAGS | UK_D_ATTR_CMN_USERACCESS | \
     UK_D_ATTR_CMN_FILEID | UK_D_ATTR_CMN_PARENTID | \
     UK_D_ATTR_CMN_FULLPATH | UK_D_ATTR_CMN_ADDEDTIME)
#define UK_D_ATTR_CMN_SET_OK \
    (UK_D_ATTR_CMN_CRTIME | UK_D_ATTR_CMN_MODTIME | \
     UK_D_ATTR_CMN_ACCTIME | UK_D_ATTR_CMN_BKUPTIME | \
     UK_D_ATTR_CMN_FNDRINFO | UK_D_ATTR_CMN_OWNERID | \
     UK_D_ATTR_CMN_GRPID | UK_D_ATTR_CMN_ACCESSMASK | \
     UK_D_ATTR_CMN_FLAGS | UK_D_ATTR_CMN_ADDEDTIME)
#define UK_D_ATTR_DIR_OK \
    (UK_D_ATTR_DIR_LINKCOUNT | UK_D_ATTR_DIR_ENTRYCOUNT | \
     UK_D_ATTR_DIR_MOUNTSTATUS)
#define UK_D_ATTR_FILE_OK \
    (UK_D_ATTR_FILE_LINKCOUNT | UK_D_ATTR_FILE_TOTALSIZE | \
     UK_D_ATTR_FILE_ALLOCSIZE | UK_D_ATTR_FILE_DATALENGTH | \
     UK_D_ATTR_FILE_DATAALLOCSIZE | UK_D_ATTR_FILE_RSRCLENGTH | \
     UK_D_ATTR_FILE_RSRCALLOCSIZE)
/* FSOPT 公开值: NOFOLLOW=1 REPORT_FULLSIZE=4 PACK_INVAL=8 */
enum { UK_D_FSOPT_NOFOLLOW = 0x1u, UK_D_FSOPT_REPORT_FULLSIZE = 0x4u,
       UK_D_FSOPT_PACK_INVAL = 0x8u }; /* phase8 PACK, phase9 REPORT 接线 220/228 */
/* phase7: vol 组公开值 (sys/attr.h) 与 RETURNED_ATTRS。
 * 支持子集经 statvfs 真值; FSTYPE/SIGNATURE 无 Darwin
 * 对应面登记未知 0 不冒充 APFS/HFS, MOUNTPOINT 为 guest
 * 根 /, NAME/MOUNTEDDEVICE 为合成卷名登记。FILECOUNT/
 * DIRCOUNT/ENCODINGSUSED/UUID 等不在支持集响亮 EINVAL。 */
enum {
    UK_D_ATTR_CMN_RETURNED_ATTRS = 0x80000000u,
    /* phase11: bulk 逐条错误 (仅 bulk461) 与 vol 互斥面 */
    UK_D_ATTR_CMN_ERROR = 0x20000000u,
    UK_D_ATTR_CMN_EXTENDED_SECURITY = 0x400000u,
    UK_D_ATTR_CMN_UUID = 0x800000u,
    UK_D_ATTR_CMN_GRPUUID = 0x1000000u,
    UK_D_ATTR_VOL_INFO = 0x80000000u,
    UK_D_ATTR_VOL_FSTYPE = 0x1u, UK_D_ATTR_VOL_SIGNATURE = 0x2u,
    UK_D_ATTR_VOL_SIZE = 0x4u, UK_D_ATTR_VOL_SPACEFREE = 0x8u,
    UK_D_ATTR_VOL_SPACEAVAIL = 0x10u,
    UK_D_ATTR_VOL_MINALLOCATION = 0x20u,
    UK_D_ATTR_VOL_ALLOCATIONCLUMP = 0x40u,
    UK_D_ATTR_VOL_IOBLOCKSIZE = 0x80u,
    UK_D_ATTR_VOL_OBJCOUNT = 0x100u,
    UK_D_ATTR_VOL_FILECOUNT = 0x200u,
    UK_D_ATTR_VOL_DIRCOUNT = 0x400u,
    UK_D_ATTR_VOL_MAXOBJCOUNT = 0x800u,
    UK_D_ATTR_VOL_MOUNTPOINT = 0x1000u,
    UK_D_ATTR_VOL_NAME = 0x2000u,
    UK_D_ATTR_VOL_MOUNTFLAGS = 0x4000u,
    UK_D_ATTR_VOL_MOUNTEDDEVICE = 0x8000u,
    UK_D_ATTR_VOL_ENCODINGSUSED = 0x10000u,
    UK_D_ATTR_VOL_UUID = 0x20000u
};
#define UK_D_ATTR_VOL_OK \
    (UK_D_ATTR_VOL_INFO | UK_D_ATTR_VOL_FSTYPE | \
     UK_D_ATTR_VOL_SIGNATURE | \
     UK_D_ATTR_VOL_SIZE | UK_D_ATTR_VOL_SPACEFREE | \
     UK_D_ATTR_VOL_SPACEAVAIL | UK_D_ATTR_VOL_MINALLOCATION | \
     UK_D_ATTR_VOL_ALLOCATIONCLUMP | UK_D_ATTR_VOL_IOBLOCKSIZE | \
     UK_D_ATTR_VOL_OBJCOUNT | UK_D_ATTR_VOL_MAXOBJCOUNT | \
     UK_D_ATTR_VOL_MOUNTPOINT | UK_D_ATTR_VOL_NAME | \
     UK_D_ATTR_VOL_MOUNTFLAGS | UK_D_ATTR_VOL_MOUNTEDDEVICE)
/* bulk461 common 全集同 getattrlist220 (phase8 扩面) */
#define UK_D_ATTR_CMN_BULK_OK \
    (UK_D_ATTR_CMN_RETURNED_ATTRS | UK_D_ATTR_CMN_ERROR | \
     UK_D_ATTR_CMN_GET_OK)
typedef struct {
    size_t ref_off[3];
    const char *str[3];
    int n;
} uk_darwin_vol_refs;
/* attrref 串尾随追加 (offset 自 attrref 起, len 含 NUL,
 * 4 对齐)。回 0 成功, -1 缓冲溢出。 */
UK_DARWIN_FN int uk_darwin_attrref_append(uint8_t *out, size_t *cur,
                                          size_t cap, size_t ref_off,
                                          const char *s) {
    size_t nl = strlen(s) + 1;
    int32_t off;
    uint32_t ln;
    if (*cur + nl > cap) return -1;
    off = (int32_t)(*cur - ref_off);
    ln = (uint32_t)nl;
    memcpy(out + ref_off, &off, 4);
    memcpy(out + ref_off + 4, &ln, 4);
    memcpy(out + *cur, s, nl);
    *cur += nl;
    *cur = (*cur + 3) & ~(size_t)3;
    return 0;
}
UK_DARWIN_FN int64_t uk_darwin_vol_bytes(uint64_t blocks,
                                         uint64_t frsize) {
    if (!frsize) return 0;
    if (blocks > (uint64_t)INT64_MAX / frsize) return INT64_MAX;
    return (int64_t)(blocks * frsize);
}
/* vol 固定面打包 (位序), attrref 面只占位记 refs 待串
 * 尾随。回 Darwin errno 或 0。调用方先验 vol 子集。 */
UK_DARWIN_FN int uk_darwin_vol_pack_fixed(const char *host,
                                          int host_fd, uint32_t vol,
                                          uint8_t *out, size_t *cur,
                                          uk_darwin_vol_refs *refs) {
    struct statvfs sv;
    uint32_t v32;
    int64_t s64;
    refs->n = 0;
    if (!vol) return 0;
    if ((host_fd >= 0 ? fstatvfs(host_fd, &sv)
                      : statvfs(host, &sv)) < 0)
        return uk_darwin_errno_from_host(errno);
#define UK_D_VPUT32(v) do { v32 = (uint32_t)(v); \
    memcpy(out + *cur, &v32, 4); *cur += 4; } while (0)
#define UK_D_VPUT64(v) do { s64 = (int64_t)(v); \
    memcpy(out + *cur, &s64, 8); *cur += 8; } while (0)
#define UK_D_VREF(s) do { refs->ref_off[refs->n] = *cur; \
    refs->str[refs->n] = (s); refs->n++; *cur += 8; } while (0)
    if (vol & UK_D_ATTR_VOL_FSTYPE) UK_D_VPUT32(0); /* 未知登记 */
    if (vol & UK_D_ATTR_VOL_SIGNATURE) UK_D_VPUT32(0);
    if (vol & UK_D_ATTR_VOL_SIZE)
        UK_D_VPUT64(uk_darwin_vol_bytes(sv.f_blocks, sv.f_frsize));
    if (vol & UK_D_ATTR_VOL_SPACEFREE)
        UK_D_VPUT64(uk_darwin_vol_bytes(sv.f_bfree, sv.f_frsize));
    if (vol & UK_D_ATTR_VOL_SPACEAVAIL)
        UK_D_VPUT64(uk_darwin_vol_bytes(sv.f_bavail, sv.f_frsize));
    if (vol & UK_D_ATTR_VOL_MINALLOCATION)
        UK_D_VPUT32(sv.f_frsize);
    if (vol & UK_D_ATTR_VOL_ALLOCATIONCLUMP)
        UK_D_VPUT32(sv.f_frsize);
    if (vol & UK_D_ATTR_VOL_IOBLOCKSIZE) UK_D_VPUT32(sv.f_bsize);
    if (vol & UK_D_ATTR_VOL_OBJCOUNT) {
        uint64_t used = sv.f_files > sv.f_ffree
                      ? (uint64_t)(sv.f_files - sv.f_ffree) : 0;
        UK_D_VPUT32(used > 0xffffffffu ? 0xffffffffu : used);
    }
    if (vol & UK_D_ATTR_VOL_MAXOBJCOUNT)
        UK_D_VPUT32(sv.f_files > 0xffffffffu ? 0xffffffffu
                                             : sv.f_files);
    if (vol & UK_D_ATTR_VOL_MOUNTPOINT) UK_D_VREF("/");
    if (vol & UK_D_ATTR_VOL_NAME) UK_D_VREF("ukernel");
    if (vol & UK_D_ATTR_VOL_MOUNTFLAGS) UK_D_VPUT32(0);
    if (vol & UK_D_ATTR_VOL_MOUNTEDDEVICE)
        UK_D_VREF("ukernel-rootfs");
#undef UK_D_VPUT32
#undef UK_D_VPUT64
#undef UK_D_VREF
    return 0;
}

/* phase7 bulk461 条目字典序 (确定性快照, 续读索引口径) */
UK_DARWIN_FN int uk_darwin_name_cmp(const void *a, const void *b) {
    return strcmp((const char *)a, (const char *)b);
}
typedef struct {
    uint32_t common, vol, dir, file, fork;
} uk_darwin_attrlist;
UK_DARWIN_FN int uk_darwin_attrlist_in(uk_darwin_proc *p, uint64_t va,
                                       uk_darwin_attrlist *al) {
    uint8_t buf[24];
    uint16_t bc;
    int e = uk_darwin_copyin(p, va, buf, sizeof(buf));
    if (e) return e;
    memcpy(&bc, buf, 2);
    if (bc != 5) return UK_DEINVAL; /* ATTR_BIT_MAP_COUNT */
    memcpy(&al->common, buf + 4, 4);
    memcpy(&al->vol, buf + 8, 4);
    memcpy(&al->dir, buf + 12, 4);
    memcpy(&al->file, buf + 16, 4);
    memcpy(&al->fork, buf + 20, 4);
    return 0;
}
/* 内部持久属性 xattr (flags/fndrinfo/crtime 等宿主无对应
 * 面): user.uk_darwin_* 名, listxattr 面过滤不外泄。 */
UK_DARWIN_FN int uk_darwin_attr_store_get(const char *host, int nofollow,
                                          const char *key, void *buf,
                                          size_t len) {
#if defined(__linux__)
    char name[64];
    ssize_t n;
    snprintf(name, sizeof(name), "user.uk_darwin_%s", key);
    n = nofollow ? lgetxattr(host, name, buf, len)
                 : getxattr(host, name, buf, len);
    return n == (ssize_t)len ? 1 : 0;
#else
    (void)host; (void)nofollow; (void)key; (void)buf; (void)len;
    return 0;
#endif
}
UK_DARWIN_FN int uk_darwin_attr_store_set(const char *host, int nofollow,
                                          const char *key,
                                          const void *buf, size_t len) {
#if defined(__linux__)
    char name[64];
    int rc;
    snprintf(name, sizeof(name), "user.uk_darwin_%s", key);
    rc = nofollow ? lsetxattr(host, name, buf, len, 0)
                  : setxattr(host, name, buf, len, 0);
    return rc < 0 ? uk_darwin_errno_from_host(errno) : 0;
#else
    (void)host; (void)nofollow; (void)key; (void)buf; (void)len;
    return UK_DEOPNOTSUPP;
#endif
}
UK_DARWIN_FN uint32_t uk_darwin_objtype(mode_t m) {
    if (S_ISREG(m)) return 1;  /* VREG */
    if (S_ISDIR(m)) return 2;  /* VDIR */
    if (S_ISBLK(m)) return 3;
    if (S_ISCHR(m)) return 4;
    if (S_ISLNK(m)) return 5;
    if (S_ISSOCK(m)) return 6;
    if (S_ISFIFO(m)) return 7;
    return 0;
}
UK_DARWIN_FN void uk_darwin_put_ts(uint8_t *out, size_t *cur,
                                   int64_t sec, int64_t nsec) {
    memcpy(out + *cur, &sec, 8);
    memcpy(out + *cur + 8, &nsec, 8);
    *cur += 16;
}

/* Darwin struct stat (arm64, 144B) 填充: 布局见文件头注记。 */
#define UK_DARWIN_STAT_SIZE 144
UK_DARWIN_FN void uk_darwin_fill_stat(uk_darwin_proc *p,
                                      const struct stat *st,
                                      uint8_t out[UK_DARWIN_STAT_SIZE]) {
    uint32_t v32; uint16_t v16; uint64_t v64;
    memset(out, 0, UK_DARWIN_STAT_SIZE);
#define UK_D_PUT(off, val, type) do { type _v = (type)(val); \
    memcpy(out + (off), &_v, sizeof(_v)); } while (0)
    v32 = (uint32_t)st->st_dev; UK_D_PUT(0, v32, uint32_t);
    v16 = (uint16_t)st->st_mode; UK_D_PUT(4, v16, uint16_t);
    v16 = (uint16_t)st->st_nlink; UK_D_PUT(6, v16, uint16_t);
    v64 = (uint64_t)st->st_ino; UK_D_PUT(8, v64, uint64_t);
    /* uid/gid 回 guest 虚拟身份面 (文件属主映射登记) */
    v32 = p->uid; UK_D_PUT(16, v32, uint32_t);
    v32 = p->gid; UK_D_PUT(20, v32, uint32_t);
    v32 = (uint32_t)st->st_rdev; UK_D_PUT(24, v32, uint32_t);
    v64 = (uint64_t)st->st_atime; UK_D_PUT(32, v64, uint64_t);
    v64 = (uint64_t)st->st_mtime; UK_D_PUT(48, v64, uint64_t);
    v64 = (uint64_t)st->st_ctime; UK_D_PUT(64, v64, uint64_t);
    v64 = (uint64_t)st->st_mtime; UK_D_PUT(80, v64, uint64_t);
    v64 = (uint64_t)st->st_size; UK_D_PUT(96, v64, uint64_t);
    v64 = (uint64_t)st->st_blocks; UK_D_PUT(104, v64, uint64_t);
    v32 = (uint32_t)st->st_blksize; UK_D_PUT(112, v32, uint32_t);
#undef UK_D_PUT
}

/* ---- mmap/sbrk 竞技场 ---- */
UK_DARWIN_FN uint64_t uk_darwin_align_up(uint64_t v, uint64_t a) {
    return (v + a - 1) & ~(a - 1);
}
UK_DARWIN_FN uk_darwin_region *uk_darwin_region_at(uk_darwin_proc *p,
                                                   uint64_t va) {
    int i;
    for (i = 0; i < UK_DARWIN_NREGION; i++)
        if (p->regions[i].used && va >= p->regions[i].va &&
            va < p->regions[i].va + p->regions[i].len)
            return &p->regions[i];
    return NULL;
}
UK_DARWIN_FN int uk_darwin_region_writeback(uk_darwin_proc *p,
                                            uk_darwin_region *r) {
    if (!r->shared_file || r->host_fd < 0) return 0;
    if (pwrite(r->host_fd, p->mem + r->va, (size_t)r->file_len,
               (off_t)r->file_off) < 0)
        return uk_darwin_errno_from_host(errno);
    return 0;
}

/* 返回 0 成功 (*out_va), 否则 Darwin errno。 */
UK_DARWIN_FN int uk_darwin_mmap(uk_darwin_proc *p, uint64_t addr,
                                uint64_t len, int prot, int flags,
                                int host_fd, uint64_t off,
                                uint64_t *out_va) {
    uint64_t alen, va;
    int i, slot = -1;
    if (!len) return UK_DEINVAL;
    alen = uk_darwin_align_up(len, UK_DARWIN_PAGE);
    if (flags & UK_D_MAP_FIXED) {
        if (addr & (UK_DARWIN_PAGE - 1)) return UK_DEINVAL;
        va = addr;
        if (va < p->mmap_base || va > p->mmap_end ||
            alen > p->mmap_end - va)
            return UK_DENOMEM;
        /* 固定面先摘重叠区 (写回共享文件面) */
        for (i = 0; i < UK_DARWIN_NREGION; i++) {
            uk_darwin_region *r = &p->regions[i];
            if (r->used && va < r->va + r->len && va + alen > r->va) {
                uk_darwin_region_writeback(p, r);
                r->used = 0;
            }
        }
    } else {
        va = uk_darwin_align_up(p->mmap_next, UK_DARWIN_PAGE);
        if (va > p->mmap_end || alen > p->mmap_end - va)
            return UK_DENOMEM;
        p->mmap_next = va + alen;
    }
    for (i = 0; i < UK_DARWIN_NREGION; i++)
        if (!p->regions[i].used) { slot = i; break; }
    if (slot < 0) return UK_DENOMEM;
    memset(p->mem + va, 0, (size_t)alen);
    if (!(flags & UK_D_MAP_ANON) && host_fd >= 0) {
        ssize_t rd = pread(host_fd, p->mem + va, (size_t)len,
                           (off_t)off);
        if (rd < 0) return uk_darwin_errno_from_host(errno);
        /* 文件尾后零填充 (memset 已做), SIGBUS 面登记不模拟 */
    }
    p->regions[slot].used = 1;
    p->regions[slot].va = va;
    p->regions[slot].len = alen;
    p->regions[slot].prot = prot;
    p->regions[slot].shared_file =
        ((flags & UK_D_MAP_SHARED) && !(flags & UK_D_MAP_ANON) &&
         host_fd >= 0) ? 1 : 0;
    p->regions[slot].host_fd = host_fd;
    p->regions[slot].file_off = off;
    p->regions[slot].file_len = len;
    if (p->regions[slot].shared_file) {
        /* 写回不越文件尾扩容 (msync 语义): 钳到映射时文件长 */
        struct stat fst;
        if (fstat(host_fd, &fst) == 0) {
            uint64_t avail = fst.st_size > (off_t)off
                           ? (uint64_t)fst.st_size - off : 0;
            if (p->regions[slot].file_len > avail)
                p->regions[slot].file_len = avail;
        }
    }
    *out_va = va;
    return 0;
}

/* ---- 分发 ----
 * x 为完整寄存器面 (x16 号, x0..x5 参数), nzcv 低位掩码
 * (F_C=2)。返回 1 已应答。exit 置 halt/exitcode。 */
#define UK_DARWIN_F_C 0x2u
typedef struct {
    uk_darwin_proc *p;
    uint64_t *x;
    uint32_t *nzcv;
    int *halt, *exitcode;
} uk_darwin_ctx;

UK_DARWIN_FN int uk_darwin_fail(uk_darwin_ctx *c, int derr) {
    c->p->n_err++;
    c->p->last_errno = derr;
    *c->nzcv |= UK_DARWIN_F_C;
    c->x[0] = (uint64_t)derr;
    c->x[1] = 0;
    return 1;
}
UK_DARWIN_FN int uk_darwin_ok(uk_darwin_ctx *c, uint64_t v) {
    *c->nzcv &= ~UK_DARWIN_F_C;
    c->x[0] = v;
    c->x[1] = 0;
    return 1;
}
UK_DARWIN_FN int uk_darwin_ok2(uk_darwin_ctx *c, uint64_t v, uint64_t v2) {
    *c->nzcv &= ~UK_DARWIN_F_C;
    c->x[0] = v;
    c->x[1] = v2;
    return 1;
}

UK_DARWIN_FN int uk_darwin_open_flags(int dflags, int *host_flags) {
    int hf;
    switch (dflags & UK_D_O_ACCMODE) {
    case UK_D_O_WRONLY: hf = O_WRONLY; break;
    case UK_D_O_RDWR: hf = O_RDWR; break;
    default: hf = O_RDONLY; break;
    }
    if (dflags & UK_D_O_NONBLOCK) hf |= O_NONBLOCK;
    if (dflags & UK_D_O_APPEND) hf |= O_APPEND;
    if (dflags & UK_D_O_SYNC) hf |= O_SYNC;
    if (dflags & UK_D_O_CREAT) hf |= O_CREAT;
    if (dflags & UK_D_O_TRUNC) hf |= O_TRUNC;
    if (dflags & UK_D_O_EXCL) hf |= O_EXCL;
    if (dflags & UK_D_O_NOCTTY) hf |= O_NOCTTY;
#ifdef O_DIRECTORY
    if (dflags & UK_D_O_DIRECTORY) hf |= O_DIRECTORY;
#endif
#ifdef O_CLOEXEC
    if (dflags & UK_D_O_CLOEXEC) hf |= O_CLOEXEC;
#endif
#ifdef O_DSYNC
    if (dflags & UK_D_O_DSYNC) hf |= O_DSYNC;
#endif
    /* O_NOFOLLOW/O_SYMLINK 由 resolve follow_last 面处理,
     * O_SHLOCK/O_EXLOCK/O_EVTONLY 登记不映射不冒充。 */
    *host_flags = hf;
    return 0;
}

/* ---- phase2: Darwin 信号号 <-> 宿主信号号 ----
 * Darwin: HUP1 INT2 QUIT3 ILL4 TRAP5 ABRT6 EMT7 FPE8 KILL9
 * BUS10 SEGV11 SYS12 PIPE13 ALRM14 TERM15 URG16 STOP17
 * TSTP18 CONT19 CHLD20 TTIN21 TTOU22 IO23 XCPU24 XFSZ25
 * VTALRM26 PROF27 WINCH28 INFO29 USR1 30 USR2 31。 */
UK_DARWIN_FN int uk_darwin_sig_to_host(int dsig) {
    static const int map[32] = {
        0, SIGHUP, SIGINT, SIGQUIT, SIGILL, SIGTRAP, SIGABRT,
        SIGBUS, SIGFPE, SIGKILL, SIGBUS, SIGSEGV, SIGSYS,
        SIGPIPE, SIGALRM, SIGTERM, SIGURG, SIGSTOP, SIGTSTP,
        SIGCONT, SIGCHLD, SIGTTIN, SIGTTOU, SIGIO, SIGXCPU,
        SIGXFSZ, SIGVTALRM, SIGPROF, SIGWINCH, SIGPWR,
        SIGUSR1, SIGUSR2
    };
    if (dsig < 0 || dsig > 31) return -1;
    return map[dsig];
}
UK_DARWIN_FN int uk_darwin_sig_from_host(int hsig) {
    int d;
    for (d = 1; d <= 31; d++)
        if (uk_darwin_sig_to_host(d) == hsig) return d;
    return hsig;
}

/* ---- phase2: Darwin sockaddr 翻译 ----
 * Darwin 形: sa_len(1B) sa_family(1B) 数据; AF_UNIX=1
 * 路径在偏移 2, AF_INET=2 端口/地址偏移 2/4, AF_INET6=30
 * (宿主 10) 端口偏移 2 地址偏移 8 scope 偏移 24, 长 28。 */
UK_DARWIN_FN int uk_darwin_sockaddr_in(uk_darwin_proc *p, uint64_t va,
                                       uint64_t len,
                                       struct sockaddr_storage *out,
                                       socklen_t *outlen) {
    uint8_t buf[128];
    int fam;
    if (len < 2 || len > sizeof(buf)) return UK_DEINVAL;
    {
        int e = uk_darwin_copyin(p, va, buf, len);
        if (e) return e;
    }
    fam = buf[1];
    memset(out, 0, sizeof(*out));
    if (fam == 1) { /* AF_UNIX: guest 路径按根解析落 rootfs */
        struct sockaddr_un *un = (struct sockaddr_un *)out;
        char gpath[UK_DARWIN_PATH_CAP], host[UK_DARWIN_PATH_CAP];
        size_t pl = 0;
        int e;
        while (2 + pl < len && buf[2 + pl] && pl + 1 < sizeof(gpath)) {
            gpath[pl] = (char)buf[2 + pl]; pl++;
        }
        gpath[pl] = 0;
        if (!pl) return UK_DEINVAL;
        e = uk_darwin_resolve(p, gpath, 0, host, sizeof(host),
                              NULL, 0);
        if (e) return e;
        if (strlen(host) >= sizeof(un->sun_path))
            return UK_DENAMETOOLONG;
        un->sun_family = AF_UNIX;
        snprintf(un->sun_path, sizeof(un->sun_path), "%s", host);
        *outlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path)
                              + strlen(host) + 1);
        return 0;
    }
    if (fam == 2) { /* AF_INET */
        struct sockaddr_in *in = (struct sockaddr_in *)out;
        if (len < 16) return UK_DEINVAL;
        in->sin_family = AF_INET;
        memcpy(&in->sin_port, buf + 2, 2);
        memcpy(&in->sin_addr, buf + 4, 4);
        *outlen = sizeof(*in);
        return 0;
    }
    if (fam == 30) { /* AF_INET6 Darwin 号 */
        struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)out;
        if (len < 28) return UK_DEINVAL;
        in6->sin6_family = AF_INET6;
        memcpy(&in6->sin6_port, buf + 2, 2);
        memcpy(&in6->sin6_flowinfo, buf + 4, 4);
        memcpy(&in6->sin6_addr, buf + 8, 16);
        memcpy(&in6->sin6_scope_id, buf + 24, 4);
        *outlen = sizeof(*in6);
        return 0;
    }
    return UK_DEAFNOSUPPORT;
}
UK_DARWIN_FN int uk_darwin_sockaddr_out(uk_darwin_proc *p,
                                        const struct sockaddr_storage *in,
                                        socklen_t inlen, uint64_t va,
                                        uint64_t lenva) {
    uint8_t buf[128];
    uint32_t cap = 0, dlen;
    int e;
    memset(buf, 0, sizeof(buf));
    if (in->ss_family == AF_UNIX) {
        const struct sockaddr_un *un = (const struct sockaddr_un *)in;
        const char *path = un->sun_path;
        size_t rl = strlen(p->rootfs);
        /* 宿主 rootfs 前缀剥回 guest 路径形 */
        while (rl > 1 && p->rootfs[rl - 1] == '/') rl--;
        if (!strncmp(path, p->rootfs, rl) && path[rl] == '/')
            path += rl;
        dlen = (uint32_t)(2 + strlen(path));
        buf[0] = (uint8_t)dlen; buf[1] = 1;
        if (dlen <= sizeof(buf)) memcpy(buf + 2, path, strlen(path));
    } else if (in->ss_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)in;
        dlen = 16; buf[0] = 16; buf[1] = 2;
        memcpy(buf + 2, &sin->sin_port, 2);
        memcpy(buf + 4, &sin->sin_addr, 4);
    } else if (in->ss_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 =
            (const struct sockaddr_in6 *)in;
        dlen = 28; buf[0] = 28; buf[1] = 30;
        memcpy(buf + 2, &sin6->sin6_port, 2);
        memcpy(buf + 4, &sin6->sin6_flowinfo, 4);
        memcpy(buf + 8, &sin6->sin6_addr, 16);
        memcpy(buf + 24, &sin6->sin6_scope_id, 4);
    } else {
        dlen = inlen < sizeof(buf) ? (uint32_t)inlen : sizeof(buf);
        memcpy(buf, in, dlen);
    }
    if (lenva) {
        e = uk_darwin_copyin(p, lenva, &cap, 4);
        if (e) return e;
    }
    if (va && cap) {
        uint32_t n = cap < dlen ? cap : dlen;
        e = uk_darwin_copyout(p, va, buf, n);
        if (e) return e;
    }
    if (lenva) {
        e = uk_darwin_copyout(p, lenva, &dlen, 4);
        if (e) return e;
    }
    return 0;
}
UK_DARWIN_FN int uk_darwin_domain_to_host(int ddom) {
    if (ddom == 1) return AF_UNIX;
    if (ddom == 2) return AF_INET;
    if (ddom == 30) return AF_INET6;
    return -1;
}
UK_DARWIN_FN int uk_darwin_msg_flags(int dflags) {
    int hf = 0;
    if (dflags & 0x0001) hf |= MSG_OOB;
    if (dflags & 0x0002) hf |= MSG_PEEK;
#ifdef MSG_DONTROUTE
    if (dflags & 0x0004) hf |= MSG_DONTROUTE;
#endif
#ifdef MSG_WAITALL
    if (dflags & 0x0040) hf |= MSG_WAITALL;
#endif
#ifdef MSG_DONTWAIT
    if (dflags & 0x0080) hf |= MSG_DONTWAIT;
#endif
#ifdef MSG_NOSIGNAL
    if (dflags & 0x80000) hf |= MSG_NOSIGNAL;
#endif
    return hf;
}
/* setsockopt/getsockopt Darwin SOL_SOCKET=0xffff 与 opt 号翻译;
 * 未知响亮 ENOPROTOOPT 不假成功。回宿主 opt 或 -1。 */
UK_DARWIN_FN int uk_darwin_sockopt_to_host(int level, int name,
                                           int *hlevel) {
    if (level == 0xffff) {
        *hlevel = SOL_SOCKET;
        switch (name) {
        case 0x0004: return SO_REUSEADDR;
        case 0x0008: return SO_KEEPALIVE;
        case 0x0080: return SO_LINGER;
        case 0x1001: return SO_SNDBUF;
        case 0x1002: return SO_RCVBUF;
        case 0x1007: return SO_ERROR;
        case 0x1008: return SO_TYPE;
        default: return -1;
        }
    }
    if (level == 6) { *hlevel = IPPROTO_TCP; return name; }
    if (level == 0) { *hlevel = IPPROTO_IP; return name; }
    return -1;
}

/* ---- phase3: SCM_RIGHTS control 面 ----
 * Darwin cmsghdr: u32 cmsg_len, i32 cmsg_level, i32
 * cmsg_type, 数据紧随 (12B 头); SOL_SOCKET=0xffff,
 * SCM_RIGHTS=1, 数据为 guest fd 数组。发送翻译为宿主 fd
 * 数组交宿主 sendmsg 真传递; 接收宿主 fd 分配 guest fd
 * 回填。未知 level/type、坏 guest fd 响亮拒绝不假成功。 */
#define UK_D_CMSG_ALIGN(n) (((n) + 7u) & ~7u)
UK_DARWIN_FN int uk_darwin_cmsg_send(uk_darwin_proc *p, uint64_t ctl_va,
                                     uint32_t ctl_len,
                                     uint8_t *hbuf, size_t hcap,
                                     size_t *hlen) {
    uint32_t off = 0;
    size_t hoff = 0;
    *hlen = 0;
    while (off + 12 <= ctl_len) {
        uint32_t clen;
        int32_t lvl, typ;
        uint8_t hdr[12];
        int e = uk_darwin_copyin(p, ctl_va + off, hdr, 12);
        if (e) return e;
        memcpy(&clen, hdr, 4);
        memcpy(&lvl, hdr + 4, 4);
        memcpy(&typ, hdr + 8, 4);
        if (clen < 12 || off + clen > ctl_len) return UK_DEINVAL;
        if (lvl != 0xffff || typ != 1) return UK_DEINVAL;
        {
            uint32_t nfds = (clen - 12) / 4, i;
            struct cmsghdr *hc;
            size_t need;
            if ((clen - 12) % 4) return UK_DEINVAL;
            need = CMSG_SPACE(nfds * sizeof(int));
            if (hoff + need > hcap) return UK_DEINVAL;
            hc = (struct cmsghdr *)(hbuf + hoff);
            hc->cmsg_level = SOL_SOCKET;
            hc->cmsg_type = SCM_RIGHTS;
            hc->cmsg_len = CMSG_LEN(nfds * sizeof(int));
            for (i = 0; i < nfds; i++) {
                int32_t gfd;
                int hfd;
                e = uk_darwin_copyin(p, ctl_va + off + 12 + i * 4,
                                     &gfd, 4);
                if (e) return e;
                hfd = gfd < 0 ? -1
                              : uk_darwin_fd_host(p, (uint64_t)gfd);
                if (hfd < 0) return UK_DEBADF;
                memcpy(CMSG_DATA(hc) + i * sizeof(int), &hfd,
                       sizeof(int));
            }
            hoff += need;
            p->n_rights++;
        }
        off += UK_D_CMSG_ALIGN(clen);
        if (clen == ctl_len - (off - UK_D_CMSG_ALIGN(clen))) break;
    }
    if (off < ctl_len && ctl_len - off >= 12) return UK_DEINVAL;
    *hlen = hoff;
    return 0;
}
UK_DARWIN_FN int uk_darwin_cmsg_recv(uk_darwin_proc *p,
                                     struct msghdr *hm,
                                     uint64_t ctl_va, uint32_t ctl_cap,
                                     uint32_t *ctl_out_len,
                                     int *truncated) {
    struct cmsghdr *hc;
    uint32_t off = 0;
    *ctl_out_len = 0;
    *truncated = 0;
    for (hc = CMSG_FIRSTHDR(hm); hc; hc = CMSG_NXTHDR(hm, hc)) {
        size_t dlen;
        uint32_t nfds, i, need;
        uint8_t hdr[12];
        if (hc->cmsg_level != SOL_SOCKET ||
            hc->cmsg_type != SCM_RIGHTS) {
            /* 未知 control: 关掉可能携带的 fd 面不泄漏登记 */
            continue;
        }
        dlen = hc->cmsg_len - CMSG_LEN(0);
        nfds = (uint32_t)(dlen / sizeof(int));
        need = 12 + nfds * 4;
        if (!ctl_va || off + need > ctl_cap) {
            for (i = 0; i < nfds; i++) {
                int hfd;
                memcpy(&hfd, CMSG_DATA(hc) + i * sizeof(int),
                       sizeof(int));
                if (hfd >= 3) close(hfd);
            }
            *truncated = 1;
            continue;
        }
        {
            uint32_t clen = need;
            int32_t lvl = 0xffff, typ = 1;
            memcpy(hdr, &clen, 4);
            memcpy(hdr + 4, &lvl, 4);
            memcpy(hdr + 8, &typ, 4);
            if (uk_darwin_copyout(p, ctl_va + off, hdr, 12))
                return UK_DEFAULT;
        }
        for (i = 0; i < nfds; i++) {
            int hfd, gfd;
            int32_t gv;
            memcpy(&hfd, CMSG_DATA(hc) + i * sizeof(int),
                   sizeof(int));
            gfd = uk_darwin_fd_alloc(p, hfd, 0);
            if (gfd < 0) {
                if (hfd >= 3) close(hfd);
                *truncated = 1;
                gv = -1;
            } else {
                gv = gfd;
            }
            if (uk_darwin_copyout(p, ctl_va + off + 12 + i * 4,
                                  &gv, 4))
                return UK_DEFAULT;
        }
        p->n_rights++;
        off += UK_D_CMSG_ALIGN(need);
        *ctl_out_len = off >= UK_D_CMSG_ALIGN(need) &&
                               off - UK_D_CMSG_ALIGN(need) + need <= ctl_cap
                           ? off - UK_D_CMSG_ALIGN(need) + need
                           : need;
    }
    return 0;
}

UK_DARWIN_FN int uk_darwin_bsd(uk_darwin_ctx *c, int nr, uint64_t *a) {
    uk_darwin_proc *p = c->p;
    char path[UK_DARWIN_PATH_CAP], host[UK_DARWIN_PATH_CAP];
    char guest[UK_DARWIN_PATH_CAP];
    int e, hfd;
    p->last_nr = nr;
    switch (nr) {
    case 1: /* exit */
        *c->halt = 1; *c->exitcode = (int)(a[0] & 0xff);
        return uk_darwin_ok(c, 0);
    case 3: case 396: { /* read / read_nocancel */
        uint64_t len = a[2];
        ssize_t rd;
        hfd = uk_darwin_fd_host(p, a[0]);
        if (hfd < 0) return uk_darwin_fail(c, UK_DEBADF);
        if (!uk_darwin_mem_ok(p, a[1], len, 1))
            return uk_darwin_fail(c, UK_DEFAULT);
        rd = read(hfd, p->mem + a[1], (size_t)len);
        if (rd < 0) return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        return uk_darwin_ok(c, (uint64_t)rd);
    }
    case 4: case 397: { /* write / write_nocancel */
        uint64_t len = a[2];
        ssize_t wr;
        hfd = uk_darwin_fd_host(p, a[0]);
        if (hfd < 0) return uk_darwin_fail(c, UK_DEBADF);
        if (!uk_darwin_mem_ok(p, a[1], len, 0))
            return uk_darwin_fail(c, UK_DEFAULT);
        if (p->out_sink && (a[0] == 1 || a[0] == 2)) {
            p->out_sink(p->out_opaque, (int)a[0],
                        (const char *)p->mem + a[1], (size_t)len);
            return uk_darwin_ok(c, len);
        }
        wr = write(hfd, p->mem + a[1], (size_t)len);
        if (wr < 0) return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        return uk_darwin_ok(c, (uint64_t)wr);
    }
    case 5: case 398: { /* open / open_nocancel */
        int dflags = (int)a[1], hf, follow, gfd;
        e = uk_darwin_copyinstr(p, a[0], path, sizeof(path));
        if (e) return uk_darwin_fail(c, e);
        follow = !(dflags & (UK_D_O_NOFOLLOW | UK_D_O_SYMLINK));
        e = uk_darwin_resolve(p, path, follow, host, sizeof(host),
                              guest, sizeof(guest));
        if (e) return uk_darwin_fail(c, e);
        uk_darwin_open_flags(dflags, &hf);
        if (!follow) hf |= O_NOFOLLOW;
        hfd = open(host, hf, (mode_t)(a[2] & 07777) & ~(mode_t)p->umask_v);
        if (hfd < 0) return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        if (dflags & UK_D_O_SHLOCK) flock(hfd, LOCK_SH);
        if (dflags & UK_D_O_EXLOCK) flock(hfd, LOCK_EX);
        gfd = uk_darwin_fd_alloc(p, hfd, !!(dflags & UK_D_O_CLOEXEC));
        if (gfd < 0) { close(hfd); return uk_darwin_fail(c, UK_DEMFILE); }
        snprintf(p->fds[gfd].guest_path,
                 sizeof(p->fds[gfd].guest_path), "%s", guest);
        return uk_darwin_ok(c, (uint64_t)gfd);
    }
    case 6: case 399: { /* close / close_nocancel */
        int hfd2, i;
        if (a[0] >= UK_DARWIN_NFD || !p->fds[a[0]].used)
            return uk_darwin_fail(c, UK_DEBADF);
        hfd = p->fds[a[0]].host_fd;
        hfd2 = p->fds[a[0]].host_fd2;
        if (p->fds[a[0]].kind == 1) /* kqueue: 注销全部注册 */
            for (i = 0; i < UK_DARWIN_NKEV; i++)
                if (p->kev_regs[i].used &&
                    p->kev_regs[i].kq_gfd == (int)a[0])
                    uk_darwin_kev_reg_clear(&p->kev_regs[i]);
        p->fds[a[0]].used = 0; p->fds[a[0]].host_fd = -1;
        p->fds[a[0]].host_fd2 = -1; p->fds[a[0]].kind = 0;
        p->fds[a[0]].guest_path[0] = 0;
        if (hfd2 >= 3) close(hfd2);
        if (hfd >= 3 && close(hfd) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        return uk_darwin_ok(c, 0);
    }
    case 9: case 10: case 57: case 58: case 128: {
        /* link/unlink/symlink/readlink/rename: 写/读/删面 */
        char path2[UK_DARWIN_PATH_CAP], host2[UK_DARWIN_PATH_CAP];
        if (nr == 57) { /* symlink(target, linkpath): target 原样存 */
            e = uk_darwin_copyinstr(p, a[0], path, sizeof(path));
            if (e) return uk_darwin_fail(c, e);
            e = uk_darwin_copyinstr(p, a[1], path2, sizeof(path2));
            if (e) return uk_darwin_fail(c, e);
            e = uk_darwin_resolve(p, path2, 0, host, sizeof(host),
                                  NULL, 0);
            if (e) return uk_darwin_fail(c, e);
            if (symlink(path, host) < 0)
                return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
            return uk_darwin_ok(c, 0);
        }
        e = uk_darwin_copyinstr(p, a[0], path, sizeof(path));
        if (e) return uk_darwin_fail(c, e);
        e = uk_darwin_resolve(p, path, 0, host, sizeof(host), NULL, 0);
        if (e) return uk_darwin_fail(c, e);
        if (nr == 10) {
            if (unlink(host) < 0)
                return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
            return uk_darwin_ok(c, 0);
        }
        if (nr == 58) {
            char target[UK_DARWIN_PATH_CAP];
            ssize_t tl = readlink(host, target, sizeof(target));
            uint64_t n;
            if (tl < 0)
                return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
            n = (uint64_t)tl < a[2] ? (uint64_t)tl : a[2];
            e = uk_darwin_copyout(p, a[1], target, n);
            if (e) return uk_darwin_fail(c, e);
            return uk_darwin_ok(c, n);
        }
        e = uk_darwin_copyinstr(p, a[1], path2, sizeof(path2));
        if (e) return uk_darwin_fail(c, e);
        e = uk_darwin_resolve(p, path2, 0, host2, sizeof(host2),
                              NULL, 0);
        if (e) return uk_darwin_fail(c, e);
        if (nr == 9) {
            if (link(host, host2) < 0)
                return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        } else {
            if (rename(host, host2) < 0)
                return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        }
        return uk_darwin_ok(c, 0);
    }
    case 12: { /* chdir */
        struct stat st;
        e = uk_darwin_copyinstr(p, a[0], path, sizeof(path));
        if (e) return uk_darwin_fail(c, e);
        e = uk_darwin_resolve(p, path, 1, host, sizeof(host),
                              guest, sizeof(guest));
        if (e) return uk_darwin_fail(c, e);
        if (stat(host, &st) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        if (!S_ISDIR(st.st_mode)) return uk_darwin_fail(c, UK_DENOTDIR);
        /* phase12: 留 cwd 宿主目录 fd 作身份账本; 打不开则
         * 失效回账本面, 不留旧 fd 误配新 cwd */
        {
            int nfd = open(host, O_PATH | O_DIRECTORY | O_CLOEXEC);
            if (p->cwd_fd >= 3) close(p->cwd_fd);
            p->cwd_fd = nfd >= 0 ? uk_darwin_dup3(nfd) : -1;
            if (nfd >= 0) close(nfd);
        }
        snprintf(p->cwd, sizeof(p->cwd), "%s", guest);
        return uk_darwin_ok(c, 0);
    }
    case 13: { /* fchdir: phase3 经 fd guest 路径账本回查 cwd */
        struct stat st;
        hfd = uk_darwin_fd_host(p, a[0]);
        if (hfd < 0) return uk_darwin_fail(c, UK_DEBADF);
        if (fstat(hfd, &st) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        if (!S_ISDIR(st.st_mode)) return uk_darwin_fail(c, UK_DENOTDIR);
        if (!p->fds[a[0]].guest_path[0])
            return uk_darwin_fail(c, UK_DENOTDIR);
        /* phase12: cwd_fd 同步为该目录 inode 的 dup */
        {
            int nfd = uk_darwin_dup3(hfd);
            if (p->cwd_fd >= 3) close(p->cwd_fd);
            p->cwd_fd = nfd;
        }
        snprintf(p->cwd, sizeof(p->cwd), "%s",
                 p->fds[a[0]].guest_path);
        return uk_darwin_ok(c, 0);
    }
    case 15: case 124: { /* chmod / fchmod */
        if (nr == 15) {
            e = uk_darwin_copyinstr(p, a[0], path, sizeof(path));
            if (e) return uk_darwin_fail(c, e);
            e = uk_darwin_resolve(p, path, 1, host, sizeof(host),
                                  NULL, 0);
            if (e) return uk_darwin_fail(c, e);
            if (chmod(host, (mode_t)(a[1] & 07777)) < 0)
                return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        } else {
            hfd = uk_darwin_fd_host(p, a[0]);
            if (hfd < 0) return uk_darwin_fail(c, UK_DEBADF);
            if (fchmod(hfd, (mode_t)(a[1] & 07777)) < 0)
                return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        }
        return uk_darwin_ok(c, 0);
    }
    case 16: case 123: { /* chown / fchown: guest 身份面 */
        if (nr == 16) {
            e = uk_darwin_copyinstr(p, a[0], path, sizeof(path));
            if (e) return uk_darwin_fail(c, e);
            e = uk_darwin_resolve(p, path, 1, host, sizeof(host),
                                  NULL, 0);
            if (e) return uk_darwin_fail(c, e);
            if (access(host, F_OK) < 0)
                return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        } else if (uk_darwin_fd_host(p, a[0]) < 0) {
            return uk_darwin_fail(c, UK_DEBADF);
        }
        if ((uint32_t)a[1] != p->uid && (int32_t)a[1] != -1)
            p->findings++; /* would-deny 只记 finding, 只放行 */
        return uk_darwin_ok(c, 0);
    }
    case 20: return uk_darwin_ok(c, p->pid);       /* getpid */
    case 39: return uk_darwin_ok(c, p->ppid);      /* getppid */
    case 24: return uk_darwin_ok(c, p->uid);       /* getuid */
    case 25: return uk_darwin_ok(c, p->euid);      /* geteuid */
    case 47: return uk_darwin_ok(c, p->gid);       /* getgid */
    case 43: return uk_darwin_ok(c, p->egid);      /* getegid */
    case 23: /* setuid: guest 虚拟身份, 不碰宿主 */
        p->uid = p->euid = (uint32_t)a[0];
        return uk_darwin_ok(c, 0);
    case 79: { /* getgroups(gidsetsize, gidset) */
        uint32_t g = p->gid;
        if (a[0] > 0) {
            e = uk_darwin_copyout(p, a[1], &g, 4);
            if (e) return uk_darwin_fail(c, e);
        }
        return uk_darwin_ok(c, 1);
    }
    case 33: { /* access */
        int mode = 0;
        e = uk_darwin_copyinstr(p, a[0], path, sizeof(path));
        if (e) return uk_darwin_fail(c, e);
        e = uk_darwin_resolve(p, path, 1, host, sizeof(host),
                              NULL, 0);
        if (e) return uk_darwin_fail(c, e);
        if (a[1] & 4) mode |= R_OK;
        if (a[1] & 2) mode |= W_OK;
        if (a[1] & 1) mode |= X_OK;
        if (!a[1]) mode = F_OK;
        if (access(host, mode) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        return uk_darwin_ok(c, 0);
    }
    case 36: sync(); return uk_darwin_ok(c, 0);    /* sync */
    case 37: { /* kill(pid, darwin_sig): 自身处置账本/子真发 */
        int dsig = (int)a[1], i;
        p->n_signal++;
        if (dsig < 0 || dsig > 31) return uk_darwin_fail(c, UK_DEINVAL);
        if (a[0] == p->pid || a[0] == 0) {
            uint64_t h;
            if (!dsig) return uk_darwin_ok(c, 0);
            uk_darwin_proc_notify(p, p->pid, UK_D_NOTE_SIGNAL,
                                  dsig); /* phase5 */
            h = p->sig_handler[dsig];
            if (h == 1) return uk_darwin_ok(c, 0); /* SIG_IGN */
            if (h == 0 && (dsig == 16 || dsig == 20 ||
                           dsig == 28 || dsig == 29))
                return uk_darwin_ok(c, 0); /* 默认忽略 URG/CHLD/WINCH/INFO */
            if (h == 0 && !(p->sig_mask & (1u << (dsig - 1))) &&
                dsig != 17 && dsig != 18 && dsig != 19 &&
                dsig != 21 && dsig != 22) {
                /* 默认终止: halt 面, exitcode=128+sig 登记 */
                *c->halt = 1; *c->exitcode = 128 + dsig;
                return uk_darwin_ok(c, 0);
            }
            /* handler/被掩/默认停: 待决队列, 不冒充已执行
             * guest trampoline (投递面 phase3)。 */
            p->sig_pending |= (1u << (dsig - 1));
            return uk_darwin_ok(c, 0);
        }
        for (i = 0; i < 64; i++) {
            if (p->children[i].guest_pid == a[0] &&
                !p->children[i].reaped) {
                int hs = uk_darwin_sig_to_host(dsig);
                if (kill(p->children[i].host_pid, hs) < 0)
                    return uk_darwin_fail(c,
                        uk_darwin_errno_from_host(errno));
                if (dsig)
                    uk_darwin_proc_notify(p, a[0],
                                          UK_D_NOTE_SIGNAL,
                                          dsig); /* phase5 */
                return uk_darwin_ok(c, 0);
            }
        }
        return uk_darwin_fail(c, UK_DESRCH);
    }
    case 41: case 90: { /* dup / dup2 */
        int gfd;
        hfd = uk_darwin_fd_host(p, a[0]);
        if (hfd < 0) return uk_darwin_fail(c, UK_DEBADF);
        if (nr == 90) {
            int nh;
            if (a[1] >= UK_DARWIN_NFD) return uk_darwin_fail(c, UK_DEBADF);
            if (a[0] == a[1]) return uk_darwin_ok(c, a[1]);
            nh = dup(hfd);
            if (nh < 0)
                return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
            if (p->fds[a[1]].used && p->fds[a[1]].host_fd >= 3)
                close(p->fds[a[1]].host_fd);
            if (p->fds[a[1]].used && p->fds[a[1]].host_fd2 >= 3)
                close(p->fds[a[1]].host_fd2);
            p->fds[a[1]].used = 1; p->fds[a[1]].host_fd = nh;
            p->fds[a[1]].cloexec = 0; p->fds[a[1]].dir_cookie = 0;
            p->fds[a[1]].kind = p->fds[a[0]].kind;
            p->fds[a[1]].host_fd2 = -1;
            snprintf(p->fds[a[1]].guest_path,
                     sizeof(p->fds[a[1]].guest_path), "%s",
                     p->fds[a[0]].guest_path);
            return uk_darwin_ok(c, a[1]);
        }
        {
            int nh = dup(hfd);
            if (nh < 0)
                return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
            gfd = uk_darwin_fd_alloc(p, nh, 0);
            if (gfd < 0) { close(nh); return uk_darwin_fail(c, UK_DEMFILE); }
            p->fds[gfd].kind = p->fds[a[0]].kind;
            snprintf(p->fds[gfd].guest_path,
                     sizeof(p->fds[gfd].guest_path), "%s",
                     p->fds[a[0]].guest_path);
            return uk_darwin_ok(c, (uint64_t)gfd);
        }
    }
    case 42: { /* pipe: Darwin 回 x0=读端 x1=写端 */
        int pf[2], gr, gw;
        if (pipe(pf) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        gr = uk_darwin_fd_alloc(p, pf[0], 0);
        gw = gr < 0 ? -1 : uk_darwin_fd_alloc(p, pf[1], 0);
        if (gr < 0 || gw < 0) {
            close(pf[0]); close(pf[1]);
            if (gr >= 0) p->fds[gr].used = 0;
            return uk_darwin_fail(c, UK_DEMFILE);
        }
        return uk_darwin_ok2(c, (uint64_t)gr, (uint64_t)gw);
    }
    case 54: { /* ioctl: FIONREAD 面, 其余 ENOTTY 响亮 */
        hfd = uk_darwin_fd_host(p, a[0]);
        if (hfd < 0) return uk_darwin_fail(c, UK_DEBADF);
        if ((uint32_t)a[1] == 0x4004667fu) { /* FIONREAD */
            int avail = 0;
            struct stat st;
            if (fstat(hfd, &st) == 0 && S_ISREG(st.st_mode)) {
                off_t cur = lseek(hfd, 0, SEEK_CUR);
                avail = cur >= 0 && st.st_size > cur
                      ? (int)(st.st_size - cur) : 0;
            }
            e = uk_darwin_copyout(p, a[2], &avail, 4);
            if (e) return uk_darwin_fail(c, e);
            return uk_darwin_ok(c, 0);
        }
        return uk_darwin_fail(c, UK_DENOTTY);
    }
    case 59: { /* execve: phase5 Mach-O 校验扩充, 加载面未接
                 * 响亮不假成功 (dyld/Mach-O 装载在入口线) */
        struct stat st;
        uint32_t magic = 0;
        int fd2, ai;
        e = uk_darwin_copyinstr(p, a[0], path, sizeof(path));
        if (e) return uk_darwin_fail(c, e);
        /* argv/envp 指针阵列边界校验 (NULL 阵列容忍登记) */
        for (ai = 1; ai <= 2; ai++) {
            uint64_t va = a[ai];
            int nptr = 0;
            if (!va) continue;
            for (;;) {
                uint64_t ptr = 0;
                if (nptr++ > 1024)
                    return uk_darwin_fail(c, UK_DE2BIG);
                e = uk_darwin_copyin(p, va + (uint64_t)(nptr - 1) * 8,
                                     &ptr, 8);
                if (e) return uk_darwin_fail(c, e);
                if (!ptr) break;
                e = uk_darwin_copyinstr(p, ptr, guest,
                                        sizeof(guest));
                if (e) return uk_darwin_fail(c, e);
            }
        }
        e = uk_darwin_resolve(p, path, 1, host, sizeof(host),
                              NULL, 0);
        if (e) return uk_darwin_fail(c, e);
        if (stat(host, &st) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        if (S_ISDIR(st.st_mode))
            return uk_darwin_fail(c, UK_DEISDIR);
        if (!(st.st_mode & 0111))
            return uk_darwin_fail(c, UK_DEACCES);
        fd2 = open(host, O_RDONLY);
        if (fd2 < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        if (read(fd2, &magic, 4) != 4) magic = 0;
        close(fd2);
        /* MH_MAGIC_64 0xfeedfacf / MH_CIGAM_64 0xcffaedfe /
         * FAT_MAGIC 0xcafebabe / FAT_CIGAM 0xbebafeca (文件
         * 字节序读入小端面): 识别为 Mach-O 仍 ENOEXEC,
         * 加载面未接本头不冒充已 exec。 */
        (void)magic;
        return uk_darwin_fail(c, UK_DENOEXEC);
    }
    case 60: { /* umask */
        uint32_t old = p->umask_v;
        p->umask_v = (uint32_t)(a[0] & 0777);
        return uk_darwin_ok(c, old);
    }
    case 65: { /* msync */
        uk_darwin_region *r = uk_darwin_region_at(p, a[0]);
        if (!r) return uk_darwin_fail(c, UK_DENOMEM);
        e = uk_darwin_region_writeback(p, r);
        if (e) return uk_darwin_fail(c, e);
        return uk_darwin_ok(c, 0);
    }
    case 69: { /* sbrk(incr): 回旧 break (Darwin 无 brk, libSystem 面) */
        int64_t incr = (int64_t)a[0];
        uint64_t old = p->heap_brk;
        if (incr > 0) {
            if ((uint64_t)incr > p->heap_end - p->heap_brk)
                return uk_darwin_fail(c, UK_DENOMEM);
            memset(p->mem + p->heap_brk, 0, (size_t)incr);
            p->heap_brk += (uint64_t)incr;
        } else if (incr < 0) {
            if ((uint64_t)(-incr) > p->heap_brk - p->heap_base)
                return uk_darwin_fail(c, UK_DEINVAL);
            p->heap_brk -= (uint64_t)(-incr);
        }
        return uk_darwin_ok(c, old);
    }
    case 17: { /* old break(addr) 兼容面: 设 break 回新值 */
        if (a[0] < p->heap_base || a[0] > p->heap_end)
            return uk_darwin_fail(c, UK_DENOMEM);
        if (a[0] > p->heap_brk)
            memset(p->mem + p->heap_brk, 0, (size_t)(a[0] - p->heap_brk));
        p->heap_brk = a[0];
        return uk_darwin_ok(c, p->heap_brk);
    }
    case 73: { /* munmap */
        uk_darwin_region *r = uk_darwin_region_at(p, a[0]);
        if (!r || r->va != a[0]) return uk_darwin_fail(c, UK_DEINVAL);
        e = uk_darwin_region_writeback(p, r);
        r->used = 0;
        if (e) return uk_darwin_fail(c, e);
        return uk_darwin_ok(c, 0);
    }
    case 74: { /* mprotect */
        uk_darwin_region *r = uk_darwin_region_at(p, a[0]);
        if (!r) return uk_darwin_fail(c, UK_DENOMEM);
        r->prot = (int)(a[2] & 7);
        return uk_darwin_ok(c, 0);
    }
    case 75: return uk_darwin_ok(c, 0); /* madvise: 建议面 */
    case 89: return uk_darwin_ok(c, UK_DARWIN_NFD); /* getdtablesize */
    case 92: { /* fcntl */
        int cmd = (int)a[1];
        hfd = uk_darwin_fd_host(p, a[0]);
        if (hfd < 0) return uk_darwin_fail(c, UK_DEBADF);
        if (cmd == 0) { /* F_DUPFD */
            int nh = dup(hfd), gfd;
            if (nh < 0)
                return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
            gfd = uk_darwin_fd_alloc(p, nh, 0);
            if (gfd < 0) { close(nh); return uk_darwin_fail(c, UK_DEMFILE); }
            return uk_darwin_ok(c, (uint64_t)gfd);
        }
        if (cmd == 1) /* F_GETFD */
            return uk_darwin_ok(c, p->fds[a[0]].cloexec ? 1 : 0);
        if (cmd == 2) { /* F_SETFD */
            p->fds[a[0]].cloexec = !!(a[2] & 1);
            return uk_darwin_ok(c, 0);
        }
        if (cmd == 3) { /* F_GETFL: Darwin flag 形回译 */
            int hf = fcntl(hfd, F_GETFL), df = 0;
            if (hf < 0)
                return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
            switch (hf & O_ACCMODE) {
            case O_WRONLY: df = UK_D_O_WRONLY; break;
            case O_RDWR: df = UK_D_O_RDWR; break;
            default: df = UK_D_O_RDONLY; break;
            }
            if (hf & O_NONBLOCK) df |= UK_D_O_NONBLOCK;
            if (hf & O_APPEND) df |= UK_D_O_APPEND;
            return uk_darwin_ok(c, (uint64_t)df);
        }
        if (cmd == 4) { /* F_SETFL */
            int hf = fcntl(hfd, F_GETFL);
            if (hf < 0)
                return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
            hf &= ~(O_NONBLOCK | O_APPEND);
            if (a[2] & UK_D_O_NONBLOCK) hf |= O_NONBLOCK;
            if (a[2] & UK_D_O_APPEND) hf |= O_APPEND;
            if (fcntl(hfd, F_SETFL, hf) < 0)
                return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
            return uk_darwin_ok(c, 0);
        }
        return uk_darwin_fail(c, UK_DEINVAL);
    }
    case 95: { /* fsync */
        hfd = uk_darwin_fd_host(p, a[0]);
        if (hfd < 0) return uk_darwin_fail(c, UK_DEBADF);
        if (fsync(hfd) < 0 && errno != EINVAL)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        return uk_darwin_ok(c, 0);
    }
    case 116: { /* gettimeofday(tv, tz) */
        struct timeval tv;
        uint64_t buf[2];
        gettimeofday(&tv, NULL);
        buf[0] = (uint64_t)tv.tv_sec;
        buf[1] = (uint64_t)(uint32_t)tv.tv_usec;
        e = uk_darwin_copyout(p, a[0], buf, 16);
        if (e) return uk_darwin_fail(c, e);
        return uk_darwin_ok(c, 0);
    }
    case 120: case 121: { /* readv/writev: Darwin iovec 16B/项 */
        uint64_t total = 0, i;
        hfd = uk_darwin_fd_host(p, a[0]);
        if (hfd < 0) return uk_darwin_fail(c, UK_DEBADF);
        if (a[2] > 1024) return uk_darwin_fail(c, UK_DEINVAL);
        for (i = 0; i < a[2]; i++) {
            uint64_t iov[2];
            e = uk_darwin_copyin(p, a[1] + i * 16, iov, 16);
            if (e) return uk_darwin_fail(c, e);
            if (nr == 121) {
                ssize_t wr;
                if (!uk_darwin_mem_ok(p, iov[0], iov[1], 0))
                    return uk_darwin_fail(c, UK_DEFAULT);
                if (p->out_sink && (a[0] == 1 || a[0] == 2)) {
                    p->out_sink(p->out_opaque, (int)a[0],
                                (const char *)p->mem + iov[0],
                                (size_t)iov[1]);
                    total += iov[1];
                    continue;
                }
                wr = write(hfd, p->mem + iov[0], (size_t)iov[1]);
                if (wr < 0)
                    return total ? uk_darwin_ok(c, total)
                        : uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
                total += (uint64_t)wr;
                if ((uint64_t)wr < iov[1]) break;
            } else {
                ssize_t rd;
                if (!uk_darwin_mem_ok(p, iov[0], iov[1], 1))
                    return uk_darwin_fail(c, UK_DEFAULT);
                rd = read(hfd, p->mem + iov[0], (size_t)iov[1]);
                if (rd < 0)
                    return total ? uk_darwin_ok(c, total)
                        : uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
                total += (uint64_t)rd;
                if ((uint64_t)rd < iov[1]) break;
            }
        }
        return uk_darwin_ok(c, total);
    }
    case 131: { /* flock */
        int op = 0;
        hfd = uk_darwin_fd_host(p, a[0]);
        if (hfd < 0) return uk_darwin_fail(c, UK_DEBADF);
        if (a[1] & 1) op |= LOCK_SH;
        if (a[1] & 2) op |= LOCK_EX;
        if (a[1] & 4) op |= LOCK_NB;
        if (a[1] & 8) op = LOCK_UN;
        if (flock(hfd, op) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        return uk_darwin_ok(c, 0);
    }
    case 136: { /* mkdir */
        e = uk_darwin_copyinstr(p, a[0], path, sizeof(path));
        if (e) return uk_darwin_fail(c, e);
        e = uk_darwin_resolve(p, path, 0, host, sizeof(host), NULL, 0);
        if (e) return uk_darwin_fail(c, e);
        if (mkdir(host, (mode_t)(a[1] & 07777) & ~(mode_t)p->umask_v) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        return uk_darwin_ok(c, 0);
    }
    case 137: { /* rmdir */
        e = uk_darwin_copyinstr(p, a[0], path, sizeof(path));
        if (e) return uk_darwin_fail(c, e);
        e = uk_darwin_resolve(p, path, 0, host, sizeof(host), NULL, 0);
        if (e) return uk_darwin_fail(c, e);
        if (rmdir(host) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        return uk_darwin_ok(c, 0);
    }
    case 153: case 154: { /* pread/pwrite */
        ssize_t r;
        hfd = uk_darwin_fd_host(p, a[0]);
        if (hfd < 0) return uk_darwin_fail(c, UK_DEBADF);
        if (!uk_darwin_mem_ok(p, a[1], a[2], nr == 153))
            return uk_darwin_fail(c, UK_DEFAULT);
        r = nr == 153 ? pread(hfd, p->mem + a[1], (size_t)a[2],
                              (off_t)a[3])
                      : pwrite(hfd, p->mem + a[1], (size_t)a[2],
                               (off_t)a[3]);
        if (r < 0) return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        return uk_darwin_ok(c, (uint64_t)r);
    }
    case 188: case 189: case 190:
    case 338: case 339: case 340: { /* stat/fstat/lstat + 64 面 */
        struct stat st;
        uint8_t buf[UK_DARWIN_STAT_SIZE];
        int is_f = (nr == 189 || nr == 339);
        int is_l = (nr == 190 || nr == 340);
        if (is_f) {
            hfd = uk_darwin_fd_host(p, a[0]);
            if (hfd < 0) return uk_darwin_fail(c, UK_DEBADF);
            if (fstat(hfd, &st) < 0)
                return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        } else {
            e = uk_darwin_copyinstr(p, a[0], path, sizeof(path));
            if (e) return uk_darwin_fail(c, e);
            e = uk_darwin_resolve(p, path, !is_l, host, sizeof(host),
                                  NULL, 0);
            if (e) return uk_darwin_fail(c, e);
            if ((is_l ? lstat(host, &st) : stat(host, &st)) < 0)
                return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        }
        uk_darwin_fill_stat(p, &st, buf);
        e = uk_darwin_copyout(p, a[1], buf, UK_DARWIN_STAT_SIZE);
        if (e) return uk_darwin_fail(c, e);
        return uk_darwin_ok(c, 0);
    }
    case 197: { /* mmap(addr,len,prot,flags,fd,off) */
        uint64_t va;
        int flags = (int)a[3];
        hfd = -1;
        if (!(flags & UK_D_MAP_ANON)) {
            hfd = uk_darwin_fd_host(p, a[4]);
            if (hfd < 0) return uk_darwin_fail(c, UK_DEBADF);
        }
        e = uk_darwin_mmap(p, a[0], a[1], (int)(a[2] & 7), flags,
                           hfd, a[5], &va);
        if (e) return uk_darwin_fail(c, e);
        return uk_darwin_ok(c, va);
    }
    case 199: { /* lseek */
        off_t r;
        int whence = (int)a[2];
        hfd = uk_darwin_fd_host(p, a[0]);
        if (hfd < 0) return uk_darwin_fail(c, UK_DEBADF);
        if (whence < 0 || whence > 2) return uk_darwin_fail(c, UK_DEINVAL);
        r = lseek(hfd, (off_t)a[1], whence);
        if (r < 0) return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        return uk_darwin_ok(c, (uint64_t)r);
    }
    case 200: case 201: { /* truncate/ftruncate */
        if (nr == 200) {
            e = uk_darwin_copyinstr(p, a[0], path, sizeof(path));
            if (e) return uk_darwin_fail(c, e);
            e = uk_darwin_resolve(p, path, 1, host, sizeof(host),
                                  NULL, 0);
            if (e) return uk_darwin_fail(c, e);
            if (truncate(host, (off_t)a[1]) < 0)
                return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        } else {
            hfd = uk_darwin_fd_host(p, a[0]);
            if (hfd < 0) return uk_darwin_fail(c, UK_DEBADF);
            if (ftruncate(hfd, (off_t)a[1]) < 0)
                return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        }
        return uk_darwin_ok(c, 0);
    }
    case 202: { /* __sysctl(mib, miblen, old, oldlenp, new, newlen) */
        uint32_t mib[4];
        uint64_t oldlen = 0, val = 0;
        int is_str = 0;
        const char *sval = NULL;
        if (a[1] < 2 || a[1] > 4) return uk_darwin_fail(c, UK_DEINVAL);
        e = uk_darwin_copyin(p, a[0], mib, a[1] * 4);
        if (e) return uk_darwin_fail(c, e);
        if (a[3]) {
            e = uk_darwin_copyin(p, a[3], &oldlen, 8);
            if (e) return uk_darwin_fail(c, e);
        }
        if (mib[0] == 6 && mib[1] == 7) val = UK_DARWIN_PAGE;
        else if (mib[0] == 6 && mib[1] == 3) val = 4; /* HW_NCPU */
        else if (mib[0] == 1 && mib[1] == 1) { is_str = 1; sval = "Darwin"; }
        else return uk_darwin_fail(c, UK_DENOENT);
        if (is_str) {
            uint64_t need = strlen(sval) + 1;
            if (a[2] && oldlen) {
                uint64_t n = oldlen < need ? oldlen : need;
                e = uk_darwin_copyout(p, a[2], sval, n);
                if (e) return uk_darwin_fail(c, e);
            }
            if (a[3]) {
                e = uk_darwin_copyout(p, a[3], &need, 8);
                if (e) return uk_darwin_fail(c, e);
            }
        } else {
            uint64_t need = 8;
            if (a[2] && oldlen >= 8) {
                e = uk_darwin_copyout(p, a[2], &val, 8);
                if (e) return uk_darwin_fail(c, e);
            }
            if (a[3]) {
                e = uk_darwin_copyout(p, a[3], &need, 8);
                if (e) return uk_darwin_fail(c, e);
            }
        }
        return uk_darwin_ok(c, 0);
    }
    case 274: { /* sysctlbyname(name, namelen, old, oldlenp, new, newlen) */
        uint64_t oldlen = 0, val = 0, need;
        const char *sval = NULL;
        e = uk_darwin_copyinstr(p, a[0], path, sizeof(path));
        if (e) return uk_darwin_fail(c, e);
        if (a[3]) {
            e = uk_darwin_copyin(p, a[3], &oldlen, 8);
            if (e) return uk_darwin_fail(c, e);
        }
        if (!strcmp(path, "hw.pagesize")) val = UK_DARWIN_PAGE;
        else if (!strcmp(path, "hw.ncpu") ||
                 !strcmp(path, "hw.logicalcpu")) val = 4;
        else if (!strcmp(path, "kern.ostype")) sval = "Darwin";
        else if (!strcmp(path, "kern.osrelease")) sval = "23.0.0";
        else if (!strcmp(path, "kern.osproductversion")) sval = "17.0";
        else return uk_darwin_fail(c, UK_DENOENT);
        if (a[4] && a[5]) { p->findings++; return uk_darwin_fail(c, UK_DEPERM); }
        need = sval ? strlen(sval) + 1 : 8;
        if (a[2] && oldlen) {
            uint64_t n = oldlen < need ? oldlen : need;
            e = uk_darwin_copyout(p, a[2], sval ? (const void *)sval
                                               : (const void *)&val, n);
            if (e) return uk_darwin_fail(c, e);
        }
        if (a[3]) {
            e = uk_darwin_copyout(p, a[3], &need, 8);
            if (e) return uk_darwin_fail(c, e);
        }
        return uk_darwin_ok(c, 0);
    }
    case 327: return uk_darwin_ok(c, 0); /* issetugid */
    case 344: { /* getdirentries64(fd, buf, bufsize, basep) */
        DIR *d;
        struct dirent *de;
        uint64_t used = 0, idx = 0;
        int dfd;
        hfd = uk_darwin_fd_host(p, a[0]);
        if (hfd < 0) return uk_darwin_fail(c, UK_DEBADF);
        dfd = dup(hfd);
        if (dfd < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        d = fdopendir(dfd);
        if (!d) {
            int he = errno; close(dfd);
            return uk_darwin_fail(c, uk_darwin_errno_from_host(he));
        }
        while ((de = readdir(d)) != NULL) {
            uint16_t namlen = (uint16_t)strlen(de->d_name);
            uint16_t reclen = (uint16_t)((21 + namlen + 1 + 7) & ~7);
            uint8_t rec[21 + 256];
            uint64_t ino = (uint64_t)de->d_ino, seekoff = idx + 1;
            if (idx < p->fds[a[0]].dir_cookie) { idx++; continue; }
            if (used + reclen > a[2]) break;
            memset(rec, 0, reclen);
            memcpy(rec, &ino, 8);
            memcpy(rec + 8, &seekoff, 8);
            memcpy(rec + 16, &reclen, 2);
            memcpy(rec + 18, &namlen, 2);
            rec[20] = de->d_type;
            memcpy(rec + 21, de->d_name, namlen);
            e = uk_darwin_copyout(p, a[1] + used, rec, reclen);
            if (e) { closedir(d); return uk_darwin_fail(c, e); }
            used += reclen;
            idx++;
            p->fds[a[0]].dir_cookie = idx;
        }
        closedir(d);
        if (a[3]) {
            uint64_t base = p->fds[a[0]].dir_cookie;
            e = uk_darwin_copyout(p, a[3], &base, 8);
            if (e) return uk_darwin_fail(c, e);
        }
        return uk_darwin_ok(c, used);
    }
    case 500: { /* getentropy(buf, len<=256) */
        uint8_t buf[256];
        FILE *f;
        if (a[1] > 256) return uk_darwin_fail(c, UK_DEINVAL);
        f = fopen("/dev/urandom", "rb");
        if (!f) return uk_darwin_fail(c, UK_DEIO);
        if (a[1] && fread(buf, 1, (size_t)a[1], f) != (size_t)a[1]) {
            fclose(f);
            return uk_darwin_fail(c, UK_DEIO);
        }
        fclose(f);
        e = uk_darwin_copyout(p, a[0], buf, a[1]);
        if (e) return uk_darwin_fail(c, e);
        return uk_darwin_ok(c, 0);
    }
    case 2: case 66: { /* fork / vfork(同 fork 面登记) */
        pid_t hp;
        uint32_t child_pid;
        int i, slot = -1;
        if (!p->allow_fork) {
            /* 默认不复制宿主 app: 响亮 ENOSYS, 调用方 opt-in;
             * phase3 拒绝账本与进程视图单裁决对齐。 */
            p->n_enosys++;
            p->n_fork_denied++;
            return uk_darwin_fail(c, UK_DENOSYS);
        }
        for (i = 0; i < 64; i++)
            if (!p->children[i].guest_pid || p->children[i].reaped) {
                slot = i; break;
            }
        if (slot < 0) return uk_darwin_fail(c, UK_DEAGAIN);
        child_pid = p->next_pid;
        hp = fork();
        if (hp < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        p->n_fork++;
        if (hp == 0) { /* 子: x0=父 pid, x1=1 */
            uint32_t parent_pid = p->pid;
            p->ppid = parent_pid;
            p->pid = child_pid;
            p->next_pid = child_pid + 1;
            memset(p->children, 0, sizeof(p->children));
            p->sig_pending = 0;
            return uk_darwin_ok2(c, parent_pid, 1);
        }
        p->next_pid = child_pid + 1;
        uk_darwin_proc_notify(p, p->pid, UK_D_NOTE_FORK,
                              (int64_t)child_pid); /* phase5 */
        p->children[slot].guest_pid = child_pid;
        p->children[slot].host_pid = (int)hp;
        p->children[slot].reaped = 0;
        return uk_darwin_ok2(c, child_pid, 0);
    }
    case 7: { /* wait4(pid, status, options, rusage) */
        int i, slot = -1, hstatus = 0, hopt = 0;
        struct rusage ru;
        pid_t hp, wr;
        uint32_t guest_pid;
        if ((int64_t)a[0] == -1) {
            for (i = 0; i < 64; i++)
                if (p->children[i].guest_pid &&
                    !p->children[i].reaped) { slot = i; break; }
        } else {
            for (i = 0; i < 64; i++)
                if (p->children[i].guest_pid == a[0] &&
                    !p->children[i].reaped) { slot = i; break; }
        }
        if (slot < 0) return uk_darwin_fail(c, UK_DECHILD);
        hp = (pid_t)p->children[slot].host_pid;
        guest_pid = p->children[slot].guest_pid;
        if (a[2] & 1) hopt |= WNOHANG;
        if (a[2] & 2) hopt |= WUNTRACED;
        memset(&ru, 0, sizeof(ru));
        wr = wait4(hp, &hstatus, hopt, &ru);
        if (wr == 0) return uk_darwin_ok(c, 0); /* WNOHANG 未就绪 */
        if (wr < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        p->children[slot].reaped = 1;
        if (a[1]) {
            int32_t ds;
            if (WIFEXITED(hstatus)) ds = WEXITSTATUS(hstatus) << 8;
            else if (WIFSIGNALED(hstatus))
                ds = uk_darwin_sig_from_host(WTERMSIG(hstatus)) |
                     (hstatus & 0x80);
            else if (WIFSTOPPED(hstatus))
                ds = (uk_darwin_sig_from_host(WSTOPSIG(hstatus)) << 8)
                     | 0x7f;
            else ds = hstatus;
            e = uk_darwin_copyout(p, a[1], &ds, 4);
            if (e) return uk_darwin_fail(c, e);
        }
        if (a[3]) { /* Darwin rusage 144B: utime/stime timeval 头 */
            uint8_t buf[144];
            uint64_t v;
            memset(buf, 0, sizeof(buf));
            v = (uint64_t)ru.ru_utime.tv_sec; memcpy(buf, &v, 8);
            v = (uint64_t)(uint32_t)ru.ru_utime.tv_usec;
            memcpy(buf + 8, &v, 8);
            v = (uint64_t)ru.ru_stime.tv_sec; memcpy(buf + 16, &v, 8);
            v = (uint64_t)(uint32_t)ru.ru_stime.tv_usec;
            memcpy(buf + 24, &v, 8);
            e = uk_darwin_copyout(p, a[3], buf, sizeof(buf));
            if (e) return uk_darwin_fail(c, e);
        }
        return uk_darwin_ok(c, guest_pid);
    }
    case 81: return uk_darwin_ok(c, p->pgid); /* getpgrp */
    case 82: { /* setpgid(pid, pgid): 自身面 */
        if (a[0] && a[0] != p->pid)
            return uk_darwin_fail(c, UK_DESRCH);
        p->pgid = a[1] ? (uint32_t)a[1] : p->pid;
        return uk_darwin_ok(c, 0);
    }
    case 147: { /* setsid */
        if (p->pgid == p->pid) return uk_darwin_fail(c, UK_DEPERM);
        p->sid = p->pgid = p->pid;
        return uk_darwin_ok(c, p->sid);
    }
    case 151: { /* getpgid(pid) */
        int i;
        if (!a[0] || a[0] == p->pid) return uk_darwin_ok(c, p->pgid);
        for (i = 0; i < 64; i++)
            if (p->children[i].guest_pid == a[0] &&
                !p->children[i].reaped)
                return uk_darwin_ok(c, p->pgid);
        return uk_darwin_fail(c, UK_DESRCH);
    }
    case 372: return uk_darwin_ok(c, p->pid); /* thread_selfid 单线程 */
    case 117: { /* getrusage(who, rusage) */
        struct rusage ru;
        uint8_t buf[144];
        uint64_t v;
        int who = (int)(int64_t)a[0];
        if (getrusage(who == -1 ? RUSAGE_CHILDREN : RUSAGE_SELF,
                      &ru) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        memset(buf, 0, sizeof(buf));
        v = (uint64_t)ru.ru_utime.tv_sec; memcpy(buf, &v, 8);
        v = (uint64_t)(uint32_t)ru.ru_utime.tv_usec;
        memcpy(buf + 8, &v, 8);
        v = (uint64_t)ru.ru_stime.tv_sec; memcpy(buf + 16, &v, 8);
        v = (uint64_t)(uint32_t)ru.ru_stime.tv_usec;
        memcpy(buf + 24, &v, 8);
        e = uk_darwin_copyout(p, a[1], buf, sizeof(buf));
        if (e) return uk_darwin_fail(c, e);
        return uk_darwin_ok(c, 0);
    }
    case 132: { /* mkfifo(path, mode) */
        e = uk_darwin_copyinstr(p, a[0], path, sizeof(path));
        if (e) return uk_darwin_fail(c, e);
        e = uk_darwin_resolve(p, path, 0, host, sizeof(host),
                              NULL, 0);
        if (e) return uk_darwin_fail(c, e);
        if (mkfifo(host, (mode_t)(a[1] & 07777) &
                   ~(mode_t)p->umask_v) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        return uk_darwin_ok(c, 0);
    }
    case 138: { /* utimes(path, timeval[2]) */
        struct timespec ts[2];
        e = uk_darwin_copyinstr(p, a[0], path, sizeof(path));
        if (e) return uk_darwin_fail(c, e);
        e = uk_darwin_resolve(p, path, 1, host, sizeof(host),
                              NULL, 0);
        if (e) return uk_darwin_fail(c, e);
        if (a[1]) {
            uint64_t tv[4];
            int i;
            e = uk_darwin_copyin(p, a[1], tv, 32);
            if (e) return uk_darwin_fail(c, e);
            for (i = 0; i < 2; i++) {
                ts[i].tv_sec = (time_t)tv[i * 2];
                ts[i].tv_nsec = (long)tv[i * 2 + 1] * 1000;
            }
            if (utimensat(AT_FDCWD, host, ts, 0) < 0)
                return uk_darwin_fail(c,
                    uk_darwin_errno_from_host(errno));
        } else if (utimensat(AT_FDCWD, host, NULL, 0) < 0) {
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        }
        return uk_darwin_ok(c, 0);
    }
    case 139: { /* futimes(fd, timeval[2]) phase5 真执行;
                  * Darwin 无 futimens/utimensat syscall 号 */
        struct timespec ts[2];
        hfd = uk_darwin_fd_host(p, a[0]);
        if (hfd < 0 || p->fds[a[0]].kind != 0)
            return uk_darwin_fail(c, UK_DEBADF);
        p->n_time++;
        if (a[1]) {
            uint64_t tv[4];
            int i;
            e = uk_darwin_copyin(p, a[1], tv, 32);
            if (e) return uk_darwin_fail(c, e);
            for (i = 0; i < 2; i++) {
                if (tv[i * 2 + 1] >= 1000000ull)
                    return uk_darwin_fail(c, UK_DEINVAL);
                ts[i].tv_sec = (time_t)tv[i * 2];
                ts[i].tv_nsec = (long)tv[i * 2 + 1] * 1000;
            }
            if (futimens(hfd, ts) < 0)
                return uk_darwin_fail(c,
                    uk_darwin_errno_from_host(errno));
        } else if (futimens(hfd, NULL) < 0) {
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        }
        return uk_darwin_ok(c, 0);
    }
    case 46: case 286: { /* sigaction(sig, act, oact) __sigaction 24B */
        int dsig = (int)a[0];
        uint8_t buf[24];
        p->n_signal++;
        if (dsig < 1 || dsig > 31) return uk_darwin_fail(c, UK_DEINVAL);
        if (a[2]) {
            memset(buf, 0, sizeof(buf));
            memcpy(buf, &p->sig_handler[dsig], 8);
            memcpy(buf + 16, &p->sig_amask[dsig], 4);
            memcpy(buf + 20, &p->sig_flags[dsig], 4);
            e = uk_darwin_copyout(p, a[2], buf, sizeof(buf));
            if (e) return uk_darwin_fail(c, e);
        }
        if (a[1]) {
            if (dsig == 9 || dsig == 17)
                return uk_darwin_fail(c, UK_DEINVAL);
            e = uk_darwin_copyin(p, a[1], buf, sizeof(buf));
            if (e) return uk_darwin_fail(c, e);
            memcpy(&p->sig_handler[dsig], buf, 8);
            memcpy(&p->sig_amask[dsig], buf + 16, 4);
            memcpy(&p->sig_flags[dsig], buf + 20, 4);
        }
        return uk_darwin_ok(c, 0);
    }
    case 48: case 329: { /* sigprocmask/pthread_sigmask u32 掩码 */
        uint32_t old = p->sig_mask, set;
        p->n_signal++;
        if (a[2]) {
            e = uk_darwin_copyout(p, a[2], &old, 4);
            if (e) return uk_darwin_fail(c, e);
        }
        if (a[1]) {
            e = uk_darwin_copyin(p, a[1], &set, 4);
            if (e) return uk_darwin_fail(c, e);
            set &= ~((1u << 8) | (1u << 16)); /* KILL/STOP 不可掩 */
            if (a[0] == 1) p->sig_mask |= set;
            else if (a[0] == 2) p->sig_mask &= ~set;
            else if (a[0] == 3) p->sig_mask = set;
            else return uk_darwin_fail(c, UK_DEINVAL);
        }
        return uk_darwin_ok(c, 0);
    }
    case 52: { /* sigpending(set) */
        p->n_signal++;
        e = uk_darwin_copyout(p, a[0], &p->sig_pending, 4);
        if (e) return uk_darwin_fail(c, e);
        return uk_darwin_ok(c, 0);
    }
    case 53: { /* sigaltstack(ss, oss) stack_t 24B */
        uint8_t buf[24];
        p->n_signal++;
        if (a[1]) {
            memset(buf, 0, sizeof(buf));
            memcpy(buf, &p->altstack_sp, 8);
            memcpy(buf + 8, &p->altstack_size, 8);
            memcpy(buf + 16, &p->altstack_flags, 4);
            e = uk_darwin_copyout(p, a[1], buf, sizeof(buf));
            if (e) return uk_darwin_fail(c, e);
        }
        if (a[0]) {
            uint64_t sp, sz;
            int32_t fl;
            e = uk_darwin_copyin(p, a[0], buf, sizeof(buf));
            if (e) return uk_darwin_fail(c, e);
            memcpy(&sp, buf, 8); memcpy(&sz, buf + 8, 8);
            memcpy(&fl, buf + 16, 4);
            if (!(fl & 0x0004) && sz < 32768)
                return uk_darwin_fail(c, UK_DENOMEM);
            p->altstack_sp = sp; p->altstack_size = sz;
            p->altstack_flags = fl;
        }
        return uk_darwin_ok(c, 0);
    }
    case 184: { /* sigreturn(token): phase3 投递帧恢复掩码 */
        p->n_signal++;
        if (!p->sig_frame_token || a[0] != p->sig_frame_token)
            return uk_darwin_fail(c, UK_DEINVAL);
        p->sig_mask = p->sig_frame_mask;
        p->sig_frame_token = 0;
        return uk_darwin_ok(c, 0);
    }
    case 111: { /* sigsuspend(mask): 待决未掩或响亮 EINTR 登记 */
        uint32_t mask = 0;
        p->n_signal++;
        if (a[0]) {
            e = uk_darwin_copyin(p, a[0], &mask, 4);
            if (e) return uk_darwin_fail(c, e);
        }
        (void)mask;
        return uk_darwin_fail(c, UK_DEINTR);
    }
    case 97: { /* socket(domain, type, protocol) */
        int dom = uk_darwin_domain_to_host((int)a[0]), gfd;
        p->n_socket++;
        if (dom < 0) return uk_darwin_fail(c, UK_DEAFNOSUPPORT);
        hfd = socket(dom, (int)(a[1] & 0xf), (int)a[2]);
        if (hfd < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        gfd = uk_darwin_fd_alloc(p, hfd, 0);
        if (gfd < 0) { close(hfd); return uk_darwin_fail(c, UK_DEMFILE); }
        return uk_darwin_ok(c, (uint64_t)gfd);
    }
    case 135: { /* socketpair(domain, type, protocol, fds[2]) */
        int dom = uk_darwin_domain_to_host((int)a[0]);
        int sv[2], g0, g1;
        int32_t out[2];
        p->n_socket++;
        if (dom < 0) return uk_darwin_fail(c, UK_DEAFNOSUPPORT);
        if (socketpair(dom, (int)(a[1] & 0xf), (int)a[2], sv) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        g0 = uk_darwin_fd_alloc(p, sv[0], 0);
        g1 = g0 < 0 ? -1 : uk_darwin_fd_alloc(p, sv[1], 0);
        if (g0 < 0 || g1 < 0) {
            close(sv[0]); close(sv[1]);
            if (g0 >= 0) p->fds[g0].used = 0;
            return uk_darwin_fail(c, UK_DEMFILE);
        }
        out[0] = g0; out[1] = g1;
        e = uk_darwin_copyout(p, a[3], out, 8);
        if (e) return uk_darwin_fail(c, e);
        return uk_darwin_ok(c, 0);
    }
    case 104: case 98: { /* bind / connect */
        struct sockaddr_storage ss;
        socklen_t slen;
        p->n_socket++;
        hfd = uk_darwin_fd_host(p, a[0]);
        if (hfd < 0) return uk_darwin_fail(c, UK_DEBADF);
        e = uk_darwin_sockaddr_in(p, a[1], a[2], &ss, &slen);
        if (e) return uk_darwin_fail(c, e);
        if ((nr == 104 ? bind(hfd, (struct sockaddr *)&ss, slen)
                       : connect(hfd, (struct sockaddr *)&ss, slen)) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        return uk_darwin_ok(c, 0);
    }
    case 106: { /* listen */
        p->n_socket++;
        hfd = uk_darwin_fd_host(p, a[0]);
        if (hfd < 0) return uk_darwin_fail(c, UK_DEBADF);
        if (listen(hfd, (int)a[1]) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        return uk_darwin_ok(c, 0);
    }
    case 30: { /* accept(s, name, namelen) */
        struct sockaddr_storage ss;
        socklen_t slen = sizeof(ss);
        int nh, gfd;
        p->n_socket++;
        hfd = uk_darwin_fd_host(p, a[0]);
        if (hfd < 0) return uk_darwin_fail(c, UK_DEBADF);
        nh = accept(hfd, (struct sockaddr *)&ss, &slen);
        if (nh < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        gfd = uk_darwin_fd_alloc(p, nh, 0);
        if (gfd < 0) { close(nh); return uk_darwin_fail(c, UK_DEMFILE); }
        if (a[1] || a[2]) {
            e = uk_darwin_sockaddr_out(p, &ss, slen, a[1], a[2]);
            if (e) return uk_darwin_fail(c, e);
        }
        return uk_darwin_ok(c, (uint64_t)gfd);
    }
    case 31: case 32: { /* getpeername / getsockname */
        struct sockaddr_storage ss;
        socklen_t slen = sizeof(ss);
        p->n_socket++;
        hfd = uk_darwin_fd_host(p, a[0]);
        if (hfd < 0) return uk_darwin_fail(c, UK_DEBADF);
        if ((nr == 31 ? getpeername(hfd, (struct sockaddr *)&ss, &slen)
                      : getsockname(hfd, (struct sockaddr *)&ss,
                                    &slen)) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        e = uk_darwin_sockaddr_out(p, &ss, slen, a[1], a[2]);
        if (e) return uk_darwin_fail(c, e);
        return uk_darwin_ok(c, 0);
    }
    case 105: case 118: { /* setsockopt / getsockopt */
        int hlevel = 0, hopt;
        uint8_t buf[64];
        p->n_socket++;
        hfd = uk_darwin_fd_host(p, a[0]);
        if (hfd < 0) return uk_darwin_fail(c, UK_DEBADF);
        hopt = uk_darwin_sockopt_to_host((int)a[1], (int)a[2],
                                         &hlevel);
        if (hopt < 0) return uk_darwin_fail(c, UK_DENOPROTOOPT);
        if (nr == 105) {
            if (a[4] > sizeof(buf)) return uk_darwin_fail(c, UK_DEINVAL);
            e = uk_darwin_copyin(p, a[3], buf, a[4]);
            if (e) return uk_darwin_fail(c, e);
            if (setsockopt(hfd, hlevel, hopt, buf, (socklen_t)a[4]) < 0)
                return uk_darwin_fail(c,
                    uk_darwin_errno_from_host(errno));
        } else {
            uint32_t cap;
            socklen_t hl;
            e = uk_darwin_copyin(p, a[4], &cap, 4);
            if (e) return uk_darwin_fail(c, e);
            hl = cap > sizeof(buf) ? sizeof(buf) : cap;
            if (getsockopt(hfd, hlevel, hopt, buf, &hl) < 0)
                return uk_darwin_fail(c,
                    uk_darwin_errno_from_host(errno));
            e = uk_darwin_copyout(p, a[3], buf, hl);
            if (e) return uk_darwin_fail(c, e);
            e = uk_darwin_copyout(p, a[4], &hl, 4);
            if (e) return uk_darwin_fail(c, e);
        }
        return uk_darwin_ok(c, 0);
    }
    case 133: case 29: { /* sendto / recvfrom */
        struct sockaddr_storage ss;
        socklen_t slen = 0;
        ssize_t r;
        p->n_socket++;
        hfd = uk_darwin_fd_host(p, a[0]);
        if (hfd < 0) return uk_darwin_fail(c, UK_DEBADF);
        if (!uk_darwin_mem_ok(p, a[1], a[2], nr == 29))
            return uk_darwin_fail(c, UK_DEFAULT);
        if (nr == 133) {
            if (a[4] && a[5]) {
                e = uk_darwin_sockaddr_in(p, a[4], a[5], &ss, &slen);
                if (e) return uk_darwin_fail(c, e);
                r = sendto(hfd, p->mem + a[1], (size_t)a[2],
                           uk_darwin_msg_flags((int)a[3]),
                           (struct sockaddr *)&ss, slen);
            } else {
                r = send(hfd, p->mem + a[1], (size_t)a[2],
                         uk_darwin_msg_flags((int)a[3]));
            }
        } else {
            slen = sizeof(ss);
            r = recvfrom(hfd, p->mem + a[1], (size_t)a[2],
                         uk_darwin_msg_flags((int)a[3]),
                         a[4] ? (struct sockaddr *)&ss : NULL,
                         a[4] ? &slen : NULL);
            if (r >= 0 && a[4]) {
                e = uk_darwin_sockaddr_out(p, &ss, slen, a[4], a[5]);
                if (e) return uk_darwin_fail(c, e);
            }
        }
        if (r < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        return uk_darwin_ok(c, (uint64_t)r);
    }
    case 27: case 28: { /* recvmsg / sendmsg, Darwin msghdr 48B */
        uint8_t mh[48];
        uint64_t name_va, iov_va, ctl_va;
        uint32_t name_len, iov_len, ctl_len;
        struct iovec hiov[64];
        struct msghdr hm;
        struct sockaddr_storage ss;
        socklen_t slen = 0;
        ssize_t r;
        uint32_t i;
        p->n_socket++;
        hfd = uk_darwin_fd_host(p, a[0]);
        if (hfd < 0) return uk_darwin_fail(c, UK_DEBADF);
        e = uk_darwin_copyin(p, a[1], mh, sizeof(mh));
        if (e) return uk_darwin_fail(c, e);
        memcpy(&name_va, mh, 8);
        memcpy(&name_len, mh + 8, 4);
        memcpy(&iov_va, mh + 16, 8);
        memcpy(&iov_len, mh + 24, 4);
        memcpy(&ctl_va, mh + 32, 8);
        memcpy(&ctl_len, mh + 40, 4);
        if (iov_len > 64) return uk_darwin_fail(c, UK_DEINVAL);
        for (i = 0; i < iov_len; i++) {
            uint64_t iov[2];
            e = uk_darwin_copyin(p, iov_va + i * 16, iov, 16);
            if (e) return uk_darwin_fail(c, e);
            if (!uk_darwin_mem_ok(p, iov[0], iov[1], nr == 27))
                return uk_darwin_fail(c, UK_DEFAULT);
            hiov[i].iov_base = p->mem + iov[0];
            hiov[i].iov_len = (size_t)iov[1];
        }
        memset(&hm, 0, sizeof(hm));
        hm.msg_iov = hiov;
        hm.msg_iovlen = (int)iov_len;
        if (nr == 28 && name_va && name_len) {
            e = uk_darwin_sockaddr_in(p, name_va, name_len, &ss,
                                      &slen);
            if (e) return uk_darwin_fail(c, e);
            hm.msg_name = &ss; hm.msg_namelen = slen;
        }
        if (nr == 27 && name_va) {
            hm.msg_name = &ss; hm.msg_namelen = sizeof(ss);
        }
        /* phase3 SCM_RIGHTS: 发送翻译 guest fd, 接收预置宿主
         * control 缓冲 (guest 缓冲缺席也预置, 截断面回填
         * MSG_CTRUNC 且关掉收到的宿主 fd 不泄漏)。 */
        {
            static uint8_t hctl[4096];
            size_t hlen = 0;
            if (nr == 28 && ctl_va && ctl_len) {
                e = uk_darwin_cmsg_send(p, ctl_va, ctl_len, hctl,
                                        sizeof(hctl), &hlen);
                if (e) return uk_darwin_fail(c, e);
                hm.msg_control = hctl;
                hm.msg_controllen = hlen;
            } else if (nr == 27) {
                hm.msg_control = hctl;
                hm.msg_controllen = sizeof(hctl);
            }
            r = nr == 28 ? sendmsg(hfd, &hm,
                                   uk_darwin_msg_flags((int)a[2]))
                         : recvmsg(hfd, &hm,
                                   uk_darwin_msg_flags((int)a[2]));
            if (r < 0)
                return uk_darwin_fail(c,
                    uk_darwin_errno_from_host(errno));
            if (nr == 27) {
                uint32_t out_len = 0, dflags = 0;
                int trunc = 0;
                e = uk_darwin_cmsg_recv(p, &hm, ctl_va, ctl_len,
                                        &out_len, &trunc);
                if (e) return uk_darwin_fail(c, e);
                if (trunc || (hm.msg_flags & MSG_CTRUNC))
                    dflags |= 0x20; /* Darwin MSG_CTRUNC */
                if (hm.msg_flags & MSG_TRUNC) dflags |= 0x10;
                if (hm.msg_flags & MSG_EOR) dflags |= 0x08;
                e = uk_darwin_copyout(p, a[1] + 40, &out_len, 4);
                if (e) return uk_darwin_fail(c, e);
                e = uk_darwin_copyout(p, a[1] + 44, &dflags, 4);
                if (e) return uk_darwin_fail(c, e);
            }
        }
        if (nr == 27 && name_va) {
            uint32_t cap = name_len;
            uint64_t lenva = a[1] + 8;
            e = uk_darwin_copyout(p, lenva, &cap, 4);
            if (e) return uk_darwin_fail(c, e);
            e = uk_darwin_sockaddr_out(p, &ss, hm.msg_namelen,
                                       name_va, lenva);
            if (e) return uk_darwin_fail(c, e);
        }
        return uk_darwin_ok(c, (uint64_t)r);
    }
    case 134: { /* shutdown */
        p->n_socket++;
        hfd = uk_darwin_fd_host(p, a[0]);
        if (hfd < 0) return uk_darwin_fail(c, UK_DEBADF);
        if (shutdown(hfd, (int)a[1]) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        return uk_darwin_ok(c, 0);
    }
    case 93: { /* select(nfds, r, w, e, timeval) Darwin fd_set 128B */
        fd_set hr, hw, he;
        struct timeval tv, *tvp = NULL;
        int hmax = -1, r, s;
        uint64_t vas[3];
        fd_set *sets[3];
        vas[0] = a[1]; vas[1] = a[2]; vas[2] = a[3];
        sets[0] = &hr; sets[1] = &hw; sets[2] = &he;
        for (s = 0; s < 3; s++) {
            uint8_t bits[128];
            uint64_t g;
            FD_ZERO(sets[s]);
            if (!vas[s]) continue;
            memset(bits, 0, sizeof(bits));
            e = uk_darwin_copyin(p, vas[s], bits, sizeof(bits));
            if (e) return uk_darwin_fail(c, e);
            for (g = 0; g < a[0] && g < UK_DARWIN_NFD; g++) {
                if (bits[g / 8] & (1u << (g % 8))) {
                    int hf = uk_darwin_fd_host(p, g);
                    if (hf < 0) return uk_darwin_fail(c, UK_DEBADF);
                    FD_SET(hf, sets[s]);
                    if (hf > hmax) hmax = hf;
                }
            }
        }
        if (a[4]) {
            uint64_t t[2];
            e = uk_darwin_copyin(p, a[4], t, 16);
            if (e) return uk_darwin_fail(c, e);
            tv.tv_sec = (time_t)t[0];
            tv.tv_usec = (suseconds_t)t[1];
            tvp = &tv;
        }
        r = select(hmax + 1, a[1] ? &hr : NULL, a[2] ? &hw : NULL,
                   a[3] ? &he : NULL, tvp);
        if (r < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        for (s = 0; s < 3; s++) {
            uint8_t bits[128];
            uint64_t g;
            if (!vas[s]) continue;
            memset(bits, 0, sizeof(bits));
            for (g = 0; g < a[0] && g < UK_DARWIN_NFD; g++) {
                int hf = uk_darwin_fd_host(p, g);
                if (hf >= 0 && FD_ISSET(hf, sets[s]))
                    bits[g / 8] |= (uint8_t)(1u << (g % 8));
            }
            e = uk_darwin_copyout(p, vas[s], bits, sizeof(bits));
            if (e) return uk_darwin_fail(c, e);
        }
        return uk_darwin_ok(c, (uint64_t)r);
    }
    case 230: { /* poll(fds, nfds, timeout_ms) pollfd 8B/项 */
        struct pollfd hp[256];
        uint64_t i;
        int r;
        if (a[1] > 256) return uk_darwin_fail(c, UK_DEINVAL);
        for (i = 0; i < a[1]; i++) {
            int32_t fd;
            int16_t ev;
            e = uk_darwin_copyin(p, a[0] + i * 8, &fd, 4);
            if (e) return uk_darwin_fail(c, e);
            e = uk_darwin_copyin(p, a[0] + i * 8 + 4, &ev, 2);
            if (e) return uk_darwin_fail(c, e);
            hp[i].fd = fd < 0 ? -1 : uk_darwin_fd_host(p, (uint64_t)fd);
            if (fd >= 0 && hp[i].fd < 0) hp[i].fd = -1;
            hp[i].events = ev;
            hp[i].revents = 0;
        }
        r = poll(hp, (nfds_t)a[1], (int)(int64_t)a[2]);
        if (r < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        for (i = 0; i < a[1]; i++) {
            e = uk_darwin_copyout(p, a[0] + i * 8 + 6,
                                  &hp[i].revents, 2);
            if (e) return uk_darwin_fail(c, e);
        }
        return uk_darwin_ok(c, (uint64_t)r);
    }
    case 220: case 221: case 228: case 229:
    case 476: case 477: {
        /* phase6 getattrlist/setattrlist(path, alist, buf,
         * bufSize, options), phase9 fgetattrlist228/
         * fsetattrlist229(fd, ...), phase10 getattrlistat476/
         * setattrlistat477(dirfd, path, ...) 同源打包。
         * 220/228/476 options NOFOLLOW|REPORT_FULLSIZE|
         * PACK_INVAL, 221/229/477 仅 NOFOLLOW, 其余位响亮
         * EINVAL; PACK 须 RETURNED_ATTRS; fork 组未支持
         * 响亮, vol 组 phase7 只读子集进 get 面 (set 面
         * 仍响亮)。fd 面对象由 guest_path 账本 + fstat
         * 定, NOFOLLOW 对 fd 无效忽略, 已删仍打开经
         * /proc/self/fd 回退宿主面 (NAME/FULLPATH 仍账本
         * 形)。at 面参数左移一格入 path 面, 相对路径经
         * resolve_at 以 dirfd 账本为基 (AT_FDCWD=-2 以
         * cwd 为基), 绝对路径忽略 dirfd。 */
        uk_darwin_attrlist al;
        struct stat st;
        int nofollow, pack_inval, report_fullsize;
        int eff = nr == 228 || nr == 476 ? 220
                : nr == 229 || nr == 477 ? 221 : nr;
        int is_fd = nr == 228 || nr == 229;
        int is_at = nr >= 476;
        uint64_t at_dirfd = is_at ? a[0] : 0;
        if (is_at) {
            a[0] = a[1]; a[1] = a[2]; a[2] = a[3];
            a[3] = a[4]; a[4] = a[5];
            p->n_attr_at++;
        }
        p->n_attr++;
        if (a[4] & ~(eff == 220 ? 13ull : 1ull))
            return uk_darwin_fail(c, UK_DEINVAL);
        nofollow = !is_fd && !!(a[4] & UK_D_FSOPT_NOFOLLOW);
        pack_inval = eff == 220 && !!(a[4] & UK_D_FSOPT_PACK_INVAL);
        report_fullsize = eff == 220 &&
            !!(a[4] & UK_D_FSOPT_REPORT_FULLSIZE);
        if (report_fullsize) p->n_attr_report++;
        e = uk_darwin_attrlist_in(p, a[1], &al);
        if (e) return uk_darwin_fail(c, e);
        if (al.fork || (eff == 221 && al.vol))
            return uk_darwin_fail(c, UK_DEINVAL);
        /* phase11 vol INFO 前置/组互斥 (getattrlist(2)) */
        if (eff == 220 && al.vol &&
            (!(al.vol & UK_D_ATTR_VOL_INFO) || al.dir || al.file ||
             (al.common & (UK_D_ATTR_CMN_EXTENDED_SECURITY |
                           UK_D_ATTR_CMN_UUID |
                           UK_D_ATTR_CMN_GRPUUID |
                           UK_D_ATTR_CMN_FILEID |
                           UK_D_ATTR_CMN_PARENTID))))
            return uk_darwin_fail(c, UK_DEINVAL);
        if (pack_inval &&
            !(al.common & UK_D_ATTR_CMN_RETURNED_ATTRS))
            return uk_darwin_fail(c, UK_DEINVAL);
        if (is_fd) {
            if (a[0] >= UK_DARWIN_NFD || !p->fds[a[0]].used ||
                p->fds[a[0]].kind != 0 ||
                p->fds[a[0]].host_fd < 0)
                return uk_darwin_fail(c, UK_DEBADF);
            if (!p->fds[a[0]].guest_path[0])
                return uk_darwin_fail(c, UK_DEINVAL);
            snprintf(guest, sizeof(guest), "%s",
                     p->fds[a[0]].guest_path);
            e = uk_darwin_resolve(p, guest, 0, host,
                                  sizeof(host), NULL, 0);
            if (e) /* 已删仍打开: 宿主面回退 fd 本体 */
                snprintf(host, sizeof(host), "/proc/self/fd/%d",
                         p->fds[a[0]].host_fd);
            if (fstat(p->fds[a[0]].host_fd, &st) < 0)
                return uk_darwin_fail(
                    c, uk_darwin_errno_from_host(errno));
        } else {
            e = uk_darwin_copyinstr(p, a[0], path, sizeof(path));
            if (e) return uk_darwin_fail(c, e);
            e = is_at
                ? uk_darwin_resolve_at(
                      p, (int64_t)(int32_t)at_dirfd, path,
                      !nofollow, host, sizeof(host),
                      guest, sizeof(guest))
                : uk_darwin_resolve(p, path, !nofollow, host,
                                    sizeof(host), guest,
                                    sizeof(guest));
            if (e) return uk_darwin_fail(c, e);
            if ((nofollow ? lstat(host, &st) : stat(host, &st)) < 0)
                return uk_darwin_fail(
                    c, uk_darwin_errno_from_host(errno));
        }
        if (eff == 220) {
            uint8_t out[4096];
            size_t cur = 4, name_ref = 0, full_ref = 0;
            const char *base;
            uint32_t v32;
            uint64_t v64;
            int64_t s64;
            uk_darwin_vol_refs vrefs;
            vrefs.n = 0;
            if ((al.common &
                 ~(UK_D_ATTR_CMN_GET_OK |
                   UK_D_ATTR_CMN_RETURNED_ATTRS)) ||
                (al.vol & ~UK_D_ATTR_VOL_OK) ||
                (al.dir & ~UK_D_ATTR_DIR_OK) ||
                (al.file & ~UK_D_ATTR_FILE_OK))
                return uk_darwin_fail(c, UK_DEINVAL);
            if (!pack_inval && al.dir && !S_ISDIR(st.st_mode))
                return uk_darwin_fail(c, UK_DEINVAL);
            if (!pack_inval && al.file && !S_ISREG(st.st_mode))
                return uk_darwin_fail(c, UK_DEINVAL);
            if (pack_inval && ((al.dir && !S_ISDIR(st.st_mode)) ||
                               (al.file && !S_ISREG(st.st_mode))))
                p->n_attr_pack++;
            memset(out, 0, sizeof(out));
#define UK_D_APUT32(v) do { v32 = (uint32_t)(v); \
    memcpy(out + cur, &v32, 4); cur += 4; } while (0)
#define UK_D_APUT64(v) do { v64 = (uint64_t)(v); \
    memcpy(out + cur, &v64, 8); cur += 8; } while (0)
            if (al.common & UK_D_ATTR_CMN_RETURNED_ATTRS) {
                UK_D_APUT32(al.common);
                UK_D_APUT32(al.vol);
                UK_D_APUT32(S_ISDIR(st.st_mode) ? al.dir : 0);
                UK_D_APUT32(S_ISREG(st.st_mode) ? al.file : 0);
                UK_D_APUT32(0); /* fork */
            }
            if (al.common & UK_D_ATTR_CMN_NAME) {
                name_ref = cur; cur += 8;
            }
            if (al.common & UK_D_ATTR_CMN_DEVID)
                UK_D_APUT32((uint32_t)st.st_dev);
            if (al.common & UK_D_ATTR_CMN_FSID) {
                UK_D_APUT32((uint32_t)st.st_dev);
                UK_D_APUT32(0);
            }
            if (al.common & UK_D_ATTR_CMN_OBJTYPE)
                UK_D_APUT32(uk_darwin_objtype(st.st_mode));
            if (al.common & UK_D_ATTR_CMN_OBJTAG) UK_D_APUT32(0);
            if (al.common & (UK_D_ATTR_CMN_OBJID |
                             UK_D_ATTR_CMN_OBJPERMANENTID)) {
                /* fsobj_id_t 12B: objno + generation */
                if (al.common & UK_D_ATTR_CMN_OBJID) {
                    UK_D_APUT64(st.st_ino); UK_D_APUT32(0);
                }
                if (al.common & UK_D_ATTR_CMN_OBJPERMANENTID) {
                    UK_D_APUT64(st.st_ino); UK_D_APUT32(0);
                }
            }
            if (al.common & UK_D_ATTR_CMN_PAROBJID) {
                char phost[UK_DARWIN_PATH_CAP], pguest[UK_DARWIN_PATH_CAP];
                struct stat pst;
                uint64_t pino = st.st_ino;
                snprintf(pguest, sizeof(pguest), "%s", guest);
                {
                    char *sl = strrchr(pguest, '/');
                    if (sl && sl != pguest) *sl = 0;
                    else snprintf(pguest, sizeof(pguest), "/");
                }
                if (uk_darwin_resolve(p, pguest, 1, phost,
                                      sizeof(phost), NULL, 0) == 0 &&
                    stat(phost, &pst) == 0)
                    pino = (uint64_t)pst.st_ino;
                UK_D_APUT64(pino); UK_D_APUT32(0);
            }
            if (al.common & UK_D_ATTR_CMN_SCRIPT) UK_D_APUT32(0);
            if (al.common & UK_D_ATTR_CMN_CRTIME) {
                int64_t ts[2];
                if (uk_darwin_attr_store_get(host, nofollow,
                                             "crtime", ts, 16))
                    uk_darwin_put_ts(out, &cur, ts[0], ts[1]);
                else /* 宿主 btime 面未接登记: 回 mtime */
                    uk_darwin_put_ts(out, &cur, st.st_mtime, 0);
            }
            if (al.common & UK_D_ATTR_CMN_MODTIME)
                uk_darwin_put_ts(out, &cur, st.st_mtime,
                                 (int64_t)st.st_mtim.tv_nsec);
            if (al.common & UK_D_ATTR_CMN_CHGTIME)
                uk_darwin_put_ts(out, &cur, st.st_ctime,
                                 (int64_t)st.st_ctim.tv_nsec);
            if (al.common & UK_D_ATTR_CMN_ACCTIME)
                uk_darwin_put_ts(out, &cur, st.st_atime,
                                 (int64_t)st.st_atim.tv_nsec);
            if (al.common & UK_D_ATTR_CMN_BKUPTIME) {
                int64_t ts[2] = {0, 0};
                uk_darwin_attr_store_get(host, nofollow,
                                         "bkuptime", ts, 16);
                uk_darwin_put_ts(out, &cur, ts[0], ts[1]);
            }
            if (al.common & UK_D_ATTR_CMN_FNDRINFO) {
                if (!uk_darwin_attr_store_get(host, nofollow,
                                              "fndrinfo",
                                              out + cur, 32))
                    memset(out + cur, 0, 32);
                cur += 32;
            }
            if (al.common & UK_D_ATTR_CMN_OWNERID)
                UK_D_APUT32(p->uid);
            if (al.common & UK_D_ATTR_CMN_GRPID)
                UK_D_APUT32(p->gid);
            if (al.common & UK_D_ATTR_CMN_ACCESSMASK)
                UK_D_APUT32(st.st_mode & 07777);
            if (al.common & UK_D_ATTR_CMN_NAMEDATTRCOUNT) {
                uint32_t cnt = 0;
#if defined(__linux__)
                char lbuf[4096];
                ssize_t ln = nofollow
                    ? llistxattr(host, lbuf, sizeof(lbuf))
                    : listxattr(host, lbuf, sizeof(lbuf));
                if (ln > 0) {
                    ssize_t off2;
                    for (off2 = 0; off2 < ln;) {
                        if (strncmp(lbuf + off2,
                                    "user.uk_darwin_", 15))
                            cnt++;
                        off2 += (ssize_t)strlen(lbuf + off2) + 1;
                    }
                }
#endif
                UK_D_APUT32(cnt);
            }
            if (al.common & UK_D_ATTR_CMN_FLAGS) {
                uint32_t fl = 0;
                uk_darwin_attr_store_get(host, nofollow, "flags",
                                         &fl, 4);
                UK_D_APUT32(fl);
            }
            if (al.common & UK_D_ATTR_CMN_USERACCESS) {
                uint32_t ua = 0;
                if (access(host, R_OK) == 0) ua |= 4;
                if (access(host, W_OK) == 0) ua |= 2;
                if (access(host, X_OK) == 0) ua |= 1;
                UK_D_APUT32(ua);
            }
            if (al.common & UK_D_ATTR_CMN_FILEID)
                UK_D_APUT64(st.st_ino);
            if (al.common & UK_D_ATTR_CMN_PARENTID) {
                char phost[UK_DARWIN_PATH_CAP], pguest[UK_DARWIN_PATH_CAP];
                struct stat pst;
                uint64_t pino = (uint64_t)st.st_ino;
                snprintf(pguest, sizeof(pguest), "%s", guest);
                {
                    char *sl = strrchr(pguest, '/');
                    if (sl && sl != pguest) *sl = 0;
                    else snprintf(pguest, sizeof(pguest), "/");
                }
                if (uk_darwin_resolve(p, pguest, 1, phost,
                                      sizeof(phost), NULL, 0) == 0 &&
                    stat(phost, &pst) == 0)
                    pino = (uint64_t)pst.st_ino;
                UK_D_APUT64(pino);
            }
            if (al.common & UK_D_ATTR_CMN_FULLPATH) {
                full_ref = cur; cur += 8;
            }
            if (al.common & UK_D_ATTR_CMN_ADDEDTIME) {
                int64_t ts[2];
                if (uk_darwin_attr_store_get(host, nofollow,
                                             "addedtime", ts, 16))
                    uk_darwin_put_ts(out, &cur, ts[0], ts[1]);
                else
                    uk_darwin_put_ts(out, &cur, st.st_mtime, 0);
            }
            if (al.vol & ~UK_D_ATTR_VOL_INFO) {
                /* phase7 vol 组 (common 后 dir 前), phase11
                 * INFO 本身不产生数据 */
                e = uk_darwin_vol_pack_fixed(
                    host, -1, al.vol & ~UK_D_ATTR_VOL_INFO, out,
                    &cur, &vrefs);
                if (e) return uk_darwin_fail(c, e);
                p->n_vol++;
            }
            if ((al.dir & UK_D_ATTR_DIR_LINKCOUNT) && S_ISDIR(st.st_mode))
                UK_D_APUT32(st.st_nlink);
            if ((al.dir & UK_D_ATTR_DIR_ENTRYCOUNT) && S_ISDIR(st.st_mode)) {
                uint32_t cnt = 0;
                DIR *d = opendir(host);
                if (d) {
                    struct dirent *de;
                    while ((de = readdir(d)) != NULL)
                        if (strcmp(de->d_name, ".") &&
                            strcmp(de->d_name, ".."))
                            cnt++;
                    closedir(d);
                }
                UK_D_APUT32(cnt);
            }
            if ((al.dir & UK_D_ATTR_DIR_MOUNTSTATUS) && S_ISDIR(st.st_mode))
                UK_D_APUT32(0);
            if ((al.file & UK_D_ATTR_FILE_LINKCOUNT) && S_ISREG(st.st_mode))
                UK_D_APUT32(st.st_nlink);
            if ((al.file & UK_D_ATTR_FILE_TOTALSIZE) && S_ISREG(st.st_mode)) {
                s64 = (int64_t)st.st_size;
                memcpy(out + cur, &s64, 8); cur += 8;
            }
            if ((al.file & UK_D_ATTR_FILE_ALLOCSIZE) && S_ISREG(st.st_mode)) {
                s64 = (int64_t)st.st_blocks * 512;
                memcpy(out + cur, &s64, 8); cur += 8;
            }
            if ((al.file & UK_D_ATTR_FILE_DATALENGTH) && S_ISREG(st.st_mode)) {
                s64 = (int64_t)st.st_size;
                memcpy(out + cur, &s64, 8); cur += 8;
            }
            if ((al.file & UK_D_ATTR_FILE_DATAALLOCSIZE) && S_ISREG(st.st_mode)) {
                s64 = (int64_t)st.st_blocks * 512;
                memcpy(out + cur, &s64, 8); cur += 8;
            }
            if ((al.file & UK_D_ATTR_FILE_RSRCLENGTH) && S_ISREG(st.st_mode)) {
                s64 = 0; memcpy(out + cur, &s64, 8); cur += 8;
            }
            if ((al.file & UK_D_ATTR_FILE_RSRCALLOCSIZE) && S_ISREG(st.st_mode)) {
                s64 = 0; memcpy(out + cur, &s64, 8); cur += 8;
            }
            base = strrchr(guest, '/');
            base = base && base[1] ? base + 1 : "/";
            if (name_ref) {
                size_t nl = strlen(base) + 1;
                int32_t off = (int32_t)(cur - name_ref);
                uint32_t ln2 = (uint32_t)nl;
                if (cur + nl > sizeof(out))
                    return uk_darwin_fail(c, UK_DENAMETOOLONG);
                memcpy(out + name_ref, &off, 4);
                memcpy(out + name_ref + 4, &ln2, 4);
                memcpy(out + cur, base, nl);
                cur += nl;
                cur = (cur + 3) & ~(size_t)3;
            }
            if (full_ref) {
                size_t nl = strlen(guest) + 1;
                int32_t off = (int32_t)(cur - full_ref);
                uint32_t ln2 = (uint32_t)nl;
                if (cur + nl > sizeof(out))
                    return uk_darwin_fail(c, UK_DENAMETOOLONG);
                memcpy(out + full_ref, &off, 4);
                memcpy(out + full_ref + 4, &ln2, 4);
                memcpy(out + cur, guest, nl);
                cur += nl;
                cur = (cur + 3) & ~(size_t)3;
            }
            { /* phase7 vol attrref 串尾随 */
                int vi;
                for (vi = 0; vi < vrefs.n; vi++)
                    if (uk_darwin_attrref_append(
                            out, &cur, sizeof(out),
                            vrefs.ref_off[vi], vrefs.str[vi]) < 0)
                        return uk_darwin_fail(c, UK_DENAMETOOLONG);
            }
            /* phase9 静默截断 (getattrlist(2)): 小缓冲成功,
             * 首 u32 为实际拷贝长, REPORT_FULLSIZE 时为全
             * 所需长; buf<4 无处放首长响亮 EINVAL 登记。 */
            if (a[3] < 4) return uk_darwin_fail(c, UK_DEINVAL);
            if (a[3] < cur) {
                p->n_attr_trunc++;
                v32 = report_fullsize ? (uint32_t)cur
                                      : (uint32_t)a[3];
                memcpy(out, &v32, 4);
                e = uk_darwin_copyout(p, a[2], out, (size_t)a[3]);
                if (e) return uk_darwin_fail(c, e);
                return uk_darwin_ok(c, 0);
            }
            v32 = (uint32_t)cur;
            memcpy(out, &v32, 4);
            e = uk_darwin_copyout(p, a[2], out, cur);
            if (e) return uk_darwin_fail(c, e);
            return uk_darwin_ok(c, 0);
#undef UK_D_APUT32
#undef UK_D_APUT64
        }
        /* setattrlist: 缓冲按 common 位序固定面顺序消费 */
        {
            uint8_t in[1024];
            size_t cur = 0;
            struct timespec ts[2];
            int have_ts = 0;
            if ((al.common & ~UK_D_ATTR_CMN_SET_OK) || al.dir ||
                al.file)
                return uk_darwin_fail(c, UK_DEINVAL);
            if (a[3] > sizeof(in))
                return uk_darwin_fail(c, UK_DEINVAL);
            e = uk_darwin_copyin(p, a[2], in, (size_t)a[3]);
            if (e) return uk_darwin_fail(c, e);
            ts[0].tv_sec = 0; ts[0].tv_nsec = UTIME_OMIT;
            ts[1].tv_sec = 0; ts[1].tv_nsec = UTIME_OMIT;
#define UK_D_ANEED(n) do { if (cur + (n) > (size_t)a[3]) \
    return uk_darwin_fail(c, UK_DEINVAL); } while (0)
            if (al.common & UK_D_ATTR_CMN_CRTIME) {
                UK_D_ANEED(16);
                e = uk_darwin_attr_store_set(host, nofollow,
                                             "crtime", in + cur, 16);
                if (e) return uk_darwin_fail(c, e);
                cur += 16;
            }
            if (al.common & UK_D_ATTR_CMN_MODTIME) {
                int64_t sec, nsec;
                UK_D_ANEED(16);
                memcpy(&sec, in + cur, 8);
                memcpy(&nsec, in + cur + 8, 8);
                if (nsec < 0 || nsec >= 1000000000)
                    return uk_darwin_fail(c, UK_DEINVAL);
                ts[1].tv_sec = (time_t)sec;
                ts[1].tv_nsec = (long)nsec;
                have_ts = 1;
                cur += 16;
            }
            if (al.common & UK_D_ATTR_CMN_ACCTIME) {
                int64_t sec, nsec;
                UK_D_ANEED(16);
                memcpy(&sec, in + cur, 8);
                memcpy(&nsec, in + cur + 8, 8);
                if (nsec < 0 || nsec >= 1000000000)
                    return uk_darwin_fail(c, UK_DEINVAL);
                ts[0].tv_sec = (time_t)sec;
                ts[0].tv_nsec = (long)nsec;
                have_ts = 1;
                cur += 16;
            }
            if (al.common & UK_D_ATTR_CMN_BKUPTIME) {
                UK_D_ANEED(16);
                e = uk_darwin_attr_store_set(host, nofollow,
                                             "bkuptime", in + cur, 16);
                if (e) return uk_darwin_fail(c, e);
                cur += 16;
            }
            if (al.common & UK_D_ATTR_CMN_FNDRINFO) {
                UK_D_ANEED(32);
                e = uk_darwin_attr_store_set(host, nofollow,
                                             "fndrinfo", in + cur, 32);
                if (e) return uk_darwin_fail(c, e);
                cur += 32;
            }
            if (al.common & UK_D_ATTR_CMN_OWNERID) {
                uint32_t v;
                UK_D_ANEED(4);
                memcpy(&v, in + cur, 4); cur += 4;
                if (v != p->uid && v != 0xffffffffu)
                    p->findings++; /* guest 身份面同 chown */
            }
            if (al.common & UK_D_ATTR_CMN_GRPID) {
                uint32_t v;
                UK_D_ANEED(4);
                memcpy(&v, in + cur, 4); cur += 4;
                if (v != p->gid && v != 0xffffffffu)
                    p->findings++;
            }
            if (al.common & UK_D_ATTR_CMN_ACCESSMASK) {
                uint32_t v;
                UK_D_ANEED(4);
                memcpy(&v, in + cur, 4); cur += 4;
                if ((is_fd ? fchmod(p->fds[a[0]].host_fd,
                                    (mode_t)(v & 07777))
                           : chmod(host, (mode_t)(v & 07777))) < 0)
                    return uk_darwin_fail(
                        c, uk_darwin_errno_from_host(errno));
            }
            if (al.common & UK_D_ATTR_CMN_FLAGS) {
                UK_D_ANEED(4);
                e = uk_darwin_attr_store_set(host, nofollow,
                                             "flags", in + cur, 4);
                if (e) return uk_darwin_fail(c, e);
                cur += 4;
            }
            if (al.common & UK_D_ATTR_CMN_ADDEDTIME) {
                UK_D_ANEED(16);
                e = uk_darwin_attr_store_set(host, nofollow,
                                             "addedtime", in + cur, 16);
                if (e) return uk_darwin_fail(c, e);
                cur += 16;
            }
#undef UK_D_ANEED
            if (have_ts &&
                (is_fd ? futimens(p->fds[a[0]].host_fd, ts)
                       : utimensat(AT_FDCWD, host, ts,
                                   nofollow
                                       ? AT_SYMLINK_NOFOLLOW : 0)) < 0)
                return uk_darwin_fail(
                    c, uk_darwin_errno_from_host(errno));
            p->n_time++;
            return uk_darwin_ok(c, 0);
        }
    }
    case 244: case 442: {
        /* phase6 posix_spawn/posix_spawnp(pid, path, actions,
         * attrp, argv, envp) 校验面: 加载未接响亮 ENOEXEC,
         * 不写 pid 不假 spawn (同 execve59 口径)。 */
        struct stat st;
        int ai;
        p->n_spawn_denied++;
        if (a[0] && !uk_darwin_mem_ok(p, a[0], 4, 1))
            return uk_darwin_fail(c, UK_DEFAULT);
        if (a[2] && !uk_darwin_mem_ok(p, a[2], 8, 0))
            return uk_darwin_fail(c, UK_DEFAULT);
        if (a[3] && !uk_darwin_mem_ok(p, a[3], 8, 0))
            return uk_darwin_fail(c, UK_DEFAULT);
        e = uk_darwin_copyinstr(p, a[1], path, sizeof(path));
        if (e) return uk_darwin_fail(c, e);
        for (ai = 4; ai <= 5; ai++) {
            uint64_t va = a[ai];
            int nptr = 0;
            if (!va) continue;
            for (;;) {
                uint64_t ptr = 0;
                if (nptr++ > 1024)
                    return uk_darwin_fail(c, UK_DE2BIG);
                e = uk_darwin_copyin(
                    p, va + (uint64_t)(nptr - 1) * 8, &ptr, 8);
                if (e) return uk_darwin_fail(c, e);
                if (!ptr) break;
                e = uk_darwin_copyinstr(p, ptr, guest,
                                        sizeof(guest));
                if (e) return uk_darwin_fail(c, e);
            }
        }
        e = uk_darwin_resolve(p, path, 1, host, sizeof(host),
                              NULL, 0);
        if (e) return uk_darwin_fail(c, e);
        if (stat(host, &st) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        if (S_ISDIR(st.st_mode))
            return uk_darwin_fail(c, UK_DEISDIR);
        if (!(st.st_mode & 0111))
            return uk_darwin_fail(c, UK_DEACCES);
        return uk_darwin_fail(c, UK_DENOEXEC);
    }
    case 234: case 235: case 236: case 237:
    case 238: case 239: case 240: case 241: {
        /* phase4 xattr 族: get/fget/set/fset/remove/fremove/
         * list/flist。Darwin options XATTR_NOFOLLOW=1
         * CREATE=2 REPLACE=4; position 面仅资源叉登记未用
         * (非零响亮 EINVAL 不假装)。名映射 user.* 前缀。 */
#if defined(__linux__)
        char name[256], hname[288];
        int is_fd = (nr == 235 || nr == 237 || nr == 239 ||
                     nr == 241);
        int is_list = (nr == 240 || nr == 241);
        uint32_t opts;
        p->n_xattr++;
        if (is_list) opts = (uint32_t)a[3];
        else if (nr == 238 || nr == 239) opts = (uint32_t)a[2];
        else opts = (uint32_t)a[5];
        if (opts & ~7u) return uk_darwin_fail(c, UK_DEINVAL);
        if (!is_list && nr != 238 && nr != 239 && a[4] != 0)
            return uk_darwin_fail(c, UK_DEINVAL);
        if (is_fd) {
            if (a[0] >= UK_DARWIN_NFD || !p->fds[a[0]].used ||
                p->fds[a[0]].kind != 0)
                return uk_darwin_fail(c, UK_DEBADF);
            hfd = p->fds[a[0]].host_fd;
        } else {
            e = uk_darwin_copyinstr(p, a[0], path, sizeof(path));
            if (e) return uk_darwin_fail(c, e);
            e = uk_darwin_resolve(p, path, !(opts & 1u), host,
                                  sizeof(host), NULL, 0);
            if (e) return uk_darwin_fail(c, e);
        }
        if (is_list) {
            char lbuf[4096];
            ssize_t ln;
            uint64_t cap = is_fd ? a[2] : a[2];
            uint64_t bufva = a[1];
            size_t out_len = 0, off2;
            if (is_fd)
                ln = flistxattr(hfd, lbuf, sizeof(lbuf));
            else if (opts & 1u)
                ln = llistxattr(host, lbuf, sizeof(lbuf));
            else
                ln = listxattr(host, lbuf, sizeof(lbuf));
            if (ln < 0)
                return uk_darwin_fail(
                    c, uk_darwin_errno_from_host(errno));
            /* 回剥 user. 前缀, 其余原样 */
            for (off2 = 0; off2 < (size_t)ln;) {
                const char *nm = lbuf + off2;
                size_t nl = strlen(nm) + 1;
                const char *show = nm;
                size_t sl;
                if (!strncmp(nm, "user.", 5)) show = nm + 5;
                if (!strncmp(nm, "user.uk_darwin_", 15)) {
                    off2 += nl; /* phase6 内部属性名不外泄 */
                    continue;
                }
                sl = strlen(show) + 1;
                if (cap && out_len + sl <= cap) {
                    e = uk_darwin_copyout(p, bufva + out_len,
                                          show, sl);
                    if (e) return uk_darwin_fail(c, e);
                }
                out_len += sl;
                off2 += nl;
            }
            if (cap && out_len > cap)
                return uk_darwin_fail(c, UK_DERANGE);
            return uk_darwin_ok(c, out_len);
        }
        e = uk_darwin_copyinstr(p, a[1], name, sizeof(name));
        if (e) return uk_darwin_fail(c, e);
        e = uk_darwin_xattr_name(name, hname, sizeof(hname));
        if (e) return uk_darwin_fail(c, e);
        if (nr == 234 || nr == 235) { /* get */
            char vbuf[65536];
            ssize_t vn;
            if (a[3] > sizeof(vbuf))
                return uk_darwin_fail(c, UK_DEINVAL);
            if (is_fd) vn = fgetxattr(hfd, hname, vbuf,
                                      sizeof(vbuf));
            else if (opts & 1u)
                vn = lgetxattr(host, hname, vbuf, sizeof(vbuf));
            else
                vn = getxattr(host, hname, vbuf, sizeof(vbuf));
            if (vn < 0) {
                if (errno == ENODATA)
                    return uk_darwin_fail(c, UK_DENOATTR);
                return uk_darwin_fail(
                    c, uk_darwin_errno_from_host(errno));
            }
            if (a[3] == 0) return uk_darwin_ok(c, (uint64_t)vn);
            if ((uint64_t)vn > a[3])
                return uk_darwin_fail(c, UK_DERANGE);
            e = uk_darwin_copyout(p, a[2], vbuf, (size_t)vn);
            if (e) return uk_darwin_fail(c, e);
            return uk_darwin_ok(c, (uint64_t)vn);
        }
        if (nr == 236 || nr == 237) { /* set */
            char vbuf[65536];
            int flags = 0, rc;
            if (a[3] > sizeof(vbuf))
                return uk_darwin_fail(c, UK_DEINVAL);
            e = uk_darwin_copyin(p, a[2], vbuf, (size_t)a[3]);
            if (e) return uk_darwin_fail(c, e);
            if (opts & 2u) flags |= XATTR_CREATE;
            if (opts & 4u) flags |= XATTR_REPLACE;
            if (is_fd)
                rc = fsetxattr(hfd, hname, vbuf, (size_t)a[3],
                               flags);
            else if (opts & 1u)
                rc = lsetxattr(host, hname, vbuf, (size_t)a[3],
                               flags);
            else
                rc = setxattr(host, hname, vbuf, (size_t)a[3],
                              flags);
            if (rc < 0)
                return uk_darwin_fail(
                    c, uk_darwin_errno_from_host(errno));
            return uk_darwin_ok(c, 0);
        }
        /* remove */
        {
            int rc;
            if (is_fd) rc = fremovexattr(hfd, hname);
            else if (opts & 1u) rc = lremovexattr(host, hname);
            else rc = removexattr(host, hname);
            if (rc < 0) {
                if (errno == ENODATA)
                    return uk_darwin_fail(c, UK_DENOATTR);
                return uk_darwin_fail(
                    c, uk_darwin_errno_from_host(errno));
            }
            return uk_darwin_ok(c, 0);
        }
#else
        return uk_darwin_fail(c, UK_DEOPNOTSUPP);
#endif
    }
    case 362: { /* kqueue(): phase3 占位 pipe + 注册账本 */
        int pf[2], gfd;
        if (pipe(pf) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        gfd = uk_darwin_fd_alloc(p, pf[0], 0);
        if (gfd < 0) {
            close(pf[0]); close(pf[1]);
            return uk_darwin_fail(c, UK_DEMFILE);
        }
        p->fds[gfd].kind = 1;
        p->fds[gfd].host_fd2 = pf[1];
        p->n_kqueue++;
        return uk_darwin_ok(c, (uint64_t)gfd);
    }
    case 363: case 369: case 374: {
        /* kevent/kevent64/kevent_qos: READ/WRITE 经 poll, TIMER
         * 单调, USER NOTE_TRIGGER, SIGNAL 待决; 其余 filter
         * 响亮。phase13: 374 为 72B kevent_qos_s 八参形
         * (data_out=a[5]/data_available=a[6]/flags=a[7]),
         * 与 363/369 共用注册账本跨形投递。 */
        int is64 = (nr == 369), is_qos = (nr == 374);
        uint64_t stride = is_qos ? 72 : (is64 ? 48 : 32);
        uint64_t timeout_va = is64 ? a[6] : a[5];
        uint32_t kflags = is64 ? (uint32_t)a[5]
                               : (is_qos ? (uint32_t)a[7] : 0);
        uint64_t data_avail = 0;
        int64_t nchanges = (int64_t)a[2], nevents = (int64_t)a[4];
        int64_t ci;
        uint64_t wait_deadline = 0;
        int have_deadline = 0, delivered = 0;
        p->n_kevent++;
        if (is_qos) p->n_kevent_qos++;
        if (a[0] >= UK_DARWIN_NFD || !p->fds[a[0]].used ||
            p->fds[a[0]].kind != 1)
            return uk_darwin_fail(c, UK_DEBADF);
        if (nchanges < 0 || nchanges > 256 || nevents < 0 ||
            nevents > 256)
            return uk_darwin_fail(c, UK_DEINVAL);
        /* phase13/14 flags 面: IMMEDIATE/ERROR_EVENTS 两形
         * 同认, STACK_DATA 仅 qos 数据池面; 未知位响亮 */
        if (is64 && (kflags & ~(UK_D_KEVENT_FLAG_IMMEDIATE |
                                UK_D_KEVENT_FLAG_ERROR_EVENTS)))
            return uk_darwin_fail(c, UK_DEINVAL);
        if (is_qos && (kflags & ~(UK_D_KEVENT_FLAG_IMMEDIATE |
                                  UK_D_KEVENT_FLAG_ERROR_EVENTS |
                                  UK_D_KEVENT_FLAG_STACK_DATA)))
            return uk_darwin_fail(c, UK_DEINVAL);
        if (is_qos) {
            /* 数据池校验: 本面 filter 不产额外数据, avail
             * 原样回; 坏指针 EFAULT, avail>0 无池响亮登记 */
            if (a[6]) {
                e = uk_darwin_copyin(p, a[6], &data_avail, 8);
                if (e) return uk_darwin_fail(c, e);
                if (data_avail && !a[5])
                    return uk_darwin_fail(c, UK_DEINVAL);
                if (data_avail &&
                    !uk_darwin_mem_ok(p, a[5], data_avail, 1))
                    return uk_darwin_fail(c, UK_DEFAULT);
            } else if (a[5]) {
                return uk_darwin_fail(c, UK_DEINVAL);
            }
        }
        for (ci = 0; ci < nchanges; ci++) {
            uint8_t kev[72];
            uint64_t ident, udata, ext[4] = {0, 0, 0, 0};
            int16_t filter;
            uint16_t flags;
            uint32_t fflags, qos = 0, xflags = 0;
            int64_t data;
            uk_darwin_kev_reg *reg = NULL;
            int i, change_err = 0; /* phase14 */
            e = uk_darwin_copyin(p, a[1] + (uint64_t)ci * stride,
                                 kev, stride);
            if (e) return uk_darwin_fail(c, e);
            memcpy(&ident, kev, 8);
            memcpy(&filter, kev + 8, 2);
            memcpy(&flags, kev + 10, 2);
            if (is_qos) {
                /* kevent_qos_s: qos@12 udata@16 fflags@24
                 * xflags@28 data@32 ext[4]@40 */
                memcpy(&qos, kev + 12, 4);
                memcpy(&udata, kev + 16, 8);
                memcpy(&fflags, kev + 24, 4);
                memcpy(&xflags, kev + 28, 4);
                memcpy(&data, kev + 32, 8);
                memcpy(ext, kev + 40, 32);
            } else {
                memcpy(&fflags, kev + 12, 4);
                memcpy(&data, kev + 16, 8);
                memcpy(&udata, kev + 24, 8);
                if (is64) memcpy(ext, kev + 32, 16);
            }
            if (filter != -1 && filter != -2 && filter != -4 &&
                filter != -5 && filter != -6 &&
                filter != -7 && filter != -10) {
                change_err = UK_DEINVAL;
                goto change_done14;
            }
            /* phase15: 元组匹配。specific 变更只匹配带
             * EV_UDATA_SPECIFIC 且 udata 相同的注册; 非
             * specific 变更只匹配非 specific 注册 (自身
             * 元组), 两面共存互不串扰。 */
            for (i = 0; i < UK_DARWIN_NKEV; i++)
                if (p->kev_regs[i].used &&
                    p->kev_regs[i].kq_gfd == (int)a[0] &&
                    p->kev_regs[i].ident == ident &&
                    p->kev_regs[i].filter == filter &&
                    ((p->kev_regs[i].flags &
                      UK_D_EV_UDATA_SPECIFIC) != 0) ==
                        ((flags & UK_D_EV_UDATA_SPECIFIC) != 0) &&
                    (!(flags & UK_D_EV_UDATA_SPECIFIC) ||
                     p->kev_regs[i].udata == udata)) {
                    reg = &p->kev_regs[i];
                    break;
                }
            if (flags & 0x0002) { /* EV_DELETE */
                if (!reg) {
                    change_err = UK_DENOENT;
                    goto change_done14;
                }
                uk_darwin_kev_reg_clear(reg);
                goto change_done14;
            }
            if ((filter == -1 || filter == -2 || filter == -4) &&
                (ident >= UK_DARWIN_NFD || !p->fds[ident].used ||
                 p->fds[ident].kind != 0)) {
                change_err = UK_DEBADF;
                goto change_done14;
            }
            if (filter == -5) { /* EVFILT_PROC: ident=guest pid */
                int ci2, found = 0;
                /* phase5: EXIT/FORK/SIGNAL 真投递; EXEC/REAP
                 * 因 execve 未接响亮 EINVAL 不假投递 */
                if ((flags & 0x0001) &&
                    (!(fflags & (UK_D_NOTE_EXIT | UK_D_NOTE_FORK |
                                 UK_D_NOTE_SIGNAL)) ||
                     (fflags & (UK_D_NOTE_EXEC | UK_D_NOTE_REAP)) ||
                     (fflags & 0x07ffffffu))) {
                    change_err = UK_DEINVAL;
                    goto change_done14;
                }
                if (ident == p->pid) found = 1; /* phase5 自身 */
                for (ci2 = 0; ci2 < 64; ci2++)
                    if (p->children[ci2].guest_pid == ident &&
                        p->children[ci2].host_pid > 0)
                        found = 1;
                if ((flags & 0x0001) && !found) {
                    change_err = UK_DESRCH;
                    goto change_done14;
                }
            }
            if (filter == -6 && (ident < 1 || ident > 31)) {
                change_err = UK_DEINVAL;
                goto change_done14;
            }
            if (filter == -7 && data < 0) {
                change_err = UK_DEINVAL;
                goto change_done14;
            }
            if (!reg) {
                if (!(flags & 0x0001) &&
                    !(filter == -10 &&
                      (fflags & 0x01000000u))) {
                    change_err = UK_DENOENT;
                    goto change_done14;
                }
                for (i = 0; i < UK_DARWIN_NKEV; i++)
                    if (!p->kev_regs[i].used) {
                        reg = &p->kev_regs[i];
                        break;
                    }
                if (!reg) {
                    change_err = UK_DENOMEM;
                    goto change_done14;
                }
                memset(reg, 0, sizeof(*reg));
                reg->used = 1;
                reg->kq_gfd = (int)a[0];
                reg->ident = ident;
                reg->filter = filter;
                reg->enabled = 1;
                reg->ino_fd = -1; /* phase4 */
                reg->ino_wd = -1;
                if (flags & UK_D_EV_UDATA_SPECIFIC) {
                    /* phase15: 隐式触发创建亦保留元组面 */
                    reg->flags = UK_D_EV_UDATA_SPECIFIC;
                    reg->udata = udata;
                }
            }
            if (flags & 0x0001) { /* EV_ADD 更新注册面 */
                reg->flags = flags &
                    ~(UK_D_EV_RECEIPT | UK_D_EV_ERROR); /* phase14 */
                reg->fflags = fflags;
                reg->data = data;
                reg->udata = udata;
                memcpy(reg->ext, ext, sizeof(reg->ext));
                reg->qos = qos;       /* phase13 */
                reg->xflags = xflags; /* phase13 */
                reg->enabled = !(flags & 0x0008);
                reg->reported = 0;
                if (filter == -7) {
                    uint64_t period_ms;
                    if (fflags & 0x00000001u) /* NOTE_SECONDS */
                        period_ms = (uint64_t)data * 1000ull;
                    else if (fflags & 0x00000002u) /* NOTE_USECONDS */
                        period_ms = (uint64_t)data / 1000ull;
                    else if (fflags & 0x00000004u) /* NOTE_NSECONDS */
                        period_ms = (uint64_t)data / 1000000ull;
                    else
                        period_ms = (uint64_t)data;
                    reg->data = (int64_t)period_ms;
                    reg->deadline_ms = uk_darwin_now_ms() + period_ms;
                }
            }
            if (filter == -4 && (flags & 0x0001)) {
                /* phase4 VNODE: 建 inotify watch, 失败响亮 */
                e = uk_darwin_vnode_watch(p, reg);
                if (e) {
                    uk_darwin_kev_reg_clear(reg);
                    change_err = e;
                    goto change_done14;
                }
            }
            if (flags & 0x0004) reg->enabled = 1;  /* EV_ENABLE */
            if (flags & 0x0008) reg->enabled = 0;  /* EV_DISABLE */
            if (filter == -10 && (fflags & 0x01000000u))
                reg->triggered = 1; /* NOTE_TRIGGER */
        change_done14:
            if (!change_err && (flags & UK_D_EV_UDATA_SPECIFIC))
                p->n_kevent_udata_specific++; /* phase15 */
            /* phase14: EV_RECEIPT 强制回执 (成功 data=0);
             * ERROR_EVENTS/EV_RECEIPT 失败条目入 eventlist
             * (flags 保留动作位 OR EV_ERROR, data=errno) 且
             * 后续条目继续; 无余量回失败 errno 并停; 普通
             * 错误维持失败即停。回执成功无余量不投递登记。 */
            if (change_err &&
                !(flags & UK_D_EV_RECEIPT) &&
                !(kflags & UK_D_KEVENT_FLAG_ERROR_EVENTS))
                return uk_darwin_fail(c, change_err);
            if (change_err || (flags & UK_D_EV_RECEIPT)) {
                if (delivered < nevents) {
                    uint8_t kev[72];
                    int64_t out_data = change_err;
                    uint16_t out_flags =
                        (uint16_t)(flags | UK_D_EV_ERROR);
                    memset(kev, 0, sizeof(kev));
                    memcpy(kev, &ident, 8);
                    memcpy(kev + 8, &filter, 2);
                    memcpy(kev + 10, &out_flags, 2);
                    if (is_qos) {
                        memcpy(kev + 12, &qos, 4);
                        memcpy(kev + 16, &udata, 8);
                        memcpy(kev + 24, &fflags, 4);
                        memcpy(kev + 28, &xflags, 4);
                        memcpy(kev + 32, &out_data, 8);
                        memcpy(kev + 40, ext, 32);
                    } else {
                        memcpy(kev + 12, &fflags, 4);
                        memcpy(kev + 16, &out_data, 8);
                        memcpy(kev + 24, &udata, 8);
                        if (is64) memcpy(kev + 32, ext, 16);
                    }
                    e = uk_darwin_copyout(
                        p, a[3] + (uint64_t)delivered * stride,
                        kev, stride);
                    if (e) return uk_darwin_fail(c, e);
                    delivered++;
                    if (flags & UK_D_EV_RECEIPT)
                        p->n_kevent_receipt++;
                    if (change_err &&
                        (kflags & UK_D_KEVENT_FLAG_ERROR_EVENTS))
                        p->n_kevent_error_events++;
                } else if (change_err) {
                    return uk_darwin_fail(c, change_err);
                }
            }
        }
        if (!is_qos && timeout_va) {
            uint64_t ts[2];
            e = uk_darwin_copyin(p, timeout_va, ts, 16);
            if (e) return uk_darwin_fail(c, e);
            wait_deadline = uk_darwin_now_ms() + ts[0] * 1000ull +
                            ts[1] / 1000000ull;
            have_deadline = 1;
        }
        if (delivered > 0) {
            /* phase14: 已有回执/错误条目, 只做非阻塞就绪
             * 扫描填充余量, 不无限等 */
            wait_deadline = uk_darwin_now_ms();
            have_deadline = 1;
        }
        if (kflags & UK_D_KEVENT_FLAG_IMMEDIATE) {
            /* phase13 轮询: 立即截止, 不无限等 (qos 无
             * timeout 参, 非 IMMEDIATE 维持无限等口径) */
            wait_deadline = uk_darwin_now_ms();
            have_deadline = 1;
        }
        while (nevents > 0) {
            int i, ready = 0;
            uint64_t now = uk_darwin_now_ms();
            for (i = 0; i < UK_DARWIN_NKEV && delivered < nevents;
                 i++) {
                uk_darwin_kev_reg *reg = &p->kev_regs[i];
                int is_ready = 0;
                int64_t out_data = 0;
                uint16_t out_flags;
                uint32_t out_fflags;
                uint8_t kev[72];
                if (!reg->used || reg->kq_gfd != (int)a[0] ||
                    !reg->enabled)
                    continue;
                out_flags = reg->flags &
                    ~(0x0001u | UK_D_EV_RECEIPT | UK_D_EV_ERROR);
                out_fflags = reg->fflags;
                if (reg->filter == -1 || reg->filter == -2) {
                    struct pollfd pfd;
                    int hf = p->fds[reg->ident].host_fd;
                    pfd.fd = hf;
                    pfd.events = reg->filter == -1 ? POLLIN
                                                   : POLLOUT;
                    pfd.revents = 0;
                    if (poll(&pfd, 1, 0) > 0 && pfd.revents) {
                        is_ready = 1;
                        if (pfd.revents & (POLLHUP | POLLERR))
                            out_flags |= 0x8000; /* EV_EOF */
                        if (reg->filter == -1) {
                            int avail = 0;
                            struct stat st;
                            if (ioctl(hf, FIONREAD, &avail) == 0 &&
                                avail > 0)
                                out_data = avail;
                            else if (fstat(hf, &st) == 0 &&
                                     S_ISREG(st.st_mode)) {
                                off_t cur = lseek(hf, 0, SEEK_CUR);
                                out_data = cur >= 0 &&
                                                   st.st_size > cur
                                               ? st.st_size - cur
                                               : 1;
                            } else
                                out_data = 1;
                        } else {
                            out_data = 8192;
                        }
                    }
                } else if (reg->filter == -4) { /* phase4 VNODE */
                    uk_darwin_vnode_drain(reg);
                    if (reg->pending_fflags & reg->fflags) {
                        is_ready = 1;
                        out_data = 0;
                        out_fflags = reg->pending_fflags &
                                     reg->fflags;
                    }
                } else if (reg->filter == -5) { /* phase4/5 PROC */
                    int ci2;
                    if (reg->pending_fflags & reg->fflags) {
                        is_ready = 1;
                        out_data = reg->pending_data;
                        out_fflags = reg->pending_fflags &
                                     reg->fflags;
                    } else if (reg->fflags & UK_D_NOTE_EXIT) {
                    for (ci2 = 0; ci2 < 64; ci2++) {
                        siginfo_t si;
                        if (p->children[ci2].guest_pid !=
                                reg->ident ||
                            p->children[ci2].host_pid <= 0)
                            continue;
                        memset(&si, 0, sizeof(si));
                        if (waitid(P_PID,
                                   (id_t)p->children[ci2].host_pid,
                                   &si, WEXITED | WNOHANG |
                                   WNOWAIT) == 0 &&
                            si.si_pid ==
                                p->children[ci2].host_pid) {
                            is_ready = 1;
                            out_data = si.si_status;
                            out_fflags = UK_D_NOTE_EXIT;
                        }
                        break;
                    }
                    }
                } else if (reg->filter == -7) {
                    if (now >= reg->deadline_ms) {
                        is_ready = 1;
                        out_data = 1;
                        if (reg->data > 0 &&
                            !(reg->flags & 0x0010))
                            out_data += (int64_t)((now -
                                reg->deadline_ms) /
                                (uint64_t)reg->data);
                    }
                } else if (reg->filter == -10) {
                    if (reg->triggered) {
                        is_ready = 1;
                        out_data = 1;
                        out_fflags |= 0x01000000u;
                    }
                } else if (reg->filter == -6) {
                    if (p->sig_pending &
                        (1u << (reg->ident - 1))) {
                        is_ready = 1;
                        out_data = 1;
                    }
                }
                if (!is_ready) continue;
                if ((reg->flags & 0x0020) && reg->reported &&
                    out_data == reg->last_data &&
                    reg->filter != -4 && reg->filter != -5 &&
                    reg->filter != -7 && reg->filter != -10)
                    continue; /* EV_CLEAR 边沿未变 */
                memset(kev, 0, sizeof(kev));
                memcpy(kev, &reg->ident, 8);
                memcpy(kev + 8, &reg->filter, 2);
                memcpy(kev + 10, &out_flags, 2);
                if (is_qos) {
                    memcpy(kev + 12, &reg->qos, 4);
                    memcpy(kev + 16, &reg->udata, 8);
                    memcpy(kev + 24, &out_fflags, 4);
                    memcpy(kev + 28, &reg->xflags, 4);
                    memcpy(kev + 32, &out_data, 8);
                    memcpy(kev + 40, reg->ext, 32);
                } else {
                    memcpy(kev + 12, &out_fflags, 4);
                    memcpy(kev + 16, &out_data, 8);
                    memcpy(kev + 24, &reg->udata, 8);
                    if (is64) memcpy(kev + 32, reg->ext, 16);
                }
                e = uk_darwin_copyout(
                    p, a[3] + (uint64_t)delivered * stride, kev,
                    stride);
                if (e) return uk_darwin_fail(c, e);
                delivered++;
                ready = 1;
                reg->reported = 1;
                reg->last_data = out_data;
                if (reg->filter == -4)
                    reg->pending_fflags &= ~out_fflags;
                if (reg->filter == -5)
                    reg->pending_fflags &= ~out_fflags; /* phase5 */
                if (reg->filter == -10) reg->triggered = 0;
                if (reg->filter == -6)
                    p->sig_pending &= ~(1u << (reg->ident - 1));
                if (reg->filter == -7 &&
                    !(reg->flags & 0x0010)) {
                    if (reg->data > 0)
                        reg->deadline_ms +=
                            (uint64_t)out_data *
                            (uint64_t)reg->data;
                    else
                        reg->deadline_ms = now;
                }
                if (reg->flags & 0x0010)
                    uk_darwin_kev_reg_clear(reg);
            }
            if (ready) break;
            now = uk_darwin_now_ms();
            if (have_deadline && now >= wait_deadline) break;
            {
                /* 睡一小片: fd 面 poll 提前醒, 其余 nanosleep */
                struct pollfd pfds[UK_DARWIN_NKEV];
                int np = 0, i2, slice = 10;
                if (have_deadline &&
                    wait_deadline - now < (uint64_t)slice)
                    slice = (int)(wait_deadline - now);
                if (slice < 1) slice = 1;
                for (i2 = 0; i2 < UK_DARWIN_NKEV; i2++) {
                    uk_darwin_kev_reg *reg = &p->kev_regs[i2];
                    if (!reg->used || reg->kq_gfd != (int)a[0] ||
                        !reg->enabled)
                        continue;
                    if (reg->filter == -1 || reg->filter == -2) {
                        pfds[np].fd =
                            p->fds[reg->ident].host_fd;
                        pfds[np].events =
                            reg->filter == -1 ? POLLIN : POLLOUT;
                        pfds[np].revents = 0;
                        np++;
                    } else if (reg->filter == -4 &&
                               reg->ino_fd >= 3) {
                        pfds[np].fd = reg->ino_fd; /* phase4 */
                        pfds[np].events = POLLIN;
                        pfds[np].revents = 0;
                        np++;
                    }
                }
                if (np > 0)
                    poll(pfds, (nfds_t)np, slice);
                else {
                    struct timespec ts;
                    ts.tv_sec = 0;
                    ts.tv_nsec = (long)slice * 1000000L;
                    nanosleep(&ts, NULL);
                }
            }
        }
        if (is_qos && a[6]) {
            /* 无额外数据产出: data_available 原样回 */
            e = uk_darwin_copyout(p, a[6], &data_avail, 8);
            if (e) return uk_darwin_fail(c, e);
        }
        return uk_darwin_ok(c, (uint64_t)delivered);
    }
    case 463: case 464: { /* openat/openat_nocancel phase3 */
        int dflags = (int)a[2], hf, follow, gfd;
        p->n_openat++;
        e = uk_darwin_copyinstr(p, a[1], path, sizeof(path));
        if (e) return uk_darwin_fail(c, e);
        follow = !(dflags & (UK_D_O_NOFOLLOW | UK_D_O_SYMLINK));
        e = uk_darwin_resolve_at(p, (int64_t)(int32_t)a[0], path,
                                 follow, host, sizeof(host),
                                 guest, sizeof(guest));
        if (e) return uk_darwin_fail(c, e);
        uk_darwin_open_flags(dflags, &hf);
        if (!follow) hf |= O_NOFOLLOW;
        hfd = open(host, hf,
                   (mode_t)(a[3] & 07777) & ~(mode_t)p->umask_v);
        if (hfd < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        if (dflags & UK_D_O_SHLOCK) flock(hfd, LOCK_SH);
        if (dflags & UK_D_O_EXLOCK) flock(hfd, LOCK_EX);
        gfd = uk_darwin_fd_alloc(p, hfd, !!(dflags & UK_D_O_CLOEXEC));
        if (gfd < 0) {
            close(hfd);
            return uk_darwin_fail(c, UK_DEMFILE);
        }
        snprintf(p->fds[gfd].guest_path,
                 sizeof(p->fds[gfd].guest_path), "%s", guest);
        return uk_darwin_ok(c, (uint64_t)gfd);
    }
    case 465: case 471: { /* renameat/linkat phase3 */
        char path2[UK_DARWIN_PATH_CAP], host2[UK_DARWIN_PATH_CAP];
        p->n_openat++;
        e = uk_darwin_copyinstr(p, a[1], path, sizeof(path));
        if (e) return uk_darwin_fail(c, e);
        e = uk_darwin_copyinstr(p, a[3], path2, sizeof(path2));
        if (e) return uk_darwin_fail(c, e);
        e = uk_darwin_resolve_at(
            p, (int64_t)(int32_t)a[0], path,
            nr == 471 && (a[4] & UK_D_AT_SYMLINK_FOLLOW),
            host, sizeof(host), NULL, 0);
        if (e) return uk_darwin_fail(c, e);
        e = uk_darwin_resolve_at(p, (int64_t)(int32_t)a[2], path2,
                                 0, host2, sizeof(host2), NULL, 0);
        if (e) return uk_darwin_fail(c, e);
        if ((nr == 465 ? rename(host, host2) : link(host, host2)) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        return uk_darwin_ok(c, 0);
    }
    case 466: { /* faccessat phase3 */
        int mode = 0;
        p->n_openat++;
        e = uk_darwin_copyinstr(p, a[1], path, sizeof(path));
        if (e) return uk_darwin_fail(c, e);
        e = uk_darwin_resolve_at(
            p, (int64_t)(int32_t)a[0], path,
            !(a[3] & UK_D_AT_SYMLINK_NOFOLLOW), host,
            sizeof(host), NULL, 0);
        if (e) return uk_darwin_fail(c, e);
        if (a[2] & 4) mode |= R_OK;
        if (a[2] & 2) mode |= W_OK;
        if (a[2] & 1) mode |= X_OK;
        if (!a[2]) mode = F_OK;
        if (access(host, mode) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        return uk_darwin_ok(c, 0);
    }
    case 467: { /* fchmodat phase3 */
        struct stat st;
        p->n_openat++;
        e = uk_darwin_copyinstr(p, a[1], path, sizeof(path));
        if (e) return uk_darwin_fail(c, e);
        e = uk_darwin_resolve_at(
            p, (int64_t)(int32_t)a[0], path,
            !(a[3] & UK_D_AT_SYMLINK_NOFOLLOW), host,
            sizeof(host), NULL, 0);
        if (e) return uk_darwin_fail(c, e);
        if ((a[3] & UK_D_AT_SYMLINK_NOFOLLOW) &&
            lstat(host, &st) == 0 && S_ISLNK(st.st_mode))
            return uk_darwin_fail(c, UK_DEOPNOTSUPP);
        if (chmod(host, (mode_t)(a[2] & 07777)) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        return uk_darwin_ok(c, 0);
    }
    case 468: { /* fchownat: guest 身份面同 chown 口径 */
        p->n_openat++;
        e = uk_darwin_copyinstr(p, a[1], path, sizeof(path));
        if (e) return uk_darwin_fail(c, e);
        e = uk_darwin_resolve_at(
            p, (int64_t)(int32_t)a[0], path,
            !(a[4] & UK_D_AT_SYMLINK_NOFOLLOW), host,
            sizeof(host), NULL, 0);
        if (e) return uk_darwin_fail(c, e);
        if (access(host, F_OK) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        if ((uint32_t)a[2] != p->uid && (int32_t)a[2] != -1)
            p->findings++;
        return uk_darwin_ok(c, 0);
    }
    case 469: case 470: { /* fstatat/fstatat64 phase3 */
        struct stat st;
        uint8_t buf[UK_DARWIN_STAT_SIZE];
        int nofollow = !!(a[3] & UK_D_AT_SYMLINK_NOFOLLOW);
        p->n_openat++;
        e = uk_darwin_copyinstr(p, a[1], path, sizeof(path));
        if (e) return uk_darwin_fail(c, e);
        e = uk_darwin_resolve_at(p, (int64_t)(int32_t)a[0], path,
                                 !nofollow, host, sizeof(host),
                                 NULL, 0);
        if (e) return uk_darwin_fail(c, e);
        if ((nofollow ? lstat(host, &st) : stat(host, &st)) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        uk_darwin_fill_stat(p, &st, buf);
        e = uk_darwin_copyout(p, a[2], buf, UK_DARWIN_STAT_SIZE);
        if (e) return uk_darwin_fail(c, e);
        return uk_darwin_ok(c, 0);
    }
    case 472: { /* unlinkat phase3 (AT_REMOVEDIR 删目录) */
        p->n_openat++;
        e = uk_darwin_copyinstr(p, a[1], path, sizeof(path));
        if (e) return uk_darwin_fail(c, e);
        e = uk_darwin_resolve_at(p, (int64_t)(int32_t)a[0], path,
                                 0, host, sizeof(host), NULL, 0);
        if (e) return uk_darwin_fail(c, e);
        if (((a[2] & UK_D_AT_REMOVEDIR) ? rmdir(host)
                                        : unlink(host)) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        return uk_darwin_ok(c, 0);
    }
    case 473: { /* readlinkat phase3 */
        char target[UK_DARWIN_PATH_CAP];
        ssize_t tl;
        uint64_t n;
        p->n_openat++;
        e = uk_darwin_copyinstr(p, a[1], path, sizeof(path));
        if (e) return uk_darwin_fail(c, e);
        e = uk_darwin_resolve_at(p, (int64_t)(int32_t)a[0], path,
                                 0, host, sizeof(host), NULL, 0);
        if (e) return uk_darwin_fail(c, e);
        tl = readlink(host, target, sizeof(target));
        if (tl < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        n = (uint64_t)tl < a[3] ? (uint64_t)tl : a[3];
        e = uk_darwin_copyout(p, a[2], target, n);
        if (e) return uk_darwin_fail(c, e);
        return uk_darwin_ok(c, n);
    }
    case 474: { /* symlinkat(target, newdirfd, newpath) */
        char path2[UK_DARWIN_PATH_CAP];
        p->n_openat++;
        e = uk_darwin_copyinstr(p, a[0], path, sizeof(path));
        if (e) return uk_darwin_fail(c, e);
        e = uk_darwin_copyinstr(p, a[2], path2, sizeof(path2));
        if (e) return uk_darwin_fail(c, e);
        e = uk_darwin_resolve_at(p, (int64_t)(int32_t)a[1], path2,
                                 0, host, sizeof(host), NULL, 0);
        if (e) return uk_darwin_fail(c, e);
        if (symlink(path, host) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        return uk_darwin_ok(c, 0);
    }
    case 475: { /* mkdirat phase3 */
        p->n_openat++;
        e = uk_darwin_copyinstr(p, a[1], path, sizeof(path));
        if (e) return uk_darwin_fail(c, e);
        e = uk_darwin_resolve_at(p, (int64_t)(int32_t)a[0], path,
                                 0, host, sizeof(host), NULL, 0);
        if (e) return uk_darwin_fail(c, e);
        if (mkdir(host,
                  (mode_t)(a[2] & 07777) & ~(mode_t)p->umask_v) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        return uk_darwin_ok(c, 0);
    }
    case 461: { /* phase7 getattrlistbulk(dirfd, alist, buf,
                 * bufSize, options) 目录批量属性真执行。
                 * 条目字典序快照, dir_cookie 为续读索引
                 * (与 getdirentries 共用目录位置账本登记,
                 * 快照间目录变更索引可漂移); 每项 u32 长
                 * + 可选 RETURNED_ATTRS 20B + common/vol/
                 * dir/file 固定面 + attrref 串尾随 4 对齐。
                 * dir/file 组与条目类型不符零填充保留面,
                 * returned_attrs 不含该组位 (phase8 PACK_
                 * INVAL 整组省略, REPORT_FULLSIZE 仍响亮,
                 * common 全集同 220)。缓冲装不下整项回已装数,
                 * 首项装不下回 0 不推进。 */
        uk_darwin_attrlist al;
        struct stat dst;
        int nofollow, pack_inval, dfd, dupfd, n_names = 0, returned = 0;
        DIR *d;
        struct dirent *de;
        char (*names)[256];
        uint8_t *out;
        size_t out_cap, used = 0;
        uint64_t start;
        p->n_attr_bulk++;
        if (a[4] & ~9ull) return uk_darwin_fail(c, UK_DEINVAL);
        nofollow = !!(a[4] & UK_D_FSOPT_NOFOLLOW);
        pack_inval = !!(a[4] & UK_D_FSOPT_PACK_INVAL);
        e = uk_darwin_attrlist_in(p, a[1], &al);
        if (e) return uk_darwin_fail(c, e);
        /* phase11: bulk 须 NAME+RETURNED_ATTRS, vol 组不可
         * 请求 (getattrlistbulk(2)) */
        if (al.fork || al.vol ||
            !(al.common & UK_D_ATTR_CMN_NAME) ||
            !(al.common & UK_D_ATTR_CMN_RETURNED_ATTRS) ||
            (al.common & ~UK_D_ATTR_CMN_BULK_OK) ||
            (al.dir & ~UK_D_ATTR_DIR_OK) ||
            (al.file & ~UK_D_ATTR_FILE_OK))
            return uk_darwin_fail(c, UK_DEINVAL);
        if (pack_inval &&
            !(al.common & UK_D_ATTR_CMN_RETURNED_ATTRS))
            return uk_darwin_fail(c, UK_DEINVAL); /* phase9 */
        if (a[0] >= UK_DARWIN_NFD || !p->fds[a[0]].used ||
            p->fds[a[0]].kind != 0 || p->fds[a[0]].host_fd < 0)
            return uk_darwin_fail(c, UK_DEBADF);
        dfd = p->fds[a[0]].host_fd;
        if (fstat(dfd, &dst) < 0)
            return uk_darwin_fail(c, uk_darwin_errno_from_host(errno));
        if (!S_ISDIR(dst.st_mode))
            return uk_darwin_fail(c, UK_DENOTDIR);
        names = (char (*)[256])malloc(512 * 256);
        out_cap = a[3] > (256u << 10) ? (256u << 10) : (size_t)a[3];
        out = (uint8_t *)malloc(out_cap ? out_cap : 1);
        if (!names || !out) {
            free(names); free(out);
            return uk_darwin_fail(c, UK_DENOMEM);
        }
        dupfd = dup(dfd);
        /* dup 与原 fd 共享目录偏移: 快照前回 0, 续读位置
         * 由 dir_cookie 索引账本承担 (非宿主偏移) */
        if (dupfd >= 0) lseek(dupfd, 0, SEEK_SET);
        d = dupfd >= 0 ? fdopendir(dupfd) : NULL;
        if (!d) {
            e = uk_darwin_errno_from_host(errno);
            if (dupfd >= 0) close(dupfd);
            free(names); free(out);
            return uk_darwin_fail(c, e);
        }
        while ((de = readdir(d)) != NULL && n_names < 512) {
            if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
                continue;
            snprintf(names[n_names], 256, "%s", de->d_name);
            n_names++;
        }
        closedir(d);
        qsort(names, (size_t)n_names, 256, uk_darwin_name_cmp);
        start = p->fds[a[0]].dir_cookie;
        if (start < (uint64_t)n_names) {
            uint64_t idx;
            for (idx = start; idx < (uint64_t)n_names; idx++) {
                uint8_t ent[4096];
                size_t cur = 4, name_ref = 0, full_ref = 0;
                char eguest[UK_DARWIN_PATH_CAP];
                char ehost[UK_DARWIN_PATH_CAP];
                struct stat st;
                uk_darwin_vol_refs vrefs;
                uint32_t v32;
                int vi, is_dir, is_reg;
                vrefs.n = 0;
                {
                    int ent_err = 0;
                    if (fstatat(dfd, names[idx], &st,
                                nofollow ? AT_SYMLINK_NOFOLLOW
                                         : 0) < 0)
                        ent_err = uk_darwin_errno_from_host(errno);
                    if (ent_err &&
                        !(al.common & UK_D_ATTR_CMN_ERROR))
                        continue; /* 无 ERROR 跳过登记口径 */
                    is_dir = !ent_err && S_ISDIR(st.st_mode);
                    is_reg = !ent_err && S_ISREG(st.st_mode);
                    if (ent_err) {
                        /* phase11 CMN_ERROR 条目: RETURNED 后
                         * u32 错误码 + NAME, 其余组不返回 */
                        memset(ent, 0, sizeof(ent));
                        cur = 4;
#define UK_D_EPUT32(v) do { v32 = (uint32_t)(v); \
    memcpy(ent + cur, &v32, 4); cur += 4; } while (0)
                        UK_D_EPUT32(UK_D_ATTR_CMN_RETURNED_ATTRS |
                                    UK_D_ATTR_CMN_NAME |
                                    UK_D_ATTR_CMN_ERROR);
                        UK_D_EPUT32(0); UK_D_EPUT32(0);
                        UK_D_EPUT32(0); UK_D_EPUT32(0);
                        UK_D_EPUT32(ent_err);
#undef UK_D_EPUT32
                        name_ref = cur; cur += 8;
                        if (uk_darwin_attrref_append(
                                ent, &cur, sizeof(ent), name_ref,
                                names[idx]) < 0)
                            continue;
                        v32 = (uint32_t)cur;
                        memcpy(ent, &v32, 4);
                        if (used + cur > out_cap) break;
                        memcpy(out + used, ent, cur);
                        used += cur;
                        returned++;
                        p->fds[a[0]].dir_cookie = idx + 1;
                        p->n_bulk_error++;
                        continue;
                    }
                }
                if (pack_inval &&
                    ((al.dir && !is_dir) || (al.file && !is_reg)))
                    p->n_attr_pack++;
                /* phase8 FULLPATH/内部 xattr 面: guest 全路径
                 * = dirfd guest_path + 条目名 (账本空时根形) */
                {
                    const char *gp = p->fds[a[0]].guest_path;
                    if (gp[0] && strcmp(gp, "/"))
                        snprintf(eguest, sizeof(eguest), "%s/%s",
                                 gp, names[idx]);
                    else
                        snprintf(eguest, sizeof(eguest), "/%s",
                                 names[idx]);
                }
                ehost[0] = 0;
                uk_darwin_resolve(p, eguest, !nofollow, ehost,
                                  sizeof(ehost), NULL, 0);
                memset(ent, 0, sizeof(ent));
#define UK_D_BPUT32(v) do { v32 = (uint32_t)(v); \
    memcpy(ent + cur, &v32, 4); cur += 4; } while (0)
                if (al.common & UK_D_ATTR_CMN_RETURNED_ATTRS) {
                    UK_D_BPUT32(al.common);
                    UK_D_BPUT32(al.vol);
                    UK_D_BPUT32(is_dir ? al.dir : 0);
                    UK_D_BPUT32(is_reg ? al.file : 0);
                    UK_D_BPUT32(0); /* fork */
                }
                /* phase11 CMN_ERROR 在 RETURNED_ATTRS 后 */
                if (al.common & UK_D_ATTR_CMN_ERROR)
                    UK_D_BPUT32(0);
                if (al.common & UK_D_ATTR_CMN_NAME) {
                    name_ref = cur; cur += 8;
                }
                if (al.common & UK_D_ATTR_CMN_DEVID)
                    UK_D_BPUT32((uint32_t)st.st_dev);
                if (al.common & UK_D_ATTR_CMN_FSID) {
                    UK_D_BPUT32((uint32_t)st.st_dev);
                    UK_D_BPUT32(0);
                }
                if (al.common & UK_D_ATTR_CMN_OBJTYPE)
                    UK_D_BPUT32(uk_darwin_objtype(st.st_mode));
                if (al.common & UK_D_ATTR_CMN_OBJTAG)
                    UK_D_BPUT32(0);
                if (al.common & UK_D_ATTR_CMN_OBJID) {
                    uint64_t v64 = (uint64_t)st.st_ino;
                    memcpy(ent + cur, &v64, 8); cur += 8;
                    UK_D_BPUT32(0);
                }
                if (al.common & UK_D_ATTR_CMN_OBJPERMANENTID) {
                    uint64_t v64 = (uint64_t)st.st_ino;
                    memcpy(ent + cur, &v64, 8); cur += 8;
                    UK_D_BPUT32(0);
                }
                if (al.common & UK_D_ATTR_CMN_PAROBJID) {
                    uint64_t v64 = (uint64_t)dst.st_ino;
                    memcpy(ent + cur, &v64, 8); cur += 8;
                    UK_D_BPUT32(0);
                }
                if (al.common & UK_D_ATTR_CMN_SCRIPT)
                    UK_D_BPUT32(0);
                if (al.common & UK_D_ATTR_CMN_CRTIME) {
                    int64_t ts[2];
                    if (ehost[0] &&
                        uk_darwin_attr_store_get(ehost, nofollow,
                                                 "crtime", ts, 16))
                        uk_darwin_put_ts(ent, &cur, ts[0], ts[1]);
                    else /* 宿主 btime 未接登记: 回 mtime 同 220 */
                        uk_darwin_put_ts(ent, &cur, st.st_mtime, 0);
                }
                if (al.common & UK_D_ATTR_CMN_MODTIME)
                    uk_darwin_put_ts(ent, &cur, st.st_mtime,
                                     (int64_t)st.st_mtim.tv_nsec);
                if (al.common & UK_D_ATTR_CMN_CHGTIME)
                    uk_darwin_put_ts(ent, &cur, st.st_ctime,
                                     (int64_t)st.st_ctim.tv_nsec);
                if (al.common & UK_D_ATTR_CMN_ACCTIME)
                    uk_darwin_put_ts(ent, &cur, st.st_atime,
                                     (int64_t)st.st_atim.tv_nsec);
                if (al.common & UK_D_ATTR_CMN_BKUPTIME) {
                    int64_t ts[2] = {0, 0};
                    if (ehost[0])
                        uk_darwin_attr_store_get(ehost, nofollow,
                                                 "bkuptime", ts, 16);
                    uk_darwin_put_ts(ent, &cur, ts[0], ts[1]);
                }
                if (al.common & UK_D_ATTR_CMN_FNDRINFO) {
                    if (!ehost[0] ||
                        !uk_darwin_attr_store_get(ehost, nofollow,
                                                  "fndrinfo",
                                                  ent + cur, 32))
                        memset(ent + cur, 0, 32);
                    cur += 32;
                }
                if (al.common & UK_D_ATTR_CMN_OWNERID)
                    UK_D_BPUT32(p->uid);
                if (al.common & UK_D_ATTR_CMN_GRPID)
                    UK_D_BPUT32(p->gid);
                if (al.common & UK_D_ATTR_CMN_ACCESSMASK)
                    UK_D_BPUT32(st.st_mode & 07777);
                if (al.common & UK_D_ATTR_CMN_NAMEDATTRCOUNT) {
                    uint32_t cnt = 0;
#if defined(__linux__)
                    if (ehost[0]) {
                        char lbuf[4096];
                        ssize_t ln = nofollow
                            ? llistxattr(ehost, lbuf, sizeof(lbuf))
                            : listxattr(ehost, lbuf, sizeof(lbuf));
                        if (ln > 0) {
                            ssize_t off2;
                            for (off2 = 0; off2 < ln;) {
                                if (strncmp(lbuf + off2,
                                            "user.uk_darwin_", 15))
                                    cnt++;
                                off2 += (ssize_t)strlen(lbuf + off2) + 1;
                            }
                        }
                    }
#endif
                    UK_D_BPUT32(cnt);
                }
                if (al.common & UK_D_ATTR_CMN_FLAGS) {
                    uint32_t fl = 0;
                    if (ehost[0])
                        uk_darwin_attr_store_get(ehost, nofollow,
                                                 "flags", &fl, 4);
                    UK_D_BPUT32(fl);
                }
                if (al.common & UK_D_ATTR_CMN_USERACCESS) {
                    uint32_t ua = 0;
                    if (nofollow && S_ISLNK(st.st_mode)) {
                        /* Linux faccessat 不支持 NOFOLLOW:
                         * 链接本体 mode 位登记面 */
                        if (st.st_mode & 0400) ua |= 4;
                        if (st.st_mode & 0200) ua |= 2;
                        if (st.st_mode & 0100) ua |= 1;
                    } else {
                    if (faccessat(dfd, names[idx], R_OK,
                                  nofollow ? AT_SYMLINK_NOFOLLOW : 0) == 0)
                        ua |= 4;
                    if (faccessat(dfd, names[idx], W_OK,
                                  nofollow ? AT_SYMLINK_NOFOLLOW : 0) == 0)
                        ua |= 2;
                    if (faccessat(dfd, names[idx], X_OK,
                                  nofollow ? AT_SYMLINK_NOFOLLOW : 0) == 0)
                        ua |= 1;
                    }
                    UK_D_BPUT32(ua);
                }
                if (al.common & UK_D_ATTR_CMN_FILEID) {
                    uint64_t v64 = (uint64_t)st.st_ino;
                    memcpy(ent + cur, &v64, 8); cur += 8;
                }
                if (al.common & UK_D_ATTR_CMN_PARENTID) {
                    uint64_t v64 = (uint64_t)dst.st_ino;
                    memcpy(ent + cur, &v64, 8); cur += 8;
                }
                if (al.common & UK_D_ATTR_CMN_FULLPATH) {
                    full_ref = cur; cur += 8;
                }
                if (al.common & UK_D_ATTR_CMN_ADDEDTIME) {
                    int64_t ts[2];
                    if (ehost[0] &&
                        uk_darwin_attr_store_get(ehost, nofollow,
                                                 "addedtime", ts, 16))
                        uk_darwin_put_ts(ent, &cur, ts[0], ts[1]);
                    else
                        uk_darwin_put_ts(ent, &cur, st.st_mtime, 0);
                }
                if (al.vol) {
                    e = uk_darwin_vol_pack_fixed(NULL, dfd, al.vol,
                                                 ent, &cur, &vrefs);
                    if (e) {
                        free(names); free(out);
                        return uk_darwin_fail(c, e);
                    }
                }
                if ((al.dir & UK_D_ATTR_DIR_LINKCOUNT) &&
                    (!pack_inval || is_dir))
                    UK_D_BPUT32(is_dir ? st.st_nlink : 0);
                if ((al.dir & UK_D_ATTR_DIR_ENTRYCOUNT) &&
                    (!pack_inval || is_dir)) {
                    uint32_t cnt = 0;
                    if (is_dir) {
                        int sfd = openat(dfd, names[idx],
                                         O_RDONLY | O_DIRECTORY);
                        DIR *sd = sfd >= 0 ? fdopendir(sfd) : NULL;
                        if (sd) {
                            struct dirent *sde;
                            while ((sde = readdir(sd)) != NULL)
                                if (strcmp(sde->d_name, ".") &&
                                    strcmp(sde->d_name, ".."))
                                    cnt++;
                            closedir(sd);
                        } else if (sfd >= 0) close(sfd);
                    }
                    UK_D_BPUT32(cnt);
                }
                if ((al.dir & UK_D_ATTR_DIR_MOUNTSTATUS) &&
                    (!pack_inval || is_dir))
                    UK_D_BPUT32(0);
                if ((al.file & UK_D_ATTR_FILE_LINKCOUNT) &&
                    (!pack_inval || is_reg))
                    UK_D_BPUT32(is_reg ? st.st_nlink : 0);
                if ((al.file & UK_D_ATTR_FILE_TOTALSIZE) &&
                    (!pack_inval || is_reg)) {
                    int64_t s64 = is_reg ? (int64_t)st.st_size : 0;
                    memcpy(ent + cur, &s64, 8); cur += 8;
                }
                if ((al.file & UK_D_ATTR_FILE_ALLOCSIZE) &&
                    (!pack_inval || is_reg)) {
                    int64_t s64 = is_reg
                        ? (int64_t)st.st_blocks * 512 : 0;
                    memcpy(ent + cur, &s64, 8); cur += 8;
                }
                if ((al.file & UK_D_ATTR_FILE_DATALENGTH) &&
                    (!pack_inval || is_reg)) {
                    int64_t s64 = is_reg ? (int64_t)st.st_size : 0;
                    memcpy(ent + cur, &s64, 8); cur += 8;
                }
                if ((al.file & UK_D_ATTR_FILE_DATAALLOCSIZE) &&
                    (!pack_inval || is_reg)) {
                    int64_t s64 = is_reg
                        ? (int64_t)st.st_blocks * 512 : 0;
                    memcpy(ent + cur, &s64, 8); cur += 8;
                }
                if ((al.file & UK_D_ATTR_FILE_RSRCLENGTH) &&
                    (!pack_inval || is_reg)) {
                    int64_t s64 = 0;
                    memcpy(ent + cur, &s64, 8); cur += 8;
                }
                if ((al.file & UK_D_ATTR_FILE_RSRCALLOCSIZE) &&
                    (!pack_inval || is_reg)) {
                    int64_t s64 = 0;
                    memcpy(ent + cur, &s64, 8); cur += 8;
                }
#undef UK_D_BPUT32
                if (name_ref &&
                    uk_darwin_attrref_append(ent, &cur, sizeof(ent),
                                             name_ref,
                                             names[idx]) < 0)
                    continue;
                if (full_ref &&
                    uk_darwin_attrref_append(ent, &cur, sizeof(ent),
                                             full_ref, eguest) < 0)
                    continue;
                for (vi = 0; vi < vrefs.n; vi++)
                    if (uk_darwin_attrref_append(
                            ent, &cur, sizeof(ent),
                            vrefs.ref_off[vi], vrefs.str[vi]) < 0)
                        break;
                if (vi < vrefs.n) continue;
                v32 = (uint32_t)cur;
                memcpy(ent, &v32, 4);
                if (used + cur > out_cap) break; /* 续读下轮 */
                memcpy(out + used, ent, cur);
                used += cur;
                returned++;
                p->fds[a[0]].dir_cookie = idx + 1;
            }
        }
        if (al.vol && returned) p->n_vol++;
        if (used) {
            e = uk_darwin_copyout(p, a[2], out, used);
            if (e) {
                free(names); free(out);
                return uk_darwin_fail(c, e);
            }
        }
        free(names); free(out);
        return uk_darwin_ok(c, (uint64_t)returned);
    }
    default:
        p->n_enosys++;
        return uk_darwin_fail(c, UK_DENOSYS);
    }
}

/* 顶层分发: x16 号段判定与 Linux 面 (x8/svc#0) 分开。
 * 返回 1 已应答 (恒)。Mach trap 回 kern_return 不置 carry;
 * 未实现 Mach trap 回 45 (与既有 guest-trap 示例面同值登记,
 * 不假成功)。platform call code 2/3 为 cthread TSD 面。 */
UK_DARWIN_FN int uk_darwin_syscall(uk_darwin_proc *p, uint64_t *x,
                                   uint32_t *nzcv, int *halt,
                                   int *exitcode) {
    uk_darwin_ctx c;
    uint64_t num = x[16], a[8]; /* a[6]=x6 kevent64 timeout,
                                 * a[7]=x7 kevent_qos flags */
    int i, nr;
    c.p = p; c.x = x; c.nzcv = nzcv; c.halt = halt;
    c.exitcode = exitcode;
    p->n_total++;
    *nzcv &= ~UK_DARWIN_F_C;
    if (num == 0x80000000ull) { /* platform call, x3=code */
        p->n_platform++;
        if ((uint32_t)x[3] == 2) { p->tsd = x[0]; x[18] = x[0]; }
        else if ((uint32_t)x[3] == 3) x[0] = p->tsd;
        else return uk_darwin_fail(&c, UK_DEINVAL);
        x[1] = 0;
        return 1;
    }
    if ((int64_t)num < 0) { /* Mach trap */
        int trap = (int)(-(int64_t)num);
        p->n_mach++;
        p->last_nr = -trap;
        if (trap == 3 || trap == 4) x[0] = ++p->mach_ticks;
        else { p->n_enosys++; x[0] = 45; }
        x[1] = 0;
        return 1;
    }
    if (num == 0) { /* indirect: 号在 x0, 参数从 x1 */
        p->n_indirect++;
        nr = (int)(uint32_t)x[0];
        for (i = 0; i < 8; i++) a[i] = x[i + 1];
    } else {
        uint32_t cls = (uint32_t)(num >> 24) & 0xffu;
        p->n_bsd++;
        if (cls == 2) nr = (int)(num & 0xffffffu);      /* BSD 类 */
        else if (cls == 0) nr = (int)num;               /* 裸号 */
        else { /* Mach/MDEP/DIAG 类正号面未接 */
            p->n_enosys++;
            return uk_darwin_fail(&c, UK_DENOSYS);
        }
        for (i = 0; i < 8; i++) a[i] = x[i];
    }
    return uk_darwin_bsd(&c, nr, a);
}

#endif /* UK_DARWIN_SYSCALL_H */
