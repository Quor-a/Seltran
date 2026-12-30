#!/usr/bin/env python3
"""生成双内核 syscall 路由登记 (ARCH-LINUX-phase19)。
从源码分发点实测提取已处理号: uk_f_handles / uk_sock_handles /
uk_extra_handles / uk_sys_inner switch / 线程 switch / 私有号。
分类:
  HOST = 转发宿主真内核 (安卓系统内核) 执行, guest 语义在转发层转换
  SELF = 自造内核自答 (guest 进程/内存/VFS/信号/视图/设备虚拟化)
  FAIL = 确定失败登记 (ENOSYS/EPERM/EINVAL, 理由见 SYSCALL-EXTRA
         报告), 不假成功; 保留空号单列 reserved, 不算未处理。
用法: gen_arch_routing.py [--check]  默认写 ARCH-ROUTING.json; --check 只比对。
"""
import json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

NAMES = {0:"io_setup",1:"io_destroy",2:"io_submit",3:"io_cancel",
4:"io_getevents",5:"setxattr",6:"lsetxattr",7:"fsetxattr",
8:"getxattr",9:"lgetxattr",10:"fgetxattr",11:"listxattr",
12:"llistxattr",13:"flistxattr",14:"removexattr",15:"lremovexattr",
16:"fremovexattr",17:"getcwd",18:"lookup_dcookie",19:"eventfd2",
20:"epoll_create1",21:"epoll_ctl",22:"epoll_pwait",23:"dup",
24:"dup3",25:"fcntl",26:"inotify_init1",27:"inotify_add_watch",
28:"inotify_rm_watch",29:"ioctl",30:"ioprio_set",31:"ioprio_get",
32:"flock",33:"mknodat",34:"mkdirat",35:"unlinkat",
36:"symlinkat",37:"linkat",38:"renameat",39:"umount2",
40:"mount",41:"pivot_root",42:"nfsservctl",43:"statfs",
44:"fstatfs",45:"truncate",46:"ftruncate",47:"fallocate",
48:"faccessat",49:"chdir",50:"fchdir",51:"chroot",
52:"fchmod",53:"fchmodat",54:"fchownat",55:"fchown",
56:"openat",57:"close",58:"vhangup",59:"pipe2",
60:"quotactl",61:"getdents64",62:"lseek",63:"read",
64:"write",65:"readv",66:"writev",67:"pread64",
68:"pwrite64",69:"preadv",70:"pwritev",71:"sendfile",
72:"pselect6",73:"ppoll",74:"signalfd4",75:"vmsplice",
76:"splice",77:"tee",78:"readlinkat",79:"fstatat",
80:"fstat",81:"sync",82:"fsync",83:"fdatasync",
84:"sync_file_range",85:"timerfd_create",86:"timerfd_settime",87:"timerfd_gettime",
88:"utimensat",89:"acct",90:"capget",91:"capset",
92:"personality",93:"exit",94:"exit_group",95:"waitid",
96:"set_tid_address",97:"unshare",98:"futex",99:"set_robust_list",
100:"get_robust_list",101:"nanosleep",102:"getitimer",103:"setitimer",
104:"kexec_load",105:"init_module",106:"delete_module",107:"timer_create",
108:"timer_gettime",109:"timer_getoverrun",110:"timer_settime",111:"timer_delete",
112:"clock_settime",113:"clock_gettime",114:"clock_getres",115:"clock_nanosleep",
116:"syslog",117:"ptrace",118:"sched_setparam",119:"sched_setscheduler",
120:"sched_getscheduler",121:"sched_getparam",122:"sched_setaffinity",123:"sched_getaffinity",
124:"sched_yield",125:"sched_get_priority_max",126:"sched_get_priority_min",127:"sched_rr_get_interval",
128:"restart_syscall",129:"kill",130:"tkill",131:"tgkill",
132:"sigaltstack",133:"rt_sigsuspend",134:"rt_sigaction",135:"rt_sigprocmask",
136:"rt_sigpending",137:"rt_sigtimedwait",138:"rt_sigqueueinfo",139:"rt_sigreturn",
140:"setpriority",141:"getpriority",142:"reboot",143:"setregid",
144:"setgid",145:"setreuid",146:"setuid",147:"setresuid",
148:"getresuid",149:"setresgid",150:"getresgid",151:"setfsuid",
152:"setfsgid",153:"times",154:"setpgid",155:"getpgid",
156:"getsid",157:"setsid",158:"getgroups",159:"setgroups",
160:"uname",161:"sethostname",162:"setdomainname",163:"getrlimit",
164:"setrlimit",165:"getrusage",166:"umask",167:"prctl",
168:"getcpu",169:"gettimeofday",170:"settimeofday",171:"adjtimex",
172:"getpid",173:"getppid",174:"getuid",175:"geteuid",
176:"getgid",177:"getegid",178:"gettid",179:"sysinfo",
180:"mq_open",181:"mq_unlink",182:"mq_timedsend",183:"mq_timedreceive",
184:"mq_notify",185:"mq_getsetattr",186:"msgget",187:"msgctl",
188:"msgrcv",189:"msgsnd",190:"semget",191:"semctl",
192:"semtimedop",193:"semop",194:"shmget",195:"shmctl",
196:"shmat",197:"shmdt",198:"socket",199:"socketpair",
200:"bind",201:"listen",202:"accept",203:"connect",
204:"getsockname",205:"getpeername",206:"sendto",207:"recvfrom",
208:"setsockopt",209:"getsockopt",210:"shutdown",211:"sendmsg",
212:"recvmsg",213:"readahead",214:"brk",215:"munmap",
216:"mremap",217:"add_key",218:"request_key",219:"keyctl",
220:"clone",221:"execve",222:"mmap",223:"fadvise64",
224:"swapon",225:"swapoff",226:"mprotect",227:"msync",
228:"mlock",229:"munlock",230:"mlockall",231:"munlockall",
232:"mincore",233:"madvise",234:"remap_file_pages",235:"mbind",
236:"get_mempolicy",237:"set_mempolicy",238:"migrate_pages",239:"move_pages",
240:"rt_tgsigqueueinfo",241:"perf_event_open",242:"accept4",243:"recvmmsg",
244:"arch_specific_syscall",260:"wait4",261:"prlimit64",262:"fanotify_init",
263:"fanotify_mark",266:"clock_adjtime",267:"syncfs",268:"setns",
269:"sendmmsg",270:"process_vm_readv",271:"process_vm_writev",272:"kcmp",
273:"finit_module",274:"sched_setattr",275:"sched_getattr",276:"renameat2",
277:"seccomp",278:"getrandom",279:"memfd_create",280:"bpf",
281:"execveat",282:"userfaultfd",283:"membarrier",284:"mlock2",
285:"copy_file_range",286:"preadv2",287:"pwritev2",288:"pkey_mprotect",
289:"pkey_alloc",290:"pkey_free",291:"statx",292:"io_pgetevents",
293:"rseq",294:"kexec_file_load",403:"clock_gettime64",404:"clock_settime64",
405:"clock_adjtime64",406:"clock_getres_time64",407:"clock_nanosleep_time64",408:"timer_gettime64",
409:"timer_settime64",410:"timerfd_gettime64",411:"timerfd_settime64",412:"utimensat_time64",
413:"pselect6_time64",414:"ppoll_time64",416:"io_pgetevents_time64",417:"recvmmsg_time64",
418:"mq_timedsend_time64",419:"mq_timedreceive_time64",420:"semtimedop_time64",421:"rt_sigtimedwait_time64",
422:"futex_time64",423:"sched_rr_get_interval_time64",424:"pidfd_send_signal",425:"io_uring_setup",
426:"io_uring_enter",427:"io_uring_register",428:"open_tree",429:"move_mount",
430:"fsopen",431:"fsconfig",432:"fsmount",433:"fspick",
434:"pidfd_open",435:"clone3",436:"close_range",437:"openat2",
438:"pidfd_getfd",439:"faccessat2",440:"process_madvise",441:"epoll_pwait2",
442:"mount_setattr",443:"quotactl_fd",444:"landlock_create_ruleset",445:"landlock_add_rule",
446:"landlock_restrict_self",447:"memfd_secret",448:"process_mrelease",449:"futex_waitv",
450:"set_mempolicy_home_node",451:"cachestat",452:"fchmodat2",453:"map_shadow_stack",
454:"futex_wake",455:"futex_wait",456:"futex_requeue",457:"listmount",458:"statmount",459:"lsm_get_self_attr",
460:"lsm_set_self_attr",461:"lsm_list_modules",462:"mseal",463:"setxattrat",
464:"getxattrat",465:"listxattrat",466:"removexattrat"}

# 转发宿主真内核: socket 家族(AF_INET/INET6 host fd, AF_UNIX 自造表内答见文档)、
# epoll 就绪经宿主 fd、getrandom 宿主熵、时钟宿主源+guest 偏移。
HOST = {19,20,21,22,198,199,200,201,202,203,204,205,206,207,208,209,210,211,212,
        242,243,269,278,441}
# 显式确定失败(实现为确定 errno, libc/程序走回退): nfsservctl
# (上游已移除)/kexec/module(guest 内核不可替换, initcall 无载体)/
# arch_specific 占位。syscall FAIL phase21 转 SELF: init_module/
# delete_module/finit_module(模块登记)/landlock_restrict_self(真强制)。
# phase21 转 SELF: quotactl/acct/remap_file_pages/rseq/futex_time64/
# quotactl_fd/futex2/map_shadow_stack/listmount/statmount/mseal。
FAIL_EXPLICIT = {42,104,244,294}
MAX_NR = 466  # removexattrat; 之外未处理号同样默认 ENOSYS
# asm-generic 保留空号 (非真实 syscall): 245-259,264,265,295-402,415
RESERVED = set(range(245,260)) | {264,265} | set(range(295,403)) | {415}

def cases_in(text, start_marker, end_marker=None):
    i = text.index(start_marker)
    j = text.index(end_marker, i) if end_marker else len(text)
    return {int(n) for n in re.findall(r"case (\d+):", text[i:j])}

def build():
    kern = (ROOT/"src/ukernel.c").read_text()
    fslice = (ROOT/"src/uk_f_slice.inc").read_text()
    sock = (ROOT/"src/uk_sock.inc").read_text()
    extra = (ROOT/"src/uk_sys_extra.inc").read_text()
    i = fslice.index("static int uk_f_handles")
    f = {int(n) for n in re.findall(r"case (\d+):", fslice[i:])}
    s = cases_in(sock, "static int uk_sock_handles", "static int32_t uk_sock_sys")
    x = cases_in(extra, "static int uk_extra_handles")
    i = kern.index("static int32_t uk_sys_inner(uk_kernel *k) {")
    j = kern.index("\nstatic int uk_load_program", i)
    # 顶层 switch case 行首四空格; 同行多 case 全取 (旧版漏计第二号)
    inner = set()
    for line in kern[i:j].splitlines():
        if re.match(r"^    case \d+:", line):
            inner |= {int(n) for n in re.findall(r"case (\d+):", line)}
    priv = cases_in(kern, "static int32_t uk_cap_info", "static void uk_cap_ensure")
    i = kern.index("static int uk_svc_thread_inner")
    j = kern.index("\nstatic int a64_svc_thread(void *opaque, uk_arm64_thread_ctx *ctx) {", i)
    thread = set()
    for line in kern[i:j].splitlines():
        if re.match(r"^    case \d+:", line):
            thread |= {int(n) for n in re.findall(r"case (\d+):", line)}
    handled = f | s | x | inner | thread
    rows = []
    for nr in sorted(handled):
        cls = "FAIL" if nr in FAIL_EXPLICIT else "HOST" if nr in HOST else "SELF"
        rows.append({"nr": nr, "name": NAMES.get(nr, "uk_private" if nr>=1024 else f"nr{nr}"), "route": cls,
                     "via": "sock" if nr in s else "fslice" if nr in f else "extra" if nr in x else "thread" if nr in thread else "inner"})
    unhandled = [nr for nr in range(MAX_NR+1)
                 if nr not in handled and nr not in RESERVED]
    return {"arch": "arm64 asm-generic + ukernel private",
            "handled": len(rows),
            "linux_handled": sum(r["nr"]<=MAX_NR for r in rows),
            "private_handled": sum(r["nr"]>MAX_NR for r in rows),
            "host": sum(r["route"]=="HOST" for r in rows),
            "self": sum(r["route"]=="SELF" for r in rows),
            "fail_explicit": sum(r["route"]=="FAIL" for r in rows),
            "reserved_holes": len(RESERVED),
            "unhandled_default_enosys": len(unhandled),
            "unhandled": unhandled,
            "private": sorted(r["nr"] for r in rows if r["nr"] >= 1024),
            "rows": rows}

if __name__ == "__main__":
    data = build()
    out = ROOT/"ARCH-ROUTING.json"
    text = json.dumps(data, ensure_ascii=False, indent=1) + "\n"
    if "--check" in sys.argv:
        ok = out.exists() and out.read_text() == text
        print("routing registry", "OK" if ok else "STALE")
        sys.exit(0 if ok else 1)
    out.write_text(text)
    print(f"handled={data['handled']} HOST={data['host']} SELF={data['self']} "
          f"FAIL={data['fail_explicit']} unhandled={data['unhandled_default_enosys']} "
          f"reserved={data['reserved_holes']} private={len(data['private'])}")
