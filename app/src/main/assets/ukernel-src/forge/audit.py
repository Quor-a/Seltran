#!/usr/bin/env python3
# forge/audit.py —— ukernel 四维缺口 / bug 审计 + 真机 arm64-v8a / 真 Linux 内核对照
#
# 四个维度：AArch64 汇编/解释器、Linux arm64 syscall ABI、AVC 模拟引擎、SELinux 策略与画像。
# 读真机 /sys/fs/selinux/*、/proc/*、uname 与 ukernel 源码事实，输出结构化「缺什么 / 不一致」清单，
# 作为 AI 自行补齐与修复的输入。纯标准库，可在真机 Alpine python3 直接跑。
#
# 用法: python3 forge/audit.py [--json] [--src <ukernel-src 根>]
import os, re, sys, json, glob

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if '--src' in sys.argv:
    ROOT = os.path.abspath(sys.argv[sys.argv.index('--src') + 1])
AS_JSON = '--json' in sys.argv

def read(p):
    try:
        return open(p, 'r', encoding='utf-8', errors='replace').read().strip()
    except OSError:
        return None

# ---- 真机 arm64-v8a + 真 Linux 内核环境 ----
try:
    u = os.uname()
    machine, kernel, version = u.machine, u.release, u.version
except AttributeError:  # Windows 宿主自测
    import platform
    machine, kernel, version = platform.machine(), platform.system(), platform.version()
host = {
    'machine': machine,
    'kernel': kernel,
    'version': version,
    'selinux_enforce': read('/sys/fs/selinux/enforce'),
    'selinux_policyvers': read('/sys/fs/selinux/policyvers'),
    'osrelease': read('/proc/sys/kernel/osrelease'),
    'cpuinfo_model': next((l.split(':', 1)[1].strip() for l in (read('/proc/cpuinfo') or '').splitlines() if l.startswith('Model')), None),
}
host['is_arm64'] = machine in ('aarch64', 'arm64')

# ---- 从源码提取 uk_sys 已实现的 syscall 号 ----
ukc = read(os.path.join(ROOT, 'src/ukernel.c')) or ''
m = re.search(r'static int32_t uk_sys_inner?\(uk_kernel \*k\)\s*\{(.*)', ukc, re.S)
body = m.group(1) if m else ''
# 只取 uk_sys(_inner) 主体到下一个顶层函数
end = body.find('\nstatic ')
if end > 0:
    body = body[:end]
# 只取 uk_sys 顶层 switch 的 4 空格缩进 case（排除 lseek 等内部 switch 的嵌套 case）
top_lines = [l for l in body.splitlines() if re.match(r'^    case\s', l)]
cases = sorted({int(n) for l in top_lines for n in re.findall(r'case\s+(\d+)\s*:', l)})
# 显式 -ENOSYS 占位的 case 行不算已实现（多行 case 链或单行 case 29 都算）
stubs = {int(n) for l in body.splitlines() if '-UK_ENOSYS' in l
         for n in re.findall(r'\bcase\s+(\d+)\s*:', l)}
syscalls = sorted(n for n in cases if n < 1000 and n not in stubs)
private = sorted(n for n in cases if n >= 1000)

# Linux arm64 asm-generic/unistd.h 权威 syscall 号（由头文件逐条导出，0..294 + 403/435）
ARM64_SYSCALLS = {
    0:'io_setup', 1:'io_destroy', 2:'io_submit', 3:'io_cancel', 4:'io_getevents', 5:'setxattr',
    6:'lsetxattr', 7:'fsetxattr', 8:'getxattr', 9:'lgetxattr', 10:'fgetxattr', 11:'listxattr',
    12:'llistxattr', 13:'flistxattr', 14:'removexattr', 15:'lremovexattr', 16:'fremovexattr', 17:'getcwd',
    18:'lookup_dcookie', 19:'eventfd2', 20:'epoll_create1', 21:'epoll_ctl', 22:'epoll_pwait', 23:'dup',
    24:'dup3', 25:'fcntl', 26:'inotify_init1', 27:'inotify_add_watch', 28:'inotify_rm_watch', 29:'ioctl',
    30:'ioprio_set', 31:'ioprio_get', 32:'flock', 33:'mknodat', 34:'mkdirat', 35:'unlinkat',
    36:'symlinkat', 37:'linkat', 38:'renameat', 39:'umount2', 40:'mount', 41:'pivot_root',
    42:'nfsservctl', 43:'statfs', 44:'fstatfs', 45:'truncate', 46:'ftruncate', 47:'fallocate',
    48:'faccessat', 49:'chdir', 50:'fchdir', 51:'chroot', 52:'fchmod', 53:'fchmodat',
    54:'fchownat', 55:'fchown', 56:'openat', 57:'close', 58:'vhangup', 59:'pipe2',
    60:'quotactl', 61:'getdents64', 62:'lseek', 63:'read', 64:'write', 65:'readv',
    66:'writev', 67:'pread64', 68:'pwrite64', 69:'preadv', 70:'pwritev', 71:'sendfile',
    72:'pselect6', 73:'ppoll', 74:'signalfd4', 75:'vmsplice', 76:'splice', 77:'tee',
    78:'readlinkat', 79:'fstatat', 80:'fstat', 81:'sync', 82:'fsync', 83:'fdatasync',
    84:'sync_file_range2', 85:'timerfd_create', 86:'timerfd_settime', 87:'timerfd_gettime', 88:'utimensat', 89:'acct',
    90:'capget', 91:'capset', 92:'personality', 93:'exit', 94:'exit_group', 95:'waitid',
    96:'set_tid_address', 97:'unshare', 98:'futex', 99:'set_robust_list', 100:'get_robust_list', 101:'nanosleep',
    102:'getitimer', 103:'setitimer', 104:'kexec_load', 105:'init_module', 106:'delete_module', 107:'timer_create',
    108:'timer_gettime', 109:'timer_getoverrun', 110:'timer_settime', 111:'timer_delete', 112:'clock_settime', 113:'clock_gettime',
    114:'clock_getres', 115:'clock_nanosleep', 116:'syslog', 117:'ptrace', 118:'sched_setparam', 119:'sched_setscheduler',
    120:'sched_getscheduler', 121:'sched_getparam', 122:'sched_setaffinity', 123:'sched_getaffinity', 124:'sched_yield', 125:'sched_get_priority_max',
    126:'sched_get_priority_min', 127:'sched_rr_get_interval', 128:'restart_syscall', 129:'kill', 130:'tkill', 131:'tgkill',
    132:'sigaltstack', 133:'rt_sigsuspend', 134:'rt_sigaction', 135:'rt_sigprocmask', 136:'rt_sigpending', 137:'rt_sigtimedwait',
    138:'rt_sigqueueinfo', 139:'rt_sigreturn', 140:'setpriority', 141:'getpriority', 142:'reboot', 143:'setregid',
    144:'setgid', 145:'setreuid', 146:'setuid', 147:'setresuid', 148:'getresuid', 149:'setresgid',
    150:'getresgid', 151:'setfsuid', 152:'setfsgid', 153:'times', 154:'setpgid', 155:'getpgid',
    156:'getsid', 157:'setsid', 158:'getgroups', 159:'setgroups', 160:'uname', 161:'sethostname',
    162:'setdomainname', 163:'getrlimit', 164:'setrlimit', 165:'getrusage', 166:'umask', 167:'prctl',
    168:'getcpu', 169:'gettimeofday', 170:'settimeofday', 171:'adjtimex', 172:'getpid', 173:'getppid',
    174:'getuid', 175:'geteuid', 176:'getgid', 177:'getegid', 178:'gettid', 179:'sysinfo',
    180:'mq_open', 181:'mq_unlink', 182:'mq_timedsend', 183:'mq_timedreceive', 184:'mq_notify', 185:'mq_getsetattr',
    186:'msgget', 187:'msgctl', 188:'msgrcv', 189:'msgsnd', 190:'semget', 191:'semctl',
    192:'semtimedop', 193:'semop', 194:'shmget', 195:'shmctl', 196:'shmat', 197:'shmdt',
    198:'socket', 199:'socketpair', 200:'bind', 201:'listen', 202:'accept', 203:'connect',
    204:'getsockname', 205:'getpeername', 206:'sendto', 207:'recvfrom', 208:'setsockopt', 209:'getsockopt',
    210:'shutdown', 211:'sendmsg', 212:'recvmsg', 213:'readahead', 214:'brk', 215:'munmap',
    216:'mremap', 217:'add_key', 218:'request_key', 219:'keyctl', 220:'clone', 221:'execve',
    222:'mmap', 223:'fadvise64', 224:'swapon', 225:'swapoff', 226:'mprotect', 227:'msync',
    228:'mlock', 229:'munlock', 230:'mlockall', 231:'munlockall', 232:'mincore', 233:'madvise',
    234:'remap_file_pages', 235:'mbind', 236:'get_mempolicy', 237:'set_mempolicy', 238:'migrate_pages', 239:'move_pages',
    240:'rt_tgsigqueueinfo', 241:'perf_event_open', 242:'accept4', 243:'recvmmsg', 244:'arch_specific_syscall', 260:'wait4',
    261:'prlimit64', 262:'fanotify_init', 263:'fanotify_mark', 266:'clock_adjtime', 267:'syncfs', 268:'setns',
    269:'sendmmsg', 270:'process_vm_readv', 271:'process_vm_writev', 272:'kcmp', 273:'finit_module', 274:'sched_setattr',
    275:'sched_getattr', 276:'renameat2', 277:'seccomp', 278:'getrandom', 279:'memfd_create', 280:'bpf',
    281:'execveat', 282:'userfaultfd', 283:'membarrier', 284:'mlock2', 285:'copy_file_range', 286:'preadv2',
    287:'pwritev2', 288:'pkey_mprotect', 289:'pkey_alloc', 290:'pkey_free', 291:'statx', 292:'io_pgetevents',
    293:'rseq', 294:'kexec_file_load', 403:'clock_gettime64', 435:'clone3',
}
# 与 Linux arm64 asm-generic 对齐的核心子集（用于高价值缺口建议）
CORE = [17, 23, 24, 25, 34, 35, 38, 59, 61, 62, 63, 64, 65, 66, 67, 68, 78, 79, 80,
        82, 83, 93, 94, 113, 114, 124, 129, 131, 160, 166, 167, 169, 172, 174, 175,
        176, 177, 178, 214, 215, 222, 226, 260, 278, 291]
implemented = set(syscalls)
missing_core = [n for n in CORE if n not in implemented]
missing_all = sorted(n for n in ARM64_SYSCALLS if n not in implemented)

# ---- A64 汇编/解释器覆盖 ----
asm = read(os.path.join(ROOT, 'src/uk_arm64_asm.c')) or ''
interp = read(os.path.join(ROOT, 'src/uk_arm64.c')) or ''
mnemonics = sorted(set(re.findall(r'"([a-z][a-z0-9.]+)"', asm)))
a64 = {
    'asm_source_bytes': len(asm),
    'interp_source_bytes': len(interp),
    'mnemonic_literals': len(mnemonics),
    'elf_loader': 'elf64' in (interp + asm).lower(),
    'lse_atomics': 'LDADD' in interp or 'ldadd' in asm.lower(),
    'simd_fp': 'fadd' in asm.lower() or 'FADD' in interp,
    'sve_subset': 'ptrues' in asm.lower() or 'PTRUES' in interp,
}

# ---- AVC 模拟引擎 / SELinux 策略 ----
ukp = sorted(glob.glob(os.path.join(ROOT, 'policies/*.ukp')))
class_def = read(os.path.join(ROOT, 'upstream/access_vectors.json')) or ''
avc = {
    'ukp_count': len(ukp),
    'private_syscalls': private,
    'has_neverallow': 'neverallow' in ukc.lower(),
    'has_audit_1400': '1400' in ukc,
    'has_xperm': 'xperm' in ukc.lower(),
    'upstream_av_json_bytes': len(class_def),
    'host_policyvers': int(host['selinux_policyvers']) if (host['selinux_policyvers'] or '').isdigit() else None,
    'host_enforce': int(host['selinux_enforce']) if (host['selinux_enforce'] or '').isdigit() else None,
}

report = {
    'host': host,
    'a64': a64,
    'syscall': {
        'implemented': syscalls,
        'stub_enosys': sorted(stubs),
        'private': private,
        'missing_core': [{'nr': n, 'name': ARM64_SYSCALLS.get(n, '?')} for n in missing_core],
        'missing_known_count': len(missing_all),
    },
    'avc_selinux': avc,
    'verdict': {
        'arm64_native': host['is_arm64'],
        'kernel': host['kernel'],
        'can_build_native': None,  # 由 forge build 探测 gcc/python3 填入
        'top_gaps': [ARM64_SYSCALLS.get(n, str(n)) for n in missing_core[:8]],
    },
}

if AS_JSON:
    print(json.dumps(report, ensure_ascii=False, indent=2))
else:
    print('== ukernel 四维审计 · 真机 arm64-v8a / 真 Linux 内核对照 ==')
    print('真机架构   : %s%s' % (host['machine'], '' if host['is_arm64'] else '  (非 arm64，注意)'))
    print('真机内核   : %s' % host['kernel'])
    print('真机 SELinux: enforce=%s policyvers=%s' % (host['selinux_enforce'] or '不可读', host['selinux_policyvers'] or '不可读'))
    print('')
    print('[AArch64 汇编/解释器]')
    print('  汇编源 %d B / 解释器 %d B / 助记符字面量 %d' % (a64['asm_source_bytes'], a64['interp_source_bytes'], a64['mnemonic_literals']))
    print('  ELF64 加载:%s  LSE 原子:%s  SIMD/FP:%s  SVE 子集:%s' %
          (a64['elf_loader'], a64['lse_atomics'], a64['simd_fp'], a64['sve_subset']))
    print('[Linux arm64 syscall ABI]')
    print('  已实现 %d 个: %s' % (len(syscalls), ', '.join(str(n) for n in syscalls)))
    print('  私有扩展 %d 个: %d..%d' % (len(private), min(private) if private else 0, max(private) if private else 0))
    print('  核心缺口 %d 个: %s' % (len(missing_core), ', '.join('%d(%s)' % (n, ARM64_SYSCALLS.get(n, '?')) for n in missing_core)))
    print('[AVC 模拟引擎 / SELinux 策略]')
    print('  UKP 策略 %d 份  neverallow:%s  1400审计:%s  xperm:%s' %
          (avc['ukp_count'], avc['has_neverallow'], avc['has_audit_1400'], avc['has_xperm']))
    print('  真机 policyvers=%s（画像 26..37 对应 30..33）' % (avc['host_policyvers'] or '不可读'))
    print('')
    print('== 建议 AI 优先补齐/修复 ==')
    for n in missing_core:
        print('  · syscall %d %s' % (n, ARM64_SYSCALLS.get(n, '?')))
    print('  · 改源码后: ukernel forge patch <file> --b64 <base64> → forge build → forge test → forge deploy')
