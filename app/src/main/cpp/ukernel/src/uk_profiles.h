/* 自动生成, 请勿手改: python3 tools/gen_profiles.py */
#ifndef UK_PROFILES_H
#define UK_PROFILES_H
static const char *const uk_classes_26[] = {"file","dir","process","fd","binder","hwservice_manager","service_manager","property_service","keystore_key"};
static const char *const uk_features_26[] = {"treble_split_policy","plat_vendor_sepolicy","hwbinder"};
static const char *const uk_classes_27[] = {"file","dir","process","fd","binder","hwservice_manager","service_manager","property_service","keystore_key"};
static const char *const uk_features_27[] = {"treble_split_policy","plat_vendor_sepolicy","hwbinder","compat_26.0"};
static const char *const uk_classes_28[] = {"file","dir","process","fd","binder","hwservice_manager","service_manager","property_service","keystore_key"};
static const char *const uk_features_28[] = {"treble_split_policy","compat_26.0","compat_27.0"};
static const char *const uk_classes_29[] = {"file","dir","process","fd","binder","hwservice_manager","service_manager","property_service","keystore_key"};
static const char *const uk_features_29[] = {"treble_split_policy","compat_26.0","compat_27.0","compat_28.0","scoped_storage"};
static const char *const uk_classes_30[] = {"file","dir","process","fd","binder","hwservice_manager","service_manager","property_service","keystore_key"};
static const char *const uk_features_30[] = {"gki_1.0","kmi_freeze","compat_26.0","compat_27.0","compat_28.0","compat_29.0"};
static const char *const uk_classes_31[] = {"file","dir","process","fd","binder","hwservice_manager","service_manager","property_service","keystore2_key"};
static const char *const uk_features_31[] = {"gki_1.0","kmi_freeze","keystore2","compat_26.0","compat_27.0","compat_28.0","compat_29.0","compat_30.0"};
static const char *const uk_classes_32[] = {"file","dir","process","fd","binder","hwservice_manager","service_manager","property_service","keystore2_key"};
static const char *const uk_features_32[] = {"gki_1.0","kmi_freeze","keystore2","compat_26.0","compat_27.0","compat_28.0","compat_29.0","compat_30.0","compat_31.0"};
static const char *const uk_classes_33[] = {"file","dir","process","fd","binder","hwservice_manager","service_manager","property_service","keystore2_key"};
static const char *const uk_features_33[] = {"gki_2.0","kmi_freeze","keystore2","compat_28.0","compat_29.0","compat_30.0","compat_31.0","compat_32.0","33.0_mapping"};
static const char *const uk_classes_34[] = {"file","dir","process","fd","binder","hwservice_manager","service_manager","property_service","keystore2_key"};
static const char *const uk_features_34[] = {"gki_2.0","kmi_freeze","keystore2","compat_29.0","compat_30.0","compat_31.0","compat_32.0","compat_33.0"};
static const char *const uk_classes_35[] = {"file","dir","process","fd","binder","hwservice_manager","service_manager","property_service","keystore2_key"};
static const char *const uk_features_35[] = {"gki_2.0","kmi_freeze","keystore2","16kb_pages_optional","compat_29.0","compat_30.0","compat_31.0","compat_32.0","compat_33.0","compat_34.0","compat_202404"};
static const char *const uk_classes_36[] = {"file","dir","process","fd","binder","hwservice_manager","service_manager","property_service","keystore2_key"};
static const char *const uk_features_36[] = {"gki_2.0","kmi_freeze","keystore2","16kb_gki","compat_29.0","compat_30.0","compat_31.0","compat_32.0","compat_33.0","compat_34.0","compat_202404","compat_202504"};
static const char *const uk_classes_37[] = {"file","dir","process","fd","binder","hwservice_manager","service_manager","property_service","keystore2_key","memfd_file"};
static const char *const uk_features_37[] = {"gki_2.0","kmi_freeze","keystore2","16kb_gki","memfd_class","ebpf_kernel_telemetry","ion_removed","compat_31.0","compat_32.0","compat_33.0","compat_34.0","compat_202404","compat_202504","compat_202604"};
#include <stdint.h>
typedef struct { int api; const char *rel, *kernel, *branch, *sepolicy;
  int gki, policyvers;
  int seccomp_common, seccomp_app, seccomp_system;
  const char *const *classes; int nclasses;
  const char *const *features; int nfeatures;
} uk_profile;
static const uk_profile uk_profiles[] = {
  {26, "8.0 Oreo", "3.18 / 4.4 / 4.9", "common-android-4.4, common-android-4.9", "26.0", 0, 30, 222, -1, -1, uk_classes_26, 9, uk_features_26, 3},
  {27, "8.1 Oreo MR1", "3.18 / 4.4 / 4.9", "common-android-4.4, common-android-4.9", "27.0", 0, 30, 222, -1, -1, uk_classes_27, 9, uk_features_27, 4},
  {28, "9 Pie", "4.4 / 4.9 / 4.14", "common-android-4.9, common-android-4.14", "28.0", 0, 30, 227, -1, -1, uk_classes_28, 9, uk_features_28, 3},
  {29, "10 Q", "4.9 / 4.14 / 4.19", "common-android-4.14, common-android-4.19", "29.0", 0, 31, 228, -1, -1, uk_classes_29, 9, uk_features_29, 5},
  {30, "11 R", "4.14 / 4.19 / 5.4", "common-android-4.19-stable, common-android11-5.4", "30.0", 1, 31, 230, -1, -1, uk_classes_30, 9, uk_features_30, 6},
  {31, "12 S", "5.4 / 5.10", "common-android12-5.4, common-android12-5.10", "31.0", 1, 32, 234, 212, 235, uk_classes_31, 9, uk_features_31, 8},
  {32, "12L S_V2", "5.4 / 5.10", "common-android12-5.10", "32.0", 1, 32, 234, 212, 235, uk_classes_32, 9, uk_features_32, 9},
  {33, "13 T", "5.10 / 5.15", "common-android13-5.10, common-android13-5.15", "33.0", 1, 32, 236, 214, 236, uk_classes_33, 9, uk_features_33, 9},
  {34, "14 U", "5.15 / 6.1", "common-android14-5.15, common-android14-6.1", "34.0", 1, 33, 235, 214, 235, uk_classes_34, 9, uk_features_34, 8},
  {35, "15 V", "6.1 / 6.6", "common-android14-6.1, common-android15-6.6", "202404", 1, 33, 237, 216, 237, uk_classes_35, 9, uk_features_35, 11},
  {36, "16 B", "6.12", "common-android16-6.12", "202504", 1, 33, 241, 220, 241, uk_classes_36, 9, uk_features_36, 12},
  {37, "17", "6.18", "common-android17-6.18", "202604", 1, 33, 248, 227, 248, uk_classes_37, 10, uk_features_37, 14},
};
static const int uk_nprofiles = (int)(sizeof(uk_profiles)/sizeof(uk_profiles[0]));
static const uk_profile *uk_profile_by_api(int api) {
  int i; for (i = 0; i < uk_nprofiles; i++) if (uk_profiles[i].api == api) return &uk_profiles[i];
  return (const uk_profile *)0;
}
/* ---- 第十八阶段 seccomp 分类表 (数据驱动, 勿手改) ----
 * 来源: tools/seccomp_data.json (batch-008 修正版放行集 +
 * batch-010 号表 + batch-012 clone 修正 + batch-024 priority);
 * 生成器 tools/seccomp_classify.py emit_c, 经 gen_profiles.py
 * 写入本文件。四元组为派生分解: (base-block)|allow==allowed
 * 逐 (api x arch) 精确成立, 原始四文件归属未逐行核对不冒充。
 * host 转发恒用 app 表; rseq/io_uring 等 never-forward 家族
 * 模拟层 ENOSYS 绝不转发; x86 旧调用翻译; statx 自 api30
 * (Android 11) 入名单; clone 全档放行, 参数顺序两架构互换。
 * bionic 名单 Apache-2.0; 号表 GPL-2.0 WITH Linux-syscall-note。 */
#define UK_SC_ARCH_ARM64 0
#define UK_SC_ARCH_X86_64 1
#define UK_SC_FORWARD 0
#define UK_SC_TRANSLATE 1
#define UK_SC_SIM_ENOSYS 2
#define UK_SC_NNAMES 307
#define UK_SC_WORDS 5
#define UK_SC_NAPI 11
static const int uk_sc_apis[UK_SC_NAPI] = {26,27,28,29,30,31,33,34,35,36,37};
static const char *const uk_sc_names[UK_SC_NNAMES] = {
  "accept4","access","acct","add_key","adjtimex","arch_prctl",
  "bind","bpf","brk","cachestat","capget","capset",
  "chdir","chroot","clock_adjtime","clock_getres","clock_gettime","clock_nanosleep",
  "clock_settime","clone","clone3","close","close_range","connect",
  "copy_file_range","delete_module","dup","dup2","dup3","epoll_create1",
  "epoll_ctl","epoll_pwait","epoll_pwait2","eventfd2","execve","execveat",
  "exit","exit_group","faccessat","faccessat2","fadvise64","fallocate",
  "fchdir","fchmod","fchmodat","fchmodat2","fchown","fchownat",
  "fcntl","fdatasync","fgetxattr","finit_module","flistxattr","flock",
  "fork","fremovexattr","fsetxattr","fstat","fstatfs","fsync",
  "ftruncate","futex","get_mempolicy","get_robust_list","getcpu","getcwd",
  "getdents","getdents64","getegid","geteuid","getgid","getgroups",
  "getitimer","getpeername","getpgid","getpid","getppid","getpriority",
  "getrandom","getresgid","getresuid","getrlimit","getrusage","getsid",
  "getsockname","getsockopt","gettid","gettimeofday","getuid","getxattr",
  "getxattrat","init_module","inotify_add_watch","inotify_init1","inotify_rm_watch","io_cancel",
  "io_destroy","io_getevents","io_pgetevents","io_setup","io_submit","io_uring_enter",
  "io_uring_register","io_uring_setup","ioctl","ioprio_get","ioprio_set","kcmp",
  "kexec_file_load","kexec_load","keyctl","kill","landlock_add_rule","landlock_create_ruleset",
  "landlock_restrict_self","lgetxattr","linkat","listen","listmount","listxattr",
  "listxattrat","llistxattr","lremovexattr","lseek","lsetxattr","madvise",
  "mbind","membarrier","memfd_create","memfd_secret","migrate_pages","mincore",
  "mkdirat","mknodat","mlock","mlock2","mlockall","mmap",
  "mount","mount_setattr","move_pages","mprotect","mq_getsetattr","mq_notify",
  "mq_open","mq_timedreceive","mq_timedsend","mq_unlink","mremap","mseal",
  "msgctl","msgget","msgrcv","msgsnd","msync","munlock",
  "munlockall","munmap","name_to_handle_at","nanosleep","newfstatat","open",
  "open_by_handle_at","openat","openat2","perf_event_open","personality","pidfd_getfd",
  "pidfd_open","pidfd_send_signal","pipe2","pivot_root","pkey_alloc","pkey_free",
  "pkey_mprotect","poll","ppoll","prctl","pread64","preadv",
  "preadv2","prlimit64","process_madvise","process_vm_readv","process_vm_writev","pselect6",
  "ptrace","pwrite64","pwritev","pwritev2","quotactl","read",
  "readahead","readlink","readlinkat","readv","reboot","recvfrom",
  "recvmmsg","recvmsg","removexattr","removexattrat","renameat","renameat2",
  "request_key","restart_syscall","rmdir","rseq","rt_sigaction","rt_sigpending",
  "rt_sigprocmask","rt_sigqueueinfo","rt_sigreturn","rt_sigsuspend","rt_sigtimedwait","rt_tgsigqueueinfo",
  "sched_get_priority_max","sched_get_priority_min","sched_getaffinity","sched_getattr","sched_getparam","sched_getscheduler",
  "sched_rr_get_interval","sched_setaffinity","sched_setattr","sched_setparam","sched_setscheduler","sched_yield",
  "seccomp","semctl","semget","semop","sendfile","sendmmsg",
  "sendmsg","sendto","set_mempolicy","set_robust_list","set_tid_address","setdomainname",
  "setfsgid","setfsuid","setgid","setgroups","sethostname","setitimer",
  "setns","setpgid","setpriority","setregid","setresgid","setresuid",
  "setreuid","setrlimit","setsid","setsockopt","settimeofday","setuid",
  "setxattr","setxattrat","shmat","shmctl","shmget","shutdown",
  "sigaltstack","signalfd4","socket","socketpair","splice","stat",
  "statfs","statmount","statx","swapoff","swapon","symlinkat",
  "sync","sync_file_range","syncfs","sysinfo","syslog","tee",
  "tgkill","timer_create","timer_delete","timer_getoverrun","timer_gettime","timer_settime",
  "timerfd_create","timerfd_gettime","timerfd_settime","times","tkill","truncate",
  "umask","umount2","uname","unlinkat","unshare","userfaultfd",
  "utimensat","vfork","vmsplice","wait4","waitid","write",
  "writev",
};
static const int16_t uk_sc_nr_arm64[UK_SC_NNAMES] = {
  242,-1,89,217,171,-1,200,280,214,451,90,91,49,51,266,114,
  113,115,112,220,435,57,436,203,285,106,23,-1,24,20,21,22,
  441,19,221,281,93,94,48,439,223,47,50,52,53,452,55,54,
  25,83,10,273,13,32,-1,16,7,80,44,82,46,98,236,100,
  168,17,-1,61,177,175,176,158,102,205,155,172,173,141,278,150,
  148,163,165,156,204,209,178,169,174,8,464,105,27,26,28,3,
  1,4,292,0,2,426,427,425,29,31,30,272,294,104,219,129,
  445,444,446,9,37,201,458,11,465,12,15,62,6,233,235,283,
  279,447,238,232,34,33,228,284,230,222,40,442,239,226,185,184,
  180,183,182,181,216,462,187,186,188,189,227,229,231,215,264,101,
  79,-1,265,56,437,241,92,438,434,424,59,41,289,290,288,-1,
  73,167,67,69,286,261,440,270,271,72,117,68,70,287,60,63,
  213,-1,78,65,142,207,243,212,14,466,38,276,218,128,-1,293,
  134,136,135,138,139,133,137,240,125,126,123,275,121,120,127,122,
  274,118,119,124,277,191,190,193,71,269,211,206,237,99,96,162,
  152,151,144,159,161,103,268,154,140,143,149,147,145,164,157,208,
  170,146,5,463,196,195,194,210,132,74,198,199,76,-1,43,457,
  291,-1,-1,36,81,84,267,179,116,77,131,107,111,109,108,110,
  85,87,86,153,130,45,166,39,160,35,97,282,88,-1,75,260,
  95,64,66,
};
static const int16_t uk_sc_nr_x86_64[UK_SC_NNAMES] = {
  288,21,163,248,159,158,49,321,12,451,125,126,80,161,305,229,
  228,230,227,56,435,3,436,42,326,176,32,33,292,291,233,281,
  441,290,59,322,60,231,269,439,221,285,81,91,268,452,93,260,
  72,75,193,313,196,73,57,199,190,5,138,74,77,202,239,274,
  309,79,78,217,108,107,104,115,36,52,121,39,110,140,318,120,
  118,97,98,124,51,55,186,96,102,191,464,175,254,294,255,210,
  207,208,333,206,209,426,427,425,16,252,251,312,320,246,250,62,
  445,444,446,192,265,50,458,194,465,195,198,8,189,28,237,324,
  319,447,256,27,258,259,149,325,151,9,165,442,279,10,245,244,
  240,243,242,241,25,462,71,68,70,69,26,150,152,11,303,35,
  262,2,304,257,437,298,135,438,434,424,293,155,330,331,329,7,
  271,157,17,295,327,302,440,310,311,270,101,18,296,328,179,0,
  187,89,267,19,169,45,299,47,197,466,264,316,249,219,84,334,
  13,127,14,129,15,130,128,297,146,147,204,315,143,145,148,203,
  314,142,144,24,317,66,64,65,40,307,46,44,238,273,218,171,
  123,122,106,116,170,38,308,109,141,114,119,117,113,160,112,54,
  164,105,188,463,30,31,29,48,131,289,41,53,275,4,137,457,
  332,-1,-1,266,162,277,306,99,103,276,234,222,226,225,224,223,
  283,287,286,100,200,76,95,166,63,263,272,323,280,58,278,61,
  247,1,20,
};
static const uint64_t uk_sc_allowset[UK_SC_NAPI][2][UK_SC_WORDS] = {
  {{0x3fb7df7ef7affd55ULL,0x3eb887007bffbffbULL,0xffbf0c69bc1027f9ULL,0xffffcf1fff7f0dfdULL,0x0007d7fffff85f87ULL},{0x3fb7df7ef7affd75ULL,0x3eb887007bffbffbULL,0xffbf0c69bc1027f9ULL,0xffffcf1fff7f0dfdULL,0x0007f7fffff85f87ULL}},
  {{0x3fb7df7ef7affd55ULL,0x3eb887007bffbffbULL,0xffbf0c69bc1027f9ULL,0xffffcf1fff7f0dfdULL,0x0007d7fffff85f87ULL},{0x3fb7df7ef7affd75ULL,0x3eb887007bffbffbULL,0xffbf0c69bc1027f9ULL,0xffffcf1fff7f0dfdULL,0x0007f7fffff85f87ULL}},
  {{0x3fb7df7ef5ab9d41ULL,0x3eb8871bf3fffffbULL,0xffbf0c69bc1023f9ULL,0xebe04f1fff7f0dedULL,0x0007d77ffef85f84ULL},{0x3fb7df7ef5ab9d61ULL,0x3eb8871bf3fffffbULL,0xffbf0c69bc1023f9ULL,0xebe04f1fff7f0dedULL,0x0007f77ffef85f84ULL}},
  {{0x3fb7df7ef5ab9d41ULL,0xbeb8871bf3fffffbULL,0xffbf0c69bc1023f9ULL,0xe9e04f1fff7f0dedULL,0x0007d77ffef85f84ULL},{0x3fb7df7ef5ab9d61ULL,0xbeb8871bf3ffffffULL,0xffbf0c6bbc1023f9ULL,0xe9e04f1fff7f0defULL,0x0007f77ffef85f84ULL}},
  {{0x3fb7df7ef5ab9d41ULL,0xbeb8871bf3fffffbULL,0xffbf0d69bc1023f9ULL,0xe9e04f1fff7f0dedULL,0x0007d77ffef95f84ULL},{0x3fb7df7ef5ab9d61ULL,0xbeb8871bf3ffffffULL,0xffbf0d6bbc1023f9ULL,0xe9e04f1fff7f0defULL,0x0007f77ffef95f84ULL}},
  {{0x3fb7df7ef5ab9d41ULL,0xbeb8871bf3fffffbULL,0xffff0fe9bc1023f9ULL,0xe9e04f1fff7f0dedULL,0x0007df7ffef95f84ULL},{0x3fb7df7ef5ab9d61ULL,0xbeb8871bf3ffffffULL,0xffff0febbc1023f9ULL,0xe9e04f1fff7f0defULL,0x0007ff7ffef95f84ULL}},
  {{0x3fb7df7ef5eb9dc1ULL,0xbeb8871bf3fffffbULL,0xffff0fe9bc1023f9ULL,0xe9e04f1fff7f0dedULL,0x0007df7ffef95f84ULL},{0x3fb7df7ef5eb9de1ULL,0xbeb8871bf3ffffffULL,0xffff0febbc1023f9ULL,0xe9e04f1fff7f0defULL,0x0007ff7ffef97f84ULL}},
  {{0x3fb7df7ef5eb9dc1ULL,0xbeb8871bf3fffffbULL,0xffff0fe9bc1023f9ULL,0xe9e04f1fffff2dedULL,0x0007df7ffef95f84ULL},{0x3fb7df7ef5eb9de1ULL,0xbeb8871bf3ffffffULL,0xffff0febbc1023f9ULL,0xe9e04f1fffff2defULL,0x0007ff7ffef97f84ULL}},
  {{0x3fb7df7ff5fb9dc1ULL,0xbeb8871bf3fffffbULL,0xffff0fe9bc1023f9ULL,0xe9e04f1fffff2dedULL,0x0007df7ffef95f84ULL},{0x3fb7df7ff5fb9de1ULL,0xbeb8871bf3ffffffULL,0xffff0febbc1023f9ULL,0xe9e04f1fffff2defULL,0x0007ff7ffef97f84ULL}},
  {{0x3fb7df7ff5fb9dc1ULL,0xbebf871bf3fffffbULL,0xffff0fe9bc3023f9ULL,0xe9e04f1fffff2dedULL,0x0007df7ffef95f84ULL},{0x3fb7df7ff5fb9de1ULL,0xbebf871bf3ffffffULL,0xffff0febbc3023f9ULL,0xe9e04f1fffff2defULL,0x0007ff7ffef97f84ULL}},
  {{0x3fb7fffff5fb9dc1ULL,0xbfbf871bf7fffffbULL,0xffff0ff9bc3023f9ULL,0xe9e04f1fffff2fedULL,0x0007df7ffef95f8cULL},{0x3fb7fffff5fb9de1ULL,0xbfbf871bf7fffffbULL,0xffff0ffbbc3023f9ULL,0xe9e04f1fffff2fefULL,0x0007ff7ffef97f8cULL}},
};
static const uint64_t uk_sc_blockset[UK_SC_NAPI][2][UK_SC_WORDS] = {
  {{0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000060000ULL},{0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000060000ULL}},
  {{0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000060000ULL},{0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000060000ULL}},
  {{0x0000000002046014ULL,0x0000000008000000ULL,0x0000000000000400ULL,0x141f800000000010ULL,0x0000008001060003ULL},{0x0000000002046014ULL,0x0000000008000000ULL,0x0000000000000400ULL,0x141f800000000010ULL,0x0000008001060003ULL}},
  {{0x0000000002046014ULL,0x0000000008000000ULL,0x0000000000000400ULL,0x161f800000000010ULL,0x0000008001060003ULL},{0x0000000002046014ULL,0x0000000008000000ULL,0x0000000000000400ULL,0x161f800000000010ULL,0x0000008001060003ULL}},
  {{0x0000000002046014ULL,0x0000000008000000ULL,0x0000000000000400ULL,0x161f800000000010ULL,0x0000008001060003ULL},{0x0000000002046014ULL,0x0000000008000000ULL,0x0000000000000400ULL,0x161f800000000010ULL,0x0000008001060003ULL}},
  {{0x0000000002046014ULL,0x0000000008000000ULL,0x0000000000000400ULL,0x161f800000000010ULL,0x0000008001060003ULL},{0x0000000002046014ULL,0x0000000008000000ULL,0x0000000000000400ULL,0x161f800000000010ULL,0x0000008001060003ULL}},
  {{0x0000000002046014ULL,0x0000000008000000ULL,0x0000000000000400ULL,0x161f800000000010ULL,0x0000008001060003ULL},{0x0000000002046014ULL,0x0000000008000000ULL,0x0000000000000400ULL,0x161f800000000010ULL,0x0000008001060003ULL}},
  {{0x0000000002046014ULL,0x0000000008000000ULL,0x0000000000000400ULL,0x161f800000000010ULL,0x0000008001060003ULL},{0x0000000002046014ULL,0x0000000008000000ULL,0x0000000000000400ULL,0x161f800000000010ULL,0x0000008001060003ULL}},
  {{0x0000000002046014ULL,0x0000000008000000ULL,0x0000000000000400ULL,0x161f800000000010ULL,0x0000008001060003ULL},{0x0000000002046014ULL,0x0000000008000000ULL,0x0000000000000400ULL,0x161f800000000010ULL,0x0000008001060003ULL}},
  {{0x0000000002046014ULL,0x0000000008000000ULL,0x0000000000000400ULL,0x161f800000000010ULL,0x0000008001060003ULL},{0x0000000002046014ULL,0x0000000008000000ULL,0x0000000000000400ULL,0x161f800000000010ULL,0x0000008001060003ULL}},
  {{0x0000000002046014ULL,0x0000000008000000ULL,0x0000000000000400ULL,0x161f800000000010ULL,0x0000008001060003ULL},{0x0000000002046014ULL,0x0000000008000000ULL,0x0000000000000400ULL,0x161f800000000010ULL,0x0000008001060003ULL}},
};
static const uint64_t uk_sc_allowadd[UK_SC_NAPI][2][UK_SC_WORDS] = {
  {{0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL},{0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL}},
  {{0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL},{0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL}},
  {{0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL},{0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL}},
  {{0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL},{0x0000000000000000ULL,0x0000000000000004ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL}},
  {{0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL},{0x0000000000000000ULL,0x0000000000000004ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL}},
  {{0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL},{0x0000000000000000ULL,0x0000000000000004ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL}},
  {{0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL},{0x0000000000000000ULL,0x0000000000000004ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL}},
  {{0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000400ULL,0x0000000000000000ULL},{0x0000000000000000ULL,0x0000000000000004ULL,0x0000000000000000ULL,0x0000000000000400ULL,0x0000000000000000ULL}},
  {{0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000400ULL,0x0000000000000000ULL},{0x0000000000000000ULL,0x0000000000000004ULL,0x0000000000000000ULL,0x0000000000000400ULL,0x0000000000000000ULL}},
  {{0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000400ULL,0x0000000000000000ULL},{0x0000000000000000ULL,0x0000000000000004ULL,0x0000000000000000ULL,0x0000000000000400ULL,0x0000000000000000ULL}},
  {{0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000400ULL,0x0000000000000000ULL},{0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000400ULL,0x0000000000000000ULL}},
};
static const uint64_t uk_sc_never[UK_SC_WORDS] = {0xc008000000000208ULL,0x404078e400000000ULL,0x0000700443cfd806ULL,0x000030e000009000ULL,0x0000000000008070ULL};
static const uint64_t uk_sc_translate[UK_SC_WORDS] = {0x0040000008000002ULL,0x0000000000000000ULL,0x0000800200000000ULL,0x0000000000004002ULL,0x0000200000000000ULL};
static const int16_t uk_sc_translate_tgt[UK_SC_NNAMES] = {
  -1,38,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
  -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,28,-1,-1,-1,-1,
  -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
  -1,-1,-1,-1,-1,-1,19,-1,-1,-1,-1,-1,-1,-1,-1,-1,
  -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
  -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
  -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
  -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
  -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
  -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
  -1,163,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,176,
  -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
  -1,194,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,297,-1,
  -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
  -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
  -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
  -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
  -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
  -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,19,-1,-1,
  -1,-1,-1,
};
/* priority (batch-024): api>=30 时 [futex, ioctl] 前置快捷
 * 判定, 顺序固定; api<30 无 priority 文件。 */
static const int16_t uk_sc_priority[2] = {61,104};
#if defined(__GNUC__)
#define UK_SC_UNUSED __attribute__((unused))
#else
#define UK_SC_UNUSED
#endif
static UK_SC_UNUSED int uk_sc_name_index(const char *name) {
  int lo = 0, hi = UK_SC_NNAMES - 1;
  if (!name) return -1;
  while (lo <= hi) { int mid = (lo + hi) / 2, c = 0;
    const char *a = name, *b = uk_sc_names[mid];
    while (*a && *a == *b) { a++; b++; }
    c = (int)(unsigned char)*a - (int)(unsigned char)*b;
    if (!c) return mid;
    if (c < 0) hi = mid - 1; else lo = mid + 1; }
  return -1;
}
static UK_SC_UNUSED int uk_sc_api_index(int api) {
  int i; if (api == 32) api = 31; /* 12L 按 12 档保守 */
  for (i = 0; i < UK_SC_NAPI; i++)
    if (uk_sc_apis[i] == api) return i;
  return -1;
}
/* host 转发分类 (恒用 app 表): 返回 UK_SC_*; TRANSLATE 时
 * *tgt_idx 为目标调用字典索引。未知名字/版本保守 ENOSYS。 */
static UK_SC_UNUSED int uk_sc_classify(int api, int arch,
                                      const char *name,
                                      int *tgt_idx) {
  int ni = uk_sc_name_index(name), ai, pi;
  if (tgt_idx) *tgt_idx = -1;
  if (ni < 0 || arch < 0 || arch > 1) return UK_SC_SIM_ENOSYS;
  if (arch == UK_SC_ARCH_X86_64 &&
      (uk_sc_translate[ni / 64] >> (ni % 64)) & 1ULL) {
    if (tgt_idx) *tgt_idx = uk_sc_translate_tgt[ni];
    return UK_SC_TRANSLATE; }
  if ((uk_sc_never[ni / 64] >> (ni % 64)) & 1ULL)
    return UK_SC_SIM_ENOSYS; /* rseq/io_uring 等绝不转发 */
  ai = uk_sc_api_index(api);
  if (ai < 0) return UK_SC_SIM_ENOSYS;
  if (api >= 30) /* priority 前置 (futex, ioctl 顺序) */
    for (pi = 0; pi < 2; pi++)
      if (ni == uk_sc_priority[pi]) return UK_SC_FORWARD;
  return ((uk_sc_allowset[ai][arch][ni / 64] >> (ni % 64))
          & 1ULL) ? UK_SC_FORWARD : UK_SC_SIM_ENOSYS;
}
/* clone 参数顺序互换 (batch-012): x86_64 (flags,stack,
 * parent_tid,child_tid,tls) <-> arm64 (flags,stack,
 * parent_tid,tls,child_tid), 末两位互换, 其余不变。
 * in/out 为 uint64_t[5], 可同址。 */
static UK_SC_UNUSED void uk_sc_clone_args_swap(
    const uint64_t in[5], uint64_t out[5]) {
  uint64_t a3 = in[3], a4 = in[4];
  out[0] = in[0]; out[1] = in[1]; out[2] = in[2];
  out[3] = a4; out[4] = a3;
}
#endif
