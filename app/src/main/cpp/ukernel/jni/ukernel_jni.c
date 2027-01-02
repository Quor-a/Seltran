/* ukernel_jni.c — 把「用户态内核 + AArch64 解释器」封装成 JNI 共享库。
 *
 * 构建 (NDK): ndk-build 用 jni/Android.mk 的 ukernel_jni 模块 (BUILD_SHARED_LIBRARY),
 *   该模块以 -Dmain=ukernel_cli_main 编译本文件, 因此下面的 #include 能直接复用
 *   CLI 内核层的全部 static 实现 (uk_kernel / uk_sys / uk_policy_load / a64_svc /
 *   uk_load_program / uk_vm_run / uk_profiles[]), 而 main 不与 JNI 库冲突。
 * 宿主验证: gcc -shared -fPIC -Dmain=ukernel_cli_main -Itools/jni_stubs ...
 *   + tools/jni_harness.c (mock JNIEnv) 直接调用下面的 JNI 导出函数。
 *
 * 每个 native 方法返回**一个 JSON 字符串**, 避免构造 Java 对象/数组, 也便于
 * 宿主 harness 与契约测试逐字段断言。字段:
 *   ok        true/false
 *   output    syscall write(1/2) 捕获的文本 (uk_set_output_sink 重定向)
 *   trace     可选逐条反汇编 trace (tmpfile 捕获)
 *   steps/exit/err/info/size/entry/disasm/regs/text/count
 *
 * 线程模型: 输出 sink / trace / 策略错误串等为进程级静态, 因此 guest 执行
 * 类 native 入口统一持 uk_jni_lock 串行执行 (可从任意线程调用, 但不并行
 * 跑 guest); 只读快照 (machineCaps/findingExport/profiles) 与 assemble
 * 计算面豁免排队并发执行 (M1 phase19-21/66, 在飞/生命周期口径见分发段);
 * 诊断入口 uk_jni_*_selftest 默认不编入生产 .so, 仅 -DUK_JNI_DIAG 时存在。
 * JNI 纪律 (Android JNI Tips): pending exception 时只调用 Release* 等白名单
 * 函数并返回 NULL 让异常传播; NewStringUTF 前保证文本是 modified UTF-8
 * (guest 任意字节经 jb_json_c 校验/转义, 非法字节 -> U+FFFD)。
 * 教学边界: 不建模真实 syscall、不加载 so 外的策略文件权限检查,
 * 也不支持 jstring 传二进制 (ELF/raw bin 走 runBytes 的 byte[] 形式)。
 */
/* _POSIX_C_SOURCE 必须在任何系统头之前定义, 否则 include 进来的 ukernel.c
 * 里 strtok_r 会被隐式声明成返回 int, 指针截断导致崩溃 (宿主 harness 抓到过)。 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
/* _GNU_SOURCE 同理须在 pthread.h 之前: ukernel.c 的 fork 宿主线程回收用
 * pthread_timedjoin_np (GNU 扩展), ukernel.c 内的定义在 JNI 先行包含
 * pthread.h 时已太晚 (第六阶段集成 security 门禁实测抓到)。 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include <jni.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>
#include <limits.h>
#include <pthread.h>
#include <time.h> /* phase14: 拒绝时间窗单调时钟 */
#include <errno.h> /* phase17: pthread_mutex_timedlock ETIMEDOUT */

#include "../src/ukernel.c"
/* GPU 真驱动 sink 宿主面 (phase18/19): 系统 Vulkan/EGL 转发 +
 * ABI2 DRAW/PRESENT/dmabuf-AHB, dlopen 无头依赖; 真机未验证
 * 不宣称直调成功, 无驱动 probe 如实 absent。 */
#include "../src/uk_gpu_host.inc"
#include "../src/uk_gpu_abi2.h"
#include "../src/uk_gpu_abi2.inc"
#include "../src/uk_gpu_executor.h" /* phase20 执行器注册面 */
#include "../src/uk_gpu_executor.inc"

/* ---------------- JNI 全局串行锁 / pending exception / 上限 ---------------- */
#define UK_JB_MAX        (16u * 1024u * 1024u)  /* 单个 JSON 缓冲硬上限 */
#ifndef UK_JNI_TRACE_MAX
#define UK_JNI_TRACE_MAX (256u * 1024u)         /* trace 回读上限 (字节) */
#endif
#define UK_JNI_INPUT_MAX (16u * 1024u * 1024u)  /* jstring/byte[] 输入上限 */
#define UK_JNI_DISASM_MAX (256u * 1024u)
static pthread_mutex_t uk_jni_lock = PTHREAD_MUTEX_INITIALIZER;
/* phase9: 同线程重入深度。guest 内 dv_host_call 回调 Java 宿主,
 * 宿主再调任一 UkBridge native 时同线程已持 uk_jni_lock
 * (非递归锁) -- 旧面 dispatch_locked 内 jni_enter 自锁死等,
 * guest 与宿主互等永不返回。locked_depth>0 即本线程已在
 * 串行执行内; lifecycle_depth>0 即本线程在 OnLoad/OnUnload
 * 持生命周期锁内 (FindClass 类加载回调重入同理自锁)。
 * uk_jni_dispatch 入口据此显式拒绝重入并计数, 不死锁、
 * 不冒充成功; guest 串行模型不变。 */
static _Thread_local int uk_jni_locked_depth;
static _Thread_local int uk_jni_lifecycle_depth;
/* phase16: 跨线程回调等待账本前置声明 (定义在拒绝时间窗段后,
 * op 以 int 传避免 enum 定义序耦合)。phase17: 返回 0 已获取,
 * 1 回调等待超时拒绝 (未持锁, 调用方不得 release)。 */
static int uk_jni_lock_acquire_tracked(pthread_mutex_t *m, int op);
static void uk_jni_lock_release_tracked(pthread_mutex_t *m);
static void uk_jni_callback_enter(void);
static void uk_jni_callback_exit(void);
#if defined(__GNUC__) || defined(__clang__)
#define UK_MAYBE_UNUSED __attribute__((unused))
#else
#define UK_MAYBE_UNUSED
#endif
/* pending exception 检查: 桩与真 NDK 均有 ExceptionCheck 字段; 空指针防御。 */
static int jni_pending(JNIEnv *env) {
    return env && *env && (*env)->ExceptionCheck &&
           (*env)->ExceptionCheck(env) == JNI_TRUE;
}

/* ---------------- 第四阶段 D: CheckJNI 等价校验层 (batch-62/26) ----------
 * 形状: 逐函数 flags+格式表为单一事实源; 桥实际调用的 JNI 函数全部经
 * cj_* 包装先校验 (pending 白名单 / 本地引用表 / MUTF-8) 再转发真实实现。
 * 本地引用表硬上限 512 (ART kLocalReferenceTableSize 形态): 第 513 个
 * 本地引用为 abort 类违规 —— 本层记录违规并拒绝调用真实函数/返回哨兵,
 * 不冒充成功 (宿主进程不真 abort, 以便测试断言; 偏离登记见测试文件)。
 * 裸 jobject 不直接信任: 入参引用在 dispatch 帧内登记入表 (指针+serial),
 * 返回的新本地引用登记后才交回; 陈旧引用 (serial 不符/已删除) 拒绝。
 * pending 异常不覆盖: 非 ExcepOkay 函数在 pending 时不调用真实 JNI,
 * 不清除/不替换已有 pending; Release 类/ExceptionCheck 等白名单可调用。
 * MUTF-8 严格校验 (NewStringUTF 前): 拒绝非法 start/continuation/截断/
 * overlong (C0 80 例外)/5-6 字节/F5-FF; 接受 4 字节序列与 3 字节代理
 * 编码 (batch-62: ART CheckJNI 宽容形态, 更严即漂移)。 */
#define CJ_CRIT_BAD     0u
#define CJ_CRIT_OKAY    1u
#define CJ_CRIT_GET     2u
#define CJ_CRIT_RELEASE 3u
#define CJ_EXCEP_OKAY   0x4u
#define CJ_RELEASE      0x10u
#define CJ_NULLABLE_UTF 0x20u
#define CJ_INVOCATION   0x100u
#define CJ_FORCE_TRACE  0x8000u
#define CJ_LOCAL_MAX    512u
typedef struct { const char *name; unsigned flags; const char *fmt; } cj_fn;
static const cj_fn cj_table[] = {
    /* 桥实际调用的 7 个 */
    {"ExceptionCheck",        CJ_EXCEP_OKAY|CJ_CRIT_OKAY,    "Z"},
    {"NewStringUTF",          CJ_CRIT_OKAY,                  "U->L"},
    {"GetStringUTFChars",     CJ_CRIT_GET,                   "L->U"},
    {"ReleaseStringUTFChars", CJ_EXCEP_OKAY|CJ_RELEASE|CJ_CRIT_RELEASE, "LU"},
    {"GetArrayLength",        CJ_CRIT_OKAY,                  "L->I"},
    {"GetByteArrayElements",  CJ_CRIT_GET,                   "L->P"},
    {"ReleaseByteArrayElements", CJ_EXCEP_OKAY|CJ_RELEASE|CJ_CRIT_RELEASE, "LPI"},
    /* phase20 设备宿主回调面实际调用 */
    {"GetObjectClass",        CJ_CRIT_OKAY,                  "L->L"},
    {"GetMethodID",           CJ_CRIT_OKAY,                  "LUU->P"},
    {"CallObjectMethod",      CJ_CRIT_OKAY,                  "LP->L"},
    {"NewGlobalRef",          CJ_CRIT_OKAY,                  "L->L"},
    {"DeleteGlobalRef",       CJ_EXCEP_OKAY|CJ_CRIT_OKAY,    "L"},
    {"DeleteLocalRef",        CJ_EXCEP_OKAY|CJ_CRIT_OKAY,    "L"},
    {"ExceptionClear",        CJ_EXCEP_OKAY|CJ_CRIT_OKAY,    "V"},
    /* pending 白名单 (batch-62) */
    {"ExceptionOccurred",     CJ_EXCEP_OKAY|CJ_CRIT_OKAY,    "->L"},
    {"ExceptionDescribe",     CJ_EXCEP_OKAY|CJ_CRIT_OKAY,    "V"},
    {"DeleteWeakGlobalRef",   CJ_EXCEP_OKAY|CJ_CRIT_OKAY,    "L"},
    {"ReleaseStringChars",    CJ_EXCEP_OKAY|CJ_RELEASE|CJ_CRIT_RELEASE, "LP"},
    {"ReleaseBooleanArrayElements", CJ_EXCEP_OKAY|CJ_RELEASE|CJ_CRIT_RELEASE, "LPI"},
    {"ReleaseCharArrayElements",    CJ_EXCEP_OKAY|CJ_RELEASE|CJ_CRIT_RELEASE, "LPI"},
    {"ReleaseShortArrayElements",   CJ_EXCEP_OKAY|CJ_RELEASE|CJ_CRIT_RELEASE, "LPI"},
    {"ReleaseIntArrayElements",     CJ_EXCEP_OKAY|CJ_RELEASE|CJ_CRIT_RELEASE, "LPI"},
    {"ReleaseLongArrayElements",    CJ_EXCEP_OKAY|CJ_RELEASE|CJ_CRIT_RELEASE, "LPI"},
    {"ReleaseFloatArrayElements",   CJ_EXCEP_OKAY|CJ_RELEASE|CJ_CRIT_RELEASE, "LPI"},
    {"ReleaseDoubleArrayElements",  CJ_EXCEP_OKAY|CJ_RELEASE|CJ_CRIT_RELEASE, "LPI"},
    {"ReleaseStringCritical", CJ_EXCEP_OKAY|CJ_RELEASE|CJ_CRIT_RELEASE, "LP"},
    {"ReleasePrimitiveArrayCritical", CJ_EXCEP_OKAY|CJ_RELEASE|CJ_CRIT_RELEASE, "LPI"},
    {"MonitorExit",           CJ_EXCEP_OKAY|CJ_CRIT_OKAY,    "L->I"},
    /* 非白名单常用函数 (MonitorEnter 不在白名单, 与 Exit 不对称) */
    {"MonitorEnter",          CJ_CRIT_OKAY,                  "L->I"},
    {"FindClass",             CJ_CRIT_OKAY,                  "U->L"},
    {"Throw",                 CJ_CRIT_OKAY,                  "L->I"},
    {"ThrowNew",              CJ_CRIT_OKAY|CJ_NULLABLE_UTF,  "LU->I"},
    {"EnsureLocalCapacity",   CJ_CRIT_OKAY,                  "I->I"},
    {"PushLocalFrame",        CJ_CRIT_OKAY,                  "I->I"},
    {"PopLocalFrame",         CJ_CRIT_OKAY,                  "L->L"},
    {"NewLocalRef",           CJ_CRIT_OKAY,                  "L->L"},
    {"NewWeakGlobalRef",      CJ_CRIT_OKAY,                  "L->L"},
    {"RegisterNatives",       CJ_CRIT_OKAY,                  "LPI->I"},
    {"GetStringLength",       CJ_CRIT_OKAY,                  "L->I"},
    {"GetStringUTFLength",    CJ_CRIT_OKAY,                  "L->I"},
    {"GetStringChars",        CJ_CRIT_GET,                   "L->P"},
    {"GetStringCritical",     CJ_CRIT_GET,                   "L->P"},
    {"GetPrimitiveArrayCritical", CJ_CRIT_GET,               "L->P"},
    {"GetVersion",            CJ_CRIT_OKAY|CJ_INVOCATION,    "->I"},
    {"DestroyJavaVM",         CJ_INVOCATION,                 "->I"},
    {"AttachCurrentThread",   CJ_INVOCATION,                 "P->I"},
    {"DetachCurrentThread",   CJ_INVOCATION,                 "->I"},
    {"GetEnv",                CJ_INVOCATION,                 "PI->I"},
};
static const cj_fn *cj_lookup(const char *name) {
    size_t i;
    for (i = 0; i < sizeof(cj_table) / sizeof(cj_table[0]); i++)
        if (!strcmp(cj_table[i].name, name)) return &cj_table[i];
    return NULL;
}
/* pending 时是否允许调用: 仅 ExcepOkay 组; 未登记函数一律不允许。 */
static int cj_allowed(const char *name, int pending) {
    const cj_fn *f = cj_lookup(name);
    if (!f) return 0;
    return !pending || (f->flags & CJ_EXCEP_OKAY) != 0;
}
/* 本地引用表: 指针+serial; 帧栈以 base 计数实现。
 * M1 phase66: 表/count/serial 改线程本地 -- JNI 本地引用本
 * 为线程作用域, 旧进程全局表靠 dispatch 串行才不互踩;
 * assemble 计算豁免与既有只读豁免并发执行时全局表帧
 * base/count 会互相截断。违规计数进程级原子增, 最近违规
 * 串叶锁保护 (只 snprintf, 不嵌套任何分发锁等待)。 */
typedef struct { void *ref; uint32_t serial; } cj_slot;
static _Thread_local cj_slot cj_locals[CJ_LOCAL_MAX];
static _Thread_local unsigned cj_local_count;
static _Thread_local uint32_t cj_next_serial = 1;
static unsigned cj_violations;          /* abort 类违规计数 */
static char cj_last_violation[160];
static pthread_mutex_t cj_violation_lock = PTHREAD_MUTEX_INITIALIZER;
static void cj_violate(const char *what) {
#if defined(__GNUC__) || defined(__clang__)
    __atomic_add_fetch(&cj_violations, 1, __ATOMIC_RELAXED);
#else
    cj_violations++;
#endif
    pthread_mutex_lock(&cj_violation_lock);
    snprintf(cj_last_violation, sizeof(cj_last_violation), "%s", what);
    pthread_mutex_unlock(&cj_violation_lock);
}
static int cj_ref_find(const void *ref) {
    unsigned i;
    if (!ref) return -1;
    for (i = 0; i < cj_local_count; i++)
        if (cj_locals[i].ref == ref) return (int)i;
    return -1;
}
#ifdef UK_JNI_DIAG
static uint32_t cj_ref_serial(const void *ref) {
    int i = cj_ref_find(ref);
    return i < 0 ? 0 : cj_locals[i].serial;
}
static int cj_ref_lookup_serial(const void *ref, uint32_t serial) {
    int i = cj_ref_find(ref);
    return i >= 0 && cj_locals[i].serial == serial;
}
#endif
/* 登记本地引用: 已在表返回既有 serial; 表满 (512) 为 abort 类违规返回 0。 */
static uint32_t cj_ref_register(void *ref) {
    int i;
    if (!ref) return 0;
    i = cj_ref_find(ref);
    if (i >= 0) return cj_locals[i].serial;
    if (cj_local_count >= CJ_LOCAL_MAX) {
        cj_violate("local reference table overflow (512)");
        return 0;
    }
    cj_locals[cj_local_count].ref = ref;
    cj_locals[cj_local_count].serial = cj_next_serial++;
    return cj_locals[cj_local_count++].serial;
}
#ifdef UK_JNI_DIAG
static int cj_ref_delete(void *ref) {   /* DeleteLocalRef 模型 */
    int i = cj_ref_find(ref);
    if (i < 0) { cj_violate("DeleteLocalRef stale/unknown ref"); return -1; }
    cj_locals[i] = cj_locals[--cj_local_count];
    return 0;
}
#endif
static unsigned cj_frame_begin(void) { return cj_local_count; }
static void cj_frame_end(unsigned base) {
    if (base <= cj_local_count) cj_local_count = base;
}
/* MUTF-8 严格校验: 合法返回 -1, 非法返回首个坏字节偏移。 */
static long cj_mutf8_check(const char *s) {
    const unsigned char *p = (const unsigned char *)s;
    size_t i = 0;
    if (!s) return 0;
    while (p[i]) {
        unsigned char c = p[i], lo = 0x80, hi = 0xbf;
        size_t len, k;
        if (c < 0x80) { i++; continue; }
        if (c == 0xc0 && p[i + 1] == 0x80) { i += 2; continue; } /* 内嵌 NUL */
        if (c >= 0xc2 && c <= 0xdf) len = 2;
        else if (c >= 0xe0 && c <= 0xef) {
            len = 3;
            if (c == 0xe0) lo = 0xa0;          /* overlong 拒绝; ED 代理编码接受 */
        } else if (c >= 0xf0 && c <= 0xf4) {
            len = 4;                            /* ART 宽容: 4 字节接受 */
            if (c == 0xf0) lo = 0x90;
            if (c == 0xf4) hi = 0x8f;
        } else return (long)i;                  /* C0/C1/F5-FF/裸 continuation */
        if (!p[i + 1] || p[i + 1] < lo || p[i + 1] > hi) return (long)i;
        for (k = 2; k < len; k++)
            if ((p[i + k] & 0xc0) != 0x80) return (long)i;
        i += len;
    }
    return -1;
}
/* ---- 桥实际调用的 7 个函数的校验包装 (先校验, 后转发) ---- */
static int cj_pending_gate(JNIEnv *env, const char *name) {
    if (jni_pending(env) && !cj_allowed(name, 1)) {
        cj_violate("JNI call with pending exception (not ExcepOkay)");
        return -1;
    }
    return 0;
}
static jstring cj_NewStringUTF(JNIEnv *env, const char *s) {
    jstring r;
    if (!env || !*env || !(*env)->NewStringUTF) { cj_violate("NewStringUTF no env"); return NULL; }
    if (cj_pending_gate(env, "NewStringUTF")) return NULL;  /* 不覆盖 pending */
    if (cj_mutf8_check(s) >= 0) { cj_violate("NewStringUTF invalid MUTF-8"); return NULL; }
    if (cj_local_count >= CJ_LOCAL_MAX) {
        cj_violate("local reference table overflow (512)");
        return NULL;
    }
    r = (*env)->NewStringUTF(env, s);
    if (r && !cj_ref_register((void *)r)) return NULL;
    return r;
}
static const char *cj_GetStringUTFChars(JNIEnv *env, jstring s) {
    if (!env || !*env || !(*env)->GetStringUTFChars) { cj_violate("GetStringUTFChars no env"); return NULL; }
    if (cj_pending_gate(env, "GetStringUTFChars")) return NULL;
    if (cj_ref_find((const void *)s) < 0) { cj_violate("GetStringUTFChars unknown/stale ref"); return NULL; }
    return (*env)->GetStringUTFChars(env, s, NULL);
}
static void cj_ReleaseStringUTFChars(JNIEnv *env, jstring s, const char *p) {
    if (!env || !*env || !(*env)->ReleaseStringUTFChars) { cj_violate("ReleaseStringUTFChars no env"); return; }
    if (cj_ref_find((const void *)s) < 0) { cj_violate("ReleaseStringUTFChars unknown/stale ref"); return; }
    (*env)->ReleaseStringUTFChars(env, s, p);   /* ExcepOkay: pending 可调 */
}
static jsize cj_GetArrayLength(JNIEnv *env, jbyteArray a) {
    if (!env || !*env || !(*env)->GetArrayLength) { cj_violate("GetArrayLength no env"); return -1; }
    if (cj_pending_gate(env, "GetArrayLength")) return -1;
    if (cj_ref_find((const void *)a) < 0) { cj_violate("GetArrayLength unknown/stale ref"); return -1; }
    return (*env)->GetArrayLength(env, a);
}
static jbyte *cj_GetByteArrayElements(JNIEnv *env, jbyteArray a) {
    if (!env || !*env || !(*env)->GetByteArrayElements) { cj_violate("GetByteArrayElements no env"); return NULL; }
    if (cj_pending_gate(env, "GetByteArrayElements")) return NULL;
    if (cj_ref_find((const void *)a) < 0) { cj_violate("GetByteArrayElements unknown/stale ref"); return NULL; }
    return (*env)->GetByteArrayElements(env, a, NULL);
}
static void cj_ReleaseByteArrayElements(JNIEnv *env, jbyteArray a, jbyte *p, jint mode) {
    if (!env || !*env || !(*env)->ReleaseByteArrayElements) { cj_violate("ReleaseByteArrayElements no env"); return; }
    if (cj_ref_find((const void *)a) < 0) { cj_violate("ReleaseByteArrayElements unknown/stale ref"); return; }
    (*env)->ReleaseByteArrayElements(env, a, p, mode);  /* ExcepOkay */
}

/* phase20 设备宿主回调面校验包装: pending 非白名单不调真实 JNI;
 * 返回的本地引用登记入表, 全局引用不入本地表 (生命周期归注册面)。 */
static jclass cj_GetObjectClass(JNIEnv *env, jobject o) {
    jclass r;
    if (!env || !*env || !(*env)->GetObjectClass) { cj_violate("GetObjectClass no env"); return NULL; }
    if (cj_pending_gate(env, "GetObjectClass")) return NULL;
    r = (*env)->GetObjectClass(env, o);
    if (r && !cj_ref_register((void *)r)) return NULL;
    return r;
}
static jmethodID cj_GetMethodID(JNIEnv *env, jclass c, const char *n, const char *sig) {
    if (!env || !*env || !(*env)->GetMethodID) { cj_violate("GetMethodID no env"); return NULL; }
    if (cj_pending_gate(env, "GetMethodID")) return NULL;
    return (*env)->GetMethodID(env, c, n, sig);
}
static jobject cj_CallObjectMethod(JNIEnv *env, jobject o, jmethodID m, jstring arg) {
    jobject r;
    if (!env || !*env || !(*env)->CallObjectMethod) { cj_violate("CallObjectMethod no env"); return NULL; }
    if (cj_pending_gate(env, "CallObjectMethod")) return NULL;
    r = (*env)->CallObjectMethod(env, o, m, arg);
    if (r && !cj_ref_register((void *)r)) return NULL;
    return r;
}
static jobject cj_NewGlobalRef(JNIEnv *env, jobject o) {
    if (!env || !*env || !(*env)->NewGlobalRef) { cj_violate("NewGlobalRef no env"); return NULL; }
    if (cj_pending_gate(env, "NewGlobalRef")) return NULL;
    return (*env)->NewGlobalRef(env, o);
}
static void cj_DeleteGlobalRef(JNIEnv *env, jobject o) {
    if (!env || !*env || !(*env)->DeleteGlobalRef || !o) return;
    (*env)->DeleteGlobalRef(env, o);   /* ExcepOkay */
}
static void cj_DeleteLocalRef(JNIEnv *env, jobject o) {
    if (!env || !*env || !(*env)->DeleteLocalRef || !o) return;
    (*env)->DeleteLocalRef(env, o);    /* ExcepOkay */
}
static void cj_ExceptionClear(JNIEnv *env) {
    if (!env || !*env || !(*env)->ExceptionClear) return;
    (*env)->ExceptionClear(env);       /* ExcepOkay */
}
static jobject cj_NewLocalRef(JNIEnv *env, jobject o) {
    if (!env || !*env || !(*env)->NewLocalRef) { cj_violate("NewLocalRef no env"); return NULL; }
    if (cj_pending_gate(env, "NewLocalRef")) return NULL;
    return (*env)->NewLocalRef(env, o);
}
static jobject cj_ExceptionOccurred(JNIEnv *env) {
    if (!env || !*env || !(*env)->ExceptionOccurred) return NULL;
    return (*env)->ExceptionOccurred(env); /* ExcepOkay, 新本地引用 */
}
static jint cj_Throw(JNIEnv *env, jobject exc) {
    if (!env || !*env || !(*env)->Throw) { cj_violate("Throw no env"); return -1; }
    if (cj_pending_gate(env, "Throw")) return -1;
    return (*env)->Throw(env, exc);
}

/* phase10: 分发拒绝异常面。phase8 卸载拒绝/phase9 同线程重入
 * 拒绝此前只回 NULL, 宿主无法区分拒绝原因与其它 NULL 失败
 * (pending/本地表满/未知 op)。现拒绝时抛
 * IllegalStateException (消息区分 reentrant/unloading),
 * 宿主可 catch 判形; 账本 thrown/throw_failed 经 machineCaps
 * 回传。抛失败 (无 env/FindClass/ThrowNew 缺失/类找不到/
 * ThrowNew 非零) 不冒充已抛: 清掉 FindClass/ThrowNew 留下
 * 的 pending 不污染外层, 计数 throw_failed, 仍回 NULL。
 * FindClass 可能触发类加载回调再重入分发再抛 -- 线程本地
 * 抛守卫防递归抛链, 嵌套抛直接计 throw_failed 回 NULL。 */
/* M1 phase41: dispatch_rejected 五计数 64 位拓宽 (phase40
 * 登记余项普查)。reentrant/unloading/lock_timeout 三原因
 * 计数与拒绝序号 seq/by_op 分账同量级对账 (三者之和应
 * 等于 last seq), thrown/throw_failed 与拒绝笔数同量级;
 * 旧 int 达 INT_MAX 回绕为负对账失效。现五计数拓宽
 * long long, 饱和增达 LLONG_MAX 停驻不回绕, 后续同槽
 * 拒绝单计 dispatch_rejected_overflows (int 饱和, 不冒充
 * 拒绝笔数); machineCaps 五字段改 load_ll 并新增
 * jni_dispatch_rejected_overflows。 */
static long long uk_jni_dispatch_rejected_thrown; /* M1 phase41 */
static long long uk_jni_dispatch_rejected_throw_failed; /* M1 phase41 */
static int uk_jni_dispatch_rejected_overflows; /* M1 phase41 */
/* M1 phase41: dispatch_rejected 计数饱和增 (同 phase40 口径) */
static void uk_jni_dispatch_count_inc(long long *slot) {
#if defined(__GNUC__) || defined(__clang__)
    long long cur = __atomic_load_n(slot, __ATOMIC_RELAXED);
    for (;;) {
        if (cur >= LLONG_MAX) {
            int ov = __atomic_load_n(
                &uk_jni_dispatch_rejected_overflows,
                __ATOMIC_RELAXED);
            while (ov < INT_MAX &&
                   !__atomic_compare_exchange_n(
                       &uk_jni_dispatch_rejected_overflows,
                       &ov, ov + 1, 1,
                       __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
            }
            return;
        }
        if (__atomic_compare_exchange_n(slot, &cur, cur + 1, 1,
                                        __ATOMIC_RELAXED,
                                        __ATOMIC_RELAXED))
            return;
    }
#else
    if (*slot >= LLONG_MAX) {
        if (uk_jni_dispatch_rejected_overflows < INT_MAX)
            uk_jni_dispatch_rejected_overflows++;
        return;
    }
    (*slot)++;
#endif
}
static _Thread_local int uk_jni_throwing_rejected;
static void uk_jni_throw_rejected(JNIEnv *env, const char *msg) {
    jclass cls;
    if (!env || !*env || jni_pending(env) ||
        uk_jni_throwing_rejected > 0 ||
        !(*env)->FindClass || !(*env)->ThrowNew) {
        uk_jni_dispatch_count_inc( /* M1 phase41 */
            &uk_jni_dispatch_rejected_throw_failed);
        return;
    }
    uk_jni_throwing_rejected++;
    cls = (*env)->FindClass(env, "java/lang/IllegalStateException");
    if (!cls) {
        if ((*env)->ExceptionClear) (*env)->ExceptionClear(env);
        uk_jni_dispatch_count_inc( /* M1 phase41 */
            &uk_jni_dispatch_rejected_throw_failed);
        uk_jni_throwing_rejected--;
        return;
    }
    if ((*env)->ThrowNew(env, cls, msg) != 0) {
        if ((*env)->ExceptionClear) (*env)->ExceptionClear(env);
        uk_jni_dispatch_count_inc( /* M1 phase41 */
            &uk_jni_dispatch_rejected_throw_failed);
    } else {
        uk_jni_dispatch_count_inc( /* M1 phase41 */
            &uk_jni_dispatch_rejected_thrown);
    }
    if ((*env)->DeleteLocalRef) (*env)->DeleteLocalRef(env, cls);
    uk_jni_throwing_rejected--;
}

/* ---------------- 动态字符串 / JSON ---------------- */
#ifdef UK_WITH_RUST_UKP
/* 阶段 3 第一步: JSON 文本构建层走 Rust; 结构逐字段同布局, p 仍由 C 分配器拥有。 */
#include "../rust/include/ukernel_rust_poc.h"
typedef struct UkRsJbuf jbuf;
#else
typedef struct { char *p; size_t n, cap; } jbuf;
#endif
/* ---------------- 阶段 3 第一步: jbuf 层 C/Rust 切换 ---------------- */
#ifdef UK_WITH_RUST_UKP
#define JB_FMT_PUT(b,s,n) uk_rs_jb_put(b,s,n)
static void jb_need(jbuf *b, size_t extra) { (void)uk_rs_jb_need(b, extra); }
static void jb_put(jbuf *b, const char *s, size_t n) { (void)uk_rs_jb_put(b, s, n); }
static void jb_puts(jbuf *b, const char *s) { (void)uk_rs_jb_puts(b, s); }
static void jb_str(jbuf *b, const char *key, const char *s, size_t n, int comma) {
    (void)uk_rs_jb_str(b, key, s, n, comma);
}
static void jb_cstr(jbuf *b, const char *key, const char *s, int comma) {
    (void)uk_rs_jb_cstr(b, key, s, comma);
}
static void jb_bool(jbuf *b, const char *key, int v, int comma) {
    (void)uk_rs_jb_bool(b, key, v, comma);
}
static void jb_num(jbuf *b, const char *key, unsigned long long v, int comma) {
    (void)uk_rs_jb_num(b, key, (uint64_t)v, comma);
}
#else
#define JB_FMT_PUT(b,s,n) jb_put_c(b,s,n)
#define jb_need(b,e) jb_need_c(b,e)
#define jb_put(b,s,n) jb_put_c(b,s,n)
#define jb_puts(b,s) jb_puts_c(b,s)
#define jb_str(b,k,s,n,c) jb_str_c(b,k,s,n,c)
#define jb_cstr(b,k,s,c) jb_cstr_c(b,k,s,c)
#define jb_bool(b,k,v,c) jb_bool_c(b,k,v,c)
#define jb_num(b,k,v,c) jb_num_c(b,k,v,c)
#endif

/* jbuf 失败哨兵: cap==SIZE_MAX 表示溢出/OOM/超上限, 后续追加全部 no-op,
 * jb_return 据此返回明确的 oom 错误 JSON, 不再静默截断后冒充成功。
 * (jbuf 布局与 Rust UkRsJbuf 逐字段一致, 故用哨兵而非新增字段。) */
#define JB_FAILED(b) ((b)->cap == (size_t)-1)
static UK_MAYBE_UNUSED void jb_need_c(jbuf *b, size_t extra) {
    size_t want, c; char *p;
    if (JB_FAILED(b)) return;
    if (b->n > UK_JB_MAX || extra > UK_JB_MAX - b->n) { b->cap = (size_t)-1; return; }
    want = b->n + extra + 1;                 /* 已证 want <= UK_JB_MAX+1, 不溢出 */
    if (want <= b->cap) return;
    c = b->cap ? b->cap : 256;
    while (c < want) {
        if (c > (UK_JB_MAX + 1) / 2) { c = want; break; }
        c *= 2;
    }
    p = (char *)realloc(b->p, c);
    if (!p) { b->cap = (size_t)-1; return; } /* OOM: 保留旧 p 供 free, 标记失败 */
    b->p = p; b->cap = c;
}
static void jb_put_c(jbuf *b, const char *s, size_t n) {
    if (!s || JB_FAILED(b)) return;
    jb_need_c(b, n);
    if (JB_FAILED(b) || !b->p || n > b->cap - b->n - 1) return;
    memcpy(b->p + b->n, s, n); b->n += n; b->p[b->n] = 0;
}
static UK_MAYBE_UNUSED void jb_puts_c(jbuf *b, const char *s) {
    if (s) jb_put_c(b, s, strlen(s));
}
/* 变参格式化: 先 vsnprintf 测长, 超 512 堆分配, 不再静默截断。 */
static void jb_vfmt(jbuf *b, const char *fmt, va_list ap, int rust) {
    char t[512]; va_list aq; int need;
    va_copy(aq, ap);
    need = vsnprintf(t, sizeof(t), fmt, aq); va_end(aq);
    if (need < 0) { if (!JB_FAILED(b)) b->cap = (size_t)-1; return; }
    if ((size_t)need < sizeof(t)) {
        if (rust) JB_FMT_PUT(b, t, (size_t)need); else jb_put_c(b, t, (size_t)need);
        return;
    }
    { char *p = (char *)malloc((size_t)need + 1);
      if (!p) { if (!JB_FAILED(b)) b->cap = (size_t)-1; return; }
      vsnprintf(p, (size_t)need + 1, fmt, ap);
      if (rust) JB_FMT_PUT(b, p, (size_t)need); else jb_put_c(b, p, (size_t)need);
      free(p); }
}
/* 纯 C 裁判链专用: 变参格式化后直接交给 jb_put_c, 不碰 Rust。 */
static void jb_fmt_c(jbuf *b, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); jb_vfmt(b, fmt, ap, 0); va_end(ap);
}
static void jb_fmt(jbuf *b, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); jb_vfmt(b, fmt, ap, 1); va_end(ap);
}
/* JSON 字符串内容转义 (不含两端引号), 且保证结果是合法 modified UTF-8:
 * 控制字符 \u00XX; 合法 2/3 字节 UTF-8 原样保留 (与 modified UTF-8 一致);
 * 合法 4 字节序列改写为 JSON 代理对 \uXXXX\uXXXX (modified UTF-8 不接受
 * 标准 4 字节形式); 非法/截断/overlong/代理码点字节逐个替换为 U+FFFD。
 * 这样 guest 任意字节都不会让 NewStringUTF 收到非法 modified UTF-8。 */
static void jb_json_c(jbuf *b, const char *s, size_t n) {
    size_t i = 0;
    if (!s) return;
    while (i < n) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x80) {
            switch (c) {
            case '"': jb_put_c(b, "\\\"", 2); break;
            case '\\': jb_put_c(b, "\\\\", 2); break;
            case '\n': jb_put_c(b, "\\n", 2); break;
            case '\r': jb_put_c(b, "\\r", 2); break;
            case '\t': jb_put_c(b, "\\t", 2); break;
            default:
                if (c < 0x20) jb_fmt_c(b, "\\u%04x", (unsigned)c);
                else jb_put_c(b, (const char *)&c, 1);
            }
            i++; continue;
        }
        { size_t len = 0; uint32_t cp = 0; unsigned char lo = 0x80, hi = 0xbf;
          if (c >= 0xc2 && c <= 0xdf) { len = 2; cp = c & 0x1f; }
          else if (c >= 0xe0 && c <= 0xef) {
              len = 3; cp = c & 0x0f;
              if (c == 0xe0) lo = 0xa0;        /* 拒绝 overlong */
              if (c == 0xed) hi = 0x9f;        /* 拒绝 U+D800..DFFF */
          } else if (c >= 0xf0 && c <= 0xf4) {
              len = 4; cp = c & 0x07;
              if (c == 0xf0) lo = 0x90;        /* 拒绝 overlong */
              if (c == 0xf4) hi = 0x8f;        /* 拒绝 > U+10FFFF */
          }
          if (!len || i + len > n ||
              (unsigned char)s[i+1] < lo || (unsigned char)s[i+1] > hi ||
              (len > 2 && ((unsigned char)s[i+2] & 0xc0) != 0x80) ||
              (len > 3 && ((unsigned char)s[i+3] & 0xc0) != 0x80)) {
              jb_put_c(b, "\\ufffd", 6); i++; continue;
          }
          cp = (cp << 6) | ((unsigned char)s[i+1] & 0x3f);
          if (len > 2) cp = (cp << 6) | ((unsigned char)s[i+2] & 0x3f);
          if (len > 3) cp = (cp << 6) | ((unsigned char)s[i+3] & 0x3f);
          if (len == 4) {
              uint32_t v = cp - 0x10000;
              jb_fmt_c(b, "\\u%04x\\u%04x",
                       (unsigned)(0xd800 + (v >> 10)),
                       (unsigned)(0xdc00 + (v & 0x3ff)));
          } else {
              jb_put_c(b, s + i, len);
          }
          i += len; }
    }
}
static void jb_str_c(jbuf *b, const char *key, const char *s, size_t n, int comma) {
    jb_fmt_c(b, "\"%s\":\"", key); jb_json_c(b, s, n);
    jb_put_c(b, comma ? "\"," : "\"", comma ? 2 : 1);
}
static void jb_cstr_c(jbuf *b, const char *key, const char *s, int comma) {
    jb_str_c(b, key, s, s ? strlen(s) : 0, comma);
}
static UK_MAYBE_UNUSED void jb_bool_c(jbuf *b, const char *key, int v, int comma) {
    jb_fmt_c(b, "\"%s\":%s%s", key, v ? "true" : "false", comma ? "," : "");
}
static void jb_num_c(jbuf *b, const char *key, unsigned long long v, int comma) {
    jb_fmt_c(b, "\"%s\":%llu%s", key, v, comma ? "," : "");
}
static jstring jb_return(JNIEnv *env, jbuf *b) {
    jstring r; const char *s;
    if (jni_pending(env)) { free(b->p); return NULL; } /* pending 时禁调 NewStringUTF */
    if (!JB_FAILED(b) && !b->p) { jb_need(b, 1); if (b->p && !JB_FAILED(b)) b->p[0] = 0; }
    s = (JB_FAILED(b) || !b->p) ? "{\"ok\":false,\"err\":\"oom or output too large\"}"
                                : b->p;
    r = cj_NewStringUTF(env, s);   /* CheckJNI 校验后转发; 失败 NULL+pending 原样传播 */
    free(b->p);
    return r;
}
static jstring jb_err(JNIEnv *env, const char *msg) {
    jbuf b; memset(&b, 0, sizeof(b));
#ifdef UK_WITH_RUST_UKP
    uk_rs_jb_err_body(&b, msg);
#else
    jb_put(&b, "{", 1); jb_bool(&b, "ok", 0, 1); jb_cstr(&b, "err", msg, 0); jb_put(&b, "}", 1);
#endif
    return jb_return(env, &b);
}
/* NATIVE-STATS-FIX5: 定义在 exec 面 (jb_chan_stats_fields 后),
 * dispatch/terminal 早期失败面先声明。 */
static jstring jb_err_not_executed_req(JNIEnv *env, const char *msg,
                                       int requested);

/* ---------------- 输出捕获 ---------------- */
#define UK_JNI_OUTMAX 65536
/* 纯 C 裁判链 (dispatcher 对拍用, 不参与混合业务路径)。
 * g_out 只在 uk_jni_lock 持有期间被 sink/读取触碰 (native 入口统一加锁)。 */
static jbuf g_out;
static UK_MAYBE_UNUSED void jni_sink_c(void *opaque, int fd, const char *s, size_t n) {
    (void)opaque; (void)fd;
    if (!s || g_out.n >= UK_JNI_OUTMAX) return;
    if (n > UK_JNI_OUTMAX - g_out.n) n = UK_JNI_OUTMAX - g_out.n;
    jb_put_c(&g_out, s, n);
}
static UK_MAYBE_UNUSED void jni_capture_reset_c(void) {
    free(g_out.p); memset(&g_out, 0, sizeof(g_out));
}
#ifndef UK_WITH_RUST_UKP
static void jni_capture_begin_c(void) {
    jni_capture_reset_c();
    uk_set_output_sink(jni_sink_c, NULL);
}
#endif
static void jni_capture_end(void) { uk_set_output_sink(NULL, NULL); }
/* trace 回读封顶: 本次最多追加 UK_JNI_TRACE_MAX 字节, 不再整文件读入内存。 */
static UK_MAYBE_UNUSED void jb_read_file_c(jbuf *b, FILE *f) {
    char t[1024]; size_t n, left = UK_JNI_TRACE_MAX;
    if (!f) return;
    rewind(f);
    while (left > 0 &&
           (n = fread(t, 1, left < sizeof(t) ? left : sizeof(t), f)) > 0) {
        jb_put_c(b, t, n); left -= n;
    }
}
/* 阶段 3 第二步: 混合业务路径的 g_out / sink 截断 / 文件读取走 Rust。
 * uk_rs_jni_sink 的类型与 uk_set_output_sink 的回调签名逐字段一致。 */
#ifdef UK_WITH_RUST_UKP
extern void uk_rs_jni_sink(void *, int, const char *, size_t);
static void jni_capture_begin(void) {
    uk_rs_jni_capture_begin();
    uk_set_output_sink(uk_rs_jni_sink, NULL);
}
static void jb_read_file(jbuf *b, FILE *f) { (void)uk_rs_jb_read_file(b, (void *)f); }
#define JNI_OUT_PTR() (uk_rs_jni_out() ? uk_rs_jni_out() : "")
#define JNI_OUT_LEN() uk_rs_jni_out_len()
#else
#define jni_capture_begin() jni_capture_begin_c()
#define jb_read_file(b,f) jb_read_file_c(b,f)
#define JNI_OUT_PTR() (g_out.p ? g_out.p : "")
#define JNI_OUT_LEN() g_out.n
#endif

/* ---------------- 公共初始化 ---------------- */
/* 返回 0 成功 (*out 可为 NULL 表示 jstring 本身为 NULL);
 * -1 Get 失败/pending exception (调用方只做 Release 清理并返回 NULL 传播异常);
 * -2 输入超上限 (已 Release, 调用方回 jb_err)。 */
static int jni_gets(JNIEnv *env, jstring s, const char **out) {
    *out = NULL;
    if (!s) return 0;
    *out = cj_GetStringUTFChars(env, s);
    if (!*out || jni_pending(env)) {
        if (*out) cj_ReleaseStringUTFChars(env, s, *out); /* pending 白名单 */
        *out = NULL; return -1;
    }
    if (strlen(*out) > UK_JNI_INPUT_MAX) {
        cj_ReleaseStringUTFChars(env, s, *out);
        *out = NULL; return -2;
    }
    return 0;
}
static void jni_rels(JNIEnv *env, jstring s, const char *p) {
    if (s && p) cj_ReleaseStringUTFChars(env, s, p);
}
static uk_dv *uk_jni_dv_peek(void); /* phase20 设备实例 (定义见 deviceVirt 面) */
/* 返回 0 成功; 失败时把 err 写进 *why */
static int jni_init_kernel(uk_kernel *k, int api, const char *polpath, char *why, size_t cap) {
    k_zero(k);
    if (uk_jni_dv_peek()) { /* phase20: app 注册的设备面注入 guest */
        k->dv = uk_jni_dv_peek(); k->dv_borrowed = 1;
    }
    k->prof = uk_profile_by_api(api);
    if (!k->prof) { snprintf(why, cap, "unknown api %d (26..37)", api); return -1; }
    k->seccomp_enforced = 1;
    if (polpath && !strcmp(polpath, "uk:minimal")) {
        /* 宿主显式选择内建最小策略 (哨兵串), 不是静默降级 */
        k->pol = uk_policy_minimal();
    } else if (polpath && polpath[0]) {
        if (uk_policy_load(polpath, &k->pol)) {
            /* 显式策略加载失败 fail-closed, 不静默降级到内置最小策略 */
            snprintf(why, cap, "policy %s not usable (%s)", polpath, uk_pol_err);
            k->pol = NULL; return -1;
        } else if (uk_check_neverallow(k->pol, why, cap)) {
            uk_policy_free(k->pol); k->pol = NULL; return -1;
        }
    } else {
        /* H10: 无 policy 不再静默降级 minimal, fail-closed */
        snprintf(why, cap, "policy required (path or uk:minimal)");
        k->pol = NULL; return -1;
    }
    why[0] = 0;
    return 0;
}
/* 阶段 3 第三步: 尾部字段编排的纯 C 裁判 (dispatcher 对拍用)。
 * 与 Rust `uk_rs_jni_run_tail` 的字段顺序、逗号逐项对齐;
 * exit 按有符号十进制输出 (-1 就是 -1, 不再转成 4294967295)。 */
static UK_MAYBE_UNUSED void jni_run_tail_fields_c(jbuf *o, const char *out, size_t outn,
                                  const char *tr, size_t trn, int has_trace,
                                  uint64_t steps, int exitcode, const char *err) {
    jb_str_c(o, "output", out, outn, 1);
    if (has_trace) jb_str_c(o, "trace", tr, trn, 1);
    jb_num_c(o, "steps", steps, 1);
    jb_fmt_c(o, "\"exit\":%d,", exitcode);
    jb_cstr_c(o, "err", err, 0);
    jb_put_c(o, "}", 1);
}
static void jni_run_tail(jbuf *o, uk_kernel *k, const char *text, jstring jsrc,
                         const char *polpath, jstring jpol, JNIEnv *env,
                         uint64_t steps, int exitcode, const char *err, FILE *tf) {
    const char *out = JNI_OUT_PTR(); size_t outn = JNI_OUT_LEN();
    jbuf t; const char *tr = ""; size_t trn = 0; int has_trace = 0;
    if (tf) { long tsz = -1;
              memset(&t, 0, sizeof(t));
              if (!fseek(tf, 0, SEEK_END)) tsz = ftell(tf);
              jb_read_file(&t, tf);           /* 回读封顶 UK_JNI_TRACE_MAX */
              if (tsz > (long)UK_JNI_TRACE_MAX)
                  jb_put(&t, "\n[trace truncated]\n", 19);
              tr = t.p ? t.p : ""; trn = t.n; has_trace = 1; }
#ifdef UK_WITH_RUST_UKP
    (void)uk_rs_jni_run_tail(o, out, outn, tr, trn, has_trace,
                             steps, exitcode, err ? err : "");
#else
    jni_run_tail_fields_c(o, out, outn, tr, trn, has_trace,
                          steps, exitcode, err ? err : "");
#endif
    if (tf) { free(t.p); fclose(tf); }
    jni_capture_end();
    if (k->pol) uk_policy_free(k->pol);
    free(k->code);
    jni_rels(env, jsrc, text); jni_rels(env, jpol, polpath);
}

/* native 入口统一门: pending exception 直接返回 NULL (不调任何非白名单
 * JNI 函数); 否则持全局锁串行执行, 保护 sink/trace/策略等进程级状态。 */
static int jni_enter(JNIEnv *env, int op) {
    if (!env || jni_pending(env)) return -1;
    /* phase16: 追踪获取 (竞争等待入账本, 无竞争不计等待);
     * phase17: holder 在回调内限时等待超时回 -2, 分发面
     * 据此记录 lock_timeout 拒绝并抛异常, 不死等。 */
    if (uk_jni_lock_acquire_tracked(&uk_jni_lock, op)) return -2;
    uk_jni_locked_depth++;   /* phase9: 重入深度登记 */
    return 0;
}
static jstring jni_leave(jstring r) {
    if (uk_jni_locked_depth > 0) uk_jni_locked_depth--;
    uk_jni_lock_release_tracked(&uk_jni_lock);
    return r;
}

/* ---------------- 单入口分发 + attach 守卫 ----------------
 * 资料依据: Android JNI Tips (developer.android.com/training/articles/perf-jni):
 * JNIEnv 线程私有禁止跨线程缓存, 可共享的是 JavaVM; native 线程须
 * AttachCurrentThread/DetachCurrentThread 成对。12 个 native 方法统一经
 * uk_jni_dispatch 分发, 引用/异常/锁纪律集中一处审计; 未知 op 显式失败。 */
static JavaVM *uk_jvm;
/* 模块收口 M1 phase3: 注册结果账本前置声明 (定义在文件尾
 * RegisterNatives 段), 供 machineCaps JSON 回传宿主诊断:
 * status 0 未尝试/1 已注册/-1 类缺失/-2 注册失败/-3 无 env;
 * source 0 无/1 env/2 编译期宏; count 已注册桥类数;
 * class 最近一次成功注册的桥类内部名 (空串=无)。 */
static int uk_jni_register_status;
static int uk_jni_register_class_source;
static int uk_jni_register_count;
static char uk_jni_register_class[256];
/* phase4: 账本扩面 (一成功不再掩盖其余失败): attempted 实际
 * FindClass 尝试数, failed 类缺失/注册失败数, skipped 非法/
 * 超长/超 16 上限被跳过的 env token 数, version 协商 JNI 版本
 * (0=未协商), classes 全部成功桥类 ';' 连接 (截断登记)。 */
static int uk_jni_register_attempted;
static int uk_jni_register_failed;
static int uk_jni_register_skipped;
static int uk_jni_register_version;
static char uk_jni_register_classes[1024];
/* phase5: classes 账本 1024B 装不下的成功桥类数 (截断不再静默) */
static int uk_jni_register_classes_truncated;
/* M1 phase44: 注册/卸载面其余 int 累计普查。跨生命周期
 * 累计不清零的九面拓宽 long long: unload_count/
 * unregister_failed/retained_failed/host_released/
 * host_release_failed/unload_waits + caps/finding/profiles
 * lockfree_snapshots (旧 int 达 INT_MAX 回绕为负, 与
 * dispatch/lock 账同量级对账失效)。增点全走饱和加
 * uk_jni_lifecycle_count_add (批量注销失败同口径),
 * 达 LLONG_MAX 停驻单计 lifecycle_ledger_overflows。
 * 每轮 OnLoad/OnUnload 清零且有界的面不拓宽:
 * register_count/attempted/failed/skipped/
 * classes_truncated (env token 上限内)、
 * registered_ref_count/last_unregistered (保留表动态扩容, M1 phase107)、
 * status/source/version 枚举与 inflight/unloading/
 * waiters/callback_depth 并发量规。 */
/* phase6: 卸载生命周期账本。注册成功桥类以全局引用保留
 * (uk_jni_registered_ref_count), JNI_OnUnload 逐类
 * UnregisterNatives + DeleteGlobalRef 后清 uk_jvm 与注册账本;
 * unload_count 有效卸载次数, last_unregistered 最近一次卸载
 * 实际注销类数, unregister_failed 注销失败累计,
 * retained_failed 全局引用保留失败累计 (注册仍成功但卸载
 * 无从注销, 如实计数不冒充)。 */
static int uk_jni_registered_ref_count;
static long long uk_jni_unload_count; /* M1 phase44 */
static int uk_jni_last_unregistered;
static long long uk_jni_unregister_failed; /* M1 phase44 */
static long long uk_jni_retained_failed; /* M1 phase44 */
/* phase7: 设备宿主全局引用 (g_dv_host_ref) 卸载释放账本。
 * JNI_OnUnload 同 env DeleteGlobalRef + 清 ref/mid +
 * uk_dv_set_host(g_dv, NULL) 解绑; host_released 实际释放
 * 累计, host_release_failed 无 env/DeleteGlobalRef 缺失时
 * 无从释放累计 (引用仍清防陈旧误用, 不冒充已释放)。 */
static long long uk_jni_host_released; /* M1 phase44 */
static long long uk_jni_host_release_failed; /* M1 phase44 */
/* phase8: 生命周期并发面。OnLoad/OnUnload 与在飞 native 分发
 * (含 guest 内 dv_host_call 回调) 此前无锁: 卸载可在 guest
 * 回调中途 DeleteGlobalRef 宿主/清 uk_jvm, 并发 OnLoad 互
 * 踩注册账本。现生命周期锁 + 在飞计数 (定义在文件尾注册段,
 * 此处前置声明供分发/attach/dv 回调/machineCaps 用):
 * OnLoad 持锁全程注册; 分发入口登记在飞、出口注销, 卸载
 * 期间新分发显式拒绝计数; OnUnload 置 unloading 后等在飞
 * 归零才注销/释放 (等待次数入账本), 不在回调中途释放。 */
static long long uk_jni_unload_waits; /* M1 phase44 */
static long long uk_jni_dispatch_rejected_unloading; /* M1 phase41 */
/* phase9: 同线程重入分发拒绝账本 (定义在文件尾注册段)。
 * dv_host_call 回调内宿主重入 native / OnLoad 类加载回调
 * 重入 native 均显式拒绝 NULL 并计数, 经 machineCaps 回传,
 * 不再自锁死等。 */
static long long uk_jni_dispatch_rejected_reentrant; /* M1 phase41 */
/* phase17: 回调等待超时拒绝账本 (定义在文件尾注册段)。
 * holder 在宿主回调内时跨线程等待限时, 超时拒绝计数,
 * 经 machineCaps 回传, 疑似回调 join 死等被打破。 */
static long long uk_jni_dispatch_rejected_lock_timeout; /* M1 phase41 */
static int uk_jni_dispatch_begin(void);
static void uk_jni_dispatch_end(void);
static JavaVM *uk_jni_vm_snapshot(void);
/* JNI_OnLoad/JNI_OnUnload 定义在文件尾 RegisterNatives 表之后
 * (模块收口 M1): 入口须在 jni/exports.map 的 global 内, 否则
 * local:* 隐藏它, ART 调不到、uk_jvm 恒 NULL。声明先行供
 * attach 守卫引用。 */
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved);
JNIEXPORT void JNICALL JNI_OnUnload(JavaVM *vm, void *reserved);
/* attach 守卫: 已 attach 的线程直接取 env (attached=0, 不 detach);
 * 未 attach 则 AttachCurrentThread (attached=1, 调用方须 uk_jni_detach)。
 * 无 JavaVM (宿主桩直调) 或失败返回 -1, 不伪造 env。 */
static UK_MAYBE_UNUSED int uk_jni_attach(JNIEnv **out, int *attached) {
    /* phase8: uk_jvm 快照读 (生命周期锁), 不与 OnLoad 设置/
     * OnUnload 清除竞态; 调用方均在在飞分发内, 卸载等在飞
     * 归零后才清 uk_jvm, 快照在调用期有效。 */
    JavaVM *vm = uk_jni_vm_snapshot();
    *attached = 0; *out = NULL;
    if (!vm || !*vm) return -1;
    if ((*vm)->GetEnv(vm, (void **)out, JNI_VERSION_1_6) == JNI_OK)
        return 0;
    if ((*vm)->AttachCurrentThread(vm, out, NULL) != JNI_OK)
        return -1;
    *attached = 1;
    return 0;
}
static UK_MAYBE_UNUSED void uk_jni_detach(int attached) {
    JavaVM *vm = uk_jni_vm_snapshot();
    if (attached && vm && *vm)
        (*vm)->DetachCurrentThread(vm);
}
enum uk_jni_op { UK_JNI_OP_ASSEMBLE, UK_JNI_OP_RUN, UK_JNI_OP_RUN_UKL,
                 UK_JNI_OP_RUN_BYTES, UK_JNI_OP_PROFILES, UK_JNI_OP_TERMINAL,
                 UK_JNI_OP_MACHINE_CAPS, UK_JNI_OP_FINDING_EXPORT,
                 UK_JNI_OP_FINDING_EXPORT_PAGE,
                 UK_JNI_OP_DEVICE_VIRT, UK_JNI_OP_REGISTER_DEVICE_HOST,
                 UK_JNI_OP_GPU_EXECUTOR };
struct uk_jni_args {
    jstring src; jbyteArray image; jstring policy;
    jstring rootfs; jstring shell; jstring input;
    jint api; jint entry; jboolean trace; jboolean elf;
    jint chan; jint rows; jint cols;
    jobject host; /* phase20 registerDeviceHost 回调对象 */
    jlong surface; /* phase20 gpuExecutor ANativeWindow 句柄 */
    uint64_t gpu_call_seq; /* GPU phase210: 入口分配调用序号 */
    jint finding_offset, finding_limit; /* phase76 FINDING 分页 */
    jlong finding_filter; /* <=0 不筛选, >0 只该实例 */
};
static jstring jni_assemble_locked(JNIEnv *env, jstring jsrc);
/* M1 phase66: assemble 计算豁免入口 (定义在 assemble 段),
 * 分发面与 dispatch_locked 共用; reentrant_inline=1 表示
 * 回调/生命周期内联面 (在飞由外层覆盖, 不重复登记)。 */
static jstring jni_assemble_entry(JNIEnv *env, jstring jsrc,
                                  int reentrant_inline);
static jstring jni_exec_locked(JNIEnv *env, jstring jsrc, jbyteArray jbin,
                        jint api, jstring jpol, jboolean trace, int kind,
                        jboolean iself, jint entry);
static jstring jni_profiles_locked(JNIEnv *env,
                                   int locked_snapshot);
/* M1 phase21: profiles 只读快照入口同口径豁免 (定义在
 * profiles 段), 分发面拦截用。 */
static jstring jni_profiles_entry(JNIEnv *env);
static jstring jni_machine_caps_locked(JNIEnv *env,
                                       int locked_snapshot);
/* M1 phase19: machineCaps 无锁账本快照入口 (定义在
 * machineCaps 段), 分发面拦截用。 */
static jstring jni_machine_caps_entry(JNIEnv *env);
/* M1 phase20: findingExport/Page 只读快照入口同口径豁免
 * (定义在 findingExport 段), 分发面拦截用。 */
static jstring jni_finding_export_entry(JNIEnv *env,
                                        enum uk_jni_op op,
                                        const struct uk_jni_args *a);
static jstring jni_finding_export_locked(JNIEnv *env,
                                         int locked_snapshot);
static jstring jni_finding_export_page_locked(JNIEnv *env, jint offset,
                                              jint limit, jlong filter,
                                              int locked_snapshot);
static jstring jni_terminal_locked(JNIEnv *env, const struct uk_jni_args *a);
static jstring jni_device_virt_locked(JNIEnv *env, jstring action, jstring arg);
static jstring jni_register_device_host_locked(JNIEnv *env, jobject host);
static jstring jni_gpu_executor_locked(JNIEnv *env, jint api, jlong surface,
                                       uint64_t gpu_call_seq);
/* phase17: 拒绝记录定义在分发段后, 此处前置声明供
 * lock_timeout 拒绝面用 (reason 3)。 */
static void uk_jni_record_reject(enum uk_jni_op op, int reason);
static jstring uk_jni_dispatch_locked(JNIEnv *env, enum uk_jni_op op,
                               const struct uk_jni_args *a) {
    jstring r = NULL;
    unsigned frame;
    int enter_rc;
    /* M1 phase66: assemble 计算豁免 -- 不持 uk_jni_lock
     * 排队 (汇编器状态已清, phase63-65; cj 表线程本地),
     * 仍经大栈 worker/在飞登记 (外层 uk_jni_dispatch),
     * 并发 assemble 互不等待、长 guest 不堵校验。等待账
     * assemble_wait_* 此后不再新增 (历史保留对账)。 */
    if (op == UK_JNI_OP_ASSEMBLE)
        return jni_assemble_entry(env, a->src, 0);
    enter_rc = jni_enter(env, (int)op);
    if (enter_rc == -2) {
        /* phase17: 回调等待超时疑似死等拒绝 -- 未持锁不
         * release, 计数+记录+抛 IllegalStateException,
         * 宿主 join 得以返回, 外层 holder 不受影响。 */
        uk_jni_dispatch_count_inc( /* M1 phase41 */
            &uk_jni_dispatch_rejected_lock_timeout);
        uk_jni_record_reject(op, 3);
        uk_jni_throw_rejected(env,
            "ukernel JNI dispatch rejected: lock timeout "
            "waiting during host callback");
        return NULL;
    }
    if (enter_rc) return NULL;
    /* CheckJNI 帧: 入参裸 jobject 先登记引用表, 返回的新本地引用同帧登记;
     * 帧结束整表回滚 (等价 PopLocalFrame), 不跨调用泄漏本地引用。 */
    frame = cj_frame_begin();
    if ((a->src && !cj_ref_register((void *)a->src)) ||
        (a->policy && !cj_ref_register((void *)a->policy)) ||
        (a->rootfs && !cj_ref_register((void *)a->rootfs)) ||
        (a->shell && !cj_ref_register((void *)a->shell)) ||
        (a->input && !cj_ref_register((void *)a->input)) ||
        (a->host && !cj_ref_register((void *)a->host)) ||
        (a->image && !cj_ref_register((void *)a->image))) {
        cj_frame_end(frame);
        if (uk_jni_locked_depth > 0) uk_jni_locked_depth--;
        uk_jni_lock_release_tracked(&uk_jni_lock);
        return NULL;   /* 本地表满: abort 类违规已记录, 不冒充成功 */
    }
    switch (op) {
    case UK_JNI_OP_ASSEMBLE:
        r = jni_assemble_locked(env, a->src); break;
    case UK_JNI_OP_RUN:
        r = jni_exec_locked(env, a->src, NULL, a->api,
                            a->policy, a->trace, 0, JNI_FALSE, 0); break;
    case UK_JNI_OP_RUN_UKL:
        r = jni_exec_locked(env, a->src, NULL, a->api,
                            a->policy, JNI_FALSE, 1, JNI_FALSE, 0); break;
    case UK_JNI_OP_RUN_BYTES:
        r = jni_exec_locked(env, NULL, a->image, a->api,
                            a->policy, JNI_FALSE, 2, a->elf, a->entry); break;
    case UK_JNI_OP_PROFILES:
        r = jni_profiles_locked(env, 1); break;
    case UK_JNI_OP_TERMINAL:
        r = jni_terminal_locked(env, a); break;
    case UK_JNI_OP_MACHINE_CAPS:
        r = jni_machine_caps_locked(env, 1); break;
    case UK_JNI_OP_FINDING_EXPORT:
        r = jni_finding_export_locked(env, 1); break;
    case UK_JNI_OP_FINDING_EXPORT_PAGE:
        r = jni_finding_export_page_locked(env, a->finding_offset,
                                           a->finding_limit,
                                           a->finding_filter, 1); break;
    case UK_JNI_OP_DEVICE_VIRT:
        r = jni_device_virt_locked(env, a->src, a->input); break;
    case UK_JNI_OP_REGISTER_DEVICE_HOST:
        r = jni_register_device_host_locked(env, a->host); break;
    case UK_JNI_OP_GPU_EXECUTOR:
        r = jni_gpu_executor_locked(env, a->api, a->surface,
                                    a->gpu_call_seq); break;
    default:
        break;         /* 未知 op 显式失败, 不静默成功 */
    }
    cj_frame_end(frame);
    return jni_leave(r);
}

/* ---------------- 大栈 worker 分发 (真机 v703 栈溢出修复) ----------------
 * 真机证据: group1ApkJni -> UkBridge.run -> jni_exec_locked 帧约 29.9MiB
 * (uk_kernel 本体 ~27.8MiB 曾栈分配 + 嵌套 guest 执行), Java 线程默认栈
 * 远小于此, 首帧 str 即 SEGV_ACCERR 栈溢出。修复双层:
 *  (a) uk_kernel 改堆分配 (jni_exec_locked/jni_terminal_locked);
 *  (b) 全部 12 个 native 入口经此分发在 128MiB 栈 pthread 上执行
 *      (创建失败逐级 64/32MiB, 全失败回 JSON 错误, 不回落小栈硬跑)。
 * JNI 纪律: 入参本地引用在调用线程升全局引用后才跨线程; worker
 * AttachCurrentThread 取自己的 JNIEnv; 结果/异常升全局引用回传,
 * 调用线程转本地引用/Throw 后删全局引用。无 JavaVM (宿主直调桩)
 * 或已在 worker 内 (回调重入) 时内联执行, 防嵌套 spawn。 */
#define UK_JNI_WORKER_STACK (128u * 1024u * 1024u)
static _Thread_local int uk_jni_in_worker;
struct uk_jni_job {
    enum uk_jni_op op;
    struct uk_jni_args a;      /* jobject 字段均为全局引用 */
    jobject result;            /* 全局引用或 NULL */
    jobject exception;         /* 全局引用或 NULL */
    int attach_failed;
};
static void *uk_jni_worker(void *arg) {
    struct uk_jni_job *job = (struct uk_jni_job *)arg;
    JNIEnv *env = NULL; int attached = 0; jstring r;
    uk_jni_in_worker = 1;
    if (uk_jni_attach(&env, &attached) || !env) {
        job->attach_failed = 1;
        return NULL;
    }
    r = uk_jni_dispatch_locked(env, job->op, &job->a);
    if (jni_pending(env)) {
        jobject exc = cj_ExceptionOccurred(env);
        if (exc) {
            job->exception = cj_NewGlobalRef(env, exc);
            cj_DeleteLocalRef(env, exc);
        }
        cj_ExceptionClear(env);
    }
    if (r) {
        job->result = cj_NewGlobalRef(env, (jobject)r);
        cj_DeleteLocalRef(env, (jobject)r);
        if (!job->result && jni_pending(env)) {
            jobject exc = cj_ExceptionOccurred(env);
            if (exc) {
                job->exception = cj_NewGlobalRef(env, exc);
                cj_DeleteLocalRef(env, exc);
            }
            cj_ExceptionClear(env);
        }
    }
    uk_jni_detach(attached);
    return NULL;
}
static jobject uk_jni_globalize(JNIEnv *env, jobject o, int *failed) {
    jobject g;
    if (!o) return NULL;
    g = cj_NewGlobalRef(env, o);
    if (!g) *failed = 1;
    return g;
}
static jstring uk_jni_dispatch_inner(JNIEnv *env, enum uk_jni_op op,
                               const struct uk_jni_args *a) {
    struct uk_jni_job job; pthread_t th; pthread_attr_t attr;
    size_t stacksz; int failed = 0, created = 0;
    if (!env || jni_pending(env)) return NULL;
    if (!uk_jvm || uk_jni_in_worker)
        return uk_jni_dispatch_locked(env, op, a);
    memset(&job, 0, sizeof(job));
    job.op = op; job.a = *a;
    job.a.src = (jstring)uk_jni_globalize(env, (jobject)a->src, &failed);
    job.a.policy = (jstring)uk_jni_globalize(env, (jobject)a->policy, &failed);
    job.a.rootfs = (jstring)uk_jni_globalize(env, (jobject)a->rootfs, &failed);
    job.a.shell = (jstring)uk_jni_globalize(env, (jobject)a->shell, &failed);
    job.a.input = (jstring)uk_jni_globalize(env, (jobject)a->input, &failed);
    job.a.host = uk_jni_globalize(env, a->host, &failed);
    job.a.image = (jbyteArray)uk_jni_globalize(env, (jobject)a->image, &failed);
    if (!failed) {
        for (stacksz = UK_JNI_WORKER_STACK; stacksz >= (32u << 20);
             stacksz >>= 1) {
            if (pthread_attr_init(&attr)) break;
            if (!pthread_attr_setstacksize(&attr, stacksz) &&
                !pthread_create(&th, &attr, uk_jni_worker, &job))
                created = 1;
            pthread_attr_destroy(&attr);
            if (created) break;
        }
        if (created) pthread_join(th, NULL);
    }
    cj_DeleteGlobalRef(env, (jobject)job.a.src);
    cj_DeleteGlobalRef(env, (jobject)job.a.policy);
    cj_DeleteGlobalRef(env, (jobject)job.a.rootfs);
    cj_DeleteGlobalRef(env, (jobject)job.a.shell);
    cj_DeleteGlobalRef(env, (jobject)job.a.input);
    cj_DeleteGlobalRef(env, job.a.host);
    cj_DeleteGlobalRef(env, (jobject)job.a.image);
    if (failed) return NULL;   /* 全局引用失败: pending 异常原样传播 */
    /* NATIVE-STATS-FIX5: 执行面 (terminal/exec) worker 起不来
     * 同属 setup 失败, 带 not_executed 统计不折无统计 jb_err;
     * 非执行面 (assemble/profiles 等) 无统计口径不变。 */
    if (!created || job.attach_failed) {
        const char *m = !created ? "jni worker thread unavailable"
                                 : "jni worker attach failed";
        if (op == UK_JNI_OP_TERMINAL)
            return jb_err_not_executed_req(env, m, (int)a->chan);
        if (op == UK_JNI_OP_RUN || op == UK_JNI_OP_RUN_UKL ||
            op == UK_JNI_OP_RUN_BYTES)
            return jb_err_not_executed_req(env, m, 0 /* UK_CHAN_INTERP */);
        return jb_err(env, m);
    }
    if (job.exception) {
        cj_Throw(env, job.exception);
        cj_DeleteGlobalRef(env, job.exception);
        if (job.result) cj_DeleteGlobalRef(env, job.result);
        return NULL;
    }
    if (!job.result) return NULL;
    {
        jobject local = cj_NewLocalRef(env, job.result);
        cj_DeleteGlobalRef(env, job.result);
        return (jstring)local;
    }
}

/* phase11: 分发拒绝诊断记录。phase8-10 拒绝只有累计计数 +
 * 抛异常消息, 宿主事后读 machineCaps 无从知道最近一次拒绝
 * 是哪个 op、哪种原因、当时重入深度多少 (异常被宿主 catch
 * 后即消失)。现每次拒绝 (重入/卸载中) 记录 last op/reason/
 * locked_depth/lifecycle_depth 快照 + 单调序号 seq, 经
 * machineCaps 回传; op 名表与 enum uk_jni_op 同源单点维护,
 * 未知 op 回 "unknown" 不编造。记录用原子存 (拒绝可发生在
 * 未持账本锁的线程), 读面为诊断快照, 并发下字段可能跨两次
 * 拒绝拼接, seq 可判读是否变化, 不冒充事务一致。 */
static int uk_jni_last_reject_op = -1;
static int uk_jni_last_reject_reason; /* 0 none 1 reentrant 2 unloading
                                         3 lock_timeout (phase17) */
static int uk_jni_last_reject_locked_depth;
static int uk_jni_last_reject_lifecycle_depth;
/* M1 phase39: 拒绝账序号 64 位拓宽 (phase38 登记余项)。
 * 旧 int 原子递增达 INT_MAX 后回绕为负: 历史环/时间环
 * seq 定槽取模负槽越界、dropped/窗判定全失效。现序号与
 * 两环条目 seq 拓宽 long long, CAS 饱和分配 (达 LLONG_MAX
 * 停驻不回绕, 后续拒绝同记 LLONG_MAX 并单计 overflows,
 * 计数本身 int 饱和); 跨 INT_MAX 继续单调递增, 历史/窗/
 * dropped 全程 long long 口径。按 op 分账计数仍 int
 * (与序号同量级溢出维持登记), by_op 总数回 long long。 */
static long long uk_jni_last_reject_seq; /* M1 phase39 */
static int uk_jni_reject_seq_overflows; /* M1 phase39 */
static const char *uk_jni_op_name(int op) {
    switch (op) {
    case UK_JNI_OP_ASSEMBLE: return "assemble";
    case UK_JNI_OP_RUN: return "run";
    case UK_JNI_OP_RUN_UKL: return "runUkl";
    case UK_JNI_OP_RUN_BYTES: return "runBytes";
    case UK_JNI_OP_PROFILES: return "profiles";
    case UK_JNI_OP_TERMINAL: return "terminal";
    case UK_JNI_OP_MACHINE_CAPS: return "machineCaps";
    case UK_JNI_OP_FINDING_EXPORT: return "findingExport";
    case UK_JNI_OP_FINDING_EXPORT_PAGE: return "findingExportPage";
    case UK_JNI_OP_DEVICE_VIRT: return "deviceVirt";
    case UK_JNI_OP_REGISTER_DEVICE_HOST: return "registerDeviceHost";
    case UK_JNI_OP_GPU_EXECUTOR: return "gpuExecutor";
    default: return "unknown";
    }
}
static const char *uk_jni_reject_reason_name(int reason) {
    switch (reason) {
    case 1: return "reentrant";
    case 2: return "unloading";
    case 3: return "lock_timeout"; /* phase17 */
    default: return "none";
    }
}
/* phase12: 拒绝历史环。phase11 只留最近一次, 连续拒绝
 * (如回调风暴/卸载期批量分发) 事后只能看到最后一条,
 * 前面的 op/原因/深度全丢。现保留最近 16 条环形记录
 * (seq/op/reason/双深度), seq 单调分配定槽, 条目 seq
 * 最后 release 存作有效标记; 读面逐条 acquire 核 seq,
 * 被并发覆盖/撕裂的条目跳过不冒充。超环旧条目计
 * dropped (seq - retained), 不静默假装全历史。 */
#define UK_JNI_REJECT_HISTORY_MAX 16
/* phase13: 拒绝按 op 分账。历史环只留最近 16 条, dropped
 * 的旧拒绝 op 分布全丢, 回调风暴事后无从知道是哪几个 op
 * 在反复重入/卸载期被拒。现每 op 累计总数 + 双原因
 * (reentrant/unloading) 分账, 永不绕环丢弃; 越界 op
 * (防御面, 正常分发不会) 单独计 unknown 不冒充某 op。
 * 槽数与 enum uk_jni_op 末项编译期对账, 新增 op 未扩槽
 * 直接编译红, 不静默漏账。 */
#define UK_JNI_REJECT_OP_SLOTS 12
typedef char uk_jni_reject_op_slots_assert[
    (UK_JNI_OP_GPU_EXECUTOR + 1 == UK_JNI_REJECT_OP_SLOTS) ? 1 : -1];
/* M1 phase40: 按 op 分账计数 64 位拓宽 (phase39 登记余项)。
 * 旧 int 计数达 INT_MAX 回绕为负, 与已拓宽的拒绝序号
 * 对账失效 (by_op_total+unknown 应等于 last seq)。现
 * by_op/by_op_reason/unknown_op 拓宽 long long, 饱和增
 * (达 LLONG_MAX 停驻不回绕, 后续同槽拒绝单计
 * by_op_overflows, 计数本身 int 饱和); 格式化 %lld,
 * 总数求和饱和钳 LLONG_MAX 不溢出。 */
static long long uk_jni_reject_by_op[UK_JNI_REJECT_OP_SLOTS]; /* M1 phase40 */
static int uk_jni_reject_by_op_overflows; /* M1 phase40 */
/* phase17: 原因槽扩至三 (reentrant/unloading/lock_timeout),
 * 格式化同步 (重入/卸载/超时), 旧双原因计数不丢。 */
static long long uk_jni_reject_by_op_reason[UK_JNI_REJECT_OP_SLOTS][3]; /* M1 phase40 */
static long long uk_jni_reject_unknown_op; /* M1 phase40 */
/* phase14: 拒绝时间窗。phase13 分账只累计不留时间, 回调
 * 风暴事后无从知道拒绝是刚刚集中爆发还是长期零星。现另留
 * 最近 256 条拒绝的单调时钟时间戳环 (seq 定槽/有效标记
 * 同历史环口径), 读面算 1s/10s/60s 窗口计数 + retained/
 * dropped + 最近一条年龄; 超环旧条目不入窗不冒充全量。
 * first/last 时间戳另存 (first 只首写)。时钟失败回 -1,
 * 该条不入环 (seq 槽留空跳过), 不编造时刻。 */
#define UK_JNI_REJECT_TIME_RING 256
static long long uk_jni_reject_time_ms[UK_JNI_REJECT_TIME_RING];
static long long uk_jni_reject_time_seq[UK_JNI_REJECT_TIME_RING]; /* M1 phase39 */
/* phase15: 时间环条目带 op, 逐 op 时间窗 (见下格式化) */
static int uk_jni_reject_time_op[UK_JNI_REJECT_TIME_RING];
static long long uk_jni_first_reject_ms;
static long long uk_jni_last_reject_ms;
/* M1 phase50: first 写标志 (首成功时刻恰 0 不再被下一条
 * 覆盖冒充) + record 串行互斥 (seq 序=记录序=时钟序,
 * first/last_ms 与时间环逐项对账的前提; 拒绝路径专用,
 * 不与账本锁嵌套调用分发, 无重入)。 */
static int uk_jni_first_reject_ms_set; /* M1 phase50 */
/* M1 phase51: first 成功条目 seq 与时刻双存 (与 set 标志
 * 同写)。phase50 超环首条已丢弃只核 first_ms<=保留首
 * 时刻, first 属哪条 seq 无从判读、错位窗内时刻可蒙混;
 * 双存后快照核 first_seq 与保留首条 seq 关系 (窗内须恰
 * 为保留首条且时刻精确, 窗外已丢弃只核时刻序)。 */
static long long uk_jni_first_reject_seq; /* M1 phase51 */
/* M1 phase52: last 成功条目 seq 与时刻双存 (与 last_ms
 * 同写)。旧面 last_ms 只核等于保留末时刻, 尾条时钟失败
 * 时 last_ms 属哪条 seq 无从判读、同毫秒相邻条目可蒙混;
 * 双存后快照核 last_ms_seq 恰为保留末条 seq (保留空超
 * 环须在窗外), 与 first_seq 同口径。 */
static long long uk_jni_last_reject_ms_seq; /* M1 phase52 */
static pthread_mutex_t uk_jni_reject_record_lock = /* M1 phase50 */
    PTHREAD_MUTEX_INITIALIZER;
static long long uk_jni_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}
static long long uk_jni_reject_history_seq[UK_JNI_REJECT_HISTORY_MAX]; /* M1 phase39 */
static int uk_jni_reject_history_op[UK_JNI_REJECT_HISTORY_MAX];
static int uk_jni_reject_history_reason[UK_JNI_REJECT_HISTORY_MAX];
static int uk_jni_reject_history_locked[UK_JNI_REJECT_HISTORY_MAX];
static int uk_jni_reject_history_lifecycle[UK_JNI_REJECT_HISTORY_MAX];
#ifndef LLONG_MAX /* M1 phase39: 抽取面自包含兜底 */
#define LLONG_MAX 9223372036854775807LL
#endif
#ifndef INT_MAX
#define INT_MAX 2147483647
#endif
/* M1 phase39: 拒绝序号饱和分配 (同 phase38 holder 口径) */
static long long uk_jni_reject_seq_alloc(void) {
#if defined(__GNUC__) || defined(__clang__)
    long long cur = __atomic_load_n(&uk_jni_last_reject_seq,
                                    __ATOMIC_RELAXED);
    for (;;) {
        if (cur >= LLONG_MAX) {
            int ov = __atomic_load_n(&uk_jni_reject_seq_overflows,
                                     __ATOMIC_RELAXED);
            while (ov < INT_MAX &&
                   !__atomic_compare_exchange_n(
                       &uk_jni_reject_seq_overflows, &ov, ov + 1, 1,
                       __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
            }
            return LLONG_MAX;
        }
        if (__atomic_compare_exchange_n(&uk_jni_last_reject_seq,
                                        &cur, cur + 1, 1,
                                        __ATOMIC_RELAXED,
                                        __ATOMIC_RELAXED))
            return cur + 1;
    }
#else
    if (uk_jni_last_reject_seq >= LLONG_MAX) {
        if (uk_jni_reject_seq_overflows < INT_MAX)
            uk_jni_reject_seq_overflows++;
        return LLONG_MAX;
    }
    return ++uk_jni_last_reject_seq;
#endif
}
/* M1 phase40: 分账计数饱和增 (同 phase39 序号口径) */
static void uk_jni_reject_count_inc(long long *slot) {
#if defined(__GNUC__) || defined(__clang__)
    long long cur = __atomic_load_n(slot, __ATOMIC_RELAXED);
    for (;;) {
        if (cur >= LLONG_MAX) {
            int ov = __atomic_load_n(&uk_jni_reject_by_op_overflows,
                                     __ATOMIC_RELAXED);
            while (ov < INT_MAX &&
                   !__atomic_compare_exchange_n(
                       &uk_jni_reject_by_op_overflows, &ov, ov + 1, 1,
                       __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
            }
            return;
        }
        if (__atomic_compare_exchange_n(slot, &cur, cur + 1, 1,
                                        __ATOMIC_RELAXED,
                                        __ATOMIC_RELAXED))
            return;
    }
#else
    if (*slot >= LLONG_MAX) {
        if (uk_jni_reject_by_op_overflows < INT_MAX)
            uk_jni_reject_by_op_overflows++;
        return;
    }
    (*slot)++;
#endif
}
static void uk_jni_record_reject(enum uk_jni_op op, int reason) {
    long long seq; int slot; /* M1 phase39 */
    pthread_mutex_lock(&uk_jni_reject_record_lock); /* M1 phase50 */
#if defined(__GNUC__) || defined(__clang__)
    seq = uk_jni_reject_seq_alloc(); /* M1 phase39 */
    slot = (int)((seq - 1) % UK_JNI_REJECT_HISTORY_MAX);
    __atomic_store_n(&uk_jni_last_reject_op, (int)op,
                     __ATOMIC_RELAXED);
    __atomic_store_n(&uk_jni_last_reject_reason, reason,
                     __ATOMIC_RELAXED);
    __atomic_store_n(&uk_jni_last_reject_locked_depth,
                     uk_jni_locked_depth, __ATOMIC_RELAXED);
    __atomic_store_n(&uk_jni_last_reject_lifecycle_depth,
                     uk_jni_lifecycle_depth, __ATOMIC_RELAXED);
    __atomic_store_n(&uk_jni_reject_history_op[slot], (int)op,
                     __ATOMIC_RELAXED);
    __atomic_store_n(&uk_jni_reject_history_reason[slot], reason,
                     __ATOMIC_RELAXED);
    __atomic_store_n(&uk_jni_reject_history_locked[slot],
                     uk_jni_locked_depth, __ATOMIC_RELAXED);
    __atomic_store_n(&uk_jni_reject_history_lifecycle[slot],
                     uk_jni_lifecycle_depth, __ATOMIC_RELAXED);
    __atomic_store_n(&uk_jni_reject_history_seq[slot], seq,
                     __ATOMIC_RELEASE);
    { long long now_ms = uk_jni_now_ms();
      if (now_ms >= 0) {
          int tslot = (int)((seq - 1) % UK_JNI_REJECT_TIME_RING); /* M1 phase39 */
          __atomic_store_n(&uk_jni_reject_time_ms[tslot], now_ms,
                           __ATOMIC_RELAXED);
          __atomic_store_n(&uk_jni_reject_time_op[tslot], (int)op,
                           __ATOMIC_RELAXED);
          __atomic_store_n(&uk_jni_reject_time_seq[tslot], seq,
                           __ATOMIC_RELEASE);
          if (!uk_jni_first_reject_ms_set) { /* M1 phase50 */
              __atomic_store_n(&uk_jni_first_reject_ms, now_ms,
                               __ATOMIC_RELAXED);
              __atomic_store_n(&uk_jni_first_reject_seq, seq,
                               __ATOMIC_RELAXED); /* M1 phase51 */
              __atomic_store_n(&uk_jni_first_reject_ms_set, 1,
                               __ATOMIC_RELAXED);
          }
          __atomic_store_n(&uk_jni_last_reject_ms, now_ms,
                           __ATOMIC_RELAXED);
          __atomic_store_n(&uk_jni_last_reject_ms_seq, seq,
                           __ATOMIC_RELAXED); /* M1 phase52 */
      } }
    /* phase13: 按 op 分账原子增 (拒绝线程未持账本锁) */
    if ((int)op >= 0 && (int)op < UK_JNI_REJECT_OP_SLOTS) {
        uk_jni_reject_count_inc(&uk_jni_reject_by_op[(int)op]); /* M1 phase40 */
        if (reason >= 1 && reason <= 3) /* phase17 三原因 */
            uk_jni_reject_count_inc( /* M1 phase40 */
                &uk_jni_reject_by_op_reason[(int)op][reason - 1]);
    } else {
        uk_jni_reject_count_inc(&uk_jni_reject_unknown_op); /* M1 phase40 */
    }
#else
    seq = uk_jni_reject_seq_alloc(); /* M1 phase39 */
    slot = (int)((seq - 1) % UK_JNI_REJECT_HISTORY_MAX);
    uk_jni_last_reject_op = (int)op;
    uk_jni_last_reject_reason = reason;
    uk_jni_last_reject_locked_depth = uk_jni_locked_depth;
    uk_jni_last_reject_lifecycle_depth = uk_jni_lifecycle_depth;
    uk_jni_reject_history_op[slot] = (int)op;
    uk_jni_reject_history_reason[slot] = reason;
    uk_jni_reject_history_locked[slot] = uk_jni_locked_depth;
    uk_jni_reject_history_lifecycle[slot] = uk_jni_lifecycle_depth;
    uk_jni_reject_history_seq[slot] = seq;
    { long long now_ms = uk_jni_now_ms();
      if (now_ms >= 0) {
          int tslot = (int)((seq - 1) % UK_JNI_REJECT_TIME_RING); /* M1 phase39 */
          uk_jni_reject_time_ms[tslot] = now_ms;
          uk_jni_reject_time_op[tslot] = (int)op;
          uk_jni_reject_time_seq[tslot] = seq;
          if (!uk_jni_first_reject_ms_set) { /* M1 phase50 */
              uk_jni_first_reject_ms = now_ms;
              uk_jni_first_reject_seq = seq; /* M1 phase51 */
              uk_jni_first_reject_ms_set = 1;
          }
          uk_jni_last_reject_ms = now_ms;
          uk_jni_last_reject_ms_seq = seq; /* M1 phase52 */
      } }
    /* phase13: 按 op 分账 (非原子面同口径) */
    if ((int)op >= 0 && (int)op < UK_JNI_REJECT_OP_SLOTS) {
        uk_jni_reject_count_inc(&uk_jni_reject_by_op[(int)op]); /* M1 phase40 */
        if (reason >= 1 && reason <= 3) /* phase17 三原因 */
            uk_jni_reject_count_inc( /* M1 phase40 */
                &uk_jni_reject_by_op_reason[(int)op][reason - 1]);
    } else {
        uk_jni_reject_count_inc(&uk_jni_reject_unknown_op); /* M1 phase40 */
    }
#endif
    pthread_mutex_unlock(&uk_jni_reject_record_lock); /* M1 phase50 */
}
/* M1 phase46: dropped 派生单源 (throwing/reject 历史环
 * dropped 普查)。旧面两处内联 total-retained: machineCaps
 * 历史 dropped 用格式化之后另读的 total 派生, 并发新拒绝
 * 落在两次读之间时环未绕满也虚报 dropped; total<0 防御
 * 面 retained 为负强转 unsigned 变天文计数。现派生单源:
 * total<=0 回 0, retained 负钳 0, retained>=total 回 0;
 * 历史格式化 _ex 同快照回 total/dropped, machineCaps 不
 * 再二次读 total; 时间窗 dropped 同走单源。seq 饱和停驻
 * LLONG_MAX 后 dropped 不再增, 靠 seq_overflows 判读。
 * throwing 面普查: 深度守卫恒 <=1 (入内才 ++, 嵌套面
 * 直接 throw_failed 不再 ++), thrown+throw_failed 与
 * record_reject 三处逐次配对, 无 dropped 派生面。 */
static long long uk_jni_reject_dropped(long long total,
                                       long long retained) {
    if (total <= 0) return 0;
    if (retained < 0) retained = 0;
    return total > retained ? total - retained : 0LL;
}
/* 历史环格式化: "seq:op:reason:locked:lifecycle;..." 旧->新,
 * 返回保留条数 (min(seq,16), seq<=0 回 0); buf 恒 NUL
 * 结尾 (cap>0), 放不下整条即停不截半条 (返回仍环内
 * 保留条数, 非已输出条数)。并发撕裂条目跳过。
 * _ex 同快照回 total/dropped (M1 phase46), 旧签名包装
 * 口径不变。 */
static int uk_jni_reject_history_format_ex(char *buf, size_t cap,
                                           long long *total_out,
                                           long long *dropped_out) {
    long long total, s; int retained, off; /* M1 phase39 */
    size_t used = 0;
#if defined(__GNUC__) || defined(__clang__)
    total = __atomic_load_n(&uk_jni_last_reject_seq,
                            __ATOMIC_RELAXED);
#else
    total = uk_jni_last_reject_seq;
#endif
    retained = total <= 0 ? 0 /* M1 phase46: 负 total 不为负保留 */
             : total < UK_JNI_REJECT_HISTORY_MAX
             ? (int)total : UK_JNI_REJECT_HISTORY_MAX; /* M1 phase39 */
    if (cap) buf[0] = 0;
    /* M1 phase39: 偏移迭代, total=LLONG_MAX 时 s++ 不溢出 */
    for (off = 0; off < retained; off++) {
        s = total - retained + 1 + off;
        int slot = (int)((s - 1) % UK_JNI_REJECT_HISTORY_MAX); /* M1 phase39 */
        int eop, ereason, elocked, elifecycle, n;
        char ent[96];
#if defined(__GNUC__) || defined(__clang__)
        if (__atomic_load_n(&uk_jni_reject_history_seq[slot],
                            __ATOMIC_ACQUIRE) != s)
            continue;
        eop = __atomic_load_n(&uk_jni_reject_history_op[slot],
                              __ATOMIC_RELAXED);
        ereason = __atomic_load_n(
            &uk_jni_reject_history_reason[slot], __ATOMIC_RELAXED);
        elocked = __atomic_load_n(
            &uk_jni_reject_history_locked[slot], __ATOMIC_RELAXED);
        elifecycle = __atomic_load_n(
            &uk_jni_reject_history_lifecycle[slot],
            __ATOMIC_RELAXED);
        if (__atomic_load_n(&uk_jni_reject_history_seq[slot],
                            __ATOMIC_ACQUIRE) != s)
            continue;
#else
        if (uk_jni_reject_history_seq[slot] != s) continue;
        eop = uk_jni_reject_history_op[slot];
        ereason = uk_jni_reject_history_reason[slot];
        elocked = uk_jni_reject_history_locked[slot];
        elifecycle = uk_jni_reject_history_lifecycle[slot];
#endif
        n = snprintf(ent, sizeof(ent), "%s%lld:%s:%s:%d:%d", /* M1 phase39 */
                     used ? ";" : "", s, uk_jni_op_name(eop),
                     uk_jni_reject_reason_name(ereason),
                     elocked, elifecycle);
        if (n < 0 || (size_t)n >= sizeof(ent)) break;
        if (used + (size_t)n + 1 > cap) break;
        memcpy(buf + used, ent, (size_t)n + 1);
        used += (size_t)n;
    }
    if (total_out) *total_out = total; /* M1 phase46 同快照 */
    if (dropped_out)
        *dropped_out = uk_jni_reject_dropped(total, retained);
    return retained;
}
static int uk_jni_reject_history_format(char *buf, size_t cap) {
    return uk_jni_reject_history_format_ex(buf, cap, NULL, NULL);
}
/* phase13: 按 op 分账格式化 "op:总数(重入/卸载/超时);..." 按
 * (phase17 扩三原因, 旧双原因位序不变)
 * enum 序只列非零 op, 返回已知 op 拒绝总数 (与 unknown
 * 相加应等于 last_reject_seq, 并发读面为诊断快照不冒充
 * 事务一致)。buf 恒 NUL 结尾 (cap>0), 放不下整条即停
 * 不截半条; 总数恒全量累计不随缓冲截断。 */
static long long uk_jni_reject_by_op_format_ex(char *buf, size_t cap,
                                               long long *unknown_out) {
    /* M1 phase48: unknown 同读回传, 三面快照对账用 */
    int i, full = 0; long long total = 0; /* M1 phase39 */
    size_t used = 0;
    if (cap) buf[0] = 0;
    for (i = 0; i < UK_JNI_REJECT_OP_SLOTS; i++) {
        long long n_op, n_re, n_un, n_to; int n; /* M1 phase40 */
        char ent[160]; /* M1 phase40: 宽计数整条不截 */
#if defined(__GNUC__) || defined(__clang__)
        n_op = __atomic_load_n(&uk_jni_reject_by_op[i],
                               __ATOMIC_RELAXED);
        n_re = __atomic_load_n(&uk_jni_reject_by_op_reason[i][0],
                               __ATOMIC_RELAXED);
        n_un = __atomic_load_n(&uk_jni_reject_by_op_reason[i][1],
                               __ATOMIC_RELAXED);
        n_to = __atomic_load_n(&uk_jni_reject_by_op_reason[i][2],
                               __ATOMIC_RELAXED);
#else
        n_op = uk_jni_reject_by_op[i];
        n_re = uk_jni_reject_by_op_reason[i][0];
        n_un = uk_jni_reject_by_op_reason[i][1];
        n_to = uk_jni_reject_by_op_reason[i][2];
#endif
        /* M1 phase40: 总数求和饱和, 多槽饱和不溢出 */
        total = (n_op > 0 && total > LLONG_MAX - n_op)
              ? LLONG_MAX : total + n_op;
        if (!n_op || full) continue;
        n = snprintf(ent, sizeof(ent), "%s%s:%lld(%lld/%lld/%lld)", /* M1 phase40 */
                     used ? ";" : "", uk_jni_op_name(i),
                     n_op, n_re, n_un, n_to);
        if (n < 0 || (size_t)n >= sizeof(ent)) { full = 1; continue; }
        /* 放不下停追加但继续全量计数, 总数不随缓冲截断 */
        if (used + (size_t)n + 1 > cap) { full = 1; continue; }
        memcpy(buf + used, ent, (size_t)n + 1);
        used += (size_t)n;
    }
    if (unknown_out) { /* M1 phase48 */
#if defined(__GNUC__) || defined(__clang__)
        *unknown_out = __atomic_load_n(&uk_jni_reject_unknown_op,
                                       __ATOMIC_RELAXED);
#else
        *unknown_out = uk_jni_reject_unknown_op;
#endif
    }
    return total;
}
static long long uk_jni_reject_by_op_format(char *buf, size_t cap) {
    return uk_jni_reject_by_op_format_ex(buf, cap, NULL); /* M1 phase48 */
}

/* phase14/15 时间窗 + 逐 op 时间窗, M1 phase47 同快照单源:
 * 旧面 machineCaps 分别调两格式化: 两次各读 total、各扫
 * 256 环、各取一次 now_ms, 并发新拒绝落在两次扫描之间
 * 时全量窗 retained 与逐 op 合计可不一致、年龄窗按两个
 * 时刻判读。现 uk_jni_reject_windows_format_ex 单次读
 * total/last_ms、单次扫环同计两窗, 同快照回
 * total/dropped; 旧两签名包装口径不变。
 * 全量窗串 "1s=N;10s=N;60s=N;retained=R;dropped=D;
 * last_age_ms=A"; 逐 op 串 "op:retained(1s/10s/60s);..."
 * 按 enum 序只列 retained 非零 op, 越界 op 汇总 unknown
 * 列末尾。返回 retained (环内有效条数, <=256, 两窗恒等)。
 * 年龄 = now - 条目时刻, 负年龄 (未来戳) retained 计但
 * 不入窗; last_age_ms 无记录回 -1。now_ms 由调用方给,
 * 本函数不自取时钟便于对拍。两 buf 恒 NUL 结尾 (cap>0),
 * 全量窗放不下整串清空不截半串, 逐 op 放不下整条即停,
 * 返回值恒全量不随缓冲截断。 */
static int uk_jni_reject_windows_format_ex(
        char *win, size_t win_cap, char *winop, size_t winop_cap,
        long long now_ms, long long *total_out,
        long long *dropped_out) { /* M1 phase47 */
    long long total, s, last_ms; int off; /* M1 phase39 */
    int retained = 0, w1 = 0, w10 = 0, w60 = 0, n, i, full = 0;
    int cnt[UK_JNI_REJECT_OP_SLOTS + 1];
    int ow1[UK_JNI_REJECT_OP_SLOTS + 1];
    int ow10[UK_JNI_REJECT_OP_SLOTS + 1];
    int ow60[UK_JNI_REJECT_OP_SLOTS + 1];
    size_t used = 0;
    memset(cnt, 0, sizeof(cnt)); memset(ow1, 0, sizeof(ow1));
    memset(ow10, 0, sizeof(ow10)); memset(ow60, 0, sizeof(ow60));
#if defined(__GNUC__) || defined(__clang__)
    total = __atomic_load_n(&uk_jni_last_reject_seq,
                            __ATOMIC_RELAXED);
    last_ms = __atomic_load_n(&uk_jni_last_reject_ms,
                              __ATOMIC_RELAXED);
#else
    total = uk_jni_last_reject_seq;
    last_ms = uk_jni_last_reject_ms;
#endif
    /* M1 phase39: 偏移迭代, total=LLONG_MAX 时 s++ 不溢出 */
    for (off = 0; off < UK_JNI_REJECT_TIME_RING; off++) {
        s = total - UK_JNI_REJECT_TIME_RING + 1 + off;
        int slot, eop, idx; long long tms, age;
        if (s < 1) continue;
        slot = (int)((s - 1) % UK_JNI_REJECT_TIME_RING);
#if defined(__GNUC__) || defined(__clang__)
        if (__atomic_load_n(&uk_jni_reject_time_seq[slot],
                            __ATOMIC_ACQUIRE) != s)
            continue;
        tms = __atomic_load_n(&uk_jni_reject_time_ms[slot],
                              __ATOMIC_RELAXED);
        eop = __atomic_load_n(&uk_jni_reject_time_op[slot],
                              __ATOMIC_RELAXED);
        if (__atomic_load_n(&uk_jni_reject_time_seq[slot],
                            __ATOMIC_ACQUIRE) != s)
            continue;
#else
        if (uk_jni_reject_time_seq[slot] != s) continue;
        tms = uk_jni_reject_time_ms[slot];
        eop = uk_jni_reject_time_op[slot];
#endif
        idx = (eop >= 0 && eop < UK_JNI_REJECT_OP_SLOTS)
            ? eop : UK_JNI_REJECT_OP_SLOTS;
        cnt[idx]++; retained++;
        age = now_ms - tms;
        if (age < 0) continue;
        if (age < 1000) { w1++; ow1[idx]++; }
        if (age < 10000) { w10++; ow10[idx]++; }
        if (age < 60000) { w60++; ow60[idx]++; }
    }
    if (win_cap) win[0] = 0;
    n = snprintf(win, win_cap,
                 "1s=%d;10s=%d;60s=%d;retained=%d;dropped=%lld;"
                 "last_age_ms=%lld",
                 w1, w10, w60, retained,
                 uk_jni_reject_dropped(total, retained),
                 total > 0 && last_ms > 0 && now_ms >= last_ms
                     ? now_ms - last_ms : -1LL);
    if (n < 0 || (size_t)n >= win_cap) { if (win_cap) win[0] = 0; }
    if (winop_cap) winop[0] = 0;
    for (i = 0; i <= UK_JNI_REJECT_OP_SLOTS; i++) {
        char ent[96];
        if (!cnt[i] || full) continue;
        n = snprintf(ent, sizeof(ent), "%s%s:%d(%d/%d/%d)",
                     used ? ";" : "",
                     i < UK_JNI_REJECT_OP_SLOTS
                         ? uk_jni_op_name(i) : "unknown",
                     cnt[i], ow1[i], ow10[i], ow60[i]);
        if (n < 0 || (size_t)n >= sizeof(ent)) { full = 1; continue; }
        if (used + (size_t)n + 1 > winop_cap) { full = 1; continue; }
        memcpy(winop + used, ent, (size_t)n + 1);
        used += (size_t)n;
    }
    if (total_out) *total_out = total; /* M1 phase47 同快照 */
    if (dropped_out)
        *dropped_out = uk_jni_reject_dropped(total, retained);
    return retained;
}
static int uk_jni_reject_window_format(char *buf, size_t cap,
                                       long long now_ms) {
    char winop[1024]; /* M1 phase47 包装口径不变 */
    return uk_jni_reject_windows_format_ex(
        buf, cap, winop, sizeof(winop), now_ms, NULL, NULL);
}
static int uk_jni_reject_window_by_op_format(char *buf, size_t cap,
                                             long long now_ms) {
    char win[160]; /* M1 phase47 包装口径不变 */
    return uk_jni_reject_windows_format_ex(
        win, sizeof(win), buf, cap, now_ms, NULL, NULL);
}

/* M1 phase48: 历史环/by_op/时间窗三面同快照。旧面
 * machineCaps 三段分开格式化: 历史环读一次 total、by_op
 * 逐槽求和、时间窗再读一次 total, 并发新拒绝落在段间
 * 时三面 seq 口径跨段不一致 (history dropped 对
 * by_op_total+unknown 对 window_total 对不上), 宿主无从
 * 判读哪面新。现单次尝试: 先读 seq, 再 by_op (含
 * unknown 同读)、历史、时间窗, 复读 seq 校验; 三面
 * total 恒等且 by_op+unknown==seq 且序号/分账溢出账
 * 皆零才 consistent=1。record_reject 顺序为 seq 分配
 * ->历史环->时间环->by_op 增, 故 by_op 合计达 seq 即
 * 证明该 seq 历史/时间条目已落环, 其后格式化的两面
 * 必见。校验不过有界重试 8 次 (拒绝风暴下不无限转),
 * 仍不过如实 consistent=0 回最后一次三面, 不冒充事务
 * 一致; seq<0 防御面身份不成立恒 0。first/last_ms 同
 * 尝试内读, consistent 时与三面同 seq。返回 consistent。
 * M1 phase49: last_reject 四字段 (op/reason/双深度) 并入
 * 同尝试校验。旧面四字段 machineCaps 分开原子读, 可与
 * snapshot_seq 跨拒绝拼接。现同尝试内在 by_op 之后读
 * (record 顺序 seq->last 四字段->历史环->时间环->by_op
 * 增, by_op 合计达 seq 即证明该 seq last 四字段已写完),
 * 并与历史环尾条 (seq==snapshot_seq) 逐字段对账; seq=0
 * 须为初值 op=-1/reason=0/双深度 0。对账不过
 * consistent=0 如实, last 字段仍回读原值不冒充。
 * M1 phase50: first/last_ms 与时间环对账。旧面两时刻同
 * 尝试读未逐项核, 且 record 并发无序使 last_ms 可属较
 * 早 seq、first CAS 胜者未必 seq=1、首时刻 0 被覆盖。
 * 现 record 全程持专用互斥串行 (seq 序=时钟序), first
 * 带 set 标志; 同尝试扫保留环得 retained 首/末时刻:
 * seq=0 须 first=last=0/set=0/保留空; 保留非空须 set=1
 * 且 last_ms=保留末时刻 (尾条时钟失败时为最近成功条目
 * 时刻), seq<=256 first_ms=保留首时刻、超环 first_ms
 * <=保留首时刻 (首条已丢弃不可逐项核, 登记边界); 保留
 * 空且 seq<=256 须全时钟失败形 set=0/first=last=0, 超环
 * 保留空只核 first<=last 与 set 一致。对账不过
 * consistent=0 如实回读。
 * M1 phase53: first/last 双存饱和面对账。seq 停驻
 * LLONG_MAX 后同 seq 拒绝覆盖时间环同槽: first 成功恰
 * 在饱和条时 first_seq==last_ms_seq==LLONG_MAX 同值,
 * retained 首时刻变为最新时刻, 旧 first_ms 等式误判;
 * 且 overflows 非零使合法饱和态恒 consistent=0 与篡改
 * 无从区分。现 saturated 判读 (seq==LLONG_MAX 且
 * seq_overflows>0): 饱和同值面 first 只核 <=retained
 * 首时刻, 三面身份饱和口径成立 (by_op 合计钳
 * LLONG_MAX) 即 consistent=1 并 saturated=1 如实标明,
 * overflows 账同快照判读; 非饱和 overflows 非零仍
 * 不一致, byop_overflows>0 而 seq_overflows=0 亦然
 * (合法饱和必先计 seq 溢出)。尝试内 overflows 变化
 * (饱和风暴) 走有界重试不直接判死。
 * M1 phase54: overflows 账 INT_MAX 停驻面。双账本身
 * int 饱和, 达 INT_MAX 停驻后尝试内账不再变化, 上述
 * 重试豁免失效: 瞬时不一致 (同槽时刻覆盖落在读面
 * 之间) 直接判死不重试, 与真篡改无从区分。现
 * overflow_saturated 判读 (saturated 且任一账达
 * INT_MAX): 该态不一致走满有界重试, attempts 同
 * 快照回传判读, 真篡改耗尽仍如实 0; 非停驻态账
 * 未变仍一次判死。另账须非负: byop_overflows 负值
 * 篡改旧面借 saturated 豁免蒙混 consistent。 */
struct uk_jni_reject_snapshot { /* M1 phase48 */
    long long seq;
    int consistent;
    int hist_retained;
    long long hist_dropped;
    long long byop_total;
    long long unknown_op;
    int win_retained;
    long long win_total; /* M1 phase48: 窗面自身 total */
    long long win_dropped;
    long long first_ms;
    long long last_ms;
    int first_ms_set; /* M1 phase50: first 写标志同快照 */
    long long first_seq; /* M1 phase51: first 条目 seq 双存 */
    long long retained_first_seq; /* M1 phase51: 保留首条 seq */
    long long last_ms_seq; /* M1 phase52: last 条目 seq 双存 */
    long long retained_last_seq; /* M1 phase52: 保留末条 seq */
    long long retained_first_ms; /* M1 phase50: 保留环首时刻 */
    long long retained_last_ms; /* M1 phase50: 保留环末时刻 */
    int last_op; /* M1 phase49: last_reject 四字段同快照 */
    int last_reason; /* M1 phase49 */
    int last_locked_depth; /* M1 phase49 */
    int last_lifecycle_depth; /* M1 phase49 */
    int seq_overflows; /* M1 phase49: 同尝试溢出账 */
    int byop_overflows; /* M1 phase49 */
    int saturated; /* M1 phase53: seq 停驻且已计溢出判读 */
    int overflow_saturated; /* M1 phase54: 任一账 INT_MAX 停驻 */
    int attempts; /* M1 phase54: 本快照尝试次数 1..8 */
};
static int uk_jni_reject_snapshot_format(
        char *hist, size_t hist_cap, char *byop, size_t byop_cap,
        char *win, size_t win_cap, char *winop, size_t winop_cap,
        long long now_ms, struct uk_jni_reject_snapshot *snap) {
    int attempt;
    for (attempt = 0; attempt < 8; attempt++) { /* M1 phase48 */
        long long seq1, seq2, hist_total = 0, win_total = 0;
        long long sum; int seq_ov, byop_ov;
        int seq_ov53 = 0, byop_ov53 = 0; /* M1 phase53 尝试内账 */
#if defined(__GNUC__) || defined(__clang__)
        seq1 = __atomic_load_n(&uk_jni_last_reject_seq,
                               __ATOMIC_RELAXED);
#else
        seq1 = uk_jni_last_reject_seq;
#endif
        snap->byop_total = uk_jni_reject_by_op_format_ex(
            byop, byop_cap, &snap->unknown_op);
        snap->hist_retained = uk_jni_reject_history_format_ex(hist,
            hist_cap, &hist_total, &snap->hist_dropped);
        snap->win_retained = uk_jni_reject_windows_format_ex(
            win, win_cap, winop, winop_cap, now_ms,
            &win_total, &snap->win_dropped);
        snap->win_total = win_total;
        { int last_ok; /* M1 phase49: last 四字段+历史尾对账 */
#if defined(__GNUC__) || defined(__clang__)
          snap->last_op = __atomic_load_n(&uk_jni_last_reject_op,
                                          __ATOMIC_RELAXED);
          snap->last_reason = __atomic_load_n(
              &uk_jni_last_reject_reason, __ATOMIC_RELAXED);
          snap->last_locked_depth = __atomic_load_n(
              &uk_jni_last_reject_locked_depth, __ATOMIC_RELAXED);
          snap->last_lifecycle_depth = __atomic_load_n(
              &uk_jni_last_reject_lifecycle_depth, __ATOMIC_RELAXED);
#else
          snap->last_op = uk_jni_last_reject_op;
          snap->last_reason = uk_jni_last_reject_reason;
          snap->last_locked_depth = uk_jni_last_reject_locked_depth;
          snap->last_lifecycle_depth =
              uk_jni_last_reject_lifecycle_depth;
#endif
          if (seq1 == 0) {
              last_ok = snap->last_op == -1
                  && snap->last_reason == 0
                  && snap->last_locked_depth == 0
                  && snap->last_lifecycle_depth == 0;
          } else if (seq1 > 0) {
              int tslot = (int)((seq1 - 1)
                                % UK_JNI_REJECT_HISTORY_MAX);
#if defined(__GNUC__) || defined(__clang__)
              last_ok = __atomic_load_n(
                      &uk_jni_reject_history_seq[tslot],
                      __ATOMIC_ACQUIRE) == seq1
                  && __atomic_load_n(
                      &uk_jni_reject_history_op[tslot],
                      __ATOMIC_RELAXED) == snap->last_op
                  && __atomic_load_n(
                      &uk_jni_reject_history_reason[tslot],
                      __ATOMIC_RELAXED) == snap->last_reason
                  && __atomic_load_n(
                      &uk_jni_reject_history_locked[tslot],
                      __ATOMIC_RELAXED) == snap->last_locked_depth
                  && __atomic_load_n(
                      &uk_jni_reject_history_lifecycle[tslot],
                      __ATOMIC_RELAXED)
                      == snap->last_lifecycle_depth
                  && __atomic_load_n(
                      &uk_jni_reject_history_seq[tslot],
                      __ATOMIC_ACQUIRE) == seq1;
#else
              last_ok = uk_jni_reject_history_seq[tslot] == seq1
                  && uk_jni_reject_history_op[tslot] == snap->last_op
                  && uk_jni_reject_history_reason[tslot]
                      == snap->last_reason
                  && uk_jni_reject_history_locked[tslot]
                      == snap->last_locked_depth
                  && uk_jni_reject_history_lifecycle[tslot]
                      == snap->last_lifecycle_depth;
#endif
          } else {
              last_ok = 0;
          }
          snap->consistent = last_ok; /* 暂存, 下方与三面身份合并 */
        }
        { int time_ok, tcount = 0, toff; /* M1 phase50 时刻对账 */
          long long tmin = 0, tmax = 0, tfirst_seq = 0; /* M1 phase51 */
          long long tlast_seq = 0, tlast_ms = 0; /* M1 phase52 */
#if defined(__GNUC__) || defined(__clang__)
          snap->first_ms = __atomic_load_n(&uk_jni_first_reject_ms,
                                           __ATOMIC_RELAXED);
          snap->last_ms = __atomic_load_n(&uk_jni_last_reject_ms,
                                          __ATOMIC_RELAXED);
          snap->first_ms_set = __atomic_load_n(
              &uk_jni_first_reject_ms_set, __ATOMIC_RELAXED);
          snap->first_seq = __atomic_load_n( /* M1 phase51 */
              &uk_jni_first_reject_seq, __ATOMIC_RELAXED);
          snap->last_ms_seq = __atomic_load_n( /* M1 phase52 */
              &uk_jni_last_reject_ms_seq, __ATOMIC_RELAXED);
          seq_ov53 = __atomic_load_n( /* M1 phase53 */
              &uk_jni_reject_seq_overflows, __ATOMIC_RELAXED);
          byop_ov53 = __atomic_load_n(
              &uk_jni_reject_by_op_overflows, __ATOMIC_RELAXED);
#else
          snap->first_ms = uk_jni_first_reject_ms;
          snap->last_ms = uk_jni_last_reject_ms;
          snap->first_ms_set = uk_jni_first_reject_ms_set;
          snap->first_seq = uk_jni_first_reject_seq; /* M1 phase51 */
          snap->last_ms_seq = uk_jni_last_reject_ms_seq; /* M1 phase52 */
          seq_ov53 = uk_jni_reject_seq_overflows; /* M1 phase53 */
          byop_ov53 = uk_jni_reject_by_op_overflows;
#endif
          for (toff = 0; toff < UK_JNI_REJECT_TIME_RING; toff++) {
              long long s = seq1 - UK_JNI_REJECT_TIME_RING + 1 + toff;
              long long tms; int tslot;
              if (s < 1) continue;
              tslot = (int)((s - 1) % UK_JNI_REJECT_TIME_RING);
#if defined(__GNUC__) || defined(__clang__)
              if (__atomic_load_n(&uk_jni_reject_time_seq[tslot],
                                  __ATOMIC_ACQUIRE) != s)
                  continue;
              tms = __atomic_load_n(&uk_jni_reject_time_ms[tslot],
                                    __ATOMIC_RELAXED);
              if (__atomic_load_n(&uk_jni_reject_time_seq[tslot],
                                  __ATOMIC_ACQUIRE) != s)
                  continue;
#else
              if (uk_jni_reject_time_seq[tslot] != s) continue;
              tms = uk_jni_reject_time_ms[tslot];
#endif
              if (!tcount) tfirst_seq = s; /* M1 phase51 升序首见 */
              tlast_seq = s; tlast_ms = tms; /* M1 phase52 升序末见 */
              if (!tcount || tms < tmin) tmin = tms;
              if (!tcount || tms > tmax) tmax = tms;
              tcount++;
          }
          snap->retained_first_seq = tfirst_seq; /* M1 phase51 */
          snap->retained_last_seq = tlast_seq; /* M1 phase52 */
          snap->retained_first_ms = tcount ? tmin : 0;
          snap->retained_last_ms = tcount ? tmax : 0;
          /* M1 phase51: first_seq 双存对账。保留窗起点
           * win_start; first_seq 落窗内须恰为保留首条且
           * 时刻精确 (窗内更早成功条目必保留在前), 落
           * 窗外为已丢弃首条只核时刻序; set iff
           * first_seq>0。保留空超环 first_seq 须在窗外
           * (窗内成功条目必保留, 矛盾即不一致)。 */
          { long long win_start = seq1 > UK_JNI_REJECT_TIME_RING
                ? seq1 - UK_JNI_REJECT_TIME_RING + 1 : 1;
            if (seq1 == 0) {
              time_ok = !snap->first_ms_set && snap->first_seq == 0
                  && snap->last_ms_seq == 0 /* M1 phase52 */
                  && snap->first_ms == 0
                  && snap->last_ms == 0 && tcount == 0;
            } else if (seq1 > 0 && tcount > 0) {
              /* M1 phase52: last_ms_seq 恰保留末条 seq 且
               * last_ms 精确等该条时刻 (尾条时钟失败时为
               * 最近成功条目), >=first_seq 且 <=seq1。 */
              time_ok = snap->first_ms_set
                  && snap->first_seq >= 1
                  && snap->first_seq <= tfirst_seq
                  && snap->last_ms_seq == tlast_seq
                  && snap->last_ms_seq >= snap->first_seq
                  && snap->last_ms == tlast_ms
                  && snap->last_ms == tmax
                  && snap->first_ms <= snap->last_ms
                  && (snap->first_seq >= win_start
                      ? (snap->first_seq == tfirst_seq
                         && (snap->first_ms == tmin
                             /* M1 phase53: 饱和同值面同槽已
                              * 被后续同 seq 覆盖, first 只
                              * 核不晚于 retained 首时刻 */
                             || (seq1 == LLONG_MAX && seq_ov53 > 0
                                 && snap->first_seq == LLONG_MAX
                                 && snap->first_ms <= tmin)))
                      : snap->first_ms <= tmin);
            } else if (seq1 > 0) { /* 保留空: 全时钟失败形 */
              time_ok = seq1 <= UK_JNI_REJECT_TIME_RING
                  ? (!snap->first_ms_set && snap->first_seq == 0
                     && snap->last_ms_seq == 0 /* M1 phase52 */
                     && snap->first_ms == 0
                     && snap->last_ms == 0)
                  : (snap->first_ms_set
                     ? (snap->first_seq >= 1
                        && snap->first_seq < win_start
                        && snap->last_ms_seq >= snap->first_seq
                        && snap->last_ms_seq < win_start
                        && snap->first_ms <= snap->last_ms)
                     : (snap->first_seq == 0
                        && snap->last_ms_seq == 0
                        && snap->first_ms == 0
                        && snap->last_ms == 0));
            } else {
              time_ok = 0;
            } }
          snap->consistent = snap->consistent && time_ok
              && tcount == snap->win_retained;
        }
#if defined(__GNUC__) || defined(__clang__)
        seq_ov = __atomic_load_n(&uk_jni_reject_seq_overflows,
                                 __ATOMIC_RELAXED);
        byop_ov = __atomic_load_n(&uk_jni_reject_by_op_overflows,
                                  __ATOMIC_RELAXED);
        seq2 = __atomic_load_n(&uk_jni_last_reject_seq,
                               __ATOMIC_RELAXED);
#else
        seq_ov = uk_jni_reject_seq_overflows;
        byop_ov = uk_jni_reject_by_op_overflows;
        seq2 = uk_jni_last_reject_seq;
#endif
        snap->seq = seq1;
        snap->seq_overflows = seq_ov; /* M1 phase49 */
        snap->byop_overflows = byop_ov; /* M1 phase49 */
        snap->saturated = seq1 == LLONG_MAX && seq_ov > 0;
        /* M1 phase53 饱和判读, overflows 账同快照回传 */
        snap->overflow_saturated = snap->saturated /* M1 phase54 */
            && (seq_ov == INT_MAX || byop_ov == INT_MAX);
        snap->attempts = attempt + 1; /* M1 phase54 */
        sum = (snap->byop_total > 0
               && snap->unknown_op > LLONG_MAX - snap->byop_total)
            ? LLONG_MAX : snap->byop_total + snap->unknown_op;
        snap->consistent = snap->consistent /* M1 phase49 last 对账 */
            && seq1 >= 0 && seq1 == seq2
            && hist_total == seq1 && win_total == seq1
            && sum == seq1
            /* M1 phase53: 合法饱和 (sum 钳 LLONG_MAX) 不
             * 因 overflows 非零误判; 非饱和仍须皆零 */
            && seq_ov >= 0 && byop_ov >= 0 /* M1 phase54 账非负 */
            && ((seq_ov == 0 && byop_ov == 0) || snap->saturated)
            && seq_ov == seq_ov53 && byop_ov == byop_ov53;
        if (snap->consistent) return 1;
        /* seq 未变且三面 total 已同 seq 但身份不成立
         * (负 seq/溢出账/账本本身对不上): 重试无益;
         * M1 phase53 尝试内 overflows 变化 (饱和风暴)
         * 除外, 走有界重试 */
        /* M1 phase54: 双账停驻时账不变不证明无瞬时
         * 不一致, overflow_saturated 态走满有界重试 */
        if (seq1 == seq2 && hist_total == seq1 && win_total == seq1
            && seq_ov == seq_ov53 && byop_ov == byop_ov53
            && !snap->overflow_saturated)
            return 0;
    }
    return 0; /* M1 phase48: 风暴下有界重试耗尽, 如实 0 */
}

/* phase16: 跨线程回调等待账本。phase9 只拒同线程重入;
 * 宿主回调 (dv_host_call) 另起线程调 native 再 join 等待时,
 * 新线程 locked_depth=0 不触发拒绝, 其 worker 静默堵在
 * uk_jni_lock 上, 与正常并发排队同形、事后无从判读。现
 * 追踪获取: trylock 成功不计等待; 竞争时登记等待者 op、
 * 当时 holder op 与 holder 是否在宿主回调内, 获取后记等待
 * 时长/最长等待。等待开始时 holder 在回调内单计
 * callback_waits -- 疑似回调 join 死等形态, 不冒充已证明
 * 宿主 join (合法并发排队同可命中), 本轮不拒绝不超时打断,
 * 只入账经 machineCaps 回传。读面为诊断快照, 并发下字段
 * 可能跨两次等待拼接, 不冒充事务一致。 */
static int uk_jni_lock_holder_op = -1;
static long long uk_jni_lock_holder_since_ms;
/* M1 phase21: holder episode 序号, 每次成为 holder 递增,
 * 供告警累计按 episode 去重 (同 op 同毫秒重获锁亦新计)。 */
static long long uk_jni_lock_holder_seq; /* M1 phase38: 64 位拓宽 */
static int uk_jni_lock_callback_depth;
static int uk_jni_lock_waiters;
/* M1 phase42: 锁账五计数 64 位拓宽 (phase41 登记余项普查)。
 * waits/callback_waits/dynamic_callback_waits/callback_wait_
 * timeouts/assemble_wait_timeouts 同量级对账 (callback<=waits,
 * dynamic<=callback, 两超时为等待子集); 旧 int 达 INT_MAX
 * 回绕为负对账失效。现拓宽 long long, 饱和增达 LLONG_MAX
 * 停驻单计 lock_ledger_overflows, 账本串五字段 %lld,
 * machineCaps 五字段改 load_ll 并新增 jni_lock_ledger_overflows。 */
static long long uk_jni_lock_waits; /* M1 phase42 */
static long long uk_jni_lock_callback_waits; /* M1 phase42 */
/* phase17: 回调等待超时拒绝累计 (疑似死等被打破次数) */
static long long uk_jni_lock_callback_wait_timeouts; /* M1 phase42 */
/* M1 phase28: assemble 限时等待超时拒绝累计 (单计, 不冒充
 * callback 超时) */
static long long uk_jni_lock_assemble_wait_timeouts; /* M1 phase42 */
/* M1 phase18: 等待开始时不在回调内、等待中途 holder 才进
 * 回调的动态形态累计 (每等待至多计一次, 同入 callback_waits) */
static long long uk_jni_lock_dynamic_callback_waits; /* M1 phase42 */
static int uk_jni_lock_ledger_overflows; /* M1 phase42 */
static int uk_jni_lock_last_waiter_op = -1;
static int uk_jni_lock_last_holder_op = -1;
static long long uk_jni_lock_last_wait_ms = -1;
static long long uk_jni_lock_wait_max_ms = -1;
static int uk_jni_ledger_load_i(int *p) {
#if defined(__GNUC__) || defined(__clang__)
    return __atomic_load_n(p, __ATOMIC_RELAXED);
#else
    return *p;
#endif
}
static long long uk_jni_ledger_load_ll(long long *p) {
#if defined(__GNUC__) || defined(__clang__)
    return __atomic_load_n(p, __ATOMIC_RELAXED);
#else
    return *p;
#endif
}
static void uk_jni_ledger_store_i(int *p, int v) {
#if defined(__GNUC__) || defined(__clang__)
    __atomic_store_n(p, v, __ATOMIC_RELAXED);
#else
    *p = v;
#endif
}
static void uk_jni_ledger_store_ll(long long *p, long long v) {
#if defined(__GNUC__) || defined(__clang__)
    __atomic_store_n(p, v, __ATOMIC_RELAXED);
#else
    *p = v;
#endif
}
/* M1 phase24: 最大值只升不降 (CAS 循环, 并发观察不丢最大) */
static void uk_jni_ledger_max_ll(long long *p, long long v) {
#if defined(__GNUC__) || defined(__clang__)
    long long cur = __atomic_load_n(p, __ATOMIC_RELAXED);
    while (v > cur &&
           !__atomic_compare_exchange_n(p, &cur, v, 1,
                                        __ATOMIC_RELAXED,
                                        __ATOMIC_RELAXED)) {
    }
#else
    if (v > *p) *p = v;
#endif
}
static void uk_jni_ledger_add_i(int *p, int d) {
#if defined(__GNUC__) || defined(__clang__)
    __atomic_add_fetch(p, d, __ATOMIC_RELAXED);
#else
    *p += d;
#endif
}
/* M1 phase35: 原子递增回新值 (等待者 episode 序号分配,
 * 并发等待各得唯一序号) */
static int uk_jni_ledger_add_fetch_i(int *p, int d) {
#if defined(__GNUC__) || defined(__clang__)
    return __atomic_add_fetch(p, d, __ATOMIC_RELAXED);
#else
    *p += d;
    return *p;
#endif
}
/* M1 phase45: 毫秒累计饱和加 (phase44 普查收尾)。
 * assemble 到期/acquired 逐 holder 毫秒分账 + unknown +
 * 总毫秒 (phase30/31) 与 episode 直方图迁移 -1 此前走
 * 普通原子加: 累计达 LLONG_MAX 回绕为负, 分摊和+
 * unknown==总毫秒对账失效 (与 phase41-44 计数同量级)。
 * 现正增量钳 LLONG_MAX 不回绕、负增量不下穿 0 (账面
 * 恒非负, 空桶迁移不记负数), 钳界单计
 * ledger_add_ll_overflows (int 饱和告警面) 并经
 * machineCaps 回传; 饱和后各槽独立钳界, 分摊和与总账
 * 不再相等靠 overflows 判读已饱和。单次 single_total
 * 求和走 uk_jni_ledger_sat_add_ll 同口径。 */
#ifndef LLONG_MAX /* M1 phase45: 账本抽取面无 limits.h 时兜底 */
#define LLONG_MAX 9223372036854775807LL
#endif
#ifndef INT_MAX
#define INT_MAX 2147483647
#endif
static int uk_jni_ledger_add_ll_overflows; /* M1 phase45 */
static long long uk_jni_ledger_sat_add_ll(long long a, long long b) {
    if (a < 0) a = 0;
    if (b <= 0) return a;
    return a > LLONG_MAX - b ? LLONG_MAX : a + b;
}
static void uk_jni_ledger_add_ll(long long *p, long long d) {
    if (d == 0) return;
#if defined(__GNUC__) || defined(__clang__)
    long long cur = __atomic_load_n(p, __ATOMIC_RELAXED);
    for (;;) {
        long long want = d > 0
            ? (cur > LLONG_MAX - d ? LLONG_MAX : cur + d)
            : (cur + d < 0 ? 0 : cur + d);
        int clamped = (d > 0 && cur > LLONG_MAX - d)
            || (d < 0 && cur + d < 0);
        if (want == cur || __atomic_compare_exchange_n(
                p, &cur, want, 1, __ATOMIC_RELAXED,
                __ATOMIC_RELAXED)) {
            if (clamped) {
                int ov = __atomic_load_n(
                    &uk_jni_ledger_add_ll_overflows,
                    __ATOMIC_RELAXED);
                while (ov < INT_MAX &&
                       !__atomic_compare_exchange_n(
                           &uk_jni_ledger_add_ll_overflows,
                           &ov, ov + 1, 1, __ATOMIC_RELAXED,
                           __ATOMIC_RELAXED)) {
                }
            }
            return;
        }
    }
#else
    if (d > 0 && *p > LLONG_MAX - d) {
        *p = LLONG_MAX;
        if (uk_jni_ledger_add_ll_overflows < INT_MAX)
            uk_jni_ledger_add_ll_overflows++;
    } else if (d < 0 && *p + d < 0) {
        *p = 0;
        if (uk_jni_ledger_add_ll_overflows < INT_MAX)
            uk_jni_ledger_add_ll_overflows++;
    } else {
        *p += d;
    }
#endif
}
/* M1 phase43: 账本抽取面无 limits.h 时兜底 (旧门禁抽取同源) */
#ifndef LLONG_MAX
#define LLONG_MAX 9223372036854775807LL
#endif
#ifndef INT_MAX
#define INT_MAX 2147483647
#endif
/* M1 phase42: 锁账计数饱和增 (同 phase41 口径) */
static void uk_jni_lock_count_inc(long long *slot) {
#if defined(__GNUC__) || defined(__clang__)
    long long cur = __atomic_load_n(slot, __ATOMIC_RELAXED);
    for (;;) {
        if (cur >= LLONG_MAX) {
            int ov = __atomic_load_n(
                &uk_jni_lock_ledger_overflows, __ATOMIC_RELAXED);
            while (ov < INT_MAX &&
                   !__atomic_compare_exchange_n(
                       &uk_jni_lock_ledger_overflows,
                       &ov, ov + 1, 1,
                       __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
            }
            return;
        }
        if (__atomic_compare_exchange_n(slot, &cur, cur + 1, 1,
                                        __ATOMIC_RELAXED,
                                        __ATOMIC_RELAXED))
            return;
    }
#else
    if (*slot >= LLONG_MAX) {
        if (uk_jni_lock_ledger_overflows < INT_MAX)
            uk_jni_lock_ledger_overflows++;
        return;
    }
    (*slot)++;
#endif
}
/* M1 phase44: 生命周期累计饱和加 (同 phase41/42 口径,
 * 批量 d>1 同饱和; 溢出单计 lifecycle_ledger_overflows
 * int 饱和告警面, 不冒充累计笔数) */
static int uk_jni_lifecycle_ledger_overflows; /* M1 phase44 */
static void uk_jni_lifecycle_count_add(long long *slot, long long d) {
    if (d <= 0) return;
#if defined(__GNUC__) || defined(__clang__)
    long long cur = __atomic_load_n(slot, __ATOMIC_RELAXED);
    for (;;) {
        if (cur > LLONG_MAX - d) {
            int ov;
            if (cur < LLONG_MAX &&
                !__atomic_compare_exchange_n(slot, &cur, LLONG_MAX, 1,
                                             __ATOMIC_RELAXED,
                                             __ATOMIC_RELAXED))
                continue;
            ov = __atomic_load_n(&uk_jni_lifecycle_ledger_overflows,
                                 __ATOMIC_RELAXED);
            while (ov < INT_MAX &&
                   !__atomic_compare_exchange_n(
                       &uk_jni_lifecycle_ledger_overflows,
                       &ov, ov + 1, 1,
                       __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
            }
            return;
        }
        if (__atomic_compare_exchange_n(slot, &cur, cur + d, 1,
                                        __ATOMIC_RELAXED,
                                        __ATOMIC_RELAXED))
            return;
    }
#else
    if (*slot > LLONG_MAX - d) {
        *slot = LLONG_MAX;
        if (uk_jni_lifecycle_ledger_overflows < INT_MAX)
            uk_jni_lifecycle_ledger_overflows++;
        return;
    }
    *slot += d;
#endif
}
/* M1 phase37: holder episode 序号饱和防护。holder_seq 为
 * int, phase36 前原子递增达 INT_MAX 后回绕为负: 告警累计
 * 去重 (只认单调前进序号) 与 episode 直方图 (迟到旧
 * episode 不迁移) 此后永久失效, assemble 等待捕获 holder
 * 对位被钳 0 与无 holder 同形。现成为 holder 改 CAS 饱和
 * 分配 (同 phase36 waiter 口径): 达 INT_MAX 后计数器停驻
 * 不回绕, 后续 holder 同记 INT_MAX 并单计 overflows (计数
 * 本身经 phase36 饱和递增不回绕); 饱和后新 episode 与已
 * 计数 episode 同序号, 去重/直方图按同 episode 口径不重
 * 计/仅向上迁移/异 op 不入桶, 桶和==累计保持, 靠
 * overflows 区分已饱和。 */
#ifndef INT_MAX /* M1 phase37: 账本抽取面无 limits.h 时兜底 */
#define INT_MAX 2147483647
#endif
/* M1 phase38: 序号全线 64 位拓宽。holder/waiter episode 序号、
 * 对位 last/max、告警去重 episode_seq 由 int 拓宽 long long,
 * 饱和界 INT_MAX 升 LLONG_MAX: 跨 INT_MAX 继续单调递增不饱和
 * 不回绕, 饱和后同序号退化口径 (phase36/37) 仅在 LLONG_MAX
 * 触发。账本串序号字段 %d 升 %lld, machineCaps JSON 本为
 * unsigned long long 同源。episode 直方图打包字 seq 域由
 * 32 位扩 47 位 (bits16-62, 旧布局 seq<2^32 不变), 超
 * 2^47-1 打包钳界登记 (去重面 episode_seq 为全 64 位)。 */
#ifndef LLONG_MAX /* M1 phase38: 账本抽取面无 limits.h 时兜底 */
#define LLONG_MAX 9223372036854775807LL
#endif
static int uk_jni_lock_holder_seq_overflows;
static void uk_jni_ledger_inc_saturating_i(int *p);
static long long uk_jni_lock_holder_seq_alloc(void) {
#if defined(__GNUC__) || defined(__clang__)
    long long cur = __atomic_load_n(&uk_jni_lock_holder_seq,
                                    __ATOMIC_RELAXED);
    for (;;) {
        if (cur >= LLONG_MAX) {
            uk_jni_ledger_inc_saturating_i(
                &uk_jni_lock_holder_seq_overflows);
            return LLONG_MAX;
        }
        if (__atomic_compare_exchange_n(&uk_jni_lock_holder_seq,
                                        &cur, cur + 1, 1,
                                        __ATOMIC_RELAXED,
                                        __ATOMIC_RELAXED))
            return cur + 1;
    }
#else
    if (uk_jni_lock_holder_seq >= LLONG_MAX) {
        uk_jni_ledger_inc_saturating_i(
            &uk_jni_lock_holder_seq_overflows);
        return LLONG_MAX;
    }
    return ++uk_jni_lock_holder_seq;
#endif
}
static void uk_jni_lock_become_holder(int op) {
    /* M1 phase37: holder episode 饱和分配不回绕 */
    (void)uk_jni_lock_holder_seq_alloc();
    uk_jni_ledger_store_i(&uk_jni_lock_holder_op, op);
    uk_jni_ledger_store_ll(&uk_jni_lock_holder_since_ms,
                           uk_jni_now_ms());
}
/* phase17: 回调等待超时配置。env
 * UK_JNI_CALLBACK_WAIT_TIMEOUT_MS (loadLibrary 前 setenv,
 * 同桥类 env 口径): 缺省 30000ms; 0=禁用 (恢复 phase16
 * 无限等待); 正数限时等待; 坏值/负数/尾随垃圾回缺省不
 * 编造; 上限钳 3600000。每次竞争等待现读, 宿主可动态
 * 调整 (setenv 与 getenv 并发竞态为宿主纪律, 同桥类)。 */
#define UK_JNI_CALLBACK_WAIT_TIMEOUT_DEFAULT_MS 30000LL
#define UK_JNI_CALLBACK_WAIT_TIMEOUT_MAX_MS 3600000LL
static long long uk_jni_callback_wait_timeout_ms(void) {
    const char *s = getenv("UK_JNI_CALLBACK_WAIT_TIMEOUT_MS");
    char *end = NULL;
    long long v;
    if (!s || !*s) return UK_JNI_CALLBACK_WAIT_TIMEOUT_DEFAULT_MS;
    errno = 0;
    v = strtoll(s, &end, 10);
    if (errno || end == s || !end || *end || v < 0)
        return UK_JNI_CALLBACK_WAIT_TIMEOUT_DEFAULT_MS;
    if (v > UK_JNI_CALLBACK_WAIT_TIMEOUT_MAX_MS)
        v = UK_JNI_CALLBACK_WAIT_TIMEOUT_MAX_MS;
    return v;
}
/* M1 phase28: assemble 限时等待配置。汇编器全局状态未收拢
 * 前 assemble 维持排队 uk_jni_lock (phase22 评估); holder
 * 不在回调内时正常排队无限等待, 长 guest 持锁可使
 * assemble 无限堵且无显式拒绝面。env
 * UK_JNI_ASSEMBLE_WAIT_TIMEOUT_MS opt-in: 缺省/0/坏值/负数/
 * 尾随垃圾=禁用 (旧无限排队语义不变, 不编造期限); 正数时
 * 仅 assemble 等待自竞争开始限时, 到期拒绝 (lock_timeout
 * 同面) 并单计 assemble_wait_timeouts; 上限钳 3600000。
 * 每次竞争等待现读。非 assemble op 不受此限。 */
#define UK_JNI_ASSEMBLE_WAIT_TIMEOUT_MAX_MS 3600000LL
static long long uk_jni_assemble_wait_timeout_ms(void) {
    const char *s = getenv("UK_JNI_ASSEMBLE_WAIT_TIMEOUT_MS");
    char *end = NULL;
    long long v;
    if (!s || !*s) return 0;
    errno = 0;
    v = strtoll(s, &end, 10);
    if (errno || end == s || !end || *end || v < 0)
        return 0;
    if (v > UK_JNI_ASSEMBLE_WAIT_TIMEOUT_MAX_MS)
        v = UK_JNI_ASSEMBLE_WAIT_TIMEOUT_MAX_MS;
    return v;
}
/* M1 phase20: holder 年龄阈值告警。长持锁 (合法长 guest/
 * 疑似死等) 此前只有 holder_age_ms 原值, 宿主须自判阈值。
 * env UK_JNI_HOLDER_AGE_WARN_MS: 缺省 5000ms, 0=禁用,
 * 正数阈值, 坏值/负数/尾随垃圾回缺省不编造, 上限钳
 * 3600000 (同超时配置口径, 每次快照现读)。告警只入账
 * 回传, 不拒绝不打断 holder。只读快照 holder
 * (machineCaps/findingExport/findingExportPage) 本身短暂
 * 持锁不告警; 无 holder/年龄未知 (-1) 不告警。 */
#define UK_JNI_HOLDER_AGE_WARN_DEFAULT_MS 5000LL
#define UK_JNI_HOLDER_AGE_WARN_MAX_MS 3600000LL
static long long uk_jni_holder_age_warn_threshold_ms(void) {
    const char *s = getenv("UK_JNI_HOLDER_AGE_WARN_MS");
    char *end = NULL;
    long long v;
    if (!s || !*s) return UK_JNI_HOLDER_AGE_WARN_DEFAULT_MS;
    errno = 0;
    v = strtoll(s, &end, 10);
    if (errno || end == s || !end || *end || v < 0)
        return UK_JNI_HOLDER_AGE_WARN_DEFAULT_MS;
    if (v > UK_JNI_HOLDER_AGE_WARN_MAX_MS)
        v = UK_JNI_HOLDER_AGE_WARN_MAX_MS;
    return v;
}
static int uk_jni_holder_age_warn(int holder_op, long long age_ms,
                                  long long threshold_ms) {
    if (holder_op < 0 || age_ms < 0 || threshold_ms <= 0) return 0;
    if (holder_op == UK_JNI_OP_MACHINE_CAPS ||
        holder_op == UK_JNI_OP_FINDING_EXPORT ||
        holder_op == UK_JNI_OP_FINDING_EXPORT_PAGE ||
        holder_op == UK_JNI_OP_PROFILES)
        return 0;
    return age_ms >= threshold_ms ? 1 : 0;
}
/* M1 phase21: holder 告警累计账本。phase20 告警为快照时刻
 * 判定, 事后无从知发生过几次/最近何时。现: 同一 holder
 * episode (holder_seq 标识) 多次快照观察只计一次累计
 * (CAS 抢记, 并发观察不重复计), 新 episode 再超阈值再计;
 * 最近告警时刻/holder 随每次告警观察更新。无告警时
 * total=0/last_ms=0/last_holder=-1 不编造。只入账不拒绝。 */
/* M1 phase43: holder/warn 其余累计计数 64 位拓宽 (phase42 登记余项普查):
 * warn total/by_op/unknown、assemble 超时 by_holder/unknown、观察/episode
 * 直方图、final/final_first、acquired_waits、两 max_tie 同量级对账
 * (分账和+unknown==total、episode 桶和==累计、final_first<=final<=total、
 * tie<=对应等待数); 旧 int 达 INT_MAX 回绕为负对账失效。现拓宽 long long,
 * +1 全走 phase42 单源饱和增 uk_jni_lock_count_inc (达 LLONG_MAX 停驻单计
 * lock_ledger_overflows), episode 迁移 -1 走 ledger_add_ll, 账本串/分账串
 * %lld, machineCaps 改 load_ll, 分账串缓冲同步扩宽防截断。 */
static long long uk_jni_holder_age_warn_total; /* M1 phase43 */
/* M1 phase22: 告警累计按 op 分账。phase21 只有 total/last,
 * 事后无从知哪几个 op 反复长持锁。现每 op 累计 (槽数与
 * enum uk_jni_op 末项编译期对账, 新增 op 未扩槽直接编译
 * 红), 越界 op 单计 unknown 不冒充某 op; 与 total 同源
 * 单点记账 (同 episode 去重), 分账和+unknown==total。 */
#define UK_JNI_WARN_OP_SLOTS 12
typedef char uk_jni_warn_op_slots_assert[
    (UK_JNI_OP_GPU_EXECUTOR + 1 == UK_JNI_WARN_OP_SLOTS) ? 1 : -1];
static long long uk_jni_holder_age_warn_by_op[UK_JNI_WARN_OP_SLOTS]; /* M1 phase43 */
static long long uk_jni_holder_age_warn_unknown_op; /* M1 phase43 */
/* M1 phase29: assemble 限时逐 holder op 分账。phase28 只有
 * 总累计, 事后无从知 assemble 反复被哪个 holder op 堵到
 * 超时。现到期拒绝时按到期时刻当前 holder op 分账 (等待
 * 中 holder 已换人记新 holder, 不记等待开始时旧 holder);
 * holder 无登记/越界单计 unknown 不冒充某 op, 分账和+
 * unknown==总累计 (同点记账); 最近一次到期 holder op
 * 同记, 无记录 -1 回 none。callback 超时不入此账。 */
static long long uk_jni_lock_assemble_wait_timeouts_by_holder_op /* M1 phase43 */
    [UK_JNI_WARN_OP_SLOTS];
static long long uk_jni_lock_assemble_wait_timeouts_unknown_holder_op; /* M1 phase43 */
static int uk_jni_lock_assemble_wait_timeout_last_holder_op = -1;
/* M1 phase30: assemble 限时等待时长逐 holder 分摊。phase29
 * 分账只记到期时刻 holder, 等待全程多 holder 轮换时无从知
 * 各 holder 实际堵了多久。现限时等待在分片轮询点采样
 * holder, 按段时长分摊逐 op 毫秒 (越界/无登记入 unknown),
 * 仅到期拒绝时同点入全局账; 分摊和+unknown==总毫秒。
 * 采样粒度为轮询分片 (25ms), 分片内轮换按采样 holder 记,
 * 不冒充精确逐毫秒归属。期限内获取/callback 超时不入账。 */
static long long uk_jni_lock_assemble_wait_ms_by_holder_op
    [UK_JNI_WARN_OP_SLOTS];
static long long uk_jni_lock_assemble_wait_ms_unknown_holder_op;
static long long uk_jni_lock_assemble_wait_ms_total;
/* M1 phase33: 到期拒绝最近/最大单次等待逐 holder 账。
 * phase30 累计分摊只有总量, 事后无从知最近一次到期拒绝
 * 被谁堵、最严重一次到期拒绝的逐 holder 构成 (phase32
 * acquired 最近/最大同面推广到到期面)。现到期拒绝同点
 * 记账另存最近一次单次等待分摊 (逐 op + unknown + 单次
 * 总毫秒) 与最大单次分摊 (单次总毫秒严格更大才替换,
 * 并列保留先到那次构成); 两面分摊和+unknown==各自单次
 * 总毫秒。仅 assemble 限时到期拒绝入账; 期限内获取只入
 * phase31/32 acquired 账, callback 超时/非 assemble/
 * 限时未启用/立即 trylock 不更新最近/最大。记账时等待者
 * 未持 uk_jni_lock, 写面靠原子 store (同 phase29/30
 * 累计账口径); lockfree 读面逐字段原子读, 可能跨事件
 * 拼接不冒充事务一致。无记录全零不编造。 */
static long long
    uk_jni_lock_assemble_wait_last_ms_by_holder_op
    [UK_JNI_WARN_OP_SLOTS];
static long long
    uk_jni_lock_assemble_wait_last_ms_unknown_holder_op;
static long long uk_jni_lock_assemble_wait_last_ms_total;
static long long
    uk_jni_lock_assemble_wait_max_ms_by_holder_op
    [UK_JNI_WARN_OP_SLOTS];
static long long
    uk_jni_lock_assemble_wait_max_ms_unknown_holder_op;
static long long uk_jni_lock_assemble_wait_max_ms_total;
/* M1 phase34: acquired/到期最近/最大发生时刻与并列计数账。
 * phase32/33 最近/最大只记构成与总毫秒, 不记发生时刻, 最大
 * 并列保留先到构成但不记并列次数。现两面同口径另存
 * last_at_ms/max_at_ms (记账时刻单调毫秒, 时钟失败/无记录
 * 0 不编造) 与 max_tie_count (达到当前最大单次总毫秒的
 * 次数: 首达 1, 并列递增且最大构成/时刻保留先到, 更大
 * 单次替换并重置为 1; 零总毫秒不计最大/并列)。入账口径
 * 同 phase32/33 不变。 */
static long long uk_jni_lock_assemble_wait_last_at_ms;
static long long uk_jni_lock_assemble_wait_max_at_ms;
static long long uk_jni_lock_assemble_wait_max_tie_count; /* M1 phase43 */
/* M1 phase35: acquired/到期最近/最大等待者序号账。最近/最大
 * 只记构成/总毫秒/时刻/并列, 不记等待者身份 (waiter op 恒
 * assemble 无区分度)。现每次 assemble 限时竞争等待分配单调
 * episode 序号 waiter_seq (不暴露线程 ID), 经线程本地传到
 * 记账点 (note 签名不变, 旧门禁直调序号 0); 两面另存
 * last_waiter_seq (随每次入账切换, 含零总毫秒) 与
 * max_waiter_seq (仅严格更大单次替换, 并列保留先到)。
 * callback 超时序号已分配消耗但不入到期账; 非 assemble/
 * 限时未启用/立即 trylock 不分配不入账。无记录 0 不编造。 */
static long long uk_jni_lock_assemble_waiter_seq; /* M1 phase38 */
static _Thread_local long long uk_jni_assemble_waiter_seq_tls;
static long long uk_jni_lock_assemble_wait_last_waiter_seq;
static long long uk_jni_lock_assemble_wait_max_waiter_seq;
/* M1 phase36: 等待者序号溢出饱和防护 + holder episode 对位。
 * waiter_seq 为 int, phase35 原子递增达 INT_MAX 后回绕为负,
 * 记账面钳 0 与无记录同形且序号重复。现分配改 CAS 饱和:
 * 达 INT_MAX 后计数器停驻不回绕, 分配回 0 (无序号, 记账
 * 面同旧钳 0 口径) 并单计 overflows (计数本身饱和)。
 * 对位: 等待开始同点捕获所等 holder 的 episode 序号
 * holder_seq 经线程本地传记账点, 两面另存 last_holder_seq
 * (随每次入账切换) 与 max_holder_seq (仅严格更大单次
 * 替换, 并列保留先到), 与 waiter_seq 同口径, 供与 holder
 * 告警 episode 账对位; 直调/无 holder 记 0 不编造。 */
#ifndef INT_MAX /* M1 phase36: 账本抽取面无 limits.h 时兜底 */
#define INT_MAX 2147483647
#endif
static int uk_jni_lock_assemble_waiter_seq_overflows;
static _Thread_local long long uk_jni_assemble_wait_holder_seq_tls; /* M1 phase38 */
static long long uk_jni_lock_assemble_wait_last_holder_seq;
static long long uk_jni_lock_assemble_wait_max_holder_seq;
static void uk_jni_ledger_inc_saturating_i(int *p) {
#if defined(__GNUC__) || defined(__clang__)
    int cur = __atomic_load_n(p, __ATOMIC_RELAXED);
    while (cur < INT_MAX &&
           !__atomic_compare_exchange_n(p, &cur, cur + 1, 1,
                                        __ATOMIC_RELAXED,
                                        __ATOMIC_RELAXED)) {
    }
#else
    if (*p < INT_MAX) (*p)++;
#endif
}
static long long uk_jni_assemble_waiter_seq_alloc(void) { /* M1 phase38 */
#if defined(__GNUC__) || defined(__clang__)
    long long cur = __atomic_load_n(&uk_jni_lock_assemble_waiter_seq,
                                    __ATOMIC_RELAXED);
    for (;;) {
        if (cur >= LLONG_MAX) {
            uk_jni_ledger_inc_saturating_i(
                &uk_jni_lock_assemble_waiter_seq_overflows);
            return 0;
        }
        if (__atomic_compare_exchange_n(
                &uk_jni_lock_assemble_waiter_seq, &cur, cur + 1,
                1, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
            return cur + 1;
    }
#else
    if (uk_jni_lock_assemble_waiter_seq >= LLONG_MAX) {
        uk_jni_ledger_inc_saturating_i(
            &uk_jni_lock_assemble_waiter_seq_overflows);
        return 0;
    }
    return ++uk_jni_lock_assemble_waiter_seq;
#endif
}
static void uk_jni_assemble_wait_segment_note(
    long long *by_holder_op, long long *unknown_ms,
    int holder_op, long long segment_ms) {
    if (segment_ms <= 0) return;
    if (holder_op >= 0 && holder_op < UK_JNI_WARN_OP_SLOTS)
        by_holder_op[holder_op] += segment_ms;
    else
        *unknown_ms += segment_ms;
}
static void uk_jni_assemble_wait_timeout_note(
    const long long *wait_ms_by_holder_op, long long wait_ms_unknown) {
    int op;
    int holder_op = uk_jni_ledger_load_i(&uk_jni_lock_holder_op);
    uk_jni_lock_count_inc( /* M1 phase42 */
        &uk_jni_lock_assemble_wait_timeouts);
    if (holder_op >= 0 && holder_op < UK_JNI_WARN_OP_SLOTS)
        uk_jni_lock_count_inc( /* M1 phase43 */
            &uk_jni_lock_assemble_wait_timeouts_by_holder_op
                [holder_op]);
    else
        uk_jni_lock_count_inc( /* M1 phase43 */
            &uk_jni_lock_assemble_wait_timeouts_unknown_holder_op);
    uk_jni_ledger_store_i(
        &uk_jni_lock_assemble_wait_timeout_last_holder_op,
        holder_op);
    /* M1 phase33: 最近/最大单次构成同点整表替换 */
    {
        long long single_total = wait_ms_unknown > 0
            ? wait_ms_unknown : 0;
        for (op = 0; op < UK_JNI_WARN_OP_SLOTS; op++)
            if (wait_ms_by_holder_op[op] > 0)
                single_total = uk_jni_ledger_sat_add_ll(
                    single_total, wait_ms_by_holder_op[op]); /* M1 phase45 */
        for (op = 0; op < UK_JNI_WARN_OP_SLOTS; op++)
            uk_jni_ledger_store_ll(
                &uk_jni_lock_assemble_wait_last_ms_by_holder_op
                    [op],
                wait_ms_by_holder_op[op] > 0
                    ? wait_ms_by_holder_op[op] : 0);
        uk_jni_ledger_store_ll(
            &uk_jni_lock_assemble_wait_last_ms_unknown_holder_op,
            wait_ms_unknown > 0 ? wait_ms_unknown : 0);
        uk_jni_ledger_store_ll(
            &uk_jni_lock_assemble_wait_last_ms_total,
            single_total);
        /* M1 phase35: 到期最近等待者序号随每次入账切换 */
        uk_jni_ledger_store_ll( /* M1 phase38 */
            &uk_jni_lock_assemble_wait_last_waiter_seq,
            uk_jni_assemble_waiter_seq_tls > 0
                ? uk_jni_assemble_waiter_seq_tls : 0);
        /* M1 phase36: 到期最近 holder episode 对位同切换 */
        uk_jni_ledger_store_ll( /* M1 phase38 */
            &uk_jni_lock_assemble_wait_last_holder_seq,
            uk_jni_assemble_wait_holder_seq_tls > 0
                ? uk_jni_assemble_wait_holder_seq_tls : 0);
        /* M1 phase34: 到期最近时刻 + 最大时刻/并列计数 */
        { long long now_ms = uk_jni_now_ms();
          long long cur_max = uk_jni_ledger_load_ll(
              &uk_jni_lock_assemble_wait_max_ms_total);
          uk_jni_ledger_store_ll(
              &uk_jni_lock_assemble_wait_last_at_ms,
              now_ms > 0 ? now_ms : 0);
          if (single_total > 0 && single_total == cur_max)
              uk_jni_lock_count_inc( /* M1 phase43 */
                  &uk_jni_lock_assemble_wait_max_tie_count);
          if (single_total > cur_max) {
              uk_jni_ledger_store_ll(
                  &uk_jni_lock_assemble_wait_max_at_ms,
                  now_ms > 0 ? now_ms : 0);
              uk_jni_ledger_store_ll( /* M1 phase43 */
                  &uk_jni_lock_assemble_wait_max_tie_count, 1);
              /* M1 phase35: 最大等待者序号严格更大才替换 */
              uk_jni_ledger_store_ll( /* M1 phase38 */
                  &uk_jni_lock_assemble_wait_max_waiter_seq,
                  uk_jni_assemble_waiter_seq_tls > 0
                      ? uk_jni_assemble_waiter_seq_tls : 0);
              /* M1 phase36: 最大 holder episode 对位同替换 */
              uk_jni_ledger_store_ll( /* M1 phase38 */
                  &uk_jni_lock_assemble_wait_max_holder_seq,
                  uk_jni_assemble_wait_holder_seq_tls > 0
                      ? uk_jni_assemble_wait_holder_seq_tls : 0);
          }
        }
        if (single_total > uk_jni_ledger_load_ll(
                &uk_jni_lock_assemble_wait_max_ms_total)) {
            for (op = 0; op < UK_JNI_WARN_OP_SLOTS; op++)
                uk_jni_ledger_store_ll(
                    &uk_jni_lock_assemble_wait_max_ms_by_holder_op
                        [op],
                    wait_ms_by_holder_op[op] > 0
                        ? wait_ms_by_holder_op[op] : 0);
            uk_jni_ledger_store_ll(
                &uk_jni_lock_assemble_wait_max_ms_unknown_holder_op,
                wait_ms_unknown > 0 ? wait_ms_unknown : 0);
            uk_jni_ledger_store_ll(
                &uk_jni_lock_assemble_wait_max_ms_total,
                single_total);
        }
    }
    /* M1 phase30: 本次等待分摊时长同点入全局账 */
    for (op = 0; op < UK_JNI_WARN_OP_SLOTS; op++) {
        if (wait_ms_by_holder_op[op] > 0) {
            uk_jni_ledger_add_ll(
                &uk_jni_lock_assemble_wait_ms_by_holder_op[op],
                wait_ms_by_holder_op[op]);
            uk_jni_ledger_add_ll(
                &uk_jni_lock_assemble_wait_ms_total,
                wait_ms_by_holder_op[op]);
        }
    }
    if (wait_ms_unknown > 0) {
        uk_jni_ledger_add_ll(
            &uk_jni_lock_assemble_wait_ms_unknown_holder_op,
            wait_ms_unknown);
        uk_jni_ledger_add_ll(&uk_jni_lock_assemble_wait_ms_total,
                             wait_ms_unknown);
    }
}
/* M1 phase30: assemble 等待时长分摊同源格式化 (定序全 12 op) */
static void uk_jni_assemble_wait_ms_by_holder_op_format(
    char *buf, size_t cap) {
    size_t off = 0; int op;
    if (cap) buf[0] = 0;
    for (op = 0; op < UK_JNI_WARN_OP_SLOTS; op++) {
        int n = snprintf(off < cap ? buf + off : buf,
                         off < cap ? cap - off : 0,
                         "%s%s:%lld", op ? "," : "",
                         uk_jni_op_name(op),
                         uk_jni_ledger_load_ll(
                             &uk_jni_lock_assemble_wait_ms_by_holder_op
                                 [op]));
        if (n < 0) { if (cap) buf[0] = 0; return; }
        off += (size_t)n;
    }
    if (off >= cap && cap) buf[0] = 0;
}
/* M1 phase31: assemble 期限内获取等待时长逐 holder 分摊。
 * phase30 只记到期拒绝的等待时长, 期限内成功排到锁的等待
 * 时长仍只有 last/max_wait_ms 全局面。现同采样段账在获取
 * 成功时入独立 acquired 账 (逐 op 毫秒 + unknown + 总毫秒
 * + 竞争获取次数, 分摊和+unknown==总毫秒, 同点记账)。
 * 仅 assemble 限时 opt-in 且竞争等待后获取入账; 到期拒绝
 * 只入 phase30 账, callback 超时/非 assemble/限时未启用/
 * 立即 trylock 获取不入此账。采样粒度同 phase30。 */
static long long uk_jni_lock_assemble_acquired_waits; /* M1 phase43 */
static long long uk_jni_lock_assemble_acquired_wait_ms_by_holder_op
    [UK_JNI_WARN_OP_SLOTS];
static long long
    uk_jni_lock_assemble_acquired_wait_ms_unknown_holder_op;
static long long uk_jni_lock_assemble_acquired_wait_ms_total;
/* M1 phase32: acquired 最近/最大单次等待逐 holder 账。
 * phase31 累计分摊只有总量, 事后无从知最近一次成功排队
 * 被谁堵、最严重一次成功排队的逐 holder 构成。现同点
 * 记账另存最近一次单次等待分摊 (逐 op + unknown + 单次
 * 总毫秒) 与最大单次分摊 (单次总毫秒严格更大才替换,
 * 并列保留先到那次构成); 两面分摊和+unknown==各自单次
 * 总毫秒。入账口径同 phase31 (仅限时 opt-in 竞争获取;
 * 到期拒绝/callback 超时/非 assemble/限时未启用/立即
 * trylock 不更新最近/最大)。记账时已持 uk_jni_lock,
 * 写面串行; lockfree 读面逐字段原子读, 可能跨事件拼接
 * 不冒充事务一致 (同账本既有口径)。无记录全零不编造。 */
static long long
    uk_jni_lock_assemble_acquired_last_wait_ms_by_holder_op
    [UK_JNI_WARN_OP_SLOTS];
static long long
    uk_jni_lock_assemble_acquired_last_wait_ms_unknown_holder_op;
static long long uk_jni_lock_assemble_acquired_last_wait_ms_total;
static long long
    uk_jni_lock_assemble_acquired_max_wait_ms_by_holder_op
    [UK_JNI_WARN_OP_SLOTS];
static long long
    uk_jni_lock_assemble_acquired_max_wait_ms_unknown_holder_op;
static long long uk_jni_lock_assemble_acquired_max_wait_ms_total;
/* M1 phase34: acquired 最近/最大发生时刻与并列计数 (口径
 * 同到期面 phase34 注释) */
static long long uk_jni_lock_assemble_acquired_last_at_ms;
static long long uk_jni_lock_assemble_acquired_max_at_ms;
static long long uk_jni_lock_assemble_acquired_max_tie_count; /* M1 phase43 */
/* M1 phase35: acquired 最近/最大等待者序号 (口径同到期面
 * phase35 注释) */
static long long uk_jni_lock_assemble_acquired_last_waiter_seq; /* M1 phase38 */
static long long uk_jni_lock_assemble_acquired_max_waiter_seq;
/* M1 phase36: acquired 最近/最大 holder episode 对位
 * (口径同到期面 phase36 注释) */
static long long uk_jni_lock_assemble_acquired_last_holder_seq; /* M1 phase38 */
static long long uk_jni_lock_assemble_acquired_max_holder_seq;
static void uk_jni_assemble_acquired_wait_note(
    const long long *wait_ms_by_holder_op, long long wait_ms_unknown) {
    int op;
    long long single_total = wait_ms_unknown > 0
        ? wait_ms_unknown : 0;
    for (op = 0; op < UK_JNI_WARN_OP_SLOTS; op++)
        if (wait_ms_by_holder_op[op] > 0)
            single_total = uk_jni_ledger_sat_add_ll(
                single_total, wait_ms_by_holder_op[op]); /* M1 phase45 */
    /* M1 phase32: 最近一次单次构成整表替换 */
    for (op = 0; op < UK_JNI_WARN_OP_SLOTS; op++)
        uk_jni_ledger_store_ll(
            &uk_jni_lock_assemble_acquired_last_wait_ms_by_holder_op
                [op],
            wait_ms_by_holder_op[op] > 0
                ? wait_ms_by_holder_op[op] : 0);
    uk_jni_ledger_store_ll(
        &uk_jni_lock_assemble_acquired_last_wait_ms_unknown_holder_op,
        wait_ms_unknown > 0 ? wait_ms_unknown : 0);
    uk_jni_ledger_store_ll(
        &uk_jni_lock_assemble_acquired_last_wait_ms_total,
        single_total);
    /* M1 phase35: acquired 最近等待者序号随每次入账切换 */
    uk_jni_ledger_store_ll( /* M1 phase38 */
        &uk_jni_lock_assemble_acquired_last_waiter_seq,
        uk_jni_assemble_waiter_seq_tls > 0
            ? uk_jni_assemble_waiter_seq_tls : 0);
    /* M1 phase36: acquired 最近 holder episode 对位同切换 */
    uk_jni_ledger_store_ll( /* M1 phase38 */
        &uk_jni_lock_assemble_acquired_last_holder_seq,
        uk_jni_assemble_wait_holder_seq_tls > 0
            ? uk_jni_assemble_wait_holder_seq_tls : 0);
    /* M1 phase34: acquired 最近时刻 + 最大时刻/并列计数 */
    { long long now_ms = uk_jni_now_ms();
      long long cur_max = uk_jni_ledger_load_ll(
          &uk_jni_lock_assemble_acquired_max_wait_ms_total);
      uk_jni_ledger_store_ll(
          &uk_jni_lock_assemble_acquired_last_at_ms,
          now_ms > 0 ? now_ms : 0);
      if (single_total > 0 && single_total == cur_max)
          uk_jni_lock_count_inc( /* M1 phase43 */
              &uk_jni_lock_assemble_acquired_max_tie_count);
      if (single_total > cur_max) {
          uk_jni_ledger_store_ll(
              &uk_jni_lock_assemble_acquired_max_at_ms,
              now_ms > 0 ? now_ms : 0);
          uk_jni_ledger_store_ll( /* M1 phase43 */
              &uk_jni_lock_assemble_acquired_max_tie_count, 1);
          /* M1 phase35: 最大等待者序号严格更大才替换 */
          uk_jni_ledger_store_ll( /* M1 phase38 */
              &uk_jni_lock_assemble_acquired_max_waiter_seq,
              uk_jni_assemble_waiter_seq_tls > 0
                  ? uk_jni_assemble_waiter_seq_tls : 0);
          /* M1 phase36: 最大 holder episode 对位同替换 */
          uk_jni_ledger_store_ll( /* M1 phase38 */
              &uk_jni_lock_assemble_acquired_max_holder_seq,
              uk_jni_assemble_wait_holder_seq_tls > 0
                  ? uk_jni_assemble_wait_holder_seq_tls : 0);
      }
    }
    /* M1 phase32: 最大单次严格更大才替换构成 */
    if (single_total > uk_jni_ledger_load_ll(
            &uk_jni_lock_assemble_acquired_max_wait_ms_total)) {
        for (op = 0; op < UK_JNI_WARN_OP_SLOTS; op++)
            uk_jni_ledger_store_ll(
                &uk_jni_lock_assemble_acquired_max_wait_ms_by_holder_op
                    [op],
                wait_ms_by_holder_op[op] > 0
                    ? wait_ms_by_holder_op[op] : 0);
        uk_jni_ledger_store_ll(
            &uk_jni_lock_assemble_acquired_max_wait_ms_unknown_holder_op,
            wait_ms_unknown > 0 ? wait_ms_unknown : 0);
        uk_jni_ledger_store_ll(
            &uk_jni_lock_assemble_acquired_max_wait_ms_total,
            single_total);
    }
    uk_jni_lock_count_inc(&uk_jni_lock_assemble_acquired_waits); /* M1 phase43 */
    for (op = 0; op < UK_JNI_WARN_OP_SLOTS; op++) {
        if (wait_ms_by_holder_op[op] > 0) {
            uk_jni_ledger_add_ll(
                &uk_jni_lock_assemble_acquired_wait_ms_by_holder_op
                    [op], wait_ms_by_holder_op[op]);
            uk_jni_ledger_add_ll(
                &uk_jni_lock_assemble_acquired_wait_ms_total,
                wait_ms_by_holder_op[op]);
        }
    }
    if (wait_ms_unknown > 0) {
        uk_jni_ledger_add_ll(
            &uk_jni_lock_assemble_acquired_wait_ms_unknown_holder_op,
            wait_ms_unknown);
        uk_jni_ledger_add_ll(
            &uk_jni_lock_assemble_acquired_wait_ms_total,
            wait_ms_unknown);
    }
}
/* M1 phase31: acquired 分摊同源格式化 (定序全 12 op) */
static void uk_jni_assemble_acquired_wait_ms_by_holder_op_format(
    char *buf, size_t cap) {
    size_t off = 0; int op;
    if (cap) buf[0] = 0;
    for (op = 0; op < UK_JNI_WARN_OP_SLOTS; op++) {
        int n = snprintf(off < cap ? buf + off : buf,
                         off < cap ? cap - off : 0,
                         "%s%s:%lld", op ? "," : "",
                         uk_jni_op_name(op),
                         uk_jni_ledger_load_ll(
                             &uk_jni_lock_assemble_acquired_wait_ms_by_holder_op
                                 [op]));
        if (n < 0) { if (cap) buf[0] = 0; return; }
        off += (size_t)n;
    }
    if (off >= cap && cap) buf[0] = 0;
}
/* M1 phase32: acquired 最近/最大单次分摊同源格式化 */
static void uk_jni_assemble_acquired_single_wait_ms_format(
    char *buf, size_t cap, const long long *by_holder_op) {
    size_t off = 0; int op;
    if (cap) buf[0] = 0;
    for (op = 0; op < UK_JNI_WARN_OP_SLOTS; op++) {
        int n = snprintf(off < cap ? buf + off : buf,
                         off < cap ? cap - off : 0,
                         "%s%s:%lld", op ? "," : "",
                         uk_jni_op_name(op),
                         uk_jni_ledger_load_ll(&by_holder_op[op]));
        if (n < 0) { if (cap) buf[0] = 0; return; }
        off += (size_t)n;
    }
    if (off >= cap && cap) buf[0] = 0;
}
static void uk_jni_assemble_acquired_last_wait_ms_by_holder_op_format(
    char *buf, size_t cap) {
    uk_jni_assemble_acquired_single_wait_ms_format(
        buf, cap,
        uk_jni_lock_assemble_acquired_last_wait_ms_by_holder_op);
}
static void uk_jni_assemble_acquired_max_wait_ms_by_holder_op_format(
    char *buf, size_t cap) {
    uk_jni_assemble_acquired_single_wait_ms_format(
        buf, cap,
        uk_jni_lock_assemble_acquired_max_wait_ms_by_holder_op);
}
/* M1 phase33: 到期拒绝最近/最大单次分摊同源格式化 */
static void uk_jni_assemble_wait_last_ms_by_holder_op_format(
    char *buf, size_t cap) {
    uk_jni_assemble_acquired_single_wait_ms_format(
        buf, cap,
        uk_jni_lock_assemble_wait_last_ms_by_holder_op);
}
static void uk_jni_assemble_wait_max_ms_by_holder_op_format(
    char *buf, size_t cap) {
    uk_jni_assemble_acquired_single_wait_ms_format(
        buf, cap,
        uk_jni_lock_assemble_wait_max_ms_by_holder_op);
}
/* M1 phase29: assemble 限时分账同源格式化 (定序全 12 op) */
static void uk_jni_assemble_wait_timeouts_by_holder_op_format(
    char *buf, size_t cap) {
    size_t off = 0; int op;
    if (cap) buf[0] = 0;
    for (op = 0; op < UK_JNI_WARN_OP_SLOTS; op++) {
        int n = snprintf(off < cap ? buf + off : buf,
                         off < cap ? cap - off : 0,
                         "%s%s:%lld", op ? "," : "", /* M1 phase43 */
                         uk_jni_op_name(op),
                         uk_jni_ledger_load_ll(
                             &uk_jni_lock_assemble_wait_timeouts_by_holder_op
                                 [op]));
        if (n < 0) { if (cap) buf[0] = 0; return; }
        off += (size_t)n;
    }
    if (off >= cap && cap) buf[0] = 0;
}
/* M1 phase23: 告警最近时刻逐 op。phase22 分账只有累计次数,
 * 全局 last_ms/last_holder 只留最后一个, 事后无从知每个 op
 * 最近一次长持锁告警在何时。现每 op 最近时刻 (槽数同
 * phase22 编译期对账), 越界 op 单记 unknown 最近时刻;
 * 随每次告警观察更新 (同 episode 重复观察推进该 op 时刻,
 * 与全局 last_ms 同口径, 累计仍去重), 无告警 op 回 0
 * 不编造, 只读快照 holder/阈值禁用不更新。 */
static long long uk_jni_holder_age_warn_last_ms_by_op[UK_JNI_WARN_OP_SLOTS];
static long long uk_jni_holder_age_warn_unknown_op_last_ms;
/* M1 phase24: 告警最大年龄逐 op。phase23 逐 op 只有累计/最近
 * 时刻, 事后无从知每个 op 最严重一次长持锁观察年龄。现每 op
 * 最大告警年龄 (槽数同 phase22 编译期对账), 越界 op 单记
 * unknown 最大年龄; 随每次告警观察以 CAS 只升不降 (同
 * episode 年龄增长推进、较小年龄不回退, 并发不丢最大值),
 * 无告警 op 回 0 不编造, 只读快照 holder/阈值禁用不更新。 */
static long long
    uk_jni_holder_age_warn_max_age_ms_by_op[UK_JNI_WARN_OP_SLOTS];
static long long uk_jni_holder_age_warn_unknown_op_max_age_ms;
/* M1 phase25: 告警年龄直方图逐 op。phase24 逐 op 只有累计/
 * 最近/最大, 无从知告警年龄分布 (多数刚过阈值还是经常几十
 * 倍阈值)。现每 op 六桶观察直方图, 桶界为阈值倍数
 * [1,2)/[2,4)/[4,8)/[8,16)/[16,32)/>=32; 每次告警观察入
 * 一桶 (同 episode 重复观察亦入, 口径为观察分布非 episode
 * 分布, 与累计去重分开), 越界 op 单记 unknown 六桶。
 * 无告警全零不编造, 只读快照 holder/阈值禁用不入桶。 */
#define UK_JNI_WARN_HIST_BUCKETS 6
static long long uk_jni_holder_age_warn_hist_by_op[UK_JNI_WARN_OP_SLOTS] /* M1 phase43 */
                                            [UK_JNI_WARN_HIST_BUCKETS];
static long long uk_jni_holder_age_warn_unknown_op_hist /* M1 phase43 */
    [UK_JNI_WARN_HIST_BUCKETS];
static int uk_jni_holder_age_warn_hist_bucket(long long age_ms,
                                              long long threshold_ms) {
    int b;
    for (b = 0; b < UK_JNI_WARN_HIST_BUCKETS - 1; b++)
        if (age_ms < threshold_ms * (2LL << b)) return b;
    return UK_JNI_WARN_HIST_BUCKETS - 1;
}
/* M1 phase26: 告警 episode 严重度直方图逐 op。phase25 观察
 * 直方图受快照频率影响 (同 episode 观察越频入桶越多), 不
 * 冒充 episode 分布。现每 op 六桶 episode 直方图 (桶界同
 * phase25): 每 episode 只占一桶, 随观察年龄增长向上迁移
 * (旧桶减一新桶加一), 低年龄/阈值上调观察不降档, 桶和
 * ==该 op 告警累计 (unknown 同理)。当前 episode 的
 * seq/op/桶打包一字 CAS 抢记迁移, 并发观察只有胜者调账;
 * 迟到旧 episode (seq 小于当前) 不迁移不重计, 同 seq 异
 * op (真实 holder 序号唯一, 不应发生) 首记胜。无告警全零
 * 不编造, 只读快照 holder/阈值禁用不入桶。 */
static long long uk_jni_holder_age_warn_episode_hist_by_op /* M1 phase43 */
    [UK_JNI_WARN_OP_SLOTS][UK_JNI_WARN_HIST_BUCKETS];
static long long uk_jni_holder_age_warn_episode_unknown_op_hist /* M1 phase43 */
    [UK_JNI_WARN_HIST_BUCKETS];
static unsigned long long
    uk_jni_holder_age_warn_episode_hist_state;
/* M1 phase39: 打包 47 位钳界告警面 (phase38 登记余项)。
 * holder_seq 超 2^47-1 (或负) 打包钳界后直方图迁移/迟到
 * 判定退化同界口径, 此前静默无从判读是否已退化。现每次
 * hist_note 钳界单计 pack_clamped (逐观察计数, 同 episode
 * 重复观察重复计, 不冒充 episode 数), 账本串尾追加 +
 * machineCaps JSON 同回传; 去重面仍全 64 位不受影响。 */
static int uk_jni_holder_age_warn_episode_hist_pack_clamped; /* M1 phase39 */
static void uk_jni_holder_age_warn_episode_hist_add(int op_code,
                                                    int bucket,
                                                    int delta) {
    /* M1 phase43: +1 饱和增, 迁移 -1 原子减 (桶和==累计保持) */
    if (op_code >= 0 && op_code < UK_JNI_WARN_OP_SLOTS) {
        if (delta > 0)
            uk_jni_lock_count_inc(
                &uk_jni_holder_age_warn_episode_hist_by_op[op_code]
                                                         [bucket]);
        else
            uk_jni_ledger_add_ll(
                &uk_jni_holder_age_warn_episode_hist_by_op[op_code]
                                                         [bucket],
                delta);
    } else if (delta > 0)
        uk_jni_lock_count_inc(
            &uk_jni_holder_age_warn_episode_unknown_op_hist[bucket]);
    else
        uk_jni_ledger_add_ll(
            &uk_jni_holder_age_warn_episode_unknown_op_hist[bucket],
            delta);
}
static void uk_jni_holder_age_warn_episode_hist_note(
    int holder_op, long long holder_seq, int bucket) { /* M1 phase38 */
    int op_code = holder_op >= 0 &&
                          holder_op < UK_JNI_WARN_OP_SLOTS
                      ? holder_op
                      : UK_JNI_WARN_OP_SLOTS;
    /* M1 phase38: 打包 seq 域扩 47 位 (bits16-62), 超界钳 */
    if (holder_seq > 0x7fffffffffffLL) {
        uk_jni_ledger_inc_saturating_i( /* M1 phase39 */
            &uk_jni_holder_age_warn_episode_hist_pack_clamped);
        holder_seq = 0x7fffffffffffLL;
    }
    if (holder_seq < 0) {
        uk_jni_ledger_inc_saturating_i( /* M1 phase39 */
            &uk_jni_holder_age_warn_episode_hist_pack_clamped);
        holder_seq = 0;
    }
    unsigned long long want =
        (1ULL << 63) |
        ((unsigned long long)holder_seq << 16) |
        ((unsigned long long)(unsigned int)op_code << 8) |
        (unsigned long long)(unsigned int)bucket;
#if defined(__GNUC__) || defined(__clang__)
    for (;;) {
        unsigned long long cur = __atomic_load_n(
            &uk_jni_holder_age_warn_episode_hist_state,
            __ATOMIC_RELAXED);
        int migrate = 0, cur_bucket = 0;
        if (cur & (1ULL << 63)) {
            long long cur_seq = (long long)((cur >> 16) & 0x7fffffffffffULL); /* M1 phase38 */
            int cur_op = (int)((cur >> 8) & 0xffULL);
            cur_bucket = (int)(cur & 0xffULL);
            if (holder_seq < cur_seq) return; /* 迟到旧 episode */
            if (holder_seq == cur_seq) {
                if (op_code != cur_op || bucket <= cur_bucket)
                    return;
                migrate = 1;
            }
        }
        if (__atomic_compare_exchange_n(
                &uk_jni_holder_age_warn_episode_hist_state, &cur,
                want, 1, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
            if (migrate)
                uk_jni_holder_age_warn_episode_hist_add(
                    op_code, cur_bucket, -1);
            uk_jni_holder_age_warn_episode_hist_add(op_code,
                                                    bucket, 1);
            return;
        }
    }
#else
    { unsigned long long cur =
          uk_jni_holder_age_warn_episode_hist_state;
      int migrate = 0, cur_bucket = 0;
      if (cur & (1ULL << 63)) {
          long long cur_seq = (long long)((cur >> 16) & 0x7fffffffffffULL); /* M1 phase38 */
          int cur_op = (int)((cur >> 8) & 0xffULL);
          cur_bucket = (int)(cur & 0xffULL);
          if (holder_seq < cur_seq) return;
          if (holder_seq == cur_seq) {
              if (op_code != cur_op || bucket <= cur_bucket)
                  return;
              migrate = 1;
          }
      }
      uk_jni_holder_age_warn_episode_hist_state = want;
      if (migrate)
          uk_jni_holder_age_warn_episode_hist_add(op_code,
                                                  cur_bucket, -1);
      uk_jni_holder_age_warn_episode_hist_add(op_code, bucket, 1); }
#endif
}
static void uk_jni_holder_age_warn_count(int holder_op) {
    uk_jni_lock_count_inc(&uk_jni_holder_age_warn_total); /* M1 phase43 */
    if (holder_op >= 0 && holder_op < UK_JNI_WARN_OP_SLOTS)
        uk_jni_lock_count_inc( /* M1 phase43 */
            &uk_jni_holder_age_warn_by_op[holder_op]);
    else
        uk_jni_lock_count_inc(&uk_jni_holder_age_warn_unknown_op); /* M1 phase43 */
}
static void uk_jni_holder_age_warn_by_op_format(char *buf, size_t cap) {
    size_t off = 0; int op;
    if (cap) buf[0] = 0;
    for (op = 0; op < UK_JNI_WARN_OP_SLOTS; op++) {
        int n = snprintf(off < cap ? buf + off : buf,
                         off < cap ? cap - off : 0,
                         "%s%s:%lld", op ? "," : "", /* M1 phase43 */
                         uk_jni_op_name(op),
                         uk_jni_ledger_load_ll(
                             &uk_jni_holder_age_warn_by_op[op]));
        if (n < 0) { if (cap) buf[0] = 0; return; }
        off += (size_t)n;
    }
    if (off >= cap && cap) buf[0] = 0;
}
/* M1 phase23: 逐 op 最近时刻同源格式化 (定序全 12 op) */
static void uk_jni_holder_age_warn_last_ms_by_op_format(char *buf,
                                                        size_t cap) {
    size_t off = 0; int op;
    if (cap) buf[0] = 0;
    for (op = 0; op < UK_JNI_WARN_OP_SLOTS; op++) {
        int n = snprintf(off < cap ? buf + off : buf,
                         off < cap ? cap - off : 0,
                         "%s%s:%lld", op ? "," : "",
                         uk_jni_op_name(op),
                         uk_jni_ledger_load_ll(
                             &uk_jni_holder_age_warn_last_ms_by_op[op]));
        if (n < 0) { if (cap) buf[0] = 0; return; }
        off += (size_t)n;
    }
    if (off >= cap && cap) buf[0] = 0;
}
/* M1 phase24: 逐 op 最大年龄同源格式化 (定序全 12 op) */
static void uk_jni_holder_age_warn_max_age_ms_by_op_format(
    char *buf, size_t cap) {
    size_t off = 0; int op;
    if (cap) buf[0] = 0;
    for (op = 0; op < UK_JNI_WARN_OP_SLOTS; op++) {
        int n = snprintf(off < cap ? buf + off : buf,
                         off < cap ? cap - off : 0,
                         "%s%s:%lld", op ? "," : "",
                         uk_jni_op_name(op),
                         uk_jni_ledger_load_ll(
                             &uk_jni_holder_age_warn_max_age_ms_by_op[op]));
        if (n < 0) { if (cap) buf[0] = 0; return; }
        off += (size_t)n;
    }
    if (off >= cap && cap) buf[0] = 0;
}
/* M1 phase25: 逐 op 直方图同源格式化 (定序全 12 op, 六桶
 * 斜杠分隔); unknown 单串同口径 */
static void uk_jni_holder_age_warn_hist_format_one(
    char *buf, size_t cap, /* M1 phase43 */
    long long hist[UK_JNI_WARN_HIST_BUCKETS]) {
    int n = snprintf(buf, cap, "%lld/%lld/%lld/%lld/%lld/%lld",
                     uk_jni_ledger_load_ll(&hist[0]),
                     uk_jni_ledger_load_ll(&hist[1]),
                     uk_jni_ledger_load_ll(&hist[2]),
                     uk_jni_ledger_load_ll(&hist[3]),
                     uk_jni_ledger_load_ll(&hist[4]),
                     uk_jni_ledger_load_ll(&hist[5]));
    if ((n < 0 || (size_t)n >= cap) && cap) buf[0] = 0;
}
static void uk_jni_holder_age_warn_hist_by_op_format(char *buf,
                                                     size_t cap) {
    size_t off = 0; int op;
    if (cap) buf[0] = 0;
    for (op = 0; op < UK_JNI_WARN_OP_SLOTS; op++) {
        char one[160]; /* M1 phase43 */
        int n;
        uk_jni_holder_age_warn_hist_format_one(
            one, sizeof(one),
            uk_jni_holder_age_warn_hist_by_op[op]);
        n = snprintf(off < cap ? buf + off : buf,
                     off < cap ? cap - off : 0,
                     "%s%s:%s", op ? "," : "",
                     uk_jni_op_name(op), one);
        if (n < 0) { if (cap) buf[0] = 0; return; }
        off += (size_t)n;
    }
    if (off >= cap && cap) buf[0] = 0;
}
static void uk_jni_holder_age_warn_unknown_op_hist_format(
    char *buf, size_t cap) {
    uk_jni_holder_age_warn_hist_format_one(
        buf, cap, uk_jni_holder_age_warn_unknown_op_hist);
}
/* M1 phase26: 逐 op episode 直方图同源格式化 (定序全 12 op,
 * 六桶斜杠分隔); unknown 单串同口径 */
static void uk_jni_holder_age_warn_episode_hist_by_op_format(
    char *buf, size_t cap) {
    size_t off = 0; int op;
    if (cap) buf[0] = 0;
    for (op = 0; op < UK_JNI_WARN_OP_SLOTS; op++) {
        char one[160]; /* M1 phase43 */
        int n;
        uk_jni_holder_age_warn_hist_format_one(
            one, sizeof(one),
            uk_jni_holder_age_warn_episode_hist_by_op[op]);
        n = snprintf(off < cap ? buf + off : buf,
                     off < cap ? cap - off : 0,
                     "%s%s:%s", op ? "," : "",
                     uk_jni_op_name(op), one);
        if (n < 0) { if (cap) buf[0] = 0; return; }
        off += (size_t)n;
    }
    if (off >= cap && cap) buf[0] = 0;
}
static void uk_jni_holder_age_warn_episode_unknown_op_hist_format(
    char *buf, size_t cap) {
    uk_jni_holder_age_warn_hist_format_one(
        buf, cap, uk_jni_holder_age_warn_episode_unknown_op_hist);
}
static long long uk_jni_holder_age_warn_last_ms;
static int uk_jni_holder_age_warn_last_holder = -1;
static long long uk_jni_holder_age_warn_episode_seq; /* M1 phase38 */
/* M1 phase27: episode 结束终局严重度入账。phase26 episode
 * 直方图观察驱动, episode 结束前无人读快照则最终严重度
 * 不入账。现释放锁前以终局年龄记账 (见
 * uk_jni_holder_age_warn_final_note): 超阈值入累计/episode
 * 直方图终局桶, 已观察者向上迁移不降档, 未观察者首次
 * 计数; final_total=终局入账 episode 数, final_first_total=
 * 其中首次在终局计数者 (快照从未观察到)。终局不入
 * phase25 观察直方图, 观察口径不变。 */
static long long uk_jni_holder_age_warn_final_total; /* M1 phase43 */
static long long uk_jni_holder_age_warn_final_first_total; /* M1 phase43 */
/* 累计去重单源: 只认单调前进的 episode 序号 (M1 phase26),
 * 本次抢记成功回 1, 迟到旧 episode/已计数回 0。 */
static int uk_jni_holder_age_warn_count_episode(int holder_op,
                                                long long holder_seq) { /* M1 phase38 */
#if defined(__GNUC__) || defined(__clang__)
    long long expected = __atomic_load_n(
        &uk_jni_holder_age_warn_episode_seq, __ATOMIC_RELAXED);
    while (holder_seq > expected) {
        if (__atomic_compare_exchange_n(
                &uk_jni_holder_age_warn_episode_seq, &expected,
                holder_seq, 1, __ATOMIC_RELAXED,
                __ATOMIC_RELAXED)) {
            uk_jni_holder_age_warn_count(holder_op);
            return 1;
        }
    }
    return 0;
#else
    if (holder_seq > uk_jni_holder_age_warn_episode_seq) {
        uk_jni_holder_age_warn_episode_seq = holder_seq;
        uk_jni_holder_age_warn_count(holder_op);
        return 1;
    }
    return 0;
#endif
}
static int uk_jni_holder_age_warn_note(int holder_op, long long holder_seq, /* M1 phase38 */
                                       long long age_ms,
                                       long long threshold_ms,
                                       long long now_ms) {
    int warn = uk_jni_holder_age_warn(holder_op, age_ms, threshold_ms);
    if (!warn) return 0;
    /* M1 phase26/27: 累计去重单源 (迟到旧 episode 不重计) */
    uk_jni_holder_age_warn_count_episode(holder_op, holder_seq);
    uk_jni_ledger_store_ll(&uk_jni_holder_age_warn_last_ms, now_ms);
    /* M1 phase23: 逐 op 最近时刻随每次告警观察更新 */
    if (holder_op >= 0 && holder_op < UK_JNI_WARN_OP_SLOTS)
        uk_jni_ledger_store_ll(
            &uk_jni_holder_age_warn_last_ms_by_op[holder_op], now_ms);
    else
        uk_jni_ledger_store_ll(
            &uk_jni_holder_age_warn_unknown_op_last_ms, now_ms);
    /* M1 phase24: 逐 op 最大年龄随每次告警观察只升不降 */
    if (holder_op >= 0 && holder_op < UK_JNI_WARN_OP_SLOTS)
        uk_jni_ledger_max_ll(
            &uk_jni_holder_age_warn_max_age_ms_by_op[holder_op],
            age_ms);
    else
        uk_jni_ledger_max_ll(
            &uk_jni_holder_age_warn_unknown_op_max_age_ms, age_ms);
    /* M1 phase25: 每次告警观察入直方图一桶 (观察口径);
     * M1 phase26: 同观察供 episode 直方图占桶/向上迁移 */
    { int bucket = uk_jni_holder_age_warn_hist_bucket(age_ms,
                                                      threshold_ms);
      if (holder_op >= 0 && holder_op < UK_JNI_WARN_OP_SLOTS)
          uk_jni_lock_count_inc( /* M1 phase43 */
              &uk_jni_holder_age_warn_hist_by_op[holder_op][bucket]);
      else
          uk_jni_lock_count_inc( /* M1 phase43 */
              &uk_jni_holder_age_warn_unknown_op_hist[bucket]);
      uk_jni_holder_age_warn_episode_hist_note(holder_op,
                                               holder_seq,
                                               bucket); }
    uk_jni_ledger_store_i(&uk_jni_holder_age_warn_last_holder,
                          holder_op);
    return 1;
}
/* M1 phase27: 终局记账 (释放锁前调用, holder 仍登记)。
 * 与快照观察同判定 (只读快照 holder/阈值禁用/未达阈值
 * 不入账): 累计去重、最近时刻/最大年龄/episode 直方图
 * 终局桶同源更新, 但不入 phase25 观察直方图。阈值以
 * 释放时刻现读为准; 终局后迟到快照观察同 episode 不
 * 重计不降档 (去重/迁移口径同 phase26)。只入账不拒绝。 */
static int uk_jni_holder_age_warn_final_note(int holder_op,
                                             long long holder_seq, /* M1 phase38 */
                                             long long age_ms,
                                             long long threshold_ms,
                                             long long now_ms) {
    int newly;
    if (!uk_jni_holder_age_warn(holder_op, age_ms, threshold_ms))
        return 0;
    newly = uk_jni_holder_age_warn_count_episode(holder_op,
                                                 holder_seq);
    uk_jni_ledger_store_ll(&uk_jni_holder_age_warn_last_ms, now_ms);
    if (holder_op >= 0 && holder_op < UK_JNI_WARN_OP_SLOTS) {
        uk_jni_ledger_store_ll(
            &uk_jni_holder_age_warn_last_ms_by_op[holder_op], now_ms);
        uk_jni_ledger_max_ll(
            &uk_jni_holder_age_warn_max_age_ms_by_op[holder_op],
            age_ms);
    } else {
        uk_jni_ledger_store_ll(
            &uk_jni_holder_age_warn_unknown_op_last_ms, now_ms);
        uk_jni_ledger_max_ll(
            &uk_jni_holder_age_warn_unknown_op_max_age_ms, age_ms);
    }
    uk_jni_holder_age_warn_episode_hist_note(
        holder_op, holder_seq,
        uk_jni_holder_age_warn_hist_bucket(age_ms, threshold_ms));
    uk_jni_ledger_store_i(&uk_jni_holder_age_warn_last_holder,
                          holder_op);
    uk_jni_lock_count_inc(&uk_jni_holder_age_warn_final_total); /* M1 phase43 */
    if (newly)
        uk_jni_lock_count_inc( /* M1 phase43 */
            &uk_jni_holder_age_warn_final_first_total);
    return 1;
}
/* phase17: 返回 0 已获取 (调用方须 release), 1 回调等待
 * 超时拒绝 (未持锁)。等待开始时 holder 在宿主回调内
 * (phase16 疑似回调 join 形态) 且超时配置 >0 时限时:
 * 到期仍未获取即拒绝, 打破回调 join 死等。
 * M1 phase18: 等待开始时不在回调内、等待中途 holder 才进
 * 回调的形态同限时 -- 超时配置 >0 时竞争等待改分片
 * (25ms) timedlock 轮询 callback_depth: 首次观察到进
 * 回调自观察时刻起算期限并单计 dynamic_callback_waits
 * (每等待至多一次, 同入 callback_waits); 回调退出取消
 * 期限恢复正常排队, 再进回调重新起算 (不重复计数)。
 * holder 始终不在回调内的正常排队、超时禁用 (0) 时均
 * 无限等待, 旧串行语义不变。合法长回调期间并发分发
 * 可能被超时拒绝 -- 显式异常+账本, 宿主可调大/禁用
 * 超时, 不冒充已证明 join。时钟失败/非 ETIMEDOUT 错误
 * 回无限等待, 不编造期限不冒充超时。 */
#define UK_JNI_CALLBACK_WAIT_POLL_MS 25LL
static int uk_jni_lock_acquire_tracked(pthread_mutex_t *m, int op) {
    long long start_ms, wait_ms, timeout_ms;
    long long assemble_timeout_ms; /* M1 phase28 */
    int assemble_timed_out = 0;    /* M1 phase28 */
    int holder_op, in_callback, rc;
    uk_jni_assemble_waiter_seq_tls = 0; /* M1 phase35 */
    uk_jni_assemble_wait_holder_seq_tls = 0; /* M1 phase36 */
    if (pthread_mutex_trylock(m) == 0) {
        uk_jni_lock_become_holder(op);
        return 0;
    }
    holder_op = uk_jni_ledger_load_i(&uk_jni_lock_holder_op);
    uk_jni_ledger_store_i(&uk_jni_lock_last_waiter_op, op);
    uk_jni_ledger_store_i(&uk_jni_lock_last_holder_op, holder_op);
    uk_jni_ledger_add_i(&uk_jni_lock_waiters, 1);
    uk_jni_lock_count_inc(&uk_jni_lock_waits); /* M1 phase42 */
    in_callback =
        uk_jni_ledger_load_i(&uk_jni_lock_callback_depth) > 0;
    if (in_callback)
        uk_jni_lock_count_inc( /* M1 phase42 */
            &uk_jni_lock_callback_waits);
    start_ms = uk_jni_now_ms();
    /* M1 phase18: 超时配置等待开始时现读一次 (等待中途
     * 改 env 不追溯本等待); 禁用/时钟失败回无限等待。 */
    timeout_ms = uk_jni_callback_wait_timeout_ms();
    /* M1 phase28: assemble 限时同等待开始现读, 仅 assemble */
    assemble_timeout_ms = op == UK_JNI_OP_ASSEMBLE
        ? uk_jni_assemble_wait_timeout_ms() : 0;
    /* M1 phase35: assemble 限时竞争等待分配 episode 序号;
     * M1 phase36: 分配饱和不回绕, 同点捕获所等 holder
     * episode 序号供记账对位 */
    if (assemble_timeout_ms > 0) {
        long long hseq = uk_jni_ledger_load_ll(&uk_jni_lock_holder_seq); /* M1 phase38 */
        uk_jni_assemble_waiter_seq_tls =
            uk_jni_assemble_waiter_seq_alloc();
        uk_jni_assemble_wait_holder_seq_tls = hseq > 0 ? hseq : 0;
    }
    /* M1 phase30: assemble 限时等待逐 holder 时长分摊 (本地
     * 段账, 到期拒绝入 phase30 全局账; M1 phase31: 期限内
     * 获取入 acquired 全局账) */
    long long assemble_wait_ms_by_holder_op[UK_JNI_WARN_OP_SLOTS];
    long long assemble_wait_ms_unknown = 0;
    int assemble_segment_holder = holder_op;
    long long assemble_segment_since = start_ms;
    { int i; for (i = 0; i < UK_JNI_WARN_OP_SLOTS; i++)
          assemble_wait_ms_by_holder_op[i] = 0; }
    if ((timeout_ms > 0 || assemble_timeout_ms > 0) &&
        start_ms >= 0) {
        long long callback_since = in_callback ? start_ms : -1;
        int counted = in_callback;
        rc = ETIMEDOUT;
        for (;;) {
            long long now_ms = uk_jni_now_ms();
            long long slice_ms = UK_JNI_CALLBACK_WAIT_POLL_MS;
            struct timespec deadline;
            int cur_callback;
            if (now_ms < 0) {   /* 时钟失败不编造期限 */
                pthread_mutex_lock(m);
                rc = 0;
                break;
            }
            if (assemble_timeout_ms > 0) { /* M1 phase30 采样 */
                int cur_holder = uk_jni_ledger_load_i(
                    &uk_jni_lock_holder_op);
                if (cur_holder != assemble_segment_holder) {
                    uk_jni_assemble_wait_segment_note(
                        assemble_wait_ms_by_holder_op,
                        &assemble_wait_ms_unknown,
                        assemble_segment_holder,
                        now_ms - assemble_segment_since);
                    assemble_segment_holder = cur_holder;
                    assemble_segment_since = now_ms;
                }
            }
            cur_callback = uk_jni_ledger_load_i(
                &uk_jni_lock_callback_depth) > 0;
            if (cur_callback && callback_since < 0) {
                callback_since = now_ms;
                if (!counted) {
                    counted = 1;
                    uk_jni_lock_count_inc( /* M1 phase42 */
                        &uk_jni_lock_callback_waits);
                    uk_jni_lock_count_inc( /* M1 phase42 */
                        &uk_jni_lock_dynamic_callback_waits);
                }
            } else if (!cur_callback) {
                callback_since = -1;   /* 退出回调取消期限 */
            }
            if (assemble_timeout_ms > 0) { /* M1 phase28 */
                long long aremain_ms = assemble_timeout_ms -
                    (now_ms - start_ms);
                if (aremain_ms <= 0) {
                    /* M1 phase30: 末段时长入本地分摊账 */
                    uk_jni_assemble_wait_segment_note(
                        assemble_wait_ms_by_holder_op,
                        &assemble_wait_ms_unknown,
                        assemble_segment_holder,
                        now_ms - assemble_segment_since);
                    assemble_segment_since = now_ms;
                    assemble_timed_out = 1;
                    rc = ETIMEDOUT; break;
                }
                if (aremain_ms < slice_ms) slice_ms = aremain_ms;
            }
            if (callback_since >= 0) {
                long long remain_ms =
                    timeout_ms - (now_ms - callback_since);
                if (remain_ms <= 0) { rc = ETIMEDOUT; break; }
                if (remain_ms < slice_ms) slice_ms = remain_ms;
            }
            if (clock_gettime(CLOCK_REALTIME, &deadline) != 0) {
                pthread_mutex_lock(m); /* 时钟失败不编造期限 */
                rc = 0;
                break;
            }
            deadline.tv_sec += (time_t)(slice_ms / 1000);
            deadline.tv_nsec += (long)(slice_ms % 1000) * 1000000L;
            if (deadline.tv_nsec >= 1000000000L) {
                deadline.tv_sec++;
                deadline.tv_nsec -= 1000000000L;
            }
            rc = pthread_mutex_timedlock(m, &deadline);
            if (rc == 0) break;
            if (rc != ETIMEDOUT) {
                /* 非超时错误不冒充超时拒绝: 回无限等待 */
                pthread_mutex_lock(m);
                rc = 0;
                break;
            }
            /* 分片到期: 回环重查回调态/期限 (M1 phase18) */
        }
    } else {
        pthread_mutex_lock(m);
        rc = 0;
    }
    uk_jni_ledger_add_i(&uk_jni_lock_waiters, -1);
    wait_ms = (start_ms >= 0 && uk_jni_now_ms() >= start_ms)
            ? uk_jni_now_ms() - start_ms : -1;
    uk_jni_ledger_store_ll(&uk_jni_lock_last_wait_ms, wait_ms);
    if (wait_ms > uk_jni_ledger_load_ll(&uk_jni_lock_wait_max_ms))
        uk_jni_ledger_store_ll(&uk_jni_lock_wait_max_ms, wait_ms);
    if (rc == ETIMEDOUT) {
        /* M1 phase28: assemble 到期单计, 不冒充 callback;
         * M1 phase29: 同点按到期时刻 holder op 分账;
         * M1 phase30: 同点入逐 holder 等待时长分摊账 */
        if (assemble_timed_out)
            uk_jni_assemble_wait_timeout_note(
                assemble_wait_ms_by_holder_op,
                assemble_wait_ms_unknown);
        else
            uk_jni_lock_count_inc( /* M1 phase42 */
                &uk_jni_lock_callback_wait_timeouts);
        uk_jni_assemble_waiter_seq_tls = 0; /* M1 phase35 */
        uk_jni_assemble_wait_holder_seq_tls = 0; /* M1 phase36 */
        return 1;   /* 未持锁, 不登记 holder */
    }
    /* M1 phase31: assemble 限时内竞争获取成功, 末段时长入
     * 本地分摊账后同点入 acquired 全局账 (时钟失败不编造
     * 末段, 已采样段照入; 限时未启用不入账) */
    if (assemble_timeout_ms > 0) {
        long long now_ms = uk_jni_now_ms();
        if (now_ms >= 0 && assemble_segment_since >= 0 &&
            now_ms >= assemble_segment_since)
            uk_jni_assemble_wait_segment_note(
                assemble_wait_ms_by_holder_op,
                &assemble_wait_ms_unknown,
                assemble_segment_holder,
                now_ms - assemble_segment_since);
        uk_jni_assemble_acquired_wait_note(
            assemble_wait_ms_by_holder_op,
            assemble_wait_ms_unknown);
    }
    uk_jni_assemble_waiter_seq_tls = 0; /* M1 phase35 */
    uk_jni_assemble_wait_holder_seq_tls = 0; /* M1 phase36 */
    uk_jni_lock_become_holder(op);
    return 0;
}
static void uk_jni_lock_release_tracked(pthread_mutex_t *m) {
    /* M1 phase27: 释放前终局严重度入账 (年龄未知不编造) */
    { int holder_op = uk_jni_ledger_load_i(&uk_jni_lock_holder_op);
      long long since = uk_jni_ledger_load_ll(
          &uk_jni_lock_holder_since_ms);
      long long now_ms = uk_jni_now_ms();
      if (holder_op >= 0 && since > 0 && now_ms >= since)
          uk_jni_holder_age_warn_final_note(
              holder_op,
              uk_jni_ledger_load_ll(&uk_jni_lock_holder_seq), /* M1 phase38 */
              now_ms - since,
              uk_jni_holder_age_warn_threshold_ms(), now_ms); }
    uk_jni_ledger_store_i(&uk_jni_lock_holder_op, -1);
    uk_jni_ledger_store_ll(&uk_jni_lock_holder_since_ms, 0);
    pthread_mutex_unlock(m);
}
static void uk_jni_callback_enter(void) {
    uk_jni_ledger_add_i(&uk_jni_lock_callback_depth, 1);
}
static void uk_jni_callback_exit(void) {
    int d;
#if defined(__GNUC__) || defined(__clang__)
    d = __atomic_add_fetch(&uk_jni_lock_callback_depth, -1,
                           __ATOMIC_RELAXED);
    if (d < 0)
        __atomic_store_n(&uk_jni_lock_callback_depth, 0,
                         __ATOMIC_RELAXED);
#else
    d = --uk_jni_lock_callback_depth;
    if (d < 0) uk_jni_lock_callback_depth = 0;
#endif
}
/* M1 phase19: machineCaps 无锁账本快照判定。machineCaps
 * 是只读诊断面, 死等/长持锁进行中恰是最需要读账本的
 * 时刻, 旧面却经分发排队 uk_jni_lock (等待同样动态
 * 限时拒绝), 读不到。现: 锁空闲、无等待者且非同线程
 * 重入时 trylock 走一致快照 (holder 登记 machineCaps);
 * 锁被占/同线程回调重入 (locked_depth>0, 不自锁)/
 * 有等待者排队 (不插队抢锁) 时不等待不拒绝, 回 0 由
 * 调用方原子读账本走无锁快照并计数。快照面不登记
 * 等待者、不扰动 holder/waits 账本。 */
static long long uk_jni_caps_lockfree_snapshots; /* M1 phase44 */
/* M1 phase20: finding 只读快照 lockfree 累计 (与 caps 分账) */
static long long uk_jni_finding_lockfree_snapshots; /* M1 phase44 */
/* M1 phase21: profiles 只读快照 lockfree 累计 (分账) */
static long long uk_jni_profiles_lockfree_snapshots; /* M1 phase44 */
/* M1 phase66: assemble 计算豁免累计 (分账): lockfree_calls
 * 全部豁免执行, reentrant_calls 其中回调/生命周期内联
 * 子集 (reentrant<=lockfree); 饱和加同 phase44 口径。 */
static long long uk_jni_assemble_lockfree_calls; /* M1 phase66 */
static long long uk_jni_assemble_reentrant_calls; /* M1 phase66 */
static int uk_jni_caps_snapshot_trylock(pthread_mutex_t *m,
                                        int op,
                                        int locked_depth) {
    if (locked_depth > 0) return 0;
    if (uk_jni_ledger_load_i(&uk_jni_lock_waiters) > 0)
        return 0;
    if (pthread_mutex_trylock(m) != 0) return 0;
    uk_jni_lock_become_holder(op);
    return 1;
}
static void uk_jni_caps_snapshot_note_lockfree(void) {
    uk_jni_lifecycle_count_add( /* M1 phase44 */
        &uk_jni_caps_lockfree_snapshots, 1);
}
/* 账本格式化: "holder=X;holder_age_ms=A;in_callback=B;
 * waiters=W;waits=T;callback_waits=C;last_waiter=Y;
 * last_holder=Z;last_wait_ms=L;max_wait_ms=M;
 * callback_wait_timeouts=N;timeout_ms=T;
 * dynamic_callback_waits=D;holder_age_warn_ms=W;
 * holder_age_warn=A;holder_age_warn_total=T;
 * holder_age_warn_last_ms=L;holder_age_warn_last_holder=H;
 * holder_age_warn_by_op=op:N,...;holder_age_warn_unknown_op=U;
 * holder_age_warn_last_ms_by_op=op:L,...;
 * holder_age_warn_unknown_op_last_ms=V;
 * holder_age_warn_max_age_ms_by_op=op:A,...;
 * holder_age_warn_unknown_op_max_age_ms=M;
 * holder_age_warn_hist_by_op=op:b0/b1/b2/b3/b4/b5,...;
 * holder_age_warn_unknown_op_hist=b0/b1/b2/b3/b4/b5;
 * holder_age_warn_episode_hist_by_op=op:b0/b1/b2/b3/b4/b5,...;
 * holder_age_warn_episode_unknown_op_hist=b0/b1/b2/b3/b4/b5;
 * holder_age_warn_final_total=F;
 * holder_age_warn_final_first_total=G"
 * (phase17/M1 phase18/20/21/22/23/24/25/26/27 尾追加,
 * 旧字段序不变), 返回当前
 * 等待者数。无 holder/无等待记录 op 回 none, 年龄/时长
 * 无记录回 -1 不编造。buf 放不下整串清空不截半串。 */
static int uk_jni_lock_wait_format(char *buf, size_t cap,
                                   long long now_ms) {
    long long holder_seq = uk_jni_ledger_load_ll(&uk_jni_lock_holder_seq); /* M1 phase38 */
    int holder_op = uk_jni_ledger_load_i(&uk_jni_lock_holder_op);
    int waiter_op = uk_jni_ledger_load_i(&uk_jni_lock_last_waiter_op);
    int last_holder = uk_jni_ledger_load_i(&uk_jni_lock_last_holder_op);
    int waiters = uk_jni_ledger_load_i(&uk_jni_lock_waiters);
    long long since = uk_jni_ledger_load_ll(
        &uk_jni_lock_holder_since_ms);
    long long age_ms = holder_op >= 0 && since > 0 &&
                       now_ms >= since ? now_ms - since : -1LL;
    long long warn_ms = uk_jni_holder_age_warn_threshold_ms();
    int warn, warn_last_holder;
    /* M1 phase21: 告警累计只在 episode 序号读数稳定时记账,
     * 读数跨 episode 拼接不误记 (下次快照再记)。 */
    if (uk_jni_ledger_load_ll(&uk_jni_lock_holder_seq) == holder_seq) /* M1 phase38 */
        warn = uk_jni_holder_age_warn_note(holder_op, holder_seq,
                                           age_ms, warn_ms, now_ms);
    else
        warn = uk_jni_holder_age_warn(holder_op, age_ms, warn_ms);
    warn_last_holder = uk_jni_ledger_load_i(
        &uk_jni_holder_age_warn_last_holder);
    /* M1 phase22: 分账串同源格式化尾追加 */
    char warn_by_op[512]; /* M1 phase43 */
    uk_jni_holder_age_warn_by_op_format(warn_by_op,
                                        sizeof(warn_by_op));
    /* M1 phase23: 逐 op 最近时刻串同源格式化尾追加 */
    char warn_last_by_op[512];
    uk_jni_holder_age_warn_last_ms_by_op_format(
        warn_last_by_op, sizeof(warn_last_by_op));
    /* M1 phase24: 逐 op 最大年龄串同源格式化尾追加 */
    char warn_max_by_op[512];
    uk_jni_holder_age_warn_max_age_ms_by_op_format(
        warn_max_by_op, sizeof(warn_max_by_op));
    /* M1 phase25: 逐 op 直方图串同源格式化尾追加 */
    char warn_hist_by_op[2048]; /* M1 phase43 */
    uk_jni_holder_age_warn_hist_by_op_format(
        warn_hist_by_op, sizeof(warn_hist_by_op));
    char warn_unknown_hist[160]; /* M1 phase43 */
    uk_jni_holder_age_warn_unknown_op_hist_format(
        warn_unknown_hist, sizeof(warn_unknown_hist));
    /* M1 phase26: 逐 op episode 直方图串同源格式化尾追加 */
    char warn_episode_hist_by_op[2048]; /* M1 phase43 */
    uk_jni_holder_age_warn_episode_hist_by_op_format(
        warn_episode_hist_by_op, sizeof(warn_episode_hist_by_op));
    char warn_episode_unknown_hist[160]; /* M1 phase43 */
    uk_jni_holder_age_warn_episode_unknown_op_hist_format(
        warn_episode_unknown_hist,
        sizeof(warn_episode_unknown_hist));
    /* M1 phase29: assemble 限时逐 holder 分账串尾追加 */
    char assemble_by_holder[512]; /* M1 phase43 */
    uk_jni_assemble_wait_timeouts_by_holder_op_format(
        assemble_by_holder, sizeof(assemble_by_holder));
    int assemble_last_holder = uk_jni_ledger_load_i(
        &uk_jni_lock_assemble_wait_timeout_last_holder_op);
    /* M1 phase30: assemble 等待时长分摊串尾追加 */
    char assemble_ms_by_holder[512];
    uk_jni_assemble_wait_ms_by_holder_op_format(
        assemble_ms_by_holder, sizeof(assemble_ms_by_holder));
    /* M1 phase31: assemble 期限内获取分摊串尾追加 */
    char assemble_acquired_ms_by_holder[512];
    uk_jni_assemble_acquired_wait_ms_by_holder_op_format(
        assemble_acquired_ms_by_holder,
        sizeof(assemble_acquired_ms_by_holder));
    /* M1 phase32: acquired 最近/最大单次分摊串尾追加 */
    char assemble_acquired_last_ms_by_holder[512];
    uk_jni_assemble_acquired_last_wait_ms_by_holder_op_format(
        assemble_acquired_last_ms_by_holder,
        sizeof(assemble_acquired_last_ms_by_holder));
    char assemble_acquired_max_ms_by_holder[512];
    uk_jni_assemble_acquired_max_wait_ms_by_holder_op_format(
        assemble_acquired_max_ms_by_holder,
        sizeof(assemble_acquired_max_ms_by_holder));
    /* M1 phase33: 到期拒绝最近/最大单次分摊串尾追加 */
    char assemble_wait_last_ms_by_holder[512];
    uk_jni_assemble_wait_last_ms_by_holder_op_format(
        assemble_wait_last_ms_by_holder,
        sizeof(assemble_wait_last_ms_by_holder));
    char assemble_wait_max_ms_by_holder[512];
    uk_jni_assemble_wait_max_ms_by_holder_op_format(
        assemble_wait_max_ms_by_holder,
        sizeof(assemble_wait_max_ms_by_holder));
    int n;
    if (cap) buf[0] = 0;
    n = snprintf(buf, cap,
                 "holder=%s;holder_age_ms=%lld;in_callback=%d;"
                 "waiters=%d;waits=%lld;callback_waits=%lld;" /* M1 phase42 */
                 "last_waiter=%s;last_holder=%s;"
                 "last_wait_ms=%lld;max_wait_ms=%lld;"
                 "callback_wait_timeouts=%lld;timeout_ms=%lld;" /* M1 phase42 */
                 "dynamic_callback_waits=%lld;" /* M1 phase42 */
                 "holder_age_warn_ms=%lld;holder_age_warn=%d;"
                 "holder_age_warn_total=%lld;" /* M1 phase43 */
                 "holder_age_warn_last_ms=%lld;"
                 "holder_age_warn_last_holder=%s;"
                 "holder_age_warn_by_op=%s;"
                 "holder_age_warn_unknown_op=%lld;" /* M1 phase43 */
                 "holder_age_warn_last_ms_by_op=%s;"
                 "holder_age_warn_unknown_op_last_ms=%lld;"
                 "holder_age_warn_max_age_ms_by_op=%s;"
                 "holder_age_warn_unknown_op_max_age_ms=%lld;"
                 "holder_age_warn_hist_by_op=%s;"
                 "holder_age_warn_unknown_op_hist=%s;"
                 "holder_age_warn_episode_hist_by_op=%s;"
                 "holder_age_warn_episode_unknown_op_hist=%s;"
                 /* M1 phase27: 终局入账计数尾追加 */
                 "holder_age_warn_final_total=%lld;" /* M1 phase43 */
                 "holder_age_warn_final_first_total=%lld;" /* M1 phase43 */
                 /* M1 phase28: assemble 限时等待尾追加 */
                 "assemble_wait_timeout_ms=%lld;"
                 "assemble_wait_timeouts=%lld;" /* M1 phase42 */
                 /* M1 phase29: 逐 holder op 分账尾追加 */
                 "assemble_wait_timeouts_by_holder_op=%s;"
                 "assemble_wait_timeouts_unknown_holder_op=%lld;" /* M1 phase43 */
                 "assemble_wait_timeout_last_holder_op=%s;"
                 /* M1 phase30: 逐 holder 等待时长分摊尾追加 */
                 "assemble_wait_ms_by_holder_op=%s;"
                 "assemble_wait_ms_unknown_holder_op=%lld;"
                 "assemble_wait_ms_total=%lld;"
                 /* M1 phase31: 期限内获取分摊尾追加 */
                 "assemble_acquired_waits=%lld;" /* M1 phase43 */
                 "assemble_acquired_wait_ms_by_holder_op=%s;"
                 "assemble_acquired_wait_ms_unknown_holder_op=%lld;"
                 "assemble_acquired_wait_ms_total=%lld;"
                 /* M1 phase32: 最近/最大单次逐 holder 尾追加 */
                 "assemble_acquired_last_wait_ms_by_holder_op=%s;"
                 "assemble_acquired_last_wait_ms_unknown_holder_op=%lld;"
                 "assemble_acquired_last_wait_ms_total=%lld;"
                 "assemble_acquired_max_wait_ms_by_holder_op=%s;"
                 "assemble_acquired_max_wait_ms_unknown_holder_op=%lld;"
                 "assemble_acquired_max_wait_ms_total=%lld;"
                 /* M1 phase33: 到期最近/最大单次逐 holder 尾追加 */
                 "assemble_wait_last_ms_by_holder_op=%s;"
                 "assemble_wait_last_ms_unknown_holder_op=%lld;"
                 "assemble_wait_last_ms_total=%lld;"
                 "assemble_wait_max_ms_by_holder_op=%s;"
                 "assemble_wait_max_ms_unknown_holder_op=%lld;"
                 "assemble_wait_max_ms_total=%lld;"
                 /* M1 phase34: 最近/最大时刻与并列计数尾追加 */
                 "assemble_acquired_last_at_ms=%lld;"
                 "assemble_acquired_max_at_ms=%lld;"
                 "assemble_acquired_max_tie_count=%lld;" /* M1 phase43 */
                 "assemble_wait_last_at_ms=%lld;"
                 "assemble_wait_max_at_ms=%lld;"
                 "assemble_wait_max_tie_count=%lld;" /* M1 phase43 */
                 /* M1 phase35: 等待者序号尾追加 */
                 "assemble_waiter_seq=%lld;" /* M1 phase38 */
                 "assemble_acquired_last_waiter_seq=%lld;" /* M1 phase38 */
                 "assemble_acquired_max_waiter_seq=%lld;" /* M1 phase38 */
                 "assemble_wait_last_waiter_seq=%lld;" /* M1 phase38 */
                 "assemble_wait_max_waiter_seq=%lld;" /* M1 phase38 */
                 /* M1 phase36: 序号饱和与 holder 对位尾追加 */
                 "assemble_waiter_seq_overflows=%d;"
                 "assemble_acquired_last_holder_seq=%lld;" /* M1 phase38 */
                 "assemble_acquired_max_holder_seq=%lld;" /* M1 phase38 */
                 "assemble_wait_last_holder_seq=%lld;" /* M1 phase38 */
                 "assemble_wait_max_holder_seq=%lld;" /* M1 phase38 */
                 /* M1 phase37: holder 序号饱和尾追加 */
                 "holder_seq=%lld;holder_seq_overflows=%d;" /* M1 phase38 */
                 /* M1 phase39: 打包钳界计数尾追加 */
                 "holder_age_warn_episode_hist_pack_clamped=%d",
                 holder_op < 0 ? "none" : uk_jni_op_name(holder_op),
                 age_ms,
                 uk_jni_ledger_load_i(&uk_jni_lock_callback_depth) > 0
                     ? 1 : 0,
                 waiters,
                 uk_jni_ledger_load_ll(&uk_jni_lock_waits),
                 uk_jni_ledger_load_ll(&uk_jni_lock_callback_waits),
                 waiter_op < 0 ? "none" : uk_jni_op_name(waiter_op),
                 last_holder < 0 ? "none"
                                 : uk_jni_op_name(last_holder),
                 uk_jni_ledger_load_ll(&uk_jni_lock_last_wait_ms),
                 uk_jni_ledger_load_ll(&uk_jni_lock_wait_max_ms),
                 uk_jni_ledger_load_ll(
                     &uk_jni_lock_callback_wait_timeouts),
                 uk_jni_callback_wait_timeout_ms(),
                 uk_jni_ledger_load_ll(
                     &uk_jni_lock_dynamic_callback_waits),
                 warn_ms, warn,
                 uk_jni_ledger_load_ll(&uk_jni_holder_age_warn_total),
                 uk_jni_ledger_load_ll(&uk_jni_holder_age_warn_last_ms),
                 warn_last_holder < 0 ? "none"
                     : uk_jni_op_name(warn_last_holder),
                 warn_by_op,
                 uk_jni_ledger_load_ll(
                     &uk_jni_holder_age_warn_unknown_op),
                 warn_last_by_op,
                 uk_jni_ledger_load_ll(
                     &uk_jni_holder_age_warn_unknown_op_last_ms),
                 warn_max_by_op,
                 uk_jni_ledger_load_ll(
                     &uk_jni_holder_age_warn_unknown_op_max_age_ms),
                 warn_hist_by_op, warn_unknown_hist,
                warn_episode_hist_by_op,
                warn_episode_unknown_hist,
                uk_jni_ledger_load_ll(
                    &uk_jni_holder_age_warn_final_total),
                uk_jni_ledger_load_ll(
                    &uk_jni_holder_age_warn_final_first_total),
                uk_jni_assemble_wait_timeout_ms(),
                uk_jni_ledger_load_ll(
                    &uk_jni_lock_assemble_wait_timeouts),
                assemble_by_holder,
                uk_jni_ledger_load_ll(
                    &uk_jni_lock_assemble_wait_timeouts_unknown_holder_op),
                assemble_last_holder < 0 ? "none"
                    : uk_jni_op_name(assemble_last_holder),
                assemble_ms_by_holder,
                uk_jni_ledger_load_ll(
                    &uk_jni_lock_assemble_wait_ms_unknown_holder_op),
                uk_jni_ledger_load_ll(
                    &uk_jni_lock_assemble_wait_ms_total),
                uk_jni_ledger_load_ll(
                    &uk_jni_lock_assemble_acquired_waits),
                assemble_acquired_ms_by_holder,
                uk_jni_ledger_load_ll(
                    &uk_jni_lock_assemble_acquired_wait_ms_unknown_holder_op),
                uk_jni_ledger_load_ll(
                    &uk_jni_lock_assemble_acquired_wait_ms_total),
                assemble_acquired_last_ms_by_holder,
                uk_jni_ledger_load_ll(
                    &uk_jni_lock_assemble_acquired_last_wait_ms_unknown_holder_op),
                uk_jni_ledger_load_ll(
                    &uk_jni_lock_assemble_acquired_last_wait_ms_total),
                assemble_acquired_max_ms_by_holder,
                uk_jni_ledger_load_ll(
                    &uk_jni_lock_assemble_acquired_max_wait_ms_unknown_holder_op),
                uk_jni_ledger_load_ll(
                    &uk_jni_lock_assemble_acquired_max_wait_ms_total),
                assemble_wait_last_ms_by_holder,
                uk_jni_ledger_load_ll(
                    &uk_jni_lock_assemble_wait_last_ms_unknown_holder_op),
                uk_jni_ledger_load_ll(
                    &uk_jni_lock_assemble_wait_last_ms_total),
                assemble_wait_max_ms_by_holder,
                uk_jni_ledger_load_ll(
                    &uk_jni_lock_assemble_wait_max_ms_unknown_holder_op),
                uk_jni_ledger_load_ll(
                    &uk_jni_lock_assemble_wait_max_ms_total),
                uk_jni_ledger_load_ll(
                    &uk_jni_lock_assemble_acquired_last_at_ms),
                uk_jni_ledger_load_ll(
                    &uk_jni_lock_assemble_acquired_max_at_ms),
                uk_jni_ledger_load_ll(
                    &uk_jni_lock_assemble_acquired_max_tie_count),
                uk_jni_ledger_load_ll(
                    &uk_jni_lock_assemble_wait_last_at_ms),
                uk_jni_ledger_load_ll(
                    &uk_jni_lock_assemble_wait_max_at_ms),
                uk_jni_ledger_load_ll(
                    &uk_jni_lock_assemble_wait_max_tie_count),
                uk_jni_ledger_load_ll( /* M1 phase38 */
                    &uk_jni_lock_assemble_waiter_seq),
                uk_jni_ledger_load_ll( /* M1 phase38 */
                    &uk_jni_lock_assemble_acquired_last_waiter_seq),
                uk_jni_ledger_load_ll( /* M1 phase38 */
                    &uk_jni_lock_assemble_acquired_max_waiter_seq),
                uk_jni_ledger_load_ll( /* M1 phase38 */
                    &uk_jni_lock_assemble_wait_last_waiter_seq),
                uk_jni_ledger_load_ll( /* M1 phase38 */
                    &uk_jni_lock_assemble_wait_max_waiter_seq),
                uk_jni_ledger_load_i(
                    &uk_jni_lock_assemble_waiter_seq_overflows),
                uk_jni_ledger_load_ll( /* M1 phase38 */
                    &uk_jni_lock_assemble_acquired_last_holder_seq),
                uk_jni_ledger_load_ll( /* M1 phase38 */
                    &uk_jni_lock_assemble_acquired_max_holder_seq),
                uk_jni_ledger_load_ll( /* M1 phase38 */
                    &uk_jni_lock_assemble_wait_last_holder_seq),
                uk_jni_ledger_load_ll( /* M1 phase38 */
                    &uk_jni_lock_assemble_wait_max_holder_seq),
                uk_jni_ledger_load_ll(&uk_jni_lock_holder_seq), /* M1 phase38 */
                uk_jni_ledger_load_i(
                    &uk_jni_lock_holder_seq_overflows),
                uk_jni_ledger_load_i( /* M1 phase39 */
                    &uk_jni_holder_age_warn_episode_hist_pack_clamped));
    if (n < 0 || (size_t)n >= cap) { if (cap) buf[0] = 0; }
    return waiters;
}

/* phase8: 分发在飞登记。卸载进行中 (unloading) 的新分发显式
 * 拒绝 (NULL + 账本计数), 不与注销/释放竞态; 在飞计数跨
 * worker 线程全程 (外层调用线程登记, join 后注销), guest 内
 * dv_host_call 回调同属在飞, OnUnload 等其归零才释放宿主。
 * phase9: 同线程重入先于在飞登记显式拒绝 -- 本线程已持
 * uk_jni_lock (dv_host_call 回调内宿主重入 native) 或已持
 * 生命周期锁 (OnLoad/OnUnload 内类加载回调重入) 时, 再走
 * dispatch_begin/jni_enter 都是非递归锁自锁死等。拒绝回
 * NULL 并原子计数 (重入线程不持账本锁, 原子增防并发丢数),
 * 不登记在飞 (外层在飞已覆盖), 外层执行不受影响。
 * phase10: 两种拒绝 (重入/卸载中) 均抛 IllegalStateException
 * 区分消息, 不再只回裸 NULL; 抛失败计账本仍回 NULL。
 * phase11: 拒绝记录 last op/reason/深度/序号供 machineCaps
 * 事后判读; 且拒绝判定先于 pending 入口守卫 -- 入口已有
 * pending 时旧面直接回 NULL, 重入/卸载拒绝不计数不记录,
 * 账本与实际拒绝脱节。现 pending 在场仍计数+记录, 抛面
 * 计 throw_failed 且不清除宿主既有 pending (原样传播);
 * 非拒绝的 pending 入口在在飞登记后注销回 NULL, pending
 * 同样原样保留。 */
static jstring uk_jni_dispatch(JNIEnv *env, enum uk_jni_op op,
                               const struct uk_jni_args *a) {
    jstring r;
    if (!env) return NULL;
    /* M1 phase19: machineCaps 只读诊断面豁免排队/重入/
     * 卸载拒绝 -- 死等/长持锁/回调内/卸载中均可读账本
     * 快照 (locked 一致快照或 lockfree 原子快照, 见
     * jni_machine_caps_entry); 不登记在飞 (不触碰宿主/
     * guest 状态, 注册账本拷贝由生命周期锁防撕裂),
     * pending 异常仍原样回 NULL。 */
    if (op == UK_JNI_OP_MACHINE_CAPS)
        return jni_machine_caps_entry(env);
    /* M1 phase20: findingExport/Page 只读登记快照同豁免 --
     * 长 guest 持锁/回调内/卸载中均可读 FINDING 登记
     * (locked 一致快照或 lockfree 同步拷贝快照, 见
     * jni_finding_export_entry); 不登记在飞, pending
     * 异常仍原样回 NULL。只登记不拒绝口径不变。 */
    if (op == UK_JNI_OP_FINDING_EXPORT ||
        op == UK_JNI_OP_FINDING_EXPORT_PAGE)
        return jni_finding_export_entry(env, op, a);
    /* M1 phase21: profiles 只读表快照同豁免 -- uk_profiles
     * 为 static const 不可变表, 格式化逐调用堆缓冲, 无共享
     * 可变状态; 长 guest 持锁/回调内/卸载中均可读
     * (locked/lockfree 见 jni_profiles_entry); 不登记在飞,
     * pending 异常仍原样回 NULL。 */
    if (op == UK_JNI_OP_PROFILES)
        return jni_profiles_entry(env);
    /* M1 phase22: assemble 只读校验豁免评估结论 -- 不可直
     * 豁免。uk_arm64_assemble 非纯函数: 汇编器含 static
     * 全局缓冲 (prep_tokbuf/instr_outbuf, src/uk_arm64_asm.c),
     * 并发/重入调用互踩全局状态, 与 profiles 不可变表
     * 不同。assemble 维持正常分发 (排队 uk_jni_lock/重入
     * 拒绝/在飞登记), 待汇编器全局状态收进上下文并差分
     * 证明可重入后再评估, 不冒充已豁免。
     * M1 phase63/64 进展: prep_tokbuf 已线程本地, strtok
     * 40 序列已逐序列 strtok_r 独立 saveptr; Rust 侧
     * uk_rs_asm_* 内部状态未清, 豁免仍未达。
     * M1 phase65 普查: Rust asm 路径 20 模块零全局/零
     * 线程本地/零锁 (28 入口全 catch_unwind, 句柄逐调用
     * Box), C 汇编器可变文件级状态只剩 prep_tokbuf
     * 线程本地 + selftest 诊断全局 (JNI 不可达); C/Rust
     * 双路径 8 线程并发差分各 1200 例与串行金标逐字节
     * 一致。汇编器状态阻塞已清; 豁免仍未直开 -- 分发层
     * 在飞/生命周期/等待账口径须先设计 (phase66 候选),
     * 不冒充已豁免。
     * M1 phase66 分发层设计落地, 计算豁免直开: 正常面
     * 仍登记在飞 (卸载拒绝/等待口径不变) + 大栈 worker,
     * 但不持 uk_jni_lock 排队 (dispatch_locked 分支);
     * 回调重入 (locked_depth>0, 外层在飞已覆盖) 与生命
     * 周期内 (lifecycle_depth>0, 本线程持生命周期锁, 登记
     * 在飞会自锁) 内联执行不重复登记, 卸载等外层在飞
     * 归零时内联 assemble 已随外层收尾, 不与注销竞态;
     * cj 本地引用表改线程本地 + 入口帧登记/回滚, 并发
     * 与嵌套帧互不截断; 等待账 assemble_wait_* 停增
     * 历史保留, 豁免执行另计 lockfree/reentrant 分账。
     * pending 异常仍原样回 NULL 不计数。
     * M1 phase67 回调内联宿主差分实证: deviceVirt 真档
     * location 宿主回调 (locked_depth>0) 内重入 assemble
     * 对串行金标逐字节一致, 嵌套非豁免 op 仍拒绝、
     * profiles 豁免快照可读, lockfree/reentrant 分账
     * 对账 (见 MODULE-JNI-CONTRACT-phase67.md)。
     * M1 phase68 生命周期内联宿主差分实证: mock VM 在
     * OnUnload 注销/释放与重载 OnLoad 查找/注册/保留回调内
     * (lifecycle_depth>0) 重入 assemble 对串行金标逐字节
     * 一致, 嵌套非豁免 op 仍拒绝、profiles 豁免快照可读,
     * lockfree/reentrant 分账对账 (见
     * MODULE-JNI-CONTRACT-phase68.md); mock 回调不冒充真
     * VM 在此处回调。
     * M1 phase69 卸载等待他线程宿主差分实证: deviceVirt
     * 真档宿主回调阻塞持在飞, OnUnload 置 unloading 等
     * 在飞 (unload_waits+1, 等待期不完成), 他线程正常面
     * assemble/deviceVirt 均 unloading 拒绝不排队
     * (rejected_unloading+2, lockfree 不计数),
     * profiles/machineCaps 豁免可读; 释放后在飞与卸载
     * 完成、重载金标一致 (见
     * MODULE-JNI-CONTRACT-phase69.md)。
     * M1 phase70 OnLoad 持锁他线程宿主差分实证: 重载
     * OnLoad 在 FindClass 回调阻塞持生命周期锁全程注册,
     * 他线程正常面 assemble/deviceVirt、并发 OnLoad 与
     * machineCaps 账本拷贝均排队等待不拒绝 (不完成、
     * 无 ThrowNew、rejected 账不变), profiles 豁免快照
     * 可读; 释放后注册串行完成 (RegisterNatives 两笔),
     * 排队 assemble 对金标一致、lockfree+1 分账对账 (见
     * MODULE-JNI-CONTRACT-phase70.md)。
     * M1 phase71 OnUnload 注销持锁他线程宿主差分实证:
     * 在飞为零时 OnUnload 不进 cond 等待 (unload_waits
     * 不增), 在 UnregisterNatives 回调阻塞持生命周期锁
     * 全程注销/释放, 他线程正常面 assemble/deviceVirt、
     * 并发 OnUnload 与 machineCaps 账本拷贝均排队等待
     * 不拒绝 (不完成、无 ThrowNew、rejected 账不变),
     * profiles 豁免快照可读; 释放后注销串行收尾、
     * 并发卸载幂等 (last_unregistered=0), 排队与重载
     * assemble 对金标一致、lockfree+3 分账对账 (见
     * MODULE-JNI-CONTRACT-phase71.md)。
     * M1 phase72 OnUnload 持锁并发 OnLoad 宿主差分实证:
     * 在飞为零时 OnUnload 不进 cond 等待 (unload_waits
     * 不增), 在 UnregisterNatives 回调阻塞持生命周期锁
     * 全程注销/释放, 并发 OnLoad 与正常面 assemble 均
     * 排队等待不拒绝 (不完成、注册不交叉注销、无
     * ThrowNew、rejected 账不变), profiles 豁免快照
     * 可读; 释放后注销收尾、排队 OnLoad 串行注册
     * (单/双并发 RegisterNatives 一/两笔、回
     * JNI_VERSION_1_6), 排队与重载 assemble 对金标
     * 一致、lockfree+3 分账对账 (见
     * MODULE-JNI-CONTRACT-phase72.md)。
     * M1 phase73 OnUnload 等待期并发 OnLoad 宿主差分实证:
     * 在飞非零 OnUnload cond 等待释放锁期, 并发 OnLoad
     * 排队等卸载收尾不注册进卸载世代 (旧面直接注册后被
     * 收尾注销清账, 真缺陷已修: unloading 计数 + OnLoad
     * 等待 + 收尾广播), 等待期 assemble 仍 unloading
     * 拒绝、profiles 豁免可读; 双并发卸载同等在飞时
     * OnLoad 等两者收尾, 释放后串行注册一笔回
     * JNI_VERSION_1_6、assemble 对金标一致、lockfree+2
     * 分账对账 (见 MODULE-JNI-CONTRACT-phase73.md)。
     * M1 phase74 OnUnload 等待期双排队 OnLoad 与错 VM
     * 卸载宿主差分实证: 在飞非零 OnUnload cond 等待期
     * 双并发 OnLoad 均排队不注册, 错 VM OnUnload 此期
     * 立即返回不误放行排队、不误清注册、不计 unload;
     * 等待期 assemble 仍 unloading 拒绝、profiles 豁免;
     * 释放后卸载收尾、双排队 OnLoad 串行各注册一笔回
     * JNI_VERSION_1_6, 空闲错 VM 卸载不误清双注册,
     * 终正确卸载一并注销两笔保留引用 (last_unregistered
     * =2), assemble 对金标一致、lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase74.md)。
     * M1 phase75 OnUnload 等待期三排队 OnLoad 与双错 VM
     * 卸载交错宿主差分实证: 在飞非零 OnUnload cond 等待期
     * 三并发 OnLoad 均排队不注册, 两个不同错 VM OnUnload
     * 此期均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后卸载收尾、三排队 OnLoad 串行各注册
     * 一笔回 JNI_VERSION_1_6, 空闲双错 VM 卸载不误清
     * 三注册, 终正确卸载一并注销三笔保留引用
     * (last_unregistered=3), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase75.md)。
     * M1 phase76 OnUnload 等待期四排队 OnLoad 与三错 VM
     * 卸载双正确卸载交错宿主差分实证: 在飞非零双正确
     * OnUnload cond 等待期 (unloading 计数 2) 四并发
     * OnLoad 均排队不注册, 三个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 1 排队复等、
     * 次收尾零保留 (last_unregistered=0), 四排队 OnLoad
     * 串行各注册一笔回 JNI_VERSION_1_6, 空闲三错 VM
     * 卸载不误清四注册, 终正确卸载一并注销四笔保留
     * 引用 (last_unregistered=4), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase76.md)。
     * M1 phase77 OnUnload 等待期五排队 OnLoad 与四错 VM
     * 卸载三正确卸载交错宿主差分实证: 在飞非零三正确
     * OnUnload cond 等待期 (unloading 计数 3) 五并发
     * OnLoad 均排队不注册, 四个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 2、次收尾广播
     * 计数仍 1 排队两次复等、三收尾零保留
     * (last_unregistered=0), 五排队 OnLoad 串行各注册
     * 一笔回 JNI_VERSION_1_6, 空闲四错 VM 卸载不误清
     * 五注册, 终正确卸载一并注销五笔保留引用
     * (last_unregistered=5), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase77.md)。
     * M1 phase78 OnUnload 等待期六排队 OnLoad 与五错 VM
     * 卸载四正确卸载交错宿主差分实证: 在飞非零四正确
     * OnUnload cond 等待期 (unloading 计数 4) 六并发
     * OnLoad 均排队不注册, 五个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 3、次收尾广播
     * 计数仍 2、三收尾广播计数仍 1 排队三次复等、四收尾
     * 零保留 (last_unregistered=0), 六排队 OnLoad 串行各
     * 注册一笔回 JNI_VERSION_1_6, 空闲五错 VM 卸载不误清
     * 六注册, 终正确卸载一并注销六笔保留引用
     * (last_unregistered=6), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase78.md)。
     * M1 phase79 OnUnload 等待期七排队 OnLoad 与六错 VM
     * 卸载五正确卸载交错宿主差分实证: 在飞非零五正确
     * OnUnload cond 等待期 (unloading 计数 5) 七并发
     * OnLoad 均排队不注册, 六个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 4、次收尾广播
     * 计数仍 3、三收尾广播计数仍 2、四收尾广播计数仍 1
     * 排队四次复等、五收尾零保留 (last_unregistered=0),
     * 七排队 OnLoad 串行各注册一笔回 JNI_VERSION_1_6,
     * 空闲六错 VM 卸载不误清七注册, 终正确卸载一并注销
     * 七笔保留引用 (last_unregistered=7), assemble 对金标
     * 一致、lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase79.md)。
     * M1 phase80 OnUnload 等待期八排队 OnLoad 与七错 VM
     * 卸载六正确卸载交错宿主差分实证: 在飞非零六正确
     * OnUnload cond 等待期 (unloading 计数 6) 八并发
     * OnLoad 均排队不注册, 七个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 5、次收尾广播
     * 计数仍 4、三收尾广播计数仍 3、四收尾广播计数仍 2、
     * 五收尾广播计数仍 1 排队五次复等、六收尾零保留
     * (last_unregistered=0), 八排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲七错 VM 卸载不误清八注册,
     * 终正确卸载一并注销八笔保留引用
     * (last_unregistered=8), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase80.md)。
     * M1 phase81 OnUnload 等待期九排队 OnLoad 与八错 VM
     * 卸载七正确卸载交错宿主差分实证: 在飞非零七正确
     * OnUnload cond 等待期 (unloading 计数 7) 九并发
     * OnLoad 均排队不注册, 八个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 6、次收尾广播
     * 计数仍 5、三收尾广播计数仍 4、四收尾广播计数仍 3、
     * 五收尾广播计数仍 2、六收尾广播计数仍 1 排队六次
     * 复等、七收尾零保留 (last_unregistered=0), 九排队
     * OnLoad 串行各注册一笔回 JNI_VERSION_1_6, 空闲八错
     * VM 卸载不误清九注册, 终正确卸载一并注销九笔保留
     * 引用 (last_unregistered=9), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase81.md)。
     * M1 phase82 OnUnload 等待期十排队 OnLoad 与九错 VM
     * 卸载八正确卸载交错宿主差分实证: 在飞非零八正确
     * OnUnload cond 等待期 (unloading 计数 8) 十并发
     * OnLoad 均排队不注册, 九个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 7、次收尾广播
     * 计数仍 6、三收尾广播计数仍 5、四收尾广播计数仍 4、
     * 五收尾广播计数仍 3、六收尾广播计数仍 2、七收尾
     * 广播计数仍 1 排队七次复等、八收尾零保留
     * (last_unregistered=0), 十排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲九错 VM 卸载不误清十注册,
     * 终正确卸载一并注销十笔保留引用
     * (last_unregistered=10), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase82.md)。
     * M1 phase83 OnUnload 等待期十一排队 OnLoad 与十错 VM
     * 卸载九正确卸载交错宿主差分实证: 在飞非零九正确
     * OnUnload cond 等待期 (unloading 计数 9) 十一并发
     * OnLoad 均排队不注册, 十个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 8、次收尾广播
     * 计数仍 7、三收尾广播计数仍 6、四收尾广播计数仍 5、
     * 五收尾广播计数仍 4、六收尾广播计数仍 3、七收尾
     * 广播计数仍 2、八收尾广播计数仍 1 排队八次复等、九收尾零保留
     * (last_unregistered=0), 十一排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲十错 VM 卸载不误清十一注册,
     * 终正确卸载一并注销十一笔保留引用
     * (last_unregistered=11), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase83.md)。
     * M1 phase84 OnUnload 等待期十二排队 OnLoad 与十一错 VM
     * 卸载十正确卸载交错宿主差分实证: 在飞非零十正确
     * OnUnload cond 等待期 (unloading 计数 10) 十二并发
     * OnLoad 均排队不注册, 十一个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 9、次收尾广播
     * 计数仍 8、三收尾广播计数仍 7、四收尾广播计数仍 6、
     * 五收尾广播计数仍 5、六收尾广播计数仍 4、七收尾
     * 广播计数仍 3、八收尾广播计数仍 2、九收尾广播
     * 计数仍 1 排队九次复等、十收尾零保留
     * (last_unregistered=0), 十二排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲十一错 VM 卸载不误清十二注册,
     * 终正确卸载一并注销十二笔保留引用
     * (last_unregistered=12), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase84.md)。
     * M1 phase85 OnUnload 等待期十三排队 OnLoad 与十二错 VM
     * 卸载十一正确卸载交错宿主差分实证: 在飞非零十一正确
     * OnUnload cond 等待期 (unloading 计数 11) 十三并发
     * OnLoad 均排队不注册, 十二个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 10、次收尾广播
     * 计数仍 9、三收尾广播计数仍 8、四收尾广播计数仍 7、
     * 五收尾广播计数仍 6、六收尾广播计数仍 5、七收尾
     * 广播计数仍 4、八收尾广播计数仍 3、九收尾广播
     * 计数仍 2、十收尾广播计数仍 1 排队十次复等、十一收尾零保留
     * (last_unregistered=0), 十三排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲十二错 VM 卸载不误清十三注册,
     * 终正确卸载一并注销十三笔保留引用
     * (last_unregistered=13), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase85.md)。
     * M1 phase86 OnUnload 等待期十四排队 OnLoad 与十三错 VM
     * 卸载十二正确卸载交错宿主差分实证: 在飞非零十二正确
     * OnUnload cond 等待期 (unloading 计数 12) 十四并发
     * OnLoad 均排队不注册, 十三个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 11、次收尾广播
     * 计数仍 10、三收尾广播计数仍 9、四收尾广播计数仍 8、
     * 五收尾广播计数仍 7、六收尾广播计数仍 6、七收尾
     * 广播计数仍 5、八收尾广播计数仍 4、九收尾广播
     * 计数仍 3、十收尾广播计数仍 2、十一收尾广播计数仍 1
     * 排队十一次复等、十二收尾零保留
     * (last_unregistered=0), 十四排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲十三错 VM 卸载不误清十四注册,
     * 终正确卸载一并注销十四笔保留引用
     * (last_unregistered=14), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase86.md)。
     * M1 phase87 OnUnload 等待期十五排队 OnLoad 与十四错 VM
     * 卸载十三正确卸载交错宿主差分实证: 在飞非零十三正确
     * OnUnload cond 等待期 (unloading 计数 13) 十五并发
     * OnLoad 均排队不注册, 十四个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 12、次收尾广播
     * 计数仍 11、三收尾广播计数仍 10、四收尾广播计数仍 9、
     * 五收尾广播计数仍 8、六收尾广播计数仍 7、七收尾
     * 广播计数仍 6、八收尾广播计数仍 5、九收尾广播
     * 计数仍 4、十收尾广播计数仍 3、十一收尾广播计数仍 2、
     * 十二收尾广播计数仍 1 排队十二次复等、十三收尾零保留
     * (last_unregistered=0), 十五排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲十四错 VM 卸载不误清十五注册,
     * 终正确卸载一并注销十五笔保留引用
     * (last_unregistered=15), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase87.md)。
     * M1 phase88 OnUnload 等待期十六排队 OnLoad 与十五错 VM
     * 卸载十四正确卸载交错宿主差分实证: 在飞非零十四正确
     * OnUnload cond 等待期 (unloading 计数 14) 十六并发
     * OnLoad 均排队不注册, 十五个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 13、次收尾广播
     * 计数仍 12、三收尾广播计数仍 11、四收尾广播计数仍 10、
     * 五收尾广播计数仍 9、六收尾广播计数仍 8、七收尾
     * 广播计数仍 7、八收尾广播计数仍 6、九收尾广播
     * 计数仍 5、十收尾广播计数仍 4、十一收尾广播计数仍 3、
     * 十二收尾广播计数仍 2、十三收尾广播计数仍 1
     * 排队十三次复等、十四收尾零保留
     * (last_unregistered=0), 十六排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲十五错 VM 卸载不误清十六注册,
     * 终正确卸载一并注销十六笔保留引用
     * (last_unregistered=16), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase88.md)。
     * M1 phase89 OnUnload 等待期十七排队 OnLoad 与十六错 VM
     * 卸载十五正确卸载交错宿主差分实证: 在飞非零十五正确
     * OnUnload cond 等待期 (unloading 计数 15) 十七并发
     * OnLoad 均排队不注册, 十六个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 14、次收尾广播
     * 计数仍 13、三收尾广播计数仍 12、四收尾广播计数仍 11、
     * 五收尾广播计数仍 10、六收尾广播计数仍 9、七收尾
     * 广播计数仍 8、八收尾广播计数仍 7、九收尾广播
     * 计数仍 6、十收尾广播计数仍 5、十一收尾广播计数仍 4、
     * 十二收尾广播计数仍 3、十三收尾广播计数仍 2、
     * 十四收尾广播计数仍 1 排队十四次复等、十五收尾零保留
     * (last_unregistered=0), 十七排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲十六错 VM 卸载不误清十七注册,
     * 终正确卸载一并注销十七笔保留引用
     * (last_unregistered=17), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase89.md)。
     * M1 phase90 OnUnload 等待期十八排队 OnLoad 与十七错 VM
     * 卸载十六正确卸载交错宿主差分实证: 在飞非零十六正确
     * OnUnload cond 等待期 (unloading 计数 16) 十八并发
     * OnLoad 均排队不注册, 十七个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 15、次收尾广播
     * 计数仍 14、三收尾广播计数仍 13、四收尾广播计数仍 12、
     * 五收尾广播计数仍 11、六收尾广播计数仍 10、七收尾
     * 广播计数仍 9、八收尾广播计数仍 8、九收尾广播
     * 计数仍 7、十收尾广播计数仍 6、十一收尾广播计数仍 5、
     * 十二收尾广播计数仍 4、十三收尾广播计数仍 3、
     * 十四收尾广播计数仍 2、十五收尾广播计数仍 1
     * 排队十五次复等、十六收尾零保留
     * (last_unregistered=0), 十八排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲十七错 VM 卸载不误清十八注册,
     * 终正确卸载一并注销十八笔保留引用
     * (last_unregistered=18), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase90.md)。
     * M1 phase91 OnUnload 等待期十九排队 OnLoad 与十八错 VM
     * 卸载十七正确卸载交错宿主差分实证: 在飞非零十七正确
     * OnUnload cond 等待期 (unloading 计数 17) 十九并发
     * OnLoad 均排队不注册, 十八个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 16、次收尾广播
     * 计数仍 15、三收尾广播计数仍 14、四收尾广播计数仍 13、
     * 五收尾广播计数仍 12、六收尾广播计数仍 11、七收尾
     * 广播计数仍 10、八收尾广播计数仍 9、九收尾广播
     * 计数仍 8、十收尾广播计数仍 7、十一收尾广播计数仍 6、
     * 十二收尾广播计数仍 5、十三收尾广播计数仍 4、
     * 十四收尾广播计数仍 3、十五收尾广播计数仍 2、
     * 十六收尾广播计数仍 1 排队十六次复等、十七收尾零保留
     * (last_unregistered=0), 十九排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲十八错 VM 卸载不误清十九注册,
     * 终正确卸载一并注销十九笔保留引用
     * (last_unregistered=19), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase91.md)。
     * M1 phase92 OnUnload 等待期二十排队 OnLoad 与十九错 VM
     * 卸载十八正确卸载交错宿主差分实证: 在飞非零十八正确
     * OnUnload cond 等待期 (unloading 计数 18) 二十并发
     * OnLoad 均排队不注册, 十九个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 17、次收尾广播
     * 计数仍 16、三收尾广播计数仍 15、四收尾广播计数仍 14、
     * 五收尾广播计数仍 13、六收尾广播计数仍 12、七收尾
     * 广播计数仍 11、八收尾广播计数仍 10、九收尾广播
     * 计数仍 9、十收尾广播计数仍 8、十一收尾广播计数仍 7、
     * 十二收尾广播计数仍 6、十三收尾广播计数仍 5、
     * 十四收尾广播计数仍 4、十五收尾广播计数仍 3、
     * 十六收尾广播计数仍 2、十七收尾广播计数仍 1
     * 排队十七次复等、十八收尾零保留
     * (last_unregistered=0), 二十排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲十九错 VM 卸载不误清二十注册,
     * 终正确卸载一并注销二十笔保留引用
     * (last_unregistered=20), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase92.md)。
     * M1 phase93 OnUnload 等待期二十一排队 OnLoad 与二十错 VM
     * 卸载十九正确卸载交错宿主差分实证: 在飞非零十九正确
     * OnUnload cond 等待期 (unloading 计数 19) 二十一并发
     * OnLoad 均排队不注册, 二十个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 18、次收尾广播
     * 计数仍 17、三收尾广播计数仍 16、四收尾广播计数仍 15、
     * 五收尾广播计数仍 14、六收尾广播计数仍 13、七收尾
     * 广播计数仍 12、八收尾广播计数仍 11、九收尾广播
     * 计数仍 10、十收尾广播计数仍 9、十一收尾广播计数仍 8、
     * 十二收尾广播计数仍 7、十三收尾广播计数仍 6、
     * 十四收尾广播计数仍 5、十五收尾广播计数仍 4、
     * 十六收尾广播计数仍 3、十七收尾广播计数仍 2、
     * 十八收尾广播计数仍 1 排队十八次复等、十九收尾零保留
     * (last_unregistered=0), 二十一排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲二十错 VM 卸载不误清二十一注册,
     * 终正确卸载一并注销二十一笔保留引用
     * (last_unregistered=21), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase93.md)。
     * M1 phase94 OnUnload 等待期二十二排队 OnLoad 与二十一错 VM
     * 卸载二十正确卸载交错宿主差分实证: 在飞非零二十正确
     * OnUnload cond 等待期 (unloading 计数 20) 二十二并发
     * OnLoad 均排队不注册, 二十一个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 19、次收尾广播
     * 计数仍 18、三收尾广播计数仍 17、四收尾广播计数仍 16、
     * 五收尾广播计数仍 15、六收尾广播计数仍 14、七收尾
     * 广播计数仍 13、八收尾广播计数仍 12、九收尾广播
     * 计数仍 11、十收尾广播计数仍 10、十一收尾广播计数仍 9、
     * 十二收尾广播计数仍 8、十三收尾广播计数仍 7、十四收尾
     * 广播计数仍 6、十五收尾广播计数仍 5、十六收尾广播
     * 计数仍 4、十七收尾广播计数仍 3、十八收尾广播计数仍 2、
     * 十九收尾广播计数仍 1 排队十九次复等、二十收尾零保留
     * (last_unregistered=0), 二十二排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲二十一错 VM 卸载不误清二十二注册,
     * 终正确卸载一并注销二十二笔保留引用
     * (last_unregistered=22), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase94.md)。
     * M1 phase95 OnUnload 等待期二十三排队 OnLoad 与二十二错 VM
     * 卸载二十一正确卸载交错宿主差分实证: 在飞非零二十一正确
     * OnUnload cond 等待期 (unloading 计数 21) 二十三并发
     * OnLoad 均排队不注册, 二十二个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 20、次收尾广播
     * 计数仍 19、三收尾广播计数仍 18、四收尾广播计数仍 17、
     * 五收尾广播计数仍 16、六收尾广播计数仍 15、七收尾
     * 广播计数仍 14、八收尾广播计数仍 13、九收尾广播
     * 计数仍 12、十收尾广播计数仍 11、十一收尾广播计数仍 10、
     * 十二收尾广播计数仍 9、十三收尾广播计数仍 8、
     * 十四收尾广播计数仍 7、十五收尾广播计数仍 6、
     * 十六收尾广播计数仍 5、十七收尾广播计数仍 4、
     * 十八收尾广播计数仍 3、十九收尾广播计数仍 2、
     * 二十收尾广播计数仍 1 排队二十次复等、二十一收尾零保留
     * (last_unregistered=0), 二十三排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲二十二错 VM 卸载不误清二十三注册,
     * 终正确卸载一并注销二十三笔保留引用
     * (last_unregistered=23), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase95.md)。
     * M1 phase96 OnUnload 等待期二十四排队 OnLoad 与二十三错 VM
     * 卸载二十二正确卸载交错宿主差分实证: 在飞非零二十二正确
     * OnUnload cond 等待期 (unloading 计数 22) 二十四并发
     * OnLoad 均排队不注册, 二十三个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 21、次收尾广播
     * 计数仍 20、三收尾广播计数仍 19、四收尾广播计数仍 18、
     * 五收尾广播计数仍 17、六收尾广播计数仍 16、七收尾
     * 广播计数仍 15、八收尾广播计数仍 14、九收尾广播
     * 计数仍 13、十收尾广播计数仍 12、十一收尾广播计数仍 11、
     * 十二收尾广播计数仍 10、十三收尾广播计数仍 9、
     * 十四收尾广播计数仍 8、十五收尾广播计数仍 7、
     * 十六收尾广播计数仍 6、十七收尾广播计数仍 5、
     * 十八收尾广播计数仍 4、十九收尾广播计数仍 3、
     * 二十收尾广播计数仍 2、二十一收尾广播计数仍 1
     * 排队二十一次复等、二十二收尾零保留
     * (last_unregistered=0), 二十四排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲二十三错 VM 卸载不误清二十四注册,
     * 终正确卸载一并注销二十四笔保留引用
     * (last_unregistered=24), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase96.md)。
     * M1 phase97 OnUnload 等待期二十五排队 OnLoad 与二十四错 VM
     * 卸载二十三正确卸载交错宿主差分实证: 在飞非零二十三正确
     * OnUnload cond 等待期 (unloading 计数 23) 二十五并发
     * OnLoad 均排队不注册, 二十四个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 22、次收尾广播
     * 计数仍 21、三收尾广播计数仍 20、四收尾广播计数仍 19、
     * 五收尾广播计数仍 18、六收尾广播计数仍 17、七收尾
     * 广播计数仍 16、八收尾广播计数仍 15、九收尾广播
     * 计数仍 14、十收尾广播计数仍 13、十一收尾广播计数仍 12、
     * 十二收尾广播计数仍 11、十三收尾广播计数仍 10、
     * 十四收尾广播计数仍 9、十五收尾广播计数仍 8、
     * 十六收尾广播计数仍 7、十七收尾广播计数仍 6、
     * 十八收尾广播计数仍 5、十九收尾广播计数仍 4、
     * 二十收尾广播计数仍 3、二十一收尾广播计数仍 2、
     * 二十二收尾广播计数仍 1 排队二十二次复等、二十三收尾零保留
     * (last_unregistered=0), 二十五排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲二十四错 VM 卸载不误清二十五注册,
     * 终正确卸载一并注销二十五笔保留引用
     * (last_unregistered=25), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase97.md)。
     * M1 phase98 OnUnload 等待期二十六排队 OnLoad 与二十五错 VM
     * 卸载二十四正确卸载交错宿主差分实证: 在飞非零二十四正确
     * OnUnload cond 等待期 (unloading 计数 24) 二十六并发
     * OnLoad 均排队不注册, 二十五个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 23、次收尾广播
     * 计数仍 22、三收尾广播计数仍 21、四收尾广播计数仍 20、
     * 五收尾广播计数仍 19、六收尾广播计数仍 18、七收尾
     * 广播计数仍 17、八收尾广播计数仍 16、九收尾广播
     * 计数仍 15、十收尾广播计数仍 14、十一收尾广播计数仍 13、
     * 十二收尾广播计数仍 12、十三收尾广播计数仍 11、
     * 十四收尾广播计数仍 10、十五收尾广播计数仍 9、
     * 十六收尾广播计数仍 8、十七收尾广播计数仍 7、
     * 十八收尾广播计数仍 6、十九收尾广播计数仍 5、
     * 二十收尾广播计数仍 4、二十一收尾广播计数仍 3、
     * 二十二收尾广播计数仍 2、二十三收尾广播计数仍 1
     * 排队二十三次复等、二十四收尾零保留
     * (last_unregistered=0), 二十六排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲二十五错 VM 卸载不误清二十六注册,
     * 终正确卸载一并注销二十六笔保留引用
     * (last_unregistered=26), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase98.md)。
     * M1 phase99 OnUnload 等待期二十七排队 OnLoad 与二十六错 VM
     * 卸载二十五正确卸载交错宿主差分实证: 在飞非零二十五正确
     * OnUnload cond 等待期 (unloading 计数 25) 二十七并发
     * OnLoad 均排队不注册, 二十六个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 24、次收尾广播
     * 计数仍 23、三收尾广播计数仍 22、四收尾广播计数仍 21、
     * 五收尾广播计数仍 20、六收尾广播计数仍 19、七收尾
     * 广播计数仍 18、八收尾广播计数仍 17、九收尾广播
     * 计数仍 16、十收尾广播计数仍 15、十一收尾广播计数仍 14、
     * 十二收尾广播计数仍 13、十三收尾广播计数仍 12、
     * 十四收尾广播计数仍 11、十五收尾广播计数仍 10、
     * 十六收尾广播计数仍 9、十七收尾广播计数仍 8、
     * 十八收尾广播计数仍 7、十九收尾广播计数仍 6、
     * 二十收尾广播计数仍 5、二十一收尾广播计数仍 4、
     * 二十二收尾广播计数仍 3、二十三收尾广播计数仍 2、
     * 二十四收尾广播计数仍 1 排队二十四次复等、二十五收尾零保留
     * (last_unregistered=0), 二十七排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲二十六错 VM 卸载不误清二十七注册,
     * 终正确卸载一并注销二十七笔保留引用
     * (last_unregistered=27), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase99.md)。
     * M1 phase100 OnUnload 等待期二十八排队 OnLoad 与二十七错 VM
     * 卸载二十六正确卸载交错宿主差分实证: 在飞非零二十六正确
     * OnUnload cond 等待期 (unloading 计数 26) 二十八并发
     * OnLoad 均排队不注册, 二十七个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 25、次收尾广播
     * 计数仍 24、三收尾广播计数仍 23、四收尾广播计数仍 22、
     * 五收尾广播计数仍 21、六收尾广播计数仍 20、七收尾
     * 广播计数仍 19、八收尾广播计数仍 18、九收尾广播
     * 计数仍 17、十收尾广播计数仍 16、十一收尾广播计数仍 15、
     * 十二收尾广播计数仍 14、十三收尾广播计数仍 13、
     * 十四收尾广播计数仍 12、十五收尾广播计数仍 11、
     * 十六收尾广播计数仍 10、十七收尾广播计数仍 9、十八收尾
     * 广播计数仍 8、十九收尾广播计数仍 7、二十收尾广播计数仍 6、
     * 二十一收尾广播计数仍 5、二十二收尾广播计数仍 4、
     * 二十三收尾广播计数仍 3、二十四收尾广播计数仍 2、
     * 二十五收尾广播计数仍 1 排队二十五次复等、二十六收尾零保留
     * (last_unregistered=0), 二十八排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲二十七错 VM 卸载不误清二十八注册,
     * 终正确卸载一并注销二十八笔保留引用
     * (last_unregistered=28), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase100.md)。
     * M1 phase101 OnUnload 等待期二十九排队 OnLoad 与二十八错 VM
     * 卸载二十七正确卸载交错宿主差分实证: 在飞非零二十七正确
     * OnUnload cond 等待期 (unloading 计数 27) 二十九并发
     * OnLoad 均排队不注册, 二十八个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾卸载广播计数仍 26、次收尾广播
     * 计数仍 25、三收尾广播计数仍 24、四收尾广播计数仍 23、
     * 五收尾广播计数仍 22、六收尾广播计数仍 21、七收尾
     * 广播计数仍 20、八收尾广播计数仍 19、九收尾广播
     * 计数仍 18、十收尾广播计数仍 17、十一收尾广播计数仍 16、
     * 十二收尾广播计数仍 15、十三收尾广播计数仍 14、
     * 十四收尾广播计数仍 13、十五收尾广播计数仍 12、
     * 十六收尾广播计数仍 11、十七收尾广播计数仍 10、十八收尾
     * 广播计数仍 9、十九收尾广播计数仍 8、二十收尾广播计数仍 7、
     * 二十一收尾广播计数仍 6、二十二收尾广播计数仍 5、
     * 二十三收尾广播计数仍 4、二十四收尾广播计数仍 3、
     * 二十五收尾广播计数仍 2、二十六收尾广播计数仍 1
     * 排队二十六次复等、二十七收尾零保留
     * (last_unregistered=0), 二十九排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲二十八错 VM 卸载不误清二十九注册,
     * 终正确卸载一并注销二十九笔保留引用
     * (last_unregistered=29), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase101.md)。
     * M1 phase102 OnUnload 等待期三十排队 OnLoad 与二十九错 VM
     * 卸载二十八正确卸载交错宿主差分实证: 在飞非零二十八正确
     * OnUnload cond 等待期 (unloading 计数 28) 三十并发
     * OnLoad 均排队不注册, 二十九个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾广播计数仍 27、次收尾广播计数仍 26、三收尾广播计数仍 25、四收尾广播计数仍 24、五收尾广播计数仍 23、六收尾广播计数仍 22、七收尾广播计数仍 21、八收尾广播计数仍 20、九收尾广播计数仍 19、十收尾广播计数仍 18、十一收尾广播计数仍 17、十二收尾广播计数仍 16、十三收尾广播计数仍 15、十四收尾广播计数仍 14、十五收尾广播计数仍 13、十六收尾广播计数仍 12、十七收尾广播计数仍 11、十八收尾广播计数仍 10、十九收尾广播计数仍 9、二十收尾广播计数仍 8、二十一收尾广播计数仍 7、二十二收尾广播计数仍 6、二十三收尾广播计数仍 5、二十四收尾广播计数仍 4、二十五收尾广播计数仍 3、二十六收尾广播计数仍 2、二十七收尾广播计数仍 1
     * 排队二十七次复等、二十八收尾零保留
     * (last_unregistered=0), 三十排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲二十九错 VM 卸载不误清三十注册,
     * 终正确卸载一并注销三十笔保留引用
     * (last_unregistered=30), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase102.md)。
     * M1 phase103 OnUnload 等待期三十一排队 OnLoad 与三十错 VM
     * 卸载二十九正确卸载交错宿主差分实证: 在飞非零二十九正确
     * OnUnload cond 等待期 (unloading 计数 29) 三十一并发
     * OnLoad 均排队不注册, 三十个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾广播计数仍 28、次收尾广播计数仍 27、三收尾广播计数仍 26、四收尾广播计数仍 25、五收尾广播计数仍 24、六收尾广播计数仍 23、七收尾广播计数仍 22、八收尾广播计数仍 21、九收尾广播计数仍 20、十收尾广播计数仍 19、十一收尾广播计数仍 18、十二收尾广播计数仍 17、十三收尾广播计数仍 16、十四收尾广播计数仍 15、十五收尾广播计数仍 14、十六收尾广播计数仍 13、十七收尾广播计数仍 12、十八收尾广播计数仍 11、十九收尾广播计数仍 10、二十收尾广播计数仍 9、二十一收尾广播计数仍 8、二十二收尾广播计数仍 7、二十三收尾广播计数仍 6、二十四收尾广播计数仍 5、二十五收尾广播计数仍 4、二十六收尾广播计数仍 3、二十七收尾广播计数仍 2、二十八收尾广播计数仍 1
     * 排队二十八次复等、二十九收尾零保留
     * (last_unregistered=0), 三十一排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲三十错 VM 卸载不误清三十一注册,
     * 终正确卸载一并注销三十一笔保留引用
     * (last_unregistered=31), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase103.md)。
     * M1 phase104 OnUnload 等待期三十二排队 OnLoad 与三十一错 VM
     * 卸载三十正确卸载交错宿主差分实证: 在飞非零三十正确
     * OnUnload cond 等待期 (unloading 计数 30) 三十二并发
     * OnLoad 均排队不注册, 三十一个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾广播计数仍 29、次收尾广播计数仍 28、三收尾广播计数仍 27、四收尾广播计数仍 26、五收尾广播计数仍 25、六收尾广播计数仍 24、七收尾广播计数仍 23、八收尾广播计数仍 22、九收尾广播计数仍 21、十收尾广播计数仍 20、十一收尾广播计数仍 19、十二收尾广播计数仍 18、十三收尾广播计数仍 17、十四收尾广播计数仍 16、十五收尾广播计数仍 15、十六收尾广播计数仍 14、十七收尾广播计数仍 13、十八收尾广播计数仍 12、十九收尾广播计数仍 11、二十收尾广播计数仍 10、二十一收尾广播计数仍 9、二十二收尾广播计数仍 8、二十三收尾广播计数仍 7、二十四收尾广播计数仍 6、二十五收尾广播计数仍 5、二十六收尾广播计数仍 4、二十七收尾广播计数仍 3、二十八收尾广播计数仍 2、二十九收尾广播计数仍 1
     * 排队二十九次复等、三十收尾零保留
     * (last_unregistered=0), 三十二排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲三十一错 VM 卸载不误清三十二注册,
     * 终正确卸载一并注销三十二笔保留引用
     * (last_unregistered=32), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase104.md)。
     * M1 phase105 OnUnload 等待期三十三排队 OnLoad 与三十二错 VM
     * 卸载三十一正确卸载交错宿主差分实证: 在飞非零三十一正确
     * OnUnload cond 等待期 (unloading 计数 31) 三十三并发
     * OnLoad 均排队不注册, 三十二个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾广播计数仍 30、次收尾广播计数仍 29、三收尾广播计数仍 28、四收尾广播计数仍 27、五收尾广播计数仍 26、六收尾广播计数仍 25、七收尾广播计数仍 24、八收尾广播计数仍 23、九收尾广播计数仍 22、十收尾广播计数仍 21、十一收尾广播计数仍 20、十二收尾广播计数仍 19、十三收尾广播计数仍 18、十四收尾广播计数仍 17、十五收尾广播计数仍 16、十六收尾广播计数仍 15、十七收尾广播计数仍 14、十八收尾广播计数仍 13、十九收尾广播计数仍 12、二十收尾广播计数仍 11、二十一收尾广播计数仍 10、二十二收尾广播计数仍 9、二十三收尾广播计数仍 8、二十四收尾广播计数仍 7、二十五收尾广播计数仍 6、二十六收尾广播计数仍 5、二十七收尾广播计数仍 4、二十八收尾广播计数仍 3、二十九收尾广播计数仍 2、三十收尾广播计数仍 1
     * 排队三十次复等、三十一收尾零保留
     * (last_unregistered=0), 三十三排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲三十二错 VM 卸载不误清三十三注册,
     * 终正确卸载一并注销三十三笔保留引用
     * (last_unregistered=33), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase105.md)。
     * M1 phase106 OnUnload 等待期三十四排队 OnLoad 与三十三错 VM
     * 卸载三十二正确卸载交错宿主差分实证: 在飞非零三十二正确
     * OnUnload cond 等待期 (unloading 计数 32) 三十四并发
     * OnLoad 均排队不注册, 三十三个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾广播计数仍 31、次收尾广播计数仍 30、三收尾广播计数仍 29、四收尾广播计数仍 28、五收尾广播计数仍 27、六收尾广播计数仍 26、七收尾广播计数仍 25、八收尾广播计数仍 24、九收尾广播计数仍 23、十收尾广播计数仍 22、十一收尾广播计数仍 21、十二收尾广播计数仍 20、十三收尾广播计数仍 19、十四收尾广播计数仍 18、十五收尾广播计数仍 17、十六收尾广播计数仍 16、十七收尾广播计数仍 15、十八收尾广播计数仍 14、十九收尾广播计数仍 13、二十收尾广播计数仍 12、二十一收尾广播计数仍 11、二十二收尾广播计数仍 10、二十三收尾广播计数仍 9、二十四收尾广播计数仍 8、二十五收尾广播计数仍 7、二十六收尾广播计数仍 6、二十七收尾广播计数仍 5、二十八收尾广播计数仍 4、二十九收尾广播计数仍 3、三十收尾广播计数仍 2、三十一收尾广播计数仍 1
     * 排队三十一次复等、三十二收尾零保留
     * (last_unregistered=0), 三十四排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6, 空闲三十三错 VM 卸载不误清三十四注册,
     * 终正确卸载一并注销三十四笔保留引用
     * (last_unregistered=34), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase106.md)。     * M1 phase107 OnUnload 等待期三十五排队 OnLoad 与三十四错 VM
     * 卸载三十三正确卸载交错宿主差分实证: 在飞非零三十三正确
     * OnUnload cond 等待期 (unloading 计数 33) 三十五并发
     * OnLoad 均排队不注册, 三十四个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾广播计数仍 32、次收尾广播计数仍 31、三收尾广播计数仍 30、四收尾广播计数仍 29、五收尾广播计数仍 28、六收尾广播计数仍 27、七收尾广播计数仍 26、八收尾广播计数仍 25、九收尾广播计数仍 24、十收尾广播计数仍 23、十一收尾广播计数仍 22、十二收尾广播计数仍 21、十三收尾广播计数仍 20、十四收尾广播计数仍 19、十五收尾广播计数仍 18、十六收尾广播计数仍 17、十七收尾广播计数仍 16、十八收尾广播计数仍 15、十九收尾广播计数仍 14、二十收尾广播计数仍 13、二十一收尾广播计数仍 12、二十二收尾广播计数仍 11、二十三收尾广播计数仍 10、二十四收尾广播计数仍 9、二十五收尾广播计数仍 8、二十六收尾广播计数仍 7、二十七收尾广播计数仍 6、二十八收尾广播计数仍 5、二十九收尾广播计数仍 4、三十收尾广播计数仍 3、三十一收尾广播计数仍 2、三十二收尾广播计数仍 1
     * 排队三十二次复等、三十三收尾零保留
     * (last_unregistered=0), 三十五排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容越旧 34 上限,
     * 第三十五笔不再 retained_failed), 空闲三十四错 VM
     * 卸载不误清三十五注册, 终正确卸载一并注销三十五笔
     * 保留引用 (last_unregistered=35), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase107.md)。
     * M1 phase108 OnUnload 等待期三十六排队 OnLoad 与三十五错 VM
     * 卸载三十四正确卸载交错宿主差分实证: 在飞非零三十四正确
     * OnUnload cond 等待期 (unloading 计数 34) 三十六并发
     * OnLoad 均排队不注册, 三十五个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后先收尾广播计数仍 33、次收尾广播计数仍 32、三收尾广播计数仍 31、四收尾广播计数仍 30、五收尾广播计数仍 29、六收尾广播计数仍 28、七收尾广播计数仍 27、八收尾广播计数仍 26、九收尾广播计数仍 25、十收尾广播计数仍 24、十一收尾广播计数仍 23、十二收尾广播计数仍 22、十三收尾广播计数仍 21、十四收尾广播计数仍 20、十五收尾广播计数仍 19、十六收尾广播计数仍 18、十七收尾广播计数仍 17、十八收尾广播计数仍 16、十九收尾广播计数仍 15、二十收尾广播计数仍 14、二十一收尾广播计数仍 13、二十二收尾广播计数仍 12、二十三收尾广播计数仍 11、二十四收尾广播计数仍 10、二十五收尾广播计数仍 9、二十六收尾广播计数仍 8、二十七收尾广播计数仍 7、二十八收尾广播计数仍 6、二十九收尾广播计数仍 5、三十收尾广播计数仍 4、三十一收尾广播计数仍 3、三十二收尾广播计数仍 2、三十三收尾广播计数仍 1
     * 排队三十三次复等、三十四收尾零保留
     * (last_unregistered=0), 三十六排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 三十六笔保留全在), 空闲三十五错 VM
     * 卸载不误清三十六注册, 终正确卸载一并注销三十六笔
     * 保留引用 (last_unregistered=36), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase108.md)。
     * M1 phase109 保留表越 68 面六十九排队 OnLoad 二次倍增
     * 专项宿主差分实证: 在飞非零三十四正确 OnUnload 等待期
     * 六十九并发 OnLoad 均排队不注册, 三十五错 VM 卸载不
     * 误放行/不误清/不计 unload, 等待期 assemble unloading
     * 拒绝、profiles 豁免; 释放后三十四收尾零保留, 六十九
     * 排队 OnLoad 串行各注册一笔回 JNI_VERSION_1_6, 保留
     * 计数越 34 初容倍增 68、再越 68 二次倍增 136,
     * retained_failed=0 六十九笔全保留, 空闲三十五错 VM
     * 卸载不误清, 终正确卸载一并注销六十九笔保留引用
     * (last_unregistered=69), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase109.md)。
     * M1 phase110 保留表越 136 面一百三十七排队 OnLoad 三次倍增
     * 专项宿主差分实证: 在飞非零三十四正确 OnUnload 等待期
     * 一百三十七并发 OnLoad 均排队不注册, 三十五错 VM 卸载不
     * 误放行/不误清/不计 unload, 等待期 assemble unloading
     * 拒绝、profiles 豁免; 释放后三十四收尾零保留, 一百三十七
     * 排队 OnLoad 串行各注册一笔回 JNI_VERSION_1_6, 保留
     * 计数越 34 初容倍增 68、越 68 二次倍增 136、再越 136
     * 三次倍增 272, retained_failed=0 一百三十七笔全保留,
     * 空闲三十五错 VM 卸载不误清, 终正确卸载一并注销
     * 一百三十七笔保留引用 (last_unregistered=137), assemble
     * 对金标一致、lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase110.md)。
     * M1 phase111 OnUnload 等待期三十七排队 OnLoad 与三十六错 VM
     * 卸载三十五正确卸载交错宿主差分实证: 在飞非零三十五正确
     * OnUnload 等待期 (unloading 计数 35) 三十七并发
     * OnLoad 均排队不注册, 三十六个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 34、二收尾广播计数仍 33、三收尾广播计数仍 32、四收尾广播计数仍 31、五收尾广播计数仍 30、六收尾广播计数仍 29、七收尾广播计数仍 28、八收尾广播计数仍 27、九收尾广播计数仍 26、十收尾广播计数仍 25、十一收尾广播计数仍 24、十二收尾广播计数仍 23、十三收尾广播计数仍 22、十四收尾广播计数仍 21、十五收尾广播计数仍 20、十六收尾广播计数仍 19、十七收尾广播计数仍 18、十八收尾广播计数仍 17、十九收尾广播计数仍 16、二十收尾广播计数仍 15、二十一收尾广播计数仍 14、二十二收尾广播计数仍 13、二十三收尾广播计数仍 12、二十四收尾广播计数仍 11、二十五收尾广播计数仍 10、二十六收尾广播计数仍 9、二十七收尾广播计数仍 8、二十八收尾广播计数仍 7、二十九收尾广播计数仍 6、三十收尾广播计数仍 5、三十一收尾广播计数仍 4、三十二收尾广播计数仍 3、三十三收尾广播计数仍 2、三十四收尾广播计数仍 1
     * 排队三十四次复等、三十五收尾零保留
     * (last_unregistered=0), 三十七排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 三十七笔保留全在), 空闲三十六错 VM
     * 卸载不误清三十七注册, 终正确卸载一并注销三十七笔
     * 保留引用 (last_unregistered=37), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase111.md)。
     * M1 phase112 OnUnload 等待期三十八排队 OnLoad 与三十七错 VM
     * 卸载三十六正确卸载交错宿主差分实证: 在飞非零三十六正确
     * OnUnload 等待期 (unloading 计数 36) 三十八并发
     * OnLoad 均排队不注册, 三十七个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 35、二收尾广播计数仍 34、三收尾广播计数仍 33、四收尾广播计数仍 32、五收尾广播计数仍 31、六收尾广播计数仍 30、七收尾广播计数仍 29、八收尾广播计数仍 28、九收尾广播计数仍 27、十收尾广播计数仍 26、十一收尾广播计数仍 25、十二收尾广播计数仍 24、十三收尾广播计数仍 23、十四收尾广播计数仍 22、十五收尾广播计数仍 21、十六收尾广播计数仍 20、十七收尾广播计数仍 19、十八收尾广播计数仍 18、十九收尾广播计数仍 17、二十收尾广播计数仍 16、二十一收尾广播计数仍 15、二十二收尾广播计数仍 14、二十三收尾广播计数仍 13、二十四收尾广播计数仍 12、二十五收尾广播计数仍 11、二十六收尾广播计数仍 10、二十七收尾广播计数仍 9、二十八收尾广播计数仍 8、二十九收尾广播计数仍 7、三十收尾广播计数仍 6、三十一收尾广播计数仍 5、三十二收尾广播计数仍 4、三十三收尾广播计数仍 3、三十四收尾广播计数仍 2、三十五收尾广播计数仍 1
     * 排队三十五次复等、三十六收尾零保留
     * (last_unregistered=0), 三十八排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 三十八笔保留全在), 空闲三十七错 VM
     * 卸载不误清三十八注册, 终正确卸载一并注销三十八笔
     * 保留引用 (last_unregistered=38), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase112.md)。
     * M1 phase113 OnUnload 等待期三十九排队 OnLoad 与三十八错 VM
     * 卸载三十七正确卸载交错宿主差分实证: 在飞非零三十七正确
     * OnUnload 等待期 (unloading 计数 37) 三十九并发
     * OnLoad 均排队不注册, 三十八个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 36、二收尾广播计数仍 35、三收尾广播计数仍 34、四收尾广播计数仍 33、五收尾广播计数仍 32、六收尾广播计数仍 31、七收尾广播计数仍 30、八收尾广播计数仍 29、九收尾广播计数仍 28、十收尾广播计数仍 27、十一收尾广播计数仍 26、十二收尾广播计数仍 25、十三收尾广播计数仍 24、十四收尾广播计数仍 23、十五收尾广播计数仍 22、十六收尾广播计数仍 21、十七收尾广播计数仍 20、十八收尾广播计数仍 19、十九收尾广播计数仍 18、二十收尾广播计数仍 17、二十一收尾广播计数仍 16、二十二收尾广播计数仍 15、二十三收尾广播计数仍 14、二十四收尾广播计数仍 13、二十五收尾广播计数仍 12、二十六收尾广播计数仍 11、二十七收尾广播计数仍 10、二十八收尾广播计数仍 9、二十九收尾广播计数仍 8、三十收尾广播计数仍 7、三十一收尾广播计数仍 6、三十二收尾广播计数仍 5、三十三收尾广播计数仍 4、三十四收尾广播计数仍 3、三十五收尾广播计数仍 2、三十六收尾广播计数仍 1
     * 排队三十六次复等、三十七收尾零保留
     * (last_unregistered=0), 三十九排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 三十九笔保留全在), 空闲三十八错 VM
     * 卸载不误清三十九注册, 终正确卸载一并注销三十九笔
     * 保留引用 (last_unregistered=39), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase113.md)。
     * M1 phase114 OnUnload 等待期四十排队 OnLoad 与三十九错 VM
     * 卸载三十八正确卸载交错宿主差分实证: 在飞非零三十八正确
     * OnUnload 等待期 (unloading 计数 38) 四十并发
     * OnLoad 均排队不注册, 三十九个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 37、二收尾广播计数仍 36、三收尾广播计数仍 35、四收尾广播计数仍 34、五收尾广播计数仍 33、六收尾广播计数仍 32、七收尾广播计数仍 31、八收尾广播计数仍 30、九收尾广播计数仍 29、十收尾广播计数仍 28、十一收尾广播计数仍 27、十二收尾广播计数仍 26、十三收尾广播计数仍 25、十四收尾广播计数仍 24、十五收尾广播计数仍 23、十六收尾广播计数仍 22、十七收尾广播计数仍 21、十八收尾广播计数仍 20、十九收尾广播计数仍 19、二十收尾广播计数仍 18、二十一收尾广播计数仍 17、二十二收尾广播计数仍 16、二十三收尾广播计数仍 15、二十四收尾广播计数仍 14、二十五收尾广播计数仍 13、二十六收尾广播计数仍 12、二十七收尾广播计数仍 11、二十八收尾广播计数仍 10、二十九收尾广播计数仍 9、三十收尾广播计数仍 8、三十一收尾广播计数仍 7、三十二收尾广播计数仍 6、三十三收尾广播计数仍 5、三十四收尾广播计数仍 4、三十五收尾广播计数仍 3、三十六收尾广播计数仍 2、三十七收尾广播计数仍 1
     * 排队三十七次复等、三十八收尾零保留
     * (last_unregistered=0), 四十排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 四十笔保留全在), 空闲三十九错 VM
     * 卸载不误清四十注册, 终正确卸载一并注销四十笔
     * 保留引用 (last_unregistered=40), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase114.md)。
     * M1 phase115 OnUnload 等待期四十一排队 OnLoad 与四十错 VM
     * 卸载三十九正确卸载交错宿主差分实证: 在飞非零三十九正确
     * OnUnload 等待期 (unloading 计数 39) 四十一并发
     * OnLoad 均排队不注册, 四十个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 38、二收尾广播计数仍 37、三收尾广播计数仍 36、四收尾广播计数仍 35、五收尾广播计数仍 34、六收尾广播计数仍 33、七收尾广播计数仍 32、八收尾广播计数仍 31、九收尾广播计数仍 30、十收尾广播计数仍 29、十一收尾广播计数仍 28、十二收尾广播计数仍 27、十三收尾广播计数仍 26、十四收尾广播计数仍 25、十五收尾广播计数仍 24、十六收尾广播计数仍 23、十七收尾广播计数仍 22、十八收尾广播计数仍 21、十九收尾广播计数仍 20、二十收尾广播计数仍 19、二十一收尾广播计数仍 18、二十二收尾广播计数仍 17、二十三收尾广播计数仍 16、二十四收尾广播计数仍 15、二十五收尾广播计数仍 14、二十六收尾广播计数仍 13、二十七收尾广播计数仍 12、二十八收尾广播计数仍 11、二十九收尾广播计数仍 10、三十收尾广播计数仍 9、三十一收尾广播计数仍 8、三十二收尾广播计数仍 7、三十三收尾广播计数仍 6、三十四收尾广播计数仍 5、三十五收尾广播计数仍 4、三十六收尾广播计数仍 3、三十七收尾广播计数仍 2、三十八收尾广播计数仍 1
     * 排队三十八次复等、三十九收尾零保留
     * (last_unregistered=0), 四十一排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 四十一笔保留全在), 空闲四十错 VM
     * 卸载不误清四十一注册, 终正确卸载一并注销四十一笔
     * 保留引用 (last_unregistered=41), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase115.md)。
     * M1 phase116 OnUnload 等待期四十二排队 OnLoad 与四十一错 VM
     * 卸载四十正确卸载交错宿主差分实证: 在飞非零四十正确
     * OnUnload 等待期 (unloading 计数 40) 四十二并发
     * OnLoad 均排队不注册, 四十一个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 39、二收尾广播计数仍 38、三收尾广播计数仍 37、四收尾广播计数仍 36、五收尾广播计数仍 35、六收尾广播计数仍 34、七收尾广播计数仍 33、八收尾广播计数仍 32、九收尾广播计数仍 31、十收尾广播计数仍 30、十一收尾广播计数仍 29、十二收尾广播计数仍 28、十三收尾广播计数仍 27、十四收尾广播计数仍 26、十五收尾广播计数仍 25、十六收尾广播计数仍 24、十七收尾广播计数仍 23、十八收尾广播计数仍 22、十九收尾广播计数仍 21、二十收尾广播计数仍 20、二十一收尾广播计数仍 19、二十二收尾广播计数仍 18、二十三收尾广播计数仍 17、二十四收尾广播计数仍 16、二十五收尾广播计数仍 15、二十六收尾广播计数仍 14、二十七收尾广播计数仍 13、二十八收尾广播计数仍 12、二十九收尾广播计数仍 11、三十收尾广播计数仍 10、三十一收尾广播计数仍 9、三十二收尾广播计数仍 8、三十三收尾广播计数仍 7、三十四收尾广播计数仍 6、三十五收尾广播计数仍 5、三十六收尾广播计数仍 4、三十七收尾广播计数仍 3、三十八收尾广播计数仍 2、三十九收尾广播计数仍 1
     * 排队三十九次复等、四十收尾零保留
     * (last_unregistered=0), 四十二排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 四十二笔保留全在), 空闲四十一错 VM
     * 卸载不误清四十二注册, 终正确卸载一并注销四十二笔
     * 保留引用 (last_unregistered=42), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase116.md)。
     * M1 phase117 OnUnload 等待期四十三排队 OnLoad 与四十二错 VM
     * 卸载四十一正确卸载交错宿主差分实证: 在飞非零四十一正确
     * OnUnload 等待期 (unloading 计数 41) 四十三并发
     * OnLoad 均排队不注册, 四十二个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 40、二收尾广播计数仍 39、三收尾广播计数仍 38、四收尾广播计数仍 37、五收尾广播计数仍 36、六收尾广播计数仍 35、七收尾广播计数仍 34、八收尾广播计数仍 33、九收尾广播计数仍 32、十收尾广播计数仍 31、十一收尾广播计数仍 30、十二收尾广播计数仍 29、十三收尾广播计数仍 28、十四收尾广播计数仍 27、十五收尾广播计数仍 26、十六收尾广播计数仍 25、十七收尾广播计数仍 24、十八收尾广播计数仍 23、十九收尾广播计数仍 22、二十收尾广播计数仍 21、二十一收尾广播计数仍 20、二十二收尾广播计数仍 19、二十三收尾广播计数仍 18、二十四收尾广播计数仍 17、二十五收尾广播计数仍 16、二十六收尾广播计数仍 15、二十七收尾广播计数仍 14、二十八收尾广播计数仍 13、二十九收尾广播计数仍 12、三十收尾广播计数仍 11、三十一收尾广播计数仍 10、三十二收尾广播计数仍 9、三十三收尾广播计数仍 8、三十四收尾广播计数仍 7、三十五收尾广播计数仍 6、三十六收尾广播计数仍 5、三十七收尾广播计数仍 4、三十八收尾广播计数仍 3、三十九收尾广播计数仍 2、四十收尾广播计数仍 1
     * 排队四十次复等、四十一收尾零保留
     * (last_unregistered=0), 四十三排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 四十三笔保留全在), 空闲四十二错 VM
     * 卸载不误清四十三注册, 终正确卸载一并注销四十三笔
     * 保留引用 (last_unregistered=43), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase117.md)。
     * M1 phase118 OnUnload 等待期四十四排队 OnLoad 与四十三错 VM
     * 卸载四十二正确卸载交错宿主差分实证: 在飞非零四十二正确
     * OnUnload 等待期 (unloading 计数 42) 四十四并发
     * OnLoad 均排队不注册, 四十三个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 41、二收尾广播计数仍 40、三收尾广播计数仍 39、四收尾广播计数仍 38、五收尾广播计数仍 37、六收尾广播计数仍 36、七收尾广播计数仍 35、八收尾广播计数仍 34、九收尾广播计数仍 33、十收尾广播计数仍 32、十一收尾广播计数仍 31、十二收尾广播计数仍 30、十三收尾广播计数仍 29、十四收尾广播计数仍 28、十五收尾广播计数仍 27、十六收尾广播计数仍 26、十七收尾广播计数仍 25、十八收尾广播计数仍 24、十九收尾广播计数仍 23、二十收尾广播计数仍 22、二十一收尾广播计数仍 21、二十二收尾广播计数仍 20、二十三收尾广播计数仍 19、二十四收尾广播计数仍 18、二十五收尾广播计数仍 17、二十六收尾广播计数仍 16、二十七收尾广播计数仍 15、二十八收尾广播计数仍 14、二十九收尾广播计数仍 13、三十收尾广播计数仍 12、三十一收尾广播计数仍 11、三十二收尾广播计数仍 10、三十三收尾广播计数仍 9、三十四收尾广播计数仍 8、三十五收尾广播计数仍 7、三十六收尾广播计数仍 6、三十七收尾广播计数仍 5、三十八收尾广播计数仍 4、三十九收尾广播计数仍 3、四十收尾广播计数仍 2、四十一收尾广播计数仍 1
     * 排队四十一次复等、四十二收尾零保留
     * (last_unregistered=0), 四十四排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 四十四笔保留全在), 空闲四十三错 VM
     * 卸载不误清四十四注册, 终正确卸载一并注销四十四笔
     * 保留引用 (last_unregistered=44), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase118.md)。
     * M1 phase119 OnUnload 等待期四十五排队 OnLoad 与四十四错 VM
     * 卸载四十三正确卸载交错宿主差分实证: 在飞非零四十三正确
     * OnUnload 等待期 (unloading 计数 43) 四十五并发
     * OnLoad 均排队不注册, 四十四个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 42、二收尾广播计数仍 41、三收尾广播计数仍 40、四收尾广播计数仍 39、五收尾广播计数仍 38、六收尾广播计数仍 37、七收尾广播计数仍 36、八收尾广播计数仍 35、九收尾广播计数仍 34、十收尾广播计数仍 33、十一收尾广播计数仍 32、十二收尾广播计数仍 31、十三收尾广播计数仍 30、十四收尾广播计数仍 29、十五收尾广播计数仍 28、十六收尾广播计数仍 27、十七收尾广播计数仍 26、十八收尾广播计数仍 25、十九收尾广播计数仍 24、二十收尾广播计数仍 23、二十一收尾广播计数仍 22、二十二收尾广播计数仍 21、二十三收尾广播计数仍 20、二十四收尾广播计数仍 19、二十五收尾广播计数仍 18、二十六收尾广播计数仍 17、二十七收尾广播计数仍 16、二十八收尾广播计数仍 15、二十九收尾广播计数仍 14、三十收尾广播计数仍 13、三十一收尾广播计数仍 12、三十二收尾广播计数仍 11、三十三收尾广播计数仍 10、三十四收尾广播计数仍 9、三十五收尾广播计数仍 8、三十六收尾广播计数仍 7、三十七收尾广播计数仍 6、三十八收尾广播计数仍 5、三十九收尾广播计数仍 4、四十收尾广播计数仍 3、四十一收尾广播计数仍 2、四十二收尾广播计数仍 1
     * 排队四十二次复等、四十三收尾零保留
     * (last_unregistered=0), 四十五排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 四十五笔保留全在), 空闲四十四错 VM
     * 卸载不误清四十五注册, 终正确卸载一并注销四十五笔
     * 保留引用 (last_unregistered=45), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase119.md)。
     * M1 phase120 OnUnload 等待期四十六排队 OnLoad 与四十五错 VM
     * 卸载四十四正确卸载交错宿主差分实证: 在飞非零四十四正确
     * OnUnload 等待期 (unloading 计数 44) 四十六并发
     * OnLoad 均排队不注册, 四十五个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 43、二收尾广播计数仍 42、三收尾广播计数仍 41、四收尾广播计数仍 40、五收尾广播计数仍 39、六收尾广播计数仍 38、七收尾广播计数仍 37、八收尾广播计数仍 36、九收尾广播计数仍 35、十收尾广播计数仍 34、十一收尾广播计数仍 33、十二收尾广播计数仍 32、十三收尾广播计数仍 31、十四收尾广播计数仍 30、十五收尾广播计数仍 29、十六收尾广播计数仍 28、十七收尾广播计数仍 27、十八收尾广播计数仍 26、十九收尾广播计数仍 25、二十收尾广播计数仍 24、二十一收尾广播计数仍 23、二十二收尾广播计数仍 22、二十三收尾广播计数仍 21、二十四收尾广播计数仍 20、二十五收尾广播计数仍 19、二十六收尾广播计数仍 18、二十七收尾广播计数仍 17、二十八收尾广播计数仍 16、二十九收尾广播计数仍 15、三十收尾广播计数仍 14、三十一收尾广播计数仍 13、三十二收尾广播计数仍 12、三十三收尾广播计数仍 11、三十四收尾广播计数仍 10、三十五收尾广播计数仍 9、三十六收尾广播计数仍 8、三十七收尾广播计数仍 7、三十八收尾广播计数仍 6、三十九收尾广播计数仍 5、四十收尾广播计数仍 4、四十一收尾广播计数仍 3、四十二收尾广播计数仍 2、四十三收尾广播计数仍 1
     * 排队四十三次复等、四十四收尾零保留
     * (last_unregistered=0), 四十六排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 四十六笔保留全在), 空闲四十五错 VM
     * 卸载不误清四十六注册, 终正确卸载一并注销四十六笔
     * 保留引用 (last_unregistered=46), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase120.md)。
     * M1 phase121 OnUnload 等待期四十七排队 OnLoad 与四十六错 VM
     * 卸载四十五正确卸载交错宿主差分实证: 在飞非零四十五正确
     * OnUnload 等待期 (unloading 计数 45) 四十七并发
     * OnLoad 均排队不注册, 四十六个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 44、二收尾广播计数仍 43、三收尾广播计数仍 42、四收尾广播计数仍 41、五收尾广播计数仍 40、六收尾广播计数仍 39、七收尾广播计数仍 38、八收尾广播计数仍 37、九收尾广播计数仍 36、十收尾广播计数仍 35、十一收尾广播计数仍 34、十二收尾广播计数仍 33、十三收尾广播计数仍 32、十四收尾广播计数仍 31、十五收尾广播计数仍 30、十六收尾广播计数仍 29、十七收尾广播计数仍 28、十八收尾广播计数仍 27、十九收尾广播计数仍 26、二十收尾广播计数仍 25、二十一收尾广播计数仍 24、二十二收尾广播计数仍 23、二十三收尾广播计数仍 22、二十四收尾广播计数仍 21、二十五收尾广播计数仍 20、二十六收尾广播计数仍 19、二十七收尾广播计数仍 18、二十八收尾广播计数仍 17、二十九收尾广播计数仍 16、三十收尾广播计数仍 15、三十一收尾广播计数仍 14、三十二收尾广播计数仍 13、三十三收尾广播计数仍 12、三十四收尾广播计数仍 11、三十五收尾广播计数仍 10、三十六收尾广播计数仍 9、三十七收尾广播计数仍 8、三十八收尾广播计数仍 7、三十九收尾广播计数仍 6、四十收尾广播计数仍 5、四十一收尾广播计数仍 4、四十二收尾广播计数仍 3、四十三收尾广播计数仍 2、四十四收尾广播计数仍 1
     * 排队四十四次复等、四十五收尾零保留
     * (last_unregistered=0), 四十七排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 四十七笔保留全在), 空闲四十六错 VM
     * 卸载不误清四十七注册, 终正确卸载一并注销四十七笔
     * 保留引用 (last_unregistered=47), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase121.md)。
     * M1 phase122 OnUnload 等待期四十八排队 OnLoad 与四十七错 VM
     * 卸载四十六正确卸载交错宿主差分实证: 在飞非零四十六正确
     * OnUnload 等待期 (unloading 计数 46) 四十八并发
     * OnLoad 均排队不注册, 四十七个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 45、二收尾广播计数仍 44、三收尾广播计数仍 43、四收尾广播计数仍 42、五收尾广播计数仍 41、六收尾广播计数仍 40、七收尾广播计数仍 39、八收尾广播计数仍 38、九收尾广播计数仍 37、十收尾广播计数仍 36、十一收尾广播计数仍 35、十二收尾广播计数仍 34、十三收尾广播计数仍 33、十四收尾广播计数仍 32、十五收尾广播计数仍 31、十六收尾广播计数仍 30、十七收尾广播计数仍 29、十八收尾广播计数仍 28、十九收尾广播计数仍 27、二十收尾广播计数仍 26、二十一收尾广播计数仍 25、二十二收尾广播计数仍 24、二十三收尾广播计数仍 23、二十四收尾广播计数仍 22、二十五收尾广播计数仍 21、二十六收尾广播计数仍 20、二十七收尾广播计数仍 19、二十八收尾广播计数仍 18、二十九收尾广播计数仍 17、三十收尾广播计数仍 16、三十一收尾广播计数仍 15、三十二收尾广播计数仍 14、三十三收尾广播计数仍 13、三十四收尾广播计数仍 12、三十五收尾广播计数仍 11、三十六收尾广播计数仍 10、三十七收尾广播计数仍 9、三十八收尾广播计数仍 8、三十九收尾广播计数仍 7、四十收尾广播计数仍 6、四十一收尾广播计数仍 5、四十二收尾广播计数仍 4、四十三收尾广播计数仍 3、四十四收尾广播计数仍 2、四十五收尾广播计数仍 1
     * 排队四十五次复等、四十六收尾零保留
     * (last_unregistered=0), 四十八排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 四十八笔保留全在), 空闲四十七错 VM
     * 卸载不误清四十八注册, 终正确卸载一并注销四十八笔
     * 保留引用 (last_unregistered=48), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase122.md)。
     * M1 phase123 OnUnload 等待期四十九排队 OnLoad 与四十八错 VM
     * 卸载四十七正确卸载交错宿主差分实证: 在飞非零四十七正确
     * OnUnload 等待期 (unloading 计数 47) 四十九并发
     * OnLoad 均排队不注册, 四十八个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 46、二收尾广播计数仍 45、三收尾广播计数仍 44、四收尾广播计数仍 43、五收尾广播计数仍 42、六收尾广播计数仍 41、七收尾广播计数仍 40、八收尾广播计数仍 39、九收尾广播计数仍 38、十收尾广播计数仍 37、十一收尾广播计数仍 36、十二收尾广播计数仍 35、十三收尾广播计数仍 34、十四收尾广播计数仍 33、十五收尾广播计数仍 32、十六收尾广播计数仍 31、十七收尾广播计数仍 30、十八收尾广播计数仍 29、十九收尾广播计数仍 28、二十收尾广播计数仍 27、二十一收尾广播计数仍 26、二十二收尾广播计数仍 25、二十三收尾广播计数仍 24、二十四收尾广播计数仍 23、二十五收尾广播计数仍 22、二十六收尾广播计数仍 21、二十七收尾广播计数仍 20、二十八收尾广播计数仍 19、二十九收尾广播计数仍 18、三十收尾广播计数仍 17、三十一收尾广播计数仍 16、三十二收尾广播计数仍 15、三十三收尾广播计数仍 14、三十四收尾广播计数仍 13、三十五收尾广播计数仍 12、三十六收尾广播计数仍 11、三十七收尾广播计数仍 10、三十八收尾广播计数仍 9、三十九收尾广播计数仍 8、四十收尾广播计数仍 7、四十一收尾广播计数仍 6、四十二收尾广播计数仍 5、四十三收尾广播计数仍 4、四十四收尾广播计数仍 3、四十五收尾广播计数仍 2、四十六收尾广播计数仍 1
     * 排队四十六次复等、四十七收尾零保留
     * (last_unregistered=0), 四十九排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 四十九笔保留全在), 空闲四十八错 VM
     * 卸载不误清四十九注册, 终正确卸载一并注销四十九笔
     * 保留引用 (last_unregistered=49), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase123.md)。
     * M1 phase124 OnUnload 等待期五十排队 OnLoad 与四十九错 VM
     * 卸载四十八正确卸载交错宿主差分实证: 在飞非零四十八正确
     * OnUnload 等待期 (unloading 计数 48) 五十并发
     * OnLoad 均排队不注册, 四十九个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 47、二收尾广播计数仍 46、三收尾广播计数仍 45、四收尾广播计数仍 44、五收尾广播计数仍 43、六收尾广播计数仍 42、七收尾广播计数仍 41、八收尾广播计数仍 40、九收尾广播计数仍 39、十收尾广播计数仍 38、十一收尾广播计数仍 37、十二收尾广播计数仍 36、十三收尾广播计数仍 35、十四收尾广播计数仍 34、十五收尾广播计数仍 33、十六收尾广播计数仍 32、十七收尾广播计数仍 31、十八收尾广播计数仍 30、十九收尾广播计数仍 29、二十收尾广播计数仍 28、二十一收尾广播计数仍 27、二十二收尾广播计数仍 26、二十三收尾广播计数仍 25、二十四收尾广播计数仍 24、二十五收尾广播计数仍 23、二十六收尾广播计数仍 22、二十七收尾广播计数仍 21、二十八收尾广播计数仍 20、二十九收尾广播计数仍 19、三十收尾广播计数仍 18、三十一收尾广播计数仍 17、三十二收尾广播计数仍 16、三十三收尾广播计数仍 15、三十四收尾广播计数仍 14、三十五收尾广播计数仍 13、三十六收尾广播计数仍 12、三十七收尾广播计数仍 11、三十八收尾广播计数仍 10、三十九收尾广播计数仍 9、四十收尾广播计数仍 8、四十一收尾广播计数仍 7、四十二收尾广播计数仍 6、四十三收尾广播计数仍 5、四十四收尾广播计数仍 4、四十五收尾广播计数仍 3、四十六收尾广播计数仍 2、四十七收尾广播计数仍 1
     * 排队四十七次复等、四十八收尾零保留
     * (last_unregistered=0), 五十排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 五十笔保留全在), 空闲四十九错 VM
     * 卸载不误清五十注册, 终正确卸载一并注销五十笔
     * 保留引用 (last_unregistered=50), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase124.md)。
     * M1 phase125 OnUnload 等待期五十一排队 OnLoad 与五十错 VM
     * 卸载四十九正确卸载交错宿主差分实证: 在飞非零四十九正确
     * OnUnload 等待期 (unloading 计数 49) 五十一并发
     * OnLoad 均排队不注册, 五十个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 48、二收尾广播计数仍 47、三收尾广播计数仍 46、四收尾广播计数仍 45、五收尾广播计数仍 44、六收尾广播计数仍 43、七收尾广播计数仍 42、八收尾广播计数仍 41、九收尾广播计数仍 40、十收尾广播计数仍 39、十一收尾广播计数仍 38、十二收尾广播计数仍 37、十三收尾广播计数仍 36、十四收尾广播计数仍 35、十五收尾广播计数仍 34、十六收尾广播计数仍 33、十七收尾广播计数仍 32、十八收尾广播计数仍 31、十九收尾广播计数仍 30、二十收尾广播计数仍 29、二十一收尾广播计数仍 28、二十二收尾广播计数仍 27、二十三收尾广播计数仍 26、二十四收尾广播计数仍 25、二十五收尾广播计数仍 24、二十六收尾广播计数仍 23、二十七收尾广播计数仍 22、二十八收尾广播计数仍 21、二十九收尾广播计数仍 20、三十收尾广播计数仍 19、三十一收尾广播计数仍 18、三十二收尾广播计数仍 17、三十三收尾广播计数仍 16、三十四收尾广播计数仍 15、三十五收尾广播计数仍 14、三十六收尾广播计数仍 13、三十七收尾广播计数仍 12、三十八收尾广播计数仍 11、三十九收尾广播计数仍 10、四十收尾广播计数仍 9、四十一收尾广播计数仍 8、四十二收尾广播计数仍 7、四十三收尾广播计数仍 6、四十四收尾广播计数仍 5、四十五收尾广播计数仍 4、四十六收尾广播计数仍 3、四十七收尾广播计数仍 2、四十八收尾广播计数仍 1
     * 排队四十八次复等、四十九收尾零保留
     * (last_unregistered=0), 五十一排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 五十一笔保留全在), 空闲五十错 VM
     * 卸载不误清五十一注册, 终正确卸载一并注销五十一笔
     * 保留引用 (last_unregistered=51), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase125.md)。
     * M1 phase126 OnUnload 等待期五十二排队 OnLoad 与五十一错 VM
     * 卸载五十正确卸载交错宿主差分实证: 在飞非零五十正确
     * OnUnload 等待期 (unloading 计数 50) 五十二并发
     * OnLoad 均排队不注册, 五十一个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 49、二收尾广播计数仍 48、三收尾广播计数仍 47、四收尾广播计数仍 46、五收尾广播计数仍 45、六收尾广播计数仍 44、七收尾广播计数仍 43、八收尾广播计数仍 42、九收尾广播计数仍 41、十收尾广播计数仍 40、十一收尾广播计数仍 39、十二收尾广播计数仍 38、十三收尾广播计数仍 37、十四收尾广播计数仍 36、十五收尾广播计数仍 35、十六收尾广播计数仍 34、十七收尾广播计数仍 33、十八收尾广播计数仍 32、十九收尾广播计数仍 31、二十收尾广播计数仍 30、二十一收尾广播计数仍 29、二十二收尾广播计数仍 28、二十三收尾广播计数仍 27、二十四收尾广播计数仍 26、二十五收尾广播计数仍 25、二十六收尾广播计数仍 24、二十七收尾广播计数仍 23、二十八收尾广播计数仍 22、二十九收尾广播计数仍 21、三十收尾广播计数仍 20、三十一收尾广播计数仍 19、三十二收尾广播计数仍 18、三十三收尾广播计数仍 17、三十四收尾广播计数仍 16、三十五收尾广播计数仍 15、三十六收尾广播计数仍 14、三十七收尾广播计数仍 13、三十八收尾广播计数仍 12、三十九收尾广播计数仍 11、四十收尾广播计数仍 10、四十一收尾广播计数仍 9、四十二收尾广播计数仍 8、四十三收尾广播计数仍 7、四十四收尾广播计数仍 6、四十五收尾广播计数仍 5、四十六收尾广播计数仍 4、四十七收尾广播计数仍 3、四十八收尾广播计数仍 2、四十九收尾广播计数仍 1
     * 排队四十九次复等、五十收尾零保留
     * (last_unregistered=0), 五十二排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 五十二笔保留全在), 空闲五十一错 VM
     * 卸载不误清五十二注册, 终正确卸载一并注销五十二笔
     * 保留引用 (last_unregistered=52), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase126.md)。
     * M1 phase127 OnUnload 等待期五十三排队 OnLoad 与五十二错 VM
     * 卸载五十一正确卸载交错宿主差分实证: 在飞非零五十一正确
     * OnUnload 等待期 (unloading 计数 51) 五十三并发
     * OnLoad 均排队不注册, 五十二个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 50、二收尾广播计数仍 49、三收尾广播计数仍 48、四收尾广播计数仍 47、五收尾广播计数仍 46、六收尾广播计数仍 45、七收尾广播计数仍 44、八收尾广播计数仍 43、九收尾广播计数仍 42、十收尾广播计数仍 41、十一收尾广播计数仍 40、十二收尾广播计数仍 39、十三收尾广播计数仍 38、十四收尾广播计数仍 37、十五收尾广播计数仍 36、十六收尾广播计数仍 35、十七收尾广播计数仍 34、十八收尾广播计数仍 33、十九收尾广播计数仍 32、二十收尾广播计数仍 31、二十一收尾广播计数仍 30、二十二收尾广播计数仍 29、二十三收尾广播计数仍 28、二十四收尾广播计数仍 27、二十五收尾广播计数仍 26、二十六收尾广播计数仍 25、二十七收尾广播计数仍 24、二十八收尾广播计数仍 23、二十九收尾广播计数仍 22、三十收尾广播计数仍 21、三十一收尾广播计数仍 20、三十二收尾广播计数仍 19、三十三收尾广播计数仍 18、三十四收尾广播计数仍 17、三十五收尾广播计数仍 16、三十六收尾广播计数仍 15、三十七收尾广播计数仍 14、三十八收尾广播计数仍 13、三十九收尾广播计数仍 12、四十收尾广播计数仍 11、四十一收尾广播计数仍 10、四十二收尾广播计数仍 9、四十三收尾广播计数仍 8、四十四收尾广播计数仍 7、四十五收尾广播计数仍 6、四十六收尾广播计数仍 5、四十七收尾广播计数仍 4、四十八收尾广播计数仍 3、四十九收尾广播计数仍 2、五十收尾广播计数仍 1
     * 排队五十次复等、五十一收尾零保留
     * (last_unregistered=0), 五十三排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 五十三笔保留全在), 空闲五十二错 VM
     * 卸载不误清五十三注册, 终正确卸载一并注销五十三笔
     * 保留引用 (last_unregistered=53), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase127.md)。
     * M1 phase128 OnUnload 等待期五十四排队 OnLoad 与五十三错 VM
     * 卸载五十二正确卸载交错宿主差分实证: 在飞非零五十二正确
     * OnUnload 等待期 (unloading 计数 52) 五十四并发
     * OnLoad 均排队不注册, 五十三个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 51、二收尾广播计数仍 50、三收尾广播计数仍 49、四收尾广播计数仍 48、五收尾广播计数仍 47、六收尾广播计数仍 46、七收尾广播计数仍 45、八收尾广播计数仍 44、九收尾广播计数仍 43、十收尾广播计数仍 42、十一收尾广播计数仍 41、十二收尾广播计数仍 40、十三收尾广播计数仍 39、十四收尾广播计数仍 38、十五收尾广播计数仍 37、十六收尾广播计数仍 36、十七收尾广播计数仍 35、十八收尾广播计数仍 34、十九收尾广播计数仍 33、二十收尾广播计数仍 32、二十一收尾广播计数仍 31、二十二收尾广播计数仍 30、二十三收尾广播计数仍 29、二十四收尾广播计数仍 28、二十五收尾广播计数仍 27、二十六收尾广播计数仍 26、二十七收尾广播计数仍 25、二十八收尾广播计数仍 24、二十九收尾广播计数仍 23、三十收尾广播计数仍 22、三十一收尾广播计数仍 21、三十二收尾广播计数仍 20、三十三收尾广播计数仍 19、三十四收尾广播计数仍 18、三十五收尾广播计数仍 17、三十六收尾广播计数仍 16、三十七收尾广播计数仍 15、三十八收尾广播计数仍 14、三十九收尾广播计数仍 13、四十收尾广播计数仍 12、四十一收尾广播计数仍 11、四十二收尾广播计数仍 10、四十三收尾广播计数仍 9、四十四收尾广播计数仍 8、四十五收尾广播计数仍 7、四十六收尾广播计数仍 6、四十七收尾广播计数仍 5、四十八收尾广播计数仍 4、四十九收尾广播计数仍 3、五十收尾广播计数仍 2、五十一收尾广播计数仍 1
     * 排队五十一次复等、五十二收尾零保留
     * (last_unregistered=0), 五十四排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 五十四笔保留全在), 空闲五十三错 VM
     * 卸载不误清五十四注册, 终正确卸载一并注销五十四笔
     * 保留引用 (last_unregistered=54), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase128.md)。
     * M1 phase129 OnUnload 等待期五十五排队 OnLoad 与五十四错 VM
     * 卸载五十三正确卸载交错宿主差分实证: 在飞非零五十三正确
     * OnUnload 等待期 (unloading 计数 53) 五十五并发
     * OnLoad 均排队不注册, 五十四个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 52、二收尾广播计数仍 51、三收尾广播计数仍 50、四收尾广播计数仍 49、五收尾广播计数仍 48、六收尾广播计数仍 47、七收尾广播计数仍 46、八收尾广播计数仍 45、九收尾广播计数仍 44、十收尾广播计数仍 43、十一收尾广播计数仍 42、十二收尾广播计数仍 41、十三收尾广播计数仍 40、十四收尾广播计数仍 39、十五收尾广播计数仍 38、十六收尾广播计数仍 37、十七收尾广播计数仍 36、十八收尾广播计数仍 35、十九收尾广播计数仍 34、二十收尾广播计数仍 33、二十一收尾广播计数仍 32、二十二收尾广播计数仍 31、二十三收尾广播计数仍 30、二十四收尾广播计数仍 29、二十五收尾广播计数仍 28、二十六收尾广播计数仍 27、二十七收尾广播计数仍 26、二十八收尾广播计数仍 25、二十九收尾广播计数仍 24、三十收尾广播计数仍 23、三十一收尾广播计数仍 22、三十二收尾广播计数仍 21、三十三收尾广播计数仍 20、三十四收尾广播计数仍 19、三十五收尾广播计数仍 18、三十六收尾广播计数仍 17、三十七收尾广播计数仍 16、三十八收尾广播计数仍 15、三十九收尾广播计数仍 14、四十收尾广播计数仍 13、四十一收尾广播计数仍 12、四十二收尾广播计数仍 11、四十三收尾广播计数仍 10、四十四收尾广播计数仍 9、四十五收尾广播计数仍 8、四十六收尾广播计数仍 7、四十七收尾广播计数仍 6、四十八收尾广播计数仍 5、四十九收尾广播计数仍 4、五十收尾广播计数仍 3、五十一收尾广播计数仍 2、五十二收尾广播计数仍 1
     * 排队五十二次复等、五十三收尾零保留
     * (last_unregistered=0), 五十五排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 五十五笔保留全在), 空闲五十四错 VM
     * 卸载不误清五十五注册, 终正确卸载一并注销五十五笔
     * 保留引用 (last_unregistered=55), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase129.md)。
     * M1 phase130 OnUnload 等待期五十六排队 OnLoad 与五十五错 VM
     * 卸载五十四正确卸载交错宿主差分实证: 在飞非零五十四正确
     * OnUnload 等待期 (unloading 计数 54) 五十六并发
     * OnLoad 均排队不注册, 五十五个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 53、二收尾广播计数仍 52、三收尾广播计数仍 51、四收尾广播计数仍 50、五收尾广播计数仍 49、六收尾广播计数仍 48、七收尾广播计数仍 47、八收尾广播计数仍 46、九收尾广播计数仍 45、十收尾广播计数仍 44、十一收尾广播计数仍 43、十二收尾广播计数仍 42、十三收尾广播计数仍 41、十四收尾广播计数仍 40、十五收尾广播计数仍 39、十六收尾广播计数仍 38、十七收尾广播计数仍 37、十八收尾广播计数仍 36、十九收尾广播计数仍 35、二十收尾广播计数仍 34、二十一收尾广播计数仍 33、二十二收尾广播计数仍 32、二十三收尾广播计数仍 31、二十四收尾广播计数仍 30、二十五收尾广播计数仍 29、二十六收尾广播计数仍 28、二十七收尾广播计数仍 27、二十八收尾广播计数仍 26、二十九收尾广播计数仍 25、三十收尾广播计数仍 24、三十一收尾广播计数仍 23、三十二收尾广播计数仍 22、三十三收尾广播计数仍 21、三十四收尾广播计数仍 20、三十五收尾广播计数仍 19、三十六收尾广播计数仍 18、三十七收尾广播计数仍 17、三十八收尾广播计数仍 16、三十九收尾广播计数仍 15、四十收尾广播计数仍 14、四十一收尾广播计数仍 13、四十二收尾广播计数仍 12、四十三收尾广播计数仍 11、四十四收尾广播计数仍 10、四十五收尾广播计数仍 9、四十六收尾广播计数仍 8、四十七收尾广播计数仍 7、四十八收尾广播计数仍 6、四十九收尾广播计数仍 5、五十收尾广播计数仍 4、五十一收尾广播计数仍 3、五十二收尾广播计数仍 2、五十三收尾广播计数仍 1
     * 排队五十三次复等、五十四收尾零保留
     * (last_unregistered=0), 五十六排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 五十六笔保留全在), 空闲五十五错 VM
     * 卸载不误清五十六注册, 终正确卸载一并注销五十六笔
     * 保留引用 (last_unregistered=56), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase130.md)。
     * M1 phase131 OnUnload 等待期五十七排队 OnLoad 与五十六错 VM
     * 卸载五十五正确卸载交错宿主差分实证: 在飞非零五十五正确
     * OnUnload 等待期 (unloading 计数 55) 五十七并发
     * OnLoad 均排队不注册, 五十六个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 54、二收尾广播计数仍 53、三收尾广播计数仍 52、四收尾广播计数仍 51、五收尾广播计数仍 50、六收尾广播计数仍 49、七收尾广播计数仍 48、八收尾广播计数仍 47、九收尾广播计数仍 46、十收尾广播计数仍 45、十一收尾广播计数仍 44、十二收尾广播计数仍 43、十三收尾广播计数仍 42、十四收尾广播计数仍 41、十五收尾广播计数仍 40、十六收尾广播计数仍 39、十七收尾广播计数仍 38、十八收尾广播计数仍 37、十九收尾广播计数仍 36、二十收尾广播计数仍 35、二十一收尾广播计数仍 34、二十二收尾广播计数仍 33、二十三收尾广播计数仍 32、二十四收尾广播计数仍 31、二十五收尾广播计数仍 30、二十六收尾广播计数仍 29、二十七收尾广播计数仍 28、二十八收尾广播计数仍 27、二十九收尾广播计数仍 26、三十收尾广播计数仍 25、三十一收尾广播计数仍 24、三十二收尾广播计数仍 23、三十三收尾广播计数仍 22、三十四收尾广播计数仍 21、三十五收尾广播计数仍 20、三十六收尾广播计数仍 19、三十七收尾广播计数仍 18、三十八收尾广播计数仍 17、三十九收尾广播计数仍 16、四十收尾广播计数仍 15、四十一收尾广播计数仍 14、四十二收尾广播计数仍 13、四十三收尾广播计数仍 12、四十四收尾广播计数仍 11、四十五收尾广播计数仍 10、四十六收尾广播计数仍 9、四十七收尾广播计数仍 8、四十八收尾广播计数仍 7、四十九收尾广播计数仍 6、五十收尾广播计数仍 5、五十一收尾广播计数仍 4、五十二收尾广播计数仍 3、五十三收尾广播计数仍 2、五十四收尾广播计数仍 1
     * 排队五十四次复等、五十五收尾零保留
     * (last_unregistered=0), 五十七排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 五十七笔保留全在), 空闲五十六错 VM
     * 卸载不误清五十七注册, 终正确卸载一并注销五十七笔
     * 保留引用 (last_unregistered=57), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase131.md)。
     * M1 phase132 OnUnload 等待期五十八排队 OnLoad 与五十七错 VM
     * 卸载五十六正确卸载交错宿主差分实证: 在飞非零五十六正确
     * OnUnload 等待期 (unloading 计数 56) 五十八并发
     * OnLoad 均排队不注册, 五十七个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 55、二收尾广播计数仍 54、三收尾广播计数仍 53、四收尾广播计数仍 52、五收尾广播计数仍 51、六收尾广播计数仍 50、七收尾广播计数仍 49、八收尾广播计数仍 48、九收尾广播计数仍 47、十收尾广播计数仍 46、十一收尾广播计数仍 45、十二收尾广播计数仍 44、十三收尾广播计数仍 43、十四收尾广播计数仍 42、十五收尾广播计数仍 41、十六收尾广播计数仍 40、十七收尾广播计数仍 39、十八收尾广播计数仍 38、十九收尾广播计数仍 37、二十收尾广播计数仍 36、二十一收尾广播计数仍 35、二十二收尾广播计数仍 34、二十三收尾广播计数仍 33、二十四收尾广播计数仍 32、二十五收尾广播计数仍 31、二十六收尾广播计数仍 30、二十七收尾广播计数仍 29、二十八收尾广播计数仍 28、二十九收尾广播计数仍 27、三十收尾广播计数仍 26、三十一收尾广播计数仍 25、三十二收尾广播计数仍 24、三十三收尾广播计数仍 23、三十四收尾广播计数仍 22、三十五收尾广播计数仍 21、三十六收尾广播计数仍 20、三十七收尾广播计数仍 19、三十八收尾广播计数仍 18、三十九收尾广播计数仍 17、四十收尾广播计数仍 16、四十一收尾广播计数仍 15、四十二收尾广播计数仍 14、四十三收尾广播计数仍 13、四十四收尾广播计数仍 12、四十五收尾广播计数仍 11、四十六收尾广播计数仍 10、四十七收尾广播计数仍 9、四十八收尾广播计数仍 8、四十九收尾广播计数仍 7、五十收尾广播计数仍 6、五十一收尾广播计数仍 5、五十二收尾广播计数仍 4、五十三收尾广播计数仍 3、五十四收尾广播计数仍 2、五十五收尾广播计数仍 1
     * 排队五十五次复等、五十六收尾零保留
     * (last_unregistered=0), 五十八排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 五十八笔保留全在), 空闲五十七错 VM
     * 卸载不误清五十八注册, 终正确卸载一并注销五十八笔
     * 保留引用 (last_unregistered=58), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase132.md)。
     * M1 phase133 OnUnload 等待期五十九排队 OnLoad 与五十八错 VM
     * 卸载五十七正确卸载交错宿主差分实证: 在飞非零五十七正确
     * OnUnload 等待期 (unloading 计数 57) 五十九并发
     * OnLoad 均排队不注册, 五十八个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 56、二收尾广播计数仍 55、三收尾广播计数仍 54、四收尾广播计数仍 53、五收尾广播计数仍 52、六收尾广播计数仍 51、七收尾广播计数仍 50、八收尾广播计数仍 49、九收尾广播计数仍 48、十收尾广播计数仍 47、十一收尾广播计数仍 46、十二收尾广播计数仍 45、十三收尾广播计数仍 44、十四收尾广播计数仍 43、十五收尾广播计数仍 42、十六收尾广播计数仍 41、十七收尾广播计数仍 40、十八收尾广播计数仍 39、十九收尾广播计数仍 38、二十收尾广播计数仍 37、二十一收尾广播计数仍 36、二十二收尾广播计数仍 35、二十三收尾广播计数仍 34、二十四收尾广播计数仍 33、二十五收尾广播计数仍 32、二十六收尾广播计数仍 31、二十七收尾广播计数仍 30、二十八收尾广播计数仍 29、二十九收尾广播计数仍 28、三十收尾广播计数仍 27、三十一收尾广播计数仍 26、三十二收尾广播计数仍 25、三十三收尾广播计数仍 24、三十四收尾广播计数仍 23、三十五收尾广播计数仍 22、三十六收尾广播计数仍 21、三十七收尾广播计数仍 20、三十八收尾广播计数仍 19、三十九收尾广播计数仍 18、四十收尾广播计数仍 17、四十一收尾广播计数仍 16、四十二收尾广播计数仍 15、四十三收尾广播计数仍 14、四十四收尾广播计数仍 13、四十五收尾广播计数仍 12、四十六收尾广播计数仍 11、四十七收尾广播计数仍 10、四十八收尾广播计数仍 9、四十九收尾广播计数仍 8、五十收尾广播计数仍 7、五十一收尾广播计数仍 6、五十二收尾广播计数仍 5、五十三收尾广播计数仍 4、五十四收尾广播计数仍 3、五十五收尾广播计数仍 2、五十六收尾广播计数仍 1
     * 排队五十六次复等、五十七收尾零保留
     * (last_unregistered=0), 五十九排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 五十九笔保留全在), 空闲五十八错 VM
     * 卸载不误清五十九注册, 终正确卸载一并注销五十九笔
     * 保留引用 (last_unregistered=59), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase133.md)。
     * M1 phase134 OnUnload 等待期六十排队 OnLoad 与五十九错 VM
     * 卸载五十八正确卸载交错宿主差分实证: 在飞非零五十八正确
     * OnUnload 等待期 (unloading 计数 58) 六十并发
     * OnLoad 均排队不注册, 五十九个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 57、二收尾广播计数仍 56、三收尾广播计数仍 55、四收尾广播计数仍 54、五收尾广播计数仍 53、六收尾广播计数仍 52、七收尾广播计数仍 51、八收尾广播计数仍 50、九收尾广播计数仍 49、十收尾广播计数仍 48、十一收尾广播计数仍 47、十二收尾广播计数仍 46、十三收尾广播计数仍 45、十四收尾广播计数仍 44、十五收尾广播计数仍 43、十六收尾广播计数仍 42、十七收尾广播计数仍 41、十八收尾广播计数仍 40、十九收尾广播计数仍 39、二十收尾广播计数仍 38、二十一收尾广播计数仍 37、二十二收尾广播计数仍 36、二十三收尾广播计数仍 35、二十四收尾广播计数仍 34、二十五收尾广播计数仍 33、二十六收尾广播计数仍 32、二十七收尾广播计数仍 31、二十八收尾广播计数仍 30、二十九收尾广播计数仍 29、三十收尾广播计数仍 28、三十一收尾广播计数仍 27、三十二收尾广播计数仍 26、三十三收尾广播计数仍 25、三十四收尾广播计数仍 24、三十五收尾广播计数仍 23、三十六收尾广播计数仍 22、三十七收尾广播计数仍 21、三十八收尾广播计数仍 20、三十九收尾广播计数仍 19、四十收尾广播计数仍 18、四十一收尾广播计数仍 17、四十二收尾广播计数仍 16、四十三收尾广播计数仍 15、四十四收尾广播计数仍 14、四十五收尾广播计数仍 13、四十六收尾广播计数仍 12、四十七收尾广播计数仍 11、四十八收尾广播计数仍 10、四十九收尾广播计数仍 9、五十收尾广播计数仍 8、五十一收尾广播计数仍 7、五十二收尾广播计数仍 6、五十三收尾广播计数仍 5、五十四收尾广播计数仍 4、五十五收尾广播计数仍 3、五十六收尾广播计数仍 2、五十七收尾广播计数仍 1
     * 排队五十七次复等、五十八收尾零保留
     * (last_unregistered=0), 六十排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 六十笔保留全在), 空闲五十九错 VM
     * 卸载不误清六十注册, 终正确卸载一并注销六十笔
     * 保留引用 (last_unregistered=60), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase134.md)。
     * M1 phase135 OnUnload 等待期六十一排队 OnLoad 与六十错 VM
     * 卸载五十九正确卸载交错宿主差分实证: 在飞非零五十九正确
     * OnUnload 等待期 (unloading 计数 59) 六十一并发
     * OnLoad 均排队不注册, 六十个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 58、二收尾广播计数仍 57、三收尾广播计数仍 56、四收尾广播计数仍 55、五收尾广播计数仍 54、六收尾广播计数仍 53、七收尾广播计数仍 52、八收尾广播计数仍 51、九收尾广播计数仍 50、十收尾广播计数仍 49、十一收尾广播计数仍 48、十二收尾广播计数仍 47、十三收尾广播计数仍 46、十四收尾广播计数仍 45、十五收尾广播计数仍 44、十六收尾广播计数仍 43、十七收尾广播计数仍 42、十八收尾广播计数仍 41、十九收尾广播计数仍 40、二十收尾广播计数仍 39、二十一收尾广播计数仍 38、二十二收尾广播计数仍 37、二十三收尾广播计数仍 36、二十四收尾广播计数仍 35、二十五收尾广播计数仍 34、二十六收尾广播计数仍 33、二十七收尾广播计数仍 32、二十八收尾广播计数仍 31、二十九收尾广播计数仍 30、三十收尾广播计数仍 29、三十一收尾广播计数仍 28、三十二收尾广播计数仍 27、三十三收尾广播计数仍 26、三十四收尾广播计数仍 25、三十五收尾广播计数仍 24、三十六收尾广播计数仍 23、三十七收尾广播计数仍 22、三十八收尾广播计数仍 21、三十九收尾广播计数仍 20、四十收尾广播计数仍 19、四十一收尾广播计数仍 18、四十二收尾广播计数仍 17、四十三收尾广播计数仍 16、四十四收尾广播计数仍 15、四十五收尾广播计数仍 14、四十六收尾广播计数仍 13、四十七收尾广播计数仍 12、四十八收尾广播计数仍 11、四十九收尾广播计数仍 10、五十收尾广播计数仍 9、五十一收尾广播计数仍 8、五十二收尾广播计数仍 7、五十三收尾广播计数仍 6、五十四收尾广播计数仍 5、五十五收尾广播计数仍 4、五十六收尾广播计数仍 3、五十七收尾广播计数仍 2、五十八收尾广播计数仍 1
     * 排队五十八次复等、五十九收尾零保留
     * (last_unregistered=0), 六十一排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 六十一笔保留全在), 空闲六十错 VM
     * 卸载不误清六十一注册, 终正确卸载一并注销六十一笔
     * 保留引用 (last_unregistered=61), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase135.md)。
     * M1 phase136 OnUnload 等待期六十二排队 OnLoad 与六十一错 VM
     * 卸载六十正确卸载交错宿主差分实证: 在飞非零六十正确
     * OnUnload 等待期 (unloading 计数 60) 六十二并发
     * OnLoad 均排队不注册, 六十一个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 59、二收尾广播计数仍 58、三收尾广播计数仍 57、四收尾广播计数仍 56、五收尾广播计数仍 55、六收尾广播计数仍 54、七收尾广播计数仍 53、八收尾广播计数仍 52、九收尾广播计数仍 51、十收尾广播计数仍 50、十一收尾广播计数仍 49、十二收尾广播计数仍 48、十三收尾广播计数仍 47、十四收尾广播计数仍 46、十五收尾广播计数仍 45、十六收尾广播计数仍 44、十七收尾广播计数仍 43、十八收尾广播计数仍 42、十九收尾广播计数仍 41、二十收尾广播计数仍 40、二十一收尾广播计数仍 39、二十二收尾广播计数仍 38、二十三收尾广播计数仍 37、二十四收尾广播计数仍 36、二十五收尾广播计数仍 35、二十六收尾广播计数仍 34、二十七收尾广播计数仍 33、二十八收尾广播计数仍 32、二十九收尾广播计数仍 31、三十收尾广播计数仍 30、三十一收尾广播计数仍 29、三十二收尾广播计数仍 28、三十三收尾广播计数仍 27、三十四收尾广播计数仍 26、三十五收尾广播计数仍 25、三十六收尾广播计数仍 24、三十七收尾广播计数仍 23、三十八收尾广播计数仍 22、三十九收尾广播计数仍 21、四十收尾广播计数仍 20、四十一收尾广播计数仍 19、四十二收尾广播计数仍 18、四十三收尾广播计数仍 17、四十四收尾广播计数仍 16、四十五收尾广播计数仍 15、四十六收尾广播计数仍 14、四十七收尾广播计数仍 13、四十八收尾广播计数仍 12、四十九收尾广播计数仍 11、五十收尾广播计数仍 10、五十一收尾广播计数仍 9、五十二收尾广播计数仍 8、五十三收尾广播计数仍 7、五十四收尾广播计数仍 6、五十五收尾广播计数仍 5、五十六收尾广播计数仍 4、五十七收尾广播计数仍 3、五十八收尾广播计数仍 2、五十九收尾广播计数仍 1
     * 排队五十九次复等、六十收尾零保留
     * (last_unregistered=0), 六十二排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 六十二笔保留全在), 空闲六十一错 VM
     * 卸载不误清六十二注册, 终正确卸载一并注销六十二笔
     * 保留引用 (last_unregistered=62), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase136.md)。
     * M1 phase137 OnUnload 等待期六十三排队 OnLoad 与六十二错 VM
     * 卸载六十一正确卸载交错宿主差分实证: 在飞非零六十一正确
     * OnUnload 等待期 (unloading 计数 61) 六十三并发
     * OnLoad 均排队不注册, 六十二个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 60、二收尾广播计数仍 59、三收尾广播计数仍 58、四收尾广播计数仍 57、五收尾广播计数仍 56、六收尾广播计数仍 55、七收尾广播计数仍 54、八收尾广播计数仍 53、九收尾广播计数仍 52、十收尾广播计数仍 51、十一收尾广播计数仍 50、十二收尾广播计数仍 49、十三收尾广播计数仍 48、十四收尾广播计数仍 47、十五收尾广播计数仍 46、十六收尾广播计数仍 45、十七收尾广播计数仍 44、十八收尾广播计数仍 43、十九收尾广播计数仍 42、二十收尾广播计数仍 41、二十一收尾广播计数仍 40、二十二收尾广播计数仍 39、二十三收尾广播计数仍 38、二十四收尾广播计数仍 37、二十五收尾广播计数仍 36、二十六收尾广播计数仍 35、二十七收尾广播计数仍 34、二十八收尾广播计数仍 33、二十九收尾广播计数仍 32、三十收尾广播计数仍 31、三十一收尾广播计数仍 30、三十二收尾广播计数仍 29、三十三收尾广播计数仍 28、三十四收尾广播计数仍 27、三十五收尾广播计数仍 26、三十六收尾广播计数仍 25、三十七收尾广播计数仍 24、三十八收尾广播计数仍 23、三十九收尾广播计数仍 22、四十收尾广播计数仍 21、四十一收尾广播计数仍 20、四十二收尾广播计数仍 19、四十三收尾广播计数仍 18、四十四收尾广播计数仍 17、四十五收尾广播计数仍 16、四十六收尾广播计数仍 15、四十七收尾广播计数仍 14、四十八收尾广播计数仍 13、四十九收尾广播计数仍 12、五十收尾广播计数仍 11、五十一收尾广播计数仍 10、五十二收尾广播计数仍 9、五十三收尾广播计数仍 8、五十四收尾广播计数仍 7、五十五收尾广播计数仍 6、五十六收尾广播计数仍 5、五十七收尾广播计数仍 4、五十八收尾广播计数仍 3、五十九收尾广播计数仍 2、六十收尾广播计数仍 1
     * 排队六十次复等、六十一收尾零保留
     * (last_unregistered=0), 六十三排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 六十三笔保留全在), 空闲六十二错 VM
     * 卸载不误清六十三注册, 终正确卸载一并注销六十三笔
     * 保留引用 (last_unregistered=63), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase137.md)。
     * M1 phase138 OnUnload 等待期六十四排队 OnLoad 与六十三错 VM
     * 卸载六十二正确卸载交错宿主差分实证: 在飞非零六十二正确
     * OnUnload 等待期 (unloading 计数 62) 六十四并发
     * OnLoad 均排队不注册, 六十三个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 61、二收尾广播计数仍 60、三收尾广播计数仍 59、四收尾广播计数仍 58、五收尾广播计数仍 57、六收尾广播计数仍 56、七收尾广播计数仍 55、八收尾广播计数仍 54、九收尾广播计数仍 53、十收尾广播计数仍 52、十一收尾广播计数仍 51、十二收尾广播计数仍 50、十三收尾广播计数仍 49、十四收尾广播计数仍 48、十五收尾广播计数仍 47、十六收尾广播计数仍 46、十七收尾广播计数仍 45、十八收尾广播计数仍 44、十九收尾广播计数仍 43、二十收尾广播计数仍 42、二十一收尾广播计数仍 41、二十二收尾广播计数仍 40、二十三收尾广播计数仍 39、二十四收尾广播计数仍 38、二十五收尾广播计数仍 37、二十六收尾广播计数仍 36、二十七收尾广播计数仍 35、二十八收尾广播计数仍 34、二十九收尾广播计数仍 33、三十收尾广播计数仍 32、三十一收尾广播计数仍 31、三十二收尾广播计数仍 30、三十三收尾广播计数仍 29、三十四收尾广播计数仍 28、三十五收尾广播计数仍 27、三十六收尾广播计数仍 26、三十七收尾广播计数仍 25、三十八收尾广播计数仍 24、三十九收尾广播计数仍 23、四十收尾广播计数仍 22、四十一收尾广播计数仍 21、四十二收尾广播计数仍 20、四十三收尾广播计数仍 19、四十四收尾广播计数仍 18、四十五收尾广播计数仍 17、四十六收尾广播计数仍 16、四十七收尾广播计数仍 15、四十八收尾广播计数仍 14、四十九收尾广播计数仍 13、五十收尾广播计数仍 12、五十一收尾广播计数仍 11、五十二收尾广播计数仍 10、五十三收尾广播计数仍 9、五十四收尾广播计数仍 8、五十五收尾广播计数仍 7、五十六收尾广播计数仍 6、五十七收尾广播计数仍 5、五十八收尾广播计数仍 4、五十九收尾广播计数仍 3、六十收尾广播计数仍 2、六十一收尾广播计数仍 1
     * 排队六十一次复等、六十二收尾零保留
     * (last_unregistered=0), 六十四排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 六十四笔保留全在), 空闲六十三错 VM
     * 卸载不误清六十四注册, 终正确卸载一并注销六十四笔
     * 保留引用 (last_unregistered=64), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase138.md)。
     * M1 phase139 OnUnload 等待期六十五排队 OnLoad 与六十四错 VM
     * 卸载六十三正确卸载交错宿主差分实证: 在飞非零六十三正确
     * OnUnload 等待期 (unloading 计数 63) 六十五并发
     * OnLoad 均排队不注册, 六十四个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 62、二收尾广播计数仍 61、三收尾广播计数仍 60、四收尾广播计数仍 59、五收尾广播计数仍 58、六收尾广播计数仍 57、七收尾广播计数仍 56、八收尾广播计数仍 55、九收尾广播计数仍 54、十收尾广播计数仍 53、十一收尾广播计数仍 52、十二收尾广播计数仍 51、十三收尾广播计数仍 50、十四收尾广播计数仍 49、十五收尾广播计数仍 48、十六收尾广播计数仍 47、十七收尾广播计数仍 46、十八收尾广播计数仍 45、十九收尾广播计数仍 44、二十收尾广播计数仍 43、二十一收尾广播计数仍 42、二十二收尾广播计数仍 41、二十三收尾广播计数仍 40、二十四收尾广播计数仍 39、二十五收尾广播计数仍 38、二十六收尾广播计数仍 37、二十七收尾广播计数仍 36、二十八收尾广播计数仍 35、二十九收尾广播计数仍 34、三十收尾广播计数仍 33、三十一收尾广播计数仍 32、三十二收尾广播计数仍 31、三十三收尾广播计数仍 30、三十四收尾广播计数仍 29、三十五收尾广播计数仍 28、三十六收尾广播计数仍 27、三十七收尾广播计数仍 26、三十八收尾广播计数仍 25、三十九收尾广播计数仍 24、四十收尾广播计数仍 23、四十一收尾广播计数仍 22、四十二收尾广播计数仍 21、四十三收尾广播计数仍 20、四十四收尾广播计数仍 19、四十五收尾广播计数仍 18、四十六收尾广播计数仍 17、四十七收尾广播计数仍 16、四十八收尾广播计数仍 15、四十九收尾广播计数仍 14、五十收尾广播计数仍 13、五十一收尾广播计数仍 12、五十二收尾广播计数仍 11、五十三收尾广播计数仍 10、五十四收尾广播计数仍 9、五十五收尾广播计数仍 8、五十六收尾广播计数仍 7、五十七收尾广播计数仍 6、五十八收尾广播计数仍 5、五十九收尾广播计数仍 4、六十收尾广播计数仍 3、六十一收尾广播计数仍 2、六十二收尾广播计数仍 1
     * 排队六十二次复等、六十三收尾零保留
     * (last_unregistered=0), 六十五排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 六十五笔保留全在), 空闲六十四错 VM
     * 卸载不误清六十五注册, 终正确卸载一并注销六十五笔
     * 保留引用 (last_unregistered=65), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase139.md)。
     * M1 phase140 OnUnload 等待期六十六排队 OnLoad 与六十五错 VM
     * 卸载六十四正确卸载交错宿主差分实证: 在飞非零六十四正确
     * OnUnload 等待期 (unloading 计数 64) 六十六并发
     * OnLoad 均排队不注册, 六十五个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 63、二收尾广播计数仍 62、三收尾广播计数仍 61、四收尾广播计数仍 60、五收尾广播计数仍 59、六收尾广播计数仍 58、七收尾广播计数仍 57、八收尾广播计数仍 56、九收尾广播计数仍 55、十收尾广播计数仍 54、十一收尾广播计数仍 53、十二收尾广播计数仍 52、十三收尾广播计数仍 51、十四收尾广播计数仍 50、十五收尾广播计数仍 49、十六收尾广播计数仍 48、十七收尾广播计数仍 47、十八收尾广播计数仍 46、十九收尾广播计数仍 45、二十收尾广播计数仍 44、二十一收尾广播计数仍 43、二十二收尾广播计数仍 42、二十三收尾广播计数仍 41、二十四收尾广播计数仍 40、二十五收尾广播计数仍 39、二十六收尾广播计数仍 38、二十七收尾广播计数仍 37、二十八收尾广播计数仍 36、二十九收尾广播计数仍 35、三十收尾广播计数仍 34、三十一收尾广播计数仍 33、三十二收尾广播计数仍 32、三十三收尾广播计数仍 31、三十四收尾广播计数仍 30、三十五收尾广播计数仍 29、三十六收尾广播计数仍 28、三十七收尾广播计数仍 27、三十八收尾广播计数仍 26、三十九收尾广播计数仍 25、四十收尾广播计数仍 24、四十一收尾广播计数仍 23、四十二收尾广播计数仍 22、四十三收尾广播计数仍 21、四十四收尾广播计数仍 20、四十五收尾广播计数仍 19、四十六收尾广播计数仍 18、四十七收尾广播计数仍 17、四十八收尾广播计数仍 16、四十九收尾广播计数仍 15、五十收尾广播计数仍 14、五十一收尾广播计数仍 13、五十二收尾广播计数仍 12、五十三收尾广播计数仍 11、五十四收尾广播计数仍 10、五十五收尾广播计数仍 9、五十六收尾广播计数仍 8、五十七收尾广播计数仍 7、五十八收尾广播计数仍 6、五十九收尾广播计数仍 5、六十收尾广播计数仍 4、六十一收尾广播计数仍 3、六十二收尾广播计数仍 2、六十三收尾广播计数仍 1
     * 排队六十三次复等、六十四收尾零保留
     * (last_unregistered=0), 六十六排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 六十六笔保留全在), 空闲六十五错 VM
     * 卸载不误清六十六注册, 终正确卸载一并注销六十六笔
     * 保留引用 (last_unregistered=66), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase140.md)。
     * M1 phase141 OnUnload 等待期六十七排队 OnLoad 与六十六错 VM
     * 卸载六十五正确卸载交错宿主差分实证: 在飞非零六十五正确
     * OnUnload 等待期 (unloading 计数 65) 六十七并发
     * OnLoad 均排队不注册, 六十六个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 64、二收尾广播计数仍 63、三收尾广播计数仍 62、四收尾广播计数仍 61、五收尾广播计数仍 60、六收尾广播计数仍 59、七收尾广播计数仍 58、八收尾广播计数仍 57、九收尾广播计数仍 56、十收尾广播计数仍 55、十一收尾广播计数仍 54、十二收尾广播计数仍 53、十三收尾广播计数仍 52、十四收尾广播计数仍 51、十五收尾广播计数仍 50、十六收尾广播计数仍 49、十七收尾广播计数仍 48、十八收尾广播计数仍 47、十九收尾广播计数仍 46、二十收尾广播计数仍 45、二十一收尾广播计数仍 44、二十二收尾广播计数仍 43、二十三收尾广播计数仍 42、二十四收尾广播计数仍 41、二十五收尾广播计数仍 40、二十六收尾广播计数仍 39、二十七收尾广播计数仍 38、二十八收尾广播计数仍 37、二十九收尾广播计数仍 36、三十收尾广播计数仍 35、三十一收尾广播计数仍 34、三十二收尾广播计数仍 33、三十三收尾广播计数仍 32、三十四收尾广播计数仍 31、三十五收尾广播计数仍 30、三十六收尾广播计数仍 29、三十七收尾广播计数仍 28、三十八收尾广播计数仍 27、三十九收尾广播计数仍 26、四十收尾广播计数仍 25、四十一收尾广播计数仍 24、四十二收尾广播计数仍 23、四十三收尾广播计数仍 22、四十四收尾广播计数仍 21、四十五收尾广播计数仍 20、四十六收尾广播计数仍 19、四十七收尾广播计数仍 18、四十八收尾广播计数仍 17、四十九收尾广播计数仍 16、五十收尾广播计数仍 15、五十一收尾广播计数仍 14、五十二收尾广播计数仍 13、五十三收尾广播计数仍 12、五十四收尾广播计数仍 11、五十五收尾广播计数仍 10、五十六收尾广播计数仍 9、五十七收尾广播计数仍 8、五十八收尾广播计数仍 7、五十九收尾广播计数仍 6、六十收尾广播计数仍 5、六十一收尾广播计数仍 4、六十二收尾广播计数仍 3、六十三收尾广播计数仍 2、六十四收尾广播计数仍 1
     * 排队六十四次复等、六十五收尾零保留
     * (last_unregistered=0), 六十七排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面内,
     * 六十七笔保留全在), 空闲六十六错 VM
     * 卸载不误清六十七注册, 终正确卸载一并注销六十七笔
     * 保留引用 (last_unregistered=67), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase141.md)。
     * M1 phase142 OnUnload 等待期六十八排队 OnLoad 与六十七错 VM
     * 卸载六十六正确卸载交错宿主差分实证: 在飞非零六十六正确
     * OnUnload 等待期 (unloading 计数 66) 六十八并发
     * OnLoad 均排队不注册, 六十七个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 65、二收尾广播计数仍 64、三收尾广播计数仍 63、四收尾广播计数仍 62、五收尾广播计数仍 61、六收尾广播计数仍 60、七收尾广播计数仍 59、八收尾广播计数仍 58、九收尾广播计数仍 57、十收尾广播计数仍 56、十一收尾广播计数仍 55、十二收尾广播计数仍 54、十三收尾广播计数仍 53、十四收尾广播计数仍 52、十五收尾广播计数仍 51、十六收尾广播计数仍 50、十七收尾广播计数仍 49、十八收尾广播计数仍 48、十九收尾广播计数仍 47、二十收尾广播计数仍 46、二十一收尾广播计数仍 45、二十二收尾广播计数仍 44、二十三收尾广播计数仍 43、二十四收尾广播计数仍 42、二十五收尾广播计数仍 41、二十六收尾广播计数仍 40、二十七收尾广播计数仍 39、二十八收尾广播计数仍 38、二十九收尾广播计数仍 37、三十收尾广播计数仍 36、三十一收尾广播计数仍 35、三十二收尾广播计数仍 34、三十三收尾广播计数仍 33、三十四收尾广播计数仍 32、三十五收尾广播计数仍 31、三十六收尾广播计数仍 30、三十七收尾广播计数仍 29、三十八收尾广播计数仍 28、三十九收尾广播计数仍 27、四十收尾广播计数仍 26、四十一收尾广播计数仍 25、四十二收尾广播计数仍 24、四十三收尾广播计数仍 23、四十四收尾广播计数仍 22、四十五收尾广播计数仍 21、四十六收尾广播计数仍 20、四十七收尾广播计数仍 19、四十八收尾广播计数仍 18、四十九收尾广播计数仍 17、五十收尾广播计数仍 16、五十一收尾广播计数仍 15、五十二收尾广播计数仍 14、五十三收尾广播计数仍 13、五十四收尾广播计数仍 12、五十五收尾广播计数仍 11、五十六收尾广播计数仍 10、五十七收尾广播计数仍 9、五十八收尾广播计数仍 8、五十九收尾广播计数仍 7、六十收尾广播计数仍 6、六十一收尾广播计数仍 5、六十二收尾广播计数仍 4、六十三收尾广播计数仍 3、六十四收尾广播计数仍 2、六十五收尾广播计数仍 1
     * 排队六十五次复等、六十六收尾零保留
     * (last_unregistered=0), 六十八排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 68 面恰满,
     * 六十八笔保留全在), 空闲六十七错 VM
     * 卸载不误清六十八注册, 终正确卸载一并注销六十八笔
     * 保留引用 (last_unregistered=68), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase142.md)。
     * M1 phase143 OnUnload 等待期六十九排队 OnLoad 与六十八错 VM
     * 卸载六十七正确卸载交错宿主差分实证: 在飞非零六十七正确
     * OnUnload 等待期 (unloading 计数 67) 六十九并发
     * OnLoad 均排队不注册, 六十八个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 66、二收尾广播计数仍 65、三收尾广播计数仍 64、四收尾广播计数仍 63、五收尾广播计数仍 62、六收尾广播计数仍 61、七收尾广播计数仍 60、八收尾广播计数仍 59、九收尾广播计数仍 58、十收尾广播计数仍 57、十一收尾广播计数仍 56、十二收尾广播计数仍 55、十三收尾广播计数仍 54、十四收尾广播计数仍 53、十五收尾广播计数仍 52、十六收尾广播计数仍 51、十七收尾广播计数仍 50、十八收尾广播计数仍 49、十九收尾广播计数仍 48、二十收尾广播计数仍 47、二十一收尾广播计数仍 46、二十二收尾广播计数仍 45、二十三收尾广播计数仍 44、二十四收尾广播计数仍 43、二十五收尾广播计数仍 42、二十六收尾广播计数仍 41、二十七收尾广播计数仍 40、二十八收尾广播计数仍 39、二十九收尾广播计数仍 38、三十收尾广播计数仍 37、三十一收尾广播计数仍 36、三十二收尾广播计数仍 35、三十三收尾广播计数仍 34、三十四收尾广播计数仍 33、三十五收尾广播计数仍 32、三十六收尾广播计数仍 31、三十七收尾广播计数仍 30、三十八收尾广播计数仍 29、三十九收尾广播计数仍 28、四十收尾广播计数仍 27、四十一收尾广播计数仍 26、四十二收尾广播计数仍 25、四十三收尾广播计数仍 24、四十四收尾广播计数仍 23、四十五收尾广播计数仍 22、四十六收尾广播计数仍 21、四十七收尾广播计数仍 20、四十八收尾广播计数仍 19、四十九收尾广播计数仍 18、五十收尾广播计数仍 17、五十一收尾广播计数仍 16、五十二收尾广播计数仍 15、五十三收尾广播计数仍 14、五十四收尾广播计数仍 13、五十五收尾广播计数仍 12、五十六收尾广播计数仍 11、五十七收尾广播计数仍 10、五十八收尾广播计数仍 9、五十九收尾广播计数仍 8、六十收尾广播计数仍 7、六十一收尾广播计数仍 6、六十二收尾广播计数仍 5、六十三收尾广播计数仍 4、六十四收尾广播计数仍 3、六十五收尾广播计数仍 2、六十六收尾广播计数仍 1
     * 排队六十六次复等、六十七收尾零保留
     * (last_unregistered=0), 六十九排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容越 68 面倍增至 136,
     * 六十九笔保留全在), 空闲六十八错 VM
     * 卸载不误清六十九注册, 终正确卸载一并注销六十九笔
     * 保留引用 (last_unregistered=69), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase143.md)。
     * M1 phase144 OnUnload 等待期七十排队 OnLoad 与六十九错 VM
     * 卸载六十八正确卸载交错宿主差分实证: 在飞非零六十八正确
     * OnUnload 等待期 (unloading 计数 68) 七十并发
     * OnLoad 均排队不注册, 六十九个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 67、二收尾广播计数仍 66、三收尾广播计数仍 65、四收尾广播计数仍 64、五收尾广播计数仍 63、六收尾广播计数仍 62、七收尾广播计数仍 61、八收尾广播计数仍 60、九收尾广播计数仍 59、十收尾广播计数仍 58、十一收尾广播计数仍 57、十二收尾广播计数仍 56、十三收尾广播计数仍 55、十四收尾广播计数仍 54、十五收尾广播计数仍 53、十六收尾广播计数仍 52、十七收尾广播计数仍 51、十八收尾广播计数仍 50、十九收尾广播计数仍 49、二十收尾广播计数仍 48、二十一收尾广播计数仍 47、二十二收尾广播计数仍 46、二十三收尾广播计数仍 45、二十四收尾广播计数仍 44、二十五收尾广播计数仍 43、二十六收尾广播计数仍 42、二十七收尾广播计数仍 41、二十八收尾广播计数仍 40、二十九收尾广播计数仍 39、三十收尾广播计数仍 38、三十一收尾广播计数仍 37、三十二收尾广播计数仍 36、三十三收尾广播计数仍 35、三十四收尾广播计数仍 34、三十五收尾广播计数仍 33、三十六收尾广播计数仍 32、三十七收尾广播计数仍 31、三十八收尾广播计数仍 30、三十九收尾广播计数仍 29、四十收尾广播计数仍 28、四十一收尾广播计数仍 27、四十二收尾广播计数仍 26、四十三收尾广播计数仍 25、四十四收尾广播计数仍 24、四十五收尾广播计数仍 23、四十六收尾广播计数仍 22、四十七收尾广播计数仍 21、四十八收尾广播计数仍 20、四十九收尾广播计数仍 19、五十收尾广播计数仍 18、五十一收尾广播计数仍 17、五十二收尾广播计数仍 16、五十三收尾广播计数仍 15、五十四收尾广播计数仍 14、五十五收尾广播计数仍 13、五十六收尾广播计数仍 12、五十七收尾广播计数仍 11、五十八收尾广播计数仍 10、五十九收尾广播计数仍 9、六十收尾广播计数仍 8、六十一收尾广播计数仍 7、六十二收尾广播计数仍 6、六十三收尾广播计数仍 5、六十四收尾广播计数仍 4、六十五收尾广播计数仍 3、六十六收尾广播计数仍 2、六十七收尾广播计数仍 1
     * 排队六十七次复等、六十八收尾零保留
     * (last_unregistered=0), 七十排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 七十笔保留全在), 空闲六十九错 VM
     * 卸载不误清七十注册, 终正确卸载一并注销七十笔
     * 保留引用 (last_unregistered=70), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase144.md)。
     * M1 phase145 OnUnload 等待期七十一排队 OnLoad 与七十错 VM
     * 卸载六十九正确卸载交错宿主差分实证: 在飞非零六十九正确
     * OnUnload 等待期 (unloading 计数 69) 七十一并发
     * OnLoad 均排队不注册, 七十个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 68、二收尾广播计数仍 67、三收尾广播计数仍 66、四收尾广播计数仍 65、五收尾广播计数仍 64、六收尾广播计数仍 63、七收尾广播计数仍 62、八收尾广播计数仍 61、九收尾广播计数仍 60、十收尾广播计数仍 59、十一收尾广播计数仍 58、十二收尾广播计数仍 57、十三收尾广播计数仍 56、十四收尾广播计数仍 55、十五收尾广播计数仍 54、十六收尾广播计数仍 53、十七收尾广播计数仍 52、十八收尾广播计数仍 51、十九收尾广播计数仍 50、二十收尾广播计数仍 49、二十一收尾广播计数仍 48、二十二收尾广播计数仍 47、二十三收尾广播计数仍 46、二十四收尾广播计数仍 45、二十五收尾广播计数仍 44、二十六收尾广播计数仍 43、二十七收尾广播计数仍 42、二十八收尾广播计数仍 41、二十九收尾广播计数仍 40、三十收尾广播计数仍 39、三十一收尾广播计数仍 38、三十二收尾广播计数仍 37、三十三收尾广播计数仍 36、三十四收尾广播计数仍 35、三十五收尾广播计数仍 34、三十六收尾广播计数仍 33、三十七收尾广播计数仍 32、三十八收尾广播计数仍 31、三十九收尾广播计数仍 30、四十收尾广播计数仍 29、四十一收尾广播计数仍 28、四十二收尾广播计数仍 27、四十三收尾广播计数仍 26、四十四收尾广播计数仍 25、四十五收尾广播计数仍 24、四十六收尾广播计数仍 23、四十七收尾广播计数仍 22、四十八收尾广播计数仍 21、四十九收尾广播计数仍 20、五十收尾广播计数仍 19、五十一收尾广播计数仍 18、五十二收尾广播计数仍 17、五十三收尾广播计数仍 16、五十四收尾广播计数仍 15、五十五收尾广播计数仍 14、五十六收尾广播计数仍 13、五十七收尾广播计数仍 12、五十八收尾广播计数仍 11、五十九收尾广播计数仍 10、六十收尾广播计数仍 9、六十一收尾广播计数仍 8、六十二收尾广播计数仍 7、六十三收尾广播计数仍 6、六十四收尾广播计数仍 5、六十五收尾广播计数仍 4、六十六收尾广播计数仍 3、六十七收尾广播计数仍 2、六十八收尾广播计数仍 1
     * 排队六十八次复等、六十九收尾零保留
     * (last_unregistered=0), 七十一排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 七十一笔保留全在), 空闲七十错 VM
     * 卸载不误清七十一注册, 终正确卸载一并注销七十一笔
     * 保留引用 (last_unregistered=71), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase145.md)。
     * M1 phase146 OnUnload 等待期七十二排队 OnLoad 与七十一错 VM
     * 卸载七十正确卸载交错宿主差分实证: 在飞非零七十正确
     * OnUnload 等待期 (unloading 计数 70) 七十二并发
     * OnLoad 均排队不注册, 七十一个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 69、二收尾广播计数仍 68、三收尾广播计数仍 67、四收尾广播计数仍 66、五收尾广播计数仍 65、六收尾广播计数仍 64、七收尾广播计数仍 63、八收尾广播计数仍 62、九收尾广播计数仍 61、十收尾广播计数仍 60、十一收尾广播计数仍 59、十二收尾广播计数仍 58、十三收尾广播计数仍 57、十四收尾广播计数仍 56、十五收尾广播计数仍 55、十六收尾广播计数仍 54、十七收尾广播计数仍 53、十八收尾广播计数仍 52、十九收尾广播计数仍 51、二十收尾广播计数仍 50、二十一收尾广播计数仍 49、二十二收尾广播计数仍 48、二十三收尾广播计数仍 47、二十四收尾广播计数仍 46、二十五收尾广播计数仍 45、二十六收尾广播计数仍 44、二十七收尾广播计数仍 43、二十八收尾广播计数仍 42、二十九收尾广播计数仍 41、三十收尾广播计数仍 40、三十一收尾广播计数仍 39、三十二收尾广播计数仍 38、三十三收尾广播计数仍 37、三十四收尾广播计数仍 36、三十五收尾广播计数仍 35、三十六收尾广播计数仍 34、三十七收尾广播计数仍 33、三十八收尾广播计数仍 32、三十九收尾广播计数仍 31、四十收尾广播计数仍 30、四十一收尾广播计数仍 29、四十二收尾广播计数仍 28、四十三收尾广播计数仍 27、四十四收尾广播计数仍 26、四十五收尾广播计数仍 25、四十六收尾广播计数仍 24、四十七收尾广播计数仍 23、四十八收尾广播计数仍 22、四十九收尾广播计数仍 21、五十收尾广播计数仍 20、五十一收尾广播计数仍 19、五十二收尾广播计数仍 18、五十三收尾广播计数仍 17、五十四收尾广播计数仍 16、五十五收尾广播计数仍 15、五十六收尾广播计数仍 14、五十七收尾广播计数仍 13、五十八收尾广播计数仍 12、五十九收尾广播计数仍 11、六十收尾广播计数仍 10、六十一收尾广播计数仍 9、六十二收尾广播计数仍 8、六十三收尾广播计数仍 7、六十四收尾广播计数仍 6、六十五收尾广播计数仍 5、六十六收尾广播计数仍 4、六十七收尾广播计数仍 3、六十八收尾广播计数仍 2、六十九收尾广播计数仍 1
     * 排队六十九次复等、七十收尾零保留
     * (last_unregistered=0), 七十二排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 七十二笔保留全在), 空闲七十一错 VM
     * 卸载不误清七十二注册, 终正确卸载一并注销七十二笔
     * 保留引用 (last_unregistered=72), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase146.md).
     * M1 phase147 OnUnload 等待期七十三排队 OnLoad 与七十二错 VM
     * 卸载七十一正确卸载交错宿主差分实证: 在飞非零七十一正确
     * OnUnload 等待期 (unloading 计数 71) 七十三并发
     * OnLoad 均排队不注册, 七十二个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 70、二收尾广播计数仍 69、三收尾广播计数仍 68、四收尾广播计数仍 67、五收尾广播计数仍 66、六收尾广播计数仍 65、七收尾广播计数仍 64、八收尾广播计数仍 63、九收尾广播计数仍 62、十收尾广播计数仍 61、十一收尾广播计数仍 60、十二收尾广播计数仍 59、十三收尾广播计数仍 58、十四收尾广播计数仍 57、十五收尾广播计数仍 56、十六收尾广播计数仍 55、十七收尾广播计数仍 54、十八收尾广播计数仍 53、十九收尾广播计数仍 52、二十收尾广播计数仍 51、二十一收尾广播计数仍 50、二十二收尾广播计数仍 49、二十三收尾广播计数仍 48、二十四收尾广播计数仍 47、二十五收尾广播计数仍 46、二十六收尾广播计数仍 45、二十七收尾广播计数仍 44、二十八收尾广播计数仍 43、二十九收尾广播计数仍 42、三十收尾广播计数仍 41、三十一收尾广播计数仍 40、三十二收尾广播计数仍 39、三十三收尾广播计数仍 38、三十四收尾广播计数仍 37、三十五收尾广播计数仍 36、三十六收尾广播计数仍 35、三十七收尾广播计数仍 34、三十八收尾广播计数仍 33、三十九收尾广播计数仍 32、四十收尾广播计数仍 31、四十一收尾广播计数仍 30、四十二收尾广播计数仍 29、四十三收尾广播计数仍 28、四十四收尾广播计数仍 27、四十五收尾广播计数仍 26、四十六收尾广播计数仍 25、四十七收尾广播计数仍 24、四十八收尾广播计数仍 23、四十九收尾广播计数仍 22、五十收尾广播计数仍 21、五十一收尾广播计数仍 20、五十二收尾广播计数仍 19、五十三收尾广播计数仍 18、五十四收尾广播计数仍 17、五十五收尾广播计数仍 16、五十六收尾广播计数仍 15、五十七收尾广播计数仍 14、五十八收尾广播计数仍 13、五十九收尾广播计数仍 12、六十收尾广播计数仍 11、六十一收尾广播计数仍 10、六十二收尾广播计数仍 9、六十三收尾广播计数仍 8、六十四收尾广播计数仍 7、六十五收尾广播计数仍 6、六十六收尾广播计数仍 5、六十七收尾广播计数仍 4、六十八收尾广播计数仍 3、六十九收尾广播计数仍 2、七十收尾广播计数仍 1
     * 排队七十次复等、七十一收尾零保留
     * (last_unregistered=0), 七十三排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 七十三笔保留全在), 空闲七十二错 VM
     * 卸载不误清七十三注册, 终正确卸载一并注销七十三笔
     * 保留引用 (last_unregistered=73), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase147.md).
     * M1 phase148 OnUnload 等待期七十四排队 OnLoad 与七十三错 VM
     * 卸载七十二正确卸载交错宿主差分实证: 在飞非零七十二正确
     * OnUnload 等待期 (unloading 计数 72) 七十四并发
     * OnLoad 均排队不注册, 七十三个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 71、二收尾广播计数仍 70、三收尾广播计数仍 69、四收尾广播计数仍 68、五收尾广播计数仍 67、六收尾广播计数仍 66、七收尾广播计数仍 65、八收尾广播计数仍 64、九收尾广播计数仍 63、十收尾广播计数仍 62、十一收尾广播计数仍 61、十二收尾广播计数仍 60、十三收尾广播计数仍 59、十四收尾广播计数仍 58、十五收尾广播计数仍 57、十六收尾广播计数仍 56、十七收尾广播计数仍 55、十八收尾广播计数仍 54、十九收尾广播计数仍 53、二十收尾广播计数仍 52、二十一收尾广播计数仍 51、二十二收尾广播计数仍 50、二十三收尾广播计数仍 49、二十四收尾广播计数仍 48、二十五收尾广播计数仍 47、二十六收尾广播计数仍 46、二十七收尾广播计数仍 45、二十八收尾广播计数仍 44、二十九收尾广播计数仍 43、三十收尾广播计数仍 42、三十一收尾广播计数仍 41、三十二收尾广播计数仍 40、三十三收尾广播计数仍 39、三十四收尾广播计数仍 38、三十五收尾广播计数仍 37、三十六收尾广播计数仍 36、三十七收尾广播计数仍 35、三十八收尾广播计数仍 34、三十九收尾广播计数仍 33、四十收尾广播计数仍 32、四十一收尾广播计数仍 31、四十二收尾广播计数仍 30、四十三收尾广播计数仍 29、四十四收尾广播计数仍 28、四十五收尾广播计数仍 27、四十六收尾广播计数仍 26、四十七收尾广播计数仍 25、四十八收尾广播计数仍 24、四十九收尾广播计数仍 23、五十收尾广播计数仍 22、五十一收尾广播计数仍 21、五十二收尾广播计数仍 20、五十三收尾广播计数仍 19、五十四收尾广播计数仍 18、五十五收尾广播计数仍 17、五十六收尾广播计数仍 16、五十七收尾广播计数仍 15、五十八收尾广播计数仍 14、五十九收尾广播计数仍 13、六十收尾广播计数仍 12、六十一收尾广播计数仍 11、六十二收尾广播计数仍 10、六十三收尾广播计数仍 9、六十四收尾广播计数仍 8、六十五收尾广播计数仍 7、六十六收尾广播计数仍 6、六十七收尾广播计数仍 5、六十八收尾广播计数仍 4、六十九收尾广播计数仍 3、七十收尾广播计数仍 2、七十一收尾广播计数仍 1
     * 排队七十一次复等、七十二收尾零保留
     * (last_unregistered=0), 七十四排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 七十四笔保留全在), 空闲七十三错 VM
     * 卸载不误清七十四注册, 终正确卸载一并注销七十四笔
     * 保留引用 (last_unregistered=74), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase148.md).
     * M1 phase149 OnUnload 等待期七十五排队 OnLoad 与七十四错 VM
     * 卸载七十三正确卸载交错宿主差分实证: 在飞非零七十三正确
     * OnUnload 等待期 (unloading 计数 73) 七十五并发
     * OnLoad 均排队不注册, 七十四个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 72、二收尾广播计数仍 71、三收尾广播计数仍 70、四收尾广播计数仍 69、五收尾广播计数仍 68、六收尾广播计数仍 67、七收尾广播计数仍 66、八收尾广播计数仍 65、九收尾广播计数仍 64、十收尾广播计数仍 63、十一收尾广播计数仍 62、十二收尾广播计数仍 61、十三收尾广播计数仍 60、十四收尾广播计数仍 59、十五收尾广播计数仍 58、十六收尾广播计数仍 57、十七收尾广播计数仍 56、十八收尾广播计数仍 55、十九收尾广播计数仍 54、二十收尾广播计数仍 53、二十一收尾广播计数仍 52、二十二收尾广播计数仍 51、二十三收尾广播计数仍 50、二十四收尾广播计数仍 49、二十五收尾广播计数仍 48、二十六收尾广播计数仍 47、二十七收尾广播计数仍 46、二十八收尾广播计数仍 45、二十九收尾广播计数仍 44、三十收尾广播计数仍 43、三十一收尾广播计数仍 42、三十二收尾广播计数仍 41、三十三收尾广播计数仍 40、三十四收尾广播计数仍 39、三十五收尾广播计数仍 38、三十六收尾广播计数仍 37、三十七收尾广播计数仍 36、三十八收尾广播计数仍 35、三十九收尾广播计数仍 34、四十收尾广播计数仍 33、四十一收尾广播计数仍 32、四十二收尾广播计数仍 31、四十三收尾广播计数仍 30、四十四收尾广播计数仍 29、四十五收尾广播计数仍 28、四十六收尾广播计数仍 27、四十七收尾广播计数仍 26、四十八收尾广播计数仍 25、四十九收尾广播计数仍 24、五十收尾广播计数仍 23、五十一收尾广播计数仍 22、五十二收尾广播计数仍 21、五十三收尾广播计数仍 20、五十四收尾广播计数仍 19、五十五收尾广播计数仍 18、五十六收尾广播计数仍 17、五十七收尾广播计数仍 16、五十八收尾广播计数仍 15、五十九收尾广播计数仍 14、六十收尾广播计数仍 13、六十一收尾广播计数仍 12、六十二收尾广播计数仍 11、六十三收尾广播计数仍 10、六十四收尾广播计数仍 9、六十五收尾广播计数仍 8、六十六收尾广播计数仍 7、六十七收尾广播计数仍 6、六十八收尾广播计数仍 5、六十九收尾广播计数仍 4、七十收尾广播计数仍 3、七十一收尾广播计数仍 2、七十二收尾广播计数仍 1
     * 排队七十二次复等、七十三收尾零保留
     * (last_unregistered=0), 七十五排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 七十五笔保留全在), 空闲七十四错 VM
     * 卸载不误清七十五注册, 终正确卸载一并注销七十五笔
     * 保留引用 (last_unregistered=75), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase149.md).
     * M1 phase150 OnUnload 等待期七十六排队 OnLoad 与七十五错 VM
     * 卸载七十四正确卸载交错宿主差分实证: 在飞非零七十四正确
     * OnUnload 等待期 (unloading 计数 74) 七十六并发
     * OnLoad 均排队不注册, 七十五个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 73、二收尾广播计数仍 72、三收尾广播计数仍 71、四收尾广播计数仍 70、五收尾广播计数仍 69、六收尾广播计数仍 68、七收尾广播计数仍 67、八收尾广播计数仍 66、九收尾广播计数仍 65、十收尾广播计数仍 64、十一收尾广播计数仍 63、十二收尾广播计数仍 62、十三收尾广播计数仍 61、十四收尾广播计数仍 60、十五收尾广播计数仍 59、十六收尾广播计数仍 58、十七收尾广播计数仍 57、十八收尾广播计数仍 56、十九收尾广播计数仍 55、二十收尾广播计数仍 54、二十一收尾广播计数仍 53、二十二收尾广播计数仍 52、二十三收尾广播计数仍 51、二十四收尾广播计数仍 50、二十五收尾广播计数仍 49、二十六收尾广播计数仍 48、二十七收尾广播计数仍 47、二十八收尾广播计数仍 46、二十九收尾广播计数仍 45、三十收尾广播计数仍 44、三十一收尾广播计数仍 43、三十二收尾广播计数仍 42、三十三收尾广播计数仍 41、三十四收尾广播计数仍 40、三十五收尾广播计数仍 39、三十六收尾广播计数仍 38、三十七收尾广播计数仍 37、三十八收尾广播计数仍 36、三十九收尾广播计数仍 35、四十收尾广播计数仍 34、四十一收尾广播计数仍 33、四十二收尾广播计数仍 32、四十三收尾广播计数仍 31、四十四收尾广播计数仍 30、四十五收尾广播计数仍 29、四十六收尾广播计数仍 28、四十七收尾广播计数仍 27、四十八收尾广播计数仍 26、四十九收尾广播计数仍 25、五十收尾广播计数仍 24、五十一收尾广播计数仍 23、五十二收尾广播计数仍 22、五十三收尾广播计数仍 21、五十四收尾广播计数仍 20、五十五收尾广播计数仍 19、五十六收尾广播计数仍 18、五十七收尾广播计数仍 17、五十八收尾广播计数仍 16、五十九收尾广播计数仍 15、六十收尾广播计数仍 14、六十一收尾广播计数仍 13、六十二收尾广播计数仍 12、六十三收尾广播计数仍 11、六十四收尾广播计数仍 10、六十五收尾广播计数仍 9、六十六收尾广播计数仍 8、六十七收尾广播计数仍 7、六十八收尾广播计数仍 6、六十九收尾广播计数仍 5、七十收尾广播计数仍 4、七十一收尾广播计数仍 3、七十二收尾广播计数仍 2、七十三收尾广播计数仍 1
     * 排队七十三次复等、七十四收尾零保留
     * (last_unregistered=0), 七十六排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 七十六笔保留全在), 空闲七十五错 VM
     * 卸载不误清七十六注册, 终正确卸载一并注销七十六笔
     * 保留引用 (last_unregistered=76), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase150.md).
     * M1 phase151 OnUnload 等待期七十七排队 OnLoad 与七十六错 VM
     * 卸载七十五正确卸载交错宿主差分实证: 在飞非零七十五正确
     * OnUnload 等待期 (unloading 计数 75) 七十七并发
     * OnLoad 均排队不注册, 七十六个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 74、二收尾广播计数仍 73、三收尾广播计数仍 72、四收尾广播计数仍 71、五收尾广播计数仍 70、六收尾广播计数仍 69、七收尾广播计数仍 68、八收尾广播计数仍 67、九收尾广播计数仍 66、十收尾广播计数仍 65、十一收尾广播计数仍 64、十二收尾广播计数仍 63、十三收尾广播计数仍 62、十四收尾广播计数仍 61、十五收尾广播计数仍 60、十六收尾广播计数仍 59、十七收尾广播计数仍 58、十八收尾广播计数仍 57、十九收尾广播计数仍 56、二十收尾广播计数仍 55、二十一收尾广播计数仍 54、二十二收尾广播计数仍 53、二十三收尾广播计数仍 52、二十四收尾广播计数仍 51、二十五收尾广播计数仍 50、二十六收尾广播计数仍 49、二十七收尾广播计数仍 48、二十八收尾广播计数仍 47、二十九收尾广播计数仍 46、三十收尾广播计数仍 45、三十一收尾广播计数仍 44、三十二收尾广播计数仍 43、三十三收尾广播计数仍 42、三十四收尾广播计数仍 41、三十五收尾广播计数仍 40、三十六收尾广播计数仍 39、三十七收尾广播计数仍 38、三十八收尾广播计数仍 37、三十九收尾广播计数仍 36、四十收尾广播计数仍 35、四十一收尾广播计数仍 34、四十二收尾广播计数仍 33、四十三收尾广播计数仍 32、四十四收尾广播计数仍 31、四十五收尾广播计数仍 30、四十六收尾广播计数仍 29、四十七收尾广播计数仍 28、四十八收尾广播计数仍 27、四十九收尾广播计数仍 26、五十收尾广播计数仍 25、五十一收尾广播计数仍 24、五十二收尾广播计数仍 23、五十三收尾广播计数仍 22、五十四收尾广播计数仍 21、五十五收尾广播计数仍 20、五十六收尾广播计数仍 19、五十七收尾广播计数仍 18、五十八收尾广播计数仍 17、五十九收尾广播计数仍 16、六十收尾广播计数仍 15、六十一收尾广播计数仍 14、六十二收尾广播计数仍 13、六十三收尾广播计数仍 12、六十四收尾广播计数仍 11、六十五收尾广播计数仍 10、六十六收尾广播计数仍 9、六十七收尾广播计数仍 8、六十八收尾广播计数仍 7、六十九收尾广播计数仍 6、七十收尾广播计数仍 5、七十一收尾广播计数仍 4、七十二收尾广播计数仍 3、七十三收尾广播计数仍 2、七十四收尾广播计数仍 1
     * 排队七十四次复等、七十五收尾零保留
     * (last_unregistered=0), 七十七排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 七十七笔保留全在), 空闲七十六错 VM
     * 卸载不误清七十七注册, 终正确卸载一并注销七十七笔
     * 保留引用 (last_unregistered=77), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase151.md).
     * M1 phase152 OnUnload 等待期七十八排队 OnLoad 与七十七错 VM
     * 卸载七十六正确卸载交错宿主差分实证: 在飞非零七十六正确
     * OnUnload 等待期 (unloading 计数 76) 七十八并发
     * OnLoad 均排队不注册, 七十七个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 75、二收尾广播计数仍 74、三收尾广播计数仍 73、四收尾广播计数仍 72、五收尾广播计数仍 71、六收尾广播计数仍 70、七收尾广播计数仍 69、八收尾广播计数仍 68、九收尾广播计数仍 67、十收尾广播计数仍 66、十一收尾广播计数仍 65、十二收尾广播计数仍 64、十三收尾广播计数仍 63、十四收尾广播计数仍 62、十五收尾广播计数仍 61、十六收尾广播计数仍 60、十七收尾广播计数仍 59、十八收尾广播计数仍 58、十九收尾广播计数仍 57、二十收尾广播计数仍 56、二十一收尾广播计数仍 55、二十二收尾广播计数仍 54、二十三收尾广播计数仍 53、二十四收尾广播计数仍 52、二十五收尾广播计数仍 51、二十六收尾广播计数仍 50、二十七收尾广播计数仍 49、二十八收尾广播计数仍 48、二十九收尾广播计数仍 47、三十收尾广播计数仍 46、三十一收尾广播计数仍 45、三十二收尾广播计数仍 44、三十三收尾广播计数仍 43、三十四收尾广播计数仍 42、三十五收尾广播计数仍 41、三十六收尾广播计数仍 40、三十七收尾广播计数仍 39、三十八收尾广播计数仍 38、三十九收尾广播计数仍 37、四十收尾广播计数仍 36、四十一收尾广播计数仍 35、四十二收尾广播计数仍 34、四十三收尾广播计数仍 33、四十四收尾广播计数仍 32、四十五收尾广播计数仍 31、四十六收尾广播计数仍 30、四十七收尾广播计数仍 29、四十八收尾广播计数仍 28、四十九收尾广播计数仍 27、五十收尾广播计数仍 26、五十一收尾广播计数仍 25、五十二收尾广播计数仍 24、五十三收尾广播计数仍 23、五十四收尾广播计数仍 22、五十五收尾广播计数仍 21、五十六收尾广播计数仍 20、五十七收尾广播计数仍 19、五十八收尾广播计数仍 18、五十九收尾广播计数仍 17、六十收尾广播计数仍 16、六十一收尾广播计数仍 15、六十二收尾广播计数仍 14、六十三收尾广播计数仍 13、六十四收尾广播计数仍 12、六十五收尾广播计数仍 11、六十六收尾广播计数仍 10、六十七收尾广播计数仍 9、六十八收尾广播计数仍 8、六十九收尾广播计数仍 7、七十收尾广播计数仍 6、七十一收尾广播计数仍 5、七十二收尾广播计数仍 4、七十三收尾广播计数仍 3、七十四收尾广播计数仍 2、七十五收尾广播计数仍 1
     * 排队七十五次复等、七十六收尾零保留
     * (last_unregistered=0), 七十八排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 七十八笔保留全在), 空闲七十七错 VM
     * 卸载不误清七十八注册, 终正确卸载一并注销七十八笔
     * 保留引用 (last_unregistered=78), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase152.md).
     * M1 phase153 OnUnload 等待期七十九排队 OnLoad 与七十八错 VM
     * 卸载七十七正确卸载交错宿主差分实证: 在飞非零七十七正确
     * OnUnload 等待期 (unloading 计数 77) 七十九并发
     * OnLoad 均排队不注册, 七十八个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 76、二收尾广播计数仍 75、三收尾广播计数仍 74、四收尾广播计数仍 73、五收尾广播计数仍 72、六收尾广播计数仍 71、七收尾广播计数仍 70、八收尾广播计数仍 69、九收尾广播计数仍 68、十收尾广播计数仍 67、十一收尾广播计数仍 66、十二收尾广播计数仍 65、十三收尾广播计数仍 64、十四收尾广播计数仍 63、十五收尾广播计数仍 62、十六收尾广播计数仍 61、十七收尾广播计数仍 60、十八收尾广播计数仍 59、十九收尾广播计数仍 58、二十收尾广播计数仍 57、二十一收尾广播计数仍 56、二十二收尾广播计数仍 55、二十三收尾广播计数仍 54、二十四收尾广播计数仍 53、二十五收尾广播计数仍 52、二十六收尾广播计数仍 51、二十七收尾广播计数仍 50、二十八收尾广播计数仍 49、二十九收尾广播计数仍 48、三十收尾广播计数仍 47、三十一收尾广播计数仍 46、三十二收尾广播计数仍 45、三十三收尾广播计数仍 44、三十四收尾广播计数仍 43、三十五收尾广播计数仍 42、三十六收尾广播计数仍 41、三十七收尾广播计数仍 40、三十八收尾广播计数仍 39、三十九收尾广播计数仍 38、四十收尾广播计数仍 37、四十一收尾广播计数仍 36、四十二收尾广播计数仍 35、四十三收尾广播计数仍 34、四十四收尾广播计数仍 33、四十五收尾广播计数仍 32、四十六收尾广播计数仍 31、四十七收尾广播计数仍 30、四十八收尾广播计数仍 29、四十九收尾广播计数仍 28、五十收尾广播计数仍 27、五十一收尾广播计数仍 26、五十二收尾广播计数仍 25、五十三收尾广播计数仍 24、五十四收尾广播计数仍 23、五十五收尾广播计数仍 22、五十六收尾广播计数仍 21、五十七收尾广播计数仍 20、五十八收尾广播计数仍 19、五十九收尾广播计数仍 18、六十收尾广播计数仍 17、六十一收尾广播计数仍 16、六十二收尾广播计数仍 15、六十三收尾广播计数仍 14、六十四收尾广播计数仍 13、六十五收尾广播计数仍 12、六十六收尾广播计数仍 11、六十七收尾广播计数仍 10、六十八收尾广播计数仍 9、六十九收尾广播计数仍 8、七十收尾广播计数仍 7、七十一收尾广播计数仍 6、七十二收尾广播计数仍 5、七十三收尾广播计数仍 4、七十四收尾广播计数仍 3、七十五收尾广播计数仍 2、七十六收尾广播计数仍 1
     * 排队七十六次复等、七十七收尾零保留
     * (last_unregistered=0), 七十九排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 七十九笔保留全在), 空闲七十八错 VM
     * 卸载不误清七十九注册, 终正确卸载一并注销七十九笔
     * 保留引用 (last_unregistered=79), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase153.md).
     * M1 phase154 OnUnload 等待期八十排队 OnLoad 与七十九错 VM
     * 卸载七十八正确卸载交错宿主差分实证: 在飞非零七十八正确
     * OnUnload 等待期 (unloading 计数 78) 八十并发
     * OnLoad 均排队不注册, 七十九个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 77、二收尾广播计数仍 76、三收尾广播计数仍 75、四收尾广播计数仍 74、五收尾广播计数仍 73、六收尾广播计数仍 72、七收尾广播计数仍 71、八收尾广播计数仍 70、九收尾广播计数仍 69、十收尾广播计数仍 68、十一收尾广播计数仍 67、十二收尾广播计数仍 66、十三收尾广播计数仍 65、十四收尾广播计数仍 64、十五收尾广播计数仍 63、十六收尾广播计数仍 62、十七收尾广播计数仍 61、十八收尾广播计数仍 60、十九收尾广播计数仍 59、二十收尾广播计数仍 58、二十一收尾广播计数仍 57、二十二收尾广播计数仍 56、二十三收尾广播计数仍 55、二十四收尾广播计数仍 54、二十五收尾广播计数仍 53、二十六收尾广播计数仍 52、二十七收尾广播计数仍 51、二十八收尾广播计数仍 50、二十九收尾广播计数仍 49、三十收尾广播计数仍 48、三十一收尾广播计数仍 47、三十二收尾广播计数仍 46、三十三收尾广播计数仍 45、三十四收尾广播计数仍 44、三十五收尾广播计数仍 43、三十六收尾广播计数仍 42、三十七收尾广播计数仍 41、三十八收尾广播计数仍 40、三十九收尾广播计数仍 39、四十收尾广播计数仍 38、四十一收尾广播计数仍 37、四十二收尾广播计数仍 36、四十三收尾广播计数仍 35、四十四收尾广播计数仍 34、四十五收尾广播计数仍 33、四十六收尾广播计数仍 32、四十七收尾广播计数仍 31、四十八收尾广播计数仍 30、四十九收尾广播计数仍 29、五十收尾广播计数仍 28、五十一收尾广播计数仍 27、五十二收尾广播计数仍 26、五十三收尾广播计数仍 25、五十四收尾广播计数仍 24、五十五收尾广播计数仍 23、五十六收尾广播计数仍 22、五十七收尾广播计数仍 21、五十八收尾广播计数仍 20、五十九收尾广播计数仍 19、六十收尾广播计数仍 18、六十一收尾广播计数仍 17、六十二收尾广播计数仍 16、六十三收尾广播计数仍 15、六十四收尾广播计数仍 14、六十五收尾广播计数仍 13、六十六收尾广播计数仍 12、六十七收尾广播计数仍 11、六十八收尾广播计数仍 10、六十九收尾广播计数仍 9、七十收尾广播计数仍 8、七十一收尾广播计数仍 7、七十二收尾广播计数仍 6、七十三收尾广播计数仍 5、七十四收尾广播计数仍 4、七十五收尾广播计数仍 3、七十六收尾广播计数仍 2、七十七收尾广播计数仍 1
     * 排队七十七次复等、七十八收尾零保留
     * (last_unregistered=0), 八十排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 八十笔保留全在), 空闲七十九错 VM
     * 卸载不误清八十注册, 终正确卸载一并注销八十笔
     * 保留引用 (last_unregistered=80), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase154.md).
     * M1 phase155 OnUnload 等待期八十一排队 OnLoad 与八十错 VM
     * 卸载七十九正确卸载交错宿主差分实证: 在飞非零七十九正确
     * OnUnload 等待期 (unloading 计数 79) 八十一并发
     * OnLoad 均排队不注册, 八十个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 78、二收尾广播计数仍 77、三收尾广播计数仍 76、四收尾广播计数仍 75、五收尾广播计数仍 74、六收尾广播计数仍 73、七收尾广播计数仍 72、八收尾广播计数仍 71、九收尾广播计数仍 70、十收尾广播计数仍 69、十一收尾广播计数仍 68、十二收尾广播计数仍 67、十三收尾广播计数仍 66、十四收尾广播计数仍 65、十五收尾广播计数仍 64、十六收尾广播计数仍 63、十七收尾广播计数仍 62、十八收尾广播计数仍 61、十九收尾广播计数仍 60、二十收尾广播计数仍 59、二十一收尾广播计数仍 58、二十二收尾广播计数仍 57、二十三收尾广播计数仍 56、二十四收尾广播计数仍 55、二十五收尾广播计数仍 54、二十六收尾广播计数仍 53、二十七收尾广播计数仍 52、二十八收尾广播计数仍 51、二十九收尾广播计数仍 50、三十收尾广播计数仍 49、三十一收尾广播计数仍 48、三十二收尾广播计数仍 47、三十三收尾广播计数仍 46、三十四收尾广播计数仍 45、三十五收尾广播计数仍 44、三十六收尾广播计数仍 43、三十七收尾广播计数仍 42、三十八收尾广播计数仍 41、三十九收尾广播计数仍 40、四十收尾广播计数仍 39、四十一收尾广播计数仍 38、四十二收尾广播计数仍 37、四十三收尾广播计数仍 36、四十四收尾广播计数仍 35、四十五收尾广播计数仍 34、四十六收尾广播计数仍 33、四十七收尾广播计数仍 32、四十八收尾广播计数仍 31、四十九收尾广播计数仍 30、五十收尾广播计数仍 29、五十一收尾广播计数仍 28、五十二收尾广播计数仍 27、五十三收尾广播计数仍 26、五十四收尾广播计数仍 25、五十五收尾广播计数仍 24、五十六收尾广播计数仍 23、五十七收尾广播计数仍 22、五十八收尾广播计数仍 21、五十九收尾广播计数仍 20、六十收尾广播计数仍 19、六十一收尾广播计数仍 18、六十二收尾广播计数仍 17、六十三收尾广播计数仍 16、六十四收尾广播计数仍 15、六十五收尾广播计数仍 14、六十六收尾广播计数仍 13、六十七收尾广播计数仍 12、六十八收尾广播计数仍 11、六十九收尾广播计数仍 10、七十收尾广播计数仍 9、七十一收尾广播计数仍 8、七十二收尾广播计数仍 7、七十三收尾广播计数仍 6、七十四收尾广播计数仍 5、七十五收尾广播计数仍 4、七十六收尾广播计数仍 3、七十七收尾广播计数仍 2、七十八收尾广播计数仍 1
     * 排队七十八次复等、七十九收尾零保留
     * (last_unregistered=0), 八十一排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 八十一笔保留全在), 空闲八十错 VM
     * 卸载不误清八十一注册, 终正确卸载一并注销八十一笔
     * 保留引用 (last_unregistered=81), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase155.md).
     * M1 phase156 OnUnload 等待期八十二排队 OnLoad 与八十一错 VM
     * 卸载八十正确卸载交错宿主差分实证: 在飞非零八十正确
     * OnUnload 等待期 (unloading 计数 80) 八十二并发
     * OnLoad 均排队不注册, 八十一个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 79、二收尾广播计数仍 78、三收尾广播计数仍 77、四收尾广播计数仍 76、五收尾广播计数仍 75、六收尾广播计数仍 74、七收尾广播计数仍 73、八收尾广播计数仍 72、九收尾广播计数仍 71、十收尾广播计数仍 70、十一收尾广播计数仍 69、十二收尾广播计数仍 68、十三收尾广播计数仍 67、十四收尾广播计数仍 66、十五收尾广播计数仍 65、十六收尾广播计数仍 64、十七收尾广播计数仍 63、十八收尾广播计数仍 62、十九收尾广播计数仍 61、二十收尾广播计数仍 60、二十一收尾广播计数仍 59、二十二收尾广播计数仍 58、二十三收尾广播计数仍 57、二十四收尾广播计数仍 56、二十五收尾广播计数仍 55、二十六收尾广播计数仍 54、二十七收尾广播计数仍 53、二十八收尾广播计数仍 52、二十九收尾广播计数仍 51、三十收尾广播计数仍 50、三十一收尾广播计数仍 49、三十二收尾广播计数仍 48、三十三收尾广播计数仍 47、三十四收尾广播计数仍 46、三十五收尾广播计数仍 45、三十六收尾广播计数仍 44、三十七收尾广播计数仍 43、三十八收尾广播计数仍 42、三十九收尾广播计数仍 41、四十收尾广播计数仍 40、四十一收尾广播计数仍 39、四十二收尾广播计数仍 38、四十三收尾广播计数仍 37、四十四收尾广播计数仍 36、四十五收尾广播计数仍 35、四十六收尾广播计数仍 34、四十七收尾广播计数仍 33、四十八收尾广播计数仍 32、四十九收尾广播计数仍 31、五十收尾广播计数仍 30、五十一收尾广播计数仍 29、五十二收尾广播计数仍 28、五十三收尾广播计数仍 27、五十四收尾广播计数仍 26、五十五收尾广播计数仍 25、五十六收尾广播计数仍 24、五十七收尾广播计数仍 23、五十八收尾广播计数仍 22、五十九收尾广播计数仍 21、六十收尾广播计数仍 20、六十一收尾广播计数仍 19、六十二收尾广播计数仍 18、六十三收尾广播计数仍 17、六十四收尾广播计数仍 16、六十五收尾广播计数仍 15、六十六收尾广播计数仍 14、六十七收尾广播计数仍 13、六十八收尾广播计数仍 12、六十九收尾广播计数仍 11、七十收尾广播计数仍 10、七十一收尾广播计数仍 9、七十二收尾广播计数仍 8、七十三收尾广播计数仍 7、七十四收尾广播计数仍 6、七十五收尾广播计数仍 5、七十六收尾广播计数仍 4、七十七收尾广播计数仍 3、七十八收尾广播计数仍 2、七十九收尾广播计数仍 1
     * 排队七十九次复等、八十收尾零保留
     * (last_unregistered=0), 八十二排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 八十二笔保留全在), 空闲八十一错 VM
     * 卸载不误清八十二注册, 终正确卸载一并注销八十二笔
     * 保留引用 (last_unregistered=82), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase156.md).
     * M1 phase157 OnUnload 等待期八十三排队 OnLoad 与八十二错 VM
     * 卸载八十一正确卸载交错宿主差分实证: 在飞非零八十一正确
     * OnUnload 等待期 (unloading 计数 81) 八十三并发
     * OnLoad 均排队不注册, 八十二个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 80、二收尾广播计数仍 79、三收尾广播计数仍 78、四收尾广播计数仍 77、五收尾广播计数仍 76、六收尾广播计数仍 75、七收尾广播计数仍 74、八收尾广播计数仍 73、九收尾广播计数仍 72、十收尾广播计数仍 71、十一收尾广播计数仍 70、十二收尾广播计数仍 69、十三收尾广播计数仍 68、十四收尾广播计数仍 67、十五收尾广播计数仍 66、十六收尾广播计数仍 65、十七收尾广播计数仍 64、十八收尾广播计数仍 63、十九收尾广播计数仍 62、二十收尾广播计数仍 61、二十一收尾广播计数仍 60、二十二收尾广播计数仍 59、二十三收尾广播计数仍 58、二十四收尾广播计数仍 57、二十五收尾广播计数仍 56、二十六收尾广播计数仍 55、二十七收尾广播计数仍 54、二十八收尾广播计数仍 53、二十九收尾广播计数仍 52、三十收尾广播计数仍 51、三十一收尾广播计数仍 50、三十二收尾广播计数仍 49、三十三收尾广播计数仍 48、三十四收尾广播计数仍 47、三十五收尾广播计数仍 46、三十六收尾广播计数仍 45、三十七收尾广播计数仍 44、三十八收尾广播计数仍 43、三十九收尾广播计数仍 42、四十收尾广播计数仍 41、四十一收尾广播计数仍 40、四十二收尾广播计数仍 39、四十三收尾广播计数仍 38、四十四收尾广播计数仍 37、四十五收尾广播计数仍 36、四十六收尾广播计数仍 35、四十七收尾广播计数仍 34、四十八收尾广播计数仍 33、四十九收尾广播计数仍 32、五十收尾广播计数仍 31、五十一收尾广播计数仍 30、五十二收尾广播计数仍 29、五十三收尾广播计数仍 28、五十四收尾广播计数仍 27、五十五收尾广播计数仍 26、五十六收尾广播计数仍 25、五十七收尾广播计数仍 24、五十八收尾广播计数仍 23、五十九收尾广播计数仍 22、六十收尾广播计数仍 21、六十一收尾广播计数仍 20、六十二收尾广播计数仍 19、六十三收尾广播计数仍 18、六十四收尾广播计数仍 17、六十五收尾广播计数仍 16、六十六收尾广播计数仍 15、六十七收尾广播计数仍 14、六十八收尾广播计数仍 13、六十九收尾广播计数仍 12、七十收尾广播计数仍 11、七十一收尾广播计数仍 10、七十二收尾广播计数仍 9、七十三收尾广播计数仍 8、七十四收尾广播计数仍 7、七十五收尾广播计数仍 6、七十六收尾广播计数仍 5、七十七收尾广播计数仍 4、七十八收尾广播计数仍 3、七十九收尾广播计数仍 2、八十收尾广播计数仍 1
     * 排队八十次复等、八十一收尾零保留
     * (last_unregistered=0), 八十三排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 八十三笔保留全在), 空闲八十二错 VM
     * 卸载不误清八十三注册, 终正确卸载一并注销八十三笔
     * 保留引用 (last_unregistered=83), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase157.md).
     * M1 phase158 OnUnload 等待期八十四排队 OnLoad 与八十三错 VM
     * 卸载八十二正确卸载交错宿主差分实证: 在飞非零八十二正确
     * OnUnload 等待期 (unloading 计数 82) 八十四并发
     * OnLoad 均排队不注册, 八十三个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 81、二收尾广播计数仍 80、三收尾广播计数仍 79、四收尾广播计数仍 78、五收尾广播计数仍 77、六收尾广播计数仍 76、七收尾广播计数仍 75、八收尾广播计数仍 74、九收尾广播计数仍 73、十收尾广播计数仍 72、十一收尾广播计数仍 71、十二收尾广播计数仍 70、十三收尾广播计数仍 69、十四收尾广播计数仍 68、十五收尾广播计数仍 67、十六收尾广播计数仍 66、十七收尾广播计数仍 65、十八收尾广播计数仍 64、十九收尾广播计数仍 63、二十收尾广播计数仍 62、二十一收尾广播计数仍 61、二十二收尾广播计数仍 60、二十三收尾广播计数仍 59、二十四收尾广播计数仍 58、二十五收尾广播计数仍 57、二十六收尾广播计数仍 56、二十七收尾广播计数仍 55、二十八收尾广播计数仍 54、二十九收尾广播计数仍 53、三十收尾广播计数仍 52、三十一收尾广播计数仍 51、三十二收尾广播计数仍 50、三十三收尾广播计数仍 49、三十四收尾广播计数仍 48、三十五收尾广播计数仍 47、三十六收尾广播计数仍 46、三十七收尾广播计数仍 45、三十八收尾广播计数仍 44、三十九收尾广播计数仍 43、四十收尾广播计数仍 42、四十一收尾广播计数仍 41、四十二收尾广播计数仍 40、四十三收尾广播计数仍 39、四十四收尾广播计数仍 38、四十五收尾广播计数仍 37、四十六收尾广播计数仍 36、四十七收尾广播计数仍 35、四十八收尾广播计数仍 34、四十九收尾广播计数仍 33、五十收尾广播计数仍 32、五十一收尾广播计数仍 31、五十二收尾广播计数仍 30、五十三收尾广播计数仍 29、五十四收尾广播计数仍 28、五十五收尾广播计数仍 27、五十六收尾广播计数仍 26、五十七收尾广播计数仍 25、五十八收尾广播计数仍 24、五十九收尾广播计数仍 23、六十收尾广播计数仍 22、六十一收尾广播计数仍 21、六十二收尾广播计数仍 20、六十三收尾广播计数仍 19、六十四收尾广播计数仍 18、六十五收尾广播计数仍 17、六十六收尾广播计数仍 16、六十七收尾广播计数仍 15、六十八收尾广播计数仍 14、六十九收尾广播计数仍 13、七十收尾广播计数仍 12、七十一收尾广播计数仍 11、七十二收尾广播计数仍 10、七十三收尾广播计数仍 9、七十四收尾广播计数仍 8、七十五收尾广播计数仍 7、七十六收尾广播计数仍 6、七十七收尾广播计数仍 5、七十八收尾广播计数仍 4、七十九收尾广播计数仍 3、八十收尾广播计数仍 2、八十一收尾广播计数仍 1
     * 排队八十一次复等、八十二收尾零保留
     * (last_unregistered=0), 八十四排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 八十四笔保留全在), 空闲八十三错 VM
     * 卸载不误清八十四注册, 终正确卸载一并注销八十四笔
     * 保留引用 (last_unregistered=84), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase158.md).
     * M1 phase159 OnUnload 等待期八十五排队 OnLoad 与八十四错 VM
     * 卸载八十三正确卸载交错宿主差分实证: 在飞非零八十三正确
     * OnUnload 等待期 (unloading 计数 83) 八十五并发
     * OnLoad 均排队不注册, 八十四个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 82、二收尾广播计数仍 81、三收尾广播计数仍 80、四收尾广播计数仍 79、五收尾广播计数仍 78、六收尾广播计数仍 77、七收尾广播计数仍 76、八收尾广播计数仍 75、九收尾广播计数仍 74、十收尾广播计数仍 73、十一收尾广播计数仍 72、十二收尾广播计数仍 71、十三收尾广播计数仍 70、十四收尾广播计数仍 69、十五收尾广播计数仍 68、十六收尾广播计数仍 67、十七收尾广播计数仍 66、十八收尾广播计数仍 65、十九收尾广播计数仍 64、二十收尾广播计数仍 63、二十一收尾广播计数仍 62、二十二收尾广播计数仍 61、二十三收尾广播计数仍 60、二十四收尾广播计数仍 59、二十五收尾广播计数仍 58、二十六收尾广播计数仍 57、二十七收尾广播计数仍 56、二十八收尾广播计数仍 55、二十九收尾广播计数仍 54、三十收尾广播计数仍 53、三十一收尾广播计数仍 52、三十二收尾广播计数仍 51、三十三收尾广播计数仍 50、三十四收尾广播计数仍 49、三十五收尾广播计数仍 48、三十六收尾广播计数仍 47、三十七收尾广播计数仍 46、三十八收尾广播计数仍 45、三十九收尾广播计数仍 44、四十收尾广播计数仍 43、四十一收尾广播计数仍 42、四十二收尾广播计数仍 41、四十三收尾广播计数仍 40、四十四收尾广播计数仍 39、四十五收尾广播计数仍 38、四十六收尾广播计数仍 37、四十七收尾广播计数仍 36、四十八收尾广播计数仍 35、四十九收尾广播计数仍 34、五十收尾广播计数仍 33、五十一收尾广播计数仍 32、五十二收尾广播计数仍 31、五十三收尾广播计数仍 30、五十四收尾广播计数仍 29、五十五收尾广播计数仍 28、五十六收尾广播计数仍 27、五十七收尾广播计数仍 26、五十八收尾广播计数仍 25、五十九收尾广播计数仍 24、六十收尾广播计数仍 23、六十一收尾广播计数仍 22、六十二收尾广播计数仍 21、六十三收尾广播计数仍 20、六十四收尾广播计数仍 19、六十五收尾广播计数仍 18、六十六收尾广播计数仍 17、六十七收尾广播计数仍 16、六十八收尾广播计数仍 15、六十九收尾广播计数仍 14、七十收尾广播计数仍 13、七十一收尾广播计数仍 12、七十二收尾广播计数仍 11、七十三收尾广播计数仍 10、七十四收尾广播计数仍 9、七十五收尾广播计数仍 8、七十六收尾广播计数仍 7、七十七收尾广播计数仍 6、七十八收尾广播计数仍 5、七十九收尾广播计数仍 4、八十收尾广播计数仍 3、八十一收尾广播计数仍 2、八十二收尾广播计数仍 1
     * 排队八十二次复等、八十三收尾零保留
     * (last_unregistered=0), 八十五排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 八十五笔保留全在), 空闲八十四错 VM
     * 卸载不误清八十五注册, 终正确卸载一并注销八十五笔
     * 保留引用 (last_unregistered=85), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase159.md).
     * M1 phase160 OnUnload 等待期八十六排队 OnLoad 与八十五错 VM
     * 卸载八十四正确卸载交错宿主差分实证: 在飞非零八十四正确
     * OnUnload 等待期 (unloading 计数 84) 八十六并发
     * OnLoad 均排队不注册, 八十五个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 83、二收尾广播计数仍 82、三收尾广播计数仍 81、四收尾广播计数仍 80、五收尾广播计数仍 79、六收尾广播计数仍 78、七收尾广播计数仍 77、八收尾广播计数仍 76、九收尾广播计数仍 75、十收尾广播计数仍 74、十一收尾广播计数仍 73、十二收尾广播计数仍 72、十三收尾广播计数仍 71、十四收尾广播计数仍 70、十五收尾广播计数仍 69、十六收尾广播计数仍 68、十七收尾广播计数仍 67、十八收尾广播计数仍 66、十九收尾广播计数仍 65、二十收尾广播计数仍 64、二十一收尾广播计数仍 63、二十二收尾广播计数仍 62、二十三收尾广播计数仍 61、二十四收尾广播计数仍 60、二十五收尾广播计数仍 59、二十六收尾广播计数仍 58、二十七收尾广播计数仍 57、二十八收尾广播计数仍 56、二十九收尾广播计数仍 55、三十收尾广播计数仍 54、三十一收尾广播计数仍 53、三十二收尾广播计数仍 52、三十三收尾广播计数仍 51、三十四收尾广播计数仍 50、三十五收尾广播计数仍 49、三十六收尾广播计数仍 48、三十七收尾广播计数仍 47、三十八收尾广播计数仍 46、三十九收尾广播计数仍 45、四十收尾广播计数仍 44、四十一收尾广播计数仍 43、四十二收尾广播计数仍 42、四十三收尾广播计数仍 41、四十四收尾广播计数仍 40、四十五收尾广播计数仍 39、四十六收尾广播计数仍 38、四十七收尾广播计数仍 37、四十八收尾广播计数仍 36、四十九收尾广播计数仍 35、五十收尾广播计数仍 34、五十一收尾广播计数仍 33、五十二收尾广播计数仍 32、五十三收尾广播计数仍 31、五十四收尾广播计数仍 30、五十五收尾广播计数仍 29、五十六收尾广播计数仍 28、五十七收尾广播计数仍 27、五十八收尾广播计数仍 26、五十九收尾广播计数仍 25、六十收尾广播计数仍 24、六十一收尾广播计数仍 23、六十二收尾广播计数仍 22、六十三收尾广播计数仍 21、六十四收尾广播计数仍 20、六十五收尾广播计数仍 19、六十六收尾广播计数仍 18、六十七收尾广播计数仍 17、六十八收尾广播计数仍 16、六十九收尾广播计数仍 15、七十收尾广播计数仍 14、七十一收尾广播计数仍 13、七十二收尾广播计数仍 12、七十三收尾广播计数仍 11、七十四收尾广播计数仍 10、七十五收尾广播计数仍 9、七十六收尾广播计数仍 8、七十七收尾广播计数仍 7、七十八收尾广播计数仍 6、七十九收尾广播计数仍 5、八十收尾广播计数仍 4、八十一收尾广播计数仍 3、八十二收尾广播计数仍 2、八十三收尾广播计数仍 1
     * 排队八十三次复等、八十四收尾零保留
     * (last_unregistered=0), 八十六排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 八十六笔保留全在), 空闲八十五错 VM
     * 卸载不误清八十六注册, 终正确卸载一并注销八十六笔
     * 保留引用 (last_unregistered=86), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase160.md).
     * M1 phase161 OnUnload 等待期八十七排队 OnLoad 与八十六错 VM
     * 卸载八十五正确卸载交错宿主差分实证: 在飞非零八十五正确
     * OnUnload 等待期 (unloading 计数 85) 八十七并发
     * OnLoad 均排队不注册, 八十六个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 84、二收尾广播计数仍 83、三收尾广播计数仍 82、四收尾广播计数仍 81、五收尾广播计数仍 80、六收尾广播计数仍 79、七收尾广播计数仍 78、八收尾广播计数仍 77、九收尾广播计数仍 76、十收尾广播计数仍 75、十一收尾广播计数仍 74、十二收尾广播计数仍 73、十三收尾广播计数仍 72、十四收尾广播计数仍 71、十五收尾广播计数仍 70、十六收尾广播计数仍 69、十七收尾广播计数仍 68、十八收尾广播计数仍 67、十九收尾广播计数仍 66、二十收尾广播计数仍 65、二十一收尾广播计数仍 64、二十二收尾广播计数仍 63、二十三收尾广播计数仍 62、二十四收尾广播计数仍 61、二十五收尾广播计数仍 60、二十六收尾广播计数仍 59、二十七收尾广播计数仍 58、二十八收尾广播计数仍 57、二十九收尾广播计数仍 56、三十收尾广播计数仍 55、三十一收尾广播计数仍 54、三十二收尾广播计数仍 53、三十三收尾广播计数仍 52、三十四收尾广播计数仍 51、三十五收尾广播计数仍 50、三十六收尾广播计数仍 49、三十七收尾广播计数仍 48、三十八收尾广播计数仍 47、三十九收尾广播计数仍 46、四十收尾广播计数仍 45、四十一收尾广播计数仍 44、四十二收尾广播计数仍 43、四十三收尾广播计数仍 42、四十四收尾广播计数仍 41、四十五收尾广播计数仍 40、四十六收尾广播计数仍 39、四十七收尾广播计数仍 38、四十八收尾广播计数仍 37、四十九收尾广播计数仍 36、五十收尾广播计数仍 35、五十一收尾广播计数仍 34、五十二收尾广播计数仍 33、五十三收尾广播计数仍 32、五十四收尾广播计数仍 31、五十五收尾广播计数仍 30、五十六收尾广播计数仍 29、五十七收尾广播计数仍 28、五十八收尾广播计数仍 27、五十九收尾广播计数仍 26、六十收尾广播计数仍 25、六十一收尾广播计数仍 24、六十二收尾广播计数仍 23、六十三收尾广播计数仍 22、六十四收尾广播计数仍 21、六十五收尾广播计数仍 20、六十六收尾广播计数仍 19、六十七收尾广播计数仍 18、六十八收尾广播计数仍 17、六十九收尾广播计数仍 16、七十收尾广播计数仍 15、七十一收尾广播计数仍 14、七十二收尾广播计数仍 13、七十三收尾广播计数仍 12、七十四收尾广播计数仍 11、七十五收尾广播计数仍 10、七十六收尾广播计数仍 9、七十七收尾广播计数仍 8、七十八收尾广播计数仍 7、七十九收尾广播计数仍 6、八十收尾广播计数仍 5、八十一收尾广播计数仍 4、八十二收尾广播计数仍 3、八十三收尾广播计数仍 2、八十四收尾广播计数仍 1
     * 排队八十四次复等、八十五收尾零保留
     * (last_unregistered=0), 八十七排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 八十七笔保留全在), 空闲八十六错 VM
     * 卸载不误清八十七注册, 终正确卸载一并注销八十七笔
     * 保留引用 (last_unregistered=87), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase161.md).
     * M1 phase162 OnUnload 等待期八十八排队 OnLoad 与八十七错 VM
     * 卸载八十六正确卸载交错宿主差分实证: 在飞非零八十六正确
     * OnUnload 等待期 (unloading 计数 86) 八十八并发
     * OnLoad 均排队不注册, 八十七个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 85、二收尾广播计数仍 84、三收尾广播计数仍 83、四收尾广播计数仍 82、五收尾广播计数仍 81、六收尾广播计数仍 80、七收尾广播计数仍 79、八收尾广播计数仍 78、九收尾广播计数仍 77、十收尾广播计数仍 76、十一收尾广播计数仍 75、十二收尾广播计数仍 74、十三收尾广播计数仍 73、十四收尾广播计数仍 72、十五收尾广播计数仍 71、十六收尾广播计数仍 70、十七收尾广播计数仍 69、十八收尾广播计数仍 68、十九收尾广播计数仍 67、二十收尾广播计数仍 66、二十一收尾广播计数仍 65、二十二收尾广播计数仍 64、二十三收尾广播计数仍 63、二十四收尾广播计数仍 62、二十五收尾广播计数仍 61、二十六收尾广播计数仍 60、二十七收尾广播计数仍 59、二十八收尾广播计数仍 58、二十九收尾广播计数仍 57、三十收尾广播计数仍 56、三十一收尾广播计数仍 55、三十二收尾广播计数仍 54、三十三收尾广播计数仍 53、三十四收尾广播计数仍 52、三十五收尾广播计数仍 51、三十六收尾广播计数仍 50、三十七收尾广播计数仍 49、三十八收尾广播计数仍 48、三十九收尾广播计数仍 47、四十收尾广播计数仍 46、四十一收尾广播计数仍 45、四十二收尾广播计数仍 44、四十三收尾广播计数仍 43、四十四收尾广播计数仍 42、四十五收尾广播计数仍 41、四十六收尾广播计数仍 40、四十七收尾广播计数仍 39、四十八收尾广播计数仍 38、四十九收尾广播计数仍 37、五十收尾广播计数仍 36、五十一收尾广播计数仍 35、五十二收尾广播计数仍 34、五十三收尾广播计数仍 33、五十四收尾广播计数仍 32、五十五收尾广播计数仍 31、五十六收尾广播计数仍 30、五十七收尾广播计数仍 29、五十八收尾广播计数仍 28、五十九收尾广播计数仍 27、六十收尾广播计数仍 26、六十一收尾广播计数仍 25、六十二收尾广播计数仍 24、六十三收尾广播计数仍 23、六十四收尾广播计数仍 22、六十五收尾广播计数仍 21、六十六收尾广播计数仍 20、六十七收尾广播计数仍 19、六十八收尾广播计数仍 18、六十九收尾广播计数仍 17、七十收尾广播计数仍 16、七十一收尾广播计数仍 15、七十二收尾广播计数仍 14、七十三收尾广播计数仍 13、七十四收尾广播计数仍 12、七十五收尾广播计数仍 11、七十六收尾广播计数仍 10、七十七收尾广播计数仍 9、七十八收尾广播计数仍 8、七十九收尾广播计数仍 7、八十收尾广播计数仍 6、八十一收尾广播计数仍 5、八十二收尾广播计数仍 4、八十三收尾广播计数仍 3、八十四收尾广播计数仍 2、八十五收尾广播计数仍 1
     * 排队八十五次复等、八十六收尾零保留
     * (last_unregistered=0), 八十八排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 八十八笔保留全在), 空闲八十七错 VM
     * 卸载不误清八十八注册, 终正确卸载一并注销八十八笔
     * 保留引用 (last_unregistered=88), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase162.md).
     * M1 phase163 OnUnload 等待期八十九排队 OnLoad 与八十八错 VM
     * 卸载八十七正确卸载交错宿主差分实证: 在飞非零八十七正确
     * OnUnload 等待期 (unloading 计数 87) 八十九并发
     * OnLoad 均排队不注册, 八十八个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 86、二收尾广播计数仍 85、三收尾广播计数仍 84、四收尾广播计数仍 83、五收尾广播计数仍 82、六收尾广播计数仍 81、七收尾广播计数仍 80、八收尾广播计数仍 79、九收尾广播计数仍 78、十收尾广播计数仍 77、十一收尾广播计数仍 76、十二收尾广播计数仍 75、十三收尾广播计数仍 74、十四收尾广播计数仍 73、十五收尾广播计数仍 72、十六收尾广播计数仍 71、十七收尾广播计数仍 70、十八收尾广播计数仍 69、十九收尾广播计数仍 68、二十收尾广播计数仍 67、二十一收尾广播计数仍 66、二十二收尾广播计数仍 65、二十三收尾广播计数仍 64、二十四收尾广播计数仍 63、二十五收尾广播计数仍 62、二十六收尾广播计数仍 61、二十七收尾广播计数仍 60、二十八收尾广播计数仍 59、二十九收尾广播计数仍 58、三十收尾广播计数仍 57、三十一收尾广播计数仍 56、三十二收尾广播计数仍 55、三十三收尾广播计数仍 54、三十四收尾广播计数仍 53、三十五收尾广播计数仍 52、三十六收尾广播计数仍 51、三十七收尾广播计数仍 50、三十八收尾广播计数仍 49、三十九收尾广播计数仍 48、四十收尾广播计数仍 47、四十一收尾广播计数仍 46、四十二收尾广播计数仍 45、四十三收尾广播计数仍 44、四十四收尾广播计数仍 43、四十五收尾广播计数仍 42、四十六收尾广播计数仍 41、四十七收尾广播计数仍 40、四十八收尾广播计数仍 39、四十九收尾广播计数仍 38、五十收尾广播计数仍 37、五十一收尾广播计数仍 36、五十二收尾广播计数仍 35、五十三收尾广播计数仍 34、五十四收尾广播计数仍 33、五十五收尾广播计数仍 32、五十六收尾广播计数仍 31、五十七收尾广播计数仍 30、五十八收尾广播计数仍 29、五十九收尾广播计数仍 28、六十收尾广播计数仍 27、六十一收尾广播计数仍 26、六十二收尾广播计数仍 25、六十三收尾广播计数仍 24、六十四收尾广播计数仍 23、六十五收尾广播计数仍 22、六十六收尾广播计数仍 21、六十七收尾广播计数仍 20、六十八收尾广播计数仍 19、六十九收尾广播计数仍 18、七十收尾广播计数仍 17、七十一收尾广播计数仍 16、七十二收尾广播计数仍 15、七十三收尾广播计数仍 14、七十四收尾广播计数仍 13、七十五收尾广播计数仍 12、七十六收尾广播计数仍 11、七十七收尾广播计数仍 10、七十八收尾广播计数仍 9、七十九收尾广播计数仍 8、八十收尾广播计数仍 7、八十一收尾广播计数仍 6、八十二收尾广播计数仍 5、八十三收尾广播计数仍 4、八十四收尾广播计数仍 3、八十五收尾广播计数仍 2、八十六收尾广播计数仍 1
     * 排队八十六次复等、八十七收尾零保留
     * (last_unregistered=0), 八十九排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 八十九笔保留全在), 空闲八十八错 VM
     * 卸载不误清八十九注册, 终正确卸载一并注销八十九笔
     * 保留引用 (last_unregistered=89), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase163.md).
     * M1 phase164 OnUnload 等待期九十排队 OnLoad 与八十九错 VM
     * 卸载八十八正确卸载交错宿主差分实证: 在飞非零八十八正确
     * OnUnload 等待期 (unloading 计数 88) 九十并发
     * OnLoad 均排队不注册, 八十九个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 87、二收尾广播计数仍 86、三收尾广播计数仍 85、四收尾广播计数仍 84、五收尾广播计数仍 83、六收尾广播计数仍 82、七收尾广播计数仍 81、八收尾广播计数仍 80、九收尾广播计数仍 79、十收尾广播计数仍 78、十一收尾广播计数仍 77、十二收尾广播计数仍 76、十三收尾广播计数仍 75、十四收尾广播计数仍 74、十五收尾广播计数仍 73、十六收尾广播计数仍 72、十七收尾广播计数仍 71、十八收尾广播计数仍 70、十九收尾广播计数仍 69、二十收尾广播计数仍 68、二十一收尾广播计数仍 67、二十二收尾广播计数仍 66、二十三收尾广播计数仍 65、二十四收尾广播计数仍 64、二十五收尾广播计数仍 63、二十六收尾广播计数仍 62、二十七收尾广播计数仍 61、二十八收尾广播计数仍 60、二十九收尾广播计数仍 59、三十收尾广播计数仍 58、三十一收尾广播计数仍 57、三十二收尾广播计数仍 56、三十三收尾广播计数仍 55、三十四收尾广播计数仍 54、三十五收尾广播计数仍 53、三十六收尾广播计数仍 52、三十七收尾广播计数仍 51、三十八收尾广播计数仍 50、三十九收尾广播计数仍 49、四十收尾广播计数仍 48、四十一收尾广播计数仍 47、四十二收尾广播计数仍 46、四十三收尾广播计数仍 45、四十四收尾广播计数仍 44、四十五收尾广播计数仍 43、四十六收尾广播计数仍 42、四十七收尾广播计数仍 41、四十八收尾广播计数仍 40、四十九收尾广播计数仍 39、五十收尾广播计数仍 38、五十一收尾广播计数仍 37、五十二收尾广播计数仍 36、五十三收尾广播计数仍 35、五十四收尾广播计数仍 34、五十五收尾广播计数仍 33、五十六收尾广播计数仍 32、五十七收尾广播计数仍 31、五十八收尾广播计数仍 30、五十九收尾广播计数仍 29、六十收尾广播计数仍 28、六十一收尾广播计数仍 27、六十二收尾广播计数仍 26、六十三收尾广播计数仍 25、六十四收尾广播计数仍 24、六十五收尾广播计数仍 23、六十六收尾广播计数仍 22、六十七收尾广播计数仍 21、六十八收尾广播计数仍 20、六十九收尾广播计数仍 19、七十收尾广播计数仍 18、七十一收尾广播计数仍 17、七十二收尾广播计数仍 16、七十三收尾广播计数仍 15、七十四收尾广播计数仍 14、七十五收尾广播计数仍 13、七十六收尾广播计数仍 12、七十七收尾广播计数仍 11、七十八收尾广播计数仍 10、七十九收尾广播计数仍 9、八十收尾广播计数仍 8、八十一收尾广播计数仍 7、八十二收尾广播计数仍 6、八十三收尾广播计数仍 5、八十四收尾广播计数仍 4、八十五收尾广播计数仍 3、八十六收尾广播计数仍 2、八十七收尾广播计数仍 1
     * 排队八十七次复等、八十八收尾零保留
     * (last_unregistered=0), 九十排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 九十笔保留全在), 空闲八十九错 VM
     * 卸载不误清九十注册, 终正确卸载一并注销九十笔
     * 保留引用 (last_unregistered=90), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase164.md).
     * M1 phase165 OnUnload 等待期九十一排队 OnLoad 与九十错 VM
     * 卸载八十九正确卸载交错宿主差分实证: 在飞非零八十九正确
     * OnUnload 等待期 (unloading 计数 89) 九十一并发
     * OnLoad 均排队不注册, 九十个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 88、二收尾广播计数仍 87、三收尾广播计数仍 86、四收尾广播计数仍 85、五收尾广播计数仍 84、六收尾广播计数仍 83、七收尾广播计数仍 82、八收尾广播计数仍 81、九收尾广播计数仍 80、十收尾广播计数仍 79、十一收尾广播计数仍 78、十二收尾广播计数仍 77、十三收尾广播计数仍 76、十四收尾广播计数仍 75、十五收尾广播计数仍 74、十六收尾广播计数仍 73、十七收尾广播计数仍 72、十八收尾广播计数仍 71、十九收尾广播计数仍 70、二十收尾广播计数仍 69、二十一收尾广播计数仍 68、二十二收尾广播计数仍 67、二十三收尾广播计数仍 66、二十四收尾广播计数仍 65、二十五收尾广播计数仍 64、二十六收尾广播计数仍 63、二十七收尾广播计数仍 62、二十八收尾广播计数仍 61、二十九收尾广播计数仍 60、三十收尾广播计数仍 59、三十一收尾广播计数仍 58、三十二收尾广播计数仍 57、三十三收尾广播计数仍 56、三十四收尾广播计数仍 55、三十五收尾广播计数仍 54、三十六收尾广播计数仍 53、三十七收尾广播计数仍 52、三十八收尾广播计数仍 51、三十九收尾广播计数仍 50、四十收尾广播计数仍 49、四十一收尾广播计数仍 48、四十二收尾广播计数仍 47、四十三收尾广播计数仍 46、四十四收尾广播计数仍 45、四十五收尾广播计数仍 44、四十六收尾广播计数仍 43、四十七收尾广播计数仍 42、四十八收尾广播计数仍 41、四十九收尾广播计数仍 40、五十收尾广播计数仍 39、五十一收尾广播计数仍 38、五十二收尾广播计数仍 37、五十三收尾广播计数仍 36、五十四收尾广播计数仍 35、五十五收尾广播计数仍 34、五十六收尾广播计数仍 33、五十七收尾广播计数仍 32、五十八收尾广播计数仍 31、五十九收尾广播计数仍 30、六十收尾广播计数仍 29、六十一收尾广播计数仍 28、六十二收尾广播计数仍 27、六十三收尾广播计数仍 26、六十四收尾广播计数仍 25、六十五收尾广播计数仍 24、六十六收尾广播计数仍 23、六十七收尾广播计数仍 22、六十八收尾广播计数仍 21、六十九收尾广播计数仍 20、七十收尾广播计数仍 19、七十一收尾广播计数仍 18、七十二收尾广播计数仍 17、七十三收尾广播计数仍 16、七十四收尾广播计数仍 15、七十五收尾广播计数仍 14、七十六收尾广播计数仍 13、七十七收尾广播计数仍 12、七十八收尾广播计数仍 11、七十九收尾广播计数仍 10、八十收尾广播计数仍 9、八十一收尾广播计数仍 8、八十二收尾广播计数仍 7、八十三收尾广播计数仍 6、八十四收尾广播计数仍 5、八十五收尾广播计数仍 4、八十六收尾广播计数仍 3、八十七收尾广播计数仍 2、八十八收尾广播计数仍 1
     * 排队八十八次复等、八十九收尾零保留
     * (last_unregistered=0), 九十一排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 九十一笔保留全在), 空闲九十错 VM
     * 卸载不误清九十一注册, 终正确卸载一并注销九十一笔
     * 保留引用 (last_unregistered=91), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase165.md).
     * M1 phase166 OnUnload 等待期九十二排队 OnLoad 与九十一错 VM
     * 卸载九十正确卸载交错宿主差分实证: 在飞非零九十正确
     * OnUnload 等待期 (unloading 计数 90) 九十二并发
     * OnLoad 均排队不注册, 九十一个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 89、二收尾广播计数仍 88、三收尾广播计数仍 87、四收尾广播计数仍 86、五收尾广播计数仍 85、六收尾广播计数仍 84、七收尾广播计数仍 83、八收尾广播计数仍 82、九收尾广播计数仍 81、十收尾广播计数仍 80、十一收尾广播计数仍 79、十二收尾广播计数仍 78、十三收尾广播计数仍 77、十四收尾广播计数仍 76、十五收尾广播计数仍 75、十六收尾广播计数仍 74、十七收尾广播计数仍 73、十八收尾广播计数仍 72、十九收尾广播计数仍 71、二十收尾广播计数仍 70、二十一收尾广播计数仍 69、二十二收尾广播计数仍 68、二十三收尾广播计数仍 67、二十四收尾广播计数仍 66、二十五收尾广播计数仍 65、二十六收尾广播计数仍 64、二十七收尾广播计数仍 63、二十八收尾广播计数仍 62、二十九收尾广播计数仍 61、三十收尾广播计数仍 60、三十一收尾广播计数仍 59、三十二收尾广播计数仍 58、三十三收尾广播计数仍 57、三十四收尾广播计数仍 56、三十五收尾广播计数仍 55、三十六收尾广播计数仍 54、三十七收尾广播计数仍 53、三十八收尾广播计数仍 52、三十九收尾广播计数仍 51、四十收尾广播计数仍 50、四十一收尾广播计数仍 49、四十二收尾广播计数仍 48、四十三收尾广播计数仍 47、四十四收尾广播计数仍 46、四十五收尾广播计数仍 45、四十六收尾广播计数仍 44、四十七收尾广播计数仍 43、四十八收尾广播计数仍 42、四十九收尾广播计数仍 41、五十收尾广播计数仍 40、五十一收尾广播计数仍 39、五十二收尾广播计数仍 38、五十三收尾广播计数仍 37、五十四收尾广播计数仍 36、五十五收尾广播计数仍 35、五十六收尾广播计数仍 34、五十七收尾广播计数仍 33、五十八收尾广播计数仍 32、五十九收尾广播计数仍 31、六十收尾广播计数仍 30、六十一收尾广播计数仍 29、六十二收尾广播计数仍 28、六十三收尾广播计数仍 27、六十四收尾广播计数仍 26、六十五收尾广播计数仍 25、六十六收尾广播计数仍 24、六十七收尾广播计数仍 23、六十八收尾广播计数仍 22、六十九收尾广播计数仍 21、七十收尾广播计数仍 20、七十一收尾广播计数仍 19、七十二收尾广播计数仍 18、七十三收尾广播计数仍 17、七十四收尾广播计数仍 16、七十五收尾广播计数仍 15、七十六收尾广播计数仍 14、七十七收尾广播计数仍 13、七十八收尾广播计数仍 12、七十九收尾广播计数仍 11、八十收尾广播计数仍 10、八十一收尾广播计数仍 9、八十二收尾广播计数仍 8、八十三收尾广播计数仍 7、八十四收尾广播计数仍 6、八十五收尾广播计数仍 5、八十六收尾广播计数仍 4、八十七收尾广播计数仍 3、八十八收尾广播计数仍 2、八十九收尾广播计数仍 1
     * 排队八十九次复等、九十收尾零保留
     * (last_unregistered=0), 九十二排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 九十二笔保留全在), 空闲九十一错 VM
     * 卸载不误清九十二注册, 终正确卸载一并注销九十二笔
     * 保留引用 (last_unregistered=92), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase166.md).
     * M1 phase167 OnUnload 等待期九十三排队 OnLoad 与九十二错 VM
     * 卸载九十一正确卸载交错宿主差分实证: 在飞非零九十一正确
     * OnUnload 等待期 (unloading 计数 91) 九十三并发
     * OnLoad 均排队不注册, 九十二个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 90、二收尾广播计数仍 89、三收尾广播计数仍 88、四收尾广播计数仍 87、五收尾广播计数仍 86、六收尾广播计数仍 85、七收尾广播计数仍 84、八收尾广播计数仍 83、九收尾广播计数仍 82、十收尾广播计数仍 81、十一收尾广播计数仍 80、十二收尾广播计数仍 79、十三收尾广播计数仍 78、十四收尾广播计数仍 77、十五收尾广播计数仍 76、十六收尾广播计数仍 75、十七收尾广播计数仍 74、十八收尾广播计数仍 73、十九收尾广播计数仍 72、二十收尾广播计数仍 71、二十一收尾广播计数仍 70、二十二收尾广播计数仍 69、二十三收尾广播计数仍 68、二十四收尾广播计数仍 67、二十五收尾广播计数仍 66、二十六收尾广播计数仍 65、二十七收尾广播计数仍 64、二十八收尾广播计数仍 63、二十九收尾广播计数仍 62、三十收尾广播计数仍 61、三十一收尾广播计数仍 60、三十二收尾广播计数仍 59、三十三收尾广播计数仍 58、三十四收尾广播计数仍 57、三十五收尾广播计数仍 56、三十六收尾广播计数仍 55、三十七收尾广播计数仍 54、三十八收尾广播计数仍 53、三十九收尾广播计数仍 52、四十收尾广播计数仍 51、四十一收尾广播计数仍 50、四十二收尾广播计数仍 49、四十三收尾广播计数仍 48、四十四收尾广播计数仍 47、四十五收尾广播计数仍 46、四十六收尾广播计数仍 45、四十七收尾广播计数仍 44、四十八收尾广播计数仍 43、四十九收尾广播计数仍 42、五十收尾广播计数仍 41、五十一收尾广播计数仍 40、五十二收尾广播计数仍 39、五十三收尾广播计数仍 38、五十四收尾广播计数仍 37、五十五收尾广播计数仍 36、五十六收尾广播计数仍 35、五十七收尾广播计数仍 34、五十八收尾广播计数仍 33、五十九收尾广播计数仍 32、六十收尾广播计数仍 31、六十一收尾广播计数仍 30、六十二收尾广播计数仍 29、六十三收尾广播计数仍 28、六十四收尾广播计数仍 27、六十五收尾广播计数仍 26、六十六收尾广播计数仍 25、六十七收尾广播计数仍 24、六十八收尾广播计数仍 23、六十九收尾广播计数仍 22、七十收尾广播计数仍 21、七十一收尾广播计数仍 20、七十二收尾广播计数仍 19、七十三收尾广播计数仍 18、七十四收尾广播计数仍 17、七十五收尾广播计数仍 16、七十六收尾广播计数仍 15、七十七收尾广播计数仍 14、七十八收尾广播计数仍 13、七十九收尾广播计数仍 12、八十收尾广播计数仍 11、八十一收尾广播计数仍 10、八十二收尾广播计数仍 9、八十三收尾广播计数仍 8、八十四收尾广播计数仍 7、八十五收尾广播计数仍 6、八十六收尾广播计数仍 5、八十七收尾广播计数仍 4、八十八收尾广播计数仍 3、八十九收尾广播计数仍 2、九十收尾广播计数仍 1
     * 排队九十次复等、九十一收尾零保留
     * (last_unregistered=0), 九十三排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 九十三笔保留全在), 空闲九十二错 VM
     * 卸载不误清九十三注册, 终正确卸载一并注销九十三笔
     * 保留引用 (last_unregistered=93), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase167.md).
     * M1 phase168 OnUnload 等待期九十四排队 OnLoad 与九十三错 VM
     * 卸载九十二正确卸载交错宿主差分实证: 在飞非零九十二正确
     * OnUnload 等待期 (unloading 计数 92) 九十四并发
     * OnLoad 均排队不注册, 九十三个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 91、二收尾广播计数仍 90、三收尾广播计数仍 89、四收尾广播计数仍 88、五收尾广播计数仍 87、六收尾广播计数仍 86、七收尾广播计数仍 85、八收尾广播计数仍 84、九收尾广播计数仍 83、十收尾广播计数仍 82、十一收尾广播计数仍 81、十二收尾广播计数仍 80、十三收尾广播计数仍 79、十四收尾广播计数仍 78、十五收尾广播计数仍 77、十六收尾广播计数仍 76、十七收尾广播计数仍 75、十八收尾广播计数仍 74、十九收尾广播计数仍 73、二十收尾广播计数仍 72、二十一收尾广播计数仍 71、二十二收尾广播计数仍 70、二十三收尾广播计数仍 69、二十四收尾广播计数仍 68、二十五收尾广播计数仍 67、二十六收尾广播计数仍 66、二十七收尾广播计数仍 65、二十八收尾广播计数仍 64、二十九收尾广播计数仍 63、三十收尾广播计数仍 62、三十一收尾广播计数仍 61、三十二收尾广播计数仍 60、三十三收尾广播计数仍 59、三十四收尾广播计数仍 58、三十五收尾广播计数仍 57、三十六收尾广播计数仍 56、三十七收尾广播计数仍 55、三十八收尾广播计数仍 54、三十九收尾广播计数仍 53、四十收尾广播计数仍 52、四十一收尾广播计数仍 51、四十二收尾广播计数仍 50、四十三收尾广播计数仍 49、四十四收尾广播计数仍 48、四十五收尾广播计数仍 47、四十六收尾广播计数仍 46、四十七收尾广播计数仍 45、四十八收尾广播计数仍 44、四十九收尾广播计数仍 43、五十收尾广播计数仍 42、五十一收尾广播计数仍 41、五十二收尾广播计数仍 40、五十三收尾广播计数仍 39、五十四收尾广播计数仍 38、五十五收尾广播计数仍 37、五十六收尾广播计数仍 36、五十七收尾广播计数仍 35、五十八收尾广播计数仍 34、五十九收尾广播计数仍 33、六十收尾广播计数仍 32、六十一收尾广播计数仍 31、六十二收尾广播计数仍 30、六十三收尾广播计数仍 29、六十四收尾广播计数仍 28、六十五收尾广播计数仍 27、六十六收尾广播计数仍 26、六十七收尾广播计数仍 25、六十八收尾广播计数仍 24、六十九收尾广播计数仍 23、七十收尾广播计数仍 22、七十一收尾广播计数仍 21、七十二收尾广播计数仍 20、七十三收尾广播计数仍 19、七十四收尾广播计数仍 18、七十五收尾广播计数仍 17、七十六收尾广播计数仍 16、七十七收尾广播计数仍 15、七十八收尾广播计数仍 14、七十九收尾广播计数仍 13、八十收尾广播计数仍 12、八十一收尾广播计数仍 11、八十二收尾广播计数仍 10、八十三收尾广播计数仍 9、八十四收尾广播计数仍 8、八十五收尾广播计数仍 7、八十六收尾广播计数仍 6、八十七收尾广播计数仍 5、八十八收尾广播计数仍 4、八十九收尾广播计数仍 3、九十收尾广播计数仍 2、九十一收尾广播计数仍 1
     * 排队九十一次复等、九十二收尾零保留
     * (last_unregistered=0), 九十四排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 九十四笔保留全在), 空闲九十三错 VM
     * 卸载不误清九十四注册, 终正确卸载一并注销九十四笔
     * 保留引用 (last_unregistered=94), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase168.md).
     * M1 phase169 OnUnload 等待期九十五排队 OnLoad 与九十四错 VM
     * 卸载九十三正确卸载交错宿主差分实证: 在飞非零九十三正确
     * OnUnload 等待期 (unloading 计数 93) 九十五并发
     * OnLoad 均排队不注册, 九十四个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 92、二收尾广播计数仍 91、三收尾广播计数仍 90、四收尾广播计数仍 89、五收尾广播计数仍 88、六收尾广播计数仍 87、七收尾广播计数仍 86、八收尾广播计数仍 85、九收尾广播计数仍 84、十收尾广播计数仍 83、十一收尾广播计数仍 82、十二收尾广播计数仍 81、十三收尾广播计数仍 80、十四收尾广播计数仍 79、十五收尾广播计数仍 78、十六收尾广播计数仍 77、十七收尾广播计数仍 76、十八收尾广播计数仍 75、十九收尾广播计数仍 74、二十收尾广播计数仍 73、二十一收尾广播计数仍 72、二十二收尾广播计数仍 71、二十三收尾广播计数仍 70、二十四收尾广播计数仍 69、二十五收尾广播计数仍 68、二十六收尾广播计数仍 67、二十七收尾广播计数仍 66、二十八收尾广播计数仍 65、二十九收尾广播计数仍 64、三十收尾广播计数仍 63、三十一收尾广播计数仍 62、三十二收尾广播计数仍 61、三十三收尾广播计数仍 60、三十四收尾广播计数仍 59、三十五收尾广播计数仍 58、三十六收尾广播计数仍 57、三十七收尾广播计数仍 56、三十八收尾广播计数仍 55、三十九收尾广播计数仍 54、四十收尾广播计数仍 53、四十一收尾广播计数仍 52、四十二收尾广播计数仍 51、四十三收尾广播计数仍 50、四十四收尾广播计数仍 49、四十五收尾广播计数仍 48、四十六收尾广播计数仍 47、四十七收尾广播计数仍 46、四十八收尾广播计数仍 45、四十九收尾广播计数仍 44、五十收尾广播计数仍 43、五十一收尾广播计数仍 42、五十二收尾广播计数仍 41、五十三收尾广播计数仍 40、五十四收尾广播计数仍 39、五十五收尾广播计数仍 38、五十六收尾广播计数仍 37、五十七收尾广播计数仍 36、五十八收尾广播计数仍 35、五十九收尾广播计数仍 34、六十收尾广播计数仍 33、六十一收尾广播计数仍 32、六十二收尾广播计数仍 31、六十三收尾广播计数仍 30、六十四收尾广播计数仍 29、六十五收尾广播计数仍 28、六十六收尾广播计数仍 27、六十七收尾广播计数仍 26、六十八收尾广播计数仍 25、六十九收尾广播计数仍 24、七十收尾广播计数仍 23、七十一收尾广播计数仍 22、七十二收尾广播计数仍 21、七十三收尾广播计数仍 20、七十四收尾广播计数仍 19、七十五收尾广播计数仍 18、七十六收尾广播计数仍 17、七十七收尾广播计数仍 16、七十八收尾广播计数仍 15、七十九收尾广播计数仍 14、八十收尾广播计数仍 13、八十一收尾广播计数仍 12、八十二收尾广播计数仍 11、八十三收尾广播计数仍 10、八十四收尾广播计数仍 9、八十五收尾广播计数仍 8、八十六收尾广播计数仍 7、八十七收尾广播计数仍 6、八十八收尾广播计数仍 5、八十九收尾广播计数仍 4、九十收尾广播计数仍 3、九十一收尾广播计数仍 2、九十二收尾广播计数仍 1
     * 排队九十二次复等、九十三收尾零保留
     * (last_unregistered=0), 九十五排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 九十五笔保留全在), 空闲九十四错 VM
     * 卸载不误清九十五注册, 终正确卸载一并注销九十五笔
     * 保留引用 (last_unregistered=95), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase169.md).
     * M1 phase170 OnUnload 等待期九十六排队 OnLoad 与九十五错 VM
     * 卸载九十四正确卸载交错宿主差分实证: 在飞非零九十四正确
     * OnUnload 等待期 (unloading 计数 94) 九十六并发
     * OnLoad 均排队不注册, 九十五个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 93、二收尾广播计数仍 92、三收尾广播计数仍 91、四收尾广播计数仍 90、五收尾广播计数仍 89、六收尾广播计数仍 88、七收尾广播计数仍 87、八收尾广播计数仍 86、九收尾广播计数仍 85、十收尾广播计数仍 84、十一收尾广播计数仍 83、十二收尾广播计数仍 82、十三收尾广播计数仍 81、十四收尾广播计数仍 80、十五收尾广播计数仍 79、十六收尾广播计数仍 78、十七收尾广播计数仍 77、十八收尾广播计数仍 76、十九收尾广播计数仍 75、二十收尾广播计数仍 74、二十一收尾广播计数仍 73、二十二收尾广播计数仍 72、二十三收尾广播计数仍 71、二十四收尾广播计数仍 70、二十五收尾广播计数仍 69、二十六收尾广播计数仍 68、二十七收尾广播计数仍 67、二十八收尾广播计数仍 66、二十九收尾广播计数仍 65、三十收尾广播计数仍 64、三十一收尾广播计数仍 63、三十二收尾广播计数仍 62、三十三收尾广播计数仍 61、三十四收尾广播计数仍 60、三十五收尾广播计数仍 59、三十六收尾广播计数仍 58、三十七收尾广播计数仍 57、三十八收尾广播计数仍 56、三十九收尾广播计数仍 55、四十收尾广播计数仍 54、四十一收尾广播计数仍 53、四十二收尾广播计数仍 52、四十三收尾广播计数仍 51、四十四收尾广播计数仍 50、四十五收尾广播计数仍 49、四十六收尾广播计数仍 48、四十七收尾广播计数仍 47、四十八收尾广播计数仍 46、四十九收尾广播计数仍 45、五十收尾广播计数仍 44、五十一收尾广播计数仍 43、五十二收尾广播计数仍 42、五十三收尾广播计数仍 41、五十四收尾广播计数仍 40、五十五收尾广播计数仍 39、五十六收尾广播计数仍 38、五十七收尾广播计数仍 37、五十八收尾广播计数仍 36、五十九收尾广播计数仍 35、六十收尾广播计数仍 34、六十一收尾广播计数仍 33、六十二收尾广播计数仍 32、六十三收尾广播计数仍 31、六十四收尾广播计数仍 30、六十五收尾广播计数仍 29、六十六收尾广播计数仍 28、六十七收尾广播计数仍 27、六十八收尾广播计数仍 26、六十九收尾广播计数仍 25、七十收尾广播计数仍 24、七十一收尾广播计数仍 23、七十二收尾广播计数仍 22、七十三收尾广播计数仍 21、七十四收尾广播计数仍 20、七十五收尾广播计数仍 19、七十六收尾广播计数仍 18、七十七收尾广播计数仍 17、七十八收尾广播计数仍 16、七十九收尾广播计数仍 15、八十收尾广播计数仍 14、八十一收尾广播计数仍 13、八十二收尾广播计数仍 12、八十三收尾广播计数仍 11、八十四收尾广播计数仍 10、八十五收尾广播计数仍 9、八十六收尾广播计数仍 8、八十七收尾广播计数仍 7、八十八收尾广播计数仍 6、八十九收尾广播计数仍 5、九十收尾广播计数仍 4、九十一收尾广播计数仍 3、九十二收尾广播计数仍 2、九十三收尾广播计数仍 1
     * 排队九十三次复等、九十四收尾零保留
     * (last_unregistered=0), 九十六排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 九十六笔保留全在), 空闲九十五错 VM
     * 卸载不误清九十六注册, 终正确卸载一并注销九十六笔
     * 保留引用 (last_unregistered=96), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase170.md).
     * M1 phase171 OnUnload 等待期九十七排队 OnLoad 与九十六错 VM
     * 卸载九十五正确卸载交错宿主差分实证: 在飞非零九十五正确
     * OnUnload 等待期 (unloading 计数 95) 九十七并发
     * OnLoad 均排队不注册, 九十六个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 94、二收尾广播计数仍 93、三收尾广播计数仍 92、四收尾广播计数仍 91、五收尾广播计数仍 90、六收尾广播计数仍 89、七收尾广播计数仍 88、八收尾广播计数仍 87、九收尾广播计数仍 86、十收尾广播计数仍 85、十一收尾广播计数仍 84、十二收尾广播计数仍 83、十三收尾广播计数仍 82、十四收尾广播计数仍 81、十五收尾广播计数仍 80、十六收尾广播计数仍 79、十七收尾广播计数仍 78、十八收尾广播计数仍 77、十九收尾广播计数仍 76、二十收尾广播计数仍 75、二十一收尾广播计数仍 74、二十二收尾广播计数仍 73、二十三收尾广播计数仍 72、二十四收尾广播计数仍 71、二十五收尾广播计数仍 70、二十六收尾广播计数仍 69、二十七收尾广播计数仍 68、二十八收尾广播计数仍 67、二十九收尾广播计数仍 66、三十收尾广播计数仍 65、三十一收尾广播计数仍 64、三十二收尾广播计数仍 63、三十三收尾广播计数仍 62、三十四收尾广播计数仍 61、三十五收尾广播计数仍 60、三十六收尾广播计数仍 59、三十七收尾广播计数仍 58、三十八收尾广播计数仍 57、三十九收尾广播计数仍 56、四十收尾广播计数仍 55、四十一收尾广播计数仍 54、四十二收尾广播计数仍 53、四十三收尾广播计数仍 52、四十四收尾广播计数仍 51、四十五收尾广播计数仍 50、四十六收尾广播计数仍 49、四十七收尾广播计数仍 48、四十八收尾广播计数仍 47、四十九收尾广播计数仍 46、五十收尾广播计数仍 45、五十一收尾广播计数仍 44、五十二收尾广播计数仍 43、五十三收尾广播计数仍 42、五十四收尾广播计数仍 41、五十五收尾广播计数仍 40、五十六收尾广播计数仍 39、五十七收尾广播计数仍 38、五十八收尾广播计数仍 37、五十九收尾广播计数仍 36、六十收尾广播计数仍 35、六十一收尾广播计数仍 34、六十二收尾广播计数仍 33、六十三收尾广播计数仍 32、六十四收尾广播计数仍 31、六十五收尾广播计数仍 30、六十六收尾广播计数仍 29、六十七收尾广播计数仍 28、六十八收尾广播计数仍 27、六十九收尾广播计数仍 26、七十收尾广播计数仍 25、七十一收尾广播计数仍 24、七十二收尾广播计数仍 23、七十三收尾广播计数仍 22、七十四收尾广播计数仍 21、七十五收尾广播计数仍 20、七十六收尾广播计数仍 19、七十七收尾广播计数仍 18、七十八收尾广播计数仍 17、七十九收尾广播计数仍 16、八十收尾广播计数仍 15、八十一收尾广播计数仍 14、八十二收尾广播计数仍 13、八十三收尾广播计数仍 12、八十四收尾广播计数仍 11、八十五收尾广播计数仍 10、八十六收尾广播计数仍 9、八十七收尾广播计数仍 8、八十八收尾广播计数仍 7、八十九收尾广播计数仍 6、九十收尾广播计数仍 5、九十一收尾广播计数仍 4、九十二收尾广播计数仍 3、九十三收尾广播计数仍 2、九十四收尾广播计数仍 1
     * 排队九十四次复等、九十五收尾零保留
     * (last_unregistered=0), 九十七排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 九十七笔保留全在), 空闲九十六错 VM
     * 卸载不误清九十七注册, 终正确卸载一并注销九十七笔
     * 保留引用 (last_unregistered=97), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase171.md).
     * M1 phase172 OnUnload 等待期九十八排队 OnLoad 与九十七错 VM
     * 卸载九十六正确卸载交错宿主差分实证: 在飞非零九十六正确
     * OnUnload 等待期 (unloading 计数 96) 九十八并发
     * OnLoad 均排队不注册, 九十七个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 95、二收尾广播计数仍 94、三收尾广播计数仍 93、四收尾广播计数仍 92、五收尾广播计数仍 91、六收尾广播计数仍 90、七收尾广播计数仍 89、八收尾广播计数仍 88、九收尾广播计数仍 87、十收尾广播计数仍 86、十一收尾广播计数仍 85、十二收尾广播计数仍 84、十三收尾广播计数仍 83、十四收尾广播计数仍 82、十五收尾广播计数仍 81、十六收尾广播计数仍 80、十七收尾广播计数仍 79、十八收尾广播计数仍 78、十九收尾广播计数仍 77、二十收尾广播计数仍 76、二十一收尾广播计数仍 75、二十二收尾广播计数仍 74、二十三收尾广播计数仍 73、二十四收尾广播计数仍 72、二十五收尾广播计数仍 71、二十六收尾广播计数仍 70、二十七收尾广播计数仍 69、二十八收尾广播计数仍 68、二十九收尾广播计数仍 67、三十收尾广播计数仍 66、三十一收尾广播计数仍 65、三十二收尾广播计数仍 64、三十三收尾广播计数仍 63、三十四收尾广播计数仍 62、三十五收尾广播计数仍 61、三十六收尾广播计数仍 60、三十七收尾广播计数仍 59、三十八收尾广播计数仍 58、三十九收尾广播计数仍 57、四十收尾广播计数仍 56、四十一收尾广播计数仍 55、四十二收尾广播计数仍 54、四十三收尾广播计数仍 53、四十四收尾广播计数仍 52、四十五收尾广播计数仍 51、四十六收尾广播计数仍 50、四十七收尾广播计数仍 49、四十八收尾广播计数仍 48、四十九收尾广播计数仍 47、五十收尾广播计数仍 46、五十一收尾广播计数仍 45、五十二收尾广播计数仍 44、五十三收尾广播计数仍 43、五十四收尾广播计数仍 42、五十五收尾广播计数仍 41、五十六收尾广播计数仍 40、五十七收尾广播计数仍 39、五十八收尾广播计数仍 38、五十九收尾广播计数仍 37、六十收尾广播计数仍 36、六十一收尾广播计数仍 35、六十二收尾广播计数仍 34、六十三收尾广播计数仍 33、六十四收尾广播计数仍 32、六十五收尾广播计数仍 31、六十六收尾广播计数仍 30、六十七收尾广播计数仍 29、六十八收尾广播计数仍 28、六十九收尾广播计数仍 27、七十收尾广播计数仍 26、七十一收尾广播计数仍 25、七十二收尾广播计数仍 24、七十三收尾广播计数仍 23、七十四收尾广播计数仍 22、七十五收尾广播计数仍 21、七十六收尾广播计数仍 20、七十七收尾广播计数仍 19、七十八收尾广播计数仍 18、七十九收尾广播计数仍 17、八十收尾广播计数仍 16、八十一收尾广播计数仍 15、八十二收尾广播计数仍 14、八十三收尾广播计数仍 13、八十四收尾广播计数仍 12、八十五收尾广播计数仍 11、八十六收尾广播计数仍 10、八十七收尾广播计数仍 9、八十八收尾广播计数仍 8、八十九收尾广播计数仍 7、九十收尾广播计数仍 6、九十一收尾广播计数仍 5、九十二收尾广播计数仍 4、九十三收尾广播计数仍 3、九十四收尾广播计数仍 2、九十五收尾广播计数仍 1
     * 排队九十五次复等、九十六收尾零保留
     * (last_unregistered=0), 九十八排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 九十八笔保留全在), 空闲九十七错 VM
     * 卸载不误清九十八注册, 终正确卸载一并注销九十八笔
     * 保留引用 (last_unregistered=98), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase172.md).
     * M1 phase173 OnUnload 等待期九十九排队 OnLoad 与九十八错 VM
     * 卸载九十七正确卸载交错宿主差分实证: 在飞非零九十七正确
     * OnUnload 等待期 (unloading 计数 97) 九十九并发
     * OnLoad 均排队不注册, 九十八个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 96、二收尾广播计数仍 95、三收尾广播计数仍 94、四收尾广播计数仍 93、五收尾广播计数仍 92、六收尾广播计数仍 91、七收尾广播计数仍 90、八收尾广播计数仍 89、九收尾广播计数仍 88、十收尾广播计数仍 87、十一收尾广播计数仍 86、十二收尾广播计数仍 85、十三收尾广播计数仍 84、十四收尾广播计数仍 83、十五收尾广播计数仍 82、十六收尾广播计数仍 81、十七收尾广播计数仍 80、十八收尾广播计数仍 79、十九收尾广播计数仍 78、二十收尾广播计数仍 77、二十一收尾广播计数仍 76、二十二收尾广播计数仍 75、二十三收尾广播计数仍 74、二十四收尾广播计数仍 73、二十五收尾广播计数仍 72、二十六收尾广播计数仍 71、二十七收尾广播计数仍 70、二十八收尾广播计数仍 69、二十九收尾广播计数仍 68、三十收尾广播计数仍 67、三十一收尾广播计数仍 66、三十二收尾广播计数仍 65、三十三收尾广播计数仍 64、三十四收尾广播计数仍 63、三十五收尾广播计数仍 62、三十六收尾广播计数仍 61、三十七收尾广播计数仍 60、三十八收尾广播计数仍 59、三十九收尾广播计数仍 58、四十收尾广播计数仍 57、四十一收尾广播计数仍 56、四十二收尾广播计数仍 55、四十三收尾广播计数仍 54、四十四收尾广播计数仍 53、四十五收尾广播计数仍 52、四十六收尾广播计数仍 51、四十七收尾广播计数仍 50、四十八收尾广播计数仍 49、四十九收尾广播计数仍 48、五十收尾广播计数仍 47、五十一收尾广播计数仍 46、五十二收尾广播计数仍 45、五十三收尾广播计数仍 44、五十四收尾广播计数仍 43、五十五收尾广播计数仍 42、五十六收尾广播计数仍 41、五十七收尾广播计数仍 40、五十八收尾广播计数仍 39、五十九收尾广播计数仍 38、六十收尾广播计数仍 37、六十一收尾广播计数仍 36、六十二收尾广播计数仍 35、六十三收尾广播计数仍 34、六十四收尾广播计数仍 33、六十五收尾广播计数仍 32、六十六收尾广播计数仍 31、六十七收尾广播计数仍 30、六十八收尾广播计数仍 29、六十九收尾广播计数仍 28、七十收尾广播计数仍 27、七十一收尾广播计数仍 26、七十二收尾广播计数仍 25、七十三收尾广播计数仍 24、七十四收尾广播计数仍 23、七十五收尾广播计数仍 22、七十六收尾广播计数仍 21、七十七收尾广播计数仍 20、七十八收尾广播计数仍 19、七十九收尾广播计数仍 18、八十收尾广播计数仍 17、八十一收尾广播计数仍 16、八十二收尾广播计数仍 15、八十三收尾广播计数仍 14、八十四收尾广播计数仍 13、八十五收尾广播计数仍 12、八十六收尾广播计数仍 11、八十七收尾广播计数仍 10、八十八收尾广播计数仍 9、八十九收尾广播计数仍 8、九十收尾广播计数仍 7、九十一收尾广播计数仍 6、九十二收尾广播计数仍 5、九十三收尾广播计数仍 4、九十四收尾广播计数仍 3、九十五收尾广播计数仍 2、九十六收尾广播计数仍 1
     * 排队九十六次复等、九十七收尾零保留
     * (last_unregistered=0), 九十九排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 九十九笔保留全在), 空闲九十八错 VM
     * 卸载不误清九十九注册, 终正确卸载一并注销九十九笔
     * 保留引用 (last_unregistered=99), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase173.md).
     * M1 phase174 OnUnload 等待期一百排队 OnLoad 与九十九错 VM
     * 卸载九十八正确卸载交错宿主差分实证: 在飞非零九十八正确
     * OnUnload 等待期 (unloading 计数 98) 一百并发
     * OnLoad 均排队不注册, 九十九个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 97、二收尾广播计数仍 96、三收尾广播计数仍 95、四收尾广播计数仍 94、五收尾广播计数仍 93、六收尾广播计数仍 92、七收尾广播计数仍 91、八收尾广播计数仍 90、九收尾广播计数仍 89、十收尾广播计数仍 88、十一收尾广播计数仍 87、十二收尾广播计数仍 86、十三收尾广播计数仍 85、十四收尾广播计数仍 84、十五收尾广播计数仍 83、十六收尾广播计数仍 82、十七收尾广播计数仍 81、十八收尾广播计数仍 80、十九收尾广播计数仍 79、二十收尾广播计数仍 78、二十一收尾广播计数仍 77、二十二收尾广播计数仍 76、二十三收尾广播计数仍 75、二十四收尾广播计数仍 74、二十五收尾广播计数仍 73、二十六收尾广播计数仍 72、二十七收尾广播计数仍 71、二十八收尾广播计数仍 70、二十九收尾广播计数仍 69、三十收尾广播计数仍 68、三十一收尾广播计数仍 67、三十二收尾广播计数仍 66、三十三收尾广播计数仍 65、三十四收尾广播计数仍 64、三十五收尾广播计数仍 63、三十六收尾广播计数仍 62、三十七收尾广播计数仍 61、三十八收尾广播计数仍 60、三十九收尾广播计数仍 59、四十收尾广播计数仍 58、四十一收尾广播计数仍 57、四十二收尾广播计数仍 56、四十三收尾广播计数仍 55、四十四收尾广播计数仍 54、四十五收尾广播计数仍 53、四十六收尾广播计数仍 52、四十七收尾广播计数仍 51、四十八收尾广播计数仍 50、四十九收尾广播计数仍 49、五十收尾广播计数仍 48、五十一收尾广播计数仍 47、五十二收尾广播计数仍 46、五十三收尾广播计数仍 45、五十四收尾广播计数仍 44、五十五收尾广播计数仍 43、五十六收尾广播计数仍 42、五十七收尾广播计数仍 41、五十八收尾广播计数仍 40、五十九收尾广播计数仍 39、六十收尾广播计数仍 38、六十一收尾广播计数仍 37、六十二收尾广播计数仍 36、六十三收尾广播计数仍 35、六十四收尾广播计数仍 34、六十五收尾广播计数仍 33、六十六收尾广播计数仍 32、六十七收尾广播计数仍 31、六十八收尾广播计数仍 30、六十九收尾广播计数仍 29、七十收尾广播计数仍 28、七十一收尾广播计数仍 27、七十二收尾广播计数仍 26、七十三收尾广播计数仍 25、七十四收尾广播计数仍 24、七十五收尾广播计数仍 23、七十六收尾广播计数仍 22、七十七收尾广播计数仍 21、七十八收尾广播计数仍 20、七十九收尾广播计数仍 19、八十收尾广播计数仍 18、八十一收尾广播计数仍 17、八十二收尾广播计数仍 16、八十三收尾广播计数仍 15、八十四收尾广播计数仍 14、八十五收尾广播计数仍 13、八十六收尾广播计数仍 12、八十七收尾广播计数仍 11、八十八收尾广播计数仍 10、八十九收尾广播计数仍 9、九十收尾广播计数仍 8、九十一收尾广播计数仍 7、九十二收尾广播计数仍 6、九十三收尾广播计数仍 5、九十四收尾广播计数仍 4、九十五收尾广播计数仍 3、九十六收尾广播计数仍 2、九十七收尾广播计数仍 1
     * 排队九十七次复等、九十八收尾零保留
     * (last_unregistered=0), 一百排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 一百笔保留全在), 空闲九十九错 VM
     * 卸载不误清一百注册, 终正确卸载一并注销一百笔
     * 保留引用 (last_unregistered=100), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase174.md).
     * M1 phase175 OnUnload 等待期一百零一排队 OnLoad 与一百错 VM
     * 卸载九十九正确卸载交错宿主差分实证: 在飞非零九十九正确
     * OnUnload 等待期 (unloading 计数 99) 一百零一并发
     * OnLoad 均排队不注册, 一百个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 98、二收尾广播计数仍 97、三收尾广播计数仍 96、四收尾广播计数仍 95、五收尾广播计数仍 94、六收尾广播计数仍 93、七收尾广播计数仍 92、八收尾广播计数仍 91、九收尾广播计数仍 90、十收尾广播计数仍 89、十一收尾广播计数仍 88、十二收尾广播计数仍 87、十三收尾广播计数仍 86、十四收尾广播计数仍 85、十五收尾广播计数仍 84、十六收尾广播计数仍 83、十七收尾广播计数仍 82、十八收尾广播计数仍 81、十九收尾广播计数仍 80、二十收尾广播计数仍 79、二十一收尾广播计数仍 78、二十二收尾广播计数仍 77、二十三收尾广播计数仍 76、二十四收尾广播计数仍 75、二十五收尾广播计数仍 74、二十六收尾广播计数仍 73、二十七收尾广播计数仍 72、二十八收尾广播计数仍 71、二十九收尾广播计数仍 70、三十收尾广播计数仍 69、三十一收尾广播计数仍 68、三十二收尾广播计数仍 67、三十三收尾广播计数仍 66、三十四收尾广播计数仍 65、三十五收尾广播计数仍 64、三十六收尾广播计数仍 63、三十七收尾广播计数仍 62、三十八收尾广播计数仍 61、三十九收尾广播计数仍 60、四十收尾广播计数仍 59、四十一收尾广播计数仍 58、四十二收尾广播计数仍 57、四十三收尾广播计数仍 56、四十四收尾广播计数仍 55、四十五收尾广播计数仍 54、四十六收尾广播计数仍 53、四十七收尾广播计数仍 52、四十八收尾广播计数仍 51、四十九收尾广播计数仍 50、五十收尾广播计数仍 49、五十一收尾广播计数仍 48、五十二收尾广播计数仍 47、五十三收尾广播计数仍 46、五十四收尾广播计数仍 45、五十五收尾广播计数仍 44、五十六收尾广播计数仍 43、五十七收尾广播计数仍 42、五十八收尾广播计数仍 41、五十九收尾广播计数仍 40、六十收尾广播计数仍 39、六十一收尾广播计数仍 38、六十二收尾广播计数仍 37、六十三收尾广播计数仍 36、六十四收尾广播计数仍 35、六十五收尾广播计数仍 34、六十六收尾广播计数仍 33、六十七收尾广播计数仍 32、六十八收尾广播计数仍 31、六十九收尾广播计数仍 30、七十收尾广播计数仍 29、七十一收尾广播计数仍 28、七十二收尾广播计数仍 27、七十三收尾广播计数仍 26、七十四收尾广播计数仍 25、七十五收尾广播计数仍 24、七十六收尾广播计数仍 23、七十七收尾广播计数仍 22、七十八收尾广播计数仍 21、七十九收尾广播计数仍 20、八十收尾广播计数仍 19、八十一收尾广播计数仍 18、八十二收尾广播计数仍 17、八十三收尾广播计数仍 16、八十四收尾广播计数仍 15、八十五收尾广播计数仍 14、八十六收尾广播计数仍 13、八十七收尾广播计数仍 12、八十八收尾广播计数仍 11、八十九收尾广播计数仍 10、九十收尾广播计数仍 9、九十一收尾广播计数仍 8、九十二收尾广播计数仍 7、九十三收尾广播计数仍 6、九十四收尾广播计数仍 5、九十五收尾广播计数仍 4、九十六收尾广播计数仍 3、九十七收尾广播计数仍 2、九十八收尾广播计数仍 1
     * 排队九十八次复等、九十九收尾零保留
     * (last_unregistered=0), 一百零一排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 一百零一笔保留全在), 空闲一百错 VM
     * 卸载不误清一百零一注册, 终正确卸载一并注销一百零一笔
     * 保留引用 (last_unregistered=101), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase175.md).
     * M1 phase176 OnUnload 等待期一百零二排队 OnLoad 与一百零一错 VM
     * 卸载一百正确卸载交错宿主差分实证: 在飞非零一百正确
     * OnUnload 等待期 (unloading 计数 100) 一百零二并发
     * OnLoad 均排队不注册, 一百零一个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 99、二收尾广播计数仍 98、三收尾广播计数仍 97、四收尾广播计数仍 96、五收尾广播计数仍 95、六收尾广播计数仍 94、七收尾广播计数仍 93、八收尾广播计数仍 92、九收尾广播计数仍 91、十收尾广播计数仍 90、十一收尾广播计数仍 89、十二收尾广播计数仍 88、十三收尾广播计数仍 87、十四收尾广播计数仍 86、十五收尾广播计数仍 85、十六收尾广播计数仍 84、十七收尾广播计数仍 83、十八收尾广播计数仍 82、十九收尾广播计数仍 81、二十收尾广播计数仍 80、二十一收尾广播计数仍 79、二十二收尾广播计数仍 78、二十三收尾广播计数仍 77、二十四收尾广播计数仍 76、二十五收尾广播计数仍 75、二十六收尾广播计数仍 74、二十七收尾广播计数仍 73、二十八收尾广播计数仍 72、二十九收尾广播计数仍 71、三十收尾广播计数仍 70、三十一收尾广播计数仍 69、三十二收尾广播计数仍 68、三十三收尾广播计数仍 67、三十四收尾广播计数仍 66、三十五收尾广播计数仍 65、三十六收尾广播计数仍 64、三十七收尾广播计数仍 63、三十八收尾广播计数仍 62、三十九收尾广播计数仍 61、四十收尾广播计数仍 60、四十一收尾广播计数仍 59、四十二收尾广播计数仍 58、四十三收尾广播计数仍 57、四十四收尾广播计数仍 56、四十五收尾广播计数仍 55、四十六收尾广播计数仍 54、四十七收尾广播计数仍 53、四十八收尾广播计数仍 52、四十九收尾广播计数仍 51、五十收尾广播计数仍 50、五十一收尾广播计数仍 49、五十二收尾广播计数仍 48、五十三收尾广播计数仍 47、五十四收尾广播计数仍 46、五十五收尾广播计数仍 45、五十六收尾广播计数仍 44、五十七收尾广播计数仍 43、五十八收尾广播计数仍 42、五十九收尾广播计数仍 41、六十收尾广播计数仍 40、六十一收尾广播计数仍 39、六十二收尾广播计数仍 38、六十三收尾广播计数仍 37、六十四收尾广播计数仍 36、六十五收尾广播计数仍 35、六十六收尾广播计数仍 34、六十七收尾广播计数仍 33、六十八收尾广播计数仍 32、六十九收尾广播计数仍 31、七十收尾广播计数仍 30、七十一收尾广播计数仍 29、七十二收尾广播计数仍 28、七十三收尾广播计数仍 27、七十四收尾广播计数仍 26、七十五收尾广播计数仍 25、七十六收尾广播计数仍 24、七十七收尾广播计数仍 23、七十八收尾广播计数仍 22、七十九收尾广播计数仍 21、八十收尾广播计数仍 20、八十一收尾广播计数仍 19、八十二收尾广播计数仍 18、八十三收尾广播计数仍 17、八十四收尾广播计数仍 16、八十五收尾广播计数仍 15、八十六收尾广播计数仍 14、八十七收尾广播计数仍 13、八十八收尾广播计数仍 12、八十九收尾广播计数仍 11、九十收尾广播计数仍 10、九十一收尾广播计数仍 9、九十二收尾广播计数仍 8、九十三收尾广播计数仍 7、九十四收尾广播计数仍 6、九十五收尾广播计数仍 5、九十六收尾广播计数仍 4、九十七收尾广播计数仍 3、九十八收尾广播计数仍 2、九十九收尾广播计数仍 1
     * 排队九十九次复等、一百收尾零保留
     * (last_unregistered=0), 一百零二排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 一百零二笔保留全在), 空闲一百零一错 VM
     * 卸载不误清一百零二注册, 终正确卸载一并注销一百零二笔
     * 保留引用 (last_unregistered=102), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase176.md).
     * M1 phase177 OnUnload 等待期一百零三排队 OnLoad 与一百零二错 VM
     * 卸载一百零一正确卸载交错宿主差分实证: 在飞非零一百零一正确
     * OnUnload 等待期 (unloading 计数 101) 一百零三并发
     * OnLoad 均排队不注册, 一百零二个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 100、二收尾广播计数仍 99、三收尾广播计数仍 98、四收尾广播计数仍 97、五收尾广播计数仍 96、六收尾广播计数仍 95、七收尾广播计数仍 94、八收尾广播计数仍 93、九收尾广播计数仍 92、十收尾广播计数仍 91、十一收尾广播计数仍 90、十二收尾广播计数仍 89、十三收尾广播计数仍 88、十四收尾广播计数仍 87、十五收尾广播计数仍 86、十六收尾广播计数仍 85、十七收尾广播计数仍 84、十八收尾广播计数仍 83、十九收尾广播计数仍 82、二十收尾广播计数仍 81、二十一收尾广播计数仍 80、二十二收尾广播计数仍 79、二十三收尾广播计数仍 78、二十四收尾广播计数仍 77、二十五收尾广播计数仍 76、二十六收尾广播计数仍 75、二十七收尾广播计数仍 74、二十八收尾广播计数仍 73、二十九收尾广播计数仍 72、三十收尾广播计数仍 71、三十一收尾广播计数仍 70、三十二收尾广播计数仍 69、三十三收尾广播计数仍 68、三十四收尾广播计数仍 67、三十五收尾广播计数仍 66、三十六收尾广播计数仍 65、三十七收尾广播计数仍 64、三十八收尾广播计数仍 63、三十九收尾广播计数仍 62、四十收尾广播计数仍 61、四十一收尾广播计数仍 60、四十二收尾广播计数仍 59、四十三收尾广播计数仍 58、四十四收尾广播计数仍 57、四十五收尾广播计数仍 56、四十六收尾广播计数仍 55、四十七收尾广播计数仍 54、四十八收尾广播计数仍 53、四十九收尾广播计数仍 52、五十收尾广播计数仍 51、五十一收尾广播计数仍 50、五十二收尾广播计数仍 49、五十三收尾广播计数仍 48、五十四收尾广播计数仍 47、五十五收尾广播计数仍 46、五十六收尾广播计数仍 45、五十七收尾广播计数仍 44、五十八收尾广播计数仍 43、五十九收尾广播计数仍 42、六十收尾广播计数仍 41、六十一收尾广播计数仍 40、六十二收尾广播计数仍 39、六十三收尾广播计数仍 38、六十四收尾广播计数仍 37、六十五收尾广播计数仍 36、六十六收尾广播计数仍 35、六十七收尾广播计数仍 34、六十八收尾广播计数仍 33、六十九收尾广播计数仍 32、七十收尾广播计数仍 31、七十一收尾广播计数仍 30、七十二收尾广播计数仍 29、七十三收尾广播计数仍 28、七十四收尾广播计数仍 27、七十五收尾广播计数仍 26、七十六收尾广播计数仍 25、七十七收尾广播计数仍 24、七十八收尾广播计数仍 23、七十九收尾广播计数仍 22、八十收尾广播计数仍 21、八十一收尾广播计数仍 20、八十二收尾广播计数仍 19、八十三收尾广播计数仍 18、八十四收尾广播计数仍 17、八十五收尾广播计数仍 16、八十六收尾广播计数仍 15、八十七收尾广播计数仍 14、八十八收尾广播计数仍 13、八十九收尾广播计数仍 12、九十收尾广播计数仍 11、九十一收尾广播计数仍 10、九十二收尾广播计数仍 9、九十三收尾广播计数仍 8、九十四收尾广播计数仍 7、九十五收尾广播计数仍 6、九十六收尾广播计数仍 5、九十七收尾广播计数仍 4、九十八收尾广播计数仍 3、九十九收尾广播计数仍 2、一百收尾广播计数仍 1
     * 排队一百次复等、一百零一收尾零保留
     * (last_unregistered=0), 一百零三排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 一百零三笔保留全在), 空闲一百零二错 VM
     * 卸载不误清一百零三注册, 终正确卸载一并注销一百零三笔
     * 保留引用 (last_unregistered=103), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase177.md).
     * M1 phase178 OnUnload 等待期一百零四排队 OnLoad 与一百零三错 VM
     * 卸载一百零二正确卸载交错宿主差分实证: 在飞非零一百零二正确
     * OnUnload 等待期 (unloading 计数 102) 一百零四并发
     * OnLoad 均排队不注册, 一百零三个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 101、二收尾广播计数仍 100、三收尾广播计数仍 99、四收尾广播计数仍 98、五收尾广播计数仍 97、六收尾广播计数仍 96、七收尾广播计数仍 95、八收尾广播计数仍 94、九收尾广播计数仍 93、十收尾广播计数仍 92、十一收尾广播计数仍 91、十二收尾广播计数仍 90、十三收尾广播计数仍 89、十四收尾广播计数仍 88、十五收尾广播计数仍 87、十六收尾广播计数仍 86、十七收尾广播计数仍 85、十八收尾广播计数仍 84、十九收尾广播计数仍 83、二十收尾广播计数仍 82、二十一收尾广播计数仍 81、二十二收尾广播计数仍 80、二十三收尾广播计数仍 79、二十四收尾广播计数仍 78、二十五收尾广播计数仍 77、二十六收尾广播计数仍 76、二十七收尾广播计数仍 75、二十八收尾广播计数仍 74、二十九收尾广播计数仍 73、三十收尾广播计数仍 72、三十一收尾广播计数仍 71、三十二收尾广播计数仍 70、三十三收尾广播计数仍 69、三十四收尾广播计数仍 68、三十五收尾广播计数仍 67、三十六收尾广播计数仍 66、三十七收尾广播计数仍 65、三十八收尾广播计数仍 64、三十九收尾广播计数仍 63、四十收尾广播计数仍 62、四十一收尾广播计数仍 61、四十二收尾广播计数仍 60、四十三收尾广播计数仍 59、四十四收尾广播计数仍 58、四十五收尾广播计数仍 57、四十六收尾广播计数仍 56、四十七收尾广播计数仍 55、四十八收尾广播计数仍 54、四十九收尾广播计数仍 53、五十收尾广播计数仍 52、五十一收尾广播计数仍 51、五十二收尾广播计数仍 50、五十三收尾广播计数仍 49、五十四收尾广播计数仍 48、五十五收尾广播计数仍 47、五十六收尾广播计数仍 46、五十七收尾广播计数仍 45、五十八收尾广播计数仍 44、五十九收尾广播计数仍 43、六十收尾广播计数仍 42、六十一收尾广播计数仍 41、六十二收尾广播计数仍 40、六十三收尾广播计数仍 39、六十四收尾广播计数仍 38、六十五收尾广播计数仍 37、六十六收尾广播计数仍 36、六十七收尾广播计数仍 35、六十八收尾广播计数仍 34、六十九收尾广播计数仍 33、七十收尾广播计数仍 32、七十一收尾广播计数仍 31、七十二收尾广播计数仍 30、七十三收尾广播计数仍 29、七十四收尾广播计数仍 28、七十五收尾广播计数仍 27、七十六收尾广播计数仍 26、七十七收尾广播计数仍 25、七十八收尾广播计数仍 24、七十九收尾广播计数仍 23、八十收尾广播计数仍 22、八十一收尾广播计数仍 21、八十二收尾广播计数仍 20、八十三收尾广播计数仍 19、八十四收尾广播计数仍 18、八十五收尾广播计数仍 17、八十六收尾广播计数仍 16、八十七收尾广播计数仍 15、八十八收尾广播计数仍 14、八十九收尾广播计数仍 13、九十收尾广播计数仍 12、九十一收尾广播计数仍 11、九十二收尾广播计数仍 10、九十三收尾广播计数仍 9、九十四收尾广播计数仍 8、九十五收尾广播计数仍 7、九十六收尾广播计数仍 6、九十七收尾广播计数仍 5、九十八收尾广播计数仍 4、九十九收尾广播计数仍 3、一百收尾广播计数仍 2、一百零一收尾广播计数仍 1
     * 排队一百零一次复等、一百零二收尾零保留
     * (last_unregistered=0), 一百零四排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 一百零四笔保留全在), 空闲一百零三错 VM
     * 卸载不误清一百零四注册, 终正确卸载一并注销一百零四笔
     * 保留引用 (last_unregistered=104), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase178.md).
     * M1 phase179 OnUnload 等待期一百零五排队 OnLoad 与一百零四错 VM
     * 卸载一百零三正确卸载交错宿主差分实证: 在飞非零一百零三正确
     * OnUnload 等待期 (unloading 计数 103) 一百零五并发
     * OnLoad 均排队不注册, 一百零四个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 102、二收尾广播计数仍 101、三收尾广播计数仍 100、四收尾广播计数仍 99、五收尾广播计数仍 98、六收尾广播计数仍 97、七收尾广播计数仍 96、八收尾广播计数仍 95、九收尾广播计数仍 94、十收尾广播计数仍 93、十一收尾广播计数仍 92、十二收尾广播计数仍 91、十三收尾广播计数仍 90、十四收尾广播计数仍 89、十五收尾广播计数仍 88、十六收尾广播计数仍 87、十七收尾广播计数仍 86、十八收尾广播计数仍 85、十九收尾广播计数仍 84、二十收尾广播计数仍 83、二十一收尾广播计数仍 82、二十二收尾广播计数仍 81、二十三收尾广播计数仍 80、二十四收尾广播计数仍 79、二十五收尾广播计数仍 78、二十六收尾广播计数仍 77、二十七收尾广播计数仍 76、二十八收尾广播计数仍 75、二十九收尾广播计数仍 74、三十收尾广播计数仍 73、三十一收尾广播计数仍 72、三十二收尾广播计数仍 71、三十三收尾广播计数仍 70、三十四收尾广播计数仍 69、三十五收尾广播计数仍 68、三十六收尾广播计数仍 67、三十七收尾广播计数仍 66、三十八收尾广播计数仍 65、三十九收尾广播计数仍 64、四十收尾广播计数仍 63、四十一收尾广播计数仍 62、四十二收尾广播计数仍 61、四十三收尾广播计数仍 60、四十四收尾广播计数仍 59、四十五收尾广播计数仍 58、四十六收尾广播计数仍 57、四十七收尾广播计数仍 56、四十八收尾广播计数仍 55、四十九收尾广播计数仍 54、五十收尾广播计数仍 53、五十一收尾广播计数仍 52、五十二收尾广播计数仍 51、五十三收尾广播计数仍 50、五十四收尾广播计数仍 49、五十五收尾广播计数仍 48、五十六收尾广播计数仍 47、五十七收尾广播计数仍 46、五十八收尾广播计数仍 45、五十九收尾广播计数仍 44、六十收尾广播计数仍 43、六十一收尾广播计数仍 42、六十二收尾广播计数仍 41、六十三收尾广播计数仍 40、六十四收尾广播计数仍 39、六十五收尾广播计数仍 38、六十六收尾广播计数仍 37、六十七收尾广播计数仍 36、六十八收尾广播计数仍 35、六十九收尾广播计数仍 34、七十收尾广播计数仍 33、七十一收尾广播计数仍 32、七十二收尾广播计数仍 31、七十三收尾广播计数仍 30、七十四收尾广播计数仍 29、七十五收尾广播计数仍 28、七十六收尾广播计数仍 27、七十七收尾广播计数仍 26、七十八收尾广播计数仍 25、七十九收尾广播计数仍 24、八十收尾广播计数仍 23、八十一收尾广播计数仍 22、八十二收尾广播计数仍 21、八十三收尾广播计数仍 20、八十四收尾广播计数仍 19、八十五收尾广播计数仍 18、八十六收尾广播计数仍 17、八十七收尾广播计数仍 16、八十八收尾广播计数仍 15、八十九收尾广播计数仍 14、九十收尾广播计数仍 13、九十一收尾广播计数仍 12、九十二收尾广播计数仍 11、九十三收尾广播计数仍 10、九十四收尾广播计数仍 9、九十五收尾广播计数仍 8、九十六收尾广播计数仍 7、九十七收尾广播计数仍 6、九十八收尾广播计数仍 5、九十九收尾广播计数仍 4、一百收尾广播计数仍 3、一百零一收尾广播计数仍 2、一百零二收尾广播计数仍 1
     * 排队一百零二次复等、一百零三收尾零保留
     * (last_unregistered=0), 一百零五排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 一百零五笔保留全在), 空闲一百零四错 VM
     * 卸载不误清一百零五注册, 终正确卸载一并注销一百零五笔
     * 保留引用 (last_unregistered=105), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase179.md).
     * M1 phase180 OnUnload 等待期一百零六排队 OnLoad 与一百零五错 VM
     * 卸载一百零四正确卸载交错宿主差分实证: 在飞非零一百零四正确
     * OnUnload 等待期 (unloading 计数 104) 一百零六并发
     * OnLoad 均排队不注册, 一百零五个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 103、二收尾广播计数仍 102、三收尾广播计数仍 101、四收尾广播计数仍 100、五收尾广播计数仍 99、六收尾广播计数仍 98、七收尾广播计数仍 97、八收尾广播计数仍 96、九收尾广播计数仍 95、十收尾广播计数仍 94、十一收尾广播计数仍 93、十二收尾广播计数仍 92、十三收尾广播计数仍 91、十四收尾广播计数仍 90、十五收尾广播计数仍 89、十六收尾广播计数仍 88、十七收尾广播计数仍 87、十八收尾广播计数仍 86、十九收尾广播计数仍 85、二十收尾广播计数仍 84、二十一收尾广播计数仍 83、二十二收尾广播计数仍 82、二十三收尾广播计数仍 81、二十四收尾广播计数仍 80、二十五收尾广播计数仍 79、二十六收尾广播计数仍 78、二十七收尾广播计数仍 77、二十八收尾广播计数仍 76、二十九收尾广播计数仍 75、三十收尾广播计数仍 74、三十一收尾广播计数仍 73、三十二收尾广播计数仍 72、三十三收尾广播计数仍 71、三十四收尾广播计数仍 70、三十五收尾广播计数仍 69、三十六收尾广播计数仍 68、三十七收尾广播计数仍 67、三十八收尾广播计数仍 66、三十九收尾广播计数仍 65、四十收尾广播计数仍 64、四十一收尾广播计数仍 63、四十二收尾广播计数仍 62、四十三收尾广播计数仍 61、四十四收尾广播计数仍 60、四十五收尾广播计数仍 59、四十六收尾广播计数仍 58、四十七收尾广播计数仍 57、四十八收尾广播计数仍 56、四十九收尾广播计数仍 55、五十收尾广播计数仍 54、五十一收尾广播计数仍 53、五十二收尾广播计数仍 52、五十三收尾广播计数仍 51、五十四收尾广播计数仍 50、五十五收尾广播计数仍 49、五十六收尾广播计数仍 48、五十七收尾广播计数仍 47、五十八收尾广播计数仍 46、五十九收尾广播计数仍 45、六十收尾广播计数仍 44、六十一收尾广播计数仍 43、六十二收尾广播计数仍 42、六十三收尾广播计数仍 41、六十四收尾广播计数仍 40、六十五收尾广播计数仍 39、六十六收尾广播计数仍 38、六十七收尾广播计数仍 37、六十八收尾广播计数仍 36、六十九收尾广播计数仍 35、七十收尾广播计数仍 34、七十一收尾广播计数仍 33、七十二收尾广播计数仍 32、七十三收尾广播计数仍 31、七十四收尾广播计数仍 30、七十五收尾广播计数仍 29、七十六收尾广播计数仍 28、七十七收尾广播计数仍 27、七十八收尾广播计数仍 26、七十九收尾广播计数仍 25、八十收尾广播计数仍 24、八十一收尾广播计数仍 23、八十二收尾广播计数仍 22、八十三收尾广播计数仍 21、八十四收尾广播计数仍 20、八十五收尾广播计数仍 19、八十六收尾广播计数仍 18、八十七收尾广播计数仍 17、八十八收尾广播计数仍 16、八十九收尾广播计数仍 15、九十收尾广播计数仍 14、九十一收尾广播计数仍 13、九十二收尾广播计数仍 12、九十三收尾广播计数仍 11、九十四收尾广播计数仍 10、九十五收尾广播计数仍 9、九十六收尾广播计数仍 8、九十七收尾广播计数仍 7、九十八收尾广播计数仍 6、九十九收尾广播计数仍 5、一百收尾广播计数仍 4、一百零一收尾广播计数仍 3、一百零二收尾广播计数仍 2、一百零三收尾广播计数仍 1
     * 排队一百零三次复等、一百零四收尾零保留
     * (last_unregistered=0), 一百零六排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 一百零六笔保留全在), 空闲一百零五错 VM
     * 卸载不误清一百零六注册, 终正确卸载一并注销一百零六笔
     * 保留引用 (last_unregistered=106), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase180.md).
     * M1 phase181 OnUnload 等待期一百零七排队 OnLoad 与一百零六错 VM
     * 卸载一百零五正确卸载交错宿主差分实证: 在飞非零一百零五正确
     * OnUnload 等待期 (unloading 计数 105) 一百零七并发
     * OnLoad 均排队不注册, 一百零六个不同错 VM OnUnload 此期
     * 均立即返回不误放行排队、不误清注册、不计
     * unload; 等待期 assemble 仍 unloading 拒绝、profiles
     * 豁免; 释放后一收尾广播计数仍 104、二收尾广播计数仍 103、三收尾广播计数仍 102、四收尾广播计数仍 101、五收尾广播计数仍 100、六收尾广播计数仍 99、七收尾广播计数仍 98、八收尾广播计数仍 97、九收尾广播计数仍 96、十收尾广播计数仍 95、十一收尾广播计数仍 94、十二收尾广播计数仍 93、十三收尾广播计数仍 92、十四收尾广播计数仍 91、十五收尾广播计数仍 90、十六收尾广播计数仍 89、十七收尾广播计数仍 88、十八收尾广播计数仍 87、十九收尾广播计数仍 86、二十收尾广播计数仍 85、二十一收尾广播计数仍 84、二十二收尾广播计数仍 83、二十三收尾广播计数仍 82、二十四收尾广播计数仍 81、二十五收尾广播计数仍 80、二十六收尾广播计数仍 79、二十七收尾广播计数仍 78、二十八收尾广播计数仍 77、二十九收尾广播计数仍 76、三十收尾广播计数仍 75、三十一收尾广播计数仍 74、三十二收尾广播计数仍 73、三十三收尾广播计数仍 72、三十四收尾广播计数仍 71、三十五收尾广播计数仍 70、三十六收尾广播计数仍 69、三十七收尾广播计数仍 68、三十八收尾广播计数仍 67、三十九收尾广播计数仍 66、四十收尾广播计数仍 65、四十一收尾广播计数仍 64、四十二收尾广播计数仍 63、四十三收尾广播计数仍 62、四十四收尾广播计数仍 61、四十五收尾广播计数仍 60、四十六收尾广播计数仍 59、四十七收尾广播计数仍 58、四十八收尾广播计数仍 57、四十九收尾广播计数仍 56、五十收尾广播计数仍 55、五十一收尾广播计数仍 54、五十二收尾广播计数仍 53、五十三收尾广播计数仍 52、五十四收尾广播计数仍 51、五十五收尾广播计数仍 50、五十六收尾广播计数仍 49、五十七收尾广播计数仍 48、五十八收尾广播计数仍 47、五十九收尾广播计数仍 46、六十收尾广播计数仍 45、六十一收尾广播计数仍 44、六十二收尾广播计数仍 43、六十三收尾广播计数仍 42、六十四收尾广播计数仍 41、六十五收尾广播计数仍 40、六十六收尾广播计数仍 39、六十七收尾广播计数仍 38、六十八收尾广播计数仍 37、六十九收尾广播计数仍 36、七十收尾广播计数仍 35、七十一收尾广播计数仍 34、七十二收尾广播计数仍 33、七十三收尾广播计数仍 32、七十四收尾广播计数仍 31、七十五收尾广播计数仍 30、七十六收尾广播计数仍 29、七十七收尾广播计数仍 28、七十八收尾广播计数仍 27、七十九收尾广播计数仍 26、八十收尾广播计数仍 25、八十一收尾广播计数仍 24、八十二收尾广播计数仍 23、八十三收尾广播计数仍 22、八十四收尾广播计数仍 21、八十五收尾广播计数仍 20、八十六收尾广播计数仍 19、八十七收尾广播计数仍 18、八十八收尾广播计数仍 17、八十九收尾广播计数仍 16、九十收尾广播计数仍 15、九十一收尾广播计数仍 14、九十二收尾广播计数仍 13、九十三收尾广播计数仍 12、九十四收尾广播计数仍 11、九十五收尾广播计数仍 10、九十六收尾广播计数仍 9、九十七收尾广播计数仍 8、九十八收尾广播计数仍 7、九十九收尾广播计数仍 6、一百收尾广播计数仍 5、一百零一收尾广播计数仍 4、一百零二收尾广播计数仍 3、一百零三收尾广播计数仍 2、一百零四收尾广播计数仍 1
     * 排队一百零四次复等、一百零五收尾零保留
     * (last_unregistered=0), 一百零七排队 OnLoad 串行各注册一笔
     * 回 JNI_VERSION_1_6 (保留表动态扩容至 136 面内,
     * 一百零七笔保留全在), 空闲一百零六错 VM
     * 卸载不误清一百零七注册, 终正确卸载一并注销一百零七笔
     * 保留引用 (last_unregistered=107), assemble 对金标一致、
     * lockfree+2 分账对账
     * (见 MODULE-JNI-CONTRACT-phase181.md). */

    if (op == UK_JNI_OP_ASSEMBLE &&
        (uk_jni_locked_depth > 0 || uk_jni_lifecycle_depth > 0))
        return jni_assemble_entry(env, a->src, 1);
    if (uk_jni_locked_depth > 0 || uk_jni_lifecycle_depth > 0) {
        uk_jni_dispatch_count_inc( /* M1 phase41 */
            &uk_jni_dispatch_rejected_reentrant);
        uk_jni_record_reject(op, 1);
        uk_jni_throw_rejected(env,
            "ukernel JNI reentrant dispatch rejected");
        return NULL;
    }
    if (uk_jni_dispatch_begin()) {
        uk_jni_record_reject(op, 2);
        uk_jni_throw_rejected(env,
            "ukernel JNI dispatch rejected while unloading");
        return NULL;
    }
    if (jni_pending(env)) {
        uk_jni_dispatch_end();
        return NULL;
    }
    r = uk_jni_dispatch_inner(env, op, a);
    uk_jni_dispatch_end();
    return r;
}

/* ---------------- native: assemble ---------------- */
static jstring jni_assemble_locked(JNIEnv *env, jstring jsrc) {
    const char *text = NULL;
    uk_arm64_image img; jbuf o; uint32_t a; char b[160]; int rc, grc;
    memset(&img, 0, sizeof(img)); memset(&o, 0, sizeof(o));
    grc = jni_gets(env, jsrc, &text);
    if (grc == -1) return NULL;
    if (grc == -2) return jb_err(env, "source too large");
    if (!text) return jb_err(env, "null source");
    rc = uk_arm64_assemble(text, &img);
    jb_put(&o, "{", 1); jb_bool(&o, "ok", rc == 0, 1);
    if (rc) {
        jb_cstr(&o, "err", img.err, 0); jb_put(&o, "}", 1);
        jni_rels(env, jsrc, text); uk_arm64_image_free(&img);
        return jb_return(env, &o);
    }
    jb_num(&o, "size", img.size, 1); jb_num(&o, "entry", img.entry, 1);
    jb_cstr(&o, "info", img.info, 1);
    { jbuf d; memset(&d, 0, sizeof(d));
      /* a+4 回绕防护 + disasm 文本封顶; img.data 必须覆盖 exec_end */
      if (img.data && img.exec_end <= img.size) {
          for (a = img.entry;
               img.exec_end >= 4 && a <= img.exec_end - 4 && d.n < UK_JNI_DISASM_MAX;
               a += 4) {
              uint32_t w = (uint32_t)img.data[a] | ((uint32_t)img.data[a+1] << 8) |
                           ((uint32_t)img.data[a+2] << 16) | ((uint32_t)img.data[a+3] << 24);
              jb_fmt(&d, "0x%04x  %08x  %s\n", a, w, uk_arm64_disasm(w, a, b, sizeof(b)));
          }
          if (img.exec_end >= 4 && a <= img.exec_end - 4)
              jb_puts(&d, "[disasm truncated]\n");
      }
      jb_str(&o, "disasm", d.p ? d.p : "", d.n, 1); free(d.p); }
    jb_cstr(&o, "err", "", 0); jb_put(&o, "}", 1);
    uk_arm64_image_free(&img); jni_rels(env, jsrc, text);
    return jb_return(env, &o);
}
/* M1 phase66: assemble 计算豁免入口。帧登记入参 + 结果
 * 本地引用, 帧结束回滚 (同 dispatch_locked 帧口径, cj
 * 表线程本地故并发/嵌套帧互不截断); pending 原样回
 * NULL 不计数, 表满回 NULL 不冒充成功。计数在登记
 * 成功后记执行笔数, reentrant 为内联子集。 */
static jstring jni_assemble_entry(JNIEnv *env, jstring jsrc,
                                  int reentrant_inline) {
    jstring r;
    unsigned frame;
    if (!env || jni_pending(env)) return NULL;
    frame = cj_frame_begin();
    if (jsrc && !cj_ref_register((void *)jsrc)) {
        cj_frame_end(frame);
        return NULL;
    }
    uk_jni_lifecycle_count_add(&uk_jni_assemble_lockfree_calls, 1);
    if (reentrant_inline)
        uk_jni_lifecycle_count_add(
            &uk_jni_assemble_reentrant_calls, 1);
    r = jni_assemble_locked(env, jsrc);
    cj_frame_end(frame);
    return r;
}
JNIEXPORT jstring JNICALL
Java_org_ukernel_UkBridge_assemble(JNIEnv *env, jclass cls, jstring jsrc) {
    struct uk_jni_args a; (void)cls; memset(&a, 0, sizeof(a)); a.src = jsrc;
    return uk_jni_dispatch(env, UK_JNI_OP_ASSEMBLE, &a);
}

/* NATIVE-STATS-FIX4: 结构化通道统计字段单源 (terminal FIX3
 * 与 exec 三面共用, 字段序逐字一致; 每字段带尾逗号, 调用方
 * 其后须再跟字段)。native 真跑 native_insns_unknown=true
 * 不编造条数; setup 失败 why=not_executed 双零如实。 */
static void jb_chan_stats_fields(jbuf *o, const uk_hw_chan_stats *st) {
    char csbuf[1024]; /* EXTERNAL-REPORT-BUGS p3: 同 CLI phase1 扩宽,
                       * fallback 面加长后 640 有截断风险 */
    if (uk_hw_chan_stats_format(st, csbuf, sizeof(csbuf)) < 0)
        csbuf[0] = 0;
    jb_cstr(o, "chan_stats", csbuf, 1);
    /* NATIVE-STATS-FIX6: requested/why_code/native_traps/
     * native_insns 此前只有 chan_stats 串内有, 结构化读方须
     * 解析串才知请求通道与原因码; 补结构化同源字段 (旧字段
     * 不变)。native_insns=-1 unknown 如实 (真跑过), 0 未跑。 */
    jb_cstr(o, "chan_requested", uk_hw_chan_name(st->requested), 1);
    jb_cstr(o, "chan_final", uk_hw_chan_name(st->final_chan), 1);
    jb_cstr(o, "chan_why", uk_hw_chan_why_name(st->why), 1);
    jb_fmt(o, "\"chan_why_code\":%d,", st->why);
    jb_num(o, "interp_insns", (unsigned long long)st->interp_insns, 1);
    jb_num(o, "native_blocks", (unsigned long long)st->native_blocks, 1);
    jb_num(o, "native_traps", (unsigned long long)st->native_traps, 1);
    jb_fmt(o, "\"native_insns\":%lld,", (long long)st->native_insns);
    jb_bool(o, "native_insns_unknown", st->native_insns < 0, 1);
    jb_num(o, "fallback", (unsigned long long)st->fallback_count, 1);
    /* NATIVE-STATS-FIX7: fallback_why/plan_words/n_priv/
     * first_priv/n_sve/n_sme/missing_hwcap(2) 此前只有
     * chan_stats 串内有, 补结构化同源字段 (旧字段不变)。
     * first_priv=-1 对应串内 none; missing_hwcap 为 0x 十六
     * 进制串 (u64 超 JS 安全整数不回裸数)。 */
    jb_cstr(o, "chan_fallback_why",
            st->fallback_count ? uk_hw_chan_why_name(st->why) : "none", 1);
    jb_num(o, "plan_words", (unsigned long long)st->plan_words, 1);
    jb_num(o, "n_priv", (unsigned long long)st->n_priv, 1);
    jb_fmt(o, "\"first_priv\":%lld,",
           st->first_priv == 0xffffffffu ? -1LL
                                         : (long long)st->first_priv);
    jb_num(o, "n_sve", (unsigned long long)st->n_sve, 1);
    jb_num(o, "n_sme", (unsigned long long)st->n_sme, 1);
    jb_fmt(o, "\"missing_hwcap\":\"0x%llx\",",
           (unsigned long long)st->missing_hwcap);
    jb_fmt(o, "\"missing_hwcap2\":\"0x%llx\",",
           (unsigned long long)st->missing_hwcap2);
    /* EXTERNAL-REPORT-BUGS p3: fallback 具体指令 (phase1 入
     * CLI chan_stats 串) 此前 JNI 结构化面缺席, Seltran 读
     * JSON 仍只有 reason 码无 PC/指令字/助记符; 补结构化
     * 同源字段 (旧字段不变)。无限制指令 idx=-1、pc/word/
     * kind/disasm=none 同串内口径不编造; pc/word 为 0x
     * 十六进制串同 missing_hwcap 口径。route_decision 明细
     * (phase2 入 CLI stderr) 同入 JSON, 无计划面空串;
     * 明细由终端会话面填充, exec/setup 失败面入口已清残行。 */
    jb_fmt(o, "\"fallback_insn_idx\":%lld,",
           st->fallback_idx == 0xffffffffu ? -1LL
                                           : (long long)st->fallback_idx);
    if (st->fallback_idx == 0xffffffffu) {
        jb_cstr(o, "fallback_pc", "none", 1);
        jb_cstr(o, "fallback_word", "none", 1);
    } else {
        jb_fmt(o, "\"fallback_pc\":\"0x%llx\",",
               (unsigned long long)st->fallback_pc);
        jb_fmt(o, "\"fallback_word\":\"0x%08x\",", st->fallback_word);
    }
    jb_cstr(o, "fallback_kind", uk_hw_blocker_name(st->fallback_kind), 1);
    jb_cstr(o, "fallback_disasm",
            (st->fallback_idx == 0xffffffffu || !st->fallback_disasm[0])
                ? "none" : st->fallback_disasm, 1);
    jb_cstr(o, "route_decision", g_route_plan_detail, 1);
    jb_num(o, "interp_ns", (unsigned long long)st->interp_ns, 1);
    jb_num(o, "native_ns", (unsigned long long)st->native_ns, 1);
}
/* exec/terminal 面 setup/参数失败: ok=false + not_executed
 * 统计 + err, 不折成无统计 jb_err (读方只能显双零/0.000ms
 * 同形面)。requested 如实记请求通道 (terminal chan 参数/
 * exec 恒 interp), final=interp 双零不冒充已跑 (FIX5)。 */
static jstring jb_err_not_executed_req(JNIEnv *env, const char *msg,
                                       int requested) {
    jbuf b; uk_hw_chan_stats st;
    memset(&b, 0, sizeof(b));
    g_route_plan_detail[0] = 0; /* EXTERNAL-REPORT-BUGS p3: setup
                                 * 失败无计划, 不漏上一轮明细 */
    uk_hw_chan_stats_reset(&st, requested);
    st.why = UK_CHAN_WHY_NOT_EXECUTED;
    jb_put(&b, "{", 1); jb_bool(&b, "ok", 0, 1);
    jb_chan_stats_fields(&b, &st);
    jb_cstr(&b, "err", msg, 0); jb_put(&b, "}", 1);
    return jb_return(env, &b);
}
static jstring jb_err_not_executed(JNIEnv *env, const char *msg) {
    return jb_err_not_executed_req(env, msg, UK_CHAN_INTERP);
}
/* EXTERNAL-REPORT-BUGS p4: exec 面 (run/runBytes) 此前从未做
 * 块计划, plan_words/fallback 面/route_decision 恒零/none/空
 * 冒充无计划 (phase3 登记边界)。现镜像登记后同终端/use_exec
 * 口径做计划入统计: 精确可执行段聚合优先, 无精确面 (平坦
 * asm/bin) 回落代码切片计划; 计划失败保持零面不编造。
 * requested 恒 interp (本面无 chan 参数), why/fallback 不变
 * (主动解释非回落, fallback_* 只报首个限制指令供定位);
 * route 明细入 g_route_plan_detail 同 JSON 字段单源。
 * 只放行, 不改执行/回落判定。 */
static void jb_exec_plan_stats(uk_kernel *k, const uk_arm64_image *img,
                               uk_hw_chan_stats *st) {
    uk_hw_chan_stats_reset(&g_chan_stats, UK_CHAN_INTERP);
    if (!uk_chan_plan_stats_exec_maps(k))
        uk_chan_plan_stats((const uint32_t *)k->mem,
                           (img->exec_end + 3) / 4);
    st->plan_words = g_chan_stats.plan_words;
    st->n_priv = g_chan_stats.n_priv;
    st->first_priv = g_chan_stats.first_priv;
    st->n_sve = g_chan_stats.n_sve;
    st->n_sme = g_chan_stats.n_sme;
    st->missing_hwcap = g_chan_stats.missing_hwcap;
    st->missing_hwcap2 = g_chan_stats.missing_hwcap2;
    st->route_supported = g_chan_stats.route_supported;
    st->route_picked = g_chan_stats.route_picked;
    st->route_verified = g_chan_stats.route_verified;
    st->fallback_pc = g_chan_stats.fallback_pc;
    st->fallback_idx = g_chan_stats.fallback_idx;
    st->fallback_word = g_chan_stats.fallback_word;
    st->fallback_kind = g_chan_stats.fallback_kind;
    memcpy(st->fallback_disasm, g_chan_stats.fallback_disasm,
           sizeof(st->fallback_disasm));
}

/* ---------------- native: run / runUkl / runBytes ---------------- */
/* kind: 0=A64 文本汇编, 1=.ukl 字节码, 2=raw bin/ELF 字节流;
 * 本面无 chan 参数恒解释模拟, 统计 requested/final=interp
 * why=requested fallback=0, interp_insns=steps, interp_ns
 * 为 run 段实测 (FIX4, 旧面只有 steps 无统计字段)。 */
static jstring jni_exec_impl(JNIEnv *env, jstring jsrc, jbyteArray jbin,
                        jint api, jstring jpol, jboolean trace, int kind,
                        jboolean iself, jint entry, uk_kernel *kp) {
#define k (*kp)  /* uk_kernel ~27.8MiB: 堆分配, 禁栈分配 (v703 栈溢出) */
    const char *text = NULL, *polpath = NULL;
    jbyte *bin = NULL; jsize binlen = 0;
    uk_arm64_image img; uk_arm64_conf cf;
    uint64_t steps = 0, xout[31], vout[32][2];
    uint64_t run_pc = 0; /* EXTERNAL-REPORT-BUGS p7 */
    int ec = 0, rc = 0, grc; char err[512], why[512];
    FILE *tf = NULL; jbuf o; uk_hw_chan_stats st; uint64_t t0 = 0;
    memset(&k, 0, sizeof(k)); memset(&img, 0, sizeof(img)); memset(&cf, 0, sizeof(cf));
    memset(&o, 0, sizeof(o)); err[0] = 0;
    uk_hw_chan_stats_reset(&st, UK_CHAN_INTERP);  /* FIX4 */
    g_route_plan_detail[0] = 0; /* EXTERNAL-REPORT-BUGS p3/p4:
                                 * 入口清残行, 计划面下方填充 */
    if (kind == 0 || kind == 1) {
        grc = jni_gets(env, jsrc, &text);
        if (grc == -1) return NULL;
        if (grc == -2) return jb_err_not_executed(env, "source too large");
        if (!text) return jb_err_not_executed(env, "null source");
    }
    grc = jni_gets(env, jpol, &polpath);
    if (grc == -1) { jni_rels(env, jsrc, text); return NULL; }
    if (grc == -2) { jni_rels(env, jsrc, text); return jb_err_not_executed(env, "policy path too large"); }
    if (kind == 2) {
        if (!jbin) { jni_rels(env, jpol, polpath); return jb_err_not_executed(env, "null image"); }
        if (!iself && (entry < 0 || entry >= (jint)UK_MEM)) {
            jni_rels(env, jpol, polpath); return jb_err_not_executed(env, "entry out of range");
        }
        binlen = cj_GetArrayLength(env, jbin);
        if (jni_pending(env)) { jni_rels(env, jpol, polpath); return NULL; }
        if (binlen < 0 || (uint64_t)binlen > UK_JNI_INPUT_MAX) {
            jni_rels(env, jpol, polpath); return jb_err_not_executed(env, "image too large");
        }
        bin = cj_GetByteArrayElements(env, jbin);
        if (!bin || jni_pending(env)) {
            if (bin) cj_ReleaseByteArrayElements(env, jbin, bin, JNI_ABORT);
            jni_rels(env, jpol, polpath);
            return NULL;    /* 异常 pending, 传播而非伪造 JSON 错误 */
        }
    }
    if (jni_init_kernel(&k, (int)api, polpath, why, sizeof(why))) {
        if (kind == 2 && bin) cj_ReleaseByteArrayElements(env, jbin, bin, JNI_ABORT);
        jni_rels(env, jsrc, text); jni_rels(env, jpol, polpath);
        return jb_err_not_executed(env, why);
    }
    jni_capture_begin();
    jb_put(&o, "{", 1);
    if (kind == 1) {
        if (uk_load_program(&k, text, err, sizeof(err))) {
            jb_bool(&o, "ok", 0, 1); st.why = UK_CHAN_WHY_NOT_EXECUTED;
            jb_chan_stats_fields(&o, &st); jb_cstr(&o, "err", err, 0); jb_put(&o, "}", 1);
            if (bin) cj_ReleaseByteArrayElements(env, jbin, bin, JNI_ABORT);
            jni_capture_end(); if (k.pol) uk_policy_free(k.pol);
            jni_rels(env, jsrc, text); jni_rels(env, jpol, polpath);
            return jb_return(env, &o);
        }
        t0 = uk_chan_now_ns(); uk_vm_run(&k, 5000000);
        steps = k.steps; ec = k.exitcode;
        st.interp_insns = steps; st.interp_ns = uk_chan_elapsed_ns(t0);
    } else {
        if (kind == 2) {
            rc = iself ? uk_arm64_load_elf_api((const void *)bin, (size_t)binlen, 0, api, &img)
                       : uk_arm64_load_bin((const void *)bin, (size_t)binlen, &img);
        } else {
            rc = (strlen(text) >= 4 && !memcmp(text, "\177ELF", 4))
                 ? uk_arm64_load_elf_api(text, strlen(text), 0, api, &img)
                 : uk_arm64_assemble(text, &img);
        }
        if (rc) {
            snprintf(err, sizeof(err), "arm64: %s", img.err);
            jb_bool(&o, "ok", 0, 1); st.why = UK_CHAN_WHY_NOT_EXECUTED;
            jb_chan_stats_fields(&o, &st); jb_cstr(&o, "err", err, 0); jb_put(&o, "}", 1);
            if (bin) cj_ReleaseByteArrayElements(env, jbin, bin, JNI_ABORT);
            uk_arm64_image_free(&img); jni_capture_end();
            if (k.pol) uk_policy_free(k.pol);
            jni_rels(env, jsrc, text); jni_rels(env, jpol, polpath);
            return jb_return(env, &o);
        }
        /* 校验实际拷贝长度 img.size (旧代码查 data_end+1024 却 memcpy size) */
        if (!img.data || img.size > UK_MEM || img.data_end > UK_MEM) {
            jb_bool(&o, "ok", 0, 1); st.why = UK_CHAN_WHY_NOT_EXECUTED;
            jb_chan_stats_fields(&o, &st); jb_cstr(&o, "err", "arm64: image too large", 0);
            jb_put(&o, "}", 1);
            if (bin) cj_ReleaseByteArrayElements(env, jbin, bin, JNI_ABORT);
            uk_arm64_image_free(&img); jni_capture_end();
            if (k.pol) uk_policy_free(k.pol);
            jni_rels(env, jsrc, text); jni_rels(env, jpol, polpath);
            return jb_return(env, &o);
        }
        memcpy(k.mem, img.data, img.size); k.memused = img.data_end;
        /* SELinux phase39: 平坦 asm/bin 匿名镜像区登记 +
         * 初始 RWX execmod 记录同 CLI/context (ELF 段面
         * 不走平坦口径, kind=0 ELF 文本同判)。 */
        if ((kind == 2 && !iself) ||
            (kind == 0 && !(strlen(text) >= 4 &&
                            !memcmp(text, "\177ELF", 4))))
            uk_register_flat_image(&k, img.data_end, img.size,
                                   "/memfd:ukernel-flat-image", 1);
        /* SELinux phase41: ELF PT_LOAD 段区登记同 CLI/context
         * (旧面无区, kind=0 ELF 文本同判)。 */
        else if (kind == 2)
            uk_register_anon_elf_image(&k, (const uint8_t *)bin,
                                       (size_t)binlen);
        else
            uk_register_anon_elf_image(&k,
                                       (const uint8_t *)text,
                                       strlen(text));
        /* SELinux phase40: 主栈区登记同 CLI/context (旧面
         * 无区, 栈页 mprotect ENOMEM 且 execstack 无从评
         * 估; ELF 显式可执行 GNU_STACK 栈 RWX + exec_stack
         * 记录, kind=0 ELF 文本同判)。下界不吃镜像。 */
        uk_register_main_stack(&k, img.data_end,
            (kind == 2 && iself &&
             uk_elf_gnu_stack_exec((const uint8_t *)bin,
                                   (size_t)binlen)) ||
            (kind == 0 && strlen(text) >= 4 &&
             !memcmp(text, "\177ELF", 4) &&
             uk_elf_gnu_stack_exec((const uint8_t *)text,
                                   strlen(text))));
        /* EXTERNAL-REPORT-BUGS p4: 镜像登记后块计划入统计
         * (plan/fallback/route 同终端口径, 只放行)。 */
        jb_exec_plan_stats(&k, &img, &st);
        jb_cstr(&o, "info", img.info, 1);
        jb_num(&o, "size", img.size, 1);
        jb_num(&o, "entry", kind == 2 && !iself ? (unsigned)(uint32_t)entry : img.entry, 1);
        if (trace) {
            tf = tmpfile();
            if (!tf) {   /* trace 请求失败显式报错, 不静默降级为无 trace */
                jb_bool(&o, "ok", 0, 1); st.why = UK_CHAN_WHY_NOT_EXECUTED;
            jb_chan_stats_fields(&o, &st); jb_cstr(&o, "err", "trace unavailable", 0);
                jb_put(&o, "}", 1);
                if (bin) cj_ReleaseByteArrayElements(env, jbin, bin, JNI_ABORT);
                uk_arm64_image_free(&img); jni_capture_end();
                if (k.pol) uk_policy_free(k.pol);
                jni_rels(env, jsrc, text); jni_rels(env, jpol, polpath);
                return jb_return(env, &o);
            }
        }
        cf.mem = k.mem; cf.memsz = UK_MEM;
        cf.entry = (kind == 2 && !iself) ? (uint32_t)entry : img.entry;
        cf.sp_init = (UK_MEM - 256) & ~15u;
        cf.reg = k.reg; cf.svc = a64_svc; cf.opaque = &k; cf.maxsteps = 5000000;
        cf.trace = tf;
        cf.x_out = xout; cf.v_out = &vout[0][0];
        cf.pc_out = &run_pc; /* EXTERNAL-REPORT-BUGS p7 */
        t0 = uk_chan_now_ns();
        /* EXTERNAL-REPORT-BUGS p5: exec 面此前直调 uk_arm64_run
         * 未武装客体故障守卫, guest 写 RX 段/空洞页的宿主
         * SIGSEGV 直接杀宿主进程无 JSON (runBytes ELF 实证
         * rc=139)。现同 CLI/use_exec 走 uk_arm64_run_guarded:
         * 故障转 ec=128+sig + err 具体面, 宿主存活。只放行,
         * 不改执行/回落判定。 */
        rc = uk_arm64_run_guarded(&k, &cf, &steps, &ec, err,
                                  sizeof(err));
        if (!rc && uk_tls_fault_sig && !err[0])
            /* EXTERNAL-REPORT-BUGS p7: 宿主故障 err 同带故障
             * 指令 pc (解释器内故障 err 已有 a64 pc= 面)。 */
            snprintf(err, sizeof(err),
                     "guest fault: %s addr=0x%x pc=0x%llx",
                     uk_tls_fault_sig == 7 ? "SIGBUS" : "SIGSEGV",
                     uk_fault_addr, (unsigned long long)run_pc);
        st.interp_insns = steps; st.interp_ns = uk_chan_elapsed_ns(t0);
        /* EXTERNAL-REPORT-BUGS p4: 解释真跑步数记 INTERP 执行
         * 证据 (同 uk_chan_finish_interp), 零步不记不冒充。
         * p5: 故障跳出 steps 未回写, 以 fault_sig 为真跑证据
         * 记 INTERP (步数仍如实 0 不编造)。 */
        if (steps || uk_tls_fault_sig) {
            uk_route_executed_note(&st.route_executed, UK_ROUTE_INTERP);
            uk_route_executed_note(&g_chan_stats.route_executed,
                                   UK_ROUTE_INTERP);
            g_chan_stats.interp_insns = steps;
        }
        if (!rc) {
            unsigned v;
            jb_puts(&o, "\"regs\":{\"x\":[");
            for (v = 0; v < 8; v++) jb_fmt(&o, "%s\"0x%016llx\"", v ? "," : "",
                                             (unsigned long long)xout[v]);
            jb_puts(&o, "],\"v\":[");
            for (v = 0; v < 4; v++) jb_fmt(&o, "%s\"0x%016llx 0x%016llx\"", v ? "," : "",
                                             (unsigned long long)vout[v][0],
                                             (unsigned long long)vout[v][1]);
            jb_put(&o, "]},", 3);
        }
        uk_arm64_image_free(&img);
    }
    jb_bool(&o, "ok", rc == 0 && err[0] == 0, 1);
    jb_chan_stats_fields(&o, &st);  /* FIX4: 与 terminal 同源字段 */
    if (rc) { char tmp[512];
              snprintf(tmp, sizeof(tmp), "arm64: %s", err[0] ? err : "run failed");
              snprintf(err, sizeof(err), "%s", tmp); }
    jni_run_tail(&o, &k, text, jsrc, polpath, jpol, env, steps, ec, err, tf);
    if (bin) cj_ReleaseByteArrayElements(env, jbin, bin, JNI_ABORT);
    return jb_return(env, &o);
#undef k
}
static jstring jni_exec_locked(JNIEnv *env, jstring jsrc, jbyteArray jbin,
                        jint api, jstring jpol, jboolean trace, int kind,
                        jboolean iself, jint entry) {
    uk_kernel *kp = (uk_kernel *)calloc(1, sizeof(uk_kernel));
    jstring r;
    if (!kp) return jb_err_not_executed(env, "oom: uk_kernel");
    r = jni_exec_impl(env, jsrc, jbin, api, jpol, trace, kind, iself,
                      entry, kp);
    free(kp);
    return r;
}

JNIEXPORT jstring JNICALL
Java_org_ukernel_UkBridge_run(JNIEnv *env, jclass cls, jstring src, jint api,
                              jstring policyPath, jboolean trace) {
    struct uk_jni_args a; (void)cls; memset(&a, 0, sizeof(a));
    a.src = src; a.api = api; a.policy = policyPath; a.trace = trace;
    return uk_jni_dispatch(env, UK_JNI_OP_RUN, &a);
}
JNIEXPORT jstring JNICALL
Java_org_ukernel_UkBridge_runUkl(JNIEnv *env, jclass cls, jstring src, jint api,
                                 jstring policyPath) {
    struct uk_jni_args a; (void)cls; memset(&a, 0, sizeof(a));
    a.src = src; a.api = api; a.policy = policyPath;
    return uk_jni_dispatch(env, UK_JNI_OP_RUN_UKL, &a);
}
JNIEXPORT jstring JNICALL
Java_org_ukernel_UkBridge_runBytes(JNIEnv *env, jclass cls, jbyteArray image, jint api,
                                   jstring policyPath, jboolean elf, jint entry) {
    struct uk_jni_args a; (void)cls; memset(&a, 0, sizeof(a));
    a.image = image; a.api = api; a.policy = policyPath; a.elf = elf; a.entry = entry;
    return uk_jni_dispatch(env, UK_JNI_OP_RUN_BYTES, &a);
}

/* ---------------- native: profiles ---------------- */
/* M1 phase21: locked_snapshot 只回传形态; 表体 static const
 * 不可变、jbuf 逐调用堆缓冲, 两形态读面一致, lockfree
 * 仅指未持 uk_jni_lock。 */
static jstring jni_profiles_locked(JNIEnv *env,
                                   int locked_snapshot) {
    jbuf o, t; int i;
    memset(&o, 0, sizeof(o)); memset(&t, 0, sizeof(t));
    /* 十五阶段 G: 与 CLI --dump 同表, seccomp(c/a/s) 列恢复 */
    jb_fmt(&t, "API  Release          Kernel              GKI  sepolicy  policyvers  seccomp(c/a/s)  branch\n");
    for (i = 0; i < uk_nprofiles; i++) {
        const uk_profile *q = &uk_profiles[i];
        char sc[32], sa[8], ss[8];
        snprintf(sa, sizeof(sa), "%d", q->seccomp_app);
        snprintf(ss, sizeof(ss), "%d", q->seccomp_system);
        snprintf(sc, sizeof(sc), "%d/%s/%s", q->seccomp_common,
                 q->seccomp_app < 0 ? "-" : sa,
                 q->seccomp_system < 0 ? "-" : ss);
        jb_fmt(&t, "%-4d %-16s %-18s %-4s %-9s %-11d %-15s %s\n",
               q->api, q->rel, q->kernel, q->gki ? "yes" : "no",
               q->sepolicy, q->policyvers, sc, q->branch);
    }
    jb_put(&o, "{", 1); jb_bool(&o, "ok", 1, 1);
    jb_num(&o, "count", (unsigned long long)uk_nprofiles, 1);
    jb_str(&o, "text", t.p ? t.p : "", t.n, 1);
    jb_cstr(&o, "profiles_snapshot_mode",
            locked_snapshot ? "locked" : "lockfree", 1);
    jb_num(&o, "profiles_lockfree_snapshots",
           (unsigned long long)uk_jni_ledger_load_ll( /* M1 phase44 */
               &uk_jni_profiles_lockfree_snapshots), 1);
    jb_cstr(&o, "err", "", 0); jb_put(&o, "}", 1);
    free(t.p);
    return jb_return(env, &o);
}
/* M1 phase21: profiles 入口, 同 machineCaps 口径: 内联
 * 执行不经大栈 worker (不可变表格式化, 无 guest 执行);
 * trylock 成功持锁快照 (holder 登记 profiles), 锁被占/
 * 回调重入/有等待者时 lockfree 快照并分账计数, 不等待
 * 不拒绝不抛异常。pending 异常原样回 NULL 不计数。 */
static jstring jni_profiles_entry(JNIEnv *env) {
    jstring r;
    unsigned frame; /* M1 phase66: 豁免入口帧回滚 */
    if (!env || jni_pending(env)) return NULL;
    frame = cj_frame_begin();
    if (uk_jni_caps_snapshot_trylock(&uk_jni_lock,
                                     UK_JNI_OP_PROFILES,
                                     uk_jni_locked_depth)) {
        uk_jni_locked_depth++;
        r = jni_profiles_locked(env, 1);
        if (uk_jni_locked_depth > 0) uk_jni_locked_depth--;
        uk_jni_lock_release_tracked(&uk_jni_lock);
        cj_frame_end(frame);
        return r;
    }
    uk_jni_lifecycle_count_add( /* M1 phase44 */
        &uk_jni_profiles_lockfree_snapshots, 1);
    r = jni_profiles_locked(env, 0);
    cj_frame_end(frame);
    return r;
}
JNIEXPORT jstring JNICALL
Java_org_ukernel_UkBridge_profiles(JNIEnv *env, jclass cls) {
    struct uk_jni_args a; (void)cls; memset(&a, 0, sizeof(a));
    return uk_jni_dispatch(env, UK_JNI_OP_PROFILES, &a);
}

/* ---------------- native: machineCaps (phase19 arm64-v8a 机器面) ----
 * 宿主真 CPU 能力实测面: getauxval AT_HWCAP/2 + MRS ID/CTR/DCZID/
 * CNTFRQ 直读 (uk_hw_probe_cpu), hwcap<->ID 一致性掩码与 DC ZVA
 * 块长同源派生。非 aarch64 宿主 native_present=false 如实 absent,
 * 不编造。真机未验证前本面只是探测值回传, 不宣称直调成功;
 * claim 口径: 宣称 = 已实现 ∩ 宿主实测, 本 JSON 不扩 claim。 */
/* M1 phase19: 注册/卸载账本拷贝面。注册账本 (含 class/
 * classes 字符串) 只在 OnLoad/OnUnload 持生命周期锁时
 * 改写; 无锁快照直读字符串会撕裂。拷贝在生命周期锁下
 * 完成 (同线程已持生命周期锁时直拷防自锁), 格式化只
 * 用拷贝, 卸载并发清账本不影响已拷快照。实现在文件尾
 * 生命周期锁定义后。 */
struct uk_jni_caps_ledger {
    int register_status, register_class_source, register_count;
    char register_class[256];
    int register_attempted, register_failed, register_skipped;
    int register_version;
    char register_classes[1024];
    int register_classes_truncated;
    long long unload_count; /* M1 phase44 */
    int last_unregistered;
    long long unregister_failed, retained_failed; /* M1 phase44 */
    long long host_released, host_release_failed; /* M1 phase44 */
    long long unload_waits; /* M1 phase44 */
    long long dispatch_rejected_unloading; /* M1 phase41 */
};
static void uk_jni_caps_ledger_copy(
    struct uk_jni_caps_ledger *out);
static jstring jni_machine_caps_locked(JNIEnv *env,
                                       int locked_snapshot) {
    uk_hw_cpu_caps caps; jbuf o; uint64_t bad = 0;
    struct uk_jni_caps_ledger led;
    memset(&o, 0, sizeof(o));
    uk_jni_caps_ledger_copy(&led);
    uk_hw_probe_cpu(&caps);
    /* phase77: bad 面扩宽, JSON caps_bad_mask 全 64 位回传 */
    uk_hw_caps_id_consistent64(&caps, &bad);
    jb_put(&o, "{", 1); jb_bool(&o, "ok", 1, 1);
    jb_bool(&o, "native_present", caps.native_present, 1);
    jb_num(&o, "source", (unsigned long long)caps.source, 1);
    jb_fmt(&o, "\"hwcap\":\"0x%llx\",\"hwcap2\":\"0x%llx\",",
           (unsigned long long)caps.hwcap,
           (unsigned long long)caps.hwcap2);
    jb_fmt(&o, "\"id_pfr0\":\"0x%llx\",\"id_pfr1\":\"0x%llx\","
               "\"id_isar0\":\"0x%llx\",\"id_isar1\":\"0x%llx\","
               "\"id_isar2\":\"0x%llx\",\"id_mmfr0\":\"0x%llx\","
               "\"id_zfr0\":\"0x%llx\",\"id_smfr0\":\"0x%llx\",",
           (unsigned long long)caps.id_pfr0,
           (unsigned long long)caps.id_pfr1,
           (unsigned long long)caps.id_isar0,
           (unsigned long long)caps.id_isar1,
           (unsigned long long)caps.id_isar2,
           (unsigned long long)caps.id_mmfr0,
           (unsigned long long)caps.id_zfr0,
           (unsigned long long)caps.id_smfr0);
    jb_fmt(&o, "\"midr\":\"0x%llx\",\"ctr_el0\":\"0x%llx\","
               "\"dczid_el0\":\"0x%llx\",",
           (unsigned long long)caps.midr,
           (unsigned long long)caps.ctr_el0,
           (unsigned long long)caps.dczid_el0);
    jb_num(&o, "cntfrq_hz", (unsigned long long)caps.cntfrq_el0, 1);
    jb_num(&o, "dc_zva_bytes",
           (unsigned long long)uk_hw_dc_zva_bytes(&caps), 1);
    jb_num(&o, "sve_vl_bits", (unsigned long long)caps.sve_vl_bits, 1);
    jb_num(&o, "sme_svl_bits", (unsigned long long)caps.sme_svl_bits, 1);
    jb_num(&o, "caps_bad_mask", (unsigned long long)bad, 1);
    /* 模块收口 M1 phase3: JNI 注册账本回传, 宿主可核对
     * RegisterNatives 是否真注册/注册到哪个桥类, 不冒充。 */
    jb_fmt(&o, "\"jni_register_status\":%d,", led.register_status);
    jb_num(&o, "jni_register_source",
           (unsigned long long)led.register_class_source, 1);
    jb_num(&o, "jni_register_count",
           (unsigned long long)led.register_count, 1);
    jb_cstr(&o, "jni_register_class", led.register_class, 1);
    /* phase4: attempted/failed/skipped/version/classes 同账本回传 */
    jb_num(&o, "jni_register_attempted",
           (unsigned long long)led.register_attempted, 1);
    jb_num(&o, "jni_register_failed",
           (unsigned long long)led.register_failed, 1);
    jb_num(&o, "jni_register_skipped",
           (unsigned long long)led.register_skipped, 1);
    jb_num(&o, "jni_register_version",
           (unsigned long long)led.register_version, 1);
    jb_cstr(&o, "jni_register_classes", led.register_classes, 1);
    /* phase5: classes 截断计数同账本回传 */
    jb_num(&o, "jni_register_classes_truncated",
           (unsigned long long)led.register_classes_truncated, 1);
    /* phase6: 卸载生命周期账本同回传 */
    jb_num(&o, "jni_unload_count",
           (unsigned long long)led.unload_count, 1);
    jb_num(&o, "jni_last_unregistered",
           (unsigned long long)led.last_unregistered, 1);
    jb_num(&o, "jni_unregister_failed",
           (unsigned long long)led.unregister_failed, 1);
    jb_num(&o, "jni_retained_failed",
           (unsigned long long)led.retained_failed, 1);
    /* phase7: 设备宿主卸载释放账本同回传 */
    jb_num(&o, "jni_host_released",
           (unsigned long long)led.host_released, 1);
    jb_num(&o, "jni_host_release_failed",
           (unsigned long long)led.host_release_failed, 1);
    /* phase8: 生命周期并发账本同回传 */
    jb_num(&o, "jni_unload_waits",
           (unsigned long long)led.unload_waits, 1);
    jb_num(&o, "jni_lifecycle_ledger_overflows", /* M1 phase44 */
           (unsigned long long)uk_jni_ledger_load_i(
               &uk_jni_lifecycle_ledger_overflows), 1);
    jb_num(&o, "jni_ledger_add_ll_overflows", /* M1 phase45 */
           (unsigned long long)uk_jni_ledger_load_i(
               &uk_jni_ledger_add_ll_overflows), 1);
    jb_num(&o, "jni_dispatch_rejected_unloading",
           (unsigned long long)led.dispatch_rejected_unloading, 1);
    /* phase9: 同线程重入拒绝账本同回传 */
    jb_num(&o, "jni_dispatch_rejected_reentrant",
           (unsigned long long)uk_jni_ledger_load_ll( /* M1 phase41 */
               &uk_jni_dispatch_rejected_reentrant), 1);
    /* phase17: 回调等待超时拒绝账本同回传 */
    jb_num(&o, "jni_dispatch_rejected_lock_timeout",
           (unsigned long long)uk_jni_ledger_load_ll( /* M1 phase41 */
               &uk_jni_dispatch_rejected_lock_timeout), 1);
    /* phase10: 拒绝抛异常账本同回传 */
    jb_num(&o, "jni_dispatch_rejected_thrown",
           (unsigned long long)uk_jni_ledger_load_ll( /* M1 phase41 */
               &uk_jni_dispatch_rejected_thrown), 1);
    jb_num(&o, "jni_dispatch_rejected_overflows", /* M1 phase41 */
           (unsigned long long)uk_jni_ledger_load_i(
               &uk_jni_dispatch_rejected_overflows), 1);
    jb_num(&o, "jni_dispatch_rejected_throw_failed",
           (unsigned long long)uk_jni_ledger_load_ll( /* M1 phase41 */
               &uk_jni_dispatch_rejected_throw_failed), 1);
    /* phase11/12/13/14/15: 最近一次拒绝四字段 + 历史环/
     * 按 op 分账/时间窗同回传, M1 phase48 单次统一快照
     * (seq 校验+有界重试), M1 phase49 last 四字段并入
     * 同快照并与历史尾对账: consistent=1 时四字段与三面
     * 同 seq 且 by_op_total+unknown==snapshot_seq; =0
     * 如实标不一致不冒充。first/last 为单调毫秒原值
     * (无记录 0)。字段序与旧面一致。 */
    { char hist[1088], byop[1536], win[160], winop[1024];
      struct uk_jni_reject_snapshot snap; /* M1 phase48 */
      uk_jni_reject_snapshot_format(
          hist, sizeof(hist), byop, sizeof(byop),
          win, sizeof(win), winop, sizeof(winop),
          uk_jni_now_ms(), &snap);
      jb_cstr(&o, "jni_last_reject_op", /* M1 phase49 快照读 */
              uk_jni_op_name(snap.last_op), 1);
      jb_cstr(&o, "jni_last_reject_reason",
              uk_jni_reject_reason_name(snap.last_reason), 1);
      jb_num(&o, "jni_last_reject_seq", /* M1 phase39/49 */
             snap.seq > 0 ? (unsigned long long)snap.seq : 0, 1);
      jb_num(&o, "jni_reject_seq_overflows", /* M1 phase39/49 */
             snap.seq_overflows > 0 /* M1 phase54 负账钳 0 */
                 ? (unsigned long long)snap.seq_overflows : 0, 1);
      jb_num(&o, "jni_last_reject_locked_depth",
             (unsigned long long)snap.last_locked_depth, 1);
      jb_num(&o, "jni_last_reject_lifecycle_depth",
             (unsigned long long)snap.last_lifecycle_depth, 1);
      jb_cstr(&o, "jni_reject_history", hist, 1);
      jb_num(&o, "jni_reject_history_count",
             (unsigned long long)snap.hist_retained, 1);
      jb_num(&o, "jni_reject_history_dropped",
             (unsigned long long)snap.hist_dropped, 1);
      jb_cstr(&o, "jni_reject_by_op", byop, 1);
      jb_num(&o, "jni_reject_by_op_total",
             (unsigned long long)snap.byop_total, 1);
      jb_num(&o, "jni_reject_unknown_op", /* M1 phase40 */
             (unsigned long long)snap.unknown_op, 1);
      jb_num(&o, "jni_reject_by_op_overflows", /* M1 phase40/49 */
             snap.byop_overflows > 0 /* M1 phase54 负账钳 0 */
                 ? (unsigned long long)snap.byop_overflows : 0, 1);
      jb_cstr(&o, "jni_reject_window", win, 1);
      jb_num(&o, "jni_reject_window_retained",
             (unsigned long long)snap.win_retained, 1);
      jb_num(&o, "jni_reject_window_total", /* M1 phase47 */
             snap.win_total > 0
                 ? (unsigned long long)snap.win_total : 0, 1);
      jb_num(&o, "jni_reject_window_dropped", /* M1 phase47 */
             (unsigned long long)snap.win_dropped, 1);
      jb_num(&o, "jni_first_reject_ms",
             snap.first_ms > 0
                 ? (unsigned long long)snap.first_ms : 0, 1);
      jb_num(&o, "jni_last_reject_ms",
             snap.last_ms > 0
                 ? (unsigned long long)snap.last_ms : 0, 1);
      jb_cstr(&o, "jni_reject_window_by_op", winop, 1);
      jb_num(&o, "jni_reject_window_by_op_retained",
             (unsigned long long)snap.win_retained, 1);
      jb_num(&o, "jni_reject_snapshot_seq", /* M1 phase48 */
             snap.seq > 0 ? (unsigned long long)snap.seq : 0, 1);
      jb_num(&o, "jni_reject_snapshot_consistent", /* M1 phase48 */
             (unsigned long long)snap.consistent, 1);
      jb_num(&o, "jni_first_reject_seq", /* M1 phase51 双存 */
             snap.first_seq > 0
                 ? (unsigned long long)snap.first_seq : 0, 1);
      jb_num(&o, "jni_last_reject_ms_seq", /* M1 phase52 双存 */
             snap.last_ms_seq > 0
                 ? (unsigned long long)snap.last_ms_seq : 0, 1);
      jb_num(&o, "jni_reject_snapshot_saturated", /* M1 phase53 */
             (unsigned long long)snap.saturated, 1);
      jb_num(&o, "jni_reject_snapshot_overflow_saturated",
             (unsigned long long)snap.overflow_saturated, 1);
      /* M1 phase54 overflows 停驻判读 + 尝试次数 */
      jb_num(&o, "jni_reject_snapshot_attempts",
             (unsigned long long)snap.attempts, 1); }
    /* phase16: 跨线程回调等待账本同回传 (holder/等待者/
     * callback_waits 疑似回调 join 形态, 不冒充已证明) */
    { char ledger[16384]; /* M1 phase36: 对位尾追加扩宽 */
      int waiters = uk_jni_lock_wait_format(ledger, sizeof(ledger),
                                            uk_jni_now_ms());
      jb_cstr(&o, "jni_lock_wait_ledger", ledger, 1);
      jb_num(&o, "jni_lock_waiters",
             (unsigned long long)waiters, 1);
      jb_num(&o, "jni_lock_waits",
             (unsigned long long)uk_jni_ledger_load_ll(
                 &uk_jni_lock_waits), 1);
      jb_num(&o, "jni_lock_callback_waits",
             (unsigned long long)uk_jni_ledger_load_ll(
                 &uk_jni_lock_callback_waits), 1);
      { long long wm = uk_jni_ledger_load_ll(
            &uk_jni_lock_wait_max_ms);
        jb_num(&o, "jni_lock_wait_max_ms",
               wm > 0 ? (unsigned long long)wm : 0, 1); }
      /* phase17: 超时拒绝累计 + 当前超时配置同回传 */
      jb_num(&o, "jni_lock_callback_wait_timeouts",
             (unsigned long long)uk_jni_ledger_load_ll(
                 &uk_jni_lock_callback_wait_timeouts), 1);
      jb_num(&o, "jni_lock_callback_wait_timeout_ms",
             (unsigned long long)
                 uk_jni_callback_wait_timeout_ms(), 1);
      /* M1 phase18: 等待中进回调动态形态累计同回传 */
      jb_num(&o, "jni_lock_dynamic_callback_waits",
             (unsigned long long)uk_jni_ledger_load_ll(
                 &uk_jni_lock_dynamic_callback_waits), 1);
      /* M1 phase28: assemble 限时等待配置 + 超时累计回传 */
      jb_num(&o, "jni_lock_assemble_wait_timeout_ms",
             (unsigned long long)
                 uk_jni_assemble_wait_timeout_ms(), 1);
      jb_num(&o, "jni_lock_assemble_wait_timeouts",
             (unsigned long long)uk_jni_ledger_load_ll(
                 &uk_jni_lock_assemble_wait_timeouts), 1);
      /* M1 phase66: assemble 计算豁免累计同回传 */
      jb_num(&o, "jni_assemble_lockfree_calls",
             (unsigned long long)uk_jni_ledger_load_ll(
                 &uk_jni_assemble_lockfree_calls), 1);
      jb_num(&o, "jni_assemble_reentrant_calls",
             (unsigned long long)uk_jni_ledger_load_ll(
                 &uk_jni_assemble_reentrant_calls), 1);
      jb_num(&o, "jni_lock_ledger_overflows", /* M1 phase42 */
             (unsigned long long)uk_jni_ledger_load_i(
                 &uk_jni_lock_ledger_overflows), 1);
      /* M1 phase29: assemble 限时逐 holder op 分账同回传 */
      { char assemble_by_holder[512]; /* M1 phase43 */
        int assemble_last_holder;
        uk_jni_assemble_wait_timeouts_by_holder_op_format(
            assemble_by_holder, sizeof(assemble_by_holder));
        jb_cstr(&o, "jni_lock_assemble_wait_timeouts_by_holder_op",
                assemble_by_holder, 1);
        jb_num(&o,
               "jni_lock_assemble_wait_timeouts_unknown_holder_op",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_lock_assemble_wait_timeouts_unknown_holder_op),
               1);
        assemble_last_holder = uk_jni_ledger_load_i(
            &uk_jni_lock_assemble_wait_timeout_last_holder_op);
        jb_cstr(&o, "jni_lock_assemble_wait_timeout_last_holder_op",
                assemble_last_holder < 0 ? "none"
                    : uk_jni_op_name(assemble_last_holder), 1);
        /* M1 phase30: assemble 等待时长逐 holder 分摊同回传 */
        { char assemble_ms_by_holder[512];
          uk_jni_assemble_wait_ms_by_holder_op_format(
              assemble_ms_by_holder, sizeof(assemble_ms_by_holder));
          jb_cstr(&o, "jni_lock_assemble_wait_ms_by_holder_op",
                  assemble_ms_by_holder, 1); }
        jb_num(&o, "jni_lock_assemble_wait_ms_unknown_holder_op",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_lock_assemble_wait_ms_unknown_holder_op),
               1);
        jb_num(&o, "jni_lock_assemble_wait_ms_total",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_lock_assemble_wait_ms_total), 1);
        /* M1 phase31: assemble 期限内获取分摊同回传 */
        jb_num(&o, "jni_lock_assemble_acquired_waits",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_lock_assemble_acquired_waits), 1);
        { char assemble_acquired_ms_by_holder[512];
          uk_jni_assemble_acquired_wait_ms_by_holder_op_format(
              assemble_acquired_ms_by_holder,
              sizeof(assemble_acquired_ms_by_holder));
          jb_cstr(&o,
                  "jni_lock_assemble_acquired_wait_ms_by_holder_op",
                  assemble_acquired_ms_by_holder, 1); }
        jb_num(&o,
               "jni_lock_assemble_acquired_wait_ms_unknown_holder_op",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_lock_assemble_acquired_wait_ms_unknown_holder_op),
               1);
        jb_num(&o, "jni_lock_assemble_acquired_wait_ms_total",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_lock_assemble_acquired_wait_ms_total), 1);
        /* M1 phase32: acquired 最近/最大单次逐 holder 同回传 */
        { char assemble_acquired_last_ms_by_holder[512];
          uk_jni_assemble_acquired_last_wait_ms_by_holder_op_format(
              assemble_acquired_last_ms_by_holder,
              sizeof(assemble_acquired_last_ms_by_holder));
          jb_cstr(&o,
                  "jni_lock_assemble_acquired_last_wait_ms_by_holder_op",
                  assemble_acquired_last_ms_by_holder, 1); }
        jb_num(&o,
               "jni_lock_assemble_acquired_last_wait_ms_unknown_holder_op",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_lock_assemble_acquired_last_wait_ms_unknown_holder_op),
               1);
        jb_num(&o, "jni_lock_assemble_acquired_last_wait_ms_total",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_lock_assemble_acquired_last_wait_ms_total), 1);
        { char assemble_acquired_max_ms_by_holder[512];
          uk_jni_assemble_acquired_max_wait_ms_by_holder_op_format(
              assemble_acquired_max_ms_by_holder,
              sizeof(assemble_acquired_max_ms_by_holder));
          jb_cstr(&o,
                  "jni_lock_assemble_acquired_max_wait_ms_by_holder_op",
                  assemble_acquired_max_ms_by_holder, 1); }
        jb_num(&o,
               "jni_lock_assemble_acquired_max_wait_ms_unknown_holder_op",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_lock_assemble_acquired_max_wait_ms_unknown_holder_op),
               1);
        jb_num(&o, "jni_lock_assemble_acquired_max_wait_ms_total",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_lock_assemble_acquired_max_wait_ms_total), 1);
        /* M1 phase33: 到期拒绝最近/最大单次逐 holder 同回传 */
        { char assemble_wait_last_ms_by_holder[512];
          uk_jni_assemble_wait_last_ms_by_holder_op_format(
              assemble_wait_last_ms_by_holder,
              sizeof(assemble_wait_last_ms_by_holder));
          jb_cstr(&o,
                  "jni_lock_assemble_wait_last_ms_by_holder_op",
                  assemble_wait_last_ms_by_holder, 1); }
        jb_num(&o,
               "jni_lock_assemble_wait_last_ms_unknown_holder_op",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_lock_assemble_wait_last_ms_unknown_holder_op),
               1);
        jb_num(&o, "jni_lock_assemble_wait_last_ms_total",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_lock_assemble_wait_last_ms_total), 1);
        { char assemble_wait_max_ms_by_holder[512];
          uk_jni_assemble_wait_max_ms_by_holder_op_format(
              assemble_wait_max_ms_by_holder,
              sizeof(assemble_wait_max_ms_by_holder));
          jb_cstr(&o,
                  "jni_lock_assemble_wait_max_ms_by_holder_op",
                  assemble_wait_max_ms_by_holder, 1); }
        jb_num(&o,
               "jni_lock_assemble_wait_max_ms_unknown_holder_op",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_lock_assemble_wait_max_ms_unknown_holder_op),
               1);
        jb_num(&o, "jni_lock_assemble_wait_max_ms_total",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_lock_assemble_wait_max_ms_total), 1);
        /* M1 phase34: 最近/最大发生时刻与并列计数同回传 */
        jb_num(&o, "jni_lock_assemble_acquired_last_at_ms",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_lock_assemble_acquired_last_at_ms), 1);
        jb_num(&o, "jni_lock_assemble_acquired_max_at_ms",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_lock_assemble_acquired_max_at_ms), 1);
        jb_num(&o, "jni_lock_assemble_acquired_max_tie_count",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_lock_assemble_acquired_max_tie_count), 1);
        jb_num(&o, "jni_lock_assemble_wait_last_at_ms",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_lock_assemble_wait_last_at_ms), 1);
        jb_num(&o, "jni_lock_assemble_wait_max_at_ms",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_lock_assemble_wait_max_at_ms), 1);
        jb_num(&o, "jni_lock_assemble_wait_max_tie_count",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_lock_assemble_wait_max_tie_count), 1);
        /* M1 phase35: 最近/最大等待者序号同回传 */
        jb_num(&o, "jni_lock_assemble_waiter_seq",
               (unsigned long long)uk_jni_ledger_load_ll( /* M1 phase38 */
                   &uk_jni_lock_assemble_waiter_seq), 1);
        jb_num(&o, "jni_lock_assemble_acquired_last_waiter_seq",
               (unsigned long long)uk_jni_ledger_load_ll( /* M1 phase38 */
                   &uk_jni_lock_assemble_acquired_last_waiter_seq),
               1);
        jb_num(&o, "jni_lock_assemble_acquired_max_waiter_seq",
               (unsigned long long)uk_jni_ledger_load_ll( /* M1 phase38 */
                   &uk_jni_lock_assemble_acquired_max_waiter_seq),
               1);
        jb_num(&o, "jni_lock_assemble_wait_last_waiter_seq",
               (unsigned long long)uk_jni_ledger_load_ll( /* M1 phase38 */
                   &uk_jni_lock_assemble_wait_last_waiter_seq), 1);
        jb_num(&o, "jni_lock_assemble_wait_max_waiter_seq",
               (unsigned long long)uk_jni_ledger_load_ll( /* M1 phase38 */
                   &uk_jni_lock_assemble_wait_max_waiter_seq), 1);
        /* M1 phase36: 序号饱和与 holder 对位同回传 */
        jb_num(&o, "jni_lock_assemble_waiter_seq_overflows",
               (unsigned long long)uk_jni_ledger_load_i(
                   &uk_jni_lock_assemble_waiter_seq_overflows), 1);
        jb_num(&o, "jni_lock_assemble_acquired_last_holder_seq",
               (unsigned long long)uk_jni_ledger_load_ll( /* M1 phase38 */
                   &uk_jni_lock_assemble_acquired_last_holder_seq),
               1);
        jb_num(&o, "jni_lock_assemble_acquired_max_holder_seq",
               (unsigned long long)uk_jni_ledger_load_ll( /* M1 phase38 */
                   &uk_jni_lock_assemble_acquired_max_holder_seq),
               1);
        jb_num(&o, "jni_lock_assemble_wait_last_holder_seq",
               (unsigned long long)uk_jni_ledger_load_ll( /* M1 phase38 */
                   &uk_jni_lock_assemble_wait_last_holder_seq), 1);
        jb_num(&o, "jni_lock_assemble_wait_max_holder_seq",
               (unsigned long long)uk_jni_ledger_load_ll( /* M1 phase38 */
                   &uk_jni_lock_assemble_wait_max_holder_seq), 1);
        /* M1 phase37: holder 序号饱和同回传 */
        jb_num(&o, "jni_lock_holder_seq",
               (unsigned long long)uk_jni_ledger_load_ll( /* M1 phase38 */
                   &uk_jni_lock_holder_seq), 1);
        jb_num(&o, "jni_lock_holder_seq_overflows",
               (unsigned long long)uk_jni_ledger_load_i(
                   &uk_jni_lock_holder_seq_overflows), 1); }
      /* M1 phase19: 本次快照形态 + 无锁快照累计 (locked=
       * 持 uk_jni_lock 一致快照, lockfree=锁被占时原子
       * 读账本, 字段可能跨事件拼接不冒充事务一致) */
      jb_cstr(&o, "jni_caps_snapshot_mode",
              locked_snapshot ? "locked" : "lockfree", 1);
      jb_num(&o, "jni_caps_lockfree_snapshots",
             (unsigned long long)uk_jni_ledger_load_ll( /* M1 phase44 */
                 &uk_jni_caps_lockfree_snapshots), 1);
      /* M1 phase20: holder 年龄阈值告警同回传 (与账本串
       * holder_age_warn_ms/holder_age_warn 同源判定; 原子
       * 读可能与账本串跨事件拼接, 以账本串为一时点口径) */
      { int hop = uk_jni_ledger_load_i(&uk_jni_lock_holder_op);
        long long since = uk_jni_ledger_load_ll(
            &uk_jni_lock_holder_since_ms);
        long long now = uk_jni_now_ms();
        long long age = hop >= 0 && since > 0 && now >= since
                        ? now - since : -1LL;
        long long warn = uk_jni_holder_age_warn_threshold_ms();
        jb_num(&o, "jni_lock_holder_age_warn_ms",
               (unsigned long long)warn, 1);
        jb_num(&o, "jni_lock_holder_age_warn",
               (unsigned long long)uk_jni_holder_age_warn(
                   hop, age, warn), 1);
        /* M1 phase21: 告警累计/最近时刻/最近 holder 同回传
         * (记账在账本串格式化面, 本面只读; 无告警时
         * 0/0/none 不编造) */
        jb_num(&o, "jni_lock_holder_age_warn_total",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_holder_age_warn_total), 1);
        jb_num(&o, "jni_lock_holder_age_warn_last_ms",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_holder_age_warn_last_ms), 1);
        { int wh = uk_jni_ledger_load_i(
              &uk_jni_holder_age_warn_last_holder);
          jb_cstr(&o, "jni_lock_holder_age_warn_last_holder",
                  wh < 0 ? "none" : uk_jni_op_name(wh), 1); }
        /* M1 phase22: 告警累计按 op 分账同回传 (只读) */
        { char warn_by_op[512]; /* M1 phase43 */
          uk_jni_holder_age_warn_by_op_format(warn_by_op,
                                              sizeof(warn_by_op));
          jb_cstr(&o, "jni_lock_holder_age_warn_by_op",
                  warn_by_op, 1); }
        jb_num(&o, "jni_lock_holder_age_warn_unknown_op",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_holder_age_warn_unknown_op), 1);
        /* M1 phase23: 告警最近时刻逐 op 同回传 (只读) */
        { char warn_last_by_op[512];
          uk_jni_holder_age_warn_last_ms_by_op_format(
              warn_last_by_op, sizeof(warn_last_by_op));
          jb_cstr(&o, "jni_lock_holder_age_warn_last_ms_by_op",
                  warn_last_by_op, 1); }
        jb_num(&o, "jni_lock_holder_age_warn_unknown_op_last_ms",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_holder_age_warn_unknown_op_last_ms), 1);
        /* M1 phase24: 告警最大年龄逐 op 同回传 (只读) */
        { char warn_max_by_op[512];
          uk_jni_holder_age_warn_max_age_ms_by_op_format(
              warn_max_by_op, sizeof(warn_max_by_op));
          jb_cstr(&o, "jni_lock_holder_age_warn_max_age_ms_by_op",
                  warn_max_by_op, 1); }
        jb_num(&o, "jni_lock_holder_age_warn_unknown_op_max_age_ms",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_holder_age_warn_unknown_op_max_age_ms),
               1);
        /* M1 phase25: 告警年龄直方图逐 op 同回传 (只读) */
        { char warn_hist_by_op[2048]; /* M1 phase43 */
          uk_jni_holder_age_warn_hist_by_op_format(
              warn_hist_by_op, sizeof(warn_hist_by_op));
          jb_cstr(&o, "jni_lock_holder_age_warn_hist_by_op",
                  warn_hist_by_op, 1); }
        { char warn_unknown_hist[160]; /* M1 phase43 */
          uk_jni_holder_age_warn_unknown_op_hist_format(
              warn_unknown_hist, sizeof(warn_unknown_hist));
          jb_cstr(&o, "jni_lock_holder_age_warn_unknown_op_hist",
                  warn_unknown_hist, 1); }
        /* M1 phase26: 告警 episode 严重度直方图逐 op 同回传
         * (只读) */
        { char warn_episode_hist_by_op[2048]; /* M1 phase43 */
          uk_jni_holder_age_warn_episode_hist_by_op_format(
              warn_episode_hist_by_op,
              sizeof(warn_episode_hist_by_op));
          jb_cstr(&o,
                  "jni_lock_holder_age_warn_episode_hist_by_op",
                  warn_episode_hist_by_op, 1); }
        { char warn_episode_unknown_hist[160]; /* M1 phase43 */
          uk_jni_holder_age_warn_episode_unknown_op_hist_format(
              warn_episode_unknown_hist,
              sizeof(warn_episode_unknown_hist));
          jb_cstr(&o,
                  "jni_lock_holder_age_warn_episode_unknown_op_hist",
                  warn_episode_unknown_hist, 1); }
        /* M1 phase39: 打包钳界计数同回传 (只读) */
        jb_num(&o,
               "jni_lock_holder_age_warn_episode_hist_pack_clamped",
               (unsigned long long)uk_jni_ledger_load_i(
                   &uk_jni_holder_age_warn_episode_hist_pack_clamped),
               1);
        /* M1 phase27: 终局入账计数同回传 (只读) */
        jb_num(&o, "jni_lock_holder_age_warn_final_total",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_holder_age_warn_final_total), 1);
        jb_num(&o, "jni_lock_holder_age_warn_final_first_total",
               (unsigned long long)uk_jni_ledger_load_ll(
                   &uk_jni_holder_age_warn_final_first_total), 1); } }
    /* RB1 phase10: SIGUSR2 接管账本同源快照回传 */
    { int rb1_depth = 0, rb1_capped = 0, rb1_consumed = 0,
          rb1_ref = 0;
      uk_rb1_sa_snapshot(&rb1_depth, &rb1_capped, &rb1_consumed,
                         &rb1_ref);
      jb_num(&o, "rb1_sa_depth", (unsigned long long)rb1_depth, 1);
      jb_num(&o, "rb1_sa_capped", (unsigned long long)rb1_capped, 1);
      jb_num(&o, "rb1_sa_consumed",
             (unsigned long long)rb1_consumed, 1);
      jb_num(&o, "rb1_sa_ref", (unsigned long long)rb1_ref, 1); }
    jb_cstr(&o, "claim", "implemented-intersect-host-measured", 1);
    jb_cstr(&o, "selinux", "allow-only", 1);
    jb_cstr(&o, "err", "", 0); jb_put(&o, "}", 1);
    return jb_return(env, &o);
}
/* M1 phase19: machineCaps 入口。内联执行不经大栈 worker
 * (快照面栈占用小, 无 guest 执行; 结果本地引用在调用
 * 线程 env 上直接建)。trylock 成功持锁一致快照; 锁被
 * 占/回调重入/有等待者时无锁原子快照, 不等待不拒绝
 * 不抛异常。pending 异常原样回 NULL 不计数。 */
static jstring jni_machine_caps_entry(JNIEnv *env) {
    jstring r;
    unsigned frame; /* M1 phase66: 豁免入口帧回滚 */
    if (!env || jni_pending(env)) return NULL;
    frame = cj_frame_begin();
    if (uk_jni_caps_snapshot_trylock(&uk_jni_lock,
                                     UK_JNI_OP_MACHINE_CAPS,
                                     uk_jni_locked_depth)) {
        uk_jni_locked_depth++;
        r = jni_machine_caps_locked(env, 1);
        if (uk_jni_locked_depth > 0) uk_jni_locked_depth--;
        uk_jni_lock_release_tracked(&uk_jni_lock);
        cj_frame_end(frame);
        return r;
    }
    uk_jni_caps_snapshot_note_lockfree();
    r = jni_machine_caps_locked(env, 0);
    cj_frame_end(frame);
    return r;
}
JNIEXPORT jstring JNICALL
Java_org_ukernel_UkBridge_machineCaps(JNIEnv *env, jclass cls) {
    struct uk_jni_args a; (void)cls; memset(&a, 0, sizeof(a));
    return uk_jni_dispatch(env, UK_JNI_OP_MACHINE_CAPS, &a);
}

/* ---------------- native: findingExport (phase21 SELinux 机制) ----
 * FINDING 环宿主导出面: 最近一次 guest 运行的 would-deny 登记快照
 * (g_finding_snapshot, 与 CLI --finding-export 同源)。只登记不拒绝,
 * guest 不可读; 无 FINDING 时 finding_export 为空串如实。 */
/* M1 phase20: 导出缓冲逐调用堆分配 (旧静态 140KiB 缓冲在
 * lockfree 并发两读者下互踩); 单快照经
 * uk_finding_snapshot_copy 同锁拷贝防撕裂, 逐实例库导出
 * 本有自旋锁。locked_snapshot 只回传形态, 两形态读面
 * 同步口径一致, lockfree 仅指未持 uk_jni_lock。 */
#define UK_JNI_FINDING_INST_CAP 140000u
static void jb_finding_snapshot_mode(jbuf *o, int locked_snapshot) {
    jb_cstr(o, "finding_snapshot_mode",
            locked_snapshot ? "locked" : "lockfree", 1);
    jb_num(o, "finding_lockfree_snapshots",
           (unsigned long long)uk_jni_ledger_load_ll( /* M1 phase44 */
               &uk_jni_finding_lockfree_snapshots), 1);
}
static jstring jni_finding_export_locked(JNIEnv *env,
                                         int locked_snapshot) {
    jbuf o; char *snap, *inst; size_t sn, in;
    memset(&o, 0, sizeof(o));
    snap = (char *)malloc(sizeof(g_finding_snapshot));
    inst = (char *)malloc(UK_JNI_FINDING_INST_CAP);
    if (!snap || !inst) {
        free(snap); free(inst);
        return jb_err(env, "finding export oom");
    }
    sn = uk_finding_snapshot_copy(snap, sizeof(g_finding_snapshot));
    in = uk_finding_snap_export_all(&g_finding_snaps, inst,
                                    UK_JNI_FINDING_INST_CAP);
    jb_put(&o, "{", 1); jb_bool(&o, "ok", 1, 1);
    jb_str(&o, "finding_export", snap, sn, 1);
    jb_str(&o, "finding_instances", inst,
           in < UK_JNI_FINDING_INST_CAP
               ? in : UK_JNI_FINDING_INST_CAP - 1, 1);
    jb_num(&o, "finding_instance_count",
           uk_finding_snap_count(&g_finding_snaps), 1);
    jb_finding_snapshot_mode(&o, locked_snapshot);
    jb_cstr(&o, "selinux", "allow-only", 1);
    jb_cstr(&o, "err", "", 0); jb_put(&o, "}", 1);
    free(snap); free(inst);
    return jb_return(env, &o);
}
JNIEXPORT jstring JNICALL
Java_org_ukernel_UkBridge_findingExport(JNIEnv *env, jclass cls) {
    struct uk_jni_args a; (void)cls; memset(&a, 0, sizeof(a));
    return uk_jni_dispatch(env, UK_JNI_OP_FINDING_EXPORT, &a);
}

/* phase76: FINDING 逐实例快照分页/筛选 JNI 面 (清单 4)。
 * C 面 uk_finding_snap_export_page 自 phase26 已有, 此前 JNI
 * 只有全量 findingExport (8 槽 x 16KiB 一次回), UI 无分页
 * 读取口。offset/limit 对筛选后序列分页, limit=0 不限;
 * filter<=0 不筛选, >0 只导出该 instance_id。负 offset/
 * limit 显式 ok=false 不静默钳制。只登记不拒绝, guest
 * 不可读; 旧 findingExport 语义不变。 */
static jstring jni_finding_export_page_locked(JNIEnv *env, jint offset,
                                              jint limit, jlong filter,
                                              int locked_snapshot) {
    jbuf o; char *inst; size_t in;
    memset(&o, 0, sizeof(o));
    if (offset < 0 || limit < 0)
        return jb_err(env, "finding page offset/limit negative");
    inst = (char *)malloc(UK_JNI_FINDING_INST_CAP);
    if (!inst) return jb_err(env, "finding export oom");
    in = uk_finding_snap_export_page(&g_finding_snaps,
              (uint32_t)offset, (uint32_t)limit,
              filter > 0, (uint64_t)filter,
              inst, UK_JNI_FINDING_INST_CAP);
    jb_put(&o, "{", 1); jb_bool(&o, "ok", 1, 1);
    jb_str(&o, "finding_instances_page", inst,
           in < UK_JNI_FINDING_INST_CAP
               ? in : UK_JNI_FINDING_INST_CAP - 1, 1);
    jb_num(&o, "finding_instance_count",
           uk_finding_snap_count(&g_finding_snaps), 1);
    jb_num(&o, "offset", (unsigned long long)offset, 1);
    jb_num(&o, "limit", (unsigned long long)limit, 1);
    jb_fmt(&o, "\"filter_id\":%lld,", (long long)filter);
    jb_finding_snapshot_mode(&o, locked_snapshot);
    jb_cstr(&o, "selinux", "allow-only", 1);
    jb_cstr(&o, "err", "", 0); jb_put(&o, "}", 1);
    free(inst);
    return jb_return(env, &o);
}
/* M1 phase20: finding 只读快照入口, 同 machineCaps 口径:
 * 内联执行不经大栈 worker (逐调用堆缓冲, 无 guest 执行);
 * trylock 成功持锁一致快照 (holder 登记本 op), 锁被占/
 * 回调重入/有等待者时 lockfree 同步拷贝快照并分账计数,
 * 不等待不拒绝不抛异常。负 offset/limit 先行显式错误
 * 不扰动 holder 账本。pending 异常原样回 NULL 不计数。 */
static jstring jni_finding_export_entry(JNIEnv *env,
                                        enum uk_jni_op op,
                                        const struct uk_jni_args *a) {
    jstring r; int locked;
    unsigned frame; /* M1 phase66: 豁免入口帧回滚 */
    if (!env || jni_pending(env)) return NULL;
    frame = cj_frame_begin();
    if (op == UK_JNI_OP_FINDING_EXPORT_PAGE &&
        (a->finding_offset < 0 || a->finding_limit < 0)) {
        r = jb_err(env, "finding page offset/limit negative");
        cj_frame_end(frame);
        return r;
    }
    locked = uk_jni_caps_snapshot_trylock(&uk_jni_lock, (int)op,
                                          uk_jni_locked_depth);
    if (locked) uk_jni_locked_depth++;
    else uk_jni_lifecycle_count_add( /* M1 phase44 */
        &uk_jni_finding_lockfree_snapshots, 1);
    if (op == UK_JNI_OP_FINDING_EXPORT_PAGE)
        r = jni_finding_export_page_locked(env, a->finding_offset,
                                           a->finding_limit,
                                           a->finding_filter, locked);
    else
        r = jni_finding_export_locked(env, locked);
    if (locked) {
        if (uk_jni_locked_depth > 0) uk_jni_locked_depth--;
        uk_jni_lock_release_tracked(&uk_jni_lock);
    }
    cj_frame_end(frame); /* M1 phase66 */
    return r;
}
JNIEXPORT jstring JNICALL
Java_org_ukernel_UkBridge_findingExportPage(JNIEnv *env, jclass cls,
                                            jint offset, jint limit,
                                            jlong filter) {
    struct uk_jni_args a; (void)cls; memset(&a, 0, sizeof(a));
    a.finding_offset = offset; a.finding_limit = limit;
    a.finding_filter = filter;
    return uk_jni_dispatch(env, UK_JNI_OP_FINDING_EXPORT_PAGE, &a);
}

/* ---------------- native: gpuExecutor (phase20 GPU/vgpu) ----
 * JNI/app 层执行器注册面: api=2 Vulkan/3 GLES 创建或替换进程级
 * 执行器上下文 (probe 实测回填 vgpu 参数 + draw/compute 回调 +
 * WSI 长驻会话), surface 为 ANativeWindow 句柄登记 (0=注销面,
 * 句柄所有权归 app 层); api=0 纯查询不变更 (GPU phase185:
 * 旧面 gpuExecutor(0,0) 查询清掉已登记面, Seltran SurfaceView
 * 生命周期下 present 误入离屏); api=5 surface 生命周期更新
 * (surfaceCreated/Changed 非零登记, surfaceDestroyed 传 0
 * 清除; 执行器未建时入 pending, 创建时应用, 注销执行器保留
 * pending 供换 api 重建); api=6 第二屏 surface2 生命周期更新
 * (GPU phase186, 同 api=5 口径独立 pending2, 与主屏互不串扰,
 * 创建时双应用); api=-1 注销执行器 (双 pending 保留); api=7 第二屏
 * 一步执行帧 (GPU phase187, 同 api=4 口径走 surface2/pending2,
 * 双屏 vgpu+mode2+主帧镜像 scanout2 后 present_frame2, 主屏
 * 登记不消费); api=8 独立 plane2 合成一步帧 (GPU phase188,
 * 同 api=7 登记口径, 内容经真 plane2 fb 绑定+composite_scene2
 * 独立合成非镜像, exec_content/plane2_checksum 分账); api=9 guest fb
 * 直供 plane2 一步帧 (GPU phase189, 同 api=7 登记口径, 内容为
 * ADDFB2 注册的 guest fb 对象直供 plane2 合成, 非镜像非核心
 * 图案, exec_content=guest-fb/exec_guest_fb_id 分账); api=10 持久
 * vgpu 会话 guest fb 直供 plane2 (GPU phase190, 同 api=7 登记口径,
 * 会话跨调用保留同一 guest fb/frame2_seq 续计, 内容代次推进,
 * exec_content=guest-fb-session/exec_session_open/
 * exec_session_frames 分账), api=12 会话第二 guest fb 直供
 * plane2 (GPU phase191, 同 api=10 登记口径, 会话内多 fb 交替
 * 复用, exec_content=guest-fb-session2/exec_session_fb_count/
 * exec_session_fb2_id 分账), api=13 会话第三 guest fb 直供
 * plane2 (GPU phase192, 同 api=12 登记口径, 会话 fb 上限三,
 * exec_content=guest-fb-session3/exec_session_fb3_id 分账,
 * fb_count 计实际已建 0..3 非连续亦真), api=14 会话单 fb
 * 释放 (GPU phase193, surface=槽号 1/2/3, RMFB+释放对象,
 * 保会话/余 fb/帧账, 未建槽/坏槽 EINVAL 不变更, 释放后
 * 对应 api 重建; GPU phase194: plane2 当前绑定槽分账
 * exec_session_plane2_slot/fb_id, 会话帧绑该槽, 释放已绑
 * 槽清绑定、释放他槽保绑定, 关会话清), api=15 会话 guest
 * 内容外部写入 (GPU phase195, surface=(seed<<8)|槽号1/2/3,
 * seed 字节填充已建 fb 全面, 不 present/不改绑定/帧账,
 * exec_content=guest-fb-session-write/exec_session_writes
 * 分账, 无会话/未建槽/坏槽 EINVAL 不变更), api=16 会话 guest
 * 内容矩形脏区写入 (GPU phase196, surface=槽号|(seed<<8)|
 * (x<<16)|(y<<28)|(w<<40)|(h<<52) 各 12 位, seed 填充已建
 * fb 矩形内真写、矩形外不触, 不 present/不改绑定/帧账,
 * exec_content=guest-fb-session-rect-write/
 * exec_session_rect_writes/末矩形分账, writes 计全部外部
 * 写入含矩形, 无会话/未建槽/坏槽/零宽高/越界 EINVAL
 * 不变更), api=17 会话 guest fb 间矩形像素拷贝 (GPU
 * phase197, surface=src槽|(dst槽<<8)|(x<<16)|(y<<28)|
 * (w<<40)|(h<<52) 各矩形段 12 位, 同坐标逐行真读 src
 * 已建 fb 矩形真写 dst 已建 fb 同矩形, 矩形外不触,
 * 不 present/不改绑定/帧账, exec_content=
 * guest-fb-session-rect-copy/exec_session_rect_copies/
 * 末拷贝 src/dst/矩形分账, writes 计全部外部写入含拷贝,
 * 无会话/未建槽/坏槽/同槽/零宽高/越界 EINVAL 不变更),
 * api=18 会话 guest fb 间异坐标矩形像素拷贝 (GPU
 * phase198, surface=src槽|(dst槽<<2)|(sx<<4)|(sy<<14)|
 * (dx<<24)|(dy<<34)|(w<<44)|(h<<54) 槽各 2 位/坐标尺寸
 * 各 10 位, 逐行真读 src 矩形真写 dst 异坐标同尺寸矩形,
 * 矩形外不触, 不 present/不改绑定/帧账, exec_content=
 * guest-fb-session-offset-copy/exec_session_offset_copies/
 * 末拷贝 src/dst/sx/sy/dx/dy/w/h 分账, writes 计全部外部
 * 写入含拷贝, 无会话/未建槽/坏槽/同槽/零宽高/源或目标
 * 矩形越界 EINVAL 不变更), api=19 会话 guest fb 同槽重叠矩形像素
 * 拷贝 (GPU phase199, surface=槽|(sx<<2)|(sy<<12)|(dx<<22)|
 * (dy<<32)|(w<<42)|(h<<52) 槽 2 位/坐标尺寸各 10 位,
 * memmove 语义: 先整块快照源矩形再真写同槽目标矩形,
 * 重叠区读原值不涂抹, 矩形外不触, 不 present/不改绑定/
 * 帧账, exec_content=guest-fb-session-overlap-copy/
 * exec_session_overlap_copies/末拷贝分账, writes 含拷贝,
 * 无会话/未建槽/坏槽/零宽高/源或目标矩形越界 EINVAL
 * 不变更), api=20 会话 guest fb 间跨槽缩放矩形像素拷贝
 * (GPU phase200, surface=src槽|(dst槽<<2)|(sx<<4)|(sy<<14)|
 * (dx<<24)|(dy<<34)|(sw<<44)|(sh<<53)|(scale<<61) 槽各
 * 2 位/坐标各 10 位/源宽 9 位/源高 8 位/倍率码 2 位: 0=x2 1=x3
 * 2=/2 3=/3, 最近邻采样 dw/dh 由倍率导出, 整块快照源
 * 矩形后逐行真写 dst 缩放矩形, 矩形外不触, 不 present/
 * 不改绑定/帧账, exec_content=guest-fb-session-scale-copy/
 * exec_session_scale_copies/末拷贝分账, writes 含拷贝,
 * 无会话/未建槽/坏槽/同槽/零源尺寸/源或目标矩形越界/
 * 缩小源尺寸不整除 EINVAL 不变更), api=21 会话 guest fb
 * 间跨槽双线性缩放矩形像素拷贝 (GPU phase201, 打包同
 * api=20, 像素中心对齐双线性插值逐通道四舍五入, 整块
 * 快照源矩形后逐行组装真写 dst 缩放矩形, 矩形外不触,
 * 不 present/不改绑定/帧账, exec_content=
 * guest-fb-session-bilinear-copy/
 * exec_session_bilinear_copies/末拷贝分账与 api=20 独立
 * 不互计, writes 含拷贝, 坏形口径同 api=20 EINVAL
 * 不变更), api=22 会话任意目标尺寸两步暂存 (GPU
 * phase202, surface=dw|(dh<<10)|(filter<<20) 各 10/10/2
 * 位其余位须 0, filter 0=最近邻 1=双线性, 只暂存不写
 * 不 present 不计 writes, dw=dh=filter=0 清暂存, 无会话/
 * 零单边/超模式界/filter>1/多余位 EINVAL 不变更,
 * exec_content=guest-fb-session-arbitrary-stage/
 * exec_session_staged_dw/dh/filter 分账, 关会话清),
 * api=23 会话任意尺寸跨槽缩放拷贝执行 (GPU phase202,
 * 打包同 api=20 但倍率位须 0, dw/dh/filter 取 api=22
 * 暂存 (任意非整数倍率, 不要求整除), 快照后逐行真写,
 * 不 present/不改绑定/帧账, exec_content=
 * guest-fb-session-arbitrary-copy/
 * exec_session_arbitrary_copies/末拷贝分账与 api=20/21
 * 独立不互计, writes 含拷贝, 未暂存/倍率位非零/余坏形
 * 口径同 api=20 EINVAL 不变更, 暂存执行后保留可复用),
 * api=24 会话任意尺寸同槽缩放重叠拷贝执行 (GPU
 * phase203, 打包同 api=23 但 src 槽须等于 dst 槽,
 * dw/dh/filter 取 api=22 暂存, 整块快照源矩形后写
 * 同槽目标矩形 memmove 语义重叠区读原值不涂抹,
 * 不 present/不改绑定/帧账, exec_content=
 * guest-fb-session-overlap-arbitrary-copy/
 * exec_session_overlap_arbitrary_copies/末拷贝分账与
 * api=19/20/21/23 独立不互计, writes 含拷贝, 跨槽/
 * 未暂存/倍率位非零/余坏形 EINVAL 不变更),
 * api=25 会话同槽整数倍率缩放重叠拷贝 (GPU phase204,
 * 打包同 api=20 但 src 槽须等于 dst 槽, 倍率码
 * 0=x2 1=x3 2=/2 3=/3 最近邻, 整块快照源矩形后写
 * 同槽目标矩形 memmove 语义重叠区读原值不涂抹,
 * 不 present/不改绑定/帧账, exec_content=
 * guest-fb-session-overlap-scale-copy/
 * exec_session_overlap_scale_copies/末拷贝分账与
 * api=19/20/21/23/24 独立不互计, writes 含拷贝,
 * 跨槽/缩小不整除/余坏形 EINVAL 不变更),
 * api=26 会话同槽整数倍率双线性缩放重叠拷贝 (GPU
 * phase204, 打包同 api=25, 像素中心对齐双线性插值,
 * exec_content=guest-fb-session-overlap-bilinear-copy/
 * exec_session_overlap_bilinear_copies/末拷贝分账与
 * api=25 独立不互计, writes 含拷贝, 坏形口径同
 * api=25 EINVAL 不变更)。GPU phase205: api=22 暂存
 * 跨 api=25/26 保留口径定版: 整数倍率同槽拷贝不
 * 消费/不清暂存 dw/dh/filter, 暂存存续期间成功
 * api=25/26 计 exec_session_staged_cross_copies,
 * 其后首次成功 api=23/24 复用同暂存计
 * exec_session_staged_reuses (api=23/24 成功总计
 * exec_session_staged_uses); 坏形拷贝/坏暂存不计
 * 不清, 重暂存/清暂存只清待复用标记不清会话账,
 * 关会话全清, 清暂存后 api=25/26 不计 cross。
 * GPU phase206: 同口径扩 api=20/21 跨槽整数倍率面:
 * 暂存跨 api=20/21 同样保留不消费不清, 暂存存续
 * 期成功 api=20/21 同计 staged_cross_copies 并置
 * 待复用标记, 其后首次成功 api=23/24 计 reuses;
 * 坏形 api=20/21 (同槽等) 不计不清, 清暂存后
 * api=20/21 成功不计 cross。GPU phase207: 同口径
 * 扩 api=17/18/19 矩形拷贝族 (同坐标/异坐标/同槽
 * 重叠): 暂存跨矩形拷贝同样保留不消费不清, 暂存
 * 存续期成功 api=17/18/19 同计 staged_cross_copies
 * 并置待复用标记, 其后首次成功 api=23/24 计
 * reuses; 坏形矩形拷贝 (同槽 api=17 等) 不计不清,
 * 清暂存后 api=17/18/19 成功不计 cross。GPU
 * phase208: api=15/16 内容写入跨暂存口径定版:
 * 暂存跨全面/矩形写入同样保留不消费不清, 暂存
 * 存续期成功 api=15/16 计独立分账
 * exec_session_staged_cross_writes (写入非拷贝,
 * 不混入 cross_copies) 并置待复用标记, 其后首次
 * 成功 api=23/24 计 reuses; 坏形写入 (未建槽/
 * 越界等) 不计不清, 清暂存后成功不计 cross_writes。
 * GPU phase209: api=10/12/13 会话帧跨暂存口径定版:
 * 暂存跨会话帧同样保留不消费不清, 暂存存续期成功
 * api=10/12/13 计独立分账
 * exec_session_staged_cross_frames (帧非拷贝/写入,
 * 不混入 cross_copies/cross_writes) 并置待复用标记,
 * 其后首次成功 api=23/24 计 reuses; 坏暂存不清不计,
 * 清暂存后帧成功不计 cross_frames, 关会话全清。
 * GPU phase210: gpuExecutor 多线程并发调用分账定版:
 * 入口 (分发/锁外) 原子计 gpu_executor_calls (含本轮)/
 * gpu_executor_call_seq (入口分配本轮序号, 并发面成
 * 精确集合; calls 为 JSON 时刻已进入总数可重复跳号)/
 * gpu_executor_inflight (含本轮, 串行面恒 1)/
 * gpu_executor_inflight_peak (进程级峰值)/
 * gpu_executor_overlapped_calls (进入时已有在飞调用的
 * 重叠/嵌套调用数); 会话面仍经 uk_jni_lock 串行执行,
 * 并发帧/暂存账逐调用精确不双计不漏计; 进程级诊断账
 * 关会话/注销执行器不清除, 查询面同报。
 * GPU phase215: api=31 会话主屏 present (会话须已开,
 * surface 非零登记 pending 同 api=4, =0 用已登记/离屏;
 * 不新建会话、不合成 plane2、不改 plane2 绑定帧账;
 * 主屏 blank 期 present -EBUSY 入独立分账
 * exec_session_primary_frames/
 * exec_session_primary_present_failures/
 * exec_session_primary_last_present_rc, 关会话全清,
 * 查询同报, exec_content=
 * guest-fb-session-primary-present)。
 * GPU phase216: 会话主屏 fb 内容绑定。api=31 present
 * 前 (主屏 active 时) 把 plane2 已绑槽 guest fb 内容
 * (未绑回退首 fb, 皆无不绑) 逐行拷入主屏 back 再
 * present, 成功后 readback front 算 FNV-1a 入独立
 * 分账 exec_session_primary_front_checksum/
 * exec_session_primary_front_slot (查询同报, 关会话
 * 全清); blank 期不拷不改内容账, present -EBUSY
 * 失败账同 phase215, 内容变更 (api=15 写/换绑槽)
 * 后 checksum 随之变更, 同内容重复 present 同值。
 * GPU phase217: 主屏内容绑定回退扩面。已绑槽失效
 * (释放清绑定) 或未绑时回退首个存续 guest fb
 * (槽1->2->3 序, 此前只回退首 fb, 首 fb 已释放而
 * 余槽存续时呈陈旧 back), 皆无才不绑; 分账
 * exec_session_primary_front_fallback 标末次成功
 * api=31 是否回退面 (已绑面/无 fb 面恒 0, blank/
 * 失败不改, 关会话全清, 查询同报)。
 * GPU phase218: api=32 会话主屏缩放 present (异尺寸
 * 缩放绑定面; surface 为缩放百分比非句柄不登记
 * pending, 仅 25/50/100/200, 坏值/无会话 EINVAL
 * 不变更; 已绑/回退口径同 api=31, 最近邻采样:
 * <100 居中缩小余区清零, 200 取源中央半幅放大
 * 满屏, 100 同 api=31; 分账
 * exec_session_primary_front_scale 标末次成功主屏
 * present 缩放 (api=31 绑面=100, 无 fb 面=0,
 * blank/失败/坏值不改, 关会话全清, 查询同报);
 * 主屏帧/失败账与 api=31 同账)。
 * GPU phase219: api=33 会话主屏双线性缩放 present
 * (surface 缩放百分比同 api=32, 仅 25/50/100/200,
 * 坏值/无会话 EINVAL 不变更; 已绑/回退/居中/中央
 * 半幅口径同 api=32, 采样改像素中心对齐定点双线性
 * 四邻加权; 分账 exec_session_primary_front_filter
 * 标末次成功主屏 present 滤波 (0=无 fb/未绑,
 * 1=最近邻 api=31/32 绑面, 2=双线性 api=33 绑面,
 * blank/失败/坏值不改, 关会话全清, 查询同报);
 * 缩放/帧/失败账与 api=31/32 同账)。
 * GPU phase220: api=34/35 会话主屏任意百分比缩放
 * present (surface 缩放百分比 10..400 整数, api=34
 * 最近邻/api=35 双线性, 坏值/无会话 EINVAL 不变更;
 * <100 居中缩小, >100 源中央 w*100/scale 窗放大满屏,
 * 100 同 api=31; api=32/33 四档口径不变; 缩放/滤波/
 * 帧/失败账与 api=31/32/33 同账)。
 * GPU phase221: api=36/37 会话主屏非等比缩放
 * present (surface=scale_x*1000+scale_y 打包整数,
 * 两轴各 10..400, api=36 最近邻/api=37 双线性,
 * 任一轴坏值/无会话 EINVAL 不变更; 每轴独立几何:
 * <100 该轴居中缩小, >100 该轴源中央窗放大满幅,
 * 100x100 同 api=31; 分账 front_scale=末次 x 轴,
 * 新增 exec_session_primary_front_scale_y=末次 y 轴
 * (等比面两轴同值, 无 fb 面 0, 关会话全清);
 * 滤波/帧/失败账与 api=31..35 同账)。
 * GPU phase222: api=38/39 会话 plane2 非等比缩放
 * present (surface=scale_x*1000+scale_y 打包整数,
 * 两轴各 10..400, api=38 最近邻/api=39 双线性,
 * 任一轴坏值/无会话/无存续 fb EINVAL 不变更; 已绑
 * 槽优先未绑/失效回退首个存续 fb, 每轴独立几何同
 * phase221 经 plane2 dst 矩形/src 窗真合成, 不改
 * guest 内容代次; 分账 exec_session_plane2_front_
 * scale/scale_y/filter 标末次成功 plane2 present
 * (api=10/12/13 等比面同步 100/100/1, blank/失败/
 * 坏值不改, 关会话全清, 查询同报); 帧/失败账与
 * api=10/12/13 同账)。
 * GPU phase223: api=40/41 会话主屏/plane2 双面同帧
 * 非等比缩放 present (surface 打包同 api=36..39,
 * 两轴各 10..400, api=40 最近邻/api=41 双线性;
 * 先 plane2 后主屏同槽同缩放, 任一轴坏值/无会话/
 * 无存续 fb 在 plane2 面 EINVAL 主屏不动; plane2
 * present 失败主屏不尝试, 主屏 present 失败 plane2
 * 已呈不回滚, 部分失败如实回报失败面 rc 且双面
 * 帧账不计; 双面皆成功才计 exec_session_dual_
 * frames 并更新 dual_front_scale/scale_y/filter,
 * present 失败计 exec_session_dual_present_failures
 * (校验 EINVAL 不计), 关会话全清, 查询同报;
 * exec_display=3, present_rc/frame_seq 为末尝试面)。
 * GPU phase224: api=42/43 会话主屏/plane2 双面同帧
 * 等比任意百分比缩放 present (surface 为缩放百分
 * 比 10..400 整数非打包非句柄, 不登记 pending/
 * pending2, api=42 最近邻/api=43 双线性; 先 plane2
 * 后主屏同槽同缩放, 部分失败/双面账同 phase223,
 * dual_front_scale 与 scale_y 同值)。
 * GPU phase225: api=44/45 会话 plane2 等比任意
 * 百分比缩放 present (surface 为缩放百分比
 * 10..400 整数非打包非句柄, 不登记 pending2,
 * api=44 最近邻/api=45 双线性; 已绑槽优先未绑/
 * 失效回退首个存续 fb, 坏值/无会话/无存续 fb
 * EINVAL 不变更, blank 期 -EBUSY 入会话失败账
 * 缩放账不改; plane2_front_scale 与 scale_y
 * 同值, 帧/失败/滤波账同 api=38/39)。
 * GPU phase227: api=48/49 会话双面反组合缩放
 * present (surface=primary_x*1000000+
 * primary_y*1000+plane2 打包整数, 主屏非等比 +
 * plane2 等比任意百分比, 三轴各 10..400 先全校验
 * 任一坏值/无会话 EINVAL 双面不动不半呈, api=48
 * 最近邻/api=49 双线性; 先 plane2 后主屏同槽,
 * 部分失败口径同 phase223/226, 双面皆成功计
 * dual_frames 并更新 dual_rmixed 分账, dual_mixed
 * 与 dual_front 账不冒充反组合面, 关会话全清,
 * 查询同报, exec_display=3)。
 * GPU phase228: api=50/51 会话双面四轴独立缩放
 * present (surface=primary_x*1000000000+
 * primary_y*1000000+plane2_x*1000+plane2_y 打包
 * 整数扩位, 主屏与 plane2 各非等比, 四轴各
 * 10..400 先全校验任一坏值/无会话 EINVAL 双面
 * 不动不半呈, api=50 最近邻/api=51 双线性; 先
 * plane2 后主屏同槽, 部分失败口径同
 * phase223/226/227, 双面皆成功计 dual_frames 并
 * 更新 dual_quad 分账, dual_mixed/dual_rmixed/
 * dual_front 账不冒充四轴面, 关会话全清, 查询
 * 同报, exec_display=3)。
 * GPU phase229: api=52/53 会话双面异槽四轴独立
 * 缩放 present (surface=primary_slot*10^13+
 * plane2_slot*10^12+primary_x*10^9+primary_y*10^6+
 * plane2_x*1000+plane2_y 打包整数扩位非句柄不登记
 * pending/pending2, 两槽各 1..3 且须异槽, 四轴各
 * 10..400, 槽/轴/两槽 fb 存在性先全校验任一坏值/
 * 同槽/缺 fb/无会话 EINVAL 双面不动不半呈, api=52
 * 最近邻/api=53 双线性; 先 plane2 槽后主屏槽,
 * plane2 blank 失败恢复原 plane2 绑定, plane2 已
 * 呈主屏失败不回滚且 plane2 绑定为请求槽, 部分
 * 失败口径同 phase223/226/227/228, 双面皆成功计
 * dual_frames 并更新 dual_xslot 分账 (含两槽号),
 * dual_quad/dual_mixed/dual_rmixed/dual_front 账
 * 不冒充异槽面, 单面/同槽四轴 present 亦不改
 * dual_xslot 账, 关会话全清, 查询同报,
 * exec_display=3)。
 * GPU phase230: api=52/53 异槽面三槽轮转分账
 * (双面皆成功才入账: exec_session_dual_xslot_
 * pair_mask 按有序槽对位 (primary-1)*3+(plane2-1)
 * 累积六种有序对, exec_session_dual_xslot_
 * pair_count 为 mask 置位数, exec_session_dual_
 * xslot_rotations 计与上一成功有序对不同次数
 * (首成功/同对重复不计, EINVAL/部分失败不入账),
 * 关会话全清, 查询同报)。
 * GPU phase231: 轮转账与单面/同槽四轴交叉复核
 * (api=36 单面主屏/api=38 单面 plane2/api=50/51
 * 同槽四轴 present 在首个异槽成功前后交叉均不入
 * pair_mask/rotations 账, 亦不重置上一成功有序对:
 * 交叉后同对异槽重复仍不计轮转, 异对才计)。
 * GPU phase232: 轮转账与组合/反组合双面交叉复核
 * (api=46/47 组合与 api=48/49 反组合双面 present
 * 在首个异槽成功前后交叉均不入 pair_mask/
 * rotations 账, 亦不重置上一成功有序对: 交叉后
 * 同对异槽重复仍不计轮转, 异对才计; dual_frames
 * 与 dual_mixed/dual_rmixed 分账照常计)。
 * GPU phase233: 轮转账与双面同帧等比/非等比及
 * plane2 等比交叉复核 (api=40/41 双面非等比、
 * api=42/43 双面等比、api=44/45 plane2 等比
 * present 在首个异槽成功前后交叉均不入
 * pair_mask/rotations 账, 亦不重置上一成功有序
 * 对: 交叉后同对异槽重复仍不计轮转, 异对才计;
 * api=40-43 计 dual_frames 并更新 dual_front
 * 分账, api=44/45 单面不计 dual_frames、只更新
 * plane2_front 分账)。
 * GPU phase234: 轮转账与单面等比/非等比交叉复核
 * (api=31 主屏原样、api=32/33 主屏四档等比、
 * api=34/35 主屏任意等比、api=36/37 主屏非等比、
 * api=38/39 plane2 非等比 present 在首个异槽
 * 成功前后交叉均不入 pair_mask/rotations 账, 亦
 * 不重置上一成功有序对: 交叉后同对异槽重复仍不
 * 计轮转, 异对才计; 单面 present 不计
 * dual_frames, 只更新 primary_front/plane2_front
 * 分账)。
 * GPU phase235: 轮转账与失败面交叉复核 (api=52/53
 * 同槽/槽越界/坏轴/缺槽 EINVAL 先校验双面不动,
 * plane2 blank 失败恢复原绑定, 主屏 blank 部分
 * 失败 plane2 已呈不回滚, 三类失败均不入
 * pair_mask/rotations 账, 亦不重置上一成功有序
 * 对: 失败后同对重复仍不计轮转, 异对成功才计;
 * EINVAL 不计 dual_present_failures, blank/部分
 * 失败计之, dual_frames 只计双面皆成功)。
 * GPU phase236: 轮转账与关会话/释放槽重建交叉
 * 复核 (释放上一成功有序对任一槽后缺槽 EINVAL
 * 不入 pair_mask/rotations 账、不重置上一对,
 * 重建该槽后同对重复仍不计轮转, 异对才计;
 * api=11 关会话全清 pair_mask/rotations/上一对,
 * 关后重建首成功不计轮转, 即使与关前末对同对
 * 亦只按新会话首成功入 mask)。
 * GPU phase237: 轮转账与注销/替换执行器交叉复核
 * (api=-1 注销执行器同关会话全清 pair_mask/
 * rotations/上一对, 重复注销幂等, 注销后重建
 * 首成功不计轮转, 即使与注销前末对同对亦只按
 * 新会话首成功入 mask; api=2/3 替换执行器创建
 * 失败 (absent) 保留旧注册态与会话, 不入
 * pair_mask/rotations 账、不重置上一对, 失败后
 * 同对重复仍不计轮转, 异对才计; 替换成功同关
 * 会话口径维持 phase190)。
 * GPU phase238: 轮转账与 surface/pending 登记交叉
 * 复核 (api=5/6 双 pending 登记/清除/重登记与负
 * 句柄拒、非法 api 均不入 pair_mask/rotations
 * 账、不重置上一成功有序对: 清/重登记后同对
 * 重复仍不计轮转, 异对才计; api=52/53 打包面
 * 非句柄不登记 pending/pending2; api=11 关会话
 * 与 api=-1 注销全清轮转账而双 pending 登记
 * 保留, 重建首成功不计轮转)。
 * GPU phase239: 轮转账与单面 present 交叉复核
 * (api=4 主屏一步帧与 api=7 第二屏一步帧均不入
 * pair_mask/rotations 账、不计 dual_frames、不
 * 重置上一成功有序对: 单面 present 后同对重复
 * 仍不计轮转, 异对才计; api=4/7 负句柄拒不
 * 变更; api=11 关会话全清后单面 present 不入
 * 账, 重建首成功不计轮转, 其后单面 present
 * 亦不重置上一对)。
 * GPU phase240: 轮转账与 api=8/9 plane2 一步帧
 * 交叉复核 (api=8 独立 plane2 合成一步帧与
 * api=9 guest fb 直供 plane2 一步帧均不入
 * pair_mask/rotations 账、不计 dual_frames、不
 * 重置上一成功有序对: plane2 一步帧后同对重复
 * 仍不计轮转, 异对才计; api=8/9 负句柄拒不
 * 变更; api=11 关会话全清后 plane2 一步帧不入
 * 账, 重建首成功不计轮转, 其后 plane2 一步帧
 * 亦不重置上一对)。
 * GPU phase241: 轮转账与 api=14 释放槽交叉复核
 * (释放非上一成功有序对槽、重复释放未建槽与
 * 坏槽0/4 拒、全槽依次释放后缺槽 EINVAL 均不入
 * pair_mask/rotations 账、不计 dual_frames、不
 * 重置上一成功有序对: 释放后同对重复仍不计
 * 轮转, 异对才计; api=11 关会话全清后 api=14
 * 释放拒不入账, 重建首成功不计轮转, 其后释放
 * 非上一对槽亦不重置上一对; phase236 释放
 * 上一对槽面维持)。
 * GPU phase242: 轮转账与 api=15/16/17 内容写入
 * 交叉复核 (api=15 全面写入/api=16 矩形脏区
 * 写入/api=17 fb 间矩形拷贝均不入
 * pair_mask/rotations 账、不计 dual_frames、不
 * 重置上一成功有序对: 内容写入后同对重复仍不计
 * 轮转, 异对才计; 坏槽/零宽/同槽拷贝拒不变更;
 * api=11 关会话全清后 api=15/16/17 无会话拒不
 * 入账, 重建首成功不计轮转, 其后内容写入亦不
 * 重置上一对; writes/rect 分账照常推进)。
 * api=11 关闭持久会话 (下次 api=10
 * 重建; 注销/替换执行器同关会话防陈旧回调); api=4 执行一帧
 * draw+compute+present (phase13, surface 非零登记并用之,
 * surface=0 用已登记面、无登记才离屏, 不再覆盖登记)。
 * 负句柄/非法 api 确定性 EINVAL 且不变更。JSON 增
 * surface_pending/exec_surface_source (argument/registered/
 * offscreen/none) 供 Seltran 判读真调用面; GPU phase186 增
 * surface2_pending/surface2_registered/executor_absent, phase187
 * 增 exec_display/exec_surface2_source/presents_frame/
 * presents_frame2, phase188 增 exec_content/plane2_checksum,
 * phase189 增 exec_guest_fb_id。
 * 无驱动
 * 创建失败如实 ok=false+err_code 负 errno 非零 (absent 不回
 * err_code=0 冒充成功), 软件档
 * 参数照常回填不冒充。真机未验证不宣称直调/上屏成功。 */
static uk_gpu_executor_ctx *g_gpu_executor;
/* GPU phase210: gpuExecutor 并发调用进程级分账 (入口
 * 分发/锁外原子更新, JSON 查询同报; 关会话/注销执行器
 * 不清除, 与会话级账分开)。inflight 含本轮调用,
 * overlapped 计进入时已有在飞调用的重叠/嵌套调用。 */
static uint64_t g_gpu_executor_calls;
static int g_gpu_executor_inflight;
static int g_gpu_executor_inflight_peak;
static uint64_t g_gpu_executor_overlapped_calls;
/* GPU phase185: Seltran surface 先于执行器到达的 pending 登记
 * (句柄所有权归 app 层, 本面只保存/转交)。 */
static uint64_t g_gpu_pending_surface;
/* GPU phase186: 第二屏 surface2 先于执行器到达的 pending2 登记,
 * 与主屏 pending 独立 (清一屏不清另一屏)。 */
static uint64_t g_gpu_pending_surface2;
/* MACHINE-DIRECT phase13: JNI 面真驱动一帧 draw+compute+present。
 * 临时 vgpu 经执行器一步注册 (无执行器软件档): set_mode ->
 * DRAW_TRI + COMPUTE_MATMUL16 同批 submit -> present (有执行器
 * 走 present_frame 登记面, 无执行器离屏 present rc=1)。完成
 * 证据经 phase8 记账点入 phase6 单一账本: 宿主回调真完成且
 * is_real 才 passthrough, 软件/离屏 simulate, 失败不记账。
 * compute 结果回读校验 (C[0]=1/C[17]=2), 不冒充已执行。
 * 返回 0 或负 errno; present_rc/frame_seq/compute_ok 出参。 */
/* GPU phase189: guest fb 直供一步帧的 guest 侧登记: 分配对象
 * 并写入 guest 图案 (对角条纹, 与主帧镜像/phase188 核心
 * 渐变棋盘均不同), 经 DRM ADDFB2 真注册为 guest fb 后由
 * uk_vgpu_plane2_guest_fb_frame 直供 plane2 合成; fb/对象
 * 保留至临时 vgpu 销毁统一回收, 本面不提前释放冒充直供。 */
static int jni_gpu_guest_fb_frame(uk_vgpu *v, int client,
                                  const uk_vgpu_mode *mode,
                                  uint64_t *plane2_checksum,
                                  uint32_t *guest_fb_id) {
    uint32_t x, y; int obj, rc; size_t pitch;
    uint8_t *row; uint8_t arg[104]; uint32_t fb_id;
    *guest_fb_id = 0;
    pitch = (size_t)mode->w * 4;
    obj = uk_vgpu_alloc(v, client, UK_VGPU_OBJ_BUFFER,
                        pitch * mode->h);
    if (obj < 0) return obj;
    row = (uint8_t *)malloc(pitch);
    if (!row) return -UK_HW_ENOMEM;
    rc = 0;
    for (y = 0; y < mode->h && !rc; y++) {
        for (x = 0; x < mode->w; x++) {
            uint8_t *px = row + (size_t)x * 4;
            px[0] = (uint8_t)(((x + y) >> 4) & 1u ? 255u : 32u);
            px[1] = (uint8_t)((x >> 4) & 1u ? 200u : 40u);
            px[2] = (uint8_t)((y >> 4) & 1u ? 180u : 60u);
            px[3] = 255u;
        }
        rc = uk_vgpu_write(v, client, obj,
                           (uint64_t)y * pitch, row,
                           (uint32_t)pitch);
    }
    free(row);
    if (rc) return rc;
    memset(arg, 0, sizeof(arg));
    memcpy(arg + 4, &mode->w, 4);
    memcpy(arg + 8, &mode->h, 4);
    { uint32_t fmt = UK_DRM_FORMAT_ABGR8888;
      uint32_t handle = (uint32_t)obj;
      uint32_t p32 = (uint32_t)pitch;
      memcpy(arg + 12, &fmt, 4);
      memcpy(arg + 20, &handle, 4);
      memcpy(arg + 36, &p32, 4); }
    rc = uk_vgpu_drm_ioctl(v, client,
                           UK_DRM_IOCTL_MODE_ADDFB2,
                           arg, sizeof(arg), NULL, NULL);
    if (rc) return rc;
    memcpy(&fb_id, arg, 4);
    if (!fb_id) return -UK_HW_EINVAL;
    *guest_fb_id = fb_id;
    return uk_vgpu_plane2_guest_fb_frame(v, client, fb_id,
                                         plane2_checksum);
}
/* GPU phase190: 持久 vgpu 会话面。api=9 的 guest fb 随临时
 * vgpu 销毁, 跨 gpuExecutor 调用无会话延续; 本面保留会话
 * vgpu/client/guest fb 对象, api=10 每帧复用同一 fb_id 直供
 * plane2 (内容代次推进使帧可分账), frame2_seq 续计不重置。
 * api=11 关闭; 注销/替换执行器同关 (会话 vgpu 持执行器回调,
 * 不留陈旧指针)。全部在 uk_jni_lock 内串行, 无并发面。 */
static uk_vgpu *g_gpu_session_v;
static int g_gpu_session_client = -1;
static int g_gpu_session_obj = -1;
static uint32_t g_gpu_session_fb_id;
/* GPU phase191: 会话第二 guest fb (api=12 建, 与首 fb 交替
 * 直供 plane2, 内容图案/代次标记与首 fb 分账)。 */
static int g_gpu_session_obj2 = -1;
static uint32_t g_gpu_session_fb2_id;
/* GPU phase192: 会话第三 guest fb (api=13 建, 上限三 fb)。 */
static int g_gpu_session_obj3 = -1;
static uint32_t g_gpu_session_fb3_id;
static uk_vgpu_mode g_gpu_session_mode;
static uint64_t g_gpu_session_frames;
/* GPU phase194: plane2 当前绑定槽 0=未绑/1..3=首/二/三 fb。 */
static int g_gpu_session_plane2_slot;
/* GPU phase211: 会话 present 失败分账 (关会话全清, 单 fb
 * 释放保留会话级账; bound_unpresented=已绑槽末次合成
 * 未成功 present, 成功 present/释放已绑槽清)。 */
static uint64_t g_gpu_session_present_failures;
static int g_gpu_session_last_present_rc;
static int g_gpu_session_bound_unpresented;
/* GPU phase212: 一步帧 (api=7/8/9) present 失败进程级
 * 分账 (临时 vgpu 每帧新建无会话绑定面, 失败只计
 * failures/last_rc/last_api, 内容校验和照报不回滚;
 * blank 偏好 api=28 设置并在合成后、present 前应用
 * 于临时 vgpu, 关会话/注销执行器不清除, 同 pending
 * 登记口径保留供 Seltran 生命周期判读)。 */
static uint64_t g_gpu_onestep_present_failures;
static int g_gpu_onestep_last_present_rc;
static int g_gpu_onestep_last_present_api;
static int g_gpu_onestep_plane2_blank;
/* GPU phase213: api=4 主屏一步帧同账扩 (last_api=4
 * 区分, failures 与 api=7/8/9 同进程级账); 主屏
 * blank 偏好 api=29 设置, 与 plane2 偏好独立,
 * 合成后、present 前应用于临时 vgpu。 */
static int g_gpu_onestep_primary_blank;
/* GPU phase215: 会话主屏 present 独立分账 (api=31,
 * 与 plane2 会话帧账/失败账独立, 关会话全清;
 * blank 期 present -EBUSY 计 failures 不计 frames)。 */
static uint64_t g_gpu_session_primary_frames;
static uint64_t g_gpu_session_primary_present_failures;
static int g_gpu_session_primary_last_present_rc;
/* GPU phase216: 会话主屏 front 内容绑定分账 (末次成功
 * api=31 所呈 guest fb 槽与 front FNV-1a, 关会话全清;
 * blank/失败不改, 与 plane2 checksum 独立)。 */
static uint64_t g_gpu_session_primary_front_checksum;
static int g_gpu_session_primary_front_slot;
/* GPU phase217: 末次成功 api=31 是否回退首个存续 fb
 * (已绑面/无 fb 面 0, 关会话全清)。 */
static int g_gpu_session_primary_front_fallback;
/* GPU phase218: 末次成功主屏 present 缩放百分比
 * (api=31 绑面 100, 无 fb 面 0, 关会话全清)。 */
static int g_gpu_session_primary_front_scale;
/* GPU phase221: 末次成功主屏 present y 轴缩放百分比
 * (等比面同 front_scale, 无 fb 面 0, 关会话全清)。 */
static int g_gpu_session_primary_front_scale_y;
/* GPU phase219: 末次成功主屏 present 滤波 (0 无 fb,
 * 1 最近邻, 2 双线性, 关会话全清)。 */
static int g_gpu_session_primary_front_filter;
/* GPU phase222: 末次成功 plane2 present 缩放/滤波
 * (api=10/12/13 面 100/100/1, 关会话全清)。 */
static int g_gpu_session_plane2_front_scale;
static int g_gpu_session_plane2_front_scale_y;
static int g_gpu_session_plane2_front_filter;
/* GPU phase223: 双面同帧 present 分账 (双面皆成功才计
 * frames 并更新缩放/滤波, present 部分失败计 failures,
 * 校验 EINVAL 不计, 关会话全清)。 */
static uint64_t g_gpu_session_dual_frames;
static uint64_t g_gpu_session_dual_present_failures;
static int g_gpu_session_dual_front_scale;
static int g_gpu_session_dual_front_scale_y;
static int g_gpu_session_dual_front_filter;
/* GPU phase226: 双面组合 present 分账 (主屏等比任意
 * 百分比 + plane2 非等比, 双面皆成功才更新, 关清)。 */
static int g_gpu_session_dual_mixed_primary_scale;
static int g_gpu_session_dual_mixed_plane2_scale;
static int g_gpu_session_dual_mixed_plane2_scale_y;
static int g_gpu_session_dual_mixed_filter;
/* GPU phase227: 双面反组合 present 分账 (主屏非等比
 * + plane2 等比任意百分比, 双面皆成功才更新, 关清)。 */
static int g_gpu_session_dual_rmixed_primary_scale;
static int g_gpu_session_dual_rmixed_primary_scale_y;
static int g_gpu_session_dual_rmixed_plane2_scale;
static int g_gpu_session_dual_rmixed_filter;
/* GPU phase228: 双面四轴独立 present 分账 (主屏与
 * plane2 各非等比, 双面皆成功才更新, 关清)。 */
static int g_gpu_session_dual_quad_primary_scale;
static int g_gpu_session_dual_quad_primary_scale_y;
static int g_gpu_session_dual_quad_plane2_scale;
static int g_gpu_session_dual_quad_plane2_scale_y;
static int g_gpu_session_dual_quad_filter;
/* GPU phase229: 双面异槽四轴 present 分账 (主屏槽与
 * plane2 槽不同, 双面皆成功才更新, 关清)。 */
static int g_gpu_session_dual_xslot_primary_slot;
static int g_gpu_session_dual_xslot_plane2_slot;
static int g_gpu_session_dual_xslot_primary_scale;
static int g_gpu_session_dual_xslot_primary_scale_y;
static int g_gpu_session_dual_xslot_plane2_scale;
static int g_gpu_session_dual_xslot_plane2_scale_y;
static int g_gpu_session_dual_xslot_filter;
/* GPU phase230: 异槽三槽轮转分账 (有序槽对 mask +
 * 与上一成功有序对不同次数, 双面皆成功才更新,
 * 关清; pair_count 查询时由 mask 置位数现算)。 */
static int g_gpu_session_dual_xslot_pair_mask;
static uint64_t g_gpu_session_dual_xslot_rotations;
/* GPU phase195: 会话 guest 内容外部写入成功计数 (关会话清零,
 * 单 fb 释放/重建保留会话级账)。 */
static uint64_t g_gpu_session_writes;
/* GPU phase196: 矩形脏区写入成功计数 + 末成功矩形
 * (关会话清零, 单 fb 释放/重建保留会话级账)。 */
static uint64_t g_gpu_session_rect_writes;
static uint32_t g_gpu_session_rect_x, g_gpu_session_rect_y;
static uint32_t g_gpu_session_rect_w, g_gpu_session_rect_h;
/* GPU phase197: fb 间矩形拷贝成功计数 + 末成功拷贝
 * src/dst 槽与矩形 (关会话清零, 单 fb 释放/重建保留)。 */
static uint64_t g_gpu_session_rect_copies;
static int g_gpu_session_copy_src, g_gpu_session_copy_dst;
static uint32_t g_gpu_session_copy_x, g_gpu_session_copy_y;
static uint32_t g_gpu_session_copy_w, g_gpu_session_copy_h;
/* GPU phase198: fb 间异坐标矩形拷贝成功计数 + 末成功拷贝
 * src/dst 槽与源/目标坐标尺寸 (关会话清零, 单 fb 释放/
 * 重建保留会话级账)。 */
static uint64_t g_gpu_session_offset_copies;
static int g_gpu_session_ocopy_src, g_gpu_session_ocopy_dst;
static uint32_t g_gpu_session_ocopy_sx, g_gpu_session_ocopy_sy;
static uint32_t g_gpu_session_ocopy_dx, g_gpu_session_ocopy_dy;
static uint32_t g_gpu_session_ocopy_w, g_gpu_session_ocopy_h;
/* GPU phase199: 同槽重叠矩形拷贝成功计数 + 末成功拷贝
 * 槽与源/目标坐标尺寸 (关会话清零, 单 fb 释放/重建保留)。 */
static uint64_t g_gpu_session_overlap_copies;
static int g_gpu_session_vcopy_slot;
static uint32_t g_gpu_session_vcopy_sx, g_gpu_session_vcopy_sy;
static uint32_t g_gpu_session_vcopy_dx, g_gpu_session_vcopy_dy;
static uint32_t g_gpu_session_vcopy_w, g_gpu_session_vcopy_h;
/* GPU phase200: 跨槽缩放矩形拷贝成功计数 + 末成功拷贝
 * src/dst 槽与源/目标坐标尺寸倍率 (关会话清零, 单 fb
 * 释放/重建保留会话级账)。 */
static uint64_t g_gpu_session_scale_copies;
static int g_gpu_session_scopy_src, g_gpu_session_scopy_dst;
static uint32_t g_gpu_session_scopy_sx, g_gpu_session_scopy_sy;
static uint32_t g_gpu_session_scopy_dx, g_gpu_session_scopy_dy;
static uint32_t g_gpu_session_scopy_sw, g_gpu_session_scopy_sh;
static uint32_t g_gpu_session_scopy_dw, g_gpu_session_scopy_dh;
static uint32_t g_gpu_session_scopy_scale;
/* GPU phase201: 跨槽双线性缩放矩形拷贝成功计数 + 末成功
 * 拷贝 src/dst 槽与源/目标坐标尺寸倍率 (关会话清零, 单
 * fb 释放/重建保留会话级账, 与 phase200 最近邻独立)。 */
static uint64_t g_gpu_session_bilinear_copies;
static int g_gpu_session_bcopy_src, g_gpu_session_bcopy_dst;
static uint32_t g_gpu_session_bcopy_sx, g_gpu_session_bcopy_sy;
static uint32_t g_gpu_session_bcopy_dx, g_gpu_session_bcopy_dy;
static uint32_t g_gpu_session_bcopy_sw, g_gpu_session_bcopy_sh;
static uint32_t g_gpu_session_bcopy_dw, g_gpu_session_bcopy_dh;
static uint32_t g_gpu_session_bcopy_scale;
/* GPU phase202: 任意目标尺寸两步暂存 (api=22) + 任意尺寸
 * 缩放拷贝成功计数/末成功拷贝 (api=23, 关会话全清, 单
 * fb 释放/重建保留会话级账, 与 phase200/201 独立)。 */
static uint32_t g_gpu_session_staged_dw, g_gpu_session_staged_dh;
static uint32_t g_gpu_session_staged_filter;
/* GPU phase205: 暂存跨 api=25/26 保留分账 (关会话全清,
 * 单 fb 释放/重建与重暂存/清暂存保留会话级账;
 * cross_pending 为内部待复用标记, 重暂存/清暂存清)。 */
static uint64_t g_gpu_session_staged_uses;
static uint64_t g_gpu_session_staged_cross_copies;
/* GPU phase208: api=15/16 内容写入跨暂存独立分账
 * (关会话全清, 重暂存/清暂存保留会话级账)。 */
static uint64_t g_gpu_session_staged_cross_writes;
/* GPU phase209: api=10/12/13 会话帧跨暂存独立分账
 * (关会话全清, 重暂存/清暂存保留会话级账)。 */
static uint64_t g_gpu_session_staged_cross_frames;
static uint64_t g_gpu_session_staged_reuses;
static int g_gpu_session_staged_cross_pending;
static uint64_t g_gpu_session_arbitrary_copies;
static int g_gpu_session_acopy_src, g_gpu_session_acopy_dst;
static uint32_t g_gpu_session_acopy_sx, g_gpu_session_acopy_sy;
static uint32_t g_gpu_session_acopy_dx, g_gpu_session_acopy_dy;
static uint32_t g_gpu_session_acopy_sw, g_gpu_session_acopy_sh;
static uint32_t g_gpu_session_acopy_dw, g_gpu_session_acopy_dh;
static uint32_t g_gpu_session_acopy_filter;
/* GPU phase203: 同槽任意尺寸缩放重叠拷贝成功计数 + 末
 * 成功拷贝槽与源/目标坐标尺寸 filter (关会话全清, 单
 * fb 释放/重建保留会话级账, 与 phase199/202 独立)。 */
static uint64_t g_gpu_session_overlap_arbitrary_copies;
static int g_gpu_session_aocopy_slot;
static uint32_t g_gpu_session_aocopy_sx, g_gpu_session_aocopy_sy;
static uint32_t g_gpu_session_aocopy_dx, g_gpu_session_aocopy_dy;
static uint32_t g_gpu_session_aocopy_sw, g_gpu_session_aocopy_sh;
static uint32_t g_gpu_session_aocopy_dw, g_gpu_session_aocopy_dh;
static uint32_t g_gpu_session_aocopy_filter;
/* GPU phase204: 同槽整数倍率缩放重叠拷贝成功计数 + 末
 * 成功拷贝槽与源/目标坐标尺寸倍率 (最近邻/双线性独立,
 * 关会话全清, 单 fb 释放/重建保留会话级账)。 */
static uint64_t g_gpu_session_overlap_scale_copies;
static int g_gpu_session_socopy_slot;
static uint32_t g_gpu_session_socopy_sx, g_gpu_session_socopy_sy;
static uint32_t g_gpu_session_socopy_dx, g_gpu_session_socopy_dy;
static uint32_t g_gpu_session_socopy_sw, g_gpu_session_socopy_sh;
static uint32_t g_gpu_session_socopy_dw, g_gpu_session_socopy_dh;
static uint32_t g_gpu_session_socopy_scale;
static uint64_t g_gpu_session_overlap_bilinear_copies;
static int g_gpu_session_bocopy_slot;
static uint32_t g_gpu_session_bocopy_sx, g_gpu_session_bocopy_sy;
static uint32_t g_gpu_session_bocopy_dx, g_gpu_session_bocopy_dy;
static uint32_t g_gpu_session_bocopy_sw, g_gpu_session_bocopy_sh;
static uint32_t g_gpu_session_bocopy_dw, g_gpu_session_bocopy_dh;
static uint32_t g_gpu_session_bocopy_scale;
static void jni_gpu_session_close(void) {
    if (g_gpu_session_v) uk_vgpu_destroy(g_gpu_session_v);
    g_gpu_session_v = NULL;
    g_gpu_session_client = -1;
    g_gpu_session_obj = -1;
    g_gpu_session_fb_id = 0;
    g_gpu_session_obj2 = -1; /* GPU phase191 */
    g_gpu_session_fb2_id = 0;
    g_gpu_session_obj3 = -1; /* GPU phase192 */
    g_gpu_session_fb3_id = 0;
    g_gpu_session_frames = 0;
    g_gpu_session_plane2_slot = 0; /* GPU phase194 */
    g_gpu_session_present_failures = 0; /* GPU phase211 */
    g_gpu_session_last_present_rc = 0;
    g_gpu_session_bound_unpresented = 0;
    g_gpu_session_primary_frames = 0; /* GPU phase215 */
    g_gpu_session_primary_present_failures = 0;
    g_gpu_session_primary_last_present_rc = 0;
    g_gpu_session_primary_front_checksum = 0; /* GPU phase216 */
    g_gpu_session_primary_front_slot = 0;
    g_gpu_session_primary_front_fallback = 0; /* GPU phase217 */
    g_gpu_session_primary_front_scale = 0; /* GPU phase218 */
    g_gpu_session_primary_front_scale_y = 0; /* GPU phase221 */
    g_gpu_session_primary_front_filter = 0; /* GPU phase219 */
    g_gpu_session_plane2_front_scale = 0; /* GPU phase222 */
    g_gpu_session_plane2_front_scale_y = 0;
    g_gpu_session_plane2_front_filter = 0;
    g_gpu_session_dual_frames = 0; /* GPU phase223 */
    g_gpu_session_dual_present_failures = 0;
    g_gpu_session_dual_front_scale = 0;
    g_gpu_session_dual_front_scale_y = 0;
    g_gpu_session_dual_front_filter = 0;
    g_gpu_session_dual_mixed_primary_scale = 0; /* GPU phase226 */
    g_gpu_session_dual_mixed_plane2_scale = 0;
    g_gpu_session_dual_mixed_plane2_scale_y = 0;
    g_gpu_session_dual_mixed_filter = 0;
    g_gpu_session_dual_rmixed_primary_scale = 0; /* GPU phase227 */
    g_gpu_session_dual_rmixed_primary_scale_y = 0;
    g_gpu_session_dual_rmixed_plane2_scale = 0;
    g_gpu_session_dual_rmixed_filter = 0;
    g_gpu_session_dual_quad_primary_scale = 0; /* GPU phase228 */
    g_gpu_session_dual_quad_primary_scale_y = 0;
    g_gpu_session_dual_quad_plane2_scale = 0;
    g_gpu_session_dual_quad_plane2_scale_y = 0;
    g_gpu_session_dual_quad_filter = 0;
    g_gpu_session_dual_xslot_primary_slot = 0; /* GPU phase229 */
    g_gpu_session_dual_xslot_plane2_slot = 0;
    g_gpu_session_dual_xslot_primary_scale = 0;
    g_gpu_session_dual_xslot_primary_scale_y = 0;
    g_gpu_session_dual_xslot_plane2_scale = 0;
    g_gpu_session_dual_xslot_plane2_scale_y = 0;
    g_gpu_session_dual_xslot_filter = 0;
    g_gpu_session_dual_xslot_pair_mask = 0; /* GPU phase230 */
    g_gpu_session_dual_xslot_rotations = 0;
    g_gpu_session_writes = 0; /* GPU phase195 */
    g_gpu_session_rect_writes = 0; /* GPU phase196 */
    g_gpu_session_rect_x = g_gpu_session_rect_y = 0;
    g_gpu_session_rect_w = g_gpu_session_rect_h = 0;
    g_gpu_session_rect_copies = 0; /* GPU phase197 */
    g_gpu_session_copy_src = g_gpu_session_copy_dst = 0;
    g_gpu_session_copy_x = g_gpu_session_copy_y = 0;
    g_gpu_session_copy_w = g_gpu_session_copy_h = 0;
    g_gpu_session_offset_copies = 0; /* GPU phase198 */
    g_gpu_session_ocopy_src = g_gpu_session_ocopy_dst = 0;
    g_gpu_session_ocopy_sx = g_gpu_session_ocopy_sy = 0;
    g_gpu_session_ocopy_dx = g_gpu_session_ocopy_dy = 0;
    g_gpu_session_ocopy_w = g_gpu_session_ocopy_h = 0;
    g_gpu_session_overlap_copies = 0; /* GPU phase199 */
    g_gpu_session_vcopy_slot = 0;
    g_gpu_session_vcopy_sx = g_gpu_session_vcopy_sy = 0;
    g_gpu_session_vcopy_dx = g_gpu_session_vcopy_dy = 0;
    g_gpu_session_vcopy_w = g_gpu_session_vcopy_h = 0;
    g_gpu_session_scale_copies = 0; /* GPU phase200 */
    g_gpu_session_scopy_src = g_gpu_session_scopy_dst = 0;
    g_gpu_session_scopy_sx = g_gpu_session_scopy_sy = 0;
    g_gpu_session_scopy_dx = g_gpu_session_scopy_dy = 0;
    g_gpu_session_scopy_sw = g_gpu_session_scopy_sh = 0;
    g_gpu_session_scopy_dw = g_gpu_session_scopy_dh = 0;
    g_gpu_session_scopy_scale = 0;
    g_gpu_session_bilinear_copies = 0; /* GPU phase201 */
    g_gpu_session_bcopy_src = g_gpu_session_bcopy_dst = 0;
    g_gpu_session_bcopy_sx = g_gpu_session_bcopy_sy = 0;
    g_gpu_session_bcopy_dx = g_gpu_session_bcopy_dy = 0;
    g_gpu_session_bcopy_sw = g_gpu_session_bcopy_sh = 0;
    g_gpu_session_bcopy_dw = g_gpu_session_bcopy_dh = 0;
    g_gpu_session_bcopy_scale = 0;
    g_gpu_session_staged_dw = g_gpu_session_staged_dh = 0;
    g_gpu_session_staged_filter = 0; /* GPU phase202 */
    g_gpu_session_staged_uses = 0; /* GPU phase205 */
    g_gpu_session_staged_cross_copies = 0;
    g_gpu_session_staged_cross_writes = 0; /* GPU phase208 */
    g_gpu_session_staged_cross_frames = 0; /* GPU phase209 */
    g_gpu_session_staged_reuses = 0;
    g_gpu_session_staged_cross_pending = 0;
    g_gpu_session_arbitrary_copies = 0;
    g_gpu_session_acopy_src = g_gpu_session_acopy_dst = 0;
    g_gpu_session_acopy_sx = g_gpu_session_acopy_sy = 0;
    g_gpu_session_acopy_dx = g_gpu_session_acopy_dy = 0;
    g_gpu_session_acopy_sw = g_gpu_session_acopy_sh = 0;
    g_gpu_session_acopy_dw = g_gpu_session_acopy_dh = 0;
    g_gpu_session_acopy_filter = 0;
    g_gpu_session_overlap_arbitrary_copies = 0; /* GPU phase203 */
    g_gpu_session_aocopy_slot = 0;
    g_gpu_session_aocopy_sx = g_gpu_session_aocopy_sy = 0;
    g_gpu_session_aocopy_dx = g_gpu_session_aocopy_dy = 0;
    g_gpu_session_aocopy_sw = g_gpu_session_aocopy_sh = 0;
    g_gpu_session_aocopy_dw = g_gpu_session_aocopy_dh = 0;
    g_gpu_session_aocopy_filter = 0;
    g_gpu_session_overlap_scale_copies = 0; /* GPU phase204 */
    g_gpu_session_socopy_slot = 0;
    g_gpu_session_socopy_sx = g_gpu_session_socopy_sy = 0;
    g_gpu_session_socopy_dx = g_gpu_session_socopy_dy = 0;
    g_gpu_session_socopy_sw = g_gpu_session_socopy_sh = 0;
    g_gpu_session_socopy_dw = g_gpu_session_socopy_dh = 0;
    g_gpu_session_socopy_scale = 0;
    g_gpu_session_overlap_bilinear_copies = 0;
    g_gpu_session_bocopy_slot = 0;
    g_gpu_session_bocopy_sx = g_gpu_session_bocopy_sy = 0;
    g_gpu_session_bocopy_dx = g_gpu_session_bocopy_dy = 0;
    g_gpu_session_bocopy_sw = g_gpu_session_bocopy_sh = 0;
    g_gpu_session_bocopy_dw = g_gpu_session_bocopy_dh = 0;
    g_gpu_session_bocopy_scale = 0;
}
static int jni_gpu_session_ensure(void) {
    uk_vgpu *v; uk_vgpu_mode mode, mode2;
    int client, obj, rc; size_t pitch; uint32_t x, y;
    uint8_t *row; uint8_t arg[104]; uint32_t fb_id;
    if (g_gpu_session_v && g_gpu_session_fb_id) return 0;
    if (g_gpu_session_v) {
        /* GPU phase193: 首 fb 单独释放后重建 (会话/余 fb/
         * 帧账保留), 同建会话时对角条纹图案与 ADDFB2 口径。 */
        uk_vgpu_mode m = g_gpu_session_mode;
        size_t p = (size_t)m.w * 4; uint32_t xx, yy;
        int o = uk_vgpu_alloc(g_gpu_session_v,
                              g_gpu_session_client,
                              UK_VGPU_OBJ_BUFFER, p * m.h);
        uint8_t *rw, a2[104]; uint32_t f2; int r2 = 0;
        if (o < 0) return o;
        rw = (uint8_t *)malloc(p);
        if (!rw) { uk_vgpu_free(g_gpu_session_v,
                                g_gpu_session_client, o);
                   return -UK_HW_ENOMEM; }
        for (yy = 0; yy < m.h && !r2; yy++) {
            for (xx = 0; xx < m.w; xx++) {
                uint8_t *px = rw + (size_t)xx * 4;
                px[0] = (uint8_t)(((xx + yy) >> 4) & 1u ? 255u : 32u);
                px[1] = (uint8_t)((xx >> 4) & 1u ? 200u : 40u);
                px[2] = (uint8_t)((yy >> 4) & 1u ? 180u : 60u);
                px[3] = 255u;
            }
            r2 = uk_vgpu_write(g_gpu_session_v,
                               g_gpu_session_client, o,
                               (uint64_t)yy * p, rw, (uint32_t)p);
        }
        free(rw);
        if (!r2) {
            memset(a2, 0, sizeof(a2));
            memcpy(a2 + 4, &m.w, 4); memcpy(a2 + 8, &m.h, 4);
            { uint32_t fmt = UK_DRM_FORMAT_ABGR8888;
              uint32_t hd = (uint32_t)o, p32 = (uint32_t)p;
              memcpy(a2 + 12, &fmt, 4);
              memcpy(a2 + 20, &hd, 4);
              memcpy(a2 + 36, &p32, 4); }
            r2 = uk_vgpu_drm_ioctl(g_gpu_session_v,
                                   g_gpu_session_client,
                                   UK_DRM_IOCTL_MODE_ADDFB2,
                                   a2, sizeof(a2), NULL, NULL);
        }
        if (r2) { uk_vgpu_free(g_gpu_session_v,
                               g_gpu_session_client, o);
                  return r2; }
        memcpy(&f2, a2, 4);
        if (!f2) { uk_vgpu_free(g_gpu_session_v,
                                g_gpu_session_client, o);
                   return -UK_HW_EINVAL; }
        g_gpu_session_obj = o; g_gpu_session_fb_id = f2;
        return 0;
    }
    v = uk_gpu_executor_create_vgpu_ex(g_gpu_executor, 0, 2);
    if (!v) return -UK_HW_ENOMEM;
    client = uk_vgpu_client_open(v, 0);
    if (client < 0) { uk_vgpu_destroy(v); return client; }
    if (!uk_vgpu_modes(v, &mode, 1)) {
        uk_vgpu_destroy(v); return -UK_HW_ENODEV;
    }
    rc = uk_vgpu_set_mode(v, &mode);
    mode2 = mode;
    if (!rc) rc = uk_vgpu_set_mode2(v, &mode2);
    if (rc) { uk_vgpu_destroy(v); return rc; }
    pitch = (size_t)mode.w * 4;
    obj = uk_vgpu_alloc(v, client, UK_VGPU_OBJ_BUFFER,
                        pitch * mode.h);
    if (obj < 0) { uk_vgpu_destroy(v); return obj; }
    row = (uint8_t *)malloc(pitch);
    if (!row) { uk_vgpu_destroy(v); return -UK_HW_ENOMEM; }
    rc = 0;
    for (y = 0; y < mode.h && !rc; y++) {
        for (x = 0; x < mode.w; x++) {
            uint8_t *px = row + (size_t)x * 4;
            px[0] = (uint8_t)(((x + y) >> 4) & 1u ? 255u : 32u);
            px[1] = (uint8_t)((x >> 4) & 1u ? 200u : 40u);
            px[2] = (uint8_t)((y >> 4) & 1u ? 180u : 60u);
            px[3] = 255u;
        }
        rc = uk_vgpu_write(v, client, obj,
                           (uint64_t)y * pitch, row,
                           (uint32_t)pitch);
    }
    free(row);
    if (rc) { uk_vgpu_destroy(v); return rc; }
    memset(arg, 0, sizeof(arg));
    memcpy(arg + 4, &mode.w, 4);
    memcpy(arg + 8, &mode.h, 4);
    { uint32_t fmt = UK_DRM_FORMAT_ABGR8888;
      uint32_t handle = (uint32_t)obj;
      uint32_t p32 = (uint32_t)pitch;
      memcpy(arg + 12, &fmt, 4);
      memcpy(arg + 20, &handle, 4);
      memcpy(arg + 36, &p32, 4); }
    rc = uk_vgpu_drm_ioctl(v, client,
                           UK_DRM_IOCTL_MODE_ADDFB2,
                           arg, sizeof(arg), NULL, NULL);
    if (rc) { uk_vgpu_destroy(v); return rc; }
    memcpy(&fb_id, arg, 4);
    if (!fb_id) { uk_vgpu_destroy(v); return -UK_HW_EINVAL; }
    g_gpu_session_v = v;
    g_gpu_session_client = client;
    g_gpu_session_obj = obj;
    g_gpu_session_fb_id = fb_id;
    g_gpu_session_mode = mode;
    g_gpu_session_frames = 0;
    return 0;
}
/* GPU phase191: 会话第二 guest fb 建面。会话不存在先建会话
 * (含首 fb), 再分配第二对象写入反相棋盘图案 (与首 fb 对角
 * 条纹分账) 经 ADDFB2 注册; 已建则复用不重复分配。失败
 * 释放第二对象, 会话与首 fb 保留不回滚。 */
static int jni_gpu_session_ensure_fb2(void) {
    int obj, rc; size_t pitch; uint32_t x, y;
    uint8_t *row; uint8_t arg[104]; uint32_t fb_id;
    uk_vgpu_mode mode;
    if (g_gpu_session_fb2_id) return 0;
    rc = jni_gpu_session_ensure();
    if (rc) return rc;
    mode = g_gpu_session_mode;
    pitch = (size_t)mode.w * 4;
    obj = uk_vgpu_alloc(g_gpu_session_v, g_gpu_session_client,
                        UK_VGPU_OBJ_BUFFER, pitch * mode.h);
    if (obj < 0) return obj;
    row = (uint8_t *)malloc(pitch);
    if (!row) {
        uk_vgpu_free(g_gpu_session_v, g_gpu_session_client, obj);
        return -UK_HW_ENOMEM;
    }
    rc = 0;
    for (y = 0; y < mode.h && !rc; y++) {
        for (x = 0; x < mode.w; x++) {
            uint8_t *px = row + (size_t)x * 4;
            int chk = (int)(((x >> 4) + (y >> 4)) & 1u);
            px[0] = (uint8_t)(chk ? 24u : 232u);
            px[1] = (uint8_t)(chk ? 216u : 48u);
            px[2] = (uint8_t)(chk ? 40u : 200u);
            px[3] = 255u;
        }
        rc = uk_vgpu_write(g_gpu_session_v, g_gpu_session_client,
                           obj, (uint64_t)y * pitch, row,
                           (uint32_t)pitch);
    }
    free(row);
    if (!rc) {
        memset(arg, 0, sizeof(arg));
        memcpy(arg + 4, &mode.w, 4);
        memcpy(arg + 8, &mode.h, 4);
        { uint32_t fmt = UK_DRM_FORMAT_ABGR8888;
          uint32_t handle = (uint32_t)obj;
          uint32_t p32 = (uint32_t)pitch;
          memcpy(arg + 12, &fmt, 4);
          memcpy(arg + 20, &handle, 4);
          memcpy(arg + 36, &p32, 4); }
        rc = uk_vgpu_drm_ioctl(g_gpu_session_v,
                               g_gpu_session_client,
                               UK_DRM_IOCTL_MODE_ADDFB2,
                               arg, sizeof(arg), NULL, NULL);
    }
    if (rc) {
        uk_vgpu_free(g_gpu_session_v, g_gpu_session_client, obj);
        return rc;
    }
    memcpy(&fb_id, arg, 4);
    if (!fb_id) {
        uk_vgpu_free(g_gpu_session_v, g_gpu_session_client, obj);
        return -UK_HW_EINVAL;
    }
    g_gpu_session_obj2 = obj;
    g_gpu_session_fb2_id = fb_id;
    return 0;
}
/* GPU phase192: 会话第三 guest fb 建面。会话不存在先建会话
 * (含首 fb, 不强制建第二 fb, fb_count 按实际已建计), 再
 * 分配第三对象写入竖条纹图案 (与首 fb 对角条纹/第二 fb
 * 反相棋盘分账) 经 ADDFB2 注册; 已建复用。失败释放第三
 * 对象, 会话与既有 fb 保留。会话 fb 上限三, 无第四面。 */
static int jni_gpu_session_ensure_fb3(void) {
    int obj, rc; size_t pitch; uint32_t x, y;
    uint8_t *row; uint8_t arg[104]; uint32_t fb_id;
    uk_vgpu_mode mode;
    if (g_gpu_session_fb3_id) return 0;
    rc = jni_gpu_session_ensure();
    if (rc) return rc;
    mode = g_gpu_session_mode;
    pitch = (size_t)mode.w * 4;
    obj = uk_vgpu_alloc(g_gpu_session_v, g_gpu_session_client,
                        UK_VGPU_OBJ_BUFFER, pitch * mode.h);
    if (obj < 0) return obj;
    row = (uint8_t *)malloc(pitch);
    if (!row) {
        uk_vgpu_free(g_gpu_session_v, g_gpu_session_client, obj);
        return -UK_HW_ENOMEM;
    }
    rc = 0;
    for (y = 0; y < mode.h && !rc; y++) {
        for (x = 0; x < mode.w; x++) {
            uint8_t *px = row + (size_t)x * 4;
            int stripe = (int)((x >> 3) & 1u);
            px[0] = (uint8_t)(stripe ? 200u : 56u);
            px[1] = (uint8_t)(stripe ? 64u : 224u);
            px[2] = (uint8_t)(((y >> 4) & 1u) ? 176u : 88u);
            px[3] = 255u;
        }
        rc = uk_vgpu_write(g_gpu_session_v, g_gpu_session_client,
                           obj, (uint64_t)y * pitch, row,
                           (uint32_t)pitch);
    }
    free(row);
    if (!rc) {
        memset(arg, 0, sizeof(arg));
        memcpy(arg + 4, &mode.w, 4);
        memcpy(arg + 8, &mode.h, 4);
        { uint32_t fmt = UK_DRM_FORMAT_ABGR8888;
          uint32_t handle = (uint32_t)obj;
          uint32_t p32 = (uint32_t)pitch;
          memcpy(arg + 12, &fmt, 4);
          memcpy(arg + 20, &handle, 4);
          memcpy(arg + 36, &p32, 4); }
        rc = uk_vgpu_drm_ioctl(g_gpu_session_v,
                               g_gpu_session_client,
                               UK_DRM_IOCTL_MODE_ADDFB2,
                               arg, sizeof(arg), NULL, NULL);
    }
    if (rc) {
        uk_vgpu_free(g_gpu_session_v, g_gpu_session_client, obj);
        return rc;
    }
    memcpy(&fb_id, arg, 4);
    if (!fb_id) {
        uk_vgpu_free(g_gpu_session_v, g_gpu_session_client, obj);
        return -UK_HW_EINVAL;
    }
    g_gpu_session_obj3 = obj;
    g_gpu_session_fb3_id = fb_id;
    return 0;
}
/* GPU phase193: 会话单 fb 释放。slot 1/2/3 对首/第二/第三
 * fb; RMFB 注销 fb 后释放对象, 清槽账, 会话/余 fb/帧账/
 * 双 pending 全保留。无会话/未建槽/坏槽 EINVAL 不变更。 */
static int jni_gpu_session_release_fb(int slot) {
    int *objp; uint32_t *fbp; uint8_t arg[4]; int rc;
    if (!g_gpu_session_v || slot < 1 || slot > 3)
        return -UK_HW_EINVAL;
    objp = slot == 3 ? &g_gpu_session_obj3
         : slot == 2 ? &g_gpu_session_obj2 : &g_gpu_session_obj;
    fbp = slot == 3 ? &g_gpu_session_fb3_id
        : slot == 2 ? &g_gpu_session_fb2_id : &g_gpu_session_fb_id;
    if (!*fbp) return -UK_HW_EINVAL;
    memcpy(arg, fbp, 4);
    rc = uk_vgpu_drm_ioctl(g_gpu_session_v, g_gpu_session_client,
                           UK_DRM_IOCTL_MODE_RMFB,
                           arg, sizeof(arg), NULL, NULL);
    if (rc) return rc;
    if (*objp >= 0)
        uk_vgpu_free(g_gpu_session_v, g_gpu_session_client, *objp);
    *objp = -1; *fbp = 0;
    /* GPU phase194: 释放已绑槽清 plane2 绑定, 他槽保绑定。 */
    if (g_gpu_session_plane2_slot == slot) {
        g_gpu_session_plane2_slot = 0;
        g_gpu_session_bound_unpresented = 0; /* GPU phase211 */
    }
    return 0;
}
/* GPU phase195: 会话 guest 内容外部写入。Seltran 侧像素
 * 写入面: seed 字节确定性填充已建 fb 全面 (px=seed/
 * seed^0x5a/255-seed/255), 内容真变更供下一会话帧合成;
 * 本面不 present、不改 plane2 绑定、不计帧。无会话/
 * 未建槽/坏槽 EINVAL 不变更; 行写失败如实回错不计数
 * (已写行不回滚, 登记)。成功才计 writes 并回报 fb id。
 * GPU phase208: 成功且暂存存续计 staged_cross_writes
 * 并置待复用标记, 暂存 dw/dh/filter 不消费不清;
 * 坏形不计不清, 清暂存后成功不计 cross_writes。 */
static int jni_gpu_session_write_fb(int slot, unsigned seed,
                                    uint32_t *fb_id_out) {
    int obj, rc; uint32_t fb_id, x, y; size_t pitch;
    uint8_t *row;
    *fb_id_out = 0;
    if (!g_gpu_session_v || slot < 1 || slot > 3)
        return -UK_HW_EINVAL;
    obj = slot == 3 ? g_gpu_session_obj3
          : slot == 2 ? g_gpu_session_obj2 : g_gpu_session_obj;
    fb_id = slot == 3 ? g_gpu_session_fb3_id
            : slot == 2 ? g_gpu_session_fb2_id
                        : g_gpu_session_fb_id;
    if (!fb_id || obj < 0) return -UK_HW_EINVAL;
    pitch = (size_t)g_gpu_session_mode.w * 4;
    row = (uint8_t *)malloc(pitch);
    if (!row) return -UK_HW_ENOMEM;
    for (x = 0; x < g_gpu_session_mode.w; x++) {
        uint8_t *px = row + (size_t)x * 4;
        px[0] = (uint8_t)seed;
        px[1] = (uint8_t)(seed ^ 0x5au);
        px[2] = (uint8_t)(255u - seed);
        px[3] = 255u;
    }
    rc = 0;
    for (y = 0; y < g_gpu_session_mode.h && !rc; y++)
        rc = uk_vgpu_write(g_gpu_session_v,
                           g_gpu_session_client, obj,
                           (uint64_t)y * pitch, row,
                           (uint32_t)pitch);
    free(row);
    if (rc) return rc;
    g_gpu_session_writes++;
    /* GPU phase208: 全面写入跨暂存保留/复用分账。 */
    if (g_gpu_session_staged_dw && g_gpu_session_staged_dh) {
        g_gpu_session_staged_cross_writes++;
        g_gpu_session_staged_cross_pending = 1;
    }
    *fb_id_out = fb_id;
    return 0;
}
/* GPU phase196: 会话 guest 内容矩形脏区写入。seed 图案同
 * phase195 全面填充口径, 只真写矩形行段 (逐行偏移
 * y*pitch+x*4 长 w*4), 矩形外字节不触; 不 present、
 * 不改 plane2 绑定、不计帧。无会话/未建槽/坏槽/零宽高/
 * 矩形越会话模式界 EINVAL 不变更 (校验全在首写前);
 * 行写失败如实回错不计数 (已写行不回滚, 登记)。
 * 成功计 writes(全部外部写入)+rect_writes 并记末矩形。
 * GPU phase208: 成功且暂存存续计 staged_cross_writes
 * 并置待复用标记, 同 api=15 全面写入面口径。 */
static int jni_gpu_session_write_rect(int slot, unsigned seed,
                                      uint32_t x, uint32_t y,
                                      uint32_t w, uint32_t h,
                                      uint32_t *fb_id_out) {
    int obj, rc; uint32_t fb_id, i, yy; size_t pitch;
    uint8_t *row;
    *fb_id_out = 0;
    if (!g_gpu_session_v || slot < 1 || slot > 3)
        return -UK_HW_EINVAL;
    obj = slot == 3 ? g_gpu_session_obj3
          : slot == 2 ? g_gpu_session_obj2 : g_gpu_session_obj;
    fb_id = slot == 3 ? g_gpu_session_fb3_id
            : slot == 2 ? g_gpu_session_fb2_id
                        : g_gpu_session_fb_id;
    if (!fb_id || obj < 0) return -UK_HW_EINVAL;
    if (!w || !h || x > g_gpu_session_mode.w
        || w > g_gpu_session_mode.w - x
        || y > g_gpu_session_mode.h
        || h > g_gpu_session_mode.h - y)
        return -UK_HW_EINVAL;
    pitch = (size_t)g_gpu_session_mode.w * 4;
    row = (uint8_t *)malloc((size_t)w * 4);
    if (!row) return -UK_HW_ENOMEM;
    for (i = 0; i < w; i++) {
        uint8_t *px = row + (size_t)i * 4;
        px[0] = (uint8_t)seed;
        px[1] = (uint8_t)(seed ^ 0x5au);
        px[2] = (uint8_t)(255u - seed);
        px[3] = 255u;
    }
    rc = 0;
    for (yy = 0; yy < h && !rc; yy++)
        rc = uk_vgpu_write(g_gpu_session_v,
                           g_gpu_session_client, obj,
                           (uint64_t)(y + yy) * pitch
                               + (uint64_t)x * 4,
                           row, w * 4);
    free(row);
    if (rc) return rc;
    g_gpu_session_writes++;
    /* GPU phase208: 矩形写入跨暂存保留/复用分账。 */
    if (g_gpu_session_staged_dw && g_gpu_session_staged_dh) {
        g_gpu_session_staged_cross_writes++;
        g_gpu_session_staged_cross_pending = 1;
    }
    g_gpu_session_rect_writes++;
    g_gpu_session_rect_x = x; g_gpu_session_rect_y = y;
    g_gpu_session_rect_w = w; g_gpu_session_rect_h = h;
    *fb_id_out = fb_id;
    return 0;
}
/* GPU phase197: 会话 guest fb 间矩形像素拷贝。任意像素
 * 面 (非 seed 填充): 同坐标逐行 uk_vgpu_read src 矩形行段
 * 真写 dst 同矩形, 矩形外字节不触; 不 present、不改
 * plane2 绑定、不计帧。无会话/未建槽/坏槽/同槽 (重叠
 * 语义未建, 不冒充 memmove)/零宽高/越界 EINVAL 不变更
 * (校验全在首读前); 行读/写失败如实回错不计数 (已写行
 * 不回滚, 登记)。成功计 writes+rect_copies 记末拷贝,
 * 回报 dst fb id。GPU phase207: api=17/18/19 矩形
 * 拷贝族成功且暂存存续计 staged_cross_copies 并置
 * 待复用标记, 暂存 dw/dh/filter 不消费不清 (同
 * phase205/206 整数倍率面口径); 坏形不计不清,
 * 清暂存后成功不计 cross。 */
static int jni_gpu_session_copy_rect(int src_slot, int dst_slot,
                                     uint32_t x, uint32_t y,
                                     uint32_t dx, uint32_t dy,
                                     uint32_t w, uint32_t h,
                                     int offset,
                                     uint32_t *fb_id_out) {
    int sobj, dobj, rc; uint32_t sfb, dfb, yy; size_t pitch;
    uint8_t *row;
    *fb_id_out = 0;
    /* GPU phase199: offset=2 为同槽重叠拷贝 (memmove 语义,
     * 须 src==dst); 0/1 维持异槽, 同槽 EINVAL 不变更。 */
    if (!g_gpu_session_v || src_slot < 1 || src_slot > 3
        || dst_slot < 1 || dst_slot > 3
        || (offset == 2 ? src_slot != dst_slot
                        : src_slot == dst_slot))
        return -UK_HW_EINVAL;
    sobj = src_slot == 3 ? g_gpu_session_obj3
           : src_slot == 2 ? g_gpu_session_obj2
                           : g_gpu_session_obj;
    dobj = dst_slot == 3 ? g_gpu_session_obj3
           : dst_slot == 2 ? g_gpu_session_obj2
                           : g_gpu_session_obj;
    sfb = src_slot == 3 ? g_gpu_session_fb3_id
          : src_slot == 2 ? g_gpu_session_fb2_id
                          : g_gpu_session_fb_id;
    dfb = dst_slot == 3 ? g_gpu_session_fb3_id
          : dst_slot == 2 ? g_gpu_session_fb2_id
                          : g_gpu_session_fb_id;
    if (!sfb || sobj < 0 || !dfb || dobj < 0)
        return -UK_HW_EINVAL;
    /* GPU phase198: 源与目标矩形双界校验全在首读前。 */
    if (!w || !h || x > g_gpu_session_mode.w
        || w > g_gpu_session_mode.w - x
        || y > g_gpu_session_mode.h
        || h > g_gpu_session_mode.h - y
        || dx > g_gpu_session_mode.w
        || w > g_gpu_session_mode.w - dx
        || dy > g_gpu_session_mode.h
        || h > g_gpu_session_mode.h - dy)
        return -UK_HW_EINVAL;
    pitch = (size_t)g_gpu_session_mode.w * 4;
    /* GPU phase199: 重叠拷贝先整块快照源矩形 (w*h*4) 再写,
     * 读全原值不涂抹; 快照分配/读失败不写不计数。异槽
     * 维持逐行读写真写。 */
    row = (uint8_t *)malloc((size_t)w * 4
                            * (offset == 2 ? h : 1));
    if (!row) return -UK_HW_ENOMEM;
    rc = 0;
    if (offset == 2) {
        for (yy = 0; yy < h && !rc; yy++)
            rc = uk_vgpu_read(g_gpu_session_v,
                              g_gpu_session_client, sobj,
                              (uint64_t)(y + yy) * pitch
                                  + (uint64_t)x * 4,
                              row + (size_t)yy * w * 4, w * 4);
        for (yy = 0; yy < h && !rc; yy++)
            rc = uk_vgpu_write(g_gpu_session_v,
                               g_gpu_session_client, dobj,
                               (uint64_t)(dy + yy) * pitch
                                   + (uint64_t)dx * 4,
                               row + (size_t)yy * w * 4, w * 4);
    } else {
        for (yy = 0; yy < h && !rc; yy++) {
            uint64_t soff = (uint64_t)(y + yy) * pitch
                            + (uint64_t)x * 4;
            uint64_t doff = (uint64_t)(dy + yy) * pitch
                            + (uint64_t)dx * 4;
            rc = uk_vgpu_read(g_gpu_session_v,
                              g_gpu_session_client, sobj,
                              soff, row, w * 4);
            if (!rc)
                rc = uk_vgpu_write(g_gpu_session_v,
                                   g_gpu_session_client, dobj,
                                   doff, row, w * 4);
        }
    }
    free(row);
    if (rc) return rc;
    g_gpu_session_writes++;
    /* GPU phase207: 矩形拷贝跨暂存保留/复用分账
     * (成功面单源, api=17/18/19 同口径)。 */
    if (g_gpu_session_staged_dw && g_gpu_session_staged_dh) {
        g_gpu_session_staged_cross_copies++;
        g_gpu_session_staged_cross_pending = 1;
    }
    if (offset == 2) { /* GPU phase199: 重叠拷贝独立分账 */
        g_gpu_session_overlap_copies++;
        g_gpu_session_vcopy_slot = src_slot;
        g_gpu_session_vcopy_sx = x; g_gpu_session_vcopy_sy = y;
        g_gpu_session_vcopy_dx = dx; g_gpu_session_vcopy_dy = dy;
        g_gpu_session_vcopy_w = w; g_gpu_session_vcopy_h = h;
    } else if (offset) { /* GPU phase198: 异坐标拷贝独立分账 */
        g_gpu_session_offset_copies++;
        g_gpu_session_ocopy_src = src_slot;
        g_gpu_session_ocopy_dst = dst_slot;
        g_gpu_session_ocopy_sx = x; g_gpu_session_ocopy_sy = y;
        g_gpu_session_ocopy_dx = dx; g_gpu_session_ocopy_dy = dy;
        g_gpu_session_ocopy_w = w; g_gpu_session_ocopy_h = h;
    } else {
        g_gpu_session_rect_copies++;
        g_gpu_session_copy_src = src_slot;
        g_gpu_session_copy_dst = dst_slot;
        g_gpu_session_copy_x = x; g_gpu_session_copy_y = y;
        g_gpu_session_copy_w = w; g_gpu_session_copy_h = h;
    }
    *fb_id_out = dfb;
    return 0;
}
/* GPU phase200: 会话 guest fb 间跨槽缩放矩形像素拷贝。
 * 倍率码 0=x2 1=x3 2=/2 3=/3, dw/dh 由源尺寸导出
 * (缩小须整除), 最近邻采样 dst(i,j) 取 src(i*sw/dw,
 * j*sh/dh); 整块快照源矩形后逐行组装真写 dst, 矩形外
 * 字节不触; 不 present、不改 plane2 绑定、不计帧。
 * 无会话/未建槽/坏槽/同槽 (同槽缩放重叠语义未建)/
 * 零源尺寸/源或目标矩形越界/缩小不整除 EINVAL 不变更
 * (校验全在首读前); 快照分配/读失败不写不计数, 行写
 * 失败如实回错不计数 (已写行不回滚, 登记)。成功计
 * writes+scale_copies 记末拷贝, 回报 dst fb id。
 * GPU phase201: bilinear=1 为双线性面 (api=21, 打包/坏形
 * 口径同上): 像素中心对齐 fx=(i+0.5)*sw/dw-0.5 钳
 * [0,sw-1] (y 同), 四邻逐通道整数加权四舍五入, 成功计
 * writes+bilinear_copies 记末拷贝, 与最近邻独立分账。
 * GPU phase202: arbitrary=1 为任意尺寸面 (api=23):
 * dw_in/dh_in 取 api=22 暂存 (任意非整数倍率不要求
 * 整除), bilinear 取暂存 filter, scale 须 0; 成功计
 * writes+arbitrary_copies 记末拷贝含 filter, 与
 * api=20/21 独立分账, 暂存保留可复用。GPU phase203:
 * arbitrary=2 为同槽任意尺寸面 (api=24): src 槽须等于
 * dst 槽 (api=23 跨槽面同槽仍 EINVAL 不变), 整块快照
 * 源矩形在首写前完成, 重叠区读原值 memmove 语义不
 * 涂抹; 成功计 writes+overlap_arbitrary_copies 记末
 * 拷贝含 filter, 与 api=19/20/21/23 独立分账。
 * GPU phase204: arbitrary=3 为同槽整数倍率面
 * (api=25 最近邻/api=26 双线性, 打包同 api=20/21
 * 但 src 槽须等于 dst 槽, api=20/21 跨槽面同槽仍
 * EINVAL 不变), dw/dh 由倍率码导出 (缩小须整除),
 * 整块快照首写前完成 memmove 语义; 成功计 writes+
 * overlap_scale/bilinear_copies 记末拷贝含倍率,
 * 与 api=19/20/21/23/24 独立分账。GPU phase205:
 * arbitrary=1/2 成功计 staged_uses, 待复用标记
 * 置位时另计 staged_reuses 并清标记; arbitrary=3
 * 成功且暂存存续计 staged_cross_copies 并置标记,
 * 暂存 dw/dh/filter 本身不消费不清。GPU phase206:
 * arbitrary=0 (api=20/21 跨槽整数倍率) 同口径计
 * staged_cross_copies 并置待复用标记。 */
static int jni_gpu_session_scale_copy(int src_slot, int dst_slot,
                                      uint32_t sx, uint32_t sy,
                                      uint32_t dx, uint32_t dy,
                                      uint32_t sw, uint32_t sh,
                                      uint32_t scale, int bilinear,
                                      uint32_t dw_in, uint32_t dh_in,
                                      int arbitrary,
                                      uint32_t *fb_id_out) {
    int sobj, dobj, rc; uint32_t sfb, dfb, dw, dh, i, j;
    size_t pitch; uint8_t *snap, *row;
    *fb_id_out = 0;
    if (!g_gpu_session_v || src_slot < 1 || src_slot > 3
        || dst_slot < 1 || dst_slot > 3
        || (arbitrary == 2 || arbitrary == 3
                ? src_slot != dst_slot /* GPU phase204 */
                : src_slot == dst_slot)
        || scale > 3)
        return -UK_HW_EINVAL;
    sobj = src_slot == 3 ? g_gpu_session_obj3
           : src_slot == 2 ? g_gpu_session_obj2
                           : g_gpu_session_obj;
    dobj = dst_slot == 3 ? g_gpu_session_obj3
           : dst_slot == 2 ? g_gpu_session_obj2
                           : g_gpu_session_obj;
    sfb = src_slot == 3 ? g_gpu_session_fb3_id
          : src_slot == 2 ? g_gpu_session_fb2_id
                          : g_gpu_session_fb_id;
    dfb = dst_slot == 3 ? g_gpu_session_fb3_id
          : dst_slot == 2 ? g_gpu_session_fb2_id
                          : g_gpu_session_fb_id;
    if (!sfb || sobj < 0 || !dfb || dobj < 0)
        return -UK_HW_EINVAL;
    if (!sw || !sh) return -UK_HW_EINVAL;
    if (arbitrary == 1 || arbitrary == 2) {
        /* GPU phase202/203: 暂存任意尺寸 */
        if (scale || !dw_in || !dh_in) return -UK_HW_EINVAL;
        dw = dw_in; dh = dh_in;
    } else if (scale < 2) { dw = sw * (scale + 2); dh = sh * (scale + 2); }
    else {
        uint32_t div = scale; /* 2=/2 3=/3 */
        if (sw % div || sh % div) return -UK_HW_EINVAL;
        dw = sw / div; dh = sh / div;
    }
    if (sx > g_gpu_session_mode.w
        || sw > g_gpu_session_mode.w - sx
        || sy > g_gpu_session_mode.h
        || sh > g_gpu_session_mode.h - sy
        || dx > g_gpu_session_mode.w
        || dw > g_gpu_session_mode.w - dx
        || dy > g_gpu_session_mode.h
        || dh > g_gpu_session_mode.h - dy)
        return -UK_HW_EINVAL;
    pitch = (size_t)g_gpu_session_mode.w * 4;
    snap = (uint8_t *)malloc((size_t)sw * sh * 4);
    row = (uint8_t *)malloc((size_t)dw * 4);
    if (!snap || !row) { free(snap); free(row);
                         return -UK_HW_ENOMEM; }
    rc = 0;
    for (j = 0; j < sh && !rc; j++)
        rc = uk_vgpu_read(g_gpu_session_v,
                          g_gpu_session_client, sobj,
                          (uint64_t)(sy + j) * pitch
                              + (uint64_t)sx * 4,
                          snap + (size_t)j * sw * 4, sw * 4);
    for (j = 0; j < dh && !rc; j++) {
        uint32_t sj = (uint32_t)((uint64_t)j * sh / dh);
        /* GPU phase201: 双线性 y 向像素中心对齐定点:
         * fy=((2j+1)*sh-dh)/(2dh) 钳 [0,sh-1], 分子/分母
         * 整数精确, y0/y1 两行 + ty 分子。 */
        int64_t yn = (int64_t)(2u * j + 1u) * sh - dh;
        uint32_t yd = 2u * dh, y0, y1, ty;
        if (yn < 0) yn = 0;
        if (yn > (int64_t)(sh - 1u) * yd)
            yn = (int64_t)(sh - 1u) * yd;
        y0 = (uint32_t)(yn / yd); ty = (uint32_t)(yn % yd);
        y1 = y0 + 1u < sh ? y0 + 1u : y0;
        for (i = 0; i < dw; i++) {
            if (!bilinear) {
                uint32_t si = (uint32_t)((uint64_t)i * sw / dw);
                memcpy(row + (size_t)i * 4,
                       snap + ((size_t)sj * sw + si) * 4, 4);
            } else {
                /* GPU phase201: x 向同口径定点 + 四邻加权
                 * 逐通道 (sum+total/2)/total 四舍五入。 */
                int64_t xn = (int64_t)(2u * i + 1u) * sw - dw;
                uint32_t xd = 2u * dw, x0, x1, tx, c;
                uint64_t total;
                if (xn < 0) xn = 0;
                if (xn > (int64_t)(sw - 1u) * xd)
                    xn = (int64_t)(sw - 1u) * xd;
                x0 = (uint32_t)(xn / xd);
                tx = (uint32_t)(xn % xd);
                x1 = x0 + 1u < sw ? x0 + 1u : x0;
                total = (uint64_t)xd * yd;
                for (c = 0; c < 4; c++) {
                    uint64_t sum =
                        (uint64_t)snap[((size_t)y0 * sw + x0) * 4 + c]
                            * (xd - tx) * (yd - ty)
                        + (uint64_t)snap[((size_t)y0 * sw + x1) * 4 + c]
                            * tx * (yd - ty)
                        + (uint64_t)snap[((size_t)y1 * sw + x0) * 4 + c]
                            * (xd - tx) * ty
                        + (uint64_t)snap[((size_t)y1 * sw + x1) * 4 + c]
                            * tx * ty;
                    row[(size_t)i * 4 + c] =
                        (uint8_t)((sum + total / 2) / total);
                }
            }
        }
        rc = uk_vgpu_write(g_gpu_session_v,
                           g_gpu_session_client, dobj,
                           (uint64_t)(dy + j) * pitch
                               + (uint64_t)dx * 4,
                           row, dw * 4);
    }
    free(snap); free(row);
    if (rc) return rc;
    g_gpu_session_writes++;
    /* GPU phase205: 暂存保留/复用分账 (成功面单源)。 */
    if (arbitrary == 1 || arbitrary == 2) {
        g_gpu_session_staged_uses++;
        if (g_gpu_session_staged_cross_pending) {
            g_gpu_session_staged_reuses++;
            g_gpu_session_staged_cross_pending = 0;
        }
    } else if ((arbitrary == 0 || arbitrary == 3)
               && g_gpu_session_staged_dw /* GPU phase206 */
               && g_gpu_session_staged_dh) {
        g_gpu_session_staged_cross_copies++;
        g_gpu_session_staged_cross_pending = 1;
    }
    if (arbitrary == 3 && bilinear) {
        /* GPU phase204: 同槽双线性独立分账 */
        g_gpu_session_overlap_bilinear_copies++;
        g_gpu_session_bocopy_slot = src_slot;
        g_gpu_session_bocopy_sx = sx; g_gpu_session_bocopy_sy = sy;
        g_gpu_session_bocopy_dx = dx; g_gpu_session_bocopy_dy = dy;
        g_gpu_session_bocopy_sw = sw; g_gpu_session_bocopy_sh = sh;
        g_gpu_session_bocopy_dw = dw; g_gpu_session_bocopy_dh = dh;
        g_gpu_session_bocopy_scale = scale;
    } else if (arbitrary == 3) {
        /* GPU phase204: 同槽最近邻独立分账 */
        g_gpu_session_overlap_scale_copies++;
        g_gpu_session_socopy_slot = src_slot;
        g_gpu_session_socopy_sx = sx; g_gpu_session_socopy_sy = sy;
        g_gpu_session_socopy_dx = dx; g_gpu_session_socopy_dy = dy;
        g_gpu_session_socopy_sw = sw; g_gpu_session_socopy_sh = sh;
        g_gpu_session_socopy_dw = dw; g_gpu_session_socopy_dh = dh;
        g_gpu_session_socopy_scale = scale;
    } else if (arbitrary == 2) { /* GPU phase203: 同槽独立分账 */
        g_gpu_session_overlap_arbitrary_copies++;
        g_gpu_session_aocopy_slot = src_slot;
        g_gpu_session_aocopy_sx = sx; g_gpu_session_aocopy_sy = sy;
        g_gpu_session_aocopy_dx = dx; g_gpu_session_aocopy_dy = dy;
        g_gpu_session_aocopy_sw = sw; g_gpu_session_aocopy_sh = sh;
        g_gpu_session_aocopy_dw = dw; g_gpu_session_aocopy_dh = dh;
        g_gpu_session_aocopy_filter = bilinear ? 1u : 0u;
    } else if (arbitrary) { /* GPU phase202: 任意尺寸独立分账 */
        g_gpu_session_arbitrary_copies++;
        g_gpu_session_acopy_src = src_slot;
        g_gpu_session_acopy_dst = dst_slot;
        g_gpu_session_acopy_sx = sx; g_gpu_session_acopy_sy = sy;
        g_gpu_session_acopy_dx = dx; g_gpu_session_acopy_dy = dy;
        g_gpu_session_acopy_sw = sw; g_gpu_session_acopy_sh = sh;
        g_gpu_session_acopy_dw = dw; g_gpu_session_acopy_dh = dh;
        g_gpu_session_acopy_filter = bilinear ? 1u : 0u;
    } else if (bilinear) { /* GPU phase201: 双线性独立分账 */
        g_gpu_session_bilinear_copies++;
        g_gpu_session_bcopy_src = src_slot;
        g_gpu_session_bcopy_dst = dst_slot;
        g_gpu_session_bcopy_sx = sx; g_gpu_session_bcopy_sy = sy;
        g_gpu_session_bcopy_dx = dx; g_gpu_session_bcopy_dy = dy;
        g_gpu_session_bcopy_sw = sw; g_gpu_session_bcopy_sh = sh;
        g_gpu_session_bcopy_dw = dw; g_gpu_session_bcopy_dh = dh;
        g_gpu_session_bcopy_scale = scale;
    } else {
        g_gpu_session_scale_copies++;
        g_gpu_session_scopy_src = src_slot;
        g_gpu_session_scopy_dst = dst_slot;
        g_gpu_session_scopy_sx = sx; g_gpu_session_scopy_sy = sy;
        g_gpu_session_scopy_dx = dx; g_gpu_session_scopy_dy = dy;
        g_gpu_session_scopy_sw = sw; g_gpu_session_scopy_sh = sh;
        g_gpu_session_scopy_dw = dw; g_gpu_session_scopy_dh = dh;
        g_gpu_session_scopy_scale = scale;
    }
    *fb_id_out = dfb;
    return 0;
}
/* GPU phase202: api=22 任意目标尺寸两步暂存。只暂存
 * dw/dh/filter 不写 fb/不 present/不计 writes; 全零清
 * 暂存; 无会话/零单边/超模式界/filter>1 EINVAL 不变更
 * (多余位由 dispatch 面校验)。暂存保留至替换/清/关
 * 会话, 单 fb 释放不清除 (会话级账)。 */
static int jni_gpu_session_stage_arbitrary(uint32_t dw,
                                           uint32_t dh,
                                           uint32_t filter) {
    if (!g_gpu_session_v) return -UK_HW_EINVAL;
    if (!dw && !dh && !filter) {
        g_gpu_session_staged_dw = g_gpu_session_staged_dh = 0;
        g_gpu_session_staged_filter = 0;
        g_gpu_session_staged_cross_pending = 0; /* GPU phase205 */
        return 0;
    }
    if (!dw || !dh || filter > 1
        || dw > g_gpu_session_mode.w
        || dh > g_gpu_session_mode.h)
        return -UK_HW_EINVAL;
    g_gpu_session_staged_dw = dw;
    g_gpu_session_staged_dh = dh;
    g_gpu_session_staged_filter = filter;
    g_gpu_session_staged_cross_pending = 0; /* GPU phase205 */
    return 0;
}
static int jni_gpu_session_frame2(int fb_index, int *present_rc,
                                  uint64_t *frame_seq,
                                  uint64_t *plane2_checksum,
                                  uint32_t *guest_fb_id) {
    int rc; uint8_t px[4]; int obj; uint32_t fb_id;
    *present_rc = -UK_HW_EINVAL; *frame_seq = 0;
    *plane2_checksum = 0; *guest_fb_id = 0;
    /* GPU phase191/192: fb_index 0/1/2 走首/第二/第三 fb。 */
    rc = fb_index == 2 ? jni_gpu_session_ensure_fb3()
         : fb_index == 1 ? jni_gpu_session_ensure_fb2()
                         : jni_gpu_session_ensure();
    if (rc) return rc;
    obj = fb_index == 2 ? g_gpu_session_obj3
          : fb_index == 1 ? g_gpu_session_obj2
                          : g_gpu_session_obj;
    fb_id = fb_index == 2 ? g_gpu_session_fb3_id
            : fb_index == 1 ? g_gpu_session_fb2_id
                            : g_gpu_session_fb_id;
    /* 内容代次: 首像素随会话帧号推进, 同 fb 内容真变更,
     * 校验和逐帧可分账; 重建会话代次归零确定性同首帧。 */
    px[0] = (uint8_t)(g_gpu_session_frames & 0xffu);
    px[1] = (uint8_t)((g_gpu_session_frames >> 8) & 0xffu);
    px[2] = fb_index == 2 ? 0x3cu : fb_index == 1 ? 0xa5u : 0x5au; px[3] = 255u;
    rc = uk_vgpu_write(g_gpu_session_v, g_gpu_session_client,
                       obj, 0, px, 4);
    if (rc) return rc;
    rc = uk_vgpu_plane2_guest_fb_frame(
        g_gpu_session_v, g_gpu_session_client,
        fb_id, plane2_checksum);
    if (rc) return rc;
    /* GPU phase194: 合成成功即 plane2 当前绑定该槽。
     * GPU phase211: present 失败不回滚绑定 (plane2 front
     * 内容已是该槽, 回滚反与内容不符), 帧账不计,
     * failures/last_rc/bound_unpresented 分账明示;
     * 无执行器同走 present2_vsync (blank 期 -EBUSY,
     * 与执行器面同口径, 离屏成功仍 rc=1)。 */
    g_gpu_session_plane2_slot = fb_index + 1;
    *guest_fb_id = fb_id;
    if (g_gpu_executor)
        *present_rc = uk_gpu_executor_present_frame2(
            g_gpu_executor, g_gpu_session_v, uk_chan_now_ns(),
            NULL, frame_seq);
    else
        *present_rc = uk_vgpu_present2_vsync(
            g_gpu_session_v, g_gpu_pending_surface2,
            uk_chan_now_ns(), NULL, frame_seq);
    g_gpu_session_last_present_rc = *present_rc;
    if (*present_rc < 0) {
        g_gpu_session_present_failures++;
        g_gpu_session_bound_unpresented = 1;
        return *present_rc;
    }
    g_gpu_session_bound_unpresented = 0;
    g_gpu_session_frames++;
    /* GPU phase222: 等比 plane2 面同步缩放账。 */
    g_gpu_session_plane2_front_scale = 100;
    g_gpu_session_plane2_front_scale_y = 100;
    g_gpu_session_plane2_front_filter = 1;
    /* GPU phase209: 会话帧跨暂存保留/复用分账。 */
    if (g_gpu_session_staged_dw && g_gpu_session_staged_dh) {
        g_gpu_session_staged_cross_frames++;
        g_gpu_session_staged_cross_pending = 1;
    }
    return 0;
}
/* GPU phase222: api=38/39 会话 plane2 非等比缩放
 * present。已绑槽优先, 未绑/失效回退首个存续 fb
 * (同主屏 phase217 口径), 无存续 fb EINVAL 不变更
 * (plane2 帧须有 fb, 不呈空白冒充); 不推进 guest
 * 内容代次 (所呈为已绑内容缩放面)。blank 期不合成
 * 直接 present 失败 -EBUSY 入会话失败账, 缩放账不
 * 改; 合成成功即绑定该槽, present 失败不回滚绑定
 * 同 phase211, 缩放账只在 present 成功时更新。 */
static int jni_gpu_session_plane2_scaled_present(
        int scale_x, int scale_y, int bilinear,
        int *present_rc, uint64_t *frame_seq,
        uint64_t *plane2_checksum, uint32_t *guest_fb_id) {
    int slot, obj, rc, cand;
    uint32_t fb_id;
    *present_rc = -UK_HW_EINVAL; *frame_seq = 0;
    *plane2_checksum = 0; *guest_fb_id = 0;
    if (!g_gpu_session_v || scale_x < 10 || scale_x > 400
        || scale_y < 10 || scale_y > 400)
        return -UK_HW_EINVAL;
    slot = g_gpu_session_plane2_slot;
    obj = slot == 3 ? g_gpu_session_obj3
          : slot == 2 ? g_gpu_session_obj2
          : slot == 1 ? g_gpu_session_obj : -1;
    fb_id = slot == 3 ? g_gpu_session_fb3_id
            : slot == 2 ? g_gpu_session_fb2_id
            : slot == 1 ? g_gpu_session_fb_id : 0;
    if (obj < 0 || !fb_id) {
        slot = 0; fb_id = 0;
        for (cand = 1; cand <= 3; cand++) {
            int co = cand == 3 ? g_gpu_session_obj3
                     : cand == 2 ? g_gpu_session_obj2
                                 : g_gpu_session_obj;
            uint32_t cf = cand == 3 ? g_gpu_session_fb3_id
                          : cand == 2 ? g_gpu_session_fb2_id
                                      : g_gpu_session_fb_id;
            if (cf && co >= 0) { slot = cand; fb_id = cf; break; }
        }
        if (!slot) return -UK_HW_EINVAL;
    }
    if (uk_vgpu_crtc2_active(g_gpu_session_v)) {
        rc = uk_vgpu_plane2_guest_fb_frame_scaled(
            g_gpu_session_v, g_gpu_session_client, fb_id,
            scale_x, scale_y, bilinear, plane2_checksum);
        if (rc) return rc;
        g_gpu_session_plane2_slot = slot;
        *guest_fb_id = fb_id;
    }
    if (g_gpu_executor)
        *present_rc = uk_gpu_executor_present_frame2(
            g_gpu_executor, g_gpu_session_v, uk_chan_now_ns(),
            NULL, frame_seq);
    else
        *present_rc = uk_vgpu_present2_vsync(
            g_gpu_session_v, g_gpu_pending_surface2,
            uk_chan_now_ns(), NULL, frame_seq);
    g_gpu_session_last_present_rc = *present_rc;
    if (*present_rc < 0) {
        g_gpu_session_present_failures++;
        g_gpu_session_bound_unpresented = 1;
        return *present_rc;
    }
    g_gpu_session_bound_unpresented = 0;
    g_gpu_session_frames++;
    g_gpu_session_plane2_front_scale = scale_x;
    g_gpu_session_plane2_front_scale_y = scale_y;
    g_gpu_session_plane2_front_filter = bilinear ? 2 : 1;
    if (g_gpu_session_staged_dw && g_gpu_session_staged_dh) {
        g_gpu_session_staged_cross_frames++;
        g_gpu_session_staged_cross_pending = 1;
    }
    return 0;
}
/* GPU phase215: api=31 会话主屏 present。会话须已开
 * (api=10/12/13 建), 不新建会话/fb、不合成 plane2、
 * 不改 plane2 绑定/帧账; 主屏 blank 期 present
 * -EBUSY 入主屏独立失败账, 成功只计主屏帧账。
 * 有执行器走 present_frame, 无执行器走 present_vsync
 * 离屏 rc=1 不假装上屏 (surface 用已登记 pending)。 */
/* GPU phase216: 主屏内容绑定。active 时把已绑槽 guest
 * 内容逐行拷入主屏 back, 回槽号; blank/无 fb 不拷回
 * 0 (present 照常走失败/空白面, 内容账不改)。拷贝
 * 失败回负 errno 不 present。
 * GPU phase217: 已绑槽失效/未绑回退首个存续 fb
 * (槽1->2->3), *fallback_out 标回退面。 */
static int jni_gpu_session_primary_bind(int scale,
                                        int scale_y,
                                        int bilinear,
                                        int *fallback_out) {
    int slot, obj, rc, cand; uint32_t stride = 0, y;
    uint8_t *back, *row; size_t pitch;
    *fallback_out = 0;
    if (!uk_vgpu_crtc_active(g_gpu_session_v)) return 0;
    slot = g_gpu_session_plane2_slot;
    obj = slot == 3 ? g_gpu_session_obj3
          : slot == 2 ? g_gpu_session_obj2
          : slot == 1 ? g_gpu_session_obj : -1;
    if (obj < 0) {
        /* GPU phase217: 回退首个存续 fb, 不只首槽。 */
        slot = 0;
        for (cand = 1; cand <= 3; cand++) {
            int co = cand == 3 ? g_gpu_session_obj3
                     : cand == 2 ? g_gpu_session_obj2
                                 : g_gpu_session_obj;
            uint32_t cf = cand == 3 ? g_gpu_session_fb3_id
                          : cand == 2 ? g_gpu_session_fb2_id
                                      : g_gpu_session_fb_id;
            if (cf && co >= 0) {
                slot = cand; obj = co; *fallback_out = 1;
                break;
            }
        }
        if (!slot) return 0;
    }
    back = uk_vgpu_back_buffer(g_gpu_session_v, &stride);
    if (!back || stride < g_gpu_session_mode.w * 4u)
        return -UK_HW_ENODEV;
    pitch = (size_t)g_gpu_session_mode.w * 4;
    if (scale != 100 || scale_y != 100 || bilinear) {
        /* GPU phase218: 异尺寸最近邻缩放绑定。整源读入
         * 后清 back 再采样: <100 居中缩小 (余区零),
         * 200 源中央半幅放大满屏。读失败不改 back。
         * GPU phase219: bilinear 时同几何改像素中心
         * 对齐定点双线性四邻加权 (同 phase201 口径,
         * 源窗偏移 sx0/sy0 内钳制)。 */
        uint32_t w = g_gpu_session_mode.w;
        uint32_t h = g_gpu_session_mode.h;
        /* GPU phase220: 任意百分比几何泛化 (200 时
         * sw=w/2 同旧口径, <100 dw 同旧口径)。
         * GPU phase221: 两轴独立 (x 用 scale, y 用
         * scale_y, 等比面 scale_y=scale 同旧口径)。 */
        uint32_t dw = scale >= 100 ? w
                      : w * (uint32_t)scale / 100;
        uint32_t dh = scale_y >= 100 ? h
                      : h * (uint32_t)scale_y / 100;
        uint32_t sw = scale <= 100 ? w
                      : w * 100u / (uint32_t)scale;
        uint32_t sh = scale_y <= 100 ? h
                      : h * 100u / (uint32_t)scale_y;
        uint32_t dx, dy, sx0, sy0;
        if (!dw) dw = 1;
        if (!dh) dh = 1;
        if (!sw) sw = 1;
        if (!sh) sh = 1;
        dx = (w - dw) / 2; dy = (h - dh) / 2;
        sx0 = (w - sw) / 2; sy0 = (h - sh) / 2;
        uint32_t x;
        uint8_t *src = (uint8_t *)malloc(pitch * h);
        if (!src) return -UK_HW_ENOMEM;
        rc = 0;
        for (y = 0; y < h && !rc; y++)
            rc = uk_vgpu_read(g_gpu_session_v,
                              g_gpu_session_client, obj,
                              (uint64_t)y * pitch,
                              src + (size_t)y * pitch,
                              (uint32_t)pitch);
        if (!rc) {
            for (y = 0; y < h; y++)
                memset(back + (size_t)y * stride, 0, pitch);
            for (y = 0; y < dh; y++) {
                uint32_t sy = sy0 + (uint32_t)
                    ((uint64_t)y * sh / dh);
                uint8_t *drow = back
                    + (size_t)(dy + y) * stride;
                const uint8_t *srow = src
                    + (size_t)sy * pitch;
                /* GPU phase219: 双线性 y 向定点。 */
                int64_t yn = (int64_t)(2u * y + 1u) * sh - dh;
                uint32_t yd = 2u * dh, y0, y1, ty;
                if (yn < 0) yn = 0;
                if (yn > (int64_t)(sh - 1u) * yd)
                    yn = (int64_t)(sh - 1u) * yd;
                y0 = sy0 + (uint32_t)(yn / yd);
                ty = (uint32_t)(yn % yd);
                y1 = y0 + 1u < sy0 + sh ? y0 + 1u : y0;
                for (x = 0; x < dw; x++) {
                    if (!bilinear) {
                        uint32_t sx = sx0 + (uint32_t)
                            ((uint64_t)x * sw / dw);
                        memcpy(drow + (size_t)(dx + x) * 4,
                               srow + (size_t)sx * 4, 4);
                    } else {
                        int64_t xn = (int64_t)(2u * x + 1u)
                            * sw - dw;
                        uint32_t xd = 2u * dw, x0, x1, tx, c;
                        uint64_t total;
                        if (xn < 0) xn = 0;
                        if (xn > (int64_t)(sw - 1u) * xd)
                            xn = (int64_t)(sw - 1u) * xd;
                        x0 = sx0 + (uint32_t)(xn / xd);
                        tx = (uint32_t)(xn % xd);
                        x1 = x0 + 1u < sx0 + sw ? x0 + 1u : x0;
                        total = (uint64_t)xd * yd;
                        for (c = 0; c < 4; c++) {
                            uint64_t sum =
                                (uint64_t)src[(size_t)y0 * pitch
                                    + (size_t)x0 * 4 + c]
                                    * (xd - tx) * (yd - ty)
                                + (uint64_t)src[(size_t)y0 * pitch
                                    + (size_t)x1 * 4 + c]
                                    * tx * (yd - ty)
                                + (uint64_t)src[(size_t)y1 * pitch
                                    + (size_t)x0 * 4 + c]
                                    * (xd - tx) * ty
                                + (uint64_t)src[(size_t)y1 * pitch
                                    + (size_t)x1 * 4 + c]
                                    * tx * ty;
                            drow[(size_t)(dx + x) * 4 + c] =
                                (uint8_t)((sum + total / 2)
                                          / total);
                        }
                    }
                }
            }
        }
        free(src);
        return rc ? rc : slot;
    }
    row = (uint8_t *)malloc(pitch);
    if (!row) return -UK_HW_ENOMEM;
    rc = 0;
    for (y = 0; y < g_gpu_session_mode.h && !rc; y++) {
        rc = uk_vgpu_read(g_gpu_session_v,
                          g_gpu_session_client, obj,
                          (uint64_t)y * pitch, row,
                          (uint32_t)pitch);
        if (!rc)
            memcpy(back + (size_t)y * stride, row, pitch);
    }
    free(row);
    return rc ? rc : slot;
}
static int jni_gpu_session_primary_present(int scale,
                                           int scale_y,
                                           int bilinear,
                                           int arbitrary,
                                           int *present_rc,
                                           uint64_t *frame_seq) {
    int bind_slot, bind_fallback = 0;
    *present_rc = -UK_HW_EINVAL; *frame_seq = 0;
    if (!g_gpu_session_v) return -UK_HW_EINVAL;
    /* GPU phase218: 缩放仅 25/50/100/200 (api=31 恒
     * 100), 坏值 EINVAL 不 present 不改账。
     * GPU phase220: arbitrary 面 (api=34/35) 放宽
     * 10..400 整数百分比, 四档面口径不变。
     * GPU phase221: 非等比面 (api=36/37) 两轴各
     * 10..400, 任一轴坏值 EINVAL 不改账。 */
    if (arbitrary ? (scale < 10 || scale > 400
                     || scale_y < 10 || scale_y > 400)
                  : (scale != 25 && scale != 50
                     && scale != 100 && scale != 200
                     || scale_y != scale))
        return -UK_HW_EINVAL;
    bind_slot = jni_gpu_session_primary_bind(
        scale, scale_y, bilinear,
        &bind_fallback); /* GPU phase216-221 */
    if (bind_slot < 0) {
        *present_rc = bind_slot;
        g_gpu_session_primary_last_present_rc = bind_slot;
        g_gpu_session_primary_present_failures++;
        return bind_slot;
    }
    if (g_gpu_executor)
        *present_rc = uk_gpu_executor_present_frame(
            g_gpu_executor, g_gpu_session_v, uk_chan_now_ns(),
            NULL, frame_seq);
    else
        *present_rc = uk_vgpu_present_vsync(
            g_gpu_session_v, g_gpu_pending_surface,
            uk_chan_now_ns(), NULL, frame_seq);
    g_gpu_session_primary_last_present_rc = *present_rc;
    if (*present_rc < 0) {
        g_gpu_session_primary_present_failures++;
        return *present_rc;
    }
    g_gpu_session_primary_frames++;
    /* GPU phase216: 成功后 front 内容校验和入账 (readback
     * 同 phase52 口径; 读回失败 checksum 归 0 不冒充)。 */
    {
        size_t need = (size_t)g_gpu_session_mode.w
                      * g_gpu_session_mode.h * 4, i;
        uint8_t *front = (uint8_t *)malloc(need ? need : 1);
        uint64_t hash = 1469598103934665603ull;
        if (front && !uk_vgpu_readback_front(
                g_gpu_session_v, front, (uint32_t)need)) {
            for (i = 0; i < need; i++) {
                hash ^= front[i];
                hash *= 1099511628211ull;
            }
            g_gpu_session_primary_front_checksum = hash;
        } else {
            g_gpu_session_primary_front_checksum = 0;
        }
        free(front);
        g_gpu_session_primary_front_slot = bind_slot;
        /* GPU phase217: 回退面分账 (无 fb 面 bind_slot=0
         * 且 fallback=0, 不冒充回退)。 */
        g_gpu_session_primary_front_fallback =
            bind_slot ? bind_fallback : 0;
        /* GPU phase218: 缩放分账 (无 fb 面 0 不冒充)。 */
        g_gpu_session_primary_front_scale =
            bind_slot ? scale : 0;
        /* GPU phase221: y 轴缩放分账 (无 fb 面 0)。 */
        g_gpu_session_primary_front_scale_y =
            bind_slot ? scale_y : 0;
        /* GPU phase219: 滤波分账 (无 fb 面 0)。 */
        g_gpu_session_primary_front_filter =
            bind_slot ? (bilinear ? 2 : 1) : 0;
    }
    return 0;
}
/* GPU phase223: api=40/41 双面同帧非等比缩放 present。
 * 先 plane2 (校验/无 fb/blank 失败在此面, 主屏不动),
 * plane2 成功绑定同槽后再主屏同缩放 present; 主屏
 * present 失败 plane2 已呈不回滚 (front 内容已翻转,
 * 回滚反与内容不符), 双面帧账只在双面皆成功时计,
 * present 部分失败计 dual failures (以两面失败账增量
 * 判, 校验 EINVAL 不计)。present_rc/frame_seq 回
 * 末尝试面 (plane2 失败为 plane2 面, 余为主屏面)。 */
static int jni_gpu_session_dual_scaled_present(
        int scale_x, int scale_y, int bilinear,
        int *present_rc, uint64_t *frame_seq,
        uint64_t *plane2_checksum, uint32_t *guest_fb_id) {
    uint64_t fail2_before = g_gpu_session_present_failures;
    uint64_t fail1_before =
        g_gpu_session_primary_present_failures;
    int rc = jni_gpu_session_plane2_scaled_present(
        scale_x, scale_y, bilinear, present_rc, frame_seq,
        plane2_checksum, guest_fb_id);
    if (rc) {
        if (g_gpu_session_present_failures != fail2_before)
            g_gpu_session_dual_present_failures++;
        return rc;
    }
    rc = jni_gpu_session_primary_present(
        scale_x, scale_y, bilinear, 1,
        present_rc, frame_seq);
    if (rc) {
        if (g_gpu_session_primary_present_failures
                != fail1_before)
            g_gpu_session_dual_present_failures++;
        return rc;
    }
    g_gpu_session_dual_frames++;
    g_gpu_session_dual_front_scale = scale_x;
    g_gpu_session_dual_front_scale_y = scale_y;
    g_gpu_session_dual_front_filter = bilinear ? 2 : 1;
    return 0;
}
/* GPU phase226: api=46/47 双面组合缩放 present。主屏
 * 等比任意百分比 primary_scale, plane2 非等比
 * plane2_x/plane2_y, 三轴各 10..400 先全校验 (任一
 * 坏值/无会话 EINVAL 双面不动, 不半呈); 先 plane2
 * 后主屏同槽, 部分失败口径同 phase223 (plane2 已呈
 * 不回滚, dual failures 以两面失败账增量判, 校验
 * EINVAL 不计); 双面皆成功计 dual_frames 并更新
 * dual_mixed 分账, dual_front 同缩放账不冒充组合面。 */
static int jni_gpu_session_dual_mixed_present(
        int primary_scale, int plane2_x, int plane2_y,
        int bilinear, int *present_rc, uint64_t *frame_seq,
        uint64_t *plane2_checksum, uint32_t *guest_fb_id) {
    uint64_t fail2_before = g_gpu_session_present_failures;
    uint64_t fail1_before =
        g_gpu_session_primary_present_failures;
    int rc;
    *present_rc = -UK_HW_EINVAL; *frame_seq = 0;
    *plane2_checksum = 0; *guest_fb_id = 0;
    if (!g_gpu_session_v || primary_scale < 10
        || primary_scale > 400 || plane2_x < 10
        || plane2_x > 400 || plane2_y < 10
        || plane2_y > 400)
        return -UK_HW_EINVAL;
    rc = jni_gpu_session_plane2_scaled_present(
        plane2_x, plane2_y, bilinear, present_rc, frame_seq,
        plane2_checksum, guest_fb_id);
    if (rc) {
        if (g_gpu_session_present_failures != fail2_before)
            g_gpu_session_dual_present_failures++;
        return rc;
    }
    rc = jni_gpu_session_primary_present(
        primary_scale, primary_scale, bilinear, 1,
        present_rc, frame_seq);
    if (rc) {
        if (g_gpu_session_primary_present_failures
                != fail1_before)
            g_gpu_session_dual_present_failures++;
        return rc;
    }
    g_gpu_session_dual_frames++;
    g_gpu_session_dual_mixed_primary_scale = primary_scale;
    g_gpu_session_dual_mixed_plane2_scale = plane2_x;
    g_gpu_session_dual_mixed_plane2_scale_y = plane2_y;
    g_gpu_session_dual_mixed_filter = bilinear ? 2 : 1;
    return 0;
}
/* GPU phase227: api=48/49 双面反组合缩放 present。
 * 主屏非等比 primary_x/primary_y, plane2 等比任意
 * 百分比 plane2_scale, 三轴各 10..400 先全校验 (任一
 * 坏值/无会话 EINVAL 双面不动, 不半呈); 先 plane2
 * 后主屏同槽, 部分失败口径同 phase223/226 (plane2
 * 已呈不回滚, dual failures 以两面失败账增量判,
 * 校验 EINVAL 不计); 双面皆成功计 dual_frames 并
 * 更新 dual_rmixed 分账, dual_mixed/dual_front 同
 * 缩放账不冒充反组合面。 */
static int jni_gpu_session_dual_rmixed_present(
        int primary_x, int primary_y, int plane2_scale,
        int bilinear, int *present_rc, uint64_t *frame_seq,
        uint64_t *plane2_checksum, uint32_t *guest_fb_id) {
    uint64_t fail2_before = g_gpu_session_present_failures;
    uint64_t fail1_before =
        g_gpu_session_primary_present_failures;
    int rc;
    *present_rc = -UK_HW_EINVAL; *frame_seq = 0;
    *plane2_checksum = 0; *guest_fb_id = 0;
    if (!g_gpu_session_v || primary_x < 10
        || primary_x > 400 || primary_y < 10
        || primary_y > 400 || plane2_scale < 10
        || plane2_scale > 400)
        return -UK_HW_EINVAL;
    rc = jni_gpu_session_plane2_scaled_present(
        plane2_scale, plane2_scale, bilinear,
        present_rc, frame_seq,
        plane2_checksum, guest_fb_id);
    if (rc) {
        if (g_gpu_session_present_failures != fail2_before)
            g_gpu_session_dual_present_failures++;
        return rc;
    }
    rc = jni_gpu_session_primary_present(
        primary_x, primary_y, bilinear, 1,
        present_rc, frame_seq);
    if (rc) {
        if (g_gpu_session_primary_present_failures
                != fail1_before)
            g_gpu_session_dual_present_failures++;
        return rc;
    }
    g_gpu_session_dual_frames++;
    g_gpu_session_dual_rmixed_primary_scale = primary_x;
    g_gpu_session_dual_rmixed_primary_scale_y = primary_y;
    g_gpu_session_dual_rmixed_plane2_scale = plane2_scale;
    g_gpu_session_dual_rmixed_filter = bilinear ? 2 : 1;
    return 0;
}
/* GPU phase228: api=50/51 双面四轴独立缩放 present。
 * 主屏非等比 primary_x/primary_y, plane2 非等比
 * plane2_x/plane2_y, 四轴各 10..400 先全校验 (任一
 * 坏值/无会话 EINVAL 双面不动, 不半呈); 先 plane2
 * 后主屏同槽, 部分失败口径同 phase223/226/227
 * (plane2 已呈不回滚, dual failures 以两面失败账
 * 增量判, 校验 EINVAL 不计); 双面皆成功计
 * dual_frames 并更新 dual_quad 分账, dual_mixed/
 * dual_rmixed/dual_front 账不冒充四轴面。 */
static int jni_gpu_session_dual_quad_present(
        int primary_x, int primary_y,
        int plane2_x, int plane2_y,
        int bilinear, int *present_rc, uint64_t *frame_seq,
        uint64_t *plane2_checksum, uint32_t *guest_fb_id) {
    uint64_t fail2_before = g_gpu_session_present_failures;
    uint64_t fail1_before =
        g_gpu_session_primary_present_failures;
    int rc;
    *present_rc = -UK_HW_EINVAL; *frame_seq = 0;
    *plane2_checksum = 0; *guest_fb_id = 0;
    if (!g_gpu_session_v || primary_x < 10
        || primary_x > 400 || primary_y < 10
        || primary_y > 400 || plane2_x < 10
        || plane2_x > 400 || plane2_y < 10
        || plane2_y > 400)
        return -UK_HW_EINVAL;
    rc = jni_gpu_session_plane2_scaled_present(
        plane2_x, plane2_y, bilinear,
        present_rc, frame_seq,
        plane2_checksum, guest_fb_id);
    if (rc) {
        if (g_gpu_session_present_failures != fail2_before)
            g_gpu_session_dual_present_failures++;
        return rc;
    }
    rc = jni_gpu_session_primary_present(
        primary_x, primary_y, bilinear, 1,
        present_rc, frame_seq);
    if (rc) {
        if (g_gpu_session_primary_present_failures
                != fail1_before)
            g_gpu_session_dual_present_failures++;
        return rc;
    }
    g_gpu_session_dual_frames++;
    g_gpu_session_dual_quad_primary_scale = primary_x;
    g_gpu_session_dual_quad_primary_scale_y = primary_y;
    g_gpu_session_dual_quad_plane2_scale = plane2_x;
    g_gpu_session_dual_quad_plane2_scale_y = plane2_y;
    g_gpu_session_dual_quad_filter = bilinear ? 2 : 1;
    return 0;
}
/* GPU phase229: api=52/53 双面异槽四轴独立缩放
 * present。主屏槽与 plane2 槽须不同 (同槽走
 * api=50/51, 本面 EINVAL 不冒充), 两槽 fb 存在性
 * 与四轴先全校验 (缺 fb 不半呈另一面); 先 plane2
 * 请求槽后主屏请求槽, 主屏绑定借 plane2_slot
 * 选槽后恢复 plane2 请求槽绑定; plane2 blank
 * 未合成失败恢复原绑定, 已合成 present 失败绑定
 * 保留请求槽 (front 内容已是该槽); 部分失败口径
 * 同 phase228, 双面皆成功更新 dual_xslot 分账,
 * dual_quad 等账不冒充异槽面。 */
static int jni_gpu_session_dual_xslot_present(
        int primary_slot, int plane2_slot,
        int primary_x, int primary_y,
        int plane2_x, int plane2_y,
        int bilinear, int *present_rc, uint64_t *frame_seq,
        uint64_t *plane2_checksum, uint32_t *guest_fb_id) {
    uint64_t fail2_before = g_gpu_session_present_failures;
    uint64_t fail1_before =
        g_gpu_session_primary_present_failures;
    int prev_slot, rc, pobj, qobj;
    uint32_t pfb, qfb;
    *present_rc = -UK_HW_EINVAL; *frame_seq = 0;
    *plane2_checksum = 0; *guest_fb_id = 0;
    if (!g_gpu_session_v
        || primary_slot < 1 || primary_slot > 3
        || plane2_slot < 1 || plane2_slot > 3
        || primary_slot == plane2_slot
        || primary_x < 10 || primary_x > 400
        || primary_y < 10 || primary_y > 400
        || plane2_x < 10 || plane2_x > 400
        || plane2_y < 10 || plane2_y > 400)
        return -UK_HW_EINVAL;
    pobj = primary_slot == 3 ? g_gpu_session_obj3
           : primary_slot == 2 ? g_gpu_session_obj2
                               : g_gpu_session_obj;
    pfb = primary_slot == 3 ? g_gpu_session_fb3_id
          : primary_slot == 2 ? g_gpu_session_fb2_id
                              : g_gpu_session_fb_id;
    qobj = plane2_slot == 3 ? g_gpu_session_obj3
           : plane2_slot == 2 ? g_gpu_session_obj2
                              : g_gpu_session_obj;
    qfb = plane2_slot == 3 ? g_gpu_session_fb3_id
          : plane2_slot == 2 ? g_gpu_session_fb2_id
                             : g_gpu_session_fb_id;
    if (pobj < 0 || !pfb || qobj < 0 || !qfb)
        return -UK_HW_EINVAL;
    prev_slot = g_gpu_session_plane2_slot;
    g_gpu_session_plane2_slot = plane2_slot;
    rc = jni_gpu_session_plane2_scaled_present(
        plane2_x, plane2_y, bilinear,
        present_rc, frame_seq,
        plane2_checksum, guest_fb_id);
    if (rc) {
        if (!uk_vgpu_crtc2_active(g_gpu_session_v))
            g_gpu_session_plane2_slot = prev_slot;
        if (g_gpu_session_present_failures != fail2_before)
            g_gpu_session_dual_present_failures++;
        return rc;
    }
    g_gpu_session_plane2_slot = primary_slot;
    rc = jni_gpu_session_primary_present(
        primary_x, primary_y, bilinear, 1,
        present_rc, frame_seq);
    g_gpu_session_plane2_slot = plane2_slot;
    if (rc) {
        if (g_gpu_session_primary_present_failures
                != fail1_before)
            g_gpu_session_dual_present_failures++;
        return rc;
    }
    g_gpu_session_dual_frames++;
    /* GPU phase230: 三槽轮转只在双面皆成功入账;
     * 首成功无上一有序对不计轮转, 同对重复不计。 */
    if (g_gpu_session_dual_xslot_primary_slot
            && (g_gpu_session_dual_xslot_primary_slot
                    != primary_slot
                || g_gpu_session_dual_xslot_plane2_slot
                    != plane2_slot))
        g_gpu_session_dual_xslot_rotations++;
    g_gpu_session_dual_xslot_pair_mask |=
        1 << ((primary_slot - 1) * 3 + (plane2_slot - 1));
    g_gpu_session_dual_xslot_primary_slot = primary_slot;
    g_gpu_session_dual_xslot_plane2_slot = plane2_slot;
    g_gpu_session_dual_xslot_primary_scale = primary_x;
    g_gpu_session_dual_xslot_primary_scale_y = primary_y;
    g_gpu_session_dual_xslot_plane2_scale = plane2_x;
    g_gpu_session_dual_xslot_plane2_scale_y = plane2_y;
    g_gpu_session_dual_xslot_filter = bilinear ? 2 : 1;
    return 0;
}
static int jni_gpu_exec_frame(jlong surface, int second,
                              int *present_rc,
                              uint64_t *frame_seq, int *compute_ok,
                              uint64_t *plane2_checksum,
                              uint32_t *guest_fb_id) {
    uk_vgpu *v; uk_vgpu_mode mode; int client, rc;
    int ov, oa, ob, oc; uint64_t fence = 0;
    float verts[18] = { -0.5f, -0.5f, 1, 0, 0, 1,
                         0.5f, -0.5f, 0, 1, 0, 1,
                         0.0f,  0.5f, 0, 0, 1, 1 };
    float A[256], B[256], C[256]; int i;
    uk_vgpu_job jobs[2];
    *present_rc = -UK_HW_EINVAL; *frame_seq = 0; *compute_ok = 0;
    *plane2_checksum = 0; /* GPU phase188 */
    *guest_fb_id = 0; /* GPU phase189 */
    (void)surface; /* GPU phase185: 登记由 locked 面统一做,
                    * 本面只用执行器已登记面 present。 */
    /* GPU phase187: 第二屏一步帧建双屏 vgpu (displays=2),
     * 主屏维持继承口径; phase188 second=2 为独立 plane2,
     * phase189 second=3 为 guest fb 直供 plane2。 */
    v = second ? uk_gpu_executor_create_vgpu_ex(g_gpu_executor, 0, 2)
               : uk_gpu_executor_create_vgpu(g_gpu_executor, 0);
    if (!v) return -UK_HW_ENOMEM;
    client = uk_vgpu_client_open(v, 0);
    if (client < 0) { uk_vgpu_destroy(v); return client; }
    if (!uk_vgpu_modes(v, &mode, 1)) {
        uk_vgpu_destroy(v); return -UK_HW_ENODEV;
    }
    rc = uk_vgpu_set_mode(v, &mode);
    if (!rc && second) { /* GPU phase187: mode2 同协商模式 */
        uk_vgpu_mode mode2 = mode;
        rc = uk_vgpu_set_mode2(v, &mode2);
    }
    if (rc) { uk_vgpu_destroy(v); return rc; }
    ov = rc ? -1 : uk_vgpu_alloc(v, client, UK_VGPU_OBJ_BUFFER,
                                 sizeof(verts));
    oa = ov < 0 ? -1 : uk_vgpu_alloc(v, client,
                                     UK_VGPU_OBJ_BUFFER, sizeof(A));
    ob = oa < 0 ? -1 : uk_vgpu_alloc(v, client,
                                     UK_VGPU_OBJ_BUFFER, sizeof(B));
    oc = ob < 0 ? -1 : uk_vgpu_alloc(v, client,
                                     UK_VGPU_OBJ_BUFFER, sizeof(C));
    if (oc < 0) { uk_vgpu_destroy(v); return -UK_HW_ENOMEM; }
    memset(A, 0, sizeof(A)); memset(B, 0, sizeof(B));
    for (i = 0; i < 16; i++) { A[i * 16 + i] = 1.0f;
                               B[i * 16 + i] = (float)(i + 1); }
    rc = uk_vgpu_write(v, client, ov, 0, verts, sizeof(verts));
    if (!rc) rc = uk_vgpu_write(v, client, oa, 0, A, sizeof(A));
    if (!rc) rc = uk_vgpu_write(v, client, ob, 0, B, sizeof(B));
    if (rc) { uk_vgpu_destroy(v); return rc; }
    memset(jobs, 0, sizeof(jobs));
    jobs[0].op = UK_VGPU_JOB_DRAW_TRI;
    jobs[0].a = (uint32_t)ov; jobs[0].b = 3;
    jobs[0].c = 0xFF000000u; /* clear RGBA 黑不透明 */
    jobs[1].op = UK_VGPU_JOB_COMPUTE_MATMUL16;
    jobs[1].a = (uint32_t)oa; jobs[1].b = (uint32_t)ob;
    jobs[1].c = (uint32_t)oc;
    rc = uk_vgpu_submit(v, client, 0, jobs, 2, &fence);
    if (rc) { uk_vgpu_destroy(v); return rc; }
    memset(C, 0, sizeof(C));
    if (!uk_vgpu_read(v, client, oc, 0, C, sizeof(C)) &&
        C[0] == 1.0f && C[17] == 2.0f && C[255] == 16.0f)
        *compute_ok = 1;
    if (second) {
        /* GPU phase187: 主帧镜像进 scanout2 后 present_frame2;
         * 无执行器走 present2 离屏 rc=1 不假装上屏。
         * GPU phase188: second=2 独立 plane2 合成 (非镜像)。
         * GPU phase189: second=3 guest fb 直供 plane2。 */
        rc = second == 3
            ? jni_gpu_guest_fb_frame(v, client, &mode,
                                     plane2_checksum,
                                     guest_fb_id)
            : second == 2
            ? uk_vgpu_plane2_compose_frame(v, client,
                                           plane2_checksum)
            : uk_vgpu_mirror_main_to_scanout2(v,
                                              plane2_checksum);
        if (rc) { uk_vgpu_destroy(v); return rc; }
        /* GPU phase212: api=28 blank 偏好合成后应用,
         * 无执行器同会话面走 present2_vsync (blank 期
         * -EBUSY, 离屏成功仍 rc=1); present 失败计
         * 进程级分账, 合成失败不计 (未到 present)。 */
        rc = uk_vgpu_set_crtc2_active(
            v, !g_gpu_onestep_plane2_blank);
        if (rc) { uk_vgpu_destroy(v); return rc; }
        if (g_gpu_executor)
            *present_rc = uk_gpu_executor_present_frame2(
                g_gpu_executor, v, uk_chan_now_ns(), NULL, frame_seq);
        else
            *present_rc = uk_vgpu_present2_vsync(
                v, g_gpu_pending_surface2, uk_chan_now_ns(),
                NULL, frame_seq);
        g_gpu_onestep_last_present_rc = *present_rc;
        g_gpu_onestep_last_present_api = second + 6;
        if (*present_rc < 0)
            g_gpu_onestep_present_failures++;
    } else {
        /* GPU phase213: api=4 主屏 blank 偏好 draw/compute
         * 后应用, 无执行器同执行器面走 present_vsync
         * (blank 期 -EBUSY, 离屏成功仍 rc=1 不假装上屏;
         * surface 恒 0 同旧离屏口径); present 失败计
         * phase212 同进程级账 last_api=4, 合成/draw 失败
         * 不计 (未到 present)。 */
        rc = uk_vgpu_set_crtc_active(
            v, !g_gpu_onestep_primary_blank);
        if (rc) { uk_vgpu_destroy(v); return rc; }
        if (g_gpu_executor)
            *present_rc = uk_gpu_executor_present_frame(
                g_gpu_executor, v, uk_chan_now_ns(), NULL,
                frame_seq);
        else
            *present_rc = uk_vgpu_present_vsync(
                v, 0, uk_chan_now_ns(), NULL, frame_seq);
        g_gpu_onestep_last_present_rc = *present_rc;
        g_gpu_onestep_last_present_api = 4;
        if (*present_rc < 0)
            g_gpu_onestep_present_failures++;
    }
    uk_vgpu_destroy(v);
    return *present_rc < 0 ? *present_rc : 0;
}
static jstring jni_gpu_executor_locked(JNIEnv *env, jint api,
                                       jlong surface,
                                       uint64_t gpu_call_seq) {
    jbuf o; uk_gpu_probe_result probe; int err = 0;
    uint32_t vendor = 0, device = 0, backend;
    uint64_t feats = 0; char name[128];
    uk_gpu_executor_stats st;
    int exec_present_rc = 0, exec_compute_ok = 0;
    uint64_t exec_frame_seq = 0;
    const char *exec_surface_source = "none"; /* GPU phase185 */
    const char *exec_surface2_source = "none"; /* GPU phase187 */
    int exec_display = 0; /* GPU phase187: 0 无执行/1 主/2 第二 */
    const char *exec_content = "none"; /* GPU phase188 */
    uint64_t exec_plane2_checksum = 0; /* GPU phase188 */
    uint32_t exec_guest_fb_id = 0; /* GPU phase189 */
    int exec_session_released_fb = 0; /* GPU phase193 */
    memset(&o, 0, sizeof(o)); memset(&probe, 0, sizeof(probe));
    /* MACHINE-DIRECT phase12: JNI 执行器自建 vgpu 的 present/
     * draw/compute 完成证据 (phase8 记账点) 同入 phase6 单一
     * 账本 (旧面登记只在 guest 1067 声明路径, JNI 先行注册
     * 时执行不可见)。注册/查询本身不执行、不记账; 注销
     * 执行器不撤销本轮账本。 */
    uk_vgpu_set_route_note(uk_route_note_executed);
    if (surface < 0 && api != 0 && api != -1) {
        err = -UK_HW_EINVAL; /* GPU phase185: 负句柄不变更 */
    } else if (api == -1) {
        jni_gpu_session_close(); /* GPU phase190 */
        uk_gpu_executor_destroy(g_gpu_executor);
        g_gpu_executor = NULL;
        /* pending surface 保留: 换 api 重建时应用 (phase185) */
    } else if (api == UK_GPU_API_VULKAN || api == UK_GPU_API_GLES) {
        uk_gpu_executor_ctx *x;
        if (surface > 0) g_gpu_pending_surface = (uint64_t)surface;
        x = uk_gpu_executor_create((uint32_t)api, &err, &probe);
        if (x) {
            jni_gpu_session_close(); /* GPU phase190: 换执行器关会话 */
            uk_gpu_executor_destroy(g_gpu_executor);
            g_gpu_executor = x;
            err = 0;
            /* surface=0 时应用 pending, 不清登记 (phase185);
             * 第二屏 pending2 同步应用 (GPU phase186) */
            uk_gpu_executor_set_surface(x, g_gpu_pending_surface);
            uk_gpu_executor_set_surface2(x, g_gpu_pending_surface2);
        } else if (err == 0) {
            /* GPU phase186: absent 口径钉版, 创建失败 err_code
             * 恒负非零, 不回 0 冒充成功。 */
            err = -UK_HW_ENODEV;
        }
        /* 创建失败保留旧注册态与双 pending, err 如实报告 */
    } else if (api == 5) {
        /* GPU phase185: surface 生命周期更新单源。 */
        g_gpu_pending_surface = (uint64_t)surface;
        if (g_gpu_executor)
            uk_gpu_executor_set_surface(g_gpu_executor,
                                        g_gpu_pending_surface);
    } else if (api == 6) {
        /* GPU phase186: 第二屏 surface2 生命周期更新单源,
         * 与主屏独立; 执行器未建入 pending2, 创建时应用,
         * 注销执行器保留, 传 0 只清第二屏。 */
        g_gpu_pending_surface2 = (uint64_t)surface;
        if (g_gpu_executor)
            uk_gpu_executor_set_surface2(g_gpu_executor,
                                         g_gpu_pending_surface2);
    } else if (api == 4) {
        /* MACHINE-DIRECT phase13 + GPU phase185: 执行一帧
         * draw+compute+present; surface 非零登记并用之, =0 用
         * 已登记面, 无执行器/无登记离屏 rc=1 不假装上屏。 */
        if (surface > 0) {
            g_gpu_pending_surface = (uint64_t)surface;
            if (g_gpu_executor)
                uk_gpu_executor_set_surface(g_gpu_executor,
                                            g_gpu_pending_surface);
            exec_surface_source = "argument";
        } else if (g_gpu_executor &&
                   uk_gpu_executor_surface(g_gpu_executor))
            exec_surface_source = "registered";
        else
            exec_surface_source = "offscreen";
        exec_display = 1; exec_content = "primary";
        err = jni_gpu_exec_frame(surface, 0, &exec_present_rc,
                                 &exec_frame_seq, &exec_compute_ok,
                                 &exec_plane2_checksum,
                                 &exec_guest_fb_id);
    } else if (api == 15) {
        /* GPU phase195: surface=(seed<<8)|槽号, 非句柄不登记
         * pending2; 写已建 fb 内容, 不 present/不改绑定帧账。 */
        exec_display = 2;
        exec_content = "guest-fb-session-write";
        err = jni_gpu_session_write_fb(
            (int)(surface & 0xff),
            (unsigned)((surface >> 8) & 0xff),
            &exec_guest_fb_id);
    } else if (api == 16) {
        /* GPU phase196: surface 打包槽/seed/矩形各段,
         * 非句柄不登记 pending2; 只写矩形脏区。 */
        uint64_t packed = (uint64_t)surface;
        exec_display = 2;
        exec_content = "guest-fb-session-rect-write";
        err = jni_gpu_session_write_rect(
            (int)(packed & 0xff),
            (unsigned)((packed >> 8) & 0xff),
            (uint32_t)((packed >> 16) & 0xfff),
            (uint32_t)((packed >> 28) & 0xfff),
            (uint32_t)((packed >> 40) & 0xfff),
            (uint32_t)((packed >> 52) & 0xfff),
            &exec_guest_fb_id);
    } else if (api == 17) {
        /* GPU phase197: surface 打包 src/dst 槽与矩形各段,
         * 非句柄不登记 pending2; 只拷贝矩形像素。 */
        uint64_t packed = (uint64_t)surface;
        exec_display = 2;
        exec_content = "guest-fb-session-rect-copy";
        err = jni_gpu_session_copy_rect(
            (int)(packed & 0xff),
            (int)((packed >> 8) & 0xff),
            (uint32_t)((packed >> 16) & 0xfff),
            (uint32_t)((packed >> 28) & 0xfff),
            (uint32_t)((packed >> 16) & 0xfff),
            (uint32_t)((packed >> 28) & 0xfff),
            (uint32_t)((packed >> 40) & 0xfff),
            (uint32_t)((packed >> 52) & 0xfff), 0,
            &exec_guest_fb_id);
    } else if (api == 18) {
        /* GPU phase198: surface 打包 src/dst 槽各 2 位与
         * sx/sy/dx/dy/w/h 各 10 位, 非句柄不登记 pending2;
         * 异坐标拷贝矩形像素。 */
        uint64_t packed = (uint64_t)surface;
        exec_display = 2;
        exec_content = "guest-fb-session-offset-copy";
        err = jni_gpu_session_copy_rect(
            (int)(packed & 0x3),
            (int)((packed >> 2) & 0x3),
            (uint32_t)((packed >> 4) & 0x3ff),
            (uint32_t)((packed >> 14) & 0x3ff),
            (uint32_t)((packed >> 24) & 0x3ff),
            (uint32_t)((packed >> 34) & 0x3ff),
            (uint32_t)((packed >> 44) & 0x3ff),
            (uint32_t)((packed >> 54) & 0x3ff), 1,
            &exec_guest_fb_id);
    } else if (api == 19) {
        /* GPU phase199: surface 打包槽 2 位与 sx/sy/dx/dy/w/h
         * 各 10 位, 非句柄不登记 pending2; 同槽重叠拷贝
         * memmove 语义 (整块快照源矩形后写)。 */
        uint64_t packed = (uint64_t)surface;
        int slot = (int)(packed & 0x3);
        exec_display = 2;
        exec_content = "guest-fb-session-overlap-copy";
        err = jni_gpu_session_copy_rect(
            slot, slot,
            (uint32_t)((packed >> 2) & 0x3ff),
            (uint32_t)((packed >> 12) & 0x3ff),
            (uint32_t)((packed >> 22) & 0x3ff),
            (uint32_t)((packed >> 32) & 0x3ff),
            (uint32_t)((packed >> 42) & 0x3ff),
            (uint32_t)((packed >> 52) & 0x3ff), 2,
            &exec_guest_fb_id);
    } else if (api == 22) {
        /* GPU phase202: surface=dw|(dh<<10)|(filter<<20),
         * 其余位须 0, 非句柄不登记 pending2; 只暂存。 */
        uint64_t packed = (uint64_t)surface;
        exec_display = 2;
        exec_content = "guest-fb-session-arbitrary-stage";
        err = (packed >> 22) ? -UK_HW_EINVAL
            : jni_gpu_session_stage_arbitrary(
                  (uint32_t)(packed & 0x3ff),
                  (uint32_t)((packed >> 10) & 0x3ff),
                  (uint32_t)((packed >> 20) & 0x3));
    } else if (api == 20 || api == 21 || api == 23
               || api == 24 || api == 25
               || api == 26) { /* GPU phase204 */
        /* GPU phase200: surface 打包 src/dst 槽各 2 位与
         * sx/sy/dx/dy 各 10 位、sw 9 位/sh 8 位、倍率码
         * 2 位, 非句柄不登记 pending2; 跨槽缩放拷贝
         * 最近邻 (0=x2 1=x3 2=/2 3=/3)。GPU phase201:
         * api=21 同打包双线性插值面, 独立分账。GPU
         * phase202: api=23 同打包任意尺寸执行面, 倍率位
         * 须 0, dw/dh/filter 取 api=22 暂存, 独立分账。
         * GPU phase203: api=24 同打包同槽任意尺寸重叠
         * 执行面, src 槽须等于 dst 槽, 快照 memmove
         * 语义, 独立分账。GPU phase204: api=25/26
         * 同打包同槽整数倍率重叠执行面 (最近邻/双
         * 线性), src 槽须等于 dst 槽, 快照 memmove
         * 语义, 独立分账。 */
        uint64_t packed = (uint64_t)surface;
        exec_display = 2;
        exec_content = api == 26
            ? "guest-fb-session-overlap-bilinear-copy"
            : api == 25
            ? "guest-fb-session-overlap-scale-copy"
            : api == 24
            ? "guest-fb-session-overlap-arbitrary-copy"
            : api == 23
            ? "guest-fb-session-arbitrary-copy"
            : api == 21
            ? "guest-fb-session-bilinear-copy"
            : "guest-fb-session-scale-copy";
        err = jni_gpu_session_scale_copy(
            (int)(packed & 0x3),
            (int)((packed >> 2) & 0x3),
            (uint32_t)((packed >> 4) & 0x3ff),
            (uint32_t)((packed >> 14) & 0x3ff),
            (uint32_t)((packed >> 24) & 0x3ff),
            (uint32_t)((packed >> 34) & 0x3ff),
            (uint32_t)((packed >> 44) & 0x1ff),
            (uint32_t)((packed >> 53) & 0xff),
            (uint32_t)((packed >> 61) & 0x3),
            api == 23 || api == 24
                ? (int)g_gpu_session_staged_filter
                : api == 21 || api == 26,
            api == 23 || api == 24
                ? g_gpu_session_staged_dw : 0,
            api == 23 || api == 24
                ? g_gpu_session_staged_dh : 0,
            api == 25 || api == 26 ? 3
                : api == 24 ? 2 : api == 23,
            &exec_guest_fb_id); /* GPU phase204 */
    } else if (api == 27) {
        /* GPU phase211: 会话 plane2 blank/unblank。surface
         * 0=blank/1=unblank 非句柄不登记 pending2; 无会话/
         * 坏值 EINVAL 不变更; 不 present/不改绑定/帧账,
         * blank 期会话帧 present -EBUSY 走失败分账。 */
        if (!g_gpu_session_v || (surface != 0 && surface != 1))
            err = -UK_HW_EINVAL;
        else
            err = uk_vgpu_set_crtc2_active(g_gpu_session_v,
                                           (int)surface);
        if (!err)
            exec_content = surface ? "guest-fb-session-plane2-unblank"
                                   : "guest-fb-session-plane2-blank";
    } else if (api == 28) {
        /* GPU phase212: 一步帧 plane2 blank/unblank 偏好。
         * surface 0=blank/1=unblank 非句柄不登记 pending2;
         * 坏值 EINVAL 不变更; 不 present/不改会话绑定/
         * 帧账, 只影响其后 api=7/8/9 临时 vgpu。 */
        if (surface != 0 && surface != 1)
            err = -UK_HW_EINVAL;
        else {
            g_gpu_onestep_plane2_blank = surface == 0;
            exec_display = 2;
            exec_content = surface ? "onestep-plane2-unblank"
                                   : "onestep-plane2-blank";
        }
    } else if (api == 29) {
        /* GPU phase213: 一步帧主屏 blank/unblank 偏好。
         * surface 0=blank/1=unblank 非句柄不登记 pending;
         * 坏值 EINVAL 不变更; 不 present/不改会话绑定/
         * 帧账, 只影响其后 api=4 临时 vgpu, 与 api=28
         * plane2 偏好独立。 */
        if (surface != 0 && surface != 1)
            err = -UK_HW_EINVAL;
        else {
            g_gpu_onestep_primary_blank = surface == 0;
            exec_display = 1;
            exec_content = surface ? "onestep-primary-unblank"
                                   : "onestep-primary-blank";
        }
    } else if (api == 30) {
        /* GPU phase214: 会话主屏 blank/unblank。surface
         * 0=blank/1=unblank 非句柄不登记 pending; 无会话/
         * 坏值 EINVAL 不变更; 不 present/不改绑定/帧账,
         * 与 api=27 会话 plane2 blank 独立 (主屏 blank
         * 不阻会话 plane2 帧 present, plane2 blank 亦
         * 不改主屏态), 与 api=29 一步帧主屏偏好独立
         * (不写进程级偏好, 关会话随会话 vgpu 销毁)。 */
        if (!g_gpu_session_v || (surface != 0 && surface != 1))
            err = -UK_HW_EINVAL;
        else
            err = uk_vgpu_set_crtc_active(g_gpu_session_v,
                                          (int)surface);
        if (!err) {
            exec_display = 1;
            exec_content = surface
                ? "guest-fb-session-primary-unblank"
                : "guest-fb-session-primary-blank";
        }
    } else if (api == 31) {
        /* GPU phase215: 会话主屏 present。surface 非零
         * 登记 pending 并用之 (同 api=4 主屏登记口径),
         * =0 用已登记面、无登记离屏; 无会话 EINVAL
         * 不新建会话 (登记面同 api=4 先行); 不改
         * plane2 绑定/帧账/一步帧偏好。 */
        if (surface > 0) {
            g_gpu_pending_surface = (uint64_t)surface;
            if (g_gpu_executor)
                uk_gpu_executor_set_surface(g_gpu_executor,
                                            g_gpu_pending_surface);
            exec_surface_source = "argument";
        } else if (g_gpu_executor &&
                   uk_gpu_executor_surface(g_gpu_executor))
            exec_surface_source = "registered";
        else if (g_gpu_pending_surface)
            exec_surface_source = "registered";
        else
            exec_surface_source = "offscreen";
        exec_display = 1;
        exec_content = "guest-fb-session-primary-present";
        err = jni_gpu_session_primary_present(
            100, 100, 0, 0, &exec_present_rc,
            &exec_frame_seq);
    } else if (api == 32) {
        /* GPU phase218: 会话主屏缩放 present。surface
         * 为缩放百分比非句柄不登记 pending; 坏值/
         * 无会话 EINVAL 不变更; 帧/失败/内容账同
         * api=31, 缩放分账见 phase218。 */
        exec_display = 1;
        exec_content =
            "guest-fb-session-primary-scaled-present";
        err = jni_gpu_session_primary_present(
            (int)surface, (int)surface, 0, 0,
            &exec_present_rc, &exec_frame_seq);
    } else if (api == 33) {
        /* GPU phase219: 会话主屏双线性缩放 present。
         * surface 为缩放百分比非句柄不登记 pending;
         * 坏值/无会话 EINVAL 不变更; 账同 api=32,
         * 滤波分账见 phase219。 */
        exec_display = 1;
        exec_content =
            "guest-fb-session-primary-bilinear-present";
        err = jni_gpu_session_primary_present(
            (int)surface, (int)surface, 1, 0,
            &exec_present_rc, &exec_frame_seq);
    } else if (api == 34 || api == 35) {
        /* GPU phase220: 会话主屏任意百分比缩放
         * present。surface 为缩放百分比 10..400 非
         * 句柄不登记 pending; api=34 最近邻/api=35
         * 双线性; 坏值/无会话 EINVAL 不变更; 账同
         * api=32/33。 */
        exec_display = 1;
        exec_content = api == 35
            ? "guest-fb-session-primary-arbitrary-bilinear-present"
            : "guest-fb-session-primary-arbitrary-scaled-present";
        err = jni_gpu_session_primary_present(
            (int)surface, (int)surface, api == 35, 1,
            &exec_present_rc, &exec_frame_seq);
    } else if (api == 36 || api == 37) {
        /* GPU phase221: 会话主屏非等比缩放 present。
         * surface=scale_x*1000+scale_y 打包整数非句柄
         * 不登记 pending; api=36 最近邻/api=37 双线性;
         * 任一轴坏值/无会话 EINVAL 不变更; 账同
         * api=34/35, y 轴分账见 phase221。 */
        exec_display = 1;
        exec_content = api == 37
            ? "guest-fb-session-primary-aniso-bilinear-present"
            : "guest-fb-session-primary-aniso-scaled-present";
        err = jni_gpu_session_primary_present(
            surface > 0 ? (int)(surface / 1000) : 0,
            surface > 0 ? (int)(surface % 1000) : 0,
            api == 37, 1,
            &exec_present_rc, &exec_frame_seq);
    } else if (api == 38 || api == 39) {
        /* GPU phase222: 会话 plane2 非等比缩放 present。
         * surface 打包同 api=36/37 非句柄不登记
         * pending2; api=38 最近邻/api=39 双线性;
         * 任一轴坏值/无会话/无 fb EINVAL 不变更;
         * 帧/失败/缩放账见 phase222。 */
        exec_display = 2;
        exec_content = api == 39
            ? "guest-fb-session-plane2-aniso-bilinear-present"
            : "guest-fb-session-plane2-aniso-scaled-present";
        err = jni_gpu_session_plane2_scaled_present(
            surface > 0 ? (int)(surface / 1000) : 0,
            surface > 0 ? (int)(surface % 1000) : 0,
            api == 39, &exec_present_rc, &exec_frame_seq,
            &exec_plane2_checksum, &exec_guest_fb_id);
    } else if (api == 40 || api == 41) {
        /* GPU phase223: 会话双面同帧非等比缩放 present。
         * surface 打包同 api=36..39 非句柄不登记
         * pending/pending2; api=40 最近邻/api=41
         * 双线性; 先 plane2 后主屏, 部分失败口径与
         * 双面账见 phase223。 */
        exec_display = 3;
        exec_content = api == 41
            ? "guest-fb-session-dual-aniso-bilinear-present"
            : "guest-fb-session-dual-aniso-scaled-present";
        err = jni_gpu_session_dual_scaled_present(
            surface > 0 ? (int)(surface / 1000) : 0,
            surface > 0 ? (int)(surface % 1000) : 0,
            api == 41, &exec_present_rc, &exec_frame_seq,
            &exec_plane2_checksum, &exec_guest_fb_id);
    } else if (api == 42 || api == 43) {
        /* GPU phase224: 会话双面同帧等比任意百分比
         * 缩放 present。surface 为百分比 10..400 非
         * 打包非句柄不登记 pending/pending2; api=42
         * 最近邻/api=43 双线性; 先 plane2 后主屏,
         * 部分失败口径与双面账同 phase223。 */
        exec_display = 3;
        exec_content = api == 43
            ? "guest-fb-session-dual-arbitrary-bilinear-present"
            : "guest-fb-session-dual-arbitrary-scaled-present";
        err = jni_gpu_session_dual_scaled_present(
            (int)surface, (int)surface,
            api == 43, &exec_present_rc, &exec_frame_seq,
            &exec_plane2_checksum, &exec_guest_fb_id);
    } else if (api == 44 || api == 45) {
        /* GPU phase225: 会话 plane2 等比任意百分比
         * 缩放 present。surface 为百分比 10..400 非
         * 打包非句柄不登记 pending2; api=44 最近邻/
         * api=45 双线性; 坏值/无会话/无 fb EINVAL
         * 不变更, 帧/失败/缩放账同 api=38/39,
         * plane2_front_scale 与 scale_y 同值。 */
        exec_display = 2;
        exec_content = api == 45
            ? "guest-fb-session-plane2-arbitrary-bilinear-present"
            : "guest-fb-session-plane2-arbitrary-scaled-present";
        err = jni_gpu_session_plane2_scaled_present(
            (int)surface, (int)surface,
            api == 45, &exec_present_rc, &exec_frame_seq,
            &exec_plane2_checksum, &exec_guest_fb_id);
    } else if (api == 46 || api == 47) {
        /* GPU phase226: 会话双面组合缩放 present。
         * surface=primary*1000000+plane2_x*1000+plane2_y
         * 打包整数非句柄不登记 pending/pending2;
         * api=46 最近邻/api=47 双线性; 三轴各
         * 10..400 先全校验, 先 plane2 后主屏,
         * 部分失败与双面账见 phase226。 */
        long packed = surface > 0 && surface <= 400400400L
                      ? (long)surface : 0;
        exec_display = 3;
        exec_content = api == 47
            ? "guest-fb-session-dual-mixed-bilinear-present"
            : "guest-fb-session-dual-mixed-scaled-present";
        err = jni_gpu_session_dual_mixed_present(
            (int)(packed / 1000000),
            (int)((packed / 1000) % 1000),
            (int)(packed % 1000),
            api == 47, &exec_present_rc, &exec_frame_seq,
            &exec_plane2_checksum, &exec_guest_fb_id);
    } else if (api == 48 || api == 49) {
        /* GPU phase227: 会话双面反组合缩放 present。
         * surface=primary_x*1000000+primary_y*1000+
         * plane2 打包整数非句柄不登记
         * pending/pending2; api=48 最近邻/api=49
         * 双线性; 三轴各 10..400 先全校验, 先
         * plane2 后主屏, 部分失败与双面账见
         * phase227。 */
        long packed = surface > 0 && surface <= 400400400L
                      ? (long)surface : 0;
        exec_display = 3;
        exec_content = api == 49
            ? "guest-fb-session-dual-rmixed-bilinear-present"
            : "guest-fb-session-dual-rmixed-scaled-present";
        err = jni_gpu_session_dual_rmixed_present(
            (int)(packed / 1000000),
            (int)((packed / 1000) % 1000),
            (int)(packed % 1000),
            api == 49, &exec_present_rc, &exec_frame_seq,
            &exec_plane2_checksum, &exec_guest_fb_id);
    } else if (api == 50 || api == 51) {
        /* GPU phase228: 会话双面四轴独立缩放 present。
         * surface=primary_x*1000000000+
         * primary_y*1000000+plane2_x*1000+plane2_y
         * 打包整数扩位非句柄不登记
         * pending/pending2; api=50 最近邻/api=51
         * 双线性; 四轴各 10..400 先全校验, 先
         * plane2 后主屏, 部分失败与双面账见
         * phase228。 */
        long long packed = surface > 0
                      && surface <= 400400400400LL
                      ? (long long)surface : 0;
        exec_display = 3;
        exec_content = api == 51
            ? "guest-fb-session-dual-quad-bilinear-present"
            : "guest-fb-session-dual-quad-scaled-present";
        err = jni_gpu_session_dual_quad_present(
            (int)(packed / 1000000000LL),
            (int)((packed / 1000000LL) % 1000),
            (int)((packed / 1000) % 1000),
            (int)(packed % 1000),
            api == 51, &exec_present_rc, &exec_frame_seq,
            &exec_plane2_checksum, &exec_guest_fb_id);
    } else if (api == 52 || api == 53) {
        /* GPU phase229: 会话双面异槽四轴独立缩放
         * present。surface=primary_slot*10^13+
         * plane2_slot*10^12+primary_x*10^9+
         * primary_y*10^6+plane2_x*1000+plane2_y
         * 打包整数扩位非句柄不登记
         * pending/pending2; api=52 最近邻/api=53
         * 双线性; 两槽异槽与四轴/两槽 fb 先全校验,
         * 先 plane2 槽后主屏槽, 部分失败与双面账
         * 见 phase229。 */
        long long packed = surface > 0
                      && surface <= 33400400400400LL
                      ? (long long)surface : 0;
        exec_display = 3;
        exec_content = api == 53
            ? "guest-fb-session-dual-xslot-bilinear-present"
            : "guest-fb-session-dual-xslot-scaled-present";
        err = jni_gpu_session_dual_xslot_present(
            (int)(packed / 10000000000000LL),
            (int)((packed / 1000000000000LL) % 10),
            (int)((packed / 1000000000LL) % 1000),
            (int)((packed / 1000000LL) % 1000),
            (int)((packed / 1000) % 1000),
            (int)(packed % 1000),
            api == 53, &exec_present_rc, &exec_frame_seq,
            &exec_plane2_checksum, &exec_guest_fb_id);
    } else if (api == 14) {
        /* GPU phase193: surface 为槽号 1/2/3 非句柄, 不登记
         * pending2; 成功回报释放槽, 失败 EINVAL 不变更。 */
        err = jni_gpu_session_release_fb((int)surface);
        if (!err) exec_session_released_fb = (int)surface;
    } else if (api == 11) {
        /* GPU phase190: 关闭持久会话, 双 pending 登记保留。 */
        jni_gpu_session_close();
    } else if (api == 7 || api == 8 || api == 9 || api == 10
               || api == 12 || api == 13) { /* GPU phase192 */
        /* GPU phase187: 第二屏一步执行帧, 同 api=4 口径走
         * surface2: 非零登记 pending2 并用之, =0 用已登记
         * pending2, 无登记离屏; 主屏登记不消费不清。
         * GPU phase188: api=8 同登记口径, 内容独立 plane2
         * 合成非镜像。GPU phase189: api=9 同登记口径, 内容
         * guest fb 直供 plane2。 */
        if (surface > 0) {
            g_gpu_pending_surface2 = (uint64_t)surface;
            if (g_gpu_executor)
                uk_gpu_executor_set_surface2(g_gpu_executor,
                                             g_gpu_pending_surface2);
            exec_surface2_source = "argument";
        } else if (g_gpu_pending_surface2)
            exec_surface2_source = "registered";
        else
            exec_surface2_source = "offscreen";
        exec_surface_source = exec_surface2_source;
        exec_display = 2;
        exec_content = api == 13 ? "guest-fb-session3"
                     : api == 12 ? "guest-fb-session2"
                     : api == 10 ? "guest-fb-session"
                     : api == 9 ? "guest-fb"
                     : api == 8 ? "plane2" : "mirror";
        /* GPU phase190: api=10 走持久会话面 (同登记口径),
         * 不建临时 vgpu、不跑 draw/compute (compute_ok 恒
         * false 如实), 其余同 phase187-189 一步帧。 */
        err = api == 10 || api == 12 || api == 13
            ? jni_gpu_session_frame2(api == 13 ? 2 : api == 12, &exec_present_rc,
                                    &exec_frame_seq,
                                    &exec_plane2_checksum,
                                    &exec_guest_fb_id)
            : jni_gpu_exec_frame(surface,
                                 api == 9 ? 3 : api == 8 ? 2 : 1,
                                 &exec_present_rc,
                                 &exec_frame_seq, &exec_compute_ok,
                                 &exec_plane2_checksum,
                                 &exec_guest_fb_id);
    } else if (api != 0) {
        err = -UK_HW_EINVAL;
    }
    /* api=0 纯查询: surface 参数忽略, 不变更任何登记 */
    if (g_gpu_executor) probe = *uk_gpu_executor_probe(g_gpu_executor);
    else if (api == UK_GPU_API_VULKAN || api == UK_GPU_API_GLES)
        probe.api = (uint32_t)api; /* 失败 probe 已由 create 回填 */
    backend = uk_gpu_executor_vgpu_params(&probe, &vendor, &device,
                                          name, sizeof(name), &feats);
    uk_gpu_executor_get_stats(g_gpu_executor, &st);
    jb_put(&o, "{", 1);
    jb_bool(&o, "ok", err == 0, 1);
    jb_fmt(&o, "\"err_code\":%d,", err);
    jb_bool(&o, "executor_registered", g_gpu_executor != NULL, 1);
    /* GPU phase186: absent 明示, 与 err_code 非零口径同源。 */
    jb_bool(&o, "executor_absent", g_gpu_executor == NULL, 1);
    jb_num(&o, "api", probe.api, 1);
    jb_bool(&o, "device_present", probe.device_present, 1);
    jb_bool(&o, "is_real", backend != UK_VGPU_BACKEND_SOFTWARE, 1);
    jb_num(&o, "backend", backend, 1);
    jb_fmt(&o, "\"vendor_id\":\"0x%x\",\"device_id\":\"0x%x\",",
           vendor, device);
    jb_cstr(&o, "device_name", name, 1);
    jb_fmt(&o, "\"host_features\":\"0x%llx\","
               "\"host_ext_mask\":\"0x%x\",",
           (unsigned long long)feats, probe.host_ext_mask);
    jb_bool(&o, "wsi_ready", st.wsi_ready, 1);
    jb_bool(&o, "surface_registered", st.surface_handle != 0, 1);
    jb_bool(&o, "surface_pending", g_gpu_pending_surface != 0, 1);
    /* GPU phase186: 第二屏登记/pending 明示。 */
    jb_bool(&o, "surface2_registered", st.surface2_handle != 0, 1);
    jb_bool(&o, "surface2_pending", g_gpu_pending_surface2 != 0, 1);
    jb_num(&o, "draws", (unsigned long long)st.draws, 1);
    jb_num(&o, "draws_present", (unsigned long long)st.draws_present, 1);
    jb_num(&o, "computes", (unsigned long long)st.computes, 1);
    jb_num(&o, "presents_enodev",
           (unsigned long long)st.presents_enodev, 1);
    /* MACHINE-DIRECT phase13: api=4 执行面回报 (其余 api 恒
     * present_rc=0/frame_seq=0/compute_ok=false 不冒充执行;
     * present_rc 0=已上屏 1=离屏完成 负=错误原样)。 */
    jb_fmt(&o, "\"present_rc\":%d,", exec_present_rc);
    jb_num(&o, "frame_seq",
           (unsigned long long)exec_frame_seq, 1);
    jb_bool(&o, "compute_ok", exec_compute_ok, 1);
    jb_cstr(&o, "exec_surface_source", exec_surface_source, 1);
    /* GPU phase187: 第二屏执行面回报分账。 */
    jb_fmt(&o, "\"exec_display\":%d,", exec_display);
    jb_cstr(&o, "exec_surface2_source", exec_surface2_source, 1);
    jb_num(&o, "presents_frame",
           (unsigned long long)st.presents_frame, 1);
    jb_num(&o, "presents_frame2",
           (unsigned long long)st.presents_frame2, 1);
    /* GPU phase188: 内容口径 + scanout2 front 校验和分账。 */
    jb_cstr(&o, "exec_content", exec_content, 1);
    jb_fmt(&o, "\"plane2_checksum\":\"0x%llx\",",
           (unsigned long long)exec_plane2_checksum);
    /* GPU phase189: guest fb 直供分账 (非 api=9 恒 0)。 */
    jb_num(&o, "exec_guest_fb_id", exec_guest_fb_id, 1);
    /* GPU phase190: 持久会话分账 (查询面同报当前态)。 */
    jb_bool(&o, "exec_session_open", g_gpu_session_v != NULL, 1);
    jb_num(&o, "exec_session_frames",
           (unsigned long long)g_gpu_session_frames, 1);
    /* GPU phase191: 会话多 fb 分账 (查询面同报)。 */
    jb_num(&o, "exec_session_fb_count",
           (g_gpu_session_fb_id ? 1 : 0)
           + (g_gpu_session_fb2_id ? 1 : 0)
           + (g_gpu_session_fb3_id ? 1 : 0), 1);
    jb_num(&o, "exec_session_fb2_id", g_gpu_session_fb2_id, 1);
    /* GPU phase192: 第三 fb 分账 (查询面同报)。 */
    jb_num(&o, "exec_session_fb3_id", g_gpu_session_fb3_id, 1);
    /* GPU phase193: 首 fb 与本轮释放槽分账 (查询同报首 fb)。 */
    jb_num(&o, "exec_session_fb1_id", g_gpu_session_fb_id, 1);
    jb_fmt(&o, "\"exec_session_released_fb\":%d,",
           exec_session_released_fb);
    /* GPU phase194: plane2 当前绑定槽/id 分账 (查询同报,
     * 未绑/关会话恒 0, id 由槽账单源导出不另存)。 */
    jb_num(&o, "exec_session_plane2_slot",
           (unsigned long long)g_gpu_session_plane2_slot, 1);
    jb_num(&o, "exec_session_plane2_fb_id",
           g_gpu_session_plane2_slot == 3 ? g_gpu_session_fb3_id
           : g_gpu_session_plane2_slot == 2 ? g_gpu_session_fb2_id
           : g_gpu_session_plane2_slot == 1 ? g_gpu_session_fb_id
           : 0, 1);
    /* GPU phase211: present 失败/blank 分账 (查询同报,
     * blank 由 crtc2 active 单源导出, 无会话恒 0)。 */
    jb_num(&o, "exec_session_present_failures",
           (unsigned long long)g_gpu_session_present_failures, 1);
    jb_fmt(&o, "\"exec_session_last_present_rc\":%d,",
           g_gpu_session_last_present_rc);
    jb_bool(&o, "exec_session_bound_unpresented",
            g_gpu_session_bound_unpresented, 1);
    jb_bool(&o, "exec_session_plane2_blank",
            g_gpu_session_v &&
            !uk_vgpu_crtc2_active(g_gpu_session_v), 1);
    /* GPU phase214: 会话主屏 blank 分账 (查询同报,
     * blank 由 crtc active 单源导出, 无会话恒 0,
     * 与 plane2 blank / 一步帧主屏偏好独立)。 */
    jb_bool(&o, "exec_session_primary_blank",
            g_gpu_session_v &&
            !uk_vgpu_crtc_active(g_gpu_session_v), 1);
    /* GPU phase215: 会话主屏 present 独立分账 (查询同报,
     * 与 plane2 帧/失败账独立, 关会话全清)。 */
    jb_num(&o, "exec_session_primary_frames",
           (unsigned long long)g_gpu_session_primary_frames, 1);
    jb_num(&o, "exec_session_primary_present_failures",
           (unsigned long long)
           g_gpu_session_primary_present_failures, 1);
    jb_fmt(&o, "\"exec_session_primary_last_present_rc\":%d,",
           g_gpu_session_primary_last_present_rc);
    /* GPU phase216: 会话主屏 front 内容绑定分账 (查询同报)。 */
    jb_fmt(&o, "\"exec_session_primary_front_checksum\":"
               "\"0x%llx\",",
           (unsigned long long)
           g_gpu_session_primary_front_checksum);
    jb_num(&o, "exec_session_primary_front_slot",
           (unsigned long long)
           g_gpu_session_primary_front_slot, 1);
    /* GPU phase217: 主屏内容回退面分账 (查询同报)。 */
    jb_bool(&o, "exec_session_primary_front_fallback",
            g_gpu_session_primary_front_fallback, 1);
    /* GPU phase218: 主屏缩放分账 (查询同报)。 */
    jb_num(&o, "exec_session_primary_front_scale",
           (unsigned long long)
           g_gpu_session_primary_front_scale, 1);
    /* GPU phase221: 主屏 y 轴缩放分账 (查询同报)。 */
    jb_num(&o, "exec_session_primary_front_scale_y",
           (unsigned long long)
           g_gpu_session_primary_front_scale_y, 1);
    /* GPU phase219: 主屏滤波分账 (查询同报)。 */
    jb_num(&o, "exec_session_primary_front_filter",
           (unsigned long long)
           g_gpu_session_primary_front_filter, 1);
    /* GPU phase222: plane2 缩放分账 (查询同报)。 */
    jb_num(&o, "exec_session_plane2_front_scale",
           (unsigned long long)
           g_gpu_session_plane2_front_scale, 1);
    jb_num(&o, "exec_session_plane2_front_scale_y",
           (unsigned long long)
           g_gpu_session_plane2_front_scale_y, 1);
    jb_num(&o, "exec_session_plane2_front_filter",
           (unsigned long long)
           g_gpu_session_plane2_front_filter, 1);
    /* GPU phase223: 双面同帧分账 (查询同报)。 */
    jb_num(&o, "exec_session_dual_frames",
           (unsigned long long)g_gpu_session_dual_frames, 1);
    jb_num(&o, "exec_session_dual_present_failures",
           (unsigned long long)
           g_gpu_session_dual_present_failures, 1);
    jb_num(&o, "exec_session_dual_front_scale",
           (unsigned long long)
           g_gpu_session_dual_front_scale, 1);
    jb_num(&o, "exec_session_dual_front_scale_y",
           (unsigned long long)
           g_gpu_session_dual_front_scale_y, 1);
    jb_num(&o, "exec_session_dual_front_filter",
           (unsigned long long)
           g_gpu_session_dual_front_filter, 1);
    /* GPU phase226: 双面组合分账 (查询同报)。 */
    jb_num(&o, "exec_session_dual_mixed_primary_scale",
           (unsigned long long)
           g_gpu_session_dual_mixed_primary_scale, 1);
    jb_num(&o, "exec_session_dual_mixed_plane2_scale",
           (unsigned long long)
           g_gpu_session_dual_mixed_plane2_scale, 1);
    jb_num(&o, "exec_session_dual_mixed_plane2_scale_y",
           (unsigned long long)
           g_gpu_session_dual_mixed_plane2_scale_y, 1);
    jb_num(&o, "exec_session_dual_mixed_filter",
           (unsigned long long)
           g_gpu_session_dual_mixed_filter, 1);
    /* GPU phase227: 双面反组合分账 (查询同报)。 */
    jb_num(&o, "exec_session_dual_rmixed_primary_scale",
           (unsigned long long)
           g_gpu_session_dual_rmixed_primary_scale, 1);
    jb_num(&o, "exec_session_dual_rmixed_primary_scale_y",
           (unsigned long long)
           g_gpu_session_dual_rmixed_primary_scale_y, 1);
    jb_num(&o, "exec_session_dual_rmixed_plane2_scale",
           (unsigned long long)
           g_gpu_session_dual_rmixed_plane2_scale, 1);
    jb_num(&o, "exec_session_dual_rmixed_filter",
           (unsigned long long)
           g_gpu_session_dual_rmixed_filter, 1);
    /* GPU phase228: 双面四轴独立分账 (查询同报)。 */
    jb_num(&o, "exec_session_dual_quad_primary_scale",
           (unsigned long long)
           g_gpu_session_dual_quad_primary_scale, 1);
    jb_num(&o, "exec_session_dual_quad_primary_scale_y",
           (unsigned long long)
           g_gpu_session_dual_quad_primary_scale_y, 1);
    jb_num(&o, "exec_session_dual_quad_plane2_scale",
           (unsigned long long)
           g_gpu_session_dual_quad_plane2_scale, 1);
    jb_num(&o, "exec_session_dual_quad_plane2_scale_y",
           (unsigned long long)
           g_gpu_session_dual_quad_plane2_scale_y, 1);
    jb_num(&o, "exec_session_dual_quad_filter",
           (unsigned long long)
           g_gpu_session_dual_quad_filter, 1);
    /* GPU phase229: 双面异槽四轴分账 (查询同报)。 */
    jb_num(&o, "exec_session_dual_xslot_primary_slot",
           (unsigned long long)
           g_gpu_session_dual_xslot_primary_slot, 1);
    jb_num(&o, "exec_session_dual_xslot_plane2_slot",
           (unsigned long long)
           g_gpu_session_dual_xslot_plane2_slot, 1);
    jb_num(&o, "exec_session_dual_xslot_primary_scale",
           (unsigned long long)
           g_gpu_session_dual_xslot_primary_scale, 1);
    jb_num(&o, "exec_session_dual_xslot_primary_scale_y",
           (unsigned long long)
           g_gpu_session_dual_xslot_primary_scale_y, 1);
    jb_num(&o, "exec_session_dual_xslot_plane2_scale",
           (unsigned long long)
           g_gpu_session_dual_xslot_plane2_scale, 1);
    jb_num(&o, "exec_session_dual_xslot_plane2_scale_y",
           (unsigned long long)
           g_gpu_session_dual_xslot_plane2_scale_y, 1);
    jb_num(&o, "exec_session_dual_xslot_filter",
           (unsigned long long)
           g_gpu_session_dual_xslot_filter, 1);
    /* GPU phase230: 异槽三槽轮转分账 (查询同报)。 */
    jb_num(&o, "exec_session_dual_xslot_pair_mask",
           (unsigned long long)
           g_gpu_session_dual_xslot_pair_mask, 1);
    jb_num(&o, "exec_session_dual_xslot_pair_count",
           (unsigned long long)(
               __builtin_popcount((unsigned)
                   g_gpu_session_dual_xslot_pair_mask)), 1);
    jb_num(&o, "exec_session_dual_xslot_rotations",
           (unsigned long long)
           g_gpu_session_dual_xslot_rotations, 1);
    /* GPU phase212: 一步帧 present 失败进程级分账
     * (查询同报, 关会话/注销执行器不清除)。 */
    jb_num(&o, "exec_onestep_present_failures",
           (unsigned long long)g_gpu_onestep_present_failures, 1);
    jb_fmt(&o, "\"exec_onestep_last_present_rc\":%d,",
           g_gpu_onestep_last_present_rc);
    jb_fmt(&o, "\"exec_onestep_last_present_api\":%d,",
           g_gpu_onestep_last_present_api);
    jb_bool(&o, "exec_onestep_plane2_blank",
            g_gpu_onestep_plane2_blank, 1);
    /* GPU phase213: 主屏 blank 偏好分账 (查询同报)。 */
    jb_bool(&o, "exec_onestep_primary_blank",
            g_gpu_onestep_primary_blank, 1);
    /* GPU phase195: 会话外部写入计数分账 (查询同报)。 */
    jb_num(&o, "exec_session_writes",
           (unsigned long long)g_gpu_session_writes, 1);
    /* GPU phase196: 矩形脏区计数 + 末成功矩形分账
     * (查询同报, 未写/关会话恒 0)。 */
    jb_num(&o, "exec_session_rect_writes",
           (unsigned long long)g_gpu_session_rect_writes, 1);
    jb_num(&o, "exec_session_rect_x", g_gpu_session_rect_x, 1);
    jb_num(&o, "exec_session_rect_y", g_gpu_session_rect_y, 1);
    jb_num(&o, "exec_session_rect_w", g_gpu_session_rect_w, 1);
    jb_num(&o, "exec_session_rect_h", g_gpu_session_rect_h, 1);
    /* GPU phase197: fb 间矩形拷贝计数 + 末成功拷贝分账
     * (查询同报, 未拷贝/关会话恒 0)。 */
    jb_num(&o, "exec_session_rect_copies",
           (unsigned long long)g_gpu_session_rect_copies, 1);
    jb_fmt(&o, "\"exec_session_copy_src\":%d,",
           g_gpu_session_copy_src);
    jb_fmt(&o, "\"exec_session_copy_dst\":%d,",
           g_gpu_session_copy_dst);
    jb_num(&o, "exec_session_copy_x", g_gpu_session_copy_x, 1);
    jb_num(&o, "exec_session_copy_y", g_gpu_session_copy_y, 1);
    jb_num(&o, "exec_session_copy_w", g_gpu_session_copy_w, 1);
    jb_num(&o, "exec_session_copy_h", g_gpu_session_copy_h, 1);
    /* GPU phase198: fb 间异坐标矩形拷贝计数 + 末成功拷贝
     * 分账 (查询同报, 未拷贝/关会话恒 0)。 */
    jb_num(&o, "exec_session_offset_copies",
           (unsigned long long)g_gpu_session_offset_copies, 1);
    jb_fmt(&o, "\"exec_session_ocopy_src\":%d,",
           g_gpu_session_ocopy_src);
    jb_fmt(&o, "\"exec_session_ocopy_dst\":%d,",
           g_gpu_session_ocopy_dst);
    jb_num(&o, "exec_session_ocopy_sx", g_gpu_session_ocopy_sx, 1);
    jb_num(&o, "exec_session_ocopy_sy", g_gpu_session_ocopy_sy, 1);
    jb_num(&o, "exec_session_ocopy_dx", g_gpu_session_ocopy_dx, 1);
    jb_num(&o, "exec_session_ocopy_dy", g_gpu_session_ocopy_dy, 1);
    jb_num(&o, "exec_session_ocopy_w", g_gpu_session_ocopy_w, 1);
    jb_num(&o, "exec_session_ocopy_h", g_gpu_session_ocopy_h, 1);
    /* GPU phase199: 同槽重叠矩形拷贝计数 + 末成功拷贝分账
     * (查询同报, 未拷贝/关会话恒 0)。 */
    jb_num(&o, "exec_session_overlap_copies",
           (unsigned long long)g_gpu_session_overlap_copies, 1);
    jb_fmt(&o, "\"exec_session_vcopy_slot\":%d,",
           g_gpu_session_vcopy_slot);
    jb_num(&o, "exec_session_vcopy_sx", g_gpu_session_vcopy_sx, 1);
    jb_num(&o, "exec_session_vcopy_sy", g_gpu_session_vcopy_sy, 1);
    jb_num(&o, "exec_session_vcopy_dx", g_gpu_session_vcopy_dx, 1);
    jb_num(&o, "exec_session_vcopy_dy", g_gpu_session_vcopy_dy, 1);
    jb_num(&o, "exec_session_vcopy_w", g_gpu_session_vcopy_w, 1);
    jb_num(&o, "exec_session_vcopy_h", g_gpu_session_vcopy_h, 1);
    /* GPU phase200: 跨槽缩放矩形拷贝计数 + 末成功拷贝分账
     * (查询同报, 未拷贝/关会话恒 0)。 */
    jb_num(&o, "exec_session_scale_copies",
           (unsigned long long)g_gpu_session_scale_copies, 1);
    jb_fmt(&o, "\"exec_session_scopy_src\":%d,",
           g_gpu_session_scopy_src);
    jb_fmt(&o, "\"exec_session_scopy_dst\":%d,",
           g_gpu_session_scopy_dst);
    jb_num(&o, "exec_session_scopy_sx", g_gpu_session_scopy_sx, 1);
    jb_num(&o, "exec_session_scopy_sy", g_gpu_session_scopy_sy, 1);
    jb_num(&o, "exec_session_scopy_dx", g_gpu_session_scopy_dx, 1);
    jb_num(&o, "exec_session_scopy_dy", g_gpu_session_scopy_dy, 1);
    jb_num(&o, "exec_session_scopy_sw", g_gpu_session_scopy_sw, 1);
    jb_num(&o, "exec_session_scopy_sh", g_gpu_session_scopy_sh, 1);
    jb_num(&o, "exec_session_scopy_dw", g_gpu_session_scopy_dw, 1);
    jb_num(&o, "exec_session_scopy_dh", g_gpu_session_scopy_dh, 1);
    jb_num(&o, "exec_session_scopy_scale",
           g_gpu_session_scopy_scale, 1);
    /* GPU phase201: 跨槽双线性缩放拷贝计数 + 末成功拷贝
     * 分账 (查询同报, 未拷贝/关会话恒 0)。 */
    jb_num(&o, "exec_session_bilinear_copies",
           (unsigned long long)g_gpu_session_bilinear_copies, 1);
    jb_fmt(&o, "\"exec_session_bcopy_src\":%d,",
           g_gpu_session_bcopy_src);
    jb_fmt(&o, "\"exec_session_bcopy_dst\":%d,",
           g_gpu_session_bcopy_dst);
    jb_num(&o, "exec_session_bcopy_sx", g_gpu_session_bcopy_sx, 1);
    jb_num(&o, "exec_session_bcopy_sy", g_gpu_session_bcopy_sy, 1);
    jb_num(&o, "exec_session_bcopy_dx", g_gpu_session_bcopy_dx, 1);
    jb_num(&o, "exec_session_bcopy_dy", g_gpu_session_bcopy_dy, 1);
    jb_num(&o, "exec_session_bcopy_sw", g_gpu_session_bcopy_sw, 1);
    jb_num(&o, "exec_session_bcopy_sh", g_gpu_session_bcopy_sh, 1);
    jb_num(&o, "exec_session_bcopy_dw", g_gpu_session_bcopy_dw, 1);
    jb_num(&o, "exec_session_bcopy_dh", g_gpu_session_bcopy_dh, 1);
    jb_num(&o, "exec_session_bcopy_scale",
           g_gpu_session_bcopy_scale, 1);
    /* GPU phase202: 任意尺寸暂存 + 拷贝计数/末拷贝分账
     * (查询同报, 未暂存/未拷贝/关会话恒 0)。 */
    jb_num(&o, "exec_session_staged_dw",
           g_gpu_session_staged_dw, 1);
    jb_num(&o, "exec_session_staged_dh",
           g_gpu_session_staged_dh, 1);
    jb_num(&o, "exec_session_staged_filter",
           g_gpu_session_staged_filter, 1);
    /* GPU phase205: 暂存使用/跨整数拷贝/复用分账
     * (查询同报, 未用/关会话恒 0)。 */
    jb_num(&o, "exec_session_staged_uses",
           (unsigned long long)g_gpu_session_staged_uses, 1);
    jb_num(&o, "exec_session_staged_cross_copies",
           (unsigned long long)
               g_gpu_session_staged_cross_copies, 1);
    /* GPU phase208: 内容写入跨暂存分账 (查询同报)。 */
    jb_num(&o, "exec_session_staged_cross_writes",
           (unsigned long long)
               g_gpu_session_staged_cross_writes, 1);
    /* GPU phase209: 会话帧跨暂存分账 (查询同报)。 */
    jb_num(&o, "exec_session_staged_cross_frames",
           (unsigned long long)
               g_gpu_session_staged_cross_frames, 1);
    jb_num(&o, "exec_session_staged_reuses",
           (unsigned long long)g_gpu_session_staged_reuses, 1);
    /* GPU phase210: 并发调用进程级分账 (查询同报,
     * inflight 含本轮, 关会话不清除)。 */
    jb_num(&o, "gpu_executor_calls",
           (unsigned long long)__atomic_load_n(
               &g_gpu_executor_calls, __ATOMIC_RELAXED), 1);
    jb_num(&o, "gpu_executor_call_seq",
           (unsigned long long)gpu_call_seq, 1);
    jb_fmt(&o, "\"gpu_executor_inflight\":%d,",
           __atomic_load_n(&g_gpu_executor_inflight,
                           __ATOMIC_RELAXED));
    jb_fmt(&o, "\"gpu_executor_inflight_peak\":%d,",
           __atomic_load_n(&g_gpu_executor_inflight_peak,
                           __ATOMIC_RELAXED));
    jb_num(&o, "gpu_executor_overlapped_calls",
           (unsigned long long)__atomic_load_n(
               &g_gpu_executor_overlapped_calls,
               __ATOMIC_RELAXED), 1);
    jb_num(&o, "exec_session_arbitrary_copies",
           (unsigned long long)g_gpu_session_arbitrary_copies, 1);
    jb_fmt(&o, "\"exec_session_acopy_src\":%d,",
           g_gpu_session_acopy_src);
    jb_fmt(&o, "\"exec_session_acopy_dst\":%d,",
           g_gpu_session_acopy_dst);
    jb_num(&o, "exec_session_acopy_sx", g_gpu_session_acopy_sx, 1);
    jb_num(&o, "exec_session_acopy_sy", g_gpu_session_acopy_sy, 1);
    jb_num(&o, "exec_session_acopy_dx", g_gpu_session_acopy_dx, 1);
    jb_num(&o, "exec_session_acopy_dy", g_gpu_session_acopy_dy, 1);
    jb_num(&o, "exec_session_acopy_sw", g_gpu_session_acopy_sw, 1);
    jb_num(&o, "exec_session_acopy_sh", g_gpu_session_acopy_sh, 1);
    jb_num(&o, "exec_session_acopy_dw", g_gpu_session_acopy_dw, 1);
    jb_num(&o, "exec_session_acopy_dh", g_gpu_session_acopy_dh, 1);
    jb_num(&o, "exec_session_acopy_filter",
           g_gpu_session_acopy_filter, 1);
    /* GPU phase203: 同槽任意尺寸重叠拷贝计数 + 末成功
     * 拷贝分账 (查询同报, 未拷贝/关会话恒 0)。 */
    jb_num(&o, "exec_session_overlap_arbitrary_copies",
           (unsigned long long)
               g_gpu_session_overlap_arbitrary_copies, 1);
    jb_fmt(&o, "\"exec_session_aocopy_slot\":%d,",
           g_gpu_session_aocopy_slot);
    jb_num(&o, "exec_session_aocopy_sx",
           g_gpu_session_aocopy_sx, 1);
    jb_num(&o, "exec_session_aocopy_sy",
           g_gpu_session_aocopy_sy, 1);
    jb_num(&o, "exec_session_aocopy_dx",
           g_gpu_session_aocopy_dx, 1);
    jb_num(&o, "exec_session_aocopy_dy",
           g_gpu_session_aocopy_dy, 1);
    jb_num(&o, "exec_session_aocopy_sw",
           g_gpu_session_aocopy_sw, 1);
    jb_num(&o, "exec_session_aocopy_sh",
           g_gpu_session_aocopy_sh, 1);
    jb_num(&o, "exec_session_aocopy_dw",
           g_gpu_session_aocopy_dw, 1);
    jb_num(&o, "exec_session_aocopy_dh",
           g_gpu_session_aocopy_dh, 1);
    jb_num(&o, "exec_session_aocopy_filter",
           g_gpu_session_aocopy_filter, 1);
    /* GPU phase204: 同槽整数倍率重叠拷贝计数 + 末成功
     * 拷贝分账 (查询同报, 未拷贝/关会话恒 0)。 */
    jb_num(&o, "exec_session_overlap_scale_copies",
           (unsigned long long)
               g_gpu_session_overlap_scale_copies, 1);
    jb_fmt(&o, "\"exec_session_socopy_slot\":%d,",
           g_gpu_session_socopy_slot);
    jb_num(&o, "exec_session_socopy_sx",
           g_gpu_session_socopy_sx, 1);
    jb_num(&o, "exec_session_socopy_sy",
           g_gpu_session_socopy_sy, 1);
    jb_num(&o, "exec_session_socopy_dx",
           g_gpu_session_socopy_dx, 1);
    jb_num(&o, "exec_session_socopy_dy",
           g_gpu_session_socopy_dy, 1);
    jb_num(&o, "exec_session_socopy_sw",
           g_gpu_session_socopy_sw, 1);
    jb_num(&o, "exec_session_socopy_sh",
           g_gpu_session_socopy_sh, 1);
    jb_num(&o, "exec_session_socopy_dw",
           g_gpu_session_socopy_dw, 1);
    jb_num(&o, "exec_session_socopy_dh",
           g_gpu_session_socopy_dh, 1);
    jb_num(&o, "exec_session_socopy_scale",
           g_gpu_session_socopy_scale, 1);
    jb_num(&o, "exec_session_overlap_bilinear_copies",
           (unsigned long long)
               g_gpu_session_overlap_bilinear_copies, 1);
    jb_fmt(&o, "\"exec_session_bocopy_slot\":%d,",
           g_gpu_session_bocopy_slot);
    jb_num(&o, "exec_session_bocopy_sx",
           g_gpu_session_bocopy_sx, 1);
    jb_num(&o, "exec_session_bocopy_sy",
           g_gpu_session_bocopy_sy, 1);
    jb_num(&o, "exec_session_bocopy_dx",
           g_gpu_session_bocopy_dx, 1);
    jb_num(&o, "exec_session_bocopy_dy",
           g_gpu_session_bocopy_dy, 1);
    jb_num(&o, "exec_session_bocopy_sw",
           g_gpu_session_bocopy_sw, 1);
    jb_num(&o, "exec_session_bocopy_sh",
           g_gpu_session_bocopy_sh, 1);
    jb_num(&o, "exec_session_bocopy_dw",
           g_gpu_session_bocopy_dw, 1);
    jb_num(&o, "exec_session_bocopy_dh",
           g_gpu_session_bocopy_dh, 1);
    jb_num(&o, "exec_session_bocopy_scale",
           g_gpu_session_bocopy_scale, 1);
    jb_bool(&o, "real_device_verified", 0, 1);
    /* MACHINE-DIRECT phase12: 本轮账本快照同源 g_chan_stats
     * (与 deviceVirt route_executed 同一账本), 无执行恒 0x0,
     * verified 不因此面改判, 不宣称直调/上屏。 */
    { char tiers[96]; size_t tn = 0; int tier, first = 1;
      uint32_t mask = g_chan_stats.route_executed &
                      ((1u << UK_ROUTE_COUNT) - 1u);
      tiers[0] = 0;
      for (tier = 0; tier < UK_ROUTE_COUNT; tier++) {
          const char *nm; size_t nl;
          if (!(mask & UK_ROUTE_BIT(tier))) continue;
          nm = uk_route_name(tier); nl = strlen(nm);
          if (tn + nl + 2 >= sizeof(tiers)) break;
          if (!first) tiers[tn++] = ',';
          memcpy(tiers + tn, nm, nl); tn += nl; tiers[tn] = 0;
          first = 0;
      }
      if (first) snprintf(tiers, sizeof(tiers), "none");
      jb_fmt(&o, "\"route_executed\":\"0x%x\",", mask);
      jb_cstr(&o, "route_executed_tiers", tiers, 1); }
    jb_cstr(&o, "claim", "implemented-intersect-host-measured", 1);
    jb_cstr(&o, "selinux", "allow-only", 1);
    jb_cstr(&o, "err", err == -UK_HW_EINVAL
                            ? "invalid gpuExecutor api/surface"
                        : err ? "executor create failed (absent honest)"
                            : "", 0);
    jb_put(&o, "}", 1);
    return jb_return(env, &o);
}
JNIEXPORT jstring JNICALL
Java_org_ukernel_UkBridge_gpuExecutor(JNIEnv *env, jclass cls,
                                      jint api, jlong surface) {
    struct uk_jni_args a; jstring r; int inflight, peak;
    (void)cls; memset(&a, 0, sizeof(a));
    a.api = api; a.surface = surface;
    /* GPU phase210: 入口分发/锁外原子登记在飞调用,
     * 会话执行仍经 uk_jni_lock 串行; 返回后注销在飞,
     * 峰值/重叠账进程级保留。 */
    a.gpu_call_seq = __atomic_add_fetch(&g_gpu_executor_calls, 1,
                                        __ATOMIC_RELAXED);
    inflight = __atomic_add_fetch(&g_gpu_executor_inflight, 1,
                                  __ATOMIC_RELAXED);
    if (inflight > 1)
        __atomic_add_fetch(&g_gpu_executor_overlapped_calls, 1,
                           __ATOMIC_RELAXED);
    peak = __atomic_load_n(&g_gpu_executor_inflight_peak,
                           __ATOMIC_RELAXED);
    while (inflight > peak
           && !__atomic_compare_exchange_n(
                  &g_gpu_executor_inflight_peak, &peak, inflight,
                  0, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
        ;
    r = uk_jni_dispatch(env, UK_JNI_OP_GPU_EXECUTOR, &a);
    __atomic_sub_fetch(&g_gpu_executor_inflight, 1,
                       __ATOMIC_RELAXED);
    return r;
}

/* ---------------- native: deviceVirt / registerDeviceHost (phase20) ----
 * 设备虚拟化/JNI 接入面: app 层注册真回调对象 (UkDeviceHostBase 子类,
 * Android 实现 UkAndroidDeviceHost: AudioRecord/LocationManager/
 * WifiManager/TelephonyManager/AudioTrack/BiometricPrompt), native
 * 经单方法 deviceCall(String)->String 线协议回调 (tab 分隔, PCM hex)。
 * 协议请求: permission\t<perm> / mic\t<frames>\t<rate>\t<ch> /
 * location / wifi_scan / wifi_info / audio\t<rate>\t<ch>\t<hex> /
 * mobile / fingerprint\t<challenge>。响应 "ERR <errno>" 或数据行;
 * Java 异常/空响应/解析失败一律确定性 -EIO, 不伪造真机数据。
 * deviceVirt(action,arg) 查询/控制面含 GPU probe 与 vgpu caps 接入点。
 * 真机未验证不宣称真机成功: JSON real_device_verified=false 恒明示,
 * is_real 只表示本次数据来自已注册宿主回调。SELinux 只放行不变。 */
static uk_dv *g_dv;                 /* 进程级设备实例 (JNI 注入 guest) */
static jobject g_dv_host_ref;       /* 全局引用, 注册面持有 */
static jmethodID g_dv_host_mid;
static uk_dv *uk_jni_dv_peek(void) { return g_dv; }
static uk_dv *uk_jni_dv(void) {
    if (!g_dv) g_dv = uk_dv_create(0);
    /* MACHINE-DIRECT phase11: JNI 桥自有 dv 实例执行证据同入
     * phase6 单一账本 (旧面登记只在 guest property/1091 路径,
     * deviceVirt 先于 guest 运行时回调未登记、执行不可见)。
     * 注销宿主后虚拟完成仍记 simulate, 登记不撤销。 */
    uk_dv_set_route_note(uk_route_note_executed);
    return g_dv;
}
/* 调 Java deviceCall: 返回 malloc 响应串或 NULL (无宿主/异常/解析前失败) */
static char *dv_host_call(const char *req) {
    JNIEnv *env = NULL; int attached = 0;
    jstring jreq, jresp; const char *resp; char *copy = NULL;
    /* phase8: 宿主 ref/mid 快照读。本调用在在飞分发内
     * (uk_jni_lock 串行 + 在飞计数), OnUnload 等在飞归零后
     * 才 DeleteGlobalRef/清 ref, 快照在调用期不被释放;
     * 注册/注销宿主同在 uk_jni_lock 内不并发改写。 */
    jobject host_ref = g_dv_host_ref;
    jmethodID host_mid = g_dv_host_mid;
    if (!host_ref || !host_mid) return NULL;
    if (uk_jni_attach(&env, &attached)) return NULL;
    jreq = cj_NewStringUTF(env, req);
    if (!jreq) { if (jni_pending(env)) cj_ExceptionClear(env);
                 uk_jni_detach(attached); return NULL; }
    /* phase16: 宿主回调窗口登记, 跨线程等待账本据此判疑似
     * 回调 join 形态 (回调内另起线程调 native 并 join)。 */
    uk_jni_callback_enter();
    jresp = (jstring)cj_CallObjectMethod(env, host_ref, host_mid, jreq);
    uk_jni_callback_exit();
    cj_DeleteLocalRef(env, (jobject)jreq);
    if (jni_pending(env)) { cj_ExceptionClear(env); jresp = NULL; }
    if (jresp) {
        resp = cj_GetStringUTFChars(env, jresp);
        if (resp) {
            copy = (char *)malloc(strlen(resp) + 1);
            if (copy) strcpy(copy, resp);
            cj_ReleaseStringUTFChars(env, jresp, resp);
        }
        cj_DeleteLocalRef(env, (jobject)jresp);
    }
    uk_jni_detach(attached);
    return copy;
}
static int dv_resp_err(const char *r, int *err) {
    int e;
    if (r && sscanf(r, "ERR %d", &e) == 1) { *err = e > 0 ? -e : e; return 1; }
    return 0;
}
static int dv_cb_permission(void *user, int perm) {
    char req[32], *r; int v = 0; (void)user;
    snprintf(req, sizeof(req), "permission\t%d", perm);
    r = dv_host_call(req);
    if (r) { v = (r[0] == '1'); free(r); }
    return v;
}
static int dv_hex_val(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static int dv_cb_mic(void *user, int16_t *pcm, uint32_t frames,
                     uint32_t rate, uint32_t ch) {
    char req[64], *r; int err, hi, lo; size_t hexn, bytes, i; (void)user;
    snprintf(req, sizeof(req), "mic\t%u\t%u\t%u", frames, rate, ch);
    r = dv_host_call(req);
    if (!r) return -UK_DV_EIO;
    if (dv_resp_err(r, &err)) { free(r); return err; }
    hexn = strlen(r);
    if (hexn % 4) { free(r); return -UK_DV_EIO; } /* s16 hex 4 字符/样本 */
    bytes = hexn / 2;
    if (bytes > (size_t)frames * ch * 2) bytes = (size_t)frames * ch * 2;
    for (i = 0; i < bytes; i++) {
        hi = dv_hex_val((unsigned char)r[2 * i]);
        lo = dv_hex_val((unsigned char)r[2 * i + 1]);
        if (hi < 0 || lo < 0) { free(r); return -UK_DV_EIO; }
        ((uint8_t *)pcm)[i] = (uint8_t)(hi * 16 + lo);
    }
    free(r);
    return (int)(bytes / (2 * ch));
}
static int dv_cb_location(void *user, uk_dv_location *o) {
    char *r; int err; double lat, lon; float acc; long long t; int prov;
    (void)user;
    r = dv_host_call("location");
    if (!r) return -UK_DV_EIO;
    if (dv_resp_err(r, &err)) { free(r); return err; }
    if (sscanf(r, "%lf %lf %f %lld %d", &lat, &lon, &acc, &t, &prov) != 5) {
        free(r); return -UK_DV_EIO;
    }
    free(r);
    o->lat = lat; o->lon = lon; o->accuracy_m = acc;
    o->time_ms = t; o->provider = prov;
    return 0;
}
static int dv_parse_ap(char *line, uk_dv_wifi_ap *ap) {
    char *f[6], *save = NULL, *tok; int i = 0;
    unsigned a, b, c, d;
    memset(ap, 0, sizeof(*ap));
    for (tok = strtok_r(line, "\t", &save); tok && i < 6;
         tok = strtok_r(NULL, "\t", &save)) f[i++] = tok;
    if (i < 5) return -1;
    snprintf(ap->ssid, sizeof(ap->ssid), "%s", f[0]);
    snprintf(ap->bssid, sizeof(ap->bssid), "%s", f[1]);
    ap->rssi_dbm = atoi(f[2]); ap->freq_mhz = (uint32_t)atoi(f[3]);
    ap->connected = atoi(f[4]);
    if (i > 5 && sscanf(f[5], "%u.%u.%u.%u", &a, &b, &c, &d) == 4)
        ap->ip4 = (a << 24) | (b << 16) | (c << 8) | d;
    return 0;
}
static int dv_cb_wifi_scan(void *user, uk_dv_wifi_ap *aps, uint32_t cap) {
    char *r, *save = NULL, *line; int err; uint32_t n = 0; (void)user;
    r = dv_host_call("wifi_scan");
    if (!r) return -UK_DV_EIO;
    if (dv_resp_err(r, &err)) { free(r); return err; }
    for (line = strtok_r(r, "\n", &save); line && n < cap;
         line = strtok_r(NULL, "\n", &save)) {
        if (dv_parse_ap(line, &aps[n])) { free(r); return -UK_DV_EIO; }
        n++;
    }
    free(r);
    return (int)n;
}
static int dv_cb_wifi_info(void *user, uk_dv_wifi_ap *o) {
    char *r; int err, rc; (void)user;
    r = dv_host_call("wifi_info");
    if (!r) return -UK_DV_EIO;
    if (dv_resp_err(r, &err)) { free(r); return err; }
    rc = dv_parse_ap(r, o) ? -UK_DV_EIO : 0;
    free(r);
    return rc;
}
static int dv_cb_audio(void *user, const int16_t *pcm, uint32_t frames,
                       uint32_t rate, uint32_t ch) {
    static const char hexd[] = "0123456789abcdef";
    char *req, *r; int err, v; size_t bytes, i; (void)user;
    if (frames > 8192) return -UK_DV_EINVAL;
    bytes = (size_t)frames * ch * 2;
    req = (char *)malloc(bytes * 2 + 32);
    if (!req) return -UK_DV_EIO;
    snprintf(req, bytes * 2 + 32, "audio\t%u\t%u\t", rate, ch);
    { size_t off = strlen(req);
      for (i = 0; i < bytes; i++) {
          req[off + 2 * i] = hexd[((const uint8_t *)pcm)[i] >> 4];
          req[off + 2 * i + 1] = hexd[((const uint8_t *)pcm)[i] & 15];
      }
      req[off + bytes * 2] = 0; }
    r = dv_host_call(req);
    free(req);
    if (!r) return -UK_DV_EIO;
    if (dv_resp_err(r, &err)) { free(r); return err; }
    v = atoi(r); free(r);
    return v;
}
static int dv_cb_mobile(void *user, uk_dv_mobile *o) {
    char *r, *f[7], *save = NULL, *tok; int err, i = 0; (void)user;
    r = dv_host_call("mobile");
    if (!r) return -UK_DV_EIO;
    if (dv_resp_err(r, &err)) { free(r); return err; }
    for (tok = strtok_r(r, "\t", &save); tok && i < 7;
         tok = strtok_r(NULL, "\t", &save)) f[i++] = tok;
    if (i < 7) { free(r); return -UK_DV_EIO; }
    memset(o, 0, sizeof(*o));
    snprintf(o->carrier, sizeof(o->carrier), "%s", f[0]);
    snprintf(o->mcc_mnc, sizeof(o->mcc_mnc), "%s", f[1]);
    o->sim_state = atoi(f[2]); o->signal_dbm = atoi(f[3]);
    o->data_state = atoi(f[4]); o->roaming = atoi(f[5]);
    o->network_type = atoi(f[6]);
    free(r);
    return 0;
}
static int dv_cb_fp(void *user, uint64_t challenge, uint64_t *tok) {
    char req[48], *r; int err, code; unsigned long long t = 0; (void)user;
    snprintf(req, sizeof(req), "fingerprint\t%llu",
             (unsigned long long)challenge);
    r = dv_host_call(req);
    if (!r) return -UK_DV_EIO;
    if (dv_resp_err(r, &err)) { free(r); return err; }
    if (sscanf(r, "%d %llu", &code, &t) < 1) { free(r); return -UK_DV_EIO; }
    free(r);
    if (tok) *tok = (uint64_t)t;
    return code;
}
static const uk_dv_host dv_bridge_host = {
    NULL, dv_cb_permission, dv_cb_mic, dv_cb_location, dv_cb_wifi_scan,
    dv_cb_wifi_info, dv_cb_audio, dv_cb_mobile, dv_cb_fp
};
static jstring jni_register_device_host_locked(JNIEnv *env, jobject host) {
    jbuf o; uk_dv *d = uk_jni_dv();
    memset(&o, 0, sizeof(o));
    if (!host) { /* 注销: 真档回落确定性 ENODEV/AUTO 虚拟明示 */
        if (g_dv_host_ref) cj_DeleteGlobalRef(env, g_dv_host_ref);
        g_dv_host_ref = NULL; g_dv_host_mid = NULL;
        uk_dv_set_host(d, NULL);
        jb_put(&o, "{", 1); jb_bool(&o, "ok", 1, 1);
        jb_bool(&o, "registered", 0, 1);
        jb_fmt(&o, "\"advertised\":\"0x%08x\",", uk_dv_advertised(d));
        jb_bool(&o, "real_device_verified", 0, 1);
        jb_cstr(&o, "err", "", 0); jb_put(&o, "}", 1);
        return jb_return(env, &o);
    }
    { jclass cls = cj_GetObjectClass(env, host);
      jmethodID mid = cls ? cj_GetMethodID(env, cls, "deviceCall",
                          "(Ljava/lang/String;)Ljava/lang/String;") : NULL;
      jobject gref;
      if (cls) cj_DeleteLocalRef(env, (jobject)cls);
      if (!mid) {
          if (jni_pending(env)) cj_ExceptionClear(env);
          return jb_err(env, "host lacks deviceCall(String)String");
      }
      gref = cj_NewGlobalRef(env, host);
      if (!gref) {
          if (jni_pending(env)) cj_ExceptionClear(env);
          return jb_err(env, "NewGlobalRef failed");
      }
      if (g_dv_host_ref) cj_DeleteGlobalRef(env, g_dv_host_ref);
      g_dv_host_ref = gref; g_dv_host_mid = mid;
      uk_dv_set_host(d, &dv_bridge_host);
    }
    jb_put(&o, "{", 1); jb_bool(&o, "ok", 1, 1);
    jb_bool(&o, "registered", 1, 1);
    jb_fmt(&o, "\"advertised\":\"0x%08x\",", uk_dv_advertised(d));
    jb_bool(&o, "real_device_verified", 0, 1);
    jb_cstr(&o, "selinux", "allow-only", 1);
    jb_cstr(&o, "err", "", 0); jb_put(&o, "}", 1);
    return jb_return(env, &o);
}
JNIEXPORT jstring JNICALL
Java_org_ukernel_UkBridge_registerDeviceHost(JNIEnv *env, jclass cls,
                                             jobject host) {
    struct uk_jni_args a; (void)cls; memset(&a, 0, sizeof(a)); a.host = host;
    return uk_jni_dispatch(env, UK_JNI_OP_REGISTER_DEVICE_HOST, &a);
}
struct dv_prop_json { jbuf *o; int first; };
static int dv_prop_json_cb(void *user, const char *name, const char *value) {
    struct dv_prop_json *j = (struct dv_prop_json *)user;
    if (!j->first) jb_puts(j->o, ",");
    j->first = 0;
    jb_cstr(j->o, name, value, 0);
    return 0;
}
static jstring jni_device_virt_locked(JNIEnv *env, jstring jaction, jstring jarg) {
    const char *action = NULL, *arg = NULL;
    jbuf o; uk_dv *d = uk_jni_dv(); int grc, rc = 0, is_real = 0;
    /* M1 phase67: camera/sensor 入双档后 UK_DV_NDEV=10,
     * 名字表须与枚举同长 -- 旧面只初始化 8 项, 尾两项
     * NULL 使 caps 打印 "(null)" 键、set_mode 对 NULL
     * strcmp 必崩 (宿主回调差分 harness 实测抓到)。 */
    static const char *dev_names[UK_DV_NDEV] = {
        "fingerprint", "identity", "mobile", "child", "mic",
        "location", "wifi", "audio_out", "camera", "sensor"
    };
    memset(&o, 0, sizeof(o));
    grc = jni_gets(env, jaction, &action);
    if (grc == -1) return NULL;
    if (grc == -2) return jb_err(env, "action too large");
    grc = jni_gets(env, jarg, &arg);
    if (grc == -1) { jni_rels(env, jaction, action); return NULL; }
    if (grc == -2) { jni_rels(env, jaction, action);
                     return jb_err(env, "arg too large"); }
    if (!action) action = "caps";
    if (!arg) arg = "";
    jb_put(&o, "{", 1);
    if (!strcmp(action, "init")) { /* 重建实例 (seed), 宿主回调保留 */
        uint64_t seed = strtoull(arg, NULL, 0);
        uk_dv_destroy(g_dv); g_dv = uk_dv_create(seed); d = g_dv;
        /* MACHINE-DIRECT phase11: 重建实例重登记账本面 (回调为
         * 进程级全局本不随实例销毁, 明示防后续改 per-instance
         * 时静默丢账; 本轮账本不因 init 清零)。 */
        uk_dv_set_route_note(uk_route_note_executed);
        if (g_dv_host_ref) uk_dv_set_host(d, &dv_bridge_host);
        jb_bool(&o, "ok", 1, 1);
    } else if (!strcmp(action, "caps")) {
        int i;
        jb_bool(&o, "ok", 1, 1);
        jb_fmt(&o, "\"advertised\":\"0x%08x\",", uk_dv_advertised(d));
        jb_bool(&o, "host_registered", g_dv_host_ref != NULL, 1);
        jb_puts(&o, "\"devices\":{");
        for (i = 0; i < UK_DV_NDEV; i++)
            jb_fmt(&o, "%s\"%s\":{\"mode\":%d,\"effective\":%d}",
                   i ? "," : "", dev_names[i], uk_dv_get_mode(d, i),
                   uk_dv_effective(d, i));
        jb_puts(&o, "},");
        jb_num(&o, "fp_enrolled", uk_dv_fp_enrolled(d), 1);
    } else if (!strcmp(action, "identity")) {
        uk_dv_identity id; uk_dv_identity_get(d, &id);
        jb_bool(&o, "ok", 1, 1);
        jb_cstr(&o, "imei", id.imei, 1); jb_cstr(&o, "imei2", id.imei2, 1);
        jb_cstr(&o, "serial", id.serial, 1);
        jb_cstr(&o, "android_id", id.android_id, 1);
        jb_cstr(&o, "build_fingerprint", id.build_fingerprint, 1);
        jb_bool(&o, "is_real", 0, 1); /* 串号恒虚拟, 不泄露宿主 */
    } else if (!strcmp(action, "mobile")) {
        uk_dv_mobile m; rc = uk_dv_mobile_get(d, &m, &is_real);
        jb_bool(&o, "ok", rc == 0, 1); jb_fmt(&o, "\"rc\":%d,", rc);
        if (rc == 0) {
            jb_cstr(&o, "carrier", m.carrier, 1);
            jb_cstr(&o, "mcc_mnc", m.mcc_mnc, 1);
            jb_num(&o, "sim_state", (unsigned)m.sim_state, 1);
            jb_fmt(&o, "\"signal_dbm\":%d,", m.signal_dbm);
            jb_num(&o, "signal_level",
                   (unsigned)uk_dv_signal_level(m.signal_dbm), 1);
            jb_num(&o, "data_state", (unsigned)m.data_state, 1);
            jb_num(&o, "network_type", (unsigned)m.network_type, 1);
        }
        jb_bool(&o, "is_real", is_real, 1);
    } else if (!strcmp(action, "wifi")) {
        uk_dv_wifi_ap aps[16]; int i;
        rc = uk_dv_wifi_scan(d, aps, 16, &is_real);
        jb_bool(&o, "ok", rc >= 0, 1); jb_fmt(&o, "\"rc\":%d,", rc);
        jb_puts(&o, "\"aps\":[");
        for (i = 0; i < rc && i < 16; i++) {
            jb_puts(&o, i ? ",{" : "{");
            jb_cstr(&o, "ssid", aps[i].ssid, 1);
            jb_fmt(&o, "\"rssi_dbm\":%d,", aps[i].rssi_dbm);
            jb_bool(&o, "connected", aps[i].connected, 0);
            jb_puts(&o, "}");
        }
        jb_puts(&o, "],");
        jb_bool(&o, "is_real", is_real, 1);
    } else if (!strcmp(action, "location")) {
        uk_dv_location loc; rc = uk_dv_location_get(d, &loc, &is_real);
        jb_bool(&o, "ok", rc == 0, 1); jb_fmt(&o, "\"rc\":%d,", rc);
        if (rc == 0)
            jb_fmt(&o, "\"lat\":%.7f,\"lon\":%.7f,\"accuracy_m\":%.1f,",
                   loc.lat, loc.lon, (double)loc.accuracy_m);
        jb_bool(&o, "is_real", is_real, 1);
    } else if (!strcmp(action, "mic")) {
        static int16_t pcm[480]; uint32_t sum = 0; int i;
        rc = uk_dv_mic_read(d, pcm, 480, 48000, 1, &is_real);
        for (i = 0; i < (rc > 0 ? rc : 0); i++) sum += (uint16_t)pcm[i];
        jb_bool(&o, "ok", rc >= 0, 1); jb_fmt(&o, "\"frames\":%d,", rc);
        jb_num(&o, "checksum", sum, 1);
        jb_bool(&o, "is_real", is_real, 1);
    } else if (!strcmp(action, "audio")) {
        static int16_t pcm[480]; int i;
        for (i = 0; i < 480; i++) pcm[i] = 42;
        rc = uk_dv_audio_write(d, pcm, 480, 48000, 1, &is_real);
        jb_bool(&o, "ok", rc >= 0, 1); jb_fmt(&o, "\"frames\":%d,", rc);
        jb_num(&o, "virtual_frames",
               (unsigned long long)uk_dv_audio_virtual_frames(d), 1);
        jb_bool(&o, "is_real", is_real, 1);
    } else if (!strcmp(action, "fp_enroll")) {
        rc = uk_dv_fp_enroll(d, (uint32_t)atoi(arg));
        jb_bool(&o, "ok", rc == 0, 1); jb_fmt(&o, "\"rc\":%d,", rc);
        jb_num(&o, "fp_enrolled", uk_dv_fp_enrolled(d), 1);
    } else if (!strcmp(action, "fp_auth")) {
        uint64_t tok = 0;
        rc = uk_dv_fp_authenticate(d, strtoull(arg, NULL, 0), &tok);
        jb_bool(&o, "ok", rc >= 0, 1);
        jb_fmt(&o, "\"fp_result\":%d,\"token\":\"0x%llx\",", rc,
               (unsigned long long)tok);
        jb_bool(&o, "is_real",
                uk_dv_effective(d, UK_DV_FINGERPRINT) == 1, 1);
    } else if (!strcmp(action, "set_mode")) {
        int dev = -1, mode = -1, i;
        char dn[32] = "", mn[16] = "";
        if (sscanf(arg, "%31s %15s", dn, mn) == 2) {
            for (i = 0; i < UK_DV_NDEV; i++)
                if (!strcmp(dn, dev_names[i])) dev = i;
            mode = !strcmp(mn, "virtual") ? UK_DV_VIRTUAL :
                   !strcmp(mn, "real") ? UK_DV_REAL :
                   !strcmp(mn, "auto") ? UK_DV_AUTO : -1;
        }
        rc = (dev < 0 || mode < 0) ? -UK_DV_EINVAL
                                   : uk_dv_set_mode(d, dev, mode);
        jb_bool(&o, "ok", rc == 0, 1); jb_fmt(&o, "\"rc\":%d,", rc);
    } else if (!strcmp(action, "property")) {
        jb_bool(&o, "ok", 1, 1);
        { struct dv_prop_json pj; pj.o = &o; pj.first = 1;
          jb_puts(&o, "\"properties\":{");
          rc = uk_dv_property_list(d, dv_prop_json_cb, &pj);
          jb_puts(&o, "},"); }
        jb_fmt(&o, "\"property_count\":%d,", rc);
    } else if (!strcmp(action, "gpu")) {
        uk_gpu_probe_result pv, pg; int rv, rg;
        rv = uk_gpu_host_probe(UK_GPU_API_VULKAN, &pv);
        rg = uk_gpu_host_probe(UK_GPU_API_GLES, &pg);
        jb_bool(&o, "ok", 1, 1);
        jb_fmt(&o, "\"vulkan_rc\":%d,\"gles_rc\":%d,", rv, rg);
        jb_bool(&o, "vulkan_device", pv.device_present, 1);
        jb_bool(&o, "gles_device", pg.device_present, 1);
        jb_cstr(&o, "device_name",
                pv.device_present ? pv.device_name : pg.device_name, 1);
        jb_fmt(&o, "\"vendor_id\":\"0x%x\",\"host_ext_mask\":\"0x%x\",",
               pv.vendor_id, pv.host_ext_mask);
        jb_bool(&o, "wsi_android_surface", pv.wsi_android_surface, 1);
        jb_bool(&o, "is_real", pv.device_present || pg.device_present, 1);
    } else if (!strcmp(action, "vgpu")) {
        uk_gpu_probe_result pv; uk_vgpu *v; uk_vgpu_caps c;
        uk_vgpu_mode modes[16]; uint32_t backend;
        /* MACHINE-DIRECT phase12: 临时 vgpu 创建前登记账本
         * (caps 查询不执行不记账, 执行面接入时同账本)。 */
        uk_vgpu_set_route_note(uk_route_note_executed);
        uk_gpu_host_probe(UK_GPU_API_VULKAN, &pv);
        { uint32_t vendor, device; uint64_t feats; char nm[128];
          /* phase20: host_features 经 executor 口径派生
           * (UK_GPU_FEAT 与 UK_VGPU_FEAT 位义不同, 不直传) */
          backend = uk_gpu_executor_vgpu_params(&pv, &vendor, &device,
                                                nm, sizeof(nm), &feats);
          v = uk_vgpu_create(backend, vendor, device, nm, feats, 0); }
        jb_bool(&o, "ok", v != NULL, 1);
        if (v) {
            uk_vgpu_get_caps(v, &c);
            jb_bool(&o, "present", c.present, 1);
            jb_bool(&o, "is_real", c.is_real, 1);
            jb_num(&o, "backend", c.backend, 1);
            jb_cstr(&o, "device_name", c.device_name, 1);
            jb_num(&o, "vram_view_mb",
                   (unsigned long long)(c.vram_view_bytes >> 20), 1);
            jb_num(&o, "queue_count", c.queue_count, 1);
            jb_num(&o, "mode_count", uk_vgpu_modes(v, modes, 16), 1);
            uk_vgpu_destroy(v);
        }
    } else if (!strcmp(action, "factory_reset")) {
        rc = uk_dv_factory_reset(d);
        jb_bool(&o, "ok", rc == 0, 1);
        jb_num(&o, "reset_count", uk_dv_reset_count(d), 1);
    } else {
        jb_bool(&o, "ok", 0, 1);
        jb_cstr(&o, "err", "unknown deviceVirt action", 1);
    }
    jb_cstr(&o, "action", action, 1);
    /* MACHINE-DIRECT phase11: 本轮执行证据账本快照同源
     * g_chan_stats (chan_stats/guest 1068 同一账本), 动作执行
     * 后读出: 虚拟完成 simulate、宿主回调完成 passthrough,
     * caps/identity 等无执行面恒不增位。会话 reset 清零为
     * 每轮口径, 非终身证明; verified 不因此面改判。 */
    { char tiers[96]; size_t tn = 0; int tier, first = 1;
      uint32_t mask = g_chan_stats.route_executed &
                      ((1u << UK_ROUTE_COUNT) - 1u);
      tiers[0] = 0;
      for (tier = 0; tier < UK_ROUTE_COUNT; tier++) {
          const char *nm; size_t nl;
          if (!(mask & UK_ROUTE_BIT(tier))) continue;
          nm = uk_route_name(tier); nl = strlen(nm);
          if (tn + nl + 2 >= sizeof(tiers)) break;
          if (!first) tiers[tn++] = ',';
          memcpy(tiers + tn, nm, nl); tn += nl; tiers[tn] = 0;
          first = 0;
      }
      if (first) snprintf(tiers, sizeof(tiers), "none");
      jb_fmt(&o, "\"route_executed\":\"0x%x\",", mask);
      jb_cstr(&o, "route_executed_tiers", tiers, 1); }
    jb_bool(&o, "real_device_verified", 0, 1);
    jb_cstr(&o, "selinux", "allow-only", 1);
    jb_cstr(&o, "err", "", 0); jb_put(&o, "}", 1);
    jni_rels(env, jaction, action); jni_rels(env, jarg, arg);
    return jb_return(env, &o);
}
JNIEXPORT jstring JNICALL
Java_org_ukernel_UkBridge_deviceVirt(JNIEnv *env, jclass cls,
                                     jstring action, jstring arg) {
    struct uk_jni_args a; (void)cls; memset(&a, 0, sizeof(a));
    a.src = action; a.input = arg;
    return uk_jni_dispatch(env, UK_JNI_OP_DEVICE_VIRT, &a);
}

/* ---------------- native: terminal (第五阶段 H) ----------------
 * 安卓层 Linux 终端会话: rootfs (宿主目录, APK 内为 filesDir 解包树)
 * + guest shell (默认 /bin/uksh) + 脚本输入一轮会话, PTY console
 * 输出捕获进 JSON output。chan: 0=解释模拟 1=机器码直调 2=自动;
 * 原生不可用时执行前回落解释, chan_used/chan_reason 如实报告
 * (reason: 0=按请求 1=宿主无原生 2=能力缺失 3=计划阻断)。
 * JSON: ok/output/exit/steps/chan_req/chan_used/chan_reason/api/
 * sepolicy/policyvers/kernel/guest_uid/guest_gid/scontext/selinux/
 * err。guest shell uid0 root (切片 E), SELinux 只放行不拒绝。 */
static jstring jni_terminal_impl(JNIEnv *env, const struct uk_jni_args *a,
                                 uk_kernel *kp) {
#define k (*kp)  /* uk_kernel 堆分配, 禁栈分配 (v703 栈溢出) */
    const char *rootfs = NULL, *shell = NULL, *input = NULL, *polpath = NULL;
    uk_term_result tres; jbuf o; char why[512];
    int grc, trc, persist_bound = 0;
    memset(&k, 0, sizeof(k)); memset(&o, 0, sizeof(o));
    grc = jni_gets(env, a->rootfs, &rootfs);
    if (grc == -1) return NULL;
    if (grc == -2) return jb_err_not_executed_req(env, "rootfs path too large", (int)a->chan);
    grc = jni_gets(env, a->shell, &shell);
    if (grc == -1) { jni_rels(env, a->rootfs, rootfs); return NULL; }
    if (grc == -2) { jni_rels(env, a->rootfs, rootfs);
                     return jb_err_not_executed_req(env, "shell path too large", (int)a->chan); }
    grc = jni_gets(env, a->input, &input);
    if (grc == -1) { jni_rels(env, a->rootfs, rootfs);
                     jni_rels(env, a->shell, shell); return NULL; }
    if (grc == -2) { jni_rels(env, a->rootfs, rootfs);
                     jni_rels(env, a->shell, shell);
                     return jb_err_not_executed_req(env, "terminal input too large", (int)a->chan); }
    grc = jni_gets(env, a->policy, &polpath);
    if (grc != 0) {
        jni_rels(env, a->rootfs, rootfs); jni_rels(env, a->shell, shell);
        jni_rels(env, a->input, input);
        if (grc == -1) return NULL;
        return jb_err_not_executed_req(env, "policy path too large", (int)a->chan);
    }
    if (!rootfs || !rootfs[0]) {
        jni_rels(env, a->rootfs, rootfs); jni_rels(env, a->shell, shell);
        jni_rels(env, a->input, input); jni_rels(env, a->policy, polpath);
        return jb_err_not_executed_req(env, "terminal: rootfs required", (int)a->chan);
    }
    if (jni_init_kernel(&k, (int)a->api, polpath, why, sizeof(why))) {
        jni_rels(env, a->rootfs, rootfs); jni_rels(env, a->shell, shell);
        jni_rels(env, a->input, input); jni_rels(env, a->policy, polpath);
        return jb_err_not_executed_req(env, why, (int)a->chan);
    }
    /* guest root 身份由 uk_terminal_session 统一设定 (切片 E 单一
     * 事实源, 与 CLI 同口径); 此处不再单独设, 防双口径漂移。 */
    /* 真机 v705 持久性修复: 每终端项独立 JNI 会话, guest 写须
     * 跨会话落宿主上层。按 rootfs 派生 sibling <rootfs>.uk-persist
     * 绑定 (宿主显式 UK_PERSIST_DIR/off 优先); 绑定失败响亮报错,
     * 不静默降级易失。会话后 flush+解绑防串扰。 */
    /* NATIVE-STATS-FIX3: rootfs 非目录时不先绑 persist 折成
     * 无统计的 jb_err, 放行到会话 setup 失败面统一回
     * ok=false + chan_why=not_executed 结构化统计。 */
    { struct stat rst;
      persist_bound = (stat(rootfs, &rst) || !S_ISDIR(rst.st_mode))
                      ? 0 : uk_persist_bind_rootfs(rootfs); }
    if (persist_bound < 0) {
        jni_rels(env, a->rootfs, rootfs);
        jni_rels(env, a->shell, shell);
        jni_rels(env, a->input, input);
        jni_rels(env, a->policy, polpath);
        return jb_err_not_executed_req(env,
                           "terminal: persist overlay unusable "
                           "for rootfs (loud, not volatile)",
                           (int)a->chan);
    }
    jni_capture_begin();
    trc = uk_terminal_session(&k, rootfs,
                              (shell && shell[0]) ? shell : "/bin/uksh",
                              (const uint8_t *)(input ? input : ""),
                              input ? strlen(input) : 0,
                              (int)a->chan, (int)a->rows, (int)a->cols,
                              &tres);
    jb_put(&o, "{", 1); jb_bool(&o, "ok", trc == 0, 1);
    jb_str(&o, "output", JNI_OUT_PTR(), JNI_OUT_LEN(), 1);
    jb_fmt(&o, "\"exit\":%d,", tres.exitcode);
    jb_num(&o, "steps", tres.steps, 1);
    jb_num(&o, "chan_req", (unsigned long long)tres.chan_req, 1);
    jb_num(&o, "chan_used", (unsigned long long)tres.chan_used, 1);
    jb_num(&o, "chan_reason", (unsigned long long)tres.chan_reason, 1);
    /* NATIVE-STATS-FIX3: 终端统计结构化面 (旧 JSON 只有 steps,
     * Seltran shell 读不到 interp/native/fallback/ns 只能显
     * 双零/0.000ms)。快照与 CLI chan_stats 同源; native 真跑
     * native_insns_unknown=true 不编造条数, setup 失败
     * chan_why=not_executed 双零如实。 */
    jb_chan_stats_fields(&o, &tres.chan_stats);  /* FIX4 单源 */
    jb_num(&o, "api", (unsigned long long)k.prof->api, 1);
    jb_cstr(&o, "sepolicy", k.prof->sepolicy, 1);
    jb_num(&o, "policyvers", (unsigned long long)k.prof->policyvers, 1);
    jb_num(&o, "loaded_policyvers", (unsigned long long)k.pol->policyvers, 1);
    jb_cstr(&o, "kernel", k.prof->kernel, 1);
    jb_num(&o, "guest_uid", (unsigned long long)tres.guest_uid, 1);
    jb_num(&o, "guest_gid", (unsigned long long)tres.guest_gid, 1);
    jb_num(&o, "guest_mem_mb", (unsigned long long)tres.guest_mem_mb, 1); /* 内存线: 动态提交量可观测 (256MiB 起增长上限 1GiB) */
    jb_cstr(&o, "scontext", tres.scontext, 1);
    jb_bool(&o, "persist", uk_persist_active(), 1);
    jb_cstr(&o, "persist_dir",
            uk_persist_active() ? uk_persist_dir : "", 1);
    jb_cstr(&o, "selinux", "allow-only", 1);
    jb_cstr(&o, "err", tres.err, 0); jb_put(&o, "}", 1);
    jni_capture_end();
    /* flush 落盘 + 解绑全局 (下一会话按其 rootfs 重新派生) */
    uk_persist_unbind_rootfs(&k, persist_bound);
    if (k.pol) uk_policy_free(k.pol);
    free(k.code);
    jni_rels(env, a->rootfs, rootfs); jni_rels(env, a->shell, shell);
    jni_rels(env, a->input, input); jni_rels(env, a->policy, polpath);
    return jb_return(env, &o);
#undef k
}
static jstring jni_terminal_locked(JNIEnv *env, const struct uk_jni_args *a) {
    uk_kernel *kp = (uk_kernel *)calloc(1, sizeof(uk_kernel));
    jstring r;
    if (!kp) return jb_err_not_executed_req(env, "oom: uk_kernel",
                                            (int)a->chan);
    r = jni_terminal_impl(env, a, kp);
    free(kp);
    return r;
}
JNIEXPORT jstring JNICALL
Java_org_ukernel_UkBridge_terminal(JNIEnv *env, jclass cls, jstring rootfs,
                                   jstring shell, jstring input, jint api,
                                   jstring policyPath, jint chan, jint rows,
                                   jint cols) {
    struct uk_jni_args a; (void)cls; memset(&a, 0, sizeof(a));
    a.rootfs = rootfs; a.shell = shell; a.input = input; a.api = api;
    a.policy = policyPath; a.chan = chan; a.rows = rows; a.cols = cols;
    return uk_jni_dispatch(env, UK_JNI_OP_TERMINAL, &a);
}

/* ---------------- RegisterNatives 注册路径 (模块收口 M1) ----------------
 * 旧面只有 12 个 Java_org_ukernel_UkBridge_* 名字绑定: 宿主改包名/
 * 类名即 UnsatisfiedLinkError, 且 JNI_OnLoad 曾被 exports.map 的
 * local:* 隐藏 (uk_jvm 恒 NULL)。现双路并存:
 *  (a) Java_* 兼容导出保留, org.ukernel.UkBridge 旧宿主不变;
 *  (b) JNI_OnLoad 经 RegisterNatives 把同一组实现注册到桥类,
 *      名字绑定不再是唯一路径。宿主改包名/类名时构建期以
 *      -DUK_JNI_BRIDGE_CLASS='"com/example/Bridge"' 指定其桥类
 *      (JNI 内部名, 斜杠分隔), OnLoad 即注册到该类; 方法名与
 *      签名须与下表一致 (与 UkBridge.java 逐项同源, 门禁核对)。
 *      phase2 运行时协商: 环境变量 UK_JNI_BRIDGE_CLASS (同为 JNI
 *      内部名) 优先于编译期宏, 预编译 .so 宿主改包名/类名时
 *      loadLibrary 前 setenv 即可, 不必重编/留 shim; env 类缺失
 *      或注册失败时回落编译期桥类, 非法类名 (点分隔/空段/段首
 *      数字等) 直接跳过不喂 FindClass。来源记
 *      uk_jni_register_class_source (0 无/1 env/2 编译期)。
 * 桥类缺失 (宿主只留 Java_* shim 或类未就绪) 时清 pending 异常
 * 并照常返回版本号: loadLibrary 不因注册面失败整体失败, Java_*
 * 名字绑定仍可工作; 注册结果记 uk_jni_register_status 供诊断,
 * 不冒充已注册。 */
#ifndef UK_JNI_BRIDGE_CLASS
#define UK_JNI_BRIDGE_CLASS "org/ukernel/UkBridge"
#endif
static const JNINativeMethod uk_jni_methods[] = {
    {"assemble", "(Ljava/lang/String;)Ljava/lang/String;",
     (void *)Java_org_ukernel_UkBridge_assemble},
    {"run", "(Ljava/lang/String;ILjava/lang/String;Z)Ljava/lang/String;",
     (void *)Java_org_ukernel_UkBridge_run},
    {"runUkl", "(Ljava/lang/String;ILjava/lang/String;)Ljava/lang/String;",
     (void *)Java_org_ukernel_UkBridge_runUkl},
    {"runBytes", "([BILjava/lang/String;ZI)Ljava/lang/String;",
     (void *)Java_org_ukernel_UkBridge_runBytes},
    {"profiles", "()Ljava/lang/String;",
     (void *)Java_org_ukernel_UkBridge_profiles},
    {"terminal",
     "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;"
     "ILjava/lang/String;III)Ljava/lang/String;",
     (void *)Java_org_ukernel_UkBridge_terminal},
    {"machineCaps", "()Ljava/lang/String;",
     (void *)Java_org_ukernel_UkBridge_machineCaps},
    {"findingExport", "()Ljava/lang/String;",
     (void *)Java_org_ukernel_UkBridge_findingExport},
    {"findingExportPage", "(IIJ)Ljava/lang/String;",
     (void *)Java_org_ukernel_UkBridge_findingExportPage},
    {"deviceVirt", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
     (void *)Java_org_ukernel_UkBridge_deviceVirt},
    {"registerDeviceHost", "(Ljava/lang/Object;)Ljava/lang/String;",
     (void *)Java_org_ukernel_UkBridge_registerDeviceHost},
    {"gpuExecutor", "(IJ)Ljava/lang/String;",
     (void *)Java_org_ukernel_UkBridge_gpuExecutor},
};
#define UK_JNI_NMETHODS \
    ((jint)(sizeof(uk_jni_methods) / sizeof(uk_jni_methods[0])))
/* 0=未尝试 1=已注册 -1=桥类缺失 -2=RegisterNatives 失败 -3=无 env */
static int uk_jni_register_status;
/* 对任意已加载桥类注册同一组 native (改包名/类名宿主的注册面)。
 * 返回 0 成功; -1 参数/env 无效; 其余为 RegisterNatives 返回值
 * (失败时 pending 异常保留给调用方处置, 本函数不清除)。 */
static int uk_jni_register_natives(JNIEnv *env, jclass cls) {
    if (!env || !*env || !cls || !(*env)->RegisterNatives) return -1;
    return (int)(*env)->RegisterNatives(env, cls, uk_jni_methods,
                                         UK_JNI_NMETHODS);
}
/* phase2: 桥类名校验 (JNI 内部名): 段为 Java 标识符形
 * [A-Za-z_$][A-Za-z0-9_$]*, 斜杠分隔, 无空段/首尾斜杠/点分隔,
 * 总长 <=255。非法 env 值跳过, 不喂 FindClass 制造无谓异常。
 * phase4: Java 标识符可含非 ASCII 字母 (如中文包名), JNI 内部名
 * 为 modified UTF-8: 放行良构 UTF-8 多字节序列 (BMP) 作标识符字,
 * 拒非法续字节/过长编码/代理区/超 U+10FFFF/控制符。
 * phase5: 补充平面字符的 JNI 内部名是 CESU-8 代理对 (高/低代理
 * 各三字节): 放行良构 CESU 对, 孤高/孤低代理仍拒; 标准 UTF-8
 * 四字节形由归一函数先转 CESU 对再过本校验器。 */
static int uk_jni_bridge_class_valid(const char *name) {
    size_t i, n;
    int seg_start = 1;
    if (!name) return 0;
    n = strlen(name);
    if (n == 0 || n > 255) return 0;
    for (i = 0; i < n; i++) {
        char c = name[i];
        if (c == '/') {
            if (seg_start) return 0; /* 首斜杠或空段 */
            seg_start = 1;
        } else if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                   c == '_' || c == '$') {
            seg_start = 0;
        } else if (c >= '0' && c <= '9') {
            if (seg_start) return 0; /* 段首数字 */
        } else if ((unsigned char)c >= 0x80) {
            /* phase4: 良构 UTF-8 多字节 (BMP 字母面) */
            unsigned char lead = (unsigned char)c;
            unsigned long cp; size_t k, need;
            if ((lead & 0xE0) == 0xC0) { need = 1; cp = lead & 0x1F; }
            else if ((lead & 0xF0) == 0xE0) { need = 2; cp = lead & 0x0F; }
            else if ((lead & 0xF8) == 0xF0) { need = 3; cp = lead & 0x07; }
            else return 0;
            if (i + need >= n) return 0;
            for (k = 1; k <= need; k++) {
                unsigned char cc = (unsigned char)name[i + k];
                if ((cc & 0xC0) != 0x80) return 0;
                cp = (cp << 6) | (cc & 0x3F);
            }
            if ((need == 1 && cp < 0x80) || (need == 2 && cp < 0x800) ||
                (need == 3 && cp < 0x10000) || cp > 0x10FFFF ||
                (cp >= 0xDC00 && cp <= 0xDFFF) || cp < 0xA0)
                return 0; /* 过长/孤低代理/越界/控制与 NBSP 以下 */
            if (need == 2 && cp >= 0xD800 && cp <= 0xDBFF) {
                /* phase5: CESU 高代理须紧跟低代理三字节成对 */
                unsigned long lo_cp; size_t k2;
                if (i + 6 > n) return 0;
                if (((unsigned char)name[i + 3] & 0xF0) != 0xE0)
                    return 0;
                lo_cp = (unsigned char)name[i + 3] & 0x0F;
                for (k2 = 4; k2 <= 5; k2++) {
                    unsigned char cc = (unsigned char)name[i + k2];
                    if ((cc & 0xC0) != 0x80) return 0;
                    lo_cp = (lo_cp << 6) | (cc & 0x3F);
                }
                if (lo_cp < 0xDC00 || lo_cp > 0xDFFF) return 0;
                i += 5; /* 循环 i++ 后共进 6 字节 */
            } else {
                i += need;
            }
            seg_start = 0;
        } else {
            return 0; /* 点分隔等一律非法 */
        }
    }
    return !seg_start; /* 尾斜杠非法 */
}
/* 0=无 1=env UK_JNI_BRIDGE_CLASS 2=编译期 UK_JNI_BRIDGE_CLASS 宏
 * (账本变量前置声明在 uk_jvm 处供 machineCaps 回传, 此处为定义) */
static int uk_jni_register_class_source;
static int uk_jni_register_count;
static char uk_jni_register_class[256];
static int uk_jni_register_attempted;
static int uk_jni_register_failed;
static int uk_jni_register_skipped;
static int uk_jni_register_version;
static char uk_jni_register_classes[1024];
static int uk_jni_register_classes_truncated;
/* phase6: 注册成功桥类的全局引用保留表 (卸载时逐类
 * UnregisterNatives 的凭据; 前置声明在 uk_jvm 处供
 * machineCaps 回传, 此处为定义)。
 * M1 phase107: 旧固定 34 上限 (两轮满额 OnLoad) 在三十五
 * 排队 OnLoad 差分下坐实真缺陷 -- 第三十五笔注册成功却
 * retained_failed, 终卸载无从注销该笔 (last_unregistered
 * 停 34)。现动态扩容: 初容 34, 满则倍增 realloc, 扩容
 * 失败/溢出才计 retained_failed 且旧表完好, 注册本身仍
 * 成功; 卸载清计数保留容量供重载复用, 不缩容。 */
static jobject *uk_jni_registered_refs; /* M1 phase107 */
static int uk_jni_registered_ref_cap;   /* M1 phase107 */
static int uk_jni_registered_ref_count;
static long long uk_jni_unload_count; /* M1 phase44 */
static int uk_jni_last_unregistered;
static long long uk_jni_unregister_failed; /* M1 phase44 */
static long long uk_jni_retained_failed; /* M1 phase44 */
/* phase7: 设备宿主卸载释放账本定义 (前置声明在 uk_jvm 处) */
static long long uk_jni_host_released; /* M1 phase44 */
static long long uk_jni_host_release_failed; /* M1 phase44 */
/* phase8: 生命周期锁 + 在飞分发计数 (前置声明在 uk_jvm 处)。
 * 锁序: 生命周期锁不与 uk_jni_lock 嵌套持有等待 (分发登记/
 * 注销只短持生命周期锁, guest 执行只持 uk_jni_lock; OnUnload
 * 持生命周期锁等在飞时 cond 释放锁, 在飞分发可正常收尾)。
 * OnLoad 持锁全程: 并发 OnLoad 串行, 分发登记阻塞至注册
 * 完成, 注册账本/保留表不被并发踩。FindClass 不初始化桥类、
 * RegisterNatives 无 Java 回调, 持锁不回调本库分发面。 */
#include <pthread.h>
/* phase9: 生命周期深度定义 (声明在 uk_jni_lock 处供分发用) */
static _Thread_local int uk_jni_lifecycle_depth;
static pthread_mutex_t uk_jni_lifecycle_lock =
    PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t uk_jni_inflight_cond =
    PTHREAD_COND_INITIALIZER;
static int uk_jni_inflight;
/* M1 phase73: unloading 为计数而非布尔 -- 双并发 OnUnload
 * 同等在飞时各计一笔, OnLoad 须等全部卸载收尾才注册,
 * 不被先收尾者放行后又被后收尾者注销。 */
static int uk_jni_unloading;
static long long uk_jni_unload_waits; /* M1 phase44 */
static long long uk_jni_dispatch_rejected_unloading; /* M1 phase41 */
/* phase9: 同线程重入拒绝账本定义 (前置声明在 uk_jvm 处) */
static long long uk_jni_dispatch_rejected_reentrant; /* M1 phase41 */
/* phase17: 回调等待超时拒绝账本定义 (前置声明在 uk_jvm 处) */
static long long uk_jni_dispatch_rejected_lock_timeout; /* M1 phase41 */
static int uk_jni_dispatch_begin(void) {
    pthread_mutex_lock(&uk_jni_lifecycle_lock);
    if (uk_jni_unloading) {
        uk_jni_dispatch_count_inc( /* M1 phase41 */
            &uk_jni_dispatch_rejected_unloading);
        pthread_mutex_unlock(&uk_jni_lifecycle_lock);
        return -1;
    }
    uk_jni_inflight++;
    pthread_mutex_unlock(&uk_jni_lifecycle_lock);
    return 0;
}
static void uk_jni_dispatch_end(void) {
    pthread_mutex_lock(&uk_jni_lifecycle_lock);
    if (uk_jni_inflight > 0) uk_jni_inflight--;
    pthread_cond_broadcast(&uk_jni_inflight_cond);
    pthread_mutex_unlock(&uk_jni_lifecycle_lock);
}
/* M1 phase19: 注册/卸载账本拷贝 (见 machineCaps 段
 * struct 注释)。同线程已持生命周期锁 (OnLoad/OnUnload
 * 回调内读快照) 时直拷, 否则短持生命周期锁拷贝;
 * 字符串强制 NUL 结尾防撕裂面越界读。锁序 uk_jni_lock
 * -> 生命周期锁仅此一处嵌套, 生命周期锁持有方从不
 * 等待 uk_jni_lock, 无反序死等。 */
static void uk_jni_caps_ledger_copy(
    struct uk_jni_caps_ledger *out) {
    int held = uk_jni_lifecycle_depth > 0;
    if (!held) pthread_mutex_lock(&uk_jni_lifecycle_lock);
    out->register_status = uk_jni_register_status;
    out->register_class_source = uk_jni_register_class_source;
    out->register_count = uk_jni_register_count;
    memcpy(out->register_class, uk_jni_register_class,
           sizeof(out->register_class));
    out->register_class[sizeof(out->register_class) - 1] = 0;
    out->register_attempted = uk_jni_register_attempted;
    out->register_failed = uk_jni_register_failed;
    out->register_skipped = uk_jni_register_skipped;
    out->register_version = uk_jni_register_version;
    memcpy(out->register_classes, uk_jni_register_classes,
           sizeof(out->register_classes));
    out->register_classes[sizeof(out->register_classes) - 1] = 0;
    out->register_classes_truncated =
        uk_jni_register_classes_truncated;
    out->unload_count = uk_jni_unload_count;
    out->last_unregistered = uk_jni_last_unregistered;
    out->unregister_failed = uk_jni_unregister_failed;
    out->retained_failed = uk_jni_retained_failed;
    out->host_released = uk_jni_host_released;
    out->host_release_failed = uk_jni_host_release_failed;
    out->unload_waits = uk_jni_unload_waits;
    out->dispatch_rejected_unloading =
        uk_jni_dispatch_rejected_unloading;
    if (!held) pthread_mutex_unlock(&uk_jni_lifecycle_lock);
}
static JavaVM *uk_jni_vm_snapshot(void) {
    JavaVM *vm;
    pthread_mutex_lock(&uk_jni_lifecycle_lock);
    vm = uk_jvm;
    pthread_mutex_unlock(&uk_jni_lifecycle_lock);
    return vm;
}
static void uk_jni_retain_registered(JNIEnv *env, jclass cls) {
    jobject gref = NULL;
    if (uk_jni_registered_ref_count >= uk_jni_registered_ref_cap) {
        /* M1 phase107: 保留表动态倍增 (初容 34), 不再固定
         * 上限静默丢保留; 溢出/分配失败响亮计
         * retained_failed, 旧表与计数不变。 */
        int new_cap = uk_jni_registered_ref_cap ?
            uk_jni_registered_ref_cap * 2 : 34;
        jobject *grown;
        if (new_cap <= uk_jni_registered_ref_cap ||
            (size_t)new_cap > (size_t)-1 / sizeof(*grown)) {
            uk_jni_lifecycle_count_add(
                &uk_jni_retained_failed, 1);
            return;
        }
        grown = realloc(uk_jni_registered_refs,
                        (size_t)new_cap * sizeof(*grown));
        if (!grown) {
            uk_jni_lifecycle_count_add(
                &uk_jni_retained_failed, 1);
            return;
        }
        uk_jni_registered_refs = grown;
        uk_jni_registered_ref_cap = new_cap;
    }
    if ((*env)->NewGlobalRef)
        gref = (*env)->NewGlobalRef(env, (jobject)cls);
    if (!gref) {
        /* 保留失败不连带注册成功, pending 异常清掉不毒化
         * loadLibrary; 卸载时该类无从注销如实计数。 */
        uk_jni_lifecycle_count_add( /* M1 phase44 */
            &uk_jni_retained_failed, 1);
        if ((*env)->ExceptionClear) (*env)->ExceptionClear(env);
        return;
    }
    uk_jni_registered_refs[uk_jni_registered_ref_count++] = gref;
}
/* phase3: 桥类名归一。宿主自然写法有两种: JNI 内部名
 * (com/example/Bridge, 内部类 com/example/Outer$Inner) 与
 * Java 点分隔名 (com.example.Bridge)。点分隔形全点转斜杠
 * (内部类点形无法区分包/类段, 须用斜杠+$ 形); 点斜混写、
 * 首尾空白外字符、超长一律非法跳过, 不喂 FindClass。
 * 首尾空白容忍 (env 列表分词后)。归一后仍过 phase2 校验器。 */
static int uk_jni_bridge_class_normalize(const char *in, char *out,
                                         size_t cap) {
    size_t i, n, b, e, o;
    int has_dot = 0, has_slash = 0;
    if (!in || !out || cap < 2) return 0;
    n = strlen(in);
    b = 0; e = n;
    while (b < e && (in[b] == ' ' || in[b] == '\t')) b++;
    while (e > b && (in[e - 1] == ' ' || in[e - 1] == '\t')) e--;
    if (e - b == 0 || e - b >= cap) return 0;
    for (i = b; i < e; i++) {
        if (in[i] == '.') has_dot = 1;
        else if (in[i] == '/') has_slash = 1;
    }
    if (has_dot && has_slash) return 0; /* 点斜混写非法 */
    /* phase5: 标准 UTF-8 四字节补充平面序列转 CESU 代理对
     * (JNI 内部名 modified UTF-8 形) 再喂 FindClass; 畸形
     * 四字节原样复制交校验器拒。展开超 cap 直接非法。 */
    o = 0;
    for (i = b; i < e; ) {
        unsigned char c = (unsigned char)in[i];
        if (c == '.') {
            if (o + 1 >= cap) return 0;
            out[o++] = '/'; i++; continue;
        }
        if (c >= 0xF0 && c <= 0xF4 && i + 4 <= e &&
            ((unsigned char)in[i + 1] & 0xC0) == 0x80 &&
            ((unsigned char)in[i + 2] & 0xC0) == 0x80 &&
            ((unsigned char)in[i + 3] & 0xC0) == 0x80) {
            unsigned long cp = ((unsigned long)(c & 0x07) << 18) |
                ((unsigned long)((unsigned char)in[i + 1] & 0x3F) << 12) |
                ((unsigned long)((unsigned char)in[i + 2] & 0x3F) << 6) |
                (unsigned long)((unsigned char)in[i + 3] & 0x3F);
            if (cp >= 0x10000 && cp <= 0x10FFFF) {
                unsigned long v = cp - 0x10000;
                unsigned long hi = 0xD800 + (v >> 10);
                unsigned long lo = 0xDC00 + (v & 0x3FF);
                if (o + 6 >= cap) return 0;
                out[o++] = (char)(0xE0 | (hi >> 12));
                out[o++] = (char)(0x80 | ((hi >> 6) & 0x3F));
                out[o++] = (char)(0x80 | (hi & 0x3F));
                out[o++] = (char)(0xE0 | (lo >> 12));
                out[o++] = (char)(0x80 | ((lo >> 6) & 0x3F));
                out[o++] = (char)(0x80 | (lo & 0x3F));
                i += 4; continue;
            }
        }
        if (o + 1 >= cap) return 0;
        out[o++] = in[i++];
    }
    out[o] = 0;
    return uk_jni_bridge_class_valid(out);
}
/* phase5: 账本形。候选内部名 (CESU) 转回标准 UTF-8 存
 * class/classes 账本: jb_json_c 拒代理编码字节, 存 CESU 会被
 * machineCaps JSON 转义成 U+FFFD 串, 宿主无从核对; 标准形
 * 经 JSON 转义为代理对 \uXXXX 形可无损回读。 */
static void uk_jni_bridge_class_ledger_form(const char *in, char *out,
                                            size_t cap) {
    size_t i = 0, o = 0, n = strlen(in);
    while (i < n && o + 1 < cap) {
        if ((unsigned char)in[i] == 0xED && i + 6 <= n &&
            ((unsigned char)in[i + 1] & 0xC0) == 0x80 &&
            ((unsigned char)in[i + 2] & 0xC0) == 0x80 &&
            (unsigned char)in[i + 3] == 0xED &&
            ((unsigned char)in[i + 4] & 0xC0) == 0x80 &&
            ((unsigned char)in[i + 5] & 0xC0) == 0x80) {
            unsigned long hi = ((unsigned long)((unsigned char)in[i] & 0x0F) << 12) |
                ((unsigned long)((unsigned char)in[i + 1] & 0x3F) << 6) |
                (unsigned long)((unsigned char)in[i + 2] & 0x3F);
            unsigned long lo = ((unsigned long)((unsigned char)in[i + 3] & 0x0F) << 12) |
                ((unsigned long)((unsigned char)in[i + 4] & 0x3F) << 6) |
                (unsigned long)((unsigned char)in[i + 5] & 0x3F);
            if (hi >= 0xD800 && hi <= 0xDBFF &&
                lo >= 0xDC00 && lo <= 0xDFFF) {
                unsigned long cp = 0x10000 +
                    ((hi - 0xD800) << 10) + (lo - 0xDC00);
                if (o + 4 >= cap) break;
                out[o++] = (char)(0xF0 | (cp >> 18));
                out[o++] = (char)(0x80 | ((cp >> 12) & 0x3F));
                out[o++] = (char)(0x80 | ((cp >> 6) & 0x3F));
                out[o++] = (char)(0x80 | (cp & 0x3F));
                i += 6; continue;
            }
        }
        out[o++] = in[i++];
    }
    out[o] = 0;
}
static jint uk_jni_onload_locked(JavaVM *vm, void *reserved) {
    JNIEnv *env = NULL;
    /* phase3: env 可为 ';' 分隔多候选列表 (宿主多桥类各注册
     * 一份同一组 native, 上限 16 个 env 候选 + 编译期兜底);
     * 单候选行为与 phase2 逐字一致。 */
    static char cand_buf[17][256];
    const char *cand[17];
    int cand_src[17];
    int ncand = 0, i, env_ok = 0, found_any = 0;
    static const jint vers[4] = { JNI_VERSION_1_6, JNI_VERSION_1_4,
                                  JNI_VERSION_1_2, JNI_VERSION_1_1 };
    jint negotiated = JNI_VERSION_1_6;
    (void)reserved;
    uk_jvm = vm;
    uk_jni_register_class_source = 0;
    uk_jni_register_count = 0;
    uk_jni_register_class[0] = 0;
    uk_jni_register_attempted = 0;
    uk_jni_register_failed = 0;
    uk_jni_register_skipped = 0;
    uk_jni_register_version = 0;
    uk_jni_register_classes[0] = 0;
    uk_jni_register_classes_truncated = 0;
    if (!vm || !*vm || !(*vm)->GetEnv) {
        uk_jni_register_status = -3;
        return JNI_VERSION_1_6;
    }
    /* phase3: JNI 版本协商降级: VM 不支持 1_6 时逐档降至
     * 1_1 (RegisterNatives 自 1_1 即有), 返回协商档而非
     * 硬报 1_6 致 loadLibrary 整体失败。 */
    for (i = 0; i < 4; i++) {
        env = NULL;
        if ((*vm)->GetEnv(vm, (void **)&env, vers[i]) == JNI_OK &&
            env && *env && (*env)->FindClass) {
            negotiated = vers[i];
            break;
        }
    }
    if (!env || !*env || !(*env)->FindClass) {
        uk_jni_register_status = -3;
        return JNI_VERSION_1_6;
    }
    uk_jni_register_version = (int)negotiated;
    /* 候选表: env 列表逐个归一/去重在前, 编译期宏兜底在后
     * (与任一 env 候选同名则不重复入表)。非法 token 跳过,
     * 不连带丢弃其余候选。 */
    {
        const char *env_list = getenv("UK_JNI_BRIDGE_CLASS");
        if (env_list) {
            const char *p = env_list;
            /* phase4: 分隔符 ';' ',' ':' 同认 (类名不含此三字);
             * 非法/超长/超 16 上限的非空 token 计 skipped 入账,
             * 宿主拼写错误不再静默无痕; 空 token 忽略不计。 */
            while (*p) {
                const char *semi = strpbrk(p, ";,:");
                size_t len = semi ? (size_t)(semi - p) : strlen(p);
                char tok[256];
                size_t b = 0, e = len;
                while (b < e && (p[b] == ' ' || p[b] == '\t')) b++;
                while (e > b && (p[e - 1] == ' ' || p[e - 1] == '\t')) e--;
                if (e > b) {
                    /* phase5: 长度按去首尾空白后判, 大填充的
                     * 合法名不误跳过 */
                    if (e - b >= sizeof(tok)) {
                        uk_jni_register_skipped++;
                    } else {
                        int dup = 0, j;
                        char norm[256];
                        memcpy(tok, p + b, e - b); tok[e - b] = 0;
                        if (!uk_jni_bridge_class_normalize(
                                tok, norm, sizeof(norm))) {
                            uk_jni_register_skipped++;
                        } else {
                            for (j = 0; j < ncand; j++)
                                if (strcmp(cand[j], norm) == 0) dup = 1;
                            if (dup) {
                                /* 去重不计 skipped */
                            } else if (ncand < 16) {
                                strcpy(cand_buf[ncand], norm);
                                cand[ncand] = cand_buf[ncand];
                                cand_src[ncand] = 1;
                                ncand++;
                            } else {
                                uk_jni_register_skipped++;
                            }
                        }
                    }
                }
                if (!semi) break;
                p = semi + 1;
            }
        }
    }
    if (uk_jni_bridge_class_normalize(UK_JNI_BRIDGE_CLASS,
                                      cand_buf[ncand],
                                      sizeof(cand_buf[0]))) {
        int dup = 0, j;
        for (j = 0; j < ncand; j++)
            if (strcmp(cand[j], cand_buf[ncand]) == 0) dup = 1;
        if (!dup) {
            cand[ncand] = cand_buf[ncand];
            cand_src[ncand] = 2;
            ncand++;
        }
    }
    uk_jni_register_status = -1;
    for (i = 0; i < ncand; i++) {
        jclass cls;
        /* env 已有成功注册则不再试编译期兜底 (phase2 口径);
         * env 多候选则逐个都注册, 一类失败不连带其余。 */
        if (cand_src[i] == 2 && env_ok) break;
        uk_jni_register_attempted++;
        cls = (*env)->FindClass(env, cand[i]);
        if (!cls) {
            uk_jni_register_failed++;
            if ((*env)->ExceptionClear) (*env)->ExceptionClear(env);
            continue;
        }
        found_any = 1;
        if (uk_jni_register_natives(env, cls) == 0) {
            uk_jni_register_status = 1;
            uk_jni_register_class_source = cand_src[i];
            uk_jni_register_count++;
            /* phase6: 全局引用保留供 JNI_OnUnload 注销;
             * 未卸载直接重载时旧保留不丢弃, 卸载一并注销。 */
            uk_jni_retain_registered(env, cls);
            {   /* phase5: 账本存标准 UTF-8 形 (内部名 CESU
                 * 转回), classes 装不下计截断不再静默 */
                char ledger[256];
                size_t cur, add;
                uk_jni_bridge_class_ledger_form(cand[i], ledger,
                                                sizeof(ledger));
                strcpy(uk_jni_register_class, ledger);
                cur = strlen(uk_jni_register_classes);
                add = strlen(ledger) + (cur ? 1 : 0);
                if (cur + add < sizeof(uk_jni_register_classes)) {
                    if (cur) strcat(uk_jni_register_classes, ";");
                    strcat(uk_jni_register_classes, ledger);
                } else {
                    uk_jni_register_classes_truncated++;
                }
            }
            if (cand_src[i] == 1) env_ok = 1;
            if ((*env)->DeleteLocalRef) (*env)->DeleteLocalRef(env, cls);
            if (cand_src[i] == 2) break;
            continue;
        }
        uk_jni_register_failed++;
        if ((*env)->ExceptionClear) (*env)->ExceptionClear(env);
        if (uk_jni_register_count == 0) {
            uk_jni_register_status = -2;
            uk_jni_register_class_source = cand_src[i];
        }
        if ((*env)->DeleteLocalRef) (*env)->DeleteLocalRef(env, cls);
    }
    if (uk_jni_register_count == 0 && !found_any)
        uk_jni_register_status = -1;
    return negotiated;
}
/* phase8: OnLoad 持生命周期锁全程注册 (并发 OnLoad 串行,
 * 分发登记阻塞至注册完成); 卸载进行中重载排队等卸载收尾,
 * 不与注销/释放交叉。
 * M1 phase73: OnUnload 等在飞时 cond 等待释放生命周期锁,
 * 旧面 OnLoad 此期拿锁直接注册进卸载世代, 卸载收尾把新
 * 注册一并注销/清账 (回 JNI_VERSION_1_6 却 status=0)。
 * 现 OnLoad 先等 unloading 计数归零 (卸载收尾广播唤醒)
 * 再注册; 双并发卸载同等在飞时计数为二, 先收尾者不
 * 放行。等待期分发仍 unloading 拒绝、profiles 豁免。 */
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    jint ver;
    pthread_mutex_lock(&uk_jni_lifecycle_lock);
    while (uk_jni_unloading > 0)
        pthread_cond_wait(&uk_jni_inflight_cond,
                          &uk_jni_lifecycle_lock);
    uk_jni_lifecycle_depth++;   /* phase9: 类加载回调重入拒绝面 */
    ver = uk_jni_onload_locked(vm, reserved);
    if (uk_jni_lifecycle_depth > 0) uk_jni_lifecycle_depth--;
    pthread_mutex_unlock(&uk_jni_lifecycle_lock);
    return ver;
}
/* phase6: 卸载生命周期。类加载器回收 .so 时 VM 调本入口
 * (须在 exports.map global, 否则 local:* 隐藏永不执行):
 * 逐类 UnregisterNatives 解绑指向本库代码的 native 绑定,
 * DeleteGlobalRef 释放保留引用, 清 uk_jvm 防 attach/detach
 * 用已释放 VM, 注册账本归零供原地重载。错 VM 调用不误清
 * (保留引用属 uk_jvm 那个 VM); 分离线程调用走
 * AttachCurrentThread 取 env 后成对 Detach; 注销失败计数
 * 但引用照删账本照清, pending 异常逐类清不外泄; 幂等,
 * 二次调用无保留引用只记 last_unregistered=0。
 * phase7: 设备宿主全局引用 (g_dv_host_ref) 同 env 释放 --
 * DeleteGlobalRef + 清 ref/mid + uk_dv_set_host(g_dv, NULL)
 * 解绑 dv 实例 (peek 不新建实例), 释放/失败入账本回传;
 * 无 env 时引用仍清防重载误用陈旧引用, 失败如实计数,
 * 宿主对象本体随类加载器由 VM 回收。重载后宿主不复活,
 * 须 app 重新 registerDeviceHost。 */
JNIEXPORT void JNICALL JNI_OnUnload(JavaVM *vm, void *reserved) {
    JNIEnv *env = NULL;
    int attached = 0, i, unregistered = 0;
    static const jint vers[4] = { JNI_VERSION_1_6, JNI_VERSION_1_4,
                                  JNI_VERSION_1_2, JNI_VERSION_1_1 };
    (void)reserved;
    /* phase8: 持生命周期锁卸载。错 VM 不置 unloading 不误清;
     * 置 unloading 后新分发显式拒绝, 等在飞分发 (含 guest
     * 内 dv_host_call 回调) 归零才注销桥类/释放宿主/清
     * uk_jvm, 不在回调中途释放全局引用。cond 等待释放锁,
     * 在飞分发可正常收尾注销。等待入账本回传。 */
    pthread_mutex_lock(&uk_jni_lifecycle_lock);
    uk_jni_lifecycle_depth++;   /* phase9: 卸载回调重入拒绝面 */
    if (vm && uk_jvm && vm != uk_jvm) {
        if (uk_jni_lifecycle_depth > 0) uk_jni_lifecycle_depth--;
        pthread_mutex_unlock(&uk_jni_lifecycle_lock);
        return; /* 错 VM 不误清 */
    }
    if (!vm) vm = uk_jvm;
    uk_jni_unloading++;   /* M1 phase73: 计数语义见定义处 */
    if (uk_jni_inflight > 0) {
        uk_jni_lifecycle_count_add(&uk_jni_unload_waits, 1); /* M1 phase44 */
        while (uk_jni_inflight > 0)
            pthread_cond_wait(&uk_jni_inflight_cond,
                              &uk_jni_lifecycle_lock);
    }
    uk_jni_lifecycle_count_add(&uk_jni_unload_count, 1); /* M1 phase44 */
    if (vm && *vm && (*vm)->GetEnv) {
        for (i = 0; i < 4 && !env; i++)
            if ((*vm)->GetEnv(vm, (void **)&env, vers[i]) != JNI_OK)
                env = NULL;
        if (!env && (*vm)->AttachCurrentThread &&
            (*vm)->AttachCurrentThread(vm, &env, NULL) == JNI_OK)
            attached = 1;
    }
    if (env && *env) {
        for (i = 0; i < uk_jni_registered_ref_count; i++) {
            jclass cls = (jclass)uk_jni_registered_refs[i];
            if ((*env)->UnregisterNatives &&
                (*env)->UnregisterNatives(env, cls) == 0)
                unregistered++;
            else
                uk_jni_lifecycle_count_add( /* M1 phase44 */
                    &uk_jni_unregister_failed, 1);
            if ((*env)->ExceptionClear) (*env)->ExceptionClear(env);
            if ((*env)->DeleteGlobalRef)
                (*env)->DeleteGlobalRef(env, (jobject)cls);
            if ((*env)->ExceptionClear) (*env)->ExceptionClear(env);
            uk_jni_registered_refs[i] = NULL;
        }
    } else if (uk_jni_registered_ref_count > 0) {
        /* 取不到 env: 保留引用无从注销/释放, 如实计失败
         * 不冒充已注销; 引用表仍清防重载误用陈旧引用。 */
        uk_jni_lifecycle_count_add( /* M1 phase44 */
            &uk_jni_unregister_failed,
            uk_jni_registered_ref_count);
        for (i = 0; i < uk_jni_registered_ref_count; i++)
            uk_jni_registered_refs[i] = NULL;
    }
    uk_jni_registered_ref_count = 0;
    uk_jni_last_unregistered = unregistered;
    /* phase7: 设备宿主全局引用卸载释放。错 VM 已在入口返回
     * 不误清; 此处 ref/mid 无条件清 (卸载后陈旧引用不可再
     * 用), dv 实例只解绑不销毁 (guest 状态归进程, 不为卸载
     * 新建实例), 真档回落确定性虚拟面明示。 */
    if (g_dv_host_ref) {
        if (env && *env && (*env)->DeleteGlobalRef) {
            (*env)->DeleteGlobalRef(env, g_dv_host_ref);
            if ((*env)->ExceptionClear) (*env)->ExceptionClear(env);
            uk_jni_lifecycle_count_add( /* M1 phase44 */
                &uk_jni_host_released, 1);
        } else {
            uk_jni_lifecycle_count_add( /* M1 phase44 */
                &uk_jni_host_release_failed, 1);
        }
        g_dv_host_ref = NULL;
        g_dv_host_mid = NULL;
        if (g_dv) uk_dv_set_host(g_dv, NULL);
    }
    uk_jni_register_status = 0;
    uk_jni_register_class_source = 0;
    uk_jni_register_count = 0;
    uk_jni_register_class[0] = 0;
    uk_jni_register_attempted = 0;
    uk_jni_register_failed = 0;
    uk_jni_register_skipped = 0;
    uk_jni_register_version = 0;
    uk_jni_register_classes[0] = 0;
    uk_jni_register_classes_truncated = 0;
    if (uk_jvm == vm) uk_jvm = NULL;
    if (attached && (*vm)->DetachCurrentThread)
        (*vm)->DetachCurrentThread(vm);
    if (uk_jni_unloading > 0) uk_jni_unloading--;
    /* M1 phase73: 唤醒等待卸载收尾的 OnLoad (计数未归零
     * 时其复查后继续等, 不被先收尾的并发卸载放行)。 */
    pthread_cond_broadcast(&uk_jni_inflight_cond);
    if (uk_jni_lifecycle_depth > 0) uk_jni_lifecycle_depth--;
    pthread_mutex_unlock(&uk_jni_lifecycle_lock);
}

/* ---------------- 诊断入口隔离 ----------------
 * 以下 uk_jni_*_selftest 仅在 -DUK_JNI_DIAG 时编入 (宿主对拍/硬化测试用);
 * 生产 Android.mk 不定义该宏, .so 导出面只剩 JNI_OnLoad + 12 个
 * Java_* native 方法 (exports.map + -fvisibility=hidden)。
 * 对拍工具编译时需自行加 -DUK_JNI_DIAG。 */
#ifdef UK_JNI_DIAG
/* 硬化自检: jb 溢出哨兵 / UTF-8 转义 / fmt 不截断 / exit 有符号。
 * 返回失败项数 (0=全过), 明细打到 stdout。 */
int uk_jni_hardening_selftest(void) {
    int fails = 0; jbuf b;
    memset(&b, 0, sizeof(b));
    jb_need_c(&b, (size_t)-1);                       /* 溢出请求 */
    if (!JB_FAILED(&b)) { printf("HARDEN FAIL need-overflow\n"); fails++; }
    jb_put_c(&b, "x", 1);
    if (b.n != 0) { printf("HARDEN FAIL put-after-fail\n"); fails++; }
    free(b.p); memset(&b, 0, sizeof(b));
    jb_need_c(&b, UK_JB_MAX + 1);                    /* 超硬上限 */
    if (!JB_FAILED(&b)) { printf("HARDEN FAIL need-cap\n"); fails++; }
    free(b.p); memset(&b, 0, sizeof(b));
    { const char raw[] = { 'a', (char)0xff, (char)0x80, (char)0xc0, (char)0x80,
                           (char)0xe4, (char)0xbd, (char)0xa0,          /* 你 */
                           (char)0xf0, (char)0x9f, (char)0x98, (char)0x80, /* U+1F600 */
                           (char)0xed, (char)0xa0, (char)0x80,          /* 代理, 非法 */
                           (char)0xe4, (char)0xbd };                    /* 截断 */
      const char *want = "a\\ufffd\\ufffd\\ufffd\\ufffd"
                         "\xe4\xbd\xa0\\ud83d\\ude00"
                         "\\ufffd\\ufffd\\ufffd\\ufffd\\ufffd";
      jb_json_c(&b, raw, sizeof(raw));
      if (!b.p || strcmp(b.p, want)) {
          printf("HARDEN FAIL json-utf8 got=%s\n", b.p ? b.p : "(null)"); fails++;
      } }
    free(b.p); memset(&b, 0, sizeof(b));
    { char big[900]; memset(big, 'k', sizeof(big) - 1); big[sizeof(big) - 1] = 0;
      jb_fmt_c(&b, "\"%s\":1", big);                  /* >512 不截断 */
      if (b.n != sizeof(big) + 3) { printf("HARDEN FAIL fmt-long n=%llu\n",
                                           (unsigned long long)b.n); fails++; } }
    free(b.p); memset(&b, 0, sizeof(b));
    jni_run_tail_fields_c(&b, "hi", 2, "", 0, 0, 3, -1, "");
    if (!b.p || !strstr(b.p, "\"exit\":-1,")) {
        printf("HARDEN FAIL exit-signed got=%s\n", b.p ? b.p : "(null)"); fails++;
    }
    free(b.p);
    { JNIEnv *e2 = NULL; int att = -1;   /* 无 JavaVM 时 attach 守卫显式失败 */
      if (!uk_jvm && uk_jni_attach(&e2, &att) == 0) {
          printf("HARDEN FAIL attach-no-jvm\n"); fails++; }
      uk_jni_detach(0); }
    printf("HARDEN-DIFF fails=%d\n", fails);
    return fails;
}

/* CheckJNI 等价层自检 (batch-62): flags 表/pending 白名单/512 上限/
 * 陈旧引用/MUTF-8/ExceptionOccurred 占格。返回失败项数。 */
int uk_jni_checkjni_selftest(void) {
    int fails = 0, i;
    static char fake[600][8];
    const cj_fn *f;
    unsigned saved_count = cj_local_count;
    unsigned saved_viol = /* M1 phase66: 原子读 */
#if defined(__GNUC__) || defined(__clang__)
        __atomic_load_n(&cj_violations, __ATOMIC_RELAXED);
#else
        cj_violations;
#endif
#define CJ_CHK(cond, msg) do { if (!(cond)) { \
    printf("CHECKJNI FAIL %s\n", msg); fails++; } } while (0)
    /* flags 表: MonitorEnter/Exit 不对称, Crit 位, Release 白名单 */
    f = cj_lookup("MonitorEnter");
    CJ_CHK(f && !(f->flags & CJ_EXCEP_OKAY), "MonitorEnter not ExcepOkay");
    f = cj_lookup("MonitorExit");
    CJ_CHK(f && (f->flags & CJ_EXCEP_OKAY), "MonitorExit ExcepOkay");
    f = cj_lookup("GetStringUTFChars");
    CJ_CHK(f && (f->flags & 3u) == CJ_CRIT_GET, "GetStringUTFChars CritGet");
    f = cj_lookup("ReleaseStringUTFChars");
    CJ_CHK(f && (f->flags & 3u) == CJ_CRIT_RELEASE &&
           (f->flags & CJ_EXCEP_OKAY) && (f->flags & CJ_RELEASE),
           "ReleaseStringUTFChars CritRelease+ExcepOkay+Release");
    f = cj_lookup("NewStringUTF");
    CJ_CHK(f && !(f->flags & CJ_EXCEP_OKAY), "NewStringUTF not ExcepOkay");
    CJ_CHK(cj_lookup("NoSuchJniFunction") == NULL, "unknown fn not in table");
    /* pending 矩阵 */
    CJ_CHK(cj_allowed("ExceptionCheck", 1) && cj_allowed("ExceptionOccurred", 1) &&
           cj_allowed("ExceptionClear", 1) && cj_allowed("DeleteLocalRef", 1) &&
           cj_allowed("ReleaseByteArrayElements", 1) &&
           cj_allowed("ReleaseStringCritical", 1) &&
           cj_allowed("MonitorExit", 1), "pending whitelist allowed");
    CJ_CHK(!cj_allowed("MonitorEnter", 1) && !cj_allowed("NewStringUTF", 1) &&
           !cj_allowed("GetStringUTFChars", 1) && !cj_allowed("FindClass", 1) &&
           !cj_allowed("NoSuchJniFunction", 1), "pending non-whitelist denied");
    CJ_CHK(cj_allowed("MonitorEnter", 0) && cj_allowed("NewStringUTF", 0),
           "no pending all table fns allowed");
    /* MUTF-8: 合法 (含 C0 80 内嵌 NUL/代理编码/4 字节 ART 宽容) */
    CJ_CHK(cj_mutf8_check("hello") == -1, "mutf8 ascii");
    CJ_CHK(cj_mutf8_check("\xc0\x80") == -1, "mutf8 embedded NUL C0 80");
    CJ_CHK(cj_mutf8_check("\xe4\xbd\xa0") == -1, "mutf8 3-byte");
    CJ_CHK(cj_mutf8_check("\xed\xa0\x80\xed\xb0\x80") == -1,
           "mutf8 surrogate pair encoding accepted");
    CJ_CHK(cj_mutf8_check("\xf0\x9f\x98\x80") == -1,
           "mutf8 4-byte accepted (ART leniency)");
    /* MUTF-8: 非法定位偏移 */
    CJ_CHK(cj_mutf8_check("\xff") == 0, "mutf8 FF rejected");
    CJ_CHK(cj_mutf8_check("a\x80") == 1, "mutf8 bare continuation offset");
    CJ_CHK(cj_mutf8_check("\xc0\x81") == 0, "mutf8 overlong C0 rejected");
    CJ_CHK(cj_mutf8_check("\xc1\xbf") == 0, "mutf8 overlong C1 rejected");
    CJ_CHK(cj_mutf8_check("\xe0\x80\x80") == 0, "mutf8 overlong E0 rejected");
    CJ_CHK(cj_mutf8_check("\xe4\xbd") == 0, "mutf8 truncated rejected");
    CJ_CHK(cj_mutf8_check("\xf5\x80\x80\x80") == 0, "mutf8 F5 rejected");
    CJ_CHK(cj_mutf8_check("\xf4\x90\x80\x80") == 0, "mutf8 >U+10FFFF rejected");
    CJ_CHK(cj_mutf8_check(NULL) == 0, "mutf8 NULL rejected");
    /* 本地引用表 512 上限 + 陈旧 serial + ExceptionOccurred 占格模型 */
    cj_local_count = 0;
    for (i = 0; i < 512; i++)
        if (!cj_ref_register(fake[i])) break;
    CJ_CHK(i == 512 && cj_local_count == 512, "512 local refs registered");
    CJ_CHK(cj_ref_register(fake[512]) == 0 && cj_local_count == 512,
           "513th local ref rejected (abort-class)");
    { uint32_t ser = cj_ref_serial(fake[7]);
      CJ_CHK(ser != 0 && cj_ref_lookup_serial(fake[7], ser), "serial lookup ok");
      CJ_CHK(cj_ref_delete(fake[7]) == 0 && cj_local_count == 511,
             "DeleteLocalRef frees slot");
      CJ_CHK(!cj_ref_lookup_serial(fake[7], ser), "stale ref after delete");
      CJ_CHK(cj_ref_register(fake[512]) != 0 && cj_local_count == 512,
             "register after delete ok");
      CJ_CHK(cj_ref_delete(fake[7]) != 0, "double delete stale rejected"); }
    /* ExceptionOccurred 返回新本地引用占一格; ExceptionClear 不释放它 */
    cj_local_count = 0;
    CJ_CHK(cj_ref_register(fake[0]) != 0 && cj_local_count == 1,
           "ExceptionOccurred occupies local slot");
    CJ_CHK(cj_ref_find(fake[0]) >= 0, "occurred ref survives Clear (model)");
    cj_local_count = saved_count;
    printf("CHECKJNI table=%u violations_delta=%u fails=%d\n",
           (unsigned)(sizeof(cj_table) / sizeof(cj_table[0])),
#if defined(__GNUC__) || defined(__clang__)
           __atomic_load_n(&cj_violations, __ATOMIC_RELAXED)
#else
           cj_violations
#endif
               - saved_viol, fails);
#undef CJ_CHK
    return fails;
}
#endif

/* ---------------- 阶段 3 第一步: jbuf 层 C/Rust 对拍诊断 ----------------
 * 文件格式: hex(op)|hex(arg)...  每行一个独立 case, 从空 jbuf 开始。
 * 输出 JB-CASE / JB-DIFF 供 tools/rust_jni_json_diff.py 用独立 Python
 * jbuf/转义/字段模型逐行复算。
 */
#if defined(UK_WITH_RUST_UKP) && defined(UK_JNI_DIAG)
static void jb_hex(FILE *f, const jbuf *b) {
    size_t i;
    if (!b->p) { fprintf(f, "-"); return; }
    for (i = 0; i < b->n; i++) fprintf(f, "%02x", (unsigned char)b->p[i]);
    if (!b->n) fprintf(f, "-");
}
int uk_jni_json_selftest(const char *path) {
    FILE *f = fopen(path, "r"); char line[16384];
    uint64_t cases = 0, mism = 0;
    if (!f) { fprintf(stderr, "jni-json-selftest: cannot read %s\n", path); return 2; }
    while (fgets(line, sizeof(line), f)) {
        char *fld[8], *p; int nf = 0, eq = 1;
        unsigned char a[8][4096]; size_t al[8] = {0};
        jbuf c, r; int k;
        if (!*line || *line == '#') continue;
        line[strcspn(line, "\r\n")] = 0;
        p = line; fld[nf++] = p;
        for (; *p; p++) if (*p == '|') { *p = 0; if (nf < 8) fld[nf++] = p+1; }
        for (k = 0; k < nf; k++) {
            size_t j, L = strlen(fld[k]);
            for (j = 0; j + 1 < L && al[k] < sizeof(a[k]); j += 2) {
                unsigned v; char t[3] = {fld[k][j], fld[k][j+1], 0};
                if (sscanf(t, "%2x", &v) != 1) break;
                a[k][al[k]++] = (unsigned char)v;
            }
            if (al[k] < sizeof(a[k])) a[k][al[k]] = 0;
        }
        memset(&c, 0, sizeof(c)); memset(&r, 0, sizeof(r));
        if (nf >= 2 && al[0] == 4 && !memcmp(a[0], "need", 4)) {
            size_t e = (size_t)strtoull((char *)a[1], NULL, 10);
            jb_need_c(&c, e); (void)uk_rs_jb_need(&r, e);
        } else if (nf >= 2 && al[0] == 3 && !memcmp(a[0], "put", 3)) {
            jb_put_c(&c, (char *)a[1], al[1]); (void)uk_rs_jb_put(&r, (char *)a[1], al[1]);
        } else if (nf >= 2 && al[0] == 4 && !memcmp(a[0], "puts", 4)) {
            jb_puts_c(&c, (char *)a[1]); (void)uk_rs_jb_puts(&r, (char *)a[1]);
        } else if (nf >= 2 && al[0] == 4 && !memcmp(a[0], "json", 4)) {
            jb_json_c(&c, (char *)a[1], al[1]); (void)uk_rs_jb_json(&r, (char *)a[1], al[1]);
        } else if (nf >= 4 && al[0] == 3 && !memcmp(a[0], "str", 3)) {
            int cm = (int)strtol((char *)a[3], NULL, 10);
            jb_str_c(&c, (char *)a[1], (char *)a[2], al[2], cm);
            (void)uk_rs_jb_str(&r, (char *)a[1], (char *)a[2], al[2], cm);
        } else if (nf >= 4 && al[0] == 4 && !memcmp(a[0], "cstr", 4)) {
            int cm = (int)strtol((char *)a[3], NULL, 10);
            jb_cstr_c(&c, (char *)a[1], (char *)a[2], cm);
            (void)uk_rs_jb_cstr(&r, (char *)a[1], (char *)a[2], cm);
        } else if (nf >= 4 && al[0] == 4 && !memcmp(a[0], "bool", 4)) {
            int v = (int)strtol((char *)a[2], NULL, 10), cm = (int)strtol((char *)a[3], NULL, 10);
            jb_bool_c(&c, (char *)a[1], v, cm); (void)uk_rs_jb_bool(&r, (char *)a[1], v, cm);
        } else if (nf >= 4 && al[0] == 3 && !memcmp(a[0], "num", 3)) {
            uint64_t v = strtoull((char *)a[2], NULL, 10); int cm = (int)strtol((char *)a[3], NULL, 10);
            jb_num_c(&c, (char *)a[1], v, cm); (void)uk_rs_jb_num(&r, (char *)a[1], v, cm);
        } else if (nf >= 2 && al[0] == 7 && !memcmp(a[0], "errbody", 7)) {
            jb_put_c(&c, "{", 1); jb_bool_c(&c, "ok", 0, 1);
            jb_cstr_c(&c, "err", (char *)a[1], 0); jb_put_c(&c, "}", 1);
            (void)uk_rs_jb_err_body(&r, (char *)a[1]);
        } else if (nf >= 1 && al[0] == 4 && !memcmp(a[0], "free", 4)) {
            /* C: free(p)+memset; Rust: uk_rs_jb_free 复刻同一归零语义 */
            jb_put_c(&c, "x", 1); jb_put_c(&r, "x", 1);
            free(c.p); memset(&c, 0, sizeof(c));
            (void)uk_rs_jb_free(&r);
        } else {
            /* 未知 op: 输出占位行并递增 cases, 保证 JB-CASE 编号与样本索引一一对应 */
            printf("JB-CASE %llu 0 0 - 0 0 - 1\n", (unsigned long long)cases);
            cases++; free(c.p); free(r.p); continue;
        }
        eq = (c.n == r.n && c.cap == r.cap &&
              (c.n == 0 || (c.p && r.p && !memcmp(c.p, r.p, c.n))));
        if (!eq) mism++;
        printf("JB-CASE %llu %llu %llu ", (unsigned long long)cases,
               (unsigned long long)c.n, (unsigned long long)c.cap);
        jb_hex(stdout, &c); printf(" %llu %llu ", (unsigned long long)r.n, (unsigned long long)r.cap);
        jb_hex(stdout, &r); printf(" %d\n", eq);
        cases++;
        free(c.p); free(r.p);
    }
    fclose(f);
    printf("JB-DIFF cases=%llu mismatches=%llu\n",
           (unsigned long long)cases, (unsigned long long)mism);
    return mism ? 1 : 0;
}
#endif

/* ---------------- 阶段 3 第二步: 输出捕获层 C/Rust 对拍诊断 ----------------
 * 文件格式: hex(op)|hex(arg)|... 每行一个独立 case, 从零状态开始。
 * op: begin / sink / readfile。
 * 输出 JC-CASE / JC-DIFF 供 tools/rust_jni_capture_diff.py 用独立
 * Python 64KB 截断与 fread/rewind 追加模型逐行复算。
 */
#if defined(UK_WITH_RUST_UKP) && defined(UK_JNI_DIAG)
static unsigned char *jcap_hex(const char *s, size_t *out) {
    size_t L = strlen(s), j = 0, k = 0;
    unsigned char *p = (unsigned char *)malloc(L / 2 + 2);
    if (!p) { *out = 0; return NULL; }
    while (j + 1 < L) {
        unsigned v; char t[3] = {s[j], s[j+1], 0};
        if (sscanf(t, "%2x", &v) != 1) break;
        p[k++] = (unsigned char)v; j += 2;
    }
    p[k] = 0; *out = k; return p;
}
int uk_jni_capture_selftest(const char *path) {
    FILE *f = fopen(path, "r"); char *line = NULL; size_t linecap = 0;
    uint64_t cases = 0, mism = 0;
    if (!f) { fprintf(stderr, "jni-capture-selftest: cannot read %s\n", path); return 2; }
    /* getline 而非定长 fgets: 131072 字节 payload 的 hex 就是 262144 字符,
       定长缓冲会把一行拆成两行导致 JC-CASE 编号与样本索引整体错位。 */
    while (getline(&line, &linecap, f) > 0) {
        char *fld[32], *p; int nf = 0, eq = 1, has_rf = 0, k;
        unsigned char *a[32] = {0}; size_t al[32] = {0};
        jbuf cb, rb; const char *rp; size_t rn, rcap;
        if (!*line || *line == '#') continue;
        line[strcspn(line, "\r\n")] = 0;
        p = line; fld[nf++] = p;
        for (; *p; p++) if (*p == '|') { *p = 0; if (nf < 32) fld[nf++] = p+1; }
        for (k = 0; k < nf; k++) a[k] = jcap_hex(fld[k], &al[k]);
        memset(&cb, 0, sizeof(cb)); memset(&rb, 0, sizeof(rb));
        jni_capture_reset_c();
        uk_rs_jni_capture_begin();
        for (k = 0; k + 1 < nf; k += 2) {
            char *op = (char *)a[k];
            if (al[k] == 5 && !memcmp(op, "begin", 5)) {
                jni_capture_reset_c();
                uk_rs_jni_capture_begin();
                free(cb.p); memset(&cb, 0, sizeof(cb));
                uk_rs_jb_free(&rb);
            } else if (al[k] == 4 && !memcmp(op, "sink", 4)) {
                jni_sink_c(NULL, 1, (char *)a[k+1], al[k+1]);
                uk_rs_jni_sink(NULL, 1, (char *)a[k+1], al[k+1]);
            } else if (al[k] == 8 && !memcmp(op, "readfile", 8)) {
                FILE *tf = tmpfile();
                if (tf && al[k+1]) fwrite(a[k+1], 1, al[k+1], tf);
                if (tf) { rewind(tf);
                          jb_read_file_c(&cb, tf);
                          rewind(tf);
                          (void)uk_rs_jb_read_file(&rb, (void *)tf);
                          fclose(tf); }
                has_rf = 1;
            }
        }
        if (has_rf) {
            rp = uk_rs_jni_out(); rn = uk_rs_jni_out_len(); rcap = uk_rs_jni_out_cap();
            (void)rp; (void)rn; (void)rcap;
            /* readfile 用每 case 独立的 cb/rb 比较 */
            eq = (cb.n == rb.n && cb.cap == rb.cap &&
                  (cb.n == 0 || (cb.p && rb.p && !memcmp(cb.p, rb.p, cb.n))));
            printf("JC-CASE %llu %llu %llu ", (unsigned long long)cases,
                   (unsigned long long)cb.n, (unsigned long long)cb.cap);
            jb_hex(stdout, &cb);
            printf(" %llu %llu ", (unsigned long long)rb.n, (unsigned long long)rb.cap);
            jb_hex(stdout, &rb); printf(" %d\n", eq);
        } else {
            jbuf c = g_out;
            eq = (c.n == uk_rs_jni_out_len() && c.cap == uk_rs_jni_out_cap() &&
                  (c.n == 0 || (c.p && uk_rs_jni_out() && !memcmp(c.p, uk_rs_jni_out(), c.n))));
            printf("JC-CASE %llu %llu %llu ", (unsigned long long)cases,
                   (unsigned long long)c.n, (unsigned long long)c.cap);
            jb_hex(stdout, &c);
            printf(" %llu %llu ", (unsigned long long)uk_rs_jni_out_len(),
                   (unsigned long long)uk_rs_jni_out_cap());
            { jbuf z; memset(&z, 0, sizeof(z)); z.p = (char *)uk_rs_jni_out();
              z.n = uk_rs_jni_out_len(); jb_hex(stdout, &z); }
            printf(" %d\n", eq);
        }
        if (!eq) mism++;
        cases++;
        free(cb.p); uk_rs_jb_free(&rb); jni_capture_reset_c();
        uk_rs_jni_capture_begin();
        for (k = 0; k < nf; k++) free(a[k]);
    }
    free(line); fclose(f);
    printf("JC-DIFF cases=%llu mismatches=%llu\n",
           (unsigned long long)cases, (unsigned long long)mism);
    return mism ? 1 : 0;
}
#endif

/* ---------------- 阶段 3 第三步: 尾部字段编排 C/Rust 对拍诊断 ----------------
 * 文件格式: tail|<has_trace>|<steps>|<exit>|<output hex>|<trace hex>|<err hex>
 * 输出 JT-CASE / JT-DIFF 供 tools/rust_jni_tail_diff.py 用独立 Python
 * 字段编排/转义/数值模型逐行复算。
 */
#if defined(UK_WITH_RUST_UKP) && defined(UK_JNI_DIAG)
int uk_jni_tail_selftest(const char *path) {
    FILE *f = fopen(path, "r"); char *line = NULL; size_t linecap = 0;
    uint64_t cases = 0, mism = 0;
    if (!f) { fprintf(stderr, "jni-tail-selftest: cannot read %s\n", path); return 2; }
    while (getline(&line, &linecap, f) > 0) {
        char *fld[8], *p; int nf = 0, eq = 1, k, has_trace, exitcode;
        unsigned char *hx[3] = {0}; size_t hl[3] = {0};
        uint64_t steps; const char *out, *tr, *err;
        jbuf c, r;
        line[strcspn(line, "\r\n")] = 0;
        if (!*line || *line == '#') continue;
        p = line; fld[nf++] = p;
        for (; *p; p++) if (*p == '|') { *p = 0; if (nf < 8) fld[nf++] = p + 1; }
        if (nf < 7 || strcmp(fld[0], "tail") != 0) {
            printf("JT-CASE %llu 0 0 - 0 0 - 1\n", (unsigned long long)cases);
            cases++; continue;
        }
        has_trace = (int)strtol(fld[1], NULL, 10);
        steps = strtoull(fld[2], NULL, 10);
        exitcode = (int)strtol(fld[3], NULL, 10);
        for (k = 0; k < 3; k++) hx[k] = jcap_hex(fld[4 + k], &hl[k]);
        out = (char *)hx[0]; tr = (char *)hx[1]; err = (char *)hx[2];
        memset(&c, 0, sizeof(c)); memset(&r, 0, sizeof(r));
        jni_run_tail_fields_c(&c, out, hl[0], tr, hl[1], has_trace,
                              steps, exitcode, err);
        (void)uk_rs_jni_run_tail(&r, out, hl[0], tr, hl[1], has_trace,
                                 steps, exitcode, err);
        eq = (c.n == r.n && c.cap == r.cap &&
              (c.n == 0 || (c.p && r.p && !memcmp(c.p, r.p, c.n))));
        if (!eq) mism++;
        printf("JT-CASE %llu %llu %llu ", (unsigned long long)cases,
               (unsigned long long)c.n, (unsigned long long)c.cap);
        jb_hex(stdout, &c);
        printf(" %llu %llu ", (unsigned long long)r.n, (unsigned long long)r.cap);
        jb_hex(stdout, &r); printf(" %d\n", eq);
        cases++;
        free(c.p); uk_rs_jb_free(&r);
        for (k = 0; k < 3; k++) free(hx[k]);
    }
    free(line); fclose(f);
    printf("JT-DIFF cases=%llu mismatches=%llu\n",
           (unsigned long long)cases, (unsigned long long)mism);
    return mism ? 1 : 0;
}
#endif
