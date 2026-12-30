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
 * 线程模型: 输出 sink / trace / 策略错误串等为进程级静态, 因此 12 个 native
 * 方法入口统一持 uk_jni_lock 串行执行 (可从任意线程调用, 但不并行跑 guest);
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
/* 本地引用表: 指针+serial; 帧栈以 base 计数实现 (dispatch 串行)。 */
typedef struct { void *ref; uint32_t serial; } cj_slot;
static cj_slot cj_locals[CJ_LOCAL_MAX];
static unsigned cj_local_count;
static uint32_t cj_next_serial = 1;
static unsigned cj_violations;          /* abort 类违规计数 */
static char cj_last_violation[160];
static void cj_violate(const char *what) {
    cj_violations++;
    snprintf(cj_last_violation, sizeof(cj_last_violation), "%s", what);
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
static int uk_jni_dispatch_rejected_thrown;
static int uk_jni_dispatch_rejected_throw_failed;
static _Thread_local int uk_jni_throwing_rejected;
static void uk_jni_throw_rejected(JNIEnv *env, const char *msg) {
    jclass cls;
    if (!env || !*env || jni_pending(env) ||
        uk_jni_throwing_rejected > 0 ||
        !(*env)->FindClass || !(*env)->ThrowNew) {
#if defined(__GNUC__) || defined(__clang__)
        __atomic_add_fetch(&uk_jni_dispatch_rejected_throw_failed, 1,
                           __ATOMIC_RELAXED);
#else
        uk_jni_dispatch_rejected_throw_failed++;
#endif
        return;
    }
    uk_jni_throwing_rejected++;
    cls = (*env)->FindClass(env, "java/lang/IllegalStateException");
    if (!cls) {
        if ((*env)->ExceptionClear) (*env)->ExceptionClear(env);
#if defined(__GNUC__) || defined(__clang__)
        __atomic_add_fetch(&uk_jni_dispatch_rejected_throw_failed, 1,
                           __ATOMIC_RELAXED);
#else
        uk_jni_dispatch_rejected_throw_failed++;
#endif
        uk_jni_throwing_rejected--;
        return;
    }
    if ((*env)->ThrowNew(env, cls, msg) != 0) {
        if ((*env)->ExceptionClear) (*env)->ExceptionClear(env);
#if defined(__GNUC__) || defined(__clang__)
        __atomic_add_fetch(&uk_jni_dispatch_rejected_throw_failed, 1,
                           __ATOMIC_RELAXED);
#else
        uk_jni_dispatch_rejected_throw_failed++;
#endif
    } else {
#if defined(__GNUC__) || defined(__clang__)
        __atomic_add_fetch(&uk_jni_dispatch_rejected_thrown, 1,
                           __ATOMIC_RELAXED);
#else
        uk_jni_dispatch_rejected_thrown++;
#endif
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
static int jni_enter(JNIEnv *env) {
    if (!env || jni_pending(env)) return -1;
    pthread_mutex_lock(&uk_jni_lock);
    uk_jni_locked_depth++;   /* phase9: 重入深度登记 */
    return 0;
}
static jstring jni_leave(jstring r) {
    if (uk_jni_locked_depth > 0) uk_jni_locked_depth--;
    pthread_mutex_unlock(&uk_jni_lock);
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
/* phase6: 卸载生命周期账本。注册成功桥类以全局引用保留
 * (uk_jni_registered_ref_count), JNI_OnUnload 逐类
 * UnregisterNatives + DeleteGlobalRef 后清 uk_jvm 与注册账本;
 * unload_count 有效卸载次数, last_unregistered 最近一次卸载
 * 实际注销类数, unregister_failed 注销失败累计,
 * retained_failed 全局引用保留失败累计 (注册仍成功但卸载
 * 无从注销, 如实计数不冒充)。 */
static int uk_jni_registered_ref_count;
static int uk_jni_unload_count;
static int uk_jni_last_unregistered;
static int uk_jni_unregister_failed;
static int uk_jni_retained_failed;
/* phase7: 设备宿主全局引用 (g_dv_host_ref) 卸载释放账本。
 * JNI_OnUnload 同 env DeleteGlobalRef + 清 ref/mid +
 * uk_dv_set_host(g_dv, NULL) 解绑; host_released 实际释放
 * 累计, host_release_failed 无 env/DeleteGlobalRef 缺失时
 * 无从释放累计 (引用仍清防陈旧误用, 不冒充已释放)。 */
static int uk_jni_host_released;
static int uk_jni_host_release_failed;
/* phase8: 生命周期并发面。OnLoad/OnUnload 与在飞 native 分发
 * (含 guest 内 dv_host_call 回调) 此前无锁: 卸载可在 guest
 * 回调中途 DeleteGlobalRef 宿主/清 uk_jvm, 并发 OnLoad 互
 * 踩注册账本。现生命周期锁 + 在飞计数 (定义在文件尾注册段,
 * 此处前置声明供分发/attach/dv 回调/machineCaps 用):
 * OnLoad 持锁全程注册; 分发入口登记在飞、出口注销, 卸载
 * 期间新分发显式拒绝计数; OnUnload 置 unloading 后等在飞
 * 归零才注销/释放 (等待次数入账本), 不在回调中途释放。 */
static int uk_jni_unload_waits;
static int uk_jni_dispatch_rejected_unloading;
/* phase9: 同线程重入分发拒绝账本 (定义在文件尾注册段)。
 * dv_host_call 回调内宿主重入 native / OnLoad 类加载回调
 * 重入 native 均显式拒绝 NULL 并计数, 经 machineCaps 回传,
 * 不再自锁死等。 */
static int uk_jni_dispatch_rejected_reentrant;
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
    jint finding_offset, finding_limit; /* phase76 FINDING 分页 */
    jlong finding_filter; /* <=0 不筛选, >0 只该实例 */
};
static jstring jni_assemble_locked(JNIEnv *env, jstring jsrc);
static jstring jni_exec_locked(JNIEnv *env, jstring jsrc, jbyteArray jbin,
                        jint api, jstring jpol, jboolean trace, int kind,
                        jboolean iself, jint entry);
static jstring jni_profiles_locked(JNIEnv *env);
static jstring jni_machine_caps_locked(JNIEnv *env);
static jstring jni_finding_export_locked(JNIEnv *env);
static jstring jni_finding_export_page_locked(JNIEnv *env, jint offset,
                                              jint limit, jlong filter);
static jstring jni_terminal_locked(JNIEnv *env, const struct uk_jni_args *a);
static jstring jni_device_virt_locked(JNIEnv *env, jstring action, jstring arg);
static jstring jni_register_device_host_locked(JNIEnv *env, jobject host);
static jstring jni_gpu_executor_locked(JNIEnv *env, jint api, jlong surface);
static jstring uk_jni_dispatch_locked(JNIEnv *env, enum uk_jni_op op,
                               const struct uk_jni_args *a) {
    jstring r = NULL;
    unsigned frame;
    if (jni_enter(env)) return NULL;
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
        pthread_mutex_unlock(&uk_jni_lock);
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
        r = jni_profiles_locked(env); break;
    case UK_JNI_OP_TERMINAL:
        r = jni_terminal_locked(env, a); break;
    case UK_JNI_OP_MACHINE_CAPS:
        r = jni_machine_caps_locked(env); break;
    case UK_JNI_OP_FINDING_EXPORT:
        r = jni_finding_export_locked(env); break;
    case UK_JNI_OP_FINDING_EXPORT_PAGE:
        r = jni_finding_export_page_locked(env, a->finding_offset,
                                           a->finding_limit,
                                           a->finding_filter); break;
    case UK_JNI_OP_DEVICE_VIRT:
        r = jni_device_virt_locked(env, a->src, a->input); break;
    case UK_JNI_OP_REGISTER_DEVICE_HOST:
        r = jni_register_device_host_locked(env, a->host); break;
    case UK_JNI_OP_GPU_EXECUTOR:
        r = jni_gpu_executor_locked(env, a->api, a->surface); break;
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
static int uk_jni_last_reject_reason; /* 0 none 1 reentrant 2 unloading */
static int uk_jni_last_reject_locked_depth;
static int uk_jni_last_reject_lifecycle_depth;
static int uk_jni_last_reject_seq;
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
static int uk_jni_reject_by_op[UK_JNI_REJECT_OP_SLOTS];
static int uk_jni_reject_by_op_reason[UK_JNI_REJECT_OP_SLOTS][2];
static int uk_jni_reject_unknown_op;
/* phase14: 拒绝时间窗。phase13 分账只累计不留时间, 回调
 * 风暴事后无从知道拒绝是刚刚集中爆发还是长期零星。现另留
 * 最近 256 条拒绝的单调时钟时间戳环 (seq 定槽/有效标记
 * 同历史环口径), 读面算 1s/10s/60s 窗口计数 + retained/
 * dropped + 最近一条年龄; 超环旧条目不入窗不冒充全量。
 * first/last 时间戳另存 (first 只首写)。时钟失败回 -1,
 * 该条不入环 (seq 槽留空跳过), 不编造时刻。 */
#define UK_JNI_REJECT_TIME_RING 256
static long long uk_jni_reject_time_ms[UK_JNI_REJECT_TIME_RING];
static int uk_jni_reject_time_seq[UK_JNI_REJECT_TIME_RING];
/* phase15: 时间环条目带 op, 逐 op 时间窗 (见下格式化) */
static int uk_jni_reject_time_op[UK_JNI_REJECT_TIME_RING];
static long long uk_jni_first_reject_ms;
static long long uk_jni_last_reject_ms;
static long long uk_jni_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}
static int uk_jni_reject_history_seq[UK_JNI_REJECT_HISTORY_MAX];
static int uk_jni_reject_history_op[UK_JNI_REJECT_HISTORY_MAX];
static int uk_jni_reject_history_reason[UK_JNI_REJECT_HISTORY_MAX];
static int uk_jni_reject_history_locked[UK_JNI_REJECT_HISTORY_MAX];
static int uk_jni_reject_history_lifecycle[UK_JNI_REJECT_HISTORY_MAX];
static void uk_jni_record_reject(enum uk_jni_op op, int reason) {
    int seq, slot;
#if defined(__GNUC__) || defined(__clang__)
    seq = __atomic_add_fetch(&uk_jni_last_reject_seq, 1,
                             __ATOMIC_RELAXED);
    slot = (seq - 1) % UK_JNI_REJECT_HISTORY_MAX;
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
          int tslot = (seq - 1) % UK_JNI_REJECT_TIME_RING;
          long long expect = 0;
          __atomic_store_n(&uk_jni_reject_time_ms[tslot], now_ms,
                           __ATOMIC_RELAXED);
          __atomic_store_n(&uk_jni_reject_time_op[tslot], (int)op,
                           __ATOMIC_RELAXED);
          __atomic_store_n(&uk_jni_reject_time_seq[tslot], seq,
                           __ATOMIC_RELEASE);
          __atomic_compare_exchange_n(&uk_jni_first_reject_ms,
              &expect, now_ms, 0, __ATOMIC_RELAXED,
              __ATOMIC_RELAXED);
          __atomic_store_n(&uk_jni_last_reject_ms, now_ms,
                           __ATOMIC_RELAXED);
      } }
    /* phase13: 按 op 分账原子增 (拒绝线程未持账本锁) */
    if ((int)op >= 0 && (int)op < UK_JNI_REJECT_OP_SLOTS) {
        __atomic_add_fetch(&uk_jni_reject_by_op[(int)op], 1,
                           __ATOMIC_RELAXED);
        if (reason == 1 || reason == 2)
            __atomic_add_fetch(
                &uk_jni_reject_by_op_reason[(int)op][reason - 1],
                1, __ATOMIC_RELAXED);
    } else {
        __atomic_add_fetch(&uk_jni_reject_unknown_op, 1,
                           __ATOMIC_RELAXED);
    }
#else
    seq = ++uk_jni_last_reject_seq;
    slot = (seq - 1) % UK_JNI_REJECT_HISTORY_MAX;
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
          int tslot = (seq - 1) % UK_JNI_REJECT_TIME_RING;
          uk_jni_reject_time_ms[tslot] = now_ms;
          uk_jni_reject_time_op[tslot] = (int)op;
          uk_jni_reject_time_seq[tslot] = seq;
          if (!uk_jni_first_reject_ms)
              uk_jni_first_reject_ms = now_ms;
          uk_jni_last_reject_ms = now_ms;
      } }
    /* phase13: 按 op 分账 (非原子面同口径) */
    if ((int)op >= 0 && (int)op < UK_JNI_REJECT_OP_SLOTS) {
        uk_jni_reject_by_op[(int)op]++;
        if (reason == 1 || reason == 2)
            uk_jni_reject_by_op_reason[(int)op][reason - 1]++;
    } else {
        uk_jni_reject_unknown_op++;
    }
#endif
}
/* 历史环格式化: "seq:op:reason:locked:lifecycle;..." 旧->新,
 * 返回保留条数 (min(seq,16)); buf 恒 NUL 结尾 (cap>0),
 * 放不下整条即停不截半条。并发撕裂条目跳过。 */
static int uk_jni_reject_history_format(char *buf, size_t cap) {
    int total, retained, s;
    size_t used = 0;
#if defined(__GNUC__) || defined(__clang__)
    total = __atomic_load_n(&uk_jni_last_reject_seq,
                            __ATOMIC_RELAXED);
#else
    total = uk_jni_last_reject_seq;
#endif
    retained = total < UK_JNI_REJECT_HISTORY_MAX
             ? total : UK_JNI_REJECT_HISTORY_MAX;
    if (cap) buf[0] = 0;
    for (s = total - retained + 1; s <= total; s++) {
        int slot = (s - 1) % UK_JNI_REJECT_HISTORY_MAX;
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
        n = snprintf(ent, sizeof(ent), "%s%d:%s:%s:%d:%d",
                     used ? ";" : "", s, uk_jni_op_name(eop),
                     uk_jni_reject_reason_name(ereason),
                     elocked, elifecycle);
        if (n < 0 || (size_t)n >= sizeof(ent)) break;
        if (used + (size_t)n + 1 > cap) break;
        memcpy(buf + used, ent, (size_t)n + 1);
        used += (size_t)n;
    }
    return retained;
}
/* phase13: 按 op 分账格式化 "op:总数(重入/卸载);..." 按
 * enum 序只列非零 op, 返回已知 op 拒绝总数 (与 unknown
 * 相加应等于 last_reject_seq, 并发读面为诊断快照不冒充
 * 事务一致)。buf 恒 NUL 结尾 (cap>0), 放不下整条即停
 * 不截半条; 总数恒全量累计不随缓冲截断。 */
static int uk_jni_reject_by_op_format(char *buf, size_t cap) {
    int i, total = 0, full = 0;
    size_t used = 0;
    if (cap) buf[0] = 0;
    for (i = 0; i < UK_JNI_REJECT_OP_SLOTS; i++) {
        int n_op, n_re, n_un, n;
        char ent[96];
#if defined(__GNUC__) || defined(__clang__)
        n_op = __atomic_load_n(&uk_jni_reject_by_op[i],
                               __ATOMIC_RELAXED);
        n_re = __atomic_load_n(&uk_jni_reject_by_op_reason[i][0],
                               __ATOMIC_RELAXED);
        n_un = __atomic_load_n(&uk_jni_reject_by_op_reason[i][1],
                               __ATOMIC_RELAXED);
#else
        n_op = uk_jni_reject_by_op[i];
        n_re = uk_jni_reject_by_op_reason[i][0];
        n_un = uk_jni_reject_by_op_reason[i][1];
#endif
        total += n_op;
        if (!n_op || full) continue;
        n = snprintf(ent, sizeof(ent), "%s%s:%d(%d/%d)",
                     used ? ";" : "", uk_jni_op_name(i),
                     n_op, n_re, n_un);
        if (n < 0 || (size_t)n >= sizeof(ent)) { full = 1; continue; }
        /* 放不下停追加但继续全量计数, 总数不随缓冲截断 */
        if (used + (size_t)n + 1 > cap) { full = 1; continue; }
        memcpy(buf + used, ent, (size_t)n + 1);
        used += (size_t)n;
    }
    return total;
}

/* phase14: 时间窗格式化
 * "1s=N;10s=N;60s=N;retained=R;dropped=D;last_age_ms=A",
 * 返回 retained (环内有效条数, <=256)。年龄 = now - 条目
 * 时刻, 负年龄 (时钟面异常/未来戳) 不入窗; last_age_ms
 * 无记录回 -1。now_ms 由调用方给 (machineCaps 传单调
 * 时钟, 门禁传钉版时刻), 本函数不自取时钟便于对拍。
 * buf 恒 NUL 结尾 (cap>0), 放不下整串回 retained 且
 * buf 清空不截半串。 */
static int uk_jni_reject_window_format(char *buf, size_t cap,
                                       long long now_ms) {
    int total, retained = 0, s, w1 = 0, w10 = 0, w60 = 0, n;
    long long last_ms;
#if defined(__GNUC__) || defined(__clang__)
    total = __atomic_load_n(&uk_jni_last_reject_seq,
                            __ATOMIC_RELAXED);
    last_ms = __atomic_load_n(&uk_jni_last_reject_ms,
                              __ATOMIC_RELAXED);
#else
    total = uk_jni_last_reject_seq;
    last_ms = uk_jni_last_reject_ms;
#endif
    for (s = total - UK_JNI_REJECT_TIME_RING + 1; s <= total; s++) {
        int slot; long long tms, age;
        if (s < 1) continue;
        slot = (s - 1) % UK_JNI_REJECT_TIME_RING;
#if defined(__GNUC__) || defined(__clang__)
        if (__atomic_load_n(&uk_jni_reject_time_seq[slot],
                            __ATOMIC_ACQUIRE) != s)
            continue;
        tms = __atomic_load_n(&uk_jni_reject_time_ms[slot],
                              __ATOMIC_RELAXED);
        if (__atomic_load_n(&uk_jni_reject_time_seq[slot],
                            __ATOMIC_ACQUIRE) != s)
            continue;
#else
        if (uk_jni_reject_time_seq[slot] != s) continue;
        tms = uk_jni_reject_time_ms[slot];
#endif
        retained++;
        age = now_ms - tms;
        if (age < 0) continue;
        if (age < 1000) w1++;
        if (age < 10000) w10++;
        if (age < 60000) w60++;
    }
    if (cap) buf[0] = 0;
    n = snprintf(buf, cap,
                 "1s=%d;10s=%d;60s=%d;retained=%d;dropped=%d;"
                 "last_age_ms=%lld",
                 w1, w10, w60, retained,
                 total > retained ? total - retained : 0,
                 total > 0 && last_ms > 0 && now_ms >= last_ms
                     ? now_ms - last_ms : -1LL);
    if (n < 0 || (size_t)n >= cap) { if (cap) buf[0] = 0; }
    return retained;
}

/* phase15: 逐 op 时间窗格式化
 * "op:retained(1s/10s/60s);..." 按 enum 序只列 retained
 * 非零 op, 越界 op 汇总 unknown 列末尾不冒充某 op; 返回
 * retained 总数 (<=256, 与总量窗 retained 同口径)。未来
 * 戳 retained 计但不入窗。buf 恒 NUL 结尾 (cap>0), 放不
 * 下整条即停不截半条, 返回值恒全量不随缓冲截断。 */
static int uk_jni_reject_window_by_op_format(char *buf, size_t cap,
                                             long long now_ms) {
    int total, retained = 0, s, i, full = 0;
    int cnt[UK_JNI_REJECT_OP_SLOTS + 1];
    int w1[UK_JNI_REJECT_OP_SLOTS + 1];
    int w10[UK_JNI_REJECT_OP_SLOTS + 1];
    int w60[UK_JNI_REJECT_OP_SLOTS + 1];
    size_t used = 0;
    memset(cnt, 0, sizeof(cnt)); memset(w1, 0, sizeof(w1));
    memset(w10, 0, sizeof(w10)); memset(w60, 0, sizeof(w60));
#if defined(__GNUC__) || defined(__clang__)
    total = __atomic_load_n(&uk_jni_last_reject_seq,
                            __ATOMIC_RELAXED);
#else
    total = uk_jni_last_reject_seq;
#endif
    for (s = total - UK_JNI_REJECT_TIME_RING + 1; s <= total; s++) {
        int slot, eop, idx; long long tms, age;
        if (s < 1) continue;
        slot = (s - 1) % UK_JNI_REJECT_TIME_RING;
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
        if (age < 1000) w1[idx]++;
        if (age < 10000) w10[idx]++;
        if (age < 60000) w60[idx]++;
    }
    if (cap) buf[0] = 0;
    for (i = 0; i <= UK_JNI_REJECT_OP_SLOTS; i++) {
        int n; char ent[96];
        if (!cnt[i] || full) continue;
        n = snprintf(ent, sizeof(ent), "%s%s:%d(%d/%d/%d)",
                     used ? ";" : "",
                     i < UK_JNI_REJECT_OP_SLOTS
                         ? uk_jni_op_name(i) : "unknown",
                     cnt[i], w1[i], w10[i], w60[i]);
        if (n < 0 || (size_t)n >= sizeof(ent)) { full = 1; continue; }
        if (used + (size_t)n + 1 > cap) { full = 1; continue; }
        memcpy(buf + used, ent, (size_t)n + 1);
        used += (size_t)n;
    }
    return retained;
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
    if (uk_jni_locked_depth > 0 || uk_jni_lifecycle_depth > 0) {
#if defined(__GNUC__) || defined(__clang__)
        __atomic_add_fetch(&uk_jni_dispatch_rejected_reentrant, 1,
                           __ATOMIC_RELAXED);
#else
        uk_jni_dispatch_rejected_reentrant++;
#endif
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
    char csbuf[640];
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
    int ec = 0, rc = 0, grc; char err[512], why[512];
    FILE *tf = NULL; jbuf o; uk_hw_chan_stats st; uint64_t t0 = 0;
    memset(&k, 0, sizeof(k)); memset(&img, 0, sizeof(img)); memset(&cf, 0, sizeof(cf));
    memset(&o, 0, sizeof(o)); err[0] = 0;
    uk_hw_chan_stats_reset(&st, UK_CHAN_INTERP);  /* FIX4 */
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
        t0 = uk_chan_now_ns();
        rc = uk_arm64_run(&cf, &steps, &ec, err, sizeof(err));
        st.interp_insns = steps; st.interp_ns = uk_chan_elapsed_ns(t0);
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
static jstring jni_profiles_locked(JNIEnv *env) {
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
    jb_cstr(&o, "err", "", 0); jb_put(&o, "}", 1);
    free(t.p);
    return jb_return(env, &o);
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
static jstring jni_machine_caps_locked(JNIEnv *env) {
    uk_hw_cpu_caps caps; jbuf o; uint64_t bad = 0;
    memset(&o, 0, sizeof(o));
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
    jb_fmt(&o, "\"jni_register_status\":%d,", uk_jni_register_status);
    jb_num(&o, "jni_register_source",
           (unsigned long long)uk_jni_register_class_source, 1);
    jb_num(&o, "jni_register_count",
           (unsigned long long)uk_jni_register_count, 1);
    jb_cstr(&o, "jni_register_class", uk_jni_register_class, 1);
    /* phase4: attempted/failed/skipped/version/classes 同账本回传 */
    jb_num(&o, "jni_register_attempted",
           (unsigned long long)uk_jni_register_attempted, 1);
    jb_num(&o, "jni_register_failed",
           (unsigned long long)uk_jni_register_failed, 1);
    jb_num(&o, "jni_register_skipped",
           (unsigned long long)uk_jni_register_skipped, 1);
    jb_num(&o, "jni_register_version",
           (unsigned long long)uk_jni_register_version, 1);
    jb_cstr(&o, "jni_register_classes", uk_jni_register_classes, 1);
    /* phase5: classes 截断计数同账本回传 */
    jb_num(&o, "jni_register_classes_truncated",
           (unsigned long long)uk_jni_register_classes_truncated, 1);
    /* phase6: 卸载生命周期账本同回传 */
    jb_num(&o, "jni_unload_count",
           (unsigned long long)uk_jni_unload_count, 1);
    jb_num(&o, "jni_last_unregistered",
           (unsigned long long)uk_jni_last_unregistered, 1);
    jb_num(&o, "jni_unregister_failed",
           (unsigned long long)uk_jni_unregister_failed, 1);
    jb_num(&o, "jni_retained_failed",
           (unsigned long long)uk_jni_retained_failed, 1);
    /* phase7: 设备宿主卸载释放账本同回传 */
    jb_num(&o, "jni_host_released",
           (unsigned long long)uk_jni_host_released, 1);
    jb_num(&o, "jni_host_release_failed",
           (unsigned long long)uk_jni_host_release_failed, 1);
    /* phase8: 生命周期并发账本同回传 */
    jb_num(&o, "jni_unload_waits",
           (unsigned long long)uk_jni_unload_waits, 1);
    jb_num(&o, "jni_dispatch_rejected_unloading",
           (unsigned long long)uk_jni_dispatch_rejected_unloading, 1);
    /* phase9: 同线程重入拒绝账本同回传 */
    jb_num(&o, "jni_dispatch_rejected_reentrant",
           (unsigned long long)uk_jni_dispatch_rejected_reentrant, 1);
    /* phase10: 拒绝抛异常账本同回传 */
    jb_num(&o, "jni_dispatch_rejected_thrown",
           (unsigned long long)uk_jni_dispatch_rejected_thrown, 1);
    jb_num(&o, "jni_dispatch_rejected_throw_failed",
           (unsigned long long)uk_jni_dispatch_rejected_throw_failed, 1);
    /* phase11: 最近一次分发拒绝诊断记录同回传 */
    jb_cstr(&o, "jni_last_reject_op",
            uk_jni_op_name(uk_jni_last_reject_op), 1);
    jb_cstr(&o, "jni_last_reject_reason",
            uk_jni_reject_reason_name(uk_jni_last_reject_reason), 1);
    jb_num(&o, "jni_last_reject_seq",
           (unsigned long long)uk_jni_last_reject_seq, 1);
    jb_num(&o, "jni_last_reject_locked_depth",
           (unsigned long long)uk_jni_last_reject_locked_depth, 1);
    jb_num(&o, "jni_last_reject_lifecycle_depth",
           (unsigned long long)uk_jni_last_reject_lifecycle_depth, 1);
    /* phase12: 拒绝历史环 (最近 16 条) 同回传, dropped 为
     * 被环覆盖的旧条数, 不冒充全历史 */
    { char hist[1088];
      int retained = uk_jni_reject_history_format(hist,
                                                  sizeof(hist));
      int total = uk_jni_last_reject_seq;
      jb_cstr(&o, "jni_reject_history", hist, 1);
      jb_num(&o, "jni_reject_history_count",
             (unsigned long long)retained, 1);
      jb_num(&o, "jni_reject_history_dropped",
             (unsigned long long)(total > retained
                                  ? total - retained : 0), 1); }
    /* phase13: 拒绝按 op 分账 (永不绕环) 同回传, unknown
     * 为越界 op 防御账, 与 by_op_total 相加对 last seq */
    { char byop[640];
      int byop_total = uk_jni_reject_by_op_format(byop,
                                                  sizeof(byop));
      jb_cstr(&o, "jni_reject_by_op", byop, 1);
      jb_num(&o, "jni_reject_by_op_total",
             (unsigned long long)byop_total, 1);
      jb_num(&o, "jni_reject_unknown_op",
             (unsigned long long)uk_jni_reject_unknown_op, 1); }
    /* phase14: 拒绝时间窗 (1s/10s/60s + retained/dropped)
     * 同回传, first/last 为单调毫秒原值 (无记录 0) */
    { char win[160];
      int win_retained = uk_jni_reject_window_format(
          win, sizeof(win), uk_jni_now_ms());
      jb_cstr(&o, "jni_reject_window", win, 1);
      jb_num(&o, "jni_reject_window_retained",
             (unsigned long long)win_retained, 1);
      jb_num(&o, "jni_first_reject_ms",
             (unsigned long long)uk_jni_first_reject_ms, 1);
      jb_num(&o, "jni_last_reject_ms",
             (unsigned long long)uk_jni_last_reject_ms, 1); }
    /* phase15: 逐 op 时间窗同回传 (retained(1s/10s/60s)) */
    { char winop[1024];
      uk_jni_reject_window_by_op_format(winop, sizeof(winop),
                                        uk_jni_now_ms());
      jb_cstr(&o, "jni_reject_window_by_op", winop, 1); }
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
JNIEXPORT jstring JNICALL
Java_org_ukernel_UkBridge_machineCaps(JNIEnv *env, jclass cls) {
    struct uk_jni_args a; (void)cls; memset(&a, 0, sizeof(a));
    return uk_jni_dispatch(env, UK_JNI_OP_MACHINE_CAPS, &a);
}

/* ---------------- native: findingExport (phase21 SELinux 机制) ----
 * FINDING 环宿主导出面: 最近一次 guest 运行的 would-deny 登记快照
 * (g_finding_snapshot, 与 CLI --finding-export 同源)。只登记不拒绝,
 * guest 不可读; 无 FINDING 时 finding_export 为空串如实。 */
static jstring jni_finding_export_locked(JNIEnv *env) {
    jbuf o; memset(&o, 0, sizeof(o));
    jb_put(&o, "{", 1); jb_bool(&o, "ok", 1, 1);
    jb_str(&o, "finding_export", g_finding_snapshot,
           g_finding_snapshot_len, 1);
    { static char inst[140000]; size_t in =   /* phase23: 8 槽 x 16KiB */
          uk_finding_snap_export_all(&g_finding_snaps, inst, sizeof(inst));
      jb_str(&o, "finding_instances", inst,
             in < sizeof(inst) ? in : sizeof(inst) - 1, 1);
      jb_num(&o, "finding_instance_count",
             uk_finding_snap_count(&g_finding_snaps), 1); }
    jb_cstr(&o, "selinux", "allow-only", 1);
    jb_cstr(&o, "err", "", 0); jb_put(&o, "}", 1);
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
                                              jint limit, jlong filter) {
    jbuf o; memset(&o, 0, sizeof(o));
    if (offset < 0 || limit < 0)
        return jb_err(env, "finding page offset/limit negative");
    jb_put(&o, "{", 1); jb_bool(&o, "ok", 1, 1);
    { static char inst[140000]; size_t in =
          uk_finding_snap_export_page(&g_finding_snaps,
              (uint32_t)offset, (uint32_t)limit,
              filter > 0, (uint64_t)filter,
              inst, sizeof(inst));
      jb_str(&o, "finding_instances_page", inst,
             in < sizeof(inst) ? in : sizeof(inst) - 1, 1);
      jb_num(&o, "finding_instance_count",
             uk_finding_snap_count(&g_finding_snaps), 1); }
    jb_num(&o, "offset", (unsigned long long)offset, 1);
    jb_num(&o, "limit", (unsigned long long)limit, 1);
    jb_fmt(&o, "\"filter_id\":%lld,", (long long)filter);
    jb_cstr(&o, "selinux", "allow-only", 1);
    jb_cstr(&o, "err", "", 0); jb_put(&o, "}", 1);
    return jb_return(env, &o);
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
 * 句柄所有权归 app 层); api=0 查询当前注册态; api=-1 注销
 * 执行器; api=4 执行一帧 draw+compute+present (phase13,
 * surface 目标面 0=离屏)。无驱动创建失败如实 ok=false+err 负 errno, 软件档
 * 参数照常回填不冒充。真机未验证不宣称直调/上屏成功。 */
static uk_gpu_executor_ctx *g_gpu_executor;
/* MACHINE-DIRECT phase13: JNI 面真驱动一帧 draw+compute+present。
 * 临时 vgpu 经执行器一步注册 (无执行器软件档): set_mode ->
 * DRAW_TRI + COMPUTE_MATMUL16 同批 submit -> present (有执行器
 * 走 present_frame 登记面, 无执行器离屏 present rc=1)。完成
 * 证据经 phase8 记账点入 phase6 单一账本: 宿主回调真完成且
 * is_real 才 passthrough, 软件/离屏 simulate, 失败不记账。
 * compute 结果回读校验 (C[0]=1/C[17]=2), 不冒充已执行。
 * 返回 0 或负 errno; present_rc/frame_seq/compute_ok 出参。 */
static int jni_gpu_exec_frame(jlong surface, int *present_rc,
                              uint64_t *frame_seq, int *compute_ok) {
    uk_vgpu *v; uk_vgpu_mode mode; int client, rc;
    int ov, oa, ob, oc; uint64_t fence = 0;
    float verts[18] = { -0.5f, -0.5f, 1, 0, 0, 1,
                         0.5f, -0.5f, 0, 1, 0, 1,
                         0.0f,  0.5f, 0, 0, 1, 1 };
    float A[256], B[256], C[256]; int i;
    uk_vgpu_job jobs[2];
    *present_rc = -UK_HW_EINVAL; *frame_seq = 0; *compute_ok = 0;
    if (g_gpu_executor)
        uk_gpu_executor_set_surface(g_gpu_executor,
                                    (uint64_t)surface);
    v = uk_gpu_executor_create_vgpu(g_gpu_executor, 0);
    if (!v) return -UK_HW_ENOMEM;
    client = uk_vgpu_client_open(v, 0);
    if (client < 0) { uk_vgpu_destroy(v); return client; }
    if (!uk_vgpu_modes(v, &mode, 1)) {
        uk_vgpu_destroy(v); return -UK_HW_ENODEV;
    }
    rc = uk_vgpu_set_mode(v, &mode);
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
    if (g_gpu_executor)
        *present_rc = uk_gpu_executor_present_frame(
            g_gpu_executor, v, uk_chan_now_ns(), NULL, frame_seq);
    else
        *present_rc = uk_vgpu_present(v, 0, frame_seq);
    uk_vgpu_destroy(v);
    return *present_rc < 0 ? *present_rc : 0;
}
static jstring jni_gpu_executor_locked(JNIEnv *env, jint api,
                                       jlong surface) {
    jbuf o; uk_gpu_probe_result probe; int err = 0;
    uint32_t vendor = 0, device = 0, backend;
    uint64_t feats = 0; char name[128];
    uk_gpu_executor_stats st;
    int exec_present_rc = 0, exec_compute_ok = 0;
    uint64_t exec_frame_seq = 0;
    memset(&o, 0, sizeof(o)); memset(&probe, 0, sizeof(probe));
    /* MACHINE-DIRECT phase12: JNI 执行器自建 vgpu 的 present/
     * draw/compute 完成证据 (phase8 记账点) 同入 phase6 单一
     * 账本 (旧面登记只在 guest 1067 声明路径, JNI 先行注册
     * 时执行不可见)。注册/查询本身不执行、不记账; 注销
     * 执行器不撤销本轮账本。 */
    uk_vgpu_set_route_note(uk_route_note_executed);
    if (api == -1) {
        uk_gpu_executor_destroy(g_gpu_executor);
        g_gpu_executor = NULL;
    } else if (api == UK_GPU_API_VULKAN || api == UK_GPU_API_GLES) {
        uk_gpu_executor_ctx *x =
            uk_gpu_executor_create((uint32_t)api, &err, &probe);
        if (x) {
            uk_gpu_executor_destroy(g_gpu_executor);
            g_gpu_executor = x;
            uk_gpu_executor_set_surface(x, (uint64_t)surface);
        }
        /* 创建失败保留旧注册态, err 如实报告 */
    } else if (api == 4) {
        /* MACHINE-DIRECT phase13: 执行一帧 draw+compute+present,
         * surface 为目标 ANativeWindow (0=离屏, 不假装上屏)。 */
        err = jni_gpu_exec_frame(surface, &exec_present_rc,
                                 &exec_frame_seq, &exec_compute_ok);
    } else if (api != 0) {
        err = -UK_HW_EINVAL;
    } else if (g_gpu_executor) {
        uk_gpu_executor_set_surface(g_gpu_executor, (uint64_t)surface);
    }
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
    jb_cstr(&o, "err", err ? "executor create failed (absent honest)"
                            : "", 0);
    jb_put(&o, "}", 1);
    return jb_return(env, &o);
}
JNIEXPORT jstring JNICALL
Java_org_ukernel_UkBridge_gpuExecutor(JNIEnv *env, jclass cls,
                                      jint api, jlong surface) {
    struct uk_jni_args a; (void)cls; memset(&a, 0, sizeof(a));
    a.api = api; a.surface = surface;
    return uk_jni_dispatch(env, UK_JNI_OP_GPU_EXECUTOR, &a);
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
    jresp = (jstring)cj_CallObjectMethod(env, host_ref, host_mid, jreq);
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
    static const char *dev_names[UK_DV_NDEV] = {
        "fingerprint", "identity", "mobile", "child", "mic",
        "location", "wifi", "audio_out"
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
 * machineCaps 回传, 此处为定义)。上限 34 = 两轮满额
 * OnLoad (16 env + 编译期兜底) 未卸载直接重载的保留面;
 * 超限/全局引用失败计 retained_failed, 注册本身仍成功。 */
static jobject uk_jni_registered_refs[34];
static int uk_jni_registered_ref_count;
static int uk_jni_unload_count;
static int uk_jni_last_unregistered;
static int uk_jni_unregister_failed;
static int uk_jni_retained_failed;
/* phase7: 设备宿主卸载释放账本定义 (前置声明在 uk_jvm 处) */
static int uk_jni_host_released;
static int uk_jni_host_release_failed;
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
static int uk_jni_unloading;
static int uk_jni_unload_waits;
static int uk_jni_dispatch_rejected_unloading;
/* phase9: 同线程重入拒绝账本定义 (前置声明在 uk_jvm 处) */
static int uk_jni_dispatch_rejected_reentrant;
static int uk_jni_dispatch_begin(void) {
    pthread_mutex_lock(&uk_jni_lifecycle_lock);
    if (uk_jni_unloading) {
        uk_jni_dispatch_rejected_unloading++;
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
static JavaVM *uk_jni_vm_snapshot(void) {
    JavaVM *vm;
    pthread_mutex_lock(&uk_jni_lifecycle_lock);
    vm = uk_jvm;
    pthread_mutex_unlock(&uk_jni_lifecycle_lock);
    return vm;
}
static void uk_jni_retain_registered(JNIEnv *env, jclass cls) {
    jobject gref = NULL;
    if (uk_jni_registered_ref_count >=
        (int)(sizeof(uk_jni_registered_refs) /
              sizeof(uk_jni_registered_refs[0]))) {
        uk_jni_retained_failed++;
        return;
    }
    if ((*env)->NewGlobalRef)
        gref = (*env)->NewGlobalRef(env, (jobject)cls);
    if (!gref) {
        /* 保留失败不连带注册成功, pending 异常清掉不毒化
         * loadLibrary; 卸载时该类无从注销如实计数。 */
        uk_jni_retained_failed++;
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
 * 不与注销/释放交叉。 */
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    jint ver;
    pthread_mutex_lock(&uk_jni_lifecycle_lock);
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
    uk_jni_unloading = 1;
    if (uk_jni_inflight > 0) {
        uk_jni_unload_waits++;
        while (uk_jni_inflight > 0)
            pthread_cond_wait(&uk_jni_inflight_cond,
                              &uk_jni_lifecycle_lock);
    }
    uk_jni_unload_count++;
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
                uk_jni_unregister_failed++;
            if ((*env)->ExceptionClear) (*env)->ExceptionClear(env);
            if ((*env)->DeleteGlobalRef)
                (*env)->DeleteGlobalRef(env, (jobject)cls);
            if ((*env)->ExceptionClear) (*env)->ExceptionClear(env);
            uk_jni_registered_refs[i] = NULL;
        }
    } else if (uk_jni_registered_ref_count > 0) {
        /* 取不到 env: 保留引用无从注销/释放, 如实计失败
         * 不冒充已注销; 引用表仍清防重载误用陈旧引用。 */
        uk_jni_unregister_failed += uk_jni_registered_ref_count;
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
            uk_jni_host_released++;
        } else {
            uk_jni_host_release_failed++;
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
    uk_jni_unloading = 0;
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
    unsigned saved_count = cj_local_count, saved_viol = cj_violations;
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
           cj_violations - saved_viol, fails);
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
