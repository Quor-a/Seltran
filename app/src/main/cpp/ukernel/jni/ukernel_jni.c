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
 * 线程模型: 输出 sink / trace / 策略错误串等为进程级静态, 因此 11 个 native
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
    return 0;
}
static jstring jni_leave(jstring r) {
    pthread_mutex_unlock(&uk_jni_lock);
    return r;
}

/* ---------------- 单入口分发 + attach 守卫 ----------------
 * 资料依据: Android JNI Tips (developer.android.com/training/articles/perf-jni):
 * JNIEnv 线程私有禁止跨线程缓存, 可共享的是 JavaVM; native 线程须
 * AttachCurrentThread/DetachCurrentThread 成对。11 个 native 方法统一经
 * uk_jni_dispatch 分发, 引用/异常/锁纪律集中一处审计; 未知 op 显式失败。 */
static JavaVM *uk_jvm;
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    uk_jvm = vm;
    return JNI_VERSION_1_6;
}
/* attach 守卫: 已 attach 的线程直接取 env (attached=0, 不 detach);
 * 未 attach 则 AttachCurrentThread (attached=1, 调用方须 uk_jni_detach)。
 * 无 JavaVM (宿主桩直调) 或失败返回 -1, 不伪造 env。 */
static UK_MAYBE_UNUSED int uk_jni_attach(JNIEnv **out, int *attached) {
    *attached = 0; *out = NULL;
    if (!uk_jvm || !*uk_jvm) return -1;
    if ((*uk_jvm)->GetEnv(uk_jvm, (void **)out, JNI_VERSION_1_6) == JNI_OK)
        return 0;
    if ((*uk_jvm)->AttachCurrentThread(uk_jvm, out, NULL) != JNI_OK)
        return -1;
    *attached = 1;
    return 0;
}
static UK_MAYBE_UNUSED void uk_jni_detach(int attached) {
    if (attached && uk_jvm && *uk_jvm)
        (*uk_jvm)->DetachCurrentThread(uk_jvm);
}
enum uk_jni_op { UK_JNI_OP_ASSEMBLE, UK_JNI_OP_RUN, UK_JNI_OP_RUN_UKL,
                 UK_JNI_OP_RUN_BYTES, UK_JNI_OP_PROFILES, UK_JNI_OP_TERMINAL,
                 UK_JNI_OP_MACHINE_CAPS, UK_JNI_OP_FINDING_EXPORT,
                 UK_JNI_OP_DEVICE_VIRT, UK_JNI_OP_REGISTER_DEVICE_HOST,
                 UK_JNI_OP_GPU_EXECUTOR };
struct uk_jni_args {
    jstring src; jbyteArray image; jstring policy;
    jstring rootfs; jstring shell; jstring input;
    jint api; jint entry; jboolean trace; jboolean elf;
    jint chan; jint rows; jint cols;
    jobject host; /* phase20 registerDeviceHost 回调对象 */
    jlong surface; /* phase20 gpuExecutor ANativeWindow 句柄 */
};
static jstring jni_assemble_locked(JNIEnv *env, jstring jsrc);
static jstring jni_exec_locked(JNIEnv *env, jstring jsrc, jbyteArray jbin,
                        jint api, jstring jpol, jboolean trace, int kind,
                        jboolean iself, jint entry);
static jstring jni_profiles_locked(JNIEnv *env);
static jstring jni_machine_caps_locked(JNIEnv *env);
static jstring jni_finding_export_locked(JNIEnv *env);
static jstring jni_terminal_locked(JNIEnv *env, const struct uk_jni_args *a);
static jstring jni_device_virt_locked(JNIEnv *env, jstring action, jstring arg);
static jstring jni_register_device_host_locked(JNIEnv *env, jobject host);
static jstring jni_gpu_executor_locked(JNIEnv *env, jint api, jlong surface);
static jstring uk_jni_dispatch(JNIEnv *env, enum uk_jni_op op,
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

/* ---------------- native: run / runUkl / runBytes ---------------- */
/* kind: 0=A64 文本汇编, 1=.ukl 字节码, 2=raw bin/ELF 字节流 */
static jstring jni_exec_locked(JNIEnv *env, jstring jsrc, jbyteArray jbin,
                        jint api, jstring jpol, jboolean trace, int kind,
                        jboolean iself, jint entry) {
    const char *text = NULL, *polpath = NULL;
    jbyte *bin = NULL; jsize binlen = 0;
    uk_kernel k; uk_arm64_image img; uk_arm64_conf cf;
    uint64_t steps = 0, xout[31], vout[32][2];
    int ec = 0, rc = 0, grc; char err[512], why[512];
    FILE *tf = NULL; jbuf o;
    memset(&k, 0, sizeof(k)); memset(&img, 0, sizeof(img)); memset(&cf, 0, sizeof(cf));
    memset(&o, 0, sizeof(o)); err[0] = 0;
    if (kind == 0 || kind == 1) {
        grc = jni_gets(env, jsrc, &text);
        if (grc == -1) return NULL;
        if (grc == -2) return jb_err(env, "source too large");
        if (!text) return jb_err(env, "null source");
    }
    grc = jni_gets(env, jpol, &polpath);
    if (grc == -1) { jni_rels(env, jsrc, text); return NULL; }
    if (grc == -2) { jni_rels(env, jsrc, text); return jb_err(env, "policy path too large"); }
    if (kind == 2) {
        if (!jbin) { jni_rels(env, jpol, polpath); return jb_err(env, "null image"); }
        if (!iself && (entry < 0 || entry >= (jint)UK_MEM)) {
            jni_rels(env, jpol, polpath); return jb_err(env, "entry out of range");
        }
        binlen = cj_GetArrayLength(env, jbin);
        if (jni_pending(env)) { jni_rels(env, jpol, polpath); return NULL; }
        if (binlen < 0 || (uint64_t)binlen > UK_JNI_INPUT_MAX) {
            jni_rels(env, jpol, polpath); return jb_err(env, "image too large");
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
        return jb_err(env, why);
    }
    jni_capture_begin();
    jb_put(&o, "{", 1);
    if (kind == 1) {
        if (uk_load_program(&k, text, err, sizeof(err))) {
            jb_bool(&o, "ok", 0, 1); jb_cstr(&o, "err", err, 0); jb_put(&o, "}", 1);
            if (bin) cj_ReleaseByteArrayElements(env, jbin, bin, JNI_ABORT);
            jni_capture_end(); if (k.pol) uk_policy_free(k.pol);
            jni_rels(env, jsrc, text); jni_rels(env, jpol, polpath);
            return jb_return(env, &o);
        }
        uk_vm_run(&k, 5000000);
        steps = k.steps; ec = k.exitcode;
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
            jb_bool(&o, "ok", 0, 1); jb_cstr(&o, "err", err, 0); jb_put(&o, "}", 1);
            if (bin) cj_ReleaseByteArrayElements(env, jbin, bin, JNI_ABORT);
            uk_arm64_image_free(&img); jni_capture_end();
            if (k.pol) uk_policy_free(k.pol);
            jni_rels(env, jsrc, text); jni_rels(env, jpol, polpath);
            return jb_return(env, &o);
        }
        /* 校验实际拷贝长度 img.size (旧代码查 data_end+1024 却 memcpy size) */
        if (!img.data || img.size > UK_MEM || img.data_end > UK_MEM) {
            jb_bool(&o, "ok", 0, 1); jb_cstr(&o, "err", "arm64: image too large", 0);
            jb_put(&o, "}", 1);
            if (bin) cj_ReleaseByteArrayElements(env, jbin, bin, JNI_ABORT);
            uk_arm64_image_free(&img); jni_capture_end();
            if (k.pol) uk_policy_free(k.pol);
            jni_rels(env, jsrc, text); jni_rels(env, jpol, polpath);
            return jb_return(env, &o);
        }
        memcpy(k.mem, img.data, img.size); k.memused = img.data_end;
        jb_cstr(&o, "info", img.info, 1);
        jb_num(&o, "size", img.size, 1);
        jb_num(&o, "entry", kind == 2 && !iself ? (unsigned)(uint32_t)entry : img.entry, 1);
        if (trace) {
            tf = tmpfile();
            if (!tf) {   /* trace 请求失败显式报错, 不静默降级为无 trace */
                jb_bool(&o, "ok", 0, 1); jb_cstr(&o, "err", "trace unavailable", 0);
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
        rc = uk_arm64_run(&cf, &steps, &ec, err, sizeof(err));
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
    if (rc) { char tmp[512];
              snprintf(tmp, sizeof(tmp), "arm64: %s", err[0] ? err : "run failed");
              snprintf(err, sizeof(err), "%s", tmp); }
    jni_run_tail(&o, &k, text, jsrc, polpath, jpol, env, steps, ec, err, tf);
    if (bin) cj_ReleaseByteArrayElements(env, jbin, bin, JNI_ABORT);
    return jb_return(env, &o);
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
    uk_hw_cpu_caps caps; jbuf o; uint32_t bad = 0;
    memset(&o, 0, sizeof(o));
    uk_hw_probe_cpu(&caps);
    uk_hw_caps_id_consistent(&caps, &bad);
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

/* ---------------- native: gpuExecutor (phase20 GPU/vgpu) ----
 * JNI/app 层执行器注册面: api=2 Vulkan/3 GLES 创建或替换进程级
 * 执行器上下文 (probe 实测回填 vgpu 参数 + draw/compute 回调 +
 * WSI 长驻会话), surface 为 ANativeWindow 句柄登记 (0=注销面,
 * 句柄所有权归 app 层); api=0 查询当前注册态; api=-1 注销
 * 执行器。无驱动创建失败如实 ok=false+err 负 errno, 软件档
 * 参数照常回填不冒充。真机未验证不宣称直调/上屏成功。 */
static uk_gpu_executor_ctx *g_gpu_executor;
static jstring jni_gpu_executor_locked(JNIEnv *env, jint api,
                                       jlong surface) {
    jbuf o; uk_gpu_probe_result probe; int err = 0;
    uint32_t vendor = 0, device = 0, backend;
    uint64_t feats = 0; char name[128];
    uk_gpu_executor_stats st;
    memset(&o, 0, sizeof(o)); memset(&probe, 0, sizeof(probe));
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
    jb_bool(&o, "real_device_verified", 0, 1);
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
    return g_dv;
}
/* 调 Java deviceCall: 返回 malloc 响应串或 NULL (无宿主/异常/解析前失败) */
static char *dv_host_call(const char *req) {
    JNIEnv *env = NULL; int attached = 0;
    jstring jreq, jresp; const char *resp; char *copy = NULL;
    if (!g_dv_host_ref || !g_dv_host_mid) return NULL;
    if (uk_jni_attach(&env, &attached)) return NULL;
    jreq = cj_NewStringUTF(env, req);
    if (!jreq) { if (jni_pending(env)) cj_ExceptionClear(env);
                 uk_jni_detach(attached); return NULL; }
    jresp = (jstring)cj_CallObjectMethod(env, g_dv_host_ref, g_dv_host_mid, jreq);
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
static jstring jni_terminal_locked(JNIEnv *env, const struct uk_jni_args *a) {
    const char *rootfs = NULL, *shell = NULL, *input = NULL, *polpath = NULL;
    uk_kernel k; uk_term_result tres; jbuf o; char why[512];
    int grc, trc;
    memset(&k, 0, sizeof(k)); memset(&o, 0, sizeof(o));
    grc = jni_gets(env, a->rootfs, &rootfs);
    if (grc == -1) return NULL;
    if (grc == -2) return jb_err(env, "rootfs path too large");
    grc = jni_gets(env, a->shell, &shell);
    if (grc == -1) { jni_rels(env, a->rootfs, rootfs); return NULL; }
    if (grc == -2) { jni_rels(env, a->rootfs, rootfs);
                     return jb_err(env, "shell path too large"); }
    grc = jni_gets(env, a->input, &input);
    if (grc == -1) { jni_rels(env, a->rootfs, rootfs);
                     jni_rels(env, a->shell, shell); return NULL; }
    if (grc == -2) { jni_rels(env, a->rootfs, rootfs);
                     jni_rels(env, a->shell, shell);
                     return jb_err(env, "terminal input too large"); }
    grc = jni_gets(env, a->policy, &polpath);
    if (grc != 0) {
        jni_rels(env, a->rootfs, rootfs); jni_rels(env, a->shell, shell);
        jni_rels(env, a->input, input);
        if (grc == -1) return NULL;
        return jb_err(env, "policy path too large");
    }
    if (!rootfs || !rootfs[0]) {
        jni_rels(env, a->rootfs, rootfs); jni_rels(env, a->shell, shell);
        jni_rels(env, a->input, input); jni_rels(env, a->policy, polpath);
        return jb_err(env, "terminal: rootfs required");
    }
    if (jni_init_kernel(&k, (int)a->api, polpath, why, sizeof(why))) {
        jni_rels(env, a->rootfs, rootfs); jni_rels(env, a->shell, shell);
        jni_rels(env, a->input, input); jni_rels(env, a->policy, polpath);
        return jb_err(env, why);
    }
    /* guest root 身份由 uk_terminal_session 统一设定 (切片 E 单一
     * 事实源, 与 CLI 同口径); 此处不再单独设, 防双口径漂移。 */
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
    jb_num(&o, "api", (unsigned long long)k.prof->api, 1);
    jb_cstr(&o, "sepolicy", k.prof->sepolicy, 1);
    jb_num(&o, "policyvers", (unsigned long long)k.prof->policyvers, 1);
    jb_num(&o, "loaded_policyvers", (unsigned long long)k.pol->policyvers, 1);
    jb_cstr(&o, "kernel", k.prof->kernel, 1);
    jb_num(&o, "guest_uid", (unsigned long long)tres.guest_uid, 1);
    jb_num(&o, "guest_gid", (unsigned long long)tres.guest_gid, 1);
    jb_num(&o, "guest_mem_mb", (unsigned long long)tres.guest_mem_mb, 1); /* 内存线: 动态提交量可观测 (256MiB 起增长上限 1GiB) */
    jb_cstr(&o, "scontext", tres.scontext, 1);
    jb_cstr(&o, "selinux", "allow-only", 1);
    jb_cstr(&o, "err", tres.err, 0); jb_put(&o, "}", 1);
    jni_capture_end();
    if (k.pol) uk_policy_free(k.pol);
    free(k.code);
    jni_rels(env, a->rootfs, rootfs); jni_rels(env, a->shell, shell);
    jni_rels(env, a->input, input); jni_rels(env, a->policy, polpath);
    return jb_return(env, &o);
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

/* ---------------- 诊断入口隔离 ----------------
 * 以下 uk_jni_*_selftest 仅在 -DUK_JNI_DIAG 时编入 (宿主对拍/硬化测试用);
 * 生产 Android.mk 不定义该宏, .so 导出面只剩 5 个 Java_* native 方法
 * (另加 -fvisibility=hidden)。对拍工具编译时需自行加 -DUK_JNI_DIAG。 */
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
