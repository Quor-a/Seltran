/* jni_harness.c — 宿主侧直接调用 ukernel_jni.c 的 JNI 导出函数 (mock JNIEnv)。
 *
 * 用法:
 *   jni_harness assemble <file.s>
 *   jni_harness run <file.s> [api] [trace]
 *   jni_harness ukl <file.ukl> [api]
 *   jni_harness bytes <file.bin> <entry-hex|dec> [elf] [api]
 *   jni_harness profiles
 *   jni_harness terminal <rootfs> <input-file> [api] [chan] [shell]
 * 把 native 方法返回的 JSON 原样打印到 stdout (只有一行), 供 tests/run_tests.sh
 * 与 tools/jni_contract_check.py 断言。退出 0 表示调用完成 (JSON 内 ok 字段另看)。
 *
 * 编译: ukernel_jni.c 以 -Dmain=ukernel_cli_main 单独编译成 .o, 本文件不改名,
 * 与 src/uk_arm64.c / uk_arm64_asm.c 一起链接; 也可链接 build/libukernel_jni.so。
 */
#include <jni.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

/* ukernel_jni.c 的 JNI 导出 (JNIEXPORT 在桩里为空) */
jstring Java_org_ukernel_UkBridge_assemble(JNIEnv *, jclass, jstring);
jstring Java_org_ukernel_UkBridge_run(JNIEnv *, jclass, jstring, jint, jstring, jboolean);
jstring Java_org_ukernel_UkBridge_runUkl(JNIEnv *, jclass, jstring, jint, jstring);
jstring Java_org_ukernel_UkBridge_runBytes(JNIEnv *, jclass, jbyteArray, jint, jstring, jboolean, jint);
jstring Java_org_ukernel_UkBridge_profiles(JNIEnv *, jclass);
jstring Java_org_ukernel_UkBridge_terminal(JNIEnv *, jclass, jstring, jstring, jstring, jint, jstring, jint, jint, jint);
jstring Java_org_ukernel_UkBridge_machineCaps(JNIEnv *, jclass);
jstring Java_org_ukernel_UkBridge_findingExport(JNIEnv *, jclass);
jstring Java_org_ukernel_UkBridge_findingExportPage(JNIEnv *, jclass, jint, jint, jlong);
jstring Java_org_ukernel_UkBridge_deviceVirt(JNIEnv *, jclass, jstring, jstring);
jstring Java_org_ukernel_UkBridge_registerDeviceHost(JNIEnv *, jclass, jobject);
jint JNI_OnLoad(JavaVM *, void *);
jstring Java_org_ukernel_UkBridge_gpuExecutor(JNIEnv *, jclass, jint, jlong);

static const char *stub_gets(JNIEnv *env, jstring s, void *isCopy) {
    (void)env; (void)isCopy; return s ? s->s : NULL;
}
static void stub_rels(JNIEnv *env, jstring s, const char *p) {
    (void)env; (void)s; (void)p;
}
static jstring stub_new(JNIEnv *env, const char *s) {
    struct _jstring *r = (struct _jstring *)malloc(sizeof(*r));
    char *c;
    (void)env;
    if (!r) return NULL;
    c = (char *)malloc(strlen(s) + 1);
    if (!c) { free(r); return NULL; }
    strcpy(c, s); r->s = c; return r;
}
static jsize stub_len(JNIEnv *env, jbyteArray a) { (void)env; return a ? a->len : 0; }
static jbyte *stub_bytes(JNIEnv *env, jbyteArray a, void *isCopy) {
    (void)env; (void)isCopy; return a ? a->data : NULL;
}
static void stub_relbytes(JNIEnv *env, jbyteArray a, jbyte *p, jint mode) {
    (void)env; (void)a; (void)p; (void)mode;
}
static jboolean stub_exception_check(JNIEnv *env) { (void)env; return JNI_FALSE; }
/* phase20 替身设备宿主: deviceCall 线协议固定响应 (证注册/回调/解析
 * 逻辑, 不是真机证据)。mic 回 480 帧常量 777 的 hex, 其余见下。 */
static jclass stub_get_object_class(JNIEnv *env, jobject o) {
    (void)env; (void)o; return (jclass)(void *)2;
}
static jmethodID stub_get_method_id(JNIEnv *env, jclass c, const char *n,
                                    const char *sig) {
    (void)env; (void)c; (void)sig;
    return !strcmp(n, "deviceCall") ? (jmethodID)(void *)1 : NULL;
}
static jobject stub_call_object_method(JNIEnv *env, jobject o, jmethodID m, ...) {
    va_list ap; jstring req; const char *q;
    (void)o; (void)m;
    va_start(ap, m); req = va_arg(ap, jstring); va_end(ap);
    q = req ? req->s : "";
    if (!strncmp(q, "permission", 10)) return stub_new(env, "1");
    if (!strncmp(q, "mic", 3)) {
        /* 480 帧 mono s16=777 (0x0309 le hex "0903") */
        static char hex[480 * 4 + 1]; int i;
        for (i = 0; i < 480; i++) memcpy(hex + i * 4, "0903", 4);
        hex[480 * 4] = 0;
        return stub_new(env, hex);
    }
    if (!strncmp(q, "location", 8))
        return stub_new(env, "39.9042000 116.4074000 5.0 123456 0");
    if (!strncmp(q, "wifi_scan", 9))
        return stub_new(env, "host-ap\t02:aa:bb:cc:dd:01\t-40\t5180\t1\t10.0.0.2");
    if (!strncmp(q, "wifi_info", 9))
        return stub_new(env, "host-ap\t02:aa:bb:cc:dd:01\t-40\t5180\t1\t10.0.0.2");
    if (!strncmp(q, "audio", 5)) return stub_new(env, "480");
    if (!strncmp(q, "mobile", 6))
        return stub_new(env, "host-carrier\t46001\t1\t-70\t2\t0\t4");
    if (!strncmp(q, "fingerprint", 11)) return stub_new(env, "0 424242");
    return stub_new(env, "ERR 22");
}
static jobject stub_new_global_ref(JNIEnv *env, jobject o) { (void)env; return o; }
static void stub_delete_ref(JNIEnv *env, jobject o) { (void)env; (void)o; }
static void stub_exception_clear(JNIEnv *env) { (void)env; }
static jobject stub_new_local_ref(JNIEnv *env, jobject o) { (void)env; return o; }
static jobject stub_exception_occurred(JNIEnv *env) { (void)env; return NULL; }
static jint stub_throw(JNIEnv *env, jobject o) { (void)env; (void)o; return 0; }
static struct JNINativeInterface_ NI = {
    stub_gets, stub_rels, stub_new, stub_len, stub_bytes, stub_relbytes,
    stub_exception_check, stub_get_object_class, stub_get_method_id,
    stub_call_object_method, stub_new_global_ref, stub_delete_ref,
    stub_delete_ref, stub_exception_clear,
    stub_new_local_ref, stub_exception_occurred, stub_throw
};
/* 真实 JNI C ABI: 导出函数收到 JNIEnv* (二重指针), (*env)->fn(env, ...) */
static const struct JNINativeInterface_ *ENV_BASE = &NI;
static JNIEnv *ENV = &ENV_BASE;
/* phase20 假 JavaVM: GetEnv 回 mock ENV (真机由 ART 在 JNI_OnLoad 给) */
static jint stub_get_env(JavaVM *vm, void **out, jint ver) {
    (void)vm; (void)ver; *out = (void *)ENV; return JNI_OK;
}
static jint stub_attach(JavaVM *vm, JNIEnv **out, void *args) {
    (void)vm; (void)args; *out = ENV; return JNI_OK;
}
static jint stub_detach(JavaVM *vm) { (void)vm; return JNI_OK; }
static struct JNIInvokeInterface_ VM = { stub_get_env, stub_attach, stub_detach };
static const struct JNIInvokeInterface_ *VM_BASE = &VM;

static char *read_all(const char *path, size_t *n) {
    FILE *f = fopen(path, "rb"); char *p; long sz;
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) || (sz = ftell(f)) < 0 || fseek(f, 0, SEEK_SET)) {
        fclose(f); return NULL;
    }
    p = (char *)malloc((size_t)sz + 1);
    if (!p) { fclose(f); return NULL; }
    if (sz && fread(p, 1, (size_t)sz, f) != (size_t)sz) { free(p); fclose(f); return NULL; }
    p[sz] = 0; *n = (size_t)sz; fclose(f); return p;
}
static void show(jstring r) {
    if (!r) { printf("{\"ok\":false,\"err\":\"null jstring\"}\n"); return; }
    printf("%s\n", r->s ? r->s : "");
    free((void *)r->s); free(r);
}
static int usage(void) {
    fprintf(stderr, "usage: jni_harness assemble|run|ukl|bytes|profiles|terminal ...\n");
    return 2;
}
int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    JNI_OnLoad((JavaVM *)&VM_BASE, NULL);
    char *p; size_t n = 0;
    struct _jstring js; struct _jbyteArray ba;
    if (!strcmp(mode, "profiles")) { show(Java_org_ukernel_UkBridge_profiles(ENV, NULL)); return 0; }
    if (!strcmp(mode, "machineCaps")) { show(Java_org_ukernel_UkBridge_machineCaps(ENV, NULL)); return 0; }
    if (!strcmp(mode, "findingExport")) { show(Java_org_ukernel_UkBridge_findingExport(ENV, NULL)); return 0; }
    if (!strcmp(mode, "findingExportPage")) {
        show(Java_org_ukernel_UkBridge_findingExportPage(ENV, NULL,
            argc > 2 ? (jint)atoi(argv[2]) : 0,
            argc > 3 ? (jint)atoi(argv[3]) : 0,
            argc > 4 ? (jlong)atoll(argv[4]) : 0));
        return 0;
    }
    if (!strcmp(mode, "gpuExecutor")) { show(Java_org_ukernel_UkBridge_gpuExecutor(ENV, NULL, argc > 2 ? (jint)atoi(argv[2]) : 0, 0)); return 0; }
    if (!strcmp(mode, "gpuRouteSeq")) {
        /* MACHINE-DIRECT phase12: 同进程序列 (gpuExecutor 查询
         * -> vgpu caps -> 虚拟 mobile -> gpuExecutor 查询 ->
         * 注销执行器), 五行 JSON 账本逐行可断言。 */
        struct _jstring ja, jg;
        show(Java_org_ukernel_UkBridge_gpuExecutor(ENV, NULL, 0, 0));
        ja.s = "vgpu"; jg.s = "";
        show(Java_org_ukernel_UkBridge_deviceVirt(ENV, NULL, &ja, &jg));
        ja.s = "mobile";
        show(Java_org_ukernel_UkBridge_deviceVirt(ENV, NULL, &ja, &jg));
        show(Java_org_ukernel_UkBridge_gpuExecutor(ENV, NULL, 0, 0));
        show(Java_org_ukernel_UkBridge_gpuExecutor(ENV, NULL, -1, 0));
        return 0;
    }
    if (!strcmp(mode, "gpuExecSeq")) {
        /* MACHINE-DIRECT phase13: 同进程序列 (查询 -> api=4
         * 执行一帧 -> 查询 -> 非法 api), 账本由 GPU 执行本身
         * 从 0x0 变 simulate, 非法 api 不增位。 */
        show(Java_org_ukernel_UkBridge_gpuExecutor(ENV, NULL, 0, 0));
        show(Java_org_ukernel_UkBridge_gpuExecutor(ENV, NULL, 4, 0));
        show(Java_org_ukernel_UkBridge_gpuExecutor(ENV, NULL, 0, 0));
        show(Java_org_ukernel_UkBridge_gpuExecutor(ENV, NULL, 99, 0));
        return 0;
    }
    if (!strcmp(mode, "deviceHostFp")) {
        struct _jstring ja, jg;
        show(Java_org_ukernel_UkBridge_registerDeviceHost(
            ENV, NULL, (jobject)(void *)3));
        ja.s = "set_mode"; jg.s = "fingerprint real";
        show(Java_org_ukernel_UkBridge_deviceVirt(ENV, NULL, &ja, &jg));
        ja.s = "fp_auth"; jg.s = "7";
        show(Java_org_ukernel_UkBridge_deviceVirt(ENV, NULL, &ja, &jg));
        return 0;
    }
    if (!strcmp(mode, "deviceRouteSeq")) {
        /* MACHINE-DIRECT phase11: 同进程序列 (虚拟 -> init 重建
         * -> 虚拟 -> 注册宿主 -> 真档 -> 注销 -> 虚拟), 六行
         * JSON 依次打印, 账本 route_executed 逐行可断言。 */
        struct _jstring ja, jg;
        ja.s = "mobile"; jg.s = "";
        show(Java_org_ukernel_UkBridge_deviceVirt(ENV, NULL, &ja, &jg));
        ja.s = "init"; jg.s = "123";
        show(Java_org_ukernel_UkBridge_deviceVirt(ENV, NULL, &ja, &jg));
        ja.s = "mobile"; jg.s = "";
        show(Java_org_ukernel_UkBridge_deviceVirt(ENV, NULL, &ja, &jg));
        show(Java_org_ukernel_UkBridge_registerDeviceHost(
            ENV, NULL, (jobject)(void *)3));
        show(Java_org_ukernel_UkBridge_deviceVirt(ENV, NULL, &ja, &jg));
        { jstring r = Java_org_ukernel_UkBridge_registerDeviceHost(
              ENV, NULL, NULL);
          if (r) { free((void *)r->s); free(r); } }
        show(Java_org_ukernel_UkBridge_deviceVirt(ENV, NULL, &ja, &jg));
        return 0;
    }
    if (!strcmp(mode, "deviceVirt") || !strcmp(mode, "deviceHost")) {
        struct _jstring ja, jg;
        if (argc < 3) return usage();
        if (!strcmp(mode, "deviceHost")) {
            /* 先注册替身宿主 (打印注册 JSON), 再跑 deviceVirt 动作 */
            show(Java_org_ukernel_UkBridge_registerDeviceHost(
                ENV, NULL, (jobject)(void *)3));
        }
        ja.s = argv[2]; jg.s = argc > 3 ? argv[3] : "";
        show(Java_org_ukernel_UkBridge_deviceVirt(ENV, NULL, &ja, &jg));
        return 0;
    }
    if (!strcmp(mode, "terminal")) {
        struct _jstring jr, jsh, jin, jp;
        if (argc < 4) return usage();
        p = read_all(argv[3], &n);
        if (!p) { fprintf(stderr, "cannot read %s\n", argv[3]); return 2; }
        jr.s = argv[2];
        jsh.s = argc > 6 ? argv[6] : "/bin/uksh";
        jin.s = p; jp.s = "uk:minimal";
        show(Java_org_ukernel_UkBridge_terminal(
            ENV, NULL, &jr, &jsh, &jin,
            argc > 4 ? (jint)atoi(argv[4]) : 37, &jp,
            argc > 5 ? (jint)atoi(argv[5]) : 0, 24, 80));
        free(p); return 0;
    }
    if (!strcmp(mode, "terminal2")) {
        /* 同进程两轮 terminal (真机验收每项独立 JNI 会话同形):
         * terminal2 <rootfs1> <input1> <rootfs2> <input2> [shell]
         * 两行 JSON 依次打印。跨会话持久/不同 rootfs 隔离门禁用。 */
        struct _jstring jr, jsh, jin, jp;
        char *p2; size_t n2 = 0;
        if (argc < 6) return usage();
        p = read_all(argv[3], &n);
        p2 = read_all(argv[5], &n2);
        if (!p || !p2) {
            fprintf(stderr, "cannot read input\n");
            free(p); free(p2); return 2;
        }
        jsh.s = argc > 6 ? argv[6] : "/bin/uksh";
        jp.s = "uk:minimal";
        jr.s = argv[2]; jin.s = p;
        show(Java_org_ukernel_UkBridge_terminal(
            ENV, NULL, &jr, &jsh, &jin, 37, &jp, 0, 24, 80));
        jr.s = argv[4]; jin.s = p2;
        show(Java_org_ukernel_UkBridge_terminal(
            ENV, NULL, &jr, &jsh, &jin, 37, &jp, 0, 24, 80));
        free(p); free(p2); return 0;
    }
    if (argc < 3) return usage();
    p = read_all(argv[2], &n);
    if (!p) { fprintf(stderr, "cannot read %s\n", argv[2]); return 2; }
    if (!strcmp(mode, "assemble")) {
        js.s = p; show(Java_org_ukernel_UkBridge_assemble(ENV, NULL, &js));
    } else if (!strcmp(mode, "run")) {
        jint api = argc > 3 ? (jint)atoi(argv[3]) : 37;
        jboolean tr = (jboolean)(argc > 4 && !strcmp(argv[4], "trace"));
        js.s = p; struct _jstring jp; jp.s = "uk:minimal"; show(Java_org_ukernel_UkBridge_run(ENV, NULL, &js, api, &jp, tr));
    } else if (!strcmp(mode, "ukl")) {
        jint api = argc > 3 ? (jint)atoi(argv[3]) : 37;
        js.s = p; struct _jstring jp; jp.s = "uk:minimal"; show(Java_org_ukernel_UkBridge_runUkl(ENV, NULL, &js, api, &jp));
    } else if (!strcmp(mode, "bytes")) {
        jint api = argc > 5 ? (jint)atoi(argv[5]) : 37;
        jboolean elf = (jboolean)(argc > 4 && !strcmp(argv[4], "elf"));
        jint entry = argc > 3 ? (jint)strtoul(argv[3], NULL, 0) : 0;
        ba.data = (jbyte *)p; ba.len = (jsize)n;
        struct _jstring jp; jp.s = "uk:minimal"; show(Java_org_ukernel_UkBridge_runBytes(ENV, NULL, &ba, api, &jp, elf, entry));
    } else { free(p); return usage(); }
    free(p);
    return 0;
}
