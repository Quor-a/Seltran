/* jni_harness.c — 宿主侧直接调用 ukernel_jni.c 的 JNI 导出函数 (mock JNIEnv)。
 *
 * 用法:
 *   jni_harness assemble <file.s>
 *   jni_harness run <file.s> [api] [trace]
 *   jni_harness ukl <file.ukl> [api]
 *   jni_harness bytes <file.bin> <entry-hex|dec> [elf] [api]
 *   jni_harness profiles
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

/* ukernel_jni.c 的 JNI 导出 (JNIEXPORT 在桩里为空) */
jstring Java_org_ukernel_UkBridge_assemble(JNIEnv *, jclass, jstring);
jstring Java_org_ukernel_UkBridge_run(JNIEnv *, jclass, jstring, jint, jstring, jboolean);
jstring Java_org_ukernel_UkBridge_runUkl(JNIEnv *, jclass, jstring, jint, jstring);
jstring Java_org_ukernel_UkBridge_runBytes(JNIEnv *, jclass, jbyteArray, jint, jstring, jboolean, jint);
jstring Java_org_ukernel_UkBridge_profiles(JNIEnv *, jclass);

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
static struct JNINativeInterface_ NI = {
    stub_gets, stub_rels, stub_new, stub_len, stub_bytes, stub_relbytes
};
/* 真实 JNI C ABI: 导出函数收到 JNIEnv* (二重指针), (*env)->fn(env, ...) */
static const struct JNINativeInterface_ *ENV_BASE = &NI;
static JNIEnv *ENV = &ENV_BASE;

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
    fprintf(stderr, "usage: jni_harness assemble|run|ukl|bytes|profiles ...\n");
    return 2;
}
int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    char *p; size_t n = 0;
    struct _jstring js; struct _jbyteArray ba;
    if (!strcmp(mode, "profiles")) { show(Java_org_ukernel_UkBridge_profiles(ENV, NULL)); return 0; }
    if (argc < 3) return usage();
    p = read_all(argv[2], &n);
    if (!p) { fprintf(stderr, "cannot read %s\n", argv[2]); return 2; }
    if (!strcmp(mode, "assemble")) {
        js.s = p; show(Java_org_ukernel_UkBridge_assemble(ENV, NULL, &js));
    } else if (!strcmp(mode, "run")) {
        jint api = argc > 3 ? (jint)atoi(argv[3]) : 37;
        jboolean tr = (jboolean)(argc > 4 && !strcmp(argv[4], "trace"));
        js.s = p; show(Java_org_ukernel_UkBridge_run(ENV, NULL, &js, api, NULL, tr));
    } else if (!strcmp(mode, "ukl")) {
        jint api = argc > 3 ? (jint)atoi(argv[3]) : 37;
        js.s = p; show(Java_org_ukernel_UkBridge_runUkl(ENV, NULL, &js, api, NULL));
    } else if (!strcmp(mode, "bytes")) {
        jint api = argc > 5 ? (jint)atoi(argv[5]) : 37;
        jboolean elf = (jboolean)(argc > 4 && !strcmp(argv[4], "elf"));
        jint entry = argc > 3 ? (jint)strtoul(argv[3], NULL, 0) : 0;
        ba.data = (jbyte *)p; ba.len = (jsize)n;
        show(Java_org_ukernel_UkBridge_runBytes(ENV, NULL, &ba, api, NULL, elf, entry));
    } else { free(p); return usage(); }
    free(p);
    return 0;
}
