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
 * 线程模型: 同一时刻只允许一个解释器实例运行 (输出 sink 与 trace 为进程级静态),
 * UI 在单线程后台调用; 若将来并发需把 sink 状态放进 uk_kernel 的 opaque。
 * 教学边界: 不建模真实 syscall、不加载 so 外的策略文件权限检查,
 * 也不支持 jstring 传二进制 (ELF/raw bin 走 runBytes 的 byte[] 形式)。
 */
/* _POSIX_C_SOURCE 必须在任何系统头之前定义, 否则 include 进来的 ukernel.c
 * 里 strtok_r 会被隐式声明成返回 int, 指针截断导致崩溃 (宿主 harness 抓到过)。 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <jni.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>

#include "../src/ukernel.c"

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

static void jb_need_c(jbuf *b, size_t extra) {
    if (b->n + extra + 1 <= b->cap) return;
    { size_t c = b->cap ? b->cap : 256;
      while (c < b->n + extra + 1) c *= 2;
      { char *p = (char *)realloc(b->p, c);
        if (!p) return;                     /* OOM: 保留旧缓冲, 最坏截断输出 */
        b->p = p; b->cap = c; } }
}
static void jb_put_c(jbuf *b, const char *s, size_t n) {
    if (!s) return;
    jb_need_c(b, n);
    if (!b->p || b->n + n + 1 > b->cap) return;
    memcpy(b->p + b->n, s, n); b->n += n; b->p[b->n] = 0;
}
static void jb_puts_c(jbuf *b, const char *s) { jb_put_c(b, s, strlen(s)); }
/* 纯 C 裁判链专用: 变参格式化后直接交给 jb_put_c, 不碰 Rust。 */
static void jb_fmt_c(jbuf *b, const char *fmt, ...) {
    char t[512]; va_list ap;
    va_start(ap, fmt); vsnprintf(t, sizeof(t), fmt, ap); va_end(ap);
    jb_put_c(b, t, strlen(t));
}
static void jb_fmt(jbuf *b, const char *fmt, ...) {
    char t[512]; va_list ap;
    va_start(ap, fmt); vsnprintf(t, sizeof(t), fmt, ap); va_end(ap);
    JB_FMT_PUT(b, t, strlen(t));
}
/* JSON 字符串内容转义 (不含两端引号); 控制字符按 \u00XX, 换行等按简写 */
static void jb_json_c(jbuf *b, const char *s, size_t n) {
    size_t i;
    if (!s) return;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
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
    }
}
static void jb_str_c(jbuf *b, const char *key, const char *s, size_t n, int comma) {
    jb_fmt_c(b, "\"%s\":\"", key); jb_json_c(b, s, n);
    jb_put_c(b, comma ? "\"," : "\"", comma ? 2 : 1);
}
static void jb_cstr_c(jbuf *b, const char *key, const char *s, int comma) {
    jb_str_c(b, key, s, s ? strlen(s) : 0, comma);
}
static void jb_bool_c(jbuf *b, const char *key, int v, int comma) {
    jb_fmt_c(b, "\"%s\":%s%s", key, v ? "true" : "false", comma ? "," : "");
}
static void jb_num_c(jbuf *b, const char *key, unsigned long long v, int comma) {
    jb_fmt_c(b, "\"%s\":%llu%s", key, v, comma ? "," : "");
}
static jstring jb_return(JNIEnv *env, jbuf *b) {
    jstring r;
    if (!b->p) { jb_need(b, 1); if (b->p) b->p[0] = 0; }
    r = (*env)->NewStringUTF(env, b->p ? b->p : "{\"ok\":false,\"err\":\"oom\"}");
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
/* 纯 C 裁判链 (dispatcher 对拍用, 不参与混合业务路径) */
static jbuf g_out;
static void jni_sink_c(void *opaque, int fd, const char *s, size_t n) {
    (void)opaque; (void)fd;
    if (g_out.n >= UK_JNI_OUTMAX) return;
    if (n > UK_JNI_OUTMAX - g_out.n) n = UK_JNI_OUTMAX - g_out.n;
    jb_put_c(&g_out, s, n);
}
static void jni_capture_reset_c(void) {
    free(g_out.p); memset(&g_out, 0, sizeof(g_out));
}
#ifndef UK_WITH_RUST_UKP
static void jni_capture_begin_c(void) {
    jni_capture_reset_c();
    uk_set_output_sink(jni_sink_c, NULL);
}
#endif
static void jni_capture_end(void) { uk_set_output_sink(NULL, NULL); }
static void jb_read_file_c(jbuf *b, FILE *f) {
    char t[1024]; size_t n;
    if (!f) return;
    rewind(f);
    while ((n = fread(t, 1, sizeof(t), f)) > 0) jb_put_c(b, t, n);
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
static const char *jni_gets(JNIEnv *env, jstring s) {
    return s ? (*env)->GetStringUTFChars(env, s, NULL) : NULL;
}
static void jni_rels(JNIEnv *env, jstring s, const char *p) {
    if (s && p) (*env)->ReleaseStringUTFChars(env, s, p);
}
/* 返回 0 成功; 失败时把 err 写进 *why */
static int jni_init_kernel(uk_kernel *k, int api, const char *polpath, char *why, size_t cap) {
    k_zero(k);
    k->prof = uk_profile_by_api(api);
    if (!k->prof) { snprintf(why, cap, "unknown api %d (26..37)", api); return -1; }
    k->enforcing = 1;
    if (polpath && polpath[0]) {
        if (uk_policy_load(polpath, &k->pol)) {
            snprintf(why, cap, "policy %s not usable (%s), using built-in minimal policy",
                     polpath, uk_pol_err);
            k->pol = uk_policy_minimal();
        } else if (uk_check_neverallow(k->pol, why, cap)) {
            uk_policy_free(k->pol); k->pol = NULL; return -1;
        }
    } else {
        k->pol = uk_policy_minimal();
    }
    why[0] = 0;
    return 0;
}
/* 阶段 3 第三步: 尾部字段编排的纯 C 裁判 (dispatcher 对拍用)。
 * 与 Rust `uk_rs_jni_run_tail` 的字段顺序、逗号、exit 截断语义逐项对齐。 */
static void jni_run_tail_fields_c(jbuf *o, const char *out, size_t outn,
                                  const char *tr, size_t trn, int has_trace,
                                  uint64_t steps, int exitcode, const char *err) {
    jb_str_c(o, "output", out, outn, 1);
    if (has_trace) jb_str_c(o, "trace", tr, trn, 1);
    jb_num_c(o, "steps", steps, 1);
    jb_num_c(o, "exit", (unsigned long long)(unsigned)exitcode, 1);
    jb_cstr_c(o, "err", err, 0);
    jb_put_c(o, "}", 1);
}
static void jni_run_tail(jbuf *o, uk_kernel *k, const char *text, jstring jsrc,
                         const char *polpath, jstring jpol, JNIEnv *env,
                         uint64_t steps, int exitcode, const char *err, FILE *tf) {
    const char *out = JNI_OUT_PTR(); size_t outn = JNI_OUT_LEN();
    jbuf t; const char *tr = ""; size_t trn = 0; int has_trace = 0;
    if (tf) { memset(&t, 0, sizeof(t)); jb_read_file(&t, tf);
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

/* ---------------- native: assemble ---------------- */
JNIEXPORT jstring JNICALL
Java_org_ukernel_UkBridge_assemble(JNIEnv *env, jclass cls, jstring jsrc) {
    const char *text = jni_gets(env, jsrc);
    uk_arm64_image img; jbuf o; uint32_t a; char b[160]; int rc;
    (void)cls;
    memset(&img, 0, sizeof(img)); memset(&o, 0, sizeof(o));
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
      for (a = img.entry; a + 4 <= img.exec_end; a += 4) {
          uint32_t w = (uint32_t)img.data[a] | ((uint32_t)img.data[a+1] << 8) |
                       ((uint32_t)img.data[a+2] << 16) | ((uint32_t)img.data[a+3] << 24);
          jb_fmt(&d, "0x%04x  %08x  %s\n", a, w, uk_arm64_disasm(w, a, b, sizeof(b)));
      }
      jb_str(&o, "disasm", d.p ? d.p : "", d.n, 1); free(d.p); }
    jb_cstr(&o, "err", "", 0); jb_put(&o, "}", 1);
    uk_arm64_image_free(&img); jni_rels(env, jsrc, text);
    return jb_return(env, &o);
}

/* ---------------- native: run / runUkl / runBytes ---------------- */
/* kind: 0=A64 文本汇编, 1=.ukl 字节码, 2=raw bin/ELF 字节流 */
static jstring jni_exec(JNIEnv *env, jstring jsrc, jbyteArray jbin,
                        jint api, jstring jpol, jboolean trace, int kind,
                        jboolean iself, jint entry) {
    const char *text = kind == 0 || kind == 1 ? jni_gets(env, jsrc) : NULL;
    const char *polpath = jni_gets(env, jpol);
    jbyte *bin = NULL; jsize binlen = 0;
    uk_kernel k; uk_arm64_image img; uk_arm64_conf cf;
    uint64_t steps = 0, xout[31], vout[32][2];
    int ec = 0, rc = 0; char err[512], why[512];
    FILE *tf = NULL; jbuf o;
    memset(&k, 0, sizeof(k)); memset(&img, 0, sizeof(img)); memset(&cf, 0, sizeof(cf));
    memset(&o, 0, sizeof(o)); err[0] = 0;
    if (kind == 2) {
        if (!jbin) { jni_rels(env, jpol, polpath); return jb_err(env, "null image"); }
        binlen = (*env)->GetArrayLength(env, jbin);
        bin = (*env)->GetByteArrayElements(env, jbin, NULL);
        if (!bin) { jni_rels(env, jpol, polpath); return jb_err(env, "cannot access byte[]"); }
    } else if (!text) {
        jni_rels(env, jpol, polpath); return jb_err(env, "null source");
    }
    if (jni_init_kernel(&k, (int)api, polpath, why, sizeof(why))) {
        if (kind == 2 && bin) (*env)->ReleaseByteArrayElements(env, jbin, bin, JNI_ABORT);
        jni_rels(env, jsrc, text); jni_rels(env, jpol, polpath);
        return jb_err(env, why);
    }
    jni_capture_begin();
    jb_put(&o, "{", 1);
    if (kind == 1) {
        if (uk_load_program(&k, text, err, sizeof(err))) {
            jb_bool(&o, "ok", 0, 1); jb_cstr(&o, "err", err, 0); jb_put(&o, "}", 1);
            if (bin) (*env)->ReleaseByteArrayElements(env, jbin, bin, JNI_ABORT);
            jni_capture_end(); if (k.pol) uk_policy_free(k.pol);
            jni_rels(env, jsrc, text); jni_rels(env, jpol, polpath);
            return jb_return(env, &o);
        }
        uk_vm_run(&k, 5000000);
        steps = k.steps; ec = k.exitcode;
    } else {
        if (kind == 2) {
            rc = iself ? uk_arm64_load_elf((const void *)bin, (size_t)binlen, 0, &img)
                       : uk_arm64_load_bin((const void *)bin, (size_t)binlen, &img);
        } else {
            rc = (strlen(text) >= 4 && !memcmp(text, "\177ELF", 4))
                 ? uk_arm64_load_elf(text, strlen(text), 0, &img)
                 : uk_arm64_assemble(text, &img);
        }
        if (rc) {
            snprintf(err, sizeof(err), "arm64: %s", img.err);
            jb_bool(&o, "ok", 0, 1); jb_cstr(&o, "err", err, 0); jb_put(&o, "}", 1);
            if (bin) (*env)->ReleaseByteArrayElements(env, jbin, bin, JNI_ABORT);
            uk_arm64_image_free(&img); jni_capture_end();
            if (k.pol) uk_policy_free(k.pol);
            jni_rels(env, jsrc, text); jni_rels(env, jpol, polpath);
            return jb_return(env, &o);
        }
        if (img.data_end + 1024 > UK_MEM) {
            jb_bool(&o, "ok", 0, 1); jb_cstr(&o, "err", "arm64: image too large", 0);
            jb_put(&o, "}", 1);
            if (bin) (*env)->ReleaseByteArrayElements(env, jbin, bin, JNI_ABORT);
            uk_arm64_image_free(&img); jni_capture_end();
            if (k.pol) uk_policy_free(k.pol);
            jni_rels(env, jsrc, text); jni_rels(env, jpol, polpath);
            return jb_return(env, &o);
        }
        memcpy(k.mem, img.data, img.size); k.memused = img.data_end;
        jb_cstr(&o, "info", img.info, 1);
        jb_num(&o, "size", img.size, 1);
        jb_num(&o, "entry", kind == 2 && !iself ? (unsigned)(uint32_t)entry : img.entry, 1);
        if (trace) tf = tmpfile();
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
    if (bin) (*env)->ReleaseByteArrayElements(env, jbin, bin, JNI_ABORT);
    return jb_return(env, &o);
}

JNIEXPORT jstring JNICALL
Java_org_ukernel_UkBridge_run(JNIEnv *env, jclass cls, jstring src, jint api,
                              jstring policyPath, jboolean trace) {
    (void)cls;
    return jni_exec(env, src, NULL, api, policyPath, trace, 0, JNI_FALSE, 0);
}
JNIEXPORT jstring JNICALL
Java_org_ukernel_UkBridge_runUkl(JNIEnv *env, jclass cls, jstring src, jint api,
                                 jstring policyPath) {
    (void)cls;
    return jni_exec(env, src, NULL, api, policyPath, JNI_FALSE, 1, JNI_FALSE, 0);
}
JNIEXPORT jstring JNICALL
Java_org_ukernel_UkBridge_runBytes(JNIEnv *env, jclass cls, jbyteArray image, jint api,
                                   jstring policyPath, jboolean elf, jint entry) {
    (void)cls;
    return jni_exec(env, NULL, image, api, policyPath, JNI_FALSE, 2, elf, entry);
}

/* ---------------- native: profiles ---------------- */
JNIEXPORT jstring JNICALL
Java_org_ukernel_UkBridge_profiles(JNIEnv *env, jclass cls) {
    jbuf o, t; int i;
    (void)cls;
    memset(&o, 0, sizeof(o)); memset(&t, 0, sizeof(t));
    jb_fmt(&t, "API  Release          Kernel              GKI  sepolicy  policyvers  branch\n");
    for (i = 0; i < uk_nprofiles; i++) {
        const uk_profile *q = &uk_profiles[i];
        jb_fmt(&t, "%-4d %-16s %-18s %-4s %-9s %-11d %s\n",
               q->api, q->rel, q->kernel, q->gki ? "yes" : "no",
               q->sepolicy, q->policyvers, q->branch);
    }
    jb_put(&o, "{", 1); jb_bool(&o, "ok", 1, 1);
    jb_num(&o, "count", (unsigned long long)uk_nprofiles, 1);
    jb_str(&o, "text", t.p ? t.p : "", t.n, 1);
    jb_cstr(&o, "err", "", 0); jb_put(&o, "}", 1);
    free(t.p);
    return jb_return(env, &o);
}

/* ---------------- 阶段 3 第一步: jbuf 层 C/Rust 对拍诊断 ----------------
 * 文件格式: hex(op)|hex(arg)...  每行一个独立 case, 从空 jbuf 开始。
 * 输出 JB-CASE / JB-DIFF 供 tools/rust_jni_json_diff.py 用独立 Python
 * jbuf/转义/字段模型逐行复算。
 */
#ifdef UK_WITH_RUST_UKP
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
#ifdef UK_WITH_RUST_UKP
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
#ifdef UK_WITH_RUST_UKP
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
