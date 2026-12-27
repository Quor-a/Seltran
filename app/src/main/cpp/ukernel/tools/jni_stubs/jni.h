/* jni.h — 仅在**宿主验证**时使用的 JNI 桩 (tools/jni_harness.c 用)。
 * NDK 构建使用其 sysroot 下的官方 jni.h,
 * 不会包含本文件; 这里只实现 ukernel_jni.c 用到的最小子集, 让 JNI 导出函数
 * 能在无 Android SDK/NDK 的环境里被直接调用与断言 (契约测试)。
 */
#ifndef UK_STUB_JNI_H
#define UK_STUB_JNI_H
#include <stdlib.h>
#include <string.h>

typedef int jint;
typedef int jsize;
typedef unsigned char jboolean;
typedef signed char jbyte;
typedef void *jobject;
typedef void *jclass;

typedef struct _jstring { const char *s; } *jstring;
typedef struct _jbyteArray { jbyte *data; jsize len; } *jbyteArray;

#define JNI_FALSE 0
#define JNI_TRUE  1
#define JNI_ABORT 2
#define JNIEXPORT
#define JNICALL

struct JNINativeInterface_;
typedef const struct JNINativeInterface_ *JNIEnv;
struct JNINativeInterface_ {
    const char *(*GetStringUTFChars)(JNIEnv *, jstring, void *);
    void (*ReleaseStringUTFChars)(JNIEnv *, jstring, const char *);
    jstring (*NewStringUTF)(JNIEnv *, const char *);
    jsize (*GetArrayLength)(JNIEnv *, jbyteArray);
    jbyte *(*GetByteArrayElements)(JNIEnv *, jbyteArray, void *);
    void (*ReleaseByteArrayElements)(JNIEnv *, jbyteArray, jbyte *, jint);
};

#endif /* UK_STUB_JNI_H */
