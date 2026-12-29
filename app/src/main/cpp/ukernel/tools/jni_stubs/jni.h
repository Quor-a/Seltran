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
typedef long long jlong;
typedef double jdouble;
typedef float jfloat;
typedef int jsize;
typedef unsigned char jboolean;
typedef signed char jbyte;
typedef void *jobject;
typedef void *jclass;
typedef void *jmethodID; /* phase20 deviceCall 回调面 */

typedef struct _jstring { const char *s; } *jstring;
typedef struct _jbyteArray { jbyte *data; jsize len; } *jbyteArray;

#define JNI_FALSE 0
#define JNI_TRUE  1
#define JNI_ABORT 2
#define JNIEXPORT
#define JNICALL

struct JNINativeInterface_;
typedef const struct JNINativeInterface_ *JNIEnv;
struct JNIInvokeInterface_;
typedef const struct JNIInvokeInterface_ *JavaVM;
#define JNI_VERSION_1_6 0x00010006
#define JNI_OK 0
#define JNI_EDETACHED (-2)
struct JNIInvokeInterface_ {
    jint (*GetEnv)(JavaVM *, void **, jint);
    jint (*AttachCurrentThread)(JavaVM *, JNIEnv **, void *);
    jint (*DetachCurrentThread)(JavaVM *);
};
struct JNINativeInterface_ {
    const char *(*GetStringUTFChars)(JNIEnv *, jstring, void *);
    void (*ReleaseStringUTFChars)(JNIEnv *, jstring, const char *);
    jstring (*NewStringUTF)(JNIEnv *, const char *);
    jsize (*GetArrayLength)(JNIEnv *, jbyteArray);
    jbyte *(*GetByteArrayElements)(JNIEnv *, jbyteArray, void *);
    void (*ReleaseByteArrayElements)(JNIEnv *, jbyteArray, jbyte *, jint);
    jboolean (*ExceptionCheck)(JNIEnv *);
    /* phase20 设备宿主回调注册面 (真 NDK 同名同形) */
    jclass (*GetObjectClass)(JNIEnv *, jobject);
    jmethodID (*GetMethodID)(JNIEnv *, jclass, const char *, const char *);
    jobject (*CallObjectMethod)(JNIEnv *, jobject, jmethodID, ...);
    jobject (*NewGlobalRef)(JNIEnv *, jobject);
    void (*DeleteGlobalRef)(JNIEnv *, jobject);
    void (*DeleteLocalRef)(JNIEnv *, jobject);
    void (*ExceptionClear)(JNIEnv *);
};

#endif /* UK_STUB_JNI_H */
