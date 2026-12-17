

#ifndef _THREAD_INFO_H
#define _THREAD_INFO_H

#include "HostConnection.h"
#include <pthread.h>

#include <bionic_tls.h>
struct EGLContext_t;
struct HostConnection;

struct EGLThreadInfo
{
    EGLThreadInfo() : currentContext(NULL), hostConn(NULL), eglError(EGL_SUCCESS) { }

    EGLContext_t *currentContext;
    HostConnection *hostConn;
    int           eglError;
};

typedef bool (*tlsDtorCallback)(void*);
void setTlsDestructor(tlsDtorCallback);

extern "C" __attribute__((visibility("default"))) EGLThreadInfo *seltran_get_egl_tls();

inline EGLThreadInfo* getEGLThreadInfo() {
#ifdef __ANDROID__
    EGLThreadInfo *tInfo =
        (EGLThreadInfo *)(((uintptr_t *)__get_tls())[TLS_SLOT_OPENGL]);
    if (!tInfo) {
        tInfo = seltran_get_egl_tls();
        ((uintptr_t *)__get_tls())[TLS_SLOT_OPENGL] = (uintptr_t)tInfo;
    }
    return tInfo;
#else
    return seltran_get_egl_tls();
#endif
}

#endif
