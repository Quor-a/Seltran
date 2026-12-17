

#ifndef _EGL_SYNC_H
#define _EGL_SYNC_H

#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <inttypes.h>

struct EGLSync_t {
    EGLSync_t(uint64_t handle_in) :
        handle(handle_in), android_native_fence_fd(-1),
        type(EGL_SYNC_FENCE_KHR),
        status(EGL_UNSIGNALED_KHR) { }
    uint64_t handle;
    int android_native_fence_fd;
    EGLint type;
    EGLint status;
};

#endif
