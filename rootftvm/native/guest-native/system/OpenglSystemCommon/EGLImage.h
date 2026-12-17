

#ifndef __COMMON_EGL_IMAGE_H
#define __COMMON_EGL_IMAGE_H

#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES/gl.h>

#if PLATFORM_SDK_VERSION >= 16
#if EMULATOR_OPENGL_POST_O >= 1
#include <nativebase/nativebase.h>
#endif
#include <cutils/native_handle.h>
#else
#include <private/ui/android_natives_priv.h>
#endif

struct EGLImage_t
{
    EGLDisplay dpy;
    EGLenum target;

    union
    {
        android_native_buffer_t *native_buffer;
        uint32_t host_egl_image;
    };
};

#endif
