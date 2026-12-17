#pragma once
#include "OpenGLESDispatch/EGLDispatch.h"
#include "OpenGLESDispatch/GLESv1Dispatch.h"
#include "OpenGLESDispatch/GLESv2Dispatch.h"
extern EGLDispatch s_egl;
extern GLESv1Dispatch s_gles1;
extern GLESv2Dispatch s_gles2;
bool gfx_egl_dispatch_init();
bool gfx_gles1_dispatch_init();
bool gfx_gles2_dispatch_init();
