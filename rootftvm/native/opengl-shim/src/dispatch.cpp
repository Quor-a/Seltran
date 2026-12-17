#include "DispatchTables.h"
#include "log.h"
#include <dlfcn.h>
#include <string.h>
#include <stdio.h>

EGLDispatch s_egl;
GLESv1Dispatch s_gles1;
GLESv2Dispatch s_gles2;

static void* g_eglLib = nullptr;
static void* g_gles1Lib = nullptr;
static void* g_gles2Lib = nullptr;

static void* findSym(void* lib, const char* name, bool useEglProc) {
    void* p = nullptr;
    if (lib) p = dlsym(lib, name);
    if (!p && useEglProc && s_egl.eglGetProcAddress) p = s_egl.eglGetProcAddress(name);
    return p;
}

#define LOAD_EGL(ret, name, sig) s_egl.name = (name##_t)findSym(g_eglLib, #name, false);
#define LOAD_EGL_OPT(ret, name, sig) s_egl.name = (name##_t)findSym(g_eglLib, #name, true);
#define LOAD_GLES1(ret, name, sig, args) s_gles1.name = (name##_t)findSym(g_gles1Lib, #name, true);
#define LOAD_GLES2(ret, name, sig, args) s_gles2.name = (name##_t)findSym(g_gles2Lib, #name, true);
#define LOAD_TR(ret, name, sig, args) s_gles1.name = (name##_t)findSym(nullptr, #name, true);

bool gfx_egl_dispatch_init() {
    if (g_eglLib) return true;
    g_eglLib = dlopen("libEGL.so", RTLD_NOW | RTLD_GLOBAL);
    if (!g_eglLib) g_eglLib = dlopen("libEGL.so.1", RTLD_NOW | RTLD_GLOBAL);
    if (!g_eglLib) { ERROR("dlopen libEGL failed: %s", dlerror()); return false; }
    LIST_RENDER_EGL_FUNCTIONS(LOAD_EGL)
    LIST_RENDER_EGL_FUNCTIONS(LOAD_EGL_OPT)
    LIST_RENDER_EGL_EXTENSIONS_FUNCTIONS(LOAD_EGL_OPT)
    LIST_RENDER_EGL_SNAPSHOT_FUNCTIONS(LOAD_EGL_OPT)
    return true;
}

bool gfx_gles1_dispatch_init() {
    if (g_gles1Lib) return true;
    g_gles1Lib = dlopen("libGLESv1_CM.so", RTLD_NOW | RTLD_GLOBAL);
    if (!g_gles1Lib) { ERROR("dlopen libGLESv1_CM failed: %s", dlerror()); }
    LIST_GLES1_FUNCTIONS(LOAD_GLES1, LOAD_GLES1)
    LIST_GLES12_TR_FUNCTIONS(LOAD_TR)
    return g_gles1Lib != nullptr;
}

bool gfx_gles2_dispatch_init() {
    if (g_gles2Lib) return true;
    g_gles2Lib = dlopen("libGLESv2.so", RTLD_NOW | RTLD_GLOBAL);
    if (!g_gles2Lib) { ERROR("dlopen libGLESv2 failed: %s", dlerror()); return false; }
    LIST_GLES2_FUNCTIONS(LOAD_GLES2, LOAD_GLES2)
    return true;
}

void* gfx_gles1_get_proc(const char* name, void*) {
    void* p = g_gles1Lib ? dlsym(g_gles1Lib, name) : nullptr;
    if (!p && s_egl.eglGetProcAddress) p = s_egl.eglGetProcAddress(name);
    if (!p && g_gles2Lib) p = dlsym(g_gles2Lib, name);
    return p;
}

void* gfx_gles2_get_proc(const char* name, void*) {
    void* p = g_gles2Lib ? dlsym(g_gles2Lib, name) : nullptr;
    if (!p && s_egl.eglGetProcAddress) p = s_egl.eglGetProcAddress(name);
    return p;
}
