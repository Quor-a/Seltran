

#ifndef _SYSTEM_COMMON_EGL_CLIENT_IFACE_H
#define _SYSTEM_COMMON_EGL_CLIENT_IFACE_H

struct EGLThreadInfo;

typedef struct {
    EGLThreadInfo* (*getThreadInfo)();
    const char* (*getGLString)(int glEnum);
} EGLClient_eglInterface;

typedef struct {
    void* (*getProcAddress)(const char *funcName);
    void (*init)();
    void (*finish)();
    void (*getIntegerv)(unsigned int pname, int* param);
} EGLClient_glesInterface;

typedef EGLClient_glesInterface *(*init_emul_gles_t)(EGLClient_eglInterface *eglIface);

#endif
