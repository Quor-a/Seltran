

#ifndef _EGL_CONTEXT_H
#define _EGL_CONTEXT_H

#include "GLClientState.h"
#include "GLSharedGroup.h"

struct EGLContext_t {

    enum {
        IS_CURRENT      =   0x00010000,
        NEVER_CURRENT   =   0x00020000
    };

    EGLContext_t(EGLDisplay dpy, EGLConfig config, EGLContext_t* shareCtx, int maj, int min);
    ~EGLContext_t();
    uint32_t            flags;
    EGLDisplay          dpy;
    EGLConfig           config;
    EGLSurface          read;
    EGLSurface          draw;
    EGLContext_t    *   shareCtx;
    uint32_t            rcContext;
    const char*         versionString;
    EGLint              majorVersion;
    EGLint              minorVersion;
    EGLint              deviceMajorVersion;
    EGLint              deviceMinorVersion;
    const char*         vendorString;
    const char*         rendererString;
    const char*         shaderVersionString;
    const char*         extensionString;
    EGLint              deletePending;
    GLClientState * getClientState(){ return clientState; }
    GLSharedGroupPtr getSharedGroup(){ return sharedGroup; }
    int getSeltranSyncFd();
private:
    GLClientState    *    clientState;
    GLSharedGroupPtr      sharedGroup;
    int seltranSyncFd;
};

#endif
