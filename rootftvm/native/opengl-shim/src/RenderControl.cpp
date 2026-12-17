#include "RenderControl.h"
#include "Renderer.h"
#include "RenderThreadInfo.h"
#include "DispatchTables.h"
#include "ChecksumCalculatorThreadInfo.h"
#include "log.h"
#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES2/gl2.h>
#include <GLES/gl.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <string>
#include <vector>
#include <mutex>
#include <algorithm>
#include <sys/socket.h>
#include <unistd.h>

using namespace seltran;

typedef int (*eglDupFenceFn)(EGLDisplay, EGLSyncKHR);
static eglDupFenceFn g_dupFence = nullptr;

#define FB_WIDTH 1
#define FB_HEIGHT 2
#define FB_XDPI 3
#define FB_YDPI 4
#define FB_FPS 5
#define FB_MIN_SWAP_INTERVAL 6
#define FB_MAX_SWAP_INTERVAL 7

static EGLint rcGetRendererVersion() { return 4; }

static EGLint rcGetEGLVersion(EGLint* major, EGLint* minor) {
    int maj = s_renderer->getEglMajor(), min = s_renderer->getEglMinor();
    if (maj <= 0) { maj = 1; min = 4; }
    if (major) *major = maj;
    if (minor) *minor = min;
    return 1;
}

static EGLint rcQueryEGLString(EGLenum name, void* buffer, EGLint bufferSize) {
    const char* raw = s_egl.eglQueryString(s_renderer->getDisplay(), name);
    std::string str = raw ? raw : "";
    if (name == EGL_EXTENSIONS) {
        static const char* allowlist[] = {
            "EGL_KHR_image_base", "EGL_KHR_image", "EGL_KHR_image_pixmap",
            "EGL_ANDROID_image_native_buffer", "EGL_ANDROID_recordable",
            nullptr };
        std::string allowedSpace = " ";
        for (int i = 0; allowlist[i]; ++i) {
            allowedSpace += allowlist[i];
            allowedSpace += " ";
        }
        std::string filtered;
        size_t pos = 0;
        while (pos < str.size()) {
            size_t end = str.find(' ', pos);
            if (end == std::string::npos) end = str.size();
            std::string token = str.substr(pos, end - pos);
            if (!token.empty()) {
                std::string needle = " ";
                needle += token;
                needle += " ";
                if (allowedSpace.find(needle) != std::string::npos) {
                    if (!filtered.empty()) filtered += " ";
                    filtered += token;
                }
            }
            pos = end + 1;
        }
        str = filtered;
    }
    int len = (int)str.size() + 1;
    if (!buffer || len > bufferSize) return -len;
    memcpy(buffer, str.c_str(), len);
    return len;
}

static EGLint rcGetGLString(EGLenum name, void* buffer, EGLint bufferSize) {
    RenderThreadInfo* tInfo = RenderThreadInfo::get();
    std::string result;
    if (tInfo && tInfo->currContext) {
        const char* str = nullptr;
        if (tInfo->currContext->isGL2()) str = (const char*)s_gles2.glGetString(name);
        else str = (const char*)s_gles1.glGetString(name);
        if (str) result = str;
    }
    if (name == GL_VERSION) {
        result = "OpenGL ES 2.0";
    } else if (name == GL_EXTENSIONS) {
        static const char* allowed[] = {
            "GL_OES_EGL_image","GL_OES_EGL_image_external","GL_OES_depth24","GL_OES_depth32",
            "GL_OES_element_index_uint","GL_OES_texture_float","GL_OES_texture_float_linear",
            "GL_OES_compressed_paletted_texture","GL_OES_compressed_ETC1_RGB8_texture",
            "GL_OES_depth_texture","GL_OES_texture_half_float","GL_OES_texture_half_float_linear",
            "GL_OES_packed_depth_stencil","GL_OES_vertex_half_float","GL_OES_standard_derivatives",
            "GL_OES_texture_npot","GL_OES_rgb8_rgba8", nullptr };
        std::string filtered;
        size_t pos = 0;
        while (pos < result.size()) {
            size_t end = result.find(' ', pos);
            if (end == std::string::npos) end = result.size();
            std::string token = result.substr(pos, end - pos);
            for (int i = 0; allowed[i]; ++i) {
                if (token == allowed[i]) {
                    if (!filtered.empty()) filtered += " ";
                    filtered += token;
                    break;
                }
            }
            pos = end + 1;
        }
        result = filtered;
    }
    int nextBufferSize = (int)result.size() + 1;
    if (!buffer || nextBufferSize > bufferSize) return -nextBufferSize;
    memcpy(buffer, result.c_str(), nextBufferSize);
    return nextBufferSize;
}

static EGLint rcGetNumConfigs(uint32_t* p_numAttribs) {
    int numConfigs = 0, numAttribs = 0;
    if (s_renderer->getConfigs()) s_renderer->getConfigs()->getPackInfo(&numConfigs, &numAttribs);
    if (p_numAttribs) *p_numAttribs = (uint32_t)numAttribs;
    return numConfigs;
}
static EGLint rcGetConfigs(uint32_t bufSize, GLuint* buffer) {
    if (!s_renderer->getConfigs()) return 0;
    return s_renderer->getConfigs()->packConfigs(bufSize, buffer);
}
static EGLint rcChooseConfig(EGLint* attribs, uint32_t attribs_size, uint32_t* configs, uint32_t configs_size) {
    if (!s_renderer->getConfigs() || attribs_size == 0) return 0;
    return s_renderer->getConfigs()->chooseConfig(attribs, (EGLint*)configs, (EGLint)configs_size);
}
static EGLint rcGetFBParam(EGLint param) {
    switch (param) {
        case FB_WIDTH: return s_renderer->getWidth();
        case FB_HEIGHT: return s_renderer->getHeight();
        case FB_XDPI: return s_renderer->getDpiX();
        case FB_YDPI: return s_renderer->getDpiY();
        case FB_FPS: return s_renderer->getFps();
        case FB_MIN_SWAP_INTERVAL: return 1;
        case FB_MAX_SWAP_INTERVAL: return 1;
        default: return 0;
    }
}
static uint32_t rcCreateContext(uint32_t config, uint32_t share, uint32_t glVersion) {
    return s_renderer->createRenderContext(config, share, glVersion == 2 || glVersion == 3);
}
static void rcDestroyContext(uint32_t context) { s_renderer->DestroyRenderContext(context); }
static uint32_t rcCreateWindowSurface(uint32_t config, uint32_t width, uint32_t height) {
    return s_renderer->createWindowSurface(config, width, height);
}
static void rcDestroyWindowSurface(uint32_t surface) { s_renderer->DestroyWindowSurface(surface); }
static uint32_t rcCreateColorBuffer(uint32_t w, uint32_t h, GLenum fmt) {
    return s_renderer->createColorBuffer(w, h, fmt);
}
static int rcOpenColorBuffer2(uint32_t cb) { return s_renderer->openColorBuffer(cb); }
static void rcOpenColorBuffer(uint32_t cb) { (void)rcOpenColorBuffer2(cb); }
static void rcCloseColorBuffer(uint32_t cb) { s_renderer->closeColorBuffer(cb); }
static int rcFlushWindowColorBuffer(uint32_t surface) {
    return s_renderer->flushWindowSurfaceColorBuffer(surface) ? 0 : -1;
}
static void rcSetWindowColorBuffer(uint32_t surface, uint32_t cb) {
    s_renderer->setWindowSurfaceColorBuffer(surface, cb);
}
static EGLint rcMakeCurrent(uint32_t ctx, uint32_t draw, uint32_t read) {
    bool ok = s_renderer->bindContext(ctx, draw, read);
    return ok ? EGL_TRUE : EGL_FALSE;
}
static void rcFBPost(uint32_t cb) { s_renderer->postColorBuffer(cb, false); }
static void rcFBPost2(uint64_t cb) { s_renderer->postColorBuffer((HandleType)cb, false); }
static void rcFBSetSwapInterval(EGLint) {}
static void rcBindTexture(uint32_t cb) { s_renderer->bindColorBufferToTexture(cb); }
static void rcBindRenderbuffer(uint32_t cb) { s_renderer->bindColorBufferToRenderbuffer(cb); }
static EGLint rcColorBufferCacheFlush(uint32_t, EGLint, int) { return 0; }
static void rcReadColorBuffer(uint32_t cb, GLint x, GLint y, GLint w, GLint h, GLenum fmt, GLenum type, void* pixels) {
    s_renderer->readColorBuffer(cb, x, y, w, h, fmt, type, pixels);
}
static int rcUpdateColorBuffer(uint32_t cb, GLint x, GLint y, GLint w, GLint h, GLenum fmt, GLenum type, void* pixels) {
    s_renderer->updateColorBuffer(cb, x, y, w, h, fmt, type, pixels);
    return 0;
}
static uint32_t rcCreateClientImage(uint32_t ctx, EGLenum target, GLuint buffer) {
    return s_renderer->createClientImage(ctx, target, buffer);
}
static int rcDestroyClientImage(uint32_t image) { return (int)s_renderer->destroyClientImage(image); }
static void rcSelectChecksumCalculator(uint32_t protocol, uint32_t) {
    ChecksumCalculatorThreadInfo::setVersion(protocol);
}
static int rcGetNumDisplays() { return 1; }
static int rcGetDisplayWidth(uint32_t) { return s_renderer->getWidth(); }
static int rcGetDisplayHeight(uint32_t) { return s_renderer->getHeight(); }
static int rcGetDisplayDpiX(uint32_t) { return s_renderer->getDpiX(); }
static int rcGetDisplayDpiY(uint32_t) { return s_renderer->getDpiY(); }
static int rcGetDisplayVsyncPeriod(uint32_t) {
    int fps = s_renderer->getFps();
    if (fps <= 0) fps = 60;
    return 1000000000 / fps;
}

static std::vector<Renderable> g_layers;
static std::mutex g_layersLock;

static void rcPostLayer(const char* name, uint32_t colorBuffer, float alpha,
                        int32_t cropL, int32_t cropT, int32_t cropR, int32_t cropB,
                        int32_t frameL, int32_t frameT, int32_t frameR, int32_t frameB) {
    std::lock_guard<std::mutex> lk(g_layersLock);
    g_layers.emplace_back(name ? name : "", colorBuffer, alpha,
                          Rect(frameL, frameT, frameR, frameB),
                          Rect(cropL, cropT, cropR, cropB));
}
static void rcPostAllLayersDone() {
    std::vector<Renderable> layers;
    {
        std::lock_guard<std::mutex> lk(g_layersLock);
        layers.swap(g_layers);
    }
    static std::string lastSig;
    std::string sig;
    for (const auto& r : layers) {
        sig += std::to_string(r.buffer()) + ":" + r.name() + ";";
    }
    if (sig != lastSig) {
        lastSig = sig;
        INFO("postAll n=%zu sig=%s", layers.size(), sig.c_str());
    }
    if (layers.empty()) return;
    s_renderer->draw(layers);
}

static void rcCreateSyncKHR_h(uint32_t type, void* attribs, uint32_t num, uint64_t* out) {
    if (!s_egl.eglCreateSyncKHR) { if (out) *out = 0; return; }
    EGLint buf[10] = {0};
    int pairs = (int)(num / 8);
    if (pairs > 5) pairs = 5;
    const EGLint* src = (const EGLint*)attribs;
    bool hasTerm = false;
    for (int i = 0; i < pairs && src; ++i) {
        buf[i*2] = src[i*2]; buf[i*2+1] = src[i*2+1];
        if (buf[i*2] == EGL_NONE) { hasTerm = true; break; }
    }
    buf[9] = EGL_NONE;
    EGLSyncKHR sync = s_egl.eglCreateSyncKHR(s_renderer->getDisplay(), (EGLenum)type, hasTerm ? buf : (const EGLint*)nullptr);
    if (out) *out = (uint64_t)(uintptr_t)sync;
}
static int rcClientWaitSyncKHR_h(uint64_t sync, uint32_t flags, uint64_t timeout) {
    if (!s_egl.eglClientWaitSyncKHR) return -1;
    return s_egl.eglClientWaitSyncKHR(s_renderer->getDisplay(), (EGLSyncKHR)(uintptr_t)sync, (EGLint)flags, (EGLTimeKHR)timeout);
}
static int rcDestroySyncKHR_h(uint64_t sync) {
    if (!s_egl.eglDestroySyncKHR) return -1;
    return s_egl.eglDestroySyncKHR(s_renderer->getDisplay(), (EGLSyncKHR)(uintptr_t)sync) ? 0 : -1;
}
static int sendfd(int sock, int fd) {
    if (sock < 0) return -1;
    struct msghdr msg = {};
    char buf[CMSG_SPACE(sizeof(int))];
    char dummy = 'f';
    struct iovec io = { &dummy, 1 };
    msg.msg_iov = &io; msg.msg_iovlen = 1;
    msg.msg_control = buf; msg.msg_controllen = sizeof(buf);
    struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET; cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));
    return sendmsg(sock, &msg, 0);
}
static int rcDupNativeFenceFDANDROID_h(uint64_t sync) {
    if (!g_dupFence) {
        if (s_egl.eglGetProcAddress) g_dupFence = (eglDupFenceFn)s_egl.eglGetProcAddress("eglDupNativeFenceFDANDROID");
        if (!g_dupFence) return -1;
    }
    int fd = g_dupFence(s_renderer->getDisplay(), (EGLSyncKHR)(uintptr_t)sync);
    RenderThreadInfo* ti = RenderThreadInfo::get();
    if (ti && ti->m_fdSocket >= 1) sendfd(ti->m_fdSocket, fd);
    return fd;
}

void initRenderControlContext(renderControl_decoder_context_t* dec) {
    dec->rcGetRendererVersion = rcGetRendererVersion;
    dec->rcGetEGLVersion = rcGetEGLVersion;
    dec->rcQueryEGLString = rcQueryEGLString;
    dec->rcGetGLString = rcGetGLString;
    dec->rcGetNumConfigs = rcGetNumConfigs;
    dec->rcGetConfigs = rcGetConfigs;
    dec->rcChooseConfig = rcChooseConfig;
    dec->rcGetFBParam = rcGetFBParam;
    dec->rcCreateContext = rcCreateContext;
    dec->rcDestroyContext = rcDestroyContext;
    dec->rcCreateWindowSurface = rcCreateWindowSurface;
    dec->rcDestroyWindowSurface = rcDestroyWindowSurface;
    dec->rcCreateColorBuffer = rcCreateColorBuffer;
    dec->rcOpenColorBuffer = rcOpenColorBuffer;
    dec->rcCloseColorBuffer = rcCloseColorBuffer;
    dec->rcSetWindowColorBuffer = rcSetWindowColorBuffer;
    dec->rcFlushWindowColorBuffer = rcFlushWindowColorBuffer;
    dec->rcMakeCurrent = rcMakeCurrent;
    dec->rcFBPost = rcFBPost;
    dec->rcFBSetSwapInterval = rcFBSetSwapInterval;
    dec->rcBindTexture = rcBindTexture;
    dec->rcBindRenderbuffer = rcBindRenderbuffer;
    dec->rcColorBufferCacheFlush = rcColorBufferCacheFlush;
    dec->rcReadColorBuffer = rcReadColorBuffer;
    dec->rcUpdateColorBuffer = rcUpdateColorBuffer;
    dec->rcOpenColorBuffer2 = rcOpenColorBuffer2;
    dec->rcCreateClientImage = rcCreateClientImage;
    dec->rcDestroyClientImage = rcDestroyClientImage;
    dec->rcSelectChecksumCalculator = rcSelectChecksumCalculator;
    dec->rcGetNumDisplays = rcGetNumDisplays;
    dec->rcGetDisplayWidth = rcGetDisplayWidth;
    dec->rcGetDisplayHeight = rcGetDisplayHeight;
    dec->rcGetDisplayDpiX = rcGetDisplayDpiX;
    dec->rcGetDisplayDpiY = rcGetDisplayDpiY;
    dec->rcGetDisplayVsyncPeriod = rcGetDisplayVsyncPeriod;
    dec->rcPostLayer = rcPostLayer;
    dec->rcPostAllLayersDone = rcPostAllLayersDone;
    dec->rcCreateSyncKHR = rcCreateSyncKHR_h;
    dec->rcClientWaitSyncKHR = rcClientWaitSyncKHR_h;
    dec->rcDestroySyncKHR = rcDestroySyncKHR_h;
    dec->rcDupNativeFenceFDANDROID = rcDupNativeFenceFDANDROID_h;
    dec->rcFBPost2 = rcFBPost2;
}
