#include "Renderer.h"
#include "RenderThreadInfo.h"
#include "ChecksumCalculatorThreadInfo.h"
#include "RenderControl.h"
#include "ReadBuffer.h"
#include "UnixStream.h"
#include "DispatchTables.h"
#include "core/common/sockets.h"
#include "log.h"
#include <pthread.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <string.h>
#include <stdio.h>
#include <vector>
#include <thread>
#include <mutex>
#include <atomic>
#include <string>
#include "seltran_paths.h"

extern void* gfx_gles1_get_proc(const char*, void*);
extern void* gfx_gles2_get_proc(const char*, void*);

static const char* mainSockPath() {
    static char path[320];
    snprintf(path, sizeof(path), "%s/rootfs/opengles", seltran_data_dir());
    return path;
}
static const char* fdSockPath() {
    static char path[320];
    snprintf(path, sizeof(path), "%s/rootfs/opengles2", seltran_data_dir());
    return path;
}

class RenderThread {
public:
    RenderThread(IOStream* stream, std::mutex* lock, int fdSock)
        : m_stream(stream), m_lock(lock), m_fdSock(fdSock) {}
    ~RenderThread() { delete m_stream; if (m_fdSock >= 0) close(m_fdSock); }
    void start() { m_thread = std::thread([this]{ run(); }); }
    void join() { if (m_thread.joinable()) m_thread.join(); }
private:
    void run() {
        ChecksumCalculatorThreadInfo checksumInfo;
        RenderThreadInfo tInfo;
        tInfo.m_fdSocket = m_fdSock;
        tInfo.m_glDec.initGL(gfx_gles1_get_proc, nullptr);
        tInfo.m_gl2Dec.initGL(gfx_gles2_get_proc, nullptr);
        initRenderControlContext(&tInfo.m_rcDec);
        ReadBuffer readBuf(4 * 1024 * 1024);
        while (true) {
            int stat = readBuf.getData(m_stream);
            if (stat <= 0) break;
            while (readBuf.validData() > 0) {
                size_t last = 0;
                {
                    std::lock_guard<std::mutex> lk(*m_lock);
                    last = tInfo.m_glDec.decode(readBuf.buf(), readBuf.validData(), m_stream);
                    if (last == 0)
                        last = tInfo.m_gl2Dec.decode(readBuf.buf(), readBuf.validData(), m_stream);
                    if (last == 0)
                        last = tInfo.m_rcDec.decode(readBuf.buf(), readBuf.validData(), m_stream);
                }
                if (last == 0) break;
                readBuf.consume(last);
            }
        }
        s_renderer->bindContext(0, 0, 0);
        s_renderer->drainWindowSurface();
        s_renderer->drainRenderContext();
    }
    IOStream* m_stream;
    std::mutex* m_lock;
    int m_fdSock;
    std::thread m_thread;
};

class RenderServer {
public:
    RenderServer() {}
    ~RenderServer() { stop(); }
    bool create(char* addr, size_t addrLen) {
        (void)addrLen;
        m_listen = new UnixStream(10000);
        char local[256] = {0};
        if (m_listen->listen(local) < 0) { ERROR("listen failed"); delete m_listen; m_listen = nullptr; return false; }
        if (addr) snprintf(addr, 256, "%s", local);
        unlink(fdSockPath());
        m_fdServer = seltran::socketLocalServer(fdSockPath(), SOCK_STREAM);
        if (m_fdServer < 0) { ERROR("fd server listen failed"); }
        m_addr = local;
        return true;
    }
    void run() {
        while (!m_stop) {
            SocketStream* stream = m_listen ? m_listen->accept() : nullptr;
            if (!stream) break;
            uint32_t flags = 0;
            const unsigned char* r = stream->readFully(&flags, 4);
            if (!r) { delete stream; break; }
            if (flags & 1) { delete stream; break; }
            int fdSock = -1;
            if (m_fdServer >= 0) {
                fdSock = seltran::socketAccept(m_fdServer);
            }
            RenderThread* rt = new RenderThread(stream, &m_lock, fdSock);
            m_threads.push_back(rt);
            rt->start();
        }
        for (auto* rt : m_threads) { rt->join(); delete rt; }
        m_threads.clear();
    }
    void stop() {
        m_stop = true;
    }
    const std::string& address() const { return m_addr; }
private:
    UnixStream* m_listen = nullptr;
    int m_fdServer = -1;
    std::string m_addr;
    std::vector<RenderThread*> m_threads;
    std::mutex m_lock;
    std::atomic<bool> m_stop{false};
};

static RenderServer* g_server = nullptr;
static std::atomic<bool> g_rendererStarted{false};
static char g_socketAddr[256] = {0};

extern "C" {

int initLibrary() {
    if (!gfx_egl_dispatch_init()) return -1;
    gfx_gles1_dispatch_init();
    gfx_gles2_dispatch_init();
    return 0;
}

int initOpenGLRenderer(int width, int height, int xdpi, int ydpi, int fps,
                       int useSubWindow, char* addr, size_t addrLen,
                       void* logFn, void* ctxLogFn, void* crashFn) {
    (void)logFn; (void)ctxLogFn; (void)crashFn;
    if (initLibrary() < 0) return -1;
    if (!s_renderer->initialize(width, height, xdpi, ydpi, fps, useSubWindow != 0)) return -1;
    if (useSubWindow) {
        g_server = new RenderServer();
        char local[256] = {0};
        if (!g_server->create(local, sizeof(local))) return -1;
        if (addr) {
            size_t n = strlen(local);
            if (addrLen > 0 && n >= addrLen) n = addrLen - 1;
            memcpy(addr, local, n); addr[n] = 0;
        }
        snprintf(g_socketAddr, sizeof(g_socketAddr), "%s", local);
    }
    return 0;
}

int startOpenGLRenderer(void* win, int width, int height, int xdpi, int ydpi, int fps) {
    if (g_rendererStarted.exchange(true)) return 0;
    if (initOpenGLRenderer(width, height, xdpi, ydpi, fps, 1, g_socketAddr, sizeof(g_socketAddr), nullptr, nullptr, nullptr) < 0) {
        g_rendererStarted = false;
        return -1;
    }
    s_renderer->setNativeWindow(win);
    s_renderer->resetSubWindow(win, 0, 0, width, height, width, height, 1.0f, 0.0f);
    if (g_server) g_server->run();
    return 0;
}

int stopOpenGLRenderer() {
    if (g_server) {
        UnixStream stopStream(100);
        char addr[256];
        snprintf(addr, sizeof(addr), "%s", g_socketAddr[0] ? g_socketAddr : mainSockPath());
        if (stopStream.connect(addr) >= 0) {
            uint32_t flags = 1;
            stopStream.writeFully(&flags, 4);
            stopStream.commitBuffer(0);
        }
        g_server->stop();
    }
    g_rendererStarted = false;
    return 0;
}

int setNativeWindow(void* win) {
    if (!s_renderer) return -1;
    return s_renderer->setNativeWindow(win) ? 0 : -1;
}

int resetSubWindow(void* win, int wx, int wy, int ww, int wh, int fbw, int fbh, float dpr, float zRot) {
    if (!s_renderer) return -1;
    return s_renderer->resetSubWindow(win, wx, wy, ww, wh, fbw, fbh, dpr, zRot) ? 0 : -1;
}

int removeSubWindow(void* win) {
    if (!s_renderer) return -1;
    s_renderer->removeSubWindow(win);
    return 0;
}

int destroyOpenGLSubwindow() { return removeSubWindow(nullptr); }
void repaintOpenGLDisplay() { s_renderer->repaintDisplay(); }
void setOpenGLDisplayRotation(float rot) { s_renderer->setDisplayRotation(rot); }
void setOpenGLDisplayTranslation(float x, float y) { s_renderer->setDisplayTranslation(x, y); }
int showOpenGLSubwindow(void* win, int x, int y, int w, int h, int display, int rotation) {
    return s_renderer->setupSubWindow(win, x, y, w, h, display, rotation, 0, 0) ? 0 : -1;
}
void setPostCallback(void* cb, void* userData) { s_renderer->setPostCallback(cb, userData); }
void setStreamMode(int mode) { (void)mode; }
void getHardwareStrings(char** vendor, char** renderer, char** version) {
    const char* v; const char* r; const char* ver;
    s_renderer->getGLStrings(&v, &r, &ver);
    if (vendor) *vendor = strdup(v ? v : "");
    if (renderer) *renderer = strdup(r ? r : "");
    if (version) *version = strdup(ver ? ver : "");
}
int stopOpenGLSubwindow() { return 0; }
}
