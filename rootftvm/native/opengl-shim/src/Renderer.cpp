#include "Renderer.h"
#include "DispatchTables.h"
#include "RenderThreadInfo.h"
#include "log.h"
#include <GLES2/gl2.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <algorithm>

static FrameBuffer* g_fb = nullptr;

class FrameBuffer::HelperImpl : public ColorBuffer::Helper {
public:
    HelperImpl(FrameBuffer* fb) : mFb(fb) {}
    bool setupContext() override { return mFb->bind_locked(); }
    void teardownContext() override { mFb->unbind_locked(); }
    TextureDraw* getTextureDraw() const override { return mFb->getTextureDraw(); }
private:
    FrameBuffer* mFb;
};

static const char* kVS =
    "attribute vec2 aPos;\n"
    "attribute vec2 aTex;\n"
    "uniform vec2 uScreen;\n"
    "varying vec2 vTex;\n"
    "void main(){\n"
    "  float x = aPos.x / uScreen.x * 2.0 - 1.0;\n"
    "  float y = 1.0 - aPos.y / uScreen.y * 2.0;\n"
    "  gl_Position = vec4(x, y, 0.0, 1.0);\n"
    "  vTex = aTex;\n"
    "}\n";
static const char* kFS =
    "precision mediump float;\n"
    "uniform sampler2D uTex;\n"
    "uniform float uAlpha;\n"
    "varying vec2 vTex;\n"
    "void main(){\n"
    "  vec4 c = texture2D(uTex, vTex);\n"
    "  gl_FragColor = c * uAlpha;\n"
    "}\n";

FrameBuffer::FrameBuffer() {}
FrameBuffer::~FrameBuffer() { finalize(); }
FrameBuffer* FrameBuffer::getFB() {
    if (!g_fb) g_fb = new FrameBuffer();
    return g_fb;
}

static GLuint compileShader(GLenum type, const char* src) {
    GLuint s = s_gles2.glCreateShader(type);
    s_gles2.glShaderSource(s, 1, &src, nullptr);
    s_gles2.glCompileShader(s);
    GLint ok = 0;
    s_gles2.glGetShaderiv(s, GL_COMPILE_STATUS, &ok);
    if (!ok) { char buf[256]; s_gles2.glGetShaderInfoLog(s, sizeof(buf), nullptr, buf); ERROR("shader: %s", buf); }
    return s;
}

void FrameBuffer::ensureLayerProgram() {
    if (m_layerProgram) return;
    GLuint vs = compileShader(GL_VERTEX_SHADER, kVS);
    GLuint fs = compileShader(GL_FRAGMENT_SHADER, kFS);
    m_layerProgram = s_gles2.glCreateProgram();
    s_gles2.glAttachShader(m_layerProgram, vs);
    s_gles2.glAttachShader(m_layerProgram, fs);
    s_gles2.glLinkProgram(m_layerProgram);
    s_gles2.glDeleteShader(vs);
    s_gles2.glDeleteShader(fs);
    m_layerPos = s_gles2.glGetAttribLocation(m_layerProgram, "aPos");
    m_layerTexCoord = s_gles2.glGetAttribLocation(m_layerProgram, "aTex");
    m_layerScreen = s_gles2.glGetUniformLocation(m_layerProgram, "uScreen");
    m_layerTex = s_gles2.glGetUniformLocation(m_layerProgram, "uTex");
    m_layerAlpha = s_gles2.glGetUniformLocation(m_layerProgram, "uAlpha");
}

int FrameBuffer::getEglMajor() const { return (int)m_eglMajor; }
int FrameBuffer::getEglMinor() const { return (int)m_eglMinor; }

bool FrameBuffer::initialize(int width, int height, int xdpi, int ydpi, int fps, bool useSubWindow) {
    std::unique_lock<std::mutex> l(m_lock);
    if (m_initialized) return true;
    m_width = width; m_height = height; m_dpiX = xdpi; m_dpiY = ydpi; m_fps = fps;
    m_useSubWindow = useSubWindow;
    m_eglDisplay = s_egl.eglGetDisplay(EGL_DEFAULT_DISPLAY);
    if (m_eglDisplay == EGL_NO_DISPLAY) { ERROR("eglGetDisplay failed"); return false; }
    if (!s_egl.eglInitialize(m_eglDisplay, &m_eglMajor, &m_eglMinor)) { ERROR("eglInitialize failed"); return false; }
    const char* eglExt = s_egl.eglQueryString(m_eglDisplay, EGL_EXTENSIONS);
    bool surfaceless = eglExt && strstr(eglExt, "EGL_KHR_surfaceless_context");
    s_egl.eglBindAPI(EGL_OPENGL_ES_API);
    GLint cfgAttribs[] = {
        EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_ALPHA_SIZE, 8,
        EGL_DEPTH_SIZE, 0, EGL_STENCIL_SIZE, 0,
        EGL_SURFACE_TYPE, EGL_WINDOW_BIT | EGL_PBUFFER_BIT,
        EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT,
        EGL_NONE
    };
    EGLint n = 0;
    if (!s_egl.eglChooseConfig(m_eglDisplay, cfgAttribs, &m_eglConfig, 1, &n) || n < 1) {
        GLint cfg2[] = { EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8,
                         EGL_SURFACE_TYPE, EGL_WINDOW_BIT | EGL_PBUFFER_BIT,
                         EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT, EGL_NONE };
        if (!s_egl.eglChooseConfig(m_eglDisplay, cfg2, &m_eglConfig, 1, &n) || n < 1) {
            ERROR("eglChooseConfig failed"); return false;
        }
    }
    static const GLint ctxAttribs[] = { EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE };
    m_eglContext = s_egl.eglCreateContext(m_eglDisplay, m_eglConfig, EGL_NO_CONTEXT, ctxAttribs);
    if (m_eglContext == EGL_NO_CONTEXT) { ERROR("eglCreateContext failed"); return false; }
    m_pbufContext = s_egl.eglCreateContext(m_eglDisplay, m_eglConfig, m_eglContext, ctxAttribs);
    if (m_pbufContext == EGL_NO_CONTEXT) m_pbufContext = m_eglContext;
    if (!surfaceless) {
        static const EGLint pb[] = { EGL_WIDTH, 1, EGL_HEIGHT, 1, EGL_NONE };
        m_pbufSurface = s_egl.eglCreatePbufferSurface(m_eglDisplay, m_eglConfig, pb);
    }
    if (!bind_locked()) { ERROR("initial eglMakeCurrent failed"); return false; }
    const char* glext = reinterpret_cast<const char*>(s_gles2.glGetString(GL_EXTENSIONS));
    bool hasOesEglImage = glext && strstr(glext, "GL_OES_EGL_image");
    m_hasEglImageTexture2d = hasOesEglImage && eglExt && strstr(eglExt, "EGL_KHR_gl_texture_2D_image");
    m_hasEglImageRenderbuffer = hasOesEglImage && eglExt && strstr(eglExt, "EGL_KHR_gl_renderbuffer_image");
    m_glVendor = reinterpret_cast<const char*>(s_gles2.glGetString(GL_VENDOR));
    m_glRenderer = reinterpret_cast<const char*>(s_gles2.glGetString(GL_RENDERER));
    m_glVersion = reinterpret_cast<const char*>(s_gles2.glGetString(GL_VERSION));
    if (!m_glVendor) m_glVendor = "";
    if (!m_glRenderer) m_glRenderer = "";
    if (!m_glVersion) m_glVersion = "";
    m_configs = new RendererConfigList(m_eglDisplay);
    m_textureDraw = new TextureDraw(m_eglDisplay);
    m_cbHelper = new HelperImpl(this);
    ensureLayerProgram();
    unbind_locked();
    m_initialized = true;
    INFO("renderer init %dx%d dpi=%d,%d fps=%d eglImage=%d", width, height, xdpi, ydpi, fps, (int)m_hasEglImageTexture2d);
    return true;
}

void FrameBuffer::finalize() {
    if (!m_initialized) return;
    m_colorbuffers.clear(); m_windows.clear(); m_contexts.clear();
    if (m_windowSurface != EGL_NO_SURFACE) { s_egl.eglDestroySurface(m_eglDisplay, m_windowSurface); m_windowSurface = EGL_NO_SURFACE; }
    if (m_pbufSurface != EGL_NO_SURFACE) { s_egl.eglDestroySurface(m_eglDisplay, m_pbufSurface); m_pbufSurface = EGL_NO_SURFACE; }
    if (m_pbufContext != EGL_NO_CONTEXT && m_pbufContext != m_eglContext) s_egl.eglDestroyContext(m_eglDisplay, m_pbufContext);
    if (m_eglContext != EGL_NO_CONTEXT) s_egl.eglDestroyContext(m_eglDisplay, m_eglContext);
    delete m_textureDraw; m_textureDraw = nullptr;
    delete m_cbHelper; m_cbHelper = nullptr;
    delete m_configs; m_configs = nullptr;
    m_initialized = false;
}

bool FrameBuffer::bind_locked() {
    EGLContext prevContext = s_egl.eglGetCurrentContext();
    EGLSurface prevRead = s_egl.eglGetCurrentSurface(EGL_READ);
    EGLSurface prevDraw = s_egl.eglGetCurrentSurface(EGL_DRAW);
    if (!s_egl.eglMakeCurrent(m_eglDisplay, m_pbufSurface, m_pbufSurface, m_pbufContext)) {
        ERROR("bind_locked eglMakeCurrent failed 0x%x", s_egl.eglGetError());
        return false;
    }
    m_prevContext = prevContext; m_prevReadSurf = prevRead; m_prevDrawSurf = prevDraw;
    return true;
}

bool FrameBuffer::unbind_locked() {
    bool ok = s_egl.eglMakeCurrent(m_eglDisplay, m_prevDrawSurf, m_prevReadSurf, m_prevContext);
    m_prevContext = EGL_NO_CONTEXT; m_prevReadSurf = EGL_NO_SURFACE; m_prevDrawSurf = EGL_NO_SURFACE;
    return ok;
}

bool FrameBuffer::bindWindowLocked() {
    if (m_windowSurface == EGL_NO_SURFACE) return false;
    EGLContext prevContext = s_egl.eglGetCurrentContext();
    EGLSurface prevRead = s_egl.eglGetCurrentSurface(EGL_READ);
    EGLSurface prevDraw = s_egl.eglGetCurrentSurface(EGL_DRAW);
    if (!s_egl.eglMakeCurrent(m_eglDisplay, m_windowSurface, m_windowSurface, m_eglContext)) {
        ERROR("bindWindow eglMakeCurrent failed 0x%x", s_egl.eglGetError());
        return false;
    }
    m_prevContext = prevContext; m_prevReadSurf = prevRead; m_prevDrawSurf = prevDraw;
    return true;
}

HandleType FrameBuffer::genHandle() {
    HandleType id;
    do { id = (HandleType)(m_nextHandle++); } while (id == 0 ||
        m_contexts.find(id) != m_contexts.end() ||
        m_windows.find(id) != m_windows.end() ||
        m_colorbuffers.find(id) != m_colorbuffers.end());
    return id;
}

HandleType FrameBuffer::createColorBuffer(int w, int h, GLenum internalFormat) {
    std::unique_lock<std::mutex> l(m_lock);
    ColorBufferPtr cb(ColorBuffer::create(m_eglDisplay, w, h, internalFormat,
                                          m_hasEglImageTexture2d, m_cbHelper));
    if (!cb) return 0;
    HandleType ret = genHandle();
    m_colorbuffers[ret].cb = cb;
    m_colorbuffers[ret].refcount = 1;
    return ret;
}

int FrameBuffer::openColorBuffer(HandleType cb) {
    std::unique_lock<std::mutex> l(m_lock);
    auto it = m_colorbuffers.find(cb);
    if (it == m_colorbuffers.end()) return -1;
    it->second.refcount++;
    return 0;
}

void FrameBuffer::closeColorBuffer(HandleType cb) {
    std::unique_lock<std::mutex> l(m_lock);
    auto it = m_colorbuffers.find(cb);
    if (it == m_colorbuffers.end()) return;
    if (--it->second.refcount == 0) m_colorbuffers.erase(it);
}

HandleType FrameBuffer::createRenderContext(int config, HandleType share, bool isGL2) {
    std::unique_lock<std::mutex> l(m_lock);
    const RendererConfig* rc = m_configs ? m_configs->get(config) : nullptr;
    if (!rc) return 0;
    RenderContextPtr shareCtx(nullptr);
    if (share != 0) {
        auto it = m_contexts.find(share);
        if (it == m_contexts.end()) return 0;
        shareCtx = it->second;
    }
    RenderContext* ctx = RenderContext::create(m_eglDisplay, rc->getEglConfig(),
        shareCtx ? shareCtx->getEGLContext() : EGL_NO_CONTEXT, isGL2);
    if (!ctx) return 0;
    HandleType ret = genHandle();
    m_contexts[ret] = RenderContextPtr(ctx);
    return ret;
}

void FrameBuffer::DestroyRenderContext(HandleType ctx) {
    std::unique_lock<std::mutex> l(m_lock);
    m_contexts.erase(ctx);
}

HandleType FrameBuffer::createWindowSurface(int config, int width, int height) {
    std::unique_lock<std::mutex> l(m_lock);
    const RendererConfig* rc = m_configs ? m_configs->get(config) : nullptr;
    if (!rc) return 0;
    WindowSurface* win = WindowSurface::create(m_eglDisplay, rc->getEglConfig(), width, height);
    if (!win) return 0;
    HandleType ret = genHandle();
    m_windows[ret] = std::make_pair(WindowSurfacePtr(win), (HandleType)0);
    return ret;
}

void FrameBuffer::DestroyWindowSurface(HandleType surface) {
    std::unique_lock<std::mutex> l(m_lock);
    m_windows.erase(surface);
}

bool FrameBuffer::bindContext(HandleType ctx, HandleType draw, HandleType read) {
    std::unique_lock<std::mutex> l(m_lock);
    if (ctx == 0 && draw == 0 && read == 0) {
        s_egl.eglMakeCurrent(m_eglDisplay, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
        RenderThreadInfo* ti = RenderThreadInfo::get();
        if (ti) {
            ti->currContext.reset();
            ti->currDrawSurf.reset();
            ti->currReadSurf.reset();
            ti->m_glDec.setContextData(nullptr);
            ti->m_gl2Dec.setContextData(nullptr);
        }
        return true;
    }
    RenderContextPtr c;
    auto itc = m_contexts.find(ctx);
    if (itc != m_contexts.end()) c = itc->second;
    WindowSurfacePtr d, r;
    auto itd = m_windows.find(draw);
    if (itd != m_windows.end()) d = itd->second.first;
    if (read == draw) r = d;
    else { auto itr = m_windows.find(read); if (itr != m_windows.end()) r = itr->second.first; }
    if (ctx != 0 && !c) { INFO("bindContext missing ctx=%u", ctx); return false; }
    if (draw != 0 && !d) { INFO("bindContext missing draw=%u", draw); return false; }
    if (read != 0 && !r) { INFO("bindContext missing read=%u", read); return false; }
    EGLContext ectx = c ? c->getEGLContext() : EGL_NO_CONTEXT;
    EGLSurface edraw = d ? d->getEGLSurface() : EGL_NO_SURFACE;
    EGLSurface eread = r ? r->getEGLSurface() : EGL_NO_SURFACE;
    if (!s_egl.eglMakeCurrent(m_eglDisplay, edraw, eread, ectx)) {
        INFO("bindContext eglMakeCurrent failed draw=%d read=%d ctx=%d err=0x%x", edraw!=EGL_NO_SURFACE, eread!=EGL_NO_SURFACE, ectx!=EGL_NO_CONTEXT, s_egl.eglGetError());
        return false;
    }
    RenderThreadInfo* ti = RenderThreadInfo::get();
    if (ti) {
        ti->currContext = c;
        ti->currDrawSurf = d;
        ti->currReadSurf = r;
        GLDecoderContextData* ctxData = c ? &c->decoderContextData() : nullptr;
        ti->m_glDec.setContextData(ctxData);
        ti->m_gl2Dec.setContextData(ctxData);
    }
    if (c && d) d->bind(c, WindowSurface::BIND_DRAW);
    if (c && r) r->bind(c, WindowSurface::BIND_READ);
    return true;
}

bool FrameBuffer::setWindowSurfaceColorBuffer(HandleType surface, HandleType cb) {
    std::unique_lock<std::mutex> l(m_lock);
    auto it = m_windows.find(surface);
    auto ic = m_colorbuffers.find(cb);
    if (it == m_windows.end() || ic == m_colorbuffers.end()) return false;
    it->second.first->setColorBuffer(ic->second.cb);
    it->second.second = cb;
    return true;
}

bool FrameBuffer::flushWindowSurfaceColorBuffer(HandleType surface) {
    std::unique_lock<std::mutex> l(m_lock);
    auto it = m_windows.find(surface);
    if (it == m_windows.end()) return false;
    return it->second.first->flushColorBuffer();
}

bool FrameBuffer::bindColorBufferToTexture(HandleType cb) {
    std::unique_lock<std::mutex> l(m_lock);
    auto it = m_colorbuffers.find(cb);
    if (it == m_colorbuffers.end()) return false;
    return it->second.cb->bindToTexture();
}

bool FrameBuffer::bindColorBufferToRenderbuffer(HandleType cb) {
    std::unique_lock<std::mutex> l(m_lock);
    auto it = m_colorbuffers.find(cb);
    if (it == m_colorbuffers.end()) return false;
    return it->second.cb->bindToRenderbuffer();
}

bool FrameBuffer::readColorBuffer(HandleType cb, int x, int y, int w, int h, GLenum format, GLenum type, void* pixels) {
    std::unique_lock<std::mutex> l(m_lock);
    auto it = m_colorbuffers.find(cb);
    if (it == m_colorbuffers.end()) return false;
    it->second.cb->readPixels(x, y, w, h, format, type, pixels);
    return true;
}

bool FrameBuffer::updateColorBuffer(HandleType cb, int x, int y, int w, int h, GLenum format, GLenum type, void* pixels) {
    std::unique_lock<std::mutex> l(m_lock);
    auto it = m_colorbuffers.find(cb);
    if (it == m_colorbuffers.end()) return false;
    it->second.cb->subUpdate(x, y, w, h, format, type, pixels);
    return true;
}

void FrameBuffer::drainRenderContext() {
    std::unique_lock<std::mutex> l(m_lock);
    RenderThreadInfo* ti = RenderThreadInfo::get();
    if (ti) {
        ti->currContext.reset();
        ti->currDrawSurf.reset();
        ti->currReadSurf.reset();
        ti->m_glDec.setContextData(nullptr);
        ti->m_gl2Dec.setContextData(nullptr);
    }
}

void FrameBuffer::drainWindowSurface() {}

HandleType FrameBuffer::createClientImage(HandleType ctx, EGLenum target, GLuint buffer) {
    return 0; (void)ctx; (void)target; (void)buffer;
}
EGLBoolean FrameBuffer::destroyClientImage(HandleType image) { (void)image; return EGL_TRUE; }

bool FrameBuffer::setNativeWindow(void* win) {
    std::unique_lock<std::mutex> l(m_lock);
    if (m_nativeWindow == win) return true;
    if (m_windowSurface != EGL_NO_SURFACE) {
        s_egl.eglMakeCurrent(m_eglDisplay, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
        s_egl.eglDestroySurface(m_eglDisplay, m_windowSurface);
        m_windowSurface = EGL_NO_SURFACE;
    }
    m_nativeWindow = win;
    return true;
}

bool FrameBuffer::resetSubWindow(void* win, int x, int y, int w, int h, int fbw, int fbh, float rotation, float dpi) {
    (void)x; (void)y; (void)rotation; (void)dpi;
    std::unique_lock<std::mutex> l(m_lock);
    if (!m_initialized) return false;
    if (!win) win = m_nativeWindow;
    if (!win) return false;
    if (w <= 0) w = m_width;
    if (h <= 0) h = m_height;
    int oldWinW = m_winWidth, oldWinH = m_winHeight;
    bool needCreate = (m_windowSurface == EGL_NO_SURFACE) || (m_nativeWindow != win) || (oldWinW != w) || (oldWinH != h);
    if (fbw > 0) m_width = fbw;
    if (fbh > 0) m_height = fbh;
    m_winWidth = w; m_winHeight = h;
    if (!needCreate) return true;
    if (m_windowSurface != EGL_NO_SURFACE) {
        s_egl.eglMakeCurrent(m_eglDisplay, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
        s_egl.eglDestroySurface(m_eglDisplay, m_windowSurface);
        m_windowSurface = EGL_NO_SURFACE;
    }
    m_nativeWindow = win;
    m_windowSurface = s_egl.eglCreateWindowSurface(m_eglDisplay, m_eglConfig,
        (EGLNativeWindowType)win, nullptr);
    if (m_windowSurface == EGL_NO_SURFACE) {
        ERROR("eglCreateWindowSurface failed 0x%x", s_egl.eglGetError());
        return false;
    }
    INFO("window surface created %dx%d win=%p", w, h, win);
    return true;
}

bool FrameBuffer::setupSubWindow(void* win, int x, int y, int w, int h, int display, int rotation, float dpiX, float dpiY) {
    (void)display; (void)rotation; (void)dpiX; (void)dpiY;
    return resetSubWindow(win, x, y, w, h, w, h, 0.0f, 1.0f);
}

void FrameBuffer::removeSubWindow(void* win) {
    std::unique_lock<std::mutex> l(m_lock);
    if (win && m_nativeWindow && win != m_nativeWindow) return;
    if (m_windowSurface != EGL_NO_SURFACE) {
        s_egl.eglMakeCurrent(m_eglDisplay, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
        s_egl.eglDestroySurface(m_eglDisplay, m_windowSurface);
        m_windowSurface = EGL_NO_SURFACE;
    }
    m_nativeWindow = nullptr;
}

bool FrameBuffer::draw(const std::vector<Renderable>& layers) {
    std::unique_lock<std::mutex> l(m_lock);
    if (layers.empty()) return true;
    bool anyValid = false;
    for (const auto& r : layers) {
        auto it = m_colorbuffers.find(r.buffer());
        if (it != m_colorbuffers.end() && it->second.cb->getWidth() > 0 && it->second.cb->getHeight() > 0) {
            anyValid = true;
            break;
        }
    }
    if (!anyValid) return true;
    m_lastLayers = layers;
    if (!m_initialized || m_windowSurface == EGL_NO_SURFACE) return false;
    if (!bindWindowLocked()) return false;
    ensureLayerProgram();
    int vw = m_winWidth > 0 ? m_winWidth : m_width;
    int vh = m_winHeight > 0 ? m_winHeight : m_height;
    s_gles2.glViewport(0, 0, vw, vh);
    s_gles2.glDisable(GL_DEPTH_TEST);
    s_gles2.glDisable(GL_CULL_FACE);
    s_gles2.glDisable(GL_SCISSOR_TEST);
    s_gles2.glColorMask(GL_TRUE, GL_TRUE, GL_TRUE, GL_TRUE);
    s_gles2.glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
    s_gles2.glClear(GL_COLOR_BUFFER_BIT);
    s_gles2.glEnable(GL_BLEND);
    s_gles2.glBlendFuncSeparate(GL_ONE, GL_ONE_MINUS_SRC_ALPHA, GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
    s_gles2.glUseProgram(m_layerProgram);
    s_gles2.glUniform2f(m_layerScreen, (float)vw, (float)vh);
    s_gles2.glUniform1i(m_layerTex, 0);
    s_gles2.glActiveTexture(GL_TEXTURE0);
    for (const auto& r : layers) {
        auto it = m_colorbuffers.find(r.buffer());
        if (it == m_colorbuffers.end()) continue;
        ColorBufferPtr cb = it->second.cb;
        int cw = (int)cb->getWidth(), ch = (int)cb->getHeight();
        if (cw <= 0 || ch <= 0) continue;
        Rect sr = r.screen_position();
        Rect cr = r.crop();
        if (cr.width() <= 0 || cr.height() <= 0) cr = Rect(0, 0, cw, ch);
        // Layer coordinates are in the guest framebuffer space (m_width x m_height);
        // scale them into the current host window viewport so a smaller SurfaceView
        // shows the complete desktop instead of cropping it.
        float scaleX = (m_width > 0) ? (float)vw / (float)m_width : 1.0f;
        float scaleY = (m_height > 0) ? (float)vh / (float)m_height : 1.0f;
        float x0 = (float)sr.left() * scaleX, y0 = (float)sr.top() * scaleY;
        float x1 = (float)sr.right() * scaleX, y1 = (float)sr.bottom() * scaleY;
        float u0 = (float)cr.left() / cw, v0 = (float)cr.top() / ch;
        float u1 = (float)cr.right() / cw, v1 = (float)cr.bottom() / ch;
        float verts[16] = {
            x0, y0, u0, v0,
            x0, y1, u0, v1,
            x1, y0, u1, v0,
            x1, y1, u1, v1,
        };
        s_gles2.glBindTexture(GL_TEXTURE_2D, cb->getTexture());
        s_gles2.glUniform1f(m_layerAlpha, r.alpha());
        s_gles2.glEnableVertexAttribArray(m_layerPos);
        s_gles2.glEnableVertexAttribArray(m_layerTexCoord);
        s_gles2.glVertexAttribPointer(m_layerPos, 2, GL_FLOAT, GL_FALSE, 16, verts);
        s_gles2.glVertexAttribPointer(m_layerTexCoord, 2, GL_FLOAT, GL_FALSE, 16, verts + 2);
        s_gles2.glDrawArrays(GL_TRIANGLE_STRIP, 0, 4);
    }
    s_gles2.glDisableVertexAttribArray(m_layerPos);
    s_gles2.glDisableVertexAttribArray(m_layerTexCoord);
    GLenum de = s_gles2.glGetError();
    if (de != GL_NO_ERROR) { static int errSeq = 0; if (++errSeq <= 5) ERROR("draw err=0x%x layers=%zu vp=%dx%d", de, layers.size(), vw, vh); }
    s_egl.eglSwapBuffers(m_eglDisplay, m_windowSurface);
    unbind_locked();
    return true;
}

bool FrameBuffer::postColorBuffer(HandleType cb, bool inSwap) {
    (void)inSwap;
    int w = 0, h = 0;
    {
        std::unique_lock<std::mutex> l(m_lock);
        auto it = m_colorbuffers.find(cb);
        if (it == m_colorbuffers.end()) return false;
        w = (int)it->second.cb->getWidth();
        h = (int)it->second.cb->getHeight();
        if (w <= 0 || h <= 0) return false;
    }
    int dw = getWidth() > 0 ? getWidth() : w;
    int dh = getHeight() > 0 ? getHeight() : h;
    Renderable r(std::string("post"), cb, 1.0f, Rect(0, 0, dw, dh), Rect(0, 0, w, h));
    std::vector<Renderable> layers; layers.push_back(r);
    return draw(layers);
}

bool FrameBuffer::repaintDisplay() {
    std::vector<Renderable> layers;
    { std::unique_lock<std::mutex> l(m_lock); layers = m_lastLayers; }
    if (layers.empty()) return false;
    return draw(layers);
}
