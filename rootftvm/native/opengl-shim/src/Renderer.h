#pragma once
#include "ColorBuffer.h"
#include "RenderContext.h"
#include "RendererConfig.h"
#include "TextureDraw.h"
#include "WindowSurface.h"
#include "Renderable.h"
#include <EGL/egl.h>
#include <GLES2/gl2.h>
#include <map>
#include <mutex>
#include <vector>
#include <stdint.h>

typedef uint32_t HandleType;
struct ColorBufferRef { ColorBufferPtr cb; uint32_t refcount; };
typedef std::map<HandleType, RenderContextPtr> RenderContextMap;
typedef std::map<HandleType, std::pair<WindowSurfacePtr, HandleType>> WindowSurfaceMap;
typedef std::map<HandleType, ColorBufferRef> ColorBufferMap;

class FrameBuffer {
public:
    FrameBuffer();
    ~FrameBuffer();
    bool initialize(int width, int height, int xdpi, int ydpi, int fps, bool useSubWindow);
    void finalize();
    const RendererConfigList* getConfigs() const { return m_configs; }
    void getGLStrings(const char** vendor, const char** renderer, const char** version) const {
        *vendor = m_glVendor; *renderer = m_glRenderer; *version = m_glVersion;
    }
    EGLDisplay getDisplay() const { return m_eglDisplay; }
    TextureDraw* getTextureDraw() const { return m_textureDraw; }
    HandleType createColorBuffer(int w, int h, GLenum internalFormat);
    int openColorBuffer(HandleType cb);
    void closeColorBuffer(HandleType cb);
    HandleType createRenderContext(int config, HandleType share, bool isGL2);
    void DestroyRenderContext(HandleType ctx);
    HandleType createWindowSurface(int config, int width, int height);
    void DestroyWindowSurface(HandleType surface);
    bool bindContext(HandleType ctx, HandleType draw, HandleType read);
    bool setWindowSurfaceColorBuffer(HandleType surface, HandleType cb);
    bool flushWindowSurfaceColorBuffer(HandleType surface);
    bool bindColorBufferToTexture(HandleType cb);
    bool bindColorBufferToRenderbuffer(HandleType cb);
    bool readColorBuffer(HandleType cb, int x, int y, int w, int h, GLenum format, GLenum type, void* pixels);
    bool updateColorBuffer(HandleType cb, int x, int y, int w, int h, GLenum format, GLenum type, void* pixels);
    void drainRenderContext();
    void drainWindowSurface();
    HandleType createClientImage(HandleType ctx, EGLenum target, GLuint buffer);
    EGLBoolean destroyClientImage(HandleType image);
    bool bind_locked();
    bool unbind_locked();
    void setPostCallback(void* cb, void* userData) { (void)cb; (void)userData; }

    bool setNativeWindow(void* win);
    bool resetSubWindow(void* win, int x, int y, int w, int h, int fbw, int fbh, float rotation, float dpi);
    bool setupSubWindow(void* win, int x, int y, int w, int h, int display, int rotation, float dpiX, float dpiY);
    void removeSubWindow(void* win);
    bool draw(const std::vector<Renderable>& layers);
    bool postColorBuffer(HandleType cb, bool inSwap = false);
    void setDisplayRotation(float rot) { (void)rot; }
    void setDisplayTranslation(float x, float y) { (void)x; (void)y; }
    bool repaintDisplay();
    int getWidth() const { return m_width; }
    int getHeight() const { return m_height; }
    int getDpiX() const { return m_dpiX; }
    int getDpiY() const { return m_dpiY; }
    int getFps() const { return m_fps; }
    int getEglMajor() const;
    int getEglMinor() const;

    static FrameBuffer* getFB();
private:
    class HelperImpl;
    HandleType genHandle();
    bool bindWindowLocked();
    void ensureLayerProgram();
    EGLDisplay m_eglDisplay = EGL_NO_DISPLAY;
    EGLConfig m_eglConfig = nullptr;
    EGLContext m_eglContext = EGL_NO_CONTEXT;
    EGLContext m_pbufContext = EGL_NO_CONTEXT;
    EGLSurface m_pbufSurface = EGL_NO_SURFACE;
    EGLSurface m_windowSurface = EGL_NO_SURFACE;
    void* m_nativeWindow = nullptr;
    int m_width = 0, m_height = 0, m_dpiX = 0, m_dpiY = 0, m_fps = 0;
    int m_winWidth = 0, m_winHeight = 0;
    uint64_t m_nextHandle = 1;
    EGLContext m_prevContext = EGL_NO_CONTEXT;
    EGLSurface m_prevReadSurf = EGL_NO_SURFACE;
    EGLSurface m_prevDrawSurf = EGL_NO_SURFACE;
    EGLint m_eglMajor = 0, m_eglMinor = 0;
    bool m_useSubWindow = false;
    bool m_hasEglImageTexture2d = false;
    bool m_hasEglImageRenderbuffer = false;
    bool m_initialized = false;
    RendererConfigList* m_configs = nullptr;
    HelperImpl* m_cbHelper = nullptr;
    TextureDraw* m_textureDraw = nullptr;
    ColorBufferMap m_colorbuffers;
    RenderContextMap m_contexts;
    WindowSurfaceMap m_windows;
    std::mutex m_lock;
    const char* m_glVendor = "";
    const char* m_glRenderer = "";
    const char* m_glVersion = "";
    GLuint m_layerProgram = 0;
    GLint m_layerPos = -1, m_layerTexCoord = -1, m_layerScreen = -1, m_layerTex = -1, m_layerAlpha = -1;
    std::vector<Renderable> m_lastLayers;
};

#define s_renderer FrameBuffer::getFB()
