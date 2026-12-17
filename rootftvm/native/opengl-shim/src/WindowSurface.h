#ifndef _LIBRENDER_WINDOW_SURFACE_H
#define _LIBRENDER_WINDOW_SURFACE_H

#include "ColorBuffer.h"
#include "RenderContext.h"

#include <EGL/egl.h>
#include <GLES/gl.h>

class WindowSurface {
 public:
  static WindowSurface* create(EGLDisplay display, EGLConfig config, int width,
                               int height);

  ~WindowSurface();

  EGLSurface getEGLSurface() const { return mSurface; }

  void setColorBuffer(ColorBufferPtr p_colorBuffer);

  bool flushColorBuffer();

  enum BindType { BIND_READ,
                  BIND_DRAW,
                  BIND_READDRAW };

  void bind(RenderContextPtr p_ctx, BindType p_bindType);

 private:
  WindowSurface();
  WindowSurface(const WindowSurface& other);

  explicit WindowSurface(EGLDisplay display, EGLConfig config);

  bool resize(unsigned int p_width, unsigned int p_height);

 private:
  EGLSurface mSurface;
  ColorBufferPtr mAttachedColorBuffer;
  RenderContextPtr mReadContext;
  RenderContextPtr mDrawContext;
  GLuint mWidth;
  GLuint mHeight;
  EGLConfig mConfig;
  EGLDisplay mDisplay;
};

typedef std::shared_ptr<WindowSurface> WindowSurfacePtr;

#endif  
