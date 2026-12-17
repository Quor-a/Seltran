#include "WindowSurface.h"
#include "RendererConfig.h"
#include "log.h"

#include "OpenGLESDispatch/EGLDispatch.h"

#include <GLES/glext.h>

#include <stdio.h>
#include <string.h>

WindowSurface::WindowSurface(EGLDisplay display, EGLConfig config)
    : mSurface(NULL),
      mAttachedColorBuffer(NULL),
      mReadContext(NULL),
      mDrawContext(NULL),
      mWidth(0),
      mHeight(0),
      mConfig(config),
      mDisplay(display) {}

WindowSurface::~WindowSurface() {
  if (mSurface) {
    s_egl.eglDestroySurface(mDisplay, mSurface);
  }
}

WindowSurface *WindowSurface::create(EGLDisplay display, EGLConfig config,
                                     int p_width, int p_height) {
  WindowSurface *win = new WindowSurface(display, config);
  if (!win) {
    return NULL;
  }

  if (!win->resize(p_width, p_height)) {
    delete win;
    return NULL;
  }

  return win;
}

void WindowSurface::setColorBuffer(ColorBufferPtr p_colorBuffer) {
  mAttachedColorBuffer = p_colorBuffer;

  unsigned int cbWidth = mAttachedColorBuffer->getWidth();
  unsigned int cbHeight = mAttachedColorBuffer->getHeight();

  if (cbWidth != mWidth || cbHeight != mHeight) {
    resize(cbWidth, cbHeight);
  }
}

void WindowSurface::bind(RenderContextPtr p_ctx, BindType p_bindType) {
  if (p_bindType == BIND_READ) {
    mReadContext = p_ctx;
  } else if (p_bindType == BIND_DRAW) {
    mDrawContext = p_ctx;
  } else if (p_bindType == BIND_READDRAW) {
    mReadContext = p_ctx;
    mDrawContext = p_ctx;
  }
}

bool WindowSurface::flushColorBuffer() {
  if (!mAttachedColorBuffer) {
    return true;
  }
  if (!mWidth || !mHeight) {
    return false;
  }

  if (mAttachedColorBuffer->getWidth() != mWidth ||
      mAttachedColorBuffer->getHeight() != mHeight) {
    ERROR("Dimensions do not match");
    return false;
  }

  if (!mDrawContext) {
    ERROR("Draw context is NULL");
    return false;
  }

  EGLContext prevContext = s_egl.eglGetCurrentContext();
  EGLSurface prevReadSurf = s_egl.eglGetCurrentSurface(EGL_READ);
  EGLSurface prevDrawSurf = s_egl.eglGetCurrentSurface(EGL_DRAW);

  if (!s_egl.eglMakeCurrent(mDisplay, mSurface, mSurface,
                            mDrawContext->getEGLContext())) {
    ERROR("Failed to make draw context current");
    return false;
  }

  mAttachedColorBuffer->blitFromCurrentReadBuffer();

  s_egl.eglMakeCurrent(mDisplay, prevDrawSurf, prevReadSurf, prevContext);

  return true;
}

bool WindowSurface::resize(unsigned int p_width, unsigned int p_height) {
  if (mSurface && mWidth == p_width && mHeight == p_height) {
    return true;
  }

  EGLContext prevContext = s_egl.eglGetCurrentContext();
  EGLSurface prevReadSurf = s_egl.eglGetCurrentSurface(EGL_READ);
  EGLSurface prevDrawSurf = s_egl.eglGetCurrentSurface(EGL_DRAW);
  EGLSurface prevPbuf = mSurface;
  bool needRebindContext =
      mSurface && (prevReadSurf == mSurface || prevDrawSurf == mSurface);

  if (needRebindContext) {
    s_egl.eglMakeCurrent(mDisplay, EGL_NO_SURFACE, EGL_NO_SURFACE,
                         EGL_NO_CONTEXT);
  }

  if (mSurface) {
    s_egl.eglDestroySurface(mDisplay, mSurface);
    mSurface = NULL;
  }

  const EGLint pbufAttribs[5] = {
      EGL_WIDTH, static_cast<EGLint>(p_width),
      EGL_HEIGHT, static_cast<EGLint>(p_height),
      EGL_NONE,
  };

  mSurface = s_egl.eglCreatePbufferSurface(mDisplay, mConfig, pbufAttribs);
  if (mSurface == EGL_NO_SURFACE) {
    ERROR("Failed to create/resize pbuffer");
    return false;
  }

  mWidth = p_width;
  mHeight = p_height;

  if (needRebindContext) {
    s_egl.eglMakeCurrent(
        mDisplay, (prevDrawSurf == prevPbuf) ? mSurface : prevDrawSurf,
        (prevReadSurf == prevPbuf) ? mSurface : prevReadSurf, prevContext);
  }

  return true;
}
