#ifndef _LIBRENDER_RENDER_CONTEXT_H
#define _LIBRENDER_RENDER_CONTEXT_H

#include "GLDecoderContextData.h"

#include <EGL/egl.h>

#include <memory>

class RenderContext {
 public:
  static RenderContext* create(EGLDisplay display, EGLConfig config,
                               EGLContext sharedContext, bool isGL2 = false);

  ~RenderContext();

  EGLContext getEGLContext() const { return mContext; }

  bool isGL2() const { return mIsGl2; }

  GLDecoderContextData& decoderContextData() { return mContextData; }

 private:
  RenderContext();

  RenderContext(EGLDisplay display, EGLContext context, bool isGl2);

 private:
  EGLDisplay mDisplay;
  EGLContext mContext;
  bool mIsGl2;
  GLDecoderContextData mContextData;
};

typedef std::shared_ptr<RenderContext> RenderContextPtr;

#endif  
