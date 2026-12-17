#ifndef _LIB_OPENGL_RENDER_THREAD_INFO_H
#define _LIB_OPENGL_RENDER_THREAD_INFO_H

#include "RenderContext.h"
#include "WindowSurface.h"

#include "GLESv1Decoder.h"
#include "GLESv2Decoder.h"

#include "renderControl_dec.h"

#include <set>

typedef uint32_t HandleType;
typedef std::set<HandleType> ThreadContextSet;
typedef std::set<HandleType> WindowSurfaceSet;

struct RenderThreadInfo {
  RenderThreadInfo();

  ~RenderThreadInfo();
  void setFdSocket(int fd) { m_fdSocket = fd; }

  static RenderThreadInfo* get();

  RenderContextPtr currContext;
  WindowSurfacePtr currDrawSurf;
  WindowSurfacePtr currReadSurf;

  GLESv1Decoder m_glDec;
  GLESv2Decoder m_gl2Dec;
  renderControl_decoder_context_t m_rcDec;

  int m_fdSocket = -1;
  ThreadContextSet m_contextSet;
  WindowSurfaceSet m_windowSet;
};

#endif
