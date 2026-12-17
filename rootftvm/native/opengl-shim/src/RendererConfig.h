
#ifndef _LIBRENDER_FB_CONFIG_H
#define _LIBRENDER_FB_CONFIG_H

#include <EGL/egl.h>
#include <GLES/gl.h>

#include <stddef.h>

class RendererConfig {
 public:
  ~RendererConfig();

  EGLConfig getEglConfig() const { return mEglConfig; }

  GLuint getDepthSize() const { return getAttribValue(0); }

  GLuint getStencilSize() const { return getAttribValue(1); }

  GLuint getRenderableType() const { return getAttribValue(2); }

  GLuint getSurfaceType() const { return getAttribValue(3); }

  GLint getConfigId() const { return static_cast<GLint>(getAttribValue(4)); }

 private:
  RendererConfig();
  RendererConfig(RendererConfig& other);

  explicit RendererConfig(EGLConfig hostConfig, EGLDisplay hostDisplay);

  friend class RendererConfigList;

  GLuint getAttribValue(int n) const {
    return mAttribValues ? mAttribValues[n] : 0U;
  }

  EGLConfig mEglConfig;
  GLint* mAttribValues;
};

class RendererConfigList {
 public:
  explicit RendererConfigList(EGLDisplay display);

  ~RendererConfigList();

  bool empty() const { return mCount == 0; }

  size_t size() const { return static_cast<size_t>(mCount); }

  const RendererConfig* get(int guestId) const {
    if (guestId >= 0 && guestId < mCount) {
      return mConfigs[guestId];
    } else {
      return NULL;
    }
  }

  EGLint chooseConfig(const EGLint* attribs, EGLint* configs,
                      EGLint configsSize) const;

  void getPackInfo(EGLint* mumConfigs, EGLint* numAttribs) const;

  EGLint packConfigs(GLuint bufferByteSize, GLuint* buffer) const;

 private:
  RendererConfigList();
  RendererConfigList(const RendererConfigList& other);

  int mCount;
  RendererConfig** mConfigs;
  EGLDisplay mDisplay;
};

#endif  
