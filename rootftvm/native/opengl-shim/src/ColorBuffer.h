#ifndef _LIBRENDER_COLORBUFFER_H
#define _LIBRENDER_COLORBUFFER_H

#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES/gl.h>

#include <memory>

class TextureDraw;
class TextureResize;

class ColorBuffer {
 public:
  class Helper {
   public:
    Helper() {}
    virtual ~Helper() {}
    virtual bool setupContext() = 0;
    virtual void teardownContext() = 0;
    virtual TextureDraw* getTextureDraw() const = 0;
  };

  static ColorBuffer* create(EGLDisplay p_display, int p_width, int p_height,
                             GLenum p_internalFormat,
                             bool has_eglimage_texture_2d, Helper* helper);

  ~ColorBuffer();

  GLuint getWidth() const { return m_width; }
  GLuint getHeight() const { return m_height; }
  GLuint getTexture() const { return m_tex; }

  void readPixels(int x, int y, int width, int height, GLenum p_format,
                  GLenum p_type, void* pixels);

  void subUpdate(int x, int y, int width, int height, GLenum p_format,
                 GLenum p_type, void* pixels);

  bool bindToTexture();

  bool bindToRenderbuffer();

  bool blitFromCurrentReadBuffer();

  void readback(unsigned char* img);

  void bind();

 private:
  ColorBuffer();  

  explicit ColorBuffer(EGLDisplay display, Helper* helper);

 private:
  GLuint m_tex;
  GLuint m_blitTex;
  EGLImageKHR m_eglImage;
  EGLImageKHR m_blitEGLImage;
  GLuint m_width;
  GLuint m_height;
  GLuint m_fbo;
  GLenum m_internalFormat;
  EGLDisplay m_display;
  Helper* m_helper;
  TextureResize* m_resizer;
};

typedef std::shared_ptr<ColorBuffer> ColorBufferPtr;

#endif
