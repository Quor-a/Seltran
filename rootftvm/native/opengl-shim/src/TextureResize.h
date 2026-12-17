#ifndef _LIBRENDER_TEXTURERESIZE_H
#define _LIBRENDER_TEXTURERESIZE_H

#include <GLES2/gl2.h>

class TextureResize {
 public:
  TextureResize(GLuint width, GLuint height);
  ~TextureResize();

  GLuint update(GLuint texture);

  struct Framebuffer {
    GLuint texture = 0;
    GLuint framebuffer = 0;
    GLuint program = 0;
    GLuint aPosition = 0;
    GLuint uTexture = 0;
  };

 private:
  void setupFramebuffers(unsigned int factor);
  void resize(GLuint texture);

 private:
  GLuint mWidth;
  GLuint mHeight;
  unsigned int mFactor;
  Framebuffer mFBWidth;
  Framebuffer mFBHeight;
  GLuint mVertexBuffer;
};

#endif
