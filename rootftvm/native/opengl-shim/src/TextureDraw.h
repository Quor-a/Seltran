
#ifndef TEXTURE_DRAW_H
#define TEXTURE_DRAW_H

#include <EGL/egl.h>
#include <GLES2/gl2.h>

class TextureDraw {
 public:
  TextureDraw(EGLDisplay display);

  ~TextureDraw();

  bool draw(GLuint texture);

 private:
  GLuint mVertexShader;
  GLuint mFragmentShader;
  GLuint mProgram;
  GLint mPositionSlot;
  GLint mInCoordSlot;
  GLint mTextureSlot;
  GLuint mVertexBuffer;
  GLuint mIndexBuffer;
};

#endif  
