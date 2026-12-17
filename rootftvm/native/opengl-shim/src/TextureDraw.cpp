
#include "TextureDraw.h"
#include "DispatchTables.h"
#include "log.h"

#include <math.h>
#include <string.h>
#include <vector>

#include <stdio.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846264338327
#endif

namespace {

GLuint createShader(GLint shaderType, const char* shaderText) {
  GLuint shader = s_gles2.glCreateShader(shaderType);
  if (!shader) {
    return 0;
  }
  const GLchar* text = static_cast<const GLchar*>(shaderText);
  const GLint textLen = ::strlen(shaderText);
  s_gles2.glShaderSource(shader, 1, &text, &textLen);

  GLint success;
  s_gles2.glCompileShader(shader);
  s_gles2.glGetShaderiv(shader, GL_COMPILE_STATUS, &success);
  if (success == GL_FALSE) {
    s_gles2.glDeleteShader(shader);
    return 0;
  }

  return shader;
}

const char kVertexShaderSource[] =
    "attribute vec4 position;\n"
    "attribute vec2 inCoord;\n"
    "varying lowp vec2 outCoord;\n"
    "void main(void) {\n"
    "  gl_Position.x = position.x;\n"
    "  gl_Position.y = position.y;\n"
    "  gl_Position.zw = position.zw;\n"
    "  outCoord = inCoord;\n"
    "}\n";

const char kFragmentShaderSource[] =
    "varying lowp vec2 outCoord;\n"
    "uniform sampler2D texture;\n"

    "void main(void) {\n"
    "  gl_FragColor = texture2D(texture, outCoord);\n"
    "}\n";

struct Vertex {
  float pos[3];
  float coord[2];
};

const Vertex kVertices[] = {
    {{+1, -1, +0}, {+1, +1}},
    {{+1, +1, +0}, {+1, +0}},
    {{-1, +1, +0}, {+0, +0}},
    {{-1, -1, +0}, {+0, +1}},
};

const GLubyte kIndices[] = {0, 1, 2, 2, 3, 0};
const GLint kIndicesLen = sizeof(kIndices) / sizeof(kIndices[0]);

}  

TextureDraw::TextureDraw(EGLDisplay)
    : mVertexShader(0),
      mFragmentShader(0),
      mProgram(0),
      mPositionSlot(-1),
      mInCoordSlot(-1),
      mTextureSlot(-1) {
  mVertexShader = createShader(GL_VERTEX_SHADER, kVertexShaderSource);
  mFragmentShader = createShader(GL_FRAGMENT_SHADER, kFragmentShaderSource);

  mProgram = s_gles2.glCreateProgram();
  s_gles2.glAttachShader(mProgram, mVertexShader);
  s_gles2.glAttachShader(mProgram, mFragmentShader);

  GLint success;
  s_gles2.glLinkProgram(mProgram);
  s_gles2.glGetProgramiv(mProgram, GL_LINK_STATUS, &success);
  if (success == GL_FALSE) {
    GLchar messages[256];
    s_gles2.glGetProgramInfoLog(mProgram, sizeof(messages), 0, &messages[0]);
    ERROR("Could not create/link program: %s", messages);
    s_gles2.glDeleteProgram(mProgram);
    mProgram = 0;
    return;
  }

  s_gles2.glUseProgram(mProgram);

  mPositionSlot = s_gles2.glGetAttribLocation(mProgram, "position");
  s_gles2.glEnableVertexAttribArray(mPositionSlot);

  mInCoordSlot = s_gles2.glGetAttribLocation(mProgram, "inCoord");
  s_gles2.glEnableVertexAttribArray(mInCoordSlot);

  mTextureSlot = s_gles2.glGetUniformLocation(mProgram, "texture");

  s_gles2.glGenBuffers(1, &mVertexBuffer);
  s_gles2.glBindBuffer(GL_ARRAY_BUFFER, mVertexBuffer);
  s_gles2.glBufferData(GL_ARRAY_BUFFER, sizeof(kVertices), kVertices,
                       GL_STATIC_DRAW);

  s_gles2.glGenBuffers(1, &mIndexBuffer);
  s_gles2.glBindBuffer(GL_ELEMENT_ARRAY_BUFFER, mIndexBuffer);
  s_gles2.glBufferData(GL_ELEMENT_ARRAY_BUFFER, sizeof(kIndices), kIndices,
                       GL_STATIC_DRAW);
}

bool TextureDraw::draw(GLuint texture) {
  if (!mProgram) {
    ERROR(" No program");
    return false;
  }

  GLenum err;

  s_gles2.glUseProgram(mProgram);
  err = s_gles2.glGetError();
  if (err != GL_NO_ERROR) {
    ERROR("Could not use program error 0x%x", err);
  }

  s_gles2.glBindBuffer(GL_ARRAY_BUFFER, mVertexBuffer);
  err = s_gles2.glGetError();
  if (err != GL_NO_ERROR) {
    ERROR("Could not bind GL_ARRAY_BUFFER error=0x%x", err);
  }

  s_gles2.glEnableVertexAttribArray(mPositionSlot);
  s_gles2.glVertexAttribPointer(mPositionSlot, 3, GL_FLOAT, GL_FALSE,
                                sizeof(Vertex), 0);
  err = s_gles2.glGetError();
  if (err != GL_NO_ERROR) {
    ERROR("Could glVertexAttribPointer with mPositionSlot error 0x%x", err);
  }

  s_gles2.glEnableVertexAttribArray(mInCoordSlot);
  s_gles2.glVertexAttribPointer(
      mInCoordSlot, 2, GL_FLOAT, GL_FALSE, sizeof(Vertex),
      reinterpret_cast<GLvoid*>(static_cast<uintptr_t>(sizeof(float) * 3)));

  s_gles2.glActiveTexture(GL_TEXTURE0);
  s_gles2.glBindTexture(GL_TEXTURE_2D, texture);
  s_gles2.glUniform1i(mTextureSlot, 0);

  s_gles2.glValidateProgram(mProgram);
  GLint validState = 0;
  s_gles2.glGetProgramiv(mProgram, GL_VALIDATE_STATUS, &validState);
  if (validState == GL_FALSE) {
    GLchar messages[256];
    s_gles2.glGetProgramInfoLog(mProgram, sizeof(messages), 0, &messages[0]);
    ERROR("Could not run program: %s", messages);
    return false;
  }

  s_gles2.glBindBuffer(GL_ELEMENT_ARRAY_BUFFER, mIndexBuffer);
  err = s_gles2.glGetError();
  if (err != GL_NO_ERROR) {
    ERROR("Could not glBindBuffer(GL_ELEMENT_ARRAY_BUFFER) error 0x%x", err);
  }

  s_gles2.glDrawElements(GL_TRIANGLES, kIndicesLen, GL_UNSIGNED_BYTE, 0);
  err = s_gles2.glGetError();
  if (err != GL_NO_ERROR) {
    ERROR("Could not glDrawElements() error 0x%x", err);
  }

  return true;
}

TextureDraw::~TextureDraw() {
  s_gles2.glDeleteBuffers(1, &mIndexBuffer);
  s_gles2.glDeleteBuffers(1, &mVertexBuffer);

  if (mFragmentShader) {
    s_gles2.glDeleteShader(mFragmentShader);
  }
  if (mVertexShader) {
    s_gles2.glDeleteShader(mVertexShader);
  }
}
