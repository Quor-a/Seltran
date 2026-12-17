

#ifndef _GL_TEXTURE_SHARED_DATA_H_
#define _GL_TEXTURE_SHARED_DATA_H_

#include <GLES/gl.h>
#include <map>

struct TextureDims {
    std::map<GLsizei, GLsizei> widths;
    std::map<GLsizei, GLsizei> heights;
    std::map<GLsizei, GLsizei> depths;
};

struct TextureRec {
    GLuint id;
    GLenum target;
    GLint internalformat;
    GLenum format;
    GLenum type;
    GLsizei multisamples;
    TextureDims* dims;
    bool immutable;
    bool boundEGLImage;
};

typedef std::map<GLuint, TextureRec*> SharedTextureDataMap;

#endif
