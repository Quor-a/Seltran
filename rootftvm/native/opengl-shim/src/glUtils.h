#pragma once

#include <GLES/gl.h>
#include <GLES/glext.h>
#include <GLES2/gl2.h>
#include <GLES2/gl2ext.h>

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

size_t glSizeof(GLenum type);

size_t glUtilsParamSize(GLenum param);

void   glUtilsPackPointerData(unsigned char *dst, unsigned char *str,
                        int size, GLenum type, unsigned int stride,
                        unsigned int datalen);

int glUtilsPixelBitSize(GLenum format, GLenum type);

#ifdef __cplusplus
}
#endif
