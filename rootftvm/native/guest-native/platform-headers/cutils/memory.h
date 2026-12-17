















#ifndef ANDROID_CUTILS_MEMORY_H
#define ANDROID_CUTILS_MEMORY_H

#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif


void android_memset16(uint16_t* dst, uint16_t value, size_t size);


void android_memset32(uint32_t* dst, uint32_t value, size_t size);

#if defined(__GLIBC__) || defined(_WIN32)

size_t strlcpy(char *dst, const char *src, size_t size);
#endif

#ifdef __cplusplus
} 
#endif

#endif 
