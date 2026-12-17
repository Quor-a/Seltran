#pragma once

#if defined(SELTRAN_DEBUG_LEVEL) && SELTRAN_DEBUG_LEVEL > 0
#include <stdio.h>
#define D(...)  (printf("%s:%d:%s: ", __FILE__, __LINE__, __func__), printf(__VA_ARGS__), printf("\n"), fflush(stdout))
#else
#define D(...)  (void)0
#endif 

#if defined(SELTRAN_DEBUG_LEVEL) && SELTRAN_DEBUG_LEVEL > 1
#define DD(...) D(__VA_ARGS__)
#else
#define DD(...) (void)0
#endif 
