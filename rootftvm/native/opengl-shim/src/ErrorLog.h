#ifndef _ERROR_LOG_H_
#define _ERROR_LOG_H_

#include <stdio.h>
#define ERR(...)    fprintf(stderr, __VA_ARGS__)
#define SELTRAN_DEBUG
#ifdef SELTRAN_DEBUG
#    define DBG(...)    fprintf(stderr, __VA_ARGS__)
#else
#    define DBG(...)    ((void)0)
#endif

#endif  
