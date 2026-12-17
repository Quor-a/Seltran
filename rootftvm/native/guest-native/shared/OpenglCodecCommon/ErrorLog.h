

#ifndef _ERROR_LOG_H_
#define _ERROR_LOG_H_

#if defined(__ANDROID__)
#    include <cutils/log.h>
#    define ERR(...)    ALOGE(__VA_ARGS__)
#    ifdef SELTRAN_DEBUG
#        define DBG(...)    ALOGD(__VA_ARGS__)
#    else
#        define DBG(...)    ((void)0)
#    endif
#else
#     include <stdio.h>
#    define ERR(...)    fprintf(stderr, __VA_ARGS__)
#    ifdef SELTRAN_DEBUG
#        define DBG(...)    fprintf(stderr, __VA_ARGS__)
#    else
#        define DBG(...)    ((void)0)
#    endif
#endif

#endif
