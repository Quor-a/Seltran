















#ifndef ANDROID_THREAD_DEFS_H
#define ANDROID_THREAD_DEFS_H

#include "graphics.h"

#if defined(__cplusplus)
extern "C" {
#endif

enum {
    













    ANDROID_PRIORITY_LOWEST         =  19,

    
    ANDROID_PRIORITY_BACKGROUND     =  10,

    
    ANDROID_PRIORITY_NORMAL         =   0,

    
    ANDROID_PRIORITY_FOREGROUND     =  -2,

    
    ANDROID_PRIORITY_DISPLAY        =  -4,

    
    ANDROID_PRIORITY_URGENT_DISPLAY =  HAL_PRIORITY_URGENT_DISPLAY,

    
    ANDROID_PRIORITY_VIDEO          = -10,

    
    ANDROID_PRIORITY_AUDIO          = -16,

    
    ANDROID_PRIORITY_URGENT_AUDIO   = -19,

    

    ANDROID_PRIORITY_HIGHEST        = -20,

    ANDROID_PRIORITY_DEFAULT        = ANDROID_PRIORITY_NORMAL,
    ANDROID_PRIORITY_MORE_FAVORABLE = -1,
    ANDROID_PRIORITY_LESS_FAVORABLE = +1,
};

#if defined(__cplusplus)
}
#endif

#endif 
