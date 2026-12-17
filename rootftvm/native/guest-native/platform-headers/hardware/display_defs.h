



























#ifndef ANDROID_INCLUDE_DISPLAY_DEFS_H
#define ANDROID_INCLUDE_DISPLAY_DEFS_H

#include <stdint.h>
#include <sys/cdefs.h>

#include <hardware/hwcomposer.h>

__BEGIN_DECLS




enum {
    HWC_EVENT_ORIENTATION             = HWC_EVENT_VSYNC + 1
};



enum {
    
    HWC_BLIT                          = 0xFF
};




enum {
    




    HWC_SCREENSHOT_ANIMATOR_LAYER     = 0x00000004
};




enum {
    HWC_S3DMODE_NONE = 0,
    HWC_S3DMODE_LR,
    HWC_S3DMODE_RL,
    HWC_S3DMODE_TB,
    HWC_S3DMODE_FP,
    HWC_S3DMODE_MAX,
};

__END_DECLS

#endif 
