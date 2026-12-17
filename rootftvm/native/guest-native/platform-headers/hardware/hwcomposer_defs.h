















#ifndef ANDROID_INCLUDE_HARDWARE_HWCOMPOSER_DEFS_H
#define ANDROID_INCLUDE_HARDWARE_HWCOMPOSER_DEFS_H

#include <stdint.h>
#include <sys/cdefs.h>

#include <hardware/gralloc.h>
#include <hardware/hardware.h>
#include <cutils/native_handle.h>

__BEGIN_DECLS



#define HWC_HEADER_VERSION          1

#define HWC_MODULE_API_VERSION_0_1  HARDWARE_MODULE_API_VERSION(0, 1)

#define HWC_DEVICE_API_VERSION_1_0  HARDWARE_DEVICE_API_VERSION_2(1, 0, HWC_HEADER_VERSION)
#define HWC_DEVICE_API_VERSION_1_1  HARDWARE_DEVICE_API_VERSION_2(1, 1, HWC_HEADER_VERSION)
#define HWC_DEVICE_API_VERSION_1_2  HARDWARE_DEVICE_API_VERSION_2(1, 2, HWC_HEADER_VERSION)
#define HWC_DEVICE_API_VERSION_1_3  HARDWARE_DEVICE_API_VERSION_2(1, 3, HWC_HEADER_VERSION)
#define HWC_DEVICE_API_VERSION_1_4  HARDWARE_DEVICE_API_VERSION_2(1, 4, HWC_HEADER_VERSION)
#define HWC_DEVICE_API_VERSION_1_5  HARDWARE_DEVICE_API_VERSION_2(1, 5, HWC_HEADER_VERSION)

#define HWC_DEVICE_API_VERSION_2_0  HARDWARE_DEVICE_API_VERSION_2(2, 0, HWC_HEADER_VERSION)




#define HWC_HARDWARE_MODULE_ID "hwcomposer"




#define HWC_HARDWARE_COMPOSER "composer"

typedef struct hwc_color {
    uint8_t r;
    uint8_t g;
    uint8_t b;
    uint8_t a;
} hwc_color_t;

typedef struct hwc_frect {
    float left;
    float top;
    float right;
    float bottom;
} hwc_frect_t;

typedef struct hwc_rect {
    int left;
    int top;
    int right;
    int bottom;
} hwc_rect_t;

typedef struct hwc_region {
    size_t numRects;
    hwc_rect_t const* rects;
} hwc_region_t;




typedef enum {
    
    HWC_TRANSFORM_FLIP_H = HAL_TRANSFORM_FLIP_H,
    
    HWC_TRANSFORM_FLIP_V = HAL_TRANSFORM_FLIP_V,
    
    HWC_TRANSFORM_ROT_90 = HAL_TRANSFORM_ROT_90,
    
    HWC_TRANSFORM_ROT_180 = HAL_TRANSFORM_ROT_180,
    
    HWC_TRANSFORM_ROT_270 = HAL_TRANSFORM_ROT_270,
    
    HWC_TRANSFORM_FLIP_H_ROT_90 = HAL_TRANSFORM_FLIP_H | HAL_TRANSFORM_ROT_90,
    
    HWC_TRANSFORM_FLIP_V_ROT_90 = HAL_TRANSFORM_FLIP_V | HAL_TRANSFORM_ROT_90,
} hwc_transform_t;






enum {
    
    HWC_EGL_ERROR = -1
};





enum {
    






    HWC_HINT_TRIPLE_BUFFER  = 0x00000001,

    





    HWC_HINT_CLEAR_FB       = 0x00000002
};





enum {
    




    HWC_SKIP_LAYER = 0x00000001,

    







    HWC_IS_CURSOR_LAYER = 0x00000002
};




enum {
    
    HWC_FRAMEBUFFER = 0,

    
    HWC_OVERLAY = 1,

    

    HWC_BACKGROUND = 2,

    

    HWC_FRAMEBUFFER_TARGET = 3,

    

    HWC_SIDEBAND = 4,

    



    HWC_CURSOR_OVERLAY =  5
 };



enum {
    
    HWC_BLENDING_NONE     = 0x0100,

    
    HWC_BLENDING_PREMULT  = 0x0105,

    
    HWC_BLENDING_COVERAGE = 0x0405
};


enum {
    


    HWC_BACKGROUND_LAYER_SUPPORTED      = 0,

    





    HWC_VSYNC_PERIOD                    = 1,

    



    HWC_DISPLAY_TYPES_SUPPORTED         = 2,
};


enum {
    
    HWC_DISPLAY_NO_ATTRIBUTE                = 0,

    
    HWC_DISPLAY_VSYNC_PERIOD                = 1,

    
    HWC_DISPLAY_WIDTH                       = 2,
    HWC_DISPLAY_HEIGHT                      = 3,

    







    HWC_DISPLAY_DPI_X                       = 4,
    HWC_DISPLAY_DPI_Y                       = 5,

    

    HWC_DISPLAY_COLOR_TRANSFORM             = 6,
};


enum {
    HWC_EVENT_VSYNC     = 0
};


enum {
    HWC_DISPLAY_PRIMARY     = 0,
    HWC_DISPLAY_EXTERNAL    = 1,    
    HWC_DISPLAY_VIRTUAL     = 2,

    HWC_NUM_PHYSICAL_DISPLAY_TYPES = 2,
    HWC_NUM_DISPLAY_TYPES          = 3,
};

enum {
    HWC_DISPLAY_PRIMARY_BIT     = 1 << HWC_DISPLAY_PRIMARY,
    HWC_DISPLAY_EXTERNAL_BIT    = 1 << HWC_DISPLAY_EXTERNAL,
    HWC_DISPLAY_VIRTUAL_BIT     = 1 << HWC_DISPLAY_VIRTUAL,
};


enum {
    
    HWC_POWER_MODE_OFF      = 0,
    


    HWC_POWER_MODE_DOZE     = 1,
    
    HWC_POWER_MODE_NORMAL   = 2,
    












    HWC_POWER_MODE_DOZE_SUSPEND  = 3,
};



__END_DECLS

#endif 
