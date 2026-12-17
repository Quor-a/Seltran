















#ifndef ANDROID_UI_DISPLAY_INFO_H
#define ANDROID_UI_DISPLAY_INFO_H

#include <stdint.h>
#include <sys/types.h>

#include <utils/Timers.h>

namespace android {

struct DisplayInfo {
    uint32_t w{0};
    uint32_t h{0};
    float xdpi{0};
    float ydpi{0};
    float fps{0};
    float density{0};
    uint8_t orientation{0};
    bool secure{false};
    nsecs_t appVsyncOffset{0};
    nsecs_t presentationDeadline{0};
};


enum {
    DISPLAY_ORIENTATION_0 = 0,
    DISPLAY_ORIENTATION_90 = 1,
    DISPLAY_ORIENTATION_180 = 2,
    DISPLAY_ORIENTATION_270 = 3
};

}; 

#endif 
