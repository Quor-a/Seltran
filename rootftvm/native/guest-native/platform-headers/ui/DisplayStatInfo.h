















#ifndef ANDROID_UI_DISPLAY_STAT_INFO_H
#define ANDROID_UI_DISPLAY_STAT_INFO_H

#include <utils/Timers.h>

namespace android {

struct DisplayStatInfo {
    nsecs_t vsyncTime{0};
    nsecs_t vsyncPeriod{0};
};

}; 

#endif 
