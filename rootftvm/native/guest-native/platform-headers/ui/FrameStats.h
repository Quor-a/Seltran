















#ifndef ANDROID_UI_FRAME_STATS_H
#define ANDROID_UI_FRAME_STATS_H

#include <utils/Flattenable.h>
#include <utils/Timers.h>
#include <utils/Vector.h>

namespace android {

class FrameStats : public LightFlattenable<FrameStats> {
public:
    FrameStats() : refreshPeriodNano(0) {}

    


    nsecs_t refreshPeriodNano;

   




    Vector<nsecs_t> desiredPresentTimesNano;

   


    Vector<nsecs_t> actualPresentTimesNano;

   





    Vector<nsecs_t> frameReadyTimesNano;

    
    bool isFixedSize() const;
    size_t getFlattenedSize() const;
    status_t flatten(void* buffer, size_t size) const;
    status_t unflatten(void const* buffer, size_t size);
};

}; 

#endif 
