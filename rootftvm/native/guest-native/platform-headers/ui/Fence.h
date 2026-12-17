















#ifndef ANDROID_FENCE_H
#define ANDROID_FENCE_H

#include <stdint.h>

#include <utils/Flattenable.h>
#include <utils/RefBase.h>
#include <utils/Timers.h>

namespace android {

class String8;





class Fence
    : public LightRefBase<Fence>, public Flattenable<Fence>
{
public:
    static const sp<Fence> NO_FENCE;
    static constexpr nsecs_t SIGNAL_TIME_PENDING = INT64_MAX;
    static constexpr nsecs_t SIGNAL_TIME_INVALID = -1;
    static inline bool isValidTimestamp(nsecs_t time) {
        return time >= 0 && time < INT64_MAX;
    }

    
    
    enum { TIMEOUT_NEVER = -1 };

    
    
    
    Fence();

    
    
    
    explicit Fence(int fenceFd);

    
    Fence(const Fence& rhs) = delete;
    Fence& operator=(const Fence& rhs) = delete;
    Fence(Fence&& rhs) = delete;
    Fence& operator=(Fence&& rhs) = delete;

    
    
    
    bool isValid() const { return mFenceFd != -1; }

    
    
    
    
    
    status_t wait(int timeout);

    
    
    
    
    
    
    status_t waitForever(const char* logname);

    
    
    
    
    static sp<Fence> merge(const char* name, const sp<Fence>& f1,
            const sp<Fence>& f2);

    static sp<Fence> merge(const String8& name, const sp<Fence>& f1,
            const sp<Fence>& f2);

    
    
    
    int dup() const;

    
    
    
    
    nsecs_t getSignalTime() const;

    enum class Status {
        Invalid,     
        Unsignaled,  
        Signaled,    
    };

    
    
    
    inline Status getStatus() {
        
        
        
        
        switch (wait(0)) {
            case NO_ERROR:
                return Status::Signaled;
            case -ETIME:
                return Status::Unsignaled;
            default:
                return Status::Invalid;
        }
    }

    
    size_t getFlattenedSize() const;
    size_t getFdCount() const;
    status_t flatten(void*& buffer, size_t& size, int*& fds, size_t& count) const;
    status_t unflatten(void const*& buffer, size_t& size, int const*& fds, size_t& count);

private:
    
    friend class LightRefBase<Fence>;
    ~Fence();

    int mFenceFd;
};

}; 

#endif 
