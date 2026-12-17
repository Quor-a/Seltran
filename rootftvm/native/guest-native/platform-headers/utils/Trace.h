















#ifndef ANDROID_TRACE_H
#define ANDROID_TRACE_H

#if defined(__ANDROID__)

#include <stdint.h>

#include <cutils/trace.h>




#define _PASTE(x, y) x ## y
#define PASTE(x, y) _PASTE(x,y)
#define ATRACE_NAME(name) android::ScopedTrace PASTE(___tracer, __LINE__) (ATRACE_TAG, name)


#define ATRACE_CALL() ATRACE_NAME(__FUNCTION__)

namespace android {

class ScopedTrace {
public:
    inline ScopedTrace(uint64_t tag, const char* name) : mTag(tag) {
        atrace_begin(mTag, name);
    }

    inline ~ScopedTrace() {
        atrace_end(mTag);
    }

private:
    uint64_t mTag;
};

}; 

#else 

#define ATRACE_NAME(...)
#define ATRACE_CALL()

#endif 

#endif 
