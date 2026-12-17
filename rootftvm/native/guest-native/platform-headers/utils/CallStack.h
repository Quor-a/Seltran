















#ifndef ANDROID_CALLSTACK_H
#define ANDROID_CALLSTACK_H

#include <android/log.h>
#include <backtrace/backtrace_constants.h>
#include <utils/String8.h>
#include <utils/Vector.h>

#include <stdint.h>
#include <sys/types.h>

namespace android {

class Printer;


class CallStack {
public:
    
    CallStack();
    
    
    CallStack(const char* logtag, int32_t ignoreDepth=1);
    ~CallStack();

    
    void clear() { mFrameLines.clear(); }

    
    
    void update(int32_t ignoreDepth=1, pid_t tid=BACKTRACE_CURRENT_THREAD);

    
    void log(const char* logtag,
             android_LogPriority priority = ANDROID_LOG_DEBUG,
             const char* prefix = 0) const;

    
    void dump(int fd, int indent = 0, const char* prefix = 0) const;

    
    String8 toString(const char* prefix = 0) const;

    
    void print(Printer& printer) const;

    
    size_t size() const { return mFrameLines.size(); }

private:
    Vector<String8> mFrameLines;
};

}; 

#endif 
