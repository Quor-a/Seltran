















#ifndef ANDROID_PROCESS_CALLSTACK_H
#define ANDROID_PROCESS_CALLSTACK_H

#include <utils/CallStack.h>
#include <android/log.h>
#include <utils/KeyedVector.h>
#include <utils/String8.h>

#include <time.h>
#include <sys/types.h>

namespace android {

class Printer;


class ProcessCallStack {
public:
    
    ProcessCallStack();
    
    ProcessCallStack(const ProcessCallStack& rhs);
    ~ProcessCallStack();

    
    void update();

    
    void log(const char* logtag, android_LogPriority priority = ANDROID_LOG_DEBUG,
             const char* prefix = 0) const;

    
    void dump(int fd, int indent = 0, const char* prefix = 0) const;

    
    String8 toString(const char* prefix = 0) const;

    
    void print(Printer& printer) const;

    
    size_t size() const;

private:
    void printInternal(Printer& printer, Printer& csPrinter) const;

    
    void clear();

    struct ThreadInfo {
        CallStack callStack;
        String8 threadName;
    };

    
    KeyedVector<pid_t, ThreadInfo> mThreadMap;
    
    struct tm mTimeUpdated;
};

}; 

#endif 
