















#ifndef ANDROID_PRINTER_H
#define ANDROID_PRINTER_H

#include <android/log.h>

namespace android {


class Printer {
public:
    
    
    virtual void printLine(const char* string = "") = 0;

    
    
    virtual void printFormatLine(const char* format, ...) __attribute__((format (printf, 2, 3)));

protected:
    Printer();
    virtual ~Printer();
}; 


class LogPrinter : public Printer {
public:
    
    
    
    LogPrinter(const char* logtag,
               android_LogPriority priority = ANDROID_LOG_DEBUG,
               const char* prefix = 0,
               bool ignoreBlankLines = false);

    
    virtual void printLine(const char* string);

private:
    void printRaw(const char* string);

    const char* mLogTag;
    android_LogPriority mPriority;
    const char* mPrefix;
    bool mIgnoreBlankLines;
}; 


class FdPrinter : public Printer {
public:
    
    
    
    FdPrinter(int fd, unsigned int indent = 0, const char* prefix = 0);

    
    virtual void printLine(const char* string);

private:
    enum {
        MAX_FORMAT_STRING = 20,
    };

    int mFd;
    unsigned int mIndent;
    const char* mPrefix;
    char mFormatString[MAX_FORMAT_STRING];
}; 

class String8;


class String8Printer : public Printer {
public:
    
    
    
    String8Printer(String8* target, const char* prefix = 0);

    
    virtual void printLine(const char* string);

private:
    String8* mTarget;
    const char* mPrefix;
}; 


class PrefixPrinter : public Printer {
public:
    
    PrefixPrinter(Printer& printer, const char* prefix);

    
    virtual void printLine(const char* string);

private:
    Printer& mPrinter;
    const char* mPrefix;
};

}; 

#endif 
