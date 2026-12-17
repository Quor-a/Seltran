#ifndef _STUB_LOG_LOG_H
#define _STUB_LOG_LOG_H
#include <android/log.h>
#endif
#ifndef LOG_FATAL_IF
#define LOG_FATAL_IF(x, ...) ((void)0)
#define LOG_ALWAYS_FATAL_IF(x, ...) ((void)0)
#define LOG_FATAL(...) ((void)0)
#define LOG_ALWAYS_FATAL(...) ((void)0)
#endif
#ifndef ALOG_ASSERT
#define ALOG_ASSERT(x, ...) ((void)0)
#endif
