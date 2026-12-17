#pragma once
#include <stdarg.h>
namespace seltran { enum class LogLevel { TRACE=0, INFO, WARNING, ERROR, FATAL }; }
typedef void (*seltran_logger_fn)(seltran::LogLevel, const char*, ...);
extern seltran_logger_fn seltran_logger;
extern seltran_logger_fn seltran_cxt_logger;
