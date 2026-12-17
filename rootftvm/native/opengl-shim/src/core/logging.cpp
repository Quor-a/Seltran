#include "core/common/logging.h"
#include <stdio.h>
static void default_logger(seltran::LogLevel, const char* fmt, ...) {
    va_list ap; va_start(ap, fmt); vfprintf(stderr, fmt, ap); va_end(ap);
}
seltran_logger_fn seltran_logger = default_logger;
seltran_logger_fn seltran_cxt_logger = default_logger;
