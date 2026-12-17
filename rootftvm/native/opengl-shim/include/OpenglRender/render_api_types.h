#pragma once
#include <stdint.h>

typedef void (*seltran_crash_reporter_t)(const char* format, ...);
typedef void (*seltran_logger_t)(const char* fmt, ...);
typedef struct {
    seltran_logger_t coarse;
    seltran_logger_t fine;
} seltran_logger_struct;
