#pragma once
#include "core/common/logging.h"
typedef void (*seltran_crash_reporter_t)(seltran::LogLevel, const char*);
extern seltran_crash_reporter_t seltran_crash_reporter;
void set_seltran_crash_reporter(seltran_crash_reporter_t f);
