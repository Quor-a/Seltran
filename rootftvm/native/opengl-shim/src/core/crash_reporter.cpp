#include "core/common/crash_reporter.h"
#include <stdio.h>
#include <stdarg.h>
static void default_crash(seltran::LogLevel, const char* message) { fprintf(stderr, "%s\n", message ? message : ""); }
seltran_crash_reporter_t seltran_crash_reporter = default_crash;
void set_seltran_crash_reporter(seltran_crash_reporter_t f) { seltran_crash_reporter = f ? f : default_crash; }
