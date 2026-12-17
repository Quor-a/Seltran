#define _GNU_SOURCE
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <stdio.h>
#include "seltran_paths.h"

static void rawlog(const char* s){
    char logPath[300];
    snprintf(logPath, sizeof(logPath), "%s/files/shim.log", seltran_data_dir());
    long fd = syscall(SYS_openat, AT_FDCWD, logPath, O_WRONLY|O_CREAT|O_APPEND, 0600);
    if (fd >= 0) { syscall(SYS_write, fd, s, strlen(s)); syscall(SYS_close, fd); }
}

__attribute__((constructor)) static void shim_ctor(void){
    char mb[4096]; int hit = 0;
    long fd = syscall(SYS_openat, AT_FDCWD, "/proc/self/maps", O_RDONLY, 0);
    if (fd >= 0) {
        long n;
        while ((n = syscall(SYS_read, fd, mb, sizeof mb)) > 0) {
            for (long i = 0; i + 13 <= n; i++) {
                if (!memcmp(mb + i, "libloader.so", 12)) hit = 1;
            }
        }
        syscall(SYS_close, fd);
    }
    if (hit) {
        extern char **environ;
        for (char **e = environ; e && *e; ++e) {
            if (!strncmp(*e, "LD_PRELOAD=", 11)) {
                (*e)[0] = 'X';
            }
        }
        rawlog("[shim] loader-process: LD_PRELOAD dropped\n");
    }
}
