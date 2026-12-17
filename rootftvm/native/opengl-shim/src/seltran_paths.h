#ifndef SELTRAN_PATHS_H
#define SELTRAN_PATHS_H

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef SELTRAN_DEFAULT_PACKAGE
#define SELTRAN_DEFAULT_PACKAGE "com.seltran"
#endif

/*
 * Resolve the host app data dir without hardcoding a single applicationId.
 * Priority: SELTRAN_DATA_DIR env -> running package from /proc/self/cmdline
 * (only if /data/data/<pkg> exists) -> compiled default package.
 */
static inline const char *seltran_data_dir(void) {
    static char cached[256];
    if (cached[0]) return cached;

    const char *env = getenv("SELTRAN_DATA_DIR");
    if (env && env[0] == '/' && strlen(env) < sizeof(cached)) {
        strcpy(cached, env);
        return cached;
    }

    char cmd[256];
    int fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t n = read(fd, cmd, sizeof(cmd) - 1);
        close(fd);
        if (n > 0) {
            cmd[n] = 0;
            char *colon = strchr(cmd, ':');
            if (colon) *colon = 0;
            if (cmd[0]) {
                char candidate[256];
                snprintf(candidate, sizeof(candidate), "/data/data/%s", cmd);
                if (access(candidate, F_OK) == 0) {
                    strncpy(cached, candidate, sizeof(cached) - 1);
                    return cached;
                }
            }
        }
    }

    strcpy(cached, "/data/data/" SELTRAN_DEFAULT_PACKAGE);
    return cached;
}

#endif
