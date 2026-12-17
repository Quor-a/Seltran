

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "seltran_paths.h"

extern char **environ;

int main(int argc, char **argv) {
    char self[512];
    ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
    if (n <= 0) { perror("selwrap: readlink"); return 127; }
    self[n] = 0;
    char *slash = strrchr(self, '/');
    if (!slash) return 127;
    *slash = 0;
    char real[768], shim[768], datadir[768];
    snprintf(real, sizeof real, "%s/libloader.so", self);
    snprintf(shim, sizeof shim, "%s/libselshim.so", self);
    const char *dd = getenv("SELTRAN_DATA_DIR");
    if (!dd || !dd[0]) dd = seltran_data_dir();
    snprintf(datadir, sizeof datadir, "SELTRAN_DATA_DIR=%s", dd);

    int envc = 0;
    while (environ[envc]) envc++;
    char **env = (char **)calloc((size_t)envc + 4, sizeof(char *));
    if (!env) return 127;
    int j = 0;
    for (int i = 0; i < envc; i++) {
        if (strncmp(environ[i], "LD_PRELOAD=", 11) == 0) continue;
        if (strncmp(environ[i], "SELTRAN_DATA_DIR=", 17) == 0) continue;
        env[j++] = environ[i];
    }
    size_t sl = strlen(shim);
    char *pre = (char *)malloc(sl + 16);
    if (!pre) return 127;
    memcpy(pre, "LD_PRELOAD=", 11);
    memcpy(pre + 11, shim, sl + 1);
    env[j++] = pre;
    env[j++] = datadir;
    env[j] = NULL;
    execve(real, argv, env);
    perror("selwrap: execve");
    return 127;
}
