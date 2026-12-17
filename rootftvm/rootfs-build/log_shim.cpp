#include <stdarg.h>
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>

extern "C" {

static void seltran_log_vwrite(const char* tag, const char* fmt, va_list ap) {
    char buf[1024];
    int n = snprintf(buf, sizeof(buf), "seltran-linker: %s: ", tag ? tag : "");
    if (n < 0) return;
    size_t avail = (n < (int)sizeof(buf)) ? sizeof(buf) - n : 0;
    if (avail > 1) vsnprintf(buf + n, avail, fmt, ap);
    size_t len = strnlen(buf, sizeof(buf));
    if (len && buf[len - 1] != '\n' && len + 1 < sizeof(buf)) {
        buf[len++] = '\n';
        buf[len] = '\0';
    }
    write(2, buf, len);
}

int __android_log_print(int prio, const char* tag, const char* fmt, ...) {
    (void)prio;
    va_list ap; va_start(ap, fmt);
    seltran_log_vwrite(tag, fmt, ap);
    va_end(ap);
    return 0;
}

int __android_log_buf_print(int bufID, int prio, const char* tag, const char* fmt, ...) {
    (void)bufID; (void)prio;
    va_list ap; va_start(ap, fmt);
    seltran_log_vwrite(tag, fmt, ap);
    va_end(ap);
    return 0;
}

int __android_log_error_write(int tag, const char* subTag, int32_t uid, const char* data, uint32_t dataLen) {
    (void)tag; (void)subTag; (void)uid;
    if (data && dataLen) write(2, data, dataLen);
    return 0;
}

}
