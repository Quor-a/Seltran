

#include "renderControl_enc.h"
#include "qemu_pipe.h"

#include <cutils/log.h>
#include <pthread.h>

static int                sProcPipe = 0;
static pthread_once_t     sProcPipeOnce = PTHREAD_ONCE_INIT;

static uint64_t           sProcUID = 0;

static void processPipeInitOnce() {
    sProcPipe = qemu_pipe_open("GLProcessPipe");
    if (sProcPipe < 0) {
        sProcPipe = 0;
        ALOGW("Process pipe failed");
        return;
    }

    int32_t confirmInt = 100;
    ssize_t stat = 0;
    do {
        stat = ::write(sProcPipe, (const char*)&confirmInt,
                sizeof(confirmInt));
    } while (stat < 0 && errno == EINTR);

    if (stat != sizeof(confirmInt)) {
        close(sProcPipe);
        sProcPipe = 0;
        ALOGW("Process pipe failed");
        return;
    }

    do {
        stat = ::read(sProcPipe, (char*)&sProcUID,
                      sizeof(sProcUID));
    } while (stat < 0 && errno == EINTR);

    if (stat != sizeof(sProcUID)) {
        close(sProcPipe);
        sProcPipe = 0;
        sProcUID = 0;
        ALOGW("Process pipe failed");
        return;
    }
}

bool processPipeInit(renderControl_encoder_context_t *rcEnc) {
    (void)rcEnc;
    return false;
}
