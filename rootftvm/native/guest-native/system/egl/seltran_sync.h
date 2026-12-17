

#ifndef ANDROID_INCLUDE_HARDWARE_SELTRAN_SYNC_H
#define ANDROID_INCLUDE_HARDWARE_SELTRAN_SYNC_H

#include <linux/ioctl.h>
#include <linux/types.h>
#include <sys/cdefs.h>
#ifdef EMULATOR_OPENGL_POST_O
#include <sys/ioctl.h>
#include <sys/unistd.h>
#endif
#include <fcntl.h>

#define SELTRAN_SYNC_IOC_MAGIC	'@'

struct seltran_sync_ioctl_info {
    uint64_t host_glsync_handle_in;
    uint64_t host_syncthread_handle_in;
    int fence_fd_out;
};

#define SELTRAN_SYNC_IOC_QUEUE_WORK	_IOWR(SELTRAN_SYNC_IOC_MAGIC, 0, struct seltran_sync_ioctl_info)

static __inline__ int seltran_sync_open() {
    return open("/dev/seltran_sync", O_RDWR);
}

static __inline__ int seltran_sync_close(int sync_fd) {
    return close(sync_fd);
}

static __inline__ int seltran_sync_queue_work(int seltran_sync_fd,
                                                uint64_t host_glsync,
                                                uint64_t host_thread,
                                                int* fd_out) {

    struct seltran_sync_ioctl_info info;
    int err;

    info.host_glsync_handle_in = host_glsync;
    info.host_syncthread_handle_in = host_thread;
    info.fence_fd_out = -1;

    err = ioctl(seltran_sync_fd, SELTRAN_SYNC_IOC_QUEUE_WORK, &info);

    if (fd_out) *fd_out = info.fence_fd_out;

    return err;
}

#endif
