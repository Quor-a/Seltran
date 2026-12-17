

#ifndef ANDROID_INCLUDE_HARDWARE_SELTRAN_DMA_H
#define ANDROID_INCLUDE_HARDWARE_SELTRAN_DMA_H

#include <errno.h>
#include <linux/ioctl.h>
#include <linux/types.h>
#include <sys/cdefs.h>
#include <fcntl.h>
#include <stdlib.h>

#define SELTRAN_DMA_IOC_MAGIC	'G'

#define SELTRAN_DMA_IOC_LOCK			_IOWR(SELTRAN_DMA_IOC_MAGIC, 0, struct seltran_dma_ioctl_info)
#define SELTRAN_DMA_IOC_UNLOCK			_IOWR(SELTRAN_DMA_IOC_MAGIC, 1, struct seltran_dma_ioctl_info)
#define SELTRAN_DMA_IOC_GETOFF			_IOWR(SELTRAN_DMA_IOC_MAGIC, 2, struct seltran_dma_ioctl_info)
#define SELTRAN_DMA_IOC_CREATE_REGION	_IOWR(SELTRAN_DMA_IOC_MAGIC, 3, struct seltran_dma_ioctl_info)

struct seltran_dma_ioctl_info {
    uint64_t phys_begin;
    uint64_t size;
};

struct seltran_dma_context {
    void* mapped;
#if !defined(__LP64__)
    int mapped_padding;
#endif
    uint64_t sz;
    int fd;
    int fd_padding;
};

int seltran_dma_lock(struct seltran_dma_context* cxt);
int seltran_dma_unlock(struct seltran_dma_context* cxt);
int seltran_dma_create_region(uint32_t sz, struct seltran_dma_context* res);

void* seltran_dma_map(struct seltran_dma_context* cxt);
int seltran_dma_unmap(struct seltran_dma_context* cxt);

void seltran_dma_write(struct seltran_dma_context* cxt,
                        void* to_write,
                        uint32_t sz);

void seltran_dma_free(seltran_dma_context* cxt);
uint64_t seltran_dma_guest_paddr(struct seltran_dma_context* cxt);

#endif
