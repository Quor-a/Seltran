#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <unistd.h>
#include <errno.h>
extern "C" int sync_wait(int fd, int timeout);
#include <cutils/log.h>
#include <hardware/hwcomposer.h>
#include "HostConnection.h"
#include "gralloc_cb.h"

struct seltran_hwc_device {
    hwc_composer_device_1_t base;
    const hwc_procs_t* procs;
    pthread_t vsync_thread;
    int32_t vsync_period_ns;
    pthread_mutex_t vsync_lock;
    bool vsync_callback_enabled;
};

static int hwc_prepare(hwc_composer_device_1_t* dev, size_t numDisplays, hwc_display_contents_1_t** displays) {
    (void)dev;
    if (!numDisplays || !displays) return 0;
    hwc_display_contents_1_t* contents = displays[HWC_DISPLAY_PRIMARY];
    if (!contents) return 0;
    for (size_t i = 0; i < contents->numHwLayers; i++) {
        if (contents->hwLayers[i].compositionType == HWC_FRAMEBUFFER_TARGET) continue;
        contents->hwLayers[i].compositionType = HWC_FRAMEBUFFER;
    }
    return 0;
}

static int hwc_set(hwc_composer_device_1_t* dev, size_t numDisplays, hwc_display_contents_1_t** displays) {
    (void)dev;
    if (!numDisplays || !displays) return 0;
    hwc_display_contents_1_t* contents = displays[HWC_DISPLAY_PRIMARY];
    if (!contents) return -EINVAL;
    HostConnection* hostCon = HostConnection::get();
    if (!hostCon) return -EIO;
    ExtendedRCEncoderContext* rcEnc = hostCon->rcEncoder();
    if (!rcEnc) return -EIO;
    for (size_t i = 0; i < contents->numHwLayers; i++) {
        hwc_layer_1_t* layer = &contents->hwLayers[i];
        if (layer->acquireFenceFd >= 0) {
            int fd = layer->acquireFenceFd;
            int waitRet;
            do {
                waitRet = sync_wait(fd, 500);
            } while (waitRet < 0 && errno == EINTR);
            close(fd);
            layer->acquireFenceFd = -1;
        }
        layer->releaseFenceFd = -1;
        if (layer->flags & 3) continue;
        if (!layer->handle) continue;
        cb_handle_t* cb = (cb_handle_t*)layer->handle;
        if (!cb_handle_t::validate(cb) || !cb->hostHandle) continue;
        float alpha = layer->planeAlpha / 255.0f;
        if (layer->blending == HWC_BLENDING_NONE) alpha = 1.0f;
        if (alpha < 0.0f) alpha = 0.0f;
        if (alpha > 1.0f) alpha = 1.0f;
        rcEnc->rcPostLayer(rcEnc, "seltr", cb->hostHandle, alpha,
                           layer->sourceCrop.left, layer->sourceCrop.top,
                           layer->sourceCrop.right, layer->sourceCrop.bottom,
                           layer->displayFrame.left, layer->displayFrame.top,
                           layer->displayFrame.right, layer->displayFrame.bottom);
    }
    rcEnc->rcPostAllLayersDone(rcEnc);
    hostCon->flush();
    contents->retireFenceFd = -1;
    return 0;
}

static int hwc_query(hwc_composer_device_1_t* dev, int what, int* value) {
    struct seltran_hwc_device* pdev = (struct seltran_hwc_device*)dev;
    switch (what) {
        case HWC_BACKGROUND_LAYER_SUPPORTED: value[0] = 0; break;
        case HWC_VSYNC_PERIOD: value[0] = pdev->vsync_period_ns; break;
        default: return -EINVAL;
    }
    return 0;
}

static int hwc_event_control(hwc_composer_device_1_t* dev, int dpy, int event, int enabled) {
    (void)dpy;
    struct seltran_hwc_device* pdev = (struct seltran_hwc_device*)dev;
    if (event != HWC_EVENT_VSYNC || (enabled & ~1)) return -EINVAL;
    pthread_mutex_lock(&pdev->vsync_lock);
    pdev->vsync_callback_enabled = enabled;
    pthread_mutex_unlock(&pdev->vsync_lock);
    return 0;
}

static int hwc_blank(hwc_composer_device_1_t* dev, int disp, int blank) {
    (void)dev; (void)blank;
    return disp == HWC_DISPLAY_PRIMARY ? 0 : -EINVAL;
}

static void hwc_dump(hwc_composer_device_1_t* dev, char* buff, int buff_len) {
    (void)dev; (void)buff; (void)buff_len;
}

static void hwc_register_procs(hwc_composer_device_1_t* dev, hwc_procs_t const* procs) {
    struct seltran_hwc_device* pdev = (struct seltran_hwc_device*)dev;
    pdev->procs = procs;
}

static int hwc_get_display_configs(hwc_composer_device_1_t* dev, int disp, uint32_t* configs, size_t* numConfigs) {
    (void)dev;
    if (*numConfigs == 0) return 0;
    if (disp != HWC_DISPLAY_PRIMARY) return -EINVAL;
    configs[0] = 0; *numConfigs = 1;
    return 0;
}

static int hwc_get_display_attributes(hwc_composer_device_1_t* dev, int disp, uint32_t config,
                                      const uint32_t* attributes, int32_t* values) {
    (void)dev; (void)config;
    if (disp != HWC_DISPLAY_PRIMARY) return -EINVAL;
    HostConnection* hostCon = HostConnection::get();
    if (!hostCon) return -EIO;
    ExtendedRCEncoderContext* rcEnc = hostCon->rcEncoder();
    if (!rcEnc) return -EIO;
    for (int i = 0; attributes[i] != HWC_DISPLAY_NO_ATTRIBUTE; i++) {
        switch (attributes[i]) {
            case HWC_DISPLAY_VSYNC_PERIOD: values[i] = rcEnc->rcGetDisplayVsyncPeriod(rcEnc, 0); break;
            case HWC_DISPLAY_WIDTH: values[i] = rcEnc->rcGetDisplayWidth(rcEnc, 0); break;
            case HWC_DISPLAY_HEIGHT: values[i] = rcEnc->rcGetDisplayHeight(rcEnc, 0); break;
            case HWC_DISPLAY_DPI_X: values[i] = rcEnc->rcGetDisplayDpiX(rcEnc, 0) * 1000; break;
            case HWC_DISPLAY_DPI_Y: values[i] = rcEnc->rcGetDisplayDpiY(rcEnc, 0) * 1000; break;
            default: values[i] = -EINVAL; break;
        }
    }
    return 0;
}

static int hwc_close(hw_device_t* dev) {
    struct seltran_hwc_device* pdev = (struct seltran_hwc_device*)dev;
    if (pdev->vsync_thread) {
        pthread_kill(pdev->vsync_thread, SIGTERM);
        pthread_join(pdev->vsync_thread, NULL);
    }
    free(pdev);
    return 0;
}

static void* hwc_vsync_thread(void* data) {
    struct seltran_hwc_device* pdev = (struct seltran_hwc_device*)data;
    setpriority(PRIO_PROCESS, 0, HAL_PRIORITY_URGENT_DISPLAY);
    struct timespec wait_time;
    wait_time.tv_sec = 0;
    wait_time.tv_nsec = pdev->vsync_period_ns;
    while (true) {
        int err = nanosleep(&wait_time, NULL);
        if (err == -1 && errno == EINTR) break;
        pthread_mutex_lock(&pdev->vsync_lock);
        bool enabled = pdev->vsync_callback_enabled;
        pthread_mutex_unlock(&pdev->vsync_lock);
        if (!enabled || !pdev->procs) continue;
        struct timespec rt;
        clock_gettime(CLOCK_MONOTONIC, &rt);
        int64_t timestamp = int64_t(rt.tv_sec) * 1000000000LL + rt.tv_nsec;
        pdev->procs->vsync(pdev->procs, 0, timestamp);
    }
    return NULL;
}

static int hwc_open(const struct hw_module_t* module, const char* name, struct hw_device_t** device) {
    if (strcmp(name, HWC_HARDWARE_COMPOSER)) return -EINVAL;
    struct seltran_hwc_device* pdev = (struct seltran_hwc_device*)calloc(1, sizeof(*pdev));
    if (!pdev) return -ENOMEM;
    pdev->base.common.tag = HARDWARE_DEVICE_TAG;
    pdev->base.common.version = HWC_DEVICE_API_VERSION_1_1;
    pdev->base.common.module = const_cast<hw_module_t*>(module);
    pdev->base.common.close = hwc_close;
    pdev->base.prepare = hwc_prepare;
    pdev->base.set = hwc_set;
    pdev->base.eventControl = hwc_event_control;
    pdev->base.blank = hwc_blank;
    pdev->base.query = hwc_query;
    pdev->base.registerProcs = hwc_register_procs;
    pdev->base.dump = hwc_dump;
    pdev->base.getDisplayConfigs = hwc_get_display_configs;
    pdev->base.getDisplayAttributes = hwc_get_display_attributes;
    pdev->vsync_period_ns = 1000000000 / 60;
    pthread_mutex_init(&pdev->vsync_lock, NULL);
    pdev->vsync_callback_enabled = false;
    if (pthread_create(&pdev->vsync_thread, NULL, hwc_vsync_thread, pdev) != 0) {
        pdev->vsync_thread = 0;
    }
    *device = &pdev->base.common;
    return 0;
}

static struct hw_module_methods_t hwc_module_methods = { open: hwc_open };
hwc_module_t HAL_MODULE_INFO_SYM = {
    common: {
        tag: HARDWARE_MODULE_TAG,
        module_api_version: HWC_MODULE_API_VERSION_0_1,
        hal_api_version: HARDWARE_HAL_API_VERSION,
        id: HWC_HARDWARE_MODULE_ID,
        name: "Seltran hwcomposer module",
        author: "Seltran Systems",
        methods: &hwc_module_methods,
    }
};
