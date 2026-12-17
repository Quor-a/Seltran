















#ifndef ANDROID_NFC_TAG_HAL_INTERFACE_H
#define ANDROID_NFC_TAG_HAL_INTERFACE_H

#include <stdint.h>

#include <hardware/hardware.h>

__BEGIN_DECLS






#define NFC_TAG_HARDWARE_MODULE_ID "nfc_tag"
#define NFC_TAG_ID "tag"

typedef struct nfc_tag_module_t {
    





    struct hw_module_t common;
} nfc_tag_module_t;

typedef struct nfc_tag_device {
    





    struct hw_device_t common;

    











    int (*init)(const struct nfc_tag_device *dev);

    







    int (*setContent)(const struct nfc_tag_device *dev, const uint8_t *data, size_t len);

    


    int (*getMemorySize)(const struct nfc_tag_device *dev);
} nfc_tag_device_t;

static inline int nfc_tag_open(const struct hw_module_t* module,
                               nfc_tag_device_t** dev) {
    return module->methods->open(module, NFC_TAG_ID,
                                 (struct hw_device_t**)dev);
}

static inline int nfc_tag_close(nfc_tag_device_t* dev) {
    return dev->common.close(&dev->common);
}

__END_DECLS

#endif 
