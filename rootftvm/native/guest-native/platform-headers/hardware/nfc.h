















#ifndef ANDROID_NFC_HAL_INTERFACE_H
#define ANDROID_NFC_HAL_INTERFACE_H

#include <stdint.h>
#include <strings.h>
#include <sys/cdefs.h>
#include <sys/types.h>

#include <hardware/hardware.h>
#include "nfc-base.h"

__BEGIN_DECLS



























#define NFC_NCI_HARDWARE_MODULE_ID "nfc_nci"
#define NFC_NCI_BCM2079X_HARDWARE_MODULE_ID "nfc_nci.bcm2079x"
#define NFC_NCI_CONTROLLER "nci"




typedef struct nfc_nci_module_t {
    





    struct hw_module_t common;
} nfc_nci_module_t;

typedef uint8_t nfc_event_t;
typedef uint8_t nfc_status_t;





typedef void (nfc_stack_callback_t) (nfc_event_t event, nfc_status_t event_status);





typedef void (nfc_stack_data_callback_t) (uint16_t data_len, uint8_t* p_data);






typedef struct nfc_nci_device {
    





    struct hw_device_t common;
    













    int (*open)(const struct nfc_nci_device *p_dev, nfc_stack_callback_t *p_cback,
            nfc_stack_data_callback_t *p_data_cback);

    





    int (*write)(const struct nfc_nci_device *p_dev, uint16_t data_len, const uint8_t *p_data);

    









    int (*core_initialized)(const struct nfc_nci_device *p_dev, uint8_t* p_core_init_rsp_params);

    










    int (*pre_discover)(const struct nfc_nci_device *p_dev);

    


    int (*close)(const struct nfc_nci_device *p_dev);

    





    int (*control_granted)(const struct nfc_nci_device *p_dev);

    



    int (*power_cycle)(const struct nfc_nci_device *p_dev);
} nfc_nci_device_t;





static inline int nfc_nci_open(const struct hw_module_t* module,
        nfc_nci_device_t** dev) {
    return module->methods->open(module, NFC_NCI_CONTROLLER,
        (struct hw_device_t**) dev);
}

static inline int nfc_nci_close(nfc_nci_device_t* dev) {
    return dev->common.close(&dev->common);
}













#define NFC_HARDWARE_MODULE_ID "nfc"

#define NFC_PN544_CONTROLLER "pn544"

typedef struct nfc_module_t {
    





    struct hw_module_t common;
} nfc_module_t;







typedef enum {
    PN544_LINK_TYPE_UART,
    PN544_LINK_TYPE_I2C,
    PN544_LINK_TYPE_USB,
    PN544_LINK_TYPE_INVALID,
} nfc_pn544_linktype;

typedef struct {
    





    struct hw_device_t common;

    
    uint32_t num_eeprom_settings;

    



    uint8_t* eeprom_settings;

    
    nfc_pn544_linktype linktype;

    
    const char* device_node;

    





    uint8_t enable_i2c_workaround;
    



    uint8_t i2c_device_address;
} nfc_pn544_device_t;

static inline int nfc_pn544_open(const struct hw_module_t* module,
        nfc_pn544_device_t** dev) {
    return module->methods->open(module, NFC_PN544_CONTROLLER,
        (struct hw_device_t**) dev);
}

static inline int nfc_pn544_close(nfc_pn544_device_t* dev) {
    return dev->common.close(&dev->common);
}




__END_DECLS

#endif 
