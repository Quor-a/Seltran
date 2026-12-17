















#ifndef ANDROID_INCLUDE_HARDWARE_BOOT_CONTROL_H
#define ANDROID_INCLUDE_HARDWARE_BOOT_CONTROL_H

#include <hardware/hardware.h>

__BEGIN_DECLS

#define BOOT_CONTROL_MODULE_API_VERSION_0_1  HARDWARE_MODULE_API_VERSION(0, 1)




#define BOOT_CONTROL_HARDWARE_MODULE_ID "bootctrl"




















typedef struct boot_control_module {
    struct hw_module_t common;

    



    void (*init)(struct boot_control_module *module);

    




    unsigned (*getNumberSlots)(struct boot_control_module *module);

    









    unsigned (*getCurrentSlot)(struct boot_control_module *module);

    





    int (*markBootSuccessful)(struct boot_control_module *module);

    






    int (*setActiveBootSlot)(struct boot_control_module *module, unsigned slot);

    





    int (*setSlotAsUnbootable)(struct boot_control_module *module, unsigned slot);

    






    int (*isSlotBootable)(struct boot_control_module *module, unsigned slot);

    





    const char* (*getSuffix)(struct boot_control_module *module, unsigned slot);

    





    int (*isSlotMarkedSuccessful)(struct boot_control_module *module, unsigned slot);

    void* reserved[31];
} boot_control_module_t;


__END_DECLS

#endif  
