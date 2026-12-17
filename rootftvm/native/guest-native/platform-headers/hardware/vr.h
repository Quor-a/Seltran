















#ifndef ANDROID_INCLUDE_HARDWARE_VR_H
#define ANDROID_INCLUDE_HARDWARE_VR_H

#include <stdbool.h>
#include <sys/cdefs.h>
#include <hardware/hardware.h>

__BEGIN_DECLS

#define VR_HARDWARE_MODULE_ID "vr"

#define VR_MODULE_API_VERSION_1_0 HARDWARE_MODULE_API_VERSION(1, 0)





















































typedef struct vr_module {
    





    struct hw_module_t common;

    




    void (*init)(struct vr_module *module);

    








    void (*set_vr_mode)(struct vr_module *module, bool enabled);

    
    void* reserved[8 - 2];
} vr_module_t;

__END_DECLS

#endif 
