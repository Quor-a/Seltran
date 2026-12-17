















#ifndef ANDROID_INCLUDE_HARDWARE_HWCOMPOSER_H
#define ANDROID_INCLUDE_HARDWARE_HWCOMPOSER_H

#include <stdint.h>
#include <sys/cdefs.h>

#include <hardware/gralloc.h>
#include <hardware/hardware.h>
#include <cutils/native_handle.h>

#include <hardware/hwcomposer_defs.h>

__BEGIN_DECLS




#define HWC_MODULE_API_VERSION      HWC_MODULE_API_VERSION_0_1
#define HWC_DEVICE_API_VERSION      HWC_DEVICE_API_VERSION_0_1
#define HWC_API_VERSION             HWC_DEVICE_API_VERSION



typedef struct hwc_layer_1 {
    










































































    int32_t compositionType;

    






    uint32_t hints;

    
    uint32_t flags;

    union {
        
        hwc_color_t backgroundColor;

        struct {
            union {
                







                buffer_handle_t handle;

                

                const native_handle_t* sidebandStream;
            };

            
            uint32_t transform;

            
            int32_t blending;

            




            union {
                
                hwc_rect_t sourceCropi;
                hwc_rect_t sourceCrop; 
                
                hwc_frect_t sourceCropf;
            };

            



            hwc_rect_t displayFrame;

            



            hwc_region_t visibleRegionScreen;

            

















            int acquireFenceFd;

            
























            int releaseFenceFd;

            


































            uint8_t planeAlpha;

            
            uint8_t _pad[3];

            


















            hwc_region_t surfaceDamage;
        };
    };

#ifdef __LP64__
    



    uint8_t reserved[120 - 112];
#else
    



    uint8_t reserved[96 - 84];
#endif

} hwc_layer_1_t;


typedef void* hwc_display_t;


typedef void* hwc_surface_t;




enum {
    




    HWC_GEOMETRY_CHANGED = 0x00000001,
};







typedef struct hwc_display_contents_1 {
    







    int retireFenceFd;

    union {
        
        struct {
            




            hwc_display_t dpy;
            hwc_surface_t sur;
        };

        

        struct {
            




























            buffer_handle_t outbuf;

            






            int outbufAcquireFenceFd;
        };
    };

    



    uint32_t flags;
    size_t numHwLayers;
    hwc_layer_1_t hwLayers[0];

} hwc_display_contents_1_t;




typedef struct hwc_procs {
    








    void (*invalidate)(const struct hwc_procs* procs);

    



















    void (*vsync)(const struct hwc_procs* procs, int disp, int64_t timestamp);

    



















    void (*hotplug)(const struct hwc_procs* procs, int disp, int connected);

} hwc_procs_t;




typedef struct hwc_module {
    





    struct hw_module_t common;
} hwc_module_t;

#define HWC_ERROR (-1)
typedef struct hwc_composer_device_1 {
    





    struct hw_device_t common;

    

































    int (*prepare)(struct hwc_composer_device_1 *dev,
                    size_t numDisplays, hwc_display_contents_1_t** displays);

    









































    int (*set)(struct hwc_composer_device_1 *dev,
                size_t numDisplays, hwc_display_contents_1_t** displays);

    












    int (*eventControl)(struct hwc_composer_device_1* dev, int disp,
            int event, int enabled);

    union {
        













        int (*blank)(struct hwc_composer_device_1* dev, int disp, int blank);

        






















        int (*setPowerMode)(struct hwc_composer_device_1* dev, int disp,
                int mode);
    };

    




    int (*query)(struct hwc_composer_device_1* dev, int what, int* value);

    






    void (*registerProcs)(struct hwc_composer_device_1* dev,
            hwc_procs_t const* procs);

    




    void (*dump)(struct hwc_composer_device_1* dev, char *buff, int buff_len);

    





























    int (*getDisplayConfigs)(struct hwc_composer_device_1* dev, int disp,
            uint32_t* configs, size_t* numConfigs);

    

















    int (*getDisplayAttributes)(struct hwc_composer_device_1* dev, int disp,
            uint32_t config, const uint32_t* attributes, int32_t* values);

    










    int (*getActiveConfig)(struct hwc_composer_device_1* dev, int disp);

    


















    int (*setActiveConfig)(struct hwc_composer_device_1* dev, int disp,
            int index);
    
























    int (*setCursorPositionAsync)(struct hwc_composer_device_1 *dev, int disp, int x_pos, int y_pos);

    


    void* reserved_proc[1];

} hwc_composer_device_1_t;



static inline int hwc_open_1(const struct hw_module_t* module,
        hwc_composer_device_1_t** device) {
    return module->methods->open(module,
            HWC_HARDWARE_COMPOSER, TO_HW_DEVICE_T_OPEN(device));
}

static inline int hwc_close_1(hwc_composer_device_1_t* device) {
    return device->common.close(&device->common);
}



__END_DECLS

#endif 
