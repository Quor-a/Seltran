
















#ifndef ANDROID_GRALLOC_INTERFACE_H
#define ANDROID_GRALLOC_INTERFACE_H

#include <system/graphics.h>
#include <hardware/hardware.h>

#include <stdint.h>
#include <sys/cdefs.h>
#include <sys/types.h>

#include <cutils/native_handle.h>

#include <hardware/hardware.h>
#include <hardware/fb.h>

__BEGIN_DECLS

















#define GRALLOC_MODULE_API_VERSION_0_1  HARDWARE_MODULE_API_VERSION(0, 1)
#define GRALLOC_MODULE_API_VERSION_0_2  HARDWARE_MODULE_API_VERSION(0, 2)
#define GRALLOC_MODULE_API_VERSION_0_3  HARDWARE_MODULE_API_VERSION(0, 3)

#define GRALLOC_DEVICE_API_VERSION_0_1  HARDWARE_DEVICE_API_VERSION(0, 1)




#define GRALLOC_HARDWARE_MODULE_ID "gralloc"





#define GRALLOC_HARDWARE_GPU0 "gpu0"

enum {
    
    GRALLOC_USAGE_SW_READ_NEVER         = 0x00000000U,
    
    GRALLOC_USAGE_SW_READ_RARELY        = 0x00000002U,
    
    GRALLOC_USAGE_SW_READ_OFTEN         = 0x00000003U,
    
    GRALLOC_USAGE_SW_READ_MASK          = 0x0000000FU,

    
    GRALLOC_USAGE_SW_WRITE_NEVER        = 0x00000000U,
    
    GRALLOC_USAGE_SW_WRITE_RARELY       = 0x00000020U,
    
    GRALLOC_USAGE_SW_WRITE_OFTEN        = 0x00000030U,
    
    GRALLOC_USAGE_SW_WRITE_MASK         = 0x000000F0U,

    
    GRALLOC_USAGE_HW_TEXTURE            = 0x00000100U,
    
    GRALLOC_USAGE_HW_RENDER             = 0x00000200U,
    
    GRALLOC_USAGE_HW_2D                 = 0x00000400U,
    
    GRALLOC_USAGE_HW_COMPOSER           = 0x00000800U,
    
    GRALLOC_USAGE_HW_FB                 = 0x00001000U,

    

    GRALLOC_USAGE_EXTERNAL_DISP         = 0x00002000U,

    




    GRALLOC_USAGE_PROTECTED             = 0x00004000U,

    
    GRALLOC_USAGE_CURSOR                = 0x00008000U,

    
    GRALLOC_USAGE_HW_VIDEO_ENCODER      = 0x00010000U,
    
    GRALLOC_USAGE_HW_CAMERA_WRITE       = 0x00020000U,
    
    GRALLOC_USAGE_HW_CAMERA_READ        = 0x00040000U,
    
    GRALLOC_USAGE_HW_CAMERA_ZSL         = 0x00060000U,
    
    GRALLOC_USAGE_HW_CAMERA_MASK        = 0x00060000U,
    
    GRALLOC_USAGE_HW_MASK               = 0x00071F00U,

    
    GRALLOC_USAGE_RENDERSCRIPT          = 0x00100000U,

    



    GRALLOC_USAGE_FOREIGN_BUFFERS       = 0x00200000U,

    


    GRALLOC_USAGE_ALLOC_MASK            = ~(GRALLOC_USAGE_FOREIGN_BUFFERS),

    
    GRALLOC_USAGE_PRIVATE_0             = 0x10000000U,
    GRALLOC_USAGE_PRIVATE_1             = 0x20000000U,
    GRALLOC_USAGE_PRIVATE_2             = 0x40000000U,
    GRALLOC_USAGE_PRIVATE_3             = 0x80000000U,
    GRALLOC_USAGE_PRIVATE_MASK          = 0xF0000000U,
};








typedef struct gralloc_module_t {
    struct hw_module_t common;
    
    














    int (*registerBuffer)(struct gralloc_module_t const* module,
            buffer_handle_t handle);

    











    int (*unregisterBuffer)(struct gralloc_module_t const* module,
            buffer_handle_t handle);
    
    

































    
    int (*lock)(struct gralloc_module_t const* module,
            buffer_handle_t handle, int usage,
            int l, int t, int w, int h,
            void** vaddr);

    
    



    
    int (*unlock)(struct gralloc_module_t const* module,
            buffer_handle_t handle);


    
    int (*perform)(struct gralloc_module_t const* module,
            int operation, ... );

    



















    int (*lock_ycbcr)(struct gralloc_module_t const* module,
            buffer_handle_t handle, int usage,
            int l, int t, int w, int h,
            struct android_ycbcr *ycbcr);

    









    int (*lockAsync)(struct gralloc_module_t const* module,
            buffer_handle_t handle, int usage,
            int l, int t, int w, int h,
            void** vaddr, int fenceFd);

    










    int (*unlockAsync)(struct gralloc_module_t const* module,
            buffer_handle_t handle, int* fenceFd);

    










    int (*lockAsync_ycbcr)(struct gralloc_module_t const* module,
            buffer_handle_t handle, int usage,
            int l, int t, int w, int h,
            struct android_ycbcr *ycbcr, int fenceFd);

    
    void* reserved_proc[3];
} gralloc_module_t;








typedef struct alloc_device_t {
    struct hw_device_t common;

    












    
    int (*alloc)(struct alloc_device_t* dev,
            int w, int h, int format, int usage,
            buffer_handle_t* handle, int* stride);

    









    int (*free)(struct alloc_device_t* dev,
            buffer_handle_t handle);

    



    void (*dump)(struct alloc_device_t *dev, char *buff, int buff_len);

    void* reserved_proc[7];
} alloc_device_t;




static inline int gralloc_open(const struct hw_module_t* module, 
        struct alloc_device_t** device) {
    return module->methods->open(module, 
            GRALLOC_HARDWARE_GPU0, TO_HW_DEVICE_T_OPEN(device));
}

static inline int gralloc_close(struct alloc_device_t* device) {
    return device->common.close(&device->common);
}













static inline const char* map_usage_to_memtrack(uint32_t usage) {
    usage &= GRALLOC_USAGE_ALLOC_MASK;

    if ((usage & GRALLOC_USAGE_HW_CAMERA_WRITE) != 0) {
        return "camera";
    } else if ((usage & GRALLOC_USAGE_HW_VIDEO_ENCODER) != 0 ||
            (usage & GRALLOC_USAGE_EXTERNAL_DISP) != 0) {
        return "video";
    } else if ((usage & GRALLOC_USAGE_HW_RENDER) != 0 ||
            (usage & GRALLOC_USAGE_HW_TEXTURE) != 0) {
        return "gl";
    } else if ((usage & GRALLOC_USAGE_HW_CAMERA_READ) != 0) {
        return "camera";
    } else if ((usage & GRALLOC_USAGE_SW_READ_MASK) != 0 ||
            (usage & GRALLOC_USAGE_SW_WRITE_MASK) != 0) {
        return "cpu";
    }
    return "graphics";
}

__END_DECLS

#endif  
