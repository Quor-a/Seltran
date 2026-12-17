
















#ifndef ANDROID_LOCAL_TIME_HAL_INTERFACE_H
#define ANDROID_LOCAL_TIME_HAL_INTERFACE_H

#include <stdint.h>

#include <hardware/hardware.h>

__BEGIN_DECLS




#define LOCAL_TIME_HARDWARE_MODULE_ID "local_time"




#define LOCAL_TIME_HARDWARE_INTERFACE "local_time_hw_if"







struct local_time_debug_event {
    int64_t local_timesync_event_id;
    int64_t local_time;
};






struct local_time_module {
    struct hw_module_t common;
};

struct local_time_hw_device {
    





    struct hw_device_t common;

    



    int64_t (*get_local_time)(struct local_time_hw_device* dev);

    




    uint64_t (*get_local_freq)(struct local_time_hw_device* dev);

    









    int (*set_local_slew)(struct local_time_hw_device* dev, int16_t rate);

    






    int (*get_debug_log)(struct local_time_hw_device* dev,
                         struct local_time_debug_event* records,
                         int max_records);
};

typedef struct local_time_hw_device local_time_hw_device_t;



static inline int local_time_hw_device_open(
        const struct hw_module_t* module,
        struct local_time_hw_device** device)
{
    return module->methods->open(module, LOCAL_TIME_HARDWARE_INTERFACE,
                                 TO_HW_DEVICE_T_OPEN(device));
}

static inline int local_time_hw_device_close(struct local_time_hw_device* device)
{
    return device->common.close(&device->common);
}


__END_DECLS

#endif  
