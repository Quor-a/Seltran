















#ifndef CM_AUDIO_AMPLIFIER_INTERFACE_H
#define CM_AUDIO_AMPLIFIER_INTERFACE_H

#include <stdint.h>
#include <sys/cdefs.h>
#include <sys/types.h>

#include <hardware/audio.h>
#include <hardware/hardware.h>

#include <system/audio.h>

__BEGIN_DECLS

#define AMPLIFIER_HARDWARE_MODULE_ID "audio_amplifier"

#define AMPLIFIER_HARDWARE_INTERFACE "audio_amplifier_hw_if"

#define AMPLIFIER_MODULE_API_VERSION_0_1 HARDWARE_MODULE_API_VERSION(0, 1)

#define AMPLIFIER_DEVICE_API_VERSION_1_0 HARDWARE_DEVICE_API_VERSION(1, 0)
#define AMPLIFIER_DEVICE_API_VERSION_2_0 HARDWARE_DEVICE_API_VERSION(2, 0)
#define AMPLIFIER_DEVICE_API_VERSION_2_1 HARDWARE_DEVICE_API_VERSION(2, 1)
#define AMPLIFIER_DEVICE_API_VERSION_CURRENT AMPLIFIER_DEVICE_API_VERSION_2_1

struct str_parms;

typedef struct amplifier_device {
    





    struct hw_device_t common;

    




    int (*set_input_devices)(struct amplifier_device *device, uint32_t devices);

    




    int (*set_output_devices)(struct amplifier_device *device, uint32_t devices);

    




    int (*enable_output_devices)(struct amplifier_device *device,
            uint32_t devices, bool enable);

    




    int (*enable_input_devices)(struct amplifier_device *device,
            uint32_t devices, bool enable);

    


    int (*set_mode)(struct amplifier_device *device, audio_mode_t mode);

    


    int (*output_stream_start)(struct amplifier_device *device,
            struct audio_stream_out *stream, bool offload);

    


    int (*input_stream_start)(struct amplifier_device *device,
            struct audio_stream_in *stream);

    


    int (*output_stream_standby)(struct amplifier_device *device,
            struct audio_stream_out *stream);

    


    int (*input_stream_standby)(struct amplifier_device *device,
            struct audio_stream_in *stream);

    


    int (*set_parameters)(struct amplifier_device *device,
        struct str_parms *parms);

    


    int (*out_set_parameters)(struct amplifier_device *device,
        struct str_parms *parms);

    


    int (*in_set_parameters)(struct amplifier_device *device,
        struct str_parms *parms);
} amplifier_device_t;

typedef struct amplifier_module {
    





    struct hw_module_t common;
} amplifier_module_t;



static inline int amplifier_device_open(const struct hw_module_t *module,
        struct amplifier_device **device)
{
    return module->methods->open(module, AMPLIFIER_HARDWARE_INTERFACE,
            (struct hw_device_t **) device);
}

static inline int amplifier_device_close(struct amplifier_device *device)
{
    return device->common.close(&device->common);
}

__END_DECLS

#endif  
