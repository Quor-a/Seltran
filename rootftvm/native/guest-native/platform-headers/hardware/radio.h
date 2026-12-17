















#include <system/radio.h>
#include <hardware/hardware.h>

#ifndef ANDROID_RADIO_HAL_H
#define ANDROID_RADIO_HAL_H


__BEGIN_DECLS




#define RADIO_HARDWARE_MODULE_ID "radio"




#define RADIO_HARDWARE_DEVICE "radio_hw_device"

#define RADIO_MODULE_API_VERSION_1_0 HARDWARE_MODULE_API_VERSION(1, 0)
#define RADIO_MODULE_API_VERSION_CURRENT RADIO_MODULE_API_VERSION_1_0


#define RADIO_DEVICE_API_VERSION_1_0 HARDWARE_DEVICE_API_VERSION(1, 0)
#define RADIO_DEVICE_API_VERSION_CURRENT RADIO_DEVICE_API_VERSION_1_0








#define RADIO_HARDWARE_MODULE_ID_FM "fm" 
#define RADIO_HARDWARE_MODULE_ID_SAT "sat" 
#define RADIO_HARDWARE_MODULE_ID_DT "dt" 







struct radio_module {
    struct hw_module_t common;
};





















typedef void (*radio_callback_t)(radio_hal_event_t *event, void *cookie);


struct radio_tuner {
    














    int (*set_configuration)(const struct radio_tuner *tuner,
                             const radio_hal_band_config_t *config);

    









    int (*get_configuration)(const struct radio_tuner *tuner,
                             radio_hal_band_config_t *config);

    




















    int (*scan)(const struct radio_tuner *tuner,
                radio_direction_t direction, bool skip_sub_channel);

    



















    int (*step)(const struct radio_tuner *tuner,
                radio_direction_t direction, bool skip_sub_channel);

    



















    int (*tune)(const struct radio_tuner *tuner,
                unsigned int channel, unsigned int sub_channel);

    











    int (*cancel)(const struct radio_tuner *tuner);

    













    int (*get_program_information)(const struct radio_tuner *tuner,
                                   radio_program_info_t *info);
};

struct radio_hw_device {
    struct hw_device_t common;

    









    int (*get_properties)(const struct radio_hw_device *dev,
                          radio_hal_properties_t *properties);

    



















    int (*open_tuner)(const struct radio_hw_device *dev,
                    const radio_hal_band_config_t *config,
                    bool audio,
                    radio_callback_t callback,
                    void *cookie,
                    const struct radio_tuner **tuner);

    











    int (*close_tuner)(const struct radio_hw_device *dev, const struct radio_tuner *tuner);

};

typedef struct  radio_hw_device  radio_hw_device_t;



static inline int radio_hw_device_open(const struct hw_module_t* module,
                                       struct radio_hw_device** device)
{
    return module->methods->open(module, RADIO_HARDWARE_DEVICE,
                                 TO_HW_DEVICE_T_OPEN(device));
}

static inline int radio_hw_device_close(const struct radio_hw_device* device)
{
    return device->common.close((struct hw_device_t *)&device->common);
}

__END_DECLS

#endif  
