















#ifndef ANDROID_LIGHTS_INTERFACE_H
#define ANDROID_LIGHTS_INTERFACE_H

#include <stdint.h>
#include <sys/cdefs.h>
#include <sys/types.h>

#include <hardware/hardware.h>

__BEGIN_DECLS




#define LIGHTS_HARDWARE_MODULE_ID "lights"




#define LIGHTS_HEADER_VERSION   1







#define LIGHTS_DEVICE_API_VERSION_1_0   HARDWARE_DEVICE_API_VERSION_2(1, 0, LIGHTS_HEADER_VERSION)








#define LIGHTS_DEVICE_API_VERSION_2_0   HARDWARE_DEVICE_API_VERSION_2(2, 0, LIGHTS_HEADER_VERSION)







#define LIGHT_ID_BACKLIGHT          "backlight"
#define LIGHT_ID_KEYBOARD           "keyboard"
#define LIGHT_ID_BUTTONS            "buttons"
#define LIGHT_ID_BATTERY            "battery"
#define LIGHT_ID_NOTIFICATIONS      "notifications"
#define LIGHT_ID_ATTENTION          "attention"






#define LIGHT_ID_BLUETOOTH          "bluetooth"
#define LIGHT_ID_WIFI               "wifi"





#define LIGHT_FLASH_NONE            0







#define LIGHT_FLASH_TIMED           1





#define LIGHT_FLASH_HARDWARE        2




#define BRIGHTNESS_MODE_USER        0




#define BRIGHTNESS_MODE_SENSOR      1
































#define BRIGHTNESS_MODE_LOW_PERSISTENCE 2







struct light_state_t {
    













    unsigned int color;

    


    int flashMode;
    int flashOnMS;
    int flashOffMS;

    



    int brightnessMode;
};

struct light_device_t {
    struct hw_device_t common;

    




    int (*set_light)(struct light_device_t* dev,
            struct light_state_t const* state);
};


__END_DECLS

#endif  

