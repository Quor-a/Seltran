















#ifndef ANDROID_INCLUDE_HARDWARE_POWER_H
#define ANDROID_INCLUDE_HARDWARE_POWER_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/cdefs.h>
#include <sys/types.h>

#include <hardware/hardware.h>

__BEGIN_DECLS

#define POWER_MODULE_API_VERSION_0_1  HARDWARE_MODULE_API_VERSION(0, 1)
#define POWER_MODULE_API_VERSION_0_2  HARDWARE_MODULE_API_VERSION(0, 2)
#define POWER_MODULE_API_VERSION_0_3  HARDWARE_MODULE_API_VERSION(0, 3)
#define POWER_MODULE_API_VERSION_0_4  HARDWARE_MODULE_API_VERSION(0, 4)
#define POWER_MODULE_API_VERSION_0_5  HARDWARE_MODULE_API_VERSION(0, 5)




#define POWER_HARDWARE_MODULE_ID "power"





#define POWER_STATE_NAME_MAX_LENGTH 100





#define POWER_STATE_VOTER_NAME_MAX_LENGTH 100





typedef enum {
    POWER_HINT_VSYNC = 0x00000001,
    POWER_HINT_INTERACTION = 0x00000002,
    


    POWER_HINT_VIDEO_ENCODE = 0x00000003,
    POWER_HINT_VIDEO_DECODE = 0x00000004,
    POWER_HINT_LOW_POWER = 0x00000005,
    POWER_HINT_SUSTAINED_PERFORMANCE = 0x00000006,
    POWER_HINT_VR_MODE = 0x00000007,
    POWER_HINT_LAUNCH = 0x00000008,
    POWER_HINT_DISABLE_TOUCH = 0x00000009,

    
    POWER_HINT_CPU_BOOST    = 0x00000110,
    POWER_HINT_SET_PROFILE  = 0x00000111
} power_hint_t;

typedef enum {
    POWER_FEATURE_DOUBLE_TAP_TO_WAKE = 0x00000001,
    POWER_FEATURE_SUPPORTED_PROFILES = 0x00001000
} feature_t;










typedef struct {
    


     char name[POWER_STATE_VOTER_NAME_MAX_LENGTH];

    


     uint64_t total_time_in_msec_voted_for_since_boot;

    


     uint64_t total_number_of_times_voted_since_boot;
} power_state_voter_t;


















typedef struct {
    


    char name[POWER_STATE_NAME_MAX_LENGTH];

    


    uint64_t residency_in_msec_since_boot;

    


    uint64_t total_transitions;

    


    bool supported_only_in_suspend;

    









    uint32_t number_of_voters;

    





    power_state_voter_t *voters;
} power_state_platform_sleep_state_t;






typedef struct power_module {
    struct hw_module_t common;

    









    void (*init)(struct power_module *module);

    

























    void (*setInteractive)(struct power_module *module, int on);

    






























































    void (*powerHint)(struct power_module *module, power_hint_t hint,
                      void *data);

    











    void (*setFeature)(struct power_module *module, feature_t feature, int state);

    



    int (*getFeature)(struct power_module *module, feature_t feature);

    


















    int (*get_platform_low_power_stats)(struct power_module *module,
        power_state_platform_sleep_state_t *list);

    














    ssize_t (*get_number_of_platform_modes)(struct power_module *module);

    














    int (*get_voter_list)(struct power_module *module, size_t *voter);

} power_module_t;


__END_DECLS

#endif  
