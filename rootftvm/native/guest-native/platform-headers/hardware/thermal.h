















#ifndef ANDROID_INCLUDE_HARDWARE_THERMAL_H
#define ANDROID_INCLUDE_HARDWARE_THERMAL_H

#include <stdbool.h>
#include <stdint.h>
#include <float.h>
#include <sys/cdefs.h>
#include <sys/types.h>

#include <hardware/hardware.h>

__BEGIN_DECLS

#define THERMAL_HARDWARE_MODULE_API_VERSION_0_1 HARDWARE_MODULE_API_VERSION(0, 1)

#define THERMAL_HARDWARE_MODULE_ID "thermal"


#define UNKNOWN_TEMPERATURE -FLT_MAX




enum temperature_type {
    DEVICE_TEMPERATURE_UNKNOWN  = -1,
    DEVICE_TEMPERATURE_CPU      = 0,
    DEVICE_TEMPERATURE_GPU      = 1,
    DEVICE_TEMPERATURE_BATTERY  = 2,
    DEVICE_TEMPERATURE_SKIN     = 3
};

enum cooling_type {
    
    FAN_RPM                     = 0,
};

typedef struct {
  


  enum temperature_type type;

  



  const char *name;

  





  float current_value;

  



  float throttling_threshold;

  



  float shutdown_threshold;

  




  float vr_throttling_threshold;
} temperature_t;

typedef struct {
    


    enum cooling_type type;

    



    const char *name;

    


    float current_value;
} cooling_device_t;

typedef struct {
    



    const char *name;

    


    uint64_t active;

    


    uint64_t total;

    



    bool is_online;
} cpu_usage_t;

typedef struct thermal_module {
    struct hw_module_t common;

    





















    ssize_t (*getTemperatures)(struct thermal_module *module, temperature_t *list, size_t size);

    















    ssize_t (*getCpuUsages)(struct thermal_module *module, cpu_usage_t *list);

    





















    ssize_t (*getCoolingDevices)(struct thermal_module *module, cooling_device_t *list,
                                 size_t size);

} thermal_module_t;

__END_DECLS

#endif  
