















#ifndef ANDROID_INCLUDE_HARDWARE_FUSED_LOCATION_H
#define ANDROID_INCLUDE_HARDWARE_FUSED_LOCATION_H

#include <hardware/hardware.h>

#include "gnss-base.h"











__BEGIN_DECLS

#define FLP_HEADER_VERSION          1
#define FLP_MODULE_API_VERSION_0_1  HARDWARE_MODULE_API_VERSION(0, 1)
#define FLP_DEVICE_API_VERSION_0_1  HARDWARE_DEVICE_API_VERSION_2(0, 1, FLP_HEADER_VERSION)




#define FUSED_LOCATION_HARDWARE_MODULE_ID "flp"




#define FLP_LOCATION_INTERFACE     "flp_location"




#define FLP_DIAGNOSTIC_INTERFACE     "flp_diagnostic"




#define FLP_GEOFENCING_INTERFACE   "flp_geofencing"




#define FLP_DEVICE_CONTEXT_INTERFACE   "flp_device_context"





#define FLP_TECH_MASK_GNSS      (1U<<0)
#define FLP_TECH_MASK_WIFI      (1U<<1)
#define FLP_TECH_MASK_SENSORS   (1U<<2)
#define FLP_TECH_MASK_CELL      (1U<<3)
#define FLP_TECH_MASK_BLUETOOTH (1U<<4)









#define CAPABILITY_GNSS         (1U<<0)




#define CAPABILITY_WIFI         (1U<<1)




#define CAPABILITY_CELL         (1U<<3)





#define FLP_STATUS_LOCATION_AVAILABLE         0




#define FLP_STATUS_LOCATION_UNAVAILABLE       1












#define FLP_BATCH_CALLBACK_ON_LOCATION_FIX   0x0000002


typedef uint16_t FlpLocationFlags;





#define FLP_LOCATION_HAS_LAT_LONG   (1U<<0)

#define FLP_LOCATION_HAS_ALTITUDE   (1U<<1)

#define FLP_LOCATION_HAS_SPEED      (1U<<2)

#define FLP_LOCATION_HAS_BEARING    (1U<<4)

#define FLP_LOCATION_HAS_ACCURACY   (1U<<8)


typedef int64_t FlpUtcTime;


typedef struct {
    
    size_t          size;

    
    FlpLocationFlags flags;

    
    double          latitude;

    
    double          longitude;

    


    double          altitude;

    
    float           speed;

    
    float           bearing;

    
    float           accuracy;

    
    FlpUtcTime      timestamp;

    
    uint32_t         sources_used;
} FlpLocation;

typedef enum {
    ASSOCIATE_JVM,
    DISASSOCIATE_JVM,
} ThreadEvent;








typedef void (*flp_location_callback)(int32_t num_locations, FlpLocation** location);





typedef void (*flp_acquire_wakelock)();




typedef void (*flp_release_wakelock)();








typedef int (*flp_set_thread_event)(ThreadEvent event);










typedef void (*flp_capabilities_callback)(int capabilities);















typedef void (*flp_status_callback)(int32_t status);


typedef struct {
    
    size_t      size;
    flp_location_callback location_cb;
    flp_acquire_wakelock acquire_wakelock_cb;
    flp_release_wakelock release_wakelock_cb;
    flp_set_thread_event set_thread_event_cb;
    flp_capabilities_callback flp_capabilities_cb;
    flp_status_callback flp_status_cb;
} FlpCallbacks;



typedef struct {
    





    double max_power_allocation_mW;

    
    uint32_t sources_to_use;

    













    uint32_t flags;

    



    int64_t period_ns;

    














    float smallest_displacement_meters;
} FlpBatchOptions;

#define FLP_RESULT_SUCCESS                       0
#define FLP_RESULT_ERROR                        -1
#define FLP_RESULT_INSUFFICIENT_MEMORY          -2
#define FLP_RESULT_TOO_MANY_GEOFENCES           -3
#define FLP_RESULT_ID_EXISTS                    -4
#define FLP_RESULT_ID_UNKNOWN                   -5
#define FLP_RESULT_INVALID_GEOFENCE_TRANSITION  -6




typedef struct {
    


    size_t size;

    





    int (*init)(FlpCallbacks* callbacks );

    







    int (*get_batch_size)();

    





















    int (*start_batching)(int id, FlpBatchOptions* options);

    












    int (*update_batching_options)(int id, FlpBatchOptions* new_options);

    







    int (*stop_batching)(int id);

    



    void (*cleanup)();

    











    void (*get_batched_location)(int last_n_locations);

    







    int  (*inject_location)(FlpLocation* location);

    


    const void* (*get_extension)(const char* name);

    






    void (*flush_batched_locations)();
} FlpLocationInterface;

struct flp_device_t {
    struct hw_device_t common;

    


    const FlpLocationInterface* (*get_flp_interface)(struct flp_device_t* dev);
};




typedef void (*report_data)(char* data, int length);





typedef struct {
    
    size_t      size;

    flp_set_thread_event set_thread_event_cb;

    
    report_data data_cb;
} FlpDiagnosticCallbacks;


typedef struct {
    
    size_t          size;

    



    void  (*init)(FlpDiagnosticCallbacks* callbacks);

    



    int  (*inject_data)(char* data, int length );
} FlpDiagnosticInterface;








#define FLP_DEVICE_CONTEXT_GPS_ENABLED                     (1U<<0)
#define FLP_DEVICE_CONTEXT_AGPS_ENABLED                    (1U<<1)
#define FLP_DEVICE_CONTEXT_NETWORK_POSITIONING_ENABLED     (1U<<2)
#define FLP_DEVICE_CONTEXT_WIFI_CONNECTIVITY_ENABLED       (1U<<3)
#define FLP_DEVICE_CONTEXT_WIFI_POSITIONING_ENABLED        (1U<<4)
#define FLP_DEVICE_CONTEXT_HW_NETWORK_POSITIONING_ENABLED  (1U<<5)
#define FLP_DEVICE_CONTEXT_AIRPLANE_MODE_ON                (1U<<6)
#define FLP_DEVICE_CONTEXT_DATA_ENABLED                    (1U<<7)
#define FLP_DEVICE_CONTEXT_ROAMING_ENABLED                 (1U<<8)
#define FLP_DEVICE_CONTEXT_CURRENTLY_ROAMING               (1U<<9)
#define FLP_DEVICE_CONTEXT_SENSOR_ENABLED                  (1U<<10)
#define FLP_DEVICE_CONTEXT_BLUETOOTH_ENABLED               (1U<<11)
#define FLP_DEVICE_CONTEXT_CHARGER_ON                      (1U<<12)


typedef struct {
    
    size_t          size;

    



    int  (*inject_device_context)(uint32_t enabledMask);
} FlpDeviceContextInterface;




































































#define FLP_GEOFENCE_TRANSITION_ENTERED     (1L<<0)
#define FLP_GEOFENCE_TRANSITION_EXITED      (1L<<1)
#define FLP_GEOFENCE_TRANSITION_UNCERTAIN   (1L<<2)

#define FLP_GEOFENCE_MONITOR_STATUS_UNAVAILABLE (1L<<0)
#define FLP_GEOFENCE_MONITOR_STATUS_AVAILABLE   (1L<<1)




















typedef void (*flp_geofence_transition_callback) (int32_t geofence_id,  FlpLocation* location,
        int32_t transition, FlpUtcTime timestamp, uint32_t sources_used);













typedef void (*flp_geofence_monitor_status_callback) (int32_t status, uint32_t source,
                                                      FlpLocation* last_location);













typedef void (*flp_geofence_add_callback) (int32_t geofence_id, int32_t result);










typedef void (*flp_geofence_remove_callback) (int32_t geofence_id, int32_t result);













typedef void (*flp_geofence_pause_callback) (int32_t geofence_id, int32_t result);










typedef void (*flp_geofence_resume_callback) (int32_t geofence_id, int32_t result);

typedef struct {
    
    size_t size;
    flp_geofence_transition_callback geofence_transition_callback;
    flp_geofence_monitor_status_callback geofence_status_callback;
    flp_geofence_add_callback geofence_add_callback;
    flp_geofence_remove_callback geofence_remove_callback;
    flp_geofence_pause_callback geofence_pause_callback;
    flp_geofence_resume_callback geofence_resume_callback;
    flp_set_thread_event set_thread_event_cb;
    flp_capabilities_callback flp_capabilities_cb;
} FlpGeofenceCallbacks;



typedef enum {
    TYPE_CIRCLE = 0,
} GeofenceType;


typedef struct {
    double latitude;
    double longitude;
    double radius_m;
} GeofenceCircle;


typedef struct {
    GeofenceType type;
    union {
        GeofenceCircle circle;
    } geofence;
} GeofenceData;


typedef struct {
   




    int last_transition;

   




    int monitor_transitions;

   











    int notification_responsivenes_ms;

   



    int unknown_timer_ms;

    



    uint32_t sources_to_use;
} GeofenceOptions;


typedef struct {
    int32_t geofence_id;
    GeofenceData* data;
    GeofenceOptions* options;
} Geofence;


typedef struct {
   
   size_t          size;

   





   void  (*init)( FlpGeofenceCallbacks* callbacks );

   





   void (*add_geofences) (int32_t number_of_geofences, Geofence** geofences);

   




   void (*pause_geofence) (int32_t geofence_id);

   









   void (*resume_geofence) (int32_t geofence_id, int monitor_transitions);

   






   void (*modify_geofence_option) (int32_t geofence_id, GeofenceOptions* options);

   






   void (*remove_geofences) (int32_t number_of_geofences, int32_t* geofence_id);
} FlpGeofencingInterface;

__END_DECLS

#endif 

