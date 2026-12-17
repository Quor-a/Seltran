















#ifndef ANDROID_INCLUDE_HARDWARE_GPS_H
#define ANDROID_INCLUDE_HARDWARE_GPS_H

#include <stdint.h>
#include <sys/cdefs.h>
#include <sys/types.h>
#include <pthread.h>
#include <sys/socket.h>
#include <stdbool.h>

#include <hardware/hardware.h>

#include "gnss-base.h"

__BEGIN_DECLS









#define GNSS_MAX_SVS GNSS_MAX_SVS_COUNT

#define GNSS_MAX_MEASUREMENT GNSS_MAX_SVS_COUNT

#define GPS_REQUEST_AGPS_DATA_CONN GNSS_REQUEST_AGNSS_DATA_CONN
#define GPS_RELEASE_AGPS_DATA_CONN GNSS_RELEASE_AGNSS_DATA_CONN
#define GPS_AGPS_DATA_CONNECTED GNSS_AGNSS_DATA_CONNECTED
#define GPS_AGPS_DATA_CONN_DONE GNSS_AGNSS_DATA_CONN_DONE
#define GPS_AGPS_DATA_CONN_FAILED GNSS_AGNSS_DATA_CONN_FAILED
#define AGPS_RIL_NETWORK_TYPE_MOBILE_MMS AGPS_RIL_NETWORK_TYPE_MMS
#define AGPS_RIL_NETWORK_TYPE_MOBILE_SUPL AGPS_RIL_NETWORK_TYPE_SUPL
#define AGPS_RIL_NETWORK_TTYPE_MOBILE_DUN AGPS_RIL_NETWORK_TYPE_DUN
#define AGPS_RIL_NETWORK_TTYPE_MOBILE_HIPRI AGPS_RIL_NETWORK_TYPE_HIPRI
#define AGPS_RIL_NETWORK_TTYPE_WIMAX AGPS_RIL_NETWORK_TYPE_WIMAX
#define GNSS_MULTIPATH_INDICATOR_NOT_PRESENT GNSS_MULTIPATH_INDICATIOR_NOT_PRESENT
#define AGPS_SETID_TYPE_MSISDN AGPS_SETID_TYPE_MSISDM
#define GPS_MEASUREMENT_OPERATION_SUCCESS GPS_MEASUREMENT_SUCCESS
#define GPS_NAVIGATION_MESSAGE_OPERATION_SUCCESS GPS_NAVIGATION_MESSAGE_SUCCESS
#define GNSS_NAVIGATION_MESSAGE_TYPE_GPS_L1CA GNSS_NAVIGATION_MESSAGE_TYPE_GNSS_L1CA
#define GNSS_NAVIGATION_MESSAGE_TYPE_GPS_L2CNAV GNSS_NAVIGATION_MESSAGE_TYPE_GNSS_L2CNAV
#define GNSS_NAVIGATION_MESSAGE_TYPE_GPS_L5CNAV GNSS_NAVIGATION_MESSAGE_TYPE_GNSS_L5CNAV
#define GNSS_NAVIGATION_MESSAGE_TYPE_GPS_CNAV2 GNSS_NAVIGATION_MESSAGE_TYPE_GNSS_CNAV2
#define GPS_LOCATION_HAS_ACCURACY GPS_LOCATION_HAS_HORIZONTAL_ACCURACY




#define GPS_HARDWARE_MODULE_ID "gps"



typedef int64_t GpsUtcTime;


#define GPS_MAX_SVS 32


#define GPS_MAX_MEASUREMENT   32


typedef uint32_t GpsPositionMode;


typedef uint32_t GpsPositionRecurrence;


typedef uint16_t GpsStatusValue;


typedef uint16_t GpsLocationFlags;





typedef uint16_t GpsAidingData;


typedef uint16_t AGpsType;

typedef uint16_t AGpsSetIDType;

typedef uint16_t ApnIpType;




#define GPS_NI_SHORT_STRING_MAXLEN      256
#define GPS_NI_LONG_STRING_MAXLEN       2048




typedef uint32_t GpsNiType;




typedef uint32_t GpsNiNotifyFlags;





typedef int GpsUserResponseType;




typedef int GpsNiEncodingType;


typedef uint16_t AGpsStatusValue;

typedef uint16_t AGpsRefLocationType;


#define AGPS_REG_LOCATION_TYPE_MAC          3



typedef uint16_t GpsClockFlags;
#define GPS_CLOCK_HAS_LEAP_SECOND               (1<<0)
#define GPS_CLOCK_HAS_TIME_UNCERTAINTY          (1<<1)
#define GPS_CLOCK_HAS_FULL_BIAS                 (1<<2)
#define GPS_CLOCK_HAS_BIAS                      (1<<3)
#define GPS_CLOCK_HAS_BIAS_UNCERTAINTY          (1<<4)
#define GPS_CLOCK_HAS_DRIFT                     (1<<5)
#define GPS_CLOCK_HAS_DRIFT_UNCERTAINTY         (1<<6)




typedef uint16_t GnssClockFlags;



typedef uint8_t GpsClockType;
#define GPS_CLOCK_TYPE_UNKNOWN                  0
#define GPS_CLOCK_TYPE_LOCAL_HW_TIME            1
#define GPS_CLOCK_TYPE_GPS_TIME                 2



typedef uint32_t GpsMeasurementFlags;
#define GPS_MEASUREMENT_HAS_SNR                               (1<<0)
#define GPS_MEASUREMENT_HAS_ELEVATION                         (1<<1)
#define GPS_MEASUREMENT_HAS_ELEVATION_UNCERTAINTY             (1<<2)
#define GPS_MEASUREMENT_HAS_AZIMUTH                           (1<<3)
#define GPS_MEASUREMENT_HAS_AZIMUTH_UNCERTAINTY               (1<<4)
#define GPS_MEASUREMENT_HAS_PSEUDORANGE                       (1<<5)
#define GPS_MEASUREMENT_HAS_PSEUDORANGE_UNCERTAINTY           (1<<6)
#define GPS_MEASUREMENT_HAS_CODE_PHASE                        (1<<7)
#define GPS_MEASUREMENT_HAS_CODE_PHASE_UNCERTAINTY            (1<<8)
#define GPS_MEASUREMENT_HAS_CARRIER_FREQUENCY                 (1<<9)
#define GPS_MEASUREMENT_HAS_CARRIER_CYCLES                    (1<<10)
#define GPS_MEASUREMENT_HAS_CARRIER_PHASE                     (1<<11)
#define GPS_MEASUREMENT_HAS_CARRIER_PHASE_UNCERTAINTY         (1<<12)
#define GPS_MEASUREMENT_HAS_BIT_NUMBER                        (1<<13)
#define GPS_MEASUREMENT_HAS_TIME_FROM_LAST_BIT                (1<<14)
#define GPS_MEASUREMENT_HAS_DOPPLER_SHIFT                     (1<<15)
#define GPS_MEASUREMENT_HAS_DOPPLER_SHIFT_UNCERTAINTY         (1<<16)
#define GPS_MEASUREMENT_HAS_USED_IN_FIX                       (1<<17)
#define GPS_MEASUREMENT_HAS_UNCORRECTED_PSEUDORANGE_RATE      (1<<18)




typedef uint32_t GnssMeasurementFlags;



typedef uint8_t GpsLossOfLock;
#define GPS_LOSS_OF_LOCK_UNKNOWN                            0
#define GPS_LOSS_OF_LOCK_OK                                 1
#define GPS_LOSS_OF_LOCK_CYCLE_SLIP                         2




typedef uint8_t GpsMultipathIndicator;
#define GPS_MULTIPATH_INDICATOR_UNKNOWN                 0
#define GPS_MULTIPATH_INDICATOR_DETECTED                1
#define GPS_MULTIPATH_INDICATOR_NOT_USED                2





typedef uint8_t GnssMultipathIndicator;



typedef uint16_t GpsMeasurementState;
#define GPS_MEASUREMENT_STATE_UNKNOWN                   0
#define GPS_MEASUREMENT_STATE_CODE_LOCK             (1<<0)
#define GPS_MEASUREMENT_STATE_BIT_SYNC              (1<<1)
#define GPS_MEASUREMENT_STATE_SUBFRAME_SYNC         (1<<2)
#define GPS_MEASUREMENT_STATE_TOW_DECODED           (1<<3)
#define GPS_MEASUREMENT_STATE_MSEC_AMBIGUOUS        (1<<4)















typedef uint32_t GnssMeasurementState;



typedef uint16_t GpsAccumulatedDeltaRangeState;
#define GPS_ADR_STATE_UNKNOWN                       0
#define GPS_ADR_STATE_VALID                     (1<<0)
#define GPS_ADR_STATE_RESET                     (1<<1)
#define GPS_ADR_STATE_CYCLE_SLIP                (1<<2)




typedef uint16_t GnssAccumulatedDeltaRangeState;



typedef uint8_t GpsNavigationMessageType;
#define GPS_NAVIGATION_MESSAGE_TYPE_UNKNOWN         0
#define GPS_NAVIGATION_MESSAGE_TYPE_L1CA            1
#define GPS_NAVIGATION_MESSAGE_TYPE_L2CNAV          2
#define GPS_NAVIGATION_MESSAGE_TYPE_L5CNAV          3
#define GPS_NAVIGATION_MESSAGE_TYPE_CNAV2           4








typedef int16_t GnssNavigationMessageType;










typedef uint16_t NavigationMessageStatus;


#define NAV_MESSAGE_STATUS_UNKONW              0




typedef uint8_t                                 GnssSvFlags;




typedef uint8_t                         GnssConstellationType;




#define GPS_XTRA_INTERFACE      "gps-xtra"




#define GPS_DEBUG_INTERFACE      "gps-debug"




#define AGPS_INTERFACE      "agps"




#define SUPL_CERTIFICATE_INTERFACE  "supl-certificate"




#define GPS_NI_INTERFACE "gps-ni"




#define AGPS_RIL_INTERFACE      "agps_ril"




#define GPS_GEOFENCING_INTERFACE   "gps_geofencing"




#define GPS_MEASUREMENT_INTERFACE   "gps_measurement"




#define GPS_NAVIGATION_MESSAGE_INTERFACE     "gps_navigation_message"




#define GNSS_CONFIGURATION_INTERFACE     "gnss_configuration"


typedef struct {
    
    size_t          size;
    
    uint16_t        flags;
    
    double          latitude;
    
    double          longitude;
    


    double          altitude;
    
    float           speed;
    
    float           bearing;
    
    float           accuracy;
    
    GpsUtcTime      timestamp;
} GpsLocation;


typedef struct {
    
    size_t          size;
    GpsStatusValue status;
} GpsStatus;






typedef struct {
    
    size_t          size;
    
    int     prn;
    
    float   snr;
    
    float   elevation;
    
    float   azimuth;
} GpsSvInfo;

typedef struct {
    
    size_t size;

    













    int16_t svid;

    



    GnssConstellationType constellation;

    





    float c_n0_dbhz;

    
    float elevation;

    
    float azimuth;

    



    GnssSvFlags flags;

} GnssSvInfo;






typedef struct {
    
    size_t size;
    int num_svs;
    GpsSvInfo sv_list[GPS_MAX_SVS];
    uint32_t ephemeris_mask;
    uint32_t almanac_mask;
    uint32_t used_in_fix_mask;
} GpsSvStatus;




typedef struct {
    
    size_t size;

    
    int num_svs;
    



    GnssSvInfo gnss_sv_list[GNSS_MAX_SVS];

} GnssSvStatus;


typedef struct {
    AGpsRefLocationType type;
    
    uint16_t mcc;
    
    uint16_t mnc;
    



    uint16_t lac;
    
    uint32_t cid;
    
    uint16_t tac;
    
    uint16_t pcid;
} AGpsRefLocationCellID;

typedef struct {
    uint8_t mac[6];
} AGpsRefLocationMac;


typedef struct {
    AGpsRefLocationType type;
    union {
        AGpsRefLocationCellID   cellID;
        AGpsRefLocationMac      mac;
    } u;
} AGpsRefLocation;





typedef void (* gps_location_callback)(GpsLocation* location);





typedef void (* gps_status_callback)(GpsStatus* status);








typedef void (* gps_sv_status_callback)(GpsSvStatus* sv_info);





typedef void (* gnss_sv_status_callback)(GnssSvStatus* sv_info);





typedef void (* gps_nmea_callback)(GpsUtcTime timestamp, const char* nmea, int length);





typedef void (* gps_set_capabilities)(uint32_t capabilities);





typedef void (* gps_acquire_wakelock)();


typedef void (* gps_release_wakelock)();


typedef void (* gps_request_utc_time)();






typedef pthread_t (* gps_create_thread)(const char* name, void (*start)(void *), void* arg);













typedef struct {
    
    size_t   size;
    

    uint16_t year_of_hw;
} GnssSystemInfo;




typedef void (*gnss_set_system_info)(const GnssSystemInfo* info);


typedef struct {
    
    size_t      size;
    gps_location_callback location_cb;
    gps_status_callback status_cb;
    gps_sv_status_callback sv_status_cb;
    gps_nmea_callback nmea_cb;
    gps_set_capabilities set_capabilities_cb;
    gps_acquire_wakelock acquire_wakelock_cb;
    gps_release_wakelock release_wakelock_cb;
    gps_create_thread create_thread_cb;
    gps_request_utc_time request_utc_time_cb;

    gnss_set_system_info set_system_info_cb;
    gnss_sv_status_callback gnss_sv_status_cb;
} GpsCallbacks;


typedef struct {
    
    size_t          size;
    



    int   (*init)( GpsCallbacks* callbacks );

    
    int   (*start)( void );

    
    int   (*stop)( void );

    
    void  (*cleanup)( void );

    
    int   (*inject_time)(GpsUtcTime time, int64_t timeReference,
                         int uncertainty);

    




    int  (*inject_location)(double latitude, double longitude, float accuracy);

    




    void  (*delete_aiding_data)(GpsAidingData flags);

    










    int   (*set_position_mode)(GpsPositionMode mode, GpsPositionRecurrence recurrence,
            uint32_t min_interval, uint32_t preferred_accuracy, uint32_t preferred_time);

    
    const void* (*get_extension)(const char* name);
} GpsInterface;






typedef void (* gps_xtra_download_request)();


typedef struct {
    gps_xtra_download_request download_request_cb;
    gps_create_thread create_thread_cb;
} GpsXtraCallbacks;


typedef struct {
    
    size_t          size;
    



    int  (*init)( GpsXtraCallbacks* callbacks );
    
    int  (*inject_xtra_data)( char* data, int length );
} GpsXtraInterface;


typedef struct {
    
    size_t          size;

    



    size_t (*get_internal_state)(char* buffer, size_t bufferSize);
} GpsDebugInterface;




typedef struct {
    
    size_t                  size;

    AGpsType                type;
    AGpsStatusValue         status;

    



    uint32_t                ipaddr;

    



    struct sockaddr_storage addr;
} AGpsStatus;





typedef void (* agps_status_callback)(AGpsStatus* status);


typedef struct {
    agps_status_callback status_cb;
    gps_create_thread create_thread_cb;
} AGpsCallbacks;





typedef struct {
    
    size_t size;

    



    void (*init)(AGpsCallbacks* callbacks);
    




    int (*data_conn_open)(const char* apn);
    


    int (*data_conn_closed)();
    


    int (*data_conn_failed)();
    


    int (*set_server)(AGpsType type, const char* hostname, int port);

    



    int (*data_conn_open_with_apn_ip_type)(
            const char* apn,
            ApnIpType apnIpType);
} AGpsInterface;


#define AGPS_CERTIFICATE_OPERATION_SUCCESS               0
#define AGPS_CERTIFICATE_ERROR_GENERIC                -100
#define AGPS_CERTIFICATE_ERROR_TOO_MANY_CERTIFICATES  -101


typedef struct {
    size_t  length;
    u_char* data;
} DerEncodedCertificate;





typedef struct {
    u_char data[20];
} Sha1CertificateFingerprint;


typedef struct {
    
    size_t size;

    






















    int  (*install_certificates) ( const DerEncodedCertificate* certificates, size_t length );

    














    int  (*revoke_certificates) ( const Sha1CertificateFingerprint* fingerprints, size_t length );
} SuplCertificateInterface;


typedef struct {
    
    size_t          size;

    



    int             notification_id;

    



    GpsNiType       ni_type;

    


    GpsNiNotifyFlags notify_flags;

    



    int             timeout;

    


    GpsUserResponseType default_response;

    


    char            requestor_id[GPS_NI_SHORT_STRING_MAXLEN];

    


    char            text[GPS_NI_LONG_STRING_MAXLEN];

    


    GpsNiEncodingType requestor_id_encoding;

    


    GpsNiEncodingType text_encoding;

    




    char           extras[GPS_NI_LONG_STRING_MAXLEN];

} GpsNiNotification;





typedef void (*gps_ni_notify_callback)(GpsNiNotification *notification);


typedef struct
{
    


    gps_ni_notify_callback notify_cb;
    gps_create_thread create_thread_cb;
} GpsNiCallbacks;




typedef struct
{
    
    size_t          size;

   
   void (*init) (GpsNiCallbacks *callbacks);

   
   void (*respond) (int notif_id, GpsUserResponseType user_response);
} GpsNiInterface;

struct gps_device_t {
    struct hw_device_t common;

    




    const GpsInterface* (*get_gps_interface)(struct gps_device_t* dev);
};

#define AGPS_RIL_REQUEST_REFLOC_CELLID  (1<<0L)
#define AGPS_RIL_REQUEST_REFLOC_MAC     (1<<1L)

typedef void (*agps_ril_request_set_id)(uint32_t flags);
typedef void (*agps_ril_request_ref_loc)(uint32_t flags);

typedef struct {
    agps_ril_request_set_id request_setid;
    agps_ril_request_ref_loc request_refloc;
    gps_create_thread create_thread_cb;
} AGpsRilCallbacks;


typedef struct {
    
    size_t          size;
    



    void  (*init)( AGpsRilCallbacks* callbacks );

    


    void (*set_ref_location) (const AGpsRefLocation *agps_reflocation, size_t sz_struct);
    


    void (*set_set_id) (AGpsSetIDType type, const char* setid);

    


    void (*ni_message) (uint8_t *msg, size_t len);

    



    void (*update_network_state) (int connected, int type, int roaming, const char* extra_info);

    



    void (*update_network_availability) (int avaiable, const char* apn);
} AGpsRilInterface;




























































































typedef void (*gps_geofence_transition_callback) (int32_t geofence_id,  GpsLocation* location,
        int32_t transition, GpsUtcTime timestamp);











typedef void (*gps_geofence_status_callback) (int32_t status, GpsLocation* last_location);













typedef void (*gps_geofence_add_callback) (int32_t geofence_id, int32_t status);










typedef void (*gps_geofence_remove_callback) (int32_t geofence_id, int32_t status);













typedef void (*gps_geofence_pause_callback) (int32_t geofence_id, int32_t status);










typedef void (*gps_geofence_resume_callback) (int32_t geofence_id, int32_t status);

typedef struct {
    gps_geofence_transition_callback geofence_transition_callback;
    gps_geofence_status_callback geofence_status_callback;
    gps_geofence_add_callback geofence_add_callback;
    gps_geofence_remove_callback geofence_remove_callback;
    gps_geofence_pause_callback geofence_pause_callback;
    gps_geofence_resume_callback geofence_resume_callback;
    gps_create_thread create_thread_cb;
} GpsGeofenceCallbacks;


typedef struct {
   
   size_t          size;

   



   void  (*init)( GpsGeofenceCallbacks* callbacks );

   




























   void (*add_geofence_area) (int32_t geofence_id, double latitude, double longitude,
       double radius_meters, int last_transition, int monitor_transitions,
       int notification_responsiveness_ms, int unknown_timer_ms);

   




   void (*pause_geofence) (int32_t geofence_id);

   









   void (*resume_geofence) (int32_t geofence_id, int monitor_transitions);

   





   void (*remove_geofence_area) (int32_t geofence_id);
} GpsGeofencingInterface;






typedef struct {
    
    size_t size;
    GpsClockFlags flags;
    int16_t leap_second;
    GpsClockType type;
    int64_t time_ns;
    double time_uncertainty_ns;
    int64_t full_bias_ns;
    double bias_ns;
    double bias_uncertainty_ns;
    double drift_nsps;
    double drift_uncertainty_nsps;
} GpsClock;




typedef struct {
    
    size_t size;

    



    GnssClockFlags flags;

    







    int16_t leap_second;

    


















    int64_t time_ns;

    









    double time_uncertainty_ns;

    














    int64_t full_bias_ns;

    








    double bias_ns;

    








    double bias_uncertainty_ns;

    











    double drift_nsps;

    







    double drift_uncertainty_nsps;

    




























    uint32_t hw_clock_discontinuity_count;

} GnssClock;







typedef struct {
    
    size_t size;
    GpsMeasurementFlags flags;
    int8_t prn;
    double time_offset_ns;
    GpsMeasurementState state;
    int64_t received_gps_tow_ns;
    int64_t received_gps_tow_uncertainty_ns;
    double c_n0_dbhz;
    double pseudorange_rate_mps;
    double pseudorange_rate_uncertainty_mps;
    GpsAccumulatedDeltaRangeState accumulated_delta_range_state;
    double accumulated_delta_range_m;
    double accumulated_delta_range_uncertainty_m;
    double pseudorange_m;
    double pseudorange_uncertainty_m;
    double code_phase_chips;
    double code_phase_uncertainty_chips;
    float carrier_frequency_hz;
    int64_t carrier_cycles;
    double carrier_phase;
    double carrier_phase_uncertainty;
    GpsLossOfLock loss_of_lock;
    int32_t bit_number;
    int16_t time_from_last_bit_ms;
    double doppler_shift_hz;
    double doppler_shift_uncertainty_hz;
    GpsMultipathIndicator multipath_indicator;
    double snr_db;
    double elevation_deg;
    double elevation_uncertainty_deg;
    double azimuth_deg;
    double azimuth_uncertainty_deg;
    bool used_in_fix;
} GpsMeasurement;










typedef struct {
    
    size_t size;

    
    GnssMeasurementFlags flags;

    



    int16_t svid;

    



    GnssConstellationType constellation;

    










    double time_offset_ns;

    





    GnssMeasurementState state;

    


































































    int64_t received_sv_time_in_ns;

    




    int64_t received_sv_time_uncertainty_in_ns;

    





    double c_n0_dbhz;

    
























    double pseudorange_rate_mps;

    





    double pseudorange_rate_uncertainty_mps;

    





    GnssAccumulatedDeltaRangeState accumulated_delta_range_state;

    











    double accumulated_delta_range_m;

    



    double accumulated_delta_range_uncertainty_m;

    






    float carrier_frequency_hz;

    








    int64_t carrier_cycles;

    









    double carrier_phase;

    




    double carrier_phase_uncertainty;

    


















    GnssMultipathIndicator multipath_indicator;

    





    double snr_db;
} GnssMeasurement;






typedef struct {
    
    size_t size;
    size_t measurement_count;
    GpsMeasurement measurements[GPS_MAX_MEASUREMENT];

    
    GpsClock clock;
} GpsData;









typedef struct {
    
    size_t size;

    
    size_t measurement_count;

    
    GnssMeasurement measurements[GNSS_MAX_MEASUREMENT];

    
    GnssClock clock;
} GnssData;










typedef void (*gps_measurement_callback) (GpsData* data);







typedef void (*gnss_measurement_callback) (GnssData* data);

typedef struct {
    
    size_t size;
    gps_measurement_callback measurement_callback;
    gnss_measurement_callback gnss_measurement_callback;
} GpsMeasurementCallbacks;




typedef struct {
    
    size_t size;

    










    int (*init) (GpsMeasurementCallbacks* callbacks);

    





    void (*close) ();

} GpsMeasurementInterface;






typedef struct {
    
    size_t size;
    int8_t prn;
    GpsNavigationMessageType type;
    NavigationMessageStatus status;
    int16_t message_id;
    int16_t submessage_id;
    size_t data_length;
    uint8_t* data;
} GpsNavigationMessage;


typedef struct {
    
    size_t size;

    



    int16_t svid;

    



    GnssNavigationMessageType type;

    




    NavigationMessageStatus status;

    



















    int16_t message_id;

    














    int16_t submessage_id;

    






    size_t data_length;

    




















    uint8_t* data;

} GnssNavigationMessage;











typedef void (*gps_navigation_message_callback) (GpsNavigationMessage* message);







typedef void (*gnss_navigation_message_callback) (GnssNavigationMessage* message);

typedef struct {
    
    size_t size;
    gps_navigation_message_callback navigation_message_callback;
    gnss_navigation_message_callback gnss_navigation_message_callback;
} GpsNavigationMessageCallbacks;




typedef struct {
    
    size_t size;

    











    int (*init) (GpsNavigationMessageCallbacks* callbacks);

    





    void (*close) ();

} GpsNavigationMessageInterface;




typedef struct {
    
    size_t size;

    












    void (*configuration_update) (const char* config_data, int32_t length);
} GnssConfigurationInterface;

__END_DECLS

#endif 

