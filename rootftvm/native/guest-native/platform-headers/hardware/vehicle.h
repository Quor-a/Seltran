















#ifndef ANDROID_VEHICLE_INTERFACE_H
#define ANDROID_VEHICLE_INTERFACE_H

#include <stdint.h>
#include <sys/cdefs.h>
#include <sys/types.h>
#include <math.h>
#include <errno.h>

#include <hardware/hardware.h>
#include <cutils/native_handle.h>

__BEGIN_DECLS



#define VEHICLE_HEADER_VERSION          1
#define VEHICLE_MODULE_API_VERSION_1_0  HARDWARE_MODULE_API_VERSION(1, 0)
#define VEHICLE_DEVICE_API_VERSION_1_0  HARDWARE_DEVICE_API_VERSION_2(1, 0, VEHICLE_HEADER_VERSION)












#define VEHICLE_HARDWARE_MODULE_ID  "vehicle"




#define VEHICLE_HARDWARE_DEVICE     "vehicle_hw_device"

































#define VEHICLE_PROPERTY_INVALID (0x0)








#define VEHICLE_PROPERTY_INFO_VIN                                   (0x00000100)








#define VEHICLE_PROPERTY_INFO_MAKE                                  (0x00000101)








#define VEHICLE_PROPERTY_INFO_MODEL                                 (0x00000102)









#define VEHICLE_PROPERTY_INFO_MODEL_YEAR                            (0x00000103)









#define VEHICLE_PROPERTY_INFO_FUEL_CAPACITY                         (0x00000104)












#define VEHICLE_PROPERTY_PERF_ODOMETER                              (0x00000204)









#define VEHICLE_PROPERTY_PERF_VEHICLE_SPEED                         (0x00000207)












#define VEHICLE_PROPERTY_ENGINE_COOLANT_TEMP                        (0x00000301)









#define VEHICLE_PROPERTY_ENGINE_OIL_TEMP                            (0x00000304)








#define VEHICLE_PROPERTY_ENGINE_RPM                                 (0x00000305)











#define VEHICLE_PROPERTY_GEAR_SELECTION                             (0x00000400)









#define VEHICLE_PROPERTY_CURRENT_GEAR                               (0x00000401)









#define VEHICLE_PROPERTY_PARKING_BRAKE_ON                           (0x00000402)









#define VEHICLE_PROPERTY_DRIVING_STATUS                             (0x00000404)









#define VEHICLE_PROPERTY_FUEL_LEVEL_LOW                             (0x00000405)









#define VEHICLE_PROPERTY_NIGHT_MODE                                 (0x00000407)














#define VEHICLE_PROPERTY_HVAC_FAN_SPEED                             (0x00000500)











#define VEHICLE_PROPERTY_HVAC_FAN_DIRECTION                         (0x00000501)




enum vehicle_hvac_fan_direction {
    VEHICLE_HVAC_FAN_DIRECTION_FACE                 = 0x1,
    VEHICLE_HVAC_FAN_DIRECTION_FLOOR                = 0x2,
    VEHICLE_HVAC_FAN_DIRECTION_FACE_AND_FLOOR       = 0x3,
    VEHICLE_HVAC_FAN_DIRECTION_DEFROST              = 0x4,
    VEHICLE_HVAC_FAN_DIRECTION_DEFROST_AND_FLOOR    = 0x5
};









#define VEHICLE_PROPERTY_HVAC_TEMPERATURE_CURRENT                   (0x00000502)










#define VEHICLE_PROPERTY_HVAC_TEMPERATURE_SET                       (0x00000503)









#define VEHICLE_PROPERTY_HVAC_DEFROSTER                             (0x00000504)










#define VEHICLE_PROPERTY_HVAC_AC_ON                                 (0x00000505)









#define VEHICLE_PROPERTY_HVAC_MAX_AC_ON                             (0x00000506)









#define VEHICLE_PROPERTY_HVAC_MAX_DEFROST_ON                        (0x00000507)









#define VEHICLE_PROPERTY_HVAC_RECIRC_ON                             (0x00000508)









#define VEHICLE_PROPERTY_HVAC_DUAL_ON                               (0x00000509)









#define VEHICLE_PROPERTY_HVAC_AUTO_ON                               (0x0000050A)

















#define VEHICLE_PROPERTY_HVAC_SEAT_TEMPERATURE                      (0x0000050B)












#define VEHICLE_PROPERTY_HVAC_SIDE_MIRROR_HEAT                      (0x0000050C)














#define VEHICLE_PROPERTY_HVAC_STEERING_WHEEL_TEMP                   (0x0000050D)













#define VEHICLE_PROPERTY_HVAC_TEMPERATURE_UNITS                     (0x0000050E)










#define VEHICLE_PROPERTY_HVAC_ACTUAL_FAN_SPEED_RPM                  (0x0000050F)
















#define VEHICLE_PROPERTY_HVAC_POWER_ON                              (0x00000510)


















#define VEHICLE_PROPERTY_HVAC_FAN_DIRECTION_AVAILABLE               (0x00000511)









#define VEHICLE_PROPERTY_ENV_OUTSIDE_TEMPERATURE                    (0x00000703)










#define VEHICLE_PROPERTY_ENV_CABIN_TEMPERATURE                      (0x00000704)

























#define VEHICLE_PROPERTY_RADIO_PRESET                               (0x00000801)




enum vehicle_radio_consts {
    
    VEHICLE_RADIO_PRESET_MIN_VALUE = 1,
};
































































#define VEHICLE_PROPERTY_AUDIO_FOCUS                                (0x00000900)

enum vehicle_audio_focus_request {
    VEHICLE_AUDIO_FOCUS_REQUEST_GAIN = 0x1,
    VEHICLE_AUDIO_FOCUS_REQUEST_GAIN_TRANSIENT = 0x2,
    VEHICLE_AUDIO_FOCUS_REQUEST_GAIN_TRANSIENT_MAY_DUCK = 0x3,
    




    VEHICLE_AUDIO_FOCUS_REQUEST_GAIN_TRANSIENT_NO_DUCK  = 0x4,
    VEHICLE_AUDIO_FOCUS_REQUEST_RELEASE = 0x5,
};

enum vehicle_audio_focus_state {
    


    VEHICLE_AUDIO_FOCUS_STATE_GAIN = 0x1,
    


    VEHICLE_AUDIO_FOCUS_STATE_GAIN_TRANSIENT = 0x2,
    



    VEHICLE_AUDIO_FOCUS_STATE_LOSS_TRANSIENT_CAN_DUCK = 0x3,
    



    VEHICLE_AUDIO_FOCUS_STATE_LOSS_TRANSIENT = 0x4,
    


    VEHICLE_AUDIO_FOCUS_STATE_LOSS = 0x5,
    




    VEHICLE_AUDIO_FOCUS_STATE_LOSS_TRANSIENT_EXLCUSIVE = 0x6,
};




enum vehicle_audio_stream_flag {
    VEHICLE_AUDIO_STREAM_STREAM0_FLAG = (0x1<<0),
    VEHICLE_AUDIO_STREAM_STREAM1_FLAG = (0x1<<1),
    VEHICLE_AUDIO_STREAM_STREAM2_FLAG = (0x1<<2),
};





enum vehicle_audio_stream {
    VEHICLE_AUDIO_STREAM0 = 0,
    VEHICLE_AUDIO_STREAM1 = 1,
};




enum vehicle_audio_ext_focus_flag {
    


    VEHICLE_AUDIO_EXT_FOCUS_NONE_FLAG = 0x0,
    


    VEHICLE_AUDIO_EXT_FOCUS_CAR_PERMANENT_FLAG = 0x1,
    


    VEHICLE_AUDIO_EXT_FOCUS_CAR_TRANSIENT_FLAG = 0x2,
    





    VEHICLE_AUDIO_EXT_FOCUS_CAR_PLAY_ONLY_FLAG = 0x4,
    



    VEHICLE_AUDIO_EXT_FOCUS_CAR_MUTE_MEDIA_FLAG = 0x8,
};




enum vehicle_audio_focus_index {
    VEHICLE_AUDIO_FOCUS_INDEX_FOCUS = 0,
    VEHICLE_AUDIO_FOCUS_INDEX_STREAMS = 1,
    VEHICLE_AUDIO_FOCUS_INDEX_EXTERNAL_FOCUS_STATE = 2,
    VEHICLE_AUDIO_FOCUS_INDEX_AUDIO_CONTEXTS = 3,
};




enum vehicle_audio_context_flag {
    
    VEHICLE_AUDIO_CONTEXT_MUSIC_FLAG                      = 0x1,
    
    VEHICLE_AUDIO_CONTEXT_NAVIGATION_FLAG                 = 0x2,
    
    VEHICLE_AUDIO_CONTEXT_VOICE_COMMAND_FLAG              = 0x4,
    
    VEHICLE_AUDIO_CONTEXT_CALL_FLAG                       = 0x8,
    
    VEHICLE_AUDIO_CONTEXT_ALARM_FLAG                      = 0x10,
    


    VEHICLE_AUDIO_CONTEXT_NOTIFICATION_FLAG               = 0x20,
    



    VEHICLE_AUDIO_CONTEXT_UNKNOWN_FLAG                    = 0x40,
    
    VEHICLE_AUDIO_CONTEXT_SAFETY_ALERT_FLAG               = 0x80,
    
    VEHICLE_AUDIO_CONTEXT_CD_ROM_FLAG                     = 0x100,
    
    VEHICLE_AUDIO_CONTEXT_AUX_AUDIO_FLAG                  = 0x200,
    
    VEHICLE_AUDIO_CONTEXT_SYSTEM_SOUND_FLAG               = 0x400,
    
    VEHICLE_AUDIO_CONTEXT_RADIO_FLAG                      = 0x800,
    
    VEHICLE_AUDIO_CONTEXT_EXT_SOURCE_FLAG                 = 0x1000,
};



























#define VEHICLE_PROPERTY_AUDIO_VOLUME                               (0x00000901)






enum vehicle_audio_volume_capability_flag {
    











    VEHICLE_AUDIO_VOLUME_CAPABILITY_PERSISTENT_STORAGE = 0x1,
    



    VEHICLE_AUDIO_VOLUME_CAPABILITY_MASTER_VOLUME_ONLY = 0x2,
};





enum vehicle_audio_volume_state {
    VEHICLE_AUDIO_VOLUME_STATE_OK            = 0,
    



    VEHICLE_AUDIO_VOLUME_STATE_LIMIT_REACHED = 1,
};




enum vehicle_audio_volume_index {
    VEHICLE_AUDIO_VOLUME_INDEX_STREAM = 0,
    VEHICLE_AUDIO_VOLUME_INDEX_VOLUME = 1,
    VEHICLE_AUDIO_VOLUME_INDEX_STATE = 2,
};




























#define VEHICLE_PROPERTY_AUDIO_VOLUME_LIMIT                         (0x00000902)




enum vehicle_audio_volume_limit_index {
    VEHICLE_AUDIO_VOLUME_LIMIT_INDEX_STREAM = 0,
    VEHICLE_AUDIO_VOLUME_LIMIT_INDEX_MAX_VOLUME = 1,
};




















#define VEHICLE_PROPERTY_AUDIO_ROUTING_POLICY                       (0x00000903)




enum vehicle_audio_routing_policy_index {
    VEHICLE_AUDIO_ROUTING_POLICY_INDEX_STREAM = 0,
    VEHICLE_AUDIO_ROUTING_POLICY_INDEX_CONTEXTS = 1,
};














#define VEHICLE_PROPERTY_AUDIO_HW_VARIANT                           (0x00000904)




enum vehicle_audio_hw_variant_config_flag {
    






    VEHICLE_AUDIO_HW_VARIANT_FLAG_INTERNAL_RADIO_FLAG = 0x1,
};



#define VEHICLE_PROPERTY_AUDIO_EXT_ROUTING_SOURCE_RADIO_AM_FM "RADIO_AM_FM"

#define VEHICLE_PROPERTY_AUDIO_EXT_ROUTING_SOURCE_RADIO_AM_FM_HD "RADIO_AM_FM_HD"

#define VEHICLE_PROPERTY_AUDIO_EXT_ROUTING_SOURCE_RADIO_DAB "RADIO_DAB"

#define VEHICLE_PROPERTY_AUDIO_EXT_ROUTING_SOURCE_RADIO_SATELLITE "RADIO_SATELLITE"

#define VEHICLE_PROPERTY_AUDIO_EXT_ROUTING_SOURCE_CD_DVD "CD_DVD"

#define VEHICLE_PROPERTY_AUDIO_EXT_ROUTING_SOURCE_AUX_IN0 "AUX_IN0"

#define VEHICLE_PROPERTY_AUDIO_EXT_ROUTING_SOURCE_AUX_IN1 "AUX_IN1"

#define VEHICLE_PROPERTY_AUDIO_EXT_ROUTING_SOURCE_EXT_NAV_GUIDANCE "EXT_NAV_GUIDANCE"

#define VEHICLE_PROPERTY_AUDIO_EXT_ROUTING_SOURCE_EXT_VOICE_COMMAND "EXT_VOICE_COMMAND"

#define VEHICLE_PROPERTY_AUDIO_EXT_ROUTING_SOURCE_EXT_VOICE_CALL "EXT_VOICE_CALL"

#define VEHICLE_PROPERTY_AUDIO_EXT_ROUTING_SOURCE_EXT_SAFETY_ALERT "EXT_SAFETY_ALERT"








































#define VEHICLE_PROPERTY_AUDIO_EXT_ROUTING_HINT                     (0x00000905)






















#define VEHICLE_PROPERTY_AP_POWER_STATE                             (0x00000A00)

enum vehicle_ap_power_state_config_flag {
    



    VEHICLE_AP_POWER_STATE_CONFIG_ENABLE_DEEP_SLEEP_FLAG = 0x1,

    



    VEHICLE_AP_POWER_STATE_CONFIG_SUPPORT_TIMER_POWER_ON_FLAG = 0x2,
};

enum vehicle_ap_power_state {
    
    VEHICLE_AP_POWER_STATE_OFF = 0,
    
    VEHICLE_AP_POWER_STATE_DEEP_SLEEP = 1,
    
    VEHICLE_AP_POWER_STATE_ON_DISP_OFF = 2,
    
    VEHICLE_AP_POWER_STATE_ON_FULL = 3,
    







    VEHICLE_AP_POWER_STATE_SHUTDOWN_PREPARE = 4,
};

enum vehicle_ap_power_state_shutdown_param {
    
    VEHICLE_AP_POWER_SHUTDOWN_PARAM_SHUTDOWN_IMMEDIATELY = 1,
    
    VEHICLE_AP_POWER_SHUTDOWN_PARAM_CAN_SLEEP = 2,
    
    VEHICLE_AP_POWER_SHUTDOWN_PARAM_SHUTDOWN_ONLY = 3,
};

enum vehicle_ap_power_set_state {
    


    VEHICLE_AP_POWER_SET_BOOT_COMPLETE = 0x1,
    



    VEHICLE_AP_POWER_SET_DEEP_SLEEP_ENTRY = 0x2,
    



    VEHICLE_AP_POWER_SET_DEEP_SLEEP_EXIT = 0x3,
    




    VEHICLE_AP_POWER_SET_SHUTDOWN_POSTPONE = 0x4,
    













    VEHICLE_AP_POWER_SET_SHUTDOWN_START = 0x5,
    



    VEHICLE_AP_POWER_SET_DISPLAY_OFF = 0x6,
    




    VEHICLE_AP_POWER_SET_DISPLAY_ON = 0x7,
};














#define VEHICLE_PROPERTY_DISPLAY_BRIGHTNESS                         (0x00000A01)





enum vehicle_ap_power_state_index {
    VEHICLE_AP_POWER_STATE_INDEX_STATE = 0,
    VEHICLE_AP_POWER_STATE_INDEX_ADDITIONAL = 1,
};














#define VEHICLE_PROPERTY_AP_POWER_BOOTUP_REASON                     (0x00000A02)




enum vehicle_ap_power_bootup_reason {
    


    VEHICLE_AP_POWER_BOOTUP_REASON_USER_POWER_ON = 0,
    


    VEHICLE_AP_POWER_BOOTUP_REASON_USER_UNLOCK   = 1,
    



    VEHICLE_AP_POWER_BOOTUP_REASON_TIMER         = 2,
};
















#define VEHICLE_PROPERTY_HW_KEY_INPUT                               (0x00000A10)

enum vehicle_hw_key_input_action {
    
    VEHICLE_HW_KEY_INPUT_ACTION_DOWN = 0,
    
    VEHICLE_HW_KEY_INPUT_ACTION_UP = 1,
};

enum vehicle_display {
    
    VEHICLE_DISPLAY_MAIN               = 0,
    VEHICLE_DISPLAY_INSTRUMENT_CLUSTER = 1,
};






























#define VEHICLE_PROPERTY_INSTRUMENT_CLUSTER_INFO                    (0x00000A20)




enum vehicle_instument_cluster_type {
    
    VEHICLE_INSTRUMENT_CLUSTER_TYPE_NONE = 0,
    



    VEHICLE_INSTRUMENT_CLUSTER_TYPE_HAL_INTERFACE = 1,
    


    VEHICLE_INSTRUMENT_CLUSTER_TYPE_EXTERNAL_DISPLAY = 2,
};











#define VEHICLE_PROPERTY_UNIX_TIME                                  (0x00000A30)












#define VEHICLE_PROPERTY_CURRENT_TIME_IN_SECONDS                    (0x00000A31)


































#define VEHICLE_PROPERTY_DOOR_POS                                   (0x00000B00)










#define VEHICLE_PROPERTY_DOOR_MOVE                                  (0x00000B01)













#define VEHICLE_PROPERTY_DOOR_LOCK                                  (0x00000B02)













#define VEHICLE_PROPERTY_MIRROR_Z_POS                               (0x00000B40)












#define VEHICLE_PROPERTY_MIRROR_Z_MOVE                              (0x00000B41)












#define VEHICLE_PROPERTY_MIRROR_Y_POS                               (0x00000B42)












#define VEHICLE_PROPERTY_MIRROR_Y_MOVE                              (0x00000B43)











#define VEHICLE_PROPERTY_MIRROR_LOCK                                (0x00000B44)











#define VEHICLE_PROPERTY_MIRROR_FOLD                                (0x00000B45)



















#define VEHICLE_PROPERTY_SEAT_MEMORY_SELECT                         (0x00000B80)














#define VEHICLE_PROPERTY_SEAT_MEMORY_SET                            (0x00000B81)















#define VEHICLE_PROPERTY_SEAT_BELT_BUCKLED                          (0x00000B82)














#define VEHICLE_PROPERTY_SEAT_BELT_HEIGHT_POS                       (0x00000B83)










#define VEHICLE_PROPERTY_SEAT_BELT_HEIGHT_MOVE                      (0x00000B84)














#define VEHICLE_PROPERTY_SEAT_FORE_AFT_POS                          (0x00000B85)












#define VEHICLE_PROPERTY_SEAT_FORE_AFT_MOVE                         (0x00000B86)














#define VEHICLE_PROPERTY_SEAT_BACKREST_ANGLE_1_POS                  (0x00000B87)












#define VEHICLE_PROPERTY_SEAT_BACKREST_ANGLE_1_MOVE                 (0x00000B88)














#define VEHICLE_PROPERTY_SEAT_BACKREST_ANGLE_2_POS                  (0x00000B89)












#define VEHICLE_PROPERTY_SEAT_BACKREST_ANGLE_2_MOVE                 (0x00000B8A)














#define VEHICLE_PROPERTY_SEAT_HEIGHT_POS                            (0x00000B8B)












#define VEHICLE_PROPERTY_SEAT_HEIGHT_MOVE                           (0x00000B8C)














#define VEHICLE_PROPERTY_SEAT_DEPTH_POS                             (0x00000B8D)












#define VEHICLE_PROPERTY_SEAT_DEPTH_MOVE                            (0x00000B8E)














#define VEHICLE_PROPERTY_SEAT_TILT_POS                              (0x00000B8F)












#define VEHICLE_PROPERTY_SEAT_TILT_MOVE                             (0x00000B90)














#define VEHICLE_PROPERTY_SEAT_LUMBAR_FORE_AFT_POS                   (0x00000B91)












#define VEHICLE_PROPERTY_SEAT_LUMBAR_FORE_AFT_MOVE                  (0x00000B92)














#define VEHICLE_PROPERTY_SEAT_LUMBAR_SIDE_SUPPORT_POS               (0x00000B93)












#define VEHICLE_PROPERTY_SEAT_LUMBAR_SIDE_SUPPORT_MOVE              (0x00000B94)














#define VEHICLE_PROPERTY_SEAT_HEADREST_HEIGHT_POS                   (0x00000B95)












#define VEHICLE_PROPERTY_SEAT_HEADREST_HEIGHT_MOVE                  (0x00000B96)














#define VEHICLE_PROPERTY_SEAT_HEADREST_ANGLE_POS                    (0x00000B97)












#define VEHICLE_PROPERTY_SEAT_HEADREST_ANGLE_MOVE                   (0x00000B98)














#define VEHICLE_PROPERTY_SEAT_HEADREST_FORE_AFT_POS                 (0x00000B99)










#define VEHICLE_PROPERTY_SEAT_HEADREST_FORE_AFT_MOVE                (0x00000B9A)














#define VEHICLE_PROPERTY_WINDOW_POS                                 (0x00000BC0)













#define VEHICLE_PROPERTY_WINDOW_MOVE                                (0x00000BC1)














#define VEHICLE_PROPERTY_WINDOW_VENT_POS                            (0x00000BC2)














#define VEHICLE_PROPERTY_WINDOW_VENT_MOVE                           (0x00000BC3)











#define VEHICLE_PROPERTY_WINDOW_LOCK                                (0x00000BC4)












#define VEHICLE_PROPERTY_CUSTOM_START                               (0x70000000)

#define VEHICLE_PROPERTY_CUSTOM_END                                 (0x73ffffff)






#define VEHICLE_PROPERTY_INTERNAL_START                             (0x74000000)



#define VEHICLE_PROPERTY_INTERNAL_END                               (0x74ffffff)




enum vehicle_value_type {
    VEHICLE_VALUE_TYPE_SHOUD_NOT_USE            = 0x00, 
    VEHICLE_VALUE_TYPE_STRING                   = 0x01,
    VEHICLE_VALUE_TYPE_BYTES                    = 0x02,
    VEHICLE_VALUE_TYPE_BOOLEAN                  = 0x03,
    VEHICLE_VALUE_TYPE_ZONED_BOOLEAN            = 0x04,
    VEHICLE_VALUE_TYPE_INT64                    = 0x05,
    VEHICLE_VALUE_TYPE_FLOAT                    = 0x10,
    VEHICLE_VALUE_TYPE_FLOAT_VEC2               = 0x11,
    VEHICLE_VALUE_TYPE_FLOAT_VEC3               = 0x12,
    VEHICLE_VALUE_TYPE_FLOAT_VEC4               = 0x13,
    VEHICLE_VALUE_TYPE_INT32                    = 0x20,
    VEHICLE_VALUE_TYPE_INT32_VEC2               = 0x21,
    VEHICLE_VALUE_TYPE_INT32_VEC3               = 0x22,
    VEHICLE_VALUE_TYPE_INT32_VEC4               = 0x23,
    VEHICLE_VALUE_TYPE_ZONED_FLOAT              = 0x30,
    VEHICLE_VALUE_TYPE_ZONED_FLOAT_VEC2         = 0x31,
    VEHICLE_VALUE_TYPE_ZONED_FLOAT_VEC3         = 0x32,
    VEHICLE_VALUE_TYPE_ZONED_FLOAT_VEC4         = 0x33,
    VEHICLE_VALUE_TYPE_ZONED_INT32              = 0x40,
    VEHICLE_VALUE_TYPE_ZONED_INT32_VEC2         = 0x41,
    VEHICLE_VALUE_TYPE_ZONED_INT32_VEC3         = 0x42,
    VEHICLE_VALUE_TYPE_ZONED_INT32_VEC4         = 0x43,
};




enum vehicle_unit_type {
    VEHICLE_UNIT_TYPE_SHOULD_NOT_USE        = 0x00000000,
    
    VEHICLE_UNIT_TYPE_METER_PER_SEC         = 0x00000001,
    VEHICLE_UNIT_TYPE_RPM                   = 0x00000002,
    VEHICLE_UNIT_TYPE_HZ                    = 0x00000003,
    
    VEHICLE_UNIT_TYPE_PERCENTILE            = 0x00000010,
    
    VEHICLE_UNIT_TYPE_MILLIMETER            = 0x00000020,
    VEHICLE_UNIT_TYPE_METER                 = 0x00000021,
    VEHICLE_UNIT_TYPE_KILOMETER             = 0x00000023,
    
    VEHICLE_UNIT_TYPE_CELSIUS               = 0x00000030,
    VEHICLE_UNIT_TYPE_FAHRENHEIT            = 0x00000031,
    VEHICLE_UNIT_TYPE_KELVIN                = 0x00000032,
    
    VEHICLE_UNIT_TYPE_MILLILITER            = 0x00000040,
    
    VEHICLE_UNIT_TYPE_NANO_SECS             = 0x00000050,
    VEHICLE_UNIT_TYPE_SECS                  = 0x00000053,
    VEHICLE_UNIT_TYPE_YEAR                  = 0x00000059,
};




enum vehicle_prop_change_mode {
    



    VEHICLE_PROP_CHANGE_MODE_STATIC         = 0x00,
    







    VEHICLE_PROP_CHANGE_MODE_ON_CHANGE      = 0x01,
    



    VEHICLE_PROP_CHANGE_MODE_CONTINUOUS     = 0x02,
    


    VEHICLE_PROP_CHANGE_MODE_POLL           = 0x03,
    






    VEHICLE_PROP_CHANGE_MODE_ON_SET         = 0x04,
};







enum vehicle_prop_access {
    VEHICLE_PROP_ACCESS_READ  = 0x01,
    VEHICLE_PROP_ACCESS_WRITE = 0x02,
    VEHICLE_PROP_ACCESS_READ_WRITE = 0x03
};








enum vehicle_permission_model {
    



    VEHICLE_PERMISSION_NO_RESTRICTION = 0,
    
    VEHICLE_PERMISSION_OEM_ONLY = 0x1,
    
    VEHICLE_PERMISSION_SYSTEM_APP_ONLY = 0x2,
    
    VEHICLE_PERMISSION_OEM_OR_SYSTEM_APP = 0x3
};











#define VEHICLE_INT_OUT_OF_RANGE_MAX (INT32_MAX)
#define VEHICLE_INT_OUT_OF_RANGE_MIN (INT32_MIN)
#define VEHICLE_INT_OUT_OF_RANGE_OFF (INT32_MIN + 1)

#define VEHICLE_FLOAT_OUT_OF_RANGE_MAX (INFINITY)
#define VEHICLE_FLOAT_OUT_OF_RANGE_MIN (-INFINITY)
#define VEHICLE_FLOAT_OUT_OF_RANGE_OFF (NAN)






enum vehicle_driving_status {
    VEHICLE_DRIVING_STATUS_UNRESTRICTED      = 0x00,
    VEHICLE_DRIVING_STATUS_NO_VIDEO          = 0x01,
    VEHICLE_DRIVING_STATUS_NO_KEYBOARD_INPUT = 0x02,
    VEHICLE_DRIVING_STATUS_NO_VOICE_INPUT    = 0x04,
    VEHICLE_DRIVING_STATUS_NO_CONFIG         = 0x08,
    VEHICLE_DRIVING_STATUS_LIMIT_MESSAGE_LEN = 0x10
};




enum vehicle_gear {
    
    VEHICLE_GEAR_NEUTRAL    = 0x0001,
    VEHICLE_GEAR_REVERSE    = 0x0002,

    
    VEHICLE_GEAR_PARK       = 0x0004,
    VEHICLE_GEAR_DRIVE      = 0x0008,
    VEHICLE_GEAR_LOW        = 0x0010,

    
    
    VEHICLE_GEAR_1          = 0x0010,
    VEHICLE_GEAR_2          = 0x0020,
    VEHICLE_GEAR_3          = 0x0040,
    VEHICLE_GEAR_4          = 0x0080,
    VEHICLE_GEAR_5          = 0x0100,
    VEHICLE_GEAR_6          = 0x0200,
    VEHICLE_GEAR_7          = 0x0400,
    VEHICLE_GEAR_8          = 0x0800,
    VEHICLE_GEAR_9          = 0x1000
};








enum vehicle_zone {
    VEHICLE_ZONE_ROW_1_LEFT    = 0x00000001,
    VEHICLE_ZONE_ROW_1_CENTER  = 0x00000002,
    VEHICLE_ZONE_ROW_1_RIGHT   = 0x00000004,
    VEHICLE_ZONE_ROW_1_ALL     = 0x00000008,
    VEHICLE_ZONE_ROW_2_LEFT    = 0x00000010,
    VEHICLE_ZONE_ROW_2_CENTER  = 0x00000020,
    VEHICLE_ZONE_ROW_2_RIGHT   = 0x00000040,
    VEHICLE_ZONE_ROW_2_ALL     = 0x00000080,
    VEHICLE_ZONE_ROW_3_LEFT    = 0x00000100,
    VEHICLE_ZONE_ROW_3_CENTER  = 0x00000200,
    VEHICLE_ZONE_ROW_3_RIGHT   = 0x00000400,
    VEHICLE_ZONE_ROW_3_ALL     = 0x00000800,
    VEHICLE_ZONE_ROW_4_LEFT    = 0x00001000,
    VEHICLE_ZONE_ROW_4_CENTER  = 0x00002000,
    VEHICLE_ZONE_ROW_4_RIGHT   = 0x00004000,
    VEHICLE_ZONE_ROW_4_ALL     = 0x00008000,
    VEHICLE_ZONE_ALL           = 0x80000000,
};




enum vehicle_seat {
    VEHICLE_SEAT_ROW_1_LEFT   = 0x0001,
    VEHICLE_SEAT_ROW_1_CENTER = 0x0002,
    VEHICLE_SEAT_ROW_1_RIGHT  = 0x0004,
    VEHICLE_SEAT_ROW_2_LEFT   = 0x0010,
    VEHICLE_SEAT_ROW_2_CENTER = 0x0020,
    VEHICLE_SEAT_ROW_2_RIGHT  = 0x0040,
    VEHICLE_SEAT_ROW_3_LEFT   = 0x0100,
    VEHICLE_SEAT_ROW_3_CENTER = 0x0200,
    VEHICLE_SEAT_ROW_3_RIGHT  = 0x0400
};




enum vehicle_window {
    VEHICLE_WINDOW_FRONT_WINDSHIELD = 0x0001,
    VEHICLE_WINDOW_REAR_WINDSHIELD  = 0x0002,
    VEHICLE_WINDOW_ROOF_TOP         = 0x0004,
    VEHICLE_WINDOW_ROW_1_LEFT       = 0x0010,
    VEHICLE_WINDOW_ROW_1_RIGHT      = 0x0020,
    VEHICLE_WINDOW_ROW_2_LEFT       = 0x0100,
    VEHICLE_WINDOW_ROW_2_RIGHT      = 0x0200,
    VEHICLE_WINDOW_ROW_3_LEFT       = 0x1000,
    VEHICLE_WINDOW_ROW_3_RIGHT      = 0x2000,
};

enum vehicle_door {
    VEHICLE_DOOR_ROW_1_LEFT    = 0x00000001,
    VEHICLE_DOOR_ROW_1_RIGHT   = 0x00000004,
    VEHICLE_DOOR_ROW_2_LEFT    = 0x00000010,
    VEHICLE_DOOR_ROW_2_RIGHT   = 0x00000040,
    VEHICLE_DOOR_ROW_3_LEFT    = 0x00000100,
    VEHICLE_DOOR_ROW_3_RIGHT   = 0x00000400,
    VEHICLE_DOOR_HOOD          = 0x10000000,
    VEHICLE_DOOR_REAR          = 0x20000000,
};

enum vehicle_mirror {
    VEHICLE_MIRROR_DRIVER_LEFT   = 0x00000001,
    VEHICLE_MIRROR_DRIVER_RIGHT  = 0x00000002,
    VEHICLE_MIRROR_DRIVER_CENTER = 0x00000004,
};

enum vehicle_turn_signal {
    VEHICLE_SIGNAL_NONE         = 0x00,
    VEHICLE_SIGNAL_RIGHT        = 0x01,
    VEHICLE_SIGNAL_LEFT         = 0x02,
    VEHICLE_SIGNAL_EMERGENCY    = 0x04
};

enum vehicle_zone_type {
    VEHICLE_ZONE_TYPE_NONE      = 0x00,
    VEHICLE_ZONE_TYPE_ZONE    = 0x01,
    VEHICLE_ZONE_TYPE_SEAT      = 0x02,
    VEHICLE_ZONE_TYPE_DOOR      = 0x04,
    VEHICLE_ZONE_TYPE_WINDOW    = 0x10,
    VEHICLE_ZONE_TYPE_MIRROR    = 0x20,
};




enum vehicle_boolean {
    VEHICLE_FALSE = 0x00,
    VEHICLE_TRUE  = 0x01
};

typedef int32_t vehicle_boolean_t;







typedef struct vehicle_str {
    uint8_t* data;
    int32_t len;
} vehicle_str_t;





typedef vehicle_str_t vehicle_bytes_t;

typedef struct vehicle_prop_config {
    int32_t prop;

    



    int32_t access;

    



    int32_t change_mode;

    



    int32_t value_type;

    


    int32_t permission_model;

    



    union {
        


        int32_t vehicle_zone_flags;
        
        int32_t vehicle_seat_flags;
        
        int32_t vehicle_window_flags;
    };

    


    union {
        


        int32_t config_flags;
        



        int32_t vehicle_radio_num_presets;
        int32_t config_array[4];
    };

    




    vehicle_str_t config_string;

    



    union {
        float float_min_value;
        int32_t int32_min_value;
        int64_t int64_min_value;
    };

    



    union {
        float float_max_value;
        int32_t int32_max_value;
        int64_t int64_max_value;
    };

    









    union {
        float* float_min_values;
        int32_t* int32_min_values;
        int64_t* int64_min_values;
    };

    




    union {
        float* float_max_values;
        int32_t* int32_max_values;
        int64_t* int64_max_values;
    };

    


    float min_sample_rate;
    


    float max_sample_rate;
    



    void* hal_data;
} vehicle_prop_config_t;








typedef struct vehicle_hvac {
    









    union {
        int32_t fan_speed;
        int32_t fan_direction;
        vehicle_boolean_t ac_on;
        vehicle_boolean_t max_ac_on;
        vehicle_boolean_t max_defrost_on;
        vehicle_boolean_t recirc_on;
        vehicle_boolean_t dual_on;
        vehicle_boolean_t auto_on;
        vehicle_boolean_t power_on;

        float temperature_current;
        float temperature_set;

        vehicle_boolean_t defrost_on;
    };
} vehicle_hvac_t;















typedef union vehicle_value {
    
    int32_t int32_array[4];
    float float_array[4];

    
    
    int32_t int32_value;
    int64_t int64_value;
    float float_value;
    vehicle_str_t str_value;
    vehicle_bytes_t bytes_value;
    vehicle_boolean_t boolean_value;

    
    vehicle_str_t info_vin;
    vehicle_str_t info_make;
    vehicle_str_t info_model;
    int32_t info_model_year;

    
    float info_fuel_capacity;

    float vehicle_speed;
    float odometer;

    

    
    
    
    float engine_coolant_temperature;
    
    
    
    float engine_oil_temperature;
    float engine_rpm;

    
    
    int32_t gear_selection;
    
    int32_t gear_current_gear;
    
    int32_t parking_brake;
    
    
    
    
    int32_t is_fuel_level_low;
    
    int32_t driving_status;
    int32_t night_mode;
    
    int32_t turn_signals;
    
    

    
    vehicle_hvac_t hvac;

    float outside_temperature;
    float cabin_temperature;

} vehicle_value_t;






typedef struct vehicle_prop_value {
    
    int32_t prop;

    


    int32_t value_type;

    
    int64_t timestamp;

    


    union {
        int32_t zone;
        int32_t seat;
        int32_t window;
    };

    vehicle_value_t value;
} vehicle_prop_value_t;










typedef int (*vehicle_event_callback_fn)(const vehicle_prop_value_t *event_data);





enum vehicle_property_operation {
    
    VEHICLE_OPERATION_GENERIC = 0,
    
    VEHICLE_OPERATION_SET = 1,
    
    VEHICLE_OPERATION_GET = 2,
    
    VEHICLE_OPERATION_SUBSCRIBE = 3,
};











typedef int (*vehicle_error_callback_fn)(int32_t error_code, int32_t property, int32_t operation);








typedef struct vehicle_module {
    struct hw_module_t common;
} vehicle_module_t;


typedef struct vehicle_hw_device {
    struct hw_device_t common;

    



    int (*init)(struct vehicle_hw_device* device,
                vehicle_event_callback_fn event_fn, vehicle_error_callback_fn err_fn);
    





    int (*release)(struct vehicle_hw_device* device);

    






    vehicle_prop_config_t const *(*list_properties)(struct vehicle_hw_device* device,
            int* num_properties);

    














    int (*get)(struct vehicle_hw_device* device, vehicle_prop_value_t *data);

    









    void (*release_memory_from_get)(struct vehicle_hw_device* device, vehicle_prop_value_t *data);

    










    int (*set)(struct vehicle_hw_device* device, const vehicle_prop_value_t *data);

    














    int (*subscribe)(struct vehicle_hw_device* device, int32_t prop, float sample_rate,
            int32_t zones);

    
    int (*unsubscribe)(struct vehicle_hw_device* device, int32_t prop);

    














    int (*dump)(struct vehicle_hw_device* device, int fd);

} vehicle_hw_device_t;

__END_DECLS

#endif  
