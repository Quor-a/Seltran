















#ifndef SYSTEM_CORE_INCLUDE_ANDROID_CAMERA_H
#define SYSTEM_CORE_INCLUDE_ANDROID_CAMERA_H

#include <stdint.h>
#include <sys/cdefs.h>
#include <sys/types.h>
#include <cutils/native_handle.h>
#include <hardware/hardware.h>
#include <hardware/gralloc.h>

__BEGIN_DECLS
































enum {
    CAMERA_FRAME_CALLBACK_FLAG_ENABLE_MASK = 0x01,
    CAMERA_FRAME_CALLBACK_FLAG_ONE_SHOT_MASK = 0x02,
    CAMERA_FRAME_CALLBACK_FLAG_COPY_OUT_MASK = 0x04,
    
    CAMERA_FRAME_CALLBACK_FLAG_NOOP = 0x00,
    CAMERA_FRAME_CALLBACK_FLAG_CAMCORDER = 0x01,
    CAMERA_FRAME_CALLBACK_FLAG_CAMERA = 0x05,
    CAMERA_FRAME_CALLBACK_FLAG_BARCODE_SCANNER = 0x07
};


enum {
    CAMERA_MSG_ERROR = 0x0001,            
    CAMERA_MSG_SHUTTER = 0x0002,          
    CAMERA_MSG_FOCUS = 0x0004,            
    CAMERA_MSG_ZOOM = 0x0008,             
    CAMERA_MSG_PREVIEW_FRAME = 0x0010,    
    CAMERA_MSG_VIDEO_FRAME = 0x0020,      
    CAMERA_MSG_POSTVIEW_FRAME = 0x0040,   
    CAMERA_MSG_RAW_IMAGE = 0x0080,        
    CAMERA_MSG_COMPRESSED_IMAGE = 0x0100, 
    CAMERA_MSG_RAW_IMAGE_NOTIFY = 0x0200, 
    
    
    
    
    CAMERA_MSG_PREVIEW_METADATA = 0x0400, 
    
    
    CAMERA_MSG_FOCUS_MOVE = 0x0800,       
    CAMERA_MSG_VENDOR_START = 0x1000,
    CAMERA_MSG_STATS_DATA = CAMERA_MSG_VENDOR_START,
    CAMERA_MSG_META_DATA = 0x2000,
    CAMERA_MSG_VENDOR_END = 0x8000,
    CAMERA_MSG_ALL_MSGS = 0xFFFF
};


enum {
    CAMERA_META_DATA_ASD = 0x001,    
    CAMERA_META_DATA_FD = 0x002,     
    CAMERA_META_DATA_HDR = 0x003,    
};


enum {
    CAMERA_CMD_START_SMOOTH_ZOOM = 1,
    CAMERA_CMD_STOP_SMOOTH_ZOOM = 2,

    














    CAMERA_CMD_SET_DISPLAY_ORIENTATION = 3,

    



    CAMERA_CMD_ENABLE_SHUTTER_SOUND = 4,

    
    CAMERA_CMD_PLAY_RECORDING_SOUND = 5,

    

















    CAMERA_CMD_START_FACE_DETECTION = 6,

    


    CAMERA_CMD_STOP_FACE_DETECTION = 7,

    



    CAMERA_CMD_ENABLE_FOCUS_MOVE_MSG = 8,

    








    CAMERA_CMD_PING = 9,

    








    CAMERA_CMD_SET_VIDEO_BUFFER_COUNT = 10,

    













#ifndef CAMERA_VENDOR_L_COMPAT
    CAMERA_CMD_SET_VIDEO_FORMAT = 11,

    CAMERA_CMD_VENDOR_START = 20,
    






    CAMERA_CMD_HISTOGRAM_ON = CAMERA_CMD_VENDOR_START,
    CAMERA_CMD_HISTOGRAM_OFF = CAMERA_CMD_VENDOR_START + 1,
    CAMERA_CMD_HISTOGRAM_SEND_DATA  = CAMERA_CMD_VENDOR_START + 2,
    CAMERA_CMD_LONGSHOT_ON = CAMERA_CMD_VENDOR_START + 3,
    CAMERA_CMD_LONGSHOT_OFF = CAMERA_CMD_VENDOR_START + 4,
    CAMERA_CMD_STOP_LONGSHOT = CAMERA_CMD_VENDOR_START + 5,
    CAMERA_CMD_METADATA_ON = CAMERA_CMD_VENDOR_START + 6,
    CAMERA_CMD_METADATA_OFF = CAMERA_CMD_VENDOR_START + 7,
    CAMERA_CMD_VENDOR_END = 200,
#else
    


    CAMERA_CMD_HISTOGRAM_ON = 11,
    CAMERA_CMD_HISTOGRAM_OFF = 12,
    CAMERA_CMD_HISTOGRAM_SEND_DATA = 13,
    CAMERA_CMD_LONGSHOT_ON = 14,
    CAMERA_CMD_LONGSHOT_OFF = 15,
    CAMERA_CMD_STOP_LONGSHOT = 16,
    CAMERA_CMD_METADATA_ON = 100,
    CAMERA_CMD_METADATA_OFF = 101,
    CAMERA_CMD_SET_VIDEO_FORMAT = 102,
#endif
};


enum {
    CAMERA_ERROR_UNKNOWN = 1,
    






    CAMERA_ERROR_RELEASED = 2,
    CAMERA_ERROR_SERVER_DIED = 100
};

enum {
    
    CAMERA_FACING_BACK = 0,
    
    CAMERA_FACING_FRONT = 1,
    



    CAMERA_FACING_EXTERNAL = 2
};

enum {
    
    CAMERA_FACE_DETECTION_HW = 0,
    



    CAMERA_FACE_DETECTION_SW = 1
};




typedef struct camera_face {
    









    int32_t rect[4];

    




    int32_t score;

    




    int32_t id;

    



    int32_t left_eye[2];

    



    int32_t right_eye[2];

    



    int32_t mouth[2];
    int32_t smile_degree;
    int32_t smile_score;
    int32_t blink_detected;
    int32_t face_recognised;
    int32_t gaze_angle;
    int32_t updown_dir;
    int32_t leftright_dir;
    int32_t roll_dir;
    int32_t left_right_gaze;
    int32_t top_bottom_gaze;
    int32_t leye_blink;
    int32_t reye_blink;

} camera_face_t;




typedef enum {
    
    CAMERA_FRAME_DATA_BUF = 0x000,
    
    CAMERA_FRAME_DATA_FD = 0x100
} camera_frame_data_type_t;




typedef struct camera_frame_metadata {
    


    int32_t number_of_faces;

    


    camera_face_t *faces;
} camera_frame_metadata_t;

__END_DECLS

#endif 
