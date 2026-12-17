















#ifndef ANDROID_TV_INPUT_INTERFACE_H
#define ANDROID_TV_INPUT_INTERFACE_H

#include <stdint.h>
#include <sys/cdefs.h>
#include <sys/types.h>

#include <hardware/hardware.h>
#include <system/audio.h>
#include <cutils/native_handle.h>

__BEGIN_DECLS












#define TV_INPUT_MODULE_API_VERSION_0_1  HARDWARE_MODULE_API_VERSION(0, 1)

#define TV_INPUT_DEVICE_API_VERSION_0_1  HARDWARE_DEVICE_API_VERSION(0, 1)




#define TV_INPUT_HARDWARE_MODULE_ID "tv_input"

#define TV_INPUT_DEFAULT_DEVICE "default"








typedef struct tv_input_module {
    struct hw_module_t common;
} tv_input_module_t;



enum {
    
    TV_INPUT_TYPE_OTHER_HARDWARE = 1,
    
    TV_INPUT_TYPE_TUNER = 2,
    TV_INPUT_TYPE_COMPOSITE = 3,
    TV_INPUT_TYPE_SVIDEO = 4,
    TV_INPUT_TYPE_SCART = 5,
    TV_INPUT_TYPE_COMPONENT = 6,
    TV_INPUT_TYPE_VGA = 7,
    TV_INPUT_TYPE_DVI = 8,
    
    TV_INPUT_TYPE_HDMI = 9,
    TV_INPUT_TYPE_DISPLAY_PORT = 10,
};
typedef uint32_t tv_input_type_t;

typedef struct tv_input_device_info {
    
    int device_id;

    
    tv_input_type_t type;

    union {
        struct {
            
            uint32_t port_id;
        } hdmi;

        

        int32_t type_info_reserved[16];
    };

    

    




    audio_devices_t audio_type;
    const char* audio_address;

    int32_t reserved[16];
} tv_input_device_info_t;


enum {
    





















    TV_INPUT_EVENT_DEVICE_AVAILABLE = 1,
    












    TV_INPUT_EVENT_DEVICE_UNAVAILABLE = 2,
    
















    TV_INPUT_EVENT_STREAM_CONFIGURATIONS_CHANGED = 3,
    






    TV_INPUT_EVENT_CAPTURE_SUCCEEDED = 4,
    







    TV_INPUT_EVENT_CAPTURE_FAILED = 5,
};
typedef uint32_t tv_input_event_type_t;

typedef struct tv_input_capture_result {
    
    int device_id;

    
    int stream_id;

    
    uint32_t seq;

    




    buffer_handle_t buffer;

    



    int error_code;
} tv_input_capture_result_t;

typedef struct tv_input_event {
    tv_input_event_type_t type;

    union {
        





        tv_input_device_info_t device_info;
        



        tv_input_capture_result_t capture_result;
    };
} tv_input_event_t;

typedef struct tv_input_callback_ops {
    







    void (*notify)(struct tv_input_device* dev,
            tv_input_event_t* event, void* data);
} tv_input_callback_ops_t;

enum {
    TV_STREAM_TYPE_INDEPENDENT_VIDEO_SOURCE = 1,
    TV_STREAM_TYPE_BUFFER_PRODUCER = 2,
};
typedef uint32_t tv_stream_type_t;

typedef struct tv_stream_config {
    



    int stream_id;

    
    tv_stream_type_t type;

    
    uint32_t max_video_width;
    uint32_t max_video_height;
} tv_stream_config_t;

typedef struct buffer_producer_stream {
    




    uint32_t width;
    uint32_t height;

    
    uint32_t usage;

    
    uint32_t format;
} buffer_producer_stream_t;

typedef struct tv_stream {
    
    int stream_id;

    
    tv_stream_type_t type;

    
    union {
        
        native_handle_t* sideband_stream_source_handle;

        
        buffer_producer_stream_t buffer_producer;
    };
} tv_stream_t;





typedef struct tv_input_device {
    struct hw_device_t common;

    













    int (*initialize)(struct tv_input_device* dev,
            const tv_input_callback_ops_t* callback, void* data);

    










    int (*get_stream_configurations)(const struct tv_input_device* dev,
            int device_id, int* num_configurations,
            const tv_stream_config_t** configs);

    










    int (*open_stream)(struct tv_input_device* dev, int device_id,
            tv_stream_t* stream);

    








    int (*close_stream)(struct tv_input_device* dev, int device_id,
            int stream_id);

    



















    int (*request_capture)(struct tv_input_device* dev, int device_id,
            int stream_id, buffer_handle_t buffer, uint32_t seq);

    








    int (*cancel_capture)(struct tv_input_device* dev, int device_id,
            int stream_id, uint32_t seq);

    void* reserved[16];
} tv_input_device_t;

__END_DECLS

#endif  
