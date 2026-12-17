















#ifndef ANDROID_INCLUDE_CAMERA2_H
#define ANDROID_INCLUDE_CAMERA2_H

#include "camera_common.h"
#include "system/camera_metadata.h"



































__BEGIN_DECLS

struct camera2_device;













typedef struct camera2_stream_ops {
    






    int (*dequeue_buffer)(const struct camera2_stream_ops* w,
            buffer_handle_t** buffer);

    











    int (*enqueue_buffer)(const struct camera2_stream_ops* w,
            int64_t timestamp,
            buffer_handle_t* buffer);
    


    int (*cancel_buffer)(const struct camera2_stream_ops* w,
            buffer_handle_t* buffer);
    



    int (*set_crop)(const struct camera2_stream_ops *w,
            int left, int top, int right, int bottom);

} camera2_stream_ops_t;













enum {
    CAMERA2_HAL_PIXEL_FORMAT_OPAQUE = HAL_PIXEL_FORMAT_IMPLEMENTATION_DEFINED,
    CAMERA2_HAL_PIXEL_FORMAT_ZSL = -1
};

















typedef struct camera2_jpeg_blob {
    uint16_t jpeg_blob_id;
    uint32_t jpeg_size;
} camera2_jpeg_blob_t;

enum {
    CAMERA2_JPEG_BLOB_ID = 0x00FF
};






typedef struct camera2_stream_in_ops {
    





    int (*acquire_buffer)(const struct camera2_stream_in_ops *w,
            buffer_handle_t** buffer);
    


    int (*release_buffer)(const struct camera2_stream_in_ops *w,
            buffer_handle_t* buffer);

} camera2_stream_in_ops_t;








enum {
    CAMERA2_REQUEST_QUEUE_IS_BOTTOMLESS = -1
};

































typedef struct camera2_request_queue_src_ops {
    






    int (*request_count)(const struct camera2_request_queue_src_ops *q);

    






    int (*dequeue_request)(const struct camera2_request_queue_src_ops *q,
            camera_metadata_t **buffer);
    



    int (*free_request)(const struct camera2_request_queue_src_ops *q,
            camera_metadata_t *old_buffer);

} camera2_request_queue_src_ops_t;
















typedef struct camera2_frame_queue_dst_ops {
    





    int (*dequeue_frame)(const struct camera2_frame_queue_dst_ops *q,
            size_t entries, size_t data_bytes,
            camera_metadata_t **buffer);

    



    int (*cancel_frame)(const struct camera2_frame_queue_dst_ops *q,
            camera_metadata_t *buffer);

    


    int (*enqueue_frame)(const struct camera2_frame_queue_dst_ops *q,
            camera_metadata_t *buffer);

} camera2_frame_queue_dst_ops_t;













typedef void (*camera2_notify_callback)(int32_t msg_type,
        int32_t ext1,
        int32_t ext2,
        int32_t ext3,
        void *user);




enum {
    



    CAMERA2_MSG_ERROR   = 0x0001,
    





    CAMERA2_MSG_SHUTTER = 0x0010,
    







    CAMERA2_MSG_AUTOFOCUS = 0x0020,
    






    CAMERA2_MSG_AUTOEXPOSURE = 0x0021,
    






    CAMERA2_MSG_AUTOWB = 0x0022
};




enum {
    




    CAMERA2_MSG_ERROR_HARDWARE = 0x0001,
    




    CAMERA2_MSG_ERROR_DEVICE,
    





    CAMERA2_MSG_ERROR_REQUEST,
    





    CAMERA2_MSG_ERROR_FRAME,
    






    CAMERA2_MSG_ERROR_STREAM,
    


    CAMERA2_MSG_NUM_ERRORS
};




enum {
    




















































    CAMERA2_TRIGGER_AUTOFOCUS = 0x0001,
    

















    CAMERA2_TRIGGER_CANCEL_AUTOFOCUS,
    











     CAMERA2_TRIGGER_PRECAPTURE_METERING
};




enum {
    


    CAMERA2_TEMPLATE_PREVIEW = 1,
    


    CAMERA2_TEMPLATE_STILL_CAPTURE,
    


    CAMERA2_TEMPLATE_VIDEO_RECORD,
    




    CAMERA2_TEMPLATE_VIDEO_SNAPSHOT,
    






    CAMERA2_TEMPLATE_ZERO_SHUTTER_LAG,

    
    CAMERA2_TEMPLATE_COUNT
};







typedef struct camera2_device_ops {

    



    


    int (*set_request_queue_src_ops)(const struct camera2_device *,
            const camera2_request_queue_src_ops_t *request_src_ops);

    




    int (*notify_request_queue_not_empty)(const struct camera2_device *);

    


    int (*set_frame_queue_dst_ops)(const struct camera2_device *,
            const camera2_frame_queue_dst_ops_t *frame_dst_ops);

    





    int (*get_in_progress_count)(const struct camera2_device *);

    






    int (*flush_captures_in_progress)(const struct camera2_device *);

    










    int (*construct_default_request)(const struct camera2_device *,
            int request_template,
            camera_metadata_t **request);

    



    











































    int (*allocate_stream)(
            const struct camera2_device *,
            
            uint32_t width,
            uint32_t height,
            int      format,
            const camera2_stream_ops_t *stream_ops,
            
            uint32_t *stream_id,
            uint32_t *format_actual, 
            uint32_t *usage,
            uint32_t *max_buffers);

    











    int (*register_stream_buffers)(
            const struct camera2_device *,
            uint32_t stream_id,
            int num_buffers,
            buffer_handle_t *buffers);

    



    int (*release_stream)(
            const struct camera2_device *,
            uint32_t stream_id);

    




































    int (*allocate_reprocess_stream)(const struct camera2_device *,
            uint32_t width,
            uint32_t height,
            uint32_t format,
            const camera2_stream_in_ops_t *reprocess_stream_ops,
            
            uint32_t *stream_id,
            uint32_t *consumer_usage,
            uint32_t *max_buffers);

    



































    int (*allocate_reprocess_stream_from_stream)(const struct camera2_device *,
            uint32_t output_stream_id,
            const camera2_stream_in_ops_t *reprocess_stream_ops,
            
            uint32_t *stream_id);

    




    int (*release_reprocess_stream)(
            const struct camera2_device *,
            uint32_t stream_id);

    



    





    int (*trigger_action)(const struct camera2_device *,
            uint32_t trigger_id,
            int32_t ext1,
            int32_t ext2);

    


    int (*set_notify_callback)(const struct camera2_device *,
            camera2_notify_callback notify_cb,
            void *user);

    



    int (*get_metadata_vendor_tag_ops)(const struct camera2_device*,
            vendor_tag_query_ops_t **ops);

    


    int (*dump)(const struct camera2_device *, int fd);

    
















    int (*get_instance_metadata)(const struct camera2_device *,
            camera_metadata **instance_metadata);

} camera2_device_ops_t;






typedef struct camera2_device {
    



    hw_device_t common;
    camera2_device_ops_t *ops;
    void *priv;
} camera2_device_t;

__END_DECLS

#endif 
