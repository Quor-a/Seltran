






























#pragma once

#include <cutils/native_handle.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <sys/cdefs.h>
#include <system/graphics.h>
#include <unistd.h>
#include <stdbool.h>


#include <vndk/window.h>


#ifndef __UNUSED
#define __UNUSED __attribute__((__unused__))
#endif
#ifndef __deprecated
#define __deprecated __attribute__((__deprecated__))
#endif

__BEGIN_DECLS



#define ANDROID_NATIVE_WINDOW_MAGIC     ANDROID_NATIVE_MAKE_CONSTANT('_','w','n','d')




enum {
    NATIVE_WINDOW_WIDTH     = 0,
    NATIVE_WINDOW_HEIGHT    = 1,
    NATIVE_WINDOW_FORMAT    = 2,

    
    NATIVE_WINDOW_MIN_UNDEQUEUED_BUFFERS = ANATIVEWINDOW_QUERY_MIN_UNDEQUEUED_BUFFERS,

    












    NATIVE_WINDOW_QUEUES_TO_WINDOW_COMPOSER = 4,

    





    NATIVE_WINDOW_CONCRETE_TYPE = 5,


    





    NATIVE_WINDOW_DEFAULT_WIDTH = ANATIVEWINDOW_QUERY_DEFAULT_WIDTH,
    NATIVE_WINDOW_DEFAULT_HEIGHT = ANATIVEWINDOW_QUERY_DEFAULT_HEIGHT,

    
    NATIVE_WINDOW_TRANSFORM_HINT = ANATIVEWINDOW_QUERY_TRANSFORM_HINT,

    



    NATIVE_WINDOW_CONSUMER_RUNNING_BEHIND = 9,

    



    NATIVE_WINDOW_CONSUMER_USAGE_BITS = 10, 

    
















    NATIVE_WINDOW_STICKY_TRANSFORM = 11,

    



    NATIVE_WINDOW_DEFAULT_DATASPACE = 12,

    
    NATIVE_WINDOW_BUFFER_AGE = ANATIVEWINDOW_QUERY_BUFFER_AGE,

    


    NATIVE_WINDOW_LAST_DEQUEUE_DURATION = 14,

    


    NATIVE_WINDOW_LAST_QUEUE_DURATION = 15,

    




    NATIVE_WINDOW_LAYER_COUNT = 16,

    



    NATIVE_WINDOW_IS_VALID = 17,

    



    NATIVE_WINDOW_FRAME_TIMESTAMPS_SUPPORTS_PRESENT = 18,

    



    NATIVE_WINDOW_CONSUMER_IS_PROTECTED = 19,
};











enum {

    NATIVE_WINDOW_SET_USAGE                     =  0,   
    NATIVE_WINDOW_CONNECT                       =  1,   
    NATIVE_WINDOW_DISCONNECT                    =  2,   
    NATIVE_WINDOW_SET_CROP                      =  3,   
    NATIVE_WINDOW_SET_BUFFER_COUNT              =  4,
    NATIVE_WINDOW_SET_BUFFERS_GEOMETRY          =  5,   
    NATIVE_WINDOW_SET_BUFFERS_TRANSFORM         =  6,
    NATIVE_WINDOW_SET_BUFFERS_TIMESTAMP         =  7,
    NATIVE_WINDOW_SET_BUFFERS_DIMENSIONS        =  8,
    NATIVE_WINDOW_SET_BUFFERS_FORMAT            =  9,
    NATIVE_WINDOW_SET_SCALING_MODE              = 10,   
    NATIVE_WINDOW_LOCK                          = 11,   
    NATIVE_WINDOW_UNLOCK_AND_POST               = 12,   
    NATIVE_WINDOW_API_CONNECT                   = 13,   
    NATIVE_WINDOW_API_DISCONNECT                = 14,   
    NATIVE_WINDOW_SET_BUFFERS_USER_DIMENSIONS   = 15,   
    NATIVE_WINDOW_SET_POST_TRANSFORM_CROP       = 16,   
    NATIVE_WINDOW_SET_BUFFERS_STICKY_TRANSFORM  = 17,   
    NATIVE_WINDOW_SET_SIDEBAND_STREAM           = 18,
    NATIVE_WINDOW_SET_BUFFERS_DATASPACE         = 19,
    NATIVE_WINDOW_SET_SURFACE_DAMAGE            = 20,   
    NATIVE_WINDOW_SET_SHARED_BUFFER_MODE        = 21,
    NATIVE_WINDOW_SET_AUTO_REFRESH              = 22,
    NATIVE_WINDOW_GET_REFRESH_CYCLE_DURATION    = 23,
    NATIVE_WINDOW_GET_NEXT_FRAME_ID             = 24,
    NATIVE_WINDOW_ENABLE_FRAME_TIMESTAMPS       = 25,
    NATIVE_WINDOW_GET_COMPOSITOR_TIMING         = 26,
    NATIVE_WINDOW_GET_FRAME_TIMESTAMPS          = 27,
    NATIVE_WINDOW_GET_WIDE_COLOR_SUPPORT        = 28,
    NATIVE_WINDOW_GET_HDR_SUPPORT               = 29,
    NATIVE_WINDOW_SET_USAGE64                   = 30,
    NATIVE_WINDOW_GET_CONSUMER_USAGE64          = 31,

};


enum {
    


    NATIVE_WINDOW_API_EGL = 1,

    

    NATIVE_WINDOW_API_CPU = 2,

    


    NATIVE_WINDOW_API_MEDIA = 3,

    

    NATIVE_WINDOW_API_CAMERA = 4,
};


enum {
    
    NATIVE_WINDOW_TRANSFORM_FLIP_H = HAL_TRANSFORM_FLIP_H ,
    
    NATIVE_WINDOW_TRANSFORM_FLIP_V = HAL_TRANSFORM_FLIP_V,
    
    NATIVE_WINDOW_TRANSFORM_ROT_90 = HAL_TRANSFORM_ROT_90,
    
    NATIVE_WINDOW_TRANSFORM_ROT_180 = HAL_TRANSFORM_ROT_180,
    
    NATIVE_WINDOW_TRANSFORM_ROT_270 = HAL_TRANSFORM_ROT_270,
    

    NATIVE_WINDOW_TRANSFORM_INVERSE_DISPLAY = 0x08
};



enum {
    


    NATIVE_WINDOW_SCALING_MODE_FREEZE           = 0,
    
    NATIVE_WINDOW_SCALING_MODE_SCALE_TO_WINDOW  = 1,
    


    NATIVE_WINDOW_SCALING_MODE_SCALE_CROP       = 2,
    



    NATIVE_WINDOW_SCALING_MODE_NO_SCALE_CROP    = 3,
};


enum {
    NATIVE_WINDOW_FRAMEBUFFER               = 0, 
    NATIVE_WINDOW_SURFACE                   = 1, 
};







static const int64_t NATIVE_WINDOW_TIMESTAMP_AUTO = (-9223372036854775807LL-1);






static const int64_t NATIVE_WINDOW_TIMESTAMP_PENDING = -2;
static const int64_t NATIVE_WINDOW_TIMESTAMP_INVALID = -1;

struct ANativeWindow
{
#ifdef __cplusplus
    ANativeWindow()
        : flags(0), minSwapInterval(0), maxSwapInterval(0), xdpi(0), ydpi(0)
    {
        common.magic = ANDROID_NATIVE_WINDOW_MAGIC;
        common.version = sizeof(ANativeWindow);
        memset(common.reserved, 0, sizeof(common.reserved));
    }

    

    void incStrong(const void* ) const {
        common.incRef(const_cast<android_native_base_t*>(&common));
    }
    void decStrong(const void* ) const {
        common.decRef(const_cast<android_native_base_t*>(&common));
    }
#endif

    struct android_native_base_t common;

    
    const uint32_t flags;

    
    const int   minSwapInterval;

    
    const int   maxSwapInterval;

    
    const float xdpi;
    const float ydpi;

    
    intptr_t    oem[4];

    




    int     (*setSwapInterval)(struct ANativeWindow* window,
                int interval);

    
















    int     (*dequeueBuffer_DEPRECATED)(struct ANativeWindow* window,
                struct ANativeWindowBuffer** buffer);

    










    int     (*lockBuffer_DEPRECATED)(struct ANativeWindow* window,
                struct ANativeWindowBuffer* buffer);

    


















    int     (*queueBuffer_DEPRECATED)(struct ANativeWindow* window,
                struct ANativeWindowBuffer* buffer);

    




    int     (*query)(const struct ANativeWindow* window,
                int what, int* value);

    













    int     (*perform)(struct ANativeWindow* window,
                int operation, ... );

    
















    int     (*cancelBuffer_DEPRECATED)(struct ANativeWindow* window,
                struct ANativeWindowBuffer* buffer);

    


















    int     (*dequeueBuffer)(struct ANativeWindow* window,
                struct ANativeWindowBuffer** buffer, int* fenceFd);

    


















    int     (*queueBuffer)(struct ANativeWindow* window,
                struct ANativeWindowBuffer* buffer, int fenceFd);

    
























    int     (*cancelBuffer)(struct ANativeWindow* window,
                struct ANativeWindowBuffer* buffer, int fenceFd);
};

 


typedef struct ANativeWindow android_native_window_t __deprecated;












static inline int native_window_set_usage(struct ANativeWindow* window, uint64_t usage) {
    return window->perform(window, NATIVE_WINDOW_SET_USAGE64, usage);
}


static inline int native_window_connect(
        struct ANativeWindow* window __UNUSED, int api __UNUSED) __deprecated;

static inline int native_window_connect(
        struct ANativeWindow* window __UNUSED, int api __UNUSED) {
    return 0;
}


static inline int native_window_disconnect(
        struct ANativeWindow* window __UNUSED, int api __UNUSED) __deprecated;

static inline int native_window_disconnect(
        struct ANativeWindow* window __UNUSED, int api __UNUSED) {
    return 0;
}















static inline int native_window_set_crop(
        struct ANativeWindow* window,
        android_native_rect_t const * crop)
{
    return window->perform(window, NATIVE_WINDOW_SET_CROP, crop);
}





static inline int native_window_set_buffer_count(
        struct ANativeWindow* window,
        size_t bufferCount)
{
    return window->perform(window, NATIVE_WINDOW_SET_BUFFER_COUNT, bufferCount);
}










static inline int native_window_set_buffers_geometry(
        struct ANativeWindow* window,
        int w, int h, int format) __deprecated;

static inline int native_window_set_buffers_geometry(
        struct ANativeWindow* window,
        int w, int h, int format)
{
    return window->perform(window, NATIVE_WINDOW_SET_BUFFERS_GEOMETRY,
            w, h, format);
}














static inline int native_window_set_buffers_dimensions(
        struct ANativeWindow* window,
        int w, int h)
{
    return window->perform(window, NATIVE_WINDOW_SET_BUFFERS_DIMENSIONS,
            w, h);
}


















static inline int native_window_set_buffers_user_dimensions(
        struct ANativeWindow* window,
        int w, int h)
{
    return window->perform(window, NATIVE_WINDOW_SET_BUFFERS_USER_DIMENSIONS,
            w, h);
}







static inline int native_window_set_buffers_format(
        struct ANativeWindow* window,
        int format)
{
    return window->perform(window, NATIVE_WINDOW_SET_BUFFERS_FORMAT, format);
}













static inline int native_window_set_buffers_data_space(
        struct ANativeWindow* window,
        android_dataspace_t dataSpace)
{
    return window->perform(window, NATIVE_WINDOW_SET_BUFFERS_DATASPACE,
            dataSpace);
}






static inline int native_window_set_buffers_transform(
        struct ANativeWindow* window,
        int transform)
{
    return window->perform(window, NATIVE_WINDOW_SET_BUFFERS_TRANSFORM,
            transform);
}










static inline int native_window_set_buffers_sticky_transform(
        struct ANativeWindow* window,
        int transform)
{
    return window->perform(window, NATIVE_WINDOW_SET_BUFFERS_STICKY_TRANSFORM,
            transform);
}











static inline int native_window_set_buffers_timestamp(
        struct ANativeWindow* window,
        int64_t timestamp)
{
    return window->perform(window, NATIVE_WINDOW_SET_BUFFERS_TIMESTAMP,
            timestamp);
}






static inline int native_window_set_scaling_mode(
        struct ANativeWindow* window,
        int mode)
{
    return window->perform(window, NATIVE_WINDOW_SET_SCALING_MODE,
            mode);
}







static inline int native_window_api_connect(
        struct ANativeWindow* window, int api)
{
    return window->perform(window, NATIVE_WINDOW_API_CONNECT, api);
}







static inline int native_window_api_disconnect(
        struct ANativeWindow* window, int api)
{
    return window->perform(window, NATIVE_WINDOW_API_DISCONNECT, api);
}







static inline int native_window_dequeue_buffer_and_wait(ANativeWindow *anw,
        struct ANativeWindowBuffer** anb) {
    return anw->dequeueBuffer_DEPRECATED(anw, anb);
}





static inline int native_window_set_sideband_stream(
        struct ANativeWindow* window,
        native_handle_t* sidebandHandle)
{
    return window->perform(window, NATIVE_WINDOW_SET_SIDEBAND_STREAM,
            sidebandHandle);
}

















static inline int native_window_set_surface_damage(
        struct ANativeWindow* window,
        const android_native_rect_t* rects, size_t numRects)
{
    return window->perform(window, NATIVE_WINDOW_SET_SURFACE_DAMAGE,
            rects, numRects);
}





static inline int native_window_set_shared_buffer_mode(
        struct ANativeWindow* window,
        bool sharedBufferMode)
{
    return window->perform(window, NATIVE_WINDOW_SET_SHARED_BUFFER_MODE,
            sharedBufferMode);
}





static inline int native_window_set_auto_refresh(
        struct ANativeWindow* window,
        bool autoRefresh)
{
    return window->perform(window, NATIVE_WINDOW_SET_AUTO_REFRESH, autoRefresh);
}

static inline int native_window_get_refresh_cycle_duration(
        struct ANativeWindow* window,
        int64_t* outRefreshDuration)
{
    return window->perform(window, NATIVE_WINDOW_GET_REFRESH_CYCLE_DURATION,
            outRefreshDuration);
}

static inline int native_window_get_next_frame_id(
        struct ANativeWindow* window, uint64_t* frameId)
{
    return window->perform(window, NATIVE_WINDOW_GET_NEXT_FRAME_ID, frameId);
}

static inline int native_window_enable_frame_timestamps(
        struct ANativeWindow* window, bool enable)
{
    return window->perform(window, NATIVE_WINDOW_ENABLE_FRAME_TIMESTAMPS,
            enable);
}

static inline int native_window_get_compositor_timing(
        struct ANativeWindow* window,
        int64_t* compositeDeadline, int64_t* compositeInterval,
        int64_t* compositeToPresentLatency)
{
    return window->perform(window, NATIVE_WINDOW_GET_COMPOSITOR_TIMING,
            compositeDeadline, compositeInterval, compositeToPresentLatency);
}

static inline int native_window_get_frame_timestamps(
        struct ANativeWindow* window, uint64_t frameId,
        int64_t* outRequestedPresentTime, int64_t* outAcquireTime,
        int64_t* outLatchTime, int64_t* outFirstRefreshStartTime,
        int64_t* outLastRefreshStartTime, int64_t* outGpuCompositionDoneTime,
        int64_t* outDisplayPresentTime, int64_t* outDequeueReadyTime,
        int64_t* outReleaseTime)
{
    return window->perform(window, NATIVE_WINDOW_GET_FRAME_TIMESTAMPS,
            frameId, outRequestedPresentTime, outAcquireTime, outLatchTime,
            outFirstRefreshStartTime, outLastRefreshStartTime,
            outGpuCompositionDoneTime, outDisplayPresentTime,
            outDequeueReadyTime, outReleaseTime);
}

static inline int native_window_get_wide_color_support(
    struct ANativeWindow* window, bool* outSupport) {
    return window->perform(window, NATIVE_WINDOW_GET_WIDE_COLOR_SUPPORT,
            outSupport);
}

static inline int native_window_get_hdr_support(struct ANativeWindow* window,
                                                bool* outSupport) {
    return window->perform(window, NATIVE_WINDOW_GET_HDR_SUPPORT, outSupport);
}

static inline int native_window_get_consumer_usage(struct ANativeWindow* window,
                                                   uint64_t* outUsage) {
    return window->perform(window, NATIVE_WINDOW_GET_CONSUMER_USAGE64, outUsage);
}

__END_DECLS
