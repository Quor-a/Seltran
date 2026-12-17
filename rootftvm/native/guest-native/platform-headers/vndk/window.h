















#ifndef ANDROID_VNDK_NATIVEWINDOW_ANATIVEWINDOW_H
#define ANDROID_VNDK_NATIVEWINDOW_ANATIVEWINDOW_H

#include <nativebase/nativebase.h>


#include <android/native_window.h>


__BEGIN_DECLS




AHardwareBuffer* ANativeWindowBuffer_getHardwareBuffer(ANativeWindowBuffer* anwb);











int ANativeWindow_OemStorageSet(ANativeWindow* window, uint32_t slot, intptr_t value);










int ANativeWindow_OemStorageGet(ANativeWindow* window, uint32_t slot, intptr_t* value);







int ANativeWindow_setSwapInterval(ANativeWindow* window, int interval);





enum ANativeWindowQuery {
    

















    ANATIVEWINDOW_QUERY_MIN_UNDEQUEUED_BUFFERS = 3,

    





    ANATIVEWINDOW_QUERY_DEFAULT_WIDTH = 6,
    ANATIVEWINDOW_QUERY_DEFAULT_HEIGHT = 7,

    














































    ANATIVEWINDOW_QUERY_TRANSFORM_HINT = 8,

    






    ANATIVEWINDOW_QUERY_BUFFER_AGE = 13,

    
    ANATIVEWINDOW_QUERY_MIN_SWAP_INTERVAL = 0x10000,

    
    ANATIVEWINDOW_QUERY_MAX_SWAP_INTERVAL = 0x10001,

    
    ANATIVEWINDOW_QUERY_XDPI = 0x10002,

    
    ANATIVEWINDOW_QUERY_YDPI = 0x10003,
};

typedef enum ANativeWindowQuery ANativeWindowQuery;






int ANativeWindow_query(const ANativeWindow* window, ANativeWindowQuery query, int* value);
int ANativeWindow_queryf(const ANativeWindow* window, ANativeWindowQuery query, float* value);





















int ANativeWindow_dequeueBuffer(ANativeWindow* window, ANativeWindowBuffer** buffer, int* fenceFd);





















int ANativeWindow_queueBuffer(ANativeWindow* window, ANativeWindowBuffer* buffer, int fenceFd);



























int ANativeWindow_cancelBuffer(ANativeWindow* window, ANativeWindowBuffer* buffer, int fenceFd);













int ANativeWindow_setUsage(ANativeWindow* window, uint64_t usage);





int ANativeWindow_setBufferCount(ANativeWindow* window, size_t bufferCount);














int ANativeWindow_setBuffersDimensions(ANativeWindow* window, uint32_t w, uint32_t h);








int ANativeWindow_setBuffersFormat(ANativeWindow* window, int format);











int ANativeWindow_setBuffersTimestamp(ANativeWindow* window, int64_t timestamp);













int ANativeWindow_setBufferDataSpace(ANativeWindow* window, android_dataspace_t dataSpace);





int ANativeWindow_setSharedBufferMode(ANativeWindow* window, bool sharedBufferMode);





int ANativeWindow_setAutoRefresh(ANativeWindow* window, bool autoRefresh);




__END_DECLS

#endif 
