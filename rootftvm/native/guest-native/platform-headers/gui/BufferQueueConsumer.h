















#ifndef ANDROID_GUI_BUFFERQUEUECONSUMER_H
#define ANDROID_GUI_BUFFERQUEUECONSUMER_H

#include <EGL/egl.h>
#include <EGL/eglext.h>

#include <gui/BufferQueueDefs.h>
#include <gui/IGraphicBufferConsumer.h>
#include <utils/String8.h>

namespace android {

class BufferQueueCore;

class BufferQueueConsumer : public BnGraphicBufferConsumer {

public:
    BufferQueueConsumer(const sp<BufferQueueCore>& core);
    ~BufferQueueConsumer() override;

    
    
    
    
    
    
    
    
    
    
    
    
    
    virtual status_t acquireBuffer(BufferItem* outBuffer,
            nsecs_t expectedPresent, uint64_t maxFrameNumber = 0) override;

    
    virtual status_t detachBuffer(int slot);

    
    virtual status_t attachBuffer(int* slot, const sp<GraphicBuffer>& buffer);

    
    
    
    
    
    
    
    
    
    
    
    
    virtual status_t releaseBuffer(int slot, uint64_t frameNumber,
            const sp<Fence>& releaseFence, EGLDisplay display,
            EGLSyncKHR fence);

    
    
    
    
    
    
    
    
    virtual status_t connect(const sp<IConsumerListener>& consumerListener,
            bool controlledByApp);

    
    
    
    
    virtual status_t disconnect();

    
    
    
    
    
    virtual status_t getReleasedBuffers(uint64_t* outSlotMask);

    
    
    
    virtual status_t setDefaultBufferSize(uint32_t width, uint32_t height);

    
    virtual status_t setMaxBufferCount(int bufferCount);

    
    
    
    virtual status_t setMaxAcquiredBufferCount(int maxAcquiredBuffers);

    
    status_t setConsumerName(const String8& name) override;

    
    
    
    virtual status_t setDefaultBufferFormat(PixelFormat defaultFormat);

    
    
    
    
    virtual status_t setDefaultBufferDataSpace(android_dataspace defaultDataSpace);

    
    
    
    virtual status_t setConsumerUsageBits(uint64_t usage) override;

    
    
    
    
    virtual status_t setConsumerIsProtected(bool isProtected);

    
    
    
    virtual status_t setTransformHint(uint32_t hint);

    
    status_t getSidebandStream(sp<NativeHandle>* outStream) const override;

    
    virtual status_t getOccupancyHistory(bool forceFlush,
            std::vector<OccupancyTracker::Segment>* outHistory) override;

    
    virtual status_t discardFreeBuffers() override;

    
    status_t dumpState(const String8& prefix, String8* outResult) const override;

    
    
    

    virtual status_t releaseBuffer(int buf, uint64_t frameNumber,
            EGLDisplay display, EGLSyncKHR fence,
            const sp<Fence>& releaseFence) {
        return releaseBuffer(buf, frameNumber, releaseFence, display, fence);
    }

    virtual status_t consumerConnect(const sp<IConsumerListener>& consumer,
            bool controlledByApp) {
        return connect(consumer, controlledByApp);
    }

    virtual status_t consumerDisconnect() { return disconnect(); }

    

private:
    sp<BufferQueueCore> mCore;

    
    BufferQueueDefs::SlotsType& mSlots;

    
    
    String8 mConsumerName;

}; 

} 

#endif
