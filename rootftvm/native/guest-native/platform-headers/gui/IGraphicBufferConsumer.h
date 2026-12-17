















#pragma once

#include <gui/OccupancyTracker.h>

#include <binder/IInterface.h>
#include <binder/SafeInterface.h>

#include <EGL/egl.h>
#include <EGL/eglext.h>

#include <ui/PixelFormat.h>

#include <utils/Errors.h>

namespace android {

class BufferItem;
class Fence;
class GraphicBuffer;
class IConsumerListener;
class NativeHandle;

class IGraphicBufferConsumer : public IInterface {
public:
    DECLARE_META_INTERFACE(GraphicBufferConsumer)

    enum {
        
        
        STALE_BUFFER_SLOT = 1,
        
        NO_BUFFER_AVAILABLE,
        
        PRESENT_LATER,
    };

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    virtual status_t acquireBuffer(BufferItem* buffer, nsecs_t presentWhen,
                                   uint64_t maxFrameNumber = 0) = 0;

    
    
    
    
    
    
    
    
    
    
    virtual status_t detachBuffer(int slot) = 0;

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    virtual status_t attachBuffer(int* outSlot, const sp<GraphicBuffer>& buffer) = 0;

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    virtual status_t releaseBuffer(int buf, uint64_t frameNumber, EGLDisplay display,
                                   EGLSyncKHR fence, const sp<Fence>& releaseFence) = 0;

    status_t releaseHelper(int buf, uint64_t frameNumber, const sp<Fence>& releaseFence) {
        return releaseBuffer(buf, frameNumber, EGL_NO_DISPLAY, EGL_NO_SYNC_KHR, releaseFence);
    }
    
    
    
    
    
    
    using ReleaseBuffer = decltype(&IGraphicBufferConsumer::releaseHelper);

    
    
    
    
    
    
    
    
    
    
    virtual status_t consumerConnect(const sp<IConsumerListener>& consumer,
                                     bool controlledByApp) = 0;

    
    
    
    
    
    
    virtual status_t consumerDisconnect() = 0;

    
    
    
    
    
    
    
    
    
    virtual status_t getReleasedBuffers(uint64_t* slotMask) = 0;

    
    
    
    
    
    virtual status_t setDefaultBufferSize(uint32_t w, uint32_t h) = 0;

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    virtual status_t setMaxBufferCount(int bufferCount) = 0;

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    virtual status_t setMaxAcquiredBufferCount(int maxAcquiredBuffers) = 0;

    
    virtual status_t setConsumerName(const String8& name) = 0;

    
    
    
    
    virtual status_t setDefaultBufferFormat(PixelFormat defaultFormat) = 0;

    
    
    
    
    
    virtual status_t setDefaultBufferDataSpace(android_dataspace defaultDataSpace) = 0;

    
    
    
    
    
    virtual status_t setConsumerUsageBits(uint64_t usage) = 0;

    
    
    
    
    virtual status_t setConsumerIsProtected(bool isProtected) = 0;

    
    
    
    
    
    virtual status_t setTransformHint(uint32_t hint) = 0;

    
    virtual status_t getSidebandStream(sp<NativeHandle>* outStream) const = 0;

    
    
    virtual status_t getOccupancyHistory(bool forceFlush,
                                         std::vector<OccupancyTracker::Segment>* outHistory) = 0;

    
    
    
    
    
    virtual status_t discardFreeBuffers() = 0;

    
    virtual status_t dumpState(const String8& prefix, String8* outResult) const = 0;

    
    void dumpState(String8& result, const char* prefix) {
        String8 returned;
        dumpState(String8(prefix), &returned);
        result.append(returned);
    }
};

class BnGraphicBufferConsumer : public SafeBnInterface<IGraphicBufferConsumer> {
public:
    BnGraphicBufferConsumer()
          : SafeBnInterface<IGraphicBufferConsumer>("BnGraphicBufferConsumer") {}

    status_t onTransact(uint32_t code, const Parcel& data, Parcel* reply,
                        uint32_t flags = 0) override;
};

} 
