















#ifndef ANDROID_GUI_CONSUMERBASE_H
#define ANDROID_GUI_CONSUMERBASE_H

#include <gui/BufferQueueDefs.h>
#include <gui/IConsumerListener.h>
#include <gui/IGraphicBufferConsumer.h>
#include <gui/OccupancyTracker.h>

#include <ui/PixelFormat.h>

#include <utils/String8.h>
#include <utils/Vector.h>
#include <utils/threads.h>


namespace android {


class String8;
class GraphicBuffer;




class ConsumerBase : public virtual RefBase,
        protected ConsumerListener {
public:
    struct FrameAvailableListener : public virtual RefBase {
        
        virtual void onFrameAvailable(const BufferItem& item) = 0;
        virtual void onFrameReplaced(const BufferItem& ) {}
    };

    ~ConsumerBase() override;

    
    
    
    
    
    
    
    
    
    void abandon();

    
    bool isAbandoned();

    
    
    void setName(const String8& name);

    
    
    
    void dumpState(String8& result) const;
    void dumpState(String8& result, const char* prefix) const;

    
    
    void setFrameAvailableListener(const wp<FrameAvailableListener>& listener);

    
    status_t detachBuffer(int slot);

    
    status_t setDefaultBufferSize(uint32_t width, uint32_t height);

    
    status_t setDefaultBufferFormat(PixelFormat defaultFormat);

    
    status_t setDefaultBufferDataSpace(android_dataspace defaultDataSpace);

    
    status_t getOccupancyHistory(bool forceFlush,
            std::vector<OccupancyTracker::Segment>* outHistory);

    
    status_t discardFreeBuffers();

private:
    ConsumerBase(const ConsumerBase&);
    void operator=(const ConsumerBase&);

protected:
    
    
    
    
    explicit ConsumerBase(const sp<IGraphicBufferConsumer>& consumer, bool controlledByApp = false);

    
    
    
    
    
    
    
    
    
    
    virtual void onLastStrongRef(const void* id);

    
    
    
    
    
    
    
    
    virtual void onFrameAvailable(const BufferItem& item) override;
    virtual void onFrameReplaced(const BufferItem& item) override;
    virtual void onBuffersReleased() override;
    virtual void onSidebandStreamChanged() override;

    
    
    
    
    
    
    
    
    
    virtual void freeBufferLocked(int slotIndex);

    
    
    
    
    
    
    
    
    
    
    virtual void abandonLocked();

    
    
    
    
    
    
    
    
    
    
    
    virtual void dumpLocked(String8& result, const char* prefix) const;

    
    
    
    
    
    
    
    virtual status_t acquireBufferLocked(BufferItem *item, nsecs_t presentWhen,
            uint64_t maxFrameNumber = 0);

    
    
    
    
    
    
    
    virtual status_t releaseBufferLocked(int slot,
            const sp<GraphicBuffer> graphicBuffer,
            EGLDisplay display, EGLSyncKHR eglFence);

    
    bool stillTracking(int slot, const sp<GraphicBuffer> graphicBuffer);

    
    
    
    
    
    status_t addReleaseFence(int slot,
            const sp<GraphicBuffer> graphicBuffer, const sp<Fence>& fence);
    status_t addReleaseFenceLocked(int slot,
            const sp<GraphicBuffer> graphicBuffer, const sp<Fence>& fence);

    
    
    struct Slot {
        
        
        sp<GraphicBuffer> mGraphicBuffer;

        
        
        
        
        sp<Fence> mFence;

        
        uint64_t mFrameNumber;
    };

    
    
    
    
    
    
    
    Slot mSlots[BufferQueueDefs::NUM_BUFFER_SLOTS];

    
    
    
    
    
    bool mAbandoned;

    
    
    String8 mName;

    
    
    
    
    Mutex mFrameAvailableMutex;
    wp<FrameAvailableListener> mFrameAvailableListener;

    
    
    sp<IGraphicBufferConsumer> mConsumer;

    
    
    sp<Fence> mPrevFinalReleaseFence;

    
    
    
    
    
    
    mutable Mutex mMutex;
};


}; 

#endif 
