















#ifndef ANDROID_GUI_BUFFERQUEUEPRODUCER_H
#define ANDROID_GUI_BUFFERQUEUEPRODUCER_H

#include <gui/BufferQueueDefs.h>
#include <gui/IGraphicBufferProducer.h>

namespace android {

struct BufferSlot;

class BufferQueueProducer : public BnGraphicBufferProducer,
                            private IBinder::DeathRecipient {
public:
    friend class BufferQueue; 

    BufferQueueProducer(const sp<BufferQueueCore>& core, bool consumerIsSurfaceFlinger = false);
    ~BufferQueueProducer() override;

    
    
    
    
    
    virtual status_t requestBuffer(int slot, sp<GraphicBuffer>* buf);

    
    virtual status_t setMaxDequeuedBufferCount(int maxDequeuedBuffers);

    
    virtual status_t setAsyncMode(bool async);

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    virtual status_t dequeueBuffer(int* outSlot, sp<Fence>* outFence, uint32_t width,
                                   uint32_t height, PixelFormat format, uint64_t usage,
                                   uint64_t* outBufferAge,
                                   FrameEventHistoryDelta* outTimestamps) override;

    
    virtual status_t detachBuffer(int slot);

    
    virtual status_t detachNextBuffer(sp<GraphicBuffer>* outBuffer,
            sp<Fence>* outFence);

    
    virtual status_t attachBuffer(int* outSlot, const sp<GraphicBuffer>& buffer);

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    virtual status_t queueBuffer(int slot,
            const QueueBufferInput& input, QueueBufferOutput* output);

    
    
    
    
    
    virtual status_t cancelBuffer(int slot, const sp<Fence>& fence);

    
    
    virtual int query(int what, int* outValue);

    
    
    
    
    
    
    
    
    
    virtual status_t connect(const sp<IProducerListener>& listener,
            int api, bool producerControlledByApp, QueueBufferOutput* output);

    
    virtual status_t disconnect(int api, DisconnectMode mode = DisconnectMode::Api);

    
    
    
    
    
    
    
    
    
    
    virtual status_t setSidebandStream(const sp<NativeHandle>& stream);

    
    virtual void allocateBuffers(uint32_t width, uint32_t height,
            PixelFormat format, uint64_t usage) override;

    
    virtual status_t allowAllocation(bool allow);

    
    virtual status_t setGenerationNumber(uint32_t generationNumber);

    
    virtual String8 getConsumerName() const override;

    
    virtual status_t setSharedBufferMode(bool sharedBufferMode) override;

    
    virtual status_t setAutoRefresh(bool autoRefresh) override;

    
    virtual status_t setDequeueTimeout(nsecs_t timeout) override;

    
    virtual status_t getLastQueuedBuffer(sp<GraphicBuffer>* outBuffer,
            sp<Fence>* outFence, float outTransformMatrix[16]) override;

    
    virtual void getFrameTimestamps(FrameEventHistoryDelta* outDelta) override;

    
    virtual status_t getUniqueId(uint64_t* outId) const override;

    
    virtual status_t getConsumerUsage(uint64_t* outUsage) const override;

private:
    
    virtual void binderDied(const wp<IBinder>& who);

    
    
    int getFreeBufferLocked() const;

    
    
    int getFreeSlotLocked() const;

    void addAndGetFrameTimestamps(const NewFrameEventsEntry* newTimestamps,
            FrameEventHistoryDelta* outDelta);

    
    
    
    
    
    enum class FreeSlotCaller {
        Dequeue,
        Attach,
    };
    status_t waitForFreeSlotThenRelock(FreeSlotCaller caller, int* found) const;

    sp<BufferQueueCore> mCore;

    
    BufferQueueDefs::SlotsType& mSlots;

    
    
    
    String8 mConsumerName;

    uint32_t mStickyTransform;

    
    
    bool mConsumerIsSurfaceFlinger;

    
    
    
    
    sp<Fence> mLastQueueBufferFence;

    Rect mLastQueuedCrop;
    uint32_t mLastQueuedTransform;

    
    
    
    
    
    Mutex mCallbackMutex;
    int mNextCallbackTicket; 
    int mCurrentCallbackTicket; 
    Condition mCallbackCondition;

    
    
    nsecs_t mDequeueTimeout;

}; 

} 

#endif
