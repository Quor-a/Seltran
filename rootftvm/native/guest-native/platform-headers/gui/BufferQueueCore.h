















#ifndef ANDROID_GUI_BUFFERQUEUECORE_H
#define ANDROID_GUI_BUFFERQUEUECORE_H

#include <gui/BufferItem.h>
#include <gui/BufferQueueDefs.h>
#include <gui/BufferSlot.h>
#include <gui/OccupancyTracker.h>

#include <utils/Condition.h>
#include <utils/Mutex.h>
#include <utils/NativeHandle.h>
#include <utils/RefBase.h>
#include <utils/String8.h>
#include <utils/StrongPointer.h>
#include <utils/Trace.h>
#include <utils/Vector.h>

#include <list>
#include <set>

#define BQ_LOGV(x, ...) ALOGV("[%s] " x, mConsumerName.string(), ##__VA_ARGS__)
#define BQ_LOGD(x, ...) ALOGD("[%s] " x, mConsumerName.string(), ##__VA_ARGS__)
#define BQ_LOGI(x, ...) ALOGI("[%s] " x, mConsumerName.string(), ##__VA_ARGS__)
#define BQ_LOGW(x, ...) ALOGW("[%s] " x, mConsumerName.string(), ##__VA_ARGS__)
#define BQ_LOGE(x, ...) ALOGE("[%s] " x, mConsumerName.string(), ##__VA_ARGS__)

#define ATRACE_BUFFER_INDEX(index)                                   \
    if (ATRACE_ENABLED()) {                                          \
        char ___traceBuf[1024];                                      \
        snprintf(___traceBuf, 1024, "%s: %d",                        \
                mCore->mConsumerName.string(), (index));             \
        android::ScopedTrace ___bufTracer(ATRACE_TAG, ___traceBuf);  \
    }

namespace android {

class IConsumerListener;
class IProducerListener;

class BufferQueueCore : public virtual RefBase {

    friend class BufferQueueProducer;
    friend class BufferQueueConsumer;

public:
    
    
    enum { INVALID_BUFFER_SLOT = BufferItem::INVALID_BUFFER_SLOT };

    
    
    enum { MAX_MAX_ACQUIRED_BUFFERS = BufferQueueDefs::NUM_BUFFER_SLOTS - 2 };

    enum {
        
        CURRENTLY_CONNECTED_API = -1,

        
        NO_CONNECTED_API        = 0,
    };

    typedef Vector<BufferItem> Fifo;

    
    
    BufferQueueCore();
    virtual ~BufferQueueCore();

private:
    
    void dumpState(const String8& prefix, String8* outResult) const;

    
    
    
    int getMinUndequeuedBufferCountLocked() const;

    
    
    
    int getMinMaxBufferCountLocked() const;

    
    
    
    
    
    
    
    
    
    
    
    int getMaxBufferCountLocked() const;

    
    
    
    int getMaxBufferCountLocked(bool asyncMode,
            bool dequeueBufferCannotBlock, int maxBufferCount) const;

    
    
    void clearBufferSlotLocked(int slot);

    
    
    void freeAllBuffersLocked();

    
    
    
    void discardFreeBuffersLocked();

    
    
    bool adjustAvailableSlotsLocked(int delta);

    
    void waitWhileAllocatingLocked() const;

#if DEBUG_ONLY_CODE
    
    
    void validateConsistencyLocked() const;
#endif

    
    
    
    mutable Mutex mMutex;

    
    
    
    
    
    
    bool mIsAbandoned;

    
    
    bool mConsumerControlledByApp;

    
    
    
    String8 mConsumerName;

    
    
    
    sp<IConsumerListener> mConsumerListener;

    
    
    uint64_t mConsumerUsageBits;

    
    
    bool mConsumerIsProtected;

    
    
    
    int mConnectedApi;
    
    pid_t mConnectedPid;

    
    
    sp<IProducerListener> mLinkedToDeath;

    
    
    sp<IProducerListener> mConnectedProducerListener;

    
    
    
    
    
    BufferQueueDefs::SlotsType mSlots;

    
    Fifo mQueue;

    
    
    std::set<int> mFreeSlots;

    
    
    std::list<int> mFreeBuffers;

    
    
    std::list<int> mUnusedSlots;

    
    std::set<int> mActiveBuffers;

    
    
    mutable Condition mDequeueCondition;

    
    
    
    bool mDequeueBufferCannotBlock;

    
    
    PixelFormat mDefaultBufferFormat;

    
    
    uint32_t mDefaultWidth;

    
    
    uint32_t mDefaultHeight;

    
    
    
    android_dataspace mDefaultBufferDataSpace;

    
    
    int mMaxBufferCount;

    
    
    
    
    
    int mMaxAcquiredBufferCount;

    
    
    
    int mMaxDequeuedBufferCount;

    
    
    
    bool mBufferHasBeenQueued;

    
    
    uint64_t mFrameCounter;

    
    uint32_t mTransformHint;

    
    sp<NativeHandle> mSidebandStream;

    
    
    
    
    bool mIsAllocating;

    
    
    mutable Condition mIsAllocatingCondition;

    
    
    bool mAllowAllocation;

    
    
    uint64_t mBufferAge;

    
    
    
    uint32_t mGenerationNumber;

    
    
    
    bool mAsyncMode;

    
    bool mSharedBufferMode;

    
    
    
    bool mAutoRefresh;

    
    
    int mSharedBufferSlot;

    
    struct SharedBufferCache {
        SharedBufferCache(Rect _crop, uint32_t _transform,
                uint32_t _scalingMode, android_dataspace _dataspace)
        : crop(_crop),
          transform(_transform),
          scalingMode(_scalingMode),
          dataspace(_dataspace) {
        }

        Rect crop;
        uint32_t transform;
        uint32_t scalingMode;
        android_dataspace dataspace;
    } mSharedBufferCache;

    
    int mLastQueuedSlot;

    OccupancyTracker mOccupancyTracker;

    const uint64_t mUniqueId;

}; 

} 

#endif
