















#ifndef ANDROID_GUI_STREAMSPLITTER_H
#define ANDROID_GUI_STREAMSPLITTER_H

#include <gui/IConsumerListener.h>
#include <gui/IProducerListener.h>

#include <utils/Condition.h>
#include <utils/KeyedVector.h>
#include <utils/Mutex.h>
#include <utils/StrongPointer.h>

namespace android {

class GraphicBuffer;
class IGraphicBufferConsumer;
class IGraphicBufferProducer;







class StreamSplitter : public BnConsumerListener {
public:
    
    
    
    
    
    
    
    
    static status_t createSplitter(const sp<IGraphicBufferConsumer>& inputQueue,
            sp<StreamSplitter>* outSplitter);

    
    
    
    
    
    
    
    
    
    
    
    status_t addOutput(const sp<IGraphicBufferProducer>& outputQueue);

    
    void setName(const String8& name);

private:
    
    
    
    
    
    
    
    virtual void onFrameAvailable(const BufferItem& item);

    
    
    
    
    virtual void onBuffersReleased() {}

    
    
    virtual void onSidebandStreamChanged() {}

    
    
    
    
    
    
    
    
    
    void onBufferReleasedByOutput(const sp<IGraphicBufferProducer>& from);

    
    
    
    
    
    void onAbandonedLocked();

    
    
    
    
    class OutputListener : public BnProducerListener,
                           public IBinder::DeathRecipient {
    public:
        OutputListener(const sp<StreamSplitter>& splitter,
                const sp<IGraphicBufferProducer>& output);
        virtual ~OutputListener();

        
        virtual void onBufferReleased();

        
        virtual void binderDied(const wp<IBinder>& who);

    private:
        sp<StreamSplitter> mSplitter;
        sp<IGraphicBufferProducer> mOutput;
    };

    class BufferTracker : public LightRefBase<BufferTracker> {
    public:
        BufferTracker(const sp<GraphicBuffer>& buffer);

        const sp<GraphicBuffer>& getBuffer() const { return mBuffer; }
        const sp<Fence>& getMergedFence() const { return mMergedFence; }

        void mergeFence(const sp<Fence>& with);

        
        
        size_t incrementReleaseCountLocked() { return ++mReleaseCount; }

    private:
        
        friend LightRefBase<BufferTracker>;
        ~BufferTracker();

        
        BufferTracker(const BufferTracker& other);
        BufferTracker& operator=(const BufferTracker& other);

        sp<GraphicBuffer> mBuffer; 
        sp<Fence> mMergedFence;
        size_t mReleaseCount;
    };

    
    StreamSplitter(const sp<IGraphicBufferConsumer>& inputQueue);

    
    virtual ~StreamSplitter();

    static const int MAX_OUTSTANDING_BUFFERS = 2;

    
    
    
    
    bool mIsAbandoned;

    Mutex mMutex;
    Condition mReleaseCondition;
    int mOutstandingBuffers;
    sp<IGraphicBufferConsumer> mInput;
    Vector<sp<IGraphicBufferProducer> > mOutputs;

    
    
    
    KeyedVector<uint64_t, sp<BufferTracker> > mBuffers;
};

} 

#endif
