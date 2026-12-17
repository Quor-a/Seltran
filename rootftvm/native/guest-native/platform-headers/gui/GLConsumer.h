















#ifndef ANDROID_GUI_CONSUMER_H
#define ANDROID_GUI_CONSUMER_H

#include <EGL/egl.h>
#include <EGL/eglext.h>

#include <gui/BufferQueueDefs.h>
#include <gui/ConsumerBase.h>

#include <ui/FenceTime.h>
#include <ui/GraphicBuffer.h>

#include <utils/String8.h>
#include <utils/Vector.h>
#include <utils/threads.h>

namespace android {



class String8;
















class GLConsumer : public ConsumerBase {
public:
    enum { TEXTURE_EXTERNAL = 0x8D65 }; 
    typedef ConsumerBase::FrameAvailableListener FrameAvailableListener;

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    GLConsumer(const sp<IGraphicBufferConsumer>& bq,
            uint32_t tex, uint32_t texureTarget, bool useFenceSync,
            bool isControlledByApp);

    GLConsumer(const sp<IGraphicBufferConsumer>& bq, uint32_t texureTarget,
            bool useFenceSync, bool isControlledByApp);

    
    
    
    
    
    
    
    status_t updateTexImage();

    
    
    
    
    
    status_t releaseTexImage();

    
    
    
    
    
    virtual void setReleaseFence(const sp<Fence>& fence);

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    void getTransformMatrix(float mtx[16]);

    
    
    static void computeTransformMatrix(float outTransform[16],
            const sp<GraphicBuffer>& buf, const Rect& cropRect,
            uint32_t transform, bool filtering);

    
    
    
    
    
    
    int64_t getTimestamp();

    
    
    android_dataspace getCurrentDataSpace();

    
    
    
    
    
    uint64_t getFrameNumber();

    
    
    
    
    
    
    
    
    status_t setDefaultBufferSize(uint32_t width, uint32_t height);

    
    
    void setFilteringEnabled(bool enabled);

    
    
    
    sp<GraphicBuffer> getCurrentBuffer(int* outSlot = nullptr) const;

    
    
    uint32_t getCurrentTextureTarget() const;

    
    Rect getCurrentCrop() const;

    
    uint32_t getCurrentTransform() const;

    
    uint32_t getCurrentScalingMode() const;

    
    
    sp<Fence> getCurrentFence() const;

    
    
    std::shared_ptr<FenceTime> getCurrentFenceTime() const;

    
    
    
    status_t doGLFenceWait() const;

    
    
    void setName(const String8& name);

    
    
    status_t setDefaultBufferFormat(PixelFormat defaultFormat);
    status_t setDefaultBufferDataSpace(android_dataspace defaultDataSpace);
    status_t setConsumerUsageBits(uint64_t usage);
    status_t setTransformHint(uint32_t hint);
    status_t setMaxAcquiredBufferCount(int maxAcquiredBuffers);

    
    
    
    
    
    
    
    
    
    
    status_t detachFromContext();

    
    
    
    
    
    
    
    
    
    
    
    
    
    status_t attachToContext(uint32_t tex);

protected:

    
    
    virtual void abandonLocked();

    
    
    virtual void dumpLocked(String8& result, const char* prefix) const;

    
    
    virtual status_t acquireBufferLocked(BufferItem *item, nsecs_t presentWhen,
            uint64_t maxFrameNumber = 0) override;

    
    
    virtual status_t releaseBufferLocked(int slot,
            const sp<GraphicBuffer> graphicBuffer,
            EGLDisplay display, EGLSyncKHR eglFence) override;

    status_t releaseBufferLocked(int slot,
            const sp<GraphicBuffer> graphicBuffer, EGLSyncKHR eglFence) {
        return releaseBufferLocked(slot, graphicBuffer, mEglDisplay, eglFence);
    }

    static bool isExternalFormat(PixelFormat format);

    struct PendingRelease {
        PendingRelease() : isPending(false), currentTexture(-1),
                graphicBuffer(), display(nullptr), fence(nullptr) {}

        bool isPending;
        int currentTexture;
        sp<GraphicBuffer> graphicBuffer;
        EGLDisplay display;
        EGLSyncKHR fence;
    };

    
    
    
    
    
    
    status_t updateAndReleaseLocked(const BufferItem& item,
            PendingRelease* pendingRelease = nullptr);

    
    
    
    status_t bindTextureImageLocked();

    
    
    
    
    
    
    status_t checkAndUpdateEglStateLocked(bool contextCheck = false);

private:
    
    
    
    
    
    
    class EglImage : public LightRefBase<EglImage>  {
    public:
        EglImage(sp<GraphicBuffer> graphicBuffer);

        
        
        status_t createIfNeeded(EGLDisplay display,
                                const Rect& cropRect,
                                bool forceCreate = false);

        
        
        void bindToTextureTarget(uint32_t texTarget);

        const sp<GraphicBuffer>& graphicBuffer() { return mGraphicBuffer; }
        const native_handle* graphicBufferHandle() {
            return mGraphicBuffer == NULL ? NULL : mGraphicBuffer->handle;
        }

    private:
        
        friend class LightRefBase<EglImage>;
        virtual ~EglImage();

        
        EGLImageKHR createImage(EGLDisplay dpy,
                const sp<GraphicBuffer>& graphicBuffer, const Rect& crop);

        
        EglImage(const EglImage& rhs);
        void operator = (const EglImage& rhs);

        
        sp<GraphicBuffer> mGraphicBuffer;

        
        EGLImageKHR mEglImage;

        
        EGLDisplay mEglDisplay;

        
        
        Rect mCropRect;
    };

    
    
    
    
    
    virtual void freeBufferLocked(int slotIndex);

    
    
    
    
    void computeCurrentTransformMatrixLocked();

    
    
    
    status_t doGLFenceWaitLocked() const;

    
    
    
    
    status_t syncForReleaseLocked(EGLDisplay dpy);

    
    static sp<GraphicBuffer> getDebugTexImageBuffer();

    
    
    
    
    static const uint64_t DEFAULT_USAGE_FLAGS = GraphicBuffer::USAGE_HW_TEXTURE;

    
    
    
    sp<EglImage> mCurrentTextureImage;

    
    
    Rect mCurrentCrop;

    
    
    uint32_t mCurrentTransform;

    
    
    uint32_t mCurrentScalingMode;

    
    sp<Fence> mCurrentFence;

    
    std::shared_ptr<FenceTime> mCurrentFenceTime{FenceTime::NO_FENCE};

    
    
    
    float mCurrentTransformMatrix[16];

    
    
    int64_t mCurrentTimestamp;

    
    
    android_dataspace mCurrentDataSpace;

    
    
    uint64_t mCurrentFrameNumber;

    uint32_t mDefaultWidth, mDefaultHeight;

    
    
    
    bool mFilteringEnabled;

    
    
    
    uint32_t mTexName;

    
    
    
    
    const bool mUseFenceSync;

    
    
    
    
    
    
    
    const uint32_t mTexTarget;

    
    
    struct EglSlot {
        EglSlot() : mEglFence(EGL_NO_SYNC_KHR) {}

        
        sp<EglImage> mEglImage;

        
        
        
        
        EGLSyncKHR mEglFence;
    };

    
    
    
    
    EGLDisplay mEglDisplay;

    
    
    
    
    EGLContext mEglContext;

    
    
    
    
    
    
    
    EglSlot mEglSlots[BufferQueueDefs::NUM_BUFFER_SLOTS];

    
    
    
    
    
    
    int mCurrentTexture;

    
    
    
    
    
    
    bool mAttached;

    
    static Mutex sStaticInitLock;

    
    
    static sp<GraphicBuffer> sReleasedTexImageBuffer;
    sp<EglImage> mReleasedTexImage;
};


}; 

#endif 
