















#ifndef ANDROID_NATIVE_HANDLE_H
#define ANDROID_NATIVE_HANDLE_H

#include <utils/RefBase.h>
#include <utils/StrongPointer.h>

typedef struct native_handle native_handle_t;

namespace android {

class NativeHandle : public LightRefBase<NativeHandle> {
public:
    
    
    
    
    static sp<NativeHandle> create(native_handle_t* handle, bool ownsHandle);

    const native_handle_t* handle() const {
        return mHandle;
    }

private:
    
    friend class LightRefBase<NativeHandle>;

    NativeHandle(native_handle_t* handle, bool ownsHandle);
    ~NativeHandle();

    native_handle_t* mHandle;
    bool mOwnsHandle;

    
    NativeHandle(const NativeHandle&);
    NativeHandle& operator=(const NativeHandle&);
};

} 

#endif 
