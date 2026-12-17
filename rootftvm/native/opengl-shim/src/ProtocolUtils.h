#ifndef SELTRAN_PROTOCOL_UTILS_H
#define SELTRAN_PROTOCOL_UTILS_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

namespace seltran {

#define COMPILE_ASSERT(cond)  static char kAssert##__LINE__[1 - 2 * !(cond)] __attribute__((unused)) = { 0 }

template <typename T> struct is_pointer {
    static const bool value = false;
};

template <typename T> struct is_pointer<T*> {
    static const bool value = true;
};

template <typename T, typename S, bool IS_POINTER>
struct UnpackerT {};

template <typename T, typename S>
struct UnpackerT<T,S,false> {
    static inline T unpack(const void* ptr) {
        COMPILE_ASSERT(sizeof(T) == sizeof(S));
        return (T)(*(S*)(ptr));
    }
};

template <typename T, typename S>
struct UnpackerT<T,S,true> {
    static inline T unpack(const void* ptr) {
        return (T)(uintptr_t)(*(S*)(ptr));
    }
};

template <>
struct UnpackerT<float,uint32_t,false> {
    static inline float unpack(const void* ptr) {
        union {
            float f;
            uint32_t u;
        } v;
        v.u = *(uint32_t*)(ptr);
        return v.f;
    }
};

template <>
struct UnpackerT<double,uint64_t,false> {
    static inline double unpack(const void* ptr) {
        union {
            double d;
            uint32_t u;
        } v;
        v.u = *(uint64_t*)(ptr);
        return v.d;
    }
};

template <>
struct UnpackerT<ssize_t,uint32_t,false> {
    static inline ssize_t unpack(const void* ptr) {
        return (ssize_t)*(int32_t*)(ptr);
    }
};

template <typename T, typename S>
inline T Unpack(const void* ptr) {
    return UnpackerT<T, S, is_pointer<T>::value>::unpack(ptr);
}

class InputBuffer {
public:
    InputBuffer(const void* input, size_t size, size_t align = 8) :
            mBuff(input), mIsCopy(false) {
        if (((uintptr_t)input & (align - 1U)) != 0) {
            void* newBuff = malloc(size);
            memcpy(newBuff, input, size);
            mBuff = newBuff;
            mIsCopy = true;
        }
    }

    ~InputBuffer() {
        if (mIsCopy) {
            free((void*)mBuff);
        }
    }

    const void* get() const {
        return mBuff;
    }

private:
    const void* mBuff;
    bool mIsCopy;
};

class OutputBuffer {
public:
    OutputBuffer(unsigned char* ptr, size_t size, size_t align = 8) :
            mOrgBuff(ptr), mBuff(ptr), mSize(size) {
        if (((uintptr_t)ptr & (align - 1U)) != 0) {
            void* newBuff = calloc(1, size);
            mBuff = newBuff;
        }
    }

    ~OutputBuffer() {
        if (mBuff != mOrgBuff) {
            free(mBuff);
        }
    }

    void* get() const {
        return mBuff;
    }

    void flush() {
        if (mBuff != mOrgBuff) {
            memcpy(mOrgBuff, mBuff, mSize);
        }
    }
private:
    unsigned char* mOrgBuff;
    void* mBuff;
    size_t mSize;
};

}  

#endif  
