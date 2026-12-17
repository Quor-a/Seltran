
#ifndef SELTRAN_COMMON_THREAD_STORE_H
#define SELTRAN_COMMON_THREAD_STORE_H

#ifdef _WIN32
#  define WIN32_LEAN_AND_MEAN 1
#  include <windows.h>
#else
#  include <pthread.h>
#endif

namespace seltran {

class ThreadStore {
public:
    typedef void (Destructor)(void* value);

    explicit ThreadStore(Destructor* destroy);

    ~ThreadStore();

#ifdef _WIN32
    void* get() const;
#else
    inline void* get() const {
        return pthread_getspecific(mKey);
    }
#endif

#ifdef _WIN32
    void set(void* value);
#else
    inline void set(void* value) {
        pthread_setspecific(mKey, value);
    }
#endif

#ifdef _WIN32
    static void OnThreadExit();
#else
    static inline void OnThreadExit() {}
#endif

private:
    ThreadStore();
    ThreadStore(const ThreadStore&);
    ThreadStore& operator=(const ThreadStore&);

#ifdef _WIN32
    int mKey;
#else
    pthread_key_t mKey;
#endif
};

}  

#endif  
