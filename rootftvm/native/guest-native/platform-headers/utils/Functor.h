















#ifndef ANDROID_FUNCTOR_H
#define ANDROID_FUNCTOR_H

#include <utils/Errors.h>

namespace  android {

class Functor {
public:
    Functor() {}
    virtual ~Functor() {}
    virtual status_t operator ()(int , void* ) { return NO_ERROR; }
};

}; 

#endif 
