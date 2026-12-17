#pragma once

#include <memory>

namespace seltran {

template <class T>
using SmartPtr = std::shared_ptr<T>;

}  
