#include "RenderThreadInfo.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcast-align"
#include "core/common/lazy_instance.h"
#include "core/common/thread_store.h"
#pragma GCC diagnostic pop

namespace {
class ThreadInfoStore : public ::seltran::ThreadStore {
 public:
  ThreadInfoStore() : ::seltran::ThreadStore(NULL) {}
};
}

static ::seltran::LazyInstance<ThreadInfoStore> s_tls = LAZY_INSTANCE_INIT;

RenderThreadInfo::RenderThreadInfo() { s_tls->set(this); }

RenderThreadInfo::~RenderThreadInfo() { s_tls->set(NULL); }

RenderThreadInfo* RenderThreadInfo::get() {
  return static_cast<RenderThreadInfo*>(s_tls->get());
}
