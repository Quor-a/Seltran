#include "ChecksumCalculatorThreadInfo.h"

#include "core/common/crash_reporter.h"
#include "core/common/lazy_instance.h"
#include "core/common/thread_store.h"

#include <stdio.h>
#include <atomic>
#include <string>

namespace {

class ChecksumCalculatorThreadStore : public ::seltran::ThreadStore {
public:
    ChecksumCalculatorThreadStore() : ::seltran::ThreadStore(NULL) {}
};

#ifdef TRACE_CHECKSUMHELPER
std::atomic<size_t> sNumInstances(0);
#endif  

}

static ::seltran::LazyInstance<ChecksumCalculatorThreadStore> s_tls =
        LAZY_INSTANCE_INIT;

static ChecksumCalculatorThreadInfo* getChecksumCalculatorThreadInfo() {
    return static_cast<ChecksumCalculatorThreadInfo*>(s_tls->get());
}

ChecksumCalculatorThreadInfo::ChecksumCalculatorThreadInfo() {
    LOG_CHECKSUMHELPER(
        "%s: Checksum thread created (%u instances)\n", __FUNCTION__,
        (size_t)sNumInstances);
    s_tls->set(this);
}

ChecksumCalculatorThreadInfo::~ChecksumCalculatorThreadInfo() {
    LOG_CHECKSUMHELPER(
        "%s: GLprotocol destroyed (%u instances)\n", __FUNCTION__,
        (size_t)sNumInstances);
    s_tls->set(NULL);
}

uint32_t ChecksumCalculatorThreadInfo::getVersion() {
    return getChecksumCalculatorThreadInfo()->m_protocol.getVersion();
}

bool ChecksumCalculatorThreadInfo::setVersion(uint32_t version) {
    return getChecksumCalculatorThreadInfo()->m_protocol.setVersion(version);
}

size_t ChecksumCalculatorThreadInfo::checksumByteSize() {
    return getChecksumCalculatorThreadInfo()->m_protocol.checksumByteSize();
}

bool ChecksumCalculatorThreadInfo::writeChecksum(void* buf,
                                                 size_t bufLen,
                                                 void* outputChecksum,
                                                 size_t outputChecksumLen) {
    ChecksumCalculator& protocol =
            getChecksumCalculatorThreadInfo()->m_protocol;
    protocol.addBuffer(buf, bufLen);
    return protocol.writeChecksum(outputChecksum, outputChecksumLen);
}

bool ChecksumCalculatorThreadInfo::validate(void* buf,
                                            size_t bufLen,
                                            void* checksum,
                                            size_t checksumLen) {
    ChecksumCalculator& protocol =
            getChecksumCalculatorThreadInfo()->m_protocol;
    protocol.addBuffer(buf, bufLen);
    return protocol.validate(checksum, checksumLen);
}

void ChecksumCalculatorThreadInfo::validOrDie(void* buf,
                                              size_t bufLen,
                                              void* checksum,
                                              size_t checksumLen,
                                              const char* message) {
    if (!validate(buf, bufLen, checksum, checksumLen)) {
        seltran_crash_reporter(seltran::LogLevel::FATAL, message);
    }
}
