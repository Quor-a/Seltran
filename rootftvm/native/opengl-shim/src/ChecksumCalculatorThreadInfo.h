#pragma once

#include "ChecksumCalculator.h"

class ChecksumCalculatorThreadInfo {
public:
    ChecksumCalculatorThreadInfo();
    ~ChecksumCalculatorThreadInfo();

    static uint32_t getVersion();
    static bool setVersion(uint32_t version);

    static uint32_t getMaxVersion();
    static const char* getMaxVersionString() {
        return ChecksumCalculator::getMaxVersionStr();
    }

    static size_t checksumByteSize();
    static bool writeChecksum(void* buf,
                              size_t bufLen,
                              void* outputChecksum,
                              size_t outputChecksumLen);

    static bool validate(void* buf,
                         size_t bufLen,
                         void* checksum,
                         size_t checksumLen);
    static void validOrDie(void* buf,
                           size_t bufLen,
                           void* checksum,
                           size_t checksumLen,
                           const char* message);

private:
    ChecksumCalculator m_protocol;
};
