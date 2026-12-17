

#pragma once

#include <stdint.h>
#include <stdlib.h>

#define TRACE_CHECKSUMHELPER 0

#if TRACE_CHECKSUMHELPER
#define LOG_CHECKSUMHELPER(x...) fprintf(stderr, x)
#else
#define LOG_CHECKSUMHELPER(x...)
#endif

class ChecksumCalculator {
public:
    enum Sizes {
        kVersion1ChecksumSize = 8,
        kMaxChecksumSize = kVersion1ChecksumSize
    };

    ChecksumCalculator();

    uint32_t getVersion() const { return m_version; }

    bool setVersion(uint32_t version);

    static uint32_t getMaxVersion();

    static const char* getMaxVersionStr();
    static const char* getMaxVersionStrPrefix();

    size_t checksumByteSize() const;

    void addBuffer(const void* buf, size_t bufLen);

    bool writeChecksum(void* outputChecksum, size_t outputChecksumLen);

    void resetChecksum();

    bool validate(const void* expectedChecksum, size_t expectedChecksumLen);
protected:
    uint32_t m_version;

    uint32_t m_numRead;
    uint32_t m_numWrite;

    bool m_isEncodingChecksum;
private:

    uint32_t computeV1Checksum();

    uint32_t m_v1BufferTotalLength;
};
