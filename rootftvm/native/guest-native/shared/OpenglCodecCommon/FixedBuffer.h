

#ifndef _FIXED_BUFFER_H
#define _FIXED_BUFFER_H

#include <cutils/log.h>

class FixedBuffer {
public:
    FixedBuffer(size_t initialSize = 0) {
        m_buffer = NULL;
        m_bufferLen = initialSize;
        alloc(m_bufferLen);
    }

    ~FixedBuffer() {
        delete [] m_buffer;
        m_bufferLen = 0;
    }

    void * alloc(size_t size) {
        if (m_bufferLen >= size)
            return (void *)(m_buffer);

        if (m_buffer != NULL)
            delete[] m_buffer;

        m_bufferLen = size;
        m_buffer = new unsigned char[m_bufferLen];
        if (m_buffer == NULL)
            m_bufferLen = 0;

        return m_buffer;
    }
    void *ptr() { return m_buffer; }
    size_t len() { return m_bufferLen; }
private:
    unsigned char *m_buffer;
    size_t m_bufferLen;
};

#endif
