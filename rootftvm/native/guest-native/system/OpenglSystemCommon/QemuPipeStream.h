

#ifndef __QEMU_PIPE_STREAM_H
#define __QEMU_PIPE_STREAM_H

#include <stdlib.h>
#include "IOStream.h"

class QemuPipeStream : public IOStream {
public:
    typedef enum { ERR_INVALID_SOCKET = -1000 } QemuPipeStreamError;

    explicit QemuPipeStream(size_t bufsize = 10000);
    ~QemuPipeStream();
    int connect(void);

    virtual void *allocBuffer(size_t minSize);
    virtual int commitBuffer(size_t size);
    virtual const unsigned char *readFully( void *buf, size_t len);
    virtual const unsigned char *read( void *buf, size_t *inout_len);

    bool valid() { return m_sock >= 0; }
    int recv(void *buf, size_t len);

    virtual int writeFully(const void *buf, size_t len);

    int getSocket() const;
private:
    int m_sock;
    size_t m_bufsize;
    unsigned char *m_buf;
    QemuPipeStream(int sock, size_t bufSize);
};

#endif
