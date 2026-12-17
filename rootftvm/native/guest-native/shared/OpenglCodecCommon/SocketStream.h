

#ifndef __SOCKET_STREAM_H
#define __SOCKET_STREAM_H

#include <stdlib.h>
#include "IOStream.h"

class SocketStream : public IOStream {
public:
    typedef enum { ERR_INVALID_SOCKET = -1000 } SocketStreamError;

    explicit SocketStream(size_t bufsize = 10000);
    virtual ~SocketStream();

    virtual int listen(unsigned short port) = 0;
    virtual SocketStream *accept() = 0;
    virtual int connect(unsigned short port) = 0;

    virtual void *allocBuffer(size_t minSize);
    virtual int commitBuffer(size_t size);
    virtual const unsigned char *readFully(void *buf, size_t len);
    virtual const unsigned char *read(void *buf, size_t *inout_len);

    bool valid() { return m_sock >= 0; }
    virtual int recv(void *buf, size_t len);
    virtual int writeFully(const void *buf, size_t len);

protected:
    int            m_sock;
    size_t         m_bufsize;
    unsigned char *m_buf;

    SocketStream(int sock, size_t bufSize);
};

#endif
