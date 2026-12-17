#ifndef SELTRAN_UNIX_STREAM_H
#define SELTRAN_UNIX_STREAM_H
#include "SocketStream.h"
class UnixStream : public SocketStream {
public:
    explicit UnixStream(size_t bufsize = 10000);
    virtual int listen(unsigned short port);
    virtual SocketStream *accept();
    virtual int connect(const char* path);
    virtual int connect(unsigned short port);
private:
    UnixStream(int sock, size_t bufSize);
};
#endif
