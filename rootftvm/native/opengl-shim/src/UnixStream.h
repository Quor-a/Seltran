#ifndef __UNIX_STREAM_H
#define __UNIX_STREAM_H

#include "SocketStream.h"

class UnixStream : public SocketStream {
public:
    explicit UnixStream(size_t bufsize = 10000);
    virtual int listen(char addrstr[MAX_ADDRSTR_LEN]);
    virtual SocketStream *accept();
    virtual int connect(const char* addr);
private:
    UnixStream(int sock, size_t bufSize);
};

#endif
