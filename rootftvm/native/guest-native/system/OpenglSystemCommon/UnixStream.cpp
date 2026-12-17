#include "UnixStream.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>

UnixStream::UnixStream(size_t bufSize) : SocketStream(bufSize) {}
UnixStream::UnixStream(int sock, size_t bufSize) : SocketStream(sock, bufSize) {}

int UnixStream::listen(unsigned short port) {
    (void)port;
    return int(ERR_INVALID_SOCKET);
}

SocketStream* UnixStream::accept() {
    return NULL;
}

int UnixStream::connect(unsigned short port) {
    (void)port;
    return int(ERR_INVALID_SOCKET);
}

int UnixStream::connect(const char* path) {
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (!path || strlen(path) >= sizeof(addr.sun_path)) return int(ERR_INVALID_SOCKET);
    strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);
    int s = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) return int(ERR_INVALID_SOCKET);
    if (::connect(s, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        ::close(s);
        return int(ERR_INVALID_SOCKET);
    }
    m_sock = s;
    return 0;
}
