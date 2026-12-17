#include "UnixStream.h"
#include "seltran_paths.h"
#include "core/common/sockets.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/socket.h>

static const char* mainSockPath() {
    static char path[320];
    snprintf(path, sizeof(path), "%s/rootfs/opengles", seltran_data_dir());
    return path;
}

UnixStream::UnixStream(size_t bufSize) : SocketStream(bufSize) {}
UnixStream::UnixStream(int sock, size_t bufSize) : SocketStream(sock, bufSize) {}

int UnixStream::listen(char addrstr[MAX_ADDRSTR_LEN]) {
    unlink(mainSockPath());
    m_sock = seltran::socketLocalServer(mainSockPath(), SOCK_STREAM);
    if (!valid()) return int(ERR_INVALID_SOCKET);
    snprintf(addrstr, MAX_ADDRSTR_LEN, "%s", mainSockPath());
    return 0;
}

SocketStream* UnixStream::accept() {
    int client = seltran::socketAccept(m_sock);
    if (client < 0) return NULL;
    return new UnixStream(client, m_bufsize);
}

int UnixStream::connect(const char* addr) {
    const char* path = (addr && addr[0]) ? addr : mainSockPath();
    m_sock = seltran::socketLocalClient(path, SOCK_STREAM);
    if (!valid()) return int(ERR_INVALID_SOCKET);
    return 0;
}
