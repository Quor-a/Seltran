#include "TcpStream.h"
#include "core/common/sockets.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>

#ifndef _WIN32
#include <netinet/in.h>
#include <netinet/tcp.h>
#else
#include <ws2tcpip.h>
#endif

#define LISTEN_BACKLOG 4

TcpStream::TcpStream(size_t bufSize) : SocketStream(bufSize) {}

TcpStream::TcpStream(int sock, size_t bufSize) :
    SocketStream(sock, bufSize) {
    seltran::socketTcpDisableNagle(sock);
}

int TcpStream::listen(char addrstr[MAX_ADDRSTR_LEN]) {
    m_sock = seltran::socketTcpLoopbackServer(0, SOCK_STREAM);
    if (!valid())
        return int(ERR_INVALID_SOCKET);

    int port = seltran::socketGetPort(m_sock);
    if (port < 0) {
        ::close(m_sock);
        return int(ERR_INVALID_SOCKET);
    }

    snprintf(addrstr, MAX_ADDRSTR_LEN - 1, "%hu", port);
    addrstr[MAX_ADDRSTR_LEN-1] = '\0';

    return 0;
}

SocketStream * TcpStream::accept() {
    int clientSock = seltran::socketAccept(m_sock);
    if (clientSock < 0)
        return NULL;

    return new TcpStream(clientSock, m_bufsize);
}

int TcpStream::connect(const char* addr) {
    int port = atoi(addr);
    m_sock = seltran::socketTcpLoopbackClient(port, SOCK_STREAM);
    return valid() ? 0 : -1;
}

int TcpStream::connect(const char* hostname, unsigned short port)
{
    m_sock = seltran::socketTcpClient(hostname, port, SOCK_STREAM);
    return valid() ? 0 : -1;
}
