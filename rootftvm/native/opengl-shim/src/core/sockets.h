
#ifndef SELTRAN_COMMON_SOCKETS_H
#define SELTRAN_COMMON_SOCKETS_H

namespace seltran {

void socketTcpDisableNagle(int s);

int socketGetPort(int s);

int socketLocalServer(const char* path, int socketType);

int socketLocalClient(const char* path, int socketType);

int socketTcpLoopbackServer(int port, int socketType);

int socketTcpLoopbackClient(int port, int socketType);

int socketTcpClient(const char* hostname, int port, int socketType);

int socketAccept(int serverSocket);

}  

#endif  
