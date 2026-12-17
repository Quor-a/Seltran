















#ifndef __CUTILS_QTAGUID_H
#define __CUTILS_QTAGUID_H

#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif






extern int qtaguid_tagSocket(int sockfd, int tag, uid_t uid);




extern int qtaguid_untagSocket(int sockfd);






extern int qtaguid_setCounterSet(int counterSetNum, uid_t uid);










extern int qtaguid_deleteTagData(int tag, uid_t uid);





extern int qtaguid_setPacifier(int on);

#ifdef __cplusplus
}
#endif

#endif 
