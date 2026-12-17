

#ifndef _CLIENT_APIS_EXTS_H
#define _CLIENT_APIS_EXTS_H

#include "EGLClientIface.h"

namespace ClientAPIExts
{

void initClientFuncs(const EGLClient_glesInterface *iface, int idx);
void* getProcAddress(const char *fname);

}

#endif
