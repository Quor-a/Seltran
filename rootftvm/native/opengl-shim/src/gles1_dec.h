
#ifndef GUARD_gles1_decoder_context_t
#define GUARD_gles1_decoder_context_t

#include "IOStream.h" 
#include "gles1_server_context.h"

#include "core/common/logging.h"

struct gles1_decoder_context_t : public gles1_server_context_t {

	size_t decode(void *buf, size_t bufsize, IOStream *stream);

};

#endif  
