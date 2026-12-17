#ifndef _READ_BUFFER_H
#define _READ_BUFFER_H

#include "libOpenglRender/IOStream.h"

class ReadBuffer {
 public:
  ReadBuffer(size_t bufSize);
  ~ReadBuffer();
  int getData(IOStream *stream);              
  unsigned char *buf() { return m_readPtr; }  
  size_t validData() {
    return m_validData;
  }                             
  void consume(size_t amount);  
 private:
  unsigned char *m_buf;
  unsigned char *m_readPtr;
  size_t m_size;
  size_t m_validData;
};

#endif
