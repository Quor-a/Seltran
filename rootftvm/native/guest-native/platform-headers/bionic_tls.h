#ifndef _STUB_BIONIC_TLS_H
#define _STUB_BIONIC_TLS_H
#include <stdint.h>
#define TLS_SLOT_OPENGL 4
static inline void** __get_tls() { void** tls; __asm__("mrs %0, tpidr_el0" : "=r"(tls)); return tls; }
#endif
