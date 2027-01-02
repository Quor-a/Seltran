/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uk_math_algo.h - ukernel kernel mathematics / algorithms (phase1)
 *
 * Clean-room header-only core: integer numerics (isqrt/gcd/lcm/saturating/
 * muldiv), Q16.16 fixed point, checksums (CRC32 IEEE + CRC32C, FNV-1a),
 * splitmix64 PRNG step, bit utilities, heapsort and binary search.
 * Only public algorithm ideas are used; no third-party code is copied.
 * SELinux allow-only posture is unaffected: this header makes no policy
 * decision. Write/read/delete capability is untouched.
 */
#ifndef UK_MATH_ALGO_H
#define UK_MATH_ALGO_H

#include <stddef.h>
#include <stdint.h>

/* ---- bit utilities (portable, no compiler builtin dependency) ---- */
static inline int uk_ma_popcount64(uint64_t x) {
  x = x - ((x >> 1) & 0x5555555555555555ULL);
  x = (x & 0x3333333333333333ULL) + ((x >> 2) & 0x3333333333333333ULL);
  x = (x + (x >> 4)) & 0x0f0f0f0f0f0f0f0fULL;
  return (int)((x * 0x0101010101010101ULL) >> 56);
}
static inline int uk_ma_clz64(uint64_t x) {
  int n = 0;
  if (!x) return 64;
  if (!(x >> 32)) { n += 32; x <<= 32; }
  if (!(x >> 48)) { n += 16; x <<= 16; }
  if (!(x >> 56)) { n += 8;  x <<= 8;  }
  if (!(x >> 60)) { n += 4;  x <<= 4;  }
  if (!(x >> 62)) { n += 2;  x <<= 2;  }
  if (!(x >> 63)) { n += 1; }
  return n;
}
static inline int uk_ma_ctz64(uint64_t x) {
  int n = 0;
  if (!x) return 64;
  if (!(x & 0xffffffffULL)) { n += 32; x >>= 32; }
  if (!(x & 0xffffULL))     { n += 16; x >>= 16; }
  if (!(x & 0xffULL))       { n += 8;  x >>= 8;  }
  if (!(x & 0xfULL))        { n += 4;  x >>= 4;  }
  if (!(x & 0x3ULL))        { n += 2;  x >>= 2;  }
  if (!(x & 0x1ULL))        { n += 1; }
  return n;
}

/* ---- integer numerics ---- */
static inline uint64_t uk_ma_isqrt64(uint64_t x) {
  uint64_t r = 0, bit = 1ULL << 62;
  while (bit > x) bit >>= 2;
  while (bit) {
    if (x >= r + bit) { x -= r + bit; r = (r >> 1) + bit; }
    else r >>= 1;
    bit >>= 2;
  }
  return r;
}
static inline uint64_t uk_ma_gcd64(uint64_t a, uint64_t b) {
  while (b) { uint64_t t = a % b; a = b; b = t; }
  return a;
}
/* 0 on zero operand or overflow (documented sentinel). */
static inline uint64_t uk_ma_lcm64_checked(uint64_t a, uint64_t b) {
  if (!a || !b) return 0;
  uint64_t q = a / uk_ma_gcd64(a, b);
  if (q > UINT64_MAX / b) return 0;
  return q * b;
}
static inline int64_t uk_ma_sat_add64(int64_t a, int64_t b) {
  if (b > 0 && a > INT64_MAX - b) return INT64_MAX;
  if (b < 0 && a < INT64_MIN - b) return INT64_MIN;
  return a + b;
}
static inline int64_t uk_ma_sat_sub64(int64_t a, int64_t b) {
  if (b < 0 && a > INT64_MAX + b) return INT64_MAX;
  if (b > 0 && a < INT64_MIN + b) return INT64_MIN;
  return a - b;
}
static inline int64_t uk_ma_sat_mul64(int64_t a, int64_t b) {
#if defined(__SIZEOF_INT128__)
  __int128 v = (__int128)a * (__int128)b;
  if (v > INT64_MAX) return INT64_MAX;
  if (v < INT64_MIN) return INT64_MIN;
  return (int64_t)v;
#else
  if (a && b) {
    if (a > 0 && b > 0 && a > INT64_MAX / b) return INT64_MAX;
    if (a < 0 && b < 0 && a < INT64_MAX / b) return INT64_MAX;
    if (a > 0 && b < 0 && b < INT64_MIN / a) return INT64_MIN;
    if (a < 0 && b > 0 && a < INT64_MIN / b) return INT64_MIN;
  }
  return a * b;
#endif
}
/* truncating (a*b)/c, saturated; c==0 saturates by sign of a*b. */
static inline int64_t uk_ma_muldiv64(int64_t a, int64_t b, int64_t c) {
#if defined(__SIZEOF_INT128__)
  if (!c) return ((a < 0) != (b < 0)) ? INT64_MIN : INT64_MAX;
  __int128 v = (__int128)a * (__int128)b / (__int128)c;
  if (v > INT64_MAX) return INT64_MAX;
  if (v < INT64_MIN) return INT64_MIN;
  return (int64_t)v;
#else
  (void)a; (void)b; (void)c;
  return 0; /* no __int128: caller must not rely (documented) */
#endif
}

/* ---- Q16.16 fixed point, saturating ---- */
static inline int32_t uk_ma_q16_mul(int32_t a, int32_t b) {
  int64_t v = ((int64_t)a * (int64_t)b) >> 16;
  if (v > INT32_MAX) return INT32_MAX;
  if (v < INT32_MIN) return INT32_MIN;
  return (int32_t)v;
}
static inline int32_t uk_ma_q16_div(int32_t a, int32_t b) {
  if (!b) return a >= 0 ? INT32_MAX : INT32_MIN;
  int64_t v = ((int64_t)a << 16) / (int64_t)b;
  if (v > INT32_MAX) return INT32_MAX;
  if (v < INT32_MIN) return INT32_MIN;
  return (int32_t)v;
}

/* ---- checksums / hash (bitwise, table-free; incremental) ---- */
static inline uint32_t uk_ma_crc32_update(uint32_t crc, const uint8_t *p, size_t n) {
  crc = ~crc;
  for (size_t i = 0; i < n; i++) {
    crc ^= p[i];
    for (int k = 0; k < 8; k++)
      crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(crc & 1u)));
  }
  return ~crc;
}
static inline uint32_t uk_ma_crc32(const uint8_t *p, size_t n) {
  return uk_ma_crc32_update(0, p, n);
}
static inline uint32_t uk_ma_crc32c_update(uint32_t crc, const uint8_t *p, size_t n) {
  crc = ~crc;
  for (size_t i = 0; i < n; i++) {
    crc ^= p[i];
    for (int k = 0; k < 8; k++)
      crc = (crc >> 1) ^ (0x82F63B78u & (uint32_t)(-(int32_t)(crc & 1u)));
  }
  return ~crc;
}
static inline uint32_t uk_ma_crc32c(const uint8_t *p, size_t n) {
  return uk_ma_crc32c_update(0, p, n);
}
static inline uint64_t uk_ma_fnv1a64(const uint8_t *p, size_t n) {
  uint64_t h = 0xcbf29ce484222325ULL;
  for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 0x100000001b3ULL; }
  return h;
}

/* ---- PRNG step (splitmix64; not a CSPRNG) ---- */
static inline uint64_t uk_ma_splitmix64_next(uint64_t *state) {
  uint64_t z = (*state += 0x9E3779B97F4A7C15ULL);
  z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
  z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
  return z ^ (z >> 31);
}

/* ---- sort / search ---- */
static inline void uk_ma_sort_u64(uint64_t *a, size_t n) { /* heapsort */
  if (n < 2) return;
  for (size_t start = n / 2; start-- > 0; ) {
    size_t root = start;
    for (;;) {
      size_t child = 2 * root + 1;
      if (child >= n) break;
      if (child + 1 < n && a[child] < a[child + 1]) child++;
      if (a[root] >= a[child]) break;
      uint64_t t = a[root]; a[root] = a[child]; a[child] = t;
      root = child;
    }
  }
  for (size_t end = n - 1; end > 0; end--) {
    uint64_t t = a[0]; a[0] = a[end]; a[end] = t;
    size_t root = 0;
    for (;;) {
      size_t child = 2 * root + 1;
      if (child >= end) break;
      if (child + 1 < end && a[child] < a[child + 1]) child++;
      if (a[root] >= a[child]) break;
      t = a[root]; a[root] = a[child]; a[child] = t;
      root = child;
    }
  }
}
static inline int64_t uk_ma_bsearch_u64(const uint64_t *a, size_t n, uint64_t key) {
  size_t lo = 0, hi = n;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    if (a[mid] < key) lo = mid + 1;
    else if (a[mid] > key) hi = mid;
    else return (int64_t)mid;
  }
  return -1;
}

/* ---- phase2: CRC slice-by-8 table face (caller-owned table) ---- */
/* Table is built from the reflected polynomial at init; the bitwise
 * uk_ma_crc32/uk_ma_crc32c above remain the correctness baseline and
 * the fast face must agree with them bit for bit (gate phase2). */
typedef struct { uint32_t t[8][256]; } uk_ma_crc_table_t;
static inline void uk_ma_crc_table_init(uk_ma_crc_table_t *tb, uint32_t poly) {
  for (uint32_t i = 0; i < 256; i++) {
    uint32_t c = i;
    for (int k = 0; k < 8; k++)
      c = (c >> 1) ^ (poly & (uint32_t)(-(int32_t)(c & 1u)));
    tb->t[0][i] = c;
  }
  for (int k = 1; k < 8; k++)
    for (uint32_t i = 0; i < 256; i++)
      tb->t[k][i] = (tb->t[k - 1][i] >> 8) ^ tb->t[0][tb->t[k - 1][i] & 0xffu];
}
static inline uint32_t uk_ma_crc_fast_update(const uk_ma_crc_table_t *tb,
                                             uint32_t crc, const uint8_t *p,
                                             size_t n) {
  crc = ~crc;
  while (n >= 8) {
    uint32_t lo = crc ^ ((uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                         ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24));
    crc = tb->t[7][lo & 0xffu] ^ tb->t[6][(lo >> 8) & 0xffu] ^
          tb->t[5][(lo >> 16) & 0xffu] ^ tb->t[4][lo >> 24] ^
          tb->t[3][p[4]] ^ tb->t[2][p[5]] ^ tb->t[1][p[6]] ^ tb->t[0][p[7]];
    p += 8; n -= 8;
  }
  while (n--) crc = tb->t[0][(crc ^ *p++) & 0xffu] ^ (crc >> 8);
  return ~crc;
}
/* Named wrappers: table must have been init'ed with the matching poly. */
static inline uint32_t uk_ma_crc32_fast_update(const uk_ma_crc_table_t *tb,
                                               uint32_t crc, const uint8_t *p,
                                               size_t n) {
  return uk_ma_crc_fast_update(tb, crc, p, n);
}
static inline uint32_t uk_ma_crc32_fast(const uk_ma_crc_table_t *tb,
                                        const uint8_t *p, size_t n) {
  return uk_ma_crc_fast_update(tb, 0, p, n);
}
static inline uint32_t uk_ma_crc32c_fast_update(const uk_ma_crc_table_t *tb,
                                                uint32_t crc, const uint8_t *p,
                                                size_t n) {
  return uk_ma_crc_fast_update(tb, crc, p, n);
}
static inline uint32_t uk_ma_crc32c_fast(const uk_ma_crc_table_t *tb,
                                         const uint8_t *p, size_t n) {
  return uk_ma_crc_fast_update(tb, 0, p, n);
}

/* ---- phase2: LEB128 varint + zigzag (protobuf-style wire shape) ---- */
/* encode writes at most 10 bytes, returns byte count.
 * decode returns 0 ok, -1 truncated (continuation past end),
 * -2 overflow (more than 10 bytes or value bits beyond 64).
 * Non-canonical encodings (leading zero groups) are accepted.
 * *out is written only on success. */
static inline size_t uk_ma_varint_encode_u64(uint64_t v, uint8_t *out) {
  size_t n = 0;
  while (v >= 0x80u) { out[n++] = (uint8_t)(v | 0x80u); v >>= 7; }
  out[n++] = (uint8_t)v;
  return n;
}
static inline int uk_ma_varint_decode_u64(const uint8_t *p, size_t n,
                                          uint64_t *out) {
  uint64_t v = 0;
  for (size_t i = 0; i < n && i < 10; i++) {
    if (i == 9 && p[i] > 1u) return -2; /* bits beyond 64 / continuation */
    v |= (uint64_t)(p[i] & 0x7fu) << (7 * i);
    if (!(p[i] & 0x80u)) { *out = v; return 0; }
  }
  return n >= 10 ? -2 : -1;
}
static inline size_t uk_ma_varint_encode_i64(int64_t v, uint8_t *out) {
  uint64_t z = v >= 0 ? (uint64_t)v * 2u
                      : (uint64_t)(-(v + 1)) * 2u + 1u;
  return uk_ma_varint_encode_u64(z, out);
}
static inline int uk_ma_varint_decode_i64(const uint8_t *p, size_t n,
                                          int64_t *out) {
  uint64_t z;
  int rc = uk_ma_varint_decode_u64(p, n, &z);
  if (rc) return rc;
  *out = (int64_t)((z >> 1) ^ (uint64_t)(-(int64_t)(z & 1u)));
  return 0;
}

/* ---- phase3: 512-bit bignum (AVB/RSA-shape consumer face) ---- */
/* Fixed 8x64-bit limbs, little-endian limb order. Clean-room schoolbook
 * arithmetic; 64x64->128 via 32-bit halves (no __int128 dependency).
 * divmod is bitwise long division: correct, not constant-time; do not
 * use on secret operands where timing matters. Outputs may alias inputs
 * except mul_full (out must not alias a/b limbs). */
typedef struct { uint64_t w[8]; } uk_ma_bn512_t;

static inline int uk_ma_bn512_is_zero(const uk_ma_bn512_t *a) {
  uint64_t v = 0;
  for (int i = 0; i < 8; i++) v |= a->w[i];
  return v == 0;
}
static inline void uk_ma_bn512_from_u64(uk_ma_bn512_t *r, uint64_t v) {
  r->w[0] = v;
  for (int i = 1; i < 8; i++) r->w[i] = 0;
}
static inline int uk_ma_bn512_cmp(const uk_ma_bn512_t *a,
                                  const uk_ma_bn512_t *b) {
  for (int i = 7; i >= 0; i--) {
    if (a->w[i] != b->w[i]) return a->w[i] > b->w[i] ? 1 : -1;
  }
  return 0;
}
static inline unsigned uk_ma_bn512_add(uk_ma_bn512_t *r,
                                       const uk_ma_bn512_t *a,
                                       const uk_ma_bn512_t *b) {
  uint64_t carry = 0;
  for (int i = 0; i < 8; i++) {
    uint64_t s = a->w[i] + carry;
    carry = s < a->w[i] ? 1 : 0;
    s += b->w[i];
    carry |= s < b->w[i] ? 1 : 0;
    r->w[i] = s;
  }
  return (unsigned)carry;
}
static inline unsigned uk_ma_bn512_sub(uk_ma_bn512_t *r,
                                       const uk_ma_bn512_t *a,
                                       const uk_ma_bn512_t *b) {
  uint64_t borrow = 0;
  for (int i = 0; i < 8; i++) {
    uint64_t d = a->w[i] - borrow;
    borrow = d > a->w[i] ? 1 : 0;
    borrow |= d < b->w[i] ? 1 : 0;
    r->w[i] = d - b->w[i];
  }
  return (unsigned)borrow;
}
static inline void uk_ma_mul64(uint64_t a, uint64_t b,
                               uint64_t *hi, uint64_t *lo) {
  uint64_t al = a & 0xffffffffULL, ah = a >> 32;
  uint64_t bl = b & 0xffffffffULL, bh = b >> 32;
  uint64_t ll = al * bl, lh = al * bh, hl = ah * bl, hh = ah * bh;
  uint64_t mid = (ll >> 32) + (lh & 0xffffffffULL) + (hl & 0xffffffffULL);
  *lo = (mid << 32) | (ll & 0xffffffffULL);
  *hi = hh + (lh >> 32) + (hl >> 32) + (mid >> 32);
}
static inline void uk_ma_bn512_mul_full(uint64_t out[16],
                                        const uk_ma_bn512_t *a,
                                        const uk_ma_bn512_t *b) {
  for (int i = 0; i < 16; i++) out[i] = 0;
  for (int i = 0; i < 8; i++) {
    uint64_t carry = 0;
    for (int j = 0; j < 8; j++) {
      uint64_t hi, lo;
      uk_ma_mul64(a->w[i], b->w[j], &hi, &lo);
      uint64_t s = out[i + j] + carry;
      uint64_t c1 = s < out[i + j] ? 1 : 0;
      s += lo;
      c1 += s < lo ? 1 : 0;
      out[i + j] = s;
      carry = hi + c1;
    }
    out[i + 8] += carry;
  }
}
static inline void uk_ma_bn512_mul(uk_ma_bn512_t *r,
                                   const uk_ma_bn512_t *a,
                                   const uk_ma_bn512_t *b) {
  uint64_t full[16];
  uk_ma_bn512_t ta = *a, tb = *b;
  uk_ma_bn512_mul_full(full, &ta, &tb);
  for (int i = 0; i < 8; i++) r->w[i] = full[i];
}
static inline void uk_ma_bn512_shl(uk_ma_bn512_t *r,
                                   const uk_ma_bn512_t *a, unsigned bits) {
  uk_ma_bn512_t t = *a;
  for (int i = 0; i < 8; i++) r->w[i] = 0;
  if (bits >= 512) return;
  unsigned limb = bits / 64, rem = bits % 64;
  for (int i = 7; i >= 0; i--) {
    uint64_t v = 0;
    int src = i - (int)limb;
    if (src >= 0) {
      v = t.w[src] << rem;
      if (rem && src > 0) v |= t.w[src - 1] >> (64 - rem);
    }
    r->w[i] = v;
  }
}
static inline void uk_ma_bn512_shr(uk_ma_bn512_t *r,
                                   const uk_ma_bn512_t *a, unsigned bits) {
  uk_ma_bn512_t t = *a;
  for (int i = 0; i < 8; i++) r->w[i] = 0;
  if (bits >= 512) return;
  unsigned limb = bits / 64, rem = bits % 64;
  for (int i = 0; i < 8; i++) {
    uint64_t v = 0;
    int src = i + (int)limb;
    if (src < 8) {
      v = t.w[src] >> rem;
      if (rem && src < 7) v |= t.w[src + 1] << (64 - rem);
    }
    r->w[i] = v;
  }
}
/* returns 0 ok, -1 divide by zero (q/r untouched on failure) */
static inline int uk_ma_bn512_divmod(uk_ma_bn512_t *q, uk_ma_bn512_t *r,
                                     const uk_ma_bn512_t *a,
                                     const uk_ma_bn512_t *b) {
  if (uk_ma_bn512_is_zero(b)) return -1;
  uk_ma_bn512_t rem, quo, ta = *a, tb = *b;
  uk_ma_bn512_from_u64(&rem, 0);
  uk_ma_bn512_from_u64(&quo, 0);
  for (int i = 511; i >= 0; i--) {
    uk_ma_bn512_shl(&rem, &rem, 1);
    rem.w[0] |= (ta.w[i / 64] >> (i % 64)) & 1ULL;
    if (uk_ma_bn512_cmp(&rem, &tb) >= 0) {
      uk_ma_bn512_sub(&rem, &rem, &tb);
      quo.w[i / 64] |= 1ULL << (i % 64);
    }
  }
  if (q) *q = quo;
  if (r) *r = rem;
  return 0;
}
static inline void uk_ma_bn512_import_be(uk_ma_bn512_t *r,
                                         const uint8_t in[64]) {
  for (int i = 0; i < 8; i++) {
    uint64_t v = 0;
    for (int j = 0; j < 8; j++) v = (v << 8) | in[i * 8 + j];
    r->w[7 - i] = v;
  }
}
static inline void uk_ma_bn512_export_be(const uk_ma_bn512_t *a,
                                         uint8_t out[64]) {
  for (int i = 0; i < 8; i++) {
    uint64_t v = a->w[7 - i];
    for (int j = 7; j >= 0; j--) { out[i * 8 + j] = (uint8_t)v; v >>= 8; }
  }
}
static inline void uk_ma_bn512_import_le(uk_ma_bn512_t *r,
                                         const uint8_t in[64]) {
  for (int i = 0; i < 8; i++) {
    uint64_t v = 0;
    for (int j = 7; j >= 0; j--) v = (v << 8) | in[i * 8 + j];
    r->w[i] = v;
  }
}
static inline void uk_ma_bn512_export_le(const uk_ma_bn512_t *a,
                                         uint8_t out[64]) {
  for (int i = 0; i < 8; i++) {
    uint64_t v = a->w[i];
    for (int j = 0; j < 8; j++) { out[i * 8 + j] = (uint8_t)v; v >>= 8; }
  }
}

/* ---- phase3: Adler32 (zlib-shape checksum, seed 1) ---- */
static inline uint32_t uk_ma_adler32_update(uint32_t adler,
                                            const uint8_t *p, size_t n) {
  uint32_t a = adler & 0xffffu, b = (adler >> 16) & 0xffffu;
  while (n) {
    size_t chunk = n < 5552 ? n : 5552; /* defer mod, no 32-bit overflow */
    n -= chunk;
    while (chunk--) { a += *p++; b += a; }
    a %= 65521u; b %= 65521u;
  }
  return (b << 16) | a;
}

/* ---- phase3: varint streaming decoder (fragmented input) ---- */
/* feed returns 1 complete (value ready), 0 need more, -2 overflow
 * (sticky: further feeds keep returning -2 until re-init).
 * Non-canonical encodings accepted, same as one-shot decode. */
typedef struct { uint64_t value; unsigned n; int err; } uk_ma_varint_stream_t;
static inline void uk_ma_varint_stream_init(uk_ma_varint_stream_t *st) {
  st->value = 0; st->n = 0; st->err = 0;
}
static inline int uk_ma_varint_stream_feed(uk_ma_varint_stream_t *st,
                                           uint8_t byte) {
  if (st->err) return -2;
  if (st->n == 9 && byte > 1u) { st->err = 1; return -2; }
  st->value |= (uint64_t)(byte & 0x7fu) << (7 * st->n);
  st->n++;
  return (byte & 0x80u) ? 0 : 1;
}

/* ---- phase4: bn512 modular arithmetic (AVB/RSA-shape consumer) ---- */
/* modadd/modsub/modmul/modpow/modinv + gcd/bitlen. Inputs may be >= m
 * (reduced first); outputs in [0, m). m == 0 -> -1, output untouched;
 * modinv with gcd(a, m) != 1 -> -2, output untouched; modinv mod 1 = 0.
 * Constant-time posture, stated plainly: ct_select/ct_is_zero_mask are
 * branch-free and modpow scans a fixed 512 exponent bits with masked
 * selection, but the underlying bitwise reduction/divmod branches on
 * operand values, so this is NOT a constant-time cryptographic
 * implementation and must not be used where secret-operand timing
 * matters. Barrett/Montgomery reduction remains a later evaluation. */
static inline unsigned uk_ma_bn512_bitlen(const uk_ma_bn512_t *a) {
  for (int i = 7; i >= 0; i--)
    if (a->w[i]) return (unsigned)(i * 64 + 64 - uk_ma_clz64(a->w[i]));
  return 0;
}
static inline uint64_t uk_ma_bn512_ct_is_zero_mask(const uk_ma_bn512_t *a) {
  uint64_t v = 0;
  for (int i = 0; i < 8; i++) v |= a->w[i];
  /* all-ones iff v == 0, branch-free */
  return (uint64_t)(-(int64_t)((v | (0 - v)) >> 63)) ^ ~(uint64_t)0;
}
static inline void uk_ma_bn512_ct_select(uk_ma_bn512_t *r,
                                         const uk_ma_bn512_t *a,
                                         const uk_ma_bn512_t *b,
                                         uint64_t take_a) {
  uint64_t mask = (uint64_t)(-(int64_t)(take_a & 1u));
  for (int i = 0; i < 8; i++)
    r->w[i] = (a->w[i] & mask) | (b->w[i] & ~mask);
}
/* reduce 16-limb value modulo m (m != 0) into out; bitwise long division */
static inline void uk_ma_bn512_red1024(uk_ma_bn512_t *out,
                                       const uint64_t in[16],
                                       const uk_ma_bn512_t *m) {
  uint64_t rem[9] = {0, 0, 0, 0, 0, 0, 0, 0, 0};
  for (int i = 1023; i >= 0; i--) {
    uint64_t carry = (in[i / 64] >> (i % 64)) & 1ULL;
    for (int j = 0; j < 9; j++) {
      uint64_t next = rem[j] >> 63;
      rem[j] = (rem[j] << 1) | carry;
      carry = next;
    }
    int ge = rem[8] != 0;
    if (!ge) {
      ge = 1;
      for (int j = 7; j >= 0; j--) {
        if (rem[j] != m->w[j]) { ge = rem[j] > m->w[j]; break; }
      }
    }
    if (ge) {
      uint64_t borrow = 0;
      for (int j = 0; j < 8; j++) {
        uint64_t d = rem[j] - borrow;
        borrow = d > rem[j] ? 1 : 0;
        borrow |= d < m->w[j] ? 1 : 0;
        rem[j] = d - m->w[j];
      }
      rem[8] -= borrow;
    }
  }
  for (int j = 0; j < 8; j++) out->w[j] = rem[j];
}
static inline void uk_ma_bn512_reduce(uk_ma_bn512_t *r,
                                      const uk_ma_bn512_t *a,
                                      const uk_ma_bn512_t *m) {
  uint64_t in[16] = {0};
  for (int i = 0; i < 8; i++) in[i] = a->w[i];
  uk_ma_bn512_red1024(r, in, m);
}
static inline int uk_ma_bn512_modadd(uk_ma_bn512_t *r,
                                     const uk_ma_bn512_t *a,
                                     const uk_ma_bn512_t *b,
                                     const uk_ma_bn512_t *m) {
  if (uk_ma_bn512_is_zero(m)) return -1;
  uk_ma_bn512_t ra, rb, sum, sub;
  uk_ma_bn512_reduce(&ra, a, m);
  uk_ma_bn512_reduce(&rb, b, m);
  unsigned carry = uk_ma_bn512_add(&sum, &ra, &rb);
  uk_ma_bn512_sub(&sub, &sum, m);
  uk_ma_bn512_ct_select(r, &sub, &sum,
                        (uint64_t)(carry | (uk_ma_bn512_cmp(&sum, m) >= 0)));
  return 0;
}
static inline int uk_ma_bn512_modsub(uk_ma_bn512_t *r,
                                     const uk_ma_bn512_t *a,
                                     const uk_ma_bn512_t *b,
                                     const uk_ma_bn512_t *m) {
  if (uk_ma_bn512_is_zero(m)) return -1;
  uk_ma_bn512_t ra, rb, diff, adj;
  uk_ma_bn512_reduce(&ra, a, m);
  uk_ma_bn512_reduce(&rb, b, m);
  unsigned borrow = uk_ma_bn512_sub(&diff, &ra, &rb);
  uk_ma_bn512_add(&adj, &diff, m);
  uk_ma_bn512_ct_select(r, &adj, &diff, (uint64_t)borrow);
  return 0;
}
static inline int uk_ma_bn512_modmul(uk_ma_bn512_t *r,
                                     const uk_ma_bn512_t *a,
                                     const uk_ma_bn512_t *b,
                                     const uk_ma_bn512_t *m) {
  if (uk_ma_bn512_is_zero(m)) return -1;
  uk_ma_bn512_t ta = *a, tb = *b, tm = *m;
  uint64_t full[16];
  uk_ma_bn512_mul_full(full, &ta, &tb);
  uk_ma_bn512_red1024(r, full, &tm);
  return 0;
}
static inline int uk_ma_bn512_modpow(uk_ma_bn512_t *r,
                                     const uk_ma_bn512_t *base,
                                     const uk_ma_bn512_t *exp,
                                     const uk_ma_bn512_t *m) {
  if (uk_ma_bn512_is_zero(m)) return -1;
  uk_ma_bn512_t tm = *m, te = *exp, b, result, cand;
  uk_ma_bn512_reduce(&b, base, &tm);
  uk_ma_bn512_from_u64(&result, 1);
  uk_ma_bn512_reduce(&result, &result, &tm); /* 1 % m (0 when m == 1) */
  for (int i = 511; i >= 0; i--) {
    uk_ma_bn512_modmul(&result, &result, &result, &tm);
    uk_ma_bn512_modmul(&cand, &result, &b, &tm);
    uk_ma_bn512_ct_select(&result, &cand, &result,
                          (te.w[i / 64] >> (i % 64)) & 1ULL);
  }
  *r = result;
  return 0;
}
static inline void uk_ma_bn512_gcd(uk_ma_bn512_t *r,
                                   const uk_ma_bn512_t *a,
                                   const uk_ma_bn512_t *b) {
  uk_ma_bn512_t x = *a, y = *b, rem;
  while (!uk_ma_bn512_is_zero(&y)) {
    uk_ma_bn512_divmod(NULL, &rem, &x, &y);
    x = y;
    y = rem;
  }
  *r = x;
}
/* extended Euclid, coefficients kept modulo m */
static inline int uk_ma_bn512_modinv(uk_ma_bn512_t *r,
                                     const uk_ma_bn512_t *a,
                                     const uk_ma_bn512_t *m) {
  if (uk_ma_bn512_is_zero(m)) return -1;
  uk_ma_bn512_t tm = *m, t, newt, rem, newr;
  uk_ma_bn512_from_u64(&t, 0);
  uk_ma_bn512_from_u64(&newt, 1);
  uk_ma_bn512_reduce(&newt, &newt, &tm); /* 0 when m == 1 */
  rem = tm;
  uk_ma_bn512_reduce(&newr, a, &tm);
  while (!uk_ma_bn512_is_zero(&newr)) {
    uk_ma_bn512_t q, tmp, prod;
    uk_ma_bn512_divmod(&q, &tmp, &rem, &newr);
    uk_ma_bn512_modmul(&prod, &q, &newt, &tm);
    uk_ma_bn512_modsub(&prod, &t, &prod, &tm);
    t = newt;
    newt = prod;
    rem = newr;
    newr = tmp;
  }
  uk_ma_bn512_t one;
  uk_ma_bn512_from_u64(&one, 1);
  if (uk_ma_bn512_cmp(&rem, &one) != 0) return -2;
  *r = t;
  return 0;
}

/* ---- phase5: primality (Miller-Rabin) + zlib wrapper faces ---- */
/* Clean-room from the public algorithm shape. Trial division by the
 * primes below 100 first, then Miller-Rabin with the first twelve prime
 * bases (2..37). For n < 2^64 that base set is deterministic (the known
 * bound for the first twelve primes exceeds 2^64), so uk_ma_is_prime_u64
 * is exact. For 512-bit n the same bases make it a probable-prime test:
 * a composite passing all twelve bases is not excluded by proof, and
 * the name says so. Variable-length exponent scan: NOT constant time,
 * do not use where secret-operand timing matters. */
static inline void uk_ma_bn512_modpow_var(uk_ma_bn512_t *r,
                                          const uk_ma_bn512_t *base,
                                          const uk_ma_bn512_t *exp,
                                          const uk_ma_bn512_t *m) {
  uk_ma_bn512_t b, result;
  uk_ma_bn512_reduce(&b, base, m);
  uk_ma_bn512_from_u64(&result, 1);
  uk_ma_bn512_reduce(&result, &result, m);
  unsigned bits = uk_ma_bn512_bitlen(exp);
  for (int i = (int)bits - 1; i >= 0; i--) {
    uk_ma_bn512_modmul(&result, &result, &result, m);
    if ((exp->w[i / 64] >> (i % 64)) & 1ULL)
      uk_ma_bn512_modmul(&result, &result, &b, m);
  }
  *r = result;
}
static inline int uk_ma_bn512_is_probable_prime(const uk_ma_bn512_t *n) {
  static const uint8_t small[] = {2, 3, 5, 7, 11, 13, 17, 19, 23, 29,
                                  31, 37, 41, 43, 47, 53, 59, 61, 67,
                                  71, 73, 79, 83, 89, 97};
  uk_ma_bn512_t p, rem, nm1, d, x, one;
  uk_ma_bn512_from_u64(&one, 1);
  if (uk_ma_bn512_cmp(n, &one) <= 0) return 0; /* 0, 1 not prime */
  for (size_t i = 0; i < sizeof small; i++) {
    uk_ma_bn512_from_u64(&p, small[i]);
    if (uk_ma_bn512_cmp(n, &p) == 0) return 1;
    uk_ma_bn512_divmod(NULL, &rem, n, &p);
    if (uk_ma_bn512_is_zero(&rem)) return 0;
  }
  /* n - 1 = d * 2^s with d odd; n is odd here (2 trial-divided out) */
  uk_ma_bn512_sub(&nm1, n, &one);
  d = nm1;
  unsigned s = 0;
  while ((d.w[0] & 1ULL) == 0) {
    uk_ma_bn512_shr(&d, &d, 1);
    s++;
  }
  for (size_t i = 0; i < 12; i++) {
    uk_ma_bn512_t a;
    uk_ma_bn512_from_u64(&a, small[i]);
    uk_ma_bn512_modpow_var(&x, &a, &d, n);
    if (uk_ma_bn512_cmp(&x, &one) == 0 ||
        uk_ma_bn512_cmp(&x, &nm1) == 0)
      continue;
    unsigned j;
    for (j = 1; j < s; j++) {
      uk_ma_bn512_modmul(&x, &x, &x, n);
      if (uk_ma_bn512_cmp(&x, &nm1) == 0) break;
    }
    if (j == s) return 0; /* witness: composite */
  }
  return 1;
}
static inline int uk_ma_is_prime_u64(uint64_t n) {
  uk_ma_bn512_t bn;
  uk_ma_bn512_from_u64(&bn, n);
  return uk_ma_bn512_is_probable_prime(&bn);
}

/* zlib (RFC 1950) wrapper faces: 2-byte header + Adler32 trailer.
 * Header: CMF = CINFO(7 = 32K window) | CM(8 = deflate); FLG carries
 * FLEVEL (0..3, informational), FDICT=0, and FCHECK so the 16-bit
 * big-endian value is a multiple of 31. This builds/checks the wrapper
 * only; the deflate payload itself is not produced here. */
static inline int uk_ma_zlib_header(uint8_t out[2], int flevel) {
  if (flevel < 0 || flevel > 3) return -1;
  unsigned cmf = 0x78u;
  unsigned flg = (unsigned)flevel << 6;
  unsigned rem = ((cmf << 8) | flg) % 31u;
  flg |= (31u - rem) % 31u;
  out[0] = (uint8_t)cmf;
  out[1] = (uint8_t)flg;
  return 0;
}
/* returns 0 ok (no preset dictionary), 1 ok but FDICT set (dictionary
 * id follows the header), -1 invalid (FCHECK/CM/CINFO out of range) */
static inline int uk_ma_zlib_check_header(const uint8_t in[2]) {
  unsigned v = ((unsigned)in[0] << 8) | in[1];
  if (v % 31u != 0) return -1;
  if ((in[0] & 0x0fu) != 8u) return -1;  /* CM must be deflate */
  if ((in[0] >> 4) > 7u) return -1;      /* CINFO above 32K window */
  return (in[1] & 0x20u) ? 1 : 0;
}
static inline void uk_ma_zlib_adler_trailer(uint8_t out[4], uint32_t adler) {
  out[0] = (uint8_t)(adler >> 24);
  out[1] = (uint8_t)(adler >> 16);
  out[2] = (uint8_t)(adler >> 8);
  out[3] = (uint8_t)adler;
}

/* ---- phase6: Montgomery reduction (CIOS) + next prime ---- */
/* R = 2^512. Modulus must be odd and nonzero (m == 1 accepted, every
 * result 0). mont_mul computes a*b*R^-1 mod m for a, b < m, result
 * < m, via coarsely-integrated operand scanning with a fixed limb
 * count and branch-free final conditional subtraction. This removes
 * the value-dependent bitwise division of phase4 reduction from the
 * multiply path, but it is still not a proven constant-time
 * cryptographic implementation (compiler/codegen effects unaudited);
 * do not use where secret-operand timing is the threat model without
 * that audit. Clean-room from the public algorithm shape. */
typedef struct {
  uk_ma_bn512_t m;
  uint64_t mprime;      /* -m^-1 mod 2^64 */
  uk_ma_bn512_t r2;     /* R^2 mod m, for entering Montgomery form */
} uk_ma_bn512_mont_ctx_t;

static inline int uk_ma_bn512_mont_init(uk_ma_bn512_mont_ctx_t *ctx,
                                        const uk_ma_bn512_t *m) {
  if (uk_ma_bn512_is_zero(m) || !(m->w[0] & 1ULL)) return -1;
  ctx->m = *m;
  /* Newton iteration for inverse of m mod 2^64, then negate. */
  uint64_t inv = 1;
  for (int i = 0; i < 6; i++) inv = inv * (2 - m->w[0] * inv);
  ctx->mprime = 0 - inv;
  /* r2 = 2^1024 mod m by 1024 doublings with conditional subtraction
   * on a 9-limb intermediate (x < m before each doubling). */
  uint64_t x[9] = {1, 0, 0, 0, 0, 0, 0, 0, 0};
  for (int i = 0; i < 1024; i++) {
    uint64_t carry = 0;
    for (int j = 0; j < 9; j++) {
      uint64_t next = x[j] >> 63;
      x[j] = (x[j] << 1) | carry;
      carry = next;
    }
    int ge = x[8] != 0;
    if (!ge) {
      ge = 1;
      for (int j = 7; j >= 0; j--) {
        if (x[j] != m->w[j]) { ge = x[j] > m->w[j]; break; }
      }
    }
    if (ge) {
      uint64_t borrow = 0;
      for (int j = 0; j < 8; j++) {
        uint64_t d = x[j] - borrow;
        borrow = d > x[j] ? 1 : 0;
        borrow |= d < m->w[j] ? 1 : 0;
        x[j] = d - m->w[j];
      }
      x[8] -= borrow;
    }
  }
  for (int j = 0; j < 8; j++) ctx->r2.w[j] = x[j];
  return 0;
}

static inline void uk_ma_bn512_mont_mul(const uk_ma_bn512_mont_ctx_t *ctx,
                                        uk_ma_bn512_t *r,
                                        const uk_ma_bn512_t *a,
                                        const uk_ma_bn512_t *b) {
  uint64_t t[10] = {0};
  uk_ma_bn512_t ta = *a, tb = *b;
  for (int i = 0; i < 8; i++) {
    uint64_t carry = 0;
    for (int j = 0; j < 8; j++) {
      uint64_t hi, lo;
      uk_ma_mul64(ta.w[j], tb.w[i], &hi, &lo);
      uint64_t s = t[j] + lo;
      uint64_t c = s < t[j] ? 1 : 0;
      s += carry;
      c += s < carry ? 1 : 0;
      t[j] = s;
      carry = hi + c;
    }
    uint64_t s = t[8] + carry;
    t[9] += s < t[8] ? 1 : 0;
    t[8] = s;
    uint64_t mm = t[0] * ctx->mprime;
    carry = 0;
    for (int j = 0; j < 8; j++) {
      uint64_t hi, lo;
      uk_ma_mul64(mm, ctx->m.w[j], &hi, &lo);
      uint64_t s2 = t[j] + lo;
      uint64_t c = s2 < t[j] ? 1 : 0;
      s2 += carry;
      c += s2 < carry ? 1 : 0;
      t[j] = s2;
      carry = hi + c;
    }
    s = t[8] + carry;
    t[9] += s < t[8] ? 1 : 0;
    t[8] = s;
    /* t[0] is zero by construction of mm; shift right one limb. */
    for (int j = 0; j < 9; j++) t[j] = t[j + 1];
    t[9] = 0;
  }
  /* t < 2m: branch-free conditional subtraction of m. */
  uk_ma_bn512_t tv, sub;
  for (int j = 0; j < 8; j++) tv.w[j] = t[j];
  unsigned borrow = uk_ma_bn512_sub(&sub, &tv, &ctx->m);
  uint64_t ge = (uint64_t)((t[8] != 0) | (borrow == 0));
  uk_ma_bn512_ct_select(r, &sub, &tv, ge);
}

static inline void uk_ma_bn512_to_mont(const uk_ma_bn512_mont_ctx_t *ctx,
                                       uk_ma_bn512_t *r,
                                       const uk_ma_bn512_t *a) {
  uk_ma_bn512_t red;
  uk_ma_bn512_reduce(&red, a, &ctx->m);
  uk_ma_bn512_mont_mul(ctx, r, &red, &ctx->r2);
}
static inline void uk_ma_bn512_from_mont(const uk_ma_bn512_mont_ctx_t *ctx,
                                         uk_ma_bn512_t *r,
                                         const uk_ma_bn512_t *a) {
  uk_ma_bn512_t one;
  uk_ma_bn512_from_u64(&one, 1);
  uk_ma_bn512_mont_mul(ctx, r, a, &one);
}
/* Fixed 512-bit exponent scan with masked selection, Montgomery form
 * throughout; base reduced first. Same timing caveat as mont_mul. */
static inline void uk_ma_bn512_mont_modpow(const uk_ma_bn512_mont_ctx_t *ctx,
                                           uk_ma_bn512_t *r,
                                           const uk_ma_bn512_t *base,
                                           const uk_ma_bn512_t *exp) {
  uk_ma_bn512_t te = *exp, b, result, cand, one;
  uk_ma_bn512_from_u64(&one, 1);
  uk_ma_bn512_to_mont(ctx, &b, base);
  uk_ma_bn512_to_mont(ctx, &result, &one);
  for (int i = 511; i >= 0; i--) {
    uk_ma_bn512_mont_mul(ctx, &result, &result, &result);
    uk_ma_bn512_mont_mul(ctx, &cand, &result, &b);
    uk_ma_bn512_ct_select(&result, &cand, &result,
                          (te.w[i / 64] >> (i % 64)) & 1ULL);
  }
  uk_ma_bn512_from_mont(ctx, r, &result);
}

/* Smallest prime >= n in u64; -1 (out untouched) when none exists
 * below 2^64, i.e. n above 18446744073709551557. Exact: the u64
 * primality face is deterministic (phase5). */
static inline int uk_ma_next_prime_u64(uint64_t n, uint64_t *out) {
  if (n <= 2) { *out = 2; return 0; }
  uint64_t c = n | 1ULL;
  if (c < n) return -1; /* n == UINT64_MAX, c wraps below n */
  for (;;) {
    if (uk_ma_is_prime_u64(c)) { *out = c; return 0; }
    if (c > UINT64_MAX - 2) return -1;
    c += 2;
  }
}

/* ---- phase7: Barrett reduction + mont modinv + next probable prime ---- */
/* Barrett reduction for a modulus fixed across many multiplications:
 * k = bitlen(m), mu = floor(2^(2k) / m) precomputed at init. Unlike
 * Montgomery the modulus may be even; m == 0 is rejected, m == 1
 * accepted (every result 0). Inputs may be >= m (reduced first, same
 * face as modmul); the product x = a*b < 2^(2k) is then reduced by
 * the quotient estimate qhat = ((x >> (k-1)) * mu) >> (k+1), which
 * the classic Barrett analysis bounds to q-2 <= qhat <= q, so the
 * correction loops below run at most a couple of subtractions (they
 * are written as loops so correctness does not rest on the bound).
 * This is a second, independent reduction path: gate phase7 checks
 * it differentially against Montgomery on odd moduli. Same timing
 * caveat as mont_mul: no proven constant-time claim. Clean-room from
 * the public algorithm shape. */
typedef struct {
  uk_ma_bn512_t m;
  unsigned k;           /* bitlen(m), 1..512 */
  uint64_t mu[9];       /* floor(2^(2k) / m), up to 2^(k+1) */
} uk_ma_bn512_barrett_ctx_t;

static inline int uk_ma_bn512_barrett_init(uk_ma_bn512_barrett_ctx_t *ctx,
                                           const uk_ma_bn512_t *m) {
  if (uk_ma_bn512_is_zero(m)) return -1;
  ctx->m = *m;
  ctx->k = uk_ma_bn512_bitlen(m);
  for (int j = 0; j < 9; j++) ctx->mu[j] = 0;
  /* mu = 2^(2k) / m by bitwise long division of the single-bit
   * numerator; remainder stays below 2m in 9 limbs. */
  uint64_t rem[9] = {0, 0, 0, 0, 0, 0, 0, 0, 0};
  for (int i = (int)(2 * ctx->k); i >= 0; i--) {
    uint64_t carry = (i == (int)(2 * ctx->k)) ? 1 : 0;
    for (int j = 0; j < 9; j++) {
      uint64_t next = rem[j] >> 63;
      rem[j] = (rem[j] << 1) | carry;
      carry = next;
    }
    int ge = rem[8] != 0;
    if (!ge) {
      ge = 1;
      for (int j = 7; j >= 0; j--) {
        if (rem[j] != m->w[j]) { ge = rem[j] > m->w[j]; break; }
      }
    }
    if (ge) {
      uint64_t borrow = 0;
      for (int j = 0; j < 8; j++) {
        uint64_t d = rem[j] - borrow;
        borrow = d > rem[j] ? 1 : 0;
        borrow |= d < m->w[j] ? 1 : 0;
        rem[j] = d - m->w[j];
      }
      rem[8] -= borrow;
      ctx->mu[i / 64] |= 1ULL << (i % 64);
    }
  }
  return 0;
}

/* 18-limb helpers for the Barrett estimate path (values < 2^(2k+2)). */
static inline void uk_ma_wide_shr(uint64_t out[18], const uint64_t in[18],
                                  unsigned bits) {
  unsigned limb = bits / 64, rem = bits % 64;
  for (int i = 0; i < 18; i++) {
    uint64_t v = 0;
    unsigned src = (unsigned)i + limb;
    if (src < 18) {
      v = in[src] >> rem;
      if (rem && src < 17) v |= in[src + 1] << (64 - rem);
    }
    out[i] = v;
  }
}
static inline void uk_ma_wide_mul(uint64_t out[18], const uint64_t *a,
                                  int na, const uint64_t *b, int nb) {
  for (int i = 0; i < 18; i++) out[i] = 0;
  for (int i = 0; i < na; i++) {
    uint64_t carry = 0;
    for (int j = 0; j < nb; j++) {
      uint64_t hi, lo;
      uk_ma_mul64(a[i], b[j], &hi, &lo);
      uint64_t s = out[i + j] + carry;
      uint64_t c1 = s < out[i + j] ? 1 : 0;
      s += lo;
      c1 += s < lo ? 1 : 0;
      out[i + j] = s;
      carry = hi + c1;
    }
    out[i + nb] += carry;
  }
}
static inline int uk_ma_wide_cmp_m(const uint64_t a[18],
                                   const uk_ma_bn512_t *m) {
  for (int i = 17; i >= 8; i--)
    if (a[i]) return 1;
  for (int i = 7; i >= 0; i--) {
    if (a[i] != m->w[i]) return a[i] > m->w[i] ? 1 : -1;
  }
  return 0;
}
static inline void uk_ma_wide_sub_m(uint64_t a[18],
                                    const uk_ma_bn512_t *m) {
  uint64_t borrow = 0;
  for (int i = 0; i < 8; i++) {
    uint64_t d = a[i] - borrow;
    borrow = d > a[i] ? 1 : 0;
    borrow |= d < m->w[i] ? 1 : 0;
    a[i] = d - m->w[i];
  }
  for (int i = 8; i < 18 && borrow; i++) {
    borrow = a[i] == 0 ? 1 : 0;
    a[i] -= 1;
  }
}

static inline void uk_ma_bn512_barrett_mul(
    const uk_ma_bn512_barrett_ctx_t *ctx, uk_ma_bn512_t *r,
    const uk_ma_bn512_t *a, const uk_ma_bn512_t *b) {
  uk_ma_bn512_t ra, rb;
  uk_ma_bn512_reduce(&ra, a, &ctx->m);
  uk_ma_bn512_reduce(&rb, b, &ctx->m);
  uint64_t x[18] = {0}, x1[18], prod[18], qhat[18], qm[18], rem[18];
  uk_ma_bn512_mul_full(x, &ra, &rb);
  uk_ma_wide_shr(x1, x, ctx->k - 1);
  uk_ma_wide_mul(prod, x1, 9, ctx->mu, 9);
  uk_ma_wide_shr(qhat, prod, ctx->k + 1);
  uk_ma_wide_mul(qm, qhat, 9, ctx->m.w, 8);
  /* qhat <= q by the Barrett bound, so qm <= x; the downward loop is
   * a correctness guard that should never iterate. */
  for (;;) {
    int gt = 0;
    for (int i = 17; i >= 0; i--) {
      if (qm[i] != x[i]) { gt = qm[i] > x[i]; break; }
    }
    if (!gt) break;
    uk_ma_wide_sub_m(qm, &ctx->m);
  }
  uint64_t borrow = 0;
  for (int i = 0; i < 18; i++) {
    uint64_t d = x[i] - borrow;
    borrow = d > x[i] ? 1 : 0;
    borrow |= d < qm[i] ? 1 : 0;
    rem[i] = d - qm[i];
  }
  while (uk_ma_wide_cmp_m(rem, &ctx->m) >= 0)
    uk_ma_wide_sub_m(rem, &ctx->m);
  for (int i = 0; i < 8; i++) r->w[i] = rem[i];
}

/* Fixed 512-bit exponent scan with masked selection, Barrett product
 * throughout; base reduced first. Same timing caveat as mont_mul. */
static inline void uk_ma_bn512_barrett_modpow(
    const uk_ma_bn512_barrett_ctx_t *ctx, uk_ma_bn512_t *r,
    const uk_ma_bn512_t *base, const uk_ma_bn512_t *exp) {
  uk_ma_bn512_t te = *exp, b, result, cand, one;
  uk_ma_bn512_from_u64(&one, 1);
  uk_ma_bn512_reduce(&b, base, &ctx->m);
  uk_ma_bn512_reduce(&result, &one, &ctx->m); /* 1 % m (0 when m == 1) */
  for (int i = 511; i >= 0; i--) {
    uk_ma_bn512_barrett_mul(ctx, &result, &result, &result);
    uk_ma_bn512_barrett_mul(ctx, &cand, &result, &b);
    uk_ma_bn512_ct_select(&result, &cand, &result,
                          (te.w[i / 64] >> (i % 64)) & 1ULL);
  }
  *r = result;
}

/* Inverse in Montgomery form: given a_mont = a*R mod m, produce
 * a^-1*R mod m. Returns 0 ok, -2 when gcd(a, m) != 1 (output
 * untouched); mod 1 the result is 0. Computed by leaving Montgomery
 * form, inverting with the phase4 extended-Euclid face, and
 * re-entering, so the timing caveat of that face applies. */
static inline int uk_ma_bn512_mont_modinv(const uk_ma_bn512_mont_ctx_t *ctx,
                                          uk_ma_bn512_t *r,
                                          const uk_ma_bn512_t *a_mont) {
  uk_ma_bn512_t plain, inv, out;
  uk_ma_bn512_from_mont(ctx, &plain, a_mont);
  int rc = uk_ma_bn512_modinv(&inv, &plain, &ctx->m);
  if (rc) return rc;
  uk_ma_bn512_to_mont(ctx, &out, &inv);
  *r = out;
  return 0;
}

/* Smallest probable prime >= n in bn512 (phase5 twelve-base
 * Miller-Rabin face, hence "probable"); -1 with out untouched when
 * the search would pass 2^512 - 1. */
static inline int uk_ma_bn512_next_probable_prime(const uk_ma_bn512_t *n,
                                                  uk_ma_bn512_t *out) {
  uk_ma_bn512_t c = *n, two;
  uk_ma_bn512_from_u64(&two, 2);
  if (uk_ma_bn512_cmp(&c, &two) <= 0) { *out = two; return 0; }
  c.w[0] |= 1ULL; /* round up to odd; n > 2 so no wrap past the top */
  for (;;) {
    if (uk_ma_bn512_is_probable_prime(&c)) { *out = c; return 0; }
    /* c += 2, failing if it carries out of 512 bits */
    uint64_t carry = 2;
    for (int i = 0; i < 8 && carry; i++) {
      uint64_t s = c.w[i] + carry;
      carry = s < c.w[i] ? 1 : 0;
      c.w[i] = s;
    }
    if (carry) return -1;
  }
}

/* ---- phase8: PCG32 + ChaCha20 + seeded random prime generation ---- */
/* Deterministic generators only: every seed/key is caller-supplied and
 * nothing here is an entropy source or a getrandom replacement. PCG32
 * is the public PCG XSH RR 64/32 shape (not a CSPRNG); ChaCha20 is the
 * public IETF block/stream shape (32-byte key, 12-byte nonce, 32-bit
 * block counter) with no AEAD, no key management and no constant-time
 * audit claimed. Random prime generation draws candidates from the
 * phase1 splitmix64 step, forces the top bit and oddness, then walks
 * to the next prime; a candidate whose next prime would leave the
 * requested bit length is redrawn. u64 results are exact primes
 * (phase5 deterministic face); bn512 results are probable primes
 * (phase5 twelve-base Miller-Rabin), hence the name. Clean-room from
 * the public algorithm shapes. */
typedef struct { uint64_t state; uint64_t inc; } uk_ma_pcg32_t;

static inline uint32_t uk_ma_pcg32_next(uk_ma_pcg32_t *g) {
  uint64_t old = g->state;
  g->state = old * 6364136223846793005ULL + g->inc;
  uint32_t x = (uint32_t)(((old >> 18) ^ old) >> 27);
  unsigned rot = (unsigned)(old >> 59);
  return (x >> rot) | (x << ((0u - rot) & 31u));
}
static inline void uk_ma_pcg32_seed(uk_ma_pcg32_t *g, uint64_t initstate,
                                    uint64_t initseq) {
  g->state = 0;
  g->inc = (initseq << 1) | 1ULL;
  (void)uk_ma_pcg32_next(g);
  g->state += initstate;
  (void)uk_ma_pcg32_next(g);
}
/* Uniform in [0, bound) by rejection; bound must be >= 1. */
static inline uint32_t uk_ma_pcg32_bounded(uk_ma_pcg32_t *g, uint32_t bound) {
  uint32_t threshold = (uint32_t)(0u - bound) % bound;
  for (;;) {
    uint32_t r = uk_ma_pcg32_next(g);
    if (r >= threshold) return r % bound;
  }
}

static inline uint32_t uk_ma_load32_le(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}
static inline void uk_ma_store32_le(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
  p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static inline uint32_t uk_ma_rotl32(uint32_t v, unsigned n) {
  return (v << n) | (v >> (32u - n));
}
#define UK_MA_CHACHA_QR(a, b, c, d)                                     \
  do {                                                                  \
    x[a] += x[b]; x[d] = uk_ma_rotl32(x[d] ^ x[a], 16);                 \
    x[c] += x[d]; x[b] = uk_ma_rotl32(x[b] ^ x[c], 12);                 \
    x[a] += x[b]; x[d] = uk_ma_rotl32(x[d] ^ x[a], 8);                  \
    x[c] += x[d]; x[b] = uk_ma_rotl32(x[b] ^ x[c], 7);                  \
  } while (0)
static inline void uk_ma_chacha20_block(const uint8_t key[32],
                                        const uint8_t nonce[12],
                                        uint32_t counter, uint8_t out[64]) {
  uint32_t st[16], x[16];
  st[0] = 0x61707865u; st[1] = 0x3320646eu;
  st[2] = 0x79622d32u; st[3] = 0x6b206574u;
  for (int i = 0; i < 8; i++) st[4 + i] = uk_ma_load32_le(key + 4 * i);
  st[12] = counter;
  for (int i = 0; i < 3; i++) st[13 + i] = uk_ma_load32_le(nonce + 4 * i);
  for (int i = 0; i < 16; i++) x[i] = st[i];
  for (int round = 0; round < 10; round++) {
    UK_MA_CHACHA_QR(0, 4, 8, 12);  UK_MA_CHACHA_QR(1, 5, 9, 13);
    UK_MA_CHACHA_QR(2, 6, 10, 14); UK_MA_CHACHA_QR(3, 7, 11, 15);
    UK_MA_CHACHA_QR(0, 5, 10, 15); UK_MA_CHACHA_QR(1, 6, 11, 12);
    UK_MA_CHACHA_QR(2, 7, 8, 13);  UK_MA_CHACHA_QR(3, 4, 9, 14);
  }
  for (int i = 0; i < 16; i++) uk_ma_store32_le(out + 4 * i, x[i] + st[i]);
}
#undef UK_MA_CHACHA_QR
/* XOR len bytes with the ChaCha20 stream starting at block counter
 * (wrapping mod 2^32, caller keeps streams below the wrap in real
 * use); in == out is allowed. */
static inline void uk_ma_chacha20_xor(const uint8_t key[32],
                                      const uint8_t nonce[12],
                                      uint32_t counter, const uint8_t *in,
                                      uint8_t *out, size_t len) {
  uint8_t block[64];
  size_t off = 0;
  while (off < len) {
    uk_ma_chacha20_block(key, nonce, counter++, block);
    size_t chunk = len - off < 64 ? len - off : 64;
    for (size_t i = 0; i < chunk; i++) out[off + i] = in[off + i] ^ block[i];
    off += chunk;
  }
}

/* Exact prime of exactly `bits` bits (2..64) drawn deterministically
 * from the splitmix64 state; -1 with out untouched on bad bits. */
static inline int uk_ma_random_prime_u64(uint64_t *state, unsigned bits,
                                         uint64_t *out) {
  if (bits < 2 || bits > 64) return -1;
  uint64_t mask = bits == 64 ? UINT64_MAX : ((1ULL << bits) - 1ULL);
  for (;;) {
    uint64_t cand = (uk_ma_splitmix64_next(state) & mask) |
                    (1ULL << (bits - 1)) | 1ULL;
    uint64_t p;
    if (uk_ma_next_prime_u64(cand, &p) == 0 &&
        (unsigned)(64 - uk_ma_clz64(p)) == bits) {
      *out = p;
      return 0;
    }
  }
}
/* Probable prime of exactly `bits` bits (2..512), same seeded shape;
 * -1 with out untouched on bad bits. */
static inline int uk_ma_bn512_random_probable_prime(uint64_t *state,
                                                    unsigned bits,
                                                    uk_ma_bn512_t *out) {
  if (bits < 2 || bits > 512) return -1;
  for (;;) {
    uk_ma_bn512_t cand, p;
    for (int i = 0; i < 8; i++) cand.w[i] = uk_ma_splitmix64_next(state);
    unsigned top = (bits - 1) / 64, rem = bits % 64;
    for (unsigned i = top + 1; i < 8; i++) cand.w[i] = 0;
    if (rem) cand.w[top] &= (1ULL << rem) - 1ULL;
    cand.w[top] |= 1ULL << ((bits - 1) % 64);
    cand.w[0] |= 1ULL;
    if (uk_ma_bn512_next_probable_prime(&cand, &p) == 0 &&
        uk_ma_bn512_bitlen(&p) == bits) {
      *out = p;
      return 0;
    }
  }
}

/* ---- phase9: safe primes + canonical Huffman coding ---- */
/* Safe prime p: p prime and (p-1)/2 prime. u64 faces are exact
 * (phase5 deterministic primality); bn512 faces are probable
 * (phase5 twelve-base Miller-Rabin), hence the names. Seeded
 * generation follows the phase8 splitmix shape and is deterministic
 * only -- not an entropy source. Huffman: canonical codes (length,
 * then symbol order) built from a 256-symbol frequency table, MSB
 * first bit packing; depth over 32 is rejected rather than silently
 * truncated. Clean-room from the public algorithm shapes. */
static inline int uk_ma_is_safe_prime_u64(uint64_t p) {
  return uk_ma_is_prime_u64(p) && uk_ma_is_prime_u64((p - 1) / 2);
}
/* Smallest safe prime >= n; -1 with out untouched past 2^64 - 1. */
static inline int uk_ma_next_safe_prime_u64(uint64_t n, uint64_t *out) {
  uint64_t c = n < 5 ? 5 : n;
  c |= 1ULL; /* safe primes are odd; c >= 5 so no wrap to 0 */
  for (;;) {
    if (uk_ma_is_safe_prime_u64(c)) { *out = c; return 0; }
    if (c > UINT64_MAX - 2) return -1;
    c += 2;
  }
}
/* Exact safe prime of exactly `bits` bits (3..64) from the splitmix64
 * state; -1 with out untouched on bad bits. */
static inline int uk_ma_random_safe_prime_u64(uint64_t *state, unsigned bits,
                                              uint64_t *out) {
  if (bits < 3 || bits > 64) return -1;
  uint64_t mask = bits == 64 ? UINT64_MAX : ((1ULL << bits) - 1ULL);
  for (;;) {
    uint64_t cand = (uk_ma_splitmix64_next(state) & mask) |
                    (1ULL << (bits - 1)) | 1ULL;
    uint64_t p;
    if (uk_ma_next_safe_prime_u64(cand, &p) == 0 &&
        (unsigned)(64 - uk_ma_clz64(p)) == bits) {
      *out = p;
      return 0;
    }
  }
}
static inline int uk_ma_bn512_is_probable_safe_prime(const uk_ma_bn512_t *p) {
  uk_ma_bn512_t q;
  if (!uk_ma_bn512_is_probable_prime(p)) return 0;
  uk_ma_bn512_shr(&q, p, 1); /* (p-1)/2 for odd p; p=2 gives q=1 */
  return uk_ma_bn512_is_probable_prime(&q);
}
/* Probable safe prime of exactly `bits` bits (3..512): draw q as a
 * (bits-1)-bit probable prime via the phase8 face, keep p = 2q+1
 * when p is itself probable prime (bit length then exactly bits);
 * otherwise redraw. -1 with out untouched on bad bits. */
static inline int uk_ma_bn512_random_probable_safe_prime(uint64_t *state,
                                                         unsigned bits,
                                                         uk_ma_bn512_t *out) {
  if (bits < 3 || bits > 512) return -1;
  for (;;) {
    uk_ma_bn512_t q, p, one;
    if (uk_ma_bn512_random_probable_prime(state, bits - 1, &q) != 0)
      return -1; /* unreachable: bits-1 in 2..511 */
    uk_ma_bn512_shl(&p, &q, 1);
    uk_ma_bn512_from_u64(&one, 1);
    uk_ma_bn512_add(&p, &p, &one);
    if (uk_ma_bn512_bitlen(&p) == bits &&
        uk_ma_bn512_is_probable_prime(&p)) {
      *out = p;
      return 0;
    }
  }
}

typedef struct { uint8_t len[256]; uint32_t code[256]; } uk_ma_huffman_t;

/* Build canonical Huffman codes from frequencies. Symbols with zero
 * frequency get len 0; a single present symbol gets len 1 code 0.
 * Returns 0 ok, -1 (out untouched) when no symbol is present or the
 * optimal tree depth would exceed 32. Ties break by smallest symbol
 * in the subtree, then node index, so the result is deterministic. */
static inline int uk_ma_huffman_build(const uint32_t freq[256],
                                      uk_ma_huffman_t *out) {
  uint64_t weight[511];
  int parent[511], minsym[511], alive[511], nodes = 0, present = 0;
  for (int s = 0; s < 256; s++) {
    if (!freq[s]) continue;
    weight[nodes] = freq[s]; parent[nodes] = -1;
    minsym[nodes] = s; alive[nodes] = 1;
    nodes++; present++;
  }
  if (!present) return -1;
  uk_ma_huffman_t t;
  for (int s = 0; s < 256; s++) { t.len[s] = 0; t.code[s] = 0; }
  if (present == 1) {
    t.len[minsym[0]] = 1;
    *out = t;
    return 0;
  }
  int remaining = present;
  while (remaining > 1) {
    int pick[2] = {-1, -1};
    for (int k = 0; k < 2; k++) {
      for (int i = 0; i < nodes; i++) {
        if (!alive[i] || i == pick[0]) continue;
        if (pick[k] < 0 || weight[i] < weight[pick[k]] ||
            (weight[i] == weight[pick[k]] &&
             (minsym[i] < minsym[pick[k]] ||
              (minsym[i] == minsym[pick[k]] && i < pick[k]))))
          pick[k] = i;
      }
    }
    weight[nodes] = weight[pick[0]] + weight[pick[1]];
    minsym[nodes] = minsym[pick[0]] < minsym[pick[1]]
                        ? minsym[pick[0]] : minsym[pick[1]];
    parent[nodes] = -1; alive[nodes] = 1;
    parent[pick[0]] = parent[pick[1]] = nodes;
    alive[pick[0]] = alive[pick[1]] = 0;
    nodes++; remaining--;
  }
  for (int i = 0; i < present; i++) {
    int depth = 0;
    for (int j = i; parent[j] >= 0; j = parent[j]) depth++;
    if (depth > 32) return -1;
    t.len[minsym[i]] = (uint8_t)depth;
  }
  /* canonical assignment: by (length, symbol) */
  uint32_t code = 0;
  unsigned prev = 0;
  for (unsigned ln = 1; ln <= 32; ln++) {
    for (int s = 0; s < 256; s++) {
      if (t.len[s] != ln) continue;
      code <<= (ln - prev);
      t.code[s] = code;
      code++; prev = ln;
    }
  }
  *out = t;
  return 0;
}
/* Encode n bytes MSB-first; padding bits in the final byte are zero.
 * Returns 0 ok (out_bytes/out_bits set), -1 when a byte has no
 * code or cap is too small (outputs untouched on -1 except that out
 * may be partially written when cap runs out mid-stream). */
static inline int uk_ma_huffman_encode(const uk_ma_huffman_t *t,
                                       const uint8_t *in, size_t n,
                                       uint8_t *out, size_t cap,
                                       size_t *out_bytes, size_t *out_bits) {
  size_t bits = 0;
  for (size_t i = 0; i < n; i++) {
    if (!t->len[in[i]]) return -1;
    bits += t->len[in[i]];
  }
  size_t bytes = (bits + 7) / 8;
  if (bytes > cap) return -1;
  for (size_t i = 0; i < bytes; i++) out[i] = 0;
  size_t pos = 0;
  for (size_t i = 0; i < n; i++) {
    uint32_t code = t->code[in[i]];
    unsigned ln = t->len[in[i]];
    for (unsigned k = 0; k < ln; k++) {
      if ((code >> (ln - 1 - k)) & 1u)
        out[pos / 8] |= (uint8_t)(0x80u >> (pos % 8));
      pos++;
    }
  }
  *out_bytes = bytes;
  *out_bits = bits;
  return 0;
}
/* Decode exactly nbits MSB-first. Returns 0 ok (*out_len set), -1 on
 * an undecodable/truncated stream or output overflow. */
static inline int uk_ma_huffman_decode(const uk_ma_huffman_t *t,
                                       const uint8_t *in, size_t nbits,
                                       uint8_t *out, size_t cap,
                                       size_t *out_len) {
  size_t produced = 0, pos = 0;
  while (pos < nbits) {
    uint32_t code = 0;
    unsigned ln = 0;
    int sym = -1;
    while (pos < nbits && ln < 32) {
      code = (code << 1) | ((in[pos / 8] >> (7 - pos % 8)) & 1u);
      pos++; ln++;
      for (int s = 0; s < 256; s++) {
        if (t->len[s] == ln && t->code[s] == code) { sym = s; break; }
      }
      if (sym >= 0) break;
    }
    if (sym < 0) return -1;
    if (produced >= cap) return -1;
    out[produced++] = (uint8_t)sym;
  }
  *out_len = produced;
  return 0;
}


/* ---- phase10: LZ77 + deflate (RFC 1951) + zlib/gzip wrappers ----
 * Encode: stored blocks and fixed-Huffman blocks with greedy hash-chain
 * LZ77 matching (window 32K, match 3..258). Decode: stored, fixed and
 * dynamic Huffman blocks. Clean-room from the public RFC shapes; no
 * third-party code copied. All faces return 0 ok / -1 invalid or cap
 * too small (out may be partially written on -1, out_len untouched).
 * This is a correctness face, not a throughput-tuned compressor: chain
 * search is capped and block splitting is single-block for fixed. */
typedef struct {
  uint8_t *out; size_t cap; size_t bits; int err;
} uk_ma_bw_t;
static inline void uk_ma_bw_put(uk_ma_bw_t *w, uint32_t val, unsigned n) {
  for (unsigned k = 0; k < n; k++) {
    size_t byte = w->bits / 8;
    if (byte >= w->cap) { w->err = 1; return; }
    if (w->bits % 8 == 0) w->out[byte] = 0;
    if ((val >> k) & 1u) w->out[byte] |= (uint8_t)(1u << (w->bits % 8));
    w->bits++;
  }
}
/* Huffman codes are packed starting with the most-significant bit. */
static inline void uk_ma_bw_code(uk_ma_bw_t *w, uint32_t code, unsigned n) {
  uint32_t rev = 0;
  for (unsigned k = 0; k < n; k++)
    rev = (rev << 1) | ((code >> k) & 1u);
  uk_ma_bw_put(w, rev, n);
}
typedef struct {
  const uint8_t *in; size_t n; size_t bits; int err;
} uk_ma_br_t;
static inline uint32_t uk_ma_br_get(uk_ma_br_t *r, unsigned n) {
  uint32_t v = 0;
  for (unsigned k = 0; k < n; k++) {
    if (r->bits / 8 >= r->n) { r->err = 1; return 0; }
    v |= (uint32_t)((r->in[r->bits / 8] >> (r->bits % 8)) & 1u) << k;
    r->bits++;
  }
  return v;
}
/* Canonical code assignment from lengths (deflate max length 15). */
static inline void uk_ma_deflate_codes(const uint8_t *len, int n,
                                       uint32_t *code) {
  uint32_t count[16] = {0}, next[16] = {0};
  for (int i = 0; i < n; i++) if (len[i]) count[len[i]]++;
  uint32_t c = 0;
  for (int l = 1; l < 16; l++) {
    c = (c + count[l - 1]) << 1;
    next[l] = c;
  }
  for (int i = 0; i < n; i++)
    code[i] = len[i] ? next[len[i]]++ : 0;
}
typedef struct {
  uint16_t count[16];
  uint16_t symbol[288];
  int total;
} uk_ma_hdec_t;
/* Validate lengths (Kraft) and build the canonical decode table.
 * Incomplete codes are rejected except the single one-bit code shape
 * deflate permits for a lone distance code. Empty table (total 0) is
 * accepted here; decoding from it fails. */
static inline int uk_ma_hdec_build(const uint8_t *len, int n,
                                   uk_ma_hdec_t *d) {
  for (int l = 0; l < 16; l++) d->count[l] = 0;
  d->total = 0;
  for (int i = 0; i < n; i++) {
    if (len[i] > 15) return -1;
    if (len[i]) { d->count[len[i]]++; d->total++; }
  }
  int left = 1;
  for (int l = 1; l < 16; l++) {
    left <<= 1;
    left -= d->count[l];
    if (left < 0) return -1; /* over-subscribed */
  }
  if (left > 0 && d->total > 0 &&
      !(d->total == 1 && d->count[1] == 1))
    return -1; /* incomplete */
  uint16_t offs[16] = {0};
  for (int l = 1; l < 15; l++) offs[l + 1] = offs[l] + d->count[l];
  for (int i = 0; i < n; i++)
    if (len[i]) d->symbol[offs[len[i]]++] = (uint16_t)i;
  return 0;
}
static inline int uk_ma_hdec_sym(uk_ma_br_t *r, const uk_ma_hdec_t *d) {
  int code = 0, first = 0, index = 0;
  for (int l = 1; l < 16; l++) {
    code |= (int)uk_ma_br_get(r, 1);
    if (r->err) return -1;
    int cnt = d->count[l];
    if (code - first < cnt) return d->symbol[index + (code - first)];
    index += cnt;
    first = (first + cnt) << 1;
    code <<= 1;
  }
  return -1;
}
static const uint16_t uk_ma_len_base[29] = {
  3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
  35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
};
static const uint8_t uk_ma_len_extra[29] = {
  0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
  3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
};
static const uint16_t uk_ma_dist_base[30] = {
  1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
  257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
  8193, 12289, 16385, 24577
};
static const uint8_t uk_ma_dist_extra[30] = {
  0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
  7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
};

static inline int uk_ma_deflate_stored(const uint8_t *in, size_t n,
                                       uint8_t *out, size_t cap,
                                       size_t *out_len) {
  size_t blocks = n / 65535 + 1;
  if (n + 5 * blocks > cap) return -1;
  size_t pos = 0, o = 0;
  for (;;) {
    size_t chunk = n - pos > 65535 ? 65535 : n - pos;
    out[o++] = (uint8_t)(pos + chunk == n ? 1 : 0);
    out[o++] = (uint8_t)chunk;
    out[o++] = (uint8_t)(chunk >> 8);
    out[o++] = (uint8_t)~chunk;
    out[o++] = (uint8_t)(~(chunk >> 8));
    for (size_t i = 0; i < chunk; i++) out[o++] = in[pos + i];
    pos += chunk;
    if (pos == n) break;
  }
  *out_len = o;
  return 0;
}

#define UK_MA_LZ_HASH_BITS 11
#define UK_MA_LZ_HASH_SIZE (1u << UK_MA_LZ_HASH_BITS)
static inline unsigned uk_ma_lz_hash(const uint8_t *p) {
  uint32_t v = ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
  return (v * 0x9e3779b1u) >> (32 - UK_MA_LZ_HASH_BITS);
}
static inline int uk_ma_deflate_fixed(const uint8_t *in, size_t n,
                                      uint8_t *out, size_t cap,
                                      size_t *out_len) {
  uint8_t litlen_len[288], dist_len[30];
  uint32_t litlen_code[288], dist_code[30];
  for (int i = 0; i < 288; i++)
    litlen_len[i] = (uint8_t)(i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8);
  for (int i = 0; i < 30; i++) dist_len[i] = 5;
  uk_ma_deflate_codes(litlen_len, 288, litlen_code);
  uk_ma_deflate_codes(dist_len, 30, dist_code);
  int32_t head[UK_MA_LZ_HASH_SIZE], prev[UK_MA_LZ_HASH_SIZE];
  for (unsigned i = 0; i < UK_MA_LZ_HASH_SIZE; i++) head[i] = prev[i] = -1;
  uk_ma_bw_t w = { out, cap, 0, 0 };
  uk_ma_bw_put(&w, 1, 1); /* BFINAL */
  uk_ma_bw_put(&w, 1, 2); /* BTYPE fixed */
  size_t pos = 0;
  while (pos < n) {
    size_t best_len = 0, best_dist = 0;
    if (pos + 2 < n) {
      unsigned h = uk_ma_lz_hash(in + pos);
      int32_t cand = head[h];
      prev[pos & (UK_MA_LZ_HASH_SIZE - 1)] = cand;
      head[h] = (int32_t)pos;
      int chain = 64;
      while (cand >= 0 && chain-- > 0) {
        size_t dist = pos - (size_t)cand;
        if (dist > 32768) break;
        size_t len = 0;
        while (len < 258 && pos + len < n &&
               in[(size_t)cand + len] == in[pos + len])
          len++;
        if (len >= 3 && len > best_len) {
          best_len = len; best_dist = dist;
          if (len >= 258) break;
        }
        int32_t nxt = prev[(size_t)cand & (UK_MA_LZ_HASH_SIZE - 1)];
        if (nxt >= cand) break; /* ring slot overwritten by later pos */
        cand = nxt;
      }
    }
    if (best_len >= 3) {
      int lc = 28;
      while (lc > 0 && uk_ma_len_base[lc] > best_len) lc--;
      uk_ma_bw_code(&w, litlen_code[257 + lc], litlen_len[257 + lc]);
      if (uk_ma_len_extra[lc])
        uk_ma_bw_put(&w, (uint32_t)(best_len - uk_ma_len_base[lc]),
                     uk_ma_len_extra[lc]);
      int dc = 29;
      while (dc > 0 && uk_ma_dist_base[dc] > best_dist) dc--;
      uk_ma_bw_code(&w, dist_code[dc], dist_len[dc]);
      if (uk_ma_dist_extra[dc])
        uk_ma_bw_put(&w, (uint32_t)(best_dist - uk_ma_dist_base[dc]),
                     uk_ma_dist_extra[dc]);
      /* index the skipped positions so later matches can use them */
      for (size_t p = pos + 1; p < pos + best_len && p + 2 < n; p++) {
        unsigned h = uk_ma_lz_hash(in + p);
        prev[p & (UK_MA_LZ_HASH_SIZE - 1)] = head[h];
        head[h] = (int32_t)p;
      }
      pos += best_len;
    } else {
      uk_ma_bw_code(&w, litlen_code[in[pos]], litlen_len[in[pos]]);
      pos++;
    }
    if (w.err) return -1;
  }
  uk_ma_bw_code(&w, litlen_code[256], litlen_len[256]);
  if (w.err) return -1;
  *out_len = (w.bits + 7) / 8;
  return 0;
}
/* Fixed block, falling back to stored when that is smaller or the
 * fixed stream does not fit cap but stored does. */
static inline int uk_ma_deflate(const uint8_t *in, size_t n,
                                uint8_t *out, size_t cap,
                                size_t *out_len) {
  size_t stored = n + 5 * (n / 65535 + 1);
  int rc = uk_ma_deflate_fixed(in, n, out, cap, out_len);
  if (rc == 0 && *out_len <= stored) return 0;
  if (stored <= cap) return uk_ma_deflate_stored(in, n, out, cap, out_len);
  return rc;
}

/* Inflate; on success *consumed (if non-NULL) is the byte count of the
 * deflate stream rounded up from the final bit position. */
static inline int uk_ma_inflate_ex(const uint8_t *in, size_t n,
                                   uint8_t *out, size_t cap,
                                   size_t *out_len, size_t *consumed) {
  uk_ma_br_t r = { in, n, 0, 0 };
  size_t produced = 0;
  for (;;) {
    uint32_t bfinal = uk_ma_br_get(&r, 1);
    uint32_t btype = uk_ma_br_get(&r, 2);
    if (r.err || btype == 3) return -1;
    if (btype == 0) {
      r.bits = (r.bits + 7) / 8 * 8; /* align to byte boundary */
      if (r.bits / 8 + 4 > n) return -1;
      const uint8_t *p = in + r.bits / 8;
      unsigned len = p[0] | ((unsigned)p[1] << 8);
      unsigned nlen = p[2] | ((unsigned)p[3] << 8);
      if ((len ^ nlen) != 0xffffu) return -1;
      r.bits += 32;
      if (r.bits / 8 + len > n || produced + len > cap) return -1;
      for (unsigned i = 0; i < len; i++)
        out[produced++] = in[r.bits / 8 + i];
      r.bits += (size_t)len * 8;
    } else {
      uint8_t litlen_len[288], dist_len[32];
      if (btype == 1) {
        for (int i = 0; i < 288; i++)
          litlen_len[i] = (uint8_t)(i < 144 ? 8 : i < 256 ? 9
                                    : i < 280 ? 7 : 8);
        for (int i = 0; i < 32; i++) dist_len[i] = 5;
      } else {
        static const uint8_t order[19] = {
          16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
        };
        int hlit = (int)uk_ma_br_get(&r, 5) + 257;
        int hdist = (int)uk_ma_br_get(&r, 5) + 1;
        int hclen = (int)uk_ma_br_get(&r, 4) + 4;
        if (r.err || hlit > 288 || hdist > 32) return -1;
        uint8_t clen[19] = {0};
        for (int i = 0; i < hclen; i++)
          clen[order[i]] = (uint8_t)uk_ma_br_get(&r, 3);
        if (r.err) return -1;
        uk_ma_hdec_t cdec;
        if (uk_ma_hdec_build(clen, 19, &cdec) != 0 || cdec.total == 0)
          return -1;
        uint8_t lens[320];
        int got = 0;
        while (got < hlit + hdist) {
          int sym = uk_ma_hdec_sym(&r, &cdec);
          if (sym < 0) return -1;
          if (sym < 16) {
            lens[got++] = (uint8_t)sym;
          } else if (sym == 16) {
            if (got == 0) return -1;
            int rep = 3 + (int)uk_ma_br_get(&r, 2);
            if (r.err || got + rep > hlit + hdist) return -1;
            while (rep--) { lens[got] = lens[got - 1]; got++; }
          } else {
            int rep = sym == 17 ? 3 + (int)uk_ma_br_get(&r, 3)
                                : 11 + (int)uk_ma_br_get(&r, 7);
            if (r.err || got + rep > hlit + hdist) return -1;
            while (rep--) lens[got++] = 0;
          }
        }
        if (!lens[256]) return -1; /* end-of-block code must exist */
        for (int i = 0; i < 288; i++)
          litlen_len[i] = i < hlit ? lens[i] : 0;
        for (int i = 0; i < 32; i++)
          dist_len[i] = i < hdist ? lens[hlit + i] : 0;
      }
      uk_ma_hdec_t ldec, ddec;
      if (uk_ma_hdec_build(litlen_len, 288, &ldec) != 0) return -1;
      if (uk_ma_hdec_build(dist_len, 32, &ddec) != 0) return -1;
      for (;;) {
        int sym = uk_ma_hdec_sym(&r, &ldec);
        if (sym < 0) return -1;
        if (sym < 256) {
          if (produced >= cap) return -1;
          out[produced++] = (uint8_t)sym;
        } else if (sym == 256) {
          break;
        } else {
          int lc = sym - 257;
          if (lc > 28) return -1;
          size_t len = uk_ma_len_base[lc];
          if (uk_ma_len_extra[lc]) {
            len += uk_ma_br_get(&r, uk_ma_len_extra[lc]);
            if (r.err) return -1;
          }
          int dc = uk_ma_hdec_sym(&r, &ddec);
          if (dc < 0 || dc > 29) return -1;
          size_t dist = uk_ma_dist_base[dc];
          if (uk_ma_dist_extra[dc]) {
            dist += uk_ma_br_get(&r, uk_ma_dist_extra[dc]);
            if (r.err) return -1;
          }
          if (dist > produced || produced + len > cap) return -1;
          for (size_t i = 0; i < len; i++) {
            out[produced] = out[produced - dist];
            produced++;
          }
        }
      }
    }
    if (bfinal) break;
  }
  *out_len = produced;
  if (consumed) *consumed = (r.bits + 7) / 8;
  return 0;
}
static inline int uk_ma_inflate(const uint8_t *in, size_t n,
                                uint8_t *out, size_t cap,
                                size_t *out_len) {
  return uk_ma_inflate_ex(in, n, out, cap, out_len, NULL);
}

/* zlib (RFC 1950) full stream: header + deflate + Adler32 trailer.
 * Preset dictionaries are not supported (FDICT input rejected). */
static inline int uk_ma_zlib_compress(const uint8_t *in, size_t n,
                                      uint8_t *out, size_t cap,
                                      size_t *out_len) {
  if (cap < 6) return -1;
  if (uk_ma_zlib_header(out, 3) != 0) return -1;
  size_t dlen = 0;
  if (uk_ma_deflate(in, n, out + 2, cap - 6, &dlen) != 0) return -1;
  uk_ma_zlib_adler_trailer(out + 2 + dlen,
                           uk_ma_adler32_update(1, in, n));
  *out_len = dlen + 6;
  return 0;
}
static inline int uk_ma_zlib_decompress(const uint8_t *in, size_t n,
                                        uint8_t *out, size_t cap,
                                        size_t *out_len) {
  if (n < 6 || uk_ma_zlib_check_header(in) != 0) return -1;
  size_t consumed = 0;
  if (uk_ma_inflate_ex(in + 2, n - 2, out, cap, out_len, &consumed) != 0)
    return -1;
  if (2 + consumed + 4 != n) return -1;
  const uint8_t *t = in + 2 + consumed;
  uint32_t want = ((uint32_t)t[0] << 24) | ((uint32_t)t[1] << 16) |
                  ((uint32_t)t[2] << 8) | t[3];
  if (want != uk_ma_adler32_update(1, out, *out_len)) return -1;
  return 0;
}

/* gzip (RFC 1952) single member: no name/comment on encode (MTIME 0,
 * OS 255); decode walks FEXTRA/FNAME/FCOMMENT/FHCRC, verifies the
 * CRC32 + ISIZE trailer, and rejects trailing garbage. */
static inline int uk_ma_gzip_compress(const uint8_t *in, size_t n,
                                      uint8_t *out, size_t cap,
                                      size_t *out_len) {
  if (cap < 18) return -1;
  static const uint8_t hdr[10] = { 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255 };
  for (int i = 0; i < 10; i++) out[i] = hdr[i];
  size_t dlen = 0;
  if (uk_ma_deflate(in, n, out + 10, cap - 18, &dlen) != 0) return -1;
  uint8_t *t = out + 10 + dlen;
  uint32_t crc = uk_ma_crc32(in, n);
  for (int i = 0; i < 4; i++) t[i] = (uint8_t)(crc >> (8 * i));
  for (int i = 0; i < 4; i++) t[4 + i] = (uint8_t)((uint32_t)n >> (8 * i));
  *out_len = dlen + 18;
  return 0;
}
static inline int uk_ma_gzip_decompress(const uint8_t *in, size_t n,
                                        uint8_t *out, size_t cap,
                                        size_t *out_len) {
  if (n < 18 || in[0] != 0x1f || in[1] != 0x8b || in[2] != 8) return -1;
  unsigned flg = in[3];
  if (flg & 0xe0u) return -1; /* reserved flag bits */
  size_t pos = 10;
  if (flg & 4u) { /* FEXTRA */
    if (pos + 2 > n) return -1;
    pos += 2 + (in[pos] | ((unsigned)in[pos + 1] << 8));
    if (pos > n) return -1;
  }
  if (flg & 8u) { /* FNAME */
    while (pos < n && in[pos]) pos++;
    if (pos >= n) return -1;
    pos++;
  }
  if (flg & 16u) { /* FCOMMENT */
    while (pos < n && in[pos]) pos++;
    if (pos >= n) return -1;
    pos++;
  }
  if (flg & 2u) { /* FHCRC: low 16 bits of header CRC32 */
    if (pos + 2 > n) return -1;
    unsigned want = in[pos] | ((unsigned)in[pos + 1] << 8);
    if (want != (uk_ma_crc32(in, pos) & 0xffffu)) return -1;
    pos += 2;
  }
  size_t consumed = 0;
  if (uk_ma_inflate_ex(in + pos, n - pos, out, cap, out_len, &consumed) != 0)
    return -1;
  if (pos + consumed + 8 != n) return -1;
  const uint8_t *t = in + pos + consumed;
  uint32_t crc = 0, isize = 0;
  for (int i = 0; i < 4; i++) crc |= (uint32_t)t[i] << (8 * i);
  for (int i = 0; i < 4; i++) isize |= (uint32_t)t[4 + i] << (8 * i);
  if (crc != uk_ma_crc32(out, *out_len)) return -1;
  if (isize != (uint32_t)*out_len) return -1;
  return 0;
}

/* ---- phase11: dynamic Huffman deflate encode ----
 * Length-limited canonical code lengths via the package-merge
 * algorithm (optimal under the limit), dynamic block header with
 * code-length RLE (symbols 16/17/18), and a best-of selector over
 * stored/fixed/dynamic by exact bit count. Tokenization reuses the
 * phase10 greedy hash-chain LZ77 shape in two passes (count, then
 * emit) so no token buffer is allocated; the scan is deterministic,
 * so both passes see identical tokens. Clean-room from RFC 1951
 * shapes and the public package-merge idea; no third-party code. */

/* Optimal length-limited Huffman code lengths for nsym (<=288)
 * symbols with the given frequencies, lengths capped at maxbits
 * (1..15). Zero-frequency symbols get length 0; a single present
 * symbol gets length 1; no present symbol gives all-zero lengths.
 * Returns 0 ok, -1 (out_len untouched) on bad arguments or when
 * more symbols are present than 2^maxbits. */
static inline int uk_ma_huffman_lengths_limited(const uint32_t *freq,
                                                int nsym, int maxbits,
                                                uint8_t *out_len) {
  if (!freq || !out_len || nsym < 0 || nsym > 288 ||
      maxbits < 1 || maxbits > 15)
    return -1;
  int present = 0;
  for (int i = 0; i < nsym; i++) if (freq[i]) present++;
  if (present > (1 << maxbits)) return -1;
  for (int i = 0; i < nsym; i++) out_len[i] = 0;
  if (present == 0) return 0;
  if (present == 1) {
    for (int i = 0; i < nsym; i++) if (freq[i]) out_len[i] = 1;
    return 0;
  }
  /* Package-merge node pool: leaves plus one package node per pair
   * per level. List size stays below 2*present, levels maxbits-1. */
  struct uk_ma_pm_node { uint64_t w; int16_t sym, left, right; };
  struct uk_ma_pm_node nodes[4400];
  int16_t leaf[288], list[576], next[576], pkg[288];
  int nnodes = 0;
  for (int i = 0; i < nsym; i++) {
    if (!freq[i]) continue;
    nodes[nnodes].w = freq[i];
    nodes[nnodes].sym = (int16_t)i;
    nodes[nnodes].left = nodes[nnodes].right = -1;
    leaf[nnodes] = (int16_t)nnodes;
    nnodes++;
  }
  /* sort leaves by (weight, symbol) */
  for (int i = 1; i < present; i++) {
    int16_t v = leaf[i];
    int j = i - 1;
    while (j >= 0 && (nodes[leaf[j]].w > nodes[v].w ||
                      (nodes[leaf[j]].w == nodes[v].w &&
                       nodes[leaf[j]].sym > nodes[v].sym))) {
      leaf[j + 1] = leaf[j]; j--;
    }
    leaf[j + 1] = v;
  }
  int list_n = present;
  for (int i = 0; i < present; i++) list[i] = leaf[i];
  for (int level = 0; level < maxbits - 1; level++) {
    int pkg_n = 0;
    for (int i = 0; i + 1 < list_n; i += 2) {
      nodes[nnodes].w = nodes[list[i]].w + nodes[list[i + 1]].w;
      nodes[nnodes].sym = -1;
      nodes[nnodes].left = list[i];
      nodes[nnodes].right = list[i + 1];
      pkg[pkg_n++] = (int16_t)nnodes;
      nnodes++;
    }
    /* merge leaves and packages by weight, leaves first on ties */
    int a = 0, b = 0, m = 0;
    while (a < present || b < pkg_n) {
      if (b >= pkg_n ||
          (a < present && nodes[leaf[a]].w <= nodes[pkg[b]].w))
        next[m++] = leaf[a++];
      else
        next[m++] = pkg[b++];
    }
    list_n = m;
    for (int i = 0; i < m; i++) list[i] = next[i];
  }
  /* The first 2*present-2 list items, expanded, count each symbol
   * once per code bit: that count is its code length. */
  int16_t stack[8192];
  for (int i = 0; i < 2 * present - 2; i++) {
    int sp = 0;
    stack[sp++] = list[i];
    while (sp > 0) {
      int16_t nd = stack[--sp];
      if (nodes[nd].sym >= 0) {
        out_len[nodes[nd].sym]++;
      } else {
        stack[sp++] = nodes[nd].left;
        stack[sp++] = nodes[nd].right;
      }
    }
  }
  return 0;
}

/* Greedy hash-chain LZ77 scan shared by the count and emit passes.
 * Exactly one of freq_lit/freq_dist (count) or w (emit) is used.
 * End-of-block is the caller's job in both passes. */
static inline void uk_ma_lz_scan(const uint8_t *in, size_t n,
                                 uint32_t *freq_lit, uint32_t *freq_dist,
                                 uk_ma_bw_t *w,
                                 const uint32_t *lit_code,
                                 const uint8_t *lit_len,
                                 const uint32_t *dist_code,
                                 const uint8_t *dist_len) {
  int32_t head[UK_MA_LZ_HASH_SIZE], prev[UK_MA_LZ_HASH_SIZE];
  for (unsigned i = 0; i < UK_MA_LZ_HASH_SIZE; i++) head[i] = prev[i] = -1;
  size_t pos = 0;
  while (pos < n) {
    size_t best_len = 0, best_dist = 0;
    if (pos + 2 < n) {
      unsigned h = uk_ma_lz_hash(in + pos);
      int32_t cand = head[h];
      prev[pos & (UK_MA_LZ_HASH_SIZE - 1)] = cand;
      head[h] = (int32_t)pos;
      int chain = 64;
      while (cand >= 0 && chain-- > 0) {
        size_t dist = pos - (size_t)cand;
        if (dist > 32768) break;
        size_t len = 0;
        while (len < 258 && pos + len < n &&
               in[(size_t)cand + len] == in[pos + len])
          len++;
        if (len >= 3 && len > best_len) {
          best_len = len; best_dist = dist;
          if (len >= 258) break;
        }
        int32_t nxt = prev[(size_t)cand & (UK_MA_LZ_HASH_SIZE - 1)];
        if (nxt >= cand) break;
        cand = nxt;
      }
    }
    if (best_len >= 3) {
      int lc = 28;
      while (lc > 0 && uk_ma_len_base[lc] > best_len) lc--;
      int dc = 29;
      while (dc > 0 && uk_ma_dist_base[dc] > best_dist) dc--;
      if (freq_lit) { freq_lit[257 + lc]++; freq_dist[dc]++; }
      if (w) {
        uk_ma_bw_code(w, lit_code[257 + lc], lit_len[257 + lc]);
        if (uk_ma_len_extra[lc])
          uk_ma_bw_put(w, (uint32_t)(best_len - uk_ma_len_base[lc]),
                       uk_ma_len_extra[lc]);
        uk_ma_bw_code(w, dist_code[dc], dist_len[dc]);
        if (uk_ma_dist_extra[dc])
          uk_ma_bw_put(w, (uint32_t)(best_dist - uk_ma_dist_base[dc]),
                       uk_ma_dist_extra[dc]);
      }
      for (size_t p = pos + 1; p < pos + best_len && p + 2 < n; p++) {
        unsigned h = uk_ma_lz_hash(in + p);
        prev[p & (UK_MA_LZ_HASH_SIZE - 1)] = head[h];
        head[h] = (int32_t)p;
      }
      pos += best_len;
    } else {
      if (freq_lit) freq_lit[in[pos]]++;
      if (w) uk_ma_bw_code(w, lit_code[in[pos]], lit_len[in[pos]]);
      pos++;
    }
  }
}

static const uint8_t uk_ma_cl_order[19] = {
  16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
};
typedef struct {
  uint8_t litlen_len[288], dist_len[30], cl_len[19];
  uint16_t hlit, hdist, hclen;
  uint8_t rle_sym[318], rle_extra[318], rle_ebits[318];
  int rle_n;
  size_t bits; /* exact total stream bits including header */
} uk_ma_dyn_plan_t;

/* Build the dynamic-block plan from token frequencies (freq_lit
 * must already include the single end-of-block count). */
static inline int uk_ma_dyn_plan_build(const uint32_t *freq_lit,
                                       const uint32_t *freq_dist,
                                       uk_ma_dyn_plan_t *plan) {
  if (uk_ma_huffman_lengths_limited(freq_lit, 288, 15,
                                    plan->litlen_len) != 0)
    return -1;
  int any_dist = 0;
  for (int i = 0; i < 30; i++) if (freq_dist[i]) any_dist = 1;
  if (any_dist) {
    if (uk_ma_huffman_lengths_limited(freq_dist, 30, 15,
                                      plan->dist_len) != 0)
      return -1;
  } else {
    /* RFC 1951 lone distance code: one code of one bit */
    for (int i = 0; i < 30; i++) plan->dist_len[i] = 0;
    plan->dist_len[0] = 1;
  }
  plan->hlit = 257;
  for (int i = 287; i >= 257; i--)
    if (plan->litlen_len[i]) { plan->hlit = (uint16_t)(i + 1); break; }
  plan->hdist = 1;
  for (int i = 29; i >= 1; i--)
    if (plan->dist_len[i]) { plan->hdist = (uint16_t)(i + 1); break; }
  uint8_t seq[318];
  int seq_n = 0;
  for (int i = 0; i < plan->hlit; i++) seq[seq_n++] = plan->litlen_len[i];
  for (int i = 0; i < plan->hdist; i++) seq[seq_n++] = plan->dist_len[i];
  /* code-length RLE: 16 = repeat previous 3..6, 17 = zero 3..10,
   * 18 = zero 11..138 */
  uint32_t cl_freq[19] = {0};
  plan->rle_n = 0;
  int i = 0;
  while (i < seq_n) {
    int v = seq[i], run = 1;
    while (i + run < seq_n && seq[i + run] == v) run++;
    i += run;
    if (v == 0) {
      while (run >= 11) {
        int take = run > 138 ? 138 : run;
        plan->rle_sym[plan->rle_n] = 18;
        plan->rle_extra[plan->rle_n] = (uint8_t)(take - 11);
        plan->rle_ebits[plan->rle_n] = 7;
        plan->rle_n++; cl_freq[18]++; run -= take;
      }
      if (run >= 3) {
        plan->rle_sym[plan->rle_n] = 17;
        plan->rle_extra[plan->rle_n] = (uint8_t)(run - 3);
        plan->rle_ebits[plan->rle_n] = 3;
        plan->rle_n++; cl_freq[17]++; run = 0;
      }
      while (run-- > 0) {
        plan->rle_sym[plan->rle_n] = 0;
        plan->rle_extra[plan->rle_n] = 0;
        plan->rle_ebits[plan->rle_n] = 0;
        plan->rle_n++; cl_freq[0]++;
      }
    } else {
      plan->rle_sym[plan->rle_n] = (uint8_t)v;
      plan->rle_extra[plan->rle_n] = 0;
      plan->rle_ebits[plan->rle_n] = 0;
      plan->rle_n++; cl_freq[v]++; run--;
      while (run >= 3) {
        int take = run > 6 ? 6 : run;
        plan->rle_sym[plan->rle_n] = 16;
        plan->rle_extra[plan->rle_n] = (uint8_t)(take - 3);
        plan->rle_ebits[plan->rle_n] = 2;
        plan->rle_n++; cl_freq[16]++; run -= take;
      }
      while (run-- > 0) {
        plan->rle_sym[plan->rle_n] = (uint8_t)v;
        plan->rle_extra[plan->rle_n] = 0;
        plan->rle_ebits[plan->rle_n] = 0;
        plan->rle_n++; cl_freq[v]++;
      }
    }
  }
  if (uk_ma_huffman_lengths_limited(cl_freq, 19, 7, plan->cl_len) != 0)
    return -1;
  plan->hclen = 4;
  for (int k = 18; k >= 4; k--)
    if (plan->cl_len[uk_ma_cl_order[k]]) {
      plan->hclen = (uint16_t)(k + 1); break;
    }
  size_t bits = 3 + 5 + 5 + 4 + 3u * plan->hclen;
  for (int k = 0; k < plan->rle_n; k++)
    bits += plan->cl_len[plan->rle_sym[k]] + plan->rle_ebits[k];
  for (int s = 0; s < 288; s++)
    bits += (size_t)freq_lit[s] * plan->litlen_len[s];
  for (int s = 0; s < 29; s++)
    bits += (size_t)freq_lit[257 + s] * uk_ma_len_extra[s];
  for (int s = 0; s < 30; s++)
    bits += (size_t)freq_dist[s] *
            (plan->dist_len[s] + uk_ma_dist_extra[s]);
  plan->bits = bits;
  return 0;
}

/* Single dynamic-Huffman deflate block. Returns 0 ok, -1 when cap
 * is too small (checked against the exact bit count before any
 * output is written) or on plan failure. */
static inline int uk_ma_deflate_dynamic(const uint8_t *in, size_t n,
                                        uint8_t *out, size_t cap,
                                        size_t *out_len) {
  uint32_t freq_lit[288] = {0}, freq_dist[30] = {0};
  uk_ma_lz_scan(in, n, freq_lit, freq_dist, NULL, NULL, NULL, NULL, NULL);
  freq_lit[256] = 1; /* end of block */
  uk_ma_dyn_plan_t plan;
  if (uk_ma_dyn_plan_build(freq_lit, freq_dist, &plan) != 0) return -1;
  size_t bytes = (plan.bits + 7) / 8;
  if (bytes > cap) return -1;
  uint32_t lit_code[288], dist_code[30], cl_code[19];
  uk_ma_deflate_codes(plan.litlen_len, 288, lit_code);
  uk_ma_deflate_codes(plan.dist_len, 30, dist_code);
  uk_ma_deflate_codes(plan.cl_len, 19, cl_code);
  uk_ma_bw_t w = { out, cap, 0, 0 };
  uk_ma_bw_put(&w, 1, 1); /* BFINAL */
  uk_ma_bw_put(&w, 2, 2); /* BTYPE dynamic */
  uk_ma_bw_put(&w, (uint32_t)(plan.hlit - 257), 5);
  uk_ma_bw_put(&w, (uint32_t)(plan.hdist - 1), 5);
  uk_ma_bw_put(&w, (uint32_t)(plan.hclen - 4), 4);
  for (int k = 0; k < plan.hclen; k++)
    uk_ma_bw_put(&w, plan.cl_len[uk_ma_cl_order[k]], 3);
  for (int k = 0; k < plan.rle_n; k++) {
    uk_ma_bw_code(&w, cl_code[plan.rle_sym[k]], plan.cl_len[plan.rle_sym[k]]);
    if (plan.rle_ebits[k])
      uk_ma_bw_put(&w, plan.rle_extra[k], plan.rle_ebits[k]);
  }
  uk_ma_lz_scan(in, n, NULL, NULL, &w, lit_code, plan.litlen_len,
                dist_code, plan.dist_len);
  uk_ma_bw_code(&w, lit_code[256], plan.litlen_len[256]);
  if (w.err) return -1;
  *out_len = (w.bits + 7) / 8;
  return 0;
}

/* Smallest of stored/fixed/dynamic by exact byte count; -1 when
 * even the smallest does not fit cap. */
static inline int uk_ma_deflate_best(const uint8_t *in, size_t n,
                                     uint8_t *out, size_t cap,
                                     size_t *out_len) {
  uint32_t freq_lit[288] = {0}, freq_dist[30] = {0};
  uk_ma_lz_scan(in, n, freq_lit, freq_dist, NULL, NULL, NULL, NULL, NULL);
  freq_lit[256] = 1;
  uk_ma_dyn_plan_t plan;
  if (uk_ma_dyn_plan_build(freq_lit, freq_dist, &plan) != 0) return -1;
  size_t dyn_bytes = (plan.bits + 7) / 8;
  size_t fixed_bits = 3;
  for (int s = 0; s < 288; s++)
    fixed_bits += (size_t)freq_lit[s] *
                  (s < 144 ? 8 : s < 256 ? 9 : s < 280 ? 7 : 8);
  for (int s = 0; s < 29; s++)
    fixed_bits += (size_t)freq_lit[257 + s] * uk_ma_len_extra[s];
  for (int s = 0; s < 30; s++)
    fixed_bits += (size_t)freq_dist[s] * (5 + uk_ma_dist_extra[s]);
  size_t fixed_bytes = (fixed_bits + 7) / 8;
  size_t stored_bytes = n + 5 * (n / 65535 + 1);
  if (dyn_bytes <= fixed_bytes && dyn_bytes <= stored_bytes) {
    if (dyn_bytes > cap) return -1;
    return uk_ma_deflate_dynamic(in, n, out, cap, out_len);
  }
  if (fixed_bytes <= stored_bytes) {
    if (fixed_bytes > cap) return -1;
    return uk_ma_deflate_fixed(in, n, out, cap, out_len);
  }
  if (stored_bytes > cap) return -1;
  return uk_ma_deflate_stored(in, n, out, cap, out_len);
}

/* zlib wrapper over uk_ma_deflate_best. */
static inline int uk_ma_zlib_compress_best(const uint8_t *in, size_t n,
                                           uint8_t *out, size_t cap,
                                           size_t *out_len) {
  if (cap < 6) return -1;
  if (uk_ma_zlib_header(out, 3) != 0) return -1;
  size_t dlen = 0;
  if (uk_ma_deflate_best(in, n, out + 2, cap - 6, &dlen) != 0) return -1;
  uk_ma_zlib_adler_trailer(out + 2 + dlen,
                           uk_ma_adler32_update(1, in, n));
  *out_len = dlen + 6;
  return 0;
}

/* ---- phase12: deflate lazy matching ----
 * One-byte lookahead: a match at pos is deferred (literal emitted)
 * when the match at pos+1 is strictly longer. The hash index holds
 * exactly the positions < pos at each decision, so the lookahead
 * search at pos+1 sees pos inserted but nothing later; count and
 * emit passes run the identical scan, keeping exact bit counts. */
static inline void uk_ma_lz_insert(const uint8_t *in, size_t n, size_t p,
                                   int32_t *head, int32_t *prev) {
  if (p + 2 >= n) return;
  unsigned h = uk_ma_lz_hash(in + p);
  prev[p & (UK_MA_LZ_HASH_SIZE - 1)] = head[h];
  head[h] = (int32_t)p;
}
static inline void uk_ma_lz_find(const uint8_t *in, size_t n, size_t pos,
                                 const int32_t *head, const int32_t *prev,
                                 size_t *best_len, size_t *best_dist) {
  *best_len = 0; *best_dist = 0;
  if (pos + 2 >= n) return;
  int32_t cand = head[uk_ma_lz_hash(in + pos)];
  int chain = 64;
  while (cand >= 0 && chain-- > 0) {
    size_t dist = pos - (size_t)cand;
    if (dist > 32768) break;
    size_t len = 0;
    while (len < 258 && pos + len < n &&
           in[(size_t)cand + len] == in[pos + len])
      len++;
    if (len >= 3 && len > *best_len) {
      *best_len = len; *best_dist = dist;
      if (len >= 258) break;
    }
    int32_t nxt = prev[(size_t)cand & (UK_MA_LZ_HASH_SIZE - 1)];
    if (nxt >= cand) break; /* ring slot overwritten by later pos */
    cand = nxt;
  }
}
static inline void uk_ma_lz_scan_lazy(const uint8_t *in, size_t n,
                                      uint32_t *freq_lit,
                                      uint32_t *freq_dist,
                                      uk_ma_bw_t *w,
                                      const uint32_t *lit_code,
                                      const uint8_t *lit_len,
                                      const uint32_t *dist_code,
                                      const uint8_t *dist_len) {
  int32_t head[UK_MA_LZ_HASH_SIZE], prev[UK_MA_LZ_HASH_SIZE];
  for (unsigned i = 0; i < UK_MA_LZ_HASH_SIZE; i++) head[i] = prev[i] = -1;
  size_t pos = 0, inserted = 0;
  while (pos < n) {
    while (inserted < pos) uk_ma_lz_insert(in, n, inserted++, head, prev);
    size_t best_len, best_dist;
    uk_ma_lz_find(in, n, pos, head, prev, &best_len, &best_dist);
    if (best_len >= 3 && best_len < 258 && pos + 1 < n) {
      uk_ma_lz_insert(in, n, pos, head, prev);
      inserted = pos + 1;
      size_t next_len, next_dist;
      uk_ma_lz_find(in, n, pos + 1, head, prev, &next_len, &next_dist);
      if (next_len > best_len) best_len = 0; /* defer: literal now */
    }
    if (best_len >= 3) {
      int lc = 28;
      while (lc > 0 && uk_ma_len_base[lc] > best_len) lc--;
      int dc = 29;
      while (dc > 0 && uk_ma_dist_base[dc] > best_dist) dc--;
      if (freq_lit) { freq_lit[257 + lc]++; freq_dist[dc]++; }
      if (w) {
        uk_ma_bw_code(w, lit_code[257 + lc], lit_len[257 + lc]);
        if (uk_ma_len_extra[lc])
          uk_ma_bw_put(w, (uint32_t)(best_len - uk_ma_len_base[lc]),
                       uk_ma_len_extra[lc]);
        uk_ma_bw_code(w, dist_code[dc], dist_len[dc]);
        if (uk_ma_dist_extra[dc])
          uk_ma_bw_put(w, (uint32_t)(best_dist - uk_ma_dist_base[dc]),
                       uk_ma_dist_extra[dc]);
      }
      pos += best_len;
    } else {
      if (freq_lit) freq_lit[in[pos]]++;
      if (w) uk_ma_bw_code(w, lit_code[in[pos]], lit_len[in[pos]]);
      pos++;
    }
  }
}

/* Fixed-Huffman block with lazy matching. */
static inline int uk_ma_deflate_fixed_lazy(const uint8_t *in, size_t n,
                                           uint8_t *out, size_t cap,
                                           size_t *out_len) {
  uint8_t litlen_len[288], dist_len[30];
  uint32_t litlen_code[288], dist_code[30];
  for (int i = 0; i < 288; i++)
    litlen_len[i] = (uint8_t)(i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8);
  for (int i = 0; i < 30; i++) dist_len[i] = 5;
  uk_ma_deflate_codes(litlen_len, 288, litlen_code);
  uk_ma_deflate_codes(dist_len, 30, dist_code);
  uk_ma_bw_t w = { out, cap, 0, 0 };
  uk_ma_bw_put(&w, 1, 1); /* BFINAL */
  uk_ma_bw_put(&w, 1, 2); /* BTYPE fixed */
  uk_ma_lz_scan_lazy(in, n, NULL, NULL, &w, litlen_code, litlen_len,
                     dist_code, dist_len);
  uk_ma_bw_code(&w, litlen_code[256], litlen_len[256]);
  if (w.err) return -1;
  *out_len = (w.bits + 7) / 8;
  return 0;
}

/* Single dynamic-Huffman block with lazy matching; cap is checked
 * against the exact bit count before any output is written. */
static inline int uk_ma_deflate_dynamic_lazy(const uint8_t *in, size_t n,
                                             uint8_t *out, size_t cap,
                                             size_t *out_len) {
  uint32_t freq_lit[288] = {0}, freq_dist[30] = {0};
  uk_ma_lz_scan_lazy(in, n, freq_lit, freq_dist, NULL, NULL, NULL,
                     NULL, NULL);
  freq_lit[256] = 1; /* end of block */
  uk_ma_dyn_plan_t plan;
  if (uk_ma_dyn_plan_build(freq_lit, freq_dist, &plan) != 0) return -1;
  if ((plan.bits + 7) / 8 > cap) return -1;
  uint32_t lit_code[288], dist_code[30], cl_code[19];
  uk_ma_deflate_codes(plan.litlen_len, 288, lit_code);
  uk_ma_deflate_codes(plan.dist_len, 30, dist_code);
  uk_ma_deflate_codes(plan.cl_len, 19, cl_code);
  uk_ma_bw_t w = { out, cap, 0, 0 };
  uk_ma_bw_put(&w, 1, 1); /* BFINAL */
  uk_ma_bw_put(&w, 2, 2); /* BTYPE dynamic */
  uk_ma_bw_put(&w, (uint32_t)(plan.hlit - 257), 5);
  uk_ma_bw_put(&w, (uint32_t)(plan.hdist - 1), 5);
  uk_ma_bw_put(&w, (uint32_t)(plan.hclen - 4), 4);
  for (int k = 0; k < plan.hclen; k++)
    uk_ma_bw_put(&w, plan.cl_len[uk_ma_cl_order[k]], 3);
  for (int k = 0; k < plan.rle_n; k++) {
    uk_ma_bw_code(&w, cl_code[plan.rle_sym[k]], plan.cl_len[plan.rle_sym[k]]);
    if (plan.rle_ebits[k])
      uk_ma_bw_put(&w, plan.rle_extra[k], plan.rle_ebits[k]);
  }
  uk_ma_lz_scan_lazy(in, n, NULL, NULL, &w, lit_code, plan.litlen_len,
                     dist_code, plan.dist_len);
  uk_ma_bw_code(&w, lit_code[256], plan.litlen_len[256]);
  if (w.err) return -1;
  *out_len = (w.bits + 7) / 8;
  return 0;
}

/* Exact fixed-block bit count from token frequencies (freq_lit
 * includes the end-of-block count). */
static inline size_t uk_ma_fixed_bits(const uint32_t *freq_lit,
                                      const uint32_t *freq_dist) {
  size_t bits = 3;
  for (int s = 0; s < 288; s++)
    bits += (size_t)freq_lit[s] *
            (s < 144 ? 8 : s < 256 ? 9 : s < 280 ? 7 : 8);
  for (int s = 0; s < 29; s++)
    bits += (size_t)freq_lit[257 + s] * uk_ma_len_extra[s];
  for (int s = 0; s < 30; s++)
    bits += (size_t)freq_dist[s] * (5 + uk_ma_dist_extra[s]);
  return bits;
}

/* Smallest of stored / fixed / dynamic x greedy / lazy by exact
 * byte count; never worse than uk_ma_deflate_best. -1 when even
 * the smallest does not fit cap. */
static inline int uk_ma_deflate_best_lazy(const uint8_t *in, size_t n,
                                          uint8_t *out, size_t cap,
                                          size_t *out_len) {
  uint32_t fg_lit[288] = {0}, fg_dist[30] = {0};
  uint32_t fl_lit[288] = {0}, fl_dist[30] = {0};
  uk_ma_lz_scan(in, n, fg_lit, fg_dist, NULL, NULL, NULL, NULL, NULL);
  uk_ma_lz_scan_lazy(in, n, fl_lit, fl_dist, NULL, NULL, NULL, NULL, NULL);
  fg_lit[256] = 1; fl_lit[256] = 1;
  uk_ma_dyn_plan_t plan_g, plan_l;
  if (uk_ma_dyn_plan_build(fg_lit, fg_dist, &plan_g) != 0) return -1;
  if (uk_ma_dyn_plan_build(fl_lit, fl_dist, &plan_l) != 0) return -1;
  size_t cand[5];
  cand[0] = n + 5 * (n / 65535 + 1);                    /* stored */
  cand[1] = (uk_ma_fixed_bits(fg_lit, fg_dist) + 7) / 8;
  cand[2] = (plan_g.bits + 7) / 8;
  cand[3] = (uk_ma_fixed_bits(fl_lit, fl_dist) + 7) / 8;
  cand[4] = (plan_l.bits + 7) / 8;
  int best = 0;
  for (int i = 1; i < 5; i++) if (cand[i] < cand[best]) best = i;
  if (cand[best] > cap) return -1;
  switch (best) {
    case 0: return uk_ma_deflate_stored(in, n, out, cap, out_len);
    case 1: return uk_ma_deflate_fixed(in, n, out, cap, out_len);
    case 2: return uk_ma_deflate_dynamic(in, n, out, cap, out_len);
    case 3: return uk_ma_deflate_fixed_lazy(in, n, out, cap, out_len);
    default: return uk_ma_deflate_dynamic_lazy(in, n, out, cap, out_len);
  }
}

/* zlib wrapper over uk_ma_deflate_best_lazy. */
static inline int uk_ma_zlib_compress_best_lazy(const uint8_t *in, size_t n,
                                                uint8_t *out, size_t cap,
                                                size_t *out_len) {
  if (cap < 6) return -1;
  if (uk_ma_zlib_header(out, 3) != 0) return -1;
  size_t dlen = 0;
  if (uk_ma_deflate_best_lazy(in, n, out + 2, cap - 6, &dlen) != 0)
    return -1;
  uk_ma_zlib_adler_trailer(out + 2 + dlen,
                           uk_ma_adler32_update(1, in, n));
  *out_len = dlen + 6;
  return 0;
}

/* ---- phase13: deflate multi-block splitting ----
 * The input is cut into fixed-size chunks (256..65535 bytes); each
 * chunk becomes one deflate block chosen by exact bit count among
 * stored / fixed / dynamic x greedy / lazy. Tokenization is per
 * chunk (matches never cross a chunk boundary, so the window does
 * not carry over; that is the price of independent tables). The
 * stored cost includes the byte-alignment padding at the current
 * stream bit position. Total bits are computed exactly before any
 * output is written, so a too-small cap is refused with out
 * untouched; the emit pass recomputes the same deterministic
 * per-chunk choice. Clean-room from RFC 1951 shapes. */

/* Emit one fixed-Huffman block (bfinal as given) into w. */
static inline void uk_ma_emit_fixed_block(uk_ma_bw_t *w,
                                          const uint8_t *in, size_t n,
                                          int bfinal, int lazy) {
  uint8_t litlen_len[288], dist_len[30];
  uint32_t litlen_code[288], dist_code[30];
  for (int i = 0; i < 288; i++)
    litlen_len[i] = (uint8_t)(i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8);
  for (int i = 0; i < 30; i++) dist_len[i] = 5;
  uk_ma_deflate_codes(litlen_len, 288, litlen_code);
  uk_ma_deflate_codes(dist_len, 30, dist_code);
  uk_ma_bw_put(w, bfinal ? 1u : 0u, 1);
  uk_ma_bw_put(w, 1, 2); /* BTYPE fixed */
  if (lazy)
    uk_ma_lz_scan_lazy(in, n, NULL, NULL, w, litlen_code, litlen_len,
                       dist_code, dist_len);
  else
    uk_ma_lz_scan(in, n, NULL, NULL, w, litlen_code, litlen_len,
                  dist_code, dist_len);
  uk_ma_bw_code(w, litlen_code[256], litlen_len[256]);
}

/* Emit one dynamic-Huffman block from a built plan into w. */
static inline void uk_ma_emit_dynamic_block(uk_ma_bw_t *w,
                                            const uint8_t *in, size_t n,
                                            int bfinal, int lazy,
                                            const uk_ma_dyn_plan_t *plan) {
  uint32_t lit_code[288], dist_code[30], cl_code[19];
  uk_ma_deflate_codes(plan->litlen_len, 288, lit_code);
  uk_ma_deflate_codes(plan->dist_len, 30, dist_code);
  uk_ma_deflate_codes(plan->cl_len, 19, cl_code);
  uk_ma_bw_put(w, bfinal ? 1u : 0u, 1);
  uk_ma_bw_put(w, 2, 2); /* BTYPE dynamic */
  uk_ma_bw_put(w, (uint32_t)(plan->hlit - 257), 5);
  uk_ma_bw_put(w, (uint32_t)(plan->hdist - 1), 5);
  uk_ma_bw_put(w, (uint32_t)(plan->hclen - 4), 4);
  for (int k = 0; k < plan->hclen; k++)
    uk_ma_bw_put(w, plan->cl_len[uk_ma_cl_order[k]], 3);
  for (int k = 0; k < plan->rle_n; k++) {
    uk_ma_bw_code(w, cl_code[plan->rle_sym[k]],
                  plan->cl_len[plan->rle_sym[k]]);
    if (plan->rle_ebits[k])
      uk_ma_bw_put(w, plan->rle_extra[k], plan->rle_ebits[k]);
  }
  if (lazy)
    uk_ma_lz_scan_lazy(in, n, NULL, NULL, w, lit_code,
                       plan->litlen_len, dist_code, plan->dist_len);
  else
    uk_ma_lz_scan(in, n, NULL, NULL, w, lit_code, plan->litlen_len,
                  dist_code, plan->dist_len);
  uk_ma_bw_code(w, lit_code[256], plan->litlen_len[256]);
}

/* Emit one stored block (n <= 65535) into w, byte-aligning after
 * the 3-bit header as RFC 1951 requires. */
static inline void uk_ma_emit_stored_block(uk_ma_bw_t *w,
                                           const uint8_t *in, size_t n,
                                           int bfinal) {
  uk_ma_bw_put(w, bfinal ? 1u : 0u, 1);
  uk_ma_bw_put(w, 0, 2); /* BTYPE stored */
  unsigned pad = (unsigned)((8 - (w->bits % 8)) % 8);
  if (pad) uk_ma_bw_put(w, 0, pad);
  uk_ma_bw_put(w, (uint32_t)(n & 0xffu), 8);
  uk_ma_bw_put(w, (uint32_t)((n >> 8) & 0xffu), 8);
  uk_ma_bw_put(w, (uint32_t)(~n & 0xffu), 8);
  uk_ma_bw_put(w, (uint32_t)((~n >> 8) & 0xffu), 8);
  for (size_t i = 0; i < n; i++) uk_ma_bw_put(w, in[i], 8);
}

/* Exact bit cost and winning face for one chunk starting at stream
 * bit position bitpos. Faces: 0 stored, 1 fixed greedy,
 * 2 dynamic greedy, 3 fixed lazy, 4 dynamic lazy. Plans for the
 * dynamic faces are returned when the caller will emit. Returns
 * the bit count, or 0 on plan failure. */
static inline size_t uk_ma_chunk_choice(const uint8_t *in, size_t n,
                                        size_t bitpos, int *face,
                                        uk_ma_dyn_plan_t *plan_g,
                                        uk_ma_dyn_plan_t *plan_l) {
  uint32_t fg_lit[288] = {0}, fg_dist[30] = {0};
  uint32_t fl_lit[288] = {0}, fl_dist[30] = {0};
  uk_ma_lz_scan(in, n, fg_lit, fg_dist, NULL, NULL, NULL, NULL, NULL);
  uk_ma_lz_scan_lazy(in, n, fl_lit, fl_dist, NULL, NULL, NULL, NULL, NULL);
  fg_lit[256] = 1; fl_lit[256] = 1;
  uk_ma_dyn_plan_t pg, pl;
  if (uk_ma_dyn_plan_build(fg_lit, fg_dist, &pg) != 0) return 0;
  if (uk_ma_dyn_plan_build(fl_lit, fl_dist, &pl) != 0) return 0;
  if (plan_g) *plan_g = pg;
  if (plan_l) *plan_l = pl;
  size_t cand[5];
  unsigned pad = (unsigned)((8 - ((bitpos + 3) % 8)) % 8);
  cand[0] = 3 + pad + 32 + 8 * n;                    /* stored */
  cand[1] = uk_ma_fixed_bits(fg_lit, fg_dist);
  cand[2] = pg.bits;
  cand[3] = uk_ma_fixed_bits(fl_lit, fl_dist);
  cand[4] = pl.bits;
  int best = 0;
  for (int i = 1; i < 5; i++) if (cand[i] < cand[best]) best = i;
  if (face) *face = best;
  return cand[best];
}

/* Exact total stream bits for multi-block splitting at the given
 * chunk size (256..65535), or 0 on a bad chunk size / plan
 * failure. Empty input is one empty block. */
static inline size_t uk_ma_multiblock_bits(const uint8_t *in, size_t n,
                                           size_t chunk) {
  if (chunk < 256 || chunk > 65535) return 0;
  size_t bits = 0, pos = 0;
  for (;;) {
    size_t len = n - pos > chunk ? chunk : n - pos;
    size_t cb = uk_ma_chunk_choice(in + pos, len, bits, NULL, NULL, NULL);
    if (!cb) return 0;
    bits += cb;
    pos += len;
    if (pos >= n) break;
  }
  return bits;
}

/* Multi-block deflate: one block per chunk, each the exact-bit
 * winner among the five faces. Returns 0 ok, -1 on a bad chunk
 * size or when cap is too small (checked exactly before writing,
 * so out is untouched on -1). */
static inline int uk_ma_deflate_multiblock(const uint8_t *in, size_t n,
                                           size_t chunk,
                                           uint8_t *out, size_t cap,
                                           size_t *out_len) {
  size_t bits = uk_ma_multiblock_bits(in, n, chunk);
  if (!bits || (bits + 7) / 8 > cap) return -1;
  uk_ma_bw_t w = { out, cap, 0, 0 };
  size_t pos = 0;
  for (;;) {
    size_t len = n - pos > chunk ? chunk : n - pos;
    int bfinal = (pos + len >= n);
    int face = 0;
    uk_ma_dyn_plan_t pg, pl;
    if (!uk_ma_chunk_choice(in + pos, len, w.bits, &face, &pg, &pl))
      return -1;
    switch (face) {
      case 0: uk_ma_emit_stored_block(&w, in + pos, len, bfinal); break;
      case 1: uk_ma_emit_fixed_block(&w, in + pos, len, bfinal, 0); break;
      case 2: uk_ma_emit_dynamic_block(&w, in + pos, len, bfinal, 0, &pg); break;
      case 3: uk_ma_emit_fixed_block(&w, in + pos, len, bfinal, 1); break;
      default: uk_ma_emit_dynamic_block(&w, in + pos, len, bfinal, 1, &pl); break;
    }
    if (w.err) return -1;
    pos += len;
    if (pos >= n) break;
  }
  if (w.bits != bits) return -1; /* exact-accounting invariant */
  *out_len = (w.bits + 7) / 8;
  return 0;
}

/* Smallest of single-block best_lazy and multi-block at chunk
 * 4096 / 16384 by exact byte count; never worse than
 * uk_ma_deflate_best_lazy. -1 when even the smallest exceeds cap. */
static inline int uk_ma_deflate_best_multi(const uint8_t *in, size_t n,
                                           uint8_t *out, size_t cap,
                                           size_t *out_len) {
  uint32_t fg_lit[288] = {0}, fg_dist[30] = {0};
  uint32_t fl_lit[288] = {0}, fl_dist[30] = {0};
  uk_ma_lz_scan(in, n, fg_lit, fg_dist, NULL, NULL, NULL, NULL, NULL);
  uk_ma_lz_scan_lazy(in, n, fl_lit, fl_dist, NULL, NULL, NULL, NULL, NULL);
  fg_lit[256] = 1; fl_lit[256] = 1;
  uk_ma_dyn_plan_t pg, pl;
  if (uk_ma_dyn_plan_build(fg_lit, fg_dist, &pg) != 0) return -1;
  if (uk_ma_dyn_plan_build(fl_lit, fl_dist, &pl) != 0) return -1;
  size_t cand[5];
  cand[0] = n + 5 * (n / 65535 + 1);                    /* stored */
  cand[1] = (uk_ma_fixed_bits(fg_lit, fg_dist) + 7) / 8;
  cand[2] = (pg.bits + 7) / 8;
  cand[3] = (uk_ma_fixed_bits(fl_lit, fl_dist) + 7) / 8;
  cand[4] = (pl.bits + 7) / 8;
  size_t single = cand[0];
  for (int i = 1; i < 5; i++) if (cand[i] < single) single = cand[i];
  size_t bits4 = uk_ma_multiblock_bits(in, n, 4096);
  size_t bits16 = uk_ma_multiblock_bits(in, n, 16384);
  if (!bits4 || !bits16) return -1;
  size_t multi4 = (bits4 + 7) / 8, multi16 = (bits16 + 7) / 8;
  if (multi4 <= multi16 && multi4 < single) {
    if (multi4 > cap) return -1;
    return uk_ma_deflate_multiblock(in, n, 4096, out, cap, out_len);
  }
  if (multi16 < single) {
    if (multi16 > cap) return -1;
    return uk_ma_deflate_multiblock(in, n, 16384, out, cap, out_len);
  }
  if (single > cap) return -1;
  return uk_ma_deflate_best_lazy(in, n, out, cap, out_len);
}

/* zlib wrapper over uk_ma_deflate_best_multi. */
static inline int uk_ma_zlib_compress_best_multi(const uint8_t *in, size_t n,
                                                 uint8_t *out, size_t cap,
                                                 size_t *out_len) {
  if (cap < 6) return -1;
  if (uk_ma_zlib_header(out, 3) != 0) return -1;
  size_t dlen = 0;
  if (uk_ma_deflate_best_multi(in, n, out + 2, cap - 6, &dlen) != 0)
    return -1;
  uk_ma_zlib_adler_trailer(out + 2 + dlen,
                           uk_ma_adler32_update(1, in, n));
  *out_len = dlen + 6;
  return 0;
}

/* ---- phase14: cross-block window + adaptive boundaries ----
 * The deflate window does not reset at a block edge: a chunk may
 * match back up to 32768 bytes into earlier chunks. The win scans
 * seed the hash index with the prefix before the chunk (latest
 * occurrence per bucket within the window) and otherwise run the
 * phase12 greedy/lazy logic on absolute positions, so count and
 * emit passes stay identical and bit counts exact. Adaptive
 * splitting extends a chunk in min_chunk steps while joining the
 * next step beats cutting before it under an order-0 entropy
 * estimate plus a fixed dynamic-header charge; boundaries are a
 * deterministic function of the input, recomputed identically by
 * the bits and emit passes. Clean-room from RFC 1951 shapes. */

/* Greedy scan of in[base..base+n) with matches allowed back into
 * the 32768-byte window before base. */
static inline void uk_ma_lz_scan_win(const uint8_t *in, size_t base,
                                     size_t n,
                                     uint32_t *freq_lit,
                                     uint32_t *freq_dist,
                                     uk_ma_bw_t *w,
                                     const uint32_t *lit_code,
                                     const uint8_t *lit_len,
                                     const uint32_t *dist_code,
                                     const uint8_t *dist_len) {
  int32_t head[UK_MA_LZ_HASH_SIZE], prev[UK_MA_LZ_HASH_SIZE];
  for (unsigned i = 0; i < UK_MA_LZ_HASH_SIZE; i++) head[i] = prev[i] = -1;
  size_t end = base + n;
  size_t start = base > 32768 ? base - 32768 : 0;
  for (size_t p = start; p < base; p++)
    uk_ma_lz_insert(in, end, p, head, prev);
  size_t pos = base;
  while (pos < end) {
    size_t best_len = 0, best_dist = 0;
    if (pos + 2 < end) {
      unsigned h = uk_ma_lz_hash(in + pos);
      int32_t cand = head[h];
      prev[pos & (UK_MA_LZ_HASH_SIZE - 1)] = cand;
      head[h] = (int32_t)pos;
      int chain = 64;
      while (cand >= 0 && chain-- > 0) {
        size_t dist = pos - (size_t)cand;
        if (dist > 32768) break;
        size_t len = 0;
        while (len < 258 && pos + len < end &&
               in[(size_t)cand + len] == in[pos + len])
          len++;
        if (len >= 3 && len > best_len) {
          best_len = len; best_dist = dist;
          if (len >= 258) break;
        }
        int32_t nxt = prev[(size_t)cand & (UK_MA_LZ_HASH_SIZE - 1)];
        if (nxt >= cand) break;
        cand = nxt;
      }
    }
    if (best_len >= 3) {
      int lc = 28;
      while (lc > 0 && uk_ma_len_base[lc] > best_len) lc--;
      int dc = 29;
      while (dc > 0 && uk_ma_dist_base[dc] > best_dist) dc--;
      if (freq_lit) { freq_lit[257 + lc]++; freq_dist[dc]++; }
      if (w) {
        uk_ma_bw_code(w, lit_code[257 + lc], lit_len[257 + lc]);
        if (uk_ma_len_extra[lc])
          uk_ma_bw_put(w, (uint32_t)(best_len - uk_ma_len_base[lc]),
                       uk_ma_len_extra[lc]);
        uk_ma_bw_code(w, dist_code[dc], dist_len[dc]);
        if (uk_ma_dist_extra[dc])
          uk_ma_bw_put(w, (uint32_t)(best_dist - uk_ma_dist_base[dc]),
                       uk_ma_dist_extra[dc]);
      }
      for (size_t p = pos + 1; p < pos + best_len && p + 2 < end; p++) {
        unsigned h = uk_ma_lz_hash(in + p);
        prev[p & (UK_MA_LZ_HASH_SIZE - 1)] = head[h];
        head[h] = (int32_t)p;
      }
      pos += best_len;
    } else {
      if (freq_lit) freq_lit[in[pos]]++;
      if (w) uk_ma_bw_code(w, lit_code[in[pos]], lit_len[in[pos]]);
      pos++;
    }
  }
}

/* Lazy scan of in[base..base+n) with the same carried window. */
static inline void uk_ma_lz_scan_lazy_win(const uint8_t *in, size_t base,
                                          size_t n,
                                          uint32_t *freq_lit,
                                          uint32_t *freq_dist,
                                          uk_ma_bw_t *w,
                                          const uint32_t *lit_code,
                                          const uint8_t *lit_len,
                                          const uint32_t *dist_code,
                                          const uint8_t *dist_len) {
  int32_t head[UK_MA_LZ_HASH_SIZE], prev[UK_MA_LZ_HASH_SIZE];
  for (unsigned i = 0; i < UK_MA_LZ_HASH_SIZE; i++) head[i] = prev[i] = -1;
  size_t end = base + n;
  size_t pos = base;
  size_t inserted = base > 32768 ? base - 32768 : 0;
  while (pos < end) {
    while (inserted < pos) uk_ma_lz_insert(in, end, inserted++, head, prev);
    size_t best_len, best_dist;
    uk_ma_lz_find(in, end, pos, head, prev, &best_len, &best_dist);
    if (best_len >= 3 && best_len < 258 && pos + 1 < end) {
      uk_ma_lz_insert(in, end, pos, head, prev);
      inserted = pos + 1;
      size_t next_len, next_dist;
      uk_ma_lz_find(in, end, pos + 1, head, prev, &next_len, &next_dist);
      if (next_len > best_len) best_len = 0; /* defer: literal now */
    }
    if (best_len >= 3) {
      int lc = 28;
      while (lc > 0 && uk_ma_len_base[lc] > best_len) lc--;
      int dc = 29;
      while (dc > 0 && uk_ma_dist_base[dc] > best_dist) dc--;
      if (freq_lit) { freq_lit[257 + lc]++; freq_dist[dc]++; }
      if (w) {
        uk_ma_bw_code(w, lit_code[257 + lc], lit_len[257 + lc]);
        if (uk_ma_len_extra[lc])
          uk_ma_bw_put(w, (uint32_t)(best_len - uk_ma_len_base[lc]),
                       uk_ma_len_extra[lc]);
        uk_ma_bw_code(w, dist_code[dc], dist_len[dc]);
        if (uk_ma_dist_extra[dc])
          uk_ma_bw_put(w, (uint32_t)(best_dist - uk_ma_dist_base[dc]),
                       uk_ma_dist_extra[dc]);
      }
      pos += best_len;
    } else {
      if (freq_lit) freq_lit[in[pos]]++;
      if (w) uk_ma_bw_code(w, lit_code[in[pos]], lit_len[in[pos]]);
      pos++;
    }
  }
}

/* Exact bit cost and winning face for the chunk in[base..base+n)
 * with carried window; faces as in uk_ma_chunk_choice. */
static inline size_t uk_ma_chunk_choice_win(const uint8_t *in, size_t base,
                                            size_t n, size_t bitpos,
                                            int *face,
                                            uk_ma_dyn_plan_t *plan_g,
                                            uk_ma_dyn_plan_t *plan_l) {
  uint32_t fg_lit[288] = {0}, fg_dist[30] = {0};
  uint32_t fl_lit[288] = {0}, fl_dist[30] = {0};
  uk_ma_lz_scan_win(in, base, n, fg_lit, fg_dist, NULL, NULL, NULL,
                    NULL, NULL);
  uk_ma_lz_scan_lazy_win(in, base, n, fl_lit, fl_dist, NULL, NULL,
                         NULL, NULL, NULL);
  fg_lit[256] = 1; fl_lit[256] = 1;
  uk_ma_dyn_plan_t pg, pl;
  if (uk_ma_dyn_plan_build(fg_lit, fg_dist, &pg) != 0) return 0;
  if (uk_ma_dyn_plan_build(fl_lit, fl_dist, &pl) != 0) return 0;
  if (plan_g) *plan_g = pg;
  if (plan_l) *plan_l = pl;
  size_t cand[5];
  unsigned pad = (unsigned)((8 - ((bitpos + 3) % 8)) % 8);
  cand[0] = 3 + pad + 32 + 8 * n;                    /* stored */
  cand[1] = uk_ma_fixed_bits(fg_lit, fg_dist);
  cand[2] = pg.bits;
  cand[3] = uk_ma_fixed_bits(fl_lit, fl_dist);
  cand[4] = pl.bits;
  int best = 0;
  for (int i = 1; i < 5; i++) if (cand[i] < cand[best]) best = i;
  if (face) *face = best;
  return cand[best];
}

/* Emit one fixed-Huffman block for in[base..base+n), carried window. */
static inline void uk_ma_emit_fixed_block_win(uk_ma_bw_t *w,
                                              const uint8_t *in,
                                              size_t base, size_t n,
                                              int bfinal, int lazy) {
  uint8_t litlen_len[288], dist_len[30];
  uint32_t litlen_code[288], dist_code[30];
  for (int i = 0; i < 288; i++)
    litlen_len[i] = (uint8_t)(i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8);
  for (int i = 0; i < 30; i++) dist_len[i] = 5;
  uk_ma_deflate_codes(litlen_len, 288, litlen_code);
  uk_ma_deflate_codes(dist_len, 30, dist_code);
  uk_ma_bw_put(w, bfinal ? 1u : 0u, 1);
  uk_ma_bw_put(w, 1, 2); /* BTYPE fixed */
  if (lazy)
    uk_ma_lz_scan_lazy_win(in, base, n, NULL, NULL, w, litlen_code,
                           litlen_len, dist_code, dist_len);
  else
    uk_ma_lz_scan_win(in, base, n, NULL, NULL, w, litlen_code,
                      litlen_len, dist_code, dist_len);
  uk_ma_bw_code(w, litlen_code[256], litlen_len[256]);
}

/* Emit one dynamic-Huffman block for in[base..base+n), carried window. */
static inline void uk_ma_emit_dynamic_block_win(uk_ma_bw_t *w,
                                                const uint8_t *in,
                                                size_t base, size_t n,
                                                int bfinal, int lazy,
                                                const uk_ma_dyn_plan_t *plan) {
  uint32_t lit_code[288], dist_code[30], cl_code[19];
  uk_ma_deflate_codes(plan->litlen_len, 288, lit_code);
  uk_ma_deflate_codes(plan->dist_len, 30, dist_code);
  uk_ma_deflate_codes(plan->cl_len, 19, cl_code);
  uk_ma_bw_put(w, bfinal ? 1u : 0u, 1);
  uk_ma_bw_put(w, 2, 2); /* BTYPE dynamic */
  uk_ma_bw_put(w, (uint32_t)(plan->hlit - 257), 5);
  uk_ma_bw_put(w, (uint32_t)(plan->hdist - 1), 5);
  uk_ma_bw_put(w, (uint32_t)(plan->hclen - 4), 4);
  for (int k = 0; k < plan->hclen; k++)
    uk_ma_bw_put(w, plan->cl_len[uk_ma_cl_order[k]], 3);
  for (int k = 0; k < plan->rle_n; k++) {
    uk_ma_bw_code(w, cl_code[plan->rle_sym[k]],
                  plan->cl_len[plan->rle_sym[k]]);
    if (plan->rle_ebits[k])
      uk_ma_bw_put(w, plan->rle_extra[k], plan->rle_ebits[k]);
  }
  if (lazy)
    uk_ma_lz_scan_lazy_win(in, base, n, NULL, NULL, w, lit_code,
                           plan->litlen_len, dist_code, plan->dist_len);
  else
    uk_ma_lz_scan_win(in, base, n, NULL, NULL, w, lit_code,
                      plan->litlen_len, dist_code, plan->dist_len);
  uk_ma_bw_code(w, lit_code[256], plan->litlen_len[256]);
}

/* Exact total bits for fixed-chunk multi-block with carried window,
 * or 0 on a bad chunk size / plan failure. */
static inline size_t uk_ma_multiblock_win_bits(const uint8_t *in, size_t n,
                                               size_t chunk) {
  if (chunk < 256 || chunk > 65535) return 0;
  size_t bits = 0, pos = 0;
  for (;;) {
    size_t len = n - pos > chunk ? chunk : n - pos;
    size_t cb = uk_ma_chunk_choice_win(in, pos, len, bits, NULL, NULL,
                                       NULL);
    if (!cb) return 0;
    bits += cb;
    pos += len;
    if (pos >= n) break;
  }
  return bits;
}

/* Fixed-chunk multi-block deflate with carried window. -1 on a bad
 * chunk size or too-small cap (checked exactly before writing). */
static inline int uk_ma_deflate_multiblock_win(const uint8_t *in, size_t n,
                                               size_t chunk,
                                               uint8_t *out, size_t cap,
                                               size_t *out_len) {
  size_t bits = uk_ma_multiblock_win_bits(in, n, chunk);
  if (!bits || (bits + 7) / 8 > cap) return -1;
  uk_ma_bw_t w = { out, cap, 0, 0 };
  size_t pos = 0;
  for (;;) {
    size_t len = n - pos > chunk ? chunk : n - pos;
    int bfinal = (pos + len >= n);
    int face = 0;
    uk_ma_dyn_plan_t pg, pl;
    if (!uk_ma_chunk_choice_win(in, pos, len, w.bits, &face, &pg, &pl))
      return -1;
    switch (face) {
      case 0: uk_ma_emit_stored_block(&w, in + pos, len, bfinal); break;
      case 1: uk_ma_emit_fixed_block_win(&w, in, pos, len, bfinal, 0); break;
      case 2: uk_ma_emit_dynamic_block_win(&w, in, pos, len, bfinal, 0, &pg); break;
      case 3: uk_ma_emit_fixed_block_win(&w, in, pos, len, bfinal, 1); break;
      default: uk_ma_emit_dynamic_block_win(&w, in, pos, len, bfinal, 1, &pl); break;
    }
    if (w.err) return -1;
    pos += len;
    if (pos >= n) break;
  }
  if (w.bits != bits) return -1; /* exact-accounting invariant */
  *out_len = (w.bits + 7) / 8;
  return 0;
}

/* Approximate log2(x) * 1024 for x >= 1 (linear mantissa). */
static inline uint32_t uk_ma_log2_milli(uint32_t x) {
  if (x <= 1) return 0;
  unsigned e = 63 - uk_ma_clz64(x);
  uint32_t mant = e >= 10 ? (x >> (e - 10)) & 1023u
                          : (x << (10 - e)) & 1023u;
  return (uint32_t)e * 1024u + mant;
}

/* Order-0 entropy cost estimate in bits * 1024. */
static inline uint64_t uk_ma_entropy_scaled(const uint32_t *freq,
                                            size_t total) {
  if (!total) return 0;
  uint32_t lt = uk_ma_log2_milli((uint32_t)total);
  uint64_t sum = 0;
  for (int i = 0; i < 256; i++)
    if (freq[i])
      sum += (uint64_t)freq[i] * (lt - uk_ma_log2_milli(freq[i]));
  return sum;
}

/* Adaptive chunk length at pos: extend in min_chunk steps while
 * joining the next step beats cutting before it (entropy estimate
 * plus a 192-bit fresh-header charge), capped at max_chunk. The
 * final step is evaluated the same way, so drift inside the tail
 * still cuts instead of taking the tail whole. */
static inline size_t uk_ma_adaptive_next(const uint8_t *in, size_t pos,
                                         size_t n, size_t min_chunk,
                                         size_t max_chunk) {
  size_t remaining = n - pos;
  if (remaining <= min_chunk) return remaining;
  uint32_t freq[256] = {0};
  size_t len = min_chunk;
  for (size_t i = 0; i < len; i++) freq[in[pos + i]]++;
  while (len < max_chunk && len < remaining) {
    size_t step = min_chunk;
    if (len + step > max_chunk) step = max_chunk - len;
    if (len + step > remaining) step = remaining - len;
    uint32_t sfreq[256] = {0}, cfreq[256];
    for (size_t i = 0; i < step; i++) sfreq[in[pos + len + i]]++;
    for (int i = 0; i < 256; i++) cfreq[i] = freq[i] + sfreq[i];
    uint64_t split = uk_ma_entropy_scaled(freq, len) +
                     uk_ma_entropy_scaled(sfreq, step) +
                     (uint64_t)192 * 1024;
    uint64_t join = uk_ma_entropy_scaled(cfreq, len + step);
    if (split < join) break; /* drift: cut before this step */
    for (int i = 0; i < 256; i++) freq[i] = cfreq[i];
    len += step;
  }
  return len;
}

static inline int uk_ma_adaptive_params_ok(size_t min_chunk,
                                           size_t max_chunk) {
  return min_chunk >= 256 && max_chunk <= 65535 &&
         min_chunk <= max_chunk;
}

/* Exact total bits for adaptive splitting with carried window, or
 * 0 on bad parameters / plan failure. */
static inline size_t uk_ma_adaptive_bits(const uint8_t *in, size_t n,
                                         size_t min_chunk,
                                         size_t max_chunk) {
  if (!uk_ma_adaptive_params_ok(min_chunk, max_chunk)) return 0;
  size_t bits = 0, pos = 0;
  for (;;) {
    size_t len = n ? uk_ma_adaptive_next(in, pos, n, min_chunk,
                                         max_chunk)
                   : 0;
    size_t cb = uk_ma_chunk_choice_win(in, pos, len, bits, NULL, NULL,
                                       NULL);
    if (!cb) return 0;
    bits += cb;
    pos += len;
    if (pos >= n) break;
  }
  return bits;
}

/* Adaptive-boundary multi-block deflate with carried window. -1 on
 * bad parameters or too-small cap (checked exactly before writing,
 * so out is untouched on -1). */
static inline int uk_ma_deflate_adaptive(const uint8_t *in, size_t n,
                                        size_t min_chunk,
                                        size_t max_chunk,
                                        uint8_t *out, size_t cap,
                                        size_t *out_len) {
  size_t bits = uk_ma_adaptive_bits(in, n, min_chunk, max_chunk);
  if (!bits || (bits + 7) / 8 > cap) return -1;
  uk_ma_bw_t w = { out, cap, 0, 0 };
  size_t pos = 0;
  for (;;) {
    size_t len = n ? uk_ma_adaptive_next(in, pos, n, min_chunk,
                                         max_chunk)
                   : 0;
    int bfinal = (pos + len >= n);
    int face = 0;
    uk_ma_dyn_plan_t pg, pl;
    if (!uk_ma_chunk_choice_win(in, pos, len, w.bits, &face, &pg, &pl))
      return -1;
    switch (face) {
      case 0: uk_ma_emit_stored_block(&w, in + pos, len, bfinal); break;
      case 1: uk_ma_emit_fixed_block_win(&w, in, pos, len, bfinal, 0); break;
      case 2: uk_ma_emit_dynamic_block_win(&w, in, pos, len, bfinal, 0, &pg); break;
      case 3: uk_ma_emit_fixed_block_win(&w, in, pos, len, bfinal, 1); break;
      default: uk_ma_emit_dynamic_block_win(&w, in, pos, len, bfinal, 1, &pl); break;
    }
    if (w.err) return -1;
    pos += len;
    if (pos >= n) break;
  }
  if (w.bits != bits) return -1; /* exact-accounting invariant */
  *out_len = (w.bits + 7) / 8;
  return 0;
}

/* Smallest of phase13 best_multi and adaptive (1024..32768) by
 * exact byte count; never worse than uk_ma_deflate_best_multi. */
static inline int uk_ma_deflate_best_adaptive(const uint8_t *in, size_t n,
                                              uint8_t *out, size_t cap,
                                              size_t *out_len) {
  size_t abits = uk_ma_adaptive_bits(in, n, 1024, 32768);
  if (!abits) return -1;
  size_t abytes = (abits + 7) / 8;
  size_t mlen = 0;
  int rc = uk_ma_deflate_best_multi(in, n, out, cap, &mlen);
  if (rc == 0 && mlen <= abytes) {
    *out_len = mlen;
    return 0;
  }
  if (abytes > cap) return -1;
  return uk_ma_deflate_adaptive(in, n, 1024, 32768, out, cap, out_len);
}

/* zlib wrapper over uk_ma_deflate_best_adaptive. */
static inline int uk_ma_zlib_compress_best_adaptive(const uint8_t *in,
                                                    size_t n,
                                                    uint8_t *out,
                                                    size_t cap,
                                                    size_t *out_len) {
  if (cap < 6) return -1;
  if (uk_ma_zlib_header(out, 3) != 0) return -1;
  size_t dlen = 0;
  if (uk_ma_deflate_best_adaptive(in, n, out + 2, cap - 6, &dlen) != 0)
    return -1;
  uk_ma_zlib_adler_trailer(out + 2 + dlen,
                           uk_ma_adler32_update(1, in, n));
  *out_len = dlen + 6;
  return 0;
}

/* ---- phase15: multi-bit fast-table inflate decode ----
 * A 9-bit primary lookup resolves short Huffman codes in one peek
 * at the next stream bits; codes longer than 9 bits (marked -2)
 * and the final fewer-than-9 bits of a stream fall back to the
 * exact phase10 bit-by-bit decoder, so the fast face agrees with
 * uk_ma_inflate on rc, output bytes and consumed count for every
 * stream, valid or not. Invalid prefixes of an incomplete code
 * (the lone one-bit distance shape) are marked -1 and refuse at
 * once, where the slow face walks to the same -1. Clean-room from
 * RFC 1951 shapes; no third-party code. */
#define UK_MA_HDEC_FAST_BITS 9
#define UK_MA_HDEC_FAST_SIZE (1 << UK_MA_HDEC_FAST_BITS)
typedef struct {
  int16_t sym[UK_MA_HDEC_FAST_SIZE]; /* >=0 symbol, -1 invalid, -2 long */
  uint8_t len[UK_MA_HDEC_FAST_SIZE]; /* code length when sym >= 0 */
  uk_ma_hdec_t slow;
  unsigned long hits, fallbacks;
} uk_ma_hdec_fast_t;
/* Validate lengths exactly as uk_ma_hdec_build, then fill the
 * primary table. The peek index holds stream bits in arrival
 * order (first bit in bit 0); Huffman codes arrive most-
 * significant bit first, so a code's table index is its bit
 * reversal, replicated over the unused high peek bits. */
static inline int uk_ma_hdec_fast_build(const uint8_t *len, int n,
                                        uk_ma_hdec_fast_t *t) {
  if (uk_ma_hdec_build(len, n, &t->slow) != 0) return -1;
  uint32_t code[288];
  uk_ma_deflate_codes(len, n, code);
  for (int i = 0; i < UK_MA_HDEC_FAST_SIZE; i++) {
    t->sym[i] = -1;
    t->len[i] = 0;
  }
  t->hits = t->fallbacks = 0;
  for (int i = 0; i < n; i++) {
    int l = len[i];
    if (!l) continue;
    if (l <= UK_MA_HDEC_FAST_BITS) {
      uint32_t rev = 0;
      for (int k = 0; k < l; k++)
        rev = (rev << 1) | ((code[i] >> k) & 1u);
      for (uint32_t j = 0; j < (1u << (UK_MA_HDEC_FAST_BITS - l)); j++) {
        uint32_t idx = rev | (j << l);
        t->sym[idx] = (int16_t)i;
        t->len[idx] = (uint8_t)l;
      }
    } else {
      uint32_t top = code[i] >> (l - UK_MA_HDEC_FAST_BITS);
      uint32_t rev = 0;
      for (int k = 0; k < UK_MA_HDEC_FAST_BITS; k++)
        rev = (rev << 1) | ((top >> k) & 1u);
      t->sym[rev] = -2;
    }
  }
  return 0;
}
static inline int uk_ma_hdec_fast_sym(uk_ma_br_t *r,
                                      uk_ma_hdec_fast_t *t) {
  size_t total = r->n * 8;
  if (r->bits + UK_MA_HDEC_FAST_BITS <= total) {
    uint32_t idx = 0;
    for (int k = 0; k < UK_MA_HDEC_FAST_BITS; k++) {
      size_t b = r->bits + (size_t)k;
      idx |= (uint32_t)((r->in[b / 8] >> (b % 8)) & 1u) << k;
    }
    int16_t s = t->sym[idx];
    if (s >= 0) {
      r->bits += t->len[idx];
      t->hits++;
      return s;
    }
    if (s == -1) return -1; /* invalid prefix: slow face also -1 */
    t->fallbacks++;         /* long code: exact slow walk */
  } else {
    t->fallbacks++;         /* stream tail: exact slow walk */
  }
  return uk_ma_hdec_sym(r, &t->slow);
}
/* uk_ma_inflate_ex twin on fast tables. hits/fallbacks (either may
 * be NULL) accumulate table resolutions vs slow-walk fallbacks
 * across all blocks of the stream. */
static inline int uk_ma_inflate_fast_ex(const uint8_t *in, size_t n,
                                        uint8_t *out, size_t cap,
                                        size_t *out_len,
                                        size_t *consumed,
                                        unsigned long *hits,
                                        unsigned long *fallbacks) {
  uk_ma_br_t r = { in, n, 0, 0 };
  size_t produced = 0;
  unsigned long hit_total = 0, fall_total = 0;
  for (;;) {
    uint32_t bfinal = uk_ma_br_get(&r, 1);
    uint32_t btype = uk_ma_br_get(&r, 2);
    if (r.err || btype == 3) return -1;
    if (btype == 0) {
      r.bits = (r.bits + 7) / 8 * 8; /* align to byte boundary */
      if (r.bits / 8 + 4 > n) return -1;
      const uint8_t *p = in + r.bits / 8;
      unsigned len = p[0] | ((unsigned)p[1] << 8);
      unsigned nlen = p[2] | ((unsigned)p[3] << 8);
      if ((len ^ nlen) != 0xffffu) return -1;
      r.bits += 32;
      if (r.bits / 8 + len > n || produced + len > cap) return -1;
      for (unsigned i = 0; i < len; i++)
        out[produced++] = in[r.bits / 8 + i];
      r.bits += (size_t)len * 8;
    } else {
      uint8_t litlen_len[288], dist_len[32];
      if (btype == 1) {
        for (int i = 0; i < 288; i++)
          litlen_len[i] = (uint8_t)(i < 144 ? 8 : i < 256 ? 9
                                    : i < 280 ? 7 : 8);
        for (int i = 0; i < 32; i++) dist_len[i] = 5;
      } else {
        static const uint8_t order[19] = {
          16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
        };
        int hlit = (int)uk_ma_br_get(&r, 5) + 257;
        int hdist = (int)uk_ma_br_get(&r, 5) + 1;
        int hclen = (int)uk_ma_br_get(&r, 4) + 4;
        if (r.err || hlit > 288 || hdist > 32) return -1;
        uint8_t clen[19] = {0};
        for (int i = 0; i < hclen; i++)
          clen[order[i]] = (uint8_t)uk_ma_br_get(&r, 3);
        if (r.err) return -1;
        uk_ma_hdec_fast_t cdec;
        if (uk_ma_hdec_fast_build(clen, 19, &cdec) != 0 ||
            cdec.slow.total == 0)
          return -1;
        uint8_t lens[320];
        int got = 0;
        while (got < hlit + hdist) {
          int sym = uk_ma_hdec_fast_sym(&r, &cdec);
          if (sym < 0) return -1;
          if (sym < 16) {
            lens[got++] = (uint8_t)sym;
          } else if (sym == 16) {
            if (got == 0) return -1;
            int rep = 3 + (int)uk_ma_br_get(&r, 2);
            if (r.err || got + rep > hlit + hdist) return -1;
            while (rep--) { lens[got] = lens[got - 1]; got++; }
          } else {
            int rep = sym == 17 ? 3 + (int)uk_ma_br_get(&r, 3)
                                : 11 + (int)uk_ma_br_get(&r, 7);
            if (r.err || got + rep > hlit + hdist) return -1;
            while (rep--) lens[got++] = 0;
          }
        }
        hit_total += cdec.hits;
        fall_total += cdec.fallbacks;
        if (!lens[256]) return -1; /* end-of-block code must exist */
        for (int i = 0; i < 288; i++)
          litlen_len[i] = i < hlit ? lens[i] : 0;
        for (int i = 0; i < 32; i++)
          dist_len[i] = i < hdist ? lens[hlit + i] : 0;
      }
      uk_ma_hdec_fast_t ldec, ddec;
      if (uk_ma_hdec_fast_build(litlen_len, 288, &ldec) != 0) return -1;
      if (uk_ma_hdec_fast_build(dist_len, 32, &ddec) != 0) return -1;
      for (;;) {
        int sym = uk_ma_hdec_fast_sym(&r, &ldec);
        if (sym < 0) return -1;
        if (sym < 256) {
          if (produced >= cap) return -1;
          out[produced++] = (uint8_t)sym;
        } else if (sym == 256) {
          break;
        } else {
          int lc = sym - 257;
          if (lc > 28) return -1;
          size_t len = uk_ma_len_base[lc];
          if (uk_ma_len_extra[lc]) {
            len += uk_ma_br_get(&r, uk_ma_len_extra[lc]);
            if (r.err) return -1;
          }
          int dc = uk_ma_hdec_fast_sym(&r, &ddec);
          if (dc < 0 || dc > 29) return -1;
          size_t dist = uk_ma_dist_base[dc];
          if (uk_ma_dist_extra[dc]) {
            dist += uk_ma_br_get(&r, uk_ma_dist_extra[dc]);
            if (r.err) return -1;
          }
          if (dist > produced || produced + len > cap) return -1;
          for (size_t i = 0; i < len; i++) {
            out[produced] = out[produced - dist];
            produced++;
          }
        }
      }
      hit_total += ldec.hits + ddec.hits;
      fall_total += ldec.fallbacks + ddec.fallbacks;
    }
    if (bfinal) break;
  }
  *out_len = produced;
  if (consumed) *consumed = (r.bits + 7) / 8;
  if (hits) *hits = hit_total;
  if (fallbacks) *fallbacks = fall_total;
  return 0;
}
static inline int uk_ma_inflate_fast(const uint8_t *in, size_t n,
                                     uint8_t *out, size_t cap,
                                     size_t *out_len) {
  return uk_ma_inflate_fast_ex(in, n, out, cap, out_len, NULL,
                               NULL, NULL);
}
/* uk_ma_zlib_decompress twin on the fast inflate face. */
static inline int uk_ma_zlib_decompress_fast(const uint8_t *in, size_t n,
                                             uint8_t *out, size_t cap,
                                             size_t *out_len) {
  if (n < 6 || uk_ma_zlib_check_header(in) != 0) return -1;
  size_t consumed = 0;
  if (uk_ma_inflate_fast_ex(in + 2, n - 2, out, cap, out_len,
                            &consumed, NULL, NULL) != 0)
    return -1;
  if (2 + consumed + 4 != n) return -1;
  const uint8_t *t = in + 2 + consumed;
  uint32_t want = ((uint32_t)t[0] << 24) | ((uint32_t)t[1] << 16) |
                  ((uint32_t)t[2] << 8) | t[3];
  if (want != uk_ma_adler32_update(1, out, *out_len)) return -1;
  return 0;
}


/* ---- phase16: two-level (9+6) fast-table inflate decode ----
 * Codes of 10..15 bits, which phase15 resolved by slow walk,
 * resolve through a 6-bit secondary table keyed by the bits after
 * the 9-bit primary prefix. At most UK_MA_HDEC_FAST2_SUBS distinct
 * long prefixes get a secondary table (first-seen order); further
 * prefixes, and the final fewer-than-15 bits of a stream, keep
 * the exact phase10 slow walk, so rc/output/consumed agree with
 * uk_ma_inflate on every stream. A complete code's long-prefix
 * subtree is itself complete, so a built secondary table has no
 * invalid entries. The peek assembles up to 15 stream bits from
 * three bytes at word level instead of bit by bit. Clean-room
 * from RFC 1951 shapes; no third-party code. */
#define UK_MA_HDEC_FAST2_SUB_BITS 6
#define UK_MA_HDEC_FAST2_SUB_SIZE (1 << UK_MA_HDEC_FAST2_SUB_BITS)
#define UK_MA_HDEC_FAST2_SUBS 16
typedef struct {
  uk_ma_hdec_fast_t pri; /* phase15 primary; sym -2 = long prefix */
  int16_t sub_idx[UK_MA_HDEC_FAST_SIZE]; /* secondary index or -1 */
  int16_t sub_sym[UK_MA_HDEC_FAST2_SUBS][UK_MA_HDEC_FAST2_SUB_SIZE];
  uint8_t sub_len[UK_MA_HDEC_FAST2_SUBS][UK_MA_HDEC_FAST2_SUB_SIZE];
  int nsubs;        /* secondary tables built */
  int sub_overflow; /* long prefixes left on the slow walk */
  unsigned long hits2;
} uk_ma_hdec_fast2_t;
static inline int uk_ma_hdec_fast2_build(const uint8_t *len, int n,
                                         uk_ma_hdec_fast2_t *t) {
  if (uk_ma_hdec_fast_build(len, n, &t->pri) != 0) return -1;
  for (int i = 0; i < UK_MA_HDEC_FAST_SIZE; i++) t->sub_idx[i] = -1;
  t->nsubs = 0;
  t->sub_overflow = 0;
  t->hits2 = 0;
  uint32_t code[288];
  uk_ma_deflate_codes(len, n, code);
  for (int i = 0; i < n; i++) {
    int l = len[i];
    if (l <= UK_MA_HDEC_FAST_BITS) continue;
    uint32_t top = code[i] >> (l - UK_MA_HDEC_FAST_BITS);
    uint32_t rev = 0;
    for (int k = 0; k < UK_MA_HDEC_FAST_BITS; k++)
      rev = (rev << 1) | ((top >> k) & 1u);
    if (t->sub_idx[rev] == -1) {
      if (t->nsubs >= UK_MA_HDEC_FAST2_SUBS) {
        t->sub_idx[rev] = -2; /* overflow: counted once per prefix */
        t->sub_overflow++;
        continue;
      }
      int si = t->nsubs++;
      t->sub_idx[rev] = (int16_t)si;
      for (int j = 0; j < UK_MA_HDEC_FAST2_SUB_SIZE; j++) {
        t->sub_sym[si][j] = -1;
        t->sub_len[si][j] = 0;
      }
    }
    int si = t->sub_idx[rev];
    if (si < 0) continue; /* overflow prefix: slow walk */
    int sl = l - UK_MA_HDEC_FAST_BITS; /* 1..6 suffix bits */
    uint32_t suffix = code[i] & ((1u << sl) - 1u);
    uint32_t srev = 0;
    for (int k = 0; k < sl; k++)
      srev = (srev << 1) | ((suffix >> k) & 1u);
    for (uint32_t j = 0; j < (1u << (UK_MA_HDEC_FAST2_SUB_BITS - sl)); j++) {
      uint32_t idx = srev | (j << sl);
      t->sub_sym[si][idx] = (int16_t)i;
      t->sub_len[si][idx] = (uint8_t)l;
    }
  }
  return 0;
}
/* Peek up to 15 stream bits in arrival order (first bit in bit 0)
 * from three bytes; caller guarantees bits+15 <= n*8. */
static inline uint32_t uk_ma_br_peek15(const uk_ma_br_t *r) {
  size_t p = r->bits / 8;
  uint32_t v = (uint32_t)r->in[p] | ((uint32_t)r->in[p + 1] << 8) |
               ((uint32_t)r->in[p + 2] << 16);
  return (v >> (r->bits % 8)) & 0x7fffu;
}
static inline int uk_ma_hdec_fast2_sym(uk_ma_br_t *r,
                                       uk_ma_hdec_fast2_t *t) {
  size_t total = r->n * 8;
  if (r->bits + 15 <= total) {
    uint32_t idx = uk_ma_br_peek15(r);
    uint32_t pidx = idx & (UK_MA_HDEC_FAST_SIZE - 1);
    int16_t s = t->pri.sym[pidx];
    if (s >= 0) {
      r->bits += t->pri.len[pidx];
      t->pri.hits++;
      return s;
    }
    if (s == -1) return -1; /* invalid prefix: slow face also -1 */
    int si = t->sub_idx[pidx];
    if (si >= 0) {
      uint32_t sidx = idx >> UK_MA_HDEC_FAST_BITS;
      int16_t ss = t->sub_sym[si][sidx];
      if (ss >= 0) {
        r->bits += t->sub_len[si][sidx];
        t->hits2++;
        return ss;
      }
      return -1; /* unreachable for a complete code; refuse loudly */
    }
    t->pri.fallbacks++; /* overflow long prefix: exact slow walk */
  } else if (r->bits + UK_MA_HDEC_FAST_BITS <= total) {
    /* 9..14 bits left: primary may still resolve a short code */
    size_t p = r->bits / 8;
    uint32_t v = (uint32_t)r->in[p] | ((uint32_t)r->in[p + 1] << 8);
    uint32_t pidx = (v >> (r->bits % 8)) & (UK_MA_HDEC_FAST_SIZE - 1);
    int16_t s = t->pri.sym[pidx];
    if (s >= 0 && r->bits + t->pri.len[pidx] <= total) {
      r->bits += t->pri.len[pidx];
      t->pri.hits++;
      return s;
    }
    if (s == -1) return -1;
    t->pri.fallbacks++; /* long code / short tail: exact slow walk */
  } else {
    t->pri.fallbacks++; /* stream tail: exact slow walk */
  }
  return uk_ma_hdec_sym(r, &t->pri.slow);
}
/* uk_ma_inflate_fast2_ex twin on two-level tables. hits/hits2/
 * fallbacks (any may be NULL) accumulate primary resolutions,
 * secondary resolutions and slow-walk fallbacks across blocks. */
static inline int uk_ma_inflate_fast2_ex(const uint8_t *in, size_t n,
                                        uint8_t *out, size_t cap,
                                        size_t *out_len,
                                        size_t *consumed,
                                        unsigned long *hits,
                                        unsigned long *hits2,
                                        unsigned long *fallbacks) {
  uk_ma_br_t r = { in, n, 0, 0 };
  size_t produced = 0;
  unsigned long hit_total = 0, hit2_total = 0, fall_total = 0;
  for (;;) {
    uint32_t bfinal = uk_ma_br_get(&r, 1);
    uint32_t btype = uk_ma_br_get(&r, 2);
    if (r.err || btype == 3) return -1;
    if (btype == 0) {
      r.bits = (r.bits + 7) / 8 * 8; /* align to byte boundary */
      if (r.bits / 8 + 4 > n) return -1;
      const uint8_t *p = in + r.bits / 8;
      unsigned len = p[0] | ((unsigned)p[1] << 8);
      unsigned nlen = p[2] | ((unsigned)p[3] << 8);
      if ((len ^ nlen) != 0xffffu) return -1;
      r.bits += 32;
      if (r.bits / 8 + len > n || produced + len > cap) return -1;
      for (unsigned i = 0; i < len; i++)
        out[produced++] = in[r.bits / 8 + i];
      r.bits += (size_t)len * 8;
    } else {
      uint8_t litlen_len[288], dist_len[32];
      if (btype == 1) {
        for (int i = 0; i < 288; i++)
          litlen_len[i] = (uint8_t)(i < 144 ? 8 : i < 256 ? 9
                                    : i < 280 ? 7 : 8);
        for (int i = 0; i < 32; i++) dist_len[i] = 5;
      } else {
        static const uint8_t order[19] = {
          16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
        };
        int hlit = (int)uk_ma_br_get(&r, 5) + 257;
        int hdist = (int)uk_ma_br_get(&r, 5) + 1;
        int hclen = (int)uk_ma_br_get(&r, 4) + 4;
        if (r.err || hlit > 288 || hdist > 32) return -1;
        uint8_t clen[19] = {0};
        for (int i = 0; i < hclen; i++)
          clen[order[i]] = (uint8_t)uk_ma_br_get(&r, 3);
        if (r.err) return -1;
        uk_ma_hdec_fast2_t cdec;
        if (uk_ma_hdec_fast2_build(clen, 19, &cdec) != 0 ||
            cdec.pri.slow.total == 0)
          return -1;
        uint8_t lens[320];
        int got = 0;
        while (got < hlit + hdist) {
          int sym = uk_ma_hdec_fast2_sym(&r, &cdec);
          if (sym < 0) return -1;
          if (sym < 16) {
            lens[got++] = (uint8_t)sym;
          } else if (sym == 16) {
            if (got == 0) return -1;
            int rep = 3 + (int)uk_ma_br_get(&r, 2);
            if (r.err || got + rep > hlit + hdist) return -1;
            while (rep--) { lens[got] = lens[got - 1]; got++; }
          } else {
            int rep = sym == 17 ? 3 + (int)uk_ma_br_get(&r, 3)
                                : 11 + (int)uk_ma_br_get(&r, 7);
            if (r.err || got + rep > hlit + hdist) return -1;
            while (rep--) lens[got++] = 0;
          }
        }
        hit_total += cdec.pri.hits;
        hit2_total += cdec.hits2;
        fall_total += cdec.pri.fallbacks;
        if (!lens[256]) return -1; /* end-of-block code must exist */
        for (int i = 0; i < 288; i++)
          litlen_len[i] = i < hlit ? lens[i] : 0;
        for (int i = 0; i < 32; i++)
          dist_len[i] = i < hdist ? lens[hlit + i] : 0;
      }
      uk_ma_hdec_fast2_t ldec, ddec;
      if (uk_ma_hdec_fast2_build(litlen_len, 288, &ldec) != 0) return -1;
      if (uk_ma_hdec_fast2_build(dist_len, 32, &ddec) != 0) return -1;
      for (;;) {
        int sym = uk_ma_hdec_fast2_sym(&r, &ldec);
        if (sym < 0) return -1;
        if (sym < 256) {
          if (produced >= cap) return -1;
          out[produced++] = (uint8_t)sym;
        } else if (sym == 256) {
          break;
        } else {
          int lc = sym - 257;
          if (lc > 28) return -1;
          size_t len = uk_ma_len_base[lc];
          if (uk_ma_len_extra[lc]) {
            len += uk_ma_br_get(&r, uk_ma_len_extra[lc]);
            if (r.err) return -1;
          }
          int dc = uk_ma_hdec_fast2_sym(&r, &ddec);
          if (dc < 0 || dc > 29) return -1;
          size_t dist = uk_ma_dist_base[dc];
          if (uk_ma_dist_extra[dc]) {
            dist += uk_ma_br_get(&r, uk_ma_dist_extra[dc]);
            if (r.err) return -1;
          }
          if (dist > produced || produced + len > cap) return -1;
          for (size_t i = 0; i < len; i++) {
            out[produced] = out[produced - dist];
            produced++;
          }
        }
      }
      hit_total += ldec.pri.hits + ddec.pri.hits;
      hit2_total += ldec.hits2 + ddec.hits2;
      fall_total += ldec.pri.fallbacks + ddec.pri.fallbacks;
    }
    if (bfinal) break;
  }
  *out_len = produced;
  if (consumed) *consumed = (r.bits + 7) / 8;
  if (hits) *hits = hit_total;
  if (hits2) *hits2 = hit2_total;
  if (fallbacks) *fallbacks = fall_total;
  return 0;
}
static inline int uk_ma_inflate_fast2(const uint8_t *in, size_t n,
                                      uint8_t *out, size_t cap,
                                      size_t *out_len) {
  return uk_ma_inflate_fast2_ex(in, n, out, cap, out_len, NULL,
                                NULL, NULL, NULL);
}
/* uk_ma_zlib_decompress twin on the two-level fast inflate face. */
static inline int uk_ma_zlib_decompress_fast2(const uint8_t *in, size_t n,
                                              uint8_t *out, size_t cap,
                                              size_t *out_len) {
  if (n < 6 || uk_ma_zlib_check_header(in) != 0) return -1;
  size_t consumed = 0;
  if (uk_ma_inflate_fast2_ex(in + 2, n - 2, out, cap, out_len,
                             &consumed, NULL, NULL, NULL) != 0)
    return -1;
  if (2 + consumed + 4 != n) return -1;
  const uint8_t *t = in + 2 + consumed;
  uint32_t want = ((uint32_t)t[0] << 24) | ((uint32_t)t[1] << 16) |
                  ((uint32_t)t[2] << 8) | t[3];
  if (want != uk_ma_adler32_update(1, out, *out_len)) return -1;
  return 0;
}


/* ---- phase17: secondary-pool allocation order evaluation ----
 * Phase16 gave secondary tables to the first 16 distinct long
 * prefixes in symbol order; a hot prefix whose symbols sort late
 * stayed on the slow walk while cold early prefixes held tables.
 * uk_ma_hdec_fast2_build_ex takes a pool cap (0..16, so a caller
 * with a tight stack budget can trade tables for bytes) and an
 * allocation order: FIRST is the phase16 first-seen order, WEIGHT
 * ranks prefixes by total caller weight of their long codes
 * (weights NULL counts codes), ties broken by first-seen so the
 * choice is deterministic. Overflow prefixes keep the exact
 * phase10 slow walk under every cap/order, so decode results do
 * not depend on the allocation, only hits2/fallbacks do. The
 * 16-table pool itself is unchanged (no 32-table variant: at
 * 192 table bytes per secondary the pool is not the stack driver
 * next to the ~1.5KB primary, and overflow already degrades to
 * exact slow walk rather than failing). */
#define UK_MA_HDEC_FAST2_ORDER_FIRST 0
#define UK_MA_HDEC_FAST2_ORDER_WEIGHT 1
/* Table bytes a fast2 decoder with pool_cap secondary tables
 * occupies: primary table + sub_idx + cap secondary tables
 * (64 entries of int16 sym + uint8 len each). 0 on bad cap. */
static inline size_t uk_ma_hdec_fast2_stack_bytes(int pool_cap) {
  if (pool_cap < 0 || pool_cap > UK_MA_HDEC_FAST2_SUBS) return 0;
  return sizeof(uk_ma_hdec_fast_t)
       + sizeof(int16_t) * UK_MA_HDEC_FAST_SIZE
       + (size_t)pool_cap * UK_MA_HDEC_FAST2_SUB_SIZE
             * (sizeof(int16_t) + sizeof(uint8_t));
}
static inline int uk_ma_hdec_fast2_build_ex(const uint8_t *len, int n,
                                            uk_ma_hdec_fast2_t *t,
                                            int pool_cap, int order,
                                            const uint32_t *weights) {
  if (!t || n < 0 || n > 288 || (n > 0 && !len)) return -1;
  if (pool_cap < 0 || pool_cap > UK_MA_HDEC_FAST2_SUBS) return -1;
  if (order != UK_MA_HDEC_FAST2_ORDER_FIRST &&
      order != UK_MA_HDEC_FAST2_ORDER_WEIGHT) return -1;
  if (uk_ma_hdec_fast_build(len, n, &t->pri) != 0) return -1;
  for (int i = 0; i < UK_MA_HDEC_FAST_SIZE; i++) t->sub_idx[i] = -1;
  t->nsubs = 0;
  t->sub_overflow = 0;
  t->hits2 = 0;
  uint32_t code[288];
  uk_ma_deflate_codes(len, n, code);
  /* Collect distinct long prefixes in first-seen order with
   * their total weight; at most n of them. */
  int npref = 0;
  uint32_t pref_rev[288];
  uint64_t pref_w[288];
  for (int i = 0; i < n; i++) {
    int l = len[i];
    if (l <= UK_MA_HDEC_FAST_BITS) continue;
    uint32_t top = code[i] >> (l - UK_MA_HDEC_FAST_BITS);
    uint32_t rev = 0;
    for (int k = 0; k < UK_MA_HDEC_FAST_BITS; k++)
      rev = (rev << 1) | ((top >> k) & 1u);
    int j = 0;
    while (j < npref && pref_rev[j] != rev) j++;
    if (j == npref) {
      pref_rev[npref] = rev;
      pref_w[npref] = 0;
      npref++;
    }
    pref_w[j] += weights ? weights[i] : 1u;
  }
  /* Rank: WEIGHT sorts by weight desc, first-seen asc on ties
   * (insertion sort; npref <= 288 and this is build-time only).
   * FIRST keeps collection order. */
  int rank[288];
  for (int i = 0; i < npref; i++) rank[i] = i;
  if (order == UK_MA_HDEC_FAST2_ORDER_WEIGHT) {
    for (int i = 1; i < npref; i++) {
      int cur = rank[i], j = i - 1;
      while (j >= 0 && pref_w[rank[j]] < pref_w[cur]) {
        rank[j + 1] = rank[j];
        j--;
      }
      rank[j + 1] = cur;
    }
  }
  for (int i = 0; i < npref; i++) {
    uint32_t rev = pref_rev[rank[i]];
    if (i < pool_cap) {
      int si = t->nsubs++;
      t->sub_idx[rev] = (int16_t)si;
      for (int j = 0; j < UK_MA_HDEC_FAST2_SUB_SIZE; j++) {
        t->sub_sym[si][j] = -1;
        t->sub_len[si][j] = 0;
      }
    } else {
      t->sub_idx[rev] = -2; /* overflow: exact slow walk */
      t->sub_overflow++;
    }
  }
  for (int i = 0; i < n; i++) {
    int l = len[i];
    if (l <= UK_MA_HDEC_FAST_BITS) continue;
    uint32_t top = code[i] >> (l - UK_MA_HDEC_FAST_BITS);
    uint32_t rev = 0;
    for (int k = 0; k < UK_MA_HDEC_FAST_BITS; k++)
      rev = (rev << 1) | ((top >> k) & 1u);
    int si = t->sub_idx[rev];
    if (si < 0) continue; /* overflow prefix: slow walk */
    int sl = l - UK_MA_HDEC_FAST_BITS; /* 1..6 suffix bits */
    uint32_t suffix = code[i] & ((1u << sl) - 1u);
    uint32_t srev = 0;
    for (int k = 0; k < sl; k++)
      srev = (srev << 1) | ((suffix >> k) & 1u);
    for (uint32_t j = 0; j < (1u << (UK_MA_HDEC_FAST2_SUB_BITS - sl)); j++) {
      uint32_t idx = srev | (j << sl);
      t->sub_sym[si][idx] = (int16_t)i;
      t->sub_len[si][idx] = (uint8_t)l;
    }
  }
  return 0;
}


/* ---- phase18: optimal (shortest-path) deflate parsing ----
 * Forward DP over literal/match edges with exact token bit
 * costs under caller litlen/dist code lengths. Matches come
 * from the same 64-deep hash chain the greedy/lazy scans use
 * (all positions before pos inserted, ring prev table), then
 * Pareto-pruned: a candidate is dropped only when another has
 * max length >= and distance cost <=, so no cheapest edge of
 * any length is lost. The result is optimal over that
 * candidate graph; on inputs where the chain holds every
 * match (small n) it is the global optimum. Fixed-length
 * optimal therefore never exceeds fixed greedy/lazy bits,
 * whose token paths are graph paths. Length-implied weights
 * for the phase17 pool were evaluated and rejected here: in a
 * complete code every 9-bit prefix subtree carries exactly
 * 2^-9 expected mass, so code lengths alone cannot rank
 * prefixes; caller frequencies remain the only signal.
 * Scratch is caller-provided (12 bytes/position + 16, 4-byte
 * aligned): DP cost, backtrack choice and forward choice.
 * Dynamic-optimal iterates parse -> dynamic plan -> reparse
 * under the plan lengths (at most 4 rounds), keeping the best
 * exact total (header bits + token bits under that plan);
 * convergence is not guaranteed, the kept best is exact for
 * the emitted stream either way. Clean-room, RFC 1951. */
#define UK_MA_OPTIMAL_MAX_N (1u << 26)
static inline size_t uk_ma_optimal_scratch_bytes(size_t n) {
  if (n > UK_MA_OPTIMAL_MAX_N) return 0;
  return 12 * n + 16;
}
typedef struct {
  uint32_t *cost;      /* n+1 */
  uint16_t *choice_len;  /* n+1, edge into pos */
  uint16_t *choice_dist; /* n+1 */
  uint16_t *fwd_len;     /* n, edge out of pos on best path */
  uint16_t *fwd_dist;    /* n */
} uk_ma_optimal_scratch_t;
static inline int uk_ma_optimal_scratch_open(uint8_t *scratch,
                                             size_t scratch_len,
                                             size_t n,
                                             uk_ma_optimal_scratch_t *sc) {
  if (!scratch || ((uintptr_t)scratch & 3u)) return -1;
  if (n > UK_MA_OPTIMAL_MAX_N) return -1;
  if (scratch_len < uk_ma_optimal_scratch_bytes(n)) return -1;
  sc->cost = (uint32_t *)scratch;
  sc->choice_len = (uint16_t *)(scratch + 4 * (n + 1));
  sc->choice_dist = sc->choice_len + (n + 1);
  sc->fwd_len = sc->choice_dist + (n + 1);
  sc->fwd_dist = sc->fwd_len + n;
  return 0;
}
/* Optimal parse under lit_len[288]/dist_len[30] (0 = symbol
 * forbidden). On success freq_lit/freq_dist (either may be
 * NULL) hold token counts including one end-of-block, and
 * *bits_out (may be NULL) the exact token bits including
 * end-of-block, excluding any block header. The forward
 * choices stay in scratch for uk_ma_optimal_emit. */
static inline int uk_ma_optimal_parse(const uint8_t *in, size_t n,
                                      const uint8_t *lit_len,
                                      const uint8_t *dist_len,
                                      uint8_t *scratch,
                                      size_t scratch_len,
                                      uint32_t *freq_lit,
                                      uint32_t *freq_dist,
                                      size_t *bits_out) {
  if ((n > 0 && !in) || !lit_len || !dist_len) return -1;
  if (lit_len[256] == 0 || lit_len[256] > 15) return -1;
  for (int i = 0; i < 288; i++) if (lit_len[i] > 15) return -1;
  for (int i = 0; i < 30; i++) if (dist_len[i] > 15) return -1;
  uk_ma_optimal_scratch_t sc;
  if (uk_ma_optimal_scratch_open(scratch, scratch_len, n, &sc) != 0)
    return -1;
  const uint32_t INF = 0x3fffffffu;
  for (size_t i = 0; i <= n; i++) sc.cost[i] = INF;
  for (size_t i = 0; i <= n; i++) {
    sc.choice_len[i] = 0; sc.choice_dist[i] = 0;
  }
  for (size_t i = 0; i < n; i++) {
    sc.fwd_len[i] = 0; sc.fwd_dist[i] = 0;
  }
  sc.cost[0] = 0;
  /* match length-code bit cost per length, INF when forbidden */
  uint32_t len_cost[259];
  for (int L = 0; L < 259; L++) len_cost[L] = INF;
  for (int L = 3; L <= 258; L++) {
    int lc = 28;
    while (lc > 0 && uk_ma_len_base[lc] > L) lc--;
    if (lit_len[257 + lc])
      len_cost[L] = (uint32_t)lit_len[257 + lc] + uk_ma_len_extra[lc];
  }
  int32_t head[UK_MA_LZ_HASH_SIZE], prev[UK_MA_LZ_HASH_SIZE];
  for (unsigned i = 0; i < UK_MA_LZ_HASH_SIZE; i++) head[i] = prev[i] = -1;
  size_t inserted = 0;
  for (size_t pos = 0; pos < n; pos++) {
    while (inserted < pos) uk_ma_lz_insert(in, n, inserted++, head, prev);
    if (sc.cost[pos] == INF) continue;
    if (lit_len[in[pos]]) {
      uint32_t c = sc.cost[pos] + lit_len[in[pos]];
      if (c < sc.cost[pos + 1]) {
        sc.cost[pos + 1] = c;
        sc.choice_len[pos + 1] = 1;
        sc.choice_dist[pos + 1] = 0;
      }
    }
    if (pos + 2 >= n) continue;
    /* collect chain candidates */
    uint16_t cand_len[64], cand_dist[64];
    uint32_t cand_dcost[64];
    int ncand = 0;
    int32_t cand = head[uk_ma_lz_hash(in + pos)];
    int chain = 64;
    while (cand >= 0 && chain-- > 0) {
      size_t dist = pos - (size_t)cand;
      if (dist > 32768) break;
      size_t len = 0;
      while (len < 258 && pos + len < n &&
             in[(size_t)cand + len] == in[pos + len])
        len++;
      if (len >= 3) {
        int dc = 29;
        while (dc > 0 && uk_ma_dist_base[dc] > dist) dc--;
        if (dist_len[dc]) {
          cand_len[ncand] = (uint16_t)len;
          cand_dist[ncand] = (uint16_t)dist;
          cand_dcost[ncand] =
              (uint32_t)dist_len[dc] + uk_ma_dist_extra[dc];
          ncand++;
        }
      }
      int32_t nxt = prev[(size_t)cand & (UK_MA_LZ_HASH_SIZE - 1)];
      if (nxt >= cand) break; /* ring slot overwritten */
      cand = nxt;
    }
    /* Pareto prune, then sort by distance cost / distance */
    int keep[64], nkeep = 0;
    for (int i = 0; i < ncand; i++) {
      int dominated = 0;
      for (int j = 0; j < ncand && !dominated; j++) {
        if (j == i) continue;
        if (cand_len[j] >= cand_len[i] &&
            cand_dcost[j] <= cand_dcost[i] &&
            (cand_len[j] > cand_len[i] ||
             cand_dcost[j] < cand_dcost[i] || j < i))
          dominated = 1;
      }
      if (!dominated) keep[nkeep++] = i;
    }
    for (int i = 1; i < nkeep; i++) {
      int cur = keep[i], j = i - 1;
      while (j >= 0 && (cand_dcost[keep[j]] > cand_dcost[cur] ||
             (cand_dcost[keep[j]] == cand_dcost[cur] &&
              cand_dist[keep[j]] > cand_dist[cur]))) {
        keep[j + 1] = keep[j]; j--;
      }
      keep[j + 1] = cur;
    }
    for (int k = 0; k < nkeep; k++) {
      int i = keep[k];
      for (int L = 3; L <= cand_len[i]; L++) {
        if (len_cost[L] == INF) continue;
        uint32_t c = sc.cost[pos] + len_cost[L] + cand_dcost[i];
        if (c < sc.cost[pos + L]) {
          sc.cost[pos + L] = c;
          sc.choice_len[pos + L] = (uint16_t)L;
          sc.choice_dist[pos + L] = cand_dist[i];
        }
      }
    }
  }
  if (sc.cost[n] == INF) return -1;
  if (freq_lit) for (int i = 0; i < 288; i++) freq_lit[i] = 0;
  if (freq_dist) for (int i = 0; i < 30; i++) freq_dist[i] = 0;
  size_t pos = n;
  while (pos > 0) {
    int L = sc.choice_len[pos];
    if (L <= 0 || (size_t)L > pos) return -1;
    size_t start = pos - (size_t)L;
    sc.fwd_len[start] = (uint16_t)L;
    sc.fwd_dist[start] = sc.choice_dist[pos];
    if (freq_lit) {
      if (L == 1) {
        freq_lit[in[start]]++;
      } else {
        int lc = 28;
        while (lc > 0 && uk_ma_len_base[lc] > L) lc--;
        freq_lit[257 + lc]++;
        if (freq_dist) {
          int dc = 29;
          while (dc > 0 && uk_ma_dist_base[dc] > sc.choice_dist[pos]) dc--;
          freq_dist[dc]++;
        }
      }
    }
    pos = start;
  }
  if (freq_lit) freq_lit[256] = 1;
  if (bits_out) *bits_out = (size_t)sc.cost[n] + lit_len[256];
  return 0;
}
/* Emit the forward choices left by uk_ma_optimal_parse (no
 * end-of-block; caller emits it). Corrupt choices refuse. */
static inline int uk_ma_optimal_emit(const uint8_t *in, size_t n,
                                     uint8_t *scratch,
                                     size_t scratch_len,
                                     uk_ma_bw_t *w,
                                     const uint32_t *lit_code,
                                     const uint8_t *lit_len,
                                     const uint32_t *dist_code,
                                     const uint8_t *dist_len) {
  if ((n > 0 && !in) || !w || !lit_code || !lit_len ||
      !dist_code || !dist_len)
    return -1;
  uk_ma_optimal_scratch_t sc;
  if (uk_ma_optimal_scratch_open(scratch, scratch_len, n, &sc) != 0)
    return -1;
  size_t pos = 0;
  while (pos < n) {
    int L = sc.fwd_len[pos];
    if (L == 1) {
      uk_ma_bw_code(w, lit_code[in[pos]], lit_len[in[pos]]);
      pos += 1;
    } else if (L >= 3 && L <= 258 && pos + (size_t)L <= n) {
      size_t dist = sc.fwd_dist[pos];
      if (dist == 0 || dist > pos || dist > 32768) return -1;
      int lc = 28;
      while (lc > 0 && uk_ma_len_base[lc] > L) lc--;
      uk_ma_bw_code(w, lit_code[257 + lc], lit_len[257 + lc]);
      if (uk_ma_len_extra[lc])
        uk_ma_bw_put(w, (uint32_t)(L - uk_ma_len_base[lc]),
                     uk_ma_len_extra[lc]);
      int dc = 29;
      while (dc > 0 && uk_ma_dist_base[dc] > dist) dc--;
      uk_ma_bw_code(w, dist_code[dc], dist_len[dc]);
      if (uk_ma_dist_extra[dc])
        uk_ma_bw_put(w, (uint32_t)(dist - uk_ma_dist_base[dc]),
                     uk_ma_dist_extra[dc]);
      pos += (size_t)L;
    } else {
      return -1;
    }
    if (w->err) return -1;
  }
  return 0;
}
static inline void uk_ma_fixed_lengths(uint8_t *lit_len,
                                       uint8_t *dist_len) {
  for (int i = 0; i < 288; i++)
    lit_len[i] = (uint8_t)(i < 144 ? 8 : i < 256 ? 9
                           : i < 280 ? 7 : 8);
  for (int i = 0; i < 30; i++) dist_len[i] = 5;
}
static inline int uk_ma_emit_fixed_optimal(const uint8_t *in, size_t n,
                                           uint8_t *out, size_t cap,
                                           size_t *out_len,
                                           uint8_t *scratch,
                                           size_t scratch_len) {
  uint8_t lit_len[288], dist_len[30];
  uint32_t lit_code[288], dist_code[30];
  uk_ma_fixed_lengths(lit_len, dist_len);
  uk_ma_deflate_codes(lit_len, 288, lit_code);
  uk_ma_deflate_codes(dist_len, 30, dist_code);
  uk_ma_bw_t w = { out, cap, 0, 0 };
  uk_ma_bw_put(&w, 1, 1);
  uk_ma_bw_put(&w, 1, 2);
  if (uk_ma_optimal_emit(in, n, scratch, scratch_len, &w,
                         lit_code, lit_len, dist_code, dist_len) != 0)
    return -1;
  uk_ma_bw_code(&w, lit_code[256], lit_len[256]);
  if (w.err) return -1;
  *out_len = (w.bits + 7) / 8;
  return 0;
}
/* Single fixed-Huffman block, optimal parse. Cap is checked
 * against the exact bit count before output is written. */
static inline int uk_ma_deflate_fixed_optimal(const uint8_t *in, size_t n,
                                              uint8_t *out, size_t cap,
                                              size_t *out_len,
                                              uint8_t *scratch,
                                              size_t scratch_len) {
  if ((n > 0 && !in) || !out || !out_len) return -1;
  uint8_t lit_len[288], dist_len[30];
  uk_ma_fixed_lengths(lit_len, dist_len);
  size_t bits = 0;
  if (uk_ma_optimal_parse(in, n, lit_len, dist_len, scratch,
                          scratch_len, NULL, NULL, &bits) != 0)
    return -1;
  if ((3 + bits + 7) / 8 > cap) return -1;
  return uk_ma_emit_fixed_optimal(in, n, out, cap, out_len,
                                  scratch, scratch_len);
}
static inline size_t uk_ma_dyn_header_bits(const uk_ma_dyn_plan_t *plan) {
  size_t bits = 3 + 5 + 5 + 4 + 3u * plan->hclen;
  for (int k = 0; k < plan->rle_n; k++)
    bits += plan->cl_len[plan->rle_sym[k]] + plan->rle_ebits[k];
  return bits;
}
static inline int uk_ma_emit_dynamic_optimal(const uint8_t *in, size_t n,
                                             const uk_ma_dyn_plan_t *plan,
                                             uint8_t *out, size_t cap,
                                             size_t *out_len,
                                             uint8_t *scratch,
                                             size_t scratch_len) {
  uint32_t lit_code[288], dist_code[30], cl_code[19];
  uk_ma_deflate_codes(plan->litlen_len, 288, lit_code);
  uk_ma_deflate_codes(plan->dist_len, 30, dist_code);
  uk_ma_deflate_codes(plan->cl_len, 19, cl_code);
  uk_ma_bw_t w = { out, cap, 0, 0 };
  uk_ma_bw_put(&w, 1, 1);
  uk_ma_bw_put(&w, 2, 2);
  uk_ma_bw_put(&w, (uint32_t)(plan->hlit - 257), 5);
  uk_ma_bw_put(&w, (uint32_t)(plan->hdist - 1), 5);
  uk_ma_bw_put(&w, (uint32_t)(plan->hclen - 4), 4);
  for (int k = 0; k < plan->hclen; k++)
    uk_ma_bw_put(&w, plan->cl_len[uk_ma_cl_order[k]], 3);
  for (int k = 0; k < plan->rle_n; k++) {
    uk_ma_bw_code(&w, cl_code[plan->rle_sym[k]],
                  plan->cl_len[plan->rle_sym[k]]);
    if (plan->rle_ebits[k])
      uk_ma_bw_put(&w, plan->rle_extra[k], plan->rle_ebits[k]);
  }
  if (uk_ma_optimal_emit(in, n, scratch, scratch_len, &w,
                         lit_code, plan->litlen_len,
                         dist_code, plan->dist_len) != 0)
    return -1;
  uk_ma_bw_code(&w, lit_code[256], plan->litlen_len[256]);
  if (w.err) return -1;
  *out_len = (w.bits + 7) / 8;
  return 0;
}
/* Iterate parse/plan to a dynamic plan; best exact total bits
 * (header + tokens under that plan) and its plan are kept. */
static inline int uk_ma_dynamic_optimal_plan(const uint8_t *in, size_t n,
                                             uint8_t *scratch,
                                             size_t scratch_len,
                                             uk_ma_dyn_plan_t *best_plan,
                                             size_t *best_bits) {
  uint8_t cur_lit[288], cur_dist[30];
  uk_ma_fixed_lengths(cur_lit, cur_dist);
  size_t best = (size_t)-1;
  int have = 0;
  for (int round = 0; round < 4; round++) {
    uint32_t freq_lit[288], freq_dist[30];
    if (uk_ma_optimal_parse(in, n, cur_lit, cur_dist, scratch,
                            scratch_len, freq_lit, freq_dist,
                            NULL) != 0)
      return -1;
    uk_ma_dyn_plan_t plan;
    if (uk_ma_dyn_plan_build(freq_lit, freq_dist, &plan) != 0)
      return -1;
    size_t token_bits = 0;
    if (uk_ma_optimal_parse(in, n, plan.litlen_len, plan.dist_len,
                            scratch, scratch_len, NULL, NULL,
                            &token_bits) != 0)
      return -1;
    size_t total = uk_ma_dyn_header_bits(&plan) + token_bits;
    if (total < best) {
      best = total;
      *best_plan = plan;
      have = 1;
    }
    int same = 1;
    for (int i = 0; i < 288; i++)
      if (plan.litlen_len[i] != cur_lit[i]) same = 0;
    for (int i = 0; i < 30; i++)
      if (plan.dist_len[i] != cur_dist[i]) same = 0;
    if (same) break;
    for (int i = 0; i < 288; i++) cur_lit[i] = plan.litlen_len[i];
    for (int i = 0; i < 30; i++) cur_dist[i] = plan.dist_len[i];
  }
  if (!have) return -1;
  *best_bits = best;
  return 0;
}
/* Single dynamic-Huffman block, iterated optimal parse. */
static inline int uk_ma_deflate_dynamic_optimal(const uint8_t *in, size_t n,
                                                uint8_t *out, size_t cap,
                                                size_t *out_len,
                                                uint8_t *scratch,
                                                size_t scratch_len) {
  if ((n > 0 && !in) || !out || !out_len) return -1;
  uk_ma_dyn_plan_t plan;
  size_t bits = 0;
  if (uk_ma_dynamic_optimal_plan(in, n, scratch, scratch_len,
                                 &plan, &bits) != 0)
    return -1;
  if ((bits + 7) / 8 > cap) return -1;
  if (uk_ma_optimal_parse(in, n, plan.litlen_len, plan.dist_len,
                          scratch, scratch_len, NULL, NULL,
                          NULL) != 0)
    return -1;
  return uk_ma_emit_dynamic_optimal(in, n, &plan, out, cap, out_len,
                                    scratch, scratch_len);
}
/* Smallest of stored / fixed-optimal / dynamic-optimal by
 * exact byte count. */
static inline int uk_ma_deflate_best_optimal(const uint8_t *in, size_t n,
                                             uint8_t *out, size_t cap,
                                             size_t *out_len,
                                             uint8_t *scratch,
                                             size_t scratch_len) {
  if ((n > 0 && !in) || !out || !out_len) return -1;
  uk_ma_dyn_plan_t plan;
  size_t dyn_bits = 0;
  if (uk_ma_dynamic_optimal_plan(in, n, scratch, scratch_len,
                                 &plan, &dyn_bits) != 0)
    return -1;
  uint8_t lit_len[288], dist_len[30];
  uk_ma_fixed_lengths(lit_len, dist_len);
  size_t fixed_token_bits = 0;
  if (uk_ma_optimal_parse(in, n, lit_len, dist_len, scratch,
                          scratch_len, NULL, NULL,
                          &fixed_token_bits) != 0)
    return -1;
  size_t stored = n + 5 * (n / 65535 + 1);
  size_t fixed = (3 + fixed_token_bits + 7) / 8;
  size_t dyn = (dyn_bits + 7) / 8;
  if (stored <= fixed && stored <= dyn) {
    if (stored > cap) return -1;
    return uk_ma_deflate_stored(in, n, out, cap, out_len);
  }
  if (fixed <= dyn) {
    if (fixed > cap) return -1;
    return uk_ma_emit_fixed_optimal(in, n, out, cap, out_len,
                                    scratch, scratch_len);
  }
  if (dyn > cap) return -1;
  if (uk_ma_optimal_parse(in, n, plan.litlen_len, plan.dist_len,
                          scratch, scratch_len, NULL, NULL,
                          NULL) != 0)
    return -1;
  return uk_ma_emit_dynamic_optimal(in, n, &plan, out, cap, out_len,
                                    scratch, scratch_len);
}
/* zlib wrapper over uk_ma_deflate_best_optimal. */
static inline int uk_ma_zlib_compress_best_optimal(const uint8_t *in,
                                                   size_t n,
                                                   uint8_t *out,
                                                   size_t cap,
                                                   size_t *out_len,
                                                   uint8_t *scratch,
                                                   size_t scratch_len) {
  if (cap < 6 || !out || !out_len) return -1;
  if (uk_ma_zlib_header(out, 3) != 0) return -1;
  size_t dlen = 0;
  if (uk_ma_deflate_best_optimal(in, n, out + 2, cap - 6, &dlen,
                                 scratch, scratch_len) != 0)
    return -1;
  uk_ma_zlib_adler_trailer(out + 2 + dlen,
                           uk_ma_adler32_update(1, in, n));
  *out_len = dlen + 6;
  return 0;
}


/* ---- phase19: adaptive multi-block, optimal parse per chunk ----
 * uk_ma_optimal_parse_win is the phase18 DP over in[base..base+n)
 * with matches allowed back into the 32768-byte window before
 * base (hash index seeded from base-32768, candidate distance
 * measured from base+pos, match length capped at the chunk end;
 * overlap into the chunk itself is the usual deflate shape).
 * Per adaptive chunk the face is the exact-bit minimum over the
 * five phase14 faces plus fixed-optimal and dynamic-optimal, so
 * a chunk never costs more than uk_ma_chunk_choice_win and the
 * adaptive-optimal total never exceeds uk_ma_adaptive_bits on
 * the same boundaries. best_adaptive_optimal further takes the
 * minimum against best_multi (hence best_adaptive) and, when
 * scratch covers the whole input, single-block best_optimal.
 * Scratch is caller-provided, sized for the largest chunk.
 * Clean-room, RFC 1951. */
static inline int uk_ma_optimal_parse_win(const uint8_t *in, size_t base,
                                      size_t n,
                                      const uint8_t *lit_len,
                                      const uint8_t *dist_len,
                                      uint8_t *scratch,
                                      size_t scratch_len,
                                      uint32_t *freq_lit,
                                      uint32_t *freq_dist,
                                      size_t *bits_out) {
  if ((base + n > 0 && !in) || !lit_len || !dist_len) return -1;
  if (lit_len[256] == 0 || lit_len[256] > 15) return -1;
  for (int i = 0; i < 288; i++) if (lit_len[i] > 15) return -1;
  for (int i = 0; i < 30; i++) if (dist_len[i] > 15) return -1;
  uk_ma_optimal_scratch_t sc;
  if (uk_ma_optimal_scratch_open(scratch, scratch_len, n, &sc) != 0)
    return -1;
  const uint32_t INF = 0x3fffffffu;
  for (size_t i = 0; i <= n; i++) sc.cost[i] = INF;
  for (size_t i = 0; i <= n; i++) {
    sc.choice_len[i] = 0; sc.choice_dist[i] = 0;
  }
  for (size_t i = 0; i < n; i++) {
    sc.fwd_len[i] = 0; sc.fwd_dist[i] = 0;
  }
  sc.cost[0] = 0;
  /* match length-code bit cost per length, INF when forbidden */
  uint32_t len_cost[259];
  for (int L = 0; L < 259; L++) len_cost[L] = INF;
  for (int L = 3; L <= 258; L++) {
    int lc = 28;
    while (lc > 0 && uk_ma_len_base[lc] > L) lc--;
    if (lit_len[257 + lc])
      len_cost[L] = (uint32_t)lit_len[257 + lc] + uk_ma_len_extra[lc];
  }
  int32_t head[UK_MA_LZ_HASH_SIZE], prev[UK_MA_LZ_HASH_SIZE];
  for (unsigned i = 0; i < UK_MA_LZ_HASH_SIZE; i++) head[i] = prev[i] = -1;
  size_t inserted = base > 32768 ? base - 32768 : 0;
  for (size_t pos = 0; pos < n; pos++) {
    while (inserted < base + pos)
      uk_ma_lz_insert(in, base + n, inserted++, head, prev);
    if (sc.cost[pos] == INF) continue;
    if (lit_len[in[base + pos]]) {
      uint32_t c = sc.cost[pos] + lit_len[in[base + pos]];
      if (c < sc.cost[pos + 1]) {
        sc.cost[pos + 1] = c;
        sc.choice_len[pos + 1] = 1;
        sc.choice_dist[pos + 1] = 0;
      }
    }
    if (pos + 2 >= n) continue;
    /* collect chain candidates */
    uint16_t cand_len[64], cand_dist[64];
    uint32_t cand_dcost[64];
    int ncand = 0;
    int32_t cand = head[uk_ma_lz_hash(in + base + pos)];
    int chain = 64;
    while (cand >= 0 && chain-- > 0) {
      size_t dist = base + pos - (size_t)cand;
      if (dist > 32768) break;
      size_t len = 0;
      while (len < 258 && pos + len < n &&
             in[(size_t)cand + len] == in[base + pos + len])
        len++;
      if (len >= 3) {
        int dc = 29;
        while (dc > 0 && uk_ma_dist_base[dc] > dist) dc--;
        if (dist_len[dc]) {
          cand_len[ncand] = (uint16_t)len;
          cand_dist[ncand] = (uint16_t)dist;
          cand_dcost[ncand] =
              (uint32_t)dist_len[dc] + uk_ma_dist_extra[dc];
          ncand++;
          /* chain distance (hence distance cost) only grows, so a
           * candidate reaching the length cap dominates every
           * later candidate: stop the chain exactly. */
          if (len >= 258 || pos + len >= n) break;
        }
      }
      int32_t nxt = prev[(size_t)cand & (UK_MA_LZ_HASH_SIZE - 1)];
      if (nxt >= cand) break; /* ring slot overwritten */
      cand = nxt;
    }
    /* Pareto prune in O(ncand): chain order is distance (hence
     * distance cost) ascending, so a candidate whose length does
     * not beat every cheaper-or-equal candidate is dominated.
     * A kept candidate later dominated by a pricier longer one
     * is a real edge either way; keeping it cannot change the
     * DP optimum. Then sort by distance cost / distance. */
    int keep[64], nkeep = 0;
    uint16_t best_cheap_len = 0;
    for (int i = 0; i < ncand; i++) {
      if (cand_len[i] <= best_cheap_len) continue;
      best_cheap_len = cand_len[i];
      keep[nkeep++] = i;
    }
    for (int i = 1; i < nkeep; i++) {
      int cur = keep[i], j = i - 1;
      while (j >= 0 && (cand_dcost[keep[j]] > cand_dcost[cur] ||
             (cand_dcost[keep[j]] == cand_dcost[cur] &&
              cand_dist[keep[j]] > cand_dist[cur]))) {
        keep[j + 1] = keep[j]; j--;
      }
      keep[j + 1] = cur;
    }
    for (int k = 0; k < nkeep; k++) {
      int i = keep[k];
      for (int L = 3; L <= cand_len[i]; L++) {
        if (len_cost[L] == INF) continue;
        uint32_t c = sc.cost[pos] + len_cost[L] + cand_dcost[i];
        if (c < sc.cost[pos + L]) {
          sc.cost[pos + L] = c;
          sc.choice_len[pos + L] = (uint16_t)L;
          sc.choice_dist[pos + L] = cand_dist[i];
        }
      }
    }
  }
  if (sc.cost[n] == INF) return -1;
  if (freq_lit) for (int i = 0; i < 288; i++) freq_lit[i] = 0;
  if (freq_dist) for (int i = 0; i < 30; i++) freq_dist[i] = 0;
  size_t pos = n;
  while (pos > 0) {
    int L = sc.choice_len[pos];
    if (L <= 0 || (size_t)L > pos) return -1;
    size_t start = pos - (size_t)L;
    sc.fwd_len[start] = (uint16_t)L;
    sc.fwd_dist[start] = sc.choice_dist[pos];
    if (freq_lit) {
      if (L == 1) {
        freq_lit[in[base + start]]++;
      } else {
        int lc = 28;
        while (lc > 0 && uk_ma_len_base[lc] > L) lc--;
        freq_lit[257 + lc]++;
        if (freq_dist) {
          int dc = 29;
          while (dc > 0 && uk_ma_dist_base[dc] > sc.choice_dist[pos]) dc--;
          freq_dist[dc]++;
        }
      }
    }
    pos = start;
  }
  if (freq_lit) freq_lit[256] = 1;
  if (bits_out) *bits_out = (size_t)sc.cost[n] + lit_len[256];
  return 0;
}
static inline int uk_ma_optimal_emit_win(const uint8_t *in, size_t base,
                                     size_t n,
                                     uint8_t *scratch,
                                     size_t scratch_len,
                                     uk_ma_bw_t *w,
                                     const uint32_t *lit_code,
                                     const uint8_t *lit_len,
                                     const uint32_t *dist_code,
                                     const uint8_t *dist_len) {
  if ((base + n > 0 && !in) || !w || !lit_code || !lit_len ||
      !dist_code || !dist_len)
    return -1;
  uk_ma_optimal_scratch_t sc;
  if (uk_ma_optimal_scratch_open(scratch, scratch_len, n, &sc) != 0)
    return -1;
  size_t pos = 0;
  while (pos < n) {
    int L = sc.fwd_len[pos];
    if (L == 1) {
      uk_ma_bw_code(w, lit_code[in[base + pos]], lit_len[in[base + pos]]);
      pos += 1;
    } else if (L >= 3 && L <= 258 && pos + (size_t)L <= n) {
      size_t dist = sc.fwd_dist[pos];
      if (dist == 0 || dist > base + pos || dist > 32768) return -1;
      int lc = 28;
      while (lc > 0 && uk_ma_len_base[lc] > L) lc--;
      uk_ma_bw_code(w, lit_code[257 + lc], lit_len[257 + lc]);
      if (uk_ma_len_extra[lc])
        uk_ma_bw_put(w, (uint32_t)(L - uk_ma_len_base[lc]),
                     uk_ma_len_extra[lc]);
      int dc = 29;
      while (dc > 0 && uk_ma_dist_base[dc] > dist) dc--;
      uk_ma_bw_code(w, dist_code[dc], dist_len[dc]);
      if (uk_ma_dist_extra[dc])
        uk_ma_bw_put(w, (uint32_t)(dist - uk_ma_dist_base[dc]),
                     uk_ma_dist_extra[dc]);
      pos += (size_t)L;
    } else {
      return -1;
    }
    if (w->err) return -1;
  }
  return 0;
}

/* Dynamic-optimal plan for in[base..base+n) with carried window:
 * same iterate parse/plan/reparse as uk_ma_dynamic_optimal_plan. */
static inline int uk_ma_dynamic_optimal_plan_win(
    const uint8_t *in, size_t base, size_t n, uint8_t *scratch,
    size_t scratch_len, uk_ma_dyn_plan_t *best_plan,
    size_t *best_bits) {
  uint8_t cur_lit[288], cur_dist[30];
  uk_ma_fixed_lengths(cur_lit, cur_dist);
  size_t best = (size_t)-1;
  int have = 0;
  for (int round = 0; round < 4; round++) {
    uint32_t freq_lit[288], freq_dist[30];
    if (uk_ma_optimal_parse_win(in, base, n, cur_lit, cur_dist,
                                scratch, scratch_len, freq_lit,
                                freq_dist, NULL) != 0)
      return -1;
    uk_ma_dyn_plan_t plan;
    if (uk_ma_dyn_plan_build(freq_lit, freq_dist, &plan) != 0)
      return -1;
    size_t token_bits = 0;
    if (uk_ma_optimal_parse_win(in, base, n, plan.litlen_len,
                                plan.dist_len, scratch, scratch_len,
                                NULL, NULL, &token_bits) != 0)
      return -1;
    size_t total = uk_ma_dyn_header_bits(&plan) + token_bits;
    if (total < best) { best = total; *best_plan = plan; have = 1; }
    int same = 1;
    for (int i = 0; i < 288; i++)
      if (plan.litlen_len[i] != cur_lit[i]) same = 0;
    for (int i = 0; i < 30; i++)
      if (plan.dist_len[i] != cur_dist[i]) same = 0;
    if (same) break;
    for (int i = 0; i < 288; i++) cur_lit[i] = plan.litlen_len[i];
    for (int i = 0; i < 30; i++) cur_dist[i] = plan.dist_len[i];
  }
  if (!have) return -1;
  *best_bits = best;
  return 0;
}
/* Exact bit cost and winning face for one adaptive chunk: the
 * five phase14 faces (0 stored, 1 fixed greedy, 2 dynamic
 * greedy, 3 fixed lazy, 4 dynamic lazy) plus 5 fixed-optimal
 * and 6 dynamic-optimal, all with carried window. The minimum
 * therefore never exceeds uk_ma_chunk_choice_win on this chunk.
 * plan_g/plan_l receive the greedy/lazy dynamic plans and
 * plan_o the dynamic-optimal plan (any may be NULL). */
static inline size_t uk_ma_chunk_choice_optimal_win(
    const uint8_t *in, size_t base, size_t n, size_t bitpos,
    uint8_t *scratch, size_t scratch_len, int *face,
    uk_ma_dyn_plan_t *plan_g, uk_ma_dyn_plan_t *plan_l,
    uk_ma_dyn_plan_t *plan_o) {
  size_t cand[7];
  /* the five phase14 candidates, same accounting as
   * uk_ma_chunk_choice_win */
  uint32_t fg_lit[288] = {0}, fg_dist[30] = {0};
  uint32_t fl_lit[288] = {0}, fl_dist[30] = {0};
  uk_ma_lz_scan_win(in, base, n, fg_lit, fg_dist, NULL, NULL, NULL,
                    NULL, NULL);
  uk_ma_lz_scan_lazy_win(in, base, n, fl_lit, fl_dist, NULL, NULL,
                         NULL, NULL, NULL);
  fg_lit[256] = 1; fl_lit[256] = 1;
  uk_ma_dyn_plan_t pg, pl;
  if (uk_ma_dyn_plan_build(fg_lit, fg_dist, &pg) != 0) return 0;
  if (uk_ma_dyn_plan_build(fl_lit, fl_dist, &pl) != 0) return 0;
  unsigned pad = (unsigned)((8 - ((bitpos + 3) % 8)) % 8);
  cand[0] = 3 + pad + 32 + 8 * n;
  cand[1] = uk_ma_fixed_bits(fg_lit, fg_dist);
  cand[2] = pg.bits;
  cand[3] = uk_ma_fixed_bits(fl_lit, fl_dist);
  cand[4] = pl.bits;
  if (plan_g) *plan_g = pg;
  if (plan_l) *plan_l = pl;
  uint8_t lit_len[288], dist_len[30];
  uk_ma_fixed_lengths(lit_len, dist_len);
  size_t ftok = 0;
  if (uk_ma_optimal_parse_win(in, base, n, lit_len, dist_len,
                              scratch, scratch_len, NULL, NULL,
                              &ftok) != 0)
    return 0;
  cand[5] = 3 + ftok;
  uk_ma_dyn_plan_t po;
  if (uk_ma_dynamic_optimal_plan_win(in, base, n, scratch,
                                     scratch_len, &po,
                                     &cand[6]) != 0)
    return 0;
  if (plan_o) *plan_o = po;
  int best = 0;
  for (int i = 1; i < 7; i++) if (cand[i] < cand[best]) best = i;
  if (face) *face = best;
  return cand[best];
}
static inline int uk_ma_adaptive_optimal_scratch_ok(
    size_t n, size_t max_chunk, const uint8_t *scratch,
    size_t scratch_len) {
  size_t need_n = n < max_chunk ? n : max_chunk;
  return scratch && scratch_len >= uk_ma_optimal_scratch_bytes(need_n);
}
/* Exact total bits for adaptive splitting with per-chunk optimal
 * faces, or 0 on bad parameters / scratch / plan failure. */
static inline size_t uk_ma_adaptive_optimal_bits(
    const uint8_t *in, size_t n, size_t min_chunk,
    size_t max_chunk, uint8_t *scratch, size_t scratch_len) {
  if (!uk_ma_adaptive_params_ok(min_chunk, max_chunk)) return 0;
  if ((n > 0 && !in) ||
      !uk_ma_adaptive_optimal_scratch_ok(n, max_chunk, scratch,
                                         scratch_len))
    return 0;
  size_t bits = 0, pos = 0;
  for (;;) {
    size_t len = n ? uk_ma_adaptive_next(in, pos, n, min_chunk,
                                         max_chunk)
                   : 0;
    size_t cb = uk_ma_chunk_choice_optimal_win(
        in, pos, len, bits, scratch, scratch_len, NULL, NULL, NULL,
        NULL);
    if (!cb) return 0;
    bits += cb;
    pos += len;
    if (pos >= n) break;
  }
  return bits;
}
static inline int uk_ma_emit_fixed_optimal_win(
    uk_ma_bw_t *w, const uint8_t *in, size_t base, size_t n,
    int bfinal, uint8_t *scratch, size_t scratch_len) {
  uint8_t lit_len[288], dist_len[30];
  uint32_t lit_code[288], dist_code[30];
  uk_ma_fixed_lengths(lit_len, dist_len);
  uk_ma_deflate_codes(lit_len, 288, lit_code);
  uk_ma_deflate_codes(dist_len, 30, dist_code);
  if (uk_ma_optimal_parse_win(in, base, n, lit_len, dist_len,
                              scratch, scratch_len, NULL, NULL,
                              NULL) != 0)
    return -1;
  uk_ma_bw_put(w, bfinal ? 1u : 0u, 1);
  uk_ma_bw_put(w, 1, 2);
  if (uk_ma_optimal_emit_win(in, base, n, scratch, scratch_len, w,
                             lit_code, lit_len, dist_code,
                             dist_len) != 0)
    return -1;
  uk_ma_bw_code(w, lit_code[256], lit_len[256]);
  return w->err ? -1 : 0;
}
static inline int uk_ma_emit_dynamic_optimal_win(
    uk_ma_bw_t *w, const uint8_t *in, size_t base, size_t n,
    int bfinal, const uk_ma_dyn_plan_t *plan, uint8_t *scratch,
    size_t scratch_len) {
  uint32_t lit_code[288], dist_code[30], cl_code[19];
  uk_ma_deflate_codes(plan->litlen_len, 288, lit_code);
  uk_ma_deflate_codes(plan->dist_len, 30, dist_code);
  uk_ma_deflate_codes(plan->cl_len, 19, cl_code);
  if (uk_ma_optimal_parse_win(in, base, n, plan->litlen_len,
                              plan->dist_len, scratch, scratch_len,
                              NULL, NULL, NULL) != 0)
    return -1;
  uk_ma_bw_put(w, bfinal ? 1u : 0u, 1);
  uk_ma_bw_put(w, 2, 2);
  uk_ma_bw_put(w, (uint32_t)(plan->hlit - 257), 5);
  uk_ma_bw_put(w, (uint32_t)(plan->hdist - 1), 5);
  uk_ma_bw_put(w, (uint32_t)(plan->hclen - 4), 4);
  for (int k = 0; k < plan->hclen; k++)
    uk_ma_bw_put(w, plan->cl_len[uk_ma_cl_order[k]], 3);
  for (int k = 0; k < plan->rle_n; k++) {
    uk_ma_bw_code(w, cl_code[plan->rle_sym[k]],
                  plan->cl_len[plan->rle_sym[k]]);
    if (plan->rle_ebits[k])
      uk_ma_bw_put(w, plan->rle_extra[k], plan->rle_ebits[k]);
  }
  if (uk_ma_optimal_emit_win(in, base, n, scratch, scratch_len, w,
                             lit_code, plan->litlen_len, dist_code,
                             plan->dist_len) != 0)
    return -1;
  uk_ma_bw_code(w, lit_code[256], plan->litlen_len[256]);
  return w->err ? -1 : 0;
}
/* Adaptive-boundary multi-block deflate, per-chunk optimal faces,
 * carried window. Cap and scratch are checked exactly before
 * writing, so out is untouched on -1. Scratch must cover the
 * largest chunk: uk_ma_optimal_scratch_bytes(min(n, max_chunk)). */
static inline int uk_ma_deflate_adaptive_optimal(
    const uint8_t *in, size_t n, size_t min_chunk,
    size_t max_chunk, uint8_t *out, size_t cap, size_t *out_len,
    uint8_t *scratch, size_t scratch_len) {
  if ((n > 0 && !in) || !out || !out_len) return -1;
  size_t bits = uk_ma_adaptive_optimal_bits(in, n, min_chunk,
                                            max_chunk, scratch,
                                            scratch_len);
  if (!bits || (bits + 7) / 8 > cap) return -1;
  uk_ma_bw_t w = { out, cap, 0, 0 };
  size_t pos = 0;
  for (;;) {
    size_t len = n ? uk_ma_adaptive_next(in, pos, n, min_chunk,
                                         max_chunk)
                   : 0;
    int bfinal = (pos + len >= n);
    int face = 0;
    uk_ma_dyn_plan_t pg, pl, po;
    if (!uk_ma_chunk_choice_optimal_win(in, pos, len, w.bits,
                                        scratch, scratch_len, &face,
                                        &pg, &pl, &po))
      return -1;
    int rc = 0;
    switch (face) {
      case 0: uk_ma_emit_stored_block(&w, in + pos, len, bfinal); break;
      case 1: uk_ma_emit_fixed_block_win(&w, in, pos, len, bfinal, 0); break;
      case 2: uk_ma_emit_dynamic_block_win(&w, in, pos, len, bfinal, 0, &pg); break;
      case 3: uk_ma_emit_fixed_block_win(&w, in, pos, len, bfinal, 1); break;
      case 4: uk_ma_emit_dynamic_block_win(&w, in, pos, len, bfinal, 1, &pl); break;
      case 5: rc = uk_ma_emit_fixed_optimal_win(&w, in, pos, len,
                                                bfinal, scratch,
                                                scratch_len); break;
      default: rc = uk_ma_emit_dynamic_optimal_win(&w, in, pos, len,
                                                   bfinal, &po,
                                                   scratch,
                                                   scratch_len); break;
    }
    if (rc != 0 || w.err) return -1;
    pos += len;
    if (pos >= n) break;
  }
  if (w.bits != bits) return -1; /* exact-accounting invariant */
  *out_len = (w.bits + 7) / 8;
  return 0;
}
/* Exact byte count of single-block best_optimal, or 0 on failure. */
static inline size_t uk_ma_best_optimal_bytes(const uint8_t *in,
                                              size_t n,
                                              uint8_t *scratch,
                                              size_t scratch_len) {
  uk_ma_dyn_plan_t plan;
  size_t dyn_bits = 0;
  if (uk_ma_dynamic_optimal_plan(in, n, scratch, scratch_len,
                                 &plan, &dyn_bits) != 0)
    return 0;
  uint8_t lit_len[288], dist_len[30];
  uk_ma_fixed_lengths(lit_len, dist_len);
  size_t ftok = 0;
  if (uk_ma_optimal_parse(in, n, lit_len, dist_len, scratch,
                          scratch_len, NULL, NULL, &ftok) != 0)
    return 0;
  size_t stored = n + 5 * (n / 65535 + 1);
  size_t fixed = (3 + ftok + 7) / 8;
  size_t dyn = (dyn_bits + 7) / 8;
  size_t best = stored < fixed ? stored : fixed;
  return best < dyn ? best : dyn;
}
/* Smallest of adaptive-optimal (1024..32768), best_adaptive and,
 * when scratch covers the whole input, single-block best_optimal,
 * by exact byte count; never worse than best_adaptive. Scratch
 * must at least cover one 32768 chunk (or n when smaller). */
static inline int uk_ma_deflate_best_adaptive_optimal(
    const uint8_t *in, size_t n, uint8_t *out, size_t cap,
    size_t *out_len, uint8_t *scratch, size_t scratch_len) {
  if ((n > 0 && !in) || !out || !out_len) return -1;
  size_t aobits = uk_ma_adaptive_optimal_bits(in, n, 1024, 32768,
                                              scratch, scratch_len);
  if (!aobits) return -1;
  size_t aobytes = (aobits + 7) / 8;
  size_t bob = 0;
  if (scratch_len >= uk_ma_optimal_scratch_bytes(n))
    bob = uk_ma_best_optimal_bytes(in, n, scratch, scratch_len);
  if (bob && bob <= aobytes) {
    size_t mlen = 0;
    if (uk_ma_deflate_best_multi(in, n, out, cap, &mlen) == 0 &&
        mlen < bob) {
      *out_len = mlen;
      return 0;
    }
    if (bob > cap) return -1;
    return uk_ma_deflate_best_optimal(in, n, out, cap, out_len,
                                      scratch, scratch_len);
  }
  size_t mlen = 0;
  if (uk_ma_deflate_best_multi(in, n, out, cap, &mlen) == 0 &&
      mlen <= aobytes) {
    *out_len = mlen;
    return 0;
  }
  if (aobytes > cap) return -1;
  return uk_ma_deflate_adaptive_optimal(in, n, 1024, 32768, out,
                                        cap, out_len, scratch,
                                        scratch_len);
}
/* zlib wrapper over uk_ma_deflate_best_adaptive_optimal. */
static inline int uk_ma_zlib_compress_best_adaptive_optimal(
    const uint8_t *in, size_t n, uint8_t *out, size_t cap,
    size_t *out_len, uint8_t *scratch, size_t scratch_len) {
  if (cap < 6 || !out || !out_len) return -1;
  if (uk_ma_zlib_header(out, 3) != 0) return -1;
  size_t dlen = 0;
  if (uk_ma_deflate_best_adaptive_optimal(in, n, out + 2, cap - 6,
                                          &dlen, scratch,
                                          scratch_len) != 0)
    return -1;
  uk_ma_zlib_adler_trailer(out + 2 + dlen,
                           uk_ma_adler32_update(1, in, n));
  *out_len = dlen + 6;
  return 0;
}

/* ---- phase20: exact-bit block-boundary DP ----
 * phase19 kept the entropy-estimated adaptive boundaries and
 * made each chunk optimal; on highly compressible data the
 * boundary estimate still cuts surplus blocks. Here the
 * boundaries themselves are exact: nodes are the step grid
 * plus every adaptive boundary, so the phase19 segmentation is
 * a path in the graph; an edge i->j with len <= max_chunk
 * costs the phase19 seven-face chunk minimum under the carried
 * window; DP state carries bitpos mod 8 because the stored
 * face's pad depends on it. One chunk evaluation per edge at
 * pad=7 (bitpos%8==6) plus the closed-form stored cost gives
 * the exact cost for every mod: min(other, stored7) evaluated
 * once, then min(that, stored_pad) per mod. DP bits therefore
 * never exceed uk_ma_adaptive_optimal_bits with the same
 * min/max. Cost is one seven-face evaluation per edge, so
 * node/edge budgets refuse loudly instead of exploding.
 * Scratch (8-aligned, caller provided) holds the optimal-parse
 * area for one max_chunk plus the DP tables; size it with
 * uk_ma_boundary_dp_scratch_bytes. Clean-room, RFC 1951. */
#define UK_MA_BOUNDARY_DP_MAX_NODES 2048
#define UK_MA_BOUNDARY_DP_MAX_EDGES 16384
static inline int uk_ma_boundary_dp_params_ok(size_t min_chunk,
                                              size_t max_chunk,
                                              size_t step) {
  return uk_ma_adaptive_params_ok(min_chunk, max_chunk) &&
         step >= 256 && step <= max_chunk;
}
static inline size_t uk_ma_boundary_dp_node_cap(size_t n,
                                                size_t min_chunk,
                                                size_t step) {
  /* grid nodes + adaptive boundaries + both ends */
  return n / step + n / min_chunk + 3;
}
static inline size_t uk_ma_boundary_dp_scratch_bytes(
    size_t n, size_t min_chunk, size_t max_chunk, size_t step) {
  if (!uk_ma_boundary_dp_params_ok(min_chunk, max_chunk, step))
    return 0;
  size_t nodes = uk_ma_boundary_dp_node_cap(n, min_chunk, step);
  if (nodes > UK_MA_BOUNDARY_DP_MAX_NODES) return 0;
  size_t opt = uk_ma_optimal_scratch_bytes(n < max_chunk ? n
                                                          : max_chunk);
  if (!opt) return 0;
  size_t total = (opt + 7) & ~(size_t)7;
  total += nodes * sizeof(size_t);        /* node positions */
  total += nodes * 8 * sizeof(size_t);    /* dist[node][mod] */
  total += nodes * 8 * sizeof(int32_t);   /* prev node */
  total += nodes * 8;                     /* prev mod */
  total += nodes * 8;                     /* face */
  total = (total + 7) & ~(size_t)7;
  total += nodes * sizeof(size_t);        /* reconstructed path */
  return total;
}
typedef struct {
  uint8_t *opt;
  size_t opt_len;
  size_t *pos;
  size_t *dist;
  int32_t *prev;
  uint8_t *prev_mod;
  uint8_t *face;
  size_t *path;
  size_t nodes;
  size_t edges;
  size_t segs;
  size_t bits;
} uk_ma_boundary_dp_t;
static inline int uk_ma_boundary_dp_open(
    size_t n, size_t min_chunk, size_t max_chunk, size_t step,
    uint8_t *scratch, size_t scratch_len, uk_ma_boundary_dp_t *dp) {
  size_t need = uk_ma_boundary_dp_scratch_bytes(n, min_chunk,
                                                max_chunk, step);
  if (!need || !scratch || ((uintptr_t)scratch & 7u) ||
      scratch_len < need)
    return -1;
  size_t nodes = uk_ma_boundary_dp_node_cap(n, min_chunk, step);
  size_t opt = uk_ma_optimal_scratch_bytes(n < max_chunk ? n
                                                          : max_chunk);
  uint8_t *p = scratch;
  dp->opt = p;
  dp->opt_len = opt;
  p += (opt + 7) & ~(size_t)7;
  dp->pos = (size_t *)p; p += nodes * sizeof(size_t);
  dp->dist = (size_t *)p; p += nodes * 8 * sizeof(size_t);
  dp->prev = (int32_t *)p; p += nodes * 8 * sizeof(int32_t);
  dp->prev_mod = p; p += nodes * 8;
  dp->face = p; p += nodes * 8;
  p = scratch + (((size_t)(p - scratch) + 7) & ~(size_t)7);
  dp->path = (size_t *)p;
  dp->nodes = dp->edges = dp->segs = dp->bits = 0;
  return 0;
}
/* Build nodes, run the DP, leave the winning segmentation in
 * dp->path[0..segs] as segment start positions (path[segs]=n).
 * Returns 0 on success, -1 on bad parameters / budget / plan
 * failure. */
static inline int uk_ma_boundary_dp_plan(
    const uint8_t *in, size_t n, size_t min_chunk,
    size_t max_chunk, size_t step, uint8_t *scratch,
    size_t scratch_len, uk_ma_boundary_dp_t *dp) {
  if ((n > 0 && !in) ||
      uk_ma_boundary_dp_open(n, min_chunk, max_chunk, step,
                             scratch, scratch_len, dp) != 0)
    return -1;
  if (n == 0) {
    int face = 0;
    size_t cb = uk_ma_chunk_choice_optimal_win(
        in, 0, 0, 0, dp->opt, dp->opt_len, &face, NULL, NULL, NULL);
    if (!cb) return -1;
    dp->pos[0] = 0;
    dp->path[0] = 0;
    dp->path[1] = 0;
    dp->nodes = 1;
    dp->edges = 0;
    dp->segs = 1;
    dp->bits = cb;
    return 0;
  }
  /* merge grid and adaptive boundaries, both sorted */
  size_t nn = 0, grid = 0, apos = 0;
  for (;;) {
    size_t next;
    if (grid < n && apos < n)
      next = grid < apos ? grid : apos;
    else if (grid < n)
      next = grid;
    else if (apos < n)
      next = apos;
    else
      next = n;
    if (nn == 0 || dp->pos[nn - 1] != next) dp->pos[nn++] = next;
    if (next == n) break;
    if (grid == next) grid += step;
    if (apos == next)
      apos += uk_ma_adaptive_next(in, apos, n, min_chunk, max_chunk);
  }
  dp->nodes = nn;
  for (size_t i = 0; i < nn * 8; i++) {
    dp->dist[i] = (size_t)-1;
    dp->prev[i] = -1;
  }
  dp->dist[0] = 0;
  size_t edges = 0;
  for (size_t i = 0; i + 1 < nn; i++) {
    int reachable = 0;
    for (int m = 0; m < 8; m++)
      if (dp->dist[i * 8 + m] != (size_t)-1) reachable = 1;
    if (!reachable) continue;
    for (size_t j = i + 1; j < nn; j++) {
      size_t len = dp->pos[j] - dp->pos[i];
      if (len > max_chunk) break;
      if (++edges > UK_MA_BOUNDARY_DP_MAX_EDGES) return -1;
      int face7 = 0;
      /* bitpos%8==6 gives stored pad 7, the dearest stored */
      size_t base_cost = uk_ma_chunk_choice_optimal_win(
          in, dp->pos[i], len, 6, dp->opt, dp->opt_len, &face7,
          NULL, NULL, NULL);
      if (!base_cost) return -1;
      for (int m = 0; m < 8; m++) {
        size_t cur = dp->dist[i * 8 + m];
        if (cur == (size_t)-1) continue;
        unsigned pad = (unsigned)((8 - ((m + 3) % 8)) % 8);
        size_t stored = 3 + pad + 32 + 8 * len;
        size_t cost = base_cost < stored ? base_cost : stored;
        int face = stored < base_cost ? 0 : face7;
        size_t nm = (m + cost) % 8;
        size_t cand = cur + cost;
        if (cand < dp->dist[j * 8 + nm]) {
          dp->dist[j * 8 + nm] = cand;
          dp->prev[j * 8 + nm] = (int32_t)i;
          dp->prev_mod[j * 8 + nm] = (uint8_t)m;
          dp->face[j * 8 + nm] = (uint8_t)face;
        }
      }
    }
  }
  dp->edges = edges;
  size_t last = nn - 1, best_mod = 0, best = (size_t)-1;
  for (int m = 0; m < 8; m++)
    if (dp->dist[last * 8 + m] < best) {
      best = dp->dist[last * 8 + m];
      best_mod = (size_t)m;
    }
  if (best == (size_t)-1) return -1;
  /* reconstruct segment starts into path, reversed then flipped
   * in place through the tail of the path array */
  size_t segs = 0, node = last, mod = best_mod;
  while (node != 0) {
    dp->path[segs++] = dp->pos[node];
    int32_t pnode = dp->prev[node * 8 + mod];
    if (pnode < 0) return -1;
    mod = dp->prev_mod[node * 8 + mod];
    node = (size_t)pnode;
  }
  dp->path[segs] = 0;
  for (size_t a = 0, b = segs; a < b; a++, b--) {
    size_t t = dp->path[a];
    dp->path[a] = dp->path[b];
    dp->path[b] = t;
  }
  dp->segs = segs;
  dp->bits = best;
  return 0;
}
/* Exact total bits for boundary-DP segmentation, or 0 on bad
 * parameters / budget / scratch / plan failure. The _ex face
 * also reports graph nodes, evaluated edges and winning
 * segment count (any may be NULL). */
static inline size_t uk_ma_boundary_dp_bits_ex(
    const uint8_t *in, size_t n, size_t min_chunk,
    size_t max_chunk, size_t step, uint8_t *scratch,
    size_t scratch_len, size_t *nodes, size_t *edges,
    size_t *segs) {
  uk_ma_boundary_dp_t dp;
  if (uk_ma_boundary_dp_plan(in, n, min_chunk, max_chunk, step,
                             scratch, scratch_len, &dp) != 0)
    return 0;
  if (nodes) *nodes = dp.nodes;
  if (edges) *edges = dp.edges;
  if (segs) *segs = dp.segs;
  return dp.bits;
}
static inline size_t uk_ma_boundary_dp_bits(
    const uint8_t *in, size_t n, size_t min_chunk,
    size_t max_chunk, size_t step, uint8_t *scratch,
    size_t scratch_len) {
  return uk_ma_boundary_dp_bits_ex(in, n, min_chunk, max_chunk,
                                   step, scratch, scratch_len,
                                   NULL, NULL, NULL);
}
/* Boundary-DP multi-block deflate, per-segment optimal faces,
 * carried window. Cap and scratch are checked exactly before
 * writing, so out is untouched on -1. */
static inline int uk_ma_deflate_boundary_dp(
    const uint8_t *in, size_t n, size_t min_chunk,
    size_t max_chunk, size_t step, uint8_t *out, size_t cap,
    size_t *out_len, uint8_t *scratch, size_t scratch_len) {
  if ((n > 0 && !in) || !out || !out_len) return -1;
  uk_ma_boundary_dp_t dp;
  if (uk_ma_boundary_dp_plan(in, n, min_chunk, max_chunk, step,
                             scratch, scratch_len, &dp) != 0)
    return -1;
  if ((dp.bits + 7) / 8 > cap) return -1;
  uk_ma_bw_t w = { out, cap, 0, 0 };
  for (size_t s = 0; s < dp.segs; s++) {
    size_t pos = dp.path[s];
    size_t len = dp.path[s + 1] - pos;
    int bfinal = (s + 1 == dp.segs);
    int face = 0;
    uk_ma_dyn_plan_t pg, pl, po;
    if (!uk_ma_chunk_choice_optimal_win(in, pos, len, w.bits,
                                        dp.opt, dp.opt_len, &face,
                                        &pg, &pl, &po))
      return -1;
    int rc = 0;
    switch (face) {
      case 0: uk_ma_emit_stored_block(&w, in + pos, len, bfinal); break;
      case 1: uk_ma_emit_fixed_block_win(&w, in, pos, len, bfinal, 0); break;
      case 2: uk_ma_emit_dynamic_block_win(&w, in, pos, len, bfinal, 0, &pg); break;
      case 3: uk_ma_emit_fixed_block_win(&w, in, pos, len, bfinal, 1); break;
      case 4: uk_ma_emit_dynamic_block_win(&w, in, pos, len, bfinal, 1, &pl); break;
      case 5: rc = uk_ma_emit_fixed_optimal_win(&w, in, pos, len,
                                                bfinal, dp.opt,
                                                dp.opt_len); break;
      default: rc = uk_ma_emit_dynamic_optimal_win(&w, in, pos, len,
                                                   bfinal, &po,
                                                   dp.opt,
                                                   dp.opt_len); break;
    }
    if (rc != 0 || w.err) return -1;
  }
  if (w.bits != dp.bits) return -1; /* exact-accounting invariant */
  *out_len = (w.bits + 7) / 8;
  return 0;
}
/* zlib wrapper over uk_ma_deflate_boundary_dp. */
static inline int uk_ma_zlib_compress_boundary_dp(
    const uint8_t *in, size_t n, size_t min_chunk,
    size_t max_chunk, size_t step, uint8_t *out, size_t cap,
    size_t *out_len, uint8_t *scratch, size_t scratch_len) {
  if (cap < 6 || !out || !out_len) return -1;
  if (uk_ma_zlib_header(out, 3) != 0) return -1;
  size_t dlen = 0;
  if (uk_ma_deflate_boundary_dp(in, n, min_chunk, max_chunk, step,
                                out + 2, cap - 6, &dlen, scratch,
                                scratch_len) != 0)
    return -1;
  uk_ma_zlib_adler_trailer(out + 2 + dlen,
                           uk_ma_adler32_update(1, in, n));
  *out_len = dlen + 6;
  return 0;
}

/* ---- augmented red-black tree (phase21, candidate 3) ----
 * Scheduler/memory algorithm model: ordered key->value map with
 * O(log n) insert/erase/find plus order statistics (rank, select,
 * range count) from subtree-size augmentation. Caller owns the
 * node pool (kernel style, no malloc); nodes are pool indices,
 * -1 is nil, erased nodes return to a free list for reuse.
 * Duplicate insert replaces the value in place (rc 1) and never
 * consumes a pool node; a full pool refuses a new key loudly
 * (rc -1, tree untouched). Erase of a two-child node copies the
 * successor's key/value into it and physically removes the
 * successor node, so node identity is not stable across erase --
 * callers key on keys, not indices. uk_ma_rb_validate checks BST
 * order, red-red, equal black height, parent links and subtree
 * sizes, and reports height (<= 2*ceil(log2(n+1))). Clean-room
 * from the public red-black invariants; no third-party code. */
typedef struct {
  uint64_t key, val;
  int32_t left, right, parent;
  int32_t sub;   /* subtree node count including self */
  uint8_t red;
} uk_ma_rb_node_t;
typedef struct {
  uk_ma_rb_node_t *nodes;
  size_t cap, count;
  int32_t root, free_head;
} uk_ma_rb_t;

static inline void uk_ma_rb_init(uk_ma_rb_t *t, uk_ma_rb_node_t *pool,
                                 size_t cap) {
  t->nodes = pool; t->cap = cap; t->count = 0;
  t->root = -1; t->free_head = cap ? 0 : -1;
  for (size_t i = 0; i < cap; i++) {
    pool[i].left = (i + 1 < cap) ? (int32_t)(i + 1) : -1;
    pool[i].right = pool[i].parent = -1;
    pool[i].sub = 0; pool[i].red = 0; pool[i].key = pool[i].val = 0;
  }
}
static inline int32_t uk_ma_rb_sub(const uk_ma_rb_t *t, int32_t x) {
  return x < 0 ? 0 : t->nodes[x].sub;
}
static inline void uk_ma_rb_pull(uk_ma_rb_t *t, int32_t x) {
  t->nodes[x].sub = 1 + uk_ma_rb_sub(t, t->nodes[x].left)
                      + uk_ma_rb_sub(t, t->nodes[x].right);
}
static inline int uk_ma_rb_is_red(const uk_ma_rb_t *t, int32_t x) {
  return x >= 0 && t->nodes[x].red;
}
static inline int32_t uk_ma_rb_find_idx(const uk_ma_rb_t *t, uint64_t key) {
  int32_t x = t->root;
  while (x >= 0) {
    if (key == t->nodes[x].key) return x;
    x = key < t->nodes[x].key ? t->nodes[x].left : t->nodes[x].right;
  }
  return -1;
}
static inline int uk_ma_rb_find(const uk_ma_rb_t *t, uint64_t key,
                                uint64_t *val) {
  int32_t x = uk_ma_rb_find_idx(t, key);
  if (x < 0) return -1;
  if (val) *val = t->nodes[x].val;
  return 0;
}
static inline void uk_ma_rb_rot_left(uk_ma_rb_t *t, int32_t x) {
  int32_t y = t->nodes[x].right, p = t->nodes[x].parent;
  t->nodes[x].right = t->nodes[y].left;
  if (t->nodes[y].left >= 0) t->nodes[t->nodes[y].left].parent = x;
  t->nodes[y].parent = p;
  if (p < 0) t->root = y;
  else if (t->nodes[p].left == x) t->nodes[p].left = y;
  else t->nodes[p].right = y;
  t->nodes[y].left = x; t->nodes[x].parent = y;
  uk_ma_rb_pull(t, x); uk_ma_rb_pull(t, y);
}
static inline void uk_ma_rb_rot_right(uk_ma_rb_t *t, int32_t x) {
  int32_t y = t->nodes[x].left, p = t->nodes[x].parent;
  t->nodes[x].left = t->nodes[y].right;
  if (t->nodes[y].right >= 0) t->nodes[t->nodes[y].right].parent = x;
  t->nodes[y].parent = p;
  if (p < 0) t->root = y;
  else if (t->nodes[p].left == x) t->nodes[p].left = y;
  else t->nodes[p].right = y;
  t->nodes[y].right = x; t->nodes[x].parent = y;
  uk_ma_rb_pull(t, x); uk_ma_rb_pull(t, y);
}
/* rc 0 inserted, 1 replaced existing, -1 pool full (untouched). */
static inline int uk_ma_rb_insert(uk_ma_rb_t *t, uint64_t key, uint64_t val) {
  int32_t p = -1, x = t->root;
  while (x >= 0) {
    if (key == t->nodes[x].key) { t->nodes[x].val = val; return 1; }
    p = x;
    x = key < t->nodes[x].key ? t->nodes[x].left : t->nodes[x].right;
  }
  if (t->free_head < 0) return -1;
  int32_t z = t->free_head;
  t->free_head = t->nodes[z].left;
  t->nodes[z].key = key; t->nodes[z].val = val;
  t->nodes[z].left = t->nodes[z].right = -1;
  t->nodes[z].parent = p; t->nodes[z].sub = 1; t->nodes[z].red = 1;
  if (p < 0) t->root = z;
  else if (key < t->nodes[p].key) t->nodes[p].left = z;
  else t->nodes[p].right = z;
  t->count++;
  for (int32_t a = p; a >= 0; a = t->nodes[a].parent) uk_ma_rb_pull(t, a);
  x = z;
  while (uk_ma_rb_is_red(t, t->nodes[x].parent)) {
    int32_t par = t->nodes[x].parent, g = t->nodes[par].parent;
    if (par == t->nodes[g].left) {
      int32_t u = t->nodes[g].right;
      if (uk_ma_rb_is_red(t, u)) {
        t->nodes[par].red = 0; t->nodes[u].red = 0;
        t->nodes[g].red = 1; x = g;
      } else {
        if (x == t->nodes[par].right) {
          x = par; uk_ma_rb_rot_left(t, x);
          par = t->nodes[x].parent; g = t->nodes[par].parent;
        }
        t->nodes[par].red = 0; t->nodes[g].red = 1;
        uk_ma_rb_rot_right(t, g);
      }
    } else {
      int32_t u = t->nodes[g].left;
      if (uk_ma_rb_is_red(t, u)) {
        t->nodes[par].red = 0; t->nodes[u].red = 0;
        t->nodes[g].red = 1; x = g;
      } else {
        if (x == t->nodes[par].left) {
          x = par; uk_ma_rb_rot_right(t, x);
          par = t->nodes[x].parent; g = t->nodes[par].parent;
        }
        t->nodes[par].red = 0; t->nodes[g].red = 1;
        uk_ma_rb_rot_left(t, g);
      }
    }
  }
  t->nodes[t->root].red = 0;
  return 0;
}
static inline void uk_ma_rb_transplant(uk_ma_rb_t *t, int32_t u, int32_t v) {
  int32_t p = t->nodes[u].parent;
  if (p < 0) t->root = v;
  else if (t->nodes[p].left == u) t->nodes[p].left = v;
  else t->nodes[p].right = v;
  if (v >= 0) t->nodes[v].parent = p;
}
/* rc 0 erased, -1 absent (untouched). */
static inline int uk_ma_rb_erase(uk_ma_rb_t *t, uint64_t key) {
  int32_t z = uk_ma_rb_find_idx(t, key);
  if (z < 0) return -1;
  if (t->nodes[z].left >= 0 && t->nodes[z].right >= 0) {
    int32_t s = t->nodes[z].right;
    while (t->nodes[s].left >= 0) s = t->nodes[s].left;
    t->nodes[z].key = t->nodes[s].key;
    t->nodes[z].val = t->nodes[s].val;
    z = s; /* physically remove successor (at most right child) */
  }
  int32_t child = t->nodes[z].left >= 0 ? t->nodes[z].left
                                         : t->nodes[z].right;
  int32_t p = t->nodes[z].parent;
  int was_red = t->nodes[z].red;
  uk_ma_rb_transplant(t, z, child);
  t->count--;
  t->nodes[z].left = t->free_head; t->nodes[z].right = -1;
  t->nodes[z].parent = -1; t->nodes[z].sub = 0; t->nodes[z].red = 0;
  t->free_head = z;
  for (int32_t a = p; a >= 0; a = t->nodes[a].parent) uk_ma_rb_pull(t, a);
  if (was_red) return 0;
  /* delete fixup: x carries the extra black; px is its parent
   * (tracked explicitly because x may be nil). */
  int32_t x = child, px = p;
  while (x != t->root && !uk_ma_rb_is_red(t, x)) {
    if (px < 0) break;
    if (x == t->nodes[px].left) {
      int32_t w = t->nodes[px].right;
      if (uk_ma_rb_is_red(t, w)) {
        t->nodes[w].red = 0; t->nodes[px].red = 1;
        uk_ma_rb_rot_left(t, px); w = t->nodes[px].right;
      }
      if (!uk_ma_rb_is_red(t, t->nodes[w].left) &&
          !uk_ma_rb_is_red(t, t->nodes[w].right)) {
        t->nodes[w].red = 1; x = px; px = t->nodes[x].parent;
      } else {
        if (!uk_ma_rb_is_red(t, t->nodes[w].right)) {
          t->nodes[t->nodes[w].left].red = 0; t->nodes[w].red = 1;
          uk_ma_rb_rot_right(t, w); w = t->nodes[px].right;
        }
        t->nodes[w].red = t->nodes[px].red; t->nodes[px].red = 0;
        t->nodes[t->nodes[w].right].red = 0;
        uk_ma_rb_rot_left(t, px); x = t->root; px = -1;
      }
    } else {
      int32_t w = t->nodes[px].left;
      if (uk_ma_rb_is_red(t, w)) {
        t->nodes[w].red = 0; t->nodes[px].red = 1;
        uk_ma_rb_rot_right(t, px); w = t->nodes[px].left;
      }
      if (!uk_ma_rb_is_red(t, t->nodes[w].right) &&
          !uk_ma_rb_is_red(t, t->nodes[w].left)) {
        t->nodes[w].red = 1; x = px; px = t->nodes[x].parent;
      } else {
        if (!uk_ma_rb_is_red(t, t->nodes[w].left)) {
          t->nodes[t->nodes[w].right].red = 0; t->nodes[w].red = 1;
          uk_ma_rb_rot_left(t, w); w = t->nodes[px].left;
        }
        t->nodes[w].red = t->nodes[px].red; t->nodes[px].red = 0;
        t->nodes[t->nodes[w].left].red = 0;
        uk_ma_rb_rot_right(t, px); x = t->root; px = -1;
      }
    }
  }
  if (x >= 0) t->nodes[x].red = 0;
  return 0;
}
/* Number of keys strictly below key. */
static inline size_t uk_ma_rb_rank(const uk_ma_rb_t *t, uint64_t key) {
  size_t r = 0; int32_t x = t->root;
  while (x >= 0) {
    if (key <= t->nodes[x].key) x = t->nodes[x].left;
    else {
      r += 1 + (size_t)uk_ma_rb_sub(t, t->nodes[x].left);
      x = t->nodes[x].right;
    }
  }
  return r;
}
/* k-th smallest (0-based); rc -1 when k >= count. */
static inline int uk_ma_rb_select(const uk_ma_rb_t *t, size_t k,
                                  uint64_t *key, uint64_t *val) {
  int32_t x = t->root;
  while (x >= 0) {
    size_t ls = (size_t)uk_ma_rb_sub(t, t->nodes[x].left);
    if (k == ls) {
      if (key) *key = t->nodes[x].key;
      if (val) *val = t->nodes[x].val;
      return 0;
    }
    if (k < ls) x = t->nodes[x].left;
    else { k -= ls + 1; x = t->nodes[x].right; }
  }
  return -1;
}
/* Keys in [lo, hi]; 0 when lo > hi. */
static inline size_t uk_ma_rb_range_count(const uk_ma_rb_t *t,
                                          uint64_t lo, uint64_t hi) {
  if (lo > hi) return 0;
  size_t below_lo = uk_ma_rb_rank(t, lo);
  size_t upto_hi = (hi == UINT64_MAX) ? t->count
                                      : uk_ma_rb_rank(t, hi + 1);
  return upto_hi - below_lo;
}
static inline int uk_ma_rb_validate_rec(const uk_ma_rb_t *t, int32_t x,
                                        int32_t p, int has_lo, uint64_t lo,
                                        int has_hi, uint64_t hi,
                                        size_t *height, size_t *nodes) {
  if (x < 0) { *height = 0; *nodes = 0; return 1; } /* black height 1 */
  const uk_ma_rb_node_t *n = &t->nodes[x];
  if (n->parent != p) return -1;
  if (has_lo && n->key <= lo) return -1;
  if (has_hi && n->key >= hi) return -1;
  if (n->red && (uk_ma_rb_is_red(t, n->left) ||
                 uk_ma_rb_is_red(t, n->right))) return -1;
  size_t lh, rh, ln, rn;
  int lb = uk_ma_rb_validate_rec(t, n->left, x, has_lo, lo, 1, n->key,
                                  &lh, &ln);
  if (lb < 0) return -1;
  int rb = uk_ma_rb_validate_rec(t, n->right, x, 1, n->key, has_hi, hi,
                                  &rh, &rn);
  if (rb < 0 || lb != rb) return -1;
  if (n->sub != (int32_t)(1 + ln + rn)) return -1;
  *height = 1 + (lh > rh ? lh : rh);
  *nodes = 1 + ln + rn;
  return lb + (n->red ? 0 : 1);
}
/* rc 0 valid (height reported), -1 invariant broken. */
static inline int uk_ma_rb_validate(const uk_ma_rb_t *t, size_t *height) {
  if (t->root < 0) {
    if (height) *height = 0;
    return t->count == 0 ? 0 : -1;
  }
  if (t->nodes[t->root].red) return -1;
  size_t h = 0, nodes = 0;
  int bh = uk_ma_rb_validate_rec(t, t->root, -1, 0, 0, 0, 0, &h, &nodes);
  if (bh < 0 || nodes != t->count) return -1;
  if (height) *height = h;
  return 0;
}

/* ---- binary radix trie, page-cache style index (phase22) ----
 * MSB-first binary trie over uint64 keys: root is depth 0, each
 * level consumes one key bit, values live only at depth-64 leaf
 * nodes, so a key always costs at most 65 nodes and clustered
 * keys (page indices, file offsets) share their common prefix
 * path. Caller node pool, no malloc, nodes are pool indices,
 * -1 is nil; erase prunes emptied path nodes back to the free
 * list. Subtree entry counts augment prefix_count and
 * first-under-prefix, the index faces an ordered tree cannot
 * answer by prefix. Insert pre-counts the nodes a new key needs
 * and refuses loudly (rc -1) before touching the tree when the
 * pool cannot hold them; duplicate insert replaces in place
 * (rc 1) and succeeds even with a full pool. Clean-room from
 * public radix-trie invariants; no third-party code copied. */
typedef struct {
  int32_t child[2];
  int32_t sub;       /* entries in this subtree, self included */
  int32_t next_free; /* free-list link, valid only while free */
  uint8_t has;       /* value present (depth-64 nodes only) */
  uint64_t val;
} uk_ma_radix_node_t;
typedef struct {
  uk_ma_radix_node_t *nodes;
  size_t cap;
  size_t count; /* live entries */
  size_t used;  /* live nodes (cap - used are on the free list) */
  int32_t root;
  int32_t free_head;
} uk_ma_radix_t;

static inline void uk_ma_radix_init(uk_ma_radix_t *t,
                                    uk_ma_radix_node_t *pool,
                                    size_t cap) {
  t->nodes = pool; t->cap = cap; t->count = 0; t->used = 0;
  t->root = -1; t->free_head = cap ? 0 : -1;
  for (size_t i = 0; i < cap; i++) {
    pool[i].child[0] = pool[i].child[1] = -1;
    pool[i].sub = 0; pool[i].has = 0; pool[i].val = 0;
    pool[i].next_free = (i + 1 < cap) ? (int32_t)(i + 1) : -1;
  }
}
static inline int32_t uk_ma_radix_alloc(uk_ma_radix_t *t) {
  int32_t x = t->free_head;
  if (x < 0) return -1;
  t->free_head = t->nodes[x].next_free;
  t->nodes[x].child[0] = t->nodes[x].child[1] = -1;
  t->nodes[x].sub = 0; t->nodes[x].has = 0; t->nodes[x].val = 0;
  t->nodes[x].next_free = -1;
  t->used++;
  return x;
}
static inline void uk_ma_radix_free(uk_ma_radix_t *t, int32_t x) {
  t->nodes[x].child[0] = t->nodes[x].child[1] = -1;
  t->nodes[x].sub = 0; t->nodes[x].has = 0; t->nodes[x].val = 0;
  t->nodes[x].next_free = t->free_head;
  t->free_head = x;
  t->used--;
}
/* rc 0 inserted, 1 replaced existing, -1 pool too small (tree
 * untouched: the needed-node count is proven before any write). */
static inline int uk_ma_radix_insert(uk_ma_radix_t *t, uint64_t key,
                                     uint64_t val) {
  /* Walk the existing path; depth = levels already present. */
  int32_t x = t->root;
  int depth = 0;
  if (x >= 0) {
    while (depth < 64) {
      int bit = (int)((key >> (63 - depth)) & 1ULL);
      int32_t c = t->nodes[x].child[bit];
      if (c < 0) break;
      x = c; depth++;
    }
  }
  if (depth == 64 && t->nodes[x].has) {
    t->nodes[x].val = val;
    return 1;
  }
  /* Missing levels: root (when empty) plus 64 - depth bit levels,
   * counting the leaf; an existing root at depth d still needs
   * 64 - d fresh nodes below it. */
  size_t need = (t->root < 0) ? 65 : (size_t)(64 - depth);
  if (need > t->cap - t->used) return -1;
  if (t->root < 0) {
    t->root = uk_ma_radix_alloc(t);
    x = t->root; depth = 0;
  }
  t->nodes[t->root].sub++;
  x = t->root;
  for (int d = 0; d < 64; d++) {
    int bit = (int)((key >> (63 - d)) & 1ULL);
    int32_t c = t->nodes[x].child[bit];
    if (c < 0) {
      c = uk_ma_radix_alloc(t);
      t->nodes[x].child[bit] = c;
    }
    t->nodes[c].sub++;
    x = c;
  }
  t->nodes[x].has = 1;
  t->nodes[x].val = val;
  t->count++;
  return 0;
}
static inline int uk_ma_radix_find(const uk_ma_radix_t *t,
                                   uint64_t key, uint64_t *val) {
  int32_t x = t->root;
  if (x < 0) return -1;
  for (int d = 0; d < 64; d++) {
    int bit = (int)((key >> (63 - d)) & 1ULL);
    x = t->nodes[x].child[bit];
    if (x < 0) return -1;
  }
  if (!t->nodes[x].has) return -1;
  if (val) *val = t->nodes[x].val;
  return 0;
}
/* rc 0 erased (emptied path pruned to the free list), -1 absent. */
static inline int uk_ma_radix_erase(uk_ma_radix_t *t, uint64_t key) {
  int32_t path[65];
  int32_t x = t->root;
  if (x < 0) return -1;
  path[0] = x;
  for (int d = 0; d < 64; d++) {
    int bit = (int)((key >> (63 - d)) & 1ULL);
    x = t->nodes[x].child[bit];
    if (x < 0) return -1;
    path[d + 1] = x;
  }
  if (!t->nodes[x].has) return -1;
  t->nodes[x].has = 0;
  t->nodes[x].val = 0;
  t->count--;
  for (int d = 64; d >= 0; d--) {
    int32_t n = path[d];
    t->nodes[n].sub--;
    if (t->nodes[n].sub == 0) {
      if (d == 0) {
        t->root = -1;
      } else {
        int bit = (int)((key >> (64 - d)) & 1ULL);
        t->nodes[path[d - 1]].child[bit] = -1;
      }
      uk_ma_radix_free(t, n);
    }
  }
  return 0;
}
/* Entries whose top `bits` bits equal prefix's top `bits` bits.
 * bits 0 counts everything, bits 64 is an exact-key probe.
 * rc -1 on bits outside [0, 64]. */
static inline int uk_ma_radix_prefix_count(const uk_ma_radix_t *t,
                                           uint64_t prefix, int bits,
                                           size_t *out) {
  if (bits < 0 || bits > 64) return -1;
  int32_t x = t->root;
  if (x < 0) { if (out) *out = 0; return 0; }
  for (int d = 0; d < bits; d++) {
    int bit = (int)((prefix >> (63 - d)) & 1ULL);
    x = t->nodes[x].child[bit];
    if (x < 0) { if (out) *out = 0; return 0; }
  }
  if (out) *out = (size_t)t->nodes[x].sub;
  return 0;
}
/* Smallest key under the prefix (seek face). rc -1 when none or
 * bits outside [0, 64]. */
static inline int uk_ma_radix_first(const uk_ma_radix_t *t,
                                    uint64_t prefix, int bits,
                                    uint64_t *key, uint64_t *val) {
  if (bits < 0 || bits > 64) return -1;
  int32_t x = t->root;
  if (x < 0) return -1;
  uint64_t k = 0;
  for (int d = 0; d < bits; d++) {
    int bit = (int)((prefix >> (63 - d)) & 1ULL);
    x = t->nodes[x].child[bit];
    if (x < 0) return -1;
    k = (k << 1) | (uint64_t)bit;
  }
  for (int d = bits; d < 64; d++) {
    int32_t c0 = t->nodes[x].child[0];
    if (c0 >= 0 && t->nodes[c0].sub > 0) {
      x = c0; k <<= 1;
    } else {
      int32_t c1 = t->nodes[x].child[1];
      if (c1 < 0 || t->nodes[c1].sub == 0) return -1;
      x = c1; k = (k << 1) | 1ULL;
    }
  }
  if (!t->nodes[x].has) return -1;
  if (key) *key = k;
  if (val) *val = t->nodes[x].val;
  return 0;
}
static inline int uk_ma_radix_validate_rec(const uk_ma_radix_t *t,
                                           int32_t x, int depth,
                                           size_t *nodes,
                                           size_t *entries) {
  if (x < 0 || (size_t)x >= t->cap) return -1;
  const uk_ma_radix_node_t *n = &t->nodes[x];
  *nodes += 1;
  if (depth == 64) {
    if (n->child[0] >= 0 || n->child[1] >= 0) return -1;
    if (n->sub != (n->has ? 1 : 0)) return -1;
    if (n->has) *entries += 1;
    return 0;
  }
  if (n->has) return -1; /* values only at depth 64 */
  size_t sub = 0;
  for (int b = 0; b < 2; b++) {
    int32_t c = n->child[b];
    if (c < 0) continue;
    if (uk_ma_radix_validate_rec(t, c, depth + 1, nodes,
                                 entries) < 0)
      return -1;
    sub += (size_t)t->nodes[c].sub;
  }
  if (n->sub != (int32_t)sub) return -1;
  return 0;
}
/* rc 0 valid (live node count reported), -1 invariant broken:
 * subtree counts, depth/value placement, entry count, and
 * used + free == cap with an acyclic free list. */
static inline int uk_ma_radix_validate(const uk_ma_radix_t *t,
                                       size_t *used) {
  size_t nodes = 0, entries = 0;
  if (t->root >= 0 &&
      uk_ma_radix_validate_rec(t, t->root, 0, &nodes, &entries) < 0)
    return -1;
  if (nodes != t->used || entries != t->count) return -1;
  size_t free_n = 0;
  for (int32_t x = t->free_head; x >= 0; x = t->nodes[x].next_free) {
    if ((size_t)x >= t->cap) return -1;
    if (++free_n > t->cap) return -1; /* cycle */
  }
  if (t->used + free_n != t->cap) return -1;
  if (used) *used = t->used;
  return 0;
}

/* ---- Patricia trie, path-compressed radix (phase23) ----
 * Path-compressed form of the phase22 binary radix trie: an
 * internal node exists only where keys actually diverge, and
 * branches on the first differing bit (0 = MSB). Leaves carry
 * the full key and value (bit == 64); an internal node carries
 * a representative key whose top `bit` bits are the prefix
 * shared by its whole subtree. n entries therefore cost
 * exactly 2n-1 nodes (n leaves + n-1 internal) whatever the key
 * distribution, against the uncompressed trie's up-to-65 nodes
 * per key (phase22 measured 114826 nodes for 4905 entries on a
 * mostly-full-width stream; this form needs 9809). Caller node
 * pool, no malloc, nodes are pool indices, -1 is nil. A new
 * key pre-counts its 2 nodes (internal + leaf) and refuses
 * loudly (rc -1) before touching the tree when the pool cannot
 * hold them; duplicate insert replaces in place (rc 1) even
 * with a full pool; erase promotes the sibling subtree into
 * the parent's slot and frees leaf + parent. Subtree entry
 * counts augment the same prefix_count / first faces as the
 * radix trie. Clean-room from public Patricia-trie invariants;
 * no third-party code copied. */
typedef struct {
  int32_t child[2];
  int32_t bit;       /* branch bit 0..63 (0 = MSB); 64 = leaf */
  int32_t sub;       /* entries in this subtree, self included */
  int32_t next_free; /* free-list link, valid only while free */
  uint64_t key;      /* leaf: full key; internal: representative
                        key, only its top `bit` bits are shared */
  uint64_t val;      /* leaf only */
} uk_ma_pat_node_t;
typedef struct {
  uk_ma_pat_node_t *nodes;
  size_t cap;
  size_t count; /* live entries */
  size_t used;  /* live nodes: 2*count-1, or 0 when empty */
  int32_t root;
  int32_t free_head;
} uk_ma_pat_t;

static inline int uk_ma_pat_bit_at(uint64_t key, int pos) {
  return (int)((key >> (63 - pos)) & 1ULL);
}
static inline void uk_ma_pat_init(uk_ma_pat_t *t,
                                  uk_ma_pat_node_t *pool,
                                  size_t cap) {
  t->nodes = pool; t->cap = cap; t->count = 0; t->used = 0;
  t->root = -1; t->free_head = cap ? 0 : -1;
  for (size_t i = 0; i < cap; i++) {
    pool[i].child[0] = pool[i].child[1] = -1;
    pool[i].bit = 64; pool[i].sub = 0;
    pool[i].key = 0; pool[i].val = 0;
    pool[i].next_free = (i + 1 < cap) ? (int32_t)(i + 1) : -1;
  }
}
static inline int32_t uk_ma_pat_alloc(uk_ma_pat_t *t) {
  int32_t x = t->free_head;
  if (x < 0) return -1;
  t->free_head = t->nodes[x].next_free;
  t->nodes[x].child[0] = t->nodes[x].child[1] = -1;
  t->nodes[x].bit = 64; t->nodes[x].sub = 0;
  t->nodes[x].key = 0; t->nodes[x].val = 0;
  t->nodes[x].next_free = -1;
  t->used++;
  return x;
}
static inline void uk_ma_pat_free(uk_ma_pat_t *t, int32_t x) {
  t->nodes[x].child[0] = t->nodes[x].child[1] = -1;
  t->nodes[x].bit = 64; t->nodes[x].sub = 0;
  t->nodes[x].key = 0; t->nodes[x].val = 0;
  t->nodes[x].next_free = t->free_head;
  t->free_head = x;
  t->used--;
}
/* Descend by branch bits to the leaf a key would land on;
 * caller guarantees root >= 0. Records internal path if asked. */
static inline int32_t uk_ma_pat_descend(const uk_ma_pat_t *t,
                                        uint64_t key,
                                        int32_t *path, int *plen) {
  int32_t x = t->root;
  int n = 0;
  while (t->nodes[x].bit < 64) {
    if (path) path[n] = x;
    n++;
    x = t->nodes[x].child[uk_ma_pat_bit_at(key, t->nodes[x].bit)];
  }
  if (plen) *plen = n;
  return x;
}
static inline int uk_ma_pat_find(const uk_ma_pat_t *t,
                                 uint64_t key, uint64_t *val) {
  if (t->root < 0) return -1;
  int32_t x = uk_ma_pat_descend(t, key, NULL, NULL);
  if (t->nodes[x].key != key) return -1;
  if (val) *val = t->nodes[x].val;
  return 0;
}
/* rc 0 inserted, 1 replaced existing, -1 pool too small (tree
 * untouched: the 2 needed nodes are proven before any write). */
static inline int uk_ma_pat_insert(uk_ma_pat_t *t, uint64_t key,
                                   uint64_t val) {
  if (t->root < 0) {
    if (t->cap - t->used < 1) return -1;
    int32_t leaf = uk_ma_pat_alloc(t);
    t->nodes[leaf].key = key;
    t->nodes[leaf].val = val;
    t->nodes[leaf].sub = 1;
    t->root = leaf;
    t->count = 1;
    return 0;
  }
  int32_t leaf0 = uk_ma_pat_descend(t, key, NULL, NULL);
  if (t->nodes[leaf0].key == key) {
    t->nodes[leaf0].val = val;
    return 1;
  }
  if (t->cap - t->used < 2) return -1;
  /* First bit where the new key diverges from the leaf it
   * landed on. No internal node on the descent path branches
   * at that bit (descent followed the new key's bit there, so
   * the landed leaf agrees with it at that bit -- divergence
   * is exactly where they first disagree). Splice the new
   * internal node above the first node branching deeper. */
  int d = uk_ma_clz64(key ^ t->nodes[leaf0].key);
  int32_t path[65];
  int plen = 0;
  int32_t parent = -1;
  int32_t y = t->root;
  while (t->nodes[y].bit < d) {
    path[plen++] = y;
    parent = y;
    y = t->nodes[y].child[uk_ma_pat_bit_at(key, t->nodes[y].bit)];
  }
  int32_t in = uk_ma_pat_alloc(t);
  int32_t leaf = uk_ma_pat_alloc(t);
  t->nodes[leaf].key = key;
  t->nodes[leaf].val = val;
  t->nodes[leaf].sub = 1;
  t->nodes[in].bit = d;
  t->nodes[in].key = key; /* representative: top d bits shared */
  t->nodes[in].sub = t->nodes[y].sub + 1;
  int b = uk_ma_pat_bit_at(key, d);
  t->nodes[in].child[b] = leaf;
  t->nodes[in].child[1 - b] = y;
  if (parent < 0) {
    t->root = in;
  } else {
    t->nodes[parent].child[uk_ma_pat_bit_at(key,
                                            t->nodes[parent].bit)] = in;
  }
  for (int i = 0; i < plen; i++) t->nodes[path[i]].sub++;
  t->count++;
  return 0;
}
/* rc 0 erased (sibling promoted, leaf + parent freed),
 * -1 absent. */
static inline int uk_ma_pat_erase(uk_ma_pat_t *t, uint64_t key) {
  if (t->root < 0) return -1;
  int32_t path[65];
  int plen = 0;
  int32_t x = uk_ma_pat_descend(t, key, path, &plen);
  if (t->nodes[x].key != key) return -1;
  if (plen == 0) {
    uk_ma_pat_free(t, x);
    t->root = -1;
    t->count = 0;
    return 0;
  }
  int32_t parent = path[plen - 1];
  int b = uk_ma_pat_bit_at(key, t->nodes[parent].bit);
  int32_t sib = t->nodes[parent].child[1 - b];
  if (plen == 1) {
    t->root = sib;
  } else {
    int32_t gp = path[plen - 2];
    t->nodes[gp].child[uk_ma_pat_bit_at(key, t->nodes[gp].bit)] = sib;
  }
  for (int i = 0; i < plen - 1; i++) t->nodes[path[i]].sub--;
  uk_ma_pat_free(t, x);
  uk_ma_pat_free(t, parent);
  t->count--;
  return 0;
}
/* Node whose subtree is exactly the prefix class, or -1 when
 * no key carries the prefix. Descends while branch bits fall
 * inside the prefix, then checks the representative's top
 * `bits` bits (shared by the whole subtree: branch bit >=
 * bits at the stop node, full key at a leaf). */
static inline int32_t uk_ma_pat_prefix_node(const uk_ma_pat_t *t,
                                            uint64_t prefix,
                                            int bits) {
  int32_t x = t->root;
  if (x < 0) return -1;
  while (t->nodes[x].bit < bits)
    x = t->nodes[x].child[uk_ma_pat_bit_at(prefix, t->nodes[x].bit)];
  if (bits == 0) return x;
  uint64_t mask = ~0ULL << (64 - bits);
  if ((t->nodes[x].key & mask) != (prefix & mask)) return -1;
  return x;
}
/* Entries whose top `bits` bits equal prefix's top `bits`
 * bits. bits 0 counts everything, bits 64 is an exact-key
 * probe. rc -1 on bits outside [0, 64]. */
static inline int uk_ma_pat_prefix_count(const uk_ma_pat_t *t,
                                         uint64_t prefix, int bits,
                                         size_t *out) {
  if (bits < 0 || bits > 64) return -1;
  int32_t x = uk_ma_pat_prefix_node(t, prefix, bits);
  if (out) *out = (x < 0) ? 0 : (size_t)t->nodes[x].sub;
  return 0;
}
/* Smallest key under the prefix (seek face): child[0] is
 * always the smaller half. rc -1 when none or bits outside
 * [0, 64]. */
static inline int uk_ma_pat_first(const uk_ma_pat_t *t,
                                  uint64_t prefix, int bits,
                                  uint64_t *key, uint64_t *val) {
  if (bits < 0 || bits > 64) return -1;
  int32_t x = uk_ma_pat_prefix_node(t, prefix, bits);
  if (x < 0) return -1;
  while (t->nodes[x].bit < 64) x = t->nodes[x].child[0];
  if (key) *key = t->nodes[x].key;
  if (val) *val = t->nodes[x].val;
  return 0;
}
static inline int uk_ma_pat_validate_rec(const uk_ma_pat_t *t,
                                         int32_t x, int parent_bit,
                                         size_t *nodes,
                                         size_t *entries) {
  if (x < 0 || (size_t)x >= t->cap) return -1;
  const uk_ma_pat_node_t *n = &t->nodes[x];
  if (n->bit <= parent_bit || n->bit > 64) return -1;
  *nodes += 1;
  if (n->bit == 64) {
    if (n->child[0] >= 0 || n->child[1] >= 0) return -1;
    if (n->sub != 1) return -1;
    *entries += 1;
    return 0;
  }
  size_t sub = 0;
  uint64_t mask = n->bit ? (~0ULL << (64 - n->bit)) : 0;
  for (int b = 0; b < 2; b++) {
    int32_t c = n->child[b];
    if (c < 0) return -1; /* internal nodes always have 2 children */
    /* Child representative shares the top `bit` bits and takes
     * side b at the branch bit; recursion extends the shared
     * prefix, so this pins every key in the child's subtree. */
    if ((t->nodes[c].key & mask) != (n->key & mask)) return -1;
    if (uk_ma_pat_bit_at(t->nodes[c].key, n->bit) != b) return -1;
    if (uk_ma_pat_validate_rec(t, c, n->bit, nodes, entries) < 0)
      return -1;
    sub += (size_t)t->nodes[c].sub;
  }
  if (n->sub != (int32_t)sub) return -1;
  return 0;
}
/* rc 0 valid (live node count reported), -1 invariant broken:
 * branch-bit order, representative prefix consistency, subtree
 * counts, entry count, used == 2*count-1, and used + free ==
 * cap with an acyclic free list. */
static inline int uk_ma_pat_validate(const uk_ma_pat_t *t,
                                     size_t *used) {
  size_t nodes = 0, entries = 0;
  if (t->root >= 0 &&
      uk_ma_pat_validate_rec(t, t->root, -1, &nodes, &entries) < 0)
    return -1;
  if (nodes != t->used || entries != t->count) return -1;
  if (t->count == 0 ? t->used != 0 : t->used != 2 * t->count - 1)
    return -1;
  size_t free_n = 0;
  for (int32_t x = t->free_head; x >= 0; x = t->nodes[x].next_free) {
    if ((size_t)x >= t->cap) return -1;
    if (++free_n > t->cap) return -1; /* cycle */
  }
  if (t->used + free_n != t->cap) return -1;
  if (used) *used = t->used;
  return 0;
}

/* ---- phase24: ART byte-fanout adaptive radix tree ----
 * Adaptive radix tree over the 8 key bytes, most significant
 * first, with Node4/16/48/256 typing by child count (clean-room
 * from the public ART node-typing idea; no third-party code).
 * Internal nodes sit at depths 0..7 and branch on that depth's
 * byte; leaves at depth 8 hold the full key and value, so
 * descent is at most 8 byte steps against the phase23 Patricia
 * tree's up-to-64 branch steps, at the price of chain nodes on
 * sparse paths (one key alone costs 9 nodes: 8 internal + leaf).
 * Node4/16 keep sorted key/child arrays, Node48 keeps a
 * 256-entry byte-to-slot index over 48 child slots, Node256 a
 * direct 256-entry child array. Growth converts in place when a
 * node fills (4->16->48->256); erase shrinks back at the same
 * thresholds and prunes internal nodes left childless. Caller
 * node pool, no malloc, node references are pool indices.
 * Duplicate insert replaces in place (rc=1, full pool
 * included); a new key pre-counts the chain nodes below the
 * divergence point and refuses loudly (rc=-1) before touching
 * the tree when the pool cannot hold them. Internal nodes keep
 * a representative key whose top `depth` bytes are the shared
 * prefix of the whole subtree (kept valid by the branching
 * invariant even if that key is later erased), which backs the
 * prefix_count/first faces in the same shape as phase22/23.
 * Single-threaded, key/value uint64. Not wired into the page
 * cache / mmap / guest hot paths. */
#define UK_MA_ART_LEAF 0
#define UK_MA_ART_NODE4 4
#define UK_MA_ART_NODE16 16
#define UK_MA_ART_NODE48 48
#define UK_MA_ART_NODE256 255
#define UK_MA_ART_FREE 253
typedef struct {
  uint8_t type;   /* LEAF / NODE4 / NODE16 / NODE48 / NODE256 */
  uint8_t depth;  /* 0..7 internal, 8 leaf */
  uint16_t nchild;
  int32_t next_free;
  uint32_t sub;   /* entries in this subtree */
  uint64_t key;   /* leaf key, or representative key internal */
  uint64_t val;   /* leaf value */
  union {
    struct { uint8_t keys[16]; int32_t child[16]; } small;
    struct { uint8_t index[256]; int32_t child[48]; } mid;
    struct { int32_t child[256]; } big;
  } u;
} uk_ma_art_node_t;
typedef struct {
  uk_ma_art_node_t *nodes;
  size_t cap;
  size_t used;
  size_t count;
  int32_t root;
  int32_t free_head;
} uk_ma_art_t;
static inline uint8_t uk_ma_art_byte_at(uint64_t key, int depth) {
  return (uint8_t)(key >> (56 - 8 * depth));
}
static inline int uk_ma_art_class_for(int nchild) {
  if (nchild <= 4) return UK_MA_ART_NODE4;
  if (nchild <= 16) return UK_MA_ART_NODE16;
  if (nchild <= 48) return UK_MA_ART_NODE48;
  return UK_MA_ART_NODE256;
}
static inline int uk_ma_art_capacity(int type) {
  if (type == UK_MA_ART_NODE4) return 4;
  if (type == UK_MA_ART_NODE16) return 16;
  if (type == UK_MA_ART_NODE48) return 48;
  if (type == UK_MA_ART_NODE256) return 256;
  return 0;
}
static inline void uk_ma_art_init(uk_ma_art_t *t,
                                  uk_ma_art_node_t *pool,
                                  size_t cap) {
  t->nodes = pool; t->cap = cap; t->used = 0; t->count = 0;
  t->root = -1; t->free_head = cap ? 0 : -1;
  for (size_t i = 0; i < cap; i++) {
    pool[i].type = UK_MA_ART_FREE;
    pool[i].next_free = (i + 1 < cap) ? (int32_t)(i + 1) : -1;
  }
}
static inline int32_t uk_ma_art_alloc(uk_ma_art_t *t) {
  int32_t x = t->free_head;
  if (x < 0) return -1;
  t->free_head = t->nodes[x].next_free;
  t->used++;
  uk_ma_art_node_t *n = &t->nodes[x];
  for (size_t i = 0; i < sizeof(n->u); i++)
    ((uint8_t *)&n->u)[i] = 0;
  n->type = UK_MA_ART_LEAF; n->depth = 8; n->nchild = 0;
  n->next_free = -1; n->sub = 0; n->key = 0; n->val = 0;
  return x;
}
static inline void uk_ma_art_free_node(uk_ma_art_t *t, int32_t x) {
  t->nodes[x].type = UK_MA_ART_FREE;
  t->nodes[x].next_free = t->free_head;
  t->free_head = x;
  t->used--;
}
/* Child index for branch byte b, or -1. */
static inline int32_t uk_ma_art_child(const uk_ma_art_t *t,
                                      int32_t x, uint8_t b) {
  const uk_ma_art_node_t *n = &t->nodes[x];
  if (n->type == UK_MA_ART_NODE4 || n->type == UK_MA_ART_NODE16) {
    for (int i = 0; i < n->nchild; i++)
      if (n->u.small.keys[i] == b) return n->u.small.child[i];
    return -1;
  }
  if (n->type == UK_MA_ART_NODE48) {
    uint8_t slot = n->u.mid.index[b];
    return slot == 0xFF ? -1 : n->u.mid.child[slot];
  }
  if (n->type == UK_MA_ART_NODE256) return n->u.big.child[b];
  return -1;
}
/* Collect (byte, child) pairs in ascending byte order. */
static inline int uk_ma_art_collect(const uk_ma_art_t *t, int32_t x,
                                    uint8_t *keys, int32_t *childs) {
  const uk_ma_art_node_t *n = &t->nodes[x];
  int m = 0;
  if (n->type == UK_MA_ART_NODE4 || n->type == UK_MA_ART_NODE16) {
    for (int i = 0; i < n->nchild; i++) {
      keys[m] = n->u.small.keys[i];
      childs[m] = n->u.small.child[i];
      m++;
    }
    return m;
  }
  for (int b = 0; b < 256; b++) {
    int32_t c = uk_ma_art_child(t, x, (uint8_t)b);
    if (c >= 0) { keys[m] = (uint8_t)b; childs[m] = c; m++; }
  }
  return m;
}
/* Rebuild node x in place as newtype holding the given pairs. */
static inline void uk_ma_art_rebuild(uk_ma_art_t *t, int32_t x,
                                     int newtype, const uint8_t *keys,
                                     const int32_t *childs, int m) {
  uk_ma_art_node_t *n = &t->nodes[x];
  for (size_t i = 0; i < sizeof(n->u); i++)
    ((uint8_t *)&n->u)[i] = 0;
  n->type = (uint8_t)newtype;
  n->nchild = (uint16_t)m;
  if (newtype == UK_MA_ART_NODE4 || newtype == UK_MA_ART_NODE16) {
    for (int i = 0; i < m; i++) {
      n->u.small.keys[i] = keys[i];
      n->u.small.child[i] = childs[i];
    }
    for (int i = m; i < 16; i++) n->u.small.child[i] = -1;
  } else if (newtype == UK_MA_ART_NODE48) {
    for (int b = 0; b < 256; b++) n->u.mid.index[b] = 0xFF;
    for (int i = 0; i < 48; i++) n->u.mid.child[i] = -1;
    for (int i = 0; i < m; i++) {
      n->u.mid.index[keys[i]] = (uint8_t)i;
      n->u.mid.child[i] = childs[i];
    }
  } else if (newtype == UK_MA_ART_NODE256) {
    for (int b = 0; b < 256; b++) n->u.big.child[b] = -1;
    for (int i = 0; i < m; i++) n->u.big.child[keys[i]] = childs[i];
  }
}
static inline void uk_ma_art_convert(uk_ma_art_t *t, int32_t x,
                                     int newtype) {
  uint8_t keys[256]; int32_t childs[256];
  int m = uk_ma_art_collect(t, x, keys, childs);
  uk_ma_art_rebuild(t, x, newtype, keys, childs, m);
}
/* Attach child c under byte b; grows the node first if full.
 * Caller guarantees b is absent and pool accounting is done. */
static inline void uk_ma_art_add_child(uk_ma_art_t *t, int32_t x,
                                       uint8_t b, int32_t c) {
  uk_ma_art_node_t *n = &t->nodes[x];
  if (n->nchild >= uk_ma_art_capacity(n->type))
    uk_ma_art_convert(t, x, uk_ma_art_class_for(n->nchild + 1));
  n = &t->nodes[x];
  if (n->type == UK_MA_ART_NODE4 || n->type == UK_MA_ART_NODE16) {
    int i = n->nchild;
    while (i > 0 && n->u.small.keys[i - 1] > b) {
      n->u.small.keys[i] = n->u.small.keys[i - 1];
      n->u.small.child[i] = n->u.small.child[i - 1];
      i--;
    }
    n->u.small.keys[i] = b;
    n->u.small.child[i] = c;
  } else if (n->type == UK_MA_ART_NODE48) {
    int slot = 0;
    while (slot < 48 && n->u.mid.child[slot] >= 0) slot++;
    n->u.mid.index[b] = (uint8_t)slot;
    n->u.mid.child[slot] = c;
  } else {
    n->u.big.child[b] = c;
  }
  n->nchild++;
}
/* Detach byte b; shrinks the node at the class thresholds. */
static inline void uk_ma_art_remove_child(uk_ma_art_t *t, int32_t x,
                                          uint8_t b) {
  uk_ma_art_node_t *n = &t->nodes[x];
  if (n->type == UK_MA_ART_NODE4 || n->type == UK_MA_ART_NODE16) {
    for (int i = 0; i < n->nchild; i++) {
      if (n->u.small.keys[i] != b) continue;
      for (int j = i + 1; j < n->nchild; j++) {
        n->u.small.keys[j - 1] = n->u.small.keys[j];
        n->u.small.child[j - 1] = n->u.small.child[j];
      }
      n->u.small.child[n->nchild - 1] = -1;
      break;
    }
  } else if (n->type == UK_MA_ART_NODE48) {
    uint8_t slot = n->u.mid.index[b];
    if (slot != 0xFF) {
      n->u.mid.child[slot] = -1;
      n->u.mid.index[b] = 0xFF;
    }
  } else if (n->type == UK_MA_ART_NODE256) {
    n->u.big.child[b] = -1;
  }
  n->nchild--;
  if (n->nchild > 0 &&
      uk_ma_art_class_for(n->nchild) != n->type)
    uk_ma_art_convert(t, x, uk_ma_art_class_for(n->nchild));
}
/* Build the chain for one key from from_depth (8 = leaf only).
 * Pool space is pre-counted by the caller. */
static inline int32_t uk_ma_art_make_chain(uk_ma_art_t *t,
                                           uint64_t key,
                                           uint64_t val,
                                           int from_depth) {
  int32_t child = uk_ma_art_alloc(t);
  t->nodes[child].type = UK_MA_ART_LEAF;
  t->nodes[child].depth = 8;
  t->nodes[child].sub = 1;
  t->nodes[child].key = key;
  t->nodes[child].val = val;
  for (int d = 7; d >= from_depth; d--) {
    int32_t x = uk_ma_art_alloc(t);
    uk_ma_art_node_t *n = &t->nodes[x];
    n->type = UK_MA_ART_NODE4;
    n->depth = (uint8_t)d;
    n->sub = 1;
    n->key = key;
    for (int i = 0; i < 16; i++) n->u.small.child[i] = -1;
    uk_ma_art_add_child(t, x, uk_ma_art_byte_at(key, d), child);
    child = x;
  }
  return child;
}
/* rc 0 inserted, 1 replaced in place, -1 pool too small for the
 * needed chain (tree untouched). */
static inline int uk_ma_art_insert(uk_ma_art_t *t, uint64_t key,
                                   uint64_t val) {
  if (t->root < 0) {
    if (t->cap - t->used < 9) return -1;
    t->root = uk_ma_art_make_chain(t, key, val, 0);
    t->count = 1;
    return 0;
  }
  int32_t stack[8];
  int32_t x = t->root;
  for (int d = 0; d < 8; d++) {
    stack[d] = x;
    uint8_t b = uk_ma_art_byte_at(key, d);
    int32_t c = uk_ma_art_child(t, x, b);
    if (c < 0) {
      /* Chain below depth d: internals d+1..7 plus the leaf. */
      if (t->cap - t->used < (size_t)(8 - d)) return -1;
      int32_t chain = uk_ma_art_make_chain(t, key, val, d + 1);
      uk_ma_art_add_child(t, x, b, chain);
      for (int i = 0; i <= d; i++) t->nodes[stack[i]].sub++;
      t->count++;
      return 0;
    }
    if (d == 7) {
      /* All 8 bytes matched, so this leaf is the same key. */
      if (t->nodes[c].key != key) return -1;
      t->nodes[c].val = val;
      return 1;
    }
    x = c;
  }
  return -1; /* unreachable */
}
/* rc 0 erased, -1 absent (tree untouched). Empty internal
 * nodes are pruned upward; node types shrink at thresholds. */
static inline int uk_ma_art_erase(uk_ma_art_t *t, uint64_t key) {
  if (t->root < 0) return -1;
  int32_t stack[8];
  int32_t x = t->root;
  int32_t leaf = -1;
  for (int d = 0; d < 8; d++) {
    stack[d] = x;
    int32_t c = uk_ma_art_child(t, x, uk_ma_art_byte_at(key, d));
    if (c < 0) return -1;
    if (d == 7) leaf = c;
    x = c;
  }
  if (t->nodes[leaf].key != key) return -1;
  for (int i = 0; i < 8; i++) t->nodes[stack[i]].sub--;
  uk_ma_art_remove_child(t, stack[7], uk_ma_art_byte_at(key, 7));
  uk_ma_art_free_node(t, leaf);
  t->count--;
  for (int d = 7; d >= 0; d--) {
    int32_t node = stack[d];
    if (t->nodes[node].nchild > 0) break;
    uk_ma_art_free_node(t, node);
    if (d == 0) { t->root = -1; break; }
    uk_ma_art_remove_child(t, stack[d - 1],
                           uk_ma_art_byte_at(key, d - 1));
  }
  return 0;
}
/* rc 0 found, -1 absent; steps (if given) counts the internal
 * nodes visited, at most 8. */
static inline int uk_ma_art_find_steps(const uk_ma_art_t *t,
                                       uint64_t key, uint64_t *val,
                                       int *steps) {
  int visited = 0;
  int32_t x = t->root;
  for (int d = 0; d < 8 && x >= 0; d++) {
    visited++;
    int32_t c = uk_ma_art_child(t, x, uk_ma_art_byte_at(key, d));
    if (c < 0) { x = -1; break; }
    if (d == 7) {
      if (steps) *steps = visited;
      if (t->nodes[c].key != key) return -1;
      if (val) *val = t->nodes[c].val;
      return 0;
    }
    x = c;
  }
  if (steps) *steps = visited;
  return -1;
}
static inline int uk_ma_art_find(const uk_ma_art_t *t, uint64_t key,
                                 uint64_t *val) {
  return uk_ma_art_find_steps(t, key, val, (int *)0);
}
static inline int uk_ma_art_prefix_match(uint64_t key,
                                         uint64_t prefix, int bits) {
  if (bits == 0) return 1;
  return (key >> (64 - bits)) == (prefix >> (64 - bits));
}
static inline size_t uk_ma_art_prefix_rec(const uk_ma_art_t *t,
                                          int32_t x, uint64_t prefix,
                                          int bits) {
  const uk_ma_art_node_t *n = &t->nodes[x];
  if (n->type == UK_MA_ART_LEAF)
    return uk_ma_art_prefix_match(n->key, prefix, bits) ? 1 : 0;
  if (bits <= n->depth * 8)
    return uk_ma_art_prefix_match(n->key, prefix, bits) ? n->sub : 0;
  uint8_t keys[256]; int32_t childs[256];
  int m = uk_ma_art_collect(t, x, keys, childs);
  size_t total = 0;
  for (int i = 0; i < m; i++)
    total += uk_ma_art_prefix_rec(t, childs[i], prefix, bits);
  return total;
}
/* Entries whose top `bits` bits equal prefix's. rc -1 if bits
 * outside 0..64. */
static inline int uk_ma_art_prefix_count(const uk_ma_art_t *t,
                                         uint64_t prefix, int bits,
                                         size_t *out) {
  if (bits < 0 || bits > 64) return -1;
  *out = t->root < 0 ? 0
                     : uk_ma_art_prefix_rec(t, t->root, prefix, bits);
  return 0;
}
static inline int uk_ma_art_first_rec(const uk_ma_art_t *t, int32_t x,
                                      uint64_t prefix, int bits,
                                      uint64_t *key, uint64_t *val) {
  const uk_ma_art_node_t *n = &t->nodes[x];
  if (n->type == UK_MA_ART_LEAF) {
    if (!uk_ma_art_prefix_match(n->key, prefix, bits)) return -1;
    if (key) *key = n->key;
    if (val) *val = n->val;
    return 0;
  }
  if (bits <= n->depth * 8 &&
      !uk_ma_art_prefix_match(n->key, prefix, bits))
    return -1;
  uint8_t keys[256]; int32_t childs[256];
  int m = uk_ma_art_collect(t, x, keys, childs);
  for (int i = 0; i < m; i++)
    if (uk_ma_art_first_rec(t, childs[i], prefix, bits, key, val) == 0)
      return 0;
  return -1;
}
/* Smallest key under the prefix. rc -1 if none or bits bad. */
static inline int uk_ma_art_first(const uk_ma_art_t *t,
                                  uint64_t prefix, int bits,
                                  uint64_t *key, uint64_t *val) {
  if (bits < 0 || bits > 64 || t->root < 0) return -1;
  return uk_ma_art_first_rec(t, t->root, prefix, bits, key, val);
}
/* Node histogram: hist[0]=leaves, [1]=Node4, [2]=Node16,
 * [3]=Node48, [4]=Node256. */
static inline void uk_ma_art_stats(const uk_ma_art_t *t,
                                   size_t hist[5]) {
  for (int i = 0; i < 5; i++) hist[i] = 0;
  for (size_t i = 0; i < t->cap; i++) {
    switch (t->nodes[i].type) {
      case UK_MA_ART_LEAF: hist[0]++; break;
      case UK_MA_ART_NODE4: hist[1]++; break;
      case UK_MA_ART_NODE16: hist[2]++; break;
      case UK_MA_ART_NODE48: hist[3]++; break;
      case UK_MA_ART_NODE256: hist[4]++; break;
      default: break;
    }
  }
}
static inline int uk_ma_art_validate_rec(const uk_ma_art_t *t,
                                         int32_t x, int depth,
                                         size_t *nodes,
                                         size_t *entries) {
  if (x < 0 || (size_t)x >= t->cap) return -1;
  const uk_ma_art_node_t *n = &t->nodes[x];
  if (n->depth != depth) return -1;
  *nodes += 1;
  if (depth == 8) {
    if (n->type != UK_MA_ART_LEAF || n->nchild != 0 || n->sub != 1)
      return -1;
    *entries += 1;
    return 0;
  }
  if (n->nchild < 1 ||
      n->nchild > uk_ma_art_capacity(n->type) ||
      uk_ma_art_class_for(n->nchild) != n->type)
    return -1;
  if (n->type == UK_MA_ART_NODE4 || n->type == UK_MA_ART_NODE16) {
    for (int i = 1; i < n->nchild; i++)
      if (n->u.small.keys[i - 1] >= n->u.small.keys[i]) return -1;
  } else if (n->type == UK_MA_ART_NODE48) {
    int seen[48] = {0};
    int refs = 0;
    for (int b = 0; b < 256; b++) {
      uint8_t slot = n->u.mid.index[b];
      if (slot == 0xFF) continue;
      if (slot >= 48 || seen[slot] || n->u.mid.child[slot] < 0)
        return -1;
      seen[slot] = 1;
      refs++;
    }
    if (refs != n->nchild) return -1;
    for (int i = 0; i < 48; i++)
      if (!seen[i] && n->u.mid.child[i] >= 0) return -1;
  } else if (n->type == UK_MA_ART_NODE256) {
    int refs = 0;
    for (int b = 0; b < 256; b++)
      if (n->u.big.child[b] >= 0) refs++;
    if (refs != n->nchild) return -1;
  } else {
    return -1;
  }
  uint8_t keys[256]; int32_t childs[256];
  int m = uk_ma_art_collect(t, x, keys, childs);
  if (m != n->nchild) return -1;
  uint64_t mask = depth ? (~0ULL << (64 - depth * 8)) : 0;
  size_t sub = 0;
  for (int i = 0; i < m; i++) {
    const uk_ma_art_node_t *c = &t->nodes[childs[i]];
    if ((c->key & mask) != (n->key & mask)) return -1;
    if (uk_ma_art_byte_at(c->key, depth) != keys[i]) return -1;
    if (uk_ma_art_validate_rec(t, childs[i], depth + 1, nodes,
                               entries) < 0)
      return -1;
    sub += c->sub;
  }
  if (n->sub != sub) return -1;
  return 0;
}
/* rc 0 valid (live node count reported), -1 invariant broken:
 * type class vs child count, sorted keys / index consistency,
 * representative prefix consistency, subtree counts, entry
 * count, used accounting and an acyclic free list. */
static inline int uk_ma_art_validate(const uk_ma_art_t *t,
                                     size_t *used) {
  size_t nodes = 0, entries = 0;
  if (t->root >= 0 &&
      uk_ma_art_validate_rec(t, t->root, 0, &nodes, &entries) < 0)
    return -1;
  if (nodes != t->used || entries != t->count) return -1;
  size_t hist[5];
  uk_ma_art_stats(t, hist);
  if (hist[0] + hist[1] + hist[2] + hist[3] + hist[4] != t->used)
    return -1;
  if (hist[0] != t->count) return -1;
  size_t free_n = 0;
  for (int32_t x = t->free_head; x >= 0; x = t->nodes[x].next_free) {
    if ((size_t)x >= t->cap) return -1;
    if (t->nodes[x].type != UK_MA_ART_FREE) return -1;
    if (++free_n > t->cap) return -1; /* cycle */
  }
  if (t->used + free_n != t->cap) return -1;
  if (used) *used = t->used;
  return 0;
}

/* ---- phase25: ART with path (prefix) compression ----
 * Phase24 ART kept a chain node per byte level, so sparse
 * full-width keys cost 17049 nodes at n=4905 against the
 * phase23 Patricia tree's 9809. This variant eliminates
 * single-child nodes: an internal node branches at one byte
 * depth (0..7) and records `skip`, the count of shared bytes
 * above the branch byte that are compressed away (the bytes
 * themselves live in the representative key, as in phase24).
 * A lone key is a bare leaf root; every internal node has at
 * least two children, so live nodes are bounded by 2n-1 like
 * Patricia while descent remains byte fanout (at most 8
 * internal nodes, typically far fewer). Insert splits a leaf
 * or a compressed prefix at the first differing byte (+2
 * nodes: new internal + new leaf), adds a leaf under an
 * existing branch byte (+1), or replaces in place (rc=1);
 * the exact need is known at the decision point before any
 * mutation, so a short pool refuses loudly (rc=-1) with the
 * tree untouched. Erase collapses a parent left with one
 * child, promoting that child and recomputing its skip.
 * Node typing Node4/16/48/256, caller pool, no malloc, and
 * the prefix_count/first/stats/validate faces keep the
 * phase24 shape. Clean-room from the public ART prefix
 * compression idea; no third-party code. Single-threaded,
 * key/value uint64. Not wired into the page cache / mmap /
 * guest hot paths. */
#define UK_MA_ARTC_LEAF 0
#define UK_MA_ARTC_NODE4 4
#define UK_MA_ARTC_NODE16 16
#define UK_MA_ARTC_NODE48 48
#define UK_MA_ARTC_NODE256 255
#define UK_MA_ARTC_FREE 253
typedef struct {
  uint8_t type;   /* LEAF / NODE4 / NODE16 / NODE48 / NODE256 */
  uint8_t depth;  /* branch byte 0..7 internal, 8 leaf */
  uint8_t skip;   /* compressed shared bytes above depth */
  uint8_t reserved;
  uint16_t nchild;
  int32_t next_free;
  uint32_t sub;   /* entries in this subtree */
  uint64_t key;   /* leaf key, or representative key internal */
  uint64_t val;   /* leaf value */
  union {
    struct { uint8_t keys[16]; int32_t child[16]; } small;
    struct { uint8_t index[256]; int32_t child[48]; } mid;
    struct { int32_t child[256]; } big;
  } u;
} uk_ma_artc_node_t;
typedef struct {
  uk_ma_artc_node_t *nodes;
  size_t cap;
  size_t used;
  size_t count;
  int32_t root;
  int32_t free_head;
} uk_ma_artc_t;
static inline void uk_ma_artc_init(uk_ma_artc_t *t,
                                   uk_ma_artc_node_t *pool,
                                   size_t cap) {
  t->nodes = pool; t->cap = cap; t->used = 0; t->count = 0;
  t->root = -1; t->free_head = cap ? 0 : -1;
  for (size_t i = 0; i < cap; i++) {
    pool[i].type = UK_MA_ARTC_FREE;
    pool[i].next_free = (i + 1 < cap) ? (int32_t)(i + 1) : -1;
  }
}
static inline int32_t uk_ma_artc_alloc(uk_ma_artc_t *t) {
  int32_t x = t->free_head;
  if (x < 0) return -1;
  t->free_head = t->nodes[x].next_free;
  t->used++;
  uk_ma_artc_node_t *n = &t->nodes[x];
  for (size_t i = 0; i < sizeof(n->u); i++)
    ((uint8_t *)&n->u)[i] = 0;
  n->type = UK_MA_ARTC_LEAF; n->depth = 8; n->skip = 8;
  n->reserved = 0; n->nchild = 0; n->next_free = -1;
  n->sub = 0; n->key = 0; n->val = 0;
  return x;
}
static inline void uk_ma_artc_free_node(uk_ma_artc_t *t, int32_t x) {
  t->nodes[x].type = UK_MA_ARTC_FREE;
  t->nodes[x].next_free = t->free_head;
  t->free_head = x;
  t->used--;
}
static inline int32_t uk_ma_artc_child(const uk_ma_artc_t *t,
                                       int32_t x, uint8_t b) {
  const uk_ma_artc_node_t *n = &t->nodes[x];
  if (n->type == UK_MA_ARTC_NODE4 || n->type == UK_MA_ARTC_NODE16) {
    for (int i = 0; i < n->nchild; i++)
      if (n->u.small.keys[i] == b) return n->u.small.child[i];
    return -1;
  }
  if (n->type == UK_MA_ARTC_NODE48) {
    uint8_t slot = n->u.mid.index[b];
    return slot == 0xFF ? -1 : n->u.mid.child[slot];
  }
  if (n->type == UK_MA_ARTC_NODE256) return n->u.big.child[b];
  return -1;
}
static inline int uk_ma_artc_collect(const uk_ma_artc_t *t, int32_t x,
                                     uint8_t *keys, int32_t *childs) {
  const uk_ma_artc_node_t *n = &t->nodes[x];
  int m = 0;
  if (n->type == UK_MA_ARTC_NODE4 || n->type == UK_MA_ARTC_NODE16) {
    for (int i = 0; i < n->nchild; i++) {
      keys[m] = n->u.small.keys[i];
      childs[m] = n->u.small.child[i];
      m++;
    }
    return m;
  }
  for (int b = 0; b < 256; b++) {
    int32_t c = uk_ma_artc_child(t, x, (uint8_t)b);
    if (c >= 0) { keys[m] = (uint8_t)b; childs[m] = c; m++; }
  }
  return m;
}
static inline void uk_ma_artc_rebuild(uk_ma_artc_t *t, int32_t x,
                                      int newtype, const uint8_t *keys,
                                      const int32_t *childs, int m) {
  uk_ma_artc_node_t *n = &t->nodes[x];
  for (size_t i = 0; i < sizeof(n->u); i++)
    ((uint8_t *)&n->u)[i] = 0;
  n->type = (uint8_t)newtype;
  n->nchild = (uint16_t)m;
  if (newtype == UK_MA_ARTC_NODE4 || newtype == UK_MA_ARTC_NODE16) {
    for (int i = 0; i < m; i++) {
      n->u.small.keys[i] = keys[i];
      n->u.small.child[i] = childs[i];
    }
    for (int i = m; i < 16; i++) n->u.small.child[i] = -1;
  } else if (newtype == UK_MA_ARTC_NODE48) {
    for (int b = 0; b < 256; b++) n->u.mid.index[b] = 0xFF;
    for (int i = 0; i < 48; i++) n->u.mid.child[i] = -1;
    for (int i = 0; i < m; i++) {
      n->u.mid.index[keys[i]] = (uint8_t)i;
      n->u.mid.child[i] = childs[i];
    }
  } else if (newtype == UK_MA_ARTC_NODE256) {
    for (int b = 0; b < 256; b++) n->u.big.child[b] = -1;
    for (int i = 0; i < m; i++) n->u.big.child[keys[i]] = childs[i];
  }
}
static inline void uk_ma_artc_convert(uk_ma_artc_t *t, int32_t x,
                                      int newtype) {
  uint8_t keys[256]; int32_t childs[256];
  int m = uk_ma_artc_collect(t, x, keys, childs);
  uk_ma_artc_rebuild(t, x, newtype, keys, childs, m);
}
static inline void uk_ma_artc_add_child(uk_ma_artc_t *t, int32_t x,
                                        uint8_t b, int32_t c) {
  uk_ma_artc_node_t *n = &t->nodes[x];
  if (n->nchild >= uk_ma_art_capacity(n->type))
    uk_ma_artc_convert(t, x, uk_ma_art_class_for(n->nchild + 1));
  n = &t->nodes[x];
  if (n->type == UK_MA_ARTC_NODE4 || n->type == UK_MA_ARTC_NODE16) {
    int i = n->nchild;
    while (i > 0 && n->u.small.keys[i - 1] > b) {
      n->u.small.keys[i] = n->u.small.keys[i - 1];
      n->u.small.child[i] = n->u.small.child[i - 1];
      i--;
    }
    n->u.small.keys[i] = b;
    n->u.small.child[i] = c;
  } else if (n->type == UK_MA_ARTC_NODE48) {
    int slot = 0;
    while (slot < 48 && n->u.mid.child[slot] >= 0) slot++;
    n->u.mid.index[b] = (uint8_t)slot;
    n->u.mid.child[slot] = c;
  } else {
    n->u.big.child[b] = c;
  }
  n->nchild++;
}
static inline void uk_ma_artc_remove_child(uk_ma_artc_t *t, int32_t x,
                                           uint8_t b) {
  uk_ma_artc_node_t *n = &t->nodes[x];
  if (n->type == UK_MA_ARTC_NODE4 || n->type == UK_MA_ARTC_NODE16) {
    for (int i = 0; i < n->nchild; i++) {
      if (n->u.small.keys[i] != b) continue;
      for (int j = i + 1; j < n->nchild; j++) {
        n->u.small.keys[j - 1] = n->u.small.keys[j];
        n->u.small.child[j - 1] = n->u.small.child[j];
      }
      n->u.small.child[n->nchild - 1] = -1;
      break;
    }
  } else if (n->type == UK_MA_ARTC_NODE48) {
    uint8_t slot = n->u.mid.index[b];
    if (slot != 0xFF) {
      n->u.mid.child[slot] = -1;
      n->u.mid.index[b] = 0xFF;
    }
  } else if (n->type == UK_MA_ARTC_NODE256) {
    n->u.big.child[b] = -1;
  }
  n->nchild--;
  if (n->nchild >= 2 &&
      uk_ma_art_class_for(n->nchild) != n->type)
    uk_ma_artc_convert(t, x, uk_ma_art_class_for(n->nchild));
}
/* Replace the child under existing branch byte b. */
static inline void uk_ma_artc_set_child(uk_ma_artc_t *t, int32_t x,
                                        uint8_t b, int32_t c) {
  uk_ma_artc_node_t *n = &t->nodes[x];
  if (n->type == UK_MA_ARTC_NODE4 || n->type == UK_MA_ARTC_NODE16) {
    for (int i = 0; i < n->nchild; i++)
      if (n->u.small.keys[i] == b) { n->u.small.child[i] = c; return; }
  } else if (n->type == UK_MA_ARTC_NODE48) {
    uint8_t slot = n->u.mid.index[b];
    if (slot != 0xFF) n->u.mid.child[slot] = c;
  } else if (n->type == UK_MA_ARTC_NODE256) {
    n->u.big.child[b] = c;
  }
}
static inline int32_t uk_ma_artc_new_leaf(uk_ma_artc_t *t,
                                          uint64_t key, uint64_t val,
                                          int parent_depth) {
  int32_t x = uk_ma_artc_alloc(t);
  uk_ma_artc_node_t *n = &t->nodes[x];
  n->type = UK_MA_ARTC_LEAF; n->depth = 8;
  n->skip = (uint8_t)(8 - parent_depth - 1);
  n->sub = 1; n->key = key; n->val = val;
  return x;
}
static inline int uk_ma_artc_first_diff(uint64_t a, uint64_t b) {
  for (int d = 0; d < 8; d++)
    if (uk_ma_art_byte_at(a, d) != uk_ma_art_byte_at(b, d)) return d;
  return 8;
}
/* rc 0 inserted, 1 replaced in place, -1 pool too small for
 * the exact need (1 leaf, or 2 for a split; tree untouched). */
static inline int uk_ma_artc_insert(uk_ma_artc_t *t, uint64_t key,
                                    uint64_t val) {
  if (t->root < 0) {
    if (t->cap - t->used < 1) return -1;
    t->root = uk_ma_artc_new_leaf(t, key, val, -1);
    t->count = 1;
    return 0;
  }
  int32_t stack[8]; uint8_t sbyte[8]; int sp = 0;
  int32_t x = t->root;
  int parent_depth = -1;
  for (;;) {
    uk_ma_artc_node_t *n = &t->nodes[x];
    if (n->type == UK_MA_ARTC_LEAF) {
      if (n->key == key) { n->val = val; return 1; }
      if (t->cap - t->used < 2) return -1;
      int p = uk_ma_artc_first_diff(n->key, key);
      int32_t leaf = uk_ma_artc_new_leaf(t, key, val, p);
      int32_t in = uk_ma_artc_alloc(t);
      uk_ma_artc_node_t *m = &t->nodes[in];
      m->type = UK_MA_ARTC_NODE4; m->depth = (uint8_t)p;
      m->skip = (uint8_t)(p - parent_depth - 1);
      m->sub = 2; m->key = key;
      for (int i = 0; i < 16; i++) m->u.small.child[i] = -1;
      t->nodes[x].skip = (uint8_t)(8 - p - 1);
      uk_ma_artc_add_child(t, in, uk_ma_art_byte_at(t->nodes[x].key, p), x);
      uk_ma_artc_add_child(t, in, uk_ma_art_byte_at(key, p), leaf);
      if (sp == 0) t->root = in;
      else uk_ma_artc_set_child(t, stack[sp - 1], sbyte[sp - 1], in);
      for (int i = 0; i < sp; i++) t->nodes[stack[i]].sub++;
      t->count++;
      return 0;
    }
    /* Compressed prefix above the branch byte must match. */
    int split = -1;
    for (int d = n->depth - n->skip; d < n->depth; d++) {
      if (uk_ma_art_byte_at(n->key, d) != uk_ma_art_byte_at(key, d)) {
        split = d;
        break;
      }
    }
    if (split >= 0) {
      if (t->cap - t->used < 2) return -1;
      uint32_t old_sub = n->sub;
      uint64_t old_key = n->key;
      int old_depth = n->depth;
      int32_t leaf = uk_ma_artc_new_leaf(t, key, val, split);
      int32_t in = uk_ma_artc_alloc(t);
      uk_ma_artc_node_t *m = &t->nodes[in];
      m->type = UK_MA_ARTC_NODE4; m->depth = (uint8_t)split;
      m->skip = (uint8_t)(split - parent_depth - 1);
      m->sub = old_sub + 1; m->key = key;
      for (int i = 0; i < 16; i++) m->u.small.child[i] = -1;
      t->nodes[x].skip = (uint8_t)(old_depth - split - 1);
      uk_ma_artc_add_child(t, in, uk_ma_art_byte_at(old_key, split), x);
      uk_ma_artc_add_child(t, in, uk_ma_art_byte_at(key, split), leaf);
      if (sp == 0) t->root = in;
      else uk_ma_artc_set_child(t, stack[sp - 1], sbyte[sp - 1], in);
      for (int i = 0; i < sp; i++) t->nodes[stack[i]].sub++;
      t->count++;
      return 0;
    }
    uint8_t b = uk_ma_art_byte_at(key, n->depth);
    int32_t c = uk_ma_artc_child(t, x, b);
    if (c < 0) {
      if (t->cap - t->used < 1) return -1;
      int32_t leaf = uk_ma_artc_new_leaf(t, key, val, n->depth);
      uk_ma_artc_add_child(t, x, b, leaf);
      t->nodes[x].sub++;
      for (int i = 0; i < sp; i++) t->nodes[stack[i]].sub++;
      t->count++;
      return 0;
    }
    stack[sp] = x; sbyte[sp] = b; sp++;
    parent_depth = n->depth;
    x = c;
  }
}
/* rc 0 erased, -1 absent (tree untouched). A parent left
 * with one child collapses into that child. */
static inline int uk_ma_artc_erase(uk_ma_artc_t *t, uint64_t key) {
  if (t->root < 0) return -1;
  int32_t stack[8]; uint8_t sbyte[8]; int sp = 0;
  int32_t x = t->root;
  for (;;) {
    uk_ma_artc_node_t *n = &t->nodes[x];
    if (n->type == UK_MA_ARTC_LEAF) {
      if (n->key != key) return -1;
      if (sp == 0) {
        uk_ma_artc_free_node(t, x);
        t->root = -1; t->count = 0;
        return 0;
      }
      int32_t parent = stack[sp - 1];
      for (int i = 0; i < sp; i++) t->nodes[stack[i]].sub--;
      uk_ma_artc_remove_child(t, parent, sbyte[sp - 1]);
      uk_ma_artc_free_node(t, x);
      t->count--;
      if (t->nodes[parent].nchild == 1) {
        uint8_t keys[256]; int32_t childs[256];
        uk_ma_artc_collect(t, parent, keys, childs);
        int32_t sole = childs[0];
        int gp_depth = sp >= 2 ? t->nodes[stack[sp - 2]].depth : -1;
        t->nodes[sole].skip =
            (uint8_t)(t->nodes[sole].depth - gp_depth - 1);
        if (sp == 1) t->root = sole;
        else uk_ma_artc_set_child(t, stack[sp - 2], sbyte[sp - 2],
                                  sole);
        uk_ma_artc_free_node(t, parent);
      }
      return 0;
    }
    for (int d = n->depth - n->skip; d < n->depth; d++)
      if (uk_ma_art_byte_at(n->key, d) != uk_ma_art_byte_at(key, d))
        return -1;
    uint8_t b = uk_ma_art_byte_at(key, n->depth);
    int32_t c = uk_ma_artc_child(t, x, b);
    if (c < 0) return -1;
    stack[sp] = x; sbyte[sp] = b; sp++;
    x = c;
  }
}
/* rc 0 found, -1 absent; steps counts internal nodes visited. */
static inline int uk_ma_artc_find_steps(const uk_ma_artc_t *t,
                                        uint64_t key, uint64_t *val,
                                        int *steps) {
  int visited = 0;
  int32_t x = t->root;
  while (x >= 0) {
    const uk_ma_artc_node_t *n = &t->nodes[x];
    if (n->type == UK_MA_ARTC_LEAF) {
      if (steps) *steps = visited;
      if (n->key != key) return -1;
      if (val) *val = n->val;
      return 0;
    }
    visited++;
    for (int d = n->depth - n->skip; d < n->depth; d++) {
      if (uk_ma_art_byte_at(n->key, d) != uk_ma_art_byte_at(key, d)) {
        if (steps) *steps = visited;
        return -1;
      }
    }
    x = uk_ma_artc_child(t, x, uk_ma_art_byte_at(key, n->depth));
  }
  if (steps) *steps = visited;
  return -1;
}
static inline int uk_ma_artc_find(const uk_ma_artc_t *t, uint64_t key,
                                  uint64_t *val) {
  return uk_ma_artc_find_steps(t, key, val, (int *)0);
}
static inline size_t uk_ma_artc_prefix_rec(const uk_ma_artc_t *t,
                                           int32_t x, uint64_t prefix,
                                           int bits) {
  const uk_ma_artc_node_t *n = &t->nodes[x];
  if (n->type == UK_MA_ARTC_LEAF)
    return uk_ma_art_prefix_match(n->key, prefix, bits) ? 1 : 0;
  if (bits <= n->depth * 8)
    return uk_ma_art_prefix_match(n->key, prefix, bits) ? n->sub : 0;
  uint8_t keys[256]; int32_t childs[256];
  int m = uk_ma_artc_collect(t, x, keys, childs);
  size_t total = 0;
  for (int i = 0; i < m; i++)
    total += uk_ma_artc_prefix_rec(t, childs[i], prefix, bits);
  return total;
}
static inline int uk_ma_artc_prefix_count(const uk_ma_artc_t *t,
                                          uint64_t prefix, int bits,
                                          size_t *out) {
  if (bits < 0 || bits > 64) return -1;
  *out = t->root < 0 ? 0
                     : uk_ma_artc_prefix_rec(t, t->root, prefix, bits);
  return 0;
}
static inline int uk_ma_artc_first_rec(const uk_ma_artc_t *t, int32_t x,
                                       uint64_t prefix, int bits,
                                       uint64_t *key, uint64_t *val) {
  const uk_ma_artc_node_t *n = &t->nodes[x];
  if (n->type == UK_MA_ARTC_LEAF) {
    if (!uk_ma_art_prefix_match(n->key, prefix, bits)) return -1;
    if (key) *key = n->key;
    if (val) *val = n->val;
    return 0;
  }
  if (bits <= n->depth * 8 &&
      !uk_ma_art_prefix_match(n->key, prefix, bits))
    return -1;
  uint8_t keys[256]; int32_t childs[256];
  int m = uk_ma_artc_collect(t, x, keys, childs);
  for (int i = 0; i < m; i++)
    if (uk_ma_artc_first_rec(t, childs[i], prefix, bits, key, val) == 0)
      return 0;
  return -1;
}
static inline int uk_ma_artc_first(const uk_ma_artc_t *t,
                                   uint64_t prefix, int bits,
                                   uint64_t *key, uint64_t *val) {
  if (bits < 0 || bits > 64 || t->root < 0) return -1;
  return uk_ma_artc_first_rec(t, t->root, prefix, bits, key, val);
}
static inline void uk_ma_artc_stats(const uk_ma_artc_t *t,
                                    size_t hist[5]) {
  for (int i = 0; i < 5; i++) hist[i] = 0;
  for (size_t i = 0; i < t->cap; i++) {
    switch (t->nodes[i].type) {
      case UK_MA_ARTC_LEAF: hist[0]++; break;
      case UK_MA_ARTC_NODE4: hist[1]++; break;
      case UK_MA_ARTC_NODE16: hist[2]++; break;
      case UK_MA_ARTC_NODE48: hist[3]++; break;
      case UK_MA_ARTC_NODE256: hist[4]++; break;
      default: break;
    }
  }
}
static inline int uk_ma_artc_validate_rec(const uk_ma_artc_t *t,
                                          int32_t x, int parent_depth,
                                          size_t *nodes,
                                          size_t *entries) {
  if (x < 0 || (size_t)x >= t->cap) return -1;
  const uk_ma_artc_node_t *n = &t->nodes[x];
  if (n->depth <= parent_depth) return -1;
  if (n->skip != n->depth - parent_depth - 1) return -1;
  *nodes += 1;
  if (n->type == UK_MA_ARTC_LEAF) {
    if (n->depth != 8 || n->nchild != 0 || n->sub != 1) return -1;
    *entries += 1;
    return 0;
  }
  if (n->depth > 7 || n->nchild < 2 ||
      n->nchild > uk_ma_art_capacity(n->type) ||
      uk_ma_art_class_for(n->nchild) != n->type)
    return -1;
  if (n->type == UK_MA_ARTC_NODE4 || n->type == UK_MA_ARTC_NODE16) {
    for (int i = 1; i < n->nchild; i++)
      if (n->u.small.keys[i - 1] >= n->u.small.keys[i]) return -1;
  } else if (n->type == UK_MA_ARTC_NODE48) {
    int seen[48] = {0};
    int refs = 0;
    for (int b = 0; b < 256; b++) {
      uint8_t slot = n->u.mid.index[b];
      if (slot == 0xFF) continue;
      if (slot >= 48 || seen[slot] || n->u.mid.child[slot] < 0)
        return -1;
      seen[slot] = 1;
      refs++;
    }
    if (refs != n->nchild) return -1;
    for (int i = 0; i < 48; i++)
      if (!seen[i] && n->u.mid.child[i] >= 0) return -1;
  } else if (n->type == UK_MA_ARTC_NODE256) {
    int refs = 0;
    for (int b = 0; b < 256; b++)
      if (n->u.big.child[b] >= 0) refs++;
    if (refs != n->nchild) return -1;
  } else {
    return -1;
  }
  uint8_t keys[256]; int32_t childs[256];
  int m = uk_ma_artc_collect(t, x, keys, childs);
  if (m != n->nchild) return -1;
  uint64_t mask = n->depth ? (~0ULL << (64 - n->depth * 8)) : 0;
  size_t sub = 0;
  for (int i = 0; i < m; i++) {
    const uk_ma_artc_node_t *c = &t->nodes[childs[i]];
    if ((c->key & mask) != (n->key & mask)) return -1;
    if (uk_ma_art_byte_at(c->key, n->depth) != keys[i]) return -1;
    if (uk_ma_artc_validate_rec(t, childs[i], n->depth, nodes,
                                entries) < 0)
      return -1;
    sub += c->sub;
  }
  if (n->sub != sub) return -1;
  return 0;
}
/* rc 0 valid: skip accounting, >=2-child internals, type
 * class, representative prefixes, subtree counts, entry
 * count, used accounting and an acyclic free list. */
static inline int uk_ma_artc_validate(const uk_ma_artc_t *t,
                                      size_t *used) {
  size_t nodes = 0, entries = 0;
  if (t->root >= 0 &&
      uk_ma_artc_validate_rec(t, t->root, -1, &nodes, &entries) < 0)
    return -1;
  if (nodes != t->used || entries != t->count) return -1;
  if (t->count && t->used > 2 * t->count - 1) return -1;
  size_t hist[5];
  uk_ma_artc_stats(t, hist);
  if (hist[0] + hist[1] + hist[2] + hist[3] + hist[4] != t->used)
    return -1;
  if (hist[0] != t->count) return -1;
  size_t free_n = 0;
  for (int32_t x = t->free_head; x >= 0; x = t->nodes[x].next_free) {
    if ((size_t)x >= t->cap) return -1;
    if (t->nodes[x].type != UK_MA_ARTC_FREE) return -1;
    if (++free_n > t->cap) return -1; /* cycle */
  }
  if (t->used + free_n != t->cap) return -1;
  if (used) *used = t->used;
  return 0;
}

/* ---- phase26: ART byte account (typed vs uniform pool) ----
 * Phase25 won the node account (5205 compressed ART vs 9809
 * Patricia vs 17049 uncompressed ART at n=4905) but every ART
 * node carries the Node256 union, so a uniform pool pays the
 * full node size for leaves and Node4s alike. This section is
 * accounting only -- no typed pool is wired into insert/erase
 * and no hot path is touched. A typed node is the fixed header
 * (everything before the union, key/val included) plus only
 * its class payload: leaf header alone, Node4/16 the small
 * payload, Node48 the mid payload, Node256 the big payload
 * (== the uniform node). Sizes are derived from offsetof /
 * sizeof so the account follows the actual layout. The
 * planner turns a forecast class histogram plus a spare
 * percent into per-class slot counts and byte totals, for
 * sizing a future typed pool; the bounds give the worst-case
 * typed bytes for n entries (n leaves + at most n-1 internal
 * nodes at full size) and a cap on big (Node48+Node256)
 * internal nodes (each has >= 17 children and total child
 * edges are at most 2n-2). Patricia's account is its exact
 * used * node size. Single-threaded, no allocation. */
typedef struct {
  size_t hist[5]; /* leaf / Node4 / Node16 / Node48 / Node256 */
  size_t used;
  size_t count;
  size_t uniform_bytes; /* used * sizeof(node) */
  size_t typed_bytes;   /* sum over classes of hist * typed */
  size_t leaf_bytes;
  size_t small_bytes; /* Node4 + Node16 */
  size_t mid_bytes;   /* Node48 */
  size_t big_bytes;   /* Node256 */
} uk_ma_artc_bytes_t;
typedef uk_ma_artc_bytes_t uk_ma_art_bytes_t;

static inline size_t uk_ma_pat_node_bytes(void) {
  return sizeof(uk_ma_pat_node_t);
}
/* Typed size of one ART/ARTC node class; 0 for FREE/unknown.
 * The art and artc node layouts share header and union shape,
 * so one table serves both accounts. */
static inline size_t uk_ma_artc_typed_node_bytes(int type) {
  size_t hdr = offsetof(uk_ma_artc_node_t, u);
  if (type == UK_MA_ARTC_LEAF) return hdr;
  if (type == UK_MA_ARTC_NODE4 || type == UK_MA_ARTC_NODE16)
    return hdr + sizeof(((uk_ma_artc_node_t *)0)->u.small);
  if (type == UK_MA_ARTC_NODE48)
    return hdr + sizeof(((uk_ma_artc_node_t *)0)->u.mid);
  if (type == UK_MA_ARTC_NODE256)
    return hdr + sizeof(((uk_ma_artc_node_t *)0)->u.big);
  return 0;
}
static inline int uk_ma_artc_bytes_fill(const size_t hist[5],
                                        size_t used, size_t count,
                                        uk_ma_artc_bytes_t *out) {
  if (!hist || !out) return -1;
  for (int i = 0; i < 5; i++) out->hist[i] = hist[i];
  out->used = used;
  out->count = count;
  out->uniform_bytes = used * sizeof(uk_ma_artc_node_t);
  out->leaf_bytes = hist[0] *
    uk_ma_artc_typed_node_bytes(UK_MA_ARTC_LEAF);
  out->small_bytes = (hist[1] + hist[2]) *
    uk_ma_artc_typed_node_bytes(UK_MA_ARTC_NODE4);
  out->mid_bytes = hist[3] *
    uk_ma_artc_typed_node_bytes(UK_MA_ARTC_NODE48);
  out->big_bytes = hist[4] *
    uk_ma_artc_typed_node_bytes(UK_MA_ARTC_NODE256);
  out->typed_bytes = out->leaf_bytes + out->small_bytes +
                     out->mid_bytes + out->big_bytes;
  return 0;
}
static inline int uk_ma_artc_byte_account(const uk_ma_artc_t *t,
                                          uk_ma_artc_bytes_t *out) {
  if (!t || !out) return -1;
  size_t hist[5];
  uk_ma_artc_stats(t, hist);
  return uk_ma_artc_bytes_fill(hist, t->used, t->count, out);
}
static inline int uk_ma_art_byte_account(const uk_ma_art_t *t,
                                         uk_ma_art_bytes_t *out) {
  if (!t || !out) return -1;
  size_t hist[5];
  uk_ma_art_stats(t, hist);
  return uk_ma_artc_bytes_fill(hist, t->used, t->count, out);
}
static inline int uk_ma_pat_byte_account(const uk_ma_pat_t *t,
                                         size_t *bytes,
                                         size_t *used) {
  if (!t || !bytes || !used) return -1;
  *used = t->used;
  *bytes = t->used * sizeof(uk_ma_pat_node_t);
  return 0;
}
/* Size a typed pool from a forecast histogram: each class
 * gets ceil(hist * (100 + spare_pct) / 100) slots. spare_pct
 * is capped at 1000 (11x) so the multiplication stays far
 * from overflow for any realistic histogram. Reports typed
 * bytes and the uniform-pool bytes for the same slot total. */
static inline int uk_ma_artc_typed_pool_plan(const size_t hist[5],
                                             unsigned spare_pct,
                                             size_t slots[5],
                                             size_t *typed_bytes,
                                             size_t *uniform_bytes) {
  if (!hist || !slots || !typed_bytes || !uniform_bytes)
    return -1;
  if (spare_pct > 1000) return -1;
  static const int types[5] = {UK_MA_ARTC_LEAF, UK_MA_ARTC_NODE4,
                               UK_MA_ARTC_NODE16, UK_MA_ARTC_NODE48,
                               UK_MA_ARTC_NODE256};
  size_t total_slots = 0, total_bytes = 0;
  for (int i = 0; i < 5; i++) {
    size_t s = (hist[i] * (100 + spare_pct) + 99) / 100;
    slots[i] = s;
    total_slots += s;
    total_bytes += s * uk_ma_artc_typed_node_bytes(types[i]);
  }
  *typed_bytes = total_bytes;
  *uniform_bytes = total_slots * sizeof(uk_ma_artc_node_t);
  return 0;
}
/* Worst-case typed bytes for n entries: n leaf headers plus
 * at most n-1 internal nodes, each charged at full Node256
 * size. 0 entries cost 0; a lone entry is a bare leaf. */
static inline size_t uk_ma_artc_typed_byte_bound(size_t n) {
  if (!n) return 0;
  return n * uk_ma_artc_typed_node_bytes(UK_MA_ARTC_LEAF) +
         (n - 1) * uk_ma_artc_typed_node_bytes(UK_MA_ARTC_NODE256);
}
/* Cap on Node48+Node256 internal nodes for n entries: each
 * big node has at least 17 children and the tree has at most
 * 2n-2 child edges (used <= 2n-1 nodes), so big <= (2n-2)/17
 * for n >= 2, else 0. */
static inline size_t uk_ma_artc_big_node_bound(size_t n) {
  if (n < 2) return 0;
  return (2 * n - 2) / 17;
}

/* ---- phase27: soft-float rounding / exception flags ----
 * Exact rounding kernel reconciled with the A64 interpreter
 * FPCR/FPSR face (src/uk_arm64.c): RMode encoding 00 RN /
 * 01 RP / 10 RM / 11 RZ (4 = internal round-to-odd, as used
 * by FCVTXN; FPCR never yields it), FPSR flag bit positions
 * IOC=0 DZC=1 OFC=2 UFC=3 IXC=4 IDC=7, FPCR DN=25 FZ=24
 * RMode=23:22 FZ16=19 NEP=2 AH=1 FIZ=0. Tininess is judged
 * before rounding, overflow raises OFC+IXC with the result
 * picked by RMode/sign, FTZ output flush raises UFC only,
 * input flush raises IDC only for single/double. Exact value
 * is sign * (m + frac) * 2^e with m normalised (top bit set)
 * and sticky marking 0 < frac < 1; m == 0 requires !sticky.
 * Reconciliation/account only: not wired into the interpreter
 * or any guest hot path. */
#define UK_MA_SF_RN 0u
#define UK_MA_SF_RP 1u
#define UK_MA_SF_RM 2u
#define UK_MA_SF_RZ 3u
#define UK_MA_SF_RODD 4u
#define UK_MA_SF_IOC (1u << 0)
#define UK_MA_SF_DZC (1u << 1)
#define UK_MA_SF_OFC (1u << 2)
#define UK_MA_SF_UFC (1u << 3)
#define UK_MA_SF_IXC (1u << 4)
#define UK_MA_SF_IDC (1u << 7)
#define UK_MA_SF_KIND_ZERO 0
#define UK_MA_SF_KIND_SUBNORMAL 1
#define UK_MA_SF_KIND_NORMAL 2
#define UK_MA_SF_KIND_INF 3
#define UK_MA_SF_KIND_NAN 4
typedef struct {
  unsigned rmode;
  int dn, fz, fz16, ah, fiz, nep;
} uk_ma_sf_env_t;
static inline int uk_ma_sf_fmt(unsigned esz, unsigned *p,
                               int *bias) {
  if (esz == 16) { *p = 11; *bias = 15; }
  else if (esz == 32) { *p = 24; *bias = 127; }
  else if (esz == 64) { *p = 53; *bias = 1023; }
  else return -1;
  return 0;
}
static inline int uk_ma_sf_env_from_fpcr(uint32_t fpcr,
                                         uk_ma_sf_env_t *env) {
  if (!env) return -1;
  env->rmode = (fpcr >> 22) & 3u;
  env->dn = !!(fpcr & (1u << 25));
  env->fz = !!(fpcr & (1u << 24));
  env->fz16 = !!(fpcr & (1u << 19));
  env->nep = !!(fpcr & (1u << 2));
  env->ah = !!(fpcr & (1u << 1));
  env->fiz = !!(fpcr & (1u << 0));
  return 0;
}
/* FPSR cumulative flags only ever set; unknown flag bits are
 * dropped rather than leaked into the register image. */
static inline uint32_t uk_ma_sf_fpsr_accumulate(uint32_t fpsr,
                                                unsigned flags) {
  return fpsr | (flags & (UK_MA_SF_IOC | UK_MA_SF_DZC |
                          UK_MA_SF_OFC | UK_MA_SF_UFC |
                          UK_MA_SF_IXC | UK_MA_SF_IDC));
}
static inline int uk_ma_sf_classify(unsigned esz, uint64_t bits,
                                    int *sign, int *snan) {
  unsigned p; int bias;
  if (uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  uint64_t frac_mask = (1ULL << (p - 1)) - 1;
  unsigned expf = (unsigned)((bits >> (p - 1)) &
                             ((1ULL << (esz - p)) - 1));
  uint64_t frac = bits & frac_mask;
  if (sign) *sign = !!(bits >> (esz - 1));
  if (snan) *snan = 0;
  if (expf == (unsigned)(2 * bias + 1)) {
    if (!frac) return UK_MA_SF_KIND_INF;
    if (snan) *snan = !(frac >> (p - 2));
    return UK_MA_SF_KIND_NAN;
  }
  if (expf) return UK_MA_SF_KIND_NORMAL;
  return frac ? UK_MA_SF_KIND_SUBNORMAL : UK_MA_SF_KIND_ZERO;
}
static inline uint64_t uk_ma_sf_default_nan(unsigned esz, int ah) {
  unsigned p; int bias;
  if (uk_ma_sf_fmt(esz, &p, &bias)) return 0;
  uint64_t v = ((uint64_t)(2 * bias + 1) << (p - 1)) |
               (1ULL << (p - 2));
  if (ah) v |= 1ULL << (esz - 1); /* FEAT_AFP: sign = 1 */
  return v;
}
/* NaN result face: DN forces the default NaN, otherwise an
 * sNaN is quieted preserving sign/payload (IOC is the
 * caller's to raise). Non-NaN input is refused loudly. */
static inline int uk_ma_sf_nan_result(unsigned esz, uint64_t bits,
                                      int dn, int ah,
                                      uint64_t *out) {
  unsigned p; int bias;
  if (!out || uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (uk_ma_sf_classify(esz, bits, NULL, NULL) !=
      UK_MA_SF_KIND_NAN)
    return -1;
  *out = dn ? uk_ma_sf_default_nan(esz, ah)
            : bits | (1ULL << (p - 2));
  return 0;
}
/* Input flush face: FZ flushes single/double subnormals and
 * raises IDC; FZ16 flushes half subnormals silently. With
 * AH=1, FZ no longer flushes inputs -- FIZ does, silently. */
static inline int uk_ma_sf_input_flush(unsigned esz, uint64_t bits,
                                       uint32_t fpcr,
                                       uint64_t *out,
                                       unsigned *flags) {
  uk_ma_sf_env_t env;
  if (!out || !flags || uk_ma_sf_env_from_fpcr(fpcr, &env))
    return -1;
  int kind = uk_ma_sf_classify(esz, bits, NULL, NULL);
  if (kind < 0) return -1;
  *out = bits;
  *flags = 0;
  if (kind != UK_MA_SF_KIND_SUBNORMAL) return 0;
  int flush = 0, idc = 0;
  if (esz == 16) flush = env.fz16;
  else if (env.ah) flush = env.fiz;
  else { flush = env.fz; idc = env.fz; }
  if (flush) {
    *out = bits & (1ULL << (esz - 1)); /* signed zero */
    if (idc) *flags = UK_MA_SF_IDC;
  }
  return 0;
}
/* Round the exact value to the target format. fz flushes a
 * subnormal result to signed zero raising UFC only (no IXC,
 * even when inexact), matching the interpreter FTZ face. */
static inline int uk_ma_sf_round(unsigned esz, int sign,
                                 uint64_t m, int e, int sticky,
                                 unsigned rmode, int fz,
                                 uint64_t *out, unsigned *flags) {
  unsigned p; int bias;
  if (!out || !flags || uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (rmode > UK_MA_SF_RODD) return -1;
  if (m && !(m >> 63)) return -1;      /* m must be normalised */
  if (!m && sticky) return -1;
  sign = !!sign;
  uint64_t sb = (uint64_t)sign << (esz - 1);
  *flags = 0;
  if (!m) { *out = sb; return 0; }
  int emin = 1 - bias, emax = bias;
  int E = e + 63;                      /* leading-bit exponent */
  int Et = E < emin ? emin : E;        /* target exponent */
  int shift = (int)(64 - p) + (Et - E);
  uint64_t kept;
  int cmp_half; /* -1 below half, 0 tie, 1 above half */
  int inexact;
  if (shift >= 65) {
    kept = 0; cmp_half = -1; inexact = 1;
  } else if (shift == 64) {
    kept = 0; inexact = 1;
    cmp_half = m > (1ULL << 63) ? 1
               : m == (1ULL << 63) ? (sticky ? 1 : 0) : -1;
  } else {
    kept = m >> shift;
    uint64_t rem = m & ((1ULL << shift) - 1);
    uint64_t half = 1ULL << (shift - 1);
    inexact = rem != 0 || sticky;
    cmp_half = rem > half ? 1
               : rem == half ? (sticky ? 1 : 0) : -1;
  }
  int inc = 0;
  if (rmode == UK_MA_SF_RN)
    inc = cmp_half > 0 || (cmp_half == 0 && (kept & 1ULL));
  else if (rmode == UK_MA_SF_RP) inc = !sign && inexact;
  else if (rmode == UK_MA_SF_RM) inc = sign && inexact;
  else if (rmode == UK_MA_SF_RODD) inc = inexact && !(kept & 1ULL);
  if (inc) {
    kept++;
    if (kept == (1ULL << p)) { kept >>= 1; Et++; }
  }
  if (Et > emax) {
    uint64_t inf = sb | ((uint64_t)(2 * bias + 1) << (p - 1));
    uint64_t maxf = sb | ((uint64_t)(2 * bias) << (p - 1)) |
                    ((1ULL << (p - 1)) - 1);
    /* phase34: RODD (FCVTXN) overflow gives the largest
     * finite, matching the interpreter face; it gave Inf
     * before, which the phase30 gate had pinned. */
    if (rmode == UK_MA_SF_RZ || rmode == UK_MA_SF_RODD)
      *out = maxf;
    else if (rmode == UK_MA_SF_RP) *out = sign ? maxf : inf;
    else if (rmode == UK_MA_SF_RM) *out = sign ? inf : maxf;
    else *out = inf;
    *flags = UK_MA_SF_OFC | UK_MA_SF_IXC;
    return 0;
  }
  if (fz && kept < (1ULL << (p - 1))) {
    *out = sb;
    *flags = UK_MA_SF_UFC;
    return 0;
  }
  if (kept >= (1ULL << (p - 1)))
    *out = sb | ((uint64_t)(Et + bias) << (p - 1)) |
           (kept - (1ULL << (p - 1)));
  else
    *out = sb | kept;
  if (inexact) {
    *flags |= UK_MA_SF_IXC;
    if (E < emin) *flags |= UK_MA_SF_UFC; /* tininess pre-round */
  }
  return 0;
}

/* ---- phase28: soft-float div/sqrt construction + FCVT int ----
 * Exact quotient/root construction feeding the phase27 rounding
 * kernel, plus FP->integer conversion saturation, reconciled
 * with the A64 interpreter face (FDIV/FSQRT/FCVT: 0/0, inf/inf
 * and sqrt(negative) raise IOC with the default NaN, finite/0
 * raises DZC, sNaN raises IOC and is quieted unless DN, FCVT
 * NaN gives 0 + IOC, saturation gives IOC, inexact gives IXC).
 * Input flush (FZ/FZ16, AH+FIZ) and output flush follow the
 * phase27 faces. No __int128 dependency: 128-bit intermediates
 * are hi/lo pairs with restoring division / bit-wise isqrt.
 * Reconciliation/account only: not wired into the interpreter
 * FP core or any guest hot path. */
/* Unpack a finite operand to sign * m * 2^e with m normalised
 * (top bit set); zero gives m = 0, e = 0. Returns the kind
 * (UK_MA_SF_KIND_*), or -1 on a bad format. Inf/NaN give
 * m = 0, e = 0 and only the kind/sign are meaningful. */
static inline int uk_ma_sf_unpack(unsigned esz, uint64_t bits,
                                  int *sign, uint64_t *m,
                                  int *e) {
  unsigned p; int bias;
  if (uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  int kind = uk_ma_sf_classify(esz, bits, sign, NULL);
  if (m) *m = 0;
  if (e) *e = 0;
  if (kind == UK_MA_SF_KIND_NORMAL) {
    uint64_t sig = (1ULL << (p - 1)) |
                   (bits & ((1ULL << (p - 1)) - 1));
    unsigned expf = (unsigned)((bits >> (p - 1)) &
                               ((1ULL << (esz - p)) - 1));
    if (m) *m = sig << (64 - p);
    if (e) *e = (int)expf - bias - 63;
  } else if (kind == UK_MA_SF_KIND_SUBNORMAL) {
    uint64_t frac = bits & ((1ULL << (p - 1)) - 1);
    int lz = uk_ma_clz64(frac);
    if (m) *m = frac << lz;
    if (e) *e = 1 - bias - (int)(p - 1) - lz;
  }
  return kind;
}
static inline void uk_ma_sf_mul128(uint64_t a, uint64_t b,
                                   uint64_t *hi, uint64_t *lo) {
  uint64_t a0 = a & 0xffffffffULL, a1 = a >> 32;
  uint64_t b0 = b & 0xffffffffULL, b1 = b >> 32;
  uint64_t w0 = a0 * b0, w1 = a0 * b1, w2 = a1 * b0, w3 = a1 * b1;
  uint64_t mid = (w0 >> 32) + (w1 & 0xffffffffULL) +
                 (w2 & 0xffffffffULL);
  *lo = (mid << 32) | (w0 & 0xffffffffULL);
  *hi = w3 + (w1 >> 32) + (w2 >> 32) + (mid >> 32);
}
/* Restoring 128/64 division; caller guarantees q fits 64 bits
 * (hi < d). Returns q, *rem = remainder. */
static inline uint64_t uk_ma_sf_div128_64(uint64_t hi, uint64_t lo,
                                          uint64_t d,
                                          uint64_t *rem) {
  uint64_t q = 0, r = 0;
  int rhi = 0;
  for (int i = 127; i >= 0; i--) {
    int bit = i >= 64 ? (int)((hi >> (i - 64)) & 1ULL)
                      : (int)((lo >> i) & 1ULL);
    rhi = (int)(r >> 63);
    r = (r << 1) | (uint64_t)bit;
    if (rhi || r >= d) {
      r -= d; /* wraps correctly when rhi: 2^64 + r - d < d */
      if (i < 64) q |= 1ULL << i;
    }
  }
  if (rem) *rem = r;
  return q;
}
/* floor(sqrt(hi:lo)) for a radicand below 2^128 whose root
 * fits 64 bits; *sticky = root^2 != radicand. */
static inline uint64_t uk_ma_sf_isqrt128(uint64_t hi, uint64_t lo,
                                         int *sticky) {
  uint64_t r = 0;
  for (int i = 63; i >= 0; i--) {
    uint64_t t = r | (1ULL << i), th, tl;
    uk_ma_sf_mul128(t, t, &th, &tl);
    if (th < hi || (th == hi && tl <= lo)) r = t;
  }
  uint64_t th, tl;
  uk_ma_sf_mul128(r, r, &th, &tl);
  if (sticky) *sticky = th != hi || tl != lo;
  return r;
}
static inline int uk_ma_sf_out_fz(unsigned esz,
                                  const uk_ma_sf_env_t *env) {
  return esz == 16 ? env->fz16 : env->fz;
}
/* FDIV face: exact quotient (normalised 64-bit mantissa +
 * sticky) rounded by uk_ma_sf_round. NaN propagation takes
 * the first NaN operand (quieted, or default NaN under DN);
 * invalid operations give the default NaN. */
static inline int uk_ma_sf_div(unsigned esz, uint64_t a, uint64_t b,
                               uint32_t fpcr, uint64_t *out,
                               unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!out || !flags || uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  int sa = 0, sb = 0, sna = 0, snb = 0;
  int ka = uk_ma_sf_classify(esz, a, &sa, &sna);
  int kb = uk_ma_sf_classify(esz, b, &sb, &snb);
  *flags = 0;
  if (ka == UK_MA_SF_KIND_NAN || kb == UK_MA_SF_KIND_NAN) {
    if (sna || snb) *flags |= UK_MA_SF_IOC;
    return uk_ma_sf_nan_result(esz, ka == UK_MA_SF_KIND_NAN ? a : b,
                               env.dn, env.ah, out);
  }
  unsigned fa = 0, fb = 0;
  if (uk_ma_sf_input_flush(esz, a, fpcr, &a, &fa)) return -1;
  if (uk_ma_sf_input_flush(esz, b, fpcr, &b, &fb)) return -1;
  *flags = fa | fb;
  uint64_t ma = 0, mb = 0;
  int ea = 0, eb = 0;
  ka = uk_ma_sf_unpack(esz, a, &sa, &ma, &ea);
  kb = uk_ma_sf_unpack(esz, b, &sb, &mb, &eb);
  int sign = sa ^ sb;
  uint64_t inf = ((uint64_t)sign << (esz - 1)) |
                 ((uint64_t)(2 * bias + 1) << (p - 1));
  uint64_t zero = (uint64_t)sign << (esz - 1);
  if ((ka == UK_MA_SF_KIND_INF && kb == UK_MA_SF_KIND_INF) ||
      (ka == UK_MA_SF_KIND_ZERO && kb == UK_MA_SF_KIND_ZERO)) {
    *flags |= UK_MA_SF_IOC;
    *out = uk_ma_sf_default_nan(esz, env.ah);
    return 0;
  }
  if (ka == UK_MA_SF_KIND_INF) { *out = inf; return 0; }
  if (kb == UK_MA_SF_KIND_INF) { *out = zero; return 0; }
  if (kb == UK_MA_SF_KIND_ZERO) {
    *flags |= UK_MA_SF_DZC;
    *out = inf;
    return 0;
  }
  if (ka == UK_MA_SF_KIND_ZERO) { *out = zero; return 0; }
  /* ma, mb normalised: quotient mantissa q normalised with
   * value = sign * (q + frac) * 2^e, sticky = frac > 0. */
  uint64_t hi, lo, rem = 0;
  int e;
  if (ma >= mb) { hi = ma >> 1; lo = ma << 63; e = ea - eb - 63; }
  else { hi = ma; lo = 0; e = ea - eb - 64; }
  uint64_t q = uk_ma_sf_div128_64(hi, lo, mb, &rem);
  unsigned rf = 0;
  int rc = uk_ma_sf_round(esz, sign, q, e, rem != 0, env.rmode,
                          uk_ma_sf_out_fz(esz, &env), out, &rf);
  *flags |= rf;
  return rc;
}
/* FSQRT face: exact root (integer sqrt of the scaled 128-bit
 * radicand + sticky) rounded by uk_ma_sf_round. Negative
 * nonzero (incl. -inf) is invalid: IOC + default NaN. */
static inline int uk_ma_sf_sqrt(unsigned esz, uint64_t a,
                                uint32_t fpcr, uint64_t *out,
                                unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!out || !flags || uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  int sa = 0, sna = 0;
  int ka = uk_ma_sf_classify(esz, a, &sa, &sna);
  *flags = 0;
  if (ka == UK_MA_SF_KIND_NAN) {
    if (sna) *flags |= UK_MA_SF_IOC;
    return uk_ma_sf_nan_result(esz, a, env.dn, env.ah, out);
  }
  unsigned fa = 0;
  if (uk_ma_sf_input_flush(esz, a, fpcr, &a, &fa)) return -1;
  *flags = fa;
  uint64_t m = 0;
  int e = 0;
  ka = uk_ma_sf_unpack(esz, a, &sa, &m, &e);
  if (ka == UK_MA_SF_KIND_ZERO) {
    *out = (uint64_t)sa << (esz - 1); /* sqrt(-0) = -0 */
    return 0;
  }
  if (sa) {
    *flags |= UK_MA_SF_IOC;
    *out = uk_ma_sf_default_nan(esz, env.ah);
    return 0;
  }
  if (ka == UK_MA_SF_KIND_INF) { *out = a; return 0; }
  /* root = (r + frac) * 2^er with r normalised: radicand
   * m<<64 (e even, er = (e-64)/2) or m<<63 (e odd,
   * er = (e-63)/2); sticky = frac > 0. */
  uint64_t hi, lo;
  int er, sticky = 0;
  if (e & 1) { hi = m >> 1; lo = m << 63; er = (e - 63) / 2; }
  else { hi = m; lo = 0; er = (e - 64) / 2; }
  uint64_t r = uk_ma_sf_isqrt128(hi, lo, &sticky);
  unsigned rf = 0;
  int rc = uk_ma_sf_round(esz, 0, r, er, sticky, env.rmode,
                          uk_ma_sf_out_fz(esz, &env), out, &rf);
  *flags |= rf;
  return rc;
}
/* FCVT-to-integer rounding modes: FPCR RMode, or the fixed
 * FCVTZS (RZ) / FCVTPS (RP) / FCVTMS (RM) / FCVTAS faces. */
#define UK_MA_SF_CVT_FPCR 0u
#define UK_MA_SF_CVT_RZ 1u
#define UK_MA_SF_CVT_RP 2u
#define UK_MA_SF_CVT_RM 3u
#define UK_MA_SF_CVT_AS 4u
/* FP -> integer (width 32/64, signed/unsigned), result as raw
 * width bits zero-extended. NaN gives 0 + IOC; out-of-range
 * saturates + IOC; a discarded fraction raises IXC (both can
 * apply). Input flush applies first (IDC). The fixed-point
 * face (phase45, A64 FCVTZS/ZU/PS/PU/MS/MU/AS/AU fixed-point
 * account form) scales the value by 2^fbits before the same
 * rounding/saturation, fbits 0..64 (0 is the plain face);
 * IXC then marks a fraction discarded at the scaled point,
 * so a value exact at the scaled point raises nothing. */
static inline int uk_ma_sf_to_int_fixed(
    unsigned esz, uint64_t a, uint32_t fpcr, int is_signed,
    unsigned width, unsigned mode, int fbits, uint64_t *out,
    unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!out || !flags || uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (width != 32 && width != 64) return -1;
  if (mode > UK_MA_SF_CVT_AS) return -1;
  if (fbits < 0 || fbits > 64) return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  int sa = 0, sna = 0;
  int ka = uk_ma_sf_classify(esz, a, &sa, &sna);
  *flags = 0;
  uint64_t mask = width == 64 ? ~0ULL : 0xffffffffULL;
  uint64_t hi_lim = is_signed ? (1ULL << (width - 1)) - 1 : mask;
  uint64_t lo_mag = is_signed ? (1ULL << (width - 1)) : 0;
  if (ka == UK_MA_SF_KIND_NAN) {
    *flags |= UK_MA_SF_IOC;
    *out = 0;
    return 0;
  }
  unsigned fa = 0;
  if (uk_ma_sf_input_flush(esz, a, fpcr, &a, &fa)) return -1;
  *flags = fa;
  uint64_t m = 0;
  int e = 0;
  ka = uk_ma_sf_unpack(esz, a, &sa, &m, &e);
  if (ka == UK_MA_SF_KIND_INF) {
    *flags |= UK_MA_SF_IOC | UK_MA_SF_IXC;
    *out = sa ? (is_signed ? (lo_mag & mask) : 0) : hi_lim;
    if (sa && is_signed) *out = (0ULL - lo_mag) & mask;
    return 0;
  }
  if (ka == UK_MA_SF_KIND_ZERO) { *out = 0; return 0; }
  /* rounded scaled magnitude as hi:lo (128-bit), inexact =
   * fraction discarded at the scaled point. ee >= 0 is
   * exact; ee < 0 shifts with rounding. */
  int ee = e + fbits;
  uint64_t mhi = 0, mlo = 0;
  int inexact = 0;
  if (ee >= 0) {
    /* phase44: ee >= 64 means magnitude >= 2^127, past
     * every width limit; the old m << (ee - 64) shifted
     * the mantissa's zero low bits into mhi and huge
     * values (double e in [117, 127]) read as 0. */
    if (ee >= 64) { mhi = ~0ULL; }
    else if (ee == 0) { mlo = m; }
    else { mhi = m >> (64 - ee); mlo = m << ee; }
    if (ee > 127) mhi = ~0ULL; /* far out of range: saturates */
  } else {
    int shift = -ee;
    uint64_t kept = 0;
    int cmp_half;
    if (shift >= 65) {
      cmp_half = -1; inexact = 1;
    } else if (shift == 64) {
      inexact = 1;
      cmp_half = m > (1ULL << 63) ? 1
                 : m == (1ULL << 63) ? 0 : -1;
    } else {
      kept = m >> shift;
      uint64_t rem = m & ((1ULL << shift) - 1);
      uint64_t half = 1ULL << (shift - 1);
      inexact = rem != 0;
      cmp_half = rem > half ? 1 : rem == half ? 0 : -1;
    }
    unsigned rmode = mode == UK_MA_SF_CVT_FPCR ? env.rmode
                     : mode == UK_MA_SF_CVT_RZ ? UK_MA_SF_RZ
                     : mode == UK_MA_SF_CVT_RP ? UK_MA_SF_RP
                     : mode == UK_MA_SF_CVT_RM ? UK_MA_SF_RM
                                               : UK_MA_SF_RN;
    int inc = 0;
    if (mode == UK_MA_SF_CVT_AS)
      inc = cmp_half > 0 || cmp_half == 0;
    else if (rmode == UK_MA_SF_RN)
      inc = cmp_half > 0 || (cmp_half == 0 && (kept & 1ULL));
    else if (rmode == UK_MA_SF_RP) inc = !sa && inexact;
    else if (rmode == UK_MA_SF_RM) inc = sa && inexact;
    if (inc) kept++;
    mlo = kept;
  }
  if (inexact) *flags |= UK_MA_SF_IXC;
  uint64_t lim = sa ? lo_mag : hi_lim;
  if (mhi || mlo > lim) {
    *flags |= UK_MA_SF_IOC;
    *out = sa ? (is_signed ? ((0ULL - lo_mag) & mask) : 0) : hi_lim;
    return 0;
  }
  *out = (sa ? (0ULL - mlo) : mlo) & mask;
  return 0;
}
/* Plain FP -> integer face: the fixed-point face at
 * fbits = 0, single source (phase45). */
static inline int uk_ma_sf_to_int(unsigned esz, uint64_t a,
                                  uint32_t fpcr, int is_signed,
                                  unsigned width, unsigned mode,
                                  uint64_t *out, unsigned *flags) {
  return uk_ma_sf_to_int_fixed(esz, a, fpcr, is_signed, width,
                               mode, 0, out, flags);
}

/* ---- phase29: soft-float FMA + FMAX/FMIN + compare ----
 * Exact fused multiply-add construction (128-bit product +
 * addend aligned in a 384-bit window with below-window sticky)
 * feeding the phase27 rounding kernel, plus FMAX/FMIN(+NM)
 * and FCMP/FCMPE faces, reconciled with the A64 interpreter
 * notes: FMA NaN selection is sNaN-first in addend/n/m order
 * with neg/sub sign flips suppressed under DN/AH, a qNaN
 * addend does not mask an inf*0 invalid product, an inf
 * product against an opposite-sign inf addend is invalid,
 * exact-zero sign is +0 except RM (same-sign zeros keep the
 * sign); FMAX/FMIN propagate NaN (sNaN first), the NM forms
 * ignore a lone qNaN but propagate sNaN with IOC, AH
 * FMAX/FMIN return the second operand on NaN/double-zero
 * with DN inert, +-0 gives +0 (max) / -0 (min); compare is
 * unordered on NaN, IOC for sNaN or any NaN when signaling.
 * Input flush applies first. No __int128 dependency.
 * Reconciliation/account only: not wired into the interpreter
 * FP core or any guest hot path. */
/* Place mag (hi:lo) * 2^e into the 384-bit window whose bit 0
 * is 2^eb; returns 1 when nonzero bits fell below the window.
 * Caller guarantees the leading bit lands inside the window. */
static inline int uk_ma_sf_place384(uint64_t w[6], uint64_t hi,
                                    uint64_t lo, int e, int eb) {
  int below = 0;
  for (int i = 0; i < 2; i++) {
    uint64_t v = i ? hi : lo;
    int pos = e - eb + i * 64;
    if (!v) continue;
    if (pos <= -64) { below = 1; continue; }
    if (pos < 0) {
      if (v & ((1ULL << (-pos)) - 1)) below = 1;
      w[0] |= v >> (-pos);
      continue;
    }
    int word = pos / 64, bit = pos % 64;
    if (word >= 6) continue; /* unreachable by construction */
    w[word] |= v << bit;
    if (bit && word + 1 < 6) w[word + 1] |= v >> (64 - bit);
  }
  return below;
}
static inline int uk_ma_sf_cmp384(const uint64_t a[6],
                                  const uint64_t b[6]) {
  for (int i = 5; i >= 0; i--)
    if (a[i] != b[i]) return a[i] > b[i] ? 1 : -1;
  return 0;
}
/* Exact sum of two signed terms (product hi:lo * 2^ep and
 * addend ma * 2^ea, either may be zero) as sign * (m + frac)
 * * 2^e with m normalised and sticky marking 0 < frac < 1.
 * Returns 1 for an exact zero (sign/m/e then meaningless),
 * else 0. The window spans 382 bits below the larger leading
 * bit (plus one carry headroom bit), so the dominant term
 * (<= 106 significant bits) always
 * lands whole and at most the smaller term sheds below-window
 * bits, which the sticky/decrement handling below absorbs. */
static inline int uk_ma_sf_fma_exact(int psign, uint64_t phi,
                                     uint64_t plo, int ep,
                                     int asign, uint64_t ma,
                                     int ea, int *sign,
                                     uint64_t *m, int *e,
                                     int *sticky) {
  int lp = (phi || plo)
               ? ep + (phi ? 127 - uk_ma_clz64(phi)
                            : 63 - uk_ma_clz64(plo))
               : -1000000;
  int la = ma ? ea + 63 - uk_ma_clz64(ma) : -1000000;
  int lmax = lp > la ? lp : la;
  int eb = lmax - 382; /* one headroom bit for same-sign carry */
  uint64_t wp[6] = {0, 0, 0, 0, 0, 0};
  uint64_t wa[6] = {0, 0, 0, 0, 0, 0};
  uint64_t w[6];
  int bp = uk_ma_sf_place384(wp, phi, plo, ep, eb);
  int ba = uk_ma_sf_place384(wa, 0, ma, ea, eb);
  int stk = 0;
  if (psign == asign) {
    uint64_t carry = 0;
    for (int i = 0; i < 6; i++) {
      uint64_t s = wp[i] + carry;
      carry = s < wp[i];
      s += wa[i];
      carry += s < wa[i];
      w[i] = s;
    }
    *sign = psign;
    stk = bp || ba;
  } else {
    int cmp = uk_ma_sf_cmp384(wp, wa);
    const uint64_t *big = cmp >= 0 ? wp : wa;
    const uint64_t *sml = cmp >= 0 ? wa : wp;
    int below_sml = cmp >= 0 ? ba : bp;
    uint64_t borrow = 0;
    for (int i = 0; i < 6; i++) {
      uint64_t d = big[i] - borrow;
      borrow = d > big[i];
      uint64_t d2 = d - sml[i];
      borrow += d2 > d;
      w[i] = d2;
    }
    *sign = cmp >= 0 ? psign : asign;
    if (below_sml) {
      /* exact = (w - frac) * 2^eb, 0 < frac < 1, w >= 1 here
       * (the dominant leading bit cannot cancel away) */
      for (int i = 0; i < 6; i++) {
        if (w[i]) { w[i]--; break; }
        w[i] = ~0ULL;
      }
      stk = 1;
    }
  }
  int top = 5;
  while (top > 0 && !w[top]) top--;
  if (!w[top]) return 1; /* exact zero; sticky is 0 here */
  int blen = top * 64 + 64 - uk_ma_clz64(w[top]);
  if (blen >= 64) {
    int shift = blen - 64;
    int word = shift / 64, bit = shift % 64;
    uint64_t mm = w[word] >> bit;
    if (bit && word + 1 < 6) mm |= w[word + 1] << (64 - bit);
    for (int i = 0; i < word; i++)
      if (w[i]) stk = 1;
    if (bit && (w[word] & ((1ULL << bit) - 1))) stk = 1;
    *m = mm;
    *e = eb + shift;
  } else {
    *m = w[0] << (64 - blen);
    *e = eb - (64 - blen);
    if (stk) { *m |= 1; stk = 0; } /* jam: below guard bits */
  }
  *sticky = stk;
  return 0;
}
/* FMA face: addend + n*m with neg flipping addend and product
 * signs and sub flipping the product sign (FMADD/FMSUB/
 * FNMADD/FNMSUB), single rounding of the exact sum. */
static inline int uk_ma_sf_fma(unsigned esz, uint64_t add,
                               uint64_t n, uint64_t m, int neg,
                               int sub, uint32_t fpcr,
                               uint64_t *out, unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!out || !flags || uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  neg = !!neg; sub = !!sub;
  int sa = 0, sn = 0, sm = 0, sna = 0, snn = 0, snm = 0;
  int ka = uk_ma_sf_classify(esz, add, &sa, &sna);
  int kn = uk_ma_sf_classify(esz, n, &sn, &snn);
  int km = uk_ma_sf_classify(esz, m, &sm, &snm);
  uint64_t af = add, nf = n, mf = m;
  unsigned fa = 0, fn = 0, fm = 0;
  if (uk_ma_sf_input_flush(esz, add, fpcr, &af, &fa)) return -1;
  if (uk_ma_sf_input_flush(esz, n, fpcr, &nf, &fn)) return -1;
  if (uk_ma_sf_input_flush(esz, m, fpcr, &mf, &fm)) return -1;
  *flags = fa | fn | fm;
  int kaf = uk_ma_sf_classify(esz, af, NULL, NULL);
  int knf = uk_ma_sf_classify(esz, nf, NULL, NULL);
  int kmf = uk_ma_sf_classify(esz, mf, NULL, NULL);
  int psign = sn ^ sm ^ (neg ^ sub);
  int asign = sa ^ neg;
  int invalid_prod = (knf == UK_MA_SF_KIND_ZERO &&
                      kmf == UK_MA_SF_KIND_INF) ||
                     (knf == UK_MA_SF_KIND_INF &&
                      kmf == UK_MA_SF_KIND_ZERO);
  if (ka == UK_MA_SF_KIND_NAN && !sna && invalid_prod) {
    *flags |= UK_MA_SF_IOC;
    *out = uk_ma_sf_default_nan(esz, env.ah);
    return 0;
  }
  /* NaN selection: sNaN first, addend/n/m order; neg flips the
   * addend NaN sign, neg^sub flips n's, m's never flips;
   * flips are suppressed under DN/AH. */
  const uint64_t bits3[3] = {add, n, m};
  const int kind3[3] = {ka, kn, km};
  const int snan3[3] = {sna, snn, snm};
  const int flip3[3] = {neg, neg ^ sub, 0};
  for (int pass = 0; pass < 2; pass++)
    for (int i = 0; i < 3; i++) {
      if (kind3[i] != UK_MA_SF_KIND_NAN) continue;
      if (pass == 0 && !snan3[i]) continue;
      if (snan3[i]) *flags |= UK_MA_SF_IOC;
      int rc = uk_ma_sf_nan_result(esz, bits3[i], env.dn,
                                   env.ah, out);
      if (!rc && flip3[i] && !env.dn && !env.ah)
        *out ^= 1ULL << (esz - 1);
      return rc;
    }
  if (invalid_prod) {
    *flags |= UK_MA_SF_IOC;
    *out = uk_ma_sf_default_nan(esz, env.ah);
    return 0;
  }
  uint64_t infp = ((uint64_t)psign << (esz - 1)) |
                  ((uint64_t)(2 * bias + 1) << (p - 1));
  if (knf == UK_MA_SF_KIND_INF || kmf == UK_MA_SF_KIND_INF) {
    if (kaf == UK_MA_SF_KIND_INF && asign != psign) {
      *flags |= UK_MA_SF_IOC;
      *out = uk_ma_sf_default_nan(esz, env.ah);
      return 0;
    }
    *out = infp;
    return 0;
  }
  if (kaf == UK_MA_SF_KIND_INF) {
    *out = ((uint64_t)asign << (esz - 1)) |
           ((uint64_t)(2 * bias + 1) << (p - 1));
    return 0;
  }
  uint64_t ma = 0, mn = 0, mm = 0;
  int ea = 0, en = 0, em = 0;
  uk_ma_sf_unpack(esz, af, NULL, &ma, &ea);
  uk_ma_sf_unpack(esz, nf, NULL, &mn, &en);
  uk_ma_sf_unpack(esz, mf, NULL, &mm, &em);
  uint64_t phi = 0, plo = 0;
  if (mn && mm) uk_ma_sf_mul128(mn, mm, &phi, &plo);
  if (!phi && !plo && !ma) {
    int sign = psign == asign ? psign
                              : env.rmode == UK_MA_SF_RM;
    *out = (uint64_t)sign << (esz - 1);
    return 0;
  }
  int sign = 0, e = 0, sticky = 0;
  uint64_t mag = 0;
  if (uk_ma_sf_fma_exact(psign, phi, plo, en + em, asign, ma,
                         ea, &sign, &mag, &e, &sticky)) {
    *out = (uint64_t)(env.rmode == UK_MA_SF_RM) << (esz - 1);
    return 0;
  }
  unsigned rf = 0;
  int rc = uk_ma_sf_round(esz, sign, mag, e, sticky, env.rmode,
                          uk_ma_sf_out_fz(esz, &env), out, &rf);
  *flags |= rf;
  return rc;
}
/* Picked-operand result form for max/min: zero and inf are
 * rebuilt from the flushed kind/sign, a finite pick returns
 * its original bits (a flushed subnormal pick keeps them). */
static inline uint64_t uk_ma_sf_operand_form(unsigned esz,
                                             uint64_t bits,
                                             uint64_t fbits) {
  unsigned p; int bias;
  uk_ma_sf_fmt(esz, &p, &bias);
  int sign = 0;
  int kind = uk_ma_sf_classify(esz, fbits, &sign, NULL);
  if (kind == UK_MA_SF_KIND_ZERO)
    return (uint64_t)sign << (esz - 1);
  if (kind == UK_MA_SF_KIND_INF)
    return ((uint64_t)sign << (esz - 1)) |
           ((uint64_t)(2 * bias + 1) << (p - 1));
  return bits;
}
/* Value comparison of two flushed non-NaN operands:
 * -1 / 0 / 1, with +-0 equal. */
static inline int uk_ma_sf_value_cmp(unsigned esz, uint64_t af,
                                     uint64_t bf) {
  int sa = 0, sb = 0;
  int ka = uk_ma_sf_classify(esz, af, &sa, NULL);
  int kb = uk_ma_sf_classify(esz, bf, &sb, NULL);
  if (ka == UK_MA_SF_KIND_ZERO && kb == UK_MA_SF_KIND_ZERO)
    return 0;
  if (ka == UK_MA_SF_KIND_INF || kb == UK_MA_SF_KIND_INF) {
    if (ka == UK_MA_SF_KIND_INF && kb == UK_MA_SF_KIND_INF)
      return sa == sb ? 0 : sa ? -1 : 1;
    if (ka == UK_MA_SF_KIND_INF) return sa ? -1 : 1;
    return sb ? 1 : -1;
  }
  if (ka == UK_MA_SF_KIND_ZERO) return sb ? 1 : -1;
  if (kb == UK_MA_SF_KIND_ZERO) return sa ? -1 : 1;
  uint64_t ma = 0, mb = 0;
  int ea = 0, eb = 0;
  uk_ma_sf_unpack(esz, af, NULL, &ma, &ea);
  uk_ma_sf_unpack(esz, bf, NULL, &mb, &eb);
  int cmp = ea != eb ? (ea > eb ? 1 : -1)
                     : ma != mb ? (ma > mb ? 1 : -1) : 0;
  if (sa != sb) return sa ? -1 : 1;
  return sa ? -cmp : cmp;
}
/* FMAX/FMIN (nm=0) and FMAXNM/FMINNM (nm=1) face. */
static inline int uk_ma_sf_maxmin(unsigned esz, uint64_t a,
                                  uint64_t b, int want_max,
                                  int nm, uint32_t fpcr,
                                  uint64_t *out,
                                  unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!out || !flags || uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  want_max = !!want_max; nm = !!nm;
  uint64_t af = a, bf = b;
  unsigned fa = 0, fb = 0;
  if (uk_ma_sf_input_flush(esz, a, fpcr, &af, &fa)) return -1;
  if (uk_ma_sf_input_flush(esz, b, fpcr, &bf, &fb)) return -1;
  *flags = fa | fb;
  int sa = 0, sb = 0, sna = 0, snb = 0;
  int ka = uk_ma_sf_classify(esz, af, &sa, &sna);
  int kb = uk_ma_sf_classify(esz, bf, &sb, &snb);
  if (nm) {
    if (ka == UK_MA_SF_KIND_NAN && sna) {
      *flags |= UK_MA_SF_IOC;
      return uk_ma_sf_nan_result(esz, a, env.dn, env.ah, out);
    }
    if (kb == UK_MA_SF_KIND_NAN && snb) {
      *flags |= UK_MA_SF_IOC;
      return uk_ma_sf_nan_result(esz, b, env.dn, env.ah, out);
    }
    if (ka == UK_MA_SF_KIND_NAN && kb == UK_MA_SF_KIND_NAN)
      return uk_ma_sf_nan_result(esz, a, env.dn, env.ah, out);
    if (ka == UK_MA_SF_KIND_NAN) {
      *out = uk_ma_sf_operand_form(esz, b, bf);
      return 0;
    }
    if (kb == UK_MA_SF_KIND_NAN) {
      *out = uk_ma_sf_operand_form(esz, a, af);
      return 0;
    }
  } else if (env.ah) {
    /* AH FMAX/FMIN: NaN or double-zero returns the second
     * operand, DN inert; an sNaN first operand still IOCs. */
    if (ka == UK_MA_SF_KIND_NAN || kb == UK_MA_SF_KIND_NAN ||
        (ka == UK_MA_SF_KIND_ZERO && kb == UK_MA_SF_KIND_ZERO)) {
      if (ka == UK_MA_SF_KIND_NAN && sna) *flags |= UK_MA_SF_IOC;
      if (kb == UK_MA_SF_KIND_NAN) {
        if (snb) *flags |= UK_MA_SF_IOC;
        *out = b | (1ULL << (p - 2));
        return 0;
      }
      *out = uk_ma_sf_operand_form(esz, b, bf);
      return 0;
    }
  } else {
    if (ka == UK_MA_SF_KIND_NAN && sna) {
      *flags |= UK_MA_SF_IOC;
      return uk_ma_sf_nan_result(esz, a, env.dn, env.ah, out);
    }
    if (kb == UK_MA_SF_KIND_NAN && snb) {
      *flags |= UK_MA_SF_IOC;
      return uk_ma_sf_nan_result(esz, b, env.dn, env.ah, out);
    }
    if (ka == UK_MA_SF_KIND_NAN)
      return uk_ma_sf_nan_result(esz, a, env.dn, env.ah, out);
    if (kb == UK_MA_SF_KIND_NAN)
      return uk_ma_sf_nan_result(esz, b, env.dn, env.ah, out);
  }
  if (ka == UK_MA_SF_KIND_ZERO && kb == UK_MA_SF_KIND_ZERO) {
    int sign = want_max ? (sa && sb) : (sa || sb);
    *out = (uint64_t)sign << (esz - 1);
    return 0;
  }
  int cmp = uk_ma_sf_value_cmp(esz, af, bf);
  int pick_a = want_max ? cmp >= 0 : cmp <= 0;
  *out = pick_a ? uk_ma_sf_operand_form(esz, a, af)
                : uk_ma_sf_operand_form(esz, b, bf);
  return 0;
}
/* FCMP (signaling=0) / FCMPE (signaling=1) face: *cmp is
 * -1 / 0 / 1, or 2 for unordered (either operand NaN). */
static inline int uk_ma_sf_compare(unsigned esz, uint64_t a,
                                   uint64_t b, int signaling,
                                   uint32_t fpcr, int *cmp,
                                   unsigned *flags) {
  unsigned p; int bias;
  if (!cmp || !flags || uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  uint64_t af = a, bf = b;
  unsigned fa = 0, fb = 0;
  if (uk_ma_sf_input_flush(esz, a, fpcr, &af, &fa)) return -1;
  if (uk_ma_sf_input_flush(esz, b, fpcr, &bf, &fb)) return -1;
  *flags = fa | fb;
  int sna = 0, snb = 0;
  int ka = uk_ma_sf_classify(esz, af, NULL, &sna);
  int kb = uk_ma_sf_classify(esz, bf, NULL, &snb);
  if (ka == UK_MA_SF_KIND_NAN || kb == UK_MA_SF_KIND_NAN) {
    if (signaling || sna || snb) *flags |= UK_MA_SF_IOC;
    *cmp = 2;
    return 0;
  }
  *cmp = uk_ma_sf_value_cmp(esz, af, bf);
  return 0;
}

/* ---- phase30: soft-float FRINT + FCVT float<->float ----
 * Round-to-integral and FP->FP conversion faces reconciled
 * with the A64 interpreter notes (src/uk_arm64.c): FRINT modes
 * 0=N 1=P 2=M 3=Z 4=A (ties away) 5=X (FPCR, raises IXC)
 * 6=I (FPCR, no IXC) 7=Z+IXC; only X and Z+IXC raise IXC on
 * an inexact result, zero sign is preserved and already
 * integral values pass through unchanged. FCVT between
 * half/single/double uses the FPCR rounding mode or an
 * override (UK_MA_SF_RODD is the FCVTXN face); the half end
 * is never flushed (FZ/FZ16 do not apply to a half conversion
 * end), the single/double end flushes under FZ (input under
 * FIZ when AH), NaN payload is shifted and quieted, sNaN
 * raises IOC and DN gives the default NaN. FRINT input flush
 * follows the phase27 face. No __int128 dependency.
 * Reconciliation/account only: not wired into the interpreter
 * FP core or any guest hot path. */
#define UK_MA_SF_FRINT_N 0u
#define UK_MA_SF_FRINT_P 1u
#define UK_MA_SF_FRINT_M 2u
#define UK_MA_SF_FRINT_Z 3u
#define UK_MA_SF_FRINT_A 4u
#define UK_MA_SF_FRINT_X 5u
#define UK_MA_SF_FRINT_I 6u
#define UK_MA_SF_FRINT_ZX 7u
/* FRINT face: round to an integral value in the same format. */
static inline int uk_ma_sf_frint(unsigned esz, uint64_t a,
                                 unsigned mode, uint32_t fpcr,
                                 uint64_t *out, unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!out || !flags || uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (mode > UK_MA_SF_FRINT_ZX) return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  int sa = 0, sna = 0;
  int ka = uk_ma_sf_classify(esz, a, &sa, &sna);
  if (ka == UK_MA_SF_KIND_NAN) {
    *flags = sna ? UK_MA_SF_IOC : 0;
    return uk_ma_sf_nan_result(esz, a, env.dn, env.ah, out);
  }
  uint64_t af = a;
  unsigned fa = 0;
  if (uk_ma_sf_input_flush(esz, a, fpcr, &af, &fa)) return -1;
  *flags = fa;
  uint64_t m = 0;
  int e = 0;
  ka = uk_ma_sf_unpack(esz, af, &sa, &m, &e);
  if (ka == UK_MA_SF_KIND_INF) {
    *out = ((uint64_t)sa << (esz - 1)) |
           ((uint64_t)(2 * bias + 1) << (p - 1));
    return 0;
  }
  if (ka == UK_MA_SF_KIND_ZERO) {
    *out = (uint64_t)sa << (esz - 1);
    return 0;
  }
  if (e >= 0) { *out = af; return 0; } /* already integral */
  int shift = -e;
  uint64_t kept = 0;
  int cmp_half; /* -1 below half, 0 tie, 1 above half */
  int inexact;
  if (shift >= 65) {
    cmp_half = -1; inexact = 1;
  } else if (shift == 64) {
    inexact = 1;
    cmp_half = m > (1ULL << 63) ? 1
               : m == (1ULL << 63) ? 0 : -1;
  } else {
    kept = m >> shift;
    uint64_t rem = m & ((1ULL << shift) - 1);
    uint64_t half = 1ULL << (shift - 1);
    inexact = rem != 0;
    cmp_half = rem > half ? 1 : rem == half ? 0 : -1;
  }
  unsigned rmode = mode == UK_MA_SF_FRINT_N ? UK_MA_SF_RN
                   : mode == UK_MA_SF_FRINT_P ? UK_MA_SF_RP
                   : mode == UK_MA_SF_FRINT_M ? UK_MA_SF_RM
                   : mode == UK_MA_SF_FRINT_X ||
                     mode == UK_MA_SF_FRINT_I ? env.rmode
                                              : UK_MA_SF_RZ;
  int inc = 0;
  if (mode == UK_MA_SF_FRINT_A)
    inc = cmp_half >= 0;
  else if (rmode == UK_MA_SF_RN)
    inc = cmp_half > 0 || (cmp_half == 0 && (kept & 1ULL));
  else if (rmode == UK_MA_SF_RP) inc = !sa && inexact;
  else if (rmode == UK_MA_SF_RM) inc = sa && inexact;
  if (inc) kept++;
  if (inexact && (mode == UK_MA_SF_FRINT_X ||
                  mode == UK_MA_SF_FRINT_ZX))
    *flags |= UK_MA_SF_IXC;
  if (!kept) {
    *out = (uint64_t)sa << (esz - 1);
    return 0;
  }
  /* The rounded integer is always exact in the format: a
   * fractional operand has leading exponent below p-1, so the
   * rounded magnitude needs at most p-1 significand bits. */
  int lz = uk_ma_clz64(kept);
  unsigned rf = 0;
  int rc = uk_ma_sf_round(esz, sa, kept << lz, -lz, 0,
                          UK_MA_SF_RN, 0, out, &rf);
  if (rc) return rc;
  *flags |= rf;
  return 0;
}
/* FCVT float->float face: rmode_override < 0 uses the FPCR
 * rounding mode, otherwise UK_MA_SF_RN/RP/RM/RZ/RODD. The
 * half end is never flushed; a single/double source flushes
 * under FZ (FIZ when AH) and a single/double destination
 * flushes a subnormal result under FZ. */
static inline int uk_ma_sf_cvt(unsigned dst_esz, unsigned src_esz,
                               uint64_t a, int rmode_override,
                               uint32_t fpcr, uint64_t *out,
                               unsigned *flags) {
  unsigned sp, dp; int sbias, dbias;
  uk_ma_sf_env_t env;
  if (!out || !flags || uk_ma_sf_fmt(src_esz, &sp, &sbias) ||
      uk_ma_sf_fmt(dst_esz, &dp, &dbias))
    return -1;
  if (rmode_override < -1 ||
      rmode_override > (int)UK_MA_SF_RODD)
    return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  int sa = 0, sna = 0;
  int ka = uk_ma_sf_classify(src_esz, a, &sa, &sna);
  *flags = 0;
  if (ka == UK_MA_SF_KIND_NAN) {
    if (sna) *flags |= UK_MA_SF_IOC;
    if (env.dn) {
      *out = uk_ma_sf_default_nan(dst_esz, env.ah);
      return 0;
    }
    uint64_t frac = a & ((1ULL << (sp - 1)) - 1);
    uint64_t dfrac = dp >= sp ? frac << (dp - sp)
                              : frac >> (sp - dp);
    dfrac |= 1ULL << (dp - 2); /* quiet */
    *out = ((uint64_t)sa << (dst_esz - 1)) |
           ((uint64_t)(2 * dbias + 1) << (dp - 1)) | dfrac;
    return 0;
  }
  uint64_t af = a;
  unsigned fa = 0;
  if (src_esz != 16 &&
      uk_ma_sf_input_flush(src_esz, a, fpcr, &af, &fa))
    return -1;
  *flags = fa;
  uint64_t m = 0;
  int e = 0;
  ka = uk_ma_sf_unpack(src_esz, af, &sa, &m, &e);
  if (ka == UK_MA_SF_KIND_INF) {
    *out = ((uint64_t)sa << (dst_esz - 1)) |
           ((uint64_t)(2 * dbias + 1) << (dp - 1));
    return 0;
  }
  if (ka == UK_MA_SF_KIND_ZERO) {
    *out = (uint64_t)sa << (dst_esz - 1);
    return 0;
  }
  unsigned rmode = rmode_override < 0 ? env.rmode
                                      : (unsigned)rmode_override;
  int out_fz = dst_esz != 16 && env.fz;
  unsigned rf = 0;
  int rc = uk_ma_sf_round(dst_esz, sa, m, e, 0, rmode, out_fz,
                          out, &rf);
  if (rc) return rc;
  *flags |= rf;
  return 0;
}

/* ---- phase31: SCVTF/UCVTF + FRECPE/FRSQRTE estimates ----
 * Integer->float conversion (incl. fixed-point fbits scaling)
 * and the architectural reciprocal / reciprocal-sqrt estimate
 * face, reconciled with the A64 interpreter notes: SCVTF/
 * UCVTF mask to the integer width, sign-extend when signed,
 * scale by 2^-fbits and round by FPCR RMode with arithmetic
 * output flush (FZ single/double, FZ16 half -- unlike FCVT
 * float->half, the half end does flush here). FRECPE/FRSQRTE
 * use the 8-bit estimate table (9-bit significand; FEAT_RPRES
 * 12-bit significand for single precision under AH=1, from
 * the public FPRecipEstimate/FPRSqrtEstimate increased-
 * precision definition); overflow raises OFC+IXC with the
 * result picked by RMode/sign, FTZ output flush raises UFC,
 * other tiny/inexact estimate results raise neither UFC nor
 * IXC; zero raises DZC and gives signed Inf, negative
 * FRSQRTE (incl. -Inf) is invalid (IOC + default NaN), Inf
 * gives signed zero. Under AH=1 the estimate group runs RN
 * with S/D denormal input/output unconditionally flushed and
 * never reports flags. Estimate tables are computed from
 * their defining formulas, not stored. Reconciliation/account
 * only: not wired into the interpreter or any guest hot path. */
static inline int uk_ma_sf_from_int(unsigned esz, uint64_t val,
                                    int uns, unsigned width,
                                    int fbits, uint32_t fpcr,
                                    uint64_t *out,
                                    unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!out || !flags || uk_ma_sf_fmt(esz, &p, &bias))
    return -1;
  if (width < 1 || width > 64 || fbits < 0 || fbits > 64)
    return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  if (width < 64) val &= (1ULL << width) - 1;
  int sign = 0;
  uint64_t mag = val;
  if (!uns && (val >> (width - 1)) & 1ULL) {
    sign = 1;
    mag = width == 64 ? ~val + 1 : (1ULL << width) - val;
  }
  *flags = 0;
  if (!mag) { *out = 0; return 0; } /* +0, even fixed-point */
  int lz = uk_ma_clz64(mag);
  return uk_ma_sf_round(esz, sign, mag << lz, -fbits - lz, 0,
                        env.rmode, uk_ma_sf_out_fz(esz, &env),
                        out, flags);
}
/* 8-bit reciprocal estimate table entry: the architectural
 * table is round(256 * (511 - 2i) / (513 + 2i)) for the
 * fraction index i in [0, 256); computed, not stored. */
static inline unsigned uk_ma_sf_recip_tab(unsigned idx8) {
  return (512u * (511u - 2u * idx8) + (513u + 2u * idx8)) /
         (2u * (513u + 2u * idx8));
}
/* 8-bit reciprocal-sqrt estimate table entry:
 * round(512 / sqrt(k)) - 256 with k = (257 + 2i)/256 for an
 * even leading exponent, (257 + 2i)/128 for odd, i in
 * [0, 128). Exact integer form: (512/sqrt(k))^2 = num/d with
 * d = 257 + 2i; the half-way tie cannot occur (odd square
 * times odd d against a power of two). */
static inline unsigned uk_ma_sf_rsq_tab(unsigned idx7, int odd) {
  uint64_t d = 257u + 2u * idx7;
  uint64_t num = odd ? (1ULL << 25) : (1ULL << 26);
  uint64_t s = 0;
  /* floor(sqrt(num/d)) by bit-wise search (s < 512) */
  for (int i = 9; i >= 0; i--) {
    uint64_t t = s | (1ULL << i);
    if (t * t * d <= num) s = t;
  }
  if (4 * num > (2 * s + 1) * (2 * s + 1) * d) s++;
  return (unsigned)(s - 256);
}
/* FEAT_RPRES 12-bit estimates (single precision, AH=1):
 * scaled is the [0.5,1) or [1,2) significand in 12 bits;
 * the result is a [1,2) 12-bit significand. */
static inline unsigned uk_ma_sf_recip_est12(unsigned scaled) {
  return (((1u << 26) / (2u * scaled + 1u)) + 1u) >> 1;
}
static inline unsigned uk_ma_sf_rsqrt_est12(unsigned scaled) {
  uint64_t a = scaled < 2048u ? 2ull * scaled + 1ull
                              : (uint64_t)((scaled & ~1u) + 1u)
                                    * 2ull;
  uint64_t b = 8192;
  while (a * (b + 1) * (b + 1) < (1ull << 39)) b++;
  return (unsigned)((b + 1) / 2);
}
/* FRECPE (op 0) / FRSQRTE (op 1) estimate face. */
static inline int uk_ma_sf_est(unsigned esz, uint64_t a, int op,
                               uint32_t fpcr, uint64_t *out,
                               unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!out || !flags || uk_ma_sf_fmt(esz, &p, &bias))
    return -1;
  if (op != 0 && op != 1) return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  int ah = env.ah;
  uint32_t eff = fpcr;
  if (ah) /* AH special group: RN + FZ + FIZ, flags suppressed */
    eff = (fpcr & ~((3u << 22) | (1u << 24) | 1u)) |
          (1u << 24) | 1u;
  uk_ma_sf_env_t eenv;
  uk_ma_sf_env_from_fpcr(eff, &eenv);
  int sa = 0, sna = 0;
  int ka = uk_ma_sf_classify(esz, a, &sa, &sna);
  *flags = 0;
  if (ka == UK_MA_SF_KIND_NAN) {
    if (sna && !ah) *flags |= UK_MA_SF_IOC;
    if (env.dn) {
      *out = uk_ma_sf_default_nan(esz, ah);
      return 0;
    }
    return uk_ma_sf_nan_result(esz, a, 0, ah, out);
  }
  uint64_t af = a;
  unsigned fa = 0;
  if (uk_ma_sf_input_flush(esz, a, eff, &af, &fa)) return -1;
  *flags = ah ? 0 : fa;
  uint64_t m = 0;
  int e = 0;
  ka = uk_ma_sf_unpack(esz, af, &sa, &m, &e);
  uint64_t sb = (uint64_t)sa << (esz - 1);
  if (ka == UK_MA_SF_KIND_ZERO) {
    if (!ah) *flags |= UK_MA_SF_DZC;
    *out = sb | ((uint64_t)(2 * bias + 1) << (p - 1));
    return 0;
  }
  if (op == 1 && sa) { /* negative finite or -Inf: invalid */
    if (!ah) *flags |= UK_MA_SF_IOC;
    *out = uk_ma_sf_default_nan(esz, ah);
    return 0;
  }
  if (ka == UK_MA_SF_KIND_INF) { *out = sb; return 0; }
  /* m normalised: value = (m / 2^63) * 2^(e + 63), significand
   * in [1,2), leading exponent E = e + 63. */
  int E = e + 63;
  unsigned idx8 = (unsigned)((m >> 55) & 0xffu);
  unsigned idx11 = (unsigned)((m >> 52) & 0x7ffu);
  int rexp;
  if (op == 0) rexp = -E - 1;
  else if (E & 1) rexp = -(E - 1) / 2 - 1;
  else rexp = -E / 2 - 1;
  unsigned sig, sigbits;
  if (esz == 32 && ah) { /* FEAT_RPRES increased precision */
    if (op == 0) sig = uk_ma_sf_recip_est12(2048u + idx11);
    else if (E & 1) sig = uk_ma_sf_rsqrt_est12(2048u + idx11);
    else sig = uk_ma_sf_rsqrt_est12(1024u + (idx11 >> 1));
    sigbits = 12;
  } else {
    unsigned tab = op == 0 ? uk_ma_sf_recip_tab(idx8)
                           : uk_ma_sf_rsq_tab(idx8 >> 1, E & 1);
    sig = 256u + tab;
    sigbits = 8;
  }
  if (rexp > bias) { /* estimate overflow: RMode picks result */
    if (!ah) *flags |= UK_MA_SF_OFC | UK_MA_SF_IXC;
    unsigned rmode = eenv.rmode;
    if (rmode == UK_MA_SF_RZ ||
        (rmode == UK_MA_SF_RP && sa) ||
        (rmode == UK_MA_SF_RM && !sa))
      *out = sb | ((uint64_t)(2 * bias) << (p - 1)) |
             ((1ULL << (p - 1)) - 1);
    else
      *out = sb | ((uint64_t)(2 * bias + 1) << (p - 1));
    return 0;
  }
  int flush = uk_ma_sf_out_fz(esz, &eenv);
  unsigned rf = 0;
  int rc = uk_ma_sf_round(esz, sa,
                          (uint64_t)sig << (63 - sigbits),
                          rexp - 63, 0, UK_MA_SF_RN, flush,
                          out, &rf);
  if (rc) return rc;
  /* Tiny/inexact estimates raise neither UFC nor IXC; an FTZ
   * flush to zero keeps UFC only. */
  if (flush && *out == sb) rf &= ~UK_MA_SF_IXC;
  else rf &= ~(UK_MA_SF_UFC | UK_MA_SF_IXC);
  if (!ah) *flags |= rf;
  return 0;
}

/* ---- phase32: FRECPS/FRSQRTS steps, FRECPX, URECPE/URSQRTE ----
 * Reciprocal iteration steps and the remaining estimate faces,
 * reconciled with the A64 interpreter notes: FRECPS is the
 * fused 2 - a*b and FRSQRTS the fused (3 - a*b)/2 with a
 * single rounding of the exact value (via the phase29 exact
 * FMA sum); the pseudocode negates the first operand before
 * NaN processing, so a NaN sourced from the first operand
 * flips sign (suppressed under DN/AH), sNaN wins over qNaN
 * and raises IOC, inf*0 gives 2 / 1.5 with no IOC, and inf
 * times nonzero gives signed Inf with no overflow flag.
 * FRECPX maps the exponent field exp' = 2*bias+1-exp (zero
 * and subnormal exp=0 give 2*bias), clears the fraction and
 * keeps the sign; Inf gives signed zero. URECPE saturates
 * below 2^31 and URSQRTE below 2^30, otherwise the 9-bit
 * estimate significand (256+tab)<<23 from the same computed
 * tables as FRECPE/FRSQRTE. Under AH=1 the step/recipx group
 * runs RN with S/D denormal input/output unconditionally
 * flushed and never reports flags. Reconciliation/account
 * only: not wired into the interpreter or any guest hot
 * path. */
/* FRECPS (op 0) / FRSQRTS (op 1) fused step face. */
static inline int uk_ma_sf_step(unsigned esz, uint64_t a,
                                uint64_t b, int op,
                                uint32_t fpcr, uint64_t *out,
                                unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!out || !flags || uk_ma_sf_fmt(esz, &p, &bias))
    return -1;
  if (op != 0 && op != 1) return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  int ah = env.ah;
  uint32_t eff = fpcr;
  if (ah) /* AH special group: RN + FZ + FIZ, flags suppressed */
    eff = (fpcr & ~((3u << 22) | (1u << 24) | 1u)) |
          (1u << 24) | 1u;
  uk_ma_sf_env_t eenv;
  uk_ma_sf_env_from_fpcr(eff, &eenv);
  int sa = 0, sb = 0, sna = 0, snb = 0;
  int ka = uk_ma_sf_classify(esz, a, &sa, &sna);
  int kb = uk_ma_sf_classify(esz, b, &sb, &snb);
  *flags = 0;
  if (ka == UK_MA_SF_KIND_NAN || kb == UK_MA_SF_KIND_NAN) {
    int src_a = (ka == UK_MA_SF_KIND_NAN && sna) ||
                (!(kb == UK_MA_SF_KIND_NAN && snb) &&
                 ka == UK_MA_SF_KIND_NAN);
    if ((sna || snb) && !ah) *flags |= UK_MA_SF_IOC;
    if (env.dn) {
      *out = uk_ma_sf_default_nan(esz, ah);
      return 0;
    }
    int rc = uk_ma_sf_nan_result(esz, src_a ? a : b, 0, ah,
                                 out);
    if (!rc && src_a && !ah) *out ^= 1ULL << (esz - 1);
    return rc;
  }
  uint64_t af = a, bf = b;
  unsigned fa = 0, fb = 0;
  if (uk_ma_sf_input_flush(esz, a, eff, &af, &fa)) return -1;
  if (uk_ma_sf_input_flush(esz, b, eff, &bf, &fb)) return -1;
  if (!ah) *flags = fa | fb;
  ka = uk_ma_sf_classify(esz, af, &sa, NULL);
  kb = uk_ma_sf_classify(esz, bf, &sb, NULL);
  if ((ka == UK_MA_SF_KIND_INF || kb == UK_MA_SF_KIND_INF) &&
      ka != UK_MA_SF_KIND_ZERO && kb != UK_MA_SF_KIND_ZERO) {
    /* inf * nonzero: 2 - (+-inf), no overflow flag */
    *out = ((uint64_t)!(sa ^ sb) << (esz - 1)) |
           ((uint64_t)(2 * bias + 1) << (p - 1));
    return 0;
  }
  uint64_t ma = 0, mb = 0;
  int ea = 0, eb = 0;
  uk_ma_sf_unpack(esz, af, NULL, &ma, &ea);
  uk_ma_sf_unpack(esz, bf, NULL, &mb, &eb);
  uint64_t phi = 0, plo = 0;
  if (ma && mb) uk_ma_sf_mul128(ma, mb, &phi, &plo);
  /* exact sum: addend 2.0 / 1.5 minus the product (halved
   * for FRSQRTS); inf*0 lands here with a zero product. */
  int sign = 0, e = 0, sticky = 0;
  uint64_t mag = 0;
  if (uk_ma_sf_fma_exact(!(sa ^ sb), phi, plo,
                         ea + eb - (op == 1), 0,
                         op == 1 ? 3ULL << 62 : 1ULL << 63,
                         op == 1 ? -63 : -62,
                         &sign, &mag, &e, &sticky)) {
    *out = (uint64_t)(eenv.rmode == UK_MA_SF_RM)
           << (esz - 1);
    return 0;
  }
  unsigned rf = 0;
  int rc = uk_ma_sf_round(esz, sign, mag, e, sticky,
                          eenv.rmode,
                          uk_ma_sf_out_fz(esz, &eenv),
                          out, &rf);
  if (!ah) *flags |= rf;
  return rc;
}
/* FRECPX exponent face: exp' = 2*bias+1-exp, fraction
 * cleared, sign kept; zero/subnormal give 2*bias, Inf gives
 * signed zero. */
static inline int uk_ma_sf_recipx(unsigned esz, uint64_t a,
                                  uint32_t fpcr,
                                  uint64_t *out,
                                  unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!out || !flags || uk_ma_sf_fmt(esz, &p, &bias))
    return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  int ah = env.ah;
  uint32_t eff = fpcr;
  if (ah) /* AH special group: RN + FZ + FIZ, flags suppressed */
    eff = (fpcr & ~((3u << 22) | (1u << 24) | 1u)) |
          (1u << 24) | 1u;
  int sa = 0, sna = 0;
  int ka = uk_ma_sf_classify(esz, a, &sa, &sna);
  *flags = 0;
  if (ka == UK_MA_SF_KIND_NAN) {
    if (sna && !ah) *flags |= UK_MA_SF_IOC;
    if (env.dn) {
      *out = uk_ma_sf_default_nan(esz, ah);
      return 0;
    }
    return uk_ma_sf_nan_result(esz, a, 0, ah, out);
  }
  uint64_t af = a;
  unsigned fa = 0;
  if (uk_ma_sf_input_flush(esz, a, eff, &af, &fa)) return -1;
  if (!ah) *flags = fa;
  uint64_t sb = (uint64_t)sa << (esz - 1);
  if (ka == UK_MA_SF_KIND_INF) { *out = sb; return 0; }
  unsigned expf = (unsigned)((a >> (p - 1)) &
                             ((1ULL << (esz - p)) - 1));
  unsigned rexp = expf ? (unsigned)(2 * bias + 1) - expf
                       : (unsigned)(2 * bias);
  *out = sb | ((uint64_t)rexp << (p - 1));
  return 0;
}
/* URECPE: x < 2^31 saturates, else the 9-bit reciprocal
 * estimate significand in the top bits. */
static inline uint32_t uk_ma_urecpe32(uint32_t x) {
  if (x < 0x80000000u) return 0xffffffffu;
  return (256u + uk_ma_sf_recip_tab((x >> 23) & 0xffu)) << 23;
}
/* URSQRTE: x < 2^30 saturates; [2^30,2^31) is the even
 * leading-exponent face, [2^31,2^32) the odd face. */
static inline uint32_t uk_ma_ursqrte32(uint32_t x) {
  if (x < 0x40000000u) return 0xffffffffu;
  if (x < 0x80000000u)
    return (256u + uk_ma_sf_rsq_tab((x >> 23) & 0x7fu, 0))
           << 23;
  return (256u + uk_ma_sf_rsq_tab((x >> 24) & 0x7fu, 1))
         << 23;
}

/* ---- phase33: FMULX / FABD / vector compare predicates ----
 * Reconciled with the A64 interpreter face notes: FMULX is
 * FPMulX, where zero times Inf gives 2.0 with the xor sign
 * and no IOC (unlike FMUL); FABD is the exact |a - b| with a
 * single rounding, same-sign Inf - Inf is IOC + default
 * NaN; FCMEQ/FCMGE/FCMGT/FACGE/FACGT give an all-ones or
 * zero element mask, the plain compares raise IOC only for
 * an sNaN while the absolute FACGE/FACGT are signaling (any
 * NaN raises IOC), and any NaN makes the predicate false.
 * Arithmetic NaN propagation takes the first sNaN else the
 * first qNaN, quieted unless DN (AH default NaN sign set).
 * Input flush follows the phase27 face (FZ/FZ16, AH+FIZ)
 * and output flush the arithmetic face. Reconciliation/
 * account only: not wired into the interpreter or any guest
 * hot path. */
/* Shared arithmetic NaN face: returns 1 when either operand
 * is NaN and out/flags are set, else 0. */
static inline int uk_ma_sf_nan2(unsigned esz, uint64_t a,
                                uint64_t b,
                                const uk_ma_sf_env_t *env,
                                uint64_t *out,
                                unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_fmt(esz, &p, &bias);
  int sna = 0, snb = 0;
  int ka = uk_ma_sf_classify(esz, a, NULL, &sna);
  int kb = uk_ma_sf_classify(esz, b, NULL, &snb);
  if (ka != UK_MA_SF_KIND_NAN && kb != UK_MA_SF_KIND_NAN)
    return 0;
  int src_a = (ka == UK_MA_SF_KIND_NAN && sna) ||
              (!(kb == UK_MA_SF_KIND_NAN && snb) &&
               ka == UK_MA_SF_KIND_NAN);
  *flags = (sna || snb) ? UK_MA_SF_IOC : 0;
  if (env->dn) *out = uk_ma_sf_default_nan(esz, env->ah);
  else *out = (src_a ? a : b) | (1ULL << (p - 2));
  return 1;
}
/* FMULX face: exact product, zero*Inf gives 2.0 (xor sign). */
static inline int uk_ma_sf_mulx(unsigned esz, uint64_t a,
                                uint64_t b, uint32_t fpcr,
                                uint64_t *out,
                                unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!out || !flags || uk_ma_sf_fmt(esz, &p, &bias))
    return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  if (uk_ma_sf_nan2(esz, a, b, &env, out, flags)) return 0;
  uint64_t af = a, bf = b;
  unsigned fa = 0, fb = 0;
  if (uk_ma_sf_input_flush(esz, a, fpcr, &af, &fa)) return -1;
  if (uk_ma_sf_input_flush(esz, b, fpcr, &bf, &fb)) return -1;
  *flags = fa | fb;
  int sa = 0, sb = 0;
  int ka = uk_ma_sf_classify(esz, af, &sa, NULL);
  int kb = uk_ma_sf_classify(esz, bf, &sb, NULL);
  int sign = sa ^ sb;
  uint64_t sign_bit = (uint64_t)sign << (esz - 1);
  if ((ka == UK_MA_SF_KIND_ZERO && kb == UK_MA_SF_KIND_INF) ||
      (ka == UK_MA_SF_KIND_INF && kb == UK_MA_SF_KIND_ZERO)) {
    *out = sign_bit | ((uint64_t)(bias + 1) << (p - 1));
    return 0; /* 2.0, no IOC */
  }
  if (ka == UK_MA_SF_KIND_INF || kb == UK_MA_SF_KIND_INF) {
    *out = sign_bit | ((uint64_t)(2 * bias + 1) << (p - 1));
    return 0;
  }
  if (ka == UK_MA_SF_KIND_ZERO || kb == UK_MA_SF_KIND_ZERO) {
    *out = sign_bit;
    return 0;
  }
  uint64_t ma = 0, mb = 0;
  int ea = 0, eb = 0;
  uk_ma_sf_unpack(esz, af, NULL, &ma, &ea);
  uk_ma_sf_unpack(esz, bf, NULL, &mb, &eb);
  uint64_t phi = 0, plo = 0;
  uk_ma_sf_mul128(ma, mb, &phi, &plo);
  uint64_t mag;
  int e, sticky;
  if (phi >> 63) {
    mag = phi; e = ea + eb + 64; sticky = plo != 0;
  } else {
    mag = (phi << 1) | (plo >> 63);
    e = ea + eb + 63; sticky = (plo << 1) != 0;
  }
  unsigned rf = 0;
  int rc = uk_ma_sf_round(esz, sign, mag, e, sticky,
                          env.rmode,
                          uk_ma_sf_out_fz(esz, &env),
                          out, &rf);
  *flags |= rf;
  return rc;
}
/* FABD face: exact |a - b|, single rounding, +0 on equality. */
static inline int uk_ma_sf_abd(unsigned esz, uint64_t a,
                               uint64_t b, uint32_t fpcr,
                               uint64_t *out,
                               unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!out || !flags || uk_ma_sf_fmt(esz, &p, &bias))
    return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  if (uk_ma_sf_nan2(esz, a, b, &env, out, flags)) return 0;
  uint64_t af = a, bf = b;
  unsigned fa = 0, fb = 0;
  if (uk_ma_sf_input_flush(esz, a, fpcr, &af, &fa)) return -1;
  if (uk_ma_sf_input_flush(esz, b, fpcr, &bf, &fb)) return -1;
  *flags = fa | fb;
  int sa = 0, sb = 0;
  int ka = uk_ma_sf_classify(esz, af, &sa, NULL);
  int kb = uk_ma_sf_classify(esz, bf, &sb, NULL);
  if (ka == UK_MA_SF_KIND_INF && kb == UK_MA_SF_KIND_INF &&
      sa == sb) {
    *flags |= UK_MA_SF_IOC;
    *out = uk_ma_sf_default_nan(esz, env.ah);
    return 0;
  }
  if (ka == UK_MA_SF_KIND_INF || kb == UK_MA_SF_KIND_INF) {
    *out = (uint64_t)(2 * bias + 1) << (p - 1);
    return 0;
  }
  uint64_t ma = 0, mb = 0;
  int ea = 0, eb = 0;
  uk_ma_sf_unpack(esz, af, NULL, &ma, &ea);
  uk_ma_sf_unpack(esz, bf, NULL, &mb, &eb);
  int sign = 0, e = 0, sticky = 0;
  uint64_t mag = 0;
  if (uk_ma_sf_fma_exact(sa, 0, ma, ea, !sb, mb, eb,
                         &sign, &mag, &e, &sticky)) {
    *out = 0; /* exact zero is +0 */
    return 0;
  }
  unsigned rf = 0;
  int rc = uk_ma_sf_round(esz, 0, mag, e, sticky, env.rmode,
                          uk_ma_sf_out_fz(esz, &env),
                          out, &rf);
  *flags |= rf;
  return rc;
}
#define UK_MA_SF_PRED_EQ 0
#define UK_MA_SF_PRED_GE 1
#define UK_MA_SF_PRED_GT 2
#define UK_MA_SF_PRED_ACGE 3
#define UK_MA_SF_PRED_ACGT 4
/* Vector compare predicate face: *out is the all-ones mask
 * (esz bits) when the predicate holds, else 0. FACGE/FACGT
 * compare magnitudes and are signaling. */
static inline int uk_ma_sf_cmp_pred(unsigned esz, uint64_t a,
                                    uint64_t b, int op,
                                    uint32_t fpcr,
                                    uint64_t *out,
                                    unsigned *flags) {
  unsigned p; int bias;
  if (!out || !flags || uk_ma_sf_fmt(esz, &p, &bias))
    return -1;
  if (op < UK_MA_SF_PRED_EQ || op > UK_MA_SF_PRED_ACGT)
    return -1;
  uint64_t af = a, bf = b;
  unsigned fa = 0, fb = 0;
  if (uk_ma_sf_input_flush(esz, a, fpcr, &af, &fa)) return -1;
  if (uk_ma_sf_input_flush(esz, b, fpcr, &bf, &fb)) return -1;
  *flags = fa | fb;
  int sna = 0, snb = 0;
  int ka = uk_ma_sf_classify(esz, af, NULL, &sna);
  int kb = uk_ma_sf_classify(esz, bf, NULL, &snb);
  if (ka == UK_MA_SF_KIND_NAN || kb == UK_MA_SF_KIND_NAN) {
    if (sna || snb || op >= UK_MA_SF_PRED_ACGE)
      *flags |= UK_MA_SF_IOC;
    *out = 0;
    return 0;
  }
  if (op >= UK_MA_SF_PRED_ACGE) {
    af &= ~(1ULL << (esz - 1));
    bf &= ~(1ULL << (esz - 1));
  }
  int cmp = uk_ma_sf_value_cmp(esz, af, bf);
  int res = op == UK_MA_SF_PRED_EQ ? cmp == 0
            : op == UK_MA_SF_PRED_GE ||
                  op == UK_MA_SF_PRED_ACGE ? cmp >= 0
                                           : cmp > 0;
  *out = res ? (esz == 64 ? ~0ULL : (1ULL << esz) - 1) : 0;
  return 0;
}

/* ---- phase34: FCVTXN round-to-odd + FAMAX/FAMIN ----
 * Reconciled with the A64 interpreter face notes: FCVTXN is
 * the narrowing FP->FP conversion with round-to-odd (an
 * inexact result is forced to an odd significand, so a tiny
 * inexact result gives the smallest subnormal rather than
 * zero and an overflowing result gives the largest finite
 * with OFC+IXC, never Inf -- the phase34 fix in
 * uk_ma_sf_round above; the BF16 RODD_INF face that does
 * overflow to Inf is a different mode and is not this one).
 * FAMAX/FAMIN (FEAT_FAMINMAX) return the larger/smaller
 * absolute value with the sign cleared; NaN propagation is
 * the arithmetic face (first sNaN else first qNaN, quieted
 * unless DN, AH default NaN sign set), input flush follows
 * the phase27 face and a flushed subnormal counts as +0.
 * Reconciliation/account only: not wired into the
 * interpreter or any guest hot path. */
/* FCVTXN face: narrowing conversion only (dst < src), the
 * FPCR rounding mode is ignored in favour of round-to-odd;
 * the half end is never flushed, as in uk_ma_sf_cvt. */
static inline int uk_ma_sf_cvt_xn(unsigned dst_esz,
                                  unsigned src_esz, uint64_t a,
                                  uint32_t fpcr, uint64_t *out,
                                  unsigned *flags) {
  unsigned sp, dp; int sbias, dbias;
  if (!out || !flags || uk_ma_sf_fmt(src_esz, &sp, &sbias) ||
      uk_ma_sf_fmt(dst_esz, &dp, &dbias))
    return -1;
  if (dst_esz >= src_esz) return -1; /* narrowing only */
  return uk_ma_sf_cvt(dst_esz, src_esz, a, (int)UK_MA_SF_RODD,
                      fpcr, out, flags);
}
/* FAMAX (want_max=1) / FAMIN (want_max=0) face. */
static inline int uk_ma_sf_famaxmin(unsigned esz, uint64_t a,
                                    uint64_t b, int want_max,
                                    uint32_t fpcr,
                                    uint64_t *out,
                                    unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!out || !flags || uk_ma_sf_fmt(esz, &p, &bias))
    return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  want_max = !!want_max;
  if (uk_ma_sf_nan2(esz, a, b, &env, out, flags)) return 0;
  uint64_t af = a, bf = b;
  unsigned fa = 0, fb = 0;
  if (uk_ma_sf_input_flush(esz, a, fpcr, &af, &fa)) return -1;
  if (uk_ma_sf_input_flush(esz, b, fpcr, &bf, &fb)) return -1;
  *flags = fa | fb;
  /* Absolute bit patterns are monotone (Inf above finite
   * above subnormal above zero); a flushed subnormal has
   * already become signed zero, whose absolute form is +0. */
  uint64_t aa = af & ~(1ULL << (esz - 1));
  uint64_t bb = bf & ~(1ULL << (esz - 1));
  *out = want_max ? (aa >= bb ? aa : bb)
                  : (aa <= bb ? aa : bb);
  return 0;
}

/* ---- phase35: FADD/FSUB/FMUL basic arithmetic ----
 * The remaining scalar arithmetic faces, reconciled with the
 * A64 interpreter face (src/uk_arm64.c a64_fp_binop): input
 * flush applies first (IDC survives into a NaN result), NaN
 * propagation is the arithmetic face (first sNaN else first
 * qNaN, quieted unless DN, AH default NaN sign set) and the
 * FSUB NaN sign is not flipped; inf + -inf and 0 * inf are
 * invalid (IOC, default NaN); an exact-zero sum keeps the
 * common sign, opposite signs give +0 except RM gives -0;
 * a zero product takes the xor sign. The exact sum reuses
 * the phase29 384-bit window (uk_ma_sf_fma_exact with the
 * first operand as the product term), the exact product
 * reuses uk_ma_sf_mul128; both round once through
 * uk_ma_sf_round with the arithmetic output-flush face
 * (half FZ16, single/double FZ). Reconciliation/account
 * only: not wired into the interpreter or any guest hot
 * path. */
/* FADD (sub=0) / FSUB (sub=1) face. */
static inline int uk_ma_sf_addsub(unsigned esz, uint64_t a,
                                  uint64_t b, int sub,
                                  uint32_t fpcr, uint64_t *out,
                                  unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!out || !flags || uk_ma_sf_fmt(esz, &p, &bias))
    return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  sub = !!sub;
  uint64_t af = a, bf = b;
  unsigned fa = 0, fb = 0;
  if (uk_ma_sf_input_flush(esz, a, fpcr, &af, &fa)) return -1;
  if (uk_ma_sf_input_flush(esz, b, fpcr, &bf, &fb)) return -1;
  *flags = fa | fb;
  unsigned nf = 0;
  if (uk_ma_sf_nan2(esz, a, b, &env, out, &nf)) {
    *flags |= nf;
    return 0;
  }
  int sa = 0, sb = 0;
  int ka = uk_ma_sf_classify(esz, af, &sa, NULL);
  int kb = uk_ma_sf_classify(esz, bf, &sb, NULL);
  int sbe = sb ^ sub; /* effective second-operand sign */
  if (ka == UK_MA_SF_KIND_INF || kb == UK_MA_SF_KIND_INF) {
    if (ka == UK_MA_SF_KIND_INF && kb == UK_MA_SF_KIND_INF &&
        sa != sbe) {
      *flags |= UK_MA_SF_IOC;
      *out = uk_ma_sf_default_nan(esz, env.ah);
      return 0;
    }
    int sign = ka == UK_MA_SF_KIND_INF ? sa : sbe;
    *out = ((uint64_t)sign << (esz - 1)) |
           ((uint64_t)(2 * bias + 1) << (p - 1));
    return 0;
  }
  uint64_t ma = 0, mb = 0;
  int ea = 0, eb = 0;
  uk_ma_sf_unpack(esz, af, NULL, &ma, &ea);
  uk_ma_sf_unpack(esz, bf, NULL, &mb, &eb);
  int sign = 0, e = 0, sticky = 0;
  uint64_t mag = 0;
  if (uk_ma_sf_fma_exact(sa, 0, ma, ea, sbe, mb, eb,
                         &sign, &mag, &e, &sticky)) {
    int zs = sa == sbe ? sa : env.rmode == UK_MA_SF_RM;
    *out = (uint64_t)zs << (esz - 1);
    return 0;
  }
  unsigned rf = 0;
  int rc = uk_ma_sf_round(esz, sign, mag, e, sticky,
                          env.rmode,
                          uk_ma_sf_out_fz(esz, &env),
                          out, &rf);
  *flags |= rf;
  return rc;
}
/* FMUL face: exact product, 0 * inf invalid (unlike FMULX). */
static inline int uk_ma_sf_mul(unsigned esz, uint64_t a,
                               uint64_t b, uint32_t fpcr,
                               uint64_t *out,
                               unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!out || !flags || uk_ma_sf_fmt(esz, &p, &bias))
    return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  uint64_t af = a, bf = b;
  unsigned fa = 0, fb = 0;
  if (uk_ma_sf_input_flush(esz, a, fpcr, &af, &fa)) return -1;
  if (uk_ma_sf_input_flush(esz, b, fpcr, &bf, &fb)) return -1;
  *flags = fa | fb;
  unsigned nf = 0;
  if (uk_ma_sf_nan2(esz, a, b, &env, out, &nf)) {
    *flags |= nf;
    return 0;
  }
  int sa = 0, sb = 0;
  int ka = uk_ma_sf_classify(esz, af, &sa, NULL);
  int kb = uk_ma_sf_classify(esz, bf, &sb, NULL);
  int sign = sa ^ sb;
  uint64_t sign_bit = (uint64_t)sign << (esz - 1);
  if ((ka == UK_MA_SF_KIND_ZERO && kb == UK_MA_SF_KIND_INF) ||
      (ka == UK_MA_SF_KIND_INF && kb == UK_MA_SF_KIND_ZERO)) {
    *flags |= UK_MA_SF_IOC;
    *out = uk_ma_sf_default_nan(esz, env.ah);
    return 0;
  }
  if (ka == UK_MA_SF_KIND_INF || kb == UK_MA_SF_KIND_INF) {
    *out = sign_bit | ((uint64_t)(2 * bias + 1) << (p - 1));
    return 0;
  }
  if (ka == UK_MA_SF_KIND_ZERO || kb == UK_MA_SF_KIND_ZERO) {
    *out = sign_bit;
    return 0;
  }
  uint64_t ma = 0, mb = 0;
  int ea = 0, eb = 0;
  uk_ma_sf_unpack(esz, af, NULL, &ma, &ea);
  uk_ma_sf_unpack(esz, bf, NULL, &mb, &eb);
  uint64_t phi = 0, plo = 0;
  uk_ma_sf_mul128(ma, mb, &phi, &plo);
  uint64_t mag;
  int e, sticky;
  if (phi >> 63) {
    mag = phi; e = ea + eb + 64; sticky = plo != 0;
  } else {
    mag = (phi << 1) | (plo >> 63);
    e = ea + eb + 63; sticky = (plo << 1) != 0;
  }
  unsigned rf = 0;
  int rc = uk_ma_sf_round(esz, sign, mag, e, sticky,
                          env.rmode,
                          uk_ma_sf_out_fz(esz, &env),
                          out, &rf);
  *flags |= rf;
  return rc;
}

/* ---- phase36: pairwise / across-lanes FP reduction ----
 * FADDP/FMAXP/FMINP/FMAXNMP/FMINNMP (vector pairwise and
 * scalar two-lane forms) and FMAXV/FMINV/FMAXNMV/FMINNMV
 * (across lanes), mirroring the interpreter face
 * (src/uk_arm64.c a64_fp_reduce_rec): the across-lanes tree
 * splits the lane range in half recursively, so the pairing
 * order decides NaN payload selection, double-zero sign and
 * the AH second-operand face; flags accumulate by OR over
 * every pairwise step, each step re-applying the phase29/35
 * binop face (input flush included). Vector pairwise pairs
 * adjacent lanes of the Vn:Vm concatenation. Account only:
 * not wired into the interpreter or any guest hot path. */
#define UK_MA_SF_PW_ADD 0
#define UK_MA_SF_PW_MAX 1
#define UK_MA_SF_PW_MIN 2
#define UK_MA_SF_PW_MAXNM 3
#define UK_MA_SF_PW_MINNM 4
static inline int uk_ma_sf_pw_step(unsigned esz, int op,
                                   uint64_t a, uint64_t b,
                                   uint32_t fpcr,
                                   uint64_t *out,
                                   unsigned *flags) {
  switch (op) {
  case UK_MA_SF_PW_ADD:
    return uk_ma_sf_addsub(esz, a, b, 0, fpcr, out, flags);
  case UK_MA_SF_PW_MAX:
    return uk_ma_sf_maxmin(esz, a, b, 1, 0, fpcr, out, flags);
  case UK_MA_SF_PW_MIN:
    return uk_ma_sf_maxmin(esz, a, b, 0, 0, fpcr, out, flags);
  case UK_MA_SF_PW_MAXNM:
    return uk_ma_sf_maxmin(esz, a, b, 1, 1, fpcr, out, flags);
  case UK_MA_SF_PW_MINNM:
    return uk_ma_sf_maxmin(esz, a, b, 0, 1, fpcr, out, flags);
  default:
    return -1;
  }
}
/* Across-lanes reduction over n lanes (n = 2, 4 or 8; the
 * scalar pairwise form is n = 2). op is MAX/MIN/MAXNM/MINNM
 * (no FADDV face exists). Recursive half-split pairing. */
static inline int uk_ma_sf_reduce(unsigned esz,
                                  const uint64_t *vals,
                                  unsigned n, int op,
                                  uint32_t fpcr,
                                  uint64_t *out,
                                  unsigned *flags) {
  unsigned p; int bias;
  if (!vals || !out || !flags ||
      uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (op < UK_MA_SF_PW_MAX || op > UK_MA_SF_PW_MINNM)
    return -1;
  if (n != 2 && n != 4 && n != 8) return -1;
  uint64_t cur[8], nxt[8];
  for (unsigned i = 0; i < n; i++) cur[i] = vals[i];
  *flags = 0;
  /* Half-split tree: each level pairs adjacent results,
   * which is the recursive split order ((0,1),(2,3),...). */
  for (unsigned m = n; m > 1; m >>= 1) {
    for (unsigned i = 0; i < m / 2; i++) {
      unsigned sf = 0;
      int rc = uk_ma_sf_pw_step(esz, op, cur[2 * i],
                                cur[2 * i + 1], fpcr,
                                &nxt[i], &sf);
      if (rc) return rc;
      *flags |= sf;
    }
    for (unsigned i = 0; i < m / 2; i++) cur[i] = nxt[i];
  }
  *out = cur[0];
  return 0;
}
/* Vector pairwise: out[i] pairs adjacent lanes of the
 * Vn:Vm concatenation; lanes = 2 or 4 per source vector,
 * out receives lanes results. op is ADD/MAX/MIN/MAXNM/
 * MINNM. */
static inline int uk_ma_sf_pairwise_vec(unsigned esz,
                                        const uint64_t *vn,
                                        const uint64_t *vm,
                                        unsigned lanes, int op,
                                        uint32_t fpcr,
                                        uint64_t *out,
                                        unsigned *flags) {
  unsigned p; int bias;
  if (!vn || !vm || !out || !flags ||
      uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (op < UK_MA_SF_PW_ADD || op > UK_MA_SF_PW_MINNM)
    return -1;
  if (lanes != 2 && lanes != 4) return -1;
  uint64_t cat[8];
  for (unsigned i = 0; i < lanes; i++) {
    cat[i] = vn[i];
    cat[lanes + i] = vm[i];
  }
  *flags = 0;
  for (unsigned i = 0; i < lanes; i++) {
    unsigned sf = 0;
    int rc = uk_ma_sf_pw_step(esz, op, cat[2 * i],
                              cat[2 * i + 1], fpcr,
                              &out[i], &sf);
    if (rc) return rc;
    *flags |= sf;
  }
  return 0;
}

/* ---- phase37: FSCALE (FPScale) reconciliation face ----
 * a * 2^scale with scale a signed integer, mirroring the
 * interpreter face (src/uk_arm64.c a64_sve_fscale, SVE/SME
 * FSCALE and the FP8/BFSCALE multi-vector forms share it):
 * NaN propagates through the phase27 NaN face (sNaN raises
 * IOC, DN gives the default NaN), inf and signed zero pass
 * through at any scale, a subnormal input flushed by the
 * phase27 input face becomes signed zero before scaling,
 * and a finite nonzero operand is exponent-shifted and
 * rounded once by uk_ma_sf_round (overflow to inf/max
 * finite and underflow to subnormal/zero by RMode/sign,
 * FTZ output flush raising UFC only). The scale is clamped
 * to +-4096 exactly as the interpreter clamps it; every
 * format's exponent range is far inside that, so the clamp
 * never changes the rounded result. Account only: not
 * wired into the interpreter or any guest hot path. */
static inline int uk_ma_sf_fscale(unsigned esz, uint64_t a,
                                  int64_t scale,
                                  uint32_t fpcr,
                                  uint64_t *out,
                                  unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!out || !flags || uk_ma_sf_fmt(esz, &p, &bias))
    return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  int sa = 0, sna = 0;
  int ka = uk_ma_sf_classify(esz, a, &sa, &sna);
  *flags = 0;
  if (ka == UK_MA_SF_KIND_NAN) {
    if (sna) *flags |= UK_MA_SF_IOC;
    return uk_ma_sf_nan_result(esz, a, env.dn, env.ah, out);
  }
  unsigned fa = 0;
  if (uk_ma_sf_input_flush(esz, a, fpcr, &a, &fa)) return -1;
  *flags = fa;
  uint64_t m = 0;
  int e = 0;
  ka = uk_ma_sf_unpack(esz, a, &sa, &m, &e);
  if (ka == UK_MA_SF_KIND_INF) {
    *out = ((uint64_t)sa << (esz - 1)) |
           ((uint64_t)(2 * bias + 1) << (p - 1));
    return 0;
  }
  if (ka == UK_MA_SF_KIND_ZERO) {
    *out = (uint64_t)sa << (esz - 1);
    return 0;
  }
  if (scale > 4096) scale = 4096;
  if (scale < -4096) scale = -4096;
  unsigned rf = 0;
  int rc = uk_ma_sf_round(esz, sa, m, e + (int)scale, 0,
                          env.rmode,
                          uk_ma_sf_out_fz(esz, &env),
                          out, &rf);
  *flags |= rf;
  return rc;
}
/* Vector FSCALE: lanes = 2, 4 or 8; each scale lane is the
 * signed integer held in the same element width as the FP
 * operand (sign-extended from esz bits, as the interpreter
 * reads the Zn lane), flags accumulate by OR over lanes.
 * Unpredicated face only: inactive-lane preservation is the
 * caller's, not modelled here. */
static inline int uk_ma_sf_fscale_vec(unsigned esz,
                                      const uint64_t *vals,
                                      const uint64_t *scales,
                                      unsigned lanes,
                                      uint32_t fpcr,
                                      uint64_t *out,
                                      unsigned *flags) {
  unsigned p; int bias;
  if (!vals || !scales || !out || !flags ||
      uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (lanes != 2 && lanes != 4 && lanes != 8) return -1;
  *flags = 0;
  for (unsigned i = 0; i < lanes; i++) {
    uint64_t sb = scales[i];
    int64_t scale;
    if (esz == 64) scale = (int64_t)sb;
    else if (sb & (1ULL << (esz - 1)))
      scale = (int64_t)(sb | (~0ULL << esz));
    else
      scale = (int64_t)(sb & ((1ULL << esz) - 1));
    unsigned sf = 0;
    int rc = uk_ma_sf_fscale(esz, vals[i], scale, fpcr,
                             &out[i], &sf);
    if (rc) return rc;
    *flags |= sf;
  }
  return 0;
}

/* ---- phase38: SVE sequential predicated FP reduction
 * and predicated FSCALE inactive-lane face ----
 * The SVE across-lanes reductions accumulate active
 * elements strictly in lane order (interpreter face
 * src/uk_arm64.c A64_SVE_FRED, QEMU-differentialled
 * there), unlike the phase36 half-split tree: FADDV
 * starts from +0, FADDA from the accumulator operand,
 * FMAXV/FMINV from -inf/+inf, FMAXNMV/FMINNMV from the
 * default NaN. An empty predicate yields exactly that
 * identity (FADDA returns the accumulator bit pattern
 * untouched, even an sNaN, with no flags). Each active
 * step re-applies the phase35/29 binop face (input flush
 * included) and flags accumulate by OR. For the NM forms
 * an all-active-NaN reduction returns the processed form
 * of the first active NaN (payload kept, DN default),
 * not the identity default NaN; step flags (an sNaN IOC)
 * still accumulate. The predicated FSCALE vector face
 * evaluates active lanes only: an inactive lane takes
 * the destination input (merging) or zero (zeroing) and
 * its operand/scale are never evaluated, so an inactive
 * sNaN raises nothing. Account only: not wired into the
 * interpreter or any guest hot path. */
#define UK_MA_SF_RED_ADDV 0
#define UK_MA_SF_RED_ADDA 1
#define UK_MA_SF_RED_MAXV 2
#define UK_MA_SF_RED_MINV 3
#define UK_MA_SF_RED_MAXNMV 4
#define UK_MA_SF_RED_MINNMV 5
/* Sequential predicated reduction over n lanes
 * (1 <= n <= 16, any count: the active set is arbitrary
 * under pred anyway); pred bit i gates lane i, bits at
 * or above n are ignored. acc_in is read only for
 * FADDA. */
static inline int uk_ma_sf_reduce_seq(unsigned esz,
                                      const uint64_t *vals,
                                      unsigned pred,
                                      unsigned n, int op,
                                      uint64_t acc_in,
                                      uint32_t fpcr,
                                      uint64_t *out,
                                      unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!vals || !out || !flags ||
      uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  if (op < UK_MA_SF_RED_ADDV || op > UK_MA_SF_RED_MINNMV)
    return -1;
  if (n < 1 || n > 16) return -1;
  int pw = op == UK_MA_SF_RED_ADDV ||
                   op == UK_MA_SF_RED_ADDA
               ? UK_MA_SF_PW_ADD
           : op == UK_MA_SF_RED_MAXV ? UK_MA_SF_PW_MAX
           : op == UK_MA_SF_RED_MINV ? UK_MA_SF_PW_MIN
           : op == UK_MA_SF_RED_MAXNMV
               ? UK_MA_SF_PW_MAXNM
               : UK_MA_SF_PW_MINNM;
  uint64_t acc;
  if (op == UK_MA_SF_RED_ADDV) acc = 0;
  else if (op == UK_MA_SF_RED_ADDA) acc = acc_in;
  else if (op == UK_MA_SF_RED_MAXV ||
           op == UK_MA_SF_RED_MINV) {
    acc = (uint64_t)(2 * bias + 1) << (p - 1);
    if (op == UK_MA_SF_RED_MAXV) acc |= 1ULL << (esz - 1);
  } else acc = uk_ma_sf_default_nan(esz, env.ah);
  *flags = 0;
  uint64_t nm_first = 0;
  int nm_nan = 0, nm_nonan = 0;
  for (unsigned i = 0; i < n; i++) {
    if (!(pred & (1u << i))) continue;
    if (op == UK_MA_SF_RED_MAXNMV ||
        op == UK_MA_SF_RED_MINNMV) {
      if (uk_ma_sf_classify(esz, vals[i], NULL, NULL) ==
          UK_MA_SF_KIND_NAN) {
        if (!nm_nan) nm_first = vals[i];
        nm_nan = 1;
      } else nm_nonan = 1;
    }
    unsigned sf = 0;
    uint64_t nxt = 0;
    int rc = uk_ma_sf_pw_step(esz, pw, acc, vals[i], fpcr,
                              &nxt, &sf);
    if (rc) return rc;
    acc = nxt;
    *flags |= sf;
  }
  if (nm_nan && !nm_nonan) {
    int rc = uk_ma_sf_nan_result(esz, nm_first, env.dn,
                                 env.ah, &acc);
    if (rc) return rc;
  }
  *out = acc;
  return 0;
}
/* Predicated vector FSCALE: lanes = 2, 4 or 8, pred bit
 * i gates lane i (bits at or above lanes ignored).
 * Inactive lanes take dst_in[i] (merging, dst_in
 * required) or zero (zeroing, dst_in may be NULL) and
 * are not evaluated. Validation precedes any write. */
static inline int uk_ma_sf_fscale_vec_pred(
    unsigned esz, const uint64_t *vals,
    const uint64_t *scales, const uint64_t *dst_in,
    unsigned pred, unsigned lanes, int zeroing,
    uint32_t fpcr, uint64_t *out, unsigned *flags) {
  unsigned p; int bias;
  if (!vals || !scales || !out || !flags ||
      uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (lanes != 2 && lanes != 4 && lanes != 8) return -1;
  if (!zeroing && !dst_in) return -1;
  *flags = 0;
  for (unsigned i = 0; i < lanes; i++) {
    if (!(pred & (1u << i))) {
      out[i] = zeroing ? 0 : dst_in[i];
      continue;
    }
    uint64_t sb = scales[i];
    int64_t scale;
    if (esz == 64) scale = (int64_t)sb;
    else if (sb & (1ULL << (esz - 1)))
      scale = (int64_t)(sb | (~0ULL << esz));
    else
      scale = (int64_t)(sb & ((1ULL << esz) - 1));
    unsigned sf = 0;
    int rc = uk_ma_sf_fscale(esz, vals[i], scale, fpcr,
                             &out[i], &sf);
    if (rc) return rc;
    *flags |= sf;
  }
  return 0;
}

/* Predicated vector binary op (SVE FADD/FSUB/FMUL/FMAX/
 * FMIN/FMAXNM/FMINNM predicated forms): lanes = 2, 4 or
 * 8, pred bit i gates lane i (bits at or above lanes
 * ignored). Active lanes re-apply the phase35 addsub /
 * mul / maxmin faces, flags OR across lanes. Inactive
 * lanes take dst_in[i] (merging, dst_in required) or
 * zero (zeroing, dst_in may be NULL); neither operand
 * is evaluated there, so an inactive sNaN raises
 * nothing. Validation precedes any write. Account only:
 * not wired into the interpreter or any guest hot path. */
#define UK_MA_SF_VOP_ADD 0
#define UK_MA_SF_VOP_SUB 1
#define UK_MA_SF_VOP_MUL 2
#define UK_MA_SF_VOP_MAX 3
#define UK_MA_SF_VOP_MIN 4
#define UK_MA_SF_VOP_MAXNM 5
#define UK_MA_SF_VOP_MINNM 6
static inline int uk_ma_sf_binop_vec_pred(
    unsigned esz, const uint64_t *a, const uint64_t *b,
    const uint64_t *dst_in, unsigned pred, unsigned lanes,
    int op, int zeroing, uint32_t fpcr, uint64_t *out,
    unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!a || !b || !out || !flags ||
      uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  if (op < UK_MA_SF_VOP_ADD || op > UK_MA_SF_VOP_MINNM)
    return -1;
  if (lanes != 2 && lanes != 4 && lanes != 8) return -1;
  if (!zeroing && !dst_in) return -1;
  *flags = 0;
  for (unsigned i = 0; i < lanes; i++) {
    if (!(pred & (1u << i))) {
      out[i] = zeroing ? 0 : dst_in[i];
      continue;
    }
    unsigned sf = 0;
    int rc;
    switch (op) {
    case UK_MA_SF_VOP_ADD:
    case UK_MA_SF_VOP_SUB:
      rc = uk_ma_sf_addsub(esz, a[i], b[i],
                           op == UK_MA_SF_VOP_SUB, fpcr,
                           &out[i], &sf);
      break;
    case UK_MA_SF_VOP_MUL:
      rc = uk_ma_sf_mul(esz, a[i], b[i], fpcr, &out[i],
                        &sf);
      break;
    default:
      rc = uk_ma_sf_maxmin(
          esz, a[i], b[i],
          op == UK_MA_SF_VOP_MAX ||
              op == UK_MA_SF_VOP_MAXNM,
          op == UK_MA_SF_VOP_MAXNM ||
              op == UK_MA_SF_VOP_MINNM,
          fpcr, &out[i], &sf);
      break;
    }
    if (rc) return rc;
    *flags |= sf;
  }
  return 0;
}

/* Predicated vector FMA (SVE FMLA/FMLS/FNMLA/FNMLS
 * predicated forms, account face with a separate addend
 * vector: FMLA is add=dst_in at the call site): lanes =
 * 2, 4 or 8, pred bit i gates lane i (bits at or above
 * lanes ignored). Active lanes re-apply the scalar
 * uk_ma_sf_fma face (single rounding of the exact
 * addend +/- n*m sum, neg/sub per op), flags OR across
 * lanes. Inactive lanes take dst_in[i] (merging,
 * dst_in required) or zero (zeroing, dst_in may be
 * NULL); no operand is evaluated there, so an inactive
 * sNaN in add/n/m raises nothing. Validation precedes
 * any write. Account only: not wired into the
 * interpreter or any guest hot path. */
#define UK_MA_SF_VFMA_MLA 0
#define UK_MA_SF_VFMA_MLS 1
#define UK_MA_SF_VFMA_NMLA 2
#define UK_MA_SF_VFMA_NMLS 3
static inline int uk_ma_sf_fma_vec_pred(
    unsigned esz, const uint64_t *add, const uint64_t *n,
    const uint64_t *m, const uint64_t *dst_in,
    unsigned pred, unsigned lanes, int op, int zeroing,
    uint32_t fpcr, uint64_t *out, unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!add || !n || !m || !out || !flags ||
      uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  if (op < UK_MA_SF_VFMA_MLA || op > UK_MA_SF_VFMA_NMLS)
    return -1;
  if (lanes != 2 && lanes != 4 && lanes != 8) return -1;
  if (!zeroing && !dst_in) return -1;
  int neg = op >= UK_MA_SF_VFMA_NMLA;
  int sub = op == UK_MA_SF_VFMA_MLS ||
            op == UK_MA_SF_VFMA_NMLS;
  *flags = 0;
  for (unsigned i = 0; i < lanes; i++) {
    if (!(pred & (1u << i))) {
      out[i] = zeroing ? 0 : dst_in[i];
      continue;
    }
    unsigned sf = 0;
    int rc = uk_ma_sf_fma(esz, add[i], n[i], m[i], neg,
                          sub, fpcr, &out[i], &sf);
    if (rc) return rc;
    *flags |= sf;
  }
  return 0;
}

/* Predicated vector unary op (SVE FABS/FNEG/FSQRT
 * predicated forms): lanes = 2, 4 or 8, pred bit i
 * gates lane i (bits at or above lanes ignored).
 * FABS/FNEG are pure sign-bit faces on the esz bits:
 * payload preserved (an active sNaN is neither quieted
 * nor flagged), DN/FZ/AH do not apply, flags never
 * raised. FSQRT re-applies the scalar uk_ma_sf_sqrt
 * face (input flush IDC, sNaN IOC + NaN result,
 * negative IOC + default NaN, sqrt(-0) = -0), flags OR
 * across lanes. Inactive lanes take dst_in[i] (merging,
 * dst_in required) or zero (zeroing, dst_in may be
 * NULL); the operand is not evaluated there, so an
 * inactive sNaN raises nothing. Validation precedes any
 * write. Account only: not wired into the interpreter
 * or any guest hot path. */
#define UK_MA_SF_VUN_ABS 0
#define UK_MA_SF_VUN_NEG 1
#define UK_MA_SF_VUN_SQRT 2
static inline int uk_ma_sf_unary_vec_pred(
    unsigned esz, const uint64_t *a, const uint64_t *dst_in,
    unsigned pred, unsigned lanes, int op, int zeroing,
    uint32_t fpcr, uint64_t *out, unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!a || !out || !flags ||
      uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  if (op < UK_MA_SF_VUN_ABS || op > UK_MA_SF_VUN_SQRT)
    return -1;
  if (lanes != 2 && lanes != 4 && lanes != 8) return -1;
  if (!zeroing && !dst_in) return -1;
  uint64_t mask = esz == 64 ? ~0ULL : ((1ULL << esz) - 1);
  uint64_t sign_bit = 1ULL << (esz - 1);
  *flags = 0;
  for (unsigned i = 0; i < lanes; i++) {
    if (!(pred & (1u << i))) {
      out[i] = zeroing ? 0 : dst_in[i];
      continue;
    }
    if (op == UK_MA_SF_VUN_SQRT) {
      unsigned sf = 0;
      int rc = uk_ma_sf_sqrt(esz, a[i], fpcr, &out[i], &sf);
      if (rc) return rc;
      *flags |= sf;
    } else if (op == UK_MA_SF_VUN_ABS) {
      out[i] = a[i] & mask & ~sign_bit;
    } else {
      out[i] = (a[i] ^ sign_bit) & mask;
    }
  }
  return 0;
}

/* Predicated vector FCVT (SVE FCVT/FCVTXN predicated
 * forms): lanes = 2, 4 or 8, pred bit i gates lane i
 * (bits at or above lanes ignored). xn = 0 re-applies
 * the scalar uk_ma_sf_cvt face (FPCR rounding mode,
 * half end never flushed, NaN payload shifted and
 * quieted, sNaN IOC, DN default NaN); xn = 1 is the
 * FCVTXN face (narrowing only, dst_esz < src_esz,
 * round-to-odd, overflow gives the largest finite),
 * re-applying uk_ma_sf_cvt_xn. Flags OR across active
 * lanes. Inactive lanes take dst_in[i] (merging,
 * dst_in required) or zero (zeroing, dst_in may be
 * NULL); the operand is not evaluated there, so an
 * inactive sNaN raises nothing. Validation precedes
 * any write. Account only: not wired into the
 * interpreter or any guest hot path. */
static inline int uk_ma_sf_cvt_vec_pred(
    unsigned dst_esz, unsigned src_esz, const uint64_t *a,
    const uint64_t *dst_in, unsigned pred, unsigned lanes,
    int xn, int zeroing, uint32_t fpcr, uint64_t *out,
    unsigned *flags) {
  unsigned sp, dp; int sbias, dbias;
  uk_ma_sf_env_t env;
  if (!a || !out || !flags ||
      uk_ma_sf_fmt(src_esz, &sp, &sbias) ||
      uk_ma_sf_fmt(dst_esz, &dp, &dbias))
    return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  if (xn && dst_esz >= src_esz) return -1;
  if (lanes != 2 && lanes != 4 && lanes != 8) return -1;
  if (!zeroing && !dst_in) return -1;
  *flags = 0;
  for (unsigned i = 0; i < lanes; i++) {
    if (!(pred & (1u << i))) {
      out[i] = zeroing ? 0 : dst_in[i];
      continue;
    }
    unsigned sf = 0;
    int rc = xn ? uk_ma_sf_cvt_xn(dst_esz, src_esz, a[i],
                                  fpcr, &out[i], &sf)
                : uk_ma_sf_cvt(dst_esz, src_esz, a[i], -1,
                               fpcr, &out[i], &sf);
    if (rc) return rc;
    *flags |= sf;
  }
  return 0;
}

/* Predicated vector FRINT (SVE FRINTN/P/M/Z/A/X/I
 * predicated forms plus the ZX account face): lanes =
 * 2, 4 or 8, pred bit i gates lane i (bits at or above
 * lanes ignored). Each active lane re-applies the scalar
 * uk_ma_sf_frint face (mode 0=N 1=P 2=M 3=Z 4=A ties
 * away 5=X FPCR+IXC 6=I FPCR no IXC 7=Z+IXC; input
 * flush IDC/FZ16/FIZ faces, sNaN IOC + quieted payload,
 * DN default NaN, zero sign preserved, integral and inf
 * pass through). Flags OR across active lanes. Inactive
 * lanes take dst_in[i] (merging, dst_in required) or
 * zero (zeroing, dst_in may be NULL); the operand is
 * not evaluated there, so an inactive sNaN raises
 * nothing. Validation precedes any write. Account
 * only: not wired into the interpreter or any guest
 * hot path. */
static inline int uk_ma_sf_frint_vec_pred(
    unsigned esz, const uint64_t *a, const uint64_t *dst_in,
    unsigned pred, unsigned lanes, unsigned mode,
    int zeroing, uint32_t fpcr, uint64_t *out,
    unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!a || !out || !flags ||
      uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  if (mode > UK_MA_SF_FRINT_ZX) return -1;
  if (lanes != 2 && lanes != 4 && lanes != 8) return -1;
  if (!zeroing && !dst_in) return -1;
  *flags = 0;
  for (unsigned i = 0; i < lanes; i++) {
    if (!(pred & (1u << i))) {
      out[i] = zeroing ? 0 : dst_in[i];
      continue;
    }
    unsigned sf = 0;
    int rc = uk_ma_sf_frint(esz, a[i], mode, fpcr,
                            &out[i], &sf);
    if (rc) return rc;
    *flags |= sf;
  }
  return 0;
}

/* Predicated vector FP->integer (SVE FCVTZS/ZU/PS/PU/
 * MS/MU/AS/AU predicated forms plus the FPCR-mode
 * account face): lanes = 2, 4 or 8, pred bit i gates
 * lane i (bits at or above lanes ignored). Each active
 * lane re-applies the scalar uk_ma_sf_to_int face
 * (mode UK_MA_SF_CVT_FPCR/RZ/RP/RM/AS, width 32/64,
 * signed/unsigned, result raw width bits zero-extended;
 * NaN gives 0 + IOC, out-of-range saturates + IOC,
 * discarded fraction IXC, input flush IDC first).
 * Flags OR across active lanes. Inactive lanes take
 * dst_in[i] (merging, dst_in required) or zero
 * (zeroing, dst_in may be NULL); the operand is not
 * evaluated there, so an inactive NaN/inf raises
 * nothing. All parameters validate before any write,
 * so a bad call leaves out untouched. Fixed-point
 * fbits scaling is the separate phase45 face below.
 * Account only: not wired into the interpreter or any
 * guest hot path. */
static inline int uk_ma_sf_to_int_vec_pred(
    unsigned esz, const uint64_t *a, const uint64_t *dst_in,
    unsigned pred, unsigned lanes, int is_signed,
    unsigned width, unsigned mode, int zeroing,
    uint32_t fpcr, uint64_t *out, unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!a || !out || !flags ||
      uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  if (width != 32 && width != 64) return -1;
  if (mode > UK_MA_SF_CVT_AS) return -1;
  if (lanes != 2 && lanes != 4 && lanes != 8) return -1;
  if (!zeroing && !dst_in) return -1;
  *flags = 0;
  for (unsigned i = 0; i < lanes; i++) {
    if (!(pred & (1u << i))) {
      out[i] = zeroing ? 0 : dst_in[i];
      continue;
    }
    unsigned sf = 0;
    int rc = uk_ma_sf_to_int(esz, a[i], fpcr, is_signed,
                             width, mode, &out[i], &sf);
    if (rc) return rc;
    *flags |= sf;
  }
  return 0;
}

/* Predicated vector integer->FP (SVE SCVTF/UCVTF
 * predicated forms, incl. fixed-point fbits scaling):
 * lanes = 2, 4 or 8, pred bit i gates lane i (bits at
 * or above lanes ignored). Each active lane re-applies
 * the scalar uk_ma_sf_from_int face (integer masked to
 * width 1..64, sign-extended when signed, scaled by
 * 2^-fbits with fbits 0..64, rounded by FPCR RMode,
 * arithmetic output flush FZ single/double and FZ16
 * half raising UFC only; overflow OFC+IXC with the
 * result picked by RMode/sign, tiny inexact UFC+IXC,
 * exact subnormal unflagged unless flushed). Flags OR
 * across active lanes. Inactive lanes take dst_in[i]
 * (merging, dst_in required) or zero (zeroing, dst_in
 * may be NULL); the operand is not evaluated there.
 * All parameters validate before any write, so a bad
 * call leaves out untouched. Account only: not wired
 * into the interpreter or any guest hot path. */
static inline int uk_ma_sf_from_int_vec_pred(
    unsigned esz, const uint64_t *a, const uint64_t *dst_in,
    unsigned pred, unsigned lanes, int uns, unsigned width,
    int fbits, int zeroing, uint32_t fpcr, uint64_t *out,
    unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!a || !out || !flags ||
      uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  if (width < 1 || width > 64) return -1;
  if (fbits < 0 || fbits > 64) return -1;
  if (lanes != 2 && lanes != 4 && lanes != 8) return -1;
  if (!zeroing && !dst_in) return -1;
  *flags = 0;
  for (unsigned i = 0; i < lanes; i++) {
    if (!(pred & (1u << i))) {
      out[i] = zeroing ? 0 : dst_in[i];
      continue;
    }
    unsigned sf = 0;
    int rc = uk_ma_sf_from_int(esz, a[i], uns, width,
                               fbits, fpcr, &out[i], &sf);
    if (rc) return rc;
    *flags |= sf;
  }
  return 0;
}

/* ---- phase45: fixed-point FCVT-to-integer predicated +
 * FRECPE/FRSQRTE predicated vector ----
 * The fixed-point predicated face scales each active lane
 * by 2^fbits (fbits 0..64) through the scalar
 * uk_ma_sf_to_int_fixed face; fbits = 0 reproduces the
 * phase44 plain predicated face lane for lane. The
 * estimate predicated face (SVE FRECPE/FRSQRTE predicated
 * account form) re-applies the scalar uk_ma_sf_est face
 * per active lane (op 0 = FRECPE, 1 = FRSQRTE: 8-bit
 * estimate table, FEAT_RPRES 12-bit single under AH=1
 * with flags suppressed, zero DZC + signed Inf, negative
 * FRSQRTE IOC + default NaN, overflow OFC+IXC picked by
 * RMode/sign, FTZ flush UFC only). Lanes = 2, 4 or 8,
 * pred bit i gates lane i (bits at or above lanes
 * ignored). Flags OR across active lanes. Inactive lanes
 * take dst_in[i] (merging, dst_in required) or zero
 * (zeroing, dst_in may be NULL); the operand is not
 * evaluated there, so an inactive NaN/inf/zero raises
 * nothing. All parameters validate before any write, so
 * a bad call leaves out untouched. Account only: not
 * wired into the interpreter or any guest hot path. */
static inline int uk_ma_sf_to_int_fixed_vec_pred(
    unsigned esz, const uint64_t *a, const uint64_t *dst_in,
    unsigned pred, unsigned lanes, int is_signed,
    unsigned width, unsigned mode, int fbits, int zeroing,
    uint32_t fpcr, uint64_t *out, unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!a || !out || !flags ||
      uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  if (width != 32 && width != 64) return -1;
  if (mode > UK_MA_SF_CVT_AS) return -1;
  if (fbits < 0 || fbits > 64) return -1;
  if (lanes != 2 && lanes != 4 && lanes != 8) return -1;
  if (!zeroing && !dst_in) return -1;
  *flags = 0;
  for (unsigned i = 0; i < lanes; i++) {
    if (!(pred & (1u << i))) {
      out[i] = zeroing ? 0 : dst_in[i];
      continue;
    }
    unsigned sf = 0;
    int rc = uk_ma_sf_to_int_fixed(esz, a[i], fpcr, is_signed,
                                   width, mode, fbits,
                                   &out[i], &sf);
    if (rc) return rc;
    *flags |= sf;
  }
  return 0;
}
static inline int uk_ma_sf_est_vec_pred(
    unsigned esz, const uint64_t *a, const uint64_t *dst_in,
    unsigned pred, unsigned lanes, int op, int zeroing,
    uint32_t fpcr, uint64_t *out, unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!a || !out || !flags ||
      uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  if (op != 0 && op != 1) return -1;
  if (lanes != 2 && lanes != 4 && lanes != 8) return -1;
  if (!zeroing && !dst_in) return -1;
  *flags = 0;
  for (unsigned i = 0; i < lanes; i++) {
    if (!(pred & (1u << i))) {
      out[i] = zeroing ? 0 : dst_in[i];
      continue;
    }
    unsigned sf = 0;
    int rc = uk_ma_sf_est(esz, a[i], op, fpcr, &out[i], &sf);
    if (rc) return rc;
    *flags |= sf;
  }
  return 0;
}

/* ---- phase46: FRECPS/FRSQRTS + FRECPX predicated vector ----
 * The step predicated face (SVE FRECPS/FRSQRTS predicated
 * account form, two operands) re-applies the phase32 scalar
 * uk_ma_sf_step face per active lane (op 0 = FRECPS fused
 * 2 - a*b, op 1 = FRSQRTS fused (3 - a*b)/2, single
 * rounding; first-operand NaN sign flip, sNaN wins with
 * IOC, inf*0 gives 2 / 1.5 with no IOC, inf times nonzero
 * signed Inf with no overflow flag, AH=1 RN + flushed
 * denormals with flags suppressed). The recipx predicated
 * face (SVE FRECPX predicated account form) re-applies the
 * phase32 scalar uk_ma_sf_recipx face per active lane
 * (exp' = 2*bias+1-exp, zero/subnormal give 2*bias,
 * fraction cleared, sign kept, Inf gives signed zero).
 * Lanes = 2, 4 or 8, pred bit i gates lane i (bits at or
 * above lanes ignored). Flags OR across active lanes.
 * Inactive lanes take dst_in[i] (merging, dst_in required)
 * or zero (zeroing, dst_in may be NULL); neither operand
 * is evaluated there, so an inactive sNaN/inf pair raises
 * nothing. All parameters validate before any write, so a
 * bad call leaves out untouched. Account only: not wired
 * into the interpreter or any guest hot path. */
static inline int uk_ma_sf_step_vec_pred(
    unsigned esz, const uint64_t *a, const uint64_t *b,
    const uint64_t *dst_in, unsigned pred, unsigned lanes,
    int op, int zeroing, uint32_t fpcr, uint64_t *out,
    unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!a || !b || !out || !flags ||
      uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  if (op != 0 && op != 1) return -1;
  if (lanes != 2 && lanes != 4 && lanes != 8) return -1;
  if (!zeroing && !dst_in) return -1;
  *flags = 0;
  for (unsigned i = 0; i < lanes; i++) {
    if (!(pred & (1u << i))) {
      out[i] = zeroing ? 0 : dst_in[i];
      continue;
    }
    unsigned sf = 0;
    int rc = uk_ma_sf_step(esz, a[i], b[i], op, fpcr,
                           &out[i], &sf);
    if (rc) return rc;
    *flags |= sf;
  }
  return 0;
}
static inline int uk_ma_sf_recipx_vec_pred(
    unsigned esz, const uint64_t *a, const uint64_t *dst_in,
    unsigned pred, unsigned lanes, int zeroing,
    uint32_t fpcr, uint64_t *out, unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!a || !out || !flags ||
      uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  if (lanes != 2 && lanes != 4 && lanes != 8) return -1;
  if (!zeroing && !dst_in) return -1;
  *flags = 0;
  for (unsigned i = 0; i < lanes; i++) {
    if (!(pred & (1u << i))) {
      out[i] = zeroing ? 0 : dst_in[i];
      continue;
    }
    unsigned sf = 0;
    int rc = uk_ma_sf_recipx(esz, a[i], fpcr, &out[i], &sf);
    if (rc) return rc;
    *flags |= sf;
  }
  return 0;
}

/* ---- phase47: URECPE/URSQRTE + FMULX/FABD predicated ----
 * The integer estimate predicated face (SVE URECPE/URSQRTE
 * predicated account form, 32-bit lanes) re-applies the
 * phase32 scalar uk_ma_urecpe32 / uk_ma_ursqrte32 faces per
 * active lane (op 0 = URECPE saturating below 2^31, op 1 =
 * URSQRTE saturating below 2^30 with even/odd leading
 * exponent faces; 9-bit estimate significand in the top
 * bits; no flags, no FPCR). The mulx/abd predicated face
 * (SVE FMULX/FABD predicated account form, two operands)
 * re-applies the phase33 scalar uk_ma_sf_mulx /
 * uk_ma_sf_abd faces per active lane (op 0 = FMULX exact
 * product with zero*Inf giving signed 2.0 and no IOC,
 * op 1 = FABD exact |a - b| single rounding, same-sign
 * Inf - Inf IOC + default NaN, exact zero +0; arithmetic
 * NaN face first sNaN else first qNaN quieted unless DN).
 * Lanes = 2, 4 or 8, pred bit i gates lane i (bits at or
 * above lanes ignored). Flags (mulx/abd) OR across active
 * lanes. Inactive lanes take dst_in[i] (merging, dst_in
 * required) or zero (zeroing, dst_in may be NULL); neither
 * operand is evaluated there, so an inactive sNaN/inf pair
 * raises nothing. All parameters validate before any
 * write, so a bad call leaves out untouched. Account only:
 * not wired into the interpreter or any guest hot path. */
static inline int uk_ma_u_est_vec_pred(
    const uint32_t *a, const uint32_t *dst_in,
    unsigned pred, unsigned lanes, int op, int zeroing,
    uint32_t *out) {
  if (!a || !out) return -1;
  if (op != 0 && op != 1) return -1;
  if (lanes != 2 && lanes != 4 && lanes != 8) return -1;
  if (!zeroing && !dst_in) return -1;
  for (unsigned i = 0; i < lanes; i++) {
    if (!(pred & (1u << i))) {
      out[i] = zeroing ? 0 : dst_in[i];
      continue;
    }
    out[i] = op == 0 ? uk_ma_urecpe32(a[i])
                     : uk_ma_ursqrte32(a[i]);
  }
  return 0;
}
static inline int uk_ma_sf_mulx_abd_vec_pred(
    unsigned esz, const uint64_t *a, const uint64_t *b,
    const uint64_t *dst_in, unsigned pred, unsigned lanes,
    int op, int zeroing, uint32_t fpcr, uint64_t *out,
    unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!a || !b || !out || !flags ||
      uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  if (op != 0 && op != 1) return -1;
  if (lanes != 2 && lanes != 4 && lanes != 8) return -1;
  if (!zeroing && !dst_in) return -1;
  *flags = 0;
  for (unsigned i = 0; i < lanes; i++) {
    if (!(pred & (1u << i))) {
      out[i] = zeroing ? 0 : dst_in[i];
      continue;
    }
    unsigned sf = 0;
    int rc = op == 0
        ? uk_ma_sf_mulx(esz, a[i], b[i], fpcr, &out[i], &sf)
        : uk_ma_sf_abd(esz, a[i], b[i], fpcr, &out[i], &sf);
    if (rc) return rc;
    *flags |= sf;
  }
  return 0;
}

/* ---- phase48: FCMEQ/GE/GT/FACGE/FACGT + pairwise pred --
 * The compare-mask predicated face (SVE FCMEQ/FCMGE/FCMGT/
 * FACGE/FACGT predicated account form, two operands)
 * re-applies the phase33 scalar uk_ma_sf_cmp_pred face per
 * active lane (op UK_MA_SF_PRED_EQ/GE/GT/ACGE/ACGT; a true
 * lane gives the all-ones element mask, false or unordered
 * gives zero; any NaN is unordered, an sNaN raises IOC and
 * the absolute forms FACGE/FACGT raise IOC on any NaN,
 * quiet included; input flush first, so a flushed
 * subnormal compares as signed zero). The pairwise
 * predicated face (SVE FADDP/FMAXP/FMINP/FMAXNMP/FMINNMP
 * predicated account form) re-applies the phase36 pairwise
 * step uk_ma_sf_pw_step to adjacent lanes of the Vn:Vm
 * concatenation, out[i] pairing cat[2i] with cat[2i+1]
 * (op UK_MA_SF_PW_ADD/MAX/MIN/MAXNM/MINNM; lanes = 2 or 4
 * per source vector, as the unpredicated pairwise face).
 * Pred bit i gates output lane i in both faces (bits at or
 * above lanes ignored; compare lanes = 2, 4 or 8). Flags
 * OR across active lanes. Inactive lanes take dst_in[i]
 * (merging, dst_in required) or zero (zeroing, dst_in may
 * be NULL); neither operand of an inactive lane (compare)
 * or inactive pair (pairwise) is evaluated, so an inactive
 * sNaN pair raises nothing. All parameters validate before
 * any write, so a bad call leaves out untouched. Account
 * only: not wired into the interpreter or any guest hot
 * path. */
static inline int uk_ma_sf_cmp_vec_pred(
    unsigned esz, const uint64_t *a, const uint64_t *b,
    const uint64_t *dst_in, unsigned pred, unsigned lanes,
    int op, int zeroing, uint32_t fpcr, uint64_t *out,
    unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!a || !b || !out || !flags ||
      uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  if (op < UK_MA_SF_PRED_EQ || op > UK_MA_SF_PRED_ACGT)
    return -1;
  if (lanes != 2 && lanes != 4 && lanes != 8) return -1;
  if (!zeroing && !dst_in) return -1;
  *flags = 0;
  for (unsigned i = 0; i < lanes; i++) {
    if (!(pred & (1u << i))) {
      out[i] = zeroing ? 0 : dst_in[i];
      continue;
    }
    unsigned sf = 0;
    int rc = uk_ma_sf_cmp_pred(esz, a[i], b[i], op, fpcr,
                               &out[i], &sf);
    if (rc) return rc;
    *flags |= sf;
  }
  return 0;
}
static inline int uk_ma_sf_pairwise_vec_pred(
    unsigned esz, const uint64_t *vn, const uint64_t *vm,
    const uint64_t *dst_in, unsigned pred, unsigned lanes,
    int op, int zeroing, uint32_t fpcr, uint64_t *out,
    unsigned *flags) {
  unsigned p; int bias;
  uk_ma_sf_env_t env;
  if (!vn || !vm || !out || !flags ||
      uk_ma_sf_fmt(esz, &p, &bias)) return -1;
  if (uk_ma_sf_env_from_fpcr(fpcr, &env)) return -1;
  if (op < UK_MA_SF_PW_ADD || op > UK_MA_SF_PW_MINNM)
    return -1;
  if (lanes != 2 && lanes != 4) return -1;
  if (!zeroing && !dst_in) return -1;
  uint64_t cat[8];
  for (unsigned i = 0; i < lanes; i++) {
    cat[i] = vn[i];
    cat[lanes + i] = vm[i];
  }
  *flags = 0;
  for (unsigned i = 0; i < lanes; i++) {
    if (!(pred & (1u << i))) {
      out[i] = zeroing ? 0 : dst_in[i];
      continue;
    }
    unsigned sf = 0;
    int rc = uk_ma_sf_pw_step(esz, op, cat[2 * i],
                              cat[2 * i + 1], fpcr,
                              &out[i], &sf);
    if (rc) return rc;
    *flags |= sf;
  }
  return 0;
}

/* ---- phase49: typed ART node pool, true allocation face --
 * The phase26 account sized a typed pool but never allocated
 * from one. This face is the allocator itself over caller
 * scratch (no malloc, single-threaded): five per-class
 * subpools in class order (leaf/Node4/Node16/Node48/Node256,
 * slot size = phase26 typed size rounded up to 16), a live
 * bitmap after the subpools, and a LIFO free list per class
 * threaded through the first four bytes of each free slot.
 * Allocation takes the own class first; an empty own class
 * borrows the smallest larger class with a free slot (Node16
 * for Node4 wastes nothing, the payloads are one size), and
 * the borrow plus its byte waste are accounted. A slot freed
 * returns to its actual class, borrowed or not. Exhaustion
 * is loud and stateless apart from its counter: rc 1, out
 * NULL, nothing else moves. Double free, foreign and
 * misaligned pointers are rc -1 by bitmap/range check, so a
 * stale pointer cannot alias a live slot unnoticed unless
 * the slot was reallocated in between (the usual allocator
 * caveat, registered). Migration (node growth/shrinkage on
 * ART insert/erase) to an equal-size class is in place --
 * Node4<->Node16 never moves; otherwise it allocates the new
 * class (borrow rules included), copies the smaller slot
 * size, then frees the old slot, counting migrations and
 * copied bytes; a failed migration leaves the old slot live
 * and untouched. The plan helper ties the phase26 forecast
 * (histogram + spare) to the exact scratch this allocator
 * needs, for sizing a future ART insert/erase wiring; no
 * insert/erase path is rewired here and no guest hot path is
 * touched. Account/allocator only. */
typedef struct {
  uint8_t *base;
  size_t slots[5];
  size_t off[5];
  size_t slot_bytes[5];
  size_t used[5];
  size_t peak[5];
  size_t bitmap_off;
  size_t total_slots;
  int32_t free_head[5];
  uint64_t allocs, frees, borrows, borrow_waste;
  uint64_t exhausted, migrations, migrate_bytes, inplace;
} uk_ma_tpool_t;
static inline size_t uk_ma_tpool_slot_bytes(int cls) {
  static const int types[5] = {UK_MA_ARTC_LEAF, UK_MA_ARTC_NODE4,
                               UK_MA_ARTC_NODE16, UK_MA_ARTC_NODE48,
                               UK_MA_ARTC_NODE256};
  if (cls < 0 || cls > 4) return 0;
  size_t b = uk_ma_artc_typed_node_bytes(types[cls]);
  return (b + 15) & ~(size_t)15;
}
/* Exact scratch for the given per-class slot counts, or 0
 * for an empty pool / overflow. */
static inline size_t uk_ma_tpool_scratch_bytes(
    const size_t slots[5]) {
  if (!slots) return 0;
  size_t total = 0, bytes = 0;
  for (int i = 0; i < 5; i++) {
    size_t sb = uk_ma_tpool_slot_bytes(i);
    if (slots[i] > ((size_t)-1) / 2 / sb) return 0;
    if (slots[i] > ((size_t)-1) / 2 - total) return 0;
    total += slots[i];
    bytes += slots[i] * sb;
    if (bytes > ((size_t)-1) / 2) return 0;
  }
  if (!total) return 0;
  return bytes + (total + 7) / 8;
}
static inline void uk_ma_tpool_put32(uint8_t *p, int32_t v) {
  uint32_t u = (uint32_t)v;
  p[0] = (uint8_t)u; p[1] = (uint8_t)(u >> 8);
  p[2] = (uint8_t)(u >> 16); p[3] = (uint8_t)(u >> 24);
}
static inline int32_t uk_ma_tpool_get32(const uint8_t *p) {
  uint32_t u = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
               ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
  return (int32_t)u;
}
static inline int uk_ma_tpool_open(uint8_t *scratch,
                                   size_t scratch_len,
                                   const size_t slots[5],
                                   uk_ma_tpool_t *pool) {
  if (!scratch || !slots || !pool) return -1;
  if ((uintptr_t)scratch & 15) return -1;
  size_t need = uk_ma_tpool_scratch_bytes(slots);
  if (!need || scratch_len < need) return -1;
  pool->base = scratch;
  size_t off = 0, total = 0;
  for (int i = 0; i < 5; i++) {
    pool->slots[i] = slots[i];
    pool->slot_bytes[i] = uk_ma_tpool_slot_bytes(i);
    pool->off[i] = off;
    pool->used[i] = pool->peak[i] = 0;
    pool->free_head[i] = -1;
    off += slots[i] * pool->slot_bytes[i];
    total += slots[i];
  }
  pool->bitmap_off = off;
  pool->total_slots = total;
  pool->allocs = pool->frees = pool->borrows = 0;
  pool->borrow_waste = pool->exhausted = 0;
  pool->migrations = pool->migrate_bytes = pool->inplace = 0;
  for (size_t i = 0; i < (total + 7) / 8; i++)
    scratch[off + i] = 0;
  for (int c = 0; c < 5; c++)
    for (size_t i = slots[c]; i-- > 0;) {
      uint8_t *p = scratch + pool->off[c] +
                   i * pool->slot_bytes[c];
      uk_ma_tpool_put32(p, pool->free_head[c]);
      pool->free_head[c] = (int32_t)i;
    }
  return 0;
}
static inline size_t uk_ma_tpool_bit(const uk_ma_tpool_t *pool,
                                     int cls, size_t idx) {
  size_t bit = idx;
  for (int i = 0; i < cls; i++) bit += pool->slots[i];
  return bit;
}
/* rc 0 allocated, 1 exhausted (out NULL), -1 bad call
 * (out untouched). */
static inline int uk_ma_tpool_alloc(uk_ma_tpool_t *pool,
                                    int cls, void **out) {
  if (!pool || !pool->base || !out || cls < 0 || cls > 4)
    return -1;
  for (int c = cls; c < 5; c++) {
    if (pool->free_head[c] < 0) continue;
    size_t idx = (size_t)pool->free_head[c];
    uint8_t *p = pool->base + pool->off[c] +
                 idx * pool->slot_bytes[c];
    pool->free_head[c] = uk_ma_tpool_get32(p);
    size_t bit = uk_ma_tpool_bit(pool, c, idx);
    pool->base[pool->bitmap_off + bit / 8] |=
        (uint8_t)(1u << (bit % 8));
    pool->used[c]++;
    if (pool->used[c] > pool->peak[c])
      pool->peak[c] = pool->used[c];
    pool->allocs++;
    if (c != cls) {
      pool->borrows++;
      pool->borrow_waste +=
          pool->slot_bytes[c] - pool->slot_bytes[cls];
    }
    *out = p;
    return 0;
  }
  pool->exhausted++;
  *out = NULL;
  return 1;
}
/* Locate a live slot: actual class and index, or -1. */
static inline int uk_ma_tpool_locate(const uk_ma_tpool_t *pool,
                                     const void *ptr,
                                     int *cls_out,
                                     size_t *idx_out) {
  if (!pool || !pool->base || !ptr) return -1;
  const uint8_t *p = (const uint8_t *)ptr;
  if (p < pool->base) return -1;
  size_t off = (size_t)(p - pool->base);
  for (int c = 0; c < 5; c++) {
    size_t span = pool->slots[c] * pool->slot_bytes[c];
    if (off < pool->off[c] || off >= pool->off[c] + span)
      continue;
    size_t rel = off - pool->off[c];
    if (rel % pool->slot_bytes[c]) return -1;
    size_t idx = rel / pool->slot_bytes[c];
    size_t bit = uk_ma_tpool_bit(pool, c, idx);
    if (!(pool->base[pool->bitmap_off + bit / 8] &
          (1u << (bit % 8))))
      return -1;
    if (cls_out) *cls_out = c;
    if (idx_out) *idx_out = idx;
    return 0;
  }
  return -1;
}
static inline int uk_ma_tpool_free(uk_ma_tpool_t *pool,
                                   void *ptr) {
  int cls; size_t idx;
  if (uk_ma_tpool_locate(pool, ptr, &cls, &idx)) return -1;
  size_t bit = uk_ma_tpool_bit(pool, cls, idx);
  pool->base[pool->bitmap_off + bit / 8] &=
      (uint8_t)~(1u << (bit % 8));
  pool->used[cls]--;
  pool->frees++;
  uk_ma_tpool_put32((uint8_t *)ptr, pool->free_head[cls]);
  pool->free_head[cls] = (int32_t)idx;
  return 0;
}
/* rc 0 migrated/in place, 1 exhausted (old slot live and
 * untouched, out NULL), -1 bad call (out untouched). */
static inline int uk_ma_tpool_migrate(uk_ma_tpool_t *pool,
                                      void *ptr, int new_cls,
                                      void **out) {
  int cls; size_t idx;
  if (!out || new_cls < 0 || new_cls > 4) return -1;
  if (uk_ma_tpool_locate(pool, ptr, &cls, &idx)) return -1;
  if (pool->slot_bytes[new_cls] == pool->slot_bytes[cls]) {
    pool->inplace++;
    *out = ptr;
    return 0;
  }
  void *np = NULL;
  int rc = uk_ma_tpool_alloc(pool, new_cls, &np);
  if (rc) { *out = NULL; return rc; }
  size_t copy = pool->slot_bytes[cls] < pool->slot_bytes[new_cls]
                    ? pool->slot_bytes[cls]
                    : pool->slot_bytes[new_cls];
  const uint8_t *s = (const uint8_t *)ptr;
  uint8_t *d = (uint8_t *)np;
  for (size_t i = 0; i < copy; i++) d[i] = s[i];
  if (uk_ma_tpool_free(pool, ptr)) return -1; /* unreachable */
  pool->migrations++;
  pool->migrate_bytes += copy;
  *out = np;
  return 0;
}
static inline size_t uk_ma_tpool_live_bytes(
    const uk_ma_tpool_t *pool) {
  if (!pool) return 0;
  size_t b = 0;
  for (int i = 0; i < 5; i++) b += pool->used[i] * pool->slot_bytes[i];
  return b;
}
static inline size_t uk_ma_tpool_capacity_bytes(
    const uk_ma_tpool_t *pool) {
  if (!pool) return 0;
  size_t b = 0;
  for (int i = 0; i < 5; i++)
    b += pool->slots[i] * pool->slot_bytes[i];
  return b;
}
/* Forecast sizing: phase26 plan slots for hist + spare_pct,
 * the exact allocator scratch for those slots, and the
 * uniform-pool bytes for the same slot total. */
static inline int uk_ma_tpool_plan(const size_t hist[5],
                                   unsigned spare_pct,
                                   size_t slots[5],
                                   size_t *scratch_bytes,
                                   size_t *uniform_bytes) {
  size_t typed = 0;
  if (!scratch_bytes) return -1;
  if (uk_ma_artc_typed_pool_plan(hist, spare_pct, slots,
                                 &typed, uniform_bytes))
    return -1;
  size_t need = uk_ma_tpool_scratch_bytes(slots);
  if (!need) return -1;
  *scratch_bytes = need;
  return 0;
}

/* ---- phase50: compressed ART on the typed pool ----
 * Candidate 2 from phase49: wire the phase49 allocator into
 * compressed ART insert/erase. Nodes live in typed-pool slots
 * and are named by global slot id (class order, then index),
 * so a node that migrates on growth keeps one stable naming
 * scheme and only its parent link (or the root) is rewritten.
 * The node layout is the artc layout: a leaf slot holds the
 * 32-byte header alone, Node4/16 the small payload, Node48
 * the mid payload, Node256 the full union, and only the
 * payload of the node's own type is ever touched, so a slot
 * borrowed from a larger class is safe and a later growth
 * that still fits the borrowed slot rebuilds in place.
 * Insert preflights the exact allocation sequence (leaf,
 * split internal, growth migration) against per-class free
 * counts with the borrow rule simulated, so exhaustion is
 * loud (rc -1) with the tree, the pool counters and every
 * existing entry untouched; the caller may then fall back
 * to the uniform-pool artc face, whose semantics this face
 * mirrors (rc 0 inserted, 1 replaced, erase 0/-1 absent).
 * Erase never allocates: shrinkage rebuilds in place inside
 * the (possibly larger) slot. Single-threaded, no malloc,
 * no guest hot path touched. */
typedef struct {
  uk_ma_tpool_t *pool;
  int32_t root; /* slot id, -1 empty */
  size_t count;
  uint64_t converts;       /* growth/shrink type changes */
  uint64_t convert_moves;  /* converts that migrated slots */
  uint64_t convert_inplace;/* converts rebuilt in the slot */
  uint64_t exhausted;      /* inserts refused by preflight */
} uk_ma_artp_t;
static inline int uk_ma_artp_cls_of_type(int type) {
  if (type == UK_MA_ARTC_LEAF) return 0;
  if (type == UK_MA_ARTC_NODE4) return 1;
  if (type == UK_MA_ARTC_NODE16) return 2;
  if (type == UK_MA_ARTC_NODE48) return 3;
  if (type == UK_MA_ARTC_NODE256) return 4;
  return -1;
}
static inline int uk_ma_artp_type_of_cls(int cls) {
  static const int types[5] = {UK_MA_ARTC_LEAF, UK_MA_ARTC_NODE4,
                               UK_MA_ARTC_NODE16, UK_MA_ARTC_NODE48,
                               UK_MA_ARTC_NODE256};
  return (cls >= 0 && cls <= 4) ? types[cls] : -1;
}
/* Global slot id <-> live slot pointer. */
static inline int uk_ma_artp_id_of(const uk_ma_tpool_t *pool,
                                   const void *ptr, int32_t *id) {
  int cls; size_t idx;
  if (!id || uk_ma_tpool_locate(pool, ptr, &cls, &idx)) return -1;
  size_t gid = idx;
  for (int i = 0; i < cls; i++) gid += pool->slots[i];
  if (gid > 0x7fffffffu) return -1;
  *id = (int32_t)gid;
  return 0;
}
static inline void *uk_ma_artp_ptr_of(const uk_ma_tpool_t *pool,
                                      int32_t id, int *cls_out) {
  if (!pool || !pool->base || id < 0) return NULL;
  size_t gid = (size_t)id;
  for (int c = 0; c < 5; c++) {
    if (gid < pool->slots[c]) {
      size_t bit = uk_ma_tpool_bit(pool, c, gid);
      if (!(pool->base[pool->bitmap_off + bit / 8] &
            (1u << (bit % 8))))
        return NULL;
      if (cls_out) *cls_out = c;
      return pool->base + pool->off[c] + gid * pool->slot_bytes[c];
    }
    gid -= pool->slots[c];
  }
  return NULL;
}
static inline uk_ma_artc_node_t *uk_ma_artp_node(
    const uk_ma_artp_t *t, int32_t id) {
  return (uk_ma_artc_node_t *)uk_ma_artp_ptr_of(t->pool, id, NULL);
}
static inline void uk_ma_artp_init(uk_ma_artp_t *t,
                                   uk_ma_tpool_t *pool) {
  t->pool = pool; t->root = -1; t->count = 0;
  t->converts = t->convert_moves = 0;
  t->convert_inplace = t->exhausted = 0;
}
/* Open pool+tree sized from a forecast histogram (phase26
 * plan + phase49 exact scratch). Reports the slot counts,
 * exact scratch and uniform-pool bytes when asked. */
static inline int uk_ma_artp_open_hist(
    uint8_t *scratch, size_t scratch_len, const size_t hist[5],
    unsigned spare_pct, uk_ma_tpool_t *pool, uk_ma_artp_t *t,
    size_t slots_out[5], size_t *scratch_bytes,
    size_t *uniform_bytes) {
  size_t slots[5], need = 0, uniform = 0;
  if (!t || !pool) return -1;
  if (uk_ma_tpool_plan(hist, spare_pct, slots, &need, &uniform))
    return -1;
  if (uk_ma_tpool_open(scratch, scratch_len, slots, pool))
    return -1;
  uk_ma_artp_init(t, pool);
  if (slots_out)
    for (int i = 0; i < 5; i++) slots_out[i] = slots[i];
  if (scratch_bytes) *scratch_bytes = need;
  if (uniform_bytes) *uniform_bytes = uniform;
  return 0;
}
static inline int uk_ma_artp_alloc(uk_ma_artp_t *t, int cls,
                                   int32_t *id) {
  void *p = NULL;
  int rc = uk_ma_tpool_alloc(t->pool, cls, &p);
  if (rc) return rc;
  uint8_t *b = (uint8_t *)p;
  for (size_t i = 0; i < t->pool->slot_bytes[cls]; i++) b[i] = 0;
  uk_ma_artc_node_t *n = (uk_ma_artc_node_t *)p;
  n->type = (uint8_t)uk_ma_artp_type_of_cls(cls);
  n->depth = 8; n->skip = 8; n->reserved = 0; n->nchild = 0;
  n->next_free = -1; n->sub = 0; n->key = 0; n->val = 0;
  return uk_ma_artp_id_of(t->pool, p, id) ? -1 : 0;
}
static inline int uk_ma_artp_free(uk_ma_artp_t *t, int32_t id) {
  void *p = uk_ma_artp_ptr_of(t->pool, id, NULL);
  if (!p) return -1;
  return uk_ma_tpool_free(t->pool, p);
}
static inline int32_t uk_ma_artp_child(const uk_ma_artp_t *t,
                                       int32_t x, uint8_t b) {
  const uk_ma_artc_node_t *n = uk_ma_artp_node(t, x);
  if (!n) return -1;
  if (n->type == UK_MA_ARTC_NODE4 || n->type == UK_MA_ARTC_NODE16) {
    for (int i = 0; i < n->nchild; i++)
      if (n->u.small.keys[i] == b) return n->u.small.child[i];
    return -1;
  }
  if (n->type == UK_MA_ARTC_NODE48) {
    uint8_t slot = n->u.mid.index[b];
    return slot == 0xFF ? -1 : n->u.mid.child[slot];
  }
  if (n->type == UK_MA_ARTC_NODE256) return n->u.big.child[b];
  return -1;
}
static inline int uk_ma_artp_collect(const uk_ma_artp_t *t,
                                     int32_t x, uint8_t *keys,
                                     int32_t *childs) {
  const uk_ma_artc_node_t *n = uk_ma_artp_node(t, x);
  int m = 0;
  if (n->type == UK_MA_ARTC_NODE4 || n->type == UK_MA_ARTC_NODE16) {
    for (int i = 0; i < n->nchild; i++) {
      keys[m] = n->u.small.keys[i];
      childs[m] = n->u.small.child[i];
      m++;
    }
    return m;
  }
  for (int b = 0; b < 256; b++) {
    int32_t c = uk_ma_artp_child(t, x, (uint8_t)b);
    if (c >= 0) { keys[m] = (uint8_t)b; childs[m] = c; m++; }
  }
  return m;
}
static inline void uk_ma_artp_rebuild(uk_ma_artp_t *t, int32_t x,
                                      int newtype,
                                      const uint8_t *keys,
                                      const int32_t *childs, int m) {
  uk_ma_artc_node_t *n = uk_ma_artp_node(t, x);
  size_t hdr = offsetof(uk_ma_artc_node_t, u);
  size_t payload = uk_ma_artc_typed_node_bytes(newtype) - hdr;
  for (size_t i = 0; i < payload; i++) ((uint8_t *)&n->u)[i] = 0;
  n->type = (uint8_t)newtype;
  n->nchild = (uint16_t)m;
  if (newtype == UK_MA_ARTC_NODE4 || newtype == UK_MA_ARTC_NODE16) {
    for (int i = 0; i < m; i++) {
      n->u.small.keys[i] = keys[i];
      n->u.small.child[i] = childs[i];
    }
    for (int i = m; i < 16; i++) n->u.small.child[i] = -1;
  } else if (newtype == UK_MA_ARTC_NODE48) {
    for (int b = 0; b < 256; b++) n->u.mid.index[b] = 0xFF;
    for (int i = 0; i < 48; i++) n->u.mid.child[i] = -1;
    for (int i = 0; i < m; i++) {
      n->u.mid.index[keys[i]] = (uint8_t)i;
      n->u.mid.child[i] = childs[i];
    }
  } else if (newtype == UK_MA_ARTC_NODE256) {
    for (int b = 0; b < 256; b++) n->u.big.child[b] = -1;
    for (int i = 0; i < m; i++) n->u.big.child[keys[i]] = childs[i];
  }
}
/* Type change: rebuild in place when the actual slot (own or
 * borrowed larger) fits the new type, else migrate through
 * the pool. rc 0 with the (possibly new) id, 1 exhausted
 * with the node untouched. */
static inline int uk_ma_artp_convert(uk_ma_artp_t *t, int32_t x,
                                     int newtype, int32_t *out) {
  int actual = -1;
  void *p = uk_ma_artp_ptr_of(t->pool, x, &actual);
  if (!p) return -1;
  int newcls = uk_ma_artp_cls_of_type(newtype);
  uint8_t keys[256]; int32_t childs[256];
  int m = uk_ma_artp_collect(t, x, keys, childs);
  if (t->pool->slot_bytes[actual] >=
      t->pool->slot_bytes[newcls]) {
    uk_ma_artp_rebuild(t, x, newtype, keys, childs, m);
    t->converts++; t->convert_inplace++;
    *out = x;
    return 0;
  }
  void *np = NULL;
  int rc = uk_ma_tpool_migrate(t->pool, p, newcls, &np);
  if (rc) return rc;
  int32_t nid = -1;
  if (uk_ma_artp_id_of(t->pool, np, &nid)) return -1;
  uk_ma_artp_rebuild(t, nid, newtype, keys, childs, m);
  t->converts++; t->convert_moves++;
  *out = nid;
  return 0;
}
static inline void uk_ma_artp_set_child(uk_ma_artp_t *t, int32_t x,
                                        uint8_t b, int32_t c) {
  uk_ma_artc_node_t *n = uk_ma_artp_node(t, x);
  if (n->type == UK_MA_ARTC_NODE4 || n->type == UK_MA_ARTC_NODE16) {
    for (int i = 0; i < n->nchild; i++)
      if (n->u.small.keys[i] == b) { n->u.small.child[i] = c; return; }
  } else if (n->type == UK_MA_ARTC_NODE48) {
    uint8_t slot = n->u.mid.index[b];
    if (slot != 0xFF) n->u.mid.child[slot] = c;
  } else if (n->type == UK_MA_ARTC_NODE256) {
    n->u.big.child[b] = c;
  }
}
/* Add child c under byte b; the parent may migrate on growth,
 * so the caller takes the parent id back from *out. */
static inline int uk_ma_artp_add_child(uk_ma_artp_t *t, int32_t x,
                                       uint8_t b, int32_t c,
                                       int32_t *out) {
  uk_ma_artc_node_t *n = uk_ma_artp_node(t, x);
  if (n->nchild >= uk_ma_art_capacity(n->type)) {
    int32_t nx = -1;
    int rc = uk_ma_artp_convert(
        t, x, uk_ma_art_class_for(n->nchild + 1), &nx);
    if (rc) return rc;
    x = nx;
    n = uk_ma_artp_node(t, x);
  }
  if (n->type == UK_MA_ARTC_NODE4 || n->type == UK_MA_ARTC_NODE16) {
    int i = n->nchild;
    while (i > 0 && n->u.small.keys[i - 1] > b) {
      n->u.small.keys[i] = n->u.small.keys[i - 1];
      n->u.small.child[i] = n->u.small.child[i - 1];
      i--;
    }
    n->u.small.keys[i] = b;
    n->u.small.child[i] = c;
  } else if (n->type == UK_MA_ARTC_NODE48) {
    int slot = 0;
    while (slot < 48 && n->u.mid.child[slot] >= 0) slot++;
    n->u.mid.index[b] = (uint8_t)slot;
    n->u.mid.child[slot] = c;
  } else {
    n->u.big.child[b] = c;
  }
  n->nchild++;
  *out = x;
  return 0;
}
static inline int uk_ma_artp_remove_child(uk_ma_artp_t *t,
                                          int32_t x, uint8_t b,
                                          int32_t *out) {
  uk_ma_artc_node_t *n = uk_ma_artp_node(t, x);
  if (n->type == UK_MA_ARTC_NODE4 || n->type == UK_MA_ARTC_NODE16) {
    for (int i = 0; i < n->nchild; i++) {
      if (n->u.small.keys[i] != b) continue;
      for (int j = i + 1; j < n->nchild; j++) {
        n->u.small.keys[j - 1] = n->u.small.keys[j];
        n->u.small.child[j - 1] = n->u.small.child[j];
      }
      n->u.small.child[n->nchild - 1] = -1;
      break;
    }
  } else if (n->type == UK_MA_ARTC_NODE48) {
    uint8_t slot = n->u.mid.index[b];
    if (slot != 0xFF) {
      n->u.mid.child[slot] = -1;
      n->u.mid.index[b] = 0xFF;
    }
  } else if (n->type == UK_MA_ARTC_NODE256) {
    n->u.big.child[b] = -1;
  }
  n->nchild--;
  *out = x;
  if (n->nchild >= 2 &&
      uk_ma_art_class_for(n->nchild) != n->type) {
    int32_t nx = -1;
    /* shrinkage always fits the current slot: cannot fail */
    if (uk_ma_artp_convert(t, x,
                           uk_ma_art_class_for(n->nchild), &nx))
      return -1;
    *out = nx;
  }
  return 0;
}
static inline int uk_ma_artp_new_leaf(uk_ma_artp_t *t,
                                      uint64_t key, uint64_t val,
                                      int parent_depth,
                                      int32_t *id) {
  int rc = uk_ma_artp_alloc(t, 0, id);
  if (rc) return rc;
  uk_ma_artc_node_t *n = uk_ma_artp_node(t, *id);
  n->type = UK_MA_ARTC_LEAF; n->depth = 8;
  n->skip = (uint8_t)(8 - parent_depth - 1);
  n->sub = 1; n->key = key; n->val = val;
  return 0;
}
/* Simulate one borrow-rule allocation against free counts. */
static inline int uk_ma_artp_sim_alloc(size_t free_n[5], int cls) {
  for (int c = cls; c < 5; c++)
    if (free_n[c]) { free_n[c]--; return 1; }
  return 0;
}
/* rc 0 inserted, 1 replaced in place, -1 pool exhausted for
 * the exact need (tree and pool counters untouched). */
static inline int uk_ma_artp_insert(uk_ma_artp_t *t, uint64_t key,
                                    uint64_t val) {
  if (!t || !t->pool) return -1;
  size_t free_n[5];
  for (int i = 0; i < 5; i++)
    free_n[i] = t->pool->slots[i] - t->pool->used[i];
  if (t->root < 0) {
    if (!uk_ma_artp_sim_alloc(free_n, 0)) {
      t->exhausted++;
      return -1;
    }
    int32_t leaf = -1;
    if (uk_ma_artp_new_leaf(t, key, val, -1, &leaf)) return -1;
    t->root = leaf;
    t->count = 1;
    return 0;
  }
  int32_t stack[8]; uint8_t sbyte[8]; int sp = 0;
  int32_t x = t->root;
  int parent_depth = -1;
  for (;;) {
    uk_ma_artc_node_t *n = uk_ma_artp_node(t, x);
    if (n->type == UK_MA_ARTC_LEAF) {
      if (n->key == key) { n->val = val; return 1; }
      if (!uk_ma_artp_sim_alloc(free_n, 0) ||
          !uk_ma_artp_sim_alloc(free_n, 1)) {
        t->exhausted++;
        return -1;
      }
      int p = uk_ma_artc_first_diff(n->key, key);
      int32_t leaf = -1, in = -1;
      if (uk_ma_artp_new_leaf(t, key, val, p, &leaf)) return -1;
      if (uk_ma_artp_alloc(t, 1, &in)) return -1;
      uk_ma_artc_node_t *m = uk_ma_artp_node(t, in);
      m->type = UK_MA_ARTC_NODE4; m->depth = (uint8_t)p;
      m->skip = (uint8_t)(p - parent_depth - 1);
      m->sub = 2; m->key = key;
      for (int i = 0; i < 16; i++) m->u.small.child[i] = -1;
      uk_ma_artp_node(t, x)->skip = (uint8_t)(8 - p - 1);
      int32_t tmp = -1;
      if (uk_ma_artp_add_child(
              t, in, uk_ma_art_byte_at(uk_ma_artp_node(t, x)->key, p),
              x, &tmp))
        return -1;
      if (uk_ma_artp_add_child(t, in, uk_ma_art_byte_at(key, p),
                               leaf, &tmp))
        return -1;
      if (sp == 0) t->root = in;
      else uk_ma_artp_set_child(t, stack[sp - 1], sbyte[sp - 1], in);
      for (int i = 0; i < sp; i++) uk_ma_artp_node(t, stack[i])->sub++;
      t->count++;
      return 0;
    }
    int split = -1;
    for (int d = n->depth - n->skip; d < n->depth; d++) {
      if (uk_ma_art_byte_at(n->key, d) != uk_ma_art_byte_at(key, d)) {
        split = d;
        break;
      }
    }
    if (split >= 0) {
      if (!uk_ma_artp_sim_alloc(free_n, 0) ||
          !uk_ma_artp_sim_alloc(free_n, 1)) {
        t->exhausted++;
        return -1;
      }
      uint32_t old_sub = n->sub;
      uint64_t old_key = n->key;
      int old_depth = n->depth;
      int32_t leaf = -1, in = -1;
      if (uk_ma_artp_new_leaf(t, key, val, split, &leaf)) return -1;
      if (uk_ma_artp_alloc(t, 1, &in)) return -1;
      uk_ma_artc_node_t *m = uk_ma_artp_node(t, in);
      m->type = UK_MA_ARTC_NODE4; m->depth = (uint8_t)split;
      m->skip = (uint8_t)(split - parent_depth - 1);
      m->sub = old_sub + 1; m->key = key;
      for (int i = 0; i < 16; i++) m->u.small.child[i] = -1;
      uk_ma_artp_node(t, x)->skip =
          (uint8_t)(old_depth - split - 1);
      int32_t tmp = -1;
      if (uk_ma_artp_add_child(t, in,
                               uk_ma_art_byte_at(old_key, split),
                               x, &tmp))
        return -1;
      if (uk_ma_artp_add_child(t, in, uk_ma_art_byte_at(key, split),
                               leaf, &tmp))
        return -1;
      if (sp == 0) t->root = in;
      else uk_ma_artp_set_child(t, stack[sp - 1], sbyte[sp - 1], in);
      for (int i = 0; i < sp; i++) uk_ma_artp_node(t, stack[i])->sub++;
      t->count++;
      return 0;
    }
    uint8_t b = uk_ma_art_byte_at(key, n->depth);
    int32_t c = uk_ma_artp_child(t, x, b);
    if (c < 0) {
      /* leaf alloc, then growth migration if the parent slot
       * is too small for the next class: preflight both, in
       * execution order, so a leaf borrowing the last larger
       * slot cannot strand the growth. */
      if (!uk_ma_artp_sim_alloc(free_n, 0)) {
        t->exhausted++;
        return -1;
      }
      if (n->nchild >= uk_ma_art_capacity(n->type)) {
        int actual = -1;
        uk_ma_artp_ptr_of(t->pool, x, &actual);
        int newcls = uk_ma_artp_cls_of_type(
            uk_ma_art_class_for(n->nchild + 1));
        if (t->pool->slot_bytes[actual] <
                t->pool->slot_bytes[newcls] &&
            !uk_ma_artp_sim_alloc(free_n, newcls)) {
          t->exhausted++;
          return -1;
        }
      }
      int32_t leaf = -1, nx = -1;
      if (uk_ma_artp_new_leaf(t, key, val, n->depth, &leaf))
        return -1;
      if (uk_ma_artp_add_child(t, x, b, leaf, &nx)) return -1;
      if (nx != x) {
        if (sp == 0) t->root = nx;
        else uk_ma_artp_set_child(t, stack[sp - 1], sbyte[sp - 1],
                                  nx);
        stack[sp] = nx;
      }
      uk_ma_artp_node(t, nx)->sub++;
      for (int i = 0; i < sp; i++) uk_ma_artp_node(t, stack[i])->sub++;
      t->count++;
      return 0;
    }
    stack[sp] = x; sbyte[sp] = b; sp++;
    parent_depth = n->depth;
    x = c;
  }
}
/* rc 0 erased, -1 absent (tree untouched). */
static inline int uk_ma_artp_erase(uk_ma_artp_t *t, uint64_t key) {
  if (!t || t->root < 0) return -1;
  int32_t stack[8]; uint8_t sbyte[8]; int sp = 0;
  int32_t x = t->root;
  for (;;) {
    uk_ma_artc_node_t *n = uk_ma_artp_node(t, x);
    if (n->type == UK_MA_ARTC_LEAF) {
      if (n->key != key) return -1;
      if (sp == 0) {
        uk_ma_artp_free(t, x);
        t->root = -1; t->count = 0;
        return 0;
      }
      int32_t parent = stack[sp - 1];
      for (int i = 0; i < sp; i++) uk_ma_artp_node(t, stack[i])->sub--;
      int32_t np = -1;
      if (uk_ma_artp_remove_child(t, parent, sbyte[sp - 1], &np))
        return -1;
      uk_ma_artp_free(t, x);
      t->count--;
      parent = np;
      if (uk_ma_artp_node(t, parent)->nchild == 1) {
        uint8_t keys[256]; int32_t childs[256];
        uk_ma_artp_collect(t, parent, keys, childs);
        int32_t sole = childs[0];
        int gp_depth = sp >= 2
            ? uk_ma_artp_node(t, stack[sp - 2])->depth : -1;
        uk_ma_artp_node(t, sole)->skip = (uint8_t)(
            uk_ma_artp_node(t, sole)->depth - gp_depth - 1);
        if (sp == 1) t->root = sole;
        else uk_ma_artp_set_child(t, stack[sp - 2], sbyte[sp - 2],
                                  sole);
        uk_ma_artp_free(t, parent);
      } else if (parent != stack[sp - 1]) {
        if (sp == 1) t->root = parent;
        else uk_ma_artp_set_child(t, stack[sp - 2], sbyte[sp - 2],
                                  parent);
      }
      return 0;
    }
    for (int d = n->depth - n->skip; d < n->depth; d++)
      if (uk_ma_art_byte_at(n->key, d) != uk_ma_art_byte_at(key, d))
        return -1;
    uint8_t b = uk_ma_art_byte_at(key, n->depth);
    int32_t c = uk_ma_artp_child(t, x, b);
    if (c < 0) return -1;
    stack[sp] = x; sbyte[sp] = b; sp++;
    x = c;
  }
}
static inline int uk_ma_artp_find(const uk_ma_artp_t *t,
                                  uint64_t key, uint64_t *val) {
  int32_t x = t->root;
  while (x >= 0) {
    const uk_ma_artc_node_t *n = uk_ma_artp_node(t, x);
    if (!n) return -1;
    if (n->type == UK_MA_ARTC_LEAF) {
      if (n->key != key) return -1;
      if (val) *val = n->val;
      return 0;
    }
    for (int d = n->depth - n->skip; d < n->depth; d++)
      if (uk_ma_art_byte_at(n->key, d) != uk_ma_art_byte_at(key, d))
        return -1;
    x = uk_ma_artp_child(t, x, uk_ma_art_byte_at(key, n->depth));
  }
  return -1;
}
/* Live-node histogram by node type, scanned from the pool. */
static inline void uk_ma_artp_stats(const uk_ma_artp_t *t,
                                    size_t hist[5]) {
  for (int i = 0; i < 5; i++) hist[i] = 0;
  for (size_t id = 0; id < t->pool->total_slots; id++) {
    const uk_ma_artc_node_t *n = uk_ma_artp_node(t, (int32_t)id);
    if (!n) continue;
    int cls = uk_ma_artp_cls_of_type(n->type);
    if (cls >= 0) hist[cls]++;
  }
}
static inline int uk_ma_artp_validate_rec(const uk_ma_artp_t *t,
                                          int32_t x,
                                          int parent_depth,
                                          size_t *nodes,
                                          size_t *entries) {
  int actual = -1;
  const uk_ma_artc_node_t *n =
      (const uk_ma_artc_node_t *)uk_ma_artp_ptr_of(t->pool, x,
                                                   &actual);
  if (!n) return -1;
  if (*nodes >= t->pool->total_slots) return -1; /* cycle */
  if (n->depth <= parent_depth) return -1;
  if (n->skip != n->depth - parent_depth - 1) return -1;
  int cls = uk_ma_artp_cls_of_type(n->type);
  if (cls < 0) return -1;
  if (t->pool->slot_bytes[actual] < t->pool->slot_bytes[cls])
    return -1;
  *nodes += 1;
  if (n->type == UK_MA_ARTC_LEAF) {
    if (n->depth != 8 || n->nchild != 0 || n->sub != 1) return -1;
    *entries += 1;
    return 0;
  }
  if (n->depth > 7 || n->nchild < 2 ||
      n->nchild > uk_ma_art_capacity(n->type) ||
      uk_ma_art_class_for(n->nchild) != n->type)
    return -1;
  uint8_t keys[256]; int32_t childs[256];
  int m = uk_ma_artp_collect(t, x, keys, childs);
  if (m != n->nchild) return -1;
  for (int i = 1; i < m; i++)
    if (keys[i - 1] >= keys[i]) return -1;
  uint64_t mask = n->depth ? (~0ULL << (64 - n->depth * 8)) : 0;
  size_t sub = 0;
  for (int i = 0; i < m; i++) {
    const uk_ma_artc_node_t *c = uk_ma_artp_node(t, childs[i]);
    if (!c) return -1;
    if ((c->key & mask) != (n->key & mask)) return -1;
    if (uk_ma_art_byte_at(c->key, n->depth) != keys[i]) return -1;
    if (uk_ma_artp_validate_rec(t, childs[i], n->depth, nodes,
                                entries) < 0)
      return -1;
    sub += c->sub;
  }
  if (n->sub != sub) return -1;
  return 0;
}
/* rc 0 valid: skip accounting, type class, slot fit, subtree
 * counts, entry count, and pool used == reachable nodes. */
static inline int uk_ma_artp_validate(const uk_ma_artp_t *t,
                                      size_t *used) {
  size_t nodes = 0, entries = 0;
  if (t->root >= 0 &&
      uk_ma_artp_validate_rec(t, t->root, -1, &nodes, &entries) < 0)
    return -1;
  size_t pool_used = 0;
  for (int i = 0; i < 5; i++) pool_used += t->pool->used[i];
  if (nodes != pool_used || entries != t->count) return -1;
  size_t hist[5];
  uk_ma_artp_stats(t, hist);
  if (hist[0] + hist[1] + hist[2] + hist[3] + hist[4] != nodes)
    return -1;
  if (hist[0] != t->count) return -1;
  if (used) *used = nodes;
  return 0;
}

/* ---- phase51: typed-pool ART as a page-cache index ----
 * Candidate 2 from phase50 (load was not a sustained dedicated
 * low window, so no Barrett/Montgomery throughput verdict).
 * Page-cache keys are (file_id << 32) | page_index. The index
 * opens on the phase49/50 typed pool sized from a forecast
 * node histogram (phase26 plan + spare); while the forecast
 * holds, live bytes track the typed slot sizes, not the
 * uniform node size. When an insert exhausts the typed pool
 * (phase50 preflight refuses with tree and counters
 * untouched), the wrapper switches once to a caller-provided
 * uniform artc pool: every live leaf is migrated, the refused
 * insert is retried there, and all later operations dispatch
 * to the uniform face. The switch is refused loudly, with
 * the typed tree untouched, when the uniform pool cannot
 * hold the migrated node count plus the new key's worst-case
 * two nodes (leaf + split internal); the migrated node count
 * equals the typed histogram sum because the compressed-ART
 * shape is a function of the key set, not insertion order.
 * Replace of an existing key never allocates, so it keeps
 * working on a full typed pool and never triggers a switch.
 * Prefix count is per file_id (top 32 key bits) on both
 * faces; find steps count internal nodes visited, matching
 * uk_ma_artc_find_steps. Single-threaded; the switch is a
 * one-way migration, not dual-write. Clean-room. */
typedef struct {
  uk_ma_tpool_t pool;
  uk_ma_artp_t tree;
  uk_ma_artc_t uni;
  int switched;
  size_t forecast_slots[5];
  size_t scratch_bytes;         /* typed-pool scratch used */
  size_t uniform_forecast_bytes;/* uniform bytes for forecast */
  uint64_t inserts, replaces, erases, finds, find_hits;
  uint64_t find_steps, prefix_queries;
  uint64_t switches, migrated_entries, migrated_nodes;
  size_t live_bytes_before_switch;
  size_t uniform_bytes_after_switch;
} uk_ma_pgcache51_t;
static inline uint64_t uk_ma_pgcache51_key(uint32_t file_id,
                                           uint32_t page) {
  return ((uint64_t)file_id << 32) | (uint64_t)page;
}
static inline int uk_ma_pgcache51_open(
    uint8_t *scratch, size_t scratch_len, const size_t hist[5],
    unsigned spare_pct, uk_ma_artc_node_t *uni_nodes,
    size_t uni_cap, uk_ma_pgcache51_t *pg) {
  if (!pg || !hist || (uni_cap && !uni_nodes)) return -1;
  for (int i = 0; i < 5; i++) pg->forecast_slots[i] = 0;
  pg->scratch_bytes = 0;
  pg->uniform_forecast_bytes = 0;
  if (uk_ma_artp_open_hist(scratch, scratch_len, hist, spare_pct,
                           &pg->pool, &pg->tree,
                           pg->forecast_slots, &pg->scratch_bytes,
                           &pg->uniform_forecast_bytes))
    return -1;
  uk_ma_artc_init(&pg->uni, uni_nodes, uni_cap);
  pg->switched = 0;
  pg->inserts = pg->replaces = pg->erases = 0;
  pg->finds = pg->find_hits = pg->find_steps = 0;
  pg->prefix_queries = 0;
  pg->switches = pg->migrated_entries = pg->migrated_nodes = 0;
  pg->live_bytes_before_switch = 0;
  pg->uniform_bytes_after_switch = 0;
  return 0;
}
static inline size_t uk_ma_pgcache51_count(
    const uk_ma_pgcache51_t *pg) {
  return pg->switched ? pg->uni.count : pg->tree.count;
}
/* One-way migration typed -> uniform. rc 0 switched (or
 * already switched), -1 uniform pool too small, typed tree
 * untouched. */
static inline int uk_ma_pgcache51_switch(uk_ma_pgcache51_t *pg) {
  if (pg->switched) return 0;
  size_t hist[5], used = 0;
  uk_ma_artp_stats(&pg->tree, hist);
  for (int i = 0; i < 5; i++) used += hist[i];
  if (pg->uni.cap < used + 2) return -1;
  pg->live_bytes_before_switch = uk_ma_tpool_live_bytes(&pg->pool);
  uint64_t migrated = 0;
  for (size_t id = 0; id < pg->pool.total_slots; id++) {
    const uk_ma_artc_node_t *n = uk_ma_artp_node(&pg->tree,
                                                 (int32_t)id);
    if (!n || n->type != UK_MA_ARTC_LEAF) continue;
    if (uk_ma_artc_insert(&pg->uni, n->key, n->val) != 0)
      return -1; /* unreachable given the capacity precheck */
    migrated++;
  }
  pg->switched = 1;
  pg->switches++;
  pg->migrated_entries = migrated;
  pg->migrated_nodes = pg->uni.used;
  pg->uniform_bytes_after_switch =
      pg->uni.used * sizeof(uk_ma_artc_node_t);
  return 0;
}
/* rc 0 inserted, 1 replaced, -1 refused (typed pool full and
 * uniform pool too small to switch, or uniform pool full);
 * on -1 the index contents are unchanged. */
static inline int uk_ma_pgcache51_insert(uk_ma_pgcache51_t *pg,
                                         uint64_t key,
                                         uint64_t val) {
  if (!pg) return -1;
  int rc;
  if (!pg->switched) {
    rc = uk_ma_artp_insert(&pg->tree, key, val);
    if (rc < 0) {
      if (uk_ma_pgcache51_switch(pg)) return -1;
      rc = uk_ma_artc_insert(&pg->uni, key, val);
      if (rc == 0)
        pg->uniform_bytes_after_switch =
            pg->uni.used * sizeof(uk_ma_artc_node_t);
    }
  } else {
    rc = uk_ma_artc_insert(&pg->uni, key, val);
  }
  if (rc == 0) pg->inserts++;
  else if (rc == 1) pg->replaces++;
  return rc;
}
static inline int uk_ma_pgcache51_erase(uk_ma_pgcache51_t *pg,
                                        uint64_t key) {
  if (!pg) return -1;
  int rc = pg->switched ? uk_ma_artc_erase(&pg->uni, key)
                        : uk_ma_artp_erase(&pg->tree, key);
  if (rc == 0) pg->erases++;
  return rc;
}
/* Internal nodes visited, same accounting as
 * uk_ma_artc_find_steps. */
static inline int uk_ma_artp_find_steps51(const uk_ma_artp_t *t,
                                         uint64_t key,
                                         uint64_t *val,
                                         int *steps) {
  int visited = 0;
  int32_t x = t->root;
  while (x >= 0) {
    const uk_ma_artc_node_t *n = uk_ma_artp_node(t, x);
    if (!n) return -1;
    if (n->type == UK_MA_ARTC_LEAF) {
      if (steps) *steps = visited;
      if (n->key != key) return -1;
      if (val) *val = n->val;
      return 0;
    }
    visited++;
    for (int d = n->depth - n->skip; d < n->depth; d++)
      if (uk_ma_art_byte_at(n->key, d) != uk_ma_art_byte_at(key, d)) {
        if (steps) *steps = visited;
        return -1;
      }
    x = uk_ma_artp_child(t, x, uk_ma_art_byte_at(key, n->depth));
  }
  if (steps) *steps = visited;
  return -1;
}
static inline int uk_ma_pgcache51_find(uk_ma_pgcache51_t *pg,
                                       uint64_t key,
                                       uint64_t *val) {
  if (!pg) return -1;
  int steps = 0;
  int rc = pg->switched
               ? uk_ma_artc_find_steps(&pg->uni, key, val, &steps)
               : uk_ma_artp_find_steps51(&pg->tree, key, val,
                                         &steps);
  pg->finds++;
  pg->find_steps += (uint64_t)steps;
  if (rc == 0) pg->find_hits++;
  return rc;
}
static inline size_t uk_ma_artp_prefix_rec51(
    const uk_ma_artp_t *t, int32_t x, uint64_t prefix, int bits) {
  const uk_ma_artc_node_t *n = uk_ma_artp_node(t, x);
  if (!n) return 0;
  if (n->type == UK_MA_ARTC_LEAF)
    return uk_ma_art_prefix_match(n->key, prefix, bits) ? 1 : 0;
  if (bits <= n->depth * 8)
    return uk_ma_art_prefix_match(n->key, prefix, bits) ? n->sub : 0;
  uint8_t keys[256]; int32_t childs[256];
  int m = uk_ma_artp_collect(t, x, keys, childs);
  size_t total = 0;
  for (int i = 0; i < m; i++)
    total += uk_ma_artp_prefix_rec51(t, childs[i], prefix, bits);
  return total;
}
/* Live pages of one file_id. */
static inline int uk_ma_pgcache51_prefix_count(
    uk_ma_pgcache51_t *pg, uint32_t file_id, size_t *out) {
  if (!pg || !out) return -1;
  uint64_t prefix = (uint64_t)file_id << 32;
  pg->prefix_queries++;
  if (pg->switched)
    return uk_ma_artc_prefix_count(&pg->uni, prefix, 32, out);
  *out = pg->tree.root < 0
             ? 0
             : uk_ma_artp_prefix_rec51(&pg->tree, pg->tree.root,
                                       prefix, 32);
  return 0;
}
typedef struct {
  size_t count;
  size_t hist[5];       /* live nodes by type, active face */
  size_t used_nodes;
  size_t live_bytes;    /* typed slot bytes, or uniform bytes */
  size_t uniform_bytes; /* same nodes at uniform node size */
  int switched;
} uk_ma_pgcache51_report_t;
static inline void uk_ma_pgcache51_report(
    const uk_ma_pgcache51_t *pg, uk_ma_pgcache51_report_t *rep) {
  rep->switched = pg->switched;
  rep->count = uk_ma_pgcache51_count(pg);
  if (pg->switched) {
    uk_ma_artc_stats(&pg->uni, rep->hist);
    rep->used_nodes = pg->uni.used;
    rep->live_bytes = rep->used_nodes * sizeof(uk_ma_artc_node_t);
  } else {
    uk_ma_artp_stats(&pg->tree, rep->hist);
    rep->used_nodes = 0;
    for (int i = 0; i < 5; i++) rep->used_nodes += rep->hist[i];
    rep->live_bytes = uk_ma_tpool_live_bytes(&pg->pool);
  }
  rep->uniform_bytes = rep->used_nodes * sizeof(uk_ma_artc_node_t);
}

/* ---- phase52: page-cache eviction over the phase51 index ----
 * Candidate 2 from phase51 (load was not a sustained dedicated
 * low window, so no Barrett/Montgomery throughput verdict).
 * A bounded cache layer wraps uk_ma_pgcache51_*: caller
 * entry slots track key, reference bit, last-touch tick and
 * a pinned flag. Insert of a new key at capacity evicts one
 * clock victim first (hand scans entries, clears reference
 * bits, skips pinned); find/replace/insert touch the entry.
 * Prefix eviction removes the least-recently-touched
 * unpinned pages of one file_id, oldest first. Every
 * eviction erases from the phase51 index, so on the typed
 * face the ART node converts/free return slots to the typed
 * pool and live bytes shrink with the entry count; on the
 * uniform face nodes return to the uniform free list.
 * Shrinking capacity evicts by clock until the count fits,
 * refused unchanged when pinned pages alone exceed the new
 * capacity. Switch-back: after a phase51 switch to uniform,
 * once evictions bring the live node histogram back inside
 * the forecast typed slots, the typed pool is reopened from
 * the same scratch/forecast and every live leaf migrates
 * back, restoring typed live bytes; a histogram that still
 * exceeds the forecast refuses loudly with the uniform face
 * untouched. Entry lookup is a linear scan (model layer);
 * single-threaded; eviction is cache semantics, an evicted
 * page is a later miss, not data loss. Clean-room. */
typedef struct {
  uint64_t key;
  uint64_t tick;
  uint8_t ref;
  uint8_t pinned;
} uk_ma_pgcache52_entry_t;
typedef struct {
  uk_ma_pgcache51_t pg;
  uk_ma_pgcache52_entry_t *entries;
  size_t entry_cap;
  size_t capacity;
  size_t count;
  size_t hand;
  uint64_t tick;
  uint64_t evictions, clock_evictions, prefix_evictions;
  uint64_t clock_scans, ref_clears, pinned_skips, touches;
  uint64_t switchbacks, switchback_refused;
  size_t hist_forecast[5];
  unsigned spare_pct;
  uint8_t *scratch;
  size_t scratch_len;
  uk_ma_artc_node_t *uni_nodes;
  size_t uni_cap;
  size_t live_bytes_before_switchback;
  size_t live_bytes_after_switchback;
} uk_ma_pgcache52_t;
static inline int uk_ma_pgcache52_open(
    uint8_t *scratch, size_t scratch_len, const size_t hist[5],
    unsigned spare_pct, uk_ma_artc_node_t *uni_nodes,
    size_t uni_cap, uk_ma_pgcache52_entry_t *entries,
    size_t entry_cap, size_t capacity, uk_ma_pgcache52_t *c) {
  if (!c || !entries || !capacity || capacity > entry_cap)
    return -1;
  if (uk_ma_pgcache51_open(scratch, scratch_len, hist, spare_pct,
                           uni_nodes, uni_cap, &c->pg))
    return -1;
  c->entries = entries;
  c->entry_cap = entry_cap;
  c->capacity = capacity;
  c->count = 0;
  c->hand = 0;
  c->tick = 0;
  c->evictions = c->clock_evictions = c->prefix_evictions = 0;
  c->clock_scans = c->ref_clears = c->pinned_skips = 0;
  c->touches = 0;
  c->switchbacks = c->switchback_refused = 0;
  for (int i = 0; i < 5; i++) c->hist_forecast[i] = hist[i];
  c->spare_pct = spare_pct;
  c->scratch = scratch;
  c->scratch_len = scratch_len;
  c->uni_nodes = uni_nodes;
  c->uni_cap = uni_cap;
  c->live_bytes_before_switchback = 0;
  c->live_bytes_after_switchback = 0;
  return 0;
}
static inline long uk_ma_pgcache52_slot(
    const uk_ma_pgcache52_t *c, uint64_t key) {
  for (size_t i = 0; i < c->count; i++)
    if (c->entries[i].key == key) return (long)i;
  return -1;
}
static inline void uk_ma_pgcache52_touch(uk_ma_pgcache52_t *c,
                                         size_t i) {
  c->entries[i].ref = 1;
  c->entries[i].tick = ++c->tick;
  c->touches++;
}
static inline int uk_ma_pgcache52_drop(uk_ma_pgcache52_t *c,
                                       size_t i) {
  uint64_t key = c->entries[i].key;
  if (uk_ma_pgcache51_erase(&c->pg, key)) return -1;
  c->count--;
  if (i != c->count) c->entries[i] = c->entries[c->count];
  if (c->hand >= c->count) c->hand = 0;
  return 0;
}
/* Evict one clock victim. rc 0 evicted (*out_key set when
 * non-NULL), -1 nothing evictable (empty or all pinned),
 * contents unchanged. */
static inline int uk_ma_pgcache52_evict_clock(
    uk_ma_pgcache52_t *c, uint64_t *out_key) {
  if (!c || !c->count) return -1;
  size_t evictable = 0;
  for (size_t i = 0; i < c->count; i++)
    if (!c->entries[i].pinned) evictable++;
  if (!evictable) return -1;
  for (size_t scan = 0; scan < 3 * c->count + 3; scan++) {
    size_t i = c->hand;
    c->hand = (c->hand + 1) % c->count;
    c->clock_scans++;
    if (c->entries[i].pinned) {
      c->pinned_skips++;
      continue;
    }
    if (c->entries[i].ref) {
      c->entries[i].ref = 0;
      c->ref_clears++;
      continue;
    }
    uint64_t key = c->entries[i].key;
    if (uk_ma_pgcache52_drop(c, i)) return -1;
    c->hand = c->count ? i % c->count : 0;
    c->evictions++;
    c->clock_evictions++;
    if (out_key) *out_key = key;
    return 0;
  }
  return -1; /* unreachable: a full clear pass exposes a victim */
}
/* Evict up to max_evict least-recently-touched unpinned
 * pages of one file_id, oldest first. rc 0 with *out_n
 * evicted (keys copied to out_keys when non-NULL), -1 bad
 * arguments. Fewer than max_evict when the prefix runs out
 * of evictable pages; pinned pages are never evicted. */
static inline int uk_ma_pgcache52_evict_prefix(
    uk_ma_pgcache52_t *c, uint32_t file_id, size_t max_evict,
    uint64_t *out_keys, size_t *out_n) {
  if (!c || !out_n) return -1;
  *out_n = 0;
  while (*out_n < max_evict) {
    long best = -1;
    for (size_t i = 0; i < c->count; i++) {
      if ((uint32_t)(c->entries[i].key >> 32) != file_id)
        continue;
      if (c->entries[i].pinned) continue;
      if (best < 0 ||
          c->entries[i].tick < c->entries[best].tick ||
          (c->entries[i].tick == c->entries[best].tick &&
           c->entries[i].key < c->entries[best].key))
        best = (long)i;
    }
    if (best < 0) break;
    uint64_t key = c->entries[best].key;
    if (uk_ma_pgcache52_drop(c, (size_t)best)) return -1;
    if (out_keys) out_keys[*out_n] = key;
    (*out_n)++;
    c->evictions++;
    c->prefix_evictions++;
  }
  return 0;
}
/* rc 0 inserted, 1 replaced, -1 refused. A new key at
 * capacity evicts one clock victim first; when every page
 * is pinned the insert refuses with contents unchanged. If
 * the index insert still fails after an eviction (typed
 * pool full and uniform pool too small), the eviction
 * stands: cache semantics, the page is a later miss. */
static inline int uk_ma_pgcache52_insert(uk_ma_pgcache52_t *c,
                                         uint64_t key,
                                         uint64_t val) {
  if (!c) return -1;
  long i = uk_ma_pgcache52_slot(c, key);
  if (i >= 0) {
    int rc = uk_ma_pgcache51_insert(&c->pg, key, val);
    if (rc == 1) uk_ma_pgcache52_touch(c, (size_t)i);
    return rc;
  }
  if (c->count >= c->capacity &&
      uk_ma_pgcache52_evict_clock(c, NULL))
    return -1;
  int rc = uk_ma_pgcache51_insert(&c->pg, key, val);
  if (rc != 0) return -1;
  size_t slot = c->count++;
  c->entries[slot].key = key;
  c->entries[slot].ref = 0;
  c->entries[slot].pinned = 0;
  c->entries[slot].tick = 0;
  uk_ma_pgcache52_touch(c, slot);
  return 0;
}
static inline int uk_ma_pgcache52_erase(uk_ma_pgcache52_t *c,
                                        uint64_t key) {
  if (!c) return -1;
  long i = uk_ma_pgcache52_slot(c, key);
  if (i < 0) return -1;
  return uk_ma_pgcache52_drop(c, (size_t)i);
}
static inline int uk_ma_pgcache52_find(uk_ma_pgcache52_t *c,
                                       uint64_t key,
                                       uint64_t *val) {
  if (!c) return -1;
  int rc = uk_ma_pgcache51_find(&c->pg, key, val);
  if (rc == 0) {
    long i = uk_ma_pgcache52_slot(c, key);
    if (i >= 0) uk_ma_pgcache52_touch(c, (size_t)i);
  }
  return rc;
}
static inline int uk_ma_pgcache52_pin(uk_ma_pgcache52_t *c,
                                      uint64_t key, int pinned) {
  if (!c) return -1;
  long i = uk_ma_pgcache52_slot(c, key);
  if (i < 0) return -1;
  c->entries[i].pinned = pinned ? 1 : 0;
  return 0;
}
/* Resize capacity. Shrinking evicts by clock until the
 * count fits; refused unchanged when pinned pages alone
 * exceed the new capacity. */
static inline int uk_ma_pgcache52_set_capacity(
    uk_ma_pgcache52_t *c, size_t capacity) {
  if (!c || !capacity || capacity > c->entry_cap) return -1;
  size_t pinned = 0;
  for (size_t i = 0; i < c->count; i++)
    if (c->entries[i].pinned) pinned++;
  if (pinned > capacity) return -1;
  c->capacity = capacity;
  while (c->count > c->capacity)
    if (uk_ma_pgcache52_evict_clock(c, NULL)) return -1;
  return 0;
}
/* Switch back uniform -> typed after evictions shrink the
 * live histogram inside the forecast typed slots. rc 0
 * switched back, 1 not switched (nothing to do), -1
 * refused: histogram still exceeds the forecast, uniform
 * face untouched. Migration reopens the typed pool from
 * the same scratch/forecast and re-inserts every live
 * leaf; the uniform pool is then re-initialised empty. */
static inline int uk_ma_pgcache52_switchback(
    uk_ma_pgcache52_t *c) {
  if (!c) return -1;
  if (!c->pg.switched) return 1;
  uk_ma_pgcache51_report_t rep;
  uk_ma_pgcache51_report(&c->pg, &rep);
  for (int i = 0; i < 5; i++)
    if (rep.hist[i] > c->pg.forecast_slots[i]) {
      c->switchback_refused++;
      return -1;
    }
  c->live_bytes_before_switchback = rep.live_bytes;
  uint64_t switches = c->pg.switches;
  /* Sorted insertion keeps intermediate node shapes close to
   * the final histogram; entry order changes, hand resets. */
  for (size_t i = 1; i < c->count; i++) {
    uk_ma_pgcache52_entry_t e = c->entries[i];
    size_t j = i;
    while (j > 0 && c->entries[j - 1].key > e.key) {
      c->entries[j] = c->entries[j - 1];
      j--;
    }
    c->entries[j] = e;
  }
  c->hand = 0;
  uk_ma_pgcache51_t fresh;
  /* uni_cap 0 while migrating: a failed typed insert must
   * not switch fresh onto the shared uniform node array and
   * overwrite the live uniform face. */
  if (uk_ma_pgcache51_open(c->scratch, c->scratch_len,
                           c->hist_forecast, c->spare_pct,
                           NULL, 0, &fresh))
    return -1;
  for (size_t i = 0; i < c->count; i++) {
    uint64_t val = 0;
    if (uk_ma_artc_find(&c->pg.uni, c->entries[i].key, &val) ||
        uk_ma_pgcache51_insert(&fresh, c->entries[i].key, val) != 0) {
      c->switchback_refused++;
      return -1; /* c->pg still holds the uniform face */
    }
  }
  uk_ma_artc_init(&fresh.uni, c->uni_nodes, c->uni_cap);
  fresh.switches = switches;
  fresh.migrated_entries = c->pg.migrated_entries;
  fresh.migrated_nodes = c->pg.migrated_nodes;
  fresh.live_bytes_before_switch = c->pg.live_bytes_before_switch;
  fresh.uniform_bytes_after_switch =
      c->pg.uniform_bytes_after_switch;
  c->pg = fresh;
  /* tree.pool is a self-pointer into the pgcache51 struct;
   * rebind it after the struct copy. */
  c->pg.tree.pool = &c->pg.pool;
  c->switchbacks++;
  uk_ma_pgcache51_report(&c->pg, &rep);
  c->live_bytes_after_switchback = rep.live_bytes;
  return 0;
}
typedef struct {
  size_t count;
  size_t capacity;
  size_t pinned;
  int switched;
  size_t hist[5];
  size_t used_nodes;
  size_t live_bytes;
  size_t uniform_bytes;
} uk_ma_pgcache52_report_t;
static inline void uk_ma_pgcache52_report(
    const uk_ma_pgcache52_t *c, uk_ma_pgcache52_report_t *rep) {
  uk_ma_pgcache51_report_t inner;
  uk_ma_pgcache51_report(&c->pg, &inner);
  rep->count = c->count;
  rep->capacity = c->capacity;
  rep->pinned = 0;
  for (size_t i = 0; i < c->count; i++)
    if (c->entries[i].pinned) rep->pinned++;
  rep->switched = inner.switched;
  for (int i = 0; i < 5; i++) rep->hist[i] = inner.hist[i];
  rep->used_nodes = inner.used_nodes;
  rep->live_bytes = inner.live_bytes;
  rep->uniform_bytes = inner.uniform_bytes;
}

/* ---- phase53: dirty writeback, readahead, hash index ----
 * Candidate 2 continued from phase52 (load was not a
 * sustained dedicated low window, so still no Barrett/
 * Montgomery throughput verdict). A layer wraps
 * uk_ma_pgcache52_* unchanged and adds three faces:
 * (1) Dirty-page writeback ledger: insert/mark_dirty track
 * a per-key dirty slot holding the latest value snapshot;
 * after any mutating call, dirty keys that vanished through
 * clock/prefix/shrink eviction are reconciled into a caller
 * writeback ring (key+value, oldest first) instead of being
 * silently dropped. Explicit erase of a dirty page is an
 * invalidation, counted separately, never written back.
 * flush/flush_all clear dirty in place; wb_drain hands the
 * queued writebacks to the caller. A full ring drops the
 * oldest entry and counts the overflow loudly.
 * (2) Readahead window: access() detects sequential pages
 * of one file_id; from the second sequential access it
 * prefetches up to ra_window following pages that are not
 * resident (placeholder value = page number, clean), marks
 * them prefetched, and counts a readahead hit when a later
 * find/access consumes one. Prefetch inserts go through
 * the same eviction path, so a dirty victim they displace
 * still lands in the writeback ring. Unused prefetched
 * pages evicted before consumption are counted.
 * (3) Hash index evaluation: dirty/prefetch side slots live
 * in a caller open-addressing hash table (power-of-two,
 * linear probing, tombstones) replacing the phase52-style
 * linear scan for this layer; lookups and probes are
 * counted so the gate can account probe cost per lookup.
 * Model layer; single-threaded; not wired into page
 * cache/mmap/guest hot paths. Clean-room. */
typedef struct {
  uint64_t key;
  uint64_t val;
  uint8_t state; /* 0 empty, 1 present, 2 tombstone */
  uint8_t dirty;
  uint8_t prefetched;
} uk_ma_pgcache53_slot_t;
typedef struct {
  uint64_t key;
  uint64_t val;
} uk_ma_pgcache53_wb_t;
typedef struct {
  uk_ma_pgcache52_t c;
  uk_ma_pgcache53_slot_t *slots;
  size_t slot_cap;
  size_t slot_used;
  uk_ma_pgcache53_wb_t *wb;
  size_t wb_cap, wb_head, wb_count;
  size_t ra_window;
  uint32_t last_file, last_page;
  int have_last;
  unsigned run;
  uint64_t dirty_marks, dirty_coalesced, dirty_evicted;
  uint64_t dirty_invalidated, dirty_flushed, dirty_cleared_wt;
  uint64_t wb_enqueued, wb_drained, wb_overflow;
  uint64_t ra_issued, ra_hits, ra_skipped_present;
  uint64_t ra_evicted_unused, ra_dirty_evictions;
  uint64_t hash_lookups, hash_probes;
} uk_ma_pgcache53_t;
static inline size_t uk_ma_pgcache53_hash(uint64_t key) {
  uint64_t x = key + 0x9e3779b97f4a7c15ull;
  x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
  x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
  return (size_t)(x ^ (x >> 31));
}
/* Probe the side table. Returns slot index or -1. */
static inline long uk_ma_pgcache53_slot(
    uk_ma_pgcache53_t *w, uint64_t key) {
  size_t mask = w->slot_cap - 1;
  size_t i = uk_ma_pgcache53_hash(key) & mask;
  w->hash_lookups++;
  for (size_t n = 0; n < w->slot_cap; n++) {
    w->hash_probes++;
    uk_ma_pgcache53_slot_t *s = &w->slots[i];
    if (s->state == 0) return -1;
    if (s->state == 1 && s->key == key) return (long)i;
    i = (i + 1) & mask;
  }
  return -1;
}
/* Find or create a side slot; -1 only when the table is
 * full of present slots (open requires slot_cap >=
 * 2*capacity, and present slots never exceed the resident
 * count, so this is a loud guard, not an expected path). */
static inline long uk_ma_pgcache53_slot_new(
    uk_ma_pgcache53_t *w, uint64_t key) {
  long i = uk_ma_pgcache53_slot(w, key);
  if (i >= 0) return i;
  size_t mask = w->slot_cap - 1;
  size_t j = uk_ma_pgcache53_hash(key) & mask;
  long tomb = -1;
  for (size_t n = 0; n < w->slot_cap; n++) {
    uk_ma_pgcache53_slot_t *s = &w->slots[j];
    if (s->state == 2 && tomb < 0) tomb = (long)j;
    if (s->state == 0) {
      size_t at = tomb >= 0 ? (size_t)tomb : j;
      w->slots[at].key = key;
      w->slots[at].val = 0;
      w->slots[at].state = 1;
      w->slots[at].dirty = 0;
      w->slots[at].prefetched = 0;
      w->slot_used++;
      return (long)at;
    }
    j = (j + 1) & mask;
  }
  if (tomb >= 0) {
    w->slots[tomb].key = key;
    w->slots[tomb].val = 0;
    w->slots[tomb].state = 1;
    w->slots[tomb].dirty = 0;
    w->slots[tomb].prefetched = 0;
    w->slot_used++;
    return tomb;
  }
  return -1;
}
static inline void uk_ma_pgcache53_slot_drop(
    uk_ma_pgcache53_t *w, size_t i) {
  w->slots[i].state = 2;
  w->slots[i].dirty = 0;
  w->slots[i].prefetched = 0;
  w->slot_used--;
}
static inline void uk_ma_pgcache53_wb_push(
    uk_ma_pgcache53_t *w, uint64_t key, uint64_t val) {
  if (w->wb_count == w->wb_cap) {
    w->wb_head = (w->wb_head + 1) % w->wb_cap;
    w->wb_count--;
    w->wb_overflow++;
  }
  size_t at = (w->wb_head + w->wb_count) % w->wb_cap;
  w->wb[at].key = key;
  w->wb[at].val = val;
  w->wb_count++;
  w->wb_enqueued++;
}
/* After a mutating call: side slots whose key is no longer
 * resident were evicted. Dirty ones go to the writeback
 * ring with their value snapshot; unused prefetched ones
 * are counted. Returns dirty evictions reconciled. */
static inline uint64_t uk_ma_pgcache53_reconcile(
    uk_ma_pgcache53_t *w) {
  uint64_t n = 0;
  for (size_t i = 0; i < w->slot_cap; i++) {
    uk_ma_pgcache53_slot_t *s = &w->slots[i];
    if (s->state != 1) continue;
    if (uk_ma_pgcache52_slot(&w->c, s->key) >= 0) continue;
    if (s->dirty) {
      uk_ma_pgcache53_wb_push(w, s->key, s->val);
      w->dirty_evicted++;
      n++;
    } else if (s->prefetched) {
      w->ra_evicted_unused++;
    }
    uk_ma_pgcache53_slot_drop(w, i);
  }
  return n;
}
static inline int uk_ma_pgcache53_open(
    uint8_t *scratch, size_t scratch_len, const size_t hist[5],
    unsigned spare_pct, uk_ma_artc_node_t *uni_nodes,
    size_t uni_cap, uk_ma_pgcache52_entry_t *entries,
    size_t entry_cap, size_t capacity,
    uk_ma_pgcache53_slot_t *slots, size_t slot_cap,
    uk_ma_pgcache53_wb_t *wb, size_t wb_cap, size_t ra_window,
    uk_ma_pgcache53_t *w) {
  if (!w || !slots || !wb || !wb_cap) return -1;
  if (slot_cap < 16 || (slot_cap & (slot_cap - 1)) ||
      slot_cap < 2 * capacity)
    return -1;
  if (uk_ma_pgcache52_open(scratch, scratch_len, hist, spare_pct,
                           uni_nodes, uni_cap, entries, entry_cap,
                           capacity, &w->c))
    return -1;
  for (size_t i = 0; i < slot_cap; i++) slots[i].state = 0;
  w->slots = slots;
  w->slot_cap = slot_cap;
  w->slot_used = 0;
  w->wb = wb;
  w->wb_cap = wb_cap;
  w->wb_head = 0;
  w->wb_count = 0;
  w->ra_window = ra_window;
  w->last_file = w->last_page = 0;
  w->have_last = 0;
  w->run = 0;
  w->dirty_marks = w->dirty_coalesced = w->dirty_evicted = 0;
  w->dirty_invalidated = w->dirty_flushed = 0;
  w->dirty_cleared_wt = 0;
  w->wb_enqueued = w->wb_drained = w->wb_overflow = 0;
  w->ra_issued = w->ra_hits = w->ra_skipped_present = 0;
  w->ra_evicted_unused = w->ra_dirty_evictions = 0;
  w->hash_lookups = w->hash_probes = 0;
  return 0;
}
/* rc 0 inserted, 1 replaced, -1 refused (phase52 rc).
 * dirty=1 records the value snapshot as dirty; dirty=0 is
 * a write-through: a resident dirty page becomes clean. */
static inline int uk_ma_pgcache53_insert(
    uk_ma_pgcache53_t *w, uint64_t key, uint64_t val,
    int dirty) {
  if (!w) return -1;
  int rc = uk_ma_pgcache52_insert(&w->c, key, val);
  if (rc >= 0) {
    if (dirty) {
      long i = uk_ma_pgcache53_slot_new(w, key);
      if (i >= 0) {
        if (w->slots[i].dirty) w->dirty_coalesced++;
        w->slots[i].dirty = 1;
        w->slots[i].val = val;
        w->dirty_marks++;
      }
    } else {
      long i = uk_ma_pgcache53_slot(w, key);
      if (i >= 0 && w->slots[i].dirty) {
        w->slots[i].dirty = 0;
        w->dirty_cleared_wt++;
        if (!w->slots[i].prefetched)
          uk_ma_pgcache53_slot_drop(w, (size_t)i);
      }
    }
  }
  uk_ma_pgcache53_reconcile(w);
  return rc;
}
/* Mark a resident page dirty with a new value (also stored
 * into the cache). rc 0, -1 not resident/bad. */
static inline int uk_ma_pgcache53_mark_dirty(
    uk_ma_pgcache53_t *w, uint64_t key, uint64_t val) {
  if (!w || uk_ma_pgcache52_slot(&w->c, key) < 0) return -1;
  if (uk_ma_pgcache52_insert(&w->c, key, val) != 1) return -1;
  long i = uk_ma_pgcache53_slot_new(w, key);
  if (i < 0) return -1;
  if (w->slots[i].dirty) w->dirty_coalesced++;
  w->slots[i].dirty = 1;
  w->slots[i].val = val;
  w->dirty_marks++;
  return 0;
}
/* rc 0 flushed (was dirty), 1 not dirty, -1 bad. */
static inline int uk_ma_pgcache53_flush(
    uk_ma_pgcache53_t *w, uint64_t key) {
  if (!w) return -1;
  long i = uk_ma_pgcache53_slot(w, key);
  if (i < 0 || !w->slots[i].dirty) return 1;
  w->slots[i].dirty = 0;
  w->dirty_flushed++;
  if (!w->slots[i].prefetched)
    uk_ma_pgcache53_slot_drop(w, (size_t)i);
  return 0;
}
static inline int uk_ma_pgcache53_flush_all(
    uk_ma_pgcache53_t *w, size_t *out_n) {
  if (!w || !out_n) return -1;
  *out_n = 0;
  for (size_t i = 0; i < w->slot_cap; i++) {
    uk_ma_pgcache53_slot_t *s = &w->slots[i];
    if (s->state != 1 || !s->dirty) continue;
    s->dirty = 0;
    w->dirty_flushed++;
    (*out_n)++;
    if (!s->prefetched) uk_ma_pgcache53_slot_drop(w, i);
  }
  return 0;
}
/* Drain up to out_cap queued writebacks, oldest first. */
static inline int uk_ma_pgcache53_wb_drain(
    uk_ma_pgcache53_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n) {
  if (!w || !out || !out_n) return -1;
  size_t n = w->wb_count < out_cap ? w->wb_count : out_cap;
  for (size_t i = 0; i < n; i++)
    out[i] = w->wb[(w->wb_head + i) % w->wb_cap];
  w->wb_head = (w->wb_head + n) % w->wb_cap;
  w->wb_count -= n;
  w->wb_drained += n;
  *out_n = n;
  return 0;
}
/* Explicit erase: a dirty page is invalidated, counted,
 * never queued for writeback. rc phase52 erase rc. */
static inline int uk_ma_pgcache53_erase(
    uk_ma_pgcache53_t *w, uint64_t key) {
  if (!w || uk_ma_pgcache52_slot(&w->c, key) < 0) return -1;
  long i = uk_ma_pgcache53_slot(w, key);
  if (i >= 0) {
    if (w->slots[i].dirty) w->dirty_invalidated++;
    uk_ma_pgcache53_slot_drop(w, (size_t)i);
  }
  return uk_ma_pgcache52_erase(&w->c, key);
}
static inline int uk_ma_pgcache53_find(
    uk_ma_pgcache53_t *w, uint64_t key, uint64_t *val) {
  if (!w) return -1;
  int rc = uk_ma_pgcache52_find(&w->c, key, val);
  if (rc == 0) {
    long i = uk_ma_pgcache53_slot(w, key);
    if (i >= 0 && w->slots[i].prefetched) {
      w->slots[i].prefetched = 0;
      w->ra_hits++;
      if (!w->slots[i].dirty)
        uk_ma_pgcache53_slot_drop(w, (size_t)i);
    }
  }
  return rc;
}
static inline int uk_ma_pgcache53_pin(
    uk_ma_pgcache53_t *w, uint64_t key, int pinned) {
  if (!w) return -1;
  return uk_ma_pgcache52_pin(&w->c, key, pinned);
}
static inline int uk_ma_pgcache53_evict_prefix(
    uk_ma_pgcache53_t *w, uint32_t file_id, size_t max_evict,
    uint64_t *out_keys, size_t *out_n) {
  if (!w) return -1;
  int rc = uk_ma_pgcache52_evict_prefix(&w->c, file_id,
                                        max_evict, out_keys,
                                        out_n);
  uk_ma_pgcache53_reconcile(w);
  return rc;
}
static inline int uk_ma_pgcache53_set_capacity(
    uk_ma_pgcache53_t *w, size_t capacity) {
  if (!w) return -1;
  int rc = uk_ma_pgcache52_set_capacity(&w->c, capacity);
  uk_ma_pgcache53_reconcile(w);
  return rc;
}
/* Access one page. rc 0 hit, 1 miss (inserted clean with
 * val_if_miss), -1 refused. Sequential runs of one file
 * trigger prefetch of the next ra_window pages from the
 * second sequential access on; issued prefetch keys are
 * copied to ra_keys (up to ra_cap) with *ra_n set. */
static inline int uk_ma_pgcache53_access(
    uk_ma_pgcache53_t *w, uint32_t file_id, uint32_t page,
    uint64_t val_if_miss, uint64_t *val_out,
    uint64_t *ra_keys, size_t ra_cap, size_t *ra_n) {
  if (!w || !val_out || !ra_n) return -1;
  *ra_n = 0;
  uint64_t key = uk_ma_pgcache51_key(file_id, page);
  int rc = uk_ma_pgcache53_find(w, key, val_out);
  int hit = rc == 0;
  if (!hit) {
    if (uk_ma_pgcache53_insert(w, key, val_if_miss, 0) < 0)
      return -1;
    *val_out = val_if_miss;
  }
  if (w->have_last && file_id == w->last_file &&
      page == w->last_page + 1)
    w->run++;
  else
    w->run = 0;
  w->last_file = file_id;
  w->last_page = page;
  w->have_last = 1;
  if (w->run >= 1 && w->ra_window) {
    for (size_t d = 1; d <= w->ra_window; d++) {
      uint64_t pk = uk_ma_pgcache51_key(file_id,
                                        page + (uint32_t)d);
      if (uk_ma_pgcache52_slot(&w->c, pk) >= 0) {
        w->ra_skipped_present++;
        continue;
      }
      uint64_t before = w->wb_enqueued;
      if (uk_ma_pgcache53_insert(w, pk, page + d, 0) < 0)
        continue;
      w->ra_dirty_evictions += w->wb_enqueued - before;
      long i = uk_ma_pgcache53_slot_new(w, pk);
      if (i >= 0) w->slots[i].prefetched = 1;
      w->ra_issued++;
      if (ra_keys && *ra_n < ra_cap) ra_keys[(*ra_n)++] = pk;
    }
  }
  return hit ? 0 : 1;
}
typedef struct {
  size_t count;
  size_t capacity;
  size_t dirty;
  size_t prefetched;
  size_t wb_pending;
  size_t slot_used;
  int switched;
  size_t live_bytes;
} uk_ma_pgcache53_report_t;
static inline void uk_ma_pgcache53_report(
    const uk_ma_pgcache53_t *w, uk_ma_pgcache53_report_t *rep) {
  uk_ma_pgcache52_report_t inner;
  uk_ma_pgcache52_report(&w->c, &inner);
  rep->count = inner.count;
  rep->capacity = inner.capacity;
  rep->dirty = 0;
  rep->prefetched = 0;
  for (size_t i = 0; i < w->slot_cap; i++) {
    if (w->slots[i].state != 1) continue;
    if (w->slots[i].dirty) rep->dirty++;
    if (w->slots[i].prefetched) rep->prefetched++;
  }
  rep->wb_pending = w->wb_count;
  rep->slot_used = w->slot_used;
  rep->switched = inner.switched;
  rep->live_bytes = inner.live_bytes;
}

/* ---- phase54: writeback batching, adaptive readahead ----
 * Candidate 2 continued from phase53 (load was still not a
 * sustained dedicated low window, so Barrett/Montgomery
 * throughput remains unjudged). A layer wraps
 * uk_ma_pgcache53_* unchanged and adds:
 * (1) Writeback batch drain: up to batch_cap queued
 * writebacks are taken from the ring, sorted by
 * (file_id, page), duplicate keys coalesced keeping the
 * latest snapshot, and consecutive pages of one file
 * accounted as runs (seek_saved = out - runs). Nothing is
 * drained when the caller output cannot hold the worst
 * case, so a refused batch loses nothing.
 * (2) Sorted flush: resident dirty pages are reported in
 * (file_id, page) order with the same run accounting and
 * then flushed; insufficient output/batch space refuses
 * before touching dirty state.
 * (3) Adaptive readahead: the phase53 window is driven
 * between ra_min and ra_max. A sequential access that
 * consumes a prefetched page grows the window by one; an
 * access during which prefetched pages were evicted unused
 * halves it (floor ra_min); a non-sequential access resets
 * it to ra_min. Grow/shrink/reset and the observed window
 * range are counted. Model layer; single-threaded; not
 * wired into page cache/mmap/guest hot paths. Clean-room. */
typedef struct {
  uint64_t key;
  uint64_t val;
  size_t seq;
} uk_ma_pgcache54_batch_t;
typedef struct {
  size_t in;
  size_t out;
  size_t coalesced;
  size_t runs;
  size_t max_run;
  size_t seek_saved;
} uk_ma_pgcache54_batch_stats_t;
typedef struct {
  uk_ma_pgcache53_t w;
  uk_ma_pgcache54_batch_t *batch;
  size_t batch_cap;
  size_t ra_min, ra_max, ra_cur;
  size_t ra_min_seen, ra_max_seen;
  uint64_t ra_grows, ra_shrinks, ra_resets;
  uint64_t batches, batch_in, batch_out, batch_coalesced;
  uint64_t batch_runs, flush_batches, flush_out, flush_runs;
} uk_ma_pgcache54_t;
static inline int uk_ma_pgcache54_open(
    uint8_t *scratch, size_t scratch_len, const size_t hist[5],
    unsigned spare_pct, uk_ma_artc_node_t *uni_nodes,
    size_t uni_cap, uk_ma_pgcache52_entry_t *entries,
    size_t entry_cap, size_t capacity,
    uk_ma_pgcache53_slot_t *slots, size_t slot_cap,
    uk_ma_pgcache53_wb_t *wb, size_t wb_cap,
    size_t ra_min, size_t ra_max, size_t ra_init,
    uk_ma_pgcache54_batch_t *batch, size_t batch_cap,
    uk_ma_pgcache54_t *w) {
  if (!w || !batch || !batch_cap) return -1;
  if (!ra_min || ra_min > ra_init || ra_init > ra_max ||
      ra_max > 64)
    return -1;
  if (uk_ma_pgcache53_open(scratch, scratch_len, hist, spare_pct,
                           uni_nodes, uni_cap, entries, entry_cap,
                           capacity, slots, slot_cap, wb, wb_cap,
                           ra_init, &w->w))
    return -1;
  w->batch = batch;
  w->batch_cap = batch_cap;
  w->ra_min = ra_min;
  w->ra_max = ra_max;
  w->ra_cur = ra_init;
  w->ra_min_seen = w->ra_max_seen = ra_init;
  w->ra_grows = w->ra_shrinks = w->ra_resets = 0;
  w->batches = w->batch_in = w->batch_out = 0;
  w->batch_coalesced = w->batch_runs = 0;
  w->flush_batches = w->flush_out = w->flush_runs = 0;
  return 0;
}
static inline int uk_ma_pgcache54_insert(
    uk_ma_pgcache54_t *w, uint64_t key, uint64_t val,
    int dirty) {
  if (!w) return -1;
  return uk_ma_pgcache53_insert(&w->w, key, val, dirty);
}
static inline int uk_ma_pgcache54_mark_dirty(
    uk_ma_pgcache54_t *w, uint64_t key, uint64_t val) {
  if (!w) return -1;
  return uk_ma_pgcache53_mark_dirty(&w->w, key, val);
}
static inline int uk_ma_pgcache54_flush(
    uk_ma_pgcache54_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache53_flush(&w->w, key);
}
static inline int uk_ma_pgcache54_erase(
    uk_ma_pgcache54_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache53_erase(&w->w, key);
}
static inline int uk_ma_pgcache54_find(
    uk_ma_pgcache54_t *w, uint64_t key, uint64_t *val) {
  if (!w) return -1;
  return uk_ma_pgcache53_find(&w->w, key, val);
}
static inline int uk_ma_pgcache54_pin(
    uk_ma_pgcache54_t *w, uint64_t key, int pinned) {
  if (!w) return -1;
  return uk_ma_pgcache53_pin(&w->w, key, pinned);
}
static inline int uk_ma_pgcache54_evict_prefix(
    uk_ma_pgcache54_t *w, uint32_t file_id, size_t max_evict,
    uint64_t *out_keys, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache53_evict_prefix(&w->w, file_id,
                                      max_evict, out_keys,
                                      out_n);
}
static inline int uk_ma_pgcache54_set_capacity(
    uk_ma_pgcache54_t *w, size_t capacity) {
  if (!w) return -1;
  return uk_ma_pgcache53_set_capacity(&w->w, capacity);
}
/* Insertion sort by (key, seq); batch sizes are caller
 * bounded and the sort cost is part of the model. */
static inline void uk_ma_pgcache54_sort(
    uk_ma_pgcache54_batch_t *b, size_t n) {
  for (size_t i = 1; i < n; i++) {
    uk_ma_pgcache54_batch_t t = b[i];
    size_t j = i;
    while (j > 0 && (b[j - 1].key > t.key ||
                     (b[j - 1].key == t.key &&
                      b[j - 1].seq > t.seq))) {
      b[j] = b[j - 1];
      j--;
    }
    b[j] = t;
  }
}
/* Coalesce sorted batch into out (latest seq per key wins)
 * and account consecutive-page runs. Returns out count. */
static inline size_t uk_ma_pgcache54_emit(
    const uk_ma_pgcache54_batch_t *b, size_t n,
    uk_ma_pgcache53_wb_t *out,
    uk_ma_pgcache54_batch_stats_t *st) {
  size_t m = 0;
  for (size_t i = 0; i < n; i++) {
    if (i + 1 < n && b[i + 1].key == b[i].key) continue;
    out[m].key = b[i].key;
    out[m].val = b[i].val;
    m++;
  }
  st->in = n;
  st->out = m;
  st->coalesced = n - m;
  st->runs = 0;
  st->max_run = 0;
  size_t run = 0;
  for (size_t i = 0; i < m; i++) {
    if (i && (out[i].key >> 32) == (out[i - 1].key >> 32) &&
        (uint32_t)out[i].key == (uint32_t)out[i - 1].key + 1) {
      run++;
    } else {
      run = 1;
      st->runs++;
    }
    if (run > st->max_run) st->max_run = run;
  }
  st->seek_saved = m - st->runs;
  return m;
}
/* Drain one sorted, coalesced writeback batch. rc 0, -1
 * bad/refused (nothing drained when out_cap cannot hold
 * the worst-case distinct count). */
static inline int uk_ma_pgcache54_wb_batch(
    uk_ma_pgcache54_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w || !out || !out_n || !st) return -1;
  size_t n = w->w.wb_count < w->batch_cap ? w->w.wb_count
                                          : w->batch_cap;
  if (out_cap < n) return -1;
  for (size_t i = 0; i < n; i++) {
    uk_ma_pgcache53_wb_t e =
        w->w.wb[(w->w.wb_head + i) % w->w.wb_cap];
    w->batch[i].key = e.key;
    w->batch[i].val = e.val;
    w->batch[i].seq = i;
  }
  if (n) {
    w->w.wb_head = (w->w.wb_head + n) % w->w.wb_cap;
    w->w.wb_count -= n;
    w->w.wb_drained += n;
  }
  uk_ma_pgcache54_sort(w->batch, n);
  *out_n = uk_ma_pgcache54_emit(w->batch, n, out, st);
  w->batches++;
  w->batch_in += st->in;
  w->batch_out += st->out;
  w->batch_coalesced += st->coalesced;
  w->batch_runs += st->runs;
  return 0;
}
/* Report resident dirty pages sorted, then flush them.
 * rc 0, -1 bad/refused (dirty state untouched). */
static inline int uk_ma_pgcache54_flush_sorted(
    uk_ma_pgcache54_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w || !out || !out_n || !st) return -1;
  size_t n = 0;
  for (size_t i = 0; i < w->w.slot_cap; i++) {
    uk_ma_pgcache53_slot_t *s = &w->w.slots[i];
    if (s->state != 1 || !s->dirty) continue;
    if (n >= w->batch_cap || n >= out_cap) return -1;
    w->batch[n].key = s->key;
    w->batch[n].val = s->val;
    w->batch[n].seq = n;
    n++;
  }
  uk_ma_pgcache54_sort(w->batch, n);
  *out_n = uk_ma_pgcache54_emit(w->batch, n, out, st);
  size_t flushed = 0;
  if (uk_ma_pgcache53_flush_all(&w->w, &flushed) || flushed != n)
    return -1;
  w->flush_batches++;
  w->flush_out += st->out;
  w->flush_runs += st->runs;
  return 0;
}
/* Access with adaptive readahead window (see header). */
static inline int uk_ma_pgcache54_access(
    uk_ma_pgcache54_t *w, uint32_t file_id, uint32_t page,
    uint64_t val_if_miss, uint64_t *val_out,
    uint64_t *ra_keys, size_t ra_cap, size_t *ra_n) {
  if (!w) return -1;
  w->w.ra_window = w->ra_cur;
  uint64_t hits0 = w->w.ra_hits;
  uint64_t unused0 = w->w.ra_evicted_unused;
  int rc = uk_ma_pgcache53_access(&w->w, file_id, page,
                                  val_if_miss, val_out,
                                  ra_keys, ra_cap, ra_n);
  if (rc < 0) return rc;
  if (w->w.run == 0) {
    if (w->ra_cur > w->ra_min) {
      w->ra_cur = w->ra_min;
      w->ra_resets++;
    }
  } else if (w->w.ra_evicted_unused > unused0) {
    if (w->ra_cur > w->ra_min) {
      size_t half = w->ra_cur / 2;
      w->ra_cur = half < w->ra_min ? w->ra_min : half;
      w->ra_shrinks++;
    }
  } else if (w->w.ra_hits > hits0 && w->ra_cur < w->ra_max) {
    w->ra_cur++;
    w->ra_grows++;
  }
  if (w->ra_cur < w->ra_min_seen) w->ra_min_seen = w->ra_cur;
  if (w->ra_cur > w->ra_max_seen) w->ra_max_seen = w->ra_cur;
  return rc;
}
typedef struct {
  size_t count;
  size_t capacity;
  size_t dirty;
  size_t prefetched;
  size_t wb_pending;
  size_t ra_cur;
  size_t ra_min_seen;
  size_t ra_max_seen;
  int switched;
  size_t live_bytes;
} uk_ma_pgcache54_report_t;
static inline void uk_ma_pgcache54_report(
    const uk_ma_pgcache54_t *w, uk_ma_pgcache54_report_t *rep) {
  uk_ma_pgcache53_report_t inner;
  uk_ma_pgcache53_report(&w->w, &inner);
  rep->count = inner.count;
  rep->capacity = inner.capacity;
  rep->dirty = inner.dirty;
  rep->prefetched = inner.prefetched;
  rep->wb_pending = inner.wb_pending;
  rep->ra_cur = w->ra_cur;
  rep->ra_min_seen = w->ra_min_seen;
  rep->ra_max_seen = w->ra_max_seen;
  rep->switched = inner.switched;
  rep->live_bytes = inner.live_bytes;
}

/* ---- phase55: per-file readahead, quota batch, incremental
 * reconcile ---- Candidate 2 continued from phase54 (load
 * was still not a sustained dedicated low window, so
 * Barrett/Montgomery throughput remains unjudged). A layer
 * wraps uk_ma_pgcache54_* state and adds:
 * (1) Per-file adaptive readahead: each file_id keeps its
 * own last page, sequential run and window in a caller
 * bounded state table (LRU eviction of stream state only,
 * counted), so interleaved sequential streams no longer
 * reset each other the way the phase54 single global
 * window did. Grow/halve/reset rules match phase54, applied
 * per file.
 * (2) Writeback batch with per-file quota: the ring is
 * scanned oldest first and up to batch_cap entries are
 * selected with at most per_file_cap entries per file_id,
 * so one hot file cannot head-of-line block other files;
 * unselected entries stay queued in order. Deferred-by-
 * quota and deferred-by-batch-cap are counted separately;
 * insufficient output refuses with nothing drained.
 * (3) Incremental reconcile: a caller index holds exactly
 * the keys carrying a dirty or prefetched side slot.
 * Mutations reconcile by examining only indexed keys
 * instead of scanning the whole side-slot table (phase53
 * full scan); calls/checked/found and the slots not scanned
 * are counted. Simultaneous dirty evictions enter the
 * writeback ring in key order (deterministic), unlike the
 * phase53 hash-slot scan order. Model layer; single-
 * threaded; not wired into page cache/mmap/guest hot
 * paths. Clean-room. */
typedef struct {
  uint32_t file_id;
  uint32_t last_page;
  unsigned run;
  size_t ra_cur;
  uint64_t tick;
  uint64_t accesses, grows, shrinks, resets;
  uint8_t valid, have_last;
} uk_ma_pgcache55_file_t;
typedef struct {
  size_t in, out, coalesced, runs, max_run, seek_saved;
  size_t files, deferred_quota, deferred_cap;
} uk_ma_pgcache55_quota_stats_t;
typedef struct {
  uk_ma_pgcache54_t w;
  uint64_t *index;
  size_t index_cap, index_len, index_peak;
  uk_ma_pgcache55_file_t *files;
  size_t UK_NFILE, file_used;
  uint64_t tick;
  uint64_t reconcile_calls, reconcile_checked, reconcile_found;
  uint64_t index_adds, index_removes;
  uint64_t file_evictions, file_grows, file_shrinks, file_resets;
  uint64_t quota_batches, quota_in, quota_out;
  uint64_t quota_coalesced, quota_runs, quota_deferred;
} uk_ma_pgcache55_t;
static inline int uk_ma_pgcache55_open(
    uint8_t *scratch, size_t scratch_len, const size_t hist[5],
    unsigned spare_pct, uk_ma_artc_node_t *uni_nodes,
    size_t uni_cap, uk_ma_pgcache52_entry_t *entries,
    size_t entry_cap, size_t capacity,
    uk_ma_pgcache53_slot_t *slots, size_t slot_cap,
    uk_ma_pgcache53_wb_t *wb, size_t wb_cap,
    size_t ra_min, size_t ra_max, size_t ra_init,
    uk_ma_pgcache54_batch_t *batch, size_t batch_cap,
    uint64_t *index, size_t index_cap,
    uk_ma_pgcache55_file_t *files, size_t UK_NFILE,
    uk_ma_pgcache55_t *w) {
  if (!w || !index || index_cap < entry_cap) return -1;
  if (!files || !UK_NFILE || UK_NFILE > 1024) return -1;
  if (uk_ma_pgcache54_open(scratch, scratch_len, hist, spare_pct,
                           uni_nodes, uni_cap, entries, entry_cap,
                           capacity, slots, slot_cap, wb, wb_cap,
                           ra_min, ra_max, ra_init, batch,
                           batch_cap, &w->w))
    return -1;
  w->index = index;
  w->index_cap = index_cap;
  w->index_len = w->index_peak = 0;
  w->files = files;
  w->UK_NFILE = UK_NFILE;
  w->file_used = 0;
  for (size_t i = 0; i < UK_NFILE; i++) files[i].valid = 0;
  w->tick = 0;
  w->reconcile_calls = w->reconcile_checked = 0;
  w->reconcile_found = 0;
  w->index_adds = w->index_removes = 0;
  w->file_evictions = w->file_grows = 0;
  w->file_shrinks = w->file_resets = 0;
  w->quota_batches = w->quota_in = w->quota_out = 0;
  w->quota_coalesced = w->quota_runs = w->quota_deferred = 0;
  return 0;
}
static inline void uk_ma_pgcache55_index_add(
    uk_ma_pgcache55_t *w, uint64_t key) {
  for (size_t i = 0; i < w->index_len; i++)
    if (w->index[i] == key) return;
  if (w->index_len >= w->index_cap) return; /* open bounds this */
  w->index[w->index_len++] = key;
  w->index_adds++;
  if (w->index_len > w->index_peak) w->index_peak = w->index_len;
}
static inline void uk_ma_pgcache55_index_remove(
    uk_ma_pgcache55_t *w, uint64_t key) {
  for (size_t i = 0; i < w->index_len; i++)
    if (w->index[i] == key) {
      w->index[i] = w->index[--w->index_len];
      w->index_removes++;
      return;
    }
}
/* Drop key from the index when its side slot carries
 * neither dirty nor prefetched state any more. */
static inline void uk_ma_pgcache55_index_prune(
    uk_ma_pgcache55_t *w, uint64_t key) {
  long i = uk_ma_pgcache53_slot(&w->w.w, key);
  if (i < 0 || (!w->w.w.slots[i].dirty &&
                !w->w.w.slots[i].prefetched))
    uk_ma_pgcache55_index_remove(w, key);
}
static inline void uk_ma_pgcache55_index_prune_all(
    uk_ma_pgcache55_t *w) {
  size_t i = 0;
  while (i < w->index_len) {
    size_t before = w->index_len;
    uk_ma_pgcache55_index_prune(w, w->index[i]);
    if (w->index_len == before) i++;
  }
}
/* Incremental reconcile: examine indexed keys only.
 * Vanished keys are partitioned to the index tail, sorted
 * by key, then dirty ones queue for writeback and unused
 * prefetched ones are counted, exactly as phase53. */
static inline uint64_t uk_ma_pgcache55_reconcile(
    uk_ma_pgcache55_t *w) {
  w->reconcile_calls++;
  w->reconcile_checked += w->index_len;
  size_t n = w->index_len, r = 0;
  for (size_t i = 0; i < n; i++) {
    if (uk_ma_pgcache52_slot(&w->w.w.c, w->index[i]) >= 0) {
      uint64_t t = w->index[r];
      w->index[r++] = w->index[i];
      w->index[i] = t;
    }
  }
  size_t gone = n - r;
  for (size_t i = r + 1; i < n; i++) {
    uint64_t t = w->index[i];
    size_t j = i;
    while (j > r && w->index[j - 1] > t) {
      w->index[j] = w->index[j - 1];
      j--;
    }
    w->index[j] = t;
  }
  uint64_t dirty_gone = 0;
  for (size_t i = r; i < n; i++) {
    long s = uk_ma_pgcache53_slot(&w->w.w, w->index[i]);
    if (s < 0) continue;
    if (w->w.w.slots[s].dirty) {
      uk_ma_pgcache53_wb_push(&w->w.w, w->index[i],
                              w->w.w.slots[s].val);
      w->w.w.dirty_evicted++;
      dirty_gone++;
    } else if (w->w.w.slots[s].prefetched) {
      w->w.w.ra_evicted_unused++;
    }
    uk_ma_pgcache53_slot_drop(&w->w.w, (size_t)s);
  }
  w->index_len = r;
  w->index_removes += gone;
  w->reconcile_found += gone;
  return dirty_gone;
}
static inline int uk_ma_pgcache55_insert(
    uk_ma_pgcache55_t *w, uint64_t key, uint64_t val,
    int dirty) {
  if (!w) return -1;
  int rc = uk_ma_pgcache52_insert(&w->w.w.c, key, val);
  if (rc >= 0) {
    if (dirty) {
      long i = uk_ma_pgcache53_slot_new(&w->w.w, key);
      if (i >= 0) {
        if (w->w.w.slots[i].dirty) w->w.w.dirty_coalesced++;
        w->w.w.slots[i].dirty = 1;
        w->w.w.slots[i].val = val;
        w->w.w.dirty_marks++;
        uk_ma_pgcache55_index_add(w, key);
      }
    } else {
      long i = uk_ma_pgcache53_slot(&w->w.w, key);
      if (i >= 0 && w->w.w.slots[i].dirty) {
        w->w.w.slots[i].dirty = 0;
        w->w.w.dirty_cleared_wt++;
        if (!w->w.w.slots[i].prefetched)
          uk_ma_pgcache53_slot_drop(&w->w.w, (size_t)i);
        uk_ma_pgcache55_index_prune(w, key);
      }
    }
  }
  uk_ma_pgcache55_reconcile(w);
  return rc;
}
static inline int uk_ma_pgcache55_mark_dirty(
    uk_ma_pgcache55_t *w, uint64_t key, uint64_t val) {
  if (!w || uk_ma_pgcache52_slot(&w->w.w.c, key) < 0) return -1;
  if (uk_ma_pgcache52_insert(&w->w.w.c, key, val) != 1)
    return -1;
  long i = uk_ma_pgcache53_slot_new(&w->w.w, key);
  if (i < 0) return -1;
  if (w->w.w.slots[i].dirty) w->w.w.dirty_coalesced++;
  w->w.w.slots[i].dirty = 1;
  w->w.w.slots[i].val = val;
  w->w.w.dirty_marks++;
  uk_ma_pgcache55_index_add(w, key);
  return 0;
}
static inline int uk_ma_pgcache55_flush(
    uk_ma_pgcache55_t *w, uint64_t key) {
  if (!w) return -1;
  long i = uk_ma_pgcache53_slot(&w->w.w, key);
  if (i < 0 || !w->w.w.slots[i].dirty) return 1;
  w->w.w.slots[i].dirty = 0;
  w->w.w.dirty_flushed++;
  if (!w->w.w.slots[i].prefetched)
    uk_ma_pgcache53_slot_drop(&w->w.w, (size_t)i);
  uk_ma_pgcache55_index_prune(w, key);
  return 0;
}
static inline int uk_ma_pgcache55_flush_all(
    uk_ma_pgcache55_t *w, size_t *out_n) {
  if (!w) return -1;
  int rc = uk_ma_pgcache53_flush_all(&w->w.w, out_n);
  if (!rc) uk_ma_pgcache55_index_prune_all(w);
  return rc;
}
static inline int uk_ma_pgcache55_wb_drain(
    uk_ma_pgcache55_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache53_wb_drain(&w->w.w, out, out_cap, out_n);
}
static inline int uk_ma_pgcache55_erase(
    uk_ma_pgcache55_t *w, uint64_t key) {
  if (!w || uk_ma_pgcache52_slot(&w->w.w.c, key) < 0) return -1;
  long i = uk_ma_pgcache53_slot(&w->w.w, key);
  if (i >= 0) {
    if (w->w.w.slots[i].dirty) w->w.w.dirty_invalidated++;
    uk_ma_pgcache53_slot_drop(&w->w.w, (size_t)i);
  }
  uk_ma_pgcache55_index_remove(w, key);
  return uk_ma_pgcache52_erase(&w->w.w.c, key);
}
static inline int uk_ma_pgcache55_find(
    uk_ma_pgcache55_t *w, uint64_t key, uint64_t *val) {
  if (!w) return -1;
  int rc = uk_ma_pgcache52_find(&w->w.w.c, key, val);
  if (rc == 0) {
    long i = uk_ma_pgcache53_slot(&w->w.w, key);
    if (i >= 0 && w->w.w.slots[i].prefetched) {
      w->w.w.slots[i].prefetched = 0;
      w->w.w.ra_hits++;
      if (!w->w.w.slots[i].dirty)
        uk_ma_pgcache53_slot_drop(&w->w.w, (size_t)i);
      uk_ma_pgcache55_index_prune(w, key);
    }
  }
  return rc;
}
static inline int uk_ma_pgcache55_pin(
    uk_ma_pgcache55_t *w, uint64_t key, int pinned) {
  if (!w) return -1;
  return uk_ma_pgcache52_pin(&w->w.w.c, key, pinned);
}
static inline int uk_ma_pgcache55_evict_prefix(
    uk_ma_pgcache55_t *w, uint32_t file_id, size_t max_evict,
    uint64_t *out_keys, size_t *out_n) {
  if (!w) return -1;
  int rc = uk_ma_pgcache52_evict_prefix(&w->w.w.c, file_id,
                                        max_evict, out_keys,
                                        out_n);
  uk_ma_pgcache55_reconcile(w);
  return rc;
}
static inline int uk_ma_pgcache55_set_capacity(
    uk_ma_pgcache55_t *w, size_t capacity) {
  if (!w) return -1;
  int rc = uk_ma_pgcache52_set_capacity(&w->w.w.c, capacity);
  uk_ma_pgcache55_reconcile(w);
  return rc;
}
static inline int uk_ma_pgcache55_wb_batch(
    uk_ma_pgcache55_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache54_wb_batch(&w->w, out, out_cap, out_n, st);
}
static inline int uk_ma_pgcache55_flush_sorted(
    uk_ma_pgcache55_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  int rc = uk_ma_pgcache54_flush_sorted(&w->w, out, out_cap,
                                        out_n, st);
  if (!rc) uk_ma_pgcache55_index_prune_all(w);
  return rc;
}
/* Quota batch (see header). rc 0, -1 bad/refused with
 * nothing drained. */
static inline int uk_ma_pgcache55_wb_batch_quota(
    uk_ma_pgcache55_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache55_quota_stats_t *st) {
  if (!w || !per_file_cap || !out || !out_n || !st) return -1;
  uk_ma_pgcache53_t *c = &w->w.w;
  size_t n = 0, deferred_quota = 0, deferred_cap = 0;
  for (size_t pos = 0; pos < c->wb_count; pos++) {
    uk_ma_pgcache53_wb_t e = c->wb[(c->wb_head + pos) % c->wb_cap];
    if (n >= w->w.batch_cap) {
      deferred_cap++;
      continue;
    }
    size_t same = 0;
    for (size_t i = 0; i < n; i++)
      if ((w->w.batch[i].key >> 32) == (e.key >> 32)) same++;
    if (same >= per_file_cap) {
      deferred_quota++;
      continue;
    }
    w->w.batch[n].key = e.key;
    w->w.batch[n].val = e.val;
    w->w.batch[n].seq = pos;
    n++;
  }
  if (out_cap < n) return -1;
  size_t files = 0;
  for (size_t i = 0; i < n; i++) {
    int seen = 0;
    for (size_t j = 0; j < i; j++)
      if ((w->w.batch[j].key >> 32) ==
          (w->w.batch[i].key >> 32))
        seen = 1;
    if (!seen) files++;
  }
  size_t keep = 0;
  for (size_t pos = 0; pos < c->wb_count; pos++) {
    int taken = 0;
    for (size_t i = 0; i < n; i++)
      if (w->w.batch[i].seq == pos) taken = 1;
    if (!taken)
      c->wb[keep++] = c->wb[(c->wb_head + pos) % c->wb_cap];
  }
  c->wb_head = 0;
  c->wb_count = keep;
  c->wb_drained += n;
  uk_ma_pgcache54_sort(w->w.batch, n);
  uk_ma_pgcache54_batch_stats_t bst;
  *out_n = uk_ma_pgcache54_emit(w->w.batch, n, out, &bst);
  st->in = bst.in;
  st->out = bst.out;
  st->coalesced = bst.coalesced;
  st->runs = bst.runs;
  st->max_run = bst.max_run;
  st->seek_saved = bst.seek_saved;
  st->files = files;
  st->deferred_quota = deferred_quota;
  st->deferred_cap = deferred_cap;
  w->quota_batches++;
  w->quota_in += st->in;
  w->quota_out += st->out;
  w->quota_coalesced += st->coalesced;
  w->quota_runs += st->runs;
  w->quota_deferred += deferred_quota + deferred_cap;
  return 0;
}
/* Current per-file window, or -1 when no stream state. */
static inline long uk_ma_pgcache55_file_window(
    const uk_ma_pgcache55_t *w, uint32_t file_id) {
  if (!w) return -1;
  for (size_t i = 0; i < w->UK_NFILE; i++)
    if (w->files[i].valid && w->files[i].file_id == file_id)
      return (long)w->files[i].ra_cur;
  return -1;
}
/* Access with per-file adaptive readahead (see header).
 * *ra_cur_out (when non-NULL) receives this file's window
 * after adaptation. rc 0 hit, 1 miss inserted, -1 refused
 * (stream state not committed on refusal). */
static inline int uk_ma_pgcache55_access(
    uk_ma_pgcache55_t *w, uint32_t file_id, uint32_t page,
    uint64_t val_if_miss, uint64_t *val_out,
    uint64_t *ra_keys, size_t ra_cap, size_t *ra_n,
    size_t *ra_cur_out) {
  if (!w || !val_out || !ra_n) return -1;
  *ra_n = 0;
  long at = -1;
  for (size_t i = 0; i < w->UK_NFILE; i++)
    if (w->files[i].valid && w->files[i].file_id == file_id)
      at = (long)i;
  uk_ma_pgcache55_file_t st;
  if (at >= 0) {
    st = w->files[at];
  } else {
    st.file_id = file_id;
    st.last_page = 0;
    st.run = 0;
    st.ra_cur = w->w.ra_min;
    st.tick = 0;
    st.accesses = st.grows = st.shrinks = st.resets = 0;
    st.valid = 1;
    st.have_last = 0;
  }
  uint64_t hits0 = w->w.w.ra_hits;
  uint64_t unused0 = w->w.w.ra_evicted_unused;
  uint64_t key = uk_ma_pgcache51_key(file_id, page);
  int rc = uk_ma_pgcache55_find(w, key, val_out);
  int hit = rc == 0;
  if (!hit) {
    if (uk_ma_pgcache55_insert(w, key, val_if_miss, 0) < 0)
      return -1;
    *val_out = val_if_miss;
  }
  if (st.have_last && page == st.last_page + 1)
    st.run++;
  else
    st.run = 0;
  st.last_page = page;
  st.have_last = 1;
  st.accesses++;
  if (st.run >= 1 && st.ra_cur) {
    for (size_t d = 1; d <= st.ra_cur; d++) {
      uint64_t pk = uk_ma_pgcache51_key(file_id,
                                        page + (uint32_t)d);
      if (uk_ma_pgcache52_slot(&w->w.w.c, pk) >= 0) {
        w->w.w.ra_skipped_present++;
        continue;
      }
      uint64_t before = w->w.w.wb_enqueued;
      if (uk_ma_pgcache55_insert(w, pk, page + d, 0) < 0)
        continue;
      w->w.w.ra_dirty_evictions += w->w.w.wb_enqueued - before;
      long i = uk_ma_pgcache53_slot_new(&w->w.w, pk);
      if (i >= 0) {
        w->w.w.slots[i].prefetched = 1;
        uk_ma_pgcache55_index_add(w, pk);
      }
      w->w.w.ra_issued++;
      if (ra_keys && *ra_n < ra_cap) ra_keys[(*ra_n)++] = pk;
    }
  }
  if (st.run == 0) {
    if (st.ra_cur > w->w.ra_min) {
      st.ra_cur = w->w.ra_min;
      st.resets++;
      w->file_resets++;
    }
  } else if (w->w.w.ra_evicted_unused > unused0) {
    if (st.ra_cur > w->w.ra_min) {
      size_t half = st.ra_cur / 2;
      st.ra_cur = half < w->w.ra_min ? w->w.ra_min : half;
      st.shrinks++;
      w->file_shrinks++;
    }
  } else if (w->w.w.ra_hits > hits0 && st.ra_cur < w->w.ra_max) {
    st.ra_cur++;
    st.grows++;
    w->file_grows++;
  }
  st.tick = ++w->tick;
  if (at < 0) {
    size_t slot = w->UK_NFILE;
    for (size_t i = 0; i < w->UK_NFILE; i++)
      if (!w->files[i].valid) {
        slot = i;
        break;
      }
    if (slot == w->UK_NFILE) {
      slot = 0;
      for (size_t i = 1; i < w->UK_NFILE; i++)
        if (w->files[i].tick < w->files[slot].tick) slot = i;
      w->file_evictions++;
    } else {
      w->file_used++;
    }
    at = (long)slot;
  }
  w->files[at] = st;
  if (ra_cur_out) *ra_cur_out = st.ra_cur;
  return hit ? 0 : 1;
}
typedef struct {
  size_t count, capacity, dirty, prefetched, wb_pending;
  size_t index_len, index_peak, file_used;
  uint64_t scan_saved;
  int switched;
  size_t live_bytes;
} uk_ma_pgcache55_report_t;
static inline void uk_ma_pgcache55_report(
    const uk_ma_pgcache55_t *w, uk_ma_pgcache55_report_t *rep) {
  uk_ma_pgcache53_report_t inner;
  uk_ma_pgcache53_report(&w->w.w, &inner);
  rep->count = inner.count;
  rep->capacity = inner.capacity;
  rep->dirty = inner.dirty;
  rep->prefetched = inner.prefetched;
  rep->wb_pending = inner.wb_pending;
  rep->index_len = w->index_len;
  rep->index_peak = w->index_peak;
  rep->file_used = w->file_used;
  rep->scan_saved = w->reconcile_calls * w->w.w.slot_cap -
                    w->reconcile_checked;
  rep->switched = inner.switched;
  rep->live_bytes = inner.live_bytes;
}

/* ---- phase56: hash mirrors + fair quota cursor ----
 * Candidate 2 continued from phase55 (load was still not a
 * sustained dedicated low window, so Barrett/Montgomery
 * throughput remains unjudged). A layer wraps
 * uk_ma_pgcache55_* state and adds:
 * (1) Open-addressing hash mirrors (caller bounded, power
 * of two, load at most one half by open-time bounds, linear
 * probing, rebuilt wholesale after each mutating wrapper
 * call so no tombstones) of the per-file stream table
 * (file_id -> window) and of the dirty/prefetched key
 * index, so window and membership queries cost probes
 * instead of the phase55 linear scans. Rebuild cost is
 * counted (syncs/sync_entries/insert probes) rather than
 * hidden; bypassing the wrapper desynchronises the mirrors.
 * (2) Fair round-robin quota batch: selection proceeds in
 * rounds, at most one entry per file per round, files in
 * ascending order rotated to start after the previous
 * batch's cursor, up to per_file_cap rounds and batch_cap
 * entries, so a hot file cannot fill the batch before
 * other files are served once. The cursor advances to the
 * last file served; a refused batch (output too small)
 * drains nothing and leaves the cursor unchanged.
 * Deferred-by-quota (file already at per_file_cap) and
 * deferred-by-batch-cap are counted separately. Model
 * layer; single-threaded; not wired into page
 * cache/mmap/guest hot paths. Clean-room. */
typedef struct {
  uint32_t file_id;
  size_t ra_cur;
  uint8_t valid;
} uk_ma_pgcache56_file_hash_t;
typedef struct {
  uint64_t key;
  uint8_t valid;
} uk_ma_pgcache56_key_hash_t;
typedef struct {
  size_t in, out, coalesced, runs, max_run, seek_saved;
  size_t files, deferred_quota, deferred_cap, rounds;
  long cursor;
} uk_ma_pgcache56_fair_stats_t;
typedef struct {
  uk_ma_pgcache55_t w;
  uk_ma_pgcache56_file_hash_t *file_hash;
  size_t file_hash_cap;
  uk_ma_pgcache56_key_hash_t *key_hash;
  size_t key_hash_cap;
  uint32_t *fair_files;
  size_t fair_cap;
  uint32_t cursor;
  int have_cursor;
  uint64_t syncs, sync_entries, hash_insert_probes;
  uint64_t file_lookups, file_probes;
  uint64_t key_lookups, key_probes;
  uint64_t fair_batches, fair_in, fair_out, fair_coalesced;
  uint64_t fair_runs, fair_deferred, fair_rounds;
  uint64_t cursor_advances;
} uk_ma_pgcache56_t;
static inline uint64_t uk_ma_pgcache56_mix(uint64_t x) {
  x ^= x >> 33;
  x *= 0xff51afd7ed558ccdULL;
  x ^= x >> 33;
  x *= 0xc4ceb9fe1a85ec53ULL;
  x ^= x >> 33;
  return x;
}
static inline int uk_ma_pgcache56_pow2(size_t n) {
  return n && (n & (n - 1)) == 0;
}
static inline void uk_ma_pgcache56_sync(uk_ma_pgcache56_t *w) {
  for (size_t i = 0; i < w->file_hash_cap; i++)
    w->file_hash[i].valid = 0;
  for (size_t i = 0; i < w->key_hash_cap; i++)
    w->key_hash[i].valid = 0;
  size_t mask = w->file_hash_cap - 1;
  for (size_t i = 0; i < w->w.UK_NFILE; i++) {
    if (!w->w.files[i].valid) continue;
    size_t at = (size_t)uk_ma_pgcache56_mix(
                    w->w.files[i].file_id) &
                mask;
    while (w->file_hash[at].valid) {
      w->hash_insert_probes++;
      at = (at + 1) & mask;
    }
    w->hash_insert_probes++;
    w->file_hash[at].file_id = w->w.files[i].file_id;
    w->file_hash[at].ra_cur = w->w.files[i].ra_cur;
    w->file_hash[at].valid = 1;
    w->sync_entries++;
  }
  mask = w->key_hash_cap - 1;
  for (size_t i = 0; i < w->w.index_len; i++) {
    size_t at =
        (size_t)uk_ma_pgcache56_mix(w->w.index[i]) & mask;
    while (w->key_hash[at].valid) {
      w->hash_insert_probes++;
      at = (at + 1) & mask;
    }
    w->hash_insert_probes++;
    w->key_hash[at].key = w->w.index[i];
    w->key_hash[at].valid = 1;
    w->sync_entries++;
  }
  w->syncs++;
}
static inline int uk_ma_pgcache56_open(
    uint8_t *scratch, size_t scratch_len, const size_t hist[5],
    unsigned spare_pct, uk_ma_artc_node_t *uni_nodes,
    size_t uni_cap, uk_ma_pgcache52_entry_t *entries,
    size_t entry_cap, size_t capacity,
    uk_ma_pgcache53_slot_t *slots, size_t slot_cap,
    uk_ma_pgcache53_wb_t *wb, size_t wb_cap,
    size_t ra_min, size_t ra_max, size_t ra_init,
    uk_ma_pgcache54_batch_t *batch, size_t batch_cap,
    uint64_t *index, size_t index_cap,
    uk_ma_pgcache55_file_t *files, size_t UK_NFILE,
    uk_ma_pgcache56_file_hash_t *file_hash, size_t file_hash_cap,
    uk_ma_pgcache56_key_hash_t *key_hash, size_t key_hash_cap,
    uint32_t *fair_files, size_t fair_cap,
    uk_ma_pgcache56_t *w) {
  if (!w || !file_hash || !key_hash || !fair_files) return -1;
  if (!uk_ma_pgcache56_pow2(file_hash_cap) ||
      file_hash_cap < 2 * UK_NFILE)
    return -1;
  if (!uk_ma_pgcache56_pow2(key_hash_cap) ||
      key_hash_cap < 2 * index_cap)
    return -1;
  if (fair_cap < wb_cap) return -1;
  if (uk_ma_pgcache55_open(scratch, scratch_len, hist, spare_pct,
                           uni_nodes, uni_cap, entries, entry_cap,
                           capacity, slots, slot_cap, wb, wb_cap,
                           ra_min, ra_max, ra_init, batch,
                           batch_cap, index, index_cap, files,
                           UK_NFILE, &w->w))
    return -1;
  w->file_hash = file_hash;
  w->file_hash_cap = file_hash_cap;
  w->key_hash = key_hash;
  w->key_hash_cap = key_hash_cap;
  w->fair_files = fair_files;
  w->fair_cap = fair_cap;
  w->cursor = 0;
  w->have_cursor = 0;
  w->syncs = w->sync_entries = w->hash_insert_probes = 0;
  w->file_lookups = w->file_probes = 0;
  w->key_lookups = w->key_probes = 0;
  w->fair_batches = w->fair_in = w->fair_out = 0;
  w->fair_coalesced = w->fair_runs = w->fair_deferred = 0;
  w->fair_rounds = w->cursor_advances = 0;
  uk_ma_pgcache56_sync(w);
  return 0;
}
/* Window via hash mirror, or -1 when no stream state. */
static inline long uk_ma_pgcache56_file_window(
    uk_ma_pgcache56_t *w, uint32_t file_id) {
  if (!w) return -1;
  w->file_lookups++;
  size_t mask = w->file_hash_cap - 1;
  size_t at = (size_t)uk_ma_pgcache56_mix(file_id) & mask;
  for (;;) {
    w->file_probes++;
    if (!w->file_hash[at].valid) return -1;
    if (w->file_hash[at].file_id == file_id)
      return (long)w->file_hash[at].ra_cur;
    at = (at + 1) & mask;
  }
}
/* 1 when key carries dirty/prefetched state, else 0. */
static inline int uk_ma_pgcache56_indexed(
    uk_ma_pgcache56_t *w, uint64_t key) {
  if (!w) return -1;
  w->key_lookups++;
  size_t mask = w->key_hash_cap - 1;
  size_t at = (size_t)uk_ma_pgcache56_mix(key) & mask;
  for (;;) {
    w->key_probes++;
    if (!w->key_hash[at].valid) return 0;
    if (w->key_hash[at].key == key) return 1;
    at = (at + 1) & mask;
  }
}
static inline int uk_ma_pgcache56_insert(
    uk_ma_pgcache56_t *w, uint64_t key, uint64_t val,
    int dirty) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_insert(&w->w, key, val, dirty);
  uk_ma_pgcache56_sync(w);
  return rc;
}
static inline int uk_ma_pgcache56_mark_dirty(
    uk_ma_pgcache56_t *w, uint64_t key, uint64_t val) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_mark_dirty(&w->w, key, val);
  uk_ma_pgcache56_sync(w);
  return rc;
}
static inline int uk_ma_pgcache56_flush(
    uk_ma_pgcache56_t *w, uint64_t key) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_flush(&w->w, key);
  uk_ma_pgcache56_sync(w);
  return rc;
}
static inline int uk_ma_pgcache56_flush_all(
    uk_ma_pgcache56_t *w, size_t *out_n) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_flush_all(&w->w, out_n);
  uk_ma_pgcache56_sync(w);
  return rc;
}
static inline int uk_ma_pgcache56_wb_drain(
    uk_ma_pgcache56_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache55_wb_drain(&w->w, out, out_cap, out_n);
}
static inline int uk_ma_pgcache56_erase(
    uk_ma_pgcache56_t *w, uint64_t key) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_erase(&w->w, key);
  uk_ma_pgcache56_sync(w);
  return rc;
}
static inline int uk_ma_pgcache56_find(
    uk_ma_pgcache56_t *w, uint64_t key, uint64_t *val) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_find(&w->w, key, val);
  uk_ma_pgcache56_sync(w);
  return rc;
}
static inline int uk_ma_pgcache56_pin(
    uk_ma_pgcache56_t *w, uint64_t key, int pinned) {
  if (!w) return -1;
  return uk_ma_pgcache55_pin(&w->w, key, pinned);
}
static inline int uk_ma_pgcache56_evict_prefix(
    uk_ma_pgcache56_t *w, uint32_t file_id, size_t max_evict,
    uint64_t *out_keys, size_t *out_n) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_evict_prefix(&w->w, file_id,
                                        max_evict, out_keys,
                                        out_n);
  uk_ma_pgcache56_sync(w);
  return rc;
}
static inline int uk_ma_pgcache56_set_capacity(
    uk_ma_pgcache56_t *w, size_t capacity) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_set_capacity(&w->w, capacity);
  uk_ma_pgcache56_sync(w);
  return rc;
}
static inline int uk_ma_pgcache56_wb_batch(
    uk_ma_pgcache56_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache55_wb_batch(&w->w, out, out_cap, out_n, st);
}
static inline int uk_ma_pgcache56_wb_batch_quota(
    uk_ma_pgcache56_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache55_quota_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache55_wb_batch_quota(&w->w, per_file_cap, out,
                                        out_cap, out_n, st);
}
static inline int uk_ma_pgcache56_flush_sorted(
    uk_ma_pgcache56_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_flush_sorted(&w->w, out, out_cap,
                                        out_n, st);
  uk_ma_pgcache56_sync(w);
  return rc;
}
static inline int uk_ma_pgcache56_access(
    uk_ma_pgcache56_t *w, uint32_t file_id, uint32_t page,
    uint64_t val_if_miss, uint64_t *val_out,
    uint64_t *ra_keys, size_t ra_cap, size_t *ra_n,
    size_t *ra_cur_out) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_access(&w->w, file_id, page,
                                  val_if_miss, val_out, ra_keys,
                                  ra_cap, ra_n, ra_cur_out);
  uk_ma_pgcache56_sync(w);
  return rc;
}
/* Fair round-robin quota batch (see header). rc 0, -1
 * bad/refused with nothing drained and cursor unchanged. */
static inline int uk_ma_pgcache56_wb_batch_fair(
    uk_ma_pgcache56_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache56_fair_stats_t *st) {
  if (!w || !per_file_cap || !out || !out_n || !st) return -1;
  uk_ma_pgcache53_t *c = &w->w.w.w;
  size_t nfiles = 0;
  for (size_t pos = 0; pos < c->wb_count; pos++) {
    uint32_t fid = (uint32_t)(c->wb[(c->wb_head + pos) %
                                     c->wb_cap]
                                  .key >>
                              32);
    size_t at = 0;
    while (at < nfiles && w->fair_files[at] < fid) at++;
    if (at < nfiles && w->fair_files[at] == fid) continue;
    for (size_t i = nfiles; i > at; i--)
      w->fair_files[i] = w->fair_files[i - 1];
    w->fair_files[at] = fid;
    nfiles++;
  }
  size_t start = 0;
  if (w->have_cursor) {
    while (start < nfiles && w->fair_files[start] <= w->cursor)
      start++;
    if (start == nfiles) start = 0;
  }
  size_t n = 0, rounds = 0;
  long last_served = -1;
  for (size_t round = 0; round < per_file_cap; round++) {
    if (n >= w->w.w.batch_cap) break;
    size_t served = 0;
    for (size_t fi = 0; fi < nfiles; fi++) {
      if (n >= w->w.w.batch_cap) break;
      uint32_t fid = w->fair_files[(start + fi) % nfiles];
      for (size_t pos = 0; pos < c->wb_count; pos++) {
        uk_ma_pgcache53_wb_t e =
            c->wb[(c->wb_head + pos) % c->wb_cap];
        if ((uint32_t)(e.key >> 32) != fid) continue;
        int taken = 0;
        for (size_t i = 0; i < n; i++)
          if (w->w.w.batch[i].seq == pos) taken = 1;
        if (taken) continue;
        w->w.w.batch[n].key = e.key;
        w->w.w.batch[n].val = e.val;
        w->w.w.batch[n].seq = pos;
        n++;
        served++;
        last_served = (long)fid;
        break;
      }
    }
    if (!served) break;
    rounds++;
  }
  if (out_cap < n) return -1;
  size_t deferred_quota = 0, deferred_cap = 0, files = 0;
  for (size_t pos = 0; pos < c->wb_count; pos++) {
    uk_ma_pgcache53_wb_t e = c->wb[(c->wb_head + pos) % c->wb_cap];
    size_t same = 0;
    int taken = 0;
    for (size_t i = 0; i < n; i++) {
      if ((w->w.w.batch[i].key >> 32) == (e.key >> 32)) same++;
      if (w->w.w.batch[i].seq == pos) taken = 1;
    }
    if (taken) continue;
    if (same >= per_file_cap)
      deferred_quota++;
    else
      deferred_cap++;
  }
  for (size_t i = 0; i < n; i++) {
    int seen = 0;
    for (size_t j = 0; j < i; j++)
      if ((w->w.w.batch[j].key >> 32) ==
          (w->w.w.batch[i].key >> 32))
        seen = 1;
    if (!seen) files++;
  }
  size_t keep = 0;
  for (size_t pos = 0; pos < c->wb_count; pos++) {
    int taken = 0;
    for (size_t i = 0; i < n; i++)
      if (w->w.w.batch[i].seq == pos) taken = 1;
    if (!taken)
      c->wb[keep++] = c->wb[(c->wb_head + pos) % c->wb_cap];
  }
  c->wb_head = 0;
  c->wb_count = keep;
  c->wb_drained += n;
  uk_ma_pgcache54_sort(w->w.w.batch, n);
  uk_ma_pgcache54_batch_stats_t bst;
  *out_n = uk_ma_pgcache54_emit(w->w.w.batch, n, out, &bst);
  st->in = bst.in;
  st->out = bst.out;
  st->coalesced = bst.coalesced;
  st->runs = bst.runs;
  st->max_run = bst.max_run;
  st->seek_saved = bst.seek_saved;
  st->files = files;
  st->deferred_quota = deferred_quota;
  st->deferred_cap = deferred_cap;
  st->rounds = rounds;
  if (last_served >= 0) {
    w->cursor = (uint32_t)last_served;
    w->have_cursor = 1;
    w->cursor_advances++;
  }
  st->cursor = w->have_cursor ? (long)w->cursor : -1;
  w->fair_batches++;
  w->fair_in += st->in;
  w->fair_out += st->out;
  w->fair_coalesced += st->coalesced;
  w->fair_runs += st->runs;
  w->fair_deferred += deferred_quota + deferred_cap;
  w->fair_rounds += rounds;
  return 0;
}
typedef struct {
  uk_ma_pgcache55_report_t inner;
  long cursor;
  uint64_t syncs, sync_entries, hash_insert_probes;
  uint64_t file_lookups, file_probes;
  uint64_t key_lookups, key_probes;
  uint64_t fair_batches, fair_in, fair_out, fair_coalesced;
  uint64_t fair_runs, fair_deferred, fair_rounds;
  uint64_t cursor_advances;
} uk_ma_pgcache56_report_t;
static inline void uk_ma_pgcache56_report(
    const uk_ma_pgcache56_t *w, uk_ma_pgcache56_report_t *rep) {
  uk_ma_pgcache55_report(&w->w, &rep->inner);
  rep->cursor = w->have_cursor ? (long)w->cursor : -1;
  rep->syncs = w->syncs;
  rep->sync_entries = w->sync_entries;
  rep->hash_insert_probes = w->hash_insert_probes;
  rep->file_lookups = w->file_lookups;
  rep->file_probes = w->file_probes;
  rep->key_lookups = w->key_lookups;
  rep->key_probes = w->key_probes;
  rep->fair_batches = w->fair_batches;
  rep->fair_in = w->fair_in;
  rep->fair_out = w->fair_out;
  rep->fair_coalesced = w->fair_coalesced;
  rep->fair_runs = w->fair_runs;
  rep->fair_deferred = w->fair_deferred;
  rep->fair_rounds = w->fair_rounds;
  rep->cursor_advances = w->cursor_advances;
}


/* ---- phase57: incremental hash mirrors + weighted fair ----
 * Candidate 2 continued from phase56 (load still not a
 * sustained dedicated low window, so Barrett/Montgomery
 * throughput remains unjudged). A layer wraps
 * uk_ma_pgcache55_* state directly and adds:
 * (1) Incremental hash mirrors: the per-file stream table
 * and dirty/prefetched key index mirrors are maintained by
 * diffing the previous snapshot against current state after
 * each mutating wrapper call. Only changed entries touch
 * the hash (insert / tombstone-delete / window update);
 * unchanged entries are marked seen by generation and left
 * in place, unlike phase56's wholesale rebuild. The diff
 * scan itself is counted (scanned) rather than hidden, so
 * update cost is proportional to changes while scan cost
 * stays visible. Tombstones are compacted (rebuild from
 * the live snapshot) once they exceed a quarter of the
 * table, counted in compactions. Lookups probe past
 * tombstones and stop at empty slots.
 * (2) Weighted fair quota batch: each file carries a
 * weight 1..16 (default 1, set via set_weight); in each
 * round a file may serve up to its weight of entries,
 * still bounded by per_file_cap per file and batch_cap
 * overall, files ascending rotated after the cursor as in
 * phase56. Weight 1 for all files reproduces phase56 fair
 * selection exactly. Refusal drains nothing and leaves
 * the cursor unchanged. Model layer; single-threaded; not
 * wired into page cache/mmap/guest hot paths. Clean-room. */
typedef struct {
  uint32_t file_id;
  size_t ra_cur;
  uint64_t seen;
  uint8_t state; /* 0 empty, 1 live, 2 tombstone */
} uk_ma_pgcache57_file_hash_t;
typedef struct {
  uint64_t key;
  uint64_t seen;
  uint8_t state;
} uk_ma_pgcache57_key_hash_t;
typedef struct {
  uint32_t file_id;
  uint8_t weight;
  uint8_t valid;
} uk_ma_pgcache57_weight_t;
typedef struct {
  size_t in, out, coalesced, runs, max_run, seek_saved;
  size_t files, deferred_quota, deferred_cap, rounds;
  size_t max_weight;
  long cursor;
} uk_ma_pgcache57_fair_stats_t;
typedef struct {
  uk_ma_pgcache55_t w;
  uk_ma_pgcache57_file_hash_t *file_hash;
  size_t file_hash_cap;
  uk_ma_pgcache57_key_hash_t *key_hash;
  size_t key_hash_cap;
  uint64_t *prev_index;
  size_t prev_index_cap, prev_index_len;
  uk_ma_pgcache55_file_t *prev_files;
  size_t prev_file_cap, prev_file_len;
  uint32_t *fair_files;
  size_t *fair_counts;
  size_t fair_cap;
  uk_ma_pgcache57_weight_t *weights;
  size_t weight_cap;
  uint32_t cursor;
  int have_cursor;
  uint64_t gen;
  uint64_t reconciles, scanned, hash_probes;
  uint64_t hash_inserts, hash_deletes, window_updates;
  uint64_t compactions, tombstones;
  size_t live_keys, live_files;
  uint64_t file_lookups, file_probes;
  uint64_t key_lookups, key_probes;
  uint64_t fair_batches, fair_in, fair_out, fair_coalesced;
  uint64_t fair_runs, fair_deferred, fair_rounds;
  uint64_t cursor_advances, weight_sets;
} uk_ma_pgcache57_t;
static inline void uk_ma_pgcache57_key_compact(
    uk_ma_pgcache57_t *w) {
  for (size_t i = 0; i < w->key_hash_cap; i++)
    w->key_hash[i].state = 0;
  size_t mask = w->key_hash_cap - 1;
  for (size_t i = 0; i < w->prev_index_len; i++) {
    size_t at = (size_t)uk_ma_pgcache56_mix(w->prev_index[i]) &
                mask;
    while (w->key_hash[at].state == 1) {
      w->hash_probes++;
      at = (at + 1) & mask;
    }
    w->hash_probes++;
    w->key_hash[at].key = w->prev_index[i];
    w->key_hash[at].seen = w->gen;
    w->key_hash[at].state = 1;
  }
  w->scanned += w->key_hash_cap;
  w->compactions++;
}
static inline void uk_ma_pgcache57_file_compact(
    uk_ma_pgcache57_t *w) {
  for (size_t i = 0; i < w->file_hash_cap; i++)
    w->file_hash[i].state = 0;
  size_t mask = w->file_hash_cap - 1;
  for (size_t i = 0; i < w->prev_file_len; i++) {
    size_t at = (size_t)uk_ma_pgcache56_mix(
                    w->prev_files[i].file_id) &
                mask;
    while (w->file_hash[at].state == 1) {
      w->hash_probes++;
      at = (at + 1) & mask;
    }
    w->hash_probes++;
    w->file_hash[at].file_id = w->prev_files[i].file_id;
    w->file_hash[at].ra_cur = w->prev_files[i].ra_cur;
    w->file_hash[at].seen = w->gen;
    w->file_hash[at].state = 1;
  }
  w->scanned += w->file_hash_cap;
  w->compactions++;
}
static inline void uk_ma_pgcache57_reconcile(
    uk_ma_pgcache57_t *w) {
  w->reconciles++;
  w->gen++;
  /* key index diff */
  w->scanned += w->w.index_len + w->prev_index_len;
  size_t mask = w->key_hash_cap - 1;
  for (size_t i = 0; i < w->w.index_len; i++) {
    uint64_t key = w->w.index[i];
    size_t at = (size_t)uk_ma_pgcache56_mix(key) & mask;
    size_t first_tomb = w->key_hash_cap;
    for (;;) {
      w->hash_probes++;
      uk_ma_pgcache57_key_hash_t *e = &w->key_hash[at];
      if (e->state == 1 && e->key == key) {
        e->seen = w->gen;
        break;
      }
      if (e->state == 2 && first_tomb == w->key_hash_cap)
        first_tomb = at;
      if (e->state == 0) {
        size_t put = first_tomb != w->key_hash_cap ? first_tomb
                                                   : at;
        if (w->key_hash[put].state == 2) w->tombstones--;
        w->key_hash[put].key = key;
        w->key_hash[put].seen = w->gen;
        w->key_hash[put].state = 1;
        w->hash_inserts++;
        w->live_keys++;
        break;
      }
      at = (at + 1) & mask;
    }
  }
  for (size_t i = 0; i < w->prev_index_len; i++) {
    uint64_t key = w->prev_index[i];
    size_t at = (size_t)uk_ma_pgcache56_mix(key) & mask;
    for (;;) {
      w->hash_probes++;
      uk_ma_pgcache57_key_hash_t *e = &w->key_hash[at];
      if (e->state == 0) break;
      if (e->state == 1 && e->key == key) {
        if (e->seen != w->gen) {
          e->state = 2;
          w->hash_deletes++;
          w->live_keys--;
          w->tombstones++;
        }
        break;
      }
      at = (at + 1) & mask;
    }
  }
  for (size_t i = 0; i < w->w.index_len; i++)
    w->prev_index[i] = w->w.index[i];
  w->prev_index_len = w->w.index_len;
  if (w->tombstones > w->key_hash_cap / 4) {
    uk_ma_pgcache57_key_compact(w);
    w->tombstones = 0;
  }
  /* file stream diff */
  w->scanned += w->w.UK_NFILE + w->prev_file_len;
  mask = w->file_hash_cap - 1;
  for (size_t i = 0; i < w->w.UK_NFILE; i++) {
    if (!w->w.files[i].valid) continue;
    uint32_t fid = w->w.files[i].file_id;
    size_t at = (size_t)uk_ma_pgcache56_mix(fid) & mask;
    size_t first_tomb = w->file_hash_cap;
    for (;;) {
      w->hash_probes++;
      uk_ma_pgcache57_file_hash_t *e = &w->file_hash[at];
      if (e->state == 1 && e->file_id == fid) {
        if (e->ra_cur != w->w.files[i].ra_cur) {
          e->ra_cur = w->w.files[i].ra_cur;
          w->window_updates++;
        }
        e->seen = w->gen;
        break;
      }
      if (e->state == 2 && first_tomb == w->file_hash_cap)
        first_tomb = at;
      if (e->state == 0) {
        size_t put = first_tomb != w->file_hash_cap ? first_tomb
                                                   : at;
        w->file_hash[put].file_id = fid;
        w->file_hash[put].ra_cur = w->w.files[i].ra_cur;
        w->file_hash[put].seen = w->gen;
        w->file_hash[put].state = 1;
        w->hash_inserts++;
        w->live_files++;
        break;
      }
      at = (at + 1) & mask;
    }
  }
  for (size_t i = 0; i < w->prev_file_len; i++) {
    uint32_t fid = w->prev_files[i].file_id;
    size_t at = (size_t)uk_ma_pgcache56_mix(fid) & mask;
    for (;;) {
      w->hash_probes++;
      uk_ma_pgcache57_file_hash_t *e = &w->file_hash[at];
      if (e->state == 0) break;
      if (e->state == 1 && e->file_id == fid) {
        if (e->seen != w->gen) {
          e->state = 2;
          w->hash_deletes++;
          w->live_files--;
        }
        break;
      }
      at = (at + 1) & mask;
    }
  }
  size_t nf = 0;
  for (size_t i = 0; i < w->w.UK_NFILE; i++)
    if (w->w.files[i].valid) w->prev_files[nf++] = w->w.files[i];
  w->prev_file_len = nf;
  size_t ftomb = 0;
  for (size_t i = 0; i < w->file_hash_cap; i++)
    if (w->file_hash[i].state == 2) ftomb++;
  if (ftomb > w->file_hash_cap / 4)
    uk_ma_pgcache57_file_compact(w);
}
static inline int uk_ma_pgcache57_open(
    uint8_t *scratch, size_t scratch_len, const size_t hist[5],
    unsigned spare_pct, uk_ma_artc_node_t *uni_nodes,
    size_t uni_cap, uk_ma_pgcache52_entry_t *entries,
    size_t entry_cap, size_t capacity,
    uk_ma_pgcache53_slot_t *slots, size_t slot_cap,
    uk_ma_pgcache53_wb_t *wb, size_t wb_cap,
    size_t ra_min, size_t ra_max, size_t ra_init,
    uk_ma_pgcache54_batch_t *batch, size_t batch_cap,
    uint64_t *index, size_t index_cap,
    uk_ma_pgcache55_file_t *files, size_t UK_NFILE,
    uk_ma_pgcache57_file_hash_t *file_hash, size_t file_hash_cap,
    uk_ma_pgcache57_key_hash_t *key_hash, size_t key_hash_cap,
    uint64_t *prev_index, size_t prev_index_cap,
    uk_ma_pgcache55_file_t *prev_files, size_t prev_file_cap,
    uint32_t *fair_files, size_t *fair_counts, size_t fair_cap,
    uk_ma_pgcache57_weight_t *weights, size_t weight_cap,
    uk_ma_pgcache57_t *w) {
  if (!w || !file_hash || !key_hash || !prev_index ||
      !prev_files || !fair_files || !fair_counts || !weights)
    return -1;
  if (!uk_ma_pgcache56_pow2(file_hash_cap) ||
      file_hash_cap < 2 * UK_NFILE)
    return -1;
  if (!uk_ma_pgcache56_pow2(key_hash_cap) ||
      key_hash_cap < 2 * index_cap)
    return -1;
  if (prev_index_cap < index_cap || prev_file_cap < UK_NFILE)
    return -1;
  if (fair_cap < wb_cap || !weight_cap) return -1;
  if (uk_ma_pgcache55_open(scratch, scratch_len, hist, spare_pct,
                           uni_nodes, uni_cap, entries, entry_cap,
                           capacity, slots, slot_cap, wb, wb_cap,
                           ra_min, ra_max, ra_init, batch,
                           batch_cap, index, index_cap, files,
                           UK_NFILE, &w->w))
    return -1;
  w->file_hash = file_hash;
  w->file_hash_cap = file_hash_cap;
  w->key_hash = key_hash;
  w->key_hash_cap = key_hash_cap;
  w->prev_index = prev_index;
  w->prev_index_cap = prev_index_cap;
  w->prev_index_len = 0;
  w->prev_files = prev_files;
  w->prev_file_cap = prev_file_cap;
  w->prev_file_len = 0;
  w->fair_files = fair_files;
  w->fair_counts = fair_counts;
  w->fair_cap = fair_cap;
  w->weights = weights;
  w->weight_cap = weight_cap;
  for (size_t i = 0; i < file_hash_cap; i++)
    file_hash[i].state = 0;
  for (size_t i = 0; i < key_hash_cap; i++) key_hash[i].state = 0;
  for (size_t i = 0; i < weight_cap; i++) weights[i].valid = 0;
  w->cursor = 0;
  w->have_cursor = 0;
  w->gen = 0;
  w->reconciles = w->scanned = w->hash_probes = 0;
  w->hash_inserts = w->hash_deletes = w->window_updates = 0;
  w->compactions = w->tombstones = 0;
  w->live_keys = w->live_files = 0;
  w->file_lookups = w->file_probes = 0;
  w->key_lookups = w->key_probes = 0;
  w->fair_batches = w->fair_in = w->fair_out = 0;
  w->fair_coalesced = w->fair_runs = w->fair_deferred = 0;
  w->fair_rounds = w->cursor_advances = w->weight_sets = 0;
  uk_ma_pgcache57_reconcile(w);
  return 0;
}
static inline long uk_ma_pgcache57_file_window(
    uk_ma_pgcache57_t *w, uint32_t file_id) {
  if (!w) return -1;
  w->file_lookups++;
  size_t mask = w->file_hash_cap - 1;
  size_t at = (size_t)uk_ma_pgcache56_mix(file_id) & mask;
  for (;;) {
    w->file_probes++;
    uk_ma_pgcache57_file_hash_t *e = &w->file_hash[at];
    if (e->state == 0) return -1;
    if (e->state == 1 && e->file_id == file_id)
      return (long)e->ra_cur;
    at = (at + 1) & mask;
  }
}
static inline int uk_ma_pgcache57_indexed(
    uk_ma_pgcache57_t *w, uint64_t key) {
  if (!w) return -1;
  w->key_lookups++;
  size_t mask = w->key_hash_cap - 1;
  size_t at = (size_t)uk_ma_pgcache56_mix(key) & mask;
  for (;;) {
    w->key_probes++;
    uk_ma_pgcache57_key_hash_t *e = &w->key_hash[at];
    if (e->state == 0) return 0;
    if (e->state == 1 && e->key == key) return 1;
    at = (at + 1) & mask;
  }
}
static inline int uk_ma_pgcache57_set_weight(
    uk_ma_pgcache57_t *w, uint32_t file_id, unsigned weight) {
  if (!w || !weight || weight > 16) return -1;
  size_t free_at = w->weight_cap;
  for (size_t i = 0; i < w->weight_cap; i++) {
    if (w->weights[i].valid &&
        w->weights[i].file_id == file_id) {
      w->weights[i].weight = (uint8_t)weight;
      w->weight_sets++;
      return 0;
    }
    if (!w->weights[i].valid && free_at == w->weight_cap)
      free_at = i;
  }
  if (free_at == w->weight_cap) return -1;
  w->weights[free_at].file_id = file_id;
  w->weights[free_at].weight = (uint8_t)weight;
  w->weights[free_at].valid = 1;
  w->weight_sets++;
  return 0;
}
static inline unsigned uk_ma_pgcache57_weight_of(
    const uk_ma_pgcache57_t *w, uint32_t file_id) {
  for (size_t i = 0; i < w->weight_cap; i++)
    if (w->weights[i].valid &&
        w->weights[i].file_id == file_id)
      return w->weights[i].weight;
  return 1;
}
static inline int uk_ma_pgcache57_insert(
    uk_ma_pgcache57_t *w, uint64_t key, uint64_t val,
    int dirty) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_insert(&w->w, key, val, dirty);
  uk_ma_pgcache57_reconcile(w);
  return rc;
}
static inline int uk_ma_pgcache57_mark_dirty(
    uk_ma_pgcache57_t *w, uint64_t key, uint64_t val) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_mark_dirty(&w->w, key, val);
  uk_ma_pgcache57_reconcile(w);
  return rc;
}
static inline int uk_ma_pgcache57_flush(
    uk_ma_pgcache57_t *w, uint64_t key) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_flush(&w->w, key);
  uk_ma_pgcache57_reconcile(w);
  return rc;
}
static inline int uk_ma_pgcache57_flush_all(
    uk_ma_pgcache57_t *w, size_t *out_n) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_flush_all(&w->w, out_n);
  uk_ma_pgcache57_reconcile(w);
  return rc;
}
static inline int uk_ma_pgcache57_wb_drain(
    uk_ma_pgcache57_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache55_wb_drain(&w->w, out, out_cap, out_n);
}
static inline int uk_ma_pgcache57_erase(
    uk_ma_pgcache57_t *w, uint64_t key) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_erase(&w->w, key);
  uk_ma_pgcache57_reconcile(w);
  return rc;
}
static inline int uk_ma_pgcache57_find(
    uk_ma_pgcache57_t *w, uint64_t key, uint64_t *val) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_find(&w->w, key, val);
  uk_ma_pgcache57_reconcile(w);
  return rc;
}
static inline int uk_ma_pgcache57_pin(
    uk_ma_pgcache57_t *w, uint64_t key, int pinned) {
  if (!w) return -1;
  return uk_ma_pgcache55_pin(&w->w, key, pinned);
}
static inline int uk_ma_pgcache57_evict_prefix(
    uk_ma_pgcache57_t *w, uint32_t file_id, size_t max_evict,
    uint64_t *out_keys, size_t *out_n) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_evict_prefix(&w->w, file_id,
                                        max_evict, out_keys,
                                        out_n);
  uk_ma_pgcache57_reconcile(w);
  return rc;
}
static inline int uk_ma_pgcache57_set_capacity(
    uk_ma_pgcache57_t *w, size_t capacity) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_set_capacity(&w->w, capacity);
  uk_ma_pgcache57_reconcile(w);
  return rc;
}
static inline int uk_ma_pgcache57_wb_batch(
    uk_ma_pgcache57_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache55_wb_batch(&w->w, out, out_cap, out_n, st);
}
static inline int uk_ma_pgcache57_wb_batch_quota(
    uk_ma_pgcache57_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache55_quota_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache55_wb_batch_quota(&w->w, per_file_cap, out,
                                        out_cap, out_n, st);
}
static inline int uk_ma_pgcache57_flush_sorted(
    uk_ma_pgcache57_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_flush_sorted(&w->w, out, out_cap,
                                        out_n, st);
  uk_ma_pgcache57_reconcile(w);
  return rc;
}
static inline int uk_ma_pgcache57_access(
    uk_ma_pgcache57_t *w, uint32_t file_id, uint32_t page,
    uint64_t val_if_miss, uint64_t *val_out,
    uint64_t *ra_keys, size_t ra_cap, size_t *ra_n,
    size_t *ra_cur_out) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_access(&w->w, file_id, page,
                                  val_if_miss, val_out, ra_keys,
                                  ra_cap, ra_n, ra_cur_out);
  uk_ma_pgcache57_reconcile(w);
  return rc;
}
/* Weighted fair quota batch (see header). rc 0, -1
 * bad/refused with nothing drained and cursor unchanged. */
static inline int uk_ma_pgcache57_wb_batch_wfair(
    uk_ma_pgcache57_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache57_fair_stats_t *st) {
  if (!w || !per_file_cap || !out || !out_n || !st) return -1;
  uk_ma_pgcache53_t *c = &w->w.w.w;
  size_t nfiles = 0;
  for (size_t pos = 0; pos < c->wb_count; pos++) {
    uint32_t fid = (uint32_t)(c->wb[(c->wb_head + pos) %
                                     c->wb_cap]
                                  .key >>
                              32);
    size_t at = 0;
    while (at < nfiles && w->fair_files[at] < fid) at++;
    if (at < nfiles && w->fair_files[at] == fid) continue;
    for (size_t i = nfiles; i > at; i--)
      w->fair_files[i] = w->fair_files[i - 1];
    w->fair_files[at] = fid;
    nfiles++;
  }
  for (size_t i = 0; i < nfiles; i++) w->fair_counts[i] = 0;
  size_t start = 0;
  if (w->have_cursor) {
    while (start < nfiles && w->fair_files[start] <= w->cursor)
      start++;
    if (start == nfiles) start = 0;
  }
  size_t n = 0, rounds = 0, max_weight = 0;
  long last_served = -1;
  for (;;) {
    if (n >= w->w.w.batch_cap) break;
    size_t served = 0;
    for (size_t fi = 0; fi < nfiles; fi++) {
      if (n >= w->w.w.batch_cap) break;
      size_t idx = (start + fi) % nfiles;
      uint32_t fid = w->fair_files[idx];
      unsigned weight = uk_ma_pgcache57_weight_of(w, fid);
      if (weight > max_weight) max_weight = weight;
      size_t take = 0;
      while (take < weight &&
             w->fair_counts[idx] < per_file_cap &&
             n < w->w.w.batch_cap) {
        int progressed = 0;
        for (size_t pos = 0; pos < c->wb_count; pos++) {
          uk_ma_pgcache53_wb_t e =
              c->wb[(c->wb_head + pos) % c->wb_cap];
          if ((uint32_t)(e.key >> 32) != fid) continue;
          int taken = 0;
          for (size_t i = 0; i < n; i++)
            if (w->w.w.batch[i].seq == pos) taken = 1;
          if (taken) continue;
          w->w.w.batch[n].key = e.key;
          w->w.w.batch[n].val = e.val;
          w->w.w.batch[n].seq = pos;
          n++;
          take++;
          served++;
          last_served = (long)fid;
          w->fair_counts[idx]++;
          progressed = 1;
          break;
        }
        if (!progressed) break;
      }
    }
    if (!served) break;
    rounds++;
  }
  if (out_cap < n) return -1;
  size_t deferred_quota = 0, deferred_cap = 0, files = 0;
  for (size_t pos = 0; pos < c->wb_count; pos++) {
    uk_ma_pgcache53_wb_t e = c->wb[(c->wb_head + pos) % c->wb_cap];
    size_t same = 0;
    int taken = 0;
    for (size_t i = 0; i < n; i++) {
      if ((w->w.w.batch[i].key >> 32) == (e.key >> 32)) same++;
      if (w->w.w.batch[i].seq == pos) taken = 1;
    }
    if (taken) continue;
    if (same >= per_file_cap)
      deferred_quota++;
    else
      deferred_cap++;
  }
  for (size_t i = 0; i < n; i++) {
    int seen = 0;
    for (size_t j = 0; j < i; j++)
      if ((w->w.w.batch[j].key >> 32) ==
          (w->w.w.batch[i].key >> 32))
        seen = 1;
    if (!seen) files++;
  }
  size_t keep = 0;
  for (size_t pos = 0; pos < c->wb_count; pos++) {
    int taken = 0;
    for (size_t i = 0; i < n; i++)
      if (w->w.w.batch[i].seq == pos) taken = 1;
    if (!taken)
      c->wb[keep++] = c->wb[(c->wb_head + pos) % c->wb_cap];
  }
  c->wb_head = 0;
  c->wb_count = keep;
  c->wb_drained += n;
  uk_ma_pgcache54_sort(w->w.w.batch, n);
  uk_ma_pgcache54_batch_stats_t bst;
  *out_n = uk_ma_pgcache54_emit(w->w.w.batch, n, out, &bst);
  st->in = bst.in;
  st->out = bst.out;
  st->coalesced = bst.coalesced;
  st->runs = bst.runs;
  st->max_run = bst.max_run;
  st->seek_saved = bst.seek_saved;
  st->files = files;
  st->deferred_quota = deferred_quota;
  st->deferred_cap = deferred_cap;
  st->rounds = rounds;
  st->max_weight = max_weight;
  if (last_served >= 0) {
    w->cursor = (uint32_t)last_served;
    w->have_cursor = 1;
    w->cursor_advances++;
  }
  st->cursor = w->have_cursor ? (long)w->cursor : -1;
  w->fair_batches++;
  w->fair_in += st->in;
  w->fair_out += st->out;
  w->fair_coalesced += st->coalesced;
  w->fair_runs += st->runs;
  w->fair_deferred += deferred_quota + deferred_cap;
  w->fair_rounds += rounds;
  return 0;
}
typedef struct {
  uk_ma_pgcache55_report_t inner;
  long cursor;
  uint64_t reconciles, scanned, hash_probes;
  uint64_t hash_inserts, hash_deletes, window_updates;
  uint64_t compactions, tombstones;
  size_t live_keys, live_files;
  uint64_t file_lookups, file_probes;
  uint64_t key_lookups, key_probes;
  uint64_t fair_batches, fair_in, fair_out, fair_coalesced;
  uint64_t fair_runs, fair_deferred, fair_rounds;
  uint64_t cursor_advances, weight_sets;
} uk_ma_pgcache57_report_t;
static inline void uk_ma_pgcache57_report(
    const uk_ma_pgcache57_t *w, uk_ma_pgcache57_report_t *rep) {
  uk_ma_pgcache55_report(&w->w, &rep->inner);
  rep->cursor = w->have_cursor ? (long)w->cursor : -1;
  rep->reconciles = w->reconciles;
  rep->scanned = w->scanned;
  rep->hash_probes = w->hash_probes;
  rep->hash_inserts = w->hash_inserts;
  rep->hash_deletes = w->hash_deletes;
  rep->window_updates = w->window_updates;
  rep->compactions = w->compactions;
  rep->tombstones = w->tombstones;
  rep->live_keys = w->live_keys;
  rep->live_files = w->live_files;
  rep->file_lookups = w->file_lookups;
  rep->file_probes = w->file_probes;
  rep->key_lookups = w->key_lookups;
  rep->key_probes = w->key_probes;
  rep->fair_batches = w->fair_batches;
  rep->fair_in = w->fair_in;
  rep->fair_out = w->fair_out;
  rep->fair_coalesced = w->fair_coalesced;
  rep->fair_runs = w->fair_runs;
  rep->fair_deferred = w->fair_deferred;
  rep->fair_rounds = w->fair_rounds;
  rep->cursor_advances = w->cursor_advances;
  rep->weight_sets = w->weight_sets;
}


/* ---- phase58: direct single-key mirror updates, hashed
 * fair-batch bucketing, adaptive weights ----
 * Candidate 2 continued from phase57 (load still not a
 * sustained dedicated low window, so no Barrett/Montgomery
 * throughput verdict). uk_ma_pgcache58_* wraps phase55
 * state directly like phase57, but:
 * - Single-key ops (insert/mark/flush/erase/find) update
 *   the key hash mirror directly with no diff scan when
 *   the phase55 index_adds/index_removes deltas match
 *   exactly this key entering/leaving the dirty|prefetched
 *   union. Any side effect (evicting another indexed key,
 *   self-eviction, ...) mismatches the deltas and falls
 *   back to a full diff reconcile, counted separately.
 *   The fallback diff needs no previous snapshot: unseen
 *   live hash slots are the deletions (scanned counts the
 *   index, both hash tables and the file table).
 * - The weighted fair batch buckets writeback positions
 *   per file through a generation-stamped hash (distinct
 *   collection, totals, counting-sort offsets, position
 *   lists), so selection is O(wb + files*rounds + taken)
 *   expected instead of rescanning the ring per take;
 *   probes/steps are counted.
 * - Weights adapt after each successful non-empty fair
 *   batch: a file left with deferred entries gains +1
 *   current weight (cap 16), a fully served file decays
 *   one step toward its set base weight. set_weight sets
 *   base and current. Refused/empty batches adapt nothing.
 * Model-layer algorithm core, single threaded; not wired
 * into page cache/mmap/guest hot paths. Clean-room. */
typedef struct {
  uint32_t file_id;
  size_t ra_cur;
  uint64_t seen;
  uint8_t state; /* 0 empty, 1 live, 2 tombstone */
} uk_ma_pgcache58_file_hash_t;
typedef struct {
  uint64_t key;
  uint64_t seen;
  uint8_t state;
} uk_ma_pgcache58_key_hash_t;
typedef struct {
  uint32_t file_id;
  uint8_t base, cur, valid;
} uk_ma_pgcache58_weight_t;
typedef struct {
  uint32_t file_id;
  size_t idx;
  uint64_t gen;
} uk_ma_pgcache58_fair_hash_t;
typedef struct {
  size_t in, out, coalesced, runs, max_run, seek_saved;
  size_t files, deferred_quota, deferred_cap;
  size_t rounds, max_weight;
  long cursor;
} uk_ma_pgcache58_fair_stats_t;
typedef struct {
  uk_ma_pgcache55_t w;
  uk_ma_pgcache58_file_hash_t *file_hash;
  size_t file_hash_cap;
  uk_ma_pgcache58_key_hash_t *key_hash;
  size_t key_hash_cap;
  uint32_t *fair_files;
  size_t *fair_counts, *fair_totals;
  size_t *fair_offsets, *fair_next, *fair_pos;
  uint8_t *fair_taken;
  uk_ma_pgcache58_fair_hash_t *fair_hash;
  size_t fair_hash_cap, fair_cap;
  uint64_t fair_gen;
  uk_ma_pgcache58_weight_t *weights;
  size_t weight_cap;
  uint32_t cursor;
  int have_cursor;
  uint64_t gen;
  uint64_t reconciles, scanned, hash_probes;
  uint64_t hash_inserts, hash_deletes, window_updates;
  uint64_t compactions, tombstones;
  size_t live_keys, live_files;
  uint64_t file_lookups, file_probes;
  uint64_t key_lookups, key_probes;
  uint64_t direct_ops, direct_touches, fallback_ops;
  uint64_t fair_batches, fair_in, fair_out, fair_coalesced;
  uint64_t fair_runs, fair_deferred, fair_rounds;
  uint64_t cursor_advances, weight_sets;
  uint64_t adapt_ups, adapt_downs, adapt_skipped;
  uint64_t fair_probes, fair_steps;
} uk_ma_pgcache58_t;
static inline void uk_ma_pgcache58_key_compact(
    uk_ma_pgcache58_t *w) {
  for (size_t i = 0; i < w->key_hash_cap; i++)
    w->key_hash[i].state = 0;
  size_t mask = w->key_hash_cap - 1;
  for (size_t i = 0; i < w->w.index_len; i++) {
    size_t at = (size_t)uk_ma_pgcache56_mix(w->w.index[i]) &
                mask;
    while (w->key_hash[at].state == 1) {
      w->hash_probes++;
      at = (at + 1) & mask;
    }
    w->hash_probes++;
    w->key_hash[at].key = w->w.index[i];
    w->key_hash[at].seen = w->gen;
    w->key_hash[at].state = 1;
  }
  w->scanned += w->key_hash_cap;
  w->compactions++;
  w->tombstones = 0;
}
static inline void uk_ma_pgcache58_file_compact(
    uk_ma_pgcache58_t *w) {
  for (size_t i = 0; i < w->file_hash_cap; i++)
    w->file_hash[i].state = 0;
  size_t mask = w->file_hash_cap - 1;
  for (size_t i = 0; i < w->w.UK_NFILE; i++) {
    if (!w->w.files[i].valid) continue;
    size_t at = (size_t)uk_ma_pgcache56_mix(
                    w->w.files[i].file_id) &
                mask;
    while (w->file_hash[at].state == 1) {
      w->hash_probes++;
      at = (at + 1) & mask;
    }
    w->hash_probes++;
    w->file_hash[at].file_id = w->w.files[i].file_id;
    w->file_hash[at].ra_cur = w->w.files[i].ra_cur;
    w->file_hash[at].seen = w->gen;
    w->file_hash[at].state = 1;
  }
  w->scanned += w->file_hash_cap;
  w->compactions++;
}
/* Full diff reconcile (fallback + open). Deletions are
 * live hash slots not seen in the current index/files. */
static inline void uk_ma_pgcache58_reconcile(
    uk_ma_pgcache58_t *w) {
  w->reconciles++;
  w->gen++;
  w->scanned += w->w.index_len + w->key_hash_cap +
                w->w.UK_NFILE + w->file_hash_cap;
  size_t mask = w->key_hash_cap - 1;
  for (size_t i = 0; i < w->w.index_len; i++) {
    uint64_t key = w->w.index[i];
    size_t at = (size_t)uk_ma_pgcache56_mix(key) & mask;
    size_t first_tomb = w->key_hash_cap;
    for (;;) {
      w->hash_probes++;
      uk_ma_pgcache58_key_hash_t *e = &w->key_hash[at];
      if (e->state == 1 && e->key == key) {
        e->seen = w->gen;
        break;
      }
      if (e->state == 2 && first_tomb == w->key_hash_cap)
        first_tomb = at;
      if (e->state == 0) {
        size_t put = first_tomb != w->key_hash_cap ? first_tomb
                                                   : at;
        if (w->key_hash[put].state == 2) w->tombstones--;
        w->key_hash[put].key = key;
        w->key_hash[put].seen = w->gen;
        w->key_hash[put].state = 1;
        w->hash_inserts++;
        w->live_keys++;
        break;
      }
      at = (at + 1) & mask;
    }
  }
  for (size_t i = 0; i < w->key_hash_cap; i++) {
    uk_ma_pgcache58_key_hash_t *e = &w->key_hash[i];
    if (e->state == 1 && e->seen != w->gen) {
      e->state = 2;
      w->hash_deletes++;
      w->live_keys--;
      w->tombstones++;
    }
  }
  if (w->tombstones > w->key_hash_cap / 4)
    uk_ma_pgcache58_key_compact(w);
  mask = w->file_hash_cap - 1;
  for (size_t i = 0; i < w->w.UK_NFILE; i++) {
    if (!w->w.files[i].valid) continue;
    uint32_t fid = w->w.files[i].file_id;
    size_t at = (size_t)uk_ma_pgcache56_mix(fid) & mask;
    size_t first_tomb = w->file_hash_cap;
    for (;;) {
      w->hash_probes++;
      uk_ma_pgcache58_file_hash_t *e = &w->file_hash[at];
      if (e->state == 1 && e->file_id == fid) {
        if (e->ra_cur != w->w.files[i].ra_cur) {
          e->ra_cur = w->w.files[i].ra_cur;
          w->window_updates++;
        }
        e->seen = w->gen;
        break;
      }
      if (e->state == 2 && first_tomb == w->file_hash_cap)
        first_tomb = at;
      if (e->state == 0) {
        size_t put = first_tomb != w->file_hash_cap ? first_tomb
                                                   : at;
        w->file_hash[put].file_id = fid;
        w->file_hash[put].ra_cur = w->w.files[i].ra_cur;
        w->file_hash[put].seen = w->gen;
        w->file_hash[put].state = 1;
        w->hash_inserts++;
        w->live_files++;
        break;
      }
      at = (at + 1) & mask;
    }
  }
  size_t ftomb = 0;
  for (size_t i = 0; i < w->file_hash_cap; i++) {
    uk_ma_pgcache58_file_hash_t *e = &w->file_hash[i];
    if (e->state == 1 && e->seen != w->gen) {
      e->state = 2;
      w->hash_deletes++;
      w->live_files--;
    }
    if (e->state == 2) ftomb++;
  }
  if (ftomb > w->file_hash_cap / 4)
    uk_ma_pgcache58_file_compact(w);
}
static inline int uk_ma_pgcache58_open(
    uint8_t *scratch, size_t scratch_len, const size_t hist[5],
    unsigned spare_pct, uk_ma_artc_node_t *uni_nodes,
    size_t uni_cap, uk_ma_pgcache52_entry_t *entries,
    size_t entry_cap, size_t capacity,
    uk_ma_pgcache53_slot_t *slots, size_t slot_cap,
    uk_ma_pgcache53_wb_t *wb, size_t wb_cap,
    size_t ra_min, size_t ra_max, size_t ra_init,
    uk_ma_pgcache54_batch_t *batch, size_t batch_cap,
    uint64_t *index, size_t index_cap,
    uk_ma_pgcache55_file_t *files, size_t UK_NFILE,
    uk_ma_pgcache58_file_hash_t *file_hash, size_t file_hash_cap,
    uk_ma_pgcache58_key_hash_t *key_hash, size_t key_hash_cap,
    uint32_t *fair_files, size_t *fair_counts,
    size_t *fair_totals, size_t *fair_offsets,
    size_t *fair_next, size_t *fair_pos, uint8_t *fair_taken,
    size_t fair_cap,
    uk_ma_pgcache58_fair_hash_t *fair_hash, size_t fair_hash_cap,
    uk_ma_pgcache58_weight_t *weights, size_t weight_cap,
    uk_ma_pgcache58_t *w) {
  if (!w || !file_hash || !key_hash || !fair_files ||
      !fair_counts || !fair_totals || !fair_offsets ||
      !fair_next || !fair_pos || !fair_taken || !fair_hash ||
      !weights)
    return -1;
  if (!uk_ma_pgcache56_pow2(file_hash_cap) ||
      file_hash_cap < 2 * UK_NFILE)
    return -1;
  if (!uk_ma_pgcache56_pow2(key_hash_cap) ||
      key_hash_cap < 2 * index_cap)
    return -1;
  if (!uk_ma_pgcache56_pow2(fair_hash_cap) ||
      fair_hash_cap < 2 * wb_cap)
    return -1;
  if (fair_cap < wb_cap || !weight_cap) return -1;
  if (uk_ma_pgcache55_open(scratch, scratch_len, hist, spare_pct,
                           uni_nodes, uni_cap, entries, entry_cap,
                           capacity, slots, slot_cap, wb, wb_cap,
                           ra_min, ra_max, ra_init, batch,
                           batch_cap, index, index_cap, files,
                           UK_NFILE, &w->w))
    return -1;
  w->file_hash = file_hash;
  w->file_hash_cap = file_hash_cap;
  w->key_hash = key_hash;
  w->key_hash_cap = key_hash_cap;
  w->fair_files = fair_files;
  w->fair_counts = fair_counts;
  w->fair_totals = fair_totals;
  w->fair_offsets = fair_offsets;
  w->fair_next = fair_next;
  w->fair_pos = fair_pos;
  w->fair_taken = fair_taken;
  w->fair_hash = fair_hash;
  w->fair_hash_cap = fair_hash_cap;
  w->fair_cap = fair_cap;
  w->fair_gen = 0;
  w->weights = weights;
  w->weight_cap = weight_cap;
  for (size_t i = 0; i < file_hash_cap; i++)
    file_hash[i].state = 0;
  for (size_t i = 0; i < key_hash_cap; i++) key_hash[i].state = 0;
  for (size_t i = 0; i < fair_hash_cap; i++)
    fair_hash[i].gen = 0;
  for (size_t i = 0; i < fair_cap; i++) fair_taken[i] = 0;
  for (size_t i = 0; i < weight_cap; i++) weights[i].valid = 0;
  w->cursor = 0;
  w->have_cursor = 0;
  w->gen = 0;
  w->reconciles = w->scanned = w->hash_probes = 0;
  w->hash_inserts = w->hash_deletes = w->window_updates = 0;
  w->compactions = w->tombstones = 0;
  w->live_keys = w->live_files = 0;
  w->file_lookups = w->file_probes = 0;
  w->key_lookups = w->key_probes = 0;
  w->direct_ops = w->direct_touches = w->fallback_ops = 0;
  w->fair_batches = w->fair_in = w->fair_out = 0;
  w->fair_coalesced = w->fair_runs = w->fair_deferred = 0;
  w->fair_rounds = w->cursor_advances = w->weight_sets = 0;
  w->adapt_ups = w->adapt_downs = w->adapt_skipped = 0;
  w->fair_probes = w->fair_steps = 0;
  uk_ma_pgcache58_reconcile(w);
  return 0;
}
static inline long uk_ma_pgcache58_file_window(
    uk_ma_pgcache58_t *w, uint32_t file_id) {
  if (!w) return -1;
  w->file_lookups++;
  size_t mask = w->file_hash_cap - 1;
  size_t at = (size_t)uk_ma_pgcache56_mix(file_id) & mask;
  for (;;) {
    w->file_probes++;
    uk_ma_pgcache58_file_hash_t *e = &w->file_hash[at];
    if (e->state == 0) return -1;
    if (e->state == 1 && e->file_id == file_id)
      return (long)e->ra_cur;
    at = (at + 1) & mask;
  }
}
static inline int uk_ma_pgcache58_indexed(
    uk_ma_pgcache58_t *w, uint64_t key) {
  if (!w) return -1;
  w->key_lookups++;
  size_t mask = w->key_hash_cap - 1;
  size_t at = (size_t)uk_ma_pgcache56_mix(key) & mask;
  for (;;) {
    w->key_probes++;
    uk_ma_pgcache58_key_hash_t *e = &w->key_hash[at];
    if (e->state == 0) return 0;
    if (e->state == 1 && e->key == key) return 1;
    at = (at + 1) & mask;
  }
}
static inline uk_ma_pgcache58_weight_t *
uk_ma_pgcache58_weight_slot(uk_ma_pgcache58_t *w,
                            uint32_t file_id, int create) {
  size_t free_at = w->weight_cap;
  for (size_t i = 0; i < w->weight_cap; i++) {
    if (w->weights[i].valid &&
        w->weights[i].file_id == file_id)
      return &w->weights[i];
    if (!w->weights[i].valid && free_at == w->weight_cap)
      free_at = i;
  }
  if (!create || free_at == w->weight_cap) return NULL;
  w->weights[free_at].file_id = file_id;
  w->weights[free_at].base = 1;
  w->weights[free_at].cur = 1;
  w->weights[free_at].valid = 1;
  return &w->weights[free_at];
}
static inline int uk_ma_pgcache58_set_weight(
    uk_ma_pgcache58_t *w, uint32_t file_id, unsigned weight) {
  if (!w || !weight || weight > 16) return -1;
  uk_ma_pgcache58_weight_t *s =
      uk_ma_pgcache58_weight_slot(w, file_id, 1);
  if (!s) return -1;
  s->base = (uint8_t)weight;
  s->cur = (uint8_t)weight;
  w->weight_sets++;
  return 0;
}
static inline unsigned uk_ma_pgcache58_weight_of(
    const uk_ma_pgcache58_t *w, uint32_t file_id) {
  for (size_t i = 0; i < w->weight_cap; i++)
    if (w->weights[i].valid &&
        w->weights[i].file_id == file_id)
      return w->weights[i].cur;
  return 1;
}
/* Mirror membership probe without lookup accounting. */
static inline int uk_ma_pgcache58_mirror_has(
    uk_ma_pgcache58_t *w, uint64_t key) {
  size_t mask = w->key_hash_cap - 1;
  size_t at = (size_t)uk_ma_pgcache56_mix(key) & mask;
  for (;;) {
    w->hash_probes++;
    uk_ma_pgcache58_key_hash_t *e = &w->key_hash[at];
    if (e->state == 0) return 0;
    if (e->state == 1 && e->key == key) return 1;
    at = (at + 1) & mask;
  }
}
static inline void uk_ma_pgcache58_mirror_put(
    uk_ma_pgcache58_t *w, uint64_t key) {
  size_t mask = w->key_hash_cap - 1;
  size_t at = (size_t)uk_ma_pgcache56_mix(key) & mask;
  size_t first_tomb = w->key_hash_cap;
  for (;;) {
    w->hash_probes++;
    uk_ma_pgcache58_key_hash_t *e = &w->key_hash[at];
    if (e->state == 1 && e->key == key) return;
    if (e->state == 2 && first_tomb == w->key_hash_cap)
      first_tomb = at;
    if (e->state == 0) {
      size_t put = first_tomb != w->key_hash_cap ? first_tomb : at;
      if (w->key_hash[put].state == 2) w->tombstones--;
      w->key_hash[put].key = key;
      w->key_hash[put].seen = w->gen;
      w->key_hash[put].state = 1;
      w->hash_inserts++;
      w->live_keys++;
      w->direct_touches++;
      return;
    }
    at = (at + 1) & mask;
  }
}
static inline void uk_ma_pgcache58_mirror_del(
    uk_ma_pgcache58_t *w, uint64_t key) {
  size_t mask = w->key_hash_cap - 1;
  size_t at = (size_t)uk_ma_pgcache56_mix(key) & mask;
  for (;;) {
    w->hash_probes++;
    uk_ma_pgcache58_key_hash_t *e = &w->key_hash[at];
    if (e->state == 0) return;
    if (e->state == 1 && e->key == key) {
      e->state = 2;
      w->hash_deletes++;
      w->live_keys--;
      w->tombstones++;
      w->direct_touches++;
      if (w->tombstones > w->key_hash_cap / 4)
        uk_ma_pgcache58_key_compact(w);
      return;
    }
    at = (at + 1) & mask;
  }
}
/* Direct single-key finish: deltas must match this key
 * alone entering/leaving the union, else fallback diff. */
static inline void uk_ma_pgcache58_direct_finish(
    uk_ma_pgcache58_t *w, uint64_t key, int was,
    uint64_t adds0, uint64_t removes0) {
  long s = uk_ma_pgcache53_slot(&w->w.w.w, key);
  int now = s >= 0 && (w->w.w.w.slots[s].dirty ||
                       w->w.w.w.slots[s].prefetched);
  uint64_t want_add = (now && !was) ? 1 : 0;
  uint64_t want_del = (was && !now) ? 1 : 0;
  if (w->w.index_adds - adds0 == want_add &&
      w->w.index_removes - removes0 == want_del) {
    w->direct_ops++;
    if (want_add) uk_ma_pgcache58_mirror_put(w, key);
    if (want_del) uk_ma_pgcache58_mirror_del(w, key);
  } else {
    w->fallback_ops++;
    uk_ma_pgcache58_reconcile(w);
  }
}
static inline int uk_ma_pgcache58_insert(
    uk_ma_pgcache58_t *w, uint64_t key, uint64_t val,
    int dirty) {
  if (!w) return -1;
  int was = uk_ma_pgcache58_mirror_has(w, key);
  uint64_t a0 = w->w.index_adds, r0 = w->w.index_removes;
  int rc = uk_ma_pgcache55_insert(&w->w, key, val, dirty);
  uk_ma_pgcache58_direct_finish(w, key, was, a0, r0);
  return rc;
}
static inline int uk_ma_pgcache58_mark_dirty(
    uk_ma_pgcache58_t *w, uint64_t key, uint64_t val) {
  if (!w) return -1;
  int was = uk_ma_pgcache58_mirror_has(w, key);
  uint64_t a0 = w->w.index_adds, r0 = w->w.index_removes;
  int rc = uk_ma_pgcache55_mark_dirty(&w->w, key, val);
  uk_ma_pgcache58_direct_finish(w, key, was, a0, r0);
  return rc;
}
static inline int uk_ma_pgcache58_flush(
    uk_ma_pgcache58_t *w, uint64_t key) {
  if (!w) return -1;
  int was = uk_ma_pgcache58_mirror_has(w, key);
  uint64_t a0 = w->w.index_adds, r0 = w->w.index_removes;
  int rc = uk_ma_pgcache55_flush(&w->w, key);
  uk_ma_pgcache58_direct_finish(w, key, was, a0, r0);
  return rc;
}
static inline int uk_ma_pgcache58_erase(
    uk_ma_pgcache58_t *w, uint64_t key) {
  if (!w) return -1;
  int was = uk_ma_pgcache58_mirror_has(w, key);
  uint64_t a0 = w->w.index_adds, r0 = w->w.index_removes;
  int rc = uk_ma_pgcache55_erase(&w->w, key);
  uk_ma_pgcache58_direct_finish(w, key, was, a0, r0);
  return rc;
}
static inline int uk_ma_pgcache58_find(
    uk_ma_pgcache58_t *w, uint64_t key, uint64_t *val) {
  if (!w) return -1;
  int was = uk_ma_pgcache58_mirror_has(w, key);
  uint64_t a0 = w->w.index_adds, r0 = w->w.index_removes;
  int rc = uk_ma_pgcache55_find(&w->w, key, val);
  uk_ma_pgcache58_direct_finish(w, key, was, a0, r0);
  return rc;
}
static inline int uk_ma_pgcache58_flush_all(
    uk_ma_pgcache58_t *w, size_t *out_n) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_flush_all(&w->w, out_n);
  w->fallback_ops++;
  uk_ma_pgcache58_reconcile(w);
  return rc;
}
static inline int uk_ma_pgcache58_wb_drain(
    uk_ma_pgcache58_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache55_wb_drain(&w->w, out, out_cap, out_n);
}
static inline int uk_ma_pgcache58_pin(
    uk_ma_pgcache58_t *w, uint64_t key, int pinned) {
  if (!w) return -1;
  return uk_ma_pgcache55_pin(&w->w, key, pinned);
}
static inline int uk_ma_pgcache58_evict_prefix(
    uk_ma_pgcache58_t *w, uint32_t file_id, size_t max_evict,
    uint64_t *out_keys, size_t *out_n) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_evict_prefix(&w->w, file_id,
                                        max_evict, out_keys,
                                        out_n);
  w->fallback_ops++;
  uk_ma_pgcache58_reconcile(w);
  return rc;
}
static inline int uk_ma_pgcache58_set_capacity(
    uk_ma_pgcache58_t *w, size_t capacity) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_set_capacity(&w->w, capacity);
  w->fallback_ops++;
  uk_ma_pgcache58_reconcile(w);
  return rc;
}
static inline int uk_ma_pgcache58_wb_batch(
    uk_ma_pgcache58_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache55_wb_batch(&w->w, out, out_cap, out_n, st);
}
static inline int uk_ma_pgcache58_wb_batch_quota(
    uk_ma_pgcache58_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache55_quota_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache55_wb_batch_quota(&w->w, per_file_cap, out,
                                        out_cap, out_n, st);
}
static inline int uk_ma_pgcache58_flush_sorted(
    uk_ma_pgcache58_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_flush_sorted(&w->w, out, out_cap,
                                        out_n, st);
  w->fallback_ops++;
  uk_ma_pgcache58_reconcile(w);
  return rc;
}
static inline int uk_ma_pgcache58_access(
    uk_ma_pgcache58_t *w, uint32_t file_id, uint32_t page,
    uint64_t val_if_miss, uint64_t *val_out,
    uint64_t *ra_keys, size_t ra_cap, size_t *ra_n,
    size_t *ra_cur_out) {
  if (!w) return -1;
  int rc = uk_ma_pgcache55_access(&w->w, file_id, page,
                                  val_if_miss, val_out, ra_keys,
                                  ra_cap, ra_n, ra_cur_out);
  w->fallback_ops++;
  uk_ma_pgcache58_reconcile(w);
  return rc;
}
/* Fair-hash lookup/insert under current generation.
 * Returns distinct index; *is_new set on first sight. */
static inline size_t uk_ma_pgcache58_fair_slot(
    uk_ma_pgcache58_t *w, uint32_t fid, size_t new_idx,
    int *is_new) {
  size_t mask = w->fair_hash_cap - 1;
  size_t at = (size_t)uk_ma_pgcache56_mix(fid) & mask;
  for (;;) {
    w->fair_probes++;
    uk_ma_pgcache58_fair_hash_t *e = &w->fair_hash[at];
    if (e->gen != w->fair_gen) {
      e->gen = w->fair_gen;
      e->file_id = fid;
      e->idx = new_idx;
      *is_new = 1;
      return new_idx;
    }
    if (e->file_id == fid) {
      *is_new = 0;
      return e->idx;
    }
    at = (at + 1) & mask;
  }
}
/* Weighted fair quota batch, hashed bucketing + adaptive
 * weights (see header). rc 0, -1 bad/refused with nothing
 * drained, cursor unchanged and no adaptation. */
static inline int uk_ma_pgcache58_wb_batch_wfair(
    uk_ma_pgcache58_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache58_fair_stats_t *st) {
  if (!w || !per_file_cap || !out || !out_n || !st) return -1;
  uk_ma_pgcache53_t *c = &w->w.w.w;
  /* pass 1: distinct files + totals via hash */
  w->fair_gen++;
  size_t nfiles = 0;
  for (size_t pos = 0; pos < c->wb_count; pos++) {
    w->fair_steps++;
    uint32_t fid = (uint32_t)(c->wb[(c->wb_head + pos) %
                                     c->wb_cap]
                                  .key >>
                              32);
    int is_new = 0;
    size_t idx = uk_ma_pgcache58_fair_slot(w, fid, nfiles,
                                          &is_new);
    if (is_new) {
      w->fair_files[nfiles] = fid;
      w->fair_totals[nfiles] = 0;
      nfiles++;
    }
    w->fair_totals[idx]++;
  }
  /* sort distinct ascending, totals follow */
  for (size_t i = 1; i < nfiles; i++) {
    uint32_t fid = w->fair_files[i];
    size_t tot = w->fair_totals[i];
    size_t j = i;
    while (j > 0) {
      w->fair_steps++;
      if (w->fair_files[j - 1] <= fid) break;
      w->fair_files[j] = w->fair_files[j - 1];
      w->fair_totals[j] = w->fair_totals[j - 1];
      j--;
    }
    w->fair_files[j] = fid;
    w->fair_totals[j] = tot;
  }
  /* rehash fid -> sorted index, prefix offsets */
  w->fair_gen++;
  size_t off = 0;
  for (size_t i = 0; i < nfiles; i++) {
    int is_new = 0;
    uk_ma_pgcache58_fair_slot(w, w->fair_files[i], i, &is_new);
    w->fair_offsets[i] = off;
    w->fair_next[i] = off;
    w->fair_counts[i] = 0;
    off += w->fair_totals[i];
  }
  /* pass 2: position lists per file (ring order kept) */
  for (size_t pos = 0; pos < c->wb_count; pos++) {
    w->fair_steps++;
    uint32_t fid = (uint32_t)(c->wb[(c->wb_head + pos) %
                                     c->wb_cap]
                                  .key >>
                              32);
    int is_new = 0;
    size_t idx = uk_ma_pgcache58_fair_slot(w, fid, 0, &is_new);
    w->fair_pos[w->fair_next[idx]++] = pos;
  }
  for (size_t i = 0; i < nfiles; i++)
    w->fair_next[i] = w->fair_offsets[i];
  size_t start = 0;
  if (w->have_cursor && nfiles) {
    while (start < nfiles && w->fair_files[start] <= w->cursor)
      start++;
    if (start == nfiles) start = 0;
  }
  size_t n = 0, rounds = 0, max_weight = 0;
  long last_served = -1;
  for (;;) {
    if (n >= w->w.w.batch_cap) break;
    size_t served = 0;
    for (size_t fi = 0; fi < nfiles; fi++) {
      if (n >= w->w.w.batch_cap) break;
      w->fair_steps++;
      size_t idx = (start + fi) % nfiles;
      uint32_t fid = w->fair_files[idx];
      unsigned weight = uk_ma_pgcache58_weight_of(w, fid);
      if (weight > max_weight) max_weight = weight;
      size_t take = 0;
      while (take < weight &&
             w->fair_counts[idx] < per_file_cap &&
             w->fair_counts[idx] < w->fair_totals[idx] &&
             n < w->w.w.batch_cap) {
        size_t pos = w->fair_pos[w->fair_next[idx]++];
        uk_ma_pgcache53_wb_t e =
            c->wb[(c->wb_head + pos) % c->wb_cap];
        w->w.w.batch[n].key = e.key;
        w->w.w.batch[n].val = e.val;
        w->w.w.batch[n].seq = pos;
        n++;
        take++;
        served++;
        last_served = (long)fid;
        w->fair_counts[idx]++;
        w->fair_steps++;
      }
    }
    if (!served) break;
    rounds++;
  }
  if (out_cap < n) return -1;
  size_t deferred_quota = 0, deferred_cap = 0, files = 0;
  for (size_t i = 0; i < nfiles; i++) {
    size_t deferred = w->fair_totals[i] - w->fair_counts[i];
    if (w->fair_counts[i]) files++;
    if (w->fair_counts[i] >= per_file_cap)
      deferred_quota += deferred;
    else
      deferred_cap += deferred;
  }
  for (size_t i = 0; i < n; i++)
    w->fair_taken[w->w.w.batch[i].seq] = 1;
  size_t keep = 0;
  for (size_t pos = 0; pos < c->wb_count; pos++) {
    w->fair_steps++;
    if (!w->fair_taken[pos])
      c->wb[keep++] = c->wb[(c->wb_head + pos) % c->wb_cap];
  }
  for (size_t i = 0; i < n; i++)
    w->fair_taken[w->w.w.batch[i].seq] = 0;
  c->wb_head = 0;
  c->wb_count = keep;
  c->wb_drained += n;
  uk_ma_pgcache54_sort(w->w.w.batch, n);
  uk_ma_pgcache54_batch_stats_t bst;
  *out_n = uk_ma_pgcache54_emit(w->w.w.batch, n, out, &bst);
  st->in = bst.in;
  st->out = bst.out;
  st->coalesced = bst.coalesced;
  st->runs = bst.runs;
  st->max_run = bst.max_run;
  st->seek_saved = bst.seek_saved;
  st->files = files;
  st->deferred_quota = deferred_quota;
  st->deferred_cap = deferred_cap;
  st->rounds = rounds;
  st->max_weight = max_weight;
  if (last_served >= 0) {
    w->cursor = (uint32_t)last_served;
    w->have_cursor = 1;
    w->cursor_advances++;
  }
  st->cursor = w->have_cursor ? (long)w->cursor : -1;
  w->fair_batches++;
  w->fair_in += st->in;
  w->fair_out += st->out;
  w->fair_coalesced += st->coalesced;
  w->fair_runs += st->runs;
  w->fair_deferred += deferred_quota + deferred_cap;
  w->fair_rounds += rounds;
  /* adaptive weights: deferred files gain, fully served
   * files decay toward base; empty batch adapts nothing */
  if (n) {
    for (size_t i = 0; i < nfiles; i++) {
      size_t deferred = w->fair_totals[i] - w->fair_counts[i];
      uk_ma_pgcache58_weight_t *s =
          uk_ma_pgcache58_weight_slot(w, w->fair_files[i],
                                      deferred > 0);
      if (!s) {
        if (deferred > 0) w->adapt_skipped++;
        continue;
      }
      if (deferred > 0) {
        if (s->cur < 16) {
          s->cur++;
          w->adapt_ups++;
        }
      } else if (w->fair_counts[i] && s->cur > s->base) {
        s->cur--;
        w->adapt_downs++;
      }
    }
  }
  return 0;
}
typedef struct {
  uk_ma_pgcache55_report_t inner;
  long cursor;
  uint64_t reconciles, scanned, hash_probes;
  uint64_t hash_inserts, hash_deletes, window_updates;
  uint64_t compactions, tombstones;
  size_t live_keys, live_files;
  uint64_t file_lookups, file_probes;
  uint64_t key_lookups, key_probes;
  uint64_t direct_ops, direct_touches, fallback_ops;
  uint64_t fair_batches, fair_in, fair_out, fair_coalesced;
  uint64_t fair_runs, fair_deferred, fair_rounds;
  uint64_t cursor_advances, weight_sets;
  uint64_t adapt_ups, adapt_downs, adapt_skipped;
  uint64_t fair_probes, fair_steps;
} uk_ma_pgcache58_report_t;
static inline void uk_ma_pgcache58_report(
    const uk_ma_pgcache58_t *w, uk_ma_pgcache58_report_t *rep) {
  uk_ma_pgcache55_report(&w->w, &rep->inner);
  rep->cursor = w->have_cursor ? (long)w->cursor : -1;
  rep->reconciles = w->reconciles;
  rep->scanned = w->scanned;
  rep->hash_probes = w->hash_probes;
  rep->hash_inserts = w->hash_inserts;
  rep->hash_deletes = w->hash_deletes;
  rep->window_updates = w->window_updates;
  rep->compactions = w->compactions;
  rep->tombstones = w->tombstones;
  rep->live_keys = w->live_keys;
  rep->live_files = w->live_files;
  rep->file_lookups = w->file_lookups;
  rep->file_probes = w->file_probes;
  rep->key_lookups = w->key_lookups;
  rep->key_probes = w->key_probes;
  rep->direct_ops = w->direct_ops;
  rep->direct_touches = w->direct_touches;
  rep->fallback_ops = w->fallback_ops;
  rep->fair_batches = w->fair_batches;
  rep->fair_in = w->fair_in;
  rep->fair_out = w->fair_out;
  rep->fair_coalesced = w->fair_coalesced;
  rep->fair_runs = w->fair_runs;
  rep->fair_deferred = w->fair_deferred;
  rep->fair_rounds = w->fair_rounds;
  rep->cursor_advances = w->cursor_advances;
  rep->weight_sets = w->weight_sets;
  rep->adapt_ups = w->adapt_ups;
  rep->adapt_downs = w->adapt_downs;
  rep->adapt_skipped = w->adapt_skipped;
  rep->fair_probes = w->fair_probes;
  rep->fair_steps = w->fair_steps;
}


/* ---- phase59: access multi-key direct batch, radix
 * distinct sort, graded adaptive weights ----
 * Candidate 2 continued from phase58 (load still not a
 * sustained dedicated low window, so no Barrett/Montgomery
 * throughput verdict). uk_ma_pgcache59_* wraps phase58:
 * - access() no longer falls back to a full diff reconcile
 *   by default. The candidate key set (accessed key plus
 *   the prefetch range when the stream is sequential) is
 *   probed in the mirror before the phase55 access; after
 *   it, if the phase55 index_adds/index_removes deltas
 *   match exactly the candidates entering/leaving the
 *   dirty|prefetched union, the mirror is updated key by
 *   key directly (put/tombstone) and the file-window
 *   mirror is updated directly too (upsert this file,
 *   tombstone a stream-state file evicted by the commit,
 *   identified from a pre-access snapshot). scanned does
 *   not move. Any side effect outside the candidate set
 *   (evicting another indexed key, a prefetched key issued
 *   and evicted again inside the same access, ...) makes
 *   the deltas mismatch and falls back to the phase58 diff
 *   reconcile, counted separately. File-hash tombstones
 *   created directly are counted and compacted past a
 *   quarter of the table, same threshold as reconcile;
 *   the count is resynced by a counted scan after any
 *   delegated op that reconciled.
 * - The weighted fair batch sorts distinct files with a
 *   4-pass 8-bit LSD radix sort (caller scratch, passes
 *   and steps counted) instead of insertion sort, so the
 *   distinct order costs O(4*(files+256)) regardless of
 *   arrival order. Bucketing/selection/cursor semantics
 *   are phase58's.
 * - Weight adaptation is graded by deferred amount:
 *   1..3 deferred +1, 4..15 +2, >=16 +4 current weight
 *   (cap 16, adapt_ups counts the actual increment,
 *   tier counters count graded events); a fully served
 *   file decays toward base by 2 when cur-base >= 4,
 *   else 1 (adapt_downs counts the actual decrement).
 *   Refused/empty batches adapt nothing.
 * Model-layer algorithm core, single threaded; not wired
 * into page cache/mmap/guest hot paths. Clean-room. */
typedef struct {
  uk_ma_pgcache58_t w;
  uint32_t *radix_files;
  size_t *radix_totals;
  size_t radix_cap;
  uint64_t *cand_keys;
  uint8_t *cand_was;
  size_t cand_cap;
  uint32_t *file_snap;
  size_t file_snap_cap;
  uint64_t file_tombstones;
  uint64_t access_batches, access_direct_keys;
  uint64_t access_fallbacks;
  uint64_t radix_passes, radix_steps;
  uint64_t adapt_tier2, adapt_tier4;
} uk_ma_pgcache59_t;
typedef uk_ma_pgcache58_fair_stats_t uk_ma_pgcache59_fair_stats_t;
static inline int uk_ma_pgcache59_open(
    uint8_t *scratch, size_t scratch_len, const size_t hist[5],
    unsigned spare_pct, uk_ma_artc_node_t *uni_nodes,
    size_t uni_cap, uk_ma_pgcache52_entry_t *entries,
    size_t entry_cap, size_t capacity,
    uk_ma_pgcache53_slot_t *slots, size_t slot_cap,
    uk_ma_pgcache53_wb_t *wb, size_t wb_cap,
    size_t ra_min, size_t ra_max, size_t ra_init,
    uk_ma_pgcache54_batch_t *batch, size_t batch_cap,
    uint64_t *index, size_t index_cap,
    uk_ma_pgcache55_file_t *files, size_t UK_NFILE,
    uk_ma_pgcache58_file_hash_t *file_hash, size_t file_hash_cap,
    uk_ma_pgcache58_key_hash_t *key_hash, size_t key_hash_cap,
    uint32_t *fair_files, size_t *fair_counts,
    size_t *fair_totals, size_t *fair_offsets,
    size_t *fair_next, size_t *fair_pos, uint8_t *fair_taken,
    size_t fair_cap,
    uk_ma_pgcache58_fair_hash_t *fair_hash, size_t fair_hash_cap,
    uk_ma_pgcache58_weight_t *weights, size_t weight_cap,
    uint32_t *radix_files, size_t *radix_totals, size_t radix_cap,
    uint64_t *cand_keys, uint8_t *cand_was, size_t cand_cap,
    uint32_t *file_snap, size_t file_snap_cap,
    uk_ma_pgcache59_t *w) {
  if (!w || !radix_files || !radix_totals || !cand_keys ||
      !cand_was || !file_snap)
    return -1;
  if (radix_cap < fair_cap) return -1;
  if (!cand_cap || cand_cap - 1 < ra_max) return -1;
  if (file_snap_cap < UK_NFILE) return -1;
  if (uk_ma_pgcache58_open(scratch, scratch_len, hist, spare_pct,
                           uni_nodes, uni_cap, entries, entry_cap,
                           capacity, slots, slot_cap, wb, wb_cap,
                           ra_min, ra_max, ra_init, batch,
                           batch_cap, index, index_cap, files,
                           UK_NFILE, file_hash, file_hash_cap,
                           key_hash, key_hash_cap, fair_files,
                           fair_counts, fair_totals, fair_offsets,
                           fair_next, fair_pos, fair_taken,
                           fair_cap, fair_hash, fair_hash_cap,
                           weights, weight_cap, &w->w))
    return -1;
  w->radix_files = radix_files;
  w->radix_totals = radix_totals;
  w->radix_cap = radix_cap;
  w->cand_keys = cand_keys;
  w->cand_was = cand_was;
  w->cand_cap = cand_cap;
  w->file_snap = file_snap;
  w->file_snap_cap = file_snap_cap;
  w->file_tombstones = 0;
  w->access_batches = w->access_direct_keys = 0;
  w->access_fallbacks = 0;
  w->radix_passes = w->radix_steps = 0;
  w->adapt_tier2 = w->adapt_tier4 = 0;
  return 0;
}
/* Resync the direct file-tombstone count after a delegated
 * op reconciled (reconcile creates/compacts file tombstones
 * without reporting the count). The scan is counted. */
static inline void uk_ma_pgcache59_resync_tombs(
    uk_ma_pgcache59_t *w, uint64_t reconciles0) {
  if (w->w.reconciles == reconciles0) return;
  uint64_t tombs = 0;
  for (size_t i = 0; i < w->w.file_hash_cap; i++)
    if (w->w.file_hash[i].state == 2) tombs++;
  w->w.scanned += w->w.file_hash_cap;
  w->file_tombstones = tombs;
}
static inline int uk_ma_pgcache59_insert(
    uk_ma_pgcache59_t *w, uint64_t key, uint64_t val,
    int dirty) {
  if (!w) return -1;
  uint64_t r0 = w->w.reconciles;
  int rc = uk_ma_pgcache58_insert(&w->w, key, val, dirty);
  uk_ma_pgcache59_resync_tombs(w, r0);
  return rc;
}
static inline int uk_ma_pgcache59_mark_dirty(
    uk_ma_pgcache59_t *w, uint64_t key, uint64_t val) {
  if (!w) return -1;
  uint64_t r0 = w->w.reconciles;
  int rc = uk_ma_pgcache58_mark_dirty(&w->w, key, val);
  uk_ma_pgcache59_resync_tombs(w, r0);
  return rc;
}
static inline int uk_ma_pgcache59_flush(
    uk_ma_pgcache59_t *w, uint64_t key) {
  if (!w) return -1;
  uint64_t r0 = w->w.reconciles;
  int rc = uk_ma_pgcache58_flush(&w->w, key);
  uk_ma_pgcache59_resync_tombs(w, r0);
  return rc;
}
static inline int uk_ma_pgcache59_erase(
    uk_ma_pgcache59_t *w, uint64_t key) {
  if (!w) return -1;
  uint64_t r0 = w->w.reconciles;
  int rc = uk_ma_pgcache58_erase(&w->w, key);
  uk_ma_pgcache59_resync_tombs(w, r0);
  return rc;
}
static inline int uk_ma_pgcache59_find(
    uk_ma_pgcache59_t *w, uint64_t key, uint64_t *val) {
  if (!w) return -1;
  uint64_t r0 = w->w.reconciles;
  int rc = uk_ma_pgcache58_find(&w->w, key, val);
  uk_ma_pgcache59_resync_tombs(w, r0);
  return rc;
}
static inline int uk_ma_pgcache59_flush_all(
    uk_ma_pgcache59_t *w, size_t *out_n) {
  if (!w) return -1;
  uint64_t r0 = w->w.reconciles;
  int rc = uk_ma_pgcache58_flush_all(&w->w, out_n);
  uk_ma_pgcache59_resync_tombs(w, r0);
  return rc;
}
static inline int uk_ma_pgcache59_wb_drain(
    uk_ma_pgcache59_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache58_wb_drain(&w->w, out, out_cap, out_n);
}
static inline int uk_ma_pgcache59_pin(
    uk_ma_pgcache59_t *w, uint64_t key, int pinned) {
  if (!w) return -1;
  return uk_ma_pgcache58_pin(&w->w, key, pinned);
}
static inline int uk_ma_pgcache59_evict_prefix(
    uk_ma_pgcache59_t *w, uint32_t file_id, size_t max_evict,
    uint64_t *out_keys, size_t *out_n) {
  if (!w) return -1;
  uint64_t r0 = w->w.reconciles;
  int rc = uk_ma_pgcache58_evict_prefix(&w->w, file_id,
                                        max_evict, out_keys,
                                        out_n);
  uk_ma_pgcache59_resync_tombs(w, r0);
  return rc;
}
static inline int uk_ma_pgcache59_set_capacity(
    uk_ma_pgcache59_t *w, size_t capacity) {
  if (!w) return -1;
  uint64_t r0 = w->w.reconciles;
  int rc = uk_ma_pgcache58_set_capacity(&w->w, capacity);
  uk_ma_pgcache59_resync_tombs(w, r0);
  return rc;
}
static inline int uk_ma_pgcache59_wb_batch(
    uk_ma_pgcache59_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache58_wb_batch(&w->w, out, out_cap, out_n, st);
}
static inline int uk_ma_pgcache59_wb_batch_quota(
    uk_ma_pgcache59_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache55_quota_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache58_wb_batch_quota(&w->w, per_file_cap, out,
                                        out_cap, out_n, st);
}
static inline int uk_ma_pgcache59_flush_sorted(
    uk_ma_pgcache59_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  uint64_t r0 = w->w.reconciles;
  int rc = uk_ma_pgcache58_flush_sorted(&w->w, out, out_cap,
                                        out_n, st);
  uk_ma_pgcache59_resync_tombs(w, r0);
  return rc;
}
static inline int uk_ma_pgcache59_set_weight(
    uk_ma_pgcache59_t *w, uint32_t file_id, unsigned weight) {
  if (!w) return -1;
  return uk_ma_pgcache58_set_weight(&w->w, file_id, weight);
}
static inline unsigned uk_ma_pgcache59_weight_of(
    const uk_ma_pgcache59_t *w, uint32_t file_id) {
  return uk_ma_pgcache58_weight_of(&w->w, file_id);
}
static inline long uk_ma_pgcache59_file_window(
    uk_ma_pgcache59_t *w, uint32_t file_id) {
  if (!w) return -1;
  return uk_ma_pgcache58_file_window(&w->w, file_id);
}
static inline int uk_ma_pgcache59_indexed(
    uk_ma_pgcache59_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache58_indexed(&w->w, key);
}
/* Direct file-window mirror update after a committed
 * access: tombstone a stream-state file evicted by the
 * commit (in the pre-access snapshot, no longer in the
 * file table), upsert this file's window. Accounting
 * matches the reconcile diff for the same change. */
static inline void uk_ma_pgcache59_file_mirror(
    uk_ma_pgcache59_t *w, uint32_t file_id, size_t snap_n) {
  uk_ma_pgcache58_t *c = &w->w;
  size_t mask = c->file_hash_cap - 1;
  for (size_t i = 0; i < snap_n; i++) {
    uint32_t old = w->file_snap[i];
    if (old == file_id) continue;
    int present = 0;
    for (size_t j = 0; j < c->w.UK_NFILE; j++)
      if (c->w.files[j].valid &&
          c->w.files[j].file_id == old)
        present = 1;
    if (present) continue;
    size_t at = (size_t)uk_ma_pgcache56_mix(old) & mask;
    for (;;) {
      c->hash_probes++;
      uk_ma_pgcache58_file_hash_t *e = &c->file_hash[at];
      if (e->state == 0) break;
      if (e->state == 1 && e->file_id == old) {
        e->state = 2;
        c->hash_deletes++;
        c->live_files--;
        w->file_tombstones++;
        break;
      }
      at = (at + 1) & mask;
    }
  }
  size_t ra_cur = 0;
  for (size_t j = 0; j < c->w.UK_NFILE; j++)
    if (c->w.files[j].valid &&
        c->w.files[j].file_id == file_id)
      ra_cur = c->w.files[j].ra_cur;
  size_t at = (size_t)uk_ma_pgcache56_mix(file_id) & mask;
  size_t first_tomb = c->file_hash_cap;
  for (;;) {
    c->hash_probes++;
    uk_ma_pgcache58_file_hash_t *e = &c->file_hash[at];
    if (e->state == 1 && e->file_id == file_id) {
      if (e->ra_cur != ra_cur) {
        e->ra_cur = ra_cur;
        c->window_updates++;
      }
      break;
    }
    if (e->state == 2 && first_tomb == c->file_hash_cap)
      first_tomb = at;
    if (e->state == 0) {
      size_t put = first_tomb != c->file_hash_cap ? first_tomb
                                                  : at;
      if (c->file_hash[put].state == 2) w->file_tombstones--;
      c->file_hash[put].file_id = file_id;
      c->file_hash[put].ra_cur = ra_cur;
      c->file_hash[put].seen = c->gen;
      c->file_hash[put].state = 1;
      c->hash_inserts++;
      c->live_files++;
      break;
    }
    at = (at + 1) & mask;
  }
  if (w->file_tombstones > c->file_hash_cap / 4) {
    uk_ma_pgcache58_file_compact(c);
    w->file_tombstones = 0;
  }
}
/* Mirror delete without compaction, for the access batch:
 * compacting mid-batch would rebuild the mirror from the
 * post-access index and swallow later puts/deletes in the
 * same batch (live_keys/hash accounting would undercount).
 * The batch compacts once at the end instead. */
static inline void uk_ma_pgcache59_mirror_del(
    uk_ma_pgcache58_t *c, uint64_t key) {
  size_t mask = c->key_hash_cap - 1;
  size_t at = (size_t)uk_ma_pgcache56_mix(key) & mask;
  for (;;) {
    c->hash_probes++;
    uk_ma_pgcache58_key_hash_t *e = &c->key_hash[at];
    if (e->state == 0) return;
    if (e->state == 1 && e->key == key) {
      e->state = 2;
      c->hash_deletes++;
      c->live_keys--;
      c->tombstones++;
      c->direct_touches++;
      return;
    }
    at = (at + 1) & mask;
  }
}
/* Access with multi-key direct mirror batch (see header).
 * rc and outputs are phase55 access's. */
static inline int uk_ma_pgcache59_access(
    uk_ma_pgcache59_t *w, uint32_t file_id, uint32_t page,
    uint64_t val_if_miss, uint64_t *val_out,
    uint64_t *ra_keys, size_t ra_cap, size_t *ra_n,
    size_t *ra_cur_out) {
  if (!w) return -1;
  uk_ma_pgcache58_t *c = &w->w;
  /* candidate set: accessed key + prefetch range when the
   * stream state says this access is sequential */
  size_t ncand = 0;
  w->cand_keys[ncand++] = uk_ma_pgcache51_key(file_id, page);
  for (size_t i = 0; i < c->w.UK_NFILE; i++) {
    if (!c->w.files[i].valid ||
        c->w.files[i].file_id != file_id)
      continue;
    if (c->w.files[i].have_last &&
        page == c->w.files[i].last_page + 1) {
      size_t ra = c->w.files[i].ra_cur;
      if (ra > w->cand_cap - 1) ra = w->cand_cap - 1;
      for (size_t d = 1; d <= ra; d++)
        w->cand_keys[ncand++] =
            uk_ma_pgcache51_key(file_id, page + (uint32_t)d);
    }
    break;
  }
  for (size_t i = 0; i < ncand; i++)
    w->cand_was[i] =
        (uint8_t)uk_ma_pgcache58_mirror_has(c, w->cand_keys[i]);
  size_t snap_n = 0;
  for (size_t i = 0; i < c->w.UK_NFILE; i++)
    if (c->w.files[i].valid)
      w->file_snap[snap_n++] = c->w.files[i].file_id;
  uint64_t a0 = c->w.index_adds, r0 = c->w.index_removes;
  int rc = uk_ma_pgcache55_access(&c->w, file_id, page,
                                  val_if_miss, val_out, ra_keys,
                                  ra_cap, ra_n, ra_cur_out);
  w->access_batches++;
  uint64_t want_add = 0, want_del = 0;
  for (size_t i = 0; i < ncand; i++) {
    long s = uk_ma_pgcache53_slot(&c->w.w.w, w->cand_keys[i]);
    int now = s >= 0 && (c->w.w.w.slots[s].dirty ||
                         c->w.w.w.slots[s].prefetched);
    if (now && !w->cand_was[i]) want_add++;
    if (w->cand_was[i] && !now) want_del++;
    w->cand_was[i] = (uint8_t)(now ? 2 : 0) |
                    (uint8_t)(w->cand_was[i] ? 1 : 0);
  }
  if (c->w.index_adds - a0 == want_add &&
      c->w.index_removes - r0 == want_del) {
    c->direct_ops++;
    for (size_t i = 0; i < ncand; i++) {
      if (w->cand_was[i] == 2) {
        uk_ma_pgcache58_mirror_put(c, w->cand_keys[i]);
        w->access_direct_keys++;
      } else if (w->cand_was[i] == 1) {
        uk_ma_pgcache59_mirror_del(c, w->cand_keys[i]);
        w->access_direct_keys++;
      }
    }
    if (c->tombstones > c->key_hash_cap / 4)
      uk_ma_pgcache58_key_compact(c);
    if (rc >= 0)
      uk_ma_pgcache59_file_mirror(w, file_id, snap_n);
  } else {
    c->fallback_ops++;
    w->access_fallbacks++;
    uint64_t rec0 = c->reconciles;
    uk_ma_pgcache58_reconcile(c);
    uk_ma_pgcache59_resync_tombs(w, rec0);
  }
  return rc;
}
/* Weighted fair quota batch, radix distinct sort + graded
 * adaptive weights (see header). Selection, cursor and
 * refusal semantics are phase58's: rc 0, -1 bad/refused
 * with nothing drained, cursor unchanged, no adaptation. */
static inline int uk_ma_pgcache59_wb_batch_wfair(
    uk_ma_pgcache59_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache59_fair_stats_t *st) {
  if (!w || !per_file_cap || !out || !out_n || !st) return -1;
  uk_ma_pgcache58_t *c = &w->w;
  uk_ma_pgcache53_t *cc = &c->w.w.w;
  /* pass 1: distinct files + totals via hash */
  c->fair_gen++;
  size_t nfiles = 0;
  for (size_t pos = 0; pos < cc->wb_count; pos++) {
    c->fair_steps++;
    uint32_t fid = (uint32_t)(cc->wb[(cc->wb_head + pos) %
                                     cc->wb_cap]
                                  .key >>
                              32);
    int is_new = 0;
    size_t idx = uk_ma_pgcache58_fair_slot(c, fid, nfiles,
                                          &is_new);
    if (is_new) {
      c->fair_files[nfiles] = fid;
      c->fair_totals[nfiles] = 0;
      nfiles++;
    }
    c->fair_totals[idx]++;
  }
  /* sort distinct ascending, totals follow: 4-pass LSD
   * radix, even pass count ends back in fair arrays */
  if (nfiles > 1) {
    for (unsigned pass = 0; pass < 4; pass++) {
      size_t count[256];
      for (size_t i = 0; i < 256; i++) count[i] = 0;
      uint32_t *src_f = pass % 2 ? w->radix_files
                                 : c->fair_files;
      size_t *src_t = pass % 2 ? w->radix_totals
                               : c->fair_totals;
      uint32_t *dst_f = pass % 2 ? c->fair_files
                                 : w->radix_files;
      size_t *dst_t = pass % 2 ? c->fair_totals
                               : w->radix_totals;
      for (size_t i = 0; i < nfiles; i++)
        count[(src_f[i] >> (8 * pass)) & 255]++;
      size_t off = 0;
      for (size_t i = 0; i < 256; i++) {
        size_t n = count[i];
        count[i] = off;
        off += n;
      }
      for (size_t i = 0; i < nfiles; i++) {
        size_t at = count[(src_f[i] >> (8 * pass)) & 255]++;
        dst_f[at] = src_f[i];
        dst_t[at] = src_t[i];
      }
      w->radix_passes++;
      w->radix_steps += nfiles + 256;
      c->fair_steps += nfiles + 256;
    }
  }
  /* rehash fid -> sorted index, prefix offsets */
  c->fair_gen++;
  size_t off = 0;
  for (size_t i = 0; i < nfiles; i++) {
    int is_new = 0;
    uk_ma_pgcache58_fair_slot(c, c->fair_files[i], i, &is_new);
    c->fair_offsets[i] = off;
    c->fair_next[i] = off;
    c->fair_counts[i] = 0;
    off += c->fair_totals[i];
  }
  /* pass 2: position lists per file (ring order kept) */
  for (size_t pos = 0; pos < cc->wb_count; pos++) {
    c->fair_steps++;
    uint32_t fid = (uint32_t)(cc->wb[(cc->wb_head + pos) %
                                     cc->wb_cap]
                                  .key >>
                              32);
    int is_new = 0;
    size_t idx = uk_ma_pgcache58_fair_slot(c, fid, 0, &is_new);
    c->fair_pos[c->fair_next[idx]++] = pos;
  }
  for (size_t i = 0; i < nfiles; i++)
    c->fair_next[i] = c->fair_offsets[i];
  size_t start = 0;
  if (c->have_cursor && nfiles) {
    while (start < nfiles && c->fair_files[start] <= c->cursor)
      start++;
    if (start == nfiles) start = 0;
  }
  size_t n = 0, rounds = 0, max_weight = 0;
  long last_served = -1;
  for (;;) {
    if (n >= c->w.w.batch_cap) break;
    size_t served = 0;
    for (size_t fi = 0; fi < nfiles; fi++) {
      if (n >= c->w.w.batch_cap) break;
      c->fair_steps++;
      size_t idx = (start + fi) % nfiles;
      uint32_t fid = c->fair_files[idx];
      unsigned weight = uk_ma_pgcache58_weight_of(c, fid);
      if (weight > max_weight) max_weight = weight;
      size_t take = 0;
      while (take < weight &&
             c->fair_counts[idx] < per_file_cap &&
             c->fair_counts[idx] < c->fair_totals[idx] &&
             n < c->w.w.batch_cap) {
        size_t pos = c->fair_pos[c->fair_next[idx]++];
        uk_ma_pgcache53_wb_t e =
            cc->wb[(cc->wb_head + pos) % cc->wb_cap];
        c->w.w.batch[n].key = e.key;
        c->w.w.batch[n].val = e.val;
        c->w.w.batch[n].seq = pos;
        n++;
        take++;
        served++;
        last_served = (long)fid;
        c->fair_counts[idx]++;
        c->fair_steps++;
      }
    }
    if (!served) break;
    rounds++;
  }
  if (out_cap < n) return -1;
  size_t deferred_quota = 0, deferred_cap = 0, files = 0;
  for (size_t i = 0; i < nfiles; i++) {
    size_t deferred = c->fair_totals[i] - c->fair_counts[i];
    if (c->fair_counts[i]) files++;
    if (c->fair_counts[i] >= per_file_cap)
      deferred_quota += deferred;
    else
      deferred_cap += deferred;
  }
  for (size_t i = 0; i < n; i++)
    c->fair_taken[c->w.w.batch[i].seq] = 1;
  size_t keep = 0;
  for (size_t pos = 0; pos < cc->wb_count; pos++) {
    c->fair_steps++;
    if (!c->fair_taken[pos])
      cc->wb[keep++] = cc->wb[(cc->wb_head + pos) % cc->wb_cap];
  }
  for (size_t i = 0; i < n; i++)
    c->fair_taken[c->w.w.batch[i].seq] = 0;
  cc->wb_head = 0;
  cc->wb_count = keep;
  cc->wb_drained += n;
  uk_ma_pgcache54_sort(c->w.w.batch, n);
  uk_ma_pgcache54_batch_stats_t bst;
  *out_n = uk_ma_pgcache54_emit(c->w.w.batch, n, out, &bst);
  st->in = bst.in;
  st->out = bst.out;
  st->coalesced = bst.coalesced;
  st->runs = bst.runs;
  st->max_run = bst.max_run;
  st->seek_saved = bst.seek_saved;
  st->files = files;
  st->deferred_quota = deferred_quota;
  st->deferred_cap = deferred_cap;
  st->rounds = rounds;
  st->max_weight = max_weight;
  if (last_served >= 0) {
    c->cursor = (uint32_t)last_served;
    c->have_cursor = 1;
    c->cursor_advances++;
  }
  st->cursor = c->have_cursor ? (long)c->cursor : -1;
  c->fair_batches++;
  c->fair_in += st->in;
  c->fair_out += st->out;
  c->fair_coalesced += st->coalesced;
  c->fair_runs += st->runs;
  c->fair_deferred += deferred_quota + deferred_cap;
  c->fair_rounds += rounds;
  /* graded adaptive weights (see header); empty batch
   * adapts nothing */
  if (n) {
    for (size_t i = 0; i < nfiles; i++) {
      size_t deferred = c->fair_totals[i] - c->fair_counts[i];
      uk_ma_pgcache58_weight_t *s =
          uk_ma_pgcache58_weight_slot(c, c->fair_files[i],
                                      deferred > 0);
      if (!s) {
        if (deferred > 0) c->adapt_skipped++;
        continue;
      }
      if (deferred > 0) {
        unsigned step = deferred >= 16 ? 4
                        : deferred >= 4 ? 2 : 1;
        if (step == 4) w->adapt_tier4++;
        else if (step == 2) w->adapt_tier2++;
        unsigned room = 16 - s->cur;
        unsigned up = step < room ? step : room;
        s->cur = (uint8_t)(s->cur + up);
        c->adapt_ups += up;
      } else if (c->fair_counts[i] && s->cur > s->base) {
        unsigned step = s->cur - s->base >= 4 ? 2 : 1;
        s->cur = (uint8_t)(s->cur - step);
        c->adapt_downs += step;
      }
    }
  }
  return 0;
}
typedef struct {
  uk_ma_pgcache58_report_t inner;
  uint64_t access_batches, access_direct_keys;
  uint64_t access_fallbacks;
  uint64_t radix_passes, radix_steps;
  uint64_t adapt_tier2, adapt_tier4;
  uint64_t file_tombstones;
} uk_ma_pgcache59_report_t;
static inline void uk_ma_pgcache59_report(
    const uk_ma_pgcache59_t *w, uk_ma_pgcache59_report_t *rep) {
  uk_ma_pgcache58_report(&w->w, &rep->inner);
  rep->access_batches = w->access_batches;
  rep->access_direct_keys = w->access_direct_keys;
  rep->access_fallbacks = w->access_fallbacks;
  rep->radix_passes = w->radix_passes;
  rep->radix_steps = w->radix_steps;
  rep->adapt_tier2 = w->adapt_tier2;
  rep->adapt_tier4 = w->adapt_tier4;
  rep->file_tombstones = w->file_tombstones;
}

/* ---- phase60: access per-key identity validation,
 * radix position table, quota-normalized weight tiers ----
 * Candidate 2 continued from phase59 (load still not a
 * sustained dedicated low window, so no Barrett/Montgomery
 * throughput verdict). uk_ma_pgcache60_* wraps phase59:
 * - access() direct batch no longer trusts index add/remove
 *   counts alone. Before the phase55 access, every
 *   candidate key's mirror membership is checked against
 *   its actual dirty|prefetched union membership, and the
 *   global mirror identities live_keys == index_len and
 *   live_files == file_used are checked in O(1); after a
 *   direct batch every candidate's mirror membership is
 *   re-checked against its post-access union membership.
 *   Any identity mismatch (a stale mirror entry, e.g. a
 *   same-count different-key side effect the count delta
 *   cannot distinguish) forces the counted fallback diff
 *   reconcile, which repairs the mirror. Checks and
 *   mismatches are counted; scanned still does not move
 *   on the direct path.
 * - The weighted fair batch builds its per-file position
 *   table by a stable 4-pass LSD radix sort of (file_id,
 *   ring position) pairs (caller scratch, passes/steps
 *   counted) instead of a hash lookup per writeback entry.
 *   Stability keeps ring order inside each file segment,
 *   and the sorted distinct order makes the segments line
 *   up with the counting-sort offsets, so the fid->index
 *   rehash pass is gone. Single-file batches skip the
 *   radix (positions are already one segment).
 * - Weight adaptation tiers are normalized by per_file_cap:
 *   deferred < per_file_cap gains +1,
 *   per_file_cap <= deferred < 4*per_file_cap gains +2,
 *   deferred >= 4*per_file_cap gains +4 (cap 16; at
 *   per_file_cap == 4 this reproduces phase59's absolute
 *   1..3/4..15/>=16 tiers exactly). Fully served decay is
 *   phase59's. Refused/empty batches adapt nothing; the
 *   distinct and position radix passes run (and count)
 *   before a refusal is detected, as in phase59.
 * Model-layer algorithm core, single threaded; not wired
 * into page cache/mmap/guest hot paths. Clean-room. */
typedef struct {
  uk_ma_pgcache59_t w;
  uint32_t *pos_fids;
  uint32_t *pos_fids_tmp;
  size_t *pos_idx_tmp;
  size_t pos_cap;
  uint64_t identity_checks, identity_mismatches;
  uint64_t pos_radix_passes, pos_radix_steps;
} uk_ma_pgcache60_t;
typedef uk_ma_pgcache59_fair_stats_t uk_ma_pgcache60_fair_stats_t;
static inline int uk_ma_pgcache60_open(
    uint8_t *scratch, size_t scratch_len, const size_t hist[5],
    unsigned spare_pct, uk_ma_artc_node_t *uni_nodes,
    size_t uni_cap, uk_ma_pgcache52_entry_t *entries,
    size_t entry_cap, size_t capacity,
    uk_ma_pgcache53_slot_t *slots, size_t slot_cap,
    uk_ma_pgcache53_wb_t *wb, size_t wb_cap,
    size_t ra_min, size_t ra_max, size_t ra_init,
    uk_ma_pgcache54_batch_t *batch, size_t batch_cap,
    uint64_t *index, size_t index_cap,
    uk_ma_pgcache55_file_t *files, size_t UK_NFILE,
    uk_ma_pgcache58_file_hash_t *file_hash, size_t file_hash_cap,
    uk_ma_pgcache58_key_hash_t *key_hash, size_t key_hash_cap,
    uint32_t *fair_files, size_t *fair_counts,
    size_t *fair_totals, size_t *fair_offsets,
    size_t *fair_next, size_t *fair_pos, uint8_t *fair_taken,
    size_t fair_cap,
    uk_ma_pgcache58_fair_hash_t *fair_hash, size_t fair_hash_cap,
    uk_ma_pgcache58_weight_t *weights, size_t weight_cap,
    uint32_t *radix_files, size_t *radix_totals, size_t radix_cap,
    uint64_t *cand_keys, uint8_t *cand_was, size_t cand_cap,
    uint32_t *file_snap, size_t file_snap_cap,
    uint32_t *pos_fids, uint32_t *pos_fids_tmp,
    size_t *pos_idx_tmp, size_t pos_cap,
    uk_ma_pgcache60_t *w) {
  if (!w || !pos_fids || !pos_fids_tmp || !pos_idx_tmp)
    return -1;
  if (pos_cap < fair_cap) return -1;
  if (uk_ma_pgcache59_open(scratch, scratch_len, hist, spare_pct,
                           uni_nodes, uni_cap, entries, entry_cap,
                           capacity, slots, slot_cap, wb, wb_cap,
                           ra_min, ra_max, ra_init, batch,
                           batch_cap, index, index_cap, files,
                           UK_NFILE, file_hash, file_hash_cap,
                           key_hash, key_hash_cap, fair_files,
                           fair_counts, fair_totals, fair_offsets,
                           fair_next, fair_pos, fair_taken,
                           fair_cap, fair_hash, fair_hash_cap,
                           weights, weight_cap, radix_files,
                           radix_totals, radix_cap, cand_keys,
                           cand_was, cand_cap, file_snap,
                           file_snap_cap, &w->w))
    return -1;
  w->pos_fids = pos_fids;
  w->pos_fids_tmp = pos_fids_tmp;
  w->pos_idx_tmp = pos_idx_tmp;
  w->pos_cap = pos_cap;
  w->identity_checks = w->identity_mismatches = 0;
  w->pos_radix_passes = w->pos_radix_steps = 0;
  return 0;
}
static inline int uk_ma_pgcache60_insert(
    uk_ma_pgcache60_t *w, uint64_t key, uint64_t val,
    int dirty) {
  if (!w) return -1;
  return uk_ma_pgcache59_insert(&w->w, key, val, dirty);
}
static inline int uk_ma_pgcache60_mark_dirty(
    uk_ma_pgcache60_t *w, uint64_t key, uint64_t val) {
  if (!w) return -1;
  return uk_ma_pgcache59_mark_dirty(&w->w, key, val);
}
static inline int uk_ma_pgcache60_flush(
    uk_ma_pgcache60_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache59_flush(&w->w, key);
}
static inline int uk_ma_pgcache60_erase(
    uk_ma_pgcache60_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache59_erase(&w->w, key);
}
static inline int uk_ma_pgcache60_find(
    uk_ma_pgcache60_t *w, uint64_t key, uint64_t *val) {
  if (!w) return -1;
  return uk_ma_pgcache59_find(&w->w, key, val);
}
static inline int uk_ma_pgcache60_flush_all(
    uk_ma_pgcache60_t *w, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache59_flush_all(&w->w, out_n);
}
static inline int uk_ma_pgcache60_wb_drain(
    uk_ma_pgcache60_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache59_wb_drain(&w->w, out, out_cap, out_n);
}
static inline int uk_ma_pgcache60_pin(
    uk_ma_pgcache60_t *w, uint64_t key, int pinned) {
  if (!w) return -1;
  return uk_ma_pgcache59_pin(&w->w, key, pinned);
}
static inline int uk_ma_pgcache60_evict_prefix(
    uk_ma_pgcache60_t *w, uint32_t file_id, size_t max_evict,
    uint64_t *out_keys, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache59_evict_prefix(&w->w, file_id,
                                      max_evict, out_keys,
                                      out_n);
}
static inline int uk_ma_pgcache60_set_capacity(
    uk_ma_pgcache60_t *w, size_t capacity) {
  if (!w) return -1;
  return uk_ma_pgcache59_set_capacity(&w->w, capacity);
}
static inline int uk_ma_pgcache60_wb_batch(
    uk_ma_pgcache60_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache59_wb_batch(&w->w, out, out_cap, out_n, st);
}
static inline int uk_ma_pgcache60_wb_batch_quota(
    uk_ma_pgcache60_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache55_quota_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache59_wb_batch_quota(&w->w, per_file_cap, out,
                                        out_cap, out_n, st);
}
static inline int uk_ma_pgcache60_flush_sorted(
    uk_ma_pgcache60_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache59_flush_sorted(&w->w, out, out_cap,
                                      out_n, st);
}
static inline int uk_ma_pgcache60_set_weight(
    uk_ma_pgcache60_t *w, uint32_t file_id, unsigned weight) {
  if (!w) return -1;
  return uk_ma_pgcache59_set_weight(&w->w, file_id, weight);
}
static inline unsigned uk_ma_pgcache60_weight_of(
    const uk_ma_pgcache60_t *w, uint32_t file_id) {
  return uk_ma_pgcache59_weight_of(&w->w, file_id);
}
static inline long uk_ma_pgcache60_file_window(
    uk_ma_pgcache60_t *w, uint32_t file_id) {
  if (!w) return -1;
  return uk_ma_pgcache59_file_window(&w->w, file_id);
}
static inline int uk_ma_pgcache60_indexed(
    uk_ma_pgcache60_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache59_indexed(&w->w, key);
}
/* Actual dirty|prefetched union membership of a key,
 * from its side slot (not the mirror). */
static inline int uk_ma_pgcache60_union_has(
    uk_ma_pgcache58_t *c, uint64_t key) {
  long s = uk_ma_pgcache53_slot(&c->w.w.w, key);
  return s >= 0 && (c->w.w.w.slots[s].dirty ||
                    c->w.w.w.slots[s].prefetched);
}
/* Access with per-key identity validation (see header).
 * rc and outputs are phase55 access's. */
static inline int uk_ma_pgcache60_access(
    uk_ma_pgcache60_t *w, uint32_t file_id, uint32_t page,
    uint64_t val_if_miss, uint64_t *val_out,
    uint64_t *ra_keys, size_t ra_cap, size_t *ra_n,
    size_t *ra_cur_out) {
  if (!w) return -1;
  uk_ma_pgcache59_t *w59 = &w->w;
  uk_ma_pgcache58_t *c = &w59->w;
  size_t ncand = 0;
  w59->cand_keys[ncand++] = uk_ma_pgcache51_key(file_id, page);
  for (size_t i = 0; i < c->w.UK_NFILE; i++) {
    if (!c->w.files[i].valid ||
        c->w.files[i].file_id != file_id)
      continue;
    if (c->w.files[i].have_last &&
        page == c->w.files[i].last_page + 1) {
      size_t ra = c->w.files[i].ra_cur;
      if (ra > w59->cand_cap - 1) ra = w59->cand_cap - 1;
      for (size_t d = 1; d <= ra; d++)
        w59->cand_keys[ncand++] =
            uk_ma_pgcache51_key(file_id, page + (uint32_t)d);
    }
    break;
  }
  /* identity pre-check: mirror vs actual union per
   * candidate, plus the global live/index identities */
  int identity_ok = 1;
  for (size_t i = 0; i < ncand; i++) {
    int mirror =
        uk_ma_pgcache58_mirror_has(c, w59->cand_keys[i]);
    int actual =
        uk_ma_pgcache60_union_has(c, w59->cand_keys[i]);
    w->identity_checks++;
    if (mirror != actual) identity_ok = 0;
    w59->cand_was[i] = (uint8_t)mirror;
  }
  if (c->live_keys != c->w.index_len) identity_ok = 0;
  if (c->live_files != c->w.file_used) identity_ok = 0;
  size_t snap_n = 0;
  for (size_t i = 0; i < c->w.UK_NFILE; i++)
    if (c->w.files[i].valid)
      w59->file_snap[snap_n++] = c->w.files[i].file_id;
  uint64_t a0 = c->w.index_adds, r0 = c->w.index_removes;
  int rc = uk_ma_pgcache55_access(&c->w, file_id, page,
                                  val_if_miss, val_out, ra_keys,
                                  ra_cap, ra_n, ra_cur_out);
  w59->access_batches++;
  uint64_t want_add = 0, want_del = 0;
  for (size_t i = 0; i < ncand; i++) {
    int now = uk_ma_pgcache60_union_has(c, w59->cand_keys[i]);
    if (now && !w59->cand_was[i]) want_add++;
    if (w59->cand_was[i] && !now) want_del++;
    w59->cand_was[i] = (uint8_t)(now ? 2 : 0) |
                       (uint8_t)(w59->cand_was[i] ? 1 : 0);
  }
  if (identity_ok &&
      c->w.index_adds - a0 == want_add &&
      c->w.index_removes - r0 == want_del) {
    uint64_t direct_keys = 0;
    for (size_t i = 0; i < ncand; i++) {
      if (w59->cand_was[i] == 2) {
        uk_ma_pgcache58_mirror_put(c, w59->cand_keys[i]);
        direct_keys++;
      } else if (w59->cand_was[i] == 1) {
        uk_ma_pgcache59_mirror_del(c, w59->cand_keys[i]);
        direct_keys++;
      }
    }
    if (c->tombstones > c->key_hash_cap / 4)
      uk_ma_pgcache58_key_compact(c);
    /* identity post-check per candidate */
    for (size_t i = 0; i < ncand; i++) {
      int mirror =
          uk_ma_pgcache58_mirror_has(c, w59->cand_keys[i]);
      int now = (w59->cand_was[i] & 2) != 0;
      w->identity_checks++;
      if (mirror != now) identity_ok = 0;
    }
    if (identity_ok) {
      c->direct_ops++;
      w59->access_direct_keys += direct_keys;
      if (rc >= 0)
        uk_ma_pgcache59_file_mirror(w59, file_id, snap_n);
      return rc;
    }
  }
  if (!identity_ok) w->identity_mismatches++;
  c->fallback_ops++;
  w59->access_fallbacks++;
  uint64_t rec0 = c->reconciles;
  uk_ma_pgcache58_reconcile(c);
  uk_ma_pgcache59_resync_tombs(w59, rec0);
  return rc;
}
/* Weighted fair quota batch, radix distinct + position
 * tables, quota-normalized graded weights (see header).
 * Selection, cursor and refusal semantics are phase59's:
 * rc 0, -1 bad/refused with nothing drained, cursor
 * unchanged, no adaptation. */
static inline int uk_ma_pgcache60_wb_batch_wfair(
    uk_ma_pgcache60_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache60_fair_stats_t *st) {
  if (!w || !per_file_cap || !out || !out_n || !st) return -1;
  uk_ma_pgcache59_t *w59 = &w->w;
  uk_ma_pgcache58_t *c = &w59->w;
  uk_ma_pgcache53_t *cc = &c->w.w.w;
  /* pass 1: distinct files + totals via hash */
  c->fair_gen++;
  size_t nfiles = 0;
  for (size_t pos = 0; pos < cc->wb_count; pos++) {
    c->fair_steps++;
    uint32_t fid = (uint32_t)(cc->wb[(cc->wb_head + pos) %
                                     cc->wb_cap]
                                  .key >>
                              32);
    int is_new = 0;
    size_t idx = uk_ma_pgcache58_fair_slot(c, fid, nfiles,
                                          &is_new);
    if (is_new) {
      c->fair_files[nfiles] = fid;
      c->fair_totals[nfiles] = 0;
      nfiles++;
    }
    c->fair_totals[idx]++;
  }
  /* sort distinct ascending, totals follow: 4-pass LSD
   * radix, even pass count ends back in fair arrays */
  if (nfiles > 1) {
    for (unsigned pass = 0; pass < 4; pass++) {
      size_t count[256];
      for (size_t i = 0; i < 256; i++) count[i] = 0;
      uint32_t *src_f = pass % 2 ? w59->radix_files
                                 : c->fair_files;
      size_t *src_t = pass % 2 ? w59->radix_totals
                               : c->fair_totals;
      uint32_t *dst_f = pass % 2 ? c->fair_files
                                 : w59->radix_files;
      size_t *dst_t = pass % 2 ? c->fair_totals
                               : w59->radix_totals;
      for (size_t i = 0; i < nfiles; i++)
        count[(src_f[i] >> (8 * pass)) & 255]++;
      size_t off = 0;
      for (size_t i = 0; i < 256; i++) {
        size_t n = count[i];
        count[i] = off;
        off += n;
      }
      for (size_t i = 0; i < nfiles; i++) {
        size_t at = count[(src_f[i] >> (8 * pass)) & 255]++;
        dst_f[at] = src_f[i];
        dst_t[at] = src_t[i];
      }
      w59->radix_passes++;
      w59->radix_steps += nfiles + 256;
      c->fair_steps += nfiles + 256;
    }
  }
  /* prefix offsets over the sorted distinct files */
  size_t off = 0;
  for (size_t i = 0; i < nfiles; i++) {
    c->fair_offsets[i] = off;
    c->fair_next[i] = off;
    c->fair_counts[i] = 0;
    off += c->fair_totals[i];
  }
  /* position table: stable radix sort of (fid, ring pos)
   * pairs; segments line up with the offsets above and
   * ring order is kept inside each file */
  if (nfiles > 1) {
    for (size_t pos = 0; pos < cc->wb_count; pos++) {
      c->fair_steps++;
      w->pos_fids[pos] =
          (uint32_t)(cc->wb[(cc->wb_head + pos) % cc->wb_cap]
                         .key >>
                     32);
      c->fair_pos[pos] = pos;
    }
    for (unsigned pass = 0; pass < 4; pass++) {
      size_t count[256];
      for (size_t i = 0; i < 256; i++) count[i] = 0;
      uint32_t *src_f = pass % 2 ? w->pos_fids_tmp
                                 : w->pos_fids;
      size_t *src_p = pass % 2 ? w->pos_idx_tmp
                               : c->fair_pos;
      uint32_t *dst_f = pass % 2 ? w->pos_fids
                                 : w->pos_fids_tmp;
      size_t *dst_p = pass % 2 ? c->fair_pos
                               : w->pos_idx_tmp;
      for (size_t i = 0; i < cc->wb_count; i++)
        count[(src_f[i] >> (8 * pass)) & 255]++;
      size_t o2 = 0;
      for (size_t i = 0; i < 256; i++) {
        size_t n = count[i];
        count[i] = o2;
        o2 += n;
      }
      for (size_t i = 0; i < cc->wb_count; i++) {
        size_t at = count[(src_f[i] >> (8 * pass)) & 255]++;
        dst_f[at] = src_f[i];
        dst_p[at] = src_p[i];
      }
      w->pos_radix_passes++;
      w->pos_radix_steps += cc->wb_count + 256;
      c->fair_steps += cc->wb_count + 256;
    }
  } else {
    for (size_t pos = 0; pos < cc->wb_count; pos++) {
      c->fair_steps++;
      c->fair_pos[pos] = pos;
    }
  }
  size_t start = 0;
  if (c->have_cursor && nfiles) {
    while (start < nfiles && c->fair_files[start] <= c->cursor)
      start++;
    if (start == nfiles) start = 0;
  }
  size_t n = 0, rounds = 0, max_weight = 0;
  long last_served = -1;
  for (;;) {
    if (n >= c->w.w.batch_cap) break;
    size_t served = 0;
    for (size_t fi = 0; fi < nfiles; fi++) {
      if (n >= c->w.w.batch_cap) break;
      c->fair_steps++;
      size_t idx = (start + fi) % nfiles;
      uint32_t fid = c->fair_files[idx];
      unsigned weight = uk_ma_pgcache58_weight_of(c, fid);
      if (weight > max_weight) max_weight = weight;
      size_t take = 0;
      while (take < weight &&
             c->fair_counts[idx] < per_file_cap &&
             c->fair_counts[idx] < c->fair_totals[idx] &&
             n < c->w.w.batch_cap) {
        size_t pos = c->fair_pos[c->fair_next[idx]++];
        uk_ma_pgcache53_wb_t e =
            cc->wb[(cc->wb_head + pos) % cc->wb_cap];
        c->w.w.batch[n].key = e.key;
        c->w.w.batch[n].val = e.val;
        c->w.w.batch[n].seq = pos;
        n++;
        take++;
        served++;
        last_served = (long)fid;
        c->fair_counts[idx]++;
        c->fair_steps++;
      }
    }
    if (!served) break;
    rounds++;
  }
  if (out_cap < n) return -1;
  size_t deferred_quota = 0, deferred_cap = 0, files = 0;
  for (size_t i = 0; i < nfiles; i++) {
    size_t deferred = c->fair_totals[i] - c->fair_counts[i];
    if (c->fair_counts[i]) files++;
    if (c->fair_counts[i] >= per_file_cap)
      deferred_quota += deferred;
    else
      deferred_cap += deferred;
  }
  for (size_t i = 0; i < n; i++)
    c->fair_taken[c->w.w.batch[i].seq] = 1;
  size_t keep = 0;
  for (size_t pos = 0; pos < cc->wb_count; pos++) {
    c->fair_steps++;
    if (!c->fair_taken[pos])
      cc->wb[keep++] = cc->wb[(cc->wb_head + pos) % cc->wb_cap];
  }
  for (size_t i = 0; i < n; i++)
    c->fair_taken[c->w.w.batch[i].seq] = 0;
  cc->wb_head = 0;
  cc->wb_count = keep;
  cc->wb_drained += n;
  uk_ma_pgcache54_sort(c->w.w.batch, n);
  uk_ma_pgcache54_batch_stats_t bst;
  *out_n = uk_ma_pgcache54_emit(c->w.w.batch, n, out, &bst);
  st->in = bst.in;
  st->out = bst.out;
  st->coalesced = bst.coalesced;
  st->runs = bst.runs;
  st->max_run = bst.max_run;
  st->seek_saved = bst.seek_saved;
  st->files = files;
  st->deferred_quota = deferred_quota;
  st->deferred_cap = deferred_cap;
  st->rounds = rounds;
  st->max_weight = max_weight;
  if (last_served >= 0) {
    c->cursor = (uint32_t)last_served;
    c->have_cursor = 1;
    c->cursor_advances++;
  }
  st->cursor = c->have_cursor ? (long)c->cursor : -1;
  c->fair_batches++;
  c->fair_in += st->in;
  c->fair_out += st->out;
  c->fair_coalesced += st->coalesced;
  c->fair_runs += st->runs;
  c->fair_deferred += deferred_quota + deferred_cap;
  c->fair_rounds += rounds;
  /* quota-normalized graded adaptive weights (see
   * header); empty batch adapts nothing */
  if (n) {
    for (size_t i = 0; i < nfiles; i++) {
      size_t deferred = c->fair_totals[i] - c->fair_counts[i];
      uk_ma_pgcache58_weight_t *s =
          uk_ma_pgcache58_weight_slot(c, c->fair_files[i],
                                      deferred > 0);
      if (!s) {
        if (deferred > 0) c->adapt_skipped++;
        continue;
      }
      if (deferred > 0) {
        size_t ratio = deferred / per_file_cap;
        unsigned step = ratio >= 4 ? 4 : ratio >= 1 ? 2 : 1;
        if (step == 4) w59->adapt_tier4++;
        else if (step == 2) w59->adapt_tier2++;
        unsigned room = 16 - s->cur;
        unsigned up = step < room ? step : room;
        s->cur = (uint8_t)(s->cur + up);
        c->adapt_ups += up;
      } else if (c->fair_counts[i] && s->cur > s->base) {
        unsigned step = s->cur - s->base >= 4 ? 2 : 1;
        s->cur = (uint8_t)(s->cur - step);
        c->adapt_downs += step;
      }
    }
  }
  return 0;
}
typedef struct {
  uk_ma_pgcache59_report_t inner;
  uint64_t identity_checks, identity_mismatches;
  uint64_t pos_radix_passes, pos_radix_steps;
} uk_ma_pgcache60_report_t;
static inline void uk_ma_pgcache60_report(
    const uk_ma_pgcache60_t *w, uk_ma_pgcache60_report_t *rep) {
  uk_ma_pgcache59_report(&w->w, &rep->inner);
  rep->identity_checks = w->identity_checks;
  rep->identity_mismatches = w->identity_mismatches;
  rep->pos_radix_passes = w->pos_radix_passes;
  rep->pos_radix_steps = w->pos_radix_steps;
}

/* ---- phase61: merged distinct+position radix,
 * quota-normalized weight decay ----
 * Candidate 2 continued from phase60 (load still not a
 * sustained dedicated low window, so no Barrett/Montgomery
 * throughput verdict). uk_ma_pgcache61_* wraps phase60:
 * - The weighted fair batch collects (file_id, ring
 *   position) pairs in one scan. For a multi-file ring,
 *   one stable 4-pass LSD radix sort of the pairs derives
 *   everything from the sorted runs: distinct files
 *   ascending, their totals and prefix offsets, and the
 *   position table (ring order kept inside each file by
 *   stability). The phase60 pass-1 hash distinct
 *   collection and the separate distinct radix sort are
 *   gone; the fair hash is no longer probed by this batch
 *   (its scratch is still required by the inner open).
 *   Empty and single-file rings skip the radix entirely
 *   (positions are already the identity segment), counted
 *   in merged_skips. Merged passes/steps are counted and
 *   run before a refusal is detected, as in phase60; the
 *   inner distinct/position radix counters stay zero on
 *   this path. Selection, cursor and refusal semantics
 *   are phase60's.
 * - Weight decay is normalized by quota service: a fully
 *   served file decays by 2 only when its excess over
 *   base is >= 4 and it was served a full per_file_cap
 *   quota this batch, else by 1 (decay_fast counts the
 *   by-2 events). A file served only part of a large
 *   quota no longer sheds its adapted weight at the
 *   full-quota rate. Deferred gains are phase60's
 *   quota-normalized tiers. Refused/empty batches adapt
 *   nothing.
 * - identity mismatch reachability was re-evaluated: all
 *   delegated ops maintain the mirror directly or by
 *   counted reconcile, and access falls back on any
 *   candidate-external side effect, so no public-API
 *   sequence was found that leaves a stale mirror for the
 *   phase60 identity check to catch; it remains a
 *   defensive face, not a claimed repair.
 * Model-layer algorithm core, single threaded; not wired
 * into page cache/mmap/guest hot paths. Clean-room. */
typedef struct {
  uk_ma_pgcache60_t w;
  uint64_t merged_radix_passes, merged_radix_steps;
  uint64_t merged_skips, decay_fast;
} uk_ma_pgcache61_t;
typedef uk_ma_pgcache60_fair_stats_t uk_ma_pgcache61_fair_stats_t;
static inline int uk_ma_pgcache61_open(
    uint8_t *scratch, size_t scratch_len, const size_t hist[5],
    unsigned spare_pct, uk_ma_artc_node_t *uni_nodes,
    size_t uni_cap, uk_ma_pgcache52_entry_t *entries,
    size_t entry_cap, size_t capacity,
    uk_ma_pgcache53_slot_t *slots, size_t slot_cap,
    uk_ma_pgcache53_wb_t *wb, size_t wb_cap,
    size_t ra_min, size_t ra_max, size_t ra_init,
    uk_ma_pgcache54_batch_t *batch, size_t batch_cap,
    uint64_t *index, size_t index_cap,
    uk_ma_pgcache55_file_t *files, size_t UK_NFILE,
    uk_ma_pgcache58_file_hash_t *file_hash, size_t file_hash_cap,
    uk_ma_pgcache58_key_hash_t *key_hash, size_t key_hash_cap,
    uint32_t *fair_files, size_t *fair_counts,
    size_t *fair_totals, size_t *fair_offsets,
    size_t *fair_next, size_t *fair_pos, uint8_t *fair_taken,
    size_t fair_cap,
    uk_ma_pgcache58_fair_hash_t *fair_hash, size_t fair_hash_cap,
    uk_ma_pgcache58_weight_t *weights, size_t weight_cap,
    uint32_t *radix_files, size_t *radix_totals, size_t radix_cap,
    uint64_t *cand_keys, uint8_t *cand_was, size_t cand_cap,
    uint32_t *file_snap, size_t file_snap_cap,
    uint32_t *pos_fids, uint32_t *pos_fids_tmp,
    size_t *pos_idx_tmp, size_t pos_cap,
    uk_ma_pgcache61_t *w) {
  if (!w) return -1;
  if (uk_ma_pgcache60_open(scratch, scratch_len, hist, spare_pct,
                           uni_nodes, uni_cap, entries, entry_cap,
                           capacity, slots, slot_cap, wb, wb_cap,
                           ra_min, ra_max, ra_init, batch,
                           batch_cap, index, index_cap, files,
                           UK_NFILE, file_hash, file_hash_cap,
                           key_hash, key_hash_cap, fair_files,
                           fair_counts, fair_totals, fair_offsets,
                           fair_next, fair_pos, fair_taken,
                           fair_cap, fair_hash, fair_hash_cap,
                           weights, weight_cap, radix_files,
                           radix_totals, radix_cap, cand_keys,
                           cand_was, cand_cap, file_snap,
                           file_snap_cap, pos_fids, pos_fids_tmp,
                           pos_idx_tmp, pos_cap, &w->w))
    return -1;
  w->merged_radix_passes = w->merged_radix_steps = 0;
  w->merged_skips = w->decay_fast = 0;
  return 0;
}
static inline int uk_ma_pgcache61_insert(
    uk_ma_pgcache61_t *w, uint64_t key, uint64_t val,
    int dirty) {
  if (!w) return -1;
  return uk_ma_pgcache60_insert(&w->w, key, val, dirty);
}
static inline int uk_ma_pgcache61_mark_dirty(
    uk_ma_pgcache61_t *w, uint64_t key, uint64_t val) {
  if (!w) return -1;
  return uk_ma_pgcache60_mark_dirty(&w->w, key, val);
}
static inline int uk_ma_pgcache61_flush(
    uk_ma_pgcache61_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache60_flush(&w->w, key);
}
static inline int uk_ma_pgcache61_erase(
    uk_ma_pgcache61_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache60_erase(&w->w, key);
}
static inline int uk_ma_pgcache61_find(
    uk_ma_pgcache61_t *w, uint64_t key, uint64_t *val) {
  if (!w) return -1;
  return uk_ma_pgcache60_find(&w->w, key, val);
}
static inline int uk_ma_pgcache61_flush_all(
    uk_ma_pgcache61_t *w, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache60_flush_all(&w->w, out_n);
}
static inline int uk_ma_pgcache61_wb_drain(
    uk_ma_pgcache61_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache60_wb_drain(&w->w, out, out_cap, out_n);
}
static inline int uk_ma_pgcache61_pin(
    uk_ma_pgcache61_t *w, uint64_t key, int pinned) {
  if (!w) return -1;
  return uk_ma_pgcache60_pin(&w->w, key, pinned);
}
static inline int uk_ma_pgcache61_evict_prefix(
    uk_ma_pgcache61_t *w, uint32_t file_id, size_t max_evict,
    uint64_t *out_keys, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache60_evict_prefix(&w->w, file_id,
                                      max_evict, out_keys,
                                      out_n);
}
static inline int uk_ma_pgcache61_set_capacity(
    uk_ma_pgcache61_t *w, size_t capacity) {
  if (!w) return -1;
  return uk_ma_pgcache60_set_capacity(&w->w, capacity);
}
static inline int uk_ma_pgcache61_wb_batch(
    uk_ma_pgcache61_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache60_wb_batch(&w->w, out, out_cap, out_n, st);
}
static inline int uk_ma_pgcache61_wb_batch_quota(
    uk_ma_pgcache61_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache55_quota_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache60_wb_batch_quota(&w->w, per_file_cap, out,
                                        out_cap, out_n, st);
}
static inline int uk_ma_pgcache61_flush_sorted(
    uk_ma_pgcache61_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache60_flush_sorted(&w->w, out, out_cap,
                                      out_n, st);
}
static inline int uk_ma_pgcache61_set_weight(
    uk_ma_pgcache61_t *w, uint32_t file_id, unsigned weight) {
  if (!w) return -1;
  return uk_ma_pgcache60_set_weight(&w->w, file_id, weight);
}
static inline unsigned uk_ma_pgcache61_weight_of(
    const uk_ma_pgcache61_t *w, uint32_t file_id) {
  return uk_ma_pgcache60_weight_of(&w->w, file_id);
}
static inline long uk_ma_pgcache61_file_window(
    uk_ma_pgcache61_t *w, uint32_t file_id) {
  if (!w) return -1;
  return uk_ma_pgcache60_file_window(&w->w, file_id);
}
static inline int uk_ma_pgcache61_indexed(
    uk_ma_pgcache61_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache60_indexed(&w->w, key);
}
static inline int uk_ma_pgcache61_access(
    uk_ma_pgcache61_t *w, uint32_t file_id, uint32_t page,
    uint64_t val_if_miss, uint64_t *val_out,
    uint64_t *ra_keys, size_t ra_cap, size_t *ra_n,
    size_t *ra_cur_out) {
  if (!w) return -1;
  return uk_ma_pgcache60_access(&w->w, file_id, page,
                                val_if_miss, val_out, ra_keys,
                                ra_cap, ra_n, ra_cur_out);
}
/* Weighted fair quota batch, merged distinct+position
 * radix, quota-normalized graded weights and decay (see
 * header). Selection, cursor and refusal semantics are
 * phase60's: rc 0, -1 bad/refused with nothing drained,
 * cursor unchanged, no adaptation. */
static inline int uk_ma_pgcache61_wb_batch_wfair(
    uk_ma_pgcache61_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache61_fair_stats_t *st) {
  if (!w || !per_file_cap || !out || !out_n || !st) return -1;
  uk_ma_pgcache60_t *w60 = &w->w;
  uk_ma_pgcache59_t *w59 = &w60->w;
  uk_ma_pgcache58_t *c = &w59->w;
  uk_ma_pgcache53_t *cc = &c->w.w.w;
  /* one collect scan of (fid, ring pos) pairs; a second
   * distinct fid makes the ring multi-file */
  size_t nwb = cc->wb_count;
  int multi = 0;
  for (size_t pos = 0; pos < nwb; pos++) {
    c->fair_steps++;
    uint32_t fid =
        (uint32_t)(cc->wb[(cc->wb_head + pos) % cc->wb_cap]
                       .key >>
                   32);
    w60->pos_fids[pos] = fid;
    c->fair_pos[pos] = pos;
    if (pos && fid != w60->pos_fids[0]) multi = 1;
  }
  size_t nfiles = 0;
  if (multi) {
    /* one stable radix sort of the pairs; distinct,
     * totals and positions all derive from its runs */
    for (unsigned pass = 0; pass < 4; pass++) {
      size_t count[256];
      for (size_t i = 0; i < 256; i++) count[i] = 0;
      uint32_t *src_f = pass % 2 ? w60->pos_fids_tmp
                                 : w60->pos_fids;
      size_t *src_p = pass % 2 ? w60->pos_idx_tmp
                               : c->fair_pos;
      uint32_t *dst_f = pass % 2 ? w60->pos_fids
                                 : w60->pos_fids_tmp;
      size_t *dst_p = pass % 2 ? c->fair_pos
                               : w60->pos_idx_tmp;
      for (size_t i = 0; i < nwb; i++)
        count[(src_f[i] >> (8 * pass)) & 255]++;
      size_t o2 = 0;
      for (size_t i = 0; i < 256; i++) {
        size_t n = count[i];
        count[i] = o2;
        o2 += n;
      }
      for (size_t i = 0; i < nwb; i++) {
        size_t at = count[(src_f[i] >> (8 * pass)) & 255]++;
        dst_f[at] = src_f[i];
        dst_p[at] = src_p[i];
      }
      w->merged_radix_passes++;
      w->merged_radix_steps += nwb + 256;
      c->fair_steps += nwb + 256;
    }
    for (size_t pos = 0; pos < nwb; pos++) {
      c->fair_steps++;
      uint32_t fid = w60->pos_fids[pos];
      if (!pos || fid != c->fair_files[nfiles - 1]) {
        c->fair_files[nfiles] = fid;
        c->fair_totals[nfiles] = 1;
        nfiles++;
      } else {
        c->fair_totals[nfiles - 1]++;
      }
    }
  } else {
    w->merged_skips++;
    if (nwb) {
      c->fair_files[0] = w60->pos_fids[0];
      c->fair_totals[0] = nwb;
      nfiles = 1;
    }
  }
  /* prefix offsets over the distinct files */
  size_t off = 0;
  for (size_t i = 0; i < nfiles; i++) {
    c->fair_offsets[i] = off;
    c->fair_next[i] = off;
    c->fair_counts[i] = 0;
    off += c->fair_totals[i];
  }
  size_t start = 0;
  if (c->have_cursor && nfiles) {
    while (start < nfiles && c->fair_files[start] <= c->cursor)
      start++;
    if (start == nfiles) start = 0;
  }
  size_t n = 0, rounds = 0, max_weight = 0;
  long last_served = -1;
  for (;;) {
    if (n >= c->w.w.batch_cap) break;
    size_t served = 0;
    for (size_t fi = 0; fi < nfiles; fi++) {
      if (n >= c->w.w.batch_cap) break;
      c->fair_steps++;
      size_t idx = (start + fi) % nfiles;
      uint32_t fid = c->fair_files[idx];
      unsigned weight = uk_ma_pgcache58_weight_of(c, fid);
      if (weight > max_weight) max_weight = weight;
      size_t take = 0;
      while (take < weight &&
             c->fair_counts[idx] < per_file_cap &&
             c->fair_counts[idx] < c->fair_totals[idx] &&
             n < c->w.w.batch_cap) {
        size_t pos = c->fair_pos[c->fair_next[idx]++];
        uk_ma_pgcache53_wb_t e =
            cc->wb[(cc->wb_head + pos) % cc->wb_cap];
        c->w.w.batch[n].key = e.key;
        c->w.w.batch[n].val = e.val;
        c->w.w.batch[n].seq = pos;
        n++;
        take++;
        served++;
        last_served = (long)fid;
        c->fair_counts[idx]++;
        c->fair_steps++;
      }
    }
    if (!served) break;
    rounds++;
  }
  if (out_cap < n) return -1;
  size_t deferred_quota = 0, deferred_cap = 0, files = 0;
  for (size_t i = 0; i < nfiles; i++) {
    size_t deferred = c->fair_totals[i] - c->fair_counts[i];
    if (c->fair_counts[i]) files++;
    if (c->fair_counts[i] >= per_file_cap)
      deferred_quota += deferred;
    else
      deferred_cap += deferred;
  }
  for (size_t i = 0; i < n; i++)
    c->fair_taken[c->w.w.batch[i].seq] = 1;
  size_t keep = 0;
  for (size_t pos = 0; pos < cc->wb_count; pos++) {
    c->fair_steps++;
    if (!c->fair_taken[pos])
      cc->wb[keep++] = cc->wb[(cc->wb_head + pos) % cc->wb_cap];
  }
  for (size_t i = 0; i < n; i++)
    c->fair_taken[c->w.w.batch[i].seq] = 0;
  cc->wb_head = 0;
  cc->wb_count = keep;
  cc->wb_drained += n;
  uk_ma_pgcache54_sort(c->w.w.batch, n);
  uk_ma_pgcache54_batch_stats_t bst;
  *out_n = uk_ma_pgcache54_emit(c->w.w.batch, n, out, &bst);
  st->in = bst.in;
  st->out = bst.out;
  st->coalesced = bst.coalesced;
  st->runs = bst.runs;
  st->max_run = bst.max_run;
  st->seek_saved = bst.seek_saved;
  st->files = files;
  st->deferred_quota = deferred_quota;
  st->deferred_cap = deferred_cap;
  st->rounds = rounds;
  st->max_weight = max_weight;
  if (last_served >= 0) {
    c->cursor = (uint32_t)last_served;
    c->have_cursor = 1;
    c->cursor_advances++;
  }
  st->cursor = c->have_cursor ? (long)c->cursor : -1;
  c->fair_batches++;
  c->fair_in += st->in;
  c->fair_out += st->out;
  c->fair_coalesced += st->coalesced;
  c->fair_runs += st->runs;
  c->fair_deferred += deferred_quota + deferred_cap;
  c->fair_rounds += rounds;
  /* quota-normalized graded gains (phase60) and decay
   * (see header); empty batch adapts nothing */
  if (n) {
    for (size_t i = 0; i < nfiles; i++) {
      size_t deferred = c->fair_totals[i] - c->fair_counts[i];
      uk_ma_pgcache58_weight_t *s =
          uk_ma_pgcache58_weight_slot(c, c->fair_files[i],
                                      deferred > 0);
      if (!s) {
        if (deferred > 0) c->adapt_skipped++;
        continue;
      }
      if (deferred > 0) {
        size_t ratio = deferred / per_file_cap;
        unsigned step = ratio >= 4 ? 4 : ratio >= 1 ? 2 : 1;
        if (step == 4) w59->adapt_tier4++;
        else if (step == 2) w59->adapt_tier2++;
        unsigned room = 16 - s->cur;
        unsigned up = step < room ? step : room;
        s->cur = (uint8_t)(s->cur + up);
        c->adapt_ups += up;
      } else if (c->fair_counts[i] && s->cur > s->base) {
        unsigned step =
            (s->cur - s->base >= 4 &&
             c->fair_counts[i] >= per_file_cap)
                ? 2
                : 1;
        if (step == 2) w->decay_fast++;
        s->cur = (uint8_t)(s->cur - step);
        c->adapt_downs += step;
      }
    }
  }
  return 0;
}
typedef struct {
  uk_ma_pgcache60_report_t inner;
  uint64_t merged_radix_passes, merged_radix_steps;
  uint64_t merged_skips, decay_fast;
} uk_ma_pgcache61_report_t;
static inline void uk_ma_pgcache61_report(
    const uk_ma_pgcache61_t *w, uk_ma_pgcache61_report_t *rep) {
  uk_ma_pgcache60_report(&w->w, &rep->inner);
  rep->merged_radix_passes = w->merged_radix_passes;
  rep->merged_radix_steps = w->merged_radix_steps;
  rep->merged_skips = w->merged_skips;
  rep->decay_fast = w->decay_fast;
}

/* ---- phase62: layered scratch fallback, half-quota
 * decay tier, access file-mirror identity ----
 * Candidate 2 continued from phase61 (load still not a
 * sustained dedicated low window, so no Barrett/Montgomery
 * throughput verdict). uk_ma_pgcache62_* wraps phase61:
 * - Layered scratch requirement: the phase61 fair batch
 *   probes neither the fair hash nor the distinct radix
 *   scratch, yet the inner open still demands a pow2
 *   fair_hash of >= 2*wb_cap entries and radix_cap >=
 *   fair_cap. Phase62 open accepts NULL fair_hash and/or
 *   NULL radix_files+radix_totals and substitutes small
 *   embedded fallback arrays (64 entries each, real caps
 *   passed inward, no cap is lied about), so wb_cap <= 32
 *   and fair_cap <= 64 open with no caller fair-hash or
 *   radix scratch at all; larger requests with NULL
 *   scratch refuse loudly before the inner open touches
 *   anything. Supplied-but-undersized scratch keeps the
 *   inner loud refusal. Substitutions count in
 *   scratch_fallbacks. Pos scratch is still required
 *   (the merged radix really uses it).
 * - Weight decay half-quota tier: a fully served file
 *   with excess over base >= 4 now decays by 2 when it
 *   was served at least half a per_file_cap quota
 *   (2*served >= per_file_cap), not only a full quota;
 *   below half it still decays by 1. decay_fast counts
 *   every by-2 event as in phase61, decay_half counts
 *   the half-quota ones (served < per_file_cap).
 *   Deferred gains are phase61's quota-normalized tiers.
 *   Refused/empty batches adapt nothing.
 * - Access file-mirror identity: before and after a
 *   successful access, the accessed file's mirror entry
 *   (presence and ra_cur, probed without lookup
 *   accounting) is checked against its actual stream
 *   state; checks and mismatches count, and a mismatch
 *   forces the counted diff reconcile repair before the
 *   access proceeds (pre) or returns (post). No public
 *   API sequence was found that leaves the file mirror
 *   stale, so the repair branch remains a defensive
 *   face, not a claimed repair.
 * Model-layer algorithm core, single threaded; not wired
 * into page cache/mmap/guest hot paths. Clean-room. */
typedef struct {
  uk_ma_pgcache61_t w;
  uk_ma_pgcache58_fair_hash_t fair_hash_fb[64];
  uint32_t radix_files_fb[64];
  size_t radix_totals_fb[64];
  uint64_t decay_half, scratch_fallbacks;
  uint64_t file_identity_checks, file_identity_mismatches;
  uint64_t file_identity_repairs;
} uk_ma_pgcache62_t;
typedef uk_ma_pgcache61_fair_stats_t uk_ma_pgcache62_fair_stats_t;
static inline int uk_ma_pgcache62_open(
    uint8_t *scratch, size_t scratch_len, const size_t hist[5],
    unsigned spare_pct, uk_ma_artc_node_t *uni_nodes,
    size_t uni_cap, uk_ma_pgcache52_entry_t *entries,
    size_t entry_cap, size_t capacity,
    uk_ma_pgcache53_slot_t *slots, size_t slot_cap,
    uk_ma_pgcache53_wb_t *wb, size_t wb_cap,
    size_t ra_min, size_t ra_max, size_t ra_init,
    uk_ma_pgcache54_batch_t *batch, size_t batch_cap,
    uint64_t *index, size_t index_cap,
    uk_ma_pgcache55_file_t *files, size_t UK_NFILE,
    uk_ma_pgcache58_file_hash_t *file_hash, size_t file_hash_cap,
    uk_ma_pgcache58_key_hash_t *key_hash, size_t key_hash_cap,
    uint32_t *fair_files, size_t *fair_counts,
    size_t *fair_totals, size_t *fair_offsets,
    size_t *fair_next, size_t *fair_pos, uint8_t *fair_taken,
    size_t fair_cap,
    uk_ma_pgcache58_fair_hash_t *fair_hash, size_t fair_hash_cap,
    uk_ma_pgcache58_weight_t *weights, size_t weight_cap,
    uint32_t *radix_files, size_t *radix_totals, size_t radix_cap,
    uint64_t *cand_keys, uint8_t *cand_was, size_t cand_cap,
    uint32_t *file_snap, size_t file_snap_cap,
    uint32_t *pos_fids, uint32_t *pos_fids_tmp,
    size_t *pos_idx_tmp, size_t pos_cap,
    uk_ma_pgcache62_t *w) {
  if (!w) return -1;
  uint64_t fallbacks = 0;
  if (!fair_hash) {
    if (wb_cap > 32) return -1;
    fair_hash = w->fair_hash_fb;
    fair_hash_cap = 64;
    fallbacks++;
  }
  if (!radix_files && !radix_totals) {
    if (fair_cap > 64) return -1;
    radix_files = w->radix_files_fb;
    radix_totals = w->radix_totals_fb;
    radix_cap = 64;
    fallbacks++;
  }
  if (uk_ma_pgcache61_open(scratch, scratch_len, hist, spare_pct,
                           uni_nodes, uni_cap, entries, entry_cap,
                           capacity, slots, slot_cap, wb, wb_cap,
                           ra_min, ra_max, ra_init, batch,
                           batch_cap, index, index_cap, files,
                           UK_NFILE, file_hash, file_hash_cap,
                           key_hash, key_hash_cap, fair_files,
                           fair_counts, fair_totals, fair_offsets,
                           fair_next, fair_pos, fair_taken,
                           fair_cap, fair_hash, fair_hash_cap,
                           weights, weight_cap, radix_files,
                           radix_totals, radix_cap, cand_keys,
                           cand_was, cand_cap, file_snap,
                           file_snap_cap, pos_fids, pos_fids_tmp,
                           pos_idx_tmp, pos_cap, &w->w))
    return -1;
  w->decay_half = 0;
  w->scratch_fallbacks = fallbacks;
  w->file_identity_checks = w->file_identity_mismatches = 0;
  w->file_identity_repairs = 0;
  return 0;
}
static inline int uk_ma_pgcache62_insert(
    uk_ma_pgcache62_t *w, uint64_t key, uint64_t val,
    int dirty) {
  if (!w) return -1;
  return uk_ma_pgcache61_insert(&w->w, key, val, dirty);
}
static inline int uk_ma_pgcache62_mark_dirty(
    uk_ma_pgcache62_t *w, uint64_t key, uint64_t val) {
  if (!w) return -1;
  return uk_ma_pgcache61_mark_dirty(&w->w, key, val);
}
static inline int uk_ma_pgcache62_flush(
    uk_ma_pgcache62_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache61_flush(&w->w, key);
}
static inline int uk_ma_pgcache62_erase(
    uk_ma_pgcache62_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache61_erase(&w->w, key);
}
static inline int uk_ma_pgcache62_find(
    uk_ma_pgcache62_t *w, uint64_t key, uint64_t *val) {
  if (!w) return -1;
  return uk_ma_pgcache61_find(&w->w, key, val);
}
static inline int uk_ma_pgcache62_flush_all(
    uk_ma_pgcache62_t *w, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache61_flush_all(&w->w, out_n);
}
static inline int uk_ma_pgcache62_wb_drain(
    uk_ma_pgcache62_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache61_wb_drain(&w->w, out, out_cap, out_n);
}
static inline int uk_ma_pgcache62_pin(
    uk_ma_pgcache62_t *w, uint64_t key, int pinned) {
  if (!w) return -1;
  return uk_ma_pgcache61_pin(&w->w, key, pinned);
}
static inline int uk_ma_pgcache62_evict_prefix(
    uk_ma_pgcache62_t *w, uint32_t file_id, size_t max_evict,
    uint64_t *out_keys, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache61_evict_prefix(&w->w, file_id,
                                      max_evict, out_keys,
                                      out_n);
}
static inline int uk_ma_pgcache62_set_capacity(
    uk_ma_pgcache62_t *w, size_t capacity) {
  if (!w) return -1;
  return uk_ma_pgcache61_set_capacity(&w->w, capacity);
}
static inline int uk_ma_pgcache62_wb_batch(
    uk_ma_pgcache62_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache61_wb_batch(&w->w, out, out_cap, out_n, st);
}
static inline int uk_ma_pgcache62_wb_batch_quota(
    uk_ma_pgcache62_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache55_quota_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache61_wb_batch_quota(&w->w, per_file_cap, out,
                                        out_cap, out_n, st);
}
static inline int uk_ma_pgcache62_flush_sorted(
    uk_ma_pgcache62_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache61_flush_sorted(&w->w, out, out_cap,
                                      out_n, st);
}
static inline int uk_ma_pgcache62_set_weight(
    uk_ma_pgcache62_t *w, uint32_t file_id, unsigned weight) {
  if (!w) return -1;
  return uk_ma_pgcache61_set_weight(&w->w, file_id, weight);
}
static inline unsigned uk_ma_pgcache62_weight_of(
    const uk_ma_pgcache62_t *w, uint32_t file_id) {
  return uk_ma_pgcache61_weight_of(&w->w, file_id);
}
static inline long uk_ma_pgcache62_file_window(
    uk_ma_pgcache62_t *w, uint32_t file_id) {
  if (!w) return -1;
  return uk_ma_pgcache61_file_window(&w->w, file_id);
}
static inline int uk_ma_pgcache62_indexed(
    uk_ma_pgcache62_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache61_indexed(&w->w, key);
}
/* File-mirror identity probe for one file: mirror
 * presence/ra_cur against actual stream state, without
 * lookup accounting. A mismatch counts and forces the
 * diff reconcile repair. */
static inline void uk_ma_pgcache62_file_identity(
    uk_ma_pgcache62_t *w, uint32_t file_id) {
  uk_ma_pgcache58_t *c = &w->w.w.w.w;
  long mirror = -1, actual = -1;
  size_t mask = c->file_hash_cap - 1;
  size_t at = (size_t)uk_ma_pgcache56_mix(file_id) & mask;
  for (;;) {
    uk_ma_pgcache58_file_hash_t *e = &c->file_hash[at];
    if (e->state == 0) break;
    if (e->state == 1 && e->file_id == file_id) {
      mirror = (long)e->ra_cur;
      break;
    }
    at = (at + 1) & mask;
  }
  for (size_t i = 0; i < c->w.UK_NFILE; i++)
    if (c->w.files[i].valid &&
        c->w.files[i].file_id == file_id) {
      actual = (long)c->w.files[i].ra_cur;
      break;
    }
  w->file_identity_checks++;
  if (mirror != actual) {
    w->file_identity_mismatches++;
    w->file_identity_repairs++;
    uk_ma_pgcache58_reconcile(c);
  }
}
static inline int uk_ma_pgcache62_access(
    uk_ma_pgcache62_t *w, uint32_t file_id, uint32_t page,
    uint64_t val_if_miss, uint64_t *val_out,
    uint64_t *ra_keys, size_t ra_cap, size_t *ra_n,
    size_t *ra_cur_out) {
  if (!w) return -1;
  uk_ma_pgcache62_file_identity(w, file_id);
  int rc = uk_ma_pgcache61_access(&w->w, file_id, page,
                                  val_if_miss, val_out,
                                  ra_keys, ra_cap, ra_n,
                                  ra_cur_out);
  if (rc >= 0) uk_ma_pgcache62_file_identity(w, file_id);
  return rc;
}
/* Weighted fair quota batch, merged distinct+position
 * radix, quota-normalized graded weights and half-quota
 * decay tier (see header). Selection, cursor and refusal
 * semantics are phase61's: rc 0, -1 bad/refused with
 * nothing drained, cursor unchanged, no adaptation. */
static inline int uk_ma_pgcache62_wb_batch_wfair(
    uk_ma_pgcache62_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache62_fair_stats_t *st) {
  if (!w || !per_file_cap || !out || !out_n || !st) return -1;
  uk_ma_pgcache61_t *w61 = &w->w;
  uk_ma_pgcache60_t *w60 = &w61->w;
  uk_ma_pgcache59_t *w59 = &w60->w;
  uk_ma_pgcache58_t *c = &w59->w;
  uk_ma_pgcache53_t *cc = &c->w.w.w;
  /* one collect scan of (fid, ring pos) pairs; a second
   * distinct fid makes the ring multi-file */
  size_t nwb = cc->wb_count;
  int multi = 0;
  for (size_t pos = 0; pos < nwb; pos++) {
    c->fair_steps++;
    uint32_t fid =
        (uint32_t)(cc->wb[(cc->wb_head + pos) % cc->wb_cap]
                       .key >>
                   32);
    w60->pos_fids[pos] = fid;
    c->fair_pos[pos] = pos;
    if (pos && fid != w60->pos_fids[0]) multi = 1;
  }
  size_t nfiles = 0;
  if (multi) {
    /* one stable radix sort of the pairs; distinct,
     * totals and positions all derive from its runs */
    for (unsigned pass = 0; pass < 4; pass++) {
      size_t count[256];
      for (size_t i = 0; i < 256; i++) count[i] = 0;
      uint32_t *src_f = pass % 2 ? w60->pos_fids_tmp
                                 : w60->pos_fids;
      size_t *src_p = pass % 2 ? w60->pos_idx_tmp
                               : c->fair_pos;
      uint32_t *dst_f = pass % 2 ? w60->pos_fids
                                 : w60->pos_fids_tmp;
      size_t *dst_p = pass % 2 ? c->fair_pos
                               : w60->pos_idx_tmp;
      for (size_t i = 0; i < nwb; i++)
        count[(src_f[i] >> (8 * pass)) & 255]++;
      size_t o2 = 0;
      for (size_t i = 0; i < 256; i++) {
        size_t n = count[i];
        count[i] = o2;
        o2 += n;
      }
      for (size_t i = 0; i < nwb; i++) {
        size_t at = count[(src_f[i] >> (8 * pass)) & 255]++;
        dst_f[at] = src_f[i];
        dst_p[at] = src_p[i];
      }
      w61->merged_radix_passes++;
      w61->merged_radix_steps += nwb + 256;
      c->fair_steps += nwb + 256;
    }
    for (size_t pos = 0; pos < nwb; pos++) {
      c->fair_steps++;
      uint32_t fid = w60->pos_fids[pos];
      if (!pos || fid != c->fair_files[nfiles - 1]) {
        c->fair_files[nfiles] = fid;
        c->fair_totals[nfiles] = 1;
        nfiles++;
      } else {
        c->fair_totals[nfiles - 1]++;
      }
    }
  } else {
    w61->merged_skips++;
    if (nwb) {
      c->fair_files[0] = w60->pos_fids[0];
      c->fair_totals[0] = nwb;
      nfiles = 1;
    }
  }
  /* prefix offsets over the distinct files */
  size_t off = 0;
  for (size_t i = 0; i < nfiles; i++) {
    c->fair_offsets[i] = off;
    c->fair_next[i] = off;
    c->fair_counts[i] = 0;
    off += c->fair_totals[i];
  }
  size_t start = 0;
  if (c->have_cursor && nfiles) {
    while (start < nfiles && c->fair_files[start] <= c->cursor)
      start++;
    if (start == nfiles) start = 0;
  }
  size_t n = 0, rounds = 0, max_weight = 0;
  long last_served = -1;
  for (;;) {
    if (n >= c->w.w.batch_cap) break;
    size_t served = 0;
    for (size_t fi = 0; fi < nfiles; fi++) {
      if (n >= c->w.w.batch_cap) break;
      c->fair_steps++;
      size_t idx = (start + fi) % nfiles;
      uint32_t fid = c->fair_files[idx];
      unsigned weight = uk_ma_pgcache58_weight_of(c, fid);
      if (weight > max_weight) max_weight = weight;
      size_t take = 0;
      while (take < weight &&
             c->fair_counts[idx] < per_file_cap &&
             c->fair_counts[idx] < c->fair_totals[idx] &&
             n < c->w.w.batch_cap) {
        size_t pos = c->fair_pos[c->fair_next[idx]++];
        uk_ma_pgcache53_wb_t e =
            cc->wb[(cc->wb_head + pos) % cc->wb_cap];
        c->w.w.batch[n].key = e.key;
        c->w.w.batch[n].val = e.val;
        c->w.w.batch[n].seq = pos;
        n++;
        take++;
        served++;
        last_served = (long)fid;
        c->fair_counts[idx]++;
        c->fair_steps++;
      }
    }
    if (!served) break;
    rounds++;
  }
  if (out_cap < n) return -1;
  size_t deferred_quota = 0, deferred_cap = 0, files = 0;
  for (size_t i = 0; i < nfiles; i++) {
    size_t deferred = c->fair_totals[i] - c->fair_counts[i];
    if (c->fair_counts[i]) files++;
    if (c->fair_counts[i] >= per_file_cap)
      deferred_quota += deferred;
    else
      deferred_cap += deferred;
  }
  for (size_t i = 0; i < n; i++)
    c->fair_taken[c->w.w.batch[i].seq] = 1;
  size_t keep = 0;
  for (size_t pos = 0; pos < cc->wb_count; pos++) {
    c->fair_steps++;
    if (!c->fair_taken[pos])
      cc->wb[keep++] = cc->wb[(cc->wb_head + pos) % cc->wb_cap];
  }
  for (size_t i = 0; i < n; i++)
    c->fair_taken[c->w.w.batch[i].seq] = 0;
  cc->wb_head = 0;
  cc->wb_count = keep;
  cc->wb_drained += n;
  uk_ma_pgcache54_sort(c->w.w.batch, n);
  uk_ma_pgcache54_batch_stats_t bst;
  *out_n = uk_ma_pgcache54_emit(c->w.w.batch, n, out, &bst);
  st->in = bst.in;
  st->out = bst.out;
  st->coalesced = bst.coalesced;
  st->runs = bst.runs;
  st->max_run = bst.max_run;
  st->seek_saved = bst.seek_saved;
  st->files = files;
  st->deferred_quota = deferred_quota;
  st->deferred_cap = deferred_cap;
  st->rounds = rounds;
  st->max_weight = max_weight;
  if (last_served >= 0) {
    c->cursor = (uint32_t)last_served;
    c->have_cursor = 1;
    c->cursor_advances++;
  }
  st->cursor = c->have_cursor ? (long)c->cursor : -1;
  c->fair_batches++;
  c->fair_in += st->in;
  c->fair_out += st->out;
  c->fair_coalesced += st->coalesced;
  c->fair_runs += st->runs;
  c->fair_deferred += deferred_quota + deferred_cap;
  c->fair_rounds += rounds;
  /* quota-normalized graded gains (phase61) and decay
   * (see header); empty batch adapts nothing */
  if (n) {
    for (size_t i = 0; i < nfiles; i++) {
      size_t deferred = c->fair_totals[i] - c->fair_counts[i];
      uk_ma_pgcache58_weight_t *s =
          uk_ma_pgcache58_weight_slot(c, c->fair_files[i],
                                      deferred > 0);
      if (!s) {
        if (deferred > 0) c->adapt_skipped++;
        continue;
      }
      if (deferred > 0) {
        size_t ratio = deferred / per_file_cap;
        unsigned step = ratio >= 4 ? 4 : ratio >= 1 ? 2 : 1;
        if (step == 4) w59->adapt_tier4++;
        else if (step == 2) w59->adapt_tier2++;
        unsigned room = 16 - s->cur;
        unsigned up = step < room ? step : room;
        s->cur = (uint8_t)(s->cur + up);
        c->adapt_ups += up;
      } else if (c->fair_counts[i] && s->cur > s->base) {
        unsigned step =
            (s->cur - s->base >= 4 &&
             2 * c->fair_counts[i] >= per_file_cap)
                ? 2
                : 1;
        if (step == 2) {
          w61->decay_fast++;
          if (c->fair_counts[i] < per_file_cap)
            w->decay_half++;
        }
        s->cur = (uint8_t)(s->cur - step);
        c->adapt_downs += step;
      }
    }
  }
  return 0;
}
typedef struct {
  uk_ma_pgcache61_report_t inner;
  uint64_t decay_half, scratch_fallbacks;
  uint64_t file_identity_checks, file_identity_mismatches;
  uint64_t file_identity_repairs;
} uk_ma_pgcache62_report_t;
static inline void uk_ma_pgcache62_report(
    const uk_ma_pgcache62_t *w, uk_ma_pgcache62_report_t *rep) {
  uk_ma_pgcache61_report(&w->w, &rep->inner);
  rep->decay_half = w->decay_half;
  rep->scratch_fallbacks = w->scratch_fallbacks;
  rep->file_identity_checks = w->file_identity_checks;
  rep->file_identity_mismatches =
      w->file_identity_mismatches;
  rep->file_identity_repairs = w->file_identity_repairs;
}

/* ---- phase63: pos/cand/file-snap scratch fallback,
 * quarter-quota decay tier ----
 * Candidate 2 continued from phase62 (load still not a
 * sustained dedicated low window, so no Barrett/Montgomery
 * throughput verdict). uk_ma_pgcache63_* wraps phase62:
 * - Fallback scratch expansion: open also accepts NULL
 *   pos scratch (all three arrays), NULL access-candidate
 *   scratch (both arrays) and NULL file-snapshot scratch,
 *   substituting embedded 64-entry fallbacks (real caps
 *   passed inward, no cap is lied about). Pos fallback
 *   needs fair_cap <= 64 and wb_cap <= 64 (the merged
 *   radix indexes pos scratch by ring position, so the
 *   ring itself must fit); candidate fallback needs
 *   ra_max <= 63 (candidate count is ra_cur + 1 <= 64);
 *   file-snap fallback needs UK_NFILE <= 64. Larger NULL
 *   requests refuse loudly before the inner open touches
 *   anything, leaving a live cache untouched. Partially
 *   NULL scratch groups and supplied-but-undersized
 *   scratch keep the inner loud refusal. Together with
 *   phase62's fair-hash/radix fallbacks, a small cache
 *   (wb_cap <= 32, fair_cap <= 64, ra_max <= 63,
 *   UK_NFILE <= 64) opens with no caller scratch for any
 *   of the five groups. Substitutions count in
 *   scratch_fallbacks (total across both layers).
 * - Weight decay quarter-quota tier: a fully served file
 *   with excess over base >= 4 now decays by 2 when it
 *   was served at least a quarter of a per_file_cap
 *   quota (4*served >= per_file_cap); below a quarter it
 *   still decays by 1. decay_fast counts every by-2
 *   event, decay_half the half-but-not-full ones
 *   (phase62), decay_quarter the quarter-but-not-half
 *   ones. Deferred gains are phase61's quota-normalized
 *   tiers. Refused/empty batches adapt nothing.
 * Model-layer algorithm core, single threaded; not wired
 * into page cache/mmap/guest hot paths. Clean-room. */
typedef struct {
  uk_ma_pgcache62_t w;
  uint32_t pos_fids_fb[64];
  uint32_t pos_fids_tmp_fb[64];
  size_t pos_idx_tmp_fb[64];
  uint64_t cand_keys_fb[64];
  uint8_t cand_was_fb[64];
  uint32_t file_snap_fb[64];
  uint64_t decay_quarter, scratch_fallbacks;
} uk_ma_pgcache63_t;
typedef uk_ma_pgcache62_fair_stats_t uk_ma_pgcache63_fair_stats_t;
static inline int uk_ma_pgcache63_open(
    uint8_t *scratch, size_t scratch_len, const size_t hist[5],
    unsigned spare_pct, uk_ma_artc_node_t *uni_nodes,
    size_t uni_cap, uk_ma_pgcache52_entry_t *entries,
    size_t entry_cap, size_t capacity,
    uk_ma_pgcache53_slot_t *slots, size_t slot_cap,
    uk_ma_pgcache53_wb_t *wb, size_t wb_cap,
    size_t ra_min, size_t ra_max, size_t ra_init,
    uk_ma_pgcache54_batch_t *batch, size_t batch_cap,
    uint64_t *index, size_t index_cap,
    uk_ma_pgcache55_file_t *files, size_t UK_NFILE,
    uk_ma_pgcache58_file_hash_t *file_hash, size_t file_hash_cap,
    uk_ma_pgcache58_key_hash_t *key_hash, size_t key_hash_cap,
    uint32_t *fair_files, size_t *fair_counts,
    size_t *fair_totals, size_t *fair_offsets,
    size_t *fair_next, size_t *fair_pos, uint8_t *fair_taken,
    size_t fair_cap,
    uk_ma_pgcache58_fair_hash_t *fair_hash, size_t fair_hash_cap,
    uk_ma_pgcache58_weight_t *weights, size_t weight_cap,
    uint32_t *radix_files, size_t *radix_totals, size_t radix_cap,
    uint64_t *cand_keys, uint8_t *cand_was, size_t cand_cap,
    uint32_t *file_snap, size_t file_snap_cap,
    uint32_t *pos_fids, uint32_t *pos_fids_tmp,
    size_t *pos_idx_tmp, size_t pos_cap,
    uk_ma_pgcache63_t *w) {
  if (!w) return -1;
  uint64_t fallbacks = 0;
  if (!pos_fids && !pos_fids_tmp && !pos_idx_tmp) {
    if (fair_cap > 64 || wb_cap > 64) return -1;
    pos_fids = w->pos_fids_fb;
    pos_fids_tmp = w->pos_fids_tmp_fb;
    pos_idx_tmp = w->pos_idx_tmp_fb;
    pos_cap = 64;
    fallbacks++;
  }
  if (!cand_keys && !cand_was) {
    if (ra_max > 63) return -1;
    cand_keys = w->cand_keys_fb;
    cand_was = w->cand_was_fb;
    cand_cap = 64;
    fallbacks++;
  }
  if (!file_snap) {
    if (UK_NFILE > 64) return -1;
    file_snap = w->file_snap_fb;
    file_snap_cap = 64;
    fallbacks++;
  }
  if (uk_ma_pgcache62_open(scratch, scratch_len, hist, spare_pct,
                           uni_nodes, uni_cap, entries, entry_cap,
                           capacity, slots, slot_cap, wb, wb_cap,
                           ra_min, ra_max, ra_init, batch,
                           batch_cap, index, index_cap, files,
                           UK_NFILE, file_hash, file_hash_cap,
                           key_hash, key_hash_cap, fair_files,
                           fair_counts, fair_totals, fair_offsets,
                           fair_next, fair_pos, fair_taken,
                           fair_cap, fair_hash, fair_hash_cap,
                           weights, weight_cap, radix_files,
                           radix_totals, radix_cap, cand_keys,
                           cand_was, cand_cap, file_snap,
                           file_snap_cap, pos_fids, pos_fids_tmp,
                           pos_idx_tmp, pos_cap, &w->w))
    return -1;
  w->decay_quarter = 0;
  w->scratch_fallbacks = fallbacks + w->w.scratch_fallbacks;
  return 0;
}
static inline int uk_ma_pgcache63_insert(
    uk_ma_pgcache63_t *w, uint64_t key, uint64_t val,
    int dirty) {
  if (!w) return -1;
  return uk_ma_pgcache62_insert(&w->w, key, val, dirty);
}
static inline int uk_ma_pgcache63_mark_dirty(
    uk_ma_pgcache63_t *w, uint64_t key, uint64_t val) {
  if (!w) return -1;
  return uk_ma_pgcache62_mark_dirty(&w->w, key, val);
}
static inline int uk_ma_pgcache63_flush(
    uk_ma_pgcache63_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache62_flush(&w->w, key);
}
static inline int uk_ma_pgcache63_erase(
    uk_ma_pgcache63_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache62_erase(&w->w, key);
}
static inline int uk_ma_pgcache63_find(
    uk_ma_pgcache63_t *w, uint64_t key, uint64_t *val) {
  if (!w) return -1;
  return uk_ma_pgcache62_find(&w->w, key, val);
}
static inline int uk_ma_pgcache63_flush_all(
    uk_ma_pgcache63_t *w, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache62_flush_all(&w->w, out_n);
}
static inline int uk_ma_pgcache63_wb_drain(
    uk_ma_pgcache63_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache62_wb_drain(&w->w, out, out_cap, out_n);
}
static inline int uk_ma_pgcache63_pin(
    uk_ma_pgcache63_t *w, uint64_t key, int pinned) {
  if (!w) return -1;
  return uk_ma_pgcache62_pin(&w->w, key, pinned);
}
static inline int uk_ma_pgcache63_evict_prefix(
    uk_ma_pgcache63_t *w, uint32_t file_id, size_t max_evict,
    uint64_t *out_keys, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache62_evict_prefix(&w->w, file_id,
                                      max_evict, out_keys,
                                      out_n);
}
static inline int uk_ma_pgcache63_set_capacity(
    uk_ma_pgcache63_t *w, size_t capacity) {
  if (!w) return -1;
  return uk_ma_pgcache62_set_capacity(&w->w, capacity);
}
static inline int uk_ma_pgcache63_wb_batch(
    uk_ma_pgcache63_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache62_wb_batch(&w->w, out, out_cap, out_n, st);
}
static inline int uk_ma_pgcache63_wb_batch_quota(
    uk_ma_pgcache63_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache55_quota_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache62_wb_batch_quota(&w->w, per_file_cap, out,
                                        out_cap, out_n, st);
}
static inline int uk_ma_pgcache63_flush_sorted(
    uk_ma_pgcache63_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache62_flush_sorted(&w->w, out, out_cap,
                                      out_n, st);
}
static inline int uk_ma_pgcache63_set_weight(
    uk_ma_pgcache63_t *w, uint32_t file_id, unsigned weight) {
  if (!w) return -1;
  return uk_ma_pgcache62_set_weight(&w->w, file_id, weight);
}
static inline unsigned uk_ma_pgcache63_weight_of(
    const uk_ma_pgcache63_t *w, uint32_t file_id) {
  return uk_ma_pgcache62_weight_of(&w->w, file_id);
}
static inline long uk_ma_pgcache63_file_window(
    uk_ma_pgcache63_t *w, uint32_t file_id) {
  if (!w) return -1;
  return uk_ma_pgcache62_file_window(&w->w, file_id);
}
static inline int uk_ma_pgcache63_indexed(
    uk_ma_pgcache63_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache62_indexed(&w->w, key);
}
static inline int uk_ma_pgcache63_access(
    uk_ma_pgcache63_t *w, uint32_t file_id, uint32_t page,
    uint64_t val_if_miss, uint64_t *val_out,
    uint64_t *ra_keys, size_t ra_cap, size_t *ra_n,
    size_t *ra_cur_out) {
  if (!w) return -1;
  return uk_ma_pgcache62_access(&w->w, file_id, page,
                                val_if_miss, val_out,
                                ra_keys, ra_cap, ra_n,
                                ra_cur_out);
}
/* Weighted fair quota batch, merged distinct+position
 * radix, quota-normalized graded weights and
 * quarter-quota decay tier (see header). Selection,
 * cursor and refusal semantics are phase62's: rc 0,
 * -1 bad/refused with nothing drained, cursor
 * unchanged, no adaptation. */
static inline int uk_ma_pgcache63_wb_batch_wfair(
    uk_ma_pgcache63_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache63_fair_stats_t *st) {
  if (!w || !per_file_cap || !out || !out_n || !st) return -1;
  uk_ma_pgcache62_t *w62 = &w->w;
  uk_ma_pgcache61_t *w61 = &w62->w;
  uk_ma_pgcache60_t *w60 = &w61->w;
  uk_ma_pgcache59_t *w59 = &w60->w;
  uk_ma_pgcache58_t *c = &w59->w;
  uk_ma_pgcache53_t *cc = &c->w.w.w;
  /* one collect scan of (fid, ring pos) pairs; a second
   * distinct fid makes the ring multi-file */
  size_t nwb = cc->wb_count;
  int multi = 0;
  for (size_t pos = 0; pos < nwb; pos++) {
    c->fair_steps++;
    uint32_t fid =
        (uint32_t)(cc->wb[(cc->wb_head + pos) % cc->wb_cap]
                       .key >>
                   32);
    w60->pos_fids[pos] = fid;
    c->fair_pos[pos] = pos;
    if (pos && fid != w60->pos_fids[0]) multi = 1;
  }
  size_t nfiles = 0;
  if (multi) {
    /* one stable radix sort of the pairs; distinct,
     * totals and positions all derive from its runs */
    for (unsigned pass = 0; pass < 4; pass++) {
      size_t count[256];
      for (size_t i = 0; i < 256; i++) count[i] = 0;
      uint32_t *src_f = pass % 2 ? w60->pos_fids_tmp
                                 : w60->pos_fids;
      size_t *src_p = pass % 2 ? w60->pos_idx_tmp
                               : c->fair_pos;
      uint32_t *dst_f = pass % 2 ? w60->pos_fids
                                 : w60->pos_fids_tmp;
      size_t *dst_p = pass % 2 ? c->fair_pos
                               : w60->pos_idx_tmp;
      for (size_t i = 0; i < nwb; i++)
        count[(src_f[i] >> (8 * pass)) & 255]++;
      size_t o2 = 0;
      for (size_t i = 0; i < 256; i++) {
        size_t n = count[i];
        count[i] = o2;
        o2 += n;
      }
      for (size_t i = 0; i < nwb; i++) {
        size_t at = count[(src_f[i] >> (8 * pass)) & 255]++;
        dst_f[at] = src_f[i];
        dst_p[at] = src_p[i];
      }
      w61->merged_radix_passes++;
      w61->merged_radix_steps += nwb + 256;
      c->fair_steps += nwb + 256;
    }
    for (size_t pos = 0; pos < nwb; pos++) {
      c->fair_steps++;
      uint32_t fid = w60->pos_fids[pos];
      if (!pos || fid != c->fair_files[nfiles - 1]) {
        c->fair_files[nfiles] = fid;
        c->fair_totals[nfiles] = 1;
        nfiles++;
      } else {
        c->fair_totals[nfiles - 1]++;
      }
    }
  } else {
    w61->merged_skips++;
    if (nwb) {
      c->fair_files[0] = w60->pos_fids[0];
      c->fair_totals[0] = nwb;
      nfiles = 1;
    }
  }
  /* prefix offsets over the distinct files */
  size_t off = 0;
  for (size_t i = 0; i < nfiles; i++) {
    c->fair_offsets[i] = off;
    c->fair_next[i] = off;
    c->fair_counts[i] = 0;
    off += c->fair_totals[i];
  }
  size_t start = 0;
  if (c->have_cursor && nfiles) {
    while (start < nfiles && c->fair_files[start] <= c->cursor)
      start++;
    if (start == nfiles) start = 0;
  }
  size_t n = 0, rounds = 0, max_weight = 0;
  long last_served = -1;
  for (;;) {
    if (n >= c->w.w.batch_cap) break;
    size_t served = 0;
    for (size_t fi = 0; fi < nfiles; fi++) {
      if (n >= c->w.w.batch_cap) break;
      c->fair_steps++;
      size_t idx = (start + fi) % nfiles;
      uint32_t fid = c->fair_files[idx];
      unsigned weight = uk_ma_pgcache58_weight_of(c, fid);
      if (weight > max_weight) max_weight = weight;
      size_t take = 0;
      while (take < weight &&
             c->fair_counts[idx] < per_file_cap &&
             c->fair_counts[idx] < c->fair_totals[idx] &&
             n < c->w.w.batch_cap) {
        size_t pos = c->fair_pos[c->fair_next[idx]++];
        uk_ma_pgcache53_wb_t e =
            cc->wb[(cc->wb_head + pos) % cc->wb_cap];
        c->w.w.batch[n].key = e.key;
        c->w.w.batch[n].val = e.val;
        c->w.w.batch[n].seq = pos;
        n++;
        take++;
        served++;
        last_served = (long)fid;
        c->fair_counts[idx]++;
        c->fair_steps++;
      }
    }
    if (!served) break;
    rounds++;
  }
  if (out_cap < n) return -1;
  size_t deferred_quota = 0, deferred_cap = 0, files = 0;
  for (size_t i = 0; i < nfiles; i++) {
    size_t deferred = c->fair_totals[i] - c->fair_counts[i];
    if (c->fair_counts[i]) files++;
    if (c->fair_counts[i] >= per_file_cap)
      deferred_quota += deferred;
    else
      deferred_cap += deferred;
  }
  for (size_t i = 0; i < n; i++)
    c->fair_taken[c->w.w.batch[i].seq] = 1;
  size_t keep = 0;
  for (size_t pos = 0; pos < cc->wb_count; pos++) {
    c->fair_steps++;
    if (!c->fair_taken[pos])
      cc->wb[keep++] = cc->wb[(cc->wb_head + pos) % cc->wb_cap];
  }
  for (size_t i = 0; i < n; i++)
    c->fair_taken[c->w.w.batch[i].seq] = 0;
  cc->wb_head = 0;
  cc->wb_count = keep;
  cc->wb_drained += n;
  uk_ma_pgcache54_sort(c->w.w.batch, n);
  uk_ma_pgcache54_batch_stats_t bst;
  *out_n = uk_ma_pgcache54_emit(c->w.w.batch, n, out, &bst);
  st->in = bst.in;
  st->out = bst.out;
  st->coalesced = bst.coalesced;
  st->runs = bst.runs;
  st->max_run = bst.max_run;
  st->seek_saved = bst.seek_saved;
  st->files = files;
  st->deferred_quota = deferred_quota;
  st->deferred_cap = deferred_cap;
  st->rounds = rounds;
  st->max_weight = max_weight;
  if (last_served >= 0) {
    c->cursor = (uint32_t)last_served;
    c->have_cursor = 1;
    c->cursor_advances++;
  }
  st->cursor = c->have_cursor ? (long)c->cursor : -1;
  c->fair_batches++;
  c->fair_in += st->in;
  c->fair_out += st->out;
  c->fair_coalesced += st->coalesced;
  c->fair_runs += st->runs;
  c->fair_deferred += deferred_quota + deferred_cap;
  c->fair_rounds += rounds;
  /* quota-normalized graded gains (phase61) and decay
   * (see header); empty batch adapts nothing */
  if (n) {
    for (size_t i = 0; i < nfiles; i++) {
      size_t deferred = c->fair_totals[i] - c->fair_counts[i];
      uk_ma_pgcache58_weight_t *s =
          uk_ma_pgcache58_weight_slot(c, c->fair_files[i],
                                      deferred > 0);
      if (!s) {
        if (deferred > 0) c->adapt_skipped++;
        continue;
      }
      if (deferred > 0) {
        size_t ratio = deferred / per_file_cap;
        unsigned step = ratio >= 4 ? 4 : ratio >= 1 ? 2 : 1;
        if (step == 4) w59->adapt_tier4++;
        else if (step == 2) w59->adapt_tier2++;
        unsigned room = 16 - s->cur;
        unsigned up = step < room ? step : room;
        s->cur = (uint8_t)(s->cur + up);
        c->adapt_ups += up;
      } else if (c->fair_counts[i] && s->cur > s->base) {
        unsigned step =
            (s->cur - s->base >= 4 &&
             4 * c->fair_counts[i] >= per_file_cap)
                ? 2
                : 1;
        if (step == 2) {
          w61->decay_fast++;
          if (2 * c->fair_counts[i] >= per_file_cap &&
              c->fair_counts[i] < per_file_cap)
            w62->decay_half++;
          else if (2 * c->fair_counts[i] < per_file_cap)
            w->decay_quarter++;
        }
        s->cur = (uint8_t)(s->cur - step);
        c->adapt_downs += step;
      }
    }
  }
  return 0;
}
typedef struct {
  uk_ma_pgcache62_report_t inner;
  uint64_t decay_quarter, scratch_fallbacks;
} uk_ma_pgcache63_report_t;
static inline void uk_ma_pgcache63_report(
    const uk_ma_pgcache63_t *w, uk_ma_pgcache63_report_t *rep) {
  uk_ma_pgcache62_report(&w->w, &rep->inner);
  rep->decay_quarter = w->decay_quarter;
  rep->scratch_fallbacks = w->scratch_fallbacks;
}

/* ---- phase64: core-table small embed, eighth-quota
 * decay tier, merged identity counting ----
 * Candidate 2 continued from phase63 (load still not a
 * sustained dedicated low window, so no Barrett/Montgomery
 * throughput verdict). uk_ma_pgcache64_* wraps phase63:
 * - Core-table small embed: open also accepts a NULL
 *   fair table group (all seven arrays), NULL weights,
 *   NULL file hash and NULL key hash, substituting
 *   embedded 64-entry core tables (real caps passed
 *   inward, no cap is lied about). Fair embed needs
 *   requested fair_cap <= 64 and wb_cap <= 64 (the
 *   inner open needs fair_cap >= wb_cap); weights embed
 *   needs requested weight_cap <= 64; file-hash embed
 *   needs UK_NFILE <= 32 and requested file_hash_cap
 *   <= 64 (inner needs a pow2 cap >= 2*UK_NFILE, the
 *   embedded 64 satisfies it); key-hash embed needs
 *   index_cap <= 32 and requested key_hash_cap <= 64
 *   likewise. Larger NULL requests refuse loudly before
 *   the inner open touches anything, leaving a live
 *   cache untouched. A partially NULL fair group and
 *   supplied-but-undersized tables keep the inner loud
 *   refusal. Together with phase62/63 scratch fallbacks,
 *   a small cache (wb_cap <= 32, fair_cap <= 64,
 *   ra_max <= 63, UK_NFILE <= 32, entry_cap <=
 *   index_cap <= 32) opens
 *   with no caller scratch and no caller fair/weights/
 *   hash tables. Core substitutions count in
 *   core_fallbacks, distinct from scratch_fallbacks.
 *   Entries/slots/wb/batch/index/files and the ART
 *   scratch remain caller-supplied core state.
 * - Weight decay eighth-quota floor tier: a fully
 *   served file with excess over base >= 4 now decays
 *   by 2 when it was served at least an eighth of a
 *   per_file_cap quota (8*served >= per_file_cap);
 *   below an eighth it still decays by 1, and no
 *   further tier is added: a sixteenth tier would
 *   fast-decay on a single served page whenever
 *   per_file_cap <= 16, outpacing the deferred-gain
 *   tiers. decay_fast counts every by-2 event,
 *   decay_half the half-but-not-full ones (phase62),
 *   decay_quarter now the quarter-but-not-half ones,
 *   decay_eighth the eighth-but-not-quarter ones.
 *   Deferred gains are phase61's quota-normalized
 *   tiers. Refused/empty batches adapt nothing.
 * - Merged identity counting: the report adds
 *   identity_merged_checks/mismatches, the single-source
 *   sum of the phase60 candidate-key identity counters
 *   and the phase62 file-mirror identity counters, so
 *   one field reconciles both identity faces.
 * Model-layer algorithm core, single threaded; not wired
 * into page cache/mmap/guest hot paths. Clean-room. */
typedef struct {
  uk_ma_pgcache63_t w;
  uint32_t fair_files_fb[64];
  size_t fair_counts_fb[64];
  size_t fair_totals_fb[64];
  size_t fair_offsets_fb[64];
  size_t fair_next_fb[64];
  size_t fair_pos_fb[64];
  uint8_t fair_taken_fb[64];
  uk_ma_pgcache58_weight_t weights_fb[64];
  uk_ma_pgcache58_file_hash_t file_hash_fb[64];
  uk_ma_pgcache58_key_hash_t key_hash_fb[64];
  uint64_t decay_eighth, core_fallbacks;
} uk_ma_pgcache64_t;
typedef uk_ma_pgcache63_fair_stats_t uk_ma_pgcache64_fair_stats_t;
static inline int uk_ma_pgcache64_open(
    uint8_t *scratch, size_t scratch_len, const size_t hist[5],
    unsigned spare_pct, uk_ma_artc_node_t *uni_nodes,
    size_t uni_cap, uk_ma_pgcache52_entry_t *entries,
    size_t entry_cap, size_t capacity,
    uk_ma_pgcache53_slot_t *slots, size_t slot_cap,
    uk_ma_pgcache53_wb_t *wb, size_t wb_cap,
    size_t ra_min, size_t ra_max, size_t ra_init,
    uk_ma_pgcache54_batch_t *batch, size_t batch_cap,
    uint64_t *index, size_t index_cap,
    uk_ma_pgcache55_file_t *files, size_t UK_NFILE,
    uk_ma_pgcache58_file_hash_t *file_hash, size_t file_hash_cap,
    uk_ma_pgcache58_key_hash_t *key_hash, size_t key_hash_cap,
    uint32_t *fair_files, size_t *fair_counts,
    size_t *fair_totals, size_t *fair_offsets,
    size_t *fair_next, size_t *fair_pos, uint8_t *fair_taken,
    size_t fair_cap,
    uk_ma_pgcache58_fair_hash_t *fair_hash, size_t fair_hash_cap,
    uk_ma_pgcache58_weight_t *weights, size_t weight_cap,
    uint32_t *radix_files, size_t *radix_totals, size_t radix_cap,
    uint64_t *cand_keys, uint8_t *cand_was, size_t cand_cap,
    uint32_t *file_snap, size_t file_snap_cap,
    uint32_t *pos_fids, uint32_t *pos_fids_tmp,
    size_t *pos_idx_tmp, size_t pos_cap,
    uk_ma_pgcache64_t *w) {
  if (!w) return -1;
  uint64_t core = 0;
  if (!fair_files && !fair_counts && !fair_totals &&
      !fair_offsets && !fair_next && !fair_pos &&
      !fair_taken) {
    if (fair_cap > 64 || wb_cap > 64) return -1;
    fair_files = w->fair_files_fb;
    fair_counts = w->fair_counts_fb;
    fair_totals = w->fair_totals_fb;
    fair_offsets = w->fair_offsets_fb;
    fair_next = w->fair_next_fb;
    fair_pos = w->fair_pos_fb;
    fair_taken = w->fair_taken_fb;
    fair_cap = 64;
    core++;
  }
  if (!weights) {
    if (weight_cap > 64) return -1;
    weights = w->weights_fb;
    weight_cap = 64;
    core++;
  }
  if (!file_hash) {
    if (UK_NFILE > 32 || file_hash_cap > 64) return -1;
    file_hash = w->file_hash_fb;
    file_hash_cap = 64;
    core++;
  }
  if (!key_hash) {
    if (index_cap > 32 || key_hash_cap > 64) return -1;
    key_hash = w->key_hash_fb;
    key_hash_cap = 64;
    core++;
  }
  if (uk_ma_pgcache63_open(scratch, scratch_len, hist, spare_pct,
                           uni_nodes, uni_cap, entries, entry_cap,
                           capacity, slots, slot_cap, wb, wb_cap,
                           ra_min, ra_max, ra_init, batch,
                           batch_cap, index, index_cap, files,
                           UK_NFILE, file_hash, file_hash_cap,
                           key_hash, key_hash_cap, fair_files,
                           fair_counts, fair_totals, fair_offsets,
                           fair_next, fair_pos, fair_taken,
                           fair_cap, fair_hash, fair_hash_cap,
                           weights, weight_cap, radix_files,
                           radix_totals, radix_cap, cand_keys,
                           cand_was, cand_cap, file_snap,
                           file_snap_cap, pos_fids, pos_fids_tmp,
                           pos_idx_tmp, pos_cap, &w->w))
    return -1;
  w->decay_eighth = 0;
  w->core_fallbacks = core;
  return 0;
}
static inline int uk_ma_pgcache64_insert(
    uk_ma_pgcache64_t *w, uint64_t key, uint64_t val,
    int dirty) {
  if (!w) return -1;
  return uk_ma_pgcache63_insert(&w->w, key, val, dirty);
}
static inline int uk_ma_pgcache64_mark_dirty(
    uk_ma_pgcache64_t *w, uint64_t key, uint64_t val) {
  if (!w) return -1;
  return uk_ma_pgcache63_mark_dirty(&w->w, key, val);
}
static inline int uk_ma_pgcache64_flush(
    uk_ma_pgcache64_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache63_flush(&w->w, key);
}
static inline int uk_ma_pgcache64_erase(
    uk_ma_pgcache64_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache63_erase(&w->w, key);
}
static inline int uk_ma_pgcache64_find(
    uk_ma_pgcache64_t *w, uint64_t key, uint64_t *val) {
  if (!w) return -1;
  return uk_ma_pgcache63_find(&w->w, key, val);
}
static inline int uk_ma_pgcache64_flush_all(
    uk_ma_pgcache64_t *w, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache63_flush_all(&w->w, out_n);
}
static inline int uk_ma_pgcache64_wb_drain(
    uk_ma_pgcache64_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache63_wb_drain(&w->w, out, out_cap, out_n);
}
static inline int uk_ma_pgcache64_pin(
    uk_ma_pgcache64_t *w, uint64_t key, int pinned) {
  if (!w) return -1;
  return uk_ma_pgcache63_pin(&w->w, key, pinned);
}
static inline int uk_ma_pgcache64_evict_prefix(
    uk_ma_pgcache64_t *w, uint32_t file_id, size_t max_evict,
    uint64_t *out_keys, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache63_evict_prefix(&w->w, file_id,
                                      max_evict, out_keys,
                                      out_n);
}
static inline int uk_ma_pgcache64_set_capacity(
    uk_ma_pgcache64_t *w, size_t capacity) {
  if (!w) return -1;
  return uk_ma_pgcache63_set_capacity(&w->w, capacity);
}
static inline int uk_ma_pgcache64_wb_batch(
    uk_ma_pgcache64_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache63_wb_batch(&w->w, out, out_cap, out_n, st);
}
static inline int uk_ma_pgcache64_wb_batch_quota(
    uk_ma_pgcache64_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache55_quota_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache63_wb_batch_quota(&w->w, per_file_cap, out,
                                        out_cap, out_n, st);
}
static inline int uk_ma_pgcache64_flush_sorted(
    uk_ma_pgcache64_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache63_flush_sorted(&w->w, out, out_cap,
                                      out_n, st);
}
static inline int uk_ma_pgcache64_set_weight(
    uk_ma_pgcache64_t *w, uint32_t file_id, unsigned weight) {
  if (!w) return -1;
  return uk_ma_pgcache63_set_weight(&w->w, file_id, weight);
}
static inline unsigned uk_ma_pgcache64_weight_of(
    const uk_ma_pgcache64_t *w, uint32_t file_id) {
  return uk_ma_pgcache63_weight_of(&w->w, file_id);
}
static inline long uk_ma_pgcache64_file_window(
    uk_ma_pgcache64_t *w, uint32_t file_id) {
  if (!w) return -1;
  return uk_ma_pgcache63_file_window(&w->w, file_id);
}
static inline int uk_ma_pgcache64_indexed(
    uk_ma_pgcache64_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache63_indexed(&w->w, key);
}
static inline int uk_ma_pgcache64_access(
    uk_ma_pgcache64_t *w, uint32_t file_id, uint32_t page,
    uint64_t val_if_miss, uint64_t *val_out,
    uint64_t *ra_keys, size_t ra_cap, size_t *ra_n,
    size_t *ra_cur_out) {
  if (!w) return -1;
  return uk_ma_pgcache63_access(&w->w, file_id, page,
                                val_if_miss, val_out,
                                ra_keys, ra_cap, ra_n,
                                ra_cur_out);
}
/* Weighted fair quota batch, merged distinct+position
 * radix, quota-normalized graded weights and
 * eighth-quota decay tier (see header). Selection,
 * cursor and refusal semantics are phase63's: rc 0,
 * -1 bad/refused with nothing drained, cursor
 * unchanged, no adaptation. */
static inline int uk_ma_pgcache64_wb_batch_wfair(
    uk_ma_pgcache64_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache64_fair_stats_t *st) {
  if (!w || !per_file_cap || !out || !out_n || !st) return -1;
  uk_ma_pgcache63_t *w63 = &w->w;
  uk_ma_pgcache62_t *w62 = &w63->w;
  uk_ma_pgcache61_t *w61 = &w62->w;
  uk_ma_pgcache60_t *w60 = &w61->w;
  uk_ma_pgcache59_t *w59 = &w60->w;
  uk_ma_pgcache58_t *c = &w59->w;
  uk_ma_pgcache53_t *cc = &c->w.w.w;
  /* one collect scan of (fid, ring pos) pairs; a second
   * distinct fid makes the ring multi-file */
  size_t nwb = cc->wb_count;
  int multi = 0;
  for (size_t pos = 0; pos < nwb; pos++) {
    c->fair_steps++;
    uint32_t fid =
        (uint32_t)(cc->wb[(cc->wb_head + pos) % cc->wb_cap]
                       .key >>
                   32);
    w60->pos_fids[pos] = fid;
    c->fair_pos[pos] = pos;
    if (pos && fid != w60->pos_fids[0]) multi = 1;
  }
  size_t nfiles = 0;
  if (multi) {
    /* one stable radix sort of the pairs; distinct,
     * totals and positions all derive from its runs */
    for (unsigned pass = 0; pass < 4; pass++) {
      size_t count[256];
      for (size_t i = 0; i < 256; i++) count[i] = 0;
      uint32_t *src_f = pass % 2 ? w60->pos_fids_tmp
                                 : w60->pos_fids;
      size_t *src_p = pass % 2 ? w60->pos_idx_tmp
                               : c->fair_pos;
      uint32_t *dst_f = pass % 2 ? w60->pos_fids
                                 : w60->pos_fids_tmp;
      size_t *dst_p = pass % 2 ? c->fair_pos
                               : w60->pos_idx_tmp;
      for (size_t i = 0; i < nwb; i++)
        count[(src_f[i] >> (8 * pass)) & 255]++;
      size_t o2 = 0;
      for (size_t i = 0; i < 256; i++) {
        size_t n = count[i];
        count[i] = o2;
        o2 += n;
      }
      for (size_t i = 0; i < nwb; i++) {
        size_t at = count[(src_f[i] >> (8 * pass)) & 255]++;
        dst_f[at] = src_f[i];
        dst_p[at] = src_p[i];
      }
      w61->merged_radix_passes++;
      w61->merged_radix_steps += nwb + 256;
      c->fair_steps += nwb + 256;
    }
    for (size_t pos = 0; pos < nwb; pos++) {
      c->fair_steps++;
      uint32_t fid = w60->pos_fids[pos];
      if (!pos || fid != c->fair_files[nfiles - 1]) {
        c->fair_files[nfiles] = fid;
        c->fair_totals[nfiles] = 1;
        nfiles++;
      } else {
        c->fair_totals[nfiles - 1]++;
      }
    }
  } else {
    w61->merged_skips++;
    if (nwb) {
      c->fair_files[0] = w60->pos_fids[0];
      c->fair_totals[0] = nwb;
      nfiles = 1;
    }
  }
  /* prefix offsets over the distinct files */
  size_t off = 0;
  for (size_t i = 0; i < nfiles; i++) {
    c->fair_offsets[i] = off;
    c->fair_next[i] = off;
    c->fair_counts[i] = 0;
    off += c->fair_totals[i];
  }
  size_t start = 0;
  if (c->have_cursor && nfiles) {
    while (start < nfiles && c->fair_files[start] <= c->cursor)
      start++;
    if (start == nfiles) start = 0;
  }
  size_t n = 0, rounds = 0, max_weight = 0;
  long last_served = -1;
  for (;;) {
    if (n >= c->w.w.batch_cap) break;
    size_t served = 0;
    for (size_t fi = 0; fi < nfiles; fi++) {
      if (n >= c->w.w.batch_cap) break;
      c->fair_steps++;
      size_t idx = (start + fi) % nfiles;
      uint32_t fid = c->fair_files[idx];
      unsigned weight = uk_ma_pgcache58_weight_of(c, fid);
      if (weight > max_weight) max_weight = weight;
      size_t take = 0;
      while (take < weight &&
             c->fair_counts[idx] < per_file_cap &&
             c->fair_counts[idx] < c->fair_totals[idx] &&
             n < c->w.w.batch_cap) {
        size_t pos = c->fair_pos[c->fair_next[idx]++];
        uk_ma_pgcache53_wb_t e =
            cc->wb[(cc->wb_head + pos) % cc->wb_cap];
        c->w.w.batch[n].key = e.key;
        c->w.w.batch[n].val = e.val;
        c->w.w.batch[n].seq = pos;
        n++;
        take++;
        served++;
        last_served = (long)fid;
        c->fair_counts[idx]++;
        c->fair_steps++;
      }
    }
    if (!served) break;
    rounds++;
  }
  if (out_cap < n) return -1;
  size_t deferred_quota = 0, deferred_cap = 0, files = 0;
  for (size_t i = 0; i < nfiles; i++) {
    size_t deferred = c->fair_totals[i] - c->fair_counts[i];
    if (c->fair_counts[i]) files++;
    if (c->fair_counts[i] >= per_file_cap)
      deferred_quota += deferred;
    else
      deferred_cap += deferred;
  }
  for (size_t i = 0; i < n; i++)
    c->fair_taken[c->w.w.batch[i].seq] = 1;
  size_t keep = 0;
  for (size_t pos = 0; pos < cc->wb_count; pos++) {
    c->fair_steps++;
    if (!c->fair_taken[pos])
      cc->wb[keep++] = cc->wb[(cc->wb_head + pos) % cc->wb_cap];
  }
  for (size_t i = 0; i < n; i++)
    c->fair_taken[c->w.w.batch[i].seq] = 0;
  cc->wb_head = 0;
  cc->wb_count = keep;
  cc->wb_drained += n;
  uk_ma_pgcache54_sort(c->w.w.batch, n);
  uk_ma_pgcache54_batch_stats_t bst;
  *out_n = uk_ma_pgcache54_emit(c->w.w.batch, n, out, &bst);
  st->in = bst.in;
  st->out = bst.out;
  st->coalesced = bst.coalesced;
  st->runs = bst.runs;
  st->max_run = bst.max_run;
  st->seek_saved = bst.seek_saved;
  st->files = files;
  st->deferred_quota = deferred_quota;
  st->deferred_cap = deferred_cap;
  st->rounds = rounds;
  st->max_weight = max_weight;
  if (last_served >= 0) {
    c->cursor = (uint32_t)last_served;
    c->have_cursor = 1;
    c->cursor_advances++;
  }
  st->cursor = c->have_cursor ? (long)c->cursor : -1;
  c->fair_batches++;
  c->fair_in += st->in;
  c->fair_out += st->out;
  c->fair_coalesced += st->coalesced;
  c->fair_runs += st->runs;
  c->fair_deferred += deferred_quota + deferred_cap;
  c->fair_rounds += rounds;
  /* quota-normalized graded gains (phase61) and decay
   * (see header); empty batch adapts nothing */
  if (n) {
    for (size_t i = 0; i < nfiles; i++) {
      size_t deferred = c->fair_totals[i] - c->fair_counts[i];
      uk_ma_pgcache58_weight_t *s =
          uk_ma_pgcache58_weight_slot(c, c->fair_files[i],
                                      deferred > 0);
      if (!s) {
        if (deferred > 0) c->adapt_skipped++;
        continue;
      }
      if (deferred > 0) {
        size_t ratio = deferred / per_file_cap;
        unsigned step = ratio >= 4 ? 4 : ratio >= 1 ? 2 : 1;
        if (step == 4) w59->adapt_tier4++;
        else if (step == 2) w59->adapt_tier2++;
        unsigned room = 16 - s->cur;
        unsigned up = step < room ? step : room;
        s->cur = (uint8_t)(s->cur + up);
        c->adapt_ups += up;
      } else if (c->fair_counts[i] && s->cur > s->base) {
        unsigned step =
            (s->cur - s->base >= 4 &&
             8 * c->fair_counts[i] >= per_file_cap)
                ? 2
                : 1;
        if (step == 2) {
          w61->decay_fast++;
          if (2 * c->fair_counts[i] >= per_file_cap &&
              c->fair_counts[i] < per_file_cap)
            w62->decay_half++;
          else if (4 * c->fair_counts[i] >= per_file_cap &&
                   2 * c->fair_counts[i] < per_file_cap)
            w63->decay_quarter++;
          else if (4 * c->fair_counts[i] < per_file_cap)
            w->decay_eighth++;
        }
        s->cur = (uint8_t)(s->cur - step);
        c->adapt_downs += step;
      }
    }
  }
  return 0;
}
typedef struct {
  uk_ma_pgcache63_report_t inner;
  uint64_t decay_eighth, core_fallbacks;
  uint64_t identity_merged_checks;
  uint64_t identity_merged_mismatches;
} uk_ma_pgcache64_report_t;
static inline void uk_ma_pgcache64_report(
    const uk_ma_pgcache64_t *w, uk_ma_pgcache64_report_t *rep) {
  uk_ma_pgcache63_report(&w->w, &rep->inner);
  rep->decay_eighth = w->decay_eighth;
  rep->core_fallbacks = w->core_fallbacks;
  rep->identity_merged_checks =
      rep->inner.inner.inner.inner.identity_checks +
      rep->inner.inner.file_identity_checks;
  rep->identity_merged_mismatches =
      rep->inner.inner.inner.inner.identity_mismatches +
      rep->inner.inner.file_identity_mismatches;
}

/* ---- phase65: state-table and ART-scratch small embed,
 * full-default small open closure ----
 * Candidate 2 continued from phase64 (load still not a
 * sustained dedicated low window, so no Barrett/Montgomery
 * throughput verdict). uk_ma_pgcache65_* wraps phase64:
 * - State-table small embed: open also accepts NULL
 *   entries, NULL slots, NULL wb, NULL batch, NULL index
 *   and NULL files, substituting embedded state tables
 *   (64 entries, 128 slots, 64 wb, 64 batch, 64 index,
 *   64 files). The requested caps are passed inward
 *   unchanged, never expanded, so cross-cap checks
 *   (capacity <= entry_cap, slot_cap pow2 >= 2*capacity,
 *   index_cap >= entry_cap) keep their inner meaning;
 *   a NULL request above the embedded size refuses
 *   loudly before the inner open touches anything,
 *   leaving a live cache untouched. Supplied-but-
 *   undersized tables keep the inner loud refusal.
 *   Substitutions count in state_fallbacks.
 * - ART scratch layering: open also accepts NULL typed-
 *   pool scratch and NULL uniform nodes, substituting
 *   an embedded 32KiB 16-aligned scratch and 64 uniform
 *   nodes. The scratch substitution is taken only when
 *   the forecast plan for hist/spare_pct fits the
 *   embedded scratch (exact plan bytes, no cap is lied
 *   about) and the requested scratch_len does not exceed
 *   it; a larger forecast or scratch_len, or uni_cap
 *   above 64, refuses loudly before the inner open.
 *   Substitutions count in art_fallbacks.
 * - Together with the phase62/63 scratch fallbacks and
 *   the phase64 core tables, a small cache (entry_cap
 *   <= 64, slot_cap <= 128, wb/batch/index/file caps
 *   <= 64, fair_cap <= 64, ra_max <= 63, UK_NFILE
 *   <= 32 for the file-hash embed, forecast scratch
 *   <= 32KiB, uni_cap <= 64) opens with every caller
 *   array NULL. All operations delegate to phase64, so
 *   decay tiers and identity counting are unchanged.
 * Model-layer algorithm core, single threaded; not wired
 * into page cache/mmap/guest hot paths. Clean-room. */
typedef struct {
  uk_ma_pgcache64_t w;
  uk_ma_pgcache52_entry_t entries_fb[64];
  uk_ma_pgcache53_slot_t slots_fb[128];
  uk_ma_pgcache53_wb_t wb_fb[64];
  uk_ma_pgcache54_batch_t batch_fb[64];
  uint64_t index_fb[64];
  uk_ma_pgcache55_file_t files_fb[64];
  _Alignas(16) uint8_t scratch_fb[32768];
  uk_ma_artc_node_t uni_fb[64];
  uint64_t state_fallbacks, art_fallbacks;
} uk_ma_pgcache65_t;
typedef uk_ma_pgcache64_fair_stats_t uk_ma_pgcache65_fair_stats_t;
static inline int uk_ma_pgcache65_open(
    uint8_t *scratch, size_t scratch_len, const size_t hist[5],
    unsigned spare_pct, uk_ma_artc_node_t *uni_nodes,
    size_t uni_cap, uk_ma_pgcache52_entry_t *entries,
    size_t entry_cap, size_t capacity,
    uk_ma_pgcache53_slot_t *slots, size_t slot_cap,
    uk_ma_pgcache53_wb_t *wb, size_t wb_cap,
    size_t ra_min, size_t ra_max, size_t ra_init,
    uk_ma_pgcache54_batch_t *batch, size_t batch_cap,
    uint64_t *index, size_t index_cap,
    uk_ma_pgcache55_file_t *files, size_t UK_NFILE,
    uk_ma_pgcache58_file_hash_t *file_hash, size_t file_hash_cap,
    uk_ma_pgcache58_key_hash_t *key_hash, size_t key_hash_cap,
    uint32_t *fair_files, size_t *fair_counts,
    size_t *fair_totals, size_t *fair_offsets,
    size_t *fair_next, size_t *fair_pos, uint8_t *fair_taken,
    size_t fair_cap,
    uk_ma_pgcache58_fair_hash_t *fair_hash, size_t fair_hash_cap,
    uk_ma_pgcache58_weight_t *weights, size_t weight_cap,
    uint32_t *radix_files, size_t *radix_totals, size_t radix_cap,
    uint64_t *cand_keys, uint8_t *cand_was, size_t cand_cap,
    uint32_t *file_snap, size_t file_snap_cap,
    uint32_t *pos_fids, uint32_t *pos_fids_tmp,
    size_t *pos_idx_tmp, size_t pos_cap,
    uk_ma_pgcache65_t *w) {
  if (!w) return -1;
  uint64_t state = 0, art = 0;
  if (!entries) {
    if (entry_cap > 64) return -1;
    entries = w->entries_fb;
    state++;
  }
  if (!slots) {
    if (slot_cap > 128) return -1;
    slots = w->slots_fb;
    state++;
  }
  if (!wb) {
    if (wb_cap > 64) return -1;
    wb = w->wb_fb;
    state++;
  }
  if (!batch) {
    if (batch_cap > 64) return -1;
    batch = w->batch_fb;
    state++;
  }
  if (!index) {
    if (index_cap > 64) return -1;
    index = w->index_fb;
    state++;
  }
  if (!files) {
    if (UK_NFILE > 64) return -1;
    files = w->files_fb;
    state++;
  }
  if (!scratch) {
    size_t plan_slots[5], need = 0, uniform = 0;
    if (scratch_len > sizeof w->scratch_fb) return -1;
    if (uk_ma_tpool_plan(hist, spare_pct, plan_slots, &need,
                         &uniform))
      return -1;
    if (need > sizeof w->scratch_fb) return -1;
    scratch = w->scratch_fb;
    scratch_len = sizeof w->scratch_fb;
    art++;
  }
  if (!uni_nodes) {
    if (uni_cap > 64) return -1;
    uni_nodes = w->uni_fb;
    art++;
  }
  if (uk_ma_pgcache64_open(scratch, scratch_len, hist, spare_pct,
                           uni_nodes, uni_cap, entries, entry_cap,
                           capacity, slots, slot_cap, wb, wb_cap,
                           ra_min, ra_max, ra_init, batch,
                           batch_cap, index, index_cap, files,
                           UK_NFILE, file_hash, file_hash_cap,
                           key_hash, key_hash_cap, fair_files,
                           fair_counts, fair_totals, fair_offsets,
                           fair_next, fair_pos, fair_taken,
                           fair_cap, fair_hash, fair_hash_cap,
                           weights, weight_cap, radix_files,
                           radix_totals, radix_cap, cand_keys,
                           cand_was, cand_cap, file_snap,
                           file_snap_cap, pos_fids, pos_fids_tmp,
                           pos_idx_tmp, pos_cap, &w->w))
    return -1;
  w->state_fallbacks = state;
  w->art_fallbacks = art;
  return 0;
}
static inline int uk_ma_pgcache65_insert(
    uk_ma_pgcache65_t *w, uint64_t key, uint64_t val,
    int dirty) {
  if (!w) return -1;
  return uk_ma_pgcache64_insert(&w->w, key, val, dirty);
}
static inline int uk_ma_pgcache65_mark_dirty(
    uk_ma_pgcache65_t *w, uint64_t key, uint64_t val) {
  if (!w) return -1;
  return uk_ma_pgcache64_mark_dirty(&w->w, key, val);
}
static inline int uk_ma_pgcache65_flush(
    uk_ma_pgcache65_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache64_flush(&w->w, key);
}
static inline int uk_ma_pgcache65_erase(
    uk_ma_pgcache65_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache64_erase(&w->w, key);
}
static inline int uk_ma_pgcache65_find(
    uk_ma_pgcache65_t *w, uint64_t key, uint64_t *val) {
  if (!w) return -1;
  return uk_ma_pgcache64_find(&w->w, key, val);
}
static inline int uk_ma_pgcache65_flush_all(
    uk_ma_pgcache65_t *w, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache64_flush_all(&w->w, out_n);
}
static inline int uk_ma_pgcache65_wb_drain(
    uk_ma_pgcache65_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache64_wb_drain(&w->w, out, out_cap, out_n);
}
static inline int uk_ma_pgcache65_pin(
    uk_ma_pgcache65_t *w, uint64_t key, int pinned) {
  if (!w) return -1;
  return uk_ma_pgcache64_pin(&w->w, key, pinned);
}
static inline int uk_ma_pgcache65_evict_prefix(
    uk_ma_pgcache65_t *w, uint32_t file_id, size_t max_evict,
    uint64_t *out_keys, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache64_evict_prefix(&w->w, file_id,
                                      max_evict, out_keys,
                                      out_n);
}
static inline int uk_ma_pgcache65_set_capacity(
    uk_ma_pgcache65_t *w, size_t capacity) {
  if (!w) return -1;
  return uk_ma_pgcache64_set_capacity(&w->w, capacity);
}
static inline int uk_ma_pgcache65_wb_batch(
    uk_ma_pgcache65_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache64_wb_batch(&w->w, out, out_cap, out_n, st);
}
static inline int uk_ma_pgcache65_wb_batch_quota(
    uk_ma_pgcache65_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache55_quota_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache64_wb_batch_quota(&w->w, per_file_cap, out,
                                        out_cap, out_n, st);
}
static inline int uk_ma_pgcache65_flush_sorted(
    uk_ma_pgcache65_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache64_flush_sorted(&w->w, out, out_cap,
                                      out_n, st);
}
static inline int uk_ma_pgcache65_set_weight(
    uk_ma_pgcache65_t *w, uint32_t file_id, unsigned weight) {
  if (!w) return -1;
  return uk_ma_pgcache64_set_weight(&w->w, file_id, weight);
}
static inline unsigned uk_ma_pgcache65_weight_of(
    const uk_ma_pgcache65_t *w, uint32_t file_id) {
  return uk_ma_pgcache64_weight_of(&w->w, file_id);
}
static inline long uk_ma_pgcache65_file_window(
    uk_ma_pgcache65_t *w, uint32_t file_id) {
  if (!w) return -1;
  return uk_ma_pgcache64_file_window(&w->w, file_id);
}
static inline int uk_ma_pgcache65_indexed(
    uk_ma_pgcache65_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache64_indexed(&w->w, key);
}
static inline int uk_ma_pgcache65_access(
    uk_ma_pgcache65_t *w, uint32_t file_id, uint32_t page,
    uint64_t val_if_miss, uint64_t *val_out,
    uint64_t *ra_keys, size_t ra_cap, size_t *ra_n,
    size_t *ra_cur_out) {
  if (!w) return -1;
  return uk_ma_pgcache64_access(&w->w, file_id, page,
                                val_if_miss, val_out,
                                ra_keys, ra_cap, ra_n,
                                ra_cur_out);
}
static inline int uk_ma_pgcache65_wb_batch_wfair(
    uk_ma_pgcache65_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache65_fair_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache64_wb_batch_wfair(&w->w, per_file_cap, out,
                                        out_cap, out_n, st);
}
typedef struct {
  uk_ma_pgcache64_report_t inner;
  uint64_t state_fallbacks, art_fallbacks;
} uk_ma_pgcache65_report_t;
static inline void uk_ma_pgcache65_report(
    const uk_ma_pgcache65_t *w, uk_ma_pgcache65_report_t *rep) {
  uk_ma_pgcache64_report(&w->w, &rep->inner);
  rep->state_fallbacks = w->state_fallbacks;
  rep->art_fallbacks = w->art_fallbacks;
}

/* ---- phase66: embedded 64/128 two-tier sizing,
 * 128-tier full-default open, exhaustion pinning ----
 * Candidate 2 from phase65 (load still not a sustained
 * dedicated low window, so no Barrett/Montgomery
 * throughput verdict). uk_ma_pgcache66_* wraps phase65
 * and supplies a second embedded tier for every caller
 * array group (17 groups): entries/wb/batch/index/files
 * 128, slots 256, file/key/fair hashes 256, fair/
 * weights/radix/cand/file-snap/pos 128, an embedded
 * 64KiB 16-aligned ART scratch (taken only when the
 * forecast plan for hist/spare fits it and the
 * requested scratch_len does not exceed it) and 128
 * uniform nodes. Requested caps are passed inward
 * unchanged for the state tables, never expanded, so
 * cross-cap checks keep their inner meaning; groups
 * whose cap the inner layers set from the embedded
 * size (fair/weights/hashes/radix/cand/file-snap/pos)
 * follow that same convention at the 128 size. A NULL
 * request above the 128 tier refuses loudly before the
 * inner open touches anything, leaving a live cache
 * untouched; partially NULL groups keep the inner loud
 * refusal; supplied arrays pass through unchanged.
 * Substitutions count in tier_fallbacks, distinct from
 * the inner scratch/core/state/art counters, which
 * stay 0 for groups the tier supplies. Together with
 * the phase65 64 tier this gives two embedded sizes:
 * small caches open on the 64 tier, medium caches
 * (entry_cap <= 128, slot_cap <= 256, wb/batch/index/
 * file/fair caps <= 128, ra_max <= 64 (inner bound), forecast
 * scratch <= 64KiB, uni_cap <= 128) open with every
 * caller array NULL on the 128 tier. Exhaustion face
 * pinned by the gate: a tiny forecast exhausts the
 * typed pool, the index switches one-way to the
 * uniform pool, the uniform pool fills and further
 * inserts refuse loudly with contents unchanged;
 * erasing one entry frees enough nodes for the
 * refused key to insert. All operations delegate to
 * phase65, so decay tiers and identity counting are
 * unchanged. Model-layer algorithm core, single
 * threaded; not wired into page cache/mmap/guest hot
 * paths. Clean-room. */
typedef struct {
  uk_ma_pgcache65_t w;
  uk_ma_pgcache52_entry_t entries_fb[128];
  uk_ma_pgcache53_slot_t slots_fb[256];
  uk_ma_pgcache53_wb_t wb_fb[128];
  uk_ma_pgcache54_batch_t batch_fb[128];
  uint64_t index_fb[128];
  uk_ma_pgcache55_file_t files_fb[128];
  uk_ma_pgcache58_file_hash_t file_hash_fb[256];
  uk_ma_pgcache58_key_hash_t key_hash_fb[256];
  uint32_t fair_files_fb[128];
  size_t fair_counts_fb[128];
  size_t fair_totals_fb[128];
  size_t fair_offsets_fb[128];
  size_t fair_next_fb[128];
  size_t fair_pos_fb[128];
  uint8_t fair_taken_fb[128];
  uk_ma_pgcache58_fair_hash_t fair_hash_fb[256];
  uk_ma_pgcache58_weight_t weights_fb[128];
  uint32_t radix_files_fb[128];
  size_t radix_totals_fb[128];
  uint64_t cand_keys_fb[128];
  uint8_t cand_was_fb[128];
  uint32_t file_snap_fb[128];
  uint32_t pos_fids_fb[128];
  uint32_t pos_fids_tmp_fb[128];
  size_t pos_idx_tmp_fb[128];
  _Alignas(16) uint8_t scratch_fb[65536];
  uk_ma_artc_node_t uni_fb[128];
  uint64_t tier_fallbacks;
} uk_ma_pgcache66_t;
typedef uk_ma_pgcache65_fair_stats_t uk_ma_pgcache66_fair_stats_t;
static inline int uk_ma_pgcache66_open(
    uint8_t *scratch, size_t scratch_len, const size_t hist[5],
    unsigned spare_pct, uk_ma_artc_node_t *uni_nodes,
    size_t uni_cap, uk_ma_pgcache52_entry_t *entries,
    size_t entry_cap, size_t capacity,
    uk_ma_pgcache53_slot_t *slots, size_t slot_cap,
    uk_ma_pgcache53_wb_t *wb, size_t wb_cap,
    size_t ra_min, size_t ra_max, size_t ra_init,
    uk_ma_pgcache54_batch_t *batch, size_t batch_cap,
    uint64_t *index, size_t index_cap,
    uk_ma_pgcache55_file_t *files, size_t UK_NFILE,
    uk_ma_pgcache58_file_hash_t *file_hash, size_t file_hash_cap,
    uk_ma_pgcache58_key_hash_t *key_hash, size_t key_hash_cap,
    uint32_t *fair_files, size_t *fair_counts,
    size_t *fair_totals, size_t *fair_offsets,
    size_t *fair_next, size_t *fair_pos, uint8_t *fair_taken,
    size_t fair_cap,
    uk_ma_pgcache58_fair_hash_t *fair_hash, size_t fair_hash_cap,
    uk_ma_pgcache58_weight_t *weights, size_t weight_cap,
    uint32_t *radix_files, size_t *radix_totals, size_t radix_cap,
    uint64_t *cand_keys, uint8_t *cand_was, size_t cand_cap,
    uint32_t *file_snap, size_t file_snap_cap,
    uint32_t *pos_fids, uint32_t *pos_fids_tmp,
    size_t *pos_idx_tmp, size_t pos_cap,
    uk_ma_pgcache66_t *w) {
  if (!w) return -1;
  uint64_t tier = 0;
  if (!scratch) {
    size_t plan_slots[5], need = 0, uniform = 0;
    if (scratch_len > sizeof w->scratch_fb) return -1;
    if (uk_ma_tpool_plan(hist, spare_pct, plan_slots, &need,
                         &uniform))
      return -1;
    if (need > sizeof w->scratch_fb) return -1;
    scratch = w->scratch_fb;
    scratch_len = sizeof w->scratch_fb;
    tier++;
  }
  if (!uni_nodes) {
    if (uni_cap > 128) return -1;
    uni_nodes = w->uni_fb;
    tier++;
  }
  if (!entries) {
    if (entry_cap > 128) return -1;
    entries = w->entries_fb;
    tier++;
  }
  if (!slots) {
    if (slot_cap > 256) return -1;
    slots = w->slots_fb;
    tier++;
  }
  if (!wb) {
    if (wb_cap > 128) return -1;
    wb = w->wb_fb;
    tier++;
  }
  if (!batch) {
    if (batch_cap > 128) return -1;
    batch = w->batch_fb;
    tier++;
  }
  if (!index) {
    if (index_cap > 128) return -1;
    index = w->index_fb;
    tier++;
  }
  if (!files) {
    if (UK_NFILE > 128) return -1;
    files = w->files_fb;
    tier++;
  }
  if (!file_hash) {
    if (UK_NFILE > 128 || file_hash_cap > 256) return -1;
    file_hash = w->file_hash_fb;
    file_hash_cap = 256;
    tier++;
  }
  if (!key_hash) {
    if (index_cap > 128 || key_hash_cap > 256) return -1;
    key_hash = w->key_hash_fb;
    key_hash_cap = 256;
    tier++;
  }
  if (!fair_files && !fair_counts && !fair_totals &&
      !fair_offsets && !fair_next && !fair_pos &&
      !fair_taken) {
    if (fair_cap > 128 || wb_cap > 128) return -1;
    fair_files = w->fair_files_fb;
    fair_counts = w->fair_counts_fb;
    fair_totals = w->fair_totals_fb;
    fair_offsets = w->fair_offsets_fb;
    fair_next = w->fair_next_fb;
    fair_pos = w->fair_pos_fb;
    fair_taken = w->fair_taken_fb;
    fair_cap = 128;
    tier++;
  }
  if (!fair_hash) {
    if (wb_cap > 128 || fair_hash_cap > 256) return -1;
    fair_hash = w->fair_hash_fb;
    fair_hash_cap = 256;
    tier++;
  }
  if (!weights) {
    if (weight_cap > 128) return -1;
    weights = w->weights_fb;
    weight_cap = 128;
    tier++;
  }
  if (!radix_files && !radix_totals) {
    if (fair_cap > 128) return -1;
    radix_files = w->radix_files_fb;
    radix_totals = w->radix_totals_fb;
    radix_cap = 128;
    tier++;
  }
  if (!cand_keys && !cand_was) {
    if (ra_max > 64) return -1;
    cand_keys = w->cand_keys_fb;
    cand_was = w->cand_was_fb;
    cand_cap = 128;
    tier++;
  }
  if (!file_snap) {
    if (UK_NFILE > 128) return -1;
    file_snap = w->file_snap_fb;
    file_snap_cap = 128;
    tier++;
  }
  if (!pos_fids && !pos_fids_tmp && !pos_idx_tmp) {
    if (fair_cap > 128 || wb_cap > 128) return -1;
    pos_fids = w->pos_fids_fb;
    pos_fids_tmp = w->pos_fids_tmp_fb;
    pos_idx_tmp = w->pos_idx_tmp_fb;
    pos_cap = 128;
    tier++;
  }
  if (uk_ma_pgcache65_open(scratch, scratch_len, hist, spare_pct,
                           uni_nodes, uni_cap, entries, entry_cap,
                           capacity, slots, slot_cap, wb, wb_cap,
                           ra_min, ra_max, ra_init, batch,
                           batch_cap, index, index_cap, files,
                           UK_NFILE, file_hash, file_hash_cap,
                           key_hash, key_hash_cap, fair_files,
                           fair_counts, fair_totals, fair_offsets,
                           fair_next, fair_pos, fair_taken,
                           fair_cap, fair_hash, fair_hash_cap,
                           weights, weight_cap, radix_files,
                           radix_totals, radix_cap, cand_keys,
                           cand_was, cand_cap, file_snap,
                           file_snap_cap, pos_fids, pos_fids_tmp,
                           pos_idx_tmp, pos_cap, &w->w))
    return -1;
  w->tier_fallbacks = tier;
  return 0;
}
static inline int uk_ma_pgcache66_insert(
    uk_ma_pgcache66_t *w, uint64_t key, uint64_t val,
    int dirty) {
  if (!w) return -1;
  return uk_ma_pgcache65_insert(&w->w, key, val, dirty);
}
static inline int uk_ma_pgcache66_mark_dirty(
    uk_ma_pgcache66_t *w, uint64_t key, uint64_t val) {
  if (!w) return -1;
  return uk_ma_pgcache65_mark_dirty(&w->w, key, val);
}
static inline int uk_ma_pgcache66_flush(
    uk_ma_pgcache66_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache65_flush(&w->w, key);
}
static inline int uk_ma_pgcache66_erase(
    uk_ma_pgcache66_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache65_erase(&w->w, key);
}
static inline int uk_ma_pgcache66_find(
    uk_ma_pgcache66_t *w, uint64_t key, uint64_t *val) {
  if (!w) return -1;
  return uk_ma_pgcache65_find(&w->w, key, val);
}
static inline int uk_ma_pgcache66_flush_all(
    uk_ma_pgcache66_t *w, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache65_flush_all(&w->w, out_n);
}
static inline int uk_ma_pgcache66_wb_drain(
    uk_ma_pgcache66_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache65_wb_drain(&w->w, out, out_cap, out_n);
}
static inline int uk_ma_pgcache66_pin(
    uk_ma_pgcache66_t *w, uint64_t key, int pinned) {
  if (!w) return -1;
  return uk_ma_pgcache65_pin(&w->w, key, pinned);
}
static inline int uk_ma_pgcache66_evict_prefix(
    uk_ma_pgcache66_t *w, uint32_t file_id, size_t max_evict,
    uint64_t *out_keys, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache65_evict_prefix(&w->w, file_id,
                                      max_evict, out_keys,
                                      out_n);
}
static inline int uk_ma_pgcache66_set_capacity(
    uk_ma_pgcache66_t *w, size_t capacity) {
  if (!w) return -1;
  return uk_ma_pgcache65_set_capacity(&w->w, capacity);
}
static inline int uk_ma_pgcache66_wb_batch(
    uk_ma_pgcache66_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache65_wb_batch(&w->w, out, out_cap, out_n, st);
}
static inline int uk_ma_pgcache66_wb_batch_quota(
    uk_ma_pgcache66_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache55_quota_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache65_wb_batch_quota(&w->w, per_file_cap, out,
                                        out_cap, out_n, st);
}
static inline int uk_ma_pgcache66_flush_sorted(
    uk_ma_pgcache66_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache65_flush_sorted(&w->w, out, out_cap,
                                      out_n, st);
}
static inline int uk_ma_pgcache66_set_weight(
    uk_ma_pgcache66_t *w, uint32_t file_id, unsigned weight) {
  if (!w) return -1;
  return uk_ma_pgcache65_set_weight(&w->w, file_id, weight);
}
static inline unsigned uk_ma_pgcache66_weight_of(
    const uk_ma_pgcache66_t *w, uint32_t file_id) {
  return uk_ma_pgcache65_weight_of(&w->w, file_id);
}
static inline long uk_ma_pgcache66_file_window(
    uk_ma_pgcache66_t *w, uint32_t file_id) {
  if (!w) return -1;
  return uk_ma_pgcache65_file_window(&w->w, file_id);
}
static inline int uk_ma_pgcache66_indexed(
    uk_ma_pgcache66_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache65_indexed(&w->w, key);
}
static inline int uk_ma_pgcache66_access(
    uk_ma_pgcache66_t *w, uint32_t file_id, uint32_t page,
    uint64_t val_if_miss, uint64_t *val_out,
    uint64_t *ra_keys, size_t ra_cap, size_t *ra_n,
    size_t *ra_cur_out) {
  if (!w) return -1;
  return uk_ma_pgcache65_access(&w->w, file_id, page,
                                val_if_miss, val_out,
                                ra_keys, ra_cap, ra_n,
                                ra_cur_out);
}
static inline int uk_ma_pgcache66_wb_batch_wfair(
    uk_ma_pgcache66_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache66_fair_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache65_wb_batch_wfair(&w->w, per_file_cap, out,
                                        out_cap, out_n, st);
}
typedef struct {
  uk_ma_pgcache65_report_t inner;
  uint64_t tier_fallbacks;
} uk_ma_pgcache66_report_t;
static inline void uk_ma_pgcache66_report(
    const uk_ma_pgcache66_t *w, uk_ma_pgcache66_report_t *rep) {
  uk_ma_pgcache65_report(&w->w, &rep->inner);
  rep->tier_fallbacks = w->tier_fallbacks;
}

/* ---- phase67: embedded 256 tier, switchback surfacing ----
 * Candidate 2 from phase66 (load still not a sustained
 * dedicated low window, so no Barrett/Montgomery
 * throughput verdict). uk_ma_pgcache67_* wraps phase66
 * and supplies a third embedded tier for every caller
 * array group (17 groups): entries/wb/batch/index/files
 * 256, slots 512, file/key/fair hashes 512, fair/
 * weights/radix/cand/file-snap/pos 256, an embedded
 * 128KiB 16-aligned ART scratch (taken only when the
 * forecast plan for hist/spare fits it and the
 * requested scratch_len does not exceed it) and 256
 * uniform nodes. Requested caps are passed inward
 * unchanged for the state tables, never expanded, so
 * cross-cap checks keep their inner meaning; groups
 * whose cap the inner layers set from the embedded
 * size (fair/weights/hashes/radix/cand/file-snap/pos)
 * follow that same convention at the 256 size. A NULL
 * request above the 256 tier refuses loudly before the
 * inner open touches anything, leaving a live cache
 * untouched; partially NULL groups keep the inner loud
 * refusal; supplied arrays pass through unchanged.
 * Substitutions count in tier_fallbacks, distinct from
 * the inner scratch/core/state/art counters, which
 * stay 0 for groups the tier supplies. Together with
 * the phase65 64 tier and phase66 128 tier this gives
 * three embedded sizes: small caches open on the 64
 * tier, medium on the 128 tier, larger caches
 * (entry_cap <= 256, slot_cap <= 512, wb/batch/index/
 * file/fair caps <= 256, ra_max <= 64 (inner bound), forecast
 * scratch <= 128KiB, uni_cap <= 256) open with every
 * caller array NULL on the 256 tier. Switchback
 * surfacing: uniform -> typed migration existed only
 * at the phase52 layer and was unreachable through
 * every wrapper above it; uk_ma_pgcache67_switchback
 * surfaces it at the top (rc 0 switched back, 1 not
 * switched, -1 refused with the uniform face and all
 * upper-layer key state untouched), counting
 * switchbacks/refusals and the live_bytes before/
 * after in the report. Upper layers key their slots
 * and indexes by key, not entry position, so the
 * entry re-sort inside switchback cannot corrupt
 * them; the clock hand resets (phase52 semantics).
 * All other operations delegate to
 * phase66, so decay tiers and identity counting are
 * unchanged. Model-layer algorithm core, single
 * threaded; not wired into page cache/mmap/guest hot
 * paths. Clean-room. */
typedef struct {
  uk_ma_pgcache66_t w;
  uk_ma_pgcache52_entry_t entries_fb[256];
  uk_ma_pgcache53_slot_t slots_fb[512];
  uk_ma_pgcache53_wb_t wb_fb[256];
  uk_ma_pgcache54_batch_t batch_fb[256];
  uint64_t index_fb[256];
  uk_ma_pgcache55_file_t files_fb[256];
  uk_ma_pgcache58_file_hash_t file_hash_fb[512];
  uk_ma_pgcache58_key_hash_t key_hash_fb[512];
  uint32_t fair_files_fb[256];
  size_t fair_counts_fb[256];
  size_t fair_totals_fb[256];
  size_t fair_offsets_fb[256];
  size_t fair_next_fb[256];
  size_t fair_pos_fb[256];
  uint8_t fair_taken_fb[256];
  uk_ma_pgcache58_fair_hash_t fair_hash_fb[512];
  uk_ma_pgcache58_weight_t weights_fb[256];
  uint32_t radix_files_fb[256];
  size_t radix_totals_fb[256];
  uint64_t cand_keys_fb[256];
  uint8_t cand_was_fb[256];
  uint32_t file_snap_fb[256];
  uint32_t pos_fids_fb[256];
  uint32_t pos_fids_tmp_fb[256];
  size_t pos_idx_tmp_fb[256];
  _Alignas(16) uint8_t scratch_fb[131072];
  uk_ma_artc_node_t uni_fb[256];
  uint64_t tier_fallbacks;
  uint64_t switchbacks, switchback_refused;
  size_t live_bytes_before_switchback;
  size_t live_bytes_after_switchback;
} uk_ma_pgcache67_t;
typedef uk_ma_pgcache66_fair_stats_t uk_ma_pgcache67_fair_stats_t;
static inline int uk_ma_pgcache67_open(
    uint8_t *scratch, size_t scratch_len, const size_t hist[5],
    unsigned spare_pct, uk_ma_artc_node_t *uni_nodes,
    size_t uni_cap, uk_ma_pgcache52_entry_t *entries,
    size_t entry_cap, size_t capacity,
    uk_ma_pgcache53_slot_t *slots, size_t slot_cap,
    uk_ma_pgcache53_wb_t *wb, size_t wb_cap,
    size_t ra_min, size_t ra_max, size_t ra_init,
    uk_ma_pgcache54_batch_t *batch, size_t batch_cap,
    uint64_t *index, size_t index_cap,
    uk_ma_pgcache55_file_t *files, size_t UK_NFILE,
    uk_ma_pgcache58_file_hash_t *file_hash, size_t file_hash_cap,
    uk_ma_pgcache58_key_hash_t *key_hash, size_t key_hash_cap,
    uint32_t *fair_files, size_t *fair_counts,
    size_t *fair_totals, size_t *fair_offsets,
    size_t *fair_next, size_t *fair_pos, uint8_t *fair_taken,
    size_t fair_cap,
    uk_ma_pgcache58_fair_hash_t *fair_hash, size_t fair_hash_cap,
    uk_ma_pgcache58_weight_t *weights, size_t weight_cap,
    uint32_t *radix_files, size_t *radix_totals, size_t radix_cap,
    uint64_t *cand_keys, uint8_t *cand_was, size_t cand_cap,
    uint32_t *file_snap, size_t file_snap_cap,
    uint32_t *pos_fids, uint32_t *pos_fids_tmp,
    size_t *pos_idx_tmp, size_t pos_cap,
    uk_ma_pgcache67_t *w) {
  if (!w) return -1;
  uint64_t tier = 0;
  if (!scratch) {
    size_t plan_slots[5], need = 0, uniform = 0;
    if (scratch_len > sizeof w->scratch_fb) return -1;
    if (uk_ma_tpool_plan(hist, spare_pct, plan_slots, &need,
                         &uniform))
      return -1;
    if (need > sizeof w->scratch_fb) return -1;
    scratch = w->scratch_fb;
    scratch_len = sizeof w->scratch_fb;
    tier++;
  }
  if (!uni_nodes) {
    if (uni_cap > 256) return -1;
    uni_nodes = w->uni_fb;
    tier++;
  }
  if (!entries) {
    if (entry_cap > 256) return -1;
    entries = w->entries_fb;
    tier++;
  }
  if (!slots) {
    if (slot_cap > 512) return -1;
    slots = w->slots_fb;
    tier++;
  }
  if (!wb) {
    if (wb_cap > 256) return -1;
    wb = w->wb_fb;
    tier++;
  }
  if (!batch) {
    if (batch_cap > 256) return -1;
    batch = w->batch_fb;
    tier++;
  }
  if (!index) {
    if (index_cap > 256) return -1;
    index = w->index_fb;
    tier++;
  }
  if (!files) {
    if (UK_NFILE > 256) return -1;
    files = w->files_fb;
    tier++;
  }
  if (!file_hash) {
    if (UK_NFILE > 256 || file_hash_cap > 512) return -1;
    file_hash = w->file_hash_fb;
    file_hash_cap = 512;
    tier++;
  }
  if (!key_hash) {
    if (index_cap > 256 || key_hash_cap > 512) return -1;
    key_hash = w->key_hash_fb;
    key_hash_cap = 512;
    tier++;
  }
  if (!fair_files && !fair_counts && !fair_totals &&
      !fair_offsets && !fair_next && !fair_pos &&
      !fair_taken) {
    if (fair_cap > 256 || wb_cap > 256) return -1;
    fair_files = w->fair_files_fb;
    fair_counts = w->fair_counts_fb;
    fair_totals = w->fair_totals_fb;
    fair_offsets = w->fair_offsets_fb;
    fair_next = w->fair_next_fb;
    fair_pos = w->fair_pos_fb;
    fair_taken = w->fair_taken_fb;
    fair_cap = 256;
    tier++;
  }
  if (!fair_hash) {
    if (wb_cap > 256 || fair_hash_cap > 512) return -1;
    fair_hash = w->fair_hash_fb;
    fair_hash_cap = 512;
    tier++;
  }
  if (!weights) {
    if (weight_cap > 256) return -1;
    weights = w->weights_fb;
    weight_cap = 256;
    tier++;
  }
  if (!radix_files && !radix_totals) {
    if (fair_cap > 256) return -1;
    radix_files = w->radix_files_fb;
    radix_totals = w->radix_totals_fb;
    radix_cap = 256;
    tier++;
  }
  if (!cand_keys && !cand_was) {
    if (ra_max > 64) return -1;
    cand_keys = w->cand_keys_fb;
    cand_was = w->cand_was_fb;
    cand_cap = 256;
    tier++;
  }
  if (!file_snap) {
    if (UK_NFILE > 256) return -1;
    file_snap = w->file_snap_fb;
    file_snap_cap = 256;
    tier++;
  }
  if (!pos_fids && !pos_fids_tmp && !pos_idx_tmp) {
    if (fair_cap > 256 || wb_cap > 256) return -1;
    pos_fids = w->pos_fids_fb;
    pos_fids_tmp = w->pos_fids_tmp_fb;
    pos_idx_tmp = w->pos_idx_tmp_fb;
    pos_cap = 256;
    tier++;
  }
  if (uk_ma_pgcache66_open(scratch, scratch_len, hist, spare_pct,
                           uni_nodes, uni_cap, entries, entry_cap,
                           capacity, slots, slot_cap, wb, wb_cap,
                           ra_min, ra_max, ra_init, batch,
                           batch_cap, index, index_cap, files,
                           UK_NFILE, file_hash, file_hash_cap,
                           key_hash, key_hash_cap, fair_files,
                           fair_counts, fair_totals, fair_offsets,
                           fair_next, fair_pos, fair_taken,
                           fair_cap, fair_hash, fair_hash_cap,
                           weights, weight_cap, radix_files,
                           radix_totals, radix_cap, cand_keys,
                           cand_was, cand_cap, file_snap,
                           file_snap_cap, pos_fids, pos_fids_tmp,
                           pos_idx_tmp, pos_cap, &w->w))
    return -1;
  w->tier_fallbacks = tier;
  w->switchbacks = w->switchback_refused = 0;
  w->live_bytes_before_switchback = 0;
  w->live_bytes_after_switchback = 0;
  return 0;
}
static inline int uk_ma_pgcache67_insert(
    uk_ma_pgcache67_t *w, uint64_t key, uint64_t val,
    int dirty) {
  if (!w) return -1;
  return uk_ma_pgcache66_insert(&w->w, key, val, dirty);
}
static inline int uk_ma_pgcache67_mark_dirty(
    uk_ma_pgcache67_t *w, uint64_t key, uint64_t val) {
  if (!w) return -1;
  return uk_ma_pgcache66_mark_dirty(&w->w, key, val);
}
static inline int uk_ma_pgcache67_flush(
    uk_ma_pgcache67_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache66_flush(&w->w, key);
}
static inline int uk_ma_pgcache67_erase(
    uk_ma_pgcache67_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache66_erase(&w->w, key);
}
static inline int uk_ma_pgcache67_find(
    uk_ma_pgcache67_t *w, uint64_t key, uint64_t *val) {
  if (!w) return -1;
  return uk_ma_pgcache66_find(&w->w, key, val);
}
static inline int uk_ma_pgcache67_flush_all(
    uk_ma_pgcache67_t *w, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache66_flush_all(&w->w, out_n);
}
static inline int uk_ma_pgcache67_wb_drain(
    uk_ma_pgcache67_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache66_wb_drain(&w->w, out, out_cap, out_n);
}
static inline int uk_ma_pgcache67_pin(
    uk_ma_pgcache67_t *w, uint64_t key, int pinned) {
  if (!w) return -1;
  return uk_ma_pgcache66_pin(&w->w, key, pinned);
}
static inline int uk_ma_pgcache67_evict_prefix(
    uk_ma_pgcache67_t *w, uint32_t file_id, size_t max_evict,
    uint64_t *out_keys, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache66_evict_prefix(&w->w, file_id,
                                      max_evict, out_keys,
                                      out_n);
}
static inline int uk_ma_pgcache67_set_capacity(
    uk_ma_pgcache67_t *w, size_t capacity) {
  if (!w) return -1;
  return uk_ma_pgcache66_set_capacity(&w->w, capacity);
}
static inline int uk_ma_pgcache67_wb_batch(
    uk_ma_pgcache67_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache66_wb_batch(&w->w, out, out_cap, out_n, st);
}
static inline int uk_ma_pgcache67_wb_batch_quota(
    uk_ma_pgcache67_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache55_quota_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache66_wb_batch_quota(&w->w, per_file_cap, out,
                                        out_cap, out_n, st);
}
static inline int uk_ma_pgcache67_flush_sorted(
    uk_ma_pgcache67_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache66_flush_sorted(&w->w, out, out_cap,
                                      out_n, st);
}
static inline int uk_ma_pgcache67_set_weight(
    uk_ma_pgcache67_t *w, uint32_t file_id, unsigned weight) {
  if (!w) return -1;
  return uk_ma_pgcache66_set_weight(&w->w, file_id, weight);
}
static inline unsigned uk_ma_pgcache67_weight_of(
    const uk_ma_pgcache67_t *w, uint32_t file_id) {
  return uk_ma_pgcache66_weight_of(&w->w, file_id);
}
static inline long uk_ma_pgcache67_file_window(
    uk_ma_pgcache67_t *w, uint32_t file_id) {
  if (!w) return -1;
  return uk_ma_pgcache66_file_window(&w->w, file_id);
}
static inline int uk_ma_pgcache67_indexed(
    uk_ma_pgcache67_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache66_indexed(&w->w, key);
}
static inline int uk_ma_pgcache67_access(
    uk_ma_pgcache67_t *w, uint32_t file_id, uint32_t page,
    uint64_t val_if_miss, uint64_t *val_out,
    uint64_t *ra_keys, size_t ra_cap, size_t *ra_n,
    size_t *ra_cur_out) {
  if (!w) return -1;
  return uk_ma_pgcache66_access(&w->w, file_id, page,
                                val_if_miss, val_out,
                                ra_keys, ra_cap, ra_n,
                                ra_cur_out);
}
static inline int uk_ma_pgcache67_wb_batch_wfair(
    uk_ma_pgcache67_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache67_fair_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache66_wb_batch_wfair(&w->w, per_file_cap, out,
                                        out_cap, out_n, st);
}
static inline int uk_ma_pgcache67_switchback(
    uk_ma_pgcache67_t *w) {
  if (!w) return -1;
  uk_ma_pgcache52_report_t before, after;
  uk_ma_pgcache52_report(
      &w->w.w.w.w.w.w.w.w.w.w.w.w.c, &before);
  int rc = uk_ma_pgcache52_switchback(
      &w->w.w.w.w.w.w.w.w.w.w.w.w.c);
  if (rc == 0) {
    uk_ma_pgcache52_report(
        &w->w.w.w.w.w.w.w.w.w.w.w.w.c, &after);
    w->switchbacks++;
    w->live_bytes_before_switchback = before.live_bytes;
    w->live_bytes_after_switchback = after.live_bytes;
  } else if (rc < 0) {
    w->switchback_refused++;
  }
  return rc;
}
typedef struct {
  uk_ma_pgcache66_report_t inner;
  uint64_t tier_fallbacks;
  uint64_t switchbacks, switchback_refused;
  size_t live_bytes_before_switchback;
  size_t live_bytes_after_switchback;
} uk_ma_pgcache67_report_t;
static inline void uk_ma_pgcache67_report(
    const uk_ma_pgcache67_t *w, uk_ma_pgcache67_report_t *rep) {
  uk_ma_pgcache66_report(&w->w, &rep->inner);
  rep->tier_fallbacks = w->tier_fallbacks;
  rep->switchbacks = w->switchbacks;
  rep->switchback_refused = w->switchback_refused;
  rep->live_bytes_before_switchback =
      w->live_bytes_before_switchback;
  rep->live_bytes_after_switchback =
      w->live_bytes_after_switchback;
}

/* ---- phase68: switchback roundtrip accounting ----
 * Candidate 2 from phase67 (load still not a sustained
 * dedicated low window, so no Barrett/Montgomery
 * throughput verdict). uk_ma_pgcache68_* wraps phase67
 * unchanged (256 embedded tier, switchback surfacing)
 * and adds cycle accounting for the typed -> uniform
 * -> typed loop that phase67 left unobserved:
 * switches_observed counts every typed->uniform
 * transition seen after a mutating insert/access,
 * reswitches counts re-exhaustion after a successful
 * switchback, and roundtrips counts a switchback
 * that closes such a re-exhaustion (a full
 * typed->uniform->typed->uniform->typed cycle).
 * switchback also snapshots the dirty and writeback-
 * pending counts before/after (dirty_before/after_
 * switchback, wb_before/after_switchback) so the
 * dirty writeback ring can be cross-checked across
 * the migration: switchback itself must neither drop
 * nor enqueue dirty pages. Readahead state lives in
 * the upper layers keyed by file, not entry position,
 * so prefetching continues across switchback and a
 * re-exhaustion driven by access prefetch inserts is
 * counted the same as one driven by plain inserts.
 * A refused switchback leaves every counter and
 * snapshot untouched. All other operations delegate
 * to phase67, so decay tiers and identity counting
 * are unchanged. Model-layer algorithm core, single
 * threaded; not wired into page cache/mmap/guest hot
 * paths. Clean-room. */
typedef struct {
  uk_ma_pgcache67_t w;
  uint64_t switches_observed, reswitches, roundtrips;
  size_t dirty_before_switchback, dirty_after_switchback;
  size_t wb_before_switchback, wb_after_switchback;
  int prev_switched, awaiting_reswitch, pending_roundtrip;
} uk_ma_pgcache68_t;
typedef uk_ma_pgcache67_fair_stats_t uk_ma_pgcache68_fair_stats_t;
static inline void uk_ma_pgcache68_snapshot(
    const uk_ma_pgcache68_t *w, int *switched, size_t *dirty,
    size_t *wb_pending) {
  uk_ma_pgcache67_report_t rep;
  uk_ma_pgcache67_report(&w->w, &rep);
  const uk_ma_pgcache55_report_t *base =
      &rep.inner.inner.inner.inner.inner.inner.inner.inner
           .inner.inner;
  if (switched) *switched = base->switched;
  if (dirty) *dirty = base->dirty;
  if (wb_pending) *wb_pending = base->wb_pending;
}
static inline void uk_ma_pgcache68_observe(uk_ma_pgcache68_t *w) {
  int switched = 0;
  uk_ma_pgcache68_snapshot(w, &switched, NULL, NULL);
  if (switched && !w->prev_switched) {
    w->switches_observed++;
    if (w->awaiting_reswitch) {
      w->reswitches++;
      w->awaiting_reswitch = 0;
      w->pending_roundtrip = 1;
    }
  }
  w->prev_switched = switched;
}
static inline int uk_ma_pgcache68_open(
    uint8_t *scratch, size_t scratch_len, const size_t hist[5],
    unsigned spare_pct, uk_ma_artc_node_t *uni_nodes,
    size_t uni_cap, uk_ma_pgcache52_entry_t *entries,
    size_t entry_cap, size_t capacity,
    uk_ma_pgcache53_slot_t *slots, size_t slot_cap,
    uk_ma_pgcache53_wb_t *wb, size_t wb_cap,
    size_t ra_min, size_t ra_max, size_t ra_init,
    uk_ma_pgcache54_batch_t *batch, size_t batch_cap,
    uint64_t *index, size_t index_cap,
    uk_ma_pgcache55_file_t *files, size_t UK_NFILE,
    uk_ma_pgcache58_file_hash_t *file_hash, size_t file_hash_cap,
    uk_ma_pgcache58_key_hash_t *key_hash, size_t key_hash_cap,
    uint32_t *fair_files, size_t *fair_counts,
    size_t *fair_totals, size_t *fair_offsets,
    size_t *fair_next, size_t *fair_pos, uint8_t *fair_taken,
    size_t fair_cap,
    uk_ma_pgcache58_fair_hash_t *fair_hash, size_t fair_hash_cap,
    uk_ma_pgcache58_weight_t *weights, size_t weight_cap,
    uint32_t *radix_files, size_t *radix_totals, size_t radix_cap,
    uint64_t *cand_keys, uint8_t *cand_was, size_t cand_cap,
    uint32_t *file_snap, size_t file_snap_cap,
    uint32_t *pos_fids, uint32_t *pos_fids_tmp,
    size_t *pos_idx_tmp, size_t pos_cap,
    uk_ma_pgcache68_t *w) {
  if (!w) return -1;
  if (uk_ma_pgcache67_open(scratch, scratch_len, hist, spare_pct,
                           uni_nodes, uni_cap, entries, entry_cap,
                           capacity, slots, slot_cap, wb, wb_cap,
                           ra_min, ra_max, ra_init, batch,
                           batch_cap, index, index_cap, files,
                           UK_NFILE, file_hash, file_hash_cap,
                           key_hash, key_hash_cap, fair_files,
                           fair_counts, fair_totals, fair_offsets,
                           fair_next, fair_pos, fair_taken,
                           fair_cap, fair_hash, fair_hash_cap,
                           weights, weight_cap, radix_files,
                           radix_totals, radix_cap, cand_keys,
                           cand_was, cand_cap, file_snap,
                           file_snap_cap, pos_fids, pos_fids_tmp,
                           pos_idx_tmp, pos_cap, &w->w))
    return -1;
  w->switches_observed = w->reswitches = w->roundtrips = 0;
  w->dirty_before_switchback = w->dirty_after_switchback = 0;
  w->wb_before_switchback = w->wb_after_switchback = 0;
  w->prev_switched = 0;
  w->awaiting_reswitch = 0;
  w->pending_roundtrip = 0;
  return 0;
}
static inline int uk_ma_pgcache68_insert(
    uk_ma_pgcache68_t *w, uint64_t key, uint64_t val,
    int dirty) {
  if (!w) return -1;
  int rc = uk_ma_pgcache67_insert(&w->w, key, val, dirty);
  uk_ma_pgcache68_observe(w);
  return rc;
}
static inline int uk_ma_pgcache68_mark_dirty(
    uk_ma_pgcache68_t *w, uint64_t key, uint64_t val) {
  if (!w) return -1;
  return uk_ma_pgcache67_mark_dirty(&w->w, key, val);
}
static inline int uk_ma_pgcache68_flush(
    uk_ma_pgcache68_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache67_flush(&w->w, key);
}
static inline int uk_ma_pgcache68_erase(
    uk_ma_pgcache68_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache67_erase(&w->w, key);
}
static inline int uk_ma_pgcache68_find(
    uk_ma_pgcache68_t *w, uint64_t key, uint64_t *val) {
  if (!w) return -1;
  return uk_ma_pgcache67_find(&w->w, key, val);
}
static inline int uk_ma_pgcache68_flush_all(
    uk_ma_pgcache68_t *w, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache67_flush_all(&w->w, out_n);
}
static inline int uk_ma_pgcache68_wb_drain(
    uk_ma_pgcache68_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache67_wb_drain(&w->w, out, out_cap, out_n);
}
static inline int uk_ma_pgcache68_pin(
    uk_ma_pgcache68_t *w, uint64_t key, int pinned) {
  if (!w) return -1;
  return uk_ma_pgcache67_pin(&w->w, key, pinned);
}
static inline int uk_ma_pgcache68_evict_prefix(
    uk_ma_pgcache68_t *w, uint32_t file_id, size_t max_evict,
    uint64_t *out_keys, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache67_evict_prefix(&w->w, file_id,
                                      max_evict, out_keys,
                                      out_n);
}
static inline int uk_ma_pgcache68_set_capacity(
    uk_ma_pgcache68_t *w, size_t capacity) {
  if (!w) return -1;
  return uk_ma_pgcache67_set_capacity(&w->w, capacity);
}
static inline int uk_ma_pgcache68_wb_batch(
    uk_ma_pgcache68_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache67_wb_batch(&w->w, out, out_cap, out_n, st);
}
static inline int uk_ma_pgcache68_wb_batch_quota(
    uk_ma_pgcache68_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache55_quota_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache67_wb_batch_quota(&w->w, per_file_cap, out,
                                        out_cap, out_n, st);
}
static inline int uk_ma_pgcache68_flush_sorted(
    uk_ma_pgcache68_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache67_flush_sorted(&w->w, out, out_cap,
                                      out_n, st);
}
static inline int uk_ma_pgcache68_set_weight(
    uk_ma_pgcache68_t *w, uint32_t file_id, unsigned weight) {
  if (!w) return -1;
  return uk_ma_pgcache67_set_weight(&w->w, file_id, weight);
}
static inline unsigned uk_ma_pgcache68_weight_of(
    const uk_ma_pgcache68_t *w, uint32_t file_id) {
  return uk_ma_pgcache67_weight_of(&w->w, file_id);
}
static inline long uk_ma_pgcache68_file_window(
    uk_ma_pgcache68_t *w, uint32_t file_id) {
  if (!w) return -1;
  return uk_ma_pgcache67_file_window(&w->w, file_id);
}
static inline int uk_ma_pgcache68_indexed(
    uk_ma_pgcache68_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache67_indexed(&w->w, key);
}
static inline int uk_ma_pgcache68_access(
    uk_ma_pgcache68_t *w, uint32_t file_id, uint32_t page,
    uint64_t val_if_miss, uint64_t *val_out,
    uint64_t *ra_keys, size_t ra_cap, size_t *ra_n,
    size_t *ra_cur_out) {
  if (!w) return -1;
  int rc = uk_ma_pgcache67_access(&w->w, file_id, page,
                                  val_if_miss, val_out,
                                  ra_keys, ra_cap, ra_n,
                                  ra_cur_out);
  uk_ma_pgcache68_observe(w);
  return rc;
}
static inline int uk_ma_pgcache68_wb_batch_wfair(
    uk_ma_pgcache68_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache68_fair_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache67_wb_batch_wfair(&w->w, per_file_cap, out,
                                        out_cap, out_n, st);
}
static inline int uk_ma_pgcache68_switchback(
    uk_ma_pgcache68_t *w) {
  if (!w) return -1;
  size_t dirty_before = 0, wb_before = 0;
  uk_ma_pgcache68_snapshot(w, NULL, &dirty_before, &wb_before);
  int rc = uk_ma_pgcache67_switchback(&w->w);
  if (rc == 0) {
    size_t dirty_after = 0, wb_after = 0;
    uk_ma_pgcache68_snapshot(w, NULL, &dirty_after, &wb_after);
    w->dirty_before_switchback = dirty_before;
    w->dirty_after_switchback = dirty_after;
    w->wb_before_switchback = wb_before;
    w->wb_after_switchback = wb_after;
    if (w->pending_roundtrip) {
      w->roundtrips++;
      w->pending_roundtrip = 0;
    }
    w->awaiting_reswitch = 1;
    w->prev_switched = 0;
  }
  return rc;
}
typedef struct {
  uk_ma_pgcache67_report_t inner;
  uint64_t switches_observed, reswitches, roundtrips;
  size_t dirty_before_switchback, dirty_after_switchback;
  size_t wb_before_switchback, wb_after_switchback;
} uk_ma_pgcache68_report_t;
static inline void uk_ma_pgcache68_report(
    const uk_ma_pgcache68_t *w, uk_ma_pgcache68_report_t *rep) {
  uk_ma_pgcache67_report(&w->w, &rep->inner);
  rep->switches_observed = w->switches_observed;
  rep->reswitches = w->reswitches;
  rep->roundtrips = w->roundtrips;
  rep->dirty_before_switchback = w->dirty_before_switchback;
  rep->dirty_after_switchback = w->dirty_after_switchback;
  rep->wb_before_switchback = w->wb_before_switchback;
  rep->wb_after_switchback = w->wb_after_switchback;
}


/* ---- phase69: nonzero writeback conservation ledger ----
 * Candidate 2 from phase68 (load still not a sustained
 * dedicated low window, so no Barrett/Montgomery
 * throughput verdict). uk_ma_pgcache69_* wraps phase68
 * unchanged (roundtrip accounting, dirty/wb snapshots)
 * and accumulates conservation across every successful
 * switchback, the face phase68 could only snapshot one
 * migration at a time with wb_pending measured 0 -> 0:
 * switchbacks_ok69 counts successful switchbacks,
 * wb_nonzero_switchbacks counts those entered with a
 * nonempty writeback ring (dirty pages evicted into the
 * ring before migration), wb_conserved_switchbacks and
 * dirty_conserved_switchbacks count migrations whose
 * before/after snapshots are equal, and
 * conservation_violations counts any successful
 * switchback whose dirty or wb snapshot changed (the
 * migration itself must neither drop nor enqueue).
 * wb_max_before_switchback and the before/after sums
 * for wb and dirty let a multi-roundtrip run
 * (roundtrips >= 2) be reconciled in aggregate, not
 * just per migration. A refused switchback increments
 * only switchbacks_refused69 and leaves every
 * conservation counter and sum untouched. All other
 * operations delegate to phase68. Model-layer
 * algorithm core, single threaded; not wired into
 * page cache/mmap/guest hot paths. Clean-room. */
typedef struct {
  uk_ma_pgcache68_t w;
  uint64_t switchbacks_ok69, switchbacks_refused69;
  uint64_t wb_nonzero_switchbacks;
  uint64_t wb_conserved_switchbacks;
  uint64_t dirty_conserved_switchbacks;
  uint64_t conservation_violations;
  size_t wb_max_before_switchback;
  size_t wb_before_sum, wb_after_sum;
  size_t dirty_before_sum, dirty_after_sum;
} uk_ma_pgcache69_t;
typedef uk_ma_pgcache68_fair_stats_t uk_ma_pgcache69_fair_stats_t;
static inline int uk_ma_pgcache69_open(
    uint8_t *scratch, size_t scratch_len, const size_t hist[5],
    unsigned spare_pct, uk_ma_artc_node_t *uni_nodes,
    size_t uni_cap, uk_ma_pgcache52_entry_t *entries,
    size_t entry_cap, size_t capacity,
    uk_ma_pgcache53_slot_t *slots, size_t slot_cap,
    uk_ma_pgcache53_wb_t *wb, size_t wb_cap,
    size_t ra_min, size_t ra_max, size_t ra_init,
    uk_ma_pgcache54_batch_t *batch, size_t batch_cap,
    uint64_t *index, size_t index_cap,
    uk_ma_pgcache55_file_t *files, size_t UK_NFILE,
    uk_ma_pgcache58_file_hash_t *file_hash, size_t file_hash_cap,
    uk_ma_pgcache58_key_hash_t *key_hash, size_t key_hash_cap,
    uint32_t *fair_files, size_t *fair_counts,
    size_t *fair_totals, size_t *fair_offsets,
    size_t *fair_next, size_t *fair_pos, uint8_t *fair_taken,
    size_t fair_cap,
    uk_ma_pgcache58_fair_hash_t *fair_hash, size_t fair_hash_cap,
    uk_ma_pgcache58_weight_t *weights, size_t weight_cap,
    uint32_t *radix_files, size_t *radix_totals, size_t radix_cap,
    uint64_t *cand_keys, uint8_t *cand_was, size_t cand_cap,
    uint32_t *file_snap, size_t file_snap_cap,
    uint32_t *pos_fids, uint32_t *pos_fids_tmp,
    size_t *pos_idx_tmp, size_t pos_cap,
    uk_ma_pgcache69_t *w) {
  if (!w) return -1;
  if (uk_ma_pgcache68_open(scratch, scratch_len, hist, spare_pct,
                           uni_nodes, uni_cap, entries, entry_cap,
                           capacity, slots, slot_cap, wb, wb_cap,
                           ra_min, ra_max, ra_init, batch,
                           batch_cap, index, index_cap, files,
                           UK_NFILE, file_hash, file_hash_cap,
                           key_hash, key_hash_cap, fair_files,
                           fair_counts, fair_totals, fair_offsets,
                           fair_next, fair_pos, fair_taken,
                           fair_cap, fair_hash, fair_hash_cap,
                           weights, weight_cap, radix_files,
                           radix_totals, radix_cap, cand_keys,
                           cand_was, cand_cap, file_snap,
                           file_snap_cap, pos_fids, pos_fids_tmp,
                           pos_idx_tmp, pos_cap, &w->w))
    return -1;
  w->switchbacks_ok69 = w->switchbacks_refused69 = 0;
  w->wb_nonzero_switchbacks = 0;
  w->wb_conserved_switchbacks = 0;
  w->dirty_conserved_switchbacks = 0;
  w->conservation_violations = 0;
  w->wb_max_before_switchback = 0;
  w->wb_before_sum = w->wb_after_sum = 0;
  w->dirty_before_sum = w->dirty_after_sum = 0;
  return 0;
}
static inline int uk_ma_pgcache69_insert(
    uk_ma_pgcache69_t *w, uint64_t key, uint64_t val,
    int dirty) {
  if (!w) return -1;
  return uk_ma_pgcache68_insert(&w->w, key, val, dirty);
}
static inline int uk_ma_pgcache69_mark_dirty(
    uk_ma_pgcache69_t *w, uint64_t key, uint64_t val) {
  if (!w) return -1;
  return uk_ma_pgcache68_mark_dirty(&w->w, key, val);
}
static inline int uk_ma_pgcache69_flush(
    uk_ma_pgcache69_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache68_flush(&w->w, key);
}
static inline int uk_ma_pgcache69_erase(
    uk_ma_pgcache69_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache68_erase(&w->w, key);
}
static inline int uk_ma_pgcache69_find(
    uk_ma_pgcache69_t *w, uint64_t key, uint64_t *val) {
  if (!w) return -1;
  return uk_ma_pgcache68_find(&w->w, key, val);
}
static inline int uk_ma_pgcache69_flush_all(
    uk_ma_pgcache69_t *w, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache68_flush_all(&w->w, out_n);
}
static inline int uk_ma_pgcache69_wb_drain(
    uk_ma_pgcache69_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache68_wb_drain(&w->w, out, out_cap, out_n);
}
static inline int uk_ma_pgcache69_pin(
    uk_ma_pgcache69_t *w, uint64_t key, int pinned) {
  if (!w) return -1;
  return uk_ma_pgcache68_pin(&w->w, key, pinned);
}
static inline int uk_ma_pgcache69_evict_prefix(
    uk_ma_pgcache69_t *w, uint32_t file_id, size_t max_evict,
    uint64_t *out_keys, size_t *out_n) {
  if (!w) return -1;
  return uk_ma_pgcache68_evict_prefix(&w->w, file_id,
                                      max_evict, out_keys,
                                      out_n);
}
static inline int uk_ma_pgcache69_set_capacity(
    uk_ma_pgcache69_t *w, size_t capacity) {
  if (!w) return -1;
  return uk_ma_pgcache68_set_capacity(&w->w, capacity);
}
static inline int uk_ma_pgcache69_wb_batch(
    uk_ma_pgcache69_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache68_wb_batch(&w->w, out, out_cap, out_n, st);
}
static inline int uk_ma_pgcache69_wb_batch_quota(
    uk_ma_pgcache69_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache55_quota_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache68_wb_batch_quota(&w->w, per_file_cap, out,
                                        out_cap, out_n, st);
}
static inline int uk_ma_pgcache69_flush_sorted(
    uk_ma_pgcache69_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache68_flush_sorted(&w->w, out, out_cap,
                                      out_n, st);
}
static inline int uk_ma_pgcache69_set_weight(
    uk_ma_pgcache69_t *w, uint32_t file_id, unsigned weight) {
  if (!w) return -1;
  return uk_ma_pgcache68_set_weight(&w->w, file_id, weight);
}
static inline long uk_ma_pgcache69_file_window(
    uk_ma_pgcache69_t *w, uint32_t file_id) {
  if (!w) return -1;
  return uk_ma_pgcache68_file_window(&w->w, file_id);
}
static inline int uk_ma_pgcache69_indexed(
    uk_ma_pgcache69_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache68_indexed(&w->w, key);
}
static inline int uk_ma_pgcache69_access(
    uk_ma_pgcache69_t *w, uint32_t file_id, uint32_t page,
    uint64_t val_if_miss, uint64_t *val_out,
    uint64_t *ra_keys, size_t ra_cap, size_t *ra_n,
    size_t *ra_cur_out) {
  if (!w) return -1;
  return uk_ma_pgcache68_access(&w->w, file_id, page,
                                  val_if_miss, val_out,
                                  ra_keys, ra_cap, ra_n,
                                  ra_cur_out);
}
static inline int uk_ma_pgcache69_wb_batch_wfair(
    uk_ma_pgcache69_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache69_fair_stats_t *st) {
  if (!w) return -1;
  return uk_ma_pgcache68_wb_batch_wfair(&w->w, per_file_cap, out,
                                        out_cap, out_n, st);
}
static inline unsigned uk_ma_pgcache69_weight_of(
    const uk_ma_pgcache69_t *w, uint32_t file_id) {
  return uk_ma_pgcache68_weight_of(&w->w, file_id);
}
static inline int uk_ma_pgcache69_switchback(
    uk_ma_pgcache69_t *w) {
  if (!w) return -1;
  int rc = uk_ma_pgcache68_switchback(&w->w);
  if (rc != 0) {
    w->switchbacks_refused69++;
    return rc;
  }
  uk_ma_pgcache68_report_t rep;
  uk_ma_pgcache68_report(&w->w, &rep);
  w->switchbacks_ok69++;
  if (rep.wb_before_switchback > 0)
    w->wb_nonzero_switchbacks++;
  if (rep.wb_before_switchback == rep.wb_after_switchback)
    w->wb_conserved_switchbacks++;
  if (rep.dirty_before_switchback ==
      rep.dirty_after_switchback)
    w->dirty_conserved_switchbacks++;
  if (rep.wb_before_switchback != rep.wb_after_switchback ||
      rep.dirty_before_switchback !=
          rep.dirty_after_switchback)
    w->conservation_violations++;
  if (rep.wb_before_switchback > w->wb_max_before_switchback)
    w->wb_max_before_switchback = rep.wb_before_switchback;
  w->wb_before_sum += rep.wb_before_switchback;
  w->wb_after_sum += rep.wb_after_switchback;
  w->dirty_before_sum += rep.dirty_before_switchback;
  w->dirty_after_sum += rep.dirty_after_switchback;
  return rc;
}
typedef struct {
  uk_ma_pgcache68_report_t inner;
  uint64_t switchbacks_ok69, switchbacks_refused69;
  uint64_t wb_nonzero_switchbacks;
  uint64_t wb_conserved_switchbacks;
  uint64_t dirty_conserved_switchbacks;
  uint64_t conservation_violations;
  size_t wb_max_before_switchback;
  size_t wb_before_sum, wb_after_sum;
  size_t dirty_before_sum, dirty_after_sum;
} uk_ma_pgcache69_report_t;
static inline void uk_ma_pgcache69_report(
    const uk_ma_pgcache69_t *w, uk_ma_pgcache69_report_t *rep) {
  uk_ma_pgcache68_report(&w->w, &rep->inner);
  rep->switchbacks_ok69 = w->switchbacks_ok69;
  rep->switchbacks_refused69 = w->switchbacks_refused69;
  rep->wb_nonzero_switchbacks = w->wb_nonzero_switchbacks;
  rep->wb_conserved_switchbacks = w->wb_conserved_switchbacks;
  rep->dirty_conserved_switchbacks =
      w->dirty_conserved_switchbacks;
  rep->conservation_violations = w->conservation_violations;
  rep->wb_max_before_switchback = w->wb_max_before_switchback;
  rep->wb_before_sum = w->wb_before_sum;
  rep->wb_after_sum = w->wb_after_sum;
  rep->dirty_before_sum = w->dirty_before_sum;
  rep->dirty_after_sum = w->dirty_after_sum;
}


/* ---- phase70: wb ring overflow reconciliation ----
 * Candidate 2 from phase69 (load still not a sustained
 * dedicated low window, so no Barrett/Montgomery
 * throughput verdict). uk_ma_pgcache70_* wraps phase69
 * unchanged (nonzero-wb conservation, roundtrips) and
 * reconciles the writeback ring overflow face phase69
 * counted only in passing: every mutating wrapper call
 * re-checks the ring identity
 *   wb_enqueued == wb_drained + wb_pending + wb_overflow
 * against the phase53 counters (reconcile_checks70 /
 * reconcile_violations70), overflow growth between
 * observations is attributed to the operation that
 * caused it (overflow_growth_ops70 / _total70), and a
 * successful switchback snapshots cumulative overflow
 * before/after (overflow_switchbacks70 entered with
 * overflow > 0, overflow_conserved70, overflow_
 * violations70, before/after sums and max) so overflow
 * accumulated before migration is proven neither lost
 * nor double counted across it, over roundtrips >= 3
 * with drains interleaved between migrations
 * (drains70 / drained70_total count the wb_drain face;
 * batch faces reconcile through the same identity).
 * A refused switchback leaves every phase70 counter
 * untouched. All other operations delegate to phase69.
 * Model-layer algorithm core, single threaded; not
 * wired into page cache/mmap/guest hot paths.
 * Clean-room. */
typedef struct {
  uk_ma_pgcache69_t w;
  uint64_t overflow_switchbacks70;
  uint64_t overflow_conserved70;
  uint64_t overflow_violations70;
  uint64_t overflow_before_sum70, overflow_after_sum70;
  uint64_t overflow_max_before70;
  uint64_t reconcile_checks70, reconcile_violations70;
  uint64_t overflow_growth_ops70, overflow_growth_total70;
  uint64_t drains70, drained70_total;
  uint64_t last_overflow_seen70;
} uk_ma_pgcache70_t;
typedef uk_ma_pgcache69_fair_stats_t uk_ma_pgcache70_fair_stats_t;
static inline const uk_ma_pgcache53_t *uk_ma_pgcache70_base(
    const uk_ma_pgcache70_t *w) {
  return &w->w.w.w.w.w.w.w.w.w.w.w.w.w.w.w;
}
static inline void uk_ma_pgcache70_observe(uk_ma_pgcache70_t *w) {
  const uk_ma_pgcache53_t *b = uk_ma_pgcache70_base(w);
  w->reconcile_checks70++;
  if (b->wb_enqueued !=
      b->wb_drained + (uint64_t)b->wb_count + b->wb_overflow)
    w->reconcile_violations70++;
  if (b->wb_overflow > w->last_overflow_seen70) {
    w->overflow_growth_ops70++;
    w->overflow_growth_total70 +=
        b->wb_overflow - w->last_overflow_seen70;
    w->last_overflow_seen70 = b->wb_overflow;
  }
}
static inline int uk_ma_pgcache70_open(
    uint8_t *scratch, size_t scratch_len, const size_t hist[5],
    unsigned spare_pct, uk_ma_artc_node_t *uni_nodes,
    size_t uni_cap, uk_ma_pgcache52_entry_t *entries,
    size_t entry_cap, size_t capacity,
    uk_ma_pgcache53_slot_t *slots, size_t slot_cap,
    uk_ma_pgcache53_wb_t *wb, size_t wb_cap,
    size_t ra_min, size_t ra_max, size_t ra_init,
    uk_ma_pgcache54_batch_t *batch, size_t batch_cap,
    uint64_t *index, size_t index_cap,
    uk_ma_pgcache55_file_t *files, size_t UK_NFILE,
    uk_ma_pgcache58_file_hash_t *file_hash, size_t file_hash_cap,
    uk_ma_pgcache58_key_hash_t *key_hash, size_t key_hash_cap,
    uint32_t *fair_files, size_t *fair_counts,
    size_t *fair_totals, size_t *fair_offsets,
    size_t *fair_next, size_t *fair_pos, uint8_t *fair_taken,
    size_t fair_cap,
    uk_ma_pgcache58_fair_hash_t *fair_hash, size_t fair_hash_cap,
    uk_ma_pgcache58_weight_t *weights, size_t weight_cap,
    uint32_t *radix_files, size_t *radix_totals, size_t radix_cap,
    uint64_t *cand_keys, uint8_t *cand_was, size_t cand_cap,
    uint32_t *file_snap, size_t file_snap_cap,
    uint32_t *pos_fids, uint32_t *pos_fids_tmp,
    size_t *pos_idx_tmp, size_t pos_cap,
    uk_ma_pgcache70_t *w) {
  if (!w) return -1;
  if (uk_ma_pgcache69_open(scratch, scratch_len, hist, spare_pct,
                           uni_nodes, uni_cap, entries, entry_cap,
                           capacity, slots, slot_cap, wb, wb_cap,
                           ra_min, ra_max, ra_init, batch,
                           batch_cap, index, index_cap, files,
                           UK_NFILE, file_hash, file_hash_cap,
                           key_hash, key_hash_cap, fair_files,
                           fair_counts, fair_totals, fair_offsets,
                           fair_next, fair_pos, fair_taken,
                           fair_cap, fair_hash, fair_hash_cap,
                           weights, weight_cap, radix_files,
                           radix_totals, radix_cap, cand_keys,
                           cand_was, cand_cap, file_snap,
                           file_snap_cap, pos_fids, pos_fids_tmp,
                           pos_idx_tmp, pos_cap, &w->w))
    return -1;
  w->overflow_switchbacks70 = 0;
  w->overflow_conserved70 = 0;
  w->overflow_violations70 = 0;
  w->overflow_before_sum70 = w->overflow_after_sum70 = 0;
  w->overflow_max_before70 = 0;
  w->reconcile_checks70 = w->reconcile_violations70 = 0;
  w->overflow_growth_ops70 = w->overflow_growth_total70 = 0;
  w->drains70 = w->drained70_total = 0;
  w->last_overflow_seen70 = 0;
  return 0;
}
static inline int uk_ma_pgcache70_insert(
    uk_ma_pgcache70_t *w, uint64_t key, uint64_t val,
    int dirty) {
  if (!w) return -1;
  int rc = uk_ma_pgcache69_insert(&w->w, key, val, dirty);
  uk_ma_pgcache70_observe(w);
  return rc;
}
static inline int uk_ma_pgcache70_mark_dirty(
    uk_ma_pgcache70_t *w, uint64_t key, uint64_t val) {
  if (!w) return -1;
  int rc = uk_ma_pgcache69_mark_dirty(&w->w, key, val);
  uk_ma_pgcache70_observe(w);
  return rc;
}
static inline int uk_ma_pgcache70_flush(
    uk_ma_pgcache70_t *w, uint64_t key) {
  if (!w) return -1;
  int rc = uk_ma_pgcache69_flush(&w->w, key);
  uk_ma_pgcache70_observe(w);
  return rc;
}
static inline int uk_ma_pgcache70_erase(
    uk_ma_pgcache70_t *w, uint64_t key) {
  if (!w) return -1;
  int rc = uk_ma_pgcache69_erase(&w->w, key);
  uk_ma_pgcache70_observe(w);
  return rc;
}
static inline int uk_ma_pgcache70_find(
    uk_ma_pgcache70_t *w, uint64_t key, uint64_t *val) {
  if (!w) return -1;
  return uk_ma_pgcache69_find(&w->w, key, val);
}
static inline int uk_ma_pgcache70_flush_all(
    uk_ma_pgcache70_t *w, size_t *out_n) {
  if (!w) return -1;
  int rc = uk_ma_pgcache69_flush_all(&w->w, out_n);
  uk_ma_pgcache70_observe(w);
  return rc;
}
static inline int uk_ma_pgcache70_wb_drain(
    uk_ma_pgcache70_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n) {
  if (!w) return -1;
  int rc = uk_ma_pgcache69_wb_drain(&w->w, out, out_cap, out_n);
  if (rc == 0 && out_n) {
    w->drains70++;
    w->drained70_total += (uint64_t)*out_n;
  }
  uk_ma_pgcache70_observe(w);
  return rc;
}
static inline int uk_ma_pgcache70_pin(
    uk_ma_pgcache70_t *w, uint64_t key, int pinned) {
  if (!w) return -1;
  return uk_ma_pgcache69_pin(&w->w, key, pinned);
}
static inline int uk_ma_pgcache70_evict_prefix(
    uk_ma_pgcache70_t *w, uint32_t file_id, size_t max_evict,
    uint64_t *out_keys, size_t *out_n) {
  if (!w) return -1;
  int rc = uk_ma_pgcache69_evict_prefix(&w->w, file_id,
                                        max_evict, out_keys,
                                        out_n);
  uk_ma_pgcache70_observe(w);
  return rc;
}
static inline int uk_ma_pgcache70_set_capacity(
    uk_ma_pgcache70_t *w, size_t capacity) {
  if (!w) return -1;
  int rc = uk_ma_pgcache69_set_capacity(&w->w, capacity);
  uk_ma_pgcache70_observe(w);
  return rc;
}
static inline int uk_ma_pgcache70_wb_batch(
    uk_ma_pgcache70_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  int rc = uk_ma_pgcache69_wb_batch(&w->w, out, out_cap, out_n, st);
  uk_ma_pgcache70_observe(w);
  return rc;
}
static inline int uk_ma_pgcache70_wb_batch_quota(
    uk_ma_pgcache70_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache55_quota_stats_t *st) {
  if (!w) return -1;
  int rc = uk_ma_pgcache69_wb_batch_quota(&w->w, per_file_cap, out,
                                          out_cap, out_n, st);
  uk_ma_pgcache70_observe(w);
  return rc;
}
static inline int uk_ma_pgcache70_flush_sorted(
    uk_ma_pgcache70_t *w, uk_ma_pgcache53_wb_t *out,
    size_t out_cap, size_t *out_n,
    uk_ma_pgcache54_batch_stats_t *st) {
  if (!w) return -1;
  int rc = uk_ma_pgcache69_flush_sorted(&w->w, out, out_cap,
                                        out_n, st);
  uk_ma_pgcache70_observe(w);
  return rc;
}
static inline int uk_ma_pgcache70_set_weight(
    uk_ma_pgcache70_t *w, uint32_t file_id, unsigned weight) {
  if (!w) return -1;
  return uk_ma_pgcache69_set_weight(&w->w, file_id, weight);
}
static inline long uk_ma_pgcache70_file_window(
    uk_ma_pgcache70_t *w, uint32_t file_id) {
  if (!w) return -1;
  return uk_ma_pgcache69_file_window(&w->w, file_id);
}
static inline int uk_ma_pgcache70_indexed(
    uk_ma_pgcache70_t *w, uint64_t key) {
  if (!w) return -1;
  return uk_ma_pgcache69_indexed(&w->w, key);
}
static inline int uk_ma_pgcache70_access(
    uk_ma_pgcache70_t *w, uint32_t file_id, uint32_t page,
    uint64_t val_if_miss, uint64_t *val_out,
    uint64_t *ra_keys, size_t ra_cap, size_t *ra_n,
    size_t *ra_cur_out) {
  if (!w) return -1;
  int rc = uk_ma_pgcache69_access(&w->w, file_id, page,
                                  val_if_miss, val_out,
                                  ra_keys, ra_cap, ra_n,
                                  ra_cur_out);
  uk_ma_pgcache70_observe(w);
  return rc;
}
static inline int uk_ma_pgcache70_wb_batch_wfair(
    uk_ma_pgcache70_t *w, size_t per_file_cap,
    uk_ma_pgcache53_wb_t *out, size_t out_cap, size_t *out_n,
    uk_ma_pgcache70_fair_stats_t *st) {
  if (!w) return -1;
  int rc = uk_ma_pgcache69_wb_batch_wfair(&w->w, per_file_cap, out,
                                          out_cap, out_n, st);
  uk_ma_pgcache70_observe(w);
  return rc;
}
static inline unsigned uk_ma_pgcache70_weight_of(
    const uk_ma_pgcache70_t *w, uint32_t file_id) {
  return uk_ma_pgcache69_weight_of(&w->w, file_id);
}
static inline int uk_ma_pgcache70_switchback(
    uk_ma_pgcache70_t *w) {
  if (!w) return -1;
  const uk_ma_pgcache53_t *b = uk_ma_pgcache70_base(w);
  uint64_t overflow_before = b->wb_overflow;
  int rc = uk_ma_pgcache69_switchback(&w->w);
  if (rc != 0) return rc;
  uint64_t overflow_after = b->wb_overflow;
  if (overflow_before > 0) w->overflow_switchbacks70++;
  if (overflow_before == overflow_after)
    w->overflow_conserved70++;
  else
    w->overflow_violations70++;
  w->overflow_before_sum70 += overflow_before;
  w->overflow_after_sum70 += overflow_after;
  if (overflow_before > w->overflow_max_before70)
    w->overflow_max_before70 = overflow_before;
  uk_ma_pgcache70_observe(w);
  return rc;
}
typedef struct {
  uk_ma_pgcache69_report_t inner;
  uint64_t overflow_switchbacks70;
  uint64_t overflow_conserved70;
  uint64_t overflow_violations70;
  uint64_t overflow_before_sum70, overflow_after_sum70;
  uint64_t overflow_max_before70;
  uint64_t reconcile_checks70, reconcile_violations70;
  uint64_t overflow_growth_ops70, overflow_growth_total70;
  uint64_t drains70, drained70_total;
  uint64_t enqueued_seen70, drained_seen70;
  uint64_t overflow_seen70;
  size_t pending_seen70;
} uk_ma_pgcache70_report_t;
static inline void uk_ma_pgcache70_report(
    const uk_ma_pgcache70_t *w, uk_ma_pgcache70_report_t *rep) {
  const uk_ma_pgcache53_t *b = uk_ma_pgcache70_base(w);
  uk_ma_pgcache69_report(&w->w, &rep->inner);
  rep->overflow_switchbacks70 = w->overflow_switchbacks70;
  rep->overflow_conserved70 = w->overflow_conserved70;
  rep->overflow_violations70 = w->overflow_violations70;
  rep->overflow_before_sum70 = w->overflow_before_sum70;
  rep->overflow_after_sum70 = w->overflow_after_sum70;
  rep->overflow_max_before70 = w->overflow_max_before70;
  rep->reconcile_checks70 = w->reconcile_checks70;
  rep->reconcile_violations70 = w->reconcile_violations70;
  rep->overflow_growth_ops70 = w->overflow_growth_ops70;
  rep->overflow_growth_total70 = w->overflow_growth_total70;
  rep->drains70 = w->drains70;
  rep->drained70_total = w->drained70_total;
  rep->enqueued_seen70 = b->wb_enqueued;
  rep->drained_seen70 = b->wb_drained;
  rep->overflow_seen70 = b->wb_overflow;
  rep->pending_seen70 = b->wb_count;
}

#endif /* UK_MATH_ALGO_H */
