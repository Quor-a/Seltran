/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uk_mem_cumr.h - memory calculate / use / manage / return (phase1).
 *
 * 岡田 2027-01-01: "再加内存计算，使用 管理 归还" (after the Rust
 * memory line; this header is the kernel-side generic face and does
 * not touch Rust files). Four faces in one place:
 *   calculate: checked align/layout/pages, fragmentation, peak
 *              estimate, guest commit tier (256MiB min, doubling,
 *              1GiB cap - the standing ukernel guest-memory caliber).
 *   use:       arena alloc (first-fit + split), checked read/write,
 *              share (refcount).
 *   manage:    ledger stats, quota, leak audit, evictable reclaim.
 *   return:    refcounted return, generation handles so use-after-
 *              return and double-return are detected, trim of tail
 *              free space back to host accounting, space reuse.
 * SELinux: allow-only - check always grants, would_deny is a finding.
 * Write/read/delete faces are retained (delete = zero + return).
 *
 * Boundary: standalone header, not yet wired into the guest
 * mmap/brk/scratch hot paths; arena is single-threaded caller-owned
 * storage. Not a host malloc replacement. Real device unverified.
 */
#ifndef UK_MEM_CUMR_H
#define UK_MEM_CUMR_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define UK_MEM_E_INVAL (-1)
#define UK_MEM_E_OOB (-2)
#define UK_MEM_E_UAF (-3)
#define UK_MEM_E_DOUBLE_RETURN (-4)
#define UK_MEM_E_QUOTA (-5)
#define UK_MEM_E_NOSPACE (-6)
#define UK_MEM_E_OVERFLOW (-7)

#define UK_MEM_F_EVICTABLE 1u
#define UK_MEM_F_PINNED 2u /* phase2: never pressure-reclaimed */
#define UK_MEM_PRESSURE_LOW 0
#define UK_MEM_PRESSURE_MED 1
#define UK_MEM_PRESSURE_HIGH 2
#define UK_MEM_PRESSURE_CRITICAL 3
#define UK_MEM_MAX_BLOCKS 256
#define UK_MEM_GUEST_MIN (256ull << 20)
#define UK_MEM_GUEST_MAX (1ull << 30)

/* ---- calculate ---- */
static inline int uk_mem_align_up(uint64_t x, uint64_t align, uint64_t *out) {
    if (!out || align == 0 || (align & (align - 1)) != 0) return UK_MEM_E_INVAL;
    if (x > UINT64_MAX - (align - 1)) return UK_MEM_E_OVERFLOW;
    *out = (x + align - 1) & ~(align - 1);
    return 0;
}

static inline int uk_mem_layout(const uint64_t *sizes, const uint64_t *aligns,
                                size_t n, size_t *offsets, uint64_t *total) {
    uint64_t cur = 0;
    if (!sizes || !aligns || !offsets || !total) return UK_MEM_E_INVAL;
    for (size_t i = 0; i < n; i++) {
        uint64_t a;
        if (uk_mem_align_up(cur, aligns[i], &a) != 0) return UK_MEM_E_OVERFLOW;
        if (a > UINT64_MAX - sizes[i]) return UK_MEM_E_OVERFLOW;
        offsets[i] = (size_t)a;
        cur = a + sizes[i];
    }
    *total = cur;
    return 0;
}

static inline int uk_mem_pages_for(uint64_t bytes, uint64_t page, uint64_t *out) {
    uint64_t a;
    if (!out || page == 0 || (page & (page - 1)) != 0) return UK_MEM_E_INVAL;
    if (uk_mem_align_up(bytes, page, &a) != 0) return UK_MEM_E_OVERFLOW;
    *out = a / page;
    return 0;
}

/* Guest commit tier: 256MiB floor, doubling, 1GiB cap. */
static inline uint64_t uk_mem_commit_tier(uint64_t need) {
    uint64_t t = UK_MEM_GUEST_MIN;
    while (t < need && t < UK_MEM_GUEST_MAX) t <<= 1;
    return t > UK_MEM_GUEST_MAX ? UK_MEM_GUEST_MAX : t;
}

static inline uint32_t uk_mem_fragmentation_permille(uint64_t free_bytes,
                                                     uint64_t largest_free) {
    if (free_bytes == 0 || largest_free >= free_bytes) return 0;
    return (uint32_t)(((free_bytes - largest_free) * 1000ull) / free_bytes);
}

static inline int uk_mem_peak_estimate(uint64_t payload, uint64_t blocks,
                                       uint64_t per_block_overhead, uint64_t *out) {
    if (!out) return UK_MEM_E_INVAL;
    if (per_block_overhead && blocks > UINT64_MAX / per_block_overhead)
        return UK_MEM_E_OVERFLOW;
    uint64_t ov = blocks * per_block_overhead;
    if (payload > UINT64_MAX - ov) return UK_MEM_E_OVERFLOW;
    *out = payload + ov;
    return 0;
}

/* ---- use / manage / return: arena ---- */
typedef struct { uint32_t idx; uint32_t gen; } uk_mem_handle;

typedef struct {
    size_t off, size;
    uint32_t gen, refs, flags;
    int live;
    uint64_t last_seq; /* phase2: LRU clock stamp */
    size_t align;      /* phase3: original alignment, kept on resize move */
} uk_mem_block;

#define UK_MEM_DEFER_MAX 64 /* phase3: deferred-return queue depth */

typedef struct {
    uint8_t *base;
    size_t capacity;      /* shrinks on trim */
    uint64_t quota;       /* max live payload bytes; 0 = capacity */
    uint64_t used, peak_used, total_allocs, total_returns;
    uint64_t returned_to_host;
    uint64_t clock, total_evicted, total_transfers, total_resizes; /* phase2 */
    uk_mem_handle defer_h[UK_MEM_DEFER_MAX];   /* phase3 */
    uint64_t defer_due[UK_MEM_DEFER_MAX];
    int defer_cls[UK_MEM_DEFER_MAX]; /* phase7: urgency class, kept on adopt */
    uint64_t defer_enqueued[UK_MEM_DEFER_MAX]; /* phase10: enqueue stamp,
                                                  UINT64_MAX = unstamped */
    uint64_t defer_seq[UK_MEM_DEFER_MAX]; /* phase10: enqueue order */
    uint64_t defer_next_seq;              /* phase10 */
    uint32_t defer_n;
    uint64_t total_deferred, total_deferred_done;
    uk_mem_block blocks[UK_MEM_MAX_BLOCKS];
} uk_mem_arena;

typedef struct {
    uint64_t used, free_bytes, largest_free, peak_used;
    uint64_t total_allocs, total_returns, returned_to_host;
    uint64_t total_evicted, total_transfers, total_resizes; /* phase2 */
    uint32_t live_blocks, fragmentation_permille;
} uk_mem_stats;

static inline int uk_mem_arena_init(uk_mem_arena *a, uint8_t *base,
                                    size_t capacity, uint64_t quota) {
    if (!a || !base || capacity == 0) return UK_MEM_E_INVAL;
    memset(a, 0, sizeof(*a));
    a->base = base;
    a->capacity = capacity;
    a->quota = quota ? quota : capacity;
    return 0;
}

static inline uk_mem_block *uk_mem_live(uk_mem_arena *a, uk_mem_handle h) {
    if (!a || h.idx >= UK_MEM_MAX_BLOCKS) return NULL;
    uk_mem_block *b = &a->blocks[h.idx];
    return (b->live && b->gen == h.gen) ? b : NULL;
}

/* First-fit over gaps between live blocks (sorted by offset scan). */
static inline int uk_mem_alloc(uk_mem_arena *a, size_t size, size_t align,
                               uint32_t flags, uk_mem_handle *out) {
    if (!a || !out || size == 0 || align == 0 || (align & (align - 1)) != 0)
        return UK_MEM_E_INVAL;
    if (a->used + size > a->quota) return UK_MEM_E_QUOTA;
    int slot = -1;
    for (int i = 0; i < UK_MEM_MAX_BLOCKS; i++)
        if (!a->blocks[i].live) { slot = i; break; }
    if (slot < 0) return UK_MEM_E_NOSPACE;
    /* candidate offsets: 0 and end of each live block */
    size_t best = (size_t)-1;
    for (int c = -1; c < UK_MEM_MAX_BLOCKS; c++) {
        size_t start;
        if (c < 0) start = 0;
        else {
            if (!a->blocks[c].live) continue;
            start = a->blocks[c].off + a->blocks[c].size;
        }
        uint64_t al;
        if (uk_mem_align_up(start, align, &al) != 0) continue;
        if (al + size > a->capacity || al + size < al) continue;
        int clash = 0;
        for (int i = 0; i < UK_MEM_MAX_BLOCKS; i++) {
            if (!a->blocks[i].live) continue;
            size_t bs = a->blocks[i].off, be = bs + a->blocks[i].size;
            if (al < be && bs < al + size) { clash = 1; break; }
        }
        if (!clash && al < best) best = (size_t)al;
    }
    if (best == (size_t)-1) return UK_MEM_E_NOSPACE;
    uk_mem_block *b = &a->blocks[slot];
    b->off = best; b->size = size; b->refs = 1; b->flags = flags; b->live = 1;
    b->align = align; /* phase3 */
    b->last_seq = ++a->clock; /* phase2 */
    b->gen++; if (b->gen == 0) b->gen = 1;
    a->used += size;
    if (a->used > a->peak_used) a->peak_used = a->used;
    a->total_allocs++;
    out->idx = (uint32_t)slot; out->gen = b->gen;
    return 0;
}

static inline int uk_mem_write(uk_mem_arena *a, uk_mem_handle h, size_t off,
                               const uint8_t *src, size_t n) {
    uk_mem_block *b = uk_mem_live(a, h);
    if (!b) return UK_MEM_E_UAF;
    if (!src || off > b->size || n > b->size - off) return UK_MEM_E_OOB;
    b->last_seq = ++a->clock; /* phase2 */
    memcpy(a->base + b->off + off, src, n);
    return 0;
}

static inline int uk_mem_read(uk_mem_arena *a, uk_mem_handle h, size_t off,
                              uint8_t *dst, size_t n) {
    uk_mem_block *b = uk_mem_live(a, h);
    if (!b) return UK_MEM_E_UAF;
    if (!dst || off > b->size || n > b->size - off) return UK_MEM_E_OOB;
    b->last_seq = ++a->clock; /* phase2 */
    memcpy(dst, a->base + b->off + off, n);
    return 0;
}

static inline int uk_mem_share(uk_mem_arena *a, uk_mem_handle h) {
    uk_mem_block *b = uk_mem_live(a, h);
    if (!b) return UK_MEM_E_UAF;
    b->refs++;
    return 0;
}

/* Return one reference; last return frees the space for reuse. */
static inline int uk_mem_return(uk_mem_arena *a, uk_mem_handle h) {
    if (!a || h.idx >= UK_MEM_MAX_BLOCKS) return UK_MEM_E_INVAL;
    uk_mem_block *b = &a->blocks[h.idx];
    if (!b->live || b->gen != h.gen) return UK_MEM_E_DOUBLE_RETURN;
    a->total_returns++;
    if (--b->refs == 0) {
        b->live = 0;
        a->used -= b->size;
    }
    return 0;
}

/* Delete face: zero the payload, then return all references. */
static inline int uk_mem_delete(uk_mem_arena *a, uk_mem_handle h) {
    uk_mem_block *b = uk_mem_live(a, h);
    if (!b) return UK_MEM_E_UAF;
    memset(a->base + b->off, 0, b->size);
    b->refs = 1;
    return uk_mem_return(a, h);
}

static inline void uk_mem_stats_get(uk_mem_arena *a, uk_mem_stats *s) {
    memset(s, 0, sizeof(*s));
    if (!a) return;
    s->used = a->used;
    s->free_bytes = a->capacity > a->used ? a->capacity - a->used : 0;
    s->peak_used = a->peak_used;
    s->total_allocs = a->total_allocs;
    s->total_returns = a->total_returns;
    s->returned_to_host = a->returned_to_host;
    s->total_evicted = a->total_evicted; /* phase2 */
    s->total_transfers = a->total_transfers;
    s->total_resizes = a->total_resizes;
    /* largest gap */
    size_t largest = 0;
    for (int c = -1; c < UK_MEM_MAX_BLOCKS; c++) {
        size_t start = c < 0 ? 0
            : (a->blocks[c].live ? a->blocks[c].off + a->blocks[c].size : 0);
        if (c >= 0 && !a->blocks[c].live) continue;
        size_t end = a->capacity;
        for (int i = 0; i < UK_MEM_MAX_BLOCKS; i++) {
            if (!a->blocks[i].live) continue;
            if (a->blocks[i].off >= start && a->blocks[i].off < end)
                end = a->blocks[i].off;
        }
        if (end > start && end - start > largest) largest = end - start;
    }
    s->largest_free = largest;
    for (int i = 0; i < UK_MEM_MAX_BLOCKS; i++)
        if (a->blocks[i].live) s->live_blocks++;
    s->fragmentation_permille =
        uk_mem_fragmentation_permille(s->free_bytes, s->largest_free);
}

/* Leak audit: list live handles (caller decides if they are leaks). */
static inline size_t uk_mem_leak_audit(uk_mem_arena *a, uk_mem_handle *out,
                                       size_t cap) {
    size_t n = 0;
    if (!a) return 0;
    for (int i = 0; i < UK_MEM_MAX_BLOCKS; i++) {
        if (!a->blocks[i].live) continue;
        if (out && n < cap) { out[n].idx = (uint32_t)i; out[n].gen = a->blocks[i].gen; }
        n++;
    }
    return n;
}

/* Reclaim evictable blocks regardless of refs (cache-style). */
static inline size_t uk_mem_reclaim_evictable(uk_mem_arena *a) {
    size_t n = 0;
    if (!a) return 0;
    for (int i = 0; i < UK_MEM_MAX_BLOCKS; i++) {
        uk_mem_block *b = &a->blocks[i];
        if (b->live && (b->flags & UK_MEM_F_EVICTABLE)) {
            b->live = 0; b->refs = 0;
            a->used -= b->size;
            a->total_returns++;
            a->total_evicted++; /* phase2 */
            n++;
        }
    }
    return n;
}

/* Trim: hand tail free space back to the host (capacity shrinks). */
static inline uint64_t uk_mem_trim(uk_mem_arena *a) {
    if (!a) return 0;
    size_t end = 0;
    for (int i = 0; i < UK_MEM_MAX_BLOCKS; i++)
        if (a->blocks[i].live) {
            size_t e = a->blocks[i].off + a->blocks[i].size;
            if (e > end) end = e;
        }
    if (end >= a->capacity) return 0;
    uint64_t t = a->capacity - end;
    a->capacity = end;
    a->returned_to_host += t;
    return t;
}

/* SELinux allow-only: always granted; would_deny is only a finding. */
static inline void uk_mem_selinux_check(int would_deny, int *granted,
                                        int *finding) {
    if (granted) *granted = 1;
    if (finding) *finding = would_deny ? 1 : 0;
}

/* ---- phase2: pressure / resize / transfer / batch return ---- */

/* Calculate: pow2 size class (min 16) and its waste permille. */
static inline int uk_mem_size_class(uint64_t size, uint64_t *class_size,
                                    uint64_t *waste_permille) {
    if (!class_size || size == 0) return UK_MEM_E_INVAL;
    uint64_t c = 16;
    while (c < size) {
        if (c > (UINT64_MAX >> 1)) return UK_MEM_E_OVERFLOW;
        c <<= 1;
    }
    *class_size = c;
    if (waste_permille) *waste_permille = (c - size) * 1000ull / c;
    return 0;
}

/* Calculate: buddy order/block size for size over a pow2 min block. */
static inline int uk_mem_buddy_order(uint64_t size, uint64_t min_block,
                                     uint32_t *order, uint64_t *block_size) {
    if (!order || !block_size || size == 0 || min_block == 0 ||
        (min_block & (min_block - 1)) != 0) return UK_MEM_E_INVAL;
    uint64_t c = min_block; uint32_t o = 0;
    while (c < size) {
        if (c > (UINT64_MAX >> 1)) return UK_MEM_E_OVERFLOW;
        c <<= 1; o++;
    }
    *order = o; *block_size = c;
    return 0;
}

/* Calculate: pressure permille of used against quota (capped 1000). */
static inline uint32_t uk_mem_pressure_permille(uint64_t used, uint64_t quota) {
    if (quota == 0 || used >= quota) return 1000;
    return (uint32_t)(used * 1000ull / quota);
}

static inline int uk_mem_pressure_level(uint64_t used, uint64_t quota) {
    uint32_t p = uk_mem_pressure_permille(used, quota);
    if (p >= 900) return UK_MEM_PRESSURE_CRITICAL;
    if (p >= 750) return UK_MEM_PRESSURE_HIGH;
    if (p >= 500) return UK_MEM_PRESSURE_MED;
    return UK_MEM_PRESSURE_LOW;
}

/* Use: explicit LRU touch (alloc/read/write also stamp the clock). */
static inline int uk_mem_touch(uk_mem_arena *a, uk_mem_handle h) {
    uk_mem_block *b = uk_mem_live(a, h);
    if (!b) return UK_MEM_E_UAF;
    b->last_seq = ++a->clock;
    return 0;
}

static inline int uk_mem_unpin(uk_mem_arena *a, uk_mem_handle h) {
    uk_mem_block *b = uk_mem_live(a, h);
    if (!b) return UK_MEM_E_UAF;
    b->flags &= ~UK_MEM_F_PINNED;
    return 0;
}

/* Use: resize in place when the gap allows, else move within the arena
 * preserving payload; same handle/generation either way. Quota is
 * charged on the delta only; failure leaves the block untouched. */
static inline int uk_mem_resize(uk_mem_arena *a, uk_mem_handle h,
                                size_t new_size) {
    uk_mem_block *b = uk_mem_live(a, h);
    if (!b) return UK_MEM_E_UAF;
    if (new_size == 0) return UK_MEM_E_INVAL;
    if (new_size > b->size && a->used + (new_size - b->size) > a->quota)
        return UK_MEM_E_QUOTA;
    if (new_size <= b->size) {
        a->used -= b->size - new_size;
        b->size = new_size;
        b->last_seq = ++a->clock;
        a->total_resizes++;
        return 0;
    }
    /* grow in place if [off, off+new_size) clashes with nobody else */
    int clash = (b->off + new_size > a->capacity);
    for (int i = 0; i < UK_MEM_MAX_BLOCKS && !clash; i++) {
        if (!a->blocks[i].live || &a->blocks[i] == b) continue;
        size_t bs = a->blocks[i].off, be = bs + a->blocks[i].size;
        if (b->off < be && bs < b->off + new_size) clash = 1;
    }
    if (!clash) {
        a->used += new_size - b->size;
        b->size = new_size;
    } else {
        /* move: find a fresh gap (excluding self), copy, then relocate */
        size_t best = (size_t)-1;
        for (int c = -1; c < UK_MEM_MAX_BLOCKS; c++) {
            size_t start;
            if (c < 0) start = 0;
            else {
                if (!a->blocks[c].live) continue;
                start = a->blocks[c].off + a->blocks[c].size;
            }
            uint64_t al;
            /* phase3: moved block keeps its original alignment */
            if (uk_mem_align_up(start, b->align ? b->align : 16, &al) != 0) continue;
            if (al + new_size > a->capacity || al + new_size < al) continue;
            int hit = 0;
            for (int i = 0; i < UK_MEM_MAX_BLOCKS; i++) {
                if (!a->blocks[i].live || &a->blocks[i] == b) continue;
                size_t bs = a->blocks[i].off, be = bs + a->blocks[i].size;
                if (al < be && bs < al + new_size) { hit = 1; break; }
            }
            /* the new home may overlap the old payload tail only if it
             * starts at/after the old end or ends at/before old start;
             * memmove handles overlap, so no extra exclusion needed */
            if (!hit && al < best) best = (size_t)al;
        }
        if (best == (size_t)-1) return UK_MEM_E_NOSPACE;
        memmove(a->base + best, a->base + b->off, b->size);
        a->used += new_size - b->size;
        b->off = best;
        b->size = new_size;
    }
    if (a->used > a->peak_used) a->peak_used = a->used;
    b->last_seq = ++a->clock;
    a->total_resizes++;
    return 0;
}

/* Manage: pressure reclaim - evict LRU evictable, non-pinned blocks
 * oldest-first until used <= target or none remain. Returns count;
 * reclaimed bytes via out param (0 when nothing evicted). */
static inline size_t uk_mem_reclaim_to(uk_mem_arena *a, uint64_t target_used,
                                       uint64_t *reclaimed_bytes) {
    size_t n = 0;
    if (reclaimed_bytes) *reclaimed_bytes = 0;
    if (!a) return 0;
    while (a->used > target_used) {
        int victim = -1;
        for (int i = 0; i < UK_MEM_MAX_BLOCKS; i++) {
            uk_mem_block *b = &a->blocks[i];
            if (!b->live || !(b->flags & UK_MEM_F_EVICTABLE) ||
                (b->flags & UK_MEM_F_PINNED)) continue;
            if (victim < 0 || b->last_seq < a->blocks[victim].last_seq)
                victim = i;
        }
        if (victim < 0) break;
        uk_mem_block *b = &a->blocks[victim];
        if (reclaimed_bytes) *reclaimed_bytes += b->size;
        a->used -= b->size;
        b->live = 0; b->refs = 0;
        a->total_returns++;
        a->total_evicted++;
        n++;
    }
    return n;
}

/* Return: batch-return every live block (all refs). */
static inline size_t uk_mem_return_all(uk_mem_arena *a) {
    size_t n = 0;
    if (!a) return 0;
    for (int i = 0; i < UK_MEM_MAX_BLOCKS; i++) {
        uk_mem_block *b = &a->blocks[i];
        if (!b->live) continue;
        a->used -= b->size;
        b->live = 0; b->refs = 0;
        a->total_returns++;
        n++;
    }
    return n;
}

/* Use/manage: move a block to another arena (copy + return source).
 * Destination failure leaves the source block fully untouched. */
static inline int uk_mem_transfer(uk_mem_arena *dst, uk_mem_arena *src,
                                  uk_mem_handle h, uk_mem_handle *out) {
    uk_mem_block *b = uk_mem_live(src, h);
    if (!b) return UK_MEM_E_UAF;
    if (!dst || !out) return UK_MEM_E_INVAL;
    uk_mem_handle nh;
    int rc = uk_mem_alloc(dst, b->size, b->align ? b->align : 16, b->flags, &nh); /* phase3 */
    if (rc != 0) return rc;
    memcpy(dst->base + dst->blocks[nh.idx].off, src->base + b->off, b->size);
    dst->total_transfers++;
    b->refs = 1;
    uk_mem_return(src, h);
    *out = nh;
    return 0;
}

/* Calculate: FNV-1a64 over the live payload (integrity before return). */
static inline int uk_mem_checksum(uk_mem_arena *a, uk_mem_handle h,
                                  uint64_t *out) {
    uk_mem_block *b = uk_mem_live(a, h);
    if (!b) return UK_MEM_E_UAF;
    if (!out) return UK_MEM_E_INVAL;
    uint64_t x = 1469598103934665603ull;
    for (size_t i = 0; i < b->size; i++) {
        x ^= a->base[b->off + i];
        x *= 1099511628211ull;
    }
    *out = x;
    return 0;
}

/* ---- phase3: buddy body / deferred return / shared view ---- */

/* Manage/use: buddy allocator body over caller storage. Capacity and
 * min_block are pow2, leaves (capacity/min_block) <= 512. Node state:
 * 0 free-whole, 1 split, 2 allocated; heap indexing from root 1. */
#define UK_MEM_BUDDY_MAX_NODES 1024
typedef struct {
    uint8_t *base;
    size_t capacity, min_block;
    uint32_t levels; /* root level 0 .. leaves level `levels` */
    uint8_t state[UK_MEM_BUDDY_MAX_NODES];
    uint64_t used_blocks, total_allocs, total_frees;
    uint64_t total_splits, total_merges;
} uk_mem_buddy;

typedef struct {
    uint64_t used_blocks, free_bytes, largest_free;
    uint64_t total_allocs, total_frees, total_splits, total_merges;
    uint32_t fragmentation_permille;
} uk_mem_buddy_stats;

static inline int uk_mem_buddy_init(uk_mem_buddy *bd, uint8_t *base,
                                    size_t capacity, size_t min_block) {
    if (!bd || !base || capacity == 0 || min_block == 0 ||
        (capacity & (capacity - 1)) != 0 ||
        (min_block & (min_block - 1)) != 0 || min_block > capacity)
        return UK_MEM_E_INVAL;
    size_t leaves = capacity / min_block;
    if (leaves > UK_MEM_BUDDY_MAX_NODES / 2) return UK_MEM_E_INVAL;
    memset(bd, 0, sizeof(*bd));
    bd->base = base; bd->capacity = capacity; bd->min_block = min_block;
    bd->levels = 0;
    while ((min_block << bd->levels) < capacity) bd->levels++;
    return 0;
}

static inline uint32_t uk_mem_buddy_level_of(uint32_t node) {
    uint32_t l = 0;
    while ((1u << (l + 1)) <= node) l++;
    return l;
}

/* Find/split a free node at target level; returns node index or 0. */
static inline uint32_t uk_mem_buddy_take(uk_mem_buddy *bd, uint32_t node,
                                         uint32_t target_level) {
    uint32_t level = uk_mem_buddy_level_of(node);
    if (bd->state[node] == 2) return 0;
    if (level == target_level) {
        if (bd->state[node] != 0) return 0;
        bd->state[node] = 2; return node;
    }
    if (level > target_level) return 0;
    if (bd->state[node] == 0) { bd->state[node] = 1; bd->total_splits++; }
    uint32_t got = uk_mem_buddy_take(bd, node * 2, target_level);
    if (!got) got = uk_mem_buddy_take(bd, node * 2 + 1, target_level);
    if (!got) { /* roll the split back if neither half could serve */
        if (bd->state[node * 2] == 0 && bd->state[node * 2 + 1] == 0)
            bd->state[node] = 0;
    }
    return got;
}

static inline int uk_mem_buddy_alloc(uk_mem_buddy *bd, size_t size,
                                     size_t *offset, uint64_t *block_size) {
    if (!bd || !offset || size == 0) return UK_MEM_E_INVAL;
    uint32_t order; uint64_t blk;
    if (uk_mem_buddy_order(size, bd->min_block, &order, &blk) != 0)
        return UK_MEM_E_INVAL;
    if (blk > bd->capacity) return UK_MEM_E_NOSPACE;
    uint32_t target_level = 0;
    while ((bd->capacity >> target_level) > blk) target_level++;
    uint32_t node = uk_mem_buddy_take(bd, 1, target_level);
    if (!node) return UK_MEM_E_NOSPACE;
    *offset = (size_t)(node - (1u << target_level)) * (size_t)blk;
    if (block_size) *block_size = blk;
    bd->used_blocks += blk;
    bd->total_allocs++;
    return 0;
}

/* Return a buddy block; merges with a free buddy up the tree.
 * Double return and misaligned offset/block are loud errors. */
static inline int uk_mem_buddy_free(uk_mem_buddy *bd, size_t offset,
                                    uint64_t block_size) {
    if (!bd || block_size == 0 || (block_size & (block_size - 1)) != 0 ||
        block_size < bd->min_block || block_size > bd->capacity ||
        offset % block_size != 0 || offset + block_size > bd->capacity)
        return UK_MEM_E_INVAL;
    uint32_t level = 0;
    while ((bd->capacity >> level) > block_size) level++;
    uint32_t node = (1u << level) + (uint32_t)(offset / block_size);
    if (bd->state[node] != 2) return UK_MEM_E_DOUBLE_RETURN;
    bd->state[node] = 0;
    bd->used_blocks -= block_size;
    bd->total_frees++;
    while (node > 1) {
        uint32_t buddy = node ^ 1u;
        if (bd->state[buddy] != 0) break;
        node >>= 1;
        bd->state[node] = 0;
        bd->total_merges++;
    }
    return 0;
}

static inline void uk_mem_buddy_stats_get(uk_mem_buddy *bd,
                                          uk_mem_buddy_stats *s) {
    memset(s, 0, sizeof(*s));
    if (!bd) return;
    s->used_blocks = bd->used_blocks;
    s->free_bytes = bd->capacity - bd->used_blocks;
    s->total_allocs = bd->total_allocs;
    s->total_frees = bd->total_frees;
    s->total_splits = bd->total_splits;
    s->total_merges = bd->total_merges;
    size_t largest = 0;
    for (uint32_t node = 1; node < (2u << bd->levels); node++) {
        if (bd->state[node] != 0) continue;
        /* only count free nodes whose parent is split (or root) */
        if (node > 1 && bd->state[node >> 1] != 1) continue;
        size_t sz = bd->capacity >> uk_mem_buddy_level_of(node);
        if (sz > largest) largest = sz;
    }
    s->largest_free = largest;
    s->fragmentation_permille =
        uk_mem_fragmentation_permille(s->free_bytes, s->largest_free);
}

/* Return: deferred return queue. The block stays live (and counted in
 * used) until uk_mem_process_deferred reaches its due tick; one
 * reference is returned then. Duplicate queueing is refused; entries
 * whose block died early are skipped, never double-returned. */
static inline int uk_mem_defer_return(uk_mem_arena *a, uk_mem_handle h,
                                      uint64_t due_tick) {
    if (!uk_mem_live(a, h)) return UK_MEM_E_UAF;
    for (uint32_t i = 0; i < a->defer_n; i++)
        if (a->defer_h[i].idx == h.idx && a->defer_h[i].gen == h.gen)
            return UK_MEM_E_INVAL;
    if (a->defer_n >= UK_MEM_DEFER_MAX) return UK_MEM_E_NOSPACE;
    a->defer_h[a->defer_n] = h;
    a->defer_due[a->defer_n] = due_tick;
    a->defer_cls[a->defer_n] = 1; /* phase7: NORMAL default */
    a->defer_enqueued[a->defer_n] = UINT64_MAX; /* phase10: unstamped */
    a->defer_seq[a->defer_n] = a->defer_next_seq++; /* phase10 */
    a->defer_n++;
    a->total_deferred++;
    return 0;
}

static inline uint32_t uk_mem_deferred_pending(uk_mem_arena *a) {
    return a ? a->defer_n : 0;
}

static inline size_t uk_mem_process_deferred(uk_mem_arena *a, uint64_t now,
                                             size_t *skipped) {
    size_t done = 0;
    if (skipped) *skipped = 0;
    if (!a) return 0;
    uint32_t i = 0;
    while (i < a->defer_n) {
        if (a->defer_due[i] > now) { i++; continue; }
        uk_mem_handle h = a->defer_h[i];
        /* swap-remove this entry */
        a->defer_n--;
        a->defer_h[i] = a->defer_h[a->defer_n];
        a->defer_due[i] = a->defer_due[a->defer_n];
        a->defer_cls[i] = a->defer_cls[a->defer_n]; /* phase7 */
        a->defer_enqueued[i] = a->defer_enqueued[a->defer_n]; /* phase10 */
        a->defer_seq[i] = a->defer_seq[a->defer_n];           /* phase10 */
        if (uk_mem_return(a, h) == 0) {
            done++;
            a->total_deferred_done++;
        } else if (skipped) {
            (*skipped)++;
        }
    }
    return done;
}

/* Use: read-only shared view. Opening shares one reference, so the
 * view stays readable after the source handle returns; delete (zero +
 * all refs) still kills it loudly. No write face on a view. */
typedef struct {
    uk_mem_arena *a;
    uk_mem_handle h;
    int open;
} uk_mem_view;

static inline int uk_mem_view_open(uk_mem_arena *a, uk_mem_handle h,
                                   uk_mem_view *v) {
    if (!v) return UK_MEM_E_INVAL;
    int rc = uk_mem_share(a, h);
    if (rc != 0) return rc;
    v->a = a; v->h = h; v->open = 1;
    return 0;
}

static inline int uk_mem_view_read(uk_mem_view *v, size_t off,
                                   uint8_t *dst, size_t n) {
    if (!v || !v->open) return UK_MEM_E_INVAL;
    return uk_mem_read(v->a, v->h, off, dst, n);
}

static inline size_t uk_mem_view_size(uk_mem_view *v) {
    if (!v || !v->open) return 0;
    uk_mem_block *b = uk_mem_live(v->a, v->h);
    return b ? b->size : 0;
}

static inline int uk_mem_view_close(uk_mem_view *v) {
    if (!v || !v->open) return UK_MEM_E_INVAL;
    v->open = 0;
    return uk_mem_return(v->a, v->h);
}

/* ---- phase4: COW view / deferred x pressure / view transfer /
 * buddy backend faces / integration assessment ---- */

/* Use: copy-on-write view. Opening shares one reference; the first
 * write while refs > 1 copies the payload to a fresh block (same
 * size/alignment/flags) so other holders keep the original bytes.
 * Sole-reference writes happen in place. Quota/space failure leaves
 * the view pointing at the original block, untouched. */
typedef struct {
    uk_mem_arena *a;
    uk_mem_handle h;
    int open;
    uint64_t cow_copies;
} uk_mem_cow;

static inline int uk_mem_cow_open(uk_mem_arena *a, uk_mem_handle h,
                                  uk_mem_cow *c) {
    if (!c) return UK_MEM_E_INVAL;
    int rc = uk_mem_share(a, h);
    if (rc != 0) return rc;
    c->a = a; c->h = h; c->open = 1; c->cow_copies = 0;
    return 0;
}

static inline int uk_mem_cow_read(uk_mem_cow *c, size_t off,
                                  uint8_t *dst, size_t n) {
    if (!c || !c->open) return UK_MEM_E_INVAL;
    return uk_mem_read(c->a, c->h, off, dst, n);
}

static inline size_t uk_mem_cow_size(uk_mem_cow *c) {
    if (!c || !c->open) return 0;
    uk_mem_block *b = uk_mem_live(c->a, c->h);
    return b ? b->size : 0;
}

static inline int uk_mem_cow_write(uk_mem_cow *c, size_t off,
                                   const uint8_t *src, size_t n) {
    if (!c || !c->open) return UK_MEM_E_INVAL;
    uk_mem_block *b = uk_mem_live(c->a, c->h);
    if (!b) return UK_MEM_E_UAF;
    if (!src || off > b->size || n > b->size - off) return UK_MEM_E_OOB;
    if (b->refs > 1) {
        uk_mem_handle nh;
        int rc = uk_mem_alloc(c->a, b->size, b->align ? b->align : 16,
                              b->flags, &nh);
        if (rc != 0) return rc;
        memcpy(c->a->base + c->a->blocks[nh.idx].off,
               c->a->base + b->off, b->size);
        uk_mem_return(c->a, c->h);
        c->h = nh;
        c->cow_copies++;
    }
    return uk_mem_write(c->a, c->h, off, src, n);
}

static inline int uk_mem_cow_close(uk_mem_cow *c) {
    if (!c || !c->open) return UK_MEM_E_INVAL;
    c->open = 0;
    return uk_mem_return(c->a, c->h);
}

/* Manage/return: deferred returns linked with pressure reclaim.
 * At HIGH/CRITICAL pressure every deferred return is accelerated
 * (due tick ignored) before evictable LRU reclaim runs; below HIGH
 * only due entries process. Returns total blocks freed. */
static inline size_t uk_mem_pressure_return(uk_mem_arena *a,
                                            uint64_t target_used,
                                            uint64_t now,
                                            size_t *deferred_done,
                                            uint64_t *reclaimed_bytes) {
    if (deferred_done) *deferred_done = 0;
    if (reclaimed_bytes) *reclaimed_bytes = 0;
    if (!a) return 0;
    int level = uk_mem_pressure_level(a->used, a->quota);
    uint64_t when = level >= UK_MEM_PRESSURE_HIGH ? UINT64_MAX : now;
    size_t done = uk_mem_process_deferred(a, when, NULL);
    if (deferred_done) *deferred_done = done;
    size_t evicted = uk_mem_reclaim_to(a, target_used, reclaimed_bytes);
    return done + evicted;
}

/* Use/manage: transfer a read-only view into another arena. Success
 * copies the payload (alignment/flags kept) and closes the view;
 * the source handle stays live. Failure leaves the view open. */
static inline int uk_mem_view_transfer(uk_mem_arena *dst, uk_mem_view *v,
                                       uk_mem_handle *out) {
    if (!dst || !v || !v->open || !out) return UK_MEM_E_INVAL;
    uk_mem_block *b = uk_mem_live(v->a, v->h);
    if (!b) return UK_MEM_E_UAF;
    uk_mem_handle nh;
    int rc = uk_mem_alloc(dst, b->size, b->align ? b->align : 16,
                          b->flags, &nh);
    if (rc != 0) return rc;
    memcpy(dst->base + dst->blocks[nh.idx].off, v->a->base + b->off, b->size);
    dst->total_transfers++;
    uk_mem_view_close(v);
    *out = nh;
    return 0;
}

/* Use/return: buddy backend faces - checked read/write against an
 * allocated block, resize (same class in place, else copy+free old,
 * failure leaves the old block intact), delete (zero + free). */
static inline int uk_mem_buddy_node_of(uk_mem_buddy *bd, size_t offset,
                                       uint64_t block_size,
                                       uint32_t *node_out) {
    if (!bd || block_size == 0 || (block_size & (block_size - 1)) != 0 ||
        block_size < bd->min_block || block_size > bd->capacity ||
        offset % block_size != 0 || offset + block_size > bd->capacity)
        return UK_MEM_E_INVAL;
    uint32_t level = 0;
    while ((bd->capacity >> level) > block_size) level++;
    uint32_t node = (1u << level) + (uint32_t)(offset / block_size);
    if (bd->state[node] != 2) return UK_MEM_E_UAF;
    if (node_out) *node_out = node;
    return 0;
}

static inline int uk_mem_buddy_write(uk_mem_buddy *bd, size_t offset,
                                     uint64_t block_size, size_t off,
                                     const uint8_t *src, size_t n) {
    int rc = uk_mem_buddy_node_of(bd, offset, block_size, NULL);
    if (rc != 0) return rc;
    if (!src || off > block_size || n > block_size - off) return UK_MEM_E_OOB;
    memcpy(bd->base + offset + off, src, n);
    return 0;
}

static inline int uk_mem_buddy_read(uk_mem_buddy *bd, size_t offset,
                                    uint64_t block_size, size_t off,
                                    uint8_t *dst, size_t n) {
    int rc = uk_mem_buddy_node_of(bd, offset, block_size, NULL);
    if (rc != 0) return rc;
    if (!dst || off > block_size || n > block_size - off) return UK_MEM_E_OOB;
    memcpy(dst, bd->base + offset + off, n);
    return 0;
}

static inline int uk_mem_buddy_resize(uk_mem_buddy *bd, size_t offset,
                                      uint64_t block_size, size_t new_size,
                                      size_t *new_offset,
                                      uint64_t *new_block_size) {
    if (!new_offset || new_size == 0) return UK_MEM_E_INVAL;
    int rc = uk_mem_buddy_node_of(bd, offset, block_size, NULL);
    if (rc != 0) return rc;
    uint32_t order; uint64_t blk;
    if (uk_mem_buddy_order(new_size, bd->min_block, &order, &blk) != 0)
        return UK_MEM_E_INVAL;
    if (blk == block_size) {
        *new_offset = offset;
        if (new_block_size) *new_block_size = blk;
        return 0;
    }
    size_t noff; uint64_t nblk;
    rc = uk_mem_buddy_alloc(bd, new_size, &noff, &nblk);
    if (rc != 0) return rc;
    size_t keep = new_size < block_size ? new_size : (size_t)block_size;
    memcpy(bd->base + noff, bd->base + offset, keep);
    uk_mem_buddy_free(bd, offset, block_size);
    *new_offset = noff;
    if (new_block_size) *new_block_size = nblk;
    return 0;
}

static inline int uk_mem_buddy_delete(uk_mem_buddy *bd, size_t offset,
                                      uint64_t block_size) {
    int rc = uk_mem_buddy_node_of(bd, offset, block_size, NULL);
    if (rc != 0) return rc;
    memset(bd->base + offset, 0, (size_t)block_size);
    return uk_mem_buddy_free(bd, offset, block_size);
}

/* Calculate/manage: integration-point assessment (guest commit tier,
 * scratch-pool pressure/fragmentation, grow/reclaim/trim advice).
 * Assessment only - it mutates nothing and does not wire this header
 * into the guest mmap/brk/scratch hot paths. SELinux allow-only. */
typedef struct {
    uint64_t commit_tier;
    uint32_t pressure_permille;
    int pressure_level;
    uint32_t fragmentation_permille;
    uint64_t largest_free;
    int recommend_grow;
    int recommend_reclaim;
    int recommend_trim;
    int selinux_granted;
    int selinux_finding;
} uk_mem_integration;

static inline int uk_mem_integration_assess(uk_mem_arena *a,
                                            uint64_t need_bytes,
                                            int would_deny,
                                            uk_mem_integration *out) {
    if (!a || !out) return UK_MEM_E_INVAL;
    uk_mem_stats s;
    uk_mem_stats_get(a, &s);
    memset(out, 0, sizeof(*out));
    out->commit_tier = uk_mem_commit_tier(need_bytes);
    out->pressure_permille = uk_mem_pressure_permille(a->used, a->quota);
    out->pressure_level = uk_mem_pressure_level(a->used, a->quota);
    out->fragmentation_permille = s.fragmentation_permille;
    out->largest_free = s.largest_free;
    out->recommend_grow = need_bytes > a->quota ? 1 : 0;
    out->recommend_reclaim =
        out->pressure_level >= UK_MEM_PRESSURE_HIGH ? 1 : 0;
    size_t end = 0;
    for (int i = 0; i < UK_MEM_MAX_BLOCKS; i++)
        if (a->blocks[i].live) {
            size_t e = a->blocks[i].off + a->blocks[i].size;
            if (e > end) end = e;
        }
    out->recommend_trim =
        (a->capacity > end && a->capacity - end > a->capacity / 4) ? 1 : 0;
    uk_mem_selinux_check(would_deny, &out->selinux_granted,
                         &out->selinux_finding);
    return 0;
}

/* ---- phase5: page-level COW / pool backend switch / graded
 * deferred queue / cross-arena COW transfer / report face ---- */

/* Use: page-level copy-on-write. The logical block is split into
 * pow2 pages, each its own arena block; sharing shares every page
 * reference, and a write copies only the touched pages that are
 * still shared (phase4 COW copied the whole block). Quota for the
 * copies is pre-checked: a write that would bust quota copies
 * nothing and writes nothing. Delete zeroes solely-owned pages and
 * returns every reference; shared pages keep the other holders'
 * bytes. */
#define UK_MEM_PCOW_MAX_PAGES 64
typedef struct {
    uk_mem_arena *a;
    uk_mem_handle pages[UK_MEM_PCOW_MAX_PAGES];
    uint32_t npages;
    size_t page_size, size;
    int open;
    uint64_t page_copies;
} uk_mem_pcow;

static inline int uk_mem_pcow_create(uk_mem_arena *a, size_t size,
                                     size_t page_size, uint32_t flags,
                                     uk_mem_pcow *out) {
    if (!a || !out || size == 0 || page_size < 16 ||
        (page_size & (page_size - 1)) != 0) return UK_MEM_E_INVAL;
    uint64_t np = (size + page_size - 1) / page_size;
    if (np > UK_MEM_PCOW_MAX_PAGES) return UK_MEM_E_INVAL;
    memset(out, 0, sizeof(*out));
    out->a = a; out->npages = (uint32_t)np;
    out->page_size = page_size; out->size = size;
    for (uint32_t i = 0; i < out->npages; i++) {
        int rc = uk_mem_alloc(a, page_size, 16, flags, &out->pages[i]);
        if (rc != 0) {
            for (uint32_t j = 0; j < i; j++) uk_mem_return(a, out->pages[j]);
            out->npages = 0;
            return rc;
        }
        memset(a->base + a->blocks[out->pages[i].idx].off, 0, page_size);
    }
    out->open = 1;
    return 0;
}

static inline int uk_mem_pcow_share(uk_mem_pcow *src, uk_mem_pcow *out) {
    if (!src || !src->open || !out) return UK_MEM_E_INVAL;
    for (uint32_t i = 0; i < src->npages; i++)
        if (!uk_mem_live(src->a, src->pages[i])) return UK_MEM_E_UAF;
    *out = *src;
    out->page_copies = 0;
    for (uint32_t i = 0; i < src->npages; i++)
        uk_mem_share(src->a, src->pages[i]);
    return 0;
}

static inline size_t uk_mem_pcow_size(uk_mem_pcow *pc) {
    return (pc && pc->open) ? pc->size : 0;
}

static inline int uk_mem_pcow_read(uk_mem_pcow *pc, size_t off,
                                   uint8_t *dst, size_t n) {
    if (!pc || !pc->open) return UK_MEM_E_INVAL;
    if (!dst || off > pc->size || n > pc->size - off) return UK_MEM_E_OOB;
    while (n > 0) {
        uint32_t p = (uint32_t)(off / pc->page_size);
        size_t po = off % pc->page_size;
        size_t chunk = pc->page_size - po;
        if (chunk > n) chunk = n;
        int rc = uk_mem_read(pc->a, pc->pages[p], po, dst, chunk);
        if (rc != 0) return rc;
        off += chunk; dst += chunk; n -= chunk;
    }
    return 0;
}

static inline int uk_mem_pcow_write(uk_mem_pcow *pc, size_t off,
                                    const uint8_t *src, size_t n) {
    if (!pc || !pc->open) return UK_MEM_E_INVAL;
    if (!src || off > pc->size || n > pc->size - off) return UK_MEM_E_OOB;
    if (n == 0) return 0;
    uint32_t first = (uint32_t)(off / pc->page_size);
    uint32_t last = (uint32_t)((off + n - 1) / pc->page_size);
    /* quota pre-check over shared touched pages: refuse atomically */
    uint64_t need = 0;
    for (uint32_t p = first; p <= last; p++) {
        uk_mem_block *b = uk_mem_live(pc->a, pc->pages[p]);
        if (!b) return UK_MEM_E_UAF;
        if (b->refs > 1) need += pc->page_size;
    }
    if (pc->a->used + need > pc->a->quota) return UK_MEM_E_QUOTA;
    for (uint32_t p = first; p <= last; p++) {
        uk_mem_block *b = uk_mem_live(pc->a, pc->pages[p]);
        if (b->refs <= 1) continue;
        uk_mem_handle nh;
        int rc = uk_mem_alloc(pc->a, pc->page_size, 16, b->flags, &nh);
        if (rc != 0) return rc; /* earlier copies stay; no bytes written */
        memcpy(pc->a->base + pc->a->blocks[nh.idx].off,
               pc->a->base + b->off, pc->page_size);
        uk_mem_return(pc->a, pc->pages[p]);
        pc->pages[p] = nh;
        pc->page_copies++;
    }
    while (n > 0) {
        uint32_t p = (uint32_t)(off / pc->page_size);
        size_t po = off % pc->page_size;
        size_t chunk = pc->page_size - po;
        if (chunk > n) chunk = n;
        int rc = uk_mem_write(pc->a, pc->pages[p], po, src, chunk);
        if (rc != 0) return rc;
        off += chunk; src += chunk; n -= chunk;
    }
    return 0;
}

static inline int uk_mem_pcow_close(uk_mem_pcow *pc) {
    if (!pc || !pc->open) return UK_MEM_E_INVAL;
    pc->open = 0;
    int rc = 0;
    for (uint32_t i = 0; i < pc->npages; i++)
        if (uk_mem_return(pc->a, pc->pages[i]) != 0) rc = UK_MEM_E_DOUBLE_RETURN;
    return rc;
}

/* Delete face: zero solely-owned pages, return every reference. */
static inline int uk_mem_pcow_delete(uk_mem_pcow *pc) {
    if (!pc || !pc->open) return UK_MEM_E_INVAL;
    for (uint32_t i = 0; i < pc->npages; i++) {
        uk_mem_block *b = uk_mem_live(pc->a, pc->pages[i]);
        if (b && b->refs == 1)
            memset(pc->a->base + b->off, 0, b->size);
    }
    return uk_mem_pcow_close(pc);
}

/* Manage/use: unified pool over either backend (arena first-fit or
 * buddy), so callers can switch backends by migrating live entries.
 * Migration copies every live entry to the destination pool and
 * only then deletes the source entries; any failure rolls the
 * destination back and leaves the source fully intact. */
#define UK_MEM_POOL_ARENA 0
#define UK_MEM_POOL_BUDDY 1
#define UK_MEM_POOL_MAX_ENTRIES 64
typedef struct {
    uk_mem_handle ah;   /* arena backend */
    size_t off;         /* buddy backend */
    uint64_t blk;       /* buddy backend block size */
    size_t size;        /* logical payload size */
    size_t align;       /* phase6: preserved across migrate */
    uint32_t flags;     /* phase6: preserved across migrate */
    uint32_t refs;      /* phase8: share reference count, 1 at alloc */
    int live;
} uk_mem_pool_entry;

typedef struct {
    int backend;
    uk_mem_arena arena;
    uk_mem_buddy buddy;
    uint64_t quota; /* buddy: cap on used_blocks; 0 = capacity */
    uk_mem_pool_entry entries[UK_MEM_POOL_MAX_ENTRIES];
    uint64_t total_migrated;
} uk_mem_pool;

static inline int uk_mem_pool_init_arena(uk_mem_pool *p, uint8_t *base,
                                         size_t capacity, uint64_t quota) {
    if (!p) return UK_MEM_E_INVAL;
    memset(p, 0, sizeof(*p));
    p->backend = UK_MEM_POOL_ARENA;
    return uk_mem_arena_init(&p->arena, base, capacity, quota);
}

static inline int uk_mem_pool_init_buddy(uk_mem_pool *p, uint8_t *base,
                                         size_t capacity, size_t min_block,
                                         uint64_t quota) {
    if (!p) return UK_MEM_E_INVAL;
    memset(p, 0, sizeof(*p));
    p->backend = UK_MEM_POOL_BUDDY;
    p->quota = quota ? quota : capacity;
    return uk_mem_buddy_init(&p->buddy, base, capacity, min_block);
}

static inline int uk_mem_pool_alloc(uk_mem_pool *p, size_t size,
                                    size_t align, uint32_t flags,
                                    uint32_t *entry_out) {
    if (!p || !entry_out || size == 0 || align == 0 ||
        (align & (align - 1)) != 0) return UK_MEM_E_INVAL;
    int slot = -1;
    for (int i = 0; i < UK_MEM_POOL_MAX_ENTRIES; i++)
        if (!p->entries[i].live) { slot = i; break; }
    if (slot < 0) return UK_MEM_E_NOSPACE;
    uk_mem_pool_entry *e = &p->entries[slot];
    memset(e, 0, sizeof(*e));
    if (p->backend == UK_MEM_POOL_ARENA) {
        int rc = uk_mem_alloc(&p->arena, size, align, flags, &e->ah);
        if (rc != 0) return rc;
    } else {
        /* buddy offsets are block-aligned; requesting at least
         * `align` bytes makes the block (hence offset) align-true */
        size_t req = size > align ? size : align;
        uint32_t order; uint64_t blk;
        if (uk_mem_buddy_order(req, p->buddy.min_block, &order, &blk) != 0)
            return UK_MEM_E_INVAL;
        if (blk > p->buddy.capacity) return UK_MEM_E_NOSPACE;
        if (p->buddy.used_blocks + blk > p->quota) return UK_MEM_E_QUOTA;
        int rc = uk_mem_buddy_alloc(&p->buddy, req, &e->off, &e->blk);
        if (rc != 0) return rc;
    }
    e->size = size;
    e->align = align; /* phase6 */
    e->flags = flags; /* phase6 */
    e->refs = 1; /* phase8 */
    e->live = 1;
    *entry_out = (uint32_t)slot;
    return 0;
}

static inline uk_mem_pool_entry *uk_mem_pool_live(uk_mem_pool *p,
                                                  uint32_t entry) {
    if (!p || entry >= UK_MEM_POOL_MAX_ENTRIES) return NULL;
    return p->entries[entry].live ? &p->entries[entry] : NULL;
}

static inline int uk_mem_pool_write(uk_mem_pool *p, uint32_t entry,
                                    size_t off, const uint8_t *src, size_t n) {
    uk_mem_pool_entry *e = uk_mem_pool_live(p, entry);
    if (!e) return UK_MEM_E_UAF;
    if (!src || off > e->size || n > e->size - off) return UK_MEM_E_OOB;
    if (p->backend == UK_MEM_POOL_ARENA)
        return uk_mem_write(&p->arena, e->ah, off, src, n);
    return uk_mem_buddy_write(&p->buddy, e->off, e->blk, off, src, n);
}

static inline int uk_mem_pool_read(uk_mem_pool *p, uint32_t entry,
                                   size_t off, uint8_t *dst, size_t n) {
    uk_mem_pool_entry *e = uk_mem_pool_live(p, entry);
    if (!e) return UK_MEM_E_UAF;
    if (!dst || off > e->size || n > e->size - off) return UK_MEM_E_OOB;
    if (p->backend == UK_MEM_POOL_ARENA)
        return uk_mem_read(&p->arena, e->ah, off, dst, n);
    return uk_mem_buddy_read(&p->buddy, e->off, e->blk, off, dst, n);
}

/* Return face: free the entry without zeroing. */
static inline int uk_mem_pool_return(uk_mem_pool *p, uint32_t entry) {
    uk_mem_pool_entry *e = uk_mem_pool_live(p, entry);
    if (!e) return UK_MEM_E_DOUBLE_RETURN;
    if (e->refs > 1) return UK_MEM_E_INVAL; /* phase8: use return_ref */
    int rc = p->backend == UK_MEM_POOL_ARENA
        ? uk_mem_return(&p->arena, e->ah)
        : uk_mem_buddy_free(&p->buddy, e->off, e->blk);
    if (rc == 0) e->live = 0;
    return rc;
}

/* Delete face: zero the payload, then free. */
static inline int uk_mem_pool_delete(uk_mem_pool *p, uint32_t entry) {
    uk_mem_pool_entry *e = uk_mem_pool_live(p, entry);
    if (!e) return UK_MEM_E_DOUBLE_RETURN;
    if (e->refs > 1) return UK_MEM_E_INVAL; /* phase8: shared entry */
    int rc = p->backend == UK_MEM_POOL_ARENA
        ? uk_mem_delete(&p->arena, e->ah)
        : uk_mem_buddy_delete(&p->buddy, e->off, e->blk);
    if (rc == 0) e->live = 0;
    return rc;
}

static inline void uk_mem_pool_stats_get(uk_mem_pool *p, uk_mem_stats *s) {
    memset(s, 0, sizeof(*s));
    if (!p) return;
    if (p->backend == UK_MEM_POOL_ARENA) {
        uk_mem_stats_get(&p->arena, s);
        return;
    }
    uk_mem_buddy_stats bs;
    uk_mem_buddy_stats_get(&p->buddy, &bs);
    s->used = bs.used_blocks;
    s->free_bytes = bs.free_bytes;
    s->largest_free = bs.largest_free;
    s->total_allocs = bs.total_allocs;
    s->total_returns = bs.total_frees;
    s->fragmentation_permille = bs.fragmentation_permille;
    for (int i = 0; i < UK_MEM_POOL_MAX_ENTRIES; i++)
        if (p->entries[i].live) s->live_blocks++;
}

/* Backend switch: move every live entry src -> dst (data preserved,
 * source entries deleted only after all copies land). Failure
 * rolls back the destination entries created here. */
static inline int uk_mem_pool_migrate(uk_mem_pool *dst, uk_mem_pool *src,
                                      size_t *moved_out) {
    if (!dst || !src || dst == src) return UK_MEM_E_INVAL;
    uint32_t created[UK_MEM_POOL_MAX_ENTRIES];
    for (int i = 0; i < UK_MEM_POOL_MAX_ENTRIES; i++) /* phase8 */
        if (src->entries[i].live && src->entries[i].refs > 1)
            return UK_MEM_E_INVAL; /* shared entries do not migrate */
    size_t ncreated = 0;
    uint8_t tmp[512];
    for (int i = 0; i < UK_MEM_POOL_MAX_ENTRIES; i++) {
        if (!src->entries[i].live) continue;
        uint32_t de;
        int rc = uk_mem_pool_alloc(dst, src->entries[i].size,
                                   src->entries[i].align ? src->entries[i].align : 16,
                                   src->entries[i].flags, &de); /* phase6 */
        if (rc != 0) goto rollback;
        created[ncreated++] = de;
        size_t off = 0, left = src->entries[i].size;
        while (left > 0) {
            size_t chunk = left > sizeof tmp ? sizeof tmp : left;
            rc = uk_mem_pool_read(src, (uint32_t)i, off, tmp, chunk);
            if (rc == 0) rc = uk_mem_pool_write(dst, de, off, tmp, chunk);
            if (rc != 0) goto rollback;
            off += chunk; left -= chunk;
        }
        continue;
    rollback:
        for (size_t j = 0; j < ncreated; j++)
            uk_mem_pool_delete(dst, created[j]);
        return rc;
    }
    for (int i = 0; i < UK_MEM_POOL_MAX_ENTRIES; i++)
        if (src->entries[i].live) uk_mem_pool_delete(src, (uint32_t)i);
    dst->total_migrated += ncreated;
    if (moved_out) *moved_out = ncreated;
    return 0;
}

/* Return: graded deferred-return queue. Entries carry an urgency
 * class; due entries process highest class first (then earliest
 * due). Under pressure, classes accelerate by level: MED runs
 * URGENT early, HIGH also NORMAL, CRITICAL everything; LAZY waits
 * for its tick below CRITICAL. */
#define UK_MEM_DEFER_LAZY 0
#define UK_MEM_DEFER_NORMAL 1
#define UK_MEM_DEFER_URGENT 2
#define UK_MEM_DEFERQ_MAX 64
typedef struct {
    uk_mem_handle h;
    uint64_t due;
    int cls;
} uk_mem_deferq_entry;

typedef struct {
    uk_mem_arena *a;
    uk_mem_deferq_entry e[UK_MEM_DEFERQ_MAX];
    uint32_t n;
    uint64_t total_done, total_skipped;
} uk_mem_deferq;

static inline int uk_mem_deferq_init(uk_mem_deferq *q, uk_mem_arena *a) {
    if (!q || !a) return UK_MEM_E_INVAL;
    memset(q, 0, sizeof(*q));
    q->a = a;
    return 0;
}

static inline int uk_mem_deferq_push(uk_mem_deferq *q, uk_mem_handle h,
                                     uint64_t due_tick, int cls) {
    if (!q || cls < UK_MEM_DEFER_LAZY || cls > UK_MEM_DEFER_URGENT)
        return UK_MEM_E_INVAL;
    if (!uk_mem_live(q->a, h)) return UK_MEM_E_UAF;
    for (uint32_t i = 0; i < q->n; i++)
        if (q->e[i].h.idx == h.idx && q->e[i].h.gen == h.gen)
            return UK_MEM_E_INVAL;
    if (q->n >= UK_MEM_DEFERQ_MAX) return UK_MEM_E_NOSPACE;
    q->e[q->n].h = h; q->e[q->n].due = due_tick; q->e[q->n].cls = cls;
    q->n++;
    return 0;
}

static inline uint32_t uk_mem_deferq_pending(uk_mem_deferq *q) {
    return q ? q->n : 0;
}

/* Internal runner: eligible = due reached, or (use_cls and class at
 * or above min_cls). limit 0 = unlimited. */
static inline size_t uk_mem_deferq_run(uk_mem_deferq *q, uint64_t now,
                                       size_t limit, int use_cls,
                                       int min_cls, size_t *skipped) {
    size_t done = 0;
    if (skipped) *skipped = 0;
    if (!q) return 0;
    while (limit == 0 || done + (skipped ? *skipped : 0) < limit) {
        int best = -1;
        for (uint32_t i = 0; i < q->n; i++) {
            int eligible = q->e[i].due <= now ||
                           (use_cls && q->e[i].cls >= min_cls);
            if (!eligible) continue;
            if (best < 0 || q->e[i].cls > q->e[best].cls ||
                (q->e[i].cls == q->e[best].cls &&
                 q->e[i].due < q->e[best].due))
                best = (int)i;
        }
        if (best < 0) break;
        uk_mem_handle h = q->e[best].h;
        q->n--;
        q->e[best] = q->e[q->n];
        if (uk_mem_return(q->a, h) == 0) {
            done++;
            q->total_done++;
        } else {
            if (skipped) (*skipped)++;
            q->total_skipped++;
        }
    }
    return done;
}

static inline size_t uk_mem_deferq_process(uk_mem_deferq *q, uint64_t now,
                                           size_t limit, size_t *skipped) {
    return uk_mem_deferq_run(q, now, limit, 0, 0, skipped);
}

/* Graded pressure return: accelerate by class, then evictable LRU
 * reclaim to target. Returns total blocks freed. */
static inline size_t uk_mem_deferq_pressure(uk_mem_deferq *q,
                                            uint64_t target_used,
                                            uint64_t now,
                                            size_t *deferred_done,
                                            uint64_t *reclaimed_bytes) {
    if (deferred_done) *deferred_done = 0;
    if (reclaimed_bytes) *reclaimed_bytes = 0;
    if (!q) return 0;
    int level = uk_mem_pressure_level(q->a->used, q->a->quota);
    int use_cls = level >= UK_MEM_PRESSURE_MED;
    int min_cls = level >= UK_MEM_PRESSURE_CRITICAL ? UK_MEM_DEFER_LAZY
                : level >= UK_MEM_PRESSURE_HIGH ? UK_MEM_DEFER_NORMAL
                : UK_MEM_DEFER_URGENT;
    size_t done = uk_mem_deferq_run(q, now, 0, use_cls, min_cls, NULL);
    if (deferred_done) *deferred_done = done;
    size_t evicted = uk_mem_reclaim_to(q->a, target_used, reclaimed_bytes);
    return done + evicted;
}

/* Use/manage: transfer a COW view's visible bytes into another
 * arena. Success copies (alignment/flags kept) and closes the COW
 * view; the source original stays live. Failure leaves it open. */
static inline int uk_mem_cow_transfer(uk_mem_arena *dst, uk_mem_cow *c,
                                      uk_mem_handle *out) {
    if (!dst || !c || !c->open || !out) return UK_MEM_E_INVAL;
    uk_mem_block *b = uk_mem_live(c->a, c->h);
    if (!b) return UK_MEM_E_UAF;
    uk_mem_handle nh;
    int rc = uk_mem_alloc(dst, b->size, b->align ? b->align : 16,
                          b->flags, &nh);
    if (rc != 0) return rc;
    memcpy(dst->base + dst->blocks[nh.idx].off, c->a->base + b->off, b->size);
    dst->total_transfers++;
    uk_mem_cow_close(c);
    *out = nh;
    return 0;
}

/* Calculate/manage: read-only scratch report face (stats + pressure
 * + commit tier snapshot and a one-line format). Reporting only -
 * mutates nothing, still not wired into guest hot paths.
 * SELinux allow-only. */
#include <stdio.h>
typedef struct {
    uint64_t used, quota, commit_tier, largest_free, returned_to_host;
    uint32_t pressure_permille, fragmentation_permille;
    int pressure_level;
    uint32_t live_blocks, deferred_pending;
    int selinux_granted, selinux_finding;
} uk_mem_report;

static inline int uk_mem_report_get(uk_mem_arena *a, uint64_t need_bytes,
                                    int would_deny, uk_mem_report *out) {
    if (!a || !out) return UK_MEM_E_INVAL;
    uk_mem_stats s;
    uk_mem_stats_get(a, &s);
    memset(out, 0, sizeof(*out));
    out->used = a->used;
    out->quota = a->quota;
    out->commit_tier = uk_mem_commit_tier(need_bytes);
    out->largest_free = s.largest_free;
    out->returned_to_host = s.returned_to_host;
    out->pressure_permille = uk_mem_pressure_permille(a->used, a->quota);
    out->pressure_level = uk_mem_pressure_level(a->used, a->quota);
    out->fragmentation_permille = s.fragmentation_permille;
    out->live_blocks = s.live_blocks;
    out->deferred_pending = a->defer_n;
    uk_mem_selinux_check(would_deny, &out->selinux_granted,
                         &out->selinux_finding);
    return 0;
}

/* Returns bytes written excluding NUL; UK_MEM_E_OOB (buf emptied)
 * when cap cannot hold the whole line - never a partial report. */
static inline int uk_mem_report_format(uk_mem_arena *a, uint64_t need_bytes,
                                       int would_deny, char *buf, size_t cap) {
    if (!buf || cap == 0) return UK_MEM_E_INVAL;
    uk_mem_report r;
    int rc = uk_mem_report_get(a, need_bytes, would_deny, &r);
    if (rc != 0) return rc;
    int len = snprintf(buf, cap,
        "used=%llu quota=%llu pressure=%u level=%d tier=%llu frag=%u "
        "largest_free=%llu live=%u deferred=%u selinux_granted=%d finding=%d",
        (unsigned long long)r.used, (unsigned long long)r.quota,
        r.pressure_permille, r.pressure_level,
        (unsigned long long)r.commit_tier, r.fragmentation_permille,
        (unsigned long long)r.largest_free, r.live_blocks,
        r.deferred_pending, r.selinux_granted, r.selinux_finding);
    if (len < 0 || (size_t)len >= cap) {
        buf[0] = '\0';
        return UK_MEM_E_OOB;
    }
    return len;
}

/* ---- phase6: pool align/flags preserved / pcow page accounting +
 * cross-arena transfer / deferq adopts arena queue / guest commit
 * report + subpage plan ---- */

/* Manage: pool entry identity (size/align/flags survive migrate;
 * buddy backend stores flags on the entry even though the buddy
 * allocator itself does not consume them). */
static inline int uk_mem_pool_entry_info(uk_mem_pool *p, uint32_t entry,
                                         size_t *size, size_t *align,
                                         uint32_t *flags) {
    uk_mem_pool_entry *e = uk_mem_pool_live(p, entry);
    if (!e) return UK_MEM_E_UAF;
    if (size) *size = e->size;
    if (align) *align = e->align;
    if (flags) *flags = e->flags;
    return 0;
}

/* Use/manage: pcow page-share accounting (refs per page, shared vs
 * solely-owned page counts) and a visible-bytes checksum. */
static inline int uk_mem_pcow_page_refs(uk_mem_pcow *pc, uint32_t page,
                                        uint32_t *refs) {
    if (!pc || !pc->open || !refs || page >= pc->npages)
        return UK_MEM_E_INVAL;
    uk_mem_block *b = uk_mem_live(pc->a, pc->pages[page]);
    if (!b) return UK_MEM_E_UAF;
    *refs = b->refs;
    return 0;
}

static inline int uk_mem_pcow_page_counts(uk_mem_pcow *pc,
                                          uint32_t *shared, uint32_t *sole) {
    if (!pc || !pc->open || !shared || !sole) return UK_MEM_E_INVAL;
    *shared = 0; *sole = 0;
    for (uint32_t i = 0; i < pc->npages; i++) {
        uk_mem_block *b = uk_mem_live(pc->a, pc->pages[i]);
        if (!b) return UK_MEM_E_UAF;
        if (b->refs > 1) (*shared)++; else (*sole)++;
    }
    return 0;
}

/* Calculate: FNV-1a64 over the pcow visible bytes (size, not pages). */
static inline int uk_mem_pcow_checksum(uk_mem_pcow *pc, uint64_t *out) {
    if (!pc || !pc->open || !out) return UK_MEM_E_INVAL;
    uint64_t x = 1469598103934665603ull;
    size_t left = pc->size;
    for (uint32_t i = 0; i < pc->npages && left > 0; i++) {
        uk_mem_block *b = uk_mem_live(pc->a, pc->pages[i]);
        if (!b) return UK_MEM_E_UAF;
        size_t chunk = left > pc->page_size ? pc->page_size : left;
        for (size_t j = 0; j < chunk; j++) {
            x ^= pc->a->base[b->off + j];
            x *= 1099511628211ull;
        }
        left -= chunk;
    }
    *out = x;
    return 0;
}

/* Use/manage: transfer a pcow's visible bytes into another arena as
 * a fresh pcow (same size/page/flags). Success closes the source;
 * failure leaves the source open and the destination clean (the
 * create face rolls its own partial pages back). */
static inline int uk_mem_pcow_transfer(uk_mem_arena *dst, uk_mem_pcow *pc,
                                       uk_mem_pcow *out) {
    if (!dst || !pc || !pc->open || !out) return UK_MEM_E_INVAL;
    uk_mem_block *b0 = uk_mem_live(pc->a, pc->pages[0]);
    if (!b0) return UK_MEM_E_UAF;
    int rc = uk_mem_pcow_create(dst, pc->size, pc->page_size, b0->flags, out);
    if (rc != 0) return rc;
    uint8_t tmp[256];
    size_t off = 0, left = pc->size;
    while (left > 0) {
        size_t chunk = left > sizeof tmp ? sizeof tmp : left;
        rc = uk_mem_pcow_read(pc, off, tmp, chunk);
        if (rc == 0) rc = uk_mem_pcow_write(out, off, tmp, chunk);
        if (rc != 0) {
            uk_mem_pcow_delete(out);
            return rc;
        }
        off += chunk; left -= chunk;
    }
    dst->total_transfers++;
    uk_mem_pcow_close(pc);
    return 0;
}

/* Return/manage: unify the two deferred queues - the graded queue
 * adopts every entry of its arena's built-in deferred queue as
 * NORMAL class (due ticks preserved), leaving the built-in queue
 * empty. Atomic: duplicate against the graded queue or capacity
 * overflow refuses before anything moves. */
static inline int uk_mem_deferq_adopt_arena(uk_mem_deferq *q,
                                            size_t *adopted) {
    if (adopted) *adopted = 0;
    if (!q || !q->a) return UK_MEM_E_INVAL;
    uk_mem_arena *a = q->a;
    if (q->n + a->defer_n > UK_MEM_DEFERQ_MAX) return UK_MEM_E_NOSPACE;
    for (uint32_t i = 0; i < a->defer_n; i++)
        for (uint32_t j = 0; j < q->n; j++)
            if (q->e[j].h.idx == a->defer_h[i].idx &&
                q->e[j].h.gen == a->defer_h[i].gen)
                return UK_MEM_E_INVAL;
    size_t n = a->defer_n;
    for (uint32_t i = 0; i < a->defer_n; i++) {
        q->e[q->n].h = a->defer_h[i];
        q->e[q->n].due = a->defer_due[i];
        q->e[q->n].cls = a->defer_cls[i] >= UK_MEM_DEFER_LAZY &&
                         a->defer_cls[i] <= UK_MEM_DEFER_URGENT
                       ? a->defer_cls[i] : UK_MEM_DEFER_NORMAL; /* phase7 */
        q->n++;
    }
    a->defer_n = 0;
    if (adopted) *adopted = n;
    return 0;
}

/* Manage: total deferred pending across both queues. */
static inline int uk_mem_deferred_total(uk_mem_arena *a, uk_mem_deferq *q,
                                        uint32_t *total) {
    if (!a || !total) return UK_MEM_E_INVAL;
    if (q && q->a != a) return UK_MEM_E_INVAL;
    *total = a->defer_n + (q ? q->n : 0);
    return 0;
}

/* Calculate/manage: guest commit-tier read-only report (need vs the
 * 256MiB-doubling-1GiB tier, headroom/overage, pressure snapshot).
 * Reporting only - mutates nothing, still not wired into guest hot
 * paths. SELinux allow-only. */
typedef struct {
    uint64_t need, commit_tier, headroom_to_tier, over_tier;
    uint64_t used, quota;
    uint32_t pressure_permille;
    int pressure_level;
    int selinux_granted, selinux_finding;
} uk_mem_guest_report;

static inline int uk_mem_guest_report_get(uint64_t need_bytes,
                                          uint64_t used, uint64_t quota,
                                          int would_deny,
                                          uk_mem_guest_report *out) {
    if (!out) return UK_MEM_E_INVAL;
    memset(out, 0, sizeof(*out));
    out->need = need_bytes;
    out->commit_tier = uk_mem_commit_tier(need_bytes);
    out->headroom_to_tier = out->commit_tier > need_bytes
        ? out->commit_tier - need_bytes : 0;
    out->over_tier = need_bytes > out->commit_tier
        ? need_bytes - out->commit_tier : 0;
    out->used = used;
    out->quota = quota;
    out->pressure_permille = uk_mem_pressure_permille(used, quota);
    out->pressure_level = uk_mem_pressure_level(used, quota);
    uk_mem_selinux_check(would_deny, &out->selinux_granted,
                         &out->selinux_finding);
    return 0;
}

/* Returns bytes written excluding NUL; UK_MEM_E_OOB (buf emptied)
 * when cap cannot hold the whole line - never a partial report. */
static inline int uk_mem_guest_report_format(uint64_t need_bytes,
                                             uint64_t used, uint64_t quota,
                                             int would_deny,
                                             char *buf, size_t cap) {
    if (!buf || cap == 0) return UK_MEM_E_INVAL;
    uk_mem_guest_report r;
    int rc = uk_mem_guest_report_get(need_bytes, used, quota, would_deny, &r);
    if (rc != 0) return rc;
    int len = snprintf(buf, cap,
        "need=%llu tier=%llu headroom=%llu over=%llu used=%llu quota=%llu "
        "pressure=%u level=%d selinux_granted=%d finding=%d",
        (unsigned long long)r.need, (unsigned long long)r.commit_tier,
        (unsigned long long)r.headroom_to_tier,
        (unsigned long long)r.over_tier,
        (unsigned long long)r.used, (unsigned long long)r.quota,
        r.pressure_permille, r.pressure_level,
        r.selinux_granted, r.selinux_finding);
    if (len < 0 || (size_t)len >= cap) {
        buf[0] = '\0';
        return UK_MEM_E_OOB;
    }
    return len;
}

/* Calculate: subpage plan for a logical block (pages of page_size,
 * each split into subpages of subpage_size; waste is the tail of
 * the last page). All sizes pow2, subpage must divide the page. */
static inline int uk_mem_subpage_plan(uint64_t size, uint64_t page_size,
                                      uint64_t subpage_size,
                                      uint64_t *pages, uint64_t *per_page,
                                      uint64_t *slots, uint64_t *waste) {
    if (!pages || !per_page || !slots || !waste || size == 0 ||
        page_size < 16 || (page_size & (page_size - 1)) != 0 ||
        subpage_size < 16 || (subpage_size & (subpage_size - 1)) != 0 ||
        subpage_size > page_size)
        return UK_MEM_E_INVAL;
    uint64_t np = (size + page_size - 1) / page_size;
    *pages = np;
    *per_page = page_size / subpage_size;
    *slots = np * *per_page;
    *waste = np * page_size - size;
    return 0;
}

/* ---- phase7: subpage-granularity COW / pool entry resize+transfer /
 * adoption preserves class / pcow read-only view / copy-cost plan ---- */

/* Use: subpage copy-on-write. The logical block is split into
 * subpages (subpage_size divides page_size); sharing shares every
 * subpage reference and a write copies only the touched shared
 * subpages - phase5/6 pcow copied whole pages. Built on the pcow
 * machinery with page_size = subpage_size, so quota pre-check,
 * delete-zeroing of solely-owned subpages and accounting carry
 * over; slots are capped by UK_MEM_PCOW_MAX_PAGES. */
typedef struct {
    uk_mem_pcow pc;
    size_t page_size, subpage_size;
} uk_mem_spcow;

static inline int uk_mem_spcow_create(uk_mem_arena *a, size_t size,
                                      size_t page_size, size_t subpage_size,
                                      uint32_t flags, uk_mem_spcow *out) {
    if (!a || !out || size == 0 || page_size < 16 ||
        (page_size & (page_size - 1)) != 0 || subpage_size < 16 ||
        (subpage_size & (subpage_size - 1)) != 0 ||
        subpage_size > page_size)
        return UK_MEM_E_INVAL;
    memset(out, 0, sizeof(*out));
    out->page_size = page_size;
    out->subpage_size = subpage_size;
    return uk_mem_pcow_create(a, size, subpage_size, flags, &out->pc);
}

static inline int uk_mem_spcow_share(uk_mem_spcow *src, uk_mem_spcow *out) {
    if (!src || !out) return UK_MEM_E_INVAL;
    out->page_size = src->page_size;
    out->subpage_size = src->subpage_size;
    return uk_mem_pcow_share(&src->pc, &out->pc);
}

static inline uint32_t uk_mem_spcow_subpages(uk_mem_spcow *sp) {
    return (sp && sp->pc.open) ? sp->pc.npages : 0;
}

static inline int uk_mem_spcow_read(uk_mem_spcow *sp, size_t off,
                                    uint8_t *dst, size_t n) {
    if (!sp) return UK_MEM_E_INVAL;
    return uk_mem_pcow_read(&sp->pc, off, dst, n);
}

static inline int uk_mem_spcow_write(uk_mem_spcow *sp, size_t off,
                                     const uint8_t *src, size_t n) {
    if (!sp) return UK_MEM_E_INVAL;
    return uk_mem_pcow_write(&sp->pc, off, src, n);
}

static inline int uk_mem_spcow_counts(uk_mem_spcow *sp,
                                      uint32_t *shared, uint32_t *sole) {
    if (!sp) return UK_MEM_E_INVAL;
    return uk_mem_pcow_page_counts(&sp->pc, shared, sole);
}

static inline int uk_mem_spcow_checksum(uk_mem_spcow *sp, uint64_t *out) {
    if (!sp) return UK_MEM_E_INVAL;
    return uk_mem_pcow_checksum(&sp->pc, out);
}

static inline int uk_mem_spcow_close(uk_mem_spcow *sp) {
    if (!sp) return UK_MEM_E_INVAL;
    return uk_mem_pcow_close(&sp->pc);
}

/* Delete face: zero solely-owned subpages, return every reference. */
static inline int uk_mem_spcow_delete(uk_mem_spcow *sp) {
    if (!sp) return UK_MEM_E_INVAL;
    return uk_mem_pcow_delete(&sp->pc);
}

/* Calculate: copy cost of a write under subpage COW vs whole-page
 * COW (touched subpages, bytes copied at subpage granularity,
 * bytes whole-page COW would copy). */
static inline int uk_mem_spcow_copy_plan(uint64_t size, uint64_t page_size,
                                         uint64_t subpage_size,
                                         uint64_t off, uint64_t n,
                                         uint64_t *touched,
                                         uint64_t *copied,
                                         uint64_t *whole_page) {
    if (!touched || !copied || !whole_page || size == 0 || n == 0 ||
        page_size < 16 || (page_size & (page_size - 1)) != 0 ||
        subpage_size < 16 || (subpage_size & (subpage_size - 1)) != 0 ||
        subpage_size > page_size || off > size || n > size - off)
        return UK_MEM_E_INVAL;
    uint64_t first = off / subpage_size;
    uint64_t last = (off + n - 1) / subpage_size;
    *touched = last - first + 1;
    *copied = *touched * subpage_size;
    uint64_t pfirst = off / page_size;
    uint64_t plast = (off + n - 1) / page_size;
    *whole_page = (plast - pfirst + 1) * page_size;
    return 0;
}

/* Use: read-only view over a pcow. Opening shares every page
 * reference, so the view stays readable after the source pcow
 * closes; there is no write face. Closing returns the references. */
typedef struct {
    uk_mem_pcow pc;
} uk_mem_pcow_view;

static inline int uk_mem_pcow_view_open(uk_mem_pcow *pc,
                                        uk_mem_pcow_view *out) {
    if (!pc || !out) return UK_MEM_E_INVAL;
    return uk_mem_pcow_share(pc, &out->pc);
}

static inline size_t uk_mem_pcow_view_size(uk_mem_pcow_view *v) {
    return v ? uk_mem_pcow_size(&v->pc) : 0;
}

static inline int uk_mem_pcow_view_read(uk_mem_pcow_view *v, size_t off,
                                        uint8_t *dst, size_t n) {
    if (!v) return UK_MEM_E_INVAL;
    return uk_mem_pcow_read(&v->pc, off, dst, n);
}

static inline int uk_mem_pcow_view_close(uk_mem_pcow_view *v) {
    if (!v) return UK_MEM_E_INVAL;
    return uk_mem_pcow_close(&v->pc);
}

/* Manage/use: resize one pool entry preserving payload prefix,
 * align and flags. Arena backend resizes in place/move via
 * uk_mem_resize; buddy backend allocates a fresh block, copies,
 * then frees the old (failure leaves the entry untouched). */
static inline int uk_mem_pool_resize(uk_mem_pool *p, uint32_t entry,
                                     size_t new_size) {
    uk_mem_pool_entry *e = uk_mem_pool_live(p, entry);
    if (!e) return UK_MEM_E_UAF;
    if (new_size == 0) return UK_MEM_E_INVAL;
    if (e->refs > 1) return UK_MEM_E_INVAL; /* phase8: shared entry */
    if (new_size == e->size) return 0;
    if (p->backend == UK_MEM_POOL_ARENA) {
        int rc = uk_mem_resize(&p->arena, e->ah, new_size);
        if (rc == 0) e->size = new_size;
        return rc;
    }
    uint32_t ne;
    int rc = uk_mem_pool_alloc(p, new_size, e->align ? e->align : 16,
                               e->flags, &ne);
    if (rc != 0) return rc;
    size_t keep = e->size < new_size ? e->size : new_size;
    uint8_t tmp[256];
    size_t off = 0;
    while (off < keep) {
        size_t chunk = keep - off > sizeof tmp ? sizeof tmp : keep - off;
        rc = uk_mem_pool_read(p, entry, off, tmp, chunk);
        if (rc == 0) rc = uk_mem_pool_write(p, ne, off, tmp, chunk);
        if (rc != 0) {
            uk_mem_pool_delete(p, ne);
            return rc;
        }
        off += chunk;
    }
    uk_mem_pool_delete(p, entry);
    p->entries[entry] = p->entries[ne];
    p->entries[ne].live = 0;
    return 0;
}

/* Manage/use: transfer one entry to another pool (size/align/flags
 * preserved, data copied). The source entry is deleted only after
 * the copy lands; failure leaves the source intact and the
 * destination clean. */
static inline int uk_mem_pool_transfer_entry(uk_mem_pool *dst,
                                             uk_mem_pool *src,
                                             uint32_t entry,
                                             uint32_t *entry_out) {
    if (!dst || !src || dst == src || !entry_out) return UK_MEM_E_INVAL;
    uk_mem_pool_entry *e = uk_mem_pool_live(src, entry);
    if (!e) return UK_MEM_E_UAF;
    uint32_t de;
    if (e->refs > 1) return UK_MEM_E_INVAL; /* phase8: shared entry */
    int rc = uk_mem_pool_alloc(dst, e->size, e->align ? e->align : 16,
                               e->flags, &de);
    if (rc != 0) return rc;
    uint8_t tmp[256];
    size_t off = 0, left = e->size;
    while (left > 0) {
        size_t chunk = left > sizeof tmp ? sizeof tmp : left;
        rc = uk_mem_pool_read(src, entry, off, tmp, chunk);
        if (rc == 0) rc = uk_mem_pool_write(dst, de, off, tmp, chunk);
        if (rc != 0) {
            uk_mem_pool_delete(dst, de);
            return rc;
        }
        off += chunk; left -= chunk;
    }
    uk_mem_pool_delete(src, entry);
    *entry_out = de;
    return 0;
}

/* Return: queue a deferred return with an urgency class in the
 * arena built-in queue; graded adoption (phase6) now preserves it
 * instead of flattening everything to NORMAL. */
static inline int uk_mem_defer_return_cls(uk_mem_arena *a, uk_mem_handle h,
                                          uint64_t due_tick, int cls) {
    if (!a || cls < UK_MEM_DEFER_LAZY || cls > UK_MEM_DEFER_URGENT)
        return UK_MEM_E_INVAL;
    int rc = uk_mem_defer_return(a, h, due_tick);
    if (rc == 0) a->defer_cls[a->defer_n - 1] = cls;
    return rc;
}

/* ---- phase8: spcow cross-arena transfer + view / pool entry share
 * reference counting / deferred aging / slot-capacity plan +
 * composed multi-chunk spcow ---- */

/* Use/manage: transfer a spcow's visible bytes into another arena
 * as a fresh spcow (same size/page/subpage/flags). Success closes
 * the source; failure leaves the source open and the destination
 * clean. Other holders sharing the source subpages are untouched. */
static inline int uk_mem_spcow_transfer(uk_mem_arena *dst, uk_mem_spcow *sp,
                                        uk_mem_spcow *out) {
    if (!dst || !sp || !out) return UK_MEM_E_INVAL;
    out->page_size = sp->page_size;
    out->subpage_size = sp->subpage_size;
    return uk_mem_pcow_transfer(dst, &sp->pc, &out->pc);
}

/* Use: read-only view over a spcow. Opening shares every subpage
 * reference, so the view stays readable after the source closes;
 * there is no write face. Closing returns the references. */
typedef struct {
    uk_mem_spcow sp;
} uk_mem_spcow_view;

static inline int uk_mem_spcow_view_open(uk_mem_spcow *sp,
                                         uk_mem_spcow_view *out) {
    if (!sp || !out) return UK_MEM_E_INVAL;
    return uk_mem_spcow_share(sp, &out->sp);
}

static inline size_t uk_mem_spcow_view_size(uk_mem_spcow_view *v) {
    return (v && v->sp.pc.open) ? v->sp.pc.size : 0;
}

static inline int uk_mem_spcow_view_read(uk_mem_spcow_view *v, size_t off,
                                         uint8_t *dst, size_t n) {
    if (!v) return UK_MEM_E_INVAL;
    return uk_mem_spcow_read(&v->sp, off, dst, n);
}

static inline int uk_mem_spcow_view_close(uk_mem_spcow_view *v) {
    if (!v) return UK_MEM_E_INVAL;
    return uk_mem_spcow_close(&v->sp);
}

/* Manage/use/return: pool entry share reference counting. Alloc
 * starts at one reference; share adds one, return_ref drops one
 * and only the last return frees the underlying block (either
 * backend). While refs > 1 the plain return/delete/resize/
 * transfer/migrate faces refuse (phase8 guards above) so a shared
 * entry cannot be freed or moved under its other holders. */
static inline int uk_mem_pool_entry_refs(uk_mem_pool *p, uint32_t entry,
                                         uint32_t *refs_out) {
    uk_mem_pool_entry *e = uk_mem_pool_live(p, entry);
    if (!e || !refs_out) return UK_MEM_E_UAF;
    *refs_out = e->refs;
    return 0;
}

static inline int uk_mem_pool_share(uk_mem_pool *p, uint32_t entry,
                                    uint32_t *refs_out) {
    uk_mem_pool_entry *e = uk_mem_pool_live(p, entry);
    if (!e) return UK_MEM_E_UAF;
    if (e->refs == 0xffffffffu) return UK_MEM_E_OVERFLOW;
    e->refs++;
    if (refs_out) *refs_out = e->refs;
    return 0;
}

static inline int uk_mem_pool_return_ref(uk_mem_pool *p, uint32_t entry,
                                         uint32_t *refs_out) {
    uk_mem_pool_entry *e = uk_mem_pool_live(p, entry);
    if (!e) return UK_MEM_E_UAF;
    if (e->refs > 1) {
        e->refs--;
        if (refs_out) *refs_out = e->refs;
        return 0;
    }
    int rc = uk_mem_pool_return(p, entry);
    if (rc == 0 && refs_out) *refs_out = 0;
    return rc;
}

/* Return/manage: deferred aging. An entry overdue by `waited`
 * ticks promotes one urgency class per full age_step waited,
 * capped at URGENT, so long-overdue LAZY work eventually reaches
 * the pressure-acceleration classes instead of starving behind
 * fresher NORMAL/URGENT entries. Not-yet-due entries never age.
 * Returns the number of entries whose class rose. */
static inline int uk_mem_deferq_age(uk_mem_deferq *q, uint64_t now,
                                    uint64_t age_step, size_t *promoted) {
    if (promoted) *promoted = 0;
    if (!q || age_step == 0) return UK_MEM_E_INVAL;
    size_t n = 0;
    for (uint32_t i = 0; i < q->n; i++) {
        if (now <= q->e[i].due) continue;
        uint64_t up = (now - q->e[i].due) / age_step;
        if (up == 0 || q->e[i].cls >= UK_MEM_DEFER_URGENT) continue;
        int cls = q->e[i].cls + (up > 2 ? 2 : (int)up);
        if (cls > UK_MEM_DEFER_URGENT) cls = UK_MEM_DEFER_URGENT;
        if (cls > q->e[i].cls) { q->e[i].cls = cls; n++; }
    }
    if (promoted) *promoted = n;
    return 0;
}

/* Same aging for the arena built-in deferred queue; the promoted
 * class survives graded adoption (phase7). */
static inline int uk_mem_defer_age(uk_mem_arena *a, uint64_t now,
                                   uint64_t age_step, size_t *promoted) {
    if (promoted) *promoted = 0;
    if (!a || age_step == 0) return UK_MEM_E_INVAL;
    size_t n = 0;
    for (uint32_t i = 0; i < a->defer_n; i++) {
        if (now <= a->defer_due[i]) continue;
        uint64_t up = (now - a->defer_due[i]) / age_step;
        int cls = a->defer_cls[i];
        if (up == 0 || cls >= UK_MEM_DEFER_URGENT) continue;
        cls += up > 2 ? 2 : (int)up;
        if (cls > UK_MEM_DEFER_URGENT) cls = UK_MEM_DEFER_URGENT;
        if (cls > a->defer_cls[i]) { a->defer_cls[i] = cls; n++; }
    }
    if (promoted) *promoted = n;
    return 0;
}

/* Calculate: spcow slot-capacity plan. A single spcow holds at
 * most cap_slots subpage handles (UK_MEM_PCOW_MAX_PAGES today);
 * this reports the subpage count, whether one spcow fits, how
 * many composed chunks a bigger block needs, and the handle-table
 * bytes the subpages cost - the expansion assessment face. */
static inline int uk_mem_spcow_slot_plan(uint64_t size, uint64_t page_size,
                                         uint64_t subpage_size,
                                         uint64_t cap_slots,
                                         uint64_t *subpages, int *fits,
                                         uint64_t *chunks,
                                         uint64_t *table_bytes) {
    if (!subpages || !fits || !chunks || !table_bytes || size == 0 ||
        cap_slots == 0 || page_size < 16 ||
        (page_size & (page_size - 1)) != 0 || subpage_size < 16 ||
        (subpage_size & (subpage_size - 1)) != 0 ||
        subpage_size > page_size)
        return UK_MEM_E_INVAL;
    uint64_t np = (size + subpage_size - 1) / subpage_size;
    *subpages = np;
    *fits = np <= cap_slots;
    *chunks = (np + cap_slots - 1) / cap_slots;
    *table_bytes = np * sizeof(uk_mem_handle);
    return 0;
}

/* Use/manage: composed multi-chunk spcow - the slot-cap expansion
 * itself. Up to UK_MEM_SPCOW_BIG_MAX_CHUNKS plain spcow chunks of
 * cap_slots subpages each compose one logical block, so the
 * 64-slot cap becomes 512 subpages without enlarging the pcow
 * handle table. Share/write-diverge/counts/delete compose over
 * the chunks; a write still copies only touched shared subpages. */
#define UK_MEM_SPCOW_BIG_MAX_CHUNKS 8
typedef struct {
    uk_mem_spcow chunks[UK_MEM_SPCOW_BIG_MAX_CHUNKS];
    uint32_t nchunks;
    size_t size, page_size, subpage_size, chunk_bytes;
    int open;
} uk_mem_spcow_big;

static inline int uk_mem_spcow_big_create(uk_mem_arena *a, size_t size,
                                          size_t page_size,
                                          size_t subpage_size,
                                          uint32_t flags,
                                          uk_mem_spcow_big *out) {
    if (!a || !out || size == 0 || page_size < 16 ||
        (page_size & (page_size - 1)) != 0 || subpage_size < 16 ||
        (subpage_size & (subpage_size - 1)) != 0 ||
        subpage_size > page_size)
        return UK_MEM_E_INVAL;
    size_t chunk_bytes = (size_t)UK_MEM_PCOW_MAX_PAGES * subpage_size;
    uint64_t nch = (size + chunk_bytes - 1) / chunk_bytes;
    if (nch > UK_MEM_SPCOW_BIG_MAX_CHUNKS) return UK_MEM_E_INVAL;
    memset(out, 0, sizeof(*out));
    out->size = size;
    out->page_size = page_size;
    out->subpage_size = subpage_size;
    out->chunk_bytes = chunk_bytes;
    out->nchunks = (uint32_t)nch;
    for (uint32_t i = 0; i < out->nchunks; i++) {
        size_t off = (size_t)i * chunk_bytes;
        size_t len = size - off > chunk_bytes ? chunk_bytes : size - off;
        int rc = uk_mem_spcow_create(a, len, page_size, subpage_size,
                                     flags, &out->chunks[i]);
        if (rc != 0) {
            for (uint32_t j = 0; j < i; j++)
                uk_mem_spcow_delete(&out->chunks[j]);
            out->nchunks = 0;
            return rc;
        }
    }
    out->open = 1;
    return 0;
}

static inline int uk_mem_spcow_big_share(uk_mem_spcow_big *src,
                                         uk_mem_spcow_big *out) {
    if (!src || !src->open || !out) return UK_MEM_E_INVAL;
    *out = *src;
    for (uint32_t i = 0; i < src->nchunks; i++) {
        int rc = uk_mem_spcow_share(&src->chunks[i], &out->chunks[i]);
        if (rc != 0) {
            for (uint32_t j = 0; j < i; j++)
                uk_mem_spcow_close(&out->chunks[j]);
            out->open = 0;
            out->nchunks = 0;
            return rc;
        }
    }
    return 0;
}

static inline uint32_t uk_mem_spcow_big_subpages(uk_mem_spcow_big *big) {
    if (!big || !big->open) return 0;
    uint32_t n = 0;
    for (uint32_t i = 0; i < big->nchunks; i++)
        n += uk_mem_spcow_subpages(&big->chunks[i]);
    return n;
}

static inline int uk_mem_spcow_big_read(uk_mem_spcow_big *big, size_t off,
                                        uint8_t *dst, size_t n) {
    if (!big || !big->open) return UK_MEM_E_INVAL;
    if (!dst || off > big->size || n > big->size - off)
        return UK_MEM_E_OOB;
    while (n > 0) {
        uint32_t c = (uint32_t)(off / big->chunk_bytes);
        size_t co = off % big->chunk_bytes;
        size_t chunk = big->chunk_bytes - co;
        if (chunk > n) chunk = n;
        int rc = uk_mem_spcow_read(&big->chunks[c], co, dst, chunk);
        if (rc != 0) return rc;
        off += chunk; dst += chunk; n -= chunk;
    }
    return 0;
}

static inline int uk_mem_spcow_big_write(uk_mem_spcow_big *big, size_t off,
                                         const uint8_t *src, size_t n) {
    if (!big || !big->open) return UK_MEM_E_INVAL;
    if (!src || off > big->size || n > big->size - off)
        return UK_MEM_E_OOB;
    while (n > 0) {
        uint32_t c = (uint32_t)(off / big->chunk_bytes);
        size_t co = off % big->chunk_bytes;
        size_t chunk = big->chunk_bytes - co;
        if (chunk > n) chunk = n;
        int rc = uk_mem_spcow_write(&big->chunks[c], co, src, chunk);
        if (rc != 0) return rc;
        off += chunk; src += chunk; n -= chunk;
    }
    return 0;
}

static inline int uk_mem_spcow_big_counts(uk_mem_spcow_big *big,
                                          uint32_t *shared, uint32_t *sole) {
    if (!big || !big->open || !shared || !sole) return UK_MEM_E_INVAL;
    *shared = 0; *sole = 0;
    for (uint32_t i = 0; i < big->nchunks; i++) {
        uint32_t s = 0, o = 0;
        int rc = uk_mem_spcow_counts(&big->chunks[i], &s, &o);
        if (rc != 0) return rc;
        *shared += s; *sole += o;
    }
    return 0;
}

static inline int uk_mem_spcow_big_close(uk_mem_spcow_big *big) {
    if (!big || !big->open) return UK_MEM_E_INVAL;
    big->open = 0;
    int rc = 0;
    for (uint32_t i = 0; i < big->nchunks; i++)
        if (uk_mem_spcow_close(&big->chunks[i]) != 0) rc = UK_MEM_E_UAF;
    return rc;
}

/* Delete face: zero solely-owned subpages in every chunk. */
static inline int uk_mem_spcow_big_delete(uk_mem_spcow_big *big) {
    if (!big || !big->open) return UK_MEM_E_INVAL;
    big->open = 0;
    int rc = 0;
    for (uint32_t i = 0; i < big->nchunks; i++)
        if (uk_mem_spcow_delete(&big->chunks[i]) != 0) rc = UK_MEM_E_UAF;
    return rc;
}

/* ---- phase9: arena block-table expansion plan + composed
 * multi-arena set / big spcow cross-arena transfer + view / pool
 * shared-entry migrate split / deferred aging by enqueue stamp ---- */

/* Calculate: block-table expansion assessment. One arena holds at
 * most cap_blocks live blocks (UK_MEM_MAX_BLOCKS today); this
 * reports whether `blocks` fits one table, how many composed
 * arenas it needs, the table bytes, and single-table headroom. */
static inline int uk_mem_arena_block_plan(uint64_t blocks,
                                          uint64_t cap_blocks,
                                          uint64_t *arenas, int *fits,
                                          uint64_t *table_bytes,
                                          uint64_t *headroom) {
    if (!arenas || !fits || !table_bytes || !headroom ||
        blocks == 0 || cap_blocks == 0)
        return UK_MEM_E_INVAL;
    *arenas = (blocks + cap_blocks - 1) / cap_blocks;
    *fits = blocks <= cap_blocks;
    *table_bytes = blocks * sizeof(uk_mem_block);
    *headroom = *fits ? cap_blocks - blocks : 0;
    return 0;
}

/* Use/manage/return: composed multi-arena set - the block-table
 * expansion itself. Up to UK_MEM_ARENA_SET_MAX caller-owned arenas
 * compose one allocation face, so live blocks are no longer capped
 * by one 256-entry table (512 proven over two arenas) without
 * enlarging uk_mem_arena or moving existing handles. Alloc tries
 * arenas in add order and falls through on quota/nospace; the set
 * handle carries the arena slot plus the arena-local handle, so
 * write/read/return/delete route back to the owning arena and
 * generation checks stay arena-local. Write/read/delete retained. */
#define UK_MEM_ARENA_SET_MAX 8
typedef struct {
    uk_mem_arena *arenas[UK_MEM_ARENA_SET_MAX];
    uint32_t n;
} uk_mem_arena_set;

typedef struct {
    uint32_t slot;
    uk_mem_handle h;
} uk_mem_set_handle;

static inline int uk_mem_arena_set_init(uk_mem_arena_set *set) {
    if (!set) return UK_MEM_E_INVAL;
    memset(set, 0, sizeof(*set));
    return 0;
}

static inline int uk_mem_arena_set_add(uk_mem_arena_set *set,
                                       uk_mem_arena *a) {
    if (!set || !a) return UK_MEM_E_INVAL;
    for (uint32_t i = 0; i < set->n; i++)
        if (set->arenas[i] == a) return UK_MEM_E_INVAL;
    if (set->n >= UK_MEM_ARENA_SET_MAX) return UK_MEM_E_NOSPACE;
    set->arenas[set->n++] = a;
    return 0;
}

static inline int uk_mem_arena_set_alloc(uk_mem_arena_set *set, size_t size,
                                         size_t align, uint32_t flags,
                                         uk_mem_set_handle *out) {
    if (!set || !out || set->n == 0) return UK_MEM_E_INVAL;
    int rc = UK_MEM_E_NOSPACE;
    for (uint32_t i = 0; i < set->n; i++) {
        rc = uk_mem_alloc(set->arenas[i], size, align, flags, &out->h);
        if (rc == 0) { out->slot = i; return 0; }
        if (rc != UK_MEM_E_QUOTA && rc != UK_MEM_E_NOSPACE) return rc;
    }
    return rc;
}

static inline uk_mem_arena *uk_mem_set_arena(uk_mem_arena_set *set,
                                             uk_mem_set_handle h) {
    if (!set || h.slot >= set->n) return NULL;
    return set->arenas[h.slot];
}

static inline int uk_mem_arena_set_write(uk_mem_arena_set *set,
                                         uk_mem_set_handle h, size_t off,
                                         const uint8_t *src, size_t n) {
    uk_mem_arena *a = uk_mem_set_arena(set, h);
    if (!a) return UK_MEM_E_INVAL;
    return uk_mem_write(a, h.h, off, src, n);
}

static inline int uk_mem_arena_set_read(uk_mem_arena_set *set,
                                        uk_mem_set_handle h, size_t off,
                                        uint8_t *dst, size_t n) {
    uk_mem_arena *a = uk_mem_set_arena(set, h);
    if (!a) return UK_MEM_E_INVAL;
    return uk_mem_read(a, h.h, off, dst, n);
}

static inline int uk_mem_arena_set_return(uk_mem_arena_set *set,
                                          uk_mem_set_handle h) {
    uk_mem_arena *a = uk_mem_set_arena(set, h);
    if (!a) return UK_MEM_E_INVAL;
    return uk_mem_return(a, h.h);
}

/* Delete face: zero the payload, then return its slot. */
static inline int uk_mem_arena_set_delete(uk_mem_arena_set *set,
                                          uk_mem_set_handle h) {
    uk_mem_arena *a = uk_mem_set_arena(set, h);
    if (!a) return UK_MEM_E_INVAL;
    return uk_mem_delete(a, h.h);
}

static inline uint32_t uk_mem_arena_set_live(uk_mem_arena_set *set) {
    if (!set) return 0;
    uint32_t live = 0;
    for (uint32_t i = 0; i < set->n; i++) {
        uk_mem_stats s;
        uk_mem_stats_get(set->arenas[i], &s);
        live += s.live_blocks;
    }
    return live;
}

static inline int uk_mem_arena_set_used(uk_mem_arena_set *set,
                                        uint64_t *used) {
    if (!set || !used) return UK_MEM_E_INVAL;
    *used = 0;
    for (uint32_t i = 0; i < set->n; i++) *used += set->arenas[i]->used;
    return 0;
}

/* Use/manage: transfer a big spcow's visible bytes into another
 * arena as a fresh big spcow (same size/page/subpage/flags). The
 * destination is built and filled first, so any failure deletes it
 * and leaves the source open; success closes the source. Other
 * holders sharing the source subpages are untouched. */
static inline int uk_mem_spcow_big_transfer(uk_mem_arena *dst,
                                            uk_mem_spcow_big *big,
                                            uk_mem_spcow_big *out) {
    if (!dst || !big || !big->open || !out || big->nchunks == 0)
        return UK_MEM_E_INVAL;
    uk_mem_block *b0 = uk_mem_live(big->chunks[0].pc.a,
                                   big->chunks[0].pc.pages[0]);
    if (!b0) return UK_MEM_E_UAF;
    int rc = uk_mem_spcow_big_create(dst, big->size, big->page_size,
                                     big->subpage_size, b0->flags, out);
    if (rc != 0) return rc;
    uint8_t tmp[256];
    size_t off = 0, left = big->size;
    while (left > 0) {
        size_t chunk = left > sizeof tmp ? sizeof tmp : left;
        rc = uk_mem_spcow_big_read(big, off, tmp, chunk);
        if (rc == 0) rc = uk_mem_spcow_big_write(out, off, tmp, chunk);
        if (rc != 0) {
            uk_mem_spcow_big_delete(out);
            return rc;
        }
        off += chunk; left -= chunk;
    }
    dst->total_transfers++;
    uk_mem_spcow_big_close(big);
    return 0;
}

/* Use: read-only view over a big spcow. Opening shares every
 * subpage reference in every chunk, so the view stays readable
 * after the source closes; there is no write face. */
typedef struct {
    uk_mem_spcow_big big;
} uk_mem_spcow_big_view;

static inline int uk_mem_spcow_big_view_open(uk_mem_spcow_big *big,
                                             uk_mem_spcow_big_view *out) {
    if (!big || !out) return UK_MEM_E_INVAL;
    return uk_mem_spcow_big_share(big, &out->big);
}

static inline size_t uk_mem_spcow_big_view_size(uk_mem_spcow_big_view *v) {
    return (v && v->big.open) ? v->big.size : 0;
}

static inline int uk_mem_spcow_big_view_read(uk_mem_spcow_big_view *v,
                                             size_t off, uint8_t *dst,
                                             size_t n) {
    if (!v) return UK_MEM_E_INVAL;
    return uk_mem_spcow_big_read(&v->big, off, dst, n);
}

static inline int uk_mem_spcow_big_view_close(uk_mem_spcow_big_view *v) {
    if (!v) return UK_MEM_E_INVAL;
    return uk_mem_spcow_big_close(&v->big);
}

/* Manage: pool migrate split face. Plain migrate (phase5/8)
 * refuses the whole batch when any entry is shared; the split
 * face moves solely-owned entries (refs == 1) and leaves shared
 * entries live in the source with their refcount intact, reporting
 * both counts. Copies land first; any failure rolls the
 * destination back and leaves every source entry untouched, and
 * source entries are deleted only after all copies land. */
static inline int uk_mem_pool_migrate_split(uk_mem_pool *dst,
                                            uk_mem_pool *src,
                                            size_t *moved_out,
                                            size_t *kept_out) {
    if (moved_out) *moved_out = 0;
    if (kept_out) *kept_out = 0;
    if (!dst || !src || dst == src) return UK_MEM_E_INVAL;
    uint32_t created[UK_MEM_POOL_MAX_ENTRIES];
    uint32_t moved_src[UK_MEM_POOL_MAX_ENTRIES];
    size_t ncreated = 0, kept = 0;
    uint8_t tmp[512];
    for (int i = 0; i < UK_MEM_POOL_MAX_ENTRIES; i++) {
        if (!src->entries[i].live) continue;
        if (src->entries[i].refs > 1) { kept++; continue; }
        uint32_t de;
        int rc = uk_mem_pool_alloc(dst, src->entries[i].size,
                                   src->entries[i].align
                                       ? src->entries[i].align : 16,
                                   src->entries[i].flags, &de);
        if (rc != 0) goto rollback;
        created[ncreated] = de;
        moved_src[ncreated] = (uint32_t)i;
        ncreated++;
        size_t off = 0, left = src->entries[i].size;
        while (left > 0) {
            size_t chunk = left > sizeof tmp ? sizeof tmp : left;
            rc = uk_mem_pool_read(src, (uint32_t)i, off, tmp, chunk);
            if (rc == 0) rc = uk_mem_pool_write(dst, de, off, tmp, chunk);
            if (rc != 0) goto rollback;
            off += chunk; left -= chunk;
        }
        continue;
    rollback:
        for (size_t j = 0; j < ncreated; j++)
            uk_mem_pool_delete(dst, created[j]);
        return rc;
    }
    for (size_t j = 0; j < ncreated; j++)
        uk_mem_pool_delete(src, moved_src[j]);
    dst->total_migrated += ncreated;
    if (moved_out) *moved_out = ncreated;
    if (kept_out) *kept_out = kept;
    return 0;
}

/* Return/manage: deferred queue with an enqueue-timestamp ledger.
 * Phase8 aging promoted by overdue amount only, so an entry with a
 * far due tick could wait arbitrarily long at LAZY; the stamped
 * queue records when each entry was enqueued and ages by waited
 * time (now - enqueued), one class per full age_step, capped at
 * URGENT. Wait queries report per-entry and oldest waited ticks;
 * a clock reading before the enqueue stamp refuses loudly instead
 * of wrapping. Processing keeps the phase5 order (due reached,
 * highest class first, then earliest due, then enqueue order). */
typedef struct {
    uk_mem_deferq q;
    uint64_t enqueued[UK_MEM_DEFERQ_MAX];
    uint64_t seq[UK_MEM_DEFERQ_MAX];
    uint64_t next_seq;
} uk_mem_deferq_stamped;

static inline int uk_mem_deferq_stamped_init(uk_mem_deferq_stamped *sq,
                                             uk_mem_arena *a) {
    if (!sq || !a) return UK_MEM_E_INVAL;
    memset(sq, 0, sizeof(*sq));
    return uk_mem_deferq_init(&sq->q, a);
}

static inline int uk_mem_deferq_stamped_push(uk_mem_deferq_stamped *sq,
                                             uk_mem_handle h,
                                             uint64_t due_tick, int cls,
                                             uint64_t now) {
    if (!sq) return UK_MEM_E_INVAL;
    uint32_t before = sq->q.n;
    int rc = uk_mem_deferq_push(&sq->q, h, due_tick, cls);
    if (rc != 0) return rc;
    sq->enqueued[before] = now;
    sq->seq[before] = sq->next_seq++;
    return 0;
}

static inline uint32_t uk_mem_deferq_stamped_pending(
    uk_mem_deferq_stamped *sq) {
    return sq ? sq->q.n : 0;
}

static inline int uk_mem_deferq_stamped_wait(uk_mem_deferq_stamped *sq,
                                             uk_mem_handle h, uint64_t now,
                                             uint64_t *waited) {
    if (!sq || !waited) return UK_MEM_E_INVAL;
    for (uint32_t i = 0; i < sq->q.n; i++) {
        if (sq->q.e[i].h.idx == h.idx && sq->q.e[i].h.gen == h.gen) {
            if (now < sq->enqueued[i]) return UK_MEM_E_INVAL;
            *waited = now - sq->enqueued[i];
            return 0;
        }
    }
    return UK_MEM_E_UAF;
}

static inline int uk_mem_deferq_stamped_oldest_wait(
    uk_mem_deferq_stamped *sq, uint64_t now, uint64_t *oldest) {
    if (!sq || !oldest) return UK_MEM_E_INVAL;
    *oldest = 0;
    for (uint32_t i = 0; i < sq->q.n; i++) {
        if (now < sq->enqueued[i]) return UK_MEM_E_INVAL;
        uint64_t waited = now - sq->enqueued[i];
        if (waited > *oldest) *oldest = waited;
    }
    return 0;
}

static inline int uk_mem_deferq_stamped_age(uk_mem_deferq_stamped *sq,
                                            uint64_t now,
                                            uint64_t age_step,
                                            size_t *promoted) {
    if (promoted) *promoted = 0;
    if (!sq || age_step == 0) return UK_MEM_E_INVAL;
    size_t n = 0;
    for (uint32_t i = 0; i < sq->q.n; i++) {
        if (now < sq->enqueued[i]) return UK_MEM_E_INVAL;
        uint64_t up = (now - sq->enqueued[i]) / age_step;
        if (up == 0 || sq->q.e[i].cls >= UK_MEM_DEFER_URGENT) continue;
        int cls = sq->q.e[i].cls + (up > 2 ? 2 : (int)up);
        if (cls > UK_MEM_DEFER_URGENT) cls = UK_MEM_DEFER_URGENT;
        if (cls > sq->q.e[i].cls) { sq->q.e[i].cls = cls; n++; }
    }
    if (promoted) *promoted = n;
    return 0;
}

static inline size_t uk_mem_deferq_stamped_process(
    uk_mem_deferq_stamped *sq, uint64_t now, size_t limit,
    size_t *skipped) {
    size_t done = 0;
    if (skipped) *skipped = 0;
    if (!sq) return 0;
    while (limit == 0 || done + (skipped ? *skipped : 0) < limit) {
        int best = -1;
        for (uint32_t i = 0; i < sq->q.n; i++) {
            if (sq->q.e[i].due > now) continue;
            if (best < 0 || sq->q.e[i].cls > sq->q.e[best].cls ||
                (sq->q.e[i].cls == sq->q.e[best].cls &&
                 (sq->q.e[i].due < sq->q.e[best].due ||
                  (sq->q.e[i].due == sq->q.e[best].due &&
                   sq->seq[i] < sq->seq[best]))))
                best = (int)i;
        }
        if (best < 0) break;
        uk_mem_handle h = sq->q.e[best].h;
        sq->q.n--;
        sq->q.e[best] = sq->q.e[sq->q.n];
        sq->enqueued[best] = sq->enqueued[sq->q.n];
        sq->seq[best] = sq->seq[sq->q.n];
        if (uk_mem_return(sq->q.a, h) == 0) {
            done++;
            sq->q.total_done++;
        } else {
            if (skipped) (*skipped)++;
            sq->q.total_skipped++;
        }
    }
    return done;
}

/* ---- phase10: big spcow on an arena set / stamped pressure +
 * built-in enqueue stamps / pool split-migrate plan + rollback /
 * arena-set share reference counting ---- */

/* Manage: live reference count of one arena block. */
static inline int uk_mem_refs(uk_mem_arena *a, uk_mem_handle h,
                              uint32_t *refs_out) {
    uk_mem_block *b = uk_mem_live(a, h);
    if (!b || !refs_out) return UK_MEM_E_UAF;
    *refs_out = b->refs;
    return 0;
}

/* Use/manage/return: arena-set share reference counting, mirroring
 * the pool face (phase8). Share adds one reference, return_ref
 * drops one and only the last return frees the block; the plain
 * set return face also drops one reference, while set delete
 * still zeroes and returns every reference at once. */
static inline int uk_mem_arena_set_share(uk_mem_arena_set *set,
                                         uk_mem_set_handle h,
                                         uint32_t *refs_out) {
    uk_mem_arena *a = uk_mem_set_arena(set, h);
    if (!a) return UK_MEM_E_INVAL;
    uk_mem_block *b = uk_mem_live(a, h.h);
    if (!b) return UK_MEM_E_UAF;
    if (b->refs == 0xffffffffu) return UK_MEM_E_OVERFLOW;
    int rc = uk_mem_share(a, h.h);
    if (rc == 0 && refs_out) *refs_out = b->refs;
    return rc;
}

static inline int uk_mem_arena_set_refs(uk_mem_arena_set *set,
                                        uk_mem_set_handle h,
                                        uint32_t *refs_out) {
    uk_mem_arena *a = uk_mem_set_arena(set, h);
    if (!a) return UK_MEM_E_INVAL;
    return uk_mem_refs(a, h.h, refs_out);
}

static inline int uk_mem_arena_set_return_ref(uk_mem_arena_set *set,
                                              uk_mem_set_handle h,
                                              uint32_t *refs_out) {
    uk_mem_arena *a = uk_mem_set_arena(set, h);
    if (!a) return UK_MEM_E_INVAL;
    uint32_t refs = 0;
    int rc = uk_mem_refs(a, h.h, &refs);
    if (rc != 0) return UK_MEM_E_DOUBLE_RETURN;
    rc = uk_mem_return(a, h.h);
    if (rc == 0 && refs_out) *refs_out = refs - 1;
    return rc;
}

/* Use/manage: big spcow built on an arena set - the single-arena
 * ceiling removal. A plain big spcow (phase8) puts every chunk in
 * one arena, so 512 subpages need 512 live blocks and bust the
 * 256-entry block table; here chunks are placed round-robin over
 * the set's arenas (falling through on quota/nospace), so the
 * same 512-subpage block lives over two arenas (each table then
 * exactly full, so a COW copy there refuses loudly for want of a
 * slot - copy headroom needs a third arena or a smaller block).
 * Share, write
 * divergence, counts, view, close and delete compose over the
 * chunks exactly as the single-arena big; a write still copies
 * only touched shared subpages, in the chunk's own arena. Create
 * failure deletes every chunk already built. */
typedef struct {
    uk_mem_spcow chunks[UK_MEM_SPCOW_BIG_MAX_CHUNKS];
    uint32_t nchunks;
    size_t size, page_size, subpage_size, chunk_bytes;
    int open;
} uk_mem_spcow_big_set;

static inline int uk_mem_spcow_big_set_create(uk_mem_arena_set *set,
                                              size_t size,
                                              size_t page_size,
                                              size_t subpage_size,
                                              uint32_t flags,
                                              uk_mem_spcow_big_set *out) {
    if (!set || set->n == 0 || !out || size == 0 || page_size < 16 ||
        (page_size & (page_size - 1)) != 0 || subpage_size < 16 ||
        (subpage_size & (subpage_size - 1)) != 0 ||
        subpage_size > page_size)
        return UK_MEM_E_INVAL;
    size_t chunk_bytes = (size_t)UK_MEM_PCOW_MAX_PAGES * subpage_size;
    uint64_t nch = (size + chunk_bytes - 1) / chunk_bytes;
    if (nch > UK_MEM_SPCOW_BIG_MAX_CHUNKS) return UK_MEM_E_INVAL;
    memset(out, 0, sizeof(*out));
    out->size = size;
    out->page_size = page_size;
    out->subpage_size = subpage_size;
    out->chunk_bytes = chunk_bytes;
    out->nchunks = (uint32_t)nch;
    for (uint32_t i = 0; i < out->nchunks; i++) {
        size_t off = (size_t)i * chunk_bytes;
        size_t len = size - off > chunk_bytes ? chunk_bytes : size - off;
        int rc = UK_MEM_E_NOSPACE;
        for (uint32_t k = 0; k < set->n; k++) {
            uk_mem_arena *a = set->arenas[(i + k) % set->n];
            rc = uk_mem_spcow_create(a, len, page_size, subpage_size,
                                     flags, &out->chunks[i]);
            if (rc == 0) break;
            if (rc != UK_MEM_E_QUOTA && rc != UK_MEM_E_NOSPACE) break;
        }
        if (rc != 0) {
            for (uint32_t j = 0; j < i; j++)
                uk_mem_spcow_delete(&out->chunks[j]);
            out->nchunks = 0;
            return rc;
        }
    }
    out->open = 1;
    return 0;
}

static inline int uk_mem_spcow_big_set_share(uk_mem_spcow_big_set *src,
                                             uk_mem_spcow_big_set *out) {
    if (!src || !src->open || !out) return UK_MEM_E_INVAL;
    *out = *src;
    for (uint32_t i = 0; i < src->nchunks; i++) {
        int rc = uk_mem_spcow_share(&src->chunks[i], &out->chunks[i]);
        if (rc != 0) {
            for (uint32_t j = 0; j < i; j++)
                uk_mem_spcow_close(&out->chunks[j]);
            out->open = 0;
            out->nchunks = 0;
            return rc;
        }
    }
    return 0;
}

static inline uint32_t uk_mem_spcow_big_set_subpages(
    uk_mem_spcow_big_set *big) {
    if (!big || !big->open) return 0;
    uint32_t n = 0;
    for (uint32_t i = 0; i < big->nchunks; i++)
        n += uk_mem_spcow_subpages(&big->chunks[i]);
    return n;
}

static inline int uk_mem_spcow_big_set_read(uk_mem_spcow_big_set *big,
                                            size_t off, uint8_t *dst,
                                            size_t n) {
    if (!big || !big->open) return UK_MEM_E_INVAL;
    if (!dst || off > big->size || n > big->size - off)
        return UK_MEM_E_OOB;
    while (n > 0) {
        uint32_t c = (uint32_t)(off / big->chunk_bytes);
        size_t co = off % big->chunk_bytes;
        size_t chunk = big->chunk_bytes - co;
        if (chunk > n) chunk = n;
        int rc = uk_mem_spcow_read(&big->chunks[c], co, dst, chunk);
        if (rc != 0) return rc;
        off += chunk; dst += chunk; n -= chunk;
    }
    return 0;
}

static inline int uk_mem_spcow_big_set_write(uk_mem_spcow_big_set *big,
                                             size_t off,
                                             const uint8_t *src, size_t n) {
    if (!big || !big->open) return UK_MEM_E_INVAL;
    if (!src || off > big->size || n > big->size - off)
        return UK_MEM_E_OOB;
    while (n > 0) {
        uint32_t c = (uint32_t)(off / big->chunk_bytes);
        size_t co = off % big->chunk_bytes;
        size_t chunk = big->chunk_bytes - co;
        if (chunk > n) chunk = n;
        int rc = uk_mem_spcow_write(&big->chunks[c], co, src, chunk);
        if (rc != 0) return rc;
        off += chunk; src += chunk; n -= chunk;
    }
    return 0;
}

static inline int uk_mem_spcow_big_set_counts(uk_mem_spcow_big_set *big,
                                              uint32_t *shared,
                                              uint32_t *sole) {
    if (!big || !big->open || !shared || !sole) return UK_MEM_E_INVAL;
    *shared = 0; *sole = 0;
    for (uint32_t i = 0; i < big->nchunks; i++) {
        uint32_t s = 0, o = 0;
        int rc = uk_mem_spcow_counts(&big->chunks[i], &s, &o);
        if (rc != 0) return rc;
        *shared += s; *sole += o;
    }
    return 0;
}

static inline int uk_mem_spcow_big_set_close(uk_mem_spcow_big_set *big) {
    if (!big || !big->open) return UK_MEM_E_INVAL;
    big->open = 0;
    int rc = 0;
    for (uint32_t i = 0; i < big->nchunks; i++)
        if (uk_mem_spcow_close(&big->chunks[i]) != 0) rc = UK_MEM_E_UAF;
    return rc;
}

/* Delete face: zero solely-owned subpages in every chunk. */
static inline int uk_mem_spcow_big_set_delete(uk_mem_spcow_big_set *big) {
    if (!big || !big->open) return UK_MEM_E_INVAL;
    big->open = 0;
    int rc = 0;
    for (uint32_t i = 0; i < big->nchunks; i++)
        if (uk_mem_spcow_delete(&big->chunks[i]) != 0) rc = UK_MEM_E_UAF;
    return rc;
}

/* Use: read-only view over a set big spcow; opening shares every
 * subpage reference in every chunk, across all arenas involved. */
typedef struct {
    uk_mem_spcow_big_set big;
} uk_mem_spcow_big_set_view;

static inline int uk_mem_spcow_big_set_view_open(
    uk_mem_spcow_big_set *big, uk_mem_spcow_big_set_view *out) {
    if (!big || !out) return UK_MEM_E_INVAL;
    return uk_mem_spcow_big_set_share(big, &out->big);
}

static inline size_t uk_mem_spcow_big_set_view_size(
    uk_mem_spcow_big_set_view *v) {
    return (v && v->big.open) ? v->big.size : 0;
}

static inline int uk_mem_spcow_big_set_view_read(
    uk_mem_spcow_big_set_view *v, size_t off, uint8_t *dst, size_t n) {
    if (!v) return UK_MEM_E_INVAL;
    return uk_mem_spcow_big_set_read(&v->big, off, dst, n);
}

static inline int uk_mem_spcow_big_set_view_close(
    uk_mem_spcow_big_set_view *v) {
    if (!v) return UK_MEM_E_INVAL;
    return uk_mem_spcow_big_set_close(&v->big);
}

/* Return/manage: built-in queue enqueue stamps. The plain
 * uk_mem_defer_return face stays unstamped (UINT64_MAX sentinel);
 * the stamped face records when the entry was queued so wait
 * accounting and aging by waited time work on the built-in queue
 * too, not only the stamped graded queue (phase9). Unstamped
 * entries are skipped by wait/oldest/age faces - never guessed. */
static inline int uk_mem_defer_return_stamped(uk_mem_arena *a,
                                              uk_mem_handle h,
                                              uint64_t due_tick, int cls,
                                              uint64_t now) {
    if (!a || cls < UK_MEM_DEFER_LAZY || cls > UK_MEM_DEFER_URGENT)
        return UK_MEM_E_INVAL;
    int rc = uk_mem_defer_return(a, h, due_tick);
    if (rc == 0) {
        a->defer_cls[a->defer_n - 1] = cls;
        a->defer_enqueued[a->defer_n - 1] = now;
    }
    return rc;
}

static inline int uk_mem_defer_wait(uk_mem_arena *a, uk_mem_handle h,
                                    uint64_t now, uint64_t *waited) {
    if (!a || !waited) return UK_MEM_E_INVAL;
    for (uint32_t i = 0; i < a->defer_n; i++) {
        if (a->defer_h[i].idx == h.idx && a->defer_h[i].gen == h.gen) {
            if (a->defer_enqueued[i] == UINT64_MAX) return UK_MEM_E_INVAL;
            if (now < a->defer_enqueued[i]) return UK_MEM_E_INVAL;
            *waited = now - a->defer_enqueued[i];
            return 0;
        }
    }
    return UK_MEM_E_UAF;
}

static inline int uk_mem_defer_oldest_wait(uk_mem_arena *a, uint64_t now,
                                           uint64_t *oldest) {
    if (!a || !oldest) return UK_MEM_E_INVAL;
    *oldest = 0;
    for (uint32_t i = 0; i < a->defer_n; i++) {
        if (a->defer_enqueued[i] == UINT64_MAX) continue;
        if (now < a->defer_enqueued[i]) return UK_MEM_E_INVAL;
        uint64_t waited = now - a->defer_enqueued[i];
        if (waited > *oldest) *oldest = waited;
    }
    return 0;
}

/* Aging by waited time on the built-in queue: one class per full
 * age_step waited since enqueue, capped at URGENT; unstamped
 * entries never age. Clock-before-stamp refuses before mutating. */
static inline int uk_mem_defer_age_by_wait(uk_mem_arena *a, uint64_t now,
                                           uint64_t age_step,
                                           size_t *promoted) {
    if (promoted) *promoted = 0;
    if (!a || age_step == 0) return UK_MEM_E_INVAL;
    for (uint32_t i = 0; i < a->defer_n; i++)
        if (a->defer_enqueued[i] != UINT64_MAX &&
            now < a->defer_enqueued[i])
            return UK_MEM_E_INVAL;
    size_t n = 0;
    for (uint32_t i = 0; i < a->defer_n; i++) {
        if (a->defer_enqueued[i] == UINT64_MAX) continue;
        uint64_t up = (now - a->defer_enqueued[i]) / age_step;
        int cls = a->defer_cls[i];
        if (up == 0 || cls >= UK_MEM_DEFER_URGENT) continue;
        cls += up > 2 ? 2 : (int)up;
        if (cls > UK_MEM_DEFER_URGENT) cls = UK_MEM_DEFER_URGENT;
        if (cls > a->defer_cls[i]) { a->defer_cls[i] = cls; n++; }
    }
    if (promoted) *promoted = n;
    return 0;
}

/* Adoption into the stamped queue preserving enqueue stamps;
 * unstamped built-in entries are stamped `now` (conservative:
 * their waited time starts at adoption, never backdated).
 * Atomic like phase6 adoption: duplicate or capacity overflow
 * refuses before anything moves. */
static inline int uk_mem_deferq_stamped_adopt_arena(
    uk_mem_deferq_stamped *sq, uint64_t now, size_t *adopted) {
    if (adopted) *adopted = 0;
    if (!sq || !sq->q.a) return UK_MEM_E_INVAL;
    uk_mem_arena *a = sq->q.a;
    if (sq->q.n + a->defer_n > UK_MEM_DEFERQ_MAX) return UK_MEM_E_NOSPACE;
    for (uint32_t i = 0; i < a->defer_n; i++)
        for (uint32_t j = 0; j < sq->q.n; j++)
            if (sq->q.e[j].h.idx == a->defer_h[i].idx &&
                sq->q.e[j].h.gen == a->defer_h[i].gen)
                return UK_MEM_E_INVAL;
    size_t n = a->defer_n;
    for (uint32_t i = 0; i < a->defer_n; i++) {
        sq->q.e[sq->q.n].h = a->defer_h[i];
        sq->q.e[sq->q.n].due = a->defer_due[i];
        sq->q.e[sq->q.n].cls = a->defer_cls[i] >= UK_MEM_DEFER_LAZY &&
                                       a->defer_cls[i] <= UK_MEM_DEFER_URGENT
                                   ? a->defer_cls[i]
                                   : UK_MEM_DEFER_NORMAL;
        sq->enqueued[sq->q.n] = a->defer_enqueued[i] == UINT64_MAX
                                    ? now
                                    : a->defer_enqueued[i];
        sq->seq[sq->q.n] = sq->next_seq++;
        sq->q.n++;
    }
    a->defer_n = 0;
    if (adopted) *adopted = n;
    return 0;
}

/* Return/manage: stamped pressure face. Ages by waited time first
 * when age_step > 0 (a long-waiting LAZY entry can lift into the
 * accelerated class), then accelerates by pressure level exactly
 * like the graded face (phase5: MED runs URGENT early, HIGH also
 * NORMAL, CRITICAL everything), then evictable LRU reclaim to
 * target. Stamp/seq ledgers stay synced through swap-remove.
 * Returns total blocks freed. */
static inline size_t uk_mem_deferq_stamped_pressure(
    uk_mem_deferq_stamped *sq, uint64_t target_used, uint64_t now,
    uint64_t age_step, size_t *deferred_done, uint64_t *reclaimed_bytes) {
    if (deferred_done) *deferred_done = 0;
    if (reclaimed_bytes) *reclaimed_bytes = 0;
    if (!sq) return 0;
    if (age_step > 0) {
        size_t promoted = 0;
        if (uk_mem_deferq_stamped_age(sq, now, age_step, &promoted) != 0)
            return 0;
    }
    int level = uk_mem_pressure_level(sq->q.a->used, sq->q.a->quota);
    int use_cls = level >= UK_MEM_PRESSURE_MED;
    int min_cls = level >= UK_MEM_PRESSURE_CRITICAL ? UK_MEM_DEFER_LAZY
                : level >= UK_MEM_PRESSURE_HIGH ? UK_MEM_DEFER_NORMAL
                : UK_MEM_DEFER_URGENT;
    size_t done = 0;
    for (;;) {
        int best = -1;
        for (uint32_t i = 0; i < sq->q.n; i++) {
            int eligible = sq->q.e[i].due <= now ||
                           (use_cls && sq->q.e[i].cls >= min_cls);
            if (!eligible) continue;
            if (best < 0 || sq->q.e[i].cls > sq->q.e[best].cls ||
                (sq->q.e[i].cls == sq->q.e[best].cls &&
                 (sq->q.e[i].due < sq->q.e[best].due ||
                  (sq->q.e[i].due == sq->q.e[best].due &&
                   sq->seq[i] < sq->seq[best]))))
                best = (int)i;
        }
        if (best < 0) break;
        uk_mem_handle h = sq->q.e[best].h;
        sq->q.n--;
        sq->q.e[best] = sq->q.e[sq->q.n];
        sq->enqueued[best] = sq->enqueued[sq->q.n];
        sq->seq[best] = sq->seq[sq->q.n];
        if (uk_mem_return(sq->q.a, h) == 0) {
            done++;
            sq->q.total_done++;
        } else {
            sq->q.total_skipped++;
        }
    }
    if (deferred_done) *deferred_done = done;
    size_t evicted = uk_mem_reclaim_to(sq->q.a, target_used,
                                       reclaimed_bytes);
    return done + evicted;
}

/* Calculate/manage: split-migrate preflight plan. Reports how
 * many entries would move (refs == 1), how many shared entries
 * would stay, the payload bytes that would move, and whether the
 * destination has the entry slots and quota headroom for them.
 * Quota/slots only: buddy fragmentation can still refuse a plan
 * that fits, in which case split-migrate rolls the destination
 * back and leaves the source intact (phase9). Mutates nothing. */
static inline int uk_mem_pool_migrate_split_plan(uk_mem_pool *dst,
                                                 uk_mem_pool *src,
                                                 size_t *movable_out,
                                                 size_t *kept_out,
                                                 uint64_t *bytes_out,
                                                 int *fits_out) {
    if (!dst || !src || dst == src || !movable_out || !kept_out ||
        !bytes_out || !fits_out)
        return UK_MEM_E_INVAL;
    size_t movable = 0, kept = 0, free_slots = 0;
    uint64_t bytes = 0, need = 0;
    for (int i = 0; i < UK_MEM_POOL_MAX_ENTRIES; i++) {
        if (!dst->entries[i].live) free_slots++;
        if (!src->entries[i].live) continue;
        if (src->entries[i].refs > 1) { kept++; continue; }
        movable++;
        bytes += src->entries[i].size;
        if (dst->backend == UK_MEM_POOL_BUDDY) {
            size_t req = src->entries[i].size >
                                 (src->entries[i].align
                                      ? src->entries[i].align : 16)
                             ? src->entries[i].size
                             : (src->entries[i].align
                                    ? src->entries[i].align : 16);
            uint32_t order; uint64_t blk;
            if (uk_mem_buddy_order(req, dst->buddy.min_block,
                                   &order, &blk) != 0)
                return UK_MEM_E_INVAL;
            need += blk;
        } else {
            need += src->entries[i].size;
        }
    }
    uint64_t headroom = dst->backend == UK_MEM_POOL_BUDDY
        ? (dst->quota > dst->buddy.used_blocks
               ? dst->quota - dst->buddy.used_blocks : 0)
        : (dst->arena.quota > dst->arena.used
               ? dst->arena.quota - dst->arena.used : 0);
    *movable_out = movable;
    *kept_out = kept;
    *bytes_out = bytes;
    *fits_out = free_slots >= movable && need <= headroom;
    return 0;
}

/* ---- phase11: big-set cross-set transfer + checksum / stamped
 * pressure watermark ledger / split-plan fragmentation simulation /
 * arena-set resize + transfer ---- */

/* phase11 calculate: FNV-1a64 over a set big spcow's visible bytes, same
 * basis/prime as the pcow checksum face. */
static inline int uk_mem_spcow_big_set_checksum(
    uk_mem_spcow_big_set *big, uint64_t *out) {
    if (!big || !big->open || !out) return UK_MEM_E_INVAL;
    uint64_t x = 1469598103934665603ull;
    uint8_t tmp[256];
    size_t off = 0, left = big->size;
    while (left > 0) {
        size_t chunk = left > sizeof tmp ? sizeof tmp : left;
        int rc = uk_mem_spcow_big_set_read(big, off, tmp, chunk);
        if (rc != 0) return rc;
        for (size_t i = 0; i < chunk; i++) {
            x ^= tmp[i];
            x *= 1099511628211ull;
        }
        off += chunk; left -= chunk;
    }
    *out = x;
    return 0;
}

/* phase11 use/manage: transfer a set big spcow's visible bytes into another
 * arena set as a fresh set big (same size/page/subpage/flags). The
 * destination is built, filled and checksum-verified against the
 * source first; any failure deletes it and leaves the source open,
 * success closes the source. Other holders sharing the source
 * subpages are untouched. checksum_out (nullable) receives the
 * verified visible-bytes checksum. */
static inline int uk_mem_spcow_big_set_transfer(
    uk_mem_arena_set *dst_set, uk_mem_spcow_big_set *big,
    uk_mem_spcow_big_set *out, uint64_t *checksum_out) {
    if (!dst_set || dst_set->n == 0 || !big || !big->open || !out ||
        out == big || big->nchunks == 0)
        return UK_MEM_E_INVAL;
    uk_mem_block *b0 = uk_mem_live(big->chunks[0].pc.a,
                                   big->chunks[0].pc.pages[0]);
    if (!b0) return UK_MEM_E_UAF;
    uint64_t src_sum;
    int rc = uk_mem_spcow_big_set_checksum(big, &src_sum);
    if (rc != 0) return rc;
    rc = uk_mem_spcow_big_set_create(dst_set, big->size, big->page_size,
                                     big->subpage_size, b0->flags, out);
    if (rc != 0) return rc;
    uint8_t tmp[256];
    size_t off = 0, left = big->size;
    while (left > 0) {
        size_t chunk = left > sizeof tmp ? sizeof tmp : left;
        rc = uk_mem_spcow_big_set_read(big, off, tmp, chunk);
        if (rc == 0) rc = uk_mem_spcow_big_set_write(out, off, tmp, chunk);
        if (rc != 0) {
            uk_mem_spcow_big_set_delete(out);
            return rc;
        }
        off += chunk; left -= chunk;
    }
    uint64_t dst_sum;
    rc = uk_mem_spcow_big_set_checksum(out, &dst_sum);
    if (rc != 0 || dst_sum != src_sum) {
        uk_mem_spcow_big_set_delete(out);
        return rc != 0 ? rc : UK_MEM_E_INVAL;
    }
    dst_set->arenas[0]->total_transfers++;
    if (checksum_out) *checksum_out = src_sum;
    uk_mem_spcow_big_set_close(big);
    return 0;
}

/* phase11 return/manage: stamped pressure against a high/low watermark
 * pair with a graded reclaim ledger. At or below the high
 * watermark nothing accelerates and nothing is evicted - only due
 * entries process. Above it, entries age by waited time first
 * (age_step > 0), then accelerate by the arena pressure level
 * exactly like the phase10 stamped pressure face, then evictable
 * LRU reclaim runs down to the low watermark. The ledger reports
 * before/after used, level, promotions, deferred completions,
 * evictions and reclaimed bytes separately - deferred returns and
 * evictions are never conflated. A clock reading before any
 * enqueue stamp refuses before anything mutates. */
typedef struct {
    uint64_t used_before, used_after;
    int level_before;
    int accelerated;
    size_t promoted;
    size_t deferred_done;
    size_t evicted;
    uint64_t reclaimed_bytes;
    uint32_t pending_after;
    int reached_low;
} uk_mem_pressure_ledger;

static inline int uk_mem_deferq_stamped_pressure_watermark(
    uk_mem_deferq_stamped *sq, uint64_t high_watermark,
    uint64_t low_watermark, uint64_t now, uint64_t age_step,
    uk_mem_pressure_ledger *ledger) {
    if (!sq || !sq->q.a || !ledger || low_watermark > high_watermark)
        return UK_MEM_E_INVAL;
    for (uint32_t i = 0; i < sq->q.n; i++)
        if (now < sq->enqueued[i]) return UK_MEM_E_INVAL;
    memset(ledger, 0, sizeof(*ledger));
    ledger->used_before = sq->q.a->used;
    ledger->level_before =
        uk_mem_pressure_level(sq->q.a->used, sq->q.a->quota);
    if (age_step > 0) {
        int rc = uk_mem_deferq_stamped_age(sq, now, age_step,
                                           &ledger->promoted);
        if (rc != 0) return rc;
    }
    if (sq->q.a->used > high_watermark) {
        ledger->accelerated = 1;
        size_t total = uk_mem_deferq_stamped_pressure(
            sq, low_watermark, now, 0, &ledger->deferred_done,
            &ledger->reclaimed_bytes);
        ledger->evicted = total - ledger->deferred_done;
    } else {
        size_t skipped = 0;
        ledger->deferred_done =
            uk_mem_deferq_stamped_process(sq, now, 0, &skipped);
    }
    ledger->used_after = sq->q.a->used;
    ledger->pending_after = sq->q.n;
    ledger->reached_low = ledger->used_after <= low_watermark;
    return 0;
}

/* phase11 calculate/manage: fragmentation-aware split-migrate plan. The
 * phase10 plan only checked entry slots and quota headroom, so a
 * fragmented destination could report fits and still refuse the
 * real split; this face additionally simulates the destination
 * allocator (a copy of the buddy tree, or the arena gap scan over
 * copied live intervals) placing every movable entry in source
 * order, and reports fits_frag, the first source entry that would
 * fail, largest free block and fragmentation before, and the
 * simulated used at the stopping point. Mutates nothing. */
typedef struct {
    size_t movable, kept;
    uint64_t bytes;
    uint64_t need;
    int fits_quota;
    int fits_frag;
    uint64_t largest_free;
    uint32_t fragmentation_permille;
    int first_fail; /* source entry index, -1 = none */
    uint64_t simulated_used;
} uk_mem_pool_split_plan_ex;

static inline int uk_mem_pool_migrate_split_plan_ex(
    uk_mem_pool *dst, uk_mem_pool *src, uk_mem_pool_split_plan_ex *out) {
    if (!dst || !src || dst == src || !out) return UK_MEM_E_INVAL;
    memset(out, 0, sizeof(*out));
    out->first_fail = -1;
    size_t movable, kept;
    uint64_t bytes;
    int fits;
    int rc = uk_mem_pool_migrate_split_plan(dst, src, &movable, &kept,
                                            &bytes, &fits);
    if (rc != 0) return rc;
    out->movable = movable;
    out->kept = kept;
    out->bytes = bytes;
    out->fits_quota = fits;
    uk_mem_stats st;
    uk_mem_pool_stats_get(dst, &st);
    out->largest_free = st.largest_free;
    out->fragmentation_permille = st.fragmentation_permille;
    size_t free_slots = 0;
    for (int i = 0; i < UK_MEM_POOL_MAX_ENTRIES; i++)
        if (!dst->entries[i].live) free_slots++;
    int ok = free_slots >= movable;
    if (dst->backend == UK_MEM_POOL_BUDDY) {
        uk_mem_buddy sim = dst->buddy;
        out->simulated_used = sim.used_blocks;
        for (int i = 0; i < UK_MEM_POOL_MAX_ENTRIES && ok; i++) {
            if (!src->entries[i].live || src->entries[i].refs > 1)
                continue;
            size_t align = src->entries[i].align
                               ? src->entries[i].align : 16;
            size_t req = src->entries[i].size > align
                             ? src->entries[i].size : align;
            uint32_t order; uint64_t blk;
            if (uk_mem_buddy_order(req, dst->buddy.min_block,
                                   &order, &blk) != 0)
                return UK_MEM_E_INVAL;
            out->need += blk;
            size_t off; uint64_t got;
            if (sim.used_blocks + blk > dst->quota ||
                uk_mem_buddy_alloc(&sim, req, &off, &got) != 0) {
                out->first_fail = i;
                ok = 0;
                break;
            }
            out->simulated_used = sim.used_blocks;
        }
    } else {
        size_t offs[UK_MEM_MAX_BLOCKS + UK_MEM_POOL_MAX_ENTRIES];
        size_t sizes[UK_MEM_MAX_BLOCKS + UK_MEM_POOL_MAX_ENTRIES];
        size_t nlive = 0;
        for (int i = 0; i < UK_MEM_MAX_BLOCKS; i++) {
            if (!dst->arena.blocks[i].live) continue;
            offs[nlive] = dst->arena.blocks[i].off;
            sizes[nlive] = dst->arena.blocks[i].size;
            nlive++;
        }
        uint64_t sim_used = dst->arena.used;
        out->simulated_used = sim_used;
        for (int i = 0; i < UK_MEM_POOL_MAX_ENTRIES && ok; i++) {
            if (!src->entries[i].live || src->entries[i].refs > 1)
                continue;
            size_t size = src->entries[i].size;
            size_t align = src->entries[i].align
                               ? src->entries[i].align : 16;
            out->need += size;
            if (sim_used + size > dst->arena.quota) {
                out->first_fail = i;
                ok = 0;
                break;
            }
            size_t best = (size_t)-1;
            for (size_t c = 0; c <= nlive; c++) {
                size_t start = c == 0 ? 0 : offs[c - 1] + sizes[c - 1];
                uint64_t al;
                if (uk_mem_align_up(start, align, &al) != 0) continue;
                if (al + size > dst->arena.capacity || al + size < al)
                    continue;
                int clash = 0;
                for (size_t j = 0; j < nlive; j++)
                    if (al < offs[j] + sizes[j] && offs[j] < al + size) {
                        clash = 1;
                        break;
                    }
                if (!clash && al < best) best = (size_t)al;
            }
            if (best == (size_t)-1) {
                out->first_fail = i;
                ok = 0;
                break;
            }
            offs[nlive] = best;
            sizes[nlive] = size;
            nlive++;
            sim_used += size;
            out->simulated_used = sim_used;
        }
    }
    out->fits_frag = ok;
    return 0;
}

/* phase11 manage: arena-set entry identity (size/align/flags/refs). */
static inline int uk_mem_arena_set_entry_info(uk_mem_arena_set *set,
                                              uk_mem_set_handle h,
                                              size_t *size, size_t *align,
                                              uint32_t *flags,
                                              uint32_t *refs) {
    uk_mem_arena *a = uk_mem_set_arena(set, h);
    if (!a) return UK_MEM_E_INVAL;
    uk_mem_block *b = uk_mem_live(a, h.h);
    if (!b) return UK_MEM_E_UAF;
    if (size) *size = b->size;
    if (align) *align = b->align;
    if (flags) *flags = b->flags;
    if (refs) *refs = b->refs;
    return 0;
}

/* phase11 use/manage: resize one arena-set entry preserving payload prefix,
 * align and flags, in its owning arena. A shared entry (refs > 1)
 * refuses, mirroring the pool face, so other holders never see the
 * block change size under them; failure leaves it untouched. */
static inline int uk_mem_arena_set_resize(uk_mem_arena_set *set,
                                          uk_mem_set_handle h,
                                          size_t new_size) {
    uk_mem_arena *a = uk_mem_set_arena(set, h);
    if (!a) return UK_MEM_E_INVAL;
    uk_mem_block *b = uk_mem_live(a, h.h);
    if (!b) return UK_MEM_E_UAF;
    if (new_size == 0) return UK_MEM_E_INVAL;
    if (b->refs > 1) return UK_MEM_E_INVAL;
    return uk_mem_resize(a, h.h, new_size);
}

/* phase11 use/manage: transfer one arena-set entry to another set
 * (size/align/flags preserved, data copied and checksum-verified).
 * The destination copy lands first; any failure deletes it and
 * leaves the source intact, success deletes the source entry.
 * A shared entry (refs > 1) refuses. */
static inline int uk_mem_arena_set_transfer(uk_mem_arena_set *dst_set,
                                            uk_mem_arena_set *src_set,
                                            uk_mem_set_handle h,
                                            uk_mem_set_handle *out) {
    if (!dst_set || !src_set || dst_set == src_set || !out ||
        dst_set->n == 0)
        return UK_MEM_E_INVAL;
    uk_mem_arena *sa = uk_mem_set_arena(src_set, h);
    if (!sa) return UK_MEM_E_INVAL;
    uk_mem_block *b = uk_mem_live(sa, h.h);
    if (!b) return UK_MEM_E_UAF;
    if (b->refs > 1) return UK_MEM_E_INVAL;
    uint64_t src_sum;
    int rc = uk_mem_checksum(sa, h.h, &src_sum);
    if (rc != 0) return rc;
    uk_mem_set_handle nh;
    rc = uk_mem_arena_set_alloc(dst_set, b->size,
                                b->align ? b->align : 16, b->flags, &nh);
    if (rc != 0) return rc;
    uint8_t tmp[256];
    size_t off = 0, left = b->size;
    while (left > 0) {
        size_t chunk = left > sizeof tmp ? sizeof tmp : left;
        rc = uk_mem_arena_set_read(src_set, h, off, tmp, chunk);
        if (rc == 0)
            rc = uk_mem_arena_set_write(dst_set, nh, off, tmp, chunk);
        if (rc != 0) {
            uk_mem_arena_set_delete(dst_set, nh);
            return rc;
        }
        off += chunk; left -= chunk;
    }
    uk_mem_arena *da = uk_mem_set_arena(dst_set, nh);
    uint64_t dst_sum;
    rc = uk_mem_checksum(da, nh.h, &dst_sum);
    if (rc != 0 || dst_sum != src_sum) {
        uk_mem_arena_set_delete(dst_set, nh);
        return rc != 0 ? rc : UK_MEM_E_INVAL;
    }
    da->total_transfers++;
    uk_mem_arena_set_delete(src_set, h);
    *out = nh;
    return 0;
}

/* ---- phase12: big-set chunked transfer checksum ledger / stamped
 * pressure watermark ladder / pool split plan order optimization /
 * arena-set migrate-split by explicit handle list ---- */

/* phase12 calculate: FNV-1a64 over one chunk of a set big spcow's
 * visible bytes, so a change localizes to exactly its chunk. The
 * tail chunk may be short; chunk index past the end refuses. */
static inline int uk_mem_spcow_big_set_chunk_checksum(
    uk_mem_spcow_big_set *big, size_t chunk_size, size_t chunk_index,
    uint64_t *out) {
    if (!big || !big->open || chunk_size == 0 || !out)
        return UK_MEM_E_INVAL;
    size_t chunks = (big->size + chunk_size - 1) / chunk_size;
    if (chunk_index >= chunks) return UK_MEM_E_INVAL;
    size_t off = chunk_index * chunk_size;
    size_t left = big->size - off;
    if (left > chunk_size) left = chunk_size;
    uint64_t x = 1469598103934665603ull;
    uint8_t tmp[256];
    while (left > 0) {
        size_t n = left > sizeof tmp ? sizeof tmp : left;
        int rc = uk_mem_spcow_big_set_read(big, off, tmp, n);
        if (rc != 0) return rc;
        for (size_t i = 0; i < n; i++) {
            x ^= tmp[i];
            x *= 1099511628211ull;
        }
        off += n; left -= n;
    }
    *out = x;
    return 0;
}

typedef struct {
    size_t chunk_size;
    size_t chunks_total;
    size_t chunks_verified;
    uint64_t bytes_verified;
    int first_mismatch; /* chunk index, -1 = none */
} uk_mem_chunk_ledger;

/* phase12 use/manage/return: chunked cross-set transfer. Each chunk
 * is copied then checksum-verified against the source chunk before
 * the next chunk starts, and the ledger reports how many chunks /
 * bytes verified and the first mismatching chunk. Any failure
 * deletes the destination and leaves the source open; success
 * closes the source. Other holders are untouched. */
static inline int uk_mem_spcow_big_set_transfer_chunked(
    uk_mem_arena_set *dst_set, uk_mem_spcow_big_set *big,
    uk_mem_spcow_big_set *out, size_t chunk_size,
    uk_mem_chunk_ledger *ledger) {
    uk_mem_chunk_ledger local;
    if (!ledger) ledger = &local;
    memset(ledger, 0, sizeof(*ledger));
    ledger->first_mismatch = -1;
    ledger->chunk_size = chunk_size;
    if (!dst_set || dst_set->n == 0 || !big || !big->open || !out ||
        out == big || big->nchunks == 0 || chunk_size == 0)
        return UK_MEM_E_INVAL;
    ledger->chunks_total =
        (big->size + chunk_size - 1) / chunk_size;
    uk_mem_block *b0 = uk_mem_live(big->chunks[0].pc.a,
                                   big->chunks[0].pc.pages[0]);
    if (!b0) return UK_MEM_E_UAF;
    int rc = uk_mem_spcow_big_set_create(dst_set, big->size,
                                         big->page_size,
                                         big->subpage_size, b0->flags,
                                         out);
    if (rc != 0) return rc;
    uint8_t tmp[256];
    for (size_t c = 0; c < ledger->chunks_total; c++) {
        size_t off = c * chunk_size;
        size_t left = big->size - off;
        if (left > chunk_size) left = chunk_size;
        size_t done = 0;
        while (done < left) {
            size_t n = left - done > sizeof tmp ? sizeof tmp
                                                : left - done;
            rc = uk_mem_spcow_big_set_read(big, off + done, tmp, n);
            if (rc == 0)
                rc = uk_mem_spcow_big_set_write(out, off + done, tmp, n);
            if (rc != 0) {
                uk_mem_spcow_big_set_delete(out);
                return rc;
            }
            done += n;
        }
        uint64_t src_sum, dst_sum;
        rc = uk_mem_spcow_big_set_chunk_checksum(big, chunk_size, c,
                                                 &src_sum);
        if (rc == 0)
            rc = uk_mem_spcow_big_set_chunk_checksum(out, chunk_size, c,
                                                     &dst_sum);
        if (rc != 0 || src_sum != dst_sum) {
            if (rc == 0) ledger->first_mismatch = (int)c;
            uk_mem_spcow_big_set_delete(out);
            return rc != 0 ? rc : UK_MEM_E_INVAL;
        }
        ledger->chunks_verified++;
        ledger->bytes_verified += left;
    }
    dst_set->arenas[0]->total_transfers++;
    uk_mem_spcow_big_set_close(big);
    return 0;
}

/* phase12 return/manage: multi-rung watermark ladder. Rungs are
 * strictly descending high/low pairs; each rung whose high
 * watermark the current used exceeds applies the phase11 graded
 * reclaim down to its low, in order, so reclaim escalates in
 * stages instead of one jump. Below the first high nothing
 * accelerates or evicts and due entries still process. The ledger
 * aggregates deferred completions, evictions and reclaimed bytes
 * separately and names the deepest rung applied. A clock reading
 * before any enqueue stamp refuses before anything mutates. */
typedef struct {
    uint64_t high_watermark;
    uint64_t low_watermark;
} uk_mem_watermark_rung;

typedef struct {
    uint64_t used_before, used_after;
    size_t rungs_total;
    size_t rungs_applied;
    int deepest_rung; /* rung index, -1 = none */
    size_t promoted;
    size_t deferred_done;
    size_t evicted;
    uint64_t reclaimed_bytes;
    uint32_t pending_after;
    int reached_lowest;
} uk_mem_ladder_ledger;

#define UK_MEM_LADDER_MAX_RUNGS 8
static inline int uk_mem_deferq_stamped_pressure_ladder(
    uk_mem_deferq_stamped *sq, const uk_mem_watermark_rung *rungs,
    size_t nrungs, uint64_t now, uint64_t age_step,
    uk_mem_ladder_ledger *ledger) {
    if (!sq || !sq->q.a || !rungs || nrungs == 0 ||
        nrungs > UK_MEM_LADDER_MAX_RUNGS || !ledger)
        return UK_MEM_E_INVAL;
    for (size_t i = 0; i < nrungs; i++) {
        if (rungs[i].low_watermark > rungs[i].high_watermark)
            return UK_MEM_E_INVAL;
        if (i > 0 && (rungs[i].high_watermark >=
                          rungs[i - 1].high_watermark ||
                      rungs[i].low_watermark >
                          rungs[i - 1].low_watermark))
            return UK_MEM_E_INVAL;
    }
    for (uint32_t i = 0; i < sq->q.n; i++)
        if (now < sq->enqueued[i]) return UK_MEM_E_INVAL;
    memset(ledger, 0, sizeof(*ledger));
    ledger->used_before = sq->q.a->used;
    ledger->rungs_total = nrungs;
    ledger->deepest_rung = -1;
    int applied = 0;
    for (size_t i = 0; i < nrungs; i++) {
        if (sq->q.a->used <= rungs[i].high_watermark) continue;
        uk_mem_pressure_ledger one;
        int rc = uk_mem_deferq_stamped_pressure_watermark(
            sq, rungs[i].high_watermark, rungs[i].low_watermark, now,
            age_step, &one);
        if (rc != 0) return rc;
        applied = 1;
        ledger->rungs_applied++;
        ledger->deepest_rung = (int)i;
        ledger->promoted += one.promoted;
        ledger->deferred_done += one.deferred_done;
        ledger->evicted += one.evicted;
        ledger->reclaimed_bytes += one.reclaimed_bytes;
    }
    if (!applied) {
        uk_mem_pressure_ledger one;
        int rc = uk_mem_deferq_stamped_pressure_watermark(
            sq, rungs[0].high_watermark, rungs[0].low_watermark, now,
            age_step, &one);
        if (rc != 0) return rc;
        ledger->promoted += one.promoted;
        ledger->deferred_done += one.deferred_done;
    }
    ledger->used_after = sq->q.a->used;
    ledger->pending_after = sq->q.n;
    ledger->reached_lowest =
        ledger->used_after <= rungs[nrungs - 1].low_watermark;
    return 0;
}

/* phase12 calculate/manage: split-migrate plan with placement order.
 * Source order can split a large free block for a small entry and
 * then refuse a large entry that largest-first placement would
 * fit; this face simulates either order against the destination
 * allocator (same simulation as phase11 plan_ex) and reports the
 * placement order it used. Mutates nothing. */
#define UK_MEM_SPLIT_ORDER_SOURCE 0
#define UK_MEM_SPLIT_ORDER_LARGEST_FIRST 1
static inline int uk_mem_pool_migrate_split_plan_ordered(
    uk_mem_pool *dst, uk_mem_pool *src, int order_mode,
    uk_mem_pool_split_plan_ex *out, uint32_t *order_out,
    size_t order_cap, size_t *order_n) {
    if (!dst || !src || dst == src || !out || !order_out || !order_n ||
        (order_mode != UK_MEM_SPLIT_ORDER_SOURCE &&
         order_mode != UK_MEM_SPLIT_ORDER_LARGEST_FIRST))
        return UK_MEM_E_INVAL;
    uint32_t idx[UK_MEM_POOL_MAX_ENTRIES];
    size_t n = 0;
    for (int i = 0; i < UK_MEM_POOL_MAX_ENTRIES; i++)
        if (src->entries[i].live && src->entries[i].refs == 1)
            idx[n++] = (uint32_t)i;
    if (order_cap < n) return UK_MEM_E_NOSPACE;
    if (order_mode == UK_MEM_SPLIT_ORDER_LARGEST_FIRST) {
        for (size_t i = 1; i < n; i++) {
            uint32_t v = idx[i];
            size_t j = i;
            while (j > 0 &&
                   src->entries[idx[j - 1]].size <
                       src->entries[v].size) {
                idx[j] = idx[j - 1];
                j--;
            }
            idx[j] = v;
        }
    }
    for (size_t i = 0; i < n; i++) order_out[i] = idx[i];
    *order_n = n;
    memset(out, 0, sizeof(*out));
    out->first_fail = -1;
    size_t movable, kept;
    uint64_t bytes;
    int fits;
    int rc = uk_mem_pool_migrate_split_plan(dst, src, &movable, &kept,
                                            &bytes, &fits);
    if (rc != 0) return rc;
    out->movable = movable;
    out->kept = kept;
    out->bytes = bytes;
    out->fits_quota = fits;
    uk_mem_stats st;
    uk_mem_pool_stats_get(dst, &st);
    out->largest_free = st.largest_free;
    out->fragmentation_permille = st.fragmentation_permille;
    size_t free_slots = 0;
    for (int i = 0; i < UK_MEM_POOL_MAX_ENTRIES; i++)
        if (!dst->entries[i].live) free_slots++;
    int ok = free_slots >= movable;
    if (dst->backend == UK_MEM_POOL_BUDDY) {
        uk_mem_buddy sim = dst->buddy;
        out->simulated_used = sim.used_blocks;
        for (size_t k = 0; k < n && ok; k++) {
            int i = (int)idx[k];
            size_t align = src->entries[i].align
                               ? src->entries[i].align : 16;
            size_t req = src->entries[i].size > align
                             ? src->entries[i].size : align;
            uint32_t order; uint64_t blk;
            if (uk_mem_buddy_order(req, dst->buddy.min_block,
                                   &order, &blk) != 0)
                return UK_MEM_E_INVAL;
            out->need += blk;
            size_t off; uint64_t got;
            if (sim.used_blocks + blk > dst->quota ||
                uk_mem_buddy_alloc(&sim, req, &off, &got) != 0) {
                out->first_fail = i;
                ok = 0;
                break;
            }
            out->simulated_used = sim.used_blocks;
        }
    } else {
        size_t offs[UK_MEM_MAX_BLOCKS + UK_MEM_POOL_MAX_ENTRIES];
        size_t sizes[UK_MEM_MAX_BLOCKS + UK_MEM_POOL_MAX_ENTRIES];
        size_t nlive = 0;
        for (int i = 0; i < UK_MEM_MAX_BLOCKS; i++) {
            if (!dst->arena.blocks[i].live) continue;
            offs[nlive] = dst->arena.blocks[i].off;
            sizes[nlive] = dst->arena.blocks[i].size;
            nlive++;
        }
        uint64_t sim_used = dst->arena.used;
        out->simulated_used = sim_used;
        for (size_t k = 0; k < n && ok; k++) {
            int i = (int)idx[k];
            size_t size = src->entries[i].size;
            size_t align = src->entries[i].align
                               ? src->entries[i].align : 16;
            out->need += size;
            if (sim_used + size > dst->arena.quota) {
                out->first_fail = i;
                ok = 0;
                break;
            }
            size_t best = (size_t)-1;
            for (size_t c = 0; c <= nlive; c++) {
                size_t start = c == 0 ? 0 : offs[c - 1] + sizes[c - 1];
                uint64_t al;
                if (uk_mem_align_up(start, align, &al) != 0) continue;
                if (al + size > dst->arena.capacity || al + size < al)
                    continue;
                int clash = 0;
                for (size_t j = 0; j < nlive; j++)
                    if (al < offs[j] + sizes[j] && offs[j] < al + size) {
                        clash = 1;
                        break;
                    }
                if (!clash && al < best) best = (size_t)al;
            }
            if (best == (size_t)-1) {
                out->first_fail = i;
                ok = 0;
                break;
            }
            offs[nlive] = best;
            sizes[nlive] = size;
            nlive++;
            sim_used += size;
            out->simulated_used = sim_used;
        }
    }
    out->fits_frag = ok;
    return 0;
}

/* phase12 use/manage/return: arena-set migrate-split over an
 * explicit handle list. Solely-owned entries (refs == 1) move to
 * the destination set (size/align/flags preserved, data copied and
 * checksum-verified); shared entries stay live in the source with
 * their refcount intact and their out handle is the original.
 * Copies land first; any failure deletes every destination copy
 * and leaves every source entry untouched, and source entries are
 * deleted only after all copies land. Duplicate handles refuse
 * before anything moves. */
#define UK_MEM_SET_MIGRATE_MAX 64
static inline int uk_mem_arena_set_migrate_split(
    uk_mem_arena_set *dst_set, uk_mem_arena_set *src_set,
    const uk_mem_set_handle *handles, size_t n,
    uk_mem_set_handle *out_handles, size_t *moved_out,
    size_t *kept_out) {
    if (moved_out) *moved_out = 0;
    if (kept_out) *kept_out = 0;
    if (!dst_set || !src_set || dst_set == src_set ||
        dst_set->n == 0 || !handles || !out_handles || n == 0 ||
        n > UK_MEM_SET_MIGRATE_MAX)
        return UK_MEM_E_INVAL;
    for (size_t i = 0; i < n; i++) {
        uk_mem_arena *a = uk_mem_set_arena(src_set, handles[i]);
        if (!a) return UK_MEM_E_INVAL;
        if (!uk_mem_live(a, handles[i].h)) return UK_MEM_E_UAF;
        for (size_t j = 0; j < i; j++)
            if (handles[j].slot == handles[i].slot &&
                handles[j].h.idx == handles[i].h.idx &&
                handles[j].h.gen == handles[i].h.gen)
                return UK_MEM_E_INVAL;
    }
    uk_mem_set_handle created[UK_MEM_SET_MIGRATE_MAX];
    size_t created_at[UK_MEM_SET_MIGRATE_MAX];
    size_t ncreated = 0, kept = 0;
    uint8_t tmp[256];
    for (size_t i = 0; i < n; i++) {
        uk_mem_arena *sa = uk_mem_set_arena(src_set, handles[i]);
        uk_mem_block *b = uk_mem_live(sa, handles[i].h);
        if (b->refs > 1) {
            out_handles[i] = handles[i];
            kept++;
            continue;
        }
        uint64_t src_sum;
        int rc = uk_mem_checksum(sa, handles[i].h, &src_sum);
        if (rc != 0) goto rollback;
        uk_mem_set_handle nh;
        rc = uk_mem_arena_set_alloc(dst_set, b->size,
                                    b->align ? b->align : 16, b->flags,
                                    &nh);
        if (rc != 0) goto rollback;
        created[ncreated] = nh;
        created_at[ncreated] = i;
        ncreated++;
        size_t off = 0, left = b->size;
        while (left > 0) {
            size_t chunk = left > sizeof tmp ? sizeof tmp : left;
            rc = uk_mem_arena_set_read(src_set, handles[i], off, tmp,
                                       chunk);
            if (rc == 0)
                rc = uk_mem_arena_set_write(dst_set, nh, off, tmp, chunk);
            if (rc != 0) goto rollback;
            off += chunk; left -= chunk;
        }
        uk_mem_arena *da = uk_mem_set_arena(dst_set, nh);
        uint64_t dst_sum;
        rc = uk_mem_checksum(da, nh.h, &dst_sum);
        if (rc != 0 || dst_sum != src_sum) {
            if (rc == 0) rc = UK_MEM_E_INVAL;
            goto rollback;
        }
        out_handles[i] = nh;
        continue;
    rollback:
        for (size_t j = 0; j < ncreated; j++)
            uk_mem_arena_set_delete(dst_set, created[j]);
        return rc;
    }
    for (size_t j = 0; j < ncreated; j++)
        uk_mem_arena_set_delete(src_set, handles[created_at[j]]);
    if (ncreated > 0) dst_set->arenas[0]->total_transfers += ncreated;
    if (moved_out) *moved_out = ncreated;
    if (kept_out) *kept_out = kept;
    return 0;
}

/* ---- phase13: pool split true execution in placement order /
 * watermark ladder per-rung detail with per-rung age_step /
 * chunked big-set transfer resume-abort / arena-set migrate-split
 * plan precheck ---- */

/* phase13 use/manage/return: split migrate executed in the phase12
 * placement order, so largest-first placement that the plan proved
 * fits also lands for real instead of only simulating. Copies land
 * first in placement order; any failure rolls the destination back
 * and leaves every source entry untouched, shared entries stay
 * live in the source, and source entries are deleted only after
 * all copies land. */
static inline int uk_mem_pool_migrate_split_ordered(
    uk_mem_pool *dst, uk_mem_pool *src, int order_mode,
    size_t *moved_out, size_t *kept_out) {
    if (moved_out) *moved_out = 0;
    if (kept_out) *kept_out = 0;
    if (!dst || !src || dst == src ||
        (order_mode != UK_MEM_SPLIT_ORDER_SOURCE &&
         order_mode != UK_MEM_SPLIT_ORDER_LARGEST_FIRST))
        return UK_MEM_E_INVAL;
    uint32_t idx[UK_MEM_POOL_MAX_ENTRIES];
    size_t n = 0, kept = 0;
    for (int i = 0; i < UK_MEM_POOL_MAX_ENTRIES; i++) {
        if (!src->entries[i].live) continue;
        if (src->entries[i].refs > 1) { kept++; continue; }
        idx[n++] = (uint32_t)i;
    }
    if (order_mode == UK_MEM_SPLIT_ORDER_LARGEST_FIRST) {
        for (size_t i = 1; i < n; i++) {
            uint32_t v = idx[i];
            size_t j = i;
            while (j > 0 &&
                   src->entries[idx[j - 1]].size <
                       src->entries[v].size) {
                idx[j] = idx[j - 1];
                j--;
            }
            idx[j] = v;
        }
    }
    uint32_t created[UK_MEM_POOL_MAX_ENTRIES];
    size_t ncreated = 0;
    uint8_t tmp[512];
    for (size_t k = 0; k < n; k++) {
        int i = (int)idx[k];
        uint32_t de;
        int rc = uk_mem_pool_alloc(dst, src->entries[i].size,
                                   src->entries[i].align
                                       ? src->entries[i].align : 16,
                                   src->entries[i].flags, &de);
        if (rc != 0) goto rollback;
        created[ncreated++] = de;
        size_t off = 0, left = src->entries[i].size;
        while (left > 0) {
            size_t chunk = left > sizeof tmp ? sizeof tmp : left;
            rc = uk_mem_pool_read(src, (uint32_t)i, off, tmp, chunk);
            if (rc == 0) rc = uk_mem_pool_write(dst, de, off, tmp, chunk);
            if (rc != 0) goto rollback;
            off += chunk; left -= chunk;
        }
        continue;
    rollback:
        for (size_t j = 0; j < ncreated; j++)
            uk_mem_pool_delete(dst, created[j]);
        return rc;
    }
    for (size_t k = 0; k < n; k++)
        uk_mem_pool_delete(src, idx[k]);
    dst->total_migrated += n;
    if (moved_out) *moved_out = n;
    if (kept_out) *kept_out = kept;
    return 0;
}

/* phase13 return/manage: watermark ladder with a per-rung age_step
 * and a per-rung detail ledger, so each rung's aging, deferred
 * completions, evictions and reclaimed bytes are accounted where
 * they happened instead of only in aggregate. A rung whose high
 * watermark current used does not exceed records applied=0 with
 * used_before == used_after; when no rung applies, due entries
 * still process under the first rung (its age_step included) and
 * that work is credited to the aggregate ledger only. Bad ladders
 * and a clock before any enqueue stamp refuse before mutating. */
typedef struct {
    uint64_t high_watermark;
    uint64_t low_watermark;
    uint64_t age_step; /* 0 = no aging at this rung */
} uk_mem_watermark_rung_ex;

typedef struct {
    int applied;
    uint64_t used_before, used_after;
    size_t promoted;
    size_t deferred_done;
    size_t evicted;
    uint64_t reclaimed_bytes;
} uk_mem_ladder_rung_ledger;

static inline int uk_mem_deferq_stamped_pressure_ladder_ex(
    uk_mem_deferq_stamped *sq, const uk_mem_watermark_rung_ex *rungs,
    size_t nrungs, uint64_t now, uk_mem_ladder_rung_ledger *details,
    size_t details_cap, uk_mem_ladder_ledger *ledger) {
    if (!sq || !sq->q.a || !rungs || nrungs == 0 ||
        nrungs > UK_MEM_LADDER_MAX_RUNGS || !details ||
        details_cap < nrungs || !ledger)
        return UK_MEM_E_INVAL;
    for (size_t i = 0; i < nrungs; i++) {
        if (rungs[i].low_watermark > rungs[i].high_watermark)
            return UK_MEM_E_INVAL;
        if (i > 0 && (rungs[i].high_watermark >=
                          rungs[i - 1].high_watermark ||
                      rungs[i].low_watermark >
                          rungs[i - 1].low_watermark))
            return UK_MEM_E_INVAL;
    }
    for (uint32_t i = 0; i < sq->q.n; i++)
        if (now < sq->enqueued[i]) return UK_MEM_E_INVAL;
    memset(details, 0, nrungs * sizeof(*details));
    memset(ledger, 0, sizeof(*ledger));
    ledger->used_before = sq->q.a->used;
    ledger->rungs_total = nrungs;
    ledger->deepest_rung = -1;
    int applied = 0;
    for (size_t i = 0; i < nrungs; i++) {
        details[i].used_before = sq->q.a->used;
        details[i].used_after = sq->q.a->used;
        if (sq->q.a->used <= rungs[i].high_watermark) continue;
        uk_mem_pressure_ledger one;
        int rc = uk_mem_deferq_stamped_pressure_watermark(
            sq, rungs[i].high_watermark, rungs[i].low_watermark, now,
            rungs[i].age_step, &one);
        if (rc != 0) return rc;
        applied = 1;
        details[i].applied = 1;
        details[i].used_after = sq->q.a->used;
        details[i].promoted = one.promoted;
        details[i].deferred_done = one.deferred_done;
        details[i].evicted = one.evicted;
        details[i].reclaimed_bytes = one.reclaimed_bytes;
        ledger->rungs_applied++;
        ledger->deepest_rung = (int)i;
        ledger->promoted += one.promoted;
        ledger->deferred_done += one.deferred_done;
        ledger->evicted += one.evicted;
        ledger->reclaimed_bytes += one.reclaimed_bytes;
    }
    if (!applied) {
        uk_mem_pressure_ledger one;
        int rc = uk_mem_deferq_stamped_pressure_watermark(
            sq, rungs[0].high_watermark, rungs[0].low_watermark, now,
            rungs[0].age_step, &one);
        if (rc != 0) return rc;
        ledger->promoted += one.promoted;
        ledger->deferred_done += one.deferred_done;
    }
    ledger->used_after = sq->q.a->used;
    ledger->pending_after = sq->q.n;
    ledger->reached_lowest =
        ledger->used_after <= rungs[nrungs - 1].low_watermark;
    return 0;
}

/* phase13 use/manage/return: resumable chunked cross-set transfer.
 * Each step copies and checksum-verifies at most max_chunks more
 * chunks and returns UK_MEM_E_AGAIN while chunks remain, with the
 * source still open and the destination holding exactly the
 * verified prefix; the final step closes the source. A failed
 * chunk leaves state at that chunk so a retry recopies it, and
 * abort deletes the partial destination, resets the state and
 * leaves the source intact for a fresh attempt. The ledger is
 * cumulative across steps. */
#define UK_MEM_E_AGAIN (-8)
typedef struct {
    int started;
    size_t chunk_size;
    size_t chunks_total;
    size_t chunks_done;
    uint64_t bytes_done;
} uk_mem_chunk_transfer_state;

static inline int uk_mem_spcow_big_set_transfer_chunked_step(
    uk_mem_arena_set *dst_set, uk_mem_spcow_big_set *big,
    uk_mem_spcow_big_set *out, size_t chunk_size, size_t max_chunks,
    uk_mem_chunk_transfer_state *state, uk_mem_chunk_ledger *ledger) {
    uk_mem_chunk_ledger local;
    if (!ledger) ledger = &local;
    memset(ledger, 0, sizeof(*ledger));
    ledger->first_mismatch = -1;
    ledger->chunk_size = chunk_size;
    if (!dst_set || dst_set->n == 0 || !big || !big->open || !out ||
        out == big || big->nchunks == 0 || chunk_size == 0 ||
        max_chunks == 0 || !state)
        return UK_MEM_E_INVAL;
    if (!state->started) {
        uk_mem_block *b0 = uk_mem_live(big->chunks[0].pc.a,
                                       big->chunks[0].pc.pages[0]);
        if (!b0) return UK_MEM_E_UAF;
        int rc = uk_mem_spcow_big_set_create(dst_set, big->size,
                                             big->page_size,
                                             big->subpage_size,
                                             b0->flags, out);
        if (rc != 0) return rc;
        memset(state, 0, sizeof(*state));
        state->started = 1;
        state->chunk_size = chunk_size;
        state->chunks_total =
            (big->size + chunk_size - 1) / chunk_size;
    } else if (!out->open || state->chunk_size != chunk_size ||
               state->chunks_done > state->chunks_total ||
               state->chunks_total !=
                   (big->size + chunk_size - 1) / chunk_size) {
        return UK_MEM_E_INVAL;
    }
    ledger->chunks_total = state->chunks_total;
    ledger->chunks_verified = state->chunks_done;
    ledger->bytes_verified = state->bytes_done;
    size_t budget = max_chunks;
    uint8_t tmp[256];
    while (budget > 0 && state->chunks_done < state->chunks_total) {
        size_t c = state->chunks_done;
        size_t off = c * chunk_size;
        size_t left = big->size - off;
        if (left > chunk_size) left = chunk_size;
        size_t done = 0;
        int rc = 0;
        while (done < left) {
            size_t n = left - done > sizeof tmp ? sizeof tmp
                                                : left - done;
            rc = uk_mem_spcow_big_set_read(big, off + done, tmp, n);
            if (rc == 0)
                rc = uk_mem_spcow_big_set_write(out, off + done, tmp, n);
            if (rc != 0) break;
            done += n;
        }
        uint64_t src_sum = 0, dst_sum = 0;
        if (rc == 0)
            rc = uk_mem_spcow_big_set_chunk_checksum(big, chunk_size, c,
                                                     &src_sum);
        if (rc == 0)
            rc = uk_mem_spcow_big_set_chunk_checksum(out, chunk_size, c,
                                                     &dst_sum);
        if (rc != 0 || src_sum != dst_sum) {
            if (rc == 0) ledger->first_mismatch = (int)c;
            return rc != 0 ? rc : UK_MEM_E_INVAL;
        }
        state->chunks_done++;
        state->bytes_done += left;
        ledger->chunks_verified = state->chunks_done;
        ledger->bytes_verified = state->bytes_done;
        budget--;
    }
    if (state->chunks_done < state->chunks_total)
        return UK_MEM_E_AGAIN;
    dst_set->arenas[0]->total_transfers++;
    uk_mem_spcow_big_set_close(big);
    state->started = 0;
    return 0;
}

static inline int uk_mem_spcow_big_set_transfer_chunked_abort(
    uk_mem_spcow_big_set *out, uk_mem_chunk_transfer_state *state) {
    if (!out || !state || !state->started) return UK_MEM_E_INVAL;
    int rc = out->open ? uk_mem_spcow_big_set_delete(out) : 0;
    memset(state, 0, sizeof(*state));
    return rc;
}

/* phase13 calculate/manage: arena-set migrate-split plan precheck.
 * Validates the handle list exactly like execution (duplicates
 * and dead handles refuse), then reports movable/kept/bytes and
 * whether the destination set's per-arena quota headroom takes
 * every movable entry under first-fit placement, naming the first
 * handle index that fits nowhere. Mutates nothing; arena-internal
 * fragmentation is not simulated, so fits_quota is a quota face,
 * not a placement guarantee. */
typedef struct {
    size_t movable;
    size_t kept;
    uint64_t bytes;
    int fits_quota;
    int first_fail; /* handle index, -1 = none */
} uk_mem_set_migrate_plan;

static inline int uk_mem_arena_set_migrate_split_plan(
    uk_mem_arena_set *dst_set, uk_mem_arena_set *src_set,
    const uk_mem_set_handle *handles, size_t n,
    uk_mem_set_migrate_plan *plan) {
    if (!dst_set || !src_set || dst_set == src_set ||
        dst_set->n == 0 || !handles || !plan || n == 0 ||
        n > UK_MEM_SET_MIGRATE_MAX)
        return UK_MEM_E_INVAL;
    for (size_t i = 0; i < n; i++) {
        uk_mem_arena *a = uk_mem_set_arena(src_set, handles[i]);
        if (!a) return UK_MEM_E_INVAL;
        if (!uk_mem_live(a, handles[i].h)) return UK_MEM_E_UAF;
        for (size_t j = 0; j < i; j++)
            if (handles[j].slot == handles[i].slot &&
                handles[j].h.idx == handles[i].h.idx &&
                handles[j].h.gen == handles[i].h.gen)
                return UK_MEM_E_INVAL;
    }
    memset(plan, 0, sizeof(*plan));
    plan->first_fail = -1;
    plan->fits_quota = 1;
    uint64_t sim_used[UK_MEM_ARENA_SET_MAX];
    for (uint32_t i = 0; i < dst_set->n; i++)
        sim_used[i] = dst_set->arenas[i]->used;
    for (size_t i = 0; i < n; i++) {
        uk_mem_arena *sa = uk_mem_set_arena(src_set, handles[i]);
        uk_mem_block *b = uk_mem_live(sa, handles[i].h);
        if (b->refs > 1) { plan->kept++; continue; }
        plan->movable++;
        plan->bytes += b->size;
        if (!plan->fits_quota) continue;
        int placed = 0;
        for (uint32_t s = 0; s < dst_set->n; s++) {
            if (sim_used[s] + b->size <= dst_set->arenas[s]->quota) {
                sim_used[s] += b->size;
                placed = 1;
                break;
            }
        }
        if (!placed) {
            plan->fits_quota = 0;
            plan->first_fail = (int)i;
        }
    }
    return 0;
}

/* ---- phase14: split ordered execution ledger / ladder detail
 * including the no-rung-applied due face / chunked resume
 * source-change detection / set migrate-split plan with
 * fragmentation-aware placement simulation ---- */

/* phase14 use/manage/return: split ordered execution with a full
 * ledger, so a rolled-back attempt still accounts how many copies
 * had placed, which source entry failed and that destination used
 * returned to its before value, instead of only a bare error.
 * Same placement/rollback semantics as phase13 ordered execution. */
typedef struct {
    size_t moved;
    size_t kept;
    size_t placed;          /* copies landed before any rollback */
    uint64_t bytes_moved;
    uint64_t bytes_kept;
    uint64_t dst_used_before;
    uint64_t dst_used_after;
    int first_fail_entry;   /* source entry index, -1 = none */
    int rolled_back;
} uk_mem_split_exec_ledger;

static inline uint64_t uk_mem_pool_used14(uk_mem_pool *p) {
    return p->backend == UK_MEM_POOL_BUDDY ? p->buddy.used_blocks
                                           : p->arena.used;
}

static inline int uk_mem_pool_migrate_split_ordered_ex(
    uk_mem_pool *dst, uk_mem_pool *src, int order_mode,
    uk_mem_split_exec_ledger *ledger) {
    if (!ledger) return UK_MEM_E_INVAL;
    memset(ledger, 0, sizeof(*ledger));
    ledger->first_fail_entry = -1;
    if (!dst || !src || dst == src ||
        (order_mode != UK_MEM_SPLIT_ORDER_SOURCE &&
         order_mode != UK_MEM_SPLIT_ORDER_LARGEST_FIRST))
        return UK_MEM_E_INVAL;
    ledger->dst_used_before = uk_mem_pool_used14(dst);
    ledger->dst_used_after = ledger->dst_used_before;
    uint32_t idx[UK_MEM_POOL_MAX_ENTRIES];
    size_t n = 0;
    for (int i = 0; i < UK_MEM_POOL_MAX_ENTRIES; i++) {
        if (!src->entries[i].live) continue;
        if (src->entries[i].refs > 1) {
            ledger->kept++;
            ledger->bytes_kept += src->entries[i].size;
            continue;
        }
        idx[n++] = (uint32_t)i;
    }
    if (order_mode == UK_MEM_SPLIT_ORDER_LARGEST_FIRST) {
        for (size_t i = 1; i < n; i++) {
            uint32_t v = idx[i];
            size_t j = i;
            while (j > 0 &&
                   src->entries[idx[j - 1]].size <
                       src->entries[v].size) {
                idx[j] = idx[j - 1];
                j--;
            }
            idx[j] = v;
        }
    }
    uint32_t created[UK_MEM_POOL_MAX_ENTRIES];
    size_t ncreated = 0;
    uint64_t pending_bytes = 0; /* credited only when all land */
    uint8_t tmp[512];
    for (size_t k = 0; k < n; k++) {
        int i = (int)idx[k];
        uint32_t de;
        int rc = uk_mem_pool_alloc(dst, src->entries[i].size,
                                   src->entries[i].align
                                       ? src->entries[i].align : 16,
                                   src->entries[i].flags, &de);
        if (rc == 0) {
            created[ncreated++] = de;
            size_t off = 0, left = src->entries[i].size;
            while (left > 0 && rc == 0) {
                size_t chunk = left > sizeof tmp ? sizeof tmp : left;
                rc = uk_mem_pool_read(src, (uint32_t)i, off, tmp,
                                      chunk);
                if (rc == 0)
                    rc = uk_mem_pool_write(dst, de, off, tmp, chunk);
                off += chunk; left -= chunk;
            }
        }
        if (rc != 0) {
            ledger->placed = ncreated;
            ledger->first_fail_entry = i;
            ledger->rolled_back = 1;
            for (size_t j = 0; j < ncreated; j++)
                uk_mem_pool_delete(dst, created[j]);
            ledger->dst_used_after = uk_mem_pool_used14(dst);
            return rc;
        }
        pending_bytes += src->entries[i].size;
    }
    for (size_t k = 0; k < n; k++)
        uk_mem_pool_delete(src, idx[k]);
    dst->total_migrated += n;
    ledger->bytes_moved = pending_bytes;
    ledger->moved = n;
    ledger->placed = ncreated;
    ledger->dst_used_after = uk_mem_pool_used14(dst);
    return 0;
}

/* phase14 return/manage: ladder per-rung detail that also credits
 * the no-rung-applied due face. When current used exceeds no
 * rung's high watermark, due entries still process under the
 * first rung; that work now lands in details[0] with due_only=1
 * and applied=0 (used_before/after, promoted, deferred_done,
 * evicted, reclaimed_bytes), so per-rung detail sums to the
 * aggregate ledger in every face instead of only when a rung
 * applied. Applied faces are identical to phase13 ex. */
typedef struct {
    int applied;
    int due_only; /* phase14: no rung applied, due work ran here */
    uint64_t used_before, used_after;
    size_t promoted;
    size_t deferred_done;
    size_t evicted;
    uint64_t reclaimed_bytes;
} uk_mem_ladder_rung_ledger2;

static inline int uk_mem_deferq_stamped_pressure_ladder_ex2(
    uk_mem_deferq_stamped *sq, const uk_mem_watermark_rung_ex *rungs,
    size_t nrungs, uint64_t now, uk_mem_ladder_rung_ledger2 *details,
    size_t details_cap, uk_mem_ladder_ledger *ledger) {
    if (!sq || !sq->q.a || !rungs || nrungs == 0 ||
        nrungs > UK_MEM_LADDER_MAX_RUNGS || !details ||
        details_cap < nrungs || !ledger)
        return UK_MEM_E_INVAL;
    for (size_t i = 0; i < nrungs; i++) {
        if (rungs[i].low_watermark > rungs[i].high_watermark)
            return UK_MEM_E_INVAL;
        if (i > 0 && (rungs[i].high_watermark >=
                          rungs[i - 1].high_watermark ||
                      rungs[i].low_watermark >
                          rungs[i - 1].low_watermark))
            return UK_MEM_E_INVAL;
    }
    for (uint32_t i = 0; i < sq->q.n; i++)
        if (now < sq->enqueued[i]) return UK_MEM_E_INVAL;
    memset(details, 0, nrungs * sizeof(*details));
    memset(ledger, 0, sizeof(*ledger));
    ledger->used_before = sq->q.a->used;
    ledger->rungs_total = nrungs;
    ledger->deepest_rung = -1;
    int applied = 0;
    for (size_t i = 0; i < nrungs; i++) {
        details[i].used_before = sq->q.a->used;
        details[i].used_after = sq->q.a->used;
        if (sq->q.a->used <= rungs[i].high_watermark) continue;
        uk_mem_pressure_ledger one;
        int rc = uk_mem_deferq_stamped_pressure_watermark(
            sq, rungs[i].high_watermark, rungs[i].low_watermark, now,
            rungs[i].age_step, &one);
        if (rc != 0) return rc;
        applied = 1;
        details[i].applied = 1;
        details[i].used_after = sq->q.a->used;
        details[i].promoted = one.promoted;
        details[i].deferred_done = one.deferred_done;
        details[i].evicted = one.evicted;
        details[i].reclaimed_bytes = one.reclaimed_bytes;
        ledger->rungs_applied++;
        ledger->deepest_rung = (int)i;
        ledger->promoted += one.promoted;
        ledger->deferred_done += one.deferred_done;
        ledger->evicted += one.evicted;
        ledger->reclaimed_bytes += one.reclaimed_bytes;
    }
    if (!applied) {
        uk_mem_pressure_ledger one;
        int rc = uk_mem_deferq_stamped_pressure_watermark(
            sq, rungs[0].high_watermark, rungs[0].low_watermark, now,
            rungs[0].age_step, &one);
        if (rc != 0) return rc;
        details[0].due_only = 1;
        details[0].used_after = sq->q.a->used;
        details[0].promoted = one.promoted;
        details[0].deferred_done = one.deferred_done;
        details[0].evicted = one.evicted;
        details[0].reclaimed_bytes = one.reclaimed_bytes;
        ledger->promoted += one.promoted;
        ledger->deferred_done += one.deferred_done;
        ledger->evicted += one.evicted;
        ledger->reclaimed_bytes += one.reclaimed_bytes;
    }
    ledger->used_after = sq->q.a->used;
    ledger->pending_after = sq->q.n;
    ledger->reached_lowest =
        ledger->used_after <= rungs[nrungs - 1].low_watermark;
    return 0;
}

/* phase14 use/manage/return: chunked resume with source-change
 * detection. The first step snapshots every chunk checksum; each
 * later step re-checksums the already-copied prefix before
 * copying more, so a source mutated behind the verified prefix
 * refuses with UK_MEM_E_CHANGED naming the first diverged chunk
 * (state unchanged, caller may restore the source or abort)
 * instead of silently finishing with a destination that matches
 * no single source version. Mutating a not-yet-copied chunk is
 * fine: its snapshot refreshes and the new content is copied and
 * verified. Chunk count is capped for the snapshot table. */
#define UK_MEM_E_CHANGED (-9)
#define UK_MEM_CHUNK_STATE2_MAX 64
typedef struct {
    uk_mem_chunk_transfer_state base;
    uint64_t src_sums[UK_MEM_CHUNK_STATE2_MAX];
} uk_mem_chunk_transfer_state2;

static inline int uk_mem_spcow_big_set_transfer_chunked_step2(
    uk_mem_arena_set *dst_set, uk_mem_spcow_big_set *big,
    uk_mem_spcow_big_set *out, size_t chunk_size, size_t max_chunks,
    uk_mem_chunk_transfer_state2 *state, uk_mem_chunk_ledger *ledger) {
    uk_mem_chunk_ledger local;
    if (!ledger) ledger = &local;
    if (!dst_set || !big || !big->open || !out || out == big ||
        chunk_size == 0 || max_chunks == 0 || !state)
        return UK_MEM_E_INVAL;
    size_t total = (big->size + chunk_size - 1) / chunk_size;
    if (total == 0 || total > UK_MEM_CHUNK_STATE2_MAX)
        return UK_MEM_E_INVAL;
    if (!state->base.started) {
        for (size_t c = 0; c < total; c++) {
            int rc = uk_mem_spcow_big_set_chunk_checksum(
                big, chunk_size, c, &state->src_sums[c]);
            if (rc != 0) return rc;
        }
    } else {
        if (state->base.chunk_size != chunk_size ||
            state->base.chunks_total != total)
            return UK_MEM_E_INVAL;
        for (size_t c = 0; c < state->base.chunks_done; c++) {
            uint64_t now_sum = 0;
            int rc = uk_mem_spcow_big_set_chunk_checksum(
                big, chunk_size, c, &now_sum);
            if (rc != 0) return rc;
            if (now_sum != state->src_sums[c]) {
                memset(ledger, 0, sizeof(*ledger));
                ledger->chunk_size = chunk_size;
                ledger->chunks_total = total;
                ledger->chunks_verified = state->base.chunks_done;
                ledger->bytes_verified = state->base.bytes_done;
                ledger->first_mismatch = (int)c;
                return UK_MEM_E_CHANGED;
            }
        }
        for (size_t c = state->base.chunks_done; c < total; c++) {
            int rc = uk_mem_spcow_big_set_chunk_checksum(
                big, chunk_size, c, &state->src_sums[c]);
            if (rc != 0) return rc;
        }
    }
    return uk_mem_spcow_big_set_transfer_chunked_step(
        dst_set, big, out, chunk_size, max_chunks, &state->base,
        ledger);
}

static inline int uk_mem_spcow_big_set_transfer_chunked_abort2(
    uk_mem_spcow_big_set *out, uk_mem_chunk_transfer_state2 *state) {
    if (!out || !state) return UK_MEM_E_INVAL;
    int rc = uk_mem_spcow_big_set_transfer_chunked_abort(
        out, &state->base);
    memset(state->src_sums, 0, sizeof(state->src_sums));
    return rc;
}

/* phase14 calculate/manage: arena-set migrate-split plan with
 * fragmentation-aware placement simulation. On top of the phase13
 * quota face, each movable entry is also simulated into the
 * destination arenas' actual free gaps (existing live intervals
 * plus already-simulated placements, first-fit lowest aligned
 * offset exactly like uk_mem_alloc), so an entry that fits quota
 * headroom but no single gap reports fits_quota=1 with
 * fits_frag=0 naming the handle index, instead of the plan
 * promising a placement execution cannot land. Mutates nothing;
 * simulation stops placing after the first frag failure, movable
 * and bytes still count the whole list. */
typedef struct {
    size_t movable;
    size_t kept;
    uint64_t bytes;
    int fits_quota;
    int first_fail_quota; /* handle index, -1 = none */
    int fits_frag;
    int first_fail_frag;  /* handle index, -1 = none */
} uk_mem_set_migrate_plan2;

static inline int uk_mem_arena_set_migrate_split_plan_frag(
    uk_mem_arena_set *dst_set, uk_mem_arena_set *src_set,
    const uk_mem_set_handle *handles, size_t n,
    uk_mem_set_migrate_plan2 *plan) {
    if (!dst_set || !src_set || dst_set == src_set ||
        dst_set->n == 0 || !handles || !plan || n == 0 ||
        n > UK_MEM_SET_MIGRATE_MAX)
        return UK_MEM_E_INVAL;
    for (size_t i = 0; i < n; i++) {
        uk_mem_arena *a = uk_mem_set_arena(src_set, handles[i]);
        if (!a) return UK_MEM_E_INVAL;
        if (!uk_mem_live(a, handles[i].h)) return UK_MEM_E_UAF;
        for (size_t j = 0; j < i; j++)
            if (handles[j].slot == handles[i].slot &&
                handles[j].h.idx == handles[i].h.idx &&
                handles[j].h.gen == handles[i].h.gen)
                return UK_MEM_E_INVAL;
    }
    memset(plan, 0, sizeof(*plan));
    plan->first_fail_quota = -1;
    plan->first_fail_frag = -1;
    plan->fits_quota = 1;
    plan->fits_frag = 1;
    /* simulated intervals per dst arena: live blocks + placements */
    static size_t sim_off[UK_MEM_ARENA_SET_MAX]
                         [UK_MEM_MAX_BLOCKS + UK_MEM_SET_MIGRATE_MAX];
    static size_t sim_size[UK_MEM_ARENA_SET_MAX]
                          [UK_MEM_MAX_BLOCKS + UK_MEM_SET_MIGRATE_MAX];
    size_t sim_n[UK_MEM_ARENA_SET_MAX];
    uint64_t sim_used[UK_MEM_ARENA_SET_MAX];
    for (uint32_t s = 0; s < dst_set->n; s++) {
        sim_n[s] = 0;
        sim_used[s] = dst_set->arenas[s]->used;
        for (int i = 0; i < UK_MEM_MAX_BLOCKS; i++) {
            uk_mem_block *b = &dst_set->arenas[s]->blocks[i];
            if (!b->live) continue;
            sim_off[s][sim_n[s]] = b->off;
            sim_size[s][sim_n[s]] = b->size;
            sim_n[s]++;
        }
    }
    for (size_t i = 0; i < n; i++) {
        uk_mem_arena *sa = uk_mem_set_arena(src_set, handles[i]);
        uk_mem_block *b = uk_mem_live(sa, handles[i].h);
        if (b->refs > 1) { plan->kept++; continue; }
        plan->movable++;
        plan->bytes += b->size;
        if (!plan->fits_frag) continue;
        size_t align = b->align ? b->align : 16;
        int quota_ok = 0, placed = 0;
        for (uint32_t s = 0; s < dst_set->n && !placed; s++) {
            if (sim_used[s] + b->size > dst_set->arenas[s]->quota)
                continue;
            quota_ok = 1;
            size_t best = (size_t)-1;
            for (size_t c = 0; c <= sim_n[s]; c++) {
                size_t start = c == 0 ? 0
                    : sim_off[s][c - 1] + sim_size[s][c - 1];
                uint64_t al;
                if (uk_mem_align_up(start, align, &al) != 0)
                    continue;
                if (al + b->size > dst_set->arenas[s]->capacity ||
                    al + b->size < al)
                    continue;
                int clash = 0;
                for (size_t j = 0; j < sim_n[s]; j++) {
                    size_t bs = sim_off[s][j];
                    size_t be = bs + sim_size[s][j];
                    if (al < be && bs < al + b->size) {
                        clash = 1; break;
                    }
                }
                if (!clash && al < best) best = (size_t)al;
            }
            if (best != (size_t)-1) {
                sim_off[s][sim_n[s]] = best;
                sim_size[s][sim_n[s]] = b->size;
                sim_n[s]++;
                sim_used[s] += b->size;
                placed = 1;
            }
        }
        if (!placed) {
            plan->fits_frag = 0;
            plan->first_fail_frag = (int)i;
            if (!quota_ok) {
                plan->fits_quota = 0;
                plan->first_fail_quota = (int)i;
            }
        }
    }
    return 0;
}

/* ---- phase15: split per-entry detail / ladder deferred-evicted
 * byte split / chunked strict source-version freeze / set frag
 * plan placement-order comparison ---- */

/* phase15 use/manage/return: split ordered execution with a
 * per-entry detail row for every live source entry (source-entry
 * order): moved with its destination entry, kept (shared),
 * placed-then-rolled-back, the entry that failed, or not
 * attempted because an earlier entry failed first. The aggregate
 * ledger is the phase14 ex ledger. A detail table too small for
 * the live source entries refuses before anything mutates. */
#define UK_MEM_SPLIT_DISP_NOT_ATTEMPTED 0
#define UK_MEM_SPLIT_DISP_MOVED 1
#define UK_MEM_SPLIT_DISP_KEPT 2
#define UK_MEM_SPLIT_DISP_ROLLED_BACK 3
#define UK_MEM_SPLIT_DISP_FAILED 4
typedef struct {
    int src_entry;
    int dst_entry; /* -1 = none (kept/failed/rolled back) */
    uint64_t size;
    int disposition; /* UK_MEM_SPLIT_DISP_* */
} uk_mem_split_entry_detail;

static inline int uk_mem_pool_migrate_split_ordered_ex2(
    uk_mem_pool *dst, uk_mem_pool *src, int order_mode,
    uk_mem_split_exec_ledger *ledger,
    uk_mem_split_entry_detail *details, size_t details_cap,
    size_t *details_n) {
    if (!ledger || !details || !details_n) return UK_MEM_E_INVAL;
    memset(ledger, 0, sizeof(*ledger));
    ledger->first_fail_entry = -1;
    *details_n = 0;
    if (!dst || !src || dst == src ||
        (order_mode != UK_MEM_SPLIT_ORDER_SOURCE &&
         order_mode != UK_MEM_SPLIT_ORDER_LARGEST_FIRST))
        return UK_MEM_E_INVAL;
    size_t live_n = 0;
    for (int i = 0; i < UK_MEM_POOL_MAX_ENTRIES; i++)
        if (src->entries[i].live) live_n++;
    if (details_cap < live_n) return UK_MEM_E_INVAL;
    ledger->dst_used_before = uk_mem_pool_used14(dst);
    ledger->dst_used_after = ledger->dst_used_before;
    int row_of[UK_MEM_POOL_MAX_ENTRIES];
    uint32_t idx[UK_MEM_POOL_MAX_ENTRIES];
    size_t n = 0;
    for (int i = 0; i < UK_MEM_POOL_MAX_ENTRIES; i++) {
        row_of[i] = -1;
        if (!src->entries[i].live) continue;
        row_of[i] = (int)(*details_n);
        details[*details_n].src_entry = i;
        details[*details_n].dst_entry = -1;
        details[*details_n].size = src->entries[i].size;
        details[*details_n].disposition =
            UK_MEM_SPLIT_DISP_NOT_ATTEMPTED;
        (*details_n)++;
        if (src->entries[i].refs > 1) {
            ledger->kept++;
            ledger->bytes_kept += src->entries[i].size;
            details[row_of[i]].disposition = UK_MEM_SPLIT_DISP_KEPT;
            continue;
        }
        idx[n++] = (uint32_t)i;
    }
    if (order_mode == UK_MEM_SPLIT_ORDER_LARGEST_FIRST) {
        for (size_t i = 1; i < n; i++) {
            uint32_t v = idx[i];
            size_t j = i;
            while (j > 0 &&
                   src->entries[idx[j - 1]].size <
                       src->entries[v].size) {
                idx[j] = idx[j - 1];
                j--;
            }
            idx[j] = v;
        }
    }
    uint32_t created[UK_MEM_POOL_MAX_ENTRIES];
    size_t ncreated = 0;
    uint64_t pending_bytes = 0; /* credited only when all land */
    uint8_t tmp[512];
    for (size_t k = 0; k < n; k++) {
        int i = (int)idx[k];
        uint32_t de;
        int rc = uk_mem_pool_alloc(dst, src->entries[i].size,
                                   src->entries[i].align
                                       ? src->entries[i].align : 16,
                                   src->entries[i].flags, &de);
        if (rc == 0) {
            created[ncreated++] = de;
            size_t off = 0, left = src->entries[i].size;
            while (left > 0 && rc == 0) {
                size_t chunk = left > sizeof tmp ? sizeof tmp : left;
                rc = uk_mem_pool_read(src, (uint32_t)i, off, tmp,
                                      chunk);
                if (rc == 0)
                    rc = uk_mem_pool_write(dst, de, off, tmp, chunk);
                off += chunk; left -= chunk;
            }
        }
        if (rc != 0) {
            ledger->placed = ncreated;
            ledger->first_fail_entry = i;
            ledger->rolled_back = 1;
            details[row_of[i]].disposition = UK_MEM_SPLIT_DISP_FAILED;
            details[row_of[i]].dst_entry = -1;
            for (size_t j = 0; j < ncreated; j++) {
                uk_mem_pool_delete(dst, created[j]);
                for (size_t r = 0; r < *details_n; r++)
                    if (details[r].dst_entry == (int)created[j] &&
                        details[r].disposition ==
                            UK_MEM_SPLIT_DISP_MOVED) {
                        details[r].disposition =
                            UK_MEM_SPLIT_DISP_ROLLED_BACK;
                        details[r].dst_entry = -1;
                    }
            }
            ledger->dst_used_after = uk_mem_pool_used14(dst);
            return rc;
        }
        details[row_of[i]].disposition = UK_MEM_SPLIT_DISP_MOVED;
        details[row_of[i]].dst_entry = (int)de;
        pending_bytes += src->entries[i].size;
    }
    for (size_t k = 0; k < n; k++)
        uk_mem_pool_delete(src, idx[k]);
    dst->total_migrated += n;
    ledger->bytes_moved = pending_bytes;
    ledger->moved = n;
    ledger->placed = ncreated;
    ledger->dst_used_after = uk_mem_pool_used14(dst);
    return 0;
}

/* phase15 return/manage: ladder per-rung detail with the byte
 * split between deferred completions and evictions. Phase14
 * credited due-only work and reported reclaimed_bytes, but that
 * field only ever counted evictions, so a due face showed a used
 * drop with reclaimed 0 and no byte account of where it went.
 * Each rung now also reports deferred_bytes (sizes of queue
 * entries that completed and left the queue during the rung; a
 * queued block evicted while still queued stays queued and is
 * not credited here) and evicted_bytes (= reclaimed_bytes), so
 * used_before - used_after = deferred_bytes + evicted_bytes in
 * applied and due-only faces alike. */
typedef struct {
    int applied;
    int due_only;
    uint64_t used_before, used_after;
    size_t promoted;
    size_t deferred_done;
    uint64_t deferred_bytes; /* phase15 */
    size_t evicted;
    uint64_t evicted_bytes; /* phase15: = reclaimed_bytes */
    uint64_t reclaimed_bytes;
} uk_mem_ladder_rung_ledger3;

static inline uint64_t uk_mem_ladder_deferred_bytes15(
    uk_mem_deferq_stamped *sq, const uk_mem_handle *snap_h,
    const uint64_t *snap_size, uint32_t snap_n) {
    uint64_t bytes = 0;
    for (uint32_t i = 0; i < snap_n; i++) {
        if (snap_size[i] == 0) continue;
        int still_queued = 0;
        for (uint32_t j = 0; j < sq->q.n; j++)
            if (sq->q.e[j].h.idx == snap_h[i].idx &&
                sq->q.e[j].h.gen == snap_h[i].gen)
                still_queued = 1;
        if (!still_queued && !uk_mem_live(sq->q.a, snap_h[i]))
            bytes += snap_size[i];
    }
    return bytes;
}

static inline int uk_mem_deferq_stamped_pressure_ladder_ex3(
    uk_mem_deferq_stamped *sq, const uk_mem_watermark_rung_ex *rungs,
    size_t nrungs, uint64_t now, uk_mem_ladder_rung_ledger3 *details,
    size_t details_cap, uk_mem_ladder_ledger *ledger) {
    if (!sq || !sq->q.a || !rungs || nrungs == 0 ||
        nrungs > UK_MEM_LADDER_MAX_RUNGS || !details ||
        details_cap < nrungs || !ledger)
        return UK_MEM_E_INVAL;
    for (size_t i = 0; i < nrungs; i++) {
        if (rungs[i].low_watermark > rungs[i].high_watermark)
            return UK_MEM_E_INVAL;
        if (i > 0 && (rungs[i].high_watermark >=
                          rungs[i - 1].high_watermark ||
                      rungs[i].low_watermark >
                          rungs[i - 1].low_watermark))
            return UK_MEM_E_INVAL;
    }
    for (uint32_t i = 0; i < sq->q.n; i++)
        if (now < sq->enqueued[i]) return UK_MEM_E_INVAL;
    memset(details, 0, nrungs * sizeof(*details));
    memset(ledger, 0, sizeof(*ledger));
    ledger->used_before = sq->q.a->used;
    ledger->rungs_total = nrungs;
    ledger->deepest_rung = -1;
    int applied = 0;
    for (size_t i = 0; i < nrungs; i++) {
        details[i].used_before = sq->q.a->used;
        details[i].used_after = sq->q.a->used;
        if (sq->q.a->used <= rungs[i].high_watermark) continue;
        uk_mem_handle snap_h[UK_MEM_DEFERQ_MAX];
        uint64_t snap_size[UK_MEM_DEFERQ_MAX];
        uint32_t snap_n = sq->q.n;
        for (uint32_t j = 0; j < snap_n; j++) {
            uk_mem_block *b = uk_mem_live(sq->q.a, sq->q.e[j].h);
            snap_h[j] = sq->q.e[j].h;
            snap_size[j] = b ? b->size : 0;
        }
        uk_mem_pressure_ledger one;
        int rc = uk_mem_deferq_stamped_pressure_watermark(
            sq, rungs[i].high_watermark, rungs[i].low_watermark, now,
            rungs[i].age_step, &one);
        if (rc != 0) return rc;
        applied = 1;
        details[i].applied = 1;
        details[i].used_after = sq->q.a->used;
        details[i].promoted = one.promoted;
        details[i].deferred_done = one.deferred_done;
        details[i].deferred_bytes =
            uk_mem_ladder_deferred_bytes15(sq, snap_h, snap_size,
                                           snap_n);
        details[i].evicted = one.evicted;
        details[i].evicted_bytes = one.reclaimed_bytes;
        details[i].reclaimed_bytes = one.reclaimed_bytes;
        ledger->rungs_applied++;
        ledger->deepest_rung = (int)i;
        ledger->promoted += one.promoted;
        ledger->deferred_done += one.deferred_done;
        ledger->evicted += one.evicted;
        ledger->reclaimed_bytes += one.reclaimed_bytes;
    }
    if (!applied) {
        uk_mem_handle snap_h[UK_MEM_DEFERQ_MAX];
        uint64_t snap_size[UK_MEM_DEFERQ_MAX];
        uint32_t snap_n = sq->q.n;
        for (uint32_t j = 0; j < snap_n; j++) {
            uk_mem_block *b = uk_mem_live(sq->q.a, sq->q.e[j].h);
            snap_h[j] = sq->q.e[j].h;
            snap_size[j] = b ? b->size : 0;
        }
        uk_mem_pressure_ledger one;
        int rc = uk_mem_deferq_stamped_pressure_watermark(
            sq, rungs[0].high_watermark, rungs[0].low_watermark, now,
            rungs[0].age_step, &one);
        if (rc != 0) return rc;
        details[0].due_only = 1;
        details[0].used_after = sq->q.a->used;
        details[0].promoted = one.promoted;
        details[0].deferred_done = one.deferred_done;
        details[0].deferred_bytes =
            uk_mem_ladder_deferred_bytes15(sq, snap_h, snap_size,
                                           snap_n);
        details[0].evicted = one.evicted;
        details[0].evicted_bytes = one.reclaimed_bytes;
        details[0].reclaimed_bytes = one.reclaimed_bytes;
        ledger->promoted += one.promoted;
        ledger->deferred_done += one.deferred_done;
        ledger->evicted += one.evicted;
        ledger->reclaimed_bytes += one.reclaimed_bytes;
    }
    ledger->used_after = sq->q.a->used;
    ledger->pending_after = sq->q.n;
    ledger->reached_lowest =
        ledger->used_after <= rungs[nrungs - 1].low_watermark;
    return 0;
}

/* phase15 use/manage/return: chunked resume with a strict
 * source-version freeze. Phase14 step2 only refused when the
 * already-copied prefix diverged; a not-yet-copied chunk could
 * change and the destination ended up matching no single source
 * version. Step3 snapshots every chunk checksum on the first
 * step and re-verifies ALL chunks before each later step, so
 * any source mutation after the first step refuses with
 * UK_MEM_E_CHANGED naming the first diverged chunk (state
 * unchanged; restore the source or abort). */
typedef struct {
    uk_mem_chunk_transfer_state base;
    uint64_t src_sums[UK_MEM_CHUNK_STATE2_MAX];
} uk_mem_chunk_transfer_state3;

static inline int uk_mem_spcow_big_set_transfer_chunked_step3(
    uk_mem_arena_set *dst_set, uk_mem_spcow_big_set *big,
    uk_mem_spcow_big_set *out, size_t chunk_size, size_t max_chunks,
    uk_mem_chunk_transfer_state3 *state, uk_mem_chunk_ledger *ledger) {
    uk_mem_chunk_ledger local;
    if (!ledger) ledger = &local;
    if (!dst_set || !big || !big->open || !out || out == big ||
        chunk_size == 0 || max_chunks == 0 || !state)
        return UK_MEM_E_INVAL;
    size_t total = (big->size + chunk_size - 1) / chunk_size;
    if (total == 0 || total > UK_MEM_CHUNK_STATE2_MAX)
        return UK_MEM_E_INVAL;
    if (!state->base.started) {
        for (size_t c = 0; c < total; c++) {
            int rc = uk_mem_spcow_big_set_chunk_checksum(
                big, chunk_size, c, &state->src_sums[c]);
            if (rc != 0) return rc;
        }
    } else {
        if (state->base.chunk_size != chunk_size ||
            state->base.chunks_total != total)
            return UK_MEM_E_INVAL;
        for (size_t c = 0; c < total; c++) {
            uint64_t now_sum = 0;
            int rc = uk_mem_spcow_big_set_chunk_checksum(
                big, chunk_size, c, &now_sum);
            if (rc != 0) return rc;
            if (now_sum != state->src_sums[c]) {
                memset(ledger, 0, sizeof(*ledger));
                ledger->chunk_size = chunk_size;
                ledger->chunks_total = total;
                ledger->chunks_verified = state->base.chunks_done;
                ledger->bytes_verified = state->base.bytes_done;
                ledger->first_mismatch = (int)c;
                return UK_MEM_E_CHANGED;
            }
        }
    }
    return uk_mem_spcow_big_set_transfer_chunked_step(
        dst_set, big, out, chunk_size, max_chunks, &state->base,
        ledger);
}

static inline int uk_mem_spcow_big_set_transfer_chunked_abort3(
    uk_mem_spcow_big_set *out, uk_mem_chunk_transfer_state3 *state) {
    if (!out || !state) return UK_MEM_E_INVAL;
    int rc = uk_mem_spcow_big_set_transfer_chunked_abort(
        out, &state->base);
    memset(state->src_sums, 0, sizeof(state->src_sums));
    return rc;
}

/* phase15 calculate/manage: arena-set migrate-split frag plan
 * with a placement-order comparison face and per-handle simulated
 * placements. Phase14 simulated in handle order only, so a list
 * that fragments across several destination arenas in handle
 * order reported fits_frag=0 even when largest-first packs every
 * arena exactly. This face simulates either order (handle order
 * or largest-first, stable) over the same gap model and records
 * each handle's simulated destination slot/offset (-1 = kept or
 * not placed), so the caller can compare orders before executing.
 * Mutates nothing; simulation stops placing after the first frag
 * failure, movable and bytes still count the whole list. */
#define UK_MEM_SET_PLAN_ORDER_HANDLE 0
#define UK_MEM_SET_PLAN_ORDER_LARGEST_FIRST 1
typedef struct {
    int dst_slot; /* -1 = kept / not placed */
    size_t dst_off;
} uk_mem_set_placement;

static inline int uk_mem_arena_set_migrate_split_plan_frag_ex(
    uk_mem_arena_set *dst_set, uk_mem_arena_set *src_set,
    const uk_mem_set_handle *handles, size_t n, int order_mode,
    uk_mem_set_migrate_plan2 *plan, uk_mem_set_placement *placements,
    size_t placements_cap) {
    if (!dst_set || !src_set || dst_set == src_set ||
        dst_set->n == 0 || !handles || !plan || !placements ||
        placements_cap < n || n == 0 || n > UK_MEM_SET_MIGRATE_MAX ||
        (order_mode != UK_MEM_SET_PLAN_ORDER_HANDLE &&
         order_mode != UK_MEM_SET_PLAN_ORDER_LARGEST_FIRST))
        return UK_MEM_E_INVAL;
    for (size_t i = 0; i < n; i++) {
        uk_mem_arena *a = uk_mem_set_arena(src_set, handles[i]);
        if (!a) return UK_MEM_E_INVAL;
        if (!uk_mem_live(a, handles[i].h)) return UK_MEM_E_UAF;
        for (size_t j = 0; j < i; j++)
            if (handles[j].slot == handles[i].slot &&
                handles[j].h.idx == handles[i].h.idx &&
                handles[j].h.gen == handles[i].h.gen)
                return UK_MEM_E_INVAL;
    }
    memset(plan, 0, sizeof(*plan));
    plan->first_fail_quota = -1;
    plan->first_fail_frag = -1;
    plan->fits_quota = 1;
    plan->fits_frag = 1;
    for (size_t i = 0; i < n; i++) {
        placements[i].dst_slot = -1;
        placements[i].dst_off = 0;
    }
    size_t order[UK_MEM_SET_MIGRATE_MAX];
    for (size_t i = 0; i < n; i++) order[i] = i;
    if (order_mode == UK_MEM_SET_PLAN_ORDER_LARGEST_FIRST) {
        for (size_t i = 1; i < n; i++) {
            size_t v = order[i];
            uk_mem_arena *va = uk_mem_set_arena(src_set, handles[v]);
            size_t vs = uk_mem_live(va, handles[v].h)->size;
            size_t j = i;
            while (j > 0) {
                uk_mem_arena *ja =
                    uk_mem_set_arena(src_set, handles[order[j - 1]]);
                if (uk_mem_live(ja, handles[order[j - 1]].h)->size >=
                    vs)
                    break;
                order[j] = order[j - 1];
                j--;
            }
            order[j] = v;
        }
    }
    static size_t sim_off[UK_MEM_ARENA_SET_MAX]
                         [UK_MEM_MAX_BLOCKS + UK_MEM_SET_MIGRATE_MAX];
    static size_t sim_size[UK_MEM_ARENA_SET_MAX]
                          [UK_MEM_MAX_BLOCKS + UK_MEM_SET_MIGRATE_MAX];
    size_t sim_n[UK_MEM_ARENA_SET_MAX];
    uint64_t sim_used[UK_MEM_ARENA_SET_MAX];
    for (uint32_t s = 0; s < dst_set->n; s++) {
        sim_n[s] = 0;
        sim_used[s] = dst_set->arenas[s]->used;
        for (int i = 0; i < UK_MEM_MAX_BLOCKS; i++) {
            uk_mem_block *b = &dst_set->arenas[s]->blocks[i];
            if (!b->live) continue;
            sim_off[s][sim_n[s]] = b->off;
            sim_size[s][sim_n[s]] = b->size;
            sim_n[s]++;
        }
    }
    for (size_t oi = 0; oi < n; oi++) {
        size_t i = order[oi];
        uk_mem_arena *sa = uk_mem_set_arena(src_set, handles[i]);
        uk_mem_block *b = uk_mem_live(sa, handles[i].h);
        if (b->refs > 1) { plan->kept++; continue; }
        plan->movable++;
        plan->bytes += b->size;
        if (!plan->fits_frag) continue;
        size_t align = b->align ? b->align : 16;
        int quota_ok = 0, placed = 0;
        for (uint32_t s = 0; s < dst_set->n && !placed; s++) {
            if (sim_used[s] + b->size > dst_set->arenas[s]->quota)
                continue;
            quota_ok = 1;
            size_t best = (size_t)-1;
            for (size_t c = 0; c <= sim_n[s]; c++) {
                size_t start = c == 0 ? 0
                    : sim_off[s][c - 1] + sim_size[s][c - 1];
                uint64_t al;
                if (uk_mem_align_up(start, align, &al) != 0)
                    continue;
                if (al + b->size > dst_set->arenas[s]->capacity ||
                    al + b->size < al)
                    continue;
                int clash = 0;
                for (size_t j = 0; j < sim_n[s]; j++) {
                    size_t bs = sim_off[s][j];
                    size_t be = bs + sim_size[s][j];
                    if (al < be && bs < al + b->size) {
                        clash = 1; break;
                    }
                }
                if (!clash && al < best) best = (size_t)al;
            }
            if (best != (size_t)-1) {
                sim_off[s][sim_n[s]] = best;
                sim_size[s][sim_n[s]] = b->size;
                sim_n[s]++;
                sim_used[s] += b->size;
                placements[i].dst_slot = (int)s;
                placements[i].dst_off = best;
                placed = 1;
            }
        }
        if (!placed) {
            plan->fits_frag = 0;
            plan->first_fail_frag = (int)i;
            if (!quota_ok) {
                plan->fits_quota = 0;
                plan->first_fail_quota = (int)i;
            }
        }
    }
    return 0;
}


/* ---- phase16: split detail offset ledger / ladder promoted
 * bytes / chunked frozen source generation / set frag plan
 * best-fit arena selection ---- */

/* phase16 use/manage/return: split ordered execution whose
 * per-entry detail also carries the offset ledger: where each
 * live source entry sat (src_off), and for entries that landed
 * in the destination the offset and backing block size there
 * (dst_off/dst_block; buddy block may exceed the payload).
 * A rolled-back row keeps the offset it had landed at even
 * though dst_entry is cleared, so a failed split still shows
 * exactly which destination range was touched and returned;
 * failed/kept/not-attempted rows carry dst_off=UINT64_MAX and
 * dst_block=0. Aggregate ledger is the phase14 ex ledger. */
typedef struct {
    int src_entry;
    int dst_entry; /* -1 = none (kept/failed/rolled back) */
    uint64_t size;
    int disposition; /* UK_MEM_SPLIT_DISP_* */
    uint64_t src_off; /* phase16 */
    uint64_t dst_off; /* phase16: UINT64_MAX = never landed */
    uint64_t dst_block; /* phase16: backing block bytes */
} uk_mem_split_entry_detail2;

static inline void uk_mem_pool_entry_range16(
    uk_mem_pool *p, uint32_t e, uint64_t *off, uint64_t *blk) {
    if (p->backend == UK_MEM_POOL_BUDDY) {
        *off = p->entries[e].off;
        *blk = p->entries[e].blk;
    } else {
        *off = p->arena.blocks[p->entries[e].ah.idx].off;
        *blk = p->entries[e].size;
    }
}

static inline int uk_mem_pool_migrate_split_ordered_ex3(
    uk_mem_pool *dst, uk_mem_pool *src, int order_mode,
    uk_mem_split_exec_ledger *ledger,
    uk_mem_split_entry_detail2 *details, size_t details_cap,
    size_t *details_n) {
    if (!ledger || !details || !details_n) return UK_MEM_E_INVAL;
    memset(ledger, 0, sizeof(*ledger));
    ledger->first_fail_entry = -1;
    *details_n = 0;
    if (!dst || !src || dst == src ||
        (order_mode != UK_MEM_SPLIT_ORDER_SOURCE &&
         order_mode != UK_MEM_SPLIT_ORDER_LARGEST_FIRST))
        return UK_MEM_E_INVAL;
    size_t live_n = 0;
    for (int i = 0; i < UK_MEM_POOL_MAX_ENTRIES; i++)
        if (src->entries[i].live) live_n++;
    if (details_cap < live_n) return UK_MEM_E_INVAL;
    ledger->dst_used_before = uk_mem_pool_used14(dst);
    ledger->dst_used_after = ledger->dst_used_before;
    int row_of[UK_MEM_POOL_MAX_ENTRIES];
    uint32_t idx[UK_MEM_POOL_MAX_ENTRIES];
    size_t n = 0;
    for (int i = 0; i < UK_MEM_POOL_MAX_ENTRIES; i++) {
        row_of[i] = -1;
        if (!src->entries[i].live) continue;
        row_of[i] = (int)(*details_n);
        details[*details_n].src_entry = i;
        details[*details_n].dst_entry = -1;
        details[*details_n].size = src->entries[i].size;
        details[*details_n].disposition =
            UK_MEM_SPLIT_DISP_NOT_ATTEMPTED;
        uk_mem_pool_entry_range16(
            src, (uint32_t)i, &details[*details_n].src_off,
            &details[*details_n].dst_block);
        details[*details_n].dst_block = 0;
        details[*details_n].dst_off = UINT64_MAX;
        (*details_n)++;
        if (src->entries[i].refs > 1) {
            ledger->kept++;
            ledger->bytes_kept += src->entries[i].size;
            details[row_of[i]].disposition = UK_MEM_SPLIT_DISP_KEPT;
            continue;
        }
        idx[n++] = (uint32_t)i;
    }
    if (order_mode == UK_MEM_SPLIT_ORDER_LARGEST_FIRST) {
        for (size_t i = 1; i < n; i++) {
            uint32_t v = idx[i];
            size_t j = i;
            while (j > 0 &&
                   src->entries[idx[j - 1]].size <
                       src->entries[v].size) {
                idx[j] = idx[j - 1];
                j--;
            }
            idx[j] = v;
        }
    }
    uint32_t created[UK_MEM_POOL_MAX_ENTRIES];
    size_t ncreated = 0;
    uint64_t pending_bytes = 0;
    uint8_t tmp[512];
    for (size_t k = 0; k < n; k++) {
        int i = (int)idx[k];
        uint32_t de;
        int rc = uk_mem_pool_alloc(dst, src->entries[i].size,
                                   src->entries[i].align
                                       ? src->entries[i].align : 16,
                                   src->entries[i].flags, &de);
        if (rc == 0) {
            created[ncreated++] = de;
            uk_mem_pool_entry_range16(
                dst, de, &details[row_of[i]].dst_off,
                &details[row_of[i]].dst_block);
            size_t off = 0, left = src->entries[i].size;
            while (left > 0 && rc == 0) {
                size_t chunk = left > sizeof tmp ? sizeof tmp : left;
                rc = uk_mem_pool_read(src, (uint32_t)i, off, tmp,
                                      chunk);
                if (rc == 0)
                    rc = uk_mem_pool_write(dst, de, off, tmp, chunk);
                off += chunk; left -= chunk;
            }
        }
        if (rc != 0) {
            ledger->placed = ncreated;
            ledger->first_fail_entry = i;
            ledger->rolled_back = 1;
            details[row_of[i]].disposition = UK_MEM_SPLIT_DISP_FAILED;
            details[row_of[i]].dst_entry = -1;
            if (details[row_of[i]].dst_off == UINT64_MAX)
                details[row_of[i]].dst_block = 0;
            for (size_t j = 0; j < ncreated; j++) {
                uk_mem_pool_delete(dst, created[j]);
                for (size_t r = 0; r < *details_n; r++)
                    if (details[r].dst_entry == (int)created[j] &&
                        details[r].disposition ==
                            UK_MEM_SPLIT_DISP_MOVED) {
                        details[r].disposition =
                            UK_MEM_SPLIT_DISP_ROLLED_BACK;
                        details[r].dst_entry = -1;
                        /* dst_off/dst_block kept: range touched */
                    }
            }
            ledger->dst_used_after = uk_mem_pool_used14(dst);
            return rc;
        }
        details[row_of[i]].disposition = UK_MEM_SPLIT_DISP_MOVED;
        details[row_of[i]].dst_entry = (int)de;
        pending_bytes += src->entries[i].size;
    }
    for (size_t k = 0; k < n; k++)
        uk_mem_pool_delete(src, idx[k]);
    dst->total_migrated += n;
    ledger->bytes_moved = pending_bytes;
    ledger->moved = n;
    ledger->placed = ncreated;
    ledger->dst_used_after = uk_mem_pool_used14(dst);
    return 0;
}

/* phase16 return/manage: ladder per-rung detail with the
 * promoted byte account. Phase15 split deferred/evicted bytes
 * but promotions were count-only, so a rung that aged a large
 * LAZY entry into URGENT showed promoted=1 with no byte weight.
 * Each rung now also reports promoted_bytes: sizes of queue
 * entries the rung's aging step lifts at least one class
 * (waited >= age_step and below URGENT at rung start; the same
 * rule uk_mem_deferq_stamped_age applies, evaluated on the
 * pre-rung snapshot so entries that then complete in the same
 * rung are still credited). Due-only faces age too and credit
 * the same way. */
typedef struct {
    int applied;
    int due_only;
    uint64_t used_before, used_after;
    size_t promoted;
    uint64_t promoted_bytes; /* phase16 */
    size_t deferred_done;
    uint64_t deferred_bytes;
    size_t evicted;
    uint64_t evicted_bytes;
    uint64_t reclaimed_bytes;
} uk_mem_ladder_rung_ledger4;

static inline uint64_t uk_mem_ladder_promoted_bytes16(
    uk_mem_deferq_stamped *sq, uint64_t now, uint64_t age_step) {
    uint64_t bytes = 0;
    if (age_step == 0) return 0;
    for (uint32_t i = 0; i < sq->q.n; i++) {
        if (sq->q.e[i].cls >= UK_MEM_DEFER_URGENT) continue;
        if ((now - sq->enqueued[i]) / age_step == 0) continue;
        uk_mem_block *b = uk_mem_live(sq->q.a, sq->q.e[i].h);
        if (b) bytes += b->size;
    }
    return bytes;
}

static inline int uk_mem_deferq_stamped_pressure_ladder_ex4(
    uk_mem_deferq_stamped *sq, const uk_mem_watermark_rung_ex *rungs,
    size_t nrungs, uint64_t now, uk_mem_ladder_rung_ledger4 *details,
    size_t details_cap, uk_mem_ladder_ledger *ledger) {
    if (!sq || !sq->q.a || !rungs || nrungs == 0 ||
        nrungs > UK_MEM_LADDER_MAX_RUNGS || !details ||
        details_cap < nrungs || !ledger)
        return UK_MEM_E_INVAL;
    for (size_t i = 0; i < nrungs; i++) {
        if (rungs[i].low_watermark > rungs[i].high_watermark)
            return UK_MEM_E_INVAL;
        if (i > 0 && (rungs[i].high_watermark >=
                          rungs[i - 1].high_watermark ||
                      rungs[i].low_watermark >
                          rungs[i - 1].low_watermark))
            return UK_MEM_E_INVAL;
    }
    for (uint32_t i = 0; i < sq->q.n; i++)
        if (now < sq->enqueued[i]) return UK_MEM_E_INVAL;
    memset(details, 0, nrungs * sizeof(*details));
    memset(ledger, 0, sizeof(*ledger));
    ledger->used_before = sq->q.a->used;
    ledger->rungs_total = nrungs;
    ledger->deepest_rung = -1;
    int applied = 0;
    for (size_t i = 0; i < nrungs; i++) {
        details[i].used_before = sq->q.a->used;
        details[i].used_after = sq->q.a->used;
        if (sq->q.a->used <= rungs[i].high_watermark) continue;
        uk_mem_handle snap_h[UK_MEM_DEFERQ_MAX];
        uint64_t snap_size[UK_MEM_DEFERQ_MAX];
        uint32_t snap_n = sq->q.n;
        for (uint32_t j = 0; j < snap_n; j++) {
            uk_mem_block *b = uk_mem_live(sq->q.a, sq->q.e[j].h);
            snap_h[j] = sq->q.e[j].h;
            snap_size[j] = b ? b->size : 0;
        }
        uint64_t prom_bytes = uk_mem_ladder_promoted_bytes16(
            sq, now, rungs[i].age_step);
        uk_mem_pressure_ledger one;
        int rc = uk_mem_deferq_stamped_pressure_watermark(
            sq, rungs[i].high_watermark, rungs[i].low_watermark, now,
            rungs[i].age_step, &one);
        if (rc != 0) return rc;
        applied = 1;
        details[i].applied = 1;
        details[i].used_after = sq->q.a->used;
        details[i].promoted = one.promoted;
        details[i].promoted_bytes = prom_bytes;
        details[i].deferred_done = one.deferred_done;
        details[i].deferred_bytes =
            uk_mem_ladder_deferred_bytes15(sq, snap_h, snap_size,
                                           snap_n);
        details[i].evicted = one.evicted;
        details[i].evicted_bytes = one.reclaimed_bytes;
        details[i].reclaimed_bytes = one.reclaimed_bytes;
        ledger->rungs_applied++;
        ledger->deepest_rung = (int)i;
        ledger->promoted += one.promoted;
        ledger->deferred_done += one.deferred_done;
        ledger->evicted += one.evicted;
        ledger->reclaimed_bytes += one.reclaimed_bytes;
    }
    if (!applied) {
        uk_mem_handle snap_h[UK_MEM_DEFERQ_MAX];
        uint64_t snap_size[UK_MEM_DEFERQ_MAX];
        uint32_t snap_n = sq->q.n;
        for (uint32_t j = 0; j < snap_n; j++) {
            uk_mem_block *b = uk_mem_live(sq->q.a, sq->q.e[j].h);
            snap_h[j] = sq->q.e[j].h;
            snap_size[j] = b ? b->size : 0;
        }
        uint64_t prom_bytes = uk_mem_ladder_promoted_bytes16(
            sq, now, rungs[0].age_step);
        uk_mem_pressure_ledger one;
        int rc = uk_mem_deferq_stamped_pressure_watermark(
            sq, rungs[0].high_watermark, rungs[0].low_watermark, now,
            rungs[0].age_step, &one);
        if (rc != 0) return rc;
        details[0].due_only = 1;
        details[0].used_after = sq->q.a->used;
        details[0].promoted = one.promoted;
        details[0].promoted_bytes = prom_bytes;
        details[0].deferred_done = one.deferred_done;
        details[0].deferred_bytes =
            uk_mem_ladder_deferred_bytes15(sq, snap_h, snap_size,
                                           snap_n);
        details[0].evicted = one.evicted;
        details[0].evicted_bytes = one.reclaimed_bytes;
        details[0].reclaimed_bytes = one.reclaimed_bytes;
        ledger->promoted += one.promoted;
        ledger->deferred_done += one.deferred_done;
        ledger->evicted += one.evicted;
        ledger->reclaimed_bytes += one.reclaimed_bytes;
    }
    ledger->used_after = sq->q.a->used;
    ledger->pending_after = sq->q.n;
    ledger->reached_lowest =
        ledger->used_after <= rungs[nrungs - 1].low_watermark;
    return 0;
}

/* phase16 use/manage/return: chunked strict freeze bound to a
 * caller-declared source generation. Phase15 froze content by
 * checksum, so a source replaced by byte-identical content
 * under a new version identity still resumed silently. Step4
 * records the generation presented on the first step (zero
 * refuses: undeclared identity is not a generation) and every
 * later step must present the same generation; a different
 * generation refuses with UK_MEM_E_CHANGED and
 * first_mismatch=-2 even when all checksums match, state
 * unchanged. Same-generation mutation still refuses by
 * checksum naming the chunk, exactly like step3. */
typedef struct {
    uk_mem_chunk_transfer_state3 base;
    uint64_t src_generation; /* phase16: 0 = none recorded */
} uk_mem_chunk_transfer_state4;

static inline int uk_mem_spcow_big_set_transfer_chunked_step4(
    uk_mem_arena_set *dst_set, uk_mem_spcow_big_set *big,
    uk_mem_spcow_big_set *out, size_t chunk_size, size_t max_chunks,
    uint64_t src_generation, uk_mem_chunk_transfer_state4 *state,
    uk_mem_chunk_ledger *ledger) {
    uk_mem_chunk_ledger local;
    if (!ledger) ledger = &local;
    if (!state || src_generation == 0) return UK_MEM_E_INVAL;
    if (state->base.base.started &&
        state->src_generation != src_generation) {
        memset(ledger, 0, sizeof(*ledger));
        ledger->chunk_size = chunk_size;
        ledger->chunks_total = state->base.base.chunks_total;
        ledger->chunks_verified = state->base.base.chunks_done;
        ledger->bytes_verified = state->base.base.bytes_done;
        ledger->first_mismatch = -2; /* generation, not a chunk */
        return UK_MEM_E_CHANGED;
    }
    int rc = uk_mem_spcow_big_set_transfer_chunked_step3(
        dst_set, big, out, chunk_size, max_chunks, &state->base,
        ledger);
    if (state->base.base.started)
        state->src_generation = src_generation;
    return rc;
}

static inline int uk_mem_spcow_big_set_transfer_chunked_abort4(
    uk_mem_spcow_big_set *out, uk_mem_chunk_transfer_state4 *state) {
    if (!out || !state) return UK_MEM_E_INVAL;
    int rc = uk_mem_spcow_big_set_transfer_chunked_abort3(
        out, &state->base);
    state->src_generation = 0;
    return rc;
}

/* phase16 calculate/manage: arena-set migrate-split frag plan
 * with a best-fit arena selection face. Phase15 simulated
 * first-fit arena choice only (lowest slot with a fitting gap),
 * so a small entry could occupy the one large arena and strand
 * a later entry that only fits there. This face takes an arena
 * mode: FIRST_FIT reproduces phase15 placement, BEST_FIT picks
 * the placement whose containing gap leaves the smallest
 * leftover (gap end minus placement end; ties by lower slot,
 * then lower offset), over the same gap/quota model and either
 * placement order. Mutates nothing. */
#define UK_MEM_SET_PLAN_ARENA_FIRST_FIT 0
#define UK_MEM_SET_PLAN_ARENA_BEST_FIT 1

static inline int uk_mem_arena_set_migrate_split_plan_frag_ex2(
    uk_mem_arena_set *dst_set, uk_mem_arena_set *src_set,
    const uk_mem_set_handle *handles, size_t n, int order_mode,
    int arena_mode, uk_mem_set_migrate_plan2 *plan,
    uk_mem_set_placement *placements, size_t placements_cap) {
    if (!dst_set || !src_set || dst_set == src_set ||
        dst_set->n == 0 || !handles || !plan || !placements ||
        placements_cap < n || n == 0 || n > UK_MEM_SET_MIGRATE_MAX ||
        (order_mode != UK_MEM_SET_PLAN_ORDER_HANDLE &&
         order_mode != UK_MEM_SET_PLAN_ORDER_LARGEST_FIRST) ||
        (arena_mode != UK_MEM_SET_PLAN_ARENA_FIRST_FIT &&
         arena_mode != UK_MEM_SET_PLAN_ARENA_BEST_FIT))
        return UK_MEM_E_INVAL;
    for (size_t i = 0; i < n; i++) {
        uk_mem_arena *a = uk_mem_set_arena(src_set, handles[i]);
        if (!a) return UK_MEM_E_INVAL;
        if (!uk_mem_live(a, handles[i].h)) return UK_MEM_E_UAF;
        for (size_t j = 0; j < i; j++)
            if (handles[j].slot == handles[i].slot &&
                handles[j].h.idx == handles[i].h.idx &&
                handles[j].h.gen == handles[i].h.gen)
                return UK_MEM_E_INVAL;
    }
    memset(plan, 0, sizeof(*plan));
    plan->first_fail_quota = -1;
    plan->first_fail_frag = -1;
    plan->fits_quota = 1;
    plan->fits_frag = 1;
    for (size_t i = 0; i < n; i++) {
        placements[i].dst_slot = -1;
        placements[i].dst_off = 0;
    }
    size_t order[UK_MEM_SET_MIGRATE_MAX];
    for (size_t i = 0; i < n; i++) order[i] = i;
    if (order_mode == UK_MEM_SET_PLAN_ORDER_LARGEST_FIRST) {
        for (size_t i = 1; i < n; i++) {
            size_t v = order[i];
            uk_mem_arena *va = uk_mem_set_arena(src_set, handles[v]);
            size_t vs = uk_mem_live(va, handles[v].h)->size;
            size_t j = i;
            while (j > 0) {
                uk_mem_arena *ja =
                    uk_mem_set_arena(src_set, handles[order[j - 1]]);
                if (uk_mem_live(ja, handles[order[j - 1]].h)->size >=
                    vs)
                    break;
                order[j] = order[j - 1];
                j--;
            }
            order[j] = v;
        }
    }
    static size_t sim_off[UK_MEM_ARENA_SET_MAX]
                         [UK_MEM_MAX_BLOCKS + UK_MEM_SET_MIGRATE_MAX];
    static size_t sim_size[UK_MEM_ARENA_SET_MAX]
                          [UK_MEM_MAX_BLOCKS + UK_MEM_SET_MIGRATE_MAX];
    size_t sim_n[UK_MEM_ARENA_SET_MAX];
    uint64_t sim_used[UK_MEM_ARENA_SET_MAX];
    for (uint32_t s = 0; s < dst_set->n; s++) {
        sim_n[s] = 0;
        sim_used[s] = dst_set->arenas[s]->used;
        for (int i = 0; i < UK_MEM_MAX_BLOCKS; i++) {
            uk_mem_block *b = &dst_set->arenas[s]->blocks[i];
            if (!b->live) continue;
            sim_off[s][sim_n[s]] = b->off;
            sim_size[s][sim_n[s]] = b->size;
            sim_n[s]++;
        }
    }
    for (size_t oi = 0; oi < n; oi++) {
        size_t i = order[oi];
        uk_mem_arena *sa = uk_mem_set_arena(src_set, handles[i]);
        uk_mem_block *b = uk_mem_live(sa, handles[i].h);
        if (b->refs > 1) { plan->kept++; continue; }
        plan->movable++;
        plan->bytes += b->size;
        if (!plan->fits_frag) continue;
        size_t align = b->align ? b->align : 16;
        int quota_ok = 0;
        int best_slot = -1;
        size_t best_off = 0;
        uint64_t best_leftover = UINT64_MAX;
        for (uint32_t s = 0; s < dst_set->n; s++) {
            if (sim_used[s] + b->size > dst_set->arenas[s]->quota)
                continue;
            quota_ok = 1;
            for (size_t c = 0; c <= sim_n[s]; c++) {
                size_t start = c == 0 ? 0
                    : sim_off[s][c - 1] + sim_size[s][c - 1];
                uint64_t al;
                if (uk_mem_align_up(start, align, &al) != 0)
                    continue;
                if (al + b->size > dst_set->arenas[s]->capacity ||
                    al + b->size < al)
                    continue;
                int clash = 0;
                size_t gap_end = dst_set->arenas[s]->capacity;
                for (size_t j = 0; j < sim_n[s]; j++) {
                    size_t bs = sim_off[s][j];
                    size_t be = bs + sim_size[s][j];
                    if (al < be && bs < al + b->size) {
                        clash = 1; break;
                    }
                    if (bs >= al + b->size && bs < gap_end)
                        gap_end = bs;
                }
                if (clash) continue;
                uint64_t leftover =
                    (uint64_t)gap_end - (al + b->size);
                if (arena_mode == UK_MEM_SET_PLAN_ARENA_FIRST_FIT) {
                    if (best_slot < 0 || (int)s == best_slot) {
                        if (best_slot < 0 || al < best_off) {
                            best_slot = (int)s;
                            best_off = (size_t)al;
                        }
                    }
                } else if (leftover < best_leftover ||
                           (leftover == best_leftover &&
                            ((int)s < best_slot ||
                             ((int)s == best_slot &&
                              al < best_off)))) {
                    best_leftover = leftover;
                    best_slot = (int)s;
                    best_off = (size_t)al;
                }
            }
            if (arena_mode == UK_MEM_SET_PLAN_ARENA_FIRST_FIT &&
                best_slot >= 0)
                break;
        }
        if (best_slot >= 0) {
            uint32_t s = (uint32_t)best_slot;
            sim_off[s][sim_n[s]] = best_off;
            sim_size[s][sim_n[s]] = b->size;
            sim_n[s]++;
            sim_used[s] += b->size;
            placements[i].dst_slot = best_slot;
            placements[i].dst_off = best_off;
        } else {
            plan->fits_frag = 0;
            plan->first_fail_frag = (int)i;
            if (!quota_ok) {
                plan->fits_quota = 0;
                plan->first_fail_quota = (int)i;
            }
        }
    }
    return 0;
}


/* ---- phase17: split dst hole-remaining ledger / ladder
 * promoted per-entry detail / chunked multi-source concurrent
 * freeze registry / set frag plan worst-fit arena selection ---- */

/* phase17 use/manage/return: split ordered execution (phase16
 * ex3) plus the destination hole-remaining ledger: capacity and
 * the free-hole shape (total free, largest single hole, hole
 * count) before and after, and the total backing waste of every
 * block that landed (moved or rolled back: dst_block - size).
 * A rolled-back split therefore proves its holes were restored
 * exactly, and a landed split shows what room is actually left
 * for the next tenant, not just used bytes. Buddy holes are the
 * free-whole tree nodes; arena holes are the gaps between live
 * intervals. The hole ledger pointer is validated before any
 * mutation. */
typedef struct {
    uint64_t capacity;
    uint64_t free_before, largest_before;
    size_t holes_before;
    uint64_t free_after, largest_after;
    size_t holes_after;
    uint64_t waste_total; /* phase17 */
} uk_mem_split_hole_ledger;

static inline void uk_mem_pool_holes17(uk_mem_pool *p,
                                       uint64_t *capacity,
                                       uint64_t *free_bytes,
                                       uint64_t *largest,
                                       size_t *holes) {
    *free_bytes = 0; *largest = 0; *holes = 0;
    if (p->backend == UK_MEM_POOL_BUDDY) {
        *capacity = p->buddy.capacity;
        uint32_t stack[UK_MEM_BUDDY_MAX_NODES];
        size_t sp = 0;
        stack[sp++] = 1;
        while (sp > 0) {
            uint32_t node = stack[--sp];
            uint32_t level = uk_mem_buddy_level_of(node);
            uint64_t size = (uint64_t)p->buddy.capacity >> level;
            if (p->buddy.state[node] == 0) {
                *free_bytes += size;
                if (size > *largest) *largest = size;
                (*holes)++;
            } else if (p->buddy.state[node] == 1 &&
                       level < p->buddy.levels) {
                stack[sp++] = node * 2;
                stack[sp++] = node * 2 + 1;
            }
        }
    } else {
        *capacity = p->arena.capacity;
        size_t offs[UK_MEM_MAX_BLOCKS], sizes[UK_MEM_MAX_BLOCKS];
        size_t n = 0;
        for (int i = 0; i < UK_MEM_MAX_BLOCKS; i++) {
            if (!p->arena.blocks[i].live) continue;
            offs[n] = p->arena.blocks[i].off;
            sizes[n] = p->arena.blocks[i].size;
            n++;
        }
        for (size_t i = 1; i < n; i++) {
            size_t vo = offs[i], vs = sizes[i], j = i;
            while (j > 0 && offs[j - 1] > vo) {
                offs[j] = offs[j - 1]; sizes[j] = sizes[j - 1]; j--;
            }
            offs[j] = vo; sizes[j] = vs;
        }
        size_t cursor = 0;
        for (size_t i = 0; i <= n; i++) {
            size_t end = i < n ? offs[i] : p->arena.capacity;
            if (end > cursor) {
                uint64_t gap = (uint64_t)(end - cursor);
                *free_bytes += gap;
                if (gap > *largest) *largest = gap;
                (*holes)++;
            }
            if (i < n && offs[i] + sizes[i] > cursor)
                cursor = offs[i] + sizes[i];
        }
    }
}

static inline int uk_mem_pool_migrate_split_ordered_ex4(
    uk_mem_pool *dst, uk_mem_pool *src, int order_mode,
    uk_mem_split_exec_ledger *ledger,
    uk_mem_split_entry_detail2 *details, size_t details_cap,
    size_t *details_n, uk_mem_split_hole_ledger *holes) {
    if (!dst || !src || !ledger || !details || !details_n || !holes)
        return UK_MEM_E_INVAL;
    memset(holes, 0, sizeof(*holes));
    uk_mem_pool_holes17(dst, &holes->capacity, &holes->free_before,
                        &holes->largest_before, &holes->holes_before);
    int rc = uk_mem_pool_migrate_split_ordered_ex3(
        dst, src, order_mode, ledger, details, details_cap, details_n);
    uint64_t capacity_after;
    uk_mem_pool_holes17(dst, &capacity_after, &holes->free_after,
                        &holes->largest_after, &holes->holes_after);
    for (size_t i = 0; i < *details_n; i++)
        if ((details[i].disposition == UK_MEM_SPLIT_DISP_MOVED ||
             details[i].disposition == UK_MEM_SPLIT_DISP_ROLLED_BACK) &&
            details[i].dst_block >= details[i].size)
            holes->waste_total += details[i].dst_block - details[i].size;
    return rc;
}

/* phase17 return/manage: ladder detail (phase16 ex4) plus the
 * promoted per-entry detail: one row per queue entry a rung's
 * aging step lifts, naming the rung, the handle, class before
 * and after (same capped rule uk_mem_deferq_stamped_age
 * applies), payload size and waited time, captured on the
 * pre-rung snapshot so entries completing in the same rung are
 * still named. Due-only faces capture rung 0 the same way.
 * prom_cap must cover the worst case nrungs * queued entries,
 * checked before any mutation, so a short table refuses whole
 * instead of truncating mid-ladder. */
typedef struct {
    size_t rung; /* phase17 */
    uk_mem_handle h;
    int cls_before, cls_after;
    uint64_t size, waited;
} uk_mem_promoted_entry;

static inline void uk_mem_ladder_promoted_capture17(
    uk_mem_deferq_stamped *sq, uint64_t now, uint64_t age_step,
    size_t rung, uk_mem_promoted_entry *prom, size_t *prom_n) {
    if (age_step == 0) return;
    for (uint32_t i = 0; i < sq->q.n; i++) {
        if (sq->q.e[i].cls >= UK_MEM_DEFER_URGENT) continue;
        uint64_t waited = now - sq->enqueued[i];
        uint64_t up = waited / age_step;
        if (up == 0) continue;
        int cls = sq->q.e[i].cls + (up > 2 ? 2 : (int)up);
        if (cls > UK_MEM_DEFER_URGENT) cls = UK_MEM_DEFER_URGENT;
        uk_mem_block *b = uk_mem_live(sq->q.a, sq->q.e[i].h);
        prom[*prom_n].rung = rung;
        prom[*prom_n].h = sq->q.e[i].h;
        prom[*prom_n].cls_before = sq->q.e[i].cls;
        prom[*prom_n].cls_after = cls;
        prom[*prom_n].size = b ? b->size : 0;
        prom[*prom_n].waited = waited;
        (*prom_n)++;
    }
}

static inline int uk_mem_deferq_stamped_pressure_ladder_ex5(
    uk_mem_deferq_stamped *sq, const uk_mem_watermark_rung_ex *rungs,
    size_t nrungs, uint64_t now, uk_mem_ladder_rung_ledger4 *details,
    size_t details_cap, uk_mem_ladder_ledger *ledger,
    uk_mem_promoted_entry *prom, size_t prom_cap,
    size_t *prom_n) { /* phase17 */
    if (!sq || !sq->q.a || !rungs || nrungs == 0 ||
        nrungs > UK_MEM_LADDER_MAX_RUNGS || !details ||
        details_cap < nrungs || !ledger || !prom || !prom_n ||
        prom_cap < nrungs * (sq ? sq->q.n : 0)) /* phase17 */
        return UK_MEM_E_INVAL;
    for (size_t i = 0; i < nrungs; i++) {
        if (rungs[i].low_watermark > rungs[i].high_watermark)
            return UK_MEM_E_INVAL;
        if (i > 0 && (rungs[i].high_watermark >=
                          rungs[i - 1].high_watermark ||
                      rungs[i].low_watermark >
                          rungs[i - 1].low_watermark))
            return UK_MEM_E_INVAL;
    }
    for (uint32_t i = 0; i < sq->q.n; i++)
        if (now < sq->enqueued[i]) return UK_MEM_E_INVAL;
    memset(details, 0, nrungs * sizeof(*details));
    memset(ledger, 0, sizeof(*ledger));
    *prom_n = 0; /* phase17 */
    ledger->used_before = sq->q.a->used;
    ledger->rungs_total = nrungs;
    ledger->deepest_rung = -1;
    int applied = 0;
    for (size_t i = 0; i < nrungs; i++) {
        details[i].used_before = sq->q.a->used;
        details[i].used_after = sq->q.a->used;
        if (sq->q.a->used <= rungs[i].high_watermark) continue;
        uk_mem_handle snap_h[UK_MEM_DEFERQ_MAX];
        uint64_t snap_size[UK_MEM_DEFERQ_MAX];
        uint32_t snap_n = sq->q.n;
        for (uint32_t j = 0; j < snap_n; j++) {
            uk_mem_block *b = uk_mem_live(sq->q.a, sq->q.e[j].h);
            snap_h[j] = sq->q.e[j].h;
            snap_size[j] = b ? b->size : 0;
        }
        uint64_t prom_bytes = uk_mem_ladder_promoted_bytes16(
            sq, now, rungs[i].age_step);
        uk_mem_ladder_promoted_capture17(
            sq, now, rungs[i].age_step, i, prom, prom_n);
        uk_mem_pressure_ledger one;
        int rc = uk_mem_deferq_stamped_pressure_watermark(
            sq, rungs[i].high_watermark, rungs[i].low_watermark, now,
            rungs[i].age_step, &one);
        if (rc != 0) return rc;
        applied = 1;
        details[i].applied = 1;
        details[i].used_after = sq->q.a->used;
        details[i].promoted = one.promoted;
        details[i].promoted_bytes = prom_bytes;
        details[i].deferred_done = one.deferred_done;
        details[i].deferred_bytes =
            uk_mem_ladder_deferred_bytes15(sq, snap_h, snap_size,
                                           snap_n);
        details[i].evicted = one.evicted;
        details[i].evicted_bytes = one.reclaimed_bytes;
        details[i].reclaimed_bytes = one.reclaimed_bytes;
        ledger->rungs_applied++;
        ledger->deepest_rung = (int)i;
        ledger->promoted += one.promoted;
        ledger->deferred_done += one.deferred_done;
        ledger->evicted += one.evicted;
        ledger->reclaimed_bytes += one.reclaimed_bytes;
    }
    if (!applied) {
        uk_mem_handle snap_h[UK_MEM_DEFERQ_MAX];
        uint64_t snap_size[UK_MEM_DEFERQ_MAX];
        uint32_t snap_n = sq->q.n;
        for (uint32_t j = 0; j < snap_n; j++) {
            uk_mem_block *b = uk_mem_live(sq->q.a, sq->q.e[j].h);
            snap_h[j] = sq->q.e[j].h;
            snap_size[j] = b ? b->size : 0;
        }
        uint64_t prom_bytes = uk_mem_ladder_promoted_bytes16(
            sq, now, rungs[0].age_step);
        uk_mem_ladder_promoted_capture17(
            sq, now, rungs[0].age_step, 0, prom, prom_n);
        uk_mem_pressure_ledger one;
        int rc = uk_mem_deferq_stamped_pressure_watermark(
            sq, rungs[0].high_watermark, rungs[0].low_watermark, now,
            rungs[0].age_step, &one);
        if (rc != 0) return rc;
        details[0].due_only = 1;
        details[0].used_after = sq->q.a->used;
        details[0].promoted = one.promoted;
        details[0].promoted_bytes = prom_bytes;
        details[0].deferred_done = one.deferred_done;
        details[0].deferred_bytes =
            uk_mem_ladder_deferred_bytes15(sq, snap_h, snap_size,
                                           snap_n);
        details[0].evicted = one.evicted;
        details[0].evicted_bytes = one.reclaimed_bytes;
        details[0].reclaimed_bytes = one.reclaimed_bytes;
        ledger->promoted += one.promoted;
        ledger->deferred_done += one.deferred_done;
        ledger->evicted += one.evicted;
        ledger->reclaimed_bytes += one.reclaimed_bytes;
    }
    ledger->used_after = sq->q.a->used;
    ledger->pending_after = sq->q.n;
    ledger->reached_lowest =
        ledger->used_after <= rungs[nrungs - 1].low_watermark;
    return 0;
}


/* phase17 use/manage/return: chunked strict freeze for several
 * sources at once. Phase16 bound one transfer to one declared
 * generation; two sources interleaving steps had to carry two
 * states by hand with nothing stopping a generation swap on
 * one of them. The registry keys each in-flight freeze by a
 * caller-declared source id (zero refuses: undeclared identity
 * is not a source) plus its generation: the same source
 * presenting a new generation mid-freeze refuses with
 * UK_MEM_E_CHANGED / first_mismatch=-2 exactly like step4,
 * while a different source may reuse the same generation
 * number in its own slot. A finished or never-started transfer
 * frees its slot; a refused (changed) one keeps it. Registry
 * full refuses UK_MEM_E_NOSPACE with first_mismatch=-3. */
#define UK_MEM_CHUNK_FREEZE_MAX 4 /* phase17 */
typedef struct {
    uint64_t src_id; /* phase17: 0 = slot free */
    int active;
    uk_mem_chunk_transfer_state4 state;
} uk_mem_chunk_freeze_slot;
typedef struct {
    uk_mem_chunk_freeze_slot slots[UK_MEM_CHUNK_FREEZE_MAX];
} uk_mem_chunk_freeze_registry;

static inline size_t uk_mem_chunk_freeze_registry_active(
    uk_mem_chunk_freeze_registry *reg) {
    size_t n = 0;
    if (!reg) return 0;
    for (int i = 0; i < UK_MEM_CHUNK_FREEZE_MAX; i++)
        if (reg->slots[i].active) n++;
    return n;
}

static inline int uk_mem_spcow_big_set_transfer_chunked_step5(
    uk_mem_arena_set *dst_set, uk_mem_spcow_big_set *big,
    uk_mem_spcow_big_set *out, size_t chunk_size, size_t max_chunks,
    uint64_t src_id, uint64_t src_generation,
    uk_mem_chunk_freeze_registry *reg, uk_mem_chunk_ledger *ledger) {
    uk_mem_chunk_ledger local;
    if (!ledger) ledger = &local;
    if (!reg || src_id == 0 || src_generation == 0)
        return UK_MEM_E_INVAL;
    uk_mem_chunk_freeze_slot *slot = NULL;
    for (int i = 0; i < UK_MEM_CHUNK_FREEZE_MAX; i++)
        if (reg->slots[i].active && reg->slots[i].src_id == src_id)
            slot = &reg->slots[i];
    if (!slot) {
        for (int i = 0; i < UK_MEM_CHUNK_FREEZE_MAX; i++)
            if (!reg->slots[i].active) { slot = &reg->slots[i]; break; }
        if (!slot) {
            memset(ledger, 0, sizeof(*ledger));
            ledger->chunk_size = chunk_size;
            ledger->first_mismatch = -3; /* registry full */
            return UK_MEM_E_NOSPACE;
        }
        memset(slot, 0, sizeof(*slot));
        slot->src_id = src_id;
        slot->active = 1;
    }
    int rc = uk_mem_spcow_big_set_transfer_chunked_step4(
        dst_set, big, out, chunk_size, max_chunks, src_generation,
        &slot->state, ledger);
    if (rc == 0 || !slot->state.base.base.started) {
        memset(slot, 0, sizeof(*slot));
    }
    return rc;
}

static inline int uk_mem_spcow_big_set_transfer_chunked_abort5(
    uk_mem_chunk_freeze_registry *reg, uint64_t src_id,
    uk_mem_spcow_big_set *out) {
    if (!reg || src_id == 0 || !out) return UK_MEM_E_INVAL;
    for (int i = 0; i < UK_MEM_CHUNK_FREEZE_MAX; i++) {
        if (!reg->slots[i].active || reg->slots[i].src_id != src_id)
            continue;
        int rc = uk_mem_spcow_big_set_transfer_chunked_abort4(
            out, &reg->slots[i].state);
        if (rc == 0) memset(&reg->slots[i], 0, sizeof(reg->slots[i]));
        return rc;
    }
    return UK_MEM_E_INVAL;
}

/* phase17 calculate/manage: arena-set migrate-split frag plan
 * with a worst-fit arena selection face beside phase16
 * first/best-fit: WORST_FIT picks the placement whose
 * containing gap leaves the largest leftover (ties by lower
 * slot, then lower offset), the classic spread-thin policy, so
 * the three policies can be compared on the same gap/quota
 * model and either placement order before committing. The
 * phase16 ex2 face is unchanged. Mutates nothing. */
#define UK_MEM_SET_PLAN_ARENA_WORST_FIT 2 /* phase17 */

static inline int uk_mem_arena_set_migrate_split_plan_frag_ex3(
    uk_mem_arena_set *dst_set, uk_mem_arena_set *src_set,
    const uk_mem_set_handle *handles, size_t n, int order_mode,
    int arena_mode, uk_mem_set_migrate_plan2 *plan,
    uk_mem_set_placement *placements, size_t placements_cap) {
    if (!dst_set || !src_set || dst_set == src_set ||
        dst_set->n == 0 || !handles || !plan || !placements ||
        placements_cap < n || n == 0 || n > UK_MEM_SET_MIGRATE_MAX ||
        (order_mode != UK_MEM_SET_PLAN_ORDER_HANDLE &&
         order_mode != UK_MEM_SET_PLAN_ORDER_LARGEST_FIRST) ||
        (arena_mode != UK_MEM_SET_PLAN_ARENA_FIRST_FIT &&
         arena_mode != UK_MEM_SET_PLAN_ARENA_BEST_FIT &&
         arena_mode != UK_MEM_SET_PLAN_ARENA_WORST_FIT)) /* phase17 */
        return UK_MEM_E_INVAL;
    for (size_t i = 0; i < n; i++) {
        uk_mem_arena *a = uk_mem_set_arena(src_set, handles[i]);
        if (!a) return UK_MEM_E_INVAL;
        if (!uk_mem_live(a, handles[i].h)) return UK_MEM_E_UAF;
        for (size_t j = 0; j < i; j++)
            if (handles[j].slot == handles[i].slot &&
                handles[j].h.idx == handles[i].h.idx &&
                handles[j].h.gen == handles[i].h.gen)
                return UK_MEM_E_INVAL;
    }
    memset(plan, 0, sizeof(*plan));
    plan->first_fail_quota = -1;
    plan->first_fail_frag = -1;
    plan->fits_quota = 1;
    plan->fits_frag = 1;
    for (size_t i = 0; i < n; i++) {
        placements[i].dst_slot = -1;
        placements[i].dst_off = 0;
    }
    size_t order[UK_MEM_SET_MIGRATE_MAX];
    for (size_t i = 0; i < n; i++) order[i] = i;
    if (order_mode == UK_MEM_SET_PLAN_ORDER_LARGEST_FIRST) {
        for (size_t i = 1; i < n; i++) {
            size_t v = order[i];
            uk_mem_arena *va = uk_mem_set_arena(src_set, handles[v]);
            size_t vs = uk_mem_live(va, handles[v].h)->size;
            size_t j = i;
            while (j > 0) {
                uk_mem_arena *ja =
                    uk_mem_set_arena(src_set, handles[order[j - 1]]);
                if (uk_mem_live(ja, handles[order[j - 1]].h)->size >=
                    vs)
                    break;
                order[j] = order[j - 1];
                j--;
            }
            order[j] = v;
        }
    }
    static size_t sim_off[UK_MEM_ARENA_SET_MAX]
                         [UK_MEM_MAX_BLOCKS + UK_MEM_SET_MIGRATE_MAX];
    static size_t sim_size[UK_MEM_ARENA_SET_MAX]
                          [UK_MEM_MAX_BLOCKS + UK_MEM_SET_MIGRATE_MAX];
    size_t sim_n[UK_MEM_ARENA_SET_MAX];
    uint64_t sim_used[UK_MEM_ARENA_SET_MAX];
    for (uint32_t s = 0; s < dst_set->n; s++) {
        sim_n[s] = 0;
        sim_used[s] = dst_set->arenas[s]->used;
        for (int i = 0; i < UK_MEM_MAX_BLOCKS; i++) {
            uk_mem_block *b = &dst_set->arenas[s]->blocks[i];
            if (!b->live) continue;
            sim_off[s][sim_n[s]] = b->off;
            sim_size[s][sim_n[s]] = b->size;
            sim_n[s]++;
        }
    }
    for (size_t oi = 0; oi < n; oi++) {
        size_t i = order[oi];
        uk_mem_arena *sa = uk_mem_set_arena(src_set, handles[i]);
        uk_mem_block *b = uk_mem_live(sa, handles[i].h);
        if (b->refs > 1) { plan->kept++; continue; }
        plan->movable++;
        plan->bytes += b->size;
        if (!plan->fits_frag) continue;
        size_t align = b->align ? b->align : 16;
        int quota_ok = 0;
        int best_slot = -1;
        size_t best_off = 0;
        uint64_t best_leftover = UINT64_MAX;
        for (uint32_t s = 0; s < dst_set->n; s++) {
            if (sim_used[s] + b->size > dst_set->arenas[s]->quota)
                continue;
            quota_ok = 1;
            for (size_t c = 0; c <= sim_n[s]; c++) {
                size_t start = c == 0 ? 0
                    : sim_off[s][c - 1] + sim_size[s][c - 1];
                uint64_t al;
                if (uk_mem_align_up(start, align, &al) != 0)
                    continue;
                if (al + b->size > dst_set->arenas[s]->capacity ||
                    al + b->size < al)
                    continue;
                int clash = 0;
                size_t gap_end = dst_set->arenas[s]->capacity;
                for (size_t j = 0; j < sim_n[s]; j++) {
                    size_t bs = sim_off[s][j];
                    size_t be = bs + sim_size[s][j];
                    if (al < be && bs < al + b->size) {
                        clash = 1; break;
                    }
                    if (bs >= al + b->size && bs < gap_end)
                        gap_end = bs;
                }
                if (clash) continue;
                uint64_t leftover =
                    (uint64_t)gap_end - (al + b->size);
                if (arena_mode == UK_MEM_SET_PLAN_ARENA_FIRST_FIT) {
                    if (best_slot < 0 || (int)s == best_slot) {
                        if (best_slot < 0 || al < best_off) {
                            best_slot = (int)s;
                            best_off = (size_t)al;
                        }
                    }
                } else if ((arena_mode ==
                                UK_MEM_SET_PLAN_ARENA_WORST_FIT
                                ? (best_slot < 0 ||
                                   leftover > best_leftover)
                                : leftover < best_leftover) || /* phase17 */
                           (leftover == best_leftover &&
                            ((int)s < best_slot ||
                             ((int)s == best_slot &&
                              al < best_off)))) {
                    best_leftover = leftover;
                    best_slot = (int)s;
                    best_off = (size_t)al;
                }
            }
            if (arena_mode == UK_MEM_SET_PLAN_ARENA_FIRST_FIT &&
                best_slot >= 0)
                break;
        }
        if (best_slot >= 0) {
            uint32_t s = (uint32_t)best_slot;
            sim_off[s][sim_n[s]] = best_off;
            sim_size[s][sim_n[s]] = b->size;
            sim_n[s]++;
            sim_used[s] += b->size;
            placements[i].dst_slot = best_slot;
            placements[i].dst_off = best_off;
        } else {
            plan->fits_frag = 0;
            plan->first_fail_frag = (int)i;
            if (!quota_ok) {
                plan->fits_quota = 0;
                plan->first_fail_quota = (int)i;
            }
        }
    }
    return 0;
}

/* ---- phase18: split hole list with arena-backend comparison /
 * ladder deferred per-entry detail / chunked freeze registry
 * occupancy and generation history / set frag plan next-fit ---- */

/* phase18 use/manage/return: split ordered execution (phase17
 * ex4) plus the destination hole list itself, before and after,
 * sorted by offset: buddy holes are the free-whole tree nodes
 * with their true offsets, arena holes are the gaps between
 * live intervals, so the two backends can be compared hole by
 * hole and a rollback proves list-level restoration, not just
 * equal totals. Both list capacities are validated before any
 * mutation: before_cap must hold the current hole count and
 * after_cap that count plus the worst split fan-out of every
 * entry that could land (16 per entry bounds buddy levels), so
 * a short list refuses whole instead of truncating. */
typedef struct {
    uint64_t off, size; /* phase18 */
} uk_mem_hole_entry;

static inline size_t uk_mem_pool_hole_list18(uk_mem_pool *p,
                                             uk_mem_hole_entry *list,
                                             size_t cap) {
    size_t n = 0;
    if (p->backend == UK_MEM_POOL_BUDDY) {
        uint32_t stack[UK_MEM_BUDDY_MAX_NODES];
        size_t sp = 0;
        stack[sp++] = 1;
        while (sp > 0) {
            uint32_t node = stack[--sp];
            uint32_t level = uk_mem_buddy_level_of(node);
            uint64_t size = (uint64_t)p->buddy.capacity >> level;
            if (p->buddy.state[node] == 0) {
                if (n < cap) {
                    list[n].off = (uint64_t)(node - (1u << level)) *
                                  size;
                    list[n].size = size;
                }
                n++;
            } else if (p->buddy.state[node] == 1 &&
                       level < p->buddy.levels) {
                stack[sp++] = node * 2;
                stack[sp++] = node * 2 + 1;
            }
        }
    } else {
        size_t offs[UK_MEM_MAX_BLOCKS], sizes[UK_MEM_MAX_BLOCKS];
        size_t m = 0;
        for (int i = 0; i < UK_MEM_MAX_BLOCKS; i++) {
            if (!p->arena.blocks[i].live) continue;
            offs[m] = p->arena.blocks[i].off;
            sizes[m] = p->arena.blocks[i].size;
            m++;
        }
        for (size_t i = 1; i < m; i++) {
            size_t vo = offs[i], vs = sizes[i], j = i;
            while (j > 0 && offs[j - 1] > vo) {
                offs[j] = offs[j - 1]; sizes[j] = sizes[j - 1]; j--;
            }
            offs[j] = vo; sizes[j] = vs;
        }
        size_t cursor = 0;
        for (size_t i = 0; i <= m; i++) {
            size_t end = i < m ? offs[i] : p->arena.capacity;
            if (end > cursor) {
                if (n < cap) {
                    list[n].off = cursor;
                    list[n].size = (uint64_t)(end - cursor);
                }
                n++;
            }
            if (i < m && offs[i] + sizes[i] > cursor)
                cursor = offs[i] + sizes[i];
        }
    }
    size_t filled = n < cap ? n : cap;
    for (size_t i = 1; i < filled; i++) {
        uk_mem_hole_entry v = list[i];
        size_t j = i;
        while (j > 0 && list[j - 1].off > v.off) {
            list[j] = list[j - 1]; j--;
        }
        list[j] = v;
    }
    return n;
}

static inline int uk_mem_pool_migrate_split_ordered_ex5(
    uk_mem_pool *dst, uk_mem_pool *src, int order_mode,
    uk_mem_split_exec_ledger *ledger,
    uk_mem_split_entry_detail2 *details, size_t details_cap,
    size_t *details_n, uk_mem_split_hole_ledger *holes,
    uk_mem_hole_entry *before, size_t before_cap, size_t *before_n,
    uk_mem_hole_entry *after, size_t after_cap, size_t *after_n) {
    if (!dst || !src || !ledger || !details || !details_n || !holes ||
        !before || !before_n || !after || !after_n)
        return UK_MEM_E_INVAL;
    size_t bn = uk_mem_pool_hole_list18(dst, before, before_cap);
    size_t movable = 0;
    for (int i = 0; i < UK_MEM_POOL_MAX_ENTRIES; i++)
        if (src->entries[i].live && src->entries[i].refs <= 1)
            movable++;
    if (bn > before_cap ||
        after_cap < bn + movable * 16) /* phase18 */
        return UK_MEM_E_INVAL;
    *before_n = bn;
    int rc = uk_mem_pool_migrate_split_ordered_ex4(
        dst, src, order_mode, ledger, details, details_cap, details_n,
        holes);
    *after_n = uk_mem_pool_hole_list18(dst, after, after_cap);
    return rc;
}

/* phase18 return/manage: ladder detail (phase17 ex5) plus the
 * deferred per-entry detail: one row per queue entry that
 * completes and leaves the queue during a rung, naming the
 * rung, handle, class before the rung, payload size and waited
 * time, captured by diffing the pre-rung snapshot against the
 * queue afterwards with the same rule deferred_bytes uses (a
 * queued block evicted while still queued stays queued and is
 * not credited here), so the rows sum to deferred_bytes rung
 * by rung. def_cap must cover the whole initial queue (no new
 * entries join mid-ladder, each completes at most once) and
 * prom_cap the phase17 worst case; both checked before any
 * mutation. */
typedef struct {
    size_t rung; /* phase18 */
    uk_mem_handle h;
    int cls_before;
    uint64_t size, waited;
} uk_mem_deferred_entry;

static inline void uk_mem_ladder_deferred_capture18(
    uk_mem_deferq_stamped *sq, const uk_mem_handle *snap_h,
    const uint64_t *snap_size, const int *snap_cls,
    const uint64_t *snap_enq, uint32_t snap_n, uint64_t now,
    size_t rung, uk_mem_deferred_entry *def, size_t *def_n) {
    for (uint32_t i = 0; i < snap_n; i++) {
        if (snap_size[i] == 0) continue;
        int still_queued = 0;
        for (uint32_t j = 0; j < sq->q.n; j++)
            if (sq->q.e[j].h.idx == snap_h[i].idx &&
                sq->q.e[j].h.gen == snap_h[i].gen)
                still_queued = 1;
        if (still_queued || uk_mem_live(sq->q.a, snap_h[i]))
            continue;
        def[*def_n].rung = rung;
        def[*def_n].h = snap_h[i];
        def[*def_n].cls_before = snap_cls[i];
        def[*def_n].size = snap_size[i];
        def[*def_n].waited = now - snap_enq[i];
        (*def_n)++;
    }
}

static inline int uk_mem_deferq_stamped_pressure_ladder_ex6(
    uk_mem_deferq_stamped *sq, const uk_mem_watermark_rung_ex *rungs,
    size_t nrungs, uint64_t now, uk_mem_ladder_rung_ledger4 *details,
    size_t details_cap, uk_mem_ladder_ledger *ledger,
    uk_mem_promoted_entry *prom, size_t prom_cap, size_t *prom_n,
    uk_mem_deferred_entry *def, size_t def_cap,
    size_t *def_n) { /* phase18 */
    if (!sq || !sq->q.a || !rungs || nrungs == 0 ||
        nrungs > UK_MEM_LADDER_MAX_RUNGS || !details ||
        details_cap < nrungs || !ledger || !prom || !prom_n ||
        prom_cap < nrungs * (sq ? sq->q.n : 0) ||
        !def || !def_n || def_cap < (sq ? sq->q.n : 0))
        return UK_MEM_E_INVAL;
    for (size_t i = 0; i < nrungs; i++) {
        if (rungs[i].low_watermark > rungs[i].high_watermark)
            return UK_MEM_E_INVAL;
        if (i > 0 && (rungs[i].high_watermark >=
                          rungs[i - 1].high_watermark ||
                      rungs[i].low_watermark >
                          rungs[i - 1].low_watermark))
            return UK_MEM_E_INVAL;
    }
    for (uint32_t i = 0; i < sq->q.n; i++)
        if (now < sq->enqueued[i]) return UK_MEM_E_INVAL;
    memset(details, 0, nrungs * sizeof(*details));
    memset(ledger, 0, sizeof(*ledger));
    *prom_n = 0;
    *def_n = 0; /* phase18 */
    ledger->used_before = sq->q.a->used;
    ledger->rungs_total = nrungs;
    ledger->deepest_rung = -1;
    int applied = 0;
    for (size_t i = 0; i <= nrungs; i++) {
        size_t rung = i < nrungs ? i : 0;
        int due_only = i == nrungs;
        if (due_only && applied) break;
        if (!due_only) {
            details[i].used_before = sq->q.a->used;
            details[i].used_after = sq->q.a->used;
            if (sq->q.a->used <= rungs[i].high_watermark) continue;
        }
        uk_mem_handle snap_h[UK_MEM_DEFERQ_MAX];
        uint64_t snap_size[UK_MEM_DEFERQ_MAX];
        int snap_cls[UK_MEM_DEFERQ_MAX];
        uint64_t snap_enq[UK_MEM_DEFERQ_MAX];
        uint32_t snap_n = sq->q.n;
        for (uint32_t j = 0; j < snap_n; j++) {
            uk_mem_block *b = uk_mem_live(sq->q.a, sq->q.e[j].h);
            snap_h[j] = sq->q.e[j].h;
            snap_size[j] = b ? b->size : 0;
            snap_cls[j] = sq->q.e[j].cls;
            snap_enq[j] = sq->enqueued[j];
        }
        uint64_t prom_bytes = uk_mem_ladder_promoted_bytes16(
            sq, now, rungs[rung].age_step);
        uk_mem_ladder_promoted_capture17(
            sq, now, rungs[rung].age_step, rung, prom, prom_n);
        uk_mem_pressure_ledger one;
        int rc = uk_mem_deferq_stamped_pressure_watermark(
            sq, rungs[rung].high_watermark,
            rungs[rung].low_watermark, now, rungs[rung].age_step,
            &one);
        if (rc != 0) return rc;
        uk_mem_ladder_deferred_capture18(
            sq, snap_h, snap_size, snap_cls, snap_enq, snap_n, now,
            rung, def, def_n);
        if (!due_only) applied = 1;
        details[rung].applied = due_only ? 0 : 1;
        details[rung].due_only = due_only ? 1 : 0;
        details[rung].used_after = sq->q.a->used;
        details[rung].promoted = one.promoted;
        details[rung].promoted_bytes = prom_bytes;
        details[rung].deferred_done = one.deferred_done;
        details[rung].deferred_bytes =
            uk_mem_ladder_deferred_bytes15(sq, snap_h, snap_size,
                                           snap_n);
        details[rung].evicted = one.evicted;
        details[rung].evicted_bytes = one.reclaimed_bytes;
        details[rung].reclaimed_bytes = one.reclaimed_bytes;
        if (!due_only) {
            ledger->rungs_applied++;
            ledger->deepest_rung = (int)i;
        }
        ledger->promoted += one.promoted;
        ledger->deferred_done += one.deferred_done;
        ledger->evicted += one.evicted;
        ledger->reclaimed_bytes += one.reclaimed_bytes;
    }
    ledger->used_after = sq->q.a->used;
    ledger->pending_after = sq->q.n;
    ledger->reached_lowest =
        ledger->used_after <= rungs[nrungs - 1].low_watermark;
    return 0;
}

/* phase18 use/manage/return: chunked freeze registry occupancy
 * and generation history. Phase17 keyed concurrent freezes by
 * source id plus generation but the registry could only answer
 * how many slots were active; occupancy now lists each active
 * slot (slot index, source id, generation, chunks done/total,
 * bytes done) in slot order, refusing whole when the list is
 * short. The history ledger wraps step5/abort5 and records
 * every lifecycle transition as an event (start, complete,
 * abort, generation refusal, checksum refusal, registry-full
 * refusal) with the presented source id and generation, in a
 * 16-event ring with per-kind counters that keep counting past
 * the ring and a dropped count for overwritten events, so a
 * generation swap attempt stays on the record after the slot
 * frees. Caller-declared identity is recorded, never verified. */
typedef struct {
    size_t slot; /* phase18 */
    uint64_t src_id, generation;
    size_t chunks_done, chunks_total;
    uint64_t bytes_done;
} uk_mem_chunk_freeze_occupancy;

static inline int uk_mem_chunk_freeze_registry_occupancy(
    uk_mem_chunk_freeze_registry *reg,
    uk_mem_chunk_freeze_occupancy *occ, size_t occ_cap,
    size_t *occ_n) {
    if (!reg || !occ || !occ_n) return UK_MEM_E_INVAL;
    if (occ_cap < uk_mem_chunk_freeze_registry_active(reg))
        return UK_MEM_E_INVAL;
    *occ_n = 0;
    for (int i = 0; i < UK_MEM_CHUNK_FREEZE_MAX; i++) {
        if (!reg->slots[i].active) continue;
        occ[*occ_n].slot = (size_t)i;
        occ[*occ_n].src_id = reg->slots[i].src_id;
        occ[*occ_n].generation =
            reg->slots[i].state.src_generation;
        occ[*occ_n].chunks_done =
            reg->slots[i].state.base.base.chunks_done;
        occ[*occ_n].chunks_total =
            reg->slots[i].state.base.base.chunks_total;
        occ[*occ_n].bytes_done =
            reg->slots[i].state.base.base.bytes_done;
        (*occ_n)++;
    }
    return 0;
}

#define UK_MEM_FREEZE_HIST_MAX 16 /* phase18 */
#define UK_MEM_FREEZE_HIST_START 1
#define UK_MEM_FREEZE_HIST_COMPLETE 2
#define UK_MEM_FREEZE_HIST_ABORT 3
#define UK_MEM_FREEZE_HIST_REFUSED_GEN 4
#define UK_MEM_FREEZE_HIST_REFUSED_CHANGED 5
#define UK_MEM_FREEZE_HIST_REFUSED_FULL 6
typedef struct {
    uint64_t seq; /* phase18 */
    int kind;
    uint64_t src_id, generation;
} uk_mem_freeze_hist_event;
typedef struct {
    uk_mem_freeze_hist_event events[UK_MEM_FREEZE_HIST_MAX];
    size_t events_n; /* retained, <= UK_MEM_FREEZE_HIST_MAX */
    uint64_t next_seq;
    uint64_t started, completed, aborted;
    uint64_t refused_gen, refused_changed, refused_full;
    uint64_t dropped; /* overwritten ring events */
} uk_mem_chunk_freeze_history;

static inline void uk_mem_chunk_freeze_history_init(
    uk_mem_chunk_freeze_history *hist) {
    if (hist) memset(hist, 0, sizeof(*hist));
}

static inline void uk_mem_freeze_hist_record18(
    uk_mem_chunk_freeze_history *hist, int kind, uint64_t src_id,
    uint64_t generation) {
    if (hist->events_n == UK_MEM_FREEZE_HIST_MAX) {
        memmove(&hist->events[0], &hist->events[1],
                (UK_MEM_FREEZE_HIST_MAX - 1) *
                    sizeof(hist->events[0]));
        hist->events_n--;
        hist->dropped++;
    }
    uk_mem_freeze_hist_event *e = &hist->events[hist->events_n++];
    e->seq = hist->next_seq++;
    e->kind = kind;
    e->src_id = src_id;
    e->generation = generation;
    if (kind == UK_MEM_FREEZE_HIST_START) hist->started++;
    else if (kind == UK_MEM_FREEZE_HIST_COMPLETE) hist->completed++;
    else if (kind == UK_MEM_FREEZE_HIST_ABORT) hist->aborted++;
    else if (kind == UK_MEM_FREEZE_HIST_REFUSED_GEN)
        hist->refused_gen++;
    else if (kind == UK_MEM_FREEZE_HIST_REFUSED_CHANGED)
        hist->refused_changed++;
    else if (kind == UK_MEM_FREEZE_HIST_REFUSED_FULL)
        hist->refused_full++;
}

static inline int uk_mem_spcow_big_set_transfer_chunked_step6(
    uk_mem_arena_set *dst_set, uk_mem_spcow_big_set *big,
    uk_mem_spcow_big_set *out, size_t chunk_size, size_t max_chunks,
    uint64_t src_id, uint64_t src_generation,
    uk_mem_chunk_freeze_registry *reg,
    uk_mem_chunk_freeze_history *hist,
    uk_mem_chunk_ledger *ledger) {
    if (!hist) return UK_MEM_E_INVAL;
    int was_active = 0;
    if (reg)
        for (int i = 0; i < UK_MEM_CHUNK_FREEZE_MAX; i++)
            if (reg->slots[i].active &&
                reg->slots[i].src_id == src_id)
                was_active = 1;
    uk_mem_chunk_ledger local;
    if (!ledger) ledger = &local;
    int rc = uk_mem_spcow_big_set_transfer_chunked_step5(
        dst_set, big, out, chunk_size, max_chunks, src_id,
        src_generation, reg, ledger);
    if (rc == UK_MEM_E_AGAIN && !was_active)
        uk_mem_freeze_hist_record18(hist, UK_MEM_FREEZE_HIST_START,
                                    src_id, src_generation);
    else if (rc == 0) {
        if (!was_active)
            uk_mem_freeze_hist_record18(hist,
                                        UK_MEM_FREEZE_HIST_START,
                                        src_id, src_generation);
        uk_mem_freeze_hist_record18(hist,
                                    UK_MEM_FREEZE_HIST_COMPLETE,
                                    src_id, src_generation);
    }
    else if (rc == UK_MEM_E_CHANGED &&
             ledger->first_mismatch == -2)
        uk_mem_freeze_hist_record18(
            hist, UK_MEM_FREEZE_HIST_REFUSED_GEN, src_id,
            src_generation);
    else if (rc == UK_MEM_E_CHANGED)
        uk_mem_freeze_hist_record18(
            hist, UK_MEM_FREEZE_HIST_REFUSED_CHANGED, src_id,
            src_generation);
    else if (rc == UK_MEM_E_NOSPACE &&
             ledger->first_mismatch == -3)
        uk_mem_freeze_hist_record18(
            hist, UK_MEM_FREEZE_HIST_REFUSED_FULL, src_id,
            src_generation);
    return rc;
}

static inline int uk_mem_spcow_big_set_transfer_chunked_abort6(
    uk_mem_chunk_freeze_registry *reg,
    uk_mem_chunk_freeze_history *hist, uint64_t src_id,
    uk_mem_spcow_big_set *out) {
    if (!hist) return UK_MEM_E_INVAL;
    uint64_t generation = 0;
    if (reg)
        for (int i = 0; i < UK_MEM_CHUNK_FREEZE_MAX; i++)
            if (reg->slots[i].active &&
                reg->slots[i].src_id == src_id)
                generation = reg->slots[i].state.src_generation;
    int rc = uk_mem_spcow_big_set_transfer_chunked_abort5(
        reg, src_id, out);
    if (rc == 0)
        uk_mem_freeze_hist_record18(hist, UK_MEM_FREEZE_HIST_ABORT,
                                    src_id, generation);
    return rc;
}

/* phase18 calculate/manage: arena-set migrate-split frag plan
 * with a next-fit arena selection face beside phase16/17
 * first/best/worst-fit: NEXT_FIT resumes the slot scan at the
 * arena where the previous entry landed (wrapping once) and
 * takes the first fitting gap there, the classic cursor policy
 * that spreads forward instead of rescanning from slot zero,
 * so all four policies compare on the same gap/quota model and
 * either placement order before committing. The phase17 ex3
 * face is unchanged. Mutates nothing. */
#define UK_MEM_SET_PLAN_ARENA_NEXT_FIT 3 /* phase18 */

static inline int uk_mem_arena_set_migrate_split_plan_frag_ex4(
    uk_mem_arena_set *dst_set, uk_mem_arena_set *src_set,
    const uk_mem_set_handle *handles, size_t n, int order_mode,
    int arena_mode, uk_mem_set_migrate_plan2 *plan,
    uk_mem_set_placement *placements, size_t placements_cap) {
    if (!dst_set || !src_set || dst_set == src_set ||
        dst_set->n == 0 || !handles || !plan || !placements ||
        placements_cap < n || n == 0 || n > UK_MEM_SET_MIGRATE_MAX ||
        (order_mode != UK_MEM_SET_PLAN_ORDER_HANDLE &&
         order_mode != UK_MEM_SET_PLAN_ORDER_LARGEST_FIRST) ||
        (arena_mode != UK_MEM_SET_PLAN_ARENA_FIRST_FIT &&
         arena_mode != UK_MEM_SET_PLAN_ARENA_BEST_FIT &&
         arena_mode != UK_MEM_SET_PLAN_ARENA_WORST_FIT &&
         arena_mode != UK_MEM_SET_PLAN_ARENA_NEXT_FIT)) /* phase18 */
        return UK_MEM_E_INVAL;
    for (size_t i = 0; i < n; i++) {
        uk_mem_arena *a = uk_mem_set_arena(src_set, handles[i]);
        if (!a) return UK_MEM_E_INVAL;
        if (!uk_mem_live(a, handles[i].h)) return UK_MEM_E_UAF;
        for (size_t j = 0; j < i; j++)
            if (handles[j].slot == handles[i].slot &&
                handles[j].h.idx == handles[i].h.idx &&
                handles[j].h.gen == handles[i].h.gen)
                return UK_MEM_E_INVAL;
    }
    memset(plan, 0, sizeof(*plan));
    plan->first_fail_quota = -1;
    plan->first_fail_frag = -1;
    plan->fits_quota = 1;
    plan->fits_frag = 1;
    for (size_t i = 0; i < n; i++) {
        placements[i].dst_slot = -1;
        placements[i].dst_off = 0;
    }
    size_t order[UK_MEM_SET_MIGRATE_MAX];
    for (size_t i = 0; i < n; i++) order[i] = i;
    if (order_mode == UK_MEM_SET_PLAN_ORDER_LARGEST_FIRST) {
        for (size_t i = 1; i < n; i++) {
            size_t v = order[i];
            uk_mem_arena *va = uk_mem_set_arena(src_set, handles[v]);
            size_t vs = uk_mem_live(va, handles[v].h)->size;
            size_t j = i;
            while (j > 0) {
                uk_mem_arena *ja =
                    uk_mem_set_arena(src_set, handles[order[j - 1]]);
                if (uk_mem_live(ja, handles[order[j - 1]].h)->size >=
                    vs)
                    break;
                order[j] = order[j - 1];
                j--;
            }
            order[j] = v;
        }
    }
    static size_t sim_off[UK_MEM_ARENA_SET_MAX]
                         [UK_MEM_MAX_BLOCKS + UK_MEM_SET_MIGRATE_MAX];
    static size_t sim_size[UK_MEM_ARENA_SET_MAX]
                          [UK_MEM_MAX_BLOCKS + UK_MEM_SET_MIGRATE_MAX];
    size_t sim_n[UK_MEM_ARENA_SET_MAX];
    uint64_t sim_used[UK_MEM_ARENA_SET_MAX];
    for (uint32_t s = 0; s < dst_set->n; s++) {
        sim_n[s] = 0;
        sim_used[s] = dst_set->arenas[s]->used;
        for (int i = 0; i < UK_MEM_MAX_BLOCKS; i++) {
            uk_mem_block *b = &dst_set->arenas[s]->blocks[i];
            if (!b->live) continue;
            sim_off[s][sim_n[s]] = b->off;
            sim_size[s][sim_n[s]] = b->size;
            sim_n[s]++;
        }
    }
    uint32_t cursor_slot = 0; /* phase18: next-fit resume point */
    for (size_t oi = 0; oi < n; oi++) {
        size_t i = order[oi];
        uk_mem_arena *sa = uk_mem_set_arena(src_set, handles[i]);
        uk_mem_block *b = uk_mem_live(sa, handles[i].h);
        if (b->refs > 1) { plan->kept++; continue; }
        plan->movable++;
        plan->bytes += b->size;
        if (!plan->fits_frag) continue;
        size_t align = b->align ? b->align : 16;
        int quota_ok = 0;
        int best_slot = -1;
        size_t best_off = 0;
        uint64_t best_leftover = UINT64_MAX;
        for (uint32_t si = 0; si < dst_set->n; si++) {
            uint32_t s = arena_mode == UK_MEM_SET_PLAN_ARENA_NEXT_FIT
                ? (cursor_slot + si) % dst_set->n : si; /* phase18 */
            if (sim_used[s] + b->size > dst_set->arenas[s]->quota)
                continue;
            quota_ok = 1;
            for (size_t c = 0; c <= sim_n[s]; c++) {
                size_t start = c == 0 ? 0
                    : sim_off[s][c - 1] + sim_size[s][c - 1];
                uint64_t al;
                if (uk_mem_align_up(start, align, &al) != 0)
                    continue;
                if (al + b->size > dst_set->arenas[s]->capacity ||
                    al + b->size < al)
                    continue;
                int clash = 0;
                size_t gap_end = dst_set->arenas[s]->capacity;
                for (size_t j = 0; j < sim_n[s]; j++) {
                    size_t bs = sim_off[s][j];
                    size_t be = bs + sim_size[s][j];
                    if (al < be && bs < al + b->size) {
                        clash = 1; break;
                    }
                    if (bs >= al + b->size && bs < gap_end)
                        gap_end = bs;
                }
                if (clash) continue;
                uint64_t leftover =
                    (uint64_t)gap_end - (al + b->size);
                if (arena_mode == UK_MEM_SET_PLAN_ARENA_FIRST_FIT ||
                    arena_mode == UK_MEM_SET_PLAN_ARENA_NEXT_FIT) {
                    if (best_slot < 0 || (int)s == best_slot) {
                        if (best_slot < 0 || al < best_off) {
                            best_slot = (int)s;
                            best_off = (size_t)al;
                        }
                    }
                } else if ((arena_mode ==
                                UK_MEM_SET_PLAN_ARENA_WORST_FIT
                                ? (best_slot < 0 ||
                                   leftover > best_leftover)
                                : leftover < best_leftover) || /* phase17 */
                           (leftover == best_leftover &&
                            ((int)s < best_slot ||
                             ((int)s == best_slot &&
                              al < best_off)))) {
                    best_leftover = leftover;
                    best_slot = (int)s;
                    best_off = (size_t)al;
                }
            }
            if ((arena_mode == UK_MEM_SET_PLAN_ARENA_FIRST_FIT ||
                 arena_mode == UK_MEM_SET_PLAN_ARENA_NEXT_FIT) &&
                best_slot >= 0)
                break; /* phase18 */
        }
        if (best_slot >= 0) {
            uint32_t s = (uint32_t)best_slot;
            sim_off[s][sim_n[s]] = best_off;
            sim_size[s][sim_n[s]] = b->size;
            sim_n[s]++;
            sim_used[s] += b->size;
            placements[i].dst_slot = best_slot;
            placements[i].dst_off = best_off;
            cursor_slot = s; /* phase18: resume where we placed */
        } else {
            plan->fits_frag = 0;
            plan->first_fail_frag = (int)i;
            if (!quota_ok) {
                plan->fits_quota = 0;
                plan->first_fail_quota = (int)i;
            }
        }
    }
    return 0;
}

/* ---- phase19: split hole merge-potential ledger / ladder
 * evicted per-entry detail / chunked freeze per-source
 * generation lineage / set frag plan round-robin ---- */

/* phase19 use/manage/return: split ordered execution (phase18
 * ex5) plus the hole merge-potential ledger: adjacent holes in
 * the before/after lists form contiguous runs the backend
 * cannot necessarily serve whole (buddy free-whole nodes of
 * different levels side by side), so the ledger counts runs,
 * adjacent pairs, mergeable bytes (the smaller side of each
 * adjacent pair, the bytes a merge would newly expose beyond
 * the larger hole) and the largest contiguous run, before and
 * after. Arena holes are gaps by construction and never
 * adjacent, so the arena face reads zero mergeable as the
 * backend contrast. Capacities are validated exactly as ex5
 * before any mutation, so a short list refuses whole and the
 * merge ledger is never computed from a truncated list. */
typedef struct {
    size_t runs_before, runs_after; /* phase19 */
    size_t pairs_before, pairs_after;
    uint64_t mergeable_before, mergeable_after;
    uint64_t largest_run_before, largest_run_after;
} uk_mem_hole_merge_ledger;

static inline void uk_mem_hole_merge_scan19(
    const uk_mem_hole_entry *list, size_t n, size_t *runs,
    size_t *pairs, uint64_t *mergeable, uint64_t *largest_run) {
    *runs = 0; *pairs = 0; *mergeable = 0; *largest_run = 0;
    uint64_t run = 0;
    for (size_t i = 0; i < n; i++) {
        if (i > 0 && list[i - 1].off + list[i - 1].size == list[i].off) {
            (*pairs)++;
            *mergeable += list[i - 1].size < list[i].size
                ? list[i - 1].size : list[i].size;
            run += list[i].size;
        } else {
            (*runs)++;
            run = list[i].size;
        }
        if (run > *largest_run) *largest_run = run;
    }
}

static inline int uk_mem_pool_migrate_split_ordered_ex6(
    uk_mem_pool *dst, uk_mem_pool *src, int order_mode,
    uk_mem_split_exec_ledger *ledger,
    uk_mem_split_entry_detail2 *details, size_t details_cap,
    size_t *details_n, uk_mem_split_hole_ledger *holes,
    uk_mem_hole_entry *before, size_t before_cap, size_t *before_n,
    uk_mem_hole_entry *after, size_t after_cap, size_t *after_n,
    uk_mem_hole_merge_ledger *merge) {
    if (!dst || !src || !merge) return UK_MEM_E_INVAL;
    memset(merge, 0, sizeof(*merge));
    int rc = uk_mem_pool_migrate_split_ordered_ex5(
        dst, src, order_mode, ledger, details, details_cap, details_n,
        holes, before, before_cap, before_n, after, after_cap,
        after_n);
    if (!before || !before_n || !after || !after_n)
        return rc;
    if (*before_n <= before_cap)
        uk_mem_hole_merge_scan19(before, *before_n,
            &merge->runs_before, &merge->pairs_before,
            &merge->mergeable_before, &merge->largest_run_before);
    if (*after_n <= after_cap)
        uk_mem_hole_merge_scan19(after, *after_n,
            &merge->runs_after, &merge->pairs_after,
            &merge->mergeable_after, &merge->largest_run_after);
    return rc;
}

/* phase19 return/manage: ladder detail (phase18 ex6) plus the
 * evicted per-entry detail: one row per evictable non-pinned
 * block that dies during a rung without completing through
 * the deferred queue (a queued block evicted while still
 * queued is a row with queued=1; a queued block that leaves
 * the queue and dies is the deferred face, not this one), so
 * the rows sum to evicted_bytes rung by rung beside the
 * deferred and promoted rows. ev_cap must cover every live
 * evictable block before the ladder starts; checked before
 * any mutation. */
typedef struct {
    size_t rung; /* phase19 */
    uk_mem_handle h;
    uint64_t size;
    int queued;
} uk_mem_evicted_entry;

static inline int uk_mem_deferq_stamped_pressure_ladder_ex7(
    uk_mem_deferq_stamped *sq, const uk_mem_watermark_rung_ex *rungs,
    size_t nrungs, uint64_t now, uk_mem_ladder_rung_ledger4 *details,
    size_t details_cap, uk_mem_ladder_ledger *ledger,
    uk_mem_promoted_entry *prom, size_t prom_cap, size_t *prom_n,
    uk_mem_deferred_entry *def, size_t def_cap,
    size_t *def_n, uk_mem_evicted_entry *ev, size_t ev_cap,
    size_t *ev_n) { /* phase19 */
    if (!sq || !sq->q.a || !rungs || nrungs == 0 ||
        nrungs > UK_MEM_LADDER_MAX_RUNGS || !details ||
        details_cap < nrungs || !ledger || !prom || !prom_n ||
        prom_cap < nrungs * (sq ? sq->q.n : 0) ||
        !def || !def_n || def_cap < (sq ? sq->q.n : 0) ||
        !ev || !ev_n)
        return UK_MEM_E_INVAL;
    for (size_t i = 0; i < nrungs; i++) {
        if (rungs[i].low_watermark > rungs[i].high_watermark)
            return UK_MEM_E_INVAL;
        if (i > 0 && (rungs[i].high_watermark >=
                          rungs[i - 1].high_watermark ||
                      rungs[i].low_watermark >
                          rungs[i - 1].low_watermark))
            return UK_MEM_E_INVAL;
    }
    for (uint32_t i = 0; i < sq->q.n; i++)
        if (now < sq->enqueued[i]) return UK_MEM_E_INVAL;
    { /* phase19: ev_cap must cover every evictable block */
        size_t evictable = 0;
        for (int i = 0; i < UK_MEM_MAX_BLOCKS; i++) {
            uk_mem_block *blk = &sq->q.a->blocks[i];
            if (blk->live && (blk->flags & UK_MEM_F_EVICTABLE) &&
                !(blk->flags & UK_MEM_F_PINNED))
                evictable++;
        }
        if (ev_cap < evictable) return UK_MEM_E_INVAL;
    }
    memset(details, 0, nrungs * sizeof(*details));
    memset(ledger, 0, sizeof(*ledger));
    *prom_n = 0;
    *def_n = 0;
    *ev_n = 0; /* phase19 */
    ledger->used_before = sq->q.a->used;
    ledger->rungs_total = nrungs;
    ledger->deepest_rung = -1;
    int applied = 0;
    for (size_t i = 0; i <= nrungs; i++) {
        size_t rung = i < nrungs ? i : 0;
        int due_only = i == nrungs;
        if (due_only && applied) break;
        if (!due_only) {
            details[i].used_before = sq->q.a->used;
            details[i].used_after = sq->q.a->used;
            if (sq->q.a->used <= rungs[i].high_watermark) continue;
        }
        uk_mem_handle snap_h[UK_MEM_DEFERQ_MAX];
        uint64_t snap_size[UK_MEM_DEFERQ_MAX];
        int snap_cls[UK_MEM_DEFERQ_MAX];
        uint64_t snap_enq[UK_MEM_DEFERQ_MAX];
        uint32_t snap_n = sq->q.n;
        for (uint32_t j = 0; j < snap_n; j++) {
            uk_mem_block *b = uk_mem_live(sq->q.a, sq->q.e[j].h);
            snap_h[j] = sq->q.e[j].h;
            snap_size[j] = b ? b->size : 0;
            snap_cls[j] = sq->q.e[j].cls;
            snap_enq[j] = sq->enqueued[j];
        }
        uk_mem_handle ev_h[UK_MEM_MAX_BLOCKS]; /* phase19 */
        uint64_t ev_size[UK_MEM_MAX_BLOCKS];
        int ev_queued[UK_MEM_MAX_BLOCKS];
        size_t ev_snap_n = 0;
        for (int j = 0; j < UK_MEM_MAX_BLOCKS; j++) {
            uk_mem_block *blk = &sq->q.a->blocks[j];
            if (!blk->live || !(blk->flags & UK_MEM_F_EVICTABLE) ||
                (blk->flags & UK_MEM_F_PINNED))
                continue;
            ev_h[ev_snap_n].idx = (uint32_t)j;
            ev_h[ev_snap_n].gen = blk->gen;
            ev_size[ev_snap_n] = blk->size;
            ev_queued[ev_snap_n] = 0;
            for (uint32_t k = 0; k < snap_n; k++)
                if (snap_h[k].idx == (uint32_t)j &&
                    snap_h[k].gen == blk->gen)
                    ev_queued[ev_snap_n] = 1;
            ev_snap_n++;
        }
        uint64_t prom_bytes = uk_mem_ladder_promoted_bytes16(
            sq, now, rungs[rung].age_step);
        uk_mem_ladder_promoted_capture17(
            sq, now, rungs[rung].age_step, rung, prom, prom_n);
        uk_mem_pressure_ledger one;
        int rc = uk_mem_deferq_stamped_pressure_watermark(
            sq, rungs[rung].high_watermark,
            rungs[rung].low_watermark, now, rungs[rung].age_step,
            &one);
        if (rc != 0) return rc;
        uk_mem_ladder_deferred_capture18(
            sq, snap_h, snap_size, snap_cls, snap_enq, snap_n, now,
            rung, def, def_n);
        for (size_t j = 0; j < ev_snap_n; j++) { /* phase19 */
            if (uk_mem_live(sq->q.a, ev_h[j])) continue;
            int still_queued = 0;
            for (uint32_t k = 0; k < sq->q.n; k++)
                if (sq->q.e[k].h.idx == ev_h[j].idx &&
                    sq->q.e[k].h.gen == ev_h[j].gen)
                    still_queued = 1;
            if (ev_queued[j] && !still_queued)
                continue; /* deferred completion, not eviction */
            ev[*ev_n].rung = rung;
            ev[*ev_n].h = ev_h[j];
            ev[*ev_n].size = ev_size[j];
            ev[*ev_n].queued = ev_queued[j];
            (*ev_n)++;
        }
        if (!due_only) applied = 1;
        details[rung].applied = due_only ? 0 : 1;
        details[rung].due_only = due_only ? 1 : 0;
        details[rung].used_after = sq->q.a->used;
        details[rung].promoted = one.promoted;
        details[rung].promoted_bytes = prom_bytes;
        details[rung].deferred_done = one.deferred_done;
        details[rung].deferred_bytes =
            uk_mem_ladder_deferred_bytes15(sq, snap_h, snap_size,
                                           snap_n);
        details[rung].evicted = one.evicted;
        details[rung].evicted_bytes = one.reclaimed_bytes;
        details[rung].reclaimed_bytes = one.reclaimed_bytes;
        if (!due_only) {
            ledger->rungs_applied++;
            ledger->deepest_rung = (int)i;
        }
        ledger->promoted += one.promoted;
        ledger->deferred_done += one.deferred_done;
        ledger->evicted += one.evicted;
        ledger->reclaimed_bytes += one.reclaimed_bytes;
    }
    ledger->used_after = sq->q.a->used;
    ledger->pending_after = sq->q.n;
    ledger->reached_lowest =
        ledger->used_after <= rungs[nrungs - 1].low_watermark;
    return 0;
}

/* phase19 use/manage/return: chunked freeze per-source
 * generation lineage, summarizing the phase18 history ring
 * into one row per source id in first-appearance order:
 * distinct generations presented, first/last generation,
 * per-kind counts and the last event. The summary covers
 * retained ring events only; dropped events are not
 * reconstructed, so a lineage after ring wrap is a retained
 * window, never a full audit. A short row list refuses
 * whole. Caller-declared identity is summarized, never
 * verified. */
typedef struct {
    uint64_t src_id; /* phase19 */
    size_t generations_seen;
    uint64_t first_generation, last_generation;
    uint64_t started, completed, aborted;
    uint64_t refused_gen, refused_changed, refused_full;
    int last_kind;
    uint64_t last_seq;
} uk_mem_freeze_lineage;

static inline int uk_mem_chunk_freeze_lineage(
    const uk_mem_chunk_freeze_history *hist,
    uk_mem_freeze_lineage *lin, size_t lin_cap, size_t *lin_n) {
    if (!hist || !lin || !lin_n) return UK_MEM_E_INVAL;
    size_t distinct = 0;
    for (size_t i = 0; i < hist->events_n; i++) {
        int seen = 0;
        for (size_t j = 0; j < i; j++)
            if (hist->events[j].src_id == hist->events[i].src_id)
                seen = 1;
        if (!seen) distinct++;
    }
    if (lin_cap < distinct) return UK_MEM_E_INVAL;
    *lin_n = 0;
    for (size_t i = 0; i < hist->events_n; i++) {
        const uk_mem_freeze_hist_event *e = &hist->events[i];
        uk_mem_freeze_lineage *row = NULL;
        for (size_t j = 0; j < *lin_n; j++)
            if (lin[j].src_id == e->src_id) row = &lin[j];
        if (!row) {
            row = &lin[(*lin_n)++];
            memset(row, 0, sizeof(*row));
            row->src_id = e->src_id;
            row->first_generation = e->generation;
        }
        int gen_seen = 0;
        for (size_t j = 0; j < i; j++)
            if (hist->events[j].src_id == e->src_id &&
                hist->events[j].generation == e->generation)
                gen_seen = 1;
        if (!gen_seen) row->generations_seen++;
        row->last_generation = e->generation;
        row->last_kind = e->kind;
        row->last_seq = e->seq;
        if (e->kind == UK_MEM_FREEZE_HIST_START) row->started++;
        else if (e->kind == UK_MEM_FREEZE_HIST_COMPLETE)
            row->completed++;
        else if (e->kind == UK_MEM_FREEZE_HIST_ABORT) row->aborted++;
        else if (e->kind == UK_MEM_FREEZE_HIST_REFUSED_GEN)
            row->refused_gen++;
        else if (e->kind == UK_MEM_FREEZE_HIST_REFUSED_CHANGED)
            row->refused_changed++;
        else if (e->kind == UK_MEM_FREEZE_HIST_REFUSED_FULL)
            row->refused_full++;
    }
    return 0;
}

/* phase19 calculate/manage: arena-set migrate-split frag plan
 * with a round-robin arena selection face beside phase16-18
 * first/best/worst/next-fit: ROUND_ROBIN starts entry i's
 * slot scan at slot i mod n (wrapping once) and takes the
 * first fitting gap there, spreading successive entries
 * across arenas by rotation rather than by cursor position,
 * so all five policies compare on the same gap/quota model
 * and either placement order before committing. The phase18
 * ex4 face is unchanged. Mutates nothing. */
#define UK_MEM_SET_PLAN_ARENA_ROUND_ROBIN 4 /* phase19 */

static inline int uk_mem_arena_set_migrate_split_plan_frag_core20(
    uk_mem_arena_set *dst_set, uk_mem_arena_set *src_set,
    const uk_mem_set_handle *handles, size_t n, int order_mode,
    int arena_mode, uint64_t seed20, uint64_t *draws20,
    uk_mem_set_migrate_plan2 *plan,
    uk_mem_set_placement *placements, size_t placements_cap) {
    /* phase20: core shared by ex5 (seed unused, RANDOM refused
     * by the wrapper) and ex6 seeded-random selection */
    uint64_t rng20 = seed20 ? seed20 : 0x9e3779b97f4a7c15ull;
    if (draws20) *draws20 = 0;
    if (!dst_set || !src_set || dst_set == src_set ||
        dst_set->n == 0 || !handles || !plan || !placements ||
        placements_cap < n || n == 0 || n > UK_MEM_SET_MIGRATE_MAX ||
        (order_mode != UK_MEM_SET_PLAN_ORDER_HANDLE &&
         order_mode != UK_MEM_SET_PLAN_ORDER_LARGEST_FIRST) ||
        (arena_mode != UK_MEM_SET_PLAN_ARENA_FIRST_FIT &&
         arena_mode != UK_MEM_SET_PLAN_ARENA_BEST_FIT &&
         arena_mode != UK_MEM_SET_PLAN_ARENA_WORST_FIT &&
         arena_mode != UK_MEM_SET_PLAN_ARENA_NEXT_FIT &&
         arena_mode != UK_MEM_SET_PLAN_ARENA_ROUND_ROBIN &&
        arena_mode != 5)) /* phase20: 5 = RANDOM, ex6 only */
        return UK_MEM_E_INVAL;
    for (size_t i = 0; i < n; i++) {
        uk_mem_arena *a = uk_mem_set_arena(src_set, handles[i]);
        if (!a) return UK_MEM_E_INVAL;
        if (!uk_mem_live(a, handles[i].h)) return UK_MEM_E_UAF;
        for (size_t j = 0; j < i; j++)
            if (handles[j].slot == handles[i].slot &&
                handles[j].h.idx == handles[i].h.idx &&
                handles[j].h.gen == handles[i].h.gen)
                return UK_MEM_E_INVAL;
    }
    memset(plan, 0, sizeof(*plan));
    plan->first_fail_quota = -1;
    plan->first_fail_frag = -1;
    plan->fits_quota = 1;
    plan->fits_frag = 1;
    for (size_t i = 0; i < n; i++) {
        placements[i].dst_slot = -1;
        placements[i].dst_off = 0;
    }
    size_t order[UK_MEM_SET_MIGRATE_MAX];
    for (size_t i = 0; i < n; i++) order[i] = i;
    if (order_mode == UK_MEM_SET_PLAN_ORDER_LARGEST_FIRST) {
        for (size_t i = 1; i < n; i++) {
            size_t v = order[i];
            uk_mem_arena *va = uk_mem_set_arena(src_set, handles[v]);
            size_t vs = uk_mem_live(va, handles[v].h)->size;
            size_t j = i;
            while (j > 0) {
                uk_mem_arena *ja =
                    uk_mem_set_arena(src_set, handles[order[j - 1]]);
                if (uk_mem_live(ja, handles[order[j - 1]].h)->size >=
                    vs)
                    break;
                order[j] = order[j - 1];
                j--;
            }
            order[j] = v;
        }
    }
    static size_t sim_off[UK_MEM_ARENA_SET_MAX]
                         [UK_MEM_MAX_BLOCKS + UK_MEM_SET_MIGRATE_MAX];
    static size_t sim_size[UK_MEM_ARENA_SET_MAX]
                          [UK_MEM_MAX_BLOCKS + UK_MEM_SET_MIGRATE_MAX];
    size_t sim_n[UK_MEM_ARENA_SET_MAX];
    uint64_t sim_used[UK_MEM_ARENA_SET_MAX];
    for (uint32_t s = 0; s < dst_set->n; s++) {
        sim_n[s] = 0;
        sim_used[s] = dst_set->arenas[s]->used;
        for (int i = 0; i < UK_MEM_MAX_BLOCKS; i++) {
            uk_mem_block *b = &dst_set->arenas[s]->blocks[i];
            if (!b->live) continue;
            sim_off[s][sim_n[s]] = b->off;
            sim_size[s][sim_n[s]] = b->size;
            sim_n[s]++;
        }
    }
    uint32_t cursor_slot = 0; /* phase18: next-fit resume point */
    for (size_t oi = 0; oi < n; oi++) {
        size_t i = order[oi];
        uk_mem_arena *sa = uk_mem_set_arena(src_set, handles[i]);
        uk_mem_block *b = uk_mem_live(sa, handles[i].h);
        if (b->refs > 1) { plan->kept++; continue; }
        plan->movable++;
        plan->bytes += b->size;
        if (!plan->fits_frag) continue;
        size_t align = b->align ? b->align : 16;
        uint32_t rand_start20 = 0; /* phase20 */
        if (arena_mode == 5) {
            rng20 = rng20 * 6364136223846793005ull +
                    1442695040888963407ull;
            rand_start20 = (uint32_t)((rng20 >> 33) % dst_set->n);
            if (draws20) (*draws20)++;
        }
        int quota_ok = 0;
        int best_slot = -1;
        size_t best_off = 0;
        uint64_t best_leftover = UINT64_MAX;
        for (uint32_t si = 0; si < dst_set->n; si++) {
            uint32_t s = arena_mode == UK_MEM_SET_PLAN_ARENA_NEXT_FIT
                ? (cursor_slot + si) % dst_set->n
                : arena_mode == UK_MEM_SET_PLAN_ARENA_ROUND_ROBIN
                    ? (uint32_t)((oi + si) % dst_set->n)
                : arena_mode == 5 /* phase20 RANDOM */
                    ? (rand_start20 + si) % dst_set->n
                    : si; /* phase19 */
            if (sim_used[s] + b->size > dst_set->arenas[s]->quota)
                continue;
            quota_ok = 1;
            for (size_t c = 0; c <= sim_n[s]; c++) {
                size_t start = c == 0 ? 0
                    : sim_off[s][c - 1] + sim_size[s][c - 1];
                uint64_t al;
                if (uk_mem_align_up(start, align, &al) != 0)
                    continue;
                if (al + b->size > dst_set->arenas[s]->capacity ||
                    al + b->size < al)
                    continue;
                int clash = 0;
                size_t gap_end = dst_set->arenas[s]->capacity;
                for (size_t j = 0; j < sim_n[s]; j++) {
                    size_t bs = sim_off[s][j];
                    size_t be = bs + sim_size[s][j];
                    if (al < be && bs < al + b->size) {
                        clash = 1; break;
                    }
                    if (bs >= al + b->size && bs < gap_end)
                        gap_end = bs;
                }
                if (clash) continue;
                uint64_t leftover =
                    (uint64_t)gap_end - (al + b->size);
                if (arena_mode == UK_MEM_SET_PLAN_ARENA_FIRST_FIT ||
                    arena_mode == UK_MEM_SET_PLAN_ARENA_NEXT_FIT ||
                    arena_mode == UK_MEM_SET_PLAN_ARENA_ROUND_ROBIN ||
                    arena_mode == 5) { /* phase20 */
                    if (best_slot < 0 || (int)s == best_slot) {
                        if (best_slot < 0 || al < best_off) {
                            best_slot = (int)s;
                            best_off = (size_t)al;
                        }
                    }
                } else if ((arena_mode ==
                                UK_MEM_SET_PLAN_ARENA_WORST_FIT
                                ? (best_slot < 0 ||
                                   leftover > best_leftover)
                                : leftover < best_leftover) || /* phase17 */
                           (leftover == best_leftover &&
                            ((int)s < best_slot ||
                             ((int)s == best_slot &&
                              al < best_off)))) {
                    best_leftover = leftover;
                    best_slot = (int)s;
                    best_off = (size_t)al;
                }
            }
            if ((arena_mode == UK_MEM_SET_PLAN_ARENA_FIRST_FIT ||
                 arena_mode == UK_MEM_SET_PLAN_ARENA_NEXT_FIT ||
                 arena_mode == UK_MEM_SET_PLAN_ARENA_ROUND_ROBIN ||
                 arena_mode == 5) && /* phase20 */
                best_slot >= 0)
                break; /* phase18 */
        }
        if (best_slot >= 0) {
            uint32_t s = (uint32_t)best_slot;
            sim_off[s][sim_n[s]] = best_off;
            sim_size[s][sim_n[s]] = b->size;
            sim_n[s]++;
            sim_used[s] += b->size;
            placements[i].dst_slot = best_slot;
            placements[i].dst_off = best_off;
            cursor_slot = s; /* phase18: resume where we placed */
        } else {
            plan->fits_frag = 0;
            plan->first_fail_frag = (int)i;
            if (!quota_ok) {
                plan->fits_quota = 0;
                plan->first_fail_quota = (int)i;
            }
        }
    }
    return 0;
}


/* ---- phase20: split hole servable/stranded ledger / ladder
 * queued-eviction and pinned-exemption ledger / chunked freeze
 * lineage retained-window annotation / set frag plan
 * seeded-random arena selection ---- */

/* phase20 calculate/manage: ex5 face preserved as a wrapper over
 * the phase20 core; RANDOM is refused here exactly as before,
 * only ex6 below accepts it with an explicit seed. */
static inline int uk_mem_arena_set_migrate_split_plan_frag_ex5(
    uk_mem_arena_set *dst_set, uk_mem_arena_set *src_set,
    const uk_mem_set_handle *handles, size_t n, int order_mode,
    int arena_mode, uk_mem_set_migrate_plan2 *plan,
    uk_mem_set_placement *placements, size_t placements_cap) {
    if (arena_mode == 5) return UK_MEM_E_INVAL; /* phase20 */
    return uk_mem_arena_set_migrate_split_plan_frag_core20(
        dst_set, src_set, handles, n, order_mode, arena_mode,
        0, NULL, plan, placements, placements_cap);
}

/* phase20 calculate/manage: seeded-random arena selection beside
 * phase16-19 first/best/worst/next-fit/round-robin: each movable
 * entry draws one LCG step from the caller seed and starts its
 * slot scan at the drawn slot (wrapping once, first fitting gap
 * there), so the same seed replays byte-identical placements
 * and different seeds spread differently, all on the same
 * gap/quota model before committing. draws_out (nullable)
 * counts draws consumed. Seed zero maps to a fixed nonzero
 * state. Mutates nothing. */
#define UK_MEM_SET_PLAN_ARENA_RANDOM 5 /* phase20 */

static inline int uk_mem_arena_set_migrate_split_plan_frag_ex6(
    uk_mem_arena_set *dst_set, uk_mem_arena_set *src_set,
    const uk_mem_set_handle *handles, size_t n, int order_mode,
    int arena_mode, uint64_t seed,
    uk_mem_set_migrate_plan2 *plan,
    uk_mem_set_placement *placements, size_t placements_cap,
    uint64_t *draws_out) { /* phase20 */
    return uk_mem_arena_set_migrate_split_plan_frag_core20(
        dst_set, src_set, handles, n, order_mode, arena_mode,
        seed, draws_out, plan, placements, placements_cap);
}

/* phase20 use/manage/return: split ordered execution (phase19
 * ex6) plus the servable/stranded ledger: phase19 counted
 * contiguous runs and mergeable bytes, but a run is only as
 * useful as its largest single hole until a merge happens, so
 * this face also reports the largest hole before/after and the
 * stranded bytes (per run, run total minus its largest hole,
 * summed) that no single allocation can reach whole. Arena
 * gaps are never adjacent, so the arena face reads stranded
 * zero as the backend contrast. Capacities validated exactly
 * as ex6 before any mutation. */
typedef struct {
    uint64_t largest_hole_before, largest_hole_after; /* phase20 */
    uint64_t stranded_before, stranded_after;
} uk_mem_hole_servable_ledger;

static inline void uk_mem_hole_servable_scan20(
    const uk_mem_hole_entry *list, size_t n,
    uint64_t *largest_hole, uint64_t *stranded) {
    *largest_hole = 0; *stranded = 0;
    uint64_t run = 0, run_max = 0;
    for (size_t i = 0; i < n; i++) {
        if (i > 0 && list[i - 1].off + list[i - 1].size ==
                         list[i].off) {
            run += list[i].size;
            if (list[i].size > run_max) run_max = list[i].size;
        } else {
            if (i > 0) *stranded += run - run_max;
            run = list[i].size;
            run_max = list[i].size;
        }
        if (list[i].size > *largest_hole)
            *largest_hole = list[i].size;
    }
    if (n > 0) *stranded += run - run_max;
}

static inline int uk_mem_pool_migrate_split_ordered_ex7(
    uk_mem_pool *dst, uk_mem_pool *src, int order_mode,
    uk_mem_split_exec_ledger *ledger,
    uk_mem_split_entry_detail2 *details, size_t details_cap,
    size_t *details_n, uk_mem_split_hole_ledger *holes,
    uk_mem_hole_entry *before, size_t before_cap, size_t *before_n,
    uk_mem_hole_entry *after, size_t after_cap, size_t *after_n,
    uk_mem_hole_merge_ledger *merge,
    uk_mem_hole_servable_ledger *serv) { /* phase20 */
    if (!serv) return UK_MEM_E_INVAL;
    memset(serv, 0, sizeof(*serv));
    int rc = uk_mem_pool_migrate_split_ordered_ex6(
        dst, src, order_mode, ledger, details, details_cap,
        details_n, holes, before, before_cap, before_n, after,
        after_cap, after_n, merge);
    if (!before || !before_n || !after || !after_n)
        return rc;
    if (*before_n <= before_cap)
        uk_mem_hole_servable_scan20(before, *before_n,
            &serv->largest_hole_before, &serv->stranded_before);
    if (*after_n <= after_cap)
        uk_mem_hole_servable_scan20(after, *after_n,
            &serv->largest_hole_after, &serv->stranded_after);
    return rc;
}

/* phase20 return/manage: ladder detail (phase19 ex7) plus the
 * exemption ledger: how many evicted rows were queued blocks
 * evicted while still queued (queued=1, never a deferred
 * completion), and the pinned-evictable population before and
 * after with its bytes, proving pinned blocks are exempt from
 * every rung rather than merely unchosen. Checked before any
 * mutation exactly as ex7. */
typedef struct {
    size_t queued_evicted; /* phase20 */
    uint64_t queued_evicted_bytes;
    size_t pinned_evictable_before, pinned_evictable_after;
    uint64_t pinned_bytes;
} uk_mem_ladder_exempt_ledger;

static inline size_t uk_mem_pinned_evictable_scan20(
    uk_mem_arena *a, uint64_t *bytes) {
    size_t n = 0;
    *bytes = 0;
    for (int i = 0; i < UK_MEM_MAX_BLOCKS; i++) {
        uk_mem_block *blk = &a->blocks[i];
        if (blk->live && (blk->flags & UK_MEM_F_EVICTABLE) &&
            (blk->flags & UK_MEM_F_PINNED)) {
            n++;
            *bytes += blk->size;
        }
    }
    return n;
}

static inline int uk_mem_deferq_stamped_pressure_ladder_ex8(
    uk_mem_deferq_stamped *sq, const uk_mem_watermark_rung_ex *rungs,
    size_t nrungs, uint64_t now, uk_mem_ladder_rung_ledger4 *details,
    size_t details_cap, uk_mem_ladder_ledger *ledger,
    uk_mem_promoted_entry *prom, size_t prom_cap, size_t *prom_n,
    uk_mem_deferred_entry *def, size_t def_cap,
    size_t *def_n, uk_mem_evicted_entry *ev, size_t ev_cap,
    size_t *ev_n, uk_mem_ladder_exempt_ledger *exempt) {
    if (!exempt || !sq || !sq->q.a) return UK_MEM_E_INVAL;
    memset(exempt, 0, sizeof(*exempt)); /* phase20 */
    exempt->pinned_evictable_before =
        uk_mem_pinned_evictable_scan20(sq->q.a,
                                       &exempt->pinned_bytes);
    int rc = uk_mem_deferq_stamped_pressure_ladder_ex7(
        sq, rungs, nrungs, now, details, details_cap, ledger,
        prom, prom_cap, prom_n, def, def_cap, def_n, ev, ev_cap,
        ev_n);
    uint64_t after_bytes = 0;
    exempt->pinned_evictable_after =
        uk_mem_pinned_evictable_scan20(sq->q.a, &after_bytes);
    if (rc == 0 && ev && ev_n) {
        for (size_t i = 0; i < *ev_n; i++) {
            if (!ev[i].queued) continue;
            exempt->queued_evicted++;
            exempt->queued_evicted_bytes += ev[i].size;
        }
    }
    return rc;
}

/* phase20 use/manage/return: chunked freeze lineage (phase19)
 * plus the retained-window annotation: after the 16-event ring
 * wraps, lineage rows summarize only retained events, so this
 * face names the window itself (retained count, dropped count,
 * wrapped flag, first/last retained sequence and next_seq) and
 * retained+dropped always reconciles to next_seq, letting a
 * reader subtract the window from the lifetime counters instead
 * of mistaking it for a full audit. Empty history reads
 * first=last=next_seq. A short row list refuses whole. */
typedef struct {
    size_t retained; /* phase20 */
    uint64_t dropped;
    int wrapped;
    uint64_t first_seq, last_seq, next_seq;
} uk_mem_freeze_lineage_window;

static inline int uk_mem_chunk_freeze_lineage_ex(
    const uk_mem_chunk_freeze_history *hist,
    uk_mem_freeze_lineage *lin, size_t lin_cap, size_t *lin_n,
    uk_mem_freeze_lineage_window *win) { /* phase20 */
    if (!win) return UK_MEM_E_INVAL;
    int rc = uk_mem_chunk_freeze_lineage(hist, lin, lin_cap, lin_n);
    if (rc != 0) return rc;
    memset(win, 0, sizeof(*win));
    win->retained = hist->events_n;
    win->dropped = hist->dropped;
    win->wrapped = hist->dropped > 0;
    win->next_seq = hist->next_seq;
    win->first_seq = hist->events_n ? hist->events[0].seq
                                     : hist->next_seq;
    win->last_seq = hist->events_n
        ? hist->events[hist->events_n - 1].seq : hist->next_seq;
    return 0;
}

/* ---- phase21: split hole per-run detail rows / ladder
 * multi-rung queued-eviction grouping with pinned-bytes
 * invariant / chunked freeze dropped-attribution annotation /
 * set frag plan six-strategy comparison table ---- */

/* phase21 use/manage/return: split ordered execution (phase20
 * ex7) plus one detail row per contiguous hole run, before and
 * after: run offset, hole count, run total, largest single
 * hole in the run and its stranded bytes, so the phase20
 * stranded total decomposes run by run instead of standing as
 * one sum. Before-run capacity is checked exactly against the
 * current hole list before any mutation; after-run capacity
 * must cover the after hole-list capacity (worst case every
 * after hole its own run), refused whole before mutation
 * rather than truncating rows after the fact. */
typedef struct {
    uint64_t off; /* phase21 */
    size_t holes;
    uint64_t total, largest_hole, stranded;
} uk_mem_hole_run_detail;

static inline size_t uk_mem_hole_run_count21(
    const uk_mem_hole_entry *list, size_t n) {
    size_t runs = 0;
    for (size_t i = 0; i < n; i++)
        if (i == 0 || list[i - 1].off + list[i - 1].size !=
                          list[i].off)
            runs++;
    return runs;
}

static inline void uk_mem_hole_run_scan21(
    const uk_mem_hole_entry *list, size_t n,
    uk_mem_hole_run_detail *rows, size_t *rows_n) {
    *rows_n = 0;
    for (size_t i = 0; i < n; i++) {
        uk_mem_hole_run_detail *row;
        if (i == 0 || list[i - 1].off + list[i - 1].size !=
                          list[i].off) {
            row = &rows[(*rows_n)++];
            memset(row, 0, sizeof(*row));
            row->off = list[i].off;
        } else {
            row = &rows[*rows_n - 1];
        }
        row->holes++;
        row->total += list[i].size;
        if (list[i].size > row->largest_hole)
            row->largest_hole = list[i].size;
        row->stranded = row->total - row->largest_hole;
    }
}

static inline int uk_mem_pool_migrate_split_ordered_ex8(
    uk_mem_pool *dst, uk_mem_pool *src, int order_mode,
    uk_mem_split_exec_ledger *ledger,
    uk_mem_split_entry_detail2 *details, size_t details_cap,
    size_t *details_n, uk_mem_split_hole_ledger *holes,
    uk_mem_hole_entry *before, size_t before_cap, size_t *before_n,
    uk_mem_hole_entry *after, size_t after_cap, size_t *after_n,
    uk_mem_hole_merge_ledger *merge,
    uk_mem_hole_servable_ledger *serv,
    uk_mem_hole_run_detail *before_runs, size_t before_runs_cap,
    size_t *before_runs_n,
    uk_mem_hole_run_detail *after_runs, size_t after_runs_cap,
    size_t *after_runs_n) { /* phase21 */
    if (!dst || !src || !before || !before_runs || !before_runs_n ||
        !after_runs || !after_runs_n ||
        after_runs_cap < after_cap)
        return UK_MEM_E_INVAL;
    size_t bn = uk_mem_pool_hole_list18(dst, before, before_cap);
    if (bn > before_cap ||
        before_runs_cap < uk_mem_hole_run_count21(before, bn))
        return UK_MEM_E_INVAL;
    int rc = uk_mem_pool_migrate_split_ordered_ex7(
        dst, src, order_mode, ledger, details, details_cap,
        details_n, holes, before, before_cap, before_n, after,
        after_cap, after_n, merge, serv);
    if (before_n && *before_n <= before_cap)
        uk_mem_hole_run_scan21(before, *before_n, before_runs,
                               before_runs_n);
    if (after_n && *after_n <= after_cap)
        uk_mem_hole_run_scan21(after, *after_n, after_runs,
                               after_runs_n);
    return rc;
}

/* phase21 return/manage: ladder exemption ledger (phase20 ex8)
 * plus the per-rung grouping of queued evictions and the
 * pinned-bytes invariant: phase20 stored pinned count before
 * and after but only the before byte total, so a same-count
 * different-bytes swap would have read as exempt; this face
 * stores pinned bytes on both sides with an invariant flag,
 * and one row per rung grouping the queued=1 evicted rows so
 * multi-rung queued eviction sums rung by rung to the exempt
 * totals. Row capacity checked before any mutation. */
typedef struct {
    size_t rung; /* phase21 */
    size_t queued_evicted;
    uint64_t queued_evicted_bytes;
} uk_mem_ladder_exempt_rung;

typedef struct {
    size_t pinned_before, pinned_after; /* phase21 */
    uint64_t pinned_bytes_before, pinned_bytes_after;
    int pinned_invariant;
} uk_mem_ladder_exempt_invariant;

static inline int uk_mem_deferq_stamped_pressure_ladder_ex9(
    uk_mem_deferq_stamped *sq, const uk_mem_watermark_rung_ex *rungs,
    size_t nrungs, uint64_t now, uk_mem_ladder_rung_ledger4 *details,
    size_t details_cap, uk_mem_ladder_ledger *ledger,
    uk_mem_promoted_entry *prom, size_t prom_cap, size_t *prom_n,
    uk_mem_deferred_entry *def, size_t def_cap,
    size_t *def_n, uk_mem_evicted_entry *ev, size_t ev_cap,
    size_t *ev_n, uk_mem_ladder_exempt_ledger *exempt,
    uk_mem_ladder_exempt_rung *xrungs, size_t xrungs_cap,
    uk_mem_ladder_exempt_invariant *inv) { /* phase21 */
    if (!exempt || !xrungs || xrungs_cap < nrungs || !inv ||
        !sq || !sq->q.a)
        return UK_MEM_E_INVAL;
    memset(inv, 0, sizeof(*inv));
    inv->pinned_before = uk_mem_pinned_evictable_scan20(
        sq->q.a, &inv->pinned_bytes_before);
    int rc = uk_mem_deferq_stamped_pressure_ladder_ex8(
        sq, rungs, nrungs, now, details, details_cap, ledger,
        prom, prom_cap, prom_n, def, def_cap, def_n, ev, ev_cap,
        ev_n, exempt);
    inv->pinned_after = uk_mem_pinned_evictable_scan20(
        sq->q.a, &inv->pinned_bytes_after);
    inv->pinned_invariant =
        inv->pinned_before == inv->pinned_after &&
        inv->pinned_bytes_before == inv->pinned_bytes_after;
    for (size_t i = 0; i < nrungs; i++) {
        xrungs[i].rung = i;
        xrungs[i].queued_evicted = 0;
        xrungs[i].queued_evicted_bytes = 0;
    }
    if (rc == 0 && ev && ev_n) {
        for (size_t i = 0; i < *ev_n; i++) {
            if (!ev[i].queued || ev[i].rung >= nrungs) continue;
            xrungs[ev[i].rung].queued_evicted++;
            xrungs[ev[i].rung].queued_evicted_bytes += ev[i].size;
        }
    }
    return rc;
}

/* phase21 use/manage/return: chunked freeze lineage window
 * (phase20) plus the dropped-attribution annotation: once the
 * ring wraps, dropped events are overwritten and their source
 * ids are unknowable from the retained window, so even a
 * single retained source does not prove the dropped events
 * were its own; the annotation names that (attribution known
 * only when nothing dropped, multi-source possible whenever
 * dropped > 0) and reconciles unattributed events as lifetime
 * counters minus retained lineage sums, equal to dropped. */
typedef struct {
    size_t sources_retained; /* phase21 */
    uint64_t dropped;
    int dropped_attribution_known;
    int multi_source_possible;
    uint64_t unattributed_events;
} uk_mem_freeze_dropped_attribution;

static inline int uk_mem_chunk_freeze_lineage_ex2(
    const uk_mem_chunk_freeze_history *hist,
    uk_mem_freeze_lineage *lin, size_t lin_cap, size_t *lin_n,
    uk_mem_freeze_lineage_window *win,
    uk_mem_freeze_dropped_attribution *attr) { /* phase21 */
    if (!attr) return UK_MEM_E_INVAL;
    int rc = uk_mem_chunk_freeze_lineage_ex(hist, lin, lin_cap,
                                            lin_n, win);
    if (rc != 0) return rc;
    memset(attr, 0, sizeof(*attr));
    attr->sources_retained = *lin_n;
    attr->dropped = hist->dropped;
    attr->dropped_attribution_known = hist->dropped == 0;
    attr->multi_source_possible = hist->dropped > 0;
    uint64_t lifetime = hist->started + hist->completed +
        hist->aborted + hist->refused_gen +
        hist->refused_changed + hist->refused_full;
    uint64_t retained = 0;
    for (size_t i = 0; i < *lin_n; i++)
        retained += lin[i].started + lin[i].completed +
            lin[i].aborted + lin[i].refused_gen +
            lin[i].refused_changed + lin[i].refused_full;
    attr->unattributed_events =
        lifetime >= retained ? lifetime - retained : 0;
    return 0;
}

/* phase21 calculate/manage: arena-set frag plan six-strategy
 * same-face comparison: runs first/best/worst/next-fit/
 * round-robin/seeded-random (modes 0..5) over the identical
 * gap/quota model and handle list, one row per strategy with
 * its plan, placed count, distinct destination slots used and
 * random draws consumed (zero for deterministic strategies),
 * so spread and fit compare before committing. The placement
 * scratch is reused per strategy and holds the last
 * (random) strategy's placements on return. Mutates nothing. */
typedef struct {
    int arena_mode; /* phase21 */
    uk_mem_set_migrate_plan2 plan;
    size_t placed;
    size_t distinct_slots;
    uint64_t draws;
} uk_mem_set_plan_compare_row;

static inline int uk_mem_arena_set_migrate_split_plan_compare21(
    uk_mem_arena_set *dst_set, uk_mem_arena_set *src_set,
    const uk_mem_set_handle *handles, size_t n, int order_mode,
    uint64_t seed, uk_mem_set_plan_compare_row *rows,
    size_t rows_cap, uk_mem_set_placement *placements,
    size_t placements_cap) { /* phase21 */
    if (!rows || rows_cap < 6 || !placements ||
        placements_cap < n)
        return UK_MEM_E_INVAL;
    for (int mode = 0; mode < 6; mode++) {
        uk_mem_set_plan_compare_row *row = &rows[mode];
        memset(row, 0, sizeof(*row));
        row->arena_mode = mode;
        int rc = uk_mem_arena_set_migrate_split_plan_frag_ex6(
            dst_set, src_set, handles, n, order_mode, mode, seed,
            &row->plan, placements, placements_cap, &row->draws);
        if (rc != 0) return rc;
        for (size_t i = 0; i < n; i++) {
            if (placements[i].dst_slot < 0) continue;
            row->placed++;
            int seen = 0;
            for (size_t j = 0; j < i; j++)
                if (placements[j].dst_slot ==
                    placements[i].dst_slot)
                    seen = 1;
            if (!seen) row->distinct_slots++;
        }
    }
    return 0;
}

/* ---- phase22: read-only snapshot/report face (minimal true
 * wiring into ukernel.c --selftest) / split per-run mergeable
 * decomposition / ladder deferred per-rung grouping with
 * pinned byte-drift counterexample / chunked per-kind
 * unattributed decomposition / set plan two-order comparison
 * incl. the no-fit face ---- */

/* phase22 calculate/manage: read-only snapshot of one arena:
 * capacity/quota, the phase1 stats ledger, the guest commit
 * tier for current used (256MiB floor, 1GiB cap) and the
 * SELinux allow-only grant face (always granted, would-deny
 * is a finding, never a refusal). Mutates nothing: stats_get
 * only reads blocks, so used/clock are unchanged. This is
 * the minimal true-wiring face: ukernel.c --selftest calls
 * the report below on a scratch arena; the guest
 * mmap/brk/scratch hot paths remain unwired and are not
 * claimed consumed. */
typedef struct {
    size_t capacity; /* phase22 */
    uint64_t quota;
    uk_mem_stats stats;
    uint64_t commit_tier;
    int selinux_granted;
} uk_mem_cumr_snapshot22;

static inline int uk_mem_cumr_snapshot22_get(
    uk_mem_arena *a, uk_mem_cumr_snapshot22 *snap) { /* phase22 */
    if (!a || !snap) return UK_MEM_E_INVAL;
    memset(snap, 0, sizeof(*snap));
    snap->capacity = a->capacity;
    snap->quota = a->quota;
    uk_mem_stats_get(a, &snap->stats);
    snap->commit_tier = uk_mem_commit_tier(snap->stats.used);
    snap->selinux_granted = 1; /* allow-only */
    return 0;
}

/* phase22: one-line read-only report, formatted without stdio
 * so the header stays dependency-light. Short buffer refuses
 * whole (buf[0]=0) rather than truncating the ledger line.
 * Returns the line length excluding the NUL. */
static inline size_t uk_mem_cumr_append22(char *dst, size_t pos,
                                          const char *s) {
    while (*s) dst[pos++] = *s++;
    return pos;
}

static inline size_t uk_mem_cumr_append_u64_22(char *dst, size_t pos,
                                               uint64_t v) {
    char rev[20];
    size_t n = 0;
    if (v == 0) rev[n++] = '0';
    while (v) { rev[n++] = (char)('0' + (v % 10)); v /= 10; }
    while (n) dst[pos++] = rev[--n];
    return pos;
}

static inline int uk_mem_cumr_report22(uk_mem_arena *a, char *buf,
                                       size_t cap) { /* phase22 */
    uk_mem_cumr_snapshot22 snap;
    char tmp[256];
    size_t pos = 0;
    if (!buf || cap == 0) return UK_MEM_E_INVAL;
    buf[0] = 0;
    if (uk_mem_cumr_snapshot22_get(a, &snap) != 0)
        return UK_MEM_E_INVAL;
    pos = uk_mem_cumr_append22(tmp, pos, "cumr22 used=");
    pos = uk_mem_cumr_append_u64_22(tmp, pos, snap.stats.used);
    pos = uk_mem_cumr_append22(tmp, pos, " free=");
    pos = uk_mem_cumr_append_u64_22(tmp, pos, snap.stats.free_bytes);
    pos = uk_mem_cumr_append22(tmp, pos, " live=");
    pos = uk_mem_cumr_append_u64_22(tmp, pos, snap.stats.live_blocks);
    pos = uk_mem_cumr_append22(tmp, pos, " largest_free=");
    pos = uk_mem_cumr_append_u64_22(tmp, pos, snap.stats.largest_free);
    pos = uk_mem_cumr_append22(tmp, pos, " frag_permille=");
    pos = uk_mem_cumr_append_u64_22(
        tmp, pos, snap.stats.fragmentation_permille);
    pos = uk_mem_cumr_append22(tmp, pos, " peak=");
    pos = uk_mem_cumr_append_u64_22(tmp, pos, snap.stats.peak_used);
    pos = uk_mem_cumr_append22(tmp, pos, " allocs=");
    pos = uk_mem_cumr_append_u64_22(tmp, pos, snap.stats.total_allocs);
    pos = uk_mem_cumr_append22(tmp, pos, " returns=");
    pos = uk_mem_cumr_append_u64_22(tmp, pos, snap.stats.total_returns);
    pos = uk_mem_cumr_append22(tmp, pos, " commit_tier=");
    pos = uk_mem_cumr_append_u64_22(tmp, pos, snap.commit_tier);
    pos = uk_mem_cumr_append22(tmp, pos, " selinux=allow-only");
    tmp[pos] = 0;
    if (pos + 1 > cap) return UK_MEM_E_NOSPACE;
    memcpy(buf, tmp, pos + 1);
    return (int)pos;
}

/* phase22 use/manage/return: split ordered execution (phase21
 * ex8) with the per-run row extended by the mergeable
 * decomposition: each contiguous run also names its adjacent
 * pair count and mergeable bytes (smaller side of each
 * adjacent pair, the phase19 definition), so mergeable_before
 * and mergeable_after decompose run by run beside stranded
 * instead of standing as one sum. Capacities validated
 * exactly as ex8 before any mutation. */
typedef struct {
    uint64_t off; /* phase22 */
    size_t holes;
    uint64_t total, largest_hole, stranded;
    size_t pairs;
    uint64_t mergeable;
} uk_mem_hole_run_detail2;

static inline void uk_mem_hole_run_scan22(
    const uk_mem_hole_entry *list, size_t n,
    uk_mem_hole_run_detail2 *rows, size_t *rows_n) {
    *rows_n = 0;
    for (size_t i = 0; i < n; i++) {
        uk_mem_hole_run_detail2 *row;
        if (i == 0 || list[i - 1].off + list[i - 1].size !=
                          list[i].off) {
            row = &rows[(*rows_n)++]; /* phase22 */
            memset(row, 0, sizeof(*row));
            row->off = list[i].off;
        } else {
            row = &rows[*rows_n - 1];
            row->pairs++;
            row->mergeable += list[i - 1].size < list[i].size
                ? list[i - 1].size : list[i].size;
        }
        row->holes++;
        row->total += list[i].size;
        if (list[i].size > row->largest_hole)
            row->largest_hole = list[i].size;
        row->stranded = row->total - row->largest_hole;
    }
}

static inline int uk_mem_pool_migrate_split_ordered_ex9(
    uk_mem_pool *dst, uk_mem_pool *src, int order_mode,
    uk_mem_split_exec_ledger *ledger,
    uk_mem_split_entry_detail2 *details, size_t details_cap,
    size_t *details_n, uk_mem_split_hole_ledger *holes,
    uk_mem_hole_entry *before, size_t before_cap, size_t *before_n,
    uk_mem_hole_entry *after, size_t after_cap, size_t *after_n,
    uk_mem_hole_merge_ledger *merge,
    uk_mem_hole_servable_ledger *serv,
    uk_mem_hole_run_detail2 *before_runs, size_t before_runs_cap,
    size_t *before_runs_n,
    uk_mem_hole_run_detail2 *after_runs, size_t after_runs_cap,
    size_t *after_runs_n) { /* phase22 */
    if (!dst || !src || !before || !before_runs || !before_runs_n ||
        !after_runs || !after_runs_n ||
        after_runs_cap < after_cap)
        return UK_MEM_E_INVAL;
    size_t bn = uk_mem_pool_hole_list18(dst, before, before_cap);
    if (bn > before_cap ||
        before_runs_cap < uk_mem_hole_run_count21(before, bn))
        return UK_MEM_E_INVAL;
    /* run the phase21 face into scratch rows for its ledgers,
     * then rescan the same before/after lists into the
     * extended rows; capacities already proven above */
    uk_mem_hole_run_detail scratch_b[before_cap ? before_cap : 1];
    uk_mem_hole_run_detail scratch_a[after_cap ? after_cap : 1];
    size_t scratch_bn = 0, scratch_an = 0;
    int rc = uk_mem_pool_migrate_split_ordered_ex8(
        dst, src, order_mode, ledger, details, details_cap,
        details_n, holes, before, before_cap, before_n, after,
        after_cap, after_n, merge, serv,
        scratch_b, before_cap, &scratch_bn,
        scratch_a, after_cap, &scratch_an);
    if (before_n && *before_n <= before_cap)
        uk_mem_hole_run_scan22(before, *before_n, before_runs,
                               before_runs_n);
    if (after_n && *after_n <= after_cap)
        uk_mem_hole_run_scan22(after, *after_n, after_runs,
                               after_runs_n);
    return rc;
}

/* phase22 return/manage: ladder exemption/invariant face
 * (phase21 ex9) plus deferred-completion grouping per rung:
 * one row per rung summing the deferred entry rows that
 * completed on that rung, reconciling rung by rung to the
 * rung ledger deferred_done/deferred_bytes beside the queued
 * eviction grouping. Row capacity checked before mutation. */
typedef struct {
    size_t rung; /* phase22 */
    size_t deferred_done;
    uint64_t deferred_bytes;
} uk_mem_ladder_deferred_rung22;

static inline int uk_mem_deferq_stamped_pressure_ladder_ex10(
    uk_mem_deferq_stamped *sq, const uk_mem_watermark_rung_ex *rungs,
    size_t nrungs, uint64_t now, uk_mem_ladder_rung_ledger4 *details,
    size_t details_cap, uk_mem_ladder_ledger *ledger,
    uk_mem_promoted_entry *prom, size_t prom_cap, size_t *prom_n,
    uk_mem_deferred_entry *def, size_t def_cap,
    size_t *def_n, uk_mem_evicted_entry *ev, size_t ev_cap,
    size_t *ev_n, uk_mem_ladder_exempt_ledger *exempt,
    uk_mem_ladder_exempt_rung *xrungs, size_t xrungs_cap,
    uk_mem_ladder_exempt_invariant *inv,
    uk_mem_ladder_deferred_rung22 *drungs, size_t drungs_cap) {
    if (!drungs || drungs_cap < nrungs) return UK_MEM_E_INVAL;
    int rc = uk_mem_deferq_stamped_pressure_ladder_ex9( /* phase22 */
        sq, rungs, nrungs, now, details, details_cap, ledger,
        prom, prom_cap, prom_n, def, def_cap, def_n, ev, ev_cap,
        ev_n, exempt, xrungs, xrungs_cap, inv);
    for (size_t i = 0; i < nrungs; i++) {
        drungs[i].rung = i;
        drungs[i].deferred_done = 0;
        drungs[i].deferred_bytes = 0;
    }
    if (rc == 0 && def && def_n) {
        for (size_t i = 0; i < *def_n; i++) {
            if (def[i].rung >= nrungs) continue;
            drungs[def[i].rung].deferred_done++;
            drungs[def[i].rung].deferred_bytes += def[i].size;
        }
    }
    return rc;
}

/* phase22 manage: pinned-evictable snapshot and drift compare,
 * the counterexample face for the phase20 gap: same pinned
 * count with different pinned bytes (delete 200, alloc 300)
 * reads count-invariant but not byte-invariant, and the
 * compare names the signed byte delta instead of letting a
 * count-only check pass as exempt. Read-only. */
typedef struct {
    size_t count; /* phase22 */
    uint64_t bytes;
} uk_mem_pinned_snapshot22;

typedef struct {
    int count_invariant; /* phase22 */
    int bytes_invariant;
    int invariant;
    int64_t bytes_delta;
} uk_mem_pinned_drift22;

static inline int uk_mem_pinned_snapshot22_get(
    uk_mem_arena *a, uk_mem_pinned_snapshot22 *snap) { /* phase22 */
    if (!a || !snap) return UK_MEM_E_INVAL;
    snap->count = uk_mem_pinned_evictable_scan20(a, &snap->bytes);
    return 0;
}

static inline int uk_mem_pinned_drift22_compare(
    const uk_mem_pinned_snapshot22 *before,
    const uk_mem_pinned_snapshot22 *after,
    uk_mem_pinned_drift22 *drift) { /* phase22 */
    if (!before || !after || !drift) return UK_MEM_E_INVAL;
    memset(drift, 0, sizeof(*drift));
    drift->count_invariant = before->count == after->count;
    drift->bytes_invariant = before->bytes == after->bytes;
    drift->invariant =
        drift->count_invariant && drift->bytes_invariant;
    drift->bytes_delta =
        (int64_t)after->bytes - (int64_t)before->bytes;
    return 0;
}

/* phase22 use/manage/return: chunked freeze lineage (phase21
 * ex2) plus the per-kind unattributed decomposition: dropped
 * events stay unattributable to a source, but their kinds are
 * exact (lifetime kind counters minus retained lineage kind
 * sums), so started/aborted/completed/refused unattributed
 * counts sum to dropped kind by kind. */
typedef struct {
    uint64_t started, completed, aborted; /* phase22 */
    uint64_t refused_gen, refused_changed, refused_full;
    uint64_t total;
} uk_mem_freeze_unattributed_kinds22;

static inline int uk_mem_chunk_freeze_lineage_ex3(
    const uk_mem_chunk_freeze_history *hist,
    uk_mem_freeze_lineage *lin, size_t lin_cap, size_t *lin_n,
    uk_mem_freeze_lineage_window *win,
    uk_mem_freeze_dropped_attribution *attr,
    uk_mem_freeze_unattributed_kinds22 *kinds) { /* phase22 */
    if (!kinds) return UK_MEM_E_INVAL;
    int rc = uk_mem_chunk_freeze_lineage_ex2(hist, lin, lin_cap,
                                             lin_n, win, attr);
    if (rc != 0) return rc;
    memset(kinds, 0, sizeof(*kinds));
    kinds->started = hist->started;
    kinds->completed = hist->completed;
    kinds->aborted = hist->aborted;
    kinds->refused_gen = hist->refused_gen;
    kinds->refused_changed = hist->refused_changed;
    kinds->refused_full = hist->refused_full;
    for (size_t i = 0; i < *lin_n; i++) {
        kinds->started -= lin[i].started;
        kinds->completed -= lin[i].completed;
        kinds->aborted -= lin[i].aborted;
        kinds->refused_gen -= lin[i].refused_gen;
        kinds->refused_changed -= lin[i].refused_changed;
        kinds->refused_full -= lin[i].refused_full;
    }
    kinds->total = kinds->started + kinds->completed +
        kinds->aborted + kinds->refused_gen +
        kinds->refused_changed + kinds->refused_full;
    return 0;
}

/* phase22 calculate/manage: arena-set frag plan comparison
 * over both entry orders (handle, largest-first) and all six
 * arena strategies, twelve rows indexed order*6+mode, beside
 * the phase21 single-order table. The no-fit face reads the
 * same rows: when quota/fragmentation refuse, fits flags fall
 * and placed < n per strategy, still zero mutation. */
typedef struct {
    int order_mode; /* phase22 */
    int arena_mode;
    uk_mem_set_migrate_plan2 plan;
    size_t placed;
    size_t distinct_slots;
    uint64_t draws;
} uk_mem_set_plan_compare_row22;

static inline int uk_mem_arena_set_migrate_split_plan_compare22(
    uk_mem_arena_set *dst_set, uk_mem_arena_set *src_set,
    const uk_mem_set_handle *handles, size_t n,
    uint64_t seed, uk_mem_set_plan_compare_row22 *rows,
    size_t rows_cap, uk_mem_set_placement *placements,
    size_t placements_cap) { /* phase22 */
    if (!rows || rows_cap < 12 || !placements ||
        placements_cap < n)
        return UK_MEM_E_INVAL;
    for (int order = 0; order < 2; order++) {
        uk_mem_set_plan_compare_row single[6];
        int rc = uk_mem_arena_set_migrate_split_plan_compare21(
            dst_set, src_set, handles, n, order, seed,
            single, 6, placements, placements_cap);
        if (rc != 0) return rc;
        for (int mode = 0; mode < 6; mode++) {
            uk_mem_set_plan_compare_row22 *row =
                &rows[order * 6 + mode];
            memset(row, 0, sizeof(*row));
            row->order_mode = order;
            row->arena_mode = single[mode].arena_mode;
            row->plan = single[mode].plan;
            row->placed = single[mode].placed;
            row->distinct_slots = single[mode].distinct_slots;
            row->draws = single[mode].draws;
        }
    }
    return 0;
}

/* ---- phase23: /proc-shaped read-only report face (guest-side
 * read-only evaluation; wired into ukernel.c --selftest scratch
 * arena only, guest hot path still unwired) / split per-run
 * largest-hole position and hole-order ledger / ladder promoted
 * per-rung grouping with deferred waited distribution / chunked
 * per-source unattributed upper-bound annotation / arena-set
 * plan quota-first no-fit attribution ---- */

/* phase23 calculate/manage: /proc-shaped read-only report over
 * the phase22 snapshot. Fields are Cumr*-named on purpose: this
 * is the cumr arena ledger in /proc/meminfo shape, never a faked
 * kernel MemTotal. CumrAvailable is quota headroom capped by
 * free bytes. Short buffer refuses whole (buf[0]=0). Mutates
 * nothing. Returns line bytes excluding the NUL. */
static inline int uk_mem_cumr_proc23(uk_mem_arena *a, char *buf,
                                     size_t cap) { /* phase23 */
    uk_mem_cumr_snapshot22 snap;
    char tmp[512];
    size_t pos = 0;
    uint64_t avail;
    if (!buf || cap == 0) return UK_MEM_E_INVAL;
    buf[0] = 0;
    if (uk_mem_cumr_snapshot22_get(a, &snap) != 0)
        return UK_MEM_E_INVAL;
    avail = snap.quota > snap.stats.used
        ? snap.quota - snap.stats.used : 0;
    if (avail > snap.stats.free_bytes) avail = snap.stats.free_bytes;
    pos = uk_mem_cumr_append22(tmp, pos, "CumrTotal: ");
    pos = uk_mem_cumr_append_u64_22(tmp, pos, snap.capacity);
    pos = uk_mem_cumr_append22(tmp, pos, "\nCumrQuota: ");
    pos = uk_mem_cumr_append_u64_22(tmp, pos, snap.quota);
    pos = uk_mem_cumr_append22(tmp, pos, "\nCumrUsed: ");
    pos = uk_mem_cumr_append_u64_22(tmp, pos, snap.stats.used);
    pos = uk_mem_cumr_append22(tmp, pos, "\nCumrFree: ");
    pos = uk_mem_cumr_append_u64_22(tmp, pos, snap.stats.free_bytes);
    pos = uk_mem_cumr_append22(tmp, pos, "\nCumrAvailable: ");
    pos = uk_mem_cumr_append_u64_22(tmp, pos, avail);
    pos = uk_mem_cumr_append22(tmp, pos, "\nCumrLive: ");
    pos = uk_mem_cumr_append_u64_22(tmp, pos, snap.stats.live_blocks);
    pos = uk_mem_cumr_append22(tmp, pos, "\nCumrLargestFree: ");
    pos = uk_mem_cumr_append_u64_22(tmp, pos, snap.stats.largest_free);
    pos = uk_mem_cumr_append22(tmp, pos, "\nCumrFragPermille: ");
    pos = uk_mem_cumr_append_u64_22(
        tmp, pos, snap.stats.fragmentation_permille);
    pos = uk_mem_cumr_append22(tmp, pos, "\nCumrPeak: ");
    pos = uk_mem_cumr_append_u64_22(tmp, pos, snap.stats.peak_used);
    pos = uk_mem_cumr_append22(tmp, pos, "\nCumrCommitTier: ");
    pos = uk_mem_cumr_append_u64_22(tmp, pos, snap.commit_tier);
    pos = uk_mem_cumr_append22(tmp, pos,
                               "\nCumrSelinux: allow-only\n");
    tmp[pos] = 0;
    if (pos + 1 > cap) return UK_MEM_E_NOSPACE;
    memcpy(buf, tmp, pos + 1);
    return (int)pos;
}

/* phase23 use/manage/return: split ordered execution (phase22
 * ex9) with the per-run row extended by where the largest hole
 * sits inside the run (offset and in-run index, first largest
 * wins ties), the first/last hole sizes and a hole-order ledger
 * (sum of size*(in-run index+1), so two runs with the same hole
 * multiset in different order read differently). Capacities
 * validated exactly as ex9 before any mutation. */
typedef struct {
    uk_mem_hole_run_detail2 base; /* phase23 */
    uint64_t largest_off;
    size_t largest_index;
    uint64_t first_hole, last_hole;
    uint64_t hole_seq_sum;
} uk_mem_hole_run_detail3;

static inline void uk_mem_hole_run_scan23(
    const uk_mem_hole_entry *list, size_t n,
    uk_mem_hole_run_detail3 *rows, size_t *rows_n) {
    *rows_n = 0; /* phase23 */
    for (size_t i = 0; i < n; i++) {
        uk_mem_hole_run_detail3 *row;
        size_t idx;
        if (i == 0 || list[i - 1].off + list[i - 1].size !=
                          list[i].off) {
            row = &rows[(*rows_n)++];
            memset(row, 0, sizeof(*row));
            row->base.off = list[i].off;
            row->first_hole = list[i].size;
            row->largest_off = list[i].off;
            row->largest_index = 0;
            idx = 0;
        } else {
            row = &rows[*rows_n - 1];
            idx = row->base.holes;
            row->base.pairs++;
            row->base.mergeable +=
                list[i - 1].size < list[i].size
                    ? list[i - 1].size : list[i].size;
            if (list[i].size > row->base.largest_hole) {
                row->largest_off = list[i].off;
                row->largest_index = idx;
            }
        }
        row->base.holes++;
        row->base.total += list[i].size;
        if (list[i].size > row->base.largest_hole)
            row->base.largest_hole = list[i].size;
        row->base.stranded =
            row->base.total - row->base.largest_hole;
        row->last_hole = list[i].size;
        row->hole_seq_sum += list[i].size * (uint64_t)(idx + 1);
    }
}

static inline int uk_mem_pool_migrate_split_ordered_ex10(
    uk_mem_pool *dst, uk_mem_pool *src, int order_mode,
    uk_mem_split_exec_ledger *ledger,
    uk_mem_split_entry_detail2 *details, size_t details_cap,
    size_t *details_n, uk_mem_split_hole_ledger *holes,
    uk_mem_hole_entry *before, size_t before_cap, size_t *before_n,
    uk_mem_hole_entry *after, size_t after_cap, size_t *after_n,
    uk_mem_hole_merge_ledger *merge,
    uk_mem_hole_servable_ledger *serv,
    uk_mem_hole_run_detail3 *before_runs, size_t before_runs_cap,
    size_t *before_runs_n,
    uk_mem_hole_run_detail3 *after_runs, size_t after_runs_cap,
    size_t *after_runs_n) { /* phase23 */
    if (!dst || !src || !before || !before_runs || !before_runs_n ||
        !after_runs || !after_runs_n ||
        after_runs_cap < after_cap)
        return UK_MEM_E_INVAL;
    size_t bn = uk_mem_pool_hole_list18(dst, before, before_cap);
    if (bn > before_cap ||
        before_runs_cap < uk_mem_hole_run_count21(before, bn))
        return UK_MEM_E_INVAL;
    uk_mem_hole_run_detail2 scratch_b[before_cap ? before_cap : 1];
    uk_mem_hole_run_detail2 scratch_a[after_cap ? after_cap : 1];
    size_t scratch_bn = 0, scratch_an = 0;
    int rc = uk_mem_pool_migrate_split_ordered_ex9(
        dst, src, order_mode, ledger, details, details_cap,
        details_n, holes, before, before_cap, before_n, after,
        after_cap, after_n, merge, serv,
        scratch_b, before_cap, &scratch_bn,
        scratch_a, after_cap, &scratch_an);
    if (before_n && *before_n <= before_cap)
        uk_mem_hole_run_scan23(before, *before_n, before_runs,
                               before_runs_n);
    if (after_n && *after_n <= after_cap)
        uk_mem_hole_run_scan23(after, *after_n, after_runs,
                               after_runs_n);
    return rc;
}

/* phase23 return/manage: ladder face (phase22 ex10) plus
 * promoted entries grouped per rung (count/bytes/waited sum and
 * max) and the deferred waited distribution per rung beside the
 * phase22 deferred grouping. Row capacities checked before any
 * mutation. */
typedef struct {
    uk_mem_ladder_deferred_rung22 base; /* phase23 */
    uint64_t waited_sum, waited_max;
} uk_mem_ladder_deferred_rung23;

typedef struct {
    size_t rung; /* phase23 */
    size_t promoted;
    uint64_t promoted_bytes;
    uint64_t waited_sum, waited_max;
} uk_mem_ladder_promoted_rung23;

static inline int uk_mem_deferq_stamped_pressure_ladder_ex11(
    uk_mem_deferq_stamped *sq, const uk_mem_watermark_rung_ex *rungs,
    size_t nrungs, uint64_t now, uk_mem_ladder_rung_ledger4 *details,
    size_t details_cap, uk_mem_ladder_ledger *ledger,
    uk_mem_promoted_entry *prom, size_t prom_cap, size_t *prom_n,
    uk_mem_deferred_entry *def, size_t def_cap,
    size_t *def_n, uk_mem_evicted_entry *ev, size_t ev_cap,
    size_t *ev_n, uk_mem_ladder_exempt_ledger *exempt,
    uk_mem_ladder_exempt_rung *xrungs, size_t xrungs_cap,
    uk_mem_ladder_exempt_invariant *inv,
    uk_mem_ladder_deferred_rung23 *drungs, size_t drungs_cap,
    uk_mem_ladder_promoted_rung23 *prungs, size_t prungs_cap) {
    if (!drungs || drungs_cap < nrungs ||
        !prungs || prungs_cap < nrungs)
        return UK_MEM_E_INVAL;
    uk_mem_ladder_deferred_rung22 scratch[nrungs ? nrungs : 1];
    int rc = uk_mem_deferq_stamped_pressure_ladder_ex10( /* phase23 */
        sq, rungs, nrungs, now, details, details_cap, ledger,
        prom, prom_cap, prom_n, def, def_cap, def_n, ev, ev_cap,
        ev_n, exempt, xrungs, xrungs_cap, inv, scratch, nrungs);
    for (size_t i = 0; i < nrungs; i++) {
        memset(&drungs[i], 0, sizeof(drungs[i]));
        drungs[i].base = scratch[i];
        memset(&prungs[i], 0, sizeof(prungs[i]));
        prungs[i].rung = i;
    }
    if (rc == 0 && def && def_n) {
        for (size_t i = 0; i < *def_n; i++) {
            if (def[i].rung >= nrungs) continue;
            drungs[def[i].rung].waited_sum += def[i].waited;
            if (def[i].waited > drungs[def[i].rung].waited_max)
                drungs[def[i].rung].waited_max = def[i].waited;
        }
    }
    if (rc == 0 && prom && prom_n) {
        for (size_t i = 0; i < *prom_n; i++) {
            if (prom[i].rung >= nrungs) continue;
            prungs[prom[i].rung].promoted++;
            prungs[prom[i].rung].promoted_bytes += prom[i].size;
            prungs[prom[i].rung].waited_sum += prom[i].waited;
            if (prom[i].waited > prungs[prom[i].rung].waited_max)
                prungs[prom[i].rung].waited_max = prom[i].waited;
        }
    }
    return rc;
}

/* phase23 use/manage/return: chunked freeze lineage (phase22
 * ex3) plus per-retained-source unattributed bounds: dropped
 * kind totals are exact, but no retained source can be charged
 * any of them, so each source row names only the honest bound
 * [0, kind total] with attribution_known=0 whenever anything
 * dropped (known=1 with zero bounds when nothing dropped).
 * Bounds capacity must cover the lineage capacity, checked
 * before the read. */
typedef struct {
    uint64_t src_id; /* phase23 */
    uint64_t lower_total, upper_total;
    uint64_t upper_started, upper_completed, upper_aborted;
    int attribution_known;
} uk_mem_freeze_source_bound23;

static inline int uk_mem_chunk_freeze_lineage_ex4(
    const uk_mem_chunk_freeze_history *hist,
    uk_mem_freeze_lineage *lin, size_t lin_cap, size_t *lin_n,
    uk_mem_freeze_lineage_window *win,
    uk_mem_freeze_dropped_attribution *attr,
    uk_mem_freeze_unattributed_kinds22 *kinds,
    uk_mem_freeze_source_bound23 *bounds, size_t bounds_cap,
    size_t *bounds_n) { /* phase23 */
    if (!bounds || !bounds_n || bounds_cap < lin_cap)
        return UK_MEM_E_INVAL;
    int rc = uk_mem_chunk_freeze_lineage_ex3(hist, lin, lin_cap,
                                             lin_n, win, attr,
                                             kinds);
    if (rc != 0) return rc;
    *bounds_n = *lin_n;
    for (size_t i = 0; i < *lin_n; i++) {
        memset(&bounds[i], 0, sizeof(bounds[i]));
        bounds[i].src_id = lin[i].src_id;
        bounds[i].lower_total = 0;
        bounds[i].upper_total = kinds->total;
        bounds[i].upper_started = kinds->started;
        bounds[i].upper_completed = kinds->completed;
        bounds[i].upper_aborted = kinds->aborted;
        bounds[i].attribution_known =
            attr->dropped_attribution_known;
    }
    return 0;
}

/* phase23 calculate/manage: arena-set plan comparison (phase22
 * twelve rows) plus quota-first no-fit attribution per row:
 * reason names fits / quota-first (quota refuses, checked
 * before frag) / frag-only, both_fail keeps the conjunction
 * visible instead of hiding it behind the first reason, and
 * unplaced counts handles the strategy could not land. Zero
 * mutation, same as compare22. */
#define UK_MEM_PLAN23_FITS 0 /* phase23 */
#define UK_MEM_PLAN23_QUOTA_FIRST 1
#define UK_MEM_PLAN23_FRAG 2

typedef struct {
    uk_mem_set_plan_compare_row22 base; /* phase23 */
    int reason;
    int quota_first;
    int both_fail;
    size_t unplaced;
} uk_mem_set_plan_compare_row23;

static inline int uk_mem_arena_set_migrate_split_plan_compare23(
    uk_mem_arena_set *dst_set, uk_mem_arena_set *src_set,
    const uk_mem_set_handle *handles, size_t n,
    uint64_t seed, uk_mem_set_plan_compare_row23 *rows,
    size_t rows_cap, uk_mem_set_placement *placements,
    size_t placements_cap) { /* phase23 */
    if (!rows || rows_cap < 12 || !placements ||
        placements_cap < n)
        return UK_MEM_E_INVAL;
    uk_mem_set_plan_compare_row22 scratch[12];
    int rc = uk_mem_arena_set_migrate_split_plan_compare22(
        dst_set, src_set, handles, n, seed, scratch, 12,
        placements, placements_cap);
    if (rc != 0) return rc;
    for (int i = 0; i < 12; i++) {
        memset(&rows[i], 0, sizeof(rows[i]));
        rows[i].base = scratch[i];
        rows[i].quota_first = !scratch[i].plan.fits_quota;
        rows[i].both_fail = !scratch[i].plan.fits_quota &&
                            !scratch[i].plan.fits_frag;
        rows[i].reason = rows[i].quota_first
            ? UK_MEM_PLAN23_QUOTA_FIRST
            : (!scratch[i].plan.fits_frag ? UK_MEM_PLAN23_FRAG
                                          : UK_MEM_PLAN23_FITS);
        rows[i].unplaced = n >= scratch[i].placed
            ? n - scratch[i].placed : 0;
    }
    return 0;
}

#endif /* UK_MEM_CUMR_H */
