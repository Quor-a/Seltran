/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uk_nt_bridge.h -- Windows NT Object Manager <-> Native API
 * bridge, phase7 (WINDOWS-NT-OBJECT-REGISTRY-phase7).
 *
 * Clean-room from public NT semantics only; no Microsoft /
 * ReactOS / Wine code copied.
 *
 * Why this header exists: src/uk_nt_native.h (NT Native API) and
 * src/uk_nt_object_registry.h (Object Manager + registry) grew
 * in parallel and collide in one translation unit.  Phase6
 * counted "21 uk_nt_* symbols"; the full collision census at
 * phase7 is larger and is recorded honestly here:
 *   - 19 function names (uk_nt_close, uk_nt_create_file,
 *     uk_nt_read_file, uk_nt_write_file, uk_nt_delete_file,
 *     uk_nt_create_event, uk_nt_open_event, uk_nt_set_event,
 *     uk_nt_reset_event, uk_nt_create_mutant, uk_nt_open_mutant,
 *     uk_nt_release_mutant, uk_nt_create_semaphore,
 *     uk_nt_open_semaphore, uk_nt_release_semaphore,
 *     uk_nt_create_section, uk_nt_open_section,
 *     uk_nt_query_section, uk_nt_duplicate_object);
 *   - 3 typedefs (uk_ntstatus, uk_nt_handle, uk_nt_handle_entry);
 *   - 32 macros (UK_STATUS_* subset, UK_FILE_* dispositions,
 *     UK_PAGE_* subset, UK_OBJ_PERMANENT/CASE_INSENSITIVE,
 *     UK_NT_MAX_HANDLES, UK_NT_PATH_MAX, UK_NT_SUCCESS);
 *   - 5 object-type constants that are an enum on the Native
 *     side and macros with DIFFERENT values on the Object side
 *     (UK_NT_OBJ_FILE/EVENT/MUTANT/SEMAPHORE/SECTION).
 * Two divergences make a naive double-include actively wrong,
 * not just noisy: UK_NT_PATH_MAX is 256 (Native) vs 1024
 * (Object), and the object-type values differ.  Most other
 * colliding macros carry identical public values.
 *
 * Bridge mechanism (no source edits to either header, zero
 * deletion):
 *   1. include uk_nt_native.h first -- Native keeps every
 *      uk_nt_* / UK_* name, it is the consumer-facing ABI;
 *   2. #undef the 32 colliding macros (macro names in a #define
 *      directive are not macro-expanded, so renaming them by
 *      pre-definition cannot work; undefining after the Native
 *      header has been preprocessed does not affect it);
 *   3. rename the Object side's colliding functions/typedefs to
 *      uk_nto_* by macro for the duration of its inclusion
 *      (identifiers in code do macro-expand, definitions and
 *      internal call sites rename consistently);
 *   4. include uk_nt_object_registry.h;
 *   5. drop the rename macros and restore the Native macro
 *      definitions, so code after this header sees exactly the
 *      Native ABI.  Object-only macros (UK_STATUS_NOT_SUPPORTED,
 *      UK_NT_OBJ_DIRECTORY, UK_REG_*, ...) stay visible with
 *      their Object values; the five colliding object types are
 *      re-exported as UK_NTO_OBJ_* with Object values, and the
 *      Native enum constants become visible again.
 *
 * True wiring offered to NT Native / PE consumers (uk_ntb_*):
 * one context owns both a Native process and an Object
 * namespace over the SAME guest rootfs.  DOS/Win32 file paths
 * are validated and translated through the Object namespace
 * first (only C: exists, D: is OBJECT_NAME_NOT_FOUND, ".."
 * escape above the volume root is ACCESS_DENIED -- the Native
 * path normalizer alone would silently strip any drive
 * letter), then served by the Native NtCreateFile face with a
 * canonical \??\C:\... name and rootfs write-through.  The
 * registry face (absent from the Native header) is exposed to
 * the same consumer through the Object namespace.
 *
 * Boundaries (honest): single process / single thread; the two
 * handle tables stay distinct (Native uk_nt_handle vs Object
 * uk_nto_handle, never interchangeable); synchronization
 * objects are NOT cross-wired between the two stores (an event
 * created on one side does not signal the other -- no fake
 * sync); files created on the Object side after attach are not
 * re-imported into the Native in-memory store (Native rootfs
 * mirror boundary); --distro windows entry and the PE loader
 * do not include this header yet, the real-device installed
 * build still has no NT entry, and this does not claim Windows
 * programs run.  SELinux policy is allow-only (would-deny is a
 * recorded finding, access still granted).  Write/read/delete
 * are fully retained.
 */
#ifndef UK_NT_BRIDGE_H
#define UK_NT_BRIDGE_H

/* 1. Native API first: it keeps the consumer-facing names. */
#include "uk_nt_native.h"

/* 2. Drop colliding macros so the Object header can define its
 *    own (identical public values except UK_NT_PATH_MAX). */
#undef UK_FILE_CREATE
#undef UK_FILE_OPEN
#undef UK_FILE_OPEN_IF
#undef UK_FILE_OVERWRITE
#undef UK_FILE_OVERWRITE_IF
#undef UK_FILE_SUPERSEDE
#undef UK_NT_MAX_HANDLES
#undef UK_NT_PATH_MAX
#undef UK_NT_SUCCESS
#undef UK_OBJ_CASE_INSENSITIVE
#undef UK_OBJ_PERMANENT
#undef UK_PAGE_EXECUTE_READ
#undef UK_PAGE_EXECUTE_READWRITE
#undef UK_PAGE_NOACCESS
#undef UK_PAGE_READONLY
#undef UK_PAGE_READWRITE
#undef UK_STATUS_ABANDONED
#undef UK_STATUS_ACCESS_DENIED
#undef UK_STATUS_BUFFER_OVERFLOW
#undef UK_STATUS_BUFFER_TOO_SMALL
#undef UK_STATUS_INVALID_HANDLE
#undef UK_STATUS_INVALID_PARAMETER
#undef UK_STATUS_MUTANT_NOT_OWNED
#undef UK_STATUS_NO_SUCH_FILE
#undef UK_STATUS_OBJECT_NAME_COLLISION
#undef UK_STATUS_OBJECT_NAME_EXISTS
#undef UK_STATUS_OBJECT_NAME_INVALID
#undef UK_STATUS_OBJECT_NAME_NOT_FOUND
#undef UK_STATUS_OBJECT_PATH_NOT_FOUND
#undef UK_STATUS_SEMAPHORE_LIMIT_EXCEEDED
#undef UK_STATUS_SUCCESS
#undef UK_STATUS_TIMEOUT

/* 3. Rename Object-side colliding functions/typedefs. */
#define uk_ntstatus          uk_nto_status
#define uk_nt_handle         uk_nto_handle
#define uk_nt_handle_entry   uk_nto_handle_entry
#define uk_nt_close              uk_nto_close
#define uk_nt_create_event       uk_nto_create_event
#define uk_nt_create_file        uk_nto_create_file
#define uk_nt_create_mutant      uk_nto_create_mutant
#define uk_nt_create_section     uk_nto_create_section
#define uk_nt_create_semaphore   uk_nto_create_semaphore
#define uk_nt_delete_file        uk_nto_delete_file
#define uk_nt_duplicate_object   uk_nto_duplicate_object
#define uk_nt_open_event         uk_nto_open_event
#define uk_nt_open_mutant        uk_nto_open_mutant
#define uk_nt_open_section       uk_nto_open_section
#define uk_nt_open_semaphore     uk_nto_open_semaphore
#define uk_nt_query_section      uk_nto_query_section
#define uk_nt_read_file          uk_nto_read_file
#define uk_nt_release_mutant     uk_nto_release_mutant
#define uk_nt_release_semaphore  uk_nto_release_semaphore
#define uk_nt_reset_event        uk_nto_reset_event
#define uk_nt_set_event          uk_nto_set_event
#define uk_nt_write_file         uk_nto_write_file

/* 4. Object Manager + registry, renamed where it collides. */
#include "uk_nt_object_registry.h"

/* 5a. Drop the rename macros. */
#undef uk_ntstatus
#undef uk_nt_handle
#undef uk_nt_handle_entry
#undef uk_nt_close
#undef uk_nt_create_event
#undef uk_nt_create_file
#undef uk_nt_create_mutant
#undef uk_nt_create_section
#undef uk_nt_create_semaphore
#undef uk_nt_delete_file
#undef uk_nt_duplicate_object
#undef uk_nt_open_event
#undef uk_nt_open_mutant
#undef uk_nt_open_section
#undef uk_nt_open_semaphore
#undef uk_nt_query_section
#undef uk_nt_read_file
#undef uk_nt_release_mutant
#undef uk_nt_release_semaphore
#undef uk_nt_reset_event
#undef uk_nt_set_event
#undef uk_nt_write_file

/* 5b. Object object-type values under UK_NTO_OBJ_*; undefining
 *     the Object macros exposes the Native enum again. */
/* Literal values, not macro aliases: an alias body would
 * re-expand after the Native macros are restored below and
 * silently take Native values (UK_NT_PATH_MAX 256, not 1024). */
#define UK_NTO_OBJ_FILE      3
#define UK_NTO_OBJ_EVENT     5
#define UK_NTO_OBJ_MUTANT    6
#define UK_NTO_OBJ_SEMAPHORE 7
#define UK_NTO_OBJ_SECTION   10
#define UK_NTO_PATH_MAX      1024
#define UK_NTO_MAX_HANDLES   256
#undef UK_NT_OBJ_FILE
#undef UK_NT_OBJ_EVENT
#undef UK_NT_OBJ_MUTANT
#undef UK_NT_OBJ_SEMAPHORE
#undef UK_NT_OBJ_SECTION

/* 5c. Restore the Native macro ABI for everything after us. */
#undef UK_FILE_CREATE
#undef UK_FILE_OPEN
#undef UK_FILE_OPEN_IF
#undef UK_FILE_OVERWRITE
#undef UK_FILE_OVERWRITE_IF
#undef UK_FILE_SUPERSEDE
#undef UK_NT_MAX_HANDLES
#undef UK_NT_PATH_MAX
#undef UK_NT_SUCCESS
#undef UK_OBJ_CASE_INSENSITIVE
#undef UK_OBJ_PERMANENT
#undef UK_PAGE_EXECUTE_READ
#undef UK_PAGE_EXECUTE_READWRITE
#undef UK_PAGE_NOACCESS
#undef UK_PAGE_READONLY
#undef UK_PAGE_READWRITE
#undef UK_STATUS_ABANDONED
#undef UK_STATUS_ACCESS_DENIED
#undef UK_STATUS_BUFFER_OVERFLOW
#undef UK_STATUS_BUFFER_TOO_SMALL
#undef UK_STATUS_INVALID_HANDLE
#undef UK_STATUS_INVALID_PARAMETER
#undef UK_STATUS_MUTANT_NOT_OWNED
#undef UK_STATUS_NO_SUCH_FILE
#undef UK_STATUS_OBJECT_NAME_COLLISION
#undef UK_STATUS_OBJECT_NAME_EXISTS
#undef UK_STATUS_OBJECT_NAME_INVALID
#undef UK_STATUS_OBJECT_NAME_NOT_FOUND
#undef UK_STATUS_OBJECT_PATH_NOT_FOUND
#undef UK_STATUS_SEMAPHORE_LIMIT_EXCEEDED
#undef UK_STATUS_SUCCESS
#undef UK_STATUS_TIMEOUT

#define UK_STATUS_SUCCESS               ((uk_ntstatus)0x00000000)
#define UK_STATUS_TIMEOUT               ((uk_ntstatus)0x00000102)
#define UK_STATUS_BUFFER_OVERFLOW       ((uk_ntstatus)0x80000005)
#define UK_STATUS_INVALID_HANDLE        ((uk_ntstatus)0xC0000008)
#define UK_STATUS_INVALID_PARAMETER     ((uk_ntstatus)0xC000000D)
#define UK_STATUS_NO_SUCH_FILE          ((uk_ntstatus)0xC000000F)
#define UK_STATUS_ACCESS_DENIED         ((uk_ntstatus)0xC0000022)
#define UK_STATUS_OBJECT_NAME_INVALID   ((uk_ntstatus)0xC0000033)
#define UK_STATUS_OBJECT_NAME_NOT_FOUND ((uk_ntstatus)0xC0000034)
#define UK_STATUS_OBJECT_NAME_COLLISION ((uk_ntstatus)0xC0000035)
#define UK_STATUS_OBJECT_PATH_NOT_FOUND ((uk_ntstatus)0xC000003A)
#define UK_STATUS_BUFFER_TOO_SMALL      ((uk_ntstatus)0xC0000023)
#define UK_STATUS_OBJECT_NAME_EXISTS    ((uk_ntstatus)0x40000000)
#define UK_STATUS_ABANDONED             ((uk_ntstatus)0x00000080)
#define UK_STATUS_MUTANT_NOT_OWNED      ((uk_ntstatus)0xC0000046)
#define UK_STATUS_SEMAPHORE_LIMIT_EXCEEDED ((uk_ntstatus)0xC0000047)
#define UK_NT_SUCCESS(s) ((s) >= 0)
#define UK_OBJ_PERMANENT         0x10u
#define UK_OBJ_CASE_INSENSITIVE  0x40u
#define UK_FILE_SUPERSEDE    0u
#define UK_FILE_CREATE       2u
#define UK_FILE_OPEN         1u
#define UK_FILE_OPEN_IF      3u
#define UK_FILE_OVERWRITE    4u
#define UK_FILE_OVERWRITE_IF 5u
#define UK_PAGE_NOACCESS          0x01u
#define UK_PAGE_READONLY          0x02u
#define UK_PAGE_READWRITE         0x04u
#define UK_PAGE_EXECUTE_READ      0x20u
#define UK_PAGE_EXECUTE_READWRITE 0x40u
#define UK_NT_MAX_HANDLES 256
#define UK_NT_PATH_MAX    256

/* ================= consumer wiring (uk_ntb_*) ================= */

typedef struct {
    uk_nt_process proc;   /* Native API process (consumer ABI) */
    uk_nt_ns ns;          /* Object Manager namespace + registry */
    int ready;
    long stat_dos_create;     /* DOS creates served via bridge */
    long stat_dos_refused;    /* DOS paths refused by namespace */
    long stat_reg_access;     /* registry reads/writes via bridge */
} uk_ntb_context;

/* Bring both faces up over one guest rootfs.  The Object
 * namespace records the rootfs as \Device\HarddiskVolume1; the
 * Native process attaches the same directory as its
 * write-through mirror (existing host tree imported). */
static inline __attribute__((unused)) uk_ntstatus
uk_ntb_init(uk_ntb_context *ctx, const char *rootfs, uint32_t pid)
{
    if (!ctx || !rootfs || !*rootfs)
        return UK_STATUS_INVALID_PARAMETER;
    memset(ctx, 0, sizeof *ctx);
    uk_nto_status ost = uk_nt_ns_init(&ctx->ns, rootfs);
    if (ost != 0) return (uk_ntstatus)ost;
    uk_nt_process_init(&ctx->proc, pid);
    uk_ntstatus st = uk_nt_set_rootfs(&ctx->proc, rootfs);
    if (!UK_NT_SUCCESS(st)) {
        uk_nt_ns_destroy(&ctx->ns);
        return st;
    }
    ctx->ready = 1;
    return UK_STATUS_SUCCESS;
}

static inline __attribute__((unused)) void
uk_ntb_destroy(uk_ntb_context *ctx)
{
    if (!ctx || !ctx->ready) return;
    uk_nt_ns_destroy(&ctx->ns);
    ctx->ready = 0;
}

/* DOS/Win32 path -> host path, through the Object namespace
 * (phase6 consumer face).  Refusals are counted, never clamped. */
static inline __attribute__((unused)) uk_ntstatus
uk_ntb_translate_dos_path(uk_ntb_context *ctx, const char *dos_path,
                          char *out, size_t cap)
{
    if (!ctx || !ctx->ready) return UK_STATUS_INVALID_PARAMETER;
    uk_nto_status ost =
        uk_nt_consumer_translate_dos_path(&ctx->ns, dos_path, out, cap);
    if (ost != 0) ctx->stat_dos_refused++;
    return (uk_ntstatus)ost;
}

/* Create/open a file by DOS/Win32 path for a Native/PE
 * consumer: the Object namespace validates and translates the
 * path (only C:, no volume escape), then the Native
 * NtCreateFile face serves it under the canonical \??\C:\ name
 * with rootfs write-through.  The returned handle is a Native
 * handle, usable with uk_nt_write_file/uk_nt_read_file/
 * uk_nt_close from uk_nt_native.h. */
static inline __attribute__((unused)) uk_ntstatus
uk_ntb_create_file_dos(uk_ntb_context *ctx, const char *dos_path,
                       uint32_t desired_access, uint32_t share_access,
                       uint32_t disposition, uk_nt_handle *out_handle)
{
    if (!ctx || !ctx->ready || !dos_path || !out_handle)
        return UK_STATUS_INVALID_PARAMETER;
    *out_handle = 0;
    char host[UK_NTO_PATH_MAX];
    uk_ntstatus st =
        uk_ntb_translate_dos_path(ctx, dos_path, host, sizeof host);
    if (!UK_NT_SUCCESS(st)) return st;
    /* host is <rootfs>/<rel>; rebuild the canonical NT name. */
    const char *root = ctx->ns.rootfs;
    size_t rl = strlen(root);
    if (strncmp(host, root, rl) != 0 ||
        (host[rl] && host[rl] != '/'))
        return UK_STATUS_OBJECT_PATH_NOT_FOUND;
    const char *rel = host + rl;
    while (*rel == '/') rel++;
    if (!*rel) return UK_STATUS_OBJECT_NAME_INVALID;
    uint16_t wide[UK_NT_PATH_MAX];
    char nt[UK_NT_PATH_MAX];
    int w = snprintf(nt, sizeof nt, "\\??\\C:\\%s", rel);
    if (w < 0 || (size_t)w >= sizeof nt)
        return UK_STATUS_OBJECT_NAME_INVALID;
    size_t nl = strlen(nt);
    if (nl >= UK_NT_PATH_MAX) return UK_STATUS_OBJECT_NAME_INVALID;
    for (size_t i = 0; i < nl; i++) {
        if (nt[i] == '/') nt[i] = '\\';
        wide[i] = (uint16_t)(uint8_t)nt[i];
    }
    uk_nt_unicode_string us;
    us.length = (uint16_t)(nl * 2);
    us.maximum_length = (uint16_t)(nl * 2);
    us.buffer = wide;
    uk_nt_object_attributes oa;
    memset(&oa, 0, sizeof oa);
    oa.length = sizeof oa;
    oa.object_name = &us;
    uk_nt_io_status_block iosb;
    st = uk_nt_create_file(&ctx->proc, out_handle, desired_access,
                           &oa, &iosb, 0, share_access, disposition,
                           0);
    if (UK_NT_SUCCESS(st)) ctx->stat_dos_create++;
    return st;
}

/* Delete a file by DOS/Win32 path: namespace validation first,
 * then the Native delete face (delete-on-close + rootfs
 * unlink). */
static inline __attribute__((unused)) uk_ntstatus
uk_ntb_delete_file_dos(uk_ntb_context *ctx, const char *dos_path)
{
    if (!ctx || !ctx->ready || !dos_path)
        return UK_STATUS_INVALID_PARAMETER;
    char host[UK_NTO_PATH_MAX];
    uk_ntstatus st =
        uk_ntb_translate_dos_path(ctx, dos_path, host, sizeof host);
    if (!UK_NT_SUCCESS(st)) return st;
    const char *root = ctx->ns.rootfs;
    size_t rl = strlen(root);
    if (strncmp(host, root, rl) != 0 ||
        (host[rl] && host[rl] != '/'))
        return UK_STATUS_OBJECT_PATH_NOT_FOUND;
    const char *rel = host + rl;
    while (*rel == '/') rel++;
    if (!*rel) return UK_STATUS_OBJECT_NAME_INVALID;
    uint16_t wide[UK_NT_PATH_MAX];
    char nt[UK_NT_PATH_MAX];
    int w = snprintf(nt, sizeof nt, "\\??\\C:\\%s", rel);
    if (w < 0 || (size_t)w >= sizeof nt)
        return UK_STATUS_OBJECT_NAME_INVALID;
    size_t nl = strlen(nt);
    for (size_t i = 0; i < nl; i++) {
        if (nt[i] == '/') nt[i] = '\\';
        wide[i] = (uint16_t)(uint8_t)nt[i];
    }
    uk_nt_unicode_string us;
    us.length = (uint16_t)(nl * 2);
    us.maximum_length = (uint16_t)(nl * 2);
    us.buffer = wide;
    uk_nt_object_attributes oa;
    memset(&oa, 0, sizeof oa);
    oa.length = sizeof oa;
    oa.object_name = &us;
    return uk_nt_delete_file(&ctx->proc, &oa);
}

/* Registry face for the Native/PE consumer (the Native header
 * has no registry): DWORD value under \Registry\Machine\<key>,
 * created on write, read back through the Object namespace.
 * Write/read/delete retained via the Object registry faces. */
static inline __attribute__((unused)) uk_ntstatus
uk_ntb_reg_set_dword(uk_ntb_context *ctx, const char *key,
                     const char *value_name, uint32_t value)
{
    if (!ctx || !ctx->ready || !key || !value_name)
        return UK_STATUS_INVALID_PARAMETER;
    char path[UK_NTO_PATH_MAX];
    int w = snprintf(path, sizeof path, "\\Registry\\Machine\\%s", key);
    if (w < 0 || (size_t)w >= sizeof path)
        return UK_STATUS_OBJECT_NAME_INVALID;
    uk_nto_handle kh = 0;
    uk_nto_status ost = uk_nt_create_key(&ctx->ns, &kh, 0, path, NULL);
    if (ost != 0) return (uk_ntstatus)ost;
    ost = uk_nt_set_value_key(&ctx->ns, kh, value_name, UK_REG_DWORD,
                              &value, sizeof value);
    uk_nto_close(&ctx->ns, kh);
    if (ost == 0) ctx->stat_reg_access++;
    return (uk_ntstatus)ost;
}

static inline __attribute__((unused)) uk_ntstatus
uk_ntb_reg_get_dword(uk_ntb_context *ctx, const char *key,
                     const char *value_name, uint32_t *value_out)
{
    if (!ctx || !ctx->ready || !key || !value_name || !value_out)
        return UK_STATUS_INVALID_PARAMETER;
    char path[UK_NTO_PATH_MAX];
    int w = snprintf(path, sizeof path, "\\Registry\\Machine\\%s", key);
    if (w < 0 || (size_t)w >= sizeof path)
        return UK_STATUS_OBJECT_NAME_INVALID;
    uk_nto_handle kh = 0;
    uk_nto_status ost = uk_nt_open_key(&ctx->ns, &kh, 0, path);
    if (ost != 0) return (uk_ntstatus)ost;
    uint32_t type = 0, size = sizeof *value_out;
    ost = uk_nt_query_value_key(&ctx->ns, kh, value_name, &type,
                                value_out, sizeof *value_out, &size);
    uk_nto_close(&ctx->ns, kh);
    if (ost == 0 && (type != UK_REG_DWORD || size != sizeof *value_out))
        return UK_STATUS_OBJECT_TYPE_MISMATCH;
    if (ost == 0) ctx->stat_reg_access++;
    return (uk_ntstatus)ost;
}

#endif /* UK_NT_BRIDGE_H */
