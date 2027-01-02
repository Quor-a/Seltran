/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uk_nt_object_registry.h -- Windows NT Object Manager + registry
 * true execution, phase1.
 *
 * Clean-room from public NT semantics only (NTSTATUS codes, object
 * namespace layout, REG_* value types and Nt* service shapes are
 * public ABI facts; no Microsoft/ReactOS/Wine code copied).  This
 * is the C-side true implementation the Python models
 * (tools/windows_nt_kernel_model.py, windows_complete_os_model.py)
 * only modelled: a real object namespace tree rooted at "\", with
 * \Device\HarddiskVolume1 backed by a caller-supplied guest rootfs
 * directory, \DosDevices\C: and \??\C: symbolic links, a handle
 * table with real object reference/handle counts, and an in-memory
 * registry hive under \Registry\Machine / \Registry\User with
 * NtCreateKey/NtOpenKey/NtSetValueKey/NtQueryValueKey/
 * NtDeleteValueKey/NtDeleteKey/NtEnumerateKey/NtEnumerateValueKey
 * read/write/delete semantics.
 *
 * File objects prove the namespace->rootfs translation for real:
 * NtCreateFile resolves the NT path through symbolic links to a
 * host path under the guest rootfs and opens a real host fd;
 * NtWriteFile/NtReadFile move real bytes; NtDeleteFile unlinks.
 * Path escape above the rootfs (".." past the volume root) is
 * refused loudly and counted, never clamped.
 *
 * Phase2 adds: synchronization objects (event/mutant/semaphore
 * with wait/set/reset/release true state), NtQueryDirectoryObject
 * enumeration, generic relative open (OBJ_OPENIF/OBJ_EXCLUSIVE),
 * NtQueryObject name reconstruction, NtRenameKey, and hive
 * save/load persistence in ukernel's own on-disk format (magic
 * UKNTHV1 -- explicitly NOT the Windows hive file format; corrupt
 * or truncated files are refused loudly, never partially faked).
 *
 * Phase3 adds: REG_LINK registry key symbolic links (open follows
 * to the target key, REG_OPTION_OPEN_LINK opens the link itself,
 * deleting a link never deletes its target), NtNotifyChangeKey
 * watch registration with true change detection (value set/delete,
 * subkey create/delete/rename and security-ledger changes fire
 * matching watches; poll form, no fake blocking), \ObjectTypes
 * populated with the seven object type objects, a security
 * descriptor ledger (owner SID + DACL ACEs recorded per object;
 * access check is ledger-only -- a would-deny is recorded as a
 * finding and access is still granted, SELinux allow-only per
 * project ruling, never enforced as a denial), and full key
 * query (counts, max name/value sizes, last-write sequence).
 *
 * Phase4 adds: Timer objects (notification/synchronization,
 * one-shot and periodic, real monotonic due times, waitable),
 * Section objects (named/anonymous, real file-backed shared
 * memory with per-view mmap protection, map/unmap/extend),
 * volatile registry keys (REG_OPTION_VOLATILE; a volatile subtree
 * is excluded from hive save), NtLoadKey/NtUnloadKey hive mount
 * points (a UKNTHV1 file grafted under a mount key, flushed back
 * to its own file, unloaded as a whole subtree), and
 * NtNotifyChangeKey linked to an event object (a matching change
 * signals the event as well as the poll watch).
 *
 * Boundaries (honest): single process / single thread (mutant
 * ownership/abandonment is modelled with explicit thread ids),
 * no security
 * descriptors (access masks are recorded, not enforced; SELinux
 * policy here is allow-only per project ruling -- a would-deny is
 * recorded as a finding and the operation is still granted), not
 * yet wired into a PE loader / NTDLL shim / --distro windows
 * entry.  Write/read/delete are fully retained.
 */
#ifndef UK_NT_OBJECT_REGISTRY_H
#define UK_NT_OBJECT_REGISTRY_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <time.h>

/* ---- public NTSTATUS codes (subset) ---- */
typedef int32_t uk_ntstatus;
#define UK_STATUS_SUCCESS                 ((uk_ntstatus)0x00000000)
#define UK_STATUS_OBJECT_NAME_EXISTS      ((uk_ntstatus)0x40000000)
#define UK_STATUS_BUFFER_OVERFLOW         ((uk_ntstatus)0x80000005)
#define UK_STATUS_INVALID_HANDLE          ((uk_ntstatus)0xC0000008)
#define UK_STATUS_INVALID_PARAMETER       ((uk_ntstatus)0xC000000D)
#define UK_STATUS_NO_SUCH_FILE            ((uk_ntstatus)0xC000000F)
#define UK_STATUS_ACCESS_DENIED           ((uk_ntstatus)0xC0000022)
#define UK_STATUS_BUFFER_TOO_SMALL        ((uk_ntstatus)0xC0000023)
#define UK_STATUS_OBJECT_NAME_INVALID     ((uk_ntstatus)0xC0000033)
#define UK_STATUS_OBJECT_NAME_NOT_FOUND   ((uk_ntstatus)0xC0000034)
#define UK_STATUS_OBJECT_NAME_COLLISION   ((uk_ntstatus)0xC0000035)
#define UK_STATUS_OBJECT_PATH_NOT_FOUND   ((uk_ntstatus)0xC000003A)
#define UK_STATUS_OBJECT_PATH_SYNTAX_BAD  ((uk_ntstatus)0xC000003B)
#define UK_STATUS_NOT_SUPPORTED           ((uk_ntstatus)0xC00000BB)
#define UK_STATUS_CANCELLED               ((uk_ntstatus)0xC0000120)
#define UK_STATUS_CANNOT_DELETE           ((uk_ntstatus)0xC0000121)
#define UK_STATUS_KEY_DELETED             ((uk_ntstatus)0xC000017C)
#define UK_STATUS_NO_MORE_ENTRIES         ((uk_ntstatus)0x8000001A)
#define UK_STATUS_TIMEOUT                 ((uk_ntstatus)0x00000102)
#define UK_STATUS_ABANDONED               ((uk_ntstatus)0x00000080)
#define UK_STATUS_MUTANT_NOT_OWNED        ((uk_ntstatus)0xC0000046)
#define UK_STATUS_SEMAPHORE_LIMIT_EXCEEDED ((uk_ntstatus)0xC0000047)
#define UK_STATUS_DATA_ERROR              ((uk_ntstatus)0xC000003E)
/* phase15: public STATUS_INVALID_IMAGE_FORMAT */
#define UK_STATUS_INVALID_IMAGE_FORMAT    ((uk_ntstatus)0xC000007B)
#define UK_NT_SUCCESS(s) ((s) >= 0)

/* ---- object types / attributes ---- */
#define UK_NT_OBJ_DIRECTORY 1
#define UK_NT_OBJ_SYMLINK   2
#define UK_NT_OBJ_FILE      3
#define UK_NT_OBJ_KEY       4
#define UK_NT_OBJ_EVENT     5
#define UK_NT_OBJ_MUTANT    6
#define UK_NT_OBJ_SEMAPHORE 7
#define UK_NT_OBJ_TYPE      8
#define UK_NT_OBJ_TIMER     9
#define UK_NT_OBJ_SECTION   10
#define UK_NT_OBJ_IOCOMPLETION 11
#define UK_NT_OBJ_JOB       12

#define UK_OBJ_INHERIT          0x00000002u
#define UK_OBJ_PERMANENT        0x00000010u
#define UK_OBJ_EXCLUSIVE        0x00000020u
#define UK_OBJ_CASE_INSENSITIVE 0x00000040u
#define UK_OBJ_OPENIF           0x00000080u

/* create dispositions (public values) */
#define UK_FILE_SUPERSEDE    0
#define UK_FILE_OPEN         1
#define UK_FILE_CREATE       2
#define UK_FILE_OPEN_IF      3
#define UK_FILE_OVERWRITE    4
#define UK_FILE_OVERWRITE_IF 5
#define UK_REG_OPTION_VOLATILE     0x00000001u
#define UK_REG_OPTION_CREATE_LINK  0x00000002u
#define UK_REG_OPTION_OPEN_LINK    0x00000008u
#define UK_REG_NOTIFY_CHANGE_NAME      0x00000001u
#define UK_REG_NOTIFY_CHANGE_ATTRIBUTES 0x00000002u
#define UK_REG_NOTIFY_CHANGE_LAST_SET  0x00000004u
#define UK_REG_NOTIFY_CHANGE_SECURITY  0x00000008u
#define UK_REG_CREATED_NEW_KEY     1
#define UK_REG_OPENED_EXISTING_KEY 2

/* registry value types (public values) */
#define UK_REG_NONE      0
#define UK_REG_SZ        1
#define UK_REG_EXPAND_SZ 2
#define UK_REG_BINARY    3
#define UK_REG_DWORD     4
#define UK_REG_LINK      6
#define UK_REG_MULTI_SZ  7
#define UK_REG_QWORD     11

/* page protection (public values, subset) */
#define UK_PAGE_NOACCESS          0x01u
#define UK_PAGE_READONLY          0x02u
#define UK_PAGE_READWRITE         0x04u
#define UK_PAGE_EXECUTE           0x10u
#define UK_PAGE_EXECUTE_READ      0x20u
#define UK_PAGE_EXECUTE_READWRITE 0x40u
/* phase12: copy-on-write page protections + section flags
 * (public values; guarded, the Native face defines the same) */
#ifndef UK_PAGE_WRITECOPY
#define UK_PAGE_WRITECOPY         0x08u
#endif
#ifndef UK_PAGE_EXECUTE_WRITECOPY
#define UK_PAGE_EXECUTE_WRITECOPY 0x80u
#endif
#ifndef UK_SEC_IMAGE
#define UK_SEC_IMAGE   0x01000000u
#endif
#ifndef UK_SEC_RESERVE
#define UK_SEC_RESERVE 0x04000000u
#endif
#ifndef UK_SEC_COMMIT
#define UK_SEC_COMMIT  0x08000000u
#endif
#ifndef UK_SEC_NOCACHE
#define UK_SEC_NOCACHE 0x10000000u
#endif

/* phase13: job completion-port notification messages
 * (public JOB_OBJECT_MSG_* values, subset) */
#define UK_JOB_MSG_END_OF_JOB_TIME      1u
#define UK_JOB_MSG_END_OF_PROCESS_TIME  2u
#define UK_JOB_MSG_ACTIVE_PROCESS_LIMIT 3u
#define UK_JOB_MSG_ACTIVE_PROCESS_ZERO  4u
#define UK_JOB_MSG_NEW_PROCESS          6u
#define UK_JOB_MSG_EXIT_PROCESS         7u
#define UK_JOB_MSG_PROCESS_MEMORY_LIMIT 9u
#define UK_JOB_MSG_JOB_MEMORY_LIMIT     10u
/* phase14: remaining public JOB_OBJECT_MSG_* values */
#define UK_JOB_MSG_ABNORMAL_EXIT_PROCESS 8u
#define UK_JOB_MSG_NOTIFICATION_LIMIT    11u

#define UK_NT_MAX_OBJECTS 1024
#define UK_NT_MAX_HANDLES 256
#define UK_NT_MAX_VALUES  256
#define UK_NT_NAME_MAX    128
#define UK_NT_PATH_MAX    1024

typedef struct uk_nt_value {
    char     name[UK_NT_NAME_MAX]; /* "" is the (Default) value */
    uint32_t type;
    uint8_t *data;
    uint32_t size;
} uk_nt_value;

typedef struct uk_nt_object {
    int      in_use;
    int      type;
    char     name[UK_NT_NAME_MAX];
    struct uk_nt_object *parent;
    struct uk_nt_object *children[128];
    int      nchildren;
    long     refcount;     /* namespace + handle references */
    long     handlecount;
    int      permanent;
    int      deleted;      /* key deleted while handles remain */
    char     symlink_target[UK_NT_PATH_MAX];
    char     host_path[UK_NT_PATH_MAX]; /* FILE: translated rootfs path */
    int      fd;           /* FILE: real host fd, -1 if none */
    uk_nt_value values[UK_NT_MAX_VALUES]; /* KEY */
    int      nvalues;
    /* synchronization objects (phase2) */
    int      signaled;     /* EVENT */
    int      manual_reset; /* EVENT: 1 manual, 0 auto */
    long     sync_count;   /* MUTANT recursion / SEMAPHORE count */
    long     sync_max;     /* SEMAPHORE maximum */
    long     owner_tid;    /* MUTANT owner thread id, 0 = none */
    int      abandoned;    /* MUTANT owner exited while owning */
    /* phase3 */
    int      is_link;      /* KEY: REG_LINK symbolic link key */
    char     link_target[UK_NT_PATH_MAX];
    long     last_write_seq; /* KEY: global change sequence */
    int      has_sd;
    char     sd_owner[64];
    struct { int allow; uint32_t mask; char sid[64]; } dacl[8];
    int      ndacl;
    /* phase4 */
    int      is_volatile;  /* KEY: excluded from hive save */
    int      is_mount;     /* KEY: NtLoadKey mount root */
    char     mount_source[UK_NT_PATH_MAX]; /* KEY mount: hive file */
    int      timer_armed;  /* TIMER */
    long long timer_due_ms;    /* TIMER: monotonic deadline */
    long     timer_period_ms;  /* TIMER: 0 = one-shot */
    size_t   section_size;     /* SECTION: backing size, fd = file */
    /* phase5 */
    struct { uintptr_t key; uintptr_t apc_context;
             uk_ntstatus status; size_t bytes; }
        iocp_queue[64];        /* IOCOMPLETION: FIFO packets */
    int      iocp_head, iocp_depth;
    long     iocp_concurrency; /* IOCOMPLETION: recorded, not enforced */
    long     job_pids[64];     /* JOB: assigned guest process ids */
    int      job_active;
    long     job_total_assigned, job_total_exited;
    long     job_active_limit; /* JOB: 0 = no limit */
    int      job_terminated;
    uint32_t job_exit_code;
    char     key_class[64];    /* KEY: class string, in-memory only */
    /* phase6 */
    struct uk_nt_object *file_iocp; /* FILE: associated IOCP */
    uintptr_t file_iocp_key;   /* FILE: completion key */
    uintptr_t timer_apc_context; /* TIMER: registered APC context */
    int      timer_apc_registered;
    int      timer_apc_pending;  /* TIMER: fired, awaiting delivery */
    long long job_cpu_limit_ms;    /* JOB: 0 = no limit */
    long long job_mem_limit_bytes; /* JOB: 0 = no limit */
    long long job_cpu_used_ms;     /* JOB: accounted totals */
    long long job_mem_used_bytes;
    long long job_pid_cpu[64];     /* JOB: per-pid accounting */
    long long job_pid_mem[64];
    /* phase11 */
    int      section_file_backed;  /* SECTION: fd is a guest file */
    int      job_limit_action;     /* JOB: 0 refuse, 1 terminate */
    uint32_t job_limit_exit_code;  /* JOB: limit-terminate code */
    /* phase12 */
    uint32_t section_sec_flags;    /* SECTION: UK_SEC_* at create */
    uint32_t section_page_protect; /* SECTION: protection ceiling */
    long long job_per_pid_cpu_limit_ms;    /* JOB: 0 = no limit */
    long long job_per_pid_mem_limit_bytes; /* JOB: 0 = no limit */
    uint32_t job_per_pid_exit_code;        /* JOB: single-kill code */
    long     job_killed_pids[64];          /* JOB: limit-killed pids */
    uint32_t job_killed_codes[64];
    int      job_killed_n;
    /* phase13 */
    struct uk_nt_object *job_iocp; /* JOB: notification port */
    uintptr_t job_iocp_key;        /* JOB: completion key */
    /* phase14 */
    long long job_notify_cpu_limit_ms; /* JOB: 0 = no limit */
    int      job_notify_limit_fired;   /* JOB: posted, re-arm
                                          by setting again */
    /* phase15 */
    long long job_notify_io_limit_bytes; /* JOB: 0 = no limit */
    int      job_notify_io_fired;      /* JOB: IO posted */
    long long job_io_used_bytes;       /* JOB: accounted IO */
    long     section_image_pe_offset;  /* SECTION: sniffed PE
                                          header offset, 0=none */
    uint32_t section_image_machine;    /* SECTION: COFF machine */
    uint32_t section_image_nsections;  /* SECTION: COFF count */
    /* phase16: parsed PE section table (first 16 recorded;
     * zero recorded when the table does not fit the file) */
    struct { char name[9]; uint32_t vsize, vaddr, raw_size;
             uint32_t raw_ptr, characteristics, protect; }
        section_image_sections[16];
    uint32_t section_image_sections_recorded;
    /* phase17 */
    long     iocp_active_consumers; /* IOCOMPLETION: leases */
    /* phase18 */
    long     iocp_consumer_tokens[64]; /* IOCOMPLETION: live
                                          token leases, 0=free */
    long     iocp_consumer_next_token; /* IOCOMPLETION: mint */
    int      iocp_consumer_cancel[64]; /* phase21: one-shot
                                          wait-cancel armed */
    long long job_io_rate_bytes;       /* JOB: 0 = no rate */
    long long job_io_rate_interval_ms; /* JOB: window length */
    long     job_io_rate_tolerance_pct;/* JOB: headroom % */
    long long job_io_rate_window_start_ms; /* JOB: window */
    long long job_io_rate_window_bytes;    /* JOB: in window */
    int      job_io_rate_window_started;   /* JOB: clock set */
    int      job_io_rate_fired;        /* JOB: posted/window */
    /* phase19: per-pid IO rate windows, keyed by guest pid
     * (independent of job_pids slot order; an entry survives
     * pid exit for query, accounting still needs a live pid) */
    long long job_io_rate_pp_bytes;       /* JOB: 0 = no rate */
    long long job_io_rate_pp_interval_ms; /* JOB: window len */
    long     job_io_rate_pp_tolerance_pct;/* JOB: headroom % */
    struct { long pid; long long window_start_ms;
             long long window_bytes; int started; int fired; }
        job_io_rate_pp[64];
    /* phase20: sliding-window IO rate ring (exact
     * (now-interval, now] sum; same-timestamp reports
     * coalesce; 64 live entries cap, loud refusal beyond) */
    long long job_io_rate_sw_bytes;       /* JOB: 0 = no rate */
    long long job_io_rate_sw_interval_ms; /* JOB: window len */
    long     job_io_rate_sw_tolerance_pct;/* JOB: headroom % */
    struct { long long ts_ms; long long bytes; }
        job_io_rate_sw[64];
    int      job_io_rate_sw_n;      /* JOB: ring entries */
    long long job_io_rate_sw_last_ms; /* JOB: last report */
    int      job_io_rate_sw_started;  /* JOB: clock set */
    int      job_io_rate_sw_fired;    /* JOB: over allowed */
    /* phase21: per-pid sliding-window IO rate.  Each pid
     * (16 slots) has its own exact (now-interval, now] sum
     * over one shared 64-entry tagged pool; same pid+ts
     * reports coalesce, a pid's expired entries are reclaimed
     * on its next report, pool/pid-table full is loud. */
    long long job_io_rate_swpp_bytes;
    long long job_io_rate_swpp_interval_ms;
    long     job_io_rate_swpp_tolerance_pct;
    struct { long pid; long long last_ms;
             int started; int fired; }
        job_io_rate_swpp_pids[16];
    struct { long pid; long long ts_ms; long long bytes; }
        job_io_rate_swpp[64];
    int      job_io_rate_swpp_n;    /* JOB: pool entries */
} uk_nt_object;

typedef struct uk_nt_handle_entry {
    int in_use;
    uk_nt_object *obj;
    uint32_t access;
} uk_nt_handle_entry;

typedef struct uk_nt_ns {
    uk_nt_object objects[UK_NT_MAX_OBJECTS];
    uk_nt_handle_entry handles[UK_NT_MAX_HANDLES];
    uk_nt_object *root;
    char rootfs[UK_NT_PATH_MAX];
    /* statistics / findings */
    long stat_create, stat_open, stat_close, stat_dup;
    long stat_translate, stat_escape_refused, stat_symlink_follow;
    long stat_reg_set, stat_reg_query, stat_reg_delete;
    long stat_wait, stat_wait_timeout, stat_hive_save, stat_hive_load;
    long selinux_findings; /* allow-only: would-deny recorded, granted */
    long change_seq;
    long stat_notify_fire, stat_link_follow, stat_sd_set;
    long stat_timer_set, stat_timer_fire, stat_section_map;
    long stat_section_unmap, stat_load_key, stat_unload_key;
    long stat_notify_event_fire;
    long stat_iocp_post, stat_iocp_remove, stat_job_assign;
    long stat_job_exit, stat_job_terminate, stat_job_refused;
    long stat_iocp_file_post, stat_iocp_file_refused;
    long stat_timer_apc_queue, stat_timer_apc_deliver;
    long stat_job_limit_refused, stat_consumer_translate;
    long stat_section_file, stat_iocp_batch_remove;
    long stat_iocp_batch_post, stat_job_limit_terminate;
    /* phase12 */
    long stat_section_image, stat_section_cow_map;
    long stat_job_per_pid_kill;
    /* phase13 */
    long stat_job_notify, stat_job_notify_refused;
    long stat_iocp_wait, stat_iocp_wait_timeout;
    /* phase14 */
    long stat_job_abnormal_exit, stat_job_notification_limit;
    /* phase15 */
    long stat_job_notification_io_limit;
    long stat_section_image_refused;
    /* phase16 */
    long stat_section_image_sections;
    /* phase17 */
    long stat_section_image_range_refused;
    long stat_iocp_consumer_refused;
    /* phase18 */
    long stat_iocp_consumer_remove;
    long stat_iocp_consumer_remove_refused;
    long stat_job_io_rate_limit;
    /* phase19 */
    long stat_job_io_rate_per_pid;
    /* phase20 */
    long stat_job_io_rate_sliding;
    long stat_iocp_consumer_wait;
    long stat_iocp_consumer_wait_timeout;
    /* phase21 */
    long stat_job_io_rate_sliding_per_pid;
    long stat_iocp_consumer_cancel;
    long stat_iocp_consumer_wait_cancelled;
    /* phase22 */
    long stat_job_io_rate_swpp_cross_reclaimed;
    long anon_counter;
    struct { int in_use; uk_nt_object *key; uint32_t filter;
             int subtree; int pending; uint32_t pending_kind;
             uk_nt_object *event; }
        watches[64];
    struct { int in_use; void *base; size_t len;
             uk_nt_object *section; uint32_t protect; }
        views[64];
} uk_nt_ns;

typedef uintptr_t uk_nt_handle; /* 0 = invalid; values are 4,8,12,... */

/* phase13 job notification post: packet key = association
 * key, apc_context = JOB_OBJECT_MSG_* id (the overlapped slot
 * in the Win32 shape), bytes = guest pid.  A full port queue
 * drops the packet loudly in the refused counter; the job
 * operation itself is never failed by notification pressure. */
static inline __attribute__((unused)) void
uk_nt_job_notify13(uk_nt_ns *ns, uk_nt_object *job,
                   uint32_t msg, long guest_pid)
{
    if (!ns || !job || !job->job_iocp) return;
    uk_nt_object *c = job->job_iocp;
    if (c->type != UK_NT_OBJ_IOCOMPLETION || !c->in_use) {
        ns->stat_job_notify_refused++;
        return;
    }
    if (c->iocp_depth >= 64) {
        ns->stat_job_notify_refused++;
        return;
    }
    int tail = (c->iocp_head + c->iocp_depth) % 64;
    c->iocp_queue[tail].key = job->job_iocp_key;
    c->iocp_queue[tail].apc_context = (uintptr_t)msg;
    c->iocp_queue[tail].status = UK_STATUS_SUCCESS;
    c->iocp_queue[tail].bytes = (size_t)guest_pid;
    c->iocp_depth++;
    c->signaled = 1;
    ns->stat_job_notify++;
}

/* ================= internal helpers ================= */

static inline __attribute__((unused)) uk_nt_object *uk_nt_alloc_obj(uk_nt_ns *ns, int type,
                                     const char *name,
                                     uk_nt_object *parent)
{
    for (int i = 0; i < UK_NT_MAX_OBJECTS; i++) {
        uk_nt_object *o = &ns->objects[i];
        if (o->in_use) continue;
        memset(o, 0, sizeof *o);
        o->in_use = 1; o->type = type; o->fd = -1;
        snprintf(o->name, sizeof o->name, "%s", name ? name : "");
        o->parent = parent;
        o->refcount = 1; /* namespace reference */
        if (parent && parent->nchildren < 128)
            parent->children[parent->nchildren++] = o;
        return o;
    }
    return NULL;
}

static inline __attribute__((unused)) uk_nt_object *uk_nt_find_child(uk_nt_object *dir, const char *name)
{
    if (!dir) return NULL;
    for (int i = 0; i < dir->nchildren; i++)
        if (dir->children[i]->in_use &&
            strcasecmp(dir->children[i]->name, name) == 0)
            return dir->children[i];
    return NULL;
}

static inline __attribute__((unused)) void uk_nt_unlink_from_parent(uk_nt_object *o)
{
    uk_nt_object *p = o->parent;
    if (!p) return;
    for (int i = 0; i < p->nchildren; i++) {
        if (p->children[i] == o) {
            memmove(&p->children[i], &p->children[i + 1],
                    (size_t)(p->nchildren - i - 1) * sizeof(void *));
            p->nchildren--;
            break;
        }
    }
    o->parent = NULL;
}

static inline __attribute__((unused)) void uk_nt_maybe_free(uk_nt_ns *ns, uk_nt_object *o)
{
    (void)ns;
    if (!o || !o->in_use) return;
    if (o->permanent || o->handlecount > 0) return;
    if (o->fd >= 0) close(o->fd);
    for (int i = 0; i < o->nvalues; i++) free(o->values[i].data);
    uk_nt_unlink_from_parent(o);
    memset(o, 0, sizeof *o);
    o->fd = -1;
}

/* Record a registry change: bump sequences and fire matching
 * NtNotifyChangeKey watches (watch key itself, or an ancestor of
 * the changed key when the watch is subtree-wide). */
static inline __attribute__((unused)) void uk_nt_key_changed(uk_nt_ns *ns, uk_nt_object *key,
                                       uint32_t kind)
{
    if (!ns || !key) return;
    ns->change_seq++;
    key->last_write_seq = ns->change_seq;
    for (int i = 0; i < 64; i++) {
        if (!ns->watches[i].in_use) continue;
        if (!(ns->watches[i].filter & kind)) continue;
        int match = 0;
        for (uk_nt_object *c = key; c; c = c->parent) {
            if (c == ns->watches[i].key) {
                match = (c == key) || ns->watches[i].subtree;
                break;
            }
        }
        if (match && ns->watches[i].event &&
            ns->watches[i].event->in_use &&
            ns->watches[i].event->type == UK_NT_OBJ_EVENT &&
            !ns->watches[i].event->signaled) {
            ns->watches[i].event->signaled = 1;
            ns->stat_notify_event_fire++;
        }
        if (match && !ns->watches[i].pending) {
            ns->watches[i].pending = 1;
            ns->watches[i].pending_kind = kind;
            ns->stat_notify_fire++;
        }
    }
}

static inline __attribute__((unused)) uk_nt_handle uk_nt_new_handle(uk_nt_ns *ns, uk_nt_object *o,
                                     uint32_t access)
{
    for (int i = 0; i < UK_NT_MAX_HANDLES; i++) {
        if (ns->handles[i].in_use) continue;
        ns->handles[i].in_use = 1;
        ns->handles[i].obj = o;
        ns->handles[i].access = access;
        o->refcount++;
        o->handlecount++;
        return (uk_nt_handle)((i + 1) * 4);
    }
    return 0;
}

static inline __attribute__((unused)) uk_nt_object *uk_nt_handle_obj(uk_nt_ns *ns, uk_nt_handle h)
{
    if (h == 0 || (h & 3) != 0) return NULL;
    size_t idx = (size_t)(h / 4) - 1;
    if (idx >= UK_NT_MAX_HANDLES || !ns->handles[idx].in_use) return NULL;
    return ns->handles[idx].obj;
}

/* Split next path component.  Separators are '\\' (NT) and '/'
 * accepted as a courtesy for DOS-style input.  Returns component
 * length, 0 at end. */
static inline __attribute__((unused)) int uk_nt_next_comp(const char **pp, char *out, size_t cap)
{
    const char *p = *pp;
    while (*p == '\\' || *p == '/') p++;
    if (!*p) { *pp = p; return 0; }
    size_t n = 0;
    while (p[n] && p[n] != '\\' && p[n] != '/') n++;
    size_t c = n < cap - 1 ? n : cap - 1;
    memcpy(out, p, c); out[c] = 0;
    *pp = p + n;
    return (int)n;
}

/* Resolve an NT namespace path to an object, following symbolic
 * links component-wise.  If rest_out is non-NULL, resolution stops
 * at the first component that is not a namespace object (the file
 * system part under a volume) and the remaining path is returned
 * there with * as the volume object.  Relative paths resolve
 * against root_dir (or namespace root when NULL). */
static inline __attribute__((unused)) uk_ntstatus uk_nt_resolve(uk_nt_ns *ns, uk_nt_object *root_dir,
                                 const char *path, uk_nt_object **out,
                                 char *rest_out, size_t rest_cap)
{
    if (!path || !*path) return UK_STATUS_OBJECT_NAME_INVALID;
    uk_nt_object *cur;
    const char *p = path;
    /* DOS drive form C:\... or C:foo -> \DosDevices\C:\... */
    char dosbuf[UK_NT_PATH_MAX];
    if (((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) &&
        p[1] == ':') {
        snprintf(dosbuf, sizeof dosbuf, "\\DosDevices\\%c:%s", p[0], p + 2);
        p = dosbuf;
    }
    if (p[0] == '\\' || p[0] == '/') cur = ns->root;
    else cur = root_dir ? root_dir : ns->root;

    int hops = 0;
    for (;;) {
        char comp[UK_NT_NAME_MAX];
        const char *save = p;
        if (rest_out && cur->host_path[0]) {
            /* at a volume: everything left is the fs part */
            char probe[UK_NT_NAME_MAX]; const char *pp = p;
            if (uk_nt_next_comp(&pp, probe, sizeof probe)) {
                snprintf(rest_out, rest_cap, "%s", save);
                for (char *q = rest_out; *q; q++)
                    if (*q == '/') *q = '\\';
                *out = cur;
                return UK_STATUS_SUCCESS;
            }
        }
        if (!uk_nt_next_comp(&p, comp, sizeof comp)) break;
        if (strcmp(comp, ".") == 0) continue;
        if (strcmp(comp, "..") == 0) {
            if (cur->parent) cur = cur->parent;
            else return UK_STATUS_OBJECT_PATH_NOT_FOUND;
            continue;
        }
        uk_nt_object *child = uk_nt_find_child(cur, comp);
        if (!child) {
            if (rest_out && cur->type == UK_NT_OBJ_DIRECTORY &&
                cur->host_path[0]) {
                /* volume-backed directory: rest is the fs part */
                snprintf(rest_out, rest_cap, "%s", save);
                /* normalise separators in rest */
                for (char *q = rest_out; *q; q++)
                    if (*q == '/') *q = '\\';
                *out = cur;
                return UK_STATUS_SUCCESS;
            }
            /* distinguish missing leaf vs missing intermediate */
            char probe[UK_NT_NAME_MAX]; const char *pp = p;
            return uk_nt_next_comp(&pp, probe, sizeof probe)
                       ? UK_STATUS_OBJECT_PATH_NOT_FOUND
                       : UK_STATUS_OBJECT_NAME_NOT_FOUND;
        }
        if (child->type == UK_NT_OBJ_SYMLINK) {
            if (++hops > 16) return UK_STATUS_OBJECT_PATH_NOT_FOUND;
            ns->stat_symlink_follow++;
            /* splice: target + remaining path, restart from root
             * (targets in this namespace are absolute) */
            char spliced[UK_NT_PATH_MAX];
            snprintf(spliced, sizeof spliced, "%s%s",
                     child->symlink_target, p);
            return uk_nt_resolve(ns, NULL, spliced, out,
                                 rest_out, rest_cap);
        }
        cur = child;
    }
    if (rest_out && rest_cap) rest_out[0] = 0;
    *out = cur;
    return UK_STATUS_SUCCESS;
}

/* ================= namespace construction ================= */

static inline __attribute__((unused)) uk_nt_object *uk_nt_mkdir_obj(uk_nt_ns *ns, uk_nt_object *parent,
                                     const char *name)
{
    uk_nt_object *o = uk_nt_alloc_obj(ns, UK_NT_OBJ_DIRECTORY, name, parent);
    if (o) o->permanent = 1;
    return o;
}

/* Initialise the namespace.  rootfs is the guest rootfs directory
 * backing \Device\HarddiskVolume1 (APP public dir on device;
 * caller-supplied, never hard-coded, never a private dir). */
static inline __attribute__((unused)) uk_ntstatus uk_nt_ns_init(uk_nt_ns *ns, const char *rootfs)
{
    if (!ns || !rootfs || !*rootfs) return UK_STATUS_INVALID_PARAMETER;
    memset(ns, 0, sizeof *ns);
    snprintf(ns->rootfs, sizeof ns->rootfs, "%s", rootfs);
    /* strip trailing slash (but keep "/") */
    size_t L = strlen(ns->rootfs);
    while (L > 1 && ns->rootfs[L - 1] == '/') ns->rootfs[--L] = 0;

    ns->root = uk_nt_alloc_obj(ns, UK_NT_OBJ_DIRECTORY, "", NULL);
    if (!ns->root) return UK_STATUS_NOT_SUPPORTED;
    ns->root->permanent = 1;

    uk_nt_object *device = uk_nt_mkdir_obj(ns, ns->root, "Device");
    uk_nt_object *vol = uk_nt_mkdir_obj(ns, device, "HarddiskVolume1");
    if (vol) snprintf(vol->host_path, sizeof vol->host_path, "%s",
                      ns->rootfs);
    uk_nt_mkdir_obj(ns, device, "Harddisk0");
    uk_nt_mkdir_obj(ns, ns->root, "BaseNamedObjects");
    uk_nt_mkdir_obj(ns, ns->root, "KernelObjects");
    {
        uk_nt_object *ot = uk_nt_mkdir_obj(ns, ns->root, "ObjectTypes");
        static const char *tnames[] = { "Directory", "SymbolicLink",
            "File", "Key", "Event", "Mutant", "Semaphore",
            "Timer", "Section", "IoCompletion", "Job" };
        for (int i = 0; ot && i < 11; i++) {
            uk_nt_object *t = uk_nt_alloc_obj(ns, UK_NT_OBJ_TYPE,
                                              tnames[i], ot);
            if (t) t->permanent = 1;
        }
    }
    uk_nt_object *dos = uk_nt_mkdir_obj(ns, ns->root, "DosDevices");
    uk_nt_object *qq = uk_nt_mkdir_obj(ns, ns->root, "??");
    uk_nt_object *reg = uk_nt_mkdir_obj(ns, ns->root, "Registry");
    if (reg) {
        uk_nt_object *m = uk_nt_alloc_obj(ns, UK_NT_OBJ_KEY, "Machine", reg);
        uk_nt_object *u = uk_nt_alloc_obj(ns, UK_NT_OBJ_KEY, "User", reg);
        if (m) m->permanent = 1;
        if (u) u->permanent = 1;
    }
    /* C: -> \Device\HarddiskVolume1 in both DOS device dirs */
    uk_nt_object *dirs[2] = { dos, qq };
    for (int i = 0; i < 2; i++) {
        if (!dirs[i]) continue;
        uk_nt_object *ln = uk_nt_alloc_obj(ns, UK_NT_OBJ_SYMLINK, "C:",
                                           dirs[i]);
        if (ln) {
            ln->permanent = 1;
            snprintf(ln->symlink_target, sizeof ln->symlink_target,
                     "\\Device\\HarddiskVolume1");
        }
    }
    return UK_STATUS_SUCCESS;
}

static inline __attribute__((unused)) void uk_nt_ns_destroy(uk_nt_ns *ns)
{
    if (!ns) return;
    for (int i = 0; i < 64; i++)
        if (ns->views[i].in_use && ns->views[i].base)
            munmap(ns->views[i].base, ns->views[i].len);
    for (int i = 0; i < UK_NT_MAX_OBJECTS; i++) {
        uk_nt_object *o = &ns->objects[i];
        if (!o->in_use) continue;
        if (o->fd >= 0) close(o->fd);
        for (int v = 0; v < o->nvalues; v++) free(o->values[v].data);
    }
    memset(ns, 0, sizeof *ns);
}

/* ================= path translation ================= */

/* Translate an NT path to a host path under the guest rootfs.
 * Accepts \Device\HarddiskVolume1\..., \DosDevices\C:\...,
 * \??\C:\..., C:\... and relative-to-volume forms.  ".." that
 * would escape the volume root is refused loudly (counted). */
static inline __attribute__((unused)) uk_ntstatus uk_nt_translate_path(uk_nt_ns *ns, const char *nt_path,
                                        char *out, size_t cap)
{
    if (!ns || !nt_path || !out || cap < 2)
        return UK_STATUS_INVALID_PARAMETER;
    uk_nt_object *vol = NULL;
    char rest[UK_NT_PATH_MAX];
    uk_ntstatus st = uk_nt_resolve(ns, NULL, nt_path, &vol,
                                   rest, sizeof rest);
    if (!UK_NT_SUCCESS(st)) return st;
    if (!vol->host_path[0]) return UK_STATUS_OBJECT_PATH_NOT_FOUND;

    /* join rest components onto host_path with escape check */
    char joined[UK_NT_PATH_MAX];
    snprintf(joined, sizeof joined, "%s", vol->host_path);
    size_t base_len = strlen(joined);
    const char *p = rest;
    char comp[UK_NT_NAME_MAX];
    while (uk_nt_next_comp(&p, comp, sizeof comp)) {
        if (strcmp(comp, ".") == 0) continue;
        if (strcmp(comp, "..") == 0) {
            char *slash = strrchr(joined, '/');
            if (!slash || (size_t)(slash - joined) < base_len) {
                ns->stat_escape_refused++;
                return UK_STATUS_ACCESS_DENIED;
            }
            *slash = 0;
            continue;
        }
        size_t jl = strlen(joined);
        if (jl + 1 + strlen(comp) + 1 > sizeof joined)
            return UK_STATUS_BUFFER_TOO_SMALL;
        joined[jl] = '/';
        strcpy(joined + jl + 1, comp);
    }
    if (strlen(joined) + 1 > cap) return UK_STATUS_BUFFER_TOO_SMALL;
    strcpy(out, joined);
    ns->stat_translate++;
    return UK_STATUS_SUCCESS;
}

/* ================= object / handle services ================= */

static inline __attribute__((unused)) uk_ntstatus uk_nt_create_directory(uk_nt_ns *ns, uk_nt_handle *out,
                                          uk_nt_handle root_dir,
                                          const char *name,
                                          uint32_t attrs)
{
    if (!ns || !out || !name || !*name)
        return UK_STATUS_INVALID_PARAMETER;
    /* name may be a path; parent must resolve, leaf is created */
    char buf[UK_NT_PATH_MAX];
    snprintf(buf, sizeof buf, "%s", name);
    char *slash = strrchr(buf, '\\');
    if (!slash) slash = strrchr(buf, '/');
    uk_nt_object *parent = NULL;
    const char *leaf = buf;
    if (slash && slash != buf) {
        *slash = 0; leaf = slash + 1;
        uk_ntstatus st = uk_nt_resolve(ns,
            root_dir ? uk_nt_handle_obj(ns, root_dir) : NULL,
            buf, &parent, NULL, 0);
        if (!UK_NT_SUCCESS(st)) return st;
    } else if (slash == buf) {
        leaf = buf + 1;
        parent = ns->root;
    } else {
        parent = root_dir ? uk_nt_handle_obj(ns, root_dir) : ns->root;
        if (!parent) return UK_STATUS_INVALID_HANDLE;
    }
    uk_nt_object *exist = uk_nt_find_child(parent, leaf);
    if (exist) {
        if (!(attrs & UK_OBJ_OPENIF))
            return UK_STATUS_OBJECT_NAME_COLLISION;
        *out = uk_nt_new_handle(ns, exist, 0xF0000);
        return *out ? UK_STATUS_OBJECT_NAME_EXISTS
                    : UK_STATUS_NOT_SUPPORTED;
    }
    uk_nt_object *o = uk_nt_alloc_obj(ns, UK_NT_OBJ_DIRECTORY, leaf, parent);
    if (!o) return UK_STATUS_NOT_SUPPORTED;
    if (attrs & UK_OBJ_PERMANENT) o->permanent = 1;
    ns->stat_create++;
    *out = uk_nt_new_handle(ns, o, 0xF0000);
    return *out ? UK_STATUS_SUCCESS : UK_STATUS_NOT_SUPPORTED;
}

static inline __attribute__((unused)) uk_ntstatus uk_nt_open_directory(uk_nt_ns *ns, uk_nt_handle *out,
                                        const char *name)
{
    if (!ns || !out || !name) return UK_STATUS_INVALID_PARAMETER;
    uk_nt_object *o = NULL;
    uk_ntstatus st = uk_nt_resolve(ns, NULL, name, &o, NULL, 0);
    if (!UK_NT_SUCCESS(st)) return st;
    if (o->type != UK_NT_OBJ_DIRECTORY)
        return UK_STATUS_OBJECT_NAME_INVALID;
    ns->stat_open++;
    *out = uk_nt_new_handle(ns, o, 0xF0000);
    return *out ? UK_STATUS_SUCCESS : UK_STATUS_NOT_SUPPORTED;
}

static inline __attribute__((unused)) uk_ntstatus uk_nt_create_symlink(uk_nt_ns *ns, uk_nt_handle *out,
                                        const char *name,
                                        const char *target)
{
    if (!ns || !name || !target) return UK_STATUS_INVALID_PARAMETER;
    char buf[UK_NT_PATH_MAX];
    snprintf(buf, sizeof buf, "%s", name);
    char *slash = strrchr(buf, '\\');
    if (!slash) slash = strrchr(buf, '/');
    if (!slash) return UK_STATUS_OBJECT_PATH_SYNTAX_BAD;
    const char *leaf = slash + 1;
    uk_nt_object *parent = NULL;
    if (slash == buf) parent = ns->root;
    else {
        *slash = 0;
        uk_ntstatus st = uk_nt_resolve(ns, NULL, buf, &parent, NULL, 0);
        if (!UK_NT_SUCCESS(st)) return st;
    }
    if (uk_nt_find_child(parent, leaf))
        return UK_STATUS_OBJECT_NAME_COLLISION;
    uk_nt_object *o = uk_nt_alloc_obj(ns, UK_NT_OBJ_SYMLINK, leaf, parent);
    if (!o) return UK_STATUS_NOT_SUPPORTED;
    snprintf(o->symlink_target, sizeof o->symlink_target, "%s", target);
    ns->stat_create++;
    if (out) *out = uk_nt_new_handle(ns, o, 0xF0000);
    return UK_STATUS_SUCCESS;
}

static inline __attribute__((unused)) uk_ntstatus uk_nt_query_symlink(uk_nt_ns *ns, uk_nt_handle h,
                                       char *out, size_t cap)
{
    uk_nt_object *o = uk_nt_handle_obj(ns, h);
    if (!o) return UK_STATUS_INVALID_HANDLE;
    if (o->type != UK_NT_OBJ_SYMLINK) return UK_STATUS_OBJECT_NAME_INVALID;
    if (strlen(o->symlink_target) + 1 > cap)
        return UK_STATUS_BUFFER_TOO_SMALL;
    strcpy(out, o->symlink_target);
    return UK_STATUS_SUCCESS;
}

/* NtClose: drop one handle reference; object freed when the last
 * reference goes and it is not permanent. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_close(uk_nt_ns *ns, uk_nt_handle h)
{
    uk_nt_object *o = uk_nt_handle_obj(ns, h);
    if (!o) return UK_STATUS_INVALID_HANDLE;
    size_t idx = (size_t)(h / 4) - 1;
    ns->handles[idx].in_use = 0;
    ns->handles[idx].obj = NULL;
    o->handlecount--;
    o->refcount--;
    ns->stat_close++;
    uk_nt_maybe_free(ns, o);
    return UK_STATUS_SUCCESS;
}

static inline __attribute__((unused)) uk_ntstatus uk_nt_duplicate_object(uk_nt_ns *ns, uk_nt_handle src,
                                          uk_nt_handle *out)
{
    uk_nt_object *o = uk_nt_handle_obj(ns, src);
    if (!o || !out) return UK_STATUS_INVALID_HANDLE;
    *out = uk_nt_new_handle(ns, o, 0xF0000);
    if (!*out) return UK_STATUS_NOT_SUPPORTED;
    ns->stat_dup++;
    return UK_STATUS_SUCCESS;
}

/* NtMakeTemporaryObject: clear permanent; freed on last close. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_make_temporary(uk_nt_ns *ns, uk_nt_handle h)
{
    uk_nt_object *o = uk_nt_handle_obj(ns, h);
    if (!o) return UK_STATUS_INVALID_HANDLE;
    o->permanent = 0;
    return UK_STATUS_SUCCESS;
}

static inline __attribute__((unused)) uk_ntstatus uk_nt_query_object_counts(uk_nt_ns *ns, uk_nt_handle h,
                                             long *refcount,
                                             long *handlecount,
                                             int *type)
{
    uk_nt_object *o = uk_nt_handle_obj(ns, h);
    if (!o) return UK_STATUS_INVALID_HANDLE;
    if (refcount) *refcount = o->refcount;
    if (handlecount) *handlecount = o->handlecount;
    if (type) *type = o->type;
    return UK_STATUS_SUCCESS;
}

/* ================= file face (proves translation) ================= */

static inline __attribute__((unused)) uk_ntstatus uk_nt_create_file(uk_nt_ns *ns, uk_nt_handle *out,
                                     const char *nt_path,
                                     uint32_t disposition)
{
    if (!ns || !out || !nt_path) return UK_STATUS_INVALID_PARAMETER;
    char host[UK_NT_PATH_MAX];
    uk_ntstatus st = uk_nt_translate_path(ns, nt_path, host, sizeof host);
    if (!UK_NT_SUCCESS(st)) return st;
    int flags;
    switch (disposition) {
    case UK_FILE_OPEN:         flags = O_RDWR; break;
    case UK_FILE_CREATE:       flags = O_RDWR | O_CREAT | O_EXCL; break;
    case UK_FILE_OPEN_IF:      flags = O_RDWR | O_CREAT; break;
    case UK_FILE_OVERWRITE:    flags = O_RDWR | O_TRUNC; break;
    case UK_FILE_OVERWRITE_IF:
    case UK_FILE_SUPERSEDE:    flags = O_RDWR | O_CREAT | O_TRUNC; break;
    default: return UK_STATUS_INVALID_PARAMETER;
    }
    int fd = open(host, flags, 0644);
    if (fd < 0) {
        if (errno == EEXIST) return UK_STATUS_OBJECT_NAME_COLLISION;
        if (errno == ENOENT) return UK_STATUS_OBJECT_NAME_NOT_FOUND;
        if (errno == EACCES) return UK_STATUS_ACCESS_DENIED;
        return UK_STATUS_OBJECT_PATH_NOT_FOUND;
    }
    const char *leaf = strrchr(nt_path, '\\');
    if (!leaf) leaf = strrchr(nt_path, '/');
    leaf = leaf ? leaf + 1 : nt_path;
    uk_nt_object *o = uk_nt_alloc_obj(ns, UK_NT_OBJ_FILE, leaf, NULL);
    if (!o) { close(fd); return UK_STATUS_NOT_SUPPORTED; }
    o->refcount = 0; /* no namespace reference: handle owns it */
    o->fd = fd;
    snprintf(o->host_path, sizeof o->host_path, "%s", host);
    ns->stat_create++;
    *out = uk_nt_new_handle(ns, o, 0xF0000);
    if (!*out) { o->refcount = 0; uk_nt_maybe_free(ns, o);
                 return UK_STATUS_NOT_SUPPORTED; }
    return UK_STATUS_SUCCESS;
}

static inline __attribute__((unused)) uk_ntstatus uk_nt_write_file(uk_nt_ns *ns, uk_nt_handle h,
                                    const void *buf, uint32_t len,
                                    uint32_t *written)
{
    uk_nt_object *o = uk_nt_handle_obj(ns, h);
    if (!o || o->type != UK_NT_OBJ_FILE || o->fd < 0)
        return UK_STATUS_INVALID_HANDLE;
    ssize_t w = write(o->fd, buf, len);
    if (w < 0) return UK_STATUS_ACCESS_DENIED;
    if (written) *written = (uint32_t)w;
    return UK_STATUS_SUCCESS;
}

static inline __attribute__((unused)) uk_ntstatus uk_nt_read_file(uk_nt_ns *ns, uk_nt_handle h,
                                   void *buf, uint32_t len,
                                   uint32_t *read_out)
{
    uk_nt_object *o = uk_nt_handle_obj(ns, h);
    if (!o || o->type != UK_NT_OBJ_FILE || o->fd < 0)
        return UK_STATUS_INVALID_HANDLE;
    ssize_t r = read(o->fd, buf, len);
    if (r < 0) return UK_STATUS_ACCESS_DENIED;
    if (read_out) *read_out = (uint32_t)r;
    return UK_STATUS_SUCCESS;
}

static inline __attribute__((unused)) uk_ntstatus uk_nt_delete_file(uk_nt_ns *ns, const char *nt_path)
{
    char host[UK_NT_PATH_MAX];
    uk_ntstatus st = uk_nt_translate_path(ns, nt_path, host, sizeof host);
    if (!UK_NT_SUCCESS(st)) return st;
    if (unlink(host) != 0)
        return errno == ENOENT ? UK_STATUS_OBJECT_NAME_NOT_FOUND
                               : UK_STATUS_ACCESS_DENIED;
    return UK_STATUS_SUCCESS;
}

/* ================= registry hive (in-memory) ================= */

/* Resolve/create a key path.  Paths: \Registry\Machine\...,
 * \Registry\User\..., or relative to a key handle.  With create=1
 * missing components are created (NtCreateKey semantics). */
static inline __attribute__((unused)) uk_ntstatus uk_nt_key_resolve_ex(uk_nt_ns *ns, uk_nt_handle root_key,
                                     const char *path, int create,
                                     uint32_t options, int depth,
                                     uk_nt_object **out, int *disposition)
{
    if (!path || !*path) {
        if (!root_key) return UK_STATUS_INVALID_PARAMETER;
        uk_nt_object *o = uk_nt_handle_obj(ns, root_key);
        if (!o || o->type != UK_NT_OBJ_KEY) return UK_STATUS_INVALID_HANDLE;
        *out = o;
        if (disposition) *disposition = UK_REG_OPENED_EXISTING_KEY;
        return UK_STATUS_SUCCESS;
    }
    uk_nt_object *cur;
    const char *p = path;
    if (p[0] == '\\' || p[0] == '/') {
        /* must start \Registry\Machine|User (case-insensitive) */
        char c1[UK_NT_NAME_MAX], c2[UK_NT_NAME_MAX];
        if (!uk_nt_next_comp(&p, c1, sizeof c1) ||
            strcasecmp(c1, "Registry") != 0)
            return UK_STATUS_OBJECT_PATH_NOT_FOUND;
        if (!uk_nt_next_comp(&p, c2, sizeof c2))
            return UK_STATUS_OBJECT_PATH_NOT_FOUND;
        uk_nt_object *reg = uk_nt_find_child(ns->root, "Registry");
        cur = reg ? uk_nt_find_child(reg, c2) : NULL;
        if (!cur || cur->type != UK_NT_OBJ_KEY)
            return UK_STATUS_OBJECT_PATH_NOT_FOUND;
    } else {
        if (!root_key) return UK_STATUS_INVALID_PARAMETER;
        cur = uk_nt_handle_obj(ns, root_key);
        if (!cur || cur->type != UK_NT_OBJ_KEY)
            return UK_STATUS_INVALID_HANDLE;
    }
    int created = 0;
    char comp[UK_NT_NAME_MAX];
    while (uk_nt_next_comp(&p, comp, sizeof comp)) {
        uk_nt_object *child = uk_nt_find_child(cur, comp);
        if (!child) {
            if (!create) {
                char probe[UK_NT_NAME_MAX]; const char *pp = p;
                return uk_nt_next_comp(&pp, probe, sizeof probe)
                           ? UK_STATUS_OBJECT_PATH_NOT_FOUND
                           : UK_STATUS_OBJECT_NAME_NOT_FOUND;
            }
            child = uk_nt_alloc_obj(ns, UK_NT_OBJ_KEY, comp, cur);
            if (!child) return UK_STATUS_NOT_SUPPORTED;
            child->permanent = 1; /* hive keys persist across handles */
            /* Volatile: requested, or inherited from a volatile
             * parent (a volatile subtree stays volatile). */
            if ((options & UK_REG_OPTION_VOLATILE) || cur->is_volatile)
                child->is_volatile = 1;
            created = 1;
            uk_nt_key_changed(ns, cur, UK_REG_NOTIFY_CHANGE_NAME);
        }
        if (child->type != UK_NT_OBJ_KEY)
            return UK_STATUS_OBJECT_NAME_INVALID;
        if (child->deleted) return UK_STATUS_KEY_DELETED;
        cur = child;
        if (cur->is_link && !(options & UK_REG_OPTION_OPEN_LINK)) {
            /* REG_LINK: splice target + remaining path and restart;
             * a link loop is refused loudly, never spun on. */
            if (depth >= 16) return UK_STATUS_OBJECT_PATH_NOT_FOUND;
            char spliced[UK_NT_PATH_MAX];
            if (snprintf(spliced, sizeof spliced, "%s%s",
                         cur->link_target, p) >= (int)sizeof spliced)
                return UK_STATUS_BUFFER_TOO_SMALL;
            ns->stat_link_follow++;
            return uk_nt_key_resolve_ex(ns, 0, spliced, create,
                                        options, depth + 1,
                                        out, disposition);
        }
    }
    *out = cur;
    if (disposition)
        *disposition = created ? UK_REG_CREATED_NEW_KEY
                               : UK_REG_OPENED_EXISTING_KEY;
    return UK_STATUS_SUCCESS;
}

static inline __attribute__((unused)) uk_ntstatus uk_nt_key_resolve(uk_nt_ns *ns, uk_nt_handle root_key,
                                     const char *path, int create,
                                     uk_nt_object **out, int *disposition)
{
    return uk_nt_key_resolve_ex(ns, root_key, path, create, 0, 0,
                                out, disposition);
}

static inline __attribute__((unused)) uk_ntstatus uk_nt_create_key(uk_nt_ns *ns, uk_nt_handle *out,
                                    uk_nt_handle root_key, const char *path,
                                    int *disposition)
{
    if (!ns || !out) return UK_STATUS_INVALID_PARAMETER;
    uk_nt_object *o = NULL;
    uk_ntstatus st = uk_nt_key_resolve(ns, root_key, path, 1, &o,
                                       disposition);
    if (!UK_NT_SUCCESS(st)) return st;
    ns->stat_create++;
    *out = uk_nt_new_handle(ns, o, 0xF0000);
    return *out ? UK_STATUS_SUCCESS : UK_STATUS_NOT_SUPPORTED;
}

static inline __attribute__((unused)) uk_ntstatus uk_nt_create_key_ex(uk_nt_ns *ns, uk_nt_handle *out,
                                    uk_nt_handle root_key, const char *path,
                                    uint32_t options, int *disposition)
{
    if (!ns || !out) return UK_STATUS_INVALID_PARAMETER;
    uk_nt_object *o = NULL;
    uk_ntstatus st = uk_nt_key_resolve_ex(ns, root_key, path, 1,
                                          options, 0, &o, disposition);
    if (!UK_NT_SUCCESS(st)) return st;
    ns->stat_create++;
    *out = uk_nt_new_handle(ns, o, 0xF0000);
    return *out ? UK_STATUS_SUCCESS : UK_STATUS_NOT_SUPPORTED;
}

static inline __attribute__((unused)) uk_ntstatus uk_nt_open_key_ex(uk_nt_ns *ns, uk_nt_handle *out,
                                  uk_nt_handle root_key, const char *path,
                                  uint32_t options)
{
    if (!ns || !out) return UK_STATUS_INVALID_PARAMETER;
    uk_nt_object *o = NULL;
    uk_ntstatus st = uk_nt_key_resolve_ex(ns, root_key, path, 0,
                                          options, 0, &o, NULL);
    if (!UK_NT_SUCCESS(st)) return st;
    ns->stat_open++;
    *out = uk_nt_new_handle(ns, o, 0xF0000);
    return *out ? UK_STATUS_SUCCESS : UK_STATUS_NOT_SUPPORTED;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_open_key(uk_nt_ns *ns, uk_nt_handle *out,
                                  uk_nt_handle root_key, const char *path)
{ return uk_nt_open_key_ex(ns, out, root_key, path, 0); }

static inline __attribute__((unused)) uk_nt_object *uk_nt_key_handle(uk_nt_ns *ns, uk_nt_handle h,
                                      uk_ntstatus *st)
{
    uk_nt_object *o = uk_nt_handle_obj(ns, h);
    if (!o) { *st = UK_STATUS_INVALID_HANDLE; return NULL; }
    if (o->type != UK_NT_OBJ_KEY) {
        *st = UK_STATUS_OBJECT_NAME_INVALID; return NULL;
    }
    if (o->deleted) { *st = UK_STATUS_KEY_DELETED; return NULL; }
    *st = UK_STATUS_SUCCESS;
    return o;
}

static inline __attribute__((unused)) uk_ntstatus uk_nt_set_value_key(uk_nt_ns *ns, uk_nt_handle h,
                                       const char *name, uint32_t type,
                                       const void *data, uint32_t size)
{
    uk_ntstatus st;
    uk_nt_object *o = uk_nt_key_handle(ns, h, &st);
    if (!o) return st;
    if (!name) name = "";
    if (size && !data) return UK_STATUS_INVALID_PARAMETER;
    uk_nt_value *v = NULL;
    for (int i = 0; i < o->nvalues; i++)
        if (strcasecmp(o->values[i].name, name) == 0) {
            v = &o->values[i]; break;
        }
    if (!v) {
        if (o->nvalues >= UK_NT_MAX_VALUES)
            return UK_STATUS_NOT_SUPPORTED;
        v = &o->values[o->nvalues++];
        memset(v, 0, sizeof *v);
        snprintf(v->name, sizeof v->name, "%s", name);
    }
    uint8_t *nd = NULL;
    if (size) {
        nd = malloc(size);
        if (!nd) return UK_STATUS_NOT_SUPPORTED;
        memcpy(nd, data, size);
    }
    free(v->data);
    v->data = nd; v->size = size; v->type = type;
    ns->stat_reg_set++;
    uk_nt_key_changed(ns, o, UK_REG_NOTIFY_CHANGE_LAST_SET);
    return UK_STATUS_SUCCESS;
}

/* Query: type/data copied out; *size_out always receives the
 * required size.  Too-small buffer -> BUFFER_TOO_SMALL, loud. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_query_value_key(uk_nt_ns *ns, uk_nt_handle h,
                                         const char *name,
                                         uint32_t *type_out,
                                         void *buf, uint32_t cap,
                                         uint32_t *size_out)
{
    uk_ntstatus st;
    uk_nt_object *o = uk_nt_key_handle(ns, h, &st);
    if (!o) return st;
    if (!name) name = "";
    for (int i = 0; i < o->nvalues; i++) {
        uk_nt_value *v = &o->values[i];
        if (strcasecmp(v->name, name) != 0) continue;
        if (type_out) *type_out = v->type;
        if (size_out) *size_out = v->size;
        ns->stat_reg_query++;
        if (cap < v->size) return UK_STATUS_BUFFER_TOO_SMALL;
        if (v->size) memcpy(buf, v->data, v->size);
        return UK_STATUS_SUCCESS;
    }
    return UK_STATUS_OBJECT_NAME_NOT_FOUND;
}

static inline __attribute__((unused)) uk_ntstatus uk_nt_delete_value_key(uk_nt_ns *ns, uk_nt_handle h,
                                          const char *name)
{
    uk_ntstatus st;
    uk_nt_object *o = uk_nt_key_handle(ns, h, &st);
    if (!o) return st;
    if (!name) name = "";
    for (int i = 0; i < o->nvalues; i++) {
        if (strcasecmp(o->values[i].name, name) != 0) continue;
        free(o->values[i].data);
        memmove(&o->values[i], &o->values[i + 1],
                (size_t)(o->nvalues - i - 1) * sizeof(uk_nt_value));
        o->nvalues--;
        ns->stat_reg_delete++;
        uk_nt_key_changed(ns, o, UK_REG_NOTIFY_CHANGE_LAST_SET);
        return UK_STATUS_SUCCESS;
    }
    return UK_STATUS_OBJECT_NAME_NOT_FOUND;
}

/* NtDeleteKey: only leaf keys; subkeys present -> CANNOT_DELETE.
 * The key is unlinked from the hive; open handles then report
 * KEY_DELETED on further use. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_delete_key(uk_nt_ns *ns, uk_nt_handle h)
{
    uk_ntstatus st;
    uk_nt_object *o = uk_nt_key_handle(ns, h, &st);
    if (!o) return st;
    if (!o->parent || o->parent->type != UK_NT_OBJ_KEY)
        return UK_STATUS_CANNOT_DELETE; /* Machine/User roots */
    for (int i = 0; i < o->nchildren; i++)
        if (o->children[i]->in_use && !o->children[i]->deleted)
            return UK_STATUS_CANNOT_DELETE;
    o->deleted = 1;
    o->permanent = 0;
    if (o->parent)
        uk_nt_key_changed(ns, o->parent, UK_REG_NOTIFY_CHANGE_NAME);
    uk_nt_unlink_from_parent(o);
    o->refcount--; /* namespace reference dropped */
    ns->stat_reg_delete++;
    return UK_STATUS_SUCCESS;
}

static inline __attribute__((unused)) uk_ntstatus uk_nt_query_key(uk_nt_ns *ns, uk_nt_handle h,
                                   int *subkeys, int *values)
{
    uk_ntstatus st;
    uk_nt_object *o = uk_nt_key_handle(ns, h, &st);
    if (!o) return st;
    if (subkeys) *subkeys = o->nchildren;
    if (values) *values = o->nvalues;
    return UK_STATUS_SUCCESS;
}

static inline __attribute__((unused)) uk_ntstatus uk_nt_enumerate_key(uk_nt_ns *ns, uk_nt_handle h,
                                       int index, char *name_out,
                                       size_t cap)
{
    uk_ntstatus st;
    uk_nt_object *o = uk_nt_key_handle(ns, h, &st);
    if (!o) return st;
    if (index < 0 || index >= o->nchildren)
        return UK_STATUS_NO_MORE_ENTRIES;
    if (strlen(o->children[index]->name) + 1 > cap)
        return UK_STATUS_BUFFER_TOO_SMALL;
    strcpy(name_out, o->children[index]->name);
    return UK_STATUS_SUCCESS;
}

static inline __attribute__((unused)) uk_ntstatus uk_nt_enumerate_value_key(uk_nt_ns *ns, uk_nt_handle h,
                                             int index, char *name_out,
                                             size_t cap,
                                             uint32_t *type_out,
                                             uint32_t *size_out)
{
    uk_ntstatus st;
    uk_nt_object *o = uk_nt_key_handle(ns, h, &st);
    if (!o) return st;
    if (index < 0 || index >= o->nvalues)
        return UK_STATUS_NO_MORE_ENTRIES;
    uk_nt_value *v = &o->values[index];
    if (strlen(v->name) + 1 > cap) return UK_STATUS_BUFFER_TOO_SMALL;
    strcpy(name_out, v->name);
    if (type_out) *type_out = v->type;
    if (size_out) *size_out = v->size;
    return UK_STATUS_SUCCESS;
}

/* ================= phase2: sync objects / directory query /
 * generic open / rename key / hive persistence ================= */

/* Create (or OPENIF-open) a named object of the given type.
 * name may be a full namespace path or relative to root_dir. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_create_named2(uk_nt_ns *ns, uk_nt_handle *out,
                                       uk_nt_handle root_dir,
                                       const char *name, uint32_t attrs,
                                       int type, uk_nt_object **obj_out)
{
    if (!ns || !out || !name || !*name)
        return UK_STATUS_INVALID_PARAMETER;
    char buf[UK_NT_PATH_MAX];
    snprintf(buf, sizeof buf, "%s", name);
    char *slash = strrchr(buf, '\\');
    if (!slash) slash = strrchr(buf, '/');
    uk_nt_object *parent = NULL;
    const char *leaf = buf;
    if (slash && slash != buf) {
        *slash = 0; leaf = slash + 1;
        uk_ntstatus st = uk_nt_resolve(ns,
            root_dir ? uk_nt_handle_obj(ns, root_dir) : NULL,
            buf, &parent, NULL, 0);
        if (!UK_NT_SUCCESS(st)) return st;
    } else if (slash == buf) {
        leaf = buf + 1; parent = ns->root;
    } else {
        parent = root_dir ? uk_nt_handle_obj(ns, root_dir) : ns->root;
        if (!parent) return UK_STATUS_INVALID_HANDLE;
    }
    if (!*leaf) return UK_STATUS_OBJECT_NAME_INVALID;
    uk_nt_object *exist = uk_nt_find_child(parent, leaf);
    if (exist) {
        if (exist->type != type) return UK_STATUS_OBJECT_NAME_COLLISION;
        if (!(attrs & UK_OBJ_OPENIF))
            return UK_STATUS_OBJECT_NAME_COLLISION;
        if ((attrs & UK_OBJ_EXCLUSIVE) && exist->handlecount > 0)
            return UK_STATUS_ACCESS_DENIED;
        *out = uk_nt_new_handle(ns, exist, 0xF0000);
        if (obj_out) *obj_out = exist;
        return *out ? UK_STATUS_OBJECT_NAME_EXISTS
                    : UK_STATUS_NOT_SUPPORTED;
    }
    uk_nt_object *o = uk_nt_alloc_obj(ns, type, leaf, parent);
    if (!o) return UK_STATUS_NOT_SUPPORTED;
    if (attrs & UK_OBJ_PERMANENT) o->permanent = 1;
    ns->stat_create++;
    *out = uk_nt_new_handle(ns, o, 0xF0000);
    if (obj_out) *obj_out = o;
    return *out ? UK_STATUS_SUCCESS : UK_STATUS_NOT_SUPPORTED;
}

static inline __attribute__((unused)) uk_ntstatus uk_nt_open_named2(uk_nt_ns *ns, uk_nt_handle *out,
                                     const char *name, int type)
{
    if (!ns || !out || !name) return UK_STATUS_INVALID_PARAMETER;
    uk_nt_object *o = NULL;
    uk_ntstatus st = uk_nt_resolve(ns, NULL, name, &o, NULL, 0);
    if (!UK_NT_SUCCESS(st)) return st;
    if (type && o->type != type) return UK_STATUS_OBJECT_NAME_INVALID;
    ns->stat_open++;
    *out = uk_nt_new_handle(ns, o, 0xF0000);
    return *out ? UK_STATUS_SUCCESS : UK_STATUS_NOT_SUPPORTED;
}

/* NtCreateEvent / NtOpenEvent / NtSetEvent / NtResetEvent /
 * NtPulseEvent.  Manual-reset events stay signaled until reset;
 * auto-reset events are consumed by one successful wait. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_create_event(uk_nt_ns *ns, uk_nt_handle *out,
                                       const char *name, int manual_reset,
                                       int initial_state, uint32_t attrs)
{
    uk_nt_object *o = NULL;
    uk_ntstatus st = uk_nt_create_named2(ns, out, 0, name, attrs,
                                         UK_NT_OBJ_EVENT, &o);
    if (st == UK_STATUS_SUCCESS && o) {
        o->manual_reset = manual_reset ? 1 : 0;
        o->signaled = initial_state ? 1 : 0;
    }
    return st;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_open_event(uk_nt_ns *ns, uk_nt_handle *out,
                                     const char *name)
{ return uk_nt_open_named2(ns, out, name, UK_NT_OBJ_EVENT); }

static inline __attribute__((unused)) uk_nt_object *uk_nt_sync_handle(uk_nt_ns *ns, uk_nt_handle h,
                                      int type, uk_ntstatus *st)
{
    uk_nt_object *o = uk_nt_handle_obj(ns, h);
    if (!o) { *st = UK_STATUS_INVALID_HANDLE; return NULL; }
    if (type && o->type != type) {
        *st = UK_STATUS_OBJECT_NAME_INVALID; return NULL;
    }
    *st = UK_STATUS_SUCCESS;
    return o;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_set_event(uk_nt_ns *ns, uk_nt_handle h,
                                    int *prev_state)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_EVENT, &st);
    if (!o) return st;
    if (prev_state) *prev_state = o->signaled;
    o->signaled = 1;
    return UK_STATUS_SUCCESS;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_reset_event(uk_nt_ns *ns, uk_nt_handle h,
                                      int *prev_state)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_EVENT, &st);
    if (!o) return st;
    if (prev_state) *prev_state = o->signaled;
    o->signaled = 0;
    return UK_STATUS_SUCCESS;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_pulse_event(uk_nt_ns *ns, uk_nt_handle h,
                                      int *prev_state)
{
    /* No other waiters exist in this single-thread face, so a
     * pulse sets and immediately resets; prev state is reported. */
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_EVENT, &st);
    if (!o) return st;
    if (prev_state) *prev_state = o->signaled;
    o->signaled = 0;
    return UK_STATUS_SUCCESS;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_query_event(uk_nt_ns *ns, uk_nt_handle h,
                                      int *signaled, int *manual_reset)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_EVENT, &st);
    if (!o) return st;
    if (signaled) *signaled = o->signaled;
    if (manual_reset) *manual_reset = o->manual_reset;
    return UK_STATUS_SUCCESS;
}

/* NtCreateMutant / NtOpenMutant / NtReleaseMutant.  Ownership is
 * per thread id (explicit in this single-thread face; the plain
 * wrappers use tid 1).  Recursive waits by the owner count up;
 * release by a non-owner is STATUS_MUTANT_NOT_OWNED. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_create_mutant_tid(uk_nt_ns *ns, uk_nt_handle *out,
                                        const char *name,
                                        int initial_owner, long tid,
                                        uint32_t attrs)
{
    uk_nt_object *o = NULL;
    uk_ntstatus st = uk_nt_create_named2(ns, out, 0, name, attrs,
                                         UK_NT_OBJ_MUTANT, &o);
    if (st == UK_STATUS_SUCCESS && o && initial_owner) {
        o->owner_tid = tid; o->sync_count = 1;
    }
    return st;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_create_mutant(uk_nt_ns *ns, uk_nt_handle *out,
                                      const char *name, int initial_owner,
                                      uint32_t attrs)
{ return uk_nt_create_mutant_tid(ns, out, name, initial_owner, 1, attrs); }
static inline __attribute__((unused)) uk_ntstatus uk_nt_open_mutant(uk_nt_ns *ns, uk_nt_handle *out,
                                      const char *name)
{ return uk_nt_open_named2(ns, out, name, UK_NT_OBJ_MUTANT); }
static inline __attribute__((unused)) uk_ntstatus uk_nt_release_mutant_tid(uk_nt_ns *ns, uk_nt_handle h,
                                         long tid, long *prev_count)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_MUTANT, &st);
    if (!o) return st;
    if (o->owner_tid != tid) return UK_STATUS_MUTANT_NOT_OWNED;
    if (prev_count) *prev_count = o->sync_count;
    if (--o->sync_count <= 0) { o->sync_count = 0; o->owner_tid = 0; }
    return UK_STATUS_SUCCESS;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_release_mutant(uk_nt_ns *ns, uk_nt_handle h,
                                       long *prev_count)
{ return uk_nt_release_mutant_tid(ns, h, 1, prev_count); }

/* Thread exit: mutants still owned by tid become abandoned; the
 * next acquirer gets STATUS_ABANDONED and owns the mutant. */
static inline __attribute__((unused)) long uk_nt_thread_exit_release(uk_nt_ns *ns, long tid)
{
    long n = 0;
    if (!ns) return 0;
    for (int i = 0; i < UK_NT_MAX_OBJECTS; i++) {
        uk_nt_object *o = &ns->objects[i];
        if (o->in_use && o->type == UK_NT_OBJ_MUTANT &&
            o->owner_tid == tid) {
            o->owner_tid = 0; o->sync_count = 0; o->abandoned = 1; n++;
        }
    }
    return n;
}

/* NtCreateSemaphore / NtOpenSemaphore / NtReleaseSemaphore. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_create_semaphore(uk_nt_ns *ns, uk_nt_handle *out,
                                         const char *name, long initial,
                                         long maximum, uint32_t attrs)
{
    if (maximum <= 0 || initial < 0 || initial > maximum)
        return UK_STATUS_INVALID_PARAMETER;
    uk_nt_object *o = NULL;
    uk_ntstatus st = uk_nt_create_named2(ns, out, 0, name, attrs,
                                         UK_NT_OBJ_SEMAPHORE, &o);
    if (st == UK_STATUS_SUCCESS && o) {
        o->sync_count = initial; o->sync_max = maximum;
    }
    return st;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_open_semaphore(uk_nt_ns *ns, uk_nt_handle *out,
                                         const char *name)
{ return uk_nt_open_named2(ns, out, name, UK_NT_OBJ_SEMAPHORE); }
static inline __attribute__((unused)) uk_ntstatus uk_nt_release_semaphore(uk_nt_ns *ns, uk_nt_handle h,
                                          long release, long *prev_count)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_SEMAPHORE, &st);
    if (!o) return st;
    if (release <= 0) return UK_STATUS_INVALID_PARAMETER;
    if (o->sync_count + release > o->sync_max)
        return UK_STATUS_SEMAPHORE_LIMIT_EXCEEDED; /* no change */
    if (prev_count) *prev_count = o->sync_count;
    o->sync_count += release;
    return UK_STATUS_SUCCESS;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_query_semaphore(uk_nt_ns *ns, uk_nt_handle h,
                                          long *count, long *maximum)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_SEMAPHORE, &st);
    if (!o) return st;
    if (count) *count = o->sync_count;
    if (maximum) *maximum = o->sync_max;
    return UK_STATUS_SUCCESS;
}

/* ---- phase4 timer core (used by the wait faces below) ---- */
static inline __attribute__((unused)) long long uk_nt_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
/* Lazy expiry against the real monotonic clock: an armed timer
 * whose deadline passed becomes signaled; a periodic timer
 * re-arms to the next period boundary. */
static inline __attribute__((unused)) void uk_nt_timer_refresh(uk_nt_ns *ns, uk_nt_object *o)
{
    if (!o || o->type != UK_NT_OBJ_TIMER || !o->timer_armed) return;
    long long now = uk_nt_now_ms();
    if (now < o->timer_due_ms) return;
    if (!o->signaled) { o->signaled = 1; if (ns) ns->stat_timer_fire++;
        /* phase6: a registered timer APC is queued on fire and
         * delivered by uk_nt_deliver_timer_apc (alertable poll);
         * it is never run inline here. */
        if (o->timer_apc_registered && !o->timer_apc_pending) {
            o->timer_apc_pending = 1;
            if (ns) ns->stat_timer_apc_queue++;
        } }
    if (o->timer_period_ms > 0) {
        do { o->timer_due_ms += o->timer_period_ms; }
        while (o->timer_due_ms <= now);
    } else {
        o->timer_armed = 0;
    }
}

/* Wait core.  timeout_ms==0 is a true poll.  A blocking wait
 * (timeout_ms!=0) on an unsatisfied object cannot be honoured by
 * this single-thread face -- only this thread changes the state
 * -- so it is refused loudly with NOT_SUPPORTED, never faked as
 * a timeout or a success. */
static inline __attribute__((unused)) int uk_nt_sync_satisfiable(uk_nt_ns *ns, uk_nt_object *o, long tid)
{
    switch (o->type) {
    case UK_NT_OBJ_TIMER:     uk_nt_timer_refresh(ns, o);
                              return o->signaled;
    case UK_NT_OBJ_EVENT:     return o->signaled;
    case UK_NT_OBJ_MUTANT:    return o->owner_tid == 0 ||
                                     o->owner_tid == tid;
    case UK_NT_OBJ_SEMAPHORE: return o->sync_count > 0;
    case UK_NT_OBJ_IOCOMPLETION: return o->iocp_depth > 0;
    case UK_NT_OBJ_JOB:       return o->job_active == 0;
    default:                  return 0;
    }
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_sync_acquire(uk_nt_object *o, long tid)
{
    switch (o->type) {
    case UK_NT_OBJ_TIMER:
    case UK_NT_OBJ_EVENT:
        if (!o->manual_reset) o->signaled = 0;
        return UK_STATUS_SUCCESS;
    case UK_NT_OBJ_MUTANT: {
        int was_abandoned = o->abandoned;
        o->owner_tid = tid; o->sync_count++; o->abandoned = 0;
        return was_abandoned ? UK_STATUS_ABANDONED
                             : UK_STATUS_SUCCESS;
    }
    case UK_NT_OBJ_SEMAPHORE:
        o->sync_count--;
        return UK_STATUS_SUCCESS;
    case UK_NT_OBJ_IOCOMPLETION:
    case UK_NT_OBJ_JOB:
        /* Waiting observes signaled state only; packets are
         * removed by uk_nt_remove_io_completion, job processes
         * leave by exit/terminate. */
        return UK_STATUS_SUCCESS;
    default:
        return UK_STATUS_OBJECT_NAME_INVALID;
    }
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_wait_single_tid(uk_nt_ns *ns, uk_nt_handle h,
                                        long tid, long timeout_ms)
{
    uk_ntstatus st; uk_nt_object *o = uk_nt_sync_handle(ns, h, 0, &st);
    if (!o) return st;
    if (o->type != UK_NT_OBJ_EVENT && o->type != UK_NT_OBJ_MUTANT &&
        o->type != UK_NT_OBJ_SEMAPHORE && o->type != UK_NT_OBJ_TIMER &&
        o->type != UK_NT_OBJ_IOCOMPLETION && o->type != UK_NT_OBJ_JOB)
        return UK_STATUS_OBJECT_NAME_INVALID;
    ns->stat_wait++;
    if (uk_nt_sync_satisfiable(ns, o, tid))
        return uk_nt_sync_acquire(o, tid);
    if (timeout_ms != 0) return UK_STATUS_NOT_SUPPORTED;
    ns->stat_wait_timeout++;
    return UK_STATUS_TIMEOUT;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_wait_single(uk_nt_ns *ns, uk_nt_handle h,
                                    long timeout_ms)
{ return uk_nt_wait_single_tid(ns, h, 1, timeout_ms); }

/* NtWaitForMultipleObjects, poll form.  wait_all pre-checks every
 * object (accounting duplicate semaphore/auto-event handles)
 * before consuming any, so a failed wait_all consumes nothing. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_wait_multiple_tid(uk_nt_ns *ns,
                                          const uk_nt_handle *handles,
                                          int count, int wait_all,
                                          long tid, long timeout_ms,
                                          int *index_out)
{
    if (!ns || !handles || count <= 0 || count > 64)
        return UK_STATUS_INVALID_PARAMETER;
    uk_nt_object *objs[64];
    for (int i = 0; i < count; i++) {
        uk_ntstatus st;
        objs[i] = uk_nt_sync_handle(ns, handles[i], 0, &st);
        if (!objs[i]) return st;
        if (objs[i]->type != UK_NT_OBJ_EVENT &&
            objs[i]->type != UK_NT_OBJ_MUTANT &&
            objs[i]->type != UK_NT_OBJ_SEMAPHORE &&
            objs[i]->type != UK_NT_OBJ_TIMER &&
            objs[i]->type != UK_NT_OBJ_IOCOMPLETION &&
            objs[i]->type != UK_NT_OBJ_JOB)
            return UK_STATUS_OBJECT_NAME_INVALID;
    }
    ns->stat_wait++;
    if (!wait_all) {
        for (int i = 0; i < count; i++)
            if (uk_nt_sync_satisfiable(ns, objs[i], tid)) {
                if (index_out) *index_out = i;
                return uk_nt_sync_acquire(objs[i], tid);
            }
    } else {
        for (int i = 0; i < count; i++) {
            if (!uk_nt_sync_satisfiable(ns, objs[i], tid)) goto unsat;
            if (objs[i]->type == UK_NT_OBJ_SEMAPHORE ||
                ((objs[i]->type == UK_NT_OBJ_EVENT ||
                  objs[i]->type == UK_NT_OBJ_TIMER) &&
                 !objs[i]->manual_reset)) {
                long need = 0;
                for (int j = 0; j < count; j++)
                    if (objs[j] == objs[i]) need++;
                long have = objs[i]->type == UK_NT_OBJ_SEMAPHORE
                                ? objs[i]->sync_count : 1;
                if (need > have) goto unsat;
            }
        }
        {
            uk_ntstatus result = UK_STATUS_SUCCESS;
            for (int i = 0; i < count; i++) {
                uk_ntstatus s = uk_nt_sync_acquire(objs[i], tid);
                if (s == UK_STATUS_ABANDONED) result = s;
            }
            if (index_out) *index_out = 0;
            return result;
        }
    }
unsat:
    if (timeout_ms != 0) return UK_STATUS_NOT_SUPPORTED;
    ns->stat_wait_timeout++;
    return UK_STATUS_TIMEOUT;
}

/* NtQueryDirectoryObject: enumerate a directory's children by
 * index, returning each child's name and type name. */
static inline __attribute__((unused)) const char *uk_nt_type_name(int type)
{
    switch (type) {
    case UK_NT_OBJ_DIRECTORY: return "Directory";
    case UK_NT_OBJ_SYMLINK:   return "SymbolicLink";
    case UK_NT_OBJ_FILE:      return "File";
    case UK_NT_OBJ_KEY:       return "Key";
    case UK_NT_OBJ_EVENT:     return "Event";
    case UK_NT_OBJ_MUTANT:    return "Mutant";
    case UK_NT_OBJ_SEMAPHORE: return "Semaphore";
    case UK_NT_OBJ_TYPE:      return "Type";
    case UK_NT_OBJ_TIMER:     return "Timer";
    case UK_NT_OBJ_SECTION:   return "Section";
    case UK_NT_OBJ_IOCOMPLETION: return "IoCompletion";
    case UK_NT_OBJ_JOB:       return "Job";
    default:                  return "Unknown";
    }
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_query_directory_object(uk_nt_ns *ns,
                                               uk_nt_handle h, int index,
                                               char *name_out, size_t cap,
                                               char *type_out,
                                               size_t type_cap)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_DIRECTORY, &st);
    if (!o) return st;
    if (index < 0 || index >= o->nchildren)
        return UK_STATUS_NO_MORE_ENTRIES;
    uk_nt_object *c = o->children[index];
    if (name_out && strlen(c->name) + 1 > cap)
        return UK_STATUS_BUFFER_TOO_SMALL;
    const char *tn = uk_nt_type_name(c->type);
    if (type_out && strlen(tn) + 1 > type_cap)
        return UK_STATUS_BUFFER_TOO_SMALL;
    if (name_out) strcpy(name_out, c->name);
    if (type_out) strcpy(type_out, tn);
    return UK_STATUS_SUCCESS;
}

/* Generic open relative to a root directory handle, with
 * OBJ_EXCLUSIVE honoured against existing handles. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_open_object(uk_nt_ns *ns, uk_nt_handle *out,
                                      uk_nt_handle root_dir,
                                      const char *name, uint32_t attrs,
                                      int *type_out)
{
    if (!ns || !out || !name) return UK_STATUS_INVALID_PARAMETER;
    uk_nt_object *o = NULL;
    uk_ntstatus st = uk_nt_resolve(ns,
        root_dir ? uk_nt_handle_obj(ns, root_dir) : NULL,
        name, &o, NULL, 0);
    if (!UK_NT_SUCCESS(st)) return st;
    if ((attrs & UK_OBJ_EXCLUSIVE) && o->handlecount > 0)
        return UK_STATUS_ACCESS_DENIED;
    ns->stat_open++;
    *out = uk_nt_new_handle(ns, o, 0xF0000);
    if (!*out) return UK_STATUS_NOT_SUPPORTED;
    if (type_out) *type_out = o->type;
    return UK_STATUS_SUCCESS;
}

/* NtQueryObject (name): reconstruct the namespace path. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_query_object_name(uk_nt_ns *ns, uk_nt_handle h,
                                          char *out, size_t cap,
                                          size_t *size_out)
{
    uk_nt_object *o = uk_nt_handle_obj(ns, h);
    if (!o) return UK_STATUS_INVALID_HANDLE;
    char parts[32][UK_NT_NAME_MAX]; int n = 0;
    for (uk_nt_object *c = o; c && c->parent && n < 32; c = c->parent)
        snprintf(parts[n++], UK_NT_NAME_MAX, "%s", c->name);
    char full[UK_NT_PATH_MAX]; size_t len = 0;
    full[0] = 0;
    if (n == 0) { snprintf(full, sizeof full, "\\"); len = 1; }
    for (int i = n - 1; i >= 0; i--) {
        int w = snprintf(full + len, sizeof full - len, "\\%s", parts[i]);
        if (w < 0) return UK_STATUS_BUFFER_TOO_SMALL;
        len += (size_t)w;
        if (len >= sizeof full) return UK_STATUS_BUFFER_TOO_SMALL;
    }
    if (size_out) *size_out = len + 1;
    if (!out || cap < len + 1) return UK_STATUS_BUFFER_TOO_SMALL;
    memcpy(out, full, len + 1);
    return UK_STATUS_SUCCESS;
}

/* NtRenameKey: rename a leaf key in place. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_rename_key(uk_nt_ns *ns, uk_nt_handle h,
                                     const char *new_name)
{
    uk_ntstatus st;
    uk_nt_object *o = uk_nt_key_handle(ns, h, &st);
    if (!o) return st;
    if (!new_name || !*new_name || strchr(new_name, '\\') ||
        strchr(new_name, '/') || strlen(new_name) >= UK_NT_NAME_MAX)
        return UK_STATUS_OBJECT_NAME_INVALID;
    if (!o->parent || o->parent->type != UK_NT_OBJ_KEY)
        return UK_STATUS_CANNOT_DELETE; /* Machine/User roots */
    uk_nt_object *exist = uk_nt_find_child(o->parent, new_name);
    if (exist && exist != o) return UK_STATUS_OBJECT_NAME_COLLISION;
    snprintf(o->name, sizeof o->name, "%s", new_name);
    if (o->parent)
        uk_nt_key_changed(ns, o->parent, UK_REG_NOTIFY_CHANGE_NAME);
    return UK_STATUS_SUCCESS;
}

/* ---- hive persistence: ukernel's own format (UKNTHV1), NOT the
 * Windows hive format.  Save is write-temp + fsync + rename;
 * load validates the whole file before applying anything, so a
 * corrupt/truncated file changes nothing and fails loudly. ---- */
static inline __attribute__((unused)) int uk_nt_hive_count_keys(uk_nt_object *o, int depth)
{
    if (!o || o->deleted || o->is_volatile || depth > 32) return 0;
    int n = 1;
    for (int i = 0; i < o->nchildren; i++)
        if (o->children[i]->type == UK_NT_OBJ_KEY &&
            !o->children[i]->is_mount)
            n += uk_nt_hive_count_keys(o->children[i], depth + 1);
    return n;
}
static inline __attribute__((unused)) int uk_nt_hive_write_u32(FILE *f, uint32_t v)
{
    uint8_t b[4] = { (uint8_t)v, (uint8_t)(v >> 8),
                     (uint8_t)(v >> 16), (uint8_t)(v >> 24) };
    return fwrite(b, 1, 4, f) == 4;
}
static inline __attribute__((unused)) int uk_nt_hive_write_key(FILE *f, uk_nt_object *o,
                                      const char *path, int depth)
{
    if (!o || o->deleted || o->is_volatile || depth > 32) return 1;
    uint32_t plen = (uint32_t)strlen(path);
    if (!uk_nt_hive_write_u32(f, plen) ||
        fwrite(path, 1, plen, f) != plen ||
        !uk_nt_hive_write_u32(f, (uint32_t)o->nvalues))
        return 0;
    for (int i = 0; i < o->nvalues; i++) {
        uk_nt_value *v = &o->values[i];
        uint32_t nlen = (uint32_t)strlen(v->name);
        if (!uk_nt_hive_write_u32(f, nlen) ||
            (nlen && fwrite(v->name, 1, nlen, f) != nlen) ||
            !uk_nt_hive_write_u32(f, v->type) ||
            !uk_nt_hive_write_u32(f, v->size) ||
            (v->size && fwrite(v->data, 1, v->size, f) != v->size))
            return 0;
    }
    for (int i = 0; i < o->nchildren; i++) {
        uk_nt_object *c = o->children[i];
        if (c->type != UK_NT_OBJ_KEY || c->deleted ||
            c->is_volatile || c->is_mount) continue;
        char sub[UK_NT_PATH_MAX];
        snprintf(sub, sizeof sub, "%s\\%s", path, c->name);
        if (!uk_nt_hive_write_key(f, c, sub, depth + 1)) return 0;
    }
    return 1;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_hive_save(uk_nt_ns *ns, const char *host_path)
{
    if (!ns || !host_path || !*host_path)
        return UK_STATUS_INVALID_PARAMETER;
    uk_nt_object *reg = uk_nt_find_child(ns->root, "Registry");
    if (!reg) return UK_STATUS_OBJECT_PATH_NOT_FOUND;
    char tmp[UK_NT_PATH_MAX];
    if (snprintf(tmp, sizeof tmp, "%s.tmp", host_path) >= (int)sizeof tmp)
        return UK_STATUS_BUFFER_TOO_SMALL;
    FILE *f = fopen(tmp, "wb");
    if (!f) return UK_STATUS_ACCESS_DENIED;
    int ok = fwrite("UKNTHV1\0", 1, 8, f) == 8 &&
             uk_nt_hive_write_u32(f, 1);
    uint32_t records = 0;
    for (int i = 0; i < reg->nchildren; i++)
        if (reg->children[i]->type == UK_NT_OBJ_KEY)
            records += (uint32_t)uk_nt_hive_count_keys(reg->children[i], 0);
    ok = ok && uk_nt_hive_write_u32(f, records);
    for (int i = 0; ok && i < reg->nchildren; i++) {
        uk_nt_object *c = reg->children[i];
        if (c->type != UK_NT_OBJ_KEY) continue;
        ok = uk_nt_hive_write_key(f, c, c->name, 0);
    }
    if (ok && fflush(f) == 0) fsync(fileno(f));
    if (fclose(f) != 0) ok = 0;
    if (!ok || rename(tmp, host_path) != 0) {
        unlink(tmp);
        return UK_STATUS_ACCESS_DENIED;
    }
    ns->stat_hive_save++;
    return UK_STATUS_SUCCESS;
}
/* Save one key subtree as a UKNTHV1 file whose root record is
 * named "Machine" (the NtLoadKey mount flush form).  Volatile
 * and nested-mount subtrees are excluded, as in the main save. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_hive_save_subtree(uk_nt_ns *ns, uk_nt_object *root_key,
                                    const char *host_path)
{
    if (!ns || !root_key || !host_path || !*host_path)
        return UK_STATUS_INVALID_PARAMETER;
    char tmp[UK_NT_PATH_MAX];
    if (snprintf(tmp, sizeof tmp, "%s.tmp", host_path) >= (int)sizeof tmp)
        return UK_STATUS_BUFFER_TOO_SMALL;
    FILE *f = fopen(tmp, "wb");
    if (!f) return UK_STATUS_ACCESS_DENIED;
    int ok = fwrite("UKNTHV1\0", 1, 8, f) == 8 &&
             uk_nt_hive_write_u32(f, 1) &&
             uk_nt_hive_write_u32(f,
                 (uint32_t)uk_nt_hive_count_keys(root_key, 0)) &&
             uk_nt_hive_write_key(f, root_key, "Machine", 0);
    if (ok && fflush(f) == 0) fsync(fileno(f));
    if (fclose(f) != 0) ok = 0;
    if (!ok || rename(tmp, host_path) != 0) {
        unlink(tmp);
        return UK_STATUS_ACCESS_DENIED;
    }
    ns->stat_hive_save++;
    return UK_STATUS_SUCCESS;
}
/* NtFlushKey face: a key inside a loaded mount flushes that
 * mount back to its own hive file; any other key flushes the
 * whole hive to host_path. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_flush_key(uk_nt_ns *ns, uk_nt_handle h,
                                    const char *host_path)
{
    uk_ntstatus st;
    uk_nt_object *o = uk_nt_key_handle(ns, h, &st);
    if (!o) return st;
    for (uk_nt_object *c = o; c; c = c->parent)
        if (c->is_mount && c->mount_source[0])
            return uk_nt_hive_save_subtree(ns, c, c->mount_source);
    return uk_nt_hive_save(ns, host_path);
}

typedef struct uk_nt_hive_rd {
    const uint8_t *buf; size_t len; size_t pos;
} uk_nt_hive_rd;
static inline __attribute__((unused)) int uk_nt_hive_rd_u32(uk_nt_hive_rd *r, uint32_t *out)
{
    if (r->pos + 4 > r->len) return 0;
    *out = (uint32_t)r->buf[r->pos] |
           ((uint32_t)r->buf[r->pos + 1] << 8) |
           ((uint32_t)r->buf[r->pos + 2] << 16) |
           ((uint32_t)r->buf[r->pos + 3] << 24);
    r->pos += 4;
    return 1;
}
static inline __attribute__((unused)) int uk_nt_hive_rd_bytes(uk_nt_hive_rd *r, uint32_t n,
                                       const uint8_t **out)
{
    if (n > r->len || r->pos + n > r->len) return 0;
    *out = r->buf + r->pos;
    r->pos += n;
    return 1;
}
/* One parse pass.  apply=0 validates only; apply=1 creates keys
 * and sets values.  Returns 1 on a well-formed file. */
static inline __attribute__((unused)) int uk_nt_hive_parse_mount(uk_nt_ns *ns, const uint8_t *buf,
                                    size_t len, int apply,
                                    const char *mount_path)
{
    uk_nt_hive_rd r = { buf, len, 0 };
    const uint8_t *magic = NULL;
    uint32_t version = 0, records = 0;
    if (!uk_nt_hive_rd_bytes(&r, 8, &magic) ||
        memcmp(magic, "UKNTHV1\0", 8) != 0 ||
        !uk_nt_hive_rd_u32(&r, &version) || version != 1 ||
        !uk_nt_hive_rd_u32(&r, &records) || records > 65536)
        return 0;
    for (uint32_t i = 0; i < records; i++) {
        uint32_t plen = 0, nvalues = 0;
        const uint8_t *path = NULL;
        if (!uk_nt_hive_rd_u32(&r, &plen) || plen == 0 ||
            plen >= UK_NT_PATH_MAX - 16 ||
            !uk_nt_hive_rd_bytes(&r, plen, &path) ||
            !uk_nt_hive_rd_u32(&r, &nvalues) ||
            nvalues > UK_NT_MAX_VALUES)
            return 0;
        char pathbuf[UK_NT_PATH_MAX - 16];
        memcpy(pathbuf, path, plen); pathbuf[plen] = 0;
        if (memchr(pathbuf, '\0', plen)) return 0;
        /* must be Machine[\...] or User[\...] */
        if (strncasecmp(pathbuf, "Machine", 7) != 0 &&
            strncasecmp(pathbuf, "User", 4) != 0)
            return 0;
        uk_nt_handle kh = 0;
        if (apply) {
            char full[UK_NT_PATH_MAX];
            if (mount_path) {
                /* graft: strip the record's root component
                 * (Machine/User), hang the rest under the mount */
                const char *rest = strchr(pathbuf, '\\');
                if (snprintf(full, sizeof full, "%s%s", mount_path,
                             rest ? rest : "") >= (int)sizeof full)
                    return 0;
            } else {
                snprintf(full, sizeof full, "\\Registry\\%s", pathbuf);
            }
            if (!UK_NT_SUCCESS(uk_nt_create_key(ns, &kh, 0, full, NULL)))
                return 0;
        }
        for (uint32_t v = 0; v < nvalues; v++) {
            uint32_t nlen = 0, type = 0, size = 0;
            const uint8_t *name = NULL, *data = NULL;
            if (!uk_nt_hive_rd_u32(&r, &nlen) ||
                nlen >= UK_NT_NAME_MAX ||
                !uk_nt_hive_rd_bytes(&r, nlen, &name) ||
                !uk_nt_hive_rd_u32(&r, &type) ||
                !uk_nt_hive_rd_u32(&r, &size) ||
                size > 16u * 1024u * 1024u ||
                !uk_nt_hive_rd_bytes(&r, size, &data))
                { if (kh) uk_nt_close(ns, kh); return 0; }
            if (apply) {
                char namebuf[UK_NT_NAME_MAX];
                memcpy(namebuf, name, nlen); namebuf[nlen] = 0;
                if (!UK_NT_SUCCESS(uk_nt_set_value_key(
                        ns, kh, namebuf, type, data, size)))
                    { uk_nt_close(ns, kh); return 0; }
            }
        }
        if (kh) uk_nt_close(ns, kh);
    }
    return r.pos == r.len; /* trailing garbage is corruption */
}
static inline __attribute__((unused)) int uk_nt_hive_parse(uk_nt_ns *ns, const uint8_t *buf,
                                    size_t len, int apply)
{
    return uk_nt_hive_parse_mount(ns, buf, len, apply, NULL);
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_hive_load(uk_nt_ns *ns, const char *host_path)
{
    if (!ns || !host_path || !*host_path)
        return UK_STATUS_INVALID_PARAMETER;
    FILE *f = fopen(host_path, "rb");
    if (!f)
        return errno == ENOENT ? UK_STATUS_OBJECT_NAME_NOT_FOUND
                               : UK_STATUS_ACCESS_DENIED;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f);
        return UK_STATUS_DATA_ERROR; }
    long sz = ftell(f);
    if (sz < 0 || sz > 64L * 1024L * 1024L) { fclose(f);
        return UK_STATUS_DATA_ERROR; }
    rewind(f);
    uint8_t *buf = malloc(sz ? (size_t)sz : 1);
    if (!buf) { fclose(f); return UK_STATUS_NOT_SUPPORTED; }
    size_t got = sz ? fread(buf, 1, (size_t)sz, f) : 0;
    fclose(f);
    if (got != (size_t)sz || !uk_nt_hive_parse(ns, buf, (size_t)sz, 0)) {
        free(buf);
        return UK_STATUS_DATA_ERROR; /* nothing applied */
    }
    int ok = uk_nt_hive_parse(ns, buf, (size_t)sz, 1);
    free(buf);
    if (!ok) return UK_STATUS_DATA_ERROR;
    ns->stat_hive_load++;
    return UK_STATUS_SUCCESS;
}

/* ================= phase3: REG_LINK / notify / SD ledger /
 * full key query ================= */

/* Create a REG_LINK key: a key whose SymbolicLinkValue (REG_LINK)
 * names an absolute target key path.  Opening the link follows to
 * the target unless REG_OPTION_OPEN_LINK; deleting the link never
 * deletes the target.  Target need not exist yet (dangling link
 * opens fail loudly NOT_FOUND, the link itself stays readable). */
static inline __attribute__((unused)) uk_ntstatus uk_nt_create_key_link(uk_nt_ns *ns, uk_nt_handle *out,
                                      const char *path,
                                      const char *target)
{
    if (!ns || !out || !path || !target || target[0] != '\\')
        return UK_STATUS_INVALID_PARAMETER;
    if (strlen(target) >= UK_NT_PATH_MAX)
        return UK_STATUS_BUFFER_TOO_SMALL;
    int disp = 0;
    uk_ntstatus st = uk_nt_create_key(ns, out, 0, path, &disp);
    if (!UK_NT_SUCCESS(st)) return st;
    uk_ntstatus kst;
    uk_nt_object *o = uk_nt_key_handle(ns, *out, &kst);
    if (!o) return kst;
    if (disp == UK_REG_OPENED_EXISTING_KEY && !o->is_link) {
        uk_nt_close(ns, *out); *out = 0;
        return UK_STATUS_OBJECT_NAME_COLLISION;
    }
    o->is_link = 1;
    snprintf(o->link_target, sizeof o->link_target, "%s", target);
    st = uk_nt_set_value_key(ns, *out, "SymbolicLinkValue",
                             UK_REG_LINK, target,
                             (uint32_t)strlen(target) + 1);
    return st;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_query_key_link(uk_nt_ns *ns, uk_nt_handle h,
                                     char *out, size_t cap, int *is_link)
{
    uk_ntstatus st;
    uk_nt_object *o = uk_nt_key_handle(ns, h, &st);
    if (!o) return st;
    if (is_link) *is_link = o->is_link;
    if (!o->is_link) return UK_STATUS_OBJECT_NAME_INVALID;
    if (out) {
        if (strlen(o->link_target) + 1 > cap)
            return UK_STATUS_BUFFER_TOO_SMALL;
        strcpy(out, o->link_target);
    }
    return UK_STATUS_SUCCESS;
}

/* NtNotifyChangeKey (poll form): register a watch on a key;
 * matching later changes set it pending exactly once until polled.
 * Poll returns SUCCESS with the change kind and re-arms, or
 * STATUS_TIMEOUT when nothing matching happened.  Blocking waits
 * are not faked on this single-thread face. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_notify_change_key(uk_nt_ns *ns, uk_nt_handle h,
                                      uint32_t filter, int subtree,
                                      int *watch_id)
{
    uk_ntstatus st;
    uk_nt_object *o = uk_nt_key_handle(ns, h, &st);
    if (!o) return st;
    if (!filter || !watch_id) return UK_STATUS_INVALID_PARAMETER;
    for (int i = 0; i < 64; i++) {
        if (ns->watches[i].in_use) continue;
        ns->watches[i].in_use = 1;
        ns->watches[i].key = o;
        ns->watches[i].filter = filter;
        ns->watches[i].subtree = subtree ? 1 : 0;
        ns->watches[i].pending = 0;
        ns->watches[i].pending_kind = 0;
        *watch_id = i;
        return UK_STATUS_SUCCESS;
    }
    return UK_STATUS_NOT_SUPPORTED;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_notify_poll(uk_nt_ns *ns, int watch_id,
                                  uint32_t *kind_out)
{
    if (!ns || watch_id < 0 || watch_id >= 64 ||
        !ns->watches[watch_id].in_use)
        return UK_STATUS_INVALID_HANDLE;
    uk_nt_object *k = ns->watches[watch_id].key;
    if (!k || !k->in_use || k->deleted) return UK_STATUS_KEY_DELETED;
    if (!ns->watches[watch_id].pending) return UK_STATUS_TIMEOUT;
    if (kind_out) *kind_out = ns->watches[watch_id].pending_kind;
    ns->watches[watch_id].pending = 0;
    ns->watches[watch_id].pending_kind = 0;
    return UK_STATUS_SUCCESS;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_notify_cancel(uk_nt_ns *ns, int watch_id)
{
    if (!ns || watch_id < 0 || watch_id >= 64 ||
        !ns->watches[watch_id].in_use)
        return UK_STATUS_INVALID_HANDLE;
    memset(&ns->watches[watch_id], 0, sizeof ns->watches[watch_id]);
    return UK_STATUS_SUCCESS;
}

/* Security descriptor ledger: owner SID + DACL ACEs recorded per
 * object.  Ledger only -- uk_nt_access_check_ledger computes what
 * a DACL would decide, records a would-deny as a finding, and
 * still grants (SELinux allow-only per project ruling). */
static inline __attribute__((unused)) uk_ntstatus uk_nt_sd_set_owner(uk_nt_ns *ns, uk_nt_handle h,
                                     const char *owner_sid)
{
    uk_nt_object *o = uk_nt_handle_obj(ns, h);
    if (!o) return UK_STATUS_INVALID_HANDLE;
    if (!owner_sid || !*owner_sid || strlen(owner_sid) >= 64)
        return UK_STATUS_INVALID_PARAMETER;
    snprintf(o->sd_owner, sizeof o->sd_owner, "%s", owner_sid);
    o->has_sd = 1;
    ns->stat_sd_set++;
    if (o->type == UK_NT_OBJ_KEY)
        uk_nt_key_changed(ns, o, UK_REG_NOTIFY_CHANGE_SECURITY);
    return UK_STATUS_SUCCESS;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_sd_add_ace(uk_nt_ns *ns, uk_nt_handle h,
                                   int allow, uint32_t mask,
                                   const char *sid)
{
    uk_nt_object *o = uk_nt_handle_obj(ns, h);
    if (!o) return UK_STATUS_INVALID_HANDLE;
    if (!sid || !*sid || strlen(sid) >= 64 || mask == 0)
        return UK_STATUS_INVALID_PARAMETER;
    if (o->ndacl >= 8) return UK_STATUS_NOT_SUPPORTED;
    o->dacl[o->ndacl].allow = allow ? 1 : 0;
    o->dacl[o->ndacl].mask = mask;
    snprintf(o->dacl[o->ndacl].sid, 64, "%s", sid);
    o->ndacl++;
    o->has_sd = 1;
    ns->stat_sd_set++;
    if (o->type == UK_NT_OBJ_KEY)
        uk_nt_key_changed(ns, o, UK_REG_NOTIFY_CHANGE_SECURITY);
    return UK_STATUS_SUCCESS;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_sd_query(uk_nt_ns *ns, uk_nt_handle h,
                                 char *owner_out, size_t cap,
                                 int *nace)
{
    uk_nt_object *o = uk_nt_handle_obj(ns, h);
    if (!o) return UK_STATUS_INVALID_HANDLE;
    if (!o->has_sd) return UK_STATUS_OBJECT_NAME_NOT_FOUND;
    if (owner_out) {
        if (strlen(o->sd_owner) + 1 > cap)
            return UK_STATUS_BUFFER_TOO_SMALL;
        strcpy(owner_out, o->sd_owner);
    }
    if (nace) *nace = o->ndacl;
    return UK_STATUS_SUCCESS;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_sd_get_ace(uk_nt_ns *ns, uk_nt_handle h,
                                   int index, int *allow,
                                   uint32_t *mask, char *sid_out,
                                   size_t cap)
{
    uk_nt_object *o = uk_nt_handle_obj(ns, h);
    if (!o) return UK_STATUS_INVALID_HANDLE;
    if (index < 0 || index >= o->ndacl)
        return UK_STATUS_NO_MORE_ENTRIES;
    if (allow) *allow = o->dacl[index].allow;
    if (mask) *mask = o->dacl[index].mask;
    if (sid_out) {
        if (strlen(o->dacl[index].sid) + 1 > cap)
            return UK_STATUS_BUFFER_TOO_SMALL;
        strcpy(sid_out, o->dacl[index].sid);
    }
    return UK_STATUS_SUCCESS;
}
/* Ledger access check: would_deny reports the DACL verdict (deny
 * ACE for the SID or Everyone S-1-1-0 covering any desired bit,
 * or no allow ACE covering all desired bits when a DACL exists);
 * granted is always the full desired mask (allow-only). */
static inline __attribute__((unused)) uk_ntstatus uk_nt_access_check_ledger(uk_nt_ns *ns, uk_nt_handle h,
                                          const char *sid,
                                          uint32_t desired,
                                          uint32_t *granted,
                                          int *would_deny)
{
    uk_nt_object *o = uk_nt_handle_obj(ns, h);
    if (!o) return UK_STATUS_INVALID_HANDLE;
    if (!sid || !*sid || desired == 0)
        return UK_STATUS_INVALID_PARAMETER;
    int deny = 0;
    if (o->has_sd && o->ndacl > 0) {
        uint32_t allowed = 0;
        for (int i = 0; i < o->ndacl; i++) {
            if (strcmp(o->dacl[i].sid, sid) != 0 &&
                strcmp(o->dacl[i].sid, "S-1-1-0") != 0)
                continue;
            if (o->dacl[i].allow) allowed |= o->dacl[i].mask;
            else if (o->dacl[i].mask & desired) deny = 1;
        }
        if ((allowed & desired) != desired) deny = 1;
    }
    if (deny) ns->selinux_findings++;
    if (granted) *granted = desired;
    if (would_deny) *would_deny = deny;
    return UK_STATUS_SUCCESS;
}

/* NtQueryKey full-information face. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_query_key_full(uk_nt_ns *ns, uk_nt_handle h,
                                     int *subkeys, int *values,
                                     int *max_subkey_name,
                                     int *max_value_name,
                                     uint32_t *max_value_size,
                                     long *last_write_seq, int *is_link)
{
    uk_ntstatus st;
    uk_nt_object *o = uk_nt_key_handle(ns, h, &st);
    if (!o) return st;
    if (subkeys) *subkeys = o->nchildren;
    if (values) *values = o->nvalues;
    if (max_subkey_name) {
        int m = 0;
        for (int i = 0; i < o->nchildren; i++) {
            int L = (int)strlen(o->children[i]->name);
            if (L > m) m = L;
        }
        *max_subkey_name = m;
    }
    if (max_value_name) {
        int m = 0;
        for (int i = 0; i < o->nvalues; i++) {
            int L = (int)strlen(o->values[i].name);
            if (L > m) m = L;
        }
        *max_value_name = m;
    }
    if (max_value_size) {
        uint32_t m = 0;
        for (int i = 0; i < o->nvalues; i++)
            if (o->values[i].size > m) m = o->values[i].size;
        *max_value_size = m;
    }
    if (last_write_seq) *last_write_seq = o->last_write_seq;
    if (is_link) *is_link = o->is_link;
    return UK_STATUS_SUCCESS;
}

/* ================= phase4: Timer / Section / volatile query /
 * NtLoadKey-NtUnloadKey mount / notify-event linkage ================= */

/* Synthesize a unique anonymous name under \BaseNamedObjects. */
static inline __attribute__((unused)) void uk_nt_anon_name(uk_nt_ns *ns, const char *kind,
                                     char *out, size_t cap)
{
    snprintf(out, cap, "\\BaseNamedObjects\\uknt-%s-%ld-%ld",
             kind, (long)getpid(), ++ns->anon_counter);
}

/* NtCreateTimer / NtOpenTimer.  manual_reset=1 is a notification
 * timer (stays signaled until re-set/cancelled), 0 is a
 * synchronization timer (one successful wait consumes it).
 * name=NULL creates an anonymous timer. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_create_timer(uk_nt_ns *ns, uk_nt_handle *out,
                                       const char *name,
                                       int manual_reset, uint32_t attrs)
{
    if (!ns || !out) return UK_STATUS_INVALID_PARAMETER;
    char anon[UK_NT_PATH_MAX];
    if (!name) { uk_nt_anon_name(ns, "timer", anon, sizeof anon);
                 name = anon; }
    uk_nt_object *o = NULL;
    uk_ntstatus st = uk_nt_create_named2(ns, out, 0, name, attrs,
                                         UK_NT_OBJ_TIMER, &o);
    if (st == UK_STATUS_SUCCESS && o)
        o->manual_reset = manual_reset ? 1 : 0;
    return st;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_open_timer(uk_nt_ns *ns, uk_nt_handle *out,
                                     const char *name)
{ return uk_nt_open_named2(ns, out, name, UK_NT_OBJ_TIMER); }

/* NtSetTimer: due_ms is relative to now on the real monotonic
 * clock; period_ms>0 re-arms periodically.  Setting a timer
 * clears its signaled state. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_set_timer(uk_nt_ns *ns, uk_nt_handle h,
                                      long due_ms, long period_ms,
                                      int *prev_state)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_TIMER, &st);
    if (!o) return st;
    if (due_ms < 0 || period_ms < 0) return UK_STATUS_INVALID_PARAMETER;
    uk_nt_timer_refresh(ns, o);
    if (prev_state) *prev_state = o->signaled;
    o->signaled = 0;
    o->timer_armed = 1;
    o->timer_due_ms = uk_nt_now_ms() + due_ms;
    o->timer_period_ms = period_ms;
    ns->stat_timer_set++;
    return UK_STATUS_SUCCESS;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_cancel_timer(uk_nt_ns *ns, uk_nt_handle h,
                                         int *prev_state)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_TIMER, &st);
    if (!o) return st;
    uk_nt_timer_refresh(ns, o);
    if (prev_state) *prev_state = o->signaled;
    o->timer_armed = 0;
    o->timer_apc_pending = 0; /* phase6: cancel drops queued APC */
    return UK_STATUS_SUCCESS;
}
/* remaining_ms: -1 when not armed, 0 when due/signaled. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_query_timer(uk_nt_ns *ns, uk_nt_handle h,
                                        int *signaled, int *armed,
                                        long *remaining_ms,
                                        long *period_ms,
                                        int *manual_reset)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_TIMER, &st);
    if (!o) return st;
    uk_nt_timer_refresh(ns, o);
    if (signaled) *signaled = o->signaled;
    if (armed) *armed = o->timer_armed;
    if (remaining_ms) {
        if (!o->timer_armed) *remaining_ms = -1;
        else {
            long long r = o->timer_due_ms - uk_nt_now_ms();
            *remaining_ms = r > 0 ? (long)r : 0;
        }
    }
    if (period_ms) *period_ms = o->timer_period_ms;
    if (manual_reset) *manual_reset = o->manual_reset;
    return UK_STATUS_SUCCESS;
}

/* NtCreateSection / NtOpenSection: real file-backed shared
 * memory.  The backing file lives briefly under the guest
 * rootfs and is unlinked at once; views are real mmap mappings
 * with per-view protection.  name=NULL is anonymous. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_create_section(uk_nt_ns *ns, uk_nt_handle *out,
                                         const char *name,
                                         size_t size, uint32_t attrs)
{
    if (!ns || !out || size == 0) return UK_STATUS_INVALID_PARAMETER;
    char anon[UK_NT_PATH_MAX];
    if (!name) { uk_nt_anon_name(ns, "section", anon, sizeof anon);
                 name = anon; }
    uk_nt_object *o = NULL;
    uk_ntstatus st = uk_nt_create_named2(ns, out, 0, name, attrs,
                                         UK_NT_OBJ_SECTION, &o);
    if (st != UK_STATUS_SUCCESS || !o) return st;
    char host[UK_NT_PATH_MAX + 64];
    if (snprintf(host, sizeof host, "%s/.uknt-section-%ld-%ld",
                 ns->rootfs, (long)getpid(),
                 ++ns->anon_counter) >= (int)sizeof host) {
        uk_nt_close(ns, *out); *out = 0;
        return UK_STATUS_BUFFER_TOO_SMALL;
    }
    int fd = open(host, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (fd < 0 || ftruncate(fd, (off_t)size) != 0) {
        if (fd >= 0) { close(fd); unlink(host); }
        uk_nt_close(ns, *out); *out = 0;
        return UK_STATUS_ACCESS_DENIED;
    }
    unlink(host);
    o->fd = fd;
    o->section_size = size;
    snprintf(o->host_path, sizeof o->host_path, "%.*s",
             (int)sizeof o->host_path - 1, host);
    return UK_STATUS_SUCCESS;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_open_section(uk_nt_ns *ns, uk_nt_handle *out,
                                       const char *name)
{ return uk_nt_open_named2(ns, out, name, UK_NT_OBJ_SECTION); }

/* NtMapViewOfSection: offset must be page-aligned (4096);
 * view_size 0 maps to the end of the section. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_map_view_section(uk_nt_ns *ns, uk_nt_handle h,
                                           size_t offset,
                                           size_t view_size,
                                           uint32_t protect,
                                           void **base_out,
                                           size_t *mapped_out)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_SECTION, &st);
    if (!o) return st;
    if (!base_out || o->fd < 0) return UK_STATUS_INVALID_PARAMETER;
    if (offset % 4096 != 0 || offset >= o->section_size)
        return UK_STATUS_INVALID_PARAMETER;
    if (view_size == 0) view_size = o->section_size - offset;
    if (view_size > o->section_size - offset)
        return UK_STATUS_INVALID_PARAMETER;
    /* phase12 protection ceiling: a SEC_IMAGE section never
     * hands out a shared writable view (image pages are
     * copy-on-write; use uk_nt_map_view_section_ex with
     * UK_PAGE_WRITECOPY), and a read-only-ceiling section
     * refuses writable views.  Legacy sections (ceiling 0)
     * keep the phase4 behaviour. */
    if ((o->section_sec_flags & UK_SEC_IMAGE) &&
        (protect == UK_PAGE_READWRITE ||
         protect == UK_PAGE_EXECUTE_READWRITE))
        return UK_STATUS_ACCESS_DENIED;
    if (o->section_page_protect == UK_PAGE_READONLY &&
        (protect == UK_PAGE_READWRITE ||
         protect == UK_PAGE_EXECUTE_READWRITE))
        return UK_STATUS_ACCESS_DENIED;
    int prot;
    switch (protect) {
    case UK_PAGE_NOACCESS:          prot = PROT_NONE; break;
    case UK_PAGE_READONLY:          prot = PROT_READ; break;
    case UK_PAGE_READWRITE:         prot = PROT_READ | PROT_WRITE; break;
    case UK_PAGE_EXECUTE_READ:      prot = PROT_READ | PROT_EXEC; break;
    case UK_PAGE_EXECUTE_READWRITE:
        prot = PROT_READ | PROT_WRITE | PROT_EXEC; break;
    default: return UK_STATUS_INVALID_PARAMETER;
    }
    int slot = -1;
    for (int i = 0; i < 64; i++)
        if (!ns->views[i].in_use) { slot = i; break; }
    if (slot < 0) return UK_STATUS_NOT_SUPPORTED;
    void *base = mmap(NULL, view_size, prot, MAP_SHARED, o->fd,
                      (off_t)offset);
    if (base == MAP_FAILED) return UK_STATUS_ACCESS_DENIED;
    ns->views[slot].in_use = 1;
    ns->views[slot].base = base;
    ns->views[slot].len = view_size;
    ns->views[slot].section = o;
    ns->views[slot].protect = protect;
    ns->stat_section_map++;
    *base_out = base;
    if (mapped_out) *mapped_out = view_size;
    return UK_STATUS_SUCCESS;
}
/* NtUnmapViewOfSection: base must be an exact view base. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_unmap_view_section(uk_nt_ns *ns, void *base)
{
    if (!ns || !base) return UK_STATUS_INVALID_PARAMETER;
    for (int i = 0; i < 64; i++) {
        if (ns->views[i].in_use && ns->views[i].base == base) {
            munmap(base, ns->views[i].len);
            memset(&ns->views[i], 0, sizeof ns->views[i]);
            ns->stat_section_unmap++;
            return UK_STATUS_SUCCESS;
        }
    }
    return UK_STATUS_INVALID_PARAMETER;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_query_section(uk_nt_ns *ns, uk_nt_handle h,
                                        size_t *size_out,
                                        int *views_out)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_SECTION, &st);
    if (!o) return st;
    if (size_out) *size_out = o->section_size;
    if (views_out) {
        int n = 0;
        for (int i = 0; i < 64; i++)
            if (ns->views[i].in_use && ns->views[i].section == o) n++;
        *views_out = n;
    }
    return UK_STATUS_SUCCESS;
}
/* NtExtendSection: grow the backing; existing views stay valid. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_extend_section(uk_nt_ns *ns, uk_nt_handle h,
                                         size_t new_size)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_SECTION, &st);
    if (!o) return st;
    if (new_size <= o->section_size || o->fd < 0)
        return UK_STATUS_INVALID_PARAMETER;
    if (ftruncate(o->fd, (off_t)new_size) != 0)
        return UK_STATUS_ACCESS_DENIED;
    o->section_size = new_size;
    return UK_STATUS_SUCCESS;
}

/* Key flags query: volatile / link / mount nature of a key. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_query_key_flags(uk_nt_ns *ns, uk_nt_handle h,
                                          int *is_volatile,
                                          int *is_link, int *is_mount)
{
    uk_ntstatus st;
    uk_nt_object *o = uk_nt_key_handle(ns, h, &st);
    if (!o) return st;
    if (is_volatile) *is_volatile = o->is_volatile;
    if (is_link) *is_link = o->is_link;
    if (is_mount) *is_mount = o->is_mount;
    return UK_STATUS_SUCCESS;
}

/* Recursive teardown of a key subtree (NtUnloadKey). */
static inline __attribute__((unused)) void uk_nt_teardown_subtree(uk_nt_object *o)
{
    if (!o) return;
    while (o->nchildren > 0) {
        uk_nt_object *c = o->children[0];
        uk_nt_unlink_from_parent(c);
        uk_nt_teardown_subtree(c);
    }
    for (int i = 0; i < o->nvalues; i++) free(o->values[i].data);
    if (o->fd >= 0) close(o->fd);
    o->deleted = 1;
    uk_nt_unlink_from_parent(o);
    memset(o, 0, sizeof *o);
    o->fd = -1;
}
static inline __attribute__((unused)) long uk_nt_subtree_handles(uk_nt_object *o)
{
    if (!o) return 0;
    long n = o->handlecount;
    for (int i = 0; i < o->nchildren; i++)
        n += uk_nt_subtree_handles(o->children[i]);
    return n;
}

/* NtLoadKey: graft a UKNTHV1 hive file under mount_path
 * (\Registry\Machine\<name> or \Registry\User\<name>, which must
 * not already exist).  The file is fully validated before the
 * mount is created, so a corrupt file leaves no mount behind.
 * Record root components are stripped; the rest hangs under the
 * mount.  Flushing any key inside the mount writes the mount
 * back to this file; the main hive save excludes the mount. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_load_key(uk_nt_ns *ns, const char *mount_path,
                                     const char *host_path)
{
    if (!ns || !mount_path || !host_path)
        return UK_STATUS_INVALID_PARAMETER;
    /* mount must be \Registry\Machine|User\<leaf...> */
    const char *p = mount_path;
    char c1[UK_NT_NAME_MAX], c2[UK_NT_NAME_MAX], c3[UK_NT_NAME_MAX];
    if (!uk_nt_next_comp(&p, c1, sizeof c1) ||
        strcasecmp(c1, "Registry") != 0 ||
        !uk_nt_next_comp(&p, c2, sizeof c2) ||
        (strcasecmp(c2, "Machine") != 0 &&
         strcasecmp(c2, "User") != 0) ||
        !uk_nt_next_comp(&p, c3, sizeof c3))
        return UK_STATUS_INVALID_PARAMETER;
    uk_nt_handle probe = 0;
    if (UK_NT_SUCCESS(uk_nt_open_key(ns, &probe, 0, mount_path))) {
        uk_nt_close(ns, probe);
        return UK_STATUS_OBJECT_NAME_COLLISION;
    }
    FILE *f = fopen(host_path, "rb");
    if (!f)
        return errno == ENOENT ? UK_STATUS_OBJECT_NAME_NOT_FOUND
                               : UK_STATUS_ACCESS_DENIED;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f);
        return UK_STATUS_DATA_ERROR; }
    long sz = ftell(f);
    if (sz < 0 || sz > 64L * 1024L * 1024L) { fclose(f);
        return UK_STATUS_DATA_ERROR; }
    rewind(f);
    uint8_t *buf = malloc(sz ? (size_t)sz : 1);
    if (!buf) { fclose(f); return UK_STATUS_NOT_SUPPORTED; }
    size_t got = sz ? fread(buf, 1, (size_t)sz, f) : 0;
    fclose(f);
    if (got != (size_t)sz ||
        !uk_nt_hive_parse_mount(ns, buf, (size_t)sz, 0, mount_path)) {
        free(buf);
        return UK_STATUS_DATA_ERROR; /* no mount created */
    }
    uk_nt_handle mh = 0;
    uk_ntstatus st = uk_nt_create_key(ns, &mh, 0, mount_path, NULL);
    if (!UK_NT_SUCCESS(st)) { free(buf); return st; }
    uk_ntstatus kst;
    uk_nt_object *mount = uk_nt_key_handle(ns, mh, &kst);
    if (!mount) { free(buf); uk_nt_close(ns, mh); return kst; }
    mount->is_mount = 1;
    snprintf(mount->mount_source, sizeof mount->mount_source,
             "%s", host_path);
    int ok = uk_nt_hive_parse_mount(ns, buf, (size_t)sz, 1, mount_path);
    free(buf);
    uk_nt_close(ns, mh);
    if (!ok) {
        uk_nt_teardown_subtree(mount);
        return UK_STATUS_DATA_ERROR;
    }
    ns->stat_load_key++;
    return UK_STATUS_SUCCESS;
}

/* NtUnloadKey: remove a whole mounted subtree.  Refused loudly
 * while any handle into the subtree is open, and for keys that
 * are not mount roots. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_unload_key(uk_nt_ns *ns, const char *mount_path)
{
    if (!ns || !mount_path) return UK_STATUS_INVALID_PARAMETER;
    uk_nt_handle mh = 0;
    uk_ntstatus st = uk_nt_open_key(ns, &mh, 0, mount_path);
    if (!UK_NT_SUCCESS(st)) return st;
    uk_ntstatus kst;
    uk_nt_object *mount = uk_nt_key_handle(ns, mh, &kst);
    if (!mount) { uk_nt_close(ns, mh); return kst; }
    if (!mount->is_mount) {
        uk_nt_close(ns, mh);
        return UK_STATUS_INVALID_PARAMETER;
    }
    if (uk_nt_subtree_handles(mount) > 1) {
        uk_nt_close(ns, mh);
        return UK_STATUS_ACCESS_DENIED; /* handles still open */
    }
    uk_nt_close(ns, mh);
    uk_nt_teardown_subtree(mount);
    ns->stat_unload_key++;
    return UK_STATUS_SUCCESS;
}

/* NtNotifyChangeKey with an event: a matching change signals
 * the event object as well as setting the poll watch pending. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_notify_change_key_event(uk_nt_ns *ns, uk_nt_handle h,
                                              uint32_t filter,
                                              int subtree,
                                              uk_nt_handle event_h,
                                              int *watch_id)
{
    uk_ntstatus st;
    uk_nt_object *ev = uk_nt_sync_handle(ns, event_h,
                                         UK_NT_OBJ_EVENT, &st);
    if (!ev) return st;
    st = uk_nt_notify_change_key(ns, h, filter, subtree, watch_id);
    if (!UK_NT_SUCCESS(st)) return st;
    ns->watches[*watch_id].event = ev;
    return UK_STATUS_SUCCESS;
}

/* ================= phase5: IoCompletion / Job objects,
 * key class face =================
 * Clean-room from public NT semantics.  Single process, single
 * thread: completion packets and job process ids are true
 * ledgers in this namespace; no host process is created or
 * killed by the job face (guest pid accounting only, recorded
 * as such), and a blocking remove is not faked -- an empty
 * queue is a loud poll TIMEOUT. */

/* NtCreateIoCompletion / NtOpenIoCompletion.  name=NULL creates
 * an anonymous completion port.  concurrency is recorded for
 * query; this single-thread face does not enforce it. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_create_io_completion(uk_nt_ns *ns, uk_nt_handle *out,
                                       const char *name,
                                       long concurrency,
                                       uint32_t attrs)
{
    if (!ns || !out || concurrency < 0)
        return UK_STATUS_INVALID_PARAMETER;
    char anon[UK_NT_PATH_MAX];
    if (!name) { uk_nt_anon_name(ns, "iocp", anon, sizeof anon);
                 name = anon; }
    uk_nt_object *o = NULL;
    uk_ntstatus st = uk_nt_create_named2(ns, out, 0, name, attrs,
                                         UK_NT_OBJ_IOCOMPLETION, &o);
    if (st == UK_STATUS_SUCCESS && o)
        o->iocp_concurrency = concurrency;
    return st;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_open_io_completion(uk_nt_ns *ns, uk_nt_handle *out,
                                     const char *name)
{ return uk_nt_open_named2(ns, out, name, UK_NT_OBJ_IOCOMPLETION); }

/* NtSetIoCompletion: queue one completion packet (FIFO, cap 64;
 * a full queue is refused loudly, the packet is not dropped
 * silently). */
static inline __attribute__((unused)) uk_ntstatus uk_nt_post_io_completion(uk_nt_ns *ns, uk_nt_handle h,
                                     uintptr_t key,
                                     uintptr_t apc_context,
                                     uk_ntstatus io_status,
                                     size_t bytes)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_IOCOMPLETION, &st);
    if (!o) return st;
    if (o->iocp_depth >= 64) return UK_STATUS_NOT_SUPPORTED;
    int tail = (o->iocp_head + o->iocp_depth) % 64;
    o->iocp_queue[tail].key = key;
    o->iocp_queue[tail].apc_context = apc_context;
    o->iocp_queue[tail].status = io_status;
    o->iocp_queue[tail].bytes = bytes;
    o->iocp_depth++;
    o->signaled = 1;
    ns->stat_iocp_post++;
    return UK_STATUS_SUCCESS;
}

/* NtRemoveIoCompletion, poll form: dequeue the oldest packet;
 * an empty queue returns STATUS_TIMEOUT, never a fake packet. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_remove_io_completion(uk_nt_ns *ns, uk_nt_handle h,
                                       uintptr_t *key_out,
                                       uintptr_t *apc_out,
                                       uk_ntstatus *status_out,
                                       size_t *bytes_out)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_IOCOMPLETION, &st);
    if (!o) return st;
    if (o->iocp_depth == 0) return UK_STATUS_TIMEOUT;
    if (key_out) *key_out = o->iocp_queue[o->iocp_head].key;
    if (apc_out) *apc_out = o->iocp_queue[o->iocp_head].apc_context;
    if (status_out) *status_out = o->iocp_queue[o->iocp_head].status;
    if (bytes_out) *bytes_out = o->iocp_queue[o->iocp_head].bytes;
    o->iocp_head = (o->iocp_head + 1) % 64;
    o->iocp_depth--;
    o->signaled = o->iocp_depth > 0;
    ns->stat_iocp_remove++;
    return UK_STATUS_SUCCESS;
}

static inline __attribute__((unused)) uk_ntstatus uk_nt_query_io_completion(uk_nt_ns *ns, uk_nt_handle h,
                                      int *depth, long *concurrency)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_IOCOMPLETION, &st);
    if (!o) return st;
    if (depth) *depth = o->iocp_depth;
    if (concurrency) *concurrency = o->iocp_concurrency;
    return UK_STATUS_SUCCESS;
}

/* NtCreateJobObject / NtOpenJobObject.  A job with no assigned
 * processes is signaled; assigning a process clears that, the
 * last exit (or terminate) sets it again. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_create_job(uk_nt_ns *ns, uk_nt_handle *out,
                                       const char *name,
                                       uint32_t attrs)
{
    if (!ns || !out) return UK_STATUS_INVALID_PARAMETER;
    char anon[UK_NT_PATH_MAX];
    if (!name) { uk_nt_anon_name(ns, "job", anon, sizeof anon);
                 name = anon; }
    uk_nt_object *o = NULL;
    uk_ntstatus st = uk_nt_create_named2(ns, out, 0, name, attrs,
                                         UK_NT_OBJ_JOB, &o);
    if (st == UK_STATUS_SUCCESS && o) o->signaled = 1;
    return st;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_open_job(uk_nt_ns *ns, uk_nt_handle *out,
                                     const char *name)
{ return uk_nt_open_named2(ns, out, name, UK_NT_OBJ_JOB); }

/* NtSetInformationJobObject (active-process limit subset):
 * limit>0 caps simultaneously assigned processes, 0 clears. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_set_job_active_limit(uk_nt_ns *ns, uk_nt_handle h,
                                       long limit)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &st);
    if (!o) return st;
    if (limit < 0) return UK_STATUS_INVALID_PARAMETER;
    o->job_active_limit = limit;
    return UK_STATUS_SUCCESS;
}

/* NtAssignProcessToJobObject, guest-pid ledger form.  Refused
 * loudly (and counted) when the job is terminated, the pid is
 * already assigned, or the active limit is reached. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_assign_job_process(uk_nt_ns *ns, uk_nt_handle h,
                                       long guest_pid)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &st);
    if (!o) return st;
    if (guest_pid <= 0) return UK_STATUS_INVALID_PARAMETER;
    if (o->job_terminated) {
        ns->stat_job_refused++;
        return UK_STATUS_ACCESS_DENIED;
    }
    for (int i = 0; i < o->job_active; i++)
        if (o->job_pids[i] == guest_pid)
            return UK_STATUS_OBJECT_NAME_COLLISION;
    if (o->job_active_limit > 0 &&
        o->job_active >= o->job_active_limit) {
        ns->stat_job_refused++;
        uk_nt_job_notify13(ns, o,
            UK_JOB_MSG_ACTIVE_PROCESS_LIMIT, guest_pid);
        return UK_STATUS_ACCESS_DENIED;
    }
    if (o->job_active >= 64) return UK_STATUS_NOT_SUPPORTED;
    o->job_pid_cpu[o->job_active] = 0; /* phase6 accounting */
    o->job_pid_mem[o->job_active] = 0;
    o->job_pids[o->job_active++] = guest_pid;
    o->job_total_assigned++;
    o->signaled = 0;
    ns->stat_job_assign++;
    uk_nt_job_notify13(ns, o, UK_JOB_MSG_NEW_PROCESS,
                       guest_pid);
    return UK_STATUS_SUCCESS;
}

/* Record one assigned guest process exiting the job. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_job_process_exit(uk_nt_ns *ns, uk_nt_handle h,
                                     long guest_pid)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &st);
    if (!o) return st;
    for (int i = 0; i < o->job_active; i++) {
        if (o->job_pids[i] != guest_pid) continue;
        memmove(&o->job_pids[i], &o->job_pids[i + 1],
                (size_t)(o->job_active - i - 1) * sizeof(long));
        memmove(&o->job_pid_cpu[i], &o->job_pid_cpu[i + 1],
                (size_t)(o->job_active - i - 1) * sizeof(long long));
        memmove(&o->job_pid_mem[i], &o->job_pid_mem[i + 1],
                (size_t)(o->job_active - i - 1) * sizeof(long long));
        o->job_active--;
        o->job_total_exited++;
        if (o->job_active == 0) o->signaled = 1;
        ns->stat_job_exit++;
        uk_nt_job_notify13(ns, o, UK_JOB_MSG_EXIT_PROCESS,
                           guest_pid);
        if (o->job_active == 0)
            uk_nt_job_notify13(ns, o,
                UK_JOB_MSG_ACTIVE_PROCESS_ZERO, 0);
        return UK_STATUS_SUCCESS;
    }
    return UK_STATUS_OBJECT_NAME_NOT_FOUND;
}

/* NtTerminateJobObject, ledger form: every assigned process is
 * recorded exited with the given code and the job becomes
 * signaled; no host process is signalled by this face.
 * Terminating an already-terminated job succeeds without
 * double-counting. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_terminate_job(uk_nt_ns *ns, uk_nt_handle h,
                                  uint32_t exit_code)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &st);
    if (!o) return st;
    if (!o->job_terminated) {
        int was_active13 = o->job_active;
        o->job_terminated = 1;
        o->job_exit_code = exit_code;
        o->job_total_exited += o->job_active;
        o->job_active = 0;
        o->signaled = 1;
        ns->stat_job_terminate++;
        if (was_active13 > 0)
            uk_nt_job_notify13(ns, o,
                UK_JOB_MSG_ACTIVE_PROCESS_ZERO, 0);
    }
    return UK_STATUS_SUCCESS;
}

/* NtQueryInformationJobObject (accounting subset). */
static inline __attribute__((unused)) uk_ntstatus uk_nt_query_job(uk_nt_ns *ns, uk_nt_handle h,
                                  int *active, long *total_assigned,
                                  long *total_exited, int *terminated,
                                  long *active_limit)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &st);
    if (!o) return st;
    if (active) *active = o->job_active;
    if (total_assigned) *total_assigned = o->job_total_assigned;
    if (total_exited) *total_exited = o->job_total_exited;
    if (terminated) *terminated = o->job_terminated;
    if (active_limit) *active_limit = o->job_active_limit;
    return UK_STATUS_SUCCESS;
}

/* Registry key class face.  The class string lives in memory
 * only: the UKNTHV1 hive format does not carry it, so a
 * save/load round-trip drops it (recorded, not faked).  An
 * empty/NULL class clears it. */
static inline __attribute__((unused)) uk_ntstatus uk_nt_set_key_class(uk_nt_ns *ns, uk_nt_handle h,
                                  const char *key_class)
{
    uk_ntstatus st;
    uk_nt_object *o = uk_nt_key_handle(ns, h, &st);
    if (!o) return st;
    if (key_class && strlen(key_class) >= sizeof o->key_class)
        return UK_STATUS_INVALID_PARAMETER;
    snprintf(o->key_class, sizeof o->key_class, "%s",
             key_class ? key_class : "");
    return UK_STATUS_SUCCESS;
}
static inline __attribute__((unused)) uk_ntstatus uk_nt_query_key_class(uk_nt_ns *ns, uk_nt_handle h,
                                    char *out, size_t cap,
                                    size_t *len_out)
{
    uk_ntstatus st;
    uk_nt_object *o = uk_nt_key_handle(ns, h, &st);
    if (!o) return st;
    size_t need = strlen(o->key_class) + 1;
    if (len_out) *len_out = need;
    if (!out || cap < need) return UK_STATUS_BUFFER_TOO_SMALL;
    memcpy(out, o->key_class, need);
    return UK_STATUS_SUCCESS;
}

/* ================= phase6 =================
 * Consumer wiring surface + IOCP/file completion linkage +
 * timer APC registration/delivery + job CPU/memory limits.
 *
 * The consumer face is the one true wiring point offered to the
 * NT Native API and PE loader lines: they translate DOS/Win32
 * paths through this object namespace instead of inventing their
 * own rootfs mapping.  Honest boundary: those lines do not yet
 * include this header (21 uk_nt_* symbol names collide with
 * src/uk_nt_native.h, so a shared TU needs a rename/bridge
 * round first); this face is exercised directly by the gate. */

/* Translate a DOS/Win32 path to a host path under the guest
 * rootfs via the namespace (\??\C: symlink).  Accepted forms:
 * C:\a\b, C:/a/b, \\?\C:\a, \\.\C:\a, \??\C:\a,
 * \DosDevices\C:\a, \Device\HarddiskVolume1\a.  Only drive C:
 * exists; other drives are refused OBJECT_NAME_NOT_FOUND,
 * relative paths INVALID_PARAMETER, and ".." escape above the
 * volume root ACCESS_DENIED (never clamped). */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_consumer_translate_dos_path(uk_nt_ns *ns, const char *dos_path,
                                  char *out, size_t cap)
{
    if (!ns || !dos_path || !out || cap < 2)
        return UK_STATUS_INVALID_PARAMETER;
    const char *p = dos_path;
    if (strncmp(p, "\\\\?\\", 4) == 0 || strncmp(p, "\\\\.\\", 4) == 0)
        p += 4;
    char nt[UK_NT_PATH_MAX];
    if (strncmp(p, "\\Device\\HarddiskVolume1", 23) == 0 &&
        (p[23] == '\\' || p[23] == '/' || p[23] == 0)) {
        snprintf(nt, sizeof nt, "%s", p);
    } else {
        if (strncmp(p, "\\??\\", 4) == 0) p += 4;
        else if (strncmp(p, "\\DosDevices\\", 12) == 0) p += 12;
        if (!((p[0] >= 'A' && p[0] <= 'Z') ||
              (p[0] >= 'a' && p[0] <= 'z')) || p[1] != ':')
            return UK_STATUS_INVALID_PARAMETER;
        if (p[0] != 'C' && p[0] != 'c')
            return UK_STATUS_OBJECT_NAME_NOT_FOUND;
        const char *rest = p + 2;
        if (rest[0] && rest[0] != '\\' && rest[0] != '/')
            return UK_STATUS_INVALID_PARAMETER; /* drive-relative */
        snprintf(nt, sizeof nt, "\\??\\C:%s", rest);
    }
    for (char *q = nt; *q; q++) if (*q == '/') *q = '\\';
    uk_ntstatus st = uk_nt_translate_path(ns, nt, out, cap);
    if (UK_NT_SUCCESS(st)) ns->stat_consumer_translate++;
    return st;
}

/* Associate a file handle with an IoCompletion port under a
 * completion key (NtSetInformationFile FileCompletionInformation
 * shape).  iocp_h==0 dissociates.  Re-association replaces. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_associate_file_io_completion(uk_nt_ns *ns, uk_nt_handle file_h,
                                   uk_nt_handle iocp_h,
                                   uintptr_t key)
{
    uk_nt_object *f = uk_nt_handle_obj(ns, file_h);
    if (!f || f->type != UK_NT_OBJ_FILE)
        return UK_STATUS_INVALID_HANDLE;
    if (!iocp_h) { f->file_iocp = NULL; f->file_iocp_key = 0;
                   return UK_STATUS_SUCCESS; }
    uk_ntstatus st; uk_nt_object *c =
        uk_nt_sync_handle(ns, iocp_h, UK_NT_OBJ_IOCOMPLETION, &st);
    if (!c) return st;
    f->file_iocp = c;
    f->file_iocp_key = key;
    return UK_STATUS_SUCCESS;
}

/* Write/read with completion linkage: the real I/O runs first;
 * on success a packet (key, apc_context, SUCCESS, bytes) is
 * posted to the associated port.  An unassociated file performs
 * plain I/O.  A full port queue is refused loudly with
 * NOT_SUPPORTED and counted -- the I/O already happened and is
 * reported in *done, the packet is never silently dropped. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_file_io_completion(uk_nt_ns *ns, uk_nt_handle h, int is_write,
                         void *buf, uint32_t len,
                         uintptr_t apc_context, uint32_t *done)
{
    uk_nt_object *f = uk_nt_handle_obj(ns, h);
    if (!f || f->type != UK_NT_OBJ_FILE || f->fd < 0)
        return UK_STATUS_INVALID_HANDLE;
    uint32_t n = 0;
    uk_ntstatus st = is_write
        ? uk_nt_write_file(ns, h, buf, len, &n)
        : uk_nt_read_file(ns, h, buf, len, &n);
    if (done) *done = n;
    if (!UK_NT_SUCCESS(st) || !f->file_iocp) return st;
    uk_nt_object *c = f->file_iocp;
    if (c->iocp_depth >= 64) {
        ns->stat_iocp_file_refused++;
        return UK_STATUS_NOT_SUPPORTED;
    }
    int tail = (c->iocp_head + c->iocp_depth) % 64;
    c->iocp_queue[tail].key = f->file_iocp_key;
    c->iocp_queue[tail].apc_context = apc_context;
    c->iocp_queue[tail].status = UK_STATUS_SUCCESS;
    c->iocp_queue[tail].bytes = n;
    c->iocp_depth++;
    c->signaled = 1;
    ns->stat_iocp_post++;
    ns->stat_iocp_file_post++;
    return UK_STATUS_SUCCESS;
}
static inline __attribute__((unused)) uk_ntstatus
uk_nt_write_file_completion(uk_nt_ns *ns, uk_nt_handle h,
                            const void *buf, uint32_t len,
                            uintptr_t apc_context, uint32_t *written)
{ return uk_nt_file_io_completion(ns, h, 1, (void *)buf, len,
                                   apc_context, written); }
static inline __attribute__((unused)) uk_ntstatus
uk_nt_read_file_completion(uk_nt_ns *ns, uk_nt_handle h,
                           void *buf, uint32_t len,
                           uintptr_t apc_context, uint32_t *read_out)
{ return uk_nt_file_io_completion(ns, h, 0, buf, len,
                                   apc_context, read_out); }

/* Timer APC face: register an APC context on a timer
 * (NtSetTimer TimerApcRoutine/ApcContext shape, ledger form --
 * no guest code runs).  When the timer fires the APC is queued;
 * uk_nt_deliver_timer_apc is the alertable-wait delivery point:
 * it returns the context exactly once per queued fire, or
 * STATUS_TIMEOUT when nothing is pending.  Cancelling the timer
 * drops a queued APC.  Re-registering replaces the context. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_set_timer_apc(uk_nt_ns *ns, uk_nt_handle h,
                    uintptr_t apc_context)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_TIMER, &st);
    if (!o) return st;
    o->timer_apc_context = apc_context;
    o->timer_apc_registered = 1;
    return UK_STATUS_SUCCESS;
}
static inline __attribute__((unused)) uk_ntstatus
uk_nt_deliver_timer_apc(uk_nt_ns *ns, uk_nt_handle h,
                        uintptr_t *context_out)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_TIMER, &st);
    if (!o) return st;
    uk_nt_timer_refresh(ns, o);
    if (!o->timer_apc_pending) return UK_STATUS_TIMEOUT;
    o->timer_apc_pending = 0;
    if (context_out) *context_out = o->timer_apc_context;
    ns->stat_timer_apc_deliver++;
    return UK_STATUS_SUCCESS;
}

/* Job CPU-time / memory limits (NtSetInformationJobObject
 * BasicLimitInformation subset, accounting form): limits are
 * enforced on accounted usage reported per guest pid; a report
 * that would exceed a limit is refused whole (ACCESS_DENIED,
 * counted, no partial accounting).  0 clears a limit.  Totals
 * survive process exit; per-pid rows leave with the pid. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_set_job_limits(uk_nt_ns *ns, uk_nt_handle h,
                     long long cpu_limit_ms,
                     long long mem_limit_bytes)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &st);
    if (!o) return st;
    if (cpu_limit_ms < 0 || mem_limit_bytes < 0)
        return UK_STATUS_INVALID_PARAMETER;
    o->job_cpu_limit_ms = cpu_limit_ms;
    o->job_mem_limit_bytes = mem_limit_bytes;
    return UK_STATUS_SUCCESS;
}
static inline __attribute__((unused)) uk_ntstatus
uk_nt_job_account_usage(uk_nt_ns *ns, uk_nt_handle h, long guest_pid,
                        long long cpu_delta_ms,
                        long long mem_delta_bytes)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &st);
    if (!o) return st;
    if (cpu_delta_ms < 0 || mem_delta_bytes < 0)
        return UK_STATUS_INVALID_PARAMETER;
    for (int i = 0; i < o->job_active; i++) {
        if (o->job_pids[i] != guest_pid) continue;
        /* phase12 per-process limit (JOB_OBJECT_LIMIT_PROCESS_
         * TIME / PROCESS_MEMORY shape): a report that would
         * push this pid past its own limit is refused whole
         * and only this pid is recorded exited with the
         * per-process exit code; the job itself stays alive
         * and other pids keep accounting.  Ledger form. */
        if ((o->job_per_pid_cpu_limit_ms > 0 &&
             o->job_pid_cpu[i] + cpu_delta_ms >
                 o->job_per_pid_cpu_limit_ms) ||
            (o->job_per_pid_mem_limit_bytes > 0 &&
             o->job_pid_mem[i] + mem_delta_bytes >
                 o->job_per_pid_mem_limit_bytes)) {
            ns->stat_job_limit_refused++;
            ns->stat_job_per_pid_kill++;
            uk_nt_job_notify13(ns, o,
                (o->job_per_pid_cpu_limit_ms > 0 &&
                 o->job_pid_cpu[i] + cpu_delta_ms >
                     o->job_per_pid_cpu_limit_ms)
                    ? UK_JOB_MSG_END_OF_PROCESS_TIME
                    : UK_JOB_MSG_PROCESS_MEMORY_LIMIT,
                guest_pid);
            if (o->job_killed_n < 64) {
                o->job_killed_pids[o->job_killed_n] = guest_pid;
                o->job_killed_codes[o->job_killed_n] =
                    o->job_per_pid_exit_code;
                o->job_killed_n++;
            }
            uk_nt_job_process_exit(ns, h, guest_pid);
            return UK_STATUS_ACCESS_DENIED;
        }
        if ((o->job_cpu_limit_ms > 0 &&
             o->job_cpu_used_ms + cpu_delta_ms >
                 o->job_cpu_limit_ms) ||
            (o->job_mem_limit_bytes > 0 &&
             o->job_mem_used_bytes + mem_delta_bytes >
                 o->job_mem_limit_bytes)) {
            ns->stat_job_limit_refused++;
            uk_nt_job_notify13(ns, o,
                (o->job_cpu_limit_ms > 0 &&
                 o->job_cpu_used_ms + cpu_delta_ms >
                     o->job_cpu_limit_ms)
                    ? UK_JOB_MSG_END_OF_JOB_TIME
                    : UK_JOB_MSG_JOB_MEMORY_LIMIT,
                guest_pid);
            /* phase11: limit action=terminate linkage -- the
             * over-limit report is still refused whole (no
             * partial accounting), and the job terminates with
             * the recorded exit code. */
            if (o->job_limit_action == 1 && !o->job_terminated) {
                ns->stat_job_limit_terminate++;
                uk_nt_terminate_job(ns, h,
                                    o->job_limit_exit_code);
            }
            return UK_STATUS_ACCESS_DENIED;
        }
        o->job_pid_cpu[i] += cpu_delta_ms;
        o->job_pid_mem[i] += mem_delta_bytes;
        o->job_cpu_used_ms += cpu_delta_ms;
        o->job_mem_used_bytes += mem_delta_bytes;
        /* phase14 NOTIFICATION_LIMIT: accepted accounting that
         * reaches the notification user-time threshold posts
         * once per arming; the report itself still succeeds
         * (notification, not a hard limit). */
        if (o->job_notify_cpu_limit_ms > 0 &&
            !o->job_notify_limit_fired &&
            o->job_cpu_used_ms >= o->job_notify_cpu_limit_ms) {
            o->job_notify_limit_fired = 1;
            ns->stat_job_notification_limit++;
            uk_nt_job_notify13(ns, o,
                UK_JOB_MSG_NOTIFICATION_LIMIT, guest_pid);
        }
        return UK_STATUS_SUCCESS;
    }
    return UK_STATUS_OBJECT_NAME_NOT_FOUND;
}
static inline __attribute__((unused)) uk_ntstatus
uk_nt_query_job_limits(uk_nt_ns *ns, uk_nt_handle h,
                       long long *cpu_limit_ms,
                       long long *mem_limit_bytes,
                       long long *cpu_used_ms,
                       long long *mem_used_bytes)
{
    uk_ntstatus st; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &st);
    if (!o) return st;
    if (cpu_limit_ms) *cpu_limit_ms = o->job_cpu_limit_ms;
    if (mem_limit_bytes) *mem_limit_bytes = o->job_mem_limit_bytes;
    if (cpu_used_ms) *cpu_used_ms = o->job_cpu_used_ms;
    if (mem_used_bytes) *mem_used_bytes = o->job_mem_used_bytes;
    return UK_STATUS_SUCCESS;
}

/* ================= phase11 =================
 * Section named file backing + IoCompletion batch remove/post +
 * Job limit terminate linkage + generic named sync-object
 * open/query (the cross-store bridge primitive the PE sync store
 * can consume; the PE store itself is not yet rewired onto this
 * namespace, recorded as such).  Clean-room from public NT
 * semantics (NtCreateSection FileHandle form,
 * NtRemoveIoCompletionEx batch shape, JOB_OBJECT_LIMIT_*
 * terminate-on-limit behaviour). */

/* NtCreateSection with a file handle: the section is backed by
 * the real guest file behind file_h (dup'd fd, same inode), so
 * view writes land in the file and file writes are visible
 * through views.  max_size=0 takes the current file size;
 * max_size larger extends the file (ftruncate) like
 * MaximumSize; max_size smaller than the file is refused.
 * An empty file with max_size=0 is refused loudly.  name=NULL
 * creates an anonymous file-backed section. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_create_section_file(uk_nt_ns *ns, uk_nt_handle *out,
                          const char *name, uk_nt_handle file_h,
                          size_t max_size, uint32_t attrs)
{
    if (!ns || !out) return UK_STATUS_INVALID_PARAMETER;
    uk_nt_object *f = uk_nt_handle_obj(ns, file_h);
    if (!f || f->type != UK_NT_OBJ_FILE || f->fd < 0)
        return UK_STATUS_INVALID_HANDLE;
    struct stat st;
    if (fstat(f->fd, &st) != 0 || !S_ISREG(st.st_mode))
        return UK_STATUS_INVALID_PARAMETER;
    size_t size = max_size ? max_size : (size_t)st.st_size;
    if (size == 0 || size < (size_t)st.st_size)
        return UK_STATUS_INVALID_PARAMETER;
    char anon[UK_NT_PATH_MAX];
    if (!name) { uk_nt_anon_name(ns, "section", anon, sizeof anon);
                 name = anon; }
    uk_nt_object *o = NULL;
    uk_ntstatus s = uk_nt_create_named2(ns, out, 0, name, attrs,
                                        UK_NT_OBJ_SECTION, &o);
    if (s != UK_STATUS_SUCCESS || !o) return s;
    int fd = dup(f->fd);
    if (fd < 0 || (size > (size_t)st.st_size &&
                   ftruncate(fd, (off_t)size) != 0)) {
        if (fd >= 0) close(fd);
        uk_nt_close(ns, *out); *out = 0;
        return UK_STATUS_ACCESS_DENIED;
    }
    o->fd = fd;
    o->section_size = size;
    o->section_file_backed = 1;
    /* phase12: legacy file sections are COMMIT/RW-ceiling;
     * uk_nt_create_section_file_ex overrides both. */
    o->section_sec_flags = UK_SEC_COMMIT;
    o->section_page_protect = UK_PAGE_READWRITE;
    snprintf(o->host_path, sizeof o->host_path, "%s", f->host_path);
    ns->stat_section_file++;
    return UK_STATUS_SUCCESS;
}
/* Backing query: file_backed=1 plus the guest file host path
 * for file-backed sections, 0 for anonymous pagefile sections. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_query_section_backing(uk_nt_ns *ns, uk_nt_handle h,
                            int *file_backed,
                            char *host_out, size_t cap)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_SECTION, &s);
    if (!o) return s;
    if (file_backed) *file_backed = o->section_file_backed;
    if (host_out && cap > 0)
        snprintf(host_out, cap, "%s", o->host_path);
    return UK_STATUS_SUCCESS;
}

/* IoCompletion batch face (NtRemoveIoCompletionEx shape). */
typedef struct uk_nt_io_completion_entry {
    uintptr_t key;
    uintptr_t apc_context;
    uk_ntstatus status;
    size_t bytes;
} uk_nt_io_completion_entry;

/* Batch post, all-or-nothing: if the whole batch does not fit
 * the 64-packet queue it is refused loudly and nothing queues
 * (no silent partial post). */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_post_io_completion_batch(uk_nt_ns *ns, uk_nt_handle h,
                               const uk_nt_io_completion_entry *entries,
                               int count)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_IOCOMPLETION, &s);
    if (!o) return s;
    if (!entries || count <= 0)
        return UK_STATUS_INVALID_PARAMETER;
    if (o->iocp_depth + count > 64)
        return UK_STATUS_NOT_SUPPORTED;
    for (int i = 0; i < count; i++) {
        int tail = (o->iocp_head + o->iocp_depth) % 64;
        o->iocp_queue[tail].key = entries[i].key;
        o->iocp_queue[tail].apc_context = entries[i].apc_context;
        o->iocp_queue[tail].status = entries[i].status;
        o->iocp_queue[tail].bytes = entries[i].bytes;
        o->iocp_depth++;
    }
    o->signaled = 1;
    ns->stat_iocp_post += count;
    ns->stat_iocp_batch_post++;
    return UK_STATUS_SUCCESS;
}
/* Batch remove, poll form: dequeue up to max_entries packets
 * FIFO into entries; *removed_out is the true count.  An empty
 * queue returns STATUS_TIMEOUT with *removed_out=0, never a
 * fake packet. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_remove_io_completion_batch(uk_nt_ns *ns, uk_nt_handle h,
                                 uk_nt_io_completion_entry *entries,
                                 int max_entries, int *removed_out)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_IOCOMPLETION, &s);
    if (!o) return s;
    if (!entries || max_entries <= 0 || !removed_out)
        return UK_STATUS_INVALID_PARAMETER;
    *removed_out = 0;
    if (o->iocp_depth == 0) return UK_STATUS_TIMEOUT;
    int n = o->iocp_depth < max_entries ? o->iocp_depth
                                         : max_entries;
    for (int i = 0; i < n; i++) {
        entries[i].key = o->iocp_queue[o->iocp_head].key;
        entries[i].apc_context =
            o->iocp_queue[o->iocp_head].apc_context;
        entries[i].status = o->iocp_queue[o->iocp_head].status;
        entries[i].bytes = o->iocp_queue[o->iocp_head].bytes;
        o->iocp_head = (o->iocp_head + 1) % 64;
    }
    o->iocp_depth -= n;
    o->signaled = o->iocp_depth > 0;
    *removed_out = n;
    ns->stat_iocp_remove += n;
    ns->stat_iocp_batch_remove++;
    return UK_STATUS_SUCCESS;
}

/* Job limit action: 0 = refuse over-limit reports only (the
 * phase6 behaviour), 1 = terminate the job with exit_code when
 * a usage report would exceed a CPU/memory limit (the report
 * itself is still refused whole, no partial accounting).
 * Ledger form: no host process is signalled. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_set_job_limit_action(uk_nt_ns *ns, uk_nt_handle h,
                           int action, uint32_t exit_code)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &s);
    if (!o) return s;
    if (action != 0 && action != 1)
        return UK_STATUS_INVALID_PARAMETER;
    o->job_limit_action = action;
    o->job_limit_exit_code = exit_code;
    return UK_STATUS_SUCCESS;
}

/* Generic named sync-object open: resolve a name in the object
 * namespace and open it iff it is a synchronization-class
 * object (Event/Mutant/Semaphore/Timer/Section/IoCompletion/
 * Job), reporting its type.  This is the bridge primitive a
 * second store (PE Win32 sync names) resolves through instead
 * of keeping a private name table; non-sync objects and
 * missing names are refused loudly. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_open_sync_object(uk_nt_ns *ns, uk_nt_handle *out,
                       const char *name, int *type_out)
{
    if (!ns || !out || !name) return UK_STATUS_INVALID_PARAMETER;
    uk_nt_object *o = NULL;
    uk_ntstatus s = uk_nt_resolve(ns, NULL, name, &o, NULL, 0);
    if (!UK_NT_SUCCESS(s)) return s;
    switch (o->type) {
    case UK_NT_OBJ_EVENT: case UK_NT_OBJ_MUTANT:
    case UK_NT_OBJ_SEMAPHORE: case UK_NT_OBJ_TIMER:
    case UK_NT_OBJ_SECTION: case UK_NT_OBJ_IOCOMPLETION:
    case UK_NT_OBJ_JOB:
        break;
    default:
        return UK_STATUS_OBJECT_NAME_INVALID;
    }
    ns->stat_open++;
    *out = uk_nt_new_handle(ns, o, 0xF0000);
    if (!*out) return UK_STATUS_NOT_SUPPORTED;
    if (type_out) *type_out = o->type;
    return UK_STATUS_SUCCESS;
}
/* Sync state query over any sync-class handle: type, signaled
 * (wait-satisfied right now, timer due state refreshed) and
 * count (semaphore count / mutant recursion / IOCP depth /
 * job active processes; 0 where not applicable). */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_query_sync_state(uk_nt_ns *ns, uk_nt_handle h,
                       int *type_out, int *signaled_out,
                       long *count_out)
{
    uk_nt_object *o = uk_nt_handle_obj(ns, h);
    if (!o) return UK_STATUS_INVALID_HANDLE;
    long count = 0;
    switch (o->type) {
    case UK_NT_OBJ_EVENT: case UK_NT_OBJ_SECTION:
        break;
    case UK_NT_OBJ_MUTANT: case UK_NT_OBJ_SEMAPHORE:
        count = o->sync_count; break;
    case UK_NT_OBJ_TIMER:
        uk_nt_timer_refresh(ns, o); break;
    case UK_NT_OBJ_IOCOMPLETION:
        count = o->iocp_depth; break;
    case UK_NT_OBJ_JOB:
        count = o->job_active; break;
    default:
        return UK_STATUS_OBJECT_NAME_INVALID;
    }
    if (type_out) *type_out = o->type;
    if (signaled_out) *signaled_out = o->signaled;
    if (count_out) *count_out = count;
    return UK_STATUS_SUCCESS;
}

/* ================= phase12 =================
 * Section SEC_IMAGE / copy-on-write protection face + Job
 * per-process limit single-kill face.  (The PE Win32 sync
 * store cross-store wiring consuming the phase11 generic
 * open primitive lives in uk_pe_nt_bridge.c phase12.)
 * Clean-room from public NT semantics (SEC_IMAGE image
 * sections map copy-on-write, never shared-writable;
 * JOB_OBJECT_LIMIT_PROCESS_TIME / PROCESS_MEMORY terminate
 * only the offending process). */

/* NtCreateSection FileHandle form with AllocationAttributes
 * (UK_SEC_*) and SectionPageProtection.  Unknown section
 * flags, RESERVE|COMMIT together, and a SEC_IMAGE section
 * with a non-execute/non-readonly ceiling are refused
 * loudly before anything is created. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_create_section_file_ex(uk_nt_ns *ns, uk_nt_handle *out,
                             const char *name,
                             uk_nt_handle file_h,
                             size_t max_size, uint32_t attrs,
                             uint32_t sec_flags,
                             uint32_t page_protect)
{
    if (!ns || !out) return UK_STATUS_INVALID_PARAMETER;
    if (sec_flags & ~(UK_SEC_IMAGE | UK_SEC_RESERVE |
                      UK_SEC_COMMIT | UK_SEC_NOCACHE))
        return UK_STATUS_INVALID_PARAMETER;
    if ((sec_flags & UK_SEC_RESERVE) &&
        (sec_flags & UK_SEC_COMMIT))
        return UK_STATUS_INVALID_PARAMETER;
    switch (page_protect) {
    case UK_PAGE_READONLY: case UK_PAGE_READWRITE:
    case UK_PAGE_WRITECOPY: case UK_PAGE_EXECUTE_READ:
    case UK_PAGE_EXECUTE_READWRITE:
    case UK_PAGE_EXECUTE_WRITECOPY:
        break;
    default:
        return UK_STATUS_INVALID_PARAMETER;
    }
    if ((sec_flags & UK_SEC_IMAGE) &&
        page_protect != UK_PAGE_EXECUTE_READ &&
        page_protect != UK_PAGE_EXECUTE_READWRITE &&
        page_protect != UK_PAGE_READONLY)
        return UK_STATUS_INVALID_PARAMETER;
    uk_ntstatus s = uk_nt_create_section_file(ns, out, name,
                                              file_h, max_size,
                                              attrs);
    if (s != UK_STATUS_SUCCESS) return s;
    uk_nt_object *o = uk_nt_handle_obj(ns, *out);
    if (!o) return UK_STATUS_INVALID_HANDLE;
    o->section_sec_flags = sec_flags ? sec_flags : UK_SEC_COMMIT;
    o->section_page_protect = page_protect;
    if (sec_flags & UK_SEC_IMAGE) ns->stat_section_image++;
    return UK_STATUS_SUCCESS;
}
/* Section flags/ceiling query (0/0 on a legacy anonymous
 * section that never recorded either). */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_query_section_flags(uk_nt_ns *ns, uk_nt_handle h,
                          uint32_t *sec_flags_out,
                          uint32_t *page_protect_out)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_SECTION, &s);
    if (!o) return s;
    if (sec_flags_out) *sec_flags_out = o->section_sec_flags;
    if (page_protect_out)
        *page_protect_out = o->section_page_protect;
    return UK_STATUS_SUCCESS;
}
/* NtMapViewOfSection with copy-on-write protections:
 * UK_PAGE_WRITECOPY / EXECUTE_WRITECOPY map MAP_PRIVATE, so
 * writes through the view never reach the backing file (the
 * SEC_IMAGE contract), while reads see the file content.
 * A read-only-ceiling section refuses COW views.  Every
 * other protection delegates to the phase4 shared mapper,
 * whose ceiling checks refuse shared-writable image views. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_map_view_section_ex(uk_nt_ns *ns, uk_nt_handle h,
                          size_t offset, size_t view_size,
                          uint32_t protect, void **base_out,
                          size_t *mapped_out)
{
    if (protect != UK_PAGE_WRITECOPY &&
        protect != UK_PAGE_EXECUTE_WRITECOPY)
        return uk_nt_map_view_section(ns, h, offset, view_size,
                                      protect, base_out,
                                      mapped_out);
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_SECTION, &s);
    if (!o) return s;
    if (!base_out || o->fd < 0) return UK_STATUS_INVALID_PARAMETER;
    if (offset % 4096 != 0 || offset >= o->section_size)
        return UK_STATUS_INVALID_PARAMETER;
    if (view_size == 0) view_size = o->section_size - offset;
    if (view_size > o->section_size - offset)
        return UK_STATUS_INVALID_PARAMETER;
    if (o->section_page_protect == UK_PAGE_READONLY)
        return UK_STATUS_ACCESS_DENIED;
    int slot = -1;
    for (int i = 0; i < 64; i++)
        if (!ns->views[i].in_use) { slot = i; break; }
    if (slot < 0) return UK_STATUS_NOT_SUPPORTED;
    int prot = PROT_READ | PROT_WRITE |
        (protect == UK_PAGE_EXECUTE_WRITECOPY ? PROT_EXEC : 0);
    void *base = mmap(NULL, view_size, prot, MAP_PRIVATE,
                      o->fd, (off_t)offset);
    if (base == MAP_FAILED) return UK_STATUS_ACCESS_DENIED;
    ns->views[slot].in_use = 1;
    ns->views[slot].base = base;
    ns->views[slot].len = view_size;
    ns->views[slot].section = o;
    ns->views[slot].protect = protect;
    ns->stat_section_map++;
    ns->stat_section_cow_map++;
    *base_out = base;
    if (mapped_out) *mapped_out = view_size;
    return UK_STATUS_SUCCESS;
}

/* Job per-process CPU/memory limits: enforced in
 * uk_nt_job_account_usage ahead of the job-wide limits; the
 * offending pid alone is recorded exited with exit_code.
 * 0 clears a limit.  Ledger form, no host process signalled. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_set_job_per_process_limits(uk_nt_ns *ns, uk_nt_handle h,
                                 long long cpu_limit_ms,
                                 long long mem_limit_bytes,
                                 uint32_t exit_code)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &s);
    if (!o) return s;
    if (cpu_limit_ms < 0 || mem_limit_bytes < 0)
        return UK_STATUS_INVALID_PARAMETER;
    o->job_per_pid_cpu_limit_ms = cpu_limit_ms;
    o->job_per_pid_mem_limit_bytes = mem_limit_bytes;
    o->job_per_pid_exit_code = exit_code;
    return UK_STATUS_SUCCESS;
}
/* Per-process limits + killed-pid ledger query.  With
 * query_pid > 0 the call succeeds only if that pid is in
 * the killed ledger, reporting its exit code; limits and
 * the killed count are filled either way. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_query_job_per_process(uk_nt_ns *ns, uk_nt_handle h,
                            long long *cpu_limit_ms,
                            long long *mem_limit_bytes,
                            int *killed_n_out,
                            long query_pid,
                            uint32_t *killed_code_out)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &s);
    if (!o) return s;
    if (cpu_limit_ms) *cpu_limit_ms = o->job_per_pid_cpu_limit_ms;
    if (mem_limit_bytes)
        *mem_limit_bytes = o->job_per_pid_mem_limit_bytes;
    if (killed_n_out) *killed_n_out = o->job_killed_n;
    if (query_pid <= 0) return UK_STATUS_SUCCESS;
    for (int i = 0; i < o->job_killed_n; i++) {
        if (o->job_killed_pids[i] != query_pid) continue;
        if (killed_code_out)
            *killed_code_out = o->job_killed_codes[i];
        return UK_STATUS_SUCCESS;
    }
    return UK_STATUS_OBJECT_NAME_NOT_FOUND;
}

/* ================= phase13 =================
 * Job notification completion port (JOB_OBJECT_ASSOCIATE_
 * COMPLETION_PORT shape) + IoCompletion blocking remove with
 * timeout (NtRemoveIoCompletion wait form).  Clean-room from
 * public NT/Win32 semantics.  Notifications post true packets
 * onto the associated port queue from the assign / exit /
 * limit / terminate faces above; the blocking remove truly
 * waits on the monotonic clock (1ms poll of the queue, so a
 * packet posted from another thread is picked up) and returns
 * STATUS_TIMEOUT only after the full timeout, never a fake
 * packet.  timeout_ms: 0 = poll, >0 = bounded wait,
 * -1 = wait indefinitely (Win32 INFINITE shape). */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_set_job_completion_port(uk_nt_ns *ns, uk_nt_handle h,
                              uk_nt_handle iocp_h,
                              uintptr_t key)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &s);
    if (!o) return s;
    if (!iocp_h) { /* dissociate: no further notifications */
        o->job_iocp = NULL;
        o->job_iocp_key = 0;
        return UK_STATUS_SUCCESS;
    }
    uk_nt_object *c =
        uk_nt_sync_handle(ns, iocp_h,
                          UK_NT_OBJ_IOCOMPLETION, &s);
    if (!c) return s;
    o->job_iocp = c;
    o->job_iocp_key = key;
    return UK_STATUS_SUCCESS;
}
static inline __attribute__((unused)) uk_ntstatus
uk_nt_query_job_completion_port(uk_nt_ns *ns, uk_nt_handle h,
                                int *associated_out,
                                uintptr_t *key_out)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &s);
    if (!o) return s;
    if (associated_out) *associated_out = o->job_iocp != NULL;
    if (key_out) *key_out = o->job_iocp_key;
    return UK_STATUS_SUCCESS;
}

static inline __attribute__((unused)) long long
uk_nt_mono_ms13(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
/* Blocking remove: dequeue the oldest packet, waiting up to
 * timeout_ms for one to arrive. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_remove_io_completion_wait(uk_nt_ns *ns, uk_nt_handle h,
                                long timeout_ms,
                                uintptr_t *key_out,
                                uintptr_t *apc_out,
                                uk_ntstatus *status_out,
                                size_t *bytes_out)
{
    if (timeout_ms < -1) return UK_STATUS_INVALID_PARAMETER;
    uk_ntstatus s = uk_nt_remove_io_completion(
        ns, h, key_out, apc_out, status_out, bytes_out);
    if (s != UK_STATUS_TIMEOUT || timeout_ms == 0) return s;
    ns->stat_iocp_wait++;
    long long deadline = timeout_ms > 0
        ? uk_nt_mono_ms13() + timeout_ms : 0;
    for (;;) {
        struct timespec nap = { 0, 1000000 }; /* 1ms */
        nanosleep(&nap, NULL);
        s = uk_nt_remove_io_completion(
            ns, h, key_out, apc_out, status_out, bytes_out);
        if (s != UK_STATUS_TIMEOUT) return s;
        if (timeout_ms > 0 &&
            uk_nt_mono_ms13() >= deadline) {
            ns->stat_iocp_wait_timeout++;
            return UK_STATUS_TIMEOUT;
        }
    }
}
/* Blocking batch remove: wait for at least one packet, then
 * dequeue up to max_entries FIFO (NtRemoveIoCompletionEx
 * wait shape). */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_remove_io_completion_batch_wait(
    uk_nt_ns *ns, uk_nt_handle h, long timeout_ms,
    uk_nt_io_completion_entry *entries, int max_entries,
    int *removed_out)
{
    if (timeout_ms < -1) return UK_STATUS_INVALID_PARAMETER;
    uk_ntstatus s = uk_nt_remove_io_completion_batch(
        ns, h, entries, max_entries, removed_out);
    if (s != UK_STATUS_TIMEOUT || timeout_ms == 0) return s;
    ns->stat_iocp_wait++;
    long long deadline = timeout_ms > 0
        ? uk_nt_mono_ms13() + timeout_ms : 0;
    for (;;) {
        struct timespec nap = { 0, 1000000 }; /* 1ms */
        nanosleep(&nap, NULL);
        s = uk_nt_remove_io_completion_batch(
            ns, h, entries, max_entries, removed_out);
        if (s != UK_STATUS_TIMEOUT) return s;
        if (timeout_ms > 0 &&
            uk_nt_mono_ms13() >= deadline) {
            ns->stat_iocp_wait_timeout++;
            return UK_STATUS_TIMEOUT;
        }
    }
}

/* ================= phase14 =================
 * Job ABNORMAL_EXIT_PROCESS / NOTIFICATION_LIMIT messages
 * (the two public JOB_OBJECT_MSG_* values phase13 left
 * unregistered).  Clean-room from public Win32 semantics:
 * a process that dies with an exception status (high bit set,
 * e.g. 0xC0000005) posts ABNORMAL_EXIT_PROCESS instead of
 * EXIT_PROCESS; a plain exit code posts EXIT_PROCESS as
 * before.  The notification limit is the user-time threshold
 * subset of JOB_OBJECT_NOTIFICATION_LIMIT_INFORMATION: when
 * accepted accounted CPU reaches it, NOTIFICATION_LIMIT posts
 * once per arming and accounting continues (it is a
 * notification, not the hard END_OF_JOB_TIME limit).
 * IO-rate / tolerance fields are not modelled (recorded). */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_job_process_exit_ex(uk_nt_ns *ns, uk_nt_handle h,
                          long guest_pid, uint32_t exit_code)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &s);
    if (!o) return s;
    for (int i = 0; i < o->job_active; i++) {
        if (o->job_pids[i] != guest_pid) continue;
        memmove(&o->job_pids[i], &o->job_pids[i + 1],
                (size_t)(o->job_active - i - 1) * sizeof(long));
        memmove(&o->job_pid_cpu[i], &o->job_pid_cpu[i + 1],
                (size_t)(o->job_active - i - 1) *
                    sizeof(long long));
        memmove(&o->job_pid_mem[i], &o->job_pid_mem[i + 1],
                (size_t)(o->job_active - i - 1) *
                    sizeof(long long));
        o->job_active--;
        o->job_total_exited++;
        if (o->job_active == 0) o->signaled = 1;
        ns->stat_job_exit++;
        if (exit_code & 0x80000000u) {
            ns->stat_job_abnormal_exit++;
            uk_nt_job_notify13(ns, o,
                UK_JOB_MSG_ABNORMAL_EXIT_PROCESS, guest_pid);
        } else {
            uk_nt_job_notify13(ns, o,
                UK_JOB_MSG_EXIT_PROCESS, guest_pid);
        }
        if (o->job_active == 0)
            uk_nt_job_notify13(ns, o,
                UK_JOB_MSG_ACTIVE_PROCESS_ZERO, 0);
        return UK_STATUS_SUCCESS;
    }
    return UK_STATUS_OBJECT_NAME_NOT_FOUND;
}
/* Set/clear (0) the notification user-time threshold; setting
 * re-arms a limit that already fired.  If accounted usage is
 * already past the new threshold, the next accepted report
 * posts (never retroactively at set time). */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_set_job_notification_limit(uk_nt_ns *ns, uk_nt_handle h,
                                 long long cpu_limit_ms)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &s);
    if (!o) return s;
    if (cpu_limit_ms < 0) return UK_STATUS_INVALID_PARAMETER;
    o->job_notify_cpu_limit_ms = cpu_limit_ms;
    o->job_notify_limit_fired = 0;
    return UK_STATUS_SUCCESS;
}
static inline __attribute__((unused)) uk_ntstatus
uk_nt_query_job_notification_limit(uk_nt_ns *ns, uk_nt_handle h,
                                   long long *cpu_limit_ms,
                                   int *fired_out)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &s);
    if (!o) return s;
    if (cpu_limit_ms) *cpu_limit_ms = o->job_notify_cpu_limit_ms;
    if (fired_out) *fired_out = o->job_notify_limit_fired;
    return UK_STATUS_SUCCESS;
}

/* ================= phase15 =================
 * Job notification-limit IO byte face + strict SEC_IMAGE
 * image sniffing.  Clean-room from public Win32/NT
 * semantics: JOB_OBJECT_NOTIFICATION_LIMIT_INFORMATION also
 * carries an IO read/write byte threshold; accepted accounted
 * IO reaching it posts NOTIFICATION_LIMIT once per arming and
 * accounting continues (notification, not a hard limit), the
 * same contract as the phase14 user-time threshold, accounted
 * on its own ledger so CPU and IO firings never mask each
 * other.  The strict image face sniffs the backing file for
 * the public MZ + PE signature layout before creating a
 * SEC_IMAGE section and refuses anything else loudly with
 * STATUS_INVALID_IMAGE_FORMAT; the phase12
 * uk_nt_create_section_file_ex face is unchanged (its gate
 * builds SEC_IMAGE on a non-PE file, recorded), so sniffing
 * is opt-in through this face, never a silent tightening of
 * the legacy contract.  Per-section protection from the PE
 * section table is still not built (recorded). */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_set_job_notification_io_limit(uk_nt_ns *ns, uk_nt_handle h,
                                    long long io_limit_bytes)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &s);
    if (!o) return s;
    if (io_limit_bytes < 0) return UK_STATUS_INVALID_PARAMETER;
    o->job_notify_io_limit_bytes = io_limit_bytes;
    o->job_notify_io_fired = 0;
    return UK_STATUS_SUCCESS;
}
static inline __attribute__((unused)) uk_ntstatus
uk_nt_query_job_notification_io_limit(uk_nt_ns *ns,
                                      uk_nt_handle h,
                                      long long *io_limit_bytes,
                                      long long *io_used_bytes,
                                      int *fired_out)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &s);
    if (!o) return s;
    if (io_limit_bytes)
        *io_limit_bytes = o->job_notify_io_limit_bytes;
    if (io_used_bytes) *io_used_bytes = o->job_io_used_bytes;
    if (fired_out) *fired_out = o->job_notify_io_fired;
    return UK_STATUS_SUCCESS;
}
/* Account IO bytes for an assigned pid.  Unknown pid and
 * negative deltas are refused loudly with no accounting;
 * an accepted report (zero delta included) that reaches an
 * armed threshold posts NOTIFICATION_LIMIT once. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_job_account_io(uk_nt_ns *ns, uk_nt_handle h,
                     long guest_pid, long long io_delta_bytes)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &s);
    if (!o) return s;
    if (io_delta_bytes < 0) return UK_STATUS_INVALID_PARAMETER;
    for (int i = 0; i < o->job_active; i++) {
        if (o->job_pids[i] != guest_pid) continue;
        o->job_io_used_bytes += io_delta_bytes;
        if (o->job_notify_io_limit_bytes > 0 &&
            !o->job_notify_io_fired &&
            o->job_io_used_bytes >=
                o->job_notify_io_limit_bytes) {
            o->job_notify_io_fired = 1;
            ns->stat_job_notification_io_limit++;
            uk_nt_job_notify13(ns, o,
                UK_JOB_MSG_NOTIFICATION_LIMIT, guest_pid);
        }
        return UK_STATUS_SUCCESS;
    }
    return UK_STATUS_OBJECT_NAME_NOT_FOUND;
}
/* Strict SEC_IMAGE creation: the backing file must carry an
 * MZ header whose e_lfanew lands inside the file on a
 * PE\0\0 signature with a readable COFF header (machine +
 * section count recorded for query).  Truncated, non-MZ,
 * bad-offset and non-PE files are refused before anything
 * is created; page_protect ceiling rules are the phase12
 * ones, enforced by the delegate. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_create_section_file_image(uk_nt_ns *ns, uk_nt_handle *out,
                                const char *name,
                                uk_nt_handle file_h,
                                size_t max_size, uint32_t attrs,
                                uint32_t page_protect)
{
    if (!ns || !out) return UK_STATUS_INVALID_PARAMETER;
    *out = 0;
    uk_nt_object *f = uk_nt_handle_obj(ns, file_h);
    if (!f || f->type != UK_NT_OBJ_FILE || f->fd < 0)
        return UK_STATUS_INVALID_HANDLE;
    struct stat st;
    if (fstat(f->fd, &st) != 0 || !S_ISREG(st.st_mode))
        return UK_STATUS_INVALID_PARAMETER;
    uint8_t dos[64];
    long pe_off = 0;
    uint32_t machine = 0, nsections = 0, opt_size16 = 0;
    int ok = st.st_size >= 64 &&
        pread(f->fd, dos, sizeof dos, 0) == (ssize_t)sizeof dos &&
        dos[0] == 'M' && dos[1] == 'Z';
    if (ok) {
        int32_t e_lfanew = (int32_t)(dos[0x3c] |
            (dos[0x3d] << 8) | (dos[0x3e] << 16) |
            ((uint32_t)dos[0x3f] << 24));
        uint8_t coff[24];
        ok = e_lfanew >= 64 &&
            (long long)e_lfanew + 24 <= (long long)st.st_size &&
            pread(f->fd, coff, sizeof coff, e_lfanew) ==
                (ssize_t)sizeof coff &&
            coff[0] == 'P' && coff[1] == 'E' &&
            coff[2] == 0 && coff[3] == 0;
        if (ok) {
            pe_off = e_lfanew;
            machine = (uint32_t)(coff[4] | (coff[5] << 8));
            nsections = (uint32_t)(coff[6] | (coff[7] << 8));
            opt_size16 = (uint32_t)(coff[20] | (coff[21] << 8));
            ok = nsections > 0 && nsections <= 96;
        }
    }
    if (!ok) {
        ns->stat_section_image_refused++;
        return UK_STATUS_INVALID_IMAGE_FORMAT;
    }
    uk_ntstatus s = uk_nt_create_section_file_ex(
        ns, out, name, file_h, max_size, attrs,
        UK_SEC_IMAGE, page_protect);
    if (s != UK_STATUS_SUCCESS) return s;
    uk_nt_object *o = uk_nt_handle_obj(ns, *out);
    if (!o) return UK_STATUS_INVALID_HANDLE;
    o->section_image_pe_offset = pe_off;
    o->section_image_machine = machine;
    o->section_image_nsections = nsections;
    /* phase16 section table: parsed and recorded (first 16)
     * only when the whole table fits inside the file; a
     * table that does not fit keeps the phase15 sniff
     * success with zero recorded sections (registered
     * compat, not a silent truncation claim).  Per-section
     * protection derives from the public MEM_EXECUTE /
     * MEM_READ / MEM_WRITE characteristic bits. */
    {
        long long table16 = (long long)pe_off + 24 + opt_size16;
        if (table16 + (long long)nsections * 40 <=
                (long long)st.st_size) {
            uint32_t rec16 = nsections < 16 ? nsections : 16;
            for (uint32_t i = 0; i < rec16; i++) {
                uint8_t sec16[40];
                if (pread(f->fd, sec16, sizeof sec16,
                          (off_t)(table16 + (long long)i * 40)) !=
                        (ssize_t)sizeof sec16)
                    break;
                memcpy(o->section_image_sections[i].name,
                       sec16, 8);
                o->section_image_sections[i].name[8] = 0;
                uint32_t *dst16[5] = {
                    &o->section_image_sections[i].vsize,
                    &o->section_image_sections[i].vaddr,
                    &o->section_image_sections[i].raw_size,
                    &o->section_image_sections[i].raw_ptr,
                    &o->section_image_sections[i].characteristics };
                const int off16[5] = { 8, 12, 16, 20, 36 };
                for (int j = 0; j < 5; j++)
                    *dst16[j] = (uint32_t)sec16[off16[j]] |
                        ((uint32_t)sec16[off16[j] + 1] << 8) |
                        ((uint32_t)sec16[off16[j] + 2] << 16) |
                        ((uint32_t)sec16[off16[j] + 3] << 24);
                uint32_t ch16 =
                    o->section_image_sections[i].characteristics;
                int ex16 = (ch16 & 0x20000000u) != 0;
                int rd16 = (ch16 & 0x40000000u) != 0;
                int wr16 = (ch16 & 0x80000000u) != 0;
                o->section_image_sections[i].protect =
                    ex16 && wr16 ? UK_PAGE_EXECUTE_READWRITE :
                    ex16 && rd16 ? UK_PAGE_EXECUTE_READ :
                    ex16 ? UK_PAGE_EXECUTE :
                    wr16 ? UK_PAGE_READWRITE :
                    rd16 ? UK_PAGE_READONLY : UK_PAGE_NOACCESS;
                o->section_image_sections_recorded++;
                ns->stat_section_image_sections++;
            }
        }
    }
    return UK_STATUS_SUCCESS;
}
/* phase16 recorded PE section by index (name/VA/virtual size/
 * raw size/characteristics/derived protection).  Index past
 * the recorded count (including legacy or table-not-fit
 * sections with none recorded) is INVALID_PARAMETER. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_query_section_image_section(uk_nt_ns *ns, uk_nt_handle h,
                                  uint32_t index,
                                  char *name_out, size_t name_cap,
                                  uint32_t *vaddr_out,
                                  uint32_t *vsize_out,
                                  uint32_t *raw_size_out,
                                  uint32_t *characteristics_out,
                                  uint32_t *protect_out)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_SECTION, &s);
    if (!o) return s;
    if (index >= o->section_image_sections_recorded)
        return UK_STATUS_INVALID_PARAMETER;
    if (name_out && name_cap)
        snprintf(name_out, name_cap, "%s",
                 o->section_image_sections[index].name);
    if (vaddr_out)
        *vaddr_out = o->section_image_sections[index].vaddr;
    if (vsize_out)
        *vsize_out = o->section_image_sections[index].vsize;
    if (raw_size_out)
        *raw_size_out = o->section_image_sections[index].raw_size;
    if (characteristics_out)
        *characteristics_out =
            o->section_image_sections[index].characteristics;
    if (protect_out)
        *protect_out = o->section_image_sections[index].protect;
    return UK_STATUS_SUCCESS;
}
/* Sniffed image facts (all zero on a legacy SEC_IMAGE
 * section that never went through the strict face). */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_query_section_image_info(uk_nt_ns *ns, uk_nt_handle h,
                               long *pe_offset_out,
                               uint32_t *machine_out,
                               uint32_t *nsections_out)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_SECTION, &s);
    if (!o) return s;
    if (pe_offset_out) *pe_offset_out = o->section_image_pe_offset;
    if (machine_out) *machine_out = o->section_image_machine;
    if (nsections_out)
        *nsections_out = o->section_image_nsections;
    return UK_STATUS_SUCCESS;
}

/* ================= phase17 =================
 * SEC_IMAGE recorded-section raw-range validation +
 * per-section protection lookup by VA + IOCP concurrency
 * consumer leases.  Clean-room from public PE/NT semantics.
 * Validation is a query face: creation keeps the phase15/16
 * contract (a recorded section whose raw range runs past
 * the backing still creates, phase16 gate shape), and this
 * face reports the first offending recorded section loudly
 * instead of silently trusting the table.  IOCP concurrency
 * was recorded-only since phase5; leases now enforce a
 * recorded concurrency > 0 on this single-thread ledger
 * (0 keeps the public CreateIoCompletionPort meaning of
 * no caller-imposed cap).  No true parallel consumption,
 * per-section mapping protection, or relocation parsing is
 * claimed. */
#define UK_NT_IMAGE_RANGE_OK               0u
#define UK_NT_IMAGE_RANGE_RAW_PAST_BACKING 1u
#define UK_NT_IMAGE_RANGE_RAW_PTR_ZERO     2u
#define UK_NT_IMAGE_RANGE_VIRTUAL_OVERLAP  3u
#define UK_NT_IMAGE_RANGE_VIRTUAL_OVERFLOW 4u
static inline __attribute__((unused)) uint32_t
uk_nt_image_section_extent17(const uk_nt_object *o, uint32_t i)
{
    uint32_t vs = o->section_image_sections[i].vsize;
    uint32_t rs = o->section_image_sections[i].raw_size;
    return vs > rs ? vs : rs;
}
/* Validate every recorded section: a nonzero raw size needs
 * a nonzero raw pointer and a raw range inside the backing
 * (section_size); a zero raw size is the BSS-like face and
 * is valid with any raw pointer; virtual extents
 * (max(virtual, raw)) must not overflow the 32-bit VA space
 * or overlap each other.  No recorded sections is loud
 * INVALID_PARAMETER, never a vacuous success.  On refusal
 * *bad_index_out / *reason_out name the first offender and
 * the status is STATUS_INVALID_IMAGE_FORMAT. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_validate_section_image_ranges(uk_nt_ns *ns, uk_nt_handle h,
                                    long *bad_index_out,
                                    uint32_t *reason_out)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_SECTION, &s);
    if (!o) return s;
    if (bad_index_out) *bad_index_out = -1;
    if (reason_out) *reason_out = UK_NT_IMAGE_RANGE_OK;
    if (o->section_image_sections_recorded == 0)
        return UK_STATUS_INVALID_PARAMETER;
    for (uint32_t i = 0;
         i < o->section_image_sections_recorded; i++) {
        uint32_t rp = o->section_image_sections[i].raw_ptr;
        uint32_t rs = o->section_image_sections[i].raw_size;
        uint32_t va = o->section_image_sections[i].vaddr;
        uint32_t ext = uk_nt_image_section_extent17(o, i);
        uint32_t reason = UK_NT_IMAGE_RANGE_OK;
        if (rs > 0 && rp == 0)
            reason = UK_NT_IMAGE_RANGE_RAW_PTR_ZERO;
        else if (rs > 0 &&
                 (uint64_t)rp + rs > (uint64_t)o->section_size)
            reason = UK_NT_IMAGE_RANGE_RAW_PAST_BACKING;
        else if (ext > 0 && (uint64_t)va + ext > 0x100000000ull)
            reason = UK_NT_IMAGE_RANGE_VIRTUAL_OVERFLOW;
        else {
            for (uint32_t j = 0; j < i && ext > 0; j++) {
                uint32_t jva =
                    o->section_image_sections[j].vaddr;
                uint32_t jext =
                    uk_nt_image_section_extent17(o, j);
                if (jext > 0 &&
                    (uint64_t)va < (uint64_t)jva + jext &&
                    (uint64_t)jva < (uint64_t)va + ext) {
                    reason =
                        UK_NT_IMAGE_RANGE_VIRTUAL_OVERLAP;
                    break;
                }
            }
        }
        if (reason != UK_NT_IMAGE_RANGE_OK) {
            if (bad_index_out) *bad_index_out = (long)i;
            if (reason_out) *reason_out = reason;
            ns->stat_section_image_range_refused++;
            return UK_STATUS_INVALID_IMAGE_FORMAT;
        }
    }
    return UK_STATUS_SUCCESS;
}
/* Per-section protection by virtual address: the recorded
 * section whose [vaddr, vaddr+extent) contains va answers
 * with its phase16 derived protection; a VA in a gap, in
 * the headers, or past the last section is loud
 * INVALID_PARAMETER.  Query face only; mapping still uses
 * the whole-section ceiling (recorded). */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_query_section_image_protect_at(uk_nt_ns *ns,
                                     uk_nt_handle h,
                                     uint32_t va,
                                     uint32_t *index_out,
                                     uint32_t *protect_out)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_SECTION, &s);
    if (!o) return s;
    for (uint32_t i = 0;
         i < o->section_image_sections_recorded; i++) {
        uint32_t sva = o->section_image_sections[i].vaddr;
        uint32_t ext = uk_nt_image_section_extent17(o, i);
        if (ext > 0 && va >= sva &&
            (uint64_t)va < (uint64_t)sva + ext) {
            if (index_out) *index_out = i;
            if (protect_out)
                *protect_out =
                    o->section_image_sections[i].protect;
            return UK_STATUS_SUCCESS;
        }
    }
    return UK_STATUS_INVALID_PARAMETER;
}
/* IOCP consumer lease: acquire one consumer slot.  A
 * recorded concurrency > 0 caps simultaneously held leases;
 * acquiring past the cap is refused loudly with
 * STATUS_SEMAPHORE_LIMIT_EXCEEDED and the active count is
 * unchanged.  Concurrency 0 is unlimited.  *active_out
 * always reports the held count after the call. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_iocp_acquire_consumer(uk_nt_ns *ns, uk_nt_handle h,
                            long *active_out)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_IOCOMPLETION, &s);
    if (!o) return s;
    if (o->iocp_concurrency > 0 &&
        o->iocp_active_consumers >= o->iocp_concurrency) {
        if (active_out) *active_out = o->iocp_active_consumers;
        ns->stat_iocp_consumer_refused++;
        return UK_STATUS_SEMAPHORE_LIMIT_EXCEEDED;
    }
    o->iocp_active_consumers++;
    if (active_out) *active_out = o->iocp_active_consumers;
    return UK_STATUS_SUCCESS;
}
/* Release one consumer lease; releasing with none held is
 * loud INVALID_PARAMETER, the count never goes negative. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_iocp_release_consumer(uk_nt_ns *ns, uk_nt_handle h,
                            long *active_out)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_IOCOMPLETION, &s);
    if (!o) return s;
    if (o->iocp_active_consumers <= 0) {
        if (active_out) *active_out = o->iocp_active_consumers;
        return UK_STATUS_INVALID_PARAMETER;
    }
    o->iocp_active_consumers--;
    if (active_out) *active_out = o->iocp_active_consumers;
    return UK_STATUS_SUCCESS;
}

/* ================= phase18 =================
 * IOCP consumer-token lease/remove linkage + Job IO rate
 * tolerance ledger.  Clean-room from public Win32/NT
 * semantics.  Phase17 leases were anonymous counts; a token
 * lease names one consumer so packet removal can require a
 * live lease (the GetQueuedCompletionStatus consumer shape:
 * only a thread holding a concurrency slot dequeues).
 * Token and anonymous leases share the one active count and
 * the recorded concurrency cap; the anonymous faces keep
 * their phase17 contract unchanged.  The Job rate face is
 * the rate/tolerance subset of the notification-limit
 * family: accounted IO inside a fixed window may exceed
 * the byte rate by the tolerance percent before
 * NOTIFICATION_LIMIT posts, once per window, accounting
 * always continuing (notification, not a hard cap).  The
 * guest clock is explicit so the ledger is deterministic;
 * no host process is signalled and no true parallel
 * consumption is claimed. */
/* Mint one token lease.  Same cap rule as phase17 (recorded
 * concurrency > 0 caps held leases, 0 unlimited); the token
 * table itself holds 64 live tokens, past that the acquire
 * is refused loudly (registered bound).  *token_out is 0
 * on any refusal. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_iocp_acquire_consumer_token(uk_nt_ns *ns, uk_nt_handle h,
                                  long *token_out,
                                  long *active_out)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_IOCOMPLETION, &s);
    if (token_out) *token_out = 0;
    if (!o) return s;
    if (o->iocp_concurrency > 0 &&
        o->iocp_active_consumers >= o->iocp_concurrency) {
        if (active_out) *active_out = o->iocp_active_consumers;
        ns->stat_iocp_consumer_refused++;
        return UK_STATUS_SEMAPHORE_LIMIT_EXCEEDED;
    }
    int slot = -1;
    for (int i = 0; i < 64; i++)
        if (!o->iocp_consumer_tokens[i]) { slot = i; break; }
    if (slot < 0) {
        if (active_out) *active_out = o->iocp_active_consumers;
        ns->stat_iocp_consumer_refused++;
        return UK_STATUS_SEMAPHORE_LIMIT_EXCEEDED;
    }
    long tok = o->iocp_consumer_next_token + 1;
    for (;;) {
        if (tok <= 0) tok = 1;
        int clash = 0;
        for (int i = 0; i < 64; i++)
            if (o->iocp_consumer_tokens[i] == tok) clash = 1;
        if (!clash) break;
        tok++;
    }
    o->iocp_consumer_next_token = tok;
    o->iocp_consumer_tokens[slot] = tok;
    o->iocp_consumer_cancel[slot] = 0; /* phase21 */
    o->iocp_active_consumers++;
    if (token_out) *token_out = tok;
    if (active_out) *active_out = o->iocp_active_consumers;
    return UK_STATUS_SUCCESS;
}
static inline __attribute__((unused)) int
uk_nt_iocp_token_slot18(const uk_nt_object *o, long token)
{
    if (token <= 0) return -1;
    for (int i = 0; i < 64; i++)
        if (o->iocp_consumer_tokens[i] == token) return i;
    return -1;
}
/* Release one named token lease; an unknown or already
 * released token is loud INVALID_PARAMETER and the active
 * count is unchanged. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_iocp_release_consumer_token(uk_nt_ns *ns, uk_nt_handle h,
                                  long token, long *active_out)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_IOCOMPLETION, &s);
    if (!o) return s;
    int slot = uk_nt_iocp_token_slot18(o, token);
    if (slot < 0) {
        if (active_out) *active_out = o->iocp_active_consumers;
        return UK_STATUS_INVALID_PARAMETER;
    }
    o->iocp_consumer_tokens[slot] = 0;
    o->iocp_consumer_cancel[slot] = 0; /* phase21 */
    if (o->iocp_active_consumers > 0)
        o->iocp_active_consumers--;
    if (active_out) *active_out = o->iocp_active_consumers;
    return UK_STATUS_SUCCESS;
}
/* Dequeue one packet as the named consumer.  A bad or
 * released token is loud INVALID_PARAMETER with the queue
 * untouched; an empty queue is STATUS_TIMEOUT and the lease
 * is retained.  A successful dequeue keeps the lease (the
 * consumer loops), same FIFO order as the plain remove. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_iocp_remove_consumer(uk_nt_ns *ns, uk_nt_handle h,
                           long token, uintptr_t *key_out,
                           uintptr_t *apc_out,
                           uk_ntstatus *status_out,
                           size_t *bytes_out)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_IOCOMPLETION, &s);
    if (!o) return s;
    if (uk_nt_iocp_token_slot18(o, token) < 0) {
        ns->stat_iocp_consumer_remove_refused++;
        return UK_STATUS_INVALID_PARAMETER;
    }
    if (o->iocp_depth == 0) return UK_STATUS_TIMEOUT;
    if (key_out) *key_out = o->iocp_queue[o->iocp_head].key;
    if (apc_out)
        *apc_out = o->iocp_queue[o->iocp_head].apc_context;
    if (status_out)
        *status_out = o->iocp_queue[o->iocp_head].status;
    if (bytes_out)
        *bytes_out = o->iocp_queue[o->iocp_head].bytes;
    o->iocp_head = (o->iocp_head + 1) % 64;
    o->iocp_depth--;
    o->signaled = o->iocp_depth > 0;
    ns->stat_iocp_remove++;
    ns->stat_iocp_consumer_remove++;
    return UK_STATUS_SUCCESS;
}
/* Set/clear (rate 0) the IO rate tolerance ledger.  A
 * positive rate needs a positive interval; tolerance is a
 * percent headroom 0..1000.  Setting re-arms the current
 * window's notification; the window itself is not reset
 * (bytes already accounted stay in it, recorded). */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_set_job_io_rate_limit(uk_nt_ns *ns, uk_nt_handle h,
                            long long rate_bytes,
                            long long interval_ms,
                            long tolerance_pct)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &s);
    if (!o) return s;
    if (rate_bytes < 0 || tolerance_pct < 0 ||
        tolerance_pct > 1000 ||
        (rate_bytes > 0 && interval_ms <= 0) ||
        interval_ms < 0)
        return UK_STATUS_INVALID_PARAMETER;
    o->job_io_rate_bytes = rate_bytes;
    o->job_io_rate_interval_ms = interval_ms;
    o->job_io_rate_tolerance_pct = tolerance_pct;
    o->job_io_rate_fired = 0;
    return UK_STATUS_SUCCESS;
}
static inline __attribute__((unused)) uk_ntstatus
uk_nt_query_job_io_rate_limit(uk_nt_ns *ns, uk_nt_handle h,
                              long long *rate_bytes,
                              long long *interval_ms,
                              long *tolerance_pct,
                              long long *window_start_ms,
                              long long *window_bytes,
                              int *fired_out)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &s);
    if (!o) return s;
    if (rate_bytes) *rate_bytes = o->job_io_rate_bytes;
    if (interval_ms) *interval_ms = o->job_io_rate_interval_ms;
    if (tolerance_pct)
        *tolerance_pct = o->job_io_rate_tolerance_pct;
    if (window_start_ms)
        *window_start_ms = o->job_io_rate_window_started
            ? o->job_io_rate_window_start_ms : -1;
    if (window_bytes)
        *window_bytes = o->job_io_rate_window_bytes;
    if (fired_out) *fired_out = o->job_io_rate_fired;
    return UK_STATUS_SUCCESS;
}
/* Account IO bytes at an explicit guest time.  Total IO and
 * the phase15 byte threshold account exactly as
 * uk_nt_job_account_io (use one face per report, never
 * both); the rate window additionally rolls in aligned
 * interval steps, and window bytes past
 * rate*(100+tolerance)/100 post NOTIFICATION_LIMIT once
 * per window.  A backwards clock, unknown pid, or negative
 * delta is refused loudly with no accounting at all. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_job_account_io_at(uk_nt_ns *ns, uk_nt_handle h,
                        long guest_pid,
                        long long io_delta_bytes,
                        long long now_ms)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &s);
    if (!o) return s;
    if (io_delta_bytes < 0 || now_ms < 0)
        return UK_STATUS_INVALID_PARAMETER;
    int known = 0;
    for (int i = 0; i < o->job_active; i++)
        if (o->job_pids[i] == guest_pid) known = 1;
    if (!known) return UK_STATUS_OBJECT_NAME_NOT_FOUND;
    if (o->job_io_rate_bytes > 0 &&
        o->job_io_rate_window_started &&
        now_ms < o->job_io_rate_window_start_ms)
        return UK_STATUS_INVALID_PARAMETER;
    /* phase19 per-pid window pre-checks: a backwards clock
     * for this pid, or a full 64-entry pid table with no
     * entry for this pid, refuses with zero accounting. */
    int pp_slot19 = -1;
    if (o->job_io_rate_pp_bytes > 0) {
        for (int i = 0; i < 64; i++)
            if (o->job_io_rate_pp[i].pid == guest_pid)
                pp_slot19 = i;
        if (pp_slot19 >= 0 &&
            o->job_io_rate_pp[pp_slot19].started &&
            now_ms <
                o->job_io_rate_pp[pp_slot19].window_start_ms)
            return UK_STATUS_INVALID_PARAMETER;
        if (pp_slot19 < 0) {
            for (int i = 0; i < 64; i++)
                if (!o->job_io_rate_pp[i].pid) {
                    pp_slot19 = i;
                    break;
                }
            if (pp_slot19 < 0)
                return UK_STATUS_NOT_SUPPORTED;
        }
    }
    /* phase20 sliding-window pre-checks: a backwards clock
     * for the ring, or 64 live ring entries with a new
     * timestamp, refuses with zero accounting. */
    if (o->job_io_rate_sw_bytes > 0) {
        if (o->job_io_rate_sw_started &&
            now_ms < o->job_io_rate_sw_last_ms)
            return UK_STATUS_INVALID_PARAMETER;
        if (io_delta_bytes > 0) {
            int live20 = 0;
            for (int i = 0; i < o->job_io_rate_sw_n; i++)
                if (o->job_io_rate_sw[i].ts_ms >
                    now_ms - o->job_io_rate_sw_interval_ms)
                    live20++;
            int coalesce20 = o->job_io_rate_sw_n > 0 &&
                o->job_io_rate_sw[o->job_io_rate_sw_n - 1]
                    .ts_ms == now_ms;
            if (live20 >= 64 && !coalesce20)
                return UK_STATUS_NOT_SUPPORTED;
        }
    }
    /* phase21 per-pid sliding-window pre-checks: backwards
     * clock for this pid, a full 16-slot pid table, or a
     * full shared 64-entry pool (after this pid's expired
     * entries are reclaimed) refuses with zero accounting.
     * phase22: only when the pool would otherwise refuse,
     * other pids' entries expired as of now may be
     * cross-reclaimed (their clock floor then advances to
     * now and fired re-arms, below); a pool that is not
     * full never touches other pids. */
    int swpp_slot21 = -1, cross_reclaim22 = 0;
    if (o->job_io_rate_swpp_bytes > 0) {
        for (int i = 0; i < 16; i++)
            if (o->job_io_rate_swpp_pids[i].pid == guest_pid)
                swpp_slot21 = i;
        if (swpp_slot21 >= 0 &&
            o->job_io_rate_swpp_pids[swpp_slot21].started &&
            now_ms <
                o->job_io_rate_swpp_pids[swpp_slot21].last_ms)
            return UK_STATUS_INVALID_PARAMETER;
        if (swpp_slot21 < 0) {
            for (int i = 0; i < 16; i++)
                if (!o->job_io_rate_swpp_pids[i].pid) {
                    swpp_slot21 = i;
                    break;
                }
            if (swpp_slot21 < 0)
                return UK_STATUS_NOT_SUPPORTED;
        }
        if (io_delta_bytes > 0) {
            int kept21 = 0, coalesce21 = 0, cross22 = 0;
            for (int i = 0; i < o->job_io_rate_swpp_n; i++) {
                if (o->job_io_rate_swpp[i].pid == guest_pid &&
                    o->job_io_rate_swpp[i].ts_ms <=
                        now_ms -
                        o->job_io_rate_swpp_interval_ms)
                    continue; /* reclaimed below */
                kept21++;
                if (o->job_io_rate_swpp[i].pid != guest_pid &&
                    o->job_io_rate_swpp[i].ts_ms <=
                        now_ms -
                        o->job_io_rate_swpp_interval_ms)
                    cross22++; /* phase22 cross-reclaimable */
                if (o->job_io_rate_swpp[i].pid == guest_pid &&
                    o->job_io_rate_swpp[i].ts_ms == now_ms)
                    coalesce21 = 1;
            }
            if (kept21 >= 64 && !coalesce21) {
                if (kept21 - cross22 >= 64)
                    return UK_STATUS_NOT_SUPPORTED;
                cross_reclaim22 = 1;
            }
        }
    }
    o->job_io_used_bytes += io_delta_bytes;
    if (o->job_notify_io_limit_bytes > 0 &&
        !o->job_notify_io_fired &&
        o->job_io_used_bytes >= o->job_notify_io_limit_bytes) {
        o->job_notify_io_fired = 1;
        ns->stat_job_notification_io_limit++;
        uk_nt_job_notify13(ns, o,
            UK_JOB_MSG_NOTIFICATION_LIMIT, guest_pid);
    }
    if (o->job_io_rate_bytes > 0) {
        if (!o->job_io_rate_window_started) {
            o->job_io_rate_window_started = 1;
            o->job_io_rate_window_start_ms = now_ms;
            o->job_io_rate_window_bytes = 0;
            o->job_io_rate_fired = 0;
        } else if (now_ms >= o->job_io_rate_window_start_ms +
                                 o->job_io_rate_interval_ms) {
            long long steps =
                (now_ms - o->job_io_rate_window_start_ms) /
                o->job_io_rate_interval_ms;
            o->job_io_rate_window_start_ms +=
                steps * o->job_io_rate_interval_ms;
            o->job_io_rate_window_bytes = 0;
            o->job_io_rate_fired = 0;
        }
        o->job_io_rate_window_bytes += io_delta_bytes;
        long long allowed = o->job_io_rate_bytes +
            o->job_io_rate_bytes *
                o->job_io_rate_tolerance_pct / 100;
        if (!o->job_io_rate_fired &&
            o->job_io_rate_window_bytes > allowed) {
            o->job_io_rate_fired = 1;
            ns->stat_job_io_rate_limit++;
            uk_nt_job_notify13(ns, o,
                UK_JOB_MSG_NOTIFICATION_LIMIT, guest_pid);
        }
    }
    /* phase19: the same report also lands in this pid's own
     * rate window when a per-pid rate is set (independent of
     * the job-wide window above; both may post in one
     * report, recorded). */
    if (o->job_io_rate_pp_bytes > 0 && pp_slot19 >= 0) {
        if (!o->job_io_rate_pp[pp_slot19].pid) {
            o->job_io_rate_pp[pp_slot19].pid = guest_pid;
            o->job_io_rate_pp[pp_slot19].started = 0;
            o->job_io_rate_pp[pp_slot19].window_bytes = 0;
            o->job_io_rate_pp[pp_slot19].fired = 0;
        }
        if (!o->job_io_rate_pp[pp_slot19].started) {
            o->job_io_rate_pp[pp_slot19].started = 1;
            o->job_io_rate_pp[pp_slot19].window_start_ms =
                now_ms;
            o->job_io_rate_pp[pp_slot19].window_bytes = 0;
            o->job_io_rate_pp[pp_slot19].fired = 0;
        } else if (now_ms >=
                   o->job_io_rate_pp[pp_slot19]
                       .window_start_ms +
                       o->job_io_rate_pp_interval_ms) {
            long long steps =
                (now_ms - o->job_io_rate_pp[pp_slot19]
                              .window_start_ms) /
                o->job_io_rate_pp_interval_ms;
            o->job_io_rate_pp[pp_slot19].window_start_ms +=
                steps * o->job_io_rate_pp_interval_ms;
            o->job_io_rate_pp[pp_slot19].window_bytes = 0;
            o->job_io_rate_pp[pp_slot19].fired = 0;
        }
        o->job_io_rate_pp[pp_slot19].window_bytes +=
            io_delta_bytes;
        long long allowed_pp = o->job_io_rate_pp_bytes +
            o->job_io_rate_pp_bytes *
                o->job_io_rate_pp_tolerance_pct / 100;
        if (!o->job_io_rate_pp[pp_slot19].fired &&
            o->job_io_rate_pp[pp_slot19].window_bytes >
                allowed_pp) {
            o->job_io_rate_pp[pp_slot19].fired = 1;
            ns->stat_job_io_rate_per_pid++;
            uk_nt_job_notify13(ns, o,
                UK_JOB_MSG_NOTIFICATION_LIMIT, guest_pid);
        }
    }
    /* phase20: the same report also lands in the sliding
     * window ring when a sliding rate is set.  Entries at
     * or before now-interval expire; the live sum over
     * (now-interval, now] past rate*(100+tolerance)/100
     * posts NOTIFICATION_LIMIT once until an account finds
     * the live sum back at or under allowed (re-arm).  A
     * zero delta accounts nothing but still expires and
     * re-arms. */
    if (o->job_io_rate_sw_bytes > 0) {
        int w20 = 0;
        for (int i = 0; i < o->job_io_rate_sw_n; i++)
            if (o->job_io_rate_sw[i].ts_ms >
                now_ms - o->job_io_rate_sw_interval_ms)
                o->job_io_rate_sw[w20++] =
                    o->job_io_rate_sw[i];
        o->job_io_rate_sw_n = w20;
        if (io_delta_bytes > 0) {
            if (w20 > 0 &&
                o->job_io_rate_sw[w20 - 1].ts_ms == now_ms)
                o->job_io_rate_sw[w20 - 1].bytes +=
                    io_delta_bytes;
            else {
                o->job_io_rate_sw[w20].ts_ms = now_ms;
                o->job_io_rate_sw[w20].bytes = io_delta_bytes;
                o->job_io_rate_sw_n = w20 + 1;
            }
        }
        o->job_io_rate_sw_started = 1;
        o->job_io_rate_sw_last_ms = now_ms;
        long long live20 = 0;
        for (int i = 0; i < o->job_io_rate_sw_n; i++)
            live20 += o->job_io_rate_sw[i].bytes;
        long long allowed_sw = o->job_io_rate_sw_bytes +
            o->job_io_rate_sw_bytes *
                o->job_io_rate_sw_tolerance_pct / 100;
        if (live20 > allowed_sw &&
            !o->job_io_rate_sw_fired) {
            o->job_io_rate_sw_fired = 1;
            ns->stat_job_io_rate_sliding++;
            uk_nt_job_notify13(ns, o,
                UK_JOB_MSG_NOTIFICATION_LIMIT, guest_pid);
        } else if (live20 <= allowed_sw) {
            o->job_io_rate_sw_fired = 0;
        }
    }
    /* phase21: the same report also lands in this pid's own
     * sliding window when a per-pid sliding rate is set
     * (independent of the job-wide faces above; each may
     * post in one report, recorded).  A zero delta still
     * expires this pid's entries and re-arms it. */
    if (o->job_io_rate_swpp_bytes > 0 && swpp_slot21 >= 0) {
        if (!o->job_io_rate_swpp_pids[swpp_slot21].pid) {
            o->job_io_rate_swpp_pids[swpp_slot21].pid =
                guest_pid;
            o->job_io_rate_swpp_pids[swpp_slot21].started = 0;
            o->job_io_rate_swpp_pids[swpp_slot21].fired = 0;
        }
        int w21 = 0;
        long cross_pids22[16]; int ncross22 = 0;
        for (int i = 0; i < o->job_io_rate_swpp_n; i++) {
            if (o->job_io_rate_swpp[i].ts_ms <=
                    now_ms - o->job_io_rate_swpp_interval_ms &&
                (o->job_io_rate_swpp[i].pid == guest_pid ||
                 cross_reclaim22)) {
                if (o->job_io_rate_swpp[i].pid != guest_pid) {
                    /* phase22 cross-pid reclaim: remember
                     * the pid so its clock floor / fired
                     * state is settled after compaction */
                    ns->stat_job_io_rate_swpp_cross_reclaimed++;
                    int seen22 = 0;
                    for (int j = 0; j < ncross22; j++)
                        if (cross_pids22[j] ==
                            o->job_io_rate_swpp[i].pid)
                            seen22 = 1;
                    if (!seen22 && ncross22 < 16)
                        cross_pids22[ncross22++] =
                            o->job_io_rate_swpp[i].pid;
                }
                continue;
            }
            o->job_io_rate_swpp[w21++] =
                o->job_io_rate_swpp[i];
        }
        o->job_io_rate_swpp_n = w21;
        /* phase22: a cross-reclaimed pid's clock floor
         * advances to now (a later report before now is
         * backwards, never an undercounted window) and
         * its fired flag re-arms if its live sum as of now
         * is back at or under allowed. */
        for (int j = 0; j < ncross22; j++) {
            for (int i = 0; i < 16; i++) {
                if (o->job_io_rate_swpp_pids[i].pid !=
                        cross_pids22[j] ||
                    !o->job_io_rate_swpp_pids[i].started)
                    continue;
                if (o->job_io_rate_swpp_pids[i].last_ms <
                    now_ms)
                    o->job_io_rate_swpp_pids[i].last_ms =
                        now_ms;
                long long live22 = 0;
                for (int k = 0; k < o->job_io_rate_swpp_n; k++)
                    if (o->job_io_rate_swpp[k].pid ==
                            cross_pids22[j] &&
                        o->job_io_rate_swpp[k].ts_ms >
                            now_ms -
                            o->job_io_rate_swpp_interval_ms)
                        live22 += o->job_io_rate_swpp[k].bytes;
                long long allowed22 =
                    o->job_io_rate_swpp_bytes +
                    o->job_io_rate_swpp_bytes *
                        o->job_io_rate_swpp_tolerance_pct / 100;
                if (live22 <= allowed22)
                    o->job_io_rate_swpp_pids[i].fired = 0;
            }
        }
        if (io_delta_bytes > 0) {
            int merged21 = 0;
            for (int i = 0; i < w21; i++)
                if (o->job_io_rate_swpp[i].pid == guest_pid &&
                    o->job_io_rate_swpp[i].ts_ms == now_ms) {
                    o->job_io_rate_swpp[i].bytes +=
                        io_delta_bytes;
                    merged21 = 1;
                }
            if (!merged21) {
                o->job_io_rate_swpp[w21].pid = guest_pid;
                o->job_io_rate_swpp[w21].ts_ms = now_ms;
                o->job_io_rate_swpp[w21].bytes =
                    io_delta_bytes;
                o->job_io_rate_swpp_n = w21 + 1;
            }
        }
        o->job_io_rate_swpp_pids[swpp_slot21].started = 1;
        o->job_io_rate_swpp_pids[swpp_slot21].last_ms = now_ms;
        long long live21 = 0;
        for (int i = 0; i < o->job_io_rate_swpp_n; i++)
            if (o->job_io_rate_swpp[i].pid == guest_pid &&
                o->job_io_rate_swpp[i].ts_ms >
                    now_ms - o->job_io_rate_swpp_interval_ms)
                live21 += o->job_io_rate_swpp[i].bytes;
        long long allowed21 = o->job_io_rate_swpp_bytes +
            o->job_io_rate_swpp_bytes *
                o->job_io_rate_swpp_tolerance_pct / 100;
        if (live21 > allowed21 &&
            !o->job_io_rate_swpp_pids[swpp_slot21].fired) {
            o->job_io_rate_swpp_pids[swpp_slot21].fired = 1;
            ns->stat_job_io_rate_sliding_per_pid++;
            uk_nt_job_notify13(ns, o,
                UK_JOB_MSG_NOTIFICATION_LIMIT, guest_pid);
        } else if (live21 <= allowed21) {
            o->job_io_rate_swpp_pids[swpp_slot21].fired = 0;
        }
    }
    return UK_STATUS_SUCCESS;
}

/* phase19: IOCP consumer-token batch remove and Job per-pid
 * IO rate tolerance.  Clean-room from public Win32/NT
 * semantics.  The batch face is the NtRemoveIoCompletionEx
 * shape gated on a live phase18 consumer token; the per-pid
 * rate gives every assigned pid its own fixed window under
 * one rate/interval/tolerance (the per-process side of the
 * notification-limit family), accounted through the same
 * uk_nt_job_account_io_at report.  Ledger form throughout:
 * no host process is signalled, no true parallel consumption
 * is claimed. */
/* Batch dequeue as the named consumer: bad arguments or a
 * bad/released token are loud INVALID_PARAMETER with the
 * queue untouched and *removed_out=0 (token refusals count
 * in stat_iocp_consumer_remove_refused); an empty queue is
 * STATUS_TIMEOUT with the lease retained.  Success dequeues
 * up to max_entries FIFO, keeps the lease, and counts in
 * stat_iocp_remove / stat_iocp_consumer_remove /
 * stat_iocp_batch_remove. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_iocp_remove_consumer_batch(uk_nt_ns *ns, uk_nt_handle h,
                                 long token,
                                 uk_nt_io_completion_entry *entries,
                                 int max_entries,
                                 int *removed_out)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_IOCOMPLETION, &s);
    if (removed_out) *removed_out = 0;
    if (!o) return s;
    if (!entries || max_entries <= 0 || !removed_out)
        return UK_STATUS_INVALID_PARAMETER;
    if (uk_nt_iocp_token_slot18(o, token) < 0) {
        ns->stat_iocp_consumer_remove_refused++;
        return UK_STATUS_INVALID_PARAMETER;
    }
    if (o->iocp_depth == 0) return UK_STATUS_TIMEOUT;
    int n = o->iocp_depth < max_entries ? o->iocp_depth
                                         : max_entries;
    for (int i = 0; i < n; i++) {
        entries[i].key = o->iocp_queue[o->iocp_head].key;
        entries[i].apc_context =
            o->iocp_queue[o->iocp_head].apc_context;
        entries[i].status = o->iocp_queue[o->iocp_head].status;
        entries[i].bytes = o->iocp_queue[o->iocp_head].bytes;
        o->iocp_head = (o->iocp_head + 1) % 64;
    }
    o->iocp_depth -= n;
    o->signaled = o->iocp_depth > 0;
    *removed_out = n;
    ns->stat_iocp_remove += n;
    ns->stat_iocp_consumer_remove += n;
    ns->stat_iocp_batch_remove++;
    return UK_STATUS_SUCCESS;
}
/* Set/clear (rate 0) the per-pid IO rate tolerance ledger;
 * validation mirrors the job-wide rate face.  Setting
 * re-arms every pid window's notification; windows and
 * accounted bytes are not reset (recorded). */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_set_job_io_rate_limit_per_pid(uk_nt_ns *ns,
                                    uk_nt_handle h,
                                    long long rate_bytes,
                                    long long interval_ms,
                                    long tolerance_pct)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &s);
    if (!o) return s;
    if (rate_bytes < 0 || tolerance_pct < 0 ||
        tolerance_pct > 1000 ||
        (rate_bytes > 0 && interval_ms <= 0) ||
        interval_ms < 0)
        return UK_STATUS_INVALID_PARAMETER;
    o->job_io_rate_pp_bytes = rate_bytes;
    o->job_io_rate_pp_interval_ms = interval_ms;
    o->job_io_rate_pp_tolerance_pct = tolerance_pct;
    for (int i = 0; i < 64; i++)
        o->job_io_rate_pp[i].fired = 0;
    return UK_STATUS_SUCCESS;
}
/* Query one pid's rate window.  A pid with no entry and no
 * live assignment is OBJECT_NAME_NOT_FOUND; an assigned pid
 * that has not accounted yet answers window_start=-1,
 * window_bytes=0, fired=0. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_query_job_io_rate_limit_per_pid(uk_nt_ns *ns,
                                      uk_nt_handle h,
                                      long guest_pid,
                                      long long *rate_bytes,
                                      long long *interval_ms,
                                      long *tolerance_pct,
                                      long long *window_start_ms,
                                      long long *window_bytes,
                                      int *fired_out)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &s);
    if (!o) return s;
    int slot = -1, known = 0;
    for (int i = 0; i < 64; i++)
        if (o->job_io_rate_pp[i].pid == guest_pid &&
            guest_pid != 0)
            slot = i;
    for (int i = 0; i < o->job_active; i++)
        if (o->job_pids[i] == guest_pid) known = 1;
    if (slot < 0 && !known)
        return UK_STATUS_OBJECT_NAME_NOT_FOUND;
    if (rate_bytes) *rate_bytes = o->job_io_rate_pp_bytes;
    if (interval_ms)
        *interval_ms = o->job_io_rate_pp_interval_ms;
    if (tolerance_pct)
        *tolerance_pct = o->job_io_rate_pp_tolerance_pct;
    if (window_start_ms)
        *window_start_ms = slot >= 0 &&
                o->job_io_rate_pp[slot].started
            ? o->job_io_rate_pp[slot].window_start_ms : -1;
    if (window_bytes)
        *window_bytes = slot >= 0
            ? o->job_io_rate_pp[slot].window_bytes : 0;
    if (fired_out)
        *fired_out = slot >= 0
            ? o->job_io_rate_pp[slot].fired : 0;
    return UK_STATUS_SUCCESS;
}

/* phase20: IOCP consumer-token remove wait faces and Job
 * sliding-window IO rate.  Clean-room from public Win32/NT
 * semantics.  The wait faces are the NtRemoveIoCompletion /
 * NtRemoveIoCompletionEx wait shapes gated on a live phase18
 * consumer token: they truly wait on the monotonic clock
 * (1ms poll, so a packet posted from another thread is
 * picked up), timeout 0 polls, -1 waits indefinitely, and
 * expiry is STATUS_TIMEOUT with the lease retained.  A bad
 * token or bad timeout refuses immediately without burning
 * the wait.  The sliding rate is the exact-window side of
 * the notification-limit family, accounted through the same
 * uk_nt_job_account_io_at report as the fixed windows.
 * Ledger form throughout: no host process is signalled, no
 * true parallel consumption is claimed. */
/* phase21: consume an armed one-shot wait-cancel for this
 * token, if any.  Only a wait that would block consults it:
 * a queued packet wins and leaves the cancel armed for the
 * next blocking wait, and a timeout-0 poll never consumes
 * it (both recorded). */
static inline __attribute__((unused)) int
uk_nt_iocp_cancel_take21(uk_nt_ns *ns, uk_nt_handle h,
                         long token)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_IOCOMPLETION, &s);
    if (!o) return 0;
    int slot = uk_nt_iocp_token_slot18(o, token);
    if (slot < 0 || !o->iocp_consumer_cancel[slot]) return 0;
    o->iocp_consumer_cancel[slot] = 0;
    ns->stat_iocp_consumer_wait_cancelled++;
    return 1;
}
static inline __attribute__((unused)) uk_ntstatus
uk_nt_iocp_remove_consumer_wait(uk_nt_ns *ns, uk_nt_handle h,
                                long token, long timeout_ms,
                                uintptr_t *key_out,
                                uintptr_t *apc_out,
                                uk_ntstatus *status_out,
                                size_t *bytes_out)
{
    if (timeout_ms < -1) return UK_STATUS_INVALID_PARAMETER;
    uk_ntstatus s = uk_nt_iocp_remove_consumer(
        ns, h, token, key_out, apc_out, status_out, bytes_out);
    if (s != UK_STATUS_TIMEOUT || timeout_ms == 0) return s;
    if (uk_nt_iocp_cancel_take21(ns, h, token))
        return UK_STATUS_CANCELLED;
    ns->stat_iocp_wait++;
    ns->stat_iocp_consumer_wait++;
    long long deadline = timeout_ms > 0
        ? uk_nt_mono_ms13() + timeout_ms : 0;
    for (;;) {
        struct timespec nap = { 0, 1000000 }; /* 1ms */
        nanosleep(&nap, NULL);
        s = uk_nt_iocp_remove_consumer(
            ns, h, token, key_out, apc_out, status_out,
            bytes_out);
        if (s != UK_STATUS_TIMEOUT) return s;
        if (uk_nt_iocp_cancel_take21(ns, h, token))
            return UK_STATUS_CANCELLED;
        if (timeout_ms > 0 &&
            uk_nt_mono_ms13() >= deadline) {
            ns->stat_iocp_wait_timeout++;
            ns->stat_iocp_consumer_wait_timeout++;
            return UK_STATUS_TIMEOUT;
        }
    }
}
static inline __attribute__((unused)) uk_ntstatus
uk_nt_iocp_remove_consumer_batch_wait(
    uk_nt_ns *ns, uk_nt_handle h, long token,
    long timeout_ms, uk_nt_io_completion_entry *entries,
    int max_entries, int *removed_out)
{
    if (removed_out) *removed_out = 0;
    if (timeout_ms < -1) return UK_STATUS_INVALID_PARAMETER;
    uk_ntstatus s = uk_nt_iocp_remove_consumer_batch(
        ns, h, token, entries, max_entries, removed_out);
    if (s != UK_STATUS_TIMEOUT || timeout_ms == 0) return s;
    if (uk_nt_iocp_cancel_take21(ns, h, token))
        return UK_STATUS_CANCELLED;
    ns->stat_iocp_wait++;
    ns->stat_iocp_consumer_wait++;
    long long deadline = timeout_ms > 0
        ? uk_nt_mono_ms13() + timeout_ms : 0;
    for (;;) {
        struct timespec nap = { 0, 1000000 }; /* 1ms */
        nanosleep(&nap, NULL);
        s = uk_nt_iocp_remove_consumer_batch(
            ns, h, token, entries, max_entries, removed_out);
        if (s != UK_STATUS_TIMEOUT) return s;
        if (uk_nt_iocp_cancel_take21(ns, h, token))
            return UK_STATUS_CANCELLED;
        if (timeout_ms > 0 &&
            uk_nt_mono_ms13() >= deadline) {
            ns->stat_iocp_wait_timeout++;
            ns->stat_iocp_consumer_wait_timeout++;
            return UK_STATUS_TIMEOUT;
        }
    }
}
/* Set/clear (rate 0) the sliding-window IO rate ledger;
 * validation mirrors the fixed-window rate faces.  Setting
 * starts a fresh ring (a new policy; recorded), unlike the
 * fixed windows whose accounted bytes stay. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_set_job_io_rate_sliding(uk_nt_ns *ns, uk_nt_handle h,
                              long long rate_bytes,
                              long long interval_ms,
                              long tolerance_pct)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &s);
    if (!o) return s;
    if (rate_bytes < 0 || tolerance_pct < 0 ||
        tolerance_pct > 1000 ||
        (rate_bytes > 0 && interval_ms <= 0) ||
        interval_ms < 0)
        return UK_STATUS_INVALID_PARAMETER;
    o->job_io_rate_sw_bytes = rate_bytes;
    o->job_io_rate_sw_interval_ms = interval_ms;
    o->job_io_rate_sw_tolerance_pct = tolerance_pct;
    o->job_io_rate_sw_n = 0;
    o->job_io_rate_sw_started = 0;
    o->job_io_rate_sw_last_ms = 0;
    o->job_io_rate_sw_fired = 0;
    return UK_STATUS_SUCCESS;
}
/* Query the sliding window as of now_ms (now_ms < 0 means
 * as of the last report).  A now before the last report is
 * loud INVALID_PARAMETER.  live_bytes / entries count only
 * entries inside (now-interval, now]; the query does not
 * mutate the ring. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_query_job_io_rate_sliding(uk_nt_ns *ns, uk_nt_handle h,
                                long long now_ms,
                                long long *rate_bytes,
                                long long *interval_ms,
                                long *tolerance_pct,
                                long long *live_bytes,
                                int *fired_out,
                                int *entries_out)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &s);
    if (!o) return s;
    long long at = now_ms < 0
        ? (o->job_io_rate_sw_started
               ? o->job_io_rate_sw_last_ms : 0)
        : now_ms;
    if (o->job_io_rate_sw_started &&
        at < o->job_io_rate_sw_last_ms)
        return UK_STATUS_INVALID_PARAMETER;
    if (rate_bytes) *rate_bytes = o->job_io_rate_sw_bytes;
    if (interval_ms)
        *interval_ms = o->job_io_rate_sw_interval_ms;
    if (tolerance_pct)
        *tolerance_pct = o->job_io_rate_sw_tolerance_pct;
    long long live = 0; int n = 0;
    if (o->job_io_rate_sw_bytes > 0)
        for (int i = 0; i < o->job_io_rate_sw_n; i++)
            if (o->job_io_rate_sw[i].ts_ms >
                at - o->job_io_rate_sw_interval_ms) {
                live += o->job_io_rate_sw[i].bytes;
                n++;
            }
    if (live_bytes) *live_bytes = live;
    if (fired_out) *fired_out = o->job_io_rate_sw_fired;
    if (entries_out) *entries_out = n;
    return UK_STATUS_SUCCESS;
}

/* phase21: IOCP consumer-token wait cancellation and Job
 * per-pid sliding-window IO rate.  Clean-room from public
 * Win32/NT semantics.  The cancel face is the
 * CancelIoEx-shaped side of the phase20 wait faces: arming
 * is one-shot, a blocking single/batch wait for that token
 * ends STATUS_CANCELLED with the lease retained, a queued
 * packet wins and leaves the cancel armed, and a timeout-0
 * poll never consumes it.  The per-pid sliding rate gives
 * every assigned pid its own exact window under one
 * rate/interval/tolerance over a shared tagged pool,
 * accounted through the same uk_nt_job_account_io_at
 * report.  Ledger form throughout: no host process is
 * signalled, no true parallel consumption is claimed. */
/* Arm a one-shot cancellation for this token's next (or
 * current) blocking wait.  A bad/released token is loud
 * INVALID_PARAMETER and counts as a refused remove. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_iocp_cancel_consumer_wait(uk_nt_ns *ns, uk_nt_handle h,
                                long token)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_IOCOMPLETION, &s);
    if (!o) return s;
    int slot = uk_nt_iocp_token_slot18(o, token);
    if (slot < 0) {
        ns->stat_iocp_consumer_remove_refused++;
        return UK_STATUS_INVALID_PARAMETER;
    }
    o->iocp_consumer_cancel[slot] = 1;
    ns->stat_iocp_consumer_cancel++;
    return UK_STATUS_SUCCESS;
}
/* Set/clear (rate 0) the per-pid sliding-window IO rate;
 * validation mirrors the job-wide sliding face.  Setting
 * starts a fresh pool and pid table (a new policy;
 * recorded), like the job-wide sliding ring. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_set_job_io_rate_sliding_per_pid(uk_nt_ns *ns,
                                      uk_nt_handle h,
                                      long long rate_bytes,
                                      long long interval_ms,
                                      long tolerance_pct)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &s);
    if (!o) return s;
    if (rate_bytes < 0 || tolerance_pct < 0 ||
        tolerance_pct > 1000 ||
        (rate_bytes > 0 && interval_ms <= 0) ||
        interval_ms < 0)
        return UK_STATUS_INVALID_PARAMETER;
    o->job_io_rate_swpp_bytes = rate_bytes;
    o->job_io_rate_swpp_interval_ms = interval_ms;
    o->job_io_rate_swpp_tolerance_pct = tolerance_pct;
    o->job_io_rate_swpp_n = 0;
    for (int i = 0; i < 16; i++) {
        o->job_io_rate_swpp_pids[i].pid = 0;
        o->job_io_rate_swpp_pids[i].last_ms = 0;
        o->job_io_rate_swpp_pids[i].started = 0;
        o->job_io_rate_swpp_pids[i].fired = 0;
    }
    return UK_STATUS_SUCCESS;
}
/* Query one pid's sliding window as of now_ms (now_ms < 0
 * means as of that pid's last report).  A pid with no entry
 * and no live assignment is OBJECT_NAME_NOT_FOUND; an
 * assigned pid that has not accounted yet answers live=0.
 * A now before that pid's last report is loud
 * INVALID_PARAMETER.  The query does not mutate the pool. */
static inline __attribute__((unused)) uk_ntstatus
uk_nt_query_job_io_rate_sliding_per_pid(
    uk_nt_ns *ns, uk_nt_handle h, long guest_pid,
    long long now_ms, long long *rate_bytes,
    long long *interval_ms, long *tolerance_pct,
    long long *live_bytes, int *fired_out, int *entries_out)
{
    uk_ntstatus s; uk_nt_object *o =
        uk_nt_sync_handle(ns, h, UK_NT_OBJ_JOB, &s);
    if (!o) return s;
    int slot = -1, known = 0;
    for (int i = 0; i < 16; i++)
        if (o->job_io_rate_swpp_pids[i].pid == guest_pid &&
            guest_pid != 0)
            slot = i;
    for (int i = 0; i < o->job_active; i++)
        if (o->job_pids[i] == guest_pid) known = 1;
    if (slot < 0 && !known)
        return UK_STATUS_OBJECT_NAME_NOT_FOUND;
    long long at = now_ms < 0
        ? (slot >= 0 &&
           o->job_io_rate_swpp_pids[slot].started
               ? o->job_io_rate_swpp_pids[slot].last_ms : 0)
        : now_ms;
    if (slot >= 0 &&
        o->job_io_rate_swpp_pids[slot].started &&
        at < o->job_io_rate_swpp_pids[slot].last_ms)
        return UK_STATUS_INVALID_PARAMETER;
    if (rate_bytes) *rate_bytes = o->job_io_rate_swpp_bytes;
    if (interval_ms)
        *interval_ms = o->job_io_rate_swpp_interval_ms;
    if (tolerance_pct)
        *tolerance_pct = o->job_io_rate_swpp_tolerance_pct;
    long long live = 0; int n = 0;
    if (o->job_io_rate_swpp_bytes > 0)
        for (int i = 0; i < o->job_io_rate_swpp_n; i++)
            if (o->job_io_rate_swpp[i].pid == guest_pid &&
                o->job_io_rate_swpp[i].ts_ms >
                    at - o->job_io_rate_swpp_interval_ms) {
                live += o->job_io_rate_swpp[i].bytes;
                n++;
            }
    if (live_bytes) *live_bytes = live;
    if (fired_out)
        *fired_out = slot >= 0
            ? o->job_io_rate_swpp_pids[slot].fired : 0;
    if (entries_out) *entries_out = n;
    return UK_STATUS_SUCCESS;
}

#endif /* UK_NT_OBJECT_REGISTRY_H */
