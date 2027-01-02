/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uk_nt_native.h -- Windows NT Native API true execution, phase4.
 * phase4: file store attached to a guest rootfs directory
 * (uk_nt_set_rootfs): existing host tree imported on attach,
 * every create/write/truncate/flush written through to the host
 * file (fsync), delete unlinks on last close, a second process
 * attaching the same rootfs reads the persisted bytes; path
 * escape above the root is OBJECT_NAME_INVALID and any symlink
 * component inside the rootfs is ACCESS_DENIED (never followed
 * out).  Named events (NtCreateEvent with OBJECT_ATTRIBUTES /
 * NtOpenEvent), mutant objects (NtCreateMutant/NtOpenMutant/
 * NtReleaseMutant, recursion count, owner thread, abandoned
 * detection when the owning guest thread exits) and semaphore
 * objects (NtCreateSemaphore/NtOpenSemaphore/NtReleaseSemaphore)
 * join named sections in the per-process namespace with
 * STATUS_OBJECT_NAME_EXISTS collision semantics.  Win10 19041
 * service map gains NtCreateFile=85 (public syscall table,
 * cross-checked against the in-tree verified column); every
 * other unmapped number stays loud NOT_IMPLEMENTED.
 * phase3: NtProtectVirtualMemory subrange splitting (head/middle/
 * tail keep independent protection, spanning several committed
 * regions), guest read/write spanning adjacent split regions with
 * all-or-nothing protection pre-validation, real thread objects
 * (NtCreateThreadEx on a host pthread behind a start gate,
 * CREATE_SUSPENDED + NtResumeThread, wait joins and reports the
 * routine exit status, NtTerminateThread for a not-yet-started
 * thread; terminating a running thread stays loud
 * NOT_IMPLEMENTED rather than an unsafe async kill), named
 * sections registered in a per-process object namespace
 * (NtOpenSection, name collision returns the existing section
 * with STATUS_OBJECT_NAME_EXISTS, the name keeps the section
 * alive past handle close until NtMakeTemporaryObject), and
 * NtWaitForMultipleObjects over events/threads (poll semantics,
 * WAIT_TIMEOUT honest in this single-waiter layer).
 * phase2: section objects (anonymous + file-backed) with
 * NtCreateSection / NtMapViewOfSection / NtUnmapViewOfSection /
 * NtQuerySection, views aliasing one backing (write through one
 * view visible in another and, file-backed, in the file), view
 * survival after section handle close, shared-state event
 * duplication (refcounted, phase1 snapshot retired), DECOMMIT and
 * commit-in-reservation region splitting, NtRead/WriteVirtualMemory,
 * NtFlushBuffersFile, and a Win10 19041 x64 service-number map for
 * the numbers verified in-tree (uk_x86.c NT stub comments);
 * unmapped numbers stay loud STATUS_NOT_IMPLEMENTED.
 *
 * Clean-room from public NT semantics only (NTSTATUS values, access
 * masks, create dispositions, IO_STATUS_BLOCK / UNICODE_STRING /
 * OBJECT_ATTRIBUTES layouts and PAGE_* / MEM_* constants are public
 * ABI facts; no ReactOS, Wine or Microsoft code copied -- licence
 * boundary per project ruling).  This is the C-side true
 * implementation the Python model (tools/windows_nt_kernel_model.py)
 * only modelled: a real handle table with object types and granted
 * access, a real (in-memory) NT file store behind NtCreateFile /
 * NtReadFile / NtWriteFile with share-mode enforcement, delete
 * pending and delete-on-close, and a real VM region map behind
 * NtAllocateVirtualMemory / NtFreeVirtualMemory /
 * NtProtectVirtualMemory with protection enforcement on guest
 * read/write.  NtTerminateProcess records the exit status and
 * closes every handle.
 *
 * Dispatch: NT service numbers change between Windows releases, so
 * uk_nt_syscall() takes a stable ukernel service id (UK_NT_SVC_*)
 * that a future PE/ntdll shim maps the guest's service number to;
 * unknown ids fail loudly with STATUS_NOT_IMPLEMENTED, never fake
 * success.  Direct uk_nt_* calls are the same entry points.
 *
 * Boundaries (honest): single process; file store is in-memory
 * authoritative with rootfs write-through mirror when attached
 * (external host edits after attach are not re-read; delete
 * pending removes the host file at last close), not yet backed
 * by the real-kernel channel, no registry/ALPC yet (parallel
 * lines), SEC_IMAGE loud NOT_IMPLEMENTED, section offset page
 * granularity (not Windows 64K allocation granularity), thread
 * start routine is a host function pointer in this layer (the
 * PE shim will supply the guest entry trampoline), named-object
 * namespace is per-process (no cross-process \BaseNamedObjects
 * sharing yet), not yet
 * wired into the uk_sys_inner hot path (the --distro windows
 * entry prints this face as unwired), real device unverified.
 * SELinux policy here is
 * allow-only: would-deny is recorded as a finding and the
 * operation is still granted, per project ruling; NT's own
 * access/share checks still deny, that is NT semantics.
 * Write/read/delete are fully retained.
 */
#ifndef UK_NT_NATIVE_H
#define UK_NT_NATIVE_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>

typedef int32_t uk_ntstatus;
typedef uint64_t uk_nt_handle;

/* ---- public NTSTATUS codes (subset) ---- */
#define UK_STATUS_SUCCESS               ((uk_ntstatus)0x00000000)
#define UK_STATUS_TIMEOUT               ((uk_ntstatus)0x00000102)
#define UK_STATUS_PENDING               ((uk_ntstatus)0x00000103)
#define UK_STATUS_BUFFER_OVERFLOW       ((uk_ntstatus)0x80000005)
#define UK_STATUS_NOT_IMPLEMENTED       ((uk_ntstatus)0xC0000002)
#define UK_STATUS_INVALID_HANDLE        ((uk_ntstatus)0xC0000008)
#define UK_STATUS_INVALID_PARAMETER     ((uk_ntstatus)0xC000000D)
#define UK_STATUS_NO_SUCH_FILE          ((uk_ntstatus)0xC000000F)
#define UK_STATUS_END_OF_FILE           ((uk_ntstatus)0xC0000011)
#define UK_STATUS_NO_MEMORY             ((uk_ntstatus)0xC0000017)
#define UK_STATUS_CONFLICTING_ADDRESSES ((uk_ntstatus)0xC0000018)
#define UK_STATUS_ACCESS_DENIED         ((uk_ntstatus)0xC0000022)
#define UK_STATUS_OBJECT_NAME_INVALID   ((uk_ntstatus)0xC0000033)
#define UK_STATUS_OBJECT_NAME_NOT_FOUND ((uk_ntstatus)0xC0000034)
#define UK_STATUS_OBJECT_NAME_COLLISION ((uk_ntstatus)0xC0000035)
#define UK_STATUS_OBJECT_PATH_NOT_FOUND ((uk_ntstatus)0xC000003A)
#define UK_STATUS_SHARING_VIOLATION     ((uk_ntstatus)0xC0000043)
#define UK_STATUS_INVALID_PAGE_PROTECTION ((uk_ntstatus)0xC0000045)
#define UK_STATUS_DELETE_PENDING        ((uk_ntstatus)0xC0000056)
#define UK_STATUS_FILE_IS_A_DIRECTORY   ((uk_ntstatus)0xC00000BA)
#define UK_STATUS_NOT_A_DIRECTORY       ((uk_ntstatus)0xC0000103)
#define UK_STATUS_PROCESS_IS_TERMINATING ((uk_ntstatus)0xC000010A)
#define UK_STATUS_OBJECT_NAME_EXISTS    ((uk_ntstatus)0x40000000)
#define UK_STATUS_WAIT_0                ((uk_ntstatus)0x00000000)
#define UK_STATUS_WAIT_TIMEOUT          UK_STATUS_TIMEOUT
#define UK_STATUS_OBJECT_TYPE_MISMATCH  ((uk_ntstatus)0xC0000024)
#define UK_STATUS_ABANDONED             ((uk_ntstatus)0x00000080)
#define UK_STATUS_MUTANT_NOT_OWNED      ((uk_ntstatus)0xC0000046)
#define UK_STATUS_SEMAPHORE_LIMIT_EXCEEDED ((uk_ntstatus)0xC0000047)
#define UK_EVENT_ALL_ACCESS     0x001F0003u
#define UK_MUTANT_ALL_ACCESS    0x001F0001u
#define UK_SEMAPHORE_ALL_ACCESS 0x001F0003u
#define UK_STATUS_DIRECTORY_NOT_EMPTY   ((uk_ntstatus)0xC0000101)
/* phase5 public codes */
#define UK_STATUS_INVALID_INFO_CLASS    ((uk_ntstatus)0xC0000003)
#define UK_STATUS_NO_MORE_FILES         ((uk_ntstatus)0x80000006)
#define UK_STATUS_BUFFER_TOO_SMALL      ((uk_ntstatus)0xC0000023)
#define UK_STATUS_SUSPEND_COUNT_EXCEEDED ((uk_ntstatus)0xC0000049)
#define UK_NT_SUCCESS(s) ((s) >= 0)

/* ---- public access masks (subset) ---- */
#define UK_FILE_READ_DATA        0x00000001u
#define UK_FILE_WRITE_DATA       0x00000002u
#define UK_FILE_APPEND_DATA      0x00000004u
#define UK_FILE_READ_ATTRIBUTES  0x00000080u
#define UK_FILE_WRITE_ATTRIBUTES 0x00000100u
#define UK_DELETE                0x00010000u
#define UK_SYNCHRONIZE           0x00100000u
#define UK_GENERIC_READ          0x80000000u
#define UK_GENERIC_WRITE         0x40000000u
#define UK_GENERIC_EXECUTE       0x20000000u
#define UK_GENERIC_ALL           0x10000000u
#define UK_FILE_SHARE_READ       0x00000001u
#define UK_FILE_SHARE_WRITE      0x00000002u
#define UK_FILE_SHARE_DELETE     0x00000004u
#define UK_FILE_SHARE_ALL        0x00000007u
#define UK_THREAD_TERMINATE      0x0001u
#define UK_THREAD_SUSPEND_RESUME 0x0002u
#define UK_THREAD_QUERY_INFORMATION 0x0040u
#define UK_THREAD_ALL_ACCESS     0x001F03FFu
#define UK_THREAD_CREATE_SUSPENDED 0x00000001u
#define UK_OBJ_PERMANENT         0x10u
#define UK_OBJ_CASE_INSENSITIVE  0x40u

/* ---- public create dispositions / options ---- */
#define UK_FILE_SUPERSEDE    0u
#define UK_FILE_CREATE       2u
#define UK_FILE_OPEN         1u
#define UK_FILE_OPEN_IF      3u
#define UK_FILE_OVERWRITE    4u
#define UK_FILE_OVERWRITE_IF 5u
#define UK_FILE_DIRECTORY_FILE     0x00000001u
#define UK_FILE_WRITE_THROUGH      0x00000002u
#define UK_FILE_SEQUENTIAL_ONLY    0x00000004u
#define UK_FILE_NON_DIRECTORY_FILE 0x00000040u
#define UK_FILE_DELETE_ON_CLOSE    0x00001000u
#define UK_FILE_SYNCHRONOUS_IO_NONALERT 0x00000020u
#define UK_FILE_SYNCHRONOUS_IO_ALERT    0x00000010u
/* IO_STATUS_BLOCK.Information on create */
#define UK_FILE_SUPERSEDED   0u
#define UK_FILE_OPENED       1u
#define UK_FILE_CREATED      2u
#define UK_FILE_OVERWRITTEN  3u
#define UK_FILE_EXISTS       4u
#define UK_FILE_DOES_NOT_EXIST 5u
#define UK_FILE_ATTRIBUTE_DIRECTORY 0x10u
#define UK_FILE_ATTRIBUTE_NORMAL    0x80u

/* ---- public VM constants ---- */
#define UK_MEM_COMMIT   0x00001000u
#define UK_MEM_RESERVE  0x00002000u
#define UK_MEM_DECOMMIT 0x00004000u
#define UK_MEM_RELEASE  0x00008000u
#define UK_MEM_FREE     0x00010000u
#define UK_MEM_PRIVATE  0x00020000u
#define UK_MEM_MAPPED   0x00040000u
#define UK_SEC_COMMIT   0x08000000u
#define UK_SEC_IMAGE    0x01000000u
#define UK_SEC_RESERVE  0x04000000u
#define UK_SECTION_QUERY 0x0001u
#define UK_SECTION_MAP_WRITE 0x0002u
#define UK_SECTION_MAP_READ  0x0004u
#define UK_SECTION_MAP_EXECUTE 0x0008u
#define UK_SECTION_EXTEND_SIZE 0x0010u
#define UK_SECTION_MAP_EXECUTE_EXPLICIT 0x0020u
#define UK_SECTION_ALL_ACCESS 0x000F001Fu
#define UK_VIEW_SHARE 1u
#define UK_VIEW_UNMAP 2u
#define UK_PAGE_NOACCESS          0x01u
#define UK_PAGE_READONLY          0x02u
#define UK_PAGE_READWRITE         0x04u
#define UK_PAGE_WRITECOPY         0x08u
#define UK_PAGE_EXECUTE           0x10u
#define UK_PAGE_EXECUTE_READ      0x20u
#define UK_PAGE_EXECUTE_READWRITE 0x40u
#define UK_PAGE_GUARD             0x100u

#define UK_NT_CURRENT_PROCESS ((uk_nt_handle)(int64_t)-1)
#define UK_NT_CURRENT_THREAD  ((uk_nt_handle)(int64_t)-2)
#define UK_NT_USE_FILE_POINTER_POSITION ((int64_t)-1)

/* public guest-visible structures (layouts are ABI facts) */
typedef struct {
  uk_ntstatus status;
  uintptr_t information;
} uk_nt_io_status_block;

typedef struct {
  uint16_t length;         /* bytes, not chars */
  uint16_t maximum_length;
  const uint16_t *buffer;  /* UTF-16 */
} uk_nt_unicode_string;

typedef struct {
  uint32_t length;
  uk_nt_handle root_directory;
  const uk_nt_unicode_string *object_name;
  uint32_t attributes;
  void *security_descriptor;
  void *security_quality_of_service;
} uk_nt_object_attributes;

/* information classes (public numbers, subset) */
#define UK_FILE_BASIC_INFORMATION     4u
#define UK_FILE_STANDARD_INFORMATION  5u
#define UK_FILE_POSITION_INFORMATION  14u
#define UK_FILE_DISPOSITION_INFORMATION 13u
#define UK_FILE_END_OF_FILE_INFORMATION 20u
#define UK_PROCESS_BASIC_INFORMATION  0u
#define UK_MEMORY_BASIC_INFORMATION   0u
/* phase5 directory information classes (public numbers) */
#define UK_FILE_DIRECTORY_INFORMATION      1u
#define UK_FILE_FULL_DIRECTORY_INFORMATION 2u
#define UK_FILE_BOTH_DIRECTORY_INFORMATION 3u
#define UK_FILE_NAMES_INFORMATION          12u

typedef struct {
  int64_t creation_time, last_access_time, last_write_time, change_time;
  uint32_t file_attributes;
} uk_nt_file_basic_info;
typedef struct {
  int64_t allocation_size, end_of_file;
  uint32_t number_of_links;
  uint8_t delete_pending, directory;
} uk_nt_file_standard_info;
typedef struct { int64_t current_byte_offset; } uk_nt_file_position_info;
typedef struct {
  uk_ntstatus exit_status;
  uint64_t peb_base_address;
  uintptr_t affinity_mask;
  int32_t base_priority;
  uintptr_t unique_process_id;
  uintptr_t inherited_from_unique_process_id;
} uk_nt_process_basic_info;
typedef struct {
  uint64_t base_address, allocation_base;
  uint32_t allocation_protect;
  uint64_t region_size;
  uint32_t state, protect, type;
} uk_nt_memory_basic_info;

/* stable ukernel service ids for uk_nt_syscall dispatch */
enum {
  UK_NT_SVC_CREATE_FILE = 1, UK_NT_SVC_READ_FILE, UK_NT_SVC_WRITE_FILE,
  UK_NT_SVC_CLOSE, UK_NT_SVC_QUERY_INFORMATION_FILE,
  UK_NT_SVC_SET_INFORMATION_FILE, UK_NT_SVC_ALLOCATE_VIRTUAL_MEMORY,
  UK_NT_SVC_FREE_VIRTUAL_MEMORY, UK_NT_SVC_PROTECT_VIRTUAL_MEMORY,
  UK_NT_SVC_QUERY_VIRTUAL_MEMORY, UK_NT_SVC_TERMINATE_PROCESS,
  UK_NT_SVC_QUERY_INFORMATION_PROCESS, UK_NT_SVC_DUPLICATE_OBJECT,
  UK_NT_SVC_CREATE_EVENT, UK_NT_SVC_SET_EVENT, UK_NT_SVC_RESET_EVENT,
  UK_NT_SVC_WAIT_FOR_SINGLE_OBJECT, UK_NT_SVC_DELETE_FILE,
  /* phase2 */
  UK_NT_SVC_CREATE_SECTION, UK_NT_SVC_MAP_VIEW_OF_SECTION,
  UK_NT_SVC_UNMAP_VIEW_OF_SECTION, UK_NT_SVC_QUERY_SECTION,
  UK_NT_SVC_READ_VIRTUAL_MEMORY, UK_NT_SVC_WRITE_VIRTUAL_MEMORY,
  UK_NT_SVC_FLUSH_BUFFERS_FILE,
  /* phase3 */
  UK_NT_SVC_CREATE_THREAD_EX, UK_NT_SVC_RESUME_THREAD,
  UK_NT_SVC_TERMINATE_THREAD, UK_NT_SVC_QUERY_INFORMATION_THREAD,
  UK_NT_SVC_OPEN_SECTION, UK_NT_SVC_MAKE_TEMPORARY_OBJECT,
  UK_NT_SVC_WAIT_FOR_MULTIPLE_OBJECTS,
  /* phase4 */
  UK_NT_SVC_CREATE_EVENT_NAMED, UK_NT_SVC_OPEN_EVENT,
  UK_NT_SVC_CREATE_MUTANT, UK_NT_SVC_OPEN_MUTANT,
  UK_NT_SVC_RELEASE_MUTANT, UK_NT_SVC_CREATE_SEMAPHORE,
  UK_NT_SVC_OPEN_SEMAPHORE, UK_NT_SVC_RELEASE_SEMAPHORE,
  /* phase5 */
  UK_NT_SVC_QUERY_DIRECTORY_FILE, UK_NT_SVC_SUSPEND_THREAD,
  UK_NT_SVC_SHARE_NAMESPACE
};

#define UK_NT_MAX_HANDLES 256
#define UK_NT_MAX_FILES   64
#define UK_NT_MAX_REGIONS 64
#define UK_NT_MAX_SECTIONS 32
#define UK_NT_MAX_THREADS 32
#define UK_NT_MAX_NAMED   32
#define UK_NT_MAX_MUTANTS 64
#define UK_NT_MAX_SEMAPHORES 64
#define UK_NT_PATH_MAX    256
#define UK_NT_FILE_MAX    (16u << 20)
#define UK_NT_VA_BASE     0x10000000ull
#define UK_NT_VA_SIZE     (512ull << 20)
#define UK_NT_PAGE        4096ull

enum { UK_NT_OBJ_NONE = 0, UK_NT_OBJ_FILE, UK_NT_OBJ_EVENT,
       UK_NT_OBJ_SECTION, UK_NT_OBJ_THREAD, UK_NT_OBJ_MUTANT,
       UK_NT_OBJ_SEMAPHORE };

typedef struct {
  int used, is_dir, delete_pending, delete_on_close_any;
  char name[UK_NT_PATH_MAX]; /* normalized, '/'-separated, no lead '/' */
  uint8_t *data;
  uint64_t size, capacity;
  int64_t created, written;
  int open_count;
} uk_nt_file_entry;

typedef struct {
  int used;
  int file_idx;
  uint32_t access;      /* granted access mask as requested */
  uint32_t share;
  int64_t position;
  int delete_on_close;
  int append_only;
  int dir_cursor;       /* phase5: NtQueryDirectoryFile scan index */
  int dir_started;      /* phase5: enumeration begun on this handle */
} uk_nt_open_file;

typedef struct {
  int used, manual_reset, signaled;
  int refcount; /* phase2: duplicate shares state, close decrements */
} uk_nt_event_obj;

/* phase2 section object: one backing, many views alias it */
typedef struct {
  int used;
  int refcount;          /* handles + views */
  uint64_t size;         /* page-rounded */
  uint32_t protect;      /* section page protection ceiling */
  uint32_t alloc_attrs;  /* SEC_COMMIT / SEC_RESERVE */
  int file_idx;          /* -1 anonymous, else files[] index */
  uint8_t *backing;      /* anonymous only; file-backed resolves
                            through files[file_idx].data each access
                            so a file realloc cannot dangle a view */
} uk_nt_section_obj;
typedef struct {
  uint64_t base_address;
  uint32_t allocation_attributes;
  uint64_t maximum_size;
} uk_nt_section_basic_info;

/* phase3 thread object: a real host pthread behind a start gate.
 * The routine runs only after resume (CREATE_SUSPENDED) or at once;
 * wait joins exactly once and caches the exit status. */
typedef uint32_t (*uk_nt_thread_routine)(void *argument);
typedef struct {
  int used, refcount, started, finished, joined, terminate_pending;
  pthread_t tid;
  pthread_mutex_t lock;
  pthread_cond_t gate;
  uk_nt_thread_routine routine;
  void *argument;
  uk_ntstatus exit_status;
  uint32_t thread_id;
  uint32_t suspend_count; /* phase5: NtSuspend/ResumeThread gate */
} uk_nt_thread_obj;
typedef struct {
  uk_ntstatus exit_status;
  uint64_t teb_base_address;
  uintptr_t unique_process_id, unique_thread_id;
  uintptr_t affinity_mask;
  int32_t priority, base_priority;
} uk_nt_thread_basic_info;
/* phase3 named-object namespace entry (per-process): the name
 * holds one reference on the object until made temporary. */
typedef struct {
  int used, type, obj_idx;
  char name[UK_NT_PATH_MAX];
} uk_nt_named_obj;

/* phase4 mutant: recursive ownership by one thread; abandoned
 * when the owning guest thread exits without releasing */
typedef struct {
  int used, refcount;
  uint32_t owner_id;      /* 0 = unowned */
  int owner_is_thread;    /* owner is a guest thread object */
  int32_t recursion;
  uint32_t owner_pid;     /* phase5: cross-process owner identity */
  struct uk_nt_process_s *owner_proc; /* phase5: abandonment check */
} uk_nt_mutant_obj;
/* phase4 semaphore: count bounded by maximum */
typedef struct {
  int used, refcount;
  int32_t count, maximum;
} uk_nt_semaphore_obj;

typedef struct {
  int used;
  int type;
  int obj_idx;          /* index into opens[] or events[] */
  uint32_t granted;
  struct uk_nt_process_s *owner; /* phase5: NULL = own process;
    else the shared-namespace root owning the object arrays */
} uk_nt_handle_entry;

typedef struct {
  int used, committed;
  uint64_t base, size;
  uint32_t protect, alloc_protect;
  uint8_t *backing;     /* committed private only, size bytes */
  int section_idx;      /* phase2: -1 private, else sections[] */
  uint64_t section_offset;
  uint64_t alloc_base;  /* allocation base for QueryVM; 0 = base */
} uk_nt_region;

typedef struct uk_nt_process_s {
  uint32_t pid;
  struct uk_nt_process_s *ns_owner; /* phase5: shared named
    namespace root (event/mutant/semaphore), NULL = own */
  int terminated;
  uk_ntstatus exit_status;
  uk_nt_file_entry files[UK_NT_MAX_FILES];
  uk_nt_open_file opens[UK_NT_MAX_HANDLES];
  uk_nt_event_obj events[UK_NT_MAX_HANDLES];
  uk_nt_handle_entry handles[UK_NT_MAX_HANDLES];
  uk_nt_region regions[UK_NT_MAX_REGIONS];
  uk_nt_section_obj sections[UK_NT_MAX_SECTIONS];
  uk_nt_thread_obj threads[UK_NT_MAX_THREADS];
  uk_nt_named_obj named[UK_NT_MAX_NAMED];
  uk_nt_mutant_obj mutants[UK_NT_MAX_MUTANTS];
  uk_nt_semaphore_obj semaphores[UK_NT_MAX_SEMAPHORES];
  char rootfs[512];       /* phase4: canonical host rootfs, ""=off */
  uint32_t next_thread_id;
  uint64_t selinux_findings; /* would-deny recorded, still granted */
  uint64_t stat_create, stat_read, stat_write, stat_close,
           stat_alloc, stat_free, stat_denied;
  uint64_t stat_section, stat_map_view, stat_unmap_view;
  uint64_t stat_thread, stat_named;
  uint64_t stat_rootfs_sync, stat_rootfs_denied, stat_mutant,
           stat_semaphore;
  uint64_t stat_dir_query, stat_suspend, stat_shared_ns; /* phase5 */
} uk_nt_process;

/* phase5: shared-namespace root / handle object owner */
static uk_nt_process *uk_nt_ns_root(uk_nt_process *p) {
  return p->ns_owner ? p->ns_owner : p;
}
static uk_nt_process *uk_nt_handle_owner(uk_nt_process *p,
                                         uk_nt_handle_entry *e) {
  return e->owner ? e->owner : p;
}

static int64_t uk_nt_now(void) {
  /* NT FILETIME-ish: 100ns ticks since 1601, approximated. */
  return (int64_t)time(NULL) * 10000000ll + 116444736000000000ll;
}

static void uk_nt_process_init(uk_nt_process *p, uint32_t pid) {
  memset(p, 0, sizeof *p);
  p->pid = pid ? pid : 4;
  p->next_thread_id = 100;
  /* root directory entry */
  p->files[0].used = 1; p->files[0].is_dir = 1;
  p->files[0].name[0] = 0;
  p->files[0].created = p->files[0].written = uk_nt_now();
}

static int uk_nt_ascii_lower(int c) {
  return (c >= 'A' && c <= 'Z') ? c + 32 : c;
}
static int uk_nt_name_eq(const char *a, const char *b) {
  while (*a && *b) {
    if (uk_nt_ascii_lower((uint8_t)*a) != uk_nt_ascii_lower((uint8_t)*b))
      return 0;
    a++; b++;
  }
  return *a == *b;
}


/* ---- phase4: guest rootfs write-through mirror ----
 * The in-memory store stays authoritative for NT semantics
 * (share modes, delete pending); when a rootfs is attached every
 * mutation is written through to the host file under it, the
 * existing host tree is imported on attach, and delete unlinks
 * at last close.  Normalized names cannot escape above the root
 * (uk_nt_normalize_path); additionally any symlink component
 * inside the rootfs is denied, never followed out. */
static uk_ntstatus uk_nt_rootfs_host_path(uk_nt_process *p,
                                          const char *name,
                                          char *out, size_t cap) {
  if (!p->rootfs[0]) return UK_STATUS_INVALID_PARAMETER;
  size_t rl = strlen(p->rootfs), nl = strlen(name);
  if (rl + nl + 2 > cap) return UK_STATUS_OBJECT_NAME_INVALID;
  memcpy(out, p->rootfs, rl);
  size_t o = rl;
  if (nl) { out[o++] = '/'; memcpy(out + o, name, nl); o += nl; }
  out[o] = 0;
  /* deny any symlink component below the rootfs */
  for (size_t i = rl + 1; i <= o; i++) {
    if (i != o && out[i] != '/') continue;
    char save = out[i]; out[i] = 0;
    struct stat st;
    int bad = lstat(out, &st) == 0 && S_ISLNK(st.st_mode);
    out[i] = save;
    if (bad) {
      p->stat_rootfs_denied++;
      return UK_STATUS_ACCESS_DENIED;
    }
    if (i == o) break;
  }
  return UK_STATUS_SUCCESS;
}
static uk_ntstatus uk_nt_rootfs_preflight(uk_nt_process *p,
                                          const char *name) {
  if (!p->rootfs[0] || !name[0]) return UK_STATUS_SUCCESS;
  char host[1024];
  return uk_nt_rootfs_host_path(p, name, host, sizeof host);
}
static uk_ntstatus uk_nt_rootfs_sync_entry(uk_nt_process *p, int idx) {
  if (!p->rootfs[0] || idx == 0) return UK_STATUS_SUCCESS;
  uk_nt_file_entry *f = &p->files[idx];
  char host[1024];
  uk_ntstatus st = uk_nt_rootfs_host_path(p, f->name, host,
                                          sizeof host);
  if (!UK_NT_SUCCESS(st)) return st;
  if (f->is_dir) {
    if (mkdir(host, 0777) != 0 && errno != EEXIST)
      return UK_STATUS_ACCESS_DENIED;
    struct stat sb;
    if (stat(host, &sb) != 0 || !S_ISDIR(sb.st_mode))
      return UK_STATUS_NOT_A_DIRECTORY;
  } else {
    FILE *fp = fopen(host, "wb");
    if (!fp) return UK_STATUS_ACCESS_DENIED;
    if (f->size && fwrite(f->data, 1, (size_t)f->size, fp) !=
                       (size_t)f->size) {
      fclose(fp);
      return UK_STATUS_NO_MEMORY;
    }
    fflush(fp);
    fsync(fileno(fp));
    fclose(fp);
  }
  p->stat_rootfs_sync++;
  return UK_STATUS_SUCCESS;
}
static void uk_nt_rootfs_remove_entry(uk_nt_process *p,
                                      const char *name, int is_dir) {
  if (!p->rootfs[0] || !name[0]) return;
  char host[1024];
  if (!UK_NT_SUCCESS(uk_nt_rootfs_host_path(p, name, host,
                                            sizeof host)))
    return; /* symlink component: never unlink through it */
  if (is_dir) rmdir(host); else unlink(host);
}
static int uk_nt_rootfs_add_entry(uk_nt_process *p, const char *name,
                                  int is_dir, const uint8_t *data,
                                  uint64_t size) {
  for (int i = 0; i < UK_NT_MAX_FILES; i++) {
    if (p->files[i].used) continue;
    uk_nt_file_entry *f = &p->files[i];
    memset(f, 0, sizeof *f);
    f->used = 1; f->is_dir = is_dir;
    snprintf(f->name, sizeof f->name, "%s", name);
    f->created = f->written = uk_nt_now();
    if (!is_dir && size) {
      f->data = malloc(size);
      if (!f->data) { memset(f, 0, sizeof *f); return -1; }
      memcpy(f->data, data, size);
      f->size = f->capacity = size;
    }
    return i;
  }
  return -1;
}
static uk_ntstatus uk_nt_rootfs_scan(uk_nt_process *p,
                                     const char *rel, int depth) {
  if (depth > 16) return UK_STATUS_OBJECT_NAME_INVALID;
  char host[1024];
  uk_ntstatus st = uk_nt_rootfs_host_path(p, rel, host, sizeof host);
  if (!UK_NT_SUCCESS(st)) return st;
  DIR *d = opendir(host);
  if (!d) return UK_STATUS_ACCESS_DENIED;
  struct dirent *de;
  uk_ntstatus result = UK_STATUS_SUCCESS;
  while ((de = readdir(d)) != NULL) {
    if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
      continue;
    char child[UK_NT_PATH_MAX];
    size_t rl = strlen(rel), nl = strlen(de->d_name);
    if (rl + nl + 2 > sizeof child) {
      result = UK_STATUS_OBJECT_NAME_INVALID; break;
    }
    memcpy(child, rel, rl);
    size_t o = rl;
    if (rl) child[o++] = '/';
    memcpy(child + o, de->d_name, nl + 1);
    char chost[1024];
    if (strlen(p->rootfs) + strlen(child) + 2 > sizeof chost) {
      result = UK_STATUS_OBJECT_NAME_INVALID; break;
    }
    snprintf(chost, sizeof chost, "%s/%s", p->rootfs, child);
    struct stat sb;
    if (lstat(chost, &sb) != 0) continue;
    if (S_ISLNK(sb.st_mode)) { /* never import through a symlink */
      p->stat_rootfs_denied++;
      continue;
    }
    if (S_ISDIR(sb.st_mode)) {
      if (uk_nt_rootfs_add_entry(p, child, 1, NULL, 0) < 0) {
        result = UK_STATUS_NO_MEMORY; break;
      }
      result = uk_nt_rootfs_scan(p, child, depth + 1);
      if (!UK_NT_SUCCESS(result)) break;
    } else if (S_ISREG(sb.st_mode)) {
      if (sb.st_size < 0 || (uint64_t)sb.st_size > UK_NT_FILE_MAX) {
        result = UK_STATUS_NO_MEMORY; break;
      }
      uint8_t *buf = NULL;
      if (sb.st_size > 0) {
        buf = malloc((size_t)sb.st_size);
        FILE *fp = buf ? fopen(chost, "rb") : NULL;
        if (!fp || fread(buf, 1, (size_t)sb.st_size, fp) !=
                       (size_t)sb.st_size) {
          if (fp) fclose(fp);
          free(buf);
          result = UK_STATUS_ACCESS_DENIED; break;
        }
        fclose(fp);
      }
      int added = uk_nt_rootfs_add_entry(p, child, 0, buf,
                                         (uint64_t)sb.st_size);
      free(buf);
      if (added < 0) { result = UK_STATUS_NO_MEMORY; break; }
    }
    /* other host types are not guest files: skipped, not faked */
  }
  closedir(d);
  return result;
}
/* Attach a host directory as the guest rootfs.  Empty in-memory
 * store: the host tree is imported.  Non-empty store with an
 * empty host tree: the store is written out.  Both non-empty is
 * a loud collision (no silent merge/clobber).  One attach only. */
static uk_ntstatus __attribute__((unused)) uk_nt_set_rootfs(
    uk_nt_process *p, const char *host_path) {
  if (!p || !host_path) return UK_STATUS_INVALID_PARAMETER;
  if (p->rootfs[0]) return UK_STATUS_INVALID_PARAMETER;
  char canon[PATH_MAX];
  if (!realpath(host_path, canon)) return UK_STATUS_OBJECT_NAME_NOT_FOUND;
  if (strlen(canon) >= sizeof p->rootfs)
    return UK_STATUS_OBJECT_NAME_INVALID;
  struct stat sb;
  if (stat(canon, &sb) != 0 || !S_ISDIR(sb.st_mode))
    return UK_STATUS_NOT_A_DIRECTORY;
  int mem_entries = 0;
  for (int i = 1; i < UK_NT_MAX_FILES; i++)
    if (p->files[i].used) mem_entries++;
  DIR *d = opendir(canon);
  if (!d) return UK_STATUS_ACCESS_DENIED;
  int host_entries = 0;
  struct dirent *de;
  while ((de = readdir(d)) != NULL)
    if (strcmp(de->d_name, ".") && strcmp(de->d_name, ".."))
      host_entries++;
  closedir(d);
  if (mem_entries && host_entries)
    return UK_STATUS_OBJECT_NAME_COLLISION;
  memcpy(p->rootfs, canon, strlen(canon) + 1); /* length checked */
  if (host_entries) {
    uk_ntstatus st = uk_nt_rootfs_scan(p, "", 0);
    if (!UK_NT_SUCCESS(st)) { /* roll the import back, stay detached */
      for (int i = 1; i < UK_NT_MAX_FILES; i++)
        if (p->files[i].used) {
          free(p->files[i].data);
          memset(&p->files[i], 0, sizeof p->files[i]);
        }
      p->rootfs[0] = 0;
      return st;
    }
  } else if (mem_entries) {
    /* write the store out, parents before children */
    for (int pass = 0; pass < UK_NT_MAX_FILES; pass++) {
      int progress = 0, pending = 0;
      for (int i = 1; i < UK_NT_MAX_FILES; i++) {
        if (!p->files[i].used) continue;
        char host[1024];
        if (!UK_NT_SUCCESS(uk_nt_rootfs_host_path(
                p, p->files[i].name, host, sizeof host)))
          continue;
        struct stat hb;
        if (lstat(host, &hb) == 0) continue; /* already out */
        if (UK_NT_SUCCESS(uk_nt_rootfs_sync_entry(p, i)))
          progress = 1;
        else
          pending = 1;
      }
      if (!pending || !progress) break;
    }
  }
  return UK_STATUS_SUCCESS;
}

/* Decode a guest UNICODE_STRING to UTF-8. Returns length or -1. */
static int uk_nt_unicode_to_utf8(const uk_nt_unicode_string *us,
                                 char *out, size_t cap) {
  if (!us || (us->length & 1) || (us->length && !us->buffer)) return -1;
  size_t n = us->length / 2, o = 0;
  for (size_t i = 0; i < n; i++) {
    uint32_t cp = us->buffer[i];
    if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < n &&
        us->buffer[i + 1] >= 0xDC00 && us->buffer[i + 1] <= 0xDFFF) {
      cp = 0x10000 + ((cp - 0xD800) << 10) + (us->buffer[i + 1] - 0xDC00);
      i++;
    }
    char tmp[4]; int tl;
    if (cp < 0x80) { tmp[0] = (char)cp; tl = 1; }
    else if (cp < 0x800) {
      tmp[0] = (char)(0xC0 | (cp >> 6)); tmp[1] = (char)(0x80 | (cp & 63));
      tl = 2;
    } else if (cp < 0x10000) {
      tmp[0] = (char)(0xE0 | (cp >> 12));
      tmp[1] = (char)(0x80 | ((cp >> 6) & 63));
      tmp[2] = (char)(0x80 | (cp & 63)); tl = 3;
    } else {
      tmp[0] = (char)(0xF0 | (cp >> 18));
      tmp[1] = (char)(0x80 | ((cp >> 12) & 63));
      tmp[2] = (char)(0x80 | ((cp >> 6) & 63));
      tmp[3] = (char)(0x80 | (cp & 63)); tl = 4;
    }
    if (o + (size_t)tl >= cap) return -1;
    memcpy(out + o, tmp, tl); o += tl;
  }
  out[o] = 0;
  return (int)o;
}

/*
 * Normalize an NT path to store form: strip \??\ and \DosDevices\
 * prefixes and a drive letter, backslash -> '/', collapse '.' and
 * '..' (escape above root is OBJECT_NAME_INVALID, loudly).
 * Root itself normalizes to "".
 */
static uk_ntstatus uk_nt_normalize_path(const char *in, char *out,
                                        size_t cap) {
  const char *s = in;
  if (!s) return UK_STATUS_INVALID_PARAMETER;
  if (!strncmp(s, "\\??\\", 4)) s += 4;
  else if (!strncmp(s, "\\DosDevices\\", 12)) s += 12;
  else if (!strncmp(s, "\\GLOBAL??\\", 10)) s += 10;
  if (s[0] && s[1] == ':') s += 2;               /* drive letter */
  /* split into components */
  char parts[32][64]; int np = 0;
  const char *p = s;
  while (*p) {
    while (*p == '\\' || *p == '/') p++;
    if (!*p) break;
    const char *e = p;
    while (*e && *e != '\\' && *e != '/') e++;
    size_t len = (size_t)(e - p);
    if (len == 1 && p[0] == '.') { p = e; continue; }
    if (len == 2 && p[0] == '.' && p[1] == '.') {
      if (np == 0) return UK_STATUS_OBJECT_NAME_INVALID;
      np--; p = e; continue;
    }
    if (np >= 32 || len >= 64) return UK_STATUS_OBJECT_NAME_INVALID;
    memcpy(parts[np], p, len); parts[np][len] = 0; np++;
    p = e;
  }
  size_t o = 0;
  for (int i = 0; i < np; i++) {
    size_t len = strlen(parts[i]);
    if (o + len + 2 > cap) return UK_STATUS_OBJECT_NAME_INVALID;
    if (i) out[o++] = '/';
    memcpy(out + o, parts[i], len); o += len;
  }
  out[o] = 0;
  return UK_STATUS_SUCCESS;
}

static int uk_nt_find_file(uk_nt_process *p, const char *name) {
  for (int i = 0; i < UK_NT_MAX_FILES; i++)
    if (p->files[i].used && uk_nt_name_eq(p->files[i].name, name))
      return i;
  return -1;
}
static int uk_nt_parent_exists(uk_nt_process *p, const char *name) {
  const char *slash = strrchr(name, '/');
  if (!slash) return 1; /* root */
  char parent[UK_NT_PATH_MAX];
  size_t len = (size_t)(slash - name);
  if (len >= sizeof parent) return 0;
  memcpy(parent, name, len); parent[len] = 0;
  int i = uk_nt_find_file(p, parent);
  return i >= 0 && p->files[i].is_dir;
}

static uk_nt_handle uk_nt_alloc_handle(uk_nt_process *p, int type,
                                       int obj_idx, uint32_t granted) {
  for (int i = 0; i < UK_NT_MAX_HANDLES; i++) {
    if (!p->handles[i].used) {
      p->handles[i].used = 1; p->handles[i].type = type;
      p->handles[i].obj_idx = obj_idx; p->handles[i].granted = granted;
      p->handles[i].owner = NULL; /* phase5 */
      return (uk_nt_handle)(i + 1) * 4; /* NT handles are multiples of 4 */
    }
  }
  return 0;
}
/* phase5: handle in p referencing an object owned by root */
static uk_nt_handle uk_nt_alloc_handle_owner(uk_nt_process *p,
    uk_nt_process *root, int type, int obj_idx, uint32_t granted) {
  uk_nt_handle h = uk_nt_alloc_handle(p, type, obj_idx, granted);
  if (h && root != p) p->handles[h / 4 - 1].owner = root;
  return h;
}
static uk_nt_handle_entry *uk_nt_lookup(uk_nt_process *p, uk_nt_handle h) {
  if (!h || (h & 3) || h / 4 > UK_NT_MAX_HANDLES) return NULL;
  uk_nt_handle_entry *e = &p->handles[h / 4 - 1];
  return e->used ? e : NULL;
}
static uk_nt_open_file *uk_nt_lookup_file(uk_nt_process *p, uk_nt_handle h) {
  uk_nt_handle_entry *e = uk_nt_lookup(p, h);
  if (!e || e->type != UK_NT_OBJ_FILE) return NULL;
  return &p->opens[e->obj_idx];
}

static uint32_t uk_nt_access_categories(uint32_t access) {
  uint32_t c = 0;
  if (access & (UK_FILE_READ_DATA | UK_GENERIC_READ | UK_GENERIC_ALL))
    c |= UK_FILE_SHARE_READ;
  if (access & (UK_FILE_WRITE_DATA | UK_FILE_APPEND_DATA |
                UK_GENERIC_WRITE | UK_GENERIC_ALL))
    c |= UK_FILE_SHARE_WRITE;
  if (access & (UK_DELETE | UK_GENERIC_ALL)) c |= UK_FILE_SHARE_DELETE;
  return c;
}

static uk_ntstatus uk_nt_resolve_name(uk_nt_process *p,
                                      const uk_nt_object_attributes *oa,
                                      char *out, size_t cap) {
  if (!oa || !oa->object_name) return UK_STATUS_INVALID_PARAMETER;
  char raw[UK_NT_PATH_MAX];
  if (uk_nt_unicode_to_utf8(oa->object_name, raw, sizeof raw) < 0)
    return UK_STATUS_OBJECT_NAME_INVALID;
  if (oa->root_directory) {
    uk_nt_open_file *root = uk_nt_lookup_file(p, oa->root_directory);
    if (!root) return UK_STATUS_INVALID_HANDLE;
    uk_nt_file_entry *rf = &p->files[root->file_idx];
    if (!rf->is_dir) return UK_STATUS_NOT_A_DIRECTORY;
    char rel[UK_NT_PATH_MAX];
    uk_ntstatus st = uk_nt_normalize_path(raw, rel, sizeof rel);
    if (!UK_NT_SUCCESS(st)) return st;
    size_t nl = strlen(rf->name), rl = strlen(rel);
    size_t need = nl + rl + (nl && rl ? 1 : 0) + 1;
    if (need > cap) return UK_STATUS_OBJECT_NAME_INVALID;
    memcpy(out, rf->name, nl);
    size_t o = nl;
    if (nl && rl) out[o++] = '/';
    memcpy(out + o, rel, rl + 1);
    return UK_STATUS_SUCCESS;
  }
  return uk_nt_normalize_path(raw, out, cap);
}

static void uk_nt_maybe_delete(uk_nt_process *p, int idx) {
  uk_nt_file_entry *f = &p->files[idx];
  if (f->used && f->open_count == 0 &&
      (f->delete_pending || f->delete_on_close_any) && idx != 0) {
    uk_nt_rootfs_remove_entry(p, f->name, f->is_dir); /* phase4 */
    free(f->data); memset(f, 0, sizeof *f);
  }
}

static uk_ntstatus uk_nt_create_file(
    uk_nt_process *p, uk_nt_handle *out_handle, uint32_t desired_access,
    const uk_nt_object_attributes *oa, uk_nt_io_status_block *iosb,
    uint32_t file_attributes, uint32_t share_access,
    uint32_t disposition, uint32_t create_options) {
  (void)file_attributes;
  if (!out_handle) return UK_STATUS_INVALID_PARAMETER;
  *out_handle = 0;
  if (iosb) { iosb->status = UK_STATUS_SUCCESS; iosb->information = 0; }
  if (p->terminated) return UK_STATUS_PROCESS_IS_TERMINATING;
  if (disposition > UK_FILE_OVERWRITE_IF)
    return UK_STATUS_INVALID_PARAMETER;
  char name[UK_NT_PATH_MAX];
  uk_ntstatus st = uk_nt_resolve_name(p, oa, name, sizeof name);
  if (!UK_NT_SUCCESS(st)) return st;
  st = uk_nt_rootfs_preflight(p, name); /* phase4 symlink escape */
  if (!UK_NT_SUCCESS(st)) return st;
  int want_dir = (create_options & UK_FILE_DIRECTORY_FILE) != 0;
  int idx = uk_nt_find_file(p, name);
  int exists = idx >= 0;
  uintptr_t info = UK_FILE_OPENED;

  if (!exists) {
    if (disposition == UK_FILE_OPEN || disposition == UK_FILE_OVERWRITE) {
      if (iosb) iosb->information = UK_FILE_DOES_NOT_EXIST;
      return UK_STATUS_OBJECT_NAME_NOT_FOUND;
    }
    if (!uk_nt_parent_exists(p, name))
      return UK_STATUS_OBJECT_PATH_NOT_FOUND;
    for (int i = 0; i < UK_NT_MAX_FILES; i++)
      if (!p->files[i].used) { idx = i; break; }
    if (idx < 0) return UK_STATUS_NO_MEMORY;
    uk_nt_file_entry *f = &p->files[idx];
    memset(f, 0, sizeof *f);
    f->used = 1; f->is_dir = want_dir;
    snprintf(f->name, sizeof f->name, "%s", name);
    f->created = f->written = uk_nt_now();
    info = UK_FILE_CREATED;
  } else {
    uk_nt_file_entry *f = &p->files[idx];
    if (f->delete_pending) return UK_STATUS_DELETE_PENDING;
    if (disposition == UK_FILE_CREATE) {
      if (iosb) iosb->information = UK_FILE_EXISTS;
      return UK_STATUS_OBJECT_NAME_COLLISION;
    }
    if (want_dir && !f->is_dir) return UK_STATUS_NOT_A_DIRECTORY;
    if ((create_options & UK_FILE_NON_DIRECTORY_FILE) && f->is_dir)
      return UK_STATUS_FILE_IS_A_DIRECTORY;
    if (disposition == UK_FILE_SUPERSEDE ||
        disposition == UK_FILE_OVERWRITE ||
        disposition == UK_FILE_OVERWRITE_IF) {
      if (f->is_dir) return UK_STATUS_FILE_IS_A_DIRECTORY;
      if (!(uk_nt_access_categories(desired_access) &
            UK_FILE_SHARE_WRITE)) {
        p->stat_denied++;
        return UK_STATUS_ACCESS_DENIED;
      }
      f->size = 0; f->written = uk_nt_now();
      info = disposition == UK_FILE_SUPERSEDE ? UK_FILE_SUPERSEDED
                                              : UK_FILE_OVERWRITTEN;
    }
  }

  /* share-mode enforcement against every existing open */
  uk_nt_file_entry *f = &p->files[idx];
  uint32_t cats = uk_nt_access_categories(desired_access);
  for (int i = 0; i < UK_NT_MAX_HANDLES; i++) {
    uk_nt_open_file *o = &p->opens[i];
    if (!o->used || o->file_idx != idx) continue;
    if ((cats & ~o->share) ||
        (uk_nt_access_categories(o->access) & ~share_access)) {
      p->stat_denied++;
      if (!exists) uk_nt_maybe_delete(p, idx);
      return UK_STATUS_SHARING_VIOLATION;
    }
  }
  /* phase4: write-through (new/truncated/existing mirror) */
  st = uk_nt_rootfs_sync_entry(p, idx);
  if (!UK_NT_SUCCESS(st)) return st;
  int oi = -1;
  for (int i = 0; i < UK_NT_MAX_HANDLES; i++)
    if (!p->opens[i].used) { oi = i; break; }
  if (oi < 0) return UK_STATUS_NO_MEMORY;
  uk_nt_open_file *o = &p->opens[oi];
  memset(o, 0, sizeof *o);
  o->used = 1; o->file_idx = idx; o->access = desired_access;
  o->share = share_access;
  o->delete_on_close = (create_options & UK_FILE_DELETE_ON_CLOSE) != 0;
  o->append_only = (desired_access & UK_FILE_APPEND_DATA) &&
                   !(desired_access & UK_FILE_WRITE_DATA);
  if (o->delete_on_close) f->delete_on_close_any = 1;
  f->open_count++;
  uk_nt_handle h = uk_nt_alloc_handle(p, UK_NT_OBJ_FILE, oi,
                                      desired_access);
  if (!h) {
    o->used = 0; f->open_count--;
    return UK_STATUS_NO_MEMORY;
  }
  *out_handle = h;
  if (iosb) { iosb->status = UK_STATUS_SUCCESS; iosb->information = info; }
  p->stat_create++;
  return UK_STATUS_SUCCESS;
}

static uk_ntstatus uk_nt_close(uk_nt_process *p, uk_nt_handle h) {
  if (h == UK_NT_CURRENT_PROCESS || h == UK_NT_CURRENT_THREAD)
    return UK_STATUS_INVALID_HANDLE; /* pseudo-handles are not closable */
  uk_nt_handle_entry *e = uk_nt_lookup(p, h);
  if (!e) return UK_STATUS_INVALID_HANDLE;
  if (e->type == UK_NT_OBJ_FILE) {
    uk_nt_open_file *o = &p->opens[e->obj_idx];
    int idx = o->file_idx;
    o->used = 0;
    if (p->files[idx].open_count > 0) p->files[idx].open_count--;
    uk_nt_maybe_delete(p, idx);
  } else if (e->type == UK_NT_OBJ_EVENT) {
    uk_nt_event_obj *ev =
        &uk_nt_handle_owner(p, e)->events[e->obj_idx]; /* phase5 */
    if (--ev->refcount <= 0) ev->used = 0;
  } else if (e->type == UK_NT_OBJ_MUTANT) { /* phase4 */
    uk_nt_mutant_obj *m =
        &uk_nt_handle_owner(p, e)->mutants[e->obj_idx];
    if (--m->refcount <= 0) m->used = 0;
  } else if (e->type == UK_NT_OBJ_SEMAPHORE) { /* phase4 */
    uk_nt_semaphore_obj *sem =
        &uk_nt_handle_owner(p, e)->semaphores[e->obj_idx];
    if (--sem->refcount <= 0) sem->used = 0;
  } else if (e->type == UK_NT_OBJ_SECTION) {
    uk_nt_section_obj *s = &p->sections[e->obj_idx];
    if (--s->refcount <= 0) {
      free(s->backing); memset(s, 0, sizeof *s);
    }
  } else if (e->type == UK_NT_OBJ_THREAD) {
    uk_nt_thread_obj *t = &p->threads[e->obj_idx];
    if (--t->refcount <= 0) {
      pthread_mutex_lock(&t->lock);
      int finished = t->finished, joined = t->joined;
      pthread_mutex_unlock(&t->lock);
      if (finished && !joined) pthread_join(t->tid, NULL);
      if (finished) {
        pthread_mutex_destroy(&t->lock);
        pthread_cond_destroy(&t->gate);
        memset(t, 0, sizeof *t);
      } else {
        /* running thread outlives its last handle: detach and keep
         * the slot (its wrapper still touches lock/finished) */
        pthread_detach(t->tid);
      }
    }
  }
  e->used = 0; e->type = UK_NT_OBJ_NONE; e->owner = NULL;
  p->stat_close++;
  return UK_STATUS_SUCCESS;
}

static uk_ntstatus uk_nt_read_file(uk_nt_process *p, uk_nt_handle h,
                                   uk_nt_io_status_block *iosb,
                                   void *buffer, uint32_t length,
                                   const int64_t *byte_offset) {
  if (iosb) { iosb->status = UK_STATUS_SUCCESS; iosb->information = 0; }
  if (p->terminated) return UK_STATUS_PROCESS_IS_TERMINATING;
  uk_nt_open_file *o = uk_nt_lookup_file(p, h);
  if (!o) return UK_STATUS_INVALID_HANDLE;
  uk_nt_file_entry *f = &p->files[o->file_idx];
  if (f->is_dir) return UK_STATUS_FILE_IS_A_DIRECTORY;
  if (!(uk_nt_access_categories(o->access) & UK_FILE_SHARE_READ)) {
    p->stat_denied++;
    return UK_STATUS_ACCESS_DENIED;
  }
  if (length && !buffer) return UK_STATUS_INVALID_PARAMETER;
  int64_t off = (!byte_offset ||
                 *byte_offset == UK_NT_USE_FILE_POINTER_POSITION)
                    ? o->position : *byte_offset;
  if (off < 0) return UK_STATUS_INVALID_PARAMETER;
  if (off >= (int64_t)f->size) {
    if (iosb) iosb->status = UK_STATUS_END_OF_FILE;
    return UK_STATUS_END_OF_FILE;
  }
  uint64_t avail = f->size - (uint64_t)off;
  uint32_t n = length < avail ? length : (uint32_t)avail;
  if (n) memcpy(buffer, f->data + off, n);
  o->position = off + n;
  if (iosb) iosb->information = n;
  p->stat_read++;
  return UK_STATUS_SUCCESS;
}

static uk_ntstatus uk_nt_write_file(uk_nt_process *p, uk_nt_handle h,
                                    uk_nt_io_status_block *iosb,
                                    const void *buffer, uint32_t length,
                                    const int64_t *byte_offset) {
  if (iosb) { iosb->status = UK_STATUS_SUCCESS; iosb->information = 0; }
  if (p->terminated) return UK_STATUS_PROCESS_IS_TERMINATING;
  uk_nt_open_file *o = uk_nt_lookup_file(p, h);
  if (!o) return UK_STATUS_INVALID_HANDLE;
  uk_nt_file_entry *f = &p->files[o->file_idx];
  if (f->is_dir) return UK_STATUS_FILE_IS_A_DIRECTORY;
  if (!(uk_nt_access_categories(o->access) & UK_FILE_SHARE_WRITE)) {
    p->stat_denied++;
    return UK_STATUS_ACCESS_DENIED;
  }
  if (length && !buffer) return UK_STATUS_INVALID_PARAMETER;
  uk_ntstatus pst = uk_nt_rootfs_preflight(p, f->name); /* phase4 */
  if (!UK_NT_SUCCESS(pst)) return pst;
  int64_t off;
  if (o->append_only || (byte_offset &&
      *byte_offset == UK_NT_USE_FILE_POINTER_POSITION))
    off = (int64_t)f->size; /* write -1 == FILE_WRITE_TO_END_OF_FILE */
  else if (!byte_offset)
    off = o->position;
  else
    off = *byte_offset;
  if (off < 0) return UK_STATUS_INVALID_PARAMETER;
  uint64_t end = (uint64_t)off + length;
  if (end > UK_NT_FILE_MAX) return UK_STATUS_NO_MEMORY;
  if (end > f->capacity) {
    uint64_t cap = f->capacity ? f->capacity : 4096;
    while (cap < end) cap *= 2;
    uint8_t *nd = realloc(f->data, cap);
    if (!nd) return UK_STATUS_NO_MEMORY;
    f->data = nd; f->capacity = cap;
  }
  if ((uint64_t)off > f->size)
    memset(f->data + f->size, 0, (uint64_t)off - f->size); /* gap zeros */
  if (length) memcpy(f->data + off, buffer, length);
  if (end > f->size) f->size = end;
  f->written = uk_nt_now();
  o->position = (int64_t)end;
  uk_ntstatus sst = uk_nt_rootfs_sync_entry(p, o->file_idx);
  if (!UK_NT_SUCCESS(sst)) return sst; /* phase4 write-through */
  if (iosb) iosb->information = length;
  p->stat_write++;
  return UK_STATUS_SUCCESS;
}

static uk_ntstatus uk_nt_query_information_file(
    uk_nt_process *p, uk_nt_handle h, uk_nt_io_status_block *iosb,
    void *info, uint32_t length, uint32_t info_class) {
  uk_nt_open_file *o = uk_nt_lookup_file(p, h);
  if (!o) return UK_STATUS_INVALID_HANDLE;
  uk_nt_file_entry *f = &p->files[o->file_idx];
  uint32_t need;
  switch (info_class) {
    case UK_FILE_BASIC_INFORMATION: {
      need = sizeof(uk_nt_file_basic_info);
      if (length < need) return UK_STATUS_BUFFER_OVERFLOW;
      uk_nt_file_basic_info *b = info;
      b->creation_time = f->created; b->last_access_time = f->written;
      b->last_write_time = f->written; b->change_time = f->written;
      b->file_attributes = f->is_dir ? UK_FILE_ATTRIBUTE_DIRECTORY
                                     : UK_FILE_ATTRIBUTE_NORMAL;
      break;
    }
    case UK_FILE_STANDARD_INFORMATION: {
      need = sizeof(uk_nt_file_standard_info);
      if (length < need) return UK_STATUS_BUFFER_OVERFLOW;
      uk_nt_file_standard_info *s = info;
      s->allocation_size = (int64_t)((f->size + 4095) & ~4095ull);
      s->end_of_file = (int64_t)f->size;
      s->number_of_links = 1;
      s->delete_pending = f->delete_pending ? 1 : 0;
      s->directory = f->is_dir ? 1 : 0;
      break;
    }
    case UK_FILE_POSITION_INFORMATION: {
      need = sizeof(uk_nt_file_position_info);
      if (length < need) return UK_STATUS_BUFFER_OVERFLOW;
      ((uk_nt_file_position_info *)info)->current_byte_offset =
          o->position;
      break;
    }
    default:
      return UK_STATUS_NOT_IMPLEMENTED;
  }
  if (iosb) { iosb->status = UK_STATUS_SUCCESS; iosb->information = need; }
  return UK_STATUS_SUCCESS;
}

static uk_ntstatus uk_nt_set_information_file(
    uk_nt_process *p, uk_nt_handle h, uk_nt_io_status_block *iosb,
    const void *info, uint32_t length, uint32_t info_class) {
  uk_nt_open_file *o = uk_nt_lookup_file(p, h);
  if (!o) return UK_STATUS_INVALID_HANDLE;
  uk_nt_file_entry *f = &p->files[o->file_idx];
  switch (info_class) {
    case UK_FILE_POSITION_INFORMATION: {
      if (length < sizeof(uk_nt_file_position_info))
        return UK_STATUS_INVALID_PARAMETER;
      int64_t pos = ((const uk_nt_file_position_info *)info)
                        ->current_byte_offset;
      if (pos < 0) return UK_STATUS_INVALID_PARAMETER;
      o->position = pos;
      break;
    }
    case UK_FILE_END_OF_FILE_INFORMATION: {
      if (length < 8) return UK_STATUS_INVALID_PARAMETER;
      if (f->is_dir) return UK_STATUS_FILE_IS_A_DIRECTORY;
      if (!(uk_nt_access_categories(o->access) & UK_FILE_SHARE_WRITE))
        return UK_STATUS_ACCESS_DENIED;
      int64_t eof = *(const int64_t *)info;
      if (eof < 0 || (uint64_t)eof > UK_NT_FILE_MAX)
        return UK_STATUS_INVALID_PARAMETER;
      if ((uint64_t)eof > f->capacity) {
        uint8_t *nd = realloc(f->data, (uint64_t)eof);
        if (!nd) return UK_STATUS_NO_MEMORY;
        f->data = nd; f->capacity = (uint64_t)eof;
      }
      if ((uint64_t)eof > f->size)
        memset(f->data + f->size, 0, (uint64_t)eof - f->size);
      f->size = (uint64_t)eof; f->written = uk_nt_now();
      uk_ntstatus sst = uk_nt_rootfs_sync_entry(p, o->file_idx);
      if (!UK_NT_SUCCESS(sst)) return sst; /* phase4 */
      break;
    }
    case UK_FILE_DISPOSITION_INFORMATION: {
      if (length < 1) return UK_STATUS_INVALID_PARAMETER;
      if (!(o->access & (UK_DELETE | UK_GENERIC_ALL))) {
        p->stat_denied++;
        return UK_STATUS_ACCESS_DENIED;
      }
      int del = *(const uint8_t *)info != 0;
      if (del && f->is_dir) {
        /* directory must be empty */
        size_t nl = strlen(f->name);
        for (int i = 0; i < UK_NT_MAX_FILES; i++) {
          if (!p->files[i].used || i == o->file_idx) continue;
          if (nl == 0 || (strncmp(p->files[i].name, f->name, nl) == 0 &&
                          p->files[i].name[nl] == '/'))
            return UK_STATUS_DIRECTORY_NOT_EMPTY;
        }
      }
      f->delete_pending = del;
      break;
    }
    default:
      return UK_STATUS_NOT_IMPLEMENTED;
  }
  if (iosb) { iosb->status = UK_STATUS_SUCCESS; iosb->information = 0; }
  return UK_STATUS_SUCCESS;
}

/* NtDeleteFile: open with DELETE then disposition, in one call. */
static uk_ntstatus uk_nt_delete_file(uk_nt_process *p,
                                     const uk_nt_object_attributes *oa) {
  uk_nt_handle h; uk_nt_io_status_block iosb;
  uk_ntstatus st = uk_nt_create_file(
      p, &h, UK_DELETE | UK_SYNCHRONIZE, oa, &iosb, 0,
      UK_FILE_SHARE_ALL, UK_FILE_OPEN, UK_FILE_DELETE_ON_CLOSE);
  if (!UK_NT_SUCCESS(st)) return st;
  return uk_nt_close(p, h);
}

/* ---- virtual memory ---- */
static int uk_nt_protect_valid(uint32_t pr) {
  uint32_t base = pr & ~UK_PAGE_GUARD;
  switch (base) {
    case UK_PAGE_NOACCESS: case UK_PAGE_READONLY:
    case UK_PAGE_READWRITE: case UK_PAGE_WRITECOPY:
    case UK_PAGE_EXECUTE: case UK_PAGE_EXECUTE_READ:
    case UK_PAGE_EXECUTE_READWRITE:
      return 1;
    default: return 0;
  }
}
static int uk_nt_protect_readable(uint32_t pr) {
  return pr & (UK_PAGE_READONLY | UK_PAGE_READWRITE | UK_PAGE_WRITECOPY |
               UK_PAGE_EXECUTE_READ | UK_PAGE_EXECUTE_READWRITE);
}
static int uk_nt_protect_writable(uint32_t pr) {
  return pr & (UK_PAGE_READWRITE | UK_PAGE_WRITECOPY |
               UK_PAGE_EXECUTE_READWRITE);
}
static uk_nt_region *uk_nt_find_region(uk_nt_process *p, uint64_t addr) {
  for (int i = 0; i < UK_NT_MAX_REGIONS; i++) {
    uk_nt_region *r = &p->regions[i];
    if (r->used && addr >= r->base && addr < r->base + r->size)
      return r;
  }
  return NULL;
}
static int uk_nt_range_free(uk_nt_process *p, uint64_t base, uint64_t size) {
  for (int i = 0; i < UK_NT_MAX_REGIONS; i++) {
    uk_nt_region *r = &p->regions[i];
    if (r->used && base < r->base + r->size && r->base < base + size)
      return 0;
  }
  return 1;
}

/* phase2: resolve a committed region's backing pointer.  Section
 * views resolve through the section (file-backed through the file
 * entry) on every access, so views truly alias and a file realloc
 * cannot dangle a view. */
static uint8_t *uk_nt_region_backing(uk_nt_process *p, uk_nt_region *r) {
  if (r->section_idx < 0) return r->backing;
  uk_nt_section_obj *s = &p->sections[r->section_idx];
  if (s->file_idx >= 0) {
    uint8_t *d = p->files[s->file_idx].data;
    return d ? d + r->section_offset : NULL;
  }
  return s->backing ? s->backing + r->section_offset : NULL;
}
static void uk_nt_region_release_ref(uk_nt_process *p, uk_nt_region *r) {
  if (r->section_idx >= 0) {
    uk_nt_section_obj *s = &p->sections[r->section_idx];
    if (--s->refcount <= 0) { free(s->backing); memset(s, 0, sizeof *s); }
  }
  free(r->backing);
  memset(r, 0, sizeof *r);
}
/* Split region r at page-aligned `at` (strictly inside).  The tail
 * becomes a new region with its own backing copy (private) or an
 * adjusted section offset (view, extra section reference).  Returns
 * tail index or -1 (no slot / OOM; r unchanged). */
static int uk_nt_split_region(uk_nt_process *p, uk_nt_region *r,
                              uint64_t at) {
  if (at <= r->base || at >= r->base + r->size) return -1;
  int ti = -1;
  for (int i = 0; i < UK_NT_MAX_REGIONS; i++)
    if (!p->regions[i].used) { ti = i; break; }
  if (ti < 0) return -1;
  uk_nt_region *t = &p->regions[ti];
  uint64_t head = at - r->base, tail = r->size - head;
  *t = *r;
  t->base = at; t->size = tail; t->backing = NULL;
  if (r->section_idx >= 0) {
    t->section_offset = r->section_offset + head;
    p->sections[r->section_idx].refcount++;
  } else if (r->committed && r->backing) {
    t->backing = malloc(tail);
    if (!t->backing) { memset(t, 0, sizeof *t); return -1; }
    memcpy(t->backing, r->backing + head, tail);
    uint8_t *nb = realloc(r->backing, head);
    if (nb) r->backing = nb; /* shrink failure keeps old block, ok */
  }
  r->size = head;
  return ti;
}

static uk_ntstatus uk_nt_allocate_virtual_memory(
    uk_nt_process *p, uk_nt_handle process, uint64_t *base_address,
    uintptr_t zero_bits, uint64_t *region_size, uint32_t alloc_type,
    uint32_t protect) {
  (void)zero_bits;
  if (process != UK_NT_CURRENT_PROCESS) return UK_STATUS_INVALID_HANDLE;
  if (p->terminated) return UK_STATUS_PROCESS_IS_TERMINATING;
  if (!base_address || !region_size || !*region_size)
    return UK_STATUS_INVALID_PARAMETER;
  if (!uk_nt_protect_valid(protect))
    return UK_STATUS_INVALID_PAGE_PROTECTION;
  if (!(alloc_type & (UK_MEM_COMMIT | UK_MEM_RESERVE)))
    return UK_STATUS_INVALID_PARAMETER;
  uint64_t size = (*region_size + UK_NT_PAGE - 1) & ~(UK_NT_PAGE - 1);
  uint64_t base = *base_address & ~(UK_NT_PAGE - 1);

  if (base) {
    /* commit inside an existing reservation */
    uk_nt_region *r = uk_nt_find_region(p, base);
    if (r && (alloc_type & UK_MEM_COMMIT) &&
        !(alloc_type & UK_MEM_RESERVE) &&
        base + size <= r->base + r->size) {
      /* phase2: partial commit splits head/tail off first */
      if (base > r->base) {
        if (uk_nt_split_region(p, r, base) < 0)
          return UK_STATUS_NO_MEMORY;
        r = uk_nt_find_region(p, base);
      }
      if (base + size < r->base + r->size) {
        if (uk_nt_split_region(p, r, base + size) < 0)
          return UK_STATUS_NO_MEMORY;
        r = uk_nt_find_region(p, base);
      }
      if (!r->committed) {
        if (r->section_idx < 0) {
          r->backing = calloc(1, r->size);
          if (!r->backing) return UK_STATUS_NO_MEMORY;
        } /* section view: backing already exists, just commit */
        r->committed = 1;
      }
      r->protect = protect;
      *base_address = base; *region_size = size;
      p->stat_alloc++;
      return UK_STATUS_SUCCESS;
    }
    if (!uk_nt_range_free(p, base, size))
      return UK_STATUS_CONFLICTING_ADDRESSES;
    if (base < UK_NT_VA_BASE || base + size > UK_NT_VA_BASE + UK_NT_VA_SIZE)
      return UK_STATUS_CONFLICTING_ADDRESSES;
  } else {
    base = 0;
    for (uint64_t cand = UK_NT_VA_BASE;
         cand + size <= UK_NT_VA_BASE + UK_NT_VA_SIZE;
         cand += UK_NT_PAGE * 16) {
      if (uk_nt_range_free(p, cand, size)) { base = cand; break; }
    }
    if (!base) return UK_STATUS_NO_MEMORY;
  }
  int ri = -1;
  for (int i = 0; i < UK_NT_MAX_REGIONS; i++)
    if (!p->regions[i].used) { ri = i; break; }
  if (ri < 0) return UK_STATUS_NO_MEMORY;
  uk_nt_region *r = &p->regions[ri];
  memset(r, 0, sizeof *r);
  r->used = 1; r->base = base; r->size = size;
  r->protect = protect; r->alloc_protect = protect;
  r->section_idx = -1; r->alloc_base = base;
  if (alloc_type & UK_MEM_COMMIT) {
    r->backing = calloc(1, size); /* zero-filled, NT guarantee */
    if (!r->backing) { r->used = 0; return UK_STATUS_NO_MEMORY; }
    r->committed = 1;
  }
  *base_address = base; *region_size = size;
  p->stat_alloc++;
  return UK_STATUS_SUCCESS;
}

static uk_ntstatus uk_nt_free_virtual_memory(
    uk_nt_process *p, uk_nt_handle process, uint64_t *base_address,
    uint64_t *region_size, uint32_t free_type) {
  if (process != UK_NT_CURRENT_PROCESS) return UK_STATUS_INVALID_HANDLE;
  if (!base_address || !region_size) return UK_STATUS_INVALID_PARAMETER;
  uk_nt_region *r = uk_nt_find_region(p, *base_address);
  if (!r) return UK_STATUS_INVALID_PARAMETER;
  if (free_type & UK_MEM_RELEASE) {
    uint64_t ab = r->alloc_base ? r->alloc_base : r->base;
    if (*base_address != ab) return UK_STATUS_INVALID_PARAMETER;
    if (r->section_idx >= 0)
      return UK_STATUS_INVALID_PARAMETER; /* views unmap, not release */
    /* phase2: release every split piece of this allocation */
    uint64_t total = 0;
    for (int i = 0; i < UK_NT_MAX_REGIONS; i++) {
      uk_nt_region *q = &p->regions[i];
      if (q->used && q->section_idx < 0 &&
          (q->alloc_base ? q->alloc_base : q->base) == ab) {
        total += q->size;
        uk_nt_region_release_ref(p, q);
      }
    }
    *region_size = total;
    p->stat_free++;
    return UK_STATUS_SUCCESS;
  }
  if (free_type & UK_MEM_DECOMMIT) {
    uint64_t base = *base_address & ~(UK_NT_PAGE - 1);
    uint64_t size = *region_size
        ? ((*region_size + UK_NT_PAGE - 1) & ~(UK_NT_PAGE - 1))
        : (r->base + r->size - base);
    if (base < r->base || base + size > r->base + r->size)
      return UK_STATUS_INVALID_PARAMETER;
    /* phase2: split head/tail, decommit exactly the middle;
     * neighbours keep contents and protection */
    if (base > r->base) {
      if (uk_nt_split_region(p, r, base) < 0)
        return UK_STATUS_NO_MEMORY;
      r = uk_nt_find_region(p, base);
    }
    if (base + size < r->base + r->size) {
      if (uk_nt_split_region(p, r, base + size) < 0)
        return UK_STATUS_NO_MEMORY;
      r = uk_nt_find_region(p, base);
    }
    if (r->section_idx < 0) { free(r->backing); r->backing = NULL; }
    r->committed = 0;
    r->protect = UK_PAGE_NOACCESS;
    *base_address = base;
    *region_size = size;
    p->stat_free++;
    return UK_STATUS_SUCCESS;
  }
  return UK_STATUS_INVALID_PARAMETER;
}

static uk_ntstatus uk_nt_protect_virtual_memory(
    uk_nt_process *p, uk_nt_handle process, uint64_t *base_address,
    uint64_t *region_size, uint32_t new_protect, uint32_t *old_protect) {
  if (process != UK_NT_CURRENT_PROCESS) return UK_STATUS_INVALID_HANDLE;
  if (!base_address || !region_size || !*region_size)
    return UK_STATUS_INVALID_PARAMETER;
  if (!uk_nt_protect_valid(new_protect))
    return UK_STATUS_INVALID_PAGE_PROTECTION;
  /* phase3: page-round the range, pre-validate every page is in a
   * committed region (no partial change on failure), then split
   * region boundaries so head/middle/tail protect independently;
   * the range may span several adjacent committed regions. */
  uint64_t base = *base_address & ~(UK_NT_PAGE - 1);
  uint64_t end = (*base_address + *region_size + UK_NT_PAGE - 1) &
                 ~(UK_NT_PAGE - 1);
  for (uint64_t a = base; a < end; ) {
    uk_nt_region *r = uk_nt_find_region(p, a);
    if (!r || !r->committed) return UK_STATUS_INVALID_PARAMETER;
    a = r->base + r->size;
  }
  uk_nt_region *first = uk_nt_find_region(p, base);
  if (old_protect) *old_protect = first->protect;
  for (uint64_t a = base; a < end; ) {
    uk_nt_region *r = uk_nt_find_region(p, a);
    if (a > r->base) {
      if (uk_nt_split_region(p, r, a) < 0) return UK_STATUS_NO_MEMORY;
      r = uk_nt_find_region(p, a);
    }
    uint64_t rend = r->base + r->size;
    if (end < rend) {
      if (uk_nt_split_region(p, r, end) < 0) return UK_STATUS_NO_MEMORY;
      r = uk_nt_find_region(p, a);
      rend = r->base + r->size;
    }
    r->protect = new_protect;
    a = rend;
  }
  *base_address = base;
  *region_size = end - base;
  p->selinux_findings++; /* allow-only: recorded, still granted */
  return UK_STATUS_SUCCESS;
}

static uk_ntstatus uk_nt_query_virtual_memory(
    uk_nt_process *p, uk_nt_handle process, uint64_t base_address,
    uint32_t info_class, void *info, uint64_t length,
    uint64_t *return_length) {
  if (process != UK_NT_CURRENT_PROCESS) return UK_STATUS_INVALID_HANDLE;
  if (info_class != UK_MEMORY_BASIC_INFORMATION)
    return UK_STATUS_NOT_IMPLEMENTED;
  if (length < sizeof(uk_nt_memory_basic_info))
    return UK_STATUS_BUFFER_OVERFLOW;
  uk_nt_memory_basic_info *m = info;
  uk_nt_region *r = uk_nt_find_region(p, base_address);
  memset(m, 0, sizeof *m);
  if (!r) {
    m->base_address = base_address & ~(UK_NT_PAGE - 1);
    m->region_size = UK_NT_PAGE;
    m->state = UK_MEM_FREE;
  } else {
    m->base_address = r->base;
    m->allocation_base = r->alloc_base ? r->alloc_base : r->base;
    m->allocation_protect = r->alloc_protect;
    m->region_size = r->size;
    m->state = r->committed ? UK_MEM_COMMIT : UK_MEM_RESERVE;
    m->protect = r->protect;
    m->type = r->section_idx >= 0 ? UK_MEM_MAPPED : UK_MEM_PRIVATE;
  }
  if (return_length) *return_length = sizeof *m;
  return UK_STATUS_SUCCESS;
}

/* guest memory access with protection enforcement; phase3: a
 * transfer may span adjacent split regions, every covered piece
 * is protection-checked before any byte moves (all-or-nothing) */
static uk_ntstatus uk_nt_guest_check(uk_nt_process *p, uint64_t addr,
                                     uint64_t len, int write) {
  if (!len) return UK_STATUS_SUCCESS;
  if (addr + len < addr) return UK_STATUS_ACCESS_DENIED;
  for (uint64_t a = addr; a < addr + len; ) {
    uk_nt_region *r = uk_nt_find_region(p, a);
    if (!r || !r->committed) return UK_STATUS_ACCESS_DENIED;
    if (write ? !uk_nt_protect_writable(r->protect)
              : !uk_nt_protect_readable(r->protect)) {
      p->stat_denied++;
      return UK_STATUS_ACCESS_DENIED;
    }
    if (!uk_nt_region_backing(p, r)) return UK_STATUS_ACCESS_DENIED;
    a = r->base + r->size;
  }
  return UK_STATUS_SUCCESS;
}
static uk_ntstatus uk_nt_guest_write(uk_nt_process *p, uint64_t addr,
                                     const void *src, uint64_t len) {
  uk_ntstatus st = uk_nt_guest_check(p, addr, len, 1);
  if (!UK_NT_SUCCESS(st)) return st;
  const uint8_t *in = src;
  for (uint64_t a = addr; a < addr + len; ) {
    uk_nt_region *r = uk_nt_find_region(p, a);
    uint64_t rend = r->base + r->size;
    uint64_t chunk = (addr + len < rend ? addr + len : rend) - a;
    uint8_t *bk = uk_nt_region_backing(p, r);
    memcpy(bk + (a - r->base), in + (a - addr), chunk);
    if (r->section_idx >= 0) { /* file-backed view write extends EOF */
      uk_nt_section_obj *sec = &p->sections[r->section_idx];
      if (sec->file_idx >= 0) {
        uk_nt_file_entry *f = &p->files[sec->file_idx];
        uint64_t fend = r->section_offset + (a - r->base) + chunk;
        if (fend > f->size && fend <= f->capacity) {
          f->size = fend; f->written = uk_nt_now();
          uk_nt_rootfs_sync_entry(p, sec->file_idx); /* phase4 */
        }
      }
    }
    a += chunk;
  }
  return UK_STATUS_SUCCESS;
}
static uk_ntstatus uk_nt_guest_read(uk_nt_process *p, uint64_t addr,
                                    void *dst, uint64_t len) {
  uk_ntstatus st = uk_nt_guest_check(p, addr, len, 0);
  if (!UK_NT_SUCCESS(st)) return st;
  uint8_t *out = dst;
  for (uint64_t a = addr; a < addr + len; ) {
    uk_nt_region *r = uk_nt_find_region(p, a);
    uint64_t rend = r->base + r->size;
    uint64_t chunk = (addr + len < rend ? addr + len : rend) - a;
    uint8_t *bk = uk_nt_region_backing(p, r);
    memcpy(out + (a - addr), bk + (a - r->base), chunk);
    a += chunk;
  }
  return UK_STATUS_SUCCESS;
}

/* ---- phase2: sections and views ---- */
static uk_nt_section_obj *__attribute__((unused)) uk_nt_lookup_section(uk_nt_process *p,
                                               uk_nt_handle h) {
  uk_nt_handle_entry *e = uk_nt_lookup(p, h);
  if (!e || e->type != UK_NT_OBJ_SECTION) return NULL;
  return &p->sections[e->obj_idx];
}

/* phase3 named-object namespace (per-process) */
static int uk_nt_named_find(uk_nt_process *p, const char *name) {
  for (int i = 0; i < UK_NT_MAX_NAMED; i++)
    if (p->named[i].used && uk_nt_name_eq(p->named[i].name, name))
      return i;
  return -1;
}
static uk_ntstatus uk_nt_named_parse(const uk_nt_object_attributes *oa,
                                     char *out, size_t cap) {
  if (!oa || !oa->object_name) { out[0] = 0; return UK_STATUS_SUCCESS; }
  char raw[UK_NT_PATH_MAX];
  if (uk_nt_unicode_to_utf8(oa->object_name, raw, sizeof raw) < 0)
    return UK_STATUS_OBJECT_NAME_INVALID;
  return uk_nt_normalize_path(raw, out, cap);
}
static uk_ntstatus __attribute__((unused)) uk_nt_open_section(
    uk_nt_process *p, uk_nt_handle *out_handle, uint32_t desired_access,
    const uk_nt_object_attributes *oa) {
  if (!out_handle) return UK_STATUS_INVALID_PARAMETER;
  *out_handle = 0;
  char name[UK_NT_PATH_MAX];
  uk_ntstatus st = uk_nt_named_parse(oa, name, sizeof name);
  if (!UK_NT_SUCCESS(st)) return st;
  if (!name[0]) return UK_STATUS_OBJECT_NAME_NOT_FOUND;
  if (p->ns_owner) return UK_STATUS_NOT_IMPLEMENTED; /* phase5:
    named sections are not shared across processes yet, loud */
  int ni = uk_nt_named_find(p, name);
  if (ni < 0) return UK_STATUS_OBJECT_NAME_NOT_FOUND;
  if (p->named[ni].type != UK_NT_OBJ_SECTION)
    return UK_STATUS_OBJECT_TYPE_MISMATCH;
  int si = p->named[ni].obj_idx;
  p->sections[si].refcount++;
  uk_nt_handle h = uk_nt_alloc_handle(p, UK_NT_OBJ_SECTION, si,
                                      desired_access);
  if (!h) { p->sections[si].refcount--; return UK_STATUS_NO_MEMORY; }
  *out_handle = h;
  return UK_STATUS_SUCCESS;
}
static uk_ntstatus __attribute__((unused)) uk_nt_make_temporary_object(
    uk_nt_process *p, uk_nt_handle h) {
  uk_nt_handle_entry *e = uk_nt_lookup(p, h);
  if (!e) return UK_STATUS_INVALID_HANDLE;
  /* phase5: sync objects live in the namespace root table;
   * sections stay in the own table */
  uk_nt_process *root = e->type == UK_NT_OBJ_SECTION
      ? p : uk_nt_handle_owner(p, e);
  for (int i = 0; i < UK_NT_MAX_NAMED; i++) {
    if (root->named[i].used && root->named[i].type == e->type &&
        root->named[i].obj_idx == e->obj_idx) {
      int type = e->type, idx = e->obj_idx;
      memset(&root->named[i], 0, sizeof root->named[i]);
      if (type == UK_NT_OBJ_SECTION &&
          --p->sections[idx].refcount <= 0) {
        free(p->sections[idx].backing);
        memset(&p->sections[idx], 0, sizeof p->sections[idx]);
      } else if (type == UK_NT_OBJ_EVENT &&
                 --root->events[idx].refcount <= 0) {
        root->events[idx].used = 0;
      } else if (type == UK_NT_OBJ_MUTANT && /* phase4 */
                 --root->mutants[idx].refcount <= 0) {
        root->mutants[idx].used = 0;
      } else if (type == UK_NT_OBJ_SEMAPHORE && /* phase4 */
                 --root->semaphores[idx].refcount <= 0) {
        root->semaphores[idx].used = 0;
      }
      return UK_STATUS_SUCCESS;
    }
  }
  return UK_STATUS_OBJECT_NAME_NOT_FOUND;
}

static uk_ntstatus __attribute__((unused)) uk_nt_create_section(
    uk_nt_process *p, uk_nt_handle *out_handle, uint32_t desired_access,
    const uk_nt_object_attributes *oa, const uint64_t *maximum_size,
    uint32_t section_page_protection, uint32_t allocation_attributes,
    uk_nt_handle file_handle) {
  if (!out_handle) return UK_STATUS_INVALID_PARAMETER;
  *out_handle = 0;
  if (p->terminated) return UK_STATUS_PROCESS_IS_TERMINATING;
  /* phase3: named section in the per-process namespace; an
   * existing name returns a handle to the existing section with
   * STATUS_OBJECT_NAME_EXISTS (success severity), NT semantics */
  char sec_name[UK_NT_PATH_MAX];
  uk_ntstatus nst = uk_nt_named_parse(oa, sec_name, sizeof sec_name);
  if (!UK_NT_SUCCESS(nst)) return nst;
  if (sec_name[0] && p->ns_owner)
    return UK_STATUS_NOT_IMPLEMENTED; /* phase5: see open_section */
  if (sec_name[0]) {
    int ni = uk_nt_named_find(p, sec_name);
    if (ni >= 0) {
      if (p->named[ni].type != UK_NT_OBJ_SECTION)
        return UK_STATUS_OBJECT_TYPE_MISMATCH;
      int esi = p->named[ni].obj_idx;
      p->sections[esi].refcount++;
      uk_nt_handle eh = uk_nt_alloc_handle(p, UK_NT_OBJ_SECTION, esi,
                                           desired_access);
      if (!eh) { p->sections[esi].refcount--; return UK_STATUS_NO_MEMORY; }
      *out_handle = eh;
      return UK_STATUS_OBJECT_NAME_EXISTS;
    }
  }
  if (!uk_nt_protect_valid(section_page_protection))
    return UK_STATUS_INVALID_PAGE_PROTECTION;
  if (allocation_attributes & UK_SEC_IMAGE)
    return UK_STATUS_NOT_IMPLEMENTED; /* PE image sections: loader line */
  if (allocation_attributes &
      ~(UK_SEC_COMMIT | UK_SEC_RESERVE | UK_SEC_IMAGE))
    return UK_STATUS_INVALID_PARAMETER;
  int file_idx = -1;
  uint64_t size = maximum_size ? *maximum_size : 0;
  if (file_handle) {
    uk_nt_open_file *o = uk_nt_lookup_file(p, file_handle);
    if (!o) return UK_STATUS_INVALID_HANDLE;
    uk_nt_file_entry *f = &p->files[o->file_idx];
    if (f->is_dir) return UK_STATUS_FILE_IS_A_DIRECTORY;
    file_idx = o->file_idx;
    if (!size) size = f->size;
    if (!size) return UK_STATUS_INVALID_PARAMETER; /* empty file, no size */
  } else if (!size) {
    return UK_STATUS_INVALID_PARAMETER;
  }
  size = (size + UK_NT_PAGE - 1) & ~(UK_NT_PAGE - 1);
  if (size > UK_NT_VA_SIZE) return UK_STATUS_NO_MEMORY;
  int si = -1;
  for (int i = 0; i < UK_NT_MAX_SECTIONS; i++)
    if (!p->sections[i].used) { si = i; break; }
  if (si < 0) return UK_STATUS_NO_MEMORY;
  uk_nt_section_obj *s = &p->sections[si];
  memset(s, 0, sizeof *s);
  s->used = 1; s->refcount = 1; s->size = size;
  s->protect = section_page_protection;
  s->alloc_attrs = allocation_attributes ? allocation_attributes
                                         : UK_SEC_COMMIT;
  s->file_idx = file_idx;
  if (file_idx >= 0) {
    /* grow file capacity (not size) so the whole section is backed;
     * bytes past EOF read as the zero gap, writes extend size on
     * unmap-free paths via guest write accounting below */
    uk_nt_file_entry *f = &p->files[file_idx];
    if (f->capacity < size) {
      uint8_t *nd = realloc(f->data, size);
      if (!nd) { memset(s, 0, sizeof *s); return UK_STATUS_NO_MEMORY; }
      if (size > f->size) memset(nd + f->size, 0, size - f->size);
      f->data = nd; f->capacity = size;
    }
  } else {
    s->backing = calloc(1, size);
    if (!s->backing) { memset(s, 0, sizeof *s); return UK_STATUS_NO_MEMORY; }
  }
  uk_nt_handle h = uk_nt_alloc_handle(p, UK_NT_OBJ_SECTION, si,
                                      desired_access);
  if (!h) {
    free(s->backing); memset(s, 0, sizeof *s);
    return UK_STATUS_NO_MEMORY;
  }
  if (sec_name[0]) {
    int ni = -1;
    for (int i = 0; i < UK_NT_MAX_NAMED; i++)
      if (!p->named[i].used) { ni = i; break; }
    if (ni < 0) { /* namespace full: fail loudly, no half-create */
      uk_nt_close(p, h);
      return UK_STATUS_NO_MEMORY;
    }
    p->named[ni].used = 1; p->named[ni].type = UK_NT_OBJ_SECTION;
    p->named[ni].obj_idx = si;
    snprintf(p->named[ni].name, sizeof p->named[ni].name, "%s", sec_name);
    s->refcount++; /* the name holds a reference */
    p->stat_named++;
  }
  *out_handle = h;
  p->stat_section++;
  return UK_STATUS_SUCCESS;
}

static uk_ntstatus __attribute__((unused)) uk_nt_map_view_of_section(
    uk_nt_process *p, uk_nt_handle section, uk_nt_handle process,
    uint64_t *base_address, uintptr_t zero_bits, uint64_t commit_size,
    uint64_t *section_offset, uint64_t *view_size, uint32_t inherit,
    uint32_t allocation_type, uint32_t protect) {
  (void)zero_bits; (void)commit_size; (void)inherit;
  if (process != UK_NT_CURRENT_PROCESS) return UK_STATUS_INVALID_HANDLE;
  if (p->terminated) return UK_STATUS_PROCESS_IS_TERMINATING;
  if (!base_address || !view_size) return UK_STATUS_INVALID_PARAMETER;
  uk_nt_handle_entry *e = uk_nt_lookup(p, section);
  if (!e || e->type != UK_NT_OBJ_SECTION) return UK_STATUS_INVALID_HANDLE;
  uk_nt_section_obj *s = &p->sections[e->obj_idx];
  if (!uk_nt_protect_valid(protect))
    return UK_STATUS_INVALID_PAGE_PROTECTION;
  /* view protection may not exceed the section ceiling */
  if (uk_nt_protect_writable(protect) && !uk_nt_protect_writable(s->protect))
    return UK_STATUS_ACCESS_DENIED;
  if (uk_nt_protect_readable(protect) && !uk_nt_protect_readable(s->protect))
    return UK_STATUS_ACCESS_DENIED;
  if ((protect & (UK_PAGE_EXECUTE | UK_PAGE_EXECUTE_READ |
                  UK_PAGE_EXECUTE_READWRITE)) &&
      !(s->protect & (UK_PAGE_EXECUTE | UK_PAGE_EXECUTE_READ |
                      UK_PAGE_EXECUTE_READWRITE)))
    return UK_STATUS_ACCESS_DENIED;
  uint64_t off = section_offset ? *section_offset : 0;
  if (off & (UK_NT_PAGE - 1)) return UK_STATUS_INVALID_PARAMETER;
  if (off >= s->size) return UK_STATUS_INVALID_PARAMETER;
  uint64_t size = *view_size
      ? ((*view_size + UK_NT_PAGE - 1) & ~(UK_NT_PAGE - 1))
      : (s->size - off);
  if (off + size > s->size) return UK_STATUS_INVALID_PARAMETER;
  uint64_t base = *base_address & ~(UK_NT_PAGE - 1);
  if (base) {
    if (base < UK_NT_VA_BASE || base + size > UK_NT_VA_BASE + UK_NT_VA_SIZE ||
        !uk_nt_range_free(p, base, size))
      return UK_STATUS_CONFLICTING_ADDRESSES;
  } else {
    for (uint64_t cand = UK_NT_VA_BASE;
         cand + size <= UK_NT_VA_BASE + UK_NT_VA_SIZE;
         cand += UK_NT_PAGE * 16)
      if (uk_nt_range_free(p, cand, size)) { base = cand; break; }
    if (!base) return UK_STATUS_NO_MEMORY;
  }
  int ri = -1;
  for (int i = 0; i < UK_NT_MAX_REGIONS; i++)
    if (!p->regions[i].used) { ri = i; break; }
  if (ri < 0) return UK_STATUS_NO_MEMORY;
  uk_nt_region *r = &p->regions[ri];
  memset(r, 0, sizeof *r);
  r->used = 1; r->base = base; r->size = size;
  r->protect = protect; r->alloc_protect = protect;
  r->section_idx = e->obj_idx; r->section_offset = off;
  r->alloc_base = base;
  r->committed = !(allocation_type & UK_MEM_RESERVE) &&
                 !(s->alloc_attrs & UK_SEC_RESERVE);
  s->refcount++; /* view keeps the section alive past handle close */
  *base_address = base;
  *view_size = size;
  if (section_offset) *section_offset = off;
  p->stat_map_view++;
  return UK_STATUS_SUCCESS;
}

static uk_ntstatus __attribute__((unused)) uk_nt_unmap_view_of_section(uk_nt_process *p,
                                               uk_nt_handle process,
                                               uint64_t base_address) {
  if (process != UK_NT_CURRENT_PROCESS) return UK_STATUS_INVALID_HANDLE;
  /* unmap takes the view base; split pieces share the alloc base */
  int found = 0;
  for (int i = 0; i < UK_NT_MAX_REGIONS; i++) {
    uk_nt_region *r = &p->regions[i];
    if (r->used && r->section_idx >= 0 &&
        (r->alloc_base ? r->alloc_base : r->base) == base_address)
      found = 1;
  }
  if (!found) return UK_STATUS_INVALID_PARAMETER;
  for (int i = 0; i < UK_NT_MAX_REGIONS; i++) {
    uk_nt_region *r = &p->regions[i];
    if (r->used && r->section_idx >= 0 &&
        (r->alloc_base ? r->alloc_base : r->base) == base_address)
      uk_nt_region_release_ref(p, r);
  }
  p->stat_unmap_view++;
  return UK_STATUS_SUCCESS;
}

static uk_ntstatus __attribute__((unused)) uk_nt_query_section(uk_nt_process *p,
                                       uk_nt_handle section,
                                       uint32_t info_class, void *info,
                                       uint64_t length,
                                       uint64_t *return_length) {
  uk_nt_section_obj *s = uk_nt_lookup_section(p, section);
  if (!s) return UK_STATUS_INVALID_HANDLE;
  if (info_class != 0) return UK_STATUS_NOT_IMPLEMENTED;
  if (length < sizeof(uk_nt_section_basic_info))
    return UK_STATUS_BUFFER_OVERFLOW;
  uk_nt_section_basic_info *b = info;
  b->base_address = 0;
  b->allocation_attributes = s->alloc_attrs;
  b->maximum_size = s->size;
  if (return_length) *return_length = sizeof *b;
  return UK_STATUS_SUCCESS;
}

/* NtReadVirtualMemory / NtWriteVirtualMemory on own process */
static uk_ntstatus __attribute__((unused)) uk_nt_read_virtual_memory(
    uk_nt_process *p, uk_nt_handle process, uint64_t base_address,
    void *buffer, uint64_t size, uint64_t *bytes_read) {
  if (process != UK_NT_CURRENT_PROCESS) return UK_STATUS_INVALID_HANDLE;
  if (size && !buffer) return UK_STATUS_INVALID_PARAMETER;
  uk_ntstatus st = uk_nt_guest_read(p, base_address, buffer, size);
  if (bytes_read) *bytes_read = UK_NT_SUCCESS(st) ? size : 0;
  return st;
}
static uk_ntstatus __attribute__((unused)) uk_nt_write_virtual_memory(
    uk_nt_process *p, uk_nt_handle process, uint64_t base_address,
    const void *buffer, uint64_t size, uint64_t *bytes_written) {
  if (process != UK_NT_CURRENT_PROCESS) return UK_STATUS_INVALID_HANDLE;
  if (size && !buffer) return UK_STATUS_INVALID_PARAMETER;
  uk_ntstatus st = uk_nt_guest_write(p, base_address, buffer, size);
  if (bytes_written) *bytes_written = UK_NT_SUCCESS(st) ? size : 0;
  return st;
}
static uk_ntstatus __attribute__((unused)) uk_nt_flush_buffers_file(uk_nt_process *p,
                                            uk_nt_handle h,
                                            uk_nt_io_status_block *iosb) {
  uk_nt_open_file *o = uk_nt_lookup_file(p, h);
  if (!o) return UK_STATUS_INVALID_HANDLE;
  /* phase4: flush is a real rootfs write-through + fsync */
  uk_ntstatus st = uk_nt_rootfs_sync_entry(p, o->file_idx);
  if (!UK_NT_SUCCESS(st)) return st;
  if (iosb) { iosb->status = UK_STATUS_SUCCESS; iosb->information = 0; }
  return UK_STATUS_SUCCESS;
}

/* ---- phase3: thread objects (real host pthread) ---- */
static void *uk_nt_thread_wrapper(void *arg) {
  uk_nt_thread_obj *t = arg;
  pthread_mutex_lock(&t->lock);
  while (!t->started && !t->terminate_pending)
    pthread_cond_wait(&t->gate, &t->lock);
  int skip = t->terminate_pending;
  uk_nt_thread_routine routine = t->routine;
  void *argument = t->argument;
  pthread_mutex_unlock(&t->lock);
  uk_ntstatus exit_status;
  if (skip) {
    pthread_mutex_lock(&t->lock);
    exit_status = t->exit_status; /* set by NtTerminateThread */
    pthread_mutex_unlock(&t->lock);
  } else {
    exit_status = (uk_ntstatus)routine(argument);
  }
  pthread_mutex_lock(&t->lock);
  t->exit_status = exit_status;
  t->finished = 1;
  pthread_mutex_unlock(&t->lock);
  return NULL;
}
static uk_nt_thread_obj *uk_nt_lookup_thread(uk_nt_process *p,
                                             uk_nt_handle h) {
  uk_nt_handle_entry *e = uk_nt_lookup(p, h);
  if (!e || e->type != UK_NT_OBJ_THREAD) return NULL;
  return &p->threads[e->obj_idx];
}
static int uk_nt_thread_finished(uk_nt_thread_obj *t) {
  pthread_mutex_lock(&t->lock);
  int f = t->finished;
  pthread_mutex_unlock(&t->lock);
  return f;
}
static void uk_nt_thread_join_once(uk_nt_thread_obj *t) {
  pthread_mutex_lock(&t->lock);
  int need = t->finished && !t->joined;
  if (need) t->joined = 1;
  pthread_mutex_unlock(&t->lock);
  if (need) pthread_join(t->tid, NULL);
}
static uk_ntstatus __attribute__((unused)) uk_nt_create_thread_ex(
    uk_nt_process *p, uk_nt_handle *out_handle, uint32_t desired_access,
    uk_nt_thread_routine start_routine, void *argument,
    uint32_t create_flags) {
  if (!out_handle || !start_routine) return UK_STATUS_INVALID_PARAMETER;
  *out_handle = 0;
  if (p->terminated) return UK_STATUS_PROCESS_IS_TERMINATING;
  if (create_flags & ~UK_THREAD_CREATE_SUSPENDED)
    return UK_STATUS_INVALID_PARAMETER;
  int ti = -1;
  for (int i = 0; i < UK_NT_MAX_THREADS; i++)
    if (!p->threads[i].used) { ti = i; break; }
  if (ti < 0) return UK_STATUS_NO_MEMORY;
  uk_nt_thread_obj *t = &p->threads[ti];
  memset(t, 0, sizeof *t);
  t->used = 1; t->refcount = 1;
  t->routine = start_routine; t->argument = argument;
  t->exit_status = UK_STATUS_PENDING;
  t->thread_id = p->next_thread_id += 4;
  pthread_mutex_init(&t->lock, NULL);
  pthread_cond_init(&t->gate, NULL);
  t->started = !(create_flags & UK_THREAD_CREATE_SUSPENDED);
  t->suspend_count = t->started ? 0 : 1; /* phase5 */
  if (pthread_create(&t->tid, NULL, uk_nt_thread_wrapper, t) != 0) {
    pthread_mutex_destroy(&t->lock);
    pthread_cond_destroy(&t->gate);
    memset(t, 0, sizeof *t);
    return UK_STATUS_NO_MEMORY;
  }
  uk_nt_handle h = uk_nt_alloc_handle(p, UK_NT_OBJ_THREAD, ti,
                                      desired_access);
  if (!h) { /* terminate the gated thread, join, fail loudly */
    pthread_mutex_lock(&t->lock);
    t->terminate_pending = 1; t->exit_status = UK_STATUS_NO_MEMORY;
    pthread_cond_signal(&t->gate);
    pthread_mutex_unlock(&t->lock);
    pthread_join(t->tid, NULL);
    pthread_mutex_destroy(&t->lock);
    pthread_cond_destroy(&t->gate);
    memset(t, 0, sizeof *t);
    return UK_STATUS_NO_MEMORY;
  }
  *out_handle = h;
  p->stat_thread++;
  return UK_STATUS_SUCCESS;
}
static uk_ntstatus __attribute__((unused)) uk_nt_resume_thread(
    uk_nt_process *p, uk_nt_handle h, uint32_t *previous_suspend_count) {
  uk_nt_thread_obj *t = uk_nt_lookup_thread(p, h);
  if (!t) return UK_STATUS_INVALID_HANDLE;
  pthread_mutex_lock(&t->lock);
  if (previous_suspend_count)
    *previous_suspend_count = t->suspend_count; /* phase5 */
  if (t->suspend_count > 0) t->suspend_count--;
  if (t->suspend_count == 0 && !t->started) {
    t->started = 1;
    pthread_cond_signal(&t->gate);
  }
  pthread_mutex_unlock(&t->lock);
  return UK_STATUS_SUCCESS;
}
/* phase5 NtSuspendThread: gate-count semantics.  Suspending a
 * not-yet-started thread increments the count and the routine
 * starts only when resumes bring it to zero.  Suspending an
 * already-running thread would need async preemption, which
 * this layer does not fake: loud NOT_IMPLEMENTED, count
 * unchanged.  Finished thread: success, previous count 0. */
static uk_ntstatus __attribute__((unused)) uk_nt_suspend_thread(
    uk_nt_process *p, uk_nt_handle h,
    uint32_t *previous_suspend_count) {
  uk_nt_thread_obj *t = uk_nt_lookup_thread(p, h);
  if (!t) return UK_STATUS_INVALID_HANDLE;
  pthread_mutex_lock(&t->lock);
  if (t->finished) {
    if (previous_suspend_count) *previous_suspend_count = 0;
    pthread_mutex_unlock(&t->lock);
    return UK_STATUS_SUCCESS;
  }
  if (t->started) {
    pthread_mutex_unlock(&t->lock);
    return UK_STATUS_NOT_IMPLEMENTED;
  }
  if (t->suspend_count >= 127) {
    pthread_mutex_unlock(&t->lock);
    return UK_STATUS_SUSPEND_COUNT_EXCEEDED;
  }
  if (previous_suspend_count)
    *previous_suspend_count = t->suspend_count;
  t->suspend_count++;
  pthread_mutex_unlock(&t->lock);
  p->stat_suspend++;
  return UK_STATUS_SUCCESS;
}
static uk_ntstatus __attribute__((unused)) uk_nt_terminate_thread(
    uk_nt_process *p, uk_nt_handle h, uk_ntstatus exit_status) {
  uk_nt_thread_obj *t = uk_nt_lookup_thread(p, h);
  if (!t) return UK_STATUS_INVALID_HANDLE;
  pthread_mutex_lock(&t->lock);
  if (t->finished) { pthread_mutex_unlock(&t->lock);
                     return UK_STATUS_SUCCESS; }
  if (t->started) { /* no unsafe async kill in this layer */
    pthread_mutex_unlock(&t->lock);
    return UK_STATUS_NOT_IMPLEMENTED;
  }
  t->terminate_pending = 1;
  t->exit_status = exit_status;
  pthread_cond_signal(&t->gate);
  pthread_mutex_unlock(&t->lock);
  return UK_STATUS_SUCCESS;
}
static uk_ntstatus __attribute__((unused)) uk_nt_query_information_thread(
    uk_nt_process *p, uk_nt_handle h, uint32_t info_class,
    void *info, uint32_t length, uint32_t *return_length) {
  uk_nt_thread_obj *t = uk_nt_lookup_thread(p, h);
  if (!t) return UK_STATUS_INVALID_HANDLE;
  if (info_class != 0) return UK_STATUS_NOT_IMPLEMENTED;
  if (length < sizeof(uk_nt_thread_basic_info))
    return UK_STATUS_BUFFER_OVERFLOW;
  uk_nt_thread_basic_info *b = info;
  memset(b, 0, sizeof *b);
  pthread_mutex_lock(&t->lock);
  b->exit_status = t->finished ? t->exit_status : UK_STATUS_PENDING;
  pthread_mutex_unlock(&t->lock);
  b->unique_process_id = p->pid;
  b->unique_thread_id = t->thread_id;
  b->priority = b->base_priority = 8;
  if (return_length) *return_length = sizeof *b;
  return UK_STATUS_SUCCESS;
}

/* ---- process / event / duplicate / wait ---- */
static uk_ntstatus uk_nt_terminate_process(uk_nt_process *p,
                                           uk_nt_handle process,
                                           uk_ntstatus exit_status) {
  if (process != UK_NT_CURRENT_PROCESS) return UK_STATUS_INVALID_HANDLE;
  if (p->terminated) return UK_STATUS_PROCESS_IS_TERMINATING;
  p->terminated = 1;
  p->exit_status = exit_status;
  for (int i = 0; i < UK_NT_MAX_THREADS; i++) {
    uk_nt_thread_obj *t = &p->threads[i];
    if (!t->used) continue;
    pthread_mutex_lock(&t->lock);
    if (!t->started && !t->finished) {
      t->terminate_pending = 1;
      t->exit_status = exit_status;
      pthread_cond_signal(&t->gate);
    }
    pthread_mutex_unlock(&t->lock);
  }
  for (int i = 0; i < UK_NT_MAX_HANDLES; i++)
    if (p->handles[i].used)
      uk_nt_close(p, (uk_nt_handle)(i + 1) * 4);
  for (int i = 0; i < UK_NT_MAX_REGIONS; i++)
    if (p->regions[i].used)
      uk_nt_region_release_ref(p, &p->regions[i]);
  return UK_STATUS_SUCCESS;
}

static uk_ntstatus uk_nt_query_information_process(
    uk_nt_process *p, uk_nt_handle process, uint32_t info_class,
    void *info, uint32_t length, uint32_t *return_length) {
  if (process != UK_NT_CURRENT_PROCESS) return UK_STATUS_INVALID_HANDLE;
  if (info_class != UK_PROCESS_BASIC_INFORMATION)
    return UK_STATUS_NOT_IMPLEMENTED;
  if (length < sizeof(uk_nt_process_basic_info))
    return UK_STATUS_BUFFER_OVERFLOW;
  uk_nt_process_basic_info *b = info;
  memset(b, 0, sizeof *b);
  b->exit_status = p->terminated ? p->exit_status : UK_STATUS_PENDING;
  b->unique_process_id = p->pid;
  b->base_priority = 8;
  if (return_length) *return_length = sizeof *b;
  return UK_STATUS_SUCCESS;
}

static uk_ntstatus uk_nt_create_event(uk_nt_process *p,
                                      uk_nt_handle *out_handle,
                                      uint32_t desired_access,
                                      int manual_reset, int initial_state) {
  if (!out_handle) return UK_STATUS_INVALID_PARAMETER;
  if (p->terminated) return UK_STATUS_PROCESS_IS_TERMINATING;
  int ei = -1;
  for (int i = 0; i < UK_NT_MAX_HANDLES; i++)
    if (!p->events[i].used) { ei = i; break; }
  if (ei < 0) return UK_STATUS_NO_MEMORY;
  p->events[ei].used = 1;
  p->events[ei].manual_reset = manual_reset;
  p->events[ei].signaled = initial_state;
  p->events[ei].refcount = 1;
  uk_nt_handle h = uk_nt_alloc_handle(p, UK_NT_OBJ_EVENT, ei,
                                      desired_access);
  if (!h) { p->events[ei].used = 0; return UK_STATUS_NO_MEMORY; }
  *out_handle = h;
  return UK_STATUS_SUCCESS;
}
static uk_nt_event_obj *uk_nt_lookup_event(uk_nt_process *p,
                                           uk_nt_handle h) {
  uk_nt_handle_entry *e = uk_nt_lookup(p, h);
  if (!e || e->type != UK_NT_OBJ_EVENT) return NULL;
  return &uk_nt_handle_owner(p, e)->events[e->obj_idx]; /* phase5 */
}
static uk_ntstatus uk_nt_set_event(uk_nt_process *p, uk_nt_handle h,
                                   int32_t *previous_state) {
  uk_nt_event_obj *e = uk_nt_lookup_event(p, h);
  if (!e) return UK_STATUS_INVALID_HANDLE;
  if (previous_state) *previous_state = e->signaled;
  e->signaled = 1;
  return UK_STATUS_SUCCESS;
}
static uk_ntstatus uk_nt_reset_event(uk_nt_process *p, uk_nt_handle h,
                                     int32_t *previous_state) {
  uk_nt_event_obj *e = uk_nt_lookup_event(p, h);
  if (!e) return UK_STATUS_INVALID_HANDLE;
  if (previous_state) *previous_state = e->signaled;
  e->signaled = 0;
  return UK_STATUS_SUCCESS;
}


/* ---- phase4: named events, mutants, semaphores ----
 * Same per-process namespace and collision semantics as named
 * sections: creating an existing name returns a handle to the
 * existing object with STATUS_OBJECT_NAME_EXISTS, the name holds
 * a reference until NtMakeTemporaryObject, opening a name of
 * another type is OBJECT_TYPE_MISMATCH. */
static void uk_nt_obj_ref(uk_nt_process *p, int type, int idx) {
  if (type == UK_NT_OBJ_EVENT) p->events[idx].refcount++;
  else if (type == UK_NT_OBJ_MUTANT) p->mutants[idx].refcount++;
  else if (type == UK_NT_OBJ_SEMAPHORE) p->semaphores[idx].refcount++;
  else if (type == UK_NT_OBJ_SECTION) p->sections[idx].refcount++;
  else if (type == UK_NT_OBJ_THREAD) p->threads[idx].refcount++;
}
static void uk_nt_obj_unref(uk_nt_process *p, int type, int idx) {
  if (type == UK_NT_OBJ_EVENT) {
    if (--p->events[idx].refcount <= 0) p->events[idx].used = 0;
  } else if (type == UK_NT_OBJ_MUTANT) {
    if (--p->mutants[idx].refcount <= 0) p->mutants[idx].used = 0;
  } else if (type == UK_NT_OBJ_SEMAPHORE) {
    if (--p->semaphores[idx].refcount <= 0)
      p->semaphores[idx].used = 0;
  } else if (type == UK_NT_OBJ_SECTION) {
    if (--p->sections[idx].refcount <= 0) {
      free(p->sections[idx].backing);
      memset(&p->sections[idx], 0, sizeof p->sections[idx]);
    }
  }
}
/* 1 = exists with this type (*idx set), -1 = type mismatch,
 * 0 = no such name (or unnamed) */
static int uk_nt_named_existing(uk_nt_process *p, const char *name,
                                int type, int *idx) {
  if (!name[0]) return 0;
  uk_nt_process *root = uk_nt_ns_root(p); /* phase5 */
  int ni = uk_nt_named_find(root, name);
  if (ni < 0) return 0;
  if (root->named[ni].type != type) return -1;
  *idx = root->named[ni].obj_idx;
  return 1;
}
static uk_ntstatus uk_nt_named_register(uk_nt_process *p,
                                        const char *name,
                                        int type, int idx) {
  if (!name[0]) return UK_STATUS_SUCCESS;
  uk_nt_process *root = uk_nt_ns_root(p); /* phase5 */
  for (int i = 0; i < UK_NT_MAX_NAMED; i++) {
    if (root->named[i].used) continue;
    root->named[i].used = 1; root->named[i].type = type;
    root->named[i].obj_idx = idx;
    snprintf(root->named[i].name, sizeof root->named[i].name,
             "%s", name);
    uk_nt_obj_ref(root, type, idx); /* the name holds a reference */
    p->stat_named++;
    return UK_STATUS_SUCCESS;
  }
  return UK_STATUS_NO_MEMORY; /* namespace full: loud, no half-create */
}
static uk_ntstatus uk_nt_named_open(uk_nt_process *p,
                                    uk_nt_handle *out_handle,
                                    uint32_t desired_access,
                                    const uk_nt_object_attributes *oa,
                                    int type) {
  if (!out_handle) return UK_STATUS_INVALID_PARAMETER;
  *out_handle = 0;
  char name[UK_NT_PATH_MAX];
  uk_ntstatus st = uk_nt_named_parse(oa, name, sizeof name);
  if (!UK_NT_SUCCESS(st)) return st;
  int idx = -1;
  int ex = uk_nt_named_existing(p, name, type, &idx);
  if (ex == 0) return UK_STATUS_OBJECT_NAME_NOT_FOUND;
  if (ex < 0) return UK_STATUS_OBJECT_TYPE_MISMATCH;
  uk_nt_process *root = uk_nt_ns_root(p); /* phase5 */
  uk_nt_obj_ref(root, type, idx);
  uk_nt_handle h = uk_nt_alloc_handle_owner(p, root, type, idx,
                                            desired_access);
  if (!h) { uk_nt_obj_unref(root, type, idx);
            return UK_STATUS_NO_MEMORY; }
  *out_handle = h;
  return UK_STATUS_SUCCESS;
}
/* caller identity for mutant ownership: a guest thread object
 * when running inside one, else the process main thread */
static uint32_t uk_nt_current_thread_id(uk_nt_process *p,
                                        int *is_thread) {
  pthread_t self = pthread_self();
  for (int i = 0; i < UK_NT_MAX_THREADS; i++)
    if (p->threads[i].used && pthread_equal(p->threads[i].tid, self)) {
      if (is_thread) *is_thread = 1;
      return p->threads[i].thread_id;
    }
  if (is_thread) *is_thread = 0;
  return 8; /* main thread id in this layer */
}
static int uk_nt_mutant_abandoned(uk_nt_process *p,
                                  uk_nt_mutant_obj *m) {
  if (!m->owner_id || !m->owner_is_thread) return 0;
  uk_nt_process *op = m->owner_proc ? m->owner_proc : p; /* phase5 */
  for (int i = 0; i < UK_NT_MAX_THREADS; i++)
    if (op->threads[i].used &&
        op->threads[i].thread_id == m->owner_id)
      return uk_nt_thread_finished(&op->threads[i]);
  return 1; /* owning thread object gone: it exited owning it */
}
static int uk_nt_mutant_mine(uk_nt_process *p, uk_nt_mutant_obj *m) {
  int is_thread = 0;
  uint32_t me = uk_nt_current_thread_id(p, &is_thread);
  return m->owner_id == me && m->owner_is_thread == is_thread &&
         m->owner_pid == p->pid; /* phase5: pid separates mains */
}
static uk_ntstatus __attribute__((unused)) uk_nt_create_event_named(
    uk_nt_process *p, uk_nt_handle *out_handle,
    uint32_t desired_access, const uk_nt_object_attributes *oa,
    int manual_reset, int initial_state) {
  if (!out_handle) return UK_STATUS_INVALID_PARAMETER;
  *out_handle = 0;
  if (p->terminated) return UK_STATUS_PROCESS_IS_TERMINATING;
  char name[UK_NT_PATH_MAX];
  uk_ntstatus st = uk_nt_named_parse(oa, name, sizeof name);
  if (!UK_NT_SUCCESS(st)) return st;
  int idx = -1;
  int ex = uk_nt_named_existing(p, name, UK_NT_OBJ_EVENT, &idx);
  if (ex < 0) return UK_STATUS_OBJECT_TYPE_MISMATCH;
  uk_nt_process *root = uk_nt_ns_root(p); /* phase5 */
  if (ex > 0) {
    uk_nt_obj_ref(root, UK_NT_OBJ_EVENT, idx);
    uk_nt_handle h = uk_nt_alloc_handle_owner(p, root,
        UK_NT_OBJ_EVENT, idx, desired_access);
    if (!h) { uk_nt_obj_unref(root, UK_NT_OBJ_EVENT, idx);
              return UK_STATUS_NO_MEMORY; }
    *out_handle = h;
    return UK_STATUS_OBJECT_NAME_EXISTS;
  }
  idx = -1;
  for (int i = 0; i < UK_NT_MAX_HANDLES; i++)
    if (!root->events[i].used) { idx = i; break; }
  if (idx < 0) return UK_STATUS_NO_MEMORY;
  root->events[idx].used = 1;
  root->events[idx].manual_reset = manual_reset;
  root->events[idx].signaled = initial_state;
  root->events[idx].refcount = 1;
  {
    uk_nt_handle h = uk_nt_alloc_handle_owner(p, root,
        UK_NT_OBJ_EVENT, idx, desired_access);
    if (!h) { root->events[idx].used = 0; return UK_STATUS_NO_MEMORY; }
    *out_handle = h;
  }
  st = uk_nt_named_register(p, name, UK_NT_OBJ_EVENT, idx);
  if (!UK_NT_SUCCESS(st)) { uk_nt_close(p, *out_handle);
                            *out_handle = 0; return st; }
  return UK_STATUS_SUCCESS;
}
static uk_ntstatus __attribute__((unused)) uk_nt_open_event(
    uk_nt_process *p, uk_nt_handle *out_handle,
    uint32_t desired_access, const uk_nt_object_attributes *oa) {
  return uk_nt_named_open(p, out_handle, desired_access, oa,
                          UK_NT_OBJ_EVENT);
}
static uk_ntstatus __attribute__((unused)) uk_nt_create_mutant(
    uk_nt_process *p, uk_nt_handle *out_handle,
    uint32_t desired_access, const uk_nt_object_attributes *oa,
    int initial_owner) {
  if (!out_handle) return UK_STATUS_INVALID_PARAMETER;
  *out_handle = 0;
  if (p->terminated) return UK_STATUS_PROCESS_IS_TERMINATING;
  char name[UK_NT_PATH_MAX];
  uk_ntstatus st = uk_nt_named_parse(oa, name, sizeof name);
  if (!UK_NT_SUCCESS(st)) return st;
  int idx = -1;
  int ex = uk_nt_named_existing(p, name, UK_NT_OBJ_MUTANT, &idx);
  if (ex < 0) return UK_STATUS_OBJECT_TYPE_MISMATCH;
  uk_nt_process *root = uk_nt_ns_root(p); /* phase5 */
  if (ex > 0) {
    uk_nt_obj_ref(root, UK_NT_OBJ_MUTANT, idx);
    uk_nt_handle h = uk_nt_alloc_handle_owner(p, root,
        UK_NT_OBJ_MUTANT, idx, desired_access);
    if (!h) { uk_nt_obj_unref(root, UK_NT_OBJ_MUTANT, idx);
              return UK_STATUS_NO_MEMORY; }
    *out_handle = h;
    return UK_STATUS_OBJECT_NAME_EXISTS;
  }
  for (int i = 0; i < UK_NT_MAX_MUTANTS; i++)
    if (!root->mutants[i].used) { idx = i; break; }
  if (idx < 0) return UK_STATUS_NO_MEMORY;
  uk_nt_mutant_obj *m = &root->mutants[idx];
  memset(m, 0, sizeof *m);
  m->used = 1; m->refcount = 1;
  if (initial_owner) {
    m->owner_id = uk_nt_current_thread_id(p, &m->owner_is_thread);
    m->owner_pid = p->pid; m->owner_proc = p; /* phase5 */
    m->recursion = 1;
  }
  uk_nt_handle h = uk_nt_alloc_handle_owner(p, root,
      UK_NT_OBJ_MUTANT, idx, desired_access);
  if (!h) { m->used = 0; return UK_STATUS_NO_MEMORY; }
  st = uk_nt_named_register(p, name, UK_NT_OBJ_MUTANT, idx);
  if (!UK_NT_SUCCESS(st)) { uk_nt_close(p, h); return st; }
  *out_handle = h;
  p->stat_mutant++;
  return UK_STATUS_SUCCESS;
}
static uk_ntstatus __attribute__((unused)) uk_nt_open_mutant(
    uk_nt_process *p, uk_nt_handle *out_handle,
    uint32_t desired_access, const uk_nt_object_attributes *oa) {
  return uk_nt_named_open(p, out_handle, desired_access, oa,
                          UK_NT_OBJ_MUTANT);
}
static uk_ntstatus __attribute__((unused)) uk_nt_release_mutant(
    uk_nt_process *p, uk_nt_handle h, int32_t *previous_count) {
  uk_nt_handle_entry *e = uk_nt_lookup(p, h);
  if (!e || e->type != UK_NT_OBJ_MUTANT) return UK_STATUS_INVALID_HANDLE;
  uk_nt_mutant_obj *m =
      &uk_nt_handle_owner(p, e)->mutants[e->obj_idx]; /* phase5 */
  if (!m->owner_id || !uk_nt_mutant_mine(p, m))
    return UK_STATUS_MUTANT_NOT_OWNED;
  if (previous_count) *previous_count = m->recursion;
  if (--m->recursion <= 0) {
    m->recursion = 0; m->owner_id = 0; m->owner_is_thread = 0;
    m->owner_pid = 0; m->owner_proc = NULL;
  }
  return UK_STATUS_SUCCESS;
}
static uk_ntstatus __attribute__((unused)) uk_nt_create_semaphore(
    uk_nt_process *p, uk_nt_handle *out_handle,
    uint32_t desired_access, const uk_nt_object_attributes *oa,
    int32_t initial_count, int32_t maximum_count) {
  if (!out_handle) return UK_STATUS_INVALID_PARAMETER;
  *out_handle = 0;
  if (p->terminated) return UK_STATUS_PROCESS_IS_TERMINATING;
  if (maximum_count <= 0 || initial_count < 0 ||
      initial_count > maximum_count)
    return UK_STATUS_INVALID_PARAMETER;
  char name[UK_NT_PATH_MAX];
  uk_ntstatus st = uk_nt_named_parse(oa, name, sizeof name);
  if (!UK_NT_SUCCESS(st)) return st;
  int idx = -1;
  int ex = uk_nt_named_existing(p, name, UK_NT_OBJ_SEMAPHORE, &idx);
  if (ex < 0) return UK_STATUS_OBJECT_TYPE_MISMATCH;
  uk_nt_process *root = uk_nt_ns_root(p); /* phase5 */
  if (ex > 0) {
    uk_nt_obj_ref(root, UK_NT_OBJ_SEMAPHORE, idx);
    uk_nt_handle h = uk_nt_alloc_handle_owner(p, root,
        UK_NT_OBJ_SEMAPHORE, idx, desired_access);
    if (!h) { uk_nt_obj_unref(root, UK_NT_OBJ_SEMAPHORE, idx);
              return UK_STATUS_NO_MEMORY; }
    *out_handle = h;
    return UK_STATUS_OBJECT_NAME_EXISTS;
  }
  for (int i = 0; i < UK_NT_MAX_SEMAPHORES; i++)
    if (!root->semaphores[i].used) { idx = i; break; }
  if (idx < 0) return UK_STATUS_NO_MEMORY;
  uk_nt_semaphore_obj *sem = &root->semaphores[idx];
  memset(sem, 0, sizeof *sem);
  sem->used = 1; sem->refcount = 1;
  sem->count = initial_count; sem->maximum = maximum_count;
  uk_nt_handle h = uk_nt_alloc_handle_owner(p, root,
      UK_NT_OBJ_SEMAPHORE, idx, desired_access);
  if (!h) { sem->used = 0; return UK_STATUS_NO_MEMORY; }
  st = uk_nt_named_register(p, name, UK_NT_OBJ_SEMAPHORE, idx);
  if (!UK_NT_SUCCESS(st)) { uk_nt_close(p, h); return st; }
  *out_handle = h;
  p->stat_semaphore++;
  return UK_STATUS_SUCCESS;
}
static uk_ntstatus __attribute__((unused)) uk_nt_open_semaphore(
    uk_nt_process *p, uk_nt_handle *out_handle,
    uint32_t desired_access, const uk_nt_object_attributes *oa) {
  return uk_nt_named_open(p, out_handle, desired_access, oa,
                          UK_NT_OBJ_SEMAPHORE);
}
static uk_ntstatus __attribute__((unused)) uk_nt_release_semaphore(
    uk_nt_process *p, uk_nt_handle h, int32_t release_count,
    int32_t *previous_count) {
  uk_nt_handle_entry *e = uk_nt_lookup(p, h);
  if (!e || e->type != UK_NT_OBJ_SEMAPHORE)
    return UK_STATUS_INVALID_HANDLE;
  if (release_count <= 0) return UK_STATUS_INVALID_PARAMETER;
  uk_nt_semaphore_obj *sem =
      &uk_nt_handle_owner(p, e)->semaphores[e->obj_idx]; /* phase5 */
  if (sem->count + release_count > sem->maximum)
    return UK_STATUS_SEMAPHORE_LIMIT_EXCEEDED; /* no partial release */
  if (previous_count) *previous_count = sem->count;
  sem->count += release_count;
  return UK_STATUS_SUCCESS;
}

/* timeout: NULL or 0 = poll (phase1 layer semantics retained --
 * a NULL infinite wait would hang this single-waiter layer;
 * callers wanting a blocking wait pass a negative relative
 * timeout in 100ns units, honoured by polling) */
static int64_t uk_nt_wait_budget_ms(const int64_t *timeout) {
  if (!timeout) return 0;
  if (*timeout == 0) return 0;
  if (*timeout < 0) return (int64_t)((-*timeout) / 10000);
  return 0; /* absolute deadline form: poll only, honest */
}
static void uk_nt_wait_sleep_1ms(void) {
  struct timespec ts = {0, 1000000};
  nanosleep(&ts, NULL);
}
static int uk_nt_object_signaled(uk_nt_process *p, uk_nt_handle h) {
  if (h == UK_NT_CURRENT_PROCESS) return p->terminated;
  uk_nt_handle_entry *e = uk_nt_lookup(p, h);
  if (!e) return -1;
  uk_nt_process *root = uk_nt_handle_owner(p, e); /* phase5 */
  if (e->type == UK_NT_OBJ_EVENT)
    return root->events[e->obj_idx].signaled;
  if (e->type == UK_NT_OBJ_MUTANT) {
    uk_nt_mutant_obj *m = &root->mutants[e->obj_idx];
    if (!m->owner_id || uk_nt_mutant_abandoned(p, m)) return 1;
    return uk_nt_mutant_mine(p, m);
  }
  if (e->type == UK_NT_OBJ_SEMAPHORE)
    return root->semaphores[e->obj_idx].count > 0;
  if (e->type == UK_NT_OBJ_THREAD)
    return uk_nt_thread_finished(&p->threads[e->obj_idx]);
  if (e->type == UK_NT_OBJ_FILE) return 1;
  return -1;
}
/* phase4: consume returns the wait status (STATUS_ABANDONED
 * when a mutant is acquired from a dead owner) */
static uk_ntstatus uk_nt_object_consume(uk_nt_process *p,
                                        uk_nt_handle h) {
  uk_nt_handle_entry *e = uk_nt_lookup(p, h);
  if (!e) return UK_STATUS_SUCCESS;
  uk_nt_process *root = uk_nt_handle_owner(p, e); /* phase5 */
  if (e->type == UK_NT_OBJ_EVENT) {
    uk_nt_event_obj *ev = &root->events[e->obj_idx];
    if (!ev->manual_reset) ev->signaled = 0;
  } else if (e->type == UK_NT_OBJ_MUTANT) {
    uk_nt_mutant_obj *m = &root->mutants[e->obj_idx];
    int abandoned = uk_nt_mutant_abandoned(p, m);
    int is_thread = 0;
    uint32_t me = uk_nt_current_thread_id(p, &is_thread);
    if (uk_nt_mutant_mine(p, m) && !abandoned) {
      m->recursion++;
    } else {
      m->owner_id = me; m->owner_is_thread = is_thread;
      m->owner_pid = p->pid; m->owner_proc = p; /* phase5 */
      m->recursion = 1;
    }
    if (abandoned) return UK_STATUS_ABANDONED;
  } else if (e->type == UK_NT_OBJ_SEMAPHORE) {
    if (root->semaphores[e->obj_idx].count > 0)
      root->semaphores[e->obj_idx].count--;
  } else if (e->type == UK_NT_OBJ_THREAD) {
    uk_nt_thread_join_once(&p->threads[e->obj_idx]);
  }
  return UK_STATUS_SUCCESS;
}
static uk_ntstatus uk_nt_wait_for_single_object(uk_nt_process *p,
                                                uk_nt_handle h,
                                                int alertable,
                                                const int64_t *timeout) {
  (void)alertable;
  if (uk_nt_object_signaled(p, h) < 0) return UK_STATUS_INVALID_HANDLE;
  int64_t budget = uk_nt_wait_budget_ms(timeout);
  for (int64_t waited = 0;; waited++) {
    if (uk_nt_object_signaled(p, h))
      return uk_nt_object_consume(p, h); /* may be ABANDONED */
    if (budget >= 0 && waited >= budget) return UK_STATUS_TIMEOUT;
    uk_nt_wait_sleep_1ms();
  }
}
/* phase3 NtWaitForMultipleObjects: WAIT_0+index (any) or WAIT_0
 * (all), WAIT_TIMEOUT on expiry; auto-reset events consumed only
 * when the wait is satisfied */
static uk_ntstatus __attribute__((unused)) uk_nt_wait_for_multiple_objects(
    uk_nt_process *p, uint32_t count, const uk_nt_handle *handles,
    int wait_all, int alertable, const int64_t *timeout) {
  (void)alertable;
  if (!count || count > 64 || !handles) return UK_STATUS_INVALID_PARAMETER;
  for (uint32_t i = 0; i < count; i++)
    if (uk_nt_object_signaled(p, handles[i]) < 0)
      return UK_STATUS_INVALID_HANDLE;
  int64_t budget = uk_nt_wait_budget_ms(timeout);
  for (int64_t waited = 0;; waited++) {
    if (wait_all) {
      uint32_t i;
      for (i = 0; i < count; i++)
        if (!uk_nt_object_signaled(p, handles[i])) break;
      if (i == count) {
        uk_ntstatus cs = UK_STATUS_WAIT_0;
        for (i = 0; i < count; i++) {
          uk_ntstatus one = uk_nt_object_consume(p, handles[i]);
          if (one == UK_STATUS_ABANDONED) cs = one;
        }
        return cs;
      }
    } else {
      for (uint32_t i = 0; i < count; i++)
        if (uk_nt_object_signaled(p, handles[i])) {
          uk_ntstatus cs = uk_nt_object_consume(p, handles[i]);
          if (cs == UK_STATUS_ABANDONED)
            return (uk_ntstatus)(UK_STATUS_ABANDONED + i);
          return (uk_ntstatus)(UK_STATUS_WAIT_0 + i);
        }
    }
    if (budget >= 0 && waited >= budget) return UK_STATUS_WAIT_TIMEOUT;
    uk_nt_wait_sleep_1ms();
  }
}

static uk_ntstatus uk_nt_duplicate_object(uk_nt_process *p,
                                          uk_nt_handle source,
                                          uk_nt_handle *out_handle,
                                          uint32_t desired_access,
                                          int close_source) {
  if (!out_handle) return UK_STATUS_INVALID_PARAMETER;
  uk_nt_handle_entry *e = uk_nt_lookup(p, source);
  if (!e) return UK_STATUS_INVALID_HANDLE;
  int obj_idx = e->obj_idx, type = e->type;
  uk_nt_process *root = uk_nt_handle_owner(p, e); /* phase5 */
  if (type == UK_NT_OBJ_FILE) {
    /* new open entry sharing the file, own position copy */
    int oi = -1;
    for (int i = 0; i < UK_NT_MAX_HANDLES; i++)
      if (!p->opens[i].used) { oi = i; break; }
    if (oi < 0) return UK_STATUS_NO_MEMORY;
    p->opens[oi] = p->opens[obj_idx];
    p->opens[oi].access = desired_access ? desired_access
                                         : p->opens[obj_idx].access;
    p->files[p->opens[oi].file_idx].open_count++;
    obj_idx = oi;
  } else if (type == UK_NT_OBJ_EVENT) {
    root->events[obj_idx].refcount++; /* phase2: shared state */
  } else if (type == UK_NT_OBJ_MUTANT) { /* phase4 */
    root->mutants[obj_idx].refcount++;
  } else if (type == UK_NT_OBJ_SEMAPHORE) { /* phase4 */
    root->semaphores[obj_idx].refcount++;
  } else if (type == UK_NT_OBJ_SECTION) {
    p->sections[obj_idx].refcount++;
  } else if (type == UK_NT_OBJ_THREAD) {
    p->threads[obj_idx].refcount++;
  }
  uk_nt_handle h = uk_nt_alloc_handle_owner(p, root, type, obj_idx,
                                            desired_access);
  if (!h) { /* roll the new reference back, never leak it */
    if (type == UK_NT_OBJ_FILE) {
      p->files[p->opens[obj_idx].file_idx].open_count--;
      p->opens[obj_idx].used = 0;
    } else if (type == UK_NT_OBJ_EVENT) root->events[obj_idx].refcount--;
    else if (type == UK_NT_OBJ_MUTANT) root->mutants[obj_idx].refcount--;
    else if (type == UK_NT_OBJ_SEMAPHORE)
      root->semaphores[obj_idx].refcount--;
    else if (type == UK_NT_OBJ_SECTION) p->sections[obj_idx].refcount--;
    else if (type == UK_NT_OBJ_THREAD) p->threads[obj_idx].refcount--;
    return UK_STATUS_NO_MEMORY;
  }
  *out_handle = h;
  if (close_source) uk_nt_close(p, source);
  return UK_STATUS_SUCCESS;
}


/* ---- phase5: cross-process shared named namespace ----
 * uk_nt_share_namespace(dst, src) makes dst resolve named
 * event/mutant/semaphore objects in src's namespace root: the
 * objects live in the root's arrays, dst handles carry the root
 * as owner, and set/wait/release/close/duplicate/make-temporary
 * all resolve through it.  This models the shared
 * \BaseNamedObjects view of one session.  Named sections are
 * NOT shared yet (map-view regions index the own section
 * table): creating/opening one from a guest process is loud
 * NOT_IMPLEMENTED, never a wrong-table alias.  dst must not
 * already share and must have an empty own namespace, so no
 * existing name silently changes meaning.  The root process
 * object must outlive its guests (caller lifetime, as with the
 * per-process tables themselves). */
static uk_ntstatus __attribute__((unused)) uk_nt_share_namespace(
    uk_nt_process *dst, uk_nt_process *src) {
  if (!dst || !src || dst == src) return UK_STATUS_INVALID_PARAMETER;
  if (dst->ns_owner) return UK_STATUS_INVALID_PARAMETER;
  if (dst->terminated || src->terminated)
    return UK_STATUS_PROCESS_IS_TERMINATING;
  for (int i = 0; i < UK_NT_MAX_NAMED; i++)
    if (dst->named[i].used) return UK_STATUS_OBJECT_NAME_COLLISION;
  dst->ns_owner = uk_nt_ns_root(src);
  dst->stat_shared_ns++;
  return UK_STATUS_SUCCESS;
}

/* ---- phase5: NtQueryDirectoryFile ----
 * Enumerates direct children of an open directory handle from
 * the file store (rootfs imports included, since they land in
 * the same store).  Classes: FileDirectoryInformation(1),
 * FileFullDirectoryInformation(2),
 * FileBothDirectoryInformation(3), FileNamesInformation(12),
 * with the public header layouts; FileName is UTF-16LE.
 * Enumeration state (cursor) lives on the open handle:
 * restart_scan rewinds, return_single_entry stops after one.
 * Optional pattern is a case-insensitive * / ? wildcard over
 * the child name, applied on every call.  First call with no
 * match: STATUS_NO_SUCH_FILE; exhausted continuation:
 * STATUS_NO_MORE_FILES.  A buffer too small for the first
 * matching entry: STATUS_BUFFER_TOO_SMALL with the needed
 * size in iosb->information and the cursor unadvanced.
 * Order is file-table order (documented, not sorted); "." and
 * ".." are not synthesized. */
static int uk_nt_wildcard_match(const char *pat, const char *name) {
  const char *star_pat = NULL, *star_name = NULL;
  while (*name) {
    if (*pat == '?' ||
        uk_nt_ascii_lower((uint8_t)*pat) ==
            uk_nt_ascii_lower((uint8_t)*name)) {
      pat++; name++;
    } else if (*pat == '*') {
      star_pat = pat++; star_name = name;
    } else if (star_pat) {
      pat = star_pat + 1; name = ++star_name;
    } else return 0;
  }
  while (*pat == '*') pat++;
  return *pat == 0;
}
static uint32_t uk_nt_dir_header_size(uint32_t info_class) {
  switch (info_class) {
    case UK_FILE_NAMES_INFORMATION: return 12;
    case UK_FILE_DIRECTORY_INFORMATION: return 64;
    case UK_FILE_FULL_DIRECTORY_INFORMATION: return 68;
    case UK_FILE_BOTH_DIRECTORY_INFORMATION: return 94;
    default: return 0;
  }
}
static void uk_nt_put32(uint8_t *b, uint32_t off, uint32_t v) {
  memcpy(b + off, &v, 4);
}
static void uk_nt_put64(uint8_t *b, uint32_t off, uint64_t v) {
  memcpy(b + off, &v, 8);
}
static uk_ntstatus __attribute__((unused)) uk_nt_query_directory_file(
    uk_nt_process *p, uk_nt_handle h, uk_nt_io_status_block *iosb,
    void *buffer, uint32_t length, uint32_t info_class,
    int return_single_entry, int restart_scan,
    const uk_nt_unicode_string *pattern) {
  if (iosb) { iosb->status = UK_STATUS_SUCCESS; iosb->information = 0; }
  if (p->terminated) return UK_STATUS_PROCESS_IS_TERMINATING;
  uint32_t hdr = uk_nt_dir_header_size(info_class);
  if (!hdr) return UK_STATUS_INVALID_INFO_CLASS;
  if (!buffer || !length) return UK_STATUS_INVALID_PARAMETER;
  uk_nt_open_file *o = uk_nt_lookup_file(p, h);
  if (!o) return UK_STATUS_INVALID_HANDLE;
  uk_nt_file_entry *dir = &p->files[o->file_idx];
  if (!dir->is_dir) return UK_STATUS_NOT_A_DIRECTORY;
  char pat[UK_NT_PATH_MAX];
  pat[0] = 0;
  if (pattern && pattern->length) {
    if (uk_nt_unicode_to_utf8(pattern, pat, sizeof pat) < 0)
      return UK_STATUS_OBJECT_NAME_INVALID;
  }
  int was_started = o->dir_started;
  if (restart_scan || !o->dir_started) {
    o->dir_cursor = 0; o->dir_started = 1; was_started = 0;
  }
  size_t dirlen = strlen(dir->name);
  uint8_t *out = buffer;
  uint32_t used = 0, last_off = 0;
  int wrote = 0;
  for (int i = o->dir_cursor; i < UK_NT_MAX_FILES; i++) {
    uk_nt_file_entry *f = &p->files[i];
    if (!f->used || i == o->file_idx) continue;
    const char *child;
    if (dirlen == 0) {
      child = f->name;
    } else {
      if (strncmp(f->name, dir->name, dirlen) != 0 ||
          f->name[dirlen] != '/')
        continue;
      child = f->name + dirlen + 1;
    }
    if (!child[0] || strchr(child, '/')) continue; /* direct only */
    if (pat[0] && !uk_nt_wildcard_match(pat, child)) continue;
    /* UTF-16LE name bytes (UTF-8 decode, BMP + surrogate pairs) */
    uint16_t wname[UK_NT_PATH_MAX];
    size_t wn = 0;
    for (const uint8_t *s = (const uint8_t *)child; *s;) {
      uint32_t cp;
      if (*s < 0x80) { cp = *s++; }
      else if ((*s & 0xE0) == 0xC0 && s[1]) {
        cp = ((s[0] & 0x1F) << 6) | (s[1] & 0x3F); s += 2;
      } else if ((*s & 0xF0) == 0xE0 && s[1] && s[2]) {
        cp = ((s[0] & 0x0F) << 12) | ((s[1] & 0x3F) << 6) |
             (s[2] & 0x3F);
        s += 3;
      } else if ((*s & 0xF8) == 0xF0 && s[1] && s[2] && s[3]) {
        cp = ((s[0] & 0x07) << 18) | ((s[1] & 0x3F) << 12) |
             ((s[2] & 0x3F) << 6) | (s[3] & 0x3F);
        s += 4;
      } else { cp = *s++; }
      if (cp >= 0x10000) {
        cp -= 0x10000;
        if (wn + 2 > UK_NT_PATH_MAX) break;
        wname[wn++] = (uint16_t)(0xD800 + (cp >> 10));
        wname[wn++] = (uint16_t)(0xDC00 + (cp & 0x3FF));
      } else {
        if (wn + 1 > UK_NT_PATH_MAX) break;
        wname[wn++] = (uint16_t)cp;
      }
    }
    uint32_t name_bytes = (uint32_t)wn * 2;
    uint32_t entry = hdr + name_bytes;
    uint32_t aligned = (entry + 7) & ~7u;
    if (used + entry > length) {
      if (!wrote) {
        if (iosb) iosb->information = entry;
        return UK_STATUS_BUFFER_TOO_SMALL; /* cursor unadvanced */
      }
      break; /* resume from this entry next call */
    }
    uint8_t *e = out + used;
    memset(e, 0, entry);
    uk_nt_put32(e, 4, (uint32_t)i); /* FileIndex */
    if (info_class == UK_FILE_NAMES_INFORMATION) {
      uk_nt_put32(e, 8, name_bytes);
    } else {
      uk_nt_put64(e, 8, (uint64_t)f->created);
      uk_nt_put64(e, 16, (uint64_t)f->written);
      uk_nt_put64(e, 24, (uint64_t)f->written);
      uk_nt_put64(e, 32, (uint64_t)f->written);
      uk_nt_put64(e, 40, f->is_dir ? 0 : f->size);
      uk_nt_put64(e, 48, f->is_dir ? 0 :
          (f->size + UK_NT_PAGE - 1) & ~(UK_NT_PAGE - 1));
      uk_nt_put32(e, 56, f->is_dir ? UK_FILE_ATTRIBUTE_DIRECTORY
                                   : UK_FILE_ATTRIBUTE_NORMAL);
      uk_nt_put32(e, 60, name_bytes);
      /* Full/Both EaSize at 64 stays 0; Both short name empty */
    }
    memcpy(e + hdr, wname, name_bytes);
    if (wrote) uk_nt_put32(out + last_off, 0, used - last_off);
    last_off = used;
    used += aligned <= length - used ? aligned : entry;
    if (used > length) used = length;
    wrote++;
    o->dir_cursor = i + 1;
    if (return_single_entry) break;
    if (used >= length) break;
  }
  if (!wrote) {
    uk_ntstatus st = was_started ? UK_STATUS_NO_MORE_FILES
                                 : UK_STATUS_NO_SUCH_FILE;
    if (iosb) iosb->status = st;
    return st;
  }
  uk_nt_put32(out + last_off, 0, 0); /* last entry */
  if (iosb) iosb->information = used;
  p->stat_dir_query++;
  return UK_STATUS_SUCCESS;
}

/* ---- service dispatch (stable ukernel ids, see header note) ---- */
static uk_ntstatus uk_nt_syscall(uk_nt_process *p, uint32_t service,
                                 const uint64_t *args) {
  if (!p || !args) return UK_STATUS_INVALID_PARAMETER;
  switch (service) {
    case UK_NT_SVC_CREATE_FILE:
      return uk_nt_create_file(p, (uk_nt_handle *)(uintptr_t)args[0],
          (uint32_t)args[1], (const uk_nt_object_attributes *)
          (uintptr_t)args[2], (uk_nt_io_status_block *)(uintptr_t)args[3],
          (uint32_t)args[4], (uint32_t)args[5], (uint32_t)args[6],
          (uint32_t)args[7]);
    case UK_NT_SVC_READ_FILE:
      return uk_nt_read_file(p, args[0],
          (uk_nt_io_status_block *)(uintptr_t)args[1],
          (void *)(uintptr_t)args[2], (uint32_t)args[3],
          args[4] ? (const int64_t *)(uintptr_t)args[4] : NULL);
    case UK_NT_SVC_WRITE_FILE:
      return uk_nt_write_file(p, args[0],
          (uk_nt_io_status_block *)(uintptr_t)args[1],
          (const void *)(uintptr_t)args[2], (uint32_t)args[3],
          args[4] ? (const int64_t *)(uintptr_t)args[4] : NULL);
    case UK_NT_SVC_CLOSE:
      return uk_nt_close(p, args[0]);
    case UK_NT_SVC_QUERY_INFORMATION_FILE:
      return uk_nt_query_information_file(p, args[0],
          (uk_nt_io_status_block *)(uintptr_t)args[1],
          (void *)(uintptr_t)args[2], (uint32_t)args[3],
          (uint32_t)args[4]);
    case UK_NT_SVC_SET_INFORMATION_FILE:
      return uk_nt_set_information_file(p, args[0],
          (uk_nt_io_status_block *)(uintptr_t)args[1],
          (const void *)(uintptr_t)args[2], (uint32_t)args[3],
          (uint32_t)args[4]);
    case UK_NT_SVC_ALLOCATE_VIRTUAL_MEMORY:
      return uk_nt_allocate_virtual_memory(p, args[0],
          (uint64_t *)(uintptr_t)args[1], (uintptr_t)args[2],
          (uint64_t *)(uintptr_t)args[3], (uint32_t)args[4],
          (uint32_t)args[5]);
    case UK_NT_SVC_FREE_VIRTUAL_MEMORY:
      return uk_nt_free_virtual_memory(p, args[0],
          (uint64_t *)(uintptr_t)args[1],
          (uint64_t *)(uintptr_t)args[2], (uint32_t)args[3]);
    case UK_NT_SVC_PROTECT_VIRTUAL_MEMORY:
      return uk_nt_protect_virtual_memory(p, args[0],
          (uint64_t *)(uintptr_t)args[1],
          (uint64_t *)(uintptr_t)args[2], (uint32_t)args[3],
          (uint32_t *)(uintptr_t)args[4]);
    case UK_NT_SVC_QUERY_VIRTUAL_MEMORY:
      return uk_nt_query_virtual_memory(p, args[0], args[1],
          (uint32_t)args[2], (void *)(uintptr_t)args[3], args[4],
          (uint64_t *)(uintptr_t)args[5]);
    case UK_NT_SVC_TERMINATE_PROCESS:
      return uk_nt_terminate_process(p, args[0], (uk_ntstatus)args[1]);
    case UK_NT_SVC_QUERY_INFORMATION_PROCESS:
      return uk_nt_query_information_process(p, args[0],
          (uint32_t)args[1], (void *)(uintptr_t)args[2],
          (uint32_t)args[3], (uint32_t *)(uintptr_t)args[4]);
    case UK_NT_SVC_DUPLICATE_OBJECT:
      return uk_nt_duplicate_object(p, args[0],
          (uk_nt_handle *)(uintptr_t)args[1], (uint32_t)args[2],
          (int)args[3]);
    case UK_NT_SVC_CREATE_EVENT:
      return uk_nt_create_event(p, (uk_nt_handle *)(uintptr_t)args[0],
          (uint32_t)args[1], (int)args[2], (int)args[3]);
    case UK_NT_SVC_SET_EVENT:
      return uk_nt_set_event(p, args[0],
          (int32_t *)(uintptr_t)args[1]);
    case UK_NT_SVC_RESET_EVENT:
      return uk_nt_reset_event(p, args[0],
          (int32_t *)(uintptr_t)args[1]);
    case UK_NT_SVC_WAIT_FOR_SINGLE_OBJECT:
      return uk_nt_wait_for_single_object(p, args[0], (int)args[1],
          args[2] ? (const int64_t *)(uintptr_t)args[2] : NULL);
    case UK_NT_SVC_DELETE_FILE:
      return uk_nt_delete_file(p,
          (const uk_nt_object_attributes *)(uintptr_t)args[0]);
    case UK_NT_SVC_CREATE_SECTION:
      return uk_nt_create_section(p, (uk_nt_handle *)(uintptr_t)args[0],
          (uint32_t)args[1],
          (const uk_nt_object_attributes *)(uintptr_t)args[2],
          args[3] ? (const uint64_t *)(uintptr_t)args[3] : NULL,
          (uint32_t)args[4], (uint32_t)args[5], args[6]);
    case UK_NT_SVC_MAP_VIEW_OF_SECTION:
      return uk_nt_map_view_of_section(p, args[0], args[1],
          (uint64_t *)(uintptr_t)args[2], (uintptr_t)args[3], args[4],
          args[5] ? (uint64_t *)(uintptr_t)args[5] : NULL,
          (uint64_t *)(uintptr_t)args[6], (uint32_t)args[7],
          (uint32_t)args[8], (uint32_t)args[9]);
    case UK_NT_SVC_UNMAP_VIEW_OF_SECTION:
      return uk_nt_unmap_view_of_section(p, args[0], args[1]);
    case UK_NT_SVC_QUERY_SECTION:
      return uk_nt_query_section(p, args[0], (uint32_t)args[1],
          (void *)(uintptr_t)args[2], args[3],
          args[4] ? (uint64_t *)(uintptr_t)args[4] : NULL);
    case UK_NT_SVC_READ_VIRTUAL_MEMORY:
      return uk_nt_read_virtual_memory(p, args[0], args[1],
          (void *)(uintptr_t)args[2], args[3],
          args[4] ? (uint64_t *)(uintptr_t)args[4] : NULL);
    case UK_NT_SVC_WRITE_VIRTUAL_MEMORY:
      return uk_nt_write_virtual_memory(p, args[0], args[1],
          (const void *)(uintptr_t)args[2], args[3],
          args[4] ? (uint64_t *)(uintptr_t)args[4] : NULL);
    case UK_NT_SVC_FLUSH_BUFFERS_FILE:
      return uk_nt_flush_buffers_file(p, args[0],
          (uk_nt_io_status_block *)(uintptr_t)args[1]);
    case UK_NT_SVC_CREATE_THREAD_EX:
      return uk_nt_create_thread_ex(p, (uk_nt_handle *)(uintptr_t)args[0],
          (uint32_t)args[1],
          (uk_nt_thread_routine)(uintptr_t)args[2],
          (void *)(uintptr_t)args[3], (uint32_t)args[4]);
    case UK_NT_SVC_RESUME_THREAD:
      return uk_nt_resume_thread(p, args[0],
          (uint32_t *)(uintptr_t)args[1]);
    case UK_NT_SVC_TERMINATE_THREAD:
      return uk_nt_terminate_thread(p, args[0], (uk_ntstatus)args[1]);
    case UK_NT_SVC_QUERY_INFORMATION_THREAD:
      return uk_nt_query_information_thread(p, args[0],
          (uint32_t)args[1], (void *)(uintptr_t)args[2],
          (uint32_t)args[3], (uint32_t *)(uintptr_t)args[4]);
    case UK_NT_SVC_OPEN_SECTION:
      return uk_nt_open_section(p, (uk_nt_handle *)(uintptr_t)args[0],
          (uint32_t)args[1],
          (const uk_nt_object_attributes *)(uintptr_t)args[2]);
    case UK_NT_SVC_MAKE_TEMPORARY_OBJECT:
      return uk_nt_make_temporary_object(p, args[0]);
    case UK_NT_SVC_WAIT_FOR_MULTIPLE_OBJECTS:
      return uk_nt_wait_for_multiple_objects(p, (uint32_t)args[0],
          (const uk_nt_handle *)(uintptr_t)args[1], (int)args[2],
          (int)args[3],
          args[4] ? (const int64_t *)(uintptr_t)args[4] : NULL);
    case UK_NT_SVC_CREATE_EVENT_NAMED: /* phase4 */
      return uk_nt_create_event_named(p,
          (uk_nt_handle *)(uintptr_t)args[0], (uint32_t)args[1],
          (const uk_nt_object_attributes *)(uintptr_t)args[2],
          (int)args[3], (int)args[4]);
    case UK_NT_SVC_OPEN_EVENT:
      return uk_nt_open_event(p, (uk_nt_handle *)(uintptr_t)args[0],
          (uint32_t)args[1],
          (const uk_nt_object_attributes *)(uintptr_t)args[2]);
    case UK_NT_SVC_CREATE_MUTANT:
      return uk_nt_create_mutant(p, (uk_nt_handle *)(uintptr_t)args[0],
          (uint32_t)args[1],
          (const uk_nt_object_attributes *)(uintptr_t)args[2],
          (int)args[3]);
    case UK_NT_SVC_OPEN_MUTANT:
      return uk_nt_open_mutant(p, (uk_nt_handle *)(uintptr_t)args[0],
          (uint32_t)args[1],
          (const uk_nt_object_attributes *)(uintptr_t)args[2]);
    case UK_NT_SVC_RELEASE_MUTANT:
      return uk_nt_release_mutant(p, args[0],
          (int32_t *)(uintptr_t)args[1]);
    case UK_NT_SVC_CREATE_SEMAPHORE:
      return uk_nt_create_semaphore(p,
          (uk_nt_handle *)(uintptr_t)args[0], (uint32_t)args[1],
          (const uk_nt_object_attributes *)(uintptr_t)args[2],
          (int32_t)args[3], (int32_t)args[4]);
    case UK_NT_SVC_OPEN_SEMAPHORE:
      return uk_nt_open_semaphore(p,
          (uk_nt_handle *)(uintptr_t)args[0], (uint32_t)args[1],
          (const uk_nt_object_attributes *)(uintptr_t)args[2]);
    case UK_NT_SVC_RELEASE_SEMAPHORE:
      return uk_nt_release_semaphore(p, args[0], (int32_t)args[1],
          (int32_t *)(uintptr_t)args[2]);
    case UK_NT_SVC_QUERY_DIRECTORY_FILE: /* phase5 */
      return uk_nt_query_directory_file(p, args[0],
          (uk_nt_io_status_block *)(uintptr_t)args[1],
          (void *)(uintptr_t)args[2], (uint32_t)args[3],
          (uint32_t)args[4], (int)args[5], (int)args[6],
          args[7] ? (const uk_nt_unicode_string *)(uintptr_t)args[7]
                  : NULL);
    case UK_NT_SVC_SUSPEND_THREAD:
      return uk_nt_suspend_thread(p, args[0],
          (uint32_t *)(uintptr_t)args[1]);
    case UK_NT_SVC_SHARE_NAMESPACE:
      return uk_nt_share_namespace(p,
          (uk_nt_process *)(uintptr_t)args[0]);
    default:
      return UK_STATUS_NOT_IMPLEMENTED; /* loud, never fake success */
  }
}

/*
 * phase2: Win10 19041 x64 NT service number -> stable ukernel id,
 * for the numbers verified in-tree (uk_x86.c NT stub comments:
 * NtReadFile=6 NtWriteFile=8 NtClose=15
 * NtAllocateVirtualMemory=24 NtQueryInformationProcess=25
 * NtFreeVirtualMemory=30 NtQueryVirtualMemory=35
 * NtMapViewOfSection=40 NtUnmapViewOfSection=42
 * NtTerminateProcess=44 NtWriteVirtualMemory=58
 * NtReadVirtualMemory=63 NtCreateSection=74 NtFlushBuffersFile=75
 * NtProtectVirtualMemory=80; phase4 adds NtCreateFile=85 from
 * the public Win10 x64 syscall table, same 1909/19041 column as
 * the in-tree verified numbers above).  Service numbers drift between
 * Windows releases, so this map is version-pinned by name; any
 * other number returns 0 and the caller must fail loudly with
 * STATUS_NOT_IMPLEMENTED, never guess.
 */
static uint32_t __attribute__((unused)) uk_nt_service_from_win10_19041(uint32_t number) {
  switch (number) {
    case 6:  return UK_NT_SVC_READ_FILE;
    case 8:  return UK_NT_SVC_WRITE_FILE;
    case 15: return UK_NT_SVC_CLOSE;
    case 24: return UK_NT_SVC_ALLOCATE_VIRTUAL_MEMORY;
    case 25: return UK_NT_SVC_QUERY_INFORMATION_PROCESS;
    case 30: return UK_NT_SVC_FREE_VIRTUAL_MEMORY;
    case 35: return UK_NT_SVC_QUERY_VIRTUAL_MEMORY;
    case 40: return UK_NT_SVC_MAP_VIEW_OF_SECTION;
    case 42: return UK_NT_SVC_UNMAP_VIEW_OF_SECTION;
    case 44: return UK_NT_SVC_TERMINATE_PROCESS;
    case 58: return UK_NT_SVC_WRITE_VIRTUAL_MEMORY;
    case 63: return UK_NT_SVC_READ_VIRTUAL_MEMORY;
    case 74: return UK_NT_SVC_CREATE_SECTION;
    case 75: return UK_NT_SVC_FLUSH_BUFFERS_FILE;
    case 80: return UK_NT_SVC_PROTECT_VIRTUAL_MEMORY;
    case 85: return UK_NT_SVC_CREATE_FILE; /* phase4 */
    default: return 0;
  }
}
static uk_ntstatus __attribute__((unused)) uk_nt_syscall_win10_19041(uk_nt_process *p,
                                              uint32_t number,
                                              const uint64_t *args) {
  uint32_t svc = uk_nt_service_from_win10_19041(number);
  if (!svc) return UK_STATUS_NOT_IMPLEMENTED;
  return uk_nt_syscall(p, svc, args);
}

#endif /* UK_NT_NATIVE_H */
