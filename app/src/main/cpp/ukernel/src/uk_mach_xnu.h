/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * uk_mach_xnu.h -- iOS/XNU Mach IPC + Mach VM true execution, phase1+2+3.
 *
 * Clean-room from public Darwin/XNU semantics only (trap numbers,
 * mach_msg header layout, kern_return codes, VM protection bits are
 * public ABI facts; no Apple code copied).  This is the C-side true
 * implementation the Python model (tools/ios_xnu_metal_model.py)
 * only modelled: ports with real rights/refcounts, real message
 * queues with copy-in/copy-out, port-right transfer through complex
 * messages, port sets, and a real VM region map with backing store
 * and protection enforcement on guest read/write.
 *
 * Dispatch: Darwin convention x16 < 0 is a Mach trap.  Guest code
 * reaches uk_mach_trap() with the negative trap number; vm_* are
 * MIG RPCs on real Darwin, here exposed as direct calls plus
 * uk_mach_vm_call() op dispatch so a future MIG shim has one entry.
 *
 * Phase2 adds: OOL descriptors (copy-in at send, VM region
 * allocated in the receiver at receive, sender deallocate),
 * dead-name / no-senders notifications, 16384-byte page option
 * (arm64 iOS), and cross-task right transfer via alias entries.
 * Phase3 adds: up to UK_MACH_MAX_OOL OOL descriptors per message,
 * notification sync/previous/cancel, semaphore objects with the
 * -33 signal trap, mach_port_construct/destruct (-51/-52),
 * mach_port_move_member (-48), continuous/approximate time and
 * mach_wait_until poll traps (-89/-90/-91/-60), and voucher-port
 * header validation.
 * Boundaries (honest): single-threaded (waits poll, never block),
 * voucher is a validated port face only (no auxiliary data),
 * OOL source outside the VM map is treated as a host
 * pointer until guest-VA translation lands, not yet wired into the
 * uk_sys_inner hot path.  SELinux policy
 * here is allow-only: would-deny is recorded as a finding and the
 * operation is still granted, per project ruling.  Write/read/
 * delete are fully retained.
 */
#ifndef UK_MACH_XNU_H
#define UK_MACH_XNU_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ---- public kern_return codes (subset) ---- */
#define UK_KERN_SUCCESS            0
#define UK_KERN_INVALID_ADDRESS    1
#define UK_KERN_PROTECTION_FAILURE 2
#define UK_KERN_NO_SPACE           3
#define UK_KERN_INVALID_ARGUMENT   4
#define UK_KERN_FAILURE            5
#define UK_KERN_INVALID_NAME       15
#define UK_KERN_INVALID_RIGHT      17
#define UK_KERN_INVALID_VALUE      18
#define UK_KERN_UREFS_OVERFLOW     19
#define UK_KERN_INVALID_CAPABILITY 20
#define UK_KERN_RIGHT_EXISTS       21
#define UK_KERN_NOT_SUPPORTED      46
#define UK_KERN_OPERATION_TIMED_OUT 49

/* ---- public mach_msg return codes (subset) ---- */
#define UK_MACH_MSG_SUCCESS        0x00000000u
#define UK_MACH_SEND_INVALID_DATA  0x10000002u
#define UK_MACH_SEND_INVALID_DEST  0x10000003u
#define UK_MACH_SEND_TIMED_OUT     0x10000004u
#define UK_MACH_SEND_INVALID_HEADER 0x1000000au
#define UK_MACH_SEND_TOO_LARGE     0x1000000bu
#define UK_MACH_RCV_INVALID_NAME   0x10004002u
#define UK_MACH_RCV_TIMED_OUT      0x10004003u
#define UK_MACH_RCV_TOO_LARGE      0x10004004u
#define UK_MACH_RCV_INVALID_DATA   0x10004008u

#define UK_MACH_SEND_MSG     0x00000001u
#define UK_MACH_RCV_MSG      0x00000002u
#define UK_MACH_SEND_TIMEOUT 0x00000010u
#define UK_MACH_RCV_TIMEOUT  0x00000100u

/* message bits: disposition in low byte pair, complex flag */
#define UK_MACH_MSGH_BITS_COMPLEX   0x80000000u
#define UK_MACH_MSGH_BITS_REMOTE(b) ((b) & 0xffu)
#define UK_MACH_MSGH_BITS_LOCAL(b)  (((b) >> 8) & 0xffu)
#define UK_MACH_MSG_TYPE_MOVE_RECEIVE   16
#define UK_MACH_MSG_TYPE_MOVE_SEND      17
#define UK_MACH_MSG_TYPE_MOVE_SEND_ONCE 18
#define UK_MACH_MSG_TYPE_COPY_SEND      19
#define UK_MACH_MSG_TYPE_MAKE_SEND      20
#define UK_MACH_MSG_TYPE_MAKE_SEND_ONCE 21
#define UK_MACH_MSG_TYPE_COPY_RECEIVE   22

#define UK_MACH_PORT_NULL 0u
#define UK_MACH_PORT_DEAD 0xffffffffu

/* port right kinds for mach_port_allocate / insert_right */
#define UK_MACH_PORT_RIGHT_RECEIVE   0
#define UK_MACH_PORT_RIGHT_SEND      1
#define UK_MACH_PORT_RIGHT_SEND_ONCE 2
#define UK_MACH_PORT_RIGHT_PORT_SET  3
#define UK_MACH_PORT_RIGHT_DEAD_NAME 4

/* VM protection / flags (public bits) */
#define UK_VM_PROT_NONE    0
#define UK_VM_PROT_READ    1
#define UK_VM_PROT_WRITE   2
#define UK_VM_PROT_EXECUTE 4
#define UK_VM_PROT_ALL     7
#define UK_VM_FLAGS_FIXED    0x0000
#define UK_VM_FLAGS_ANYWHERE 0x0001
#define UK_VM_INHERIT_SHARE 0
#define UK_VM_INHERIT_COPY  1
#define UK_VM_INHERIT_NONE  2

#define UK_MACH_PAGE_SIZE 4096u
#define UK_MACH_MAX_PORTS 256
#define UK_MACH_MAX_REGIONS 256
#define UK_MACH_QUEUE_DEPTH 16
#define UK_MACH_MAX_OOL 4 /* phase3: OOL descriptors per message */
#define UK_MACH_MSG_MAX 8192u
#define UK_MACH_VM_BASE 0x100000000ull
#define UK_MACH_VM_LIMIT 0x8000000000ull

typedef uint32_t uk_mach_port_t;
typedef int32_t uk_kern_return_t;

/* mach_msg_header_t public layout: 24 bytes */
typedef struct {
    uint32_t msgh_bits;
    uint32_t msgh_size;
    uk_mach_port_t msgh_remote_port;
    uk_mach_port_t msgh_local_port;
    uint32_t msgh_voucher_port;
    int32_t msgh_id;
} uk_mach_msg_header_t;

/* mach_msg_port_descriptor_t public layout: 12 bytes */
typedef struct {
    uk_mach_port_t name;
    uint32_t pad1;
    uint32_t disposition_type; /* disposition | type<<8 | pad<<16 */
} uk_mach_msg_port_descriptor_t;
#define UK_MACH_MSG_PORT_DESCRIPTOR 0
#define UK_MACH_MSG_OOL_DESCRIPTOR 1
#define UK_MACH_MSG_OOL_PORTS_DESCRIPTOR 2 /* phase4 */
#define UK_MACH_OOL_PORTS_MAX 64 /* phase4: names per descriptor */
#define UK_MACH_VOUCHER_RECIPE_MAX 1024 /* phase4 */
#define UK_MACH_MSG_PHYSICAL_COPY 0
#define UK_MACH_MSG_VIRTUAL_COPY 1
#define UK_MACH_MSG_ALLOCATE_COPY 2
/* notification ids (public mach_notify values) */
#define UK_MACH_NOTIFY_PORT_DELETED 70
#define UK_MACH_NOTIFY_PORT_DESTROYED 71
#define UK_MACH_NOTIFY_NO_SENDERS 72
#define UK_MACH_NOTIFY_SEND_POSSIBLE 73
#define UK_MACH_NOTIFY_DEAD_NAME 74

/* mach_msg_ool_descriptor_t public layout: 16 bytes.
 * packed: deallocate | copy<<8 | pad<<16 | type<<24 */
typedef struct {
    uint64_t address;
    uint32_t size;
    uint32_t packed;
} uk_mach_msg_ool_descriptor_t;

typedef struct {
    uint32_t size;
    uint8_t data[UK_MACH_MSG_MAX];
    /* phase3 OOL side stores (up to UK_MACH_MAX_OOL per message) */
    uint8_t *ool[UK_MACH_MAX_OOL];
    uint32_t ool_size[UK_MACH_MAX_OOL], ool_offset[UK_MACH_MAX_OOL];
    int ool_count;
} uk_mach_queued_msg;

typedef struct {
    int used;
    uk_mach_port_t name;
    /* 0 port, 1 port set, 2 dead name, 3 alias, 4 semaphore,
     * 5 voucher (phase3), 6 semaphore set (phase5) */
    int kind;
    int recv_refs;      /* 0 or 1: receive right is unique */
    int send_refs;
    int send_once_refs;
    int members[UK_MACH_MAX_PORTS]; /* port set: indices, -1 end */
    int member_count;
    uk_mach_queued_msg queue[UK_MACH_QUEUE_DEPTH];
    int q_head, q_count;
    int queue_limit;
    /* phase2 notifications: notify port names, 0 = none */
    uk_mach_port_t dead_notify, nosenders_notify;
    /* phase2 cross-task alias (kind 3): real entry in another task */
    void *alias_task;
    int alias_idx;
    /* phase3: construct context + semaphore count */
    uint64_t context;
    int sem_count;
    /* phase4: semaphore poll waiters + voucher recipe data */
    int sem_waiters;
    uint8_t *voucher_recipe;
    uint32_t voucher_recipe_len;
    /* phase7: make-send count + next receive sequence number */
    int mscount;
    uint32_t seqno;
    /* phase8: guard context (0 = unguarded) + strict flag +
     * allocate_qos preallocated-message count */
    uint64_t guard_context;
    int guard_strict;
    int qos_prealloc;
} uk_mach_port_entry;

typedef struct {
    int used;
    uint64_t addr, size;
    int prot, max_prot, inherit;
    uint8_t *backing; /* real host backing store, zero-filled */
} uk_mach_vm_region;

/* phase10: one exception-port registration (index = EXC_* type) */
typedef struct {
    uk_mach_port_t port;
    uint32_t behavior;
    int flavor;
} uk_mach_exc_entry;

typedef struct {
    uk_mach_port_entry ports[UK_MACH_MAX_PORTS];
    uk_mach_vm_region regions[UK_MACH_MAX_REGIONS];
    uk_mach_port_t next_name;
    uk_mach_port_t task_self, thread_self, host_self;
    uint64_t vm_next; /* anywhere-allocation cursor */
    /* audit ledger */
    uint64_t n_trap, n_send, n_recv, n_alloc_port, n_insert_right;
    uint64_t n_vm_alloc, n_vm_dealloc, n_vm_protect, n_vm_map;
    uint64_t n_selinux_findings; /* would-deny, still granted */
    uint64_t n_dead_sends, n_timeouts;
    uint64_t n_ool, n_notify, n_xfer;
    uint64_t n_sem, n_construct, n_voucher; /* phase3 */
    uint64_t n_mig, n_mig_unsupported; /* phase5 MIG shim */
    uint64_t n_guard, n_guard_violations; /* phase8 guard ledger */
    /* phase9: task special ports (index = which, 1..10),
     * suspend count, terminated flag, task-op ledger */
    uk_mach_port_t special_ports[11];
    int suspend_count;
    int terminated;
    uint64_t n_task;
    /* phase10: host/thread ledgers, thread suspend/terminate
     * ledger, thread special ports (1..3), clock service ports
     * (0 system, 1 calendar), task/thread exception ports */
    uint64_t n_host, n_thread, n_exc;
    int thread_suspend_count;
    int thread_terminated;
    uk_mach_port_t thread_special_ports[4];
    uk_mach_port_t clock_ports[2];
    uk_mach_exc_entry task_exc[14];
    uk_mach_exc_entry thread_exc[14];
    uint32_t page_size; /* 4096 default, 16384 arm64 iOS */
} uk_mach_task;

/* SELinux allow-only: record finding, always grant. */
static inline int uk_mach_selinux_grant(uk_mach_task *t, int would_deny) {
    if (would_deny) t->n_selinux_findings++;
    return 1;
}

static uk_mach_port_entry *uk_mach_find(uk_mach_task *t, uk_mach_port_t name) {
    int i;
    if (name == UK_MACH_PORT_NULL || name == UK_MACH_PORT_DEAD) return NULL;
    for (i = 0; i < UK_MACH_MAX_PORTS; i++)
        if (t->ports[i].used && t->ports[i].name == name) return &t->ports[i];
    return NULL;
}

static uk_mach_port_entry *uk_mach_new_entry(uk_mach_task *t, int kind) {
    int i;
    for (i = 0; i < UK_MACH_MAX_PORTS; i++) {
        if (!t->ports[i].used) {
            uk_mach_port_entry *e = &t->ports[i];
            memset(e, 0, sizeof(*e));
            e->used = 1;
            e->kind = kind;
            /* phase7: skip names taken via allocate_name/rename */
            while (uk_mach_find(t, t->next_name)) t->next_name += 4;
            e->name = t->next_name;
            t->next_name += 4;
            e->queue_limit = UK_MACH_QUEUE_DEPTH;
            return e;
        }
    }
    return NULL;
}

static void uk_mach_task_init(uk_mach_task *t) {
    uk_mach_port_entry *e;
    memset(t, 0, sizeof(*t));
    t->next_name = 0x103;
    t->page_size = UK_MACH_PAGE_SIZE;
    t->vm_next = UK_MACH_VM_BASE;
    e = uk_mach_new_entry(t, 0); e->recv_refs = 1; e->send_refs = 1;
    t->task_self = e->name;
    e = uk_mach_new_entry(t, 0); e->recv_refs = 1; e->send_refs = 1;
    t->thread_self = e->name;
    e = uk_mach_new_entry(t, 0); e->recv_refs = 1; e->send_refs = 1;
    t->host_self = e->name;
    /* phase9: kernel/name special ports are task_self, host
     * special port is host_self; bootstrap etc. start NULL */
    t->special_ports[1] = t->task_self;
    t->special_ports[2] = t->host_self;
    t->special_ports[3] = t->task_self;
    /* phase10: thread kernel special port is thread_self */
    t->thread_special_ports[1] = t->thread_self;
}

/* phase2: 16384 is the arm64 iOS page; 4096 stays the default. */
static uk_kern_return_t __attribute__((unused)) uk_mach_task_init_ex(uk_mach_task *t,
        uint32_t page_size) {
    if (page_size != 4096 && page_size != 16384)
        return UK_KERN_INVALID_VALUE;
    uk_mach_task_init(t);
    t->page_size = page_size;
    return UK_KERN_SUCCESS;
}

static void uk_mach_task_destroy(uk_mach_task *t) {
    int i;
    for (i = 0; i < UK_MACH_MAX_PORTS; i++) {
        int j;
        if (!t->ports[i].used) continue;
        for (j = 0; j < UK_MACH_QUEUE_DEPTH; j++) {
            int k;
            for (k = 0; k < UK_MACH_MAX_OOL; k++)
                free(t->ports[i].queue[j].ool[k]);
        }
        free(t->ports[i].voucher_recipe); /* phase4 */
    }
    for (i = 0; i < UK_MACH_MAX_REGIONS; i++)
        if (t->regions[i].used) free(t->regions[i].backing);
    memset(t, 0, sizeof(*t));
}

/* phase2: resolve a cross-task alias entry to the real entry. */
static uk_mach_port_entry *uk_mach_resolve(uk_mach_port_entry *e) {
    if (e && e->kind == 3 && e->alias_task)
        return &((uk_mach_task *)e->alias_task)->ports[e->alias_idx];
    return e;
}

/* phase2: drop queued messages, freeing OOL side stores. */
static void uk_mach_clear_queue(uk_mach_port_entry *e) {
    int j;
    for (j = 0; j < UK_MACH_QUEUE_DEPTH; j++) {
        int k;
        for (k = 0; k < UK_MACH_MAX_OOL; k++) {
            free(e->queue[j].ool[k]);
            e->queue[j].ool[k] = NULL;
        }
        e->queue[j].ool_count = 0;
    }
    e->q_count = 0; e->q_head = 0;
}

/* phase8: a guarded receive right refuses unexpected teardown
 * (deallocate / plain destruct / receive-ref drop / rename)
 * loudly with INVALID_VALUE and a ledger count, instead of the
 * EXC_GUARD fault a real kernel raises (registered boundary:
 * no exception delivery in this single-threaded face). */
static uk_kern_return_t uk_mach_guard_block(uk_mach_task *t,
                                            uk_mach_port_entry *e) {
    if (e && e->guard_context) {
        t->n_guard_violations++;
        return UK_KERN_INVALID_VALUE;
    }
    return UK_KERN_SUCCESS;
}

/* phase2: kernel-generated notification message to a notify port.
 * Header + subject port name; dropped (counted) if queue full. */
static void uk_mach_notify_deliver(uk_mach_task *t,
        uk_mach_port_t notify_name, int32_t notify_id,
        uk_mach_port_t subject) {
    uk_mach_port_entry *dst, *real;
    uk_mach_queued_msg *slot;
    uk_mach_msg_header_t hdr;
    if (!notify_name) return;
    dst = uk_mach_find(t, notify_name);
    if (!dst) return;
    real = uk_mach_resolve(dst);
    if (!real->used || real->kind != 0 || real->recv_refs == 0) return;
    if (real->q_count >= real->queue_limit) return;
    slot = &real->queue[(real->q_head + real->q_count) %
                        UK_MACH_QUEUE_DEPTH];
    memset(slot->data, 0, 28);
    memset(&hdr, 0, sizeof(hdr));
    hdr.msgh_bits = UK_MACH_MSG_TYPE_COPY_SEND;
    hdr.msgh_size = 28;
    hdr.msgh_remote_port = notify_name;
    hdr.msgh_id = notify_id;
    memcpy(slot->data, &hdr, sizeof(hdr));
    memcpy(slot->data + sizeof(hdr), &subject, 4);
    slot->size = 28;
    memset(slot->ool, 0, sizeof(slot->ool)); slot->ool_count = 0;
    real->q_count++;
    t->n_notify++;
}

/* mach_port_request_notification(task, name, variant, sync, notify,
 * &previous): DEAD_NAME fires when the receive right dies,
 * NO_SENDERS when the last send right goes away while receive
 * stays alive.  Phase3: previous registration is returned, a NULL
 * notify cancels, and sync=1 delivers immediately when the
 * condition already holds (public sync semantics). */
static uk_kern_return_t __attribute__((unused))
uk_mach_port_request_notification_ex(
        uk_mach_task *t, uk_mach_port_t task, uk_mach_port_t name,
        int variant, int sync, uk_mach_port_t notify_name,
        uk_mach_port_t *previous) {
    uk_mach_port_entry *e, *n;
    uk_mach_port_t *slot;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    if (variant != UK_MACH_NOTIFY_DEAD_NAME &&
        variant != UK_MACH_NOTIFY_NO_SENDERS)
        return UK_KERN_INVALID_VALUE;
    e = uk_mach_find(t, name);
    if (!e) return UK_KERN_INVALID_NAME;
    if (notify_name != UK_MACH_PORT_NULL) {
        n = uk_mach_find(t, notify_name);
        if (!n || uk_mach_resolve(n)->recv_refs == 0)
            return UK_KERN_INVALID_NAME;
    }
    slot = variant == UK_MACH_NOTIFY_DEAD_NAME ? &e->dead_notify
                                               : &e->nosenders_notify;
    if (previous) *previous = *slot;
    *slot = notify_name;
    if (sync && notify_name != UK_MACH_PORT_NULL) {
        int holds = variant == UK_MACH_NOTIFY_DEAD_NAME
            ? (e->kind == 2 || e->recv_refs == 0)
            : (e->recv_refs > 0 && e->send_refs == 0);
        if (holds)
            uk_mach_notify_deliver(t, notify_name, variant, e->name);
    }
    return UK_KERN_SUCCESS;
}

static uk_kern_return_t __attribute__((unused)) uk_mach_port_request_notification(
        uk_mach_task *t, uk_mach_port_t task, uk_mach_port_t name,
        int variant, uk_mach_port_t notify_name) {
    return uk_mach_port_request_notification_ex(t, task, name, variant,
                                                0, notify_name, NULL);
}

/* phase2 cross-task right transfer: dst gains an alias entry
 * naming the real port in src; send through the alias enqueues
 * on the real queue, receive through a moved-receive alias
 * dequeues from it.  MOVE_SEND consumes the sender's right. */
static uk_kern_return_t __attribute__((unused)) uk_mach_transfer_right(uk_mach_task *src,
        uk_mach_task *dst, uk_mach_port_t name, int disposition,
        uk_mach_port_t *out) {
    uk_mach_port_entry *e, *a;
    if (!out) return UK_KERN_INVALID_ARGUMENT;
    e = uk_mach_find(src, name);
    if (!e || e->kind == 2) return UK_KERN_INVALID_NAME;
    e = uk_mach_resolve(e);
    switch (disposition) {
    case UK_MACH_MSG_TYPE_MOVE_SEND:
    case UK_MACH_MSG_TYPE_COPY_SEND:
        if (e->send_refs == 0) return UK_KERN_INVALID_RIGHT;
        break;
    case UK_MACH_MSG_TYPE_MAKE_SEND:
    case UK_MACH_MSG_TYPE_MAKE_SEND_ONCE:
    case UK_MACH_MSG_TYPE_MOVE_RECEIVE:
        if (e->recv_refs == 0) return UK_KERN_INVALID_RIGHT;
        break;
    case UK_MACH_MSG_TYPE_MOVE_SEND_ONCE:
        if (e->send_once_refs == 0) return UK_KERN_INVALID_RIGHT;
        break;
    default:
        return UK_KERN_INVALID_VALUE;
    }
    a = uk_mach_new_entry(dst, 3);
    if (!a) return UK_KERN_NO_SPACE;
    a->alias_task = src;
    a->alias_idx = (int)(e - src->ports);
    if (disposition == UK_MACH_MSG_TYPE_MOVE_RECEIVE) {
        a->recv_refs = 1;
        e->recv_refs = 0; /* queue survives under the alias holder */
    } else if (disposition == UK_MACH_MSG_TYPE_MAKE_SEND_ONCE ||
               disposition == UK_MACH_MSG_TYPE_MOVE_SEND_ONCE) {
        a->send_once_refs = 1;
        if (disposition == UK_MACH_MSG_TYPE_MOVE_SEND_ONCE)
            e->send_once_refs--;
    } else {
        a->send_refs = 1;
        if (disposition == UK_MACH_MSG_TYPE_MOVE_SEND)
            e->send_refs--;
    }
    src->n_xfer++; dst->n_xfer++;
    *out = a->name;
    return UK_KERN_SUCCESS;
}

/* ---- port rights ---- */

/* mach_port_allocate(task, right, &name): RECEIVE or PORT_SET */
static uk_kern_return_t uk_mach_port_allocate(uk_mach_task *t,
        uk_mach_port_t task, int right, uk_mach_port_t *out) {
    uk_mach_port_entry *e;
    if (!out) return UK_KERN_INVALID_ARGUMENT;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    if (right != UK_MACH_PORT_RIGHT_RECEIVE &&
        right != UK_MACH_PORT_RIGHT_PORT_SET)
        return UK_KERN_INVALID_VALUE;
    e = uk_mach_new_entry(t, right == UK_MACH_PORT_RIGHT_PORT_SET ? 1 : 0);
    if (!e) return UK_KERN_NO_SPACE;
    if (right == UK_MACH_PORT_RIGHT_RECEIVE) e->recv_refs = 1;
    t->n_alloc_port++;
    *out = e->name;
    return UK_KERN_SUCCESS;
}

/* mach_port_insert_right(task, name, poly): make a send/send-once
 * right for a port whose receive right we hold.  poly is a
 * MACH_MSG_TYPE_MAKE_SEND / MAKE_SEND_ONCE disposition. */
static uk_kern_return_t uk_mach_port_insert_right(uk_mach_task *t,
        uk_mach_port_t task, uk_mach_port_t name, int poly) {
    uk_mach_port_entry *e;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    e = uk_mach_find(t, name);
    if (!e) return UK_KERN_INVALID_NAME;
    if (e->kind == 2) return UK_KERN_INVALID_RIGHT; /* dead name */
    if (poly == UK_MACH_MSG_TYPE_MAKE_SEND) {
        if (e->recv_refs == 0 && e->send_refs == 0)
            return UK_KERN_INVALID_RIGHT;
        e->send_refs++;
    } else if (poly == UK_MACH_MSG_TYPE_MAKE_SEND_ONCE) {
        if (e->recv_refs == 0) return UK_KERN_INVALID_RIGHT;
        e->send_once_refs++;
    } else {
        return UK_KERN_INVALID_VALUE;
    }
    t->n_insert_right++;
    return UK_KERN_SUCCESS;
}

/* mach_port_mod_refs(task, name, right, delta) */
static uk_kern_return_t uk_mach_port_mod_refs(uk_mach_task *t,
        uk_mach_port_t task, uk_mach_port_t name, int right, int delta) {
    uk_mach_port_entry *e;
    int *refs;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    e = uk_mach_find(t, name);
    if (!e) return UK_KERN_INVALID_NAME;
    switch (right) {
    case UK_MACH_PORT_RIGHT_RECEIVE: refs = &e->recv_refs; break;
    case UK_MACH_PORT_RIGHT_SEND: refs = &e->send_refs; break;
    case UK_MACH_PORT_RIGHT_SEND_ONCE: refs = &e->send_once_refs; break;
    default: return UK_KERN_INVALID_VALUE;
    }
    if (delta > 0 && *refs == 0) return UK_KERN_INVALID_RIGHT;
    if (*refs + delta < 0) return UK_KERN_INVALID_VALUE;
    if (right == UK_MACH_PORT_RIGHT_RECEIVE && delta < 0) {
        uk_kern_return_t grc = uk_mach_guard_block(t, e);
        if (grc != UK_KERN_SUCCESS) return grc;
    }
    {
        int was_send = e->send_refs;
        *refs += delta;
        if (right == UK_MACH_PORT_RIGHT_SEND && was_send > 0 &&
            e->send_refs == 0 && e->recv_refs > 0)
            uk_mach_notify_deliver(t, e->nosenders_notify,
                                   UK_MACH_NOTIFY_NO_SENDERS, e->name);
    }
    if (right == UK_MACH_PORT_RIGHT_RECEIVE && *refs == 0) {
        /* receive right gone: queued messages die with the port,
         * remaining send rights become a dead name. */
        uk_mach_notify_deliver(t, e->dead_notify,
                               UK_MACH_NOTIFY_DEAD_NAME, e->name);
        uk_mach_clear_queue(e);
        if (e->send_refs == 0 && e->send_once_refs == 0) e->used = 0;
        else e->kind = 2;
    }
    return UK_KERN_SUCCESS;
}

/* mach_port_deallocate(task, name): drop one user reference set. */
static uk_kern_return_t uk_mach_port_deallocate(uk_mach_task *t,
        uk_mach_port_t task, uk_mach_port_t name) {
    uk_mach_port_entry *e;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    if (name == t->task_self || name == t->thread_self ||
        name == t->host_self)
        return UK_KERN_INVALID_RIGHT; /* self ports are not droppable */
    e = uk_mach_find(t, name);
    if (!e) return UK_KERN_INVALID_NAME;
    if (e->kind == 0 && e->recv_refs > 0) {
        uk_kern_return_t grc = uk_mach_guard_block(t, e);
        if (grc != UK_KERN_SUCCESS) return grc;
    }
    if (e->kind == 1) { e->used = 0; return UK_KERN_SUCCESS; }
    if (e->kind == 3) { e->used = 0; return UK_KERN_SUCCESS; }
    if (e->kind == 4 || e->kind == 5 || e->kind == 6) {
        /* semaphore / voucher / semaphore set (phase5) */
        free(e->voucher_recipe); e->voucher_recipe = NULL;
        e->voucher_recipe_len = 0;
        e->used = 0; return UK_KERN_SUCCESS;
    }
    {
        int was_send = e->send_refs, had_recv = e->recv_refs > 0;
        if (e->send_refs > 0) e->send_refs--;
        if (e->send_once_refs > 0) e->send_once_refs--;
        if (had_recv) {
            uk_mach_notify_deliver(t, e->dead_notify,
                                   UK_MACH_NOTIFY_DEAD_NAME, e->name);
            e->recv_refs = 0;
            uk_mach_clear_queue(e);
        } else if (was_send > 0 && e->send_refs == 0) {
            uk_mach_notify_deliver(t, e->nosenders_notify,
                                   UK_MACH_NOTIFY_NO_SENDERS, e->name);
        }
    }
    if (e->recv_refs == 0 && e->send_refs == 0 && e->send_once_refs == 0)
        e->used = 0;
    else if (e->recv_refs == 0)
        e->kind = 2; /* dead name remains for send holders */
    return UK_KERN_SUCCESS;
}

/* mach_port_insert_member / extract_member (port sets) */
static uk_kern_return_t uk_mach_port_insert_member(uk_mach_task *t,
        uk_mach_port_t task, uk_mach_port_t name, uk_mach_port_t pset) {
    uk_mach_port_entry *e, *s;
    int i;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    e = uk_mach_find(t, name); s = uk_mach_find(t, pset);
    if (!e || !s) return UK_KERN_INVALID_NAME;
    if (s->kind != 1 || e->kind != 0 || e->recv_refs == 0)
        return UK_KERN_INVALID_RIGHT;
    for (i = 0; i < s->member_count; i++)
        if (s->members[i] == (int)(e - t->ports))
            return UK_KERN_RIGHT_EXISTS;
    if (s->member_count >= UK_MACH_MAX_PORTS) return UK_KERN_NO_SPACE;
    s->members[s->member_count++] = (int)(e - t->ports);
    return UK_KERN_SUCCESS;
}

static uk_kern_return_t uk_mach_port_extract_member(uk_mach_task *t,
        uk_mach_port_t task, uk_mach_port_t name, uk_mach_port_t pset) {
    uk_mach_port_entry *e, *s;
    int i;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    e = uk_mach_find(t, name); s = uk_mach_find(t, pset);
    if (!e || !s) return UK_KERN_INVALID_NAME;
    for (i = 0; i < s->member_count; i++) {
        if (s->members[i] == (int)(e - t->ports)) {
            memmove(&s->members[i], &s->members[i + 1],
                    (size_t)(s->member_count - i - 1) * sizeof(int));
            s->member_count--;
            return UK_KERN_SUCCESS;
        }
    }
    return UK_KERN_INVALID_RIGHT;
}

/* ---- phase3: semaphore / construct / destruct / move / voucher ---- */

/* semaphore_create(task, policy, value, &sem): a real counted
 * object; wait polls (single-threaded, never blocks). */
static uk_kern_return_t __attribute__((unused)) uk_mach_semaphore_create(
        uk_mach_task *t, uk_mach_port_t task, int policy, int value,
        uk_mach_port_t *out) {
    uk_mach_port_entry *e;
    if (!out) return UK_KERN_INVALID_ARGUMENT;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    if (policy < 0 || policy > 2 || value < 0)
        return UK_KERN_INVALID_VALUE;
    e = uk_mach_new_entry(t, 4);
    if (!e) return UK_KERN_NO_SPACE;
    e->recv_refs = 1; e->send_refs = 1; e->sem_count = value;
    e->context = (uint64_t)policy;
    t->n_sem++;
    *out = e->name;
    return UK_KERN_SUCCESS;
}

static uk_kern_return_t __attribute__((unused)) uk_mach_semaphore_signal(
        uk_mach_task *t, uk_mach_port_t name) {
    uk_mach_port_entry *e = uk_mach_find(t, name);
    if (!e) return UK_KERN_INVALID_NAME;
    if (e->kind != 4) return UK_KERN_INVALID_RIGHT;
    e->sem_count++;
    t->n_sem++;
    return UK_KERN_SUCCESS;
}

static uk_kern_return_t __attribute__((unused)) uk_mach_semaphore_wait(
        uk_mach_task *t, uk_mach_port_t name) {
    uk_mach_port_entry *e = uk_mach_find(t, name);
    if (!e) return UK_KERN_INVALID_NAME;
    if (e->kind != 4) return UK_KERN_INVALID_RIGHT;
    if (e->sem_count == 0) return UK_KERN_OPERATION_TIMED_OUT;
    e->sem_count--;
    return UK_KERN_SUCCESS;
}

/* phase4: semaphore_timedwait(task sem, deadline mach-absolute ns):
 * poll semantics -- a counted unit is consumed at once; an empty
 * semaphore records a waiter and reports TIMED_OUT instead of
 * blocking the single thread (registered boundary, same as wait). */
static uk_kern_return_t __attribute__((unused))
uk_mach_semaphore_timedwait(uk_mach_task *t, uk_mach_port_t name,
                            uint64_t deadline_ns) {
    uk_mach_port_entry *e = uk_mach_find(t, name);
    (void)deadline_ns;
    if (!e) return UK_KERN_INVALID_NAME;
    if (e->kind != 4) return UK_KERN_INVALID_RIGHT;
    if (e->sem_count == 0) {
        e->sem_waiters++;
        t->n_sem++;
        return UK_KERN_OPERATION_TIMED_OUT;
    }
    e->sem_count--;
    return UK_KERN_SUCCESS;
}

/* phase4: semaphore_signal_all: wake every recorded poll waiter
 * (one unit each, minimum one unit when none recorded), so each
 * waiter can consume on its next wait. */
static uk_kern_return_t __attribute__((unused))
uk_mach_semaphore_signal_all(uk_mach_task *t, uk_mach_port_t name) {
    uk_mach_port_entry *e = uk_mach_find(t, name);
    if (!e) return UK_KERN_INVALID_NAME;
    if (e->kind != 4) return UK_KERN_INVALID_RIGHT;
    e->sem_count += e->sem_waiters > 0 ? e->sem_waiters : 1;
    e->sem_waiters = 0;
    t->n_sem++;
    return UK_KERN_SUCCESS;
}

/* mach_port_construct(task, options, queue_limit, context, &name):
 * receive right with an explicit queue limit and context word.
 * phase8: public mach_port_options bits CONTEXT_AS_GUARD /
 * QLIMIT / INSERT_SEND_RIGHT / STRICT are honoured (guard takes
 * the context word, STRICT requires GUARD); every other bit is
 * rejected loudly, never silently ignored. */
#define UK_MACH_PORT_OPTION_NONE            0u
#define UK_MACH_PORT_OPTION_CONTEXT_AS_GUARD 0x01u
#define UK_MACH_PORT_OPTION_QLIMIT           0x02u
#define UK_MACH_PORT_OPTION_INSERT_SEND_RIGHT 0x10u
#define UK_MACH_PORT_OPTION_STRICT           0x20u
static uk_kern_return_t __attribute__((unused)) uk_mach_port_construct(
        uk_mach_task *t, uk_mach_port_t task, uint32_t options,
        int queue_limit, uint64_t context, uk_mach_port_t *out) {
    uk_mach_port_entry *e;
    if (!out) return UK_KERN_INVALID_ARGUMENT;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    if (options & ~(UK_MACH_PORT_OPTION_CONTEXT_AS_GUARD |
                    UK_MACH_PORT_OPTION_QLIMIT |
                    UK_MACH_PORT_OPTION_INSERT_SEND_RIGHT |
                    UK_MACH_PORT_OPTION_STRICT))
        return UK_KERN_INVALID_VALUE;
    if ((options & UK_MACH_PORT_OPTION_STRICT) &&
        !(options & UK_MACH_PORT_OPTION_CONTEXT_AS_GUARD))
        return UK_KERN_INVALID_VALUE;
    if ((options & UK_MACH_PORT_OPTION_CONTEXT_AS_GUARD) && !context)
        return UK_KERN_INVALID_VALUE;
    if (queue_limit < 1 || queue_limit > UK_MACH_QUEUE_DEPTH)
        return UK_KERN_INVALID_VALUE;
    e = uk_mach_new_entry(t, 0);
    if (!e) return UK_KERN_NO_SPACE;
    e->recv_refs = 1;
    e->queue_limit = queue_limit;
    e->context = context;
    if (options & UK_MACH_PORT_OPTION_CONTEXT_AS_GUARD) {
        e->guard_context = context;
        e->guard_strict =
            (options & UK_MACH_PORT_OPTION_STRICT) ? 1 : 0;
        t->n_guard++;
    }
    if (options & UK_MACH_PORT_OPTION_INSERT_SEND_RIGHT)
        e->send_refs = 1;
    t->n_construct++;
    *out = e->name;
    return UK_KERN_SUCCESS;
}

/* mach_port_destruct(task, name, srights): the caller states how
 * many send rights it believes exist; a mismatch is rejected
 * before anything is torn down (public guard semantics). */
static uk_kern_return_t __attribute__((unused)) uk_mach_port_destruct(
        uk_mach_task *t, uk_mach_port_t task, uk_mach_port_t name,
        int srights) {
    uk_mach_port_entry *e;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    if (name == t->task_self || name == t->thread_self ||
        name == t->host_self)
        return UK_KERN_INVALID_RIGHT;
    e = uk_mach_find(t, name);
    if (!e) return UK_KERN_INVALID_NAME;
    if (e->kind != 0 && e->kind != 2) return UK_KERN_INVALID_RIGHT;
    {
        uk_kern_return_t grc = uk_mach_guard_block(t, e);
        if (grc != UK_KERN_SUCCESS) return grc;
    }
    if (srights < 0 || srights != e->send_refs)
        return UK_KERN_INVALID_VALUE;
    if (e->recv_refs > 0) {
        uk_mach_notify_deliver(t, e->dead_notify,
                               UK_MACH_NOTIFY_DEAD_NAME, e->name);
        e->recv_refs = 0;
        uk_mach_clear_queue(e);
    }
    e->send_refs = 0;
    if (e->send_once_refs == 0) e->used = 0;
    else e->kind = 2;
    return UK_KERN_SUCCESS;
}

/* mach_port_move_member(task, name, after, before): move a receive
 * right between port sets; either set may be NULL.  Both sets are
 * validated before any mutation. */
static uk_kern_return_t __attribute__((unused)) uk_mach_port_move_member(
        uk_mach_task *t, uk_mach_port_t task, uk_mach_port_t name,
        uk_mach_port_t after, uk_mach_port_t before) {
    uk_mach_port_entry *e, *a = NULL, *b = NULL;
    int i, in_before = 0, in_after = 0;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    e = uk_mach_find(t, name);
    if (!e) return UK_KERN_INVALID_NAME;
    if (e->kind != 0 || e->recv_refs == 0) return UK_KERN_INVALID_RIGHT;
    if (after != UK_MACH_PORT_NULL) {
        a = uk_mach_find(t, after);
        if (!a) return UK_KERN_INVALID_NAME;
        if (a->kind != 1) return UK_KERN_INVALID_RIGHT;
    }
    if (before != UK_MACH_PORT_NULL) {
        b = uk_mach_find(t, before);
        if (!b) return UK_KERN_INVALID_NAME;
        if (b->kind != 1) return UK_KERN_INVALID_RIGHT;
    }
    if (b) for (i = 0; i < b->member_count; i++)
        if (b->members[i] == (int)(e - t->ports)) in_before = 1;
    if (a) for (i = 0; i < a->member_count; i++)
        if (a->members[i] == (int)(e - t->ports)) in_after = 1;
    if (b && !in_before) return UK_KERN_INVALID_RIGHT;
    if (a && in_after && a != b) return UK_KERN_RIGHT_EXISTS;
    if (b && a != b)
        uk_mach_port_extract_member(t, task, name, before);
    if (a && a != b)
        return uk_mach_port_insert_member(t, task, name, after);
    return UK_KERN_SUCCESS;
}

/* Voucher face: a validated port kind for msgh_voucher_port.
 * Auxiliary voucher data is not modelled (registered boundary). */
static uk_kern_return_t __attribute__((unused)) uk_mach_voucher_create(
        uk_mach_task *t, uk_mach_port_t *out) {
    uk_mach_port_entry *e;
    if (!out) return UK_KERN_INVALID_ARGUMENT;
    e = uk_mach_new_entry(t, 5);
    if (!e) return UK_KERN_NO_SPACE;
    e->recv_refs = 1; e->send_refs = 1;
    t->n_voucher++;
    *out = e->name;
    return UK_KERN_SUCCESS;
}

/* phase4: voucher with auxiliary recipe data (copied in, read back
 * verbatim; recipe key semantics are not modelled). */
static uk_kern_return_t __attribute__((unused))
uk_mach_voucher_create_ex(uk_mach_task *t, const uint8_t *recipe,
                          uint32_t recipe_len, uk_mach_port_t *out) {
    uk_mach_port_entry *e;
    uk_kern_return_t rc;
    if (!out || (recipe_len && !recipe)) return UK_KERN_INVALID_ARGUMENT;
    if (recipe_len > UK_MACH_VOUCHER_RECIPE_MAX)
        return UK_KERN_INVALID_ARGUMENT;
    rc = uk_mach_voucher_create(t, out);
    if (rc != UK_KERN_SUCCESS) return rc;
    e = uk_mach_find(t, *out);
    if (recipe_len) {
        e->voucher_recipe = (uint8_t *)malloc(recipe_len);
        if (!e->voucher_recipe) {
            e->used = 0;
            return UK_KERN_NO_SPACE;
        }
        memcpy(e->voucher_recipe, recipe, recipe_len);
        e->voucher_recipe_len = recipe_len;
    }
    return UK_KERN_SUCCESS;
}

static uk_kern_return_t __attribute__((unused))
uk_mach_voucher_recipe(uk_mach_task *t, uk_mach_port_t name,
                       uint8_t *buf, uint32_t cap, uint32_t *out_len) {
    uk_mach_port_entry *e = uk_mach_find(t, name);
    if (!e) return UK_KERN_INVALID_NAME;
    if (e->kind != 5) return UK_KERN_INVALID_RIGHT;
    if (out_len) *out_len = e->voucher_recipe_len;
    if (cap < e->voucher_recipe_len) return UK_KERN_INVALID_ARGUMENT;
    if (e->voucher_recipe_len && !buf) return UK_KERN_INVALID_ARGUMENT;
    if (e->voucher_recipe_len)
        memcpy(buf, e->voucher_recipe, e->voucher_recipe_len);
    return UK_KERN_SUCCESS;
}

/* phase5: semaphore set -- wait-any over member semaphores.
 * Members are entry indices in the shared members[] array (same
 * storage as port sets, different kind).  Wait polls: the first
 * member with a counted unit is consumed and named in *which;
 * an empty set records a waiter and reports TIMED_OUT instead of
 * blocking the single thread (registered boundary). */
static uk_kern_return_t __attribute__((unused))
uk_mach_semaphore_set_create(uk_mach_task *t, uk_mach_port_t task,
                             uk_mach_port_t *out) {
    uk_mach_port_entry *e;
    if (!out) return UK_KERN_INVALID_ARGUMENT;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    e = uk_mach_new_entry(t, 6);
    if (!e) return UK_KERN_NO_SPACE;
    e->recv_refs = 1; e->send_refs = 1;
    t->n_sem++;
    *out = e->name;
    return UK_KERN_SUCCESS;
}

static uk_mach_port_entry *uk_mach_sem_set(uk_mach_task *t,
        uk_mach_port_t set, uk_kern_return_t *rc) {
    uk_mach_port_entry *e = uk_mach_find(t, set);
    if (!e) { *rc = UK_KERN_INVALID_NAME; return NULL; }
    if (e->kind != 6) { *rc = UK_KERN_INVALID_RIGHT; return NULL; }
    *rc = UK_KERN_SUCCESS;
    return e;
}

static uk_kern_return_t __attribute__((unused))
uk_mach_semaphore_set_add(uk_mach_task *t, uk_mach_port_t set,
                          uk_mach_port_t sem) {
    uk_kern_return_t rc;
    uk_mach_port_entry *e = uk_mach_sem_set(t, set, &rc), *m;
    int i;
    if (!e) return rc;
    m = uk_mach_find(t, sem);
    if (!m) return UK_KERN_INVALID_NAME;
    if (m->kind != 4) return UK_KERN_INVALID_RIGHT;
    for (i = 0; i < e->member_count; i++)
        if (e->members[i] == (int)(m - t->ports))
            return UK_KERN_RIGHT_EXISTS;
    if (e->member_count >= UK_MACH_MAX_PORTS) return UK_KERN_NO_SPACE;
    e->members[e->member_count++] = (int)(m - t->ports);
    t->n_sem++;
    return UK_KERN_SUCCESS;
}

static uk_kern_return_t __attribute__((unused))
uk_mach_semaphore_set_remove(uk_mach_task *t, uk_mach_port_t set,
                             uk_mach_port_t sem) {
    uk_kern_return_t rc;
    uk_mach_port_entry *e = uk_mach_sem_set(t, set, &rc), *m;
    int i;
    if (!e) return rc;
    m = uk_mach_find(t, sem);
    if (!m) return UK_KERN_INVALID_NAME;
    for (i = 0; i < e->member_count; i++) {
        if (e->members[i] == (int)(m - t->ports)) {
            memmove(&e->members[i], &e->members[i + 1],
                    (size_t)(e->member_count - i - 1) * sizeof(int));
            e->member_count--;
            t->n_sem++;
            return UK_KERN_SUCCESS;
        }
    }
    return UK_KERN_INVALID_RIGHT;
}

static uk_kern_return_t __attribute__((unused))
uk_mach_semaphore_set_wait(uk_mach_task *t, uk_mach_port_t set,
                           uk_mach_port_t *which) {
    uk_kern_return_t rc;
    uk_mach_port_entry *e = uk_mach_sem_set(t, set, &rc);
    int i;
    if (!e) return rc;
    for (i = 0; i < e->member_count; i++) {
        uk_mach_port_entry *m = &t->ports[e->members[i]];
        if (m->used && m->kind == 4 && m->sem_count > 0) {
            m->sem_count--;
            if (which) *which = m->name;
            t->n_sem++;
            return UK_KERN_SUCCESS;
        }
    }
    e->sem_waiters++;
    t->n_sem++;
    return UK_KERN_OPERATION_TIMED_OUT;
}

/* phase6: semaphore set signal_all -- one unit to every member
 * semaphore, clearing the set's recorded poll waiters, so each
 * member can be consumed by a later wait-any. */
static uk_kern_return_t __attribute__((unused))
uk_mach_semaphore_set_signal_all(uk_mach_task *t, uk_mach_port_t set) {
    uk_kern_return_t rc;
    uk_mach_port_entry *e = uk_mach_sem_set(t, set, &rc);
    int i;
    if (!e) return rc;
    for (i = 0; i < e->member_count; i++) {
        uk_mach_port_entry *m = &t->ports[e->members[i]];
        if (m->used && m->kind == 4) m->sem_count++;
    }
    e->sem_waiters = 0;
    t->n_sem++;
    return UK_KERN_SUCCESS;
}

/* phase5: voucher recipe key semantics.  Recipe bytes are a
 * sequence of {u32 key, u32 len, bytes[len]} records (local
 * auxiliary-data shape); lookup copies the value out verbatim.
 * A record whose len overruns the recipe is malformed and is
 * rejected loudly, never clamped. */
static uk_kern_return_t __attribute__((unused))
uk_mach_voucher_recipe_get(uk_mach_task *t, uk_mach_port_t name,
                           uint32_t key, uint8_t *buf, uint32_t cap,
                           uint32_t *out_len) {
    uk_mach_port_entry *e = uk_mach_find(t, name);
    uint32_t off = 0;
    if (!e) return UK_KERN_INVALID_NAME;
    if (e->kind != 5) return UK_KERN_INVALID_RIGHT;
    while (off < e->voucher_recipe_len) {
        uint32_t k, len;
        if (e->voucher_recipe_len - off < 8)
            return UK_KERN_INVALID_VALUE;
        memcpy(&k, e->voucher_recipe + off, 4);
        memcpy(&len, e->voucher_recipe + off + 4, 4);
        if (len > e->voucher_recipe_len - off - 8)
            return UK_KERN_INVALID_VALUE;
        if (k == key) {
            if (out_len) *out_len = len;
            if (cap < len) return UK_KERN_INVALID_ARGUMENT;
            if (len && !buf) return UK_KERN_INVALID_ARGUMENT;
            if (len) memcpy(buf, e->voucher_recipe + off + 8, len);
            return UK_KERN_SUCCESS;
        }
        off += 8 + len;
    }
    return UK_KERN_INVALID_NAME;
}

/* ---- mach_msg ---- */

/* Validate + apply descriptors in a complex message being sent.
 * Port descriptors are 12 bytes, OOL descriptors 16 bytes.
 * Phase3: up to UK_MACH_MAX_OOL OOL descriptors per message.
 * Returns 0 ok, else a MACH_SEND_* code.  On OOL success the
 * ool_out[] slots own copy-in buffers for the queue slot (the
 * caller frees ool_count of them on any failure); sender
 * deallocate frees the sender VM region after copy-in. */
static uint32_t uk_mach_apply_descriptors(uk_mach_task *t,
        const uint8_t *buf, uint32_t size,
        uint8_t *ool_out[UK_MACH_MAX_OOL],
        uint32_t ool_size[UK_MACH_MAX_OOL],
        uint32_t ool_offset[UK_MACH_MAX_OOL], int *ool_count);
static uk_mach_vm_region *uk_mach_region_at(uk_mach_task *t, uint64_t addr);
static uk_kern_return_t uk_mach_vm_read(uk_mach_task *t, uint64_t addr,
        void *buf, uint64_t len);
static uk_kern_return_t uk_mach_vm_deallocate(uk_mach_task *t,
        uk_mach_port_t task, uint64_t addr, uint64_t size);
static uk_kern_return_t uk_mach_vm_allocate(uk_mach_task *t,
        uk_mach_port_t task, uint64_t *addr, uint64_t size, int flags);
static uk_kern_return_t uk_mach_vm_write(uk_mach_task *t, uint64_t addr,
        const void *buf, uint64_t len);
static uk_kern_return_t uk_mach_vm_protect(uk_mach_task *t,
        uk_mach_port_t task, uint64_t addr, uint64_t size,
        int set_maximum, int new_prot);
/* phase9: at-or-after region lookup (mach_vm_region semantics) */
static uk_kern_return_t uk_mach_vm_region_recurse(uk_mach_task *t,
        uint64_t addr, int depth, uint64_t *base, uint64_t *size,
        int *prot, int *max_prot, int *inherit, int *depth_out);

static uint32_t uk_mach_apply_descriptors(uk_mach_task *t,
        const uint8_t *buf, uint32_t size,
        uint8_t *ool_out[UK_MACH_MAX_OOL],
        uint32_t ool_size[UK_MACH_MAX_OOL],
        uint32_t ool_offset[UK_MACH_MAX_OOL], int *ool_count) {
    uint32_t dsc_count, i, off;
    memset(ool_out, 0, sizeof(uint8_t *) * UK_MACH_MAX_OOL);
    memset(ool_size, 0, sizeof(uint32_t) * UK_MACH_MAX_OOL);
    memset(ool_offset, 0, sizeof(uint32_t) * UK_MACH_MAX_OOL);
    *ool_count = 0;
    if (size < sizeof(uk_mach_msg_header_t) + 4)
        return UK_MACH_SEND_INVALID_HEADER;
    memcpy(&dsc_count, buf + sizeof(uk_mach_msg_header_t), 4);
    off = sizeof(uk_mach_msg_header_t) + 4;
    for (i = 0; i < dsc_count; i++) {
        int port_shaped, ool_shaped;
        if (off + 12 > size) return UK_MACH_SEND_INVALID_HEADER;
        /* Port desc type sits at +9, OOL type at +15 (public
         * layouts differ in size); discriminate by shape, with
         * a both-shaped tie broken by a plausible OOL address. */
        port_shaped = buf[off + 8] >= 16 && buf[off + 8] <= 22 &&
                      buf[off + 9] == UK_MACH_MSG_PORT_DESCRIPTOR &&
                      buf[off + 10] == 0 && buf[off + 11] == 0;
        ool_shaped = off + 16 <= size &&
                     (buf[off + 15] == UK_MACH_MSG_OOL_DESCRIPTOR ||
                      buf[off + 15] ==
                          UK_MACH_MSG_OOL_PORTS_DESCRIPTOR);
        if (ool_shaped && port_shaped) {
            uint64_t addr;
            memcpy(&addr, buf + off, 8);
            if (addr < 4096) ool_shaped = 0;
        }
        if (!ool_shaped) {
            uk_mach_msg_port_descriptor_t d;
            uk_mach_port_entry *e;
            int disp;
            memcpy(&d, buf + off, sizeof(d));
            disp = (int)(d.disposition_type & 0xffu);
            e = uk_mach_find(t, d.name);
            if (!e || e->kind == 2) return UK_MACH_SEND_INVALID_DEST;
            e = uk_mach_resolve(e);
            switch (disp) {
            case UK_MACH_MSG_TYPE_MOVE_SEND:
                if (e->send_refs == 0) return UK_MACH_SEND_INVALID_DEST;
                break;
            case UK_MACH_MSG_TYPE_COPY_SEND:
                if (e->send_refs == 0) return UK_MACH_SEND_INVALID_DEST;
                e->send_refs++;
                break;
            case UK_MACH_MSG_TYPE_MAKE_SEND:
                if (e->recv_refs == 0) return UK_MACH_SEND_INVALID_DEST;
                e->send_refs++;
                break;
            case UK_MACH_MSG_TYPE_MOVE_RECEIVE:
                if (e->recv_refs == 0) return UK_MACH_SEND_INVALID_DEST;
                break;
            case UK_MACH_MSG_TYPE_MOVE_SEND_ONCE:
                if (e->send_once_refs == 0) return UK_MACH_SEND_INVALID_DEST;
                break;
            case UK_MACH_MSG_TYPE_MAKE_SEND_ONCE:
                if (e->recv_refs == 0) return UK_MACH_SEND_INVALID_DEST;
                e->send_once_refs++;
                break;
            default:
                return UK_MACH_SEND_INVALID_DATA;
            }
            off += sizeof(d);
        } else {
            uk_mach_msg_ool_descriptor_t d;
            int copy_opt, dealloc;
            if (off + sizeof(d) > size)
                return UK_MACH_SEND_INVALID_HEADER;
            memcpy(&d, buf + off, sizeof(d));
            if ((d.packed >> 24) == UK_MACH_MSG_OOL_PORTS_DESCRIPTOR) {
                /* phase4: OOL ports -- address names an array of
                 * d.size port names, disposition at packed>>16.
                 * Rights are applied per name exactly like port
                 * descriptors; the name array is copied into the
                 * OOL side store (count*4 bytes) and lands in a
                 * receiver VM region on receive, count preserved
                 * in the descriptor. */
                int disp = (int)((d.packed >> 16) & 0xffu);
                uint32_t names[UK_MACH_OOL_PORTS_MAX], ni;
                if (*ool_count >= UK_MACH_MAX_OOL)
                    return UK_MACH_SEND_INVALID_DATA;
                if (d.address == 0 || d.size == 0 ||
                    d.size > UK_MACH_OOL_PORTS_MAX)
                    return UK_MACH_SEND_INVALID_DATA;
                if (disp < 16 || disp > 22 ||
                    disp == UK_MACH_MSG_TYPE_COPY_RECEIVE)
                    return UK_MACH_SEND_INVALID_DATA;
                if (uk_mach_region_at(t, d.address)) {
                    if (uk_mach_vm_read(t, d.address, names,
                                        d.size * 4u)
                            != UK_KERN_SUCCESS)
                        return UK_MACH_SEND_INVALID_DATA;
                } else {
                    memcpy(names, (const void *)(uintptr_t)d.address,
                           d.size * 4u);
                }
                for (ni = 0; ni < d.size; ni++) {
                    uk_mach_port_entry *e = uk_mach_find(t, names[ni]);
                    if (!e || e->kind == 2)
                        return UK_MACH_SEND_INVALID_DEST;
                    e = uk_mach_resolve(e);
                    switch (disp) {
                    case UK_MACH_MSG_TYPE_MOVE_SEND:
                        if (e->send_refs == 0)
                            return UK_MACH_SEND_INVALID_DEST;
                        break;
                    case UK_MACH_MSG_TYPE_COPY_SEND:
                        if (e->send_refs == 0)
                            return UK_MACH_SEND_INVALID_DEST;
                        break;
                    case UK_MACH_MSG_TYPE_MAKE_SEND:
                        if (e->recv_refs == 0)
                            return UK_MACH_SEND_INVALID_DEST;
                        break;
                    case UK_MACH_MSG_TYPE_MOVE_RECEIVE:
                        if (e->recv_refs == 0)
                            return UK_MACH_SEND_INVALID_DEST;
                        break;
                    case UK_MACH_MSG_TYPE_MOVE_SEND_ONCE:
                        if (e->send_once_refs == 0)
                            return UK_MACH_SEND_INVALID_DEST;
                        break;
                    case UK_MACH_MSG_TYPE_MAKE_SEND_ONCE:
                        if (e->recv_refs == 0)
                            return UK_MACH_SEND_INVALID_DEST;
                        break;
                    default:
                        return UK_MACH_SEND_INVALID_DATA;
                    }
                }
                for (ni = 0; ni < d.size; ni++) {
                    uk_mach_port_entry *e =
                        uk_mach_resolve(uk_mach_find(t, names[ni]));
                    if (disp == UK_MACH_MSG_TYPE_COPY_SEND ||
                        disp == UK_MACH_MSG_TYPE_MAKE_SEND)
                        e->send_refs++;
                    else if (disp == UK_MACH_MSG_TYPE_MAKE_SEND_ONCE)
                        e->send_once_refs++;
                }
                ool_out[*ool_count] = (uint8_t *)malloc(d.size * 4u);
                if (!ool_out[*ool_count])
                    return UK_MACH_SEND_INVALID_DATA;
                memcpy(ool_out[*ool_count], names, d.size * 4u);
                ool_size[*ool_count] = d.size * 4u;
                ool_offset[*ool_count] = off;
                (*ool_count)++;
                t->n_ool++;
                off += sizeof(d);
                continue;
            }
            if ((d.packed >> 24) != UK_MACH_MSG_OOL_DESCRIPTOR)
                return UK_MACH_SEND_INVALID_DATA;
            if (*ool_count >= UK_MACH_MAX_OOL)
                return UK_MACH_SEND_INVALID_DATA; /* over cap, loud */
            copy_opt = (int)((d.packed >> 8) & 0xffu);
            dealloc = (int)(d.packed & 0xffu);
            if (d.address == 0 || d.size == 0 ||
                d.size > 64u * 1024u * 1024u ||
                copy_opt == UK_MACH_MSG_ALLOCATE_COPY ||
                copy_opt > UK_MACH_MSG_ALLOCATE_COPY)
                return UK_MACH_SEND_INVALID_DATA;
            ool_out[*ool_count] = (uint8_t *)malloc(d.size);
            if (!ool_out[*ool_count]) return UK_MACH_SEND_INVALID_DATA;
            if (uk_mach_region_at(t, d.address)) {
                if (uk_mach_vm_read(t, d.address,
                                    ool_out[*ool_count], d.size)
                        != UK_KERN_SUCCESS) {
                    free(ool_out[*ool_count]);
                    ool_out[*ool_count] = NULL;
                    return UK_MACH_SEND_INVALID_DATA;
                }
                if (dealloc)
                    uk_mach_vm_deallocate(t, t->task_self,
                                          d.address, d.size);
            } else {
                /* host-pointer source until guest-VA translation */
                memcpy(ool_out[*ool_count],
                       (const void *)(uintptr_t)d.address, d.size);
            }
            ool_size[*ool_count] = d.size;
            ool_offset[*ool_count] = off;
            (*ool_count)++;
            t->n_ool++;
            off += sizeof(d);
        }
    }
    return 0;
}

/* ---- phase5: MIG mach_vm message shim ----
 * Public MIG subsystem 4800 (mach_vm.defs) routine ids; reply id
 * is request id + 100 (MIG convention).  Payload shape is a local
 * clean-room form, not byte-exact MIG structs: request after the
 * 24-byte header is {u64 addr, size, a, b} (+ inline data for
 * write); reply after the header is {i32 RetCode, u32 pad,
 * u64 addr, u64 size} (+ inline data for read).  A message to
 * task_self with an id in [4800,4900) is dispatched here by
 * uk_mach_msg and the reply is queued to msgh_local_port; with
 * no local port it executes oneway.  Unknown ids in the range
 * reply KERN_NOT_SUPPORTED, loudly, never fake success. */
#define UK_MIG_MACH_VM_ALLOCATE       4801
#define UK_MIG_MACH_VM_DEALLOCATE     4802
#define UK_MIG_MACH_VM_PROTECT        4803
#define UK_MIG_MACH_VM_INHERIT        4804
#define UK_MIG_MACH_VM_READ           4805
#define UK_MIG_MACH_VM_READ_OVERWRITE 4806
#define UK_MIG_MACH_VM_WRITE          4807
#define UK_MIG_MACH_VM_COPY           4808
/* phase9: subsystem-4800 sequence ids for region/recurse;
 * payload shape is the local clean-room form, as above.
 * Reply inline data after {RetCode,pad,addr,size} is
 * {u64 prot, u64 max_prot, u64 inherit[, u64 depth_out]}. */
#define UK_MIG_MACH_VM_REGION         4809
#define UK_MIG_MACH_VM_REGION_RECURSE 4810

static uk_kern_return_t uk_mach_mig_vm_dispatch(uk_mach_task *t,
        const uint8_t *req, uint32_t req_size,
        uint8_t *reply, uint32_t reply_cap, uint32_t *reply_size) {
    uk_mach_msg_header_t hdr, rh;
    uint64_t f[4], addr, size, a, b;
    uk_kern_return_t rc = UK_KERN_SUCCESS;
    uint32_t out_data = 0;
    if (req_size < sizeof(hdr) + 32 || reply_cap < sizeof(hdr) + 24)
        return UK_KERN_INVALID_ARGUMENT;
    memcpy(&hdr, req, sizeof(hdr));
    memcpy(f, req + sizeof(hdr), 32);
    addr = f[0]; size = f[1]; a = f[2]; b = f[3];
    t->n_mig++;
    switch (hdr.msgh_id) {
    case UK_MIG_MACH_VM_ALLOCATE:
        rc = uk_mach_vm_allocate(t, t->task_self, &addr, size, (int)a);
        break;
    case UK_MIG_MACH_VM_DEALLOCATE:
        rc = uk_mach_vm_deallocate(t, t->task_self, addr, size);
        break;
    case UK_MIG_MACH_VM_PROTECT:
        rc = uk_mach_vm_protect(t, t->task_self, addr, size,
                                (int)a, (int)b);
        break;
    case UK_MIG_MACH_VM_INHERIT: {
        uk_mach_vm_region *r = uk_mach_region_at(t, addr);
        if (!r) rc = UK_KERN_INVALID_ADDRESS;
        else if (a > UK_VM_INHERIT_NONE) rc = UK_KERN_INVALID_VALUE;
        else r->inherit = (int)a;
        break;
    }
    case UK_MIG_MACH_VM_READ:
        if (size > reply_cap - sizeof(hdr) - 24) {
            rc = UK_KERN_INVALID_ARGUMENT;
            break;
        }
        rc = uk_mach_vm_read(t, addr, reply + sizeof(hdr) + 24, size);
        if (rc == UK_KERN_SUCCESS) out_data = (uint32_t)size;
        break;
    case UK_MIG_MACH_VM_READ_OVERWRITE: {
        uint8_t *tmp;
        if (size > 64u * 1024u * 1024u) {
            rc = UK_KERN_INVALID_ARGUMENT;
            break;
        }
        tmp = (uint8_t *)malloc(size ? (size_t)size : 1);
        if (!tmp) { rc = UK_KERN_NO_SPACE; break; }
        rc = uk_mach_vm_read(t, addr, tmp, size);
        if (rc == UK_KERN_SUCCESS)
            rc = uk_mach_vm_write(t, a, tmp, size);
        free(tmp);
        break;
    }
    case UK_MIG_MACH_VM_WRITE:
        if (size > req_size - sizeof(hdr) - 32) {
            rc = UK_KERN_INVALID_ARGUMENT;
            break;
        }
        rc = uk_mach_vm_write(t, addr, req + sizeof(hdr) + 32, size);
        break;
    case UK_MIG_MACH_VM_COPY: {
        uint8_t *tmp;
        if (size > 64u * 1024u * 1024u) {
            rc = UK_KERN_INVALID_ARGUMENT;
            break;
        }
        tmp = (uint8_t *)malloc(size ? (size_t)size : 1);
        if (!tmp) { rc = UK_KERN_NO_SPACE; break; }
        rc = uk_mach_vm_read(t, addr, tmp, size);
        if (rc == UK_KERN_SUCCESS)
            rc = uk_mach_vm_write(t, a, tmp, size);
        free(tmp);
        break;
    }
    case UK_MIG_MACH_VM_REGION:
    case UK_MIG_MACH_VM_REGION_RECURSE: {
        uint64_t base = 0, rsize = 0, inl[4];
        int prot = 0, maxp = 0, inh = 0, dout = 0;
        rc = uk_mach_vm_region_recurse(
            t, addr,
            hdr.msgh_id == UK_MIG_MACH_VM_REGION_RECURSE
                ? (int)a : 0,
            &base, &rsize, &prot, &maxp, &inh, &dout);
        if (rc == UK_KERN_SUCCESS) {
            addr = base; size = rsize;
            inl[0] = (uint64_t)prot; inl[1] = (uint64_t)maxp;
            inl[2] = (uint64_t)inh; inl[3] = (uint64_t)dout;
            out_data = hdr.msgh_id == UK_MIG_MACH_VM_REGION_RECURSE
                           ? 32 : 24;
            memcpy(reply + sizeof(hdr) + 24, inl, out_data);
        }
        break;
    }
    default:
        t->n_mig_unsupported++;
        rc = UK_KERN_NOT_SUPPORTED;
        break;
    }
    memset(&rh, 0, sizeof(rh));
    rh.msgh_bits = UK_MACH_MSG_TYPE_COPY_SEND;
    rh.msgh_size = (uint32_t)sizeof(hdr) + 24 + out_data;
    rh.msgh_remote_port = t->task_self;
    rh.msgh_local_port = hdr.msgh_local_port;
    rh.msgh_id = hdr.msgh_id + 100;
    memcpy(reply, &rh, sizeof(rh));
    memcpy(reply + sizeof(hdr), &rc, 4);
    memset(reply + sizeof(hdr) + 4, 0, 4);
    memcpy(reply + sizeof(hdr) + 8, &addr, 8);
    memcpy(reply + sizeof(hdr) + 16, &size, 8);
    *reply_size = rh.msgh_size;
    return UK_KERN_SUCCESS;
}

/* ---- phase6: port type/refs/names/context direct faces ---- */
/* mach_port_type_t public bits */
#define UK_MACH_PORT_TYPE_SEND      (1u << 16)
#define UK_MACH_PORT_TYPE_RECEIVE   (1u << 17)
#define UK_MACH_PORT_TYPE_SEND_ONCE (1u << 18)
#define UK_MACH_PORT_TYPE_PORT_SET  (1u << 19)
#define UK_MACH_PORT_TYPE_DEAD_NAME (1u << 20)

static uk_kern_return_t __attribute__((unused))
uk_mach_port_type(uk_mach_task *t, uk_mach_port_t name, uint32_t *out) {
    uk_mach_port_entry *e;
    if (!out) return UK_KERN_INVALID_ARGUMENT;
    e = uk_mach_find(t, name);
    if (!e) return UK_KERN_INVALID_NAME;
    *out = 0;
    if (e->kind == 1) *out |= UK_MACH_PORT_TYPE_PORT_SET;
    if (e->kind == 2) *out |= UK_MACH_PORT_TYPE_DEAD_NAME;
    if (e->recv_refs > 0) *out |= UK_MACH_PORT_TYPE_RECEIVE;
    if (e->send_refs > 0) *out |= UK_MACH_PORT_TYPE_SEND;
    if (e->send_once_refs > 0) *out |= UK_MACH_PORT_TYPE_SEND_ONCE;
    return UK_KERN_SUCCESS;
}

static uk_kern_return_t __attribute__((unused))
uk_mach_port_get_refs(uk_mach_task *t, uk_mach_port_t name, int right,
                      int *out) {
    uk_mach_port_entry *e;
    if (!out) return UK_KERN_INVALID_ARGUMENT;
    e = uk_mach_find(t, name);
    if (!e) return UK_KERN_INVALID_NAME;
    switch (right) {
    case UK_MACH_PORT_RIGHT_RECEIVE: *out = e->recv_refs; break;
    case UK_MACH_PORT_RIGHT_SEND: *out = e->send_refs; break;
    case UK_MACH_PORT_RIGHT_SEND_ONCE: *out = e->send_once_refs; break;
    case UK_MACH_PORT_RIGHT_PORT_SET:
        *out = e->kind == 1 ? 1 : 0; break;
    case UK_MACH_PORT_RIGHT_DEAD_NAME:
        *out = e->kind == 2 ? e->send_refs : 0; break;
    default: return UK_KERN_INVALID_VALUE;
    }
    return UK_KERN_SUCCESS;
}

static uk_kern_return_t __attribute__((unused))
uk_mach_port_get_srights(uk_mach_task *t, uk_mach_port_t name, int *out) {
    return uk_mach_port_get_refs(t, name, UK_MACH_PORT_RIGHT_SEND, out);
}

/* mach_port_names: every used name in the space; a small buffer
 * reports the true count and is rejected, never truncated. */
static uk_kern_return_t __attribute__((unused))
uk_mach_port_names(uk_mach_task *t, uk_mach_port_t *buf, uint32_t cap,
                   uint32_t *out_count) {
    uint32_t i, cnt = 0;
    for (i = 0; i < UK_MACH_MAX_PORTS; i++)
        if (t->ports[i].used) cnt++;
    if (out_count) *out_count = cnt;
    if (cap < cnt) return UK_KERN_INVALID_ARGUMENT;
    if (cnt && !buf) return UK_KERN_INVALID_ARGUMENT;
    cnt = 0;
    for (i = 0; i < UK_MACH_MAX_PORTS; i++)
        if (t->ports[i].used) buf[cnt++] = t->ports[i].name;
    return UK_KERN_SUCCESS;
}

static uk_kern_return_t __attribute__((unused))
uk_mach_port_get_context(uk_mach_task *t, uk_mach_port_t name,
                         uint64_t *out) {
    uk_mach_port_entry *e;
    if (!out) return UK_KERN_INVALID_ARGUMENT;
    e = uk_mach_find(t, name);
    if (!e) return UK_KERN_INVALID_NAME;
    *out = e->context;
    return UK_KERN_SUCCESS;
}

static uk_kern_return_t __attribute__((unused))
uk_mach_port_set_context(uk_mach_task *t, uk_mach_port_t name,
                         uint64_t context) {
    uk_mach_port_entry *e = uk_mach_find(t, name);
    if (!e) return UK_KERN_INVALID_NAME;
    e->context = context;
    return UK_KERN_SUCCESS;
}

/* ---- phase7: mach_port remaining direct faces ----
 * rename / allocate_name / peek / set_mscount / get_set_status /
 * extract_right / set_seqno / get+set_attributes, same-source
 * with the MIG 3200 dispatch below.  Attribute flavors are the
 * public MACH_PORT_*_INFO values 1/2/3; the packed x/y reply
 * shape is the local clean-room form, not the byte-exact
 * mach_port_*_info structs. */
#define UK_MACH_PORT_LIMITS_INFO   1
#define UK_MACH_PORT_RECEIVE_STATUS 2
#define UK_MACH_PORT_DNREQUESTS_SIZE 3

static uk_kern_return_t __attribute__((unused))
uk_mach_port_rename(uk_mach_task *t, uk_mach_port_t task,
                    uk_mach_port_t old_name, uk_mach_port_t new_name) {
    uk_mach_port_entry *e;
    int i;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    e = uk_mach_find(t, old_name);
    if (!e) return UK_KERN_INVALID_NAME;
    if (new_name == UK_MACH_PORT_NULL || new_name == UK_MACH_PORT_DEAD)
        return UK_KERN_INVALID_VALUE;
    if (uk_mach_find(t, new_name)) return UK_KERN_RIGHT_EXISTS;
    {
        uk_kern_return_t grc = uk_mach_guard_block(t, e);
        if (grc != UK_KERN_SUCCESS) return grc;
    }
    e->name = new_name;
    if (t->task_self == old_name) t->task_self = new_name;
    if (t->thread_self == old_name) t->thread_self = new_name;
    if (t->host_self == old_name) t->host_self = new_name;
    /* phase10: keep special/exception/clock registrations in
     * sync with a rename, same as the self names above */
    for (i = 0; i < 11; i++)
        if (t->special_ports[i] == old_name)
            t->special_ports[i] = new_name;
    for (i = 0; i < 4; i++)
        if (t->thread_special_ports[i] == old_name)
            t->thread_special_ports[i] = new_name;
    for (i = 0; i < 2; i++)
        if (t->clock_ports[i] == old_name)
            t->clock_ports[i] = new_name;
    for (i = 0; i < 14; i++) {
        if (t->task_exc[i].port == old_name)
            t->task_exc[i].port = new_name;
        if (t->thread_exc[i].port == old_name)
            t->thread_exc[i].port = new_name;
    }
    for (i = 0; i < UK_MACH_MAX_PORTS; i++) {
        if (!t->ports[i].used) continue;
        if (t->ports[i].dead_notify == old_name)
            t->ports[i].dead_notify = new_name;
        if (t->ports[i].nosenders_notify == old_name)
            t->ports[i].nosenders_notify = new_name;
    }
    return UK_KERN_SUCCESS;
}

static uk_kern_return_t __attribute__((unused))
uk_mach_port_allocate_name(uk_mach_task *t, uk_mach_port_t task,
                           int right, uk_mach_port_t name) {
    uk_mach_port_entry *e;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    if (right != UK_MACH_PORT_RIGHT_RECEIVE &&
        right != UK_MACH_PORT_RIGHT_PORT_SET)
        return UK_KERN_INVALID_VALUE;
    if (name == UK_MACH_PORT_NULL || name == UK_MACH_PORT_DEAD)
        return UK_KERN_INVALID_VALUE;
    if (uk_mach_find(t, name)) return UK_KERN_RIGHT_EXISTS;
    e = uk_mach_new_entry(t, right == UK_MACH_PORT_RIGHT_PORT_SET ? 1 : 0);
    if (!e) return UK_KERN_NO_SPACE;
    e->name = name;
    if (right == UK_MACH_PORT_RIGHT_RECEIVE) e->recv_refs = 1;
    t->n_alloc_port++;
    return UK_KERN_SUCCESS;
}

/* mach_port_peek: head-of-queue seqno/size/id without dequeue;
 * an empty queue reports the poll TIMED_OUT face, never blocks. */
static uk_kern_return_t __attribute__((unused))
uk_mach_port_peek(uk_mach_task *t, uk_mach_port_t name,
                  uint32_t *out_seqno, uint32_t *out_size,
                  int32_t *out_id) {
    uk_mach_port_entry *e = uk_mach_find(t, name), *owner;
    uk_mach_msg_header_t hdr;
    if (!e) return UK_KERN_INVALID_NAME;
    if (e->kind == 3) {
        if (e->recv_refs == 0) return UK_KERN_INVALID_RIGHT;
        owner = uk_mach_resolve(e);
        if (!owner->used) return UK_KERN_INVALID_NAME;
    } else if (e->kind == 0) {
        if (e->recv_refs == 0) return UK_KERN_INVALID_RIGHT;
        owner = e;
    } else {
        return UK_KERN_INVALID_RIGHT;
    }
    if (owner->q_count == 0) return UK_KERN_OPERATION_TIMED_OUT;
    memcpy(&hdr, owner->queue[owner->q_head].data, sizeof(hdr));
    if (out_seqno) *out_seqno = owner->seqno;
    if (out_size) *out_size = owner->queue[owner->q_head].size;
    if (out_id) *out_id = hdr.msgh_id;
    return UK_KERN_SUCCESS;
}

static uk_kern_return_t __attribute__((unused))
uk_mach_port_set_mscount(uk_mach_task *t, uk_mach_port_t task,
                         uk_mach_port_t name, int mscount) {
    uk_mach_port_entry *e;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    e = uk_mach_find(t, name);
    if (!e) return UK_KERN_INVALID_NAME;
    if (e->kind != 0 || e->recv_refs == 0) return UK_KERN_INVALID_RIGHT;
    if (mscount < 0) return UK_KERN_INVALID_VALUE;
    e->mscount = mscount;
    return UK_KERN_SUCCESS;
}

static uk_kern_return_t __attribute__((unused))
uk_mach_port_set_seqno(uk_mach_task *t, uk_mach_port_t task,
                       uk_mach_port_t name, uint32_t seqno) {
    uk_mach_port_entry *e;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    e = uk_mach_find(t, name);
    if (!e) return UK_KERN_INVALID_NAME;
    if (e->kind != 0 || e->recv_refs == 0) return UK_KERN_INVALID_RIGHT;
    e->seqno = seqno;
    return UK_KERN_SUCCESS;
}

/* mach_port_get_set_status: member names of a port set; a small
 * buffer reports the true count and is rejected, never truncated
 * (same caliber as mach_port_names). */
static uk_kern_return_t __attribute__((unused))
uk_mach_port_get_set_status(uk_mach_task *t, uk_mach_port_t task,
                            uk_mach_port_t pset, uk_mach_port_t *buf,
                            uint32_t cap, uint32_t *out_count) {
    uk_mach_port_entry *s;
    int i;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    s = uk_mach_find(t, pset);
    if (!s) return UK_KERN_INVALID_NAME;
    if (s->kind != 1) return UK_KERN_INVALID_RIGHT;
    if (out_count) *out_count = (uint32_t)s->member_count;
    if (cap < (uint32_t)s->member_count)
        return UK_KERN_INVALID_ARGUMENT;
    if (s->member_count && !buf) return UK_KERN_INVALID_ARGUMENT;
    for (i = 0; i < s->member_count; i++)
        buf[i] = t->ports[s->members[i]].name;
    return UK_KERN_SUCCESS;
}

/* mach_port_extract_right: the extracted right lands under a new
 * name in the same space as an alias entry (kind 3) onto the
 * same queue; MOVE_* decrements the source, COPY_SEND leaves it,
 * MAKE_* requires the receive right.  Deallocating the alias
 * drops only the alias name (registered boundary). */
static uk_kern_return_t __attribute__((unused))
uk_mach_port_extract_right(uk_mach_task *t, uk_mach_port_t task,
                           uk_mach_port_t name, int msg_type,
                           uk_mach_port_t *out) {
    uk_mach_port_entry *e, *a;
    if (!out) return UK_KERN_INVALID_ARGUMENT;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    e = uk_mach_find(t, name);
    if (!e) return UK_KERN_INVALID_NAME;
    if (e->kind != 0 && e->kind != 2) return UK_KERN_INVALID_RIGHT;
    switch (msg_type) {
    case UK_MACH_MSG_TYPE_MOVE_RECEIVE:
        if (e->recv_refs == 0) return UK_KERN_INVALID_RIGHT;
        break;
    case UK_MACH_MSG_TYPE_MOVE_SEND:
    case UK_MACH_MSG_TYPE_COPY_SEND:
        if (e->send_refs == 0) return UK_KERN_INVALID_RIGHT;
        break;
    case UK_MACH_MSG_TYPE_MOVE_SEND_ONCE:
        if (e->send_once_refs == 0) return UK_KERN_INVALID_RIGHT;
        break;
    case UK_MACH_MSG_TYPE_MAKE_SEND:
    case UK_MACH_MSG_TYPE_MAKE_SEND_ONCE:
        if (e->recv_refs == 0) return UK_KERN_INVALID_RIGHT;
        break;
    default:
        return UK_KERN_INVALID_VALUE;
    }
    a = uk_mach_new_entry(t, 3);
    if (!a) return UK_KERN_NO_SPACE;
    a->alias_task = t;
    a->alias_idx = (int)(e - t->ports);
    switch (msg_type) {
    case UK_MACH_MSG_TYPE_MOVE_RECEIVE:
        e->recv_refs = 0; a->recv_refs = 1; break;
    case UK_MACH_MSG_TYPE_MOVE_SEND:
        e->send_refs--; a->send_refs = 1; break;
    case UK_MACH_MSG_TYPE_COPY_SEND:
        a->send_refs = 1; break;
    case UK_MACH_MSG_TYPE_MOVE_SEND_ONCE:
        e->send_once_refs--; a->send_once_refs = 1; break;
    case UK_MACH_MSG_TYPE_MAKE_SEND:
        e->send_refs++; a->send_refs = 1; break;
    case UK_MACH_MSG_TYPE_MAKE_SEND_ONCE:
        e->send_once_refs++; a->send_once_refs = 1; break;
    }
    *out = a->name;
    return UK_KERN_SUCCESS;
}

/* get_attributes packed form:
 *  LIMITS_INFO(1):    x = qlimit
 *  RECEIVE_STATUS(2): x = seqno | mscount<<32
 *                     y = qlimit | msgcount<<16 | srights<<32
 *                         | sorights<<48
 *  DNREQUESTS_SIZE(3): x = pending notify request count
 * Other flavors reply NOT_SUPPORTED, loudly. */
static uk_kern_return_t __attribute__((unused))
uk_mach_port_get_attributes(uk_mach_task *t, uk_mach_port_t task,
                            uk_mach_port_t name, int flavor,
                            uint64_t *out_x, uint64_t *out_y) {
    uk_mach_port_entry *e;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    e = uk_mach_find(t, name);
    if (!e) return UK_KERN_INVALID_NAME;
    if (out_x) *out_x = 0;
    if (out_y) *out_y = 0;
    switch (flavor) {
    case UK_MACH_PORT_LIMITS_INFO:
        if (out_x) *out_x = (uint64_t)e->queue_limit;
        return UK_KERN_SUCCESS;
    case UK_MACH_PORT_RECEIVE_STATUS:
        if (e->kind != 0 || e->recv_refs == 0)
            return UK_KERN_INVALID_RIGHT;
        if (out_x)
            *out_x = (uint64_t)e->seqno |
                     ((uint64_t)(uint32_t)e->mscount << 32);
        if (out_y)
            *out_y = (uint64_t)(uint32_t)e->queue_limit |
                     ((uint64_t)(uint32_t)e->q_count << 16) |
                     ((uint64_t)(uint32_t)e->send_refs << 32) |
                     ((uint64_t)(uint32_t)e->send_once_refs << 48);
        return UK_KERN_SUCCESS;
    case UK_MACH_PORT_DNREQUESTS_SIZE:
        if (out_x)
            *out_x = (uint64_t)((e->dead_notify ? 1 : 0) +
                                (e->nosenders_notify ? 1 : 0));
        return UK_KERN_SUCCESS;
    default:
        return UK_KERN_NOT_SUPPORTED;
    }
}

/* set_attributes: only LIMITS_INFO qlimit is writable, bounded
 * by the real queue depth (a larger limit is rejected loudly,
 * never faked); read-only flavors are INVALID_VALUE. */
static uk_kern_return_t __attribute__((unused))
uk_mach_port_set_attributes(uk_mach_task *t, uk_mach_port_t task,
                            uk_mach_port_t name, int flavor,
                            uint64_t value) {
    uk_mach_port_entry *e;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    e = uk_mach_find(t, name);
    if (!e) return UK_KERN_INVALID_NAME;
    switch (flavor) {
    case UK_MACH_PORT_LIMITS_INFO:
        if (e->kind != 0 || e->recv_refs == 0)
            return UK_KERN_INVALID_RIGHT;
        if (value < 1 || value > UK_MACH_QUEUE_DEPTH)
            return UK_KERN_INVALID_VALUE;
        e->queue_limit = (int)value;
        return UK_KERN_SUCCESS;
    case UK_MACH_PORT_RECEIVE_STATUS:
    case UK_MACH_PORT_DNREQUESTS_SIZE:
        return UK_KERN_INVALID_VALUE;
    default:
        return UK_KERN_NOT_SUPPORTED;
    }
}

/* ---- phase8: guard / allocate_qos / allocate_full / space_info
 * direct faces, same-source with the MIG 3200 dispatch and the
 * guard traps below.  Queue limits stay bounded by the real
 * queue depth; a larger request is rejected loudly, never
 * faked.  Packed space_info shape is the local clean-room form. */

/* mach_port_allocate_qos: qlimit 0 = default depth, prealloc
 * must fit the effective limit, requested_name 0 = auto name
 * (otherwise allocate_name semantics).  Port sets carry no
 * queue, so a nonzero qlimit/prealloc for one is invalid. */
static uk_kern_return_t __attribute__((unused))
uk_mach_port_allocate_qos(uk_mach_task *t, uk_mach_port_t task,
                          int right, int qlimit, int prealloc,
                          uk_mach_port_t requested_name,
                          uk_mach_port_t *out) {
    uk_mach_port_entry *e;
    int limit;
    if (!out) return UK_KERN_INVALID_ARGUMENT;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    if (right != UK_MACH_PORT_RIGHT_RECEIVE &&
        right != UK_MACH_PORT_RIGHT_PORT_SET)
        return UK_KERN_INVALID_VALUE;
    if (qlimit < 0 || qlimit > UK_MACH_QUEUE_DEPTH || prealloc < 0)
        return UK_KERN_INVALID_VALUE;
    limit = qlimit ? qlimit : UK_MACH_QUEUE_DEPTH;
    if (prealloc > limit) return UK_KERN_INVALID_VALUE;
    if (right == UK_MACH_PORT_RIGHT_PORT_SET && (qlimit || prealloc))
        return UK_KERN_INVALID_VALUE;
    if (requested_name == UK_MACH_PORT_DEAD)
        return UK_KERN_INVALID_VALUE;
    if (requested_name && uk_mach_find(t, requested_name))
        return UK_KERN_RIGHT_EXISTS;
    e = uk_mach_new_entry(t, right == UK_MACH_PORT_RIGHT_PORT_SET ? 1 : 0);
    if (!e) return UK_KERN_NO_SPACE;
    if (requested_name) e->name = requested_name;
    if (right == UK_MACH_PORT_RIGHT_RECEIVE) {
        e->recv_refs = 1;
        e->queue_limit = limit;
        e->qos_prealloc = prealloc;
    }
    t->n_alloc_port++;
    *out = e->name;
    return UK_KERN_SUCCESS;
}

/* mach_port_allocate_full: proto (0 = none) must name a receive
 * right in this space; qlimit 0 inherits the proto limit (or the
 * default), an explicit qlimit is bounded by the real depth. */
static uk_kern_return_t __attribute__((unused))
uk_mach_port_allocate_full(uk_mach_task *t, uk_mach_port_t task,
                           int right, uk_mach_port_t proto,
                           int qlimit, uk_mach_port_t *out) {
    uk_mach_port_entry *e, *p = NULL;
    int limit;
    if (!out) return UK_KERN_INVALID_ARGUMENT;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    if (right != UK_MACH_PORT_RIGHT_RECEIVE &&
        right != UK_MACH_PORT_RIGHT_PORT_SET)
        return UK_KERN_INVALID_VALUE;
    if (qlimit < 0 || qlimit > UK_MACH_QUEUE_DEPTH)
        return UK_KERN_INVALID_VALUE;
    if (proto) {
        p = uk_mach_find(t, proto);
        if (!p) return UK_KERN_INVALID_NAME;
        if (p->kind != 0 || p->recv_refs == 0)
            return UK_KERN_INVALID_RIGHT;
    }
    if (right == UK_MACH_PORT_RIGHT_PORT_SET && (proto || qlimit))
        return UK_KERN_INVALID_VALUE;
    limit = qlimit ? qlimit
                   : (p ? p->queue_limit : UK_MACH_QUEUE_DEPTH);
    e = uk_mach_new_entry(t, right == UK_MACH_PORT_RIGHT_PORT_SET ? 1 : 0);
    if (!e) return UK_KERN_NO_SPACE;
    if (right == UK_MACH_PORT_RIGHT_RECEIVE) {
        e->recv_refs = 1;
        e->queue_limit = limit;
        if (p) e->qos_prealloc = p->qos_prealloc;
    }
    t->n_alloc_port++;
    *out = e->name;
    return UK_KERN_SUCCESS;
}

/* mach_port_guard(task, name, guard, strict): bind a nonzero
 * guard context to a receive right.  Re-guarding with the same
 * guard+strict is idempotent; a different guard is refused. */
static uk_kern_return_t __attribute__((unused))
uk_mach_port_guard(uk_mach_task *t, uk_mach_port_t task,
                   uk_mach_port_t name, uint64_t guard, int strict) {
    uk_mach_port_entry *e;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    e = uk_mach_find(t, name);
    if (!e) return UK_KERN_INVALID_NAME;
    if (e->kind != 0 || e->recv_refs == 0) return UK_KERN_INVALID_RIGHT;
    if (!guard || (strict != 0 && strict != 1))
        return UK_KERN_INVALID_VALUE;
    if (e->guard_context) {
        if (e->guard_context == guard && e->guard_strict == strict)
            return UK_KERN_SUCCESS;
        t->n_guard_violations++;
        return UK_KERN_INVALID_VALUE;
    }
    e->guard_context = guard;
    e->guard_strict = strict;
    t->n_guard++;
    return UK_KERN_SUCCESS;
}

/* mach_port_unguard(task, name, guard): exact guard required;
 * a wrong guard is a counted violation and changes nothing. */
static uk_kern_return_t __attribute__((unused))
uk_mach_port_unguard(uk_mach_task *t, uk_mach_port_t task,
                     uk_mach_port_t name, uint64_t guard) {
    uk_mach_port_entry *e;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    e = uk_mach_find(t, name);
    if (!e) return UK_KERN_INVALID_NAME;
    if (!e->guard_context || e->guard_context != guard) {
        t->n_guard_violations++;
        return UK_KERN_INVALID_VALUE;
    }
    e->guard_context = 0;
    e->guard_strict = 0;
    return UK_KERN_SUCCESS;
}

/* mach_port_swap_guard(task, name, old_guard, new_guard):
 * atomic guard replacement, strict flag preserved. */
static uk_kern_return_t __attribute__((unused))
uk_mach_port_swap_guard(uk_mach_task *t, uk_mach_port_t task,
                        uk_mach_port_t name, uint64_t old_guard,
                        uint64_t new_guard) {
    uk_mach_port_entry *e;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    e = uk_mach_find(t, name);
    if (!e) return UK_KERN_INVALID_NAME;
    if (!new_guard) return UK_KERN_INVALID_VALUE;
    if (!e->guard_context || e->guard_context != old_guard) {
        t->n_guard_violations++;
        return UK_KERN_INVALID_VALUE;
    }
    e->guard_context = new_guard;
    t->n_guard++;
    return UK_KERN_SUCCESS;
}

/* mach_port_destruct with guard (newer public form): the guard
 * is validated first; on a srights mismatch the guard is
 * restored and nothing is torn down.  Unguarded ports require
 * guard 0 here, so the two destruct faces cannot be confused. */
static uk_kern_return_t __attribute__((unused))
uk_mach_port_destruct_guarded(uk_mach_task *t, uk_mach_port_t task,
                              uk_mach_port_t name, int srights,
                              uint64_t guard) {
    uk_mach_port_entry *e;
    uk_kern_return_t rc;
    uint64_t saved;
    int saved_strict;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    e = uk_mach_find(t, name);
    if (!e) return UK_KERN_INVALID_NAME;
    if (e->guard_context != guard) {
        t->n_guard_violations++;
        return UK_KERN_INVALID_VALUE;
    }
    saved = e->guard_context;
    saved_strict = e->guard_strict;
    e->guard_context = 0;
    e->guard_strict = 0;
    rc = uk_mach_port_destruct(t, task, name, srights);
    if (rc != UK_KERN_SUCCESS && e->used) {
        e->guard_context = saved;
        e->guard_strict = saved_strict;
    }
    return rc;
}

/* mach_port_space_info packed form (entry counts, not ref sums):
 *  x = used | recv_entries<<16 | send_entries<<32
 *      | send_once_entries<<48
 *  y = port_sets | dead_names<<16 | aliases<<32 | guarded<<48 */
static uk_kern_return_t __attribute__((unused))
uk_mach_port_space_info(uk_mach_task *t, uk_mach_port_t task,
                        uint64_t *out_x, uint64_t *out_y) {
    uint64_t used = 0, recv = 0, send = 0, once = 0;
    uint64_t psets = 0, dead = 0, alias = 0, guarded = 0;
    int i;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    for (i = 0; i < UK_MACH_MAX_PORTS; i++) {
        uk_mach_port_entry *e = &t->ports[i];
        if (!e->used) continue;
        used++;
        if (e->recv_refs > 0) recv++;
        if (e->send_refs > 0) send++;
        if (e->send_once_refs > 0) once++;
        if (e->kind == 1) psets++;
        if (e->kind == 2) dead++;
        if (e->kind == 3) alias++;
        if (e->guard_context) guarded++;
    }
    if (out_x)
        *out_x = used | (recv << 16) | (send << 32) | (once << 48);
    if (out_y)
        *out_y = psets | (dead << 16) | (alias << 32) |
                 (guarded << 48);
    return UK_KERN_SUCCESS;
}


/* ---- phase9: task faces (task_info / special ports /
 * suspend / resume / threads / terminate), same-source with
 * the MIG 3400 dispatch below.  Flavor and special-port ids
 * are the public ones; packed x/y forms are local clean-room
 * shapes, registered in the phase9 report. ---- */
#define UK_TASK_BASIC_INFO       5
#define UK_TASK_EVENTS_INFO      2
#define UK_TASK_THREAD_TIMES_INFO 3
#define UK_TASK_DYLD_INFO        17
#define UK_TASK_KERNEL_PORT      1
#define UK_TASK_HOST_PORT        2
#define UK_TASK_NAME_PORT        3
#define UK_TASK_BOOTSTRAP_PORT   4
#define UK_TASK_INSPECT_PORT     5
#define UK_TASK_READ_PORT        6
#define UK_TASK_SPECIAL_MAX      10

/* basic: x = virtual_size (sum of region sizes),
 * y = resident_size | suspend_count<<48 | terminated<<63.
 * events: x = n_send | n_recv<<32, y = n_trap | n_mig<<32.
 * thread_times: x = process CPU ns (clock), y = 0 (system
 * split not modelled).  dyld info is NOT_SUPPORTED, loudly:
 * no dyld image list exists in this face. */
static uk_kern_return_t __attribute__((unused))
uk_mach_task_info(uk_mach_task *t, uk_mach_port_t task, int flavor,
                  uint64_t *out_x, uint64_t *out_y) {
    uint64_t virt = 0;
    int i;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    t->n_task++;
    switch (flavor) {
    case UK_TASK_BASIC_INFO:
        for (i = 0; i < UK_MACH_MAX_REGIONS; i++)
            if (t->regions[i].used) virt += t->regions[i].size;
        if (out_x) *out_x = virt;
        if (out_y)
            *out_y = virt |
                     ((uint64_t)(uint32_t)t->suspend_count << 48) |
                     (t->terminated ? (1ull << 63) : 0);
        return UK_KERN_SUCCESS;
    case UK_TASK_EVENTS_INFO:
        if (out_x) *out_x = (t->n_send & 0xffffffffull) |
                            (t->n_recv << 32);
        if (out_y) *out_y = (t->n_trap & 0xffffffffull) |
                            (t->n_mig << 32);
        return UK_KERN_SUCCESS;
    case UK_TASK_THREAD_TIMES_INFO:
        if (out_x)
            *out_x = (uint64_t)clock() * 1000000000ull /
                     (uint64_t)CLOCKS_PER_SEC;
        if (out_y) *out_y = 0;
        return UK_KERN_SUCCESS;
    case UK_TASK_DYLD_INFO:
        return UK_KERN_NOT_SUPPORTED;
    default:
        return UK_KERN_INVALID_VALUE;
    }
}

static uk_kern_return_t __attribute__((unused))
uk_mach_task_get_special_port(uk_mach_task *t, uk_mach_port_t task,
                              int which, uk_mach_port_t *out) {
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    if (which < 1 || which > UK_TASK_SPECIAL_MAX)
        return UK_KERN_INVALID_VALUE;
    t->n_task++;
    if (out) *out = t->special_ports[which];
    return UK_KERN_SUCCESS;
}

/* Kernel/host/name special ports are immutable here (loud
 * INVALID_VALUE); the rest accept an existing right-bearing
 * name or NULL to clear.  A terminated task refuses. */
static uk_kern_return_t __attribute__((unused))
uk_mach_task_set_special_port(uk_mach_task *t, uk_mach_port_t task,
                              int which, uk_mach_port_t port) {
    uk_mach_port_entry *e;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    if (which < 1 || which > UK_TASK_SPECIAL_MAX)
        return UK_KERN_INVALID_VALUE;
    if (t->terminated) return UK_KERN_INVALID_CAPABILITY;
    if (which <= UK_TASK_NAME_PORT) return UK_KERN_INVALID_VALUE;
    if (port != UK_MACH_PORT_NULL) {
        e = uk_mach_find(t, port);
        if (!e || (e->recv_refs == 0 && e->send_refs == 0 &&
                   e->send_once_refs == 0))
            return UK_KERN_INVALID_NAME;
    }
    t->n_task++;
    t->special_ports[which] = port;
    return UK_KERN_SUCCESS;
}

/* Suspend/resume are a count ledger in this single-threaded
 * face: no thread actually stops (registered boundary).
 * Resume at count 0 is loud, never a silent no-op. */
static uk_kern_return_t __attribute__((unused))
uk_mach_task_suspend(uk_mach_task *t, uk_mach_port_t task) {
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    if (t->terminated) return UK_KERN_INVALID_CAPABILITY;
    t->n_task++;
    t->suspend_count++;
    return UK_KERN_SUCCESS;
}

static uk_kern_return_t __attribute__((unused))
uk_mach_task_resume(uk_mach_task *t, uk_mach_port_t task) {
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    if (t->terminated) return UK_KERN_INVALID_CAPABILITY;
    if (t->suspend_count == 0) return UK_KERN_INVALID_VALUE;
    t->n_task++;
    t->suspend_count--;
    return UK_KERN_SUCCESS;
}

/* One thread in this face: x = count (1), y = thread_self. */
static uk_kern_return_t __attribute__((unused))
uk_mach_task_threads(uk_mach_task *t, uk_mach_port_t task,
                     uint64_t *out_x, uint64_t *out_y) {
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    t->n_task++;
    if (out_x) *out_x = 1;
    if (out_y) *out_y = t->thread_self;
    return UK_KERN_SUCCESS;
}

/* Terminate sets the flag and refuses later suspend/resume/
 * set_special_port; task_info still reports (terminated bit).
 * Ports/regions are not torn down here: the host owns the
 * task struct lifetime (registered boundary). */
static uk_kern_return_t __attribute__((unused))
uk_mach_task_terminate(uk_mach_task *t, uk_mach_port_t task) {
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    if (t->terminated) return UK_KERN_INVALID_CAPABILITY;
    t->n_task++;
    t->terminated = 1;
    return UK_KERN_SUCCESS;
}

/* ---- phase10: host faces, thread faces, task/thread
 * exception ports, same-source with the MIG 200 / 3600
 * dispatches and the task 3400 exception-port ids below.
 * Flavor/exception/behavior ids are the public ones; packed
 * x/y forms are local clean-room shapes, registered in the
 * phase10 report.  No exception is ever delivered here:
 * registrations are a ledger (single-threaded face), and
 * guard violations still refuse loudly instead of raising
 * EXC_GUARD (phase8 boundary, unchanged). ---- */
#define UK_HOST_BASIC_INFO        1
#define UK_HOST_SCHED_INFO        3
#define UK_HOST_RESOURCE_SIZES    4
#define UK_HOST_PRIORITY_INFO     5
#define UK_HOST_VM_PURGABLE       9
#define UK_CPU_TYPE_ARM64         0x0100000cu
#define UK_SYSTEM_CLOCK           0
#define UK_CALENDAR_CLOCK         1
#define UK_THREAD_BASIC_INFO      3
#define UK_THREAD_IDENTIFIER_INFO 4
#define UK_THREAD_EXTENDED_INFO   5
#define UK_TH_STATE_RUNNING       1
#define UK_TH_STATE_STOPPED       2
#define UK_TH_STATE_HALTED        5
#define UK_THREAD_KERNEL_PORT     1
#define UK_THREAD_INSPECT_PORT    2
#define UK_THREAD_READ_PORT       3
#define UK_THREAD_SPECIAL_MAX     3
#define UK_EXC_BAD_ACCESS         1
#define UK_EXC_BAD_INSTRUCTION    2
#define UK_EXC_ARITHMETIC         3
#define UK_EXC_EMULATION          4
#define UK_EXC_SOFTWARE           5
#define UK_EXC_BREAKPOINT         6
#define UK_EXC_SYSCALL            7
#define UK_EXC_MACH_SYSCALL       8
#define UK_EXC_RPC_ALERT          9
#define UK_EXC_CRASH              10
#define UK_EXC_RESOURCE           11
#define UK_EXC_GUARD              12
#define UK_EXC_CORPSE_NOTIFY      13
#define UK_EXC_MASK_ALL           0x3ffeu /* bits 1..13 */
#define UK_EXCEPTION_DEFAULT      1u
#define UK_EXCEPTION_STATE        2u
#define UK_EXCEPTION_STATE_IDENTITY 3u
#define UK_MACH_EXCEPTION_CODES   0x80000000u

/* basic: x = max_cpus | avail_cpus<<16 | cpu_type<<32,
 * y = page_size | cpu_subtype<<32 (subtype 0 = all).
 * One CPU: this face is single-threaded, registered, and
 * physical memory size is not fabricated (no field here).
 * resource_sizes: x = sizeof(task) | sizeof(port entry)<<32,
 * y = sizeof(vm region) | max_ports<<32 (real local sizes).
 * sched/priority/vm_purgable are known flavors with no
 * honest local values: NOT_SUPPORTED, loudly. */
static uk_kern_return_t __attribute__((unused))
uk_mach_host_info(uk_mach_task *t, uk_mach_port_t host, int flavor,
                  uint64_t *out_x, uint64_t *out_y) {
    if (host != t->host_self) return UK_KERN_INVALID_CAPABILITY;
    t->n_host++;
    switch (flavor) {
    case UK_HOST_BASIC_INFO:
        if (out_x)
            *out_x = 1ull | (1ull << 16) |
                     ((uint64_t)UK_CPU_TYPE_ARM64 << 32);
        if (out_y) *out_y = t->page_size;
        return UK_KERN_SUCCESS;
    case UK_HOST_RESOURCE_SIZES:
        if (out_x)
            *out_x = (uint64_t)sizeof(uk_mach_task) |
                     ((uint64_t)sizeof(uk_mach_port_entry) << 32);
        if (out_y)
            *out_y = (uint64_t)sizeof(uk_mach_vm_region) |
                     ((uint64_t)UK_MACH_MAX_PORTS << 32);
        return UK_KERN_SUCCESS;
    case UK_HOST_SCHED_INFO:
    case UK_HOST_PRIORITY_INFO:
    case UK_HOST_VM_PURGABLE:
        return UK_KERN_NOT_SUPPORTED;
    default:
        return UK_KERN_INVALID_VALUE;
    }
}

static const char uk_mach_kernel_version_str[] =
    "ukernel mach xnu clean-room phase10";

static uk_kern_return_t __attribute__((unused))
uk_mach_host_kernel_version(uk_mach_task *t, uk_mach_port_t host,
                            char *buf, uint32_t cap, uint32_t *out_len) {
    uint32_t len = (uint32_t)sizeof(uk_mach_kernel_version_str);
    if (host != t->host_self) return UK_KERN_INVALID_CAPABILITY;
    t->n_host++;
    if (out_len) *out_len = len;
    if (!buf || cap < len) return UK_KERN_INVALID_ARGUMENT;
    memcpy(buf, uk_mach_kernel_version_str, len);
    return UK_KERN_SUCCESS;
}

static uk_kern_return_t __attribute__((unused))
uk_mach_host_page_size(uk_mach_task *t, uk_mach_port_t host,
                       uint64_t *out) {
    if (host != t->host_self) return UK_KERN_INVALID_CAPABILITY;
    t->n_host++;
    if (out) *out = t->page_size;
    return UK_KERN_SUCCESS;
}

/* Clock service ports are real port objects (kind 7, clock
 * id in context), created once per id and reused.  No clock
 * RPC subsystem yet: sending MIG clock ids to one is an
 * ordinary queue delivery, registered boundary. */
static uk_kern_return_t __attribute__((unused))
uk_mach_host_get_clock_service(uk_mach_task *t, uk_mach_port_t host,
                               int clock_id, uk_mach_port_t *out) {
    uk_mach_port_entry *e;
    if (host != t->host_self) return UK_KERN_INVALID_CAPABILITY;
    if (clock_id != UK_SYSTEM_CLOCK && clock_id != UK_CALENDAR_CLOCK)
        return UK_KERN_INVALID_VALUE;
    t->n_host++;
    if (t->clock_ports[clock_id] &&
        uk_mach_find(t, t->clock_ports[clock_id])) {
        if (out) *out = t->clock_ports[clock_id];
        return UK_KERN_SUCCESS;
    }
    e = uk_mach_new_entry(t, 7);
    if (!e) return UK_KERN_NO_SPACE;
    e->recv_refs = 1; e->send_refs = 1;
    e->context = (uint64_t)clock_id;
    t->clock_ports[clock_id] = e->name;
    if (out) *out = e->name;
    return UK_KERN_SUCCESS;
}

/* basic/extended: x = process CPU ns (clock, system split
 * not modelled), y = run_state | suspend_count<<8.
 * identifier: x = thread_self name as the thread id,
 * y = 0 (dispatch queue address not modelled). */
static uk_kern_return_t __attribute__((unused))
uk_mach_thread_info(uk_mach_task *t, uk_mach_port_t thread,
                    int flavor, uint64_t *out_x, uint64_t *out_y) {
    int state;
    if (thread != t->thread_self) return UK_KERN_INVALID_CAPABILITY;
    t->n_thread++;
    state = t->thread_terminated ? UK_TH_STATE_HALTED
          : t->thread_suspend_count > 0 ? UK_TH_STATE_STOPPED
          : UK_TH_STATE_RUNNING;
    switch (flavor) {
    case UK_THREAD_BASIC_INFO:
    case UK_THREAD_EXTENDED_INFO:
        if (out_x)
            *out_x = (uint64_t)clock() * 1000000000ull /
                     (uint64_t)CLOCKS_PER_SEC;
        if (out_y)
            *out_y = (uint64_t)state |
                     ((uint64_t)(uint32_t)t->thread_suspend_count << 8);
        return UK_KERN_SUCCESS;
    case UK_THREAD_IDENTIFIER_INFO:
        if (out_x) *out_x = t->thread_self;
        if (out_y) *out_y = 0;
        return UK_KERN_SUCCESS;
    default:
        return UK_KERN_INVALID_VALUE;
    }
}

/* Thread suspend/resume are a count ledger like the task
 * face: no thread actually stops (registered boundary).
 * Resume at count 0 is loud, never a silent no-op. */
static uk_kern_return_t __attribute__((unused))
uk_mach_thread_suspend(uk_mach_task *t, uk_mach_port_t thread) {
    if (thread != t->thread_self) return UK_KERN_INVALID_CAPABILITY;
    if (t->thread_terminated) return UK_KERN_INVALID_CAPABILITY;
    t->n_thread++;
    t->thread_suspend_count++;
    return UK_KERN_SUCCESS;
}

static uk_kern_return_t __attribute__((unused))
uk_mach_thread_resume(uk_mach_task *t, uk_mach_port_t thread) {
    if (thread != t->thread_self) return UK_KERN_INVALID_CAPABILITY;
    if (t->thread_terminated) return UK_KERN_INVALID_CAPABILITY;
    if (t->thread_suspend_count == 0) return UK_KERN_INVALID_VALUE;
    t->n_thread++;
    t->thread_suspend_count--;
    return UK_KERN_SUCCESS;
}

/* Terminate sets the flag and refuses later suspend/resume/
 * set_special/set_exception; thread_info still reports
 * (halted state).  The host owns the task struct lifetime. */
static uk_kern_return_t __attribute__((unused))
uk_mach_thread_terminate(uk_mach_task *t, uk_mach_port_t thread) {
    if (thread != t->thread_self) return UK_KERN_INVALID_CAPABILITY;
    if (t->thread_terminated) return UK_KERN_INVALID_CAPABILITY;
    t->n_thread++;
    t->thread_terminated = 1;
    return UK_KERN_SUCCESS;
}

static uk_kern_return_t __attribute__((unused))
uk_mach_thread_get_special_port(uk_mach_task *t,
                                uk_mach_port_t thread, int which,
                                uk_mach_port_t *out) {
    if (thread != t->thread_self) return UK_KERN_INVALID_CAPABILITY;
    if (which < 1 || which > UK_THREAD_SPECIAL_MAX)
        return UK_KERN_INVALID_VALUE;
    t->n_thread++;
    if (out) *out = t->thread_special_ports[which];
    return UK_KERN_SUCCESS;
}

/* Kernel special port is immutable here (loud
 * INVALID_VALUE); inspect/read accept an existing
 * right-bearing name or NULL to clear. */
static uk_kern_return_t __attribute__((unused))
uk_mach_thread_set_special_port(uk_mach_task *t,
                                uk_mach_port_t thread, int which,
                                uk_mach_port_t port) {
    uk_mach_port_entry *e;
    if (thread != t->thread_self) return UK_KERN_INVALID_CAPABILITY;
    if (which < 1 || which > UK_THREAD_SPECIAL_MAX)
        return UK_KERN_INVALID_VALUE;
    if (t->thread_terminated) return UK_KERN_INVALID_CAPABILITY;
    if (which == UK_THREAD_KERNEL_PORT) return UK_KERN_INVALID_VALUE;
    if (port != UK_MACH_PORT_NULL) {
        e = uk_mach_find(t, port);
        if (!e || (e->recv_refs == 0 && e->send_refs == 0 &&
                   e->send_once_refs == 0))
            return UK_KERN_INVALID_NAME;
    }
    t->n_thread++;
    t->thread_special_ports[which] = port;
    return UK_KERN_SUCCESS;
}

/* Exception-port registration ledger shared by task/thread.
 * Mask bits are 1<<EXC_* for types 1..13; behavior base
 * must be DEFAULT/STATE/STATE_IDENTITY, optionally with
 * MACH_EXCEPTION_CODES.  NULL port clears the types. */
static uk_kern_return_t uk_mach_exc_validate(uk_mach_task *t,
        uint32_t mask, uk_mach_port_t port, uint32_t behavior) {
    uk_mach_port_entry *e;
    uint32_t base = behavior & ~UK_MACH_EXCEPTION_CODES;
    if (mask == 0 || (mask & ~UK_EXC_MASK_ALL))
        return UK_KERN_INVALID_VALUE;
    if (base != UK_EXCEPTION_DEFAULT && base != UK_EXCEPTION_STATE &&
        base != UK_EXCEPTION_STATE_IDENTITY)
        return UK_KERN_INVALID_VALUE;
    if (port != UK_MACH_PORT_NULL) {
        e = uk_mach_find(t, port);
        if (!e || (e->recv_refs == 0 && e->send_refs == 0 &&
                   e->send_once_refs == 0))
            return UK_KERN_INVALID_NAME;
    }
    return UK_KERN_SUCCESS;
}

static uk_kern_return_t uk_mach_exc_set(uk_mach_task *t,
        uk_mach_exc_entry *tab, uint32_t mask, uk_mach_port_t port,
        uint32_t behavior, int flavor) {
    uk_kern_return_t rc = uk_mach_exc_validate(t, mask, port, behavior);
    int i;
    if (rc != UK_KERN_SUCCESS) return rc;
    for (i = 1; i <= 13; i++) {
        if (!(mask & (1u << i))) continue;
        tab[i].port = port;
        tab[i].behavior = behavior;
        tab[i].flavor = flavor;
    }
    t->n_exc++;
    return UK_KERN_SUCCESS;
}

/* Fills one entry per masked type, in type order.  A short
 * cap reports the needed count and fills nothing. */
static uk_kern_return_t uk_mach_exc_get(uk_mach_task *t,
        uk_mach_exc_entry *tab, uint32_t mask,
        uint32_t *masks, uk_mach_port_t *ports, uint32_t *behaviors,
        int *flavors, uint32_t cap, uint32_t *count) {
    uint32_t need = 0, n = 0;
    int i;
    if (mask == 0 || (mask & ~UK_EXC_MASK_ALL))
        return UK_KERN_INVALID_VALUE;
    for (i = 1; i <= 13; i++)
        if (mask & (1u << i)) need++;
    if (count) *count = need;
    if (cap < need) return UK_KERN_INVALID_ARGUMENT;
    for (i = 1; i <= 13; i++) {
        if (!(mask & (1u << i))) continue;
        if (masks) masks[n] = 1u << i;
        if (ports) ports[n] = tab[i].port;
        if (behaviors) behaviors[n] = tab[i].behavior;
        if (flavors) flavors[n] = tab[i].flavor;
        n++;
    }
    t->n_exc++;
    return UK_KERN_SUCCESS;
}

static uk_kern_return_t uk_mach_exc_swap(uk_mach_task *t,
        uk_mach_exc_entry *tab, uint32_t mask, uk_mach_port_t port,
        uint32_t behavior, int flavor,
        uint32_t *old_masks, uk_mach_port_t *old_ports,
        uint32_t *old_behaviors, int *old_flavors,
        uint32_t cap, uint32_t *count) {
    uk_kern_return_t rc =
        uk_mach_exc_validate(t, mask, port, behavior);
    if (rc != UK_KERN_SUCCESS) return rc;
    rc = uk_mach_exc_get(t, tab, mask, old_masks, old_ports,
                         old_behaviors, old_flavors, cap, count);
    if (rc != UK_KERN_SUCCESS) return rc; /* nothing changed */
    return uk_mach_exc_set(t, tab, mask, port, behavior, flavor);
}

static uk_kern_return_t __attribute__((unused))
uk_mach_task_set_exception_ports(uk_mach_task *t,
        uk_mach_port_t task, uint32_t mask, uk_mach_port_t port,
        uint32_t behavior, int flavor) {
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    if (t->terminated) return UK_KERN_INVALID_CAPABILITY;
    return uk_mach_exc_set(t, t->task_exc, mask, port, behavior,
                           flavor);
}

static uk_kern_return_t __attribute__((unused))
uk_mach_task_get_exception_ports(uk_mach_task *t,
        uk_mach_port_t task, uint32_t mask,
        uint32_t *masks, uk_mach_port_t *ports, uint32_t *behaviors,
        int *flavors, uint32_t cap, uint32_t *count) {
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    return uk_mach_exc_get(t, t->task_exc, mask, masks, ports,
                           behaviors, flavors, cap, count);
}

static uk_kern_return_t __attribute__((unused))
uk_mach_task_swap_exception_ports(uk_mach_task *t,
        uk_mach_port_t task, uint32_t mask, uk_mach_port_t port,
        uint32_t behavior, int flavor,
        uint32_t *old_masks, uk_mach_port_t *old_ports,
        uint32_t *old_behaviors, int *old_flavors,
        uint32_t cap, uint32_t *count) {
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    if (t->terminated) return UK_KERN_INVALID_CAPABILITY;
    return uk_mach_exc_swap(t, t->task_exc, mask, port, behavior,
                            flavor, old_masks, old_ports,
                            old_behaviors, old_flavors, cap, count);
}

static uk_kern_return_t __attribute__((unused))
uk_mach_thread_set_exception_ports(uk_mach_task *t,
        uk_mach_port_t thread, uint32_t mask, uk_mach_port_t port,
        uint32_t behavior, int flavor) {
    if (thread != t->thread_self) return UK_KERN_INVALID_CAPABILITY;
    if (t->thread_terminated) return UK_KERN_INVALID_CAPABILITY;
    return uk_mach_exc_set(t, t->thread_exc, mask, port, behavior,
                           flavor);
}

static uk_kern_return_t __attribute__((unused))
uk_mach_thread_get_exception_ports(uk_mach_task *t,
        uk_mach_port_t thread, uint32_t mask,
        uint32_t *masks, uk_mach_port_t *ports, uint32_t *behaviors,
        int *flavors, uint32_t cap, uint32_t *count) {
    if (thread != t->thread_self) return UK_KERN_INVALID_CAPABILITY;
    return uk_mach_exc_get(t, t->thread_exc, mask, masks, ports,
                           behaviors, flavors, cap, count);
}

static uk_kern_return_t __attribute__((unused))
uk_mach_thread_swap_exception_ports(uk_mach_task *t,
        uk_mach_port_t thread, uint32_t mask, uk_mach_port_t port,
        uint32_t behavior, int flavor,
        uint32_t *old_masks, uk_mach_port_t *old_ports,
        uint32_t *old_behaviors, int *old_flavors,
        uint32_t cap, uint32_t *count) {
    if (thread != t->thread_self) return UK_KERN_INVALID_CAPABILITY;
    if (t->thread_terminated) return UK_KERN_INVALID_CAPABILITY;
    return uk_mach_exc_swap(t, t->thread_exc, mask, port, behavior,
                            flavor, old_masks, old_ports,
                            old_behaviors, old_flavors, cap, count);
}

/* ---- phase6: MIG mach_port message shim ----
 * Public MIG subsystem 3200 (mach_port.defs) routine ids for the
 * subset below; reply id is request id + 100.  Payload shape is
 * the same local clean-room form as the mach_vm shim: request
 * {u64 a,b,c,d}, reply {i32 RetCode, u32 pad, u64 x, u64 y}
 * (+ inline u32 name array for names).  Unknown ids in
 * [3200,3300) reply KERN_NOT_SUPPORTED, loudly. */
#define UK_MIG_MACH_PORT_NAMES            3201
#define UK_MIG_MACH_PORT_TYPE             3202
#define UK_MIG_MACH_PORT_ALLOCATE         3205
#define UK_MIG_MACH_PORT_DESTROY          3206
#define UK_MIG_MACH_PORT_GET_REFS         3207
#define UK_MIG_MACH_PORT_MOD_REFS         3208
#define UK_MIG_MACH_PORT_MOVE_MEMBER      3212
#define UK_MIG_MACH_PORT_REQUEST_NOTIFICATION 3213
#define UK_MIG_MACH_PORT_INSERT_RIGHT     3214
#define UK_MIG_MACH_PORT_GET_SRIGHTS      3221
#define UK_MIG_MACH_PORT_INSERT_MEMBER    3225
#define UK_MIG_MACH_PORT_EXTRACT_MEMBER   3226
#define UK_MIG_MACH_PORT_GET_CONTEXT      3227
#define UK_MIG_MACH_PORT_SET_CONTEXT      3228
#define UK_MIG_MACH_PORT_CONSTRUCT        3230
#define UK_MIG_MACH_PORT_DESTRUCT         3231
/* phase7 remaining mach_port.defs routine ids */
#define UK_MIG_MACH_PORT_RENAME           3203
#define UK_MIG_MACH_PORT_ALLOCATE_NAME    3204
#define UK_MIG_MACH_PORT_PEEK             3209
#define UK_MIG_MACH_PORT_SET_MSCOUNT      3210
#define UK_MIG_MACH_PORT_GET_SET_STATUS   3211
#define UK_MIG_MACH_PORT_EXTRACT_RIGHT    3215
#define UK_MIG_MACH_PORT_SET_SEQNO        3216
#define UK_MIG_MACH_PORT_GET_ATTRIBUTES   3217
#define UK_MIG_MACH_PORT_SET_ATTRIBUTES   3218
/* phase8: subsystem-3200 sequence ids for qos/full/space_info;
 * payload shape is the local clean-room form, as above */
#define UK_MIG_MACH_PORT_ALLOCATE_QOS     3219
#define UK_MIG_MACH_PORT_ALLOCATE_FULL    3220
#define UK_MIG_MACH_PORT_SPACE_INFO       3222

static uk_kern_return_t uk_mach_mig_port_dispatch(uk_mach_task *t,
        const uint8_t *req, uint32_t req_size,
        uint8_t *reply, uint32_t reply_cap, uint32_t *reply_size) {
    uk_mach_msg_header_t hdr, rh;
    uint64_t f[4], a, b, c, d, x = 0, y = 0;
    uk_kern_return_t rc = UK_KERN_SUCCESS;
    uint32_t out_data = 0;
    if (req_size < sizeof(hdr) + 32 || reply_cap < sizeof(hdr) + 24)
        return UK_KERN_INVALID_ARGUMENT;
    memcpy(&hdr, req, sizeof(hdr));
    memcpy(f, req + sizeof(hdr), 32);
    a = f[0]; b = f[1]; c = f[2]; d = f[3];
    t->n_mig++;
    switch (hdr.msgh_id) {
    case UK_MIG_MACH_PORT_NAMES: {
        uint32_t cnt = 0;
        rc = uk_mach_port_names(t, NULL, 0, &cnt);
        x = cnt;
        if (rc == UK_KERN_INVALID_ARGUMENT) {
            if (cnt > (reply_cap - sizeof(hdr) - 24) / 4) {
                rc = UK_KERN_NO_SPACE;
                break;
            }
            rc = uk_mach_port_names(
                t, (uk_mach_port_t *)(reply + sizeof(hdr) + 24),
                cnt, &cnt);
            if (rc == UK_KERN_SUCCESS) out_data = cnt * 4;
        }
        break;
    }
    case UK_MIG_MACH_PORT_TYPE: {
        uint32_t ty = 0;
        rc = uk_mach_port_type(t, (uk_mach_port_t)a, &ty);
        x = ty;
        break;
    }
    case UK_MIG_MACH_PORT_ALLOCATE: {
        uk_mach_port_t name = 0;
        rc = uk_mach_port_allocate(t, t->task_self, (int)a, &name);
        x = name;
        break;
    }
    case UK_MIG_MACH_PORT_DESTROY:
        rc = uk_mach_port_deallocate(t, t->task_self,
                                     (uk_mach_port_t)a);
        break;
    case UK_MIG_MACH_PORT_GET_REFS: {
        int refs = 0;
        rc = uk_mach_port_get_refs(t, (uk_mach_port_t)a, (int)b, &refs);
        x = (uint64_t)(int64_t)refs;
        break;
    }
    case UK_MIG_MACH_PORT_MOD_REFS:
        rc = uk_mach_port_mod_refs(t, t->task_self, (uk_mach_port_t)a,
                                   (int)b, (int)(int64_t)c);
        break;
    case UK_MIG_MACH_PORT_MOVE_MEMBER:
        rc = uk_mach_port_move_member(t, t->task_self,
                                      (uk_mach_port_t)a,
                                      (uk_mach_port_t)b,
                                      (uk_mach_port_t)c);
        break;
    case UK_MIG_MACH_PORT_REQUEST_NOTIFICATION: {
        uk_mach_port_t previous = 0;
        rc = uk_mach_port_request_notification_ex(
            t, t->task_self, (uk_mach_port_t)a, (int)b, (int)c,
            (uk_mach_port_t)d, &previous);
        x = previous;
        break;
    }
    case UK_MIG_MACH_PORT_INSERT_RIGHT:
        rc = uk_mach_port_insert_right(t, t->task_self,
                                       (uk_mach_port_t)a, (int)b);
        break;
    case UK_MIG_MACH_PORT_GET_SRIGHTS: {
        int refs = 0;
        rc = uk_mach_port_get_srights(t, (uk_mach_port_t)a, &refs);
        x = (uint64_t)(int64_t)refs;
        break;
    }
    case UK_MIG_MACH_PORT_INSERT_MEMBER:
        rc = uk_mach_port_insert_member(t, t->task_self,
                                        (uk_mach_port_t)a,
                                        (uk_mach_port_t)b);
        break;
    case UK_MIG_MACH_PORT_EXTRACT_MEMBER:
        rc = uk_mach_port_extract_member(t, t->task_self,
                                         (uk_mach_port_t)a,
                                         (uk_mach_port_t)b);
        break;
    case UK_MIG_MACH_PORT_GET_CONTEXT:
        rc = uk_mach_port_get_context(t, (uk_mach_port_t)a, &x);
        break;
    case UK_MIG_MACH_PORT_SET_CONTEXT:
        rc = uk_mach_port_set_context(t, (uk_mach_port_t)a, b);
        break;
    case UK_MIG_MACH_PORT_CONSTRUCT: {
        uk_mach_port_t name = 0;
        rc = uk_mach_port_construct(t, t->task_self, (uint32_t)a,
                                    (int)b, c, &name);
        x = name;
        break;
    }
    case UK_MIG_MACH_PORT_DESTRUCT:
        rc = uk_mach_port_destruct(t, t->task_self, (uk_mach_port_t)a,
                                   (int)b);
        break;
    case UK_MIG_MACH_PORT_RENAME:
        rc = uk_mach_port_rename(t, t->task_self, (uk_mach_port_t)a,
                                 (uk_mach_port_t)b);
        break;
    case UK_MIG_MACH_PORT_ALLOCATE_NAME:
        rc = uk_mach_port_allocate_name(t, t->task_self, (int)a,
                                        (uk_mach_port_t)b);
        x = b;
        break;
    case UK_MIG_MACH_PORT_PEEK: {
        uint32_t seqno = 0, msize = 0;
        int32_t mid = 0;
        rc = uk_mach_port_peek(t, (uk_mach_port_t)a, &seqno, &msize,
                               &mid);
        x = seqno;
        y = ((uint64_t)msize << 32) | (uint32_t)mid;
        break;
    }
    case UK_MIG_MACH_PORT_SET_MSCOUNT:
        rc = uk_mach_port_set_mscount(t, t->task_self,
                                      (uk_mach_port_t)a, (int)b);
        break;
    case UK_MIG_MACH_PORT_GET_SET_STATUS: {
        uint32_t cnt = 0;
        rc = uk_mach_port_get_set_status(t, t->task_self,
                                         (uk_mach_port_t)a, NULL, 0,
                                         &cnt);
        x = cnt;
        if (rc == UK_KERN_INVALID_ARGUMENT) {
            if (cnt > (reply_cap - sizeof(hdr) - 24) / 4) {
                rc = UK_KERN_NO_SPACE;
                break;
            }
            rc = uk_mach_port_get_set_status(
                t, t->task_self, (uk_mach_port_t)a,
                (uk_mach_port_t *)(reply + sizeof(hdr) + 24),
                cnt, &cnt);
            if (rc == UK_KERN_SUCCESS) out_data = cnt * 4;
        }
        break;
    }
    case UK_MIG_MACH_PORT_EXTRACT_RIGHT: {
        uk_mach_port_t extracted = 0;
        rc = uk_mach_port_extract_right(t, t->task_self,
                                        (uk_mach_port_t)a, (int)b,
                                        &extracted);
        x = extracted;
        break;
    }
    case UK_MIG_MACH_PORT_SET_SEQNO:
        rc = uk_mach_port_set_seqno(t, t->task_self,
                                    (uk_mach_port_t)a, (uint32_t)b);
        break;
    case UK_MIG_MACH_PORT_GET_ATTRIBUTES:
        rc = uk_mach_port_get_attributes(t, t->task_self,
                                         (uk_mach_port_t)a, (int)b,
                                         &x, &y);
        break;
    case UK_MIG_MACH_PORT_SET_ATTRIBUTES:
        rc = uk_mach_port_set_attributes(t, t->task_self,
                                         (uk_mach_port_t)a, (int)b, c);
        break;
    case UK_MIG_MACH_PORT_ALLOCATE_QOS: {
        uk_mach_port_t name = 0;
        rc = uk_mach_port_allocate_qos(t, t->task_self, (int)a,
                                       (int)b, (int)c,
                                       (uk_mach_port_t)d, &name);
        x = name;
        break;
    }
    case UK_MIG_MACH_PORT_ALLOCATE_FULL: {
        uk_mach_port_t name = 0;
        rc = uk_mach_port_allocate_full(t, t->task_self, (int)a,
                                        (uk_mach_port_t)b, (int)c,
                                        &name);
        x = name;
        break;
    }
    case UK_MIG_MACH_PORT_SPACE_INFO:
        rc = uk_mach_port_space_info(t, t->task_self, &x, &y);
        break;
    default:
        t->n_mig_unsupported++;
        rc = UK_KERN_NOT_SUPPORTED;
        break;
    }
    (void)y;
    memset(&rh, 0, sizeof(rh));
    rh.msgh_bits = UK_MACH_MSG_TYPE_COPY_SEND;
    rh.msgh_size = (uint32_t)sizeof(hdr) + 24 + out_data;
    rh.msgh_remote_port = t->task_self;
    rh.msgh_local_port = hdr.msgh_local_port;
    rh.msgh_id = hdr.msgh_id + 100;
    memcpy(reply, &rh, sizeof(rh));
    memcpy(reply + sizeof(hdr), &rc, 4);
    memset(reply + sizeof(hdr) + 4, 0, 4);
    memcpy(reply + sizeof(hdr) + 8, &x, 8);
    memcpy(reply + sizeof(hdr) + 16, &y, 8);
    *reply_size = rh.msgh_size;
    return UK_KERN_SUCCESS;
}


/* ---- phase9: MIG task message shim ----
 * Subsystem-3400 sequence ids for the task faces above;
 * reply id is request id + 100.  Payload shape is the same
 * local clean-room form as the mach_port shim: request
 * {u64 a,b,c,d}, reply {i32 RetCode, u32 pad, u64 x, u64 y}.
 * Unknown ids in [3400,3500) reply KERN_NOT_SUPPORTED. */
#define UK_MIG_TASK_TERMINATE       3402
#define UK_MIG_TASK_THREADS         3403
#define UK_MIG_TASK_INFO            3406
#define UK_MIG_TASK_SUSPEND         3408
#define UK_MIG_TASK_RESUME          3409
#define UK_MIG_TASK_GET_SPECIAL_PORT 3410
#define UK_MIG_TASK_SET_SPECIAL_PORT 3411
/* phase10: task exception-port ids in the same subsystem */
#define UK_MIG_TASK_SET_EXCEPTION_PORTS  3414
#define UK_MIG_TASK_GET_EXCEPTION_PORTS  3415
#define UK_MIG_TASK_SWAP_EXCEPTION_PORTS 3416

static uk_kern_return_t uk_mach_mig_task_dispatch(uk_mach_task *t,
        const uint8_t *req, uint32_t req_size,
        uint8_t *reply, uint32_t reply_cap, uint32_t *reply_size) {
    uk_mach_msg_header_t hdr, rh;
    uint64_t f[4], a, b, c, d, x = 0, y = 0;
    uk_kern_return_t rc = UK_KERN_SUCCESS;
    uint32_t out_data = 0;
    if (req_size < sizeof(hdr) + 32 || reply_cap < sizeof(hdr) + 24)
        return UK_KERN_INVALID_ARGUMENT;
    memcpy(&hdr, req, sizeof(hdr));
    memcpy(f, req + sizeof(hdr), 32);
    a = f[0]; b = f[1]; c = f[2]; d = f[3];
    t->n_mig++;
    switch (hdr.msgh_id) {
    case UK_MIG_TASK_TERMINATE:
        rc = uk_mach_task_terminate(t, t->task_self);
        break;
    case UK_MIG_TASK_THREADS:
        rc = uk_mach_task_threads(t, t->task_self, &x, &y);
        break;
    case UK_MIG_TASK_INFO:
        rc = uk_mach_task_info(t, t->task_self, (int)a, &x, &y);
        break;
    case UK_MIG_TASK_SUSPEND:
        rc = uk_mach_task_suspend(t, t->task_self);
        break;
    case UK_MIG_TASK_RESUME:
        rc = uk_mach_task_resume(t, t->task_self);
        break;
    case UK_MIG_TASK_GET_SPECIAL_PORT: {
        uk_mach_port_t name = 0;
        rc = uk_mach_task_get_special_port(t, t->task_self,
                                           (int)a, &name);
        x = name;
        break;
    }
    case UK_MIG_TASK_SET_SPECIAL_PORT:
        rc = uk_mach_task_set_special_port(t, t->task_self,
                                           (int)a,
                                           (uk_mach_port_t)b);
        break;
    case UK_MIG_TASK_SET_EXCEPTION_PORTS:
        rc = uk_mach_task_set_exception_ports(
            t, t->task_self, (uint32_t)a, (uk_mach_port_t)b,
            (uint32_t)c, (int)(int64_t)d);
        break;
    case UK_MIG_TASK_GET_EXCEPTION_PORTS:
    case UK_MIG_TASK_SWAP_EXCEPTION_PORTS: {
        /* phase10: x = entry count, y = first port |
         * first behavior<<32; inline entries follow the
         * fixed reply, each {u32 mask, port, behavior,
         * i32 flavor}.  Swap returns the old entries. */
        uint32_t masks[13], behs[13], cnt = 0, i;
        uk_mach_port_t ports[13];
        int flavs[13];
        if (reply_cap < sizeof(hdr) + 24 + 13 * 16) {
            rc = UK_KERN_NO_SPACE;
            break;
        }
        rc = hdr.msgh_id == UK_MIG_TASK_GET_EXCEPTION_PORTS
            ? uk_mach_task_get_exception_ports(
                  t, t->task_self, (uint32_t)a, masks, ports,
                  behs, flavs, 13, &cnt)
            : uk_mach_task_swap_exception_ports(
                  t, t->task_self, (uint32_t)a, (uk_mach_port_t)b,
                  (uint32_t)c, (int)(int64_t)d, masks, ports,
                  behs, flavs, 13, &cnt);
        x = cnt;
        if (rc == UK_KERN_SUCCESS && cnt > 0) {
            y = ports[0] | ((uint64_t)behs[0] << 32);
            for (i = 0; i < cnt; i++) {
                uint32_t ent[4];
                ent[0] = masks[i]; ent[1] = ports[i];
                ent[2] = behs[i]; ent[3] = (uint32_t)flavs[i];
                memcpy(reply + sizeof(hdr) + 24 + i * 16, ent, 16);
            }
            out_data = cnt * 16;
        }
        break;
    }
    default:
        t->n_mig_unsupported++;
        rc = UK_KERN_NOT_SUPPORTED;
        break;
    }
    memset(&rh, 0, sizeof(rh));
    rh.msgh_bits = UK_MACH_MSG_TYPE_COPY_SEND;
    rh.msgh_size = (uint32_t)sizeof(hdr) + 24 + out_data;
    rh.msgh_remote_port = t->task_self;
    rh.msgh_local_port = hdr.msgh_local_port;
    rh.msgh_id = hdr.msgh_id + 100;
    memcpy(reply, &rh, sizeof(rh));
    memcpy(reply + sizeof(hdr), &rc, 4);
    memset(reply + sizeof(hdr) + 4, 0, 4);
    memcpy(reply + sizeof(hdr) + 8, &x, 8);
    memcpy(reply + sizeof(hdr) + 16, &y, 8);
    *reply_size = rh.msgh_size;
    return UK_KERN_SUCCESS;
}

/* ---- phase10: MIG host (subsystem 200) and thread
 * (subsystem 3600) message shims.  Sequence ids within
 * each subsystem; reply id is request id + 100.  Payload
 * shape is the same local clean-room form as the other
 * shims: request {u64 a,b,c,d}, reply {i32 RetCode,
 * u32 pad, u64 x, u64 y} plus inline data where noted.
 * Host RPCs are addressed to host_self, thread RPCs to
 * thread_self (see uk_mach_msg routing).  Unknown ids in
 * [200,300) / [3600,3700) reply KERN_NOT_SUPPORTED. ---- */
#define UK_MIG_HOST_INFO             201
#define UK_MIG_HOST_KERNEL_VERSION   202
#define UK_MIG_HOST_PAGE_SIZE        203
#define UK_MIG_HOST_GET_CLOCK_SERVICE 207
#define UK_MIG_THREAD_TERMINATE      3601
#define UK_MIG_THREAD_GET_EXCEPTION_PORTS  3604
#define UK_MIG_THREAD_SET_EXCEPTION_PORTS  3605
#define UK_MIG_THREAD_SWAP_EXCEPTION_PORTS 3606
#define UK_MIG_THREAD_INFO           3609
#define UK_MIG_THREAD_SUSPEND        3610
#define UK_MIG_THREAD_RESUME         3611
#define UK_MIG_THREAD_GET_SPECIAL_PORT 3614
#define UK_MIG_THREAD_SET_SPECIAL_PORT 3615

static uk_kern_return_t uk_mach_mig_host_dispatch(uk_mach_task *t,
        const uint8_t *req, uint32_t req_size,
        uint8_t *reply, uint32_t reply_cap, uint32_t *reply_size) {
    uk_mach_msg_header_t hdr, rh;
    uint64_t f[4], a, x = 0, y = 0;
    uk_kern_return_t rc = UK_KERN_SUCCESS;
    uint32_t out_data = 0;
    if (req_size < sizeof(hdr) + 32 || reply_cap < sizeof(hdr) + 24)
        return UK_KERN_INVALID_ARGUMENT;
    memcpy(&hdr, req, sizeof(hdr));
    memcpy(f, req + sizeof(hdr), 32);
    a = f[0];
    t->n_mig++;
    switch (hdr.msgh_id) {
    case UK_MIG_HOST_INFO:
        rc = uk_mach_host_info(t, t->host_self, (int)a, &x, &y);
        break;
    case UK_MIG_HOST_KERNEL_VERSION: {
        /* inline NUL-terminated string after the fixed reply */
        uint32_t len = 0;
        if (reply_cap < sizeof(hdr) + 24 +
                        (uint32_t)sizeof(uk_mach_kernel_version_str)) {
            rc = UK_KERN_NO_SPACE;
            break;
        }
        rc = uk_mach_host_kernel_version(
            t, t->host_self, (char *)(reply + sizeof(hdr) + 24),
            reply_cap - (uint32_t)sizeof(hdr) - 24, &len);
        x = len;
        if (rc == UK_KERN_SUCCESS) out_data = len;
        break;
    }
    case UK_MIG_HOST_PAGE_SIZE:
        rc = uk_mach_host_page_size(t, t->host_self, &x);
        break;
    case UK_MIG_HOST_GET_CLOCK_SERVICE: {
        uk_mach_port_t name = 0;
        rc = uk_mach_host_get_clock_service(t, t->host_self,
                                            (int)a, &name);
        x = name;
        break;
    }
    default:
        t->n_mig_unsupported++;
        rc = UK_KERN_NOT_SUPPORTED;
        break;
    }
    memset(&rh, 0, sizeof(rh));
    rh.msgh_bits = UK_MACH_MSG_TYPE_COPY_SEND;
    rh.msgh_size = (uint32_t)sizeof(hdr) + 24 + out_data;
    rh.msgh_remote_port = t->host_self;
    rh.msgh_local_port = hdr.msgh_local_port;
    rh.msgh_id = hdr.msgh_id + 100;
    memcpy(reply, &rh, sizeof(rh));
    memcpy(reply + sizeof(hdr), &rc, 4);
    memset(reply + sizeof(hdr) + 4, 0, 4);
    memcpy(reply + sizeof(hdr) + 8, &x, 8);
    memcpy(reply + sizeof(hdr) + 16, &y, 8);
    *reply_size = rh.msgh_size;
    return UK_KERN_SUCCESS;
}

static uk_kern_return_t uk_mach_mig_thread_dispatch(uk_mach_task *t,
        const uint8_t *req, uint32_t req_size,
        uint8_t *reply, uint32_t reply_cap, uint32_t *reply_size) {
    uk_mach_msg_header_t hdr, rh;
    uint64_t f[4], a, b, c, d, x = 0, y = 0;
    uk_kern_return_t rc = UK_KERN_SUCCESS;
    uint32_t out_data = 0;
    if (req_size < sizeof(hdr) + 32 || reply_cap < sizeof(hdr) + 24)
        return UK_KERN_INVALID_ARGUMENT;
    memcpy(&hdr, req, sizeof(hdr));
    memcpy(f, req + sizeof(hdr), 32);
    a = f[0]; b = f[1]; c = f[2]; d = f[3];
    t->n_mig++;
    switch (hdr.msgh_id) {
    case UK_MIG_THREAD_TERMINATE:
        rc = uk_mach_thread_terminate(t, t->thread_self);
        break;
    case UK_MIG_THREAD_INFO:
        rc = uk_mach_thread_info(t, t->thread_self, (int)a, &x, &y);
        break;
    case UK_MIG_THREAD_SUSPEND:
        rc = uk_mach_thread_suspend(t, t->thread_self);
        break;
    case UK_MIG_THREAD_RESUME:
        rc = uk_mach_thread_resume(t, t->thread_self);
        break;
    case UK_MIG_THREAD_GET_SPECIAL_PORT: {
        uk_mach_port_t name = 0;
        rc = uk_mach_thread_get_special_port(t, t->thread_self,
                                             (int)a, &name);
        x = name;
        break;
    }
    case UK_MIG_THREAD_SET_SPECIAL_PORT:
        rc = uk_mach_thread_set_special_port(t, t->thread_self,
                                             (int)a,
                                             (uk_mach_port_t)b);
        break;
    case UK_MIG_THREAD_SET_EXCEPTION_PORTS:
        rc = uk_mach_thread_set_exception_ports(
            t, t->thread_self, (uint32_t)a, (uk_mach_port_t)b,
            (uint32_t)c, (int)(int64_t)d);
        break;
    case UK_MIG_THREAD_GET_EXCEPTION_PORTS:
    case UK_MIG_THREAD_SWAP_EXCEPTION_PORTS: {
        /* same inline entry shape as the task face */
        uint32_t masks[13], behs[13], cnt = 0, i;
        uk_mach_port_t ports[13];
        int flavs[13];
        if (reply_cap < sizeof(hdr) + 24 + 13 * 16) {
            rc = UK_KERN_NO_SPACE;
            break;
        }
        rc = hdr.msgh_id == UK_MIG_THREAD_GET_EXCEPTION_PORTS
            ? uk_mach_thread_get_exception_ports(
                  t, t->thread_self, (uint32_t)a, masks, ports,
                  behs, flavs, 13, &cnt)
            : uk_mach_thread_swap_exception_ports(
                  t, t->thread_self, (uint32_t)a, (uk_mach_port_t)b,
                  (uint32_t)c, (int)(int64_t)d, masks, ports,
                  behs, flavs, 13, &cnt);
        x = cnt;
        if (rc == UK_KERN_SUCCESS && cnt > 0) {
            y = ports[0] | ((uint64_t)behs[0] << 32);
            for (i = 0; i < cnt; i++) {
                uint32_t ent[4];
                ent[0] = masks[i]; ent[1] = ports[i];
                ent[2] = behs[i]; ent[3] = (uint32_t)flavs[i];
                memcpy(reply + sizeof(hdr) + 24 + i * 16, ent, 16);
            }
            out_data = cnt * 16;
        }
        break;
    }
    default:
        t->n_mig_unsupported++;
        rc = UK_KERN_NOT_SUPPORTED;
        break;
    }
    memset(&rh, 0, sizeof(rh));
    rh.msgh_bits = UK_MACH_MSG_TYPE_COPY_SEND;
    rh.msgh_size = (uint32_t)sizeof(hdr) + 24 + out_data;
    rh.msgh_remote_port = t->thread_self;
    rh.msgh_local_port = hdr.msgh_local_port;
    rh.msgh_id = hdr.msgh_id + 100;
    memcpy(reply, &rh, sizeof(rh));
    memcpy(reply + sizeof(hdr), &rc, 4);
    memset(reply + sizeof(hdr) + 4, 0, 4);
    memcpy(reply + sizeof(hdr) + 8, &x, 8);
    memcpy(reply + sizeof(hdr) + 16, &y, 8);
    *reply_size = rh.msgh_size;
    return UK_KERN_SUCCESS;
}

/* mach_msg(msg, option, send_size, rcv_size, rcv_name, timeout, notify)
 * Inline copy semantics.  timeout==0 with the matching *_TIMEOUT
 * option means poll: full queue / empty queue report TIMED_OUT
 * instead of blocking (single-threaded phase1 never blocks). */
static uint32_t uk_mach_msg(uk_mach_task *t, void *msg, uint32_t option,
        uint32_t send_size, uint32_t rcv_size, uk_mach_port_t rcv_name,
        uint32_t timeout) {
    uk_mach_msg_header_t hdr;
    (void)timeout;
    if (!msg) return UK_MACH_SEND_INVALID_HEADER;
    if (option & UK_MACH_SEND_MSG) {
        uk_mach_port_entry *dst;
        uk_mach_queued_msg *slot;
        uint32_t rc;
        if (send_size < sizeof(hdr) || send_size > UK_MACH_MSG_MAX)
            return UK_MACH_SEND_TOO_LARGE;
        memcpy(&hdr, msg, sizeof(hdr));
        if (hdr.msgh_size != send_size) return UK_MACH_SEND_INVALID_HEADER;
        if (hdr.msgh_voucher_port != UK_MACH_PORT_NULL) {
            /* phase3: voucher port must name a voucher object */
            uk_mach_port_entry *v =
                uk_mach_find(t, hdr.msgh_voucher_port);
            if (!v || v->kind != 5)
                return UK_MACH_SEND_INVALID_HEADER;
            t->n_voucher++;
        }
        if ((hdr.msgh_remote_port == t->task_self &&
             ((hdr.msgh_id >= 4800 && hdr.msgh_id < 4900) ||
              (hdr.msgh_id >= 3400 && hdr.msgh_id < 3500) ||
              (hdr.msgh_id >= 3200 && hdr.msgh_id < 3300))) ||
            (hdr.msgh_remote_port == t->host_self &&
             hdr.msgh_id >= 200 && hdr.msgh_id < 300) ||
            (hdr.msgh_remote_port == t->thread_self &&
             hdr.msgh_id >= 3600 && hdr.msgh_id < 3700)) {
            /* phase5/6 MIG mach_vm / mach_port RPC: dispatch,
             * queue reply to
             * the local port (space checked before executing so
             * a full reply queue never half-applies). */
            static uint8_t mig_reply[UK_MACH_MSG_MAX];
            uint32_t mig_reply_size = 0;
            uk_mach_port_entry *rp = NULL, *real = NULL;
            if (hdr.msgh_local_port != UK_MACH_PORT_NULL) {
                rp = uk_mach_find(t, hdr.msgh_local_port);
                if (!rp) return UK_MACH_SEND_INVALID_DEST;
                real = uk_mach_resolve(rp);
                if (!real->used || real->kind != 0 ||
                    real->recv_refs == 0)
                    return UK_MACH_SEND_INVALID_DEST;
                if (real->q_count >= real->queue_limit) {
                    t->n_timeouts++;
                    return UK_MACH_SEND_TIMED_OUT;
                }
            }
            if ((hdr.msgh_id >= 3200 && hdr.msgh_id < 3300
                    ? uk_mach_mig_port_dispatch(t, (const uint8_t *)msg,
                          send_size, mig_reply, sizeof(mig_reply),
                          &mig_reply_size)
                 : hdr.msgh_id >= 3400 && hdr.msgh_id < 3500
                    ? uk_mach_mig_task_dispatch(t, (const uint8_t *)msg,
                          send_size, mig_reply, sizeof(mig_reply),
                          &mig_reply_size)
                 : hdr.msgh_id >= 200 && hdr.msgh_id < 300
                    ? uk_mach_mig_host_dispatch(t, (const uint8_t *)msg,
                          send_size, mig_reply, sizeof(mig_reply),
                          &mig_reply_size)
                 : hdr.msgh_id >= 3600 && hdr.msgh_id < 3700
                    ? uk_mach_mig_thread_dispatch(t, (const uint8_t *)msg,
                          send_size, mig_reply, sizeof(mig_reply),
                          &mig_reply_size)
                    : uk_mach_mig_vm_dispatch(t, (const uint8_t *)msg,
                          send_size, mig_reply, sizeof(mig_reply),
                          &mig_reply_size)) != UK_KERN_SUCCESS)
                return UK_MACH_SEND_INVALID_DATA;
            if (real) {
                uk_mach_queued_msg *slot =
                    &real->queue[(real->q_head + real->q_count) %
                                 UK_MACH_QUEUE_DEPTH];
                slot->size = mig_reply_size;
                memcpy(slot->data, mig_reply, mig_reply_size);
                memset(slot->ool, 0, sizeof(slot->ool));
                slot->ool_count = 0;
                real->q_count++;
            }
            t->n_send++;
            if (!(option & UK_MACH_RCV_MSG)) return UK_MACH_MSG_SUCCESS;
            if (rcv_name == UK_MACH_PORT_NULL)
                rcv_name = hdr.msgh_local_port;
            goto mig_rcv;
        }
        dst = uk_mach_find(t, hdr.msgh_remote_port);
        if (dst && dst->kind == 3) {
            /* cross-task alias: rights live on the alias entry,
             * queue on the real entry in the owning task */
            uk_mach_port_entry *real = uk_mach_resolve(dst);
            if (!real->used || real->kind != 0 ||
                (dst->send_refs == 0 && dst->send_once_refs == 0 &&
                 dst->recv_refs == 0)) {
                t->n_dead_sends++;
                return UK_MACH_SEND_INVALID_DEST;
            }
            dst = real;
        } else if (!dst || dst->kind != 0 ||
            (dst->send_refs == 0 && dst->send_once_refs == 0)) {
            /* recv_refs may be 0 after MOVE_RECEIVE to another
             * task: the queue lives on, dead names are kind 2 */
            t->n_dead_sends++;
            return UK_MACH_SEND_INVALID_DEST;
        }
        {
            uint8_t *ool[UK_MACH_MAX_OOL];
            uint32_t ool_size[UK_MACH_MAX_OOL];
            uint32_t ool_offset[UK_MACH_MAX_OOL];
            int ool_count = 0, oi;
            memset(ool, 0, sizeof(ool));
            memset(ool_size, 0, sizeof(ool_size)); /* phase9 */
            memset(ool_offset, 0, sizeof(ool_offset));
            if (hdr.msgh_bits & UK_MACH_MSGH_BITS_COMPLEX) {
                rc = uk_mach_apply_descriptors(t, (const uint8_t *)msg,
                                               send_size, ool,
                                               ool_size, ool_offset,
                                               &ool_count);
                if (rc) {
                    for (oi = 0; oi < ool_count; oi++) free(ool[oi]);
                    return rc;
                }
            }
            if (dst->q_count >= dst->queue_limit) {
                for (oi = 0; oi < ool_count; oi++) free(ool[oi]);
                t->n_timeouts++;
                return UK_MACH_SEND_TIMED_OUT;
            }
            slot = &dst->queue[(dst->q_head + dst->q_count) %
                               UK_MACH_QUEUE_DEPTH];
            slot->size = send_size;
            memcpy(slot->data, msg, send_size);
            memcpy(slot->ool, ool, sizeof(ool));
            memcpy(slot->ool_size, ool_size, sizeof(ool_size));
            memcpy(slot->ool_offset, ool_offset, sizeof(ool_offset));
            slot->ool_count = ool_count;
            dst->q_count++;
        }
        /* send-once consumption: remote disposition MOVE_SEND_ONCE */
        if (UK_MACH_MSGH_BITS_REMOTE(hdr.msgh_bits) ==
                UK_MACH_MSG_TYPE_MOVE_SEND_ONCE &&
            dst->send_once_refs > 0)
            dst->send_once_refs--;
        t->n_send++;
        if (!(option & UK_MACH_RCV_MSG)) return UK_MACH_MSG_SUCCESS;
        if (rcv_name == UK_MACH_PORT_NULL) rcv_name = hdr.msgh_local_port;
    }
  mig_rcv:
    if (option & UK_MACH_RCV_MSG) {
        uk_mach_port_entry *src = uk_mach_find(t, rcv_name);
        uk_mach_queued_msg *slot = NULL;
        uk_mach_port_entry *owner = NULL;
        int i;
        if (!src) return UK_MACH_RCV_INVALID_NAME;
        if (src->kind == 3) { /* cross-task moved-receive alias */
            if (src->recv_refs == 0) return UK_MACH_RCV_INVALID_NAME;
            owner = uk_mach_resolve(src);
            if (!owner->used) return UK_MACH_RCV_INVALID_NAME;
        } else if (src->kind == 0) {
            if (src->recv_refs == 0) return UK_MACH_RCV_INVALID_NAME;
            owner = src;
        } else if (src->kind == 1) { /* port set: first ready member */
            for (i = 0; i < src->member_count; i++) {
                uk_mach_port_entry *m = &t->ports[src->members[i]];
                if (m->used && m->q_count > 0) { owner = m; break; }
            }
            if (!owner) { t->n_timeouts++; return UK_MACH_RCV_TIMED_OUT; }
        } else {
            return UK_MACH_RCV_INVALID_NAME;
        }
        if (owner->q_count == 0) {
            t->n_timeouts++;
            return UK_MACH_RCV_TIMED_OUT;
        }
        slot = &owner->queue[owner->q_head];
        if (slot->size > rcv_size) return UK_MACH_RCV_TOO_LARGE;
        if (slot->ool_count > 0) {
            /* Each OOL lands in a fresh receiver VM region; any
             * failure rolls the new regions back and keeps the
             * message queued, loudly. */
            uint64_t va[UK_MACH_MAX_OOL];
            int oi, done = 0;
            memset(va, 0, sizeof(va));
            for (oi = 0; oi < slot->ool_count; oi++) {
                if (uk_mach_vm_allocate(t, t->task_self, &va[oi],
                                        slot->ool_size[oi],
                                        UK_VM_FLAGS_ANYWHERE)
                        != UK_KERN_SUCCESS)
                    break;
                uk_mach_vm_write(t, va[oi], slot->ool[oi],
                                 slot->ool_size[oi]);
                done++;
            }
            if (done < slot->ool_count) {
                for (oi = 0; oi < done; oi++)
                    uk_mach_vm_deallocate(t, t->task_self, va[oi],
                                          slot->ool_size[oi]);
                return UK_MACH_RCV_INVALID_DATA;
            }
            memcpy(msg, slot->data, slot->size);
            for (oi = 0; oi < slot->ool_count; oi++) {
                uk_mach_msg_ool_descriptor_t od;
                memcpy(&od, (uint8_t *)msg + slot->ool_offset[oi],
                       sizeof(od));
                od.address = va[oi];
                od.packed |= 1u; /* receiver owns, deallocate frees */
                memcpy((uint8_t *)msg + slot->ool_offset[oi], &od,
                       sizeof(od));
                free(slot->ool[oi]);
                slot->ool[oi] = NULL;
            }
            slot->ool_count = 0;
        } else {
            memcpy(msg, slot->data, slot->size);
        }
        /* received header: local = the port it arrived on,
         * remote = sender's reply port (was local on send) */
        memcpy(&hdr, msg, sizeof(hdr));
        {
            uk_mach_port_t reply = hdr.msgh_local_port;
            hdr.msgh_local_port = src->kind == 3 ? src->name
                                                 : owner->name;
            hdr.msgh_remote_port = reply;
            memcpy(msg, &hdr, sizeof(hdr));
        }
        owner->q_head = (owner->q_head + 1) % UK_MACH_QUEUE_DEPTH;
        owner->q_count--;
        owner->seqno++; /* phase7: receive sequence number */
        t->n_recv++;
        return UK_MACH_MSG_SUCCESS;
    }
    return UK_MACH_SEND_INVALID_HEADER;
}

/* ---- Mach VM ---- */

static uint64_t uk_mach_page_round(uk_mach_task *t, uint64_t n) {
    uint64_t ps = t->page_size ? t->page_size : UK_MACH_PAGE_SIZE;
    return (n + ps - 1) & ~(ps - 1);
}

static uk_mach_vm_region *uk_mach_region_at(uk_mach_task *t, uint64_t addr) {
    int i;
    for (i = 0; i < UK_MACH_MAX_REGIONS; i++) {
        uk_mach_vm_region *r = &t->regions[i];
        if (r->used && addr >= r->addr && addr < r->addr + r->size)
            return r;
    }
    return NULL;
}

static int uk_mach_range_free(uk_mach_task *t, uint64_t addr, uint64_t size) {
    int i;
    for (i = 0; i < UK_MACH_MAX_REGIONS; i++) {
        uk_mach_vm_region *r = &t->regions[i];
        if (r->used && addr < r->addr + r->size && r->addr < addr + size)
            return 0;
    }
    return 1;
}

static uk_kern_return_t uk_mach_vm_insert(uk_mach_task *t, uint64_t addr,
        uint64_t size, int prot, int max_prot, int inherit,
        const uint8_t *copy_from) {
    int i;
    for (i = 0; i < UK_MACH_MAX_REGIONS; i++) {
        uk_mach_vm_region *r = &t->regions[i];
        if (!r->used) {
            r->backing = (uint8_t *)calloc(1, (size_t)size);
            if (!r->backing) return UK_KERN_NO_SPACE;
            if (copy_from) memcpy(r->backing, copy_from, (size_t)size);
            r->used = 1; r->addr = addr; r->size = size;
            r->prot = prot; r->max_prot = max_prot; r->inherit = inherit;
            return UK_KERN_SUCCESS;
        }
    }
    return UK_KERN_NO_SPACE;
}

/* vm_allocate(task, &addr, size, flags) */
static uk_kern_return_t uk_mach_vm_allocate(uk_mach_task *t,
        uk_mach_port_t task, uint64_t *addr, uint64_t size, int flags) {
    uint64_t want;
    uk_kern_return_t rc;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    if (!addr || size == 0) return UK_KERN_INVALID_ARGUMENT;
    size = uk_mach_page_round(t, size);
    if (flags & UK_VM_FLAGS_ANYWHERE) {
        want = uk_mach_page_round(t, t->vm_next);
        while (!uk_mach_range_free(t, want, size)) {
            uk_mach_vm_region *r = uk_mach_region_at(t, want);
            want = uk_mach_page_round(t, r ? r->addr + r->size
                                        : want + t->page_size);
            if (want + size > UK_MACH_VM_LIMIT) return UK_KERN_NO_SPACE;
        }
    } else {
        want = *addr & ~(uint64_t)(t->page_size - 1);
        if (!uk_mach_range_free(t, want, size))
            return UK_KERN_INVALID_ADDRESS;
    }
    rc = uk_mach_vm_insert(t, want, size,
                           UK_VM_PROT_READ | UK_VM_PROT_WRITE,
                           UK_VM_PROT_ALL, UK_VM_INHERIT_COPY, NULL);
    if (rc == UK_KERN_SUCCESS) {
        *addr = want;
        if (want + size > t->vm_next) t->vm_next = want + size;
        t->n_vm_alloc++;
    }
    return rc;
}

/* vm_deallocate(task, addr, size): whole-region and partial
 * (head/tail trim, middle split) semantics. */
static uk_kern_return_t uk_mach_vm_deallocate(uk_mach_task *t,
        uk_mach_port_t task, uint64_t addr, uint64_t size) {
    int i, touched = 0;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    if (size == 0) return UK_KERN_INVALID_ARGUMENT;
    size = uk_mach_page_round(t, size);
    addr &= ~(uint64_t)(t->page_size - 1);
    for (i = 0; i < UK_MACH_MAX_REGIONS; i++) {
        uk_mach_vm_region *r = &t->regions[i];
        uint64_t lo, hi;
        if (!r->used) continue;
        lo = addr > r->addr ? addr : r->addr;
        hi = addr + size < r->addr + r->size ? addr + size
                                             : r->addr + r->size;
        if (lo >= hi) continue;
        touched = 1;
        if (lo == r->addr && hi == r->addr + r->size) {
            free(r->backing); r->used = 0; r->backing = NULL;
        } else if (lo == r->addr) { /* trim head */
            uint64_t cut = hi - r->addr;
            memmove(r->backing, r->backing + cut,
                    (size_t)(r->size - cut));
            r->addr = hi; r->size -= cut;
        } else if (hi == r->addr + r->size) { /* trim tail */
            r->size = lo - r->addr;
        } else { /* middle: split, tail becomes a new region */
            uint64_t tail_addr = hi, tail_size = r->addr + r->size - hi;
            uint8_t *tail = (uint8_t *)malloc((size_t)tail_size);
            int prot = r->prot, mp = r->max_prot, inh = r->inherit;
            if (!tail) return UK_KERN_NO_SPACE;
            memcpy(tail, r->backing + (hi - r->addr), (size_t)tail_size);
            r->size = lo - r->addr;
            if (uk_mach_vm_insert(t, tail_addr, tail_size, prot, mp,
                                  inh, tail) != UK_KERN_SUCCESS) {
                free(tail);
                return UK_KERN_NO_SPACE;
            }
            free(tail);
        }
    }
    if (!touched) return UK_KERN_INVALID_ADDRESS;
    t->n_vm_dealloc++;
    return UK_KERN_SUCCESS;
}

/* vm_protect(task, addr, size, set_maximum, new_prot) */
static uk_kern_return_t uk_mach_vm_protect(uk_mach_task *t,
        uk_mach_port_t task, uint64_t addr, uint64_t size,
        int set_maximum, int new_prot) {
    int i, touched = 0;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    if (new_prot & ~UK_VM_PROT_ALL) return UK_KERN_INVALID_VALUE;
    size = uk_mach_page_round(t, size);
    addr &= ~(uint64_t)(t->page_size - 1);
    for (i = 0; i < UK_MACH_MAX_REGIONS; i++) {
        uk_mach_vm_region *r = &t->regions[i];
        if (!r->used) continue;
        if (addr >= r->addr + r->size || r->addr >= addr + size) continue;
        if (!set_maximum && (new_prot & ~r->max_prot))
            return UK_KERN_PROTECTION_FAILURE;
        touched = 1;
    }
    if (!touched) return UK_KERN_INVALID_ADDRESS;
    for (i = 0; i < UK_MACH_MAX_REGIONS; i++) {
        uk_mach_vm_region *r = &t->regions[i];
        if (!r->used) continue;
        if (addr >= r->addr + r->size || r->addr >= addr + size) continue;
        if (set_maximum) {
            r->max_prot = new_prot;
            r->prot &= new_prot;
        } else {
            r->prot = new_prot;
        }
    }
    t->n_vm_protect++;
    return UK_KERN_SUCCESS;
}

/* vm_map(task, &addr, size, mask, flags, object, offset, copy,
 *        cur_prot, max_prot, inherit)
 * Anonymous (object == MACH_PORT_NULL) and copy-from-region via
 * offset naming a source region address are supported; a real
 * memory-object port is NOT_SUPPORTED, loudly. */
static uk_kern_return_t uk_mach_vm_map(uk_mach_task *t,
        uk_mach_port_t task, uint64_t *addr, uint64_t size, uint64_t mask,
        int flags, uk_mach_port_t object, uint64_t offset, int copy,
        int cur_prot, int max_prot, int inherit) {
    uint64_t want;
    const uint8_t *src = NULL;
    uk_kern_return_t rc;
    (void)copy;
    if (task != t->task_self) return UK_KERN_INVALID_CAPABILITY;
    if (!addr || size == 0) return UK_KERN_INVALID_ARGUMENT;
    if (object != UK_MACH_PORT_NULL) return UK_KERN_NOT_SUPPORTED;
    if ((cur_prot & ~UK_VM_PROT_ALL) || (max_prot & ~UK_VM_PROT_ALL) ||
        (cur_prot & ~max_prot))
        return UK_KERN_INVALID_VALUE;
    size = uk_mach_page_round(t, size);
    if (offset) { /* copy source region named by its base address */
        uk_mach_vm_region *r = uk_mach_region_at(t, offset);
        if (!r || offset + size > r->addr + r->size)
            return UK_KERN_INVALID_ADDRESS;
        src = r->backing + (offset - r->addr);
    }
    if (flags & UK_VM_FLAGS_ANYWHERE) {
        uint64_t align = mask + 1;
        want = uk_mach_page_round(t, t->vm_next);
        if (align > t->page_size)
            want = (want + align - 1) & ~(align - 1);
        while (!uk_mach_range_free(t, want, size)) {
            uk_mach_vm_region *r = uk_mach_region_at(t, want);
            want = uk_mach_page_round(t, r ? r->addr + r->size
                                        : want + t->page_size);
            if (align > t->page_size)
                want = (want + align - 1) & ~(align - 1);
            if (want + size > UK_MACH_VM_LIMIT) return UK_KERN_NO_SPACE;
        }
    } else {
        want = *addr & ~(uint64_t)(t->page_size - 1);
        if (!uk_mach_range_free(t, want, size))
            return UK_KERN_INVALID_ADDRESS;
    }
    {
        uint8_t *snap = NULL;
        if (src) {
            snap = (uint8_t *)malloc((size_t)size);
            if (!snap) return UK_KERN_NO_SPACE;
            memcpy(snap, src, (size_t)size);
        }
        rc = uk_mach_vm_insert(t, want, size, cur_prot, max_prot,
                               inherit, snap);
        free(snap);
    }
    if (rc == UK_KERN_SUCCESS) {
        *addr = want;
        if (want + size > t->vm_next) t->vm_next = want + size;
        t->n_vm_map++;
    }
    return rc;
}

/* Guest memory access through the VM map, protection enforced.
 * This is what makes vm_protect real rather than bookkeeping. */
static uk_kern_return_t uk_mach_vm_write(uk_mach_task *t, uint64_t addr,
        const void *buf, uint64_t len) {
    while (len) {
        uk_mach_vm_region *r = uk_mach_region_at(t, addr);
        uint64_t chunk;
        if (!r) return UK_KERN_INVALID_ADDRESS;
        if (!(r->prot & UK_VM_PROT_WRITE))
            return UK_KERN_PROTECTION_FAILURE;
        chunk = r->addr + r->size - addr;
        if (chunk > len) chunk = len;
        memcpy(r->backing + (addr - r->addr), buf, (size_t)chunk);
        addr += chunk; buf = (const uint8_t *)buf + chunk; len -= chunk;
    }
    return UK_KERN_SUCCESS;
}

static uk_kern_return_t uk_mach_vm_read(uk_mach_task *t, uint64_t addr,
        void *buf, uint64_t len) {
    while (len) {
        uk_mach_vm_region *r = uk_mach_region_at(t, addr);
        uint64_t chunk;
        if (!r) return UK_KERN_INVALID_ADDRESS;
        if (!(r->prot & UK_VM_PROT_READ))
            return UK_KERN_PROTECTION_FAILURE;
        chunk = r->addr + r->size - addr;
        if (chunk > len) chunk = len;
        memcpy(buf, r->backing + (addr - r->addr), (size_t)chunk);
        addr += chunk; buf = (uint8_t *)buf + chunk; len -= chunk;
    }
    return UK_KERN_SUCCESS;
}

/* vm_region basic info: addr/size/prot/max/inherit of region at addr */
static uk_kern_return_t uk_mach_vm_region_info(uk_mach_task *t,
        uint64_t addr, uint64_t *base, uint64_t *size,
        int *prot, int *max_prot, int *inherit) {
    uk_mach_vm_region *r = uk_mach_region_at(t, addr);
    if (!r) return UK_KERN_INVALID_ADDRESS;
    if (base) *base = r->addr;
    if (size) *size = r->size;
    if (prot) *prot = r->prot;
    if (max_prot) *max_prot = r->max_prot;
    if (inherit) *inherit = r->inherit;
    return UK_KERN_SUCCESS;
}

/* phase9: mach_vm_region / mach_vm_region_recurse lookup:
 * the region containing addr, or the next region above it
 * (public at-or-after semantics; the older exact
 * uk_mach_vm_region_info keeps its INVALID_ADDRESS-on-gap
 * face for its existing callers).  No submaps exist here, so
 * depth_out is always 0; a negative depth is loud. */
static uk_kern_return_t uk_mach_vm_region_recurse(uk_mach_task *t,
        uint64_t addr, int depth, uint64_t *base, uint64_t *size,
        int *prot, int *max_prot, int *inherit, int *depth_out) {
    uk_mach_vm_region *best = NULL;
    int i;
    if (depth < 0) return UK_KERN_INVALID_VALUE;
    for (i = 0; i < UK_MACH_MAX_REGIONS; i++) {
        uk_mach_vm_region *r = &t->regions[i];
        if (!r->used) continue;
        if (addr >= r->addr + r->size) continue;
        if (!best || r->addr < best->addr) best = r;
    }
    if (!best) return UK_KERN_INVALID_ADDRESS;
    if (base) *base = best->addr;
    if (size) *size = best->size;
    if (prot) *prot = best->prot;
    if (max_prot) *max_prot = best->max_prot;
    if (inherit) *inherit = best->inherit;
    if (depth_out) *depth_out = 0;
    return UK_KERN_SUCCESS;
}

/* ---- trap dispatch (negative numbers, Darwin x16 convention) ---- */
/* Trap numbers follow the in-repo public table
 * (tools/ios_xnu_metal_model.py MACH_TRAPS). */
#define UK_TRAP_MACH_REPLY_PORT        (-10)
#define UK_TRAP_MACH_TASK_SELF         (-26)
#define UK_TRAP_MACH_THREAD_SELF       (-27)
#define UK_TRAP_MACH_HOST_SELF         (-28)
#define UK_TRAP_MACH_MSG               (-31)
#define UK_TRAP_MACH_MSG_OVERWRITE     (-32)
#define UK_TRAP_SEMAPHORE_SIGNAL       (-33)
#define UK_TRAP_MACH_PORT_ALLOCATE     (-36)
#define UK_TRAP_MACH_PORT_DEALLOCATE   (-38)
#define UK_TRAP_MACH_PORT_GUARD        (-41) /* phase8 */
#define UK_TRAP_MACH_PORT_UNGUARD      (-42) /* phase8 */
#define UK_TRAP_MACH_PORT_INSERT_RIGHT (-43)
#define UK_TRAP_MACH_PORT_MOD_REFS     (-46)
#define UK_TRAP_MACH_PORT_MOVE_MEMBER  (-48)
#define UK_TRAP_MACH_PORT_INSERT_MEMBER (-49)
#define UK_TRAP_MACH_PORT_EXTRACT_MEMBER (-50)
#define UK_TRAP_MACH_PORT_CONSTRUCT    (-51)
#define UK_TRAP_MACH_PORT_DESTRUCT     (-52)
#define UK_TRAP_MACH_TIMEBASE_INFO     (-59)
#define UK_TRAP_MACH_WAIT_UNTIL        (-60)
#define UK_TRAP_MACH_ABSOLUTE_TIME     (-61)
#define UK_TRAP_MACH_CONTINUOUS_TIME   (-89)
#define UK_TRAP_MACH_CONTINUOUS_APPROX (-90)
#define UK_TRAP_MACH_APPROXIMATE_TIME  (-91)

/* Returns the trap result in *out (port name / kern_return /
 * mach_msg_return / time).  Unknown negative trap: KERN_NOT_SUPPORTED
 * in *out and return -1, loudly, never fake success. */
static int __attribute__((unused)) uk_mach_trap(uk_mach_task *t, int64_t trap,
        const uint64_t args[6], uint64_t *out) {
    uk_mach_selinux_grant(t, 0);
    t->n_trap++;
    switch (trap) {
    case UK_TRAP_MACH_TASK_SELF: *out = t->task_self; return 0;
    case UK_TRAP_MACH_THREAD_SELF: *out = t->thread_self; return 0;
    case UK_TRAP_MACH_HOST_SELF: *out = t->host_self; return 0;
    case UK_TRAP_MACH_REPLY_PORT: {
        uk_mach_port_t name = 0;
        uk_kern_return_t rc = uk_mach_port_allocate(
            t, t->task_self, UK_MACH_PORT_RIGHT_RECEIVE, &name);
        if (rc == UK_KERN_SUCCESS)
            uk_mach_port_insert_right(t, t->task_self, name,
                                      UK_MACH_MSG_TYPE_MAKE_SEND_ONCE);
        *out = name;
        return 0;
    }
    case UK_TRAP_MACH_PORT_ALLOCATE: {
        uk_mach_port_t name = 0;
        uk_kern_return_t rc = uk_mach_port_allocate(
            t, (uk_mach_port_t)args[0], (int)args[1], &name);
        *out = rc == UK_KERN_SUCCESS ? name : (uint64_t)(uint32_t)rc;
        return 0;
    }
    case UK_TRAP_MACH_PORT_DEALLOCATE:
        *out = (uint64_t)(uint32_t)uk_mach_port_deallocate(
            t, (uk_mach_port_t)args[0], (uk_mach_port_t)args[1]);
        return 0;
    case UK_TRAP_MACH_PORT_INSERT_RIGHT:
        *out = (uint64_t)(uint32_t)uk_mach_port_insert_right(
            t, (uk_mach_port_t)args[0], (uk_mach_port_t)args[1],
            (int)args[2]);
        return 0;
    case UK_TRAP_MACH_PORT_MOD_REFS:
        *out = (uint64_t)(uint32_t)uk_mach_port_mod_refs(
            t, (uk_mach_port_t)args[0], (uk_mach_port_t)args[1],
            (int)args[2], (int)(int64_t)args[3]);
        return 0;
    case UK_TRAP_MACH_PORT_INSERT_MEMBER:
        *out = (uint64_t)(uint32_t)uk_mach_port_insert_member(
            t, (uk_mach_port_t)args[0], (uk_mach_port_t)args[1],
            (uk_mach_port_t)args[2]);
        return 0;
    case UK_TRAP_MACH_PORT_EXTRACT_MEMBER:
        *out = (uint64_t)(uint32_t)uk_mach_port_extract_member(
            t, (uk_mach_port_t)args[0], (uk_mach_port_t)args[1],
            (uk_mach_port_t)args[2]);
        return 0;
    case UK_TRAP_MACH_MSG:
    case UK_TRAP_MACH_MSG_OVERWRITE:
        *out = uk_mach_msg(t, (void *)(uintptr_t)args[0],
                           (uint32_t)args[1], (uint32_t)args[2],
                           (uint32_t)args[3], (uk_mach_port_t)args[4],
                           (uint32_t)args[5]);
        return 0;
    case UK_TRAP_SEMAPHORE_SIGNAL:
        *out = (uint64_t)(uint32_t)uk_mach_semaphore_signal(
            t, (uk_mach_port_t)args[0]);
        return 0;
    case UK_TRAP_MACH_PORT_MOVE_MEMBER:
        *out = (uint64_t)(uint32_t)uk_mach_port_move_member(
            t, (uk_mach_port_t)args[0], (uk_mach_port_t)args[1],
            (uk_mach_port_t)args[2], (uk_mach_port_t)args[3]);
        return 0;
    case UK_TRAP_MACH_PORT_CONSTRUCT: {
        uk_mach_port_t name = 0;
        uk_kern_return_t rc = uk_mach_port_construct(
            t, (uk_mach_port_t)args[0], (uint32_t)args[1],
            (int)args[2], args[3], &name);
        *out = rc == UK_KERN_SUCCESS ? name : (uint64_t)(uint32_t)rc;
        return 0;
    }
    case UK_TRAP_MACH_PORT_DESTRUCT:
        *out = (uint64_t)(uint32_t)uk_mach_port_destruct(
            t, (uk_mach_port_t)args[0], (uk_mach_port_t)args[1],
            (int)(int64_t)args[2]);
        return 0;
    case UK_TRAP_MACH_PORT_GUARD:
        *out = (uint64_t)(uint32_t)uk_mach_port_guard(
            t, (uk_mach_port_t)args[0], (uk_mach_port_t)args[1],
            args[2], (int)args[3]);
        return 0;
    case UK_TRAP_MACH_PORT_UNGUARD:
        *out = (uint64_t)(uint32_t)uk_mach_port_unguard(
            t, (uk_mach_port_t)args[0], (uk_mach_port_t)args[1],
            args[2]);
        return 0;
    case UK_TRAP_MACH_WAIT_UNTIL: {
        /* Poll semantics: a past deadline succeeds at once, a
         * future one reports timed-out instead of blocking the
         * single thread (registered boundary). */
        struct timespec ts;
        uint64_t now;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        now = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
        *out = args[0] <= now ? UK_KERN_SUCCESS
                              : UK_KERN_OPERATION_TIMED_OUT;
        return 0;
    }
    case UK_TRAP_MACH_ABSOLUTE_TIME:
    case UK_TRAP_MACH_CONTINUOUS_TIME:
    case UK_TRAP_MACH_CONTINUOUS_APPROX:
    case UK_TRAP_MACH_APPROXIMATE_TIME: {
        /* Host monotonic clock stands in for the Mach timebase;
         * continuous vs absolute sleep accounting is not split
         * on this host (registered boundary). */
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        *out = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
        return 0;
    }
    case UK_TRAP_MACH_TIMEBASE_INFO:
        if (args[0]) {
            uint32_t *p = (uint32_t *)(uintptr_t)args[0];
            p[0] = 1; p[1] = 1; /* numer/denom: ns ticks */
        }
        *out = UK_KERN_SUCCESS;
        return 0;
    default:
        *out = UK_KERN_NOT_SUPPORTED;
        return -1;
    }
}

/* vm_* MIG-op dispatch (op codes are local to this header until a
 * real MIG shim lands; semantics are the public vm_* ones). */
enum {
    UK_MACH_VM_OP_ALLOCATE = 1,
    UK_MACH_VM_OP_DEALLOCATE = 2,
    UK_MACH_VM_OP_PROTECT = 3,
    UK_MACH_VM_OP_MAP = 4,
    UK_MACH_VM_OP_REGION = 5
};

static uk_kern_return_t __attribute__((unused)) uk_mach_vm_call(
        uk_mach_task *t, int op,
        uint64_t *addr, uint64_t size, uint64_t a, uint64_t b,
        int prot, int max_prot) {
    switch (op) {
    case UK_MACH_VM_OP_ALLOCATE:
        return uk_mach_vm_allocate(t, t->task_self, addr, size, (int)a);
    case UK_MACH_VM_OP_DEALLOCATE:
        return uk_mach_vm_deallocate(t, t->task_self, *addr, size);
    case UK_MACH_VM_OP_PROTECT:
        return uk_mach_vm_protect(t, t->task_self, *addr, size,
                                  (int)a, prot);
    case UK_MACH_VM_OP_MAP:
        return uk_mach_vm_map(t, t->task_self, addr, size, a, (int)b,
                              UK_MACH_PORT_NULL, 0, 0, prot, max_prot,
                              UK_VM_INHERIT_COPY);
    case UK_MACH_VM_OP_REGION:
        return uk_mach_vm_region_info(t, *addr, addr, &size,
                                      &prot, &max_prot, NULL);
    default:
        return UK_KERN_NOT_SUPPORTED;
    }
}

#endif /* UK_MACH_XNU_H */
