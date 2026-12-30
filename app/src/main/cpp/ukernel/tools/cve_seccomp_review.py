#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""CVE phase14: seccomp host-intercept completeness inventory.

Defense only: anchors what exists in tree, registers gaps. Never
claims CVE-2019-2054 fixed/applicable, no exploit code. The single
unrepaired seccomp-direction CVE (phase1/2) has no public patch to
compare; this inventories our own three seccomp surfaces instead:
host real cBPF, guest filter model, Android profile gate."""
import json, os, re, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def read(p):
    with open(os.path.join(ROOT, p), encoding="utf-8",
              errors="replace") as f:
        return f.read()
def build():
    uk, extra = read("src/ukernel.c"), read("src/uk_sys_extra.inc")
    slice_ = read("src/uk_f_slice.inc")
    cls = json.loads(read("CVE-CLASSIFICATION.json"))
    rows = cls["entries"]
    gap = [r for r in rows
           if r.get("applicability") == "seccomp-host-intercept-gap"]
    app_src = ""
    for dp, _, fns in os.walk(os.path.join(ROOT, "android-app/src")):
        for fn in fns:
            app_src += read(os.path.relpath(os.path.join(dp, fn), ROOT))
    selftest = uk[uk.index("uk_real_seccomp_selftest"):]
    selftest = selftest[:selftest.index("\n}\n")]
    # CVE phase28: guest PR_SET_SECCOMP handler in ukernel.c
    # is the guest model, not a host cBPF install; count host
    # installs inside the selftest function only.
    host_installs = selftest.count("SECCOMP_SET_MODE_FILTER") + \
        selftest.count("PR_SET_SECCOMP")
    other_installs = sum(
        read(p).count("SECCOMP_SET_MODE_FILTER")
        + read(p).count("PR_SET_SECCOMP")
        for p in ("src/uk_x86.c", "src/uk_arm64.c")) + \
        app_src.count("SECCOMP_SET_MODE_FILTER") + \
        app_src.count("PR_SET_SECCOMP")
    return {
        "scope": "defense inventory only; never claims "
                 "CVE-2019-2054 fixed or directly applicable; "
                 "no exploit code",
        "cve_gap": [{"cve": r.get("cve"), "status": r.get("status")}
                    for r in gap],
        "host_real_cbpf": {
            "install_sites_src_ukernel_c": host_installs,
            "install_sites_x86_arm64_android_app": other_installs,
            "only_in_fork_selftest": "fork()" in selftest
                and "PR_SET_NO_NEW_PRIVS" in selftest,
            "arch_mismatch_kill": "SECCOMP_RET_KILL_PROCESS"
                in selftest,
            "default_errno_eperm": "SECCOMP_RET_ERRNO" in selftest,
            "production_guest_path_installs": 0,
            "verdict": "selftest-only; no production host filter "
                       "on direct/native channel, gap kept",
        },
        "guest_filter_model": {
            "eval_at_sys_inner_entry":
                "uk_extra_seccomp_check(k, nr, &sr)" in uk,
            "strict_allow_nrs": [63, 64, 93, 139],  # CVE phase22
            "actions": ["ALLOW", "LOG", "ERRNO", "TRAP",
                        "TRACE->ENOSYS", "USER_NOTIF->ENOSYS",
                        "KILL"],
            "new_listener_rejected": "NEW_LISTENER" in extra,
            "flag_combo_validated": "CVE phase16" in extra,
            "tsync_partial_sync": "CVE phase18" in extra
                and "ukx_seccomp_tsync_divergent" in extra,
            "thread_dispatch_fast_path": "CVE phase19" in uk
                and "uk_svc_fast_seccomp" in uk,
            "kill_thread_process_distinguished":
                "CVE phase20" in uk
                and "uk_svc_seccomp_halt" in uk
                and "ukx_seccomp_rank" in extra,
            "trap_synchronous_delivery":
                "uk_tls_seccomp_trap" in uk
                and "uk_tls_seccomp_trap" in extra,
            "trap_rollback_arg0": "CVE phase22" in uk
                and "result64" in uk,
            "trap_siginfo": "sig_sys_valid" in uk
                and "sig_sys_valid" in extra,
            "strict_sigkill_thread": "CVE phase22" in extra
                and "best_strict" in extra,
            "kill_wait_status_signal": "CVE phase23" in uk
                and "CVE phase23" in extra,
            "exec_fault_wait_status_signal": "CVE phase24" in uk
                and "uk_tls_exec_fault_sig" in uk,
            "rlimit_core_status": "CVE phase25" in uk
                and "uk_sig_core_status" in uk,
            "strict_filter_coexist_strictest":
                "CVE phase26" in extra,
            "dumpable_core_face": "CVE phase27" in uk
                and "not_dumpable" in uk,
            "prctl_set_seccomp_face": "CVE phase28" in uk,
            "proc_status_hardening_face":
                "CVE phase29" in uk and "CVE phase29" in extra
                and "NoNewPrivs" in slice_
                and "Seccomp_filters" in slice_
                and "uk_extra_seccomp_filter_count" in extra,
            "proc_task_status_seccomp_face":
                "CVE phase30" in slice_
                and "uk_task_global_tid" in slice_,
            "per_thread_no_new_privs":
                "CVE phase31" in uk and "uk_nnp_get" in uk
                and "uk_nnp_get" in slice_,
            "exec_de_thread":
                "CVE phase32" in extra and "CVE phase32" in uk
                and "uk_extra_on_exec" in extra,
            "exec_de_thread_sibling_exit":
                "CVE phase33" in extra and "CVE phase33" in uk
                and "uk_de_thread_sibling_exit" in uk,
            "x86_seccomp_data_native":
                "CVE phase34" in extra and "CVE phase34" in uk
                and "CVE phase34" in read("src/uk_x86.c")
                and "x86_personality" in uk,
            "x86_seccomp_special_sequence":
                "CVE phase35" in extra and "CVE phase35" in uk
                and "CVE phase35" in read("src/uk_x86.c")
                and "9996" in uk and "9995" in uk
                and "9997" in uk,
            "x86_profile_gate_native":
                "CVE phase36" in uk
                and "uk_seccomp_gate_native" in uk,
            "trap_blocked_ignored_force_kill":
                "CVE phase37" in uk
                and "cve37_trap_done" in uk,
            "trap_marker_flag_faces":
                "CVE phase38" in uk
                and "CVE phase38" in read("src/uk_x86.c"),
            "errno_sigreturn_restorer_face":
                "CVE phase39" in read("src/uk_x86.c"),
            "errno_sigreturn_long_restorer_face":
                "CVE phase40" in read("src/uk_x86.c"),
            "errno_sigreturn_uc_rsp_face":
                "CVE phase41" in read("src/uk_x86.c"),
            "x86_ucontext_full_face":
                "CVE phase42" in read("src/uk_x86.c"),
            "x86_ucontext_rip_fpregs_face":
                "CVE phase43" in read("src/uk_x86.c"),
            "x86_ucontext_stack_seg_fpnull_face":
                "CVE phase44" in read("src/uk_x86.c"),
            "x86_ucontext_autodisarm_oldmask_face":
                "CVE phase45" in read("src/uk_x86.c"),
            "sigaltstack_onstack_face":
                "CVE phase46" in slice_,
            "sigaltstack_order_face":
                "CVE phase47" in slice_,
            "sigaltstack_overflow_face":
                "CVE phase48" in slice_,
            "sigaltstack_delivery_xstate_face":
                "CVE phase49" in slice_
                and "CVE phase49" in read("src/uk_x86.c"),
            "xstate_bv_partial_copy_face":
                "CVE phase50" in uk
                and "CVE phase50" in read("src/uk_x86.c"),
            "partial_copy_writeback_face":
                "CVE phase51" in uk
                and "CVE phase51" in slice_,
            "partial_copy_socket_wait_face":
                "CVE phase52" in slice_
                and "CVE phase52" in read("src/uk_sock.inc"),
            "partial_copy_sockopt_waitid_face":
                "CVE phase53" in read("src/uk_sock.inc")
                and "CVE phase53" in extra,
            "partial_copy_recvmsg_face":
                "CVE phase54" in read("src/uk_sock.inc"),
            "partial_copy_block_wait_face":
                "CVE phase55" in slice_
                and "CVE phase55" in extra,
            "partial_copy_rights_ctrl_face":
                "CVE phase56" in read("src/uk_sock.inc"),
            "partial_copy_errqueue_ctrl_face":
                "CVE phase57" in read("src/uk_sock.inc"),
            "de_thread_shared_cross_proc_face":
                "CVE phase58" in uk
                and "uk_de_thread_old_word" in uk
                and "has_cross" in uk,
            "thread_exit_shared_cross_proc_face":
                "CVE phase59" in uk
                and "uk_de_thread_old_word" in uk,
            "fork_child_clear_cross_proc_face":
                "CVE phase60" in uk
                and "uk_de_thread_wake" in uk,
            "per_thread_slots": "CVE phase17" in extra
                and "uk_extra_seccomp_inherit" in extra
                and "uk_extra_seccomp_inherit" in uk,
            "ancestor_walk_depth": 256,  # CVE phase15: UK_NPROC
            "ancestor_cycle_guard": "seccomp_seen" in extra,
            "strictest_across_ancestors":
                "CVE phase15" in extra,
            "private_nr_bypass_ge": 1000,
            "internal_synthetic_bypass":
                "ukx_internal_depth > 0" in extra,
            "args_hi32_populated": "CVE phase21" in extra
                and "uk_tls_seccomp_args" in extra
                and "uk_tls_seccomp_args" in uk,
            "ip_populated": "uk_tls_seccomp_ip" in extra
                and "uk_tls_seccomp_ip" in uk,
            "max_filters_per_proc": 16,
            "max_filter_len": 4096,
            "eval_guard_steps": 8192,
        },
        "profile_gate": {
            "app_block_count": len(re.findall(
                r"\d+", uk[uk.index("app_block[]"):
                           uk.index("};", uk.index("app_block[]"))])),
            "modes": ["app", "system", "none"],
            "private_nr_bypass_ge": 1000,
        },
        "gaps": [
            "production host cBPF absent: direct/native channel "
            "relies on host Android policy, unverified on device",
            "guest seccomp_data args/ip full 64-bit since CVE "
            "phase21 on arm64 dispatch (TLS snapshot of "
            "ctx->x/pc); non-arm64 carriers fall back to "
            "low32 register model, hi32 unseen there",
            "TRACE/USER_NOTIF degrade to ENOSYS, NEW_LISTENER "
            "rejected EINVAL: supervisor surface unmodeled",
            "TSYNC partial-sync landed CVE phase18 and "
            "thread-dispatch fast path evaluation landed CVE "
            "phase19 (direct numbers evaluated once at "
            "dispatch, default path once at uk_sys_inner); "
            "ancestor walk kept strictest so a parent filter "
            "installed after fork still applies to the child "
            "(over-restriction, safe direction); KILL_THREAD/"
            "KILL_PROCESS distinguished and TRAP delivered "
            "synchronously since CVE phase20; TRAP rollback "
            "arg0 + siginfo and STRICT SIGKILL thread scope "
            "(exit_group banned) since CVE phase22; kill/"
            "strict child zombie wait status signal-encoded "
            "(WTERMSIG 31/9, waitid CLD_KILLED) since CVE "
            "phase23, exec'd child guest-fault zombie "
            "signal-encoded since CVE phase24 (legit "
            "exit(139) stays exit-code form); RLIMIT_CORE "
            "core bit modeled since CVE phase25 (core-dump "
            "signals + soft limit >0 -> WCOREFLAG/CLD_DUMPED, "
            "default limit 0 -> no bit; no core file written, "
            "core_pattern unmodeled); dumpable core face "
            "modeled since CVE phase27 (PR_SET/GET_DUMPABLE "
            "stored 0/1, core bit requires dumpable=1, "
            "privileged exec and euid/egid/fsuid/fsgid "
            "changes clear it, fork inherits); strict+filter "
            "coexistence takes strictest since CVE phase26 "
            "(strict install EINVAL when a filter/strict mode "
            "already applies, host-measured; merged slots "
            "evaluate both, strict wins KILL_PROCESS ties); "
            "PR_SET_SECCOMP prctl entry modeled since CVE "
            "phase28 (mode 1/2 map onto the seccomp(2) "
            "install path, same slot/NNP gate/exclusivity; "
            "other modes EINVAL, arg4/arg5 ignored); "
            "/proc status hardening lines modeled since CVE "
            "phase29 (NoNewPrivs/Seccomp/Seccomp_filters "
            "true values, same mode walk as PR_GET_SECCOMP, "
            "filter count over applicable slots + ancestor "
            "chain, strict counts 0); task/<tid>/status "
            "Seccomp lines take that tid's slot since CVE "
            "phase30 (process/self face = leader, "
            "thread-self = caller thread, task/<tid> = "
            "target tid; previously caller/main-thread "
            "mode was reported for every face); "
            "no_new_privs per-thread since CVE phase31 "
            "(gthr slot, clone/fork inherit creator, "
            "exec preserves executing thread, leader "
            "mirror only; previously one per-process "
            "value polluted sibling faces); "
            "other-process task/<tid>/status face "
            "gated since CVE phase31; exec de_thread "
            "modeled since CVE phase32 (success point "
            "kills sibling thread slots, executing "
            "thread seccomp stack retagged to leader "
            "tid, sibling per-thread stacks cleared, "
            "group slot kept, new image exit is "
            "process exit; failed exec keeps threads); "
            "de_thread sibling-exit face modeled since "
            "CVE phase33 (siblings die through the "
            "thread-exit path in the old mm: robust "
            "futex OWNER_DIED + clear_child_tid zeroed "
            "+ wake, executing thread robust/clear "
            "registrations cleared, dispatcher "
            "simulated exec same face; host-measured "
            "2026-12-30); x86 translation seccomp_data "
            "native face since CVE phase34 (direct-mapped "
            "and unmapped x86-64/ia32 syscalls evaluated "
            "with native nr/arch/ip/args via marker svc "
            "9998, accepted only for x86-personality "
            "processes so arm64 guests cannot forge it; "
            "strict allowed set per native arch; TRAP "
            "siginfo/rollback native); x86 special-"
            "sequence seccomp native face since CVE "
            "phase35 (every x86-64/ia32 syscall evaluated "
            "once before dispatch via sequence marker "
            "9996 + evaluation 9995 on native nr/arch/ip/"
            "args, denial skips the whole sequence with "
            "no internal side effects, internal staging "
            "svcs not re-evaluated, tail 9997 depth, exec "
            "clears sequence state; arch_prctl/clone/fork/"
            "ia32 compat incl. seccomp354 covered; "
            "Android profile gate on native x86-64/ia32 "
            "numbers since CVE phase36 (unmapped blocked "
            "natives no longer escape SIGSYS, staging svcs "
            "not re-judged, diagnostic native nr/arch; "
            "ia32 kexec_file_load has no number); TRAP "
            "SIGSYS blocked/ignored (incl. in-handler "
            "mask nesting) force-terminates since CVE "
            "phase37 (host-measured; SA_NODEFER nesting "
            "still re-enters); TRAP marker/flag faces since "
            "CVE phase38 (x86 sequence guard denial flag in "
            "x7 beside the rax rollback so nr=0 TRAP no "
            "longer collides with the allow sentinel and "
            "really dispatch read, sigreturn stub evaluates "
            "native rt_sigreturn through the same guard "
            "instead of raw svc 139 bypass); ERRNO "
            "sigreturn restorer face since CVE phase39 "
            "(stub resolves guest restorer from sigtab, "
            "scans for the syscall insn, guard ip = "
            "restorer+2 so TRAP si_call_addr is the true "
            "address; ERRNO denial returns to restorer+2 "
            "with rax=-errno and frame/mask unrestored, "
            "host-measured; restorer without a syscall "
            "insn in its first 15 bytes keeps ip=0 and "
            "explicit trap); unconventional restorer "
            "scan since CVE phase40 (48-byte window, "
            "anchored mov rax/eax,15;syscall shapes "
            "whole-window first so long prefixes and "
            "0f 05 inside immediates resolve to the "
            "true syscall+2, bare scan fallback same "
            "window, ERRNO return rsp = handler-entry "
            "rsp+8 host relative face; anchored shape "
            "bytes as data before a differently-shaped "
            "syscall and syscall past 48 bytes remain); "
            "ucontext/rsp contiguity since CVE phase41 "
            "(save-area layout rearranged so handler "
            "rsp+8 = rdx = ucontext and ERRNO tail "
            "rsp = ucontext, host-measured); "
            "full 968-byte x86 ucontext since CVE "
            "phase42 (uc_stack/uc_sigmask copied from "
            "arm frame, fpstate at uc+424 fxsave face "
            "with x87/xmm0-15, handler greg/rsp/eflags/"
            "sigmask edits written back to arm frame "
            "after guard passes); handler uc RIP and "
            "fpregs edits honored since CVE phase43 "
            "(fpstate synced to live state block/xmm/"
            "mxcsr after guard passes, edited RIP "
            "restores mask from uc_sigmask and "
            "dispatch-redirects, denial syncs/redirects "
            "nothing; ymm upper/xsave face not in "
            "fpstate, undecoded RIP target falls to "
            "dispatch trap); uc_stack/CSGSFS/fpstate-"
            "null/x87-TOP faces since CVE phase44 "
            "(uc_stack edits restored via arm frame / "
            "sigaltstack on redirect, CSGSFS host value "
            "0x002b000000000033 validated with gp trap "
            "on edit, fpstate NULL clears FP state to "
            "init values, fpstate st slots logical "
            "ST(0)..ST(7) with physical FTW bits); "
            "SS_AUTODISARM/uc_flags/oldmask faces since "
            "CVE phase45 (sigaltstack accepts AUTODISARM "
            "incl |SS_DISABLE, delivery disables altstack "
            "for handler with uc_stack carrying original, "
            "sigreturn restores, uc_flags=7, greg oldmask "
            "= pre-delivery mask, uc_link/err/trapno/cr2 "
            "zero on kill delivery and edits ignored, "
            "fpstate NULL clears ymm upper halves); "
            "sigaltstack SS_ONSTACK face since CVE "
            "phase46 (query in SA_ONSTACK handler "
            "returns SS_ONSTACK by current SP, "
            "set/disable/re-set while onstack EPERM "
            "with oss untouched, AUTODISARM handler "
            "set-new allowed but sigreturn/redirect "
            "restores original stack, host-measured); "
            "sigaltstack validation order since CVE "
            "phase47 (a0 validated before oss write: "
            "bad ptr EFAULT, bad flags EINVAL, size "
            "<2048 ENOMEM, oss untouched on failure; "
            "valid set with bad oss applies then "
            "EFAULT; onstack EPERM precedes flags/"
            "size validation; SP boundary "
            "(alt_sp, alt_sp+size] host-measured); "
            "sigaltstack size/overflow since CVE "
            "phase48 (alt_size full width, sz=1<<40 "
            "and sz=-1 accepted and read back, "
            "onstack by subtraction form so sz=-1 "
            "query SS_ONSTACK and disable EPERM, "
            "a0/oss same and partial overlap, "
            "DISABLE garbage sp/size ignored, "
            "unaligned sp accepted, host-measured); "
            "sigaltstack delivery/xstate since CVE "
            "phase49 (huge non-covering altstack "
            "SA_ONSTACK delivery terminates SIGSEGV, "
            "sz=-1 covering delivery runs handler on "
            "current stack and returns, uc_stack "
            "overflow shapes restored not bad-frame, "
            "oss cross-page copy_to_user partial "
            "write then EFAULT with new stack "
            "applied, a0 cross-page EFAULT oss "
            "untouched not applied, fpstate xstate "
            "header XSTATE_BV=3/XCOMP_BV=0 for the "
            "legacy components actually present, "
            "host-measured); xstate bv sync-back and "
            "copy_to_user partial write since CVE "
            "phase50 (handler XSTATE_BV bit0/bit1 "
            "clear inits x87/xmm ignoring fpstate "
            "slots, mxcsr always from legacy slot, "
            "extra bv bits tolerated, XCOMP_BV "
            "nonzero SIGSEGV death on sigreturn; "
            "uname/gettimeofday/clock_gettime/"
            "clock_getres/times/sysinfo/"
            "rt_sigpending straddle into PROT_NONE "
            "writes writable prefix then EFAULT, "
            "host-measured); partial copy writeback "
            "since CVE phase51 (stat/statx/getcwd/"
            "getrusage/prlimit64/readlinkat/pipe2/"
            "rt_sigaction/rt_sigprocmask/ioctl "
            "straddle writes writable prefix then "
            "EFAULT, pipe2 fds stay allocated, "
            "host-measured); partial copy socket/wait "
            "since CVE phase52 (socketpair/getdents64/"
            "epoll_pwait/accept move_addr/wait4 rusage "
            "straddle writes writable prefix then "
            "EFAULT, mid-buffer getdents/epoll returns "
            "bytes/events already copied, wait4 status "
            "put_user whole-fails with child reaped and "
            "rusage untouched, host-measured); partial "
            "copy sockopt/waitid since CVE phase53 "
            "(getsockopt optval straddle writes writable "
            "prefix then EFAULT with optlen unchanged, "
            "waitid rusage copied before infop both "
            "partial with child reaped on EFAULT, WNOHANG "
            "zeroes infop and leaves rusage untouched, "
            "ppoll fds straddle EFAULT revents untouched, "
            "host-measured); partial copy recvmsg since "
            "CVE phase54 (recvmsg msg_name straddle writes "
            "writable prefix then EFAULT with namelen="
            "actual and data consumed, passcred control "
            "straddle writes cmsg prefix and succeeds with "
            "controllen=0, msghdr tail unreadable EFAULT "
            "without consuming, host-measured); partial "
            "copy blocking wait since CVE phase55 "
            "(sibling-thread wait4/waitid waiter completion "
            "same order/fault semantics as immediate face: "
            "reaped before writeback, status whole-fails, "
            "rusage/infop partial, waitid returns 0, "
            "host-measured); partial copy rights control "
            "since CVE phase56 (SCM_RIGHTS control straddle "
            "delivers whole fds fitting the contiguous "
            "writable prefix, prefix<20 delivers none with "
            "controllen=0+MSG_CTRUNC and prefix untouched, "
            "host-measured); partial copy errqueue control "
            "since CVE phase57 (ERRQUEUE control straddle "
            "writes the contiguous writable prefix bytes, "
            "prefix<48 controllen=0 with MSG_ERRQUEUE only "
            "and no MSG_CTRUNC, prefix>=48 controllen=48, "
            "host-measured); de_thread shared cross-process "
            "face since CVE phase58 (sibling clear/robust "
            "words in MAP_SHARED file mapping written into "
            "every process mm copy so whole-page sync cannot "
            "clobber them back, parent shared-futex waiters "
            "woken, all-blocked run with a live peer process "
            "slice-waits instead of false futex deadlock); "
            "normal thread-exit clear/robust shared "
            "cross-process face since CVE phase59 (same "
            "kernel-word write into file backing and every "
            "process mm copy before futex wake); fork child "
            "main-thread exit clear word cross-process face "
            "since CVE phase60 (CLONE_CHILD_CLEARTID and "
            "set_tid_address forms, exit_group included, "
            "gthr clear_addr authoritative)",
        ],
        "finding_kept": True,
    }
def main():
    out = json.dumps(build(), ensure_ascii=False, indent=1,
                     sort_keys=True) + "\n"
    path = os.path.join(ROOT, "CVE-SECCOMP-REVIEW.json")
    if "--check" in sys.argv:
        return 0 if read("CVE-SECCOMP-REVIEW.json") == out else 1
    with open(path, "w", encoding="utf-8") as f:
        f.write(out)
    print("wrote CVE-SECCOMP-REVIEW.json")
    return 0
if __name__ == "__main__":
    sys.exit(main())
