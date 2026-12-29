#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""binder_diff_phase6.py -- UK-BND 真路径等价差分深化 (第六阶段切片E)。

三件事, 全部可机检, 不冒充真机:
1. FAILURE_TABLE 22 行逐行真触发 BinderDriver, 核 (BR, errno, ee_id);
   不可达行逐项登记原因 (allow-only / 判定顺序), 不写成已等价。
2. libbinder 六档 (batch-89) x kernel 九档 (batch-79) 双轴矩阵:
   PENDING_FROZEN 发/识四象限逐格分类; 中间 API 禁插值。
3. 与真下载钉版清单 tools/android_pin_phase6.json 对账: 九档分支头
   commit 前缀 / binder.c 行数 / binder.h BR·BC 数 / 协议号逐格比对;
   API26-29 内核 binder.h/c 已哈希钉版 (deprecated 分支), 由 src-L3
   升为"源码钉版、真机世代未证"。
真驱动/真机等价仍 BLOCKED (无真机), 见 BLOCKED_ITEMS。
SELinux 只放行: security_denied 行不可达是设计偏离 D-selinux-allow-only。
"""
import json, os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import binder_model as bm

# 逐项阻断/偏离登记: 能清零的已清 (见 pin 对账), 不能的在此, 不冒充。
BLOCKED_ITEMS = [
    {"id": "BND-1", "status": "BLOCKED", "item": "真驱动/真机等价差分",
     "reason": "无真机 /dev/binder 实测; 模型只对规格+钉版源码自洽",
     "unblock": "tools/evidence_pack.py collect 连真机采集后逐行回放判定"},
    {"id": "BND-2", "status": "DEVIATION", "item": "FAILURE_TABLE security_denied (ee7) 不可达",
     "reason": "SELinux 只放行 (D-selinux-allow-only): 策略本应拒绝记 FINDING 并放行, 事务不失败",
     "unblock": "不解除; 偏离登记保留, FINDING 缺失/多报算真分歧"},
    {"id": "BND-3", "status": "PARTIAL", "item": "alloc_target_dead (ee10) 不可达",
     "reason": "模型先判 target_dead (ee1) 后记账, 记账期目标死亡形态无路径; 真驱动判定顺序未证",
     "unblock": "真机差分或逐行核 binder.c alloc 路径后裁决顺序"},
    {"id": "BND-4", "status": "PARTIAL", "item": "target_frozen_oneway 成功路径无 ee",
     "reason": "表 ee=3 只在失败形态; PENDING_FROZEN 入队成功返回 BR 无 extended_error",
     "unblock": "真机核 GET_EXTENDED_ERROR 在该路径的残留值"},
    {"id": "BND-5", "status": "BLOCKED", "item": "libbinder 中间档 API27/28/30/32/33/36",
     "reason": "batch-89 只对账六档; IBinder.h 已钉版但 BR 处理集未逐档下载核对, 禁插值",
     "unblock": "逐档下载 libbinder IPCThreadState 并对账 BR/BC 处理集"},
    {"id": "BND-6", "status": "PARTIAL", "item": "API26-29 binder 内核世代",
     "reason": "deprecated/android-4.9/4.14/4.19 binder.h/c 已哈希钉版 (BR19/BC19); "
               "具体设备内核世代因厂商而异, 画像仍不可单选",
     "unblock": "真机证据包记录 uname 后按设备钉世代"},
    {"id": "BND-7", "status": "BLOCKED", "item": "TF_DEFER_COMPLETE defer 语义",
     "reason": "仅 android16-6.12 出现, 未定版; 模型九档全拒绝 EINVAL",
     "unblock": "定版规格或真机差分"},
    {"id": "BND-8", "status": "BLOCKED", "item": "spam 阈值/handle 复用 ABA/死亡回调线程/oneway 已死形态",
     "reason": "ORACLE_GAPS 登记项, 规格文本无数值, 需真机观察",
     "unblock": "真机证据包 + 专项探针"},
]


def _fresh(profile="android15-6.6", freeze=True):
    d = bm.BinderDriver(kernel_profile=profile, freeze_supported=freeze)
    d.add_proc(100, 1000, "u:r:server:s0", "binder")
    d.add_proc(200, 10001, "u:r:client:s0", "binder")
    n = d.create_node(100, "foo.IFoo", handler=lambda p: ("ok", p))
    desc, gen = d.get_ref(200, n)
    return d, n, desc, gen


def _triple(r):
    ee = getattr(r, "extended_error", None)
    return (getattr(r, "br", None), getattr(r, "errno_name", None),
            ee.ee_id if ee else None)


def failure_table_audit():
    """逐行触发; 返回 {scenario: (verdict, got, want)}。
    verdict: EXACT / PARTIAL / UNREACHABLE-<登记id>。"""
    out = {}
    def rec(name, result, verdict="EXACT"):
        want = bm.FAILURE_TABLE[name]
        got = _triple(result)
        if verdict == "EXACT" and got != want:
            verdict = "MISMATCH"
        out[name] = (verdict, got, want)

    d, n, desc, gen = _fresh(); d.release_proc(100)
    rec("target_dead", d.transact(200, desc, gen))
    d, n, desc, gen = _fresh(); d.procs[100].frozen = True
    rec("target_frozen_sync", d.transact(200, desc, gen))
    rec("target_frozen_oneway", d.transact(200, desc, gen, oneway=True),
        "PARTIAL-BND-4")   # BR 对, 成功路径 ee 缺席
    d, n, desc, gen = _fresh()
    rec("invalid_handle", d.transact(200, 99, 1))
    rec("reply_stack_mismatch", d.transact(200, desc, gen, reply_to=999))
    rec("empty_reply_stack", d.reply(200))
    # security_denied: 策略全拒仍放行 + FINDING (allow-only)
    d.policy = lambda *a: False
    r = d.transact(200, desc, gen, payload=1)
    assert r.br == bm.BR_REPLY and d.findings, "allow-only 被破坏"
    out["security_denied"] = ("UNREACHABLE-BND-2", _triple(r),
                              bm.FAILURE_TABLE["security_denied"])
    d, n, desc, gen = _fresh()
    rec("parcel_invalid", d.transact(200, desc, gen, data_size=-1))
    rec("alloc_enospc", d.transact(200, desc, gen, data_size=2000000))
    d.procs[100].used = d.procs[100].buffer_size; d.release_proc(100)
    out["alloc_target_dead"] = ("UNREACHABLE-BND-3",
                                _triple(d.transact(200, desc, gen)),
                                bm.FAILURE_TABLE["alloc_target_dead"])
    d, n, desc, gen = _fresh(); d.set_context_mgr(100, n)
    rec("ctx_mgr_busy", d.set_context_mgr(100, n))
    d, n, desc, gen = _fresh()
    rec("ctx_mgr_uid", d.set_context_mgr(100, n, expected_uid=9999))
    d, n, desc, gen = _fresh(); d.procs[100].outstanding_txns = 1
    rec("freeze_timeout", d.freeze(100))
    assert d.procs[100].frozen is False, "freeze 超时须回滚"
    d, n, desc, gen = _fresh(); d.dec_node_strong(n)
    rec("resurrect_node", d.inc_node_strong(n))
    d, n, desc, gen = _fresh(); d.request_death(200, n, 7)
    rec("death_dup_register", d.request_death(200, n, 7))
    rec("death_cookie_mismatch", d.clear_death(200, 8))
    d0 = bm.BinderDriver()
    rec("mmap_non_leader", d0.add_proc(1, 1, "s", "binder",
                                       group_leader=False)[1])
    rec("mmap_forbidden_flags", d0.add_proc(1, 1, "s", "binder",
                                            mmap_flags=("PROT_WRITE",))[1])
    d, n, desc, gen = _fresh()
    rec("fd_bad", d.transact(200, desc, gen,
                             entries=[{"type": bm.FLAT_FD, "fd": 99}]))
    d.add_proc(300, 1000, "u:r:hw:s0", "hwbinder")
    hn = d.create_node(300, "hw.IFoo")
    rec("cross_domain_handle",
        d.transact(200, desc, gen,
                   entries=[{"type": bm.FLAT_BINDER, "node": hn}]))
    d, n, desc, gen = _fresh(freeze=False)
    rec("freeze_unsupported", d.freeze(100))
    d, n, desc, gen = _fresh()
    rec("tf_defer_unsupported",
        d.transact(200, desc, gen, flags=bm.TF_DEFER_COMPLETE))
    return out


def two_axis_matrix(lib_profiles=None, kernel_profiles=None):
    """libbinder x kernel PENDING_FROZEN 四象限。
    EMIT+KNOW=正常; EMIT+UNKNOWN=驱动发 libbinder 不识 (风险格);
    SILENT+KNOW=静默入队; NEITHER=旧形态。"""
    lib_profiles = bm.LIBBINDER_PROFILES if lib_profiles is None else lib_profiles
    kernel_profiles = (bm.BINDER_KERNEL_PROFILES
                       if kernel_profiles is None else kernel_profiles)
    cells = {}
    for api, lp in sorted(lib_profiles.items()):
        for kname, krow in sorted(kernel_profiles.items()):
            emit, know = krow[4], lp["pending_frozen"]
            cells[(api, kname)] = ("EMIT+KNOW" if emit and know else
                                   "EMIT+UNKNOWN" if emit else
                                   "SILENT+KNOW" if know else "NEITHER")
    return cells


def pin_crosscheck(manifest):
    """钉版清单 vs 模型表逐格; 返回错误列表 (空=全对)。"""
    errs = []
    for name, (commit, lines, _uapi, br, _pf, _ee, _defer) in \
            bm.BINDER_KERNEL_PROFILES.items():
        e = manifest["kernel_profiles"].get(name)
        if not e or e["status"] != "OK":
            errs.append("%s 钉版缺失/FAILED" % name); continue
        if not (e.get("ref_commit") or "").startswith(commit):
            errs.append("%s 分支头 %s != 模型钉 %s" %
                        (name, (e.get("ref_commit") or "")[:12], commit))
        m = e["metrics"]
        if len(m["br_codes"]) != br:
            errs.append("%s binder.h BR=%d != 模型 %d" % (name, len(m["br_codes"]), br))
        if len(m["bc_codes"]) != bm.BINDER_BC_COUNT:
            errs.append("%s binder.h BC=%d != 模型 %d" %
                        (name, len(m["bc_codes"]), bm.BINDER_BC_COUNT))
        if str(m["protocol_version"]) != str(bm.BINDER_PROTOCOL_VERSION):
            errs.append("%s 协议号 %s != 7" % (name, m["protocol_version"]))
        bc = e.get("binder_c") or {}
        if bc.get("status") != "OK":
            errs.append("%s binder.c 钉版 FAILED" % name)
        elif bc["metrics"]["lines"] != lines:
            errs.append("%s binder.c 行数 %d != 模型 %d" %
                        (name, bc["metrics"]["lines"], lines))
    for api in bm.BINDER_API_SRC_L3:
        e = manifest["apis"][str(api)]["files"]["kernel_binder_h"]
        if e["status"] != "OK":
            errs.append("API%d 内核 binder.h 未钉版" % api)
        elif (len(e["metrics"]["br_codes"]), len(e["metrics"]["bc_codes"])) != (19, 19):
            errs.append("API%d binder.h BR/BC 非 19/19: %s" % (api, e["metrics"]))
    return errs


def load_manifest():
    with open(os.path.join(ROOT, "tools", "android_pin_phase6.json"),
              encoding="utf-8") as fh:
        return json.load(fh)


if __name__ == "__main__":
    audit = failure_table_audit()
    from collections import Counter
    print("failure_table:", dict(Counter(v[0] for v in audit.values())),
          "of", len(audit))
    for k, v in sorted(audit.items()):
        if v[0] != "EXACT":
            print(" ", k, v)
    cells = two_axis_matrix()
    print("two_axis:", dict(Counter(cells.values())), "of", len(cells))
    errs = pin_crosscheck(load_manifest())
    print("pin_crosscheck errors:", errs)
    print("blocked:", [(b["id"], b["status"]) for b in BLOCKED_ITEMS])
    sys.exit(1 if errs or any(v[0] == "MISMATCH" for v in audit.values()) else 0)
