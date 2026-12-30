#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""arm_insn_extension_model.py — 通用 AArch64 指令扩展注册表。

ARM-INSN-EXTENSION phase1: 只登记通用指令集事实 (Linux
cpuinfo Features 名 <-> AT_HWCAP/AT_HWCAP2 位), 不登记任何
设备/厂商/芯片标识; 含此类字段的输入响亮拒绝。clean-room:
位号为公开 Linux UAPI hwcap 事实。GPL-3.0-or-later, 只放行。
"""
import json
import os

# (name, hwcap_index, bit, category) — Linux cpuinfo 呈现序
FLAGS = (
    ("fp", 1, 0, "fp"), ("asimd", 1, 1, "simd"),
    ("evtstrm", 1, 2, "system"), ("aes", 1, 3, "crypto"),
    ("pmull", 1, 4, "crypto"), ("sha1", 1, 5, "crypto"),
    ("sha2", 1, 6, "crypto"), ("crc32", 1, 7, "checksum"),
    ("atomics", 1, 8, "atomic"), ("fphp", 1, 9, "fp"),
    ("asimdhp", 1, 10, "simd"), ("cpuid", 1, 11, "system"),
    ("asimdrdm", 1, 12, "simd"), ("jscvt", 1, 13, "fp"),
    ("fcma", 1, 14, "simd"), ("lrcpc", 1, 15, "memory"),
    ("dcpop", 1, 16, "cache"), ("sha3", 1, 17, "crypto"),
    ("sm3", 1, 18, "crypto"), ("sm4", 1, 19, "crypto"),
    ("asimddp", 1, 20, "simd"), ("sha512", 1, 21, "crypto"),
    ("sve", 1, 22, "sve"), ("asimdfhm", 1, 23, "simd"),
    ("dit", 1, 24, "system"), ("uscat", 1, 25, "atomic"),
    ("ilrcpc", 1, 26, "memory"), ("flagm", 1, 27, "integer"),
    ("ssbs", 1, 28, "system"), ("sb", 1, 29, "system"),
    ("paca", 1, 30, "security"), ("pacg", 1, 31, "security"),
    ("dcpodp", 2, 0, "cache"), ("sve2", 2, 1, "sve"),
    ("sveaes", 2, 2, "sve"), ("svepmull", 2, 3, "sve"),
    ("svesha3", 2, 5, "sve"), ("svesm4", 2, 6, "sve"),
    ("flagm2", 2, 7, "integer"), ("frint", 2, 8, "fp"),
    ("svei8mm", 2, 9, "matrix"), ("svebf16", 2, 12, "sve"),
    ("i8mm", 2, 13, "matrix"), ("bf16", 2, 14, "fp"),
    ("rng", 2, 16, "system"), ("bti", 2, 17, "security"),
    ("ecv", 2, 19, "system"), ("afp", 2, 20, "fp"),
    ("rpres", 2, 21, "fp"), ("sme", 2, 23, "matrix"),
    ("smei8i32", 2, 26, "matrix"), ("smef16f32", 2, 27, "matrix"),
    ("smeb16f32", 2, 28, "matrix"), ("smef32f32", 2, 29, "matrix"),
    ("lrcpc3", 2, 46, "memory"),
)
_BY_NAME = {f[0]: f for f in FLAGS}
# 设备标识字段一律拒绝 (只查字段名, 不存任何设备值)
_BANNED_KEYS = ("implementer", "part", "variant", "revision",
                "model", "hardware", "vendor", "chip", "soc",
                "device", "serial", "midr")


def _check_names(names):
    out = []
    for n in names:
        if n not in _BY_NAME:
            raise ValueError("unknown extension flag: %r" % (n,))
        if n not in out:
            out.append(n)
    return out


def encode(names):
    """flag 名集 -> (hwcap, hwcap2)。未知响亮拒。"""
    hw = hw2 = 0
    for n in _check_names(names):
        _, idx, bit, _ = _BY_NAME[n]
        if idx == 1:
            hw |= 1 << bit
        else:
            hw2 |= 1 << bit
    return hw, hw2


def decode(hw, hw2):
    """(hwcap, hwcap2) -> 本表内 flag 名 (呈现序); 表外位不编造。"""
    return [n for n, idx, bit, _ in FLAGS
            if (hw if idx == 1 else hw2) >> bit & 1]


def features_string(names):
    """按 Linux cpuinfo 呈现序拼 Features 串。"""
    have = set(_check_names(names))
    return " ".join(n for n, _, _, _ in FLAGS if n in have)


def parse_features(text):
    """解析 Features 串; 未知词响亮拒, 不静默丢。"""
    return _check_names(text.split())


def diff(declared, claimed):
    """declared(资料面) vs claimed(本项目宣称面) 差分账本。"""
    d, c = set(_check_names(declared)), set(_check_names(claimed))
    return {"declared_not_claimed": [n for n, *_ in FLAGS if n in d - c],
            "claimed_not_declared": [n for n, *_ in FLAGS if n in c - d],
            "common": [n for n, *_ in FLAGS if n in d & c]}


def sanitize_record(record):
    """只收通用字段 {flags:[...]}; 设备标识字段响亮拒。"""
    if not isinstance(record, dict):
        raise ValueError("record must be dict")
    for k in record:
        lk = str(k).lower()
        if any(b in lk for b in _BANNED_KEYS):
            raise ValueError("device-identifying field rejected: %r" % (k,))
    if set(record) - {"flags"}:
        raise ValueError("unexpected fields: %r" % (sorted(record),))
    return {"flags": _check_names(record.get("flags", []))}


def save(path, names):
    rec = sanitize_record({"flags": list(names)})
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(rec, f, sort_keys=True)
    os.replace(tmp, path)
    return rec


def load(path):
    with open(path, encoding="utf-8") as f:
        return sanitize_record(json.load(f))["flags"]


def delete(path):
    os.unlink(path)
    return not os.path.exists(path)

# --- phase2: 逐标志代表指令账本 + auxv/cpuinfo 宣称评估 ---
# evidence: exec-diff=代表指令进差分探针(ukernel vs QEMU);
# hint=只执行无结果面; system=系统寄存器/状态面;
# nondet=结果不确定不差分; sve-sme=向量长度/流式状态面;
# presentation=仅画像呈现。只通用指令事实, 无设备标识。
REPRESENTATIVES = {
    "fp": ("fadd d0, d1, d2", "exec-diff"),
    "asimd": ("add v0.16b, v1.16b, v2.16b", "exec-diff"),
    "evtstrm": (None, "system"),
    "aes": ("aese v0.16b, v1.16b", "exec-diff"),
    "pmull": ("pmull v0.1q, v1.1d, v2.1d", "exec-diff"),
    "sha1": ("sha1h s0, s1", "exec-diff"),
    "sha2": ("sha256h q0, q1, v2.4s", "exec-diff"),
    "crc32": ("crc32x w10, w11, x12", "exec-diff"),
    "atomics": ("ldadd x10, x11, [x19]", "exec-diff"),
    "fphp": ("fadd h0, h1, h2", "exec-diff"),
    "asimdhp": ("fadd v0.4h, v1.4h, v2.4h", "exec-diff"),
    "cpuid": (None, "presentation"),
    "asimdrdm": ("sqrdmlah v0.4s, v1.4s, v2.4s", "exec-diff"),
    "jscvt": ("fjcvtzs w10, d0", "exec-diff"),
    "fcma": ("fcmla v0.4s, v1.4s, v2.4s, #0", "exec-diff"),
    "lrcpc": ("ldapr x10, [x19]", "exec-diff"),
    "dcpop": ("dc cvac, x19", "hint"),
    "sha3": ("eor3 v0.16b, v1.16b, v2.16b, v3.16b", "exec-diff"),
    "sm3": ("sm3ss1 v0.4s, v1.4s, v2.4s, v3.4s", "exec-diff"),
    "sm4": ("sm4e v0.4s, v1.4s", "exec-diff"),
    "asimddp": ("udot v0.4s, v1.16b, v2.16b", "exec-diff"),
    "sha512": ("sha512h q0, q1, v2.2d", "exec-diff"),
    "sve": ("cntb x10", "sve-sme"),
    "asimdfhm": ("fmlal v0.4s, v1.4h, v2.4h", "exec-diff"),
    "dit": (None, "system"),
    "uscat": ("swp x10, x11, [x19]", "exec-diff"),
    "ilrcpc": ("ldaprb w10, [x19]", "exec-diff"),
    "flagm": ("cfinv", "exec-diff"),
    "ssbs": (None, "system"),
    "sb": ("sb", "hint"),
    "paca": ("pacia x10, x11", "system"),
    "pacg": (None, "system"),
    "dcpodp": ("dc cvadp, x19", "hint"),
    "sve2": ("whilelt p0.b, x10, x11", "sve-sme"),
    "sveaes": ("aese z0.b, z0.b, z1.b", "sve-sme"),
    "svepmull": ("pmull z0.q, z1.d, z2.d", "sve-sme"),
    "svesha3": ("eor3 z0.d, z0.d, z1.d, z2.d", "sve-sme"),
    "svesm4": ("sm4e z0.s, z0.s, z1.s", "sve-sme"),
    "flagm2": ("axflag", "exec-diff"),
    "frint": ("frint32z d0, d1", "exec-diff"),
    "svei8mm": ("usdot z0.s, z1.b, z2.b", "sve-sme"),
    "svebf16": ("bfdot z0.s, z1.h, z2.h", "sve-sme"),
    "i8mm": ("usdot v0.4s, v1.16b, v2.16b", "exec-diff"),
    "bf16": ("bfdot v0.4s, v1.8h, v2.8h", "exec-diff"),
    "rng": (None, "nondet"),
    "bti": ("bti c", "hint"),
    "ecv": (None, "nondet"),
    "afp": (None, "system"),
    "rpres": (None, "system"),
    "sme": ("smstart", "sve-sme"),
    "smei8i32": (None, "sve-sme"),
    "smef16f32": (None, "sve-sme"),
    "smeb16f32": (None, "sve-sme"),
    "smef32f32": (None, "sve-sme"),
    "lrcpc3": ("ldapur x10, [x19]", "exec-diff"),
}

def ledger():
    """55 标志逐项账本; 缺项/多项响亮拒。"""
    names = [f[0] for f in FLAGS]
    if set(REPRESENTATIVES) != set(names):
        raise ValueError("ledger coverage mismatch: %r" % (
            sorted(set(names) ^ set(REPRESENTATIVES)),))
    return [{"flag": n, "hwcap_index": _BY_NAME[n][1],
             "bit": _BY_NAME[n][2], "category": _BY_NAME[n][3],
             "representative": REPRESENTATIVES[n][0],
             "evidence": REPRESENTATIVES[n][1]} for n in names]

def claim_assessment(cpuinfo_baseline, auxv_baseline_bits,
                     real_ld_mask_bits):
    """cpuinfo 基线呈现 vs auxv 基线宣称差分 (只评估不扩宣称)。
    返回 presented_not_auxv / auxv_not_presented / real_ld_mask。"""
    presented = _check_names(cpuinfo_baseline)
    auxv = decode(sum(1 << b for b in auxv_baseline_bits), 0)
    mask = decode(sum(1 << b for b in real_ld_mask_bits), 0)
    return {
        "presented_not_auxv": [n for n in presented if n not in auxv],
        "auxv_not_presented": [n for n in auxv if n not in presented],
        "real_ld_mask": mask,
        "exec_diff_flags": [r["flag"] for r in ledger()
                            if r["evidence"] == "exec-diff"],
    }

# --- phase3: auxv 逐族宣称就绪账本 (只评估, 不扩宣称) ---
# presented_not_auxv 每族的证据现状与扩宣称前置条件。代表指令
# 差分闭合 != 全族穷举, 更 != guest ld.so ifunc 选型安全;
# 任一前置未闭合即 not-ready, 不虚报可宣称。
_CLAIM_BLOCKERS = {
    "evtstrm": ("system", ["event-stream timing surface unmodeled",
                           "no representative instruction"]),
    "aes": ("exec-diff", ["family-exhaustive differential open",
                          "guest ifunc selection untested"]),
    "pmull": ("exec-diff", ["family-exhaustive differential open",
                            "guest ifunc selection untested"]),
    "sha1": ("exec-diff", ["family-exhaustive differential open",
                           "guest ifunc selection untested"]),
    "sha2": ("exec-diff", ["family-exhaustive differential open",
                           "guest ifunc selection untested"]),
    "atomics": ("exec-diff", ["family-exhaustive differential open",
                              "guest ifunc selection untested",
                              "multi-thread contention untested"]),
}

def claim_readiness(cpuinfo_baseline, auxv_baseline_bits,
                    real_ld_mask_bits):
    """逐族就绪账本: presented_not_auxv 每项证据类/阻断项/就绪。
    未登记族响亮拒, 不默认就绪。"""
    assess = claim_assessment(cpuinfo_baseline, auxv_baseline_bits,
                              real_ld_mask_bits)
    out = []
    for n in assess["presented_not_auxv"]:
        if n not in _CLAIM_BLOCKERS:
            raise ValueError("no readiness record for flag: %r" % (n,))
        evidence, blockers = _CLAIM_BLOCKERS[n]
        if REPRESENTATIVES[n][1] != evidence:
            raise ValueError("evidence mismatch for flag: %r" % (n,))
        out.append({"flag": n, "evidence": evidence,
                    "representative": REPRESENTATIVES[n][0],
                    "blockers": list(blockers),
                    "ready_for_auxv_claim": not blockers})
    return {"families": out,
            "any_ready": any(f["ready_for_auxv_claim"] for f in out),
            "auxv_claim_expanded": False}
