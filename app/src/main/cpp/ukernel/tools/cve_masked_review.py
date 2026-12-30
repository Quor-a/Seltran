#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Semantic disposition of the 27 precedence-masked Kernel rows
flagged in phase7 (defense inventory only; no exploit code).

Dispositions are surface-existence verdicts, not vulnerability or
fix claims: absent = ukernel has no such surface (not a VM, no
/dev/kvm, no EFI runtime, vendor kernel is host); reference =
own SELinux allow-only surface exists but the CVE is a policy
reference; own-analog = an analogous own surface exists
(interpreter TLBI/EL0 handling, speculative-execution boundary,
armv8 emulation) needing own differential testing. Primary
classification is unchanged; this is a secondary-tag review.
"""
import json, os, sys
from collections import Counter
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "CVE-MASKED-REVIEW.json")

def src_contains(*needles):
    hits = []
    for dp, _, fns in os.walk(os.path.join(ROOT, "src")):
        for fn in fns:
            p = os.path.join(dp, fn)
            try:
                t = open(p, encoding="utf-8", errors="ignore").read()
            except OSError:
                continue
            if any(n in t for n in needles):
                hits.append(os.path.relpath(p, ROOT))
    return sorted(hits)

def disposition(component):
    c = component
    if "SELinux" in c:
        return ("reference", "own SELinux allow-only surface; "
                "CVE kept as policy reference, never deny")
    if any(k in c for k in ("TLB", "Speculative", "armv8 emulation")):
        return ("own-analog", "analogous own interpreter/ISA "
                "surface exists; own differential testing, "
                "not a direct CVE applicability claim")
    return ("absent", "no such surface in ukernel (not a VM, "
            "no /dev/kvm, no EFI runtime; vendor/host kernel)")

def build():
    audit = json.load(open(os.path.join(ROOT, "CVE-AUDIT.json"),
                           encoding="utf-8"))
    masked = [f for f in audit["flags"]
              if "kernel-component-masked-by-precedence"
              in f["reasons"]]
    rows = []
    for f in sorted(masked, key=lambda x: x["cve"]):
        disp, why = disposition(f["component"])
        rows.append({"cve": f["cve"], "component": f["component"],
                     "primary_applicability": f["applicability"],
                     "disposition": disp, "rationale": why})
    evidence = {
        "dev_kvm_surface": src_contains("/dev/kvm", "KVM_CREATE_VM"),
        "efi_runtime_surface": src_contains("efi_runtime",
                                            "EFI_RUNTIME"),
        "tlbi_el0_undef": src_contains(
            "SYS/AT/TLBI or unknown system instruction at EL0"),
        "selinuxfs_surface": src_contains("selinuxfs"),
    }
    return {"schema": 1,
            "scope": "defense-only secondary-tag review; surface "
                     "existence verdicts, not a fix claim, primary "
                     "classification unchanged, no exploit code",
            "reviewed": len(rows),
            "by_disposition": dict(sorted(Counter(
                r["disposition"] for r in rows).items())),
            "surface_evidence": evidence,
            "rows": rows}

if __name__ == "__main__":
    data = build()
    text = json.dumps(data, ensure_ascii=False, indent=1) + "\n"
    if "--check" in sys.argv:
        cur = open(OUT, encoding="utf-8").read() \
            if os.path.exists(OUT) else ""
        print("review up-to-date" if cur == text else "review STALE")
        sys.exit(0 if cur == text else 1)
    open(OUT, "w", encoding="utf-8").write(text)
    print("wrote", OUT, data["reviewed"], data["by_disposition"])
