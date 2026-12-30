#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Own-analog differential-surface review for the 3 rows from
phase8 (defense only; no exploit code, no fix claim).

Each CVE is mapped to the analogous own surface, its src anchor,
and the existing own gates that cover that surface. Coverage of a
surface by a gate is not a claim the CVE is fixed or applicable.
"""
import glob, json, os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "CVE-ANALOG-REVIEW.json")

def src_contains(needle):
    hits = []
    for dp, _, fns in os.walk(os.path.join(ROOT, "src")):
        for fn in fns:
            p = os.path.join(dp, fn)
            try:
                t = open(p, encoding="utf-8", errors="ignore").read()
            except OSError:
                continue
            if needle in t:
                hits.append(os.path.relpath(p, ROOT))
    return sorted(hits)

def gates(pattern):
    return sorted(os.path.basename(p) for p in
                  glob.glob(os.path.join(ROOT, "tests", pattern)))

SURFACES = {
 "CVE-2018-18281": {
   "surface": "TLBI/AT/SYS at EL0 in interpreter",
   "anchor": "SYS/AT/TLBI or unknown system instruction at EL0",
   "behavior": "deterministic UNDEF, not NOP-pretended",
   "gates": "decode_phase*_check.py",
   "residual": "no guest TLB model; host TLB is host kernel"},
 "CVE-2020-10766": {
   "surface": "speculation barriers DSB/ISB/SB/SSBS in interpreter",
   "anchor": "SSBS",
   "behavior": "barrier drain + SSBS/DIT state modeled; "
               "interpreter is sequential, no speculative "
               "execution of guest code",
   "gates": "decode_phase*_check.py",
   "residual": "machine-code direct channel speculation is "
               "host CPU/kernel, unverified on real device"},
 "CVE-2022-20422": {
   "surface": "armv8 emulation consistency (ISA differential)",
   "anchor": "tlbi vmalle1is",
   "behavior": "decode/execute/disassemble vs clang/QEMU "
               "differential gates",
   "gates": "aarch64_isa_phase*_check.py",
   "residual": "emulation gaps remain registered per ISA line; "
               "not a CVE applicability claim"},
}

def build():
    masked = json.load(open(os.path.join(
        ROOT, "CVE-MASKED-REVIEW.json"), encoding="utf-8"))
    analog = [r for r in masked["rows"]
              if r["disposition"] == "own-analog"]
    rows = []
    for r in sorted(analog, key=lambda x: x["cve"]):
        s = SURFACES[r["cve"]]
        g = gates(s["gates"])
        rows.append({"cve": r["cve"], "component": r["component"],
                     "surface": s["surface"],
                     "anchor_files": src_contains(s["anchor"]),
                     "behavior": s["behavior"],
                     "covering_gates": len(g),
                     "latest_gate": g[-1] if g else None,
                     "residual": s["residual"]})
    return {"schema": 1,
            "scope": "defense-only own-analog surface review; "
                     "gate coverage is not a fix claim and not "
                     "a CVE applicability claim, no exploit code",
            "reviewed": len(rows), "rows": rows}

if __name__ == "__main__":
    data = build()
    text = json.dumps(data, ensure_ascii=False, indent=1) + "\n"
    if "--check" in sys.argv:
        cur = open(OUT, encoding="utf-8").read() \
            if os.path.exists(OUT) else ""
        print("analog review up-to-date" if cur == text
              else "analog review STALE")
        sys.exit(0 if cur == text else 1)
    open(OUT, "w", encoding="utf-8").write(text)
    print("wrote", OUT, data["reviewed"])
