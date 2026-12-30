#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Audit the 273 retrieved rows of CVE-CLASSIFICATION.json for
precedence masking (defense inventory only; no exploit code).

The phase2 classifier applies a single-label precedence
(seccomp > vendor > boot > SELinux > AArch64 > framework > own).
A row whose component is a Kernel surface but whose direction token
wins precedence is labelled non-own, which can hide a guest-kernel
analog surface. This audit does not reclassify: it flags every such
row with a recommended secondary tag for coordinator review, plus
data-quality flags (missing type, duplicate CVE). Flags are review
registrations, not fix claims.
"""
import json, os, sys
from collections import Counter
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "CVE-AUDIT.json")

def build():
    d = json.load(open(os.path.join(ROOT, "CVE-CLASSIFICATION.json"),
                       encoding="utf-8"))
    sub = [e for e in d["entries"] if e["status"] == "已取回"]
    flags = []
    for e in sub:
        reasons = []
        if ("Kernel" in e["component"]
                and e["applicability"] != "own-syscall-surface-analog"):
            reasons.append("kernel-component-masked-by-precedence")
        if not e["type"]:
            reasons.append("missing-type")
        if reasons:
            flags.append({"cve": e["cve"], "component": e["component"],
                          "directions": e["directions"],
                          "applicability": e["applicability"],
                          "reasons": reasons,
                          "secondary_tag":
                          "review:guest-kernel-analog-or-absent"})
    flags.sort(key=lambda f: f["cve"])
    dup = [c for c, n in Counter(e["cve"] for e in d["entries"]).items()
           if n > 1]
    return {"schema": 1,
            "scope": "defense-only classification audit; flags are "
                     "review registrations, not a fix claim, "
                     "no reclassification, no exploit code",
            "audited": len(sub),
            "by_applicability": dict(sorted(Counter(
                e["applicability"] for e in sub).items())),
            "flagged": len(flags),
            "by_reason": dict(sorted(Counter(
                r for f in flags for r in f["reasons"]).items())),
            "duplicate_cve": sorted(dup),
            "flags": flags}

if __name__ == "__main__":
    data = build()
    text = json.dumps(data, ensure_ascii=False, indent=1) + "\n"
    if "--check" in sys.argv:
        cur = open(OUT, encoding="utf-8").read() if os.path.exists(OUT) else ""
        print("audit up-to-date" if cur == text else "audit STALE")
        sys.exit(0 if cur == text else 1)
    open(OUT, "w", encoding="utf-8").write(text)
    print("wrote", OUT, data["audited"], data["flagged"], data["by_reason"])
