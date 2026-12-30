#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Clean delivery-package index.csv and emit machine-readable CVE
applicability classification for ukernel (defense inventory only).

The delivered index contains literal Python fragments such as
  "Kernel components/ION".replace(",","；")
in two columns, which breaks CSV column alignment. We evaluate that
one known pattern textually (no eval), then parse as CSV.

Applicability is semantic only: ukernel does not vendor upstream
kernel/bootloader/framework/vendor code, so no patch applies directly.
Precedence (documented in CVE-phase2.md):
  seccomp > vendor component > boot chain > SELinux policy >
  AArch64 > Android framework/system > own syscall-surface analog.
All original direction tokens/component are preserved per row.
"""
import csv, glob, json, os, re, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "CVE-CLASSIFICATION.json")
VENDOR = ("Qualcomm", "MediaTek", "NVIDIA", "HTC", "FPC", "AMLogic",
          "Amlogic", "LG", "Unisoc", "Arm")
FRAMEWORK = ("Framework", "System", "Media framework")

def clean(raw):
    return re.sub(r'"([^"]*)"\.replace\(",","；"\)',
                  lambda m: '"' + m.group(1).replace(",", "；") + '"', raw)

def classify(directions, component):
    if "seccomp" in directions:
        return "seccomp-host-intercept-gap"
    if component.split("/")[0].startswith(VENDOR):
        return "host-vendor-na"
    if "boot链" in directions:
        return "host-boot-na"
    if "SELinux策略" in directions:
        return "guest-policy-reference-allow-only"
    if "AArch64" in directions:
        return "isa-boundary-reference"
    if component.split("/")[0].startswith(FRAMEWORK):
        return "host-framework-na"
    return "own-syscall-surface-analog"

def build():
    idx = glob.glob(os.path.join(ROOT, "..", "research/cve-delivery/*/索引.csv"))
    if not idx:
        return None
    rows = list(csv.DictReader(clean(open(idx[0], encoding="utf-8").read()).splitlines()))
    entries = []
    for r in rows:
        dirs = r["方向"].split("/")
        entries.append({
            "cve": r["CVE"], "directions": dirs,
            "component": r["分区/组件"], "severity": r["严重级别"],
            "type": r["类型"], "bulletin": r["公告月份"],
            "status": r["状态"],
            "applicability": classify(dirs, r["分区/组件"]),
        })
    entries.sort(key=lambda e: e["cve"])
    from collections import Counter
    return {"schema": 1, "scope": "defense-only semantic classification; "
            "no patch applies directly, no exploit code",
            "total": len(entries),
            "by_status": dict(sorted(Counter(e["status"] for e in entries).items())),
            "by_applicability": dict(sorted(Counter(e["applicability"] for e in entries).items())),
            "entries": entries}

if __name__ == "__main__":
    data = build()
    if data is None:
        print("delivery package absent"); sys.exit(2)
    text = json.dumps(data, ensure_ascii=False, indent=1, sort_keys=False) + "\n"
    if "--check" in sys.argv:
        cur = open(OUT, encoding="utf-8").read() if os.path.exists(OUT) else ""
        print("classification up-to-date" if cur == text else "classification STALE")
        sys.exit(0 if cur == text else 1)
    open(OUT, "w", encoding="utf-8").write(text)
    print("wrote", OUT, data["total"], data["by_applicability"])
