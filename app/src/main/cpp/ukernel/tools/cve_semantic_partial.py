#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""CVE phase5: semantic对照 of the 5 partial-surface unfixed
own-analog rows (block-storage 2, sharedmem-dma 3).
Defense inventory only; a verdict describes surface shape, never a
fix claim. Anchors are source strings the gate re-verifies on disk."""
import json, os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

RULES = {
 "block-storage": ("model-surface-validation-present",
   [("src/ukernel.c", "uk_copy_range")],
   "no blk-mq/SCSI driver in tree; block-like surface is the "
   "sendfile/copy_file_range model with bounded waiter service, "
   "no request-queue/HBA refcount surface"),
 "sharedmem-dma": ("model-surface-validation-present",
   [("src/ukernel.c", "uk_dmabuf_hook"),
    ("src/uk_vgpu.inc", "UK_DMA_BUF_IOCTL_SYNC")],
   "no ION/ashmem allocator driver in tree; shared-memory surface "
   "is the vgpu dma-buf ioctl model (sync/name) behind the "
   "intercept hook, no heap/refcount UAF surface of the real "
   "allocator"),
}

def build():
    d = json.load(open(os.path.join(ROOT, "CVE-SUBSYSTEM.json"),
                       encoding="utf-8"))
    rows = [e for e in d["entries"] if e["exposure"] == "partial"
            and e["status"].startswith("未修复")]
    out = []
    for e in sorted(rows, key=lambda r: r["cve"]):
        verdict, anchors, note = RULES[e["subsystem"]]
        out.append({"cve": e["cve"], "component": e["component"],
                    "subsystem": e["subsystem"], "verdict": verdict,
                    "anchors": [{"file": f, "anchor": a}
                                for f, a in anchors],
                    "coverage": e["coverage"], "note": note})
    by = {}
    for r in out:
        by[r["verdict"]] = by.get(r["verdict"], 0) + 1
    return {"schema": "cve-semantic-partial/1",
            "scope": "partial-surface unfixed own-analog rows; "
                     "verdict = surface shape, not a fix claim",
            "total": len(out), "by_verdict": by, "entries": out}

def render():
    return json.dumps(build(), ensure_ascii=False, indent=1,
                      sort_keys=True) + "\n"

if __name__ == "__main__":
    path = os.path.join(ROOT, "CVE-SEMANTIC-PARTIAL.json")
    if "--check" in sys.argv:
        cur = open(path, encoding="utf-8").read() \
            if os.path.exists(path) else ""
        sys.exit(0 if cur == render() else 1)
    open(path, "w", encoding="utf-8").write(render())
    print("wrote", path)
