#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""CVE phase4: semantic对照 of the 21 implemented-surface unfixed
own-analog rows against ukernel's actual validation points.
Defense inventory only; a verdict describes surface shape, never a
fix claim. Anchors are source strings the gate re-verifies on disk."""
import json, os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# subsystem -> (verdict, [(source file, anchor string)], note)
RULES = {
 "binder-ipc": ("model-surface-validation-present",
   [("src/ukernel.c", "BINDER_VM_SIZE"),
    ("src/ukernel.c", "uk_binder_bc_hook")],
   "single-thread sequential transaction model with budget/oneway "
   "accounting; no real driver refcount/UAF surface, size validation "
   "present"),
 "fs": ("parser-absent",
   [("src/ukernel.c", "UK_FILE_MAX")],
   "no ext4/sdcardfs on-disk parser in tree (memfs + host-backed "
   "files); format-parser bug class has no corresponding code, "
   "path/size caps present"),
 "core-generic": ("model-surface-validation-present",
   [("src/ukernel.c", "uk_proc")],
   "guest process/scheduler model, no host kernel code shared; "
   "clone/fork state kept in bounded static tables"),
 "net": ("host-forwarded",
   [("src/uk_sock.inc", "AF_INET6")],
   "IPv6 forwarded to host sockets; own stack is loopback queue "
   "only, upstream stack bug class sits in host kernel"),
 "futex-sync": ("model-surface-validation-present",
   [("src/uk_sys_extra.inc", "uk_futex")],
   "own waiter implementation; address/op validation in thread "
   "path, covered by distro waiter gates"),
}

def build():
    d = json.load(open(os.path.join(ROOT, "CVE-SUBSYSTEM.json"),
                       encoding="utf-8"))
    rows = [e for e in d["entries"] if e["exposure"] == "implemented"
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
    return {"schema": "cve-semantic/1",
            "scope": "implemented-surface unfixed own-analog rows; "
                     "verdict = surface shape, not a fix claim",
            "total": len(out), "by_verdict": by, "entries": out}

def render():
    return json.dumps(build(), ensure_ascii=False, indent=1,
                      sort_keys=True) + "\n"

if __name__ == "__main__":
    path = os.path.join(ROOT, "CVE-SEMANTIC.json")
    if "--check" in sys.argv:
        cur = open(path, encoding="utf-8").read() \
            if os.path.exists(path) else ""
        sys.exit(0 if cur == render() else 1)
    open(path, "w", encoding="utf-8").write(render())
    print("wrote", path)
