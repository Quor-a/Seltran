#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""CVE phase3: split own-syscall-surface-analog (187) by subsystem and
reconcile against ukernel's actual guest surface. Defense inventory
only; no exploit code, no patch applies directly.

Exposure caliber (honest, not a fix claim):
  implemented - ukernel has a guest surface of this kind; analog risk is
                real and covered by the named test line(s).
  partial     - model/virtual surface only (vgpu, dma-buf model, ...).
  absent      - no guest driver surface (USB/BT/WLAN/pKVM host drivers);
                upstream bug class has no ukernel counterpart today.
"""
import json, os, sys
from collections import Counter
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "CVE-SUBSYSTEM.json")

# ordered keyword rules on lowercased component tail
RULES = [
    ("binder-ipc", ("binder",)),
    ("pkvm-virt", ("virtual machine", "kvm")),
    ("io-uring", ("io_uring",)),
    ("futex-sync", ("futex",)),
    ("pipe-epoll-event", ("pipe", "epoll")),
    ("usb", ("usb", "uas")),
    ("wireless", ("bluetooth", "nfc", "wlan", "wifi", "prism54")),
    ("net", ("net", "tcp", "ipv6", "ipv4", "ipx", "socket", "unix",
             "xfr m", "xfrm", "xt_qtaguid", "vsock", "voice over ip",
             "transport layer")),
    ("fs", ("ext4", "f2fs", "flash-friendly", "filesystem", "sdcardfs",
            "file handling", "/fs")),
    ("mm", ("memory", "mremap", "cow", "memorymanagement")),
    ("sharedmem-dma", ("dma", "ion", "ashmem", "direct memory")),
    ("crypto-keyring", ("crypto", "skcipher", "keyring")),
    ("media-gpu", ("gpu", "video", "frame buffer", "i915", "uvc",
                   "audio", "alsa", "sound", "em28xx")),
    ("tty-input-hid", ("tty", "hid", "input")),
    ("block-storage", ("block", "scsi", "storage", "multi-queue")),
    ("core-generic", ("kernel", "linux", "scheduler", "audit", "time",
                      "fork", "edl", "fastrpc", "i/o subsystem")),
]
EXPOSURE = {
    "binder-ipc": ("implemented", ["tests/binder_equivalence_check.py"]),
    "net": ("implemented", ["tests/distro_net_check.py"]),
    "fs": ("implemented", ["tests/fs_net_time_phase4_check.py"]),
    "mm": ("implemented", ["tests/elf_loader_rb9_check.py"]),
    "io-uring": ("implemented", ["tests/syscall_fail_phase31_check.py"]),
    "futex-sync": ("implemented", ["tests/distro_phase86_check.py"]),
    "pipe-epoll-event": ("implemented", ["tests/distro_phase87_check.py"]),
    "crypto-keyring": ("implemented", ["tests/intercept_coverage_phase28_check.py"]),
    "tty-input-hid": ("partial", ["tests/distro_phase89_check.py"]),
    "block-storage": ("partial", ["tests/distro_phase88_check.py"]),
    "sharedmem-dma": ("partial", ["tests/gpu_phase133_check.py"]),
    "media-gpu": ("partial", ["tests/gpu_phase133_check.py"]),
    "core-generic": ("implemented", ["tests/syscall_fail_phase31_check.py"]),
    "usb": ("absent", []),
    "wireless": ("absent", []),
    "pkvm-virt": ("absent", []),
    "other-driver": ("partial", []),
}

def subsystem(component):
    tail = component.lower()
    for name, keys in RULES:
        if any(k in tail for k in keys):
            return name
    return "other-driver"

def build():
    d = json.load(open(os.path.join(ROOT, "CVE-CLASSIFICATION.json"),
                       encoding="utf-8"))
    own = [e for e in d["entries"]
           if e["applicability"] == "own-syscall-surface-analog"]
    entries = []
    for e in own:
        sub = subsystem(e["component"])
        exposure, coverage = EXPOSURE[sub]
        entries.append({"cve": e["cve"], "component": e["component"],
                        "status": e["status"], "subsystem": sub,
                        "exposure": exposure, "coverage": coverage})
    entries.sort(key=lambda x: x["cve"])
    return {"schema": 1,
            "scope": "defense-only subsystem split of own-analog 187; "
                     "exposure is surface presence, not a fix claim",
            "total": len(entries),
            "by_subsystem": dict(sorted(Counter(
                e["subsystem"] for e in entries).items())),
            "by_exposure": dict(sorted(Counter(
                e["exposure"] for e in entries).items())),
            "unfixed_by_exposure": dict(sorted(Counter(
                e["exposure"] for e in entries
                if e["status"].startswith("未修复")).items())),
            "entries": entries}

if __name__ == "__main__":
    data = build()
    text = json.dumps(data, ensure_ascii=False, indent=1) + "\n"
    if "--check" in sys.argv:
        cur = open(OUT, encoding="utf-8").read() if os.path.exists(OUT) else ""
        print("subsystem up-to-date" if cur == text else "subsystem STALE")
        sys.exit(0 if cur == text else 1)
    open(OUT, "w", encoding="utf-8").write(text)
    print("wrote", OUT, data["total"], data["by_subsystem"],
          data["by_exposure"], data["unfixed_by_exposure"])
