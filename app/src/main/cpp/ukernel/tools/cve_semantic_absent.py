#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""CVE phase6: absent-surface evidence for the 6 unfixed own-analog
rows (usb 4, wireless 2). Defense inventory only; verdict describes
surface shape, never a fix claim. Kernel-driver surface is absent
(forbidden strings verified missing from src/ by the gate); the only
same-name surface is the Android17 manager model (bond/tag registries,
usb config property), which parses no HCI/NFC/USB wire format."""
import json, os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FORBIDDEN = ["AF_BLUETOOTH", "AF_NFC", "usbfs", "/dev/bus/usb",
             "USBDEVFS", "HCI_", "l2cap", "rfcomm"]
RULES = {
 "usb": ("driver-absent-model-manager-only",
   [("src/uk_android17.inc", "UK_A17_K_USB"),
    ("src/uk_android17.inc", "sys.usb.config")],
   "no USB host/gadget/UAS driver, no usbfs node or USBDEVFS ioctl "
   "surface in tree; only same-name surface is the Android17 "
   "IUsbManager model reporting config_none from a property, no "
   "descriptor/URB parsing"),
 "wireless": ("driver-absent-model-manager-only",
   [("src/uk_android17.inc", "UK_A17_K_BT"),
    ("src/uk_android17.inc", "UK_A17_K_NFC")],
   "no Bluetooth HCI/L2CAP/RFCOMM or NFC driver, no AF_BLUETOOTH/"
   "AF_NFC socket surface in tree; only same-name surface is the "
   "Android17 bluetooth/nfc manager model (bond/tag registries, "
   "bounded event queue), no wire-format parsing"),
}

def build():
    d = json.load(open(os.path.join(ROOT, "CVE-SUBSYSTEM.json"),
                       encoding="utf-8"))
    rows = [e for e in d["entries"] if e["exposure"] == "absent"
            and e["status"].startswith("未修复")]
    out = []
    for e in sorted(rows, key=lambda r: r["cve"]):
        verdict, anchors, note = RULES[e["subsystem"]]
        out.append({"cve": e["cve"], "component": e["component"],
                    "subsystem": e["subsystem"], "verdict": verdict,
                    "anchors": [{"file": f, "anchor": a}
                                for f, a in anchors],
                    "forbidden_absent": FORBIDDEN,
                    "coverage": e["coverage"], "note": note})
    by = {}
    for r in out:
        by[r["verdict"]] = by.get(r["verdict"], 0) + 1
    return {"schema": "cve-semantic-absent/1",
            "scope": "absent-surface unfixed own-analog rows; "
                     "verdict = surface shape, not a fix claim",
            "total": len(out), "by_verdict": by, "entries": out}

def render():
    return json.dumps(build(), ensure_ascii=False, indent=1,
                      sort_keys=True) + "\n"

if __name__ == "__main__":
    path = os.path.join(ROOT, "CVE-SEMANTIC-ABSENT.json")
    if "--check" in sys.argv:
        cur = open(path, encoding="utf-8").read() \
            if os.path.exists(path) else ""
        sys.exit(0 if cur == render() else 1)
    open(path, "w", encoding="utf-8").write(render())
    print("wrote", path)
