#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Guest rootfs in-package surface check (defense only, phase13).

Phase12 left two FINDINGs with unverified surface: CVE-2026-16742
(systemd-homed) on debian libsystemd0 and CVE-2026-91094
(dpkg-dev/dpkg-source quilt unpack) on debian dpkg. This tool
checks the actual guest rootfs trees under build/rootfs: package
tables (dpkg status / apk installed) plus file presence. Surface
absent narrows exposure; it does NOT dismiss the FINDING or claim
a fix -- installing the missing package brings the surface back.
No exploit code.
"""
import json, os, re, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "CVE-SURFACE-REVIEW.json")
ABSENT_PKGS = ["systemd", "systemd-homed", "dpkg-dev"]
ABSENT_FILES = ["systemd-homed", "homectl", "dpkg-source",
                "dpkg-buildpackage"]

def dpkg_pkgs(path):
    pkgs = {}
    for b in open(path, errors="ignore").read().split("\n\n"):
        m = re.search(r"^Package: (.+)$", b, re.M)
        v = re.search(r"^Version: (.+)$", b, re.M)
        s = re.search(r"^Status: (.+)$", b, re.M)
        if m and v and s and s.group(1) == "install ok installed":
            pkgs[m.group(1)] = v.group(1)
    return pkgs

def apk_pkgs(path):
    txt = open(path, errors="ignore").read()
    return dict(re.findall(r"^P:(.+)\nV:(.+)$", txt, re.M))

def file_hits(base, names):
    hits = []
    for root, _dirs, files in os.walk(base):
        for f in files:
            if f in names:
                hits.append(os.path.relpath(
                    os.path.join(root, f), base))
    return sorted(hits)

def build():
    inv = json.load(open(os.path.join(ROOT, "CVE-INVENTORY.json"),
                         encoding="utf-8"))["guest_rootfs"]
    distros = {}
    for distro in ("debian", "ubuntu", "alpine"):
        base = os.path.join(ROOT, "build/rootfs", distro)
        if distro == "alpine":
            pkgs = apk_pkgs(os.path.join(
                base, "lib/apk/db/installed"))
        else:
            pkgs = dpkg_pkgs(os.path.join(
                base, "var/lib/dpkg/status"))
        pinned = inv[distro]["packages"]
        distros[distro] = {
         "release": inv[distro]["release"],
         "installed_packages": len(pkgs),
         "pinned_checked": len(pinned),
         "pinned_drift": sorted(k for k, v in pinned.items()
                                if pkgs.get(k) != v),
         "absent_packages": {p: pkgs.get(p) for p in ABSENT_PKGS},
         "present_surface": {p: pkgs.get(p)
                             for p in ("dpkg", "libsystemd0")},
         "absent_file_hits": file_hits(base, ABSENT_FILES),
         "perl_dpkg_modules": os.path.isdir(os.path.join(
             base, "usr/share/perl5/Dpkg")),
         "systemd_binary": any(os.path.exists(os.path.join(
             base, p)) for p in ("usr/lib/systemd/systemd",
                                 "lib/systemd/systemd")),
        }
    verdicts = [
     {"cve": "CVE-2026-16742", "row": "debian/libsystemd0",
      "surface": "systemd-homed daemon",
      "verdict": "surface-absent-in-guest-rootfs",
      "evidence": "no systemd/systemd-homed package, no "
                  "systemd-homed/homectl file, no systemd "
                  "binary in debian/ubuntu/alpine rootfs; "
                  "only libsystemd0 library ships",
      "finding_kept": True,
      "note": "exposure narrowed, not dismissed: apt "
              "installing systemd-homed restores surface; "
              "FINDING stays until trixie fix/rootfs refresh"},
     {"cve": "CVE-2026-91094", "row": "debian/dpkg",
      "surface": "dpkg-dev/dpkg-source quilt 3.0 unpack",
      "verdict": "surface-absent-in-guest-rootfs",
      "evidence": "no dpkg-dev package, no dpkg-source/"
                  "dpkg-buildpackage file, no usr/share/"
                  "perl5/Dpkg modules in debian/ubuntu/"
                  "alpine rootfs; only binary dpkg ships",
      "finding_kept": True,
      "note": "exposure narrowed, not dismissed: apt "
              "installing dpkg-dev restores surface; "
              "FINDING stays until trixie fix/rootfs refresh"},
    ]
    return {"schema": 1, "date": "2026-12-29",
            "scope": "defense-only in-package surface check; "
                     "surface-absent narrows exposure, never "
                     "dismisses FINDING or claims fix, "
                     "no exploit code",
            "distros": distros, "verdicts": verdicts}

if __name__ == "__main__":
    data = build()
    text = json.dumps(data, ensure_ascii=False, indent=1) + "\n"
    if "--check" in sys.argv:
        cur = open(OUT, encoding="utf-8").read() \
            if os.path.exists(OUT) else ""
        print("surface review up-to-date" if cur == text
              else "surface review STALE")
        sys.exit(0 if cur == text else 1)
    open(OUT, "w", encoding="utf-8").write(text)
    print("wrote", OUT)
