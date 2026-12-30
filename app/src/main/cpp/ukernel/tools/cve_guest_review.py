#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Debian/Alpine guest package CVE check (defense only).

Pinned versions come from CVE-INVENTORY.json; advisory facts below
were checked 2026-12-29 against Debian security tracker / DSA and
Alpine secdb mirrors. A FINDING means the pinned guest rootfs lags
the fixed build; refresh is rootfs upgrade, not ukernel code.
Not-checked packages are registered, never claimed clean.
"""
import json, os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "CVE-GUEST-REVIEW.json")

CHECKS = {
 ("debian", "openssl"): {
  "status": "at-fixed-build-with-open-postponed",
  "fixed_seen": "3.5.10-1~deb13u1 (DSA-6682-1, 13 CVEs)",
  "open": ["CVE-2026-121481", "CVE-2026-95690"],
  "note": "pinned equals DSA-6682-1 fixed build; tracker still "
          "lists 2 vulnerable (no DSA, postponed) in trixie"},
 ("debian", "libcurl4t64"): {
  "status": "FINDING-open-in-trixie",
  "fixed_seen": "8.24.0 upstream; trixie still 8.14.1-2+deb13u7",
  "open": ["CVE-2026-125700", "CVE-2026-124333",
           "CVE-2026-111954", "CVE-2026-111952",
           "CVE-2026-111950", "CVE-2026-107928"],
  "note": "deb13u7 backports CVE-2026-92392 (DSA-6558-1) but "
          "tracker lists later CVEs vulnerable (no DSA) in trixie"},
 ("alpine", "libssl3"): {
  "status": "FINDING-stale-in-guest-rootfs",
  "fixed_seen": "openssl 3.5.10 upstream (13 CVEs, DSA-6682-1 set)",
  "open": ["CVE-2026-95691", "CVE-2026-95692",
           "CVE-2026-120666", "CVE-2026-121482"],
  "note": "pinned 3.5.4-r0 predates 3.5.10 security release; "
          "affected range 3.5.0-<3.5.10"},
 ("alpine", "curl"): {
  "status": "FINDING-stale-in-guest-rootfs",
  "fixed_seen": "8.24.0-r0 (Alpine secdb)",
  "open": ["CVE-2026-111480", "CVE-2026-111952",
           "CVE-2026-125700", "CVE-2026-125701",
           "CVE-2026-111483"],
  "note": "pinned 8.23.0-r0; 8.24.0 fixes 12+ CVEs incl. "
          "GnuTLS OCSP CVE-2026-111483 (8.23.0 only)"},
 # phase11 second batch (checked 2026-12-29)
 ("debian", "libc6"): {
  "status": "FINDING-stale-in-guest-rootfs",
  "fixed_seen": "2.41-12+deb13u6 (DSA-6693-1, 8 CVEs)",
  "open": ["CVE-2026-84243", "CVE-2026-100290",
           "CVE-2026-115819", "CVE-2026-121757",
           "CVE-2026-121758", "CVE-2026-124024",
           "CVE-2026-126765", "CVE-2026-136270"],
  "note": "pinned deb13u5 predates DSA-6693-1 (2026-12-08) "
          "glibc security update to deb13u6"},
 ("debian", "apt"): {
  "status": "at-fixed-build",
  "fixed_seen": "3.0.4 (DSA-6607-1)",
  "open": [],
  "note": "pinned equals DSA-6607-1 fixed build for "
          "CVE-2026-109518; later open CVEs not checked, "
          "not claimed clean overall"},
 ("debian", "libssl3t64"): {
  "status": "at-fixed-build-with-open-postponed",
  "fixed_seen": "3.5.10-1~deb13u1 (DSA-6682-1, 13 CVEs)",
  "open": ["CVE-2026-121481", "CVE-2026-95690"],
  "note": "same openssl source/version as openssl row; "
          "2 postponed still open in trixie"},
 ("alpine", "busybox"): {
  "status": "FINDING-stale-in-guest-rootfs",
  "fixed_seen": "1.37.0-r24 (Alpine v3.22 secdb)",
  "open": ["CVE-2025-46394", "CVE-2024-58251",
           "CVE-2026-140044", "CVE-2026-38754",
           "CVE-2026-38753", "CVE-2025-60876",
           "CVE-2026-124747", "CVE-2026-38755"],
  "note": "pinned 1.37.0-r19; v3.22 secdb fixes land in "
          "r20-r24, guest rootfs lags all of them"},
 ("alpine", "libcrypto3"): {
  "status": "FINDING-stale-in-guest-rootfs",
  "fixed_seen": "openssl 3.5.10 upstream (13 CVEs, DSA-6682-1 set)",
  "open": ["CVE-2026-95691", "CVE-2026-95692",
           "CVE-2026-120666", "CVE-2026-121482"],
  "note": "same openssl source/version as libssl3 row; "
          "pinned 3.5.4-r0 predates 3.5.10"},
 ("alpine", "musl"): {
  "status": "FINDING-stale-in-guest-rootfs",
  "fixed_seen": "1.2.5-r13 (Alpine v3.22)",
  "open": ["CVE-2026-107891", "CVE-2026-40200"],
  "note": "pinned 1.2.5-r10; v3.22 backport fix is "
          "1.2.5-r13 (regcomp/qsort set)"},
 # phase12 third batch (checked 2026-12-29): remaining 6 Debian
 ("debian", "bash"): {
  "status": "checked-temp-issue-only",
  "fixed_seen": "no CVE fixed build; TEMP issue unfixed",
  "open": ["TEMP-0841856-B18BAF"],
  "note": "pinned 5.2.37-2+b10; scanner/tracker show only "
          "low TEMP-0841856-B18BAF (no CVE assigned, unstable "
          "name), no 2026 CVE found; not claimed clean"},
 ("debian", "dpkg"): {
  "status": "FINDING-open-in-trixie",
  "fixed_seen": "upstream 1.23.12; trixie 1.22.22 no fix yet",
  "open": ["CVE-2026-91094"],
  "note": "quilt 3.0 source unpack .pc symlink traversal; "
          "surface is dpkg-dev/dpkg-source, phase13 verified "
          "absent in guest rootfs (only binary dpkg ships), "
          "FINDING kept not dismissed, trixie unfixed"},
 ("debian", "libexpat1"): {
  "status": "FINDING-open-in-trixie",
  "fixed_seen": "no trixie fix seen; deb13u1 fixed earlier set",
  "open": ["CVE-2026-113351", "CVE-2026-115506",
           "CVE-2026-117610", "CVE-2026-118370",
           "CVE-2026-128241", "CVE-2026-137992",
           "CVE-2026-141595", "CVE-2026-141596"],
  "note": "pinned 2.9.0-1~deb13u1 was fixed build for "
          "CVE-2026-76957, later expat CVEs through 2.9.0/"
          "2.11.0 still open in Debian 13"},
 ("debian", "libgnutls30t64"): {
  "status": "FINDING-open-in-trixie",
  "fixed_seen": "no trixie fix seen; deb13u4 was DSA-6281-1 set",
  "open": ["CVE-2026-67693", "CVE-2026-88647",
           "CVE-2026-88648", "CVE-2026-95184",
           "CVE-2026-95209", "CVE-2026-95210",
           "CVE-2026-127039", "CVE-2026-127040"],
  "note": "pinned 3.8.9-3+deb13u4 found-in Debian bug "
          "1150522 six cert-validation CVEs plus later "
          "127039/127040; some name-constraint items "
          "supplier-disputed, registered not dismissed"},
 ("debian", "libsystemd0"): {
  "status": "FINDING-open-in-trixie",
  "fixed_seen": "no trixie fix seen",
  "open": ["CVE-2026-16742"],
  "note": "pinned 257.13-1~deb13u1 scanner-flagged; flaw "
          "surface is systemd-homed, phase13 verified absent "
          "in guest rootfs (only libsystemd0 library ships), "
          "FINDING kept not dismissed"},
 ("debian", "tar"): {
  "status": "FINDING-open-in-trixie",
  "fixed_seen": "no trixie fix seen; needs triaging",
  "open": ["CVE-2026-5704", "CVE-2026-18477",
           "CVE-2026-18508"],
  "note": "pinned 1.35+dfsg-3.1; Debian tracker lists 3 "
          "open low-priority trixie issues needs-triaging, "
          "Ubuntu fixed 18477/18508 in Dec 2026 USN set"},
}

def build():
    inv = json.load(open(os.path.join(ROOT, "CVE-INVENTORY.json"),
                         encoding="utf-8"))
    rows = []
    for distro in ("debian", "alpine"):
        pkgs = inv["guest_rootfs"][distro]["packages"]
        for name in sorted(pkgs):
            c = CHECKS.get((distro, name))
            rows.append({
             "distro": distro, "package": name,
             "pinned": pkgs[name],
             "status": c["status"] if c else "not-checked",
             "fixed_seen": c["fixed_seen"] if c else None,
             "open_cves": c["open"] if c else [],
             "note": c["note"] if c else
                     "pinned only; per-CVE check pending, "
                     "not claimed clean"})
    return {"schema": 1, "date": "2026-12-29",
            "scope": "defense-only guest package review; FINDING "
                     "means pinned rootfs lags fixed build, "
                     "not a ukernel code fix claim, no exploit code",
            "checked": sum(r["status"] != "not-checked"
                           for r in rows),
            "findings": sum(r["status"].startswith("FINDING")
                            for r in rows),
            "rows": rows}

if __name__ == "__main__":
    data = build()
    text = json.dumps(data, ensure_ascii=False, indent=1) + "\n"
    if "--check" in sys.argv:
        cur = open(OUT, encoding="utf-8").read() \
            if os.path.exists(OUT) else ""
        print("guest review up-to-date" if cur == text
              else "guest review STALE")
        sys.exit(0 if cur == text else 1)
    open(OUT, "w", encoding="utf-8").write(text)
    print("wrote", OUT, data["checked"], data["findings"])
