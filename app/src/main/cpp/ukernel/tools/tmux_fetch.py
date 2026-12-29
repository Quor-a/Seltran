#!/usr/bin/env python3
"""Fetch + verify official arm64 tmux packages for the three distro rootfs
trees (phase15 slice C) and install them into a rootfs overlay copy.

Sources (official only):
  * Debian 13 (trixie) arm64: deb.debian.org.  Hash chain:
    dists/trixie/Release SHA256 -> main/binary-arm64/Packages.gz ->
    per-package SHA256/Filename -> .deb.  HTTPS + hash chain; Release
    GPG signature is NOT verified (same label as tools/rootfs_fetch.py).
  * Ubuntu 24.04 (noble) arm64: ports.ubuntu.com/ubuntu-ports.
    Same Release -> Packages.gz -> .deb SHA256 chain, GPG not verified.
  * Alpine v3.22 aarch64: dl-cdn.alpinelinux.org main APKINDEX.
    Per-package C: checksum (Q1 = base64 SHA1 of the .apk control
    gzip stream) from the index is verified, then the control
    .PKGINFO datahash (SHA256 of the data gzip stream) is verified,
    so both streams are covered; the whole-.apk SHA256 is recorded.
    APKINDEX/apk RSA signatures are NOT verified.

Fail-closed: any hash mismatch, missing package or missing index entry
aborts with a nonzero exit; no manifest claiming verification is left.
Cache layout: build/rootfs-cache/tmux/<distro>/ (packages + manifest).
The fetched rootfs trees under build/rootfs are never mutated here;
--install extracts into a caller-provided overlay directory, unlinking
any hardlinked file before writing so a `cp -al` overlay cannot write
through into the shared tree.
"""
import argparse
import base64
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import shutil
import sys
import tarfile
import urllib.request
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE = os.path.join(ROOT, "build", "rootfs-cache", "tmux")

DEBIAN_BASE = "https://deb.debian.org/debian"
DEBIAN_SUITE = "trixie"
DEBIAN_PACKAGES = [
    "tmux", "libevent-core-2.1-7t64", "libtinfo6", "ncurses-base",
    "libjemalloc2", "libsystemd0", "libstdc++6", "libgcc-s1",
    # tmux refuses non-UTF-8 LC_CTYPE; the minbase rootfs has no
    # locale archive, so ship Debian's precompiled C.UTF-8 locale
    # data (locales) + libc-bin (localedef/locale tools).
    "locales", "libc-bin",
]
UBUNTU_BASE = "https://ports.ubuntu.com/ubuntu-ports"
UBUNTU_SUITE = "noble"
UBUNTU_PACKAGES = [
    "tmux", "libevent-core-2.1-7t64", "libtinfo6", "ncurses-base",
    "libutempter0", "libsystemd0",
]
ALPINE_BASE = "https://dl-cdn.alpinelinux.org/alpine/v3.22/main/aarch64"
ALPINE_PACKAGES = ["tmux", "libevent", "libncursesw",
                   "ncurses-terminfo-base"]


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def download(url, dest, fetch):
    """Return dest if cached or downloaded (fetch=True), else None."""
    if os.path.exists(dest) and os.path.getsize(dest) > 0:
        return dest
    if not fetch:
        return None
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    tmp = dest + ".part"
    print(f"download {url}")
    req = urllib.request.Request(url,
                                 headers={"User-Agent": "ukernel-tmux-fetch"})
    with urllib.request.urlopen(req, timeout=180) as r, open(tmp, "wb") as f:
        shutil.copyfileobj(r, f, 1 << 20)
    os.replace(tmp, dest)
    return dest


def parse_release_sha256(release_text, wanted):
    in_sha = False
    for line in release_text.splitlines():
        if line.startswith("SHA256:"):
            in_sha = True
            continue
        if in_sha:
            if line and not line[0].isspace():
                break
            parts = line.split()
            if len(parts) == 3 and parts[2] == wanted:
                return parts[0].lower()
    return None


def parse_packages(text, wanted):
    found = {}
    for para in text.split("\n\n"):
        d = {}
        key = None
        for line in para.splitlines():
            if line[:1] in (" ", "\t") and key:
                d[key] += "\n" + line
            elif ": " in line:
                key, val = line.split(": ", 1)
                d[key] = val
        name = d.get("Package")
        if name in wanted and name not in found:
            found[name] = d
    return found


def fetch_deb_distro(name, base, suite, packages, fetch):
    """Debian/Ubuntu .deb closure via Release->Packages->.deb SHA256."""
    out = os.path.join(CACHE, name)
    os.makedirs(out, exist_ok=True)
    rel_url = f"{base}/dists/{suite}/Release"
    rel_path = download(rel_url, os.path.join(out, "Release"), fetch)
    if rel_path is None:
        raise SystemExit(f"FAIL {name}: Release not cached and no --fetch")
    with open(rel_path, "rb") as f:
        release = f.read().decode("utf-8", "replace")
    idx_rel = "main/binary-arm64/Packages.gz"
    idx_sha = parse_release_sha256(release, idx_rel)
    if not idx_sha:
        raise SystemExit(f"FAIL {name}: Release has no SHA256 for {idx_rel}")
    idx_path = download(f"{base}/dists/{suite}/{idx_rel}",
                        os.path.join(out, "Packages.gz"), fetch)
    if idx_path is None:
        raise SystemExit(f"FAIL {name}: Packages.gz not cached, no --fetch")
    if sha256_file(idx_path) != idx_sha:
        # Stale cache (suite moved): refetch once when allowed.
        if not fetch:
            raise SystemExit(f"FAIL {name}: Packages.gz SHA256 mismatch "
                             "vs Release (fail-closed)")
        os.unlink(idx_path)
        os.unlink(rel_path)
        return fetch_deb_distro(name, base, suite, packages, fetch)
    with gzip.open(idx_path, "rt", errors="replace") as f:
        index = parse_packages(f.read(), set(packages))
    entries = []
    for pkg in packages:
        d = index.get(pkg)
        if not d:
            raise SystemExit(f"FAIL {name}: package {pkg} not in index")
        filename = d["Filename"]
        expect = d["SHA256"].lower()
        dest = os.path.join(out, os.path.basename(filename))
        if download(f"{base}/{filename}", dest, fetch) is None:
            raise SystemExit(f"FAIL {name}: {pkg} not cached, no --fetch")
        actual = sha256_file(dest)
        if actual != expect:
            raise SystemExit(
                f"FAIL {name}: SHA256 mismatch for {pkg}: "
                f"expected {expect} got {actual} (fail-closed)")
        entries.append({"package": pkg, "version": d["Version"],
                        "file": os.path.basename(filename),
                        "sha256": actual, "depends": d.get("Depends", "")})
        print(f"verified {name} {pkg} {d['Version']} sha256={actual[:16]}…")
    manifest = {
        "distro": name, "suite": suite, "source_base": base,
        "verification": "official Release->Packages.gz->.deb SHA256 "
                        "hash chain, fail-closed; Release GPG signature "
                        "not verified",
        "release_sha256": sha256_file(rel_path),
        "packages_index_sha256": idx_sha,
        "packages": entries,
    }
    with open(os.path.join(out, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
        f.write("\n")
    return manifest


def fetch_alpine(fetch):
    name = "alpine"
    out = os.path.join(CACHE, name)
    os.makedirs(out, exist_ok=True)
    idx_path = download(f"{ALPINE_BASE}/APKINDEX.tar.gz",
                        os.path.join(out, "APKINDEX.tar.gz"), fetch)
    if idx_path is None:
        raise SystemExit("FAIL alpine: APKINDEX not cached and no --fetch")
    with tarfile.open(idx_path, "r:gz") as tf:
        member = tf.extractfile("APKINDEX")
        if member is None:
            raise SystemExit("FAIL alpine: APKINDEX member missing")
        text = member.read().decode("utf-8", "replace")
    index = {}
    for para in text.split("\n\n"):
        d = dict(re.findall(r"^(\w):(.*)$", para, re.M))
        if d.get("P") in ALPINE_PACKAGES and d["P"] not in index:
            index[d["P"]] = d
    entries = []
    for pkg in ALPINE_PACKAGES:
        d = index.get(pkg)
        if not d:
            raise SystemExit(f"FAIL alpine: package {pkg} not in APKINDEX")
        fname = f"{pkg}-{d['V']}.apk"
        dest = os.path.join(out, fname)
        if download(f"{ALPINE_BASE}/{fname}", dest, fetch) is None:
            raise SystemExit(f"FAIL alpine: {pkg} not cached, no --fetch")
        # C: Q1<base64 sha1 of .apk control gzip stream>; .PKGINFO
        # datahash = sha256 of the data gzip stream (abuild format:
        # signature stream + control stream + data stream).
        cksum = d.get("C", "")
        if not cksum.startswith("Q1"):
            raise SystemExit(f"FAIL alpine: {pkg} C: checksum not Q1 form")
        expect_sha1 = base64.b64decode(cksum[2:]).hex()
        with open(dest, "rb") as f:
            blob = f.read()
        streams = []
        off = 0
        while off < len(blob):
            dec = zlib.decompressobj(31)
            dec.decompress(blob[off:])
            used = len(blob) - off - len(dec.unused_data)
            if used <= 0:
                raise SystemExit(f"FAIL alpine: {pkg} bad gzip streams")
            streams.append(blob[off:off + used])
            off += used
        if len(streams) != 3:
            raise SystemExit(
                f"FAIL alpine: {pkg} expected 3 gzip streams, "
                f"got {len(streams)}")
        if hashlib.sha1(streams[1]).hexdigest() != expect_sha1:
            raise SystemExit(
                f"FAIL alpine: SHA1 (APKINDEX C:) mismatch for {pkg} "
                "(fail-closed)")
        with tarfile.open(fileobj=io.BytesIO(streams[1]),
                          mode="r:gz") as tf:
            pkginfo = tf.extractfile(".PKGINFO").read().decode()
        m = re.search(r"^datahash = ([0-9a-f]{64})$", pkginfo, re.M)
        if not m or sha256_bytes(streams[2]) != m.group(1):
            raise SystemExit(
                f"FAIL alpine: datahash SHA256 mismatch for {pkg} "
                "(fail-closed)")
        entries.append({"package": pkg, "version": d["V"], "file": fname,
                        "sha256": sha256_file(dest),
                        "apkindex_c_sha1": expect_sha1,
                        "depends": d.get("D", "")})
        print(f"verified alpine {pkg} {d['V']} "
              f"sha256={entries[-1]['sha256'][:16]}…")
    manifest = {
        "distro": name, "source_base": ALPINE_BASE,
        "verification": "official APKINDEX C: (Q1 SHA1 of control "
                        "stream) + .PKGINFO datahash (SHA256 of data "
                        "stream) verified, whole-.apk SHA256 recorded, "
                        "fail-closed; APKINDEX/apk RSA signatures "
                        "not verified",
        "apkindex_sha256": sha256_file(idx_path),
        "packages": entries,
    }
    with open(os.path.join(out, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
        f.write("\n")
    return manifest


def fetch_all(fetch):
    return {
        "debian": fetch_deb_distro("debian", DEBIAN_BASE, DEBIAN_SUITE,
                                   DEBIAN_PACKAGES, fetch),
        "ubuntu": fetch_deb_distro("ubuntu", UBUNTU_BASE, UBUNTU_SUITE,
                                   UBUNTU_PACKAGES, fetch),
        "alpine": fetch_alpine(fetch),
    }


# ---- overlay install (extract verified packages, never write through
# hardlinks into the shared rootfs tree) ----

def safe_target(dest, name):
    name = name.lstrip("./")
    if not name or name == ".":
        return dest
    parts = []
    for part in name.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise ValueError(f"unsafe package path: {name!r}")
        parts.append(part)
    if not parts:
        return dest
    return os.path.join(dest, *parts)


def extract_tar(tf, dest, skip_prefixes=()):
    files = 0
    for member in tf.getmembers():
        name = member.name
        if any(name.startswith(p) for p in skip_prefixes):
            continue
        if ".." in name.split("/"):
            raise ValueError(f"unsafe package path: {name!r}")
        target = safe_target(dest, name.lstrip("/"))
        if member.isdir():
            # A hardlinked dir in the overlay is shared: replacing its
            # entries is fine, but never chmod through to the tree.
            if os.path.islink(target):
                os.unlink(target)
            os.makedirs(target, exist_ok=True)
        elif member.issym():
            os.makedirs(os.path.dirname(target) or dest, exist_ok=True)
            if os.path.lexists(target):
                if os.path.isdir(target) and not os.path.islink(target):
                    continue  # keep existing dir (e.g. /bin -> usr/bin)
                os.unlink(target)
            os.symlink(member.linkname, target)
            files += 1
        elif member.islnk():
            src = safe_target(dest, member.linkname.lstrip("/"))
            os.makedirs(os.path.dirname(target) or dest, exist_ok=True)
            if os.path.lexists(target):
                os.unlink(target)
            if os.path.exists(src):
                os.link(src, target)
                files += 1
        elif member.isreg():
            os.makedirs(os.path.dirname(target) or dest, exist_ok=True)
            src = tf.extractfile(member)
            if src is None:
                continue
            if os.path.lexists(target):
                os.unlink(target)  # break hardlink before writing
            with open(target, "wb") as out:
                shutil.copyfileobj(src, out, 1 << 20)
            os.chmod(target, member.mode & 0o7777)
            files += 1
        # device nodes / FIFOs skipped, never created
    return files


def extract_deb(path, dest):
    """Minimal ar + data.tar.* extraction (no dpkg maintainer scripts:
    the overlay is a file tree for ukernel, scripts would need a real
    chroot; library symlinks ship inside data.tar)."""
    with open(path, "rb") as f:
        data = f.read()
    if data[:8] != b"!<arch>\n":
        raise ValueError(f"{path}: not a .deb (ar) file")
    off = 8
    while off + 60 <= len(data):
        hdr = data[off:off + 60]
        name = hdr[0:16].decode("utf-8", "replace").strip()
        size = int(hdr[48:58].decode().strip())
        body = data[off + 60:off + 60 + size]
        if name.startswith("data.tar"):
            if name.endswith(".xz"):
                raw = lzma.decompress(body)
                tf = tarfile.open(fileobj=io.BytesIO(raw))
            elif name.endswith(".gz"):
                tf = tarfile.open(fileobj=io.BytesIO(body), mode="r:gz")
            elif name.endswith(".zst"):
                # Ubuntu .debs ship data.tar.zst; host zstd is the
                # decompressor (explicit failure if absent, no skip).
                import subprocess
                zstd = shutil.which("zstd") or shutil.which("unzstd")
                if not zstd:
                    raise ValueError(
                        f"{path}: data.tar.zst needs host zstd/unzstd")
                raw = subprocess.run([zstd, "-dc"], input=body,
                                     capture_output=True, check=True).stdout
                tf = tarfile.open(fileobj=io.BytesIO(raw))
            else:
                tf = tarfile.open(fileobj=io.BytesIO(body))
            with tf:
                return extract_tar(tf, dest)
        off += 60 + size + (size & 1)
    raise ValueError(f"{path}: no data.tar member")


def extract_apk(path, dest):
    with tarfile.open(path, "r:gz") as tf:
        return extract_tar(tf, dest,
                           skip_prefixes=(".PKGINFO", ".SIGN.",
                                          ".pre-install", ".post-install",
                                          ".pre-upgrade", ".post-upgrade",
                                          ".pre-deinstall",
                                          ".post-deinstall"))


def install(distro, overlay):
    """Re-verify cached package hashes, then extract into overlay."""
    cache = os.path.join(CACHE, distro)
    mpath = os.path.join(cache, "manifest.json")
    if not os.path.exists(mpath):
        raise SystemExit(f"FAIL {distro}: no manifest; run --fetch first")
    with open(mpath) as f:
        manifest = json.load(f)
    total = 0
    for entry in manifest["packages"]:
        path = os.path.join(cache, entry["file"])
        if sha256_file(path) != entry["sha256"]:
            raise SystemExit(
                f"FAIL {distro}: cached {entry['file']} SHA256 mismatch "
                "vs manifest (fail-closed)")
        if entry["file"].endswith(".deb"):
            n = extract_deb(path, overlay)
        else:
            n = extract_apk(path, overlay)
        total += n
        print(f"installed {distro} {entry['package']} "
              f"{entry['version']} ({n} files)")
    return manifest, total


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fetch", action="store_true",
                    help="download missing index/packages (hash-verified)")
    ap.add_argument("--install", nargs=2, metavar=("DISTRO", "OVERLAY"),
                    help="extract verified packages into overlay dir")
    args = ap.parse_args()
    manifests = fetch_all(args.fetch)
    for name, m in manifests.items():
        tmux = [p for p in m["packages"] if p["package"] == "tmux"][0]
        print(f"{name}: tmux {tmux['version']} "
              f"({len(m['packages'])} packages verified)")
    if args.install:
        distro, overlay = args.install
        if distro not in manifests:
            raise SystemExit(f"unknown distro {distro}")
        install(distro, overlay)
    return 0


if __name__ == "__main__":
    sys.exit(main())
