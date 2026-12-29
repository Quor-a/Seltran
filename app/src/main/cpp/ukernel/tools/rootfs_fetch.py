#!/usr/bin/env python3
"""Fetch and verify arm64 distro rootfs trees for android-ukernel phase F.

Sources (official):
  * Alpine minirootfs aarch64 tarball + adjacent .sha256
  * Ubuntu Base arm64 tarball + SHA256SUMS
  * Debian 13 (trixie) arm64: assembled from official pool .deb packages.
    Hash chain: dists/trixie/Release SHA256 -> main/binary-arm64/Packages.gz
    -> per-package SHA256/Filename in Packages index -> .deb files.
    This is HTTPS + Release->Packages->.deb hash-chain verification.
    It is NOT GPG signature verification of Release (no keyring check),
    and the manifest labels it as such.

Fail-closed: any hash mismatch aborts that distro with a nonzero exit and
does not leave a manifest claiming verification.  Extraction is safe:
absolute paths and ``..`` escapes are rejected, device nodes/FIFOs are
skipped, symlinks are created but never followed during extraction, and
hardlink targets must stay inside the destination tree.

The guest address space is 64 KiB, so real distro libc/dpkg/busybox do
not execute inside ukernel; these trees are used for rootfs-overlay file
and package-database reads in the guest, QEMU linux-user differential
evidence, and fail-closed oversized-execve checks.  See README phase F.
"""
import argparse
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

ALPINE_VER = "3.22.2"
ALPINE_URL = (
    "https://dl-cdn.alpinelinux.org/alpine/v3.22/releases/aarch64/"
    f"alpine-minirootfs-{ALPINE_VER}-aarch64.tar.gz"
)
UBUNTU_VER = "24.04.3"
UBUNTU_BASE = "https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release"
UBUNTU_FILE = f"ubuntu-base-{UBUNTU_VER}-base-arm64.tar.gz"
UBUNTU_URL = f"{UBUNTU_BASE}/{UBUNTU_FILE}"
DEBIAN_BASE = "https://deb.debian.org/debian"
DEBIAN_SUITE = "trixie"
# batch-84 画像三元组登记 (发行版/版本代号/清单哈希前缀); 浮动 latest
# 只作发现入口不入档; 签名验签未做 (src-L3), 清单哈希只证明下载时点。
DISTRO_PROFILES = {
    "debian13": {"version": "13.8", "codename": "trixie",
                 "release_sha256_prefix": "4a04448a",
                 "suite": "trixie", "components": ["main"],
                 "libc": "glibc", "interp": "/lib/ld-linux-aarch64.so.1",
                 "signature_verified": False,
                 "selinux_state": "Absent (PresentAllowOnly 未实现登记, batch-86)"},
    "ubuntu2404": {"version": "24.04", "codename": "noble",
                   "release_sha256_prefix": "26758a13",
                   "pockets": ["noble", "noble-updates", "noble-security"],
                   "ports_host": "ports.ubuntu.com/ubuntu-ports",
                   "libc": "glibc", "interp": "/lib/ld-linux-aarch64.so.1",
                   "signature_verified": False,
                   "selinux_state": "Absent (PresentAllowOnly 未实现登记, batch-86)"},
    "alpine322": {"version": "3.22.8", "codename": "v3.22",
                  "apkindex_sha256_prefix": "994e7d99",
                  "minirootfs_sha256_prefix": "36091efa",
                  "repos": ["main", "community"],
                  "libc": "musl", "interp": "/lib/ld-musl-aarch64.so.1",
                  "signature_verified": False,
                  "selinux_state": "Absent",
                  "tree_pin": "3.22.2 (本仓现钉, 升 3.22.8 须换哈希新画像)"},
}
DEBIAN_PACKAGES = [
    "dpkg", "libc6", "libselinux1", "libpcre2-8-0", "zlib1g",
    "liblzma5", "libzstd1", "libbz2-1.0", "libmd0", "libbsd0",
    "base-files", "dash", "coreutils", "libgmp10", "libacl1",
    "libattr1", "libcap2",  # 第六阶段集成: coreutils ls 依赖 libcap.so.2
]


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def download(url, dest, fetch):
    """Return path to cached file, downloading only when fetch=True."""
    if os.path.exists(dest) and os.path.getsize(dest) > 0:
        return dest
    if not fetch:
        return None
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    tmp = dest + ".part"
    print(f"download {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "ukernel-rootfs-fetch"})
    with urllib.request.urlopen(req, timeout=120) as r, open(tmp, "wb") as f:
        shutil.copyfileobj(r, f, 1 << 20)
    os.replace(tmp, dest)
    return dest


def download_bytes(url, fetch, cache_path):
    path = download(url, cache_path, fetch)
    if path is None:
        return None
    with open(path, "rb") as f:
        return f.read()


def safe_join(dest, name):
    name = name.lstrip("./")
    if not name or name == ".":
        return dest
    parts = []
    for part in name.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise ValueError(f"unsafe tar path: {name!r}")
        parts.append(part)
    if not parts:
        return dest
    return os.path.join(dest, *parts)


def extract_tar(tf, dest):
    """Safely extract a TarFile into dest. Returns (files, skipped)."""
    files = 0
    skipped = 0
    os.makedirs(dest, exist_ok=True)
    for member in tf.getmembers():
        name = member.name
        if name.startswith("/") or ".." in name.split("/"):
            # Strip leading ./ only; reject true escapes.
            if ".." in name.split("/"):
                raise ValueError(f"unsafe tar path: {name!r}")
            name = name.lstrip("/")
        try:
            target = safe_join(dest, name)
        except ValueError:
            raise
        if member.isdir():
            os.makedirs(target, exist_ok=True)
            try:
                os.chmod(target, member.mode & 0o7777)
            except OSError:
                pass
        elif member.issym():
            os.makedirs(os.path.dirname(target) or dest, exist_ok=True)
            if os.path.lexists(target):
                os.unlink(target)
            os.symlink(member.linkname, target)
            files += 1
        elif member.islnk():
            src = safe_join(dest, member.linkname.lstrip("/"))
            os.makedirs(os.path.dirname(target) or dest, exist_ok=True)
            if os.path.lexists(target):
                os.unlink(target)
            if os.path.exists(src):
                os.link(src, target)
                files += 1
            else:
                skipped += 1
        elif member.isreg():
            os.makedirs(os.path.dirname(target) or dest, exist_ok=True)
            src = tf.extractfile(member)
            if src is None:
                skipped += 1
                continue
            if os.path.islink(target):
                os.unlink(target)
            with open(target, "wb") as out:
                shutil.copyfileobj(src, out, 1 << 20)
            try:
                os.chmod(target, member.mode & 0o7777)
            except OSError:
                pass
            files += 1
        else:
            # Device nodes, FIFOs, etc. are skipped, never created.
            skipped += 1
    return files, skipped


def write_manifest(out_dir, manifest):
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, ".ukernel-rootfs-manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
        f.write("\n")


def fetch_tarball_distro(name, url, hash_url, hash_name, cache, out, fetch,
                         hash_is_sums=False):
    tarball = os.path.join(cache, os.path.basename(url))
    hashfile = os.path.join(cache, hash_name)
    if download(url, tarball, fetch) is None:
        print(f"SKIP {name}: not in cache and --fetch not given")
        return None
    hash_data = download_bytes(hash_url, fetch, hashfile)
    if hash_data is None:
        print(f"SKIP {name}: hash file not in cache and --fetch not given")
        return None
    expected = None
    text = hash_data.decode("utf-8", "replace")
    if hash_is_sums:
        for line in text.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[-1].lstrip("*") == os.path.basename(url):
                expected = parts[0].lower()
                break
    else:
        m = re.search(r"\b([0-9a-fA-F]{64})\b", text)
        if m:
            expected = m.group(1).lower()
    if not expected:
        raise SystemExit(f"FAIL {name}: no SHA256 found in {hash_url}")
    actual = sha256_file(tarball)
    if actual != expected:
        raise SystemExit(
            f"FAIL {name}: SHA256 mismatch for {tarball}: "
            f"expected {expected} got {actual} (fail-closed)")
    print(f"verified {name}: sha256={actual}")
    if os.path.isdir(out):
        shutil.rmtree(out)
    os.makedirs(out)
    with tarfile.open(tarball, "r:*") as tf:
        files, skipped = extract_tar(tf, out)
    manifest = {
        "distro": name,
        "source_url": url,
        "hash_source_url": hash_url,
        "sha256": actual,
        "verification": "official SHA256, fail-closed",
        "files_extracted": files,
        "entries_skipped": skipped,
    }
    write_manifest(out, manifest)
    print(f"{name}: extracted {files} files ({skipped} skipped) -> {out}")
    return manifest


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
                return parts[0].lower(), int(parts[1])
    return None, None


def parse_packages(text):
    pkgs = {}
    stanza = {}
    key = None

    def flush():
        if stanza.get("Package"):
            pkgs[stanza["Package"]] = dict(stanza)

    for line in text.splitlines():
        if not line.strip():
            flush()
            stanza = {}
            key = None
            continue
        if line[0].isspace():
            if key:
                stanza[key] = stanza.get(key, "") + "\n" + line
            continue
        if ":" in line:
            key, val = line.split(":", 1)
            stanza[key.strip()] = val.strip()
    flush()
    return pkgs


def parse_ar(data):
    """Parse an ar archive (.deb) into {name: bytes}."""
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("not an ar archive")
    out = {}
    off = 8
    while off + 60 <= len(data):
        header = data[off:off + 60]
        name = header[0:16].decode("ascii", "replace").strip().rstrip("/")
        try:
            size = int(header[48:58].decode("ascii", "replace").strip())
        except ValueError:
            break
        body = data[off + 60:off + 60 + size]
        out[name] = body
        off += 60 + size + (size & 1)
    return out


def open_data_tar(members, prefix):
    for name, body in members.items():
        if name.startswith(prefix + ".tar"):
            if name.endswith(".xz"):
                raw = lzma.decompress(body)
            elif name.endswith(".gz"):
                raw = gzip.decompress(body)
            elif name.endswith(".zst"):
                raise SystemExit(
                    "FAIL debian: data.tar.zst needs zstd support; "
                    "not silently skipping")
            else:
                raw = body
            return tarfile.open(fileobj=io.BytesIO(raw), mode="r:")
    raise SystemExit(f"FAIL debian: no {prefix}.tar.* in .deb")


def write_dpkg_info(out, name, control_text, control_files, data_paths):
    """dpkg info 面 (distro phase24): .list 由 data.tar 成员生成,
    md5sums/conffiles/维护脚本等 control 成员原样落
    var/lib/dpkg/info/<prefix>.*。旧 fetch 只写 status, 17 个
    基础包缺 list/md5sums, guest dpkg --audit 恒报缺 control
    file。命名同闭包工具: Multi-Arch: same 用 <pkg>:<arch>
    前缀 + info/format=1, 其余裸包名。返回 prefix。"""
    fields = {}
    for line in control_text.splitlines():
        if ": " in line and not line[0].isspace():
            k, v = line.split(": ", 1)
            fields.setdefault(k.strip(), v.strip())
    arch = fields.get("Architecture", "arm64")
    prefix = (f"{name}:{arch}"
              if fields.get("Multi-Arch") == "same" and arch != "all"
              else name)
    info_dir = os.path.join(out, "var", "lib", "dpkg", "info")
    os.makedirs(info_dir, exist_ok=True)
    fmt = os.path.join(info_dir, "format")
    if not os.path.exists(fmt):
        with open(fmt, "w") as f:
            f.write("1\n")
        os.chmod(fmt, 0o644)
    paths = ["/."] + [p for p in data_paths if p != "/."]
    with open(os.path.join(info_dir, prefix + ".list"), "w") as f:
        f.write("\n".join(paths) + "\n")
    for fname, blob in sorted(control_files.items()):
        if fname == "control":
            continue
        dest = os.path.join(info_dir, prefix + "." + fname)
        with open(dest, "wb") as f:
            f.write(blob)
        if fname in ("preinst", "postinst", "prerm", "postrm", "config"):
            os.chmod(dest, 0o755)
    return prefix


def fetch_debian(cache, out, fetch):
    release_url = f"{DEBIAN_BASE}/dists/{DEBIAN_SUITE}/Release"
    release = download_bytes(
        release_url, fetch, os.path.join(cache, "debian-Release"))
    if release is None:
        print("SKIP debian: not in cache and --fetch not given")
        return None
    wanted = "main/binary-arm64/Packages.gz"
    exp_hash, exp_size = parse_release_sha256(
        release.decode("utf-8", "replace"), wanted)
    if not exp_hash:
        raise SystemExit(f"FAIL debian: {wanted} not in Release SHA256")
    pkgs_url = f"{DEBIAN_BASE}/dists/{DEBIAN_SUITE}/{wanted}"
    pkgs_gz = download_bytes(
        pkgs_url, fetch, os.path.join(cache, "debian-Packages.gz"))
    if pkgs_gz is None:
        print("SKIP debian: Packages.gz not in cache and --fetch not given")
        return None
    actual = sha256_bytes(pkgs_gz)
    if actual != exp_hash or (exp_size and len(pkgs_gz) != exp_size):
        raise SystemExit(
            f"FAIL debian: Packages.gz hash/size mismatch: "
            f"expected {exp_hash}/{exp_size} got {actual}/{len(pkgs_gz)} "
            f"(fail-closed)")
    print(f"verified debian Packages.gz: sha256={actual}")
    index = parse_packages(gzip.decompress(pkgs_gz).decode("utf-8", "replace"))
    if os.path.isdir(out):
        shutil.rmtree(out)
    os.makedirs(out)
    status_paras = []
    total_files = 0
    total_skipped = 0
    fetched = []
    for name in DEBIAN_PACKAGES:
        stanza = index.get(name)
        if not stanza:
            raise SystemExit(f"FAIL debian: package {name} not in index")
        filename = stanza["Filename"]
        exp = stanza["SHA256"].lower()
        deb_path = os.path.join(cache, os.path.basename(filename))
        if download(f"{DEBIAN_BASE}/{filename}", deb_path, fetch) is None:
            print(f"SKIP debian: {name} .deb not in cache")
            return None
        got = sha256_file(deb_path)
        if got != exp:
            raise SystemExit(
                f"FAIL debian: {name} SHA256 mismatch: expected {exp} "
                f"got {got} (fail-closed)")
        print(f"verified debian {name} {stanza.get('Version', '?')}: {got}")
        with open(deb_path, "rb") as f:
            members = parse_ar(f.read())
        with open_data_tar(members, "data") as tf:
            data_paths = []
            for m in tf.getmembers():
                rel = m.name
                while rel.startswith("./"):
                    rel = rel[2:]
                rel = rel.strip("/")
                if rel and rel != ".":
                    data_paths.append("/" + rel)
            files, skipped = extract_tar(tf, out)
            total_files += files
            total_skipped += skipped
        # Control paragraph + info files for dpkg database.
        control = ""
        control_files = {}
        try:
            with open_data_tar(members, "control") as tf:
                for m in tf.getmembers():
                    if not m.isreg():
                        continue
                    src = tf.extractfile(m)
                    if src is None:
                        continue
                    blob = src.read()
                    control_files[os.path.basename(m.name)] = blob
                    if os.path.basename(m.name) == "control":
                        control = blob.decode("utf-8", "replace")
        except SystemExit:
            control = ""
            control_files = {}
        if not control:
            control = (f"Package: {name}\n"
                       f"Version: {stanza.get('Version', '0')}\n"
                       f"Architecture: arm64\n")
        # Ensure Status line for dpkg --status / ukpkg queries.
        lines = [l for l in control.strip().splitlines()
                 if not l.startswith("Status:")]
        # Insert Status after Package line.
        out_lines = []
        inserted = False
        for l in lines:
            out_lines.append(l)
            if l.startswith("Package:") and not inserted:
                out_lines.append("Status: install ok installed")
                inserted = True
        if not inserted:
            out_lines.insert(0, "Status: install ok installed")
        status_paras.append("\n".join(out_lines))
        write_dpkg_info(out, name, control, control_files, data_paths)
        fetched.append({
            "package": name,
            "version": stanza.get("Version"),
            "filename": filename,
            "sha256": got,
        })
    status_dir = os.path.join(out, "var", "lib", "dpkg")
    os.makedirs(status_dir, exist_ok=True)
    with open(os.path.join(status_dir, "status"), "w") as f:
        f.write("\n\n".join(status_paras) + "\n")
    # Minimal os-release if base-files did not provide a usable one.
    etc = os.path.join(out, "etc")
    os.makedirs(etc, exist_ok=True)
    if not os.path.exists(os.path.join(etc, "os-release")):
        with open(os.path.join(etc, "os-release"), "w") as f:
            f.write('PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n'
                    'NAME="Debian GNU/Linux"\nVERSION_ID="13"\nID=debian\n')
    manifest = {
        "distro": "debian13",
        "source_url": release_url,
        "packages_index_url": pkgs_url,
        "packages_gz_sha256": actual,
        "verification": (
            "HTTPS + Release->Packages.gz->.deb SHA256 hash chain, "
            "fail-closed; Release GPG signature NOT verified"),
        "packages": fetched,
        "files_extracted": total_files,
        "entries_skipped": total_skipped,
    }
    write_manifest(out, manifest)
    print(f"debian13: extracted {total_files} files "
          f"({total_skipped} skipped) -> {out}")
    return manifest


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--distro", default="all",
                    choices=["all", "alpine", "ubuntu", "debian"])
    ap.add_argument("--fetch", action="store_true",
                    help="download from official sources (default: cache only)")
    ap.add_argument("--cache", default="build/rootfs-cache")
    ap.add_argument("--out", default="build/rootfs")
    args = ap.parse_args(argv)
    os.makedirs(args.cache, exist_ok=True)
    os.makedirs(args.out, exist_ok=True)
    results = {}
    if args.distro in ("all", "alpine"):
        results["alpine"] = fetch_tarball_distro(
            "alpine", ALPINE_URL, ALPINE_URL + ".sha256",
            f"alpine-minirootfs-{ALPINE_VER}-aarch64.tar.gz.sha256",
            args.cache, os.path.join(args.out, "alpine"), args.fetch)
    if args.distro in ("all", "ubuntu"):
        results["ubuntu"] = fetch_tarball_distro(
            "ubuntu", UBUNTU_URL, f"{UBUNTU_BASE}/SHA256SUMS",
            "ubuntu-SHA256SUMS", args.cache,
            os.path.join(args.out, "ubuntu"), args.fetch, hash_is_sums=True)
    if args.distro in ("all", "debian"):
        results["debian"] = fetch_debian(
            args.cache, os.path.join(args.out, "debian"), args.fetch)
    done = [k for k, v in results.items() if v]
    skipped = [k for k, v in results.items() if not v]
    print(f"rootfs_fetch: verified={done} skipped={skipped}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
