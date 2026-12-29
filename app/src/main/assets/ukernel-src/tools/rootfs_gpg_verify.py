#!/usr/bin/env python3
"""rootfs_gpg_verify.py — 第七阶段 D: Debian/Ubuntu/Alpine rootfs 签名验签。

补 rootfs_fetch.py 登记的缺口 (\"HTTPS + 哈希链, 非 GPG 验签\"):

  * Debian 13 (trixie): dists/trixie/InRelease (clearsign) 用
    ftp-master.debian.org 发布的 archive-key-13.asc 验签; 正文
    SHA256 须与缓存 debian-Release 逐字节一致, 且正文登记的
    main/binary-arm64/Packages.gz SHA256 须与缓存 debian-Packages.gz
    一致 (签名 -> Release -> Packages 链闭合到本仓实际用的文件)。
  * Ubuntu 24.04 (noble, arm64 ports): ubuntu-ports/dists/noble/
    InRelease 用 archive.ubuntu.com 的 ubuntu-archive-keyring.gpg
    验签; 正文 Codename/Architectures 与 main/binary-arm64/
    Packages.gz 登记哈希核对 (本仓 Ubuntu 树来自 cdimage tarball +
    SHA256SUMS, 无缓存 Packages.gz 可对, 如实标注只验到 Release 层)。
  * Alpine 3.22: minirootfs tarball 的 .asc 分离签名用
    alpinelinux.org/keys/ncopa.asc 验签 (验的是缓存里实际的
    tarball); 另验 main/aarch64/APKINDEX.tar.gz 的 .SIGN.RSA.*
    (RSA PKCS#1 v1.5 + SHA1, 签名覆盖第二个 gzip member 即压缩
    后的 control 段, apk-tools 多段 gzip 格式), 公钥取自已验签
    tarball 解出的 rootfs /etc/apk/keys/ (信任链: GPG -> tarball
    -> apk 钥匙 -> APKINDEX)。

信任锚如实标注: 公钥经 HTTPS 从官方域名下载 + 主指纹钉扎
(PINNED_PRIMARY_FPR, 2026-12-28 首次实取登记); 不是 Web-of-Trust,
首次下载时点的 MITM 不在本工具证明范围。InRelease 可能含多重
签名, 本工具要求至少一重 VALIDSIG 的主指纹命中钉扎集, 其余
未导入钥匙的签名如实计数报告 (ERRSIG), 出现 BADSIG 直接判红。

缓存: build/rootfs-cache/gpg/ (公钥/签名/InRelease/APKINDEX)。
默认缺失才下载; --fetch 强制刷新; --offline 永不联网, 缓存缺失
判红不冒充。--selftest 篡改副本必验签失败 (变异必红)。
SELinux 只放行口径不变; 本工具不加 LICENSE。
"""
import argparse
import base64
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE = os.path.join(ROOT, "build/rootfs-cache")
GPG_CACHE = os.path.join(CACHE, "gpg")

# 2026-12-28 联网实取登记的主指纹 (公钥文件本身也缓存, 指纹变了判红)
PINNED_PRIMARY_FPR = {
    "debian": {"04B54C3CDCA79751B16BC6B5225629DF75B188BD"},   # archive-key-13
    "ubuntu": {"F6ECB3762474EDA9D21B7022871920D1991BC93C",    # archive 2018
               "790BC7277767219C42C86F933B4FE6ACC0B21F32"},   # archive 2012
    "alpine": {"0482D84022F52DF1C4E7CD43293ACD0907D9495A"},   # ncopa
}

DOWNLOADS = {  # 缓存文件名 -> 官方 URL
    "debian-InRelease":
        "https://deb.debian.org/debian/dists/trixie/InRelease",
    "debian-archive-key-13.asc":
        "https://ftp-master.debian.org/keys/archive-key-13.asc",
    "ubuntu-InRelease":
        "https://ports.ubuntu.com/ubuntu-ports/dists/noble/InRelease",
    "ubuntu-archive-keyring.gpg":
        "https://archive.ubuntu.com/ubuntu/project/ubuntu-archive-keyring.gpg",
    "alpine-minirootfs-3.22.2-aarch64.tar.gz.asc":
        "https://dl-cdn.alpinelinux.org/alpine/v3.22/releases/aarch64/"
        "alpine-minirootfs-3.22.2-aarch64.tar.gz.asc",
    "alpine-ncopa.asc":
        "https://alpinelinux.org/keys/ncopa.asc",
    "alpine-APKINDEX.tar.gz":
        "https://dl-cdn.alpinelinux.org/alpine/v3.22/main/aarch64/APKINDEX.tar.gz",
}
ALPINE_TARBALL = "alpine-minirootfs-3.22.2-aarch64.tar.gz"
ALPINE_TARBALL_URL = ("https://dl-cdn.alpinelinux.org/alpine/v3.22/releases/"
                      "aarch64/" + ALPINE_TARBALL)

PASS = FAIL = 0
RESULTS = {}


def check(distro, name, cond, detail=""):
    global PASS, FAIL
    ok = bool(cond)
    RESULTS.setdefault(distro, []).append(
        {"check": name, "ok": ok, "detail": detail})
    if ok:
        PASS += 1
        print(f"PASS {distro} {name} {detail}".rstrip())
    else:
        FAIL += 1
        print(f"FAIL {distro} {name} {detail}".rstrip())
    return ok


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure(name, url, cache_dir, fetch, offline):
    """Return cached path or None. fetch=force refresh; offline=never net."""
    dest = os.path.join(cache_dir, name)
    if os.path.exists(dest) and os.path.getsize(dest) > 0 and not fetch:
        return dest
    if offline:
        return dest if os.path.exists(dest) and os.path.getsize(dest) > 0 else None
    os.makedirs(cache_dir, exist_ok=True)
    tmp = dest + ".part"
    print(f"download {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "ukernel-gpg-verify"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r, open(tmp, "wb") as f:
            shutil.copyfileobj(r, f, 1 << 20)
    except Exception as e:  # 网络失败如实标注, 不冒充
        if os.path.exists(tmp):
            os.unlink(tmp)
        print(f"download failed {url}: {e}")
        return dest if os.path.exists(dest) and os.path.getsize(dest) > 0 else None
    os.replace(tmp, dest)
    return dest


def gpg_verify(key_files, sig_path, data_path=None):
    """Verify with gpg in a throwaway homedir.

    Returns dict(valid=[(signing_fpr, primary_fpr)], bad=int, err=int,
                 goodsig=[keyid...]) or None if gpg unavailable.
    data_path None = clearsigned sig_path itself (InRelease)."""
    gpg = shutil.which("gpg")
    if not gpg:
        return None
    with tempfile.TemporaryDirectory() as home:
        os.chmod(home, 0o700)
        env = dict(os.environ, GNUPGHOME=home)
        r = subprocess.run([gpg, "--batch", "--quiet", "--import"] + key_files,
                           capture_output=True, text=True, env=env)
        if r.returncode != 0:
            return {"valid": [], "bad": 0, "err": 1, "goodsig": [],
                    "import_err": r.stderr.strip()[:200]}
        cmd = [gpg, "--batch", "--status-fd", "1", "--verify", sig_path]
        if data_path:
            cmd.append(data_path)
        r = subprocess.run(cmd, capture_output=True, text=True, env=env)
        valid, goodsig, bad, err = [], [], 0, 0
        for line in (r.stdout + r.stderr).splitlines():
            if "[GNUPG:] VALIDSIG " in line:
                parts = line.split("VALIDSIG ", 1)[1].split()
                # VALIDSIG <signing-fpr> <date> <ts> ... <primary-fpr>
                valid.append((parts[0], parts[-1]))
            elif "[GNUPG:] GOODSIG " in line:
                goodsig.append(line.split("GOODSIG ", 1)[1].split()[0])
            elif "[GNUPG:] BADSIG " in line:
                bad += 1
            elif "[GNUPG:] ERRSIG " in line:
                err += 1
        return {"valid": valid, "bad": bad, "err": err, "goodsig": goodsig}


def clearsign_body(path):
    """Extract clearsigned body bytes (undo dash-escaping)."""
    text = open(path, "rb").read().decode("utf-8", "replace")
    if "-----BEGIN PGP SIGNED MESSAGE-----" not in text:
        return None
    body = text.split("\n\n", 1)[1].split("-----BEGIN PGP SIGNATURE-----")[0]
    lines = [l[2:] if l.startswith("- ") else l for l in body.splitlines()]
    return ("\n".join(lines) + "\n").encode()


def release_field(body, field):
    m = re.search(rf"^{field}: (.+)$", body.decode("utf-8", "replace"), re.M)
    return m.group(1).strip() if m else None


def release_sha256_entry(body, path):
    """SHA256 section entry hash for path, or None."""
    in_sha = False
    for line in body.decode("utf-8", "replace").splitlines():
        if line == "SHA256:":
            in_sha = True
            continue
        if in_sha:
            if not line.startswith(" "):
                break
            parts = line.split()
            if len(parts) == 3 and parts[2] == path:
                return parts[0].lower()
    return None


# ---- Alpine APKINDEX RSA 验签 (纯 Python, 无 cryptography 依赖) ----

def _der_len(buf, i):
    n = buf[i]; i += 1
    if n < 0x80:
        return n, i
    k = n & 0x7F
    return int.from_bytes(buf[i:i + k], "big"), i + k


def _der_tlv(buf, i):
    tag = buf[i]; i += 1
    ln, i = _der_len(buf, i)
    return tag, buf[i:i + ln], i + ln


def rsa_pubkey_from_pem(path):
    text = open(path).read()
    b64 = "".join(l.strip() for l in text.splitlines()
                  if l.strip() and not l.startswith("-----"))
    der = base64.b64decode(b64)
    tag, spki, _ = _der_tlv(der, 0)          # SEQUENCE
    assert tag == 0x30
    tag, _alg, i = _der_tlv(spki, 0)         # AlgorithmIdentifier
    tag, bitstr, _ = _der_tlv(spki, i)       # BIT STRING
    assert tag == 0x03 and bitstr[0] == 0
    tag, rsaseq, _ = _der_tlv(bitstr, 1)     # RSAPublicKey SEQUENCE
    tag, n_bytes, j = _der_tlv(rsaseq, 0)    # modulus INTEGER
    tag, e_bytes, _ = _der_tlv(rsaseq, j)    # exponent INTEGER
    return (int.from_bytes(n_bytes, "big"),
            int.from_bytes(e_bytes, "big"))


SHA1_DIGESTINFO_PREFIX = bytes.fromhex("3021300906052b0e03021a05000414")


def rsa_sha1_verify(pubkey_path, sig, data):
    n, e = rsa_pubkey_from_pem(pubkey_path)
    k = (n.bit_length() + 7) // 8
    if len(sig) != k:
        return False
    m = pow(int.from_bytes(sig, "big"), e, n).to_bytes(k, "big")
    # PKCS#1 v1.5: 00 01 FF..FF 00 DigestInfo
    if not m.startswith(b"\x00\x01") or b"\x00" not in m[2:]:
        return False
    sep = m.index(b"\x00", 2)
    if any(b != 0xFF for b in m[2:sep]):
        return False
    expect = SHA1_DIGESTINFO_PREFIX + hashlib.sha1(data).digest()
    return m[sep + 1:] == expect


def gzip_members(raw):
    """Split multi-stream gzip into [(offset, compressed_len, plain)]."""
    members, pos = [], 0
    while pos < len(raw):
        d = zlib.decompressobj(31)
        out = d.decompress(raw[pos:])
        consumed = len(raw) - pos - len(d.unused_data)
        if consumed <= 0:
            break
        members.append((pos, consumed, out))
        pos += consumed
    return members


def verify_apkindex(apkindex_path, keys_dir):
    """Return (ok, detail). Signature covers 2nd gzip member bytes."""
    raw = open(apkindex_path, "rb").read()
    members = gzip_members(raw)
    if len(members) < 2:
        return False, f"gzip members={len(members)} (expect >=2)"
    tf = tarfile.open(fileobj=io.BytesIO(members[0][2]))
    sign_name = sig = None
    for m in tf.getmembers():
        base = os.path.basename(m.name)
        if base.startswith(".SIGN.RSA."):
            sign_name = base[len(".SIGN.RSA."):]
            sig = tf.extractfile(m).read()
    if not sign_name or sig is None:
        return False, "no .SIGN.RSA.* in first gzip member"
    key_path = os.path.join(keys_dir, sign_name)
    if not os.path.exists(key_path):
        return False, f"signer key {sign_name} not in {keys_dir}"
    off, clen, _plain = members[1]
    signed = raw[off:off + clen]
    ok = rsa_sha1_verify(key_path, sig, signed)
    return ok, (f"signer={sign_name} key_sha256={sha256_file(key_path)[:16]}… "
                f"signed_bytes={clen} sha1={hashlib.sha1(signed).hexdigest()[:16]}…")


# ---- per-distro ----

def verify_debian(paths):
    d = "debian"
    if not paths.get("debian-InRelease") or not paths.get("debian-archive-key-13.asc"):
        check(d, "files-present", False, "InRelease/key missing (offline cache miss?)")
        return
    res = gpg_verify([paths["debian-archive-key-13.asc"]],
                     paths["debian-InRelease"])
    if res is None:
        check(d, "gpg-available", False, "gpg not in PATH")
        return
    primaries = {p for _s, p in res["valid"]}
    check(d, "inrelease-validsig-pinned",
          bool(primaries & PINNED_PRIMARY_FPR[d]) and res["bad"] == 0,
          f"valid_primary={sorted(primaries)} errsig={res['err']} badsig={res['bad']}")
    body = clearsign_body(paths["debian-InRelease"])
    check(d, "inrelease-codename", body and release_field(body, "Codename") == "trixie",
          f"codename={release_field(body, 'Codename') if body else None} "
          f"version={release_field(body, 'Version') if body else None}")
    cached_rel = os.path.join(CACHE, "debian-Release")
    if body and os.path.exists(cached_rel):
        check(d, "body-eq-cached-release",
              hashlib.sha256(body).hexdigest() == sha256_file(cached_rel),
              f"sha256={hashlib.sha256(body).hexdigest()[:16]}…")
    else:
        check(d, "body-eq-cached-release", False,
              "cached debian-Release absent, chain unproven")
    entry = release_sha256_entry(body, "main/binary-arm64/Packages.gz") if body else None
    cached_pkg = os.path.join(CACHE, "debian-Packages.gz")
    if entry and os.path.exists(cached_pkg):
        check(d, "packages-gz-hash-chain", entry == sha256_file(cached_pkg),
              f"entry={entry[:16]}… cached={sha256_file(cached_pkg)[:16]}…")
    else:
        check(d, "packages-gz-hash-chain", False,
              f"entry={entry} cached_packages_exists={os.path.exists(cached_pkg)}")


def verify_ubuntu(paths):
    d = "ubuntu"
    if not paths.get("ubuntu-InRelease") or not paths.get("ubuntu-archive-keyring.gpg"):
        check(d, "files-present", False, "InRelease/keyring missing (offline cache miss?)")
        return
    res = gpg_verify([paths["ubuntu-archive-keyring.gpg"]],
                     paths["ubuntu-InRelease"])
    if res is None:
        check(d, "gpg-available", False, "gpg not in PATH")
        return
    primaries = {p for _s, p in res["valid"]}
    check(d, "inrelease-validsig-pinned",
          bool(primaries & PINNED_PRIMARY_FPR[d]) and res["bad"] == 0,
          f"valid_primary={sorted(primaries)} errsig={res['err']} badsig={res['bad']}")
    body = clearsign_body(paths["ubuntu-InRelease"])
    archs = release_field(body, "Architectures") if body else None
    check(d, "inrelease-codename-arch",
          body and release_field(body, "Codename") == "noble"
          and archs and "arm64" in archs.split(),
          f"codename={release_field(body, 'Codename') if body else None} archs={archs}")
    entry = release_sha256_entry(body, "main/binary-arm64/Packages.gz") if body else None
    # 本仓无缓存 Ubuntu Packages.gz: 只登记签名覆盖的登记哈希, 不冒充已对文件
    check(d, "packages-gz-entry-signed", entry is not None,
          f"entry={entry[:16] + '…' if entry else None} "
          "(no cached Packages.gz to compare; Release layer only)")


def verify_alpine(paths, fetch, offline):
    d = "alpine"
    asc = paths.get("alpine-minirootfs-3.22.2-aarch64.tar.gz.asc")
    key = paths.get("alpine-ncopa.asc")
    tarball = ensure(ALPINE_TARBALL, ALPINE_TARBALL_URL, CACHE, False, offline)
    if not asc or not key or not tarball:
        check(d, "files-present", False,
              f"asc={bool(asc)} key={bool(key)} tarball={bool(tarball)}")
        return
    res = gpg_verify([key], asc, tarball)
    if res is None:
        check(d, "gpg-available", False, "gpg not in PATH")
        return
    primaries = {p for _s, p in res["valid"]}
    check(d, "tarball-asc-validsig-pinned",
          bool(primaries & PINNED_PRIMARY_FPR[d]) and res["bad"] == 0,
          f"valid_primary={sorted(primaries)} badsig={res['bad']} "
          f"tarball_sha256={sha256_file(tarball)[:16]}…")
    sha_file = tarball + ".sha256"
    if os.path.exists(sha_file):
        m = re.search(r"\b([0-9a-fA-F]{64})\b", open(sha_file).read())
        check(d, "tarball-sha256-file",
              bool(m) and m.group(1).lower() == sha256_file(tarball),
              "adjacent .sha256 matches GPG-verified tarball")
    else:
        check(d, "tarball-sha256-file", False, ".sha256 absent")
    apkindex = paths.get("alpine-APKINDEX.tar.gz")
    keys_dir = os.path.join(ROOT, "build/rootfs/alpine/etc/apk/keys")
    if apkindex and os.path.isdir(keys_dir):
        ok, detail = verify_apkindex(apkindex, keys_dir)
        check(d, "apkindex-rsa-sha1", ok, detail)
    else:
        check(d, "apkindex-rsa-sha1", False,
              f"apkindex={bool(apkindex)} keys_dir_exists={os.path.isdir(keys_dir)}")


def selftest(paths):
    """Tamper copies: every verification must turn red."""
    d = "selftest"
    with tempfile.TemporaryDirectory() as td:
        # Debian InRelease body tamper
        src = paths.get("debian-InRelease")
        if src and paths.get("debian-archive-key-13.asc"):
            data = bytearray(open(src, "rb").read())
            i = data.find(b"Codename:")
            data[i + 10] ^= 0x01
            bad = os.path.join(td, "InRelease.bad")
            open(bad, "wb").write(bytes(data))
            res = gpg_verify([paths["debian-archive-key-13.asc"]], bad)
            check(d, "debian-tamper-rejected",
                  res is not None and not res["valid"],
                  f"valid={res['valid'] if res else None} bad={res['bad'] if res else '?'}")
        else:
            check(d, "debian-tamper-rejected", False, "cache missing")
        # Alpine tarball tamper (small copy: verify against truncated data)
        asc = paths.get("alpine-minirootfs-3.22.2-aarch64.tar.gz.asc")
        key = paths.get("alpine-ncopa.asc")
        tarball = os.path.join(CACHE, ALPINE_TARBALL)
        if asc and key and os.path.exists(tarball):
            data = bytearray(open(tarball, "rb").read())
            data[len(data) // 2] ^= 0xFF
            bad = os.path.join(td, "tarball.bad")
            open(bad, "wb").write(bytes(data))
            res = gpg_verify([key], asc, bad)
            check(d, "alpine-tamper-rejected",
                  res is not None and not res["valid"] and res["bad"] >= 1,
                  f"valid={res['valid'] if res else None} bad={res['bad'] if res else '?'}")
        else:
            check(d, "alpine-tamper-rejected", False, "cache missing")
        # APKINDEX tamper: flip byte in signed gzip member
        apkindex = paths.get("alpine-APKINDEX.tar.gz")
        keys_dir = os.path.join(ROOT, "build/rootfs/alpine/etc/apk/keys")
        if apkindex and os.path.isdir(keys_dir):
            raw = bytearray(open(apkindex, "rb").read())
            raw[-100] ^= 0xFF
            bad = os.path.join(td, "APKINDEX.bad.tar.gz")
            open(bad, "wb").write(bytes(raw))
            try:
                ok, _detail = verify_apkindex(bad, keys_dir)
            except Exception:
                ok = False
            check(d, "apkindex-tamper-rejected", not ok, "flipped signed member byte")
        else:
            check(d, "apkindex-tamper-rejected", False, "cache missing")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--fetch", action="store_true", help="force re-download")
    ap.add_argument("--offline", action="store_true",
                    help="never network; cache miss = FAIL")
    ap.add_argument("--selftest", action="store_true",
                    help="also run tamper-must-fail checks")
    ap.add_argument("--json", action="store_true", help="print JSON summary")
    args = ap.parse_args()

    paths = {name: ensure(name, url, GPG_CACHE, args.fetch, args.offline)
             for name, url in DOWNLOADS.items()}
    verify_debian(paths)
    verify_ubuntu(paths)
    verify_alpine(paths, args.fetch, args.offline)
    if args.selftest:
        selftest(paths)
    print(f"rootfs_gpg_verify: PASS={PASS} FAIL={FAIL} SKIP=0 "
          f"cache={GPG_CACHE}")
    if args.json:
        print("GPG_JSON=" + json.dumps(
            {"pass": PASS, "fail": FAIL, "results": RESULTS}, sort_keys=True))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
