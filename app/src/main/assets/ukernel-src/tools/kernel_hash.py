#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: GPL-3.0-or-later
"""kernel_hash.py -- Linux 内核哈希值登记/校验 (phase19)。

与 src/uk_khash.inc 同一清单格式 ukernel-kernel-hash/1 与链哈希口径
(逐文件全长 sha256; 条目按 path 排序, kind\\0path\\0size\\0sha256\\n
串联再 SHA-256), 与 release_manifest tree_hash / 发行版闭包哈希链
(Release->Packages->.deb 逐项 SHA256) 同源。C/Python 双实现对拍
见 tests/kernel_hash_phase19_check.py。

用法:
  kernel_hash.py register ROOT [MANIFEST|-]   扫描 /boot + /lib/modules
  kernel_hash.py verify ROOT MANIFEST         校验 (篡改 exit 3)
  kernel_hash.py one FILE                     单文件 sha256/sha512
  kernel_hash.py evidence ROOT MANIFEST       证据包 JSON (chain 复算)

诚实边界: 哈希登记只证明与登记时字节一致, 不是签名、不证明来源
(signature=absent, claim=hash-registered-not-signed)。
退出码: 0 OK / 2 格式用法 / 3 篡改不一致 / 4 缺失或无产物。
"""
import hashlib
import json
import os
import sys

KINDS = {"kernel", "module", "initramfs", "dtb", "config", "system-map",
         "policy", "package", "distro-index", "file"}


def kind_of(guest_path):
    base = guest_path.rsplit("/", 1)[-1]
    if ".ko" in base:  # modules.dep 等非模块不冒充
        return "module"
    if base.startswith(("vmlinuz", "kernel")) or base in (
            "Image", "zImage", "bzImage") or base.startswith("Image."):
        return "kernel"
    if base.startswith(("initramfs", "initrd")):
        return "initramfs"
    if ".dtb" in base or ".dtbo" in base:
        return "dtb"
    if base.startswith("config-") or base == ".config":
        return "config"
    if base.startswith("System.map"):
        return "system-map"
    if ".ukp" in base or ".cil" in base:
        return "policy"
    if any(x in base for x in (".deb", ".apk", ".rpm")):
        return "package"
    return "file"


def path_ok(p):
    return (2 <= len(p) <= 512 and p.startswith("/") and
            not any(c in p for c in "\t\n\r") and
            "/../" not in p and not p.endswith("/..") and "//" not in p)


def hash_file(path):
    """返回 (sha256, sha512, size) 或抛 FileNotFoundError/ValueError。"""
    if os.path.islink(path) or not os.path.isfile(path):
        if not os.path.lexists(path):
            raise FileNotFoundError(path)
        raise ValueError("not-regular")
    a, b, total = hashlib.sha256(), hashlib.sha512(), 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            a.update(chunk)
            b.update(chunk)
            total += len(chunk)
    return a.hexdigest(), b.hexdigest(), total


def chain(entries):
    h = hashlib.sha256()
    for e in sorted(entries, key=lambda x: x["path"]):
        h.update(e["kind"].encode() + b"\0")
        h.update(e["path"].encode() + b"\0")
        h.update(str(e["size"]).encode() + b"\0")
        h.update((e["sha256"] + "\n").encode())
    return h.hexdigest()


def scan(root):
    entries = []
    for guest_dir in ("/boot", "/lib/modules", "/usr/lib/modules"):
        host_dir = root + guest_dir
        if not os.path.isdir(host_dir):
            continue
        for dirpath, dirnames, filenames in os.walk(host_dir):
            dirnames[:] = [d for d in dirnames
                           if not os.path.islink(os.path.join(dirpath, d))]
            depth = os.path.relpath(dirpath, host_dir).count(os.sep)
            if depth >= 6:
                dirnames[:] = []
            for name in filenames:
                host = os.path.join(dirpath, name)
                guest = guest_dir + host[len(host_dir):]
                if os.path.islink(host) or not os.path.isfile(host):
                    continue
                kind = kind_of(guest)
                if not guest_dir.startswith("/boot") and kind == "file":
                    continue
                if not path_ok(guest):
                    continue
                sha256, _, size = hash_file(host)
                entries.append({"kind": kind, "size": size,
                                "sha256": sha256, "path": guest})
    entries.sort(key=lambda x: x["path"])
    return entries


def render(entries):
    lines = ["# ukernel-kernel-hash/1",
             "# entries=%d" % len(entries),
             "# chain_sha256=%s" % chain(entries),
             "# signature=absent claim=hash-registered-not-signed"]
    for e in sorted(entries, key=lambda x: x["path"]):
        lines.append("%s\t%d\t%s\t%s" % (e["kind"], e["size"],
                                         e["sha256"], e["path"]))
    return "\n".join(lines) + "\n"


def parse(text):
    entries, declared, want_chain = [], None, None
    for line in text.splitlines():
        if not line:
            continue
        if line.startswith("#"):
            if line.startswith("# entries="):
                declared = int(line[10:])
            elif line.startswith("# chain_sha256="):
                want_chain = line[15:]
            elif line in ("# ukernel-kernel-hash/1",) or \
                    line.startswith("# signature="):
                pass
            else:
                raise ValueError("bad-header")
            continue
        parts = line.split("\t")
        if len(parts) != 4:
            raise ValueError("bad-entry")
        kind, size, sha256, path = parts
        if kind not in KINDS or not path_ok(path) or len(sha256) != 64 or \
                any(c not in "0123456789abcdef" for c in sha256):
            raise ValueError("bad-entry")
        if any(e["path"] == path for e in entries):
            raise ValueError("duplicate-path")
        entries.append({"kind": kind, "size": int(size),
                        "sha256": sha256, "path": path})
    if not entries or declared != len(entries) or \
            not want_chain or len(want_chain) != 64:
        raise ValueError("manifest-incomplete")
    return entries, want_chain


def cmd_register(root, manifest="-"):
    if not os.path.isdir(root):
        print("kernel_hash=FAIL reason=root-not-dir root=%s" % root)
        return 2
    entries = scan(root)
    if not entries:
        print("kernel_hash=FAIL reason=no-kernel-artifacts root=%s "
              "signature=absent" % root)
        return 4
    text = render(entries)
    if manifest == "-":
        sys.stdout.write(text)
    else:
        with open(manifest, "w", encoding="utf-8") as fh:
            fh.write(text)
    print("kernel_hash=OK mode=register entries=%d chain_sha256=%s "
          "signature=absent" % (len(entries), chain(entries)),
          file=sys.stderr)
    return 0


def cmd_verify(root, manifest):
    try:
        with open(manifest, encoding="utf-8") as fh:
            entries, want_chain = parse(fh.read())
    except FileNotFoundError:
        print("kernel_hash=FAIL reason=manifest-missing path=%s" % manifest)
        return 4
    except ValueError as exc:
        print("kernel_hash=FAIL reason=%s" % exc)
        return 2
    actual_chain = chain(entries)
    if actual_chain != want_chain:
        print("kernel_hash=FAIL reason=chain-mismatch expected=%s "
              "actual=%s" % (want_chain, actual_chain))
        return 3
    for e in entries:
        try:
            sha256, _, size = hash_file(root + e["path"])
        except FileNotFoundError:
            print("kernel_hash=FAIL reason=missing path=%s" % e["path"])
            return 4
        except ValueError:
            print("kernel_hash=FAIL reason=not-regular path=%s" % e["path"])
            return 3
        if size != e["size"] or sha256 != e["sha256"]:
            print("kernel_hash=FAIL reason=hash-mismatch path=%s "
                  "expected=%s actual=%s expected_size=%d actual_size=%d"
                  % (e["path"], e["sha256"], sha256, e["size"], size))
            return 3
    print("kernel_hash=OK mode=verify entries=%d chain_sha256=%s "
          "signature=absent" % (len(entries), actual_chain))
    return 0


def cmd_one(path):
    try:
        sha256, sha512, size = hash_file(path)
    except FileNotFoundError:
        print("kernel_hash=FAIL reason=missing path=%s" % path)
        return 4
    except ValueError:
        print("kernel_hash=FAIL reason=not-regular path=%s" % path)
        return 3
    print("kernel_hash=OK kind=%s size=%d sha256=%s sha512=%s path=%s "
          "signature=absent" % (kind_of(path), size, sha256, sha512, path))
    return 0


def cmd_evidence(root, manifest):
    """证据包同源 JSON: 清单链复算 + 逐项校验结论, 不冒充签名。"""
    rc = cmd_verify(root, manifest)
    if rc != 0:
        return rc
    with open(manifest, encoding="utf-8") as fh:
        entries, want_chain = parse(fh.read())
    print(json.dumps({
        "schema": "ukernel-kernel-hash-evidence/1",
        "claim": "hash-registered-not-signed",
        "signature": "absent",
        "entries": len(entries),
        "chain_sha256": want_chain,
        "kinds": sorted({e["kind"] for e in entries}),
    }, sort_keys=True))
    return 0


def main(argv):
    if len(argv) >= 3 and argv[1] == "register":
        return cmd_register(argv[2], argv[3] if len(argv) > 3 else "-")
    if len(argv) == 4 and argv[1] == "verify":
        return cmd_verify(argv[2], argv[3])
    if len(argv) == 3 and argv[1] == "one":
        return cmd_one(argv[2])
    if len(argv) == 4 and argv[1] == "evidence":
        return cmd_evidence(argv[2], argv[3])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
