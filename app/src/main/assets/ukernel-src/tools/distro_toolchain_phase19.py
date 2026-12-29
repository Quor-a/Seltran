#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""distro_toolchain_phase19.py — 第十九阶段线D: Ubuntu noble arm64
工具链最小闭包组装。

从官方源 ports.ubuntu.com (noble + noble-updates, main+universe,
arm64) 下载 gcc-13/libc6-dev/make/python3(+pip/venv) 的 Depends
闭包 .deb, 校验链: InRelease 经树内 ubuntu-archive-keyring gpgv
验签 (宿主有 gpgv 时; 无则明说跳过) -> Release SHA256 ->
Packages.gz -> 每包 SHA256, 任一不符 fail-closed。

组装到独立树 build/rootfs/ubuntu-toolchain (build/rootfs/ubuntu
的副本 + 闭包解包), 不污染原 Ubuntu 树。解包用 dpkg-deb -x,
不跑 maintainer scripts: alternatives 链接 (gcc/cc/cpp) 由本
脚本补, ld.so.cache 尝试宿主 ldconfig -r 重建 (失败明说, glibc
默认搜索路径兜底), dpkg status 追加闭包 stanza 并在 manifest
注明 scripts 未跑。树内 libc6 2.39-0ubuntu8.5 与 libc6-dev
8.14 版本错位, 故工具链树内同步升级 libc6/libc-bin 到闭包
版本 (只动工具链树)。

用法: python3 tools/distro_toolchain_phase19.py [--force]
产物: build/rootfs/ubuntu-toolchain + .uk-toolchain-manifest.json
缓存: build/rootfs-cache/toolchain-phase19/*.deb (哈希复核后复用)
"""
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE_TREE = os.path.join(ROOT, "build", "rootfs", "ubuntu")
TREE = os.path.join(ROOT, "build", "rootfs", "ubuntu-toolchain")
CACHE = os.path.join(ROOT, "build", "rootfs-cache", "toolchain-phase19")
HOST = "https://ports.ubuntu.com/ubuntu-ports"
SUITES = ("noble", "noble-updates")
COMPONENTS = ("main", "universe")
ROOTS = ["gcc-13", "libc6-dev", "make", "python3", "python3-pip",
         "python3-venv"]
# 与 libc6-dev 同版本对齐 (见模块 docstring)
FORCE = ["libc6", "libc-bin"]


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def fetch(url):
    """带断点续传的下载 (universe 索引 19MB, 链路易断)。"""
    data = b""
    for _ in range(8):
        headers = {"User-Agent": "ukernel-tc19"}
        if data:
            headers["Range"] = "bytes=%d-" % len(data)
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                if data and r.status != 206:
                    data = b""
                total = r.headers.get("Content-Range", "").rsplit("/", 1)[-1]
                total = int(total) if total.isdigit() else None
                if total is None and r.headers.get("Content-Length"):
                    total = len(data) + int(r.headers["Content-Length"])
                while True:
                    chunk = r.read(1 << 20)
                    if not chunk:
                        break
                    data += chunk
            if total is None or len(data) >= total:
                return data
            continue  # 短读: Range 续传
        except Exception:
            if not data:
                continue
            # 已有部分数据: 下一轮 Range 续传; 完整性由哈希链兜底
            continue
    raise SystemExit("下载失败 (重试耗尽): %s" % url)


def parse_stanzas(text):
    out = []
    for stanza in text.split("\n\n"):
        d, key = {}, None
        for line in stanza.splitlines():
            if line.startswith(" ") and key:
                d[key] += "\n" + line
            elif ": " in line:
                key, v = line.split(": ", 1)
                d[key] = v
        if "Package" in d:
            out.append(d)
    return out


def load_index():
    """返回 (pkgs, notes)。pkgs 后 suite 覆盖前 suite。"""
    pkgs, notes = {}, []
    keyring = os.path.join(
        BASE_TREE, "usr", "share", "keyrings", "ubuntu-archive-keyring.gpg")
    for suite in SUITES:
        inrel = fetch("%s/dists/%s/InRelease" % (HOST, suite))
        if shutil.which("gpgv") and os.path.exists(keyring):
            p = subprocess.run(["gpgv", "--keyring", keyring, "-"],
                               input=inrel, capture_output=True)
            if p.returncode != 0:
                raise SystemExit("InRelease gpgv 验签失败 %s: %s"
                                 % (suite, p.stderr.decode()[:300]))
            notes.append("%s InRelease gpgv OK" % suite)
        else:
            notes.append("%s InRelease 未验签 (无 gpgv/keyring)" % suite)
        release = inrel.decode(errors="replace")
        for comp in COMPONENTS:
            rel = "%s/binary-arm64/Packages.gz" % comp
            m = re.search(r"^ ([0-9a-f]{64}) +\d+ %s$" % re.escape(rel),
                          release, re.M)
            if not m:
                raise SystemExit("Release 无 %s %s 条目" % (suite, rel))
            data = fetch("%s/dists/%s/%s" % (HOST, suite, rel))
            if sha256(data) != m.group(1):
                raise SystemExit("Packages.gz 哈希链不符 %s %s (fail-closed)"
                                 % (suite, rel))
            for d in parse_stanzas(gzip.decompress(data).decode(
                    errors="replace")):
                pkgs[d["Package"]] = d
            notes.append("%s/%s Packages.gz sha256 OK" % (suite, comp))
    return pkgs, notes


def installed_set():
    path = os.path.join(BASE_TREE, "var", "lib", "dpkg", "status")
    return {d["Package"] for d in parse_stanzas(open(path).read())}


def closure(pkgs, installed):
    provides = {}
    for name, d in pkgs.items():
        for p in d.get("Provides", "").split(","):
            p = p.strip().split(" ")[0]
            if p:
                provides.setdefault(p, []).append(name)
    seen, stack, missing = set(), list(ROOTS + FORCE), []
    while stack:
        name = stack.pop()
        if name in seen:
            continue
        if name in installed and name not in FORCE:
            continue
        if name not in pkgs:
            cand = [c for c in provides.get(name, [])
                    if c not in installed] or provides.get(name, [])
            if cand:
                stack.append(cand[0])
            else:
                missing.append(name)
            continue
        seen.add(name)
        for field in ("Pre-Depends", "Depends"):
            for dep in pkgs[name].get(field, "").split(","):
                dep = dep.strip()
                if not dep:
                    continue
                alts = [a.strip().split(" ")[0].split(":")[0]
                        for a in dep.split("|")]
                pick = next((a for a in alts if a in installed
                             or a in pkgs or a in provides), None)
                if pick:
                    stack.append(pick)
                else:
                    missing.append(dep)
    if missing:
        raise SystemExit("闭包缺包: %s" % missing)
    return seen


def download(pkgs, names):
    os.makedirs(CACHE, exist_ok=True)
    files = {}
    for name in sorted(names):
        d = pkgs[name]
        fn = os.path.basename(d["Filename"])
        path = os.path.join(CACHE, fn)
        if os.path.exists(path) and sha256(open(path, "rb").read()) \
                == d["SHA256"]:
            files[name] = path
            continue
        data = fetch("%s/%s" % (HOST, d["Filename"]))
        if sha256(data) != d["SHA256"] or len(data) != int(d["Size"]):
            raise SystemExit("%s .deb SHA256/Size 不符 (fail-closed)" % name)
        with open(path, "wb") as f:
            f.write(data)
        files[name] = path
        print("downloaded", fn, len(data))
    return files


def build_tree(pkgs, names, files, notes):
    if os.path.exists(TREE):
        shutil.rmtree(TREE)
    shutil.copytree(BASE_TREE, TREE, symlinks=True)
    for name in sorted(names):
        subprocess.run(["dpkg-deb", "-x", files[name], TREE], check=True)
    # maintainer scripts 未跑: alternatives 链接手工补 (注明)
    links = {"gcc": "gcc-13", "cc": "gcc-13", "cpp": "cpp-13",
             "aarch64-linux-gnu-gcc": "aarch64-linux-gnu-gcc-13"}
    for link, target in links.items():
        lp = os.path.join(TREE, "usr", "bin", link)
        tp = os.path.join(TREE, "usr", "bin", target)
        if os.path.exists(tp) and not os.path.lexists(lp):
            os.symlink(target, lp)
    # dpkg status 追加闭包 stanza (scripts 未跑, manifest 注明)
    status_path = os.path.join(TREE, "var", "lib", "dpkg", "status")
    have = {d["Package"] for d in parse_stanzas(open(status_path).read())}
    with open(status_path, "a") as f:
        for name in sorted(names):
            if name in have:
                continue
            d = pkgs[name]
            f.write("\nPackage: %s\nStatus: install ok installed\n"
                    "Priority: %s\nSection: %s\nInstalled-Size: %s\n"
                    "Maintainer: %s\nArchitecture: %s\nVersion: %s\n"
                    % (name, d.get("Priority", "optional"),
                       d.get("Section", "misc"),
                       d.get("Installed-Size", "0"),
                       d.get("Maintainer", ""), d.get("Architecture", ""),
                       d["Version"]))
            if d.get("Depends"):
                f.write("Depends: %s\n" % d["Depends"].replace("\n", " "))
            f.write("Description: %s\n" % d.get(
                "Description", "").split("\n")[0])
    # ld.so.cache: 宿主 ldconfig -r 尝试 (跨架构可能跳过, 如实记录)
    ld_note = "ldconfig 未跑"
    if shutil.which("ldconfig"):
        p = subprocess.run(["ldconfig", "-r", TREE],
                           capture_output=True, text=True)
        ld_note = "ldconfig -r rc=%d %s" % (p.returncode,
                                            p.stderr.strip()[:200])
    # .pyc 预编译: dpkg-deb -x 不跑 maintainer compileall, guest
    # 无 pyc 时 pip import 超解释器默认 100M 步上限且极慢。宿主
    # python3 与 guest 同为 3.12 时预编译 (magic 不符 guest 自行
    # 忽略重编, 不冒充); 结果记 manifest。
    pyc_note = "compileall 未跑"
    if sys.version_info[:2] == (3, 12):
        p = subprocess.run(
            [sys.executable, "-m", "compileall", "-q", "-j", "2",
             os.path.join(TREE, "usr/lib/python3.12"),
             os.path.join(TREE, "usr/lib/python3/dist-packages")],
            capture_output=True, text=True)
        pyc_note = "host compileall rc=%d" % p.returncode
    manifest = {
        "phase": 19, "line": "D toolchain",
        "pyc": pyc_note,
        "base_tree": "build/rootfs/ubuntu (副本, 原树未动)",
        "source": HOST, "suites": list(SUITES),
        "components": list(COMPONENTS), "roots": ROOTS, "force": FORCE,
        "verification": notes + ["per-package SHA256 OK"],
        "maintainer_scripts": "未跑 (dpkg-deb -x); alternatives 链接手工补",
        "ldconfig": ld_note,
        "packages": {n: {"version": pkgs[n]["Version"],
                         "size": int(pkgs[n]["Size"]),
                         "sha256": pkgs[n]["SHA256"],
                         "filename": pkgs[n]["Filename"]}
                     for n in sorted(names)},
    }
    with open(os.path.join(TREE, ".uk-toolchain-manifest.json"), "w") as f:
        json.dump(manifest, f, indent=1, ensure_ascii=False)
    return manifest


def main():
    if not os.path.isdir(BASE_TREE):
        print("SKIP base tree absent:", BASE_TREE)
        return 0
    pkgs, notes = load_index()
    for n in notes:
        print(n)
    names = closure(pkgs, installed_set())
    total = sum(int(pkgs[n]["Size"]) for n in names)
    print("closure %d pkgs, deb total %.1f MB" % (len(names), total / 1e6))
    for n in sorted(names):
        print(" ", n, pkgs[n]["Version"])
    files = download(pkgs, names)
    manifest = build_tree(pkgs, names, files, notes)
    print("tree:", TREE)
    print("ldconfig:", manifest["ldconfig"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
