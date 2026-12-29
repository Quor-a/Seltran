#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""distro_closure_phase19.py — 第十九阶段线B: 三树文件闭包补齐。

rootfs 只作文件来源: 从官方源下载真实 arm64 包, 校验哈希后解包进
build/rootfs/{debian,ubuntu,alpine}, 并维护包数据库一致性
(dpkg status/info、apk installed/world)。不借 proot, 不在宿主执行
guest 代码; 能否在 ukernel 终端真跑由
tests/distro_closure_phase19_check.py 验收。

来源与校验 (全部官方 host, HTTPS):
  * Debian 13 trixie arm64: deb.debian.org 的 trixie + trixie-updates
    与 deb.debian.org/debian-security 的 trixie-security, main 组件
    Packages.gz; Release 内 SHA256 -> Packages.gz -> 逐包 SHA256/Size
    哈希链校验 (非 GPG 验签, 如实标注)。
  * Ubuntu 24.04 noble arm64: ports.ubuntu.com 的 noble +
    noble-updates + noble-security, main 组件, 同上哈希链。
  * Alpine v3.24 aarch64: dl-cdn.alpinelinux.org main+community
    APKINDEX.tar.gz; 逐包校验 APKINDEX C: 值 (Q1+base64(sha1(控制流))),
    另登记整包 SHA256。索引 RSA 签名未在此脚本验 (guest 内 apk add
    另验 /etc/apk/keys), 如实标注。
    注意版本差: 现钉 alpine 树为 3.22.2 (apk-tools 2.14.9/musl
    1.2.5), 本线按任务从 v3.24 取 bash/curl/wget/iputils 闭包补入;
    已装同名包 (musl/libssl3 等) 不覆盖, 依赖以 so: 提供者满足。
    repositories 仍指 v3.22, 不擅自改源。

闭包口径:
  * deb: Pre-Depends+Depends 传递闭包, 虚拟包经 Provides 解析,
    备选依赖优先已装/已选者; 已装包也遍历其依赖 (组装树可能缺
    libc6->libgcc-s1 这类基础依赖), 已装且版本满足约束者不重装,
    不满足才升级并在 manifest 标注。Recommends 不纳入 (ca-certificates
    作为根显式加入, 供 curl/wget https 验 CA)。
  * apk: D: 传递闭包, so:/cmd:/路径提供者经 p: 解析; 已装包视为
    满足且不遍历其 (v3.24 索引) 依赖, 避免把 3.22 基础件误升。
  * maintainer 脚本不执行 (宿主解包不是 guest 装包): 脚本文件按
    dpkg 惯例存入 var/lib/dpkg/info/<pkg>.*, apk 脚本登记 manifest。
    脚本本应做的事里与命令面直接相关的两件由本脚本等价补齐并标注:
    ca-certificates 的 CA bundle 拼接、gawk 的 awk alternatives 链接。

幂等: 重跑时已装且满足者跳过下载/解包; 索引与包缓存于
build/rootfs-cache/phase19-closure/ (不入包), --refresh 重取索引。
conffile 已存在不覆盖; 设备节点/FIFO 不创建 (guest /dev 模拟层呈现)
并登记; 覆盖既有文件逐项登记 manifest。
"""
import argparse
import base64
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE = os.path.join(ROOT, "build", "rootfs-cache", "phase19-closure")
ROOTFS = os.path.join(ROOT, "build", "rootfs")

DEB_SUITES = {
    "debian": [
        ("trixie", "https://deb.debian.org/debian"),
        ("trixie-updates", "https://deb.debian.org/debian"),
        ("trixie-security", "https://deb.debian.org/debian-security"),
    ],
    "ubuntu": [
        ("noble", "https://ports.ubuntu.com/ubuntu-ports"),
        ("noble-updates", "https://ports.ubuntu.com/ubuntu-ports"),
        ("noble-security", "https://ports.ubuntu.com/ubuntu-ports"),
    ],
}
# 根集合: 任务线B命令面 + ca-certificates (https CA, curl/wget 的
# Recommends, 显式纳入才有真联网验收)。
DEB_ROOTS = {
    # libc-bin: C.utf8 locale + ldconfig。缺它时 LANG=C.UTF-8 下
    # apt 3.0 的 locale 初始化失败静默 exit 127 (宿主实测)。
    "debian": ["bash", "grep", "sed", "gawk", "findutils", "tar", "apt",
               "curl", "wget", "iputils-ping", "ca-certificates",
               "libc-bin"],
    "ubuntu": ["curl", "wget", "iputils-ping", "ca-certificates"],
}
APK_BRANCH = "v3.24"
APK_REPOS = ["main", "community"]
APK_ROOT_CANDIDATES = [["bash"], ["curl"], ["wget"],
                       ["iputils-ping", "iputils"]]
# 虚拟包提供者偏好 (其余按已装 > 已选 > 字典序)。
PROVIDER_PREF = {"awk": ["gawk", "mawk"], "debconf-2.0": ["debconf"]}


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def download(url, dest, refresh=False):
    if os.path.exists(dest) and os.path.getsize(dest) > 0 and not refresh:
        return dest
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    req = urllib.request.Request(
        url, headers={"User-Agent": "ukernel-distro-closure-phase19"})
    with urllib.request.urlopen(req, timeout=180) as r, \
            open(dest + ".part", "wb") as f:
        shutil.copyfileobj(r, f, 1 << 20)
    os.replace(dest + ".part", dest)
    return dest


# ---------------------------------------------------------------- 版本比较
def _deb_ver_part(s):
    """Debian 版本比较的单段 (upstream/revision) 比较。"""
    def order(c):
        if c.isdigit():
            return 0
        if c.isalpha():
            return ord(c)
        if c == "~":
            return -1
        return ord(c) + 256
    i = j = 0
    while i < len(s[0]) or j < len(s[1]):
        first_diff = 0
        while (i < len(s[0]) and not s[0][i].isdigit()) or \
                (j < len(s[1]) and not s[1][j].isdigit()):
            a = order(s[0][i]) if i < len(s[0]) else 0
            b = order(s[1][j]) if j < len(s[1]) else 0
            if a != b:
                return -1 if a < b else 1
            i += 1
            j += 1
        while i < len(s[0]) and s[0][i] == "0":
            i += 1
        while j < len(s[1]) and s[1][j] == "0":
            j += 1
        while i < len(s[0]) and s[0][i].isdigit() and \
                j < len(s[1]) and s[1][j].isdigit():
            if not first_diff:
                first_diff = (ord(s[0][i]) > ord(s[1][j])) - \
                             (ord(s[0][i]) < ord(s[1][j]))
            i += 1
            j += 1
        if i < len(s[0]) and s[0][i].isdigit():
            return 1
        if j < len(s[1]) and s[1][j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def deb_version_cmp(a, b):
    def split(v):
        epoch, rest = 0, v
        if ":" in v:
            e, rest = v.split(":", 1)
            epoch = int(e) if e.isdigit() else 0
        if "-" in rest:
            up, rev = rest.rsplit("-", 1)
        else:
            up, rev = rest, "0"
        return epoch, up, rev
    ea, ua, ra = split(a)
    eb, ub, rb = split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    c = _deb_ver_part((ua, ub))
    return c if c else _deb_ver_part((ra, rb))


def deb_satisfies(version, op, want):
    if not op:
        return True
    c = deb_version_cmp(version, want)
    return {"<<": c < 0, "<=": c <= 0, "=": c == 0, ">=": c >= 0,
            ">>": c > 0, "<": c <= 0, ">": c >= 0}[op]


_APK_SUFFIX = {"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "": 0,
               "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}


def _apk_ver_tokens(v):
    rev = 0
    m = re.search(r"-r(\d+)$", v)
    if m:
        rev, v = int(m.group(1)), v[:m.start()]
    toks = []
    for part in re.split(r"[._]", v):
        m = re.match(r"^(\d*)([a-zA-Z]*)(\d*)$", part)
        if m:
            toks.append((int(m.group(1) or 0),
                         _APK_SUFFIX.get(m.group(2), 0),
                         int(m.group(3) or 0)))
        else:
            toks.append((0, 0, 0))
    return toks, rev


def apk_version_cmp(a, b):
    ta, ra = _apk_ver_tokens(a)
    tb, rb = _apk_ver_tokens(b)
    for x, y in zip(ta, tb):
        if x != y:
            return -1 if x < y else 1
    if len(ta) != len(tb):
        # 缺段按 0 段处理: 多出的非零段更大, 后缀段按后缀序。
        longer = ta if len(ta) > len(tb) else tb
        rest = longer[min(len(ta), len(tb)):]
        if any(t != (0, 0, 0) for t in rest):
            sign = 1 if len(ta) > len(tb) else -1
            first = next(t for t in rest if t != (0, 0, 0))
            return sign if first > (0, 0, 0) else -sign
    return (ra > rb) - (ra < rb)


def apk_satisfies(version, op, want):
    if not op:
        return True
    c = apk_version_cmp(version, want)
    return {"<": c < 0, "<=": c <= 0, "=": c == 0, ">=": c >= 0,
            ">": c > 0, "~=": c == 0}.get(op, True)


# ---------------------------------------------------------------- deb 索引
def parse_deb_stanzas(text):
    stanzas, cur, key = [], {}, None
    for line in text.splitlines() + [""]:
        if not line.strip():
            if cur:
                stanzas.append(cur)
            cur, key = {}, None
        elif line[0] in " \t" and key:
            cur[key] += "\n" + line
        elif ": " in line or line.endswith(":"):
            key, _, val = line.partition(":")
            cur[key] = val.strip()
    return stanzas


def deb_index(distro, refresh=False):
    """多 suite 索引合并, 同名取最高版本; Release 哈希链校验。"""
    pkgs, meta = {}, {"suites": []}
    cdir = os.path.join(CACHE, distro)
    for entry in DEB_SUITES[distro]:
        # entry: (suite, base) 或 (suite, base, component);
        # phase20: Ubuntu vulkan-tools/mesa-utils 在 universe。
        suite, base = entry[0], entry[1]
        comp = entry[2] if len(entry) > 2 else "main"
        rel_url = "%s/dists/%s/Release" % (base, suite)
        pkg_rel = "%s/binary-arm64/Packages.gz" % comp
        pkg_url = "%s/dists/%s/%s" % (base, suite, pkg_rel)
        rel = download(rel_url, os.path.join(cdir, "Release-%s" % suite),
                       refresh)
        try:
            pkgz = download(pkg_url,
                            os.path.join(cdir, "Packages-%s-%s.gz"
                                         % (suite, comp)),
                            refresh)
        except Exception:
            # debian-security 只发布 Packages.xz (无 .gz)。
            pkg_rel = "%s/binary-arm64/Packages.xz" % comp
            pkg_url = "%s/dists/%s/%s" % (base, suite, pkg_rel)
            pkgz = download(pkg_url,
                            os.path.join(cdir, "Packages-%s-%s.xz"
                                         % (suite, comp)),
                            refresh)
        want, in_sha = None, False
        for line in open(rel, encoding="utf-8", errors="replace"):
            if line.startswith("SHA256:"):
                in_sha = True
                continue
            if in_sha:
                if line and not line[0].isspace():
                    break
                parts = line.split()
                if len(parts) == 3 and parts[2] == pkg_rel:
                    want = parts[0]
        data = open(pkgz, "rb").read()
        if not want or sha256_hex(data) != want:
            raise ValueError("%s %s Packages.gz 哈希链校验失败 "
                             "(fail-closed)" % (distro, suite))
        n = 0
        if pkg_rel.endswith(".xz"):
            import lzma
            text = lzma.decompress(data).decode("utf-8", "replace")
        else:
            text = gzip.decompress(data).decode("utf-8", "replace")
        for e in parse_deb_stanzas(text):
            name = e.get("Package")
            if not name or e.get("Architecture") not in ("arm64", "all"):
                continue
            e["_suite"], e["_base"] = "%s/%s" % (suite, comp), base
            old = pkgs.get(name)
            if old is None or deb_version_cmp(
                    e.get("Version", "0"), old.get("Version", "0")) > 0:
                pkgs[name] = e
            n += 1
        meta["suites"].append({"suite": suite, "packages": n,
                               "packages_gz_sha256": want})
    meta["packages"] = len(pkgs)
    meta["verification"] = ("Release SHA256 -> Packages.gz -> 逐包 "
                            "SHA256/Size (HTTPS 哈希链, 非 GPG 验签)")
    return pkgs, meta


def parse_deb_depends(entry):
    """返回 [[(name, op, ver), ...备选], ...] (Pre-Depends+Depends)。"""
    out = []
    for field in ("Pre-Depends", "Depends"):
        for part in entry.get(field, "").split(","):
            part = part.strip()
            if not part:
                continue
            alts = []
            for alt in part.split("|"):
                alt = alt.strip()
                m = re.match(r"^([A-Za-z0-9][A-Za-z0-9+.\-]*)(?::[a-z0-9\-]+)?"
                             r"(?:\s*\(\s*(<<|<=|=|>=|>>|<|>)\s*([^)]+)\))?",
                             alt)
                if m:
                    alts.append((m.group(1), m.group(2),
                                 (m.group(3) or "").strip()))
            if alts:
                out.append(alts)
    return out


def deb_providers(pkgs):
    prov = {}
    for name, e in pkgs.items():
        for p in e.get("Provides", "").split(","):
            p = p.strip()
            if not p:
                continue
            m = re.match(r"^([A-Za-z0-9][A-Za-z0-9+.\-]*)(?::[a-z0-9\-]+)?"
                         r"(?:\s*\(\s*=\s*([^)]+)\))?", p)
            if m:
                prov.setdefault(m.group(1), []).append(
                    (name, (m.group(2) or "").strip()))
    return prov


def read_dpkg_status(rootfs):
    path = os.path.join(rootfs, "var/lib/dpkg/status")
    installed = {}
    if os.path.exists(path):
        for e in parse_deb_stanzas(
                open(path, encoding="utf-8", errors="replace").read()):
            if e.get("Package") and \
                    "install ok installed" in e.get("Status", ""):
                installed[e["Package"]] = e
    return installed


def deb_closure(pkgs, roots, installed):
    """返回 (to_install{名:条目}, satisfied{名:已装版本}, missing[])。

    已装包遍历其索引依赖 (组装树基础件可能缺依赖); 约束不满足的
    已装包列入 to_install 升级。虚拟包: 已装提供者优先满足。
    """
    prov = deb_providers(pkgs)
    installed_provides = {}
    for name, e in installed.items():
        for p in e.get("Provides", "").split(","):
            p = re.split(r"[\s(]", p.strip())[0].split(":")[0]
            if p:
                installed_provides.setdefault(p, name)
    to_install, satisfied, missing = {}, {}, []
    # 队列元素: (备选列表, 来源)
    queue = [([(r, None, "")], "<root>") for r in roots]
    # 已装包的依赖也要闭合, 用 status 里的约束 (已装版本当时
    # 声明的), 不用最新索引约束 -- 否则会把已装件误判升级级联。
    for name in sorted(installed):
        for alts in parse_deb_depends(installed[name]):
            queue.append((alts, "installed:" + name))
    seen_dep = set()
    while queue:
        alts, src = queue.pop(0)
        key = (tuple(alts), src)
        if key in seen_dep:
            continue
        seen_dep.add(key)
        # 备选排序: 已装实名 > 已装提供者 > 已选 > 偏好提供者 > 首个。
        chosen = None
        for name, op, ver in alts:
            if name in installed and deb_satisfies(
                    installed[name].get("Version", "0"), op, ver):
                chosen = ("installed", name)
                break
            if name in installed_provides:
                owner = installed_provides[name]
                if not op or deb_satisfies(
                        installed[owner].get("Version", "0"), op, ver):
                    chosen = ("installed", owner)
                    break
        if chosen is None:
            for name, op, ver in alts:
                if name in to_install:
                    chosen = ("install", name)
                    break
        if chosen is None:
            for name, op, ver in alts:
                if name in pkgs:
                    chosen = ("install", name)
                    break
                cands = [c for c, pv in prov.get(name, [])
                         if not op or not pv or deb_satisfies(pv, op, ver)]
                if cands:
                    pref = PROVIDER_PREF.get(name, [])
                    cands.sort(key=lambda c: (pref.index(c)
                                              if c in pref else 99, c))
                    chosen = ("install", cands[0])
                    break
        if chosen is None:
            missing.append({"dep": alts[0][0], "from": src})
            continue
        kind, name = chosen
        if kind == "installed":
            satisfied[name] = installed[name].get("Version")
            continue
        if name in to_install:
            continue
        if name in installed:
            # 约束不满足才走到这里 (上面已装满足分支未命中)。
            satisfied[name] = installed[name].get("Version") + \
                " (upgrade: constraint unsatisfied)"
        to_install[name] = pkgs[name]
        for dep_alts in parse_deb_depends(pkgs[name]):
            queue.append((dep_alts, name))
    return to_install, satisfied, missing


# ---------------------------------------------------------------- apk 索引
def parse_apk_stanzas(text):
    stanzas, cur = [], {}
    for line in text.splitlines() + [""]:
        if not line.strip():
            if cur:
                stanzas.append(cur)
            cur = {}
        elif len(line) > 2 and line[1] == ":":
            cur[line[0]] = line[2:]
    return stanzas


def apk_index(refresh=False):
    pkgs, meta = {}, {"branch": APK_BRANCH, "repos": []}
    cdir = os.path.join(CACHE, "alpine")
    for repo in APK_REPOS:
        url = ("https://dl-cdn.alpinelinux.org/alpine/%s/%s/aarch64/"
               "APKINDEX.tar.gz" % (APK_BRANCH, repo))
        dest = download(url, os.path.join(
            cdir, "APKINDEX-%s-%s.tar.gz" % (APK_BRANCH, repo)), refresh)
        with tarfile.open(dest, "r:gz") as tf:
            text = tf.extractfile("APKINDEX").read().decode(
                "utf-8", "replace")
        n = 0
        for e in parse_apk_stanzas(text):
            if e.get("P") and e["P"] not in pkgs:
                e["_repo"] = repo
                pkgs[e["P"]] = e
                n += 1
        meta["repos"].append({"repo": repo, "packages": n,
                              "index_sha256": sha256_hex(
                                  open(dest, "rb").read())})
    meta["packages"] = len(pkgs)
    meta["verification"] = ("APKINDEX C: (Q1+base64(sha1(控制流))) "
                            "逐包校验 + 整包 SHA256 登记; 索引 RSA 签名 "
                            "未在此验 (HTTPS 来源, 如实标注)")
    return pkgs, meta


def read_apk_installed(rootfs):
    path = os.path.join(rootfs, "lib/apk/db/installed")
    installed = {}
    if os.path.exists(path):
        for e in parse_apk_stanzas(
                open(path, encoding="utf-8", errors="replace").read()):
            if e.get("P"):
                installed[e["P"]] = e
    return installed


def apk_dep_parse(dep):
    m = re.match(r"^([^=<>~]+)(>=|<=|~=|=|>|<)?(.*)$", dep)
    return m.group(1), m.group(2), m.group(3)


def apk_closure(pkgs, roots, installed):
    prov = {}
    for name, e in pkgs.items():
        for p in e.get("p", "").split():
            pname, _, pver = apk_dep_parse(p)
            prov.setdefault(pname, []).append((name, pver))
    installed_provides = {}
    for name, e in installed.items():
        for p in e.get("p", "").split():
            pname, _, _ = apk_dep_parse(p)
            installed_provides.setdefault(pname, name)
    to_install, satisfied, missing = {}, {}, []
    queue = [(r, "<root>") for r in roots]
    seen = set()
    while queue:
        dep, src = queue.pop(0)
        if dep.startswith("!"):
            continue
        name, op, ver = apk_dep_parse(dep)
        if (dep, src) in seen:
            continue
        seen.add((dep, src))
        # 已装实名/提供者满足则停 (不遍历已装包的 v3.24 依赖)。
        owner = name if name in installed else \
            installed_provides.get(name)
        if owner and apk_satisfies(installed[owner].get("V", "0"),
                                   op, ver):
            satisfied[owner] = installed[owner].get("V")
            continue
        real = name if name in pkgs else None
        if real is None:
            cands = [c for c, pv in prov.get(name, [])
                     if not op or not pv or apk_satisfies(pv, op, ver)]
            if cands:
                real = sorted(cands)[0]
        if real is None:
            missing.append({"dep": dep, "from": src})
            continue
        if real in to_install:
            continue
        if real in installed:
            satisfied[real] = installed[real].get("V") + \
                " (upgrade: constraint unsatisfied)"
        to_install[real] = pkgs[real]
        for d in pkgs[real].get("D", "").split():
            queue.append((d, real))
    return to_install, satisfied, missing


def apk_control_checksum(data):
    """APKINDEX C: = Q1+base64(sha1(控制 gzip 流)) (签名/控制/数据
    三段拼接, C 只覆盖控制流)。"""
    streams, off = [], 0
    while off < len(data) and len(streams) < 3:
        d = zlib.decompressobj(31)
        try:
            d.decompress(data[off:])
        except zlib.error:
            break
        used = len(data[off:]) - len(d.unused_data)
        if used <= 0:
            break
        streams.append(data[off:off + used])
        off += used
    if not streams:
        return ""
    ctrl = streams[1] if len(streams) > 1 else streams[0]
    return "Q1" + base64.b64encode(hashlib.sha1(ctrl).digest()).decode()


# ---------------------------------------------------------------- 解包
def safe_relpath(name):
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if ".." in parts or name.startswith("/"):
        # 官方包内路径应为相对; 绝对路径按相对化处理并拒绝穿越。
        if ".." in parts:
            raise ValueError("unsafe path %r" % name)
    return "/".join(parts)


def extract_payload(members, rootfs, conffiles=()):
    """members: [(TarInfo, read_fn)]。返回 (files, overwritten, skipped)。

    files: [(相对路径, 类型)] 供包数据库登记; conffile 已存在不覆盖;
    设备/FIFO 跳过登记; 硬链接延后重试; 目录模式最后统一应用。
    """
    files, overwritten, skipped, dir_modes, hardlinks = [], [], [], [], []
    conf = set(c.lstrip("/") for c in conffiles)
    for m, read in members:
        rel = safe_relpath(m.name)
        if not rel:
            continue
        target = os.path.join(rootfs, rel)
        if m.isdir():
            if os.path.lexists(target) and not os.path.isdir(target):
                os.unlink(target)
            os.makedirs(target, exist_ok=True)
            dir_modes.append((target, m.mode & 0o7777, m.uid, m.gid))
            files.append((rel, "dir"))
        elif m.issym() or m.islnk() or m.isreg():
            if rel in conf and os.path.lexists(target):
                skipped.append({"path": rel, "why": "conffile exists"})
                files.append((rel, "conffile-kept"))
                continue
            existed = os.path.lexists(target)
            if m.islnk():
                hardlinks.append((rel, safe_relpath(m.linkname)))
                files.append((rel, "hardlink"))
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            if existed:
                if os.path.isdir(target) and not os.path.islink(target):
                    skipped.append({"path": rel,
                                    "why": "dir in the way"})
                    continue
                overwritten.append(rel)
                os.unlink(target)
            if m.issym():
                os.symlink(m.linkname, target)
                files.append((rel, "symlink"))
            else:
                with open(target, "wb") as f:
                    f.write(read())
                os.chmod(target, m.mode & 0o7777)
                try:
                    os.chown(target, m.uid, m.gid)
                except OSError:
                    pass
                cap = m.pax_headers.get(
                    "SCHILY.xattr.security.capability")
                if cap:
                    try:
                        os.setxattr(target, "security.capability",
                                    cap.encode("latin1")
                                    if isinstance(cap, str) else cap)
                    except OSError as exc:
                        skipped.append({"path": rel,
                                        "why": "capability xattr: %s"
                                               % exc})
                files.append((rel, "file"))
        else:
            skipped.append({"path": rel, "why": "device/fifo skipped"})
    for rel, src_rel in hardlinks:
        target = os.path.join(rootfs, rel)
        src = os.path.join(rootfs, src_rel)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        if os.path.lexists(target):
            overwritten.append(rel)
            os.unlink(target)
        if os.path.exists(src):
            os.link(src, target)
        else:
            skipped.append({"path": rel,
                            "why": "hardlink src missing " + src_rel})
    for target, mode, uid, gid in sorted(dir_modes,
                                         key=lambda d: -len(d[0])):
        try:
            os.chown(target, uid, gid)
        except OSError:
            pass
        # 不收紧既有系统目录权限到不可用: 官方包目录模式直接应用,
        # 但根级目录 (usr/etc/var...) 保持至少 755。
        if target.count(os.sep) - rootfs.count(os.sep) <= 1:
            mode |= 0o755
        os.chmod(target, mode)
    return files, overwritten, skipped


def deb_members(data):
    """解析 .deb (ar) -> (control 文件 dict, payload members)。"""
    if data[:8] != b"!<arch>\n":
        raise ValueError("not a .deb")
    off, control_raw, payload, comp = 8, None, None, None
    while off + 60 <= len(data):
        hdr = data[off:off + 60]
        name = hdr[:16].decode("utf-8", "replace").strip().rstrip("/")
        size = int(hdr[48:58].decode().strip())
        body = data[off + 60:off + 60 + size]
        if name.startswith("control.tar"):
            control_raw = (body, name.rsplit(".", 1)[-1])
        elif name.startswith("data.tar"):
            payload, comp = body, name.rsplit(".", 1)[-1]
        off += 60 + size + (size & 1)
    if payload is None or control_raw is None:
        raise ValueError("deb 缺 control/data.tar")

    def open_tar(raw, c):
        if c == "zst":
            raw = subprocess.run(["unzstd", "-q", "-c"], input=raw,
                                 capture_output=True, check=True).stdout
            return tarfile.open(fileobj=io.BytesIO(raw), mode="r:")
        mode = {"xz": "r:xz", "gz": "r:gz"}.get(c, "r:")
        return tarfile.open(fileobj=io.BytesIO(raw), mode=mode)

    control = {}
    with open_tar(*control_raw) as tf:
        for m in tf.getmembers():
            if m.isreg():
                control[os.path.basename(m.name)] = \
                    tf.extractfile(m).read()
    tf = open_tar(payload, comp)
    members = [(m, (lambda mm: lambda: tf.extractfile(mm).read())(m))
               for m in tf.getmembers()]
    return control, members, tf


def apk_members(data):
    tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")
    members, scripts = [], []
    for m in tf.getmembers():
        base = os.path.basename(m.name)
        if base.startswith(".SIGN") or base == ".PKGINFO":
            continue
        if base.startswith(".") and "/" not in m.name.strip("./"):
            scripts.append(base)  # .post-install/.trigger 等, 不执行
            continue
        members.append((m, (lambda mm: lambda: tf.extractfile(mm).read())(m)))
    return members, scripts, tf


# ---------------------------------------------------------------- DB 更新
def dpkg_info_prefix(name, entry):
    """dpkg info 文件命名: Multi-Arch: same 用 <pkg>:<arch> 前缀,
    其余用裸包名 (与现树 libc6:arm64.list / apt.list 一致)。"""
    if entry.get("Multi-Arch") == "same" and \
            entry.get("Architecture") not in (None, "all"):
        return "%s:%s" % (name, entry["Architecture"])
    return name


def dpkg_apply(rootfs, name, control, files):
    info_dir = os.path.join(rootfs, "var/lib/dpkg/info")
    os.makedirs(info_dir, exist_ok=True)
    ctrl_entry = parse_deb_stanzas(
        control["control"].decode("utf-8", "replace"))[0]
    prefix = dpkg_info_prefix(name, ctrl_entry)
    # 清掉旧命名变体, 避免 audit 认错文件。
    for stale in {name, "%s:%s" % (name, ctrl_entry.get("Architecture"))}:
        if stale != prefix and os.path.isdir(info_dir):
            for fn in os.listdir(info_dir):
                if fn.startswith(stale + "."):
                    os.unlink(os.path.join(info_dir, fn))
    # .list: dpkg 格式 (/. + /path, 目录带尾斜杠由 dpkg 自行处理,
    # 这里写无尾斜杠绝对路径, 与现树 .list 一致性以 audit 为准)。
    paths = ["/."]
    for rel, _kind in files:
        paths.append("/" + rel)
    with open(os.path.join(info_dir, prefix + ".list"), "w") as f:
        f.write("\n".join(paths) + "\n")
    for fname, blob in control.items():
        if fname == "control":
            continue
        dest = os.path.join(info_dir, prefix + "." + fname)
        with open(dest, "wb") as f:
            f.write(blob)
        if fname in ("preinst", "postinst", "prerm", "postrm", "config"):
            os.chmod(dest, 0o755)
    # status stanza: control 原文 + Status 插在 Package 后。
    ctrl_text = control["control"].decode("utf-8", "replace").strip()
    lines = ctrl_text.splitlines()
    out, inserted = [], False
    for line in lines:
        out.append(line)
        if line.startswith("Package:") and not inserted:
            out.append("Status: install ok installed")
            inserted = True
    stanza = "\n".join(out) + "\n"
    status_path = os.path.join(rootfs, "var/lib/dpkg/status")
    old = open(status_path, encoding="utf-8", errors="replace").read() \
        if os.path.exists(status_path) else ""
    kept = []
    for block in old.split("\n\n"):
        if not block.strip():
            continue
        first = block.splitlines()[0]
        if first == "Package: " + name:
            continue  # 升级: 旧 stanza 替换
        kept.append(block.strip("\n"))
    kept.append(stanza.strip("\n"))
    with open(status_path + "-old", "w") as f:
        f.write(old)
    with open(status_path, "w") as f:
        f.write("\n\n".join(kept) + "\n")


def repair_dpkg_info(rootfs):
    """存量 info 文件命名修复: Multi-Arch: same 却用裸包名的
    info 文件改名为 <pkg>:<arch>.* (dpkg --audit 认 qualified 名)。
    只改名不造文件; 缺 list/md5sums 的原有包仍如实缺。"""
    info_dir = os.path.join(rootfs, "var/lib/dpkg/info")
    renamed = []
    if not os.path.isdir(info_dir):
        return renamed
    # info/format=1 表示 arch 限定命名 (<pkg>:<arch>.*); 缺它 dpkg
    # 按 format 0 找裸包名, audit 会误报 MA-same 包缺 list。
    fmt = os.path.join(info_dir, "format")
    if not os.path.exists(fmt):
        with open(fmt, "w") as f:
            f.write("1\n")
        os.chmod(fmt, 0o644)
        renamed.append("format")
    for name, entry in read_dpkg_status(rootfs).items():
        prefix = dpkg_info_prefix(name, entry)
        if prefix == name:
            continue
        for fn in sorted(os.listdir(info_dir)):
            if fn.startswith(name + "."):
                dest = prefix + fn[len(name):]
                if not os.path.exists(os.path.join(info_dir, dest)):
                    os.rename(os.path.join(info_dir, fn),
                              os.path.join(info_dir, dest))
                    renamed.append(dest)
    return renamed


def apk_apply(rootfs, entry, files):
    """installed 补 stanza (F/R/a/Z 由实际解包文件生成) + world。"""
    db_path = os.path.join(rootfs, "lib/apk/db/installed")
    old = open(db_path, encoding="utf-8", errors="replace").read() \
        if os.path.exists(db_path) else ""
    kept = []
    for block in old.split("\n\n"):
        if not block.strip():
            continue
        if any(l == "P:" + entry["P"] for l in block.splitlines()):
            continue
        kept.append(block.strip("\n"))
    lines = []
    for key in "CPVA S I T U L o m t c D p".replace(" ", ""):
        if entry.get(key):
            lines.append("%s:%s" % (key, entry[key]))
    by_dir = {}
    for rel, kind in files:
        if kind == "dir":
            by_dir.setdefault(rel, [])
        elif kind in ("file", "symlink", "hardlink", "conffile-kept"):
            d, _, base = rel.rpartition("/")
            by_dir.setdefault(d, []).append((base, rel, kind))
    for d in sorted(by_dir):
        if d:
            lines.append("F:" + d)
            # 目录属性: 非常规模式才写 M: (与 apk 惯例一致)。
            full = os.path.join(rootfs, d)
            if os.path.isdir(full):
                st = os.lstat(full)
                mode = st.st_mode & 0o7777
                if mode != 0o755 or st.st_uid or st.st_gid:
                    lines.append("M:%d:%d:%o" % (st.st_uid, st.st_gid,
                                                 mode))
        for base, rel, kind in sorted(by_dir[d]):
            full = os.path.join(rootfs, rel)
            if not os.path.lexists(full):
                continue
            st = os.lstat(full)
            lines.append("R:" + base)
            lines.append("a:%d:%d:%o" % (st.st_uid, st.st_gid,
                                         st.st_mode & 0o7777))
            if os.path.islink(full):
                digest = hashlib.sha1(
                    os.readlink(full).encode()).digest()
            else:
                digest = hashlib.sha1(open(full, "rb").read()).digest()
            lines.append("Z:Q1" + base64.b64encode(digest).decode())
    kept.append("\n".join(lines))
    with open(db_path, "w") as f:
        f.write("\n\n".join(kept) + "\n\n")


def apk_world_add(rootfs, names):
    path = os.path.join(rootfs, "etc/apk/world")
    cur = []
    if os.path.exists(path):
        cur = [l.strip() for l in open(path) if l.strip()]
    for n in names:
        if n not in cur:
            cur.append(n)
    with open(path, "w") as f:
        f.write("\n".join(cur) + "\n")
    return cur


# ---------------------------------------------------------------- 后处理
def ensure_ca_bundle(rootfs):
    """ca-certificates postinst 等价步: 拼接 mozilla CA bundle;
    /etc/ca-certificates.conf 缺失时按实际启用集生成 (distro
    phase24: 旧步只拼 bundle 不写 conf, guest 触发器
    update-ca-certificates 报缺 conf; 已存 conf 不覆盖)。"""
    crt_dir = os.path.join(rootfs, "usr/share/ca-certificates/mozilla")
    bundle = os.path.join(rootfs, "etc/ssl/certs/ca-certificates.crt")
    if not os.path.isdir(crt_dir):
        return None
    conf = os.path.join(rootfs, "etc/ca-certificates.conf")
    wanted = None
    if os.path.exists(conf):
        wanted = [l.strip() for l in open(conf)
                  if l.strip() and not l.startswith("#")
                  and not l.startswith("!")]
    parts, used = [], []
    if wanted:
        for rel in wanted:
            p = os.path.join(rootfs, "usr/share/ca-certificates", rel)
            if os.path.exists(p):
                parts.append(open(p, "rb").read())
                used.append(rel)
    if not parts:
        for fn in sorted(os.listdir(crt_dir)):
            if fn.endswith(".crt"):
                parts.append(open(os.path.join(crt_dir, fn), "rb").read())
                used.append("mozilla/" + fn)
    if not parts:
        return None
    os.makedirs(os.path.dirname(bundle), exist_ok=True)
    data = b"\n".join(p.rstrip(b"\n") for p in parts) + b"\n"
    old = open(bundle, "rb").read() if os.path.exists(bundle) else None
    if old != data:
        with open(bundle, "wb") as f:
            f.write(data)
        os.chmod(bundle, 0o644)
    conf_written = False
    if not os.path.exists(conf):
        os.makedirs(os.path.dirname(conf), exist_ok=True)
        with open(conf, "w") as f:
            f.write("\n".join(used) + "\n")
        os.chmod(conf, 0o644)
        conf_written = True
    return {"bundle": "etc/ssl/certs/ca-certificates.crt",
            "conf": "etc/ca-certificates.conf",
            "conf_written": conf_written,
            "certs": len(used), "bytes": len(data),
            "sha256": sha256_hex(data),
            "note": "update-ca-certificates 等价拼接 (postinst 未执行)"}


def ensure_awk_alternative(rootfs):
    """gawk postinst 的 update-alternatives 等价步 (awk 缺失时)。"""
    awk = os.path.join(rootfs, "usr/bin/awk")
    gawk = os.path.join(rootfs, "usr/bin/gawk")
    if os.path.lexists(awk) or not os.path.exists(gawk):
        return None
    alt_dir = os.path.join(rootfs, "etc/alternatives")
    os.makedirs(alt_dir, exist_ok=True)
    alt = os.path.join(alt_dir, "awk")
    if os.path.lexists(alt):
        os.unlink(alt)
    os.symlink("/usr/bin/gawk", alt)
    os.symlink("/etc/alternatives/awk", awk)
    return {"awk": "/usr/bin/awk -> /etc/alternatives/awk -> "
                   "/usr/bin/gawk",
            "note": "update-alternatives 等价链接 (postinst 未执行)"}


# ---------------------------------------------------------------- 主流程
def run_deb(distro, apply=True, refresh=False):
    rootfs = os.path.join(ROOTFS, distro)
    if not os.path.isdir(rootfs):
        return {"distro": distro, "error": "rootfs absent: " + rootfs}
    pkgs, meta = deb_index(distro, refresh)
    installed = read_dpkg_status(rootfs)
    roots = DEB_ROOTS[distro]
    to_install, satisfied, missing = deb_closure(pkgs, roots, installed)
    result = {"distro": distro, "roots": roots, "index": meta,
              "installed_before": len(installed),
              "closure_install": sorted(to_install),
              "satisfied_installed": satisfied, "missing": missing,
              "packages": []}
    if missing:
        result["error"] = "unresolved deps: %s" % missing
        return result
    cdir = os.path.join(CACHE, distro)
    for name in sorted(to_install):
        e = to_install[name]
        fname = os.path.basename(e["Filename"])
        url = e["_base"] + "/" + e["Filename"]
        dest = download(url, os.path.join(cdir, fname), refresh=False)
        data = open(dest, "rb").read()
        if sha256_hex(data) != e["SHA256"] or \
                len(data) != int(e["Size"]):
            raise ValueError("%s %s SHA256/Size 不符 (fail-closed)"
                             % (distro, fname))
        rec = {"package": name, "version": e["Version"],
               "suite": e["_suite"], "file": fname, "size": len(data),
               "sha256": e["SHA256"], "url": url,
               "was_installed": installed.get(name, {}).get("Version")}
        if apply:
            control, members, tf = deb_members(data)
            conffiles = control.get("conffiles", b"").decode(
                "utf-8", "replace").split()
            files, overwritten, skipped = extract_payload(
                members, rootfs, conffiles)
            tf.close()
            dpkg_apply(rootfs, name, control, files)
            rec.update({"files": len(files), "overwritten": overwritten,
                        "skipped": skipped,
                        "maintainer_scripts": sorted(
                            k for k in control if k != "control")})
        result["packages"].append(rec)
    if apply:
        result["dpkg_info_renamed"] = repair_dpkg_info(rootfs)
        result["ca_bundle"] = ensure_ca_bundle(rootfs)
        result["awk_alternative"] = ensure_awk_alternative(rootfs)
        result["installed_after"] = len(read_dpkg_status(rootfs))
    return result


def run_alpine(apply=True, refresh=False):
    rootfs = os.path.join(ROOTFS, "alpine")
    if not os.path.isdir(rootfs):
        return {"distro": "alpine", "error": "rootfs absent"}
    pkgs, meta = apk_index(refresh)
    roots = []
    for cands in APK_ROOT_CANDIDATES:
        roots.append(next((c for c in cands if c in pkgs), cands[0]))
    installed = read_apk_installed(rootfs)
    to_install, satisfied, missing = apk_closure(pkgs, roots, installed)
    result = {"distro": "alpine", "roots": roots, "index": meta,
              "tree_version": installed.get("alpine-release", {}).get("V"),
              "installed_before": len(installed),
              "closure_install": sorted(to_install),
              "satisfied_installed": satisfied, "missing": missing,
              "packages": []}
    if missing:
        result["error"] = "unresolved deps: %s" % missing
        return result
    cdir = os.path.join(CACHE, "alpine")
    for name in sorted(to_install):
        e = to_install[name]
        fname = "%s-%s.apk" % (name, e["V"])
        url = ("https://dl-cdn.alpinelinux.org/alpine/%s/%s/aarch64/%s"
               % (APK_BRANCH, e["_repo"], fname))
        dest = download(url, os.path.join(cdir, fname), refresh=False)
        data = open(dest, "rb").read()
        want_c = e.get("C", "")
        got_c = apk_control_checksum(data)
        if want_c and got_c != want_c:
            raise ValueError("alpine %s APKINDEX C: 校验不符 "
                             "(fail-closed)" % fname)
        if len(data) != int(e["S"]):
            raise ValueError("alpine %s Size 不符 (fail-closed)" % fname)
        rec = {"package": name, "version": e["V"], "repo": e["_repo"],
               "file": fname, "size": len(data),
               "sha256": sha256_hex(data), "apkindex_checksum": want_c,
               "url": url,
               "was_installed": installed.get(name, {}).get("V")}
        if apply:
            members, scripts, tf = apk_members(data)
            files, overwritten, skipped = extract_payload(members, rootfs)
            tf.close()
            apk_apply(rootfs, e, files)
            rec.update({"files": len(files), "overwritten": overwritten,
                        "skipped": skipped,
                        "maintainer_scripts_not_run": scripts})
        result["packages"].append(rec)
    if apply:
        result["world"] = apk_world_add(rootfs, roots)
        result["installed_after"] = len(read_apk_installed(rootfs))
        result["db_note"] = ("installed stanza 由 APKINDEX 字段 + 实际"
                             "文件 F/R/a/Z 生成; scripts.tar/triggers "
                             "未更新, maintainer 脚本未执行; "
                             "repositories 仍指 v3.22 (树版本), "
                             "新包来自 v3.24")
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--distro", choices=["debian", "ubuntu", "alpine",
                                         "all"], default="all")
    ap.add_argument("--dry-run", action="store_true",
                    help="只算闭包+下载校验, 不解包不改 DB")
    ap.add_argument("--refresh", action="store_true",
                    help="重取官方索引 (包文件仍按哈希复用缓存)")
    args = ap.parse_args()
    distros = ["debian", "ubuntu", "alpine"] if args.distro == "all" \
        else [args.distro]
    results, failed = {}, False
    for d in distros:
        try:
            r = run_alpine(not args.dry_run, args.refresh) \
                if d == "alpine" else \
                run_deb(d, not args.dry_run, args.refresh)
        except Exception as exc:  # fail-closed: 响亮报告
            r = {"distro": d, "error": "%s: %s" % (type(exc).__name__, exc)}
        results[d] = r
        if r.get("error"):
            failed = True
            print("%s ERROR %s" % (d, r["error"]))
        else:
            print("%s roots=%s install=%d satisfied=%d missing=%d "
                  "bytes=%d" % (d, ",".join(r["roots"]),
                                len(r["packages"]),
                                len(r["satisfied_installed"]),
                                len(r["missing"]),
                                sum(p["size"] for p in r["packages"])))
            for p in r["packages"]:
                print("  + %s %s (%s, sha256 %s...)"
                      % (p["package"], p["version"],
                         p.get("suite") or p.get("repo"),
                         p["sha256"][:12]))
    os.makedirs(CACHE, exist_ok=True)
    manifest = os.path.join(CACHE, "manifest.json")
    # manifest 累计: 幂等重跑不抹掉首跑的补包清单 (按包名并集)。
    if os.path.exists(manifest):
        try:
            prev = json.load(open(manifest))
        except ValueError:
            prev = {}
        for d, r in prev.items():
            results.setdefault(d, r)  # 单发行版重跑不抹其他树记录
        for d, r in results.items():
            old = {p["package"]: p for p in
                   prev.get(d, {}).get("packages_cumulative")
                   or prev.get(d, {}).get("packages", [])}
            for p in r.get("packages", []):
                old[p["package"]] = p
            r["packages_cumulative"] = [old[k] for k in sorted(old)]
    with open(manifest, "w") as f:
        json.dump(results, f, indent=2, sort_keys=True, ensure_ascii=False)
    print("manifest:", manifest)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
