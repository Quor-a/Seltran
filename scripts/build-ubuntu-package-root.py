#!/usr/bin/env python3
"""Build Seltran's real Ubuntu 24.04 arm64 userspace asset.

The output is a tar.gz containing Ubuntu official arm64 ELF packages, including
apt/dpkg and their runtime dependencies, plus the static package database and
APT configuration needed by the ukernel-backed Ubuntu command.

This is not a fake package manager and does not create wrapper applets.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zstandard
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Set, Tuple

# 用 HTTP 而非 HTTPS：apt 的来源真实性与完整性由 gpgv + InRelease/Release.gpg
# 验签保证（签名在传输层之上，HTTP 不改变信任模型），而 ukernel A64 解释器下
# /usr/lib/apt/methods/https 的 gnutls TLS 握手/大数运算是 apt-get update 卡住的根因；
# /usr/lib/apt/methods/http 无 TLS 初始化，可被解释器稳定快速执行。
MIRROR = os.environ.get("UK_UBUNTU_PORTS_MIRROR", "http://ports.ubuntu.com/ubuntu-ports").rstrip("/")
SUITE = "noble"
COMPONENTS = ("main", "universe")
ARCH = "arm64"
USER_AGENT = "Seltran-Ubuntu-Userspace-Builder/1.0"

# Extra tools make the Ubuntu subsystem useful without turning the APK into a
# full desktop rootfs.  Dependencies are resolved from the official index.
SEED_PACKAGES = [
    "apt",
    "apt-utils",
    "dpkg",
    "gpgv",
    "ubuntu-keyring",
    "ca-certificates",
    "apt-transport-https",
    # base-files 提供 /usr/lib/os-release、/etc/os-release、hosts/nsswitch/services/protocols；
    # libc-bin 提供 getent（DNS 解析自检入口）与 locale 运行库。
    "base-files",
    "libc-bin",
    "dash",
    # v48 (2026-01-01): bash 与 mawk 回补。旧注释说 bash 的 glibc 2.39
    # FORTIFY __strcpy_chk 在 A64 解释器下固定崩 (exit 134); 复测 (ukfast5
    # 解释器) 下 bash --version / 数组 / ${#} / [[ ]] / 管道 / 函数全部正常,
    # 且外部健康检查脚本首行 #!/usr/bin/env bash 直跑依赖 bash;
    # awk 同理被大量脚本依赖 (Ubuntu 默认 mawk, 经 alternatives 提供 awk)。
    "bash",
    "mawk",
    "coreutils",
    # apt-key 的 is_supported_keyring() 用 `printf '\231' | cmp -s -n 1 - <keyring>`
    # 判定 keyring 首字节；cmp 属于 diffutils（不是 coreutils）。缺它会导致
    # apt-get update 报 "unsupported filetype" + NO_PUBKEY、exit 100。
    "diffutils",
    "grep",
    "sed",
    "gzip",
    "tar",
    "gettext-base",
    "debconf",
    "liblocale-gettext-perl",
    "base-passwd",
    "passwd",
    "hostname",
    "findutils",
    "util-linux",
    "ncurses-base",
    "ncurses-bin",
    "libcap2-bin",
    # Python 3.12 官方 arm64 包（+ pip / venv）：让 Ubuntu 子系统直接可跑 Python
    # 与完整 stdlib（含 ssl / sqlite3 / zlib / json / urllib 等），依赖自动解析。
    "python3",
    "python3-pip",
    "python3-venv",
]

# 非必需且会触发 ukernel A64 解释器下 apt 配置解析语法错的官方 conf.d 文件：
# - 01autoremove: 内核包自动清理保护（Seltran 用户态不涉及内核包）
# - 70debconf: 安装前调用 dpkg-preconfigure（无 debconf 交互前端）
# 两者省略不影响 apt/apt-get/apt-cache/dpkg 查询与安装能力。
SKIP_FILES = (
    "etc/apt/apt.conf.d/01autoremove",
    "etc/apt/apt.conf.d/70debconf",
    # 01-vendor-ubuntu 只设 Changelogs/User-Agent，非必需；真机 A64 解释器下
    # 读 apt.conf.d 时该行曾触发 "Extra junk" 语法错，排除以规避。
    "etc/apt/apt.conf.d/01-vendor-ubuntu",
)

# Windows 文件系统不保留 Unix 执行位 (os.chmod 只有 readonly 一位)，
# 因此解包 deb 时记录每个成员的真实 Unix mode，打包 tar 时按此还原，
# 确保 /usr/bin/*、ld-linux、*.so 等有正确的 0755 执行位。
DEB_MODES: Dict[str, int] = {}
# 每个 deb 解出的文件清单，用于生成 /var/lib/dpkg/info/<pkg>.list (dpkg -L/-S)。
PKG_FILES: Dict[str, List[str]] = {}

# Paths which are runtime state rather than shipped read-only data.  The app
# creates writable directories at runtime; tar keeps empty mount points.
RUNTIME_DIRS = [
    "tmp",
    "run",
    "dev",
    "proc",
    "sys",
    "var/cache/apt/archives/partial",
    "var/lib/apt/lists/partial",
    "var/lib/dpkg/info",
    "var/lib/dpkg/updates",
    "var/log/apt",
    "etc/apt/apt.conf.d",
    "etc/apt/preferences.d",
    "etc/apt/sources.list.d",
]

# Keep package manager and minimal shell paths; avoid docs/locales/man pages.
SKIP_PARTS = (
    "/usr/share/doc/",
    "/usr/share/man/",
    "/usr/share/locale/",
    "/usr/share/i18n/",
    "/usr/share/zoneinfo/",
    "/usr/include/",
    "/usr/lib/debug/",
    "/usr/src/",
    "/usr/lib/firmware/",
)


def log(msg: str) -> None:
    print(msg, flush=True)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def http_get(url: str, cache: Optional[str] = None) -> bytes:
    if cache and os.path.isfile(cache) and os.path.getsize(cache) > 0:
        with open(cache, "rb") as f:
            return f.read()
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=120) as r:
        data = r.read()
    if cache:
        os.makedirs(os.path.dirname(cache), exist_ok=True)
        tmp = cache + ".part"
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, cache)
    return data


@dataclass
class Package:
    name: str
    version: str
    filename: str
    sha256: str
    size: int
    depends: List[str]
    pre_depends: List[str]
    provides: List[str]
    raw: Dict[str, str]

    @property
    def url(self) -> str:
        return f"{MIRROR}/{self.filename}"


def parse_depends(value: str) -> List[str]:
    out: List[str] = []
    for item in value.split(","):
        item = item.strip()
        if not item:
            continue
        # Alternatives are separated by |.  Prefer the first alternative that
        # exists in the index during resolution; here retain all names.
        for alt in item.split("|"):
            name = re.split(r"[<\(\[:\s]", alt.strip(), maxsplit=1)[0]
            if name and not name.startswith("$"):
                out.append(name)
    return out


def parse_packages_index(data: bytes) -> Dict[str, Package]:
    text = gzip.decompress(data).decode("utf-8", "replace")
    pkgs: Dict[str, Package] = {}
    for block in text.split("\n\n"):
        fields: Dict[str, str] = {}
        key: Optional[str] = None
        for line in block.splitlines():
            if not line:
                continue
            if line[0].isspace() and key:
                fields[key] += "\n" + line
            elif ":" in line:
                k, v = line.split(":", 1)
                key = k.strip()
                fields[key] = v.strip()
        name = fields.get("Package")
        if not name:
            continue
        provides = parse_depends(fields.get("Provides", ""))
        pkg = Package(
            name=name,
            version=fields.get("Version", ""),
            filename=fields.get("Filename", ""),
            sha256=fields.get("SHA256", "").lower(),
            size=int(fields.get("Size", "0") or 0),
            depends=parse_depends(fields.get("Depends", "")),
            pre_depends=parse_depends(fields.get("Pre-Depends", "")),
            provides=provides,
            raw=fields,
        )
        # Main and universe may repeat architecture-specific entries; last
        # index wins but versions are normally aligned in a release.
        pkgs[name] = pkg
        for p in provides:
            pkgs.setdefault(p, pkg)
    return pkgs


def resolve(seeds: Iterable[str], index: Dict[str, Package]) -> List[Package]:
    chosen: Dict[str, Package] = {}
    queue: List[str] = list(seeds)
    missing: List[str] = []
    while queue:
        name = queue.pop(0)
        if name in chosen:
            continue
        pkg = index.get(name)
        if pkg is None:
            # Virtual packages such as awk are provided by alternatives.
            providers = [p for p in index.values() if name in p.provides]
            if providers:
                pkg = providers[0]
            else:
                missing.append(name)
                continue
        if pkg.name not in chosen:
            chosen[pkg.name] = pkg
        for dep in pkg.pre_depends + pkg.depends:
            if dep not in chosen:
                queue.append(dep)
    if missing:
        # Some dependencies are essential base files already represented by
        # the minimal asset or are virtual names not needed for static query.
        log("WARN unresolved dependency names: " + ", ".join(sorted(set(missing))))
    return [chosen[k] for k in sorted(chosen)]


def ar_members(data: bytes) -> Dict[str, bytes]:
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("not a deb/ar archive")
    out: Dict[str, bytes] = {}
    off = 8
    while off + 60 <= len(data):
        hdr = data[off:off + 60]
        name = hdr[0:16].decode("ascii", "replace").strip().rstrip("/")
        try:
            size = int(hdr[48:58].decode("ascii", "replace").strip())
        except ValueError:
            break
        body = data[off + 60:off + 60 + size]
        out[name] = body
        off += 60 + size + (size & 1)
    return out


def extract_deb(deb_path: str, dest: str, want_control: List[Tuple[Package, str]],
                pkg_name: Optional[str] = None) -> None:
    """Extract data.tar.* safely. Control metadata is saved separately."""
    with open(deb_path, "rb") as f:
        members = ar_members(f.read())
    data_key = next((k for k in members if k.startswith("data.tar")), None)
    control_key = next((k for k in members if k.startswith("control.tar")), None)
    if not data_key:
        raise RuntimeError(f"{deb_path}: no data.tar member")
    raw = members[data_key]
    if data_key.endswith(".zst"):
        raw = zstandard.ZstdDecompressor().stream_reader(io.BytesIO(raw)).read()
        mode = "r:"
    elif data_key.endswith(".xz"):
        mode = "r:xz"
    elif data_key.endswith(".gz"):
        mode = "r:gz"
    else:
        mode = "r:"
    with tarfile.open(fileobj=io.BytesIO(raw), mode=mode) as tf:
        safe_extract(tf, dest, pkg_name)
    if control_key:
        craw = members[control_key]
        if control_key.endswith(".zst"):
            craw = zstandard.ZstdDecompressor().stream_reader(io.BytesIO(craw)).read()
            cmode = "r:"
        elif control_key.endswith(".xz"):
            cmode = "r:xz"
        elif control_key.endswith(".gz"):
            cmode = "r:gz"
        else:
            cmode = "r:"
        with tarfile.open(fileobj=io.BytesIO(craw), mode=cmode) as tf:
            for m in tf.getmembers():
                if m.isfile() and os.path.basename(m.name) in {"control", "md5sums", "conffiles"}:
                    f = tf.extractfile(m)
                    if f:
                        want_control.append((None, f.read().decode("utf-8", "replace")))


def safe_extract(tf: tarfile.TarFile, dest: str, pkg_name: Optional[str] = None) -> None:
    dest_real = os.path.realpath(dest)
    if pkg_name is not None:
        PKG_FILES.setdefault(pkg_name, [])
    for m in tf.getmembers():
        name = m.name.lstrip("./")
        if not name or name == ".":
            continue
        if name.startswith("/") or ".." in name.split("/"):
            raise RuntimeError("unsafe deb member: " + m.name)
        if name in SKIP_FILES:
            continue
        skip_prefixes = tuple(p.strip("/") for p in SKIP_PARTS)
        if any(name == p or name.startswith(p + "/") for p in skip_prefixes):
            continue
        # Windows 文件名不允许 : < > " | ? *；这类路径只出现在 man/doc/locale，
        # 若漏网则安全跳过而不是让解包崩掉。
        if any(c in name for c in ':*?"<>|'):
            continue
        target = os.path.realpath(os.path.join(dest_real, name))
        if target != dest_real and not target.startswith(dest_real + os.sep):
            raise RuntimeError("deb path escape: " + name)
        parent = os.path.dirname(target)
        os.makedirs(parent, exist_ok=True)
        if m.isdir():
            os.makedirs(target, exist_ok=True)
            DEB_MODES[name] = 0o755
            continue
        if m.issym():
            if os.path.lexists(target):
                os.unlink(target)
            os.symlink(m.linkname, target)
            DEB_MODES[name] = 0o777
            if pkg_name is not None:
                PKG_FILES[pkg_name].append("/" + name)
        elif m.islnk():
            src = os.path.realpath(os.path.join(dest_real, m.linkname.lstrip("./")))
            if not src.startswith(dest_real + os.sep):
                raise RuntimeError("hardlink escape: " + m.name)
            if os.path.lexists(target):
                os.unlink(target)
            if os.path.exists(src):
                os.link(src, target)
            DEB_MODES[name] = m.mode & 0o7777 or 0o644
            if pkg_name is not None:
                PKG_FILES[pkg_name].append("/" + name)
        elif m.isreg():
            src = tf.extractfile(m)
            if src is None:
                continue
            if os.path.islink(target):
                os.unlink(target)
            with open(target, "wb") as out:
                shutil.copyfileobj(src, out, 1 << 20)
            mode = m.mode & 0o7777 or 0o644
            os.chmod(target, mode)
            DEB_MODES[name] = mode
            if pkg_name is not None:
                PKG_FILES[pkg_name].append("/" + name)
        # Devices/fifos/sockets are intentionally skipped.


def write_apt_config(root: str, mirror: str) -> None:
    etc = os.path.join(root, "etc", "apt")
    os.makedirs(os.path.join(etc, "apt.conf.d"), exist_ok=True)
    os.makedirs(os.path.join(etc, "sources.list.d"), exist_ok=True)
    # Guest 根即 ukernel 的 "/" 后端，apt 默认 Dir="/" 正好落到解包目录。
    # 🔴 只写必要的架构/超时，绝不覆盖 Dir::* / Dir::State::Lists 等默认路径：
    #    实测在 ukernel A64 解释器下，覆盖 Dir::State::Lists "var/lib/apt/lists"
    #    会触发 apt 配置解析的 "Extra junk after v" 语法错（glibc 字符串路径语义
    #    偏差），而 apt 默认路径本就正确，覆盖纯属多余。保持极简配置让
    #    apt/apt-get/apt-cache/apt-config 全部真跑通。
    with open(os.path.join(etc, "apt.conf.d", "99seltran"), "w", encoding="utf-8", newline="\n") as f:
        f.write(
            'APT::Architecture "arm64";\n'
            'Acquire::Retries "3";\n'
            'Acquire::http::Timeout "20";\n'
            'Acquire::https::Timeout "20";\n'
            # v48: 不下载/解析 Translation-en (universe 5.9MB + 其余索引共
            # 6.3MB; 解释器下下载与解析都慢, 纯描述文本, 不影响 install/download)
            'Acquire::Languages "none";\n'
        )
    with open(os.path.join(etc, "sources.list"), "w", encoding="utf-8", newline="\n") as f:
        f.write(
            "# Ubuntu 24.04 noble arm64 (Seltran Ubuntu subsystem)\n"
            f"deb {mirror} noble main universe\n"
            f"deb {mirror} noble-updates main universe\n"
            f"deb {mirror} noble-security main universe\n"
        )
    # dpkg needs an available file even before first update.
    av = os.path.join(root, "var", "lib", "dpkg", "available")
    os.makedirs(os.path.dirname(av), exist_ok=True)
    if not os.path.exists(av):
        open(av, "w").close()
    for d in RUNTIME_DIRS:
        os.makedirs(os.path.join(root, *d.split("/")), exist_ok=True)
    for d in ["var/lib/apt/lists/partial", "var/cache/apt/archives/partial"]:
        os.makedirs(os.path.join(root, *d.split("/")), exist_ok=True)


def write_runtime_views(root: str) -> None:
    """标准网络/DNS 视图兜底（运行时 UbuntuUserspace.injectNetworkViews 会按宿主 DNS 覆盖 resolv.conf）。"""
    etc = os.path.join(root, "etc")
    os.makedirs(etc, exist_ok=True)
    views = {
        "resolv.conf": "nameserver 8.8.8.8\nnameserver 1.1.1.1\noptions ndots:0 attempts:2 timeout:2\n",
        "hosts": "127.0.0.1 localhost\n127.0.1.1 uk-ubuntu2404\n",
        "nsswitch.conf": "passwd: files\ngroup: files\nshadow: files\nhosts: files dns\nservices: files\nprotocols: files\n",
        "services": "tcpmux\t1/tcp\nhttp\t80/tcp\nhttps\t443/tcp\ndomain\t53/tcp\ndomain\t53/udp\nssh\t22/tcp\nsmtp\t25/tcp\nftp\t21/tcp\n",
        "protocols": "ip\t0\tIP\nicmp\t1\tICMP\ntcp\t6\tTCP\nudp\t17\tUDP\nraw\t255\tRAW\n",
        # df 读 /etc/mtab (或 /proc/mounts) 生成挂载表；此前缺失导致
        # "cannot read table of mounted file systems"。
        "mtab": "rootfs / rootfs rw 0 0\nproc /proc proc rw,nosuid,nodev 0 0\n"
                "tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n",
    }
    for name, content in views.items():
        p = os.path.join(etc, name)
        if not os.path.lexists(p):
            with open(p, "w", encoding="utf-8", newline="\n") as f:
                f.write(content)
    write_ca_bundle(root)


def write_ca_bundle(root: str) -> None:
    """合并 ca-certificates 的 Mozilla 根证书为 /etc/ssl/certs/ca-certificates.crt。

    Ubuntu 的 ca-certificates 包只带 /usr/share/ca-certificates/mozilla/*.crt，
    /etc/ssl/certs/ca-certificates.crt 是安装期由 update-ca-certificates 生成的；
    静态解包 deb 时不会生成它，导致 apt 的 https 方法报 "No system certificates
    available"。这里按官方 update-ca-certificates 的语义拼出 bundle，让 TLS 验签
    真正可用（真机 apt-get update 不再因缺 CA 失败）。
    """
    moz = os.path.join(root, "usr", "share", "ca-certificates", "mozilla")
    if not os.path.isdir(moz):
        return
    certs = []
    for name in sorted(os.listdir(moz)):
        if not name.endswith(".crt"):
            continue
        p = os.path.join(moz, name)
        if os.path.isfile(p):
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                certs.append(f.read().rstrip("\n") + "\n")
    if not certs:
        return
    out_dir = os.path.join(root, "etc", "ssl", "certs")
    os.makedirs(out_dir, exist_ok=True)
    bundle = os.path.join(out_dir, "ca-certificates.crt")
    with open(bundle, "w", encoding="utf-8", newline="\n") as f:
        f.write("".join(certs))
    DEB_MODES["etc/ssl/certs/ca-certificates.crt"] = 0o644
    PKG_FILES.setdefault("ca-certificates", []).append("/etc/ssl/certs/ca-certificates.crt")


def build_status(packages: List[Package], controls: Dict[str, str], root: str) -> None:
    status = os.path.join(root, "var", "lib", "dpkg", "status")
    os.makedirs(os.path.dirname(status), exist_ok=True)
    chunks: List[str] = []
    for pkg in packages:
        control = controls.get(pkg.name) or ""
        if not control:
            control = "\n".join(f"{k}: {v}" for k, v in pkg.raw.items()
                                if k in {"Package", "Version", "Architecture", "Maintainer",
                                         "Installed-Size", "Depends", "Pre-Depends", "Provides"})
        lines = control.strip().splitlines()
        cleaned: List[str] = []
        inserted = False
        for line in lines:
            if line.startswith("Status:"):
                continue
            cleaned.append(line)
            if line.startswith("Package:") and not inserted:
                cleaned.append("Status: install ok installed")
                inserted = True
        if not inserted:
            cleaned.insert(0, "Status: install ok installed")
        chunks.append("\n".join(cleaned))
    with open(status, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n\n".join(chunks) + "\n")
    # dpkg -L/-S 依赖 /var/lib/dpkg/info/<pkg>.list；此前该目录为空导致
    # "files list file for package X missing"。逐包写出解包时记录的文件清单。
    # dpkg --audit/-V 还依赖 <pkg>.md5sums；此前控制文件的 md5sums 未落盘，
    # 112 个预装包被 dpkg --audit 报 "missing md5sums"。按最终镜像内实际
    # 落盘的普通文件（解包+补丁后）计算 md5，与 .list 逐行对齐。
    info = os.path.join(root, "var", "lib", "dpkg", "info")
    os.makedirs(info, exist_ok=True)
    # v48 (2026-01-01 体检 523 条 dpkg -V 差异根因): dpkg 1.22 的 info 文件名是
    # multi-arch 规范 + 需 info/format 声明版本:
    #   - Multi-Arch: same 的包 -> <pkg>:<arch>.list / .md5sums (其余 <pkg>.list)
    #   - /var/lib/dpkg/info/format = "1\n"
    # 旧面写老式 <pkg>.list 且不给 format: 首次 dpkg -i/apt install 会判定为
    # 旧格式数据库并整库重建 -> 逐包 unlink 原 .list/.md5sums (落 whiteout)
    # 再按 :arm64 重写; 叠加 rmdir 空判 bug 会把 /usr、/usr/bin 整棵白化,
    # 表现为设备上 523 条 dpkg -V 缺失/不符与文件消失。
    with open(os.path.join(info, "format"), "w", encoding="utf-8", newline="\n") as f:
        f.write("1\n")
    for pkg in packages:
        files = sorted(set(PKG_FILES.get(pkg.name, [])))
        archsuf = ":arm64" if (pkg.raw.get("Multi-Arch") or "").strip() == "same" else ""
        basename = pkg.name + archsuf
        with open(os.path.join(info, basename + ".list"), "w",
                  encoding="utf-8", newline="\n") as f:
            for path in files:
                f.write(path + "\n")
        rows: List[str] = []
        for path in files:
            rel = path.lstrip("/")
            if rel.startswith("var/lib/dpkg/info/"):
                continue
            full = os.path.join(root, rel)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            h = hashlib.md5()
            with open(full, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            rows.append(f"{h.hexdigest()}  {rel}")
        with open(os.path.join(info, basename + ".md5sums"), "w",
                  encoding="utf-8", newline="\n") as f:
            for row in rows:
                f.write(row + "\n")


def normalize_root(root: str) -> None:
    # Ensure standard symlinks when official packages did not create them in
    # the filtered extraction order.
    links = {
        "bin": "usr/bin",
        "sbin": "usr/sbin",
        "lib": "usr/lib",
        "lib64": "usr/lib64",
    }
    for name, target in links.items():
        p = os.path.join(root, name)
        if not os.path.lexists(p):
            os.symlink(target, p)
    # Debian/Ubuntu usrmerge provides /lib/aarch64-linux-gnu.
    triplet = os.path.join(root, "lib", "aarch64-linux-gnu")
    # Ubuntu mawk 的 /usr/bin/awk 由 postinst 的 update-alternatives 建立;
    # 静态解包不跑 postinst, 手工补两条链接 (与官方 rootfs 布局一致):
    #   /usr/bin/awk -> /etc/alternatives/awk -> /usr/bin/mawk
    if os.path.isfile(os.path.join(root, "usr", "bin", "mawk")):
        os.makedirs(os.path.join(root, "etc", "alternatives"), exist_ok=True)
        alt = os.path.join(root, "etc", "alternatives", "awk")
        if not os.path.lexists(alt):
            os.symlink("/usr/bin/mawk", alt)
        DEB_MODES["etc/alternatives/awk"] = 0o777
        aw = os.path.join(root, "usr", "bin", "awk")
        if not os.path.lexists(aw):
            os.symlink("/etc/alternatives/awk", aw)
        DEB_MODES["usr/bin/awk"] = 0o777
    usr_triplet = os.path.join(root, "usr", "lib", "aarch64-linux-gnu")
    if os.path.isdir(usr_triplet) and not os.path.lexists(triplet):
        # lib 可能已是 -> usr/lib 的符号链接，此时 aarch64-linux-gnu 已随
        # usr/lib 存在，无需再建；只有 lib 是真实目录才补这条链接。
        lib_dir = os.path.dirname(triplet)
        if os.path.isdir(lib_dir) and not os.path.islink(lib_dir):
            os.makedirs(lib_dir, exist_ok=True)
            os.symlink("../usr/lib/aarch64-linux-gnu", triplet)


def patch_ensurepip(root: str) -> None:
    """给 Ubuntu ensurepip 的 pip 引导加 --no-compile 与 -B，根治标准 venv 超时。

    `python3 -m venv` 默认经 ensurepip 在子进程里 `runpy.run_module("pip")` 装 pip
    wheel（505 个 .py）。双重编译开销在 ukernel A64 解释器下拖垮 venv 初始化：
      1) pip install 逐文件 compileall 生成 505 个 .pyc → 官方 --no-compile 跳过；
      2) pip 子进程 import 505 个模块时 Python 逐个写 .pyc → 解释器 `-B` 跳过。
    注意 venv 用 `-Im ensurepip` 启动（隐含 -E 忽略 PYTHON* 环境变量），
    所以 PYTHONDONTWRITEBYTECODE 无效，必须在 _run_pip 的 cmd 里直接加 -B；
    -B 是解释器标志，不受 -I/-E 影响。功能完全等价：安装结果相同，
    首次运行按需生成 .pyc，仅把编译开销从安装期移到使用时。
    """
    p = os.path.join(root, "usr/lib/python3.12/ensurepip/__init__.py")
    if not os.path.isfile(p):
        return
    with open(p, "r", encoding="utf-8") as f:
        s = f.read()
    changed = False
    old = 'args = ["install", "--no-cache-dir", "--no-index", "--find-links", tmpdir]'
    new = 'args = ["install", "--no-cache-dir", "--no-index", "--find-links", tmpdir, "--no-compile"]'
    if old in s and "--no-compile" not in s:
        s = s.replace(old, new, 1)
        changed = True
    old_cmd = "    cmd = [\n        sys.executable,\n        '-W',"
    new_cmd = "    cmd = [\n        sys.executable,\n        '-B',\n        '-W',"
    if old_cmd in s and "'-B'" not in s:
        s = s.replace(old_cmd, new_cmd, 1)
        changed = True
    if changed:
        with open(p, "w", encoding="utf-8") as f:
            f.write(s)
        log("patched ensurepip: pip install --no-compile + interpreter -B")


def patch_venv(root: str) -> None:
    """完整 venv 超时根治: _setup_pip 直接解包 bundled wheel, 跳过 ensurepip 多层子进程。

    `python3 -m venv <dir>` (带 pip) 在 A64 解释器下 >600s 超时，三层 Python 进程
    (venv -> ensurepip -> pip install 505 文件) 的重复解释吞吐叠加，省一层 fork
    收益可忽略。bundled wheel (pip-24.0 / setuptools-68.1.2) 本身是纯 Python
    py2.py3-none-any，直接 zipfile 解包到 site-packages 并按 dist-info 的
    entry_points.txt 生成 console_scripts，产物布局与标准 ensurepip 完全一致
    (dist-info + bin/pip*)；本地实测 95.68s vs >600s，6 倍提速。
    wheel 缺失时回退标准 ensurepip 子进程链，功能不降级。
    """
    p = os.path.join(root, "usr/lib/python3.12/venv/__init__.py")
    if not os.path.isfile(p):
        return
    with open(p, "r", encoding="utf-8") as f:
        s = f.read()
    if "_fastboot_pip" in s:
        return
    old = ("        try:\n"
           "            self._call_new_python(context, '-m', 'ensurepip', '--upgrade',\n"
           "                                  '--default-pip', stderr=subprocess.STDOUT)")
    new = "        try:\n            self._fastboot_pip(context)"
    if old not in s:
        log("WARNING: venv _setup_pip anchor not found, skip patch_venv")
        return
    s = s.replace(old, new, 1)
    anchor = "    def _setup_pip(self, context):"
    method = '''    def _fastboot_pip(self, context):
        """UBUNTU-FASTBOOT: 直接解包 bundled wheel 安装 pip, 避免多层 guest fork
        与 pip install 的解释吞吐; 产物布局与标准 ensurepip 一致。"""
        import zipfile, configparser
        wdir = "/usr/share/python-wheels"
        wheels = ("pip-24.0-py3-none-any.whl",
                  "setuptools-68.1.2-py3-none-any.whl")
        if not all(os.path.isfile(os.path.join(wdir, w)) for w in wheels):
            self._call_new_python(context, '-m', 'ensurepip', '--upgrade',
                                  '--default-pip', stderr=subprocess.STDOUT)
            return
        sp = context.lib_path
        os.makedirs(sp, exist_ok=True)
        for w in wheels:
            with zipfile.ZipFile(os.path.join(wdir, w)) as z:
                for m in z.infolist():
                    if m.filename.endswith("/") or ".data/scripts/" in m.filename:
                        continue
                    z.extract(m, sp)
                ep = [n for n in z.namelist()
                      if n.endswith(".dist-info/entry_points.txt")]
                if ep:
                    cfg = configparser.ConfigParser()
                    cfg.read_string(z.read(ep[0]).decode("utf-8"))
                    if cfg.has_section("console_scripts"):
                        for name, target in cfg.items("console_scripts"):
                            mod, func = target.split(":", 1)
                            script = os.path.join(context.bin_path, name)
                            with open(script, "w", encoding="utf-8") as f:
                                f.write("#!" + context.env_exe + "\\n"
                                        "import sys\\n"
                                        "from " + mod + " import " + func + "\\n"
                                        "if __name__ == '__main__':\\n"
                                        "    sys.exit(" + func + "())\\n")
                            os.chmod(script, 0o755)

'''
    s = s.replace(anchor, method + anchor, 1)
    with open(p, "w", encoding="utf-8") as f:
        f.write(s)
    log("patched venv: _setup_pip fastboot wheel 解包 (跳过 ensurepip 多层子进程)")


def make_tar(root: str, out: str) -> None:
    os.makedirs(os.path.dirname(out), exist_ok=True)
    tmp = out + ".tmp"
    with tarfile.open(tmp, "w:gz", compresslevel=9) as tf:
        # Add directories first, then sorted files/links for reproducibility.
        def add_path(fs_path: str, arcname: str) -> None:
            st = os.lstat(fs_path)
            ti = tarfile.TarInfo(arcname.replace("\\", "/"))
            ti.mtime = 0
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = "root"
            # Windows st_mode 不保留 Unix 执行位；优先用 deb 原始 mode，
            # 脚本生成的文件 (配置/状态) 按路径规则兜底 0644/0755。
            mode = DEB_MODES.get(arcname.replace("\\", "/"))
            if mode is None:
                mode = 0o755 if os.path.isdir(fs_path) and not os.path.islink(fs_path) else 0o644
            ti.mode = mode
            if arcname.replace("\\", "/").rstrip("/") == "tmp" and os.path.isdir(fs_path) and not os.path.islink(fs_path):
                ti.mode = 0o1777  # 标准 Ubuntu /tmp sticky
            if os.path.isdir(fs_path) and not os.path.islink(fs_path):
                ti.type = tarfile.DIRTYPE
                tf.addfile(ti)
                for child in sorted(os.listdir(fs_path)):
                    add_path(os.path.join(fs_path, child), arcname + "/" + child)
            elif os.path.islink(fs_path):
                ti.type = tarfile.SYMTYPE
                ti.linkname = os.readlink(fs_path)
                tf.addfile(ti)
            elif os.path.isfile(fs_path):
                ti.size = st.st_size
                with open(fs_path, "rb") as f:
                    tf.addfile(ti, f)
        for child in sorted(os.listdir(root)):
            add_path(os.path.join(root, child), child)
    os.replace(tmp, out)


def main() -> int:
    ap = argparse.ArgumentParser()
    # 🔴 输出名不带 .gz 后缀：AGP 会对 assets/*.tar.gz 自动 gunzip 成纯 tar
    #    （本资产 25.8MB gzip -> 93MB 纯 tar），导致 APK 暴涨。命名 .pkg 后 AGP
    #    原样打包 gzip 流，busybox `tar xf` 按魔数识别 gzip，运行时不受影响。
    ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "..",
                                                  "app/src/main/assets/ukernel/userspace/ubuntu2404.pkg"))
    ap.add_argument("--cache", default=os.path.join(os.path.dirname(__file__), "..", "build", "ubuntu-pkg-cache"))
    ap.add_argument("--work", default=os.path.join(os.path.dirname(__file__), "..", "build", "ubuntu-pkg-root"))
    ap.add_argument("--keep-work", action="store_true")
    args = ap.parse_args()
    out = os.path.abspath(args.out)
    cache = os.path.abspath(args.cache)
    work = os.path.abspath(args.work)
    os.makedirs(cache, exist_ok=True)

    log(f"Fetching Ubuntu {SUITE} {ARCH} package indexes from {MIRROR}")
    index: Dict[str, Package] = {}
    for comp in COMPONENTS:
        url = f"{MIRROR}/dists/{SUITE}/{comp}/binary-{ARCH}/Packages.gz"
        cache_file = os.path.join(cache, f"Packages-{comp}.gz")
        data = http_get(url, cache_file)
        index.update(parse_packages_index(data))
        log(f"  {comp}: {len(index)} index entries merged")

    packages = resolve(SEED_PACKAGES, index)
    log(f"Resolved {len(packages)} packages: " + ", ".join(p.name for p in packages))
    if os.path.exists(work):
        shutil.rmtree(work)
    os.makedirs(work)
    controls: Dict[str, str] = {}
    DEB_MODES.clear()
    PKG_FILES.clear()
    for i, pkg in enumerate(packages, 1):
        deb_cache = os.path.join(cache, "debs", os.path.basename(pkg.filename))
        data = http_get(pkg.url, deb_cache)
        got = hashlib.sha256(data).hexdigest()
        if pkg.sha256 and got != pkg.sha256:
            raise RuntimeError(f"SHA256 mismatch for {pkg.name}: expected {pkg.sha256}, got {got}")
        with tempfile.NamedTemporaryFile(suffix=".deb", delete=False) as tf:
            tf.write(data); deb = tf.name
        try:
            ctrl: List[Tuple[Optional[Package], str]] = []
            extract_deb(deb, work, ctrl, pkg.name)
            for _, text in ctrl:
                m = re.search(r"^Package:\s*(\S+)", text, re.M)
                if m:
                    controls[m.group(1)] = text
        finally:
            os.unlink(deb)
        if i % 10 == 0 or i == len(packages):
            log(f"  extracted {i}/{len(packages)}")
    normalize_root(work)
    patch_ensurepip(work)
    patch_venv(work)
    write_apt_config(work, MIRROR)
    write_runtime_views(work)
    build_status(packages, controls, work)
    make_tar(work, out)
    size = os.path.getsize(out)
    log(f"WROTE {out} ({size/1024/1024:.2f} MiB)")
    if not args.keep_work:
        shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
