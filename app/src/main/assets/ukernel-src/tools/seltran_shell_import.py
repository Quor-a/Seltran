#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""seltran_shell_import.py — 第十五阶段切片 E: Seltran shell 分离合并。

岡田拍板 (2026-12-28): 「GPL保留而且是同一个项目，仍然同声明，
许可仍然是Seltran」。据此把上游 shell 子树逐字节同步进本树分离目录
seltran-shell/ (不混入 src/), 许可文件同步到树根, 并以
seltran-shell/MANIFEST.sha256 钉住每一文件的哈希, 使打包后无上游
在场也能机检「未改一字、声明未剥」。

同步范围 (上游 -> 本树, 逐字节 verbatim):
  app/src/main/java/com/seltran/shell/**        -> seltran-shell/同路径
  app/src/main/assets/seltranshell/*            -> seltran-shell/同路径
  LICENSE                                       -> LICENSE (树根)
  LICENSES/*                                    -> LICENSES/*
  LICENSE-SCOPE.md                              -> LICENSE-SCOPE.md
  THIRD-PARTY-NOTICES.md                        -> THIRD-PARTY-NOTICES.md

用法:
  --sync [--upstream DIR]  从上游 (默认 ../seltran-upstream) 同步并重写清单
  --check                  只验本树: 清单哈希/文件集/LICENSE 一致性 (门禁)
上游 shell 文件无逐文件 SPDX/版权头 (2026-12-28 核对), GPL 声明在
LICENSE + LICENSE-SCOPE.md 第 1 条 (app/src/main/java/com/seltran/**
为 GPL-3.0-or-later); 同步不增删任何声明。
"""
import hashlib
import json
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHELL_DIR = os.path.join(ROOT, "seltran-shell")
MANIFEST = os.path.join(SHELL_DIR, "MANIFEST.sha256")
PROVENANCE = os.path.join(SHELL_DIR, "PROVENANCE.json")
# 本树自有文件 (非上游 verbatim, 不进清单)
LOCAL_FILES = {"seltran-shell/README.md", "seltran-shell/MANIFEST.sha256",
               "seltran-shell/PROVENANCE.json"}
TREES = ["app/src/main/java/com/seltran/shell",
         "app/src/main/assets/seltranshell"]
ROOT_FILES = ["LICENSE", "LICENSE-SCOPE.md", "THIRD-PARTY-NOTICES.md"]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def rel_files(base, sub):
    out = []
    for dirpath, _dirs, names in os.walk(os.path.join(base, sub)):
        for n in sorted(names):
            out.append(os.path.relpath(os.path.join(dirpath, n), base))
    return sorted(out)


def synced_relpaths(upstream):
    rels = []
    for t in TREES:
        rels += ["seltran-shell/" + r for r in rel_files(upstream, t)]
    rels += ROOT_FILES
    rels += ["LICENSES/" + n for n in
             sorted(os.listdir(os.path.join(upstream, "LICENSES")))]
    return sorted(rels)


def upstream_path(upstream, rel):
    if rel.startswith("seltran-shell/"):
        return os.path.join(upstream, rel[len("seltran-shell/"):])
    return os.path.join(upstream, rel)


def do_sync(upstream):
    if not os.path.isdir(os.path.join(upstream, TREES[0])):
        print("FAIL upstream shell tree missing: %s" % upstream)
        return 1
    # 清掉旧同步树 (保留本树自有 README), 再逐字节复制
    for t in TREES:
        dst = os.path.join(SHELL_DIR, t)
        if os.path.isdir(dst):
            shutil.rmtree(dst)
    rels = synced_relpaths(upstream)
    total = 0
    lines = []
    for rel in rels:
        src = upstream_path(upstream, rel)
        dst = os.path.join(ROOT, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copyfile(src, dst)
        total += os.path.getsize(dst)
        lines.append("%s  %s" % (sha256(dst), rel))
    os.makedirs(SHELL_DIR, exist_ok=True)
    with open(MANIFEST, "w", encoding="utf-8") as f:
        f.write("# Seltran shell 分离合并清单 (第十五阶段切片 E)\n")
        f.write("# 逐字节 verbatim 自 seltran-upstream; 校验: "
                "tools/seltran_shell_import.py --check\n")
        f.write("\n".join(lines) + "\n")
    shell_src = [r for r in rels if "/com/seltran/shell/" in r]
    prov = {
        "phase": "15E",
        "decision": "GPL保留而且是同一个项目，仍然同声明，许可仍然是Seltran",
        "license": "GPL-3.0-or-later",
        "upstream": "seltran-upstream (sibling checkout, not packaged)",
        "shell_source_files": len(shell_src),
        "shell_source_lines": sum(
            sum(1 for _ in open(os.path.join(ROOT, r), "rb"))
            for r in shell_src),
        "synced_files": len(rels),
        "synced_bytes": total,
        "trees": TREES,
        "root_license_files": ROOT_FILES + ["LICENSES/"],
        "per_file_headers": "none upstream; declaration in LICENSE + "
                            "LICENSE-SCOPE.md row 1, preserved verbatim",
    }
    with open(PROVENANCE, "w", encoding="utf-8") as f:
        json.dump(prov, f, ensure_ascii=False, indent=2, sort_keys=True)
        f.write("\n")
    print("synced %d files (%d bytes), shell sources %d files / %d lines"
          % (len(rels), total, prov["shell_source_files"],
             prov["shell_source_lines"]))
    return do_check()


def do_check():
    errs = []
    if not os.path.isfile(MANIFEST):
        print("FAIL manifest missing: %s" % MANIFEST)
        return 1
    entries = {}
    for line in open(MANIFEST, encoding="utf-8"):
        line = line.rstrip("\n")
        if not line or line.startswith("#"):
            continue
        digest, sep, rel = line.partition("  ")
        if not sep or len(digest) != 64:
            errs.append("bad manifest line: %r" % line)
            continue
        entries[rel] = digest
    for rel, digest in sorted(entries.items()):
        p = os.path.join(ROOT, rel)
        if not os.path.isfile(p):
            errs.append("missing %s" % rel)
        elif sha256(p) != digest:
            errs.append("hash drift %s" % rel)
    # 文件集: seltran-shell/ 下除本树自有文件外不得有清单外文件
    for dirpath, _dirs, names in os.walk(SHELL_DIR):
        for n in names:
            rel = os.path.relpath(os.path.join(dirpath, n), ROOT)
            if rel not in entries and rel not in LOCAL_FILES:
                errs.append("unlisted file %s" % rel)
    # LICENSE 按 Seltran: 树根 LICENSE 与 LICENSES/GPL-3.0.txt 同文
    lic = os.path.join(ROOT, "LICENSE")
    gpl = os.path.join(ROOT, "LICENSES", "GPL-3.0.txt")
    if not (os.path.isfile(lic) and os.path.isfile(gpl)):
        errs.append("LICENSE / LICENSES/GPL-3.0.txt missing")
    elif sha256(lic) != sha256(gpl):
        errs.append("LICENSE != LICENSES/GPL-3.0.txt")
    elif b"GNU GENERAL PUBLIC LICENSE" not in open(lic, "rb").read(200):
        errs.append("LICENSE is not GPL text")
    scope = os.path.join(ROOT, "LICENSE-SCOPE.md")
    if not os.path.isfile(scope) or \
            "GPL-3.0-or-later" not in open(scope, encoding="utf-8").read():
        errs.append("LICENSE-SCOPE.md missing GPL-3.0-or-later declaration")
    if errs:
        for e in errs:
            print("FAIL " + e)
        return 1
    print("seltran-shell check OK: %d files verbatim, LICENSE=GPL-3.0"
          % len(entries))
    return 0


if __name__ == "__main__":
    args = sys.argv[1:]
    if "--sync" in args:
        up = os.path.join(os.path.dirname(ROOT), "seltran-upstream")
        if "--upstream" in args:
            up = args[args.index("--upstream") + 1]
        sys.exit(do_sync(os.path.abspath(up)))
    sys.exit(do_check())
