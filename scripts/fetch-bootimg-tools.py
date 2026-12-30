#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""真下载 Android 12-17 的 boot image header + mkbootimg/unpack/repack 官方工具，
补齐 assets/aosp/<api>/bootimg/ 并同步进 manifest.json 与 provenance.csv。

来源：tuna AOSP 镜像 platform/system/tools/mkbootimg，按各代真实 tag 精提
      git show <commit>:<path>，原样保留、钉版 commit+sha256；零手写。
这是 boot / init_boot / vendor_boot 分区解析与修补的真实官方锚点
（boot_img_hdr_v0..v4、vendor_boot_img_hdr_v3/v4、vendor_ramdisk_table_entry_v4）。
"""
import os, subprocess, hashlib, json, csv, shutil, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ASSET = os.path.join(ROOT, "app", "src", "main", "assets", "aosp")
DL = os.path.join(ROOT, ".wb-tmp", "bootimg-dl")
REPO_URL = "https://mirrors.tuna.tsinghua.edu.cn/git/AOSP/platform/system/tools/mkbootimg.git"
REPO = "platform/system/tools/mkbootimg"

GEN = [
    (31, "android-12.0.0_r9"),
    (32, "android-12.1.0_r27"),
    (33, "android-13.0.0_r9"),
    (34, "android-14.0.0_r9"),
    (35, "android-15.0.0_r9"),
    (36, "android-16.0.0_r4"),
    (37, "android-17.0.0_r2"),
]

# (仓库内真实路径, 资产子目录名)
FILES = [
    ("include/bootimg/bootimg.h", "bootimg.h"),
    ("mkbootimg.py", "mkbootimg.py"),
    ("unpack_bootimg.py", "unpack_bootimg.py"),
    ("repack_bootimg.py", "repack_bootimg.py"),
]


def run(cmd, cwd=None):
    p = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if p.returncode != 0:
        raise RuntimeError(" ".join(cmd) + "\n" + p.stderr.decode("utf-8", "replace"))
    return p.stdout


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def main():
    os.makedirs(DL, exist_ok=True)
    manifest_path = os.path.join(ASSET, "manifest.json")
    prov_path = os.path.join(ASSET, "provenance.csv")
    manifest = json.load(open(manifest_path, encoding="utf-8"))
    existing = {(f["asset"]) for f in manifest["files"]}

    # 保留已有 provenance 行，追加 bootimg 仓库行（去重）
    prov_lines = open(prov_path, encoding="utf-8").read().splitlines()
    header = prov_lines[0]
    prov_rows = [l for l in prov_lines[1:] if l.strip()]
    prov_keys = {tuple(l.split(",")[:2]) for l in prov_rows}

    added = 0
    for api, tag in GEN:
        clone = os.path.join(DL, "repo%d" % api)
        if not os.path.isdir(clone):
            run(["git", "clone", "--depth", "1", "--branch", tag,
                 "--single-branch", REPO_URL, clone])
        commit = run(["git", "rev-parse", "HEAD"], cwd=clone).decode().strip()
        for src, dst in FILES:
            rel = "%d/bootimg/%s" % (api, dst)
            data = run(["git", "show", "%s:%s" % (commit, src)], cwd=clone)
            full = os.path.join(ASSET, rel)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "wb") as f:
                f.write(data)
            h = sha256(data)
            n = len(data)
            if rel not in existing:
                manifest["files"].append({
                    "api": api, "cap": "bootimg", "repo": REPO, "ref": tag,
                    "commit": commit, "path": src, "asset": rel,
                    "sha256": h, "bytes": n,
                })
                existing.add(rel)
                added += 1
            # provenance 一行：version,component,project,repo_url,mirror_url,ref_kind,ref,commit,commit_date,fetch_time_utc,archive_path,status
            ver = {31:"android-12.0.0",32:"android-12.1.0",33:"android-13.0.0",
                   34:"android-14.0.0",35:"android-15.0.0",36:"android-16.0.0",
                   37:"android-17.0.0"}[api]
            pkey = (ver, "bootimg")
            if pkey not in prov_keys:
                cdate = run(["git", "show", "-s", "--format=%ci", commit], cwd=clone).decode().strip()
                ftime = subprocess.check_output(["date", "-u", "+%Y-%m-%dT%H:%M:%SZ"]).decode().strip()
                prov_rows.append(",".join([
                    ver, "bootimg", REPO,
                    "https://android.googlesource.com/" + REPO,
                    "https://mirrors.tuna.tsinghua.edu.cn/git/AOSP/" + REPO + ".git",
                    "tag", tag, commit, cdate, ftime,
                    ver + "/bootimg", "ok",
                ]))
                prov_keys.add(pkey)
        # 更新 generation 统计
        for g in manifest["generations"]:
            if g["api"] == api:
                g["file_count"] = sum(1 for f in manifest["files"] if f["api"] == api)
                g["bytes"] = sum(f["bytes"] for f in manifest["files"] if f["api"] == api)
        shutil.rmtree(clone, ignore_errors=True)
        print("API %d @ %s commit=%s -> 4 bootimg files" % (api, tag, commit[:12]))

    manifest["note"] = manifest["note"].replace(
        "完整 root / init-boot 引导", "boot image header v0-v4 + mkbootimg/unpack/repack / 完整 root / init-boot 引导")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
        f.write("\n")
    with open(prov_path, "w", encoding="utf-8") as f:
        f.write(header + "\n")
        for r in prov_rows:
            f.write(r + "\n")
    print("DONE: +%d manifest files, total=%d, provenance rows=%d" % (added, len(manifest["files"]), len(prov_rows)))


if __name__ == "__main__":
    main()
