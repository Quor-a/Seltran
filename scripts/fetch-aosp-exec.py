#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""下载真实 AOSP Android 12-17 可执行工具/真内核/真源码/身份证明材料并分离钉版。
所有文件内容 100% 来自 USTC AOSP 镜像 git show <commit>:<path>，原样保留、
钉版 commit+sha256；零手写。并行逐文件懒加载，失败重试。
"""
import os, subprocess, hashlib, json, time
from concurrent.futures import ThreadPoolExecutor, as_completed

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DL = os.path.join(ROOT, ".wb-tmp", "aosp-dl")
OUT = os.path.join(ROOT, "app", "src", "main", "assets", "aosp")
BASE = "https://mirrors.ustc.edu.cn/aosp"

GENS = [
    (31, "12", "android12-5.10", "android-12.0.0_r9"),
    (33, "13", "android13-5.15", "android-13.0.0_r9"),
    (34, "14", "android14-6.1",  "android-14.0.0_r9"),
    (35, "15", "android15-6.6",  "android-15.0.0_r9"),
    (36, "16", "android16-6.12", "android-16.0.0_r4"),
    (37, "17", "android17-6.18", "android-17.0.0_r2"),
]

REPOS = {
    "kernel_common": {
        "url": "kernel/common", "ref": "kernel_branch",
        "files": {
            "kernel": [
                "drivers/android/binder.c", "drivers/md/dm-verity-target.c",
                "kernel/module/signing.c", "kernel/seccomp.c",
                "arch/arm64/configs/gki_defconfig",
            ],
            "identity": ["certs/blacklist_hashes.c"],
        },
    },
    "external_avb": {
        "url": "platform/external/avb", "ref": "platform_tag",
        "files": {
            "avb": [
                "avbtool.py", "libavb/avb_slot_verify.c", "libavb/avb_vbmeta_image.h",
                "libavb/avb_rsa.c", "libavb/avb_crypto.c", "libavb/avb_hashtree_descriptor.c",
                "boot_control/boot_control_avb.c",
            ],
            "identity": ["examples/cert/avb_cert_slot_verify.c"],
        },
    },
    "frameworks_native": {
        "url": "platform/frameworks/native", "ref": "platform_tag",
        "files": {
            "binder": [
                "libs/binder/IPCThreadState.cpp", "libs/binder/Parcel.cpp",
                "libs/binder/ProcessState.cpp", "libs/binder/IServiceManager.cpp",
                "libs/binder/include/binder/IBinder.h",
            ],
        },
    },
    "system_tools_aidl": {
        "url": "platform/system/tools/aidl", "ref": "platform_tag",
        "files": {"aidl": ["aidl.cpp", "aidl_to_cpp.cpp"]},
    },
    "bootable_recovery": {
        "url": "platform/bootable/recovery", "ref": "platform_tag",
        "files": {
            "bootloader": [
                "bootloader.h", "bootloader_message/bootloader_message.cpp",
                "install/spl_check.cpp",
            ],
        },
    },
    "system_core": {
        "url": "platform/system/core", "ref": "platform_tag",
        "files": {
            "bootloader": ["fs_mgr/fs_mgr_avb.cpp"],
            "identity": [
                "rootdir/avb/q-developer-gsi.avbpubkey",
                "rootdir/avb/r-developer-gsi.avbpubkey",
                "rootdir/avb/s-developer-gsi.avbpubkey",
            ],
        },
    },
}


def run(cmd, cwd=None, timeout=300):
    return subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=timeout)


def ensure_clone(name, url):
    d = os.path.join(DL, name)
    if os.path.isdir(os.path.join(d, ".git")):
        return d
    os.makedirs(DL, exist_ok=True)
    print(f"[clone] {name}", flush=True)
    r = run(["git", "clone", "--depth", "1", "--filter=blob:none",
             "--no-checkout", f"{BASE}/{url}.git", d])
    if r.returncode != 0:
        raise RuntimeError(f"clone fail {name}: {r.stderr.decode(errors='replace')[-400:]}")
    return d


def fetch_ref(d, ref):
    # 优先用已 fetch 的 refs/aosp/<ref>
    r0 = run(["git", "rev-parse", f"refs/aosp/{ref}"], cwd=d)
    if r0.returncode == 0 and r0.stdout.strip():
        return r0.stdout.decode().strip()
    r = run(["git", "fetch", "--depth", "1", "origin", ref], cwd=d)
    if r.returncode != 0:
        raise RuntimeError(f"fetch fail {d}:{ref}: {r.stderr.decode(errors='replace')[-300:]}")
    return run(["git", "rev-parse", "FETCH_HEAD"], cwd=d).stdout.decode().strip()


def one(task):
    api, cap, name, repo, ref, commit, path, d = task
    for attempt in range(4):
        r = run(["git", "show", f"{commit}:{path}"], cwd=d, timeout=180)
        if r.returncode == 0 and r.stdout:
            data = r.stdout
            rel = f"{api}/{cap}/{os.path.basename(path)}"
            dst = os.path.join(OUT, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(dst, "wb") as f:
                f.write(data)
            return {
                "api": api, "cap": cap, "repo": repo, "ref": ref,
                "commit": commit, "path": path, "asset": rel,
                "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data),
            }
        time.sleep(1 + attempt)
    return {"api": api, "cap": cap, "repo": repo, "ref": ref, "commit": commit,
            "path": path, "status": "absent_or_fail"}


def main():
    clones = {name: ensure_clone(name, cfg["url"]) for name, cfg in REPOS.items()}
    tasks, commits_by_gen = [], {}
    for api, ver, kbranch, ptag in GENS:
        commits_by_gen[api] = {"api": api, "android": ver, "kernel_branch": kbranch,
                               "platform_tag": ptag, "commits": {}, "file_count": 0, "bytes": 0}
        for name, cfg in REPOS.items():
            d = clones[name]
            ref = kbranch if cfg["ref"] == "kernel_branch" else ptag
            commit = fetch_ref(d, ref)
            commits_by_gen[api]["commits"][name] = commit
            for cap, paths in cfg["files"].items():
                for path in paths:
                    tasks.append((api, cap, name, cfg["url"], ref, commit, path, d))
    print(f"[tasks] {len(tasks)} files across {len(GENS)} gens", flush=True)

    files = []
    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = [ex.submit(one, t) for t in tasks]
        for i, fut in enumerate(as_completed(futs), 1):
            r = fut.result()
            if "sha256" in r:
                files.append(r)
                g = commits_by_gen[r["api"]]
                g["file_count"] += 1
                g["bytes"] += r["bytes"]
            else:
                print(f"  [skip] api{r['api']} {r['repo']}:{r['path']}", flush=True)
            if i % 25 == 0:
                print(f"  [progress] {i}/{len(tasks)} ok={len(files)}", flush=True)

    files.sort(key=lambda x: (x["api"], x["cap"], x["path"]))
    manifest = {
        "source": BASE,
        "note": "真实 AOSP 文件，git show <commit>:<path> 精提原样保留、钉版 commit+sha256；零手写",
        "generations": [commits_by_gen[g[0]] for g in GENS],
        "files": files,
    }
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    print(f"=== TOTAL {len(files)}/{len(tasks)} files, "
          f"{sum(x['bytes'] for x in files)} bytes ===", flush=True)


if __name__ == "__main__":
    main()
