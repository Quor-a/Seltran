#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""增量下载真实 AOSP Android 12-17 完整 root / init-boot 引导 / 模块加载 /
构建系统 / 身份证明材料并分离钉版；与既有 assets/aosp/manifest.json 合并。

所有文件内容 100% 来自 USTC AOSP 镜像 git show <commit>:<path>，原样保留、
钉版 commit+sha256；零手写。仅抓新增文件，不重下既有 164 项。
"""
import os, subprocess, hashlib, json, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from importlib.machinery import SourceFileLoader

HERE = os.path.dirname(os.path.abspath(__file__))
base = SourceFileLoader("base", os.path.join(HERE, "fetch-aosp-exec.py")).load_module()
DL, OUT, BASE, GENS = base.DL, base.OUT, base.BASE, base.GENS
run, ensure_clone, fetch_ref = base.run, base.ensure_clone, base.fetch_ref

# 新增仓库（按 6 代真标签）
NEW_REPOS = {
    "system_core": "platform/system/core",          # 已克隆
    "system_extras": "platform/system/extras",
    "external_selinux": "platform/external/selinux",
    "build_soong": "platform/build/soong",
}

# 每代真实路径（按代差异显式列出，绝不手写造路径）
def spec_for(api):
    mod_main = "kernel/module/main.c" if api >= 34 else "kernel/module.c"
    mod_sign = "kernel/module/signing.c" if api >= 34 else "kernel/module_signing.c"
    return {
        # 完整 root 链：su + capabilities + SELinux 域 + Linux capability/cred/setuid
        "root": [
            ("system_extras", "su/su.cpp"),
            ("system_core", "init/capabilities.cpp"),
            ("system_core", "init/selinux.cpp"),
            ("kernel_common", "security/commoncap.c"),
            ("kernel_common", "kernel/capability.c"),
            ("kernel_common", "kernel/cred.c"),
            ("kernel_common", "kernel/sys.c"),
            ("external_selinux", "libselinux/src/android/android.c"),
            ("external_selinux", "libselinux/src/avc.c"),
            ("external_selinux", "libselinux/include/selinux/selinux.h"),
        ],
        # init / boot 引导链 + 加载模块 + 启动脚本
        "initboot": [
            ("system_core", "init/main.cpp"),
            ("system_core", "init/first_stage_init.cpp"),
            ("system_core", "init/first_stage_mount.cpp"),
            ("system_core", "init/init.cpp"),
            ("system_core", "init/builtins.cpp"),
            ("system_core", "init/property_service.cpp"),
            ("system_core", "init/ueventd.cpp"),
            ("system_core", "rootdir/init.rc"),
            ("system_core", "rootdir/ueventd.rc"),
            ("system_core", "rootdir/init.zygote64.rc"),
            ("system_core", "bootstat/bootstat.cpp"),
            ("kernel_common", "init/main.c"),
            ("kernel_common", mod_main),
            ("kernel_common", mod_sign),
            ("kernel_common", "drivers/base/firmware_loader/main.c"),
        ],
        # 构建系统：让 AI 知道这个系统怎么造的
        "build": [
            ("build_soong", "soong_ui.bash"),
            ("build_soong", "soong.bash"),
            ("build_soong", "cmd/soong_build/main.go"),
            ("build_soong", "Android.bp"),
            ("build_soong", "root.bp"),
        ],
        # 分区：fstab 解析 / 动态分区 super / GPT·MBR / dm-linear
        "partition": [
            ("system_core", "fs_mgr/fs_mgr.cpp"),
            ("system_core", "fs_mgr/fs_mgr_dm_linear.cpp"),
            ("system_core", "libcutils/partition_utils.cpp"),
            ("system_core", "fastboot/super_flash_helper.cpp"),
            ("kernel_common", "block/partitions/efi.c"),
            ("kernel_common", "block/partitions/msdos.c"),
            ("kernel_common", "drivers/md/dm-linear.c"),
        ],
        # 身份 / 请求 / 证明补充
        "identity": [
            ("external_selinux", "libselinux/src/android/android_seapp.c"),
        ],
    }


def one(task):
    api, cap, name, repo, ref, commit, path, d = task
    # 先只读 tree 判定路径是否真存在（不触发 blob 懒加载）
    e = run(["git", "cat-file", "-e", f"{commit}:{path}"], cwd=d, timeout=60)
    if e.returncode != 0:
        return {"api": api, "cap": cap, "repo": repo, "ref": ref, "commit": commit,
                "path": path, "status": "truly_absent"}
    for attempt in range(8):
        r = run(["git", "show", f"{commit}:{path}"], cwd=d, timeout=240)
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
            "path": path, "status": "network_fail"}


def main():
    mpath = os.path.join(OUT, "manifest.json")
    m = json.load(open(mpath, encoding="utf-8"))
    have = {(x["api"], x["repo"], x["path"]) for x in m["files"]}

    clones = {name: ensure_clone(name, url) for name, url in NEW_REPOS.items()}
    # 复用已克隆的 kernel_common
    clones["kernel_common"] = os.path.join(DL, "kernel_common")
    url_of = {"kernel_common": "kernel/common"}
    url_of.update({k: v for k, v in NEW_REPOS.items()})
    ref_kind = {"kernel_common": "kernel_branch"}
    for k in NEW_REPOS:
        ref_kind[k] = "platform_tag"

    tasks, gen_commit = [], {}
    commit_cache = {}
    for api, ver, kbranch, ptag in GENS:
        # 以仓库名作键（不同仓库同一 tag 的 commit 不同，严禁用 tag 名作键）
        gc = {"api": api, "android": ver, "kernel_branch": kbranch, "platform_tag": ptag,
              "commits": {}, "file_count": 0, "bytes": 0}
        gen_commit[api] = gc
        for cap, entries in spec_for(api).items():
            for name, path in entries:
                d = clones[name]
                ref = kbranch if ref_kind[name] == "kernel_branch" else ptag
                key = (name, ref)
                if key not in commit_cache:
                    commit_cache[key] = fetch_ref(d, ref)
                commit = commit_cache[key]
                gc["commits"][name] = commit
                repo = url_of[name]
                if (api, repo, path) in have:
                    continue
                tasks.append((api, cap, name, repo, ref, commit, path, d))
    print(f"[new tasks] {len(tasks)} files across {len(GENS)} gens", flush=True)

    added = 0
    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = [ex.submit(one, t) for t in tasks]
        for i, fut in enumerate(as_completed(futs), 1):
            r = fut.result()
            if "sha256" in r:
                m["files"].append(r)
                added += 1
            else:
                print(f"  [skip] api{r['api']} {r['repo']}:{r['path']}", flush=True)
            if i % 25 == 0:
                print(f"  [progress] {i}/{len(tasks)} ok={added}", flush=True)

    # 重算代统计 + 去重 + 排序
    m["files"].sort(key=lambda x: (x["api"], x["cap"], x["path"]))
    seen = set()
    uniq = []
    for x in m["files"]:
        k = (x["api"], x["repo"], x["path"])
        if k in seen:
            continue
        seen.add(k)
        uniq.append(x)
    m["files"] = uniq
    for g in m["generations"]:
        g["file_count"] = 0
        g["bytes"] = 0
        g["commits"] = gen_commit[g["api"]]["commits"]
    for x in m["files"]:
        g = next(y for y in m["generations"] if y["api"] == x["api"])
        g["file_count"] += 1
        g["bytes"] += x["bytes"]
    m["note"] = ("真实 AOSP 文件，git show <commit>:<path> 精提原样保留、钉版 commit+sha256；"
                 "零手写。含完整 root / init-boot 引导 / 模块加载 / 构建系统 / 身份证明材料")
    json.dump(m, open(mpath, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print(f"=== 新增 {added} / 总 {len(m['files'])} 文件, "
          f"{sum(x['bytes'] for x in m['files'])} bytes ===", flush=True)


if __name__ == "__main__":
    main()
