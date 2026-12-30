#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""增量补齐 Android 12-17 真 AOSP 资产：
  1) 补缺代 API 32（android-12.1.0），复用现有 11 类 cap 的真实路径模板；
  2) 补 4 个缺失仓库（keymaster / security / update_engine / recovery）的
     可执行真源码，按总包 7 代钉版 commit 精提；
  3) 纳入总包 7代×10仓库 70 行 provenance（assets/aosp/provenance.csv），
     并把 generations.commits 扩展到全部 10 仓库。
所有文件内容 100% 来自 USTC AOSP 镜像 git show <commit>:<path>，原样保留、
钉版 commit+sha256；零手写。provenance 来自总包 SOURCES.csv 原样保留。
"""
import os, subprocess, hashlib, json, csv, io, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from importlib.machinery import SourceFileLoader

HERE = os.path.dirname(os.path.abspath(__file__))
base = SourceFileLoader("base", os.path.join(HERE, "fetch-aosp-exec.py")).load_module()
OUT, BASE = base.OUT, base.BASE
run, ensure_clone, fetch_ref = base.run, base.ensure_clone, base.fetch_ref

DL = os.path.join(base.ROOT, ".wb-tmp", "aosp-extra")
PROV = os.path.join(base.ROOT, ".wb-tmp", "a12-17", "sources.json")

# 总包 7 代（version -> api）
VER_API = {
    "android-12.0.0": 31, "android-12.1.0": 32, "android-13.0.0": 33,
    "android-14.0.0": 34, "android-15.0.0": 35, "android-16.0.0": 36,
    "android-17.0.0": 37,
}

# 4 个新仓库：总包项目名 -> (本地克隆名, USTC 仓库路径, cap, 真实源码路径)
# cap 归入语义对应的既有分类，消费层零改动（身份/请求/证明、AVB 验签、bootloader/安装包）
NEW_REPOS = {
    "platform/system/keymaster": (
        "keymaster", "platform/system/keymaster", "identity", [
            "android_keymaster/android_keymaster.cpp",
            "android_keymaster/keymaster_enforcement.cpp",
            "contexts/soft_keymaster_context.cpp",
            "include/keymaster/android_keymaster.h",
        ]),
    "platform/system/security": (
        "security", "platform/system/security", "identity", [
            "identity/Credential.cpp",
            "identity/CredentialStore.cpp",
            "keystore/keystore_cli_v2.cpp",
            "keystore/keystore_attestation_id.cpp",
            "keystore-engine/android_engine.cpp",
        ]),
    "platform/system/update_engine": (
        "update_engine", "platform/system/update_engine", "avb", [
            "aosp/boot_control_android.cc",
            "aosp/update_attempter_android.cc",
            "payload_consumer/payload_verifier.cc",
        ]),
    "platform/bootable/recovery": (
        "recovery", "platform/bootable/recovery", "bootloader", [
            "bootloader.h",
            "bootloader_message/bootloader_message.cpp",
            "install/install.cpp",
            "install/spl_check.cpp",
            "fastboot/fastboot.cpp",
        ]),
}

# API 32 复用现有 11 类路径模板所需的仓库克隆名映射（现有 .wb-tmp/aosp-dl 下）
API32_CLONES = {
    "kernel/common": "kernel_common",
    "platform/external/avb": "external_avb",
    "platform/frameworks/native": "frameworks_native",
    "platform/system/tools/aidl": "system_tools_aidl",
    "platform/bootable/recovery": "bootable_recovery",
    "platform/system/core": "system_core",
    "platform/system/extras": "system_extras",
    "platform/external/selinux": "external_selinux",
    "platform/build/soong": "build_soong",
}


def one(task):
    api, cap, repo, ref, commit, path, d, asset_name = task
    # 先只读 tree 判定路径是否真存在（不触发 blob 懒加载）
    e = run(["git", "cat-file", "-e", f"{commit}:{path}"], cwd=d, timeout=60)
    if e.returncode != 0:
        return {"status": "absent", "api": api, "repo": repo, "path": path}
    for attempt in range(8):
        r = run(["git", "show", f"{commit}:{path}"], cwd=d, timeout=240)
        if r.returncode == 0 and r.stdout:
            data = r.stdout
            rel = f"{api}/{cap}/{asset_name}"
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
    return {"status": "network_fail", "api": api, "repo": repo, "path": path}


def main():
    mpath = os.path.join(OUT, "manifest.json")
    m = json.load(open(mpath, encoding="utf-8"))
    have = {(x["api"], x["repo"], x["path"]) for x in m["files"]}
    prov = json.load(open(PROV, encoding="utf-8"))
    tasks = []

    # 1) 补齐 API 32：复用 api=31 的 11 类真实路径模板
    api31 = [x for x in m["files"] if x["api"] == 31]
    c32_cache = {}
    for x in api31:
        if (32, x["repo"], x["path"]) in have:
            continue
        name = API32_CLONES.get(x["repo"])
        if not name:
            print(f"  [skip-unknown-repo] {x['repo']}", flush=True)
            continue
        d = os.path.join(base.DL, name)
        # 总包 10 仓库内的用总包 android-12.1.0 commit（与 provenance 逐条对拍）；
        # 项目独有仓库（frameworks/native、system/tools/aidl、external/selinux、build/soong）
        # 用 USTC 真标签 fetch_ref 得到真实 commit。
        pc = next((p["commit"] for p in prov
                   if p["version"] == "android-12.1.0" and p["project"] == x["repo"]), None)
        if pc:
            commit = pc
        else:
            if name not in c32_cache:
                ref = "android12-5.10" if x["repo"] == "kernel/common" else "android-12.1.0_r27"
                c32_cache[name] = fetch_ref(d, ref)
            commit = c32_cache[name]
        e = run(["git", "cat-file", "-e", commit], cwd=d, timeout=60)
        if e.returncode != 0:
            subprocess.run(["git", "fetch", "--depth", "1", "origin", commit], cwd=d,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        # 沿用既有代命名：basename 唯一时用 basename，否则 path.replace('/','__')
        # 与 31/33..37 代 initboot/main.c 的 drivers__base__firmware_loader__main.c / init__main.c 一致
        asset_name = os.path.basename(x["path"]) if os.path.basename(x["asset"]) == os.path.basename(x["path"]) else x["asset"].split("/", 2)[2]
        tasks.append((32, x["cap"], x["repo"], x["ref"], commit, x["path"], d, asset_name))

    # 2) 补齐 4 个新仓库 × 7 代
    clones = {}
    for project, (name, url, cap, paths) in NEW_REPOS.items():
        d = os.path.join(DL, name)
        if not os.path.isdir(os.path.join(d, ".git")):
            os.makedirs(DL, exist_ok=True)
            r = subprocess.run(["git", "clone", "--depth", "1", "--filter=blob:none",
                                "--no-checkout", f"{BASE}/{url}.git", d],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            if r.returncode != 0:
                raise RuntimeError(f"clone fail {name}: {r.stderr.decode(errors='replace')[-300:]}")
        clones[project] = d
        for p in prov:
            if p["project"] != project:
                continue
            api = VER_API.get(p["version"])
            if api is None:
                continue
            for path in paths:
                if (api, project, path) in have:
                    continue
                tasks.append((api, cap, project, p["ref"], p["commit"], path, d, os.path.basename(path)))

    print(f"[tasks] {len(tasks)} files", flush=True)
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

    # 3) 去重排序 + 重算代统计 + 扩展 generations.commits 到 10 仓库
    m["files"].sort(key=lambda x: (x["api"], x["cap"], x["path"]))
    seen, uniq = set(), []
    for x in m["files"]:
        k = (x["api"], x["repo"], x["path"])
        if k in seen:
            continue
        seen.add(k)
        uniq.append(x)
    m["files"] = uniq

    # 生成 API 32 generation 条目（插在 31 与 33 之间）
    if not any(g["api"] == 32 for g in m["generations"]):
        g32 = {"api": 32, "android": "12.1", "kernel_branch": "android12-5.10",
               "platform_tag": "android-12.1.0_r27", "commits": {},
               "file_count": 0, "bytes": 0}
        idx = next(i for i, g in enumerate(m["generations"]) if g["api"] == 31)
        m["generations"].insert(idx + 1, g32)
        m["generations"].sort(key=lambda g: g["api"])

    # generations.commits 扩展到总包 10 仓库（USTC 镜像实际 commit 优先，缺失用总包钉版）
    for g in m["generations"]:
        ver = next((v for v, a in VER_API.items() if a == g["api"]), None)
        commits = dict(g["commits"])
        if ver:
            for p in prov:
                if p["version"] == ver:
                    commits[p["project"]] = p["commit"]
        g["commits"] = commits
        g["file_count"] = 0
        g["bytes"] = 0
    for x in m["files"]:
        g = next(y for y in m["generations"] if y["api"] == x["api"])
        g["file_count"] += 1
        g["bytes"] += x["bytes"]

    m["note"] = ("真实 AOSP 文件，git show <commit>:<path> 精提原样保留、钉版 commit+sha256；"
                 "零手写。含 Android 12.0.0–17.0.0 七代（API 31–37）、完整 root / init-boot 引导 / "
                 "模块加载 / 构建系统 / 身份证明材料 / SELinux 可执行机制 / keymaster / security / "
                 "update_engine / recovery；来源证明见 provenance.csv（7代×10仓库 70 行钉版）。")
    json.dump(m, open(mpath, "w", encoding="utf-8"), ensure_ascii=False, indent=2)

    # 4) 原样纳入总包 provenance.csv（7代×10仓库 70 行）
    cols = ["version", "component", "project", "repo_url", "mirror_url", "ref_kind",
            "ref", "commit", "commit_date", "fetch_time_utc", "archive_path", "status"]
    with open(os.path.join(OUT, "provenance.csv"), "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for p in prov:
            w.writerow({k: p.get(k, "") for k in cols})

    print(f"=== 新增 {added} / 总 {len(m['files'])} 文件, "
          f"{sum(x['bytes'] for x in m['files'])} bytes, "
          f"{len(m['generations'])} 代, provenance {len(prov)} 行 ===", flush=True)


if __name__ == "__main__":
    main()
