#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""增量下载真实 AOSP Android 12-17 SELinux 可执行机制真文件并分离钉版。

内容 100% 来自 USTC AOSP 镜像 git show <commit>:<path>，原样保留、
钉版 commit+sha256；零手写。仅抓新增文件，不重下既有 manifest 项，
也不重复抓已以 root/identity 分类落地的同名真文件。
"""
import os, subprocess, hashlib, json, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from importlib.machinery import SourceFileLoader

HERE = os.path.dirname(os.path.abspath(__file__))
base = SourceFileLoader("base", os.path.join(HERE, "fetch-aosp-exec.py")).load_module()
DL, OUT, GENS = base.DL, base.OUT, base.GENS
run = base.run

# 每代真实路径（按代差异显式列出，绝不手写造路径）
def spec_for(api):
    return [
        # libselinux：配置 / 策略加载 / 上下文匹配 / restorecon / 标签 / AVC
        ("external_selinux", "libselinux/src/selinux_config.c"),
        ("external_selinux", "libselinux/src/load_policy.c"),
        ("external_selinux", "libselinux/src/matchpathcon.c"),
        ("external_selinux", "libselinux/src/selinux_restorecon.c"),
        ("external_selinux", "libselinux/src/label_file.c"),
        ("external_selinux", "libselinux/src/policy.h"),
        # 真实 SELinux 策略编译 / CIL 编译 / 状态工具
        ("external_selinux", "checkpolicy/checkpolicy.c"),
        ("external_selinux", "secilc/secilc.c"),
        ("external_selinux", "libsepol/src/kernel_to_cil.c"),
        ("external_selinux", "policycoreutils/sestatus/sestatus.c"),
        # 内核 LSM：hooks / AVC / selinuxfs / 策略库 / 访问决策服务
        ("kernel_common", "security/selinux/hooks.c"),
        ("kernel_common", "security/selinux/avc.c"),
        ("kernel_common", "security/selinux/selinuxfs.c"),
        ("kernel_common", "security/selinux/ss/policydb.c"),
        ("kernel_common", "security/selinux/ss/services.c"),
        ("kernel_common", "security/selinux/include/security.h"),
    ]

URL_OF = {"external_selinux": "platform/external/selinux",
          "kernel_common": "kernel/common"}


def one(task):
    api, name, repo, ref, commit, path, d = task
    for attempt in range(8):
        r = run(["git", "show", f"{commit}:{path}"], cwd=d, timeout=240)
        if r.returncode == 0 and r.stdout:
            data = r.stdout
            # 用完整 path 转唯一 asset 名，避免 libselinux/src/avc.c 与
            # security/selinux/avc.c 同名互覆（sha256 校验会fail的旧坑）
            flat = path.replace("/", "__")
            rel = f"{api}/selinux/{name}__{flat}"
            dst = os.path.join(OUT, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(dst, "wb") as f:
                f.write(data)
            return {
                "api": api, "cap": "selinux", "repo": repo, "ref": ref,
                "commit": commit, "path": path, "asset": rel,
                "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data),
            }
        time.sleep(1 + attempt)
    return {"api": api, "cap": "selinux", "repo": repo, "ref": ref,
            "commit": commit, "path": path, "status": "truly_absent_or_fail"}


def main():
    mpath = os.path.join(OUT, "manifest.json")
    m = json.load(open(mpath, encoding="utf-8"))
    have = {(x["api"], x["repo"], x["path"]) for x in m["files"]}

    clones = {
        "external_selinux": os.path.join(DL, "external_selinux"),
        "kernel_common": os.path.join(DL, "kernel_common"),
    }
    for name, d in clones.items():
        if not os.path.isdir(os.path.join(d, ".git")):
            raise RuntimeError(f"clone missing: {name} ({d})")

    tasks = []
    for g in m["generations"]:
        api = g["api"]
        for name, path in spec_for(api):
            commit = g["commits"].get(name)
            repo = URL_OF[name]
            ref = g["kernel_branch"] if name == "kernel_common" else g["platform_tag"]
            if (api, repo, path) in have:
                continue
            tasks.append((api, name, repo, ref, commit, path, clones[name]))
    print(f"[selinux new tasks] {len(tasks)} files across {len(GENS)} gens", flush=True)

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
    for x in m["files"]:
        g = next(y for y in m["generations"] if y["api"] == x["api"])
        g["file_count"] += 1
        g["bytes"] += x["bytes"]
    m["note"] = ("真实 AOSP 文件，git show <commit>:<path> 精提原样保留、钉版 commit+sha256；"
                 "零手写。含完整 root / init-boot 引导 / 模块加载 / 构建系统 / 身份证明材料 / "
                 "SELinux 可执行机制（libselinux + checkpolicy/secilc + 内核 LSM hooks/AVC/selinuxfs）")
    json.dump(m, open(mpath, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print(f"=== 新增 {added} / 总 {len(m['files'])} 文件, "
          f"{sum(x['bytes'] for x in m['files'])} bytes ===", flush=True)


if __name__ == "__main__":
    main()
