#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""distro_phase20.py — 发行版专线第三轮组装: tmux + vulkaninfo/mesa 入树。

复用 tools/distro_closure_phase19.py 的官方源哈希链闭包引擎
(Release->Packages.gz->逐包 SHA256 / APKINDEX C: 校验), 只换根集合:
  * debian/ubuntu: tmux, vulkan-tools (vulkaninfo), mesa-vulkan-drivers
    (lavapipe swrast ICD), mesa-utils (glxinfo/es2_info), libvulkan1
    (loader)。mesa 驱动依赖链 (libdrm/libx11 等) 由闭包自动带入。
  * alpine: tmux, vulkan-tools, mesa-vulkan-swrast, mesa-gl,
    vulkan-loader。
rootfs 只作文件来源; 工具在场 != GPU 可用 (claim=implemented∩host,
guest 内 vulkaninfo 真跑结果由 tests/distro_phase20_check.py 验收,
无 ICD/无设备时如实登记不冒充)。
幂等: 已装满足者跳过。manifest 写 build/rootfs-cache/phase20/manifest.json。
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import distro_closure_phase19 as dc

dc.DEB_ROOTS = {
    "debian": ["tmux", "vulkan-tools", "mesa-vulkan-drivers",
               "mesa-utils", "libvulkan1", "ncurses-base",
               "diffutils"],
    "ubuntu": ["tmux", "vulkan-tools", "mesa-vulkan-drivers",
               "mesa-utils", "libvulkan1", "ncurses-base"],
}
# Ubuntu vulkan-tools/mesa-utils 在 universe 组件 (main 无此包,
# phase20 实测 unresolved); 同哈希链取 universe 索引。
dc.DEB_SUITES = {
    "debian": dc.DEB_SUITES["debian"],
    "ubuntu": dc.DEB_SUITES["ubuntu"] + [
        ("noble", "https://ports.ubuntu.com/ubuntu-ports", "universe"),
        ("noble-updates", "https://ports.ubuntu.com/ubuntu-ports",
         "universe"),
        ("noble-security", "https://ports.ubuntu.com/ubuntu-ports",
         "universe"),
    ],
}
dc.APK_ROOT_CANDIDATES = [["tmux"], ["vulkan-tools"],
                          ["mesa-vulkan-swrast"], ["mesa-gl"],
                          ["vulkan-loader"], ["mesa-egl"],
                          ["mesa-gbm"]]


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--distro", choices=["debian", "ubuntu", "alpine",
                                         "all"], default="all")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--refresh", action="store_true")
    args = ap.parse_args()
    distros = ["debian", "ubuntu", "alpine"] if args.distro == "all" \
        else [args.distro]
    results, failed = {}, False
    for d in distros:
        try:
            r = dc.run_alpine(not args.dry_run, args.refresh) \
                if d == "alpine" else \
                dc.run_deb(d, not args.dry_run, args.refresh)
        except Exception as exc:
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
    outdir = os.path.join(dc.ROOT, "build", "rootfs-cache", "phase20")
    os.makedirs(outdir, exist_ok=True)
    manifest = os.path.join(outdir, "manifest.json")
    if os.path.exists(manifest):
        try:
            prev = json.load(open(manifest))
        except ValueError:
            prev = {}
        for d, r in prev.items():
            results.setdefault(d, r)
        for d, r in results.items():
            old = {p["package"]: p for p in
                   prev.get(d, {}).get("packages_cumulative")
                   or prev.get(d, {}).get("packages", [])}
            for p in r.get("packages", []):
                old[p["package"]] = p
            r["packages_cumulative"] = [old[k] for k in sorted(old)]
    with open(manifest, "w") as f:
        json.dump(results, f, indent=2, sort_keys=True,
                  ensure_ascii=False)
    print("manifest:", manifest)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
