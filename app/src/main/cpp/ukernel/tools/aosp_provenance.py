#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""AOSP provenance 版本过滤 (EXTERNAL-REPORT-BUGS phase1)。

外部 Seltran 报告: `bootchain provenance 16` 无匹配、
`bootchain provenance android-16.0.0` 返回全部 70 条,
与 `assets 36` 的 API 过滤口径不一致。本工具为本树同
口径模型/工具面: 过滤参数统一归一到 version 字段值
(android-X.Y.Z), 三种写法等价:
  16              -> android-16.0.0   (Android 主版本)
  36              -> android-16.0.0   (API 级别, 同 assets 口径)
  android-16      -> android-16.0.0
  android-16.0.0  -> android-16.0.0   (完整 version, 精确匹配)
  12.1 / android-12.1.0 -> android-12.1.0 (12L 特例)
无过滤参数返回全部; 未知过滤响亮无匹配 (exit 1),
不回落全量冒充匹配。只读 CSV, 不改文件。
"""
import csv
import sys

# API -> Android version (assets 过滤同口径, 12L=API32)
API_TO_VERSION = {
    31: "android-12.0.0", 32: "android-12.1.0",
    33: "android-13.0.0", 34: "android-14.0.0",
    35: "android-15.0.0", 36: "android-16.0.0",
    37: "android-17.0.0",
}
VERSIONS = sorted(set(API_TO_VERSION.values()))


def normalize(filt):
    """过滤参数 -> version 字段值; 未知返回 None。"""
    if filt is None:
        return None
    f = filt.strip().lower()
    if f in VERSIONS:
        return f
    if f.startswith("android-"):
        f = f[len("android-"):]
    parts = f.split(".")
    if not all(p.isdigit() for p in parts) or not parts:
        return None
    nums = [int(p) for p in parts]
    if len(nums) == 1:
        n = nums[0]
        if n in API_TO_VERSION:          # API 级别写法
            return API_TO_VERSION[n]
        cand = f"android-{n}.0.0"        # 主版本写法
        return cand if cand in VERSIONS else None
    if len(nums) == 2:
        cand = f"android-{nums[0]}.{nums[1]}.0"
        return cand if cand in VERSIONS else None
    if len(nums) == 3:
        cand = f"android-{nums[0]}.{nums[1]}.{nums[2]}"
        return cand if cand in VERSIONS else None
    return None


def filter_rows(rows, filt):
    """rows: dict 列表 (含 version 键)。返回 (匹配行, 归一值)。
    filt=None 全量; 未知过滤匹配为空且归一值 None。"""
    if filt is None:
        return list(rows), None
    want = normalize(filt)
    if want is None:
        return [], None
    return [r for r in rows if r.get("version") == want], want


def main(argv):
    if len(argv) < 2 or len(argv) > 3:
        print("usage: aosp_provenance.py PROVENANCE.csv [FILTER]",
              file=sys.stderr)
        return 2
    filt = argv[2] if len(argv) == 3 else None
    with open(argv[1], newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    matched, want = filter_rows(rows, filt)
    if filt is not None and want is None:
        print(f"provenance: no matching version: {filt} "
              f"(known: {' '.join(VERSIONS)})")
        return 1
    for r in matched:
        print(" ".join(f"{k}={r.get(k, '')}" for k in
                       ("version", "component", "project",
                        "ref", "commit", "status") if k in r))
    print(f"provenance: filter={filt or 'all'} "
          f"normalized={want or 'all'} matched={len(matched)} "
          f"total={len(rows)}")
    return 0 if matched else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
