#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""sepolicy_mapping_fetch.py — sepolicy mapping 全矩阵下载钉版 (第五阶段切片 C)。

依据 batch-71 §2.3/§3: 映射三元组 (平台 tag, vendor sepolicy 版本,
映射文件 sha256) 逐组合补齐后才升 src-L2。第四阶段只探针 3 条
(sha 仅 8 位前缀) 维持 BLOCKED; 本工具真下载全矩阵:

  平台 API26..37 钉版 tag (android-8.0.0_r1 .. android-17.0.0_r1),
  每平台 private/compat/ 目录清单 (gitiles JSON) 枚举 vendor 版本,
  逐组合下载 private/compat/<v>/<v>.cil 与 <v>.ignore.cil
  (API30+ 另有 <v>.compat.cil, batch-77 全量 153 文件; 27-29 档
  无 compat.cil 是形态分代, 不要求齐全)
  (?format=TEXT, base64), 记 bytes + 全长 sha256 入
  policies/sepolicy_mapping_matrix.json。下载原文只落缓存目录
  (默认 build/sepolicy-mapping-cache/, 不入仓): AOSP sepolicy 为
  Apache-2.0 数据输入, 台账只存哈希/字节/来源, 不整表复制进产品。

校验 (下载即核, 失败如实标注不冒充):
  - batch-71 三探针 (API35/29.0 109683B 8e130e15…、API35/34.0
    156200B 988b6aa5…、API37/34.0 156361B cfdaed83…) 字节+前缀复现;
  - 每平台五层 contexts/attributes 非注释行数与 batch-71 §1 表
    (tools/sepolicy_manifest.EXPECTED) 逐档复现 —— 以此证明
    API<->tag 对应无误 (tag 名本身不由 API 号推导, 是钉版清单);
  - Android.bp 下载记哈希, 抽 SEPOLICY_VERSION 与 compat 版本名
    观察值 (日期形 202404/202504/202604 只记实测, 不推导);
  - 任一组合下载失败: 该条 status=DOWNLOAD-FAILED + 错误原文,
    矩阵整体 complete=false, 不得宣称解除 BLOCKED。

用法:
  python3 tools/sepolicy_mapping_fetch.py            # 真下载+写矩阵
  python3 tools/sepolicy_mapping_fetch.py --check    # 离线核矩阵完整性
退出码: 0 全矩阵钉版且校验过 / 2 校验失败 / 3 下载不全 (BLOCKED 维持)。
"""
import argparse, base64, hashlib, json, os, re, sys, urllib.error, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import sepolicy_manifest as sm  # noqa: E402

MATRIX = os.path.join(ROOT, "policies", "sepolicy_mapping_matrix.json")
BASE = "https://android.googlesource.com/platform/system/sepolicy"
# API -> 钉版 tag。端点 API26/37 为 batch-71 明示; 中间档以五层行数
# 复现 batch-71 §1 表为证 (见 layer_counts_match), 不是由 API 号推导
# sepolicy 版本名 (batch-71 §2.2 禁止的是版本名推导, tag 为发布物名)。
PLATFORM_TAGS = {
    26: "android-8.0.0_r1", 27: "android-8.1.0_r1", 28: "android-9.0.0_r1",
    29: "android-10.0.0_r1", 30: "android-11.0.0_r1", 31: "android-12.0.0_r1",
    32: "android-12.1.0_r1", 33: "android-13.0.0_r1", 34: "android-14.0.0_r1",
    35: "android-15.0.0_r1", 36: "android-16.0.0_r1", 37: "android-17.0.0_r1",
}
# batch-71 探针: (platform_api, vendor) -> (bytes, sha256_prefix8)
PROBES = {(35, "29.0"): (109683, "8e130e15"),
          (35, "34.0"): (156200, "988b6aa5"),
          (37, "34.0"): (156361, "cfdaed83")}
LAYER_PATHS = ["public/attributes", "private/file_contexts",
               "private/property_contexts", "private/service_contexts",
               "private/seapp_contexts"]


def fetch(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": "ukernel-sepolicy-pin/1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read()


def fetch_text_file(tag, path):
    """gitiles ?format=TEXT 返回 base64 原文。返回 bytes。"""
    url = "%s/+/refs/tags/%s/%s?format=TEXT" % (BASE, tag, path)
    _st, body = fetch(url)
    return base64.b64decode(body)


def fetch_dir(tag, path):
    url = "%s/+/refs/tags/%s/%s/?format=JSON" % (BASE, tag, path)
    _st, body = fetch(url)
    j = json.loads(body.decode("utf-8", "replace").lstrip(")]}'\n"))
    return [e["name"] for e in j.get("entries", [])]


def noncomment_lines(data):
    n = 0
    for line in data.decode("utf-8", "replace").splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            n += 1
    return n


def ver_key(v):
    m = re.match(r"^(\d+)\.(\d+)$", v)
    if m:
        return (0, int(m.group(1)), int(m.group(2)))
    if re.match(r"^\d{6}$", v):      # 日期形 202404 等, 排在 .0 形之后
        return (1, int(v), 0)
    return (2, 0, 0)


def download_matrix(cache_dir):
    platforms, failures = [], []
    for api in range(26, 38):
        tag = PLATFORM_TAGS[api]
        plat = {"api": api, "platform_tag": tag, "compat_versions": [],
                "entries": [], "layer_counts": {}, "layer_counts_match": None,
                "android_bp": None}
        # compat 目录枚举 (API26 无 compat 目录 = 404, 窗口为空是实测形态)
        try:
            vers = sorted(fetch_dir(tag, "private/compat"), key=ver_key)
            plat["compat_dir_status"] = "present"
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
            vers, plat["compat_dir_status"] = [], "404-no-compat-dir"
        plat["compat_versions"] = vers
        for v in vers:
            kinds = [("cil", "private/compat/%s/%s.cil" % (v, v)),
                     ("ignore_cil",
                      "private/compat/%s/%s.ignore.cil" % (v, v))]
            if api >= 30:   # batch-77: compat.cil API30 起出现
                kinds.append(("compat_cil",
                              "private/compat/%s/%s.compat.cil" % (v, v)))
            for kind, path in kinds:
                entry = {"platform_api": api, "platform_tag": tag,
                         "vendor_sepolicy_version": v, "kind": kind,
                         "path": path}
                try:
                    data = fetch_text_file(tag, path)
                except Exception as e:  # noqa: BLE001 如实登记不冒充
                    entry.update(status="DOWNLOAD-FAILED", error=str(e),
                                 bytes=None, sha256=None)
                    failures.append(entry)
                    plat["entries"].append(entry)
                    continue
                entry.update(status="src-L2-pinned", bytes=len(data),
                             sha256=hashlib.sha256(data).hexdigest())
                if cache_dir:
                    dst = os.path.join(cache_dir, tag, path)
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    with open(dst, "wb") as f:
                        f.write(data)
                plat["entries"].append(entry)
        # 五层行数复现 batch-71 §1 (证明 API<->tag 对应)
        counts = []
        for lp in LAYER_PATHS:
            try:
                c = noncomment_lines(fetch_text_file(tag, lp))
            except Exception as e:  # noqa: BLE001
                c = None
                failures.append({"platform_api": api, "path": lp,
                                 "status": "DOWNLOAD-FAILED", "error": str(e)})
            plat["layer_counts"][lp] = c
            counts.append(c)
        plat["layer_counts_match"] = tuple(counts) == sm.EXPECTED[api]
        # Android.bp: 哈希 + SEPOLICY_VERSION + 日期形版本名观察
        try:
            bp = fetch_text_file(tag, "Android.bp")
            txt = bp.decode("utf-8", "replace")
            m = re.search(r"SEPOLICY_VERSION\s*=\s*(\d+)", txt) or \
                re.search(r'sepolicy_version:\s*"?(\d+)"?', txt)
            plat["android_bp"] = {
                "bytes": len(bp), "sha256": hashlib.sha256(bp).hexdigest(),
                "sepolicy_version_observed": int(m.group(1)) if m else None,
                "date_version_names_observed":
                    sorted(set(re.findall(r"\b20\d{4}\b", txt)))}
        except Exception as e:  # noqa: BLE001
            plat["android_bp"] = {"status": "DOWNLOAD-FAILED", "error": str(e)}
            failures.append({"platform_api": api, "path": "Android.bp",
                             "status": "DOWNLOAD-FAILED", "error": str(e)})
        platforms.append(plat)
        print("API%d %s compat=%s entries=%d layers_match=%s bp_sepolicy=%s"
              % (api, tag, vers, len(plat["entries"]),
                 plat["layer_counts_match"],
                 (plat["android_bp"] or {}).get("sepolicy_version_observed")))
    # 探针复现
    probe_check = []
    for (api, v), (b, pfx) in sorted(PROBES.items()):
        e = next((x for p in platforms if p["api"] == api
                  for x in p["entries"]
                  if x["vendor_sepolicy_version"] == v and x["kind"] == "cil"),
                 None)
        ok = bool(e and e["bytes"] == b and
                  (e["sha256"] or "").startswith(pfx))
        probe_check.append({"platform_api": api, "vendor": v,
                            "expected_bytes": b, "expected_sha256_prefix": pfx,
                            "match": ok})
    combos = [(p["api"], v) for p in platforms for v in p["compat_versions"]]
    pinned = [(e["platform_api"], e["vendor_sepolicy_version"])
              for p in platforms for e in p["entries"]
              if e["kind"] == "cil" and e["status"] == "src-L2-pinned"
              and sm.SHA256_RE.match(e["sha256"] or "")]
    complete = (not failures and len(pinned) == len(combos)
                and all(p["layer_counts_match"] for p in platforms)
                and all(c["match"] for c in probe_check))
    return {
        "schema": "ukernel-sepolicy-mapping-matrix/1",
        "source": "AOSP platform/system/sepolicy via android.googlesource.com "
                  "gitiles ?format=TEXT (base64), tags pinned per platform; "
                  "Apache-2.0 data input, hashes/bytes only in ledger, "
                  "originals cached outside repo (build/)",
        "batch": "batch-71 §2.3/§3 + batch-77 full matrix (153 files); phase5 slice C",
        "complete": complete,
        "combo_count": len(combos),
        "pinned_cil_count": len(pinned),
        "failures": failures,
        "probe_reproduction": probe_check,
        "platforms": platforms,
    }


def check_matrix(path=MATRIX):
    """离线完整性核: 返回 (errors, stats dict)。"""
    errors = []
    try:
        m = json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError) as e:
        return ["矩阵文件不可读: %s" % e], {}
    plats = {p["api"]: p for p in m.get("platforms", [])}
    if sorted(plats) != list(range(26, 38)):
        errors.append("平台须恰 API26..37, 实为 %s" % sorted(plats))
    combos = pinned = ignore_pinned = compat_pinned = 0
    for api, p in plats.items():
        if p.get("platform_tag") != PLATFORM_TAGS.get(api):
            errors.append("API%d tag %r != 钉版 %r"
                          % (api, p.get("platform_tag"), PLATFORM_TAGS.get(api)))
        if p.get("layer_counts_match") is not True:
            errors.append("API%d 五层行数未复现 batch-71 表 (tag 对应未证)" % api)
        vers = p.get("compat_versions", [])
        for v in vers:
            combos += 1
            for kind in (("cil", "ignore_cil", "compat_cil")
                         if api >= 30 else ("cil", "ignore_cil")):
                e = next((x for x in p["entries"]
                          if x["vendor_sepolicy_version"] == v
                          and x["kind"] == kind), None)
                if not e:
                    errors.append("API%d/%s %s 条目缺失" % (api, v, kind))
                elif e.get("status") != "src-L2-pinned" or \
                        not sm.SHA256_RE.match(e.get("sha256") or "") or \
                        not isinstance(e.get("bytes"), int) or e["bytes"] <= 0:
                    errors.append("API%d/%s %s 未全长钉版: %s" % (api, v, kind, e))
                elif kind == "cil":
                    pinned += 1
                elif kind == "ignore_cil":
                    ignore_pinned += 1
                else:
                    compat_pinned += 1
        extra = [e for e in p.get("entries", [])
                 if e["vendor_sepolicy_version"] not in vers]
        if extra:
            errors.append("API%d 有窗口外条目 %s" % (api, extra))
    for c in m.get("probe_reproduction", []):
        if not c.get("match"):
            errors.append("batch-71 探针未复现: %s" % c)
    if len(m.get("probe_reproduction", [])) != 3:
        errors.append("探针复现记录须 3 条")
    if m.get("failures"):
        errors.append("矩阵含下载失败 %d 条, 不得 complete" % len(m["failures"]))
    if m.get("complete") is not (not errors):
        errors.append("complete 标志与实际不一致 (complete=%r errors=%d)"
                      % (m.get("complete"), len(errors)))
    return errors, {"combos": combos, "pinned_cil": pinned,
                    "pinned_ignore": ignore_pinned,
                    "pinned_compat": compat_pinned,
                    "files": pinned + ignore_pinned + compat_pinned,
                    "platforms": len(plats)}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="离线核矩阵")
    ap.add_argument("--out", default=MATRIX)
    ap.add_argument("--cache", default=os.path.join(
        ROOT, "build", "sepolicy-mapping-cache"))
    a = ap.parse_args(argv)
    if a.check:
        errors, stats = check_matrix(a.out)
        for e in errors:
            print("ERROR %s" % e)
        print("sepolicy_mapping_matrix: %s errors=%d" % (stats, len(errors)))
        return 2 if errors else 0
    m = download_matrix(a.cache)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(m, f, ensure_ascii=False, indent=1, sort_keys=False)
        f.write("\n")
    print("matrix complete=%s combos=%d pinned_cil=%d failures=%d -> %s"
          % (m["complete"], m["combo_count"], m["pinned_cil_count"],
             len(m["failures"]), a.out))
    return 0 if m["complete"] else 3


if __name__ == "__main__":
    sys.exit(main())
