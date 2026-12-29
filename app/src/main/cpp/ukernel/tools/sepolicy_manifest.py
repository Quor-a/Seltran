#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""sepolicy_manifest.py — batch-71 sepolicy 钉版清单校验/映射门禁。

清单 policies/sepolicy_batch71.json 登记 API26..37 五层 contexts +
attributes 非注释行数、版本双轴、映射探针与 compat 窗口。
清零口径 (batch-71 §3): contexts 五层 + attributes 12/12 钉版 src-L2;
映射层第五阶段切片 C 已全矩阵下载钉版 (53 组合 153 文件:
.cil+.ignore.cil 全组合, API30+ 另 .compat.cil, 全长 sha256,
policies/sepolicy_mapping_matrix.json, 工具
tools/sepolicy_mapping_fetch.py), BLOCKED 解除; 窗口外/不存在版本
仍拒绝。vendor/device sepolicy src-L3 实验档。本模块把 §4 验收写成机器门禁:

  - 版本名推导: API>=35 由 API 号生成 "<api>.0" 必拒;
  - 映射三元组: (平台, vendor 版本, 全长 sha256) 缺一或窗口外组合必拒,
    禁止静默无映射加载;
  - property_contexts 采集: API28-30 双层, 其余只 private, 31+ 双计必拒;
  - 404 层 (public/file_contexts 等) 被引用必拒。

用法:
  python3 tools/sepolicy_manifest.py [--check]
  python3 tools/sepolicy_manifest.py --mapping 37 34.0   # 预期 MAPPING-OK
  python3 tools/sepolicy_manifest.py --mapping 37 28.0   # 窗口外, 退出 3
退出码: 0 清单自洽 / 2 清单违规 / 3 映射被拒 (窗口外/不存在/未钉版)。
"""
import argparse, json, os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST = os.path.join(ROOT, "policies", "sepolicy_batch71.json")
MATRIX = os.path.join(ROOT, "policies", "sepolicy_mapping_matrix.json")

# batch-71 §1 实测表 (非注释行数): attributes/file/property(private)/service/seapp
EXPECTED = {
    26: (162, 434, 82, 172, 26), 27: (292, 383, 82, 174, 26),
    28: (143, 433, 109, 188, 32), 29: (142, 510, 144, 222, 37),
    30: (161, 577, 181, 249, 47), 31: (181, 633, 916, 309, 48),
    32: (181, 635, 930, 309, 48), 33: (193, 661, 1019, 384, 53),
    34: (201, 681, 1177, 437, 61), 35: (206, 703, 1260, 482, 65),
    36: (222, 731, 1350, 518, 64), 37: (232, 762, 1429, 570, 71),
}
LAYERS = ["public/attributes", "private/file_contexts",
          "private/property_contexts", "private/service_contexts",
          "private/seapp_contexts"]
FORBIDDEN = ["public/file_contexts", "public/technical_debt.cil",
             "public/compat"]  # batch-77: public/compat 全 12 档 404
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
VER_RE = re.compile(r"^(\d+)\.(\d+)$")


class SepolicyError(ValueError):
    pass


def load(path=MANIFEST):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def derive_platform_version(api):
    """API<=34 为 <api>.0; API>=35 版本名是日期形, 由 API 号推导必拒。"""
    if api >= 35:
        raise SepolicyError(
            "API%d 平台 sepolicy 版本名不得由 API 号推导 (%d.0 不存在, "
            "以 Android.bp 实测名为准)" % (api, api))
    return "%d.0" % api


def property_layers(api):
    """property_contexts 采集层: 28-30 双层, 其余只 private。"""
    if 28 <= api <= 30:
        return ["public/property_contexts", "private/property_contexts"]
    return ["private/property_contexts"]


def check_layer_reference(api, layer):
    if layer in FORBIDDEN:
        raise SepolicyError("API%d 引用 404 层 %s (该层不存在, 禁止画像编造)"
                            % (api, layer))
    if layer == "public/property_contexts" and not (28 <= api <= 30):
        raise SepolicyError(
            "API%d public/property_contexts 为 404/已并入 private, "
            "引用即双计或编造" % api)
    if layer.startswith("private/compat/"):
        m = re.match(r"private/compat/(\d+)\.0/", layer)
        if m and int(m.group(1)) == api:
            raise SepolicyError("API%d 本档 tag 内无 compat/%d.0 映射 "
                                "(映射住在更新的平台 tag)" % (api, api))
    return True


def _ver_key(v):
    m = VER_RE.match(v or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def load_matrix(path=MATRIX):
    """全矩阵钉版清单; 缺失/不可读返回 None (门禁随之 BLOCKED, 不冒充)。"""
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def check_mapping(manifest, platform_api, vendor_version):
    """映射加载门禁: 返回三元组 dict 仅当全矩阵钉版; 否则 SepolicyError。

    第五阶段: 查 policies/sepolicy_mapping_matrix.json 全矩阵
    (53 组合 .cil+.ignore.cil 全长 sha256)。vendor 不在平台
    compat_versions 窗口内 (窗口外/不存在/日期形未到档)、矩阵
    缺失或条目 sha 非全长一律拒绝 (不静默无映射加载)。
    manifest 参数保留兼容旧调用; 矩阵可经 manifest["_matrix"]
    注入 (变异测试用合成矩阵, 不冒充真下载)。
    """
    if vendor_version in ("35.0", "36.0", "37.0"):
        raise SepolicyError("vendor 版本 %s 不存在 (35 档起版本名是日期形, "
                            "compat/%s 不存在)"
                            % (vendor_version, vendor_version))
    if not (VER_RE.match(vendor_version or "") or
            re.match(r"^20\d{4}$", vendor_version or "")):
        raise SepolicyError("vendor 版本名非法: %r" % vendor_version)
    matrix = manifest.get("_matrix") if isinstance(manifest, dict) else None
    if matrix is None:
        matrix = load_matrix()
    if not matrix or not matrix.get("complete"):
        raise SepolicyError("映射全矩阵未钉版 (matrix complete!=true), "
                            "映射加载 BLOCKED")
    plat = next((p for p in matrix.get("platforms", [])
                 if p.get("api") == platform_api), None)
    if plat is None:
        raise SepolicyError("平台 API%d 不在映射矩阵, BLOCKED" % platform_api)
    if vendor_version not in plat.get("compat_versions", []):
        raise SepolicyError(
            "vendor %s 在平台 API%d (%s) compat 窗口外/不存在 "
            "(窗口 %s), 必须拒绝形态, 禁止静默无映射加载"
            % (vendor_version, platform_api, plat.get("platform_tag"),
               plat.get("compat_versions")))
    out = {"platform_api": platform_api,
           "platform_tag": plat.get("platform_tag"),
           "vendor_sepolicy_version": vendor_version}
    for kind in (("cil", "ignore_cil", "compat_cil")
                 if platform_api >= 30 else ("cil", "ignore_cil")):
        e = next((x for x in plat.get("entries", [])
                  if x.get("vendor_sepolicy_version") == vendor_version
                  and x.get("kind") == kind), None)
        if not e or e.get("status") != "src-L2-pinned" or \
                not SHA256_RE.match(e.get("sha256") or ""):
            raise SepolicyError(
                "(平台 %s, vendor %s) %s 未全长钉版, 三元组不全, BLOCKED"
                % (plat.get("platform_tag"), vendor_version, kind))
        out[kind] = {"path": e["path"], "bytes": e["bytes"],
                     "sha256": e["sha256"]}
    out["sha256"] = out["cil"]["sha256"]
    out["status"] = "src-L2-pinned"
    return out


def validate(manifest):
    """返回 (errors, blocked, deviations) 三个字符串列表。"""
    errors, blocked, deviations = [], [], []
    profs = {p["api"]: p for p in manifest.get("profiles", [])}
    if sorted(profs) != list(range(26, 38)):
        errors.append("profiles 须恰为 API26..37, 实为 %s" % sorted(profs))
    for api, exp in EXPECTED.items():
        p = profs.get(api)
        if not p:
            continue
        got = tuple(p["layers_noncomment_lines"].get(l) for l in LAYERS)
        if got != exp:
            errors.append("API%d 五层行数 %s != batch-71 实测 %s"
                          % (api, got, exp))
        # 版本双轴
        if api <= 34:
            if p.get("platform_sepolicy_version") != "%d.0" % api:
                errors.append("API%d 平台版本名应 %d.0" % (api, api))
        elif p.get("platform_sepolicy_version") == "%d.0" % api:
            errors.append("API%d 平台版本名 %d.0 是推导编造 (batch-71 §2.2)"
                          % (api, api))
        if api >= 29 and p.get("sepolicy_version_android_bp") != 30:
            errors.append("API%d Android.bp SEPOLICY_VERSION 应 30" % api)
        want = "dual-layer-public+private" if 28 <= api <= 30 \
            else "private-only"
        if p.get("property_contexts_collection") != want:
            errors.append("API%d property_contexts 采集应 %s" % (api, want))
        for layer in p.get("extra_layers_present", []):
            try:
                check_layer_reference(api, layer)
            except SepolicyError as e:
                errors.append(str(e))
        if p.get("contexts_attributes_status") != "src-L2-pinned-batch71":
            errors.append("API%d contexts/attributes 状态未登记 L2" % api)
    # API27 回落 / API31 跳变不得被平滑掉
    if profs.get(27, {}).get("layers_noncomment_lines", {}).get(
            "public/attributes", 0) <= profs.get(28, {}).get(
            "layers_noncomment_lines", {}).get("public/attributes", 0):
        errors.append("API27 attributes 回落 (292->143) 被平滑, 禁止假设单调")
    p30 = profs.get(30, {}).get("layers_noncomment_lines", {}).get(
        "private/property_contexts", 0)
    p31 = profs.get(31, {}).get("layers_noncomment_lines", {}).get(
        "private/property_contexts", 0)
    if not (p30 == 181 and p31 == 916):
        errors.append("API31 property_contexts 跳变 181->916 未保真")
    # 映射层: 第五阶段全矩阵钉版后 BLOCKED 解除; 矩阵不全则如实 BLOCKED
    matrix = manifest.get("_matrix") or load_matrix()
    if not matrix or not matrix.get("complete"):
        blocked.append("mapping 全矩阵未钉版 (complete!=true)")
        if "BLOCKED" not in manifest.get("mapping_status", "") and \
                "src-L2" in manifest.get("mapping_status", ""):
            errors.append("矩阵未 complete 却宣称 mapping src-L2, 冒充钉版")
    else:
        combos = sum(len(p.get("compat_versions", []))
                     for p in matrix.get("platforms", []))
        pinned = sum(1 for p in matrix.get("platforms", [])
                     for e in p.get("entries", [])
                     if e.get("kind") == "cil"
                     and e.get("status") == "src-L2-pinned"
                     and SHA256_RE.match(e.get("sha256") or ""))
        if pinned != combos or combos == 0:
            errors.append("映射矩阵 pinned %d != combos %d" % (pinned, combos))
        if "src-L2" not in manifest.get("mapping_status", ""):
            errors.append("mapping_status 未登记全矩阵 src-L2 钉版")
        for p in manifest.get("mapping_probes", []):
            if not SHA256_RE.match(p.get("sha256") or "") or \
                    not p["sha256"].startswith(p.get("sha256_prefix", "")):
                errors.append("映射探针 %s 全长 sha 与 batch-71 前缀不一致" % p)
        # 清单 compat_versions 与矩阵逐档一致 (窗口登记不漂移)
        for api, prof in profs.items():
            mp = next((x for x in matrix.get("platforms", [])
                       if x.get("api") == api), None)
            if not mp or prof.get("compat_versions") != mp.get("compat_versions"):
                errors.append("API%d compat_versions 清单/矩阵不一致" % api)
            if mp and prof.get("platform_tag") != mp.get("platform_tag"):
                errors.append("API%d platform_tag 清单/矩阵不一致" % api)
    if "src-L3" not in manifest.get("vendor_device_sepolicy_status", ""):
        errors.append("vendor/device sepolicy 必须登记 src-L3 实验档")
    # profiles.json 已知偏离: 只登记不静默 (修复不在本路文件范围)
    try:
        cfg = json.load(open(os.path.join(ROOT, "profiles.json"),
                             encoding="utf-8"))
        for pr in cfg["profiles"]:
            if pr["api"] >= 35 and pr.get("sepolicy") == "%d.0" % pr["api"]:
                deviations.append(
                    "profiles.json API%d sepolicy=%s 为 API 号推导名, "
                    "与 batch-71 冲突 (待画像路修复)"
                    % (pr["api"], pr["sepolicy"]))
    except (OSError, ValueError, KeyError) as e:
        deviations.append("profiles.json 读取失败, 偏离未核: %s" % e)
    return errors, blocked, deviations


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--mapping", nargs=2, metavar=("PLATFORM_API", "VENDOR"))
    ap.add_argument("--manifest", default=MANIFEST)
    a = ap.parse_args(argv)
    m = load(a.manifest)
    if a.mapping:
        try:
            p = check_mapping(m, int(a.mapping[0]), a.mapping[1])
        except SepolicyError as e:
            print("MAPPING-BLOCKED %s" % e)
            return 3
        print("MAPPING-OK %s" % p)
        return 0
    errors, blocked, deviations = validate(m)
    for b in blocked:
        print("BLOCKED %s" % b)
    for d in deviations:
        print("DEVIATION %s" % d)
    for e in errors:
        print("ERROR %s" % e)
    print("sepolicy_manifest: profiles=%d blocked=%d deviations=%d errors=%d"
          % (len(m.get("profiles", [])), len(blocked), len(deviations),
             len(errors)))
    return 2 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
