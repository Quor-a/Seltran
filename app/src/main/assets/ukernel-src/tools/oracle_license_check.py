#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""oracle_license_check.py — oracle 许可钉版台账机检 (第六阶段 D 清零)。

batch-81 三项转绿条件已于第六阶段 D 联网实取满足:
  1. ASLi 钉 commit 16260979… 取仓根 LICENSE 全文 (BSD-3-Clause,
     batch-81/90 猜 LICENCE 故 404), src-L2;
  2. sail-arm 钉 commit 329d5009…, 两许可文件哈希与 batch-72/81
     浮动下载逐字节相同, src-L2 (根指针非全仓统一许可, 无专利授权);
  3. AARCHMRS 钉 commit 44c80854… 根三数据 JSON 逐文件内嵌
     _meta.license BSD 3-clause 并登记哈希, src-L2; schema/docs
     子树未登记维持 src-L3, 不得整仓升档。
残余边界: sail-arm 进产品须专利审查; ASLi 三子模块许可未核;
AARCHMRS 未登记文件不得引入。GPL 组件 (QEMU 等) 只作 oracle。

默认离线核台账登记与 PINS 一致; `--fetch` 联网按钉 commit 重取
许可小文件核哈希 (AARCHMRS 三数据 JSON 体积大, `--fetch-data`
才取)。取不到如实报错, 不冒充。
"""
import hashlib
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEDGER = os.path.join(ROOT, "LICENSES.md")

# 钉版注册表: 第六阶段 D 联网实取 (2026-12-28)。sha256 全长。
PINS = {
    "sail-arm": {
        "repo": "https://github.com/rems-project/sail-arm",
        "commit": "329d5009fe33afcf6fa2cda0e52c1c1ed3d8a1d8",
        "files": {
            "LICENSE": (335, "470baad1c30585afbc64c987c08e122895c89a597052a09df50f1a640b12e2c1"),
            "arm-v9.4-a/LICENSE": (1780, "121df4677b246ccb78e33f257c131ee6164067a52c01235bd3d272c82e44dcc4"),
        },
    },
    "ASLi": {
        "repo": "https://github.com/alastairreid/asl-interpreter",
        "commit": "16260979137c38339743a04b7fd5d9f0fa8a6ee5",
        "files": {
            "LICENSE": (1560, "e9f31f5a482304329b35ded9502471d2b9408978182c9f5072691f1d43de48a3"),
        },
    },
    "AARCHMRS": {
        "repo": "https://kernel.googlesource.com/pub/scm/linux/kernel/git/maz/AARCHMRS",
        "commit": "44c80854e2b9dbe83e2300b041efda2ca2355ce5",
        "files": {
            "docs/notice.html": (3666, "3632c3031fb6215f2aa3cef79e172d6a117aa9ec36321c07f8762570b89bf2c5"),
            "README.md": (1242, "514e17170d5f0065386051553bc46d3f246d4616aa9db7e5a63af0d2045b55d1"),
            "Features.json": (1289633, "eb028558567cb3223a5ae18c1a613586dda110058faaf37352a013a60a8d07b4"),
            "Instructions.json": (117956938, "ff4fc8bb82e15ffa1831bfb234b20b445643ccd2c4656eabdd42e72bbef2fcd4"),
            "Registers.json": (96236500, "7aafe4e6efd26868f43c0006a15b228bba2e35d38ca732e2b8a41de66cc695d1"),
        },
    },
}


def _row(text, name):
    for line in text.splitlines():
        if line.startswith("| " + name):
            return line
    return None


def validate_text(text):
    errors = []
    rows = {name: _row(text, name) for name in PINS}
    for name, row in rows.items():
        if row is None:
            errors.append("台账缺 %s 条目" % name)
            continue
        pin = PINS[name]
        if pin["commit"] not in row:
            errors.append("%s 条目缺钉版 commit %s" % (name, pin["commit"][:8]))
        for path, (_size, sha) in pin["files"].items():
            if sha not in row:
                errors.append("%s 条目缺 %s 哈希登记" % (name, path))
        if "src-L2" not in row:
            errors.append("%s 钉版实物未标 src-L2" % name)
    sail = rows.get("sail-arm")
    if sail:
        if "BSD-3-Clause-Clear" not in sail:
            errors.append("sail-arm 条目缺许可类型 BSD-3-Clause-Clear")
        if "根指针不等于全仓统一许可" not in sail:
            errors.append("sail-arm 条目缺根指针非全仓统一许可标注")
        if "逐目录" not in sail or "专利审查" not in sail:
            errors.append("sail-arm 条目缺逐目录核/无专利授权提示")
        if "浮动" in sail and "逐字节相同" not in sail:
            errors.append("sail-arm 浮动证据未与钉版哈希对账")
    asli = rows.get("ASLi")
    if asli:
        if "asl-interpreter" not in asli or "BSD-3-Clause" not in asli:
            errors.append("ASLi 条目缺仓址/BSD-3-Clause 实物判定")
        if "子模块" not in asli:
            errors.append("ASLi 条目缺三子模块许可未核边界")
        if "禁止进产品" in asli:
            errors.append("ASLi 已取实物 src-L2, 不得仍标禁止进产品 (旧档未更新)")
    aarch = rows.get("AARCHMRS")
    if aarch:
        if "不得整仓升档" not in aarch or "src-L3" not in aarch:
            errors.append("AARCHMRS 须 schema/docs 维持 src-L3 不得整仓升档")
        if "有条件可用" not in aarch or "不得引入" not in aarch:
            errors.append("AARCHMRS 须有条件可用且未登记文件不得引入")
    if ".FAIL" in text:
        errors.append("台账引用 .FAIL 404 占位 (占位不作结论依据)")
    if "oracle 许可补钉第六阶段 D 已清零" not in text:
        errors.append("台账缺第六阶段 D 清零明示")
    if re.search(r"oracle 许可(补钉)?未清零", text):
        errors.append("台账仍宣称 oracle 许可未清零, 与钉版实物冲突")
    return errors


def fetch_verify(fetch_data=False):
    """联网按钉 commit 重取文件核大小+哈希。返回错误列表。"""
    import base64
    import urllib.request

    def get(url):
        req = urllib.request.Request(
            url, headers={"User-Agent": "ukernel-oracle-check"})
        with urllib.request.urlopen(req, timeout=90) as r:
            return r.read()

    errors = []
    for name, pin in PINS.items():
        for path, (size, sha) in pin["files"].items():
            if name == "AARCHMRS" and path.endswith(".json") and not fetch_data:
                print("SKIP-DATA %s %s (体积大, --fetch-data 才取)" % (name, path))
                continue
            try:
                if name == "AARCHMRS":
                    raw = get("%s/+/%s/%s?format=TEXT" %
                              (pin["repo"], pin["commit"], path))
                    data = base64.b64decode(raw)
                else:
                    slug = pin["repo"].split("github.com/")[1]
                    data = get("https://raw.githubusercontent.com/%s/%s/%s" %
                               (slug, pin["commit"], path))
            except Exception as e:  # 取不到如实登记, 不冒充
                errors.append("%s %s 取取失败: %s" % (name, path, e))
                print("FAIL %s %s %s" % (name, path, e))
                continue
            ok = len(data) == size and hashlib.sha256(data).hexdigest() == sha
            print("%s %s %s %dB sha256=%s" %
                  ("PASS" if ok else "FAIL", name, path, len(data),
                   hashlib.sha256(data).hexdigest()[:16]))
            if not ok:
                errors.append("%s %s 大小/哈希与钉版登记不符" % (name, path))
    return errors


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    fetch = "--fetch" in argv or "--fetch-data" in argv
    paths = [a for a in argv if not a.startswith("--")]
    path = paths[0] if paths else LEDGER
    text = open(path, encoding="utf-8").read()
    errors = validate_text(text)
    for e in errors:
        print("ERROR %s" % e)
    print("oracle_license: sail-arm=BSD-3-Clear/src-L2 ASLi=BSD-3/src-L2 "
          "AARCHMRS=根三JSON+notice/src-L2 errors=%d (第六阶段D已清零)"
          % len(errors))
    if fetch:
        ferr = fetch_verify(fetch_data="--fetch-data" in argv)
        errors += ferr
        print("oracle_fetch: errors=%d" % len(ferr))
    return 2 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
