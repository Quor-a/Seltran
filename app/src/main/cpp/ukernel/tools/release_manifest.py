#!/usr/bin/env python3
"""android-ukernel 发布清单工具（第三阶段 E，依据 batch-36 发布工程研究）。

能力（纯标准库，无网络）：
  1. 构建哈希清单生成与校验：源码输入逐文件 sha256 + 源码树哈希，
     产物（--artifact 显式指定）逐项 sha256；verify 逐项比对并指出首个不等项。
  2. 第三方借用台账完整性检查：解析 LICENSES.md §2 表格，校验字段完整、
     GPL/LGPL/专有禁入项未标打包、打包项写明署名/声明义务。
  3. 打包排除中间产物校验：__pycache__/*.pyc/*.o/obj/rust/target/测试临时目录
     等不得进入打包清单；树中现存的中间产物单列报告。
  4. 版本/工具链指纹：清单 schema 版本、python/gcc/make/rustc 版本、
     平台、SOURCE_DATE_EPOCH；不记录主机名/用户名/绝对路径（可复现）。
  5. LICENSE 门禁：自有代码许可未定（无 LICENSE 文件）时
     formal_release_allowed=false，--formal 生成直接失败；
     本工具不代选许可、不创建 LICENSE。清单为未签名自述证明，
     不宣称 SLSA 等级。

用法：
  python3 tools/release_manifest.py generate [--root DIR] [--output FILE]
      [--artifact PATH ...] [--build-command CMD] [--formal]
  python3 tools/release_manifest.py verify --manifest FILE [--root DIR]
  python3 tools/release_manifest.py ledger-check [--root DIR]
  python3 tools/release_manifest.py fingerprint [--root DIR]

退出码：0 通过；1 校验/门禁失败；2 用法或 IO 错误。
"""
import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys

SCHEMA_VERSION = 1
PROJECT = "android-ukernel"

# 打包输入根：源码与文档；build/ 预置产物不自动入清单，须 --artifact 显式登记
SOURCE_DIRS = ("src", "jni", "rust", "tools", "tests", "examples",
               "policies", "upstream")
ROOT_FILES = ("Makefile", "CMakeLists.txt", "profiles.json", ".gitignore",
              "build_android.sh", "build_jni_arm64.sh")
ROOT_SUFFIXES = (".md",)

# 中间产物排除规则（与 .gitignore / PACKING-MANIFEST.md 对齐并补全）
EXCLUDED_DIR_NAMES = {"__pycache__", ".git", "target", "testtmp"}
EXCLUDED_SUFFIXES = (".pyc", ".pyo", ".o", ".a.tmp")
EXCLUDED_PREFIXES = ("obj/", "rust/target/", "build/testtmp/")
EXCLUDED_EXACT = {"build/ukernel", "build/ukernel-asan", "build/ukernel-fresh"}

# 禁入/仅参考类：台账中命中这些关键词的行不得标为打包
FORBIDDEN_PACKED_KEYWORDS = ("GPL", "LGPL", "Keystone", "QEMU", "Unicorn",
                             "proot", "Arm MRA", "专有")
ATTRIBUTION_KEYWORDS = ("保留", "附", "声明", "NOTICE", "署名", "Apache")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def is_excluded(rel):
    """rel 为正斜杠相对路径；True 表示中间产物，不得进打包清单。"""
    parts = rel.split("/")
    if any(p in EXCLUDED_DIR_NAMES for p in parts):
        return True
    if rel in EXCLUDED_EXACT:
        return True
    if any(rel.startswith(p) for p in EXCLUDED_PREFIXES):
        return True
    if rel.endswith(EXCLUDED_SUFFIXES):
        return True
    return False


def collect_source_files(root):
    """返回 (打包文件相对路径列表, 树中现存中间产物列表)，均排序。"""
    included, excluded_present = [], []
    candidates = []
    for d in SOURCE_DIRS:
        base = os.path.join(root, d)
        if not os.path.isdir(base):
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames.sort()
            for fn in sorted(filenames):
                full = os.path.join(dirpath, fn)
                candidates.append(os.path.relpath(full, root).replace(os.sep, "/"))
    for fn in sorted(os.listdir(root)):
        full = os.path.join(root, fn)
        if os.path.isfile(full) and (fn in ROOT_FILES or fn.endswith(ROOT_SUFFIXES)):
            candidates.append(fn)
    for rel in sorted(set(candidates)):
        (excluded_present if is_excluded(rel) else included).append(rel)
    # 树中其它位置的中间产物（build/、obj/ 等）也报告，供打包前清理核对
    for d in ("build", "obj"):
        base = os.path.join(root, d)
        if not os.path.isdir(base):
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames.sort()
            for fn in sorted(filenames):
                rel = os.path.relpath(os.path.join(dirpath, fn), root).replace(os.sep, "/")
                if is_excluded(rel) and rel not in excluded_present:
                    excluded_present.append(rel)
    return included, sorted(excluded_present)


def file_entries(root, rel_paths):
    entries = []
    for rel in rel_paths:
        full = os.path.join(root, rel)
        entries.append({"path": rel, "sha256": sha256_file(full),
                        "size": os.path.getsize(full)})
    return entries


def tree_hash(entries):
    h = hashlib.sha256()
    for e in entries:  # entries 已按 path 排序
        h.update(("%s\0%s\0%d\n" % (e["path"], e["sha256"], e["size"])).encode())
    return h.hexdigest()


def _tool_version(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        out = (r.stdout or r.stderr).strip().splitlines()
        return out[0].strip() if out else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def toolchain_fingerprint():
    """版本/工具链指纹；缺失工具记 None 不失败；不含主机/用户/绝对路径。"""
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    return {
        "python": platform.python_version(),
        "gcc": _tool_version(["gcc", "--version"]),
        "cc": _tool_version(["cc", "--version"]),
        "make": _tool_version(["make", "--version"]),
        "rustc": _tool_version(["rustc", "--version"]),
        "cargo": _tool_version(["cargo", "--version"]),
        "platform_system": platform.system(),
        "platform_machine": platform.machine(),
        "source_date_epoch": int(epoch) if epoch and epoch.isdigit() else None,
    }


def license_gate(root):
    """LICENSE 门禁状态。未定 = 无 LICENSE 文件；不代选、不创建。"""
    present = os.path.isfile(os.path.join(root, "LICENSE"))
    return {
        "license_file_present": present,
        "license_status": "PRESENT" if present else "UNDECIDED",
        "formal_release_allowed": present,
        "gate": ("LICENSE 已存在，正式发布仍须走 RELEASE-CHECKLIST.md 全部门禁"
                 if present else
                 "LICENSE 未定（归项目所有者决定）：不得正式发布，只能内部构建；"
                 "本工具不代选许可、不新增 LICENSE 文件"),
    }


def parse_ledger(root):
    """解析 LICENSES.md §2 表格行 -> list[dict]；文件缺失返回 None。"""
    path = os.path.join(root, "LICENSES.md")
    if not os.path.isfile(path):
        return None
    rows, in_section2 = [], False
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("## 2."):
                in_section2 = True
                continue
            if in_section2 and line.startswith("## "):
                break
            if not in_section2 or not line.startswith("|"):
                continue
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) != 5 or cells[0] in ("名称",) or set(cells[0]) <= {"-", " "}:
                continue
            rows.append({"name": cells[0], "url": cells[1], "license": cells[2],
                         "purpose": cells[3], "packed": cells[4]})
    return rows


def ledger_issues(root):
    """返回 (issues, rows)；issues 为空表示台账完整性通过。"""
    rows = parse_ledger(root)
    if rows is None:
        return ["LICENSES.md 缺失：第三方借用台账不存在"], []
    issues = []
    if not rows:
        issues.append("LICENSES.md §2 台账为空：无第三方借用登记")
    for i, r in enumerate(rows, 1):
        for field in ("name", "url", "license", "purpose", "packed"):
            if not r[field]:
                issues.append("台账第%d行字段 %s 为空: %s" % (i, field, r["name"][:40]))
        if r["url"] and not r["url"].startswith("http"):
            issues.append("台账第%d行 URL 非 http(s): %s" % (i, r["name"][:40]))
        packed_norm = r["packed"].replace("*", "").strip()
        packed_yes = packed_norm.startswith("是")
        packed_no = packed_norm.startswith("否")
        if not (packed_yes or packed_no):
            issues.append("台账第%d行「是否打包」无法分类（须以是/否开头）: %s"
                          % (i, r["name"][:40]))
        blob = r["name"] + " " + r["license"]
        if packed_yes and any(k in blob for k in FORBIDDEN_PACKED_KEYWORDS):
            issues.append("台账第%d行禁入类（GPL/LGPL/专有等）标为打包: %s"
                          % (i, r["name"][:40]))
        if packed_yes and not any(k in r["packed"] + r["purpose"]
                                  for k in ATTRIBUTION_KEYWORDS):
            issues.append("台账第%d行打包项未写署名/声明义务: %s"
                          % (i, r["name"][:40]))
    # 自有代码许可状态必须在台账中明示（未定或已定均可，但不得含糊缺席）
    with open(os.path.join(root, "LICENSES.md"), encoding="utf-8") as f:
        text = f.read()
    if "未定" not in text and not os.path.isfile(os.path.join(root, "LICENSE")):
        issues.append("LICENSES.md 未明示自有代码许可状态，且无 LICENSE 文件")
    return issues, rows


def build_manifest(root, artifacts=(), build_command="make build && make test"):
    included, excluded_present = collect_source_files(root)
    inputs = file_entries(root, included)
    artifact_entries = []
    for rel in artifacts:
        rel = rel.replace(os.sep, "/")
        full = os.path.join(root, rel)
        if not os.path.isfile(full):
            raise FileNotFoundError("产物不存在: %s" % rel)
        if is_excluded(rel):
            raise ValueError("产物是中间产物、不得登记为发布物: %s" % rel)
        artifact_entries.append({"path": rel, "sha256": sha256_file(full),
                                 "size": os.path.getsize(full)})
    artifact_entries.sort(key=lambda e: e["path"])
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    return {
        "schema_version": SCHEMA_VERSION,
        "project": PROJECT,
        "generated_at_epoch": int(epoch) if epoch and epoch.isdigit() else 0,
        "generated_at_epoch_source": ("SOURCE_DATE_EPOCH" if epoch and epoch.isdigit()
                                      else "fixed-0 (SOURCE_DATE_EPOCH 未设，可复现默认值)"),
        "provenance": {
            "builder": "self-attested (unsigned)",
            "note": "未签名自述证明，不宣称 SLSA 等级；清单与产物同发布，"
                    "发布后不可改，勘误发新版清单并登记差异",
            "build_command": build_command,
        },
        "license_gate": license_gate(root),
        "toolchain": toolchain_fingerprint(),
        "inputs": inputs,
        "input_count": len(inputs),
        "input_total_bytes": sum(e["size"] for e in inputs),
        "source_tree_hash": tree_hash(inputs),
        "artifacts": artifact_entries,
        "excluded_intermediates_present": excluded_present,
        "packaging_rule": "打包清单只含 inputs+artifacts；"
                          "excluded_intermediates_present 仅报告、不得打包",
    }


def verify_manifest(root, manifest):
    """返回问题列表（空=通过）；首项即首个不等/违规项。"""
    issues = []
    if manifest.get("schema_version") != SCHEMA_VERSION:
        issues.append("schema_version 不符: %r" % manifest.get("schema_version"))
    gate = manifest.get("license_gate", {})
    live_gate = license_gate(root)
    if gate.get("formal_release_allowed") and not live_gate["license_file_present"]:
        issues.append("LICENSE 门禁违规：无 LICENSE 文件却标 formal_release_allowed=true")
    inputs = manifest.get("inputs", [])
    for e in inputs:
        if is_excluded(e["path"]):
            issues.append("打包清单含中间产物: %s" % e["path"])
    if tree_hash(inputs) != manifest.get("source_tree_hash"):
        issues.append("source_tree_hash 与 inputs 不一致（清单被篡改或损坏）")
    included, _ = collect_source_files(root)
    listed = {e["path"]: e for e in inputs}
    for rel in included:
        if rel not in listed:
            issues.append("源码文件未登记入清单: %s" % rel)
            break
    for e in inputs:
        full = os.path.join(root, e["path"])
        if not os.path.isfile(full):
            issues.append("清单文件缺失: %s" % e["path"])
            continue
        if os.path.getsize(full) != e["size"] or sha256_file(full) != e["sha256"]:
            issues.append("哈希不等（首个）: %s" % e["path"])
            break
    for e in manifest.get("artifacts", []):
        if is_excluded(e["path"]):
            issues.append("产物登记含中间产物: %s" % e["path"])
            continue
        full = os.path.join(root, e["path"])
        if not os.path.isfile(full):
            issues.append("产物缺失: %s" % e["path"])
        elif sha256_file(full) != e["sha256"]:
            issues.append("产物哈希不等: %s" % e["path"])
    return issues


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=("generate", "verify", "ledger-check",
                                        "fingerprint"))
    ap.add_argument("--root", default=os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))))
    ap.add_argument("--output", help="generate 输出路径（缺省 stdout）")
    ap.add_argument("--manifest", help="verify 的清单路径")
    ap.add_argument("--artifact", action="append", default=[],
                    help="登记发布产物相对路径（可重复）")
    ap.add_argument("--build-command", default="make build && make test")
    ap.add_argument("--formal", action="store_true",
                    help="正式发布清单；LICENSE 未定时直接失败")
    args = ap.parse_args(argv)
    root = os.path.abspath(args.root)

    if args.command == "fingerprint":
        print(json.dumps({"license_gate": license_gate(root),
                          "toolchain": toolchain_fingerprint()},
                         ensure_ascii=False, indent=2, sort_keys=True))
        return 0
    if args.command == "ledger-check":
        issues, rows = ledger_issues(root)
        packed = sum(1 for r in rows if r["packed"].replace("*", "").strip().startswith("是"))
        print("ledger: %d rows, %d packed, %d reference-only"
              % (len(rows), packed, len(rows) - packed))
        for i in issues:
            print("FAIL", i)
        print("ledger-check:", "ALL PASS" if not issues else "%d FAIL" % len(issues))
        return 1 if issues else 0
    if args.command == "generate":
        gate = license_gate(root)
        if args.formal and not gate["formal_release_allowed"]:
            print("FAIL LICENSE 门禁：%s" % gate["gate"], file=sys.stderr)
            return 1
        try:
            manifest = build_manifest(root, args.artifact, args.build_command)
        except (FileNotFoundError, ValueError) as e:
            print("FAIL", e, file=sys.stderr)
            return 1
        text = json.dumps(manifest, ensure_ascii=False, indent=2,
                          sort_keys=True) + "\n"
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(text)
            print("manifest: %d inputs, %d artifacts, tree=%s -> %s"
                  % (manifest["input_count"], len(manifest["artifacts"]),
                     manifest["source_tree_hash"][:16], args.output))
        else:
            sys.stdout.write(text)
        if not gate["formal_release_allowed"]:
            print("NOTE %s" % gate["gate"], file=sys.stderr)
        return 0
    if args.command == "verify":
        if not args.manifest:
            print("FAIL verify 须 --manifest", file=sys.stderr)
            return 2
        with open(args.manifest, encoding="utf-8") as f:
            manifest = json.load(f)
        issues = verify_manifest(root, manifest)
        for i in issues:
            print("FAIL", i)
        print("verify:", "ALL PASS (%d inputs, %d artifacts)"
              % (len(manifest.get("inputs", [])),
                 len(manifest.get("artifacts", [])))
              if not issues else "%d FAIL, first: %s" % (len(issues), issues[0]))
        return 1 if issues else 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
