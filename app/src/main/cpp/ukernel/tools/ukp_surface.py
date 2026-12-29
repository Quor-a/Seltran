#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ukp_surface.py — UKP 公开/内部面分层与跨版本 mapping 差异工具。

借 Treble sepolicy 的 public/private/mapping 分层思想，给本工程 UKP 策略
定义一条可机械判定的分界（本工程约定，不是 AOSP 原文口径）：

  public 类型   出现在对外可见标签里的类型：context 串的目标类型，以及
                filecon / propertycon / keystore2keycon 标签的类型。
                外部（vendor 侧、文件系统标签、属性/服务命名空间）能引用到
                的名字就是它，跨版本必须只增不减（mapping 兼容面）。
  internal 类型 已声明但从未出现在任何对外标签里的类型（纯内部实现，
                如与 class 同名的占位类型），可随版本自由增删。

输入既可为编译好的 .ukp（复用 tools/ukp_format.Policy），也可为 .cil 源码
（解析 type/attribute/class/context/filecon/propertycon/keystore2keycon）。

用法:
  python3 tools/ukp_surface.py policies/android37.ukp        # 单文件分层清单
  python3 tools/ukp_surface.py policies/android_base.cil     # CIL 同样可
  python3 tools/ukp_surface.py --matrix policies/            # API 26..37 mapping 差异
  python3 tools/ukp_surface.py --matrix policies/ --check    # 断言 public 只增不减
  python3 tools/ukp_surface.py --check old.ukp new.ukp       # 两文件（或多文件链）检查
  python3 tools/ukp_surface.py --matrix policies/ --json     # 机器可读输出
  python3 tools/ukp_surface.py --selftest                    # 自检（含破坏性变化检出）

--check 语义：按给定顺序逐对比较，public 类型消失 = 破坏性变化，exit 1 并
逐项列出；public 新增、internal 增删、class 新增只报告不失败。class 消失
默认只警告（版本演进中确有 class 更替，如 API 31 keystore_key ->
keystore2_key），加 --strict 时同样按破坏性处理。
"""
import argparse
import json
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ukp_format import Policy  # noqa: E402


class Surface:
    """一个策略文件的分层面：public/internal 类型 + 属性 + class。"""

    def __init__(self, path, types, public, attrs, classes):
        self.path = path
        self.types = set(types)
        self.public = set(public) & self.types
        self.internal = self.types - self.public
        self.attrs = set(attrs)
        self.classes = set(classes)


def ctx_type(ctx):
    """u:object_r:<type>:s0 / u:r:<type>:s0 -> <type>；解析不了返回 None。"""
    parts = ctx.split(":")
    return parts[2] if len(parts) >= 3 and parts[2] else None


def surface_from_ukp(path):
    p = Policy(path)
    public = set()
    for name, ty in p.ctxs:                      # context 串 -> 类型
        if ty < p.ntype:
            public.add(p.types[ty])
        t = ctx_type(name)
        if t:
            public.add(t)
    for _pat, cx, _mode in p.paths:              # filecon 标签
        if cx < p.nctx:
            t = ctx_type(p.ctxs[cx][0])
            if t:
                public.add(t)
    for c in getattr(p, "propcons", []):         # propertycon 标签
        if c["ctx"] < p.nctx:
            t = ctx_type(p.ctxs[c["ctx"]][0])
            if t:
                public.add(t)
    for c in getattr(p, "keystore2cons", []):    # keystore2keycon 标签
        if c["ctx"] < p.nctx:
            t = ctx_type(p.ctxs[c["ctx"]][0])
            if t:
                public.add(t)
    return Surface(path, p.types, public, p.attrs,
                   [name for name, _ in p.classes])


# ---- CIL 解析：够用的 s 表达式 tokenizer（与 ukp_pack 的子集对齐）----
def _tokenize(text):
    text = re.sub(r";[^\n]*", "", text)          # CIL 注释
    return re.findall(r'"(?:[^"\\]|\\.)*"|\(|\)|[^\s()]+', text)


def _parse(tokens):
    pos = [0]

    def one():
        tok = tokens[pos[0]]
        pos[0] += 1
        if tok == "(":
            out = []
            while pos[0] < len(tokens) and tokens[pos[0]] != ")":
                out.append(one())
            pos[0] += 1                          # 吃掉 ')'
            return out
        return tok.strip('"')

    forms = []
    while pos[0] < len(tokens):
        if tokens[pos[0]] == ")":
            raise ValueError("CIL 多余的 ')'")
        forms.append(one())
    return forms


def surface_from_cil(path):
    with open(path, encoding="utf-8") as f:
        forms = _parse(_tokenize(f.read()))
    types, attrs, classes, public = set(), set(), set(), set()
    for form in forms:
        if not isinstance(form, list) or not form or not isinstance(form[0], str):
            continue
        head, args = form[0], [a for a in form[1:] if isinstance(a, str)]
        if head == "type" and args:
            types.add(args[0])
        elif head == "attribute" and args:
            attrs.add(args[0])
        elif head == "class" and args:
            classes.add(args[0])
        elif head == "context" and len(args) >= 2:
            public.add(args[1])                  # (context <ctx> <type>)
            t = ctx_type(args[0])
            if t:
                public.add(t)
        elif head in ("filecon", "propertycon", "keystore2keycon") and len(args) >= 2:
            # (filecon "pat" ctx) / (propertycon "key" ctx kind) /
            # (keystore2keycon ns ctx)：标签类型即对外面，ukp_pack 会自动补 type
            t = ctx_type(args[1])
            if t:
                public.add(t)
                types.add(t)
    return Surface(path, types, public, attrs, classes)


def load_surface(path):
    if path.endswith(".ukp"):
        return surface_from_ukp(path)
    if path.endswith(".cil"):
        return surface_from_cil(path)
    raise ValueError("只支持 .ukp / .cil: %s" % path)


def fmt(items):
    items = sorted(items)
    return ", ".join(items) if items else "-"


def print_surface(s):
    print("== %s" % s.path)
    print("public   (%d, 对外标签类型, 跨版本只增不减): %s"
          % (len(s.public), fmt(s.public)))
    print("internal (%d, 未出现在对外标签): %s"
          % (len(s.internal), fmt(s.internal)))
    print("attribute(%d): %s" % (len(s.attrs), fmt(s.attrs)))
    print("class    (%d): %s" % (len(s.classes), fmt(s.classes)))


def diff_pair(a, b):
    """返回 (破坏性变化, 警告, 信息性变化)。破坏性只认 public 类型消失。"""
    breaking, warnings, info = [], [], []
    for t in sorted(a.public - b.public):
        breaking.append("public 类型消失: %s" % t)
    for c in sorted(a.classes - b.classes):
        warnings.append("class 消失: %s（版本演进更替或破坏性，--strict 时失败）" % c)
    for label, old, new in (("public 新增", a.public, b.public),
                            ("internal 新增", a.internal, b.internal),
                            ("internal 消失", b.internal, a.internal),
                            ("class 新增", a.classes, b.classes),
                            ("attribute 新增", a.attrs, b.attrs),
                            ("attribute 消失", b.attrs, a.attrs)):
        delta = sorted(new - old)
        if delta:
            info.append("%s: %s" % (label, ", ".join(delta)))
    return breaking, warnings, info


def matrix_surfaces(directory):
    out = []
    for api in range(26, 38):
        f = os.path.join(directory, "android%d.ukp" % api)
        if os.path.exists(f):
            out.append((api, load_surface(f)))
    if not out:
        raise ValueError("%s 下没有 android26..37.ukp" % directory)
    return out


def run_matrix(directory, check, as_json, strict=False):
    rows = matrix_surfaces(directory)
    stable_public = set.intersection(*[s.public for _, s in rows])
    all_public = set.union(*[s.public for _, s in rows])
    steps, breaking_all = [], []
    prev = None
    for api, s in rows:
        step = {"api": api, "types": len(s.types), "public": len(s.public),
                "internal": len(s.internal), "classes": len(s.classes)}
        if prev is not None:
            breaking, warnings, info = diff_pair(prev[1], s)
            if strict:
                breaking += warnings
            step["from_api"] = prev[0]
            step["breaking"] = breaking
            step["warnings"] = warnings
            step["info"] = info
            step["types_added"] = sorted(s.types - prev[1].types)
            step["types_removed"] = sorted(prev[1].types - s.types)
            breaking_all += ["API %d->%d %s" % (prev[0], api, b) for b in breaking]
        steps.append(step)
        prev = (api, s)
    if as_json:
        print(json.dumps({
            "matrix": steps,
            "stable_public": sorted(stable_public),
            "public_union": sorted(all_public),
            "breaking": breaking_all,
        }, ensure_ascii=False, indent=2))
    else:
        print("UKP mapping 矩阵 (%s): public=对外标签类型, 只增不减为兼容面" % directory)
        print("%-5s %-6s %-7s %-9s %-7s %s" %
              ("API", "types", "public", "internal", "class", "与上一代差异"))
        for step in steps:
            if "from_api" not in step:
                delta = "(基线)"
            else:
                parts = []
                if step["types_added"]:
                    parts.append("+type " + ",".join(step["types_added"]))
                if step["types_removed"]:
                    parts.append("-type " + ",".join(step["types_removed"]))
                parts += step["info"]
                parts += ["WARN " + w for w in step["warnings"]]
                parts += ["BREAKING " + b for b in step["breaking"]]
                delta = "; ".join(parts) if parts else "无变化"
            print("%-5d %-6d %-7d %-9d %-7d %s" %
                  (step["api"], step["types"], step["public"],
                   step["internal"], step["classes"], delta))
        print("跨版本稳定 public（%d 代交集, %d): %s"
              % (len(rows), len(stable_public), fmt(stable_public)))
        if all_public != stable_public:
            print("非全代存在的 public: %s" % fmt(all_public - stable_public))
        first, last = rows[0][1], rows[-1][1]
        print("首末对照 API %d->%d: +type %s / -type %s / +class %s / -class %s"
              % (rows[0][0], rows[-1][0], fmt(last.types - first.types),
                 fmt(first.types - last.types), fmt(last.classes - first.classes),
                 fmt(first.classes - last.classes)))
    if check:
        if breaking_all:
            print("CHECK FAIL: public 面破坏性变化 %d 项:" % len(breaking_all))
            for b in breaking_all:
                print("  " + b)
            return 1
        print("CHECK OK: API %d..%d public 面只增不减（稳定面 %d 个类型）"
              % (rows[0][0], rows[-1][0], len(stable_public)))
    return 0


def run_files(paths, check, as_json, strict=False):
    surfaces = [load_surface(p) for p in paths]
    if as_json:
        print(json.dumps([{
            "path": s.path, "public": sorted(s.public),
            "internal": sorted(s.internal), "attrs": sorted(s.attrs),
            "classes": sorted(s.classes)} for s in surfaces],
            ensure_ascii=False, indent=2))
    else:
        for s in surfaces:
            print_surface(s)
    if check:
        if len(surfaces) < 2:
            print("error: --check 需要至少两个文件（或 --matrix DIR）",
                  file=sys.stderr)
            return 2
        bad = []
        for a, b in zip(surfaces, surfaces[1:]):
            breaking, warnings, info = diff_pair(a, b)
            if strict:
                breaking += warnings
            for line in warnings:
                print("warn %s -> %s: %s" % (a.path, b.path, line))
            for line in info:
                print("info %s -> %s: %s" % (a.path, b.path, line))
            bad += ["%s -> %s: %s" % (a.path, b.path, x) for x in breaking]
        if bad:
            print("CHECK FAIL: 破坏性变化 %d 项:" % len(bad))
            for b in bad:
                print("  " + b)
            return 1
        print("CHECK OK: public 面只增不减（%d 个文件链）" % len(surfaces))
    return 0


def selftest():
    """构造 CIL 对：新增 public 应通过，删除 public / class 应被检出。"""
    base = ('(type init) (type app_data_file) (type internal_only)\n'
            '(attribute domain) (class file (read))\n'
            '(context u:r:init:s0 init)\n'
            '(filecon "/data/.*" u:object_r:app_data_file:s0)\n')
    grown = base + '(type new_prop)\n(propertycon "ro.x" u:object_r:new_prop:s0 prefix)\n'
    shrunk = ('(type init) (type internal_only) (attribute domain)\n'
              '(context u:r:init:s0 init)\n')          # app_data_file 与 class file 消失
    with tempfile.TemporaryDirectory() as d:
        paths = {}
        for name, text in (("base", base), ("grown", grown), ("shrunk", shrunk)):
            paths[name] = os.path.join(d, name + ".cil")
            with open(paths[name], "w", encoding="utf-8") as f:
                f.write(text)
        s = load_surface(paths["base"])
        assert s.public == {"init", "app_data_file"}, s.public
        assert s.internal == {"internal_only"}, s.internal
        assert run_files([paths["base"], paths["grown"]], check=True,
                         as_json=False) == 0
        assert run_files([paths["base"], paths["shrunk"]], check=True,
                         as_json=False) == 1
    print("selftest OK: CIL 分层 + public 新增放行 + public/class 消失检出")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("files", nargs="*", help=".ukp / .cil 文件（--check 时按顺序成链）")
    ap.add_argument("--matrix", metavar="DIR", help="对 DIR/android26..37.ukp 做 mapping 差异")
    ap.add_argument("--check", action="store_true",
                    help="断言 public 面只增不减（破坏性变化 exit 1）")
    ap.add_argument("--strict", action="store_true",
                    help="--check 时 class 消失也按破坏性处理")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    try:
        if a.selftest:
            return selftest()
        if a.matrix:
            return run_matrix(a.matrix, a.check, a.json, a.strict)
        if a.files:
            return run_files(a.files, a.check, a.json, a.strict)
        ap.error("需要文件参数、--matrix DIR 或 --selftest")
    except (ValueError, IndexError, KeyError, OSError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
