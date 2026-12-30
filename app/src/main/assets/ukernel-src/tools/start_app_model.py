#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""自有「开始」启动器模型（clean-room，phase1）。

规格来源：公开行为观察（固定区/最近添加/全部按字母分组/搜索/
长按固定到主屏幕/电源关机/第二入口图标默认关可开关/程序清单
文件跨会话存在），实现与命名均为自有，不含任何第三方代码、
商标或图标。只放行口径：启动只登记意图，不做拒绝式策略；
写/读/删保留（目录可删可重建）。
"""
import calendar
import copy
import csv
import datetime
import io
import json
import os
import shlex
import struct
import unicodedata
import xml.etree.ElementTree as ET


class StartError(Exception):
    pass


def _fold(s):
    s = unicodedata.normalize("NFD", str(s)).casefold()
    return "".join(c for c in s if unicodedata.category(c) != "Mn")


def _letter(name):
    s = _fold(name).strip().upper()
    return s[0] if s and "A" <= s[0] <= "Z" else "#"


_EXEC_FIELD_CODES = {"%f", "%F", "%u", "%U", "%d", "%D", "%n", "%N",
                     "%i", "%c", "%k", "%v", "%m"}


def parse_desktop_entry(text):
    """解析 freedesktop .desktop 的 [Desktop Entry] 段（公开规格）。

    返回 dict；缺 Name/Exec 或段缺失响亮拒。本地化 Name[xx] 保留
    在 name_localized，Name 为缺省名。Exec 字段码剥除、%% 还原 %。
    """
    section = None
    kv = {}
    localized = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            continue
        if section != "Desktop Entry" or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key, val = key.strip(), val.strip()
        if key.startswith("Name[") and key.endswith("]"):
            localized[key[5:-1]] = val
        elif key not in kv:
            kv[key] = val
    if not kv.get("Name") or not kv.get("Exec"):
        raise StartError("bad-desktop-entry")
    try:
        argv = shlex.split(kv["Exec"])
    except ValueError:
        raise StartError("bad-desktop-exec")
    argv = [a.replace("%%", "%") for a in argv
            if a not in _EXEC_FIELD_CODES]
    if not argv:
        raise StartError("bad-desktop-exec")
    return {
        "name": kv["Name"], "name_localized": localized,
        "target": argv[0], "args": argv[1:],
        "icon": kv.get("Icon") or None,
        "type": kv.get("Type", "Application"),
        "no_display": kv.get("NoDisplay", "").lower() == "true",
        "hidden": kv.get("Hidden", "").lower() == "true",
        "categories": [c for c in kv.get("Categories", "").split(";") if c],
        "keywords": [c for c in kv.get("Keywords", "").split(";") if c],
        "generic_name": kv.get("GenericName") or None,
        "terminal": kv.get("Terminal", "").lower() == "true",
    }


def _validate_categories(categories):
    """类别表校验（phase11）：非空 list[str]，逐项为无分隔符/
    等号/空白的词，去重保序；坏形响亮拒不静默改写。"""
    if not isinstance(categories, (list, tuple)) or not categories:
        raise StartError("bad-category")
    out = []
    for cat in categories:
        if not isinstance(cat, str) or not cat \
                or any(c in cat for c in ";= \t\r\n"):
            raise StartError("bad-category")
        if cat not in out:
            out.append(cat)
    return out


def update_desktop_categories(text, categories):
    """把 .desktop 主段 Categories 改写为给定类别表（phase11，
    clean-room 公开规格）：只动 [Desktop Entry] 段的 Categories
    行（缺失则段末插入），注释/本地化名/其它键/动作段原样
    保留；条目本身坏形（缺段/Name/Exec）响亮拒。幂等。"""
    cats = _validate_categories(categories)
    parse_desktop_entry(text)   # 坏条目先拒，不改写坏文件
    new_line = "Categories=" + ";".join(cats) + ";"
    lines = text.splitlines()
    section = None
    out, done, insert_at = [], False, None
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            if section == "Desktop Entry" and not done:
                insert_at = len(out)
            section = stripped[1:-1]
            out.append(line)
            continue
        if section == "Desktop Entry" \
                and stripped.startswith("Categories="):
            if not done:
                out.append(new_line)
                done = True
            # 主段重复 Categories 行丢弃，避免旧值残留误读
            continue
        out.append(line)
    if not done:
        if section == "Desktop Entry":
            insert_at = len(out)
        if insert_at is None:
            raise StartError("bad-desktop-entry")
        out.insert(insert_at, new_line)
    return "\n".join(out) + "\n"


def parse_directory_entry(text):
    """解析 .directory（菜单目录名，公开规格）：Name/本地化/Icon。"""
    section = None
    kv, localized = {}, {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            continue
        if section != "Desktop Entry" or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key, val = key.strip(), val.strip()
        if key.startswith("Name[") and key.endswith("]"):
            localized[key[5:-1]] = val
        elif key not in kv:
            kv[key] = val
    if not kv.get("Name"):
        raise StartError("bad-directory-entry")
    return {"name": kv["Name"], "name_localized": localized,
            "icon": kv.get("Icon") or None,
            "type": kv.get("Type", "Directory")}


def _menu_rule(elem):
    """Include/Exclude 子规则树 -> (kind, value/children)。"""
    kids = list(elem)
    if elem.tag in ("Category", "Filename"):
        val = (elem.text or "").strip()
        if not val:
            raise StartError("bad-menu-rule")
        return (elem.tag.lower(), val)
    if elem.tag == "All":
        return ("all", None)
    if elem.tag in ("Or", "And", "Not"):
        if not kids:
            raise StartError("bad-menu-rule")
        return (elem.tag.lower(), [_menu_rule(k) for k in kids])
    raise StartError("bad-menu-rule")


def _menu_layout(elem):
    """Layout/DefaultLayout 子元素 -> 顺序条目表（phase6）。"""
    out = []
    for child in elem:
        if child.tag in ("Menuname", "Filename"):
            val = (child.text or "").strip()
            if not val:
                raise StartError("bad-menu-layout")
            item = {"type": child.tag.lower(), "value": val}
            if child.tag == "Menuname":
                item["show_empty"] = child.get("show_empty") == "true"
            out.append(item)
        elif child.tag == "Separator":
            out.append({"type": "separator"})
        elif child.tag == "Merge":
            kind = child.get("type", "all")
            if kind not in ("menus", "files", "all"):
                raise StartError("bad-menu-layout")
            out.append({"type": "merge", "value": kind})
        else:
            raise StartError("bad-menu-layout")
    return out


def parse_menu(text):
    """解析 freedesktop .menu XML（公开规格子集，phase5+6）。

    Menu 嵌套、Name、Directory、Include/Exclude（Category/
    Filename/All/Or/And/Not）；phase6 增 MergeFile/AppDir/
    DirectoryDir/DefaultAppDirs/DefaultDirectoryDirs/MergeDir/
    DefaultMergeDirs、Deleted/NotDeleted（顺序后者胜）、
    Layout/DefaultLayout（Menuname/Filename/Separator/Merge）。
    坏 XML/无 Name/坏规则/坏布局响亮拒，未知元素登记 ignored。"""
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        raise StartError("bad-menu-xml")
    if root.tag != "Menu":
        raise StartError("bad-menu-root")

    def parse_menu_elem(elem):
        node = {"name": None, "directory": None, "include": [],
                "exclude": [], "submenus": [], "ignored": [],
                "merge_files": [], "merge_dirs": [], "app_dirs": [],
                "directory_dirs": [], "default_app_dirs": False,
                "default_directory_dirs": False,
                "default_merge_dirs": False, "deleted": False,
                "deleted_set": False,
                "layout": None, "default_layout": None,
                "moves": [], "moves_applied": [], "moves_missing": []}
        for child in elem:
            text = (child.text or "").strip()
            if child.tag == "Name":
                node["name"] = text
            elif child.tag == "Directory":
                node["directory"] = text
            elif child.tag in ("Include", "Exclude"):
                rules = [_menu_rule(k) for k in child]
                if not rules:
                    raise StartError("bad-menu-rule")
                node[child.tag.lower()].append(
                    rules[0] if len(rules) == 1 else ("or", rules))
            elif child.tag == "Menu":
                node["submenus"].append(parse_menu_elem(child))
            elif child.tag in ("MergeFile", "MergeDir", "AppDir",
                               "DirectoryDir"):
                if not text:
                    raise StartError("bad-menu-path")
                key = {"MergeFile": "merge_files",
                       "MergeDir": "merge_dirs", "AppDir": "app_dirs",
                       "DirectoryDir": "directory_dirs"}[child.tag]
                node[key].append(text)
            elif child.tag in ("DefaultAppDirs", "DefaultDirectoryDirs",
                               "DefaultMergeDirs"):
                key = {"DefaultAppDirs": "default_app_dirs",
                       "DefaultDirectoryDirs": "default_directory_dirs",
                       "DefaultMergeDirs": "default_merge_dirs"}[child.tag]
                node[key] = True
            elif child.tag == "Deleted":
                node["deleted"] = True
                node["deleted_set"] = True
            elif child.tag == "NotDeleted":
                node["deleted"] = False
                node["deleted_set"] = True
            elif child.tag == "Layout":
                node["layout"] = _menu_layout(child)
            elif child.tag == "DefaultLayout":
                node["default_layout"] = _menu_layout(child)
            elif child.tag == "Move":
                # phase7: <Move><Old>路径</Old><New>路径</New></Move>
                # 路径为相对本菜单的斜杠分隔子菜单名链。
                old = new = None
                for part in child:
                    ptext = (part.text or "").strip()
                    if part.tag == "Old" and old is None:
                        old = ptext
                    elif part.tag == "New" and new is None:
                        new = ptext
                    else:
                        raise StartError("bad-menu-move")
                for path in (old, new):
                    if not path or any(not c.strip()
                                       for c in path.split("/")):
                        raise StartError("bad-menu-move")
                old = "/".join(c.strip() for c in old.split("/"))
                new = "/".join(c.strip() for c in new.split("/"))
                if old == new:
                    raise StartError("bad-menu-move")
                node["moves"].append({"old": old, "new": new})
            else:
                node["ignored"].append(child.tag)
        if not node["name"]:
            raise StartError("bad-menu-name")
        return node

    return parse_menu_elem(root)


def _empty_menu(name):
    return {"name": name, "directory": None, "include": [],
            "exclude": [], "submenus": [], "ignored": [],
            "merge_files": [], "merge_dirs": [], "app_dirs": [],
            "directory_dirs": [], "default_app_dirs": False,
            "default_directory_dirs": False,
            "default_merge_dirs": False, "deleted": False,
            "deleted_set": False, "layout": None,
            "default_layout": None, "moves": [],
            "moves_applied": [], "moves_missing": []}


def _find_menu_parent(node, parts):
    """parts 路径的父菜单与末名；任一级缺失回 (None, 末名)。"""
    cur = node
    for part in parts[:-1]:
        nxt = next((m for m in cur["submenus"] if m["name"] == part),
                   None)
        if nxt is None:
            return None, parts[-1]
        cur = nxt
    return cur, parts[-1]


def _apply_moves(node, stats=None, recursive=True):
    """就地应用 node 子树内的 Move（phase7，子菜单先行）。

    旧路径缺失登记 missing 不中断；新路径父链缺失自动建空菜单；
    目标已存在则把被移菜单合并进目标（不丢 Include/子菜单）；
    移入自身后代登记 error 跳过。同父改名同步 Layout 的
    Menuname 引用。应用后清空 moves 并登记 moves_applied。"""
    if stats is None:
        stats = {"applied": [], "missing": [], "errors": []}
    if recursive:
        for sub in list(node.get("submenus") or []):
            _apply_moves(sub, stats)
    for move in node.get("moves") or []:
        old_parts = move["old"].split("/")
        new_parts = move["new"].split("/")
        if new_parts[:len(old_parts)] == old_parts \
                and len(new_parts) > len(old_parts):
            stats["errors"].append(dict(move, error="move-into-descendant"))
            node.setdefault("moves_missing", []).append(
                dict(move, error="move-into-descendant"))
            continue
        src_parent, old_name = _find_menu_parent(node, old_parts)
        moved = None
        if src_parent is not None:
            moved = next((m for m in src_parent["submenus"]
                          if m["name"] == old_name), None)
        if moved is None:
            stats["missing"].append(dict(move))
            node.setdefault("moves_missing", []).append(dict(move))
            continue
        # 建新父链（在摘除前建，避免旧父被误摘后引用失效）
        dst_parent = node
        for part in new_parts[:-1]:
            nxt = next((m for m in dst_parent["submenus"]
                        if m["name"] == part), None)
            if nxt is None:
                nxt = _empty_menu(part)
                dst_parent["submenus"].append(nxt)
            dst_parent = nxt
        new_name = new_parts[-1]
        target = next((m for m in dst_parent["submenus"]
                       if m["name"] == new_name), None)
        src_parent["submenus"].remove(moved)
        if target is not None and target is not moved:
            _merge_into(target, moved)
        elif target is None:
            moved["name"] = new_name
            dst_parent["submenus"].append(moved)
        if src_parent is dst_parent:
            for key in ("layout", "default_layout"):
                for item in src_parent.get(key) or []:
                    if item.get("type") == "menuname" \
                            and item.get("value") == old_name:
                        item["value"] = new_name
        stats["applied"].append(dict(move))
        node.setdefault("moves_applied", []).append(dict(move))
    node["moves"] = []
    return stats


def apply_menu_moves(menu):
    """应用 .menu Move 改名/迁移（phase7）：不改入参，
    回 {menu, applied, missing, errors}。"""
    out = copy.deepcopy(menu)
    stats = _apply_moves(out)
    return {"menu": out, "applied": stats["applied"],
            "missing": stats["missing"], "errors": stats["errors"]}


def merge_menus(base, overlay):
    """同名菜单递归合并（phase6，.menu MergeFile 语义子集）。

    overlay 的 Include/Exclude 追加（并集）、Directory/Layout/
    Deleted 仅 overlay 显式 Deleted/NotDeleted 时覆盖、
    路径表追加去重、子菜单同名递归合并、新子菜单追加。
    不改动入参，返回新树。根名不同响亮拒。"""
    if base["name"] != overlay["name"]:
        raise StartError("bad-menu-merge-name")
    out = copy.deepcopy(base)
    _merge_into(out, overlay)
    return out


def _merge_into(out, overlay):
    # phase7: overlay 的 Move 先作用于已有树，再合并 overlay
    # 子菜单，使改名后的同名定义落到新位置合并而非复活旧名。
    if out.get("moves") or overlay.get("moves"):
        holder = copy.deepcopy(out)
        stats = {"applied": [], "missing": [], "errors": []}
        # 先规范化已有树的 Move，再应用 overlay 的 Move；
        # 只应用本层（子层 moves 随各自递归合并处理）。
        _apply_moves(holder, stats, recursive=False)
        holder["moves"] = copy.deepcopy(overlay.get("moves") or [])
        _apply_moves(holder, stats, recursive=False)
        out.clear()
        out.update(holder)
        out["moves"] = []
    if overlay.get("directory"):
        out["directory"] = overlay["directory"]
    for key in ("include", "exclude"):
        out[key].extend(copy.deepcopy(overlay.get(key) or []))
    for key in ("merge_files", "merge_dirs", "app_dirs",
                "directory_dirs", "ignored"):
        for v in overlay.get(key) or []:
            if v not in out[key]:
                out[key].append(v)
    for key in ("default_app_dirs", "default_directory_dirs",
                "default_merge_dirs"):
        out[key] = bool(out.get(key) or overlay.get(key))
    if overlay.get("deleted_set"):
        out["deleted"] = bool(overlay.get("deleted"))
        out["deleted_set"] = True
    if overlay.get("layout") is not None:
        out["layout"] = copy.deepcopy(overlay["layout"])
    if overlay.get("default_layout") is not None:
        out["default_layout"] = copy.deepcopy(overlay["default_layout"])
    by_name = {m["name"]: m for m in out["submenus"]}
    for sub in overlay.get("submenus") or []:
        if sub["name"] in by_name:
            _merge_into(by_name[sub["name"]], sub)
        else:
            out["submenus"].append(copy.deepcopy(sub))


def _xml_text(text):
    return (str(text).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;"))


def _serialize_rule(rule, indent):
    """规则树 -> XML 行（phase10，与 _menu_rule 互逆）。"""
    pad = "  " * indent
    if not isinstance(rule, (list, tuple)) or len(rule) != 2:
        raise StartError("bad-menu-rule")
    kind, val = rule
    if kind in ("category", "filename"):
        if not isinstance(val, str) or not val.strip():
            raise StartError("bad-menu-rule")
        tag = "Category" if kind == "category" else "Filename"
        return ["%s<%s>%s</%s>" % (pad, tag, _xml_text(val), tag)]
    if kind == "all":
        return [pad + "<All/>"]
    if kind in ("or", "and", "not"):
        if not isinstance(val, (list, tuple)) or not val:
            raise StartError("bad-menu-rule")
        tag = kind.capitalize()
        lines = ["%s<%s>" % (pad, tag)]
        for sub in val:
            lines += _serialize_rule(sub, indent + 1)
        lines.append("%s</%s>" % (pad, tag))
        return lines
    raise StartError("bad-menu-rule")


def _serialize_layout(items, tag, indent):
    pad = "  " * indent
    if not isinstance(items, (list, tuple)):
        raise StartError("bad-menu-layout")
    lines = ["%s<%s>" % (pad, tag)]
    for item in items:
        if not isinstance(item, dict):
            raise StartError("bad-menu-layout")
        kind = item.get("type")
        if kind == "separator":
            lines.append(pad + "  <Separator/>")
        elif kind == "merge":
            if item.get("value") not in ("menus", "files", "all"):
                raise StartError("bad-menu-layout")
            lines.append('%s  <Merge type="%s"/>'
                         % (pad, item["value"]))
        elif kind in ("menuname", "filename"):
            val = item.get("value")
            if not isinstance(val, str) or not val.strip():
                raise StartError("bad-menu-layout")
            elem = "Menuname" if kind == "menuname" else "Filename"
            attr = ""
            if kind == "menuname" and item.get("show_empty"):
                attr = ' show_empty="true"'
            lines.append("%s  <%s%s>%s</%s>"
                         % (pad, elem, attr, _xml_text(val), elem))
        else:
            raise StartError("bad-menu-layout")
    lines.append("%s</%s>" % (pad, tag))
    return lines


def serialize_menu(menu):
    """菜单树 -> .menu XML 全文（phase10，parse_menu 互逆子集）。

    Name/Directory/Include/Exclude/MergeFile/MergeDir/AppDir/
    DirectoryDir/Default*/Deleted/NotDeleted/Layout/
    DefaultLayout/Move/子菜单全序列化，parse 回来同形。
    ignored 未知元素无法还原响亮拒不静默丢；moves_applied/
    moves_missing 为应用历史不写回（Move 本体写回）。"""
    lines = ['<?xml version="1.0" encoding="UTF-8"?>']

    def emit(node, indent):
        if not isinstance(node, dict) \
                or not isinstance(node.get("name"), str) \
                or not node["name"].strip():
            raise StartError("bad-menu-name")
        if node.get("ignored"):
            raise StartError("menu-ignored-not-serializable")
        pad = "  " * indent
        out = [pad + "<Menu>"]
        out.append("%s  <Name>%s</Name>"
                   % (pad, _xml_text(node["name"])))
        if node.get("directory"):
            out.append("%s  <Directory>%s</Directory>"
                       % (pad, _xml_text(node["directory"])))
        for key, tag in (("merge_files", "MergeFile"),
                         ("merge_dirs", "MergeDir"),
                         ("app_dirs", "AppDir"),
                         ("directory_dirs", "DirectoryDir")):
            for val in node.get(key) or []:
                if not isinstance(val, str) or not val.strip():
                    raise StartError("bad-menu-path")
                out.append("%s  <%s>%s</%s>"
                           % (pad, tag, _xml_text(val), tag))
        for key, tag in (("default_app_dirs", "DefaultAppDirs"),
                         ("default_directory_dirs",
                          "DefaultDirectoryDirs"),
                         ("default_merge_dirs", "DefaultMergeDirs")):
            if node.get(key):
                out.append("%s  <%s/>" % (pad, tag))
        if node.get("deleted_set"):
            out.append(pad + ("  <Deleted/>" if node.get("deleted")
                              else "  <NotDeleted/>"))
        for key, tag in (("include", "Include"),
                         ("exclude", "Exclude")):
            for rule in node.get(key) or []:
                out.append("%s  <%s>" % (pad, tag))
                out += _serialize_rule(rule, indent + 2)
                out.append("%s  </%s>" % (pad, tag))
        if node.get("layout") is not None:
            out += _serialize_layout(node["layout"], "Layout",
                                     indent + 1)
        if node.get("default_layout") is not None:
            out += _serialize_layout(node["default_layout"],
                                     "DefaultLayout", indent + 1)
        for move in node.get("moves") or []:
            if not isinstance(move, dict) \
                    or not move.get("old") or not move.get("new"):
                raise StartError("bad-menu-move")
            out.append(pad + "  <Move>")
            out.append("%s    <Old>%s</Old>"
                       % (pad, _xml_text(move["old"])))
            out.append("%s    <New>%s</New>"
                       % (pad, _xml_text(move["new"])))
            out.append(pad + "  </Move>")
        for sub in node.get("submenus") or []:
            out += emit(sub, indent + 1)
        out.append(pad + "</Menu>")
        return out

    lines += emit(menu, 0)
    return "\n".join(lines) + "\n"


_CATEGORY_LABELS = {
    "en": {"AudioVideo": "Multimedia", "Development": "Development",
           "Education": "Education", "Game": "Games",
           "Graphics": "Graphics", "Network": "Internet",
           "Office": "Office", "Science": "Science",
           "Settings": "Settings", "System": "System",
           "Utility": "Accessories", "Other": "Other"},
    "zh": {"AudioVideo": "影音", "Development": "开发",
           "Education": "教育", "Game": "游戏", "Graphics": "图形",
           "Network": "网络", "Office": "办公", "Science": "科学",
           "Settings": "设置", "System": "系统", "Utility": "附件",
           "Other": "其他"},
    "ja": {"AudioVideo": "マルチメディア", "Development": "開発",
           "Education": "教育", "Game": "ゲーム",
           "Graphics": "グラフィックス", "Network": "インターネット",
           "Office": "オフィス", "Science": "科学",
           "Settings": "設定", "System": "システム",
           "Utility": "アクセサリ", "Other": "その他"},
}


def category_label(category, locale=None):
    """主类别本地化名：locale 前缀回退（zh-Hans-CN->zh），未知回 en。"""
    if locale:
        loc = str(locale).replace("_", "-")
        while loc:
            if loc in _CATEGORY_LABELS:
                return _CATEGORY_LABELS[loc].get(
                    category, _CATEGORY_LABELS["en"].get(category, category))
            loc = loc.rpartition("-")[0]
    return _CATEGORY_LABELS["en"].get(category, category)


def _icon_file_info(path):
    """校验图标文件头并取尺寸；坏形返回 None（不冒充）。"""
    try:
        with open(path, "rb") as f:
            head = f.read(64)
    except OSError:
        return None
    if head.startswith(b"\x89PNG\r\n\x1a\n") and len(head) >= 24 \
            and head[12:16] == b"IHDR":
        w, h = struct.unpack(">II", head[16:24])
        if w and h:
            return {"path": path, "format": "png", "width": w, "height": h}
        return None
    text = head.decode("utf-8", "ignore")
    if "<svg" in text:
        return {"path": path, "format": "svg", "width": 0, "height": 0}
    if "XPM" in text:
        return {"path": path, "format": "xpm", "width": 0, "height": 0}
    return None


class StartLauncher:
    """程序目录 + 固定/最近/全部三段 + 搜索 + 启动意图 + 电源。"""

    def __init__(self, recent_window=7 * 24 * 3600):
        self.apps = {}          # id -> dict
        self.pins = []          # 有序 id 列表
        self.entry_enabled = False   # 第二入口图标默认关
        self.session_running = False
        self.recent_window = recent_window
        self.launches = []
        self.windows = {}       # window_id -> dict（任务栏面）
        self._next_window = 1
        self._compositor = None
        self.display = (1080, 2400)   # phase3 窗口几何基准
        self.shortcuts = {}     # shortcut_id -> dict（主屏幕快捷方式）
        self._alias_transitions = 0
        # phase4 会话/电源状态机：stopped/running，pending 为待确认电源动作
        self.session_state = "stopped"
        self.session_generation = 0
        self.pending_power = None
        self._session_start_pending = False
        # phase5 会话进程监督：崩溃重启策略（窗口内上限+退避登记）
        self.restart_policy = {"max_restarts": 3, "window": 60,
                               "backoff": 1}
        self._restart_history = []   # [(now, exit_code)]
        self.session_exit_code = None
        # phase12 写回备份/回滚账本：.menu/.desktop 真写回前
        # 原文入账，可回滚（新建文件回滚为真删）；id 不复用
        self._writeback_ledger = []
        self._next_writeback = 1

    # ---- 目录 ----
    def add_app(self, app_id, name, target, installed_at=0, icon=None,
                categories=None, keywords=None):
        if not app_id or not name or not target:
            raise StartError("empty-field")
        if app_id in self.apps:
            raise StartError("duplicate-id")
        self.apps[app_id] = {"id": app_id, "name": name, "target": target,
                             "installed_at": int(installed_at), "icon": icon,
                             "last_used": 0, "use_count": 0,
                             "categories": list(categories or []),
                             "keywords": list(keywords or [])}
        return app_id

    def remove_app(self, app_id):
        if app_id not in self.apps:
            raise StartError("unknown-id")
        del self.apps[app_id]
        if app_id in self.pins:
            self.pins.remove(app_id)
        for wid in [w for w, win in self.windows.items()
                    if win["app_id"] == app_id]:
            self.close_window(wid)
        for sid in [s for s, sc in self.shortcuts.items()
                    if sc["app_id"] == app_id]:
            del self.shortcuts[sid]

    def import_catalog(self, text):
        """自有清单格式 v1：首行 '1'，其后 name\\ttarget\\tpinned(0/序)。"""
        lines = text.splitlines()
        if not lines or lines[0].strip() != "1":
            raise StartError("bad-catalog-version")
        added = 0
        for line in lines[1:]:
            if not line.strip():
                continue
            parts = line.split("\t")
            if len(parts) < 2 or not parts[0] or not parts[1]:
                raise StartError("bad-catalog-line")
            app_id = parts[1]
            if app_id in self.apps:
                continue
            self.add_app(app_id, parts[0], parts[1])
            added += 1
            if len(parts) > 2 and parts[2].isdigit() and int(parts[2]) > 0:
                self.pin(app_id)
        return added

    # ---- 固定 ----
    def pin(self, app_id):
        if app_id not in self.apps:
            raise StartError("unknown-id")
        if app_id not in self.pins:
            self.pins.append(app_id)

    def unpin(self, app_id):
        if app_id in self.pins:
            self.pins.remove(app_id)

    def move_pin(self, app_id, to_index):
        if app_id not in self.pins:
            raise StartError("not-pinned")
        self.pins.remove(app_id)
        self.pins.insert(max(0, min(to_index, len(self.pins))), app_id)

    # ---- 三段视图 ----
    def sections(self, now=0):
        pinned = [self.apps[i] for i in self.pins if i in self.apps]
        recent = [a for a in self.apps.values()
                  if now and 0 <= now - a["installed_at"] <= self.recent_window]
        recent.sort(key=lambda a: -a["installed_at"])
        grouped = {}
        for a in sorted(self.apps.values(), key=lambda x: _fold(x["name"])):
            grouped.setdefault(_letter(a["name"]), []).append(a)
        return {"pinned": pinned, "recent": recent,
                "recently_used": self.recently_used(),
                "categories": self.category_sections(),
                "all": [(k, grouped[k]) for k in sorted(grouped)]}

    # ---- 类别分组 / 最近使用（phase4）----
    _MAIN_CATEGORIES = ("AudioVideo", "Development", "Education", "Game",
                        "Graphics", "Network", "Office", "Science",
                        "Settings", "System", "Utility")

    def category_sections(self):
        """freedesktop 主类别分组：应用入其每个主类别（去重），
        无主类别入 Other；组内按折叠名排序，空组不出现。"""
        groups = {}
        for a in self.apps.values():
            mains = []
            for c in a.get("categories") or []:
                if c in self._MAIN_CATEGORIES and c not in mains:
                    mains.append(c)
            for c in mains or ["Other"]:
                groups.setdefault(c, []).append(a)
        order = [c for c in self._MAIN_CATEGORIES if c in groups]
        if "Other" in groups:
            order.append("Other")
        return [(c, sorted(groups[c], key=lambda x: _fold(x["name"])))
                for c in order]

    def recently_used(self, limit=10):
        if not isinstance(limit, int) or limit <= 0:
            raise StartError("bad-limit")
        used = [a for a in self.apps.values() if a.get("last_used")]
        used.sort(key=lambda a: (-a["last_used"], _fold(a["name"])))
        return used[:limit]

    def clear_usage_history(self):
        """删使用历史（最近使用段真清空，可再启动重建）。
        phase9：启动登记同源真删，来源统计随之归零。"""
        n = 0
        for a in self.apps.values():
            if a.get("last_used") or a.get("use_count"):
                n += 1
            a["last_used"] = 0
            a["use_count"] = 0
        self.launches.clear()
        return n

    def search(self, query, locale=None):
        """搜索名/本地化名/target/关键词/类别；结果富集图标、
        快捷方式、固定与使用计数（副本，不改目录）。"""
        q = _fold(query).strip()
        if not q:
            return []
        shortcut_of = {sc["app_id"]: sid
                       for sid, sc in self.shortcuts.items()}
        hits = []
        for a in self.apps.values():
            base = a["target"].replace("\\", "/").rsplit("/", 1)[-1]
            names = [a["name"]]
            loc = a.get("name_localized") or {}
            if locale and loc.get(locale):
                names.insert(0, loc[locale])
            names += [v for k, v in loc.items() if k != locale]
            if a.get("generic_name"):
                names.append(a["generic_name"])
            folded = [_fold(n) for n in names]
            base_f = _fold(base)
            extra = [_fold(k) for k in a.get("keywords") or []]
            extra += [_fold(c) for c in a.get("categories") or []]
            if any(q in n for n in folded) or q in base_f \
                    or any(q in e for e in extra):
                if any(n.startswith(q) for n in folded):
                    rank = 0
                elif base_f.startswith(q):
                    rank = 1
                elif any(q in n for n in folded) or q in base_f:
                    rank = 2
                else:
                    rank = 3
                hit = dict(a)
                hit["pinned"] = a["id"] in self.pins
                hit["shortcut_id"] = shortcut_of.get(a["id"])
                hit["use_count"] = a.get("use_count", 0)
                hits.append((rank, folded[0], hit))
        hits.sort(key=lambda t: (t[0], t[1]))
        return [h for _, _, h in hits]

    # ---- 启动/电源/入口 ----
    _WINDOW_MODES = ("fullscreen", "split-left", "split-right",
                     "split-top", "split-bottom", "windowed", "custom")

    def _frame_for_mode(self, mode, cascade=0):
        w, h = self.display
        if mode == "fullscreen":
            return (0, 0, w, h)
        if mode == "split-left":
            return (0, 0, w // 2, h)
        if mode == "split-right":
            return (w // 2, 0, w - w // 2, h)
        if mode == "split-top":
            return (0, 0, w, h // 2)
        if mode == "split-bottom":
            return (0, h // 2, w, h - h // 2)
        if mode == "windowed":
            fw, fh = max(1, w * 4 // 5), max(1, h * 7 // 10)
            off = (cascade % 8) * 24
            x = min((w - fw) // 2 + off, w - fw)
            y = min((h - fh) // 2 + off, h - fh)
            return (max(0, x), max(0, y), fw, fh)
        raise StartError("bad-window-mode")

    _LAUNCH_SOURCES = ("direct", "menu", "presentation", "search",
                       "shortcut", "pinned", "recent")

    def launch(self, app_id, now=0, mode="fullscreen", source=None,
               menu_path=None):
        """phase8：启动来源登记。source 缺省 direct（带 menu_path
        时缺省 menu）；未知来源/空菜单路径响亮拒，不编造路径。"""
        if app_id not in self.apps:
            raise StartError("unknown-id")
        if mode not in self._WINDOW_MODES or mode == "custom":
            raise StartError("bad-window-mode")
        if source is None:
            source = "menu" if menu_path else "direct"
        if source not in self._LAUNCH_SOURCES:
            raise StartError("bad-launch-source")
        if menu_path is not None and (not isinstance(menu_path, str)
                                      or not menu_path.strip()):
            raise StartError("bad-menu-path")
        a = self.apps[app_id]
        a["last_used"] = int(now)
        a["use_count"] = a.get("use_count", 0) + 1
        if not self.session_running:
            self._session_start_pending = True
        wid = self._next_window
        self._next_window += 1
        frame = self._frame_for_mode(mode, cascade=len(self.windows))
        win = {"window_id": wid, "app_id": app_id, "name": a["name"],
               "focused": True, "layer_id": None, "mode": mode,
               "source": source, "menu_path": menu_path,
               "layer_spec": {"name": "start:%s:%d" % (app_id, wid),
                              "z": 100 + wid, "frame": frame}}
        for other in self.windows.values():
            other["focused"] = False
        self.windows[wid] = win
        if self._compositor is not None:
            win["layer_id"] = self._compositor.create_layer(
                **win["layer_spec"])
        intent = {"app_id": app_id, "launched_at": int(now),
                  "target": a["target"], "args": list(a.get("args", [])),
                  "window": "own", "window_id": wid, "mode": mode,
                  "layer_spec": dict(win["layer_spec"]),
                  "layer_id": win["layer_id"],
                  "needs_session_start": not self.session_running,
                  "session_generation": self.session_generation,
                  "power_pending": self.pending_power,
                  "source": source, "menu_path": menu_path}
        self.launches.append(intent)
        return intent

    # ---- guest 程序枚举 / 图标（phase2）----
    def scan_desktop_dirs(self, dirs, icon_dirs=(), icon_size=48,
                          sync=False):
        """扫描 guest .desktop 目录入目录：Hidden/NoDisplay/非
        Application 跳过计数；坏文件登记 errors 不中断全扫；同 id
        更新保留固定与 last_used；sync 时源已消失的枚举条目真删。"""
        stats = {"added": 0, "updated": 0, "skipped": 0, "removed": 0,
                 "errors": []}
        seen = set()
        for d in dirs:
            try:
                names = sorted(os.listdir(d))
            except OSError:
                stats["errors"].append({"path": d,
                                        "error": "unreadable-dir"})
                continue
            for fn in names:
                if not fn.endswith(".desktop"):
                    continue
                path = os.path.join(d, fn)
                app_id = fn[:-len(".desktop")]
                try:
                    with open(path, encoding="utf-8") as f:
                        entry = parse_desktop_entry(f.read())
                except (OSError, UnicodeDecodeError, StartError) as e:
                    stats["errors"].append(
                        {"path": path, "error": str(e) or "read-error"})
                    continue
                if entry["hidden"] or entry["no_display"] \
                        or entry["type"] != "Application":
                    stats["skipped"] += 1
                    continue
                seen.add(app_id)
                icon = self.resolve_icon(entry["icon"], icon_dirs,
                                         icon_size) if entry["icon"] else None
                installed = int(os.path.getmtime(path))
                fields = {"name": entry["name"], "target": entry["target"],
                          "args": entry["args"], "icon": icon,
                          "icon_name": entry["icon"],
                          "categories": entry["categories"],
                          "keywords": entry["keywords"],
                          "name_localized": entry["name_localized"],
                          "generic_name": entry["generic_name"],
                          "terminal": entry["terminal"], "source": path,
                          "installed_at": installed}
                if app_id in self.apps:
                    self.apps[app_id].update(fields)
                    stats["updated"] += 1
                else:
                    self.add_app(app_id, entry["name"], entry["target"],
                                 installed_at=installed, icon=icon)
                    self.apps[app_id].update(fields)
                    stats["added"] += 1
        if sync:
            for app_id in [i for i, a in self.apps.items()
                           if a.get("source") and i not in seen]:
                self.remove_app(app_id)
                stats["removed"] += 1
        return stats

    def resolve_icon(self, icon, icon_dirs=(), preferred=48):
        """按名在图标主题目录解析；坏图标跳过、无候选回 None。"""
        if not icon:
            return None
        if os.path.isabs(icon):
            return _icon_file_info(icon)
        candidates = []
        for base in icon_dirs:
            spots = []
            hicolor = os.path.join(base, "hicolor")
            if os.path.isdir(hicolor):
                for sub in sorted(os.listdir(hicolor)):
                    if "x" in sub and sub.split("x")[0].isdigit():
                        size = int(sub.split("x")[0])
                    elif sub == "scalable":
                        size = 10 ** 6
                    else:
                        size = 0
                    spots.append((size, os.path.join(hicolor, sub, "apps")))
            spots.append((0, os.path.join(base, "pixmaps")))
            spots.append((0, base))
            for size, spot in spots:
                for ext in (".png", ".svg", ".xpm"):
                    p = os.path.join(spot, icon + ext)
                    if os.path.isfile(p):
                        info = _icon_file_info(p)
                        if info:
                            info["theme_size"] = size
                            candidates.append(info)
        if not candidates:
            return None

        def rank(c):
            size = c["theme_size"] or c["width"]
            return (0, size) if size >= preferred else (1, -size)
        return min(candidates, key=rank)

    # ---- 任务栏 / 合成器对接（phase2）----
    def attach_compositor(self, compositor):
        self._compositor = compositor
        for win in self.windows.values():
            if win["layer_id"] is None:
                win["layer_id"] = compositor.create_layer(
                    **win["layer_spec"])
        return len(self.windows)

    def taskbar(self):
        pin_rank = {i: n for n, i in enumerate(self.pins)}
        wins = sorted(self.windows.values(),
                      key=lambda w: (pin_rank.get(w["app_id"], 10 ** 6),
                                     w["window_id"]))
        return [{"window_id": w["window_id"], "app_id": w["app_id"],
                 "name": w["name"], "focused": w["focused"],
                 "pinned": w["app_id"] in pin_rank,
                 "source": w.get("source", "direct"),
                 "menu_path": w.get("menu_path"),
                 "mode": w.get("mode", "fullscreen"),
                 "frame": w["layer_spec"]["frame"],
                 "layer_id": w["layer_id"]} for w in wins]

    def focus_window(self, window_id):
        if window_id not in self.windows:
            raise StartError("unknown-window")
        for w in self.windows.values():
            w["focused"] = w["window_id"] == window_id
        return window_id

    def close_window(self, window_id):
        if window_id not in self.windows:
            raise StartError("unknown-window")
        win = self.windows.pop(window_id)
        if self._compositor is not None and win["layer_id"] is not None:
            self._compositor.delete_layer(win["layer_id"])
        if win["focused"] and self.windows:
            last = max(self.windows.values(),
                       key=lambda w: w["window_id"])
            last["focused"] = True
        return window_id

    # ---- rootfs 枚举装配（phase3）----
    _ROOTFS_APP_DIRS = ("usr/local/share/applications",
                        "usr/share/applications",
                        "var/lib/flatpak/exports/share/applications",
                        "var/lib/snapd/desktop/applications")
    _ROOTFS_ICON_DIRS = ("usr/local/share/icons", "usr/share/icons",
                         "usr/share")

    def assemble_from_rootfs(self, rootfs, icon_size=48, sync=False):
        """按 guest rootfs 标准 XDG 路径装配枚举：高优先级目录同 id
        先胜（低优先级重复计 duplicates），Hidden 先胜者遮蔽低
        优先级同 id 并真删既有条目；子目录 id 以 '-' 拼相对路径
        （freedesktop 桌面 id 口径）；缺失目录登记不中断；sync 时
        rootfs 内源已消失的枚举条目真删，手动条目保留。"""
        if not os.path.isdir(rootfs):
            raise StartError("bad-rootfs")
        stats = {"added": 0, "updated": 0, "skipped": 0, "masked": 0,
                 "duplicates": 0, "removed": 0, "errors": [],
                 "dirs_used": [], "dirs_missing": [],
                 "icon_dirs_used": []}
        icon_dirs = []
        for rel in self._ROOTFS_ICON_DIRS:
            p = os.path.join(rootfs, rel)
            if os.path.isdir(p):
                icon_dirs.append(p)
                stats["icon_dirs_used"].append(rel)
        seen = set()
        for rel in self._ROOTFS_APP_DIRS:
            base = os.path.join(rootfs, rel)
            if not os.path.isdir(base):
                stats["dirs_missing"].append(rel)
                continue
            stats["dirs_used"].append(rel)
            found = []
            for dirpath, dirnames, filenames in os.walk(base):
                dirnames.sort()
                for fn in sorted(filenames):
                    if fn.endswith(".desktop"):
                        found.append(os.path.join(dirpath, fn))
            for path in found:
                rel_id = os.path.relpath(path, base)
                app_id = rel_id[:-len(".desktop")].replace(os.sep, "-")
                if app_id in seen:
                    stats["duplicates"] += 1
                    continue
                try:
                    with open(path, encoding="utf-8") as f:
                        entry = parse_desktop_entry(f.read())
                except (OSError, UnicodeDecodeError, StartError) as e:
                    stats["errors"].append(
                        {"path": path, "error": str(e) or "read-error"})
                    continue
                seen.add(app_id)
                if entry["hidden"]:
                    stats["masked"] += 1
                    if app_id in self.apps:
                        self.remove_app(app_id)
                        stats["removed"] += 1
                    continue
                if entry["no_display"] or entry["type"] != "Application":
                    stats["skipped"] += 1
                    continue
                icon = self.resolve_icon(entry["icon"], icon_dirs,
                                         icon_size) if entry["icon"] else None
                installed = int(os.path.getmtime(path))
                fields = {"name": entry["name"], "target": entry["target"],
                          "args": entry["args"], "icon": icon,
                          "icon_name": entry["icon"],
                          "categories": entry["categories"],
                          "keywords": entry["keywords"],
                          "name_localized": entry["name_localized"],
                          "generic_name": entry["generic_name"],
                          "terminal": entry["terminal"], "source": path,
                          "installed_at": installed}
                if app_id in self.apps:
                    self.apps[app_id].update(fields)
                    stats["updated"] += 1
                else:
                    self.add_app(app_id, entry["name"], entry["target"],
                                 installed_at=installed, icon=icon)
                    self.apps[app_id].update(fields)
                    stats["added"] += 1
        if sync:
            root_abs = os.path.abspath(rootfs) + os.sep
            for app_id in [i for i, a in self.apps.items()
                           if a.get("source")
                           and os.path.abspath(a["source"]).startswith(
                               root_abs)
                           and i not in seen]:
                self.remove_app(app_id)
                stats["removed"] += 1
        return stats

    # ---- 窗口几何 / 分屏（phase3）----
    def _sync_layer_frame(self, win):
        if self._compositor is not None and win["layer_id"] is not None:
            self._compositor.apply_transaction(
                [(win["layer_id"], "frame", win["layer_spec"]["frame"])])

    def set_display(self, width, height):
        if not isinstance(width, int) or not isinstance(height, int) \
                or width <= 0 or height <= 0:
            raise StartError("bad-display")
        self.display = (width, height)
        for win in self.windows.values():
            if win.get("mode", "fullscreen") != "custom":
                win["layer_spec"]["frame"] = self._frame_for_mode(
                    win.get("mode", "fullscreen"))
            else:
                win["layer_spec"]["frame"] = self._clamp_frame(
                    win["layer_spec"]["frame"])
            self._sync_layer_frame(win)
        return self.display

    def _clamp_frame(self, frame):
        x, y, w, h = (int(v) for v in frame)
        dw, dh = self.display
        if w <= 0 or h <= 0:
            raise StartError("bad-frame")
        w, h = min(w, dw), min(h, dh)
        return (max(0, min(x, dw - w)), max(0, min(y, dh - h)), w, h)

    def set_window_mode(self, window_id, mode):
        if window_id not in self.windows:
            raise StartError("unknown-window")
        if mode not in self._WINDOW_MODES or mode == "custom":
            raise StartError("bad-window-mode")
        win = self.windows[window_id]
        win["mode"] = mode
        win["layer_spec"]["frame"] = self._frame_for_mode(mode)
        self._sync_layer_frame(win)
        return win["layer_spec"]["frame"]

    def set_window_frame(self, window_id, frame):
        if window_id not in self.windows:
            raise StartError("unknown-window")
        win = self.windows[window_id]
        win["mode"] = "custom"
        win["layer_spec"]["frame"] = self._clamp_frame(frame)
        self._sync_layer_frame(win)
        return win["layer_spec"]["frame"]

    # ---- 主屏幕快捷方式 / 别名开关（phase3）----
    def create_shortcut(self, app_id, label=None):
        """长按固定到主屏幕：幂等，同 app 已有快捷方式回既有 id。"""
        if app_id not in self.apps:
            raise StartError("unknown-id")
        for sid, sc in self.shortcuts.items():
            if sc["app_id"] == app_id:
                return sid
        sid = "shortcut:%s" % app_id
        self.shortcuts[sid] = {"id": sid, "app_id": app_id,
                               "label": label or self.apps[app_id]["name"],
                               "icon": self.apps[app_id].get("icon")}
        return sid

    def remove_shortcut(self, shortcut_id):
        if shortcut_id not in self.shortcuts:
            raise StartError("unknown-shortcut")
        del self.shortcuts[shortcut_id]
        return shortcut_id

    def list_shortcuts(self):
        return [dict(sc) for sc in self.shortcuts.values()
                if sc["app_id"] in self.apps]

    def launch_shortcut(self, shortcut_id, now=0, mode="fullscreen"):
        if shortcut_id not in self.shortcuts:
            raise StartError("unknown-shortcut")
        return self.launch(self.shortcuts[shortcut_id]["app_id"],
                           now=now, mode=mode, source="shortcut")

    def alias_state(self):
        """第二入口别名开关模型面：默认关，开关即时生效不需重启
        会话；真 Manifest/JNI 调用不在模型层冒充。"""
        return {"entry_enabled": self.entry_enabled,
                "launcher_visible": self.entry_enabled,
                "needs_session_restart": False,
                "transitions": self._alias_transitions}

    def set_entry_enabled(self, on):
        on = bool(on)
        if on != self.entry_enabled:
            self._alias_transitions += 1
        self.entry_enabled = on
        return self.entry_enabled

    # ---- 会话 / 电源联动（phase4）----
    def start_session(self):
        """会话真启动确认：清待启动登记，代次递增；已运行幂等。"""
        if self.session_state != "running":
            self.session_state = "running"
            self.session_generation += 1
        self.session_running = True
        self._session_start_pending = False
        return self.session_info()

    def session_info(self):
        return {"state": self.session_state,
                "running": self.session_running,
                "generation": self.session_generation,
                "start_pending": self._session_start_pending,
                "power_pending": self.pending_power,
                "open_windows": len(self.windows)}

    def cancel_power(self):
        had = self.pending_power
        self.pending_power = None
        return had

    def power(self, action, confirmed=False):
        if action not in ("shutdown", "restart"):
            raise StartError("bad-power-action")
        if not self.session_running and not self._session_start_pending:
            return {"action": action, "done": False, "reason": "not-running"}
        if not confirmed:
            self.pending_power = action
            return {"action": action, "done": False,
                    "reason": "needs-confirm"}
        closed = 0
        for wid in list(self.windows):
            self.close_window(wid)
            closed += 1
        self.pending_power = None
        self._session_start_pending = False
        if action == "restart":
            self.session_state = "running"
            self.session_running = True
            self.session_generation += 1
        else:
            self.session_state = "stopped"
            self.session_running = False
        return {"action": action, "done": True, "closed_windows": closed,
                "generation": self.session_generation}

    # ---- .menu 菜单求值 / 类别本地化（phase5）----
    def category_sections_localized(self, locale=None):
        """[(类别, 本地化名, 应用列表)]，旧 category_sections 不变。"""
        return [(c, category_label(c, locale), apps)
                for c, apps in self.category_sections()]

    def _menu_match(self, rule, app):
        kind, val = rule
        if kind == "all":
            return True
        if kind == "category":
            return val in (app.get("categories") or [])
        if kind == "filename":
            src = app.get("source")
            fname = os.path.basename(src) if src else app["id"] + ".desktop"
            return val == fname or val == app["id"] + ".desktop"
        if kind == "or":
            return any(self._menu_match(r, app) for r in val)
        if kind == "and":
            return all(self._menu_match(r, app) for r in val)
        if kind == "not":
            return not any(self._menu_match(r, app) for r in val)
        raise StartError("bad-menu-rule")

    def menu_tree(self, menu, directories=None, locale=None):
        """按 .menu 规格求值目录：Include 并集减 Exclude，子菜单
        递归；directories 为 {文件名: parse_directory_entry 结果}
        提供本地化菜单名。phase6：Deleted 子菜单整棵排除（根
        Deleted 回空树 deleted=True）；Layout/DefaultLayout 定
        entries 顺序（Menuname/Filename/Separator/Merge 余项），
        apps/submenus 字段随布局序、未布局时折叠名序；空子菜单
        默认保留登记、布局 Menuname show_empty=false 且空时不入
        entries。未知布局引用登记 layout_missing 不冒充。
        phase7：求值前先应用 Move 改名/迁移（不改入参）。"""
        directories = directories or {}
        menu = apply_menu_moves(menu)["menu"]

        def build(node, inherited_layout=None):
            label = node["name"]
            dent = directories.get(node.get("directory") or "")
            if dent:
                loc = dent.get("name_localized") or {}
                label = loc.get(locale) or dent["name"]
                if locale and locale not in loc:
                    for k, v in loc.items():
                        if k.replace("_", "-").split("-")[0] == \
                                str(locale).replace("_", "-").split("-")[0]:
                            label = v
                            break
            if node.get("deleted"):
                return {"name": node["name"], "label": label,
                        "directory": node.get("directory"), "apps": [],
                        "submenus": [], "entries": [], "deleted": True,
                        "ignored": list(node.get("ignored") or []),
                        "layout_missing": []}
            picked = []
            for app in self.apps.values():
                if not node["include"] or not any(
                        self._menu_match(r, app) for r in node["include"]):
                    continue
                if any(self._menu_match(r, app) for r in node["exclude"]):
                    continue
                picked.append(app)
            picked.sort(key=lambda a: _fold(a["name"]))
            child_layout = node.get("default_layout") or inherited_layout
            subs = [build(sub, child_layout)
                    for sub in node["submenus"] if not sub.get("deleted")]
            layout = node.get("layout") or inherited_layout
            entries, missing = [], []
            if layout:
                used_sub, used_app = set(), set()
                by_sub = {m["name"]: m for m in subs}
                by_file = {}
                for a in picked:
                    src = a.get("source")
                    by_file[os.path.basename(src) if src
                            else a["id"] + ".desktop"] = a
                    by_file[a["id"] + ".desktop"] = a

                def add_sub(m):
                    if m["name"] not in used_sub:
                        used_sub.add(m["name"])
                        entries.append({"type": "menu", "menu": m})

                def add_app(a):
                    if a["id"] not in used_app:
                        used_app.add(a["id"])
                        entries.append({"type": "app", "app": a})

                for item in layout:
                    if item["type"] == "menuname":
                        m = by_sub.get(item["value"])
                        if m is None:
                            missing.append(item["value"])
                        elif m["apps"] or m["submenus"] \
                                or item.get("show_empty"):
                            add_sub(m)
                        else:
                            used_sub.add(m["name"])
                    elif item["type"] == "filename":
                        a = by_file.get(item["value"])
                        if a is None:
                            missing.append(item["value"])
                        else:
                            add_app(a)
                    elif item["type"] == "separator":
                        entries.append({"type": "separator"})
                    elif item["type"] == "merge":
                        if item["value"] in ("menus", "all"):
                            for m in sorted(subs, key=lambda m:
                                            _fold(m["label"])):
                                add_sub(m)
                        if item["value"] in ("files", "all"):
                            for a in picked:
                                add_app(a)
                ordered_apps = [e["app"] for e in entries
                                if e["type"] == "app"]
                ordered_subs = [e["menu"] for e in entries
                                if e["type"] == "menu"]
            else:
                entries = ([{"type": "menu", "menu": m} for m in subs]
                           + [{"type": "app", "app": a} for a in picked])
                ordered_apps, ordered_subs = picked, subs
            return {"name": node["name"], "label": label,
                    "directory": node.get("directory"),
                    "apps": ordered_apps, "submenus": ordered_subs,
                    "entries": entries, "deleted": False,
                    "ignored": list(node.get("ignored") or []),
                    "layout_missing": missing}

        return build(menu)

    # ---- 菜单树/类别/搜索联动呈现（phase7）----
    def flatten_menu_tree(self, tree, locale=None):
        """menu_tree 结果扁平化为呈现行：菜单/应用/分隔，带深度、
        路径、固定与使用计数、类别本地化名。"""
        rows = []

        def walk(node, depth, path):
            rows.append({"type": "menu", "depth": depth,
                         "name": node["name"], "label": node["label"],
                         "path": path, "deleted": node.get("deleted",
                                                           False)})
            for e in node.get("entries") or []:
                if e["type"] == "menu":
                    walk(e["menu"], depth + 1,
                         path + "/" + e["menu"]["name"])
                elif e["type"] == "app":
                    a = e["app"]
                    wins = [w for w in self.windows.values()
                            if w["app_id"] == a["id"]]
                    rows.append({
                        "type": "app", "depth": depth + 1,
                        "app_id": a["id"], "name": a["name"],
                        "path": path, "pinned": a["id"] in self.pins,
                        "use_count": a.get("use_count", 0),
                        # phase8：呈现行与窗口联动（真窗口表派生）
                        "running": bool(wins),
                        "window_ids": [w["window_id"] for w in wins],
                        "focused": any(w["focused"] for w in wins),
                        "launch_sources": [w.get("source", "direct")
                                           for w in wins],
                        "launch_menu_paths": [w.get("menu_path")
                                              for w in wins],
                        "categories": list(a.get("categories") or []),
                        "category_labels": [
                            category_label(c, locale)
                            for c in a.get("categories") or []
                            if c in self._MAIN_CATEGORIES]})
                elif e["type"] == "separator":
                    rows.append({"type": "separator",
                                 "depth": depth + 1, "path": path})

        walk(tree, 0, tree["name"])
        return rows

    def menu_app_paths(self, menu, directories=None, locale=None):
        """{app_id: [菜单路径,...]}，同应用多处出现全登记。"""
        tree = self.menu_tree(menu, directories, locale)
        paths = {}
        for row in self.flatten_menu_tree(tree, locale):
            if row["type"] == "app":
                paths.setdefault(row["app_id"], []).append(row["path"])
        return paths

    def search_menu(self, menu, query, directories=None, locale=None):
        """菜单内搜索：只回菜单树内命中的应用，富集 menu_paths
        与类别本地化名；菜单外命中不冒充入菜单。"""
        paths = self.menu_app_paths(menu, directories, locale)
        hits = []
        for hit in self.search(query, locale):
            if hit["id"] not in paths:
                continue
            hit = dict(hit)
            hit["menu_paths"] = list(paths[hit["id"]])
            hit["category_labels"] = [
                category_label(c, locale)
                for c in hit.get("categories") or []
                if c in self._MAIN_CATEGORIES]
            hits.append(hit)
        return hits

    def presentation(self, menu=None, directories=None, locale=None,
                     query=None, now=0):
        """开始页统一呈现规格：固定/最近添加/最近使用/类别
        （本地化）/字母段 + 可选菜单树扁平行 + 可选搜索，
        并登记菜单外孤儿应用与菜单内重复应用，不静默丢弃。"""
        sec = self.sections(now=now)
        out = {
            "pinned": sec["pinned"], "recent": sec["recent"],
            "recently_used": sec["recently_used"],
            "categories": self.category_sections_localized(locale),
            "all": sec["all"], "menu_tree": None, "menu_rows": [],
            "search": None, "orphan_apps": [], "duplicate_apps": {},
            "reconciliation": None, "taskbar": self.taskbar(),
            # phase9：修复建议与启动来源统计同源呈现
            "fix_suggestions": None,
            "launch_source_stats": self.launch_source_stats(),
            # phase10：按日聚合（UTC 分桶）同源呈现
            "launch_daily_stats": self.launch_daily_stats(),
            # phase11：按周聚合/按应用日序列同源呈现
            "launch_weekly_stats": self.launch_weekly_stats(),
            "launch_app_daily_series": self.launch_app_daily_series(),
            # phase12：按月聚合/来源×应用矩阵同源呈现
            "launch_monthly_stats": self.launch_monthly_stats(),
            "launch_source_app_matrix":
                self.launch_source_app_matrix(),
        }
        if menu is not None:
            tree = self.menu_tree(menu, directories, locale)
            out["menu_tree"] = tree
            out["menu_rows"] = self.flatten_menu_tree(tree, locale)
            paths = {}
            for row in out["menu_rows"]:
                if row["type"] == "app":
                    paths.setdefault(row["app_id"], []).append(
                        row["path"])
            out["orphan_apps"] = [a for aid, a in self.apps.items()
                                  if aid not in paths]
            out["duplicate_apps"] = {aid: p for aid, p in paths.items()
                                     if len(p) > 1}
            out["reconciliation"] = self.category_menu_reconciliation(
                menu, directories, locale)
            out["fix_suggestions"] = \
                self.reconciliation_fix_suggestions(
                    menu, directories, locale)
            if query is not None:
                out["search"] = self.search_menu(
                    menu, query, directories, locale)
        elif query is not None:
            out["search"] = self.search(query, locale)
        return out

    # ---- 呈现/窗口/任务栏联动 + 类别菜单对账（phase8）----
    def launch_from_menu(self, menu, app_id, menu_path=None, now=0,
                         mode="fullscreen", directories=None,
                         locale=None):
        """从菜单启动：应用须真在菜单树内，menu_path 给定时须为
        其真实菜单路径之一（缺省取首路径），登记 source=menu 与
        路径到窗口/意图/任务栏；菜单外/假路径响亮拒不启动。"""
        if app_id not in self.apps:
            raise StartError("unknown-id")
        paths = self.menu_app_paths(menu, directories, locale)
        if app_id not in paths:
            raise StartError("not-in-menu")
        if menu_path is None:
            menu_path = paths[app_id][0]
        elif menu_path not in paths[app_id]:
            raise StartError("bad-menu-path")
        return self.launch(app_id, now=now, mode=mode, source="menu",
                           menu_path=menu_path)

    def launch_from_row(self, row, now=0, mode="fullscreen"):
        """从呈现行启动：只收 type=app 行，登记 source=
        presentation 与行路径；菜单/分隔行与坏行响亮拒。"""
        if not isinstance(row, dict) or row.get("type") != "app" \
                or not row.get("app_id"):
            raise StartError("bad-presentation-row")
        return self.launch(row["app_id"], now=now, mode=mode,
                           source="presentation",
                           menu_path=row.get("path"))

    def category_menu_reconciliation(self, menu, directories=None,
                                     locale=None):
        """类别段与菜单树差异对账导出（纯派生不改目录）：每类别
        登记入菜单/未入菜单应用与各自菜单路径；菜单内无主类别
        应用单列 menu_without_main_category；孤儿/重复/计数同源
        presentation 口径，不静默丢弃任一应用。"""
        paths = self.menu_app_paths(menu, directories, locale)
        cats = []
        for cat, label, apps in self.category_sections_localized(locale):
            ids = [a["id"] for a in apps]
            cats.append({
                "category": cat, "label": label, "app_ids": ids,
                "in_menu_app_ids": [i for i in ids if i in paths],
                "not_in_menu_app_ids": [i for i in ids
                                        if i not in paths],
                "menu_paths_by_app": {i: list(paths[i]) for i in ids
                                      if i in paths},
                "menu_paths": sorted({p for i in ids
                                      for p in paths.get(i, [])}),
            })
        orphans = [aid for aid in self.apps if aid not in paths]
        duplicates = {aid: list(p) for aid, p in paths.items()
                      if len(p) > 1}
        no_main = [aid for aid in paths
                   if not any(c in self._MAIN_CATEGORIES
                              for c in self.apps[aid].get(
                                  "categories") or [])]
        return {
            "categories": cats,
            "menu_app_paths": {aid: list(p)
                               for aid, p in paths.items()},
            "orphan_app_ids": orphans,
            "duplicate_apps": duplicates,
            "menu_without_main_category": no_main,
            "counts": {"apps": len(self.apps),
                       "in_menu": len(paths),
                       "orphans": len(orphans),
                       "duplicates": len(duplicates),
                       "categories": len(cats)},
        }

    # ---- 对账修复建议/应用 + 启动来源统计（phase9）----
    _MENU_NAME_CATEGORY = {
        "Games": "Game", "Game": "Game", "Network": "Network",
        "Internet": "Network", "Utilities": "Utility",
        "Utility": "Utility", "Development": "Development",
        "Education": "Education", "Graphics": "Graphics",
        "Office": "Office", "Science": "Science",
        "Settings": "Settings", "System": "System",
        "Multimedia": "AudioVideo", "AudioVideo": "AudioVideo",
        "Sound & Video": "AudioVideo"}

    @staticmethod
    def _xml_escape(text):
        return (str(text).replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;"))

    def _rule_categories(self, rule):
        """规则中正向引用的类别集（Not 内不算正向引用）。"""
        kind, val = rule
        if kind == "category":
            return {val}
        if kind in ("or", "and"):
            out = set()
            for r in val:
                out |= self._rule_categories(r)
            return out
        return set()

    def _menu_node_paths(self, menu):
        """Move 应用后 {路径: 节点}（含 Deleted 节点并登记）。"""
        root = apply_menu_moves(menu)["menu"]
        nodes = {}

        def walk(node, path):
            nodes[path] = node
            for sub in node.get("submenus") or []:
                walk(sub, path + "/" + sub["name"])
        walk(root, root["name"])
        return root, nodes

    def reconciliation_fix_suggestions(self, menu, directories=None,
                                       locale=None):
        """对账差异一键修复建议（纯派生不改菜单/目录）：孤儿生成
        Include（有主类别且无对应类别菜单→新建类别子菜单的
        Category Include；已有类别菜单却仍孤儿/无主类别→根菜单
        Filename Include）、重复建议保留首路径其余加 Exclude、
        入菜单无主类别按菜单名推主类别（推不出为 None 不编造）。
        每条带可直接写入 .menu 的 xml 片段。"""
        rec = self.category_menu_reconciliation(menu, directories,
                                                locale)
        root, nodes = self._menu_node_paths(menu)
        cat_paths = {}
        for path, node in nodes.items():
            if node.get("deleted"):
                continue
            for rule in node.get("include") or []:
                for cat in self._rule_categories(rule):
                    cat_paths.setdefault(cat, []).append(path)
        suggestions = []
        for aid in rec["orphan_app_ids"]:
            app = self.apps[aid]
            mains = [c for c in app.get("categories") or []
                     if c in self._MAIN_CATEGORIES]
            fname = aid + ".desktop"
            if mains and mains[0] not in cat_paths:
                cat = mains[0]
                suggestions.append({
                    "kind": "add-category-include", "app_id": aid,
                    "category": cat,
                    "target_menu_path": root["name"] + "/" + cat,
                    "create_menu": True,
                    "rule": ("category", cat),
                    "xml": "<Menu><Name>%s</Name><Include>"
                           "<Category>%s</Category></Include></Menu>"
                           % (self._xml_escape(cat),
                              self._xml_escape(cat)),
                    "reason": "orphan-has-main-category",
                    "affects_app_ids": sorted(
                        i for i, a in self.apps.items()
                        if cat in (a.get("categories") or []))})
            else:
                suggestions.append({
                    "kind": "add-filename-include", "app_id": aid,
                    "category": mains[0] if mains else None,
                    "target_menu_path": root["name"],
                    "create_menu": False,
                    "rule": ("filename", fname),
                    "xml": "<Include><Filename>%s</Filename>"
                           "</Include>" % self._xml_escape(fname),
                    "reason": ("category-menu-excludes-or-deleted"
                               if mains else "orphan-no-main-category"),
                    "affects_app_ids": [aid]})
        for aid, paths in rec["duplicate_apps"].items():
            fname = aid + ".desktop"
            suggestions.append({
                "kind": "exclude-duplicate", "app_id": aid,
                "keep_menu_path": paths[0],
                "target_menu_paths": list(paths[1:]),
                "rule": ("filename", fname),
                "xml": "<Exclude><Filename>%s</Filename></Exclude>"
                       % self._xml_escape(fname),
                "reason": "duplicate-in-menu",
                "affects_app_ids": [aid]})
        for aid in rec["menu_without_main_category"]:
            suggested = None
            for path in rec["menu_app_paths"].get(aid, []):
                for seg in reversed(path.split("/")):
                    if seg in self._MENU_NAME_CATEGORY:
                        suggested = self._MENU_NAME_CATEGORY[seg]
                        break
                if suggested:
                    break
            suggestions.append({
                "kind": "assign-main-category", "app_id": aid,
                "category": suggested,
                "menu_paths": list(rec["menu_app_paths"].get(aid, [])),
                "xml": None,
                "reason": ("menu-name-implies-category" if suggested
                           else "no-category-inferable"),
                "affects_app_ids": [aid]})
        counts = {}
        for s in suggestions:
            counts[s["kind"]] = counts.get(s["kind"], 0) + 1
        return {"suggestions": suggestions, "counts": counts,
                "total": len(suggestions), "reconciliation": rec}

    def apply_reconciliation_fixes(self, menu, suggestions=None,
                                   kinds=None, directories=None,
                                   locale=None):
        """一键应用修复建议：回新菜单（不改入参，Move 先应用）+
        applied/skipped 登记 + 应用后对账。kinds 给定时只应用
        该类；未知 kind 响亮拒；应用已删/推不出类别的建议登记
        skipped 不冒充已修复；重复应用幂等（规则已在不重加）。"""
        if suggestions is None:
            suggestions = self.reconciliation_fix_suggestions(
                menu, directories, locale)["suggestions"]
        elif isinstance(suggestions, dict):
            suggestions = suggestions.get("suggestions") or []
        known = ("add-category-include", "add-filename-include",
                 "exclude-duplicate", "assign-main-category")
        if kinds is not None:
            if any(k not in known for k in kinds):
                raise StartError("bad-fix-kind")
            kinds = set(kinds)
        root, nodes = self._menu_node_paths(menu)
        applied, skipped = [], []

        def node_for(path, create=False):
            if path in nodes:
                return nodes[path]
            if not create:
                return None
            parts = path.split("/")
            if parts[0] != root["name"] or len(parts) < 2:
                return None
            cur, cur_path = root, root["name"]
            for part in parts[1:]:
                cur_path += "/" + part
                if cur_path in nodes:
                    cur = nodes[cur_path]
                    continue
                nxt = _empty_menu(part)
                cur["submenus"].append(nxt)
                nodes[cur_path] = nxt
                cur = nxt
            return cur

        for s in suggestions:
            if not isinstance(s, dict) or s.get("kind") not in known:
                raise StartError("bad-fix-suggestion")
            if kinds is not None and s["kind"] not in kinds:
                skipped.append(dict(s, skip_reason="kind-filtered"))
                continue
            aid = s.get("app_id")
            if aid not in self.apps:
                skipped.append(dict(s, skip_reason="app-missing"))
                continue
            if s["kind"] == "assign-main-category":
                cat = s.get("category")
                if cat not in self._MAIN_CATEGORIES:
                    skipped.append(dict(
                        s, skip_reason="no-category-inferable"))
                    continue
                cats = self.apps[aid].setdefault("categories", [])
                changed = cat not in cats
                if changed:
                    cats.append(cat)
                applied.append(dict(s, changed=changed))
                continue
            rule = tuple(s.get("rule") or ())
            if len(rule) != 2 or rule[0] not in ("category",
                                                 "filename"):
                raise StartError("bad-fix-suggestion")
            if s["kind"] == "exclude-duplicate":
                targets = s.get("target_menu_paths") or []
                field = "exclude"
            else:
                targets = [s.get("target_menu_path")]
                field = "include"
            changed_any = False
            for path in targets:
                node = node_for(path, create=bool(
                    s.get("create_menu")))
                if node is None:
                    skipped.append(dict(
                        s, skip_reason="target-menu-missing",
                        target_menu_path=path))
                    continue
                if node.get("deleted"):
                    node["deleted"] = False
                    changed_any = True
                if rule not in node[field]:
                    node[field].append(rule)
                    changed_any = True
                if field == "include":
                    # 只清针对本应用的 Filename Exclude，不动
                    # 更宽的排除规则（仍被排除时对账如实残留）
                    exact = ("filename", aid + ".desktop")
                    if exact in node["exclude"]:
                        node["exclude"].remove(exact)
                        changed_any = True
            applied.append(dict(s, changed=changed_any))
        return {"menu": root, "applied": applied, "skipped": skipped,
                "reconciliation_after":
                    self.category_menu_reconciliation(
                        root, directories, locale)}

    def launch_source_stats(self, now=None, window=None):
        """启动来源统计（phase8 登记面派生）：总/按来源（七来源
        零填充）/按应用/菜单路径计数与首末时间；window 给定时
        只计 (now-window, now] 内启动，坏窗口响亮拒。已删应用
        历史保留并标 present=False，不静默丢弃。"""
        if window is not None:
            if not isinstance(window, int) or isinstance(window, bool) \
                    or window <= 0 or now is None:
                raise StartError("bad-stats-window")
        by_source = {src: {"count": 0, "last_at": None, "app_ids": []}
                     for src in self._LAUNCH_SOURCES}
        by_app, menu_paths = {}, {}
        total, first_at, last_at = 0, None, None
        for rec in self.launches:
            at = rec.get("launched_at", 0)
            if window is not None and not (now - window < at <= now):
                continue
            src = rec.get("source", "direct")
            aid = rec.get("app_id")
            total += 1
            first_at = at if first_at is None else min(first_at, at)
            last_at = at if last_at is None else max(last_at, at)
            slot = by_source.setdefault(
                src, {"count": 0, "last_at": None, "app_ids": []})
            slot["count"] += 1
            slot["last_at"] = at if slot["last_at"] is None \
                else max(slot["last_at"], at)
            if aid is not None and aid not in slot["app_ids"]:
                slot["app_ids"].append(aid)
            if aid is not None:
                app_slot = by_app.setdefault(aid, {
                    "total": 0, "by_source": {}, "last_at": None,
                    "last_source": None, "present": aid in self.apps})
                app_slot["total"] += 1
                app_slot["by_source"][src] = \
                    app_slot["by_source"].get(src, 0) + 1
                if app_slot["last_at"] is None \
                        or at >= app_slot["last_at"]:
                    app_slot["last_at"] = at
                    app_slot["last_source"] = src
            if rec.get("menu_path"):
                menu_paths[rec["menu_path"]] = \
                    menu_paths.get(rec["menu_path"], 0) + 1
        for slot in by_source.values():
            slot["app_ids"].sort()
        return {"total": total, "by_source": by_source,
                "by_app": by_app, "menu_paths": menu_paths,
                "first_at": first_at, "last_at": last_at,
                "window": window}

    def recently_used_by_source(self, source, limit=10):
        """最近使用按启动来源过滤：该来源最近启动的应用（已删
        不回），富集该来源末次时间与次数；未知来源响亮拒。"""
        if source not in self._LAUNCH_SOURCES:
            raise StartError("bad-launch-source")
        if not isinstance(limit, int) or isinstance(limit, bool) \
                or limit <= 0:
            raise StartError("bad-limit")
        latest = {}
        for rec in self.launches:
            if rec.get("source", "direct") != source:
                continue
            aid = rec.get("app_id")
            if aid not in self.apps:
                continue
            slot = latest.setdefault(aid, {"at": None, "count": 0})
            slot["count"] += 1
            at = rec.get("launched_at", 0)
            slot["at"] = at if slot["at"] is None \
                else max(slot["at"], at)
        out = []
        for aid, slot in latest.items():
            hit = dict(self.apps[aid])
            hit["last_source"] = source
            hit["last_source_at"] = slot["at"]
            hit["source_use_count"] = slot["count"]
            out.append(hit)
        out.sort(key=lambda a: (-a["last_source_at"],
                                _fold(a["name"])))
        return out[:limit]

    # ---- 修复后 .menu 全文导出/写回 + 按日聚合（phase10）----
    def export_fixed_menu_xml(self, menu, suggestions=None, kinds=None,
                              directories=None, locale=None):
        """应用修复建议后导出 .menu XML 全文：回 xml + applied/
        skipped + 应用后对账；assign-main-category 属 .desktop
        类别面不在 .menu 内，单列 category_assignments 不冒充
        已写进 XML。导出文本 parse 回来对账同源。"""
        res = self.apply_reconciliation_fixes(
            menu, suggestions, kinds, directories, locale)
        assignments = [
            {"app_id": a["app_id"], "category": a.get("category"),
             "changed": a.get("changed")}
            for a in res["applied"]
            if a["kind"] == "assign-main-category"]
        return {"xml": serialize_menu(res["menu"]),
                "menu": res["menu"], "applied": res["applied"],
                "skipped": res["skipped"],
                "category_assignments": assignments,
                "reconciliation_after": res["reconciliation_after"]}

    def write_fixed_menu(self, menu, path, suggestions=None,
                         kinds=None, directories=None, locale=None):
        """修复后 .menu 真写回文件（原子 .new+replace，写/读/删
        保留：可读回 parse、可删后重写）；坏路径/父目录缺失
        响亮拒不半写。"""
        if not isinstance(path, str) or not path.strip():
            raise StartError("bad-menu-path")
        parent = os.path.dirname(os.path.abspath(path))
        if not os.path.isdir(parent):
            raise StartError("bad-menu-path")
        out = self.export_fixed_menu_xml(
            menu, suggestions, kinds, directories, locale)
        before = None
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as f:
                before = f.read()
        tmp = path + ".new"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(out["xml"])
        os.replace(tmp, path)
        out["path"] = path
        out["bytes"] = len(out["xml"].encode("utf-8"))
        # phase12：写回前原文入账（新建 before=None，回滚真删）
        out["writeback_id"] = self._record_writeback(
            "menu", path, before, out["xml"])
        return out

    def launch_daily_stats(self, tz_offset=0, days=None, now=None):
        """启动按日聚合（phase10）：tz_offset 秒为本地时区偏移
        （-86400<offset<86400），按本地日分桶回升序
        [{date,total,by_source 七来源零填充,app_ids}] + 总/
        峰值日；days+now 给定时只回含 now 本地日在内的最近
        days 天并零填充空日，坏参响亮拒。已删应用历史保留。"""
        if not isinstance(tz_offset, int) \
                or isinstance(tz_offset, bool) \
                or not -86400 < tz_offset < 86400:
            raise StartError("bad-tz-offset")
        if days is not None:
            if not isinstance(days, int) or isinstance(days, bool) \
                    or days <= 0 or now is None \
                    or not isinstance(now, int) \
                    or isinstance(now, bool):
                raise StartError("bad-stats-days")

        def day_index(at):
            return (at + tz_offset) // 86400

        buckets = {}
        for rec in self.launches:
            at = rec.get("launched_at", 0)
            idx = day_index(at)
            slot = buckets.setdefault(idx, {
                "total": 0,
                "by_source": {src: 0 for src in self._LAUNCH_SOURCES},
                "app_ids": set()})
            slot["total"] += 1
            src = rec.get("source", "direct")
            slot["by_source"][src] = slot["by_source"].get(src, 0) + 1
            if rec.get("app_id") is not None:
                slot["app_ids"].add(rec["app_id"])
        if days is not None:
            end = day_index(now)
            indexes = list(range(end - days + 1, end + 1))
        else:
            indexes = sorted(buckets)
        out_days = []
        for idx in indexes:
            slot = buckets.get(idx) or {
                "total": 0,
                "by_source": {src: 0 for src in self._LAUNCH_SOURCES},
                "app_ids": set()}
            date = datetime.datetime.fromtimestamp(
                idx * 86400, datetime.timezone.utc).strftime("%Y-%m-%d")
            out_days.append({
                "date": date, "total": slot["total"],
                "by_source": dict(slot["by_source"]),
                "app_ids": sorted(slot["app_ids"])})
        total = sum(d["total"] for d in out_days)
        peak = None
        for d in out_days:
            if d["total"] and (peak is None
                               or d["total"] > peak["total"]):
                peak = {"date": d["date"], "total": d["total"]}
        return {"days": out_days, "total": total, "peak_day": peak,
                "tz_offset": tz_offset, "window_days": days}

    # ---- .desktop 类别写回 + 按周/按应用日序列（phase11）----
    def write_desktop_categories(self, app_id, categories=None,
                                 path=None):
        """把类别表真写回应用 .desktop 文件（原子 .new+replace，
        写/读/删保留）：path 缺省用扫描登记的 source，无 source
        响亮拒；categories 缺省用内存现表。文件原类别与新表
        相同则 changed=False 不重写；写后内存同步。"""
        if app_id not in self.apps:
            raise StartError("unknown-id")
        app = self.apps[app_id]
        target = path if path is not None else app.get("source")
        if not isinstance(target, str) or not target.strip():
            raise StartError("no-desktop-source")
        if not os.path.isfile(target):
            raise StartError("bad-desktop-path")
        cats = _validate_categories(
            app.get("categories") if categories is None else categories)
        with open(target, encoding="utf-8") as f:
            old_text = f.read()
        previous = parse_desktop_entry(old_text)["categories"]
        new_text = update_desktop_categories(old_text, cats)
        changed = previous != cats
        writeback_id = None
        if changed:
            tmp = target + ".new"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(new_text)
            os.replace(tmp, target)
            # phase12：真写回才入账，幂等不写不入账
            writeback_id = self._record_writeback(
                "desktop", target, old_text, new_text, app_id)
        app["categories"] = list(cats)
        return {"app_id": app_id, "path": target, "categories": cats,
                "previous_categories": previous, "changed": changed,
                "writeback_id": writeback_id,
                "bytes": len(new_text.encode("utf-8"))}

    def apply_category_assignments(self, assignments):
        """把 assign-main-category 指派落盘（phase11）：逐条
        校验应用在场/类别为主类别/有 source，缺一登记 skipped
        如实不冒充；落盘类别为现表+指派（保序去重），内存与
        文件同步，重复应用 changed=False 幂等。坏形整体响亮拒。"""
        if not isinstance(assignments, (list, tuple)):
            raise StartError("bad-category-assignment")
        for a in assignments:
            if not isinstance(a, dict) or "app_id" not in a \
                    or "category" not in a:
                raise StartError("bad-category-assignment")
        applied, skipped = [], []
        for a in assignments:
            aid, cat = a["app_id"], a["category"]
            if aid not in self.apps:
                skipped.append(dict(a, skip_reason="app-missing"))
                continue
            if cat not in self._MAIN_CATEGORIES:
                skipped.append(dict(a, skip_reason="bad-category"))
                continue
            if not self.apps[aid].get("source"):
                skipped.append(dict(a, skip_reason="no-desktop-source"))
                continue
            cats = list(self.apps[aid].get("categories") or [])
            if cat not in cats:
                cats.append(cat)
            res = self.write_desktop_categories(aid, cats)
            applied.append(dict(
                a, path=res["path"], categories=res["categories"],
                file_changed=res["changed"], changed=res["changed"]))
        return {"applied": applied, "skipped": skipped,
                "applied_count": len(applied),
                "skipped_count": len(skipped)}

    def write_reconciliation_fixes(self, menu, menu_path,
                                   suggestions=None, kinds=None,
                                   directories=None, locale=None):
        """一键全写回（phase11）：修复后 .menu 写 menu_path，
        assign-main-category 指派同步落盘各 .desktop；回 menu
        写回结果 + desktop applied/skipped + 应用后对账。两面
        各自原子写，跨文件非事务（如实登记）。"""
        out = self.write_fixed_menu(menu, menu_path, suggestions,
                                    kinds, directories, locale)
        out["desktop"] = self.apply_category_assignments(
            out["category_assignments"])
        return out

    def _check_stats_tz(self, tz_offset):
        if not isinstance(tz_offset, int) \
                or isinstance(tz_offset, bool) \
                or not -86400 < tz_offset < 86400:
            raise StartError("bad-tz-offset")

    def launch_weekly_stats(self, tz_offset=0, weeks=None, now=None):
        """启动按周聚合（phase11）：ISO 周（本地周一始）分桶，
        回升序 [{week_start,week_end,iso_year,iso_week,total,
        by_source 七来源零填充,app_ids}] + 总/峰值周；weeks+now
        给定时只回含 now 本地周在内的最近 weeks 周并零填充
        空周，坏参响亮拒。已删应用历史保留。"""
        self._check_stats_tz(tz_offset)
        if weeks is not None:
            if not isinstance(weeks, int) or isinstance(weeks, bool) \
                    or weeks <= 0 or now is None \
                    or not isinstance(now, int) \
                    or isinstance(now, bool):
                raise StartError("bad-stats-weeks")

        def monday_index(at):
            idx = (at + tz_offset) // 86400
            weekday = datetime.datetime.fromtimestamp(
                idx * 86400, datetime.timezone.utc).weekday()
            return idx - weekday

        buckets = {}
        for rec in self.launches:
            idx = monday_index(rec.get("launched_at", 0))
            slot = buckets.setdefault(idx, {
                "total": 0,
                "by_source": {src: 0 for src in self._LAUNCH_SOURCES},
                "app_ids": set()})
            slot["total"] += 1
            src = rec.get("source", "direct")
            slot["by_source"][src] = slot["by_source"].get(src, 0) + 1
            if rec.get("app_id") is not None:
                slot["app_ids"].add(rec["app_id"])
        if weeks is not None:
            end = monday_index(now)
            indexes = [end - 7 * k for k in range(weeks - 1, -1, -1)]
        else:
            indexes = sorted(buckets)
        out_weeks = []
        for idx in indexes:
            slot = buckets.get(idx) or {
                "total": 0,
                "by_source": {src: 0 for src in self._LAUNCH_SOURCES},
                "app_ids": set()}
            monday = datetime.datetime.fromtimestamp(
                idx * 86400, datetime.timezone.utc).date()
            iso = monday.isocalendar()
            out_weeks.append({
                "week_start": monday.isoformat(),
                "week_end": (monday + datetime.timedelta(days=6))
                .isoformat(),
                "iso_year": iso[0], "iso_week": iso[1],
                "total": slot["total"],
                "by_source": dict(slot["by_source"]),
                "app_ids": sorted(slot["app_ids"])})
        total = sum(w["total"] for w in out_weeks)
        peak = None
        for w in out_weeks:
            if w["total"] and (peak is None
                               or w["total"] > peak["total"]):
                peak = {"week_start": w["week_start"],
                        "total": w["total"]}
        return {"weeks": out_weeks, "total": total, "peak_week": peak,
                "tz_offset": tz_offset, "window_weeks": weeks}

    def launch_app_daily_series(self, app_id=None, tz_offset=0,
                                days=None, now=None):
        """按应用日序列（phase11）：app_id 给定时回该应用逐日
        计数序列（首末启动日间零填充对齐，days+now 则最近
        days 天窗）；缺省回全部有历史应用同轴对齐的 by_app。
        已删应用历史保留 present=False；从未见过响亮拒。"""
        self._check_stats_tz(tz_offset)
        if days is not None:
            if not isinstance(days, int) or isinstance(days, bool) \
                    or days <= 0 or now is None \
                    or not isinstance(now, int) \
                    or isinstance(now, bool):
                raise StartError("bad-stats-days")

        def day_index(at):
            return (at + tz_offset) // 86400

        per_app = {}
        for rec in self.launches:
            aid = rec.get("app_id")
            if aid is None:
                continue
            slot = per_app.setdefault(aid, {"counts": {},
                                            "last_at": None})
            idx = day_index(rec.get("launched_at", 0))
            slot["counts"][idx] = slot["counts"].get(idx, 0) + 1
            at = rec.get("launched_at", 0)
            slot["last_at"] = at if slot["last_at"] is None \
                else max(slot["last_at"], at)
        if app_id is not None and app_id not in self.apps \
                and app_id not in per_app:
            raise StartError("unknown-id")
        if days is not None:
            end = day_index(now)
            indexes = list(range(end - days + 1, end + 1))
        elif app_id is not None:
            counts = per_app.get(app_id, {}).get("counts") or {}
            indexes = list(range(min(counts), max(counts) + 1)) \
                if counts else []
        else:
            all_idx = [i for s in per_app.values() for i in s["counts"]]
            indexes = list(range(min(all_idx), max(all_idx) + 1)) \
                if all_idx else []
        dates = [datetime.datetime.fromtimestamp(
            i * 86400, datetime.timezone.utc).strftime("%Y-%m-%d")
            for i in indexes]

        def series(aid):
            slot = per_app.get(aid) or {"counts": {}, "last_at": None}
            day_rows = [{"date": dates[k],
                         "count": slot["counts"].get(idx, 0)}
                        for k, idx in enumerate(indexes)]
            total = sum(d["count"] for d in day_rows)
            peak = None
            for d in day_rows:
                if d["count"] and (peak is None
                                   or d["count"] > peak["count"]):
                    peak = dict(d)
            return {"app_id": aid, "present": aid in self.apps,
                    "days": day_rows, "total": total,
                    "peak_day": peak, "last_at": slot["last_at"]}

        if app_id is not None:
            return series(app_id)
        return {"dates": dates,
                "by_app": {aid: series(aid) for aid in sorted(per_app)},
                "tz_offset": tz_offset, "window_days": days}

    # ---- 写回备份/回滚账本 + 按月/矩阵（phase12）----
    def _record_writeback(self, kind, path, before, after,
                          app_id=None):
        entry = {"id": self._next_writeback, "kind": kind,
                 "path": path, "app_id": app_id,
                 "before_exists": before is not None,
                 "before": before, "after": after,
                 "rolled_back": False}
        self._next_writeback += 1
        self._writeback_ledger.append(entry)
        return entry["id"]

    def writeback_ledger(self, limit=None):
        """写回账本摘要（不带原文）：id/kind/path/app/写前在场/
        前后字节/已回滚；limit 取最近 N 条，坏参响亮拒。"""
        if limit is not None and (not isinstance(limit, int)
                                  or isinstance(limit, bool)
                                  or limit <= 0):
            raise StartError("bad-limit")
        rows = self._writeback_ledger
        if limit is not None:
            rows = rows[-limit:]
        return [{"id": e["id"], "kind": e["kind"], "path": e["path"],
                 "app_id": e["app_id"],
                 "before_exists": e["before_exists"],
                 "before_bytes": len(e["before"].encode("utf-8"))
                 if e["before"] is not None else None,
                 "after_bytes": len(e["after"].encode("utf-8")),
                 "rolled_back": e["rolled_back"]} for e in rows]

    def rollback_writeback(self, entry_id, force=False):
        """回滚一条写回：写前在场则原子还原原文，新建文件则
        真删；.desktop 同步内存类别。当前内容与账本 after 不符
        （写后被改）默认响亮拒不覆盖，force=True 才强回；
        未知 id/重复回滚响亮拒。"""
        entry = None
        for e in self._writeback_ledger:
            if e["id"] == entry_id:
                entry = e
                break
        if entry is None:
            raise StartError("unknown-writeback")
        if entry["rolled_back"]:
            raise StartError("already-rolled-back")
        path = entry["path"]
        current = None
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as f:
                current = f.read()
        if not force and current != entry["after"]:
            raise StartError("writeback-diverged")
        if entry["before_exists"]:
            parent = os.path.dirname(os.path.abspath(path))
            if not os.path.isdir(parent):
                raise StartError("bad-writeback-path")
            tmp = path + ".new"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(entry["before"])
            os.replace(tmp, path)
            action = "restored"
        else:
            if os.path.isfile(path):
                os.remove(path)
            action = "deleted"
        entry["rolled_back"] = True
        if entry["kind"] == "desktop" and entry["app_id"] in self.apps \
                and entry["before_exists"]:
            self.apps[entry["app_id"]]["categories"] = \
                parse_desktop_entry(entry["before"])["categories"]
        return {"id": entry["id"], "kind": entry["kind"],
                "path": path, "app_id": entry["app_id"],
                "action": action, "rolled_back": True}

    def clear_writeback_ledger(self, only_rolled=False):
        """清账本（真删条目，id 不复用）：only_rolled 只清已
        回滚条目，保留未回滚备份。回清除条数。"""
        before_n = len(self._writeback_ledger)
        if only_rolled:
            self._writeback_ledger = [
                e for e in self._writeback_ledger
                if not e["rolled_back"]]
        else:
            self._writeback_ledger = []
        return before_n - len(self._writeback_ledger)

    def launch_monthly_stats(self, tz_offset=0, months=None, now=None):
        """启动按月聚合（phase12）：本地年月分桶，回升序
        [{month,month_start,month_end,days_in_month,total,
        by_source 七来源零填充,app_ids}] + 总/峰值月；
        months+now 给定时只回含 now 本地月在内的最近 months
        月并零填充空月（跨年真进位），坏参响亮拒。"""
        self._check_stats_tz(tz_offset)
        if months is not None:
            if not isinstance(months, int) \
                    or isinstance(months, bool) or months <= 0 \
                    or now is None or not isinstance(now, int) \
                    or isinstance(now, bool):
                raise StartError("bad-stats-months")

        def month_key(at):
            d = datetime.datetime.fromtimestamp(
                at + tz_offset, datetime.timezone.utc)
            return d.year * 12 + (d.month - 1)

        buckets = {}
        for rec in self.launches:
            key = month_key(rec.get("launched_at", 0))
            slot = buckets.setdefault(key, {
                "total": 0,
                "by_source": {src: 0 for src in self._LAUNCH_SOURCES},
                "app_ids": set()})
            slot["total"] += 1
            src = rec.get("source", "direct")
            slot["by_source"][src] = slot["by_source"].get(src, 0) + 1
            if rec.get("app_id") is not None:
                slot["app_ids"].add(rec["app_id"])
        if months is not None:
            end = month_key(now)
            keys = list(range(end - months + 1, end + 1))
        else:
            keys = sorted(buckets)
        out_months = []
        for key in keys:
            year, month = key // 12, key % 12 + 1
            ndays = calendar.monthrange(year, month)[1]
            slot = buckets.get(key) or {
                "total": 0,
                "by_source": {src: 0 for src in self._LAUNCH_SOURCES},
                "app_ids": set()}
            out_months.append({
                "month": "%04d-%02d" % (year, month),
                "month_start": "%04d-%02d-01" % (year, month),
                "month_end": "%04d-%02d-%02d" % (year, month, ndays),
                "days_in_month": ndays, "total": slot["total"],
                "by_source": dict(slot["by_source"]),
                "app_ids": sorted(slot["app_ids"])})
        total = sum(m["total"] for m in out_months)
        peak = None
        for m in out_months:
            if m["total"] and (peak is None
                               or m["total"] > peak["total"]):
                peak = {"month": m["month"], "total": m["total"]}
        return {"months": out_months, "total": total,
                "peak_month": peak, "tz_offset": tz_offset,
                "window_months": months}

    def launch_source_app_matrix(self, now=None, window=None):
        """来源×应用矩阵（phase12）：行=七来源（零填充保序），
        列=有历史应用（升序，已删保留 present=False），格计数
        + 行/列合计 + 总数；window 口径同 launch_source_stats
        （(now-window, now]，坏窗口响亮拒）。"""
        if window is not None:
            if not isinstance(window, int) \
                    or isinstance(window, bool) or window <= 0 \
                    or now is None:
                raise StartError("bad-stats-window")
        cells = {src: {} for src in self._LAUNCH_SOURCES}
        app_ids = set()
        total = 0
        for rec in self.launches:
            at = rec.get("launched_at", 0)
            if window is not None and not (now - window < at <= now):
                continue
            aid = rec.get("app_id")
            if aid is None:
                continue
            src = rec.get("source", "direct")
            row = cells.setdefault(src, {})
            row[aid] = row.get(aid, 0) + 1
            app_ids.add(aid)
            total += 1
        cols = sorted(app_ids)
        sources = list(self._LAUNCH_SOURCES) + [
            s for s in cells if s not in self._LAUNCH_SOURCES]
        rows = []
        for src in sources:
            counts = {aid: cells[src].get(aid, 0) for aid in cols}
            rows.append({"source": src, "counts": counts,
                         "total": sum(counts.values())})
        return {"sources": sources, "app_ids": cols, "rows": rows,
                "column_totals": {
                    aid: sum(cells[s].get(aid, 0) for s in sources)
                    for aid in cols},
                "present": {aid: aid in self.apps for aid in cols},
                "total": total, "window": window}

    def export_launch_matrix_csv(self, now=None, window=None):
        """来源×应用矩阵 CSV 导出（phase12）：表头
        source,<app_id...>,total，末行 total 列合计；含逗号/
        引号的 app_id 经 csv 规范转义，不手拼。"""
        matrix = self.launch_source_app_matrix(now=now, window=window)
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(["source"] + matrix["app_ids"] + ["total"])
        for row in matrix["rows"]:
            writer.writerow(
                [row["source"]]
                + [row["counts"][aid] for aid in matrix["app_ids"]]
                + [row["total"]])
        writer.writerow(
            ["total"]
            + [matrix["column_totals"][aid]
               for aid in matrix["app_ids"]]
            + [matrix["total"]])
        return buf.getvalue()

    # ---- rootfs .menu+.directory 装配（phase6）----
    _ROOTFS_MENU_DIRS = ("etc/xdg/menus", "usr/local/share/menus",
                         "usr/share/menus")
    _ROOTFS_DIRECTORY_DIRS = ("usr/local/share/desktop-directories",
                              "usr/share/desktop-directories")

    def assemble_menu_from_rootfs(self, rootfs, menu_name="applications.menu",
                                  locale=None):
        """从 guest rootfs 装配 .menu：按 etc/xdg>usr/local>usr/share
        找主菜单，MergeFile 递归合并（相对路径相对菜单文件目录、
        guest 绝对路径映射进 rootfs 且不得逃逸、环登记不死循环、
        缺失登记 errors 不中断），MergeDir/DefaultMergeDirs 扫
        <名>-merged 目录内 .menu 逐个合并，DirectoryDir/
        DefaultDirectoryDirs 载 .directory，AppDir/DefaultAppDirs
        扫 .desktop 入目录。回 {menu, tree, directories, stats}；
        主菜单缺失/坏形响亮拒。"""
        if not os.path.isdir(rootfs):
            raise StartError("bad-rootfs")
        root_abs = os.path.abspath(rootfs)
        stats = {"menu_path": None, "merged": [], "errors": [],
                 "directories_loaded": 0, "dirs_missing": [],
                 "app_scan": None}
        menu_path = None
        for rel in self._ROOTFS_MENU_DIRS:
            cand = os.path.join(rootfs, rel, menu_name)
            if os.path.isfile(cand):
                menu_path = cand
                break
            stats["dirs_missing"].append(rel)
        if menu_path is None:
            raise StartError("menu-not-found")
        stats["menu_path"] = menu_path

        def guest_path(path, base_dir):
            if os.path.isabs(path):
                joined = os.path.join(root_abs, path.lstrip("/"))
            else:
                joined = os.path.join(base_dir, path)
            joined = os.path.normpath(joined)
            if joined != root_abs and not joined.startswith(
                    root_abs + os.sep):
                return None
            return joined

        visited = set()

        def load_merged(path):
            real = os.path.realpath(path)
            if real in visited:
                stats["errors"].append({"path": path,
                                        "error": "merge-cycle"})
                return None
            visited.add(real)
            try:
                with open(path, encoding="utf-8") as f:
                    node = parse_menu(f.read())
            except (OSError, UnicodeDecodeError, StartError) as e:
                stats["errors"].append(
                    {"path": path, "error": str(e) or "read-error"})
                return None
            base_dir = os.path.dirname(path)
            for mf in list(node["merge_files"]):
                target = guest_path(mf, base_dir)
                if target is None:
                    stats["errors"].append({"path": mf,
                                            "error": "escapes-rootfs"})
                    continue
                sub = load_merged(target)
                if sub is not None:
                    try:
                        node = merge_menus(node, sub)
                        stats["merged"].append(target)
                    except StartError as e:
                        stats["errors"].append({"path": target,
                                                "error": str(e)})
            merge_dirs = [guest_path(d, base_dir)
                          for d in node["merge_dirs"]]
            if node["default_merge_dirs"]:
                stem = menu_name[:-len(".menu")] \
                    if menu_name.endswith(".menu") else menu_name
                merge_dirs += [os.path.join(rootfs, rel, stem + "-merged")
                               for rel in self._ROOTFS_MENU_DIRS]
            for md in merge_dirs:
                if md is None or not os.path.isdir(md):
                    continue
                for fn in sorted(os.listdir(md)):
                    if not fn.endswith(".menu"):
                        continue
                    sub = load_merged(os.path.join(md, fn))
                    if sub is not None:
                        try:
                            node = merge_menus(node, sub)
                            stats["merged"].append(os.path.join(md, fn))
                        except StartError as e:
                            stats["errors"].append(
                                {"path": os.path.join(md, fn),
                                 "error": str(e)})
            return node

        menu = load_merged(menu_path)
        if menu is None:
            raise StartError("menu-not-found")

        def collect(node, key, acc):
            acc.extend(node.get(key) or [])
            for sub in node["submenus"]:
                collect(sub, key, acc)

        base_dir = os.path.dirname(menu_path)
        dir_dirs, app_dirs = [], []
        collect(menu, "directory_dirs", dir_dirs)
        collect(menu, "app_dirs", app_dirs)
        resolved_dir_dirs = [guest_path(d, base_dir) for d in dir_dirs]
        if menu["default_directory_dirs"] or not dir_dirs:
            resolved_dir_dirs += [os.path.join(rootfs, rel)
                                  for rel in self._ROOTFS_DIRECTORY_DIRS]
        directories = {}
        for d in resolved_dir_dirs:
            if d is None or not os.path.isdir(d):
                continue
            for fn in sorted(os.listdir(d)):
                if not fn.endswith(".directory") or fn in directories:
                    continue
                try:
                    with open(os.path.join(d, fn), encoding="utf-8") as f:
                        directories[fn] = parse_directory_entry(f.read())
                    stats["directories_loaded"] += 1
                except (OSError, UnicodeDecodeError, StartError) as e:
                    stats["errors"].append(
                        {"path": os.path.join(d, fn),
                         "error": str(e) or "read-error"})
        resolved_app_dirs = [guest_path(d, base_dir) for d in app_dirs]
        if menu["default_app_dirs"]:
            resolved_app_dirs += [os.path.join(rootfs, rel)
                                  for rel in self._ROOTFS_APP_DIRS]
        resolved_app_dirs = [d for d in resolved_app_dirs
                             if d and os.path.isdir(d)]
        if resolved_app_dirs:
            stats["app_scan"] = self.scan_desktop_dirs(resolved_app_dirs)
        return {"menu": menu, "directories": directories,
                "tree": self.menu_tree(menu, directories, locale),
                "stats": stats}

    # ---- 会话进程监督（phase5）----
    def set_restart_policy(self, max_restarts=3, window=60, backoff=1):
        for v in (max_restarts, window, backoff):
            if not isinstance(v, int) or v < 0:
                raise StartError("bad-restart-policy")
        if window == 0:
            raise StartError("bad-restart-policy")
        self.restart_policy = {"max_restarts": max_restarts,
                               "window": window, "backoff": backoff}
        return dict(self.restart_policy)

    def session_process_exit(self, exit_code, now=0):
        """会话进程退出登记：正常退出停机；崩溃在策略窗口内自动
        重启（代次递增、退避登记、窗口保留），超限停机响亮登记
        crash-loop，不冒充已恢复。未运行回 not-running。"""
        if not self.session_running:
            return {"action": "none", "reason": "not-running"}
        self.session_exit_code = int(exit_code)
        if exit_code == 0:
            self.session_state = "stopped"
            self.session_running = False
            self._restart_history = []
            return {"action": "stopped", "exit_code": 0,
                    "generation": self.session_generation}
        pol = self.restart_policy
        self._restart_history = [
            (t, c) for t, c in self._restart_history
            if now - t < pol["window"]]
        if len(self._restart_history) >= pol["max_restarts"]:
            self.session_state = "stopped"
            self.session_running = False
            return {"action": "give-up", "reason": "crash-loop",
                    "exit_code": int(exit_code),
                    "restarts": len(self._restart_history),
                    "generation": self.session_generation}
        self._restart_history.append((int(now), int(exit_code)))
        self.session_generation += 1
        self.session_state = "running"
        self.session_running = True
        return {"action": "restart", "exit_code": int(exit_code),
                "restarts": len(self._restart_history),
                "backoff": pol["backoff"] * len(self._restart_history),
                "generation": self.session_generation,
                "open_windows": len(self.windows)}

    def clear_restart_history(self):
        n = len(self._restart_history)
        self._restart_history = []
        return n

    # ---- 持久化（写/读/删保留）----
    def save(self, path):
        data = {"apps": list(self.apps.values()), "pins": self.pins,
                "entry_enabled": self.entry_enabled,
                "shortcuts": list(self.shortcuts.values()),
                "display": list(self.display),
                "alias_transitions": self._alias_transitions,
                "session_generation": self.session_generation,
                "restart_policy": dict(self.restart_policy),
                # phase10：启动登记跨会话持久（来源统计/按日聚合
                # 同源恢复；frame 元组经 JSON 成列表，load 归一）
                "launches": copy.deepcopy(self.launches),
                "next_window": self._next_window,
                # phase12：写回账本跨会话持久（回滚备份不丢）
                "writeback_ledger": copy.deepcopy(
                    self._writeback_ledger),
                "next_writeback": self._next_writeback}
        tmp = path + ".new"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
        os.replace(tmp, path)

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        obj = cls()
        for a in data["apps"]:
            obj.apps[a["id"]] = a
        obj.pins = [i for i in data["pins"] if i in obj.apps]
        obj.entry_enabled = bool(data["entry_enabled"])
        for sc in data.get("shortcuts", []):
            if sc.get("app_id") in obj.apps:
                obj.shortcuts[sc["id"]] = sc
        obj._alias_transitions = int(data.get("alias_transitions", 0))
        obj.session_generation = int(data.get("session_generation", 0))
        pol = data.get("restart_policy")
        if isinstance(pol, dict):
            try:
                obj.set_restart_policy(int(pol["max_restarts"]),
                                       int(pol["window"]),
                                       int(pol["backoff"]))
            except (KeyError, TypeError, ValueError, StartError):
                pass
        disp = data.get("display")
        if disp and len(disp) == 2 and disp[0] > 0 and disp[1] > 0:
            obj.display = (int(disp[0]), int(disp[1]))
        # phase10：启动登记恢复（旧存档无 launches 回空兼容）；
        # 坏记录响亮拒不静默丢，frame 列表归一回元组。
        launches = data.get("launches", [])
        if not isinstance(launches, list):
            raise StartError("bad-launch-record")
        for rec in launches:
            if not isinstance(rec, dict) \
                    or not isinstance(rec.get("app_id"), str) \
                    or not rec["app_id"] \
                    or not isinstance(rec.get("launched_at"), int) \
                    or isinstance(rec.get("launched_at"), bool) \
                    or rec.get("source", "direct") \
                    not in cls._LAUNCH_SOURCES:
                raise StartError("bad-launch-record")
            spec = rec.get("layer_spec")
            if isinstance(spec, dict) \
                    and isinstance(spec.get("frame"), list):
                spec["frame"] = tuple(spec["frame"])
            obj.launches.append(rec)
        # phase12：写回账本恢复（旧存档无账本回空兼容）；
        # 坏条目响亮拒不静默丢备份。
        ledger = data.get("writeback_ledger", [])
        if not isinstance(ledger, list):
            raise StartError("bad-writeback-ledger")
        for e in ledger:
            if not isinstance(e, dict) \
                    or not isinstance(e.get("id"), int) \
                    or isinstance(e.get("id"), bool) \
                    or e.get("kind") not in ("menu", "desktop") \
                    or not isinstance(e.get("path"), str) \
                    or not isinstance(e.get("before_exists"), bool) \
                    or not isinstance(e.get("after"), str) \
                    or (e["before_exists"]
                        and not isinstance(e.get("before"), str)) \
                    or (not e["before_exists"]
                        and e.get("before") is not None):
                raise StartError("bad-writeback-ledger")
            e.setdefault("app_id", None)
            e["rolled_back"] = bool(e.get("rolled_back", False))
            obj._writeback_ledger.append(e)
        nxt_wb = data.get("next_writeback")
        if isinstance(nxt_wb, int) and not isinstance(nxt_wb, bool) \
                and nxt_wb > 0:
            obj._next_writeback = nxt_wb
        elif obj._writeback_ledger:
            obj._next_writeback = max(
                e["id"] for e in obj._writeback_ledger) + 1
        nxt = data.get("next_window")
        if isinstance(nxt, int) and not isinstance(nxt, bool) \
                and nxt > 0:
            obj._next_window = nxt
        elif obj.launches:
            obj._next_window = max(
                [r.get("window_id", 0) for r in obj.launches
                 if isinstance(r.get("window_id"), int)] + [0]) + 1
        return obj
