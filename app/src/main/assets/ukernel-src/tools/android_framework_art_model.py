#!/usr/bin/env python3
# android_framework_art_model.py — Android Framework/ART 运行面 guest 模型 phase14
# GPL-3.0-or-later. Clean-room 自写；架构概念参考 AOSP 公开文档
# (research/android-framework-art/SOURCES-phase1.md)，未复制 AOSP 代码。
#
# 面：SystemServer 分阶段启动 (bootstrap->core->other, boot_completed 门控)、
# PackageManager (install/upgrade/uninstall/组件/resolve intent/enabled)、
# ActivityManager (进程记录/任务栈/生命周期状态机)、WindowManager
# (窗口 token/层级/焦点/可见)、ART (DEX 头+内容段解析校验、class loader
# parent-first 委派、define/verify/initialize、superclass 先初始化、
# DEX class_defs 原子自动 define、class_data/code_item/encoded_value/
# annotations/map_list/debug_info/method_handle/call_site 真解析)、
# service (started+bound)/receiver (有序/粘性广播)/provider
# (authority/URI 路由) 运行面、activity launch mode/flags、
# AXML manifest 真解析 + APK 容器/签名块结构 + install_apk 入 PM。
# 只放行：权限检查只登记计数不拒绝 (SELinux allow-only 口径)。
# 写/读/删保留：状态可 persist 到 JSON、读回、删除、重建。
# 边界：模型面，非真 system_server/ART 进程，不执行 DEX 字节码，
# 不冒充真机 Framework。
import copy
import datetime
import hashlib
import io
import json
import os
import re
import struct
import zipfile
import zlib

PHASES = ("bootstrap", "core", "other")
# SystemServer 分阶段服务子集 (模型序，非 AOSP 逐行对账)
BOOT_SERVICES = (
    ("activity", "bootstrap"), ("package", "bootstrap"),
    ("power", "bootstrap"), ("display", "bootstrap"),
    ("window", "core"), ("input", "core"), ("alarm", "core"),
    ("mount", "core"), ("permission", "core"),
    ("notification", "other"), ("connectivity", "other"),
    ("location", "other"), ("audio", "other"), ("wifi", "other"),
)
COMPONENT_KINDS = ("activity", "service", "receiver", "provider")
# phase5: launch mode / intent flags (公开 Android 语义子集)
LAUNCH_MODES = ("standard", "singleTop", "singleTask",
                "singleInstance")
ACTIVITY_FLAGS = ("new_task", "clear_top", "single_top")
# phase7: activity result / service restart / foreground type
RESULT_CANCELED = 0
RESULT_OK = -1
SERVICE_RESTART_MODES = ("sticky", "not_sticky", "redeliver_intent")
FOREGROUND_SERVICE_TYPES = ("data_sync", "media_playback", "location",
                            "camera", "microphone", "phone_call",
                            "connected_device", "health",
                            "remote_messaging", "special_use",
                            "media_projection", "system_exempted")
# manifest foregroundServiceType flags 位 (公开 Android 口径子集)
FOREGROUND_TYPE_BY_BIT = {1: "data_sync", 2: "media_playback",
                          4: "phone_call", 8: "location",
                          16: "connected_device",
                          32: "media_projection", 64: "camera",
                          128: "microphone", 256: "health",
                          512: "remote_messaging",
                          1024: "system_exempted",
                          1073741824: "special_use"}
# phase11: 前台类型 -> 类型权限 (Android 14 公开口径子集);
# 缺权限只登记 finding 不拒绝 (只放行)
FOREGROUND_TYPE_PERMISSIONS = {
    "data_sync":
        "android.permission.FOREGROUND_SERVICE_DATA_SYNC",
    "media_playback":
        "android.permission.FOREGROUND_SERVICE_MEDIA_PLAYBACK",
    "location":
        "android.permission.FOREGROUND_SERVICE_LOCATION",
    "camera": "android.permission.FOREGROUND_SERVICE_CAMERA",
    "microphone":
        "android.permission.FOREGROUND_SERVICE_MICROPHONE",
    "phone_call":
        "android.permission.FOREGROUND_SERVICE_PHONE_CALL",
    "connected_device":
        "android.permission.FOREGROUND_SERVICE_CONNECTED_DEVICE",
    "health": "android.permission.FOREGROUND_SERVICE_HEALTH",
    "remote_messaging":
        "android.permission.FOREGROUND_SERVICE_REMOTE_MESSAGING",
    "special_use":
        "android.permission.FOREGROUND_SERVICE_SPECIAL_USE",
    "media_projection":
        "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION",
    "system_exempted":
        "android.permission.FOREGROUND_SERVICE_SYSTEM_EXEMPTED",
}
# phase11: provider call 声明式 handler op (无 DEX 执行,
# handler 以声明 op 对 provider_rows 真执行)
PROVIDER_CALL_OPS = ("count_rows", "insert_row", "get_row",
                     "delete_row", "echo_arg", "constant")
# phase12: 前台类型配额分档 (Android 14 公开口径子集:
# dataSync/mediaProjection 24h 累计 6h, 其余类型无配额档);
# 模型以累计用量账 + advance_time 配额超时登记, 只放行
FOREGROUND_TYPE_QUOTA_MS = {
    "data_sync": 6 * 60 * 60 * 1000,
    "media_projection": 6 * 60 * 60 * 1000,
}
# phase13: 配额滚动窗口 (24h 内累计, 段账按重叠衰减过期)
FOREGROUND_QUOTA_WINDOW_MS = 24 * 60 * 60 * 1000
# phase13: TaskDescription 缩略图位图格式 -> 每像素字节
THUMBNAIL_FORMATS = {"argb_8888": 4, "rgb_565": 2, "alpha_8": 1}
THUMBNAIL_MAX_DIM = 1024
LIFECYCLE = ("created", "started", "resumed", "paused", "stopped",
             "destroyed")
# 合法生命周期迁移 (onCreate/onStart/onResume/onPause/onStop/onDestroy
# 及 restart 路径 stopped->started)
LIFECYCLE_EDGES = {
    None: {"created"},
    "created": {"started", "destroyed"},
    "started": {"resumed", "stopped"},
    "resumed": {"paused"},
    "paused": {"resumed", "stopped"},
    "stopped": {"started", "destroyed"},
    "destroyed": set(),
}
WINDOW_TYPES = ("application", "system", "toast", "statusbar")
# phase8: 配置变更键/值 (公开 Android configChanges 子集)
CONFIG_CHANGES = ("orientation", "screen_size", "keyboard_hidden",
                  "locale", "density", "font_scale", "ui_mode",
                  "layout_direction",
                  # phase16: 资源 config 评分面同扩
                  "mcc", "mnc", "smallest_screen_width_dp",
                  "keyboard", "navigation", "touchscreen",
                  "color_mode", "locale_script", "locale_variant",
                  # phase17: w/h dp、long/round、navHidden、
                  # uiMode type
                  "screen_width_dp", "screen_height_dp",
                  "screen_long", "screen_round",
                  "navigation_hidden", "ui_mode_type",
                  # phase23: 像素宽高 + minor_version
                  "screen_width_px", "screen_height_px",
                  "minor_version")
CONFIG_VALUES = {
    "orientation": ("portrait", "landscape", "square"),
    "keyboard_hidden": ("yes", "no"),
    "navigation_hidden": ("yes", "no"),
    "ui_mode": ("normal", "night"),
    "ui_mode_type": ("normal", "desk", "car", "television",
                     "appliance", "watch", "vr_headset"),
    "layout_direction": ("ltr", "rtl"),
    "screen_long": ("long", "notlong"),
    "screen_round": ("round", "notround"),
}
DEFAULT_CONFIGURATION = {
    "orientation": "portrait", "screen_size": "normal",
    "keyboard_hidden": "yes", "locale": "en-US",
    "density": 420, "font_scale": 1.0, "ui_mode": "normal",
    "layout_direction": "ltr",
    # phase16: mcc/mnc 未知=0, sw360 手机档, 输入面缺省值
    # (keyboard NOKEYS=1/navigation NONAV=1/touchscreen
    # FINGER=3/colorMode 无 wide/HDR=0)
    "mcc": 0, "mnc": 0, "smallest_screen_width_dp": 360,
    "keyboard": 1, "navigation": 1, "touchscreen": 3,
    "color_mode": 0, "locale_script": "", "locale_variant": "",
    # phase17: 手机档 w360/h640、long、notround、nav 可见、
    # uiMode type normal
    "screen_width_dp": 360, "screen_height_dp": 640,
    # phase23: 1080x2400 像素档, minor_version 0
    "screen_width_px": 1080, "screen_height_px": 2400,
    "minor_version": 0,
    "screen_long": "long", "screen_round": "notround",
    "navigation_hidden": "no", "ui_mode_type": "normal",
}
# manifest configChanges flags 位 (公开口径子集)
CONFIG_CHANGE_BY_BIT = {16: "locale", 32: "keyboard_hidden",
                        128: "orientation", 256: "screen_size",
                        512: "ui_mode", 1024: "layout_direction",
                        4096: "density", 1073741824: "font_scale"}
DEX_MAGICS = (b"dex\n035\x00", b"dex\n037\x00", b"dex\n038\x00",
              b"dex\n039\x00", b"dex\n040\x00", b"dex\n041\x00")


class FrameworkError(Exception):
    pass


def parse_dex_header(data):
    """DEX 头解析校验 (公开格式): magic/checksum(adler32)/signature
    (sha1)/file_size/header_size/endian 与各 id 段 size/off 边界。
    坏形响亮拒 FrameworkError，不冒充可加载。"""
    if len(data) < 112:
        raise FrameworkError("dex-truncated-header")
    if data[:8] not in DEX_MAGICS:
        raise FrameworkError("dex-bad-magic")
    checksum, = struct.unpack_from("<I", data, 8)
    if zlib.adler32(data[12:]) & 0xffffffff != checksum:
        raise FrameworkError("dex-bad-checksum")
    signature = data[12:32]
    if hashlib.sha1(data[32:]).digest() != signature:
        raise FrameworkError("dex-bad-signature")
    (file_size, header_size, endian, link_size, link_off, map_off,
     string_ids_size, string_ids_off, type_ids_size, type_ids_off,
     proto_ids_size, proto_ids_off, field_ids_size, field_ids_off,
     method_ids_size, method_ids_off, class_defs_size, class_defs_off,
     data_size, data_off) = struct.unpack_from("<20I", data, 32)
    if file_size != len(data):
        raise FrameworkError("dex-file-size-mismatch")
    if header_size != 112:
        raise FrameworkError("dex-bad-header-size")
    if endian != 0x12345678:
        raise FrameworkError("dex-bad-endian")
    sections = {
        "string_ids": (string_ids_size, string_ids_off, 4),
        "type_ids": (type_ids_size, type_ids_off, 4),
        "proto_ids": (proto_ids_size, proto_ids_off, 12),
        "field_ids": (field_ids_size, field_ids_off, 8),
        "method_ids": (method_ids_size, method_ids_off, 8),
        "class_defs": (class_defs_size, class_defs_off, 32),
    }
    for name, (size, off, item) in sections.items():
        if size == 0:
            continue
        if off < header_size or off + size * item > file_size:
            raise FrameworkError("dex-section-out-of-bounds:" + name)
    if data_size and (data_off < header_size
                      or data_off + data_size > file_size):
        raise FrameworkError("dex-data-out-of-bounds")
    return {
        "version": data[4:7].decode("ascii"),
        "checksum": checksum,
        "file_size": file_size,
        "string_ids": string_ids_size, "type_ids": type_ids_size,
        "proto_ids": proto_ids_size, "field_ids": field_ids_size,
        "method_ids": method_ids_size, "class_defs": class_defs_size,
    }


NO_INDEX = 0xffffffff
_PRIMITIVE_DESCRIPTORS = set("VZBCSIJFD")


def _read_uleb128(data, off):
    result = 0
    shift = 0
    for i in range(5):
        if off + i >= len(data):
            raise FrameworkError("dex-uleb128-truncated")
        byte = data[off + i]
        result |= (byte & 0x7f) << shift
        if not byte & 0x80:
            return result, off + i + 1
        shift += 7
    raise FrameworkError("dex-uleb128-too-long")


def _read_sleb128(data, off):
    result = 0
    shift = 0
    for i in range(5):
        if off + i >= len(data):
            raise FrameworkError("dex-sleb128-truncated")
        byte = data[off + i]
        result |= (byte & 0x7f) << shift
        shift += 7
        if not byte & 0x80:
            if shift < 32 and byte & 0x40:
                result -= 1 << shift
            return result, off + i + 1
    raise FrameworkError("dex-sleb128-too-long")


# phase3: map_list 条目类型 (DEX 公开格式 type code)
MAP_TYPES = {
    0x0000: "header", 0x0001: "string_id", 0x0002: "type_id",
    0x0003: "proto_id", 0x0004: "field_id", 0x0005: "method_id",
    0x0006: "class_def", 0x0007: "call_site_id",
    0x0008: "method_handle", 0x1000: "map_list", 0x1001: "type_list",
    0x1002: "annotation_set_ref_list", 0x1003: "annotation_set",
    0x2000: "class_data", 0x2001: "code", 0x2002: "string_data",
    0x2003: "debug_info", 0x2004: "annotation",
    0x2005: "encoded_array", 0x2006: "annotations_directory",
}
_FIELD_ACCESS_MASK = 0x0001 | 0x0002 | 0x0004 | 0x0008 | 0x0010 \
    | 0x0040 | 0x0080 | 0x1000 | 0x4000
_METHOD_ACCESS_MASK = 0x0001 | 0x0002 | 0x0004 | 0x0008 | 0x0010 \
    | 0x0020 | 0x0040 | 0x0080 | 0x0100 | 0x0400 | 0x0800 \
    | 0x1000 | 0x10000 | 0x20000


def _valid_type_descriptor(desc, allow_void=True):
    if not desc:
        return False
    if desc[0] == "[":
        return len(desc) > 1 and _valid_type_descriptor(desc[1:], False)
    if desc in _PRIMITIVE_DESCRIPTORS:
        return allow_void or desc != "V"
    return (len(desc) >= 3 and desc[0] == "L" and desc[-1] == ";"
            and "." not in desc and "//" not in desc
            and not desc[1:-1].startswith("/")
            and not desc[1:-1].endswith("/"))


def parse_dex(data):
    """DEX 内容段真解析 (phase2+3): string_ids (uleb128 utf16 长度 +
    MUTF-8、内容排序)、type_ids 描述符、proto/field/method 索引对账、
    class_defs (class/superclass/source/interfaces)、class_data
    (字段/方法定义差分索引+access_flags)、code_item (寄存器/ins/outs/
    tries/catch handler)、static_values encoded_array、annotations
    directory/set/item、map_list 对账。
    排序口径按 DEX 格式: string_ids 按 utf16 内容升序、type_ids 按
    descriptor string 索引升序、class_defs 按 class type 索引升序
    且不重复。坏形响亮拒，不冒充可加载；解析字节码结构不执行。"""
    hdr = parse_dex_header(data)
    (file_size, header_size, _endian, _link_size, _link_off, map_off,
     string_n, string_off, type_n, type_off, proto_n, proto_off,
     field_n, field_off, method_n, method_off, class_n, class_off,
     data_size, data_off) = struct.unpack_from("<20I", data, 32)

    def u32s(off, count):
        return [struct.unpack_from("<I", data, off + 4 * i)[0]
                for i in range(count)]

    strings = []
    for off in u32s(string_off, string_n):
        if off >= file_size:
            raise FrameworkError("dex-string-out-of-bounds")
        utf16_len, pos = _read_uleb128(data, off)
        end = data.find(b"\x00", pos)
        if end < 0:
            raise FrameworkError("dex-string-unterminated")
        raw = data[pos:end]
        try:
            # MUTF-8: NUL 编为 c0 80，补充平面为代理对 utf8 形；
            # surrogatepass 容代理半，长度按 utf16 code unit 对账。
            text = raw.replace(b"\xc0\x80", b"\x00").decode(
                "utf-8", "surrogatepass")
        except UnicodeDecodeError:
            raise FrameworkError("dex-string-bad-mutf8")
        if len(text.encode("utf-16-be", "surrogatepass")) // 2 != utf16_len:
            raise FrameworkError("dex-string-length-mismatch")
        strings.append(text)
    # string_ids 按 utf16 code unit 内容升序 (phase3 强制, DEX 格式)
    utf16_keys = [s.encode("utf-16-be", "surrogatepass")
                  for s in strings]
    if utf16_keys != sorted(utf16_keys) \
            or len(set(utf16_keys)) != len(utf16_keys):
        raise FrameworkError("dex-string-ids-unsorted-or-duplicate")

    type_string_idx = u32s(type_off, type_n)
    if type_string_idx != sorted(type_string_idx):
        raise FrameworkError("dex-type-ids-unsorted")
    types = []
    for idx in type_string_idx:
        if idx >= string_n:
            raise FrameworkError("dex-type-string-index-out-of-range")
        desc = strings[idx]
        if not _valid_type_descriptor(desc):
            raise FrameworkError("dex-bad-type-descriptor:" + desc)
        types.append(desc)

    def type_at(idx, what):
        if idx >= type_n:
            raise FrameworkError("dex-%s-type-index-out-of-range" % what)
        return types[idx]

    def string_at(idx, what):
        if idx >= string_n:
            raise FrameworkError(
                "dex-%s-string-index-out-of-range" % what)
        return strings[idx]

    def type_list(off, what):
        if off == 0:
            return []
        if off + 4 > file_size:
            raise FrameworkError("dex-%s-out-of-bounds" % what)
        size, = struct.unpack_from("<I", data, off)
        if off + 4 + 2 * size > file_size:
            raise FrameworkError("dex-%s-out-of-bounds" % what)
        return [type_at(struct.unpack_from(
            "<H", data, off + 4 + 2 * i)[0], what)
            for i in range(size)]

    protos = []
    for i in range(proto_n):
        shorty_idx, return_idx, params_off = struct.unpack_from(
            "<III", data, proto_off + 12 * i)
        protos.append({
            "shorty": string_at(shorty_idx, "proto"),
            "return_type": type_at(return_idx, "proto"),
            "params": type_list(params_off, "proto-params"),
        })
    fields = []
    for i in range(field_n):
        class_idx, type_idx, name_idx = struct.unpack_from(
            "<HHI", data, field_off + 8 * i)
        fields.append({"class": type_at(class_idx, "field"),
                       "type": type_at(type_idx, "field"),
                       "name": string_at(name_idx, "field")})
    methods = []
    for i in range(method_n):
        class_idx, proto_idx, name_idx = struct.unpack_from(
            "<HHI", data, method_off + 8 * i)
        if proto_idx >= proto_n:
            raise FrameworkError("dex-method-proto-index-out-of-range")
        methods.append({"class": type_at(class_idx, "method"),
                        "proto": protos[proto_idx],
                        "name": string_at(name_idx, "method")})

    # ---------- phase4: map 原始条目先行 (method_handle/call_site
    # 段只在 map_list 登记, 无 header 字段) ----------
    def raw_map_entries():
        if map_off == 0:
            return []
        if map_off % 4 or map_off + 4 > file_size:
            raise FrameworkError("dex-map-list-out-of-bounds")
        size, = struct.unpack_from("<I", data, map_off)
        if map_off + 4 + 12 * size > file_size:
            raise FrameworkError("dex-map-list-out-of-bounds")
        entries = []
        for i in range(size):
            type_code, unused, count, off = struct.unpack_from(
                "<HHII", data, map_off + 4 + 12 * i)
            if type_code not in MAP_TYPES:
                raise FrameworkError(
                    "dex-map-list-bad-type:%d" % type_code)
            if unused != 0:
                raise FrameworkError("dex-map-list-unused-nonzero")
            if off >= file_size:
                raise FrameworkError("dex-map-list-entry-out-of-bounds")
            entries.append({"type": MAP_TYPES[type_code],
                            "size": count, "offset": off})
        offsets = [e["offset"] for e in entries]
        if offsets != sorted(offsets):
            raise FrameworkError("dex-map-list-unsorted")
        seen = set()
        for entry in entries:
            if entry["type"] in seen:
                raise FrameworkError("dex-map-list-duplicate-type")
            seen.add(entry["type"])
        return entries

    map_entries = raw_map_entries()
    map_by_type = {e["type"]: e for e in map_entries}

    # method_handle_item: type/unused/field_or_method_id/unused (8B)
    # type 0..3 字段面, 4..8 方法面 (DEX 公开格式)
    _MH_KINDS = ("static-put", "static-get", "instance-put",
                 "instance-get", "invoke-static", "invoke-direct",
                 "invoke-constructor", "invoke-interface",
                 "invoke-virtual")
    method_handles = []
    mh_entry = map_by_type.get("method_handle")
    if mh_entry is not None:
        if mh_entry["offset"] % 4 or mh_entry["offset"] \
                + 8 * mh_entry["size"] > file_size:
            raise FrameworkError("dex-method-handle-out-of-bounds")
        for i in range(mh_entry["size"]):
            mh_type, unused1, ref_idx, unused2 = struct.unpack_from(
                "<4H", data, mh_entry["offset"] + 8 * i)
            if mh_type >= len(_MH_KINDS):
                raise FrameworkError("dex-method-handle-bad-type")
            if unused1 or unused2:
                raise FrameworkError("dex-method-handle-unused-nonzero")
            if mh_type < 4:
                if ref_idx >= field_n:
                    raise FrameworkError(
                        "dex-method-handle-field-index-out-of-range")
                ref = fields[ref_idx]
            else:
                if ref_idx >= method_n:
                    raise FrameworkError(
                        "dex-method-handle-method-index-out-of-range")
                ref = methods[ref_idx]
            method_handles.append({"kind": _MH_KINDS[mh_type],
                                   "ref_index": ref_idx, "ref": ref})
    method_handle_n = len(method_handles)

    # ---------- phase3: encoded_value / code / annotations ----------
    def encoded_value(pos, depth=0):
        if depth > 16:
            raise FrameworkError("dex-encoded-value-too-deep")
        if pos >= file_size:
            raise FrameworkError("dex-encoded-value-out-of-bounds")
        header = data[pos]
        pos += 1
        vtype, varg = header & 0x1f, header >> 5
        width = varg + 1
        int_types = {0x00: "byte", 0x02: "short", 0x03: "char",
                     0x04: "int", 0x06: "long"}
        if vtype in int_types:
            if pos + width > file_size or width > 8:
                raise FrameworkError("dex-encoded-value-out-of-bounds")
            raw = int.from_bytes(data[pos:pos + width], "little")
            if vtype != 0x03 and raw >> (width * 8 - 1):
                raw -= 1 << (width * 8)
            return {"type": int_types[vtype], "value": raw}, pos + width
        if vtype in (0x10, 0x11):  # float/double 右扩展
            if pos + width > file_size or width > 8:
                raise FrameworkError("dex-encoded-value-out-of-bounds")
            bits = int.from_bytes(data[pos:pos + width], "little") \
                << (8 * (8 - width))
            if vtype == 0x10:
                value = struct.unpack(">f", struct.pack(
                    ">I", bits >> 32))[0]
                return {"type": "float", "value": value}, pos + width
            value = struct.unpack(">d", struct.pack(">Q", bits))[0]
            return {"type": "double", "value": value}, pos + width
        index_types = {0x15: ("method_type", proto_n),
                       0x17: ("string", string_n),
                       0x18: ("type", type_n),
                       0x19: ("field", field_n),
                       0x1a: ("method", method_n),
                       0x1b: ("enum", field_n)}
        if vtype in index_types or vtype == 0x16:
            if pos + width > file_size or width > 4:
                raise FrameworkError("dex-encoded-value-out-of-bounds")
            idx = int.from_bytes(data[pos:pos + width], "little")
            # phase4: method_handle 索引对 map 段计数对账 (无段=0)
            name, limit = index_types.get(
                vtype, ("method_handle", method_handle_n))
            if idx >= limit:
                raise FrameworkError(
                    "dex-encoded-%s-index-out-of-range" % name)
            return {"type": name, "value": idx}, pos + width
        if vtype == 0x1c:  # array
            if varg:
                raise FrameworkError("dex-encoded-array-bad-arg")
            size, pos = _read_uleb128(data, pos)
            items = []
            for _ in range(size):
                item, pos = encoded_value(pos, depth + 1)
                items.append(item)
            return {"type": "array", "value": items}, pos
        if vtype == 0x1d:  # annotation
            if varg:
                raise FrameworkError("dex-encoded-annotation-bad-arg")
            return encoded_annotation(pos, depth + 1)
        if vtype == 0x1e:
            if varg:
                raise FrameworkError("dex-encoded-null-bad-arg")
            return {"type": "null", "value": None}, pos
        if vtype == 0x1f:
            if varg > 1:
                raise FrameworkError("dex-encoded-boolean-bad-arg")
            return {"type": "boolean", "value": bool(varg)}, pos
        raise FrameworkError("dex-encoded-value-bad-type:%d" % vtype)

    def encoded_annotation(pos, depth=0):
        type_idx, pos = _read_uleb128(data, pos)
        desc = type_at(type_idx, "annotation")
        size, pos = _read_uleb128(data, pos)
        elements = {}
        prev_name = -1
        for _ in range(size):
            name_idx, pos = _read_uleb128(data, pos)
            if name_idx <= prev_name:
                raise FrameworkError(
                    "dex-annotation-elements-unsorted")
            prev_name = name_idx
            value, pos = encoded_value(pos, depth)
            elements[string_at(name_idx, "annotation-element")] = value
        return {"type": "annotation", "annotation_type": desc,
                "elements": elements}, pos

    def encoded_array(off):
        size, pos = _read_uleb128(data, off)
        items = []
        for _ in range(size):
            item, pos = encoded_value(pos)
            items.append(item)
        return items

    def annotation_item(off):
        if off >= file_size:
            raise FrameworkError("dex-annotation-out-of-bounds")
        visibility = data[off]
        if visibility > 2:
            raise FrameworkError("dex-annotation-bad-visibility")
        ann, _pos = encoded_annotation(off + 1)
        ann["visibility"] = visibility
        return ann

    def annotation_set(off):
        if off == 0:
            return []
        if off + 4 > file_size:
            raise FrameworkError("dex-annotation-set-out-of-bounds")
        size, = struct.unpack_from("<I", data, off)
        if off + 4 + 4 * size > file_size:
            raise FrameworkError("dex-annotation-set-out-of-bounds")
        return [annotation_item(struct.unpack_from(
            "<I", data, off + 4 + 4 * i)[0]) for i in range(size)]

    def annotations_directory(off):
        if off == 0:
            return None
        if off + 16 > file_size:
            raise FrameworkError(
                "dex-annotations-directory-out-of-bounds")
        class_off, fields_n, methods_n, params_n = \
            struct.unpack_from("<4I", data, off)
        total = off + 16 + 8 * (fields_n + methods_n + params_n)
        if total > file_size:
            raise FrameworkError(
                "dex-annotations-directory-out-of-bounds")
        result = {"class": annotation_set(class_off),
                  "fields": {}, "methods": {}, "parameters": {}}
        pos = off + 16
        for key, count, limit in (("fields", fields_n, field_n),
                                  ("methods", methods_n, method_n),
                                  ("parameters", params_n, method_n)):
            for _ in range(count):
                idx, set_off = struct.unpack_from("<II", data, pos)
                pos += 8
                if idx >= limit:
                    raise FrameworkError(
                        "dex-annotations-%s-index-out-of-range" % key)
                result[key][idx] = annotation_set(set_off)
        return result

    def debug_info(off, registers, insns_size):
        """debug_info_item 真解析 (phase4): line_start/parameters
        (uleb128p1 名) + 状态机字节码逐 op 推进 pc/line, local
        起止/文件/序言尾声事件入账; 索引/寄存器/pc 越界响亮拒。"""
        if off == 0:
            return None
        pos = off
        line, pos = _read_uleb128(data, pos)
        line_start = line
        params_n, pos = _read_uleb128(data, pos)

        def name_p1(pos, what):
            raw, pos = _read_uleb128(data, pos)
            if raw == 0:
                return None, pos
            return string_at(raw - 1, what), pos

        def type_p1(pos):
            raw, pos = _read_uleb128(data, pos)
            if raw == 0:
                return None, pos
            return type_at(raw - 1, "debug-local"), pos

        parameters = []
        for _ in range(params_n):
            name, pos = name_p1(pos, "debug-parameter")
            parameters.append(name)
        events = []
        pc = 0
        while True:
            if pos >= file_size:
                raise FrameworkError("dex-debug-info-unterminated")
            op = data[pos]
            pos += 1
            if op == 0x00:  # END_SEQUENCE
                break
            if op == 0x01:  # ADVANCE_PC
                delta, pos = _read_uleb128(data, pos)
                pc += delta
            elif op == 0x02:  # ADVANCE_LINE
                delta, pos = _read_sleb128(data, pos)
                line += delta
            elif op in (0x03, 0x04):  # START_LOCAL[_EXTENDED]
                reg, pos = _read_uleb128(data, pos)
                if reg >= registers:
                    raise FrameworkError(
                        "dex-debug-local-register-out-of-range")
                name, pos = name_p1(pos, "debug-local")
                desc, pos = type_p1(pos)
                event = {"op": "start_local", "pc": pc, "line": line,
                         "register": reg, "name": name, "type": desc}
                if op == 0x04:
                    sig, pos = name_p1(pos, "debug-local-signature")
                    event["signature"] = sig
                events.append(event)
            elif op in (0x05, 0x06):  # END/RESTART_LOCAL
                reg, pos = _read_uleb128(data, pos)
                if reg >= registers:
                    raise FrameworkError(
                        "dex-debug-local-register-out-of-range")
                events.append({
                    "op": "end_local" if op == 0x05 else "restart_local",
                    "pc": pc, "line": line, "register": reg})
            elif op == 0x07:
                events.append({"op": "prologue_end", "pc": pc,
                               "line": line})
            elif op == 0x08:
                events.append({"op": "epilogue_begin", "pc": pc,
                               "line": line})
            elif op == 0x09:  # SET_FILE
                name, pos = name_p1(pos, "debug-file")
                events.append({"op": "set_file", "pc": pc,
                               "line": line, "name": name})
            else:  # special op 0x0a..0xff
                adjusted = op - 0x0a
                line += -4 + (adjusted % 15)
                pc += adjusted // 15
                events.append({"op": "line", "pc": pc, "line": line})
            if pc > insns_size:
                raise FrameworkError("dex-debug-pc-out-of-range")
            if line < 0:
                raise FrameworkError("dex-debug-line-negative")
        return {"line_start": line_start,
                "parameters": parameters, "events": events,
                "end_pc": pc, "end_line": line}

    def code_item(off):
        if off == 0:
            return None
        if off % 4 or off + 16 > file_size:
            raise FrameworkError("dex-code-item-out-of-bounds")
        (registers, ins, outs, tries, debug_off,
         insns_size) = struct.unpack_from("<4HII", data, off)
        insns_off = off + 16
        if insns_off + 2 * insns_size > file_size:
            raise FrameworkError("dex-code-insns-out-of-bounds")
        if debug_off and debug_off >= file_size:
            raise FrameworkError("dex-code-debug-info-out-of-bounds")
        insns = [struct.unpack_from("<H", data, insns_off + 2 * i)[0]
                 for i in range(insns_size)]
        try_items = []
        if tries:
            pos = insns_off + 2 * insns_size
            if insns_size % 2:
                pos += 2  # padding 对齐
            if pos + 8 * tries > file_size:
                raise FrameworkError("dex-code-tries-out-of-bounds")
            raw_tries = [struct.unpack_from("<IHH", data, pos + 8 * i)
                         for i in range(tries)]
            handlers_off = pos + 8 * tries
            count, hpos = _read_uleb128(data, handlers_off)
            handler_starts = []
            handlers = []
            for _ in range(count):
                handler_starts.append(hpos - handlers_off)
                size, hpos = _read_sleb128(data, hpos)
                pairs = []
                for _ in range(abs(size)):
                    type_idx, hpos = _read_uleb128(data, hpos)
                    addr, hpos = _read_uleb128(data, hpos)
                    if addr >= insns_size:
                        raise FrameworkError(
                            "dex-code-handler-addr-out-of-range")
                    pairs.append({"type": type_at(type_idx, "catch"),
                                  "addr": addr})
                catch_all = None
                if size <= 0:
                    catch_all, hpos = _read_uleb128(data, hpos)
                    if catch_all >= insns_size:
                        raise FrameworkError(
                            "dex-code-handler-addr-out-of-range")
                handlers.append({"pairs": pairs,
                                 "catch_all": catch_all})
            for start, insn_count, handler_off in raw_tries:
                if start >= insns_size \
                        or start + insn_count > insns_size:
                    raise FrameworkError("dex-code-try-out-of-range")
                if handler_off not in handler_starts:
                    raise FrameworkError(
                        "dex-code-handler-off-unmatched")
                try_items.append({
                    "start_addr": start, "insn_count": insn_count,
                    "handler": handlers[
                        handler_starts.index(handler_off)]})
        return {"registers_size": registers, "ins_size": ins,
                "outs_size": outs, "tries": try_items,
                "debug_info_off": debug_off,
                "debug_info": debug_info(debug_off, registers,
                                         insns_size),
                "insns": insns}

    def class_data(off):
        if off == 0:
            return {"static_fields": [], "instance_fields": [],
                    "direct_methods": [], "virtual_methods": []}
        pos = off
        counts = []
        for _ in range(4):
            count, pos = _read_uleb128(data, pos)
            counts.append(count)
        result = {}
        for key, count in zip(
                ("static_fields", "instance_fields"), counts[:2]):
            items, idx = [], -1
            for i in range(count):
                diff, pos = _read_uleb128(data, pos)
                if i and diff == 0:
                    raise FrameworkError(
                        "dex-class-data-fields-unsorted")
                idx = diff if i == 0 else idx + diff
                if idx >= field_n:
                    raise FrameworkError(
                        "dex-class-data-field-index-out-of-range")
                access, pos = _read_uleb128(data, pos)
                if access & ~_FIELD_ACCESS_MASK:
                    raise FrameworkError(
                        "dex-class-data-bad-field-access-flags")
                items.append({"field_index": idx,
                              "field": fields[idx],
                              "access_flags": access})
            result[key] = items
        for key, count in zip(
                ("direct_methods", "virtual_methods"), counts[2:]):
            items, idx = [], -1
            for i in range(count):
                diff, pos = _read_uleb128(data, pos)
                if i and diff == 0:
                    raise FrameworkError(
                        "dex-class-data-methods-unsorted")
                idx = diff if i == 0 else idx + diff
                if idx >= method_n:
                    raise FrameworkError(
                        "dex-class-data-method-index-out-of-range")
                access, pos = _read_uleb128(data, pos)
                if access & ~_METHOD_ACCESS_MASK:
                    raise FrameworkError(
                        "dex-class-data-bad-method-access-flags")
                code_off, pos = _read_uleb128(data, pos)
                items.append({"method_index": idx,
                              "method": methods[idx],
                              "access_flags": access,
                              "code": code_item(code_off)})
            result[key] = items
        return result

    def map_list():
        if map_off == 0:
            return []
        if map_off % 4 or map_off + 4 > file_size:
            raise FrameworkError("dex-map-list-out-of-bounds")
        size, = struct.unpack_from("<I", data, map_off)
        if map_off + 4 + 12 * size > file_size:
            raise FrameworkError("dex-map-list-out-of-bounds")
        entries = []
        for i in range(size):
            type_code, unused, count, off = struct.unpack_from(
                "<HHII", data, map_off + 4 + 12 * i)
            if type_code not in MAP_TYPES:
                raise FrameworkError(
                    "dex-map-list-bad-type:%d" % type_code)
            if unused != 0:
                raise FrameworkError("dex-map-list-unused-nonzero")
            if off >= file_size:
                raise FrameworkError("dex-map-list-entry-out-of-bounds")
            entries.append({"type": MAP_TYPES[type_code],
                            "size": count, "offset": off})
        offsets = [e["offset"] for e in entries]
        if offsets != sorted(offsets):
            raise FrameworkError("dex-map-list-unsorted")
        by_type = {}
        for entry in entries:
            if entry["type"] in by_type:
                raise FrameworkError("dex-map-list-duplicate-type")
            by_type[entry["type"]] = entry
        expected = {"header": (1, 0), "map_list": (1, map_off),
                    "string_id": (string_n, string_off),
                    "type_id": (type_n, type_off),
                    "proto_id": (proto_n, proto_off),
                    "field_id": (field_n, field_off),
                    "method_id": (method_n, method_off),
                    "class_def": (class_n, class_off)}
        for name, (count, off) in expected.items():
            if count == 0:
                continue
            entry = by_type.get(name)
            if entry is None or entry["size"] != count \
                    or entry["offset"] != off:
                raise FrameworkError(
                    "dex-map-list-mismatch:" + name)
        return entries

    # call_site_id_item: uint call_site_off -> encoded_array
    # [method_handle, method_name(string), method_type, args...]
    call_sites = []
    cs_entry = map_by_type.get("call_site_id")
    if cs_entry is not None:
        if cs_entry["offset"] % 4 or cs_entry["offset"] \
                + 4 * cs_entry["size"] > file_size:
            raise FrameworkError("dex-call-site-out-of-bounds")
        for i in range(cs_entry["size"]):
            site_off, = struct.unpack_from(
                "<I", data, cs_entry["offset"] + 4 * i)
            if site_off >= file_size:
                raise FrameworkError("dex-call-site-out-of-bounds")
            items = encoded_array(site_off)
            if len(items) < 3 \
                    or items[0]["type"] != "method_handle" \
                    or items[1]["type"] != "string" \
                    or items[2]["type"] != "method_type":
                raise FrameworkError("dex-call-site-bad-shape")
            call_sites.append({
                "bootstrap_method_handle": items[0]["value"],
                "method_name": strings[items[1]["value"]],
                "method_type": protos[items[2]["value"]],
                "args": items[3:]})

    classes = []
    prev_class_idx = -1
    for i in range(class_n):
        (class_idx, access_flags, superclass_idx, interfaces_off,
         source_idx, annotations_off, class_data_off,
         static_values_off) = struct.unpack_from(
            "<8I", data, class_off + 32 * i)
        if class_idx <= prev_class_idx:
            raise FrameworkError("dex-class-defs-unsorted-or-duplicate")
        prev_class_idx = class_idx
        desc = type_at(class_idx, "class")
        if not (desc.startswith("L") and desc.endswith(";")):
            raise FrameworkError("dex-class-not-object-descriptor:" + desc)
        if superclass_idx == NO_INDEX:
            superclass = None
        else:
            superclass = type_at(superclass_idx, "superclass")
            if not (superclass.startswith("L")
                    and superclass.endswith(";")):
                raise FrameworkError(
                    "dex-superclass-not-object-descriptor:" + superclass)
        source = None if source_idx == NO_INDEX else string_at(
            source_idx, "source-file")
        for what, off in (("annotations", annotations_off),
                          ("class-data", class_data_off),
                          ("static-values", static_values_off)):
            if off and off >= file_size:
                raise FrameworkError("dex-%s-out-of-bounds" % what)
        members = class_data(class_data_off)
        classes.append({
            "descriptor": desc, "name": desc[1:-1],
            "access_flags": access_flags,
            "superclass": superclass[1:-1] if superclass else None,
            "interfaces": [d[1:-1] if d.startswith("L") else d
                           for d in type_list(interfaces_off,
                                              "interfaces")],
            "source_file": source,
            "class_data_off": class_data_off,
            "static_fields": members["static_fields"],
            "instance_fields": members["instance_fields"],
            "direct_methods": members["direct_methods"],
            "virtual_methods": members["virtual_methods"],
            "static_values": (encoded_array(static_values_off)
                              if static_values_off else []),
            "annotations": annotations_directory(annotations_off),
        })
    return {"header": hdr, "strings": strings, "types": types,
            "protos": protos, "fields": fields, "methods": methods,
            "method_handles": method_handles,
            "call_sites": call_sites,
            "classes": classes, "map_list": map_list()}


class ClassLoader:
    """ART class loader 模型: parent-first 委派 (boot->system->app)，
    define 一次、verify、initialize (superclass 先、只一次)。"""

    def __init__(self, name, parent=None):
        self.name = name
        self.parent = parent
        self.defined = {}       # class_name -> record
        self.dex_files = []     # 已挂载 dex 头摘要

    def attach_dex(self, data):
        hdr = parse_dex_header(data)
        self.dex_files.append(hdr)
        return hdr

    def load_dex(self, data):
        """内容解析 + class_defs 原子自动 define (phase2): 任一类
        已定义/坏形整批不落，不留半批定义。回定义类名序。"""
        parsed = parse_dex(data)
        for cls in parsed["classes"]:
            if cls["name"] in self.defined:
                raise FrameworkError(
                    "class-already-defined:" + cls["name"])
        dex_index = len(self.dex_files)
        self.dex_files.append(parsed["header"])
        for cls in parsed["classes"]:
            rec = self.define_class(cls["name"], cls["superclass"],
                                    dex_index=dex_index)
            rec["access_flags"] = cls["access_flags"]
            rec["interfaces"] = cls["interfaces"]
            rec["source_file"] = cls["source_file"]
            # phase3: 成员面随 define 记录 (字段/方法名+access+code 摘要)
            rec["fields"] = [
                {"name": f["field"]["name"],
                 "type": f["field"]["type"],
                 "access_flags": f["access_flags"], "static": is_static}
                for is_static, group in
                ((True, cls["static_fields"]),
                 (False, cls["instance_fields"]))
                for f in group]
            rec["methods"] = [
                {"name": mth["method"]["name"],
                 "access_flags": mth["access_flags"],
                 "direct": is_direct,
                 "registers_size": (mth["code"]["registers_size"]
                                    if mth["code"] else None),
                 "insns_size": (len(mth["code"]["insns"])
                                if mth["code"] else 0),
                 # phase4: debug 摘要随 define 记录
                 "debug": ({"line_start":
                            mth["code"]["debug_info"]["line_start"],
                            "parameters":
                            mth["code"]["debug_info"]["parameters"]}
                           if mth["code"]
                           and mth["code"]["debug_info"] else None)}
                for is_direct, group in
                ((True, cls["direct_methods"]),
                 (False, cls["virtual_methods"]))
                for mth in group]
            rec["static_values"] = cls["static_values"]
            rec["annotations"] = cls["annotations"]
        return [cls["name"] for cls in parsed["classes"]]

    def find_loaded(self, class_name):
        loader = self
        while loader is not None:
            if class_name in loader.defined:
                return loader.defined[class_name]
            loader = loader.parent
        return None

    def define_class(self, class_name, superclass=None, dex_index=None):
        if not class_name or "/" in class_name.strip("/"):
            pass  # 内部名形如 com/example/Foo 允许
        if class_name in self.defined:
            raise FrameworkError("class-already-defined:" + class_name)
        if dex_index is not None and not (0 <= dex_index
                                          < len(self.dex_files)):
            raise FrameworkError("class-dex-index-out-of-range")
        rec = {"name": class_name, "loader": self.name,
               "superclass": superclass, "state": "defined",
               "dex_index": dex_index}
        self.defined[class_name] = rec
        return rec

    def load_class(self, class_name):
        """parent-first: 父链已定义则回父的 (子同名影子不生效于 load)；
        全链未定义响亮 ClassNotFound。"""
        rec = self.find_loaded(class_name)
        if rec is None:
            raise FrameworkError("class-not-found:" + class_name)
        return rec

    def verify_class(self, class_name):
        rec = self.load_class(class_name)
        if rec["state"] == "defined":
            rec["state"] = "verified"
        return rec

    def initialize_class(self, class_name, _seen=None):
        """静态初始化: superclass 先初始化，只一次；环响亮拒。"""
        rec = self.load_class(class_name)
        if rec["state"] == "initialized":
            return []
        _seen = _seen or set()
        if class_name in _seen:
            raise FrameworkError("class-init-cycle:" + class_name)
        _seen.add(class_name)
        order = []
        if rec["superclass"]:
            order += self.initialize_class(rec["superclass"], _seen)
        self.verify_class(class_name)
        rec["state"] = "initialized"
        order.append(class_name)
        return order


# ---------- phase6: AXML / APK manifest / APK 容器 ----------
# 模型 SDK 口径: 模拟完整安卓 17 环境 -> API 37。minSdk 超此响亮拒,
# 不冒充能装。
MODEL_SDK = 37
# manifest launchMode 枚举 (公开 Android 语义): 4 =
# singleInstancePerTask 本模型未建, 解析登记原名, install 响亮拒。
LAUNCH_MODE_BY_ID = {0: "standard", 1: "singleTop", 2: "singleTask",
                     3: "singleInstance",
                     4: "singleInstancePerTask"}
# APK Signing Block pair id (公开格式)
APK_SIG_IDS = {0x7109871a: "v2", 0xf05368c0: "v3",
               0x1b93ad61: "v3.1", 0x6dff800d: "v4"}


def _axml_string_pool(data, off, size):
    if size < 28 or off + size > len(data):
        raise FrameworkError("axml-string-pool-truncated")
    (_t, _h, _s, count, _styles, flags, strings_start,
     _styles_start) = struct.unpack_from("<HHIIIIII", data, off)
    if off + 28 + 4 * count > off + size:
        raise FrameworkError("axml-string-pool-offsets-overrun")
    offsets = [struct.unpack_from("<I", data, off + 28 + 4 * i)[0]
               for i in range(count)]
    utf8 = bool(flags & 0x100)
    strings = []
    for rel in offsets:
        pos = off + strings_start + rel
        if pos >= off + size:
            raise FrameworkError("axml-string-out-of-bounds")
        if utf8:
            def u8len(p):
                if p >= off + size:
                    raise FrameworkError("axml-string-truncated")
                first = data[p]
                if first & 0x80:
                    if p + 1 >= off + size:
                        raise FrameworkError("axml-string-truncated")
                    return ((first & 0x7f) << 8) | data[p + 1], p + 2
                return first, p + 1
            _utf16_len, pos = u8len(pos)
            byte_len, pos = u8len(pos)
            if pos + byte_len >= off + size \
                    or data[pos + byte_len] != 0:
                raise FrameworkError("axml-string-unterminated")
            try:
                strings.append(data[pos:pos + byte_len].decode("utf-8"))
            except UnicodeDecodeError:
                raise FrameworkError("axml-string-bad-utf8")
        else:
            if pos + 2 > off + size:
                raise FrameworkError("axml-string-truncated")
            length, = struct.unpack_from("<H", data, pos)
            pos += 2
            if length & 0x8000:
                if pos + 2 > off + size:
                    raise FrameworkError("axml-string-truncated")
                low, = struct.unpack_from("<H", data, pos)
                pos += 2
                length = ((length & 0x7fff) << 16) | low
            if pos + 2 * length + 2 > off + size:
                raise FrameworkError("axml-string-unterminated")
            raw = data[pos:pos + 2 * length]
            if data[pos + 2 * length:pos + 2 * length + 2] != b"\x00\x00":
                raise FrameworkError("axml-string-unterminated")
            try:
                strings.append(raw.decode("utf-16-le"))
            except UnicodeDecodeError:
                raise FrameworkError("axml-string-bad-utf16")
    return strings


def parse_axml(data):
    """二进制 AndroidManifest.xml (AXML) 真解析 (phase6): string
    pool (UTF-8/UTF-16 双形)、resource map、namespace、start/end
    element、typed attribute value (string/int/hex/bool/float/
    reference)。回元素树 {tag, attrs, children, text}。坏形
    (截断/坏索引/标签不配对/未闭合) 响亮拒, 未知 chunk 按 size
    跳过登记不冒充已懂。clean-room 按公开格式自写。"""
    if len(data) < 8:
        raise FrameworkError("axml-truncated")
    magic, header_size, file_size = struct.unpack_from("<HHI", data, 0)
    if magic != 0x0003 or header_size < 8:
        raise FrameworkError("axml-bad-header")
    if file_size > len(data) or file_size < 8:
        raise FrameworkError("axml-file-size-mismatch")
    strings = None
    resource_ids = []
    root = None
    stack = []
    namespaces = {}
    unknown_chunks = []
    off = header_size
    while off + 8 <= file_size:
        chunk_type, chunk_header, chunk_size = struct.unpack_from(
            "<HHI", data, off)
        if chunk_size < 8 or off + chunk_size > file_size:
            raise FrameworkError("axml-chunk-overrun:%d" % off)
        if chunk_type == 0x0001:            # string pool
            strings = _axml_string_pool(data, off, chunk_size)
        elif chunk_type == 0x0180:          # resource map
            resource_ids = [
                struct.unpack_from("<I", data, off + 8 + 4 * i)[0]
                for i in range((chunk_size - 8) // 4)]
        elif chunk_type in (0x0100, 0x0101):  # namespace start/end
            if strings is None or chunk_size < 24:
                raise FrameworkError("axml-namespace-truncated")
            prefix_idx, uri_idx = struct.unpack_from(
                "<II", data, off + 16)
            for idx in (prefix_idx, uri_idx):
                if idx != NO_INDEX and idx >= len(strings):
                    raise FrameworkError("axml-string-index-range")
            if chunk_type == 0x0100 and prefix_idx != NO_INDEX:
                namespaces[strings[prefix_idx]] = \
                    strings[uri_idx] if uri_idx != NO_INDEX else ""
        elif chunk_type == 0x0102:          # start element
            if strings is None or chunk_size < 36:
                raise FrameworkError("axml-element-truncated")

            def string_at(idx):
                if idx == NO_INDEX:
                    return None
                if idx >= len(strings):
                    raise FrameworkError("axml-string-index-range")
                return strings[idx]

            _ns, name_idx = struct.unpack_from("<II", data, off + 16)
            (attr_start, attr_size, attr_count) = struct.unpack_from(
                "<HHH", data, off + 24)
            if attr_size < 20:
                raise FrameworkError("axml-attr-size-bad")
            attrs = {}
            for i in range(attr_count):
                aoff = off + 16 + attr_start + i * attr_size
                if aoff + 20 > off + chunk_size:
                    raise FrameworkError("axml-attr-overrun")
                _ans, aname_idx, raw_idx = struct.unpack_from(
                    "<III", data, aoff)
                _vsize, _res0, vtype, vdata = struct.unpack_from(
                    "<HBBI", data, aoff + 12)
                aname = string_at(aname_idx)
                if aname is None:
                    raise FrameworkError("axml-attr-name-missing")
                if vtype == 0x03:           # TYPE_STRING
                    value = string_at(vdata)
                elif raw_idx != NO_INDEX:
                    value = string_at(raw_idx)
                elif vtype in (0x10, 0x11):  # int dec / hex
                    value = vdata - (1 << 32) if vdata >> 31 else vdata
                elif vtype == 0x12:          # boolean
                    value = bool(vdata)
                elif vtype == 0x04:          # float
                    value = struct.unpack("<f",
                                          struct.pack("<I", vdata))[0]
                elif vtype in (0x01, 0x02):  # reference / attribute
                    value = "@%08x" % vdata if vtype == 0x01 \
                        else "?%08x" % vdata
                else:
                    value = {"type": vtype, "data": vdata}
                attrs[aname] = value
            node = {"tag": string_at(name_idx), "attrs": attrs,
                    "children": [], "text": None}
            if node["tag"] is None:
                raise FrameworkError("axml-element-name-missing")
            if stack:
                stack[-1]["children"].append(node)
            elif root is None:
                root = node
            else:
                raise FrameworkError("axml-multiple-roots")
            stack.append(node)
        elif chunk_type == 0x0103:          # end element
            if strings is None or chunk_size < 24:
                raise FrameworkError("axml-element-truncated")
            _ns, name_idx = struct.unpack_from("<II", data, off + 16)
            if name_idx >= len(strings):
                raise FrameworkError("axml-string-index-range")
            if not stack or stack[-1]["tag"] != strings[name_idx]:
                raise FrameworkError("axml-end-tag-mismatch:"
                                     + strings[name_idx])
            stack.pop()
        elif chunk_type == 0x0104:          # text
            if strings is None or chunk_size < 28 or not stack:
                raise FrameworkError("axml-text-truncated")
            name_idx, = struct.unpack_from("<I", data, off + 16)
            if name_idx != NO_INDEX:
                if name_idx >= len(strings):
                    raise FrameworkError("axml-string-index-range")
                stack[-1]["text"] = strings[name_idx]
        else:
            unknown_chunks.append(chunk_type)
        off += chunk_size
    if strings is None:
        raise FrameworkError("axml-no-string-pool")
    if stack:
        raise FrameworkError("axml-unclosed-element:" + stack[-1]["tag"])
    if root is None:
        raise FrameworkError("axml-no-root")
    root["_namespaces"] = namespaces
    root["_resource_ids"] = resource_ids
    root["_unknown_chunks"] = unknown_chunks
    return root


def _expand_component_name(package, name):
    if not isinstance(name, str) or not name:
        raise FrameworkError("manifest-component-name-missing")
    if name.startswith("."):
        return package + name
    if "." not in name:
        return package + "." + name
    return name


def parse_apk_manifest(data):
    """AXML manifest 语义提取 (phase6): package/version/uses-sdk/
    uses-permission/uses-feature/application 与四类组件
    (name 展开、exported 缺省口径、launchMode、authorities、
    intent-filter action/category/priority、meta-data)。
    exported 缺省: 有 intent-filter 为 True 否则 False
    (Android 12 前口径登记, 显式值优先)。"""
    root = parse_axml(data)
    if root["tag"] != "manifest":
        raise FrameworkError("manifest-root-not-manifest:" + root["tag"])
    attrs = root["attrs"]
    package = attrs.get("package")
    if not isinstance(package, str) or "." not in package:
        raise FrameworkError("manifest-package-missing")
    info = {
        "package": package,
        "version_code": attrs.get("versionCode"),
        "version_name": attrs.get("versionName"),
        "min_sdk": None, "target_sdk": None, "max_sdk": None,
        "permissions": [], "features": [],
        "application": {"label": None, "debuggable": False,
                        "name": None, "allow_backup": True},
        "components": [], "meta_data": {},
    }
    app_node = None
    for child in root["children"]:
        tag, cattrs = child["tag"], child["attrs"]
        if tag == "uses-sdk":
            info["min_sdk"] = cattrs.get("minSdkVersion")
            info["target_sdk"] = cattrs.get("targetSdkVersion")
            info["max_sdk"] = cattrs.get("maxSdkVersion")
        elif tag in ("uses-permission", "uses-permission-sdk-23"):
            if isinstance(cattrs.get("name"), str):
                info["permissions"].append(cattrs["name"])
        elif tag == "uses-feature":
            info["features"].append({
                "name": cattrs.get("name"),
                "required": cattrs.get("required", True)})
        elif tag == "application":
            app_node = child
            info["application"] = {
                "label": cattrs.get("label"),
                "debuggable": bool(cattrs.get("debuggable", False)),
                "name": cattrs.get("name"),
                "allow_backup": bool(cattrs.get("allowBackup", True)),
            }
    if app_node is None:
        raise FrameworkError("manifest-no-application")
    kind_by_tag = {"activity": "activity",
                   "activity-alias": "activity",
                   "service": "service", "receiver": "receiver",
                   "provider": "provider"}
    for child in app_node["children"]:
        tag, cattrs = child["tag"], child["attrs"]
        if tag == "meta-data":
            if isinstance(cattrs.get("name"), str):
                info["meta_data"][cattrs["name"]] = \
                    cattrs.get("value", cattrs.get("resource"))
            continue
        if tag not in kind_by_tag:
            continue
        actions, categories, priority = [], [], 0
        has_filter = False
        meta = {}
        for sub in child["children"]:
            if sub["tag"] == "intent-filter":
                has_filter = True
                prio = sub["attrs"].get("priority", 0)
                if isinstance(prio, int):
                    priority = max(priority, prio)
                for item in sub["children"]:
                    name = item["attrs"].get("name")
                    if not isinstance(name, str):
                        continue
                    if item["tag"] == "action":
                        actions.append(name)
                    elif item["tag"] == "category":
                        categories.append(name)
            elif sub["tag"] == "meta-data":
                if isinstance(sub["attrs"].get("name"), str):
                    meta[sub["attrs"]["name"]] = sub["attrs"].get(
                        "value", sub["attrs"].get("resource"))
        comp = {
            "permission": cattrs.get("permission")
            if isinstance(cattrs.get("permission"), str) else None,
            "kind": kind_by_tag[tag],
            "name": _expand_component_name(package,
                                           cattrs.get("name")),
            "exported": bool(cattrs["exported"])
            if "exported" in cattrs else has_filter,
            "actions": actions, "categories": categories,
            "priority": priority, "meta_data": meta,
            "enabled": bool(cattrs.get("enabled", True)),
        }
        if tag == "activity-alias":
            comp["target"] = _expand_component_name(
                package, cattrs.get("targetActivity"))
        if comp["kind"] == "activity":
            mode_id = cattrs.get("launchMode", 0)
            if isinstance(mode_id, str):
                comp["launch_mode"] = mode_id
            elif mode_id in LAUNCH_MODE_BY_ID:
                comp["launch_mode"] = LAUNCH_MODE_BY_ID[mode_id]
            else:
                raise FrameworkError(
                    "manifest-bad-launch-mode:%s" % (mode_id,))
            # phase7: taskAffinity/allowTaskReparenting (activity
            # 显式优先, application 级 reparenting 缺省)
            aff = cattrs.get("taskAffinity")
            comp["task_affinity"] = aff if isinstance(aff, str) \
                and aff else package
            comp["allow_task_reparenting"] = bool(
                cattrs.get("allowTaskReparenting",
                           app_node["attrs"].get(
                               "allowTaskReparenting", False)))
            # phase8: configChanges 字符串/flags
            cc = cattrs.get("configChanges")
            if isinstance(cc, str):
                comp["config_changes"] = [
                    x.strip().replace("screenSize", "screen_size")
                     .replace("keyboardHidden", "keyboard_hidden")
                     .replace("fontScale", "font_scale")
                     .replace("uiMode", "ui_mode")
                     .replace("layoutDirection",
                              "layout_direction")
                    for x in cc.split("|") if x.strip()]
            elif isinstance(cc, int) and cc:
                comp["config_changes"] = [
                    name for bit, name in
                    CONFIG_CHANGE_BY_BIT.items() if cc & bit]
            else:
                comp["config_changes"] = []
        if comp["kind"] == "service":
            comp["foreground_service_type"] = cattrs.get(
                "foregroundServiceType")
        if comp["kind"] == "provider":
            auth = cattrs.get("authorities")
            comp["authorities"] = [a for a in auth.split(";") if a] \
                if isinstance(auth, str) else []
            comp["grant_uri_permissions"] = bool(
                cattrs.get("grantUriPermissions", False))
            comp["read_permission"] = cattrs.get("readPermission") \
                if isinstance(cattrs.get("readPermission"), str) \
                else comp["permission"]
            comp["write_permission"] = cattrs.get("writePermission") \
                if isinstance(cattrs.get("writePermission"), str) \
                else comp["permission"]
        info["components"].append(comp)
    return info


# ---------- phase14: resources.arsc + APK 签名密码学验证 ----------
# 签名算法 id (公开 APK signing scheme v2/v3 格式):
# 0x0101/0x0102 RSASSA-PSS SHA-256/512, 0x0103/0x0104
# RSASSA-PKCS1-v1_5 SHA-256/512, 0x0201/0x0202 ECDSA
# SHA-256/512, 0x0301 DSA SHA-256 (未建, 登记 unsupported)。
APK_SIG_ALGORITHMS = {
    0x0101: ("rsa-pss", "sha256"), 0x0102: ("rsa-pss", "sha512"),
    0x0103: ("rsa-pkcs1", "sha256"),
    0x0104: ("rsa-pkcs1", "sha512"),
    0x0201: ("ecdsa", "sha256"), 0x0202: ("ecdsa", "sha512"),
}
_DIGEST_INFO_PREFIX = {
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}
# EC 曲线参数 (公开 NIST 曲线常数): p, a, b, order, gx, gy
_EC_CURVES = {
    "1.2.840.10045.3.1.7": (      # P-256
        0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff,
        0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc,
        0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
        0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
        0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
        0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5),
    "1.3.132.0.34": (             # P-384
        0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff,
        0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc,
        0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef,
        0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973,
        0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7,
        0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f),
    "1.3.132.0.35": (             # P-521 (phase24)
        (1 << 521) - 1,
        (1 << 521) - 4,
        0x0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00,
        0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409,
        0x00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66,
        0x011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650),
}


def _der_parse(buf, pos=0):
    """单 DER TLV 解析: 回 (tag, content, raw, next_pos)。
    不定长/截断响亮拒 (证书与签名结构校验用, clean-room)。"""
    if pos + 2 > len(buf):
        raise FrameworkError("der-truncated")
    tag = buf[pos]
    first = buf[pos + 1]
    pos += 2
    if first & 0x80:
        count = first & 0x7f
        if count == 0 or count > 4 or pos + count > len(buf):
            raise FrameworkError("der-bad-length")
        length = int.from_bytes(buf[pos:pos + count], "big")
        pos += count
    else:
        length = first
    if pos + length > len(buf):
        raise FrameworkError("der-overrun")
    return tag, buf[pos:pos + length], buf[pos - (2 if first < 0x80
           else 2 + (first & 0x7f)):pos + length], pos + length


def _der_children(content):
    out, pos = [], 0
    while pos < len(content):
        tag, body, raw, pos = _der_parse(content, pos)
        out.append((tag, body, raw))
    return out


def _der_oid(content):
    if not content:
        raise FrameworkError("der-oid-empty")
    parts = [content[0] // 40, content[0] % 40]
    value = 0
    for byte in content[1:]:
        value = (value << 7) | (byte & 0x7f)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def _parse_spki(spki):
    """SubjectPublicKeyInfo 解析: RSA (n,e) / EC (curve, x, y)。
    其余算法响亮拒不冒充已验。"""
    tag, content, _raw, end = _der_parse(spki)
    if tag != 0x30 or end != len(spki):
        raise FrameworkError("spki-bad-structure")
    parts = _der_children(content)
    if len(parts) != 2 or parts[0][0] != 0x30 or parts[1][0] != 0x03:
        raise FrameworkError("spki-bad-structure")
    alg_parts = _der_children(parts[0][1])
    oid = _der_oid(alg_parts[0][1])
    bitstring = parts[1][1]
    if not bitstring or bitstring[0] != 0:
        raise FrameworkError("spki-bitstring-unused-bits")
    key_bytes = bitstring[1:]
    if oid == "1.2.840.113549.1.1.1":       # rsaEncryption
        ktag, kcontent, _r, kend = _der_parse(key_bytes)
        if ktag != 0x30 or kend != len(key_bytes):
            raise FrameworkError("spki-rsa-bad-structure")
        ints = _der_children(kcontent)
        if len(ints) != 2:
            raise FrameworkError("spki-rsa-bad-structure")
        return {"kind": "rsa",
                "n": int.from_bytes(ints[0][1], "big"),
                "e": int.from_bytes(ints[1][1], "big")}
    if oid == "1.2.840.10045.2.1":          # id-ecPublicKey
        if len(alg_parts) < 2 or alg_parts[1][0] != 0x06:
            raise FrameworkError("spki-ec-no-curve")
        curve_oid = _der_oid(alg_parts[1][1])
        if curve_oid not in _EC_CURVES:
            raise FrameworkError("spki-ec-curve-unsupported:"
                                 + curve_oid)
        if not key_bytes or key_bytes[0] != 0x04:
            raise FrameworkError("spki-ec-point-not-uncompressed")
        coord = (len(key_bytes) - 1) // 2
        if len(key_bytes) != 1 + 2 * coord:
            raise FrameworkError("spki-ec-point-bad-length")
        return {"kind": "ec", "curve": curve_oid,
                "x": int.from_bytes(key_bytes[1:1 + coord], "big"),
                "y": int.from_bytes(key_bytes[1 + coord:], "big")}
    if oid == "1.2.840.10040.4.1":         # id-dsa (phase24)
        # 参数 SEQUENCE(p, q, g); 公钥为 INTEGER y 的 DER
        if len(alg_parts) < 2 or alg_parts[1][0] != 0x30:
            raise FrameworkError("spki-dsa-no-params")
        params = _der_children(alg_parts[1][1])
        if len(params) != 3 or any(p[0] != 0x02 for p in params):
            raise FrameworkError("spki-dsa-bad-params")
        ktag, kcontent, _r, kend = _der_parse(key_bytes)
        if ktag != 0x02 or kend != len(key_bytes):
            raise FrameworkError("spki-dsa-bad-key")
        return {"kind": "dsa",
                "p": int.from_bytes(params[0][1], "big"),
                "q": int.from_bytes(params[1][1], "big"),
                "g": int.from_bytes(params[2][1], "big"),
                "y": int.from_bytes(kcontent, "big")}
    if oid in ("1.3.101.112", "1.3.101.113"):   # Ed25519/448 phase25
        kind = "ed25519" if oid.endswith(".112") else "ed448"
        if len(alg_parts) != 1:         # 参数必须缺席 (RFC 8410)
            raise FrameworkError("spki-%s-params-present" % kind)
        want = 32 if kind == "ed25519" else 57
        if len(key_bytes) != want:
            raise FrameworkError("spki-%s-bad-key-length" % kind)
        return {"kind": kind, "key": key_bytes}
    raise FrameworkError("spki-algorithm-unsupported:" + oid)


def _cert_spki(cert):
    """X.509 证书取 subjectPublicKeyInfo 原始 DER (与 signer
    public_key 对账绑证书; 证书链/自签验证未建登记边界)。"""
    tag, content, _raw, end = _der_parse(cert)
    if tag != 0x30 or end != len(cert):
        raise FrameworkError("cert-bad-structure")
    parts = _der_children(content)
    if len(parts) != 3 or parts[0][0] != 0x30:
        raise FrameworkError("cert-bad-structure")
    tbs = _der_children(parts[0][1])
    # tbs: [0] version 可选, serial, signature, issuer, validity,
    # subject, subjectPublicKeyInfo, ...
    idx = 1 if tbs and tbs[0][0] == 0xa0 else 0
    if len(tbs) < idx + 6:
        raise FrameworkError("cert-tbs-truncated")
    return tbs[idx + 5][2]


# phase15: X.509 证书链/有效期真验证 (公开 X.509/DER 口径)
_CERT_SIG_ALGORITHMS = {
    "1.2.840.113549.1.1.11": ("sha256WithRSAEncryption",
                               "rsa-pkcs1", "sha256"),
    "1.2.840.113549.1.1.12": ("sha384WithRSAEncryption",
                               "rsa-pkcs1", "sha384"),
    "1.2.840.113549.1.1.13": ("sha512WithRSAEncryption",
                               "rsa-pkcs1", "sha512"),
    "1.2.840.10045.4.3.2": ("ecdsa-with-SHA256", "ecdsa",
                             "sha256"),
    "1.2.840.10045.4.3.3": ("ecdsa-with-SHA384", "ecdsa",
                             "sha384"),
    "1.2.840.10045.4.3.4": ("ecdsa-with-SHA512", "ecdsa",
                             "sha512"),
    # phase24: DSA 签名算法 (公开 OID 口径)
    "1.2.840.10040.4.3": ("dsa-with-SHA1", "dsa", "sha1"),
    "2.16.840.1.101.3.4.3.1": ("dsa-with-SHA224", "dsa",
                                "sha224"),
    "2.16.840.1.101.3.4.3.2": ("dsa-with-SHA256", "dsa",
                                "sha256"),
    # phase25: EdDSA (公开 OID 口径, 无预摘要)
    "1.3.101.112": ("Ed25519", "ed25519", None),
    "1.3.101.113": ("Ed448", "ed448", None),
}
_DN_OID_NAMES = {
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L",
    "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU",
    "2.5.4.5": "serialNumber",
}


def _der_dn(raw):
    tag, content, _r, end = _der_parse(raw)
    if tag != 0x30 or end != len(raw):
        raise FrameworkError("cert-dn-bad-structure")
    parts = []
    for rdn_tag, rdn_body, _rr in _der_children(content):
        if rdn_tag != 0x31:
            raise FrameworkError("cert-dn-bad-rdn")
        for atv_tag, atv_body, _ar in _der_children(rdn_body):
            if atv_tag != 0x30:
                raise FrameworkError("cert-dn-bad-atv")
            atv = _der_children(atv_body)
            if len(atv) != 2 or atv[0][0] != 0x06:
                raise FrameworkError("cert-dn-bad-atv")
            oid = _der_oid(atv[0][1])
            vtag, vbody = atv[1][0], atv[1][1]
            if vtag == 0x1e:                # BMPString
                value = vbody.decode("utf-16-be", "replace")
            else:
                value = vbody.decode("utf-8", "replace")
            parts.append("%s=%s" % (_DN_OID_NAMES.get(oid, oid),
                                    value))
    return ",".join(parts)


def _der_time(tag, body):
    text = body.decode("ascii", "replace")
    try:
        if tag == 0x17:                     # UTCTime YYMMDDHHMMSSZ
            year = int(text[0:2])
            year += 2000 if year < 50 else 1900
            stamp = "%04d-%s-%sT%s:%s:%sZ" % (
                year, text[2:4], text[4:6], text[6:8],
                text[8:10], text[10:12])
        elif tag == 0x18:                   # GeneralizedTime
            stamp = "%s-%s-%sT%s:%s:%sZ" % (
                text[0:4], text[4:6], text[6:8], text[8:10],
                text[10:12], text[12:14])
        else:
            raise FrameworkError("cert-validity-bad-tag")
        moment = datetime.datetime.strptime(
            stamp, "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=datetime.timezone.utc)
    except (ValueError, IndexError):
        raise FrameworkError("cert-validity-bad-value")
    return stamp, moment


# phase30: ReasonFlags 位名 (RFC 5280 公开口径) 与
# GeneralNames 全名形登记 (URI/directoryName/其余计数)
_REASON_FLAG_NAMES = {
    0: "unused", 1: "keyCompromise", 2: "cACompromise",
    3: "affiliationChanged", 4: "superseded",
    5: "cessationOfOperation", 6: "certificateHold",
    9: "privilegeWithdrawn", 10: "aACompromise"}


def _parse_reason_flags(body, err):
    """ReasonFlags 隐式 BIT STRING 内容真解析 (phase30):
    unused 位须清零、尾零字节响亮拒 (DER named bit list),
    未知位登记 oid 形不冒充具名。"""
    if not body or body[0] > 7:
        raise FrameworkError(err)
    unused, data = body[0], body[1:]
    if not data or (unused and data[-1] & ((1 << unused) - 1)):
        raise FrameworkError(err)
    if len(data) > 1 and data[-1] == 0:
        raise FrameworkError(err)
    names = []
    for byte_idx, byte in enumerate(data):
        for bit in range(8):
            if byte & (1 << (7 - bit)):
                idx = byte_idx * 8 + bit
                names.append(_REASON_FLAG_NAMES.get(
                    idx, "reason-bit-%d" % idx))
    if not names:
        raise FrameworkError(err)
    return names


def _general_names(content):
    """GeneralNames 内容真扫 (phase30): URI [6] 与
    directoryName [4] EXPLICIT Name 真登记, 其余计数。"""
    uris, names, other = [], [], 0
    for tag, body, _raw in _der_children(content):
        if tag == 0x86:
            try:
                uris.append(body.decode("ascii"))
            except UnicodeDecodeError:
                raise FrameworkError("cert-general-name-bad-uri")
        elif tag == 0xa4:
            inner = _der_children(body)
            if len(inner) != 1 or inner[0][0] != 0x30:
                raise FrameworkError(
                    "cert-general-name-bad-directory")
            names.append(_der_dn(inner[0][2]))
        else:
            other += 1
    return uris, names, other


def _general_name_uris(content):
    """GeneralNames 内容真扫 (phase29): URI [6] 收集,
    其余名形计数登记不冒充 URI。"""
    uris, other = [], 0
    for tag, body, _raw in _der_children(content):
        if tag == 0x86:
            try:
                uris.append(body.decode("ascii"))
            except UnicodeDecodeError:
                raise FrameworkError("cert-general-name-bad-uri")
        else:
            other += 1
    return uris, other


def _parse_distribution_points(value, err):
    """CRLDistributionPoints/freshestCRL 真解析 (phase29,
    公开 RFC 5280 口径): 逐 DistributionPoint 登记
    fullName URI、reasons/cRLIssuer 在场; 坏形响亮拒。"""
    tag, content, _raw, end = _der_parse(value)
    if tag != 0x30 or end != len(value):
        raise FrameworkError(err)
    points = []
    for dp_tag, dp_body, _dr in _der_children(content):
        if dp_tag != 0x30:
            raise FrameworkError(err)
        point = {"uris": [], "other_names": 0,
                 "relative_name_present": False,
                 "reasons_present": False,
                 "reasons": [],          # phase30
                 "crl_issuer_present": False,
                 "crl_issuer_names": [],  # phase30
                 "crl_issuer_uris": []}
        for f_tag, f_body, _fr in _der_children(dp_body):
            if f_tag == 0xa0:      # [0] distributionPoint
                names = _der_children(f_body)
                if len(names) != 1:
                    raise FrameworkError(err)
                if names[0][0] == 0xa0:       # fullName
                    uris, other = _general_name_uris(names[0][1])
                    point["uris"] = uris
                    point["other_names"] = other
                elif names[0][0] == 0xa1:     # relative name
                    point["relative_name_present"] = True
                else:
                    raise FrameworkError(err)
            elif f_tag == 0x81:    # [1] reasons (implicit)
                point["reasons_present"] = True
                point["reasons"] = _parse_reason_flags(
                    f_body, err)          # phase30 真解析
            elif f_tag == 0xa2:    # [2] cRLIssuer
                point["crl_issuer_present"] = True
                uris, names, _other = _general_names(f_body)
                point["crl_issuer_uris"] = uris
                point["crl_issuer_names"] = names
            else:
                raise FrameworkError(err)
        points.append(point)
    return points


def _parse_aia(value):
    """authorityInfoAccess 真解析 (phase29): 逐
    AccessDescription 登记 method OID 与 URI (非 URI
    名形 uri=None 如实登记)。坏形响亮拒。"""
    tag, content, _raw, end = _der_parse(value)
    if tag != 0x30 or end != len(value):
        raise FrameworkError("cert-aia-bad-structure")
    access = []
    for a_tag, a_body, _ar in _der_children(content):
        if a_tag != 0x30:
            raise FrameworkError("cert-aia-bad-structure")
        fields = _der_children(a_body)
        if len(fields) != 2 or fields[0][0] != 0x06:
            raise FrameworkError("cert-aia-bad-structure")
        uri = None
        if fields[1][0] == 0x86:
            try:
                uri = fields[1][1].decode("ascii")
            except UnicodeDecodeError:
                raise FrameworkError("cert-aia-bad-uri")
        access.append({"method": _der_oid(fields[0][1]),
                       "uri": uri,
                       "name_tag": fields[1][0]})
    return access


def parse_certificate(cert):
    """X.509 证书真解析 (phase15): subject/issuer DN、序列号、
    有效期 (UTCTime/GeneralizedTime)、签名算法、SPKI、自签
    判定 (issuer==subject 且自签签名真验)。坏形响亮拒。"""
    tag, content, _raw, end = _der_parse(cert)
    if tag != 0x30 or end != len(cert):
        raise FrameworkError("cert-bad-structure")
    parts = _der_children(content)
    if len(parts) != 3 or parts[0][0] != 0x30 \
            or parts[1][0] != 0x30 or parts[2][0] != 0x03:
        raise FrameworkError("cert-bad-structure")
    tbs = _der_children(parts[0][1])
    idx = 1 if tbs and tbs[0][0] == 0xa0 else 0
    if len(tbs) < idx + 6:
        raise FrameworkError("cert-tbs-truncated")
    serial = tbs[idx][1].hex()
    issuer = _der_dn(tbs[idx + 2][2])
    validity = _der_children(tbs[idx + 3][1])
    if len(validity) != 2:
        raise FrameworkError("cert-validity-truncated")
    not_before, nb_moment = _der_time(validity[0][0],
                                      validity[0][1])
    not_after, na_moment = _der_time(validity[1][0],
                                     validity[1][1])
    subject = _der_dn(tbs[idx + 4][2])
    alg_parts = _der_children(parts[1][1])
    if not alg_parts or alg_parts[0][0] != 0x06:
        raise FrameworkError("cert-signature-algorithm-bad")
    alg_oid = _der_oid(alg_parts[0][1])
    alg_name = _CERT_SIG_ALGORITHMS.get(
        alg_oid, ("oid:" + alg_oid, None, None))[0]
    sig_bits = parts[2][1]
    if not sig_bits or sig_bits[0] != 0:
        raise FrameworkError("cert-signature-bitstring-bad")
    now = datetime.datetime.now(datetime.timezone.utc)
    info = {
        "subject": subject, "issuer": issuer, "serial": serial,
        "not_before": not_before, "not_after": not_after,
        "valid_now": nb_moment <= now <= na_moment,
        "signature_algorithm": alg_name,
        "signature_algorithm_oid": alg_oid,
        "spki": tbs[idx + 5][2],
        "subject_raw": tbs[idx + 4][2],   # phase27 OCSP 对账
        "tbs": parts[0][2], "signature": sig_bits[1:],
        "sha256": hashlib.sha256(cert).hexdigest(),
    }
    # phase24: SPKI 钥种登记 (rsa/ec/dsa; 不支持的算法
    # key_kind=None 如实登记不冒充已懂)
    try:
        _key = _parse_spki(info["spki"])
        info["key_kind"] = _key["kind"]
        info["key_curve"] = _key.get("curve")
    except FrameworkError:
        info["key_kind"] = None
        info["key_curve"] = None
    # phase28: 证书扩展面 (EKU / OCSP NoCheck / basicConstraints)
    info["extensions"] = []
    info["extended_key_usage"] = []
    info["ocsp_no_check"] = False
    info["basic_constraints_ca"] = None
    # phase29: CRL 分发点 / freshestCRL / AIA 登记面
    info["crl_distribution_points"] = []
    info["freshest_crl"] = []
    info["authority_information_access"] = []
    for ext_tag, ext_body, _er in tbs[idx + 6:]:
        if ext_tag != 0xa3:                # [3] EXPLICIT extensions
            continue
        wrap = _der_children(ext_body)
        if len(wrap) != 1 or wrap[0][0] != 0x30:
            raise FrameworkError("cert-extensions-bad-structure")
        for e_tag, e_body, _xr in _der_children(wrap[0][1]):
            if e_tag != 0x30:
                raise FrameworkError(
                    "cert-extensions-bad-structure")
            ext = _der_children(e_body)
            if len(ext) < 2 or ext[0][0] != 0x06 \
                    or ext[-1][0] != 0x04:
                raise FrameworkError(
                    "cert-extensions-bad-structure")
            oid = _der_oid(ext[0][1])
            info["extensions"].append(oid)
            value = ext[-1][1]
            if oid == "2.5.29.37":         # extendedKeyUsage
                vtag, vcontent, _vr, vend = _der_parse(value)
                if vtag != 0x30 or vend != len(value):
                    raise FrameworkError("cert-eku-bad-structure")
                for u_tag, u_body, _ur in _der_children(vcontent):
                    if u_tag != 0x06:
                        raise FrameworkError(
                            "cert-eku-bad-structure")
                    info["extended_key_usage"].append(
                        _der_oid(u_body))
            elif oid == "1.3.6.1.5.5.7.48.1.5":   # OCSP NoCheck
                info["ocsp_no_check"] = True
            elif oid == "2.5.29.19":       # basicConstraints
                vtag, vcontent, _vr, vend = _der_parse(value)
                if vtag != 0x30 or vend != len(value):
                    raise FrameworkError(
                        "cert-basic-constraints-bad-structure")
                fields = _der_children(vcontent)
                info["basic_constraints_ca"] = bool(
                    fields and fields[0][0] == 0x01
                    and fields[0][1] not in (b"", b"\x00"))
            elif oid == "2.5.29.31":       # phase29 CDP
                info["crl_distribution_points"] = \
                    _parse_distribution_points(
                        value, "cert-cdp-bad-structure")
            elif oid == "2.5.29.46":       # phase29 freshest
                info["freshest_crl"] = \
                    _parse_distribution_points(
                        value, "cert-freshest-crl-bad-structure")
            elif oid == "1.3.6.1.5.5.7.1.1":   # phase29 AIA
                info["authority_information_access"] = \
                    _parse_aia(value)
    info["self_signed"] = bool(
        issuer == subject
        and _verify_cert_signature(info, info["spki"]))
    return info


def revocation_fetch_plan(cert):
    """吊销抓取计划 (phase29): 由 CDP/freshestCRL/AIA
    派生有序去重 URL 表 (base_crl/delta_crl/ocsp/
    ca_issuers), 只登记计划不发网络请求、不冒充已抓取。"""
    info = parse_certificate(cert)
    plan, seen = [], set()
    def add(kind, uri):
        if uri and (kind, uri) not in seen:
            seen.add((kind, uri))
            plan.append({"kind": kind, "uri": uri})
    for point in info["crl_distribution_points"]:
        for uri in point["uris"]:
            add("base_crl", uri)
    for point in info["freshest_crl"]:
        for uri in point["uris"]:
            add("delta_crl", uri)
    for access in info["authority_information_access"]:
        if access["method"] == "1.3.6.1.5.5.7.48.1":
            add("ocsp", access["uri"])
        elif access["method"] == "1.3.6.1.5.5.7.48.2":
            add("ca_issuers", access["uri"])
    return plan


def _verify_cert_signature(info, issuer_spki):
    entry = _CERT_SIG_ALGORITHMS.get(
        info["signature_algorithm_oid"])
    if entry is None:
        return False
    _name, kind, hash_name = entry
    try:
        key = _parse_spki(issuer_spki)
    except FrameworkError:
        return False
    if kind == "rsa-pkcs1":
        return key["kind"] == "rsa" and _verify_rsa(
            key, kind, hash_name, info["tbs"], info["signature"])
    if kind == "dsa":                       # phase24
        return key["kind"] == "dsa" and _verify_dsa(
            key, hash_name, info["tbs"], info["signature"])
    if kind in ("ed25519", "ed448"):        # phase25
        return key["kind"] == kind and _verify_eddsa(
            key, info["tbs"], info["signature"])
    return key["kind"] == "ec" and _verify_ecdsa(
        key, hash_name, info["tbs"], info["signature"])


def _serial_norm(serial_hex):
    """序列号规范形 (phase26): 去前导零字节, 大写 hex,
    偶数位; 证书与 CRL 条目同源对账。"""
    value = int(serial_hex or "0", 16)
    text = "%X" % value
    return text if len(text) % 2 == 0 else "0" + text


def parse_crl(crl, issuer_cert=None):
    """CRL 真解析 (phase26, 公开 X.509 CRL 口径): issuer、
    this/next update、吊销条目 (serial/日期/reasonCode)、
    签名算法; 给 issuer 证书则签名真验 (signature_valid
    True/False), 不给登记 None 不冒充已验。坏形响亮拒;
    tbs 内外签名算法不一致响亮拒。"""
    tag, content, _raw, end = _der_parse(crl)
    if tag != 0x30 or end != len(crl):
        raise FrameworkError("crl-bad-structure")
    parts = _der_children(content)
    if len(parts) != 3 or parts[0][0] != 0x30 \
            or parts[1][0] != 0x30 or parts[2][0] != 0x03:
        raise FrameworkError("crl-bad-structure")
    tbs = _der_children(parts[0][1])
    idx = 1 if tbs and tbs[0][0] == 0x02 else 0   # version 可选
    # tbs: [version], signature, issuer, thisUpdate,
    # [nextUpdate], [revokedCertificates], [0] extensions
    if len(tbs) < idx + 3 or tbs[idx][0] != 0x30:
        raise FrameworkError("crl-tbs-truncated")
    alg_parts = _der_children(tbs[idx][1])
    outer_parts = _der_children(parts[1][1])
    if not alg_parts or alg_parts[0][0] != 0x06 \
            or not outer_parts or outer_parts[0][0] != 0x06:
        raise FrameworkError("crl-signature-algorithm-bad")
    alg_oid = _der_oid(alg_parts[0][1])
    if alg_oid != _der_oid(outer_parts[0][1]):
        raise FrameworkError("crl-signature-algorithm-mismatch")
    issuer = _der_dn(tbs[idx + 1][2])
    this_update, this_moment = _der_time(
        tbs[idx + 2][0], tbs[idx + 2][1])
    pos = idx + 3
    next_update, next_moment = None, None
    if pos < len(tbs) and tbs[pos][0] in (0x17, 0x18):
        next_update, next_moment = _der_time(
            tbs[pos][0], tbs[pos][1])
        pos += 1
    revoked = []
    if pos < len(tbs) and tbs[pos][0] == 0x30:
        for entry_tag, entry_body, _er in _der_children(
                tbs[pos][1]):
            if entry_tag != 0x30:
                raise FrameworkError("crl-revoked-bad-entry")
            fields = _der_children(entry_body)
            if len(fields) < 2 or fields[0][0] != 0x02:
                raise FrameworkError("crl-revoked-bad-entry")
            rev_date, _rm = _der_time(fields[1][0], fields[1][1])
            reason = None
            cert_issuer_names, cert_issuer_uris = [], []
            invalidity_date = None
            if len(fields) > 2 and fields[2][0] == 0x30:
                for ext_tag, ext_body, _xr in _der_children(
                        fields[2][1]):
                    if ext_tag != 0x30:
                        raise FrameworkError(
                            "crl-entry-extension-bad")
                    ext = _der_children(ext_body)
                    if len(ext) < 2 or ext[0][0] != 0x06 \
                            or ext[-1][0] != 0x04:
                        raise FrameworkError(
                            "crl-entry-extension-bad")
                    ext_oid = _der_oid(ext[0][1])
                    value = ext[-1][1]
                    if ext_oid == "2.5.29.21":   # reasonCode
                        vtag, vbody, _vr, vend = _der_parse(value)
                        if vtag != 0x0a or vend != len(value) \
                                or len(vbody) != 1:
                            raise FrameworkError(
                                "crl-entry-reason-bad")
                        reason = vbody[0]
                    elif ext_oid == "2.5.29.29":
                        # phase30 certificateIssuer: GeneralNames
                        vtag, vcontent, _vr, vend = \
                            _der_parse(value)
                        if vtag != 0x30 or vend != len(value):
                            raise FrameworkError(
                                "crl-entry-cert-issuer-bad")
                        cert_issuer_uris, cert_issuer_names, \
                            _other = _general_names(vcontent)
                        if not cert_issuer_names \
                                and not cert_issuer_uris:
                            raise FrameworkError(
                                "crl-entry-cert-issuer-bad")
                    elif ext_oid == "2.5.29.24":  # invalidityDate
                        vtag, vbody, _vr, vend = _der_parse(value)
                        if vtag != 0x18 or vend != len(value):
                            raise FrameworkError(
                                "crl-entry-invalidity-bad")
                        invalidity_date, _im = _der_time(
                            vtag, vbody)
            revoked.append({
                "serial": _serial_norm(fields[0][1].hex()),
                "revocation_date": rev_date, "reason": reason,
                # phase30: 条目归属 issuer / 失效日登记
                "certificate_issuer_names": cert_issuer_names,
                "certificate_issuer_uris": cert_issuer_uris,
                "invalidity_date": invalidity_date})
        pos += 1
    # phase29: CRL 扩展面 (cRLNumber / deltaCRLIndicator /
    # issuingDistributionPoint / authorityKeyIdentifier)
    crl_extensions, crl_number = [], None
    delta_indicator, idp_uris, aki = None, [], None
    # phase30: IDP 全字段 (indirect/reasons/scope)
    idp = {"uris": [], "only_contains_user_certs": False,
           "only_contains_ca_certs": False,
           "only_some_reasons": None, "indirect_crl": False,
           "only_contains_attribute_certs": False}
    if pos < len(tbs) and tbs[pos][0] == 0xa0:
        wrap = _der_children(tbs[pos][1])
        if len(wrap) != 1 or wrap[0][0] != 0x30:
            raise FrameworkError("crl-extensions-bad-structure")
        for e_tag, e_body, _xr in _der_children(wrap[0][1]):
            if e_tag != 0x30:
                raise FrameworkError(
                    "crl-extensions-bad-structure")
            ext = _der_children(e_body)
            if len(ext) < 2 or ext[0][0] != 0x06 \
                    or ext[-1][0] != 0x04:
                raise FrameworkError(
                    "crl-extensions-bad-structure")
            oid = _der_oid(ext[0][1])
            crl_extensions.append(oid)
            value = ext[-1][1]
            if oid in ("2.5.29.20", "2.5.29.27"):
                vtag, vbody, _vr, vend = _der_parse(value)
                if vtag != 0x02 or vend != len(value) or not vbody:
                    raise FrameworkError(
                        "crl-number-bad-structure")
                number = int.from_bytes(vbody, "big",
                                        signed=False)
                if oid == "2.5.29.20":
                    crl_number = number
                else:
                    delta_indicator = number
            elif oid == "2.5.29.28":   # issuingDistributionPoint
                vtag, vcontent, _vr, vend = _der_parse(value)
                if vtag != 0x30 or vend != len(value):
                    raise FrameworkError("crl-idp-bad-structure")
                for f_tag, f_body, _fr in _der_children(vcontent):
                    if f_tag == 0xa0:   # [0] distributionPoint
                        names = _der_children(f_body)
                        if len(names) != 1:
                            raise FrameworkError(
                                "crl-idp-bad-structure")
                        if names[0][0] == 0xa0:
                            idp_uris, _names, _other = \
                                _general_names(names[0][1])
                            idp["uris"] = idp_uris
                        elif names[0][0] != 0xa1:
                            raise FrameworkError(
                                "crl-idp-bad-structure")
                    elif f_tag in (0x81, 0x82, 0x84, 0x85):
                        # phase30 隐式 BOOLEAN: DER 须单字节
                        # 0x00/0xff, 其余响亮拒
                        if f_body not in (b"\x00", b"\xff"):
                            raise FrameworkError(
                                "crl-idp-bad-boolean")
                        flag = f_body == b"\xff"
                        key = {0x81: "only_contains_user_certs",
                               0x82: "only_contains_ca_certs",
                               0x84: "indirect_crl",
                               0x85: "only_contains_attribute_certs"
                               }[f_tag]
                        idp[key] = flag
                    elif f_tag == 0x83:  # [3] onlySomeReasons
                        idp["only_some_reasons"] = \
                            _parse_reason_flags(
                                f_body, "crl-idp-bad-reasons")
                    else:
                        raise FrameworkError(
                            "crl-idp-bad-structure")
            elif oid == "2.5.29.35":   # authorityKeyIdentifier
                vtag, vcontent, _vr, vend = _der_parse(value)
                if vtag != 0x30 or vend != len(value):
                    raise FrameworkError("crl-aki-bad-structure")
                for f_tag, f_body, _fr in _der_children(vcontent):
                    if f_tag == 0x80:
                        aki = f_body.hex()
        pos += 1
    sig_bits = parts[2][1]
    if not sig_bits or sig_bits[0] != 0:
        raise FrameworkError("crl-signature-bitstring-bad")
    now = datetime.datetime.now(datetime.timezone.utc)
    info = {
        "issuer": issuer, "this_update": this_update,
        "next_update": next_update,
        "valid_now": this_moment <= now and (
            next_moment is None or now <= next_moment),
        "not_yet_valid": now < this_moment,
        "expired": next_moment is not None and now > next_moment,
        "signature_algorithm": _CERT_SIG_ALGORITHMS.get(
            alg_oid, ("oid:" + alg_oid, None, None))[0],
        "signature_algorithm_oid": alg_oid,
        "revoked": revoked, "revoked_count": len(revoked),
        # phase29: CRL 扩展登记 (缺席 None/空不冒充)
        "extensions": crl_extensions,
        "crl_number": crl_number,
        "delta_crl_indicator": delta_indicator,
        "is_delta": delta_indicator is not None,
        "issuing_distribution_point_uris": idp_uris,
        "issuing_distribution_point": idp,   # phase30
        "authority_key_identifier": aki,
        "tbs": parts[0][2], "signature": sig_bits[1:],
        "sha256": hashlib.sha256(crl).hexdigest(),
        "signature_valid": None,
    }
    if issuer_cert is not None:
        info["signature_valid"] = bool(_verify_cert_signature(
            info, _cert_spki(issuer_cert)))
    return info


# phase27: OCSP 响应真解析/验签 (公开 RFC 6960 口径 clean-room)
_OCSP_STATUS = {0: "successful", 1: "malformedRequest",
                2: "internalError", 3: "tryLater",
                5: "sigRequired", 6: "unauthorized"}
_OCSP_HASH_OIDS = {"1.3.14.3.2.26": "sha1",
                   "1.2.840.113549.2.5": "md5",
                   "2.16.840.1.101.3.4.2.4": "sha224",
                   "2.16.840.1.101.3.4.2.1": "sha256",
                   "2.16.840.1.101.3.4.2.2": "sha384",
                   "2.16.840.1.101.3.4.2.3": "sha512"}


def _der_len_bytes(length):
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _ocsp_issuer_hash_match(single, subject_raw, spki):
    """certID issuerNameHash/issuerKeyHash 对账 (phase27):
    name 哈希 over issuer DN 原始 DER, key 哈希 over SPKI
    公钥 BIT STRING 内容 (去 unused-bits 字节)。"""
    hash_name = single.get("hash_algorithm")
    if hash_name not in ("sha1", "md5", "sha224", "sha256",
                         "sha384", "sha512"):
        return False
    try:
        parts = _der_children(_der_parse(spki)[1])
        key_bytes = parts[1][1][1:]
    except (FrameworkError, IndexError):
        return False
    return (hashlib.new(hash_name, subject_raw).digest()
            == single["issuer_name_hash"]
            and hashlib.new(hash_name, key_bytes).digest()
            == single["issuer_key_hash"])


def parse_ocsp_response(resp, issuer_cert=None):
    """OCSP 响应真解析 (phase27, RFC 6960): responseStatus、
    BasicOCSPResponse (responder/producedAt/single 三态
    good/revoked/unknown、吊销时间/reason、this/next update
    有效窗、certID 哈希登记); 给 issuer 证书则签名真验 +
    issuer 哈希对账, 不给登记 None 不冒充已验。坏形、
    非 basic 类型、证书冒充均响亮拒。"""
    tag, content, _raw, end = _der_parse(resp)
    if tag != 0x30 or end != len(resp):
        raise FrameworkError("ocsp-bad-structure")
    parts = _der_children(content)
    if not parts or parts[0][0] != 0x0a or len(parts[0][1]) != 1:
        raise FrameworkError("ocsp-bad-status")
    status_value = parts[0][1][0]
    if status_value not in _OCSP_STATUS:
        raise FrameworkError("ocsp-bad-status")
    info = {"response_status": _OCSP_STATUS[status_value],
            "response_type": None, "responder_name": None,
            "responder_key_hash": None, "produced_at": None,
            "responses": [], "response_extensions": [],
            "signature_algorithm": None,
            "signature_algorithm_oid": None,
            "tbs": None, "signature": None,
            "nonce": None, "embedded_certs": [],   # phase28
            "responder_authorized": None,
            "sha256": hashlib.sha256(resp).hexdigest(),
            "signature_valid": None}
    if status_value != 0:
        if len(parts) != 1:
            raise FrameworkError("ocsp-bad-structure")
        return info
    if len(parts) != 2 or parts[1][0] != 0xa0:
        raise FrameworkError("ocsp-bad-structure")
    rb = _der_children(parts[1][1])
    if len(rb) != 1 or rb[0][0] != 0x30:
        raise FrameworkError("ocsp-bad-structure")
    rb_parts = _der_children(rb[0][1])
    if len(rb_parts) != 2 or rb_parts[0][0] != 0x06 \
            or rb_parts[1][0] != 0x04:
        raise FrameworkError("ocsp-bad-structure")
    if _der_oid(rb_parts[0][1]) != "1.3.6.1.5.5.7.48.1.1":
        raise FrameworkError("ocsp-unsupported-response-type")
    info["response_type"] = "basic"
    basic = rb_parts[1][1]
    btag, bcontent, _br, bend = _der_parse(basic)
    if btag != 0x30 or bend != len(basic):
        raise FrameworkError("ocsp-basic-bad-structure")
    bparts = _der_children(bcontent)
    if len(bparts) < 3 or bparts[0][0] != 0x30 \
            or bparts[1][0] != 0x30 or bparts[2][0] != 0x03:
        raise FrameworkError("ocsp-basic-bad-structure")
    alg_parts = _der_children(bparts[1][1])
    if not alg_parts or alg_parts[0][0] != 0x06:
        raise FrameworkError("ocsp-signature-algorithm-bad")
    alg_oid = _der_oid(alg_parts[0][1])
    sig_bits = bparts[2][1]
    if not sig_bits or sig_bits[0] != 0:
        raise FrameworkError("ocsp-signature-bitstring-bad")
    info["signature_algorithm"] = _CERT_SIG_ALGORITHMS.get(
        alg_oid, ("oid:" + alg_oid, None, None))[0]
    info["signature_algorithm_oid"] = alg_oid
    info["tbs"] = bparts[0][2]
    info["signature"] = sig_bits[1:]
    tbs = _der_children(bparts[0][1])
    idx = 1 if tbs and tbs[0][0] == 0xa0 else 0   # version 可选
    if len(tbs) < idx + 3:
        raise FrameworkError("ocsp-tbs-truncated")
    rid_tag, rid_body = tbs[idx][0], tbs[idx][1]
    if rid_tag == 0xa1:                    # byName [1] Name
        # explicit 形内含 SEQUENCE (openssl 实证), implicit 形
        # 为 RDN 内容, 两形同判
        if rid_body[:1] == b"\x30":
            info["responder_name"] = _der_dn(rid_body)
        else:
            info["responder_name"] = _der_dn(
                b"\x30" + _der_len_bytes(len(rid_body)) + rid_body)
    elif rid_tag == 0x82:                  # byKey
        info["responder_key_hash"] = rid_body.hex()
    else:
        raise FrameworkError("ocsp-bad-responder-id")
    info["produced_at"] = _der_time(
        tbs[idx + 1][0], tbs[idx + 1][1])[0]
    if tbs[idx + 2][0] != 0x30:
        raise FrameworkError("ocsp-responses-bad-structure")
    now = datetime.datetime.now(datetime.timezone.utc)
    for s_tag, s_body, _sr in _der_children(tbs[idx + 2][1]):
        if s_tag != 0x30:
            raise FrameworkError("ocsp-single-bad-structure")
        fields = _der_children(s_body)
        if len(fields) < 3 or fields[0][0] != 0x30:
            raise FrameworkError("ocsp-single-bad-structure")
        cert_id = _der_children(fields[0][1])
        if len(cert_id) != 4 or cert_id[0][0] != 0x30 \
                or cert_id[1][0] != 0x04 or cert_id[2][0] != 0x04 \
                or cert_id[3][0] != 0x02:
            raise FrameworkError("ocsp-certid-bad-structure")
        hash_alg = _der_children(cert_id[0][1])
        if not hash_alg or hash_alg[0][0] != 0x06:
            raise FrameworkError("ocsp-certid-bad-structure")
        hash_oid = _der_oid(hash_alg[0][1])
        single = {
            "serial": _serial_norm(cert_id[3][1].hex()),
            "hash_algorithm": _OCSP_HASH_OIDS.get(hash_oid),
            "hash_algorithm_oid": hash_oid,
            "issuer_name_hash": cert_id[1][1],
            "issuer_key_hash": cert_id[2][1],
            "issuer_hash_match": None,
            "status": None, "revocation_time": None,
            "reason": None}
        st_tag, st_body = fields[1][0], fields[1][1]
        if st_tag == 0x80:                 # good [0] implicit NULL
            if st_body:
                raise FrameworkError("ocsp-single-bad-status")
            single["status"] = "good"
        elif st_tag == 0xa1:               # revoked [1]
            single["status"] = "revoked"
            rev = _der_children(st_body)
            if not rev:
                raise FrameworkError("ocsp-single-bad-status")
            single["revocation_time"] = _der_time(
                rev[0][0], rev[0][1])[0]
            if len(rev) > 1 and rev[1][0] == 0xa0:
                reason = _der_children(rev[1][1])
                if reason and reason[0][0] == 0x0a \
                        and len(reason[0][1]) == 1:
                    single["reason"] = reason[0][1][0]
        elif st_tag in (0x82, 0xa2):       # unknown [2]
            # implicit NULL 形 0x82 (openssl 实证) / constructed 形
            single["status"] = "unknown"
        else:
            raise FrameworkError("ocsp-single-bad-status")
        this_update, this_moment = _der_time(
            fields[2][0], fields[2][1])
        single["this_update"] = this_update
        single["next_update"] = None
        next_moment = None
        if len(fields) > 3 and fields[3][0] == 0xa0:
            inner = _der_children(fields[3][1])
            if len(inner) != 1:
                raise FrameworkError("ocsp-single-bad-structure")
            single["next_update"], next_moment = _der_time(
                inner[0][0], inner[0][1])
        single["valid_now"] = this_moment <= now and (
            next_moment is None or now <= next_moment)
        single["not_yet_valid"] = now < this_moment
        single["expired"] = (next_moment is not None
                             and now > next_moment)
        info["responses"].append(single)
    if len(tbs) > idx + 3 and tbs[idx + 3][0] == 0xa1:
        ext_wrap = _der_children(tbs[idx + 3][1])
        # [1] EXPLICIT Extensions 内含 SEQUENCE (openssl 实证)
        ext_list = (_der_children(ext_wrap[0][1])
                    if len(ext_wrap) == 1 and ext_wrap[0][0] == 0x30
                    else ext_wrap)
        for e_tag, e_body, _er in ext_list:
            if e_tag == 0x30:
                ext = _der_children(e_body)
                if ext and ext[0][0] == 0x06:
                    oid = _der_oid(ext[0][1])
                    info["response_extensions"].append(oid)
                    if oid == "1.3.6.1.5.5.7.48.1.2" \
                            and ext[-1][0] == 0x04:
                        # phase28 nonce: extnValue 内含 OCTET
                        # STRING (openssl 实证), 裸形同判
                        value = ext[-1][1]
                        if value[:1] == b"\x04":
                            ntag, nbody, _nr, nend = \
                                _der_parse(value)
                            if ntag != 0x04 or nend != len(value):
                                raise FrameworkError(
                                    "ocsp-nonce-bad-structure")
                            info["nonce"] = nbody
                        else:
                            info["nonce"] = value
    if len(bparts) > 3 and bparts[3][0] == 0xa0:
        # phase28: certs [0] EXPLICIT SEQUENCE OF Certificate
        wrap = _der_children(bparts[3][1])
        cert_list = (_der_children(wrap[0][1])
                     if len(wrap) == 1 and wrap[0][0] == 0x30
                     else wrap)
        for c_tag, _c_body, c_raw in cert_list:
            if c_tag != 0x30:
                raise FrameworkError("ocsp-embedded-cert-bad")
            info["embedded_certs"].append(c_raw)
    if issuer_cert is not None:
        issuer_info = parse_certificate(issuer_cert)
        info["signature_valid"] = bool(_verify_cert_signature(
            info, issuer_info["spki"]))
        for single in info["responses"]:
            single["issuer_hash_match"] = _ocsp_issuer_hash_match(
                single, issuer_info["subject_raw"],
                issuer_info["spki"])
        # phase28: 委托 responder 授权判定 (内嵌证书面)
        authorized, _unauth = _ocsp_responder_authorized(
            info, issuer_info, [])
        info["responder_authorized"] = authorized
    return info


def _ocsp_responder_authorized(info, issuer_info, extra_certs):
    """委托 responder 判定 (phase28, RFC 6960): 响应签名非
    issuer 直签时, responder 证书须身份相符 (byName 主题 /
    byKey 公钥 SHA1)、由 issuer 签发、EKU 含 OCSP Signing
    (1.3.6.1.5.5.7.3.9)、在有效期内, 且响应签名由其
    SPKI 真验。回 (authorized, identity_matched_but_unauthorized)。"""
    unauthorized = False
    for cand_der in list(info.get("embedded_certs") or []) \
            + list(extra_certs or []):
        try:
            cand = parse_certificate(cand_der)
        except FrameworkError:
            continue
        identity = False
        if info.get("responder_name") is not None:
            identity = cand["subject"] == info["responder_name"]
        elif info.get("responder_key_hash"):
            try:
                parts = _der_children(_der_parse(cand["spki"])[1])
                key_bytes = parts[1][1][1:]
                identity = hashlib.sha1(key_bytes).hexdigest() \
                    == info["responder_key_hash"]
            except (FrameworkError, IndexError):
                identity = False
        if not identity:
            continue
        if cand["subject"] == issuer_info["subject"] \
                and cand["spki"] == issuer_info["spki"]:
            continue    # issuer 本人内嵌证书非委托面, 直签口径
        if cand["issuer"] == issuer_info["subject"] \
                and _verify_cert_signature(cand,
                                           issuer_info["spki"]) \
                and "1.3.6.1.5.5.7.3.9" \
                in cand["extended_key_usage"] \
                and cand["valid_now"] \
                and _verify_cert_signature(info, cand["spki"]):
            return True, False
        unauthorized = True
    return False, unauthorized


_OCSP_HASH_BY_NAME = {v: k for k, v in _OCSP_HASH_OIDS.items()}


def _der_tlv(tag, content):
    return bytes([tag]) + _der_len_bytes(len(content)) + content


def _der_oid_bytes(oid):
    parts = [int(p) for p in oid.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for value in parts[2:]:
        chunk = [value & 0x7f]
        value >>= 7
        while value:
            chunk.append(0x80 | (value & 0x7f))
            value >>= 7
        out.extend(reversed(chunk))
    return _der_tlv(0x06, bytes(out))


def _ocsp_cert_id(issuer_info, serial_value, hash_name):
    """CertID 真构造 (phase28): hash 算法 (NULL 参数,
    openssl 同形) + issuerNameHash/KeyHash + serial。"""
    spki_parts = _der_children(_der_parse(issuer_info["spki"])[1])
    key_bytes = spki_parts[1][1][1:]
    serial_raw = serial_value.to_bytes(
        max(1, (serial_value.bit_length() + 7) // 8), "big")
    if serial_raw[0] & 0x80:
        serial_raw = b"\x00" + serial_raw
    return _der_tlv(0x30, b"".join([
        _der_tlv(0x30, _der_oid_bytes(_OCSP_HASH_BY_NAME[hash_name])
                 + b"\x05\x00"),
        _der_tlv(0x04, hashlib.new(
            hash_name, issuer_info["subject_raw"]).digest()),
        _der_tlv(0x04, hashlib.new(hash_name, key_bytes).digest()),
        _der_tlv(0x02, serial_raw)]))


def build_ocsp_request(issuer_cert, serials, hash_algorithm="sha1",
                       nonce=None):
    """OCSP 请求真生成 (phase28, RFC 6960): serials 为
    int/hex 串列表, 可选 nonce 扩展 (1..64 字节)。坏参
    响亮拒不编造。回 DER bytes。"""
    if hash_algorithm not in _OCSP_HASH_BY_NAME:
        raise FrameworkError("ocsp-request-bad-hash-algorithm")
    if not serials:
        raise FrameworkError("ocsp-request-empty-serials")
    if nonce is not None and (not isinstance(nonce, (bytes, bytearray))
                              or not 1 <= len(nonce) <= 64):
        raise FrameworkError("ocsp-request-bad-nonce")
    issuer_info = parse_certificate(issuer_cert)
    requests = []
    for serial in serials:
        try:
            value = serial if isinstance(serial, int) \
                else int(str(serial), 16)
        except ValueError:
            raise FrameworkError("ocsp-request-bad-serial")
        if value < 0:
            raise FrameworkError("ocsp-request-bad-serial")
        requests.append(_der_tlv(0x30, _ocsp_cert_id(
            issuer_info, value, hash_algorithm)))
    tbs = _der_tlv(0x30, b"".join(requests))
    if nonce is not None:
        ext = _der_tlv(0x30, _der_oid_bytes(
            "1.3.6.1.5.5.7.48.1.2")
            + _der_tlv(0x04, _der_tlv(0x04, bytes(nonce))))
        tbs += _der_tlv(0xa2, _der_tlv(0x30, ext))
    return _der_tlv(0x30, _der_tlv(0x30, tbs))


def parse_ocsp_request(req):
    """OCSP 请求真解析 (phase28): version/requestList
    (certID serial/哈希登记)/requestExtensions/nonce/
    optionalSignature 在场登记。坏形、证书冒充响亮拒。"""
    tag, content, _raw, end = _der_parse(req)
    if tag != 0x30 or end != len(req):
        raise FrameworkError("ocsp-request-bad-structure")
    parts = _der_children(content)
    if not parts or parts[0][0] != 0x30 or len(parts) > 2:
        raise FrameworkError("ocsp-request-bad-structure")
    info = {"version": 0, "signed": len(parts) == 2,
            "requestor_name_present": False, "requests": [],
            "request_extensions": [], "nonce": None,
            "sha256": hashlib.sha256(req).hexdigest()}
    tbs = _der_children(parts[0][1])
    pos = 0
    if pos < len(tbs) and tbs[pos][0] == 0xa0:
        inner = _der_children(tbs[pos][1])
        if len(inner) != 1 or inner[0][0] != 0x02 \
                or len(inner[0][1]) != 1:
            raise FrameworkError("ocsp-request-bad-version")
        info["version"] = inner[0][1][0]
        pos += 1
    if pos < len(tbs) and tbs[pos][0] == 0xa1:
        info["requestor_name_present"] = True
        pos += 1
    if pos >= len(tbs) or tbs[pos][0] != 0x30:
        raise FrameworkError("ocsp-request-bad-structure")
    for r_tag, r_body, _rr in _der_children(tbs[pos][1]):
        if r_tag != 0x30:
            raise FrameworkError("ocsp-request-bad-entry")
        fields = _der_children(r_body)
        if not fields or fields[0][0] != 0x30:
            raise FrameworkError("ocsp-request-bad-entry")
        cert_id = _der_children(fields[0][1])
        if len(cert_id) != 4 or cert_id[0][0] != 0x30 \
                or cert_id[1][0] != 0x04 or cert_id[2][0] != 0x04 \
                or cert_id[3][0] != 0x02:
            raise FrameworkError("ocsp-certid-bad-structure")
        hash_alg = _der_children(cert_id[0][1])
        if not hash_alg or hash_alg[0][0] != 0x06:
            raise FrameworkError("ocsp-certid-bad-structure")
        hash_oid = _der_oid(hash_alg[0][1])
        single_exts = []
        if len(fields) > 1 and fields[1][0] == 0xa0:
            wrap = _der_children(fields[1][1])
            ext_list = (_der_children(wrap[0][1])
                        if len(wrap) == 1 and wrap[0][0] == 0x30
                        else wrap)
            for e_tag, e_body, _er in ext_list:
                if e_tag == 0x30:
                    ext = _der_children(e_body)
                    if ext and ext[0][0] == 0x06:
                        single_exts.append(_der_oid(ext[0][1]))
        info["requests"].append({
            "serial": _serial_norm(cert_id[3][1].hex()),
            "hash_algorithm": _OCSP_HASH_OIDS.get(hash_oid),
            "hash_algorithm_oid": hash_oid,
            "issuer_name_hash": cert_id[1][1],
            "issuer_key_hash": cert_id[2][1],
            "single_extensions": single_exts})
    pos += 1
    if pos < len(tbs) and tbs[pos][0] == 0xa2:
        wrap = _der_children(tbs[pos][1])
        ext_list = (_der_children(wrap[0][1])
                    if len(wrap) == 1 and wrap[0][0] == 0x30
                    else wrap)
        for e_tag, e_body, _er in ext_list:
            if e_tag != 0x30:
                continue
            ext = _der_children(e_body)
            if not ext or ext[0][0] != 0x06:
                continue
            oid = _der_oid(ext[0][1])
            info["request_extensions"].append(oid)
            if oid == "1.3.6.1.5.5.7.48.1.2" \
                    and ext[-1][0] == 0x04:
                value = ext[-1][1]
                if value[:1] == b"\x04":
                    ntag, nbody, _nr, nend = _der_parse(value)
                    if ntag != 0x04 or nend != len(value):
                        raise FrameworkError(
                            "ocsp-nonce-bad-structure")
                    info["nonce"] = nbody
                else:
                    info["nonce"] = value
    if not info["requests"]:
        raise FrameworkError("ocsp-request-empty")
    return info


def verify_certificate_chain(certs, crls=None,
                             ocsp_responses=None,
                             ocsp_nonce=None,
                             ocsp_responder_certs=None,
                             crl_issuer_certs=None):
    """证书链真验证 (phase15): 逐证书 issuer 与下一证书
    subject 衔接 + 签名由下一证书 SPKI 真验; 末证书自签
    才 chain_complete。phase26: 给 crls 时按 issuer 匹配
    做吊销判定 (CRL 签名由 issuer 证书真验、有效窗、
    serial 命中即 cert-revoked); 不给 CRL 不冒充已查吊销。
    回 {chain_ok, chain_complete, certs 登记, crls 登记,
    errors}; 不抛错 (错误入 errors 登记, 只放行)。"""
    record = {"chain_ok": False, "chain_complete": False,
              "certs": [], "crls": [], "ocsp": [], "errors": []}
    if not certs:
        record["errors"].append("cert-chain-empty")
        return record
    infos = []
    for cert in certs:
        try:
            infos.append(parse_certificate(cert))
        except FrameworkError as exc:
            record["errors"].append(str(exc))
            return record
    crl_infos = []
    for crl in crls or []:
        try:
            parsed = parse_crl(crl)
        except FrameworkError as exc:
            record["errors"].append(str(exc))
            return record
        crl_infos.append(parsed)
        record["crls"].append({
            "issuer": parsed["issuer"],
            "this_update": parsed["this_update"],
            "next_update": parsed["next_update"],
            "valid_now": parsed["valid_now"],
            "revoked_count": parsed["revoked_count"],
            # phase29: CRL 号/delta 登记
            "crl_number": parsed["crl_number"],
            "delta_crl_indicator":
                parsed["delta_crl_indicator"],
            "is_delta": parsed["is_delta"],
            # phase30: IDP scope/indirect/reasons 登记
            "indirect_crl":
                parsed["issuing_distribution_point"]
                ["indirect_crl"],
            "only_some_reasons":
                parsed["issuing_distribution_point"]
                ["only_some_reasons"],
            "sha256": parsed["sha256"]})
    ocsp_infos = []
    for resp in ocsp_responses or []:      # phase27 OCSP 判定
        try:
            parsed = parse_ocsp_response(resp)
        except FrameworkError as exc:
            record["errors"].append(str(exc))
            return record
        ocsp_infos.append(parsed)
        record["ocsp"].append({
            "response_status": parsed["response_status"],
            "responder_name": parsed["responder_name"],
            "produced_at": parsed["produced_at"],
            "nonce": parsed["nonce"].hex()
            if parsed["nonce"] is not None else None,
            "embedded_certs": len(parsed["embedded_certs"]),
            "responder_authorized": None,   # phase28 判定后填
            "responses": [{"serial": s["serial"],
                           "status": s["status"]}
                          for s in parsed["responses"]],
            "sha256": parsed["sha256"]})
    for i, info in enumerate(infos):
        issuer_info = infos[i + 1] if i + 1 < len(infos) else info
        revoked = False
        # phase26 吊销判定 + phase29 delta 合并: 有效 base
        # 条目为底, 与 base 号相符的 delta 叠加 (reason 8
        # removeFromCRL 解除, 其余新增); 无相符 base 的
        # delta 响亮登记且其条目不单独生效。
        # phase30: direct CRL (issuer 同证书 issuer, 签名由
        # issuer 验) 与 indirect CRL (IDP indirectCRL 且
        # CDP cRLIssuer 点名 CRL issuer, 签名由外给
        # crl_issuer_certs 中同名且由证书 issuer 签发的
        # 证书验) 双面; 未受托 indirect 响亮登记不生效。
        # IDP onlyContainsCA/UserCerts scope 与证书
        # basicConstraints 不符的 CRL 不适用本证书。
        is_ca_cert = info.get("basic_constraints_ca") is True
        cdp_issuer_names = {
            name for point in info["crl_distribution_points"]
            for name in point["crl_issuer_names"]}
        delegated = {}
        for cand in crl_issuer_certs or []:
            try:
                cand_info = parse_certificate(cand)
            except FrameworkError:
                continue
            if cand_info["issuer"] == info["issuer"] and \
                    _verify_cert_signature(
                        cand_info, issuer_info["spki"]):
                delegated[cand_info["subject"]] = cand_info
        valid_crls = []
        for parsed in crl_infos:
            idp = parsed["issuing_distribution_point"]
            if idp["only_contains_ca_certs"] and not is_ca_cert:
                continue
            if idp["only_contains_user_certs"] and is_ca_cert:
                continue
            if idp["only_contains_attribute_certs"]:
                continue
            if parsed["issuer"] == info["issuer"] \
                    and not idp["indirect_crl"]:
                signer_spki = issuer_info["spki"]
            elif idp["indirect_crl"] \
                    and parsed["issuer"] in cdp_issuer_names \
                    and parsed["issuer"] in delegated:
                signer_spki = delegated[parsed["issuer"]]["spki"]
            elif idp["indirect_crl"] \
                    or parsed["issuer"] != info["issuer"]:
                if parsed["issuer"] in cdp_issuer_names \
                        or idp["indirect_crl"]:
                    record["errors"].append(
                        "crl-indirect-issuer-untrusted:%d" % i)
                continue
            else:
                continue
            if not _verify_cert_signature(parsed, signer_spki):
                record["errors"].append(
                    "crl-signature-invalid:%d" % i)
                continue
            if parsed["not_yet_valid"]:
                record["errors"].append(
                    "crl-not-yet-valid:%d" % i)
                continue
            if parsed["expired"]:
                record["errors"].append("crl-expired:%d" % i)
                continue
            valid_crls.append(parsed)
        def entry_applies(entry, parsed):
            # phase30: certificateIssuer 在场时条目只归
            # 该 issuer 的证书; 缺席归 CRL issuer 本人
            # (indirect 时须 CDP 已点名, 上面已受托)。
            names = entry.get("certificate_issuer_names") or []
            if names:
                return info["issuer"] in names
            return parsed["issuer"] == info["issuer"]
        bases = [p for p in valid_crls if not p["is_delta"]]
        revoked_serials = set()
        for parsed in bases:
            revoked_serials.update(
                entry["serial"] for entry in parsed["revoked"]
                if entry["reason"] != 8
                and entry_applies(entry, parsed))
        base_numbers = {p["crl_number"] for p in bases
                        if p["crl_number"] is not None}
        matched_deltas = []
        for parsed in sorted(
                (p for p in valid_crls if p["is_delta"]),
                key=lambda p: p["crl_number"] or 0):
            if parsed["delta_crl_indicator"] not in base_numbers:
                record["errors"].append(
                    "crl-delta-without-base:%d" % i)
                continue
            matched_deltas.append(parsed)
            for entry in parsed["revoked"]:
                if not entry_applies(entry, parsed):
                    continue
                if entry["reason"] == 8:   # removeFromCRL
                    revoked_serials.discard(entry["serial"])
                else:
                    revoked_serials.add(entry["serial"])
        # phase30 reasons 分片覆盖: CDP 声明 reasons 时,
        # 有效 CRL 的 onlySomeReasons 并集须覆盖; 无
        # onlySomeReasons 的 CRL 为全 reasons 覆盖。
        # 未覆盖响亮登记, 不冒充已查全吊销面。只在
        # 给了 CRL 时判定 (不给不冒充已查, phase26)。
        required_reasons = {
            reason for point in info["crl_distribution_points"]
            for reason in point["reasons"]}
        reasons_missing = []
        if crls and required_reasons:
            covered = set()
            for parsed in bases + matched_deltas:
                only = parsed["issuing_distribution_point"][
                    "only_some_reasons"]
                if only is None:
                    covered |= required_reasons
                else:
                    covered |= set(only)
            reasons_missing = sorted(required_reasons - covered)
            if reasons_missing:
                record["errors"].append(
                    "crl-reasons-incomplete:%d" % i)
        if _serial_norm(info["serial"]) in revoked_serials:
            revoked = True
            record["errors"].append("cert-revoked:%d" % i)
        for ocsp_idx, parsed in enumerate(ocsp_infos):
            for single in parsed["responses"]:
                if single["serial"] != _serial_norm(info["serial"]):
                    continue
                if ocsp_nonce is not None \
                        and parsed["nonce"] != bytes(ocsp_nonce):
                    # phase28: 请求带 nonce 时响应须同值回
                    record["errors"].append(
                        "ocsp-nonce-mismatch:%d" % i)
                    continue
                if not _verify_cert_signature(
                        parsed, issuer_info["spki"]):
                    # phase28: 委托 responder 面 (内嵌/外给证书)
                    authorized, unauthorized = \
                        _ocsp_responder_authorized(
                            parsed, issuer_info,
                            ocsp_responder_certs)
                    record["ocsp"][ocsp_idx][
                        "responder_authorized"] = authorized
                    if not authorized:
                        record["errors"].append(
                            ("ocsp-responder-unauthorized:%d" % i)
                            if unauthorized else
                            ("ocsp-signature-invalid:%d" % i))
                        continue
                if not _ocsp_issuer_hash_match(
                        single, issuer_info["subject_raw"],
                        issuer_info["spki"]):
                    record["errors"].append(
                        "ocsp-issuer-hash-mismatch:%d" % i)
                    continue
                if single["not_yet_valid"]:
                    record["errors"].append(
                        "ocsp-not-yet-valid:%d" % i)
                    continue
                if single["expired"]:
                    record["errors"].append("ocsp-expired:%d" % i)
                    continue
                if single["status"] == "revoked":
                    revoked = True
                    record["errors"].append(
                        "cert-revoked-ocsp:%d" % i)
                elif single["status"] == "unknown":
                    record["errors"].append("ocsp-unknown:%d" % i)
        record["certs"].append({
            "subject": info["subject"], "issuer": info["issuer"],
            "serial": info["serial"],
            "not_before": info["not_before"],
            "not_after": info["not_after"],
            "valid_now": info["valid_now"],
            "signature_algorithm": info["signature_algorithm"],
            "key_kind": info.get("key_kind"),     # phase24
            "key_curve": info.get("key_curve"),
            "revoked": revoked,                   # phase26
            # phase29: 吊销抓取面登记 (只登记不抓取)
            "crl_distribution_point_uris": [
                uri for point in info["crl_distribution_points"]
                for uri in point["uris"]],
            "freshest_crl_uris": [
                uri for point in info["freshest_crl"]
                for uri in point["uris"]],
            "crl_reasons_missing": reasons_missing,  # phase30
            "ocsp_uris": [
                a["uri"] for a in
                info["authority_information_access"]
                if a["method"] == "1.3.6.1.5.5.7.48.1"
                and a["uri"]],
            "sha256": info["sha256"]})
        if info["issuer"] != issuer_info["subject"]:
            record["errors"].append(
                "cert-chain-issuer-mismatch:%d" % i)
        if not _verify_cert_signature(info, issuer_info["spki"]):
            record["errors"].append(
                "cert-chain-signature-invalid:%d" % i)
    record["chain_complete"] = bool(infos[-1]["self_signed"])
    if not record["chain_complete"]:
        record["errors"].append("cert-chain-incomplete")
    record["chain_ok"] = not record["errors"]
    return record


def _mgf1(seed, length, hash_name):
    out, counter = b"", 0
    while len(out) < length:
        out += hashlib.new(hash_name, seed
                           + struct.pack(">I", counter)).digest()
        counter += 1
    return out[:length]


def _verify_rsa(key, kind, hash_name, message, signature):
    n, e = key["n"], key["e"]
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    sig_int = int.from_bytes(signature, "big")
    if sig_int >= n:
        return False
    em = pow(sig_int, e, n).to_bytes(k, "big")
    digest = hashlib.new(hash_name, message).digest()
    if kind == "rsa-pkcs1":
        tail = _DIGEST_INFO_PREFIX[hash_name] + digest
        if k < len(tail) + 11:
            return False
        expected = b"\x00\x01" + b"\xff" * (k - len(tail) - 3) \
            + b"\x00" + tail
        return em == expected
    # RSASSA-PSS: salt 长度 = digest 长度 (APK 签名口径)
    hlen = len(digest)
    if k < hlen + hlen + 2 or em[-1] != 0xbc:
        return False
    masked_db, h = em[:k - hlen - 1], em[k - hlen - 1:k - 1]
    top_bits = 8 * k - (n.bit_length() - 1)
    if masked_db[0] >> (8 - top_bits):
        return False
    db = bytearray(a ^ b for a, b in
                   zip(masked_db, _mgf1(h, k - hlen - 1, hash_name)))
    db[0] &= 0xff >> top_bits
    ps_len = k - hlen - hlen - 2
    if bytes(db[:ps_len]) != b"\x00" * ps_len \
            or db[ps_len] != 0x01:
        return False
    salt = bytes(db[ps_len + 1:])
    return hashlib.new(hash_name,
                       b"\x00" * 8 + digest + salt).digest() == h


def _ec_add(curve, pt, qt):
    p, a = curve[0], curve[1]
    if pt is None:
        return qt
    if qt is None:
        return pt
    x1, y1 = pt
    x2, y2 = qt
    if x1 == x2 and (y1 + y2) % p == 0:
        return None
    if pt == qt:
        slope = (3 * x1 * x1 + a) * pow(2 * y1, -1, p) % p
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (slope * slope - x1 - x2) % p
    return (x3, (slope * (x1 - x3) - y1) % p)


def _ec_mul(curve, scalar, point):
    result, addend = None, point
    while scalar:
        if scalar & 1:
            result = _ec_add(curve, result, addend)
        addend = _ec_add(curve, addend, addend)
        scalar >>= 1
    return result


def _verify_ecdsa(key, hash_name, message, signature):
    curve = _EC_CURVES[key["curve"]]
    p, a, b, order, gx, gy = curve
    x, y = key["x"], key["y"]
    if not (0 <= x < p and 0 <= y < p) \
            or (y * y - (x * x * x + a * x + b)) % p != 0:
        return False
    try:
        tag, content, _raw, end = _der_parse(signature)
        if tag != 0x30 or end != len(signature):
            return False
        ints = _der_children(content)
        if len(ints) != 2:
            return False
        r = int.from_bytes(ints[0][1], "big")
        s = int.from_bytes(ints[1][1], "big")
    except FrameworkError:
        return False
    if not (1 <= r < order and 1 <= s < order):
        return False
    digest = hashlib.new(hash_name, message).digest()
    z = int.from_bytes(digest, "big")
    # phase24: 左起截断按摘要字节长算 (首位零不改变位串长)
    excess = len(digest) * 8 - order.bit_length()
    if excess > 0:
        z >>= excess
    w = pow(s, -1, order)
    point = _ec_add(curve, _ec_mul(curve, z * w % order, (gx, gy)),
                    _ec_mul(curve, r * w % order, (x, y)))
    return point is not None and point[0] % order == r


def _verify_dsa(key, hash_name, message, signature):
    """DSA 验签 (phase24, 公开 FIPS 186 口径): 签名 DER
    SEQUENCE(r, s); z 取摘要左起 min(N, hashlen) 位;
    v = ((g^u1 * y^u2) mod p) mod q 与 r 对账。参数/签名
    越界回 False 不冒充。"""
    p, q, g, y = key["p"], key["q"], key["g"], key["y"]
    if not (1 < g < p and 1 < y < p and q > 1
            and (p - 1) % q == 0):
        return False
    try:
        tag, content, _raw, end = _der_parse(signature)
        if tag != 0x30 or end != len(signature):
            return False
        ints = _der_children(content)
        if len(ints) != 2:
            return False
        r = int.from_bytes(ints[0][1], "big")
        s = int.from_bytes(ints[1][1], "big")
    except FrameworkError:
        return False
    if not (1 <= r < q and 1 <= s < q):
        return False
    digest = hashlib.new(hash_name, message).digest()
    z = int.from_bytes(digest, "big")
    excess = len(digest) * 8 - q.bit_length()
    if excess > 0:
        z >>= excess
    w = pow(s, -1, q)
    v = (pow(g, z * w % q, p) * pow(y, r * w % q, p)) % p % q
    return v == r


# phase25: EdDSA 参数 (公开 RFC 8032 口径): p, a, d, L,
# 基点 (Bx, By), 钥长, y 位数。Ed25519 Bx 由 By=4/5 解码
# (符号位 0); Ed448 基点常数经 [L]B=单位元与 openssl
# 自签证书方程双对账钉版。
_EDDSA_PARAMS = {
    "ed25519": ((1 << 255) - 19, -1, None,
                (1 << 252) + 27742317777372353535851937790883648493,
                None, None, 32, 255),
    "ed448": ((1 << 448) - (1 << 224) - 1, 1, -39081,
              (1 << 446)
              - 13818066809895115352007386748515426880336692474882178609894547503885,
              224580040295924300187604334099896036246789641632564134246125461686950415467406032909029192869357953282578032075146446173674602635247710,
              298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660,
              57, 448),
}


def _eddsa_decode(params, encoded):
    """EdDSA 点解码: y 小端 + 顶位 x 符号; 未用位非零、
    y>=p、无平方根、x=0 符号 1 均回 None 不冒充。"""
    p, a, d, _order, _bx, _by, key_len, y_bits = params
    if len(encoded) != key_len:
        return None
    value = int.from_bytes(encoded, "little")
    sign = value >> (key_len * 8 - 1)
    y = value & ((1 << y_bits) - 1)
    if value >> y_bits & ((1 << (key_len * 8 - 1 - y_bits)) - 1):
        return None                     # 未用位须零 (Ed448)
    if y >= p:
        return None
    xx = (1 - y * y) * pow(a - d * y * y, -1, p) % p
    if p % 4 == 3:
        x = pow(xx, (p + 1) // 4, p)
    else:                               # Ed25519 p=5 mod 8
        x = pow(xx, (p + 3) // 8, p)
        if x * x % p != xx:
            x = x * pow(2, (p - 1) // 4, p) % p
    if x * x % p != xx or (x == 0 and sign):
        return None
    if (x & 1) != sign:
        x = p - x
    return (x, y)


def _eddsa_add(params, point_p, point_q):
    """扭曲 Edwards 扩展坐标加法 (a=+-1 同式)。"""
    p, a, d = params[0], params[1], params[2]
    x1, y1, z1, t1 = point_p
    x2, y2, z2, t2 = point_q
    aa = x1 * x2 % p
    bb = y1 * y2 % p
    cc = d * t1 * t2 % p
    dd = z1 * z2 % p
    ee = ((x1 + y1) * (x2 + y2) - aa - bb) % p
    ff = (dd - cc) % p
    gg = (dd + cc) % p
    hh = (bb - a * aa) % p
    return (ee * ff % p, gg * hh % p, ff * gg % p, ee * hh % p)


def _eddsa_mul(params, point, scalar):
    p = params[0]
    result = (0, 1, 1, 0)
    addend = (point[0], point[1], 1, point[0] * point[1] % p)
    while scalar:
        if scalar & 1:
            result = _eddsa_add(params, result, addend)
        addend = _eddsa_add(params, addend, addend)
        scalar >>= 1
    z_inv = pow(result[2], -1, p)
    return (result[0] * z_inv % p, result[1] * z_inv % p)


def _verify_eddsa(key, message, signature):
    """Ed25519/Ed448 验签 (phase25, 公开 RFC 8032 口径):
    [S]B = R + [k]A, S<L, R/A 点解码真校验; Ed448 k 为
    SHAKE256(dom4||R||A||M, 114), dom4 纯形
    "SigEd448"||0||0。坏形回 False 不冒充。"""
    kind = key["kind"]
    params = list(_EDDSA_PARAMS[kind])
    p = params[0]
    if kind == "ed25519":
        params[2] = -121665 * pow(121666, -1, p) % p
        base_y = 4 * pow(5, -1, p) % p
        encoded = base_y.to_bytes(32, "little")
        base = _eddsa_decode(tuple(params), encoded)
    else:
        params[2] %= p
        base = (params[4], params[5])
    params = tuple(params)
    key_len, order = params[6], params[3]
    if base is None or len(signature) != 2 * key_len:
        return False
    r_bytes, s_bytes = signature[:key_len], signature[key_len:]
    s_value = int.from_bytes(s_bytes, "little")
    if s_value >= order:
        return False
    point_a = _eddsa_decode(params, key["key"])
    point_r = _eddsa_decode(params, r_bytes)
    if point_a is None or point_r is None:
        return False
    if kind == "ed25519":
        digest = hashlib.sha512(
            r_bytes + key["key"] + message).digest()
    else:
        digest = hashlib.shake_256(
            b"SigEd448\x00\x00" + r_bytes + key["key"]
            + message).digest(114)
    k_value = int.from_bytes(digest, "little")
    lhs = _eddsa_mul(params, base, s_value)
    rhs_ext = _eddsa_add(
        params, _eddsa_ext(params, point_r),
        _eddsa_ext(params, _eddsa_mul(params, point_a, k_value)))
    z_inv = pow(rhs_ext[2], -1, p)
    rhs = (rhs_ext[0] * z_inv % p, rhs_ext[1] * z_inv % p)
    return lhs == rhs


def _eddsa_ext(params, point):
    return (point[0], point[1], 1,
            point[0] * point[1] % params[0])


def _apk_content_digest(data, sb_start, cd_offset, eocd_offset,
                        hash_name):
    """v2/v3 内容摘要: 三段 (签名块前 / central directory /
    EOCD 且 CD offset 字段替换为签名块偏移), 1MiB 分块
    0xa5||len||chunk, 顶层 0x5a||块数||块摘要串。"""
    eocd = bytearray(data[eocd_offset:])
    struct.pack_into("<I", eocd, 16, sb_start)
    sections = (data[:sb_start], data[cd_offset:eocd_offset],
                bytes(eocd))
    chunks = []
    for section in sections:
        for off in range(0, len(section), 1024 * 1024):
            chunks.append(section[off:off + 1024 * 1024])
    if not chunks:
        chunks = [b""]
    digests = b"".join(
        hashlib.new(hash_name, b"\xa5"
                    + struct.pack("<I", len(chunk)) + chunk).digest()
        for chunk in chunks)
    return hashlib.new(hash_name, b"\x5a"
                       + struct.pack("<I", len(chunks))
                       + digests).digest()


def _lp_take(buf, pos, what):
    if pos + 4 > len(buf):
        raise FrameworkError("apk-signer-truncated:" + what)
    length, = struct.unpack_from("<I", buf, pos)
    if pos + 4 + length > len(buf):
        raise FrameworkError("apk-signer-overrun:" + what)
    return buf[pos + 4:pos + 4 + length], pos + 4 + length


def _lp_sequence(buf, what):
    items, pos = [], 0
    while pos < len(buf):
        item, pos = _lp_take(buf, pos, what)
        items.append(item)
    return items


def _verify_signer(scheme, signer, data, sb_start, cd_offset,
                   eocd_offset):
    """单 signer 真验证 (phase14): digests 逐算法对内容摘要、
    signatures 对 signed_data 验签 (RSA PKCS1/PSS、ECDSA
    P-256/P-384)、首证书 SPKI 与 public_key 对账、v3
    min/max SDK 适用面。回登记 dict, 不抛错 (错误入 errors)。"""
    record = {"scheme": scheme, "algorithms": [],
              "digest_ok": False, "signature_ok": False,
              "cert_matches_key": False, "cert_sha256": None,
              "min_sdk": None, "max_sdk": None, "errors": []}
    try:
        signed_data, pos = _lp_take(signer, 0, "signed-data")
        signatures_blob, pos = _lp_take(signer, pos, "signatures")
        public_key, pos = _lp_take(signer, pos, "public-key")
        if pos != len(signer):
            raise FrameworkError("apk-signer-trailing-bytes")
        digests_blob, spos = _lp_take(signed_data, 0, "digests")
        certs_blob, spos = _lp_take(signed_data, spos, "certificates")
        if scheme in ("v3", "v3.1"):
            if spos + 8 > len(signed_data):
                raise FrameworkError("apk-signer-v3-sdk-truncated")
            record["min_sdk"], record["max_sdk"] = \
                struct.unpack_from("<II", signed_data, spos)
            spos += 8
        _attrs, spos = _lp_take(signed_data, spos, "attributes")
        if spos != len(signed_data):
            raise FrameworkError("apk-signer-signed-data-trailing")
        certs = _lp_sequence(certs_blob, "certificate")
        if not certs:
            raise FrameworkError("apk-signer-no-certificate")
        record["cert_sha256"] = hashlib.sha256(certs[0]).hexdigest()
        # phase15: 证书链/有效期登记 (只登记不作安装门槛,
        # Android 签名证书过期不拒装; 链坏入 cert_chain_errors
        # 不冒充, verified 仍由摘要/验签/证书对账决定)
        chain = verify_certificate_chain(certs)
        record["cert_chain_ok"] = chain["chain_ok"]
        record["cert_chain_complete"] = chain["chain_complete"]
        record["cert_chain_errors"] = chain["errors"]
        record["cert_chain"] = chain["certs"]
        if chain["certs"]:
            record["cert_subject"] = chain["certs"][0]["subject"]
            record["cert_not_before"] = \
                chain["certs"][0]["not_before"]
            record["cert_not_after"] = \
                chain["certs"][0]["not_after"]
            record["cert_valid_now"] = \
                chain["certs"][0]["valid_now"]
        record["cert_matches_key"] = \
            _cert_spki(certs[0]) == public_key
        if not record["cert_matches_key"]:
            record["errors"].append("cert-key-mismatch")
        key = _parse_spki(public_key)
        digests = {}
        for entry in _lp_sequence(digests_blob, "digest"):
            if len(entry) < 4:
                raise FrameworkError("apk-signer-digest-truncated")
            alg, = struct.unpack_from("<I", entry, 0)
            digest, dpos = _lp_take(entry, 4, "digest-value")
            if dpos != len(entry):
                raise FrameworkError("apk-signer-digest-trailing")
            digests[alg] = digest
        signature_entries = []
        for entry in _lp_sequence(signatures_blob, "signature"):
            if len(entry) < 4:
                raise FrameworkError("apk-signer-signature-truncated")
            alg, = struct.unpack_from("<I", entry, 0)
            signature, dpos = _lp_take(entry, 4, "signature-value")
            if dpos != len(entry):
                raise FrameworkError("apk-signer-signature-trailing")
            signature_entries.append((alg, signature))
        if not signature_entries:
            raise FrameworkError("apk-signer-no-signature")
        digest_ok = signature_ok = True
        for alg, signature in signature_entries:
            record["algorithms"].append(alg)
            if alg not in APK_SIG_ALGORITHMS:
                record["errors"].append(
                    "signature-algorithm-unsupported:0x%04x" % alg)
                digest_ok = signature_ok = False
                continue
            kind, hash_name = APK_SIG_ALGORITHMS[alg]
            expected = _apk_content_digest(
                data, sb_start, cd_offset, eocd_offset, hash_name)
            if digests.get(alg) != expected:
                record["errors"].append(
                    "content-digest-mismatch:0x%04x" % alg)
                digest_ok = False
            if kind.startswith("rsa"):
                ok = key["kind"] == "rsa" and _verify_rsa(
                    key, kind, hash_name, signed_data, signature)
            else:
                ok = key["kind"] == "ec" and _verify_ecdsa(
                    key, hash_name, signed_data, signature)
            if not ok:
                record["errors"].append(
                    "signature-invalid:0x%04x" % alg)
                signature_ok = False
        record["digest_ok"] = digest_ok
        record["signature_ok"] = signature_ok
        if scheme in ("v3", "v3.1") and not (
                record["min_sdk"] <= MODEL_SDK
                <= record["max_sdk"]):
            record["errors"].append(
                "v3-sdk-range-excludes-model:%d-%d"
                % (record["min_sdk"], record["max_sdk"]))
    except FrameworkError as exc:
        record["errors"].append(str(exc))
    record["verified"] = bool(
        record["digest_ok"] and record["signature_ok"]
        and record["cert_matches_key"] and not record["errors"])
    return record


# resources.arsc typed value 类型 (公开 Res_value 口径子集)
_RESOURCE_VALUE_TYPES = {
    0x00: "null", 0x01: "reference", 0x02: "attribute",
    0x03: "string", 0x04: "float", 0x05: "dimension",
    0x06: "fraction", 0x10: "int_dec", 0x11: "int_hex",
    0x12: "boolean", 0x1c: "color_argb8", 0x1d: "color_rgb8",
    0x1e: "color_argb4", 0x1f: "color_rgb4",
}


def _resource_value(vtype, vdata, global_strings):
    name = _RESOURCE_VALUE_TYPES.get(vtype, "type_%02x" % vtype)
    if vtype == 0x03:
        if vdata >= len(global_strings):
            raise FrameworkError("resources-string-index-range")
        value = global_strings[vdata]
    elif vtype in (0x01, 0x02):
        value = ("@%08x" if vtype == 0x01 else "?%08x") % vdata
    elif vtype == 0x04:
        value = struct.unpack("<f", struct.pack("<I", vdata))[0]
    elif vtype == 0x12:
        value = bool(vdata)
    elif vtype in (0x10,):
        value = vdata - (1 << 32) if vdata >> 31 else vdata
    else:
        value = vdata
    return {"type": name, "data": vdata, "value": value}


def _resource_config(data, off, size):
    """ResTable_config 子集登记: density/sdk/locale/orientation/
    屏幕尺寸等, 未知尾部按 size 跳过不冒充已懂。"""
    if size < 4 or off + size > len(data):
        raise FrameworkError("resources-config-truncated")
    declared, = struct.unpack_from("<I", data, off)
    if declared != size:
        raise FrameworkError("resources-config-size-mismatch")
    cfg = {"size": size}
    if size >= 16:
        cfg["mcc"], cfg["mnc"] = struct.unpack_from("<HH", data,
                                                    off + 4)
        cfg["language"] = data[off + 8:off + 10].split(
            b"\x00")[0].decode("ascii", "replace")
        cfg["country"] = data[off + 10:off + 12].split(
            b"\x00")[0].decode("ascii", "replace")
        cfg["orientation"] = data[off + 12]
        cfg["touchscreen"] = data[off + 13]
        cfg["density"], = struct.unpack_from("<H", data, off + 14)
    if size >= 28:
        cfg["screen_width"], cfg["screen_height"], \
            cfg["sdk_version"], cfg["minor_version"] = \
            struct.unpack_from("<HHHH", data, off + 20)
    if size >= 20:
        cfg["keyboard"] = data[off + 16]
        cfg["navigation"] = data[off + 17]
        cfg["input_flags"] = data[off + 18]
    if size >= 36:
        cfg["screen_layout"] = data[off + 28]
        cfg["ui_mode"] = data[off + 29]
        cfg["smallest_screen_width_dp"], \
            cfg["screen_width_dp"], cfg["screen_height_dp"] = \
            struct.unpack_from("<HHH", data, off + 30)
    # phase15: ResTable_config 尾部 localeScript[4]/
    # localeVariant[8]/screenLayout2/colorMode
    if size >= 48:
        cfg["locale_script"] = data[off + 36:off + 40].split(
            b"\x00")[0].decode("ascii", "replace")
        cfg["locale_variant"] = data[off + 40:off + 48].split(
            b"\x00")[0].decode("ascii", "replace")
    if size >= 50:
        cfg["screen_layout2"] = data[off + 48]
        cfg["color_mode"] = data[off + 49]
    return cfg


def parse_resources_arsc(data):
    """resources.arsc 真解析 (phase14, phase18 扩 chunk 面):
    ResTable 头、全局 string pool、package (id/name/type+key
    string pool)、typeSpec、type chunk 多 config、simple/
    complex(bag) entry、sparse/offset16 entry 偏移形、typed
    value 解码 (string 入全局池); phase18 加 library
    (0x0203 动态引用包名->id)、overlayable (0x0204 name/
    actor + 0x0205 policy flags/ids)、staged alias (0x0206
    staged->finalized)。回 {package_count, global_strings,
    packages, entries, libraries, overlayables,
    staged_aliases, unknown_chunks}。坏形响亮拒。
    clean-room 公开格式。"""
    if len(data) < 12:
        raise FrameworkError("resources-truncated")
    magic, header_size, file_size, package_count = \
        struct.unpack_from("<HHII", data, 0)
    if magic != 0x0002 or header_size < 12:
        raise FrameworkError("resources-bad-header")
    if file_size > len(data) or file_size < 12:
        raise FrameworkError("resources-file-size-mismatch")
    global_strings = []
    packages = []
    entries = []
    unknown_chunks = []
    off = header_size
    while off + 8 <= file_size:
        chunk_type, chunk_header, chunk_size = \
            struct.unpack_from("<HHI", data, off)
        if chunk_size < 8 or off + chunk_size > file_size:
            raise FrameworkError("resources-chunk-overrun:%d" % off)
        if chunk_type == 0x0001:            # global string pool
            try:
                global_strings = _axml_string_pool(data, off,
                                                   chunk_size)
            except FrameworkError as exc:
                raise FrameworkError(
                    "resources-" + str(exc).split("-", 1)[-1])
        elif chunk_type == 0x0200:          # package
            packages.append(_parse_resource_package(
                data, off, chunk_size, chunk_header,
                global_strings, entries, unknown_chunks))
        else:
            unknown_chunks.append(chunk_type)
        off += chunk_size
    if len(packages) != package_count:
        raise FrameworkError(
            "resources-package-count-mismatch:%d!=%d"
            % (len(packages), package_count))
    # phase18: 三 chunk 面顶层聚合 (package 面同源)
    return {"package_count": package_count,
            "global_strings": global_strings,
            "packages": packages, "entries": entries,
            "libraries": [lib for pkg in packages
                          for lib in pkg["libraries"]],
            "overlayables": [ov for pkg in packages
                             for ov in pkg["overlayables"]],
            "staged_aliases": [al for pkg in packages
                               for al in pkg["staged_aliases"]],
            "unknown_chunks": unknown_chunks}


def _parse_resource_package(data, off, size, header_size,
                            global_strings, entries,
                            unknown_chunks):
    if header_size < 288 or size < header_size:
        raise FrameworkError("resources-package-header-bad")
    package_id, = struct.unpack_from("<I", data, off + 8)
    name_raw = data[off + 12:off + 12 + 256]
    name = name_raw.decode("utf-16-le", "replace").split("\x00")[0]
    type_strings_off, _last_public_type, key_strings_off, \
        _last_public_key, _type_id_offset = struct.unpack_from(
            "<IIIII", data, off + 268)
    type_names = key_names = None
    spec_counts = {}
    libraries = []
    overlayables = []
    staged_aliases = []
    pos = off + header_size
    end = off + size
    while pos + 8 <= end:
        chunk_type, chunk_header, chunk_size = \
            struct.unpack_from("<HHI", data, pos)
        if chunk_size < 8 or pos + chunk_size > end:
            raise FrameworkError(
                "resources-package-chunk-overrun:%d" % pos)
        if chunk_type == 0x0001:            # type/key string pool
            try:
                strings = _axml_string_pool(data, pos, chunk_size)
            except FrameworkError as exc:
                raise FrameworkError(
                    "resources-" + str(exc).split("-", 1)[-1])
            if pos - off == type_strings_off:
                type_names = strings
            elif pos - off == key_strings_off:
                key_names = strings
            elif type_names is None:
                type_names = strings
            elif key_names is None:
                key_names = strings
        elif chunk_type == 0x0202:          # typeSpec
            if chunk_size < 16:
                raise FrameworkError("resources-typespec-truncated")
            type_id = data[pos + 8]
            entry_count, = struct.unpack_from("<I", data, pos + 12)
            if chunk_header + 4 * entry_count > chunk_size:
                raise FrameworkError("resources-typespec-overrun")
            spec_counts[type_id] = entry_count
        elif chunk_type == 0x0201:          # type
            _parse_resource_type(
                data, pos, chunk_size, chunk_header, package_id,
                name, type_names or [], key_names or [],
                global_strings, entries)
        elif chunk_type == 0x0203:          # library (phase18)
            libraries.extend(_parse_resource_library(
                data, pos, chunk_size, chunk_header))
        elif chunk_type == 0x0204:          # overlayable
            overlayables.append(_parse_resource_overlayable(
                data, pos, chunk_size, chunk_header,
                global_strings))
        elif chunk_type == 0x0206:          # staged alias
            staged_aliases.extend(_parse_resource_staged_alias(
                data, pos, chunk_size, chunk_header))
        else:
            unknown_chunks.append(chunk_type)
        pos += chunk_size
    if type_names is None or key_names is None:
        raise FrameworkError("resources-package-no-string-pools")
    return {"id": package_id, "name": name,
            "types": type_names, "keys": key_names,
            "spec_entry_counts": spec_counts,
            "libraries": libraries,
            "overlayables": overlayables,
            "staged_aliases": staged_aliases}


# phase18: overlayable policy flags (公开口径)
_OVERLAYABLE_POLICY_NAMES = (
    (0x01, "public"), (0x02, "system"), (0x04, "vendor"),
    (0x08, "product"), (0x10, "signature"), (0x20, "odm"),
    (0x40, "oem"), (0x80, "actor"), (0x100, "config_signature"),
)


def _resource_name128(data, off):
    return data[off:off + 256].decode(
        "utf-16-le", "replace").split("\x00")[0]


def _parse_resource_library(data, off, size, header_size):
    """ResTable_lib (0x0203): count + {package_id, name[128]}
    动态引用登记; count 超 chunk 响亮拒。"""
    if header_size < 12 or size < header_size:
        raise FrameworkError("resources-library-header-bad")
    count, = struct.unpack_from("<I", data, off + 8)
    if header_size + 260 * count > size:
        raise FrameworkError("resources-library-overrun")
    libraries = []
    for i in range(count):
        eoff = off + header_size + 260 * i
        lib_id, = struct.unpack_from("<I", data, eoff)
        libraries.append({
            "package_id": lib_id,
            "name": _resource_name128(data, eoff + 4)})
    return libraries


def _parse_resource_overlayable(data, off, size, header_size,
                                 global_strings):
    """ResTable_overlayable (0x0204): name[128] + actor
    string-pool ref, 内嵌 policy (0x0205) 子 chunk:
    flags + entry_count + resource_id 数组。未知子 chunk /
    policy 越界响亮拒; actor 缺席 (0xffffffff) 回 None,
    未知 policy 位如实登记 unknown_flags 不冒充已懂。"""
    if header_size < 268 or size < header_size:
        raise FrameworkError("resources-overlayable-header-bad")
    name = _resource_name128(data, off + 8)
    actor_index, = struct.unpack_from("<I", data, off + 264)
    actor = global_strings[actor_index] \
        if actor_index < len(global_strings) else None
    policies = []
    pos = off + header_size
    end = off + size
    while pos + 8 <= end:
        chunk_type, chunk_header, chunk_size = \
            struct.unpack_from("<HHI", data, pos)
        if chunk_type != 0x0205:
            raise FrameworkError(
                "resources-overlayable-bad-subchunk:%04x"
                % chunk_type)
        if chunk_header < 16 or chunk_size < chunk_header \
                or pos + chunk_size > end:
            raise FrameworkError(
                "resources-overlayable-policy-overrun")
        flags, entry_count = struct.unpack_from(
            "<II", data, pos + 8)
        if chunk_header + 4 * entry_count > chunk_size:
            raise FrameworkError(
                "resources-overlayable-policy-overrun")
        ids = [struct.unpack_from(
            "<I", data, pos + chunk_header + 4 * i)[0]
            for i in range(entry_count)]
        known = 0
        names = []
        for bit, label in _OVERLAYABLE_POLICY_NAMES:
            if flags & bit:
                known |= bit
                names.append(label)
        policies.append({
            "flags": flags, "policy_names": names,
            "unknown_flags": flags & ~known,
            "resource_ids": ids})
        pos += chunk_size
    if pos != end:
        raise FrameworkError("resources-overlayable-trailing")
    return {"name": name, "actor": actor,
            "actor_index": actor_index, "policies": policies}


def _parse_resource_staged_alias(data, off, size, header_size):
    """ResTable_staged_alias (0x0206): count +
    {staged_id, finalized_id}; 重复 staged / 自指响亮拒。"""
    if header_size < 12 or size < header_size:
        raise FrameworkError("resources-staged-alias-header-bad")
    count, = struct.unpack_from("<I", data, off + 8)
    if header_size + 8 * count > size:
        raise FrameworkError("resources-staged-alias-overrun")
    aliases = []
    seen = set()
    for i in range(count):
        staged, finalized = struct.unpack_from(
            "<II", data, off + header_size + 8 * i)
        if staged == finalized:
            raise FrameworkError("resources-staged-alias-self")
        if staged in seen:
            raise FrameworkError(
                "resources-staged-alias-duplicate:%08x" % staged)
        seen.add(staged)
        aliases.append({"staged_id": staged,
                        "finalized_id": finalized})
    return aliases


def _parse_resource_type(data, off, size, header_size, package_id,
                         package_name, type_names, key_names,
                         global_strings, entries):
    if size < 20 or header_size < 20 or header_size > size:
        raise FrameworkError("resources-type-header-bad")
    type_id = data[off + 8]
    flags = data[off + 9]
    entry_count, entries_start = struct.unpack_from(
        "<II", data, off + 12)
    config = _resource_config(data, off + 20, header_size - 20)
    sparse = bool(flags & 0x01)
    offset16 = bool(flags & 0x02)
    # 偏移表: sparse 为 (idx u16, offset/4 u16) 对, offset16
    # 为 offset/4 u16 数组, 普通为 u32 数组 (0xffffffff 缺席)
    offsets = {}
    if sparse:
        if header_size + 4 * entry_count > size:
            raise FrameworkError("resources-type-offsets-overrun")
        for i in range(entry_count):
            idx, rel = struct.unpack_from(
                "<HH", data, off + header_size + 4 * i)
            offsets[idx] = rel * 4
    elif offset16:
        if header_size + 2 * entry_count > size:
            raise FrameworkError("resources-type-offsets-overrun")
        for i in range(entry_count):
            rel, = struct.unpack_from(
                "<H", data, off + header_size + 2 * i)
            if rel != 0xffff:
                offsets[i] = rel * 4
    else:
        if header_size + 4 * entry_count > size:
            raise FrameworkError("resources-type-offsets-overrun")
        for i in range(entry_count):
            rel, = struct.unpack_from(
                "<I", data, off + header_size + 4 * i)
            if rel != NO_INDEX:
                offsets[i] = rel
    if entries_start > size:
        raise FrameworkError("resources-type-entries-overrun")
    type_name = type_names[type_id - 1] \
        if 1 <= type_id <= len(type_names) else "type_%d" % type_id
    for entry_id in sorted(offsets):
        eoff = off + entries_start + offsets[entry_id]
        if eoff + 8 > off + size:
            raise FrameworkError("resources-entry-overrun")
        entry_size, entry_flags, key_idx = struct.unpack_from(
            "<HHI", data, eoff)
        if entry_size < 8 or eoff + entry_size > off + size:
            raise FrameworkError("resources-entry-size-bad")
        if key_idx >= len(key_names):
            raise FrameworkError("resources-key-index-range")
        record = {
            "resource_id": (package_id << 24) | (type_id << 16)
                           | entry_id,
            "package": package_name, "package_id": package_id,
            "type": type_name, "type_id": type_id,
            "key": key_names[key_idx], "entry_id": entry_id,
            "config": config,
            "public": bool(entry_flags & 0x0002),
        }
        if entry_flags & 0x0001:            # complex / bag
            if entry_size < 16:
                raise FrameworkError("resources-bag-truncated")
            parent, count = struct.unpack_from("<II", data,
                                               eoff + 8)
            bag = []
            for i in range(count):
                moff = eoff + entry_size + 12 * i
                if moff + 12 > off + size:
                    raise FrameworkError("resources-bag-overrun")
                map_name, = struct.unpack_from("<I", data, moff)
                _vsize, _res0, vtype, vdata = struct.unpack_from(
                    "<HBBI", data, moff + 4)
                bag.append({"name_id": map_name,
                            "value": _resource_value(
                                vtype, vdata, global_strings)})
            record["parent"] = parent
            record["bag"] = bag
        else:
            if eoff + entry_size + 8 > off + size:
                raise FrameworkError("resources-value-truncated")
            _vsize, _res0, vtype, vdata = struct.unpack_from(
                "<HBBI", data, eoff + entry_size)
            record["value"] = _resource_value(vtype, vdata,
                                              global_strings)
        entries.append(record)


def finalize_resource_id(resources, resource_id):
    """phase23: staged alias 单源 finalized 化。链式跟随
    staged->finalized, 环响亮拒; 无 alias 恒等。旧 staged
    id 自此失效: resolve/policy/overlay/idmap 全经此面,
    不再有任一面按旧 id 记账。"""
    if not resources:
        return resource_id
    alias = {al["staged_id"]: al["finalized_id"]
             for al in resources.get("staged_aliases", [])}
    seen = set()
    while resource_id in alias:
        if resource_id in seen:
            raise FrameworkError("resources-staged-alias-cycle")
        seen.add(resource_id)
        resource_id = alias[resource_id]
    return resource_id


def _finalized_targets(resources):
    """phase23: (type, key) -> finalized resource_id。非
    staged 条目优先登记, staged 旧条目只在无 finalized
    条目时以 finalized id 兜底, 旧 id 不入目标面。"""
    alias = {al["staged_id"]
             for al in resources.get("staged_aliases", [])}
    targets = {}
    for staged_pass in (False, True):
        for entry in resources.get("entries", []):
            if (entry["resource_id"] in alias) != staged_pass:
                continue
            targets.setdefault(
                (entry["type"], entry["key"]),
                finalize_resource_id(resources,
                                     entry["resource_id"]))
    return targets


def _policy_covers(resources, policy, target):
    """phase23: policy resource_ids 内 staged id 同
    finalized 化后与 finalized 目标比对。"""
    return any(finalize_resource_id(resources, rid) == target
               for rid in policy.get("resource_ids", []))


def resolve_resource(resources, resource_id):
    """按 resource_id 查条目 (多 config 回全部匹配, 调用方
    按 config 选; 无匹配回 [] 不冒充)。phase18: staged
    alias 先跟随到 finalized id (链式, 环响亮拒);
    phase23: 经 finalize_resource_id 单源, staged 旧
    条目不回。"""
    if not resources:
        return []
    resource_id = finalize_resource_id(resources, resource_id)
    return [e for e in resources.get("entries", [])
            if e["resource_id"] == resource_id]


def overlayable_policy_for(resources, resource_id):
    """phase18: 查 resource_id 被哪些 overlayable policy
    覆盖, 回 [{name, actor, flags, policy_names}];
    无匹配回 [] 不冒充 (模型登记面非真 RRO 叠加)。"""
    if not resources:
        return []
    # phase23: 查询 id 与 policy 内 id 双面 finalized 化,
    # staged/final 两查同命中, 回 finalized resource_id。
    target = finalize_resource_id(resources, resource_id)
    hits = []
    for ov in resources.get("overlayables", []):
        for policy in ov.get("policies", []):
            if _policy_covers(resources, policy, target):
                hits.append({
                    "name": ov["name"], "actor": ov["actor"],
                    "flags": policy["flags"],
                    "policy_names": policy["policy_names"],
                    "resource_id": target})
    return hits


def _overlay_policy_permits(policy, ov_actor, actor, partition,
                            signature_match,
                            config_signature_match):
    """phase19: 单条 overlayable policy 是否放行本次叠加。
    public 任何人; system/vendor/product/odm/oem 需 partition
    匹配; signature/config_signature 需对应签名匹配面;
    actor 需与 overlayable 声明 actor 相同; 未知位不放行
    (不冒充已懂)。任一已知放行位满足即放行。"""
    names = policy.get("policy_names", [])
    if "public" in names:
        return True
    if partition and partition in names:
        return True
    if signature_match and "signature" in names:
        return True
    if config_signature_match and "config_signature" in names:
        return True
    if actor and ov_actor and actor == ov_actor \
            and "actor" in names:
        return True
    return False


def apply_resource_overlay(base, overlay, actor=None,
                           partition=None, signature_match=False,
                           config_signature_match=False):
    """phase19: RRO 叠加执行模型。overlay 条目按 (type, key)
    映射 base 目标 resource_id (同 id 多 config 变体同目标),
    逐条查目标 overlayable policy: 无 overlayable 登记拒
    not-overlayable, 有登记但无 policy 放行拒 policy-denied,
    无目标拒 no-target; 放行条目以目标 id 入合并面, 同
    (id, config) 变体替换、base 无此 config 变体则新增,
    同变体重复叠加后者胜并计 superseded。回
    {resources: 合并深拷贝, report: {applied, rejected,
    superseded}}; 输入不修改。模型面非真 idmap/PM。"""
    merged = copy.deepcopy(base)
    # phase23: 目标面 finalized 化, staged 旧条目不抢目标
    targets = _finalized_targets(base)
    applied = []
    rejected = []
    superseded = 0
    # 合并面索引 (resource_id, config 指纹) -> entries 下标
    def config_key(entry):
        return tuple(sorted(
            (k, repr(v)) for k, v in
            entry.get("config", {}).items()))
    index = {(e["resource_id"], config_key(e)): i
             for i, e in enumerate(merged.get("entries", []))}
    for entry in overlay.get("entries", []):
        target = targets.get((entry["type"], entry["key"]))
        if target is None:
            rejected.append({"type": entry["type"],
                             "key": entry["key"],
                             "reason": "no-target"})
            continue
        policies = []
        for ov in base.get("overlayables", []):
            for policy in ov.get("policies", []):
                if _policy_covers(base, policy, target):
                    policies.append((ov, policy))
        if not policies:
            rejected.append({"type": entry["type"],
                             "key": entry["key"],
                             "resource_id": target,
                             "reason": "not-overlayable"})
            continue
        if not any(_overlay_policy_permits(
                policy, ov.get("actor"), actor, partition,
                signature_match, config_signature_match)
                for ov, policy in policies):
            rejected.append({"type": entry["type"],
                             "key": entry["key"],
                             "resource_id": target,
                             "reason": "policy-denied"})
            continue
        record = copy.deepcopy(entry)
        record["resource_id"] = target
        record["package_id"] = (target >> 24) & 0xff
        record["type_id"] = (target >> 16) & 0xff
        record["entry_id"] = target & 0xffff
        record["overlay_package"] = entry.get("package")
        slot = (target, config_key(record))
        if slot in index:
            if merged["entries"][index[slot]].get(
                    "overlay_package"):
                superseded += 1
            merged["entries"][index[slot]] = record
        else:
            index[slot] = len(merged["entries"])
            merged["entries"].append(record)
        if target not in applied:
            applied.append(target)
    return {"resources": merged,
            "report": {"applied": applied,
                       "rejected": rejected,
                       "superseded": superseded}}


def remap_library_references(resources, loaded):
    """phase19: library 动态引用重映射。loaded 为
    {包名: 分配 package_id 或 None} 或已加载 parsed
    resources 列表 (按 packages name->id 派生)。声明
    library 占位 id 的 reference/attribute 值、bag parent/
    name_id/value 顶字节改写到分配 id; None 自动取最小
    空闲动态 id (>=0x02, 跳过自有包与已分配); 未加载
    library 如实登记 unresolved 且引用不改; 分配 id 撞
    自有包/两 library 同 id 响亮拒。回 {resources: 深拷贝,
    report: {mapping, remapped, unresolved}}; 输入不修改。
    模型面非真动态 id 分配器对账。"""
    if isinstance(loaded, (list, tuple)):
        loaded_map = {}
        for item in loaded:
            for pkg in item.get("packages", []):
                loaded_map[pkg["name"]] = pkg["id"]
    else:
        loaded_map = dict(loaded or {})
    merged = copy.deepcopy(resources)
    own_ids = {pkg["id"] for pkg in resources.get("packages", [])}
    mapping = {}
    unresolved = []
    used = set(own_ids)
    for lib in resources.get("libraries", []):
        name = lib["name"]
        if name not in loaded_map:
            unresolved.append(name)
            continue
        assigned = loaded_map[name]
        if assigned is None:
            assigned = 0x02
            while assigned in used:
                assigned += 1
        if assigned in used and assigned != lib["package_id"]:
            raise FrameworkError(
                "resources-library-id-collision:%s:%02x"
                % (name, assigned))
        if assigned in used and any(
                m["assigned"] == assigned
                for m in mapping.values()):
            raise FrameworkError(
                "resources-library-id-collision:%s:%02x"
                % (name, assigned))
        used.add(assigned)
        mapping[name] = {"declared": lib["package_id"],
                         "assigned": assigned}
    # 占位 id -> 分配 id (同占位多声明同 id 才合并, 异 id 冲突
    # 已在上撞检; 占位相同分配不同则响亮拒不静默选一)
    by_declared = {}
    for name, m in mapping.items():
        prev = by_declared.get(m["declared"])
        if prev is not None and prev != m["assigned"]:
            raise FrameworkError(
                "resources-library-id-collision:%s:%02x"
                % (name, m["declared"]))
        by_declared[m["declared"]] = m["assigned"]
    remapped = 0

    def remap_id(value):
        nonlocal remapped
        top = (value >> 24) & 0xff
        if top in by_declared and by_declared[top] != top:
            remapped += 1
            return (by_declared[top] << 24) | (value & 0xffffff)
        return value

    def remap_value(value):
        if isinstance(value, dict) and value.get("type") in (
                "reference", "attribute"):
            new = remap_id(value["data"])
            if new != value["data"]:
                value["data"] = new
                value["value"] = (
                    "@%08x" if value["type"] == "reference"
                    else "?%08x") % new
    for entry in merged.get("entries", []):
        if "value" in entry:
            remap_value(entry["value"])
        if entry.get("parent"):
            entry["parent"] = remap_id(entry["parent"])
        for item in entry.get("bag", []):
            item["name_id"] = remap_id(item["name_id"])
            remap_value(item["value"])
    # phase20: staged alias 两端与 overlayable policy
    # resource_ids 内的 library 占位 id 同步重映射, 不留旧面。
    for alias in merged.get("staged_aliases", []):
        alias["staged_id"] = remap_id(alias["staged_id"])
        alias["finalized_id"] = remap_id(alias["finalized_id"])
    for ov in merged.get("overlayables", []):
        for policy in ov.get("policies", []):
            policy["resource_ids"] = [
                remap_id(rid) for rid in policy.get("resource_ids", [])]
    for lib in merged.get("libraries", []):
        if lib["name"] in mapping:
            lib["package_id"] = mapping[lib["name"]]["assigned"]
    return {"resources": merged,
            "report": {"mapping": mapping,
                       "remapped": remapped,
                       "unresolved": unresolved}}


def verify_overlay_signature(actor_certs, target_certs):
    """phase21: overlay actor 签名真验。双方证书链经
    verify_certificate_chain 真验 (衔接+签名), 且叶证书
    SPKI 同源才 match; 空链/坏证/异签名者一律不 match
    并登记 errors, 不听声明面。"""
    actor = verify_certificate_chain(actor_certs or [])
    target = verify_certificate_chain(target_certs or [])
    errors = (["actor:" + e for e in actor["errors"]]
              + ["target:" + e for e in target["errors"]])
    actor_leaf = target_leaf = None
    match = False
    if actor["certs"] and target["certs"]:
        actor_leaf = actor["certs"][0]["sha256"]
        target_leaf = target["certs"][0]["sha256"]
        try:
            match = bool(
                actor["chain_ok"] and target["chain_ok"]
                and parse_certificate(actor_certs[0])["spki"]
                == parse_certificate(target_certs[0])["spki"])
        except FrameworkError as exc:
            errors.append(str(exc))
    return {"match": match,
            "actor_chain_ok": actor["chain_ok"],
            "target_chain_ok": target["chain_ok"],
            "actor_leaf_sha256": actor_leaf,
            "target_leaf_sha256": target_leaf,
            "errors": errors}


def serialize_idmap(idmap):
    """phase21: idmap 模型序列化。魔数 + JSON 载荷 +
    sha256 校验和行; 模型登记格式非真 AOSP idmap 文件。"""
    payload = json.dumps(
        {"entries": idmap.get("entries", []),
         "rejected": idmap.get("rejected", [])},
        sort_keys=True, separators=(",", ":")).encode()
    digest = hashlib.sha256(payload).hexdigest()
    return b"UKIDMAP1\n" + payload + b"\n" + digest.encode() + b"\n"


def parse_idmap(data):
    """phase21: idmap 模型反序列化, 魔数/校验和/载荷坏形
    响亮拒, 不冒充真 idmap 文件解析。"""
    if not isinstance(data, (bytes, bytearray)) or \
            not bytes(data).startswith(b"UKIDMAP1\n"):
        raise FrameworkError("idmap-magic")
    body = bytes(data)[len(b"UKIDMAP1\n"):]
    payload, sep, digest = body.rpartition(b"\n")
    payload, sep2, digest = payload.rpartition(b"\n") \
        if digest == b"" else (payload, sep, digest)
    if not sep or hashlib.sha256(payload).hexdigest() != \
            digest.decode(errors="replace"):
        raise FrameworkError("idmap-checksum")
    try:
        out = json.loads(payload.decode())
    except (ValueError, UnicodeDecodeError):
        raise FrameworkError("idmap-payload")
    if not isinstance(out, dict) or \
            not isinstance(out.get("entries"), list):
        raise FrameworkError("idmap-payload")
    out.setdefault("rejected", [])
    return out


_CACHE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def overlay_idmap_cache_path(root, target_package, overlay_name):
    """phase22: idmap 缓存模型布局
    <root>/<target_package>/<overlay_name>.idmap (仿
    resource-cache 分包目录面, 非真 AOSP 路径/格式);
    包名/overlay 名含路径穿越或坏形响亮拒。"""
    for value in (target_package, overlay_name):
        if not isinstance(value, str) or \
                not _CACHE_NAME_RE.match(value) or ".." in value:
            raise FrameworkError("idmap-cache-name:%s" % value)
    return os.path.join(root, target_package,
                        overlay_name + ".idmap")


def save_idmap_cache(root, target_package, overlay_name, idmap):
    """phase22: idmap 序列化落缓存文件 (临时+rename),
    回文件路径; 写/读/删保留。"""
    path = overlay_idmap_cache_path(root, target_package,
                                    overlay_name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp_path = path + ".tmp"
    with open(tmp_path, "wb") as fh:
        fh.write(serialize_idmap(idmap))
    os.replace(tmp_path, path)
    return path


def load_idmap_cache(root, target_package, overlay_name):
    """phase22: idmap 缓存读回并验魔数/校验和, 篡改
    响亮拒 (parse_idmap 同口径)。"""
    path = overlay_idmap_cache_path(root, target_package,
                                    overlay_name)
    with open(path, "rb") as fh:
        return parse_idmap(fh.read())


def list_idmap_cache(root, target_package):
    """phase23: 列某 target 包 idmap 缓存 overlay 名
    (排序); 目录不存在回 [] 不冒充, 坏名响亮拒。"""
    path = overlay_idmap_cache_path(root, target_package, "x")
    directory = os.path.dirname(path)
    if not os.path.isdir(directory):
        return []
    return sorted(name[:-len(".idmap")]
                  for name in os.listdir(directory)
                  if name.endswith(".idmap"))


def delete_idmap_cache(root, target_package, overlay_name):
    """phase23: 真删一份 idmap 缓存, 删到回 True, 本就
    不存在回 False 不冒充; 路径穿越名响亮拒。"""
    path = overlay_idmap_cache_path(root, target_package,
                                    overlay_name)
    try:
        os.remove(path)
    except FileNotFoundError:
        return False
    return True


def build_resource_idmap(base, overlay, actor=None, partition=None,
                         signature_match=False,
                         config_signature_match=False):
    """phase20: idmap 生成模型。overlay 条目按 (type, key)
    映射 base 目标 id, 只含 overlayable policy 放行的映射
    {target_id, overlay_id, type, key, config}, 按
    (target_id, overlay_id) 排序确定性输出; 无目标/无登记/
    policy 不放行逐条登记 rejected 不入映射。模型登记面
    非真 idmap 文件格式。"""
    # phase23: 目标面 finalized 化, staged 旧条目不抢目标
    targets = _finalized_targets(base)
    entries = []
    rejected = []
    for entry in overlay.get("entries", []):
        target = targets.get((entry["type"], entry["key"]))
        if target is None:
            rejected.append({"type": entry["type"],
                             "key": entry["key"],
                             "reason": "no-target"})
            continue
        policies = []
        for ov in base.get("overlayables", []):
            for policy in ov.get("policies", []):
                if _policy_covers(base, policy, target):
                    policies.append((ov, policy))
        if not policies:
            rejected.append({"type": entry["type"],
                             "key": entry["key"],
                             "resource_id": target,
                             "reason": "not-overlayable"})
            continue
        if not any(_overlay_policy_permits(
                policy, ov.get("actor"), actor, partition,
                signature_match, config_signature_match)
                for ov, policy in policies):
            rejected.append({"type": entry["type"],
                             "key": entry["key"],
                             "resource_id": target,
                             "reason": "policy-denied"})
            continue
        entries.append({"target_id": target,
                        "overlay_id": entry["resource_id"],
                        "type": entry["type"],
                        "key": entry["key"],
                        "config": copy.deepcopy(
                            entry.get("config", {}))})
    entries.sort(key=lambda e: (e["target_id"], e["overlay_id"]))
    return {"entries": entries, "rejected": rejected}


class OverlayManager:
    """phase20: PM overlay 状态机模型。register 登记 overlay
    (name/target_package/priority/enabled/mutable + actor/
    partition/签名凭据), resolve 按优先级升序 (同级登记序)
    依次叠 enabled overlay, 高优先级后叠胜出, disabled
    如实登记 skipped_disabled 不叠; immutable 静态 overlay
    不可 disable/改优先级。模型面非真 PM/idmap 文件。"""

    def __init__(self):
        self._overlays = {}
        self._seq = 0
        # phase22: category 互斥组登记 (同组只一个 enabled)。
        self._exclusive_categories = set()

    def _category_peers(self, category, exclude=None):
        return [r for r in self._overlays.values()
                if category is not None
                and r.get("category") == category
                and r["name"] != exclude]

    def _check_exclusive_enable(self, name, category):
        """phase22: 互斥组启用前检: 同组已有 immutable
        enabled 时响亮拒, 不静默禁用静态 overlay。"""
        if category is None or \
                category not in self._exclusive_categories:
            return
        for peer in self._category_peers(category, exclude=name):
            if peer["enabled"] and not peer["mutable"]:
                raise FrameworkError(
                    "overlay-category-immutable:%s" % name)

    def _disable_category_peers(self, name, category):
        disabled = []
        if category is None or \
                category not in self._exclusive_categories:
            return disabled
        for peer in self._category_peers(category, exclude=name):
            if peer["enabled"]:
                peer["enabled"] = False
                disabled.append(peer["name"])
        return disabled

    def register(self, name, overlay, target_package=None,
                 priority=0, enabled=True, mutable=True,
                 actor=None, partition=None,
                 signature_match=False,
                 config_signature_match=False,
                 category=None, target_version_code=None,
                 actor_certs=None, target_certs=None,
                 is_default=False):
        # phase21: category 分组/目标版本失效登记; 给证书时
        # signature_match 由真验决定, 声明面不作数。
        # phase22: is_default 默认 overlay (须有 category,
        # 同组只有一个); 给目标证书时登记目标签名者指纹,
        # 目标签名轮换后 resolve 失效登记; 互斥组登记
        # enabled 连带禁用同组 (immutable 在场响亮拒)。
        if name in self._overlays:
            raise FrameworkError("overlay-duplicate:%s" % name)
        if not isinstance(priority, int) or isinstance(priority, bool):
            raise FrameworkError("overlay-bad-priority:%s" % name)
        if target_version_code is not None and (
                not isinstance(target_version_code, int)
                or isinstance(target_version_code, bool)):
            raise FrameworkError(
                "overlay-bad-target-version:%s" % name)
        if is_default and category is None:
            raise FrameworkError("overlay-default-category:%s" % name)
        if enabled:
            self._check_exclusive_enable(name, category)
        verified = None
        target_signer = None
        if actor_certs is not None or target_certs is not None:
            sig = verify_overlay_signature(actor_certs,
                                           target_certs)
            verified = sig["match"]
            signature_match = verified
            target_signer = sig["target_leaf_sha256"]
        self._seq += 1
        record = {
            "name": name, "target_package": target_package,
            "priority": priority, "enabled": bool(enabled),
            "mutable": bool(mutable), "actor": actor,
            "partition": partition,
            "signature_match": bool(signature_match),
            "config_signature_match": bool(config_signature_match),
            "category": category,
            "target_version_code": target_version_code,
            "signature_verified": verified,
            "target_signer_sha256": target_signer,
            "is_default": bool(is_default),
            "seq": self._seq,
            "resources": copy.deepcopy(overlay)}
        self._overlays[name] = record
        if is_default:
            for peer in self._category_peers(category, exclude=name):
                peer["is_default"] = False
        if enabled:
            self._disable_category_peers(name, category)
        return self._summary(record)

    @staticmethod
    def _summary(record):
        return {k: record.get(k) for k in (
            "name", "target_package", "priority", "enabled",
            "mutable", "category", "target_version_code",
            "signature_verified", "target_signer_sha256",
            "is_default")}

    def _get(self, name):
        record = self._overlays.get(name)
        if record is None:
            raise FrameworkError("overlay-unknown:%s" % name)
        return record

    def set_enabled(self, name, enabled):
        record = self._get(name)
        if not enabled and not record["mutable"]:
            raise FrameworkError("overlay-immutable:%s" % name)
        if enabled:
            # phase22: 互斥组启用连带禁用同组其余 overlay。
            self._check_exclusive_enable(name,
                                         record.get("category"))
        record["enabled"] = bool(enabled)
        if enabled:
            self._disable_category_peers(name,
                                         record.get("category"))
        return self._summary(record)

    def set_category_exclusive(self, category, exclusive=True):
        """phase22: category 互斥开关。设互斥时同组已启用
        收拢为一个: immutable 已启用者优先保留 (多个
        immutable 已启用无法收拢响亮拒), 否则最高优先级
        (同级后登记) 保留, 其余禁用并登记回 disabled。"""
        if not exclusive:
            self._exclusive_categories.discard(category)
            return {"category": category, "exclusive": False,
                    "disabled": []}
        peers = [r for r in self._category_peers(category)
                 if r["enabled"]]
        immutable = [r for r in peers if not r["mutable"]]
        if len(immutable) > 1:
            raise FrameworkError(
                "overlay-category-immutable:%s" % category)
        keeper = None
        if immutable:
            keeper = immutable[0]
        elif peers:
            keeper = max(peers,
                         key=lambda r: (r["priority"], r["seq"]))
        disabled = []
        for peer in peers:
            if keeper is not None and peer is not keeper:
                peer["enabled"] = False
                disabled.append(peer["name"])
        self._exclusive_categories.add(category)
        return {"category": category, "exclusive": True,
                "disabled": disabled}

    def set_default(self, name):
        """phase22: 设为同 category 默认 overlay, 同组旧
        默认标记转移 (只有一个默认)。"""
        record = self._get(name)
        category = record.get("category")
        if category is None:
            raise FrameworkError("overlay-default-category:%s" % name)
        for peer in self._category_peers(category, exclude=name):
            peer["is_default"] = False
        record["is_default"] = True
        return self._summary(record)

    def reset_category(self, category):
        """phase22: category 重置回默认 overlay: 默认启用,
        同组其余禁用; 无默认响亮拒, 同组 immutable 已
        启用且非默认时响亮拒不静默禁用。"""
        peers = self._category_peers(category)
        default = next((r for r in peers if r.get("is_default")),
                       None)
        if default is None:
            raise FrameworkError("overlay-no-default:%s" % category)
        for peer in peers:
            if peer is not default and peer["enabled"] \
                    and not peer["mutable"]:
                raise FrameworkError(
                    "overlay-category-immutable:%s" % category)
        disabled = []
        for peer in peers:
            if peer is not default and peer["enabled"]:
                peer["enabled"] = False
                disabled.append(peer["name"])
        default["enabled"] = True
        return {"category": category, "enabled": default["name"],
                "disabled": disabled}

    def set_priority(self, name, priority):
        record = self._get(name)
        if not isinstance(priority, int) or isinstance(priority, bool):
            raise FrameworkError("overlay-bad-priority:%s" % name)
        if not record["mutable"]:
            raise FrameworkError("overlay-immutable:%s" % name)
        record["priority"] = priority
        return self._summary(record)

    def unregister(self, name):
        record = self._get(name)
        del self._overlays[name]
        return self._summary(record)

    def list_overlays(self, target_package=None, category=None):
        records = [r for r in self._overlays.values()
                   if (target_package is None
                       or r["target_package"] == target_package)
                   and (category is None
                        or r.get("category") == category)]
        records.sort(key=lambda r: (r["priority"], r["seq"]))
        return [self._summary(r) for r in records]

    def _ordered(self, target_package, category=None):
        records = [r for r in self._overlays.values()
                   if (target_package is None
                       or r["target_package"] == target_package)
                   and (category is None
                        or r.get("category") == category)]
        records.sort(key=lambda r: (r["priority"], r["seq"]))
        return records

    def resolve(self, base, target_package=None,
                target_version_code=None, category=None,
                target_certs=None, target_signer_sha256=None):
        """依次叠 enabled overlay (低到高), 回 {resources,
        report: {order, skipped_disabled, skipped_stale,
        skipped_signer, overlays, superseded}}。phase21:
        登记目标版本与实际版本不符的 overlay 失效登记
        不叠 (未给实际版本不臆断); category 只叠该组。
        phase22: 登记目标签名者与当前目标签名 (证书叶
        指纹或直给指纹) 不符即签名轮换失效登记不叠,
        未给当前签名/未登记签名者不臆断。输入不修改。"""
        current_signer = target_signer_sha256
        if target_certs:
            chain = verify_certificate_chain(target_certs)
            if chain["certs"]:
                current_signer = chain["certs"][0]["sha256"]
        merged = copy.deepcopy(base)
        order = []
        skipped = []
        stale = []
        signer_stale = []
        per_overlay = {}
        superseded = 0
        for record in self._ordered(target_package, category):
            if record.get("target_version_code") is not None \
                    and target_version_code is not None \
                    and record["target_version_code"] != \
                    target_version_code:
                stale.append(record["name"])
                continue
            if record.get("target_signer_sha256") \
                    and current_signer is not None \
                    and record["target_signer_sha256"] != \
                    current_signer:
                signer_stale.append(record["name"])
                continue
            if not record["enabled"]:
                skipped.append(record["name"])
                continue
            out = apply_resource_overlay(
                merged, record["resources"],
                actor=record["actor"],
                partition=record["partition"],
                signature_match=record["signature_match"],
                config_signature_match=record[
                    "config_signature_match"])
            merged = out["resources"]
            order.append(record["name"])
            per_overlay[record["name"]] = out["report"]
            superseded += out["report"]["superseded"]
        return {"resources": merged,
                "report": {"order": order,
                           "skipped_disabled": skipped,
                           "skipped_stale": stale,
                           "skipped_signer": signer_stale,
                           "overlays": per_overlay,
                           "superseded": superseded}}

    def idmap(self, base, name):
        record = self._get(name)
        out = build_resource_idmap(
            base, record["resources"], actor=record["actor"],
            partition=record["partition"],
            signature_match=record["signature_match"],
            config_signature_match=record["config_signature_match"])
        out["overlay"] = name
        out["enabled"] = record["enabled"]
        return out

    def prune_idmap_cache(self, root, target_package=None,
                          target_certs=None,
                          target_signer_sha256=None):
        """phase23: idmap 缓存清理。登记目标签名者与当前
        签名不符 (轮换失效) 的 overlay 缓存真删并登记
        skipped_signer; 缓存目录内无登记 overlay 的孤儿
        缓存真删; 其余在册缓存保留登记 kept。未给当前
        签名不臆断轮换 (只清孤儿)。回 {deleted, kept,
        skipped_signer} 均排序。模型缓存面非真 PM 时序。"""
        current_signer = target_signer_sha256
        if target_certs:
            chain = verify_certificate_chain(target_certs)
            if chain["certs"]:
                current_signer = chain["certs"][0]["sha256"]
        targets = [target_package] if target_package else sorted(
            {r["target_package"] for r in self._overlays.values()
             if r["target_package"]})
        deleted, kept, signer_stale = [], [], []
        for target in targets:
            registered = {r["name"]: r
                          for r in self._overlays.values()
                          if r["target_package"] == target}
            for name in list_idmap_cache(root, target):
                record = registered.get(name)
                stale = bool(
                    record and record.get("target_signer_sha256")
                    and current_signer is not None
                    and record["target_signer_sha256"]
                    != current_signer)
                if record is None or stale:
                    if delete_idmap_cache(root, target, name):
                        deleted.append(name)
                    if stale:
                        signer_stale.append(name)
                else:
                    kept.append(name)
        return {"deleted": sorted(deleted),
                "kept": sorted(kept),
                "skipped_signer": sorted(signer_stale)}

    def snapshot(self):
        """phase21: 登记面快照 (JSON 可序列化), 重启恢复
        用; 证书字节不入快照, 只留真验结果登记。
        phase22: 互斥 category 组一并入快照。"""
        records = sorted(self._overlays.values(),
                         key=lambda r: r["seq"])
        return {"version": 1, "seq": self._seq,
                "exclusive_categories": sorted(
                    self._exclusive_categories),
                "overlays": copy.deepcopy(records)}

    @classmethod
    def from_snapshot(cls, snapshot):
        """phase21: 快照恢复状态机; 版本未知/重名/坏
        优先级响亮拒, 不静默丢登记。phase22: 恢复互斥
        组/默认标记/签名者, 旧快照无新字段兼容。"""
        if not isinstance(snapshot, dict) or \
                snapshot.get("version") != 1:
            raise FrameworkError("overlay-snapshot-version")
        manager = cls()
        for record in snapshot.get("overlays", []):
            name = record.get("name")
            if name in manager._overlays:
                raise FrameworkError("overlay-duplicate:%s" % name)
            priority = record.get("priority", 0)
            if not isinstance(priority, int) or \
                    isinstance(priority, bool):
                raise FrameworkError(
                    "overlay-bad-priority:%s" % name)
            restored = copy.deepcopy(record)
            restored.setdefault("category", None)
            restored.setdefault("target_version_code", None)
            restored.setdefault("signature_verified", None)
            restored.setdefault("target_signer_sha256", None)
            restored.setdefault("is_default", False)
            manager._overlays[name] = restored
            manager._seq = max(manager._seq,
                               restored.get("seq", 0))
        manager._seq = max(manager._seq, snapshot.get("seq", 0))
        manager._exclusive_categories = set(
            snapshot.get("exclusive_categories") or ())
        return manager

    def save_snapshot(self, path):
        """phase22: 快照落盘 (模型持久化面, 非真 PM
        /data 路径): 父目录建好, 临时文件+rename 原子
        写, 写/读/删保留。"""
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        tmp_path = path + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(self.snapshot(), fh, sort_keys=True)
        os.replace(tmp_path, path)
        return path

    @classmethod
    def load_snapshot(cls, path):
        """phase22: 快照文件读回恢复; 文件损坏/非 JSON
        响亮拒 overlay-snapshot-corrupt。"""
        try:
            with open(path, encoding="utf-8") as fh:
                snapshot = json.load(fh)
        except (ValueError, UnicodeDecodeError):
            raise FrameworkError("overlay-snapshot-corrupt")
        return cls.from_snapshot(snapshot)


class LibraryIdAllocator:
    """phase20: library 动态 package_id 分配表模型。allocate
    同名幂等、最小空闲动态 id (>=0x02, 跳过 reserved 与已
    分配), release 回收复用, snapshot/from_snapshot 跨进程
    持久分配表 (撞保留/两名同 id 响亮拒)。模型序非真
    AssetManager 对账。"""

    def __init__(self, reserved=(), assignments=None):
        self._reserved = set(reserved or ())
        self._assignments = {}
        for name, pid in (assignments or {}).items():
            if pid in self._reserved or pid in \
                    self._assignments.values():
                raise FrameworkError(
                    "library-id-collision:%s:%02x" % (name, pid))
            self._assignments[name] = pid

    def allocate(self, name):
        if name in self._assignments:
            return self._assignments[name]
        used = self._reserved | set(self._assignments.values())
        pid = 0x02
        while pid in used:
            pid += 1
        if pid > 0x7e:
            raise FrameworkError("library-id-exhausted:%s" % name)
        self._assignments[name] = pid
        return pid

    def release(self, name):
        return self._assignments.pop(name, None) is not None

    def snapshot(self):
        return dict(self._assignments)

    @classmethod
    def from_snapshot(cls, snapshot, reserved=()):
        return cls(reserved=reserved, assignments=dict(snapshot or {}))

    def remap_resources(self, resources):
        """phase21: 按 resources libraries 登记逐个分配
        动态 id (同名幂等) 并一键重映射全部引用面。"""
        loaded = {}
        for lib in resources.get("libraries", []):
            loaded[lib["name"]] = self.allocate(lib["name"])
        out = remap_library_references(resources, loaded)
        out["assignments"] = dict(loaded)
        return out


def select_resource(resources, resource_id, configuration=None):
    """最佳 config 匹配 (phase15, phase16 扩面): 在同
    resource_id 多 config 条目中按 configuration 评分选一:
    language 命中 > 默认 > 不符, country 次之, sdk_version
    超 MODEL_SDK 重罚, density 近者胜, orientation/ui_mode
    命中加分; phase16 加 mcc/mnc、locale script/variant、
    smallestScreenWidthDp (超设备宽重罚淘汰、最大可容纳
    胜)、screenLayout 尺寸 (超设备档淘汰)、keyboard/
    navigation/touchscreen 精确命中、colorMode 条目要求
    设备不具备 (wide/HDR 位) 重罚; phase17 加 screenLayout
    long/方向位、screenLayout2 round、screenWidthDp/
    screenHeightDp (超设备淘汰、最大可容纳胜)、density
    anydpi/nodpi 特殊值、input_flags keyboardHidden/
    navigationHidden、uiMode type、orientation square;
    phase23 加 screenWidth/Height 像素 (超设备淘汰、
    最大可容纳胜, 权重低于 dp 面) 与 minor_version
    (同 sdk 下超设备 minor 重罚、最大可容纳胜, 未给
    设备 minor 不臆断)。
    同分取先出现 (默认
    条目优先序稳定)。无匹配回 None 不冒充。评分模型非
    AOSP 逐级淘汰逐字对账。"""
    hits = resolve_resource(resources, resource_id)
    if not hits:
        return None
    cfg = configuration or {}
    locale = str(cfg.get("locale", "") or "")
    language, _, country = locale.partition("-")
    density = cfg.get("density") or 0
    orientation = {"portrait": 1, "landscape": 2,
                   "square": 3}.get(cfg.get("orientation"), 0)
    night = cfg.get("ui_mode") == "night"
    # phase16 设备面 (缺省 0/空 = 未知, 不参与评分)
    dev_mcc = cfg.get("mcc") or 0
    dev_mnc = cfg.get("mnc") or 0
    dev_script = str(cfg.get("locale_script", "") or "")
    dev_variant = str(cfg.get("locale_variant", "") or "")
    dev_swdp = cfg.get("smallest_screen_width_dp") or 0
    dev_layout = cfg.get("screen_layout")
    if isinstance(dev_layout, str):
        dev_layout = {"small": 1, "normal": 2, "large": 3,
                      "xlarge": 4}.get(dev_layout, 0)
    dev_layout = (dev_layout or 0) & 0x0f
    if not dev_layout and cfg.get("screen_size"):
        dev_layout = {"small": 1, "normal": 2, "large": 3,
                      "xlarge": 4}.get(cfg["screen_size"], 0)
    dev_color = cfg.get("color_mode")
    dev_input = {k: cfg.get(k) for k in
                 ("keyboard", "navigation", "touchscreen")}
    # phase17 设备面 (缺省 None/0 = 未知, 不参与评分)
    dev_long = {"long": 0x20, "notlong": 0x10}.get(
        cfg.get("screen_long"), 0)
    dev_dir = {"ltr": 0x40, "rtl": 0x80}.get(
        cfg.get("layout_direction"), 0)
    dev_round = {"round": 2, "notround": 1}.get(
        cfg.get("screen_round"), 0)
    dev_wdp = cfg.get("screen_width_dp") or 0
    dev_hdp = cfg.get("screen_height_dp") or 0
    dev_keys_hidden = {"yes": 2, "no": 1}.get(
        cfg.get("keyboard_hidden"), 0)
    dev_nav_hidden = {"yes": 8, "no": 4}.get(
        cfg.get("navigation_hidden"), 0)
    # phase23 设备面: 像素宽高/minor (缺省未知不参与)
    dev_wpx = cfg.get("screen_width_px") or 0
    dev_hpx = cfg.get("screen_height_px") or 0
    dev_sdk = cfg.get("sdk_version") or MODEL_SDK
    dev_minor = cfg.get("minor_version")
    dev_ui_type = {"normal": 1, "desk": 2, "car": 3,
                   "television": 4, "appliance": 5, "watch": 6,
                   "vr_headset": 7}.get(
                       cfg.get("ui_mode_type"), 0)

    def score(entry):
        ecfg = entry.get("config", {})
        total = 0
        sdk = ecfg.get("sdk_version", 0)
        if sdk and sdk > MODEL_SDK:
            total -= 10000
        elif sdk:
            total += min(sdk, MODEL_SDK)
        # phase23: minor_version 只在同 sdk 面判 (条目
        # minor 超设备 minor 重罚, 可容纳越大越胜; 设备
        # minor 未知不臆断, 异 sdk 不跨面比)
        eminor = ecfg.get("minor_version", 0)
        if eminor and dev_minor is not None and sdk == dev_sdk:
            if eminor > dev_minor:
                total -= 5000
            else:
                total += eminor * 2
        elang = ecfg.get("language", "")
        if language and elang == language:
            total += 1000
        elif not elang:
            total += 100
        elif language:
            total -= 1000
        ecountry = ecfg.get("country", "")
        if country and ecountry == country:
            total += 200
        elif not ecountry:
            total += 20
        elif country:
            total -= 200
        eorient = ecfg.get("orientation", 0)
        if orientation and eorient == orientation:
            total += 50
        elif not eorient:
            total += 5
        elif orientation:
            total -= 50
        eui = ecfg.get("ui_mode", 0) & 0x30
        if eui == 0x20:
            total += 50 if night else -50
        elif eui == 0x10:
            total += -50 if night else 50
        # phase17: uiMode type (低 4 位)
        eui_type = ecfg.get("ui_mode", 0) & 0x0f
        if dev_ui_type and eui_type == dev_ui_type:
            total += 55
        elif eui_type and dev_ui_type:
            total -= 55
        elif eui_type:
            total -= 5
        edensity = ecfg.get("density", 0)
        if density and edensity == 0xfffe:
            total += 25          # anydpi: 全密度适用
        elif density and edensity == 0xffff:
            total += 20          # nodpi: 不缩放
        elif density and edensity:
            total -= abs(edensity - density) // 10
            if edensity == density:
                total += 30
        # phase16: mcc/mnc (条目未声明=通用, 声明不符重罚)
        emcc = ecfg.get("mcc", 0)
        if dev_mcc and emcc == dev_mcc:
            total += 400
        elif emcc and dev_mcc:
            total -= 400
        elif emcc:
            total -= 40
        emnc = ecfg.get("mnc", 0)
        if dev_mnc and emnc == dev_mnc:
            total += 300
        elif emnc and dev_mnc:
            total -= 300
        elif emnc:
            total -= 30
        # locale script/variant
        escript = ecfg.get("locale_script", "")
        if dev_script and escript == dev_script:
            total += 150
        elif escript and dev_script:
            total -= 150
        elif escript:
            total -= 15
        evariant = ecfg.get("locale_variant", "")
        if dev_variant and evariant == dev_variant:
            total += 80
        elif evariant and dev_variant:
            total -= 80
        elif evariant:
            total -= 8
        # smallestScreenWidthDp: 超设备宽淘汰, 最大可容纳胜
        eswdp = ecfg.get("smallest_screen_width_dp", 0)
        if eswdp and dev_swdp:
            if eswdp > dev_swdp:
                total -= 5000
            else:
                total += eswdp // 10
        elif eswdp:
            total -= 10
        # screenLayout 尺寸档 (低 4 位): 超设备档淘汰
        elayout = ecfg.get("screen_layout", 0) & 0x0f
        if elayout and dev_layout:
            if elayout > dev_layout:
                total -= 2000
            elif elayout == dev_layout:
                total += 60
            else:
                total += elayout * 10
        elif elayout:
            total -= 6
        # keyboard/navigation/touchscreen 精确命中
        for key, dev in dev_input.items():
            eval_ = ecfg.get(key, 0)
            if dev is None:
                continue
            if eval_ and eval_ == dev:
                total += 40
            elif eval_:
                total -= 40
            else:
                total += 4
        # colorMode: 条目要求 wide/HDR 位设备须具备
        ecolor = ecfg.get("color_mode", 0) & 0x03
        if ecolor and dev_color is not None:
            if ecolor & ~dev_color:
                total -= 300
            else:
                total += 30
        elif ecolor:
            total -= 10
        # phase17: screenLayout long (0x30) / 方向 (0xc0) 位
        eraw_layout = ecfg.get("screen_layout", 0)
        elong = eraw_layout & 0x30
        if dev_long and elong == dev_long:
            total += 45
        elif elong and dev_long:
            total -= 45
        elif elong:
            total -= 5
        edir = eraw_layout & 0xc0
        if dev_dir and edir == dev_dir:
            total += 70
        elif edir and dev_dir:
            total -= 70
        elif edir:
            total -= 7
        # screenLayout2 round (低 2 位)
        eround = ecfg.get("screen_layout2", 0) & 0x03
        if dev_round and eround == dev_round:
            total += 45
        elif eround and dev_round:
            total -= 45
        elif eround:
            total -= 5
        # screenWidthDp/screenHeightDp: 超设备淘汰,
        # 最大可容纳胜 (同 swdp 口径)
        for ekey, dev_dp in (("screen_width_dp", dev_wdp),
                             ("screen_height_dp", dev_hdp)):
            edp = ecfg.get(ekey, 0)
            if edp and dev_dp:
                if edp > dev_dp:
                    total -= 5000
                else:
                    total += edp // 10
            elif edp:
                total -= 10
        # phase23: screenWidth/Height 像素 (超设备淘汰,
        # 最大可容纳胜; 旧像素面权重低于 dp 面)
        for ekey, dev_px in (("screen_width", dev_wpx),
                              ("screen_height", dev_hpx)):
            epx = ecfg.get(ekey, 0)
            if epx and dev_px:
                if epx > dev_px:
                    total -= 4000
                else:
                    total += epx // 100
            elif epx:
                total -= 8
        # input_flags: keyboardHidden (0x03, 3=soft 两面
        # 皆可) / navigationHidden (0x0c)
        eflags = ecfg.get("input_flags", 0)
        ekeys = eflags & 0x03
        if dev_keys_hidden and ekeys == dev_keys_hidden:
            total += 35
        elif dev_keys_hidden and ekeys == 3:
            total += 20
        elif ekeys and dev_keys_hidden:
            total -= 35
        elif ekeys:
            total -= 4
        enav = eflags & 0x0c
        if dev_nav_hidden and enav == dev_nav_hidden:
            total += 35
        elif enav and dev_nav_hidden:
            total -= 35
        elif enav:
            total -= 4
        return total

    return max(hits, key=score)


def _apk_signing_block(data):
    """APK Signing Block 解析 + 密码学验证 (phase6 结构,
    phase14 真验证): EOCD 定位 central directory, block 头尾
    size 对账, pair 清单; v2/v3/v3.1 逐 signer 内容摘要对账
    + RSA PKCS1/PSS、ECDSA P-256/P-384 验签 + 证书 SPKI
    对账。verified 仅当至少一个 v2 系 signer 且全部 signer
    验证通过; v1/未签名 verified=False 登记不冒充。证书链/
    吊销/rotation proof 未建。"""
    result = {"schemes": [], "pair_ids": [], "cert_sha256": None,
              "v1_files": [], "verified": False, "signers": [],
              "errors": []}
    eocd = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    if eocd < 0 or eocd + 22 > len(data):
        raise FrameworkError("apk-no-eocd")
    comment_len, = struct.unpack_from("<H", data, eocd + 20)
    if eocd + 22 + comment_len != len(data):
        raise FrameworkError("apk-eocd-comment-mismatch")
    cd_offset, = struct.unpack_from("<I", data, eocd + 16)
    if cd_offset < 24 or cd_offset > len(data):
        return result
    if data[cd_offset - 16:cd_offset] != b"APK Sig Block 42":
        return result
    footer_size, = struct.unpack_from("<Q", data, cd_offset - 24)
    start = cd_offset - (footer_size + 8)
    if start < 0 or footer_size < 24:
        raise FrameworkError("apk-sig-block-size-bad")
    header_size, = struct.unpack_from("<Q", data, start)
    if header_size != footer_size:
        raise FrameworkError("apk-sig-block-size-mismatch")
    pos = start + 8
    end = cd_offset - 24
    while pos < end:
        if pos + 12 > end:
            raise FrameworkError("apk-sig-pair-truncated")
        pair_len, = struct.unpack_from("<Q", data, pos)
        if pair_len < 4 or pos + 8 + pair_len > end:
            raise FrameworkError("apk-sig-pair-overrun")
        pair_id, = struct.unpack_from("<I", data, pos + 8)
        value = data[pos + 12:pos + 8 + pair_len]
        result["pair_ids"].append(pair_id)
        scheme = APK_SIG_IDS.get(pair_id)
        if scheme:
            result["schemes"].append(scheme)
            if scheme in ("v2", "v3", "v3.1"):
                try:
                    signer_blobs = _lp_sequence(value, "signer")
                except FrameworkError as exc:
                    result["errors"].append(str(exc))
                    signer_blobs = []
                if not signer_blobs and not result["errors"]:
                    result["errors"].append("apk-signer-empty")
                for signer in signer_blobs:
                    record = _verify_signer(
                        scheme, signer, data, start, cd_offset,
                        eocd)
                    result["signers"].append(record)
                    result["errors"].extend(record["errors"])
                    if result["cert_sha256"] is None:
                        result["cert_sha256"] = \
                            record["cert_sha256"]
        pos += 8 + pair_len
    if pos != end:
        raise FrameworkError("apk-sig-block-trailing-bytes")
    result["verified"] = bool(result["signers"]) and all(
        s["verified"] for s in result["signers"])
    return result


def parse_apk(data, configuration=None):
    """APK 容器解析 (phase6/14): zip 条目、AndroidManifest.xml
    语义、classes*.dex 逐个 parse_dex 真校验、resources.arsc
    真解析 (坏 arsc 响亮拒) + application label reference
    解析、lib ABI 登记、签名块结构 + v2/v3 密码学验证登记
    (signing.verified/errors, install_apk 对 v2 系未验响亮拒)。"""
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        names = archive.namelist()
        blobs = {name: archive.read(name) for name in names
                 if name in ("AndroidManifest.xml",
                             "resources.arsc")
                 or name.startswith("classes")
                 or name.startswith("META-INF/")}
    except zipfile.BadZipFile as exc:
        if "not a zip" in str(exc):
            raise FrameworkError("apk-not-a-zip")
        raise FrameworkError("apk-bad-zip:" + str(exc))
    if "AndroidManifest.xml" not in names:
        raise FrameworkError("apk-no-manifest")
    manifest = parse_apk_manifest(blobs["AndroidManifest.xml"])
    dex_names = sorted(
        n for n in names
        if n == "classes.dex"
        or (n.startswith("classes") and n.endswith(".dex")
            and n[7:-4].isdigit()))
    dex_info = []
    for name in dex_names:
        parsed = parse_dex(blobs[name])
        dex_info.append({"name": name,
                         "class_defs": len(parsed["classes"])})
    resources = None
    if "resources.arsc" in names:
        resources = parse_resources_arsc(
            blobs["resources.arsc"])
        label = manifest["application"].get("label")
        if isinstance(label, str) and label.startswith("@") \
                and len(label) == 9:
            try:
                resid = int(label[1:], 16)
            except ValueError:
                resid = None
            if resid is not None:
                # phase15: 按 configuration 最佳 config 选
                # (缺省 DEFAULT_CONFIGURATION)
                hit = select_resource(
                    resources, resid,
                    configuration or DEFAULT_CONFIGURATION)
                manifest["application"]["label_resolved"] = \
                    hit["value"]["value"] if hit and "value" in hit \
                    and hit["value"]["type"] == "string" else None
    signing = _apk_signing_block(data)
    signing["v1_files"] = sorted(
        n for n in names if n.startswith("META-INF/")
        and n.rsplit(".", 1)[-1].upper() in ("RSA", "DSA", "EC"))
    if signing["v1_files"] and "v1" not in signing["schemes"]:
        signing["schemes"] = ["v1"] + signing["schemes"]
    if signing["cert_sha256"]:
        signer = "sha256:" + signing["cert_sha256"]
    elif signing["v1_files"]:
        blob = blobs[signing["v1_files"][0]]
        signer = "v1-blob-sha256:" + hashlib.sha256(blob).hexdigest()
    else:
        signer = None
    return {
        "manifest": manifest,
        "entries": names,
        "dex": dex_info,
        "has_resources": resources is not None,
        "resources": resources,
        "resources_summary": {
            "packages": len(resources["packages"])
            if resources else 0,
            "entries": len(resources["entries"])
            if resources else 0,
            "global_strings": len(resources["global_strings"])
            if resources else 0,
            # phase18: library/overlayable/staged alias 计数
            "libraries": len(resources["libraries"])
            if resources else 0,
            "overlayables": len(resources["overlayables"])
            if resources else 0,
            "staged_aliases": len(resources["staged_aliases"])
            if resources else 0,
        },
        "lib_abis": sorted({n.split("/")[1] for n in names
                            if n.startswith("lib/")
                            and len(n.split("/")) >= 3}),
        "signing": signing,
        "signer": signer,
    }


def _valid_extras(value):
    """phase11: result extras Bundle 形校验: dict + str 键 +
    JSON 标量/list/dict 递归值 (可 persist), 其余坏形。"""
    if not isinstance(value, dict):
        return False
    return all(isinstance(key, str) and key
               and _valid_extra_value(val)
               for key, val in value.items())


def _valid_extra_value(val):
    if val is None or isinstance(val, (str, bool, int)):
        return True
    if isinstance(val, float):
        return val == val and val not in (float("inf"),
                                          float("-inf"))
    if isinstance(val, list):
        return all(_valid_extra_value(item) for item in val)
    if isinstance(val, dict):
        return _valid_extras(val)
    return False


def _valid_thumbnail(value):
    """phase13: 缩略图位图面校验: dict 键仅 width/height
    (1..1024 int) / format (THUMBNAIL_FORMATS) / byte_size
    (可选, 须与几何*每像素字节一致); 回规范化副本含派生
    byte_size, 坏形回 None。像素本体不登记不冒充。"""
    if not isinstance(value, dict):
        return None
    if set(value) - {"width", "height", "format", "byte_size"}:
        return None
    width, height = value.get("width"), value.get("height")
    fmt = value.get("format")
    for dim in (width, height):
        if not isinstance(dim, int) or isinstance(dim, bool) \
                or not 1 <= dim <= THUMBNAIL_MAX_DIM:
            return None
    if fmt not in THUMBNAIL_FORMATS:
        return None
    byte_size = width * height * THUMBNAIL_FORMATS[fmt]
    if "byte_size" in value and value["byte_size"] != byte_size:
        return None
    return {"width": width, "height": height, "format": fmt,
            "byte_size": byte_size}


def _valid_task_description(value):
    """phase12/13: TaskDescription 形校验: dict, 键仅
    label/icon (非空 str) / primary_color (ARGB int) /
    thumbnail (位图面, phase13), 至少一键; 回规范化副本,
    坏形回 None。"""
    if not isinstance(value, dict) or not value:
        return None
    if set(value) - {"label", "icon", "primary_color",
                     "thumbnail"}:
        return None
    out = {}
    for key in ("label", "icon"):
        if key in value:
            if not isinstance(value[key], str) \
                    or not value[key].strip():
                return None
            out[key] = value[key]
    if "primary_color" in value:
        color = value["primary_color"]
        if not isinstance(color, int) \
                or isinstance(color, bool) \
                or not 0 <= color <= 0xFFFFFFFF:
            return None
        out["primary_color"] = color
    if "thumbnail" in value:
        thumb = _valid_thumbnail(value["thumbnail"])
        if thumb is None:
            return None
        out["thumbnail"] = thumb
    return out


class Framework:
    """SystemServer + PM/AM/WM 合一 guest 模型。"""

    def __init__(self):
        self.phase_index = -1          # -1 未启动
        self.services = {}             # name -> {phase, started}
        self.boot_completed = False
        self.packages = {}             # name -> record
        self.processes = {}            # package -> {pid, state}
        self.next_pid = 1000
        self.tasks = []                # [{id, stack:[activity rec]}]
        self.next_task = 1
        self.next_activity_id = 1      # phase7 实例身份 (result 链)
        self.dropped_activity_results = 0
        self.windows = {}              # token -> record
        self.next_window = 1
        self.focused_window = None
        self.perm_checks = 0           # 只放行登记
        self.boot_loader = ClassLoader("boot")
        self.system_loader = ClassLoader("system", self.boot_loader)
        self.app_loaders = {}          # package -> ClassLoader
        self.running_services = {}     # "pkg/comp" -> record (phase2)
        self.broadcast_log = []        # 已投递广播 (phase2)
        self.provider_rows = {}        # "pkg/comp" -> {next_id, rows}
        self.sticky_broadcasts = {}    # action -> record (phase5)
        self.broadcast_blocked = []    # phase8 跳过登记
        self.uri_grants = []           # phase8 grantUriPermission
        self.configuration = dict(DEFAULT_CONFIGURATION)
        # phase9: 进程面动态 receiver/observer (不入 persist,
        # 进程死亡/卸载真删), provider 通知/call 账, 虚拟时钟
        self.dynamic_receivers = {}    # token -> record
        self.next_dynamic_receiver = 1
        self.content_observers = {}    # token -> record
        self.next_content_observer = 1
        self.provider_notifications = []
        self.provider_calls = []
        self.now_ms = 0
        self.foreground_timeouts = []
        self._deferred_notifications = None
        # phase10: goAsync pending 有序广播 (进程面, 不入
        # persist, 所属进程死亡/卸载真删计数)
        self.pending_broadcasts = {}   # token -> chain state
        self.next_pending_broadcast = 1
        self.dropped_pending_broadcasts = 0
        # phase11: task recents (MRU 序, 入 persist; task 死后
        # 条目保留 alive=False, auto_remove/exclude 真删) 与
        # 前台类型权限 findings (只放行登记)
        self.recents = []
        self.foreground_findings = []
        # phase12: 前台配额累计用量账 "pkg|type" -> used_ms
        # (入 persist; 进行中时长查询时叠加)
        self.foreground_quota_used = {}

    # ---------- SystemServer ----------
    def _check_perm(self):
        self.perm_checks += 1
        return True  # 只放行

    def start_boot_phase(self, phase):
        if phase not in PHASES:
            raise FrameworkError("unknown-boot-phase:" + str(phase))
        idx = PHASES.index(phase)
        if idx != self.phase_index + 1:
            raise FrameworkError(
                "boot-phase-out-of-order:%s-after-%s"
                % (phase, PHASES[self.phase_index]
                   if self.phase_index >= 0 else "none"))
        for name, svc_phase in BOOT_SERVICES:
            if svc_phase == phase:
                self.services[name] = {"phase": phase, "started": True}
        self.phase_index = idx
        return [n for n, p in BOOT_SERVICES if p == phase]

    def finish_boot(self):
        if self.phase_index != len(PHASES) - 1:
            raise FrameworkError("boot-not-complete:phase=%s"
                                 % (PHASES[self.phase_index]
                                    if self.phase_index >= 0 else "none"))
        self.boot_completed = True
        return True

    def service_started(self, name):
        rec = self.services.get(name)
        return bool(rec and rec["started"])

    def _require_service(self, name):
        if not self.service_started(name):
            raise FrameworkError("service-not-started:" + name)

    # ---------- PackageManager ----------
    def install_package(self, name, version_code, components,
                        signer="signer-a", system=False,
                        manifest=None, permissions=()):
        self._require_service("package")
        self._check_perm()
        if not name or "." not in name:
            raise FrameworkError("bad-package-name:" + str(name))
        if not isinstance(version_code, int) or version_code <= 0:
            raise FrameworkError("bad-version-code")
        if not isinstance(permissions, (list, tuple)) or any(
                not isinstance(x, str) or not x
                or any(ch.isspace() for ch in x)
                for x in permissions):
            raise FrameworkError("bad-package-permissions")
        comps = []
        seen = set()
        for entry in components:
            if len(entry) == 3:
                kind, comp_name, actions = entry
                opts = {}
            elif len(entry) == 4:
                kind, comp_name, actions, opts = entry
            else:
                raise FrameworkError("bad-component-entry")
            if kind not in COMPONENT_KINDS:
                raise FrameworkError("bad-component-kind:" + str(kind))
            if comp_name in seen:
                raise FrameworkError("duplicate-component:" + comp_name)
            seen.add(comp_name)
            # phase5: 组件 opts (launch_mode/priority/authorities/
            # abort_broadcast), kind 不符/未知键响亮拒不静默吞
            if not isinstance(opts, dict):
                raise FrameworkError("bad-component-opts:" + comp_name)
            allowed = {"activity": {"launch_mode", "priority",
                                    "task_affinity",
                                    "allow_task_reparenting",
                                    "config_changes",
                                    "exclude_from_recents",
                                    "auto_remove_from_recents",
                                    "task_description"},
                       "receiver": {"priority", "abort_broadcast",
                                    "set_result_code",
                                    "set_result_data",
                                    "set_result_extras",
                                    "go_async"},
                       "provider": {"authorities",
                                    "grant_uri_permissions",
                                    "read_permission",
                                    "write_permission",
                                    "call_methods",
                                    "call_handlers"},
                       "service": {"foreground_service_type"}}[kind] \
                | {"exported", "categories", "permission"}
            if set(opts) - allowed:
                raise FrameworkError(
                    "bad-component-opts:%s:%s"
                    % (comp_name, ",".join(sorted(set(opts) - allowed))))
            comp = {"kind": kind, "name": comp_name,
                    "actions": list(actions), "enabled": True,
                    "launch_mode": "standard", "priority": 0,
                    "authorities": [], "abort_broadcast": False,
                    "exported": True, "categories": [],
                    "task_affinity": name,
                    "allow_task_reparenting": False,
                    "foreground_service_type": None,
                    "permission": None, "config_changes": [],
                    "grant_uri_permissions": False,
                    "read_permission": None,
                    "write_permission": None,
                    "call_methods": [],
                    "call_handlers": {},
                    "set_result_code": None,
                    "set_result_data": None,
                    "set_result_extras": None,
                    "exclude_from_recents": False,
                    "auto_remove_from_recents": False,
                    "task_description": None,
                    "go_async": False}
            if "exported" in opts:
                comp["exported"] = bool(opts["exported"])
            if "categories" in opts:
                cats = opts["categories"]
                if not isinstance(cats, (list, tuple)) or any(
                        not isinstance(c, str) for c in cats):
                    raise FrameworkError(
                        "bad-component-categories:" + comp_name)
                comp["categories"] = list(cats)
            if "launch_mode" in opts:
                if opts["launch_mode"] not in LAUNCH_MODES:
                    raise FrameworkError(
                        "bad-launch-mode:" + str(opts["launch_mode"]))
                comp["launch_mode"] = opts["launch_mode"]
            if "priority" in opts:
                prio = opts["priority"]
                if not isinstance(prio, int) \
                        or not -1000 <= prio <= 1000:
                    raise FrameworkError("bad-receiver-priority")
                comp["priority"] = prio
            if "abort_broadcast" in opts:
                comp["abort_broadcast"] = bool(opts["abort_broadcast"])
            # phase10: receiver 结果回写/goAsync 声明
            if "set_result_code" in opts:
                code = opts["set_result_code"]
                if not isinstance(code, int) \
                        or isinstance(code, bool):
                    raise FrameworkError(
                        "bad-receiver-result:" + comp_name)
                comp["set_result_code"] = code
            if "set_result_data" in opts:
                data = opts["set_result_data"]
                if data is not None and not isinstance(data, str):
                    raise FrameworkError(
                        "bad-receiver-result:" + comp_name)
                comp["set_result_data"] = data
            if "go_async" in opts:
                if not isinstance(opts["go_async"], bool):
                    raise FrameworkError(
                        "bad-receiver-result:" + comp_name)
                comp["go_async"] = opts["go_async"]
            # phase11: setResultExtras 声明 (替换语义)
            if "set_result_extras" in opts:
                extras = opts["set_result_extras"]
                if extras is not None and not _valid_extras(extras):
                    raise FrameworkError(
                        "bad-receiver-result:" + comp_name)
                comp["set_result_extras"] = copy.deepcopy(extras)
            # phase11: activity recents 声明
            for key in ("exclude_from_recents",
                        "auto_remove_from_recents"):
                if key in opts:
                    if not isinstance(opts[key], bool):
                        raise FrameworkError(
                            "bad-activity-recents:" + comp_name)
                    comp[key] = opts[key]
            # phase12: TaskDescription 声明 (label/icon/color)
            if "task_description" in opts:
                desc = _valid_task_description(
                    opts["task_description"])
                if desc is None:
                    raise FrameworkError(
                        "bad-task-description:" + comp_name)
                comp["task_description"] = desc
            if "authorities" in opts:
                auths = opts["authorities"]
                if not isinstance(auths, (list, tuple)) or not auths \
                        or any(not isinstance(a, str) or not a
                               or "/" in a or ":" in a for a in auths) \
                        or len(set(auths)) != len(auths):
                    raise FrameworkError(
                        "bad-provider-authorities:" + comp_name)
                comp["authorities"] = list(auths)
            if "task_affinity" in opts:
                aff = opts["task_affinity"]
                if not isinstance(aff, str) or not aff \
                        or any(ch.isspace() for ch in aff):
                    raise FrameworkError(
                        "bad-task-affinity:" + comp_name)
                comp["task_affinity"] = aff
            if "allow_task_reparenting" in opts:
                comp["allow_task_reparenting"] = bool(
                    opts["allow_task_reparenting"])
            if "foreground_service_type" in opts:
                fst = opts["foreground_service_type"]
                if fst not in FOREGROUND_SERVICE_TYPES:
                    raise FrameworkError(
                        "bad-foreground-service-type:" + str(fst))
                comp["foreground_service_type"] = fst
            # phase8: permission/configChanges/grant opts
            for key in ("permission", "read_permission",
                        "write_permission"):
                if key in opts:
                    val = opts[key]
                    if val is not None and (
                            not isinstance(val, str) or not val
                            or any(ch.isspace() for ch in val)):
                        raise FrameworkError(
                            "bad-component-permission:" + comp_name)
                    comp[key] = val
            if "config_changes" in opts:
                cc = opts["config_changes"]
                if not isinstance(cc, (list, tuple)) or any(
                        x not in CONFIG_CHANGES for x in cc) \
                        or len(set(cc)) != len(cc):
                    raise FrameworkError(
                        "bad-config-changes:" + comp_name)
                comp["config_changes"] = list(cc)
            if "grant_uri_permissions" in opts:
                comp["grant_uri_permissions"] = bool(
                    opts["grant_uri_permissions"])
            if "call_methods" in opts:
                methods = opts["call_methods"]
                if not isinstance(methods, (list, tuple)) or any(
                        not isinstance(x, str) or not x
                        or any(ch.isspace() for ch in x)
                        for x in methods) \
                        or len(set(methods)) != len(methods):
                    raise FrameworkError(
                        "bad-provider-call-methods:" + comp_name)
                comp["call_methods"] = list(methods)
            # phase11: provider call 声明式 handler, 方法须已在
            # call_methods 声明, op 须已知, constant 须带 value
            if "call_handlers" in opts:
                handlers = opts["call_handlers"]
                if not isinstance(handlers, dict) or any(
                        method not in comp["call_methods"]
                        or not isinstance(spec, dict)
                        or spec.get("op") not in PROVIDER_CALL_OPS
                        or set(spec) - {"op", "value"}
                        or (spec.get("op") == "constant"
                            and ("value" not in spec
                                 or not _valid_extra_value(
                                     spec["value"])))
                        or (spec.get("op") != "constant"
                            and "value" in spec)
                        for method, spec in handlers.items()):
                    raise FrameworkError(
                        "bad-provider-call-handler:" + comp_name)
                comp["call_handlers"] = copy.deepcopy(handlers)
            comps.append(comp)
        # provider authority 全局唯一 (他包已占响亮拒, 本包升级自占可)
        for comp in comps:
            for auth in comp["authorities"]:
                for other_name, other in self.packages.items():
                    if other_name == name:
                        continue
                    if any(auth in c.get("authorities", [])
                           for c in other["components"]):
                        raise FrameworkError(
                            "provider-authority-conflict:" + auth)
        old = self.packages.get(name)
        if old is not None:
            if old["signer"] != signer:
                raise FrameworkError("signer-mismatch:" + name)
            if version_code < old["version_code"]:
                raise FrameworkError("downgrade-rejected:" + name)
            action = "upgrade" if version_code > old["version_code"] \
                else "reinstall"
        else:
            action = "install"
        self.packages[name] = {
            "name": name, "version_code": version_code,
            "components": comps, "signer": signer, "system": system,
            "enabled": True, "data": {},
            "manifest": manifest or {},
            "permissions": list(permissions),
        }
        if name not in self.app_loaders:
            self.app_loaders[name] = ClassLoader("app:" + name,
                                                 self.system_loader)
        if action == "install":
            # phase5: 新装 receiver 立即收到已存 sticky 广播
            for sticky in self.sticky_broadcasts.values():
                sender = sticky.get("sender_package")
                for comp in comps:
                    if comp["kind"] != "receiver" \
                            or not comp["enabled"] \
                            or sticky["action"] not in comp["actions"]:
                        continue
                    # phase8: sticky 补投同 exported/permission 面
                    if sender is not None and sender != name \
                            and not comp.get("exported", True):
                        continue
                    if sender is not None \
                            and not self._package_holds(
                                sender, comp.get("permission")):
                        continue
                    if not self._package_holds(
                            name,
                            sticky.get("receiver_permission")):
                        continue
                    self._deliver_broadcast(
                        sticky["action"], name, comp,
                        sticky.get("extras"), ordered=False,
                        sticky=True)
        return action

    def install_apk(self, data, system=False):
        """APK 真安装面 (phase6): parse_apk 全校验后按 manifest
        组件/opts 入 PM; 未签名拒、minSdk 超 MODEL_SDK 拒、
        singleInstancePerTask 未建响亮拒。签名者身份 = v2/v3
        证书 sha256 指纹 (密码学验证未建, 见 parse_apk 边界),
        升级同签名/降级口径同 install_package。"""
        self._require_service("package")
        apk = parse_apk(data, configuration=self.configuration)
        manifest = apk["manifest"]
        if apk["signer"] is None:
            raise FrameworkError("apk-unsigned:"
                                 + manifest["package"])
        # phase14: v2/v3/v3.1 签名密码学验证未过响亮拒
        # (内容摘要/验签/证书对账任一失败); v1-only 登记
        # signing_verified=False 不冒充已验
        if any(s in apk["signing"]["schemes"]
               for s in ("v2", "v3", "v3.1")) \
                and not apk["signing"]["verified"]:
            raise FrameworkError(
                "apk-signature-invalid:"
                + ",".join(apk["signing"]["errors"][:3]))
        min_sdk = manifest["min_sdk"]
        if isinstance(min_sdk, int) and min_sdk > MODEL_SDK:
            raise FrameworkError(
                "apk-min-sdk-too-high:%d>%d" % (min_sdk, MODEL_SDK))
        entries = []
        for comp in manifest["components"]:
            opts = {"exported": comp["exported"],
                    "categories": comp["categories"],
                    "permission": comp.get("permission")}
            if comp["kind"] == "activity":
                if comp["launch_mode"] not in LAUNCH_MODES:
                    raise FrameworkError(
                        "apk-launch-mode-unsupported:"
                        + comp["launch_mode"])
                opts["launch_mode"] = comp["launch_mode"]
                opts["priority"] = comp["priority"]
                opts["task_affinity"] = comp["task_affinity"]
                opts["allow_task_reparenting"] = \
                    comp["allow_task_reparenting"]
                opts["config_changes"] = \
                    comp.get("config_changes", [])
            elif comp["kind"] == "service":
                fst = comp.get("foreground_service_type")
                if fst is not None:
                    if isinstance(fst, str) \
                            and fst in FOREGROUND_SERVICE_TYPES:
                        opts["foreground_service_type"] = fst
                    elif isinstance(fst, int) \
                            and fst in FOREGROUND_TYPE_BY_BIT:
                        opts["foreground_service_type"] = \
                            FOREGROUND_TYPE_BY_BIT[fst]
                    else:
                        raise FrameworkError(
                            "apk-foreground-type-unsupported:%s"
                            % (fst,))
            elif comp["kind"] == "receiver":
                opts["priority"] = comp["priority"]
            elif comp["kind"] == "provider":
                if comp["authorities"]:
                    opts["authorities"] = comp["authorities"]
                opts["grant_uri_permissions"] = comp.get(
                    "grant_uri_permissions", False)
                opts["read_permission"] = comp.get("read_permission")
                opts["write_permission"] = comp.get(
                    "write_permission")
            entries.append((comp["kind"], comp["name"],
                            comp["actions"], opts))
        info = {k: manifest[k] for k in
                ("version_name", "min_sdk", "target_sdk", "max_sdk",
                 "permissions", "features", "application",
                 "meta_data")}
        info["dex"] = apk["dex"]
        info["lib_abis"] = apk["lib_abis"]
        info["has_resources"] = apk["has_resources"]
        info["signing_schemes"] = apk["signing"]["schemes"]
        info["signing_verified"] = apk["signing"]["verified"]
        info["resources_summary"] = apk["resources_summary"]
        return self.install_package(
            manifest["package"], manifest["version_code"], entries,
            signer=apk["signer"], system=system, manifest=info,
            permissions=manifest["permissions"])

    def uninstall_package(self, name):
        self._require_service("package")
        if name not in self.packages:
            raise FrameworkError("package-not-installed:" + name)
        if self.packages[name]["system"]:
            raise FrameworkError("system-package-uninstall-rejected:"
                                 + name)
        del self.packages[name]
        # 受授方卸载清 grant; 授权方卸载后 URI 路由本就
        # authority-not-found, 登记不冒充可用
        self.uri_grants = [g for g in self.uri_grants
                           if g["to_package"] != name]
        # phase9: 进程面动态 receiver/observer 随卸载真删
        self.dynamic_receivers = {
            k: v for k, v in self.dynamic_receivers.items()
            if v["package"] != name}
        self.content_observers = {
            k: v for k, v in self.content_observers.items()
            if v["package"] != name}
        # phase13: 卸载真删该包未消费通知 (含死亡重投
        # 队列), 已消费投递账保留
        self.provider_notifications = [
            n for n in self.provider_notifications
            if n["package"] != name or n.get("consumed")]
        self._drop_pending_broadcasts(name)
        # phase11: 卸载清该包 recents 条目
        self.recents = [r for r in self.recents
                        if r["package"] != name]
        self.app_loaders.pop(name, None)
        self.processes.pop(name, None)
        prefix = name + "/"
        self.running_services = {
            k: v for k, v in self.running_services.items()
            if not k.startswith(prefix)}
        self.provider_rows = {
            k: v for k, v in self.provider_rows.items()
            if not k.startswith(prefix)}
        # 任务栈中该包 activity 一并清 (进程死亡语义);
        # phase7: 被清 activity 的 result 投递幸存 caller
        removed = []
        for task in self.tasks:
            removed.extend(a for a in task["stack"]
                           if a["package"] == name)
            task["stack"] = [a for a in task["stack"]
                             if a["package"] != name]
        self.tasks = [t for t in self.tasks if t["stack"]]
        for rec in removed:
            rec["state"] = "destroyed"
            self._deliver_activity_result(rec)
        return True

    def resolve_activity(self, action, category=None):
        self._require_service("package")
        hits = []
        for pkg in self.packages.values():
            if not pkg["enabled"]:
                continue
            for comp in pkg["components"]:
                if comp["kind"] == "activity" and comp["enabled"] \
                        and comp.get("exported", True) \
                        and action in comp["actions"] \
                        and (category is None
                             or category in comp.get("categories",
                                                     [])):
                    hits.append((pkg["name"], comp["name"]))
        return sorted(hits)

    def set_package_enabled(self, name, enabled):
        if name not in self.packages:
            raise FrameworkError("package-not-installed:" + name)
        self.packages[name]["enabled"] = bool(enabled)
        return self.packages[name]["enabled"]

    def package_data_write(self, name, key, value):
        if name not in self.packages:
            raise FrameworkError("package-not-installed:" + name)
        self.packages[name]["data"][key] = value
        return True

    def package_data_read(self, name, key):
        if name not in self.packages:
            raise FrameworkError("package-not-installed:" + name)
        return self.packages[name]["data"].get(key)

    def package_data_delete(self, name, key):
        if name not in self.packages:
            raise FrameworkError("package-not-installed:" + name)
        return self.packages[name]["data"].pop(key, None) is not None

    # ---------- ActivityManager ----------
    def _ensure_process(self, package):
        proc = self.processes.get(package)
        if proc is None or proc["state"] != "running":
            proc = {"pid": self.next_pid, "state": "running"}
            self.next_pid += 1
            self.processes[package] = proc
        return proc

    # phase5: launch mode/flags 辅助
    def _find_activity(self, package, component):
        for task in reversed(self.tasks):
            for idx in range(len(task["stack"]) - 1, -1, -1):
                rec = task["stack"][idx]
                if rec["package"] == package \
                        and rec["component"] == component \
                        and rec["state"] != "destroyed":
                    return task, idx, rec
        return None

    def _destroy_activity(self, rec):
        while rec["state"] != "destroyed":
            nxt = {"resumed": "paused", "paused": "stopped",
                   "started": "stopped", "created": "destroyed",
                   "stopped": "destroyed"}[rec["state"]]
            self._transition(rec, nxt)
        self._deliver_activity_result(rec)

    # phase7: activity result 链 (caller 以 instance_id 认, 可 persist)
    def _find_instance(self, instance_id):
        for task in self.tasks:
            for rec in task["stack"]:
                if rec.get("instance_id") == instance_id \
                        and rec["state"] != "destroyed":
                    return rec
        return None

    def _deliver_activity_result(self, rec):
        req = rec.get("result_request")
        if req is None:
            return False
        rec["result_request"] = None
        caller = self._find_instance(req["caller_instance_id"])
        if caller is None:
            self.dropped_activity_results += 1
            return False
        caller.setdefault("activity_results", []).append({
            "request_code": req["request_code"],
            "result_code": rec.get("result_code", RESULT_CANCELED),
            "data": rec.get("result_data"),
            "from_package": rec["package"],
            "from_component": rec["component"],
        })
        return True

    def _reparent_into(self, task, below_top=False):
        """allowTaskReparenting (phase7): affinity 与目标 task
        相同且声明可 reparent 的 activity 自其他 task 移入
        (保序, singleInstance task 不出); below_top 时插到
        目标栈顶之下 (新启动 activity 仍为 top)。回移动数。"""
        affinity = task.get("affinity")
        if not affinity or task.get("single_instance"):
            return 0
        moved = []
        for other in list(self.tasks):
            if other is task or other.get("single_instance"):
                continue
            keep = []
            for rec in other["stack"]:
                if rec.get("allow_task_reparenting") \
                        and rec.get("task_affinity") == affinity \
                        and rec["state"] != "destroyed":
                    moved.append(rec)
                else:
                    keep.append(rec)
            other["stack"] = keep
            if not keep:
                self.tasks.remove(other)
        if not moved:
            return 0
        if below_top and task["stack"]:
            task["stack"][-1:-1] = moved
        else:
            task["stack"].extend(moved)
        return len(moved)

    def bring_task_to_front(self, task_id):
        """最近任务带前台 (phase7): reparent 同 affinity 可移
        activity 入该 task 并 resume 新 top, 旧前台 top paused。"""
        self._require_service("activity")
        task = next((t for t in self.tasks if t["id"] == task_id),
                    None)
        if task is None or not task["stack"]:
            raise FrameworkError("task-not-found:%s" % (task_id,))
        old_top = self.top_activity()
        self._bring_task_front(task)
        self._reparent_into(task)
        self._touch_recents(task)
        top = self.top_activity()
        if old_top is not None and old_top is not top \
                and old_top["state"] == "resumed":
            self._transition(old_top, "paused")
        if top is not None:
            self._resume_activity(top)
        return task

    def _clear_above(self, task, idx):
        while len(task["stack"]) > idx + 1:
            self._destroy_activity(task["stack"].pop())

    def _bring_task_front(self, task):
        self.tasks.remove(task)
        self.tasks.append(task)

    # phase11: task recents (最近任务列表)
    def _touch_recents(self, task):
        """task 带前台/启动 activity 时 recents 条目移 MRU 尾;
        根 activity exclude_from_recents 则不入 (已有真删)。"""
        if not task["stack"]:
            return
        root = task["stack"][0]
        old = next((r for r in self.recents
                    if r["task_id"] == task["id"]), None)
        self.recents = [r for r in self.recents
                        if r["task_id"] != task["id"]]
        if root.get("exclude_from_recents"):
            return
        # phase12: TaskDescription 入条目; 根 activity 面
        # 优先, 运行时设过而根未声明时保留旧条目面
        desc = root.get("task_description") or (
            old.get("description") if old else None)
        self.recents.append({
            "task_id": task["id"], "package": root["package"],
            "component": root["component"],
            "affinity": task.get("affinity"),
            "description": copy.deepcopy(desc),
            "last_active_ms": self.now_ms})

    def recent_tasks(self, limit=None):
        """getRecentTasks (phase11): MRU 序回条目副本, alive=
        task 仍在且有未 destroyed activity; dead 条目保留
        (auto_remove/exclude/卸载/显式 remove 才真删)。"""
        if limit is not None and (
                not isinstance(limit, int)
                or isinstance(limit, bool) or limit <= 0):
            raise FrameworkError("bad-recents-limit:%s" % (limit,))
        out = []
        for entry in reversed(self.recents):
            task = next((t for t in self.tasks
                         if t["id"] == entry["task_id"]), None)
            rec = dict(entry)
            rec.setdefault("description", None)
            rec["description"] = copy.deepcopy(
                rec["description"])
            rec["alive"] = bool(task and any(
                a["state"] != "destroyed" for a in task["stack"]))
            out.append(rec)
        return out[:limit] if limit is not None else out

    def set_task_description(self, task_id, label=None,
                             icon=None, primary_color=None,
                             thumbnail=None):
        """setTaskDescription (phase12/13): 部分字段合并进
        task 根 activity 与 recents 条目, 回合并后副本;
        无字段/坏形拒不入账, 坏 task 拒。exclude 根只落
        activity 面。thumbnail 位图面 phase13。"""
        self._require_service("activity")
        self._check_perm()
        patch = {}
        if label is not None:
            patch["label"] = label
        if icon is not None:
            patch["icon"] = icon
        if primary_color is not None:
            patch["primary_color"] = primary_color
        if thumbnail is not None:
            patch["thumbnail"] = thumbnail
        patch = _valid_task_description(patch)
        if patch is None:
            raise FrameworkError(
                "bad-task-description:%s" % (task_id,))
        task = next((t for t in self.tasks
                     if t["id"] == task_id and t["stack"]), None)
        if task is None:
            raise FrameworkError("task-not-found:%s" % (task_id,))
        root = task["stack"][0]
        desc = dict(root.get("task_description") or {})
        desc.update(patch)
        root["task_description"] = desc
        for entry in self.recents:
            if entry["task_id"] == task_id:
                entry["description"] = copy.deepcopy(desc)
        return copy.deepcopy(desc)

    def set_task_thumbnail(self, task_id, thumbnail):
        """缩略图位图面单独设/删 (phase13): thumbnail dict
        设/换, None 真删缩略图保留其余描述; 回合并后描述
        副本 (无描述面回 {})。坏形/坏 task 拒。"""
        self._require_service("activity")
        self._check_perm()
        thumb = None
        if thumbnail is not None:
            thumb = _valid_thumbnail(thumbnail)
            if thumb is None:
                raise FrameworkError(
                    "bad-task-description:%s" % (task_id,))
        task = next((t for t in self.tasks
                     if t["id"] == task_id and t["stack"]), None)
        if task is None:
            raise FrameworkError("task-not-found:%s" % (task_id,))
        root = task["stack"][0]
        desc = dict(root.get("task_description") or {})
        if thumb is None:
            desc.pop("thumbnail", None)
        else:
            desc["thumbnail"] = thumb
        root["task_description"] = desc or None
        for entry in self.recents:
            if entry["task_id"] == task_id:
                entry["description"] = copy.deepcopy(desc) \
                    if desc else None
        return copy.deepcopy(desc)

    def remove_recent_task(self, task_id):
        """recents 条目真删 (不杀 task 本体); 无条目回 False。"""
        before = len(self.recents)
        self.recents = [r for r in self.recents
                        if r["task_id"] != task_id]
        return len(self.recents) != before

    def move_task_to_back(self, task_id):
        """moveTaskToBack (phase11): task 退任务序底、recents
        退最旧, 原 top paused, 新 top resumed。"""
        self._require_service("activity")
        self._check_perm()
        task = next((t for t in self.tasks
                     if t["id"] == task_id and t["stack"]), None)
        if task is None:
            raise FrameworkError("task-not-found:%s" % (task_id,))
        old_top = self.top_activity()
        self.tasks.remove(task)
        self.tasks.insert(0, task)
        entry = [r for r in self.recents
                 if r["task_id"] == task_id]
        if entry:
            self.recents = entry + [r for r in self.recents
                                    if r["task_id"] != task_id]
        new_top = self.top_activity()
        if old_top is not None and old_top is not new_top \
                and old_top["state"] == "resumed":
            self._transition(old_top, "paused")
        if new_top is not None and new_top is not old_top:
            self._resume_activity(new_top)
        return True

    def _resume_activity(self, rec):
        top = self.top_activity()
        if top is not None and top is not rec \
                and top["state"] == "resumed":
            self._transition(top, "paused")
        if rec["state"] == "created":
            self._transition(rec, "started")
        if rec["state"] == "stopped":
            self._transition(rec, "started")
        if rec["state"] in ("started", "paused"):
            self._transition(rec, "resumed")
        return rec

    def start_activity(self, package, component, flags=(),
                       _for_result=None):
        rec = self._start_activity(package, component, flags,
                                   _for_result)
        # phase11: 启动/复用 activity 的 task 入 recents MRU
        for task in self.tasks:
            if any(a is rec for a in task["stack"]):
                self._touch_recents(task)
                break
        return rec

    def _start_activity(self, package, component, flags=(),
                        _for_result=None):
        """launch mode/flags (phase5) + affinity/result (phase7):
        standard 默认压前台 task; new_task 按 task_affinity
        复用同 affinity task (无则新建带 affinity, singleTask
        新实例恒新 task 根);
        singleInstance 独占 task; singleTop 顶复用; singleTask/
        singleInstance 全局单实例清其上带前台; clear_top 清目标
        之上 (standard 无 single_top 重建)。新 task/带前台时
        allowTaskReparenting 同 affinity activity 移入栈顶之下。
        _for_result=(caller_instance_id, request_code): 新实例
        挂 result 链, 复用实例立即回 RESULT_CANCELED。"""
        self._require_service("activity")
        self._check_perm()
        flags = set(flags)
        if flags - set(ACTIVITY_FLAGS):
            raise FrameworkError(
                "bad-activity-flags:"
                + ",".join(sorted(flags - set(ACTIVITY_FLAGS))))
        pkg = self.packages.get(package)
        if pkg is None:
            raise FrameworkError("package-not-installed:" + package)
        if not pkg["enabled"]:
            raise FrameworkError("package-disabled:" + package)
        comp = next((c for c in pkg["components"]
                     if c["name"] == component), None)
        if comp is None or comp["kind"] != "activity":
            raise FrameworkError("activity-not-found:" + component)
        if not comp["enabled"]:
            raise FrameworkError("activity-disabled:" + component)
        mode = comp.get("launch_mode", "standard")
        affinity = comp.get("task_affinity", package)
        proc = self._ensure_process(package)
        single_top = mode == "singleTop" or "single_top" in flags

        def reused(rec, task):
            rec["new_intent_count"] = \
                rec.get("new_intent_count", 0) + 1
            self._reparent_into(task, below_top=True)
            if _for_result is not None:
                caller = self._find_instance(_for_result[0])
                if caller is not None:
                    caller.setdefault("activity_results", []).append({
                        "request_code": _for_result[1],
                        "result_code": RESULT_CANCELED, "data": None,
                        "from_package": package,
                        "from_component": component})
                else:
                    self.dropped_activity_results += 1
            return self._resume_activity(rec)

        found = self._find_activity(package, component)
        if found is not None and mode in ("singleTask",
                                          "singleInstance"):
            task, idx, rec = found
            self._clear_above(task, idx)
            self._bring_task_front(task)
            return reused(rec, task)
        if found is not None and "clear_top" in flags:
            task, idx, rec = found
            self._clear_above(task, idx)
            self._bring_task_front(task)
            if single_top or mode != "standard":
                return reused(rec, task)
            # standard+clear_top: 旧实例销毁同位重建
            task["stack"].pop()
            self._destroy_activity(rec)
            rec = self._new_activity(package, component, mode,
                                     proc, task, comp)
            self._attach_result(rec, _for_result)
            self._reparent_into(task, below_top=True)
            return rec
        top = self.top_activity()
        if single_top and top is not None \
                and top["package"] == package \
                and top["component"] == component:
            front = self.tasks[-1]
            return reused(top, front)
        # 新实例 task 选择 (phase7 affinity)
        front = self.tasks[-1] if self.tasks else None
        task = None
        if mode in ("singleInstance", "singleTask"):
            task = None
        elif "new_task" in flags:
            # singleTask 新实例恒为新 task 根 (phase5 语义);
            # affinity 复用只给 new_task 标准/singleTop 启动
            for cand in reversed(self.tasks):
                if cand["stack"] \
                        and not cand.get("single_instance") \
                        and cand.get("affinity") == affinity:
                    task = cand
                    break
            if task is not None:
                self._bring_task_front(task)
        elif front is not None and front["stack"] \
                and not front.get("single_instance"):
            task = front
        if task is None:
            task = {"id": self.next_task, "stack": [],
                    "single_instance": mode == "singleInstance",
                    "affinity": affinity}
            self.next_task += 1
            self.tasks.append(task)
        rec = self._new_activity(package, component, mode, proc,
                                 task, comp)
        self._attach_result(rec, _for_result)
        self._reparent_into(task, below_top=True)
        return rec

    def _attach_result(self, rec, for_result):
        if for_result is not None:
            rec["result_request"] = {
                "caller_instance_id": for_result[0],
                "request_code": for_result[1]}
            rec["result_code"] = RESULT_CANCELED
            rec["result_data"] = None

    def start_activity_for_result(self, package, component,
                                  request_code, flags=()):
        """startActivityForResult (phase7): caller 为当前 top,
        无 top/坏 request_code 响亮拒; 目标 finish/销毁时
        result 投递 caller activity_results (未 setResult 为
        RESULT_CANCELED), caller 已死计 dropped 不冒充。"""
        if not isinstance(request_code, int) \
                or isinstance(request_code, bool) \
                or request_code < 0:
            raise FrameworkError(
                "bad-request-code:%s" % (request_code,))
        caller = self.top_activity()
        if caller is None or caller["state"] == "destroyed":
            raise FrameworkError("no-caller-activity")
        return self.start_activity(
            package, component, flags=flags,
            _for_result=(caller.get("instance_id"), request_code))

    def set_activity_result(self, result_code, data=None):
        """setResult (phase7): 记在当前 top, finish 时投递;
        非 for-result 启动的 top 亦可记但 finish 不投递。"""
        if not isinstance(result_code, int) \
                or isinstance(result_code, bool):
            raise FrameworkError(
                "bad-result-code:%s" % (result_code,))
        top = self.top_activity()
        if top is None:
            raise FrameworkError("no-activity-to-set-result")
        top["result_code"] = result_code
        top["result_data"] = data
        return True

    def _new_activity(self, package, component, mode, proc, task,
                      comp=None):
        top = self.top_activity()
        if top and top["state"] == "resumed":
            self._transition(top, "paused")
        comp = comp or {}
        rec = {"package": package, "component": component,
               "state": None, "pid": proc["pid"],
               "launch_mode": mode, "new_intent_count": 0,
               "instance_id": self.next_activity_id,
               "task_affinity": comp.get("task_affinity", package),
               "allow_task_reparenting": bool(
                   comp.get("allow_task_reparenting", False)),
               "activity_results": [], "result_request": None,
               "result_code": RESULT_CANCELED, "result_data": None,
               "config_changes": list(
                   comp.get("config_changes", [])),
               "exclude_from_recents": bool(
                   comp.get("exclude_from_recents", False)),
               "auto_remove_from_recents": bool(
                   comp.get("auto_remove_from_recents", False)),
               "task_description": copy.deepcopy(
                   comp.get("task_description")),
               "saved_state": None, "recreate_count": 0,
               "config_change_count": 0}
        self.next_activity_id += 1
        task["stack"].append(rec)
        for state in ("created", "started", "resumed"):
            self._transition(rec, state)
        return rec

    def _transition(self, rec, state):
        if state not in LIFECYCLE_EDGES.get(rec["state"], set()):
            raise FrameworkError("illegal-lifecycle:%s->%s"
                                 % (rec["state"], state))
        rec["state"] = state
        rec.setdefault("history", []).append(state)

    def top_activity(self):
        for task in reversed(self.tasks):
            if task["stack"]:
                return task["stack"][-1]
        return None

    def finish_activity(self):
        """back: top resumed->paused->stopped->destroyed 出栈，
        新 top paused/stopped -> started/resumed。"""
        top = self.top_activity()
        if top is None:
            raise FrameworkError("no-activity-to-finish")
        if top["state"] == "resumed":
            self._transition(top, "paused")
        if top["state"] == "paused":
            self._transition(top, "stopped")
        self._transition(top, "destroyed")
        task = next(t for t in reversed(self.tasks)
                    if t["stack"] and t["stack"][-1] is top)
        root = task["stack"][0]
        task["stack"].pop()
        if not task["stack"]:
            self.tasks.remove(task)
            # phase11: autoRemove/exclude 根 task 空后 recents
            # 条目真删, 普通 task 条目保留 alive=False
            if root.get("auto_remove_from_recents") \
                    or root.get("exclude_from_recents"):
                self.remove_recent_task(task["id"])
        self._deliver_activity_result(top)
        new_top = self.top_activity()
        if new_top is not None:
            if new_top["state"] == "stopped":
                self._transition(new_top, "started")
            if new_top["state"] in ("started", "paused"):
                self._transition(new_top, "resumed")
        return top

    def apply_configuration_change(self, changes):
        """配置变更 (phase8): 校验键/值, 同值无动作; 声明
        configChanges 覆盖全部变更键的 activity 自处理计数
        不重建; 其余同位重建新 instance_id, 保 saved_state/
        result 链/activity_results/栈位与状态类别, 旧实例
        destroyed。回 {handled, recreated} 组件名表。"""
        self._require_service("activity")
        self._check_perm()
        if not isinstance(changes, dict) or not changes:
            raise FrameworkError("bad-configuration-change")
        for key, val in changes.items():
            if key not in CONFIG_CHANGES:
                raise FrameworkError("bad-configuration-key:" + str(key))
            allowed = CONFIG_VALUES.get(key)
            if allowed is not None and val not in allowed:
                raise FrameworkError(
                    "bad-configuration-value:%s=%s" % (key, val))
            if key in ("density",) and (
                    not isinstance(val, int)
                    or isinstance(val, bool) or val <= 0):
                raise FrameworkError(
                    "bad-configuration-value:%s=%s" % (key, val))
            if key in ("font_scale",) and (
                    not isinstance(val, (int, float))
                    or isinstance(val, bool) or val <= 0):
                raise FrameworkError(
                    "bad-configuration-value:%s=%s" % (key, val))
            if key in ("locale", "screen_size") and (
                    not isinstance(val, str) or not val):
                raise FrameworkError(
                    "bad-configuration-value:%s=%s" % (key, val))
            # phase16: 数值 config 键非负整数 (swdp 须正)
            if key in ("mcc", "mnc", "keyboard", "navigation",
                       "touchscreen", "color_mode") and (
                    not isinstance(val, int)
                    or isinstance(val, bool) or val < 0):
                raise FrameworkError(
                    "bad-configuration-value:%s=%s" % (key, val))
            if key in ("smallest_screen_width_dp",
                       "screen_width_dp",
                       "screen_height_dp",
                       # phase23: 像素宽高同须正
                       "screen_width_px",
                       "screen_height_px") and (
                    not isinstance(val, int)
                    or isinstance(val, bool) or val <= 0):
                raise FrameworkError(
                    "bad-configuration-value:%s=%s" % (key, val))
            # phase23: minor_version 非负整数
            if key in ("minor_version",) and (
                    not isinstance(val, int)
                    or isinstance(val, bool) or val < 0):
                raise FrameworkError(
                    "bad-configuration-value:%s=%s" % (key, val))
            if key in ("locale_script", "locale_variant") and (
                    not isinstance(val, str)):
                raise FrameworkError(
                    "bad-configuration-value:%s=%s" % (key, val))
        changed = {k for k, v in changes.items()
                   if self.configuration.get(k) != v}
        if not changed:
            return {"handled": [], "recreated": []}
        self.configuration.update(changes)
        handled, recreated = [], []
        top = self.top_activity()
        for task in self.tasks:
            for idx, rec in enumerate(list(task["stack"])):
                if rec["state"] == "destroyed":
                    continue
                if changed <= set(rec.get("config_changes", [])):
                    rec["config_change_count"] = \
                        rec.get("config_change_count", 0) + 1
                    rec.setdefault("history", []).append(
                        "config-changed:"
                        + ",".join(sorted(changed)))
                    handled.append(rec["component"])
                    continue
                state = rec["state"]
                comp = next(
                    (c for c in self.packages.get(
                        rec["package"], {}).get("components", [])
                     if c["name"] == rec["component"]), {})
                proc = self._ensure_process(rec["package"])
                new = {"package": rec["package"],
                       "component": rec["component"],
                       "state": None, "pid": proc["pid"],
                       "launch_mode": rec.get("launch_mode",
                                              "standard"),
                       "new_intent_count":
                           rec.get("new_intent_count", 0),
                       "instance_id": self.next_activity_id,
                       "task_affinity": rec.get("task_affinity"),
                       "allow_task_reparenting": rec.get(
                           "allow_task_reparenting", False),
                       "activity_results":
                           rec.get("activity_results", []),
                       "result_request": rec.get("result_request"),
                       "result_code": rec.get(
                           "result_code", RESULT_CANCELED),
                       "result_data": rec.get("result_data"),
                       "config_changes": list(
                           comp.get("config_changes",
                                    rec.get("config_changes", []))),
                       "exclude_from_recents": rec.get(
                           "exclude_from_recents", False),
                       "auto_remove_from_recents": rec.get(
                           "auto_remove_from_recents", False),
                       "task_description": copy.deepcopy(
                           rec.get("task_description")),
                       "saved_state": rec.get("saved_state"),
                       "recreate_count":
                           rec.get("recreate_count", 0) + 1,
                       "config_change_count":
                           rec.get("config_change_count", 0),
                       "history": ["recreated:"
                                   + ",".join(sorted(changed))]}
                self.next_activity_id += 1
                # result caller 链指向旧实例时改指新实例
                for t2 in self.tasks:
                    for other in t2["stack"]:
                        req = other.get("result_request")
                        if req and req.get("caller_instance_id") \
                                == rec.get("instance_id"):
                            req["caller_instance_id"] = \
                                new["instance_id"]
                rec["state"] = "destroyed"
                rec.setdefault("history", []).append("destroyed")
                task["stack"][idx] = new
                path = {"resumed": ("created", "started",
                                    "resumed"),
                        "paused": ("created", "started",
                                   "resumed", "paused"),
                        "started": ("created", "started"),
                        "stopped": ("created", "started",
                                    "stopped"),
                        "created": ("created",)}.get(
                            state, ("created",))
                for st in path:
                    self._transition(new, st)
                recreated.append(rec["component"])
        return {"handled": handled, "recreated": recreated}

    def kill_process(self, package):
        """进程死亡 (phase7 扩): activity destroyed 且 result
        投递幸存 caller (同包 caller 已死计 dropped); started
        service 按 restart_mode: sticky/redeliver_intent 以新
        pid 重建 (restart_count+1, foreground 保留须重挂通知
        标记 foreground_pending), not_sticky 真删; bound-only
        实例与 bindings 随进程真删。"""
        proc = self.processes.get(package)
        if proc is None:
            raise FrameworkError("process-not-running:" + package)
        proc["state"] = "dead"
        # phase9: 动态 receiver/observer 进程面随死亡真删
        self.dynamic_receivers = {
            k: v for k, v in self.dynamic_receivers.items()
            if v["package"] != package}
        self.content_observers = {
            k: v for k, v in self.content_observers.items()
            if v["package"] != package}
        # phase13: 该包未消费 observer 通知入死亡重投队列
        # (不丢弃; 已消费不重投, 同名重注册时真重投)
        for note in self.provider_notifications:
            if note["package"] == package \
                    and not note.get("consumed"):
                note["redelivery_pending"] = True
        self._drop_pending_broadcasts(package)
        dead = []
        for task in self.tasks:
            for rec in task["stack"]:
                if rec["package"] == package \
                        and rec["state"] != "destroyed":
                    rec["state"] = "destroyed"
                    dead.append(rec)
        for rec in dead:
            self._deliver_activity_result(rec)
        prefix = package + "/"
        for key in list(self.running_services):
            if not key.startswith(prefix):
                continue
            rec = self.running_services[key]
            if rec.get("foreground"):
                # phase12: 进程死亡前台时长配额入账, 重建后
                # pending 重挂时承接累计
                self._accumulate_quota(rec)
                rec["foreground_since_ms"] = None
            if rec.get("started") and rec.get(
                    "restart_mode", "sticky") in (
                    "sticky", "redeliver_intent"):
                new_proc = self._ensure_process(package)
                rec["pid"] = new_proc["pid"]
                rec["bindings"] = {}
                rec["restart_count"] = \
                    rec.get("restart_count", 0) + 1
                rec["state"] = "started"
                rec["history"].append(
                    "restarted:" + rec.get("restart_mode", "sticky"))
                if rec.get("foreground"):
                    rec["foreground_pending"] = True
                    rec["foreground_deadline_ms"] = None
            else:
                self.running_services.pop(key, None)
                rec["state"] = "destroyed"
                rec["history"].append("destroyed")
        return proc["pid"]

    # ---------- service/receiver/provider 运行面 (phase2) ----------
    def _component(self, package, component, kind):
        pkg = self.packages.get(package)
        if pkg is None:
            raise FrameworkError("package-not-installed:" + package)
        if not pkg["enabled"]:
            raise FrameworkError("package-disabled:" + package)
        comp = next((c for c in pkg["components"]
                     if c["name"] == component), None)
        if comp is None or comp["kind"] != kind or not comp["enabled"]:
            raise FrameworkError("%s-not-found:%s" % (kind, component))
        return comp

    def load_package_dex(self, package, data):
        """包 DEX 内容解析并自动 define 进该包 app loader。"""
        if package not in self.packages:
            raise FrameworkError("package-not-installed:" + package)
        return self.app_loaders[package].load_dex(data)

    def _ensure_service(self, package, component):
        key = package + "/" + component
        rec = self.running_services.get(key)
        if rec is None:
            proc = self._ensure_process(package)
            rec = {"package": package, "component": component,
                   "state": "created", "pid": proc["pid"],
                   "start_count": 0, "started": False,
                   "bindings": {}, "history": ["created"],
                   "restart_mode": "sticky", "restart_count": 0,
                   "foreground": False, "notification": None,
                   "foreground_pending": False,
                   "foreground_deadline_ms": None,
                   "foreground_mount_deadline_ms": None}
            self.running_services[key] = rec
        rec.setdefault("started", rec["start_count"] > 0)
        rec.setdefault("bindings", {})
        rec.setdefault("restart_mode", "sticky")
        rec.setdefault("restart_count", 0)
        rec.setdefault("foreground", False)
        rec.setdefault("notification", None)
        rec.setdefault("foreground_pending", False)
        rec.setdefault("foreground_deadline_ms", None)
        rec.setdefault("foreground_mount_deadline_ms", None)
        return key, rec

    def _maybe_destroy_service(self, key, rec):
        if not rec.get("started") and not rec.get("bindings"):
            self.running_services.pop(key, None)
            rec["state"] = "destroyed"
            rec["history"].append("destroyed")
            return True
        rec["state"] = "started" if rec.get("started") else "bound"
        return False

    def start_service(self, package, component,
                      restart_mode=None,
                      expect_foreground_ms=None):
        """started service: 首启 created->started，重复 start 只
        递增 start_count (onStartCommand 语义)，不重建进程。
        bound-only 实例被 start 时转 started 不重建 (phase5)。
        restart_mode (phase7): sticky/not_sticky/redeliver_intent,
        进程死亡时据此重建或真删, 坏值响亮拒。"""
        self._require_service("activity")
        self._check_perm()
        self._component(package, component, "service")
        if restart_mode is not None \
                and restart_mode not in SERVICE_RESTART_MODES:
            raise FrameworkError(
                "bad-service-restart-mode:" + str(restart_mode))
        # phase10: startForegroundService 挂载窗口, 窗口内须
        # start_foreground_service 挂载, 到界 advance_time
        # 超时停服务登记 (kind=foreground-mount-timeout)
        if expect_foreground_ms is not None and (
                not isinstance(expect_foreground_ms, int)
                or isinstance(expect_foreground_ms, bool)
                or expect_foreground_ms <= 0):
            raise FrameworkError(
                "bad-foreground-mount-window:%s"
                % (expect_foreground_ms,))
        _key, rec = self._ensure_service(package, component)
        if restart_mode is not None:
            rec["restart_mode"] = restart_mode
        if not rec["started"]:
            rec["started"] = True
            rec["history"].append("started")
        rec["state"] = "started"
        rec["start_count"] += 1
        if expect_foreground_ms is not None \
                and not rec.get("foreground"):
            rec["foreground_mount_deadline_ms"] = (
                self.now_ms + expect_foreground_ms)
        return rec

    # phase12/13: 前台配额累计账 (同包同类型跨挂载累计;
    # phase13 段账滚动窗口: segments [[start,end],...] 只计
    # 窗口 [now-window, now] 重叠部分, 过期段真删)
    def _quota_entry(self, package, ftype):
        return self.foreground_quota_used.setdefault(
            package + "|" + str(ftype),
            {"used_ms": 0, "quota_ms":
             FOREGROUND_TYPE_QUOTA_MS.get(ftype),
             "window_ms": FOREGROUND_QUOTA_WINDOW_MS,
             "segments": []})

    def _quota_windowed_used(self, entry, quota):
        """窗口内用量单源: 剪过期段 (全过期真删, 部分过期
        截到窗口起点), used_ms 同步为窗口重叠和封顶配额。"""
        window = entry.get("window_ms") \
            or FOREGROUND_QUOTA_WINDOW_MS
        start = self.now_ms - window
        segments = []
        used = 0
        for seg in entry.get("segments", []):
            seg_start, seg_end = seg[0], seg[1]
            if seg_end <= start:
                continue
            seg_start = max(seg_start, start)
            if seg_end > seg_start:
                segments.append([seg_start, seg_end])
                used += seg_end - seg_start
        entry["segments"] = segments
        entry["window_ms"] = window
        if quota is not None:
            used = min(quota, used)
        entry["used_ms"] = used
        return used

    def _accumulate_quota(self, rec):
        """进行中前台时长入段账 (封顶配额), 起时重置到
        当前时刻防重复计; 无配额档不入账。"""
        since = rec.get("foreground_since_ms")
        quota = rec.get("foreground_quota_ms")
        if since is None or quota is None:
            return
        entry = self._quota_entry(rec["package"],
                                  rec.get("foreground_type"))
        entry["quota_ms"] = quota
        if rec.get("foreground_quota_window_ms"):
            entry["window_ms"] = \
                rec["foreground_quota_window_ms"]
        if self.now_ms > since:
            entry.setdefault("segments", []).append(
                [since, self.now_ms])
        self._quota_windowed_used(entry, quota)
        rec["foreground_since_ms"] = self.now_ms
        rec["foreground_quota_used_before_ms"] = entry["used_ms"]

    def foreground_quota(self, package, foreground_service_type):
        """配额查询 (phase12): used 含进行中时长, 无配额档
        quota/remaining 为 None 不冒充。"""
        if foreground_service_type not in FOREGROUND_SERVICE_TYPES:
            raise FrameworkError(
                "bad-foreground-service-type:%s"
                % (foreground_service_type,))
        entry = self.foreground_quota_used.get(
            package + "|" + foreground_service_type)
        quota = entry["quota_ms"] if entry else \
            FOREGROUND_TYPE_QUOTA_MS.get(foreground_service_type)
        # phase13: 窗口内用量 (过期段剪除) + 进行中时长
        # 同按窗口起点截断
        used = self._quota_windowed_used(entry, quota) \
            if entry else 0
        window = (entry.get("window_ms") if entry else None) \
            or FOREGROUND_QUOTA_WINDOW_MS
        for rec in self.running_services.values():
            if rec["package"] == package \
                    and rec.get("foreground") \
                    and rec.get("foreground_type") \
                    == foreground_service_type \
                    and rec.get("foreground_since_ms") is not None:
                used += max(0, self.now_ms - max(
                    rec["foreground_since_ms"],
                    self.now_ms - window))
        if quota is not None:
            used = min(quota, used)
        return {"package": package,
                "type": foreground_service_type,
                "quota_ms": quota, "used_ms": used,
                "remaining_ms": None if quota is None
                else max(0, quota - used)}

    def start_foreground_service(self, package, component,
                                 notification_id, title="",
                                 restart_mode=None,
                                 timeout_ms=None,
                                 foreground_service_type=None,
                                 quota_ms=None,
                                 quota_window_ms=None):
        """foreground service (phase7): started + 前台通知登记;
        notification_id 须正整数, 组件声明
        foreground_service_type 时记入通知面; 重复调用更新通知
        不重建。进程死亡 sticky 重建后 foreground_pending=True
        须再次调用本面重挂 (清 pending)。
        timeout_ms (phase9): 虚拟时钟 deadline, advance_time
        到界超时停服务; 缺省无 deadline 旧口径不变。"""
        if not isinstance(notification_id, int) \
                or isinstance(notification_id, bool) \
                or notification_id <= 0:
            raise FrameworkError(
                "bad-notification-id:%s" % (notification_id,))
        if timeout_ms is not None and (
                not isinstance(timeout_ms, int)
                or isinstance(timeout_ms, bool) or timeout_ms <= 0):
            raise FrameworkError(
                "bad-foreground-timeout:%s" % (timeout_ms,))
        if foreground_service_type is not None and \
                foreground_service_type \
                not in FOREGROUND_SERVICE_TYPES:
            raise FrameworkError(
                "bad-foreground-service-type:%s"
                % (foreground_service_type,))
        if quota_ms is not None and (
                not isinstance(quota_ms, int)
                or isinstance(quota_ms, bool) or quota_ms <= 0):
            raise FrameworkError(
                "bad-foreground-quota:%s" % (quota_ms,))
        if quota_window_ms is not None and (
                not isinstance(quota_window_ms, int)
                or isinstance(quota_window_ms, bool)
                or quota_window_ms <= 0):
            raise FrameworkError(
                "bad-foreground-quota-window:%s"
                % (quota_window_ms,))
        comp = self._component(package, component, "service")
        rec = self.start_service(package, component,
                                 restart_mode=restart_mode)
        # phase11: 前台类型权限面只登记 finding 不拒绝
        # (只放行); 生效类型=传入或 manifest 声明
        declared = comp.get("foreground_service_type")
        effective = foreground_service_type or declared
        type_perm = FOREGROUND_TYPE_PERMISSIONS.get(effective)
        type_held = type_perm is None or self._package_holds(
            package, type_perm)
        if foreground_service_type is not None \
                and declared is not None \
                and foreground_service_type != declared:
            self.foreground_findings.append({
                "kind": "foreground-type-not-declared",
                "package": package, "component": component,
                "declared_type": declared,
                "effective_type": effective,
                "at_ms": self.now_ms})
        if not self._package_holds(
                package, "android.permission.FOREGROUND_SERVICE"):
            self.foreground_findings.append({
                "kind": "foreground-permission-missing",
                "package": package, "component": component,
                "permission":
                    "android.permission.FOREGROUND_SERVICE",
                "effective_type": effective,
                "at_ms": self.now_ms})
        if type_perm is not None and not type_held:
            self.foreground_findings.append({
                "kind": "foreground-type-permission-missing",
                "package": package, "component": component,
                "permission": type_perm,
                "effective_type": effective,
                "at_ms": self.now_ms})
        # phase12: 配额分档——生效配额=显式 quota_ms 或类型
        # 默认档 (data_sync/media_projection 6h, 其余无档);
        # 重复挂载先把进行中时长入账再承接累计, 耗尽只登记
        # finding 不拒绝 (只放行), advance_time 配额超时
        if rec.get("foreground"):
            self._accumulate_quota(rec)
        quota = quota_ms if quota_ms is not None else \
            FOREGROUND_TYPE_QUOTA_MS.get(effective)
        used_before = 0
        if quota is not None:
            entry = self._quota_entry(package, effective)
            entry["quota_ms"] = quota
            if quota_window_ms is not None:
                entry["window_ms"] = quota_window_ms
            # phase13: 挂载前先按滚动窗口剪过期段, 窗口
            # 滚过后耗尽解除不误报 exhausted
            used_before = self._quota_windowed_used(entry, quota)
            if used_before >= quota:
                self.foreground_findings.append({
                    "kind": "foreground-quota-exhausted",
                    "package": package, "component": component,
                    "effective_type": effective,
                    "quota_ms": quota, "used_ms": used_before,
                    "at_ms": self.now_ms})
        rec["foreground"] = True
        rec["foreground_pending"] = False
        rec["foreground_mount_deadline_ms"] = None
        rec["foreground_deadline_ms"] = (
            None if timeout_ms is None
            else self.now_ms + timeout_ms)
        rec["foreground_type"] = effective
        rec["foreground_since_ms"] = self.now_ms
        rec["foreground_quota_ms"] = quota
        rec["foreground_quota_window_ms"] = quota_window_ms
        rec["foreground_quota_used_before_ms"] = used_before
        rec["notification"] = {
            "id": notification_id, "title": str(title),
            "type": effective, "declared_type": declared,
            "type_permission": type_perm,
            "type_permission_held": type_held,
            "quota_ms": quota, "quota_used_ms": used_before}
        rec["history"].append("foreground:%d" % notification_id)
        return rec

    def stop_foreground_service(self, package, component,
                                remove_notification=True):
        """stopForeground (phase7): 摘前台面, service 本体
        started 面不变; 未运行/非前台回 False。"""
        key = package + "/" + component
        rec = self.running_services.get(key)
        if rec is None or not rec.get("foreground"):
            return False
        self._accumulate_quota(rec)   # phase12 配额入账
        rec["foreground_since_ms"] = None
        rec["foreground"] = False
        rec["foreground_pending"] = False
        rec["foreground_deadline_ms"] = None
        rec["foreground_mount_deadline_ms"] = None
        if remove_notification:
            rec["notification"] = None
        rec["history"].append("foreground-stopped")
        return True

    def advance_time(self, ms):
        """虚拟时钟推进 (phase9): foreground deadline 到界的
        service 超时——摘前台/通知、停 started 面、无 binding
        真删, 登记 foreground_timeouts; 回本轮超时表。
        无 deadline 的 foreground 不受影响。"""
        if not isinstance(ms, int) or isinstance(ms, bool) \
                or ms < 0:
            raise FrameworkError("bad-advance-time:%s" % (ms,))
        self.now_ms += ms
        timed_out = []
        for key in sorted(list(self.running_services)):
            rec = self.running_services.get(key)
            if rec is None:
                continue
            # phase10: 挂载窗口到界仍未 foreground -> 超时
            mount_deadline = rec.get(
                "foreground_mount_deadline_ms")
            if mount_deadline is not None \
                    and mount_deadline <= self.now_ms \
                    and not rec.get("foreground"):
                rec["foreground_mount_deadline_ms"] = None
                rec["started"] = False
                rec["history"].append("foreground-mount-timeout")
                entry = {"package": rec["package"],
                         "component": rec["component"],
                         "deadline_ms": mount_deadline,
                         "at_ms": self.now_ms,
                         "kind": "foreground-mount-timeout"}
                self.foreground_timeouts.append(entry)
                timed_out.append(entry)
                self._maybe_destroy_service(key, rec)
                continue
            if not rec.get("foreground"):
                continue
            deadline = rec.get("foreground_deadline_ms")
            # phase12: 配额 deadline=起时+剩余配额, 与显式
            # timeout 取早, 配额先到登记 quota-timeout
            quota_deadline = None
            if rec.get("foreground_quota_ms") is not None \
                    and rec.get("foreground_since_ms") is not None:
                quota_deadline = rec["foreground_since_ms"] \
                    + max(0, rec["foreground_quota_ms"]
                          - rec.get(
                              "foreground_quota_used_before_ms",
                              0))
            kind = "foreground-timeout"
            if quota_deadline is not None \
                    and quota_deadline <= self.now_ms \
                    and (deadline is None
                         or quota_deadline <= deadline):
                deadline = quota_deadline
                kind = "foreground-quota-timeout"
            if deadline is None or deadline > self.now_ms:
                continue
            self._accumulate_quota(rec)
            rec["foreground_since_ms"] = None
            rec["foreground"] = False
            rec["foreground_pending"] = False
            rec["foreground_deadline_ms"] = None
            rec["notification"] = None
            rec["started"] = False
            rec["history"].append(kind)
            entry = {"package": rec["package"],
                     "component": rec["component"],
                     "deadline_ms": deadline,
                     "at_ms": self.now_ms,
                     "kind": kind}
            self.foreground_timeouts.append(entry)
            timed_out.append(entry)
            self._maybe_destroy_service(key, rec)
        return timed_out

    def stop_service(self, package, component):
        """停 started 面: 有 binding 时实例保留至末次 unbind;
        bound-only/不存在回 False (phase5)。"""
        key = package + "/" + component
        rec = self.running_services.get(key)
        if rec is None or not rec.get("started", True):
            return False
        if rec.get("foreground"):
            self._accumulate_quota(rec)   # phase12 配额入账
            rec["foreground_since_ms"] = None
        rec["started"] = False
        rec["foreground"] = False
        rec["foreground_pending"] = False
        rec["foreground_deadline_ms"] = None
        rec["foreground_mount_deadline_ms"] = None
        rec["notification"] = None
        rec["history"].append("stopped")
        self._maybe_destroy_service(key, rec)
        return True

    def bind_service(self, package, component, client,
                     auto_create=True):
        """bound service (phase5): client 绑定计数, 同 client 重复
        bind 计数不重建; auto_create=False 且未运行回 None。"""
        self._require_service("activity")
        self._check_perm()
        self._component(package, component, "service")
        if not client:
            raise FrameworkError("bad-service-client")
        key = package + "/" + component
        if key not in self.running_services and not auto_create:
            return None
        _key, rec = self._ensure_service(package, component)
        if client not in rec["bindings"]:
            rec["history"].append("bound:" + str(client))
        rec["bindings"][client] = rec["bindings"].get(client, 0) + 1
        if not rec["started"]:
            rec["state"] = "bound"
        return rec

    def unbind_service(self, package, component, client):
        """解绑: 未知 client/未运行回 False; 末次解绑且非 started
        时销毁实例真删。"""
        key = package + "/" + component
        rec = self.running_services.get(key)
        if rec is None or client not in rec.get("bindings", {}):
            return False
        rec["bindings"][client] -= 1
        if rec["bindings"][client] == 0:
            del rec["bindings"][client]
            rec["history"].append("unbound:" + str(client))
        self._maybe_destroy_service(key, rec)
        return True

    def _package_holds(self, package, permission):
        if permission is None:
            return True
        pkg = self.packages.get(package)
        return bool(pkg and permission in pkg.get(
            "permissions", []))

    def _receivers(self, action, package=None,
                   sender_package=None, receiver_permission=None):
        """phase8: sender 缺省=系统面全投递旧口径; 显式 sender
        时跨包非导出 receiver 跳过, receiver permission 须
        sender 持有, receiver_permission 须接收包持有;
        跳过登记 broadcast_blocked 不冒充投递。"""
        if sender_package is not None \
                and sender_package not in self.packages:
            raise FrameworkError(
                "sender-package-not-installed:" + sender_package)
        hits = []
        for pkg_name in sorted(self.packages):
            if package is not None and pkg_name != package:
                continue
            pkg = self.packages[pkg_name]
            if not pkg["enabled"]:
                continue
            # phase9: manifest receiver + 本包动态 receiver 同面
            candidates = list(pkg["components"]) + [
                rec for rec in self.dynamic_receivers.values()
                if rec["package"] == pkg_name]
            for comp in candidates:
                if comp["kind"] != "receiver" \
                        or not comp["enabled"] \
                        or action not in comp["actions"]:
                    continue
                reason = None
                if sender_package is not None \
                        and sender_package != pkg_name \
                        and not comp.get("exported", True):
                    reason = "not-exported"
                elif sender_package is not None \
                        and not self._package_holds(
                            sender_package, comp.get("permission")):
                    reason = "permission"
                elif receiver_permission is not None \
                        and not self._package_holds(
                            pkg_name, receiver_permission):
                    reason = "receiver-permission"
                if reason:
                    self._check_perm()
                    self.broadcast_blocked.append({
                        "action": action, "package": pkg_name,
                        "component": comp["name"],
                        "sender_package": sender_package,
                        "reason": reason})
                    continue
                hits.append((pkg_name, comp))
        return hits

    def _deliver_broadcast(self, action, pkg_name, comp, extras,
                           ordered, sticky=False, result=None,
                           result_code=0, result_data=None,
                           result_receiver=False,
                           result_extras=None):
        proc = self._ensure_process(pkg_name)
        rec = {"action": action, "package": pkg_name,
               "component": comp["name"], "pid": proc["pid"],
               "priority": comp.get("priority", 0),
               "extras": dict(extras) if extras else {},
               "ordered": bool(ordered), "sticky": bool(sticky),
               "dynamic": bool(comp.get("dynamic")),
               "result": result,
               # phase10: 有序链结果面 (投递时所见值)
               "result_code": result_code,
               "result_data": result_data,
               # phase11: 投递时所见 result extras 快照
               "result_extras": copy.deepcopy(result_extras)
               if result_extras else {},
               "result_receiver": bool(result_receiver),
               "pending_token": None}
        self.broadcast_log.append(rec)
        return rec

    def _drop_pending_broadcasts(self, package):
        """phase10: pending 所属进程死亡/卸载真删计数。"""
        dead = [tok for tok, st in self.pending_broadcasts.items()
                if st["owner_package"] == package]
        for tok in dead:
            del self.pending_broadcasts[tok]
        self.dropped_pending_broadcasts += len(dead)
        return len(dead)

    def _run_ordered_chain(self, state):
        """phase10: 有序链执行至 abort/goAsync/链尾; 链尾
        (含 abort/无 receiver) 投递 result receiver 收最终
        结果。state 含剩余 hits/结果面/extras/result_receiver。"""
        deliveries = []
        while state["hits"]:
            pkg_name, comp = state["hits"].pop(0)
            rec = self._deliver_broadcast(
                state["action"], pkg_name, comp, state["extras"],
                ordered=True, result=state["result"],
                result_code=state["result_code"],
                result_data=state["result_data"],
                result_extras=state.get("result_extras"))
            deliveries.append(rec)
            if comp.get("set_result_code") is not None:
                state["result_code"] = comp["set_result_code"]
            if comp.get("set_result_data") is not None:
                state["result_data"] = comp["set_result_data"]
            # phase11: setResultExtras 替换沿链 (abort 前亦生效)
            if comp.get("set_result_extras") is not None:
                state["result_extras"] = copy.deepcopy(
                    comp["set_result_extras"])
            if comp.get("abort_broadcast"):
                rec["aborted"] = True
                state["hits"] = []
                break
            if comp.get("go_async"):
                token = "pend-%d" % self.next_pending_broadcast
                self.next_pending_broadcast += 1
                state["owner_package"] = pkg_name
                self.pending_broadcasts[token] = state
                rec["pending_token"] = token
                return deliveries
        if state.get("result_receiver") is not None:
            pkg_name, comp = state["result_receiver"]
            deliveries.append(self._deliver_broadcast(
                state["action"], pkg_name, comp, state["extras"],
                ordered=True, result=state["result"],
                result_code=state["result_code"],
                result_data=state["result_data"],
                result_receiver=True,
                result_extras=state.get("result_extras")))
        return deliveries

    def finish_pending_broadcast(self, token, result_code=None,
                                 result_data=None, abort=False,
                                 result_extras=None):
        """PendingResult.finish (phase10): goAsync 暂停的有序
        链续投; 可回写 result_code/data, abort=True 跳过余
        receiver 只投 result receiver。未知/重复 token 拒。"""
        self._check_perm()
        if result_code is not None and (
                not isinstance(result_code, int)
                or isinstance(result_code, bool)):
            raise FrameworkError(
                "bad-broadcast-result:%s" % (result_code,))
        if result_data is not None \
                and not isinstance(result_data, str):
            raise FrameworkError(
                "bad-broadcast-result:%s" % (result_data,))
        if result_extras is not None \
                and not _valid_extras(result_extras):
            raise FrameworkError(
                "bad-broadcast-result:%s" % (result_extras,))
        state = self.pending_broadcasts.pop(token, None)
        if state is None:
            raise FrameworkError(
                "pending-broadcast-not-found:" + str(token))
        if result_code is not None:
            state["result_code"] = result_code
        if result_data is not None:
            state["result_data"] = result_data
        if result_extras is not None:
            state["result_extras"] = copy.deepcopy(result_extras)
        if abort:
            state["hits"] = []
        return self._run_ordered_chain(state)

    def send_broadcast(self, action, package=None, extras=None,
                       sender_package=None,
                       receiver_permission=None):
        """广播投递到 enabled receiver (action 命中)，逐个拉起
        进程并记投递账；无接收者回空表不冒充已投递。
        sender/receiver_permission 过滤见 _receivers (phase8)。"""
        self._require_service("activity")
        self._check_perm()
        return [self._deliver_broadcast(action, pkg_name, comp,
                                         extras, ordered=False)
                for pkg_name, comp in self._receivers(
                    action, package, sender_package,
                    receiver_permission)]

    def send_ordered_broadcast(self, action, package=None,
                               extras=None, initial_result=None,
                               sender_package=None,
                               receiver_permission=None,
                               initial_result_code=0,
                               initial_result_data=None,
                               result_receiver=None,
                               initial_result_extras=None):
        """有序广播 (phase5/10): priority 降序逐个投递,
        receiver set_result_code/data 沿链回写, abort 中止余
        链; go_async receiver 后链暂停登记 pending, 经
        finish_pending_broadcast 续投。result_receiver=
        (package, component) 链尾 (含 abort/无 receiver) 收
        最终结果, 投递前校验坏形拒不半投递。"""
        self._require_service("activity")
        self._check_perm()
        if not isinstance(initial_result_code, int) \
                or isinstance(initial_result_code, bool) \
                or (initial_result_data is not None
                    and not isinstance(initial_result_data, str)) \
                or (initial_result_extras is not None
                    and not _valid_extras(initial_result_extras)):
            raise FrameworkError(
                "bad-broadcast-result:%s" % (initial_result_code,))
        final = None
        if result_receiver is not None:
            if not isinstance(result_receiver, (list, tuple)) \
                    or len(result_receiver) != 2:
                raise FrameworkError(
                    "bad-result-receiver:%s" % (result_receiver,))
            comp = self._component(result_receiver[0],
                                   result_receiver[1], "receiver")
            final = (result_receiver[0], comp)
        hits = sorted(self._receivers(
            action, package, sender_package, receiver_permission),
                      key=lambda hit: (-hit[1].get("priority", 0),
                                       hit[0], hit[1]["name"]))
        state = {"action": action, "hits": list(hits),
                 "extras": extras, "result": initial_result,
                 "result_code": initial_result_code,
                 "result_data": initial_result_data,
                 "result_extras": copy.deepcopy(
                     initial_result_extras)
                 if initial_result_extras else {},
                 "result_receiver": final,
                 "owner_package": None}
        return self._run_ordered_chain(state)

    def send_sticky_broadcast(self, action, extras=None,
                              sender_package=None,
                              receiver_permission=None):
        """粘性广播 (phase5): 存档后投递当前 receiver; 后装包
        receiver 安装时立即补投; remove 后不再补投。"""
        self._require_service("activity")
        self._check_perm()
        self.sticky_broadcasts[action] = {
            "action": action,
            "extras": dict(extras) if extras else {},
            "sender_package": sender_package,
            "receiver_permission": receiver_permission}
        return [self._deliver_broadcast(action, pkg_name, comp,
                                         extras, ordered=False,
                                         sticky=True)
                for pkg_name, comp in self._receivers(
                    action, None, sender_package,
                    receiver_permission)]

    def get_sticky_broadcast(self, action):
        rec = self.sticky_broadcasts.get(action)
        return dict(rec) if rec is not None else None

    def remove_sticky_broadcast(self, action):
        return self.sticky_broadcasts.pop(action, None) is not None

    # phase9: 动态注册 receiver (进程面)
    def register_receiver(self, package, receiver_id, actions,
                          exported=None, permission=None,
                          priority=0, abort_broadcast=False,
                          set_result_code=None,
                          set_result_data=None, go_async=False,
                          set_result_extras=None):
        """registerReceiver (phase9): exported 须显式 bool
        (Android 13+ 运行时 receiver 口径), actions 非空;
        同包同名重复拒。注册即补投匹配 sticky (同
        exported/permission 过滤)。回 token, unregister 真删;
        进程死亡/卸载连带真删, 不入 persist。"""
        self._require_service("activity")
        self._check_perm()
        if package not in self.packages:
            raise FrameworkError(
                "package-not-installed:" + str(package))
        if not isinstance(exported, bool):
            raise FrameworkError(
                "dynamic-receiver-exported-required:"
                + str(receiver_id))
        if not isinstance(receiver_id, str) or not receiver_id \
                or not isinstance(actions, (list, tuple)) \
                or not actions or any(
                    not isinstance(a, str) or not a
                    for a in actions):
            raise FrameworkError(
                "bad-dynamic-receiver-actions:" + str(receiver_id))
        if permission is not None and (
                not isinstance(permission, str) or not permission
                or any(ch.isspace() for ch in permission)):
            raise FrameworkError(
                "bad-component-permission:" + receiver_id)
        if not isinstance(priority, int) \
                or isinstance(priority, bool) \
                or not -1000 <= priority <= 1000:
            raise FrameworkError("bad-receiver-priority")
        # phase10: 动态 receiver abort/结果回写/goAsync 同
        # manifest opts 口径校验
        if not isinstance(abort_broadcast, bool) \
                or not isinstance(go_async, bool) \
                or (set_result_code is not None and (
                    not isinstance(set_result_code, int)
                    or isinstance(set_result_code, bool))) \
                or (set_result_data is not None
                    and not isinstance(set_result_data, str)) \
                or (set_result_extras is not None
                    and not _valid_extras(set_result_extras)):
            raise FrameworkError(
                "bad-receiver-result:" + receiver_id)
        if any(rec["package"] == package
               and rec["name"] == receiver_id
               for rec in self.dynamic_receivers.values()):
            raise FrameworkError(
                "dynamic-receiver-duplicate:" + receiver_id)
        token = "dyn-%d" % self.next_dynamic_receiver
        self.next_dynamic_receiver += 1
        rec = {"kind": "receiver", "name": receiver_id,
               "package": package, "actions": list(actions),
               "enabled": True, "exported": exported,
               "permission": permission, "priority": priority,
               "abort_broadcast": abort_broadcast,
               "set_result_code": set_result_code,
               "set_result_data": set_result_data,
               "set_result_extras": copy.deepcopy(
                   set_result_extras),
               "go_async": go_async, "dynamic": True,
               "token": token}
        self.dynamic_receivers[token] = rec
        self._ensure_process(package)
        for sticky in self.sticky_broadcasts.values():
            if sticky["action"] not in rec["actions"]:
                continue
            sender = sticky.get("sender_package")
            if sender is not None and sender != package \
                    and not exported:
                continue
            if sender is not None and not self._package_holds(
                    sender, permission):
                continue
            if not self._package_holds(
                    package, sticky.get("receiver_permission")):
                continue
            self._deliver_broadcast(
                sticky["action"], package, rec,
                sticky.get("extras"), ordered=False, sticky=True)
        return token

    def unregister_receiver(self, token):
        return self.dynamic_receivers.pop(token, None) is not None

    def _provider_store(self, package, component):
        self._component(package, component, "provider")
        key = package + "/" + component
        return self.provider_rows.setdefault(
            key, {"next_id": 1, "rows": []})

    def provider_insert(self, package, component, row):
        self._check_perm()
        store = self._provider_store(package, component)
        rec = dict(row)
        rec["_id"] = store["next_id"]
        store["next_id"] += 1
        store["rows"].append(rec)
        return rec["_id"]

    def provider_query(self, package, component):
        store = self._provider_store(package, component)
        return [dict(r) for r in store["rows"]]

    def provider_delete(self, package, component, row_id=None):
        """删一行 (row_id) 或全清 (None)；回实际删除数。"""
        store = self._provider_store(package, component)
        if row_id is None:
            count = len(store["rows"])
            store["rows"] = []
            return count
        before = len(store["rows"])
        store["rows"] = [r for r in store["rows"]
                         if r["_id"] != row_id]
        return before - len(store["rows"])

    def provider_update(self, package, component, values,
                        row_id=None):
        """更新一行/全部 (phase5); _id 不可改, 回实际更新数。"""
        self._check_perm()
        if "_id" in values:
            raise FrameworkError("provider-id-immutable")
        store = self._provider_store(package, component)
        count = 0
        for row in store["rows"]:
            if row_id is None or row["_id"] == row_id:
                row.update(values)
                count += 1
        return count

    # phase8: provider exported/permission/grant/batch
    def _provider_access(self, target, caller_package, mode):
        """caller 缺省=系统/旧口径放行; 同包放行; 跨包须
        exported 且持有 read/write permission, 或有覆盖该
        URI 的 grant (collection grant 覆盖 item)。"""
        if caller_package is None \
                or caller_package == target["package"]:
            return True
        if caller_package not in self.packages:
            raise FrameworkError(
                "caller-package-not-installed:" + caller_package)
        self._check_perm()
        pkg = self.packages[target["package"]]
        comp = next(c for c in pkg["components"]
                    if c["name"] == target["component"])
        uri = "content://%s/%s" % (target["authority"],
                                   target["path"])
        if target["row_id"] is not None:
            uri += "/%d" % target["row_id"]
        for grant in self.uri_grants:
            if grant["to_package"] == caller_package \
                    and grant["mode"] == mode and (
                        grant["uri"] == uri
                        or uri.startswith(
                            grant["uri"].rstrip("/") + "/")):
                return True
        if not comp.get("exported", True):
            raise FrameworkError(
                "provider-not-exported:" + target["authority"])
        need = comp.get(mode + "_permission") or comp.get(
            "permission")
        if need and not self._package_holds(caller_package, need):
            raise FrameworkError(
                "provider-permission-denied:" + need)
        return True

    def grant_uri_permission(self, uri, to_package, mode):
        """grantUriPermission (phase8): provider 须声明
        grant_uri_permissions; mode read/write; 重复授权幂等。"""
        if mode not in ("read", "write"):
            raise FrameworkError("bad-uri-grant-mode:" + str(mode))
        if to_package not in self.packages:
            raise FrameworkError(
                "grant-package-not-installed:" + to_package)
        target = self.resolve_provider_uri(uri)
        comp = next(c for c in self.packages[
            target["package"]]["components"]
            if c["name"] == target["component"])
        if not comp.get("grant_uri_permissions"):
            raise FrameworkError(
                "provider-grant-not-allowed:"
                + target["authority"])
        self._check_perm()
        rec = {"uri": uri, "to_package": to_package, "mode": mode}
        if rec not in self.uri_grants:
            self.uri_grants.append(rec)
        return True

    def revoke_uri_permission(self, uri, to_package, mode):
        if mode not in ("read", "write"):
            raise FrameworkError("bad-uri-grant-mode:" + str(mode))
        rec = {"uri": uri, "to_package": to_package, "mode": mode}
        if rec in self.uri_grants:
            self.uri_grants.remove(rec)
            return True
        return False

    def provider_apply_batch(self, ops, caller_package=None):
        """applyBatch (phase8): ops=[(insert|update|delete, uri,
        values)] 原子应用, 任一坏 op 整批回滚 provider_rows
        与 grants 不半应用; 回逐 op 结果表。"""
        if not isinstance(ops, (list, tuple)) or not ops:
            raise FrameworkError("bad-provider-batch")
        for op in ops:
            if not isinstance(op, (list, tuple)) or len(op) != 3 \
                    or op[0] not in ("insert", "update", "delete"):
                raise FrameworkError(
                    "bad-provider-batch-op:%s" % (op,))
        snapshot = copy.deepcopy(self.provider_rows)
        grants = copy.deepcopy(self.uri_grants)
        results = []
        # phase9: batch 通知延迟到整批成功才发, 回滚不发
        self._deferred_notifications = []
        try:
            for kind, uri, values in ops:
                if kind == "insert":
                    results.append(self.provider_insert_uri(
                        uri, values, caller_package=caller_package))
                elif kind == "update":
                    results.append(self.provider_update_uri(
                        uri, values, caller_package=caller_package))
                else:
                    results.append(self.provider_delete_uri(
                        uri, caller_package=caller_package))
        except Exception:
            self.provider_rows = snapshot
            self.uri_grants = grants
            self._deferred_notifications = None
            raise
        self.provider_notifications.extend(
            self._deferred_notifications)
        self._deferred_notifications = None
        return results

    # phase5: provider authority/URI 路由
    def resolve_provider_uri(self, uri):
        """content://authority/path[/id] -> provider 组件; 坏
        scheme/未知 authority/禁用响亮拒。末段纯数字为 item id。"""
        if not isinstance(uri, str) \
                or not uri.startswith("content://"):
            raise FrameworkError("bad-provider-uri:" + str(uri))
        rest = uri[len("content://"):]
        authority, _, path = rest.partition("/")
        if not authority:
            raise FrameworkError("bad-provider-uri:" + uri)
        segments = [s for s in path.split("/") if s]
        for pkg_name in sorted(self.packages):
            pkg = self.packages[pkg_name]
            for comp in pkg["components"]:
                if comp["kind"] == "provider" \
                        and authority in comp.get("authorities", []):
                    if not pkg["enabled"] or not comp["enabled"]:
                        raise FrameworkError(
                            "provider-disabled:" + authority)
                    row_id = None
                    if segments and segments[-1].isdigit():
                        row_id = int(segments[-1])
                        segments = segments[:-1]
                    return {"package": pkg_name,
                            "component": comp["name"],
                            "authority": authority,
                            "path": "/".join(segments),
                            "row_id": row_id}
        raise FrameworkError("provider-authority-not-found:" + authority)

    def provider_insert_uri(self, uri, row, caller_package=None):
        target = self.resolve_provider_uri(uri)
        self._provider_access(target, caller_package, "write")
        if target["row_id"] is not None:
            raise FrameworkError("provider-insert-item-uri:" + uri)
        row_id = self.provider_insert(target["package"],
                                      target["component"], row)
        base = uri.rstrip("/")
        item_uri = "%s/%d" % (base, row_id)
        self._notify_provider_change(base, "insert",
                                     caller_package)
        return item_uri

    def provider_query_uri(self, uri, caller_package=None):
        target = self.resolve_provider_uri(uri)
        self._provider_access(target, caller_package, "read")
        rows = self.provider_query(target["package"],
                                   target["component"])
        if target["row_id"] is not None:
            rows = [r for r in rows if r["_id"] == target["row_id"]]
        return rows

    def provider_update_uri(self, uri, values,
                            caller_package=None):
        target = self.resolve_provider_uri(uri)
        self._provider_access(target, caller_package, "write")
        count = self.provider_update(target["package"],
                                     target["component"], values,
                                     target["row_id"])
        if count:
            self._notify_provider_change(uri.rstrip("/"), "update",
                                         caller_package)
        return count

    def provider_delete_uri(self, uri, caller_package=None):
        target = self.resolve_provider_uri(uri)
        self._provider_access(target, caller_package, "write")
        count = self.provider_delete(target["package"],
                                     target["component"],
                                     target["row_id"])
        if count:
            self._notify_provider_change(uri.rstrip("/"), "delete",
                                         caller_package)
        return count

    # phase9: ContentObserver + provider call
    def register_content_observer(self, uri, package, observer_id,
                                  notify_for_descendants=False,
                                  deliver_self_notifications=False):
        """registerContentObserver (phase9): uri 须可路由,
        同包同名重复拒; 回 token。进程面: 死亡/卸载真删,
        不入 persist (通知账入 persist)。"""
        self._check_perm()
        if package not in self.packages:
            raise FrameworkError(
                "package-not-installed:" + str(package))
        if not isinstance(observer_id, str) or not observer_id \
                or not isinstance(notify_for_descendants, bool) \
                or not isinstance(deliver_self_notifications,
                                  bool):
            raise FrameworkError(
                "bad-content-observer:" + str(observer_id))
        self.resolve_provider_uri(uri)
        if any(rec["package"] == package
               and rec["name"] == observer_id
               for rec in self.content_observers.values()):
            raise FrameworkError(
                "content-observer-duplicate:" + observer_id)
        token = "obs-%d" % self.next_content_observer
        self.next_content_observer += 1
        self.content_observers[token] = {
            "token": token, "uri": uri.rstrip("/"),
            "package": package, "name": observer_id,
            "notify_for_descendants": notify_for_descendants,
            # phase10: ContentObserver self-change 面
            "deliver_self_notifications":
                deliver_self_notifications}
        # phase13: 同包同名重注册触发死亡队列真重投 (异名
        # 不冒领); 重投只计数标账, poll 排空口径不变
        for note in self.provider_notifications:
            if note["package"] == package \
                    and note["observer"] == observer_id \
                    and note.get("redelivery_pending"):
                note["redelivery_pending"] = False
                note["redeliveries"] = \
                    note.get("redeliveries", 0) + 1
        return token

    def unregister_content_observer(self, token):
        return self.content_observers.pop(token, None) is not None

    def _notify_provider_change(self, uri, op,
                                caller_package=None):
        """通知匹配 (phase9): 精确 URI; item 变更通知其
        collection observer; 其余 descendant 变更须注册时
        notify_for_descendants。batch 内延迟整批成功才发。"""
        sink = self._deferred_notifications \
            if self._deferred_notifications is not None \
            else self.provider_notifications
        parent, _, last = uri.rpartition("/")
        # phase12: 跨进程投递账——provider 包单源解析,
        # observer 包不同即 cross_process
        try:
            provider_package = self.resolve_provider_uri(
                uri)["package"]
        except FrameworkError:
            provider_package = None
        for rec in self.content_observers.values():
            # phase10: 变更包自身 observer 默认不收 self-change,
            # deliver_self_notifications 声明者收; 系统面
            # (caller None) 全通知
            if caller_package is not None \
                    and rec["package"] == caller_package \
                    and not rec.get(
                        "deliver_self_notifications"):
                continue
            obs_uri = rec["uri"]
            if uri == obs_uri \
                    or (last.isdigit() and parent == obs_uri) \
                    or (rec["notify_for_descendants"]
                        and uri.startswith(obs_uri + "/")):
                # phase12: batch 内同 observer/uri/op 通知合并
                # 计数 (跨进程投递去重); batch 外逐事件投递
                # 旧口径不变, 不同 uri 不合并
                prior = next(
                    (n for n in sink
                     if n["observer"] == rec["name"]
                     and n["package"] == rec["package"]
                     and n["uri"] == uri and n["op"] == op
                     and n["at_ms"] == self.now_ms
                     and not n.get("consumed")), None) \
                    if self._deferred_notifications is not None \
                    else None
                if prior is not None:
                    prior["coalesced_count"] = \
                        prior.get("coalesced_count", 1) + 1
                    continue
                sink.append({
                    "observer": rec["name"],
                    "package": rec["package"], "uri": uri,
                    "op": op, "at_ms": self.now_ms,
                    "provider_package": provider_package,
                    "cross_process":
                        provider_package is not None
                        and rec["package"] != provider_package,
                    "coalesced_count": 1, "consumed": False,
                    # phase13: 死亡重投账 (未消费死亡入队,
                    # 同名重注册真重投计数)
                    "redeliveries": 0,
                    "redelivery_pending": False})

    def poll_content_notifications(self, package):
        """跨进程收件箱排空 (phase12): 回该包未消费 observer
        通知副本并真标 consumed, 二次 poll 空。"""
        self._check_perm()
        if package not in self.packages:
            raise FrameworkError(
                "package-not-installed:" + str(package))
        out = []
        for note in self.provider_notifications:
            if note["package"] == package \
                    and not note.get("consumed"):
                note["consumed"] = True
                out.append(copy.deepcopy(note))
        return out

    def provider_call(self, uri, method, arg=None,
                      caller_package=None):
        """ContentProvider.call (phase9/11): 方法须组件
        call_methods 声明, 未声明响亮拒; 访问面 read
        (写 op handler 走 write 面)。phase11: call_handlers
        声明式 op 对 provider_rows 真执行 (count/insert/get/
        delete/echo/constant, 写面通知 observer), 无 handler
        维持登记 ok executed=False 不冒充执行。"""
        target = self.resolve_provider_uri(uri)
        comp = next(c for c in self.packages[
            target["package"]]["components"]
            if c["name"] == target["component"])
        if method not in comp.get("call_methods", []):
            raise FrameworkError(
                "provider-call-method-not-found:" + str(method))
        handler = comp.get("call_handlers", {}).get(method)
        op = handler.get("op") if handler else None
        self._provider_access(
            target, caller_package,
            "write" if op in ("insert_row", "delete_row")
            else "read")
        self._check_perm()
        result, executed = "ok", False
        if handler is not None:
            executed = True
            store = self._provider_store(target["package"],
                                         target["component"])
            if op == "count_rows":
                result = len(store["rows"])
            elif op == "insert_row":
                if not isinstance(arg, dict) or not arg \
                        or "_id" in arg:
                    raise FrameworkError(
                        "provider-call-bad-arg:" + str(method))
                result = self.provider_insert(
                    target["package"], target["component"],
                    copy.deepcopy(arg))
                self._notify_provider_change(
                    uri.rstrip("/") + "/" + str(result),
                    "insert", caller_package)
            elif op == "get_row":
                if not isinstance(arg, dict) or not isinstance(
                        arg.get("id"), int) or isinstance(
                        arg.get("id"), bool):
                    raise FrameworkError(
                        "provider-call-bad-arg:" + str(method))
                row = next((r for r in store["rows"]
                            if r["_id"] == arg["id"]), None)
                result = copy.deepcopy(row) if row else None
            elif op == "delete_row":
                if arg is None or arg == {}:
                    row_id = None
                elif isinstance(arg, dict) and isinstance(
                        arg.get("id"), int) and not isinstance(
                        arg.get("id"), bool):
                    row_id = arg["id"]
                else:
                    raise FrameworkError(
                        "provider-call-bad-arg:" + str(method))
                result = self.provider_delete(
                    target["package"], target["component"], row_id)
                if result:
                    self._notify_provider_change(
                        uri, "delete", caller_package)
            elif op == "echo_arg":
                result = copy.deepcopy(arg)
            elif op == "constant":
                result = copy.deepcopy(handler.get("value"))
        rec = {"uri": uri, "method": method,
               "arg": copy.deepcopy(arg),
               "package": target["package"],
               "component": target["component"],
               "caller_package": caller_package,
               "result": result, "executed": executed}
        self.provider_calls.append(rec)
        return copy.deepcopy(rec)

    # ---------- WindowManager ----------
    def add_window(self, owner, window_type="application", layer=0):
        self._require_service("window")
        self._check_perm()
        if window_type not in WINDOW_TYPES:
            raise FrameworkError("bad-window-type:" + str(window_type))
        if window_type == "application":
            top = self.top_activity()
            if top is None or top["component"] != owner \
                    or top["state"] != "resumed":
                raise FrameworkError(
                    "window-token-not-resumed-activity:" + str(owner))
        token = "win-%d" % self.next_window
        self.next_window += 1
        self.windows[token] = {"token": token, "owner": owner,
                               "type": window_type, "layer": layer,
                               "visible": True}
        self.focused_window = token
        return token

    def remove_window(self, token):
        if token not in self.windows:
            raise FrameworkError("window-not-found:" + token)
        del self.windows[token]
        if self.focused_window == token:
            rest = self.windows_by_layer()
            self.focused_window = rest[-1]["token"] if rest else None
        return True

    def windows_by_layer(self):
        return sorted(self.windows.values(),
                      key=lambda w: (w["layer"], w["token"]))

    def set_window_visible(self, token, visible):
        if token not in self.windows:
            raise FrameworkError("window-not-found:" + token)
        self.windows[token]["visible"] = bool(visible)
        return self.windows[token]["visible"]

    # ---------- persist 写/读/删 ----------
    def persist(self, path):
        state = {
            "phase_index": self.phase_index,
            "boot_completed": self.boot_completed,
            "services": self.services,
            "packages": self.packages,
            "processes": self.processes,
            "next_pid": self.next_pid,
            "tasks": self.tasks, "next_task": self.next_task,
            "next_activity_id": self.next_activity_id,
            "dropped_activity_results":
                self.dropped_activity_results,
            "windows": self.windows, "next_window": self.next_window,
            "focused_window": self.focused_window,
            "perm_checks": self.perm_checks,
            "running_services": self.running_services,
            "broadcast_log": self.broadcast_log,
            "provider_rows": self.provider_rows,
            "sticky_broadcasts": self.sticky_broadcasts,
            "broadcast_blocked": self.broadcast_blocked,
            "uri_grants": self.uri_grants,
            "configuration": self.configuration,
            # phase9: 时钟/通知/call/超时账入 persist;
            # 动态 receiver/observer 进程面不入
            "now_ms": self.now_ms,
            "provider_notifications": self.provider_notifications,
            "provider_calls": self.provider_calls,
            "foreground_timeouts": self.foreground_timeouts,
            # phase10: pending 进程面不入, 丢弃计数入
            "dropped_pending_broadcasts":
                self.dropped_pending_broadcasts,
            # phase11: recents/foreground findings 入 persist
            "recents": self.recents,
            "foreground_findings": self.foreground_findings,
            # phase12: 前台配额累计账入 persist
            "foreground_quota_used": self.foreground_quota_used,
        }
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(state, fh, sort_keys=True)
        return path

    @classmethod
    def restore(cls, path):
        with open(path, encoding="utf-8") as fh:
            state = json.load(fh)
        fw = cls()
        fw.phase_index = state["phase_index"]
        fw.boot_completed = state["boot_completed"]
        fw.services = state["services"]
        fw.packages = state["packages"]
        fw.processes = state["processes"]
        fw.next_pid = state["next_pid"]
        fw.tasks = state["tasks"]
        fw.next_task = state["next_task"]
        fw.next_activity_id = state.get("next_activity_id", 1)
        fw.dropped_activity_results = state.get(
            "dropped_activity_results", 0)
        fw.windows = state["windows"]
        fw.next_window = state["next_window"]
        fw.focused_window = state["focused_window"]
        fw.perm_checks = state["perm_checks"]
        fw.running_services = state.get("running_services", {})
        fw.broadcast_log = state.get("broadcast_log", [])
        fw.provider_rows = state.get("provider_rows", {})
        fw.sticky_broadcasts = state.get("sticky_broadcasts", {})
        fw.broadcast_blocked = state.get("broadcast_blocked", [])
        fw.uri_grants = state.get("uri_grants", [])
        fw.configuration = state.get(
            "configuration", dict(DEFAULT_CONFIGURATION))
        fw.now_ms = state.get("now_ms", 0)
        fw.provider_notifications = state.get(
            "provider_notifications", [])
        fw.provider_calls = state.get("provider_calls", [])
        fw.foreground_timeouts = state.get(
            "foreground_timeouts", [])
        fw.dropped_pending_broadcasts = state.get(
            "dropped_pending_broadcasts", 0)
        fw.recents = state.get("recents", [])
        fw.foreground_findings = state.get(
            "foreground_findings", [])
        fw.foreground_quota_used = state.get(
            "foreground_quota_used", {})
        # phase13: 旧 persist 配额账无段账时以 used_ms 合成
        # 止于 now_ms 的段 (窗口口径承接, 不冒充原始时序)
        for entry in fw.foreground_quota_used.values():
            entry.setdefault(
                "window_ms", FOREGROUND_QUOTA_WINDOW_MS)
            if "segments" not in entry:
                used = entry.get("used_ms", 0)
                entry["segments"] = [[
                    max(0, fw.now_ms - used), fw.now_ms]] \
                    if used else []
        for name in fw.packages:
            fw.app_loaders[name] = ClassLoader("app:" + name,
                                               fw.system_loader)
        return fw
