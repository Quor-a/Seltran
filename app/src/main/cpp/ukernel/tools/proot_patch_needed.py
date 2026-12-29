#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""proot_patch_needed.py — 第十八阶段 proot 丙方案宿主侧工具。

丙方案 (batch-005 §2): 把 libproot.so 的 DT_NEEDED 从写死的
libtalloc.so.2 改为 APK jniLibs 落盘名 liblibtalloc.so.2.so,
RUNPATH 改为 $ORIGIN (清异包陈旧路径), talloc SONAME 同步改
落盘名。保留动态链接 (LGPL-3.0-or-later 4(d)(1) 义务最轻),
消掉软链 + LD_LIBRARY_PATH 依赖; 裸 exec 判据: 无封装、无
LD_LIBRARY_PATH 直接 exec 应成功 (甲方案应失败, 乙/丙应成功)。

实现: 纯 python ELF64 改写, 不依赖 patchelf (宿主未装; patchelf
GPL-3.0-or-later 是构建工具备选)。新名字比旧字符串长, 原地
改写装不下, 故把整个 .dynstr 搬到文件尾追加页: 借一个
PT_GNU_STACK/PT_NOTE 程序头改成只读 PT_LOAD 覆盖新 dynstr,
更新 DT_STRTAB/DT_STRSZ 与各 DT_NEEDED/DT_SONAME/DT_RUNPATH
的字符串偏移, 并同步 .dynstr 节头 (readelf 一致性)。

诚实边界: 宿主 glibc loader 下 $ORIGIN 解析与裸 exec 已由门禁
合成 ELF 实测; bionic linker 对 $ORIGIN 与同目录依赖的解析
各版本表现不一, 必须真机验证后才能切丙为长期形态 (batch-005
建议顺序: 甲封装保留兜底 -> 真机验丙 -> 不通退乙静态链)。
本工具只改 DT_NEEDED/SONAME/RUNPATH 字符串层, 不改代码,
不做任何 root/漏洞绕过; proot -0 是假 uid0 视图非真 root。
"""
import struct
import sys

PT_LOAD, PT_DYNAMIC, PT_NOTE = 1, 2, 4
PT_GNU_STACK = 0x6474E551
DT_NULL, DT_NEEDED, DT_STRSZ, DT_STRTAB = 0, 1, 10, 5
DT_SONAME, DT_RPATH, DT_RUNPATH, DT_DEBUG = 14, 15, 29, 21
PAGE = 0x1000


class ElfError(Exception):
    pass


def parse_dynamic(data):
    """返回 (needed[], soname, runpath) 与内部定位信息。"""
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ElfError("not ELF64 little-endian")
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    loads, dyn, phdrs = [], None, []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_off, p_vaddr, _pa, p_filesz, p_memsz, p_align \
            = struct.unpack_from("<IIQQQQQQ", data, off)
        phdrs.append((off, p_type, p_flags, p_off, p_vaddr, p_filesz,
                      p_memsz, p_align))
        if p_type == PT_LOAD:
            loads.append((p_vaddr, p_off, p_filesz, p_memsz))
        elif p_type == PT_DYNAMIC:
            dyn = (p_off, p_filesz)
    if dyn is None:
        raise ElfError("no PT_DYNAMIC")
    entries = []  # (file_off, tag, val)
    for off in range(dyn[0], dyn[0] + dyn[1], 16):
        tag, val = struct.unpack_from("<qQ", data, off)
        entries.append((off, tag, val))
        if tag == DT_NULL:
            break
    tags = {t: v for _o, t, v in entries}
    if DT_STRTAB not in tags:
        raise ElfError("no DT_STRTAB")
    strtab_v = tags[DT_STRTAB]
    strtab_off = None
    for v, o, fsz, _msz in loads:
        if v <= strtab_v < v + fsz:
            strtab_off = o + (strtab_v - v)
            break
    if strtab_off is None:
        raise ElfError("DT_STRTAB not in any PT_LOAD")

    def s(off):
        end = data.index(b"\0", strtab_off + off)
        return data[strtab_off + off:end].decode()

    needed = [s(v) for _o, t, v in entries if t == DT_NEEDED]
    soname = s(tags[DT_SONAME]) if DT_SONAME in tags else None
    runpath = None
    for t in (DT_RUNPATH, DT_RPATH):
        if t in tags:
            runpath = s(tags[t])
            break
    return {"needed": needed, "soname": soname, "runpath": runpath,
            "entries": entries, "loads": loads, "phdrs": phdrs,
            "strtab_off": strtab_off,
            "strsz": tags.get(DT_STRSZ, 0)}


def patch(data, needed_map=None, soname=None, runpath=None):
    """改写 DT_NEEDED/SONAME/RUNPATH, 返回新 bytes。无变化也重写
    dynstr (幂等: 对已改文件再跑结果语义不变)。"""
    needed_map = needed_map or {}
    info = parse_dynamic(data)
    new_needed = [needed_map.get(n, n) for n in info["needed"]]
    new_soname = soname if soname is not None else info["soname"]
    new_runpath = runpath if runpath is not None else info["runpath"]
    # 组装新 dynstr: 旧 dynstr 原样保留在原偏移 (dynsym st_name /
    # verneed vn_file 等未改引用继续有效), 新字符串只追加在尾部,
    # 被改条目指向追加偏移。整表重排会打坏版本节引用 (实测)。
    old_blob = data[info["strtab_off"]:info["strtab_off"] + info["strsz"]]
    blob = bytearray(old_blob)
    if not blob.endswith(b"\0"):
        blob.extend(b"\0")
    offsets = {}

    def intern(text):
        if text not in offsets:
            offsets[text] = len(blob)
            blob.extend(text.encode() + b"\0")
        return offsets[text]

    needed_off = [intern(n) for n in new_needed]
    soname_off = intern(new_soname) if new_soname else None
    runpath_off = intern(new_runpath) if new_runpath else None

    out = bytearray(data)
    # 文件尾页对齐追加新 dynstr
    pad = (-len(out)) % PAGE
    out.extend(b"\0" * pad)
    new_off = len(out)
    out.extend(blob)
    max_end = max(v + msz for v, _o, _f, msz in info["loads"])
    new_vaddr = (max_end + PAGE - 1) // PAGE * PAGE
    # 借程序头: 优先 PT_GNU_STACK, 其次 PT_NOTE; 都没有响亮失败
    donor = None
    for want in (PT_GNU_STACK, PT_NOTE):
        for ph in info["phdrs"]:
            if ph[1] == want:
                donor = ph
                break
        if donor:
            break
    if donor is None:
        raise ElfError("no PT_GNU_STACK/PT_NOTE phdr to convert")
    struct.pack_into("<IIQQQQQQ", out, donor[0], PT_LOAD, 4, new_off,
                     new_vaddr, new_vaddr, len(blob), len(blob), PAGE)
    # 更新 dynamic 条目
    ni = 0
    saw_runpath = False
    for off, tag, _val in info["entries"]:
        if tag == DT_NEEDED:
            struct.pack_into("<Q", out, off + 8, needed_off[ni])
            ni += 1
        elif tag == DT_SONAME and soname_off is not None:
            struct.pack_into("<Q", out, off + 8, soname_off)
        elif tag in (DT_RUNPATH, DT_RPATH):
            if runpath_off is not None:
                struct.pack_into("<Q", out, off + 8, runpath_off)
                saw_runpath = True
        elif tag == DT_STRTAB:
            struct.pack_into("<Q", out, off + 8, new_vaddr)
        elif tag == DT_STRSZ:
            struct.pack_into("<Q", out, off + 8, len(blob))
    if runpath is not None and not saw_runpath:
        # 无 RUNPATH 条目: 借 DT_DEBUG 条目改成 DT_RUNPATH
        for off, tag, _val in info["entries"]:
            if tag == DT_DEBUG:
                struct.pack_into("<qQ", out, off, DT_RUNPATH, runpath_off)
                saw_runpath = True
                break
        if not saw_runpath:
            raise ElfError("no DT_RUNPATH/DT_DEBUG entry to set RUNPATH")
    # 同步 .dynstr 节头 (若有节表), 保证 readelf 一致
    e_shoff = struct.unpack_from("<Q", out, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", out, 58)
    if e_shoff and e_shnum and e_shstrndx < e_shnum:
        shstr_off = struct.unpack_from(
            "<Q", out, e_shoff + e_shstrndx * e_shentsize + 24)[0]
        for i in range(e_shnum):
            sh = e_shoff + i * e_shentsize
            name_off = struct.unpack_from("<I", out, sh)[0]
            end = out.index(b"\0", shstr_off + name_off)
            if out[shstr_off + name_off:end] == b".dynstr":
                struct.pack_into("<Q", out, sh + 16, new_vaddr)  # sh_addr
                struct.pack_into("<Q", out, sh + 24, new_off)    # sh_offset
                struct.pack_into("<Q", out, sh + 32, len(blob))  # sh_size
    # 自检: 改写后解析结果必须与目标一致
    chk = parse_dynamic(bytes(out))
    if chk["needed"] != new_needed or chk["soname"] != new_soname \
            or (runpath is not None and chk["runpath"] != new_runpath):
        raise ElfError("post-patch verify failed: %r" % (chk,))
    return bytes(out)


def main(argv):
    if argv[:1] == ["--check"] and len(argv) == 2:
        info = parse_dynamic(open(argv[1], "rb").read())
        print("needed=%s soname=%s runpath=%s"
              % (",".join(info["needed"]), info["soname"],
                 info["runpath"]))
        return 0
    if len(argv) >= 3:
        src, dst, rest = argv[0], argv[1], argv[2:]
        needed_map, soname, runpath = {}, None, None
        i = 0
        while i < len(rest):
            if rest[i] == "--needed" and "=" in rest[i + 1]:
                old, new = rest[i + 1].split("=", 1)
                needed_map[old] = new
                i += 2
            elif rest[i] == "--soname":
                soname = rest[i + 1]
                i += 2
            elif rest[i] == "--runpath":
                runpath = rest[i + 1]
                i += 2
            else:
                print("bad arg %s" % rest[i], file=sys.stderr)
                return 2
        out = patch(open(src, "rb").read(), needed_map, soname, runpath)
        with open(dst, "wb") as f:
            f.write(out)
        info = parse_dynamic(out)
        print("patched %s -> %s needed=%s soname=%s runpath=%s"
              % (src, dst, ",".join(info["needed"]), info["soname"],
                 info["runpath"]))
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (ElfError, OSError, struct.error, IndexError) as e:
        print("proot_patch_needed: %s" % e, file=sys.stderr)
        sys.exit(2)
