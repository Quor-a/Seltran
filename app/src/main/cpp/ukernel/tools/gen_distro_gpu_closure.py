#!/usr/bin/env python3
"""发行版 vulkaninfo/mesa 闭包登记生成 (phase19 线C + phase20 推进)。

实测 build/rootfs/{alpine,debian,ubuntu} 树内 GPU 工具/ICD/库
文件在场与否, 与源码登记表 (uk_gpu_abi2.inc uk_gpu_distro_tool_table /
uk_vgpu.inc uk_vgpu_distro_table) 对账, 生成 DISTRO-GPU-CLOSURE.json。
phase20 推进: 条目扩 libdrm/libgbm/libEGL (mesa 运行时依赖面);
在场 ELF 文件解析 e_machine (须 AArch64=183) 与 DT_NEEDED,
needed 在树内库目录找不到的登记 needed_missing (闭包真缺口,
不是只看工具在场); ICD json 解析 library_path/api_version
并核对库文件在场。登记口径: 工具在场 != GPU 可用 (以
probe/caps 实测为准); 树内缺失如实 absent, 闭包包名给出
apt/apk 安装面, 不冒充已通。GPL-3.0-or-later, 与 Seltran 同声明。"""
import json
import os
import struct

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# distro -> (树目录, 库搜索目录, [(工具, 包名, 树内探测路径...)])
DISTROS = {
    "alpine": ("alpine", ["usr/lib", "lib"], [
        ("vulkaninfo", "vulkan-tools", ["usr/bin/vulkaninfo"]),
        ("mesa-vulkan-swrast", "mesa-vulkan-swrast",
         ["usr/share/vulkan/icd.d", "usr/lib/libvulkan_lvp.so"]),
        ("mesa-gl", "mesa-gl", ["usr/lib/libGL.so.1"]),
        ("vulkan-loader", "vulkan-loader", ["usr/lib/libvulkan.so.1"]),
        ("libdrm", "libdrm", ["usr/lib/libdrm.so.2"]),
        ("mesa-egl", "mesa-egl", ["usr/lib/libEGL.so.1"]),
        ("mesa-gbm", "mesa-gbm", ["usr/lib/libgbm.so.1"]),
    ]),
    "debian13": ("debian", ["usr/lib/aarch64-linux-gnu", "lib/aarch64-linux-gnu",
                            "usr/lib", "lib"], [
        ("vulkaninfo", "vulkan-tools", ["usr/bin/vulkaninfo"]),
        ("mesa-vulkan-drivers", "mesa-vulkan-drivers",
         ["usr/share/vulkan/icd.d", "usr/lib/aarch64-linux-gnu/libvulkan_lvp.so"]),
        ("mesa-utils", "mesa-utils", ["usr/bin/glxinfo", "usr/bin/es2_info"]),
        ("libvulkan1", "libvulkan1",
         ["usr/lib/aarch64-linux-gnu/libvulkan.so.1"]),
        ("libdrm2", "libdrm2",
         ["usr/lib/aarch64-linux-gnu/libdrm.so.2"]),
        ("libgbm1", "libgbm1",
         ["usr/lib/aarch64-linux-gnu/libgbm.so.1"]),
        ("libegl1", "libegl1",
         ["usr/lib/aarch64-linux-gnu/libEGL.so.1"]),
    ]),
    "ubuntu24.04": ("ubuntu", ["usr/lib/aarch64-linux-gnu",
                               "lib/aarch64-linux-gnu", "usr/lib", "lib"], [
        ("vulkaninfo", "vulkan-tools", ["usr/bin/vulkaninfo"]),
        ("mesa-vulkan-drivers", "mesa-vulkan-drivers",
         ["usr/share/vulkan/icd.d", "usr/lib/aarch64-linux-gnu/libvulkan_lvp.so"]),
        ("mesa-utils", "mesa-utils", ["usr/bin/glxinfo", "usr/bin/es2_info"]),
        ("libvulkan1", "libvulkan1",
         ["usr/lib/aarch64-linux-gnu/libvulkan.so.1"]),
        ("libdrm2", "libdrm2",
         ["usr/lib/aarch64-linux-gnu/libdrm.so.2"]),
        ("libgbm1", "libgbm1",
         ["usr/lib/aarch64-linux-gnu/libgbm.so.1"]),
        ("libegl1", "libegl1",
         ["usr/lib/aarch64-linux-gnu/libEGL.so.1"]),
    ]),
}


def elf_info(path):
    """ELF64-LE 解析: (e_machine, [DT_NEEDED...]) 或 None 非 ELF。"""
    try:
        with open(path, "rb") as f:
            data = f.read(1 << 20)
    except OSError:
        return None
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2:
        return None
    e_machine = struct.unpack_from("<H", data, 18)[0]
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize = struct.unpack_from("<H", data, 54)[0]
    e_phnum = struct.unpack_from("<H", data, 56)[0]
    loads, dyn = [], None
    for i in range(min(e_phnum, 128)):
        off = e_phoff + i * e_phentsize
        if off + 56 > len(data):
            break
        p_type, _flags = struct.unpack_from("<II", data, off)
        p_offset, p_vaddr = struct.unpack_from("<QQ", data, off + 8)
        p_filesz = struct.unpack_from("<Q", data, off + 32)[0]
        if p_type == 1:  # PT_LOAD
            loads.append((p_vaddr, p_offset, p_filesz))
        elif p_type == 2:  # PT_DYNAMIC
            dyn = (p_offset, p_filesz)
    needed = []
    if dyn:
        strtab_v, strsz, need_offs = None, 0, []
        doff, dsz = dyn
        for j in range(dsz // 16):
            if doff + j * 16 + 16 > len(data):
                break
            tag, val = struct.unpack_from("<qQ", data, doff + j * 16)
            if tag == 0:
                break
            if tag == 1:  # DT_NEEDED
                need_offs.append(val)
            elif tag == 5:  # DT_STRTAB
                strtab_v = val
            elif tag == 10:  # DT_STRSZ
                strsz = val
        if strtab_v is not None:
            soff = None
            for vaddr, offset, filesz in loads:
                if vaddr <= strtab_v < vaddr + filesz:
                    soff = offset + (strtab_v - vaddr)
                    break
            if soff is not None:
                # strtab 可能超出首读 1MiB: 按需补读
                blob = data
                if soff + strsz > len(blob):
                    try:
                        with open(path, "rb") as f:
                            f.seek(soff)
                            blob = data[:soff] + f.read(strsz)
                    except OSError:
                        blob = data
                for no in need_offs:
                    end = blob.find(b"\0", soff + no)
                    if 0 <= soff + no < end:
                        needed.append(blob[soff + no:end].decode(
                            "utf-8", "replace"))
    return e_machine, needed


def icd_entries(base):
    """usr/share/vulkan/icd.d/*.json 解析: library_path 在场核对。"""
    out = []
    d = os.path.join(base, "usr/share/vulkan/icd.d")
    if not os.path.isdir(d):
        return out
    for fn in sorted(os.listdir(d)):
        if not fn.endswith(".json"):
            continue
        try:
            with open(os.path.join(d, fn)) as f:
                j = json.load(f)
            icd = j.get("ICD", {})
            lib = icd.get("library_path", "")
            # library_path 绝对路径按树内相对核对, 相对名按库目录找
            cand = [lib.lstrip("/"),
                    os.path.join("usr/lib/aarch64-linux-gnu", lib),
                    os.path.join("usr/lib", lib)]
            present = any(os.path.exists(os.path.join(base, c))
                          for c in cand if c)
            out.append({"file": fn, "library_path": lib,
                        "api_version": icd.get("api_version", ""),
                        "library_present": present})
        except (OSError, ValueError):
            out.append({"file": fn, "library_path": "",
                        "api_version": "", "library_present": False,
                        "parse_error": True})
    return out


def main():
    out = {"claim": "tool-present != gpu-usable; probe/caps measured only",
           "distros": {}}
    for name, (tree, libdirs, tools) in DISTROS.items():
        base = os.path.join(ROOT, "build", "rootfs", tree)
        entries = []
        for tool, pkg, paths in tools:
            found = [p for p in paths
                     if os.path.exists(os.path.join(base, p))]
            entry = {
                "tool": tool, "package": pkg, "probe_paths": paths,
                "status": "present" if found else "absent",
                "found": found,
            }
            # 在场 ELF: 架构 + DT_NEEDED 树内闭包核对
            machines, missing = [], []
            for p in found:
                full = os.path.join(base, p)
                if not os.path.isfile(full):
                    continue
                info = elf_info(full)
                if info is None:
                    continue
                machine, needed = info
                machines.append(machine)
                for lib in needed:
                    if not any(os.path.exists(os.path.join(base, d, lib))
                               for d in libdirs):
                        if lib not in missing:
                            missing.append(lib)
            if machines:
                entry["elf_machines"] = machines
                entry["arch_ok"] = all(m == 183 for m in machines)
            if found:
                entry["needed_missing"] = missing
            entries.append(entry)
        icds = icd_entries(base)
        out["distros"][name] = {
            "tree": "build/rootfs/" + tree,
            "tree_present": os.path.isdir(base),
            "tools": entries,
            "icd": icds,
            "closure_complete": all(e["status"] == "present"
                                     for e in entries),
            "deps_complete": all(
                e["status"] == "present" and not e.get("needed_missing")
                for e in entries) and all(
                i["library_present"] for i in icds),
            "missing_packages": [e["package"] for e in entries
                                 if e["status"] != "present"],
        }
    path = os.path.join(ROOT, "DISTRO-GPU-CLOSURE.json")
    with open(path, "w") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
        f.write("\n")
    for name, d in out["distros"].items():
        print(name, "closure_complete=%s deps_complete=%s"
              % (d["closure_complete"], d["deps_complete"]),
              [(e["tool"], e["status"]) for e in d["tools"]],
              "missing_packages=%s" % d["missing_packages"])
    print("wrote", path)


if __name__ == "__main__":
    main()
