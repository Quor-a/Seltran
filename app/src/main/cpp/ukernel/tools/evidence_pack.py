#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""evidence_pack.py -- UK-DEV 真机证据包: 采集/判定脚本实物 (第十八阶段 B)。

用法:
  python3 tools/evidence_pack.py collect --out DIR [--adb PATH] [--serial S]
      [--pkg org.ukernel] [--apk app.apk] [--bin ukernel-arm64]
      [--x86-elf prog.elf] [--rootfs /data/local/tmp/ukernel-rootfs]
  python3 tools/evidence_pack.py judge DIR
  python3 tools/evidence_pack.py fake --out DIR      # 夹具, 非证据

采集项 (缺一不可, 无 SKIP; 缺失/失败一律判 INVALID):
  device        getprop/uname/binder/selinux/cpuinfo 等基础探针
  apk_install   pm path + dumpsys package (版本/ABI); 给 --apk 时先
                adb install -r 并记录 Success + APK sha256
  jni_lib       APK 内 lib/arm64-v8a/libukernel_jni.so 在场
                (claim=jni-lib-present; 不证明 JNI 方法已调用成功)
  cap_info      设备侧 ukernel --cap-info 能力指纹 ukcap1:
  native_direct --hw-chan native 跑 arm64 guest, 输出标记在场且
                无"回落解释模拟通道" (回落即不算直调, 判红)
  gpu           设备 GPU 面 (GLES/Vulkan/dri/kgsl) + guest GPU 桥
                hw_gpu_demo draws>=1 (recorder 后端, 不冒充真渲染)
  terminal      --terminal PTY+uksh 会话回显标记 + chan_used 行
  x86_exec      --x86 跑 x86-64 ELF, UK_X86_RC=0

诚实口径:
* 无 adb / 无真机时 collect 判 BLOCKED (exit 2), 不生成冒充证据包。
* 未给 --bin/--x86-elf 时仍按默认设备路径采集, 失败如实入包,
  judge 判 INVALID —— 不跳过、不冒充。
* fake 夹具每份原始文件带 UKERNEL-FAKE-FIXTURE 水印, judge 判
  FAKE-NOT-EVIDENCE (exit 3); 把 origin 改成 adb 也会被水印抓红。
* judge 三值: VALID-STRUCTURE / FAKE-NOT-EVIDENCE / INVALID。
  VALID 只表示"结构/哈希/标记/一致性自洽", 不证明采集者身份;
  真机结论须操作者确认设备与采集过程。本脚本未在真机验证过
  第十七阶段新增项, 首次真机采集结果以 judge 输出为准。
* SELinux enforce/policyvers 只记录, 与只放行口径无关, 不做拒绝。
* 第十八阶段: 严格校验 v11 (phase17 门禁侧 12 类) 升入 judge,
  另加 v12 新缺口类 (manifest/props 全字段一致、fingerprint
  分段一致、abilist64、page_size 档位、proc_version/uname
  内核版本一致、enforce/policyvers 额外行、标记行重复
  (RC/draws/versionCode 等重复冲突行)、未知探针/探针文件
  路径冒充、安全探针 exit 非 0、config/created_utc/serial
  登记完整性)。字段缺失时只查在场字段一致性 (旧 stub/fake
  夹具不因此翻红), 在场但不一致必红; schema 仍 /17,
  严格化不 bump schema (旧包不一致同样判红, 这正是目的)。
  宿主合成验证, 真机未跑: BLOCKED-DEVICE, 不冒充真机证据。
"""
import argparse, hashlib, json, os, re, shutil, subprocess, sys, tempfile
from datetime import datetime, timezone

SCHEMA = "ukernel-evidence-pack/17"
WATERMARK = "UKERNEL-FAKE-FIXTURE"
SDK_RELEASE = {26: "8", 27: "8.1", 28: "9", 29: "10", 30: "11", 31: "12",
               32: "12", 33: "13", 34: "14", 35: "15", 36: "16", 37: "17"}
DEFAULT_PKG = "org.ukernel"
DEV_BIN = "/data/local/tmp/ukernel-evidence"
DEV_X86 = "/data/local/tmp/ukernel-evidence-x86.elf"
DEV_GUEST_S = "/data/local/tmp/ukernel-evidence-hello.s"
DEV_GPU_UKL = "/data/local/tmp/ukernel-evidence-gpu.ukl"
DEV_TTY = "/data/local/tmp/ukernel-evidence-tty.txt"
DEFAULT_ROOTFS = "/data/local/tmp/ukernel-rootfs"
TERM_MARK = "UK-EVIDENCE-TERM"
NATIVE_MARK = "hello from AArch64"
FALLBACK = "回落解释模拟通道"
# 采集项 -> 探针名 (judge 逐项判定, 无 SKIP)
ITEMS = {
    "device": ("getprop", "uname", "binder_devs"),
    "apk_install": ("apk_install",),
    "jni_lib": ("jni_lib",),
    "cap_info": ("cap_info", "selinux_avc", "kernel_hash"),
    "native_direct": ("native_direct",),
    "gpu": ("gpu_device", "gpu_bridge"),
    "terminal": ("terminal",),
    "x86_exec": ("x86_exec",),
}
CLAIMS = {
    "device": "device-props-recorded",
    "apk_install": "apk-installed-on-device",
    "jni_lib": "jni-lib-present-not-called",
    "cap_info": "device-bin-capability-fingerprint",
    "native_direct": "machine-code-direct-no-fallback",
    "gpu": "gpu-surface+guest-bridge-recorder-not-render",
    "terminal": "pty-uksh-session-echo",
    "x86_exec": "x86-64-elf-executed-rc0",
}
BASE_PROBES = [
    ("getprop", "getprop"),
    ("uname", "uname -a"),
    ("proc_version", "cat /proc/version"),
    ("selinux_enforce", "cat /sys/fs/selinux/enforce"),
    ("selinux_policyvers", "cat /sys/fs/selinux/policyvers"),
    ("binder_devs", "ls -l /dev/binder /dev/hwbinder /dev/vndbinder 2>&1"),
    ("page_size", "getconf PAGESIZE"),
    ("cpuinfo", "cat /proc/cpuinfo"),
    ("id", "id"),
    ("seccomp_status", "grep -E '^(Seccomp|NoNewPrivs):' /proc/self/status"),
]
# phase22/19: selinux_avc/kernel_hash 为新增探针, 旧包缺失不翻红
REQUIRED = tuple(n for v in ITEMS.values() for n in v
                 if n not in ("selinux_avc", "kernel_hash")) + tuple(
    n for n, _ in BASE_PROBES if n not in
    {x for v in ITEMS.values() for x in v})


def _sha(b):
    return hashlib.sha256(b).hexdigest()


def _parse_props(text):
    return {m.group(1): m.group(2)
            for m in re.finditer(r"\[([^]]+)]: \[([^]]*)]", text)}


def item_probes(pkg=DEFAULT_PKG, bin_path=DEV_BIN, rootfs=DEFAULT_ROOTFS,
                x86_path=DEV_X86):
    """第十七阶段新增采集项探针 (adb shell 命令)。"""
    return [
        ("apk_install",
         "pm path %s; dumpsys package %s | grep -E "
         "'versionCode=|versionName=|primaryCpuAbi=|firstInstallTime=|"
         "nativeLibraryDir='" % (pkg, pkg)),
        ("jni_lib",
         "p=$(pm path %s | head -1 | cut -d: -f2); echo apk=$p; "
         "unzip -l $p 2>&1 | grep -E 'lib/arm64-v8a/libukernel_jni.so'; "
         "dumpsys package %s | grep -E 'nativeLibraryDir=|primaryCpuAbi='"
         % (pkg, pkg)),
        ("cap_info", "%s --cap-info 2>&1; echo UK_CAP_RC=$?" % bin_path),
        ("selinux_avc",
         "%s --avc-stats 2>&1; echo UK_AVC_RC=$?" % bin_path),
        ("kernel_hash",
         "%s --kernel-hash-register %s - 2>&1; echo UK_KHASH_RC=$?"
         % (bin_path, rootfs)),
        ("native_direct",
         "%s --api 37 --hw-chan native --arm64 %s 2>&1; "
         "echo UK_NATIVE_RC=$?" % (bin_path, DEV_GUEST_S)),
        ("gpu_device",
         "getprop ro.hardware.vulkan; getprop ro.hardware.egl; "
         "dumpsys SurfaceFlinger 2>&1 | grep -iE 'GLES:|Vulkan' | head -5; "
         "ls -l /dev/dri /dev/kgsl-3d0 /dev/mali0 2>&1 | head -20"),
        ("gpu_bridge",
         "%s --api 37 --allow-control %s 2>&1; echo UK_GPU_RC=$?"
         % (bin_path, DEV_GPU_UKL)),
        ("terminal",
         "%s --api 37 --terminal --rootfs %s --tty-input %s /bin/uksh 2>&1; "
         "echo UK_TERM_RC=$?" % (bin_path, rootfs, DEV_TTY)),
        ("x86_exec",
         "%s --api 37 --hw-chan auto --x86 %s 2>&1; echo UK_X86_RC=$?"
         % (bin_path, x86_path)),
    ]


def all_probes(**kw):
    return BASE_PROBES + item_probes(**kw)


# 兼容旧门禁引用: PROBES = 默认 config 下的全部探针
PROBES = all_probes()


def _write_pack(out, origin, raw_map, extra):
    os.makedirs(os.path.join(out, "raw"), exist_ok=True)
    probes = {}
    for name, (cmd, rc, raw) in raw_map.items():
        with open(os.path.join(out, "raw", name + ".txt"), "wb") as fh:
            fh.write(raw)
        probes[name] = {"cmd": cmd, "exit": rc, "bytes": len(raw),
                        "sha256": _sha(raw), "file": "raw/%s.txt" % name}
    props = _parse_props(raw_map.get("getprop", ("", 0, b""))[2]
                         .decode(errors="replace"))
    manifest = {
        "schema": SCHEMA, "origin": origin,
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "collector_sha256": _sha(open(os.path.abspath(__file__), "rb").read()),
        "device": {
            "sdk": props.get("ro.build.version.sdk"),
            "release": props.get("ro.build.version.release"),
            "fingerprint": props.get("ro.build.fingerprint"),
            "model": props.get("ro.product.model"),
            "abi": props.get("ro.product.cpu.abi"),
        },
        "items": {k: {"probes": list(v), "claim": CLAIMS[k]}
                  for k, v in ITEMS.items()},
        "probes": probes,
    }
    manifest.update(extra)
    with open(os.path.join(out, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, ensure_ascii=False, indent=1, sort_keys=True)
    return manifest


def _fake_raw():
    wm = ("# %s 不是真机证据\n" % WATERMARK).encode()
    cfg = {}
    raw = {}
    bodies = {
        "getprop": b"[ro.build.version.sdk]: [35]\n"
                   b"[ro.build.version.release]: [15]\n"
                   b"[ro.build.fingerprint]: [fake/ukernel/fake:15/FAKE/1:user/release-keys]\n"
                   b"[ro.product.model]: [UKERNEL-FAKE]\n"
                   b"[ro.product.cpu.abi]: [arm64-v8a]\n",
        "uname": b"Linux localhost 6.6.0-fake aarch64\n",
        "proc_version": b"Linux version 6.6.0-fake\n",
        "selinux_enforce": b"1\n",
        "selinux_policyvers": b"33\n",
        "binder_devs": b"crw-rw-rw- 1 root root 10, 79 /dev/binder\n",
        "page_size": b"4096\n",
        "cpuinfo": b"Features\t: fp asimd evtstrm aes\n",
        "id": b"uid=2000(shell) gid=2000(shell)\n",
        "seccomp_status": b"Seccomp:\t0\nNoNewPrivs:\t0\n",
        "apk_install": b"package:/data/app/fake/org.ukernel/base.apk\n"
                       b"    versionCode=600 minSdk=26 targetSdk=37\n"
                       b"    versionName=6.0-phase6\n"
                       b"    primaryCpuAbi=arm64-v8a\n"
                       b"    firstInstallTime=2026-12-28 00:00:00\n",
        "jni_lib": b"apk=/data/app/fake/org.ukernel/base.apk\n"
                   b"  123456  lib/arm64-v8a/libukernel_jni.so\n"
                   b"    primaryCpuAbi=arm64-v8a\n",
        "cap_info": b"cap=ukcap1:root-direct,distro\nUK_CAP_RC=0\n",
        "kernel_hash": b"kernel_hash=FAIL reason=no-kernel-artifacts "
                       b"signature=absent\nUK_KHASH_RC=4\n",
        "selinux_avc": b"avc_stats workload=selftest failures=0 "
                       b"avc_cache_hits=3 avc_cache_misses=1 "
                       b"avc_hit_rate_permille=750 selinux=allow-only\n"
                       b"UK_AVC_RC=0\n",
        "native_direct": (NATIVE_MARK + " interpreter\n"
                          "UK_NATIVE_RC=0\n").encode(),
        "gpu_device": b"mali\nGLES: Fake, FakeGPU, OpenGL ES 3.2\n",
        "gpu_bridge": b"native_present -> 1\ngpu caps backend -> 1\n"
                      b"gpu stats draws -> 1\nUK_GPU_RC=0\n",
        "terminal": (TERM_MARK + "\naarch64\nterminal: chan_req=0 "
                     "chan_used=0 chan_reason=0 exit=0\n"
                     "UK_TERM_RC=0\n").encode(),
        "x86_exec": b"x86_64\nUK_X86_RC=0\n",
    }
    for name, cmd in all_probes(**cfg):
        raw[name] = (cmd, 0, wm + bodies[name])
    return raw


def cmd_fake(out):
    _write_pack(out, "fake", _fake_raw(),
                {"note": "fake fixture, NOT evidence",
                 "config": {"pkg": DEFAULT_PKG, "bin": DEV_BIN,
                            "rootfs": DEFAULT_ROOTFS, "x86": DEV_X86}})
    print("fake fixture written to %s (NOT evidence)" % out)
    return 0


def cmd_collect(out, adb, serial, pkg=DEFAULT_PKG, apk=None, bin_local=None,
                x86_local=None, rootfs=DEFAULT_ROOTFS):
    adb = adb or shutil.which("adb")
    if not adb or not os.path.exists(adb):
        print("BLOCKED: adb 未找到 (PATH 无 adb 且未给 --adb); 未采集, 不生成证据包")
        return 2
    try:
        dev = subprocess.run([adb, "devices"], capture_output=True,
                             timeout=20).stdout.decode(errors="replace")
    except Exception as e:  # noqa: BLE001
        print("BLOCKED: adb devices 失败 %s; 未采集" % e)
        return 2
    devices = [l.split()[0] for l in dev.splitlines()[1:]
               if len(l.split()) >= 2 and l.split()[1] == "device"]
    if serial:
        devices = [d for d in devices if d == serial]
    if len(devices) != 1:
        print("BLOCKED: 可用真机数=%d (须恰 1 台或 --serial 指定); 未采集"
              % len(devices))
        return 2
    serial = devices[0]
    raw, config = {}, {"pkg": pkg, "bin": DEV_BIN, "rootfs": rootfs,
                       "x86": DEV_X86}

    def adb_run(args, timeout=120):
        p = subprocess.run([adb, "-s", serial] + args,
                           capture_output=True, timeout=timeout)
        return p.returncode, p.stdout + p.stderr

    # 可选装机/推送: 失败如实入包 (judge 必红), 不静默跳过
    if apk:
        config["apk_sha256"] = _sha(open(apk, "rb").read())
        rc, data = adb_run(["install", "-r", apk], timeout=300)
        raw["apk_install_action"] = ("adb install -r <apk>", rc, data)
    pushes = []
    if bin_local:
        config["bin_sha256"] = _sha(open(bin_local, "rb").read())
        pushes.append((bin_local, DEV_BIN))
    if x86_local:
        config["x86_sha256"] = _sha(open(x86_local, "rb").read())
        pushes.append((x86_local, DEV_X86))
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for rel, dst, key in (("examples/arm64_hello.s", DEV_GUEST_S, "guest_sha256"),
                          ("examples/hw_gpu_demo.ukl", DEV_GPU_UKL, "gpu_ukl_sha256")):
        src = os.path.join(repo, rel)
        if os.path.isfile(src):
            config[key] = _sha(open(src, "rb").read())
            pushes.append((src, dst))
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as tf:
        tf.write("echo %s\nuname -m\nexit\n" % TERM_MARK)
        tty_local = tf.name
    pushes.append((tty_local, DEV_TTY))
    for src, dst in pushes:
        # push 失败不单独入包: 后续执行探针会如实失败并判红
        adb_run(["push", src, dst])
    adb_run(["shell", "chmod 755 %s %s 2>/dev/null; true" % (DEV_BIN, DEV_X86)])
    for name, cmd in all_probes(pkg=pkg, rootfs=rootfs):
        try:
            rc, data = adb_run(["shell", cmd], timeout=60)
            raw[name] = (cmd, rc, data)
        except Exception as e:  # noqa: BLE001 - 单探针失败如实记录
            raw[name] = (cmd, -1, ("PROBE-FAILED %s" % e).encode())
    _write_pack(out, "adb", raw,
                {"serial_sha256": _sha(serial.encode()),
                 "adb_path": os.path.abspath(adb), "config": config})
    print("collected from 1 device -> %s ; judge: python3 tools/evidence_pack.py judge %s"
          % (out, out))
    return 0


def _rc_marker(text, tag):
    m = re.findall(r"%s=(-?\d+)" % tag, text)
    return int(m[-1]) if m else None


def _item_errors(item, raws, m):
    """单项判定: 返回错误列表 (空=PASS)。无 SKIP。"""
    errs = []
    t = {n: raws.get(n, b"").decode(errors="replace")
         for n in ITEMS[item]}
    cfg = m.get("config") or {}
    pkg = cfg.get("pkg") or DEFAULT_PKG
    if item == "device":
        dev = m.get("device") or {}
        try:
            sdk = int(dev.get("sdk"))
        except (TypeError, ValueError):
            sdk = None
            errs.append("sdk 非整数 %r" % dev.get("sdk"))
        if sdk is not None:
            if sdk not in SDK_RELEASE:
                errs.append("sdk %d 超出安卓8-17 (26-37)" % sdk)
            elif not str(dev.get("release") or "").startswith(SDK_RELEASE[sdk]):
                errs.append("release %r 与 sdk %d 不一致" % (dev.get("release"), sdk))
        props = _parse_props(t["getprop"])
        if props.get("ro.build.version.sdk") != dev.get("sdk"):
            errs.append("manifest sdk 与 getprop 原文不一致")
        if props.get("ro.product.cpu.abi") != "arm64-v8a":
            errs.append("abi 非 arm64-v8a %r" % props.get("ro.product.cpu.abi"))
        if "/dev/binder" not in t["binder_devs"]:
            errs.append("binder_devs 无 /dev/binder")
        if "aarch64" not in t["uname"]:
            errs.append("uname 无 aarch64")
    elif item == "apk_install":
        if "package:" not in t["apk_install"] or pkg not in t["apk_install"]:
            errs.append("apk_install 无 package 路径/%s (未装机?)" % pkg)
        if not re.search(r"versionCode=\d+", t["apk_install"]):
            errs.append("apk_install 无 versionCode")
        if not re.search(r"versionName=\S+", t["apk_install"]):
            errs.append("apk_install 无 versionName")
        if "primaryCpuAbi=arm64-v8a" not in t["apk_install"]:
            errs.append("apk_install primaryCpuAbi 非 arm64-v8a")
        if cfg.get("apk_sha256"):
            act = raws.get("apk_install_action", b"").decode(errors="replace")
            if "Success" not in act:
                errs.append("给了 --apk 但装机记录无 Success")
    elif item == "jni_lib":
        if "lib/arm64-v8a/libukernel_jni.so" not in t["jni_lib"]:
            errs.append("jni_lib 无 lib/arm64-v8a/libukernel_jni.so")
        if "primaryCpuAbi=arm64-v8a" not in t["jni_lib"]:
            errs.append("jni_lib primaryCpuAbi 非 arm64-v8a")
    elif item == "cap_info":
        if "ukcap1:" not in t["cap_info"]:
            errs.append("cap_info 无 ukcap1: 指纹 (设备侧二进制缺失/旧版?)")
        if _rc_marker(t["cap_info"], "UK_CAP_RC") != 0:
            errs.append("cap_info UK_CAP_RC 非 0")
        # phase22 AVC 命中率: 在场必校验 (旧包缺失不翻红), 率须复算一致
        avc = t.get("selinux_avc") or ""
        if avc.strip():
            mm = re.search(r"avc_cache_hits=(\d+) avc_cache_misses=(\d+) "
                           r"avc_hit_rate_permille=(\d+)", avc)
            if not mm:
                errs.append("selinux_avc 无 hits/misses/rate 字段")
            else:
                h, mi, rate = (int(x) for x in mm.groups())
                want = h * 1000 // (h + mi) if h + mi else 0
                if rate != want:
                    errs.append("selinux_avc 命中率 %d 与复算 %d 不一致"
                                % (rate, want))
            if _rc_marker(avc, "UK_AVC_RC") != 0:
                errs.append("selinux_avc UK_AVC_RC 非 0")
        # phase19 Linux 内核哈希: 在场必校验; 无产物如实登记不翻红,
        # 有清单则链哈希须按 ukernel-kernel-hash/1 口径复算一致,
        # 篡改/不一致判红; 哈希非签名 (signature=absent 必在场)
        kh = t.get("kernel_hash") or ""
        if kh.strip():
            krc = _rc_marker(kh, "UK_KHASH_RC")
            if "signature=absent" not in kh:
                errs.append("kernel_hash 缺 signature=absent (哈希非签名)")
            if "reason=no-kernel-artifacts" in kh:
                if krc != 4:
                    errs.append("kernel_hash 无产物 UK_KHASH_RC 非 4")
            elif "# ukernel-kernel-hash/1" in kh:
                import kernel_hash as _kh
                try:
                    _entries, _want = _kh.parse(
                        "\n".join(l for l in kh.splitlines()
                                  if l.startswith("#") or "\t" in l))
                    if _kh.chain(_entries) != _want:
                        errs.append("kernel_hash 链哈希复算不一致 (篡改?)")
                except Exception as _e:  # noqa: BLE001
                    errs.append("kernel_hash 清单解析失败 %s" % _e)
                if krc != 0:
                    errs.append("kernel_hash UK_KHASH_RC 非 0")
            else:
                errs.append("kernel_hash 既无清单也无 no-kernel-artifacts")
    elif item == "native_direct":
        if NATIVE_MARK not in t["native_direct"]:
            errs.append("native_direct 无 guest 输出标记")
        if FALLBACK in t["native_direct"]:
            errs.append("native_direct 已回落解释模拟, 不算机器码直调")
        if _rc_marker(t["native_direct"], "UK_NATIVE_RC") != 0:
            errs.append("native_direct UK_NATIVE_RC 非 0")
    elif item == "gpu":
        if not re.search(r"GLES:|Vulkan|/dev/dri|kgsl|mali",
                         t["gpu_device"], re.I):
            errs.append("gpu_device 无 GLES/Vulkan/dri/kgsl/mali 面")
        mm = re.search(r"gpu stats draws -> (-?\d+)", t["gpu_bridge"])
        if not mm or int(mm.group(1)) < 1:
            errs.append("gpu_bridge draws<1 或缺失")
        mm = re.search(r"gpu caps backend -> (-?\d+)", t["gpu_bridge"])
        if not mm or int(mm.group(1)) < 1:
            errs.append("gpu_bridge backend<1 或缺失")
        if _rc_marker(t["gpu_bridge"], "UK_GPU_RC") != 0:
            errs.append("gpu_bridge UK_GPU_RC 非 0")
    elif item == "terminal":
        if TERM_MARK not in t["terminal"]:
            errs.append("terminal 无会话回显标记 %s" % TERM_MARK)
        if not re.search(r"terminal: chan_req=\d+ chan_used=\d+ "
                         r"chan_reason=\d+ exit=0", t["terminal"]):
            errs.append("terminal 无 chan_used/exit=0 行")
        if _rc_marker(t["terminal"], "UK_TERM_RC") != 0:
            errs.append("terminal UK_TERM_RC 非 0")
    elif item == "x86_exec":
        if _rc_marker(t["x86_exec"], "UK_X86_RC") != 0:
            errs.append("x86_exec UK_X86_RC 非 0 (未给 --x86-elf/执行失败?)")
        body = re.sub(r"UK_X86_RC=-?\d+", "", t["x86_exec"]).strip()
        body = "\n".join(l for l in body.splitlines()
                         if WATERMARK not in l).strip()
        if not body:
            errs.append("x86_exec 无程序输出")
    return errs


def _strict_errors(raws, m):
    """严格校验 v11+v12 (第十八阶段升入 judge): 只查在场字段的
    一致性/形态, 缺失字段不翻红 (基础项判定另管必需标记);
    在场但不一致/重复冲突/额外行必红。返回错误列表。"""
    errs = []
    def txt(name):
        # fake 水印行不算探针内容 (origin/watermark 另行判定)
        return "\n".join(
            l for l in raws.get(name, b"").decode(
                errors="replace").splitlines()
            if WATERMARK not in l)
    # --- getprop: CRLF (v11) / 重复键冲突 (v12)
    if b"\r" in raws.get("getprop", b""):
        errs.append("strict getprop 含 CRLF (v11)")
    seen = {}
    for k, v in re.findall(r"\[([^]]+)]: \[([^]]*)]", txt("getprop")):
        if k in seen and seen[k] != v:
            errs.append("strict getprop 重复键冲突 %s (v12)" % k)
        seen[k] = v
    props = seen
    dev = m.get("device") or {}
    # --- manifest device 与 props 全字段一致 (v11 release + v12 其余)
    for prop, field in (("ro.build.version.sdk", "sdk"),
                        ("ro.build.version.release", "release"),
                        ("ro.build.fingerprint", "fingerprint"),
                        ("ro.product.model", "model"),
                        ("ro.product.cpu.abi", "abi")):
        if prop in props and props[prop] != dev.get(field):
            errs.append("strict manifest %s 与 getprop %s 不一致 (v11/v12)"
                        % (field, prop))
    # --- fingerprint 分段一致 (v11 product + v12 brand/device/
    #     release/type/tags; 完整五段形态才查后四项)
    fp = props.get("ro.build.fingerprint", "")
    seg = fp.split("/")
    if len(seg) >= 2 and "ro.product.name" in props and \
            seg[1] != props["ro.product.name"]:
        errs.append("strict fingerprint product 段与 ro.product.name "
                    "不一致 (v11)")
    fm = re.fullmatch(r"([^/]+)/([^/]+)/([^:/]+):([^/]+)/([^/]+)/"
                      r"([^:]+):([^/]+)/(.+)", fp)
    if fm:
        for val, prop in ((fm.group(1), "ro.product.brand"),
                          (fm.group(3), "ro.product.device"),
                          (fm.group(4), "ro.build.version.release"),
                          (fm.group(7), "ro.build.type"),
                          (fm.group(8), "ro.build.tags")):
            if prop in props and props[prop] != val:
                errs.append("strict fingerprint 段与 %s 不一致 (v12)"
                            % prop)
    # --- abilist (v11 重复/空项 + v12 abilist64/abi 包含)
    for prop in ("ro.product.cpu.abilist", "ro.product.cpu.abilist64"):
        if prop in props:
            parts = props[prop].split(",")
            if "" in parts or len(parts) != len(set(parts)):
                errs.append("strict %s 含空项/重复 (v11)" % prop)
    abi = props.get("ro.product.cpu.abi")
    if abi and "ro.product.cpu.abilist" in props and \
            abi not in props["ro.product.cpu.abilist"].split(","):
        errs.append("strict abilist 不含 abi %s (v12)" % abi)
    if abi and "ro.product.cpu.abilist64" in props and \
            props["ro.product.cpu.abilist64"].split(",")[0] != abi:
        errs.append("strict abilist64 首项非 abi %s (v12)" % abi)
    # --- cpuinfo (v11 编号连续/Features 一致 + v12 asimd 在场)
    proc_ids = [int(x) for x in re.findall(
        r"^processor\s*:\s*(\d+)", txt("cpuinfo"), re.M)]
    if proc_ids != list(range(len(proc_ids))):
        errs.append("strict cpuinfo processor 编号不连续 %r (v11)"
                    % proc_ids)
    feats = re.findall(r"^Features\s*:\s*(.+)$", txt("cpuinfo"), re.M)
    if len(set(feats)) > 1:
        errs.append("strict cpuinfo 各核 Features 不一致 (v11)")
    for f in feats:
        if "asimd" not in f.split():
            errs.append("strict cpuinfo Features 无 asimd (v12)")
    # --- binder_devs (v11 路径重复/group 非 root + v12 major/minor)
    paths = re.findall(r"(/dev/\S+)\s*$", txt("binder_devs"), re.M)
    if len(paths) != len(set(paths)):
        errs.append("strict binder_devs 路径重复 %r (v11)" % paths)
    minors = []
    for line in txt("binder_devs").splitlines():
        mm = re.match(r"\S+\s+\d+\s+(\S+)\s+(\S+)\s+(\d+),\s*(\d+)\s",
                      line)
        if "/dev/" in line and mm:
            if mm.group(2) != "root":
                errs.append("strict binder_devs group 非 root (v11)")
            if mm.group(3) != "10":
                errs.append("strict binder_devs major 非 10 (v12)")
            minors.append(mm.group(4))
    if len(minors) != len(set(minors)):
        errs.append("strict binder_devs minor 重复 %r (v12)" % minors)
    # --- id (v11 groups 含 root + v12 context 形态)
    gm = re.search(r"groups=([^\s]+)", txt("id"))
    if gm and "0(root)" in gm.group(1):
        errs.append("strict id groups 含 root 组 (v11)")
    cm = re.search(r"context=(\S+)", txt("id"))
    if cm and cm.group(1) not in ("u:r:shell:s0", "u:r:su:s0"):
        errs.append("strict id context 非 shell/su %r (v12)"
                    % cm.group(1))
    # --- selinux 额外行 (v11 policyvers + v12 enforce)
    for name, pat in (("selinux_policyvers", r"\d+"),
                      ("selinux_enforce", r"[01]")):
        if name in raws and "No such file" not in txt(name):
            lines = [l.strip() for l in txt(name).splitlines()
                     if l.strip()]
            if len(lines) != 1 or not re.fullmatch(pat, lines[0]):
                errs.append("strict %s 含额外行/非法值 %r (v11/v12)"
                            % (name, lines))
    # --- serial/config sha 形态 (v11 大写 hex + v12 config sha)
    if "serial_sha256" in m and not re.fullmatch(
            r"[0-9a-f]{64}", str(m.get("serial_sha256") or "")):
        errs.append("strict serial_sha256 非小写 hex64 (v11)")
    if m.get("origin") == "adb" and not m.get("serial_sha256"):
        errs.append("strict origin=adb 无 serial_sha256 (v12)")
    cfg = m.get("config") or {}
    for k, v in cfg.items():
        if k.endswith("_sha256") and not re.fullmatch(
                r"[0-9a-f]{64}", str(v or "")):
            errs.append("strict config %s 非小写 hex64 (v12)" % k)
    for k in ("pkg", "bin", "rootfs", "x86"):
        if not isinstance(cfg.get(k), str) or not cfg.get(k):
            errs.append("strict config 缺 %s 登记 (v12)" % k)
    # --- uname (v11 双架构 token + v12 内核版本与 proc_version 一致)
    arch = [t for t in txt("uname").split()
            if t in ("aarch64", "x86_64", "armv7l", "i686")]
    if "uname" in raws and arch != ["aarch64"]:
        errs.append("strict uname 架构 token 非恰一 aarch64 %r (v11)"
                    % arch)
    pm = re.match(r"Linux version (\S+)", txt("proc_version"))
    ut = txt("uname").split()
    if pm and len(ut) >= 3 and ut[0] == "Linux" and ut[2] != pm.group(1):
        errs.append("strict uname 内核版本与 proc_version 不一致 (v12)")
    # --- page_size 档位 (v12)
    if "page_size" in raws:
        lines = [l.strip() for l in txt("page_size").splitlines()
                 if l.strip()]
        if lines not in (["4096"], ["16384"], ["65536"]):
            errs.append("strict page_size 非 4096/16384/65536 单行 %r "
                        "(v12)" % lines)
    # --- seccomp 值域/重复冲突 (v12)
    sc = {}
    for k, v in re.findall(r"^(Seccomp|NoNewPrivs):\s*(\S+)",
                           txt("seccomp_status"), re.M):
        if k in sc and sc[k] != v:
            errs.append("strict seccomp_status 重复键冲突 %s (v12)" % k)
        sc[k] = v
        if k == "Seccomp" and v not in ("0", "1", "2"):
            errs.append("strict Seccomp 值非法 %r (v12)" % v)
        if k == "NoNewPrivs" and v not in ("0", "1"):
            errs.append("strict NoNewPrivs 值非法 %r (v12)" % v)
    # --- 标记行重复 (v12): RC/关键行恰一行, 重复冲突行藏失败必红
    for probe, pat in (("cap_info", r"UK_CAP_RC=-?\d+"),
                       ("native_direct", r"UK_NATIVE_RC=-?\d+"),
                       ("gpu_bridge", r"UK_GPU_RC=-?\d+"),
                       ("gpu_bridge", r"gpu stats draws -> -?\d+"),
                       ("gpu_bridge", r"gpu caps backend -> -?\d+"),
                       ("terminal", r"UK_TERM_RC=-?\d+"),
                       ("terminal", r"terminal: chan_req=\d+"),
                       ("x86_exec", r"UK_X86_RC=-?\d+"),
                       ("apk_install", r"versionCode=\d+"),
                       ("apk_install", r"^package:"),
                       ("jni_lib", r"lib/arm64-v8a/libukernel_jni\.so")):
        if probe in raws:
            n = len(re.findall(pat, txt(probe), re.M))
            if n != 1:
                errs.append("strict %s 标记 %s 出现 %d 次须恰 1 (v12)"
                            % (probe, pat, n))
    # --- created_utc 可解析 (v12)
    try:
        datetime.fromisoformat(str(m.get("created_utc")))
    except (TypeError, ValueError):
        errs.append("strict created_utc 缺失/不可解析 (v12)")
    return errs

def judge(pack):
    """返回 (verdict, errors)。verdict 三值, 无 SKIP:
    VALID-STRUCTURE / FAKE-NOT-EVIDENCE / INVALID。"""
    verdict, errs, _ = judge_items(pack)
    return verdict, errs


def judge_items(pack):
    """返回 (verdict, errors, {item: PASS|FAIL})。"""
    errs, items = [], {k: "FAIL" for k in ITEMS}
    mpath = os.path.join(pack, "manifest.json")
    if not os.path.isfile(mpath):
        return "INVALID", ["manifest.json 缺失"], items
    try:
        m = json.load(open(mpath, encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        return "INVALID", ["manifest 解析失败 %s" % e], items
    if m.get("schema") != SCHEMA:
        errs.append("schema 不符 %r (须 %s)" % (m.get("schema"), SCHEMA))
    origin = m.get("origin")
    if origin not in ("adb", "fake"):
        errs.append("origin 非法 %r" % origin)
    if not re.fullmatch(r"[0-9a-f]{64}", str(m.get("collector_sha256") or "")):
        errs.append("collector_sha256 非 sha256")
    # items 登记须与判定表逐项一致 (改登记必红)
    reg = m.get("items") or {}
    for k, v in ITEMS.items():
        r = reg.get(k) or {}
        if list(r.get("probes") or []) != list(v) or r.get("claim") != CLAIMS[k]:
            errs.append("items 登记不符 %s" % k)
    if set(reg) != set(ITEMS):
        errs.append("items 集合不符 %s" % sorted(reg))
    raws, probes = {}, m.get("probes") or {}
    for name, p in probes.items():
        f = os.path.join(pack, p.get("file", ""))
        if not os.path.isfile(f):
            errs.append("探针文件缺失 %s" % name); continue
        data = open(f, "rb").read()
        raws[name] = data
        if _sha(data) != p.get("sha256"):
            errs.append("探针哈希不符 %s (变异/篡改)" % name)
        if len(data) != p.get("bytes"):
            errs.append("探针字节数不符 %s" % name)
    for name in REQUIRED:
        if name not in raws:
            errs.append("必需探针缺失 %s (无 SKIP)" % name)
    # 探针命令须与 config 生成的期望命令一致 (改命令冒充必红);
    # apk_install_action 为采集动作记录, 不在此列。
    cfg = m.get("config") or {}
    expect = dict(all_probes(pkg=cfg.get("pkg") or DEFAULT_PKG,
                             bin_path=cfg.get("bin") or DEV_BIN,
                             rootfs=cfg.get("rootfs") or DEFAULT_ROOTFS,
                             x86_path=cfg.get("x86") or DEV_X86))
    for name, cmd in expect.items():
        if name in probes and probes[name].get("cmd") != cmd:
            errs.append("探针命令不符 %s" % name)
    # 严格 v12: 未知探针/探针文件路径冒充/安全探针 exit 非 0
    for name, p in probes.items():
        if name not in expect and name != "apk_install_action":
            errs.append("strict 未知探针登记 %s (v12)" % name)
        if p.get("file") != "raw/%s.txt" % name:
            errs.append("strict 探针文件路径不符 %s %r (v12)"
                        % (name, p.get("file")))
        if name in ("getprop", "uname", "cpuinfo", "id", "page_size",
                    "apk_install_action") and p.get("exit") != 0:
            errs.append("strict 探针 %s exit=%r 非 0 (v12)"
                        % (name, p.get("exit")))
    errs.extend(_strict_errors(raws, m))
    watermarked = [n for n, d in raws.items() if WATERMARK.encode() in d]
    if watermarked and origin != "fake":
        errs.append("原始文件带 fake 水印 %s 但 origin=%r (冒充真机)" %
                    (watermarked, origin))
    if origin == "fake" and set(REQUIRED) <= set(raws) and \
            not set(REQUIRED) <= set(watermarked):
        errs.append("origin=fake 但必需探针缺水印")
    enf = raws.get("selinux_enforce", b"").decode(errors="replace")
    enf_vals = [l.strip() for l in enf.splitlines() if l.strip() in ("0", "1")]
    if "selinux_enforce" in raws and not enf_vals and "No such file" not in enf:
        errs.append("selinux_enforce 值非法 (只记录不判定, 但须 0/1 或不存在)")
    for k in ITEMS:
        ie = _item_errors(k, raws, m)
        items[k] = "PASS" if not ie else "FAIL"
        errs.extend("%s: %s" % (k, e) for e in ie)
    if errs:
        return "INVALID", errs, items
    if origin == "fake":
        return "FAKE-NOT-EVIDENCE", ["origin=fake 夹具, 不是真机证据"], items
    return "VALID-STRUCTURE", [], items


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("collect", "fake"):
        p = sub.add_parser(name); p.add_argument("--out", required=True)
        if name == "collect":
            p.add_argument("--adb"); p.add_argument("--serial")
            p.add_argument("--pkg", default=DEFAULT_PKG)
            p.add_argument("--apk"); p.add_argument("--bin", dest="bin_local")
            p.add_argument("--x86-elf", dest="x86_local")
            p.add_argument("--rootfs", default=DEFAULT_ROOTFS)
    p = sub.add_parser("judge"); p.add_argument("pack")
    a = ap.parse_args()
    if a.cmd == "fake":
        return cmd_fake(a.out)
    if a.cmd == "collect":
        return cmd_collect(a.out, a.adb, a.serial, pkg=a.pkg, apk=a.apk,
                           bin_local=a.bin_local, x86_local=a.x86_local,
                           rootfs=a.rootfs)
    verdict, errs, items = judge_items(a.pack)
    print("judge: %s" % verdict)
    for k in ITEMS:
        print(" item %-14s %s (%s)" % (k, items[k], CLAIMS[k]))
    for e in errs:
        print(" -", e)
    return {"VALID-STRUCTURE": 0, "INVALID": 2, "FAKE-NOT-EVIDENCE": 3}[verdict]


if __name__ == "__main__":
    sys.exit(main())
