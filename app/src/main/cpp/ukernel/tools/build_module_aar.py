#!/usr/bin/env python3
"""手工组装 ukernel 标准模块 AAR (模块收口 M3 phase3)。

仓库无 Gradle wrapper/SDK 钉版, AGP 的 prefabPublishing 路未在此验证;
本工具按 AAR 布局手工组装同形产物, 供宿主工程直接 implementation
files(...) 或解包核对, 不冒充 AGP 构建:

  AndroidManifest.xml          package=org.ukernel, minSdk 26
  classes.jar                  org/ukernel/UkBridge.class (javac --release 8)
  R.txt                        空 (无资源)
  proguard.txt                 keep UkBridge native 面
  jni/arm64-v8a/libukernel{,_jni}.so          (ZIP_STORED 不压缩)
  prefab/prefab.json
  prefab/modules/ukernel{,_jni}/module.json
  prefab/modules/ukernel{,_jni}/include/ukernel/ukernel_api.h
  prefab/modules/ukernel{,_jni}/libs/android.arm64-v8a/lib*.so (STORED)

.so 来源: --so-dir 指定目录下的 libukernel.so + libukernel_jni.so
(缺省 module/prefab 两模块 libs 位的预置 arm64 产物)。缺任一响亮失败,
不组装假 AAR。条目时间戳固定, 同输入同输出字节。
GPL-3.0-or-later; x86 翻译按现状编入双库, 不删除。
"""
import argparse
import io
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STAMP = (2026, 12, 30, 0, 0, 0)

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="org.ukernel">
    <uses-sdk android:minSdkVersion="26" />
</manifest>
"""

PROGUARD = """# ukernel 标准模块: UkBridge native 面与 JNI 导出名三方钉死, 不得混淆改名
-keep class org.ukernel.UkBridge { native <methods>; }
"""


def fail(msg):
    print("build_module_aar: %s" % msg, file=sys.stderr)
    return 2


def find_javac():
    cand = [os.environ.get("JAVAC"), shutil.which("javac")]
    jh = os.environ.get("JAVA_HOME")
    if jh:
        cand.append(os.path.join(jh, "bin", "javac"))
    cand.append(os.path.expanduser(
        "~/workspace/tools/jdk-17.0.21.1+2/bin/javac"))
    for c in cand:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


def build_classes_jar(tmp):
    javac = find_javac()
    if not javac:
        return None, "javac not found (set JAVAC or JAVA_HOME)"
    src = os.path.join(
        ROOT, "module/src/main/java/org/ukernel/UkBridge.java")
    out = os.path.join(tmp, "classes")
    os.makedirs(out)
    r = subprocess.run([javac, "--release", "8", "-d", out, src],
                       capture_output=True, text=True)
    if r.returncode != 0:
        return None, "javac failed: %s" % (r.stderr.strip()[:400])
    cls = os.path.join(out, "org/ukernel/UkBridge.class")
    if not os.path.isfile(cls):
        return None, "UkBridge.class not produced"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for dirpath, _dirs, files in os.walk(out):
            for fn in sorted(files):
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, out)
                info = zipfile.ZipInfo(rel, STAMP)
                info.compress_type = zipfile.ZIP_DEFLATED
                with open(full, "rb") as f:
                    z.writestr(info, f.read())
    return buf.getvalue(), None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--so-dir", default=None,
                    help="含 libukernel.so/libukernel_jni.so 的目录; "
                         "缺省用 module/prefab 预置位")
    ap.add_argument("--out", required=True, help="输出 .aar 路径")
    args = ap.parse_args()

    if args.so_dir:
        sos = {n: os.path.join(args.so_dir, n)
               for n in ("libukernel.so", "libukernel_jni.so")}
    else:
        sos = {
            "libukernel.so": os.path.join(
                ROOT, "module/prefab/modules/ukernel/libs/"
                      "android.arm64-v8a/libukernel.so"),
            "libukernel_jni.so": os.path.join(
                ROOT, "module/prefab/modules/ukernel_jni/libs/"
                      "android.arm64-v8a/libukernel_jni.so"),
        }
    for name, path in sos.items():
        if not os.path.isfile(path):
            return fail("missing %s at %s (先 NDK 构建双库)" % (name, path))

    with tempfile.TemporaryDirectory() as tmp:
        classes, err = build_classes_jar(tmp)
        if err:
            return fail(err)

        entries = []  # (arcname, bytes, stored)

        def add(arc, data, stored=False):
            entries.append((arc, data, stored))

        def add_file(arc, path, stored=False):
            with open(path, "rb") as f:
                add(arc, f.read(), stored)

        add("AndroidManifest.xml", MANIFEST.encode())
        add("classes.jar", classes)
        add("R.txt", b"")
        add("proguard.txt", PROGUARD.encode())
        for name in ("libukernel.so", "libukernel_jni.so"):
            add_file("jni/arm64-v8a/" + name, sos[name], stored=True)
        add_file("prefab/prefab.json",
                 os.path.join(ROOT, "module/prefab/prefab.json"))
        for mod, lib in (("ukernel", "libukernel.so"),
                         ("ukernel_jni", "libukernel_jni.so")):
            base = os.path.join(ROOT, "module/prefab/modules", mod)
            add_file("prefab/modules/%s/module.json" % mod,
                     os.path.join(base, "module.json"))
            add_file("prefab/modules/%s/include/ukernel/ukernel_api.h"
                     % mod,
                     os.path.join(base, "include/ukernel/ukernel_api.h"))
            add_file("prefab/modules/%s/libs/android.arm64-v8a/%s"
                     % (mod, lib), sos[lib], stored=True)

        out_dir = os.path.dirname(os.path.abspath(args.out))
        os.makedirs(out_dir, exist_ok=True)
        tmp_out = args.out + ".tmp"
        with zipfile.ZipFile(tmp_out, "w") as z:
            for arc, data, stored in entries:
                info = zipfile.ZipInfo(arc, STAMP)
                info.compress_type = (zipfile.ZIP_STORED if stored
                                      else zipfile.ZIP_DEFLATED)
                info.external_attr = 0o644 << 16
                z.writestr(info, data)
        os.replace(tmp_out, args.out)
    print("aar=%s bytes=%d entries=%d"
          % (args.out, os.path.getsize(args.out), len(entries)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
