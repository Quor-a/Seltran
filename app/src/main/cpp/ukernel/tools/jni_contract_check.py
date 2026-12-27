#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""jni_contract_check.py — JNI 桥的静态契约校验 (无 Android SDK/NDK 时也能跑)。

无 Java UI / Gradle 壳层；交付物止于 AArch64 CLI 与
`libukernel_jni.so`。本工具把"能静态确定的全部一致性"逐条断言，
与 tools/jni_harness.c 的动态 JNI 端到端一起构成可复核闭环:
  1. ukernel_jni.c 的 JNI 导出函数 <-> jni_harness.c 的声明集合
  2. JNI 函数名前缀 Java_org_ukernel_UkBridge_ 与固定包名/类名一致
  3. Android.mk 模块名 <-> build_jni_arm64.sh 产物路径
  4. Android.mk 的 -Dmain / BUILD_SHARED_LIBRARY / BUILD_EXECUTABLE / -lm，
     Application.mk 唯一目标 ABI = arm64-v8a
  5. jni 模块 include ../src/ukernel.c 复用内核层而不重复编译 CLI 主文件
  6. C 侧输出的 JSON 字段覆盖 CLI 等价信息
  7. 仓库无 Java / Gradle / Manifest 壳层残留
用法: python3 tools/jni_contract_check.py
"""
import os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def rd(p): return open(os.path.join(ROOT, p), encoding='utf-8').read()

fails = []
def chk(cond, msg):
    if cond: print('PASS ' + msg)
    else:
        print('FAIL ' + msg); fails.append(msg)

C = rd('jni/ukernel_jni.c')
MK = rd('jni/Android.mk')
APPMK = rd('jni/Application.mk')
SH = rd('build_jni_arm64.sh')
HARNESS = rd('tools/jni_harness.c')

PREFIX = 'Java_org_ukernel_UkBridge_'

# 1. JNI 导出集合
exports = {}
for m in re.finditer(r'JNIEXPORT jstring JNICALL\s*\n(Java_org_ukernel_UkBridge_(\w+))\s*\(([^)]*)\)', C):
    full, name, args = m.group(1), m.group(2), m.group(3)
    exports[name] = [x.strip() for x in args.split(',') if x.strip()]
chk(len(exports) == 5, 'JNI 桥声明 5 个 native 方法 (assemble/run/runUkl/runBytes/profiles)')
chk(set(exports) == {'assemble', 'run', 'runUkl', 'runBytes', 'profiles'},
    'native 方法集合一致: %s' % sorted(exports))
for name, cps in exports.items():
    got = [re.sub(r'\s+', ' ', p).strip() for p in cps]
    want = ['JNIEnv *', 'jclass']
    chk(len(got) >= 2 and all(w in g for w, g in zip(want, got[:2])),
        '  %-10s 签名前两参为 JNIEnv*/jclass (%d 个参数)' % (name, len(got)))

# 2. 包名 / 类名前缀
chk(all(full.startswith(PREFIX) for full in
        re.findall(r'JNIEXPORT jstring JNICALL\s*\n(Java_[\w]+)', C)),
    'JNI 函数名前缀统一为 %s (org.ukernel / UkBridge)' % PREFIX)

# 3. 模块名 / 构建脚本产物
lib = 'ukernel_jni'
chk('LOCAL_MODULE     := %s' % lib in MK and 'lib%s.so' % lib in SH,
    'Android.mk 模块 %s <-> build_jni_arm64.sh 产物 lib%s.so' % (lib, lib))
chk('build/arm64-v8a/libukernel_jni.so' in SH and 'app/src/main/jniLibs' not in SH,
    'NDK 产物落在 build/arm64-v8a/ (无 UI 壳层路径)')
chk('-Dmain=ukernel_cli_main' in MK and 'BUILD_SHARED_LIBRARY' in MK and
    'BUILD_EXECUTABLE' in MK and '-lm' in MK,
    'Android.mk 同时产出 CLI 可执行文件与 JNI 共享库, 且 -Dmain/-lm 齐备')
jni_mod = MK.split('LOCAL_MODULE     := ukernel_jni', 1)[1].split('include $(BUILD_SHARED_LIBRARY)')[0]
chk('ukernel_jni.c' in jni_mod and '../src/ukernel.c' not in jni_mod and
    '#include "../src/ukernel.c"' in C,
    'JNI 模块 include ukernel.c 复用内核层而不重复编译 CLI 主文件')
chk('APP_ABI' in APPMK and 'arm64-v8a' in APPMK and
    'armeabi' not in APPMK and 'x86_64' not in APPMK,
    'Application.mk 唯一目标 ABI = arm64-v8a (无 armeabi/x86_64)')

# 4. harness 声明覆盖
hnames = set(re.findall(r'jstring (Java_org_ukernel_UkBridge_\w+)\(', HARNESS))
chk(hnames == set(PREFIX + n for n in exports),
    'jni_harness.c 声明覆盖全部 %d 个 JNI 导出' % len(exports))

# 5. JSON 字段
# 阶段 3 第三步后尾部字段由 jni_run_tail_fields_c 纯 C 裁判 / Rust 编排层
# 组成, 裁判用的是 jb_*_c 名字且首参为 o (非 &o), 正则需同时覆盖两种。
out_keys = set(re.findall(r'jb_(?:cstr|str|num|bool)(?:_c)?\(&?[oob]*,\s*"(\w+)"', C))
out_keys |= set(re.findall(r'\\"(\w+)\\":', C))
chk({'ok','err','output','trace','steps','exit','info','size','entry','disasm','text','count'} <= out_keys,
    'C 侧输出字段覆盖 CLI 等价信息 (ok/err/output/trace/steps/exit/...)')

# 6. 无 Java / Gradle / Manifest 壳层残留
leftovers = []
for d, ds, fs in os.walk(ROOT):
    ds[:] = [x for x in ds if x not in ('build', 'rust', '__pycache__')]
    for f in fs:
        if f.endswith(('.java', '.apk', '.gradle', '.xml')) or f == 'AndroidManifest.xml':
            leftovers.append(os.path.relpath(os.path.join(d, f), ROOT))
chk(not leftovers, '源码树无 Java/Gradle/Manifest 壳层残留 (%s)' % leftovers)

print()
if fails:
    print('契约校验: %d 项失败' % len(fails)); sys.exit(1)
print('契约校验: 全部通过 (%d 个 native 方法, 唯一 ABI arm64-v8a)' % len(exports))
