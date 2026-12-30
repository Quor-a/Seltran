#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""jni_contract_check.py — JNI 桥的静态契约校验 (无 Android SDK/NDK 时也能跑)。

第五阶段 H 起含 android-app/ APK 形态登记壳 (Java/Manifest, 未构建)。
本工具把"能静态确定的全部一致性"逐条断言，
与 tools/jni_harness.c 的动态 JNI 端到端一起构成可复核闭环:
  1. ukernel_jni.c 的 JNI 导出函数 <-> jni_harness.c 的声明集合
  2. JNI 函数名前缀 Java_org_ukernel_UkBridge_ 与固定包名/类名一致
  3. Android.mk 模块名 <-> build_jni_arm64.sh 产物路径
  4. Android.mk 的 -Dmain / BUILD_SHARED_LIBRARY / BUILD_EXECUTABLE / -lm，
     Application.mk 唯一目标 ABI = arm64-v8a
  5. jni 模块 include ../src/ukernel.c 复用内核层而不重复编译 CLI 主文件
  6. C 侧输出的 JSON 字段覆盖 CLI 等价信息
  7. android-app Java native 集合 <-> C 导出 <-> exports.map 三方一致;
     Manifest package/minSdk 与登记一致; module/ 标准模块交付面
     (M3) 同三方一致; 壳外无 Java/Gradle/APK 残留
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
chk(len(exports) == 12, 'JNI 桥声明 12 个 native 方法 (assemble/run/runUkl/runBytes/profiles/terminal/machineCaps/findingExport/findingExportPage/deviceVirt/registerDeviceHost/gpuExecutor)')
chk(set(exports) == {'assemble', 'run', 'runUkl', 'runBytes', 'profiles', 'terminal', 'machineCaps', 'findingExport', 'findingExportPage', 'deviceVirt', 'registerDeviceHost', 'gpuExecutor'},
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
chk({'chan_req','chan_used','chan_reason','sepolicy','policyvers'} <= out_keys,
    'terminal JSON 字段含双通道报告与画像 (chan_*/sepolicy/policyvers)')

# 6. android-app APK 形态登记壳三方一致 (第五阶段 H)
JAVA = rd('android-app/src/org/ukernel/UkBridge.java')
jnames = set(re.findall(r'public static native String (\w+)\(', JAVA))
chk(jnames == set(exports),
    'UkBridge.java native 集合与 C 导出一致: %s' % sorted(jnames))
chk('System.loadLibrary("ukernel_jni")' in JAVA,
    'UkBridge 加载 libukernel_jni.so')
EMAP = rd('jni/exports.map')
enames = set(re.findall(r'(Java_org_ukernel_UkBridge_\w+);', EMAP))
chk(enames == set(PREFIX + n for n in exports),
    'exports.map 导出集合与 C/Java 一致 (%d 个)' % len(enames))
# 模块收口 M1: JNI_OnLoad 必须在 global, 否则 local:* 隐藏入口,
# ART 调不到、uk_jvm 恒 NULL、RegisterNatives 永不执行
chk(re.search(r'global:[^}]*\bJNI_OnLoad;', EMAP, re.S) is not None and
    'JNIEXPORT jint JNICALL JNI_OnLoad' in C,
    'exports.map global 含 JNI_OnLoad 且 C 有定义 (14 符号导出面)')
# RegisterNatives 表与 UkBridge.java 方法名/签名逐项一致 (改包名注册路)
_JT = {'String': 'Ljava/lang/String;', 'int': 'I', 'long': 'J',
       'boolean': 'Z', 'byte[]': '[B', 'Object': 'Ljava/lang/Object;'}
jsigs = {}
for m in re.finditer(r'public static native String (\w+)\(([^)]*)\)', JAVA):
    params = [p.strip() for p in m.group(2).split(',') if p.strip()]
    jsigs[m.group(1)] = '(' + ''.join(
        _JT[p.rsplit(None, 1)[0]] for p in params) + ')Ljava/lang/String;'
# 表项签名可能跨行字符串拼接, 先拼回再解析
_table = C.split('uk_jni_methods[] = {', 1)[1].split('};', 1)[0]
_table = re.sub(r'"\s*\n\s*"', '', _table)
rtab = {m.group(1): (m.group(2), m.group(3)) for m in re.finditer(
    r'\{"(\w+)",\s*"([^"]+)",\s*\(void \*\)(Java_org_ukernel_UkBridge_\w+)\}',
    _table)}
chk(set(rtab) == set(jsigs) and
    all(rtab[n][0] == jsigs[n] and rtab[n][1] == PREFIX + n for n in jsigs),
    'RegisterNatives 表 12 项与 UkBridge.java 签名/fnPtr 逐项一致')
chk('RegisterNatives(env, cls, uk_jni_methods' in C and
    'UK_JNI_BRIDGE_CLASS' in C and '"org/ukernel/UkBridge"' in C,
    'JNI_OnLoad 经 RegisterNatives 注册桥类 (UK_JNI_BRIDGE_CLASS 可改包名)')
# phase2: 运行时桥类名协商 (env 优先/编译期兜底/非法名跳过)
chk('getenv("UK_JNI_BRIDGE_CLASS")' in C and
    'uk_jni_bridge_class_valid' in C and
    'uk_jni_register_class_source' in C,
    'JNI_OnLoad 运行时协商桥类 (env UK_JNI_BRIDGE_CLASS 优先, 宏兜底)')
# phase3: env 多候选/点名归一/版本协商/注册账本回传 machineCaps
chk('uk_jni_bridge_class_normalize' in C and
    'uk_jni_register_count' in C and
    'jni_register_status' in C and 'jni_register_class' in C and
    'JNI_VERSION_1_4' in C,
    'JNI_OnLoad 多候选归一协商 + 注册账本 machineCaps 回传')
# phase4: Unicode 桥类名/多分隔符/账本扩面 attempted/failed/skipped
chk('uk_jni_register_attempted' in C and 'uk_jni_register_failed' in C and
    'uk_jni_register_skipped' in C and 'jni_register_classes' in C and
    'strpbrk(p, ";,:")' in C,
    'JNI_OnLoad Unicode 桥类 + 账本扩面 machineCaps 回传')
# phase5: 补充平面 CESU 内部名归一 + classes 截断计数回传
chk('uk_jni_bridge_class_ledger_form' in C and 'CESU' in C and
    'jni_register_classes_truncated' in C,
    'JNI_OnLoad 补充平面 CESU 桥类 + classes 截断账本回传')
# phase6: JNI_OnUnload 卸载注销 + 保留全局引用 + 卸载账本回传
chk(re.search(r'global:[^}]*\bJNI_OnUnload;', EMAP, re.S) is not None and
    'JNIEXPORT void JNICALL JNI_OnUnload' in C and
    'UnregisterNatives' in C and 'uk_jni_registered_refs' in C and
    'jni_unload_count' in C and 'jni_retained_failed' in C,
    'JNI_OnUnload 卸载注销桥类 + 清 uk_jvm/账本 machineCaps 回传')
# phase7: JNI_OnUnload 释放设备宿主全局引用 + dv 解绑 + 释放账本回传
chk('uk_jni_host_released' in C and 'uk_jni_host_release_failed' in C and
    'jni_host_released' in C and 'jni_host_release_failed' in C and
    'g_dv_host_ref' in C.split('JNI_OnUnload(JavaVM *vm, void *reserved) {',
                               1)[1].split('\n}\n', 1)[0],
    'JNI_OnUnload 释放设备宿主全局引用 + dv 解绑 machineCaps 回传')
# phase8: 生命周期锁 + 在飞计数, 卸载等在飞归零, 卸载中新分发拒绝
chk('uk_jni_lifecycle_lock' in C and 'uk_jni_inflight' in C and
    'uk_jni_dispatch_begin' in C and 'uk_jni_unloading' in C and
    'jni_unload_waits' in C and
    'jni_dispatch_rejected_unloading' in C,
    'JNI 生命周期锁在飞计数 + 卸载等待/拒绝账本 machineCaps 回传')
# phase9: 同线程重入分发显式拒绝 (dv 回调/类加载回调重入不自锁)
chk('uk_jni_locked_depth' in C and 'uk_jni_lifecycle_depth' in C and
    'uk_jni_dispatch_rejected_reentrant' in C and
    'jni_dispatch_rejected_reentrant' in C,
    'JNI 同线程重入分发拒绝 + 账本 machineCaps 回传')
# phase10: 拒绝抛 IllegalStateException (重入/卸载消息区分 + 抛账本)
chk('uk_jni_throw_rejected' in C and
    'java/lang/IllegalStateException' in C and
    'jni_dispatch_rejected_thrown' in C and
    'jni_dispatch_rejected_throw_failed' in C,
    'JNI 分发拒绝抛 IllegalStateException + 抛账本 machineCaps 回传')
# phase11: 拒绝诊断记录 (last op/reason/深度/序号) + pending 入口拒绝仍计数
chk('uk_jni_record_reject' in C and 'uk_jni_op_name' in C and
    'jni_last_reject_op' in C and 'jni_last_reject_reason' in C and
    'jni_last_reject_seq' in C,
    'JNI 分发拒绝诊断记录 last op/reason/深度/序号 machineCaps 回传')
# phase12: 拒绝历史环 (最近 16 条 seq:op:reason:深度 + dropped)
chk('uk_jni_reject_history_format' in C and
    'UK_JNI_REJECT_HISTORY_MAX 16' in C and
    'jni_reject_history' in C and
    'jni_reject_history_count' in C and
    'jni_reject_history_dropped' in C,
    'JNI 分发拒绝历史环最近16条 + dropped machineCaps 回传')
# phase13: 拒绝按 op 分账 (12 op 双原因累计 + unknown 防御账)
chk('uk_jni_reject_by_op_format' in C and
    'UK_JNI_REJECT_OP_SLOTS 12' in C and
    'jni_reject_by_op' in C and
    'jni_reject_by_op_total' in C and
    'jni_reject_unknown_op' in C,
    'JNI 分发拒绝按 op 分账双原因 + unknown machineCaps 回传')
# phase14: 拒绝时间窗 (256 时间戳环 1s/10s/60s + retained/dropped)
chk('uk_jni_reject_window_format' in C and
    'UK_JNI_REJECT_TIME_RING 256' in C and
    'jni_reject_window' in C and
    'jni_reject_window_retained' in C and
    'jni_first_reject_ms' in C and
    'jni_last_reject_ms' in C,
    'JNI 分发拒绝时间窗1s/10s/60s + retained/dropped machineCaps 回传')
# phase15: 逐 op 时间窗 (时间环带 op, retained(1s/10s/60s))
chk('uk_jni_reject_window_by_op_format' in C and
    'uk_jni_reject_time_op' in C and
    'jni_reject_window_by_op' in C,
    'JNI 分发拒绝逐op时间窗 retained(1s/10s/60s) machineCaps 回传')
# phase16: 跨线程回调等待账本 (holder/等待者/callback_waits)
chk('uk_jni_lock_acquire_tracked' in C and
    'uk_jni_lock_wait_format' in C and
    'uk_jni_callback_enter' in C and
    'jni_lock_wait_ledger' in C and
    'jni_lock_callback_waits' in C,
    'JNI 跨线程回调等待账本 holder/等待者/callback_waits machineCaps 回传')
# module/ 标准模块交付面 (M3 Prefab/AAR 骨架) 与 C 导出三方一致,
# 非壳外残留: 桥类 native 集合/包名/loadLibrary 同 android-app
MJAVA = rd('module/src/main/java/org/ukernel/UkBridge.java')
mnames = set(re.findall(r'public static native String (\w+)\(', MJAVA))
chk(mnames == set(exports) and 'package org.ukernel;' in MJAVA and
    'System.loadLibrary("ukernel_jni")' in MJAVA,
    'module UkBridge.java native 集合/包名/loadLibrary 与 C 一致')
MMANIFEST = rd('module/src/main/AndroidManifest.xml')
chk('android.permission.INTERNET' not in MMANIFEST and
    '<activity' not in MMANIFEST,
    'module Manifest 无权限无 Activity (纯库交付面)')
MANIFEST = rd('android-app/AndroidManifest.xml')
# phase2: Manifest 现口径为真机验收壳 (AcceptanceActivity 启动器 +
# INTERNET/本地网络/共享目录权限均显式声明, 12-29 起), 旧
# 「无 INTERNET」断言已过期; 不删权限, 按现面核对。
chk('package="org.ukernel"' in MANIFEST and
    'android:minSdkVersion="26"' in MANIFEST and
    '.TerminalActivity' in MANIFEST and
    '.AcceptanceActivity' in MANIFEST and
    'android.permission.INTERNET' in MANIFEST,
    'Manifest package/minSdk26/Terminal+AcceptanceActivity/权限显式声明')
ACT = rd('android-app/src/org/ukernel/TerminalActivity.java')
chk('UkBridge.terminal(' in ACT, 'TerminalActivity 调用 UkBridge.terminal')
leftovers = []
for d, ds, fs in os.walk(ROOT):
    # seltran-shell/ 为第十五阶段切片 E 分离合并的 Seltran shell
    # (GPL-3.0-or-later, 同一项目), 非 android-app 壳外残留
    # module/ 为 M3 标准模块交付面 (上已三方核对), 非残留
    # research/ 为只读资料面 (clean-room 分析下载, 不编译入
    # 产物), 其内 .java 等为资料本体, 非壳外残留 (phase10)
    ds[:] = [x for x in ds if x not in ('build', 'rust', '__pycache__',
                                         'android-app', 'seltran-shell',
                                         'module', 'research')]
    for f in fs:
        if f.endswith(('.java', '.apk', '.gradle')) or f == 'AndroidManifest.xml':
            leftovers.append(os.path.relpath(os.path.join(d, f), ROOT))
chk(not leftovers, 'android-app 壳外无 Java/Gradle/APK 残留 (%s)' % leftovers)

print()
if fails:
    print('契约校验: %d 项失败' % len(fails)); sys.exit(1)
print('契约校验: 全部通过 (%d 个 native 方法, 唯一 ABI arm64-v8a)' % len(exports))
