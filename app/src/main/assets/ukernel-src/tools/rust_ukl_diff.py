#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_ukl_diff.py — 阶段 1 第二步: 业务路径端到端对拍 (C 版 vs AVC 走 Rust 版)。

自己用当前 src/*.c 编译一份**不含** -DUK_WITH_RUST_UKP 的纯 C 参照
(build/ukernel-c-ref), 与 build/ukernel-rs 在相同参数下跑同样示例,
比较 exit code / stdout / stderr 三者逐字一致。

这验证的是业务影响面: AVC 转发给 Rust Policy 实例后, .ukl 示例的
syscall 结果、AVC 允许/拒绝、audit 侧输出、neverallow 加载校验都不变。

用法: python3 tools/rust_ukl_diff.py
退出码 0=0 处分歧, 1=有分歧。
"""
import os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def R(*p): return os.path.join(ROOT, *p)
C = R('build', 'ukernel-c-ref')
RS = R('build', 'ukernel-rs')
POL = R('build', 'policies', 'android37.ukp')

def check(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond: F.append(msg)
F = []

def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.returncode, r.stdout, r.stderr

# 编译纯 C 参照 (本文件自带, 不依赖回归传入的 build/ukernel 是否为最新)
CFLAGS = ['-std=c99', '-O2', '-Wno-misleading-indentation', '-Wno-format-truncation',
          '-D_POSIX_C_SOURCE=200809L', '-Isrc']
b = run(['gcc'] + CFLAGS + ['-o', C, 'src/ukernel.c', 'src/uk_arm64.c',
                            'src/uk_arm64_asm.c', '-lm'])
check(b[0] == 0, '纯 C 参照二进制由当前源码编译成功')

# (示例, 额外参数, 说明)
CASES = [
    (['--api', '37', '--policy', POL, 'examples/hello.ukl'], 'hello / api37'),
    (['--api', '26', '--policy', R('build/policies/android26.ukp'), 'examples/hello.ukl'], 'hello / api26'),
    (['--api', '37', '--policy', POL, '--allow-control', 'examples/selinux_demo.ukl'], 'selinux_demo'),
    (['--api', '37', '--policy', POL, '--allow-control', 'examples/hooks_demo.ukl'], 'hooks_demo / api37'),
    (['--api', '26', '--policy', R('build/policies/android26.ukp'), '--allow-control', 'examples/hooks_demo.ukl'], 'hooks_demo / api26'),
    (['--api', '37', 'examples/aosp_hooks.ukl'], 'aosp_hooks / api37'),
    (['--api', '26', 'examples/aosp_hooks.ukl'], 'aosp_hooks / api26'),
    (['--api', '37', '--policy', POL, 'examples/cross_version.ukl'], 'cross_version'),
    (['--api', '37', '--permissive', '--policy', POL, '--allow-control', 'examples/selinux_demo.ukl'], 'selinux_demo / permissive'),
    (['--api', '37', 'examples/exec_demo.ukl'], 'exec_demo (neverallow/EXEC 负向路径)'),
]

print('业务路径端到端对拍: 纯 C 参照 vs AVC/汇编器走 Rust 的混合 CLI')
# 追加全部 .ukl 示例 (相同参数, 允许非零退出但两边必须逐字一致)
for f in sorted(os.listdir(R('examples'))):
    if f.endswith('.ukl') and not any(('examples/'+f) in a for a,_ in CASES):
        CASES.append((['--api','37','--allow-control','--policy',POL,'examples/'+f], 'examples/'+f))
okn = 0
for args, name in CASES:
    a = run([C] + args)
    z = run([RS] + args)
    good = (a == z)
    check(good, '%s: exit/stdout/stderr 逐字一致' % name)
    if not good:
        print('   C :', a)
        print('   RS:', z)
    else: okn += 1

print('---- %d 个业务示例, %d 处分歧 ----' % (okn, len(F)))
sys.exit(1 if F else 0)
