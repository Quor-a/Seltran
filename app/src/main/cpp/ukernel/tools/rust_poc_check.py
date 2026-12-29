#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_poc_check.py — 阶段 0 Rust PoC 的静态契约检查 + 动态实跑验证。

静态部分 (不依赖 rustc/cargo, 任何环境都可跑):
  - Cargo.toml 的 crate-type、release panic 策略
  - lib.rs 的 C ABI 导出、catch_unwind、null 检查、错误码与 Safety 契约
  - cbindgen.toml 导出白名单、生成头与 lib.rs 签名一致
  - 与 upstream/RUST-REWRITE-AUDIT.md 的路线声明一致

动态部分 (检测到 cargo 才跑; 否则明确打印 SKIP, 不伪装成通过):
  1. cargo build --release + cargo test --release
  2. gcc 把 C 探针 (include 生成头) 链接到 libukernel_rust_poc.a,
     实跑对拍 zlib 标准向量 0xCBF43926 与 NULL/空输入错误码约定
  3. cargo build --release --target aarch64-linux-android, 用 NDK clang
     静态链接出 AArch64 探针, 检查 PT_TLS p_align>=64 (Bionic 约束),
     再由 QEMU 实跑同一组对拍
  4. cbindgen 可用时优先用它生成头并比对; 不可用时用降级生成脚本

工具链由 tools/deploy_rust.sh 自行部署到 build/rust-toolchain。
退出码: 0=检查全过(动态部分可能 SKIP); 1=有失败; 2=文件缺失
"""
import os, sys, re, shutil, subprocess, tempfile, zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
R = lambda *p: os.path.join(ROOT, *p)
LOCAL_CARGO = R('build', 'rust-toolchain', 'bin', 'cargo')
import os as _os
_NDK = _os.environ.get('UK_NDK', _os.environ.get('ANDROID_NDK_HOME',''))
NDK_CLANG = _NDK + '/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang'
NDK_READELF = _NDK + '/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf'
QEMU = R('build', 'qemu-tools', 'bin', 'qemu-aarch64-static')

def rd(p):
    try: return open(p, encoding='utf-8').read()
    except OSError: return None

def check(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond: FAILS.append(msg)

# cargo 会通过 PATH 找 rustc; 本地部署的工具链不在系统 PATH 时须显式注入
ENV = dict(os.environ)
ENV['PATH'] = R('build', 'rust-toolchain', 'bin') + os.pathsep + ENV.get('PATH', '')

def run(cmd, **kw):
    kw.setdefault('env', ENV)
    return subprocess.run(cmd, capture_output=True, text=True, **kw)

FAILS = []

def static_checks():
    cargo = rd(R('rust', 'Cargo.toml'))
    lib = rd(R('rust', 'src', 'lib.rs'))
    cb = rd(R('rust', 'cbindgen.toml'))
    hdr = rd(R('rust', 'include', 'ukernel_rust_poc.h'))
    probe = rd(R('rust', 'c', 'poc_probe.c'))
    audit = rd(R('upstream', 'RUST-REWRITE-AUDIT.md'))
    check(all(x is not None for x in (cargo, lib, cb, hdr, probe, audit)),
          'Rust PoC 六处资产齐备')
    if not all(x is not None for x in (cargo, lib, cb, hdr, probe, audit)):
        return
    check('crate-type = ["staticlib", "lib"]' in cargo, 'Cargo.toml 产出 staticlib + lib')
    check('panic = "unwind"' in cargo and 'panic = "abort"' not in cargo,
          'release 保留 unwind (由边界 catch_unwind 兜底, 不靠 abort)')
    check(re.search(r'#\[unsafe\(no_mangle\)\]\s*pub extern "C" fn uk_rust_poc_version', lib) is not None,
          'uk_rust_poc_version 是 no_mangle 的 C ABI 导出')
    check(re.search(r'pub unsafe extern "C" fn uk_rust_poc_crc32', lib) is not None,
          'uk_rust_poc_crc32 是 unsafe extern "C" 边界')
    check('std::panic::catch_unwind' in lib, 'extern "C" 边界由 catch_unwind 兜住 panic')
    check('data.is_null()' in lib and 'u32::MAX' in lib, 'NULL 检查与错误码返回约定')
    check('std::slice::from_raw_parts' in lib and '# Safety' in lib,
          '裸指针转切片且有 Safety 契约文档')
    check('fn crc32_iso' in lib and '#[cfg(test)]' in lib, '纯 Rust 语义可独立 cargo test')
    check('0xCBF4_3926' in lib and '0xEDB8_8320' in lib, '对拍 zlib 标准向量与多项式')
    check('language = "C"' in cb and 'uk_rust_poc_crc32' in cb and 'uk_rust_poc_version' in cb,
          'cbindgen.toml 为 C 且导出白名单覆盖两个符号')
    check('uint32_t uk_rust_poc_crc32(' in hdr and 'uint32_t uk_rust_poc_version(void)' in hdr,
          'cbindgen 生成的仓库 C 头含两个导出签名')
    check('#include "ukernel_rust_poc.h"' in probe, 'C 探针包含生成头 (由 gcc/链接器验签)')
    hchk = run([sys.executable, R('tools', 'rust_poc_header.py'), '--check'])
    check(hchk.returncode == 0 and 'PASS' in hchk.stdout,
          '生成头与 lib.rs 的 C ABI 导出逐签名一致')
    check('staticlib' in audit and 'cbindgen' in audit and 'catch_unwind' in audit,
          '排查报告声明的路线与 PoC 一致')
    check('阶段 0' in audit, '排查报告含阶段 0 验收路线')

def dynamic_checks():
    cargo = shutil.which('cargo') or (LOCAL_CARGO if os.access(LOCAL_CARGO, os.X_OK) else None)
    if not cargo:
        print('SKIP Rust 工具链缺失: 跳过 cargo build / C 链接实跑 (静态契约已全过)')
        return
    print('---- 动态实跑 (检测到 cargo) ----')
    manifest = R('rust', 'Cargo.toml')
    r = run([cargo, 'build', '--release', '--manifest-path', manifest])
    check(r.returncode == 0, 'cargo build --release 成功' if r.returncode == 0
          else 'cargo build 失败: ' + r.stderr.strip()[:200])
    if r.returncode: return
    a = R('rust', 'target', 'release', 'libukernel_rust_poc.a')
    check(os.path.exists(a), '产出 libukernel_rust_poc.a')
    t = run([cargo, 'test', '--release', '--manifest-path', manifest])
    m = re.search(r'(\d+) passed; (\d+) failed', t.stdout)
    npass = int(m.group(1)) if m else 0
    nfail = int(m.group(2)) if m else -1
    check(t.returncode == 0 and npass >= 4 and nfail == 0,
          'cargo test 的 %d 个纯 Rust 单测通过 (含 ukp 模块)' % npass)
    probe = R('rust', 'c', 'poc_probe.c')
    with tempfile.TemporaryDirectory() as td:
        exe = os.path.join(td, 'probe')
        link = run(['gcc', '-O2', '-I', R('rust', 'include'), '-o', exe, probe, a,
                    '-lm', '-lpthread', '-ldl'])
        check(link.returncode == 0, 'gcc 链接 Rust staticlib + 生成头成功' if link.returncode == 0
              else 'gcc 链接失败: ' + link.stderr.strip()[:200])
        if link.returncode: return
        q = run([exe])
        check(q.returncode == 0 and 'crc=0xCBF43926' in q.stdout and
              'null_err=0xFFFFFFFF' in q.stdout and 'empty=0xDEADBEEF' in q.stdout,
              'C 探针实跑对拍 zlib 标准向量 / NULL 错误码 / 空输入约定')
        check(zlib.crc32(b'123456789') == 0xCBF43926, 'Python zlib 独立裁判向量一致')
        cb = shutil.which('cbindgen') or (R('build', 'rust-toolchain', 'bin', 'cbindgen')
              if os.access(R('build', 'rust-toolchain', 'bin', 'cbindgen'), os.X_OK) else None)
        if not cb:
            check(False, 'cbindgen 已部署 (tools/deploy_rust.sh)')
            return
        h = os.path.join(td, 'ukernel_rust_poc.h')
        rr = run([cb, '--config', R('rust', 'cbindgen.toml'), '--output', h,
                  R('rust', 'src', 'lib.rs')])
        gen, hdr = rd(h) or '', rd(R('rust', 'include', 'ukernel_rust_poc.h')) or ''
        check(rr.returncode == 0 and 'uk_rust_poc_crc32' in gen,
              'cbindgen 生成 C 头含导出签名')
        check(gen == hdr, 'cbindgen 生成头与仓库头逐字一致 (真 cbindgen 而非降级脚本)')
        check('uintptr_t n' in gen and 'uint32_t uk_rust_poc_version(void)' in gen,
              'cbindgen 头保留 usize->uintptr_t 与 C ABI 签名')
    # ---- AArch64 目标交叉编译 + Bionic TLS 约束 + QEMU 实跑 ----
    arm_a = R('rust', 'target', 'aarch64-linux-android', 'release', 'libukernel_rust_poc.a')
    ab = run([cargo, 'build', '--release', '--manifest-path', manifest,
              '--target', 'aarch64-linux-android'])
    check(ab.returncode == 0 and os.path.exists(arm_a),
          'cargo 交叉编译 aarch64-linux-android staticlib 成功' if ab.returncode == 0
          else 'aarch64 交叉编译失败: ' + ab.stderr.strip()[:200])
    if ab.returncode: return
    if not (os.access(NDK_CLANG, os.X_OK) and os.access(QEMU, os.X_OK)):
        print('SKIP NDK/QEMU 缺失: 跳过 AArch64 探针链接与实跑 (交叉编译已通过)')
        return
    out = R('build', 'arm64-v8a', 'rust_poc_probe')
    os.makedirs(os.path.dirname(out), exist_ok=True)
    lk = run([NDK_CLANG, '-O2', '-static', '-o', out, probe, '-I', R('rust', 'include'),
              arm_a, R('tools', 'arm64_tls_align.s'), '-lm'])
    check(lk.returncode == 0, 'NDK clang 静态链接 C+Rust AArch64 探针成功' if lk.returncode == 0
          else 'NDK 链接失败: ' + lk.stderr.strip()[:200])
    if lk.returncode: return
    f = run(['file', '-b', out]).stdout
    check('ELF 64-bit LSB executable, ARM aarch64' in f and 'statically linked' in f,
          'AArch64 探针是静态 ELF64 ARM aarch64 (非 x86)')
    if os.access(NDK_READELF, os.X_OK):
        ph = run([NDK_READELF, '-l', out]).stdout
        tls = next((l for l in ph.splitlines() if l.strip().startswith('TLS')), '')
        align = int(tls.split()[-1], 0) if tls else 0
        check(align >= 64, 'PT_TLS p_align=%d >= 64 (AArch64 Bionic 静态链接约束)' % align)
    q = run([QEMU, out])
    check(q.returncode == 0 and 'crc=0xCBF43926' in q.stdout,
          'QEMU 实跑 AArch64 C+Rust 混合界面对拍 zlib 标准向量')

def main():
    print('Rust PoC 阶段 0 契约检查')
    static_checks()
    if not FAILS:
        dynamic_checks()
    print('---- %d 项失败 ----' % len(FAILS))
    return 1 if FAILS else 0

if __name__ == '__main__': sys.exit(main())
