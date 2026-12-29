#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_poc_header.py — 从 rust/src/*.rs 的 C ABI 导出生成 C 头文件。

这是 cbindgen 的**确定性降级路径 / 签名校验器**: 稀疏索引镜像 (ustc) 偶发
403, 由 `tools/crates_mirror_proxy.py` 带重试代理承接后 cbindgen 已可正常安装,
仓库头由真 cbindgen 生成。本工具做 Rust 源码 -> C 声明的文本映射 (类型表固定、
无依赖), `--check` 时校验仓库头的**导出签名集合**与 lib.rs 一致 (允许注释差异),
再由 `tools/rust_poc_check.py` 用 cbindgen 逐字复现 + gcc 编译 C 探针 +
链接 Rust staticlib 做真实符号/类型验证, 不是自己说了算。

与 `rust/cbindgen.toml` 的导出白名单保持一致。
用法: python3 tools/rust_poc_header.py [--check] [--output PATH]
"""
import os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIBS = [os.path.join(ROOT, 'rust', 'src', 'lib.rs'),
        os.path.join(ROOT, 'rust', 'src', 'ukp.rs'),
        os.path.join(ROOT, 'rust', 'src', 'asm.rs'),
        os.path.join(ROOT, 'rust', 'src', 'enc.rs'),
        os.path.join(ROOT, 'rust', 'src', 'enc2.rs'),
        os.path.join(ROOT, 'rust', 'src', 'parse.rs'),
        os.path.join(ROOT, 'rust', 'src', 'line.rs'),
        os.path.join(ROOT, 'rust', 'src', 'prep.rs'),
        os.path.join(ROOT, 'rust', 'src', 'sym.rs'),
        os.path.join(ROOT, 'rust', 'src', 'mnem.rs'),
        os.path.join(ROOT, 'rust', 'src', 'instr.rs'),
        os.path.join(ROOT, 'rust', 'src', 'aloop.rs'),
        os.path.join(ROOT, 'rust', 'src', 'vparse.rs'),
        os.path.join(ROOT, 'rust', 'src', 'vparse2.rs'),
        os.path.join(ROOT, 'rust', 'src', 'vparse3.rs'),
        os.path.join(ROOT, 'rust', 'src', 'vparse4.rs'),
        os.path.join(ROOT, 'rust', 'src', 'vparse5.rs'),
        os.path.join(ROOT, 'rust', 'src', 'vparse6.rs'),
        os.path.join(ROOT, 'rust', 'src', 'vparse7.rs'),
        os.path.join(ROOT, 'rust', 'src', 'vparse8.rs'),
        os.path.join(ROOT, 'rust', 'src', 'vparse9.rs'),
        os.path.join(ROOT, 'rust', 'src', 'vparse10.rs'),
        os.path.join(ROOT, 'rust', 'src', 'jnijson.rs'),
        os.path.join(ROOT, 'rust', 'src', 'jnicap.rs'),
        os.path.join(ROOT, 'rust', 'src', 'jnitail.rs')]
HDR = os.path.join(ROOT, 'rust', 'include', 'ukernel_rust_poc.h')
CFG = os.path.join(ROOT, 'rust', 'cbindgen.toml')

# 固定的 Rust -> C 类型表 (本项目 PoC 只用到这几种)
TMAP = {
    'u32': 'uint32_t', 'i32': 'int32_t', 'u64': 'uint64_t', 'i64': 'int64_t',
    'usize': 'uintptr_t', 'isize': 'intptr_t', 'u8': 'uint8_t', 'i8': 'int8_t',
    'u16': 'uint16_t', 'i16': 'int16_t', 'f32': 'float', 'f64': 'double',
    'bool': 'bool',
    # std::ffi 的 C 类型别名 (Rust 侧 extern "C" 签名用)
    'c_char': 'char', 'c_int': 'int', 'c_uint': 'unsigned int',
    'c_void': 'void', 'std::ffi::c_void': 'void',
    'c_long': 'long', 'c_ulong': 'unsigned long', 'c_void': 'void',
    # repr(C) 结构体 (cbindgen 生成 typedef struct ... )
    'UkRsLineOut': 'struct UkRsLineOut',
    'UkRsPrepOut': 'struct UkRsPrepOut',
    'UkRsMnemOut': 'struct UkRsMnemOut',
    'UkRsSuffixOut': 'struct UkRsSuffixOut',
    'UkRsInstrOut': 'struct UkRsInstrOut',
    'UkRsAsmLoopCfg': 'struct UkRsAsmLoopCfg',
    'UkRsAsmLoopOut': 'struct UkRsAsmLoopOut',
    'UkRsJbuf': 'struct UkRsJbuf',
}

def ctype(t):
    """Rust 类型 -> C 声明; 支持多层指针 (*const *const c_char 等)。
    规则: `*const X` = 指向 const X 的指针; `*mut X` = 指向 X 的指针。
    从内向外逐层包裹, 给指针类型加 const 用后置 `*const`。
    """
    t = t.strip()
    layers = []
    while t.startswith('*const ') or t.startswith('*mut '):
        layers.append('const' if t.startswith('*const ') else 'mut')
        t = t.split(' ', 1)[1].strip()
    cur = TMAP.get(t, 'void')
    for l in reversed(layers):          # 内层 -> 外层
        if l == 'const':
            cur = (cur + 'const') if '*' in cur else ('const ' + cur)
        cur = cur + ' *'
    return cur

def parse_exports(text):
    """提取 #[unsafe(no_mangle)] pub [unsafe] extern "C" fn ..."""
    out = []
    pat = re.compile(
        r'#\[unsafe\(no_mangle\)\]\s*pub\s+(?:unsafe\s+)?extern\s+"C"\s+fn\s+(\w+)\s*\(([^)]*)\)\s*(?:->\s*([^{}]+?))?\s*\{',
        re.S)
    for m in pat.finditer(text):
        name, args, ret = m.group(1), m.group(2), m.group(3) or ''
        cs = []
        for a in args.split(','):
            a = a.strip()
            if not a: continue
            nm, t = a.split(':', 1)
            cs.append('%s %s' % (ctype(t), nm.strip()))
        out.append((name, cs, ctype(ret.strip()) if ret.strip() else 'void'))
    return sorted(out)

def render(exports):
    lines = [
        '/* 由 tools/rust_poc_header.py 从 rust/src/lib.rs 生成 (cbindgen 降级路径); 请勿手改。',
        ' * 有 cbindgen 时可用: cbindgen --config rust/cbindgen.toml --output <path> rust/src/lib.rs',
        ' */',
        '#ifndef UKERNEL_RUST_POC_H',
        '#define UKERNEL_RUST_POC_H',
        '',
        '#include <stdint.h>',
        '#include <stddef.h>',
        '',
        '#ifdef __cplusplus',
        'extern "C" {',
        '#endif',
        '',
    ]
    for name, args, ret in exports:
        lines.append('%s %s(%s);' % (ret, name, ', '.join(args) if args else 'void'))
    lines += ['', '#ifdef __cplusplus', '}', '#endif', '', '#endif /* UKERNEL_RUST_POC_H */', '']
    return '\n'.join(lines)

def main():
    text = '\n'.join(open(p, encoding='utf-8').read() for p in LIBS)
    exp = parse_exports(text)
    if not exp:
        print('FAIL 未从 lib.rs 提取到 C ABI 导出'); return 1
    cfg = open(CFG, encoding='utf-8').read()
    names = [e[0] for e in exp]
    for n in names:
        if n not in cfg:
            print('FAIL cbindgen.toml 导出白名单缺 %s' % n); return 1
    inc = re.search(r'include\s*=\s*\[(.*?)\]', cfg, re.S)
    wl = re.findall(r'"([^"]+)"', inc.group(1)) if inc else []
    if set(wl) != set(names):
        print('FAIL 导出与 cbindgen.toml 白名单不一致: want=%s wl=%s' % (sorted(names), sorted(wl)))
        return 1
    content = render(exp)
    if '--check' in sys.argv:
        # 仓库头优先由真 cbindgen 生成; 这里只校验**导出签名集合**与 lib.rs 一致,
        # 允许 cbindgen 与降级渲染在注释/include 列表上有差异 (由 gcc+链接器验签)。
        cur = open(HDR, encoding='utf-8').read() if os.path.exists(HDR) else ''
        norm = lambda x: re.sub(r'\s+', '', x)
        want = {norm('%s %s(%s)' % (r, n, ', '.join(a) or 'void')) for n, a, r in exp}
        got = set()
        # cbindgen 会把参数多的声明折成多行, 也会把 Rust extern 块里引用的
        # libc 声明 (realloc/free) 如实输出。按 ';' 分段、以导出函数名为锚点
        # 提取返回类型/参数, 避免返回类型里的 * 与函数名被贪婪正则拆开。
        decl = re.sub(r'/\*.*?\*/', '', cur, flags=re.S)
        for seg in decl.split(';'):
            m = re.search(r'\b((?:uk_rs_|uk_rust_)\w+)\s*\(([^()]*)\)\s*$', seg, re.S)
            if not m: continue
            name, args = m.group(1), m.group(2)
            ret = seg[:m.start()].strip().split('\n')[-1].strip()
            sig = norm('%s %s(%s)' % (ret, name, args))
            if '(*' in sig:
                continue   # repr(C) 结构体里的函数指针字段, 不是导出函数
            got.add(sig)
        if want != got:
            print('FAIL 头文件导出签名与 lib.rs 不一致: want=%s got=%s' % (sorted(want), sorted(got)))
            return 1
        if 'UKERNEL_RUST_POC_H' not in cur:
            print('FAIL 头文件缺少 include guard'); return 1
        print('PASS 头文件与 lib.rs 的 %d 个 C ABI 导出一致' % len(exp))
        return 0
    out = sys.argv[sys.argv.index('--output') + 1] if '--output' in sys.argv else HDR
    os.makedirs(os.path.dirname(out), exist_ok=True)
    open(out, 'w', encoding='utf-8').write(content)
    print('生成 %s (%d 个导出)' % (out, len(exp)))
    for n, a, r in exp: print('  %s %s(%s)' % (r, n, ', '.join(a) or 'void'))
    return 0

if __name__ == '__main__': sys.exit(main())
