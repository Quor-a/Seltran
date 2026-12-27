#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""file_contexts_bin.py — AOSP/libselinux `file_contexts.bin` 官方二进制格式解析与导入。

依据 libselinux/utils/sefcontext_compile.c 的 "File Format" 注释、label_file.h 的
版本宏与 libselinux/src/label_file.c 的 load_mmap()：
    u32 magic = SELINUX_MAGIC_COMPILED_FCONTEXT (0xf97cff8a)
    u32 version (1..SELINUX_COMPILED_FCONTEXT_REGEX_ARCH=5)
    if version >= PCRE_VERS(2): u32 len + pcre version string (EXCLUDING nul)
    if version >= REGEX_ARCH(5): u32 len + regex arch string (EXCLUDING nul)
    u32 nstems;  nstems * (u32 stem_len EXCLUDING nul + stem bytes INCLUDING nul)
    u32 nregex;  nregex * (
        u32 ctx_len INCLUDING nul + raw context bytes,
        u32 regex_len + original regex string (including stem),
        u32 mode bits (>= MODE=3) / mode_t (<= PCRE_VERS),
        s32 stem_id,
        u32 has_meta_chars,
        u32 prefix_len (>= PREFIX_LEN=4),
        u32 pcre_data_len + bytes,
        u32 pcre_study_data_len + bytes )
版本宏 (label_file.h):
    NOPCRE_VERS=1, PCRE_VERS=2, MODE=3, PREFIX_LEN=4, REGEX_ARCH=5。

`file_contexts.bin` 由 sefcontext_compile 从 file_contexts 文本生成，与
`/sys/fs/selinux/policy` 的 policydb 是两个独立文件；真机的路径标签覆盖面
主要来自这里（见 AOSP《建构 SELinux 政策》的 file_contexts.bin 级联图）。

用法:
  python3 tools/file_contexts_bin.py --selftest
  python3 tools/file_contexts_bin.py --check file_contexts.bin
  python3 tools/file_contexts_bin.py --to-cil out.cil file_contexts.bin
  python3 tools/file_contexts_bin.py --make out.bin

匹配语义: label_file.c compile_regex() 把表达式包成 ^...$ (PCRE_DOTALL),
lookup_all() 逆序遍历 least-to-most-specific 的 spec_arr, 最具体者胜;
spec_hasMetaChars()/compare_regex_spec() 用 prefix_len 与总长度排序。
本工程 pcre_to_ere() 把 PCRE 专有构造降级翻译成 POSIX ERE (UKP 路径表规范表示),
path_mode() 再按「剩余部分不含元字符」映射到 UKP filecon mode 0/1/2/3;
C 侧用 POSIX ERE (REG_EXTENDED|REG_NOSUB) 编译 ^...$ 做官方 PCRE2 的教学近似,
无 POSIX 等价的构造 (前后向断言/反向引用/懒惰量词等) 明确跳过并计数。
"""
import argparse, os, re, struct, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SELINUX_MAGIC_COMPILED_FCONTEXT = 0xf97cff8a
NOPCRE_VERS, PCRE_VERS, MODE_VERS, PREFIX_LEN_VERS, REGEX_ARCH_VERS = 1, 2, 3, 4, 5
MAX_VERS = REGEX_ARCH_VERS
VERSION_NAME = {1: 'NOPCRE_VERS', 2: 'PCRE_VERS', 3: 'MODE',
                4: 'PREFIX_LEN', 5: 'REGEX_ARCH'}

# label_file.h string_to_mode 的 S_IF* 位 (Linux asm-generic)
MODE_NAMES = {0x0000: '', 0x1000: 'f', 0x2000: 'c', 0x4000: 'd',
              0x6000: 'b', 0x8000: '-', 0xa000: 'l', 0xc000: 's'}

# libselinux label_file.h spec_hasMetaChars(): 遇到 \ 跳过下一字符, 其余元字符即命中
META = set('.^$?*+|[({')


def cil_quote(text):
    """CIL 引号串转义: ukp_pack tokenizer 把 \\x 还原成 x, 正则的反斜杠需加倍。"""
    return text.replace('\\', '\\\\').replace('"', '\\"')


def has_meta(regex):
    i, n = 0, len(regex)
    while i < n:
        if regex[i] == '\\': i += 2; continue
        if regex[i] in META: return True
        i += 1
    return False


def path_mode(regex):
    """映射到 UKP filecon 的 mode: 0=exact 1=前缀 2=后缀 3=正则。

    与 libselinux 官方一致: exact/尾部 .*/头部 * 先判, 其余含元字符的走真实正则。"""
    if regex.endswith('*') or regex.endswith('.*'):
        return 1, regex.rstrip('*').rstrip('.')
    if regex.startswith('*'):
        return 2, regex.lstrip('*')
    return (3, regex) if has_meta(regex) else (0, regex)


# ---- PCRE -> POSIX ERE 降级翻译 -------------------------------------------
# 官方 libselinux 用 PCRE2 (PCRE2_DOTALL|PCRE2_NO_AUTO_CAPTURE) 编译 ^...$；
# 本工程 C 侧用 POSIX ERE (REG_EXTENDED|REG_NOSUB)。把 PCRE 专有构造中
# 「有 POSIX 等价写法」的部分降级翻译，其余无等价者明确拒绝并计数。
EReplace = {'d': '[0-9]', 'D': '[^0-9]',
            'w': '[A-Za-z0-9_]', 'W': '[^A-Za-z0-9_]',
            's': '[[:space:]]', 'S': '[^[:space:]]',
            'A': '', 'z': '', 'Z': ''}          # 外层已 ^...$ 锚定
ERejectEscape = set('bBKCpPQ') | set('123456789')  # 词边界/反向引用/属性/引用
ERejectGroup = ('(?=', '(?!', '(?<=', '(?<!', '(?>', '(?#', '(?P', '(?<',
                '(?i', '(?-', '(?R', '(*')


def pcre_to_ere(regex):
    """把 file_contexts 的 PCRE 正则降级翻译成 POSIX ERE 串；无等价构造返回 None。

    翻译: (?: -> ( ;  \\d/\\D/\\w/\\W/\\s/\\S -> POSIX 字符类;  \\A/\\z/\\Z -> 去掉
    (外层已锚定);  \\. 等普通转义原样保留。
    拒绝: 前后向断言/原子组/命名组/内联标志/反向引用/\\b/\\p/\\Q/懒惰量词/
    POSIX ERE 无法编译的语法。翻译后用 Python re 做语法预检。
    """
    out, i, n, in_class = [], 0, len(regex), False
    while i < n:
        c = regex[i]
        if c == '\\':
            if i + 1 >= n: return None
            e = regex[i + 1]
            if e in EReplace:
                if in_class: return None        # 字符类内不能塞入 [0-9] 之类
                out.append(EReplace[e]); i += 2; continue
            if e in ERejectEscape or e.isalpha(): return None
            out.append('\\' + e); i += 2; continue
        if c == '(':
            if regex.startswith('(?:', i): out.append('('); i += 3; continue
            for g in ERejectGroup:
                if regex.startswith(g, i): return None
            out.append('('); i += 1; continue
        if c == '[': in_class = True
        elif c == ']': in_class = False
        if c in '*+?' and i + 1 < n and regex[i + 1] == '?': return None  # 懒惰量词
        if c == '}' and i + 1 < n and regex[i + 1] == '?': return None
        out.append(c); i += 1
    ere = ''.join(out)
    # Python re 不认 POSIX 字符类 [[:space:]] (且会告警 nested set), 预检时
    # 替换成等价的最简类, 只校验整体语法; POSIX 类的合法性由 C 侧 regcomp 把关。
    probe = re.sub(r'\[\[:[a-z]+:\]\]', '[a]', ere)
    try: re.compile(probe)
    except re.error: return None
    return ere


def path_mode(regex):
    """映射到 UKP filecon 的 mode: 0=exact 1=前缀 2=后缀 3=正则。

    先经 pcre_to_ere() 归一化成 POSIX ERE（UKP 路径表的规范表示），再按
    「剩余部分不含元字符」判定前缀/后缀捷径，其余含元字符的走真实正则。
    无法翻译时返回 (None, None)。"""
    if regex.startswith('*'):
        # UKP 后缀记法 `*suffix` 不是 ERE（开头 * 无重复对象）, 单独归一化后缀本体
        ere = pcre_to_ere(regex[1:])
        if ere is None or has_meta(ere): return None, None
        return 2, ere
    ere = pcre_to_ere(regex)
    if ere is None: return None, None
    if ere.endswith('.*') and not has_meta(ere[:-2]): return 1, ere[:-2]
    if ere.endswith('*') and not has_meta(ere[:-1]): return 1, ere[:-1]
    return (3, ere) if has_meta(ere) else (0, ere)


class FCtxError(Exception):
    pass


class Reader:
    def __init__(self, data):
        self.d, self.o, self.n = data, 0, len(data)
    def take(self, k):
        if k < 0 or self.o + k > self.n: raise FCtxError('truncated at byte %d of %d' % (self.o, self.n))
        b = self.d[self.o:self.o + k]; self.o += k; return b
    def u32(self): return struct.unpack('<I', self.take(4))[0]
    def i32(self): return struct.unpack('<i', self.take(4))[0]
    def s(self):
        return self.take(self.u32()).split(b'\x00', 1)[0].decode('utf-8', 'replace')
    def blob(self): return self.take(self.u32())


class Spec:
    def __init__(self, ctx, regex, mode, stem_id, has_meta, prefix_len, pcre, study):
        self.ctx, self.regex, self.mode = ctx, regex, mode
        self.stem_id, self.has_meta, self.prefix_len = stem_id, has_meta, prefix_len
        self.pcre, self.study = pcre, study
    def __repr__(self):
        return 'Spec(%r,%r,stem=%d,meta=%d,prefix=%d)' % (
            self.regex, self.ctx, self.stem_id, self.has_meta, self.prefix_len)


class FCtxBin:
    def __init__(self, data):
        r = Reader(data)
        self.magic = r.u32()
        if self.magic != SELINUX_MAGIC_COMPILED_FCONTEXT:
            raise FCtxError('bad magic 0x%08x (expected 0xf97cff8a)' % self.magic)
        self.version = r.u32()
        if not NOPCRE_VERS <= self.version <= MAX_VERS:
            raise FCtxError('unsupported version %d (max %d)' % (self.version, MAX_VERS))
        self.reg_version = r.s() if self.version >= PCRE_VERS else ''
        self.reg_arch = r.s() if self.version >= REGEX_ARCH_VERS else ''
        self.stems = []
        for _ in range(r.u32()):
            n = r.u32()
            if n == 0 or n > (1 << 20): raise FCtxError('bad stem length %d' % n)
            self.stems.append(r.take(n + 1).split(b'\x00', 1)[0].decode('utf-8', 'replace'))
        self.specs = []
        for _ in range(r.u32()):
            ctx = r.s()
            regex = r.s()
            mode = r.u32()
            stem_id = r.i32()
            has_meta = r.u32()
            prefix_len = r.u32() if self.version >= PREFIX_LEN_VERS else 0
            pcre = r.blob()
            study = r.blob()
            if stem_id >= len(self.stems) or stem_id < -1:
                raise FCtxError('stem_id %d out of range (%d stems)' % (stem_id, len(self.stems)))
            self.specs.append(Spec(ctx, regex, mode, stem_id, has_meta, prefix_len, pcre, study))
        self.consumed = r.o
        if r.o != r.n: raise FCtxError('trailing bytes: %d of %d consumed' % (r.o, r.n))

    def check(self):
        e = []
        for i, s in enumerate(self.specs):
            if not s.ctx.startswith('u:object_r:') and not s.ctx.startswith('u:r:'):
                e.append('spec %d 上下文 %r 不是 SELinux 完整串' % (i, s.ctx))
            if s.prefix_len > len(s.regex):
                e.append('spec %d prefix_len %d > regex 长度 %d' % (i, s.prefix_len, len(s.regex)))
        return e

    def to_cil(self):
        """映射到本工程 CIL `filecon`：exact / 尾部 .* 前缀 / 头部 * 后缀 /
        真实正则 (mode=3)。CIL 保留官方原始 PCRE 串（忠实输入），UKP 打包时
        再经 path_mode() 归一化成 POSIX ERE。返回 (lines, skipped, nregex, ntrans)。"""
        lines, skipped = [], []
        nregex = ntrans = 0
        for s in self.specs:
            mode, ere = path_mode(s.regex)
            if mode is None:
                skipped.append(s.regex); continue
            lines.append('(filecon "%s" "%s")' % (cil_quote(s.regex), cil_quote(s.ctx)))
            if mode == 3: nregex += 1
            if pcre_to_ere(s.regex) != s.regex: ntrans += 1
        return lines, skipped, nregex, ntrans

    def summary(self):
        return ('magic=0x%08x version=%d (%s) reg_version=%r arch=%r stems=%d specs=%d '
                'consumed=%d' % (self.magic, self.version, VERSION_NAME[self.version],
                                self.reg_version, self.reg_arch, len(self.stems),
                                len(self.specs), self.consumed))


def make_fixture(path=None, version=MAX_VERS):
    """按官方 File Format 生成一个带真实内容的小夹具（编码器与解码器对称）。"""
    stems = ['/system/', '/data/']
    # (context, regex, mode, stem_id, has_meta, prefix_len)
    entries = [
        ('u:object_r:system_file:s0', '/system/bin/sh', 0, 0, 0, len('/system/bin/sh')),
        ('u:object_r:system_file:s0', '/system/.*', 0, 0, 1, len('/system/')),
        ('u:object_r:app_data_file:s0', '/data/data/.*', 0, 1, 1, len('/data/data/')),
        ('u:object_r:system_file:s0', '/system/etc/(.*)?', 0, 0, 1, len('/system/etc/')),
        ('u:object_r:vendor_file:s0', '/vendor/(?:foo|bar)/.*', 0, -1, 1, len('/vendor/')),
        ('u:object_r:app_data_file:s0', r'/data/misc/\d+\.log', 0, -1, 1, len('/data/misc/')),
        ('u:object_r:vendor_file:s0', '/vendor/(?=foo).*', 0, -1, 1, len('/vendor/')),
    ]
    out = bytearray()
    def u32(x): out.extend(struct.pack('<I', x))
    def i32(x): out.extend(struct.pack('<i', x))
    def s(x, nul=False):
        b = x.encode() + (b'\x00' if nul else b'')
        u32(len(b)); out.extend(b)
    u32(SELINUX_MAGIC_COMPILED_FCONTEXT); u32(version)
    if version >= PCRE_VERS: s('10.42')
    if version >= REGEX_ARCH_VERS: s('8-8-el')
    u32(len(stems))
    for st in stems:
        b = st.encode(); u32(len(b)); out.extend(b + b'\x00')
    u32(len(entries))
    for ctx, regex, mode, stem, meta, plen in entries:
        s(ctx, nul=True)                          # ctx length INCLUDING nul
        s(regex)
        u32(mode); i32(stem); u32(meta)
        if version >= PREFIX_LEN_VERS: u32(plen)
        s('')                                        # 跳过预编译 PCRE 数据
        s('')                                        # 跳过 study 数据
    if path:
        os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
        open(path, 'wb').write(out)
    return bytes(out)


def selftest():
    for v in range(NOPCRE_VERS, MAX_VERS + 1):
        d = make_fixture(version=v)
        f = FCtxBin(d)
        assert f.version == v and f.consumed == len(d), (v, f.consumed, len(d))
        assert len(f.specs) == 7 and len(f.stems) == 2
        assert not f.check(), f.check()
        if v >= REGEX_ARCH_VERS:
            assert f.reg_version == '10.42' and f.reg_arch == '8-8-el'
    f = FCtxBin(make_fixture(version=MAX_VERS))
    lines, skipped, nregex, ntrans = f.to_cil()
    assert len(lines) == 6 and len(skipped) == 1 and nregex == 3 and ntrans == 2, (lines, skipped, nregex, ntrans)
    assert '(filecon "/system/bin/sh" "u:object_r:system_file:s0")' in lines
    assert '(filecon "/system/etc/(.*)?" "u:object_r:system_file:s0")' in lines
    assert '/vendor/(?=foo).*' in skipped
    # 降级翻译: 非捕获组 / \\d / \\w / \\s / 锚点, 以及明确拒绝的构造
    assert pcre_to_ere('/vendor/(?:foo|bar)/.*') == '/vendor/(foo|bar)/.*'
    assert pcre_to_ere(r'/data/misc/\d+\.log') == r'/data/misc/[0-9]+\.log'
    assert pcre_to_ere(r'/system/\w+/cfg') == '/system/[A-Za-z0-9_]+/cfg'
    assert pcre_to_ere(r'/x\s+y') == '/x[[:space:]]+y'
    assert pcre_to_ere(r'\Ax\z') == 'x'
    for bad_re in ['/vendor/(?=foo).*', '/x\\1', '/x.*?', r'/x\b', r'/x\p{L}', '/x\\Qab\\E']:
        assert pcre_to_ere(bad_re) is None, bad_re
    assert path_mode('/vendor/(?:foo|bar)/.*') == (3, '/vendor/(foo|bar)/.*')
    assert path_mode('/system/etc/(.*)?')[0] == 3
    assert path_mode('/system/.*')[0] == 1 and path_mode('/x')[0] == 0
    assert path_mode('*foo')[0] == 2
    print('file_contexts.bin selftest: 5 个版本夹具全解析, %d 条 -> %d 条 CIL (%d 条正则, %d 条降级翻译) + %d 条跳过' %
          (len(f.specs), len(lines), nregex, ntrans, len(skipped)))
    print('  %s' % f.summary())
    print('  CIL:')
    for x in lines: print('   ', x)
    print('  正则 CIL:', '(filecon "/system/etc/(.*)?" "u:object_r:system_file:s0")')
    print('  降级翻译 CIL:', '(filecon "/vendor/(?:foo|bar)/.*" "u:object_r:vendor_file:s0")')
    print('  跳过无 POSIX 等价构造:', skipped[0])
    # 负例
    bad = []
    for name, mut in [('bad magic', lambda d: bytearray(b'\x00' * 4) + d[4:]),
                      ('bad version', lambda d: d[:4] + struct.pack('<I', 99) + d[8:])]:
        try: FCtxBin(bytes(mut(make_fixture()))); bad.append(name + ' 未被拒绝')
        except FCtxError: pass
    assert not bad, bad
    print('  2 个非法输入均被拒绝')
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('files', nargs='*')
    ap.add_argument('--selftest', action='store_true')
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--to-cil')
    ap.add_argument('--make')
    ap.add_argument('--version', type=int, default=MAX_VERS)
    a = ap.parse_args()
    if a.selftest: return selftest()
    if a.make:
        n = len(make_fixture(a.make, a.version))
        print('-> %s (%d bytes, version=%d)' % (a.make, n, a.version)); return 0
    if not a.files:
        a.files = [os.path.join(ROOT, 'policies', 'file_contexts.bin')]
    for path in a.files:
        f = FCtxBin(open(path, 'rb').read())
        errs = f.check()
        for x in errs: print('ERROR', x, file=sys.stderr)
        if errs: return 1
        print('%s: %s' % (path, f.summary()))
        lines, skipped, nregex, ntrans = f.to_cil()
        print('  -> %d 条 CIL filecon (%d 条正则, %d 条降级翻译), %d 条无 POSIX 等价构造跳过' %
              (len(lines), nregex, ntrans, len(skipped)))
        if a.to_cil:
            open(a.to_cil, 'w', encoding='utf-8').write('\n'.join(lines) + '\n')
            print('  -> CIL %s' % a.to_cil)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except FCtxError as e:
        print('file_contexts.bin 解析失败: %s' % e, file=sys.stderr); sys.exit(2)
