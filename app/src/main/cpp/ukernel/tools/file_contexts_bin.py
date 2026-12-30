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
            # phase27: \h/\v 水平/垂直空白 ASCII 面 (PCRE 字节面
            # 另含 A0/85, 与 \x>127 拒绝同口径不覆盖, 登记);
            # \N 非换行单字 (DOTALL 下 . 含换行, \N 不含)。
            'h': '[ \t]', 'H': '[^ \t]',
            'v': '[\n\x0b\f\r]', 'V': '[^\n\x0b\f\r]',
            'N': '[^\n]',
            'A': '', 'z': '', 'Z': ''}          # 外层已 ^...$ 锚定
# phase26/27: 类内正类展开 (否定类内同形); 类内 \N PCRE 畸形。
# phase42: 类内补类整类字节集发射显式 ERE 类。
EClassReplace = {'d': '0-9', 'w': 'A-Za-z0-9_', 's': '[:space:]',
                 'h': ' \t', 'v': '\n\x0b\f\r'}
ECtrl = {'n': '\n', 'r': '\r', 't': '\t', 'f': '\f', 'a': '\a',
         'e': '\x1b'}
# phase28: \p/\P Unicode 属性 ASCII 面类体 (宿主 grep -P
# 钉版, unicodedata 全 ASCII 对拍; 非 ASCII 成员与 \x>127
# 同口径不覆盖; phase43 ASCII 面为空类别入 EPropEmpty
# 永不匹配/补集任意字节, 脚本名仍拒绝)。
EProp = {'L': 'A-Za-z', 'Lu': 'A-Z', 'Ll': 'a-z',
         'LC': 'A-Za-z', 'L&': 'A-Za-z',  # phase43 cased
         'N': '0-9', 'Nd': '0-9',
         # P/Pe/Po 类体 POSIX 安全形: ] 首位字面、- 末位、
         # \\ 双写 (单 \ 在 POSIX 类内字面但 Python 预检
         # 转义下一字, \] 更会提前闭类致 regcomp 失败)。
         # phase44: P 体误删 $ (Sc 非 P, grep -P 差分揪出)
         'P': "]!\"#%&'()*,-./:;?@[\\\\_{}",
         'Pc': '_', 'Pd': '\\-', 'Pe': '])}',
         'Po': "\\\\!\"#%&'*,./:;?@", 'Ps': '([{',
         'S': '$+<=>\\^`|~', 'Sc': '$', 'Sk': '\\^`',
         'Sm': '+<=>|~',
         'Z': ' ', 'Zs': ' ',
         'C': '\x01-\x1f\x7f', 'Cc': '\x01-\x1f\x7f',
         'Alpha': 'A-Za-z', 'Alphabetic': 'A-Za-z',
         'Upper': 'A-Z', 'Lower': 'a-z',
         'Space': ' \t\n\x0b\f\r',
         'ASCII': '\x01-\x7f', 'Any': '\x01-\x7f',
         # phase44: 脚本 Latin/Common (Scripts.txt 全 ASCII
         # 对拍仅此二脚本有 ASCII 成员; Common 为非字母
         # 全 ASCII) + 二元属性 ASCII 面 (grep -P 逐字节
         # 钉版, 别名同表)
         'Latin': 'A-Za-z', 'Latn': 'A-Za-z',
         'Common': '\x01-@[-`{-\x7f', 'Zyyy': '\x01-@[-`{-\x7f',
         'Uppercase': 'A-Z', 'Lowercase': 'a-z',
         'Cased': 'A-Za-z',
         'Changes_When_Lowercased': 'A-Z', 'CWL': 'A-Z',
         'Changes_When_Casefolded': 'A-Z', 'CWCF': 'A-Z',
         'Changes_When_Uppercased': 'a-z', 'CWU': 'a-z',
         'Changes_When_Titlecased': 'a-z', 'CWT': 'a-z',
         'Changes_When_Casemapped': 'A-Za-z', 'CWCM': 'A-Za-z',
         'ASCII_Hex_Digit': '0-9A-Fa-f', 'AHex': '0-9A-Fa-f',
         'Hex_Digit': '0-9A-Fa-f', 'Hex': '0-9A-Fa-f',
         'ID_Start': 'A-Za-z', 'IDS': 'A-Za-z',
         'XID_Start': 'A-Za-z', 'XIDS': 'A-Za-z',
         'ID_Continue': '0-9A-Za-z_', 'IDC': '0-9A-Za-z_',
         'XID_Continue': '0-9A-Za-z_', 'XIDC': '0-9A-Za-z_',
         'White_Space': ' \t\n\x0b\f\r',
         'WSpace': ' \t\n\x0b\f\r',
         'Pattern_White_Space': ' \t\n\x0b\f\r',
         'Pat_WS': ' \t\n\x0b\f\r',
         'Grapheme_Base': ' -~', 'Gr_Base': ' -~',
         'Pattern_Syntax': "]!\"#$%&'()*+,-./:;<=>?@[\\\\^`{|}~",
         'Pat_Syn': "]!\"#$%&'()*+,-./:;<=>?@[\\\\^`{|}~",
         'Math': '+<=>\\^|~',
         'Case_Ignorable': "'.:\\^`", 'CI': "'.:\\^`",
         'Quotation_Mark': '\"\'', 'QMark': '\"\'',
         'Terminal_Punctuation': '!,.:;?', 'Term': '!,.:;?',
         'STerm': '!.?', 'Sentence_Terminal': '!.?',
         'Diacritic': '\\^`', 'Dia': '\\^`',
         'Soft_Dotted': 'ij', 'SD': 'ij',
         'Dash': '\\-',
         'Emoji': '#*0-9', 'Emoji_Component': '#*0-9',
         # phase45: Bidi_Class (bc=) ASCII 面 (unicodedata
         # bidirectional 全 ASCII 对拍 + grep -P 逐字节
         # 钉版; 值仅短码)
         'bc=L': 'A-Za-z', 'bc=EN': '0-9', 'bc=ES': '+\\-',
         'bc=ET': '#$%', 'bc=CS': ',./:',
         'bc=ON': "]!\"&'()*;<=>?@[\\\\^_`{|}~",
         'bc=B': '\n\r\x1c-\x1e', 'bc=S': '\t\x0b\x1f',
         'bc=WS': '\f ', 'bc=BN': '\x01-\x08\x0e-\x1b\x7f'}
# phase43: ASCII 面为空的 Unicode 类别 (unicodedata 全
# ASCII 对拍无成员): \p{..} 永不匹配/\P{..} 任意字节,
# 类内空元素整类字节集。phase44: 其余 163 脚本名/代码
# (PropertyValueAliases sc 全表, Scripts.txt 对拍 ASCII
# 面为空) + ASCII 面为空二元属性同入空集。
EPropEmpty = {'M', 'Mn', 'Mc', 'Me', 'Lt', 'Lm', 'Lo',
              'Nl', 'No', 'Pi', 'Pf', 'So', 'Zl', 'Zp',
              'Cf', 'Cs', 'Co', 'Cn',
              'Bidi_Control', 'Bidi_C',
              'Default_Ignorable_Code_Point', 'DI',
              'Deprecated', 'Dep', 'Extender', 'Ext',
              'Grapheme_Extend', 'Gr_Ext', 'Grapheme_Link',
              'Gr_Link', 'Ideographic', 'Ideo',
              'IDS_Binary_Operator', 'IDSB',
              'IDS_Trinary_Operator', 'IDST',
              'Join_Control', 'Join_C',
              'Logical_Order_Exception', 'LOE',
              'Noncharacter_Code_Point', 'NChar',
              'Radical', 'Unified_Ideograph', 'UIdeo',
              'Variation_Selector', 'VS',
              'Emoji_Presentation', 'Emoji_Modifier',
              'Emoji_Modifier_Base', 'Extended_Pictographic',
              'Regional_Indicator', 'RI',
              'Prepended_Concatenation_Mark', 'PCM',
              'Adlam', 'Adlm', 'Caucasian_Albanian', 'Aghb', 'Ahom', 'Arabic',
              'Arab', 'Imperial_Aramaic', 'Armi', 'Armenian', 'Armn', 'Avestan',
              'Avst', 'Balinese', 'Bali', 'Bamum', 'Bamu', 'Bassa_Vah',
              'Bass', 'Batak', 'Batk', 'Bengali', 'Beng', 'Bhaiksuki',
              'Bhks', 'Bopomofo', 'Bopo', 'Brahmi', 'Brah', 'Braille',
              'Brai', 'Buginese', 'Bugi', 'Buhid', 'Buhd', 'Chakma',
              'Cakm', 'Canadian_Aboriginal', 'Cans', 'Carian', 'Cari', 'Cham',
              'Cherokee', 'Cher', 'Chorasmian', 'Chrs', 'Coptic', 'Copt',
              'Cypro_Minoan', 'Cpmn', 'Cypriot', 'Cprt', 'Cyrillic', 'Cyrl',
              'Devanagari', 'Deva', 'Dives_Akuru', 'Diak', 'Dogra', 'Dogr',
              'Deseret', 'Dsrt', 'Duployan', 'Dupl', 'Egyptian_Hieroglyphs', 'Egyp',
              'Elbasan', 'Elba', 'Elymaic', 'Elym', 'Ethiopic', 'Ethi',
              'Georgian', 'Geor', 'Glagolitic', 'Glag', 'Gunjala_Gondi', 'Gong',
              'Masaram_Gondi', 'Gonm', 'Gothic', 'Goth', 'Grantha', 'Gran',
              'Greek', 'Grek', 'Gujarati', 'Gujr', 'Gurmukhi', 'Guru',
              'Hangul', 'Hang', 'Han', 'Hani', 'Hanunoo', 'Hano',
              'Hatran', 'Hatr', 'Hebrew', 'Hebr', 'Hiragana', 'Hira',
              'Anatolian_Hieroglyphs', 'Hluw', 'Pahawh_Hmong', 'Hmng', 'Nyiakeng_Puachue_Hmong', 'Hmnp',
              'Katakana_Or_Hiragana', 'Hrkt', 'Old_Hungarian', 'Hung', 'Old_Italic', 'Ital',
              'Javanese', 'Java', 'Kayah_Li', 'Kali', 'Katakana', 'Kana',
              'Kawi', 'Kharoshthi', 'Khar', 'Khmer', 'Khmr', 'Khojki',
              'Khoj', 'Khitan_Small_Script', 'Kits', 'Kannada', 'Knda', 'Kaithi',
              'Kthi', 'Tai_Tham', 'Lana', 'Lao', 'Laoo', 'Lepcha',
              'Lepc', 'Limbu', 'Limb', 'Linear_A', 'Lina', 'Linear_B',
              'Linb', 'Lisu', 'Lycian', 'Lyci', 'Lydian', 'Lydi',
              'Mahajani', 'Mahj', 'Makasar', 'Maka', 'Mandaic', 'Mand',
              'Manichaean', 'Mani', 'Marchen', 'Marc', 'Medefaidrin', 'Medf',
              'Mende_Kikakui', 'Mend', 'Meroitic_Cursive', 'Merc', 'Meroitic_Hieroglyphs', 'Mero',
              'Malayalam', 'Mlym', 'Modi', 'Mongolian', 'Mong', 'Mro',
              'Mroo', 'Meetei_Mayek', 'Mtei', 'Multani', 'Mult', 'Myanmar',
              'Mymr', 'Nag_Mundari', 'Nagm', 'Nandinagari', 'Nand', 'Old_North_Arabian',
              'Narb', 'Nabataean', 'Nbat', 'Newa', 'Nko', 'Nkoo',
              'Nushu', 'Nshu', 'Ogham', 'Ogam', 'Ol_Chiki', 'Olck',
              'Old_Turkic', 'Orkh', 'Oriya', 'Orya', 'Osage', 'Osge',
              'Osmanya', 'Osma', 'Old_Uyghur', 'Ougr', 'Palmyrene', 'Palm',
              'Pau_Cin_Hau', 'Pauc', 'Old_Permic', 'Perm', 'Phags_Pa', 'Phag',
              'Inscriptional_Pahlavi', 'Phli', 'Psalter_Pahlavi', 'Phlp', 'Phoenician', 'Phnx',
              'Miao', 'Plrd', 'Inscriptional_Parthian', 'Prti', 'Rejang', 'Rjng',
              'Hanifi_Rohingya', 'Rohg', 'Runic', 'Runr', 'Samaritan', 'Samr',
              'Old_South_Arabian', 'Sarb', 'Saurashtra', 'Saur', 'SignWriting', 'Sgnw',
              'Shavian', 'Shaw', 'Sharada', 'Shrd', 'Siddham', 'Sidd',
              'Khudawadi', 'Sind', 'Sinhala', 'Sinh', 'Sogdian', 'Sogd',
              'Old_Sogdian', 'Sogo', 'Sora_Sompeng', 'Sora', 'Soyombo', 'Soyo',
              'Sundanese', 'Sund', 'Syloti_Nagri', 'Sylo', 'Syriac', 'Syrc',
              'Tagbanwa', 'Tagb', 'Takri', 'Takr', 'Tai_Le', 'Tale',
              'New_Tai_Lue', 'Talu', 'Tamil', 'Taml', 'Tangut', 'Tang',
              'Tai_Viet', 'Tavt', 'Telugu', 'Telu', 'Tifinagh', 'Tfng',
              'Tagalog', 'Tglg', 'Thaana', 'Thaa', 'Thai', 'Tibetan',
              'Tibt', 'Tirhuta', 'Tirh', 'Tangsa', 'Tnsa', 'Toto',
              'Ugaritic', 'Ugar', 'Vai', 'Vaii', 'Vithkuqi', 'Vith',
              'Warang_Citi', 'Wara', 'Wancho', 'Wcho', 'Old_Persian', 'Xpeo',
              'Cuneiform', 'Xsux', 'Yezidi', 'Yezi', 'Yi', 'Yiii',
              'Zanabazar_Square', 'Zanb', 'Inherited', 'Zinh', 'Unknown', 'Zzzz',
              # phase45: bc ASCII 面为空值
              'bc=R', 'bc=AL', 'bc=AN', 'bc=LRE', 'bc=LRO',
              'bc=RLE', 'bc=RLO', 'bc=PDF', 'bc=NSM',
              'bc=LRI', 'bc=RLI', 'bc=FSI', 'bc=PDI'}
# phase44: 属性名 loose 归一 (PCRE2 口径: 大小写/空格/
# 下划线/连字符不敏感, grep -P 钉版 \p{lu}/\p{white
# space}/\p{old-italic} 均通) + sc/scx/Script 前缀
# (= 或 : 分隔, 两侧空格可); phase45: Script_Extensions
# 同 scx, bc/Bidi_Class 值查 bc= 表项 (PCRE2
# property=value 仅此二族, gc/blk/ea/lb 等仍未知计 bad)。
def _prop_loose(name):
    return ''.join(ch for ch in name
                   if ch not in ' _-\t').lower()
_EPropLoose = {}
for _pn in list(EProp) + sorted(EPropEmpty):
    _EPropLoose.setdefault(_prop_loose(_pn), _pn)
def _prop_canon(name):
    for sep in ('=', ':'):
        if sep in name:
            key, _s, val = name.partition(sep)
            if _prop_loose(key) in ('bc', 'bidiclass'):
                # phase45: bc 值仅短码, loose 后大写对表
                cand = 'bc=' + _prop_loose(val).upper()
                return cand if cand in EProp or \
                    cand in EPropEmpty else None
            if _prop_loose(key) in ('sc', 'scx', 'script',
                                    'scriptextensions'):
                return _EPropLoose.get(_prop_loose(val))
            return None
    return _EPropLoose.get(_prop_loose(name))
ERejectEscape = set('KC') | set('123456789')  # 词边界/反向引用
# phase29: 类内 \b 为退格字面; phase37: 组外 \b/\B 仅
# 前后词性均确定且冗余时译 (), 其余仍拒绝;
# 类内 \A/\z/\Z PCRE 畸形 (旧面作字面字母假绿, 已修正)。


def _ere_literal(out, ch, in_class):
    # phase26: \xHH/\0NN/\Q 字面入 ERE, 元字符转义保字面义
    meta = ']\\^-' if in_class else '.*+?()|[]{}^$\\'
    if ch in meta: out.append('\\')
    out.append(ch)


def _ere_caseless_literal(out, ch, in_class, caseless):
    # phase29: (?i) 下 ASCII 字母字面展开双案, 其余同字面
    if caseless and ch.isascii() and ch.isalpha():
        if in_class: out.append(ch + ch.swapcase())
        else: out.append('[' + ch + ch.swapcase() + ']')
    else:
        _ere_literal(out, ch, in_class)


def pcre_to_ere(regex):
    """把 file_contexts 的 PCRE 正则降级翻译成 POSIX ERE 串；无等价构造返回 None。

    翻译: (?:/命名组 -> ( ;  \\d/\\D/\\w/\\W/\\s/\\S -> POSIX 字符类
    (类内正类展开, 含否定类内);  \\A/\\z/\\Z -> 去掉 (外层已锚定,
    类内为字面字母);  懒惰量词去 ? (全串布尔匹配等价);
    \\n\\r\\t\\f\\a\\e/\\xHH/\\x{..}/\\0NN 字面;  \\Q..\\E 字面引用;
    \\p/\\P 属性 ASCII 面类展开 (类内正属性同形);
    \\R -> (\\r\\n|[\\n\\v\\f\\r]);  \\. 等普通转义原样保留。
    类内量词/组字符为字面, 首 ] 字面, [[:alpha:]] 嵌套整段保留。
    拒绝: 前后向断言/原子组/内联标志/反向引用/非冗余\\b\\B/占有量词/
    类转义作范围端点/ASCII 面为空的属性类别与脚本名/
    POSIX ERE 无法编译的语法。
    翻译后用 Python re 做语法预检。
    """
    out, i, n = [], 0, len(regex)
    in_class = False; class_first = False; class_elems = 0
    prev_quant = True  # phase48: 串首无可重复项
    # phase29-34: (?i)/(?x)/(?s)/(?U)/(?J) 状态 +
    # (depth, saved) 栈 (组尾恢复; 栈界 4096 与 C 面
    # 同界; (?U) 只交换贪/懒, (?J) 只许命名组重名,
    # 全串布尔匹配语言不变, 占有仍拒绝; 无 J 重名
    # 畸形计 bad, 判定看重名组出现时 J 是否开;
    # phase34 (?|...) 分支重置组译普通组, 组编号真
    # 建模: 同号异名畸形计 bad (含 (?J)), 无 J 重名
    # 仅共同重置祖先异分支合法, 与 C 面同口径)
    caseless = False; extended = False; dotall = False
    ungreedy = False; dupnames = False; multiline = False
    noauto = False  # phase46 (?n) 普通组不占号
    seen_names = []
    depth = 0; flag_stack = []
    grp_counter = 0; reset_serial = 0; grp_stack = []
    cap_ere = {}; cap_ambig = set()  # phase50 组号映射
    def _ere_group_count():
        t = ''.join(out); k = 0; cnt = 0
        while k < len(t):
            ch = t[k]
            if ch == '\\': k += 2; continue
            if ch == '[':
                k += 1
                if k < len(t) and t[k] == '^': k += 1
                if k < len(t) and t[k] == ']': k += 1
                while k < len(t) and t[k] != ']':
                    if t[k] == '\\': k += 1
                    k += 1
                if k < len(t): k += 1
                continue
            if ch == '(': cnt += 1
            k += 1
        return cnt
    def _cap_record(num):
        if num in cap_ere: cap_ambig.add(num)
        else: cap_ere[num] = _ere_group_count() + 1
    def _backref_ere(target):
        if target is None or target <= 0 or target not in cap_ere \
                or target in cap_ambig or cap_ere[target] > 9:
            return None
        return '\\' + str(cap_ere[target])
    # phase35: (?m) 只影响 ^/$; 无锚作用域等价, 锚在
    # 保证位置 (串首/换行后/串尾余面/换行前/前 $ 后)
    # 译 (), 其余行锚计 bad, 与 C 面同口径
    at_start = True; after_nl = False; prev_dollar = False
    class_nl = False; interval_pending = False
    entry_stack = []
    end_stack = []  # phase36 组分支末保证累积
    # phase37: 前一元素末字词性掩码 1=非词 2=词 3=未知;
    # 组入口栈/分支末并集同 entry/end 栈第四元
    prev_word = 1; class_word = 3
    def _x_skip(j):
        # phase30: (?x) 空白/#注释跳过 (量词懒惰面共用)
        while True:
            while j < n and regex[j] in ' \t\n\r\x0b\f': j += 1
            if j >= n or regex[j] != '#': return j
            while j < n and regex[j] != '\n': j += 1
    def _range_adjacent(start, end):
        # 类内字面转义作范围端点 (caseless 闭包非流式可表)
        return in_class and caseless and (
            (start > 0 and regex[start - 1] == '-'
             and class_elems >= 2) or
            (end < n and regex[end] == '-' and end + 1 < n
             and regex[end + 1] != ']'))
    def _brace_char(j):
        # phase47: \o{八进制}/\N{U+十六进制} 字面:
        # (值,末位) 合法 1..127, (-1,末位) 畸形/越界,
        # None 非此形 (\o 无括号畸形, grep -P 钉版)
        if j + 1 >= n or regex[j] != '\\': return None
        e = regex[j + 1]
        if e == 'o':
            if j + 2 >= n or regex[j + 2] != '{': return -1, j + 2
            k = j + 3
            while k < n and regex[k] in '01234567': k += 1
            if k == j + 3 or k >= n or regex[k] != '}':
                return -1, k
            v = int(regex[j + 3:k], 8)
        elif e == 'N' and regex.startswith('{U+', j + 2):
            k = j + 5
            while k < n and regex[k] in \
                    '0123456789abcdefABCDEF': k += 1
            if k == j + 5 or k >= n or regex[k] != '}':
                return -1, k
            v = int(regex[j + 5:k], 16)
        else: return None
        if v == 0 or v > 127: return -1, k + 1
        return v, k + 1
    def _nl_escape_end(j):
        bc = _brace_char(j)     # phase47 \o{12}/\N{U+A}
        if bc is not None:
            return bc[1] if bc[0] == 10 else 0
        e = regex[j + 1] if j + 1 < n else ''
        if e == 'n': return j + 2
        if e == 'c' and j + 2 < n and regex[j + 2] in 'Jj':
            return j + 3
        if e == 'x':
            if j + 2 < n and regex[j + 2] == '{':
                k = regex.find('}', j + 3)
                if k < 0: return 0
                try: v = int(regex[j + 3:k], 16)
                except ValueError: return 0
                return k + 1 if v == 10 else 0
            k = j + 2
            while k < n and k < j + 4 and regex[k] in \
                    '0123456789abcdefABCDEF': k += 1
            if k == j + 2: return 0
            return k if int(regex[j + 2:k], 16) == 10 else 0
        if e == '0':
            k = j + 2
            while k < n and k < j + 4 and regex[k] in '01234567':
                k += 1
            return k if int(regex[j + 1:k], 8) == 10 else 0
        if e in '1234567':      # phase51: \12 八进制换行
            k = j + 1
            while k < n and k < j + 4 and regex[k] in '01234567':
                k += 1
            return k if int(regex[j + 1:k], 8) == 10 else 0
        return 0
    def _nl_class_end(j):
        if regex[j] != '[': return 0
        if regex.startswith('[\n]', j): return j + 3
        if j + 1 < n and regex[j + 1] == '\\':
            e = _nl_escape_end(j + 1)
            if e and e < n and regex[e] == ']': return e + 1
        return 0
    def _nl_elem_end(j, ext):
        if not ext and regex[j] == '\n': return j + 1
        if regex[j] == '[': return _nl_class_end(j)
        if regex[j] == '\\':
            e = _nl_escape_end(j)
            if e: return e
            if regex.startswith('\\Q\n', j):
                k = j + 2
                while k < n and not regex.startswith('\\E', k):
                    k += 1
                return k + 2 if k < n else k
        return 0
    def _skip_flag_group(j, ext, caseless=False):
        # phase41: (?i) 开关同步 caseless (C 面同口径)
        if regex.startswith('(?#', j):
            k = regex.find(')', j + 3)
            return (k + 1, ext, caseless) if k >= 0 else \
                (0, ext, caseless)
        if not regex.startswith('(?', j): return 0, ext, caseless
        k = j + 2; neg = False
        # phase46: (?^...) 重置 ext/caseless 后再置位,
        # ^ 后不许 '-' (grep -P invalid hyphen); n 无效面
        if k < n and regex[k] == '^':
            ext = False; caseless = False; k += 1
            while k < n and regex[k] in 'ixsUJmn':
                if regex[k] == 'x': ext = True
                elif regex[k] == 'i': caseless = True
                k += 1
        else:
            while k < n and regex[k] in 'ixsUJmn-':
                if regex[k] == '-':
                    if neg: return 0, ext, caseless
                    neg = True
                elif regex[k] == 'x': ext = not neg
                elif regex[k] == 'i': caseless = not neg
                k += 1
        if k >= n or regex[k] != ')': return 0, ext, caseless
        return k + 1, ext, caseless
    def _dollar_m_redundant(j0):
        j, ext = j0, extended
        while True:
            j = _x_skip(j) if ext else j
            if j >= n: return True
            if regex[j] == ')': j += 1; continue
            if regex.startswith('()', j): j += 2; continue
            if regex.startswith('(?:)', j): j += 4; continue
            e, ext, _dc = _skip_flag_group(j, ext)
            if e: j = e; continue
            break
        j, ext = j0, extended
        while True:
            j = _x_skip(j) if ext else j
            if j < n and regex[j] == ')': j += 1; continue
            if regex.startswith('()', j): j += 2; continue
            if regex.startswith('(?:)', j): j += 4; continue
            e, ext, _dc = _skip_flag_group(j, ext)
            if e: j = e; continue
            break
        if j >= n: return False
        e = _nl_elem_end(j, ext)
        if not e: return False
        k = _x_skip(e) if ext else e
        if k < n and regex[k] in '*?': return False
        if k < n and regex[k] == '{':
            q = k + 1; dig = False
            while q < n and regex[q].isdigit():
                q += 1; dig = True
            mn = int(regex[k + 1:q]) if dig else None
            if q < n and regex[q] == ',':
                q += 1
                while q < n and regex[q].isdigit(): q += 1
            if dig and q < n and regex[q] == '}' and mn == 0:
                return False
        return True
    # phase37/38: \b/\B 冗余判定助手 (C 面同口径):
    # 词性掩码 1=非词 2=词 3=未知; phase38 组首分支并集 +
    # 多字类逐元素判定
    def _word_mask(ch):
        return 2 if ch.isascii() and (ch.isalnum() or ch == '_') else 1
    def _prop_word(name, neg):
        if neg: return 3
        name = _prop_canon(name) or name  # phase44 loose 归一
        if name in ('L', 'Lu', 'Ll', 'LC', 'L&', 'N', 'Nd', 'Pc', 'Alpha',
                    'Alphabetic', 'Upper', 'Lower',
                    # phase44: 全词字脚本/二元属性
                    'Latin', 'Latn', 'Uppercase', 'Lowercase',
                    'Cased', 'Changes_When_Casemapped', 'CWCM',
                    'Changes_When_Lowercased', 'CWL',
                    'Changes_When_Casefolded', 'CWCF',
                    'Changes_When_Uppercased', 'CWU',
                    'Changes_When_Titlecased', 'CWT',
                    'ASCII_Hex_Digit', 'AHex', 'Hex_Digit',
                    'Hex', 'ID_Start', 'IDS', 'XID_Start',
                    'XIDS', 'ID_Continue', 'IDC',
                    'XID_Continue', 'XIDC',
                    'bc=L', 'bc=EN'): return 2  # phase45
        # phase38: P 含 Pc 下划线 (词字), 词性混杂未知;
        # phase44: Common/Grapheme_Base/Emoji 混杂未知
        if name in ('ASCII', 'Any', 'P', 'Common', 'Zyyy',
                    'Grapheme_Base', 'Gr_Base', 'Emoji',
                    'Emoji_Component', 'bc=ON'): return 3
        return 1
    def _range_word_mask(lo, hi):
        if lo > hi or hi > 127: return 3
        word = all(_word_mask(chr(v)) == 2
                   for v in range(lo, hi + 1))
        if word: return 2
        non = all(_word_mask(chr(v)) == 1
                  for v in range(lo, hi + 1))
        return 1 if non else 3
    def _class_atom(j):
        # 类内一元素: (词性, 字面值或 -1, 末位); 未知词性 3
        c = regex[j]
        if c == '[' and j + 1 < n and regex[j + 1] in ':.=':
            end = regex.find(regex[j + 1] + ']', j + 2)
            if end >= 0:
                name = regex[j + 2:end]
                if regex[j + 1] == ':':
                    if name in ('alpha', 'alnum', 'digit', 'upper',
                                'lower', 'xdigit', 'word'):
                        return 2, -1, end + 2
                    if name in ('blank', 'space', 'cntrl'):
                        return 1, -1, end + 2
                    return 3, -1, end + 2
                if len(name) == 1:
                    return _word_mask(name), ord(name), end + 2
                return 3, -1, end + 2
            return 1, ord('['), j + 1
        if c != '\\':
            return _word_mask(c), ord(c), j + 1
        if j + 1 >= n: return 3, -1, n
        e = regex[j + 1]
        if e in 'dw': return 2, -1, j + 2
        if e in 'shv': return 1, -1, j + 2
        if e == 'b': return 1, 8, j + 2
        if e in ECtrl:
            v = ord(ECtrl[e]); return _word_mask(chr(v)), v, j + 2
        if e == 'Q':
            k = j + 2; union = 0
            while k < n and not regex.startswith('\\E', k):
                union |= _word_mask(regex[k]); k += 1
            if k == j + 2: return 0, -1, k + 2 if k < n else k
            return union, -1, k + 2 if k < n else k
        if e == 'c':
            if j + 2 >= n: return 3, -1, n
            v = ord(regex[j + 2].upper()) ^ 64
            if v == 0 or v > 127: return 3, -1, j + 3
            return _word_mask(chr(v)), v, j + 3
        if e in 'pP':
            neg = e == 'P'
            if j + 2 < n and regex[j + 2] == '{':
                k = regex.find('}', j + 3)
                if k < 0: return 3, -1, n
                name = regex[j + 3:k]; end = k + 1
                if name.startswith('^'):
                    neg = not neg; name = name[1:]
            elif j + 2 < n:
                name = regex[j + 2]; end = j + 3
            else: return 3, -1, n
            if _prop_canon(name) is None:  # phase44 loose
                return 3, -1, end  # phase43 空类别已知
            return _prop_word(name, neg), -1, end
        bc = _brace_char(j)     # phase47 类内字面值
        if bc is not None:
            if bc[0] < 0: return 3, -1, j + 2
            return _word_mask(chr(bc[0])), bc[0], bc[1]
        if e in 'x0':
            if e == 'x' and j + 2 < n and regex[j + 2] == '{':
                k = regex.find('}', j + 3)
                if k < 0: return 3, -1, n
                try: v = int(regex[j + 3:k], 16)
                except ValueError: return 3, -1, k + 1
                end = k + 1
            elif e == 'x':
                k = j + 2
                while k < n and k < j + 4 and regex[k] in \
                        '0123456789abcdefABCDEF': k += 1
                if k == j + 2: return 3, -1, k
                v = int(regex[j + 2:k], 16); end = k
            else:
                k = j + 2
                while k < n and k < j + 4 and regex[k] in '01234567':
                    k += 1
                v = int(regex[j + 1:k], 8); end = k
            if v == 0 or v > 127: return 3, -1, end
            return _word_mask(chr(v)), v, end
        if e in '123456789':    # phase51: 类内八进制字面
            if e in '89': return _word_mask(e), ord(e), j + 2
            k = j + 1
            while k < n and k < j + 4 and regex[k] in '01234567':
                k += 1
            v = int(regex[j + 1:k], 8)
            if v > 127: return 3, -1, k
            return _word_mask(chr(v)), v, k
        if e.isalnum(): return 3, -1, j + 2
        return _word_mask(e), ord(e), j + 2
    # phase40: 否定类集合判定 (C 面同口径): 逐元素收集
    # 字节集 (1..255), 并集覆盖全部词字则补集全非词 (1),
    # 覆盖全部非词则补集全词 (2), 否则混杂/空补集未知 (3);
    # 未知元素不推翻已覆盖面 (并集只增、补集只缩)
    _WORD_SET = set(range(48, 58)) | set(range(65, 91)) | \
        set(range(97, 123)) | {95}
    _NONWORD_SET = set(range(1, 256)) - _WORD_SET
    def _prop_body_set(body):
        out = set(); i = 0
        def rd(i):
            if body[i] == '\\' and i + 1 < len(body):
                return ord(body[i + 1]), i + 2
            return ord(body[i]), i + 1
        while i < len(body):
            lo, e = rd(i)
            if e < len(body) and body[e] == '-' and \
                    e + 1 < len(body):
                hi, e2 = rd(e + 1)
                out.update(range(lo, hi + 1)); i = e2
            else:
                out.add(lo); i = e
        return out
    def _close_case(s):
        # phase41: caseless 双案闭包 (字面/范围/\Q/POSIX
        # 正形; \p 属性与补类形不闭包, 与翻译面同口径)
        return s | {v + 32 for v in s if 65 <= v <= 90} | \
            {v - 32 for v in s if 97 <= v <= 122}
    def _atom_set(j, caseless=False):
        # 类内一元素字节集: (集或 None 未知, 字面值或 -1, 末位)
        mask, val, end = _class_atom(j)
        c = regex[j]
        if c == '[' and j + 1 < n and regex[j + 1] == ':':
            e = regex.find(':]', j + 2)
            if e >= 0:
                name = regex[j + 2:e]; neg = name.startswith('^')
                if neg: name = name[1:]
                posix = {
                    'alpha': set(range(65, 91)) | set(range(97, 123)),
                    'digit': set(range(48, 58)),
                    'upper': set(range(65, 91)),
                    'lower': set(range(97, 123)),
                    'xdigit': set(range(48, 58)) |
                        set(range(65, 71)) | set(range(97, 103)),
                    'blank': {9, 32},
                    'space': {9, 10, 11, 12, 13, 32},
                    'cntrl': set(range(1, 32)) | {127},
                    'punct': set(range(33, 48)) | set(range(58, 65)) |
                        set(range(91, 97)) | set(range(123, 127)),
                    'graph': set(range(33, 127)),
                    'print': set(range(32, 127)),
                    'ascii': set(range(1, 128))}
                posix['alnum'] = posix['alpha'] | posix['digit']
                posix['word'] = posix['alnum'] | {95}
                if name in posix:
                    s = posix[name]
                    # phase42: POSIX 补类 caseless 亦闭包双案
                    if caseless: s = _close_case(s)
                    return (set(range(1, 256)) - s if neg else s), \
                        -1, end
                return None, -1, end
        if c == '\\' and j + 1 < n:
            e = regex[j + 1]
            base = {'d': set(range(48, 58)), 'w': _WORD_SET,
                    's': {9, 10, 11, 12, 13, 32}, 'h': {9, 32},
                    'v': {10, 11, 12, 13}}
            if e in base: return set(base[e]), -1, end
            if e in 'DWSHV':
                return set(range(1, 256)) - base[e.lower()], -1, end
            if e == 'Q':
                k = j + 2; s = set()
                while k < n and not regex.startswith('\\E', k):
                    if ord(regex[k]) > 255: return None, -1, end
                    s.add(ord(regex[k])); k += 1
                if caseless: s = _close_case(s)
                return s, -1, end
            if e in 'pP':
                neg = e == 'P'
                if j + 2 < n and regex[j + 2] == '{':
                    k = regex.find('}', j + 3)
                    if k < 0: return None, -1, end
                    name = regex[j + 3:k]
                    if name.startswith('^'):
                        neg = not neg; name = name[1:]
                elif j + 2 < n:
                    name = regex[j + 2]
                else: return None, -1, end
                canon = _prop_canon(name)  # phase44 loose
                if canon in EPropEmpty:  # phase43 空集/补集
                    s = set()
                elif canon in EProp:
                    s = _prop_body_set(EProp[canon])
                else: return None, -1, end
                return (set(range(1, 256)) - s if neg else s), -1, end
        if val >= 0:
            s = {val}
            if caseless: s = _close_case(s)
            return s, val, end
        return None, -1, end
    def _neg_class_word_mask(k, caseless=False):
        # k 在 '^' 后; 首 ']' 字面, 空 \Q\E 不占首位
        union = set(); first = True
        while k < n:
            if regex[k] == ']' and not first:
                if _WORD_SET <= union and \
                        not _NONWORD_SET <= union: return 1
                if _NONWORD_SET <= union and \
                        not _WORD_SET <= union: return 2
                return 3
            s, val, end = _atom_set(k, caseless)
            if s is not None and not s:
                # phase43: 空属性为真元素清 first (空 \Q\E 不清)
                if regex[k] == '\\' and k + 1 < n and \
                        regex[k + 1] in 'pP':
                    first = False
                k = end; continue
            if end < n and regex[end] == '-' and end + 1 < n \
                    and regex[end + 1] != ']':
                s2, v2, e2 = _atom_set(end + 1, caseless)
                if val >= 0 and v2 >= val:
                    r = set(range(val, v2 + 1))
                    if caseless: r = _close_case(r)
                    union |= r
                # 范围端点畸形/逆序: 未知元素, 已覆盖面不推翻
                first = False; k = e2; continue
            if s is not None: union |= s
            first = False; k = end
        return 3
    def _elem_complement(k):
        # phase42: 类内补类元素判定 (C 面同口径); phase43
        # 空类别属性亦整类字节集 (空元素/否定类补集)
        if regex[k] == '\\':
            e = regex[k + 1] if k + 1 < n else ''
            if e in 'DWSHVP': return True
            if e != 'p': return False
            if regex.startswith('{^', k + 2): return True
            if k + 2 < n and regex[k + 2] == '{':
                j = regex.find('}', k + 3)
                # phase44: 空脚本/二元属性 loose 同判
                return j > 0 and _prop_canon(
                    regex[k + 3:j]) in EPropEmpty
            return k + 2 < n and _prop_canon(
                regex[k + 2]) in EPropEmpty
        return regex.startswith('[:^', k)
    def _class_set(j, caseless=False):
        # phase42: 整类字节集 (1..255) 逐元素并集, 否定类
        # 取补集; 回 (集或 None 未知/畸形/未闭合, 末位后,
        # 是否含补类元素)
        k = j + 1; neg = False; first = True
        unknown = False; has_comp = False; union = set()
        if k < n and regex[k] == '^': neg = True; k += 1
        while k < n:
            if regex[k] == ']' and not first:
                s = set(range(1, 256)) - union if neg else union
                return (None if unknown else s), k + 1, has_comp
            if _elem_complement(k): has_comp = True
            s, val, end = _atom_set(k, caseless)
            if caseless and val > 127: unknown = True
            if caseless and regex.startswith('\\Q', k) and s \
                    and max(s) > 127: unknown = True
            if s is not None and not s:
                # phase43: 空属性作范围端点畸形 (空 \Q\E
                # 后 - 为字面, grep -P 钉版)
                if regex[k] == '\\' and k + 1 < n and \
                        regex[k + 1] in 'pP' and end < n and \
                        regex[end] == '-' and end + 1 < n and \
                        regex[end + 1] != ']':
                    unknown = True
                if regex[k] == '\\' and k + 1 < n and \
                        regex[k + 1] in 'pP':
                    first = False  # phase43 真元素
                k = end; continue
            if end < n and regex[end] == '-' and end + 1 < n \
                    and regex[end + 1] != ']':
                if _elem_complement(end + 1): has_comp = True
                s2, v2, e2 = _atom_set(end + 1, caseless)
                if s is None or s2 is None or val < 0 or \
                        v2 < val or (caseless and v2 > 127):
                    unknown = True  # 补类/类转义作范围端点畸形
                else:
                    r = set(range(val, v2 + 1))
                    if caseless: r = _close_case(r)
                    union |= r
                first = False; k = e2; continue
            if s is None: unknown = True
            else: union |= s
            first = False; k = end
        return None, 0, has_comp
    def _class_body(s):
        # phase42: 字节集 ERE 类体 (] 首位/\\ 双写/- 末位,
        # 其余连续段范围; 体首 ^ 由调用方改否定补集形)
        out = []
        if 93 in s: out.append(']')
        if 92 in s: out.append('\\\\')
        v = 1
        while v <= 255:
            if v not in s or v in (45, 92, 93):
                v += 1; continue
            lo = v
            while v + 1 <= 255 and v + 1 in s and \
                    v + 1 not in (45, 92, 93): v += 1
            hi = v
            if hi - lo >= 2:
                out.append(chr(lo) + '-' + chr(hi))
            else:
                out.append(chr(lo))
                if hi > lo: out.append(chr(hi))
            v += 1
        if 45 in s: out.append('-')
        return ''.join(out)
    def _ere_class_set(s):
        if not s: return '[^\x01-\xff]'  # 空集永不匹配
        if len(s) == 255: return '[\x01-\xff]'  # phase43 全集
        body = _class_body(s)
        if body.startswith('^'):
            return '[^' + _class_body(set(range(1, 256)) - s) + ']'
        return '[' + body + ']'
    def _class_word_mask(j, caseless=False):
        # phase38: 多字类逐元素并集, 全词 2/全非词 1/混杂 3;
        # phase40: 否定类集合判定; phase41: caseless 闭包;
        # phase42: 整类字节集判定 (补类词性确定, 空集真空
        # 非词), 未知否定类回落 phase40 覆盖面判定
        if _nl_class_end(j): return 1
        s, _end, _comp = _class_set(j, caseless)
        if s is not None:
            word = bool(s & _WORD_SET)
            non = bool(s - _WORD_SET)
            if word and non: return 3
            return 2 if word else 1
        if j + 1 < n and regex[j + 1] == '^':
            return _neg_class_word_mask(j + 2, caseless)
        return 3
    def _quant_min0(end, ext):
        k = _x_skip(end) if ext else end
        if k < n and regex[k] in '*?': return True
        if k < n and regex[k] == '{':
            q = k + 1; dig = False
            while q < n and regex[q].isdigit(): q += 1; dig = True
            mn = int(regex[k + 1:q]) if dig else None
            if q < n and regex[q] == ',':
                q += 1
                while q < n and regex[q].isdigit(): q += 1
            if dig and q < n and regex[q] == '}' and mn == 0:
                return True
        return False
    def _group_open(j, ext, caseless=False):
        # 组开解析: (内容首位, 内容 extended, 内容 caseless)
        # 或 (0, ext, caseless) 不支持形 (phase41)
        if regex.startswith('(?:', j) or regex.startswith('(?|', j):
            return j + 3, ext, caseless
        for pre, close in (('(?P<', '>'), ('(?<', '>'),
                           ("(?'", "'")):
            if regex.startswith(pre, j):
                k = regex.find(close, j + len(pre))
                if k > j + len(pre):
                    name = regex[j + len(pre):k]
                    if (name[0].isalpha() or name[0] == '_') and \
                            all(ch.isalnum() or ch == '_'
                                for ch in name):
                        return k + 1, ext, caseless
                return 0, ext, caseless
        if regex.startswith('(?', j):
            k = j + 2; neg = False; newx = ext; newc = caseless
            # phase46: (?^flags: 重置后置位, ^ 后不许 '-'
            if k < n and regex[k] == '^':
                newx = False; newc = False; k += 1
                while k < n and regex[k] in 'ixsUJmn':
                    if regex[k] == 'x': newx = True
                    elif regex[k] == 'i': newc = True
                    k += 1
            else:
                while k < n and regex[k] in 'ixsUJmn-':
                    if regex[k] == '-':
                        if neg: return 0, ext, caseless
                        neg = True
                    elif regex[k] == 'x': newx = not neg
                    elif regex[k] == 'i': newc = not neg
                    k += 1
            if k < n and regex[k] == ':' and k > j + 2:
                return k + 1, newx, newc
            return 0, ext, caseless
        return j + 1, ext, caseless
    def _group_branches(j, ext, caseless=False):
        # 组内容分支首位表 [(位, extended, caseless)] + 组末位
        # (')' 后); 扫描失败 (None, 0); phase39: 嵌套 (?x)/
        # (?-x) 开关与 (?flags: 作用域按 ext 栈跟踪, 组内
        # 裸开关作用到后续分支文本, 组尾恢复 (与翻译面同口径)
        starts = [(j, ext, caseless)]; depth = 1; k = j
        in_class = False
        class_first = False; stack = []
        while k < n:
            c = regex[k]
            if in_class:
                if c == '\\':
                    if k + 1 < n and regex[k + 1] == 'Q':
                        k += 2
                        while k < n and not regex.startswith('\\E', k):
                            k += 1
                        k += 2 if k < n else 0
                    else: k += 2
                    class_first = False; continue
                if c == '[' and k + 1 < n and regex[k + 1] in ':.=':
                    end = regex.find(regex[k + 1] + ']', k + 2)
                    if end >= 0:
                        k = end + 2; class_first = False; continue
                if c == ']' and not class_first:
                    in_class = False
                class_first = False; k += 1; continue
            if ext and c in ' \t\n\r\x0b\f':
                k += 1; continue
            if ext and c == '#':
                while k < n and regex[k] != '\n': k += 1
                continue
            if c == '\\':
                if k + 1 < n and regex[k + 1] == 'Q':
                    k += 2
                    while k < n and not regex.startswith('\\E', k):
                        k += 1
                    k += 2 if k < n else 0
                else: k += 2
                continue
            if c == '[':
                in_class = True; class_first = True; k += 1
                if k < n and regex[k] == '^': k += 1
                continue
            if c == '(':
                if regex.startswith('(?#', k):
                    end = regex.find(')', k + 3)
                    if end < 0: return None, 0
                    k = end + 1; continue
                e, ext2, case2 = _skip_flag_group(k, ext, caseless)
                if e:
                    ext = ext2; caseless = case2
                    k = e; continue  # 裸开关零宽
                content, cext, ccase = _group_open(k, ext, caseless)
                stack.append((ext, caseless)); depth += 1
                if content:
                    ext = cext; caseless = ccase; k = content
                else:
                    k += 1   # 不支持形按普通组扫描, 首字面未知
                continue
            if c == ')':
                depth -= 1; k += 1
                if depth == 0: return starts, k
                ext, caseless = stack.pop(); continue
            if c == '|' and depth == 1:
                starts.append((k + 1, ext, caseless))
                k += 1; continue
            k += 1
        return None, 0
    def _first_elem_raw(j0, ext, bounded, gdepth, caseless=False):
        # 一元素首字: (词性, 末位, 可零次, extended, caseless);
        # phase39: 前导裸开关改 ext 随元素回传供续扫; 词性 0=零宽续扫,
        # 末位 -1=终局 (串尾/锚后非词侧, 词性 1 或未知 3)
        j = j0
        while True:
            j = _x_skip(j) if ext else j
            if j >= n: return (3 if bounded else 1), -1, False, ext, caseless
            if regex.startswith('()', j): j += 2; continue
            if regex.startswith('(?:)', j): j += 4; continue
            if regex.startswith('(?#', j):
                k = regex.find(')', j + 3)
                if k < 0: return 3, -1, False, ext, caseless
                j = k + 1; continue
            e, ext2, case2 = _skip_flag_group(j, ext, caseless)
            if e: j = e; ext = ext2; caseless = case2; continue
            break
        c = regex[j]
        if c == ')':
            if bounded: return 3, -1, False, ext, caseless
            k, ext2 = j, ext
            while True:
                k = _x_skip(k) if ext2 else k
                if k >= n: return 1, -1, False, ext, caseless
                if regex[k] == ')': k += 1; continue
                if regex.startswith('()', k): k += 2; continue
                if regex.startswith('(?:)', k): k += 4; continue
                e, ext2, _dc = _skip_flag_group(k, ext2)
                if e: k = e; continue
                return 3, -1, False, ext, caseless
        if c == '|':
            if bounded: return 3, -1, False, ext, caseless
            return (1 if depth == 0 else 3), -1, False, ext, caseless
        if c == '$': return 1, -1, False, ext, caseless
        if c == '^': return 0, j + 1, True, ext, caseless
        if c == '.': return 3, j + 1, _quant_min0(j + 1, ext), ext, caseless
        if c == '(':
            if gdepth >= 64: return 3, -1, False, ext, caseless
            content, cext, ccase = _group_open(j, ext, caseless)
            if not content: return 3, -1, False, ext, caseless
            starts, gend = _group_branches(content, cext, ccase)
            if starts is None: return 3, -1, False, ext, caseless
            union = 0
            for s, sext, scase in starts:
                union |= _seq_first(s, sext, True, gdepth + 1,
                                    scase)
                if union == 3: break
            return union, gend, _quant_min0(gend, ext), ext, caseless
        if c == '[':
            mask = _class_word_mask(j, caseless)
            k = j + 1
            if k < n and regex[k] == '^': k += 1
            if k < n and regex[k] == ']': k += 1
            while k < n and regex[k] != ']':
                if regex[k] == '[' and k + 1 < n \
                        and regex[k + 1] in ':.=':
                    end = regex.find(regex[k + 1] + ']', k + 2)
                    if end >= 0:
                        k = end + 2; continue
                if regex[k] == '\\':
                    if k + 1 < n and regex[k + 1] == 'Q':
                        k += 2
                        while k < n and not regex.startswith('\\E', k):
                            k += 1
                        k += 2 if k < n else 0
                        continue
                    k += 1
                k += 1
            end = k + 1 if k < n else n
            return mask, end, _quant_min0(end, ext), ext, caseless
        if c == '\\':
            if j + 1 >= n: return 3, -1, False, ext, caseless
            e = regex[j + 1]; end = j + 2
            if e == 'A' or e in 'bBK':  # phase47 \K 零宽
                return 0, end, True, ext, caseless
            bc = _brace_char(j)  # phase47 首字词性
            if bc is not None:
                if bc[0] < 0: return 3, -1, False, ext, caseless
                return (_word_mask(chr(bc[0])), bc[1],
                        _quant_min0(bc[1], ext), ext, caseless)
            if e in 'zZ': return 1, -1, False, ext, caseless
            if e in 'dw': mask = 2
            elif e in 'shvR' or e in ECtrl: mask = 1
            elif e in 'DWSHVN': return 3, end, _quant_min0(end, ext), ext, caseless
            elif e == 'Q':
                k = j + 2
                while k < n and not regex.startswith('\\E', k): k += 1
                if k == j + 2:
                    return 0, k + 2 if k < n else k, True, ext, caseless
                mask = _word_mask(regex[j + 2])
                end = k + 2 if k < n else k
                # 量词只作用末字, 引用长 >1 首字必在
                if k - (j + 2) == 1:
                    return mask, end, _quant_min0(end, ext), ext, caseless
                return mask, end, False, ext, caseless
            elif e == 'c':
                if j + 2 >= n: return 3, -1, False, ext, caseless
                mask = _word_mask(chr(ord(regex[j + 2].upper()) ^ 64))
                end = j + 3
            elif e in 'pP':
                neg = e == 'P'
                if j + 2 < n and regex[j + 2] == '{':
                    k = regex.find('}', j + 3)
                    if k < 0: return 3, -1, False, ext, caseless
                    name = regex[j + 3:k]; end = k + 1
                    if name.startswith('^'):
                        neg = not neg; name = name[1:]
                elif j + 2 < n:
                    name = regex[j + 2]; end = j + 3
                else: return 3, -1, False, ext, caseless
                if _prop_canon(name) is None:  # phase44
                    return 3, -1, False, ext, caseless
                mask = _prop_word(name, neg)
            elif e in 'x0':
                if e == 'x' and j + 2 < n and regex[j + 2] == '{':
                    k = regex.find('}', j + 3)
                    if k < 0: return 3, -1, False, ext, caseless
                    try: v = int(regex[j + 3:k], 16)
                    except ValueError: return 3, -1, False, ext, caseless
                    end = k + 1
                elif e == 'x':
                    k = j + 2
                    while k < n and k < j + 4 and regex[k] in \
                            '0123456789abcdefABCDEF': k += 1
                    if k == j + 2: return 3, -1, False, ext, caseless
                    v = int(regex[j + 2:k], 16); end = k
                else:
                    k = j + 2
                    while k < n and k < j + 4 and regex[k] in '01234567':
                        k += 1
                    v = int(regex[j + 1:k], 8); end = k
                if v == 0 or v > 127: return 3, -1, False, ext, caseless
                mask = _word_mask(chr(v))
            elif e in '1234567' and j + 2 < n and \
                    regex[j + 2] in '89':
                # phase51: 一位八进制 + 8/9 字面首字
                mask = _word_mask(chr(int(e))); end = j + 2
            elif e in '1234567' and j + 3 < n and \
                    regex[j + 2] in '01234567' and \
                    regex[j + 3] in '01234567':
                # phase51: 三位八进制字面首字 (两位形与
                # 反向引用歧义, 保守未知)
                v = int(regex[j + 1:j + 4], 8)
                if v > 127: return 3, -1, False, ext, caseless
                mask = _word_mask(chr(v)); end = j + 4
            elif e.isalnum(): return 3, end, _quant_min0(end, ext), ext, caseless
            else: mask = _word_mask(e)
            return mask, end, _quant_min0(end, ext), ext, caseless
        if c in '*+?': return 3, -1, False, ext, caseless
        return _word_mask(c), j + 1, _quant_min0(j + 1, ext), ext, caseless
    def _first_elem(j0, ext, bounded, gdepth, caseless=False):
        # phase38: 元素末位推进过量词 (含懒惰/占有后缀),
        # 供下限 0 元素续扫下一元素并集; phase39: 量词面
        # 空白按元素后 extended 跳, ext 随回传
        mask, end, opt, ext, caseless = _first_elem_raw(
            j0, ext, bounded, gdepth, caseless)
        if end < 0 or mask == 0: return mask, end, opt, ext, caseless
        k = _x_skip(end) if ext else end
        if k < n and regex[k] in '*+?':
            k += 1
            if k < n and regex[k] in '?+': k += 1
            return mask, k, opt, ext, caseless
        if k < n and regex[k] == '{':
            q = k + 1; dig = False
            while q < n and regex[q].isdigit(): q += 1; dig = True
            if q < n and regex[q] == ',':
                q += 1
                while q < n and regex[q].isdigit(): q += 1
            if dig and q < n and regex[q] == '}':
                q += 1
                if q < n and regex[q] in '?+': q += 1
                return mask, q, opt, ext, caseless
        return mask, end, opt, ext, caseless
    def _seq_first(j0, ext, bounded, gdepth, caseless=False):
        # 序列首字并集: 下限 0 元素与续面并, 空续面未知;
        # phase39: ext 随元素推进; phase41: caseless 同推进
        union = 0; j = j0
        while True:
            mask, end, opt, ext, caseless = _first_elem(
                j, ext, bounded, gdepth, caseless)
            if end < 0:
                return union | mask if union else mask
            if mask == 0:
                j = end; continue
            union |= mask
            if union == 3 or not opt: return union
            j = end
    def _next_word_mask(j0):
        return _seq_first(j0, extended, False, 0, caseless)
    while i < n:
        c = regex[i]
        if extended and not in_class and c in ' \t\n\r\x0b\f#':
            # phase30: (?x) 类外空白忽略, # 注释至行尾;
            # prev_quant 保留 (量词面跨空白)
            i = _x_skip(i); continue
        if extended and not in_class and c == '{':
            # phase30: {n,m} 内空白/# 使 { 字面化, 计 bad
            j = i + 1; digits = False
            while j < n and regex[j].isdigit(): j += 1; digits = True
            if digits and j < n and regex[j] == ',':
                j += 1
                while j < n and regex[j].isdigit(): j += 1
            if not (digits and j < n and regex[j] == '}'):
                j = i + 1
                while j < n and regex[j] != '}':
                    if regex[j] in ' \t\n\r\x0b\f#': return None
                    j += 1
        if c == '\\':
            if i + 1 >= n: return None
            e = regex[i + 1]
            if not in_class:    # phase35 位置状态
                if e in 'AzZ':
                    prev_dollar = e != 'A'; prev_word = 1
                elif e in 'bBK':
                    pass        # phase37 零宽; phase47 \K
                elif e == 'Q':
                    k = i + 2
                    while k < n and not regex.startswith('\\E', k):
                        k += 1
                    if k > i + 2:
                        at_start = False
                        after_nl = regex[k - 1] == '\n'
                        prev_dollar = False
                        prev_word = _word_mask(regex[k - 1])
                else:
                    at_start = False
                    after_nl = _nl_escape_end(i) != 0
                    prev_dollar = False
                    # phase37 末字词性 (p/c/x 分支再精确)
                    if e in 'dw': prev_word = 2
                    elif e in 'shvR' or e in ECtrl: prev_word = 1
                    elif e.isalpha() or e.isdigit(): prev_word = 3
                    else: prev_word = _word_mask(e)
            if e == 'Q':                # \Q..\E 字面引用
                start = i; i += 2
                while i < n and not regex.startswith('\\E', i):
                    if caseless and ord(regex[i]) > 127:
                        return None     # caseless 非 ASCII 不覆盖
                    _ere_caseless_literal(out, regex[i], in_class,
                                          caseless); i += 1
                    if in_class: class_elems += 1; class_first = False
                qempty = i == start + 2  # phase48 空引用零宽
                if i < n: i += 2
                if _range_adjacent(start, i): return None
                prev_quant = not in_class and qempty; continue
            if e == 'K':        # phase47: \K keep-out
                if in_class: return None  # 类内畸形
                out.append('()')
                i += 2; prev_quant = True; continue
            bc = _brace_char(i)  # phase47: \o/\N{U+} 字面
            if bc is not None:
                if bc[0] < 0: return None
                if not in_class:
                    prev_word = _word_mask(chr(bc[0]))
                if _range_adjacent(i, bc[1]): return None
                _ere_caseless_literal(out, chr(bc[0]), in_class,
                                      caseless)
                if in_class:
                    class_elems += 1; class_first = False
                i = bc[1]; prev_quant = False; continue
            if e == 'N' and i + 2 < n and regex[i + 2] == '{' \
                    and not (i + 3 < n and regex[i + 3].isdigit()):
                return None   # \N{...} 具名字符, 非量词面
            if e == 'c':                # phase27: \cX 控制字面
                if i + 2 >= n: return None
                x = regex[i + 2]
                if ord(x) > 127: return None
                v = ord(x.upper()) ^ 64
                if v == 0 or v > 127: return None
                if not in_class: prev_word = _word_mask(chr(v))
                if _range_adjacent(i, i + 3): return None
                _ere_caseless_literal(out, chr(v), in_class, caseless)
                if in_class: class_elems += 1; class_first = False
                i += 3; prev_quant = False; continue
            if e in 'pP':               # phase28: \p/\P 属性
                neg = e == 'P'
                if i + 2 < n and regex[i + 2] == '{':
                    j = regex.find('}', i + 3)
                    if j < 0: return None
                    name = regex[i + 3:j]
                    if name.startswith('^'):
                        neg = not neg; name = name[1:]
                    end = j + 1
                elif i + 2 < n:
                    name = regex[i + 2]; end = i + 3
                else:
                    return None
                canon = _prop_canon(name)  # phase44 loose
                if canon in EPropEmpty:
                    # phase43: 组外永不匹配/任意字节; 类内
                    # 已整类字节集处理, 流式到达即拒绝
                    if in_class: return None
                    prev_word = _prop_word(name, neg)
                    out.append('[\x01-\xff]' if neg
                               else '[^\x01-\xff]')
                    i = end; prev_quant = False; continue
                if canon not in EProp: return None
                name = canon
                if not in_class: prev_word = _prop_word(name, neg)
                if in_class:
                    if neg: return None  # 类内补集无等价
                    # P/Pe 类体以 ] 开头, 非类首元素会提前闭类
                    if EProp[name].startswith(']') \
                            and class_elems > 0: return None
                    if (i > 0 and regex[i - 1] == '-'
                            and class_elems >= 2): return None
                    if (end < n and regex[end] == '-'
                            and end + 1 < n and regex[end + 1] != ']'):
                        return None     # 范围端点假范围
                    out.append(EProp[name])
                    class_elems += 1; class_first = False
                else:
                    out.append('[^' + EProp[name] + ']' if neg
                               else '[' + EProp[name] + ']')
                i = end; prev_quant = False; continue
            if e == 'R':                # phase28: \R 换行序列
                if in_class: return None  # PCRE 类内畸形
                out.append('(\r\n|[\n\x0b\f\r])')
                i += 2; prev_quant = False; continue
            if e in 'CX':
                # phase49: \C 单字节 (含换行); \X 图形簇
                # ASCII/CRLF 面 (非 ASCII 簇不覆盖登记)
                if in_class: return None  # PCRE 类内畸形
                out.append('[\x01-\xff]' if e == 'C'
                           else '(\r\n|[\x01-\x7f])')
                i += 2; prev_quant = False; continue
            if e in EClassReplace or e in 'DWSHVN':
                if in_class:
                    if e in 'DWSHVN': return None  # 类内补类/\N 无等价
                    # 类转义作范围端点 ([\d-z]/[a-\d]) PCRE 畸形,
                    # 展开会造假范围, 明确拒绝
                    if (i > 0 and regex[i - 1] == '-'
                            and class_elems >= 2): return None
                    if (i + 2 < n and regex[i + 2] == '-'
                            and i + 3 < n and regex[i + 3] != ']'):
                        return None
                    out.append(EClassReplace[e])
                    class_elems += 1; class_first = False
                else:
                    out.append(EReplace[e])
                i += 2; prev_quant = False; continue
            if e in 'AzZ':
                if in_class: return None  # phase29: PCRE 类内畸形
                i += 2; prev_quant = True  # phase48 锚零宽
                continue
            if e in 'bB':
                if in_class:
                    if e == 'B': return None  # 类内 \B 畸形
                    if _range_adjacent(i, i + 2): return None
                    out.append('\x08')  # phase29: 类内退格字面
                    class_elems += 1; class_first = False
                    i += 2; prev_quant = False; continue
                # phase37: 前后词性确定且冗余才译 ()
                nxt = _next_word_mask(i + 2)
                if prev_word == 3 or nxt == 3: return None
                if (e == 'b') != (prev_word != nxt): return None
                out.append('()')
                i += 2; prev_quant = True; continue
            if e in ECtrl:
                if _range_adjacent(i, i + 2): return None
                out.append(ECtrl[e]); i += 2
                if in_class: class_elems += 1; class_first = False
                prev_quant = False; continue
            if e == 'x' or e == '0':
                start = i
                if e == 'x' and i + 2 < n and regex[i + 2] == '{':
                    j = regex.find('}', i + 3)
                    if j < 0: return None
                    try: v = int(regex[i + 3:j], 16)
                    except ValueError: return None
                    i = j + 1
                elif e == 'x':
                    j = i + 2
                    while j < n and j < i + 4 and regex[j] in \
                            '0123456789abcdefABCDEF': j += 1
                    if j == i + 2: return None
                    v = int(regex[i + 2:j], 16); i = j
                else:                   # \0 + 至多两位八进制
                    j = i + 2
                    while j < n and j < i + 4 and regex[j] in '01234567':
                        j += 1
                    v = int(regex[i + 1:j], 8); i = j
                if v == 0 or v > 127: return None
                if not in_class: prev_word = _word_mask(chr(v))
                if _range_adjacent(start, i): return None
                _ere_caseless_literal(out, chr(v), in_class, caseless)
                if in_class: class_elems += 1; class_first = False
                prev_quant = False; continue
            if e in '123456789':
                # phase51: 八进制字面 (grep -P 钉版, 同 C 面):
                # 类内至多三位八进制/\8\9 字面数字; 类外
                # 三位八进制字面、两位组号未定义时字面、
                # 一位后跟 8/9 字面; 值 1..127 同 \x 界
                lit = None; end = i + 2
                if in_class:
                    if e in '89': lit = ord(e)
                    else:
                        k = i + 1
                        while k < n and k < i + 4 and \
                                regex[k] in '01234567': k += 1
                        lit = int(regex[i + 1:k], 8); end = k
                elif e in '1234567':
                    nxt = regex[i + 2] if i + 2 < n else ''
                    nxt2 = regex[i + 3] if i + 3 < n else ''
                    if nxt in '89': lit = int(e)
                    elif nxt in '01234567' and \
                            nxt2 in '01234567':
                        lit = int(regex[i + 1:i + 4], 8)
                        end = i + 4
                    elif nxt in '01234567' and nxt2 in '89':
                        lit = int(regex[i + 1:i + 3], 8)
                        end = i + 3
                    elif nxt in '01234567' and \
                            int(regex[i + 1:i + 3]) not in cap_ere:
                        lit = int(regex[i + 1:i + 3], 8)
                        end = i + 3
                if lit is not None:
                    if lit == 0 or lit > 127: return None
                    if _range_adjacent(i, end): return None
                    if not in_class:
                        prev_word = _word_mask(chr(lit))
                    _ere_caseless_literal(out, chr(lit),
                                          in_class, caseless)
                    if in_class:
                        class_elems += 1; class_first = False
                    i = end; prev_quant = False; continue
            if e in '123456789gk':
                # phase50: 反向引用, 同 C 面口径
                if in_class or caseless: return None
                target = None; end = i + 2
                if e in '123456789':
                    if i + 2 < n and regex[i + 2].isdigit():
                        # phase51: 两位号组已定义为反向引用
                        # (ERE 号 >9 下方计 bad), 其余畸形
                        if regex[i + 2] in '01234567' and \
                                (i + 3 >= n or
                                 not regex[i + 3].isdigit()):
                            target = int(regex[i + 1:i + 3])
                            end = i + 3
                        else: return None
                    else: target = int(e)
                elif e == 'g' and i + 2 < n and \
                        regex[i + 2] in '123456789':
                    if i + 3 < n and regex[i + 3].isdigit():
                        return None
                    target = int(regex[i + 2]); end = i + 3
                elif i + 2 < n and regex[i + 2] in "{<'":
                    close = {'{': '}', '<': '>', "'": "'"}[regex[i + 2]]
                    j = regex.find(close, i + 3)
                    if j <= i + 3: return None
                    body = regex[i + 3:j]
                    if body.isdigit():
                        if e != 'g' or close != '}': return None
                        target = int(body)
                        if target > 9999: return None
                    elif body.startswith('-') and \
                            body[1:].isdigit() and e == 'g' and \
                            close == '}':
                        v = int(body[1:])
                        if not v or v > 9999: return None
                        target = grp_counter - v + 1
                    else:
                        if not all(ch.isalnum() or ch == '_'
                                   for ch in body):
                            return None
                        hits = [pnum for (pname, pnum, psig)
                                in seen_names if pname == body]
                        if len(hits) != 1: return None
                        target = hits[0]
                    end = j + 1
                else: return None
                rep = _backref_ere(target)
                if rep is None: return None
                out.append(rep); i = end
                prev_quant = False; continue
            if e in ERejectEscape or e.isalpha(): return None
            if _range_adjacent(i, i + 2): return None
            out.append('\\' + e); i += 2
            if in_class: class_elems += 1; class_first = False
            prev_quant = False; continue
        if in_class:
            if c == ']' and not class_first:
                in_class = False; out.append(c); i += 1
                at_start = False; after_nl = class_nl
                prev_dollar = False     # phase35
                prev_word = class_word  # phase37
                prev_quant = False; continue
            if c == '[' and i + 1 < n and regex[i + 1] in ':.=':
                end = regex.find(regex[i + 1] + ']', i + 2)
                if end >= 0:            # [[:alpha:]] 等整段保留
                    name = regex[i + 2:end]
                    if caseless and regex[i + 1] == ':' and \
                            name in ('upper', 'lower', 'alpha'):
                        out.append('A-Za-z')   # phase29 双案展开
                    elif caseless and regex[i + 1] == ':' and \
                            name in ('^upper', '^lower', '^alpha'):
                        return None     # 补集闭包非流式可表
                    elif caseless and regex[i + 1] in '.=' and \
                            any(ch.isalpha() for ch in name):
                        return None     # 排序/等价类字母不覆盖
                    else:
                        out.append(regex[i:end + 2])
                    i = end + 2
                    class_elems += 1; class_first = False; continue
            if caseless:
                if ord(c) > 127: return None
                # phase29: 范围闭包流式可表判定
                if i + 2 < n and regex[i + 1] == '-' and \
                        regex[i + 2] != ']':
                    lo, hi = c, regex[i + 2]
                    if lo.isalpha() and hi.isalpha() and \
                            lo.islower() == hi.islower():
                        out.append(lo + '-' + hi + lo.swapcase()
                                   + '-' + hi.swapcase())
                        i += 3; class_elems += 3
                        class_first = False; continue
                    if lo <= hi and not (hi < 'A' or
                                         ('Z' < lo and hi < 'a')
                                         or lo > 'z') and \
                            not (lo <= 'A' and hi >= 'Z' and
                                 lo <= 'a' and hi >= 'z'):
                        return None     # 部分字母范围闭包缺失
                    if lo <= 'A' and hi >= 'Z' and lo <= 'a' \
                            and hi >= 'z':
                        out.append(regex[i:i + 3]); i += 3
                        class_elems += 3; class_first = False
                        continue
                if c.isalpha():
                    if i > 0 and regex[i - 1] == '-' and \
                            class_elems >= 2:
                        return None     # 范围端点闭包缺失
                    out.append(c + c.swapcase()); i += 1
                    class_elems += 1; class_first = False; continue
            out.append(c); i += 1
            class_elems += 1; class_first = False; continue
        if c == '(':
            if regex.startswith('(?#', i):   # phase27: 注释组
                j = regex.find(')', i + 3)
                if j < 0: return None
                out.append('()'); i = j + 1
                prev_quant = True  # phase48 注释零宽
                continue
            if regex.startswith('(?:', i):
                depth += 1; grp_stack.append(None)
                end_stack.append([True, True, True, 0])  # phase36/37
                entry_stack.append((at_start, after_nl, prev_dollar,
                                    prev_word))
                out.append('('); i += 3; prev_quant = True  # phase48 组首
                continue
            if regex.startswith('(?|', i):
                # phase34: 分支重置组 -> ( (占号)
                depth += 1; reset_serial += 1
                if not noauto:
                    grp_counter += 1  # phase46
                    _cap_record(grp_counter)  # phase50
                grp_stack.append([grp_counter, grp_counter,
                                  reset_serial, 0])
                end_stack.append([True, True, True, 0])  # phase36/37
                entry_stack.append((at_start, after_nl,
                                    prev_dollar, prev_word))
                out.append('('); i += 3; prev_quant = True  # phase48 组首
                continue
            named = None; named_name = None
            for pre, close in (('(?P<', '>'), ('(?<', '>'),
                               ("(?'", "'")):
                if regex.startswith(pre, i):
                    j = regex.find(close, i + len(pre))
                    if j > i + len(pre):
                        name = regex[i + len(pre):j]
                        if name[0].isalpha() or name[0] == '_':
                            if all(ch.isalnum() or ch == '_'
                                   for ch in name):
                                named = j + 1; named_name = name
                    break
            if named is not None:
                grp_counter += 1; num = grp_counter
                _cap_record(num)  # phase50
                sig = tuple((g[2], g[3]) for g in grp_stack if g)
                for (pname, pnum, psig) in seen_names:
                    if pnum == num and pname != named_name:
                        return None  # phase34: 同号异名畸形
                    if pname == named_name and not dupnames and \
                            not any(s == ps and b != pb
                                    for (s, b) in sig
                                    for (ps, pb) in psig):
                        return None  # phase33/34: 重名畸形
                seen_names.append((named_name, num, sig))
                depth += 1; grp_stack.append(None)
                end_stack.append([True, True, True, 0])  # phase36/37
                entry_stack.append((at_start, after_nl,
                                    prev_dollar, prev_word))
                out.append('('); i = named; prev_quant = True  # phase48 组首
                continue
            if regex.startswith('(?P=', i):
                # phase50: (?P=名) 反向引用, 同 \\k 口径
                if caseless: return None
                j = regex.find(')', i + 4)
                if j <= i + 4: return None
                body = regex[i + 4:j]
                if not all(ch.isalnum() or ch == '_' for ch in body):
                    return None
                hits = [pnum for (pname, pnum, psig) in seen_names
                        if pname == body]
                if len(hits) != 1: return None
                rep = _backref_ere(hits[0])
                if rep is None: return None
                at_start = False; after_nl = False
                prev_dollar = False; prev_word = 3
                out.append(rep); i = j + 1
                prev_quant = False; continue
            if regex.startswith('(?', i) and i + 2 < n and \
                    regex[i + 2] in 'ixsUJmn^):':
                # phase29-33: (?i)/(?x)/(?s)/(?U)/(?J) 组合/开关/作用域
                # phase46: (?n) 普通组不占号 (命名组仍占);
                # (?^...) 重置 i/x/s/U/m/n 后置位, J 编译面
                # 不重置 (grep -P 钉版), ^ 后 '-' 畸形计 bad
                j = i + 2; new = caseless; newx = extended
                newd = dotall; newu = ungreedy; newj = dupnames
                newm = multiline; newn = noauto; neg = False
                if regex[j] == '^':
                    new = newx = newd = newu = newm = newn = False
                    j += 1
                    while j < n and regex[j] in 'ixsUJmn':
                        if regex[j] == 'i': new = True
                        elif regex[j] == 'x': newx = True
                        elif regex[j] == 's': newd = True
                        elif regex[j] == 'U': newu = True
                        elif regex[j] == 'J': newj = True
                        elif regex[j] == 'n': newn = True
                        else: newm = True
                        j += 1
                else:
                    while j < n and regex[j] in 'ixsUJmn-':
                        if regex[j] == '-':
                            if neg: return None
                            neg = True
                        elif regex[j] == 'i':
                            new = not neg
                        elif regex[j] == 'x':
                            newx = not neg
                        elif regex[j] == 's':
                            newd = not neg
                        elif regex[j] == 'U':
                            newu = not neg
                        elif regex[j] == 'J':
                            newj = not neg
                        elif regex[j] == 'n':
                            newn = not neg  # phase46 (?n)
                        else:
                            newm = not neg  # phase35 (?m)
                        j += 1
                if j >= n or regex[j] not in '):': return None
                if regex[j] == ':':
                    depth += 1; grp_stack.append(None)
                    end_stack.append([True, True, True, 0])  # phase36/37
                    entry_stack.append((at_start, after_nl,
                                        prev_dollar, prev_word))
                    flag_stack.append((depth, caseless, extended,
                                       dotall, ungreedy, dupnames,
                                       multiline, noauto))
                    if len(flag_stack) > 4096: return None
                    caseless = new; extended = newx; dotall = newd
                    ungreedy = newu; dupnames = newj
                    multiline = newm; noauto = newn
                    out.append('(')
                else:
                    if new != caseless or newx != extended \
                            or newd != dotall or newu != ungreedy \
                            or newj != dupnames or newm != multiline \
                            or newn != noauto:
                        if not flag_stack or \
                                flag_stack[-1][0] != depth:
                            flag_stack.append(
                                (depth, caseless, extended, dotall,
                                 ungreedy, dupnames, multiline,
                                 noauto))
                            if len(flag_stack) > 4096: return None
                        caseless = new; extended = newx; dotall = newd
                        ungreedy = newu; dupnames = newj
                        multiline = newm; noauto = newn
                    out.append('()')
                i = j + 1; prev_quant = True  # phase48 组首/标志零宽
                continue
            if regex.startswith('(?', i) or regex.startswith('(*', i):
                return None
            depth += 1
            if not noauto:
                grp_counter += 1  # phase46 (?n) 不占号
                _cap_record(grp_counter)  # phase50
            grp_stack.append(None)
            end_stack.append([True, True, True, 0])  # phase36/37
            entry_stack.append((at_start, after_nl, prev_dollar,
                                    prev_word))
            out.append('('); i += 1; prev_quant = True  # phase48 组首
            continue
        if c == '[':
            # phase42: 含补类元素的类整类字节集发射显式
            # ERE 类; 集未知 (畸形范围/未知元素) 计 bad
            cset, cend, has_comp = _class_set(i, caseless)
            if has_comp:
                if cset is None: return None
                class_word = _class_word_mask(i, caseless)
                out.append(_ere_class_set(cset))
                at_start = False
                after_nl = cset == {10}
                prev_dollar = False; prev_word = class_word
                i = cend; prev_quant = False; continue
            in_class = True; class_first = True; class_elems = 0
            class_nl = _nl_class_end(i) != 0   # phase35
            class_word = _class_word_mask(i, caseless)  # phase37/41
            out.append(c); i += 1
            if i < n and regex[i] == '^':
                out.append('^'); i += 1
            prev_quant = False; continue
        if c in '*+?':
            if prev_quant: return None  # 多重/占有量词无等价
            if c != '+':  # phase35/36 下限 0 清保证
                after_nl = False; at_start = False
                prev_word = 3   # phase37 零次末字未知
            prev_dollar = False
            out.append(c); i += 1
            j = _x_skip(i) if extended else i  # phase30 同 C 面
            if j < n and regex[j] == '?': i = j + 1  # 懒惰等价
            elif j < n and regex[j] == '+': return None  # 占有
            prev_quant = True; continue
        if c == '}':
            # 仅合法 {n,m} 的 } 是量词面: 懒惰去 ?/占有拒绝;
            # 字面 } 原样 (其后 ? 为普通量词)
            j = i - 1
            while j >= 0 and (regex[j].isdigit() or regex[j] == ','):
                j -= 1
            if j >= 0 and regex[j] == '{' and j < i - 1:
                interval_pending = False    # phase35
                q = j + 1
                while q < i and regex[q].isdigit(): q += 1
                if q == j + 1 or int(regex[j + 1:q]) == 0:
                    after_nl = False; at_start = False  # phase36
                    prev_word = 3  # phase37
                prev_dollar = False
                out.append(c); i += 1
                j = _x_skip(i) if extended else i
                if j < n and regex[j] == '?': i = j + 1
                elif j < n and regex[j] == '+': return None
                prev_quant = True; continue
            out.append(c); i += 1; prev_quant = False
            at_start = False; after_nl = False
            prev_dollar = False; prev_word = 1; continue
        if c == '|':
            if depth > 0 and end_stack:  # phase36 分支末累积
                e = end_stack[-1]
                e[0] = e[0] and at_start
                e[1] = e[1] and after_nl
                e[2] = e[2] and prev_dollar
                e[3] |= prev_word  # phase37 分支末词性并集
            # phase35: 分支位置回到组入口保证状态
            if depth > 0 and entry_stack:
                (at_start, after_nl, prev_dollar,
                 prev_word) = entry_stack[-1]
            else:
                at_start, after_nl, prev_dollar = True, False, False
                prev_word = 1
            interval_pending = False
            # phase34: 重置组顶层 | 编号回到本组号
            if grp_stack and grp_stack[-1]:
                g = grp_stack[-1]
                g[1] = max(g[1], grp_counter)
                grp_counter = g[0]; g[3] += 1
            out.append(c); i += 1; prev_quant = True; continue
        if c == ')':
            if depth > 0:
                if flag_stack and flag_stack[-1][0] == depth:
                    (_, caseless, extended, dotall,
                     ungreedy, dupnames, multiline, noauto) = \
                        flag_stack.pop()
                depth -= 1
                if entry_stack: entry_stack.pop()
                g = grp_stack.pop() if grp_stack else None
                if g: grp_counter = max(grp_counter, g[1])
                # phase36: 全分支末保证一致才组尾保留
                e = end_stack.pop() if end_stack else [False]*3 + [3]
                at_start = e[0] and at_start
                after_nl = e[1] and after_nl
                prev_dollar = e[2] and prev_dollar
                prev_word = e[3] | prev_word  # phase37
            else:
                at_start = False; after_nl = False
                prev_dollar = False
            interval_pending = False
            out.append(c); i += 1; prev_quant = False; continue
        if c == '.':
            # phase31: (?s) dot 匹配换行; 默认 [^\n] 不匹配
            out.append('.' if dotall else '[^\n]'); i += 1
            at_start = False; after_nl = False; prev_dollar = False
            prev_word = 3       # phase37
            prev_quant = False; continue
        if c in '^$':
            # phase35: (?m) 行锚仅保证位置译 (), 无 m 原样
            if multiline:
                ok = (at_start or after_nl) if c == '^' else \
                    (prev_dollar or _dollar_m_redundant(i + 1))
                if not ok: return None
                out.append('()'); prev_dollar = c == '$'
            else:
                out.append(c)
                if c == '^':
                    at_start = True; after_nl = False
                    prev_dollar = False
                else:
                    prev_dollar = True
            prev_word = 1       # phase37 锚后非词侧
            i += 1; prev_quant = True; continue
        if caseless and ord(c) > 127: return None
        if caseless and c.isascii() and c.isalpha():
            out.append('[' + c + c.swapcase() + ']'); i += 1
            at_start = False; after_nl = False; prev_dollar = False
            prev_word = 2       # phase37
            prev_quant = False; continue
        if c == '{':
            # phase47/48: 区间量词须跟可重复项 (串首/组首/
            # 分支首/量词/零宽后畸形); 非区间形字面 [{]
            j = i + 1; dig = False
            while j < n and regex[j].isdigit():
                j += 1; dig = True
            if dig and j < n and regex[j] == ',':
                j += 1
                while j < n and regex[j].isdigit(): j += 1
            if dig and j < n and regex[j] == '}':
                if prev_quant: return None
            else:
                out.append('[{]'); i += 1; prev_quant = False
                at_start = False; after_nl = False
                prev_dollar = False; prev_word = 1; continue
        out.append(c); i += 1
        prev_quant = False
        if c == '{' and not interval_pending:
            j = i; dig = False
            while j < n and regex[j].isdigit():
                j += 1; dig = True
            if dig and j < n and regex[j] == ',':
                j += 1
                while j < n and regex[j].isdigit(): j += 1
            if dig and j < n and regex[j] == '}':
                interval_pending = True
        if not interval_pending:
            at_start = False; after_nl = c == '\n'
            prev_dollar = False; prev_word = _word_mask(c)
    if in_class: return None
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
    # phase31: 默认 dot 译 [^\n], 尾部 [^\n]* 同前缀捷径分类
    if ere.endswith('[^\n]*') and not has_meta(ere[:-5]):
        return 1, ere[:-5]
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
    assert len(lines) == 6 and len(skipped) == 1 and nregex == 3 and ntrans == 5, (lines, skipped, nregex, ntrans)  # phase31 dot 翻译计 ntrans
    assert '(filecon "/system/bin/sh" "u:object_r:system_file:s0")' in lines
    assert '(filecon "/system/etc/(.*)?" "u:object_r:system_file:s0")' in lines
    assert '/vendor/(?=foo).*' in skipped
    # 降级翻译: 非捕获组 / \\d / \\w / \\s / 锚点, 以及明确拒绝的构造
    assert pcre_to_ere('/vendor/(?:foo|bar)/.*') == \
        '/vendor/(foo|bar)/[^\n]*'  # phase31 默认 dot 不跨换行
    assert pcre_to_ere(r'/data/misc/\d+\.log') == r'/data/misc/[0-9]+\.log'
    assert pcre_to_ere(r'/system/\w+/cfg') == '/system/[A-Za-z0-9_]+/cfg'
    assert pcre_to_ere(r'/x\s+y') == '/x[[:space:]]+y'
    assert pcre_to_ere(r'\Ax\z') == 'x'
    # phase26 等价扩面: 懒惰/命名组/类内正类/控制十六进制/\Q 引用
    assert pcre_to_ere('/x.*?') == '/x[^\n]*'
    assert pcre_to_ere('/x(?P<n>a)(?<m>b)') == '/x(a)(b)'
    assert pcre_to_ere(r'/x/[\d\s]+') == '/x/[0-9[:space:]]+'
    assert pcre_to_ere(r'/x/[^\d]') == '/x/[^0-9]'
    assert pcre_to_ere(r'/x/a\tb\x2e') == '/x/a\tb\\.'
    assert pcre_to_ere(r'/x/\Qa.b\E') == r'/x/a\.b'
    # phase27: \h/\v/\H/\V/\N/\cX/注释组
    assert pcre_to_ere(r'/x/a\hb\vc') == '/x/a[ \t]b[\n\x0b\f\r]c'
    assert pcre_to_ere(r'/x/a\Hb\V\N') == '/x/a[^ \t]b[^\n\x0b\f\r][^\n]'
    assert pcre_to_ere(r'/x/[\h\v]') == '/x/[ \t\n\x0b\f\r]'
    assert pcre_to_ere(r'/x/a\cAb\c?') == '/x/a\x01b\x7f'
    assert pcre_to_ere('/x/a(?#note)b') == '/x/a()b'
    # phase28: \p/\P 属性 ASCII 面 + \R 换行序列
    assert pcre_to_ere(r'/x/a\p{Lu}b\PL') == '/x/a[A-Z]b[^A-Za-z]'
    assert pcre_to_ere(r'/x/a\p{^Lu}b\P{^Lu}') == '/x/a[^A-Z]b[A-Z]'
    assert pcre_to_ere(r'/x/[\p{L}\p{Nd}]+') == '/x/[A-Za-z0-9]+'
    assert pcre_to_ere(r'/x/a\Rb') == '/x/a(\r\n|[\n\x0b\f\r])b'
    # phase29: (?i) 内联大小写不敏感 + 类内 \b 退格
    assert pcre_to_ere(r'/x/(?i)Ab') == '/x/()[Aa][bB]'
    assert pcre_to_ere(r'/x/(?i:a)b') == '/x/([aA])b'
    assert pcre_to_ere(r'/x/((?i)a|b)c') == '/x/(()[aA]|[bB])c'
    assert pcre_to_ere(r'/x/(?i)[a-cx]') == '/x/()[a-cA-CxX]'
    assert pcre_to_ere(r'/x/(?i)[[:upper:]]') == '/x/()[A-Za-z]'
    assert pcre_to_ere(r'/x/a[\b]b') == '/x/a[\x08]b'
    # phase32: (?U) ungreedy 只交换贪/懒, 布尔语言不变
    assert pcre_to_ere(r'/x/(?U)a+b') == '/x/()a+b'
    assert pcre_to_ere(r'/x/(?U)a+?b') == '/x/()a+b'
    assert pcre_to_ere(r'/x/(?iU)A+') == '/x/()[Aa]+'
    assert pcre_to_ere(r'/x/(?U)a++b') is None  # 占有仍拒绝
    # phase33: (?J) 只许命名组重名, 无 J 重名畸形
    assert pcre_to_ere(r'/x/(?J)((?<n>a)|(?<n>b))') == '/x/()((a)|(b))'
    assert pcre_to_ere(r'/x/((?<n>a)|(?<n>b))') is None
    assert pcre_to_ere(r'/x/(?<n>a)(?J)(?<n>b)') == '/x/(a)()(b)'
    assert pcre_to_ere(r'/x/((?J)(?<n>a))(?<n>b)') is None
    # phase34: (?|...) 分支重置组, 异分支重名合法/同号异名畸形
    assert pcre_to_ere(r'/x/(?|(?<n>a)|(?<n>b))') == '/x/((a)|(b))'
    assert pcre_to_ere(r'/x/(?|(?<n>a)|(?<m>b))') is None
    assert pcre_to_ere(r'/x/(?J)(?|(?<n>a)|(?<N>b))') is None
    assert pcre_to_ere(r'/x/(?|(?<n>a)(?<n>b)|c)') is None
    assert pcre_to_ere(r'/x/(?|(?|(?<n>a)|(?<n>b))|(?<n>c))') == \
        '/x/(((a)|(b))|(c))'
    # phase35: (?m) 无锚/保证位置行锚等价, 其余计 bad
    assert pcre_to_ere(r'/x/(?m)a') == '/x/()a'
    assert pcre_to_ere(r'(?m:^/x/a$)') == '(()/x/a())'
    assert pcre_to_ere(r'/x/a\n(?m:^b)') == '/x/a\n(()b)'
    assert pcre_to_ere(r'/x/a(?m:$)\nb') == '/x/a(())\nb'
    assert pcre_to_ere(r'/x/(?m:^a)') is None
    assert pcre_to_ere(r'/x/a(?m:$)b') is None
    # phase36: 组后位置保证全分支一致保留, 下限 0 量词清
    assert pcre_to_ere(r'/x/a(\n)(?m:^b)') == '/x/a(\n)(()b)'
    assert pcre_to_ere(r'/x/(a\n|b\n)(?m:^c)') == \
        '/x/(a\n|b\n)(()c)'
    assert pcre_to_ere(r'/x/(a\n|b)(?m:^c)') is None
    assert pcre_to_ere(r'/x/a(\n)*(?m:^b)') is None
    assert pcre_to_ere(r'()(?m:^/x/a)') == '()(()/x/a)'
    # phase37: \b/\B 前后词性确定且冗余译 (), 其余计 bad
    assert pcre_to_ere(r'/x/\bfoo\b') == '/x/()foo()'
    assert pcre_to_ere(r'/x/fo\Bo') == '/x/fo()o'
    assert pcre_to_ere(r'/x/(foo|bar)\b') == '/x/(foo|bar)()'
    assert pcre_to_ere(r'/x/(foo|/)\b') is None
    assert pcre_to_ere(r'/x/fo\bfoo') is None
    assert pcre_to_ere(r'/x/\Bfoo') is None
    # phase38: 组首分支并集 + 多字类逐元素判定
    assert pcre_to_ere(r'/x/\b(foo|bar)') == '/x/()(foo|bar)'
    assert pcre_to_ere(r'/x/\b(foo|/bar)') is None
    assert pcre_to_ere(r'/x/\b(foo|)') is None
    assert pcre_to_ere(r'/x/\b[a-z]+') == '/x/()[a-z]+'
    assert pcre_to_ere(r'/x/\b[a-z/-]+') is None
    assert pcre_to_ere(r'/x/\b\p{P}') is None
    # phase39: 组内 (?x)/(?-x) 开关 ext 栈 + 序列 ext 传播
    assert pcre_to_ere(r'/x/\b((?x)f o o|b a r)') == \
        '/x/()(()foo|bar)'
    assert pcre_to_ere(r'/x/\b((?x:f o o)|(?x:b a r))') == \
        '/x/()((foo)|(bar))'
    assert pcre_to_ere(r'/x/\b(foo|(?x)b a r)') == \
        '/x/()(foo|()bar)'
    assert pcre_to_ere(r'/x/\bf?(?x) o o') == '/x/()f?()oo'
    assert pcre_to_ere(r'/x/(?x)\b f? (?-x) o') is None
    assert pcre_to_ere(r'/x/\b(foo|(?x) )') is None
    # phase40: 否定类集合判定 (覆盖全部词字补集非词)
    assert pcre_to_ere(r'/x/\B[^\w]+') == '/x/()[^A-Za-z0-9_]+'
    assert pcre_to_ere(r'/x/\B[^a-zA-Z0-9_]+') == \
        '/x/()[^a-zA-Z0-9_]+'
    assert pcre_to_ere(r'/x/\B[^\p{L}\p{N}_]+') == \
        '/x/()[^A-Za-z0-9_]+'
    assert pcre_to_ere(r'/x/[^\w]\bfoo') == '/x/[^A-Za-z0-9_]()foo'
    assert pcre_to_ere(r'/x/\B[^a-z]+') is None
    assert pcre_to_ere(r'/x/\B[^a-zA-Z0-9]+') is None
    assert pcre_to_ere(r'/x/foo\B[^\w]') is None
    # phase41: caseless 双案闭包 (字面/范围/\Q/POSIX 正形;
    # \p 属性不闭包与翻译面同口径)
    assert pcre_to_ere(r'/x/(?i)\B[^a-z0-9_]+') is not None
    assert pcre_to_ere(r'/x/\B(?i:[^a-z0-9_]+)') is not None
    assert pcre_to_ere(r'/x/(?i)[^a-z0-9_]\bfoo') is not None
    assert pcre_to_ere(r'/x/(?i)\B[^[:lower:]0-9_]+') is not None
    assert pcre_to_ere(r'/x/(?i)\B[^a-z]+') is None
    assert pcre_to_ere(r'/x/(?i)\B[^a-z0-9]+') is None
    assert pcre_to_ere(r'/x/(?i)\B[^\p{Ll}\p{N}_]+') is None
    assert pcre_to_ere(r'/x/(?-i)\B[^a-z0-9_]+') is None
    # phase42: 类内补类整类字节集翻译 (空集永不匹配,
    # POSIX 补类 caseless 闭包/\p 属性不闭包, 词性确定)
    assert pcre_to_ere(r'/x/[\D]+') is not None
    assert pcre_to_ere(r'/x/[^\S\s]') == '/x/[^\x01-\xff]'
    assert pcre_to_ere(r'/x/(?i)[[:^upper:]]+') is not None
    assert pcre_to_ere(r'/x/\B[\W]+') is not None
    assert pcre_to_ere(r'/x/[^[:^graph:]!-\]_-~]') is not None
    # phase43: 空 ASCII 类别永不匹配/补集任意字节, LC
    assert pcre_to_ere(r'/x/\p{Lt}') == '/x/[^\x01-\xff]'
    assert pcre_to_ere(r'/x/\P{Lt}') == '/x/[\x01-\xff]'
    assert pcre_to_ere(r'/x/[\p{Lt}]') == '/x/[^\x01-\xff]'
    assert pcre_to_ere(r'/x/[^\p{Lt}]') == '/x/[\x01-\xff]'
    assert pcre_to_ere(r'/x/[a\p{Lt}]+') == '/x/[a]+'
    assert pcre_to_ere(r'/x/\p{LC}+') == '/x/[A-Za-z]+'
    assert pcre_to_ere(r'/x/[\p{Lt}-z]') is None
    assert pcre_to_ere(r'/x/[a-\p{Lt}]') is None
    # phase44: 脚本名/二元属性/loose 归一/sc 前缀
    assert pcre_to_ere(r'/x/\p{Greek}') == '/x/[^\x01-\xff]'
    assert pcre_to_ere(r'/x/\P{greek}') == '/x/[\x01-\xff]'
    assert pcre_to_ere(r'/x/\p{Latin}+') == '/x/[A-Za-z]+'
    assert pcre_to_ere(r'/x/\p{sc=Latin}+') == '/x/[A-Za-z]+'
    assert pcre_to_ere(r'/x/\p{scx : Grek}') == \
        '/x/[^\x01-\xff]'
    assert pcre_to_ere(r'/x/\p{lu}+') == '/x/[A-Z]+'
    assert pcre_to_ere(r'/x/\p{white space}') is not None
    assert pcre_to_ere(r'/x/[\p{Greek}]') == '/x/[^\x01-\xff]'
    assert pcre_to_ere(r'/x/[a\p{Greek}]+') == '/x/[a]+'
    assert pcre_to_ere(r'/x/\p{Hex}+') == '/x/[0-9A-Fa-f]+'
    # phase45: bc/Bidi_Class + Script_Extensions 前缀
    assert pcre_to_ere(r'/x/\p{bc=L}+') == '/x/[A-Za-z]+'
    assert pcre_to_ere(r'/x/\p{Bidi_Class=EN}+') == '/x/[0-9]+'
    assert pcre_to_ere(r'/x/\p{bc : WS}') is not None
    assert pcre_to_ere(r'/x/\p{bc=R}') == '/x/[^\x01-\xff]'
    assert pcre_to_ere(r'/x/\P{bc=NSM}') == '/x/[\x01-\xff]'
    assert pcre_to_ere(r'/x/[a\p{bc=R}]+') == '/x/[a]+'
    assert pcre_to_ere(r'/x/\p{Script_Extensions=Latin}+') == \
        '/x/[A-Za-z]+'
    assert pcre_to_ere(r'/x/\p{bc=Left_To_Right}') is None
    assert pcre_to_ere(r'/x/\p{gc=Lu}') is None
    # phase46: (?^) 重置 (J 保留) + (?n) 普通组不占号
    assert pcre_to_ere(r'/x/(?i)(?^)a') == '/x/()()a'
    assert pcre_to_ere(r'/x/(?^i)a') == '/x/()[aA]'
    assert pcre_to_ere(r'/x/(?i)(?^:a)b') == '/x/()(a)[bB]'
    assert pcre_to_ere(r'/x/(?^-i)a') is None
    assert pcre_to_ere(r'/x/(?n)(a)(?P<x>b)') is not None
    assert pcre_to_ere(r'/x/(?n)(?P<x>a)(?P<x>b)') is None
    assert pcre_to_ere(r'/x/(?Jn)(?P<x>a)(?P<x>b)') is not None
    assert pcre_to_ere(r'/x/(?J)(?^)(?P<x>a)(?P<x>b)') is not None
    assert pcre_to_ere(r'/x/(?n)(?^)(?P<x>a)(?P<x>b)') is None
    # phase47: \o{八进制}/\N{U+十六进制} 字面 + \K
    assert pcre_to_ere(r'/x/\o{146}oo') == '/x/foo'
    assert pcre_to_ere(r'/x/\N{U+66}oo') == '/x/foo'
    assert pcre_to_ere(r'/x/(?i)\o{146}oo') == '/x/()[fF][oO][oO]'
    assert pcre_to_ere(r'/x/[\o{141}-\o{143}]') == '/x/[a-c]'
    assert pcre_to_ere(r'/x/foo\Kbar') == '/x/foo()bar'
    assert pcre_to_ere(r'/x/[\K]') is None
    assert pcre_to_ere(r'/x/foo\K*') is None
    assert pcre_to_ere(r'/x/\o{8}') is None
    assert pcre_to_ere(r'/x/\N{foo}') is None
    # phase48: 量词可重复状态 (串首/组首/标志/锚后畸形)
    assert pcre_to_ere(r'{2}/x') is None
    assert pcre_to_ere(r'/x/({2}a)') is None
    assert pcre_to_ere(r'/x/(?i)*a') is None
    assert pcre_to_ere(r'/x/\A*a') is None
    assert pcre_to_ere(r'/x/{a}') == '/x/[{]a}'
    assert pcre_to_ere(r'/x/(){2}a') == '/x/(){2}a'
    # phase49: \C 单字节 + \X 图形簇 ASCII/CRLF 面
    assert pcre_to_ere(r'/x/\C') == '/x/[\x01-\xff]'
    assert pcre_to_ere(r'/x/\X') == '/x/(\r\n|[\x01-\x7f])'
    assert pcre_to_ere(r'/x/\C{2}') == '/x/[\x01-\xff]{2}'
    assert pcre_to_ere(r'/x/[\C]') is None
    assert pcre_to_ere(r'/x/[\X]') is None
    # phase50: 反向引用组号映射
    assert pcre_to_ere(r'/x/(a|b)\1') == r'/x/(a|b)\1'
    assert pcre_to_ere(r'/x/(?:y)(a)\1') == r'/x/(y)(a)\2'
    assert pcre_to_ere(r'/x/(?<n>a)\k<n>') == r'/x/(a)\1'
    assert pcre_to_ere(r'/x/(a)(b)\g{-2}') == r'/x/(a)(b)\1'
    assert pcre_to_ere(r'/x/(?<n>a)(?P=n)') == r'/x/(a)\1'
    assert pcre_to_ere(r'/x/(?i)(a)\1') is None
    assert pcre_to_ere(r'/x/(a)\2') is None
    assert pcre_to_ere(r'/x/(?|(a)|(b))\2') is None
    assert pcre_to_ere(r'/x/(?|(a)|(b))\1') == r'/x/((a)|(b))\1'
    # phase51: 八进制字面面
    assert pcre_to_ere(r'/x/[\141]') == '/x/[a]'
    assert pcre_to_ere(r'/x/[\141-\143]') == '/x/[a-c]'
    assert pcre_to_ere(r'/x/[\8]') == '/x/[8]'
    assert pcre_to_ere(r'/x/\141') == '/x/a'
    assert pcre_to_ere(r'/x/(a)\12') == '/x/(a)\n'
    assert pcre_to_ere(r'/x/(a)\19') == '/x/(a)\x019'
    assert pcre_to_ere(r'/x/(?i)\141') == '/x/()[aA]'
    assert pcre_to_ere(r'/x/\400') is None
    assert pcre_to_ere(r'/x/[\200]') is None
    assert pcre_to_ere(r'/x/\8') is None
    for bad_re in ['/vendor/(?=foo).*', '/x\\1', '/x.*+a', r'/x.*\b',
                   r'/x/[\d-z]', r'/x/[\N]', r'/x/\N{foo}', r'/x/a\c@', '/x/(?#open',
                   r'/x/[\p{Lu}-z]', r'/x/[\R]',
                   r'/x/\p{Foo}', r'/x/\p{}',
                   r'/x/[\D-z]', r'/x/[a-\D]', r'/x/[\D\p{Foo}]',
                   r'/x/[\A]', r'/x/[\B]', r'/x/(?m:^a)'  # phase35: (?m) 无锚已降级, bad 面改非冗余行锚,
                   r'/x/(?i)[<-`]', r'/x/(?i)[\x30-z]']:
        assert pcre_to_ere(bad_re) is None, bad_re
    assert path_mode('/vendor/(?:foo|bar)/.*') == \
        (3, '/vendor/(foo|bar)/[^\n]*')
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
