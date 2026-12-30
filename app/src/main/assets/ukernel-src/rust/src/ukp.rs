//! 阶段 1 第一步: UKP v1 二进制格式解析 + 结构/引用完整性校验 (Rust)。
//!
//! 这是把 `src/ukernel.c` 内核层 `uk_policy_load` 的格式知识搬进 Rust 的
//! 第一个真实切片: 同一份 UKP v1 规约 (见 `src/ukernel.c` 头部注释与
//! `tools/ukp_format.py`), 用 `Vec`/`String`/`Result` 重写, 消除 C 侧的
//! 20+ 裸指针数组、goto bad 链与手工 free。
//!
//! 独立裁判: `tools/ukp_dump.py --check` (Python 实现) 与 C 侧
//! `uk_policy_load` 是两份无共享代码的实现, `tools/rust_ukp_diff.py`
//! 用 12 个 .ukp + 篡改样本做三方对拍, 不是自己验证自己。
//!
//! C ABI: `uk_rs_ukp_check(path, out, cap)`, 由 cbindgen 生成头,
//! C 主程序以 `-DUK_WITH_RUST_UKP` 条件编译接入 `--ukp-rs-check`。

use std::ffi::{c_char, c_int, CStr, CString};
use std::fs;
use std::panic::catch_unwind;

pub const UKP_MAGIC: u32 = 0x3150_4B55;
pub const UK_ATTR_BIT: u32 = 0x8000_0000;
pub const UK_NOCOND: u32 = 0xFFFF_FFFF;
pub const FLAG_XPERM: u32 = 0x2;
pub const FLAG_PROPCTX: u32 = 0x4;
pub const FLAG_KS2CTX: u32 = 0x8;
pub const FLAG_NAMETRANS: u32 = 0x10;
pub const FLAG_RBAC: u32 = 0x20;
pub const FLAG_REGISTRY: u32 = 0x40; // 尾段 6 登记表 (phase20)

pub struct Reader<'a> {
    d: &'a [u8],
    o: usize,
}

impl<'a> Reader<'a> {
    pub fn new(d: &'a [u8]) -> Self { Self { d, o: 0 } }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.o.checked_add(n).map_or(true, |e| e > self.d.len()) {
            return Err(format!("truncated at byte {}", self.o));
        }
        let s = &self.d[self.o..self.o + n];
        self.o += n;
        Ok(s)
    }
    pub fn u8(&mut self) -> Result<u8, String> { Ok(self.take(1)?[0]) }
    pub fn u16(&mut self) -> Result<u16, String> {
        let b = self.take(2)?; Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    pub fn u32(&mut self) -> Result<u32, String> {
        let b = self.take(4)?; Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub fn u64(&mut self) -> Result<u64, String> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }
    pub fn s(&mut self) -> Result<String, String> {
        let n = self.u16()? as usize;
        let b = self.take(n)?;
        // 本体 phase36: 内嵌 NUL 正典对账 (三方同口径):
        // C 面截断/Rust 全长分叉, 任一字符串含 NUL 拒绝
        if b.contains(&0) {
            return Err("embedded NUL in string".to_string());
        }
        // 本体 phase38: C0 控制字符/DEL 正典对账 (三方
        // 同口径): 行式文本面注入伪行/拆字段/污染终端
        if b.iter().any(|&c| c < 0x20 || c == 0x7f) {
            return Err("control character in string".to_string());
        }
        // 本体 phase37: 非法 UTF-8 正典对账 (三方同口径):
        // lossy 折叠 U+FFFD 与 C 字节分叉, 严格拒绝
        // (过长/代理半区/>U+10FFFF/截断均 Err)
        // 本体 phase39: Unicode 控制/格式字符正典对账
        // (三方同口径): C1/NEL/行段分隔符伪行注入,
        // 零宽/双向控制/BOM/软连字符视觉同形异名
        match std::str::from_utf8(b) {
            Ok(s) => {
                if s.chars().any(|ch| {
                    let o = ch as u32;
                    (0x80..=0x9f).contains(&o) || o == 0xad ||
                    o == 0x61c ||
                    (0x200b..=0x200f).contains(&o) ||
                    (0x2028..=0x202e).contains(&o) ||
                    (0x2060..=0x2064).contains(&o) ||
                    (0x2066..=0x206f).contains(&o) ||
                    o == 0xfeff ||
                    // 本体 phase40: 不可见/非字符正典对账
                    // (三方同口径): 其余 Cf/变体选择符/
                    // 隐形填充符视觉同形异名, 非字符
                    // 永不作交换字符
                    o == 0x34f ||
                    (0x600..=0x605).contains(&o) || o == 0x6dd ||
                    o == 0x70f ||
                    (0x890..=0x891).contains(&o) || o == 0x8e2 ||
                    matches!(o, 0x115f | 0x1160 | 0x17b4 | 0x17b5) ||
                    (0x180b..=0x180f).contains(&o) ||
                    matches!(o, 0x2800 | 0x3164 | 0xffa0) ||
                    (0xfe00..=0xfe0f).contains(&o) ||
                    (0xfff0..=0xfffb).contains(&o) ||
                    (0xfdd0..=0xfdef).contains(&o) ||
                    (o & 0xfffe) == 0xfffe ||
                    matches!(o, 0x110bd | 0x110cd | 0xe0001) ||
                    (0x13430..=0x1343f).contains(&o) ||
                    (0x1bca0..=0x1bca3).contains(&o) ||
                    (0x1d173..=0x1d182).contains(&o) ||
                    (0xe0020..=0xe007f).contains(&o) ||
                    (0xe0100..=0xe01ef).contains(&o) ||
                    // 本体 phase41: 私用/替换/异形空白
                    // 正典对账 (三方同口径): Co 无交换
                    // 语义, FFFC/FFFD 占位非名, 非
                    // ASCII Zs 与空格同形异名; 未分配
                    // Cn 不拒 (Unicode 版本表分叉登记)
                    (0xe000..=0xf8ff).contains(&o) ||
                    (0xf0000..=0xffffd).contains(&o) ||
                    (0x100000..=0x10fffd).contains(&o) ||
                    matches!(o, 0xfffc | 0xfffd | 0xa0 |
                             0x1680 | 0x202f | 0x205f |
                             0x3000) ||
                    (0x2000..=0x200a).contains(&o) ||
                    // 本体 phase42: 全角/半角兼容形
                    // 正典对账 (三方同口径):
                    // FF01-FF9F/FFE0-FFE6/FFE8-FFEE
                    // 冒充 ASCII 分隔符/下划线同形异名
                    (0xff01..=0xff9f).contains(&o) ||
                    (0xffe0..=0xffe6).contains(&o) ||
                    (0xffe8..=0xffee).contains(&o) ||
                    // 本体 phase43: letterlike/兼容字母
                    // 数字形正典对账 (三方同口径):
                    // 00B5/2070-209F/2100-218F/
                    // 2460-24FF/1F100-1F1FF 冒充普通
                    // 字母数字同形异名; 组合序列 NFC
                    // 因 filecon NFD 合法面登记
                    o == 0xb5 ||
                    (0x2070..=0x209f).contains(&o) ||
                    (0x2100..=0x218f).contains(&o) ||
                    (0x2460..=0x24ff).contains(&o) ||
                    (0x1f100..=0x1f1ff).contains(&o) ||
                    // 本体 phase44: 余兼容分解形正典
                    // 对账 (三方同口径): 序数/上标/
                    // 分数/间距重音/修饰上标/点线/
                    // 圈方框CJK/表现形/CJK兼容表意/
                    // 竖排小形/Kaktovik/数学字母数字
                    // 冒充普通形同形异名; 标点冒充与
                    // 组合 NFC 登记
                    matches!(o, 0xaa | 0xba | 0xb2 |
                             0xb3 | 0xb9 | 0xa8 |
                             0xaf | 0xb4 | 0xb8) ||
                    (0xbc..=0xbe).contains(&o) ||
                    (0x2b0..=0x2b8).contains(&o) ||
                    (0x2e0..=0x2e4).contains(&o) ||
                    (0x1d2c..=0x1d6a).contains(&o) ||
                    (0x1d9b..=0x1dbf).contains(&o) ||
                    (0x2024..=0x2026).contains(&o) ||
                    (0x3200..=0x33ff).contains(&o) ||
                    (0xfb00..=0xfdff).contains(&o) ||
                    (0xf900..=0xfaff).contains(&o) ||
                    (0xfe10..=0xfe19).contains(&o) ||
                    (0xfe30..=0xfe4f).contains(&o) ||
                    (0xfe50..=0xfe6f).contains(&o) ||
                    (0xfe70..=0xfefe).contains(&o) ||
                    (0x1d2c0..=0x1d2ff).contains(&o) ||
                    (0x1d400..=0x1d7ff).contains(&o) ||
                    (0x2f800..=0x2fa1f).contains(&o) ||
                    // 本体 phase45: 标点冒充形正典
                    // 对账 (三方同口径): 通用标点
                    // 余段 2010-2023/2027/2030-
                    // 205E 与数学/修饰冒充符冒充
                    // ASCII 分隔符同形异名; ASCII
                    // 标点照常, 组合 NFC 登记
                    (0x2010..=0x2023).contains(&o) ||
                    o == 0x2027 ||
                    (0x2030..=0x205e).contains(&o) ||
                    matches!(o, 0xa1 | 0xb7 | 0xbf |
                             0xd7 | 0xf7 | 0x2d0 |
                             0x2f8 | 0xa789 |
                             0x2212 | 0x2215 |
                             0x2217 | 0x2223 |
                             0x2225 | 0x2236 |
                             0x22c5 | 0x29f5 |
                             0x29f8) ||
                    // 本体 phase46: CJK标点/同形
                    // 字母正典对账 (三方同口径):
                    // 3001-303F/30FB 与希腊/西里尔
                    // 拉丁同形字母冒充 ASCII;
                    // 非同形希腊/西里尔/汉字照常
                    (0x3001..=0x303f).contains(&o) ||
                    matches!(o, 0x30fb | 0x391 |
                             0x392 | 0x395 | 0x396 |
                             0x397 | 0x399 | 0x39a |
                             0x39c | 0x39d | 0x39f |
                             0x3a1 | 0x3a4 | 0x3a7 |
                             0x3b9 | 0x3ba | 0x3bd |
                             0x3bf | 0x3c1 | 0x3c4 |
                             0x3c5 | 0x3c7 | 0x410 |
                             0x412 | 0x415 | 0x41a |
                             0x41c | 0x41d | 0x41e |
                             0x420 | 0x421 | 0x422 |
                             0x425 | 0x430 | 0x435 |
                             0x43a | 0x43e | 0x440 |
                             0x441 | 0x443 | 0x445 |
                             0x455 | 0x456 | 0x458 |
                             0x4bb) ||
                    // 本体 phase47: 其余脚本同形
                    // 字母正典对账 (三方同口径):
                    // 亚美尼亚拉丁同形子集与
                    // 切罗基/傈僳/奥塞奇拉丁源
                    // 整段、科普特希腊同形子集
                    // 冒充 ASCII; 非同形亚美尼亚/
                    // 科普特/汉字照常
                    (0x13a0..=0x13f4).contains(&o) ||
                    (0xab70..=0xabbf).contains(&o) ||
                    (0xa4d0..=0xa4ff).contains(&o) ||
                    (0x104b0..=0x104d3).contains(&o) ||
                    (0x104d8..=0x104fb).contains(&o) ||
                    matches!(o, 0x555 | 0x561 |
                             0x563 | 0x566 | 0x570 |
                             0x575 | 0x578 | 0x57c |
                             0x57d | 0x581 | 0x584 |
                             0x585 | 0x11fb0 |
                             0x2c80 | 0x2c82 | 0x2c88 |
                             0x2c8c | 0x2c8e | 0x2c92 |
                             0x2c94 | 0x2c98 | 0x2c9a |
                             0x2c9e | 0x2ca2 | 0x2ca6 |
                             0x2caa | 0x2c81 | 0x2c89 |
                             0x2c8d | 0x2c8f | 0x2c93 |
                             0x2c95 | 0x2c99 | 0x2c9b |
                             0x2c9f | 0x2ca3 | 0x2ca7 |
                             0x2cab) ||
                    // 本体 phase48: IPA/小大写/语音
                    // 扩展同形字母正典对账 (三方同
                    // 口径): IPA 0250-02AF 与语音
                    // 扩展余段 1D00-1D2B/1D6B-
                    // 1D7F/1D80-1D9A 冒充 ASCII;
                    // 普通拉丁扩展/非同形希腊照常
                    (0x250..=0x2af).contains(&o) ||
                    (0x1d00..=0x1d2b).contains(&o) ||
                    (0x1d6b..=0x1d7f).contains(&o) ||
                    (0x1d80..=0x1d9a).contains(&o) ||
                    // 本体 phase49: 间距修饰字母
                    // 余段正典对账 (三方同口径):
                    // 02B9-02FF 冒充 ASCII 标点/
                    // 变音符/上标字母; 普通拉丁
                    // 扩展/非同形希腊照常
                    (0x2b9..=0x2ff).contains(&o) ||
                    // 本体 phase50: 补充标点/控制
                    // 图符/修饰音调正典对账 (三方
                    // 同口径): 2E00-2E7F/2400-
                    // 245F/A700-A71F 冒充 ASCII
                    // 标点/控制名/空格; 普通拉丁
                    // 扩展/非同形希腊照常
                    (0x2e00..=0x2e7f).contains(&o) ||
                    (0x2400..=0x245f).contains(&o) ||
                    (0xa700..=0xa71f).contains(&o) ||
                    // 本体 phase51: 拉丁扩展 D/E
                    // 同形字母正典对账 (三方同
                    // 口径): A720-A7FF/AB30-
                    // AB6F 小大写/连字/中世纪/
                    // 岛式/铭文/修饰形冒充
                    // ASCII; 普通拉丁扩展现代
                    // 正字法字母照常
                    (0xa720..=0xa7ff).contains(&o) ||
                    (0xab30..=0xab6f).contains(&o) ||
                    // 本体 phase52: 拉丁扩展 C
                    // 同形字母正典对账 (三方同
                    // 口径): 2C60-2C7F 双横/
                    // 划线/下伸/钩/倒置/半形/
                    // 花尾/修饰形冒充 ASCII;
                    // 普通拉丁扩展现代正字法
                    // 字母/非同形科普特照常
                    (0x2c60..=0x2c7f).contains(&o) ||
                    // 本体 phase53: 拉丁扩展 A/B
                    // 同形子集正典对账 (三方同
                    // 口径): 0100-024F 只拒语音/
                    // 古形/声调字母/咂音/单码点
                    // 双字母/花尾/喉塞子集;
                    // 现代正字法照常
                    (0x184..=0x185).contains(&o) ||
                    (0x19a..=0x19c).contains(&o) ||
                    (0x1a7..=0x1a8).contains(&o) ||
                    (0x1bb..=0x1bd).contains(&o) ||
                    (0x1c0..=0x1cc).contains(&o) ||
                    (0x1f1..=0x1f3).contains(&o) ||
                    (0x21c..=0x21d).contains(&o) ||
                    (0x220..=0x225).contains(&o) ||
                    (0x234..=0x239).contains(&o) ||
                    (0x23f..=0x242).contains(&o) ||
                    matches!(o, 0x138 | 0x17f |
                             0x18d | 0x18e |
                             0x195 | 0x1a6 |
                             0x1aa | 0x1ab |
                             0x1ae | 0x1ba |
                             0x1be | 0x1bf |
                             0x1dd | 0x1f6 |
                             0x1f7 | 0x245) ||
                    // 本体 phase54: 拉丁扩展补充
                    // 同形子集正典对账 (三方同
                    // 口径): 1E00-1EFF 只拒 a 半
                    // 环/长 s 形/大写 ß/小 delta/
                    // 中古威尔士 LL-V/Y 环古形;
                    // 现代正字法照常
                    (0x1e9a..=0x1e9f).contains(&o) ||
                    (0x1efa..=0x1eff).contains(&o) ||
                    // 本体 phase55: 拉丁扩展 A/B
                    // 余形逐形正典对账 (三方同
                    // 口径): 钩/划线非洲正字法
                    // 现代形保留, 只拒 IJ/OE/OI
                    // 连字/撇n/顶横 B-D/旧语音/
                    // 反转 ezh; 现代正字法照常
                    (0x132..=0x133).contains(&o) ||
                    (0x152..=0x153).contains(&o) ||
                    (0x182..=0x183).contains(&o) ||
                    (0x18b..=0x18c).contains(&o) ||
                    (0x19e..=0x19f).contains(&o) ||
                    (0x1a2..=0x1a3).contains(&o) ||
                    (0x1b8..=0x1b9).contains(&o) ||
                    o == 0x149 ||
                    // 本体 phase56: 拉丁-1 非字母
                    // 符号余形 + 划线语音余形逐形
                    // 正典对账 (三方同口径): 现代
                    // 字母/划线正字法保留, 只拒
                    // 货币/断竖线/节号/版权/引号/
                    // 非号/注册/度/正负/微号/段落
                    // 与 Z 划线; 现代正字法照常
                    (0xa2..=0xa7).contains(&o) ||
                    (0x1b5..=0x1b6).contains(&o) ||
                    matches!(o, 0xa9 | 0xab | 0xac |
                             0xae | 0xb0 | 0xb1 |
                             0xb5 | 0xb6 | 0xbb) ||
                    // 本体 phase57: 符号块正典
                    // 对账 (三方同口径):
                    // 20A0-2BFF 整段货币/符号
                    // 组合/箭头/数学算符/杂项
                    // 技术/制表几何/杂项符号/
                    // 装饰/盲文/补充数学箭头
                    // 异名; 现代正字法照常
                    (0x20a0..=0x2bff).contains(&o) ||
                    // 本体 phase58: 余符号段正典
                    // 对账 (三方同口径): CJK
                    // 部首/康熙/表意描述
                    // 2E80-2FFF、音乐/太玄/算筹
                    // 1D000-1D3FF、象形/表情/
                    // 补充符号 1F000-1FBFF 异名;
                    // 现代正字法照常
                    (0x2e80..=0x2fff).contains(&o) ||
                    (0x1d000..=0x1d3ff).contains(&o) ||
                    (0x1f000..=0x1fbff).contains(&o) ||
                    // 本体 phase59: 脚本段非字母
                    // 子集正典对账 (三方同口径):
                    // 科普特符号/标点/分数
                    // 2CE4-2CEA/2CF9-2CFF、手语
                    // 书写 1D800-1DAAF 整段、
                    // 阿拉伯数学字母
                    // 1EE00-1EEFF、Siyaq 数字形
                    // 1EC70-1ECBF/1ED00-1ED4F
                    // 异名; 脚本字母/现代正字法
                    // 照常
                    (0x2ce4..=0x2cea).contains(&o) ||
                    (0x2cf9..=0x2cff).contains(&o) ||
                    (0x1d800..=0x1daaf).contains(&o) ||
                    (0x1ec70..=0x1ecbf).contains(&o) ||
                    (0x1ed00..=0x1ed4f).contains(&o) ||
                    (0x1ee00..=0x1eeff).contains(&o) ||
                    // 本体 phase60: 符号性脚本余段
                    // 正典对账 (三方同口径):
                    // 彝文部首 A490-A4CF、唐古特
                    // 部件 18800-18AFF、旧计算
                    // 补充 1CC00-1CEBF 异名;
                    // 埃及象形/唐古特表意字/
                    // 彝音节/假名补充小形脚本
                    // 字母与现代正字法照常
                    (0xa490..=0xa4cf).contains(&o) ||
                    (0x18800..=0x18aff).contains(&o) ||
                    (0x1cc00..=0x1cebf).contains(&o) ||
                    // 本体 phase61: 楔形数字标点/
                    // 埃及格式余段/杂项符号补充
                    // 正典对账 (三方同口径):
                    // 12400-1247F、13440-13455、
                    // 1CEC0-1CEFF 异名; 楔形/
                    // 契丹小字/唐古特补充/埃及
                    // 象形脚本字母与现代正字法
                    // 照常
                    (0x12400..=0x1247f).contains(&o) ||
                    (0x13440..=0x13455).contains(&o) ||
                    (0x1cec0..=0x1ceff).contains(&o) ||
                    // 本体 phase62: 古代数字符号/
                    // 兹纳缅尼记谱正典对账 (三方
                    // 同口径): 10100-101FF、
                    // 102E0-102FF、1CF00-1CFCF
                    // 异名; 玛雅/计数棒已在
                    // 1D000-1D3FF 内, 吕基亚/
                    // 卡里亚/古意大利/女书/苗文/
                    // 唐古特脚本字母与现代正字法
                    // 照常
                    (0x10100..=0x101ff).contains(&o) ||
                    (0x102e0..=0x102ff).contains(&o) ||
                    (0x1cf00..=0x1cfcf).contains(&o) ||
                    // 本体 phase63: 表意注释/笔画/
                    // 易经卦象/古代脚本数字标点
                    // 正典对账 (三方同口径):
                    // 3190-319F、31C0-31E3、
                    // 4DC0-4DFF、10857-1085F、
                    // 10916-1091B/1091F、
                    // 10A40-10A48/10A50-10A58、
                    // 11047-1104D/11052-11065/
                    // 1107F、111E1-111F4 异名;
                    // 注音扩展/古代脚本字母/婆罗
                    // 米 Nd 数字/汉字与现代正字
                    // 法照常
                    (0x3190..=0x319f).contains(&o) ||
                    (0x31c0..=0x31e3).contains(&o) ||
                    (0x4dc0..=0x4dff).contains(&o) ||
                    (0x10857..=0x1085f).contains(&o) ||
                    (0x10916..=0x1091b).contains(&o) ||
                    o == 0x1091f ||
                    (0x10a40..=0x10a48).contains(&o) ||
                    (0x10a50..=0x10a58).contains(&o) ||
                    (0x11047..=0x1104d).contains(&o) ||
                    (0x11052..=0x11065).contains(&o) ||
                    o == 0x1107f ||
                    (0x111e1..=0x111f4).contains(&o) ||
                    // 本体 phase64: 其余古代脚本
                    // 数字标点符号正典对账 (三方
                    // 同口径): 10877-1087F、
                    // 108FB-108FF、10A7D-10A7F、
                    // 10A9D-10A9F、10AC8、
                    // 10AEB-10AF6、10F1D-10F26、
                    // 10F51-10F59、10FC5-10FCB
                    // 异名; 纳巴泰/埃利迈斯全
                    // 字母、僧伽罗余段现代面与
                    // 各脚本字母/组合记号照常
                    (0x10877..=0x1087f).contains(&o) ||
                    (0x108fb..=0x108ff).contains(&o) ||
                    (0x10a7d..=0x10a7f).contains(&o) ||
                    (0x10a9d..=0x10a9f).contains(&o) ||
                    o == 0x10ac8 ||
                    (0x10aeb..=0x10af6).contains(&o) ||
                    (0x10f1d..=0x10f26).contains(&o) ||
                    (0x10f51..=0x10f59).contains(&o) ||
                    (0x10fc5..=0x10fcb).contains(&o) ||
                    // 本体 phase65: 中古脚本数字
                    // 标点正典对账 (三方同口径):
                    // 10B58-10B5F、10B78-10B7F、
                    // 10B99-10B9C、10BA9-10BAF、
                    // 10CFA-10CFF 异名; 古突厥
                    // 全字母与各脚本字母照常
                    (0x10b58..=0x10b5f).contains(&o) ||
                    (0x10b78..=0x10b7f).contains(&o) ||
                    (0x10b99..=0x10b9c).contains(&o) ||
                    (0x10ba9..=0x10baf).contains(&o) ||
                    (0x10cfa..=0x10cff).contains(&o) ||
                    // 本体 phase66: 近古阿拉伯符号
                    // 数字标点正典对账 (三方同
                    // 口径): 0606-060B、
                    // 060E-060F、06DE、06E9、
                    // 06FD-06FE、10E60-10E7E、
                    // 10EAD、10F86-10F89 异名;
                    // 哈尼菲字母/Nd 数字/组合
                    // 记号、耶齐迪/古回鹘字母、
                    // 阿拉伯/希伯来字母与现代
                    // 标点照常
                    (0x606..=0x60b).contains(&o) ||
                    (0x60e..=0x60f).contains(&o) ||
                    o == 0x6de || o == 0x6e9 ||
                    (0x6fd..=0x6fe).contains(&o) ||
                    (0x10e60..=0x10e7e).contains(&o) ||
                    o == 0x10ead ||
                    (0x10f86..=0x10f89).contains(&o) ||
                    // 本体 phase67: 叙利亚/蒙古/藏文
                    // 余段与阿拉伯余符号正典对账
                    // (三方同口径): 061D-061E/066D、
                    // 070B-070D、0830-083E/085E、
                    // 藏文 So/No 面、1800/1806/
                    // 11660-1166C 异名; 各脚本字母/
                    // 组合记号/现代标点/Nd 照常
                    (0x61d..=0x61e).contains(&o) ||
                    o == 0x66d ||
                    (0x70b..=0x70d).contains(&o) ||
                    (0x830..=0x83e).contains(&o) ||
                    o == 0x85e ||
                    (0xf01..=0xf03).contains(&o) ||
                    o == 0xf13 ||
                    (0xf15..=0xf17).contains(&o) ||
                    (0xf1a..=0xf1f).contains(&o) ||
                    (0xf2a..=0xf33).contains(&o) ||
                    o == 0xf34 || o == 0xf36 ||
                    o == 0xf38 ||
                    (0xfbe..=0xfc5).contains(&o) ||
                    (0xfc7..=0xfcc).contains(&o) ||
                    (0xfce..=0xfcf).contains(&o) ||
                    (0xfd5..=0xfd8).contains(&o) ||
                    o == 0x1800 || o == 0x1806 ||
                    (0x11660..=0x1166c).contains(&o) ||
                    // 本体 phase68: 泰/老挝/缅甸/
                    // 高棉余段与希伯来余标点正典
                    // 对账 (三方同口径):
                    // 05C0/05C6/05F4、0E3F/0E4F/
                    // 0E5A-0E5B、104C-104F/
                    // 109E-109F、17D8-17DB/
                    // 17F0-17F9 异名; 老挝段无
                    // 符号标点 No 面, 各脚本字母/
                    // 组合记号/现代标点/Nd 照常
                    o == 0x5c0 || o == 0x5c6 ||
                    o == 0x5f4 || o == 0xe3f ||
                    o == 0xe4f ||
                    (0xe5a..=0xe5b).contains(&o) ||
                    (0x104c..=0x104f).contains(&o) ||
                    (0x109e..=0x109f).contains(&o) ||
                    (0x17d8..=0x17db).contains(&o) ||
                    (0x17f0..=0x17f9).contains(&o) ||
                    // 本体 phase69: 南亚诸脚本余段
                    // 与希腊/西里尔符号面正典
                    // 对账 (三方同口径):
                    // 0375/0384-0385/03F6/0482/
                    // 0970、09F2-09FB/09FD/
                    // 0A76/0AF0-0AF1、0B70/
                    // 0B72-0B77/0BF0-0BFA、
                    // 0C77-0C7F/0C84/0D4F/
                    // 0D58-0D5E/0D70-0D79、
                    // 希腊扩展 Sk 面、A673/A67E
                    // 异名; 现代标点/字母/Nd 照常
                    o == 0x375 ||
                    (0x384..=0x385).contains(&o) ||
                    o == 0x3f6 || o == 0x482 ||
                    o == 0x970 ||
                    (0x9f2..=0x9fb).contains(&o) ||
                    o == 0x9fd || o == 0xa76 ||
                    (0xaf0..=0xaf1).contains(&o) ||
                    o == 0xb70 ||
                    (0xb72..=0xb77).contains(&o) ||
                    (0xbf0..=0xbfa).contains(&o) ||
                    (0xc77..=0xc7f).contains(&o) ||
                    o == 0xc84 || o == 0xd4f ||
                    (0xd58..=0xd5e).contains(&o) ||
                    (0xd70..=0xd79).contains(&o) ||
                    o == 0x1fbd ||
                    (0x1fbf..=0x1fc1).contains(&o) ||
                    (0x1fcd..=0x1fcf).contains(&o) ||
                    (0x1fdd..=0x1fdf).contains(&o) ||
                    (0x1fed..=0x1fef).contains(&o) ||
                    (0x1ffd..=0x1ffe).contains(&o) ||
                    o == 0xa673 || o == 0xa67e ||
                    // 本体 phase70: 东南亚/南亚
                    // 补充段与亚美尼亚/格鲁吉亚
                    // 符号面正典对账 (三方同
                    // 口径): 058D-058F/10FB、
                    // A828-A82B/A8F8-A8FA/A8FC/
                    // 1CD3/11B00-11B09、
                    // 19E0-19FF/1940/19DA/
                    // 19DE-19DF/1A1E-1A1F、
                    // 1AA0-1AA6/1AA8-1AAD、
                    // 1B5A-1B6A/1B74-1B7E/
                    // 1C3B-1C3F/A92E-A92F/A95F/
                    // A9C1-A9CD/A9DE-A9DF/AA5C/
                    // AADE-AADF/1CC0-1CC7 异名;
                    // 现代标点/danda/字母/Nd 照常
                    (0x58d..=0x58f).contains(&o) ||
                    o == 0x10fb ||
                    (0xa828..=0xa82b).contains(&o) ||
                    (0xa8f8..=0xa8fa).contains(&o) ||
                    o == 0xa8fc || o == 0x1cd3 ||
                    (0x11b00..=0x11b09).contains(&o) ||
                    (0x19e0..=0x19ff).contains(&o) ||
                    o == 0x1940 || o == 0x19da ||
                    (0x19de..=0x19df).contains(&o) ||
                    (0x1a1e..=0x1a1f).contains(&o) ||
                    (0x1aa0..=0x1aa6).contains(&o) ||
                    (0x1aa8..=0x1aad).contains(&o) ||
                    (0x1b5a..=0x1b6a).contains(&o) ||
                    (0x1b74..=0x1b7e).contains(&o) ||
                    (0x1c3b..=0x1c3f).contains(&o) ||
                    (0xa92e..=0xa92f).contains(&o) ||
                    o == 0xa95f ||
                    (0xa9c1..=0xa9cd).contains(&o) ||
                    (0xa9de..=0xa9df).contains(&o) ||
                    o == 0xaa5c ||
                    (0xaade..=0xaadf).contains(&o) ||
                    (0x1cc0..=0x1cc7).contains(&o) ||
                    // 本体 phase71: 非洲/美洲
                    // 原住民脚本符号面正典
                    // 对账 (三方同口径):
                    // 07F6-07F7/07FE-07FF、
                    // 1360-1361/1366/1368/
                    // 1369-137C/1390-1399、
                    // 2D70/A6F2/166D/
                    // 169B-169C/16EB-16F0、
                    // 16B37-16B3F/16B44-16B45/
                    // 16B5B-16B61/16E80-16E96/
                    // 16E99-16E9A/118EA-118F2/
                    // 1E8C7-1E8CF 异名; 现代
                    // 标点/字母/Nd 照常
                    (0x7f6..=0x7f7).contains(&o) ||
                    (0x7fe..=0x7ff).contains(&o) ||
                    (0x1360..=0x1361).contains(&o) ||
                    o == 0x1366 || o == 0x1368 ||
                    (0x1369..=0x137c).contains(&o) ||
                    (0x1390..=0x1399).contains(&o) ||
                    o == 0x2d70 || o == 0xa6f2 ||
                    o == 0x166d ||
                    (0x169b..=0x169c).contains(&o) ||
                    (0x16eb..=0x16f0).contains(&o) ||
                    (0x16b37..=0x16b3f).contains(&o) ||
                    (0x16b44..=0x16b45).contains(&o) ||
                    (0x16b5b..=0x16b61).contains(&o) ||
                    (0x16e80..=0x16e96).contains(&o) ||
                    (0x16e99..=0x16e9a).contains(&o) ||
                    (0x118ea..=0x118f2).contains(&o) ||
                    (0x1e8c7..=0x1e8cf).contains(&o) ||
                    // 本体 phase72: 东亚脚本
                    // 符号面正典对账 (三方同
                    // 口径): 1801/1805/
                    // 1807-1809、0F04-0F0A/
                    // 0F0C/0F0E-0F12/0F14/
                    // 0F3B-0F3D/0F85/
                    // 0FD0-0FD4/0FD9-0FDA、
                    // 1BFC-1BFF、16FE2 异名;
                    // 现代标点/字母照常
                    o == 0x1801 || o == 0x1805 ||
                    (0x1807..=0x1809).contains(&o) ||
                    (0xf04..=0xf0a).contains(&o) ||
                    o == 0xf0c ||
                    (0xf0e..=0xf12).contains(&o) ||
                    o == 0xf14 ||
                    (0xf3b..=0xf3d).contains(&o) ||
                    o == 0xf85 ||
                    (0xfd0..=0xfd4).contains(&o) ||
                    (0xfd9..=0xfda).contains(&o) ||
                    (0x1bfc..=0x1bff).contains(&o) ||
                    o == 0x16fe2
                }) {
                    Err("unicode control/format character in string".to_string())
                } else {
                    Ok(s.to_string())
                }
            }
            Err(_) => Err("invalid UTF-8 in string".to_string()),
        }
    }
}

#[derive(Default)]
pub struct Policy {
    pub policyvers: u32,
    pub flags: u32,
    pub ntype: u32, pub nattr: u32, pub nclass: u32, pub nperm: u32,
    pub nbool: u32, pub nrule: u32, pub ncond: u32, pub nctx: u32,
    pub npath: u32, pub npool: u32, pub nterm: u32,
    pub pool: Vec<String>,
    pub attrmap: Vec<Vec<u32>>,
    pub attrbits: Vec<u64>,                     // attrmap 的位图形式, 供 AVC 热路径
    pub c_pool: Vec<CString>,                   // pool 的 NUL 结尾副本, 供返回 const char* 的 FFI
    pub c_ctxs: Vec<CString>,                   // ctxs 名字同上
    pub classes: Vec<(u32, Vec<u32>)>,          // (name_pool_id, permids)
    pub bools: Vec<(u32, u8)>,                  // (name_pool_id, default)
    pub conds: Vec<Vec<(u32, u8, u8)>>,         // (boolid, expect, negate)
    pub rules: Vec<Rule>,
    pub ctxs: Vec<(String, u32)>,
    pub paths: Vec<(String, u32, u8)>,
    pub xperms: Vec<Xperm>,
    pub propcons: Vec<Propcon>,
    pub ks2cons: Vec<(u32, u32)>,
    pub nametrans: Vec<Nametrans>,
    pub roles: Vec<String>, pub users: Vec<String>,
    pub roletype: Vec<(u32, u32)>, pub userrole: Vec<(u32, u32)>,
    pub typebounds: Vec<(u32, u32)>,
    pub registry: Vec<(u8, String, String, String, String)>,
    pub pad_errors: Vec<String>, // 本体 phase31: pad/保留字节非零登记
    pub end: usize,
}

#[derive(Clone, Copy)]
pub struct Rule { pub src: u32, pub tgt: u32, pub cls: u32, pub mask: u64, pub cond: u32, pub kind: u8 }
#[derive(Clone, Copy)]
pub struct Xperm { pub src: u32, pub tgt: u32, pub cls: u32, pub specified: u8,
                   pub driver: u8, pub kind: u8, pub cond: u32, pub bits: [u8; 32] }
pub struct Propcon { pub key: String, pub ctx: u32, pub kind: u8,
                     pub ptype: u8, pub nvals: u8, pub vals: Vec<String> }
pub struct Nametrans { pub src: u32, pub tgt: u32, pub cls: u32, pub name: String,
                       pub otype: u32, pub m: u8 }

fn read_conds(r: &mut Reader, p: &mut Policy) -> Result<(), String> {
    for _ in 0..p.ncond {
        let n = r.u16()?; let _pad = r.u16()?;
        if _pad != 0 { p.pad_errors.push("cond pad 非零".into()); }
        let mut ts = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let (bid, ex, ng) = (r.u32()?, r.u8()?, r.u8()?);
            let _p2 = r.u16()?;
            if _p2 != 0 { p.pad_errors.push("term pad 非零".into()); }
            ts.push((bid, ex, ng));
        }
        p.conds.push(ts);
    }
    Ok(())
}

pub fn parse(d: &[u8]) -> Result<Policy, String> {
    let mut r = Reader::new(d);
    if r.u32()? != UKP_MAGIC { return Err("not a UKP v1 file (magic)".into()); }
    if r.u32()? != 1 { return Err("not a UKP v1 file (fmt)".into()); }
    let mut p = Policy { policyvers: r.u32()?, flags: r.u32()?, ..Default::default() };
    if p.flags & !0x7f != 0 { return Err(format!("unknown UKP flags {:#x}", p.flags)); } // phase21 三方篡改同口径
    p.ntype=r.u32()?; p.nattr=r.u32()?; p.nclass=r.u32()?; p.nperm=r.u32()?;
    p.nbool=r.u32()?; p.nrule=r.u32()?; p.ncond=r.u32()?; p.nctx=r.u32()?;
    p.npath=r.u32()?; p.npool=r.u32()?; p.nterm=r.u32()?;
    if p.nattr > 64 || p.nperm > 64 { return Err("nattr/nperm > 64 (uint64 位图上限)".into()); }
    for _ in 0..p.npool { p.pool.push(r.s()?); }
    // 字符串池布局: [0,ntype) 类型 | [..+nattr) 属性 | [..+nclass) 类 | [..+nperm) 权限 | [..+nbool) 布尔
    let base_bool = (p.ntype as usize)
        .checked_add(p.nattr as usize).and_then(|x| x.checked_add(p.nclass as usize))
        .and_then(|x| x.checked_add(p.nperm as usize)).ok_or("count overflow")?;
    if base_bool + p.nbool as usize > p.npool as usize {
        return Err("string pool too small".into());
    }
    for _ in 0..p.ntype {
        let n = r.u16()?; let mut v = Vec::with_capacity(n as usize); let mut bits = 0u64;
        for _ in 0..n { let a = r.u32()?; if a < 64 { bits |= 1u64 << a; } v.push(a); }
        p.attrmap.push(v); p.attrbits.push(bits);
    }
    for _ in 0..p.nclass {
        let nid = r.u32()?; let n = r.u16()?;
        let mut ps = Vec::with_capacity(n as usize);
        for _ in 0..n { ps.push(r.u32()?); }
        p.classes.push((nid, ps));
    }
    for _ in 0..p.nbool {
        let nid = r.u32()?; let v = r.u8()?;
        p.bools.push((nid, v));
    }
    read_conds(&mut r, &mut p)?;
    for _ in 0..p.nrule {
        let src=r.u32()?; let tgt=r.u32()?; let cls=r.u32()?;
        let mask=r.u64()?; let cond=r.u32()?; let kind=r.u8()?;
        if r.take(3)?.iter().any(|&b| b != 0) { p.pad_errors.push("rule pad 非零".into()); }
        p.rules.push(Rule { src, tgt, cls, mask, cond, kind });
    }
    for _ in 0..p.nctx {
        let name = r.s()?; let ty = r.u32()?;
        p.ctxs.push((name, ty));
    }
    for _ in 0..p.npath {
        let pat = r.s()?; let cx = r.u32()?; let mode = r.u8()?;
        if r.take(3)?.iter().any(|&b| b != 0) { p.pad_errors.push("path pad 非零".into()); }
        p.paths.push((pat, cx, mode));
    }
    // 尾段 1: 扩展权限
    if p.flags & FLAG_XPERM != 0 {
        let nx = r.u32()?;
        for _ in 0..nx {
            let src=r.u32()?; let tgt=r.u32()?; let cls=r.u32()?;
            let specified=r.u8()?; let driver=r.u8()?; let kind=r.u8()?;
            let _pad=r.u8()?; let cond=r.u32()?;
            if _pad != 0 { p.pad_errors.push("xperm pad 非零".into()); }
            let mut bits=[0u8;32]; bits.copy_from_slice(r.take(32)?);
            p.xperms.push(Xperm { src, tgt, cls, specified, driver, kind, cond, bits });
        }
    }
    // 尾段 2: property_contexts (含可选 enum 取值表)
    if p.flags & FLAG_PROPCTX != 0 {
        let n = r.u32()?;
        for _ in 0..n {
            let key=r.s()?; let ctx=r.u32()?; let kind=r.u8()?;
            let ptype=r.u8()?; let nvals=r.u8()?;
            if r.take(1)?.iter().any(|&b| b != 0) { p.pad_errors.push("propcon 保留字节非零".into()); }
            p.propcons.push(Propcon { key, ctx, kind, ptype, nvals, vals: Vec::new() });
        }
        let ntot: u32 = p.propcons.iter().map(|c| c.nvals as u32).sum();
        if ntot != 0 {
            let declared = r.u32()?;
            if declared != ntot { return Err("property_contexts enum 取值表数量不符".into()); }
            let mut o = 0usize;
            let flat: Vec<String> = (0..ntot).map(|_| r.s()).collect::<Result<Vec<_>,_>>()?;
            for c in p.propcons.iter_mut() {
                let k = c.nvals as usize;
                c.vals = flat[o..o + k].to_vec(); o += k;
            }
        }
    }
    // 尾段 3: keystore2_key_contexts
    if p.flags & FLAG_KS2CTX != 0 {
        let n = r.u32()?;
        for _ in 0..n { let ns = r.u32()?; let cx = r.u32()?; p.ks2cons.push((ns, cx)); }
    }
    // 尾段 4: filename_trans
    if p.flags & FLAG_NAMETRANS != 0 {
        let n = r.u32()?;
        for _ in 0..n {
            let src=r.u32()?; let tgt=r.u32()?; let cls=r.u32()?;
            let name=r.s()?; let otype=r.u32()?; let m=r.u8()?;
            if r.take(3)?.iter().any(|&b| b != 0) { p.pad_errors.push("nametrans pad 非零".into()); }
            p.nametrans.push(Nametrans { src, tgt, cls, name, otype, m });
        }
    }
    // 尾段 5: RBAC (只登记校验, 不产生拒绝)
    if p.flags & FLAG_RBAC != 0 {
        for _ in 0..r.u32()? { p.roles.push(r.s()?); }
        for _ in 0..r.u32()? { p.users.push(r.s()?); }
        for _ in 0..r.u32()? { p.roletype.push((r.u32()?, r.u32()?)); }
        for _ in 0..r.u32()? { p.userrole.push((r.u32()?, r.u32()?)); }
        for _ in 0..r.u32()? { p.typebounds.push((r.u32()?, r.u32()?)); }
    }
    // 尾段 6: 登记表 (只登记校验, 不产生拒绝)
    if p.flags & FLAG_REGISTRY != 0 {
        for _ in 0..r.u32()? {
            let kind = r.u8()?;
            p.registry.push((kind, r.s()?, r.s()?, r.s()?, r.s()?));
        }
    }
    p.end = r.o;
    if p.end != d.len() { return Err(format!("trailing bytes: {} of {} consumed", p.end, d.len())); }
    // 与 C 侧 strcmp 语义对齐: 名字在首个内嵌 NUL 处截断
    let cstr = |s: &str| -> CString {
        let t = s.split('\0').next().unwrap_or("");
        CString::new(t).unwrap_or_default()
    };
    p.c_pool = p.pool.iter().map(|x| cstr(x)).collect();
    p.c_ctxs = p.ctxs.iter().map(|x| cstr(&x.0)).collect();
    Ok(p)
}

fn spec_err(i: usize, what: &str, v: u32, e: &mut Vec<String>) {
    e.push(format!("{} {} 越界{}", what, i, v));
}

/// 与 tools/ukp_format.py 的 Policy.check() 逐条对齐的引用完整性校验。
pub fn check(p: &Policy) -> Vec<String> {
    let mut e = Vec::new();
    if p.nattr > 64 { e.push("nattr > 64".into()); }
    if p.nperm > 64 { e.push("nperm > 64 (uint64 位图上限)".into()); }
    // 本体 phase29: 池五段段内重名/空名 + class/bool
    // nameid 正典位对账 (三方同口径; 跨段同名合法)
    {
        let b = [0usize, p.ntype as usize,
                 (p.ntype + p.nattr) as usize,
                 (p.ntype + p.nattr + p.nclass) as usize,
                 (p.ntype + p.nattr + p.nclass + p.nperm) as usize,
                 (p.ntype + p.nattr + p.nclass + p.nperm + p.nbool) as usize];
        for s in 0..5 {
            let seg = &p.pool[b[s]..b[s + 1].min(p.pool.len())];
            if seg.iter().any(|x| x.is_empty()) {
                e.push(format!("pool segment {} empty name", s));
            }
            let mut seen = std::collections::HashSet::new();
            if seg.iter().any(|x| !seen.insert(x)) {
                e.push(format!("pool segment {} duplicate name", s));
            }
        }
        for (i, (nid, _)) in p.classes.iter().enumerate() {
            if *nid as usize != b[2] + i {
                e.push(format!("class {} nameid non-canonical {}", i, nid));
            }
        }
        for (i, (nid, _)) in p.bools.iter().enumerate() {
            if *nid as usize != b[4] + i {
                e.push(format!("bool {} nameid non-canonical {}", i, nid));
            }
        }
        // 本体 phase30: 五段恰好填满 npool (池尾孤儿串拒绝)
        // + boolean 默认值须 0/1 正典 (三方同口径)
        if b[5] != p.npool as usize {
            e.push("npool 与五段和不一致 (池尾孤儿串)".into());
        }
        for (i, (_nid, val)) in p.bools.iter().enumerate() {
            if *val > 1 {
                e.push(format!("bool {} 默认值非 0/1 {}", i, val));
            }
        }
        // 本体 phase31: 记录 pad/保留字节须全零正典 (三方同口径;
        // Rust 无 netcon 尾段, portcon/nodecon pad 仅 C/Python)
        e.extend(p.pad_errors.iter().cloned());
        // 本体 phase32: 标签/尾段表单值键重复 + xperm 精确
        // 重复双份登记拒绝 (三方同口径; Rust 无 netcon
        // 尾段, portcon/nodecon 面仅 C/Python 既有登记)
        {
            let mut seen = std::collections::HashSet::new();
            if p.ctxs.iter().any(|c| !seen.insert(&c.0)) {
                e.push("context 名重复定义".into());
            }
            let mut seen = std::collections::HashSet::new();
            if p.paths.iter().any(|x| !seen.insert((&x.0, x.2))) {
                e.push("filecon (pat,mode) 重复定义".into());
            }
            let mut seen = std::collections::HashSet::new();
            if p.propcons.iter().any(|c| !seen.insert((c.kind, &c.key))) {
                e.push("propertycon (kind,key) 重复定义".into());
            }
            let mut seen = std::collections::HashSet::new();
            if p.nametrans.iter().any(|t| !seen.insert(
                    (t.src, t.tgt, t.cls, &t.name))) {
                e.push("typetransition 同键重复定义".into());
            }
            // 本体 phase33: nametrans attr 展开同键冲突
            // (三方同口径): 同 (cls,name) 且 src/tgt 展开
            // 均相交、otype 相异拒绝; 同 otype 不拒
            {
                let expand = |spec: u32| -> std::collections::HashSet<u32> {
                    if spec & UK_ATTR_BIT != 0 {
                        let a = spec & !UK_ATTR_BIT;
                        p.attrmap.iter().enumerate()
                            .filter(|(_, al)| al.contains(&a))
                            .map(|(t, _)| t as u32).collect()
                    } else {
                        [spec].into_iter().collect()
                    }
                };
                for (i, a) in p.nametrans.iter().enumerate() {
                    for b in &p.nametrans[..i] {
                        if a.cls == b.cls && a.name == b.name
                            && a.otype != b.otype
                            && !expand(a.src).is_disjoint(&expand(b.src))
                            && !expand(a.tgt).is_disjoint(&expand(b.tgt)) {
                            e.push("typetransition attr 展开同键冲突".into());
                        }
                    }
                }
            }
            let mut seen = std::collections::HashSet::new();
            if p.xperms.iter().any(|x| !seen.insert(
                    (x.src, x.tgt, x.cls, x.specified, x.driver,
                     x.kind, x.cond, x.bits))) {
                e.push("xperm 精确重复登记".into());
            }
        }
    }
    for (ti, al) in p.attrmap.iter().enumerate() {
        // 本体 phase28: 条数超全集/重复 id 拒绝 (三方同口径)
        if al.len() > p.nattr as usize { e.push(format!("type {} attrmap 条数超 nattr", ti)); }
        let mut seen = std::collections::HashSet::new();
        if al.iter().any(|a| !seen.insert(a)) { e.push(format!("type {} attrmap 重复属性", ti)); }
        for &a in al { if a >= p.nattr { spec_err(ti, "type", a, &mut e); } }
    }
    for (i, (_nid, ps)) in p.classes.iter().enumerate() {
        if ps.len() > p.nperm as usize { e.push(format!("class {} perm 条数超 nperm", i)); }
        let mut seen = std::collections::HashSet::new();
        if ps.iter().any(|x| !seen.insert(x)) { e.push(format!("class {} 重复 perm", i)); }
        for &x in ps { if x >= p.nperm { spec_err(i, "class", x, &mut e); } }
    }
    for (bid, ex, ng) in p.conds.iter().flatten() {
        if *bid >= p.nbool { e.push(format!("cond 引用越界布尔 {}", bid)); }
        // 本体 phase30: term expect/negate 须 0/1 正典
        if *ex > 1 || *ng > 1 {
            e.push(format!("cond term expect/negate 非 0/1 {}/{}", ex, ng));
        }
    }
    // 本体 phase27: nterm 须等 cond 实际 term 总数 (孤儿/超声明拒绝, 三方同口径)
    if p.conds.iter().map(|c| c.len()).sum::<usize>() != p.nterm as usize {
        e.push("nterm 与 cond term 总数不一致".into());
    }
    for (i, q) in p.rules.iter().enumerate() {
        if q.cls >= p.nclass { e.push(format!("rule {} 越界 class", i)); }
        if q.cond != UK_NOCOND && q.cond >= p.ncond { e.push(format!("rule {} 越界 cond", i)); }
        for &v in &[q.src, q.tgt] {
            if v & UK_ATTR_BIT != 0 && (v & !UK_ATTR_BIT) >= p.nattr { e.push(format!("rule {} 越界属性", i)); }
            if v & UK_ATTR_BIT == 0 && v >= p.ntype { e.push(format!("rule {} 越界类型", i)); }
        }
        if !(1..=5).contains(&q.kind) { e.push(format!("rule {} 未知 kind={}", i, q.kind)); }
        // phase48 (清单 6): kind5 type_transition mask
        // 低 32 位为新类型 id (须具体类型), 高 32 位
        // 须零; 畸形登记拒绝 (三方同口径)
        if q.kind == 5 && (q.mask >> 32 != 0
                || (q.mask as u32) >= p.ntype) {
            e.push(format!("rule {} transition 新类型非法", i));
        }
    }
    // phase48: kind5 同键单值对账: 展开
    // (src,tgt,class,cond) -> 新类型单值, 同键异
    // 新类型冲突登记拒绝 (三方同口径, 只拒绝冲突
    // 登记不参与放行决策)
    {
        let expand = |spec: u32| -> Vec<u32> {
            if spec & UK_ATTR_BIT != 0 {
                let a = spec & !UK_ATTR_BIT;
                (0..p.ntype).filter(|&t| {
                    p.attrbits.get(t as usize)
                        .map_or(false, |b| a < 64
                            && b & (1u64 << a) != 0)
                }).collect()
            } else if spec < p.ntype {
                vec![spec]
            } else {
                Vec::new()
            }
        };
        let mut trans: std::collections::HashMap<
            (u32, u32, u32, u32), u32> =
            std::collections::HashMap::new();
        for q in &p.rules {
            if q.kind != 5 || q.cls >= p.nclass
                    || q.mask >> 32 != 0
                    || (q.mask as u32) >= p.ntype {
                continue;
            }
            for src in expand(q.src) {
                for tgt in expand(q.tgt) {
                    let k = (src, tgt, q.cls, q.cond);
                    if let Some(&old) = trans.get(&k) {
                        if old != q.mask as u32 {
                            e.push(format!(
                                "transition 同键冲突: {} {} {}",
                                p.pool.get(src as usize)
                                    .map_or("?", |x| x),
                                p.pool.get(tgt as usize)
                                    .map_or("?", |x| x),
                                p.classes.get(q.cls as usize)
                                    .and_then(|c| p.pool
                                        .get(c.0 as usize))
                                    .map_or("?", |x| x)));
                        }
                    }
                    trans.insert(k, q.mask as u32);
                }
            }
        }
    }
    for (nm, ty) in &p.ctxs {
        if *ty >= p.ntype { e.push(format!("context {} 越界类型", nm)); }
        // phase41: 上下文 level 须正典形 (别名打包期解析)
        if let Some(err) = context_level_error(nm) { e.push(err); }
    }
    for (pat, cx, mode) in &p.paths {
        if pat.is_empty() { e.push("filecon pat 空串非正典".into()); } // phase38
        if *cx >= p.nctx { e.push(format!("filecon {} 越界上下文", pat)); }
        if *mode > 3 { e.push(format!("filecon {} 未知 mode={}", pat, mode)); }
    }
    for (i, c) in p.propcons.iter().enumerate() {
        if c.key.is_empty() || c.vals.iter().any(|v| v.is_empty()) {
            e.push(format!("propertycon {} key/enum值空串非正典", i)); // phase38
        }
        if c.ctx >= p.nctx { e.push(format!("propertycon {} 越界上下文", i)); }
        if c.kind > 2 { e.push(format!("propertycon {} 未知 kind={}", i, c.kind)); }
        if c.kind == 2 && c.key != "*" { e.push(format!("propertycon {} catchall 的 key 必须为 *", i)); }
        if c.ptype > 6 { e.push(format!("propertycon {} 未知 ptype={}", i, c.ptype)); }
        if (c.ptype == 6) != (c.nvals > 0) { e.push(format!("propertycon {} enum 取值表不一致", i)); }
    }
    for (i, (ns, cx)) in p.ks2cons.iter().enumerate() {
        if *ns >= 1 << 31 { e.push(format!("keystore2keycon {} namespace 越界", i)); }
        if *cx >= p.nctx { e.push(format!("keystore2keycon {} 越界上下文", i)); }
    }
    if p.ks2cons.iter().map(|c| c.0).collect::<std::collections::HashSet<_>>().len() != p.ks2cons.len() {
        e.push("keystore2keycon namespace 重复定义".into());
    }
    for (i, t) in p.nametrans.iter().enumerate() {
        if t.name.is_empty() { e.push(format!("typetransition {} 名空串非正典", i)); } // phase38
        if t.cls >= p.nclass { e.push(format!("typetransition {} 越界 class", i)); }
        if t.m != 0 { e.push(format!("typetransition {} 未知 match={}", i, t.m)); }
        for &v in &[t.src, t.tgt, t.otype] {
            if v & UK_ATTR_BIT != 0 && (v & !UK_ATTR_BIT) >= p.nattr { e.push(format!("typetransition {} 越界属性", i)); }
            if v & UK_ATTR_BIT == 0 && v >= p.ntype { e.push(format!("typetransition {} 越界类型", i)); }
        }
        if t.otype & UK_ATTR_BIT != 0 { e.push(format!("typetransition {} otype 必须为具体类型", i)); }
    }
    for (i, x) in p.xperms.iter().enumerate() {
        if x.cls >= p.nclass { e.push(format!("xperm {} 越界 class", i)); }
        if x.cond != UK_NOCOND && x.cond >= p.ncond { e.push(format!("xperm {} 越界 cond", i)); }
        if !(6..=9).contains(&x.kind) { e.push(format!("xperm {} 未知 kind={}", i, x.kind)); }
        if !(1..=3).contains(&x.specified) { e.push(format!("xperm {} 未知 specified={}", i, x.specified)); }
        for &v in &[x.src, x.tgt] {
            if v & UK_ATTR_BIT != 0 && (v & !UK_ATTR_BIT) >= p.nattr { e.push(format!("xperm {} 越界属性", i)); }
            if v & UK_ATTR_BIT == 0 && v >= p.ntype { e.push(format!("xperm {} 越界类型", i)); }
        }
    }
    if p.roles.iter().any(|s| s.is_empty()) { e.push("role 空串非正典".into()); } // phase38
    if p.users.iter().any(|s| s.is_empty()) { e.push("user 空串非正典".into()); } // phase38
    if p.roles.iter().collect::<std::collections::HashSet<_>>().len() != p.roles.len() {
        e.push("role 重复定义".into());
    }
    if p.users.iter().collect::<std::collections::HashSet<_>>().len() != p.users.len() {
        e.push("user 重复定义".into());
    }
    for &(a, b) in &p.roletype {
        if a as usize >= p.roles.len() || b >= p.ntype { e.push("roletype 越界".into()); }
    }
    for &(a, b) in &p.userrole {
        if a as usize >= p.users.len() || b as usize >= p.roles.len() { e.push("userrole 越界".into()); }
    }
    // phase41: RBAC ebitmap pair 重复拒绝 (三方同口径)
    if p.roletype.iter().collect::<std::collections::HashSet<_>>().len()
            != p.roletype.len() {
        e.push("roletype 重复登记".into());
    }
    if p.userrole.iter().collect::<std::collections::HashSet<_>>().len()
            != p.userrole.len() {
        e.push("userrole 重复登记".into());
    }
    // phase50 (清单 6): RBAC 表序对账: pair 须 (a,b) 严格
    // 递增 (ebitmap 迭代序正典形), 三方同口径
    if p.roletype.windows(2).any(|w| w[1] <= w[0]) {
        e.push("roletype 表序非正典".into());
    }
    if p.userrole.windows(2).any(|w| w[1] <= w[0]) {
        e.push("userrole 表序非正典".into());
    }
    // phase51 (清单 6): typebounds 表序对账: (child,
    // parent) 严格递增 (child 单亲唯一), 三方同口径
    if p.typebounds.windows(2).any(|w| w[1] <= w[0]) {
        e.push("typebounds 表序非正典".into());
    }
    // phase42 (清单 6): typebounds 语义面: bounds 单值 ->
    // 每 child 至多一个 parent, 链无环, 重复 pair 双份登记;
    // 与 Python Policy.check / C uk_typebounds_check 同口径
    {
        let mut parent: std::collections::HashMap<u32, u32> =
            std::collections::HashMap::new();
        for &(a, b) in &p.typebounds {
            if a >= p.ntype || b >= p.ntype { e.push("typebounds 越界".into()); }
            if a == b { e.push("typebounds 自引用".into()); }
            if parent.insert(a, b).is_some() {
                e.push(format!("typebounds 重复/多亲: {}", a));
            }
        }
        for &a in parent.keys() {
            let mut cur = a;
            let mut steps = 0usize;
            while let Some(&nxt) = parent.get(&cur) {
                cur = nxt;
                steps += 1;
                if cur == a {
                    e.push(format!("typebounds 环: {}", a));
                    break;
                }
                if steps > parent.len() { break; }
            }
        }
    }
    {
        // phase40: sensitivity/category 别名整表对账 (三方同口径)
        for kind in [3u8, 4] {
            let canon: std::collections::HashSet<&str> = p.registry
                .iter().filter(|r| r.0 == kind)
                .map(|r| r.1.as_str()).collect();
            let aliases: Vec<&str> = p.registry.iter()
                .filter(|r| r.0 == kind && !r.2.is_empty())
                .map(|r| r.2.as_str()).collect();
            let uniq: std::collections::HashSet<&str> =
                aliases.iter().cloned().collect();
            if uniq.len() != aliases.len()
                || aliases.iter().any(|x| canon.contains(x)) {
                e.push(format!("registry kind{} 别名冲突", kind));
            }
        }
        // phase44 (清单 6): roletransition 同键单值对账:
        // (role,type,class) -> new role 异目标冲突拒绝登记;
        // roleallow 集合面反向 pair 合法不查 (三方同口径)
        {
            let mut rt: std::collections::HashMap<
                (&str, &str, &str), &str> =
                std::collections::HashMap::new();
            for rec in &p.registry {
                if rec.0 != 7 { continue; }
                let key = (rec.1.as_str(), rec.2.as_str(),
                           rec.3.as_str());
                if let Some(old) = rt.get(&key) {
                    if *old != rec.4.as_str() {
                        e.push(format!(
                            "registry roletransition 同键冲突: {} {} {}",
                            rec.1, rec.2, rec.3));
                    }
                }
                rt.insert(key, rec.4.as_str());
            }
        }
        // phase53 (清单 6): registry 同键冲突余面:
        // kind1 common (名->权限表) / kind2 classcommon
        // (class->common) 单值键同 a 异 b 冲突拒绝;
        // kind3/4 b 槽为别名标注非单值, 同 a 异 b
        // (声明+别名/多别名) 合法不查 (三方同口径)
        {
            let mut seen: std::collections::HashMap<
                (u8, &str), &str> =
                std::collections::HashMap::new();
            for rec in &p.registry {
                if rec.0 != 1 && rec.0 != 2 { continue; }
                let key = (rec.0, rec.1.as_str());
                if let Some(old) = seen.get(&key) {
                    if *old != rec.2.as_str() {
                        e.push(format!(
                            "registry {} 同键冲突: {}",
                            if rec.0 == 1 { "common" }
                            else { "classcommon" },
                            rec.1));
                    }
                }
                seen.insert(key, rec.2.as_str());
            }
        }
        // phase54/55 (清单 6): registry 语义重复登记对账:
        // kind5/6/9/10 同值异形 (含 phase55 expr 逻辑
        // 等价) 为双份登记拒绝; 合法多
        // 记录键互异不报 (三方同口径)
        {
            let mut seen: std::collections::HashMap<
                String, (u8, String, String, String, String)> =
                std::collections::HashMap::new();
            for rec in &p.registry {
                let sk = match registry_semantic_key(
                    rec.0, &rec.1, &rec.2, &rec.3, &rec.4) {
                    Some(k) => k,
                    None => continue,
                };
                if let Some(old) = seen.get(&sk) {
                    if old != rec {
                        e.push(format!(
                            "registry {} 语义重复登记: {}",
                            match rec.0 {
                                5 => "level",
                                6 => "range",
                                9 => "constraint",
                                _ => "validatetrans",
                            }, rec.1));
                    }
                }
                seen.insert(sk, rec.clone());
            }
        }
        // phase50 (清单 6): roletransition/roleallow 子序列
        // 与 RBAC roles 表序对账: 键严格递增 (kind7
        // (role 下标,type,class,newrole 下标), kind8
        // (role 下标,newrole 下标)); 未声明 role 跳过本面
        // (引用存在性对账拒绝), 三方同口径
        {
            let ridx = |nm: &str| p.roles.iter()
                .position(|r| r == nm);
            let mut prev7: Option<(usize, &str, &str, usize)> =
                None;
            let mut prev8: Option<(usize, usize)> = None;
            for rec in &p.registry {
                if rec.0 == 8 {
                    if let (Some(ia), Some(ib)) =
                            (ridx(&rec.1), ridx(&rec.2)) {
                        let key = (ia, ib);
                        if prev8.map_or(false, |pv| key <= pv) {
                            e.push("registry roleallow 表序非正典"
                                .into());
                        }
                        prev8 = Some(key);
                    }
                } else if rec.0 == 7 {
                    if let (Some(ia), Some(id)) =
                            (ridx(&rec.1), ridx(&rec.4)) {
                        let key = (ia, rec.2.as_str(),
                                   rec.3.as_str(), id);
                        if prev7.map_or(false, |pv| key <= pv) {
                            e.push(
                                "registry roletransition 表序非正典"
                                .into());
                        }
                        prev7 = Some(key);
                    }
                }
            }
        }
        // phase52 (清单 6): registry 其余 kind 子序列序:
        // kind1/2/5/6/9/10 按 (a,b,c,d) 字典序严格递增,
        // kind3/4 按 (数值,b,c,d) 严格递增 (s2<s10 数值
        // 序); 畸形 sN/cN 跳过本面 (形态对账拒绝)。
        // 正典为本项目登记定义, 三方同口径。键统一五元组:
        // 数值 kind (num,b,c,d,""), 字典 kind (0,a,b,c,d)
        // (同 kind 内比较, 首元恒等不影响字典序)
        {
            let mut prev: std::collections::HashMap<
                u8, (i64, &str, &str, &str, &str)> =
                std::collections::HashMap::new();
            for rec in &p.registry {
                let key = if rec.0 == 3 || rec.0 == 4 {
                    let (pre, hi) = if rec.0 == 3 {
                        ('s', 15i64) } else { ('c', 1023i64) };
                    let num = rec.1.strip_prefix(pre)
                        .and_then(|t| {
                            if t.is_empty() || !t.chars()
                                .all(|c| c.is_ascii_digit()) {
                                None
                            } else {
                                t.parse::<i64>().ok()
                            }
                        })
                        .filter(|v| *v >= 0 && *v <= hi);
                    match num {
                        Some(v) => (v, rec.2.as_str(),
                                    rec.3.as_str(),
                                    rec.4.as_str(), ""),
                        None => continue,
                    }
                } else if [1u8, 2, 5, 6, 9, 10]
                        .contains(&rec.0) {
                    (0, rec.1.as_str(), rec.2.as_str(),
                     rec.3.as_str(), rec.4.as_str())
                } else { continue; };
                if prev.get(&rec.0)
                        .map_or(false, |pv| key <= *pv) {
                    let name = match rec.0 {
                        1 => "common", 2 => "classcommon",
                        3 => "sensitivity", 4 => "category",
                        5 => "level", 6 => "range",
                        9 => "constraint",
                        _ => "validatetrans",
                    };
                    e.push(format!(
                        "registry {} 表序非正典", name));
                }
                prev.insert(rec.0, key);
            }
        }
        let mut seen = std::collections::HashSet::new();
        for rec in &p.registry {
            if rec.0 < 1 || rec.0 > 10 { e.push(format!("registry 未知 kind={}", rec.0)); }
            if !seen.insert(rec) { e.push(format!("registry 重复登记 {:?}", rec)); }
            // phase35: 其余 kind 槽位形态加载期校验 (三方同口径)
            if let Some(err) = registry_shape_error(rec.0, &rec.1, &rec.2, &rec.3, &rec.4) {
                e.push(err);
            }
            // phase36: 引用存在性加载期对账 (三方同口径, 声明
            // 全集与记录顺序无关)
            {
                let seg = |lo: u32, n: u32| -> Vec<&str> {
                    let (lo, hi) = (lo as usize, (lo + n) as usize);
                    if hi <= p.pool.len() {
                        p.pool[lo..hi].iter().map(|s| s.as_str()).collect()
                    } else { Vec::new() }
                };
                let classes = seg(p.ntype + p.nattr, p.nclass);
                // phase47: roletransition type 槽
                // 命名空间 = types+attrs
                let types = seg(0, p.ntype + p.nattr);
                let roles: Vec<&str> =
                    p.roles.iter().map(|s| s.as_str()).collect();
                let commons: Vec<&str> = p.registry.iter()
                    .filter(|r| r.0 == 1).map(|r| r.1.as_str()).collect();
                let sens: Vec<&str> = p.registry.iter()
                    .filter(|r| r.0 == 3).map(|r| r.1.as_str()).collect();
                let cats: Vec<&str> = p.registry.iter()
                    .filter(|r| r.0 == 4).map(|r| r.1.as_str()).collect();
                if let Some(err) = registry_ref_error(rec.0, &rec.1,
                        &rec.2, &rec.3, &rec.4, &classes, &types,
                        &roles, &commons, &sens, &cats) {
                    e.push(err);
                }
            }
            // phase38/39: 语义面对账 (range 支配序 / category 集 /
            // constraint perms 对 class 权限表 / expr ebitmap 名
            // 对命名空间 / common 合并, 三方同口径)
            {
                let base_perm = (p.ntype + p.nattr + p.nclass) as usize;
                let cperms: Option<Vec<&str>> =
                    if matches!(rec.0, 2 | 9 | 10) {
                        p.classes.iter().find(|(nid, _)| {
                            p.pool.get(*nid as usize)
                                .map(|s| s == &rec.1).unwrap_or(false)
                        }).map(|(_, ps)| ps.iter().filter_map(|pid|
                            p.pool.get(base_perm + *pid as usize)
                                .map(|s| s.as_str())).collect())
                    } else { None };
                let seg = |lo: u32, n: u32| -> Vec<&str> {
                    let (lo, hi) = (lo as usize, (lo + n) as usize);
                    if hi <= p.pool.len() {
                        p.pool[lo..hi].iter().map(|s| s.as_str()).collect()
                    } else { Vec::new() }
                };
                let types = seg(0, p.ntype + p.nattr);
                let roles: Vec<&str> =
                    p.roles.iter().map(|s| s.as_str()).collect();
                let users: Vec<&str> =
                    p.users.iter().map(|s| s.as_str()).collect();
                let common_perms: Option<&str> = if rec.0 == 2 {
                    p.registry.iter()
                        .find(|r| r.0 == 1 && r.1 == rec.2)
                        .map(|r| r.2.as_str())
                } else { None };
                if let Some(err) = registry_semantic_error(rec.0,
                        &rec.1, &rec.2, &rec.3, &rec.4,
                        cperms.as_deref(), Some(&types),
                        Some(&roles), Some(&users), common_perms) {
                    e.push(err);
                }
            }
            if rec.0 == 9 || rec.0 == 10 {
                // phase34: 加载期树-RPN 对账 (与 Python/C 同口径)
                if let Some(err) = constraint_tree_error(&rec.2, &rec.3, &rec.4) {
                    e.push(err);
                }
            }
        }
    }
    e
}

/// phase33/34: 解析 expr_tree= 括号树展平回 RPN token。
/// 文法: 叶子 | (not 子) | (and|or 左 右) | () 空树; 深度 <=512。
/// 与 Python ukp_format.constraint_tree_rpn / C
/// uk_constraint_tree_check 同口径。只登记校验, 不产生放行拒绝。
pub fn constraint_tree_rpn(tree: &str) -> Result<Vec<&str>, String> {
    let body = tree.strip_prefix("expr_tree=")
        .ok_or_else(|| "constraint 树登记串须以 expr_tree= 开头".to_string())?;
    if body == "()" { return Ok(Vec::new()); }
    let mut toks: Vec<&str> = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let t = rest.trim_start();
        if t.is_empty() { break; }
        if t.starts_with('(') || t.starts_with(')') {
            toks.push(&t[..1]);
            rest = &t[1..];
        } else {
            let end = t.find(|c: char| c.is_whitespace() || c == '(' || c == ')')
                .unwrap_or(t.len());
            toks.push(&t[..end]);
            rest = &t[end..];
        }
    }
    fn parse<'a>(toks: &[&'a str], pos: &mut usize, depth: usize,
                 out: &mut Vec<&'a str>) -> Result<(), String> {
        if depth > 512 { return Err("constraint 树深度过大".into()); }
        let t = toks.get(*pos).ok_or("constraint 树截断")?;
        *pos += 1;
        if *t == "(" {
            let op = toks.get(*pos).ok_or("constraint 树截断")?;
            *pos += 1;
            match *op {
                "not" => parse(toks, pos, depth + 1, out)?,
                "and" | "or" => {
                    parse(toks, pos, depth + 1, out)?;
                    parse(toks, pos, depth + 1, out)?;
                }
                _ => return Err(format!("constraint 树未知运算符: {}", op)),
            }
            if toks.get(*pos) != Some(&")") {
                return Err("constraint 树括号不闭合".into());
            }
            *pos += 1;
            out.push(op);
            Ok(())
        } else if *t == ")" || *t == "not" || *t == "and" || *t == "or" {
            Err(format!("constraint 树叶子非法: {}", t))
        } else {
            out.push(t);
            Ok(())
        }
    }
    let mut pos = 0usize;
    let mut out = Vec::new();
    parse(&toks, &mut pos, 0, &mut out)?;
    if pos != toks.len() { return Err("constraint 树尾部多余 token".into()); }
    Ok(out)
}

/// phase34: kind 9/10 加载期树校验。c 空为旧形兼容; 非空时树
/// 展平须与 b 槽 ' expr=' 后 token 逐个一致, d 槽须空。
pub fn constraint_tree_error(reg: &str, tree: &str, dslot: &str) -> Option<String> {
    if !dslot.is_empty() {
        return Some("registry constraint d 槽非空".into());
    }
    if tree.is_empty() { return None; }
    let rpn = match constraint_tree_rpn(tree) {
        Ok(v) => v,
        Err(ex) => return Some(format!("registry constraint 树畸形: {}", ex)),
    };
    match reg.find(" expr=") {
        Some(i) => {
            // phase40: 登记串尾 values= value 表不属 expr token
            let expr = &reg[i + 6..];
            let expr = match expr.find(" values=") {
                Some(j) => &expr[..j],
                None => expr,
            };
            if expr.split_whitespace().collect::<Vec<_>>() == rpn {
                None
            } else {
                Some("registry constraint 树与 RPN 不一致".into())
            }
        }
        _ => Some("registry constraint 树与 RPN 不一致".into()),
    }
}

/// phase35 (清单 6): registry 其余 kind 加载期槽位形态校验。
/// 与 Python ukp_format.registry_shape_error / C
/// uk_registry_shape_check 同口径, 形态与 ukp_pack 产出对齐。
/// 只拒绝畸形登记, 不参与放行决策 (只放行铁律)。
pub fn registry_shape_error(kind: u8, a: &str, b: &str, c: &str, d: &str)
    -> Option<String> {
    fn tok(x: &str) -> bool {
        !x.is_empty() && x.bytes().all(|ch| (33..=126).contains(&ch)
            && ch != b'(' && ch != b')' && ch != b'"')
    }
    fn num(x: &str, pre: u8, hi: u32) -> Option<u32> {
        let bs = x.as_bytes();
        if bs.len() < 2 || bs[0] != pre { return None; }
        let mut v: u32 = 0;
        for &ch in &bs[1..] {
            if !ch.is_ascii_digit() { return None; }
            v = v * 10 + (ch - b'0') as u32;
            if v > hi { return None; }
        }
        Some(v)
    }
    fn cat(x: &str) -> bool {
        match x.split_once('.') {
            Some((lo, hi)) => match (num(lo, b'c', 1023), num(hi, b'c', 1023)) {
                (Some(l), Some(h)) => l <= h,
                _ => false,
            },
            None => num(x, b'c', 1023).is_some(),
        }
    }
    fn list(x: &str, is_cat: bool) -> bool {
        x.is_empty() || x.split(' ').all(|t| if is_cat { cat(t) } else { tok(t) })
    }
    let name = match kind {
        1 => "common", 2 => "classcommon", 3 => "sensitivity",
        4 => "category", 5 => "level", 6 => "range",
        7 => "roletransition", 8 => "roleallow", 9 => "constraint",
        10 => "validatetrans",
        _ => return Some(format!("registry 未知 kind={}", kind)),
    };
    let ok = match kind {
        1 => tok(a) && list(b, false) && c.is_empty() && d.is_empty(),
        2 | 8 => tok(a) && tok(b) && c.is_empty() && d.is_empty(),
        // phase40: b 槽可为命名别名, 不得为正典形
        3 => num(a, b's', 15).is_some()
            && (b.is_empty() || (tok(b) && num(b, b's', 15).is_none()))
            && c.is_empty() && d.is_empty(),
        4 => num(a, b'c', 1023).is_some()
            && (b.is_empty() || (tok(b) && num(b, b'c', 1023).is_none()))
            && c.is_empty() && d.is_empty(),
        5 => tok(a) && list(b, true) && c.is_empty() && d.is_empty(),
        6 => tok(a) && (b.is_empty() || tok(b)) && c.is_empty() && d.is_empty(),
        7 => tok(a) && tok(b) && tok(c) && tok(d),
        _ => tok(a) && !b.is_empty() && d.is_empty(),
    };
    if ok { None } else { Some(format!("registry {} 形态非法", name)) }
}

/// phase36/37 (清单 6): registry 引用存在性加载期对账。
/// 与 Python ukp_format.registry_ref_error / C
/// uk_registry_ref_check 同口径: classcommon 的 class/common、
/// level 的 sensitivity/category 表、range 两端 level 引用
/// (sens[:cat[,cat...]], cN.cM 区间逐个须声明)、
/// roletransition 的 role/type/class ('-' 合法)/role、roleallow
/// 的两 role、constraint/validatetrans 的 class 须已声明
/// (commons/sens/cats = kind 1/3/4 的 a 槽全集)。只拒绝
/// 引用未声明的登记, 不参与放行决策 (只放行铁律)。
pub fn registry_ref_error(kind: u8, a: &str, b: &str, c: &str, d: &str,
                          classes: &[&str], types: &[&str],
                          roles: &[&str], commons: &[&str],
                          sens: &[&str], cats: &[&str])
    -> Option<String> {
    fn cat_num(x: &str) -> Option<u32> {
        let rest = x.strip_prefix('c')?;
        if rest.is_empty() || !rest.bytes().all(|ch| ch.is_ascii_digit()) {
            return None;
        }
        rest.parse::<u32>().ok().filter(|v| *v <= 1023)
    }
    fn cat_ref(spec: &str, cats: &[&str]) -> Option<String> {
        let (lo, hi) = match spec.split_once('.') {
            Some((l, h)) => (cat_num(l)?, cat_num(h)?),
            None => { let n = cat_num(spec)?; (n, n) }
        };
        if hi < lo { return None; }
        for n in lo..=hi {
            if !cats.contains(&format!("c{}", n).as_str()) {
                return Some(format!("未声明 category: c{}", n));
            }
        }
        Some(String::new())
    }
    fn level_ref(spec: &str, sens: &[&str], cats: &[&str])
        -> Option<String> {
        let (s, cs) = match spec.split_once(':') {
            Some((s, cs)) => (s, Some(cs)),
            None => (spec, None),
        };
        if s.is_empty() || !sens.contains(&s) {
            return Some(format!("未声明 sensitivity: {}", s));
        }
        if let Some(cs) = cs {
            if cs.is_empty() {
                return Some(format!("level 引用形态非法: {}", spec));
            }
            for cat in cs.split(',') {
                match cat_ref(cat, cats) {
                    Some(e) if !e.is_empty() => return Some(e),
                    Some(_) => {}
                    None => return Some(
                        format!("category 引用形态非法: {}", cat)),
                }
            }
        }
        None
    }
    match kind {
        2 => {
            if !classes.contains(&a) {
                Some(format!("registry classcommon 未声明 class: {}", a))
            } else if !commons.contains(&b) {
                Some(format!("registry classcommon 未声明 common: {}", b))
            } else { None }
        }
        7 => {
            if !roles.contains(&a) {
                Some(format!("registry roletransition 未声明 role: {}", a))
            } else if !types.contains(&b) {
                Some(format!("registry roletransition 未声明 type: {}", b))
            } else if c != "-" && !classes.contains(&c) {
                Some(format!("registry roletransition 未声明 class: {}", c))
            } else if !roles.contains(&d) {
                Some(format!("registry roletransition 未声明 role: {}", d))
            } else { None }
        }
        8 => {
            if !roles.contains(&a) {
                Some(format!("registry roleallow 未声明 role: {}", a))
            } else if !roles.contains(&b) {
                Some(format!("registry roleallow 未声明 role: {}", b))
            } else { None }
        }
        5 => {
            if !sens.contains(&a) {
                Some(format!("registry level 未声明 sensitivity: {}", a))
            } else {
                let mut out = None;
                if !b.is_empty() {
                    for cat in b.split(' ') {
                        match cat_ref(cat, cats) {
                            Some(e) if !e.is_empty() => {
                                out = Some(format!("registry level {}", e));
                                break;
                            }
                            Some(_) => {}
                            None => {
                                out = Some(format!(
                                    "registry level category 引用形态非法: {}",
                                    cat));
                                break;
                            }
                        }
                    }
                }
                out
            }
        }
        6 => {
            let specs: &[&str] = if b.is_empty() { &[a] } else { &[a, b] };
            let mut out = None;
            for spec in specs {
                if let Some(e) = level_ref(spec, sens, cats) {
                    out = Some(format!("registry range {}", e));
                    break;
                }
            }
            out
        }
        9 | 10 => {
            if !classes.contains(&a) {
                Some(format!("registry {} 未声明 class: {}",
                             if kind == 9 { "constraint" }
                             else { "validatetrans" }, a))
            } else { None }
        }
        _ => None,
    }
}

/// phase41 (清单 6): 上下文串命名 level 别名解析面。
/// user:role:type[:level[-level]] 中 sensitivity/category
/// 可用命名别名 (sens_alias/cat_alias 为 alias->canon 表),
/// 解析回 sN/cN 正典形; range 低端须被高端支配 (sens 序 +
/// category 子集), category 重复/重叠拒绝。只解析登记,
/// 不参与放行决策。与 Python context_level_resolve / C
/// uk_sectx_parse_alias 同口径。
pub fn context_level_resolve(
        ctx: &str,
        sens_alias: &std::collections::HashMap<&str, &str>,
        cat_alias: &std::collections::HashMap<&str, &str>)
    -> Result<String, String> {
    fn num(x: &str, pre: u8, hi: u32) -> Option<u32> {
        let bs = x.as_bytes();
        if bs.len() < 2 || bs[0] != pre { return None; }
        let mut v: u32 = 0;
        for &ch in &bs[1..] {
            if !ch.is_ascii_digit() { return None; }
            v = v * 10 + (ch - b'0') as u32;
            if v > hi { return None; }
        }
        Some(v)
    }
    fn level(spec: &str,
             sens_alias: &std::collections::HashMap<&str, &str>,
             cat_alias: &std::collections::HashMap<&str, &str>)
        -> Result<(u32, std::collections::HashSet<u32>, String),
                  String> {
        let (sens, cats) = match spec.split_once(':') {
            Some((s, c)) => (s, Some(c)),
            None => (spec, None),
        };
        let sens_canon: &str = if num(sens, b's', 15).is_some() {
            sens
        } else if let Some(c) = sens_alias.get(sens) {
            if num(c, b's', 15).is_none() {
                return Err(format!(
                    "sensitivity 别名目标非法: {}", sens));
            }
            c
        } else {
            return Err(format!(
                "上下文 level 未声明 sensitivity/别名: {}", sens));
        };
        let mut catset = std::collections::HashSet::new();
        let mut canon_cats: Vec<String> = Vec::new();
        if let Some(cats) = cats {
            if cats.is_empty() {
                return Err(format!("level 引用形态非法: {}", spec));
            }
            for cat in cats.split(',') {
                let resolve = |x: &str| -> Result<String, String> {
                    if num(x, b'c', 1023).is_some() {
                        Ok(x.to_string())
                    } else if let Some(c) = cat_alias.get(x) {
                        if num(c, b'c', 1023).is_none() {
                            Err(format!(
                                "category 别名目标非法: {}", x))
                        } else { Ok(c.to_string()) }
                    } else {
                        Err(format!(
                            "上下文 level 未声明 category/别名: {}",
                            x))
                    }
                };
                let (canon, lo, hi) = match cat.split_once('.') {
                    Some((l, h)) => {
                        let (lc, hc) = (resolve(l)?, resolve(h)?);
                        let (lo, hi) = (num(&lc, b'c', 1023).unwrap(),
                                        num(&hc, b'c', 1023).unwrap());
                        if lo > hi {
                            return Err(format!(
                                "category 区间非法: {}", cat));
                        }
                        (format!("{}.{}", lc, hc), lo, hi)
                    }
                    None => {
                        let c = resolve(cat)?;
                        let v = num(&c, b'c', 1023).unwrap();
                        (c, v, v)
                    }
                };
                for n in lo..=hi {
                    if !catset.insert(n) {
                        return Err(format!(
                            "category 重复/重叠: c{}", n));
                    }
                }
                canon_cats.push(canon);
            }
        }
        let out = if cats.is_some() {
            format!("{}:{}", sens_canon, canon_cats.join(","))
        } else {
            sens_canon.to_string()
        };
        Ok((num(sens_canon, b's', 15).unwrap(), catset, out))
    }
    let parts: Vec<&str> = ctx.split(':').collect();
    if parts.len() < 3 || parts[..3].iter().any(|f| f.is_empty()
            || !f.bytes().all(|ch| ch.is_ascii_alphanumeric()
                              || ch == b'_' || ch == b'.')) {
        return Err(format!("上下文形态非法: {}", ctx));
    }
    if parts.len() == 3 {
        return Ok(ctx.to_string());
    }
    let lvl = parts[3..].join(":");
    if lvl.is_empty() {
        return Err(format!("上下文 level 为空: {}", ctx));
    }
    let sides: Vec<&str> = lvl.split('-').collect();
    if sides.len() > 2 || sides.iter().any(|x| x.is_empty()) {
        return Err(format!(
            "上下文 level range 形态非法: {}", lvl));
    }
    let mut parsed = Vec::new();
    for side in &sides {
        parsed.push(level(side, sens_alias, cat_alias)?);
    }
    if parsed.len() == 2 && (parsed[0].0 > parsed[1].0
            || !parsed[0].1.is_subset(&parsed[1].1)) {
        return Err(format!(
            "上下文 level 低端未被高端支配: {}", lvl));
    }
    Ok(format!("{}:{}",
               parts[..3].join(":"),
               parsed.iter().map(|p| p.2.as_str())
                     .collect::<Vec<_>>().join("-")))
}

/// phase41: 加载期上下文正典校验 (别名打包期解析, 存储须
/// sN/cN 正典形)。与 Python context_level_error / C
/// uk_sectx_parse 同口径。
pub fn context_level_error(ctx: &str) -> Option<String> {
    let empty = std::collections::HashMap::new();
    match context_level_resolve(ctx, &empty, &empty) {
        Err(e) => Some(e),
        Ok(r) if r != ctx => Some(format!(
            "上下文 level 非正典形: {}", ctx)),
        Ok(_) => None,
    }
}

/// phase55/56 (清单 6): constraint expr= RPN 逻辑等价
/// 规范形, 与 Python _reg_expr_canon / C
/// uk_sem_expr_canon 同口径: 否定下推 (De Morgan +
/// 双重否定) + and/or 结合展平 + 交换排序 + 幂等
/// 去重 + 吸收律 (含变体与复合蕴含) + 互补常量传播
/// + 叶子 eq/neq 极性归一 (dom/domby/incomp 不合并)
/// + 叶子数值形归一 (phase57 attrN/opN/ebitmap 位/
/// ?value/flags 前导零) + ROBDD 规范形 (phase59:
/// 叶序排序约化有序 BDD, 异叶不限时全部逻辑等价
/// 同值; 节点预算 8192/65536 超限回退)。畸形 RPN
/// 或 >256 token 返回 raw token 序旧口径不合并。
thread_local! {
    /// phase75: BDD 候选试建计数 (门禁观测去重面)
    static BDD_ATTEMPT_COUNT: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}
pub fn expr_canon_attempt_count() -> u64 {
    BDD_ATTEMPT_COUNT.with(|c| c.get())
}
pub fn expr_canon(expr: &str) -> String {
    enum Node {
        Leaf(String),
        Not(Box<Node>),
        And(Box<Node>, Box<Node>),
        Or(Box<Node>, Box<Node>),
    }
    fn leaf_canon(tok: &str, neg: bool) -> String {
        // phase56: attr/names 叶子 eq/neq 极性归一
        // phase57: 数值形归一 (attrN/opN、ebitmap 位/
        // ?value、flags 前导零同值; 名标注在场/缺席
        // 与 type_set 默认形不合并)
        fn num(s: &str) -> String {
            if !s.is_empty()
                && s.bytes().all(|b| b.is_ascii_digit()) {
                let t = s.trim_start_matches('0');
                if t.is_empty() { "0".to_string() }
                else { t.to_string() }
            } else {
                s.to_string()
            }
        }
        let mut seg: Vec<String> = tok.split(':')
            .map(|s| s.to_string()).collect();
        let mut neg = neg;
        if seg.len() >= 3
            && (seg[0] == "attr" || seg[0] == "names") {
            for (i, pre) in [(1usize, "attr"), (2, "op")] {
                if let Some(rest) =
                    seg[i].strip_prefix(pre) {
                    if !rest.is_empty() && rest.bytes()
                        .all(|b| b.is_ascii_digit()) {
                        seg[i] = format!("{}{}", pre,
                                         num(rest));
                    }
                }
            }
            if seg[0] == "names" {
                for i in 3..seg.len() {
                    if let Some((key, val)) =
                        seg[i].clone().split_once('=') {
                        if matches!(key,
                            "names" | "types" | "neg")
                            && !val.is_empty() {
                            let ent: Vec<String> = val
                                .split(',').map(|e| {
                                match e.split_once('[') {
                                    Some((bit, rest))
                                        if rest.ends_with(']')
                                        && rest.len() >= 2 => {
                                        let rest = if rest
                                            .starts_with('?')
                                            && rest[1..rest
                                                .len() - 1]
                                                .bytes().all(|b|
                                                    b.is_ascii_digit())
                                            && rest.len() > 2 {
                                            format!("?{}]",
                                                num(&rest[1..
                                                    rest.len()
                                                    - 1]))
                                        } else {
                                            rest.to_string()
                                        };
                                        format!("{}[{}",
                                                num(bit), rest)
                                    }
                                    Some(_) => e.to_string(),
                                    None => num(e),
                                }
                            }).collect();
                            seg[i] = format!("{}={}",
                                key, ent.join(","));
                        } else if key == "flags" {
                            seg[i] = format!("flags={}",
                                             num(val));
                        }
                    }
                }
            }
            if seg[2] == "neq" {
                neg = !neg;
                seg[2] = "eq".to_string();
            }
        }
        let t = seg.join(":");
        if neg { format!("not({})", t) } else { t }
    }
    fn is_leaf(s: &str) -> bool {
        !s.starts_with("and(") && !s.starts_with("or(")
            && !s.starts_with("const(")
    }
    fn neg_leaf(s: &str) -> String {
        if s.starts_with("not(") && s.ends_with(')')
            && s.len() > 5 {
            s[4..s.len() - 1].to_string()
        } else {
            format!("not({})", s)
        }
    }
    fn operands(s: &str, op: &str) -> Option<Vec<String>> {
        let pre = format!("{}(", op);
        if !s.starts_with(&pre) || !s.ends_with(')') {
            return None;
        }
        let inner = &s[pre.len()..s.len() - 1];
        let mut out = Vec::new();
        let mut depth = 0i32;
        let mut cur = String::new();
        for ch in inner.chars() {
            match ch {
                '(' => depth += 1,
                ')' => depth -= 1,
                ',' if depth == 0 => {
                    out.push(std::mem::take(&mut cur));
                    continue;
                }
                _ => {}
            }
            cur.push(ch);
        }
        out.push(cur);
        Some(out)
    }
    fn implied(o: &str, op: &str, parts: &[String])
        -> bool {
        if parts.iter().any(|p| p == o) { return true; }
        match operands(o, op) {
            Some(sub) => sub.iter()
                .all(|x| implied(x, op, parts)),
            None => false,
        }
    }
    fn simplify(op: &str, mut parts: Vec<String>)
        -> String {
        // phase56: 吸收/变体/互补/常量传播迭代至不动点
        let other = if op == "and" { "or" } else { "and" };
        let absorbing = if op == "and" {
            "const(false)" } else { "const(true)" };
        let identity = if op == "and" {
            "const(true)" } else { "const(false)" };
        loop {
            parts.sort();
            parts.dedup();
            if parts.iter().any(|p| p == absorbing) {
                return absorbing.to_string();
            }
            parts.retain(|p| p != identity);
            if parts.is_empty() {
                return identity.to_string();
            }
            if parts.len() == 1 {
                return parts.into_iter().next().unwrap();
            }
            for p in &parts {
                if is_leaf(p) && parts.iter()
                    .any(|q| q == &neg_leaf(p)) {
                    return absorbing.to_string();
                }
                if let Some(ops) = operands(p, other) {
                    if ops.iter().all(|o| is_leaf(o)
                        && parts.iter()
                            .any(|q| q == &neg_leaf(o))) {
                        return absorbing.to_string();
                    }
                }
            }
            let mut changed = false;
            let mut out: Vec<String> = Vec::new();
            for p in &parts {
                let ops = match operands(p, other) {
                    Some(o) => o,
                    None => {
                        out.push(p.clone());
                        continue;
                    }
                };
                if ops.iter()
                    .any(|o| implied(o, op, &parts)) {
                    changed = true;
                    continue;
                }
                let keep: Vec<String> = ops.iter()
                    .filter(|o| !(is_leaf(o) && parts.iter()
                        .any(|q| q == &neg_leaf(o))))
                    .cloned().collect();
                if keep.len() != ops.len() {
                    changed = true;
                    if keep.len() == 1 {
                        out.push(keep.into_iter()
                            .next().unwrap());
                    } else if !keep.is_empty() {
                        let mut k = keep;
                        k.sort();
                        k.dedup();
                        out.push(format!("{}({})",
                            other, k.join(",")));
                    }
                    continue;
                }
                out.push(p.clone());
            }
            parts = out;
            if !changed {
                parts.sort();
                parts.dedup();
                if parts.len() == 1 {
                    return parts.into_iter().next()
                        .unwrap();
                }
                return format!("{}({})", op,
                               parts.join(","));
            }
        }
    }
    fn canon(node: &Node, neg: bool) -> String {
        match node {
            Node::Leaf(t) => leaf_canon(t, neg),
            Node::Not(c) => canon(c, !neg),
            Node::And(l, r) | Node::Or(l, r) => {
                let is_and = matches!(node, Node::And(..));
                let eff_and = is_and != neg;
                let mut parts: Vec<String> = Vec::new();
                fn collect(node: &Node, neg: bool,
                           eff_and: bool,
                           parts: &mut Vec<String>) {
                    match node {
                        Node::Not(c) => {
                            collect(c, !neg, eff_and, parts)
                        }
                        Node::And(l, r) | Node::Or(l, r)
                            if (matches!(node,
                                         Node::And(..))
                                != neg) == eff_and =>
                        {
                            collect(l, neg, eff_and, parts);
                            collect(r, neg, eff_and, parts);
                        }
                        _ => parts.push(canon(node, neg)),
                    }
                }
                collect(l, neg, eff_and, &mut parts);
                collect(r, neg, eff_and, &mut parts);
                simplify(if eff_and { "and" } else { "or" },
                         parts)
            }
        }
    }
    let toks: Vec<&str> = expr.split_whitespace().collect();
    let raw = || format!("raw:{:?}", toks);
    if toks.len() > 256 { return raw(); }
    let mut stack: Vec<Node> = Vec::new();
    for tok in &toks {
        match *tok {
            "not" => match stack.pop() {
                Some(c) => stack.push(
                    Node::Not(Box::new(c))),
                None => return raw(),
            },
            "and" | "or" => {
                if stack.len() < 2 { return raw(); }
                let r = stack.pop().unwrap();
                let l = stack.pop().unwrap();
                stack.push(if *tok == "and" {
                    Node::And(Box::new(l), Box::new(r))
                } else {
                    Node::Or(Box::new(l), Box::new(r))
                });
            }
            t => stack.push(Node::Leaf(t.to_string())),
        }
    }
    if stack.len() != 1 { return raw(); }
    // phase59/60: ROBDD 规范形 (phase58 真值表扩面,
    // 清单 6), 与 Python/C 同口径。约化有序 BDD 对
    // 给定叶序逻辑函数唯一, 异叶不限时全部逻辑
    // 等价同值; phase60 变量序启发: 排序序本质节点
    // <=64 直接用, 否则本质叶集候选序 (排序/二分
    // 交错/四分交错/逆序) 取 (节点数, 序列化串)
    // 最小; 每候选预算 8192/65536 (phase61 扩面),
    // 全超限回退化简,
    // 永不误合并。
    fn leaf_base(tok: &str) -> (String, bool) {
        let s = leaf_canon(tok, false);
        if s.starts_with("not(") && s.ends_with(')')
            && s.len() > 5 {
            (s[4..s.len() - 1].to_string(), true)
        } else {
            (s, false)
        }
    }
    fn walk(node: &Node, bases: &mut Vec<String>) {
        match node {
            Node::Leaf(t) => {
                let (b, _) = leaf_base(t);
                if !bases.contains(&b) { bases.push(b); }
            }
            Node::Not(c) => walk(c, bases),
            Node::And(l, r) | Node::Or(l, r) => {
                walk(l, bases);
                walk(r, bases);
            }
        }
    }
    let mut leaves: Vec<String> = Vec::new();
    walk(&stack[0], &mut leaves);
    leaves.sort();
    enum Op { Leaf(usize, bool), Not, And, Or }
    fn post(node: &Node, leaves: &[String],
            ops: &mut Vec<Op>) {
        match node {
            Node::Leaf(t) => {
                let (b, neg) = leaf_base(t);
                let i = leaves.iter()
                    .position(|x| x == &b).unwrap();
                ops.push(Op::Leaf(i, neg));
            }
            Node::Not(c) => {
                post(c, leaves, ops);
                ops.push(Op::Not);
            }
            Node::And(l, r) => {
                post(l, leaves, ops);
                post(r, leaves, ops);
                ops.push(Op::And);
            }
            Node::Or(l, r) => {
                post(l, leaves, ops);
                post(r, leaves, ops);
                ops.push(Op::Or);
            }
        }
    }
    let mut ops: Vec<Op> = Vec::new();
    post(&stack[0], &leaves, &mut ops);
    struct Bdd {
        nodes: Vec<(usize, usize, usize)>,
        uniq: std::collections::HashMap<
            (usize, usize, usize), usize>,
        cache: std::collections::HashMap<
            (bool, usize, usize), usize>,
        nl: usize,
        fail: bool,
    }
    impl Bdd {
        fn mk(&mut self, var: usize, low: usize,
              high: usize) -> usize {
            if self.fail { return 0; }
            if low == high { return low; }
            if let Some(&id) =
                self.uniq.get(&(var, low, high)) {
                return id;
            }
            if self.nodes.len() - 2 >= 8192 {
                self.fail = true;
                return 0;
            }
            let id = self.nodes.len();
            self.uniq.insert((var, low, high), id);
            self.nodes.push((var, low, high));
            id
        }
        fn neg(&mut self, a: usize) -> usize {
            if a < 2 { return 1 - a; }
            let (var, low, high) = self.nodes[a];
            let lo = self.neg(low);
            let hi = self.neg(high);
            self.mk(var, lo, hi)
        }
        fn apply(&mut self, is_and: bool, a0: usize,
                 b0: usize) -> usize {
            if self.fail { return 0; }
            let (mut a, mut b) = (a0, b0);
            if a < 2 && b < 2 {
                return if is_and {
                    (a == 1 && b == 1) as usize
                } else {
                    (a == 1 || b == 1) as usize
                };
            }
            if is_and {
                if a == 0 || b == 0 { return 0; }
                if a == 1 { return b; }
                if b == 1 || a == b { return a; }
            } else {
                if a == 1 || b == 1 { return 1; }
                if a == 0 { return b; }
                if b == 0 || a == b { return a; }
            }
            if a > b { std::mem::swap(&mut a, &mut b); }
            if let Some(&hit) =
                self.cache.get(&(is_and, a, b)) {
                return hit;
            }
            let va = if a >= 2 {
                self.nodes[a].0
            } else { self.nl };
            let vb = if b >= 2 {
                self.nodes[b].0
            } else { self.nl };
            let var = va.min(vb);
            let (alo, ahi) = if va == var {
                (self.nodes[a].1, self.nodes[a].2)
            } else { (a, a) };
            let (blo, bhi) = if vb == var {
                (self.nodes[b].1, self.nodes[b].2)
            } else { (b, b) };
            let lo = self.apply(is_and, alo, blo);
            let hi = self.apply(is_and, ahi, bhi);
            let res = self.mk(var, lo, hi);
            if self.fail { return 0; }
            if self.cache.len() >= 65536 {
                self.fail = true;
                return 0;
            }
            self.cache.insert((is_and, a, b), res);
            res
        }
    }
    let nl = leaves.len();
    // phase60: 单候选叶序试建, 返回 (本质节点数,
    // 序列化串, 本质叶下标排序表); 常量节点数 0;
    // 超预算 None。序列化与 Python/C 同编码。
    let attempt = |order: &[usize]|
        -> Option<(usize, String, Vec<usize>,
                   Vec<usize>)> {
        BDD_ATTEMPT_COUNT.with(|c| c.set(c.get() + 1));
        let mut pos = vec![0usize; nl];
        for (rank, &li) in order.iter().enumerate() {
            pos[li] = rank;
        }
        let mut g = Bdd {
            nodes: vec![(nl, 0, 0), (nl, 1, 1)],
            uniq: std::collections::HashMap::new(),
            cache: std::collections::HashMap::new(),
            nl,
            fail: false,
        };
        let mut vals: Vec<usize> = Vec::new();
        for op in &ops {
            let v = match *op {
                Op::Leaf(i, neg) => if neg {
                    g.mk(pos[i], 1, 0)
                } else {
                    g.mk(pos[i], 0, 1)
                },
                Op::Not => {
                    let a = vals.pop().unwrap();
                    g.neg(a)
                }
                Op::And | Op::Or => {
                    let b = vals.pop().unwrap();
                    let a = vals.pop().unwrap();
                    g.apply(matches!(op, Op::And), a, b)
                }
            };
            vals.push(v);
            if g.fail { return None; }
        }
        let root = vals[vals.len() - 1];
        if root < 2 {
            return Some((0, format!("const({})",
                if root == 1 { "true" } else { "false" }),
                Vec::new(), vec![0usize; nl]));
        }
        let mut reach = vec![false; g.nodes.len()];
        let mut used = vec![false; nl];
        let mut counts = vec![0usize; nl];
        let mut todo = vec![root];
        let mut nnodes = 0usize;
        while let Some(n) = todo.pop() {
            if n < 2 || reach[n] { continue; }
            reach[n] = true;
            nnodes += 1;
            used[order[g.nodes[n].0]] = true;
            counts[order[g.nodes[n].0]] += 1;
            todo.push(g.nodes[n].1);
            todo.push(g.nodes[n].2);
        }
        let mut remap = vec![0usize; nl];
        let mut ls: Vec<String> = Vec::new();
        let mut essential: Vec<usize> = Vec::new();
        for i in 0..nl {
            if used[i] {
                remap[pos[i]] = ls.len();
                ls.push(format!("{}:{}",
                                leaves[i].len(),
                                leaves[i]));
                essential.push(i);
            }
        }
        fn visit(g: &Bdd, n: usize,
                 ids: &mut [usize],
                 order: &mut Vec<usize>) {
            if n < 2 || ids[n] != 0 { return; }
            ids[n] = order.len() + 2;
            order.push(n);
            visit(g, g.nodes[n].1, ids, order);
            visit(g, g.nodes[n].2, ids, order);
        }
        let mut ids = vec![0usize; g.nodes.len()];
        ids[1] = 1;
        let mut seq: Vec<usize> = Vec::new();
        visit(&g, root, &mut ids, &mut seq);
        let ns: Vec<String> = seq.iter().map(|&n| {
            format!("{}:{},{},{}", ids[n],
                    remap[g.nodes[n].0],
                    ids[g.nodes[n].1],
                    ids[g.nodes[n].2])
        }).collect();
        Some((nnodes,
              format!("bdd({};{};{})",
                      ls.join(","), ids[root],
                      ns.join(";")),
              essential, counts))
    };
    fn candidates(idxs: &[usize]) -> Vec<Vec<usize>> {
        fn interleave(idxs: &[usize], k: usize)
            -> Vec<usize> {
            let n = idxs.len();
            let mut chunks: Vec<&[usize]> = Vec::new();
            let mut start = 0;
            for c in 0..k {
                let size = n / k
                    + if c < n % k { 1 } else { 0 };
                chunks.push(&idxs[start..start + size]);
                start += size;
            }
            let mut out = Vec::new();
            let mx = chunks.iter().map(|c| c.len())
                .max().unwrap_or(0);
            for i in 0..mx {
                for c in &chunks {
                    if i < c.len() { out.push(c[i]); }
                }
            }
            out
        }
        let mut out: Vec<Vec<usize>> = Vec::new();
        for cand in [idxs.to_vec(), interleave(idxs, 2),
                     interleave(idxs, 4),
                     idxs.iter().rev().cloned().collect()] {
            if !out.contains(&cand) { out.push(cand); }
        }
        out
    }
    let full_order = |cand: &[usize]| -> Vec<usize> {
        let mut out = cand.to_vec();
        for i in 0..nl {
            if !cand.contains(&i) { out.push(i); }
        }
        out
    };
    // phase75: 跨阶段试建去重, 首个成功 seed best
    let mut tried: Vec<Vec<usize>> = Vec::new();
    let all_idx: Vec<usize> = (0..nl).collect();
    tried.push(all_idx.clone());
    // phase83: 非救援候选最佳 (计数序迭代种子,
    // 函数确定, 救援不入种子)
    // phase84: 候选最佳序供前移精修起点
    let mut cand_best: Option<(usize, String,
                               Vec<usize>,
                               Vec<usize>)> = None;
    let first = attempt(&all_idx);
    if let Some((n, serial, _, counts)) = &first {
        cand_best = Some((*n, serial.clone(),
                          counts.clone(),
                          all_idx.clone()));
        if *n <= 64 {
            return format!("rpn:{}", serial);
        }
    }
    let mut best: Option<(usize, String)> = first
        .as_ref().map(|(n, s, _, _)| (*n, s.clone()));
    let mut essential: Option<Vec<usize>> =
        first.map(|(_, _, e, _)| e);
    if essential.is_none() {
        for cand in candidates(&all_idx).iter().skip(1) {
            let order = full_order(cand);
            if tried.contains(&order) { continue; }
            tried.push(order.clone());
            if let Some((n, serial, e, counts)) =
                attempt(&order) {
                if cand_best.as_ref().map_or(true,
                    |(cn, cs, _, _)| (n, &serial)
                        < (*cn, cs)) {
                    cand_best = Some((n, serial.clone(),
                                      counts,
                                      order.clone()));
                }
                if n == 0 {
                    return format!("rpn:{}", serial);
                }
                best = Some((n, serial));
                essential = Some(e);
                break;
            }
        }
    }
    if essential.is_none() {
        // phase80: 全候选超预算救援序 (清单 5 余面,
        // 与 Python/C 同口径)。救援序由化简规范串
        // 导出: 叶按基名在化简串首现位置排序 (未现
        // 殿后按叶序) 及逆序, 两序试建取 (节点数,
        // 序列化串) 最小 seed best 后走本质候选段。
        // 化简串相同的等价异形救援序相同不破既有
        // 合并; 仅全候选超预算触发, 既有规范形
        // 不变; 仍全超限回退化简, 永不误合并。
        let fallback = canon(&stack[0], false);
        // phase81 词界首现 + phase82 结构化扫描
        // (与 Python/C 同口径): 操作数起点最长叶
        // 整叶匹配并跳过, names 段内逗号后内嵌
        // 同形名不误认首现, 互为前缀叶名不被
        // 长名内嵌提前; 未现殿后按叶序
        let fb = fallback.as_bytes();
        let mut first_pos = vec![fallback.len() + 1; nl];
        let mut scan = 0;
        while scan < fallback.len() {
            let mut hit: Option<usize> = None;
            if scan == 0 || fb[scan - 1] == b'('
                || fb[scan - 1] == b',' {
                for (li, leaf) in leaves.iter().enumerate() {
                    let end = scan + leaf.len();
                    if fallback[scan..].starts_with(
                        leaf.as_str())
                        && (end == fallback.len()
                            || fb[end] == b','
                            || fb[end] == b')')
                        && hit.map_or(true, |h| {
                            leaf.len() > leaves[h].len()
                        }) {
                        hit = Some(li);
                    }
                }
            }
            match hit {
                Some(li) => {
                    if first_pos[li] > scan {
                        first_pos[li] = scan;
                    }
                    scan += leaves[li].len();
                }
                None => scan += 1,
            }
        }
        let mut rescue: Vec<usize> = (0..nl).collect();
        rescue.sort_by_key(|&li| (first_pos[li], li));
        let rev: Vec<usize> =
            rescue.iter().rev().cloned().collect();
        for order in [rescue, rev] {
            if tried.contains(&order) { continue; }
            tried.push(order.clone());
            if let Some((n, serial, e, _)) =
                attempt(&order) {
                if n == 0 {
                    return format!("rpn:{}", serial);
                }
                if essential.is_none() {
                    essential = Some(e);
                }
                if best.as_ref().map_or(true,
                    |(bn, bs)| (n, &serial) < (*bn, bs)) {
                    best = Some((n, serial));
                }
            }
        }
    }
    if let Some(essential) = essential {
        for cand in candidates(&essential) {
            let order = full_order(&cand);
            if tried.contains(&order) { continue; }
            tried.push(order.clone());
            if let Some((n, serial, _, counts)) =
                attempt(&order) {
                if cand_best.as_ref().map_or(true,
                    |(cn, cs, _, _)| (n, &serial)
                        < (*cn, cs)) {
                    cand_best = Some((n, serial.clone(),
                                      counts,
                                      order.clone()));
                }
                if best.as_ref().map_or(true,
                    |(bn, bs)| (n, &serial) < (*bn, bs)) {
                    best = Some((n, serial));
                }
            }
        }
        // phase83: 节点计数序迭代 (与 Python/C
        // 同口径)。候选最佳每叶节点数降序生成
        // 新序, 改善再迭代至多 4 轮; 仅 best 与
        // 候选最佳皆 >64 触发, 小形逐字不变
        if best.as_ref().map_or(false,
                |(bn, _)| *bn > 64)
            && cand_best.as_ref().map_or(false,
                |(cn, _, _, _)| *cn > 64) {
            // phase86: 计数序+前移交替 2 周期
            // (与 Python/C 同口径)。前移停在局部
            // 最优后以 cur 计数再播种计数序再
            // 前移; 种子函数确定, 救援不入种子
            // 不变, 试建每周期至多 4+24
            // phase87: 大面自适应追加周期 (与
            // Python/C 同口径)。2 周期后 cur
            // >512 才追加 1 周期, 前移 top-K
            // 6->8; cur 函数确定不破等价合并
            // phase88: 阈值下探 512->256 (与
            // Python/C 同口径)。18 例面节点
            // 6184->5996/试建 720->760, hard18
            // 342->174; 阈值 128 无额外收益、
            // 追加 2 周期/K=10 成本过高不取。
            // mux/big/小形逐字不变, 上界不变
            // phase89: K=10 大面限定触发 (与
            // Python/C 同口径)。18 例面节点
            // 4330->4008/试建 838->900, big
            // 342->326 共 58 次; K=10 无条件/
            // 限 >1024/K=12 与 interleave3/8
            // 种子扩面评估不取。cur 入口函数
            // 确定, 上界 110
            // phase90: K=10 触发阈值 512->320
            // (与 Python/C 同口径)。seed90
            // 18 例面节点 5218->4930/试建
            // 882->962, hard18 174->160 共
            // 90 次; 分档 K=12/K=11/K=9 中档/
            // 阈值 448/256 评估不取。cur 入口
            // 函数确定, 上界不变
            // phase91: 计数序双盆地 (与 Python/C
            // 同口径)。seed91 18 例面基线 2519
            // 节点/695 试建; 首盆地 best>256 才
            // 跑逆同数序盆地取小 (共享 tried) 为
            // 2335/816, big 326->154 共 113 次;
            // 无条件/阈值 128/192/320 与逆盆地
            // 截周期评估不取。best 入口函数确定,
            // 上界 214; mux/hard/小形逐字不变
            // phase92: 奇偶第三盆地 (与 Python/C
            // 同口径)。同数序 (li%2, li), 双盆地
            // 后 best>320 才跑取小 (共享 tried):
            // seed92 面 3335->3223 节点/934->1005
            // 试建, seed93 面 3453->3345/1176->
            // 1262, seed91 面不变; 哈希盆地/阈值
            // 256 评估不取。best 入口函数确定,
            // 上界 318; mux/hard/big/小形不变
            // phase93: mod3 第四盆地 (与 Python/C
            // 同口径)。同数序 (li%3, li), 三盆地
            // 后 best>448 才跑取小 (共享 tried):
            // seed93 面 5619->5371 节点/1539->
            // 1701 试建, seed94 面 6365->6255/
            // 1381->1508; 阈值 320/mod4/哈希
            // 评估不取。best 入口函数确定,
            // 上界 422; mux/hard/big/小形不变
            // phase94: 五盆地评估不落地 (与
            // Python/C 同口径)。mod4/哈希第五
            // 盆地 seed94/95 两面节点零收益
            // (5538/5515 不变, 试建 +50/+2),
            // 上界 422 维持, 四盆地口径不变
            // phase95: Rust 单测/新种子大面
            // 高负载未完成, 盆地维持收口
            // phase96: seed97 pair18 36/6、
            // dnf14 271/93, seed98 pair18
            // 36/6, 四盆地口径不变
            // phase97: seed99 pair18 298/96、
            // dnf14 301/100, seed100 pair18
            // 354/91, 四盆地口径不变
            // phase98: seed101 pair18 710/75
            // (第四盆地仍远离最优 36)、dnf14
            // 304/71, seed102 pair18 234/55,
            // 四盆地口径不变
            // phase99: seed103 pair18 408/138、
            // dnf14 334/91, seed104 pair18
            // 374/101, 四盆地口径不变
            // phase100: seed105 pair18 374/138、
            // dnf14 389/88, seed106 pair18
            // 274/106, 四盆地口径不变
            // phase101: seed107 pair18 916/152、
            // dnf14 295/193, seed108 pair18
            // 276/116, 四盆地口径不变
            // phase102: seed109 pair18 442/130、
            // dnf14 230/54, seed110 pair18
            // 36/6 最优形, 四盆地口径不变
            // phase103: seed111 pair18 494/236、
            // dnf14 168/56, seed112 pair18
            // 36/6 最优形, 四盆地口径不变
            // phase104: seed113 pair18 334/157、
            // dnf14 401/117, seed114 pair18
            // 378/105, 四盆地口径不变
            // phase105: seed115 pair18 36/6
            // 最优形、dnf14 199/36, seed116
            // pair18 214/89, 四盆地口径不变
            // phase106: seed117 pair18 190/21、
            // dnf14 440/160, seed118 pair18
            // 262/109, 四盆地口径不变
            // phase107: seed119 pair18 36/6
            // 最优形、dnf14 264/114, seed120
            // pair18 702/114, 四盆地口径不变
            // phase108: seed121 pair18 36/6
            // 最优形、dnf14 372/95, seed122
            // pair18 374/144, 四盆地口径不变
            // phase109: seed123 pair18 156/71、
            // dnf14 220/64, seed124 pair18
            // 342/118, 四盆地口径不变
            // phase110: seed125 pair18 302/124、
            // dnf14 249/178, seed126 pair18
            // 36/6 最优形, 四盆地口径不变
            // phase111: seed127 pair18 550/137、
            // dnf14 97/56, seed128 pair18
            // 390/66, 四盆地口径不变
            // phase112: seed129 pair18 306/112、
            // dnf14 716/72, seed130 pair18
            // 162/53, 四盆地口径不变
            // phase113: seed131 pair18 210/154、
            // dnf14 172/51, seed132 pair18
            // 36/6 最优形, 四盆地口径不变
            // phase114: seed133 pair18 36/6
            // 最优形、dnf14 285/87, seed134
            // pair18 36/6 最优形, 四盆地
            // 口径不变
            // phase115: seed135 pair18 314/68、
            // dnf14 254/87, seed136 pair18
            // 686/139, 四盆地口径不变
            // phase116: seed137 pair18 36/6
            // 最优形、dnf14 257/100, seed138
            // pair18 36/6 最优形, 四盆地
            // 口径不变
            // phase117: seed139 pair18 36/6
            // 最优形、dnf14 224/72, seed140
            // pair18 302/113, 四盆地口径
            // 不变
            // phase118: seed141 pair18 36/6
            // 最优形、dnf14 148/48, seed142
            // pair18 214/50, 四盆地口径
            // 不变
            // phase119: seed143 pair18 286/142、
            // dnf14 223/43, seed144 pair18
            // 36/6 最优形, 四盆地口径
            // 不变
            // phase120: seed145 pair18 318/122、
            // dnf14 552/121, seed146 pair18
            // 410/95, 四盆地口径不变
            // phase121: seed147 pair18 194/89、
            // dnf14 156/32, seed148 pair18
            // 246/118, 四盆地口径不变
            // phase122: seed149 pair18 282/113、
            // dnf14 170/30, seed150 pair18
            // 200/170, 四盆地口径不变
            // phase123: seed151 pair18 36/6
            // 最优形、dnf14 228/67, seed152
            // pair18 258/99, 四盆地口径不变
            // phase124: seed153 pair18 36/6
            // 最优形、dnf14 238/72, seed154
            // pair18 36/6 最优形, 四盆地
            // 口径不变
            // phase125: seed155 pair18 242/96、
            // dnf14 302/99, seed156 pair18
            // 350/165, 四盆地口径不变
            // phase126: seed157 pair18 274/101、
            // dnf14 267/102, seed158 pair18
            // 36/6 最优形, 四盆地口径不变
            // phase127: seed159 pair18 270/108、
            // dnf14 192/90, seed160 pair18
            // 36/6 最优形, 四盆地口径不变
            // phase128: seed161 pair18 208/36、
            // dnf14 248/83, seed162 pair18
            // 36/6 最优形, 四盆地口径不变
            // phase129: seed163 pair18 528/113、
            // dnf14 302/127, seed164 pair18
            // 36/6 最优形, 四盆地口径不变
            // phase130: seed165 pair18 226/141、
            // dnf14 228/257, seed166 pair18
            // 36/6 最优形, 四盆地口径不变
            // phase131: seed167 pair18 182/117、
            // dnf14 234/54, seed168 pair18
            // 542/86, 四盆地口径不变
            // phase132: seed169 pair18 264/77、
            // dnf14 187/55, seed170 pair18
            // 562/48, 四盆地口径不变
            // phase133: seed171 pair18 220/65、
            // dnf14 216/26, seed172 pair18
            // 36/6 最优形, 四盆地口径不变
            // phase134: seed173 pair18 438/72、
            // dnf14 297/68, seed174 pair18
            // 36/6 最优形, 四盆地口径不变
            // phase135: seed175 pair18 36/6
            // 最优形、dnf14 608/87, seed176
            // pair18 462/100, 四盆地口径不变
            // phase136: seed177 pair18 286/132、
            // dnf14 302/115, seed178 pair18
            // 240/91, 四盆地口径不变
            // phase137: seed179 pair18 222/62、
            // dnf14 302/105, seed180 pair18
            // 342/130, 四盆地口径不变
            // phase138: seed181 pair18 256/161、
            // dnf14 227/79, seed182 pair18
            // 330/203, 四盆地口径不变
            // phase139: seed183 pair18 670/40、
            // dnf14 319/99, seed184 pair18
            // 490/209, 四盆地口径不变
            // phase140: seed185 pair18 36/6、
            // dnf14 304/105, seed186 pair18
            // 188/79, 四盆地口径不变
            // phase141: seed187 pair18 250/169、
            // dnf14 149/37, seed188 pair18
            // 258/43, 四盆地口径不变
            // phase142: seed189 pair18 1186/48、
            // dnf14 705/94, seed190 pair18
            // 430/76, 四盆地口径不变
            // phase143: seed191 pair18 262/62、
            // dnf14 165/71, seed192 pair18
            // 1006/117, 四盆地口径不变
            // phase144: seed193 pair18 36/6、
            // dnf14 266/62, seed194 pair18
            // 178/78, 四盆地口径不变
            // phase145: seed195 pair18 208/42、
            // dnf14 254/140, seed196 pair18
            // 36/6, 四盆地口径不变
            // phase146: seed197 pair18 486/190、
            // dnf14 132/26, seed198 pair18
            // 36/6, 四盆地口径不变
            // phase147: seed199 pair18 422/104、
            // dnf14 326/124, seed200 pair18
            // 422/134, 四盆地口径不变
            // phase148: seed201 pair18 442/83、
            // dnf14 115/55, seed202 pair18
            // 226/49, 四盆地口径不变
            // phase149: seed203 pair18 358/110、
            // dnf14 258/156, seed204 pair18
            // 362/103, 四盆地口径不变
            // phase150: seed205 pair18 370/154、
            // dnf14 325/270, seed206 pair18
            // 156/85, 四盆地口径不变
            // phase151: seed207 pair18 250/48、
            // dnf14 377/113, seed208 pair18
            // 398/130, 四盆地口径不变
            // phase152: seed209 pair18 210/174、
            // dnf14 278/57, seed210 pair18
            // 374/85, 四盆地口径不变
            // phase153: seed211 pair18 320/62、
            // dnf14 429/91, seed212 pair18
            // 36/6, 四盆地口径不变
            // phase154: seed213 pair18 238/95、
            // dnf14 326/100, seed214 pair18
            // 1150/135, 四盆地口径不变
            // phase155: seed215 pair18 414/82、
            // dnf14 262/93, seed216 pair18
            // 376/142, 四盆地口径不变
            // phase156: seed217 pair18 36/6、
            // dnf14 195/49, seed218 pair18
            // 438/81, 四盆地口径不变
            // phase157: seed219 pair18 36/6、
            // dnf14 390/119, seed220 pair18
            // 310/125, 四盆地口径不变
            // phase158: seed221 pair18 228/70、
            // dnf14 275/38, seed222 pair18
            // 350/90, 四盆地口径不变
            // phase159: seed223 pair18 430/71、
            // dnf14 264/163, seed224 pair18
            // 244/47, 四盆地口径不变
            // phase160: seed225 pair18 422/121、
            // dnf14 290/106, seed226 pair18
            // 306/121, 四盆地口径不变
            // phase161: seed227 pair18 482/176、
            // dnf14 318/71, seed228 pair18
            // 36/6, 四盆地口径不变
            // phase162: seed229 pair18 298/135、
            // dnf14 314/80, seed230 pair18
            // 278/118, 四盆地口径不变
            // phase163: seed231 pair18 304/73、
            // dnf14 163/55, seed232 pair18
            // 234/48, 四盆地口径不变
            // phase164: seed233 pair18 558/90、
            // dnf14 355/94, seed234 pair18
            // 444/130, 四盆地口径不变
            // phase165: seed235 pair18 394/145、
            // dnf14 187/49, seed236 pair18
            // 36/6, 四盆地口径不变
            // phase166: seed237 pair18 358/133、
            // dnf14 450/131, seed238 pair18
            // 414/78, 四盆地口径不变
            // phase167: seed239 pair18 290/176、
            // dnf14 156/96, seed240 pair18
            // 1054/65, 四盆地口径不变
            // phase168: seed241 pair18 574/120、
            // dnf14 161/77, seed242 pair18
            // 246/83, 四盆地口径不变
            // phase169: seed243 pair18 36/6、
            // dnf14 204/43, seed244 pair18
            // 430/92, 四盆地口径不变
            // phase170: seed245 pair18 148/70、
            // dnf14 186/51, seed246 pair18
            // 254/96, 四盆地口径不变
            // phase171: seed247 pair18 298/93、
            // dnf14 91/24, seed248 pair18
            // 798/116, 四盆地口径不变
            // phase172: seed249 pair18 36/6、
            // dnf14 252/55, seed250 pair18
            // 100/56, 四盆地口径不变
            // phase173: seed251 pair18 226/59、
            // dnf14 216/37, seed252 pair18
            // 222/70, 四盆地口径不变
            // phase174: seed253 pair18 36/6、
            // dnf14 126/55, seed254 pair18
            // 286/90, 四盆地口径不变
            // phase175: seed255 pair18 310/151、
            // dnf14 264/163, seed256 pair18
            // 362/106, 四盆地口径不变
            // phase176: seed257 pair18 36/6、
            // dnf14 208/54, seed258 pair18
            // 822/51, 四盆地口径不变
            // phase177: seed259 pair18 450/233、
            // dnf14 522/89, seed260 pair18
            // 366/139, 四盆地口径不变
            // phase178: seed261 pair18 710/77、
            // dnf14 348/102, seed262 pair18
            // 36/6, 四盆地口径不变
            // phase179: seed263 pair18 488/109、
            // dnf14 433/58, seed264 pair18
            // 262/122, 四盆地口径不变
            // phase180: seed265 pair18 750/101、
            // dnf14 262/94, seed266 pair18
            // 240/77, 四盆地口径不变
            // phase181: seed267 pair18 550/122、
            // dnf14 210/121, seed268 pair18
            // 36/6, 四盆地口径不变
            // phase182: seed269 pair18 294/157、
            // dnf14 171/31, seed270 pair18
            // 582/105, 四盆地口径不变
            // phase183: seed271 pair18 510/127、
            // dnf14 137/33, seed272 pair18
            // 290/160, 四盆地口径不变
            // phase184: seed273 pair18 198/72、
            // dnf14 228/56, seed274 pair18
            // 36/6, 四盆地口径不变
            // phase185: seed275 pair18 266/106、
            // dnf14 249/54, seed276 pair18
            // 36/6, 四盆地口径不变
            // phase186: seed277 pair18 382/78、
            // dnf14 106/39, seed278 pair18
            // 554/103, 四盆地口径不变
            // phase187: seed279 pair18 510/82、
            // dnf14 214/36, seed280 pair18
            // 256/43, 四盆地口径不变
            // phase188: seed281 pair18 272/94、
            // dnf14 264/94, seed282 pair18
            // 286/99, 四盆地口径不变
            // phase189: seed283 pair18 322/157、
            // dnf14 209/96, seed284 pair18
            // 426/129, 四盆地口径不变
            // phase190: seed285 pair18 324/152、
            // dnf14 259/93, seed286 pair18
            // 36/6, 四盆地口径不变
            // phase191: seed287 pair18 214/54、
            // dnf14 175/42, seed288 pair18
            // 36/6, 四盆地口径不变
            // phase192: seed289 pair18 36/6、
            // dnf14 291/118, seed290 pair18
            // 282/93, 四盆地口径不变
            // phase193: seed291 pair18 1182/64、
            // dnf14 230/64, seed292 pair18
            // 542/64, 四盆地口径不变
            // phase194: seed293 pair18 576/88、
            // dnf14 237/42, seed294 pair18
            // 250/97, 四盆地口径不变
            // phase195: seed295 pair18 290/139、
            // dnf14 413/112, seed296 pair18
            // 262/89, 四盆地口径不变
            // phase196: seed297 pair18 36/6、
            // dnf14 194/55, seed298 pair18
            // 350/87, 四盆地口径不变
            // phase197: seed299 pair18 36/6、
            // dnf14 253/31, seed300 pair18
            // 36/6, 四盆地口径不变
            // phase198: seed301 pair18 514/109、
            // dnf14 291/156, seed302 pair18
            // 422/168, 四盆地口径不变
            // phase199: seed303 pair18 212/121、
            // dnf14 304/63, seed304 pair18
            // 242/55, 四盆地口径不变
            // phase200: seed305 pair18 580/94、
            // dnf14 383/97, seed306 pair18
            // 262/113, 四盆地口径不变
            // phase201: seed307 pair18 36/6、
            // dnf14 246/37, seed308 pair18
            // 494/152, 四盆地口径不变
            // phase202: seed309 pair18 438/122、
            // dnf14 370/202, seed310 pair18
            // 294/191, 四盆地口径不变
            // phase203: seed311 pair18 36/6、
            // dnf14 188/87, seed312 pair18
            // 36/6, 四盆地口径不变
            // phase204: seed313 pair18 410/119、
            // dnf14 183/96, seed314 pair18
            // 486/48, 四盆地口径不变
            // phase205: seed315 pair18 346/122、
            // dnf14 216/31, seed316 pair18
            // 192/64, 四盆地口径不变
            // phase206: seed317 pair18 406/136、
            // dnf14 135/33, seed318 pair18
            // 266/110, 四盆地口径不变
            // phase207: seed319 pair18 378/122、
            // dnf14 205/42, seed320 pair18
            // 350/131, 四盆地口径不变
            // phase208: seed321 pair18 294/124、
            // dnf14 177/116, seed322 pair18
            // 314/124, 四盆地口径不变
            // phase209: seed323 pair18 238/55、
            // dnf14 207/144, seed324 pair18
            // 672/103, 四盆地口径不变
            // phase210: seed325 pair18 230/52、
            // dnf14 133/56, seed326 pair18
            // 36/6, 四盆地口径不变
            // phase211: seed327 pair18 36/6、
            // dnf14 305/76, seed328 pair18
            // 472/81, 四盆地口径不变
            // phase212: seed329 pair18 36/6、
            // dnf14 262/114, seed330 pair18
            // 798/98, 四盆地口径不变
            // phase213: seed331 pair18 36/6、
            // dnf14 383/103, seed332 pair18
            // 334/96, 四盆地口径不变
            // phase214: seed333 pair18 36/6、
            // dnf14 483/286, seed334 pair18
            // 258/88, 四盆地口径不变
            // phase215: seed335 pair18 354/93、
            // dnf14 194/46, seed336 pair18
            // 566/94, 四盆地口径不变
            // phase216: seed337 pair18 342/105、
            // dnf14 256/41, seed338 pair18
            // 182/50, 四盆地口径不变
            // phase217: seed339 pair18 36/6、
            // dnf14 199/84, seed340 pair18
            // 394/142, 四盆地口径不变
            // phase218: seed341 pair18 36/6、
            // dnf14 270/132, seed342 pair18
            // 216/49, 四盆地口径不变
            // phase219: seed343 pair18 344/126、
            // dnf14 192/46, seed344 pair18
            // 286/121, 四盆地口径不变
            // phase220: seed345 pair18 36/6、
            // dnf14 200/54, seed346 pair18
            // 480/60, 四盆地口径不变
            // phase221: seed347 pair18 36/6、
            // dnf14 325/94, seed348 pair18
            // 36/6, 四盆地口径不变
            // phase222: seed349 pair18 266/113、
            // dnf14 239/55, seed350 pair18
            // 36/6, 四盆地口径不变
            // phase223: seed351 pair18 226/70、
            // dnf14 242/164, seed352 pair18
            // 36/6, 四盆地口径不变
            // phase224: seed353 pair18 358/121、
            // dnf14 234/54, seed354 pair18
            // 286/95, 四盆地口径不变
            // phase225: seed355 pair18 258/231、
            // dnf14 440/240, seed356 pair18
            // 308/106, 四盆地口径不变
            // phase226: seed357 pair18 318/128、
            // dnf14 130/31, seed358 pair18
            // 486/41, 四盆地口径不变
            // phase227: seed359 pair18 330/104、
            // dnf14 336/88, seed360 pair18
            // 468/98, 四盆地口径不变
            // phase228: seed361 pair18 36/6、
            // dnf14 250/130, seed362 pair18
            // 230/98, 四盆地口径不变
            // phase229: seed363 pair18 258/135、
            // dnf14 276/119, seed364 pair18
            // 498/91, 四盆地口径不变
            // phase230: seed365 pair18 582/119、
            // dnf14 222/182, seed366 pair18
            // 312/113, 四盆地口径不变
            // phase231: seed367 pair18 36/6、
            // dnf14 202/133, seed368 pair18
            // 36/6, 四盆地口径不变
            // phase232: seed369 pair18 738/105、
            // dnf14 235/95, seed370 pair18
            // 210/101, 四盆地口径不变
            // phase233: seed371 pair18 534/110、
            // dnf14 232/90, seed372 pair18
            // 36/6, 四盆地口径不变
            // phase234: seed373 pair18 36/6、
            // dnf14 250/80, seed374 pair18
            // 342/92, 四盆地口径不变
            // phase235: seed375 pair18 226/80、
            // dnf14 282/141, seed376 pair18
            // 386/138, 四盆地口径不变
            // phase236: seed377 pair18 698/111、
            // dnf14 602/85, seed378 pair18
            // 486/67, 四盆地口径不变
            // phase237: seed379 pair18 370/140、
            // dnf14 244/54, seed380 pair18
            // 230/79, 四盆地口径不变
            // phase238: seed381 pair18 286/115、
            // dnf14 232/31, seed382 pair18
            // 662/123, 四盆地口径不变
            // phase239: seed383 pair18 272/147、
            // dnf14 402/95, seed384 pair18
            // 834/118, 四盆地口径不变
            // phase240: seed385 pair18 244/71、
            // dnf14 230/48, seed386 pair18
            // 36/6 达最优形, 四盆地口径不变
            // phase241: seed387 pair18 36/6、
            // dnf14 122/55, seed388 pair18
            // 36/6 双达最优形, 四盆地口径不变
            // phase242: seed389 pair18 332/131、
            // dnf14 276/119, seed390 pair18
            // 366/115, 四盆地口径不变
            // phase243: seed391 pair18 36/6、
            // dnf14 368/84, seed392 pair18
            // 36/6 双达最优形, 四盆地口径不变
            // phase244: seed393 pair18 478/135、
            // dnf14 299/98, seed394 pair18
            // 598/67 双远离最优形, 四盆地口径不变
            // phase245: seed395 pair18 1190/99、
            // dnf14 229/85, seed396 pair18
            // 314/87 双远离最优形, 四盆地口径不变
            // phase246: seed397 pair18 218/54、
            // dnf14 241/101, seed398 pair18
            // 350/192 双远离最优形, 四盆地口径不变
            // phase247: seed399 pair18 188/110、
            // dnf14 235/129, seed400 pair18
            // 208/54 双远离最优形, 四盆地口径不变
            // phase248: seed401 pair18 36/6 达最优形、
            // dnf14 248/77, seed402 pair18
            // 292/73 一达一远, 四盆地口径不变
            // phase249: seed403 pair18 130/152、
            // dnf14 755/90, seed404 pair18
            // 204/44 双远离最优形, 四盆地口径不变
            // phase250: seed405 pair18 36/6 达最优形、
            // dnf14 324/239, seed406 pair18
            // 370/157 一达一远, 四盆地口径不变
            // phase251: seed407 pair18 36/6 达最优形、
            // dnf14 344/113, seed408 pair18
            // 36/6 双达最优形, 四盆地口径不变
            // phase252: seed409 pair18 36/6 达最优形、
            // dnf14 182/71, seed410 pair18
            // 36/6 双达最优形, 四盆地口径不变
            // phase253: seed411 pair18 36/6 达最优形、
            // dnf14 206/56, seed412 pair18
            // 214/77 一达一远, 四盆地口径不变
            // phase254: seed413 pair18 242/83、
            // dnf14 109/56, seed414 pair18
            // 240/120 双远离最优形, 四盆地口径不变
            // phase255: seed415 pair18 378/88、
            // dnf14 389/140, seed416 pair18
            // 36/6 一远一达最优形, 四盆地口径不变
            // phase256: seed417 pair18 36/6、
            // dnf14 169/87, seed418 pair18
            // 198/135 一达一远, 四盆地口径不变
            // phase257: seed419 pair18 250/54、
            // dnf14 367/95, seed420 pair18
            // 36/6 一远一达, 四盆地口径不变
            // phase258: seed421 pair18 390/85、
            // dnf14 197/54, seed422 pair18
            // 316/110 双远离, 四盆地口径不变
            // phase259: seed423 pair18 292/97、
            // dnf14 313/87, seed424 pair18
            // 294/92 双远离, 四盆地口径不变
            // phase260: seed425 pair18 36/6、
            // dnf14 200/25, seed426 pair18
            // 342/85 一达一远, 四盆地口径不变
            // phase261: seed427 pair18 258/144、
            // dnf14 247/54, seed428 pair18
            // 36/6 一远一达, 四盆地口径不变
            // phase262: seed429 pair18 386/153、
            // dnf14 120/55, seed430 pair18
            // 464/90 双远离, 四盆地口径不变
            // phase263: seed431 pair18 254/58、
            // dnf14 438/71, seed432 pair18
            // 340/132 双远离, 四盆地口径不变
            // phase264: seed433 pair18 294/103、
            // dnf14 186/43, seed434 pair18
            // 366/72 双远离, 四盆地口径不变
            // phase265: seed435 pair18 218/87、
            // dnf14 222/21, seed436 pair18
            // 36/6 一远一达, 四盆地口径不变
            // phase266: seed437 pair18 200/114、
            // dnf14 217/49, seed438 pair18
            // 292/109 双远离, 四盆地口径不变
            // phase267: seed439 pair18 486/134、
            // dnf14 351/38, seed440 pair18
            // 244/89 双远离, 四盆地口径不变
            // phase268: seed441 pair18 288/124、
            // dnf14 214/38, seed442 pair18
            // 390/133 双远离, 四盆地口径不变
            // phase269: seed443 pair18 36/6、
            // dnf14 316/102, seed444 pair18
            // 36/6 双达最优, 四盆地口径不变
            // phase270: seed445 pair18 366/178、
            // dnf14 83/39, seed446 pair18
            // 386/223 双远离, 四盆地口径不变
            // phase271: seed447 pair18 306/133、
            // dnf14 392/119, seed448 pair18
            // 430/115 双远离, 四盆地口径不变
            // phase272: seed449 pair18 502/48、
            // dnf14 256/70, seed450 pair18
            // 218/83 双远离, 四盆地口径不变
            // phase273: seed451 pair18 1218/141、
            // dnf14 494/120, seed452 pair18
            // 278/78 双远离, 四盆地口径不变
            // phase274: seed453 pair18 228/50、
            // dnf14 255/36, seed454 pair18
            // 36/6 一远一达, 四盆地口径不变
            // phase275: seed455 pair18 36/6、
            // dnf14 350/227, seed456 pair18
            // 320/110 一达一远, 四盆地口径不变
            // phase276: seed457 pair18 148/79、
            // dnf14 177/128, seed458 pair18
            // 36/6 一远一达, 四盆地口径不变
            // phase277: seed459 pair18 212/78、
            // dnf14 259/151, seed460 pair18
            // 398/96 双远离, 四盆地口径不变
            // phase278: seed461 pair18 516/240、
            // dnf14 213/42, seed462 pair18
            // 386/127 双远离, 四盆地口径不变
            // phase279: seed463 pair18 310/131、
            // dnf14 224/232, seed464 pair18
            // 362/101 双远离, 四盆地口径不变
            // phase280: seed465 pair18 204/84、
            // dnf14 244/126, seed466 pair18
            // 504/264 双远离, 四盆地口径不变
            // phase281: seed467 pair18 36/6 达最优、
            // dnf14 193/76, seed468 pair18
            // 238/150 一达一远, 四盆地口径不变
            // phase282: seed469 pair18 36/6 达最优、
            // dnf14 172/31, seed470 pair18
            // 218/55 一达一远, 四盆地口径不变
            // phase283: seed471 pair18 36/6 达最优、
            // dnf14 174/33, seed472 pair18
            // 36/6 双达, 四盆地口径不变
            // phase284: seed473 pair18 374/88、
            // dnf14 231/25, seed474 pair18
            // 36/6 一远一达, 四盆地口径不变
            // phase285: seed475 pair18 188/72、
            // dnf14 594/90, seed476 pair18
            // 408/125 双远离, 四盆地口径不变
            // phase286: seed477 pair18 546/65、
            // dnf14 323/100, seed478 pair18
            // 318/89 双远离, 四盆地口径不变
            // phase287: seed479 pair18 420/172、
            // dnf14 310/112, seed480 pair18
            // 386/93 双远离, 四盆地口径不变
            // phase288: seed481 pair18 36/6 达最优形、
            // dnf14 281/86, seed482 pair18
            // 340/113 一达一远, 四盆地口径不变
            // phase289: seed483 pair18 36/6 达最优形、
            // dnf14 438/203, seed484 pair18
            // 284/138 一达一远, 四盆地口径不变
            // phase290: seed485 pair18 188/119、
            // dnf14 539/96, seed486 pair18
            // 514/184 双远离, 四盆地口径不变
            // phase291: seed487 pair18 462/188、
            // dnf14 319/145, seed488 pair18
            // 396/128 双远离, 四盆地口径不变
            // phase292: seed489 pair18 424/102、
            // dnf14 180/69, seed490 pair18
            // 318/130 双远离, 四盆地口径不变
            // phase293: seed491 pair18 232/54、
            // dnf14 152/59, seed492 pair18
            // 366/81 双远离, 四盆地口径不变
            // phase294: seed493 pair18 36/6、
            // dnf14 159/55, seed494 pair18
            // 246/150 一达一远, 四盆地口径不变
            // phase295: seed495 pair18 258/81、
            // dnf14 294/102, seed496 pair18
            // 36/6 一远一达, 四盆地口径不变
            // phase296: seed497 pair18 166/50、
            // dnf14 203/54, seed498 pair18
            // 306/105 双远离, 四盆地口径不变
            // phase297: seed499 pair18 36/6、
            // dnf14 209/25, seed500 pair18
            // 226/77 一达一远, 四盆地口径不变
            // phase298: seed501 pair18 330/134、
            // dnf14 312/33, seed502 pair18
            // 370/91 双远离, 四盆地口径不变
            // phase299: seed503 pair18 218/67、
            // dnf14 270/88, seed504 pair18
            // 300/105 双远离, 四盆地口径不变
            // phase300: seed505 pair18 36/6、
            // dnf14 329/88, seed506 pair18
            // 408/111 一达一远, 四盆地口径不变
            // phase301: seed507 pair18 334/61、
            // dnf14 184/31, seed508 pair18
            // 180/97 双远离, 四盆地口径不变
            // phase302: seed509 pair18 36/6、
            // dnf14 233/27, seed510 pair18
            // 182/161 一达一远, 四盆地口径不变
            // phase303: seed511 pair18 268/61、
            // dnf14 181/67, seed512 pair18
            // 878/45 双远离, 四盆地口径不变
            // phase304: seed513 pair18 228/70、
            // dnf14 363/95, seed514 pair18
            // 302/100 双远离, 四盆地口径不变
            // phase305: seed515 pair18 238/87、
            // dnf14 366/113, seed516 pair18
            // 428/92 双远离, 四盆地口径不变
            // phase306: seed517 pair18 36/6、
            // dnf14 289/88, seed518 pair18
            // 190/64 一达一远, 四盆地口径不变
            // phase307: seed519 pair18 262/94、
            // dnf14 334/81, seed520 pair18
            // 402/91 双远离, 四盆地口径不变
            // phase308: seed521 pair18 36/6、
            // dnf14 239/74, seed522 pair18
            // 36/6 双达, 四盆地口径不变
            // phase309: seed523 pair18 36/6、
            // dnf14 176/76, seed524 pair18
            // 36/6 双达, 四盆地口径不变
            // phase310: seed525 pair18 382/102、
            // dnf14 234/85, seed526 pair18
            // 264/94 双远离, 四盆地口径不变
            // phase311: seed527 pair18 198/145、
            // dnf14 586/96, seed528 pair18
            // 256/164 双远离, 四盆地口径不变
            // phase312: seed529 pair18 454/92、
            // dnf14 409/95, seed530 pair18
            // 36/6 一远一达, 四盆地口径不变
            // phase313: seed531 pair18 36/6、
            // dnf14 513/131, seed532 pair18
            // 1406/48 一达一远, 四盆地口径不变
            // phase314: seed533 pair18 36/6、
            // dnf14 292/80, seed534 pair18
            // 254/103 一达一远, 四盆地口径不变
            // phase315: seed535 pair18 36/6、
            // dnf14 193/75, seed536 pair18
            // 330/130 一达一远, 四盆地口径不变
            // phase316: seed537 pair18 202/54、
            // dnf14 125/56, seed538 pair18
            // 224/74 双远离, 四盆地口径不变
            // phase317: seed539 pair18 124/59、
            // dnf14 874/29, seed540 pair18
            // 582/107 双远离, 四盆地口径不变
            // phase318: seed541 pair18 284/101、
            // dnf14 504/77, seed542 pair18
            // 646/67 双远离, 四盆地口径不变
            // phase319: seed543 pair18 654/103、
            // dnf14 247/189, seed544 pair18
            // 36/6 一远一达, 四盆地口径不变
            // phase320: seed545 pair18 830/48、
            // dnf14 281/123, seed546 pair18
            // 592/81 双远离, 四盆地口径不变
            // phase321: seed547 pair18 142/95、
            // dnf14 255/24, seed548 pair18
            // 514/87 双远离, 四盆地口径不变
            // phase322: seed549 pair18 386/141、
            // dnf14 439/53, seed550 pair18
            // 258/120 双远离, 四盆地口径不变
            // phase323: seed551 pair18 210/30、
            // dnf14 314/130, seed552 pair18
            // 1010/101 双远离, 四盆地口径不变
            // phase324: seed553 pair18 36/6 达最优、
            // dnf14 242/30, seed554 pair18
            // 566/126 一达一远, 四盆地口径不变
            // phase325: seed555 pair18 218/72 远离、
            // dnf14 250/55, seed556 pair18
            // 36/6 一远一达, 四盆地口径不变
            // phase326: seed557 pair18 390/112 远离、
            // dnf14 188/54, seed558 pair18
            // 36/6 一远一达, 四盆地口径不变
            // phase327: seed559 pair18 350/179 远离、
            // dnf14 299/73, seed560 pair18
            // 222/65 双远离, 四盆地口径不变
            for dir in [1i64, -1, 3, 4] {
            if dir == -1 && best.as_ref().map_or(true,
                    |(bn, _)| *bn <= 256) { break; }
            if dir == 3 && best.as_ref().map_or(true,
                    |(bn, _)| *bn <= 320) { break; }
            if dir == 4 && best.as_ref().map_or(true,
                    |(bn, _)| *bn <= 448) { break; }
            let (mut cur_n, mut cur_serial,
                 mut cur_counts, mut cur_order) =
                cand_best.clone().unwrap();
            for _cycle in 0..3 {
            let topk = if _cycle < 2 { 6 }
                else if cur_n > 320 { 10 }
                else { 8 };
            if _cycle >= 2 && cur_n <= 256 { break; }
            for _ in 0..4 {
                let mut order = essential.clone();
                order.sort_by_key(|&li| {
                    (std::cmp::Reverse(cur_counts[li]),
                     match dir {
                         1 => (li as i64, 0),
                         -1 => (-(li as i64), 0),
                         3 => ((li % 2) as i64,
                               li as i64),
                         _ => ((li % 3) as i64,
                               li as i64),
                     })
                });
                for i in 0..nl {
                    if !essential.contains(&i) {
                        order.push(i);
                    }
                }
                if tried.contains(&order) { break; }
                tried.push(order.clone());
                match attempt(&order) {
                    Some((n, serial, _, counts))
                        if (n, &serial)
                            < (cur_n, &cur_serial) => {
                        cur_n = n;
                        cur_serial = serial.clone();
                        cur_counts = counts;
                        cur_order = order.clone();
                        if best.as_ref().map_or(true,
                            |(bn, bs)| (n, &serial)
                                < (*bn, bs)) {
                            best = Some((n, serial));
                        }
                    }
                    _ => break,
                }
            }
            // phase84/85: 前移精修 (与 Python/C
            // 同口径)。每轮计数最高 6 叶各前移
            // 至序首试建, 节点严格改善最佳者
            // 续轮, 至多 4 轮; 种子函数确定,
            // 救援不入种子不变
            for _ in 0..4 {
                let mut top = essential.clone();
                top.sort_by_key(|&li| {
                    (std::cmp::Reverse(cur_counts[li]),
                     match dir {
                         1 => (li as i64, 0),
                         -1 => (-(li as i64), 0),
                         3 => ((li % 2) as i64,
                               li as i64),
                         _ => ((li % 3) as i64,
                               li as i64),
                     })
                });
                top.truncate(topk);
                let mut pick: Option<(usize, String,
                                      Vec<usize>,
                                      Vec<usize>)> = None;
                for li in top {
                    if cur_order[0] == li { continue; }
                    let mut order = vec![li];
                    order.extend(cur_order.iter()
                        .cloned().filter(|&i| i != li));
                    if tried.contains(&order) {
                        continue;
                    }
                    tried.push(order.clone());
                    if let Some((n, serial, _,
                                 counts)) =
                        attempt(&order) {
                        if n < cur_n
                            && pick.as_ref().map_or(
                                true, |(pn, ps, _, _)|
                                (n, &serial)
                                    < (*pn, ps)) {
                            pick = Some((n, serial,
                                         counts, order));
                        }
                    }
                }
                match pick {
                    Some((n, serial, counts,
                          order)) => {
                        cur_n = n;
                        cur_serial = serial.clone();
                        cur_counts = counts;
                        cur_order = order;
                        if best.as_ref().map_or(true,
                            |(bn, bs)| (n, &serial)
                                < (*bn, bs)) {
                            best = Some((n, serial));
                        }
                    }
                    None => break,
                }
            }
            } // phase86 交替周期
            let _ = &cur_serial;
            } // phase92 三盆地
        }
        if let Some((_, serial)) = best {
            return format!("rpn:{}", serial);
        }
    }
    format!("rpn:{}", canon(&stack[0], false))
}

/// phase38/39 (清单 6): registry 语义面加载期对账。
/// phase54/55 (清单 6): registry 语义重复登记对账键,
/// 与 Python registry_semantic_key / C
/// uk_registry_semantic_dup_check 同口径: kind5 level
/// (sens 序 + category 集展开) / kind6 range (两端
/// level 语义, b 空 = 高端同低端) / kind9/10
/// constraint/validatetrans (class + 掩码数值 + 名集 +
/// expr 逻辑规范形 (phase55-58) + values 集) 同值异形即
/// 双份登记; 合法多记录 (同 sens 异集、同 class 同
/// perms 异 expr) 键互异。kind1 common 权限表序决定
/// 位序, 同集异序走同键冲突面不合并 (phase55 评估)。
/// 畸形返回 None 跳过本面。只拒绝双份登记, 不参与
/// 放行决策 (只放行铁律)。
pub fn registry_semantic_key(kind: u8, a: &str, b: &str,
                             _c: &str, _d: &str)
    -> Option<String> {
    fn num(x: &str, pre: u8, hi: u32) -> Option<u32> {
        let bs = x.as_bytes();
        if bs.len() < 2 || bs[0] != pre { return None; }
        let mut v: u32 = 0;
        for &ch in &bs[1..] {
            if !ch.is_ascii_digit() { return None; }
            v = v * 10 + (ch - b'0') as u32;
            if v > hi { return None; }
        }
        Some(v)
    }
    fn cat_set(s: &str, sep: char)
        -> Option<Vec<u32>> {
        let mut out: Vec<u32> = Vec::new();
        if s.is_empty() { return Some(out); }
        for spec in s.split(sep) {
            let (lo, hi) = match spec.split_once('.') {
                Some((l, h)) => (num(l, b'c', 1023)?,
                                 num(h, b'c', 1023)?),
                None => { let n = num(spec, b'c', 1023)?;
                          (n, n) }
            };
            if lo > hi { return None; }
            for n in lo..=hi {
                if out.contains(&n) { return None; }
                out.push(n);
            }
        }
        out.sort_unstable();
        Some(out)
    }
    fn level_sem(spec: &str) -> Option<(u32, Vec<u32>)> {
        match spec.split_once(':') {
            Some((s, cs)) => {
                if cs.is_empty() { return None; }
                Some((num(s, b's', 15)?, cat_set(cs, ',')?))
            }
            None => Some((num(spec, b's', 15)?, Vec::new())),
        }
    }
    match kind {
        5 => Some(format!("5:{}:{:?}", num(a, b's', 15)?,
                          cat_set(b, ' ')?)),
        6 => {
            let lo = level_sem(a)?;
            let hi = level_sem(if b.is_empty() { a } else { b })?;
            Some(format!("6:{:?}:{:?}", lo, hi))
        }
        9 | 10 => {
            let rest = b.strip_prefix("perms=0x")?;
            let ndig = rest.bytes()
                .take_while(|ch| ch.is_ascii_hexdigit())
                .count();
            if ndig == 0 { return None; }
            let mask = u32::from_str_radix(&rest[..ndig], 16)
                .ok()?;
            let mut tail = &rest[ndig..];
            let names: Option<Vec<&str>> =
                if let Some(t) = tail.strip_prefix('[') {
                    let close = t.find(']')?;
                    let inner = &t[..close];
                    tail = &t[close + 1..];
                    let mut v: Vec<&str> = if inner.is_empty() {
                        Vec::new()
                    } else {
                        inner.split(',').collect()
                    };
                    if v.len() != mask.count_ones() as usize {
                        return None;
                    }
                    v.sort_unstable();
                    if v.windows(2).any(|w| w[0] == w[1]) {
                        return None;
                    }
                    Some(v)
                } else { None };
            if !tail.is_empty() && !tail.starts_with(' ') {
                return None;
            }
            let (expr, values) = match b.find(" expr=") {
                Some(i) => {
                    let e = &b[i + 6..];
                    match e.find(" values=") {
                        Some(j) => {
                            let seg = &e[j + 8..];
                            // values 集: ns:name=value 条目
                            // (段序/条目序非语义面); 畸形
                            // 跳过本面 (语义面对账拒绝)
                            let mut ents: Vec<String> =
                                Vec::new();
                            let mut nss: Vec<&str> = Vec::new();
                            for part in seg.split(';') {
                                let (ns, entries) =
                                    part.split_once(':')?;
                                if !matches!(ns, "t" | "r" | "u")
                                    || entries.is_empty()
                                    || nss.contains(&ns) {
                                    return None;
                                }
                                nss.push(ns);
                                for ent in entries.split(',') {
                                    let (nm, val) =
                                        ent.split_once('=')?;
                                    let val: i64 =
                                        val.parse().ok()?;
                                    if nm.is_empty() || val < 1 {
                                        return None;
                                    }
                                    ents.push(format!(
                                        "{}:{}={}", ns, nm, val));
                                }
                            }
                            // 同 ns 名/value 重复畸形跳过
                            let mut sorted = ents.clone();
                            sorted.sort();
                            if sorted.windows(2)
                                .any(|w| w[0] == w[1]) {
                                return None;
                            }
                            for x in &ents {
                                for y in &ents {
                                    if x == y { continue; }
                                    let (xns, xr) =
                                        x.split_once(':')?;
                                    let (yns, yr) =
                                        y.split_once(':')?;
                                    if xns != yns { continue; }
                                    let (xnm, xval) =
                                        xr.split_once('=')?;
                                    let (ynm, yval) =
                                        yr.split_once('=')?;
                                    if xnm == ynm || xval == yval {
                                        return None;
                                    }
                                }
                            }
                            ents.sort();
                            (&e[..j], Some(ents))
                        }
                        None => {
                            if b.contains(" values=") {
                                return None;
                            }
                            (e, None)
                        }
                    }
                }
                None => {
                    if b.contains(" values=") { return None; }
                    ("", None)
                }
            };
            Some(format!("{}:{}:{}:{:?}:{}:{:?}", kind, a,
                         mask, names, expr_canon(expr),
                         values))
        }
        _ => None,
    }
}

/// 与 Python registry_semantic_error / C
/// uk_registry_semantic_check 同口径: range 低端须被高端
/// 支配 (sens 序 + category 子集), level/range category 集
/// 重复/重叠拒绝, constraint/validatetrans perms 掩码/名
/// 对 class 权限表 (cls_perms 为该 class 权限名表, 已含
/// common 合并; None = 表未知只查掩码/名表自身一致性,
/// bitN 明示未知位保留 phase24 口径), expr 叶子 ebitmap
/// 名对 type(+attr)/role/user 命名空间, common 权限表
/// 重复与 classcommon 合并 (common_perms 为 kind1 b 槽串)
/// 对账。只拒绝语义不一致的登记, 不参与放行决策
/// (只放行铁律)。
pub fn registry_semantic_error(kind: u8, a: &str, b: &str, _c: &str,
                               _d: &str, cls_perms: Option<&[&str]>,
                               types: Option<&[&str]>,
                               roles: Option<&[&str]>,
                               users: Option<&[&str]>,
                               common_perms: Option<&str>)
    -> Option<String> {
    fn num(x: &str, pre: u8, hi: u32) -> Option<u32> {
        let bs = x.as_bytes();
        if bs.len() < 2 || bs[0] != pre { return None; }
        let mut v: u32 = 0;
        for &ch in &bs[1..] {
            if !ch.is_ascii_digit() { return None; }
            v = v * 10 + (ch - b'0') as u32;
            if v > hi { return None; }
        }
        Some(v)
    }
    fn cat_set(s: &str, sep: char)
        -> Result<std::collections::HashSet<u32>, String> {
        let mut out = std::collections::HashSet::new();
        if s.is_empty() { return Ok(out); }
        for spec in s.split(sep) {
            let (lo, hi) = match spec.split_once('.') {
                Some((l, h)) => (num(l, b'c', 1023), num(h, b'c', 1023)),
                None => { let n = num(spec, b'c', 1023); (n, n) }
            };
            let (lo, hi) = match (lo, hi) {
                (Some(l), Some(h)) if l <= h => (l, h),
                _ => return Err(format!(
                    "category 引用形态非法: {}", spec)),
            };
            for n in lo..=hi {
                if !out.insert(n) {
                    return Err(format!("category 重复/重叠: c{}", n));
                }
            }
        }
        Ok(out)
    }
    fn level_sem(spec: &str)
        -> Result<(u32, std::collections::HashSet<u32>), String> {
        match spec.split_once(':') {
            Some((s, cs)) => {
                let sens = num(s, b's', 15).ok_or_else(||
                    format!("sensitivity 形态非法: {}", s))?;
                if cs.is_empty() {
                    return Err(format!("level 引用形态非法: {}", spec));
                }
                Ok((sens, cat_set(cs, ',')?))
            }
            None => {
                let sens = num(spec, b's', 15).ok_or_else(||
                    format!("sensitivity 形态非法: {}", spec))?;
                Ok((sens, std::collections::HashSet::new()))
            }
        }
    }
    fn ebitmap(spec: &str, tab: Option<&[&str]>,
               values: Option<&std::collections::HashMap<&str, i64>>,
               ordered: bool)
        -> Result<(), String> {
        if spec.is_empty() { return Ok(()); }
        let mut prev: i64 = -1;
        for entry in spec.split(',') {
            let (bit_s, name) = match entry.split_once('[') {
                Some((x, rest)) => {
                    let nm = rest.strip_suffix(']')
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| format!(
                            "ebitmap 名表未闭合: {}", entry))?;
                    (x, Some(nm))
                }
                None => (entry, None),
            };
            if bit_s.is_empty()
                || !bit_s.bytes().all(|ch| ch.is_ascii_digit()) {
                return Err(format!("ebitmap 位形态非法: {}", entry));
            }
            let bit: i64 = bit_s.parse().map_err(|_| format!(
                "ebitmap 位形态非法: {}", entry))?;
            if bit <= prev {
                return Err(format!("ebitmap 位重复/未递增: {}", bit));
            }
            prev = bit;
            if let Some(nm) = name {
                if let Some(v) = nm.strip_prefix('?') {
                    if v.parse::<i64>().ok() != Some(bit + 1) {
                        return Err(format!(
                            "ebitmap ?value 与位不对应: {}", entry));
                    }
                } else {
                    if let Some(tab) = tab {
                        if !tab.contains(&nm) {
                            return Err(format!(
                                "ebitmap 名不属命名空间: {}", nm));
                        }
                        // phase43: r1/u1 有序 RBAC 表位序全量
                        // 对账 (无 values 段也须位==下标, 与
                        // roletype/userrole pair id 同源)
                        if ordered
                            && tab.get(bit as usize) != Some(&nm) {
                            return Err(format!(
                                "ebitmap 位与 RBAC 表序不对应: \
                                 {} 位 {}", nm, bit));
                        }
                    }
                    // phase40: values 表在场时位+1 须等于 value
                    if let Some(vm) = values {
                        if vm.get(nm) != Some(&(bit + 1)) {
                            return Err(format!(
                                "ebitmap 位与 values 不对应: {}",
                                nm));
                        }
                    }
                }
            }
        }
        Ok(())
    }
    // phase40 (清单 6): values=t:name=value,...;r:...;u:...
    // value 表解析, 与 Python _reg_values_error 同口径
    fn values_parse<'x>(seg: &'x str, types: Option<&[&str]>,
                        roles: Option<&[&str]>,
                        users: Option<&[&str]>)
        -> Result<std::collections::HashMap<&'x str,
            std::collections::HashMap<&'x str, i64>>, String> {
        let mut out: std::collections::HashMap<&str,
            std::collections::HashMap<&str, i64>> =
            std::collections::HashMap::new();
        if seg.is_empty() {
            return Err("values 表为空".into());
        }
        for part in seg.split(';') {
            let (ns, entries) = part.split_once(':').ok_or_else(||
                format!("values 段形态非法: {}", part))?;
            let tab = match ns {
                "t" => types, "r" => roles, "u" => users,
                _ => return Err(format!(
                    "values 段形态非法: {}", part)),
            };
            if entries.is_empty() || out.contains_key(ns) {
                return Err(format!("values 段形态非法: {}", part));
            }
            let mut m: std::collections::HashMap<&str, i64> =
                std::collections::HashMap::new();
            for ent in entries.split(',') {
                let (nm, val) = ent.split_once('=').ok_or_else(||
                    format!("values 条目形态非法: {}", ent))?;
                let v: i64 = val.parse().ok()
                    .filter(|v| *v >= 1)
                    .ok_or_else(|| format!(
                        "values 条目形态非法: {}", ent))?;
                if nm.is_empty() || m.contains_key(nm)
                    || m.values().any(|x| *x == v) {
                    return Err(format!(
                        "values 名/value 重复: {}", ent));
                }
                if let Some(tab) = tab {
                    if !tab.contains(&nm) {
                        return Err(format!(
                            "values 名不属命名空间: {}", nm));
                    }
                    // phase42 (清单 6): values t 钉版评估结论:
                    // 不钉版、不设池总上界 (外部 policydb 编号,
                    // UKP 池分段且可为子集, phase40 口径)
                    // phase41: RBAC ebitmap 位对应扩面: r/u
                    // 有序表 value-1 须为该名下标 (t 含
                    // attribute 不入池不查表序)
                    if ns != "t" && tab.get((v - 1) as usize)
                            != Some(&nm) {
                        return Err(format!(
                            "values 名与 RBAC 表序不对应: {}={}",
                            nm, v));
                    }
                }
                m.insert(nm, v);
            }
            out.insert(ns, m);
        }
        Ok(out)
    }
    fn expr_check(expr: &str, types: Option<&[&str]>,
                  roles: Option<&[&str]>, users: Option<&[&str]>,
                  values: Option<&std::collections::HashMap<&str,
                      std::collections::HashMap<&str, i64>>>)
        -> Result<(), String> {
        const ATTRS: &[&str] = &["u1", "r1", "t1", "target",
            "xtarget", "l1l2", "l1h2", "l2h1", "h1l2", "h1h2",
            "l1h1", "l2h2"];
        const OPS: &[&str] = &["eq", "neq", "dom", "domby", "incomp"];
        let word = |s: &str, words: &[&str], pre: &str| {
            words.contains(&s) || s.strip_prefix(pre)
                .map(|r| !r.is_empty()
                    && r.bytes().all(|ch| ch.is_ascii_digit()))
                .unwrap_or(false)
        };
        for tok in expr.split_whitespace() {
            if !tok.contains(':') { continue; }
            let seg: Vec<&str> = tok.split(':').collect();
            if seg.len() < 3 || !matches!(seg[0], "attr" | "names") {
                return Err(format!("expr 叶子形态非法: {}", tok));
            }
            if !word(seg[1], ATTRS, "attr") {
                return Err(format!("expr 未知 attr: {}", seg[1]));
            }
            if !word(seg[2], OPS, "op") {
                return Err(format!("expr 未知 op: {}", seg[2]));
            }
            if seg[0] == "attr" {
                if seg.len() != 3 {
                    return Err(format!(
                        "expr attr 叶子形态非法: {}", tok));
                }
                continue;
            }
            let names = seg[3].strip_prefix("names=")
                .ok_or_else(|| format!(
                    "expr names 叶子缺 names=: {}", tok))?;
            let (tab, ns) = match seg[1] {
                "r1" => (roles, "r"),
                "u1" => (users, "u"),
                "t1" | "xtarget" | "target" => (types, "t"),
                _ => (None, "t"),
            };
            let empty = std::collections::HashMap::new();
            ebitmap(names, tab,
                    values.map(|v| v.get(ns).unwrap_or(&empty)),
                    ns == "r" || ns == "u")?;
            if seg.len() == 4 { continue; }
            if seg.len() != 7 {
                return Err(format!("expr type_set 形态非法: {}", tok));
            }
            let tys = seg[4].strip_prefix("types=")
                .ok_or_else(|| format!(
                    "expr type_set 形态非法: {}", tok))?;
            let neg = seg[5].strip_prefix("neg=")
                .ok_or_else(|| format!(
                    "expr type_set 形态非法: {}", tok))?;
            let flags = seg[6].strip_prefix("flags=")
                .filter(|s| !s.is_empty()
                    && s.bytes().all(|ch| ch.is_ascii_digit()))
                .ok_or_else(|| format!(
                    "expr type_set 形态非法: {}", tok))?;
            let _ = flags;
            let empty = std::collections::HashMap::new();
            let vt = values.map(|v| v.get("t").unwrap_or(&empty));
            ebitmap(tys, types, vt, false)?;
            ebitmap(neg, types, vt, false)?;
        }
        Ok(())
    }
    match kind {
        1 => {
            let perms: Vec<&str> =
                if b.is_empty() { Vec::new() } else { b.split(' ').collect() };
            let mut seen = std::collections::HashSet::new();
            if perms.iter().any(|p| p.is_empty() || !seen.insert(p)) {
                Some(format!("registry common 权限重复: {}", a))
            } else { None }
        }
        2 => {
            if let Some(perms) = cls_perms {
                let mut seen = std::collections::HashSet::new();
                if perms.iter().any(|p| !seen.insert(p)) {
                    return Some(format!(
                        "registry classcommon 合并权限重复: {}", a));
                }
                if let Some(cp) = common_perms {
                    for p in cp.split(' ') {
                        if p.is_empty() || !perms.contains(&p) {
                            return Some(format!(
                                "registry classcommon common 权限\
                                 未并入 class {}: {}", a, p));
                        }
                    }
                }
            }
            None
        }
        5 => cat_set(b, ' ').err()
            .map(|e| format!("registry level {}", e)),
        6 => {
            let lo = match level_sem(a) {
                Ok(v) => v,
                Err(e) => return Some(format!("registry range {}", e)),
            };
            let hi_spec = if b.is_empty() { a } else { b };
            let hi = match level_sem(hi_spec) {
                Ok(v) => v,
                Err(e) => return Some(format!("registry range {}", e)),
            };
            if lo.0 > hi.0 || !lo.1.is_subset(&hi.1) {
                Some(format!("registry range 低端未被高端支配: {} - {}",
                             a, hi_spec))
            } else { None }
        }
        9 | 10 => {
            let name = if kind == 9 { "constraint" }
                       else { "validatetrans" };
            let rest = match b.strip_prefix("perms=0x") {
                Some(r) => r,
                None => return Some(format!(
                    "registry {} 登记串须以 perms=0x 开头", name)),
            };
            let hexlen = rest.bytes()
                .take_while(|ch| ch.is_ascii_hexdigit()).count();
            if hexlen == 0 {
                return Some(format!(
                    "registry {} perms 掩码形态非法", name));
            }
            let mask = match u64::from_str_radix(&rest[..hexlen], 16) {
                Ok(m) if m <= 0xffffffff => m as u32,
                _ => return Some(format!(
                    "registry {} perms 掩码超 u32", name)),
            };
            let mut tail = &rest[hexlen..];
            let mut names: Option<Vec<&str>> = None;
            if let Some(t) = tail.strip_prefix('[') {
                let close = match t.find(']') {
                    Some(i) => i,
                    None => return Some(format!(
                        "registry {} perms 名表未闭合", name)),
                };
                let inner = &t[..close];
                names = Some(if inner.is_empty() { Vec::new() }
                             else { inner.split(',').collect() });
                tail = &t[close + 1..];
            }
            if !tail.is_empty() && !tail.starts_with(' ') {
                return Some(format!(
                    "registry {} perms 后缀形态非法", name));
            }
            let bits: Vec<u32> = (0..32)
                .filter(|i| mask & (1u32 << i) != 0).collect();
            if let Some(names) = &names {
                if names.len() != bits.len() {
                    return Some(format!(
                        "registry {} perms 名个数与掩码置位不一致",
                        name));
                }
                let mut seen = std::collections::HashSet::new();
                for (idx, nm) in names.iter().enumerate() {
                    if !seen.insert(nm) {
                        return Some(format!(
                            "registry {} perms 名重复", name));
                    }
                    let bitmark = nm.strip_prefix("bit")
                        .filter(|s| !s.is_empty()
                            && s.bytes().all(|ch| ch.is_ascii_digit()))
                        .and_then(|s| s.parse::<u32>().ok());
                    if let Some(v) = bitmark {
                        if v != bits[idx] {
                            return Some(format!(
                                "registry {} perms {} 与掩码置位不对应",
                                name, nm));
                        }
                    } else if let Some(perms) = cls_perms {
                        if !perms.contains(nm) {
                            return Some(format!(
                                "registry {} perms 名不属 class {} \
                                 权限表: {}", name, a, nm));
                        }
                    }
                }
            }
            if let Some(perms) = cls_perms {
                for &bit in &bits {
                    if bit as usize >= perms.len() {
                        let marked = names.as_ref().map(|ns|
                            ns.contains(&format!("bit{}", bit).as_str()))
                            .unwrap_or(false);
                        if !marked {
                            return Some(format!(
                                "registry {} perms 位 {} 超出 class \
                                 {} 权限表且无 bit{} 明示",
                                name, bit, a, bit));
                        }
                    }
                }
            }
            // phase39/40: expr= 叶子对账 + values= value 表
            match b.find(" expr=") {
                Some(i) => {
                    let expr = &b[i + 6..];
                    let (expr, values) = match expr.find(" values=") {
                        Some(j) => {
                            match values_parse(&expr[j + 8..],
                                               types, roles, users) {
                                Ok(v) => (&expr[..j], Some(v)),
                                Err(e) => return Some(format!(
                                    "registry {} {}", name, e)),
                            }
                        }
                        None => (expr, None),
                    };
                    if let Err(e) = expr_check(expr, types, roles,
                                               users,
                                               values.as_ref()) {
                        return Some(format!(
                            "registry {} {}", name, e));
                    }
                }
                None if b.contains(" values=") => {
                    return Some(format!(
                        "registry {} values 段须在 expr= 之后", name));
                }
                None => {}
            }
            None
        }
        _ => None,
    }
}

/// 与 `ukp_dump.py --check` 的 OK 行逐字对齐的摘要。
pub fn ok_line(p: &Policy, path: &str, nbytes: usize) -> String {
    format!("OK {}: {} bytes, {} rules, {} xperm rules, {} property_contexts, {} keystore2 namespaces, {} filename_trans, all references valid",
            path, nbytes, p.nrule, p.xperms.len(), p.propcons.len(), p.ks2cons.len(), p.nametrans.len())
}

/// C ABI: 校验一个 UKP v1 文件。返回 0=通过, 1=解析/引用错误, 2=参数错误。
/// out 写 OK 行或 `ERROR ...` 首条, cap 为缓冲区大小。
///
/// # Safety
/// path 必须是非 NULL 的 NUL 结尾 C 字符串; out 必须指向至少 cap 字节可写内存。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_ukp_check(
    path: *const c_char, out: *mut c_char, cap: usize,
) -> c_int {
    catch_unwind(|| {
        if path.is_null() || out.is_null() || cap == 0 { return 2; }
        let ps = match CStr::from_ptr(path).to_str() { Ok(s) => s, Err(_) => return 2 };
        let msg = match fs::read(ps) {
            Err(e) => format!("ERROR cannot read: {}", e),
            Ok(d) => match parse(&d) {
                Err(e) => format!("ERROR {}", e),
                Ok(p) => {
                    let es = check(&p);
                    if es.is_empty() { ok_line(&p, ps, d.len()) }
                    else { format!("ERROR {}", es.join(" | ")) }
                }
            },
        };
        let rc = if msg.starts_with("ERROR") { 1 } else { 0 };
        let bytes = msg.as_bytes();
        let n = bytes.len().min(cap - 1);
        // SAFETY: 调用方保证 out 有 cap 字节可写; 只写一次且立即 NUL 结尾
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), out as *mut u8, n);
            *out.add(n) = 0;
        }
        rc
    }).unwrap_or(2)
}

/// C ABI: 返回 Rust UKP 模块版本戳 (阶段 3 第三步 = 28)。
#[unsafe(no_mangle)]
pub extern "C" fn uk_rs_ukp_version() -> u32 { 28 }

// ---------------- 阶段 1 第二步: AVC 决策语义 (与 uk_avc_raw_c 逐行对齐) ----------------

impl Policy {
    /// phase42 (清单 6): registry kind 3/4 别名表导出
    /// (a=正典 sN/cN, b=命名别名)。与 Python
    /// Policy.alias_tables / C uk_registry_alias_tables
    /// 同口径; 只登记导出, 不参与放行决策。
    pub fn alias_tables(&self)
        -> (std::collections::HashMap<&str, &str>,
            std::collections::HashMap<&str, &str>) {
        let mut sens = std::collections::HashMap::new();
        let mut cat = std::collections::HashMap::new();
        for (kind, a, b, _c, _d) in &self.registry {
            if b.is_empty() { continue; }
            match kind {
                3 => { sens.insert(b.as_str(), a.as_str()); }
                4 => { cat.insert(b.as_str(), a.as_str()); }
                _ => {}
            }
        }
        (sens, cat)
    }
    /// phase42: guest 运行时别名上下文 -> 正典串, 用本策略
    /// registry 别名表解析 (与 Python Policy.resolve_ctx /
    /// C uk_sectx_canon_alias 同口径)。
    pub fn resolve_ctx(&self, ctx: &str) -> Result<String, String> {
        let (sens, cat) = self.alias_tables();
        context_level_resolve(ctx, &sens, &cat)
    }
    /// phase42: 别名/正典上下文查 ctx 表下标, 未知/畸形 -1。
    pub fn ctx_id_alias(&self, ctx: &str) -> i32 {
        match self.resolve_ctx(ctx) {
            Ok(canon) => self.ctxs.iter()
                .position(|(nm, _)| nm == &canon)
                .map(|i| i as i32).unwrap_or(-1),
            Err(_) => -1,
        }
    }
    /// phase43 (清单 6): typebounds 权限子集登记评估。child
    /// 的 allow/auditallow (kind 1/2, 条件规则一并计入,
    /// attribute 展开) 须为 parent 子集, 源/目标两面; 超集
    /// 只登记 FINDING 清单永不拒绝放行。返回排序的
    /// (child, parent, side 0=src/1=tgt, other, cls, excess)
    /// id 元组。与 Python typebounds_findings / C
    /// uk_typebounds_findings 同口径。
    pub fn typebounds_findings(&self)
        -> Vec<(u32, u32, u8, u32, u32, u64)> {
        let mut out = Vec::new();
        let nclass = self.classes.len() as u32;
        for &(child, parent) in &self.typebounds {
            if child >= self.ntype || parent >= self.ntype {
                continue;
            }
            for side in 0..2u8 {
                let cells = (self.ntype * nclass) as usize;
                let mut cmap = vec![0u64; cells];
                let mut pmap = vec![0u64; cells];
                for q in &self.rules {
                    if q.kind != 1 && q.kind != 2 { continue; }
                    if q.cls >= nclass { continue; }
                    let (near, far) = if side == 0 {
                        (q.src, q.tgt)
                    } else { (q.tgt, q.src) };
                    for (who, mp) in [(child, &mut cmap),
                                      (parent, &mut pmap)] {
                        if !self.match_type(near, who) { continue; }
                        for other in 0..self.ntype {
                            if self.match_type(far, other) {
                                mp[(other * nclass + q.cls)
                                   as usize] |= q.mask;
                            }
                        }
                    }
                }
                for other in 0..self.ntype {
                    for cls in 0..nclass {
                        let i = (other * nclass + cls) as usize;
                        let excess = cmap[i] & !pmap[i];
                        if excess != 0 {
                            out.push((child, parent, side,
                                      other, cls, excess));
                        }
                    }
                }
            }
        }
        out
    }
    /// phase44 (清单 6): typebounds xperm 子集登记评估。
    /// child 的 allowxperm/auditallowxperm (kind 6/7, 条件
    /// 规则一并计入, attribute 展开) 源/目标两面须为
    /// parent 子集; 超集只登记 FINDING 永不拒绝放行。
    /// 规范化: specified=1 按 (1,driver), =2 展开每
    /// driver 全函数位图, =3 独立域 (3,0) 且 driver!=0
    /// 不计授予。返回排序的 (child, parent, side, other,
    /// cls, specified, driver, excess_bits) id 元组。与
    /// Python typebounds_xperm_findings / C
    /// uk_typebounds_xperm_findings 同口径。
    pub fn typebounds_xperm_findings(&self)
        -> Vec<(u32, u32, u8, u32, u32, u8, u8, [u8; 32])> {
        use std::collections::BTreeMap;
        let mut out = Vec::new();
        let nclass = self.classes.len() as u32;
        // 规范化展开: ((specified,driver), bits)
        let norm = |q: &Xperm| -> Vec<((u8, u8), [u8; 32])> {
            match q.specified {
                1 => vec![((1, q.driver), q.bits)],
                2 => (0..256u32)
                    .filter(|d| q.bits[(d >> 3) as usize]
                        & (1u8 << (d & 7)) != 0)
                    .map(|d| ((1, d as u8), [0xffu8; 32]))
                    .collect(),
                3 if q.driver == 0 => vec![((3, 0), q.bits)],
                _ => Vec::new(),
            }
        };
        for &(child, parent) in &self.typebounds {
            if child >= self.ntype || parent >= self.ntype {
                continue;
            }
            for side in 0..2u8 {
                type Map = BTreeMap<(u32, u32, u8, u8), [u8; 32]>;
                let mut cmap: Map = BTreeMap::new();
                let mut pmap: Map = BTreeMap::new();
                for q in &self.xperms {
                    if q.kind != 6 && q.kind != 7 { continue; }
                    if q.cls >= nclass { continue; }
                    let (near, far) = if side == 0 {
                        (q.src, q.tgt)
                    } else { (q.tgt, q.src) };
                    for (who, mp) in [(child, &mut cmap),
                                      (parent, &mut pmap)] {
                        if !self.match_type(near, who) { continue; }
                        for other in 0..self.ntype {
                            if !self.match_type(far, other) {
                                continue;
                            }
                            for ((spec, drv), bits) in norm(q) {
                                let cur = mp.entry(
                                    (other, q.cls, spec, drv))
                                    .or_insert([0u8; 32]);
                                for i in 0..32 {
                                    cur[i] |= bits[i];
                                }
                            }
                        }
                    }
                }
                for ((other, cls, spec, drv), bits) in &cmap {
                    let pb = pmap.get(&(*other, *cls, *spec, *drv));
                    let mut excess = [0u8; 32];
                    for i in 0..32 {
                        excess[i] = bits[i]
                            & !pb.map_or(0, |p| p[i]);
                    }
                    if excess.iter().any(|b| *b != 0) {
                        out.push((child, parent, side, *other,
                                  *cls, *spec, *drv, excess));
                    }
                }
            }
        }
        out
    }
    /// phase45 (清单 6): 条件分面分类。2=active (无条件
    /// 或当前 boolean 值下成立, 空条件恒真), 1=dormant
    /// (当前不成立但可满足), 0=矛盾条件/畸形引用不计
    /// 潜在授予。term 要求值=expect^negate。与 Python
    /// cond_class / C uk_tb_cond_class 同口径 (C 畸形
    /// 返回 -1, 本面与 Python 同为 0)。只登记不决策。
    pub fn cond_class(&self, cid: u32) -> u8 {
        if cid == UK_NOCOND { return 2; }
        let c = match self.conds.get(cid as usize) {
            Some(c) => c, None => return 0 };
        let mut req: Vec<(u32, bool)> = Vec::new();
        let mut active = true;
        for &(bid, expect, negate) in c {
            if bid as usize >= self.bools.len() { return 0; }
            let want = (expect != 0) ^ (negate != 0);
            if let Some(&(_, w)) =
                req.iter().find(|(b, _)| *b == bid) {
                if w != want { return 0; }
            } else {
                req.push((bid, want));
            }
            if (self.bools[bid as usize].1 != 0) != want {
                active = false;
            }
        }
        if active { 2 } else { 1 }
    }
    /// phase45: typebounds 条件分面 (allow 面)。active=
    /// 当前 boolean 值下超集, dormant=潜在面 (可满足
    /// 授予全集) 超集去 active; 矛盾条件不计。返回
    /// (child, parent, side, other, cls, active, dormant)
    /// id 元组。只登记永不拒绝。与 Python
    /// typebounds_cond_findings / C
    /// uk_typebounds_cond_findings 同口径。
    pub fn typebounds_cond_findings(&self)
        -> Vec<(u32, u32, u8, u32, u32, u64, u64)> {
        let mut out = Vec::new();
        let nclass = self.classes.len() as u32;
        for &(child, parent) in &self.typebounds {
            if child >= self.ntype || parent >= self.ntype {
                continue;
            }
            for side in 0..2u8 {
                let cells = (self.ntype * nclass) as usize;
                let mut maps = [vec![0u64; cells],
                                vec![0u64; cells],
                                vec![0u64; cells],
                                vec![0u64; cells]];
                for q in &self.rules {
                    if q.kind != 1 && q.kind != 2 { continue; }
                    if q.cls >= nclass { continue; }
                    let cc = self.cond_class(q.cond);
                    if cc == 0 { continue; }
                    let (near, far) = if side == 0 {
                        (q.src, q.tgt)
                    } else { (q.tgt, q.src) };
                    for (who, base) in [(child, 0usize),
                                        (parent, 2usize)] {
                        if !self.match_type(near, who) {
                            continue;
                        }
                        for other in 0..self.ntype {
                            if self.match_type(far, other) {
                                let i = (other * nclass
                                         + q.cls) as usize;
                                maps[base + 1][i] |= q.mask;
                                if cc == 2 {
                                    maps[base][i] |= q.mask;
                                }
                            }
                        }
                    }
                }
                for other in 0..self.ntype {
                    for cls in 0..nclass {
                        let i = (other * nclass + cls) as usize;
                        let active = maps[0][i] & !maps[2][i];
                        let dormant = maps[1][i] & !maps[3][i]
                                      & !active;
                        if active != 0 || dormant != 0 {
                            out.push((child, parent, side,
                                      other, cls, active,
                                      dormant));
                        }
                    }
                }
            }
        }
        out
    }
    /// phase45: typebounds xperm 条件分面。规范化同
    /// phase44, 分面口径同 allow 面。返回 (child,
    /// parent, side, other, cls, specified, driver,
    /// active_bits, dormant_bits) id 元组。只登记永不
    /// 拒绝。与 Python typebounds_xperm_cond_findings /
    /// C uk_typebounds_xperm_cond_findings 同口径。
    pub fn typebounds_xperm_cond_findings(&self)
        -> Vec<(u32, u32, u8, u32, u32, u8, u8,
                [u8; 32], [u8; 32])> {
        use std::collections::BTreeMap;
        let mut out = Vec::new();
        let nclass = self.classes.len() as u32;
        let norm = |q: &Xperm| -> Vec<((u8, u8), [u8; 32])> {
            match q.specified {
                1 => vec![((1, q.driver), q.bits)],
                2 => (0..256u32)
                    .filter(|d| q.bits[(d >> 3) as usize]
                        & (1u8 << (d & 7)) != 0)
                    .map(|d| ((1, d as u8), [0xffu8; 32]))
                    .collect(),
                3 if q.driver == 0 => vec![((3, 0), q.bits)],
                _ => Vec::new(),
            }
        };
        for &(child, parent) in &self.typebounds {
            if child >= self.ntype || parent >= self.ntype {
                continue;
            }
            for side in 0..2u8 {
                type Map = BTreeMap<(u32, u32, u8, u8),
                                    [u8; 32]>;
                let mut maps: [Map; 4] = [BTreeMap::new(),
                                           BTreeMap::new(),
                                           BTreeMap::new(),
                                           BTreeMap::new()];
                for q in &self.xperms {
                    if q.kind != 6 && q.kind != 7 { continue; }
                    if q.cls >= nclass { continue; }
                    let cc = self.cond_class(q.cond);
                    if cc == 0 { continue; }
                    let (near, far) = if side == 0 {
                        (q.src, q.tgt)
                    } else { (q.tgt, q.src) };
                    for (who, base) in [(child, 0usize),
                                        (parent, 2usize)] {
                        if !self.match_type(near, who) {
                            continue;
                        }
                        for other in 0..self.ntype {
                            if !self.match_type(far, other) {
                                continue;
                            }
                            for ((spec, drv), bits)
                                in norm(q) {
                                let idx: &[usize] =
                                    if cc == 2 {
                                        &[base, base + 1]
                                    } else { &[base + 1] };
                                for &mi in idx {
                                    let cur = maps[mi]
                                        .entry((other, q.cls,
                                                spec, drv))
                                        .or_insert([0u8; 32]);
                                    for i in 0..32 {
                                        cur[i] |= bits[i];
                                    }
                                }
                            }
                        }
                    }
                }
                let mut keys: Vec<(u32, u32, u8, u8)> =
                    maps[0].keys().chain(maps[1].keys())
                        .cloned().collect();
                keys.sort();
                keys.dedup();
                for k in keys {
                    let get = |mi: usize| -> [u8; 32] {
                        maps[mi].get(&k).cloned()
                            .unwrap_or([0u8; 32])
                    };
                    let (ca, cp, pa, pp) =
                        (get(0), get(1), get(2), get(3));
                    let mut active = [0u8; 32];
                    let mut dormant = [0u8; 32];
                    for i in 0..32 {
                        active[i] = ca[i] & !pa[i];
                        dormant[i] = cp[i] & !pp[i]
                                     & !active[i];
                    }
                    if active.iter().any(|b| *b != 0)
                        || dormant.iter().any(|b| *b != 0) {
                        out.push((child, parent, side, k.0,
                                  k.1, k.2, k.3, active,
                                  dormant));
                    }
                }
            }
        }
        out
    }
    /// phase46 (清单 6): typebounds filename_trans 子集
    /// 登记评估。nametrans 按 attribute 展开为具体
    /// (src,tgt,cls,name,otype) 元组集去重; 每对
    /// (child,parent) 三面 side 0=src/1=tgt/2=otype,
    /// child 位置元组须有 parent 对应。缺对应只登记
    /// FINDING 永不拒绝放行。返回排序的 (child,
    /// parent, side, src, tgt, cls, name, otype) id
    /// 元组。与 Python typebounds_nametrans_findings /
    /// C uk_typebounds_nametrans_findings 同口径。
    pub fn typebounds_nametrans_findings(&self)
        -> Vec<(u32, u32, u8, u32, u32, u32, String,
                u32)> {
        use std::collections::BTreeSet;
        let nclass = self.classes.len() as u32;
        let mut tuples: BTreeSet<(u32, u32, u32, String,
                                  u32)> = BTreeSet::new();
        for q in &self.nametrans {
            if q.cls >= nclass { continue; }
            if q.otype & UK_ATTR_BIT != 0
                || q.otype >= self.ntype { continue; }
            for s in 0..self.ntype {
                if !self.match_type(q.src, s) { continue; }
                for t in 0..self.ntype {
                    if self.match_type(q.tgt, t) {
                        tuples.insert((s, t, q.cls,
                                       q.name.clone(),
                                       q.otype));
                    }
                }
            }
        }
        let mut out = Vec::new();
        for &(child, parent) in &self.typebounds {
            if child >= self.ntype || parent >= self.ntype {
                continue;
            }
            for side in 0..3u8 {
                for tup in &tuples {
                    let pos = match side {
                        0 => tup.0,
                        1 => tup.1,
                        _ => tup.4,
                    };
                    if pos != child { continue; }
                    let mut want = tup.clone();
                    match side {
                        0 => want.0 = parent,
                        1 => want.1 = parent,
                        _ => want.4 = parent,
                    }
                    if !tuples.contains(&want) {
                        out.push((child, parent, side,
                                  tup.0, tup.1, tup.2,
                                  tup.3.clone(), tup.4));
                    }
                }
            }
        }
        out
    }
    /// phase48 (清单 6): typebounds type_transition
    /// (kind5) 子集登记评估。mask 低 32 位为新类型
    /// id, 条件规则一并计入保守登记 (cond 不入
    /// 元组身份); attribute 展开具体
    /// (src,tgt,cls,newtype) 元组去重, 每对
    /// (child,parent) 三面 side 0=src/1=tgt/
    /// 2=newtype 核对 parent 对应。缺对应只登记
    /// FINDING 永不拒绝放行。返回排序的 (child,
    /// parent, side, src, tgt, cls, newtype) id
    /// 元组。与 Python typebounds_transition_
    /// findings / C uk_typebounds_transition_
    /// findings 同口径。
    pub fn typebounds_transition_findings(&self)
        -> Vec<(u32, u32, u8, u32, u32, u32, u32)> {
        use std::collections::BTreeSet;
        let nclass = self.classes.len() as u32;
        let mut tuples: BTreeSet<(u32, u32, u32, u32)> =
            BTreeSet::new();
        for q in &self.rules {
            if q.kind != 5 || q.cls >= nclass
                    || q.mask >> 32 != 0
                    || (q.mask as u32) >= self.ntype {
                continue;
            }
            for src in 0..self.ntype {
                if !self.match_type(q.src, src) {
                    continue;
                }
                for tgt in 0..self.ntype {
                    if self.match_type(q.tgt, tgt) {
                        tuples.insert((src, tgt, q.cls,
                                       q.mask as u32));
                    }
                }
            }
        }
        let mut out = Vec::new();
        for &(child, parent) in &self.typebounds {
            if child >= self.ntype
                    || parent >= self.ntype {
                continue;
            }
            for side in 0..3u8 {
                for tup in &tuples {
                    let pos = match side {
                        0 => tup.0,
                        1 => tup.1,
                        _ => tup.3,
                    };
                    if pos != child { continue; }
                    let mut want = *tup;
                    match side {
                        0 => want.0 = parent,
                        1 => want.1 = parent,
                        _ => want.3 = parent,
                    }
                    if !tuples.contains(&want) {
                        out.push((child, parent, side,
                                  tup.0, tup.1, tup.2,
                                  tup.3));
                    }
                }
            }
        }
        out
    }
    /// phase46/47 (清单 6): roletransition 目标 role
    /// 授权登记评估。registry kind7 (role,type,class,
    /// newrole): roletype 表非空时 (newrole,type) 须
    /// 在 roletype; type 为 attribute 名 (phase47,
    /// 非具体类型时) 按成员展开逐个核对, 缺授权
    /// 成员逐条 issue="roletype_attr" (member 槽为
    /// 成员名, type id 序, 同名具体类型优先);
    /// roleallow kind8 登记非空且 role!=newrole 时
    /// (role,newrole) 须在其中。表为空不评估该面。
    /// 缺授权只登记 FINDING 永不拒绝放行。返回
    /// registry 序的 (role,type,class,newrole,issue,
    /// member) 名元组, member 仅 roletype_attr 非空。
    /// 与 Python roletransition_findings / C
    /// uk_roletransition_findings 同口径。
    pub fn roletransition_findings(&self)
        -> Vec<(String, String, String, String,
                &'static str, String)> {
        let roleallow: Vec<(&str, &str)> = self.registry
            .iter().filter(|r| r.0 == 8)
            .map(|r| (r.1.as_str(), r.2.as_str()))
            .collect();
        let roletype: Vec<(&str, &str)> = self.roletype
            .iter()
            .filter(|&&(r, t)| (r as usize)
                    < self.roles.len()
                && t < self.ntype
                && (t as usize) < self.pool.len())
            .map(|&(r, t)| (self.roles[r as usize].as_str(),
                            self.pool[t as usize].as_str()))
            .collect();
        let mut out = Vec::new();
        for (kind, a, b, c, d) in &self.registry {
            if *kind != 7 { continue; }
            if !self.roletype.is_empty()
                && self.roles.iter().any(|x| x == d) {
                if self.pool.iter()
                    .take(self.ntype as usize)
                    .any(|x| x == b) {
                    if !roletype.contains(&(d.as_str(),
                                            b.as_str())) {
                        out.push((a.clone(), b.clone(),
                                  c.clone(), d.clone(),
                                  "roletype",
                                  String::new()));
                    }
                } else if let Some(ai) = self.pool
                    .iter()
                    .skip(self.ntype as usize)
                    .take(self.nattr as usize)
                    .position(|x| x == b) {
                    // phase47: attribute 成员展开
                    for t in 0..self.ntype {
                        if !self.attr_has(t, ai as u32) {
                            continue;
                        }
                        let member = match self.pool
                            .get(t as usize) {
                            Some(m) => m,
                            None => continue,
                        };
                        if !roletype.contains(
                            &(d.as_str(),
                              member.as_str())) {
                            out.push((a.clone(),
                                      b.clone(),
                                      c.clone(),
                                      d.clone(),
                                      "roletype_attr",
                                      member.clone()));
                        }
                    }
                }
            }
            if !roleallow.is_empty() && a != d
                && !roleallow.contains(&(a.as_str(),
                                          d.as_str())) {
                out.push((a.clone(), b.clone(), c.clone(),
                          d.clone(), "roleallow",
                          String::new()));
            }
        }
        out
    }
    pub fn attr_has(&self, t: u32, a: u32) -> bool {
        if t >= self.ntype || a >= self.nattr || a >= 64 { return false; }
        self.attrbits.get(t as usize).map_or(false, |b| b & (1u64 << a) != 0)
    }
    pub fn match_type(&self, spec: u32, t: u32) -> bool {
        if spec & UK_ATTR_BIT != 0 { self.attr_has(t, spec & !UK_ATTR_BIT) } else { spec == t }
    }
    pub fn cond_eval(&self, id: u32) -> bool {
        let c = match self.conds.get(id as usize) { Some(c) => c, None => return false };
        for &(bid, expect, negate) in c {
            let v = self.bools.get(bid as usize).map_or(0u8, |b| b.1) != 0;
            let mut m = v == (expect != 0);
            if negate != 0 { m = !m; }
            if !m { return false; }
        }
        true
    }
    /// 返回 (允许?, allowed, dont, auditallow), 与 C 的 uk_avc_raw_c 四个输出一一对应。
    pub fn avc_raw(&self, st: u32, tt: u32, cls: u32, req: u64) -> (bool, u64, u64, bool) {
        let (mut ok, mut da, mut aa) = (0u64, 0u64, false);
        for q in &self.rules {
            if q.cls != cls || q.kind > 3 { continue; }
            if q.cond != UK_NOCOND && !self.cond_eval(q.cond) { continue; }
            if !self.match_type(q.src, st) || !self.match_type(q.tgt, tt) { continue; }
            if q.kind == 1 || q.kind == 2 { ok |= q.mask & req; } else { da |= q.mask & req; }
            if q.kind == 2 && (q.mask & req) != 0 { aa = true; }
        }
        ((req & !ok) == 0, ok, da, aa)
    }
    pub fn spec_intersects(&self, x: u32, y: u32) -> bool {
        if x == y { return true; }
        if x & UK_ATTR_BIT == 0 && y & UK_ATTR_BIT != 0 { return self.attr_has(x, y & !UK_ATTR_BIT); }
        if x & UK_ATTR_BIT != 0 && y & UK_ATTR_BIT == 0 { return self.attr_has(y, x & !UK_ATTR_BIT); }
        if x & UK_ATTR_BIT != 0 && y & UK_ATTR_BIT != 0 {
            for t in 0..self.ntype {
                if self.attr_has(t, x & !UK_ATTR_BIT) && self.attr_has(t, y & !UK_ATTR_BIT) { return true; }
            }
        }
        false
    }
    /// 加载期 neverallow 静态校验; Some(msg) 表示违规 (与 C 的消息逐字一致)。
    /// 阶段3: 条件 allow/auditallow 同样违规; neverallow 含 ioctl 时
    /// allowxperm 命中违规; neverallowxperm 与 allowxperm 位图交集违规。
    pub fn check_neverallow(&self) -> Option<String> {
        fn bits_hit(a: &Xperm, b: &Xperm) -> bool {
            if a.specified == 2 && b.specified == 2 {
                return a.bits.iter().zip(b.bits.iter()).any(|(x, y)| x & y != 0);
            }
            if a.specified == 2 || b.specified == 2 {
                let (drv, f) = if a.specified == 2 { (a, b) } else { (b, a) };
                if f.specified == 3 { return false; }
                return drv.bits[(f.driver >> 3) as usize] & (1u8 << (f.driver & 7)) != 0;
            }
            if a.specified != b.specified { return false; }
            if a.specified == 1 && a.driver != b.driver { return false; }
            a.bits.iter().zip(b.bits.iter()).any(|(x, y)| x & y != 0)
        }
        let cls_name = |cls: u32| self.pool.get((self.ntype + self.nattr + cls) as usize)
            .map_or("?", String::as_str);
        for (i, n) in self.rules.iter().enumerate() {
            if n.kind != 4 { continue; }
            for (j, a) in self.rules.iter().enumerate() {
                if (a.kind != 1 && a.kind != 2) || a.cls != n.cls || (a.mask & n.mask) == 0 { continue; }
                if !self.spec_intersects(n.src, a.src) || !self.spec_intersects(n.tgt, a.tgt) { continue; }
                return Some(format!("neverallow violated: rule {} vs {} (class {})", j, i, cls_name(a.cls)));
            }
            let has_ioctl = (0..self.nperm).any(|pi| {
                n.mask & (1u64 << pi) != 0 &&
                self.pool.get((self.ntype + self.nattr + self.nclass + pi) as usize)
                    .map_or(false, |s| s == "ioctl")
            });
            if has_ioctl {
                for (j, x) in self.xperms.iter().enumerate() {
                    if (x.kind != 6 && x.kind != 7) || x.cls != n.cls || x.specified == 3 { continue; }
                    if !self.spec_intersects(n.src, x.src) || !self.spec_intersects(n.tgt, x.tgt) { continue; }
                    return Some(format!("neverallow violated: xperm {} vs {} (class {})", j, i, cls_name(x.cls)));
                }
            }
        }
        for (i, n) in self.xperms.iter().enumerate() {
            if n.kind != 9 { continue; }
            for (j, a) in self.xperms.iter().enumerate() {
                if (a.kind != 6 && a.kind != 7) || a.cls != n.cls { continue; }
                if !self.spec_intersects(n.src, a.src) || !self.spec_intersects(n.tgt, a.tgt) { continue; }
                if !bits_hit(n, a) { continue; }
                return Some(format!("neverallowxperm violated: xperm {} vs {} (class {})", j, i, cls_name(a.cls)));
            }
        }
        None
    }
}

/// 把 Rust `Policy` 封成 opaque handle 交给 C 保管。所有权归 C:
/// 必须且只能由 `uk_rs_ukp_close` 释放一次。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_ukp_open(path: *const c_char) -> *mut std::ffi::c_void {
    catch_unwind(|| {
        if path.is_null() { return std::ptr::null_mut(); }
        let ps = match CStr::from_ptr(path).to_str() { Ok(s) => s, Err(_) => return std::ptr::null_mut() };
        let d = match fs::read(ps) { Ok(d) => d, Err(_) => return std::ptr::null_mut() };
        let p = match parse(&d) { Ok(p) => p, Err(_) => return std::ptr::null_mut() };
        if !check(&p).is_empty() { return std::ptr::null_mut(); }
        Box::into_raw(Box::new(p)) as *mut std::ffi::c_void
    }).unwrap_or(std::ptr::null_mut())
}

/// # Safety
/// h 必须来自 `uk_rs_ukp_open` 且未被 close。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_ukp_close(h: *mut std::ffi::c_void) {
    let _ = catch_unwind(|| {
        if !h.is_null() {
            // SAFETY: 契约保证 h 由 Box::into_raw 产出且仅 close 一次
            unsafe { drop(Box::from_raw(h as *mut Policy)); }
        }
    });
}

/// C ABI: AVC 决策。返回 1=允许 0=拒绝 -1=参数/handle 错误;
/// allowed / dont / auditallow 可为 NULL, 非 NULL 时带回逐位状态。
///
/// # Safety
/// h 必须是 open 产生且未 close 的 handle; 三个 out 指针要么 NULL 要么可写。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_avc(
    h: *mut std::ffi::c_void, st: u32, tt: u32, cls: u32, req: u64,
    allowed: *mut u64, dont: *mut u64, auditallow: *mut c_int,
) -> c_int {
    catch_unwind(|| {
        if h.is_null() { return -1; }
        // SAFETY: 契约保证 h 指向存活的 Policy
        let p = unsafe { &*(h as *const Policy) };
        let (ok, a, d, aa) = p.avc_raw(st, tt, cls, req);
        unsafe {
            if !allowed.is_null() { *allowed = a; }
            if !dont.is_null() { *dont = d; }
            if !auditallow.is_null() { *auditallow = aa as c_int; }
        }
        ok as c_int
    }).unwrap_or(-1)
}

/// C ABI: 同步条件表达式的布尔值 (C 侧 SETBOOL 会动态改策略状态,
/// opaque handle 必须与 C 的 bool_val 保持一致, 否则条件规则决策会漂移)。
/// 返回 0=成功 -1=参数/handle 错误。
///
/// # Safety
/// h 必须是 open 产生且未 close 的 handle; C 侧保证单线程、调用期间无并发 FFI。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_setbool(
    h: *mut std::ffi::c_void, bid: u32, val: u8,
) -> c_int {
    catch_unwind(|| {
        if h.is_null() { return -1; }
        // SAFETY: 契约保证 h 独占、单线程; 调用期间无其它存活引用
        let p = unsafe { &mut *(h as *mut Policy) };
        if bid >= p.nbool { return -1; }
        p.bools[bid as usize].1 = val;
        0
    }).unwrap_or(-1)
}

/// C ABI: neverallow 静态校验。返回 0=通过 1=违规(msg 写入 out) -1=参数错。
///
/// # Safety
/// h 必须是 open 产生且未 close 的 handle; out 必须指向至少 cap 字节可写内存。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_neverallow(
    h: *mut std::ffi::c_void, out: *mut c_char, cap: usize,
) -> c_int {
    catch_unwind(|| {
        if h.is_null() || out.is_null() || cap == 0 { return -1; }
        // SAFETY: 契约保证 h 指向存活的 Policy
        let p = unsafe { &*(h as *const Policy) };
        match p.check_neverallow() {
            None => { unsafe { *out = 0; } 0 }
            Some(msg) => {
                let b = msg.as_bytes();
                let n = b.len().min(cap - 1);
                unsafe {
                    std::ptr::copy_nonoverlapping(b.as_ptr(), out as *mut u8, n);
                    *out.add(n) = 0;
                }
                1
            }
        }
    }).unwrap_or(-1)
}

// ---------------- 阶段 1 第三步: 查询类切片 (与 src/ukernel.c 逐行对齐) ----------------
//
// 设计: C 侧保留 opaque handle, 查询 FFI 全部只读 (除已有的 setbool)。
// 返回 const char* 的函数指向 Policy 内的 CString (存活到 close), 与 C 侧
// 返回策略内字符串指针的生命周期一致, 因此 C 调用点无需改动。
// 返回 -2 表示「该切片未覆盖, 请 C 回退」(POSIX ERE 正则 / strtoll-strtod 数值解析),
// 不做近似以免语义漂移; 官方策略的文件里这些分支命中率为 0, 但 C selftest 会用到。

pub const FALLBACK: i32 = -2;
fn cptr(b: &'static [u8]) -> *const c_char { b.as_ptr() as *const c_char }
// 静态串放在函数体内, cbindgen 不会尝试把它们导出成 C 常量
fn unlabeled() -> *const c_char { cptr(b"u:object_r:unlabeled:s0\0") }
fn unknown() -> *const c_char { cptr(b"unknown\0") }
fn keystore_ctx() -> *const c_char { cptr(b"u:r:keystore:s0\0") }

impl Policy {
    pub fn type_id(&self, n: &str) -> i32 {
        self.pool.iter().take(self.ntype as usize).position(|x| x == n).map_or(-1, |i| i as i32)
    }
    pub fn attr_id(&self, n: &str) -> i32 {
        let b = self.ntype as usize;
        self.pool[b..].iter().take(self.nattr as usize).position(|x| x == n).map_or(-1, |i| i as i32)
    }
    pub fn class_id(&self, n: &str) -> i32 {
        let b = (self.ntype + self.nattr) as usize;
        self.pool[b..].iter().take(self.nclass as usize).position(|x| x == n).map_or(-1, |i| i as i32)
    }
    pub fn perm_id(&self, n: &str) -> i32 {
        let b = (self.ntype + self.nattr + self.nclass) as usize;
        self.pool[b..].iter().take(self.nperm as usize).position(|x| x == n).map_or(-1, |i| i as i32)
    }
    pub fn bool_id(&self, n: &str) -> i32 {
        self.bools.iter().take(self.nbool as usize)
            .position(|(id, _)| self.pool.get(*id as usize).map_or(false, |x| x == n))
            .map_or(-1, |i| i as i32)
    }
    /// phase49 (清单 6): boolean 运行时切换。按名切换
    /// 当前值 (未知返回 false 不改), 之后 cond_class/
    /// typebounds_cond_findings/
    /// typebounds_xperm_cond_findings 按新值 refacet
    /// (本面现算无快照; C 侧 SETBOOL 同步重算登记,
    /// Python set_bool 同口径)。只登记分面, 不参与
    /// 放行决策 (只放行铁律)。
    pub fn set_bool(&mut self, n: &str, val: bool) -> bool {
        let id = self.bool_id(n);
        if id < 0 { return false; }
        self.bools[id as usize].1 = if val { 1 } else { 0 };
        true
    }
    pub fn ctx_id(&self, n: &str) -> i32 {
        // phase42: guest 别名上下文先解析回正典再查表
        // (与 C uk_ctx_id 中央入口同口径); 解析失败回退
        // 原串精确查表, 与未知同形不新增拒绝面
        match self.resolve_ctx(n) {
            Ok(canon) => self.ctxs.iter().take(self.nctx as usize)
                .position(|x| x.0 == canon)
                .map_or(-1, |i| i as i32),
            Err(_) => self.ctxs.iter().take(self.nctx as usize)
                .position(|x| x.0 == n).map_or(-1, |i| i as i32),
        }
    }
    pub fn ctx_name(&self, id: u32) -> *const c_char {
        self.c_ctxs.get(id as usize).map_or(unlabeled(), |x| x.as_ptr())
    }
    pub fn ctx_type(&self, id: u32) -> u32 {
        self.ctxs.get(id as usize).map_or(0, |x| x.1)
    }
    pub fn class_name(&self, id: u32) -> *const c_char {
        if id >= self.nclass { return unknown(); }
        self.c_pool.get((self.ntype + self.nattr + id) as usize).map_or(unknown(), |x| x.as_ptr())
    }
    pub fn ctx_of_type(&self, t: u32) -> *const c_char {
        for (i, x) in self.ctxs.iter().enumerate().take(self.nctx as usize) {
            if x.1 == t { return self.c_ctxs.get(i).map_or(std::ptr::null(), |c| c.as_ptr()); }
        }
        std::ptr::null()
    }
    pub fn perms_to_str(&self, mask: u64, out: &mut [u8]) {
        let mut o = 0usize;
        if out.is_empty() { return; }
        out[0] = 0;
        for i in 0..self.nperm.min(64) {
            if mask & (1u64 << i) == 0 { continue; }
            let n = self.c_pool.get((self.ntype + self.nattr + self.nclass + i) as usize)
                .map_or(&b""[..], |x| x.as_bytes());
            let sep: &[u8] = if o != 0 { b" " } else { b"" };
            for &b in sep.iter().chain(n.iter()) {
                if o + 1 >= out.len() { out[o] = 0; return; }
                out[o] = b; o += 1;
            }
        }
        out[o] = 0;
    }
    pub fn class_permmask(&self, cls: u32, names: &[&str]) -> u64 {
        if cls >= self.nclass { return 0; }
        let mut m = 0u64;
        if let Some((_, ps)) = self.classes.get(cls as usize) {
            for &pid in ps {
                if let Some(n) = self.pool.get((self.ntype + self.nattr + self.nclass + pid) as usize) {
                    if names.iter().any(|x| *x == n.as_str()) { m |= 1u64 << pid; }
                }
            }
        }
        m
    }
    /// 返回 ctx (u32 语义), 或 -2 表示遇到 mode=3 正则分支需 C 回退。
    pub fn label_for_path(&self, path: &str) -> i32 {
        // 本体 phase35: 同 spec exact>prefix>suffix 定序,
        // prefix 尾 .* 剥离, 与 C uk_label_for_path_c 同口径;
        // 任一 regex 条目在表即回退 C (旧面 found 后跳过
        // regex, 长 stem regex 被遮蔽与 C 分叉)
        let (mut best, mut bestlen, mut bestrank) = (0u32, 0usize, 0u8);
        let mut found = false;
        for (pat, cx, mode) in &self.paths {
            if *mode == 3 {
                // POSIX ERE / regexec: Rust std 无等价实现, 明确回退 C
                return FALLBACK;
            }
            let rank = match *mode { 0 => 3u8, 1 => 2, _ => 1 };
            let (hit, l) = match *mode {
                0 => (pat == path, pat.len()),
                1 => {
                    let p = pat.strip_suffix(".*").unwrap_or(pat.as_str());
                    (!p.is_empty() && path.starts_with(p), p.len())
                }
                2 => (path.len() >= pat.len()
                      && path[path.len() - pat.len()..] == *pat, pat.len()),
                _ => (false, pat.len()),
            };
            if hit && (!found || l > bestlen
                       || (l == bestlen && rank >= bestrank)) {
                found = true; bestlen = l; bestrank = rank; best = *cx;
            }
        }
        if found { best as i32 } else { 0 }
    }
    pub fn prop_entry(&self, name: &str) -> Option<&Propcon> {
        let mut best: Option<&Propcon> = None; let mut bestlen = 0usize;
        for q in &self.propcons {
            let l = q.key.len();
            match q.kind {
                0 => if q.key == name { return Some(q); },
                2 => if best.is_none() { best = Some(q); bestlen = 0; },
                _ => if name.starts_with(q.key.as_str()) && l > bestlen { best = Some(q); bestlen = l; },
            }
        }
        best
    }
    pub fn prop_context_for(&self, name: &str) -> i32 {
        self.prop_entry(name).map_or(-1, |e| e.ctx as i32)
    }
    /// 0=通过, -22=-UK_EINVAL, -2=数值解析分支回退 C。
    pub fn prop_check_type(&self, name: &str, v: &str) -> i32 {
        let e = match self.prop_entry(name) { Some(e) => e, None => return 0 };
        const BT: [&str; 5] = ["1", "true", "y", "yes", "on"];
        const BF: [&str; 5] = ["0", "false", "n", "no", "off"];
        let eq = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
        match e.ptype {
            0 | 5 => 0,
            1 => if BT.iter().chain(BF.iter()).any(|x| eq(v, x)) { 0 } else { -22 },
            2 | 3 | 4 => FALLBACK,
            6 => if e.vals.iter().any(|x| x == v) { 0 } else { -22 },
            _ => -22,
        }
    }
    pub fn ks2_context_for(&self, ns: u32) -> i32 {
        self.ks2cons.iter().find(|x| x.0 == ns).map_or(-1, |x| x.1 as i32)
    }
    /// 返回 (ctx 指针, err), err 为 -errno。
    pub fn ks2_target_context(&self, dom: u32, uid: u32, ns: u32) -> (*const c_char, i32) {
        if dom > 4 { return (std::ptr::null(), -22); }
        if dom == 0 {
            if uid != ns { return (std::ptr::null(), -13); }
            return (keystore_ctx(), 0);
        }
        if dom == 2 || dom == 3 { return (std::ptr::null(), -22); }
        let cx = self.ks2_context_for(ns);
        if cx < 0 { return (std::ptr::null(), -2); }
        (self.ctx_name(cx as u32), 0)
    }
    pub fn nametrans_type(&self, st: u32, tt: u32, cls: u32, name: &str) -> i32 {
        for q in &self.nametrans {
            if q.m != 0 || q.cls != cls || q.name != name { continue; }
            if !self.match_type(q.src, st) || !self.match_type(q.tgt, tt) { continue; }
            return q.otype as i32;
        }
        -1
    }
}

// ---- 只读查询 FFI ----
// kind: 0=type 1=attr 2=class 3=perm 4=bool 5=ctx (name -> id, 未命中 -1)
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_lookup(
    h: *mut std::ffi::c_void, kind: u32, name: *const c_char,
) -> i32 {
    catch_unwind(|| {
        if h.is_null() || name.is_null() { return -1; }
        let n = match CStr::from_ptr(name).to_str() { Ok(s) => s, Err(_) => return -1 };
        let p = unsafe { &*(h as *const Policy) };
        match kind { 0 => p.type_id(n), 1 => p.attr_id(n), 2 => p.class_id(n),
                     3 => p.perm_id(n), 4 => p.bool_id(n), 5 => p.ctx_id(n), _ => -1 }
    }).unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_ctx_name(h: *mut std::ffi::c_void, id: u32) -> *const c_char {
    catch_unwind(|| {
        if h.is_null() { return std::ptr::null(); }
        unsafe { (&*(h as *const Policy)).ctx_name(id) }
    }).unwrap_or(std::ptr::null())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_class_name(h: *mut std::ffi::c_void, id: u32) -> *const c_char {
    catch_unwind(|| {
        if h.is_null() { return std::ptr::null(); }
        unsafe { (&*(h as *const Policy)).class_name(id) }
    }).unwrap_or(std::ptr::null())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_ctx_of_type(h: *mut std::ffi::c_void, t: u32) -> *const c_char {
    catch_unwind(|| {
        if h.is_null() { return std::ptr::null(); }
        unsafe { (&*(h as *const Policy)).ctx_of_type(t) }
    }).unwrap_or(std::ptr::null())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_ctx_type(h: *mut std::ffi::c_void, id: u32) -> u32 {
    catch_unwind(|| {
        if h.is_null() { return 0; }
        unsafe { (&*(h as *const Policy)).ctx_type(id) }
    }).unwrap_or(0)
}

/// # Safety
/// out 必须指向至少 cap 字节可写内存; h 为存活 handle。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_perms_to_str(
    h: *mut std::ffi::c_void, mask: u64, out: *mut c_char, cap: usize,
) -> c_int {
    catch_unwind(|| {
        if h.is_null() || out.is_null() || cap == 0 { return -1; }
        let p = unsafe { &*(h as *const Policy) };
        let buf = unsafe { std::slice::from_raw_parts_mut(out as *mut u8, cap) };
        p.perms_to_str(mask, buf);
        0
    }).unwrap_or(-1)
}

/// # Safety
/// names 指向 n 个 NUL 结尾 C 字符串指针; h 为存活 handle。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_class_permmask(
    h: *mut std::ffi::c_void, cls: u32, names: *const *const c_char, n: usize,
) -> u64 {
    catch_unwind(|| {
        if h.is_null() { return 0; }
        let p = unsafe { &*(h as *const Policy) };
        let mut v: Vec<&str> = Vec::with_capacity(n);
        for i in 0..n {
            let q = unsafe { *names.add(i) };
            if q.is_null() { continue; }
            if let Ok(x) = CStr::from_ptr(q).to_str() { v.push(x); }
        }
        p.class_permmask(cls, &v)
    }).unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_label_for_path(
    h: *mut std::ffi::c_void, path: *const c_char,
) -> i32 {
    catch_unwind(|| {
        if h.is_null() || path.is_null() { return FALLBACK; }
        let s = match CStr::from_ptr(path).to_str() { Ok(s) => s, Err(_) => return FALLBACK };
        unsafe { (&*(h as *const Policy)).label_for_path(s) }
    }).unwrap_or(FALLBACK)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_prop_context_for(
    h: *mut std::ffi::c_void, name: *const c_char,
) -> i32 {
    catch_unwind(|| {
        if h.is_null() || name.is_null() { return -1; }
        let s = match CStr::from_ptr(name).to_str() { Ok(s) => s, Err(_) => return -1 };
        unsafe { (&*(h as *const Policy)).prop_context_for(s) }
    }).unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_prop_check_type(
    h: *mut std::ffi::c_void, name: *const c_char, v: *const c_char,
) -> i32 {
    catch_unwind(|| {
        if h.is_null() || name.is_null() || v.is_null() { return -2; }
        let (n, x) = (CStr::from_ptr(name).to_str(), CStr::from_ptr(v).to_str());
        let (n, x) = match (n, x) { (Ok(a), Ok(b)) => (a, b), _ => return -2 };
        unsafe { (&*(h as *const Policy)).prop_check_type(n, x) }
    }).unwrap_or(-2)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_ks2_context_for(
    h: *mut std::ffi::c_void, ns: u32,
) -> i32 {
    catch_unwind(|| {
        if h.is_null() { return -1; }
        unsafe { (&*(h as *const Policy)).ks2_context_for(ns) }
    }).unwrap_or(-1)
}

/// # Safety
/// h 为存活 handle; err 可为 NULL。返回指针存活到 close (或静态串), 失败返回 NULL。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_ks2_target_context(
    h: *mut std::ffi::c_void, dom: u32, uid: u32, ns: u32, err: *mut c_int,
) -> *const c_char {
    catch_unwind(|| {
        if h.is_null() { return std::ptr::null(); }
        let p = unsafe { &*(h as *const Policy) };
        let (ptr, e) = p.ks2_target_context(dom, uid, ns);
        if !err.is_null() { unsafe { *err = e as c_int; } }
        ptr
    }).unwrap_or(std::ptr::null())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_nametrans_type(
    h: *mut std::ffi::c_void, st: u32, tt: u32, cls: u32, name: *const c_char,
) -> i32 {
    catch_unwind(|| {
        if h.is_null() || name.is_null() { return -1; }
        let s = match CStr::from_ptr(name).to_str() { Ok(s) => s, Err(_) => return -1 };
        unsafe { (&*(h as *const Policy)).nametrans_type(st, tt, cls, s) }
    }).unwrap_or(-1)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn magic_reject() {
        assert!(parse(b"\x00\x00\x00\x00").is_err());
    }
    #[test]
    fn truncated() {
        assert!(parse(&UKP_MAGIC.to_le_bytes()).is_err());
    }
    // phase24 三方篡改样本 (与 Python ukp_format / C 加载器同口径):
    // 以出厂 android37.ukp 为底, 置尾段 6 registry 标志并追加登记记录。
    fn with_registry(recs: &[(u8, &str, &str)]) -> Vec<u8> {
        let mut d = include_bytes!("../../policies/android37.ukp").to_vec();
        let flags = u32::from_le_bytes(d[12..16].try_into().unwrap());
        d[12..16].copy_from_slice(&(flags | FLAG_REGISTRY).to_le_bytes());
        d.extend_from_slice(&(recs.len() as u32).to_le_bytes());
        for (kind, a, b) in recs {
            d.push(*kind);
            for s in [a, b, "", ""] {
                d.extend_from_slice(&(s.len() as u16).to_le_bytes());
                d.extend_from_slice(s.as_bytes());
            }
        }
        d
    }
    #[test]
    fn registry_constraint_kinds_ok() {
        let d = with_registry(&[(9, "file", "perms=0x6[read,write] expr=x"),
                                (10, "file", "perms=0x0[] expr=y")]);
        let p = parse(&d).expect("kind 9/10 registry 应解析");
        assert_eq!(p.registry.len(), 2);
        assert!(check(&p).is_empty(), "check 应干净: {:?}", check(&p));
    }
    #[test]
    fn registry_kind11_rejected() {
        let d = with_registry(&[(11, "file", "perms=0x1 expr=x")]);
        let p = parse(&d).expect("parse 保留登记, 由 check 拒绝");
        assert!(check(&p).iter().any(|e| e.contains("registry 未知 kind=11")));
    }
    #[test]
    fn registry_duplicate_rejected() {
        let d = with_registry(&[(9, "file", "perms=0x6 expr=x"),
                                (9, "file", "perms=0x6 expr=x")]);
        let p = parse(&d).expect("parse 保留登记, 由 check 拒绝");
        assert!(check(&p).iter().any(|e| e.contains("registry 重复登记")));
    }
    fn with_registry4(recs: &[(u8, &str, &str, &str, &str)]) -> Vec<u8> {
        let mut d = include_bytes!("../../policies/android37.ukp").to_vec();
        let flags = u32::from_le_bytes(d[12..16].try_into().unwrap());
        d[12..16].copy_from_slice(&(flags | FLAG_REGISTRY).to_le_bytes());
        d.extend_from_slice(&(recs.len() as u32).to_le_bytes());
        for (kind, a, b, c, dd) in recs {
            d.push(*kind);
            for s in [a, b, c, dd] {
                d.extend_from_slice(&(s.len() as u16).to_le_bytes());
                d.extend_from_slice(s.as_bytes());
            }
        }
        d
    }
    #[test]
    fn registry_tree_load_check_phase34() {
        // 合法复合树 + 旧形无树 + 空树: check 干净
        let d = with_registry4(&[
            (9, "file", "perms=0x6 expr=a b and not", "expr_tree=(not (and a b))", ""),
            (10, "file", "perms=0x0 expr=y", "", ""),
            (9, "dir", "perms=0x0 expr=", "expr_tree=()", "")]);
        let p = parse(&d).expect("合法树 registry 应解析");
        assert!(check(&p).is_empty(), "check 应干净: {:?}", check(&p));
        // 漂移 / 畸形 / d 非空 / 缺 expr=: check 拒绝登记
        for (b, c, dd, frag) in [
            ("perms=0x6 expr=a b and not", "expr_tree=(not (and a z))", "", "树与 RPN 不一致"),
            ("perms=0x6 expr=a b and", "expr_tree=(xor a b)", "", "树畸形"),
            ("perms=0x6 expr=a", "expr_tree=a", "x", "d 槽非空"),
            ("perms=0x6", "expr_tree=a", "", "树与 RPN 不一致"),
            ("perms=0x6 expr=a", "tree=a", "", "树畸形"),
        ] {
            let d = with_registry4(&[(9, "file", b, c, dd)]);
            let p = parse(&d).expect("parse 保留登记, 由 check 拒绝");
            assert!(check(&p).iter().any(|e| e.contains(frag)),
                    "{} 应拒绝: {:?}", frag, check(&p));
        }
        // 深度上限与 Python/C 同口径 (>512 拒绝)
        let deep = format!("expr_tree={}a{}", "(not ".repeat(520), ")".repeat(520));
        assert!(constraint_tree_rpn(&deep).is_err());
    }
    #[test]
    fn registry_shape_load_check_phase35() {
        // 合法全 kind 形态通过; 畸形槽位 check 拒绝 (只登记校验)
        let d = with_registry4(&[
            (1, "file_common", "read write", "", ""),
            (3, "s15", "", "", ""), (5, "s0", "c0 c1.c3", "", ""),
            (7, "r", "data_file", "-", "object_r")]);
        let p = parse(&d).expect("合法形态 registry 应解析");
        assert!(check(&p).iter().all(|e| !e.contains("形态非法")),
                "{:?}", check(&p));
        for rec in [(3u8, "s16", "", "", ""), (4, "c1024", "", "", ""),
                    (5, "s0", "c3.c1", "", ""), (1, "x", "read  write", "", ""),
                    (2, "file", "common", "junk", ""),
                    (7, "r", "t", "dir", ""), (6, "s0", "s 1", "", "")] {
            let d = with_registry4(&[rec]);
            let p = parse(&d).expect("畸形形态仍可解析");
            assert!(check(&p).iter().any(|e| e.contains("形态非法")),
                    "{:?} 应形态拒绝", rec);
        }
    }
    #[test]
    fn registry_ref_load_check_phase36() {
        // helper 口径: 引用齐全通过, 未声明逐类拒绝, '-' 合法
        let (cls, ty, ro, co, se, ca) = (&["file", "dir"][..],
            &["data_file"][..], &["r", "object_r"][..],
            &["file_common"][..], &["s0", "s1"][..],
            &["c0", "c1", "c2", "c3"][..]);
        assert!(registry_ref_error(2, "file", "file_common", "", "",
                                   cls, ty, ro, co, se, ca).is_none());
        assert!(registry_ref_error(7, "r", "data_file", "-", "object_r",
                                   cls, ty, ro, co, se, ca).is_none());
        assert!(registry_ref_error(8, "r", "object_r", "", "",
                                   cls, ty, ro, co, se, ca).is_none());
        for rec in [(2u8, "ghost", "file_common", "", ""),
                    (2, "file", "ghost_common", "", ""),
                    (7, "ghost", "data_file", "dir", "object_r"),
                    (7, "r", "ghost_type", "dir", "object_r"),
                    (7, "r", "data_file", "ghost_cls", "object_r"),
                    (7, "r", "data_file", "dir", "ghost"),
                    (8, "r", "ghost", "", "")] {
            assert!(registry_ref_error(rec.0, rec.1, rec.2, rec.3, rec.4,
                                       cls, ty, ro, co, se, ca)
                    .map(|e| e.contains("未声明")).unwrap_or(false),
                    "{:?} 应引用拒绝", rec);
        }
        // check() 集成: classcommon 排在 common 之前仍干净
        // (顺序无关); 引用 ghost common 被 check 拒绝
        let d = with_registry4(&[
            (2, "file", "file_common", "", ""),
            (1, "file_common", "read write", "", "")]);
        let p = parse(&d).expect("引用齐全 registry 应解析");
        assert!(check(&p).is_empty(), "check 应干净: {:?}", check(&p));
        let d = with_registry4(&[(2, "file", "ghost_common", "", "")]);
        let p = parse(&d).expect("引用未声明仍可解析");
        assert!(check(&p).iter().any(|e| e.contains("未声明 common")),
                "{:?}", check(&p));
    }
    #[test]
    fn registry_ref_load_check_phase37() {
        // helper 口径: level/range/constraint 引用齐全通过,
        // 未声明/区间缺员/畸形 spec 逐类拒绝
        let (cls, ty, ro, co, se, ca) = (&["file", "dir"][..],
            &["data_file"][..], &["r", "object_r"][..],
            &["file_common"][..], &["s0", "s1"][..],
            &["c0", "c1", "c3"][..]);
        for rec in [(5u8, "s0", "c0 c1", "", ""),
                    (6, "s0", "s1:c0.c1,c3", "", ""),
                    (6, "s0:c0", "", "", ""),
                    (9, "file", "perms=0x0 expr=a", "", ""),
                    (10, "dir", "perms=0x0 expr=a", "", "")] {
            assert!(registry_ref_error(rec.0, rec.1, rec.2, rec.3, rec.4,
                                       cls, ty, ro, co, se, ca).is_none(),
                    "{:?} 应引用通过", rec);
        }
        for rec in [(5u8, "s9", "c0", "", ""),      // sens 未声明
                    (5, "s0", "c9", "", ""),        // cat 未声明
                    (5, "s0", "c0.c3", "", ""),     // 区间缺 c2
                    (6, "s9", "s1", "", ""),
                    (6, "s0", "s1:c9", "", ""),
                    (6, "s0", "s1:", "", ""),       // 畸形 spec
                    (6, "s0:x0", "", "", ""),
                    (9, "ghost", "perms=0x0 expr=a", "", ""),
                    (10, "ghost", "perms=0x0 expr=a", "", "")] {
            assert!(registry_ref_error(rec.0, rec.1, rec.2, rec.3, rec.4,
                                       cls, ty, ro, co, se, ca).is_some(),
                    "{:?} 应引用拒绝", rec);
        }
        // check() 集成: level 排在声明之前仍干净 (顺序无关);
        // constraint ghost class 被 check 拒绝
        let d = with_registry4(&[
            (5, "s0", "c0", "", ""), (3, "s0", "", "", ""),
            (4, "c0", "", "", ""),
            (9, "file", "perms=0x0 expr=a", "", "")]);
        let p = parse(&d).expect("引用齐全 registry 应解析");
        assert!(check(&p).is_empty(), "check 应干净: {:?}", check(&p));
        let d = with_registry4(&[
            (9, "ghost", "perms=0x0 expr=a", "", "")]);
        let p = parse(&d).expect("引用未声明仍可解析");
        assert!(check(&p).iter().any(|e| e.contains("未声明 class")),
                "{:?}", check(&p));
    }
    #[test]
    fn registry_semantic_load_check_phase38() {
        // helper 口径: range 支配 / category 集 / perms 对表
        let fp: &[&str] = &["open", "read", "write"];
        for rec in [(5u8, "s0", "c0 c1.c3", "", ""),
                    (6, "s0:c0", "s1:c0.c1", "", ""),
                    (6, "s0:c0", "", "", ""),
                    (9, "file", "perms=0x6[read,write] expr=a", "", ""),
                    (9, "file", "perms=0x46[read,write,bit6] expr=a",
                     "", ""),
                    (10, "file", "perms=0x0[] expr=y", "", "")] {
            assert!(registry_semantic_error(rec.0, rec.1, rec.2,
                    rec.3, rec.4, Some(fp), None, None, None, None).is_none(),
                    "{:?} 应语义通过", rec);
        }
        for rec in [(5u8, "s0", "c0 c0", "", ""),       // cat 重复
                    (5, "s0", "c0.c2 c1", "", ""),      // 区间重叠
                    (6, "s1", "s0", "", ""),            // sens 逆序
                    (6, "s0:c0", "s1", "", ""),         // cat 非子集
                    (6, "s0:c0,c0", "s1:c0", "", ""),
                    (9, "file", "perms=0x8 expr=a", "", ""), // 位超表
                    (9, "file", "perms=0x6[read] expr=a", "", ""),
                    (9, "file", "perms=0x6[read,read] expr=a", "", ""),
                    (9, "file", "perms=0x6[read,ioctl] expr=a", "", ""),
                    (9, "file", "perms=0x46[read,write,bit5] expr=a",
                     "", ""),                            // bitN 不对应
                    (9, "file", "expr=a", "", "")] {
            assert!(registry_semantic_error(rec.0, rec.1, rec.2,
                    rec.3, rec.4, Some(fp), None, None, None, None).is_some(),
                    "{:?} 应语义拒绝", rec);
        }
        // check() 集成: range 逆序被 check 拒绝
        let d = with_registry4(&[
            (3, "s0", "", "", ""), (3, "s1", "", "", ""),
            (6, "s1", "s0", "", "")]);
        let p = parse(&d).expect("语义不一致仍可解析");
        assert!(check(&p).iter().any(|e| e.contains("未被高端支配")),
                "{:?}", check(&p));
    }
    #[test]
    fn registry_semantic_expr_common_phase39() {
        // helper 口径: expr ebitmap 名对命名空间 / common 合并
        let fp: &[&str] = &["open", "read", "write"];
        let ty: &[&str] = &["untrusted_app", "app_data_file", "domain"];
        let ro: &[&str] = &["object_r"];
        let us: &[&str] = &["u"];
        for rec in [(1u8, "file_common", "open read", "", ""),
                    (9, "file",
                     "perms=0x6[read,write] expr=names:t1:eq:\
                      names=0[untrusted_app],2[domain],8[?9] \
                      attr:l1l2:domby and", "", ""),
                    (10, "file",
                     "perms=0x0[] expr=names:xtarget:eq:\
                      names=2[domain]:types=2[domain]:neg=:flags=0",
                     "", ""),
                    (9, "file",
                     "perms=0x0[] expr=names:r1:neq:names=0[object_r] \
                      names:u1:eq:names=0[u] and", "", "")] {
            assert!(registry_semantic_error(rec.0, rec.1, rec.2,
                    rec.3, rec.4, Some(fp), Some(ty), Some(ro),
                    Some(us), None).is_none(),
                    "{:?} 应语义通过", rec);
        }
        assert!(registry_semantic_error(2, "file", "file_common",
                "", "", Some(fp), Some(ty), Some(ro), Some(us),
                Some("open read")).is_none());
        for rec in [(1u8, "file_common", "open open", "", ""),
                    (9, "file",
                     "perms=0x0[] expr=names:t1:eq:names=0[ghost]",
                     "", ""),
                    (9, "file",
                     "perms=0x0[] expr=names:t1:eq:names=2,0", "", ""),
                    (9, "file",
                     "perms=0x0[] expr=names:t1:eq:names=8[?8]", "", ""),
                    (9, "file",
                     "perms=0x0[] expr=names:r1:eq:names=0[u]", "", ""),
                    (9, "file",
                     "perms=0x0[] expr=attr:zz9:eq", "", ""),
                    (10, "file",
                     "perms=0x0[] expr=names:xtarget:eq:names=2:\
                      types=2[ghost]:neg=:flags=0", "", "")] {
            assert!(registry_semantic_error(rec.0, rec.1, rec.2,
                    rec.3, rec.4, Some(fp), Some(ty), Some(ro),
                    Some(us), None).is_some(),
                    "{:?} 应语义拒绝", rec);
        }
        // classcommon: common 权限未并入 / 合并重复
        assert!(registry_semantic_error(2, "file", "file_common",
                "", "", Some(fp), Some(ty), Some(ro), Some(us),
                Some("open ioctl")).is_some());
        let dup: &[&str] = &["open", "read", "open"];
        assert!(registry_semantic_error(2, "file", "file_common",
                "", "", Some(dup), Some(ty), Some(ro), Some(us),
                Some("open")).is_some());
    }
    #[test]
    fn registry_values_alias_phase40() {
        // values= value 表位下标对账 + sensitivity 别名形态
        let fp: &[&str] = &["open", "read", "write"];
        let ty: &[&str] = &["untrusted_app", "app_data_file", "domain"];
        let ro: &[&str] = &["object_r"];
        let us: &[&str] = &["u"];
        for rec in [(9u8, "file",
                     "perms=0x0[] expr=names:t1:eq:names=0[untrusted_app],2[domain] values=t:untrusted_app=1,domain=3", "", ""),
                    (9, "file",
                     "perms=0x0[] expr=names:r1:eq:names=0[object_r] values=r:object_r=1", "", "")] {
            assert!(registry_semantic_error(rec.0, rec.1, rec.2,
                    rec.3, rec.4, Some(fp), Some(ty), Some(ro),
                    Some(us), None).is_none(),
                    "{:?} 应语义通过", rec);
        }
        for rec in [(9u8, "file",
                     "perms=0x0[] expr=names:t1:eq:names=2[domain] values=t:domain=2", "", ""),   // 位/value 不符
                    (9, "file",
                     "perms=0x0[] expr=names:t1:eq:names=0[untrusted_app] values=t:domain=3", "", ""),   // 名不在表
                    (9, "file",
                     "perms=0x0[] expr=names:t1:eq:names=0[untrusted_app] values=x:untrusted_app=1", "", ""),
                    (9, "file",
                     "perms=0x0[] expr=names:t1:eq:names=0[untrusted_app] values=t:untrusted_app=1,domain=1", "", "")] {
            assert!(registry_semantic_error(rec.0, rec.1, rec.2,
                    rec.3, rec.4, Some(fp), Some(ty), Some(ro),
                    Some(us), None).is_some(),
                    "{:?} 应语义拒绝", rec);
        }
        assert!(registry_shape_error(3, "s0", "SystemLow", "", "")
                .is_none());
        assert!(registry_shape_error(3, "s0", "s1", "", "").is_some());
        assert!(registry_shape_error(4, "c0", "System", "", "")
                .is_none());
        // check() 集成: 别名冲突拒绝
        let d = with_registry4(&[
            (3, "s0", "SystemLow", "", ""),
            (3, "s1", "SystemLow", "", "")]);
        let p = parse(&d).expect("别名冲突仍可解析");
        assert!(check(&p).iter().any(|e| e.contains("别名冲突")),
                "{:?}", check(&p));
        // 树对账剥离 values 段
        assert!(constraint_tree_error(
            "perms=0x0[] expr=a values=t:domain=3",
            "expr_tree=a", "").is_none());
    }
    #[test]
    fn context_alias_rbac_values_phase41() {
        // 上下文命名 level 别名解析 + 正典校验
        let sa: std::collections::HashMap<&str, &str> =
            [("SystemLow", "s0"), ("SystemHigh", "s1")]
                .into_iter().collect();
        let ca: std::collections::HashMap<&str, &str> =
            [("System", "c0"), ("Private", "c1")]
                .into_iter().collect();
        assert_eq!(context_level_resolve(
            "u:r:app:SystemLow:System,Private", &sa, &ca).unwrap(),
            "u:r:app:s0:c0,c1");
        assert_eq!(context_level_resolve(
            "u:r:app:SystemLow-SystemHigh:System,Private",
            &sa, &ca).unwrap(), "u:r:app:s0-s1:c0,c1");
        assert!(context_level_resolve(
            "u:r:app:NoSuch", &sa, &ca).is_err());
        assert!(context_level_resolve(
            "u:r:app:s0:c1-s1:c0", &sa, &ca).is_err());
        assert!(context_level_error("u:r:app:s0:c0,c1").is_none());
        assert!(context_level_error("u:r:app:SystemLow").is_some());
        assert!(context_level_error("u:r:app:s0:c0,c0").is_some());
        // values r/u 与 RBAC 有序表表序对应
        let fp: &[&str] = &["open", "read", "write"];
        let ty: &[&str] = &["app", "domain"];
        let ro: &[&str] = &["object_r", "r"];
        let us: &[&str] = &["u", "system_u"];
        assert!(registry_semantic_error(9, "file",
            "perms=0x0[] expr=names:r1:eq:names=1[r] values=r:r=2",
            "", "", Some(fp), Some(ty), Some(ro), Some(us), None)
            .is_none());
        assert!(registry_semantic_error(9, "file",
            "perms=0x0[] expr=names:r1:eq:names=0[r] values=r:r=1",
            "", "", Some(fp), Some(ty), Some(ro), Some(us), None)
            .is_some());
        assert!(registry_semantic_error(9, "file",
            "perms=0x0[] expr=names:u1:eq:names=0[system_u] values=u:system_u=1",
            "", "", Some(fp), Some(ty), Some(ro), Some(us), None)
            .is_some());
    }
    #[test]
    fn runtime_alias_typebounds_values_phase42() {
        // registry 别名表导出 + 运行时别名上下文接线
        let mut p = Policy::default();
        p.registry = vec![
            (3, "s0".into(), "SystemLow".into(), "".into(), "".into()),
            (3, "s1".into(), "SystemHigh".into(), "".into(), "".into()),
            (4, "c0".into(), "System".into(), "".into(), "".into()),
            (4, "c1".into(), "Private".into(), "".into(), "".into()),
        ];
        p.ctxs = vec![("u:r:app:s0:c0,c1".into(), 0)];
        let (sa, ca) = p.alias_tables();
        assert_eq!(sa.get("SystemLow"), Some(&"s0"));
        assert_eq!(ca.get("Private"), Some(&"c1"));
        assert_eq!(p.resolve_ctx(
            "u:r:app:SystemLow:System,Private").unwrap(),
            "u:r:app:s0:c0,c1");
        assert_eq!(p.ctx_id_alias("u:r:app:SystemLow:System,Private"), 0);
        assert_eq!(p.ctx_id_alias("u:r:app:s0:c0,c1"), 0);
        assert_eq!(p.ctx_id_alias("u:r:app:NoSuch"), -1);
        // typebounds 单亲/无环 (check 集成)
        p.ntype = 3;
        p.typebounds = vec![(0, 1), (1, 2)];
        assert!(!check(&p).iter().any(|e| e.contains("typebounds")),
                "{:?}", check(&p));
        p.typebounds = vec![(0, 1), (0, 2)];
        assert!(check(&p).iter().any(|e| e.contains("多亲")));
        p.typebounds = vec![(0, 1), (1, 0)];
        assert!(check(&p).iter().any(|e| e.contains("环")));
        // values t value 上界 (type+attribute 总数)
        let fp: &[&str] = &["open", "read", "write"];
        let ty: &[&str] = &["app", "domain"];
        assert!(registry_semantic_error(9, "file",
            "perms=0x0[] expr=names:t1:eq:names=1[domain] \
             values=t:domain=2",
            "", "", Some(fp), Some(ty), None, None, None).is_none());
        // 外部 policydb 编号可超池总数 (子集池), 不拒绝
        assert!(registry_semantic_error(9, "file",
            "perms=0x0[] expr=names:t1:eq:names=2[domain] \
             values=t:domain=3",
            "", "", Some(fp), Some(ty), None, None, None).is_none());
    }
    #[test]
    fn typebounds_subset_rbac_ebitmap_phase43() {
        // typebounds 超集只登记: child=0 parent=1 other=2
        // src 面 excess write(0x4), tgt 面 excess open(0x1)
        let mut p = Policy::default();
        p.ntype = 3; p.nattr = 1;
        p.attrbits = vec![1, 0, 0]; // child 属 attr0
        p.classes = vec![(0, vec![0, 1, 2])];
        p.typebounds = vec![(0, 1)];
        p.rules = vec![
            Rule { src: 0, tgt: 2, cls: 0, mask: 0x6,
                   cond: UK_NOCOND, kind: 1 },
            Rule { src: 1, tgt: 2, cls: 0, mask: 0x2,
                   cond: UK_NOCOND, kind: 1 },
            Rule { src: 2, tgt: 0, cls: 0, mask: 0x3,
                   cond: UK_NOCOND, kind: 1 },
            Rule { src: 2, tgt: 1, cls: 0, mask: 0x2,
                   cond: UK_NOCOND, kind: 1 },
            // attribute 源面同口径: attr0 含 child 不含 parent
            Rule { src: UK_ATTR_BIT, tgt: 2, cls: 0, mask: 0x1,
                   cond: UK_NOCOND, kind: 2 },
            // dontaudit 不计入
            Rule { src: 0, tgt: 2, cls: 0, mask: 0x1,
                   cond: UK_NOCOND, kind: 3 },
        ];
        assert_eq!(p.typebounds_findings(),
                   vec![(0, 1, 0, 2, 0, 0x5), (0, 1, 1, 2, 0, 0x1)]);
        // 子集成立时无 finding, check 不因此报错 (只放行)
        p.rules[0].mask = 0x2; p.rules[2].mask = 0x2;
        p.rules[4].mask = 0;
        assert!(p.typebounds_findings().is_empty());
        // RBAC ebitmap 位序无 values 段也对账
        let fp: &[&str] = &["open", "read", "write"];
        let ty: &[&str] = &["app", "domain"];
        let ro: &[&str] = &["object_r", "r"];
        let us: &[&str] = &["u", "system_u"];
        assert!(registry_semantic_error(9, "file",
            "perms=0x0[] expr=names:r1:eq:names=1[r] \
             names:u1:eq:names=0[u] and",
            "", "", Some(fp), Some(ty), Some(ro), Some(us), None)
            .is_none());
        assert!(registry_semantic_error(9, "file",
            "perms=0x0[] expr=names:r1:eq:names=0[r]",
            "", "", Some(fp), Some(ty), Some(ro), Some(us), None)
            .is_some());
        assert!(registry_semantic_error(9, "file",
            "perms=0x0[] expr=names:u1:eq:names=2[system_u]",
            "", "", Some(fp), Some(ty), Some(ro), Some(us), None)
            .is_some());
        // t1 位序不查 (attribute 不入池旧口径)
        assert!(registry_semantic_error(9, "file",
            "perms=0x0[] expr=names:t1:eq:names=5[domain]",
            "", "", Some(fp), Some(ty), Some(ro), Some(us), None)
            .is_none());
    }
    #[test]
    fn typebounds_xperm_roletransition_phase44() {
        // child=0(attr0) parent=1 other=2 class0
        let mut p = Policy::default();
        p.ntype = 3; p.nattr = 1;
        p.attrbits = vec![1, 0, 0];
        p.classes = vec![(0, vec![0, 1, 2])];
        p.typebounds = vec![(0, 1)];
        let bits = |vals: &[u8]| -> [u8; 32] {
            let mut b = [0u8; 32];
            for v in vals { b[(v >> 3) as usize] |= 1u8 << (v & 7); }
            b
        };
        let xp = |src: u32, tgt: u32, specified: u8, driver: u8,
                  kind: u8, b: [u8; 32]| Xperm {
            src, tgt, cls: 0, specified, driver, kind,
            cond: UK_NOCOND, bits: b };
        p.xperms = vec![
            // src ioctl 0x89: child 10/11 + attr auditallow 12,
            // parent 10 -> excess 11/12; dontaudit 13 不计
            xp(0, 2, 1, 0x89, 6, bits(&[0x10, 0x11])),
            xp(UK_ATTR_BIT, 2, 1, 0x89, 7, bits(&[0x12])),
            xp(1, 2, 1, 0x89, 6, bits(&[0x10])),
            xp(0, 2, 1, 0x89, 8, bits(&[0x13])),
            // src driver 折叠 0x8a vs parent function 00
            xp(0, 2, 2, 0, 6, bits(&[0x8a])),
            xp(1, 2, 1, 0x8a, 6, bits(&[0x00])),
            // parent driver 折叠 0x8b 覆盖 child function
            xp(0, 2, 1, 0x8b, 6, bits(&[0x01])),
            xp(1, 2, 2, 0, 6, bits(&[0x8b])),
            // tgt nlmsg 独立域: child 5/6 parent 5
            xp(2, 0, 3, 0, 6, bits(&[5, 6])),
            xp(2, 1, 3, 0, 6, bits(&[5])),
            // nlmsg driver!=0 不计授予
            xp(0, 2, 3, 7, 6, bits(&[9])),
        ];
        let mut fold_excess = [0xffu8; 32];
        fold_excess[0] = 0xfe;
        assert_eq!(p.typebounds_xperm_findings(), vec![
            (0, 1, 0, 2, 0, 1, 0x89, bits(&[0x11, 0x12])),
            (0, 1, 0, 2, 0, 1, 0x8a, fold_excess),
            (0, 1, 1, 2, 0, 3, 0, bits(&[6])),
        ]);
        // roletransition 同键异目标冲突; roleallow 反向合法
        p.registry = vec![
            (7, "r".into(), "data_file".into(), "file".into(),
             "object_r".into()),
            (7, "r".into(), "data_file".into(), "file".into(),
             "other_r".into()),
            (8, "r".into(), "object_r".into(), "".into(),
             "".into()),
            (8, "object_r".into(), "r".into(), "".into(),
             "".into()),
        ];
        let errs = check(&p);
        assert_eq!(errs.iter()
            .filter(|e| e.contains("同键冲突")).count(), 1,
            "{:?}", errs);
        p.registry.remove(1);
        assert!(!check(&p).iter().any(|e| e.contains("同键冲突")));
    }
    #[test]
    fn typebounds_cond_phase45() {
        // child=0 parent=1 other=2 class0; bool0=on bool1=off
        // cond0: b0=true(active) cond1: b1=true(dormant)
        // cond2: b0=true & b0=false(矛盾) cond3: 空(active)
        let mut p = Policy::default();
        p.ntype = 3; p.nattr = 1;
        p.attrbits = vec![1, 0, 0];
        p.classes = vec![(0, vec![0, 1, 2, 3])];
        p.typebounds = vec![(0, 1)];
        p.bools = vec![(0, 1), (1, 0)];
        p.conds = vec![
            vec![(0, 1, 0)],
            vec![(1, 1, 0)],
            vec![(0, 1, 0), (0, 0, 0)],
            vec![],
            vec![(1, 0, 1)], // negate: 要求 b1=1, dormant
        ];
        assert_eq!(p.cond_class(UK_NOCOND), 2);
        assert_eq!(p.cond_class(0), 2);
        assert_eq!(p.cond_class(1), 1);
        assert_eq!(p.cond_class(2), 0);
        assert_eq!(p.cond_class(3), 2);
        assert_eq!(p.cond_class(4), 1);
        assert_eq!(p.cond_class(99), 0);
        let rule = |src: u32, tgt: u32, mask: u64,
                    cond: u32| Rule {
            src, tgt, cls: 0, mask, cond, kind: 1 };
        p.rules = vec![
            rule(0, 2, 0x2, UK_NOCOND),
            rule(1, 2, 0x2, UK_NOCOND),
            rule(0, 2, 0x4, 0),       // active excess write
            rule(0, 2, 0x1, 1),       // dormant excess open
            rule(0, 2, 0x8, UK_NOCOND), // child ioctl 无条件
            rule(1, 2, 0x8, 1),       // parent 潜在覆盖
            rule(0, 2, 0x1, 2),       // 矛盾条件不计
            rule(2, 0, 0x4, 3),       // tgt active (空条件)
            rule(2, 1, 0x2, UK_NOCOND),
            rule(2, 0, 0x2, UK_NOCOND),
        ];
        assert_eq!(p.typebounds_cond_findings(), vec![
            (0, 1, 0, 2, 0, 0xc, 0x1),
            (0, 1, 1, 2, 0, 0x4, 0x0),
        ]);
        // 保守面仍一并计入 (ioctl 被 parent 条件覆盖)
        assert_eq!(p.typebounds_findings(), vec![
            (0, 1, 0, 2, 0, 0x5),
            (0, 1, 1, 2, 0, 0x4),
        ]);
        let bits = |vals: &[u8]| -> [u8; 32] {
            let mut b = [0u8; 32];
            for v in vals { b[(v >> 3) as usize] |= 1u8 << (v & 7); }
            b
        };
        let xp = |src: u32, tgt: u32, cond: u32,
                  b: [u8; 32]| Xperm {
            src, tgt, cls: 0, specified: 1, driver: 0x89,
            kind: 6, cond, bits: b };
        p.xperms = vec![
            xp(0, 2, UK_NOCOND, bits(&[0x10, 0x13])),
            xp(1, 2, UK_NOCOND, bits(&[0x10])),
            xp(0, 2, 0, bits(&[0x11])),  // active
            xp(0, 2, 1, bits(&[0x12])),  // dormant
            xp(1, 2, 1, bits(&[0x13])),  // parent 潜在覆盖
            xp(0, 2, 2, bits(&[0x14])),  // 矛盾不计
        ];
        assert_eq!(p.typebounds_xperm_cond_findings(), vec![
            (0, 1, 0, 2, 0, 1, 0x89,
             bits(&[0x11, 0x13]), bits(&[0x12])),
        ]);
    }
    #[test]
    fn bool_refacet_phase49() {
        // phase49: boolean 运行时切换后 cond 分面
        // refacet (allow + xperm), 未知名不改, 切回还原
        let mut p = Policy::default();
        p.ntype = 3; p.nattr = 1; p.nbool = 2;
        p.attrbits = vec![1, 0, 0];
        p.pool = vec!["b_on".into(), "b_off".into()];
        p.classes = vec![(0, vec![0, 1, 2, 3])];
        p.typebounds = vec![(0, 1)];
        p.bools = vec![(0, 1), (1, 0)];
        p.conds = vec![vec![(0, 1, 0)], vec![(1, 1, 0)]];
        let rule = |src: u32, tgt: u32, mask: u64,
                    cond: u32| Rule {
            src, tgt, cls: 0, mask, cond, kind: 1 };
        p.rules = vec![
            rule(0, 2, 0xa, UK_NOCOND),
            rule(1, 2, 0x2, UK_NOCOND),
            rule(0, 2, 0x4, 0),
            rule(0, 2, 0x1, 1),
            rule(1, 2, 0x8, 1),
            rule(2, 0, 0x2, UK_NOCOND),
            rule(2, 1, 0x2, UK_NOCOND),
            rule(2, 0, 0x4, 0),
        ];
        let bits = |vals: &[u8]| -> [u8; 32] {
            let mut b = [0u8; 32];
            for v in vals { b[(v >> 3) as usize] |= 1u8 << (v & 7); }
            b
        };
        let xp = |src: u32, cond: u32, b: [u8; 32]| Xperm {
            src, tgt: 2, cls: 0, specified: 1, driver: 0x89,
            kind: 6, cond, bits: b };
        p.xperms = vec![
            xp(0, UK_NOCOND, bits(&[0x10, 0x13])),
            xp(1, UK_NOCOND, bits(&[0x10])),
            xp(0, 0, bits(&[0x11])),
            xp(0, 1, bits(&[0x12])),
            xp(1, 1, bits(&[0x13])),
        ];
        assert_eq!(p.typebounds_cond_findings(), vec![
            (0, 1, 0, 2, 0, 0xc, 0x1),
            (0, 1, 1, 2, 0, 0x4, 0x0),
        ]);
        assert!(!p.set_bool("nosuch", true));
        assert!(p.set_bool("b_on", false));
        assert!(p.set_bool("b_off", true));
        assert_eq!(p.typebounds_cond_findings(), vec![
            (0, 1, 0, 2, 0, 0x1, 0x4),
            (0, 1, 1, 2, 0, 0x0, 0x4),
        ]);
        assert_eq!(p.typebounds_xperm_cond_findings(), vec![
            (0, 1, 0, 2, 0, 1, 0x89,
             bits(&[0x12]), bits(&[0x11])),
        ]);
        // 保守面与 boolean 无关不随切换漂移
        assert_eq!(p.typebounds_findings(), vec![
            (0, 1, 0, 2, 0, 0x5),
            (0, 1, 1, 2, 0, 0x4),
        ]);
        assert!(p.set_bool("b_on", true));
        assert!(p.set_bool("b_off", false));
        assert_eq!(p.typebounds_cond_findings(), vec![
            (0, 1, 0, 2, 0, 0xc, 0x1),
            (0, 1, 1, 2, 0, 0x4, 0x0),
        ]);
    }
    #[test]
    fn rbac_order_phase50() {
        // phase50: roletype/userrole pair 与 kind7/8
        // 子序列须 RBAC 表序正典递增, 非正典拒绝登记
        let mut p = Policy::default();
        p.ntype = 2;
        p.roles = vec!["object_r".into(), "r".into(),
                       "new_r".into()];
        p.users = vec!["u".into()];
        p.roletype = vec![(0, 1), (1, 0)];
        p.userrole = vec![(0, 0), (0, 1)];
        let rec = |k: u8, a: &str, b: &str, c: &str,
                   d: &str| (k, a.to_string(), b.to_string(),
                             c.to_string(), d.to_string());
        p.registry = vec![
            rec(8, "object_r", "r", "", ""),
            rec(7, "r", "child_t", "process", "new_r"),
            rec(8, "r", "object_r", "", ""),
        ];
        assert!(check(&p).iter()
            .all(|e| !e.contains("表序非正典")),
            "{:?}", check(&p));
        p.roletype.reverse();
        assert!(check(&p).iter()
            .any(|e| e.contains("roletype 表序非正典")));
        p.roletype.reverse();
        p.userrole.reverse();
        assert!(check(&p).iter()
            .any(|e| e.contains("userrole 表序非正典")));
        p.userrole.reverse();
        p.registry.swap(0, 2);
        assert!(check(&p).iter()
            .any(|e| e.contains("roleallow 表序非正典")));
        p.registry.swap(0, 2);
        p.registry = vec![
            rec(7, "r", "data_file", "process", "object_r"),
            rec(7, "r", "child_t", "process", "new_r"),
        ];
        assert!(check(&p).iter()
            .any(|e| e.contains(
                "roletransition 表序非正典")));
    }
    #[test]
    fn typebounds_order_phase51() {
        // phase51: typebounds (child,parent) 须正典递增
        let mut p = Policy::default();
        p.ntype = 4;
        p.typebounds = vec![(0, 3), (1, 3), (2, 1)];
        assert!(check(&p).iter()
            .all(|e| !e.contains("typebounds 表序非正典")),
            "{:?}", check(&p));
        p.typebounds.reverse();
        assert!(check(&p).iter()
            .any(|e| e.contains("typebounds 表序非正典")));
    }
    #[test]
    fn registry_order_phase52() {
        // phase52: registry 其余 kind 子序列正典序:
        // kind3/4 数值序 (s2<s10), 其余字典序
        let mut p = Policy::default();
        let rec = |k: u8, a: &str, b: &str, c: &str,
                   d: &str| (k, a.to_string(), b.to_string(),
                             c.to_string(), d.to_string());
        p.registry = vec![
            rec(3, "s2", "", "", ""),
            rec(1, "common_a", "read", "", ""),
            rec(3, "s10", "", "", ""),
            rec(1, "common_b", "write", "", ""),
            rec(4, "c2", "", "", ""),
            rec(4, "c10", "", "", ""),
        ];
        assert!(check(&p).iter()
            .all(|e| !e.contains("表序非正典")),
            "{:?}", check(&p));
        p.registry.swap(0, 2);
        assert!(check(&p).iter()
            .any(|e| e.contains(
                "registry sensitivity 表序非正典")));
        p.registry.swap(0, 2);
        p.registry.swap(1, 3);
        assert!(check(&p).iter()
            .any(|e| e.contains(
                "registry common 表序非正典")));
    }
    #[test]
    fn registry_key_conflict_phase53() {
        // phase53: common/classcommon 单值键同 a 异 b
        // 冲突; sensitivity/category 别名面同 a 异 b 合法
        let mut p = Policy::default();
        let rec = |k: u8, a: &str, b: &str| (k,
            a.to_string(), b.to_string(), String::new(),
            String::new());
        p.registry = vec![
            rec(1, "ac", "lock"),
            rec(3, "s0", ""),
            rec(3, "s0", "SystemLow"),
            rec(4, "c0", ""),
            rec(4, "c0", "System"),
        ];
        assert!(check(&p).iter()
            .all(|e| !e.contains("同键冲突")),
            "{:?}", check(&p));
        p.registry.push(rec(1, "ac", "read"));
        assert!(check(&p).iter().any(|e| e.contains(
            "registry common 同键冲突: ac")));
        p.registry.pop();
        p.registry.push(rec(2, "file", "ac"));
        p.registry.push(rec(2, "file", "zc"));
        assert!(check(&p).iter().any(|e| e.contains(
            "registry classcommon 同键冲突: file")));
    }
    #[test]
    fn registry_semantic_dup_phase54() {
        // phase54: level/range/constraint 同值异形语义
        // 重复; 合法多记录 (同 sens 异集、同 class 同
        // perms 异 expr) 不报
        let mut p = Policy::default();
        let rec = |k: u8, a: &str, b: &str, c: &str| (k,
            a.to_string(), b.to_string(), c.to_string(),
            String::new());
        p.registry = vec![
            rec(5, "s0", "c0", ""),
            rec(5, "s0", "c1", ""),
            rec(9, "file",
                "perms=0x1[read] expr=attr:u1:eq attr:r1:eq and",
                ""),
            rec(9, "file", "perms=0x1[read] expr=r1 eq", ""),
        ];
        assert!(check(&p).iter()
            .all(|e| !e.contains("语义重复登记")),
            "{:?}", check(&p));
        p.registry.push(rec(5, "s0", "c0.c0", ""));
        assert!(check(&p).iter().any(|e| e.contains(
            "registry level 语义重复登记: s0")));
        p.registry.pop();
        p.registry.push(rec(6, "s0:c0,c1", "", ""));
        p.registry.push(rec(6, "s0:c1,c0", "s0:c0.c1", ""));
        assert!(check(&p).iter().any(|e| e.contains(
            "registry range 语义重复登记: s0:c1,c0")));
        p.registry.truncate(4);
        p.registry.push(rec(9, "file",
            "perms=0x01[read] expr=attr:u1:eq  attr:r1:eq and",
            "expr_tree=(and attr:u1:eq attr:r1:eq)"));
        assert!(check(&p).iter().any(|e| e.contains(
            "registry constraint 语义重复登记: file")));
    }
    #[test]
    fn registry_expr_canon_phase55() {
        // phase55: expr 逻辑等价 (交换/结合/幂等/否定
        // 下推) 语义重复; 异 expr / 分配律异形不报;
        // common 同集异序走同键冲突非语义重复
        assert_eq!(expr_canon("x y and"),
                   expr_canon("y x and"));
        assert_eq!(expr_canon("x y and z and"),
                   expr_canon("z y x and and"));
        assert_eq!(expr_canon("x x and"), expr_canon("x"));
        assert_eq!(expr_canon("x not not"), expr_canon("x"));
        assert_eq!(expr_canon("x y and not"),
                   expr_canon("x not y not or"));
        assert_ne!(expr_canon("x y and"),
                   expr_canon("x y or"));
        // phase58 真值表规范形: 分配律等价同值
        assert_eq!(expr_canon("x y and z or"),
                   expr_canon("x z or y z or and"));
        assert_ne!(expr_canon("u1 eq"), expr_canon("eq u1"));
        let mut p = Policy::default();
        let rec = |k: u8, a: &str, b: &str| (k,
            a.to_string(), b.to_string(), String::new(),
            String::new());
        p.registry = vec![
            rec(9, "file",
                "perms=0x1[read] expr=x y and"),
            rec(9, "file",
                "perms=0x1[read] expr=x y or"),
            rec(1, "file", "read write"),
        ];
        assert!(check(&p).iter()
            .all(|e| !e.contains("语义重复登记")),
            "{:?}", check(&p));
        p.registry.push(rec(9, "file",
            "perms=0x1[read] expr=y x and"));
        assert!(check(&p).iter().any(|e| e.contains(
            "registry constraint 语义重复登记: file")));
        p.registry.pop();
        p.registry.push(rec(1, "file", "write read"));
        assert!(check(&p).iter().any(|e| e.contains(
            "registry common 同键冲突: file")));
        assert!(check(&p).iter()
            .all(|e| !e.contains("语义重复登记")),
            "{:?}", check(&p));
    }
    #[test]
    fn registry_expr_absorb_phase56() {
        // phase56: 吸收/变体/互补常量/eq-neq 极性归一;
        // dom 否定不合并, 分配律异形仍不报
        assert_eq!(expr_canon("x x y or and"),
                   expr_canon("x"));
        assert_eq!(expr_canon("x x y and or"),
                   expr_canon("x"));
        assert_eq!(expr_canon("x x not y or and"),
                   expr_canon("x y and"));
        assert_eq!(expr_canon("x x not and"),
                   expr_canon("y y not and"));
        assert_eq!(expr_canon("x x not and y or"),
                   expr_canon("y"));
        assert_eq!(expr_canon("attr:u1:neq"),
                   expr_canon("attr:u1:eq not"));
        assert_eq!(expr_canon("attr:u1:neq not"),
                   expr_canon("attr:u1:eq"));
        assert_eq!(
            expr_canon("attr:u1:eq attr:u1:neq and"),
            expr_canon("x x not and"));
        assert_ne!(expr_canon("attr:l1l2:dom not"),
                   expr_canon("attr:l1l2:domby"));
        assert_ne!(expr_canon("x y z or and"),
                   expr_canon("x"));
        let mut p = Policy::default();
        let rec = |k: u8, a: &str, b: &str| (k,
            a.to_string(), b.to_string(), String::new(),
            String::new());
        p.registry = vec![
            rec(9, "file",
                "perms=0x1[read] expr=attr:u1:eq"),
            rec(9, "file",
                "perms=0x1[read] expr=attr:u1:neq not"),
        ];
        assert!(check(&p).iter().any(|e| e.contains(
            "registry constraint 语义重复登记: file")));
    }
    #[test]
    fn registry_leaf_numeric_phase57() {
        // phase57: 叶子数值形归一; 名标注在场/缺席与
        // type_set 默认形不合并
        assert_eq!(expr_canon("names:t1:eq:names=02"),
                   expr_canon("names:t1:eq:names=2"));
        assert_eq!(expr_canon(
            "names:t1:eq:names=2:types=02:neg=:flags=00"),
            expr_canon(
            "names:t1:eq:names=2:types=2:neg=:flags=0"));
        assert_eq!(expr_canon("names:t1:eq:names=8[?09]"),
                   expr_canon("names:t1:eq:names=8[?9]"));
        assert_eq!(expr_canon("attr:attr01:op01"),
                   expr_canon("attr:attr1:op1"));
        assert_eq!(expr_canon("names:t1:neq:names=02"),
                   expr_canon("names:t1:eq:names=2 not"));
        assert_ne!(expr_canon("names:t1:eq:names=2"),
                   expr_canon("names:t1:eq:names=2[domain]"));
        assert_ne!(expr_canon("names:t1:eq:names=2"),
                   expr_canon(
                   "names:t1:eq:names=2:types=2:neg=:flags=0"));
        let mut p = Policy::default();
        let rec = |k: u8, a: &str, b: &str| (k,
            a.to_string(), b.to_string(), String::new(),
            String::new());
        p.registry = vec![
            rec(9, "file",
                "perms=0x1[read] expr=names:t1:eq:names=02"),
            rec(9, "file",
                "perms=0x1[read] expr=names:t1:eq:names=2"),
        ];
        assert!(check(&p).iter().any(|e| e.contains(
            "registry constraint 语义重复登记: file")));
    }
    #[test]
    fn registry_expr_truthtable_phase58() {
        // phase58: 有界真值表规范形, 分配/共识/无关叶
        // 等价同值; 异真值/dom 否定不合并
        assert_eq!(expr_canon("x y and z or"),
                   expr_canon("x z or y z or and"));
        assert_eq!(
            expr_canon("x y and x not z and or y z and or"),
            expr_canon("x y and x not z and or"));
        assert_eq!(expr_canon("x y y not or and"),
                   expr_canon("x"));
        assert_eq!(expr_canon("x x not and"),
                   expr_canon("y y not and"));
        assert_ne!(expr_canon("x y and"),
                   expr_canon("x y or"));
        assert_ne!(expr_canon("attr:l1l2:dom not"),
                   expr_canon("attr:l1l2:domby"));
        let mut p = Policy::default();
        let rec = |k: u8, a: &str, b: &str| (k,
            a.to_string(), b.to_string(), String::new(),
            String::new());
        p.registry = vec![
            rec(9, "file",
                "perms=0x1[read] expr=x y and z or"),
            rec(9, "file",
                "perms=0x1[read] expr=x z or y z or and"),
        ];
        assert!(check(&p).iter().any(|e| e.contains(
            "registry constraint 语义重复登记: file")));
    }
    #[test]
    fn registry_expr_bdd_phase59() {
        // phase59: ROBDD 扩面, 11 叶分配/跨界无关叶
        // 等价同值; 异真值不合并 (phase60 起 14 对
        // 乘积型经变量序启发为 bdd 形, 见 phase60 测)
        let a = "v0 v1 v2 v3 v4 v5 v6 v7 v8 v9 \
                 and and and and and and and and and \
                 v10 or";
        let b = "v0 v10 or v1 v10 or v2 v10 or \
                 v3 v10 or v4 v10 or v5 v10 or \
                 v6 v10 or v7 v10 or v8 v10 or \
                 v9 v10 or and and and and and and \
                 and and and";
        assert_eq!(expr_canon(a), expr_canon(b));
        let c = "v0 v1 v2 v3 v4 v5 v6 v7 v8 v9 \
                 and and and and and and and and and \
                 w w not or and";
        let d = "v0 v1 v2 v3 v4 v5 v6 v7 v8 v9 \
                 and and and and and and and and and";
        assert_eq!(expr_canon(c), expr_canon(d));
        assert_ne!(expr_canon(a), expr_canon(d));
        let mut pairs: Vec<String> = (0..14)
            .map(|i| format!("a{:02} b{:02} and", i, i))
            .collect();
        let over = format!("{} {}", pairs.join(" "),
                           vec!["or"; 13].join(" "));
        pairs.reverse();
        let over2 = format!("{} {}", pairs.join(" "),
                            vec!["or"; 13].join(" "));
        assert_eq!(expr_canon(&over),
                   expr_canon(&over2));
        assert!(expr_canon(&over).contains("bdd("));
    }
    #[test]
    fn registry_expr_bdd_order_phase60() {
        // phase60: 变量序启发, 14 对乘积型 (a_i/b_i
        // 分组命名, 排序序超预算) 经二分交错候选序
        // 为 bdd 形; 等价异形 (逆序/无关叶/De Morgan)
        // 同值, 异真值不合并; 18 对随机匹配 phase61
        // 预算扩面后为 bdd 形 (见 phase61 测); 超预算
        // 边界与语法形相关, 只保证不误合并
        let pairs: Vec<String> = (0..14)
            .map(|i| format!("a{:02} b{:02} and", i, i))
            .collect();
        let a = format!("{} {}", pairs.join(" "),
                        vec!["or"; 13].join(" "));
        let irr = format!("{} w w not or and", a);
        assert_eq!(expr_canon(&a), expr_canon(&irr));
        let demorgan = format!("{} {} not",
            (0..14).map(|i|
                format!("a{:02} not b{:02} not or", i, i))
                .collect::<Vec<_>>().join(" "),
            vec!["and"; 13].join(" "));
        assert_eq!(expr_canon(&a), expr_canon(&demorgan));
        let mut diff = pairs.clone();
        diff[13] = "a13 b13 or".to_string();
        let d = format!("{} {}", diff.join(" "),
                        vec!["or"; 13].join(" "));
        assert_ne!(expr_canon(&a), expr_canon(&d));
        let hard_pairs = [(0, 19), (14, 21), (22, 17),
            (33, 30), (7, 5), (10, 13), (35, 1),
            (28, 23), (8, 3), (20, 27), (4, 32),
            (6, 18), (11, 15), (9, 34), (25, 29),
            (12, 31), (16, 2), (26, 24)];
        let hp: Vec<String> = hard_pairs.iter()
            .map(|(x, y)| format!("v{:02} v{:02} and", x, y))
            .collect();
        let hard = format!("{} {}", hp.join(" "),
                           vec!["or"; 17].join(" "));
        assert!(expr_canon(&hard).contains("bdd("));
        let mut hdiff = hp.clone();
        hdiff[17] = "v26 v24 or".to_string();
        let hard2 = format!("{} {}", hdiff.join(" "),
                            vec!["or"; 17].join(" "));
        assert_ne!(expr_canon(&hard), expr_canon(&hard2));
    }
    #[test]
    fn registry_expr_bdd_budget_phase61() {
        // phase61: 节点预算 4096->8192 (缓存 65536
        // 不变), 18 对随机匹配排序序创建 5112 节点
        // 由全候选回退转为 bdd 形, 等价异形 (逆序/
        // 无关叶/De Morgan) 同值, 异真值不合并;
        // 24 对随机匹配仍全候选超预算回退化简不崩,
        // 异真值不误合并。只拒绝双份登记, 不参与
        // 放行 (只放行)。
        let hard_pairs = [(0, 19), (14, 21), (22, 17),
            (33, 30), (7, 5), (10, 13), (35, 1),
            (28, 23), (8, 3), (20, 27), (4, 32),
            (6, 18), (11, 15), (9, 34), (25, 29),
            (12, 31), (16, 2), (26, 24)];
        let hp: Vec<String> = hard_pairs.iter()
            .map(|(x, y)| format!("v{:02} v{:02} and", x, y))
            .collect();
        let hard = format!("{} {}", hp.join(" "),
                           vec!["or"; 17].join(" "));
        assert!(expr_canon(&hard).contains("bdd("));
        let rev = format!("{} {}",
            hp.iter().rev().cloned()
                .collect::<Vec<_>>().join(" "),
            vec!["or"; 17].join(" "));
        assert_eq!(expr_canon(&hard), expr_canon(&rev));
        let irr = format!("{} w w not or and", hard);
        assert_eq!(expr_canon(&hard), expr_canon(&irr));
        let demorgan = format!("{} {} not",
            hard_pairs.iter().map(|(x, y)|
                format!("v{:02} not v{:02} not or", x, y))
                .collect::<Vec<_>>().join(" "),
            vec!["and"; 17].join(" "));
        assert_eq!(expr_canon(&hard),
                   expr_canon(&demorgan));
        let mut hdiff = hp.clone();
        hdiff[17] = "v26 v24 or".to_string();
        let hard2 = format!("{} {}", hdiff.join(" "),
                            vec!["or"; 17].join(" "));
        assert_ne!(expr_canon(&hard), expr_canon(&hard2));
        // 24 对随机匹配 (seed7 shuffle 配对):
        // phase80 救援序后转 bdd 形 (原回退断言
        // 同步新口径, 见 phase80 测)
        let over_pairs = [(39, 33), (14, 15), (10, 46),
            (11, 16), (31, 36), (40, 42), (28, 8),
            (0, 22), (19, 12), (45, 24), (21, 47),
            (29, 38), (18, 1), (35, 17), (30, 7),
            (44, 26), (27, 5), (2, 13), (32, 43),
            (37, 23), (6, 34), (4, 3), (41, 25),
            (9, 20)];
        let op: Vec<String> = over_pairs.iter()
            .map(|(x, y)| format!("v{:02} v{:02} and", x, y))
            .collect();
        let over = format!("{} {}", op.join(" "),
                           vec!["or"; 23].join(" "));
        assert!(expr_canon(&over).contains("bdd("));
        let mut odiff = op.clone();
        odiff[23] = "v09 v20 or".to_string();
        let over2 = format!("{} {}", odiff.join(" "),
                            vec!["or"; 23].join(" "));
        assert_ne!(expr_canon(&over), expr_canon(&over2));
    }
    #[test]
    fn registry_expr_bdd_dedup_phase75() {
        // phase75: 跨阶段试建去重, hard18 候选 4 次
        // (去重前 5); phase83 计数序 +2, phase84/85
        // 前移 +24, phase86 交替2周期共 55 次,
        // 合并面不变, 只放行。
        let hard_pairs = [(0, 19), (14, 21), (22, 17),
            (33, 30), (7, 5), (10, 13), (35, 1),
            (28, 23), (8, 3), (20, 27), (4, 32),
            (6, 18), (11, 15), (9, 34), (25, 29),
            (12, 31), (16, 2), (26, 24)];
        let hp: Vec<String> = hard_pairs.iter()
            .map(|(x, y)| format!("v{:02} v{:02} and", x, y))
            .collect();
        let hard = format!("{} {}", hp.join(" "),
                           vec!["or"; 17].join(" "));
        let before = expr_canon_attempt_count();
        let canon = expr_canon(&hard);
        assert_eq!(expr_canon_attempt_count() - before, 90);
        assert!(canon.contains("bdd("));
        let demorgan = format!("{} {} not",
            hard_pairs.iter().map(|(x, y)|
                format!("v{:02} not v{:02} not or", x, y))
                .collect::<Vec<_>>().join(" "),
            vec!["and"; 17].join(" "));
        assert_eq!(canon, expr_canon(&demorgan));
        let before = expr_canon_attempt_count();
        let _ = expr_canon("x y and z or");
        assert_eq!(expr_canon_attempt_count() - before, 1);
    }
    #[test]
    fn registry_expr_bdd_rescue_phase80() {
        // phase80: 全候选超预算救援序 (化简串首现序
        // + 逆序)。over24 四候选全超预算后救援转
        // bdd 形, 共 6 次试建; 化简串相同的等价
        // 异形 (逆序/对内交换/De Morgan) 同值,
        // 异真值不合并。只拒绝双份登记, 只放行。
        let over_pairs = [(39, 33), (14, 15), (10, 46),
            (11, 16), (31, 36), (40, 42), (28, 8),
            (0, 22), (19, 12), (45, 24), (21, 47),
            (29, 38), (18, 1), (35, 17), (30, 7),
            (44, 26), (27, 5), (2, 13), (32, 43),
            (37, 23), (6, 34), (4, 3), (41, 25),
            (9, 20)];
        let op: Vec<String> = over_pairs.iter()
            .map(|(x, y)| format!("v{:02} v{:02} and", x, y))
            .collect();
        let over = format!("{} {}", op.join(" "),
                           vec!["or"; 23].join(" "));
        let before = expr_canon_attempt_count();
        let canon = expr_canon(&over);
        assert_eq!(expr_canon_attempt_count() - before, 6);
        assert!(canon.contains("bdd("));
        let rev = format!("{} {}",
            op.iter().rev().cloned()
                .collect::<Vec<_>>().join(" "),
            vec!["or"; 23].join(" "));
        assert_eq!(canon, expr_canon(&rev));
        let swap = format!("{} {}",
            over_pairs.iter().map(|(x, y)|
                format!("v{:02} v{:02} and", y, x))
                .collect::<Vec<_>>().join(" "),
            vec!["or"; 23].join(" "));
        assert_eq!(canon, expr_canon(&swap));
        let demorgan = format!("{} {} not",
            over_pairs.iter().map(|(x, y)|
                format!("v{:02} not v{:02} not or", x, y))
                .collect::<Vec<_>>().join(" "),
            vec!["and"; 23].join(" "));
        assert_eq!(canon, expr_canon(&demorgan));
        let mut odiff = op.clone();
        odiff[23] = "v09 v20 or".to_string();
        let over2 = format!("{} {}", odiff.join(" "),
                            vec!["or"; 23].join(" "));
        assert_ne!(canon, expr_canon(&over2));
    }
    #[test]
    fn registry_expr_bdd_rescue_prefix_phase81() {
        // phase81: 救援序词界首现。over24 无零填充
        // 命名 (u0..u47, u1/u10 互为前缀) 旧子串
        // 口径序列化 1110, 词界口径 802 (含 rpn:
        // 前缀 806); 6 次试建, 逆序等价同值。
        // 只拒绝双份登记, 只放行。
        let over_pairs = [(39, 33), (14, 15), (10, 46),
            (11, 16), (31, 36), (40, 42), (28, 8),
            (0, 22), (19, 12), (45, 24), (21, 47),
            (29, 38), (18, 1), (35, 17), (30, 7),
            (44, 26), (27, 5), (2, 13), (32, 43),
            (37, 23), (6, 34), (4, 3), (41, 25),
            (9, 20)];
        let op: Vec<String> = over_pairs.iter()
            .map(|(x, y)| format!("u{} u{} and", x, y))
            .collect();
        let over = format!("{} {}", op.join(" "),
                           vec!["or"; 23].join(" "));
        let before = expr_canon_attempt_count();
        let canon = expr_canon(&over);
        assert_eq!(expr_canon_attempt_count() - before, 6);
        assert!(canon.contains("bdd("));
        assert_eq!(canon.len(), 806);
        let rev = format!("{} {}",
            op.iter().rev().cloned()
                .collect::<Vec<_>>().join(" "),
            vec!["or"; 23].join(" "));
        assert_eq!(canon, expr_canon(&rev));
    }
    #[test]
    fn registry_expr_bdd_rescue_names_embed_phase82() {
        // phase82: 救援序结构化扫描。over24 中 u0
        // 叶换 names 叶 (段内 ,u47 内嵌同形名),
        // 旧词界口径 u47 首现被内嵌命中提前,
        // 序列化 1027; 结构化整叶跳过后 828
        // (含 rpn: 前缀 832); 6 次试建, 逆序/
        // De Morgan 等价同值, 异真值不误合并。
        // 只拒绝双份登记, 只放行。
        let over_pairs = [(39, 33), (14, 15), (10, 46),
            (11, 16), (31, 36), (40, 42), (28, 8),
            (0, 22), (19, 12), (45, 24), (21, 47),
            (29, 38), (18, 1), (35, 17), (30, 7),
            (44, 26), (27, 5), (2, 13), (32, 43),
            (37, 23), (6, 34), (4, 3), (41, 25),
            (9, 20)];
        let pair = |x: u32, y: u32| {
            if (x, y) == (0, 22) {
                "names:op0:eq:names=0[a],u47 u22 and"
                    .to_string()
            } else {
                format!("u{} u{} and", x, y)
            }
        };
        let op: Vec<String> = over_pairs.iter()
            .map(|&(x, y)| pair(x, y)).collect();
        let over = format!("{} {}", op.join(" "),
                           vec!["or"; 23].join(" "));
        let before = expr_canon_attempt_count();
        let canon = expr_canon(&over);
        assert_eq!(expr_canon_attempt_count() - before, 6);
        assert!(canon.contains("bdd("));
        assert_eq!(canon.len(), 832);
        let rev = format!("{} {}",
            op.iter().rev().cloned()
                .collect::<Vec<_>>().join(" "),
            vec!["or"; 23].join(" "));
        assert_eq!(canon, expr_canon(&rev));
        let demorgan = format!("{} {} not",
            over_pairs.iter().map(|&(x, y)| {
                if (x, y) == (0, 22) {
                    "names:op0:eq:names=0[a],u47 not \
                     u22 not or".to_string()
                } else {
                    format!("u{} not u{} not or", x, y)
                }
            }).collect::<Vec<_>>().join(" "),
            vec!["and"; 23].join(" "));
        assert_eq!(canon, expr_canon(&demorgan));
        let mut odiff = op.clone();
        odiff[23] = "u9 u20 or".to_string();
        let over2 = format!("{} {}", odiff.join(" "),
                            vec!["or"; 23].join(" "));
        assert_ne!(canon, expr_canon(&over2));
    }
    #[test]
    fn registry_expr_bdd_count_order_phase83() {
        // phase83: 节点计数序迭代。mux32 (32 数据叶
        // a/c 两块分隔 5 地址叶 b) 候选最佳 550
        // 节点, 计数序迭代至 72 节点, phase84/85
        // 前移精修至 63 节点, 共 26 次试建,
        // 序列化 890 (含 rpn: 前缀 894); 分支交换
        // 等价同值, 异真值不误合并。只放行。
        fn mux(data: &[String], addr: &[String],
               swap: bool) -> String {
            if data.len() == 1 {
                return data[0].clone();
            }
            let h = data.len() / 2;
            let lo = mux(&data[..h], &addr[1..], swap);
            let hi = mux(&data[h..], &addr[1..], swap);
            if swap {
                format!("{} {} and {} not {} and or",
                        addr[0], hi, addr[0], lo)
            } else {
                format!("{} not {} and {} {} and or",
                        addr[0], lo, addr[0], hi)
            }
        }
        let mut data: Vec<String> = (0..16)
            .map(|i| format!("a{:02}", i)).collect();
        data.extend((0..16)
            .map(|i| format!("c{:02}", i)));
        let addr: Vec<String> = (0..5)
            .map(|j| format!("b{}", j)).collect();
        let e = mux(&data, &addr, false);
        let before = expr_canon_attempt_count();
        let canon = expr_canon(&e);
        assert_eq!(expr_canon_attempt_count() - before, 27);
        assert!(canon.contains("bdd("));
        assert_eq!(canon.len(), 894);
        assert_eq!(canon,
                   expr_canon(&mux(&data, &addr, true)));
        assert_ne!(canon,
                   expr_canon(&e.replacen("a00", "a01", 1)));
    }
    #[test]
    fn registry_expr_bdd_front_move_phase84() {
        // phase84/85: 前移精修。hard18 计数序
        // 2134 节点/32020, top-6 前移+phase86
        // 交替2周期至 342 节点/4643 (含 rpn:
        // 前缀 4647), 共 55 次;
        // 逆序等价同值。只放行。
        let pairs = [(0, 19), (14, 21), (22, 17),
                     (33, 30), (7, 5), (10, 13),
                     (35, 1), (28, 23), (8, 3),
                     (20, 27), (4, 32), (6, 18),
                     (11, 15), (9, 34), (25, 29),
                     (12, 31), (16, 2), (26, 24)];
        let hard = format!("{} {}",
            pairs.iter().map(|(x, y)|
                format!("v{:02} v{:02} and", x, y))
                .collect::<Vec<_>>().join(" "),
            vec!["or"; 17].join(" "));
        let rev = format!("{} {}",
            pairs.iter().rev().map(|(x, y)|
                format!("v{:02} v{:02} and", x, y))
                .collect::<Vec<_>>().join(" "),
            vec!["or"; 17].join(" "));
        let before = expr_canon_attempt_count();
        let canon = expr_canon(&hard);
        assert_eq!(expr_canon_attempt_count() - before, 90);
        assert_eq!(canon.len(), 2148);
        assert_eq!(canon, expr_canon(&rev));
    }
    #[test]
    fn registry_expr_bdd_top6_phase85() {
        // phase85: 前移 top-K 2->6。hard18 共
        // phase86 交替2周期后 55 次试建, 342
        // 节点/4643 (含前缀 4647); 非序首位置
        // 无收益不落地。只放行。
        let pairs = [(0, 19), (14, 21), (22, 17),
                     (33, 30), (7, 5), (10, 13),
                     (35, 1), (28, 23), (8, 3),
                     (20, 27), (4, 32), (6, 18),
                     (11, 15), (9, 34), (25, 29),
                     (12, 31), (16, 2), (26, 24)];
        let hard = format!("{} {}",
            pairs.iter().map(|(x, y)|
                format!("v{:02} v{:02} and", x, y))
                .collect::<Vec<_>>().join(" "),
            vec!["or"; 17].join(" "));
        let before = expr_canon_attempt_count();
        let canon = expr_canon(&hard);
        assert_eq!(expr_canon_attempt_count() - before, 90);
        assert_eq!(canon.len(), 2148);
    }
    #[test]
    fn registry_expr_bdd_alt2_phase86() {
        // phase86: 计数序+前移交替 2 周期。hard18
        // 438->342 节点/4643 (含前缀 4647), 共
        // 55 次试建; 逆序等价同值, 异真值不误
        // 合并。K=8/前移8轮/计数8轮评估不取
        // (成本/收益见 SELINUX-phase86.md)。只放行。
        let pairs = [(0, 19), (14, 21), (22, 17),
                     (33, 30), (7, 5), (10, 13),
                     (35, 1), (28, 23), (8, 3),
                     (20, 27), (4, 32), (6, 18),
                     (11, 15), (9, 34), (25, 29),
                     (12, 31), (16, 2), (26, 24)];
        let hard = format!("{} {}",
            pairs.iter().map(|(x, y)|
                format!("v{:02} v{:02} and", x, y))
                .collect::<Vec<_>>().join(" "),
            vec!["or"; 17].join(" "));
        let rev = format!("{} {}",
            pairs.iter().rev().map(|(x, y)|
                format!("v{:02} v{:02} and", x, y))
                .collect::<Vec<_>>().join(" "),
            vec!["or"; 17].join(" "));
        let before = expr_canon_attempt_count();
        let canon = expr_canon(&hard);
        assert_eq!(expr_canon_attempt_count() - before, 90);
        assert_eq!(canon.len(), 2148);
        assert_eq!(canon, expr_canon(&rev));
        assert_ne!(canon,
                   expr_canon(&hard.replacen(
                       "v00", "v01", 1)));
    }
    #[test]
    fn registry_expr_bdd_adapt512_phase87() {
        // phase87: 大面自适应追加周期。pair18
        // 大面 662->326 节点/4416 (含前缀
        // 4420, phase89 K=10 大面限定后),
        // 共 58 次试建 (原 24); 逆序
        // 等价同值。交替 3 周期零收益、K=8
        // 无条件成本过高不取 (评估见
        // SELINUX-phase87.md)。只放行。
        let pairs = [(35, 13), (7, 14), (25, 5),
                     (31, 18), (27, 23), (4, 1),
                     (19, 24), (29, 26), (33, 30),
                     (16, 15), (2, 34), (8, 0),
                     (11, 3), (28, 10), (22, 32),
                     (20, 21), (17, 6), (12, 9)];
        let big = format!("{} {}",
            pairs.iter().map(|(x, y)|
                format!("v{:02} v{:02} and", x, y))
                .collect::<Vec<_>>().join(" "),
            vec!["or"; 17].join(" "));
        let rev = format!("{} {}",
            pairs.iter().rev().map(|(x, y)|
                format!("v{:02} v{:02} and", x, y))
                .collect::<Vec<_>>().join(" "),
            vec!["or"; 17].join(" "));
        let before = expr_canon_attempt_count();
        let canon = expr_canon(&big);
        assert_eq!(expr_canon_attempt_count() - before, 113);
        assert_eq!(canon.len(), 2056);
        assert_eq!(canon, expr_canon(&rev));
    }
    #[test]
    fn registry_expr_bdd_thr256_phase88() {
        // phase88: 阈值下探 512->256。hard18
        // 342->174 节点/2339 (含前缀 2343),
        // 共 82 次试建 (原 55); 逆序等价同值,
        // 异真值不误合并。阈值 128 无额外
        // 收益、追加 2 周期/K=10 成本过高
        // 不取 (评估见 SELINUX-phase88.md)。
        // 只放行。
        let pairs = [(0, 19), (14, 21), (22, 17),
                     (33, 30), (7, 5), (10, 13),
                     (35, 1), (28, 23), (8, 3),
                     (20, 27), (4, 32), (6, 18),
                     (11, 15), (9, 34), (25, 29),
                     (12, 31), (16, 2), (26, 24)];
        let hard = format!("{} {}",
            pairs.iter().map(|(x, y)|
                format!("v{:02} v{:02} and", x, y))
                .collect::<Vec<_>>().join(" "),
            vec!["or"; 17].join(" "));
        let rev = format!("{} {}",
            pairs.iter().rev().map(|(x, y)|
                format!("v{:02} v{:02} and", x, y))
                .collect::<Vec<_>>().join(" "),
            vec!["or"; 17].join(" "));
        let before = expr_canon_attempt_count();
        let canon = expr_canon(&hard);
        assert_eq!(expr_canon_attempt_count() - before, 90);
        assert_eq!(canon.len(), 2148);
        assert_eq!(canon, expr_canon(&rev));
        assert_ne!(canon,
                   expr_canon(&hard.replacen(
                       "v00", "v01", 1)));
    }
    #[test]
    fn registry_expr_bdd_k10big_phase89() {
        // phase89: K=10 大面限定触发 (追加
        // 周期入口 cur>512)。big 342->326
        // 节点/4416 (含前缀 4420), 共 58 次
        // 试建 (原 50); 逆序等价同值, 异真值
        // 不误合并。interleave3/8 种子扩面
        // 评估变差不取。只放行。
        let pairs = [(35, 13), (7, 14), (25, 5),
                     (31, 18), (27, 23), (4, 1),
                     (19, 24), (29, 26), (33, 30),
                     (16, 15), (2, 34), (8, 0),
                     (11, 3), (28, 10), (22, 32),
                     (20, 21), (17, 6), (12, 9)];
        let big = format!("{} {}",
            pairs.iter().map(|(x, y)|
                format!("v{:02} v{:02} and", x, y))
                .collect::<Vec<_>>().join(" "),
            vec!["or"; 17].join(" "));
        let rev = format!("{} {}",
            pairs.iter().rev().map(|(x, y)|
                format!("v{:02} v{:02} and", x, y))
                .collect::<Vec<_>>().join(" "),
            vec!["or"; 17].join(" "));
        let before = expr_canon_attempt_count();
        let canon = expr_canon(&big);
        assert_eq!(expr_canon_attempt_count() - before, 113);
        assert_eq!(canon.len(), 2056);
        assert_eq!(canon, expr_canon(&rev));
        assert_ne!(canon,
                   expr_canon(&big.replacen(
                       "v35", "v34", 1)));
    }
    #[test]
    fn registry_expr_bdd_k10thr320_phase90() {
        // phase90: K=10 触发阈值 512->320
        // (追加周期入口 cur>320)。hard18
        // 174->160 节点/2144 (含前缀 2148),
        // 共 90 次试建 (原 82); 逆序等价
        // 同值, 异真值不误合并。分档
        // K=12/K=11/K=9 中档/阈值 448/256
        // 评估不取。只放行。
        let pairs = [(0, 19), (14, 21), (22, 17),
                     (33, 30), (7, 5), (10, 13),
                     (35, 1), (28, 23), (8, 3),
                     (20, 27), (4, 32), (6, 18),
                     (11, 15), (9, 34), (25, 29),
                     (12, 31), (16, 2), (26, 24)];
        let hard = format!("{} {}",
            pairs.iter().map(|(x, y)|
                format!("v{:02} v{:02} and", x, y))
                .collect::<Vec<_>>().join(" "),
            vec!["or"; 17].join(" "));
        let rev = format!("{} {}",
            pairs.iter().rev().map(|(x, y)|
                format!("v{:02} v{:02} and", x, y))
                .collect::<Vec<_>>().join(" "),
            vec!["or"; 17].join(" "));
        let before = expr_canon_attempt_count();
        let canon = expr_canon(&hard);
        assert_eq!(expr_canon_attempt_count() - before, 90);
        assert_eq!(canon.len(), 2148);
        assert_eq!(canon, expr_canon(&rev));
        assert_ne!(canon,
                   expr_canon(&hard.replacen(
                       "v00", "v01", 1)));
    }
    #[test]
    fn registry_expr_bdd_dualbasin_phase91() {
        // phase91: 计数序双盆地 (首盆地
        // best>256 才跑逆同数序盆地)。big
        // 326->154 节点/2052 (含前缀 2056),
        // 共 113 次试建 (原 58); 逆序等价
        // 同值, 异真值不误合并。单换逆序/
        // cur 序同数/首试种子与无条件双盆地
        // 评估不取。只放行。
        let pairs = [(35, 13), (7, 14), (25, 5),
                     (31, 18), (27, 23), (4, 1),
                     (19, 24), (29, 26), (33, 30),
                     (16, 15), (2, 34), (8, 0),
                     (11, 3), (28, 10), (22, 32),
                     (20, 21), (17, 6), (12, 9)];
        let big = format!("{} {}",
            pairs.iter().map(|(x, y)|
                format!("v{:02} v{:02} and", x, y))
                .collect::<Vec<_>>().join(" "),
            vec!["or"; 17].join(" "));
        let rev = format!("{} {}",
            pairs.iter().rev().map(|(x, y)|
                format!("v{:02} v{:02} and", x, y))
                .collect::<Vec<_>>().join(" "),
            vec!["or"; 17].join(" "));
        let before = expr_canon_attempt_count();
        let canon = expr_canon(&big);
        assert_eq!(expr_canon_attempt_count() - before, 113);
        assert_eq!(canon.len(), 2056);
        assert_eq!(canon, expr_canon(&rev));
        assert_ne!(canon,
                   expr_canon(&big.replacen(
                       "v35", "v34", 1)));
    }
    #[test]
    fn registry_expr_bdd_tribasin_phase92() {
        // phase92: 奇偶第三盆地 (双盆地后
        // best>320 才跑同数序 (li%2, li))。
        // pair18 seed92 342->230 节点/3095
        // (含前缀 3099), 共 168 次试建;
        // 逆序等价同值, 异真值不误合并。
        // 哈希盆地/阈值 256 评估不取。只放行。
        let pairs = [(11, 1), (9, 22), (12, 21),
                     (31, 6), (23, 5), (18, 35),
                     (16, 4), (17, 26), (10, 15),
                     (7, 34), (2, 32), (20, 0),
                     (3, 8), (28, 24), (14, 30),
                     (25, 13), (33, 29), (27, 19)];
        let expr = format!("{} {}",
            pairs.iter().map(|(x, y)|
                format!("v{:02} v{:02} and", x, y))
                .collect::<Vec<_>>().join(" "),
            vec!["or"; 17].join(" "));
        let rev = format!("{} {}",
            pairs.iter().rev().map(|(x, y)|
                format!("v{:02} v{:02} and", x, y))
                .collect::<Vec<_>>().join(" "),
            vec!["or"; 17].join(" "));
        let before = expr_canon_attempt_count();
        let canon = expr_canon(&expr);
        assert_eq!(expr_canon_attempt_count() - before, 168);
        assert_eq!(canon.len(), 3099);
        assert_eq!(canon, expr_canon(&rev));
        assert_ne!(canon,
                   expr_canon(&expr.replacen(
                       "v11", "v01", 1)));
    }
    #[test]
    fn registry_expr_bdd_quadbasin_phase93() {
        // phase93: mod3 第四盆地 (三盆地后
        // best>448 才跑同数序 (li%3, li))。
        // dnf14 seed93 452->204 节点/2696
        // (含前缀 2700), 共 279 次试建;
        // 双重否定等价同值, 异真值不误合并。
        // 阈值 320/mod4/哈希评估不取。只放行。
        let expr = concat!(
            "v19 v04 not v30 and and ",
            "v07 v03 v31 and and ",
            "v26 not v31 not v27 not and and ",
            "v23 not v22 not v17 and and ",
            "v29 not v19 v01 and and ",
            "v26 not v00 not v13 not and and ",
            "v24 not v13 not v23 not and and ",
            "v13 v29 not v06 not and and ",
            "v34 not v00 not v04 and and ",
            "v18 v30 v10 and and ",
            "v12 not v21 v35 not and and ",
            "v11 not v17 v09 not and and ",
            "v03 not v32 v04 not and and ",
            "v04 v09 not v14 and and",
            " or or or or or or or or or or or or or");
        let before = expr_canon_attempt_count();
        let canon = expr_canon(expr);
        assert_eq!(expr_canon_attempt_count() - before, 279);
        assert_eq!(canon.len(), 2700);
        assert_eq!(canon,
                   expr_canon(&format!("{} not not", expr)));
        assert_ne!(canon,
                   expr_canon(&expr.replacen(
                       "v19", "v18", 1)));
    }
    #[test]
    fn nametrans_roletrans_phase46() {
        // child=0 parent=1 data=2 out=3 class0
        let mut p = Policy::default();
        p.ntype = 4; p.nattr = 1;
        p.attrbits = vec![1, 0, 0, 0];
        p.pool = vec!["child_t".into(), "parent_t".into(),
                      "data_file".into(), "out_file".into()];
        p.classes = vec![(0, vec![0])];
        p.typebounds = vec![(0, 1)];
        let nt = |src: u32, tgt: u32, name: &str,
                  otype: u32| Nametrans {
            src, tgt, cls: 0, name: name.into(),
            otype, m: 0 };
        p.nametrans = vec![
            nt(0, 2, "a", 3), nt(1, 2, "a", 3), // src 覆盖
            nt(0, 2, "b", 3),                  // src 超集
            nt(2, 0, "c", 3),                  // tgt 超集
            nt(2, 3, "d", 0),                  // otype 超集
            nt(2, 3, "e", 0), nt(2, 3, "e", 1), // otype 覆盖
        ];
        assert_eq!(p.typebounds_nametrans_findings(), vec![
            (0, 1, 0, 0, 2, 0, "b".to_string(), 3),
            (0, 1, 1, 2, 0, 0, "c".to_string(), 3),
            (0, 1, 2, 2, 3, 0, "d".to_string(), 0),
        ]);
        p.roles = vec!["r".into(), "object_r".into(),
                       "new_r".into()];
        p.roletype = vec![(0, 0), (1, 2)];
        p.registry = vec![
            (7, "r".into(), "child_t".into(),
             "process".into(), "new_r".into()),
            (7, "r".into(), "data_file".into(),
             "process".into(), "object_r".into()),
            (8, "r".into(), "object_r".into(),
             "".into(), "".into()),
        ];
        assert_eq!(p.roletransition_findings(), vec![
            ("r".to_string(), "child_t".to_string(),
             "process".to_string(), "new_r".to_string(),
             "roletype", String::new()),
            ("r".to_string(), "child_t".to_string(),
             "process".to_string(), "new_r".to_string(),
             "roleallow", String::new()),
        ]);
        // 表为空不评估: 清 roletype/roleallow 后无 finding
        p.roletype.clear();
        p.registry.retain(|r| r.0 == 7);
        assert!(p.roletransition_findings().is_empty());
    }
    #[test]
    fn roletrans_attr_phase47() {
        // types child=0 data=1 out=2; attr domain=0
        // 成员 child/data; roletype 只授权 new_r->data
        let mut p = Policy::default();
        p.ntype = 3; p.nattr = 1;
        p.attrbits = vec![1, 1, 0];
        p.pool = vec!["child_t".into(), "data_file".into(),
                      "out_file".into(), "domain".into()];
        p.roles = vec!["r".into(), "new_r".into()];
        p.roletype = vec![(1, 1)];
        p.registry = vec![
            (7, "r".into(), "domain".into(),
             "process".into(), "new_r".into()),
            (8, "r".into(), "new_r".into(),
             "".into(), "".into()),
        ];
        assert_eq!(p.roletransition_findings(), vec![
            ("r".to_string(), "domain".to_string(),
             "process".to_string(), "new_r".to_string(),
             "roletype_attr", "child_t".to_string()),
        ]);
        // roletype 表空不评估属性面
        p.roletype.clear();
        assert!(p.roletransition_findings().is_empty());
    }
    #[test]
    fn transition_bounds_phase48() {
        // child=0 parent=1 data=2 out=3 class0
        let mut p = Policy::default();
        p.ntype = 4; p.nclass = 1;
        p.attrbits = vec![0, 0, 0, 0];
        p.pool = vec!["child_t".into(), "parent_t".into(),
                      "data_file".into(), "out_file".into()];
        p.classes = vec![(0, vec![0])];
        p.typebounds = vec![(0, 1)];
        let tr = |src: u32, tgt: u32, nt: u32| Rule {
            src, tgt, cls: 0, mask: nt as u64,
            cond: UK_NOCOND, kind: 5 };
        p.rules = vec![
            tr(0, 2, 3), tr(1, 2, 3), // src 覆盖
            tr(0, 3, 3),              // src 超集
            tr(2, 0, 3),              // tgt 超集
            tr(2, 3, 0),              // newtype 超集
            tr(2, 3, 0),              // 精确重复合法
        ];
        assert_eq!(p.typebounds_transition_findings(),
            vec![
                (0, 1, 0, 0, 3, 0, 3),
                (0, 1, 1, 2, 0, 0, 3),
                (0, 1, 2, 2, 3, 0, 0),
            ]);
        assert!(check(&p).iter().all(
            |e| !e.contains("transition")));
        // 同键异新类型冲突 + 高位非零畸形
        p.rules.push(tr(0, 2, 2));
        assert!(check(&p).iter().any(
            |e| e.contains("transition 同键冲突")));
        p.rules.pop();
        p.rules.push(Rule { src: 0, tgt: 2, cls: 0,
            mask: (1u64 << 32) | 3, cond: UK_NOCOND,
            kind: 5 });
        assert!(check(&p).iter().any(
            |e| e.contains("transition 新类型非法")));
    }
    #[test]
    fn registry_trailing_and_truncated_rejected() {
        let mut d = with_registry(&[(9, "file", "perms=0x6 expr=x")]);
        let mut tail = d.clone(); tail.push(0);
        assert!(parse(&tail).is_err(), "trailing bytes 应拒绝");
        d.pop();
        assert!(parse(&d).is_err(), "registry 串截断应拒绝");
    }
}
