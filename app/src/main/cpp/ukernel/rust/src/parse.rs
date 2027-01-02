//! 阶段 2 第三步: AArch64 汇编器「前端解析工具集」搬进 Rust。
//!
//! `src/uk_arm64_asm.c` 的 7 个状态相关度最低的解析函数:
//! `parse_num` / `parse_reg` / `parse_shift` / `parse_extend` /
//! `cond_code` / `parse_expr` / `rel_off`, 统一 FFI `uk_rs_asm_parse`。
//! C 侧在 `UK_WITH_RUST_UKP` 下转发到本模块, 保留 `*_c` 作纯 C 裁判;
//! 符号表/常量与 pass/pos 通过平行数组显式传入, 不跨 FFI 共享 as_t。
//!
//! 独立裁判: `tools/rust_parse_diff.py` 用 C 版 `*_c`、Rust FFI 与独立
//! Python 解析模型三份无共享实现逐条对拍文本/数值/错误文本。

use std::ffi::{c_char, c_int, CStr};
use std::panic::catch_unwind;

fn is_space(c: u8) -> bool { matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') }
pub(crate) fn trim(b: &[u8]) -> &[u8] {
    let mut a = 0; let mut z = b.len();
    while a < z && is_space(b[a]) { a += 1; }
    while z > a && is_space(b[z - 1]) { z -= 1; }
    &b[a..z]
}
pub(crate) fn skipws(b: &[u8]) -> &[u8] {
    let mut a = 0;
    while a < b.len() && is_space(b[a]) { a += 1; }
    &b[a..]
}

/// 对齐 C 的 strtoull(s, &end, 0): 0x/0 前缀、+/-、不允许尾随字符、
/// 溢出 ERANGE 拒绝 (第二阶段)。
pub(crate) fn parse_num(s: &[u8]) -> Option<u64> {
    let mut i = 0;
    let mut neg = false;
    // FIX63: C parse_num_c 经 uk_strtoull0/strtoull 跳前导空白
    // (lane 索引 "[ 3]" 长空白形此前 Rust 误拒); 尾随空白仍拒。
    while i < s.len() && is_space(s[i]) { i += 1; }
    // 外层符号 (C 的 parse_num 自己剥一个), 内层符号由 strtoull 处理
    if i < s.len() && (s[i] == b'-' || s[i] == b'+') {
        neg = s[i] == b'-'; i += 1;
        if neg { while i < s.len() && is_space(s[i]) { i += 1; } }
    }
    let mut inner_neg = false;
    if i < s.len() && (s[i] == b'-' || s[i] == b'+') { inner_neg = s[i] == b'-'; i += 1; }
    let st = i;
    // decode phase99: 0b/0B 二进制 (同 C uk_strtoull0/clang)
    let radix: u64 = if i + 1 < s.len() && s[i] == b'0' && (s[i+1] == b'x' || s[i+1] == b'X') {
        i += 2; 16
    } else if i + 1 < s.len() && s[i] == b'0' && (s[i+1] == b'b' || s[i+1] == b'B') {
        i += 2; 2
    } else if i < s.len() && s[i] == b'0' { 8 } else { 10 };
    let ds = i;
    while i < s.len() {
        let c = s[i];
        let ok = match radix {
            16 => c.is_ascii_hexdigit(),
            2 => c == b'0' || c == b'1',
            8 => (b'0'..=b'7').contains(&c),
            _ => c.is_ascii_digit(),
        };
        if !ok { break; }
        i += 1;
    }
    // strtoull("0",...) 对 radix=8 时 '0' 本身算一位数字
    if i == ds {
        if radix == 8 && st < s.len() && s[st] == b'0' { return Some(0); }
        return None;
    }
    if i != s.len() { return None; }   // *end 必须为 0
    let d = &s[ds..i];
    let mut v: u128 = 0;
    for &c in d {
        let x = match c { b'0'..=b'9' => (c - b'0') as u128,
                          b'a'..=b'f' => (c - b'a' + 10) as u128,
                          b'A'..=b'F' => (c - b'A' + 10) as u128, _ => return None };
        v = v * radix as u128 + x;
        if v > u64::MAX as u128 { return None; }  /* 第二阶段: ERANGE 拒绝, 不饱和 */
    }
    let mut v = v as u64;
    if inner_neg { v = v.wrapping_neg(); }   // strtoull 的前导负号
    Some(if neg { v.wrapping_neg() } else { v })
}

pub struct Sym<'a> { pub name: &'a str, pub val: u64 }

pub fn parse_reg(s: &[u8]) -> Option<(u32, i32, i32)> {
    // 对齐 C 的 snprintf(b,32,"%s",s): 截断到 31 字节再 trim
    let p = trim(s); // FIX57 全长
    if p.is_empty() { return None; }
    if p == b"wsp" { return Some((31, 1, 0)); } // decode phase49
    if p[0] == b'x' || p[0] == b'w' {
        let is64 = p[0] == b'x';
        let q = &p[1..];
        if q == b"zr" { return Some((31, 0, is64 as i32)); }
        if q == b"r" { return Some((30, 0, is64 as i32)); }
        let mut v: u32 = 0; let mut any = false;
        for &c in q {
            if !c.is_ascii_digit() { return None; }
            any = true;
            v = (v * 10 + (c - b'0') as u32).min(31);
        }
        if !any || v > 30 { return None; }
        return Some((v, 0, is64 as i32));
    }
    if p == b"sp" { return Some((31, 1, 1)); }
    if p == b"lr" { return Some((30, 0, 1)); }
    if p == b"fp" { return Some((29, 0, 1)); } // FIX57 同 C phase113
    None
}

pub fn parse_shift(s: &[u8]) -> Option<(u32, u32)> {
    // 对齐 C 的 snprintf(b,64,"%s",s): 截断到 63 字节再 trim
    let p = trim(s); // FIX57 全长
    let t = if p.starts_with(b"lsl") { 0 } else if p.starts_with(b"lsr") { 1 }
            else if p.starts_with(b"asr") { 2 } else if p.starts_with(b"ror") { 3 }
            else { return None };
    let q = skipws(&p[3..]);
    if q.first() != Some(&b'#') { return None; }
    parse_num(&q[1..]).map(|v| (t, v as u32))
}

pub fn parse_extend(s: &[u8]) -> Option<(u32, u32)> {
    // 对齐 C 的 snprintf(b,64,"%s",s): 截断到 63 字节再 trim
    let p = trim(s); // FIX57 全长
    const NM: [&[u8]; 8] = [b"uxtb",b"uxth",b"uxtw",b"uxtx",b"sxtb",b"sxth",b"sxtw",b"sxtx"];
    for (i, n) in NM.iter().enumerate() {
        if p.starts_with(n) {
            let q = skipws(&p[4..]);
            let amt = if q.first() == Some(&b'#') {
                match parse_num(&q[1..]) { Some(v) => v as u32, None => return None }
            } else { 0 };
            return Some((i as u32, amt));
        }
    }
    None
}

pub fn cond_code(s: &[u8]) -> i32 {
    const N: [&[u8]; 16] = [b"eq",b"ne",b"cs",b"cc",b"mi",b"pl",b"vs",b"vc",
                            b"hi",b"ls",b"ge",b"lt",b"gt",b"le",b"al",b"nv"];
    for (i, n) in N.iter().enumerate() { if s == *n { return i as i32; } }
    if s == b"hs" { return 2; }
    if s == b"lo" { return 3; }
    -1
}

/// 对齐 C 的 parse_expr (decode phase63/64): 完整递归下降
/// 表达式, 此前只有 A+B/A-B 链式。优先级同 clang MC: 一元
/// + - ~ ! > * / % << >> (同级左结合) > & ^ | (同级左
/// 结合) > + - > 比较 < <= > >= == != <> (同级左结合,
/// 有符号, 真=-1 假=0) > && > || (真=1 假=0, 无短路)。
/// 符号系数: 标签原子 1/常量 0, + - 相加减, 其余二元与一元
/// - ~ ! 只许系数 0 (foo*2/-foo/foo==foo 同 clang 拒)。
/// 除/模有符号向零截断, 除零拒 (pass1 占位 0); 移位量
/// &63, >> 逻辑。双字运算符须相邻。`#`/空白、buf[160]
/// 截断、pass1 未知符号兜底 0/系数 1。
/// syms 为 (name, is_const?val:addr) 平行表。
pub fn parse_expr(s0: &str, syms: &[Sym], pass: i32) -> Option<u64> {
    struct Ex<'a> { b: &'a [u8], i: usize, syms: &'a [Sym<'a>], pass: i32 }
    type V = (u64, i32);   // (值, 符号系数)
    impl Ex<'_> {
        fn ws(&mut self) {
            while self.i < self.b.len() && is_space(self.b[self.i]) {
                self.i += 1;
            }
        }
        fn peek(&self) -> u8 {
            if self.i < self.b.len() { self.b[self.i] } else { 0 }
        }
        fn atom(&mut self, depth: u32) -> Option<V> {
            self.ws();
            let c = self.peek();
            if c == b'(' {
                if depth >= 32 { return None; }
                self.i += 1;
                let r = self.or(depth + 1)?;
                self.ws();
                if self.peek() != b')' { return None; }
                self.i += 1;
                return Some(r);
            }
            let st = self.i;
            if c == b'\'' {
                // decode phase66: 字符字面量 'a' (同 C/clang:
                // 单字符, 转义仅 n/r/t/b/f 特殊其余取字面,
                // 'ab'/''/未闭合拒), 系数 0。
                self.i += 1;
                let at = |i: usize| if i < self.b.len() {
                    self.b[i]
                } else { 0 };
                if at(self.i) == 0 || at(self.i) == b'\'' {
                    return None;
                }
                let v = if at(self.i) == b'\\' {
                    self.i += 1;
                    if at(self.i) == 0 { return None; }
                    let e = at(self.i);
                    self.i += 1;
                    match e {
                        b'n' => b'\n', b'r' => b'\r',
                        b't' => b'\t', b'b' => 8, b'f' => 12,
                        _ => e,
                    }
                } else {
                    let e = at(self.i);
                    self.i += 1;
                    e
                };
                if at(self.i) != b'\'' { return None; }
                self.i += 1;
                return Some((v as u64, 0));
            }
            if c == b'.' && !(self.b.get(self.i + 1).map_or(false,
                    |x| x.is_ascii_alphanumeric()
                         || matches!(x, b'_' | b'.' | b'$'))) {
                // decode phase66: "." 当前地址, 系数 1; 值由
                // C 侧按引用点 pos 合成符号 "." 注入 syms
                // (同 phase65 本地标签法), .. /.foo 仍是符号。
                self.i += 1;
                for q in self.syms {
                    if q.name == "." { return Some((q.val, 1)); }
                }
                return if self.pass == 1 {
                    Some((0, 1))
                } else { None };
            }
            if c.is_ascii_digit() {
                // decode phase65: 数字本地标签引用 Nf/Nb (含
                // 空格形 "N f"/"N b", 大写拒)。引用点最近定义
                // 由 C 侧按源序解析成合成符号 "Nf"/"Nb" 注入
                // syms, 此处规范化 (前导零同号) 查表; 系数 1。
                let mut num: u128 = 0;
                while self.peek().is_ascii_digit() {
                    num = num * 10 + (self.peek() - b'0') as u128;
                    self.i += 1;
                }
                let cont = |x: u8| x.is_ascii_alphanumeric()
                    || matches!(x, b'_' | b'.' | b'$');
                let at = |i: usize| if i < self.b.len() {
                    self.b[i]
                } else { 0 };
                let mut dir: Option<u8> = None;
                if matches!(self.peek(), b'f' | b'b')
                    && !cont(at(self.i + 1)) {
                    dir = Some(self.peek());
                    self.i += 1;
                } else if is_space(self.peek()) {
                    let mut j = self.i;
                    while j < self.b.len() && is_space(self.b[j]) {
                        j += 1;
                    }
                    if matches!(at(j), b'f' | b'b') && !cont(at(j + 1)) {
                        dir = Some(at(j));
                        self.i = j + 1;
                    }
                }
                if let Some(d) = dir {
                    if num > u64::MAX as u128 { return None; }
                    let name = format!("{}{}", num as u64, d as char);
                    for q in self.syms {
                        if q.name == name { return Some((q.val, 1)); }
                    }
                    return if self.pass == 1 {
                        Some((0, 1))
                    } else { None };
                }
                self.i = st;
                while self.peek().is_ascii_alphanumeric() { self.i += 1; }
                let tok = &self.b[st..self.i];
                if let Some(v) = parse_num(tok) { return Some((v, 0)); }
            } else if c.is_ascii_alphabetic() || matches!(c, b'_' | b'.' | b'$') {
                while self.peek().is_ascii_alphanumeric() ||
                      matches!(self.peek(), b'_' | b'.' | b'$') {
                    self.i += 1;
                }
            } else { return None; }
            let tok = &self.b[st..self.i];
            for q in self.syms {
                if q.name.as_bytes() == tok { return Some((q.val, 1)); }
            }
            if self.pass == 1 { Some((0, 1)) } else { None }
        }
        fn unary(&mut self, depth: u32) -> Option<V> {
            self.ws();
            let c = self.peek();
            if !matches!(c, b'+' | b'-' | b'~' | b'!') {
                return self.atom(depth);
            }
            self.i += 1;
            if depth >= 32 { return None; }
            let (v, cf) = self.unary(depth + 1)?;
            if c == b'+' { return Some((v, cf)); }
            if cf != 0 { return None; }
            Some((match c {
                b'-' => v.wrapping_neg(),
                b'~' => !v,
                _ => (v == 0) as u64,
            }, 0))
        }
        fn mul(&mut self, depth: u32) -> Option<V> {
            let mut r = self.unary(depth)?;
            loop {
                self.ws();
                let two = if self.i + 1 < self.b.len() {
                    &self.b[self.i..self.i + 2]
                } else { b"" as &[u8] };
                let op = if two == b"<<" { self.i += 2; 3 }
                    else if two == b">>" { self.i += 2; 4 }
                    else if self.peek() == b'*' { self.i += 1; 0 }
                    else if self.peek() == b'/' { self.i += 1; 1 }
                    else if self.peek() == b'%' { self.i += 1; 2 }
                    else { return Some(r); };
                let q = self.unary(depth)?;
                if r.1 != 0 || q.1 != 0 { return None; }
                r = (match op {
                    0 => r.0.wrapping_mul(q.0),
                    3 => r.0 << (q.0 & 63),
                    4 => r.0 >> (q.0 & 63),
                    _ => {
                        let (a, b) = (r.0 as i64, q.0 as i64);
                        if b == 0 {
                            if self.pass != 1 { return None; }
                            0
                        } else if op == 1 {
                            a.wrapping_div(b) as u64
                        } else {
                            a.wrapping_rem(b) as u64
                        }
                    }
                }, 0);
            }
        }
        fn bit(&mut self, depth: u32) -> Option<V> {
            let mut r = self.mul(depth)?;
            loop {
                self.ws();
                let two = if self.i + 1 < self.b.len() {
                    &self.b[self.i..self.i + 2]
                } else { b"" as &[u8] };
                // && / || 属更松的逻辑层 (phase64), 位层不吞首字
                if two == b"&&" || two == b"||" { return Some(r); }
                let c = self.peek();
                if !matches!(c, b'&' | b'^' | b'|') { return Some(r); }
                self.i += 1;
                let q = self.mul(depth)?;
                if r.1 != 0 || q.1 != 0 { return None; }
                r = (match c {
                    b'&' => r.0 & q.0,
                    b'^' => r.0 ^ q.0,
                    _ => r.0 | q.0,
                }, 0);
            }
        }
        fn add(&mut self, depth: u32) -> Option<V> {
            let mut r = self.bit(depth)?;
            loop {
                self.ws();
                let c = self.peek();
                if c != b'+' && c != b'-' { return Some(r); }
                self.i += 1;
                let q = self.bit(depth)?;
                r = if c == b'+' {
                    (r.0.wrapping_add(q.0), r.1 + q.1)
                } else {
                    (r.0.wrapping_sub(q.0), r.1 - q.1)
                };
            }
        }
        // decode phase64: 比较层 (同级左结合, 有符号, 真=-1
        // 假=0; <> 为 != 的 MC 形)。<< / >> 已在乘层消费。
        fn cmp(&mut self, depth: u32) -> Option<V> {
            let mut r = self.add(depth)?;
            loop {
                self.ws();
                let two = if self.i + 1 < self.b.len() {
                    &self.b[self.i..self.i + 2]
                } else { b"" as &[u8] };
                let op = if two == b"<=" { self.i += 2; 1 }
                    else if two == b">=" { self.i += 2; 3 }
                    else if two == b"==" { self.i += 2; 4 }
                    else if two == b"!=" || two == b"<>" {
                        self.i += 2; 5
                    }
                    else if self.peek() == b'<' { self.i += 1; 0 }
                    else if self.peek() == b'>' { self.i += 1; 2 }
                    else { return Some(r); };
                let q = self.add(depth)?;
                if r.1 != 0 || q.1 != 0 { return None; }
                let (a, b) = (r.0 as i64, q.0 as i64);
                let t = match op {
                    0 => a < b, 1 => a <= b, 2 => a > b,
                    3 => a >= b, 4 => a == b, _ => a != b,
                };
                r = (if t { u64::MAX } else { 0 }, 0);
            }
        }
        fn and(&mut self, depth: u32) -> Option<V> {
            let mut r = self.cmp(depth)?;
            loop {
                self.ws();
                let two = if self.i + 1 < self.b.len() {
                    &self.b[self.i..self.i + 2]
                } else { b"" as &[u8] };
                if two != b"&&" { return Some(r); }
                self.i += 2;
                // 无短路 (0&&1/0 同 clang 拒): 右侧照常求值
                let q = self.cmp(depth)?;
                if r.1 != 0 || q.1 != 0 { return None; }
                r = ((r.0 != 0 && q.0 != 0) as u64, 0);
            }
        }
        fn or(&mut self, depth: u32) -> Option<V> {
            let mut r = self.and(depth)?;
            loop {
                self.ws();
                let two = if self.i + 1 < self.b.len() {
                    &self.b[self.i..self.i + 2]
                } else { b"" as &[u8] };
                if two != b"||" { return Some(r); }
                self.i += 2;
                let q = self.and(depth)?;
                if r.1 != 0 || q.1 != 0 { return None; }
                r = ((r.0 != 0 || q.0 != 0) as u64, 0);
            }
        }
    }
    let mut s = s0;
    if s.starts_with('#') { s = &s[1..]; }
    let s = String::from_utf8_lossy(skipws(s.as_bytes())).into_owned();
    // snprintf(buf,160,"%s",s): 截断到 159 字节
    let mut buf = s.as_bytes().to_vec();
    // FIX57 全长表达式, 不截断
    while buf.last().map_or(false, |c| is_space(*c)) { buf.pop(); }
    if buf.is_empty() {
        return if pass == 1 { Some(0) } else { None };
    }
    let mut e = Ex { b: &buf, i: 0, syms, pass };
    let r = e.or(0)?;
    e.ws();
    if e.i != buf.len() { return None; }
    Some(r.0)
}

/// decode phase62: 重定位修饰符 (同 C parse_expr_mod)。
/// 返回 (值, mod_kind): 0 无 / 1 :lo12: / 2+hw :abs_g*_nc:/:abs_g3:。
/// 只在调用点按 allow 放行, 防错位过放行。
pub fn parse_expr_mod(s0: &str, syms: &[Sym], pass: i32,
                      allow_lo12: bool, allow_abs: bool)
                      -> Option<(u64, i32)> {
    let mut s = s0;
    if s.starts_with('#') { s = &s[1..]; }
    let s = s.trim_start();
    if !s.starts_with(':') {
        return parse_expr(s0, syms, pass).map(|v| (v, 0));
    }
    let e = s[1..].find(':')? + 1;
    let name = &s[1..e];
    let t = parse_expr(&s[e+1..], syms, pass)?;
    if name == "lo12" {
        if !allow_lo12 { return None; }
        return Some((t & 0xFFF, 1));
    }
    let hw: u32 = match name {
        "abs_g0_nc" => 0, "abs_g1_nc" => 1,
        "abs_g2_nc" => 2, "abs_g3" => 3,
        _ => return None,
    };
    if !allow_abs { return None; }
    Some(((t >> (16 * hw)) & 0xFFFF, 2 + hw as i32))
}

pub fn rel_off(t: &str, syms: &[Sym], pass: i32, pos: u64) -> Result<i64, String> {
    // decode phase66: 无 "." 注入时以 pos 补合成符号
    let owned;
    let syms = if syms.iter().any(|q| q.name == ".") {
        syms
    } else {
        owned = syms.iter().map(|q| Sym { name: q.name, val: q.val })
            .chain([Sym { name: ".", val: pos }]).collect::<Vec<_>>();
        &owned
    };
    match parse_expr(t, syms, pass) {
        Some(v) => Ok((v as i64).wrapping_sub(pos as i64)),
        None => Err(format!("unknown label '{}'", t)),
    }
}

/// C ABI 统一解析入口。
/// kind: 0=parse_num 1=parse_reg 2=parse_shift 3=parse_extend 4=cond_code
///       5=parse_expr 6=rel_off
/// out[0]=返回码 (cond_code 时为返回值本身, 可为 -1), out[1..] 为输出参数。
/// sym_names/sym_vals 为平行数组, 长度 nsym; pass/pos 供 parse_expr/rel_off。
///
/// # Safety
/// s 为 NUL 结尾 C 字符串; out 指向 nout 个 u64; sym_names 指向 nsym 个
/// NUL 结尾 C 字符串指针; sym_vals 指向 nsym 个 u64; err 指向 cap 字节。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn uk_rs_asm_parse(
    kind: u32, s: *const c_char, out: *mut u64, nout: usize,
    sym_names: *const *const c_char, sym_vals: *const u64, nsym: usize,
    pass: i32, pos: u64, err: *mut c_char, cap: usize,
) -> c_int {
    catch_unwind(|| {
        if s.is_null() || out.is_null() || nout < 2 { return -1; }
        let text = match CStr::from_ptr(s).to_str() { Ok(x) => x, Err(_) => return -1 };
        let argv = unsafe { std::slice::from_raw_parts(out, nout) };
        let mut o = vec![0u64; nout];
        let mut syms: Vec<Sym> = Vec::with_capacity(nsym);
        if nsym > 0 && !sym_names.is_null() && !sym_vals.is_null() {
            let ns = unsafe { std::slice::from_raw_parts(sym_names, nsym) };
            let vs = unsafe { std::slice::from_raw_parts(sym_vals, nsym) };
            for i in 0..nsym {
                if ns[i].is_null() { continue; }
                if let Ok(n) = CStr::from_ptr(ns[i]).to_str() {
                    syms.push(Sym { name: n, val: vs[i] });
                }
            }
        }
        let b = text.as_bytes();
        match kind {
            0 => { if let Some(v) = parse_num(b) { o[0]=1; o[1]=v; } }
            1 => { if let Some((n,sp,i64_)) = parse_reg(b) {
                     o[0]=1; o[1]=n as u64; o[2]=sp as u64; o[3]=i64_ as u64; } }
            2 => { if let Some((t,a)) = parse_shift(b) { o[0]=1; o[1]=t as u64; o[2]=a as u64; } }
            3 => { if let Some((t,a)) = parse_extend(b) { o[0]=1; o[1]=t as u64; o[2]=a as u64; } }
            4 => { o[0] = cond_code(b) as i64 as u64; }
            5 => { // decode phase66: "." 合成符号 = pos (C 已注入则不重)
                     if !syms.iter().any(|q| q.name == ".") {
                         syms.push(Sym { name: ".", val: pos });
                     }
                     if let Some(v) = parse_expr(text, &syms, pass) { o[0]=1; o[1]=v; } }
            6 => {
                match rel_off(text, &syms, pass, pos) {
                    Ok(off) => { o[0]=0; o[1]=off as i64 as u64; }
                    Err(e) => {
                        o[0] = 1;   // -1 (C 侧包装会转 -1)
                        if !err.is_null() && cap > 0 {
                            let z = e.as_bytes(); let k = z.len().min(cap-1);
                            unsafe {
                                std::ptr::copy_nonoverlapping(z.as_ptr(), err as *mut u8, k);
                                *err.add(k) = 0;
                            }
                        }
                    }
                }
            }
            _ => { return -1; }
        }
        unsafe { std::ptr::copy_nonoverlapping(o.as_ptr(), out, nout); }
        let _ = argv;
        0
    }).unwrap_or(-1)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nums() {
        assert_eq!(parse_num(b"0x2a"), Some(42));
        assert_eq!(parse_num(b"010"), Some(8));
        assert_eq!(parse_num(b"0b101"), Some(5)); // decode phase99
        assert_eq!(parse_num(b"0B101"), Some(5));
        assert_eq!(parse_num(b"0b"), None);
        assert_eq!(parse_num(b"0b2"), None);
        assert_eq!(parse_num(b"-3"), Some(u64::MAX-2));
        assert_eq!(parse_num(b"12x"), None);
        assert_eq!(parse_num(b"0"), Some(0));
    }
    #[test]
    fn regs() {
        assert_eq!(parse_reg(b" xzr "), Some((31,0,1)));
        assert_eq!(parse_reg(b"w30"), Some((30,0,0)));
        assert_eq!(parse_reg(b"sp"), Some((31,1,1)));
        assert_eq!(parse_reg(b"wsp"), Some((31,1,0)));
        assert_eq!(parse_reg(b"x31"), None);
    }
    #[test]
    fn long_expr_fix57() {
        // >159 字符表达式全长求值; 尾随垃圾不被截断吞掉
        let e = format!("1{}+41", "+0".repeat(200));
        assert_eq!(parse_expr(&e, &[], 2), Some(42));
        let bad = format!("42{}junk", " ".repeat(200));
        assert_eq!(parse_expr(&bad, &[], 2), None);
        assert_eq!(parse_reg(b"fp"), Some((29,0,1)));
        let r = format!("x0{}junk", " ".repeat(100));
        assert_eq!(parse_reg(r.as_bytes()), None);
    }
    #[test]
    fn expr() {
        assert_eq!(parse_expr("# 0x2a", &[], 1), Some(42));
        assert_eq!(parse_expr("7-2", &[], 1), Some(5));
        assert_eq!(parse_expr("foo", &[], 1), Some(0));
        assert_eq!(parse_expr("foo", &[], 2), None);
    }
    #[test]
    fn expr_phase66() {
        // 字符字面量 + "." 当前地址 (合成符号注入)
        let syms = [Sym { name: ".", val: 0x40 },
                    Sym { name: ".foo", val: 0x80 }];
        assert_eq!(parse_expr("'a'", &syms, 2), Some(97));
        assert_eq!(parse_expr(r"'\n'", &syms, 2), Some(10));
        assert_eq!(parse_expr(r"'\a'", &syms, 2), Some(97));
        assert_eq!(parse_expr(r"'\0'", &syms, 2), Some(48));
        assert_eq!(parse_expr("','", &syms, 2), Some(44));
        assert_eq!(parse_expr("'a'+1", &syms, 2), Some(98));
        assert_eq!(parse_expr("'ab'", &syms, 2), None);
        assert_eq!(parse_expr("''", &syms, 2), None);
        assert_eq!(parse_expr("'a", &syms, 2), None);
        assert_eq!(parse_expr(".", &syms, 2), Some(0x40));
        assert_eq!(parse_expr(".-.", &syms, 2), Some(0));
        assert_eq!(parse_expr(".+4", &syms, 2), Some(0x44));
        assert_eq!(parse_expr(".*2", &syms, 2), None);
        assert_eq!(parse_expr("-.", &syms, 2), None);
        assert_eq!(parse_expr(".foo", &syms, 2), Some(0x80));
        assert_eq!(rel_off(".", &[], 2, 0x40), Ok(0));
        assert_eq!(rel_off(".+4", &[], 2, 0x40), Ok(4));
    }
    #[test]
    fn cond() { assert_eq!(cond_code(b"hs"), 2); assert_eq!(cond_code(b"zz"), -1); }
}
