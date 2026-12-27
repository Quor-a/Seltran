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
        Ok(String::from_utf8_lossy(self.take(n)?).into_owned())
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
    pub end: usize,
}

#[derive(Clone, Copy)]
pub struct Rule { pub src: u32, pub tgt: u32, pub cls: u32, pub mask: u64, pub cond: u32, pub kind: u8 }
#[derive(Clone, Copy)]
pub struct Xperm { pub src: u32, pub tgt: u32, pub cls: u32, pub specified: u8,
                   pub kind: u8, pub cond: u32 }
pub struct Propcon { pub key: String, pub ctx: u32, pub kind: u8,
                     pub ptype: u8, pub nvals: u8, pub vals: Vec<String> }
pub struct Nametrans { pub src: u32, pub tgt: u32, pub cls: u32, pub name: String,
                       pub otype: u32, pub m: u8 }

fn read_conds(r: &mut Reader, p: &mut Policy) -> Result<(), String> {
    for _ in 0..p.ncond {
        let n = r.u16()?; let _pad = r.u16()?;
        let mut ts = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let (bid, ex, ng) = (r.u32()?, r.u8()?, r.u8()?);
            let _p2 = r.u16()?;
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
        r.take(3)?;
        p.rules.push(Rule { src, tgt, cls, mask, cond, kind });
    }
    for _ in 0..p.nctx {
        let name = r.s()?; let ty = r.u32()?;
        p.ctxs.push((name, ty));
    }
    for _ in 0..p.npath {
        let pat = r.s()?; let cx = r.u32()?; let mode = r.u8()?; r.take(3)?;
        p.paths.push((pat, cx, mode));
    }
    // 尾段 1: 扩展权限
    if p.flags & FLAG_XPERM != 0 {
        let nx = r.u32()?;
        for _ in 0..nx {
            let src=r.u32()?; let tgt=r.u32()?; let cls=r.u32()?;
            let specified=r.u8()?; let _driver=r.u8()?; let kind=r.u8()?;
            let _pad=r.u8()?; let cond=r.u32()?; r.take(32)?;
            p.xperms.push(Xperm { src, tgt, cls, specified, kind, cond });
        }
    }
    // 尾段 2: property_contexts (含可选 enum 取值表)
    if p.flags & FLAG_PROPCTX != 0 {
        let n = r.u32()?;
        for _ in 0..n {
            let key=r.s()?; let ctx=r.u32()?; let kind=r.u8()?;
            let ptype=r.u8()?; let nvals=r.u8()?; r.take(1)?;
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
            let name=r.s()?; let otype=r.u32()?; let m=r.u8()?; r.take(3)?;
            p.nametrans.push(Nametrans { src, tgt, cls, name, otype, m });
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
    for (ti, al) in p.attrmap.iter().enumerate() {
        for &a in al { if a >= p.nattr { spec_err(ti, "type", a, &mut e); } }
    }
    for (i, (_nid, ps)) in p.classes.iter().enumerate() {
        for &x in ps { if x >= p.nperm { spec_err(i, "class", x, &mut e); } }
    }
    for (bid, _ex, _ng) in p.conds.iter().flatten() {
        if *bid >= p.nbool { e.push(format!("cond 引用越界布尔 {}", bid)); }
    }
    for (i, q) in p.rules.iter().enumerate() {
        if q.cls >= p.nclass { e.push(format!("rule {} 越界 class", i)); }
        if q.cond != UK_NOCOND && q.cond >= p.ncond { e.push(format!("rule {} 越界 cond", i)); }
        for &v in &[q.src, q.tgt] {
            if v & UK_ATTR_BIT != 0 && (v & !UK_ATTR_BIT) >= p.nattr { e.push(format!("rule {} 越界属性", i)); }
            if v & UK_ATTR_BIT == 0 && v >= p.ntype { e.push(format!("rule {} 越界类型", i)); }
        }
        if !(1..=5).contains(&q.kind) { e.push(format!("rule {} 未知 kind={}", i, q.kind)); }
    }
    for (nm, ty) in &p.ctxs { if *ty >= p.ntype { e.push(format!("context {} 越界类型", nm)); } }
    for (pat, cx, mode) in &p.paths {
        if *cx >= p.nctx { e.push(format!("filecon {} 越界上下文", pat)); }
        if *mode > 3 { e.push(format!("filecon {} 未知 mode={}", pat, mode)); }
    }
    for (i, c) in p.propcons.iter().enumerate() {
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
        if !(6..=8).contains(&x.kind) { e.push(format!("xperm {} 未知 kind={}", i, x.kind)); }
        if !(1..=3).contains(&x.specified) { e.push(format!("xperm {} 未知 specified={}", i, x.specified)); }
        for &v in &[x.src, x.tgt] {
            if v & UK_ATTR_BIT != 0 && (v & !UK_ATTR_BIT) >= p.nattr { e.push(format!("xperm {} 越界属性", i)); }
            if v & UK_ATTR_BIT == 0 && v >= p.ntype { e.push(format!("xperm {} 越界类型", i)); }
        }
    }
    e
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
    pub fn check_neverallow(&self) -> Option<String> {
        for (i, n) in self.rules.iter().enumerate() {
            if n.kind != 4 || n.cond != UK_NOCOND { continue; }
            for (j, a) in self.rules.iter().enumerate() {
                if a.kind != 1 || a.cls != n.cls || (a.mask & n.mask) == 0 { continue; }
                if a.cond != UK_NOCOND { continue; }
                if !self.spec_intersects(n.src, a.src) || !self.spec_intersects(n.tgt, a.tgt) { continue; }
                let nm = self.pool.get((self.ntype + self.nattr + a.cls) as usize)
                    .map_or("?", String::as_str);
                return Some(format!("neverallow violated: rule {} vs {} (class {})", j, i, nm));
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
    pub fn ctx_id(&self, n: &str) -> i32 {
        self.ctxs.iter().take(self.nctx as usize).position(|x| x.0 == n).map_or(-1, |i| i as i32)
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
        let (mut best, mut bestlen) = (0u32, 0usize);
        let mut found = false;
        for (pat, cx, mode) in &self.paths {
            let l = pat.len();
            if *mode == 3 {
                // POSIX ERE / regexec: Rust std 无等价实现, 明确回退 C
                if found { continue; }
                return FALLBACK;
            }
            let hit = match *mode {
                0 => pat == path,
                1 => path.starts_with(pat.as_str()),
                2 => path.len() >= l && path[path.len() - l..] == *pat,
                _ => false,
            };
            if hit && (!found || l >= bestlen) { found = true; bestlen = l; best = *cx; }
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
}
